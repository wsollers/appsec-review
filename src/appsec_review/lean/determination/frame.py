"""What a described call may change in memory although its description does not mention it.

A program's variables and ``errno`` are in memory all the time, and a call can change them without being
given a pointer. A description that is silent about them must not prove that they stay the same. So
this file says for each call which of them may have any contents afterwards:

* ``errno``, after every call.
* Behind a function that the build compiles, every variable that is not constant, except those of which
  ``extract/writing.py`` finds that its code cannot write them. It looks only at the variables that the model
  or the contract names. Others can matter too, because a pointer that the function is given can lead into one. A
  contract can rule that out with ``not_in_variable(p)``, or name the variable with ``in_variable(p, variable(x))``.
* Behind a function of an installed library, the variables that belong to a library. All others can change
  only if the call is given the address of a function, because the library can call that. If a pointer leads into a
  variable of the library that the model does not name, the statement takes that one to stay the same, and says so.

A description can say more. ``ensures unchanged(variable(x), n)`` or ``ensures plain(errno, 4)`` narrows what the
contents may be, and the clause ``changes variables`` is for a library function that can call back in
another way, such as through a function pointer in a structure or one that was registered earlier. The clause
``keeps variable(x)`` says that the call leaves x as it is, where the build does not show it. It also works for a
variable that no model uses, as long as the contract names it in a condition.

``keeps variables`` says it of every variable of the program at once. It is for a template of a library that the build
compiles, such as ``std::regex_match``. The build then shows only that its code goes through pointers, not that nothing of
the program runs there. The library's own variables, and those that no code of the build defines, can still change, and so
can those that the code is known to write.
"""
from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
import re
from typing import TYPE_CHECKING

from .expressions import AFTER, ERRNO

if TYPE_CHECKING:
    from .model import ModelVariable

_LIBRARY = ("std::", "__gnu_cxx::", "__cxxabiv1::")
#: The start of a symbol in these namespaces, also for a variable in one of their functions and for its guard.
_LIBRARY_SYMBOL = re.compile(r"_Z(?:GV)?Z?N?K?(?:S[tabsiod]|9__gnu_cxx|10__cxxabiv1)")


@dataclass(frozen=True, slots=True)
class Code:
    """What is behind a described call, as far as the build shows. The default is that nothing is known.

    ``library`` says that it is only code of an installed library, and ``outer`` names the variables that no code of
    the build defines. ``written`` has the variables that compiled code can write, or is None with a ``reason``.
    ``returns`` says where compiled code can return to its caller, or is None if it cannot or is not there.
    """

    library: bool = False
    outer: tuple[str, ...] = ()
    written: tuple[str, ...] | None = None
    reason: str | None = None
    returns: str | None = None


@dataclass(frozen=True, slots=True)
class Frame:
    """``changed`` may have any contents after the call, and with ``others`` every variable that no field names.

    Behind a ``library``, ``changed`` are its own variables. All others, such as ``own``, can change only if one of
    ``pointers`` is the address of a function. Otherwise ``own`` are the variables that the code cannot write, and
    ``reason`` says why there are none.

    ``kept`` are the variables that stay the same only because the description says so. Of those, ``doubted`` are the
    ones that the code can write as far as its analysis can tell. With ``keeps_all`` it says so of every variable, and
    ``kept`` are then those of which the analysis says nothing.
    """

    changed: tuple[ModelVariable, ...] = ()
    own: tuple[ModelVariable, ...] = ()
    pointers: tuple[str, ...] = ()
    library: bool = False
    errno: bool = False
    reason: str | None = None
    others: bool = False
    kept: tuple[ModelVariable, ...] = ()
    doubted: tuple[ModelVariable, ...] = ()
    keeps_all: bool = False

    @classmethod
    def of(cls, parameters: Iterable[tuple[str, str]], variables: Iterable[ModelVariable], code: Code | None = Code(),
           *, calls_back: bool = False, data: Iterable[str] = (), kept: Iterable[str] = (),
           keeps_all: bool = False) -> Frame:
        """For a call with these parameters, each with its Lean type, in a model with these variables.

        ``calls_back`` stands for ``changes variables``. ``data`` are the parameters that are never the address of a
        function. ``kept`` are the names of the variables that the description says the call leaves alone, and
        ``keeps_all`` stands for ``keeps variables``. Without ``code`` the call changes no variable at all.
        """
        if code is None:
            return cls()
        rows, named, known = [row for row in variables if not row.constant], frozenset(kept), frozenset(data)
        said = tuple(row for row in rows if row.name in named)
        if calls_back:
            return cls(tuple(row for row in rows if row not in said), others=True, kept=said)
        if keeps_all:
            own = tuple(row for row in rows if code.written is not None and row.name not in code.written)
            changed = tuple(row for row in rows if row not in own
                            and (code.written is not None or row.name in code.outer or in_library(row)))
            return cls(changed, own, library=code.library, reason=code.reason, keeps_all=True,
                       kept=tuple(row for row in rows if row not in own and row not in changed))
        if code.library:
            own = tuple(row for row in rows if row.name not in code.outer and not in_library(row) and row not in said)
        else:
            own = tuple(row for row in rows if code.written is not None and row.name not in code.written)
            said = tuple(row for row in said if row not in own)
        return cls(tuple(row for row in rows if row not in own and row not in said), own,
                   tuple(name for name, kind in parameters if kind == "Ptr" and name not in known) if code.library else (),
                   code.library, reason=code.reason, others=not code.library, kept=said,
                   doubted=tuple(row for row in said if row.name in (code.written or ())))

    def around(self, memory: str) -> str:
        """The memory ``memory``, as Lean text, with the contents of all of these as they are after the call."""
        same = (*(row.name for row in self.kept), *((ERRNO,) if self.errno else ()))
        if self.others:
            memory = f"(variedBut' {memory} {AFTER} {_names((*(row.name for row in self.own), *same))})"
        else:
            if self.pointers:
                memory = f"(calledBack' {memory} {AFTER} [{', '.join(self.pointers)}] {_names(same)})"
            if self.changed:
                memory = f"(varied' {memory} {AFTER} {_listed(self.changed)})"
        return f"(errnoFrom' {memory} {AFTER})" if self.errno else memory

    @property
    def words(self) -> str:
        """What may change without a condition, for a reader. Empty if nothing may."""
        same = (*self.own, *self.kept)
        whose = "" if self.keeps_all else "the library's own "
        rows = (f"every variable of the program that is not constant, also one that the statement does not name"
                f"{f', except {_called(same)},' if same else ','}" if self.others else
                f"{whose}{_called(self.changed)}" if self.changed else "")
        return " and ".join(filter(None, (rows, "errno" if self.errno or self.others else "")))

    def spared(self, name: str, ranges: bool) -> str | None:
        """What the statement takes the function ``name`` to leave alone, or why there is nothing it does.

        ``ranges`` says that the description lists memory it may change, which can be in a variable.
        """
        if self.keeps_all:
            return (f"The description says that {name} leaves every variable of the program as it is"
                    f"{f', except {_called(self.changed)}' if self.changed else ''}"
                    f"{', except in the ranges above' if ranges else ''}. The build does not show that"
                    f"{'' if self.reason is None else f': {self.reason}'}. "
                    "Check that nothing which the call runs is code of the program, such as its own memory functions, a class "
                    "of its own that the library calls, or a handler registered earlier. The limits named with the "
                    "description say what it relies on. The statement also takes it that what a pointer leads to stays the "
                    f"same if it is a variable of the library that is not named here{'' if self.errno else ', or errno'}.")
        if not self.library:
            if not self.own:
                return (f"It is not known which variables the compiled code of {name} can write: {self.reason}."
                        if self.reason is not None else None)
            return (f"The compiled code of {name} and of everything it calls cannot write {_called(self.own)}. So the statement takes "
                    f"{'it' if len(self.own) == 1 else 'them'} to stay the same"
                    f"{', except in the ranges above' if ranges else ''}.")
        unless = (f", unless {' or '.join(self.pointers)} is the address of a function, which {name} may call"
                  if self.pointers else "")
        return (f"{name} belongs to an installed library. So the statement takes it that {name} does not change the "
                f"program's own variables{', except in the ranges above' if ranges else ''}{unless}. If it can change them in "
                "another way, its description needs the clause 'changes variables'. It can if it calls back into the program "
                "through a pointer in a structure or one registered earlier, or if it still has a pointer into a variable from "
                "an earlier call or gets one inside a structure. The statement also takes it that what a pointer leads to stays "
                f"the same if it is a variable of the library that is not named here{'' if self.errno else ', or errno'}.")

    def claimed(self, name: str) -> str | None:
        """What only the description says about variables, so that a reader has to check it."""
        if not self.kept or self.keeps_all:
            return None
        them = "it" if len(self.kept) == 1 else "them"
        return (f"The description says that {name} does not change {_called(self.kept)}. The build does not show that. Check "
                f"that nothing the call can run writes to {them}, also not a function of the program that it calls back."
                + (f" As far as the analysis of its compiled code can tell, {name} may write to {_called(self.doubted)}."
                   if self.doubted else ""))


def in_library(row: ModelVariable) -> bool:
    """Whether a variable is the library's own, so that the library can change it although the build defines it too."""
    return row.qualified_name.startswith(_LIBRARY) or _LIBRARY_SYMBOL.match(row.name) is not None


def _called(rows: Iterable[ModelVariable]) -> str:
    return ", ".join(row.qualified_name for row in rows)


def _names(rows: Iterable[str]) -> str:
    return "[" + ", ".join(f'"{row}"' for row in rows) + "]"


def _listed(rows: Sequence[ModelVariable]) -> str:
    return "[" + ", ".join(f'("{row.name}", {row.size})' for row in rows) + "]"
