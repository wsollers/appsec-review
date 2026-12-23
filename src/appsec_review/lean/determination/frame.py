"""What a described call may change in memory although its description does not mention it.

A program's variables and ``errno`` are in memory all the time, and a call can change them without being
given a pointer. A description that is silent about them must not prove that they stay the same. So
this file says for each call which of them may have any contents afterwards:

* ``errno``, after every call.
* Behind a function that the build compiles, every variable that is not constant, except those of which
  ``extract/writing.py`` finds that its code cannot write them. It looks only at the variables that the model
  names. Others can matter too, because a pointer that the function is given can lead into one. A contract can
  rule that out with ``not_in_variable(p)``.
* Behind a function of an installed library, the variables that belong to a library. All others can change
  only if the call is given the address of a function, because the library can call that. If a pointer leads into a
  variable of the library that the model does not name, the statement takes that one to stay the same, and says so.

A description can say more. ``ensures unchanged(variable(x), n)`` or ``ensures plain(errno, 4)`` narrows what the
contents may be, and the clause ``changes variables`` is for a library function that can call back in
another way, such as through a function pointer in a structure or one that was registered earlier.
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
    """

    changed: tuple[ModelVariable, ...] = ()
    own: tuple[ModelVariable, ...] = ()
    pointers: tuple[str, ...] = ()
    library: bool = False
    errno: bool = False
    reason: str | None = None
    others: bool = False

    @classmethod
    def of(cls, parameters: Iterable[tuple[str, str]], variables: Iterable[ModelVariable], code: Code | None = Code(),
           *, calls_back: bool = False, data: Iterable[str] = ()) -> Frame:
        """For a call with these parameters, each with its Lean type, in a model with these variables.

        ``calls_back`` stands for ``changes variables``. ``data`` are the parameters that are never the address of a
        function. Without ``code`` the call changes no variable at all.
        """
        if code is None:
            return cls()
        rows = [row for row in variables if not row.constant]
        if calls_back:
            return cls(tuple(rows), others=True)
        if code.library:
            own = tuple(row for row in rows if row.name not in code.outer and not in_library(row))
        else:
            own = tuple(row for row in rows if code.written is not None and row.name not in code.written)
        known = frozenset(data)
        return cls(tuple(row for row in rows if row not in own), own,
                   tuple(name for name, kind in parameters if kind == "Ptr" and name not in known) if code.library else (),
                   code.library, reason=code.reason, others=not code.library)

    def around(self, memory: str) -> str:
        """The memory ``memory``, as Lean text, with the contents of all of these as they are after the call."""
        errno = (ERRNO,) if self.errno else ()
        if self.others:
            memory = f"(variedBut' {memory} {AFTER} {_names((*(row.name for row in self.own), *errno))})"
        else:
            if self.pointers:
                memory = f"(calledBack' {memory} {AFTER} [{', '.join(self.pointers)}] {_names(errno)})"
            if self.changed:
                memory = f"(varied' {memory} {AFTER} {_listed(self.changed)})"
        return f"(errnoFrom' {memory} {AFTER})" if self.errno else memory

    @property
    def helpers(self) -> tuple[str, ...]:
        return (*(("variedBut'",) if self.others else (*(("calledBack'",) if self.pointers else ()),
                                                      *(("varied'",) if self.changed else ()))),
                *(("errnoFrom'",) if self.errno else ()))

    @property
    def words(self) -> str:
        """What may change without a condition, for a reader. Empty if nothing may."""
        rows = (f"every variable of the program that is not constant, also one that the statement does not name"
                f"{f', except {_called(self.own)},' if self.own else ','}" if self.others else
                f"the library's own {_called(self.changed)}" if self.changed else "")
        return " and ".join(filter(None, (rows, "errno" if self.errno or self.others else "")))

    def spared(self, name: str, ranges: bool) -> str | None:
        """What the statement takes the function ``name`` to leave alone, or why there is nothing it does.

        ``ranges`` says that the description lists memory it may change, which can be in a variable.
        """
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


def in_library(row: ModelVariable) -> bool:
    """Whether a variable is the library's own, so that the library can change it although the build defines it too."""
    return row.qualified_name.startswith(_LIBRARY) or _LIBRARY_SYMBOL.match(row.name) is not None


def _called(rows: Iterable[ModelVariable]) -> str:
    return ", ".join(row.qualified_name for row in rows)


def _names(rows: Iterable[str]) -> str:
    return "[" + ", ".join(f'"{row}"' for row in rows) + "]"


def _listed(rows: Sequence[ModelVariable]) -> str:
    return "[" + ", ".join(f'("{row.name}", {row.size})' for row in rows) + "]"
