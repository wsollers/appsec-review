"""What a described call may change in memory although its description does not mention it.

A program's variables and ``errno`` are in memory all the time, and a call can change them without being
given a pointer. A description that is silent about them must not prove that they stay the same. So
this file says for each call which of them may have any contents afterwards:

* ``errno``, after every call.
* Behind a function of the project, or one of which nothing is known, every variable that is not constant.
* Behind a function of an installed library, the variables that belong to a library. The project's own
  variables can change only if the call is given the address of a function, because the library can call that.

A description can say more. ``ensures unchanged(variable(x), n)`` or ``ensures plain(errno, 4)`` narrows what the
contents may be, and the clause ``changes variables`` is for a library function that can call back in
another way, such as through a function pointer in a structure or one that was registered earlier.
"""
from __future__ import annotations

from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING

from .expressions import AFTER

if TYPE_CHECKING:
    from .model import ModelVariable

_LIBRARY = ("std::", "__gnu_cxx::", "__cxxabiv1::")


@dataclass(frozen=True, slots=True)
class Frame:
    """``changed`` may have any contents after the call. ``own`` can change only through one of ``pointers``.

    ``library`` says that ``changed`` are only those of an installed library.
    """

    changed: tuple[ModelVariable, ...] = ()
    own: tuple[ModelVariable, ...] = ()
    pointers: tuple[str, ...] = ()
    library: bool = False
    errno: bool = False

    @classmethod
    def of(cls, parameters: Iterable[tuple[str, str]], variables: Iterable[ModelVariable], *, library: bool = False,
           outer: Iterable[str] = (), calls_back: bool = False) -> Frame:
        """For a call with these parameters, each with its Lean type, in a model with these variables.

        ``library`` says that only code of an installed library is behind the call. ``outer`` names the
        variables that no code of the build defines, and ``calls_back`` stands for ``changes variables``.
        """
        rows, names = [row for row in variables if not row.constant], {*outer}
        library = library and not calls_back
        own = tuple(row for row in rows if library and row.name not in names and not _in_library(row))
        return cls(tuple(row for row in rows if row not in own), own,
                   tuple(name for name, kind in parameters if kind == "Ptr") if own else (), library)

    def around(self, memory: str) -> str:
        """The memory ``memory``, as Lean text, with the contents of all of these as they are after the call."""
        called = f"if function' [{', '.join(self.pointers)}] then {_listed(self.own)} else []" if self.pointers else ""
        rows = " ++ ".join(filter(None, (_listed(self.changed) if self.changed else "", called and f"({called})")))
        if rows:
            memory = f"(varied' {memory} {AFTER} {f'({rows})' if called else rows})"
        return f"(errnoFrom' {memory} {AFTER})" if self.errno else memory

    @property
    def helpers(self) -> tuple[str, ...]:
        return (*(("varied'",) if self.changed or self.pointers else ()), *(("function'",) if self.pointers else ()),
                *(("errnoFrom'",) if self.errno else ()))

    @property
    def words(self) -> str:
        """What may change without a condition, for a reader. Empty if nothing may."""
        rows = ("every variable of the program that is not constant" if not self.library else
                f"the library's own {', '.join(row.qualified_name for row in self.changed)}") if self.changed else ""
        return " and ".join(filter(None, (rows, "errno" if self.errno else "")))

    def spared(self, name: str, ranges: bool) -> str | None:
        """What the statement takes the library function ``name`` to leave alone.

        ``ranges`` says that the description lists memory it may change, which can be in a variable.
        """
        if not self.own:
            return None
        unless = (f", unless {' or '.join(self.pointers)} is the address of a function, which {name} may call"
                  if self.pointers else "")
        return (f"{name} belongs to an installed library. So the statement takes it that {name} does not change the "
                f"program's own variables{', except in the ranges above' if ranges else ''}{unless}. If it can change them in "
                "another way, its description needs the clause 'changes variables'. It can if it calls back into the program "
                "through a pointer in a structure or one registered earlier, or if it still has a pointer into a variable from "
                "an earlier call or gets one inside a structure.")


def _in_library(row: ModelVariable) -> bool:
    return row.qualified_name.removeprefix("guard variable for ").startswith(_LIBRARY)


def _listed(rows: Sequence[ModelVariable]) -> str:
    return "[" + ", ".join(f'("{row.name}", {row.size})' for row in rows) + "]"
