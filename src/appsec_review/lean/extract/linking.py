"""Which compiled body a function name means in a finished program.

Several units can have a body for one name. The linker takes one of them for the whole program, also for
the callers in the units whose own body it drops. A strong definition wins over a weak one. Of the copies
of an inline function it may take any. Which bodies compete depends on what is linked together, so the
answer here is one for each program of the calling unit.
"""

from __future__ import annotations

from collections.abc import Mapping

from .llir import Module

Key = tuple[str, str]
#: For each unit, the programs that its object file can be part of, and whether it certainly is. An object
#: that a program takes from a static library may have been left out.
Programs = Mapping[str, Mapping[str, bool]]


class Linking:
    """The exported functions of a build, and which of them each unit reaches by name."""

    def __init__(self, modules: Mapping[str, Module], programs: Programs) -> None:
        self.modules = modules
        self.programs = programs
        self.exported: dict[str, list[Key]] = {}
        for unit in sorted(modules):
            m = modules[unit]
            for name in (*m.defines, *m.aliases):
                if m.linkage(name) != "internal" and (body := m.resolve(name)) in m.defines:
                    self.exported.setdefault(name, []).append((unit, body))
        self._found: dict[tuple[tuple[str, ...], str], tuple[Key, ...]] = {}
        self._together: dict[str, tuple[str, ...]] = {}

    def definitions(self, unit: str, symbol: str) -> tuple[Key, ...]:
        """The bodies that ``symbol`` can mean in ``unit``. More than one if programs or copies differ in it,
        or if the build does not tell which one was linked. None if no unit has a body, so it lies outside the
        build. If only other programs have one, that is given, see ``missing``."""
        m = self.modules[unit]
        if m.linkage(symbol) in ("internal", "strong") and (body := m.resolve(symbol)) in m.defines:
            return ((unit, body),)
        key = self._programs(unit), symbol
        if key not in self._found:
            rows = self.exported.get(symbol, [])
            found = [self._linked(program, symbol) or rows for program in key[0]] or [rows]
            self._found[key] = tuple(sorted({body for bodies in found for body in bodies}))
        return self._found[key]

    def missing(self, unit: str, symbol: str) -> bool:
        """Whether a program of ``unit`` has no body of ``symbol`` in its own units, but another program has one
        that is not a copy of an inline function. Where the first one gets it from is then not known."""
        rows = self.exported.get(symbol, [])
        return (any(self.modules[row[0]].linkage(symbol) != "copy" for row in rows)
                and not all(self._linked(program, symbol) for program in self._programs(unit)))

    def _programs(self, unit: str) -> tuple[str, ...]:
        if unit not in self._together:
            self._together[unit] = tuple(sorted(self.programs.get(unit, ())))
        return self._together[unit]

    def _linked(self, program: str, symbol: str) -> list[Key]:
        """The bodies that one program can have. A unit of which nothing is known can be in each."""
        present = [row for row in self.exported.get(symbol, ())
                   if not self.programs.get(row[0]) or program in self.programs[row[0]]]
        strong = [row for row in present if self.programs.get(row[0], {}).get(program)
                  and self.modules[row[0]].linkage(symbol) == "strong"]
        return strong if len(strong) == 1 else present
