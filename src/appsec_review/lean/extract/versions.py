"""Whether two compiled units of one file have the same code.

A build can compile a file for several programs. The commands then often differ only in what they include, and the
IR only in the numbers of its debug information. Such units count as one. What is compared here is everything that a
model, an inventory or a comparison takes from a unit. Anything else that differs counts as other code.
"""
from __future__ import annotations

import re
from functools import cached_property

from .inventory import DEBUG_CALL, IGNORED_METADATA, Places, UnitDigests
from .llir import IRSyntaxError, Module

_NUMBERED = re.compile(r"(?:!([A-Za-z][\w.]*) |\bmetadata )!(\d+)")
_GROUP = re.compile(r"(?<=[ )])#(\d+)\b")
#: Lines outside functions that only number or name something.
_UNSAID = re.compile(r"!|;|source_filename |attributes #|\s*$")
_TYPE_FIELDS = ("tag_", "tag", "name", "identifier", "size", "flags")


class UnitCode:
    """The code of one unit, without the numbers that its IR gives to debug information and attributes."""

    def __init__(self, text: str) -> None:
        self.text, self.m = text, Module(text)
        self._digests = UnitDigests(self.m)

    def _type(self, ref: object) -> list[object]:
        """A declared type and what it points to or renames. The parts of a class are compared as part of ``known``."""
        found: list[object] = []
        seen: set[int] = set()
        while isinstance(ref, int) and ref not in seen:
            seen.add(ref)
            node = self.m.di(ref) or {}
            found += [node.get(name) for name in _TYPE_FIELDS]
            ref = node.get("baseType")
        return found

    def _shown(self, line: str) -> str:
        """A line with what its numbers stand for.

        A statement that only describes a variable keeps the variable's name and type. Its line is that of the first
        declaration that the compiler saw, so it depends on the order of the headers.
        """
        describes = DEBUG_CALL.match(line)

        def metadata(found: re.Match[str]) -> str:
            kind, ref = found[1], int(found[2])
            if kind is None:
                node = self.m.di(ref) or {}
                return repr([*(node.get(name) for name in ("tag_", "name", "arg")), *self._type(node.get("type"))])
            if kind == "dbg":
                return "" if describes else f"!dbg {self.m.location(ref)}"
            return f"!{kind}" if kind in IGNORED_METADATA else f"!{kind} {self._digests._meta_text(ref)}"

        return _GROUP.sub(lambda found: "{" + self.m.attributes.get(int(found[1]), "") + "}", _NUMBERED.sub(metadata, line))

    @cached_property
    def functions(self) -> dict[str, object]:
        places = Places(self.m)
        return {name: (self._digests.function(name), places.of(name), [self._shown(line) for line in lines])
                for name, lines in self.m.defines.items()}

    @cached_property
    def outside(self) -> list[str]:
        """The lines that are in no function: types, variables, aliases, declarations and assembly."""
        rows, inside = [], False
        for line in self.text.split("\n"):
            if inside:
                inside = line != "}"
            elif line.startswith("define"):
                inside = True
            elif not _UNSAID.match(line):
                rows.append(self._shown(line))
        return rows if self.m.module_asm else sorted(rows)

    def same_as(self, other: UnitCode) -> bool:
        """Whether both units have the same code. IR that cannot be read is never the same."""
        try:
            return (self.m.defines.keys() == other.m.defines.keys() and self.outside == other.outside
                    and self.functions == other.functions and self._digests.known == other._digests.known)
        except (IRSyntaxError, IndexError, ValueError):
            return False


def same_code(one: str, other: str) -> bool:
    try:
        return UnitCode(one).same_as(UnitCode(other))
    except (IRSyntaxError, IndexError, ValueError):
        return False
