"""Find each function of the target in the files the build produced.

A function is matched by its linkage name in a file known by its hash. A name that is not unique by
itself, such as ``main``, a C function or a static function, also needs a place in the source: from
the debug information, or from the build record that says which object file the name came from. If
that is missing, the answer is ``unclear``. That a symbol exists never means that a Lean model
matches the code behind it.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
import re
from typing import Any

from appsec_review.debug_symbols.filtering import is_third_party_path
from appsec_review.lean.determination.identity import source_of_unit, symbol_key

from .binaries import Binary, BinaryEvidence, CLONE, DebugFunction

IN_BINARY, INLINED, UNCLEAR, IN_NONE, NOT_CHECKED = (
    "in_binary", "inlined_only", "unclear", "in_no_binary", "not_checked")
#: Reasons that rule a file out. Every other reason leaves it open.
RULED_OUT = frozenset({"not_there", "not_linked", "another_version_is_there"})
_STRUCTOR = re.compile(r"(?:C[123]|D[012])(?=E)")


@dataclass(frozen=True, slots=True)
class Wanted:
    """One function to look for. ``unit`` is set when its linkage name alone names several."""

    name: str
    unit: str | None
    qualified_name: str
    path: str | None
    start: int | None
    end: int | None

    @property
    def key(self) -> str:
        return symbol_key(self.name, self.unit)

    @property
    def compiled_file(self) -> str | None:
        """The source file of ``unit``. Binaries do not tell several versions of a file apart."""
        return self.unit and source_of_unit(self.unit)

    @property
    def mangled(self) -> bool:
        return self.name.startswith(("_Z", "__Z", "?"))

    @property
    def third_party(self) -> bool:
        return bool(self.path) and is_third_party_path(str(self.path))


@dataclass
class Found:
    """What was found of one function in one file."""

    binary: Binary
    status: str
    reason: str | None = None
    #: ``debug_information``, ``build_record``, ``disagrees`` or ``none``.
    source_check: str = "none"
    addresses: tuple[int, ...] = ()
    ranges: tuple[tuple[int, int], ...] = ()
    callers: tuple[tuple[str, int], ...] = ()
    variants: tuple[str, ...] = ()
    debug: tuple[DebugFunction, ...] = ()


@dataclass
class Placement:
    wanted: Wanted
    status: str
    found: list[Found] = field(default_factory=list)
    #: Why nothing was found in each of the other files, by the file's hash.
    elsewhere: dict[str, str] = field(default_factory=dict)
    #: The object files that define the function, before linking keeps one of them.
    compiled: list[Binary] = field(default_factory=list)


def other_structors(name: str) -> tuple[str, ...]:
    """The other forms of a constructor or destructor. An optimising compiler merges some of them."""
    found = list(_STRUCTOR.finditer(name)) if name.startswith("_Z") else []
    if not found:
        return ()
    last = found[-1]
    return tuple(name[:last.start()] + last[0][0] + digit + name[last.end():]
                 for digit in ("123" if last[0][0] == "C" else "012") if digit != last[0][1])


def symbol_names(wanted: Iterable[Wanted]) -> frozenset[str]:
    return frozenset(name for row in wanted for name in (row.name, *other_structors(row.name)))


class Matcher:
    def __init__(self, evidence: BinaryEvidence) -> None:
        self.evidence = evidence
        self._variants: dict[str, dict[str, list[str]]] = {
            row.sha256: _compiler_copies(row) for row in evidence.binaries.values()}
        self._linked: dict[str, set[str]] = defaultdict(set)
        for row in evidence.role("object"):
            for image in evidence.images_of(row):
                self._linked[image].add(row.unit or "(unknown)")

    def place(self, wanted: Wanted) -> Placement:
        rows, elsewhere = [], {}
        for image in self.evidence.images:
            found = self._in_image(wanted, image)
            if found.status == IN_NONE or not (found.addresses or found.ranges or found.callers or found.variants
                                               or found.debug):
                elsewhere[image.sha256] = found.reason or "not_there"
            else:
                rows.append(found)
        states = {row.status for row in rows}
        if set(elsewhere.values()) - RULED_OUT:
            states.add(UNCLEAR)
        status = next((state for state in (IN_BINARY, INLINED, UNCLEAR) if state in states),
                      IN_NONE if self.evidence.images else NOT_CHECKED)
        compiled = [row for row in self.evidence.compiled(wanted.name) if wanted.compiled_file in (None, row.unit)]
        return Placement(wanted, status, rows, elsewhere, compiled)

    def _same(self, wanted: Wanted, row: DebugFunction) -> bool | None:
        """Whether the debug information describes this very function. ``None`` means it does not say."""
        if wanted.unit is not None:
            return None if row.unit is None else row.unit == wanted.compiled_file
        if wanted.mangled:
            return True
        return None if row.path is None else row.path == wanted.path

    def _built_from(self, wanted: Wanted, image: Binary) -> bool | None:
        """Whether the only linked object file that defines the name was compiled from this function's file."""
        origins = [row for row in self.evidence.compiled(wanted.name) if image.sha256 in self.evidence.images_of(row)]
        if len(origins) != 1 or origins[0].unit is None:
            return None
        return origins[0].unit == (wanted.compiled_file or wanted.path)

    def _in_image(self, wanted: Wanted, image: Binary) -> Found:
        symbols = image.symbols.get(wanted.name, [])
        rows = [(self._same(wanted, row), row) for row in image.functions.get(wanted.name, ())]
        mine = tuple(row for same, row in rows if same)
        code = tuple(row for row in mine if row.ranges)
        found = Found(image, IN_BINARY, debug=code or mine)
        found.ranges = tuple(sorted({item for row in code for item in row.ranges}))
        found.callers = tuple(sorted(Counter(caller for row in mine for caller, _ranges in row.inlined).items()))
        found.addresses = tuple(sorted({address for _type, address in symbols}))
        found.variants = tuple(self._variants[image.sha256].get(wanted.name, ()))
        if code:
            return self._with_code(wanted, found, code)
        if symbols:
            built = self._built_from(wanted, image)
            if built and len(found.addresses) == 1:
                found.source_check = "build_record"
                return found
            if wanted.mangled and wanted.unit is None and any(kind.isupper() for kind, _address in symbols):
                return found
            if wanted.unit is not None and (built is False or any(same is False and row.ranges for same, row in rows)):
                return self._inlining(wanted, image, mine, "another_version_is_there")
            found.status = UNCLEAR
            found.reason = "several_functions_with_this_name" if wanted.unit is not None else "only_a_plain_name_matches"
            return found
        if found.callers:
            found.status = INLINED
            return found
        return self._without_code(wanted, image, found, mine, [row for same, row in rows if same is None])

    def _with_code(self, wanted: Wanted, found: Found, code: tuple[DebugFunction, ...]) -> Found:
        starts = {start for start, _end in found.ranges}
        if found.addresses:
            # Another function of the same name keeps its own row.
            found.addresses = tuple(row for row in found.addresses if row in starts) or found.addresses
        paths = {row.path for row in code if row.path is not None}
        if not paths:
            return found
        if wanted.path is None or wanted.path in paths:
            found.source_check = "debug_information"
        else:
            found.status, found.reason, found.source_check = UNCLEAR, "source_disagrees", "disagrees"
        return found

    def _without_code(self, wanted: Wanted, image: Binary, found: Found, mine: tuple[DebugFunction, ...],
                      unknown: list[DebugFunction]) -> Found:
        if found.variants and wanted.unit is None and wanted.mangled:
            found.reason = "only_a_copy_the_compiler_changed"
            return found
        found.status = UNCLEAR
        others = [name for name in other_structors(wanted.name) if image.symbols.get(name)]
        if others:
            found.reason, found.variants = "another_form_of_this_constructor_or_destructor_is_there", tuple(others)
            return found
        if found.variants or any(row.ranges or row.inlined for row in unknown):
            found.reason = "source_not_verified"
            found.debug = tuple(row for row in unknown if row.ranges or row.inlined)
            return found
        if image.symbol_table != "complete":
            return Found(image, UNCLEAR, "no_complete_symbol_table")
        if not mine and self._not_linked(wanted, image):
            return Found(image, IN_NONE, "not_linked")
        return self._inlining(wanted, image, mine, None)

    def _inlining(self, wanted: Wanted, image: Binary, mine: tuple[DebugFunction, ...], absent: str | None) -> Found:
        """The symbol table has no code of this function. Say whether an inlined copy can be ruled out."""
        if mine:
            # Copies inlined into library code are not indexed, so this may be one of those.
            return Found(image, UNCLEAR, "named_in_debug_information_without_an_address", debug=mine)
        if wanted.third_party:
            return Found(image, UNCLEAR, "inlining_of_third_party_code_is_not_indexed")
        if image.debug != "usable":
            return Found(image, UNCLEAR, "no_complete_debug_information")
        return Found(image, IN_NONE, absent)

    def _not_linked(self, wanted: Wanted, image: Binary) -> bool:
        """The build record names every object file of this program, and none was compiled from this file."""
        linked = self._linked.get(image.sha256, set())
        header = wanted.path is None or wanted.path.endswith((".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp", ".tpp"))
        unit = wanted.compiled_file or (None if header else wanted.path)
        return bool(linked) and "(unknown)" not in linked and unit is not None and unit not in linked


def _compiler_copies(binary: Binary) -> dict[str, list[str]]:
    rows: dict[str, list[str]] = defaultdict(list)
    for name in sorted(binary.symbols):
        base = CLONE.sub("", name)
        while base != name:
            rows[base].append(name)
            name, base = base, CLONE.sub("", base)
    return rows


def unlisted(evidence: BinaryEvidence, names: frozenset[str], places: frozenset[tuple[str, str]],
             ) -> tuple[dict[tuple[str, str], list[tuple[Binary, DebugFunction]]], int]:
    """Functions of the target in a program that the inventory does not list, and how many have no known source.

    ``names`` holds every linkage name of the inventory, ``places`` every name with its file.
    """
    rows: dict[tuple[str, str], list[tuple[Binary, DebugFunction]]] = defaultdict(list)
    unknown: set[str] = set()
    for image in evidence.images:
        for name, functions in image.functions.items():
            for row in functions:
                if not (row.ranges or row.inlined):
                    continue
                if row.mangled and name in names or row.path is not None and (name, row.path) in places:
                    continue
                if row.path is None:
                    unknown.add(name)
                else:
                    rows[name, row.path].append((image, row))
    return dict(rows), len(unknown)
