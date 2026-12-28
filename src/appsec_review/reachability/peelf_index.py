"""Reads what the converter in ``binary_index.py`` needs from a peelf-index export.

This is the only module that knows the tool's schema. It reads schema 2, in audit mode. That schema doesn't say for any call
through a pointer that the list of its targets is complete, or for any function that all its callers are known or that it isn't
in the binary, so nothing here does either.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
import json
from pathlib import Path
import re
import sqlite3
from typing import Any, NamedTuple

SCHEMA = 2
_FAMILIES = frozenset(("symbols", "lines", "inline", "transfers", "call", "indirect_call", "address_taken", "vtable", "vtable_slot",
                       "class_base", "function_type", "thunk"))
_TABLES = frozenset(("address_use", "call_candidate", "call_inline", "call_line", "call_signature", "call_site", "class_base",
                     "class_descriptor", "debug_signature", "definition", "instance", "line_span", "name",
                     "slot_record", "source", "thunk", "transfer", "transfer_body", "vtable"))
# Control Flow Guard calls these. They only jump to the target that was checked.
_GUARDS = ("_guard_dispatch_icall_nop", "_guard_xfg_dispatch_icall_nop", "_guard_check_icall_nop")
_STACK = frozenset(("rsp", "rbp"))
_NOTHING: frozenset[int] = frozenset()

DIRECT = "direct call or jump in the machine code"
VIRTUAL = "slot at this offset in the vtables of the object's class and its derived classes"
STORED = "value that the pointer's memory has in the file"
SIGNATURE = "address-taken functions with the signature of the call"
NO_TARGET = "no target found"


class Symbol(NamedTuple):
    """A function of the debug data. ``linkage`` and ``column`` are empty and 0 if they aren't known."""

    name: str
    path: str = ""
    line: int = 0
    linkage: str = ""
    column: int = 0


class Code(NamedTuple):
    """The code at one address: its functions, as numbers in ``symbols``, and all their linkage names.

    Only code with one function and at most one linkage name is surely not shared: the linker can fold equal functions.
    """

    symbols: tuple[int, ...]
    linkage: tuple[str, ...]


class Result(NamedTuple):
    """Addresses that a call may go to, found with one method. ``proven``: it does go there."""

    targets: frozenset[int]
    basis: str
    proven: bool = False


class Site(NamedTuple):
    """A call. ``kind`` is direct, import or indirect. ``owners``: the innermost functions around it, one if code isn't shared.

    ``complete``: the results have every target. ``around``: for a call in inlined code, the functions that the machine code
    belongs to. None if those are the owners.
    """

    kind: str
    lines: tuple[tuple[str, int], ...]
    owners: tuple[int, ...]
    results: tuple[Result, ...] = ()
    complete: bool = False
    address: int = 0
    around: tuple[int, ...] | None = None


class Callers(NamedTuple):
    """Everything that refers to the function at ``address``. ``inlined_at`` is None if copies of it aren't known."""

    address: int
    references: tuple[int, ...]
    inlined_at: tuple[int, ...] | None
    without_owner: int
    image_gaps: int
    basis: str


class Absent(NamedTuple):
    """A function that provably has no code in the binary, as a number in ``symbols``. Other code can still refer to it."""

    symbol: int
    references: tuple[int, ...]
    inlined_at: tuple[int, ...] | None
    without_owner: int
    image_gaps: int
    basis: str


class PeelfIndex:
    """One export folder, open for reading."""

    tool = "peelf-index"

    def __init__(self, folder: Path | str) -> None:
        folder = Path(folder)
        manifest = json.loads((folder / "manifest.json").read_text(encoding="utf-8"))
        problem = _problem(manifest)
        if problem:
            raise ValueError(f"{folder}: {problem}")
        image = manifest["inputs"][0]
        self.tool_version = f"{manifest['version']} schema {SCHEMA} commit {manifest['commit']}"
        self.binary: str = image["id"]
        self.binary_sha256: str = image["sha256"].lower()
        self.symbols_sha256: str | None = (image.get("debug_sha256") or "").lower() or None
        path = folder / "index.sqlite"
        if not path.is_file():
            raise ValueError(f"{folder} has no index.sqlite")
        self._db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
        try:
            present = {name for name, in self._db.execute("SELECT name FROM sqlite_schema")}
            if missing := _TABLES - present:
                raise ValueError(f"{path} has no table {sorted(missing)[0]}")
            images = self._db.execute("SELECT count(DISTINCT image_id) FROM call_site").fetchone()[0]
            if images > 1:
                raise ValueError(f"{path} is about {images} binaries: export each one alone")
            self._load()
        except sqlite3.DatabaseError as problem:
            self._db.close()
            raise ValueError(f"SQLite {sqlite3.sqlite_version} can't read {path}: {problem}") from problem
        except BaseException:
            self._db.close()
            raise

    def __enter__(self) -> PeelfIndex:
        return self

    def __exit__(self, *_: object) -> None:
        self._db.close()

    # -- functions --------------------------------------------------------------------------------------
    def _load(self) -> None:
        self.symbols: list[Symbol] = []
        self.code: dict[int, Code] = {}
        self._thunks = {int(start, 16): (int(target, 16), kind) for start, target, kind in self._db.execute(
            "SELECT start,target,kind FROM thunk WHERE target IS NOT NULL")}
        linkage: dict[int, set[str]] = defaultdict(set)
        for start, name in self._db.execute("SELECT i.start,n.spelling FROM instance i JOIN name n USING(definition_id) "
                                            "WHERE i.kind='public' AND n.kind='linkage'"):
            linkage[self._entry(int(start, 16), "incremental")].add(name)
        at: dict[int, set[tuple[str, str, int, int]]] = defaultdict(set)
        bodies: dict[str, set[int]] = defaultdict(set)
        for start, body, *place in self._db.execute(self._instances("i.start,i.body_id", "i.kind='standalone'")):
            at[int(start, 16)].add(_place(*place))
            if body:
                bodies[body].add(int(start, 16))
        numbers: dict[Symbol, int] = {}

        def number(symbol: Symbol) -> int:
            found = numbers.setdefault(symbol, len(self.symbols))
            if found == len(self.symbols):
                self.symbols.append(symbol)
            return found

        for start in sorted(at.keys() | linkage.keys()):
            names, own = sorted(linkage.get(start, ())), sorted(at.get(start, ()))
            only = names[0] if len(names) == 1 and len(own) == 1 else ""
            self.code[start] = Code(tuple(number(Symbol(*place[:3], only, place[3])) for place in own), tuple(names))
        self._bodies = {body: tuple(sorted({symbol for start in starts for symbol in self.code[start].symbols}))
                        for body, starts in bodies.items()}
        self._inlined = {}
        for definition, *place in self._db.execute(self._instances("DISTINCT i.definition_id", "i.kind='inline'")):
            name, path, line, column = _place(*place)
            self._inlined[definition] = number(Symbol(name, path, line, "", column))

    @staticmethod
    def _instances(columns: str, where: str) -> str:
        return (f"SELECT {columns},(SELECT min(spelling) FROM name n WHERE n.definition_id=d.id AND n.kind='original'),s.path,d.line,d.col "  # noqa: S608
                f"FROM instance i JOIN definition d ON d.id=i.definition_id LEFT JOIN source s ON s.id=d.source_id WHERE {where}")

    def _entry(self, address: int, only: str = "") -> int:
        """The function behind the stubs at an address."""
        seen = set()
        while address not in seen and (found := self._thunks.get(address)) and only in ("", found[1]):
            seen.add(address)
            address = found[0]
        return address

    # -- calls ------------------------------------------------------------------------------------------
    def sites(self) -> Iterator[Site]:
        candidates, signatures = self._candidates(), self._signatures()
        lines = self._beside("SELECT c.site,s.path,l.line FROM call_line c JOIN line_span l ON l.id=c.line_id "
                             "JOIN source s ON s.id=l.source_id WHERE l.line>0 ORDER BY c.image_id,c.site")
        inlined = self._beside("SELECT c.site,i.definition_id FROM call_inline c JOIN instance i ON i.id=c.instance_id "
                               "ORDER BY c.image_id,c.site")
        bodies = self._beside("SELECT site,body_id FROM transfer_body WHERE role='caller' ORDER BY image_id,site")
        for site, kind, target, resolution, base in self._db.execute(
                "SELECT c.site,c.kind,c.target,c.resolution,t.base_register FROM call_site c JOIN transfer t USING(image_id,site) "
                "ORDER BY c.image_id,c.site"):
            places = tuple(sorted(set(lines(site))))
            inner = tuple(sorted({self._inlined[definition] for definition, in inlined(site)}))
            body = tuple(sorted({symbol for name, in bodies(site) for symbol in self._bodies.get(name, ())}))
            owners, where = inner or body, (int(site, 16), body if inner else None)
            if resolution == "import_slot":
                yield Site("import", places, owners, (), False, *where)
            elif target is not None:
                if not owners and self._thunks.get(where[0], (0, ""))[1] == "incremental":
                    continue        # The jump of a linker stub. Calls to the stub count as calls to the function behind it.
                yield Site("direct", places, owners, (Result(frozenset((self._entry(int(target, 16)),)), DIRECT, True),), True, *where)
            elif kind == "direct":
                yield Site("direct", places, owners, (), False, *where)
            else:
                results = [result for result in (*candidates(site, base), signatures(site)) if result.targets]
                yield Site("indirect", places, owners, tuple(results) or (Result(_NOTHING, NO_TARGET),), False, *where)

    def closed_callers(self) -> Iterable[Callers]:
        """Functions whose callers are all known: none in this schema."""
        return ()

    def absent(self) -> Iterable[Absent]:
        """Functions that provably aren't in the binary: none in this schema. That no body was found is no proof."""
        return ()

    def _beside(self, query: str) -> Callable[[str], list[tuple[Any, ...]]]:
        """The rows of one call after the other, from a query in the order of the calls."""
        cursor = self._db.execute(query)
        waiting = cursor.fetchone()

        def rows(site: str) -> list[tuple[Any, ...]]:
            nonlocal waiting
            found = []
            while waiting is not None and waiting[0] <= site:
                if waiting[0] == site:
                    found.append(waiting[1:])
                waiting = cursor.fetchone()
            return found

        return rows

    def _candidates(self) -> Callable[[str, str | None], tuple[Result, Result]]:
        """The tool's own candidates, without those that can't be right.

        A call through a stack slot isn't a virtual call: the tool took the slot's offset for one in a vtable. And a table
        only fits if it belongs to the object's class, or to a derived class at the place where that has the object's class.
        """
        classes: dict[str, set[str]] = defaultdict(set)
        for descriptor, raw in self._db.execute("SELECT descriptor,raw_name FROM class_descriptor"):
            if name := class_name(raw or ""):
                classes[name].add(descriptor)
        offsets: dict[tuple[str, str], set[int | None]] = defaultdict(set)
        for derived, base, offset, virtual in self._db.execute("SELECT class_rva,base_rva,object_offset,virtual FROM class_base"):
            offsets[derived, base].add(None if virtual else offset)
        tables = {evidence: (owner, offset) for evidence, owner, offset in self._db.execute(
            "SELECT s.evidence_id,v.class_rva,v.object_offset FROM slot_record s JOIN vtable v USING(image_id,address_point)")}
        guards = {self._entry(int(start, 16)) for start, in self._db.execute(
            f"SELECT i.start FROM name n JOIN instance i USING(definition_id) WHERE n.spelling IN ({','.join('?' * len(_GUARDS))})",  # noqa: S608
            _GUARDS)}
        found = self._beside("SELECT site,target,kind,evidence_id FROM call_candidate WHERE target IS NOT NULL ORDER BY image_id,site")
        types = self._beside("SELECT c.site,s.class_name FROM call_signature c JOIN debug_signature s USING(evidence_id) "
                             "WHERE s.member ORDER BY c.image_id,c.site")

        def fits(evidence: str, objects: set[str]) -> bool:
            table = tables.get(evidence)
            if table is None:
                return False
            owner, offset = table
            return any(offset == 0 if owner == wanted else bool({None, offset} & offsets.get((owner, wanted), set()))
                       for wanted in objects)

        def candidates(site: str, base: str | None) -> tuple[Result, Result]:
            objects = {descriptor for name, in types(site) for descriptor in classes.get(_spelling(name), ())}
            virtual, stored = set(), set()
            for target, kind, evidence in found(site):
                address = self._entry(int(target, 16))
                if address in guards:
                    continue
                if kind == "virtual_slot":
                    if base not in _STACK and fits(evidence, objects):
                        virtual.add(address)
                elif kind in ("data_slot", "relocation"):
                    stored.add(address)
            return Result(frozenset(virtual), VIRTUAL), Result(frozenset(stored), STORED)

        return candidates

    def _signatures(self) -> Callable[[str], Result]:
        """For a call through a plain pointer, all functions of its type whose address is used anywhere in the file."""
        taken = {self._entry(int(target, 16)) for target, in self._db.execute(
            "SELECT DISTINCT target FROM address_use WHERE kind<>'exception_table' AND target IS NOT NULL")}
        same: dict[tuple[Any, ...], set[int]] = defaultdict(set)
        for start, *signature in self._db.execute(
                "SELECT i.start,s.return_type,s.parameters,s.variadic FROM debug_signature s JOIN instance i ON i.id=s.instance_id "
                "WHERE s.kind='function' AND NOT s.member AND i.kind='standalone'"):
            if int(start, 16) in taken:
                same[tuple(signature)].add(int(start, 16))
        groups = {signature: frozenset(starts) for signature, starts in same.items()}
        types = self._beside("SELECT c.site,s.return_type,s.parameters,s.variadic FROM call_signature c "
                             "JOIN debug_signature s USING(evidence_id) WHERE NOT s.member ORDER BY c.image_id,c.site")

        def signatures(site: str) -> Result:
            found = [groups.get(signature, _NOTHING) for signature in set(types(site))]
            return Result(found[0] if len(found) == 1 else _NOTHING.union(*found), SIGNATURE)

        return signatures


def _problem(manifest: Any) -> str:
    """Why this export can't be used, or nothing."""
    if type(manifest) is not dict or manifest.get("schema_version") != SCHEMA:
        found = manifest.get("schema_version") if type(manifest) is dict else None
        return f"the export has schema {found} and this version reads {SCHEMA}"
    if manifest.get("mode") != "audit":
        return f"the export was made in mode {manifest.get('mode')} and has to be made in mode audit"
    if missing := _FAMILIES - set(manifest.get("families") or ()):
        return f"the export has no {sorted(missing)[0]}"
    if not manifest.get("finished"):
        return "the export didn't finish"
    if len(manifest.get("inputs") or ()) != 1:
        return "the export must be about one binary"
    return ""


def _place(name: str | None, path: str | None, line: int | None, column: int | None) -> tuple[str, str, int, int]:
    return name or "", path or "", (line or 0) if path else 0, (column or 0) if path else 0


def _spelling(name: str | None) -> str:
    return re.sub(r"\b(class|struct|union|enum)\s+|\s+", "", name or "")


def class_name(raw: str) -> str:
    """``N::A`` for the type descriptor name ``.?AUA@N@@``. Empty for a name with template arguments or without a name."""
    match = re.fullmatch(r"\.\?A[UVT](\w+(?:@\w+)*)@@", raw)
    return "::".join(reversed(match[1].split("@"))) if match and not re.search(r"(^|@)\d", match[1]) else ""
