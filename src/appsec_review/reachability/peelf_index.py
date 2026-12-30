"""Reads what the converter in ``binary_index.py`` needs from a peelf-index export.

This is the only module that knows the tool's schema. It reads schema 3, in audit mode. The tool says for some calls through a
pointer that it knows all their targets, but only under assumptions, and in schema 3 nearly every export has gaps. So nothing
here says that such a call is complete, that all callers of a function are known, or that a function isn't in the binary.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Collection, Iterable, Iterator
from functools import lru_cache
import json
from pathlib import Path
import sqlite3
from typing import Any, NamedTuple

SCHEMA = 3
_FAMILIES = frozenset(("symbols", "lines", "inline", "transfers", "call", "indirect_call", "address_taken", "vtable", "vtable_slot",
                       "class_base", "function_type", "thunk"))
_TABLES = frozenset(("address_use", "body_range", "call_inline", "call_line", "call_signature", "call_site", "candidate_record",
                     "debug_signature", "definition", "external_candidate", "gap", "image", "import_slot", "instance", "line_span", "name",
                     "source", "thunk", "transfer", "transfer_body", "virtual_import", "virtual_option", "virtual_set", "virtual_source",
                     "virtual_unresolved"))
# Schema 3 got these later, without another number. Without them, a call can have one wrong target that nothing marks.
_NEWER = (("debug_signature", "receiver_adjustment"), ("virtual_set", "adjustment"))
# Control Flow Guard calls these. They only jump to the target that was checked.
_GUARDS = ("_guard_dispatch_icall_nop", "_guard_xfg_dispatch_icall_nop", "_guard_check_icall_nop")
_NOTHING: frozenset[int] = frozenset()

# How a call instruction gets its target: from the instruction, or from a register or memory.
_FIXED = frozenset(("direct_call", "tail_candidate"))
_POINTER = frozenset(("indirect_call", "indirect_tail_candidate"))
# Jumps that the index doesn't call calls. They can leave the function all the same: see _jumps().
# The index says that an intra_body_jump stays in one stretch of code, but several functions can have a part of that.
_JUMPS = frozenset(("conditional_jump", "unknown_jump", "dispatch", "unknown", "intra_body_jump"))
_RETURN = "return"
# The machine code has the target's address. The other proofs show that a list is complete, under assumptions.
_EXACT = frozenset(("direct_operand", "address_operand", "thunk_chain", "import_binding"))
_CLOSED = frozenset(("address_selection", "constant_lookup", "readonly_table", "receiver_tables"))
# Why the index leaves a call open, and why a virtual call may have more targets. Any other text counts as "unknown".
_REASONS = frozenset((
    "address_path_incomplete", "ambiguous_import", "ambiguous_target_body", "field_writes_incomplete", "global_writes_incomplete",
    "import_binding_not_unique_or_unverified", "import_provider_not_identified", "incoming_paths_incomplete",
    "local_writes_incomplete", "memory_writes_incomplete", "missing_target_evidence", "operand_value_not_identified",
    "parameter_inputs_incomplete", "receiver_set_incomplete", "receiver_slot_not_resolved", "receiver_table_not_identified",
    "receiver_table_not_recorded", "receiver_type_link_unavailable", "return_value_not_proven", "selection_paths_incomplete",
    "table_writes_incomplete", "target_body_not_identified", "thunk_target_not_identified", "unsupported_target_proof"))
_LACKS = frozenset(("ambiguous_import", "class_table_not_recorded", "slot_not_recorded", "slot_target_not_recorded",
                    "subobject_not_identified", "table_not_decoded", "target_body_not_identified", "thunk_conflict",
                    "thunk_target_not_identified"))

DIRECT = "direct call or jump in the machine code"
ADDRESS = "address that the machine code loads for this call"
SINGLE = "address that the index gives for this call; there may be others"
VIRTUAL = "slot at this offset in the vtables of the object's class and its derived classes"
VIRTUAL_LACKING = VIRTUAL + "; the index lacks some of these tables or slots"
STORED = "value that the pointer's memory has in the file"
FOLLOWED = "value that reaches the call on one of the paths that the index followed"
WRITER = "value that some code stores in this field of an object of the class"
UNKNOWN_KIND = "candidate of a kind that this version doesn't know"
SIGNATURE = "address-taken functions with the signature of the call"
NO_TARGET = "no target found"
JUMP_START = "jump to the start of another function"
JUMP_INTO = "jump into the middle of another function"
# Why a jump is an open call.
JUMP_NAMELESS = "jump to code whose function the index doesn't name"
JUMP_IMPORT = "jump to an imported function that the index doesn't name"
JUMP_OUTSIDE = "jump to an address outside all code that the index knows"
JUMP_UNKNOWN = "jump whose target the index doesn't know"
JUMP_REGISTER = "jump through a register or a table, which the index doesn't show to stay in its function"
JUMP_UNREAD = "instruction that the index couldn't read, which may be a jump"
_BASES = {"data_slot": STORED, "relocation": STORED, "field_writer": WRITER, **dict.fromkeys((
    "callback", "dynamic_lookup", "field", "frame", "global", "import", "parameter", "pointee", "result_field", "return_value",
    "selection", "table"), FOLLOWED)}


class Symbol(NamedTuple):
    """A function of the debug data. ``linkage`` and ``column`` are empty and 0 if they aren't known."""

    name: str
    path: str = ""
    line: int = 0
    linkage: str = ""
    column: int = 0


class Code(NamedTuple):
    """The code at one address: its functions, as numbers in ``symbols``, and all their linkage names.

    An imported function has no address here, so it has a negative number instead, and only the name that the import has.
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
    """A call. ``kind`` is direct, import, indirect or jump. An import without results has no name.

    A jump has one result: possible targets, or none and why that is an open call.
    A direct call to code that several functions share has such a jump beside it, for the others.

    ``owners``: the innermost functions around it, one if code isn't shared.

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
        self._complete = manifest.get("complete") is True
        path = folder / "index.sqlite"
        if not path.is_file():
            parts = ", only parts of one: merge them with peelf-index first" if any(folder.glob("shard-*.sqlite")) else ""
            raise ValueError(f"{folder} has no index.sqlite{parts}")
        self._db = sqlite3.connect(f"{path.resolve().as_uri()}?mode=ro", uri=True)
        try:
            if problem := self._mismatch(image, manifest["gaps"]):
                raise ValueError(f"{path}: {problem}")
            self._load()
        except sqlite3.DatabaseError as problem:
            self._db.close()
            raise ValueError(f"SQLite {sqlite3.sqlite_version} can't read {path}: {problem}") from problem
        except BaseException:
            self._db.close()
            raise

    def _mismatch(self, image: dict[str, Any], gaps: int) -> str:
        """Why this index can't be used, or nothing."""
        def one(query: str, *values: Any) -> Any:
            return (self._db.execute(query, values).fetchone() or (None,))[0]

        if (found := one("PRAGMA user_version")) != SCHEMA:
            return f"the index has schema {found} and this version reads {SCHEMA}"
        for table, column in _NEWER:
            if not one("SELECT count(*) FROM pragma_table_info(?) WHERE name=?", table, column):
                return (f"it has no {table}.{column}, so it's from an early build of schema {SCHEMA}. That can give a call one wrong "
                        "target and not say so. Export the binary again with a newer peelf-index")
        present = {name for name, in self._db.execute("SELECT name FROM sqlite_schema")}
        if missing := _TABLES - present:
            return f"it has no table {sorted(missing)[0]}"
        images = self._db.execute("SELECT id,sha256 FROM image LIMIT 2").fetchall()
        if len(images) > 1:
            return "it's about several binaries: export each one alone"
        if [(name, (sha256 or "").lower()) for name, sha256 in images] != [(self.binary, self.binary_sha256)]:
            return "it's about another binary than its manifest"
        if one("SELECT 1 FROM call_site WHERE image_id IS NOT ? LIMIT 1", self.binary):
            return "it has calls of another binary"
        if (found := one("SELECT count(*) FROM gap")) != gaps:
            return f"it has {found} gaps and its manifest {gaps}"
        # The place of the object is a part of the key: sets that only differ there have different targets.
        for columns in ("set_id", "image_id,identity,byte_offset,adjustment,enclosing"):
            if (found := one(f"SELECT min(set_id) FROM virtual_set WHERE adjustment IS NOT NULL GROUP BY {columns} "  # noqa: S608
                             "HAVING count(*)>1 LIMIT 1")) is not None:
                return f"it has the virtual set {found} twice"
        if (found := one("SELECT set_id FROM virtual_source WHERE set_id NOT IN (SELECT set_id FROM virtual_set) LIMIT 1")) is not None:
            return f"a call uses the virtual set {found}, which isn't there"
        return ""

    def __enter__(self) -> PeelfIndex:
        return self

    def __exit__(self, *_: object) -> None:
        self._db.close()

    # -- functions --------------------------------------------------------------------------------------
    def _load(self) -> None:
        self.symbols: list[Symbol] = []
        self.code: dict[int, Code] = {}
        self._thunks: dict[int, tuple[int, str]] = {}
        for start, target, kind in self._db.execute("SELECT start,target,kind FROM thunk WHERE target IS NOT NULL"):
            if self._thunks.setdefault(int(start, 16), found := (int(target, 16), kind)) != found:
                raise ValueError(f"the index has two stubs at {start}")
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
        # A part of a function that the compiler put elsewhere belongs to the function.
        for body, start in self._db.execute("SELECT f.body_id,p.start FROM instance f JOIN instance p ON p.id=f.parent_id "
                                            "WHERE f.kind='fragment' AND p.kind='standalone' AND f.body_id IS NOT NULL"):
            bodies[body].add(int(start, 16))
        # Code with a part of a function that the index doesn't name belongs to an unknown function too.
        self._partly = {body for body, in self._db.execute(
            "SELECT DISTINCT f.body_id FROM instance f LEFT JOIN instance p ON p.id=f.parent_id "
            "WHERE f.kind='fragment' AND p.kind IS NOT 'standalone' AND f.body_id IS NOT NULL")}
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
        self._starts = {body: tuple(starts) for body, starts in bodies.items()}
        # Code that only has a public name can still be a function of the store, with that linkage name.
        whole = not self._partly
        for body, start in self._db.execute("SELECT body_id,min(start) FROM body_range GROUP BY body_id"):
            if body not in self._bodies and (code := self.code.get(int(start, 16))):
                self._bodies[body] = code.symbols or tuple(sorted(number(Symbol("", linkage=name)) for name in code.linkage))
                self._starts[body] = (int(start, 16),)
            whole &= body in self._bodies
        # The function beside a known one that nothing names, for code that belongs to both.
        self._nobody = () if whole else (number(Symbol("")),)
        self._imports = {}
        for at_slot, (slot, name) in enumerate(self._db.execute("SELECT evidence_id,name FROM import_slot WHERE name<>''"), 1):
            self._imports[slot] = Result(frozenset((-at_slot,)), DIRECT, True)
            self.code[-at_slot] = Code((), (name,))
        # Stubs that jump to an imported function, with all functions that it can be, and whether each of them has a name.
        self._import_stubs: dict[int, tuple[frozenset[int], bool]] = {}
        for start, slot in self._db.execute(
                "SELECT t.start,i.evidence_id FROM thunk t JOIN import_slot i USING(image_id,slot) WHERE t.target IS NULL"):
            targets, named = self._import_stubs.get(int(start, 16), (_NOTHING, True))
            found = self._imports.get(slot)
            self._import_stubs[int(start, 16)] = (targets | found.targets, named) if found else (targets, False)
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

    def _is_whole(self, body: str) -> bool:
        """Whether every function that this code belongs to is known."""
        return body in self._bodies and body not in self._partly

    def _functions_of(self, bodies: Collection[str]) -> tuple[int, ...]:
        """The functions that this code belongs to, with ``_nobody`` if there may be more. Nothing if none is known."""
        found = {symbol for body in bodies for symbol in self._bodies.get(body, ())}
        return tuple(sorted(found if not found or all(map(self._is_whole, bodies)) else found.union(self._nobody)))

    # -- calls ------------------------------------------------------------------------------------------
    def sites(self) -> Iterator[Site]:
        self._counts: Counter[str] = Counter()
        self._open: Counter[str] = Counter()
        self._jump_counts: Counter[str] = Counter()
        self._guards = {self._entry(int(start, 16)) for start, in self._db.execute(
            f"SELECT i.start FROM name n JOIN instance i USING(definition_id) WHERE n.spelling IN ({','.join('?' * len(_GUARDS))})",  # noqa: S608
            _GUARDS)}
        candidates, signatures = self._candidates(), self._signatures()
        lines = self._beside("SELECT c.site,s.path,l.line FROM call_line c JOIN line_span l ON l.id=c.line_id "
                             "JOIN source s ON s.id=l.source_id WHERE l.line>0 ORDER BY c.image_id,c.site")
        inlined = self._beside("SELECT c.site,i.definition_id FROM call_inline c JOIN instance i ON i.id=c.instance_id "
                               "ORDER BY c.image_id,c.site")
        bodies = self._beside("SELECT site,role,body_id FROM transfer_body ORDER BY image_id,site")
        last = None
        for site, kind, target, resolution, slot, proof, reason, transfer in self._db.execute(
                "SELECT c.site,c.kind,c.target,c.resolution,c.import_id,c.target_proof,c.target_reason,t.kind FROM call_site c "
                "LEFT JOIN transfer t USING(image_id,site) ORDER BY c.image_id,c.site"):
            if site == last:
                raise ValueError(f"the index has two calls at {site}")
            last = site
            if transfer in _JUMPS:
                continue        # _jumps() has these
            places = tuple(sorted(set(lines(site))))
            inner = tuple(sorted({self._inlined[definition] for definition, in inlined(site)}))
            ends = bodies(site)
            body = self._functions_of([name for role, name in ends if role == "caller"])
            owners, where = inner or body, (int(site, 16), body if inner else None)
            imported = kind in ("import", "delay_import") or resolution == "import_slot"
            if imported and target is None:
                found = self._imports.get(slot)
                yield Site("import", places, owners, (found,) if found else (), False, *where)
                continue
            if transfer not in _FIXED | _POINTER:
                raise ValueError(f"the call at {site} is a {transfer}, which this version doesn't know")
            address = _NOTHING if target is None else frozenset((self._entry(int(target, 16)),))
            for stub in address & self._import_stubs.keys():
                targets, named = self._import_stubs[stub]
                address = (address & self.code.keys()) | targets if named else _NOTHING
            if transfer in _FIXED and address - self._guards and not imported:
                if not owners and self._thunks.get(where[0], (0, ""))[1] == "incremental":
                    continue        # The jump of a linker stub. Calls to the stub count as calls to the function behind it.
                yield Site("direct", places, owners, (Result(address, DIRECT, True),), True, *where)
                # The code there can belong to others too. Only the function that starts there is certain, so they get a site of
                # their own, like a jump.
                into = [name for role, name in ends if role == "target"]
                if shared := frozenset((self._function_starts(into) & self.code.keys()) - address):
                    self._jump_counts["call_into_function"] += 1
                    yield Site("jump", (), owners, (Result(shared, JUMP_INTO),), False, *where)
                # Without a name for its start, the call is an open one already. The code of a stub is no target.
                if address == {int(target, 16)} and address <= self.code.keys() and not all(map(self._is_whole, into)):
                    self._jump_counts["call_to_code_without_a_function"] += 1
                    yield Site("jump", (), owners, (Result(_NOTHING, JUMP_NAMELESS),), False, *where)
                continue
            if reason is None and proof in _EXACT | _CLOSED:
                self._counts["settled_calls_kept_open"] += 1
            else:
                self._open[reason if reason in _REASONS else "unknown"] += 1
            results = candidates(site)
            if transfer in _FIXED and not results and not address:
                yield Site("direct", places, owners, (), False, *where)
                continue
            # The code's own address is certain only if the index has no doubt about it. The candidates stay beside it: it
            # may not be the only one.
            proven = reason is None and proof in _EXACT and not imported
            results.insert(0, Result(address - self._guards, ADDRESS if proven else SINGLE, proven))
            if transfer in _POINTER:
                results.append(signatures(site))
            found = tuple(result for result in results if result.targets)
            yield Site("indirect", places, owners, found or (Result(_NOTHING, NO_TARGET),), False, *where)
        yield from self._jumps()

    def _jumps(self) -> Iterator[Site]:
        """The jumps that can leave their function and that aren't in the list of calls.

        A jump to another function, also into the middle of it, runs that function's code, also if the code belongs to the
        jump's own function too. A jump with a target that has no known function is an open call, and so is each jump through a
        register or a table: in this schema, nothing shows that all targets of a jump table are in the function. A gap for a
        table that wasn't resolved doesn't show it for the others.
        """
        rows = self._db.execute(
            "SELECT t.site,t.kind,t.target FROM transfer t LEFT JOIN call_site c USING(image_id,site) "                 # noqa: S608
            f"WHERE t.kind IS NOT '{_RETURN}' "
            "AND NOT (t.kind IS 'unknown' AND t.resolution IS 'system') "
            f"AND (c.site IS NULL OR t.kind IN ({_quoted(_JUMPS)})) "
            # Most jumps stay in their function. Code can belong to several, so that is sure only if both ends belong to the same.
            "AND (t.kind IS NULL OR t.kind NOT IN ('conditional_jump','intra_body_jump') OR EXISTS("
            "SELECT 1 FROM transfer_body b WHERE b.image_id=t.image_id AND b.site=t.site AND NOT EXISTS("
            "SELECT 1 FROM transfer_body g WHERE g.image_id=t.image_id AND g.site=t.site AND g.role<>b.role "
            "AND g.body_id=b.body_id)) OR t.kind='conditional_jump' AND NOT EXISTS("
            "SELECT 1 FROM transfer_body b WHERE b.image_id=t.image_id AND b.site=t.site AND b.role='caller') "
            # From an inlined copy, a jump to the start of the function around it can be a call of that function.
            "OR t.target IN (SELECT start FROM instance WHERE kind='standalone')) "
            "ORDER BY t.image_id,t.site")
        for site, kind, target in rows:
            if kind not in _JUMPS | _FIXED | _POINTER:
                raise ValueError(f"the jump at {site} is a {kind}, which this version doesn't know")
            address = int(site, 16)
            within: dict[str, set[str]] = {"caller": set(), "target": set()}
            for role, name in self._db.execute("SELECT role,body_id FROM transfer_body WHERE image_id=? AND site=?",
                                               (self.binary, site)):
                within.setdefault(role, set()).add(name)
            callers = within["caller"]
            body = self._functions_of(callers)
            if not body and (address in self._import_stubs or address in self._thunks):
                continue        # The jump of a linker stub. Calls to the stub count as calls to the function behind it.
            inner = self._inlined_at(callers, address)
            owners, around = inner or body, body if inner else None
            for name, targets, basis in self._jump(kind, None if target is None else int(target, 16), callers, within["target"],
                                                   bool(inner)):
                self._jump_counts[name] += 1
                self._jump_counts["without_caller"] += not owners
                yield Site("jump", (), owners, (Result(targets, basis),), False, address, around)

    def _jump(self, kind: str, target: int | None, callers: set[str], bodies: set[str],
              inlined: bool) -> Iterator[tuple[str, frozenset[int], str]]:
        """What one jump can do besides staying in its function: its class, the targets and the basis. Often nothing."""
        if kind in _POINTER or kind == "dispatch":
            yield "through_register_or_table", _NOTHING, JUMP_REGISTER
        elif kind == "unknown":
            yield "not_read", _NOTHING, JUMP_UNREAD
        elif target is None:
            yield "without_target", _NOTHING, JUMP_UNKNOWN
        else:
            yield from self._fixed_jump(target, callers, bodies, inlined)

    def _fixed_jump(self, target: int, callers: set[str], bodies: set[str],
                    inlined: bool) -> Iterator[tuple[str, frozenset[int], str]]:
        entry = self._entry(target)
        imported, named = self._import_stubs.get(entry, (_NOTHING, True))
        if imported:
            yield "to_imported_function", imported, JUMP_START
        if not named:
            yield "to_import_without_a_name", _NOTHING, JUMP_IMPORT
        own, there = map(self._function_starts, (callers, bodies))
        # The target can be in another part of the same function. That is sure only if nothing else can be the caller.
        stays = bool(callers) and (callers <= bodies or bool(own) and own <= there and all(map(self._is_whole, callers)))
        others = bodies - callers if callers <= bodies else bodies
        known = entry in self.code or entry in self._import_stubs
        # Behind a stub, only the function that it leads to counts.
        behind = entry != target or entry in self._import_stubs
        unnamed = bool(bodies) and not known if behind else not all(map(self._is_whole, others))
        if entry in self.code:
            there.add(entry)
        # In code that several functions share, the jump can lead from one of them to another.
        if stays and (not others or len(own) < 2 and all(map(self._is_whole, callers))):
            there -= own - {entry} if inlined else own
        if there & self._guards:
            yield "through_register_or_table", _NOTHING, JUMP_REGISTER
        for name, targets, basis in (("to_function_start", there & {entry}, JUMP_START),
                                     ("into_function", there - {entry}, JUMP_INTO)):
            if targets:
                yield name, frozenset(targets), basis
        if unnamed:
            yield "to_code_without_a_function", _NOTHING, JUMP_NAMELESS
        elif not there and not stays and not known:
            yield "outside_known_code", _NOTHING, JUMP_OUTSIDE

    def _function_starts(self, bodies: Iterable[str]) -> set[int]:
        """The starts of the functions that these bodies belong to. A body can have several, and a part of one has another start."""
        return {start for body in bodies for start in self._starts.get(body, ())}

    def _inlined_at(self, bodies: Iterable[str], address: int) -> tuple[int, ...]:
        """All functions whose inlined copy has this address. The index lists the innermost ones only for calls."""
        found = set()
        for body in bodies:
            # CROSS JOIN, or SQLite reads the whole table each time.
            for definition, start, end in self._db.execute(
                    "WITH RECURSIVE inside(id) AS ("
                    "SELECT CASE kind WHEN 'fragment' THEN parent_id ELSE id END FROM instance WHERE body_id=? UNION "
                    "SELECT i.id FROM inside JOIN instance i ON i.parent_id=inside.id WHERE i.kind='inline') "
                    "SELECT definition_id,start,end FROM inside CROSS JOIN instance USING(id) WHERE kind='inline'", (body,)):
                if start is None or end is None or int(start, 16) <= address < int(end, 16):
                    found.add(self._inlined[definition])
        return tuple(sorted(found))

    def gaps(self) -> dict[str, Any]:
        """What the index says that it doesn't know. Whole only after all ``sites()`` were read."""
        def count(query: str, known: frozenset[str] | None = None) -> dict[str, int]:
            found: Counter[str] = Counter()
            for name, number in self._db.execute(query):
                found[name if name and (known is None or name in known) else "unknown"] += number
            return dict(sorted(found.items()))

        missing = count("SELECT reason,count(*) FROM virtual_unresolved GROUP BY reason", _LACKS)
        imports = sum(count("SELECT 'import',count(*) FROM virtual_import WHERE pure_virtual IS NOT 1").values())
        return {"schema": SCHEMA, "complete": self._complete,
                "gaps": count("SELECT family||':'||code,count(*) FROM gap GROUP BY family,code"),
                "open_calls": dict(sorted(self._open.items())), "jumps": dict(sorted((+self._jump_counts).items())),
                "virtual_targets_missing": missing | ({"in_another_binary": imports} if imports else {}),
                "pointer_targets_in_other_binaries": self._db.execute("SELECT count(*) FROM external_candidate").fetchone()[0],
                **{name: self._counts[name] for name in ("settled_calls_kept_open", "calls_with_unplaced_object",
                                                         "calls_with_a_type_without_a_set", "candidates_without_code",
                                                         "candidates_of_unknown_kind")}}

    def closed_callers(self) -> Iterable[Callers]:
        """Functions whose callers are all known. The tool has some, under assumptions, so none here."""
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

    def _candidates(self) -> Callable[[str], list[Result]]:
        """The tool's own candidates, one result for each kind of evidence.

        Most virtual calls share a set of targets with other calls. A set is for one place in the object. A null there is no 0:
        PDB files have a field for it, and without it the place isn't known. DWARF has no such field, because the pointer then
        always leads to the object itself. That only counts if the set says 0, too.

        A call can have several types of object. Its targets are possible even if the place or the set of another type isn't
        known, but then some are missing.
        """
        found = self._beside("SELECT site,target,kind FROM candidate_record ORDER BY image_id,site")
        sources = self._beside(
            "SELECT s.site,s.set_id,s.shared,s.type_evidence_id,g.adjustment IS NOT NULL AND g.adjustment IS CASE "
            "WHEN d.receiver_adjustment IS NOT NULL THEN d.receiver_adjustment "
            "WHEN d.member=0 OR d.member=1 AND d.class_type_id NOT GLOB 'tpi:*' THEN 0 END "
            "FROM virtual_source s LEFT JOIN debug_signature d ON d.evidence_id=s.type_evidence_id "
            "LEFT JOIN virtual_set g ON g.set_id=s.set_id ORDER BY s.image_id,s.site")
        types = self._beside("SELECT c.site,c.evidence_id FROM call_signature c LEFT JOIN debug_signature s USING(evidence_id) "
                             "WHERE s.member IS NOT 0 ORDER BY c.image_id,c.site")

        @lru_cache(None)
        def options(number: int) -> tuple[frozenset[int], bool]:
            """The targets of a set, and whether some are missing."""
            targets, whole = set(), True
            for image, target in self._db.execute("SELECT target_image_id,target FROM virtual_option WHERE set_id=?", (number,)):
                if target is None or image != self.binary:
                    whole = False
                else:
                    targets.add(self._entry(int(target, 16)))
            lacking, = self._db.execute(
                "SELECT g.missing_table IS NOT 0 OR EXISTS(SELECT 1 FROM virtual_unresolved u WHERE u.set_id=g.set_id) OR EXISTS("
                "SELECT 1 FROM virtual_import i WHERE i.set_id=g.set_id AND i.pure_virtual IS NOT 1) FROM virtual_set g WHERE set_id=?",
                (number,)).fetchone()
            return frozenset(targets - self._guards), bool(lacking) or not whole

        def candidates(site: str) -> list[Result]:
            kinds: dict[str, set[int]] = defaultdict(set)
            for target, kind in found(site):
                if target is None or kind == "frame_address":       # a place on the stack is no code
                    self._counts["candidates_without_code"] += 1
                    continue
                if kind != "virtual_slot" and kind not in _BASES:
                    self._counts["candidates_of_unknown_kind"] += 1
                kinds[kind if kind == "virtual_slot" else _BASES.get(kind, UNKNOWN_KIND)].add(self._entry(int(target, 16)))
            slots, sets, own = kinds.pop("virtual_slot", set()), sources(site), types(site)
            results = [Result(frozenset(targets - self._guards), basis) for basis, targets in sorted(kinds.items())]
            known = [(number, shared) for number, shared, _, placed in sets if placed]
            unplaced = len(known) < len(sets) or bool(slots and not sets)
            without_set = bool(sets) and not {evidence for evidence, in own} <= {evidence for _, _, evidence, _ in sets}
            self._counts["calls_with_unplaced_object"] += unplaced
            self._counts["calls_with_a_type_without_a_set"] += without_set
            if known:
                # The slots are the targets of all sets together. They don't say which are those of an unplaced one.
                if unplaced:
                    slots = set()
                lists = [options(number)[0] for number, shared in known if shared != 0 or unplaced]
                every = lists[0] if len(lists) == 1 and not slots else frozenset(slots - self._guards).union(*lists)
                lacking = unplaced or without_set or any(options(number)[1] for number, _ in known)
                results.insert(0, Result(every, VIRTUAL_LACKING if lacking else VIRTUAL))
            return [result for result in results if result.targets]

        return candidates

    def _signatures(self) -> Callable[[str], Result]:
        """For a call through a plain pointer, all functions of its type whose address is used anywhere in the file."""
        taken = {self._entry(int(target, 16)) for target, in self._db.execute(
            "SELECT DISTINCT target FROM address_use WHERE kind NOT IN ('exception_table','frame_address') AND target IS NOT NULL")}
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
    """Why this export can't be used, or nothing. Gaps are no reason: they are carried over."""
    if type(manifest) is not dict or manifest.get("schema_version") != SCHEMA:
        found = manifest.get("schema_version") if type(manifest) is dict else None
        return f"the export has schema {found} and this version reads {SCHEMA}. Export the binary again with a newer peelf-index"
    if manifest.get("mode") != "audit":
        return f"the export was made in mode {manifest.get('mode')} and has to be made in mode audit"
    if missing := _FAMILIES - set(manifest.get("families") or ()):
        return f"the export has no {sorted(missing)[0]}"
    if not manifest.get("finished"):
        return "the export didn't finish"
    if len(manifest.get("inputs") or ()) != 1:
        return "the export must be about one binary"
    if type(manifest.get("gaps")) is not int:
        return "the export doesn't say how many gaps it has"
    return ""


def _quoted(names: Iterable[str]) -> str:
    return ",".join(f"'{name}'" for name in sorted(names))


def _place(name: str | None, path: str | None, line: int | None, column: int | None) -> tuple[str, str, int, int]:
    return name or "", path or "", (line or 0) if path else 0, (column or 0) if path else 0
