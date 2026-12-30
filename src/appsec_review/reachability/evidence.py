"""Facts that another tool read from the linked binaries of a build: more calls and fewer open questions.

One JSON-lines file per binary. The format, and what each row may change, are in docs/architecture/reachability-core.md. A
row only ever adds calls and gaps. It closes an open call or lifts a gap only if every binary of the build proves it.
"""
from __future__ import annotations

from array import array
from collections import Counter
from collections.abc import Collection, Iterable, Iterator
from functools import lru_cache
import hashlib
from itertools import groupby
import json
from operator import itemgetter
from pathlib import Path
import re
import sqlite3
from typing import Any

from .prebuilt import CALLED_BY_LIBRARY, WRITTEN_FOR_LIBRARY
from .store import (_RAW as RAW, BINARY, BINARY_DIRECT, BY_SITE, CODES, Builder, FromBinaries, Gap, Unresolved, clean_path, packed,
                    short_name)
from .tables import KEY_VERSION

SCHEMA = "appsec-review/program-evidence/1"
CERTAINTIES = ("proven", "candidate")
_SMALL = 64     # the largest target set whose proven calls are certain: each target gets a row for each caller
BASES, BASIS_CHARS = 1000, 500      # per file and per text: they stay in memory, and name a method, not a place

_HEADER = frozenset(("schema", "build", "key_version", "database_sha256", "tool", "tool_version", "binary", "binary_sha256",
                     "symbols_sha256"))
_MORE = frozenset(("shared_libraries", "open_calls_listed"))        # a header can be without them
_CALL = frozenset(("kind", "caller", "path", "line", "complete", "certainty", "basis"))
_FIELDS = {"target_set": frozenset(("kind", "set", "targets")),
           "no_other_callers": frozenset(("kind", "function", "references", "inlined_at", "without_key", "image_gaps", "basis")),
           "not_in_binary": frozenset(("kind", "function", "inlined_at", "basis")),
           "open_call": frozenset(("kind", "caller", "calls", "basis")),
           "open_calls_without_caller": frozenset(("kind", "calls", "basis")),
           "end": frozenset(("kind", "rows"))}
_SHA = re.compile("[0-9a-f]{64}")
# Why one row can't close a call or lift a gap, the first that applies. 0 is no reason.
_OPEN = ("", "not_complete", "unknown_target", "candidate")
_KEPT = ("", "without_key", "image_gaps", "unknown_reference", "inlined_copies_unknown")
# What a binary says about callers that have no name here. The last two show none, but one may be there. What comes from
# ``without_key`` on can also mean a vtable, so it says nothing about a virtual function: the sweep holds those open anyway.
_UNNAMED = {"unknown_caller": "calls from functions that the export doesn't have",
            "unknown_caller_candidate": "possible calls from functions that the export doesn't have",
            "unknown_reference": "references from functions that the export doesn't have",
            "unknown_copy": "inlined copies in functions that the export doesn't have",
            "without_key": "references that belong to no function with a key",
            "image_gaps": "parts of the binary that couldn't be read",
            "inlined_copies_unknown": "rows that don't know the inlined copies"}
_WHAT = {name: number for number, name in enumerate(_UNNAMED)}
_COUNT = "INSERT INTO unnamed VALUES(?,?,?,?) ON CONFLICT DO UPDATE SET number=number+excluded.number"
_POINTER, _VIRTUAL = CODES["pointer_call"], frozenset((CODES["virtual_call_single"], CODES["virtual_call"], BY_SITE))
_CLOSABLE = ("pointer", "virtual")   # a thread start hands its target on, and a template isn't in the binary
_NOT_LISTED, _OTHER_CALL = "source_call_not_listed", "other_calls_on_the_line"
_OF_LIBRARY = 2
_PENDING = 1 << 24                  # bytes that wait for the next write
_CHUNK = 1 << 18
_STAGE = """
CREATE TABLE lists(digest BLOB PRIMARY KEY, targets BLOB);
CREATE TABLE places(caller INTEGER, file INTEGER, line INTEGER, source INTEGER, list BLOB, state INTEGER, via INTEGER,
  PRIMARY KEY(caller, file, line, source, list, state, via)) WITHOUT ROWID;
CREATE TABLE set_calls(caller INTEGER, list BLOB, file INTEGER, line INTEGER, via INTEGER,
  PRIMARY KEY(caller, list, file, line, via)) WITHOUT ROWID;
CREATE TABLE callers(function INTEGER, source INTEGER, rows INTEGER, state INTEGER, others INTEGER, inlined BLOB, via INTEGER,
  PRIMARY KEY(function, source)) WITHOUT ROWID;
CREATE TABLE absent(function INTEGER, source INTEGER, copies INTEGER, inlined BLOB, via INTEGER,
  PRIMARY KEY(function, source, copies, inlined, via)) WITHOUT ROWID;
CREATE TABLE unnamed(function INTEGER, source INTEGER, what INTEGER, number INTEGER, PRIMARY KEY(function, source, what)) WITHOUT ROWID;
CREATE TABLE open(caller INTEGER, file INTEGER, line INTEGER, key TEXT, calls INTEGER, kind TEXT,
  PRIMARY KEY(caller, file, line)) WITHOUT ROWID;
CREATE TABLE closing(caller INTEGER, file INTEGER, line INTEGER, list BLOB, reason TEXT, PRIMARY KEY(caller, file, line)) WITHOUT ROWID;
CREATE TABLE closed(caller INTEGER, target TEXT, file INTEGER, line INTEGER, kind TEXT, arguments INTEGER, via INTEGER,
  PRIMARY KEY(caller, target, file, line, kind, arguments, via)) WITHOUT ROWID;
CREATE TABLE lifted(function INTEGER, via INTEGER, PRIMARY KEY(function, via)) WITHOUT ROWID;
CREATE TABLE ranked(digest BLOB PRIMARY KEY, targets BLOB, list BLOB);
CREATE TABLE ranks(list BLOB PRIMARY KEY, id INTEGER) WITHOUT ROWID;
BEGIN;
"""


class Evidence:
    """The evidence files of one build. ``binaries``: the SHA-256 of every binary that the build consists of."""

    def __init__(self, files: Collection[Path | str], binaries: Collection[str], *, build: str, database_sha256: str) -> None:
        self.binaries = {_sha(value, "--binary-of-build") for value in binaries}
        if self.binaries and not files:
            raise ValueError("--binary-of-build needs the evidence of the binaries: give it with --evidence")
        expected = {"schema": SCHEMA, "build": build, "key_version": KEY_VERSION, "database_sha256": database_sha256}
        found = [(_header(Path(path), expected), Path(path)) for path in files]
        self.sources = sorted(found, key=lambda source: str(source[0]["binary_sha256"]))
        given = [header["binary_sha256"] for header, _ in self.sources]
        if len(set(given)) < len(given):
            raise ValueError("two evidence files are about the same binary: give one file for each binary")
        if self.binaries and (other := set(given) - self.binaries):
            raise ValueError(f"evidence of a binary that --binary-of-build doesn't list: {sorted(other)[0]}")
        # The numbers of all sources that must agree. None: what else belongs to the build isn't known, or has no evidence.
        self._all = set(range(len(given))) if self.binaries == set(given) else None
        self._used: Counter[str] = Counter()
        self._ignored: Counter[str] = Counter()
        self._unknown: Counter[str] = Counter()
        self._left_open: Counter[str] = Counter()
        self._disagreements: Counter[str] = Counter()
        self.references: set[int] = set()       # the vias of rows that list the references to a function
        self.copies: set[int] = set()           # the same for the functions that hold a copy of it
        self._unnamed: Counter[str] = Counter()     # functions that may have a caller without a name, by what says so
        self._unnamed_functions = 0
        self._closed = 0
        self._not_open = 0
        self._open_calls: Counter[str] = Counter()  # that only a binary has, by basis

    # -- reading ----------------------------------------------------------------------------------------
    def add(self, builder: Builder) -> None:
        """Read the files. Call it when everything else was added, because only known functions count."""
        self._builder, self._stage = builder, builder._stage
        self._stage.executescript(_STAGE)
        exported = builder._edges.tell()                # behind these the calls of the evidence follow
        self._target = bytearray(len(builder._ids))     # functions that a row lists as the target of a call
        self._files: dict[str, int] = {}                # number of a file, whatever the case if that doesn't matter
        self._paths: dict[str, int] = {"": 0}
        for path in sorted(builder._files):
            if path:
                self._files.setdefault(self._same(path), builder._files[path])
        self._data = bytearray()
        self._rows: dict[str, list[tuple[Any, ...]]] = {"lists": [], "places": [], "set_calls": [], "absent": [], "unnamed": []}
        self._opened: list[Unresolved] = []
        self._sets_unnamed: Counter[tuple[int, int, bytes]] = Counter()     # calls of a target set from an unknown caller
        self._names = [f"{header['binary']} sha256 {header['binary_sha256']} ({header['tool']} {header['tool_version']})"
                       for header, _ in self.sources]
        # Files from before there were open calls have none, and that looks the same as a binary without such calls.
        self._without_open_calls = [name for name, (header, _) in zip(self._names, self.sources, strict=True)
                                    if not header.get("open_calls_listed")]
        self._hidden_calls: Counter[str] = Counter()    # open calls in code that no function of the export has, by binary
        self._waiting = 0
        self._hashes = []
        with builder._meter.phase("read_evidence"):
            for number, (header, path) in enumerate(self.sources):
                self._read(number, header, path)
            self._write()
            builder.add_gaps(self._gaps())
            builder.add_gaps(Gap("open_calls_not_listed", detail=name) for name in self._without_open_calls)
            builder.add_gaps(Gap("open_calls_without_caller", detail=f"{name}: {calls} calls")
                             for name, calls in sorted(self._hidden_calls.items()))
        with builder._meter.phase("close_calls"):
            self._close_calls(exported)
        builder.evidence = self

    def _same(self, path: str) -> str:
        return path.lower() if self._builder._identity["windows_paths"] else path

    def _file(self, path: str) -> int:
        """The export's number of a file, 0 for a file that it doesn't have."""
        number = self._paths.get(path)
        if number is None:
            number = self._paths[path] = self._files.get(self._same(clean_path(path)), 0)
        return number

    def _read(self, source: int, header: dict[str, Any], path: Path) -> None:
        self._source = source
        self._name = self._names[source]
        self._vias: dict[tuple[str, str], int] = {}
        self._sets: dict[str | int, tuple[bytes, int, int, array[int] | None]] = {}
        digest = hashlib.sha256()
        kinds = {"call_targets": self._call_targets, "target_set": self._target_set, "no_other_callers": self._no_other_callers,
                 "not_in_binary": self._not_in_binary, "open_call": self._open_call,
                 "open_calls_without_caller": self._open_calls_without_caller}
        ended = False
        number = 0
        with path.open("rb") as stream:
            for number, line in enumerate(stream, 1):
                digest.update(line)
                try:
                    row = _parsed(line)
                    if number == 1:
                        if row != header:
                            raise ValueError("the file changed while it was read")
                        continue
                    if ended:
                        raise ValueError("a row after the end")
                    kind = row["kind"]
                    if kind in _FIELDS and row.keys() != _FIELDS[kind]:
                        raise ValueError(f"a {kind} row needs exactly these fields: {', '.join(sorted(_FIELDS[kind]))}")
                    if kind == "end":
                        if row["rows"] != number - 2:
                            raise ValueError(f"the file has {number - 2} rows and should have {row['rows']}")
                        ended = True
                    elif kind not in kinds:
                        raise ValueError(f"unknown kind of row: {kind!r}")
                    else:
                        kinds[kind](row)
                except (ValueError, TypeError, AttributeError, KeyError) as exc:
                    raise ValueError(f"{path}, line {number}: {_told(exc)}") from exc
                if self._waiting > _PENDING:
                    self._write()
                if number % 1_000_000 == 0:
                    self._builder._meter.report("evidence", number)
        if not ended:
            raise ValueError(f"{path} has no end row: it may be cut off")
        self._hashes.append(digest.hexdigest())

    def _find(self, keys: Any, what: str) -> tuple[array[int], int]:
        """The numbers of the functions with these keys, sorted, and how many keys the export doesn't have."""
        if type(keys) is not list:
            raise ValueError(f"{what} must be a list of function keys")
        ids, blake2b = self._builder._ids, hashlib.blake2b
        found = {ids.get(blake2b(key.encode(), digest_size=16).digest()) for key in keys}
        if None not in found:
            return array("I", sorted(found)), 0             # type: ignore[type-var]
        missing = sum(self._id(key) is None for key in set(keys))
        self._unknown[what] += missing
        found.discard(None)
        return array("I", sorted(found)), missing           # type: ignore[type-var]

    def _id(self, key: Any) -> int | None:
        return self._builder._ids.get(hashlib.blake2b(key.encode(), digest_size=16).digest())

    def _via(self, what: str, basis: Any) -> int:
        """The number of the text that says where a fact comes from."""
        via = self._vias.get((what, basis))
        if via is None:
            _basis(basis)
            if len(self._vias) >= BASES:
                raise ValueError(f"more than {BASES} different texts in basis: it names the method, not the place")
            vias = self._builder._vias
            via = self._vias[what, basis] = vias.setdefault(f"{self._name}, {what}: {basis}", len(vias))
        return via

    def _calls(self, callers: Iterable[int], targets: Iterable[int], file: int, line: int, via: int, kind: int = BINARY) -> None:
        """More calls, from each caller to each target."""
        degree, before = self._builder._degree, len(self._data)
        targets = list(targets)
        for caller in callers:
            degree[caller] += len(targets)
            self._data += b"".join([RAW.pack(caller, target, kind, file, line, via) for target in targets])
        self._waiting += len(self._data) - before

    def _put(self, table: str, *row: Any) -> None:
        self._rows[table].append(row)
        self._waiting += 300 + (len(row[1]) if table == "lists" else 0)

    def _unnamed_callers(self, function: int, what: str, number: int) -> None:
        if number:
            self._put("unnamed", function, self._source, _WHAT[what], number)

    def _write(self) -> None:
        self._builder._edges.write(self._data)
        self._builder._edge_count += len(self._data) // RAW.size
        self._data.clear()
        for table, rows in self._rows.items():
            if rows:
                rows.sort()
                self._stage.executemany(_COUNT if table == "unnamed" else
                                        f"INSERT OR IGNORE INTO {table} VALUES({','.join('?' * len(rows[0]))})", rows)  # noqa: S608
                rows.clear()
        if self._opened:
            self._builder.add_unresolved(self._opened)
            self._opened.clear()
        self._waiting = 0

    def _list(self, targets: array[int]) -> bytes:
        digest = hashlib.blake2b(content := targets.tobytes(), digest_size=16).digest()
        self._put("lists", digest, content)
        for target in targets:
            self._target[target] = 1
        return digest

    # -- the rows ---------------------------------------------------------------------------------------
    def _target_set(self, row: dict[str, Any]) -> None:
        name = row["set"]
        if type(name) not in (str, int):
            raise ValueError("the name of a set must be a text or a whole number")
        if name in self._sets:
            raise ValueError(f"the set {name!r} is defined twice")
        targets, missing = self._find(row["targets"], "targets")
        self._sets[name] = self._list(targets), len(targets), missing, targets if len(targets) <= _SMALL else None
        self._used["target_set"] += 1

    def _call_targets(self, row: dict[str, Any]) -> None:
        shared = "target_set" in row
        if row.keys() != _CALL | {"target_set" if shared else "targets"}:
            raise ValueError(f"a call_targets row needs exactly these fields: {', '.join(sorted(_CALL))}, and targets or target_set")
        path, line, complete, certainty, basis = row["path"], row["line"], row["complete"], row["certainty"], row["basis"]
        if type(path) is not str or type(complete) is not bool or certainty not in CERTAINTIES:
            raise ValueError("path must be a text, complete true or false, and certainty proven or candidate")
        line, via = _count(line, "line"), self._via(certainty, basis)
        targets: array[int] | None = None
        if shared:
            if row["target_set"] not in self._sets:
                raise ValueError(f"the set {row['target_set']!r} wasn't defined before this row")
            digest, size, missing, small = self._sets[row["target_set"]]
        else:
            targets, missing = self._find(row["targets"], "targets")
            size = len(targets)
        caller = self._id(row["caller"])
        if caller is None:
            self._ignored["unknown_caller"] += 1
            what = "unknown_caller" if certainty == "proven" else "unknown_caller_candidate"
            if targets is None:
                self._sets_unnamed[self._source, _WHAT[what], digest] += 1
            for target in targets or ():
                self._unnamed_callers(target, what, 1)
            return
        self._used["call_targets"] += 1
        file = self._file(path)
        if not file:
            line = 0
        state = 1 if not complete else 2 if missing else 3 if certainty == "candidate" else 0
        kind = BINARY_DIRECT if certainty == "proven" else BINARY
        if targets is None:
            if small is not None and kind == BINARY_DIRECT:
                self._calls((caller,), small, file, line, via, kind)
            elif size:
                self._put("set_calls", caller, digest, file, line, via)
        else:
            digest = b"" if state else self._list(targets)
            for target in targets:
                self._target[target] = 1
            self._calls((caller,), targets, file, line, via, kind)
        if not line:
            self._not_open += 1
        else:
            self._put("places", caller, file, line, self._source, b"" if state or not size else digest, state, via)

    def _no_other_callers(self, row: dict[str, Any]) -> None:
        without_key, image_gaps = _count(row["without_key"], "without_key"), _count(row["image_gaps"], "image_gaps")
        via, copies = self._via("reference", row["basis"]), self._via("inlined copy", row["basis"])
        references, missing = self._find(row["references"], "references")
        inlined, unknown = self._inlined(row["inlined_at"])
        function = self._id(row["function"])
        if function is None:
            self._ignored["unknown_function"] += 1
            return
        self._used["no_other_callers"] += 1
        self.references.add(via)
        self.copies.add(copies)
        self._calls(references, (function,), 0, 0, via)
        self._calls(inlined or (), (function,), 0, 0, copies)
        state = 1 if without_key else 2 if image_gaps else 3 if missing or unknown else 4 if inlined is None else 0
        for what, number in (("unknown_reference", missing), ("unknown_copy", unknown), ("without_key", without_key),
                             ("image_gaps", image_gaps), ("inlined_copies_unknown", int(inlined is None))):
            self._unnamed_callers(function, what, number)
        others = len({*references, *(inlined or ())} - {function})
        self._stage.execute("INSERT INTO callers VALUES(?,?,1,?,?,?,?) ON CONFLICT DO UPDATE SET rows=rows+1",
                            (function, self._source, state, others, inlined.tobytes() if inlined is not None else None, via))

    def _not_in_binary(self, row: dict[str, Any]) -> None:
        via, copies = self._via("not in the binary", row["basis"]), self._via("inlined copy", row["basis"])
        inlined, unknown = self._inlined(row["inlined_at"])
        function = self._id(row["function"])
        if function is None:
            self._ignored["unknown_function"] += 1
            return
        self._used["not_in_binary"] += 1
        self._calls(inlined or (), (function,), 0, 0, copies)
        self._unnamed_callers(function, "unknown_copy", unknown)
        known = 0 if inlined is None else -1 if unknown else 1          # -1: also in a function that the export doesn't have
        self._put("absent", function, self._source, known, inlined.tobytes() if inlined is not None and known > 0 else b"", via)

    def _open_call(self, row: dict[str, Any]) -> None:
        """A function has calls through a pointer that the export lacks. They have no place, so no row can close them.

        The calls of a function that the export doesn't have can still be to any function that it has.
        """
        _basis(row["basis"])
        if row["basis"] not in self._open_calls and len(self._open_calls) >= BASES:
            raise ValueError(f"more than {BASES} different texts in basis: it names the method, not the place")
        calls = _calls(row)
        if self._id(row["caller"]) is None:
            self._ignored["unknown_caller"] += 1
            self._hidden_calls[self._name] += calls
            return
        self._used["open_call"] += 1
        self._open_calls[row["basis"]] += calls
        self._opened.append(Unresolved(row["caller"], kind="pointer"))
        self._waiting += 300

    def _open_calls_without_caller(self, row: dict[str, Any]) -> None:
        """Code that may belong to no function of the export has calls through a pointer. They may be to any function."""
        _basis(row["basis"])
        self._hidden_calls[self._name] += _calls(row)
        self._used["open_calls_without_caller"] += 1

    def _inlined(self, keys: Any) -> tuple[array[int] | None, int]:
        return (None, 0) if keys is None else self._find(keys, "inlined_at")

    # -- callers without a name -------------------------------------------------------------------------
    def _gaps(self) -> Iterator[Gap]:
        """One gap for each function that a binary shows a caller of without a name, or can't rule one out for."""
        for (source, what, digest), calls in self._sets_unnamed.items():
            targets = array("I")
            targets.frombytes(self._stage.execute("SELECT targets FROM lists WHERE digest=?", (digest,)).fetchone()[0])
            self._stage.executemany(_COUNT, ((target, source, what, calls) for target in targets))
        names, texts = tuple(_UNNAMED), tuple(_UNNAMED.values())
        for key, found in groupby(self._stage.execute(
                "SELECT key,source,what,number FROM functions f CROSS JOIN unnamed u ON u.function=f.id "
                "WHERE what<? OR NOT (is_virtual=1 OR is_virtual<>0 AND rank=0) ORDER BY key,source,what",
                (_WHAT["without_key"],)), key=itemgetter(0)):
            rows = list(found)
            self._unnamed.update({names[what] for _, _, what, _ in rows})
            self._unnamed_functions += 1
            shown = sum(number for _, _, what, number in rows if what <= _WHAT["without_key"])
            by_binary = [f"{self._names[source]}: " + ", ".join(f"{texts[what]}: {number}" for _, _, what, number in told)
                         for source, told in groupby(rows, key=itemgetter(1))]
            yield Gap("caller_not_named_in_binary", key, detail="; ".join(
                (f"references without a named caller in build {self._builder._identity['build']}: {shown}", *by_binary)))

    # -- closing calls ----------------------------------------------------------------------------------
    def _close_calls(self, exported: int) -> None:
        """Take the open calls out of the export's list whose targets are all known. ``exported``: size of its calls."""
        stage = self._stage
        if stage.execute("SELECT 1 FROM places LIMIT 1").fetchone() is None:
            return
        stage.executemany(
            "INSERT INTO open VALUES(?,?,?,?,?,?) ON CONFLICT DO UPDATE SET calls=calls+excluded.calls",
            ((caller, self._file(path), line, key, calls, kind) for caller, path, line, key, calls, kind in stage.execute(
                "SELECT f.id,u.path,u.line,u.key,u.calls,u.kind FROM unresolved u JOIN functions f USING(key) WHERE u.line>0")))
        held: list[tuple[Any, ...]] = []
        for place, found in groupby(stage.execute(
                "SELECT caller,file,line,source,list,state,calls,kind FROM places LEFT JOIN open USING(caller,file,line) "
                "ORDER BY caller,file,line"), key=itemgetter(0, 1, 2)):
            rows = list(found)
            lists = {row[4] for row in rows if row[4]}
            if rows[0][6] is None:
                self._not_open += len(rows)
                continue
            self._disagreements["complete_lists_differ"] += len(lists) > 1
            reason = self._why_open(rows, lists)
            if len(lists) < 2 and any(not row[5] for row in rows):
                held.append((*place, *(lists or (b"",)), reason))
                if len(held) >= 50_000:
                    stage.executemany("INSERT INTO closing VALUES(?,?,?,?,?)", held)
                    held.clear()
            else:
                self._left_open[reason] += 1
        stage.executemany("INSERT INTO closing VALUES(?,?,?,?,?)", held)
        self._compare(exported)
        for caller, file, line, reason, key in stage.execute(
                "SELECT caller,file,line,reason,key FROM closing JOIN open USING(caller,file,line)"):
            if reason:
                self._left_open[reason] += 1
                continue
            for call in stage.execute("SELECT target,path,line,kind,arguments FROM unresolved WHERE key=? AND line=?",
                                      (key, line)).fetchall():
                if self._file(call[1]) == file:
                    stage.execute("DELETE FROM unresolved WHERE key=? AND target=? AND path=? AND line=? AND kind=? AND arguments=?",
                                  (key, *call))
                    target, path, _, kind, arguments = call
                    stage.execute("INSERT INTO closed SELECT DISTINCT caller,?,?,line,?,?,via FROM places "
                                  "WHERE caller=? AND file=? AND line=?",
                                  (target, self._builder._files[path], kind, arguments, caller, file, line))
                    self._closed += 1

    def _why_open(self, rows: list[tuple[Any, ...]], lists: set[bytes]) -> str:
        """Why the rows about one place don't close its open call. Empty: they do, if the export doesn't object."""
        if rows[0][6] > 1:
            return "several_open_calls"
        if rows[0][7] not in _CLOSABLE:
            return "not_a_pointer_or_virtual_call"
        if len(lists) > 1:
            return "complete_lists_differ"
        if state := min((row[5] for row in rows if row[5]), default=0):
            return _OPEN[state]
        if not self.binaries:
            return "binaries_not_listed"
        if self._all != {row[3] for row in rows}:
            return "binary_without_row"
        return "" if lists else "no_targets"

    def _compare(self, exported: int) -> None:
        """Leave a call open if the export has a target for it that isn't listed, or another call on its line."""
        stage, edges = self._stage, self._builder._edges
        concerned = bytearray(len(self._target))
        for caller, in stage.execute("SELECT DISTINCT caller FROM closing"):
            concerned[caller] = 1
        file_of = {number: self._file(path) for path, number in self._builder._files.items()}

        @lru_cache(64)
        def members(digest: bytes) -> frozenset[int]:
            found = array("I")
            if digest:
                found.frombytes(stage.execute("SELECT targets FROM lists WHERE digest=?", (digest,)).fetchone()[0])
            return frozenset(found)

        problems: dict[tuple[int, int, int], str] = {}
        edges.seek(0)
        at = 0
        while data := edges.read(min(RAW.size * _CHUNK, exported - at)):
            at += len(data)
            for source, target, kind, file, line, _ in RAW.iter_unpack(data):
                if not concerned[source] or not line or kind != _POINTER and kind not in _VIRTUAL:
                    continue
                place = source, file_of[file], line
                row = stage.execute("SELECT list FROM closing WHERE caller=? AND file=? AND line=?", place).fetchone()
                if row is None:
                    continue
                if kind in _VIRTUAL:
                    problems.setdefault(place, _OTHER_CALL)
                elif target not in members(row[0]):
                    problems[place] = _NOT_LISTED
        edges.seek(0, 2)
        for place, problem in problems.items():
            self._disagreements[_NOT_LISTED] += problem == _NOT_LISTED
            stage.execute("UPDATE closing SET reason=? WHERE caller=? AND file=? AND line=? AND reason=''", (problem, *place))

    # -- the store --------------------------------------------------------------------------------------
    def settle(self, store: sqlite3.Connection, ids: array[int], files: array[int], vias: array[int],
               compared: FromBinaries) -> dict[str, Any]:
        """Write what the evidence says beside the calls and return the totals. The arrays give the final numbers."""
        stage = self._stage
        for name, final in (("final", ids), ("final_file", files), ("final_via", vias)):
            stage.create_function(name, 1, final.__getitem__)
        store.executemany("INSERT INTO evidence VALUES(?,?,?,?,?,?,?)", (
            (number, header["binary"], header["binary_sha256"], header["symbols_sha256"], header["tool"], header["tool_version"],
             digest) for number, ((header, _), digest) in enumerate(zip(self.sources, self._hashes, strict=True))))
        for digest, content in stage.execute("SELECT digest,targets FROM lists WHERE digest IN (SELECT list FROM set_calls)"):
            targets = _final(content, ids)
            stage.execute("INSERT INTO ranked VALUES(?,?,?)", (hashlib.sha256(targets).digest(), targets, digest))
        for number, (targets, digest) in enumerate(stage.execute("SELECT targets,list FROM ranked ORDER BY digest")):
            store.execute("INSERT INTO target_sets VALUES(?,?)", (number, targets))
            stage.execute("INSERT INTO ranks VALUES(?,?)", (digest, number))
        store.executemany("INSERT INTO set_calls VALUES(?,?,?,?,?)", stage.execute(
            "SELECT final(caller) c,id,final_file(file) p,line,final_via(via) v FROM set_calls JOIN ranks USING(list) "
            "ORDER BY c,id,p,line,v"))
        store.executemany("INSERT INTO closed_calls VALUES(?,?,?,?,?,?,?)", stage.execute(
            "SELECT final(caller) c,target,final_file(file) p,line,kind,arguments,final_via(via) v FROM closed "
            "ORDER BY c,target,p,line,kind,arguments,v"))
        store.executemany("INSERT INTO not_in_binary VALUES(?,?,?)", (
            (function, _final(inlined, ids) if known else None, via) for function, known, inlined, via in stage.execute(
                "SELECT DISTINCT final(function) f,copies>0 k,inlined,final_via(via) v FROM absent ORDER BY f,v,k,inlined")))
        return self._totals(store, compared, *self._lift(store, ids, vias, compared.doubted))

    def _lift(self, store: sqlite3.Connection, ids: array[int], vias: array[int], doubted: bytearray) -> tuple[int, dict[str, int], int]:
        """Lift the gap of each function whose callers are all known, in every binary of the build."""
        gap = _callers_not_recorded(store, len(ids))
        # A shared library has its own copies of what its headers define, and its own calls of them.
        listed = {_file_name(header["binary"]) for header, _ in self.sources}
        unlisted = any("shared_libraries" not in header or not listed.issuperset(map(_file_name, header["shared_libraries"]))
                       for header, _ in self.sources)
        kept: Counter[str] = Counter()
        lifted = without = 0
        for staged, found in groupby(self._stage.execute(
                "SELECT function,source,rows,state,others,via,EXISTS(SELECT 1 FROM absent a WHERE a.function=c.function "
                "AND a.source=c.source AND (a.copies<0 OR a.copies>0 AND a.inlined<>c.inlined)), "
                "EXISTS(SELECT 1 FROM unnamed u WHERE u.function=c.function AND u.what<=?) "
                "FROM callers c ORDER BY function,source", (_WHAT["unknown_caller_candidate"],)), key=itemgetter(0)):
            rows, function = list(found), ids[staged]
            reason = "listed_twice" if any(row[2] > 1 for row in rows) else _KEPT[min((row[3] for row in rows if row[3]), default=0)]
            if not reason:
                # The export's own calls stay, so this only says that something about the evidence is wrong.
                disagreement = ("inlined_copies_differ" if any(row[6] for row in rows) else
                                "source_call_not_referenced" if doubted[function] else
                                "target_without_reference" if self._target[staged] and not any(row[4] for row in rows) else "")
                if disagreement:
                    self._disagreements[disagreement] += 1
                reason = ("binaries_not_listed" if not self.binaries else
                          "binary_without_row" if self._all != {row[1] for row in rows} else
                          disagreement or ("unknown_caller" if rows[0][7] else
                                           "shared_libraries_not_listed" if unlisted and gap[function] == _OF_LIBRARY else ""))
            if not gap[function]:
                without += 1
            elif reason:
                kept[reason] += 1
            else:
                lifted += 1
                self._stage.executemany("INSERT INTO lifted VALUES(?,?)", {(function, vias[row[5]]) for row in rows})
        store.executemany("INSERT INTO lifted_gaps VALUES(?,?)", self._stage.execute("SELECT * FROM lifted ORDER BY function,via"))
        return lifted, dict(sorted(kept.items())), without

    def _totals(self, store: sqlite3.Connection, compared: FromBinaries, lifted: int, kept: dict[str, int],
                without: int) -> dict[str, Any]:
        cited: dict[int, dict[str, int]] = {}
        added = sorted(compared.cited.items())
        for name, rows in (("edges_added", added), *(
                (name, store.execute(f"SELECT via,count(*) FROM {table} GROUP BY via").fetchall())         # noqa: S608
                for name, table in (("calls_with_target_set", "set_calls"), ("open_calls_closed", "closed_calls"),
                                    ("gaps_lifted", "lifted_gaps"), ("functions_not_in_binary", "not_in_binary")))):
            for via, count in rows:
                cited.setdefault(via, {})[name] = count
        given = {header["binary_sha256"] for header, _ in self.sources}
        warnings = []
        if not self.binaries:
            warnings.append("which binaries the build consists of isn't known, so the evidence only added possible calls")
        warnings += [f"the binary {sha} of this build has no evidence, so no call was closed and no gap was lifted"
                     for sha in sorted(self.binaries - given)]
        warnings += [f"the evidence of {name} doesn't say that it lists every open call, so nothing is ruled out: convert the index "
                     "of that binary again" for name in self._without_open_calls]
        warnings += [f"{name} has {calls} calls whose targets aren't all known, in code that may belong to no function of the export. "
                     "They may be to any function, so nothing is ruled out" for name, calls in sorted(self._hidden_calls.items())]
        if self._unknown:
            warnings.append(f"{self._unknown.total()} function keys of the evidence aren't in the export")
        if self._unnamed_functions:
            warnings.append(f"{self._unnamed_functions} functions may have callers in the binaries that have no name here. Each has the "
                            "gap caller_not_named_in_binary, so nothing is ruled out below them")
        if self._disagreements.total():
            warnings.append(f"{self._disagreements.total()} times the evidence disagrees with the source or with itself; "
                            "those calls and gaps stay open")
        return {
            "binaries": [{**{name: header[name] for name in ("binary", "binary_sha256", "symbols_sha256", "tool", "tool_version")},
                          "file_sha256": digest} for (header, _), digest in zip(self.sources, self._hashes, strict=True)],
            "binaries_of_build": sorted(self.binaries),
            "rows_used": dict(sorted(self._used.items())), "rows_ignored": dict(sorted(self._ignored.items())),
            "unknown_keys": dict(sorted(self._unknown.items())),
            "edges_added": sum(count for _, count in added),
            "calls_with_target_set": store.execute("SELECT count(*) FROM set_calls").fetchone()[0],
            "open_calls_closed": self._closed, "open_calls_left_open": dict(sorted(self._left_open.items())),
            "call_rows_without_open_call": self._not_open, "open_calls_added": self._open_calls.total(),
            "open_calls_added_by_basis": dict(sorted(self._open_calls.items())),
            "open_calls_without_caller": self._hidden_calls.total(),
            "gaps_lifted": lifted, "gaps_kept": kept, "functions_without_that_gap": without,
            "functions_with_unnamed_callers": dict(sorted(self._unnamed.items())),
            "disagreements": {name: count for name, count in sorted(self._disagreements.items()) if count},
            "by_source": {store.execute("SELECT text FROM vias WHERE id=?", (via,)).fetchone()[0]: counts
                          for via, counts in sorted(cited.items())},
            "warnings": warnings}


def _fields(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    found = dict(pairs)
    if len(found) < len(pairs):
        raise ValueError("a field is there twice")
    return found


_decode = json.JSONDecoder(object_pairs_hook=_fields).decode


def _parsed(line: bytes) -> Any:
    return _decode(line.decode("utf-8"))


def _header(path: Path, expected: dict[str, str]) -> dict[str, Any]:
    with path.open("rb") as stream:
        line = stream.readline()
    try:
        header = _parsed(line)
        if type(header) is not dict:
            raise ValueError("the first line isn't a header")
        for name, value in expected.items():
            if header.get(name) != value:
                raise ValueError(f"{name} is {header.get(name)!r} and must be {value!r}")
        if header.keys() - _MORE != _HEADER:
            raise ValueError(f"a header needs exactly these fields: {', '.join(sorted(_HEADER))}, and can have {', '.join(sorted(_MORE))}")
        libraries = header.get("shared_libraries")
        if "shared_libraries" in header and not (type(libraries) is list and all(type(name) is str and _file_name(name) for name in libraries)):
            raise ValueError("shared_libraries must be a list of file names")
        if type(header.get("open_calls_listed", False)) is not bool:
            raise ValueError("open_calls_listed must be true or false")
        _sha(header["binary_sha256"], "binary_sha256")
        if header["symbols_sha256"] is not None:
            _sha(header["symbols_sha256"], "symbols_sha256")
        if not all(type(header[name]) is str and 0 < len(header[name]) <= BASIS_CHARS for name in ("tool", "tool_version", "binary")):
            raise ValueError(f"tool, tool_version and binary must be texts of at most {BASIS_CHARS} characters")
    except ValueError as exc:
        raise ValueError(f"{path}, line 1: {exc}") from exc
    found: dict[str, Any] = header
    return found


def _file_name(path: str) -> str:
    return path.replace("\\", "/").rpartition("/")[2].strip().casefold()


def _basis(text: Any) -> None:
    if type(text) is not str or not 0 < len(text) <= BASIS_CHARS:
        raise ValueError(f"basis must be a text of at most {BASIS_CHARS} characters")


def _sha(value: Any, what: str) -> str:
    if type(value) is not str or not _SHA.fullmatch(value):
        raise ValueError(f"{what} must be 64 lower-case hexadecimal digits, not {value!r}")
    return value


def _count(value: Any, what: str) -> int:
    if type(value) is not int or not 0 <= value < 1 << 32:
        raise ValueError(f"{what} must be a whole number from 0, not {value!r}")
    return value


def _calls(row: dict[str, Any]) -> int:
    if not (calls := _count(row["calls"], "calls")):
        raise ValueError("calls must be at least 1")
    return calls


def _told(exc: Exception) -> str:
    return f"field {exc} is missing" if isinstance(exc, KeyError) else str(exc)


def _final(content: bytes, ids: array[int]) -> bytes:
    staged = array("I")
    staged.frombytes(content)
    return packed(sorted(ids[number] for number in staged))


def _callers_not_recorded(store: sqlite3.Connection, count: int) -> bytearray:
    """The functions that such a gap is about: by itself, by name or by file. ``_OF_LIBRARY`` if one says that a library may call it."""
    found = bytearray(count)
    for function, file, name in store.execute("SELECT DISTINCT function,file,name FROM gaps WHERE kind='callers_not_recorded'"):
        if name:
            for number, in store.execute("SELECT id FROM functions WHERE short=?", (short_name(name),)):
                found[number] = 1
        elif function >= 0:
            found[function] = 1
        elif file:
            for number, in store.execute("SELECT id FROM functions WHERE file=?", (file,)):
                found[number] = 1
    for function, in store.execute("SELECT function FROM gaps WHERE kind='callers_not_recorded' AND detail IN (?,?)",
                                   (CALLED_BY_LIBRARY, WRITTEN_FOR_LIBRARY)):
        found[function] = _OF_LIBRARY
    return found


__all__ = ["SCHEMA", "Evidence"]
