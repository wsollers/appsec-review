"""What this run's build really contains, read from its indexed symbol tables and debug information.

Three jobs looked at the same files. They are joined by the SHA-256 of the file:

* ``job_post_build_security_assessment`` has the build ID, the kind of file and the build commands;
* ``job_cpp_compiled_analysis`` has the symbol table of every program, library and object file;
* ``job_debug_symbol_indexing`` has functions with address ranges, inlined copies and source places.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator, Mapping
from contextlib import closing
from dataclasses import dataclass, field
import hashlib
import json
import re
import sqlite3
from typing import Any

from appsec_review.jobs.artifacts import (
    BUILD_SECURITY,
    CPP_BINARY_SYMBOLS,
    DEBUG_RAW_ARTIFACT_REFS,
    NORMALIZED_SYMBOLS,
    SYMBOL_COVERAGE,
)

from .records import Inputs

IMAGE, ARCHIVE, OBJECT = "image", "archive", "object"
_KINDS = {"executable": IMAGE, "pie_executable": IMAGE, "shared_library": IMAGE, "dll": IMAGE, "dylib": IMAGE,
          "archive": ARCHIVE, "object": OBJECT}
#: Options that change the code. Include paths, warnings, inputs and outputs are left out.
_CODE_OPTIONS = ("-O", "-D", "-U", "-std=", "-f", "-m", "-g", "--target=", "-target", "-disable-llvm-passes")
#: A copy the compiler made of a function, for example ``f.part.0`` or ``f.cold``.
CLONE = re.compile(r"\.(?:part|isra|constprop|cold|lto_priv|llvm|specialized|resume|destroy|cleanup)(?:\.[\w.]+)?$")
_LIMIT_GAP = re.compile(r"\bmax_\w+|\b\w+_limit\b")


@dataclass(frozen=True, slots=True)
class DebugFunction:
    """One function the debug information of a file describes. ``ranges`` is empty when it has no code of its own."""

    name: str
    mangled: bool
    qualified_name: str
    ranges: tuple[tuple[int, int], ...]
    path: str | None
    line: int | None
    unit: str | None
    mapping: str
    identity: str
    source_identity: str | None
    inlined: tuple[tuple[str, tuple[tuple[int, int], ...]], ...] = ()


@dataclass
class Binary:
    sha256: str
    name: str = ""
    role: str = ""
    kind: str | None = None
    build_id: str | None = None
    delivery: str | None = None
    #: ``complete``, ``incomplete``, ``empty`` or ``missing``.
    symbol_table: str = "missing"
    #: ``usable``, ``limited``, ``indexed_as_another_file``, ``none`` or ``missing``.
    debug: str = "missing"
    debug_gap: str | None = None
    left_out: int = 0
    symbols: dict[str, list[tuple[str, int]]] = field(default_factory=lambda: defaultdict(list))
    functions: dict[str, list[DebugFunction]] = field(default_factory=lambda: defaultdict(list))
    identities: set[str] = field(default_factory=set)
    sources: list[Mapping[str, str]] = field(default_factory=list)
    unit: str | None = None
    flags: str | None = None
    linked_into: set[str] = field(default_factory=set)

    def add_source(self, source: Mapping[str, str]) -> None:
        if source not in self.sources:
            self.sources.append(source)


@dataclass
class BinaryEvidence:
    binaries: dict[str, Binary] = field(default_factory=dict)
    #: The options one compiler call used, by their digest.
    flags: dict[str, dict[str, Any]] = field(default_factory=dict)
    #: Whether build commands were available at all.
    commands: bool = False
    _definers: dict[str, list[Binary]] | None = None
    _images: dict[str, frozenset[str]] = field(default_factory=dict)

    def role(self, role: str) -> list[Binary]:
        return sorted((row for row in self.binaries.values() if row.role == role), key=lambda row: (row.name, row.sha256))

    @property
    def images(self) -> list[Binary]:
        return self.role(IMAGE)

    def compiled(self, name: str) -> list[Binary]:
        """The object files that define this symbol."""
        if self._definers is None:
            self._definers = defaultdict(list)
            for row in self.role(OBJECT):
                for symbol in row.symbols:
                    self._definers[symbol].append(row)
        return self._definers.get(name, [])

    def images_of(self, item: Binary) -> frozenset[str]:
        """The programs and shared libraries this object file or archive was linked into."""
        if item.sha256 in self._images:
            return self._images[item.sha256]
        found, pending, seen = set(), [item.sha256], {item.sha256}
        while pending:
            for name in self.binaries[pending.pop()].linked_into:
                if name in seen or name not in self.binaries:
                    continue
                seen.add(name)
                pending.append(name)
                if self.binaries[name].role == IMAGE:
                    found.add(name)
        self._images[item.sha256] = frozenset(found)
        return self._images[item.sha256]

    def add_flags(self, arguments: list[str], source: Mapping[str, str]) -> str:
        options = code_options(arguments)
        key = hashlib.sha256(json.dumps(options).encode()).hexdigest()[:16]
        compiler = next(iter(arguments), None)
        row = self.flags.setdefault(key, {"flags": key, "compiler": None if (compiler or "-").startswith("-") else compiler,
                                          "options": options, "sources": []})
        if source not in row["sources"]:
            row["sources"].append(source)
        return key


def code_options(arguments: list[str]) -> list[str]:
    """The options that change the generated code, in order. ``-target x`` keeps its value."""
    kept, take = [], False
    for item in arguments:
        if take or item.startswith(_CODE_OPTIONS):
            kept.append(item)
        take = item == "-target"
    return kept


def _entities(database: sqlite3.Connection, kinds: tuple[str, ...]) -> Iterator[tuple[str, str, str, dict[str, Any]]]:
    marks = ",".join("?" * len(kinds))
    for row in database.execute(
            f"SELECT identity, kind, name, payload_json FROM entities WHERE kind IN ({marks}) ORDER BY identity", kinds):
        yield row[0], row[1], row[2], json.loads(row[3])


def _tail(path: str) -> str:
    """A build file's path below its build folder."""
    return path.rsplit("/build/", 1)[-1].removeprefix("build/")


def _binary(evidence: BinaryEvidence, sha256: str, source: Mapping[str, str]) -> Binary:
    row = evidence.binaries.setdefault(sha256, Binary(sha256))
    row.add_source(source)
    return row


def _read_build(evidence: BinaryEvidence, database: sqlite3.Connection, source: Mapping[str, str]) -> None:
    by_identity: dict[str, str] = {}
    by_native: dict[str, str] = {}
    for identity, _kind, name, payload in _entities(database, ("executable", "library", "object_file")):
        # Archive members and libraries of the loader are listed too. They are not files of this build.
        if not isinstance(payload.get("sha256"), str) or payload.get("kind") not in _KINDS:
            continue
        row = _binary(evidence, payload["sha256"], source)
        row.name = _tail(str(payload.get("path") or name))
        row.kind, row.role = payload["kind"], _KINDS[payload["kind"]]
        row.build_id = payload.get("build_id")
        row.identities.add(identity)
        by_identity[identity] = row.sha256
        by_native[str(payload.get("artifact_id"))] = row.sha256
    for start, end in database.execute("SELECT source_id, target_id FROM relations WHERE kind = 'LINKS_INTO'"):
        if start in by_identity and end in by_identity:
            evidence.binaries[by_identity[start]].linked_into.add(by_identity[end])
    for _identity, _kind, _name, payload in _entities(database, ("build_action",)):
        evidence.commands = True
        if payload.get("classification") != "compiler":
            continue
        inputs = [str(row.get("path", "")) for row in payload.get("discovered_inputs", ())]
        units = [path.removeprefix("source/") for path in inputs if path.startswith("source/")]
        flags = evidence.add_flags([str(item) for item in payload.get("argv", ())], source)
        for artifact in payload.get("linked_artifact_ids", ()):
            if artifact in by_native:
                row = evidence.binaries[by_native[artifact]]
                row.flags, row.unit = flags, units[0] if len(units) == 1 else None


def _read_symbols(evidence: BinaryEvidence, database: sqlite3.Connection, source: Mapping[str, str],
                  names: frozenset[str]) -> None:
    """Keep the rows of functions the inventory names, and of the copies a compiler made of them."""
    files: dict[str, Binary] = {}
    for identity, kind, name, payload in _entities(database, ("executable", "library", "object_file")):
        if not isinstance(payload.get("sha256"), str):
            continue
        row = _binary(evidence, payload["sha256"], source)
        path = str(payload.get("path") or name)
        row.name = row.name or _tail(path)
        row.role = row.role or (OBJECT if kind == "object_file" else ARCHIVE if path.endswith((".a", ".lib")) else IMAGE)
        row.identities.add(identity)
        tool = (payload.get("tools") or {}).get("nm") or {}
        row.symbol_table = ("incomplete" if tool.get("exit_code") != 0 or tool.get("output_truncated")
                            else "complete" if payload.get("symbols") else "empty")
        files[str(payload.get("artifact_id"))] = row
    for text, payload in database.execute("SELECT text, payload_json FROM entities WHERE kind = 'symbol' ORDER BY identity"):
        parts = text.split(" ")
        # A symbol table line is "name type address size". Anything else is a heading.
        if len(parts) < 3 or len(parts[1]) != 1:
            continue
        name = parts[0]
        if name not in names and CLONE.sub("", name) not in names:
            continue
        row = files.get(str(json.loads(payload).get("artifact_id")))
        if row is None or parts[1] not in "TtWwi":
            continue
        try:
            row.symbols[name].append((parts[1], int(parts[2], 16)))
        except ValueError:
            row.symbol_table = "incomplete"


def _ranges(payload: Mapping[str, Any]) -> tuple[tuple[int, int], ...]:
    return tuple((row["start"], row["end"]) for row in payload.get("address_ranges", ()) if row["end"] > row["start"] > 0)


def _read_debug(evidence: BinaryEvidence, database: sqlite3.Connection, source: Mapping[str, str]) -> None:
    rows: dict[str, dict[str, dict[str, tuple[str, dict[str, Any]]]]] = defaultdict(lambda: defaultdict(dict))
    for identity, artifact, kind, key, name, text in database.execute(
            "SELECT r.identity, r.artifact_identity, r.record_kind, r.native_key, e.name, e.payload_json "
            "FROM debug_symbol_records r JOIN entities e ON e.identity = r.identity "
            "WHERE r.record_kind IN ('compilation_unit', 'symbol', 'inline_frame') ORDER BY r.identity"):
        rows[artifact][kind][key] = identity, {**json.loads(text), "name": name}
    for artifact, kinds in sorted(rows.items()):
        some = next(iter(next(iter(kinds.values())).values()))[1]
        about = some.get("debug_evidence") or {}
        row = _binary(evidence, str(some["artifact_sha256"]), source)
        row.name = row.name or _tail(str(about.get("path") or artifact))
        row.role = row.role or {"executable": IMAGE, "library": IMAGE}.get(str(about.get("kind")), OBJECT)
        row.delivery = about.get("delivery_status")
        row.identities.add(artifact)
        row.debug = "usable" if kinds.get("symbol") else "none"
        units = {key: payload.get("source_path") for key, (_id, payload) in kinds.get("compilation_unit", {}).items()}
        row.left_out += sum(int(payload.get("filtered_third_party_records") or 0)
                            for _id, payload in kinds.get("compilation_unit", {}).values())
        copies: dict[Any, list[tuple[str, tuple[tuple[int, int], ...]]]] = defaultdict(list)
        for key, (_id, payload) in sorted(kinds.get("inline_frame", {}).items()):
            copies[payload.get("abstract_origin")].append((_enclosing(key, kinds), _ranges(payload)))
        for key, (identity, payload) in sorted(kinds.get("symbol", {}).items()):
            linkage = payload.get("linkage_name")
            function = DebugFunction(
                str(linkage or payload["name"]), bool(linkage),
                str(payload.get("qualified_name") or payload["name"]), _ranges(payload), payload.get("source_path"),
                payload.get("line"), units.get(str(payload.get("parent_key"))), str(payload.get("source_mapping")),
                identity, payload.get("source_identity"), tuple(copies.pop(payload.get("native_offset"), ())))
            row.functions[function.name].append(function)


def _enclosing(key: str, kinds: Mapping[str, Mapping[str, tuple[str, dict[str, Any]]]]) -> str:
    """The function an inlined copy was put into."""
    seen: set[str] = set()
    while key in kinds["inline_frame"] and key not in seen:
        seen.add(key)
        key = str(kinds["inline_frame"][key][1].get("parent_key"))
    owner = kinds.get("symbol", {}).get(key)
    return str(owner[1].get("linkage_name") or owner[1]["name"]) if owner else "(not named)"


def _debug_state(evidence: BinaryEvidence, inputs: Inputs) -> None:
    """Apply what the debug-symbol job says about the debug information of each file."""
    files: dict[str, str] = {}
    another: set[str] = set()
    for parsed in inputs.parsed(DEBUG_RAW_ARTIFACT_REFS, dict, "a file indexed under another file's name is not recognised"):
        for item in parsed.value.get("artifacts", ()):
            digest = (item.get("binary") or {}).get("sha256")
            if isinstance(digest, str):
                files[str(item.get("artifact_identity"))] = digest
                if item.get("deduplicated_of"):
                    another.add(digest)
    for parsed in inputs.parsed(SYMBOL_COVERAGE, dict, "it is unknown whether a file's debug information was cut short"):
        for item in parsed.value.get("coverage", ()):
            row = evidence.binaries.get(files.get(str(item.get("artifact_identity")), ""))
            if row is None:
                continue
            row.debug_gap = item.get("gap")
            row.add_source(parsed.source)
            if row.debug == "usable" and _LIMIT_GAP.search(str(item.get("gap") or "")):
                row.debug = "limited"
            elif row.debug == "missing":
                row.debug = "none"
    for digest in another:
        if digest in evidence.binaries and evidence.binaries[digest].debug != "usable":
            evidence.binaries[digest].debug = "indexed_as_another_file"


def load_binaries(inputs: Inputs, names: frozenset[str]) -> BinaryEvidence:
    """``names`` are the linkage names of the inventory. Other symbol table rows are not kept."""
    evidence = BinaryEvidence()
    steps = (
        (BUILD_SECURITY, "build IDs and compiler options of the built files are unknown",
         lambda database, source: _read_build(evidence, database, source)),
        (CPP_BINARY_SYMBOLS, "the symbol tables of the built files are unknown",
         lambda database, source: _read_symbols(evidence, database, source, names)),
        (NORMALIZED_SYMBOLS, "address ranges, inlined copies and source places of the built files are unknown",
         lambda database, source: _read_debug(evidence, database, source)),
    )
    for artifact, missing, read in steps:
        for item, source in inputs.files(artifact, missing):
            try:
                with closing(item.connect_sqlite()) as database:
                    read(database, source)
            except Exception as error:  # noqa: BLE001 - the other evidence is still useful
                inputs.unreadable(source, error)
    _debug_state(evidence, inputs)
    for row in evidence.binaries.values():
        row.role = row.role or OBJECT
    return evidence
