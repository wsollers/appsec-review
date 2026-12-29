"""The structure lane (T-107, ``facts.structure``): processes, libraries and links from build evidence.

Design: docs/architecture/dfd-and-threat-model-generation.md sections 4.1, 6.2 and 7. The lane is a
pure function over an ``EvidenceView``. It never opens a file, a shard or the target, and a name
read from the target is only ever a value in a fact: never code, a path to open, or an id.

What it reads, and the producer shapes it relies on (file:line at the commit this was written on):

``job_target_catalog/build_units`` - entity kind ``build_action``, one per build unit
(jobs/job_target_catalog/job.py:584-589; the payload is the whole build target).
  - ``build_unit_id``, ``root`` (jobs/build_discovery.py:717-724; ``"."`` is the target root);
  - ``build_points`` (jobs/build_discovery.py:518), each ``{name, kind, evidence, sources, ...}``
    (jobs/build_points.py:78-85), and ``product_type`` on an Xcode ``native_target``
    (jobs/build_points.py:1043-1044).
  - Executable point kinds: ``executable`` (CMake :419-420, meson :979), ``bin`` (Cargo :698),
    ``main_package`` (Go :769), ``program`` (automake :1014), and the test executables ``test``
    (Cargo :709) and ``test_program`` (automake :1015).
  - Library point kinds: ``static_library``, ``shared_library``, ``module_library``, ``library``
    (CMake :422-424, meson :979-980), ``lib`` (Cargo :694), ``libtool_library`` (automake :1014).
  - The catalog publishes no dependency between build points, so no link is ever *declared*.

``job_target_catalog/components`` - entity kind ``component``; payload ``component_id``, ``root``
(jobs/job_target_catalog/job.py:297-303 and :445-449).

``job_artifact_indexing/artifact_catalog`` - entity kinds ``executable`` and ``library``
(jobs/job_artifact_indexing/job.py:69-85); payload ``workspace_path``, ``build_unit_id``
(:616-630). A target-intake artifact (``artifact_origin == "target-intake"``, :648-654) carries no
build unit, was not built by an accepted build, and is not a process here.

``job_artifact_indexing/artifact_relationships`` - relation ``LINKS_INTO`` from a link input to the
linked artifact, both artifact-catalog entity ids (jobs/job_artifact_indexing/job.py:864-890).

``job_language_build/build_actions`` - entity kinds ``executable`` and ``library``; payload
``workspace_path``, ``build_unit_id`` (jobs/job_language_build/job.py:1754-1765).

``job_cpp_compiled_analysis/cpp_build_graph`` - entity kinds ``executable`` and ``library`` with
payload ``path`` and ``project_id`` (jobs/job_cpp_compiled_analysis/job.py:481-491; ``project_id``
is ``cpp:<root>``, :908, and no ``build_unit_id`` is published), ``compile_unit`` with payload
``target_path`` (:466-475), and relations ``COMPILES_TO`` (compile unit to object, :492-499) and
``LINKS_INTO`` (link input to output, :500-509).

The capture inputs (``view.captured_builds``) - ``job_language_build/language_build_receipts``,
``job_codeql_analysis/codeql_plan_and_summary`` and ``job_codeql_analysis/codeql_database``. A build
run by a script publishes no compile graph, and the catalog gives it no root, so what it compiled is
known only from the CodeQL database captured while it ran.

``job_post_build_security_assessment/build_security`` - entity kinds ``executable`` and ``library``,
one per inspected binary; payload ``run_path``, ``sha256``, ``format``, ``dependencies`` (the
libraries the loader is asked for: the PE import table or ELF ``DT_NEEDED``), ``imports``,
``headers`` and ``build_id``. Optional. It does not list delay-loaded libraries.

``job_debug_symbol_indexing/normalized_symbols`` (``view.symbol_binaries``) - which built binaries hold
debug records (PDB or DWARF) of a target file, by artifact-catalog entity id. Optional.

``view.captured_sources`` - the text of a program's own files, from the CodeQL database. Optional.

Relation convention: an index relation is not an entity. The job's view presents a relation as an
``EvidenceRecord`` whose ``entity_kind`` is the relation type (``LINKS_INTO``, ``COMPILES_TO``) and
whose payload is ``{"source_id": <entity id>, "target_id": <entity id>, ...relation payload}``;
``view.entities(producer, output_kind, "LINKS_INTO", limit=...)`` lists them.

Decisions:

- Every fact here has ``Basis.DECLARED``, except a link known only from a name in source code, which
  has ``Basis.DERIVED``: ``VERIFIED_SEMANTIC`` is reserved for code-graph facts.
  The ``built`` attribute, not the basis, separates an artifact an accepted build produced
  (``True``) from a build point that is only declared (``False``).
- ``native_identity`` is ``{"build_unit_id", "name"}``. A process name is the artifact file name or
  build-point name without directory and without ``.exe``. A library name additionally loses a
  library suffix (``.a``, ``.la``, ``.lib``, ``.rlib``, ``.dll``, ``.dylib``, ``.so[.N...]``) and,
  only then, a leading ``lib``, so ``add_library(foo)`` and ``libfoo.a`` are one library. A declared
  and a built thing of one unit and name are therefore one fact carrying both citations.
- A ``cpp_build_graph`` artifact has no build unit. It joins the one fact of the same kind and name
  the other inputs established; with no such fact, or more than one, it is its own fact identified
  by ``{"project_id", "name"}`` with ``build_unit_id: None``.
- A program of a captured build carries the CodeQL scope that read the capture in
  ``codeql_scope_ids``. When no other evidence lists the program's sources it also carries the
  target files in the capture as ``unit_source_paths``. That list is per build: when a build made
  several programs each of them carries it, so it is kept apart from ``source_paths``.
- A program that is only declared, in a build unit that was captured, says in ``capture_match`` when
  the capture does not show it: ``absent`` (the capture has files of its language but none of its
  own), ``other_language`` (it has no file of a language the program is written in) or
  ``unconfirmed`` (the capture could not be read in full, or the program's own files are not all
  known). A program of a unit without a capture has neither this nor a scope: nothing is known.
- MSBuild names a product after its project unless the project says otherwise. A built program or
  library that lists no sources of its own therefore takes the source list of the one MSBuild
  project that makes a product of its name, when all projects of that name list the same files.
  The catalog's ``build-targets.json`` holds these lists complete, with the project files. Without
  it the index is used, which keeps the first ``MAX_INDEXED_ITEMS`` files of a project.
- A project reference to a library project is a link, from the built library or, when the build
  shows no such product, from a library fact with ``built: False`` that stands for the project. A
  reference that depends on a condition, or that names no project of the catalog, makes no link and
  is counted in one gap with scope ``PROJECT_REFERENCE_SCOPE``.
- A program or library links every library of the build that its import table names; the link
  carries ``link_basis: import_table``. A name that matches several built libraries makes no link
  and is counted.
- A library loaded while the program runs is not in the import table. When a file the program itself
  lists calls a library loader and holds the file name of a dynamic library of the build in a string,
  the program gets a weaker link, ``link_basis: named_at_run_time``, with that file in ``named_in``.
- A file of a captured build that no program or library lists belongs to the one built binary whose
  debug symbols name it. The path is added to ``source_paths`` and, as its basis, listed in
  ``symbol_source_paths``. The binary is found by its recorded artifact identity, never by name.
  Object files don't count, and neither do test programs that are left out. When several binaries, or
  one this lane doesn't know, hold the file, nothing is decided and the file is counted. A binary
  without debug symbols, or whose symbols don't name all its files, can't object: a file it shares
  with one binary whose symbols do name it goes to that one.
- ``<name>_<suffix>`` is an alias of ``<name>`` when both lie in one folder and have the same link
  stamp, loaded libraries and imports, and nothing declares or makes the longer name.
- A built program or library with a known import table that no declaration, project, source list or
  debug symbol names and that loads no library the build compiled gets no files at all: ``sources_unknown``. It
  needs another file of the build that is tied to sources; otherwise nothing is known better.
- A file that only other programs' projects list is left out of the ``unit_source_paths`` of a
  program or library. One whose own project list is empty or cut keeps its whole build's files, and
  files of library projects stay with the whole build: a library can be linked without a reference.
  A program or library with debug symbols also doesn't get the files they show only in others.
- ``component_ids`` are the components whose root is the deepest one containing the unit root.
- ``test_only: True`` is set only from a build point of kind ``test`` or ``test_program``; no
  artifact producer publishes a test role, so it is otherwise omitted.
- Any other link is a ``LINKS_INTO`` relation from a library fact into a different process or library
  fact. A library with no link still yields its ``library`` fact and no link; unknowns are
  assembly's.
- Past ``max_processes`` the first processes in canonical identity order are kept, links into a
  dropped process are dropped with it, and the bound is a ``truncated`` gap.
- Index payloads are stored after ``retrieval.model.sanitize_producer_data``: a string holding a
  secret-like word arrives as ``"<redacted>"`` and deep nesting as ``"<truncated>"``. A build point
  or artifact whose name is such a marker is named ``redacted-name`` and identified by
  ``{"build_unit_id" | "project_id", "record"}``, where ``record`` is the entity id of the record
  that named it (``<entity id>#<index>`` for a build point, its position among the unit's build
  points), so two redacted names never become one process. Marker entries are dropped from the
  source paths. When any of this happened the lane reports one ``provenance_unavailable`` gap with
  scope ``structure.redacted`` and the number of names and paths affected.
"""
from __future__ import annotations

from dataclasses import dataclass, field, replace
import re
from typing import Any, Container, Iterable, Mapping, Sequence

from appsec_review.interchange import GapCode, producer_gap
from appsec_review.jobs.project_sources import could_name
from appsec_review.retrieval.model import EntityKind, RelationKind
from appsec_review.review.dispositions import SourceDispositions
from appsec_review.threat_model.contract import (
    CAPTURE_ABSENT, CAPTURE_OTHER_LANGUAGE, CAPTURE_UNCONFIRMED,
    Basis, EvidenceRecord, EvidenceRef, Fact, FactKind, InputLedgerRow, InputState, LaneResult, Limits, canonical,
    cite, cite_artifact, merge_evidence,
)
from appsec_review.threat_model.languages import runtime_family
from appsec_review.threat_model.msbuild_projects import MSBUILD_SYSTEMS
from appsec_review.threat_model.view import (
    CapturedBuild, EvidenceView, empty_gap, no_records_gap, open_input, truncated_gap, with_count,
)

LANE = "structure"
BUILD_UNITS = ("job_target_catalog", "build_units")
COMPONENTS = ("job_target_catalog", "components")
ARTIFACT_CATALOG = ("job_artifact_indexing", "artifact_catalog")
ARTIFACT_RELATIONSHIPS = ("job_artifact_indexing", "artifact_relationships")
BUILD_ACTIONS = ("job_language_build", "build_actions")
CPP_BUILD_GRAPH = ("job_cpp_compiled_analysis", "cpp_build_graph")
INPUTS = tuple(sorted((BUILD_UNITS, COMPONENTS, ARTIFACT_CATALOG, ARTIFACT_RELATIONSHIPS, BUILD_ACTIONS,
                       CPP_BUILD_GRAPH)))
CAPTURE_INPUTS = (("job_codeql_analysis", "codeql_database"), ("job_codeql_analysis", "codeql_plan_and_summary"),
                  ("job_language_build", "language_build_receipts"))
PROJECT_INPUT = ("job_target_catalog", "catalog_documents")
IMPORT_INPUT = ("job_post_build_security_assessment", "build_security")
SYMBOL_INPUT = ("job_debug_symbol_indexing", "normalized_symbols")

TEST_POINT_KINDS = frozenset({"test", "test_program"})
EXECUTABLE_POINT_KINDS = frozenset({"executable", "bin", "main_package", "program"}) | TEST_POINT_KINDS
LIBRARY_POINT_KINDS = frozenset({"static_library", "shared_library", "module_library", "library", "lib",
                                 "libtool_library"})
RULE_DECLARED = "structure.declared_build_point"
RULE_BUILT = "structure.built_artifact"
RULE_LINK = "structure.link_relation"
RULE_CAPTURED = "structure.captured_build_sources"
RULE_PROJECT = "structure.project_sources"
RULE_IMPORT = "structure.import_table"
RULE_RUNTIME = "structure.runtime_library_name"
RULE_ALIAS = "structure.same_linked_program"
IMPORT_TABLE, NAMED_AT_RUN_TIME = "import_table", "named_at_run_time"  # values of a link's ``link_basis``
MAX_INDEXED_ITEMS = 500  # items of one list that ``retrieval.model.sanitize_producer_data`` keeps
CAPTURED_SCOPE = "structure.captured_builds"
PROJECT_REFERENCE_SCOPE = "structure.project_references"
PROJECT_PRODUCT_SCOPE = "structure.project_products"
IMPORT_SCOPE = "structure.imported_libraries"
RUNTIME_SCOPE = "structure.runtime_libraries"
SOURCELESS_SCOPE = "structure.programs_without_sources"
SYMBOL_SCOPE = "structure.debug_symbols"
# What ``retrieval.model.sanitize_producer_data`` leaves in place of a withheld string.
INDEX_MARKERS = frozenset({"<redacted>", "<truncated>"})
REDACTED_NAME = "redacted-name"
REDACTED_SCOPE = "structure.redacted"

_ARTIFACT_KINDS = ((EntityKind.EXECUTABLE.value, FactKind.PROCESS), (EntityKind.LIBRARY.value, FactKind.LIBRARY))
_OBJECT_ID = f"asr:{EntityKind.OBJECT_FILE.value}:"
_LIBRARY_SUFFIX = re.compile(r"(?:\.(?:a|la|lib|rlib|dll|dylib)|\.so(?:\.\d+)*)$", re.IGNORECASE)
_DRIVE = re.compile(r"^[A-Za-z]:")
_DYNAMIC_SUFFIX = re.compile(r"(?:\.dll|\.dylib|\.so(?:\.\d+)*)$", re.IGNORECASE)
# A string, a character or a comment of C and C++: only the string has a group.
_LITERAL = re.compile(r'"((?:[^"\\\n]|\\.)*)"|\'(?:[^\'\\\n]|\\.)*\'|//[^\n]*|/\*.*?\*/', re.DOTALL)
_LOADER = re.compile(r"\b(?:LoadLibrary(?:Ex)?[AW]?|LoadPackagedLibrary|dlm?open|SDL_LoadObject|g_module_open)\s*\(")


@dataclass(slots=True)
class _Thing:
    kind: FactKind
    scope: str  # "build_unit_id" or "project_id"
    scope_id: str
    name: str
    evidence: list[EvidenceRef] = field(default_factory=list)
    artifact_paths: set[str] = field(default_factory=set)
    sources: set[str] = field(default_factory=set)
    symbol_sources: set[str] = field(default_factory=set)  # held by this binary alone, by its debug symbols
    codeql_scopes: set[str] = field(default_factory=set)
    unit_sources: set[str] = field(default_factory=set)
    foreign_sources: frozenset[str] = frozenset()  # listed only by the projects of other programs
    project_listed: bool = False  # ``sources`` is what its own project lists, not all it contains
    list_open: bool = False  # that project, or one it refers to, may have further files
    built: bool = False
    referenced: bool = False  # a library project no built product shows: only its files are known
    sourceless: bool = False  # nothing ties it to source files, not even its build
    capture_match: str | None = None  # why a capture of its build unit does not show it
    aliases: set[str] = field(default_factory=set)
    digests: set[tuple[str, str]] = field(default_factory=set)  # lower-case file name and SHA-256
    test_only: bool = False
    record: str | None = None  # set when the index withheld the name: the identity uses it instead

    @property
    def files(self) -> set[str]:
        return self.sources | self.symbol_sources

    @property
    def identity(self) -> dict[str, str]:
        if self.record is not None:
            return {self.scope: self.scope_id, "record": self.record}
        return {self.scope: self.scope_id, "name": self.name}


_Key = tuple[str, str, str, str]


@dataclass(slots=True)
class _Withheld:
    """How many names and paths the index had redacted or truncated."""
    count: int = 0


def _marked(value: str | None) -> bool:
    return value is not None and (value in INDEX_MARKERS or _file_name(value) in INDEX_MARKERS)


class _Reader:
    """Opens the declared inputs once and asks bounded questions of the readable ones."""

    def __init__(self, view: EvidenceView, limits: Limits, unit_id: str) -> None:
        self._view, self._limit, self._unit_id = view, limits.max_query_rows, unit_id
        self.rows: dict[tuple[str, str], InputLedgerRow] = {}
        self.counts: dict[tuple[str, str], int] = {}
        self.readable: set[tuple[str, str]] = set()
        self.input_gaps: list[Mapping[str, Any]] = []
        self.truncated: list[Mapping[str, Any]] = []
        self._read: dict[tuple[tuple[str, str], str], tuple[EvidenceRecord, ...]] = {}
        for key in INPUTS:
            opened = open_input(view, *key, unit_id=unit_id)
            self.rows[key], self.counts[key] = opened.row, 0
            self.input_gaps.extend(opened.gaps)
            if opened.readable:
                self.readable.add(key)

    def query(self, key: tuple[str, str], kind: str) -> tuple[EvidenceRecord, ...]:
        if key not in self.readable:
            return ()
        if (key, kind) in self._read:
            return self._read[key, kind]
        page = self._view.entities(key[0], key[1], kind, limit=self._limit)
        self.counts[key] += len(page.records)
        if page.truncated:
            self.truncated.append(truncated_gap(f"{LANE}.{key[1]}.{kind}", self._limit, unit_id=self._unit_id))
        records = tuple(sorted(page.records, key=lambda item: (item.entity_id, item.publication.sha256)))
        self._read[key, kind] = records
        return records

    def optional(self, key: tuple[str, str], kinds: Iterable[str]) -> tuple[InputLedgerRow, list[EvidenceRecord]]:
        """The records of an input whose absence is no gap, with its ledger row."""
        row = _ledger_row(self._view, key)
        if row.state not in {InputState.READ, InputState.PARTIAL}:
            return row, []
        self.readable.add(key)
        self.counts[key] = 0
        records = [record for kind in kinds for record in self.query(key, kind)]
        self.readable.discard(key)
        return with_count(row, self.counts[key]), records

    def ledger(self) -> tuple[InputLedgerRow, ...]:
        return tuple(with_count(self.rows[key], self.counts[key]) for key in INPUTS)


def _text(value: Any) -> str | None:
    return value if isinstance(value, str) and value.strip() and "\x00" not in value else None


def _relative(value: Any) -> str | None:
    """A target- or workspace-relative POSIX path as the producer wrote it, or ``None``."""
    text = _text(value)
    if text is None or "\\" in text or text.startswith("/") or _DRIVE.match(text):
        return None
    return None if any(part in {"", ".", ".."} for part in text.split("/")) else text


def _file_name(value: str) -> str:
    return value.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1]


def _native_name(kind: FactKind, value: str) -> str | None:
    name = _file_name(value)
    if kind is FactKind.PROCESS:
        if name.lower().endswith(".exe"):
            name = name[:-4]
    else:
        stripped = _LIBRARY_SUFFIX.sub("", name)
        if stripped != name:
            name = stripped[3:] if stripped.startswith("lib") and len(stripped) > 3 else stripped
    return _text(name)


def _point_kind(point: Mapping[str, Any]) -> FactKind | None:
    kind = point.get("kind")
    if kind in EXECUTABLE_POINT_KINDS:
        return FactKind.PROCESS
    if kind in LIBRARY_POINT_KINDS:
        return FactKind.LIBRARY
    product = point.get("product_type")
    if kind == "native_target" and isinstance(product, str):
        if product.endswith((".application", ".tool")):
            return FactKind.PROCESS
        if ".library." in product or product.endswith(".framework"):
            return FactKind.LIBRARY
    return None


def _root_prefix(value: Any) -> str | None:
    """A unit or component root as a directory prefix: ``""`` for the target root, else ``dir/``."""
    if value in (".", ""):
        return ""
    path = _relative(value.rstrip("/") if isinstance(value, str) else value)
    return None if path is None else path + "/"


def _thing(things: dict[_Key, _Thing], kind: FactKind, scope: str, scope_id: str, name: str,
           record: str | None = None) -> _Thing:
    if record is None:
        return things.setdefault((kind.value, scope, scope_id, name), _Thing(kind, scope, scope_id, name))
    # A name cannot hold a NUL (``_text``), so a record key never meets a named thing's key.
    return things.setdefault((kind.value, scope, scope_id, "\x00" + record),
                             _Thing(kind, scope, scope_id, REDACTED_NAME, record=record))


_DEFAULT_TEST_DISPOSITIONS = SourceDispositions.from_mapping({
    "test": [
        "test/**", "**/test/**", "tests/**", "**/tests/**", "spec/**", "**/spec/**",
        "__tests__/**", "**/__tests__/**", "testdata/**", "**/testdata/**",
        "test_*", "**/test_*", "*_test.*", "**/*_test.*", "*.test.*", "**/*.test.*",
        "*.spec.*", "**/*.spec.*", "*Test.java", "**/*Test.java", "*Tests.cs", "**/*Tests.cs",
    ],
})


def _is_test_source(path: str, dispositions: SourceDispositions | None) -> bool:
    if dispositions is not None and dispositions.configured and dispositions.classify(path) == "test":
        return True
    return _DEFAULT_TEST_DISPOSITIONS.classify(path) == "test"


@dataclass
class _ExcludedTestTargets:
    by_unit: set[tuple[str, str]] = field(default_factory=set)
    test_names: set[str] = field(default_factory=set)
    prod_names: set[str] = field(default_factory=set)
    entities: set[str] = field(default_factory=set)  # the built files of these targets

    def excludes(self, unit: str | None, name: str) -> bool:
        if unit is not None:
            return (unit, name) in self.by_unit
        return name in (self.test_names - self.prod_names)


def _declared(
    reader: _Reader,
    things: dict[_Key, _Thing],
    roots: dict[str, str],
    withheld: _Withheld,
    excluded: _ExcludedTestTargets,
    dispositions: SourceDispositions | None,
) -> None:
    for record in reader.query(BUILD_UNITS, EntityKind.BUILD_ACTION.value):
        unit = _text(record.payload.get("build_unit_id"))
        if unit is None:
            continue
        root = _root_prefix(record.payload.get("root"))
        if root is not None:
            roots[unit] = root
        points = record.payload.get("build_points")
        for index, point in enumerate(points if isinstance(points, (list, tuple)) else ()):
            if not isinstance(point, Mapping):
                continue
            kind, raw = _point_kind(point), _text(point.get("name"))
            marked = _marked(raw)
            name = _native_name(kind, raw) if kind is not None and raw is not None else None
            if kind is None or name is None:
                continue
            sources = point.get("sources")
            point_sources: list[str] = []
            source_withheld = 0
            for source in sources if isinstance(sources, (list, tuple)) else ():
                if source in INDEX_MARKERS:
                    source_withheld += 1
                elif (path := _relative(source)) is not None:
                    point_sources.append(path)
            is_test_target = point.get("kind") in TEST_POINT_KINDS or (
                kind is FactKind.PROCESS
                and bool(point_sources)
                and all(_is_test_source(path, dispositions) for path in point_sources)
            )
            if kind is FactKind.PROCESS and is_test_target:
                if not marked:
                    excluded.by_unit.add((unit, name))
                    excluded.test_names.add(name)
                continue
            if kind is FactKind.PROCESS and not marked:
                excluded.prod_names.add(name)
            withheld.count += marked + source_withheld
            thing = _thing(things, kind, "build_unit_id", unit, name,
                           f"{record.entity_id}#{index}" if marked else None)
            thing.evidence.append(cite(record, Basis.DECLARED, RULE_DECLARED))
            thing.sources.update(point_sources)


def _dedupe_subdirectory_build_points(
    things: dict[_Key, _Thing],
    roots: Mapping[str, str],
) -> dict[tuple[str, str, str], _Key]:
    """Collapse parent/add_subdirectory duplicate build_points with identical (kind, name, sources)."""
    groups: dict[tuple[str, str, tuple[str, ...]], list[tuple[_Key, _Thing]]] = {}
    for key, thing in list(things.items()):
        if thing.scope == "build_unit_id" and thing.record is None and thing.sources and thing.scope_id in roots:
            groups.setdefault((thing.kind.value, thing.name, tuple(sorted(thing.sources))), []).append((key, thing))
    aliases: dict[tuple[str, str, str], _Key] = {}
    for group in groups.values():
        if len(group) < 2:
            continue
        deepest_root = max((roots[item[1].scope_id] for item in group), key=lambda r: (len(r), r))
        if not all(deepest_root.startswith(roots[item[1].scope_id]) for item in group):
            continue
        winner_key, winner = min(
            group,
            key=lambda item: (-len(roots[item[1].scope_id]), roots[item[1].scope_id], item[1].scope_id),
        )
        for dup_key, dup in group:
            if dup_key == winner_key:
                continue
            winner.evidence.extend(dup.evidence)
            winner.artifact_paths.update(dup.artifact_paths)
            winner.built = winner.built or dup.built
            winner.test_only = winner.test_only or dup.test_only
            del things[dup_key]
            aliases[(dup.kind.value, dup.scope_id, dup.name)] = winner_key
    return aliases


def _built(
    reader: _Reader,
    things: dict[_Key, _Thing],
    by_entity: dict[str, _Key],
    withheld: _Withheld,
    excluded: _ExcludedTestTargets,
    aliases: Mapping[tuple[str, str, str], _Key],
) -> None:
    for key in (ARTIFACT_CATALOG, BUILD_ACTIONS):
        for entity_kind, kind in _ARTIFACT_KINDS:
            for record in reader.query(key, entity_kind):
                unit, path = _text(record.payload.get("build_unit_id")), _relative(record.payload.get("workspace_path"))
                name = _native_name(kind, path) if path is not None else None
                if unit is None or name is None or record.payload.get("artifact_origin") == "target-intake":
                    continue
                marked = _marked(path)
                if kind is FactKind.PROCESS and not marked and excluded.excludes(unit, name):
                    excluded.entities.add(record.entity_id)
                    continue
                withheld.count += marked
                alias_key = None if marked else aliases.get((kind.value, unit, name))
                target = (
                    things[alias_key]
                    if alias_key is not None and alias_key in things
                    else _thing(things, kind, "build_unit_id", unit, name, record.entity_id if marked else None)
                )
                _observe(target, record, None if marked else path, by_entity)


def _observe(thing: _Thing, record: EvidenceRecord, path: str | None, by_entity: dict[str, _Key]) -> None:
    thing.built = True
    if path is not None:
        thing.artifact_paths.add(path)
        digest = _text(record.payload.get("sha256"))
        if digest is not None:
            thing.digests.add((_file_name(path).casefold(), digest))
    thing.evidence.append(cite(record, Basis.DECLARED, RULE_BUILT))
    by_entity[record.entity_id] = (thing.kind.value, thing.scope, thing.scope_id,
                                   thing.name if thing.record is None else "\x00" + thing.record)


def _compiled(
    reader: _Reader,
    things: dict[_Key, _Thing],
    by_entity: dict[str, _Key],
    withheld: _Withheld,
    excluded: _ExcludedTestTargets,
    aliases: Mapping[tuple[str, str, str], _Key],
) -> None:
    """``cpp_build_graph`` artifacts: joined by unique name, else scoped to the producer's project."""
    established: dict[tuple[str, str], list[_Key]] = {}
    for key in sorted(things):
        established.setdefault((key[0], key[3]), []).append(key)
    for entity_kind, kind in _ARTIFACT_KINDS:
        for record in reader.query(CPP_BUILD_GRAPH, entity_kind):
            path = _relative(record.payload.get("path"))
            name = _native_name(kind, path) if path is not None else None
            if name is None:
                continue
            unit, project = _text(record.payload.get("build_unit_id")), _text(record.payload.get("project_id"))
            marked = _marked(path)
            if kind is FactKind.PROCESS and not marked and excluded.excludes(unit, name):
                excluded.entities.add(record.entity_id)
                continue
            identified = record.entity_id if marked else None  # a withheld name joins nothing by name
            matches = [] if marked else established.get((kind.value, name), [])
            if unit is not None:
                alias_key = None if marked else aliases.get((kind.value, unit, name))
                thing = (
                    things[alias_key]
                    if alias_key is not None and alias_key in things
                    else _thing(things, kind, "build_unit_id", unit, name, identified)
                )
            elif len(matches) == 1:
                thing = things[matches[0]]
            elif project is not None:
                thing = _thing(things, kind, "project_id", project, name, identified)
            else:
                continue
            withheld.count += marked
            _observe(thing, record, None if marked else path, by_entity)


def _endpoints(record: EvidenceRecord) -> tuple[str, str] | None:
    source, target = _text(record.payload.get("source_id")), _text(record.payload.get("target_id"))
    return None if source is None or target is None else (source, target)


def _compiled_sources(reader: _Reader, things: dict[_Key, _Thing], by_entity: dict[str, _Key],
                      links: tuple[EvidenceRecord, ...], withheld: _Withheld) -> None:
    """Sources of the compile units whose objects link into an established artifact."""
    unit_paths: dict[str, str] = {}
    for record in reader.query(CPP_BUILD_GRAPH, EntityKind.COMPILE_UNIT.value):
        path = _relative(record.payload.get("target_path"))
        if path in INDEX_MARKERS:
            withheld.count += 1
        elif path is not None:
            unit_paths[record.entity_id] = path
    compiled: dict[str, set[str]] = {}
    for record in reader.query(CPP_BUILD_GRAPH, RelationKind.COMPILES_TO.value):
        ends = _endpoints(record)
        if ends is not None and ends[0] in unit_paths:
            compiled.setdefault(ends[1], set()).add(unit_paths[ends[0]])
    for record in links:
        ends = _endpoints(record)
        if ends is not None and ends[0] in compiled and ends[1] in by_entity:
            things[by_entity[ends[1]]].sources.update(compiled[ends[0]])


@dataclass(slots=True)
class _Project:
    """All MSBuild projects of one name. References are lower-case names of other projects."""
    unit: str
    name: str
    evidence: EvidenceRef
    sources: frozenset[str]
    withheld: int = 0
    cut: bool = False  # it may contain files that ``sources`` does not list
    products: frozenset[str] = frozenset()
    builds: FactKind | None = None
    references: frozenset[str] = frozenset()
    possible: frozenset[str] = frozenset()  # references that depend on a condition
    unused: int = 0
    unread: int = 0  # outputs whose file name depends on a build setting
    open_names: frozenset[str] = frozenset()  # patterns for files it may have besides ``sources``

    def makes(self, kind: FactKind) -> frozenset[str]:
        if self.builds not in {None, kind}:
            return frozenset()
        suffix = ".exe" if kind is FactKind.PROCESS else ".lib"
        return frozenset(name.casefold() for item in self.products if (name := _native_name(kind, item + suffix)))


@dataclass(slots=True)
class _Projects:
    by_name: dict[str, _Project] = field(default_factory=dict)
    unclear: frozenset[str] = frozenset()  # files of names whose projects list different files
    unclear_names: frozenset[str] = frozenset()  # their patterns for further files
    unclear_products: frozenset[tuple[FactKind, str]] = frozenset()  # what the projects of those names make

    def reached(self, start: str) -> set[str]:
        """The project and every project it refers to, also under a condition."""
        seen, pending = {start}, [start]
        while pending:
            project = self.by_name[pending.pop()]
            found = (project.references | project.possible) - seen
            seen |= found
            pending.extend(found)
        return seen

    def files(self, names: Iterable[str]) -> frozenset[str]:
        return frozenset().union(*(self.by_name[name].sources for name in names))

    def possible_files(self, names: Iterable[str], paths: Iterable[str]) -> frozenset[str]:
        """Those of ``paths`` the projects list, or may have through an entry that could not be followed."""
        names, paths = set(names), frozenset(paths)
        return paths & self.files(names) | could_name(
            (name for project in names for name in self.by_name[project].open_names), paths)


_Row = tuple[_Project, "str | None", tuple[str, ...], tuple[str, ...]]  # project, its path, referenced paths


def _project_rows(view: EvidenceView, reader: _Reader) -> tuple[list[_Row], int]:
    """The projects of the catalog's build description, else the shorter lists in the index."""
    rows: list[_Row] = []
    described = view.build_projects()
    for item in described:
        if _text(item.name) is None:
            continue
        sources = frozenset(path for value in item.sources if (path := _relative(value)) is not None)
        rows.append((_Project(item.build_unit_id, item.name, cite_artifact(item.evidence, Basis.DECLARED, RULE_PROJECT),
                              sources, cut=not sources, products=frozenset(item.products), builds=item.builds,
                              unused=item.unused_references, unread=item.unread_outputs,
                              open_names=frozenset(item.open_names)),
                     item.path, item.references, item.conditional_references))
    if rows:
        return rows, len(described)
    for record in reader.query(BUILD_UNITS, EntityKind.BUILD_ACTION.value):
        unit, points = _text(record.payload.get("build_unit_id")), record.payload.get("build_points")
        if record.payload.get("build_system") not in MSBUILD_SYSTEMS or unit is None:
            continue
        for point in points if isinstance(points, (list, tuple)) else ():
            if not isinstance(point, Mapping) or point.get("kind") != "project":
                continue
            name, listed = _text(point.get("name")), point.get("sources")
            if name is None or _marked(name) or not isinstance(listed, (list, tuple)):
                continue
            sources = frozenset(path for item in listed if item not in INDEX_MARKERS
                                and (path := _relative(item)) is not None)
            if sources:
                rows.append((_Project(unit, name, cite(record, Basis.DECLARED, RULE_PROJECT), sources,
                                      sum(item in INDEX_MARKERS for item in listed), len(listed) >= MAX_INDEXED_ITEMS,
                                      frozenset({name})), None, (), ()))
    return rows, 0


def _projects(rows: Sequence[_Row]) -> _Projects:
    """Projects by lower-case name; a name whose projects list different files is left out."""
    named: dict[str, list[_Row]] = {}
    names_of: dict[str, set[str]] = {}
    for row in rows:
        named.setdefault(row[0].name.casefold(), []).append(row)
        if row[1] is not None:
            names_of.setdefault(row[1], set()).add(row[0].name.casefold())
    lists = {name: {row[0].sources for row in group if row[0].sources} for name, group in named.items()}
    kept = {name for name, found in lists.items() if len(found) <= 1}

    def names(paths: Iterable[str]) -> set[str]:
        return {name for path in paths if len(found := names_of.get(path, set())) == 1
                for name in found if name in kept}

    found = _Projects(unclear=frozenset().union(*(
        sources for name, group in lists.items() if name not in kept for sources in group)),
        unclear_names=frozenset().union(*(row[0].open_names for name, group in named.items() if name not in kept
                                          for row in group)),
        unclear_products=frozenset((kind, product) for name, group in named.items() if name not in kept
                                   for row in group for kind in (FactKind.PROCESS, FactKind.LIBRARY)
                                   for product in row[0].makes(kind)))
    for name in sorted(kept):
        group = named[name]
        lead = next((row[0] for row in group if row[0].sources), group[0][0])
        linked = [names(row[2]) for row in group]
        always = frozenset(set.intersection(*linked)) - {name}
        found.by_name[name] = replace(
            lead, builds=next(iter(kinds)) if len(kinds := {row[0].builds for row in group}) == 1 else None,
            products=frozenset().union(*(row[0].products for row in group)), references=always,
            open_names=frozenset().union(*(row[0].open_names for row in group)),
            possible=frozenset().union(*linked, *(names(row[3]) for row in group)) - always - {name},
            unused=max(row[0].unused + sum(not names((path,)) for path in row[2]) for row in group))
    return found


def _project_sources(projects: _Projects, things: Mapping[_Key, _Thing],
                     withheld: _Withheld) -> tuple[dict[_Key, str], set[_Key]]:
    """Match built programs and libraries to the project that makes them.

    One that lists no sources takes the project's. The set holds those several projects may make.
    """
    makers: dict[tuple[FactKind, str], set[str]] = {}
    for name, project in projects.by_name.items():
        for kind in (FactKind.PROCESS, FactKind.LIBRARY):
            for product in project.makes(kind):
                makers.setdefault((kind, product), set()).add(name)
    matched: dict[_Key, str] = {}
    contested: set[_Key] = set()
    for key in sorted(things):
        thing = things[key]
        found = makers.get((thing.kind, thing.name.casefold()), set()) if thing.built and thing.record is None else set()
        if len(found) != 1:
            if found or thing.built and (thing.kind, thing.name.casefold()) in projects.unclear_products:
                contested.add(key)
            continue
        name = matched[key] = next(iter(found))
        project = projects.by_name[name]
        if project.sources and not thing.sources:
            thing.sources.update(project.sources)
            thing.project_listed = True
            thing.evidence.append(project.evidence)
            withheld.count += project.withheld
    programs = {name for key, name in matched.items() if key[0] == FactKind.PROCESS.value}
    in_programs = projects.files(programs) - projects.unclear
    in_programs -= could_name(projects.unclear_names, in_programs)
    in_programs -= projects.possible_files(set(projects.by_name) - programs, in_programs)
    for key, name in matched.items():
        if things[key].project_listed or not things[key].sources:
            things[key].list_open = any(projects.by_name[item].open_names for item in projects.reached(name))
        if things[key].project_listed and not projects.by_name[name].cut:
            things[key].foreign_sources = in_programs - projects.possible_files(projects.reached(name), in_programs)
    return matched, contested


def _project_links(projects: _Projects, things: dict[_Key, _Thing], matched: Mapping[_Key, str],
                   links: dict[tuple[_Key, _Key], list[EvidenceRef]]) -> int:
    """Add a link for every library project a product refers to; the number of references left out."""
    made: dict[str, list[_Key]] = {}
    for key, name in matched.items():
        if key in things:
            made.setdefault(name, []).append(key)
    unused = 0
    pending, seen = sorted(made), set(made)
    while pending:
        consumer = pending.pop()
        project = projects.by_name[consumer]
        unused += project.unused
        for name in sorted(project.references):
            library = projects.by_name.get(name)
            if library is None or library.builds is FactKind.PROCESS:
                continue
            sources = [key for key in made.get(name, ()) if key[0] == FactKind.LIBRARY.value]
            if not sources:
                product = _native_name(FactKind.LIBRARY, library.name + ".lib")
                if library.builds is not FactKind.LIBRARY or product is None:
                    unused += 1
                    continue
                key = (FactKind.LIBRARY.value, "build_unit_id", library.unit, product)
                if key not in things:
                    thing = _thing(things, FactKind.LIBRARY, "build_unit_id", library.unit, product)
                    thing.referenced = True
                    thing.sources.update(library.sources)
                    thing.evidence.append(library.evidence)
                made.setdefault(name, []).append(key)
                sources = [key]
            if name not in seen:
                seen.add(name)
                pending.append(name)
            for target in made[consumer]:
                near = [key for key in sources if key[1:3] == target[1:3]] or sources
                for source in near:
                    if source != target:
                        links.setdefault((source, target), []).append(project.evidence)
    return unused


def _ledger_row(view: EvidenceView, key: tuple[str, str]) -> InputLedgerRow:
    status = view.input_status(*key)
    return InputLedgerRow(*key, status.state, status.handoff_sha256, status.coverage_disposition,
                          status.upstream_gap_count)


def _import_tables(things: Mapping[_Key, _Thing],
                   records: Iterable[EvidenceRecord]) -> dict[_Key, list[EvidenceRecord]]:
    """The accepted inspections of each built file, joined by file name and SHA-256."""
    keys: dict[tuple[str, str], list[_Key]] = {}
    for key in sorted(things):
        for digest in things[key].digests:
            keys.setdefault((key[0], *digest), []).append(key)
    kinds = {entity: kind.value for entity, kind in _ARTIFACT_KINDS}
    tables: dict[_Key, list[EvidenceRecord]] = {}
    for record in records:
        path, digest = _text(record.payload.get("run_path")), _text(record.payload.get("sha256"))
        if path is None or digest is None or not isinstance(record.payload.get("dependencies"), (list, tuple)):
            continue  # a name some loader asks for, not an inspected file
        for key in keys.get((kinds.get(record.entity_kind, ""), _file_name(path).casefold(), digest), ()):
            tables.setdefault(key, []).append(record)
    return tables


def _names(record: EvidenceRecord, field_name: str) -> tuple[str, ...]:
    values = record.payload.get(field_name)
    return tuple(sorted({item for item in values if isinstance(item, str)})) if isinstance(values, (list, tuple)) else ()


def _link_mark(record: EvidenceRecord) -> tuple[Any, ...] | None:
    """What two files of one linker result share: its link stamp, what they load and what they import."""
    headers = record.payload.get("headers")
    stamp = record.payload.get("build_id") or (headers.get("timestamp") if isinstance(headers, Mapping) else None)
    imports = _names(record, "imports")
    return (record.payload.get("format"), str(stamp), _names(record, "dependencies"), imports) \
        if stamp and imports else None


def _merge_copies(things: dict[_Key, _Thing], by_entity: dict[str, _Key],
                  tables: dict[_Key, list[EvidenceRecord]], own: Container[_Key]) -> None:
    """Fold ``<name>_<suffix>`` into ``<name>`` when both are the same linker result in one folder.

    A build can keep a program from before a later step (a manifest, stripping, signing). Name alone
    proves nothing, so the link stamp, the loaded libraries and the imports must be equal too, and no
    build point or project may make the longer name (``own``).
    """
    groups: dict[tuple[Any, ...], list[_Key]] = {}
    for key, records in tables.items():
        thing = things[key]
        marks = {_link_mark(record) for record in records}
        folders = {path.rpartition("/")[0] for path in thing.artifact_paths}
        if (thing.kind is FactKind.PROCESS and thing.record is None and None not in marks
                and len(marks) == len(folders) == 1):
            groups.setdefault((*key[1:3], *folders, *marks), []).append(key)
    for group in groups.values():
        group.sort(key=lambda key: (len(key[3]), key[3]))
        for position, key in enumerate(group):
            whole = next((other for other in group[:position] if other in things
                          and re.match(r"[_.\-]", key[3][len(other[3]):]) and key[3].startswith(other[3])), None)
            if whole is None or key in own or things[key].sources:
                continue
            kept, copy = things[whole], things.pop(key)
            kept.aliases.update({copy.name, *copy.aliases})
            kept.evidence.extend(copy.evidence)
            kept.evidence.extend(cite(record, Basis.DERIVED, RULE_ALIAS) for record in (*tables[whole], *tables.pop(key)))
            for entity, owner in by_entity.items():
                if owner == key:
                    by_entity[entity] = whole


def _library_file(name: str) -> tuple[str, str] | None:
    """How a loader finds a dynamic library: a DLL by file name, any other by name without its version."""
    base = _file_name(name)
    if not _DYNAMIC_SUFFIX.search(base):
        return None
    if base.lower().endswith(".dll"):
        return "dll", base.casefold()
    return "so", _native_name(FactKind.LIBRARY, base) or base


@dataclass(slots=True)
class _Libraries:
    """The dynamic libraries the builds made, by the file name a loader uses."""
    by_file: dict[tuple[str, str], set[_Key]]

    @classmethod
    def of(cls, things: Mapping[_Key, _Thing]) -> "_Libraries":
        found: dict[tuple[str, str], set[_Key]] = {}
        for key, thing in things.items():
            if thing.kind is FactKind.LIBRARY and thing.record is None:
                for path in thing.artifact_paths:
                    if (file := _library_file(path)) is not None:
                        found.setdefault(file, set()).add(key)
        return cls(found)

    def named(self, name: str, user: _Key) -> set[_Key]:
        """The library a program or library of the build means by a file name, its own build first."""
        file = _library_file(name)
        found = self.by_file.get(file, set()) - {user} if file is not None else set()
        return {key for key in found if key[1:3] == user[1:3]} or found


_Links = dict[tuple[_Key, _Key], list[EvidenceRef]]


def _import_links(tables: Mapping[_Key, list[EvidenceRecord]], libraries: _Libraries, links: _Links) -> int:
    """Link every library of the build an import table names; the number of names with several matches."""
    unclear = 0
    for key in sorted(tables):
        for record in tables[key]:
            for name in _names(record, "dependencies"):
                found = libraries.named(name, key)
                unclear += len(found) > 1
                if len(found) == 1:
                    links.setdefault((next(iter(found)), key), []).append(cite(record, Basis.DECLARED, RULE_IMPORT))
    return unclear


def _reached_by(program: _Key, links: Iterable[tuple[_Key, _Key]]) -> set[_Key]:
    """The program and the libraries linked into it, directly or through other libraries."""
    inputs: dict[_Key, set[_Key]] = {}
    for source, target in links:
        inputs.setdefault(target, set()).add(source)
    seen, pending = {program}, [program]
    while pending:
        found = inputs.get(pending.pop(), set()) - seen
        seen |= found
        pending.extend(found)
    return seen


def _runtime_names(text: str) -> set[str]:
    """The file names in string literals of a source file that calls a library loader."""
    names: set[str] = set()

    def keep(match: re.Match[str]) -> str:
        if match[1] is not None:
            names.add(_file_name(match[1].replace("\\\\", "/")))
        return " "

    return names if _LOADER.search(_LITERAL.sub(keep, text)) else set()


def _runtime_links(view: EvidenceView, things: Mapping[_Key, _Thing], builds: Iterable[CapturedBuild],
                   libraries: _Libraries, links: _Links) -> tuple[dict[tuple[_Key, _Key], str], int]:
    """Libraries a program loads by a name written in its own source, and the files that were not read.

    An import table does not list a library loaded while the program runs. Only a file the program
    itself lists counts, and only when that file calls the loader. A library that does the same is
    left out: the caller can be a shared loader, and every program that links it would take the library.
    """
    named: dict[tuple[_Key, _Key], str] = {}
    unread = 0
    for build in builds:
        programs = [key for key in sorted(things) if key[:3] == (FactKind.PROCESS.value, "build_unit_id",
                                                                 build.build_unit_id) and things[key].files]
        for program in programs if build.scope_id is not None else ():
            reached = _reached_by(program, links)
            if not any(key[1:3] == program[1:3] and key not in reached
                       for found in libraries.by_file.values() for key in found):
                continue
            asked = tuple(sorted(things[program].files & set(build.paths)))
            read = view.captured_sources(build.scope_id, asked)
            unread += read.unread
            for path in sorted(read.texts):
                for name in sorted(_runtime_names(read.texts[path])):
                    found = libraries.named(name, program)
                    pair = (next(iter(found)), program) if len(found) == 1 else None
                    if pair is not None and pair not in links:
                        named.setdefault(pair, path)
            for pair in [pair for pair in named if pair[1] == program]:
                links[pair] = [*things[program].evidence[:1], *(
                    cite_artifact(record, Basis.DERIVED, RULE_RUNTIME) for record in build.evidence)]
    return named, unread


def _mark_sourceless(things: Mapping[_Key, _Thing], own: Container[_Key], undecided: Container[_Key],
                     tables: Mapping[_Key, list[EvidenceRecord]], links: Iterable[tuple[_Key, _Key]]) -> int:
    """Mark built files nothing ties to the build's sources; the number of programs among them.

    The build's file list says nothing about a file with a known import table that has no project
    and no source list and loads no library the build compiled, when other files of the build are
    tied to its sources. A build where nothing is tied stays undecided, and so does a file in
    ``undecided``: the build says it makes it, but not from what.
    """
    tied = {key for key, thing in things.items() if key in own or thing.sources or thing.referenced}
    pending, targets = list(tied), {}
    for source, target in links:
        targets.setdefault(source, set()).add(target)
    while pending:
        found = targets.get(pending.pop(), set()) - tied
        tied |= found
        pending.extend(found)
    units = {key[1:3] for key in tied}
    programs = 0
    for key in set(tables) - tied:
        if key[1:3] in units and key not in undecided:
            things[key].sourceless = True
            programs += things[key].kind is FactKind.PROCESS
    return programs


@dataclass(slots=True)
class _Symbols:
    """What the debug symbols say about the files of captured builds that nothing lists."""
    row: InputLedgerRow
    holders: dict[str, frozenset[_Key]] = field(default_factory=dict)  # the known binaries of each file they name
    gap: tuple[GapCode, str] | None = None

    @property
    def keys(self) -> set[_Key]:
        return {key for keys in self.holders.values() for key in keys}


def _symbol_owners(view: EvidenceView, things: Mapping[_Key, _Thing], by_entity: Mapping[str, _Key],
                   excluded: Container[str], builds: Iterable[CapturedBuild]) -> _Symbols:
    """Give a file no program or library lists to the one built binary whose debug symbols name it."""
    listed = {path for thing in things.values() for path in thing.sources}
    sizes: dict[str, int] = {}
    for thing in things.values():
        if thing.scope == "build_unit_id" and not thing.referenced:
            sizes[thing.scope_id] = sizes.get(thing.scope_id, 0) + 1
    ownerless = {build.build_unit_id: set(build.paths) - listed for build in builds}
    paths = {path for found in ownerless.values() for path in found}
    # With one program or library in a build there is nothing to decide, so nothing is missing either.
    open_paths = {path for unit, found in ownerless.items() if sizes.get(unit, 0) > 1 for path in found}
    symbols = _Symbols(_ledger_row(view, SYMBOL_INPUT))
    if not paths:
        return symbols
    if symbols.row.state not in {InputState.READ, InputState.PARTIAL}:
        if open_paths:
            symbols.gap = (GapCode.INPUT_UNAVAILABLE,
                           f"the debug symbol index is {symbols.row.state.value}; {len(open_paths)} compiled files no "
                           "program or library lists cannot be looked up in the built binaries")
        return symbols
    shared, unknown = 0, 0
    found = view.symbol_binaries(tuple(sorted(paths)))
    for path, entities in found.items():
        binaries = {entity for entity in entities if not entity.startswith(_OBJECT_ID) and entity not in excluded}
        if not binaries:
            continue
        # A known binary whose key is gone was a program made only of test sources.
        keys = frozenset(by_entity[entity] for entity in binaries if by_entity.get(entity) in things)
        symbols.holders[path] = keys
        if any(entity not in by_entity for entity in binaries):
            unknown += path in open_paths
        elif len(keys) == 1:
            things[next(iter(keys))].symbol_sources.add(path)
        else:
            shared += path in open_paths and len(keys) > 1
    symbols.row = with_count(symbols.row, len(symbols.holders))
    absent = len(open_paths - symbols.holders.keys())
    if shared or unknown or absent:
        symbols.gap = (GapCode.PROVENANCE_UNAVAILABLE,
                       f"debug symbols do not decide which binary holds {shared + unknown + absent} compiled files no "
                       f"program or library lists: {shared} are in several binaries, {unknown} in a binary that is no "
                       f"known program or library, {absent} in none")
    return symbols


def _captures(view: EvidenceView) -> tuple[list[InputLedgerRow], tuple[CapturedBuild, ...]]:
    """The builds CodeQL captured. The inputs are optional: a target without one has no record and no gap."""
    rows = [_ledger_row(view, key) for key in CAPTURE_INPUTS]
    readable = any(row.state in {InputState.READ, InputState.PARTIAL} for row in rows)
    return rows, tuple(view.captured_builds()) if readable else ()


def _captured(rows: Sequence[InputLedgerRow], builds: Sequence[CapturedBuild], things: Mapping[_Key, _Thing],
              holders: Mapping[str, frozenset[_Key]], unit_id: str) -> tuple[list[InputLedgerRow], list[Mapping[str, Any]]]:
    """Give the programs of a captured build its CodeQL scope and, when they list none, its sources."""
    by_unit: dict[str, list[tuple[_Key, _Thing]]] = {}
    for key, thing in things.items():
        if thing.scope == "build_unit_id" and not thing.referenced and not thing.sourceless:
            by_unit.setdefault(thing.scope_id, []).append((key, thing))
    with_symbols = {key for keys in holders.values() for key in keys}
    listed = {id(thing) for thing in things.values() if thing.sources and not thing.project_listed}
    counts = dict.fromkeys(CAPTURE_INPUTS, 0)
    gaps: list[Mapping[str, Any]] = []
    for build in builds:
        cited = {(record.publication.job, record.publication.output_kind) for record in build.evidence}
        if build.paths:
            cited.add(CAPTURE_INPUTS[0])
        for key in cited & set(CAPTURE_INPUTS):
            counts[key] += 1
        programs = by_unit.get(build.build_unit_id, [])
        unlisted = [thing for _key, thing in programs if id(thing) not in listed]
        if unlisted and build.problem is not None:
            gaps.append(producer_gap(
                GapCode.PROVENANCE_UNAVAILABLE,
                f"the sources of build {build.build_unit_id} are not known for {len(unlisted)} of its programs and "
                f"libraries: {build.problem}", unit_id=unit_id, scope_id=CAPTURED_SCOPE))
        owned = {path for _key, thing in programs for path in thing.symbol_sources}
        for key, thing in programs:
            if build.scope_id is not None:
                thing.codeql_scopes.add(build.scope_id)
            if id(thing) not in listed:
                elsewhere = {path for path, keys in holders.items() if key not in keys} if key in with_symbols else set()
                thing.unit_sources.update(set(build.paths) - thing.foreign_sources - owned - elsewhere)
            if build.scope_id is not None or thing.unit_sources:
                thing.evidence.extend(cite_artifact(record, Basis.DECLARED, RULE_CAPTURED) for record in build.evidence)
    by_build: dict[str, list[CapturedBuild]] = {}
    for build in builds:
        by_build.setdefault(build.build_unit_id, []).append(build)
    for unit, captures in by_build.items():
        for _key, thing in by_unit.get(unit, ()):
            if thing.kind is FactKind.PROCESS and not thing.built:
                thing.capture_match = _capture_match(thing.files, captures)
    return [with_count(row, counts[(row.producer, row.output_kind)]) for row in rows], gaps


def _capture_match(files: set[str], captures: Sequence[CapturedBuild]) -> str | None:
    """Why the captures of a declared program's build unit do not show it; ``None`` when they do."""
    def folded(paths: Iterable[str]) -> set[str]:
        return {path.replace("\\", "/").casefold() for path in paths}

    own, captured = folded(files), folded(path for build in captures for path in build.paths)
    if not own.isdisjoint(captured):
        return None
    if (not own or len(own) >= MAX_INDEXED_ITEMS
            or any(build.problem is not None or not build.paths for build in captures)):
        return CAPTURE_UNCONFIRMED
    languages = {runtime_family(path) for path in own} - {None}
    if not languages:
        return CAPTURE_UNCONFIRMED
    return CAPTURE_ABSENT if languages <= {runtime_family(path) for path in captured} else CAPTURE_OTHER_LANGUAGE


def _component_ids(reader: _Reader) -> dict[str, list[str]]:
    by_root: dict[str, list[str]] = {}
    for record in reader.query(COMPONENTS, EntityKind.COMPONENT.value):
        identity, root = _text(record.payload.get("component_id")), _root_prefix(record.payload.get("root"))
        if identity is not None and root is not None:
            by_root.setdefault(root, []).append(identity)
    return by_root


def _fact(thing: _Thing, roots: Mapping[str, str], components: Mapping[str, list[str]], limits: Limits) -> Fact:
    placed = thing.scope == "build_unit_id" and not thing.referenced and not thing.sourceless
    root = roots.get(thing.scope_id) if placed else None
    containing = [prefix for prefix in components if root is not None and root.startswith(prefix)]
    deepest = max(containing, key=len, default=None)
    attributes: dict[str, Any] = {
        "build_unit_id": thing.scope_id if thing.scope == "build_unit_id" else None,
        "artifact_path": min(thing.artifact_paths, default=None),
        "component_ids": tuple(sorted(set(components[deepest]))) if deepest is not None else (),
        "source_paths": tuple(sorted(thing.files)),
        "source_roots": (root,) if root is not None else (),
        "built": thing.built,
    }
    if thing.test_only:
        attributes["test_only"] = True
    if thing.list_open and not thing.unit_sources:  # a captured build shows every file its programs can have
        attributes["project_list_open"] = True
    if thing.symbol_sources:
        attributes["symbol_source_paths"] = tuple(sorted(thing.symbol_sources))
    if thing.aliases:
        attributes["aliases"] = tuple(sorted(thing.aliases))
    if thing.sourceless:
        attributes["sources_unknown"] = True
    if thing.codeql_scopes:
        attributes["codeql_scope_ids"] = tuple(sorted(thing.codeql_scopes))
    if thing.capture_match is not None:
        attributes["capture_match"] = thing.capture_match
    if thing.unit_sources:
        attributes["unit_source_paths"] = tuple(sorted(thing.unit_sources))
    return Fact(thing.kind, thing.identity, thing.name, Basis.DECLARED,
                merge_evidence(tuple(thing.evidence), limit=limits.max_evidence_refs_per_element), attributes)


def structure(
    view: EvidenceView,
    limits: Limits,
    *,
    unit_id: str = "facts.structure",
    dispositions: SourceDispositions | None = None,
) -> LaneResult:
    """Process, library and link facts from the accepted build and artifact evidence in ``view``."""
    reader = _Reader(view, limits, unit_id)
    things: dict[_Key, _Thing] = {}
    roots: dict[str, str] = {}
    by_entity: dict[str, _Key] = {}
    withheld = _Withheld()
    excluded = _ExcludedTestTargets()
    _declared(reader, things, roots, withheld, excluded, dispositions)
    aliases = _dedupe_subdirectory_build_points(things, roots)
    declared = frozenset(things)
    _built(reader, things, by_entity, withheld, excluded, aliases)
    _compiled(reader, things, by_entity, withheld, excluded, aliases)
    relations = (reader.query(ARTIFACT_RELATIONSHIPS, RelationKind.LINKS_INTO.value),
                 reader.query(CPP_BUILD_GRAPH, RelationKind.LINKS_INTO.value))
    _compiled_sources(reader, things, by_entity, relations[1], withheld)
    import_row, inspected = reader.optional(IMPORT_INPUT, (kind for kind, _ in _ARTIFACT_KINDS))
    tables = _import_tables(things, inspected)
    rows, described = _project_rows(view, reader)
    projects = _projects(rows)
    matched, contested = _project_sources(projects, things, withheld)
    undecided = contested | declared
    _merge_copies(things, by_entity, tables, undecided | matched.keys())
    for key in [
        k for k, thing in things.items()
        if thing.kind is FactKind.PROCESS
        and thing.sources
        and all(_is_test_source(path, dispositions) for path in thing.sources)
    ]:
        del things[key]
        tables.pop(key, None)
    components = _component_ids(reader)

    link_evidence: _Links = {}
    for record in (*relations[0], *relations[1]):
        ends = _endpoints(record)
        if ends is None:
            continue
        source, target = by_entity.get(ends[0]), by_entity.get(ends[1])
        if (source is not None and target is not None and source in things and target in things
                and source != target and source[0] == FactKind.LIBRARY.value):
            link_evidence.setdefault((source, target), []).append(cite(record, Basis.DECLARED, RULE_LINK))

    unused_references = _project_links(projects, things, matched, link_evidence)
    declared_links, libraries = set(link_evidence), _Libraries.of(things)
    unclear_imports = _import_links(tables, libraries, link_evidence)
    capture_rows, builds = _captures(view)
    symbols = _symbol_owners(view, things, by_entity, excluded.entities, builds)
    runtime, unread_files = _runtime_links(view, things, builds, libraries, link_evidence)
    sourceless = _mark_sourceless(things, matched.keys() | symbols.keys, undecided, tables, link_evidence)
    capture_rows, capture_gaps = _captured(capture_rows, builds, things, symbols.holders, unit_id)

    ledger = reader.ledger()
    gaps = [*reader.input_gaps, *reader.truncated, *capture_gaps,
            *(gap for row in ledger for gap in no_records_gap(row, unit_id=unit_id))]
    if unused_references:
        gaps.append(producer_gap(
            GapCode.PROVENANCE_UNAVAILABLE,
            f"{unused_references} project references depend on a build setting or name no known library project; the "
            "libraries behind them are not tied to a program", unit_id=unit_id, scope_id=PROJECT_REFERENCE_SCOPE))
    unread_outputs = sum(row[0].unread for row in rows)
    if contested or unread_outputs:
        gaps.append(producer_gap(
            GapCode.PROVENANCE_UNAVAILABLE,
            f"{len(contested)} built programs and libraries may be the product of more than one project, and the file "
            f"name of {unread_outputs} project outputs depends on a build setting; their projects are not known",
            unit_id=unit_id, scope_id=PROJECT_PRODUCT_SCOPE))
    if unclear_imports:
        gaps.append(producer_gap(
            GapCode.PROVENANCE_UNAVAILABLE,
            f"{unclear_imports} imported library names match more than one built library; those are not linked",
            unit_id=unit_id, scope_id=IMPORT_SCOPE))
    if unread_files:
        gaps.append(producer_gap(
            GapCode.PROVENANCE_UNAVAILABLE,
            f"{unread_files} source files of programs could not be read; a library they load by name while running is "
            "not linked", unit_id=unit_id, scope_id=RUNTIME_SCOPE))
    if symbols.gap is not None:
        gaps.append(producer_gap(*symbols.gap, unit_id=unit_id, scope_id=SYMBOL_SCOPE))
    if sourceless:
        gaps.append(producer_gap(
            GapCode.PROVENANCE_UNAVAILABLE,
            f"{sourceless} built programs have no source files: no known project makes them and they load no library the "
            "build compiled from source, so the files of the build are not given to them",
            unit_id=unit_id, scope_id=SOURCELESS_SCOPE))
    if withheld.count:
        gaps.append(producer_gap(
            GapCode.PROVENANCE_UNAVAILABLE,
            f"{withheld.count} names or paths were redacted or truncated by the index; affected processes are "
            "identified by record, not by name", unit_id=unit_id, scope_id=REDACTED_SCOPE))
    processes = sorted((key for key in things if key[0] == FactKind.PROCESS.value),
                       key=lambda key: canonical(things[key].identity))
    dropped = set(processes[limits.max_processes:])
    if dropped:
        gaps.append(truncated_gap(f"{LANE}.max_processes", limits.max_processes, unit_id=unit_id,
                                  dropped=len(dropped)))
    facts = [_fact(thing, roots, components, limits) for key, thing in things.items() if key not in dropped]
    for (source, target), evidence in link_evidence.items():
        if source in dropped or target in dropped:
            continue
        ends = {"input": things[source].identity, "output": things[target].identity}
        attributes: dict[str, Any] = dict(ends)
        if (source, target) in runtime:
            attributes.update(link_basis=NAMED_AT_RUN_TIME, named_in=runtime[source, target])
        elif (source, target) not in declared_links:
            attributes["link_basis"] = IMPORT_TABLE
        facts.append(Fact(FactKind.LINK, ends, f"{things[source].name} -> {things[target].name}",
                          Basis.DERIVED if (source, target) in runtime else Basis.DECLARED,
                          merge_evidence(tuple(evidence), limit=limits.max_evidence_refs_per_element), attributes))
    facts.sort(key=lambda fact: (fact.kind.value, canonical(fact.native_identity)))
    if reader.readable and not facts:
        gaps.append(empty_gap(LANE, unit_id=unit_id))
    return LaneResult(tuple(facts), tuple(gaps),
                      (*ledger, *capture_rows, import_row, symbols.row, with_count(_ledger_row(view, PROJECT_INPUT), described)))
