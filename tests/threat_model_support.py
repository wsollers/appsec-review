"""In-memory evidence for threat-model unit tests (T-107). No files, no shards, no shared state."""
from __future__ import annotations

from typing import Any, Iterator, Mapping, Sequence

from appsec_review.retrieval import EntityKind, EntityRecord, LogicalIdentity, RelationKind, RelationRecord
from appsec_review.threat_model.contract import EvidenceRecord, InputState, Publication, SourceSpan
from appsec_review.threat_model.lanes.interactions import SOCKET_CALL_ARGUMENTS
from appsec_review.threat_model.reference import language_matches
from appsec_review.threat_model.view import (
    BuildPresence, BuildProject, CallArgument, CapturedBuild, CapturedText, InputStatus, LineRange, Page,
)

SHA_A = "a" * 64
SHA_B = "b" * 64


def publication(job: str, output_kind: str, *, index: str | None = "index", shard_id: str | None = "shard",
                sha256: str = SHA_A) -> Publication:
    return Publication(job, output_kind, index, shard_id, sha256)


def span(path: str, start_line: int = 1, end_line: int | None = None, *, file_sha256: str = SHA_B) -> SourceSpan:
    return SourceSpan(path, file_sha256, start_line, end_line if end_line is not None else start_line)


def with_socket_arguments(records: Sequence[EntityRecord]) -> tuple[list[EntityRecord], list[RelationRecord]]:
    """The records plus, for every bare socket call, the argument list its syntax tree would hold."""
    found, relations = list(records), []
    for item in records:
        count = SOCKET_CALL_ARGUMENTS.get(str((item.payload.get("syntax") or {}).get("written_name")), 0)
        parent = item
        for position in range(count + 1):
            field, kind = ("arguments", "argument_list") if position == 0 else (None, "identifier")
            made = EntityRecord(
                LogicalIdentity.derive(EntityKind.AST_NODE, item.identity.value, {"argument": position}),
                f"{item.native_id}/{position}", kind, kind, {"grammar_native_type": kind, "field": field, "named": True},
                item.location)
            if count:
                found.append(made)
                relations.append(RelationRecord(RelationKind.CONTAINS, parent.identity.value, made.identity.value, True,
                                                1.0, payload={"field": field, "child_index": position}))
                parent = made if position == 0 else parent
    return found, relations


def record(producer: str, output_kind: str, kind: str, entity_id: str, payload: Mapping[str, Any] | None = None, *,
           name: str | None = None, at: SourceSpan | None = None) -> EvidenceRecord:
    return EvidenceRecord(entity_id, kind, name or entity_id, payload or {}, publication(producer, output_kind), at)


class FakeEvidenceView:
    """Literal records keyed by ``(producer, output_kind)``; inputs never added are ``absent``."""

    def __init__(self) -> None:
        self._records: dict[tuple[str, str], list[EvidenceRecord]] = {}
        self._status: dict[tuple[str, str], InputStatus] = {}
        self._calls: dict[str, list[EvidenceRecord]] = {}
        self._arguments: dict[str, tuple[CallArgument, ...] | None] = {}
        self._owasp: dict[str, list[EvidenceRecord]] = {}
        self._artifacts: dict[tuple[str, str], list[EvidenceRecord]] = {}
        self._builds: tuple[CapturedBuild, ...] = ()
        self._symbols: dict[str, set[str]] = {}
        self._projects: tuple[BuildProject, ...] = ()
        self._texts: dict[tuple[str, str], str] = {}
        self._presence: dict[LineRange, BuildPresence] = {}
        self._native: dict[str, tuple[Any, ...] | None] = {}
        self.queries: list[tuple[Any, ...]] = []

    def add(self, *records: EvidenceRecord) -> "FakeEvidenceView":
        for item in records:
            key = (item.publication.job, item.publication.output_kind)
            self._records.setdefault(key, []).append(item)
            self._status.setdefault(key, InputStatus(InputState.READ, item.publication.sha256, "complete"))
        return self

    def add_call(self, name: str, *records: EvidenceRecord) -> "FakeEvidenceView":
        self._calls.setdefault(name, []).extend(records)
        for item in records:
            key = (item.publication.job, item.publication.output_kind)
            self._status.setdefault(key, InputStatus(InputState.READ, item.publication.sha256, "complete"))
        return self

    def add_owasp(self, family: str, *records: EvidenceRecord) -> "FakeEvidenceView":
        self._owasp.setdefault(family, []).extend(records)
        for item in records:
            key = (item.publication.job, item.publication.output_kind)
            self._status.setdefault(key, InputStatus(InputState.READ, item.publication.sha256, "complete"))
        return self

    def add_artifact(self, *records: EvidenceRecord) -> "FakeEvidenceView":
        for item in records:
            key = (item.publication.job, item.publication.output_kind)
            self._artifacts.setdefault(key, []).append(item)
            self._status.setdefault(key, InputStatus(InputState.READ, item.publication.sha256, "complete"))
        return self

    def set_native_results(self, entity_id: str, *results: Any) -> "FakeEvidenceView":
        self._native[entity_id] = results
        return self

    def native_results(self, record: EvidenceRecord) -> tuple[Any, ...] | None:
        return self._native.get(record.entity_id)

    def set_status(self, producer: str, output_kind: str, state: InputState, *, coverage: str | None = None,
                   upstream_gap_count: int = 0) -> "FakeEvidenceView":
        self._status[(producer, output_kind)] = InputStatus(
            state, None if state in {InputState.ABSENT, InputState.DISABLED, InputState.NOT_REGISTERED} else "c" * 64,
            coverage, upstream_gap_count)
        return self

    def input_status(self, producer: str, output_kind: str) -> InputStatus:
        return self._status.get((producer, output_kind), InputStatus(InputState.ABSENT))

    def entities(self, producer: str, output_kind: str, kind: str, *, limit: int) -> Page:
        self.queries.append(("entities", producer, output_kind, kind, limit))
        found = sorted((item for item in self._records.get((producer, output_kind), []) if item.entity_kind == kind),
                       key=lambda item: item.entity_id)
        return Page(tuple(found[:limit]), len(found) > limit)

    def search_calls(self, name: str, *, limit: int, languages: tuple[str, ...] | None = None) -> Page:
        self.queries.append(("search_calls", name, limit))
        found = sorted((item for item in self._calls.get(name, [])
                        if languages is None or not isinstance(item.payload.get("language"), str)
                        or not item.payload["language"].strip() or language_matches(item.payload["language"], languages)),
                       key=lambda item: item.entity_id)
        return Page(tuple(found[:limit]), len(found) > limit)

    def set_arguments(self, entity_id: str, arguments: tuple[CallArgument, ...] | None) -> "FakeEvidenceView":
        """The written arguments of one call; ``None`` when the syntax tree holds no argument list."""
        self._arguments[entity_id] = arguments
        return self

    def call_arguments(self, records: tuple[EvidenceRecord, ...]) -> dict[str, tuple[CallArgument, ...]]:
        """A socket call without configured arguments is written with plain ones, as many as it takes."""
        found = {}
        for item in records:
            name = str(item.payload.get("syntax", {}).get("written_name")).removeprefix("::")
            arguments = self._arguments.get(
                item.entity_id, (CallArgument("identifier"),) * SOCKET_CALL_ARGUMENTS.get(name, 0))
            if arguments is not None:
                found[item.entity_id] = arguments
        return found

    def add_captured_build(self, *builds: CapturedBuild) -> "FakeEvidenceView":
        self._builds += builds
        self.set_status("job_codeql_analysis", "codeql_plan_and_summary", InputState.READ)
        return self

    def captured_builds(self) -> tuple[CapturedBuild, ...]:
        return self._builds

    def add_symbols(self, binary: str, *paths: str) -> "FakeEvidenceView":
        """Debug symbols of the binary with this artifact id that name these target files."""
        for path in paths:
            self._symbols.setdefault(path, set()).add(binary)
        return self.set_status("job_debug_symbol_indexing", "normalized_symbols", InputState.READ)

    def symbol_binaries(self, paths: tuple[str, ...]) -> dict[str, frozenset[str]]:
        self.queries.append(("symbol_binaries", paths))
        return {path: frozenset(self._symbols[path]) for path in paths if path in self._symbols}

    def add_captured_source(self, scope_id: str, path: str, text: str) -> "FakeEvidenceView":
        self._texts[scope_id, path] = text
        return self

    def captured_sources(self, scope_id: str, paths: tuple[str, ...]) -> CapturedText:
        self.queries.append(("captured_sources", scope_id, paths))
        texts = {path: self._texts[scope_id, path] for path in paths if (scope_id, path) in self._texts}
        return CapturedText(texts, len(paths) - len(texts))

    def add_build_presence(self, lines: LineRange, presence: BuildPresence) -> "FakeEvidenceView":
        self._presence[lines] = presence
        return self

    def build_presence(self, ranges: tuple[LineRange, ...]) -> dict[LineRange, BuildPresence]:
        return {item: self._presence[item] for item in ranges if item in self._presence}

    def add_build_project(self, *projects: BuildProject) -> "FakeEvidenceView":
        self._projects += projects
        self.set_status("job_target_catalog", "catalog_documents", InputState.READ)
        return self

    def build_projects(self) -> tuple[BuildProject, ...]:
        return self._projects

    def entity_batches(self, producer: str, output_kind: str, kind: str, *, batch: int,
                       containing: str | None = None) -> Iterator[tuple[EvidenceRecord, ...]]:
        found = self.entities(producer, output_kind, kind, limit=10**9).records
        if containing is not None:
            found = tuple(item for item in found if containing in repr(item.payload))
        for start in range(0, len(found), batch):
            yield found[start:start + batch]

    def owasp_batches(self, family: str, *, batch: int) -> Iterator[tuple[EvidenceRecord, ...]]:
        found = self.owasp_records(family, limit=10**9).records
        for start in range(0, len(found), batch):
            yield found[start:start + batch]

    def owasp_records(self, family: str, *, limit: int) -> Page:
        self.queries.append(("owasp_records", family, limit))
        found = sorted(self._owasp.get(family, []), key=lambda item: item.entity_id)
        return Page(tuple(found[:limit]), len(found) > limit)

    def artifacts(self, producer: str, output_kind: str, *, limit: int) -> Page:
        self.queries.append(("artifacts", producer, output_kind, limit))
        found = sorted(self._artifacts.get((producer, output_kind), []), key=lambda item: item.entity_id)
        return Page(tuple(found[:limit]), len(found) > limit)
