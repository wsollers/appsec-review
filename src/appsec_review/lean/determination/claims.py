"""The vulnerability-list input and the normalized claims every intake format becomes."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
from typing import Any, ClassVar

from appsec_review.storage.atomic import canonical_json_sha256

from ._fields import Document, Fields, plain, unique_by
from .identity import DocumentRef, NamedValue, SnapshotRef, SourceLocation, read_ref
from .vocabulary import (
    ClaimGap,
    ClaimSourceKind,
    ExclusionReason,
    ModelErrorKind,
    PropertyTemplate,
)

VULNERABILITY_LIST_SCHEMA = "appsec-review/lean-vulnerability-list/1"
CLAIM_SET_SCHEMA = "appsec-review/lean-claim-set/1"
CLAIM_LIMIT = 100_000


@dataclass(frozen=True, slots=True)
class HistoryLead:
    """The commits and the pattern that raised a candidate. A pattern is not a claimed failure."""

    commits: tuple[str, ...]
    signal: str
    detector: str | None
    detector_version: str | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> HistoryLead:
        read = Fields(raw, where)
        result = cls(read.scalars("commits", "git_sha", minimum=1), read.text("signal"),
                     read.optional("detector", lambda name: read.text(name, 200)),
                     read.optional("detector_version", lambda name: read.text(name, 200)))
        read.done()
        return result


def _history(read: Fields) -> HistoryLead | None:
    return read.optional("history", lambda name: HistoryLead.from_mapping(
        read.take(name), f"{read.where}.{name}"))


@dataclass(frozen=True, slots=True)
class ListedFinding:
    """One vulnerability to decide. Its ID, title and snapshot are mandatory; ``locations`` may be empty.

    ``statement`` is the specific failure claimed. A lead without one has to be made precise
    before anything can be proved about it.
    """

    finding_id: str
    snapshot_id: str
    title: str
    statement: str | None
    cwe: str | None
    property_class: str | None
    locations: tuple[SourceLocation, ...]
    history: HistoryLead | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ListedFinding:
        read = Fields(raw, where)
        result = cls(read.identifier("finding_id"), read.identifier("snapshot_id"), read.text("title", 1000),
                     read.optional("statement", lambda name: read.text(name, 20_000)),
                     read.optional("cwe", read.cwe), read.optional("property_class", read.identifier),
                     read.items("locations", SourceLocation.from_mapping, limit=256), _history(read))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class VulnerabilityList(Document):
    """The standalone input format. Findings may name different snapshots of the target.

    ``source_kind`` is ``vulnerability_list``, or ``history`` for candidates raised from commits.
    """

    SCHEMA: ClassVar[str] = VULNERABILITY_LIST_SCHEMA

    list_id: str
    source_kind: ClaimSourceKind
    target: str
    snapshots: tuple[SnapshotRef, ...]
    findings: tuple[ListedFinding, ...]

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> VulnerabilityList:
        read = Fields(raw, "list")
        read.schema(cls.SCHEMA)
        result = cls(read.identifier("list_id"), read.enum("source_kind", ClaimSourceKind),
                     read.identifier("target"),
                     read.items("snapshots", SnapshotRef.from_mapping, minimum=1),
                     read.items("findings", ListedFinding.from_mapping, limit=CLAIM_LIMIT))
        read.done()
        if result.source_kind not in (ClaimSourceKind.VULNERABILITY_LIST, ClaimSourceKind.HISTORY):
            raise ValueError("list.source_kind must be vulnerability_list or history")
        known = unique_by(result.snapshots, lambda row: row.snapshot_id, "list.snapshots")
        unique_by(result.findings, lambda row: row.finding_id, "list.findings")
        if any(row.target != result.target for row in result.snapshots):
            raise ValueError("list.snapshots must all name the list's target")
        for row in result.findings:
            if row.snapshot_id not in known:
                raise ValueError(f"list finding {row.finding_id} names unknown snapshot {row.snapshot_id}")
            if (row.history is not None) != (result.source_kind is ClaimSourceKind.HISTORY):
                raise ValueError(f"list finding {row.finding_id} requires history exactly when the list's "
                                 "source_kind is history")
        return result


@dataclass(frozen=True, slots=True)
class FlowStep:
    location: SourceLocation | None
    message: str | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> FlowStep:
        read = Fields(raw, where)
        result = cls(read.optional("location", lambda name: SourceLocation.from_mapping(
                         read.take(name), f"{where}.{name}")),
                     read.optional("message", lambda name: read.text(name, 20_000)))
        read.done()
        return result


def read_flow(raw: object, where: str) -> tuple[FlowStep, ...]:
    return Fields({"steps": raw}, where).items("steps", FlowStep.from_mapping, limit=100_000)


@dataclass(frozen=True, slots=True)
class Alert:
    """The tool result a claim came from, so a decision can be traced to the original alert.

    ``query_suite`` is only what the caller stated; SARIF does not record it. ``query_packs`` is
    what the file itself lists.
    """

    tool: str
    tool_version: str | None
    query_suite: str | None
    query_packs: tuple[NamedValue, ...]
    category: str | None
    rule_id: str
    rule_name: str | None
    level: str | None
    fingerprints: tuple[NamedValue, ...]
    alert_url: str | None
    suppressed: bool
    data_flows: tuple[tuple[FlowStep, ...], ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Alert:
        read = Fields(raw, where)
        result = cls(
            read.text("tool", 200), read.optional("tool_version", lambda name: read.text(name, 200)),
            read.optional("query_suite", lambda name: read.text(name, 500)),
            read.items("query_packs", NamedValue.from_mapping),
            read.optional("category", lambda name: read.text(name, 1000)), read.text("rule_id", 500),
            read.optional("rule_name", lambda name: read.text(name, 1000)),
            read.optional("level", read.identifier), read.items("fingerprints", NamedValue.from_mapping, limit=64),
            read.optional("alert_url", lambda name: read.text(name, 2000)), read.boolean("suppressed"),
            read.items("data_flows", read_flow, limit=10_000),
        )
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class PropertyHint:
    """Templates that could express a claim. A hint never becomes a proposition by itself."""

    templates: tuple[PropertyTemplate, ...]
    error_kinds: tuple[ModelErrorKind, ...]
    basis: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> PropertyHint:
        read = Fields(raw, where)
        result = cls(read.enums("templates", PropertyTemplate), read.enums("error_kinds", ModelErrorKind),
                     read.text("basis", 500))
        read.done()
        if not result.templates:
            raise ValueError(f"{where}.templates must not be empty")
        return result


@dataclass(frozen=True, slots=True)
class Claim:
    """One finding to decide, whatever format it arrived in."""

    claim_id: str
    source_id: str
    source_kind: ClaimSourceKind
    source_finding_id: str
    upstream_state: str | None
    upstream_refs: tuple[DocumentRef, ...]
    snapshot: SnapshotRef | None
    title: str
    statement: str | None
    cwe: str | None
    property_class: str | None
    locations: tuple[SourceLocation, ...]
    alert: Alert | None
    history: HistoryLead | None
    hint: PropertyHint | None
    gaps: tuple[ClaimGap, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Claim:
        read = Fields(raw, where)

        def part(name: str, kind: Any) -> Any:
            return read.optional(name, lambda key: kind.from_mapping(read.take(key), f"{where}.{key}"))

        result = cls(
            read.identifier("claim_id"), read.identifier("source_id"),
            read.enum("source_kind", ClaimSourceKind), read.text("source_finding_id", 1000),
            read.optional("upstream_state", read.identifier),
            read.items("upstream_refs", DocumentRef.from_mapping, limit=64), part("snapshot", SnapshotRef),
            read.text("title", 1000), read.optional("statement", lambda name: read.text(name, 20_000)),
            read.optional("cwe", read.cwe), read.optional("property_class", read.identifier),
            read.items("locations", SourceLocation.from_mapping, limit=1024), part("alert", Alert),
            _history(read), part("hint", PropertyHint), read.enums("gaps", ClaimGap),
        )
        read.done()
        if ((result.alert is not None) != (result.source_kind is ClaimSourceKind.SARIF)
                or (result.history is not None) != (result.source_kind is ClaimSourceKind.HISTORY)):
            raise ValueError(f"{where} requires alert exactly for sarif and history exactly for history")
        for gap, present in result.missing.items():
            if present != (gap in result.gaps):
                raise ValueError(f"{where}.gaps must {'include' if present else 'omit'} {gap.value}")
        return result

    @property
    def missing(self) -> dict[ClaimGap, bool]:
        """The gaps that follow from the claim's own fields, and whether each applies."""
        return {
            ClaimGap.NO_SNAPSHOT: self.snapshot is None,
            ClaimGap.NO_STATEMENT: self.statement is None,
            ClaimGap.NO_LOCATION: not self.locations,
            ClaimGap.NO_FUNCTION: not any(row.function for row in self.locations),
            ClaimGap.RULE_NOT_MAPPED: self.alert is not None and self.hint is None,
        }

    def with_gaps(self, *extra: ClaimGap) -> Claim:
        """The claim with its gaps recomputed, plus gaps only the caller can know about.

        Nothing here can confirm which source a scan was made of, so a remark that this is not
        confirmed stays.
        """
        remark = ClaimGap.SOURCE_VERSION_NOT_CONFIRMED
        kept = (*(gap for gap, present in self.missing.items() if present), *extra,
                *([remark] if remark in self.gaps else ()))
        return replace(self, gaps=tuple(dict.fromkeys(kept)))

    @property
    def content_sha256(self) -> str:
        """What is claimed about which code, independent of its ID, source and snapshot.

        A location is identified by its text when that was recorded, so unrelated edits that move
        lines keep the claim the same. Otherwise its line numbers are used.
        """
        def place(row: SourceLocation) -> list[object]:
            return ([row.path, row.function, row.line_sha256] if row.line_sha256 is not None
                    else [row.path, row.function, row.start_line, row.end_line, row.start_column])

        return canonical_json_sha256({
            "title": self.title, "statement": self.statement, "cwe": self.cwe,
            "property_class": self.property_class, "locations": [place(row) for row in self.locations],
            "rule_id": self.alert.rule_id if self.alert else None,
            "data_flows": [[[place(step.location) if step.location else None, step.message] for step in flow]
                           for flow in self.alert.data_flows] if self.alert else [],
            "history": plain(self.history),
        })

    @property
    def ref(self) -> DocumentRef:
        return DocumentRef(self.claim_id, self.content_sha256)


@dataclass(frozen=True, slots=True)
class ExcludedRecord:
    source_id: str
    source_finding_id: str
    reason: ExclusionReason
    detail: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ExcludedRecord:
        read = Fields(raw, where)
        result = cls(read.identifier("source_id"), read.text("source_finding_id", 1000),
                     read.enum("reason", ExclusionReason), read.text("detail"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class ClaimSource:
    """One input. ``sha256`` is the digest of its bytes, or of its file list for an earlier run."""

    source_id: str
    kind: ClaimSourceKind
    sha256: str
    records: int

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ClaimSource:
        read = Fields(raw, where)
        result = cls(read.identifier("source_id"), read.enum("kind", ClaimSourceKind), read.sha256("sha256"),
                     read.integer("records"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class ClaimSet(Document):
    """Every record of every source, either as a claim or as a listed exclusion.

    A set with ``part_of`` has only some claims of the set it names, which has the exclusions. Its
    sources are those of the whole set and count the records they had there.
    """

    SCHEMA: ClassVar[str] = CLAIM_SET_SCHEMA

    claim_set_id: str
    target: str
    sources: tuple[ClaimSource, ...]
    claims: tuple[Claim, ...]
    excluded: tuple[ExcludedRecord, ...]
    part_of: DocumentRef | None = None

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> ClaimSet:
        read = Fields(raw, "claims")
        read.schema(cls.SCHEMA)
        result = cls(read.identifier("claim_set_id"), read.identifier("target"),
                     read.items("sources", ClaimSource.from_mapping, minimum=1),
                     read.items("claims", Claim.from_mapping, limit=CLAIM_LIMIT),
                     read.items("excluded", ExcludedRecord.from_mapping, limit=CLAIM_LIMIT),
                     read.optional("part_of", lambda name: read_ref(read, name)))
        read.done()
        if result.part_of is not None and result.excluded:
            raise ValueError("claims.excluded belongs to the whole set and not to a part of it")
        sources = unique_by(result.sources, lambda row: row.source_id, "claims.sources")
        unique_by(result.claims, lambda row: row.claim_id, "claims.claims")
        counts = dict.fromkeys(sources, 0)
        for row in (*result.claims, *result.excluded):
            if row.source_id not in counts:
                raise ValueError(f"claims record {row.source_finding_id} names unknown source {row.source_id}")
            if isinstance(row, Claim) and row.source_kind is not sources[row.source_id].kind:
                raise ValueError(f"claim {row.claim_id} and its source name different source kinds")
            counts[row.source_id] += 1
        for source in result.sources:
            if counts[source.source_id] > source.records or (
                    result.part_of is None and counts[source.source_id] != source.records):
                raise ValueError(f"claims source {source.source_id} read {source.records} records but "
                                 f"accounts for {counts[source.source_id]}")
        if any(row.snapshot is not None and row.snapshot.target != result.target for row in result.claims):
            raise ValueError("claims must all concern the set's target")
        return result

    @property
    def ref(self) -> DocumentRef:
        return DocumentRef.of(self.claim_set_id, self)

    @property
    def whole(self) -> DocumentRef:
        """The set that has every claim: this one, unless it is a part."""
        return self.part_of or self.ref

    def part(self, claim_set_id: str, claim_ids: Iterable[str]) -> ClaimSet:
        """The named claims, which may be none, unchanged and in the same order."""
        chosen = set(claim_ids)
        if self.part_of is not None:
            raise ValueError("a part of a claim set cannot be divided again")
        if missing := chosen - {row.claim_id for row in self.claims}:
            raise ValueError(f"the claim set has no claim {min(missing)}")
        return replace(self, claim_set_id=claim_set_id, excluded=(), part_of=self.ref,
                       claims=tuple(row for row in self.claims if row.claim_id in chosen))
