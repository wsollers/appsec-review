"""The one interface lanes read accepted evidence through (T-107).

A lane never opens a shard, a handoff or the target tree. It asks an ``EvidenceView`` bounded
questions; the job supplies a view over the attempt's admitted inputs, tests supply an in-memory
one. ``open_input`` turns an input's state into the ledger row and gaps of the design's gap table,
so every lane reports absence the same way.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterator, Mapping, Protocol

from appsec_review.interchange import GapCode, producer_gap
from appsec_review.threat_model.contract import EvidenceRecord, FactKind, InputLedgerRow, InputState


@dataclass(frozen=True, slots=True)
class InputStatus:
    """What the claim says about one declared input before any record is read."""
    state: InputState
    handoff_sha256: str | None = None
    coverage_disposition: str | None = None
    upstream_gap_count: int = 0


@dataclass(frozen=True, slots=True)
class Page:
    """A bounded answer. ``truncated`` means more records exist than ``limit`` allowed."""
    records: tuple[EvidenceRecord, ...] = ()
    truncated: bool = False


@dataclass(frozen=True, slots=True)
class CallArgument:
    """The shape of one written argument of a call. ``callee`` is set when it is itself a call."""
    node_type: str
    callee: str | None = None
    names_scoped_symbol: bool = False  # ``&Class::member``


@dataclass(frozen=True, slots=True)
class CapturedBuild:
    """What one accepted build is recorded to have compiled, from its captured CodeQL database.

    ``scope_id`` is the CodeQL scope that read the capture, which code-graph records name.
    ``paths`` are the target files in the capture; empty when the list could not be confirmed, and
    ``problem`` then says why. ``language`` is the CodeQL language of the capture, when it is named.
    """
    build_unit_id: str
    scope_id: str | None
    paths: tuple[str, ...] = ()
    evidence: tuple[EvidenceRecord, ...] = ()
    problem: str | None = None
    language: str | None = None


@dataclass(frozen=True, slots=True)
class BuildProject:
    """One project file of a build description, with its complete source list.

    ``path`` is unknown when the catalog does not say which file the project is. ``products`` are the
    names its output can have, ``builds`` is ``None`` when the file does not settle the kind.
    References are paths of other projects whose output it links. ``unread_outputs`` counts the outputs
    of a Makefile project whose file name depends on a build setting. ``open_names`` are patterns for
    files it may have besides ``sources`` (``jobs/project_sources.py``, ``FileList``).
    """
    build_unit_id: str
    name: str
    path: str | None
    sources: tuple[str, ...]
    evidence: EvidenceRecord
    products: tuple[str, ...] = ()
    builds: FactKind | None = None
    references: tuple[str, ...] = ()
    conditional_references: tuple[str, ...] = ()
    unused_references: int = 0
    unread_outputs: int = 0
    open_names: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class CapturedText:
    """Source text by target path. ``unread`` files were asked for and are not in ``texts``."""
    texts: Mapping[str, str] = field(default_factory=dict)
    unread: int = 0


@dataclass(frozen=True, slots=True)
class BuildPresence:
    """What each captured build's own records say about one range of source lines, by CodeQL scope id.

    A build whose capture no scope read is named by its build unit, always under ``unknown``.
    ``unknown`` says per scope why its records do not settle it. ``proven`` is the part of
    ``contained`` a published CodeQL fact shows; the rest follows from the preprocessor conditions
    around the lines and that build's settings.
    """
    contained: tuple[str, ...] = ()
    excluded: tuple[str, ...] = ()
    unknown: Mapping[str, str] = field(default_factory=dict)
    proven: tuple[str, ...] = ()

    def attributes(self) -> dict[str, Any]:
        """The form a fact carries it in."""
        return {"contained": self.contained, "excluded": self.excluded, "unknown": dict(self.unknown),
                "proven": self.proven}


LineRange = tuple[str, int, int]  # target path, first line, last line


class EvidenceView(Protocol):
    def input_status(self, producer: str, output_kind: str) -> InputStatus:
        """State of a declared input; never raises for an absent optional producer."""

    def entities(self, producer: str, output_kind: str, kind: str, *, limit: int) -> Page:
        """Entities of one kind published by one producer output, in entity-id order."""

    def entity_batches(self, producer: str, output_kind: str, kind: str, *, batch: int,
                       containing: str | None = None) -> Iterator[tuple[EvidenceRecord, ...]]:
        """Every entity of one kind, at most ``batch`` at a time; nothing is left out.

        ``containing`` keeps only the entities whose payload has this text somewhere.
        """

    def search_calls(self, name: str, *, limit: int, languages: tuple[str, ...] | None = None) -> Page:
        """Exact written-name calls, optionally language-bounded; unknown languages remain diagnostic."""

    def call_arguments(self, records: tuple[EvidenceRecord, ...]) -> Mapping[str, tuple[CallArgument, ...]]:
        """Arguments, by entity id, of calls ``search_calls`` returned; a call without a recorded list is left out."""

    def owasp_records(self, family: str, *, limit: int) -> Page:
        """Records from ``job_owasp_control_assessment/owasp_workbench`` shards by family."""

    def owasp_batches(self, family: str, *, batch: int) -> Iterator[tuple[EvidenceRecord, ...]]:
        """Every record of the family, at most ``batch`` at a time; nothing is left out."""

    def native_results(self, record: EvidenceRecord) -> tuple[Any, ...] | None:
        """The scanner's own results behind an observation; ``None`` when one of them cannot be read."""

    def artifacts(self, producer: str, output_kind: str, *, limit: int) -> Page:
        """Artifact-level records published by one producer output, in entity-id order."""

    def captured_builds(self) -> tuple[CapturedBuild, ...]:
        """The accepted builds whose compiled sources CodeQL captured, in build-unit order."""

    def build_projects(self) -> tuple[BuildProject, ...]:
        """The MSBuild projects of the target catalog; none when it holds none or was not read."""

    def symbol_binaries(self, paths: tuple[str, ...]) -> Mapping[str, frozenset[str]]:
        """The artifact-catalog ids of the binaries whose debug symbols name each of these target files.

        A file no symbol names is left out.
        """

    def captured_sources(self, scope_id: str, paths: tuple[str, ...]) -> CapturedText:
        """The text of these target files as the scope's CodeQL database kept it, within fixed bounds.

        A file whose bytes are not the ones the accepted CodeQL plan recorded is left out.
        """

    def build_presence(self, ranges: tuple[LineRange, ...]) -> Mapping[LineRange, BuildPresence]:
        """Which captured builds compiled these lines; a range of a file none of them read is left out."""


@dataclass(frozen=True, slots=True)
class OpenedInput:
    readable: bool
    row: InputLedgerRow
    gaps: tuple[Mapping[str, Any], ...]


# No input gap is retryable. ``retryable`` asks whether running THIS job again could close the gap,
# and the runtime never reuses an accepted attempt that has a retryable gap. An absent, empty or
# partial input is closed only by its producer publishing a new accepted handoff, which changes a
# pinned upstream digest and reruns this job by itself; rerunning over the same pins repeats the gap.
_UNREADABLE = {
    InputState.ABSENT: "has no accepted handoff in this attempt's claim",
    InputState.DISABLED: "is disabled in configuration",
    InputState.NOT_REGISTERED: "producer is not registered",
}


def open_input(view: EvidenceView, producer: str, output_kind: str, *, unit_id: str) -> OpenedInput:
    """The ledger row and gaps for one input; ``readable`` says whether records may be asked for."""
    status = view.input_status(producer, output_kind)
    scope = f"{producer}/{output_kind}"
    row = InputLedgerRow(producer, output_kind, status.state, status.handoff_sha256,
                         status.coverage_disposition, status.upstream_gap_count)
    if status.state in _UNREADABLE:
        return OpenedInput(False, row, (producer_gap(
            GapCode.INPUT_UNAVAILABLE, f"{scope} {_UNREADABLE[status.state]}", unit_id=unit_id,
            scope_id=producer),))
    if status.state is InputState.EMPTY:
        return OpenedInput(False, row, (producer_gap(
            GapCode.OUTPUT_MISSING, f"{scope} was declared but nothing was published", unit_id=unit_id,
            scope_id=scope),))
    if status.state is InputState.PARTIAL:
        return OpenedInput(True, row, (producer_gap(
            GapCode.PRODUCER_REPORTED_GAP,
            f"{scope} was accepted with {status.upstream_gap_count} upstream gaps "
            f"(coverage {status.coverage_disposition or 'unstated'})",
            unit_id=unit_id, scope_id=scope),))
    return OpenedInput(True, row, ())


def truncated_gap(query: str, limit: int, *, unit_id: str, dropped: int | None = None,
                  kinds: Mapping[str, int] | None = None) -> Mapping[str, Any]:
    counted = "" if dropped is None else f"; {dropped} were left out"
    if kinds:
        counted += ": " + ", ".join(f"{count} {kind}" for kind, count in sorted(kinds.items()))
    return producer_gap(GapCode.TRUNCATED,
                        f"{query} reached its bound of {limit}; the result is not complete{counted}",
                        unit_id=unit_id, scope_id=query)


def no_records_gap(row: InputLedgerRow, *, unit_id: str, detail: str = "") -> tuple[Mapping[str, Any], ...]:
    """The gap of an input that was available but gave this lane no record; else nothing."""
    if row.state not in {InputState.READ, InputState.PARTIAL} or row.records_read:
        return ()
    scope = f"{row.producer}/{row.output_kind}"
    return (producer_gap(GapCode.EMPTY_RESULT, f"{scope} was published but 0 records were read from it{detail}",
                         unit_id=unit_id, scope_id=scope),)


def empty_gap(lane: str, *, unit_id: str) -> Mapping[str, Any]:
    return producer_gap(GapCode.EMPTY_RESULT, f"{lane} read its inputs and established nothing",
                        unit_id=unit_id, scope_id=lane)


def with_count(row: InputLedgerRow, records_read: int) -> InputLedgerRow:
    return InputLedgerRow(row.producer, row.output_kind, row.state, row.handoff_sha256,
                          row.coverage_disposition, row.upstream_gap_count, records_read)
