"""What the reports say when the Lean jobs were on and judged no finding.

Such a run has no run record. What is known about it is how its findings were read, and why the job that
saves the decisions saved none.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from appsec_review.lean.determination.identity import SourceLocation

from ..lean_marks import LeanReportError
from ..linked_page import Block, Bullets, Code, Details, Heading, Line, Link, Notice, Para, Table
from ._common import fmt_int
from .lean_determination_pages import TITLE, codes, many, place

NO_VERDICT = "This says nothing about whether a finding is real."
_SHOWN_CAUSES, _SHOWN_CONTRACTS, _SHOWN_TEXT = 3, 5, 300


@dataclass(frozen=True, slots=True)
class Cause:
    """Why nothing was judged. ``contracts`` are those that got no model for this reason, if it is about models."""

    text: str
    contracts: tuple[str, ...] = ()

    @property
    def short(self) -> str:
        """The reason in one line for a report that has no room for a full tool message."""
        text = self.text if len(self.text) <= _SHOWN_TEXT else self.text[:_SHOWN_TEXT].rstrip() + " (shortened)"
        if not self.contracts:
            return text
        more = len(self.contracts) - _SHOWN_CONTRACTS
        others = f" and {many(more, 'more contract')}" if more > 0 else ""
        return f"No model for {', '.join(self.contracts[:_SHOWN_CONTRACTS])}{others}: {text}"


@dataclass(frozen=True, slots=True)
class SuppliedSource:
    """One source of findings with the claim ID, own ID and places of each finding."""

    source_id: str
    records: int
    left_out: int
    findings: tuple[tuple[str, str, tuple[SourceLocation, ...]], ...]


@dataclass(frozen=True, slots=True)
class Supplied:
    """The findings that the Lean jobs were given. ``continues`` is set if the run follows an earlier one."""

    run_id: str
    target: str
    snapshot_id: str
    sources: tuple[SuppliedSource, ...]
    continues: bool

    @classmethod
    def from_intake(cls, record: Mapping[str, Any]) -> Supplied:
        """Raises ``LeanReportError`` unless every record of every source is a finding or was left out."""
        findings: defaultdict[str, list[tuple[str, str, tuple[SourceLocation, ...]]]] = defaultdict(list)
        for row in record["claims"]:
            # A finding that continues an earlier one is not reported again when its source no longer lists it.
            reported = row["reported"] or {"source_finding_id": row["claim_id"], "locations": []}
            findings[row["source_id"]].append((row["claim_id"], reported["source_finding_id"], tuple(
                SourceLocation.from_mapping(item, "location") for item in reported["locations"])))
        sources = tuple(SuppliedSource(row["source_id"], row["records"], row["excluded"],
                                       tuple(findings.pop(row["source_id"], ()))) for row in record["sources"])
        for source in sources:
            if len(source.findings) + source.left_out != source.records:
                raise LeanReportError(f"source {source.source_id} had {source.records} records, the report accounts "
                                      f"for {len(source.findings) + source.left_out}")
        if findings:
            raise LeanReportError(f"findings name the unknown source {min(findings)}")
        return cls(record["run_id"], record["target"], record["snapshot"]["snapshot_id"], sources,
                   record["previous_run"] is not None or bool(record["previous_rounds"]))

    @property
    def count(self) -> int:
        return sum(len(row.findings) for row in self.sources)


@dataclass(frozen=True, slots=True)
class NothingJudged:
    """``supplied`` is null if the run has no record of how its findings were read."""

    causes: tuple[Cause, ...]
    supplied: Supplied | None

    def notice(self) -> tuple[str, ...]:
        """The lines at the top of a report that lists findings. Nothing marks the findings themselves."""
        more = len(self.causes) - _SHOWN_CAUSES
        return (self._result, *(f"Reason: {row.short}" for row in self.causes[:_SHOWN_CAUSES]),
                *((f"There are {many(more, 'more reason')}.",) if more > 0 else ()), *self._meaning)

    @property
    def _result(self) -> str:
        start = "The Lean jobs were on, but they judged no finding"
        return f"{start}. They were given {many(self.supplied.count, 'finding')}." if self.supplied else f"{start}."

    @property
    def _meaning(self) -> tuple[str, ...]:
        earlier = ("This run continues an earlier one and saved no decision. The next run can still start from the "
                   "earlier saved run.",) if self.supplied and self.supplied.continues else ()
        return (NO_VERDICT, *earlier)

    def page(self, record: str | None) -> tuple[Block, ...]:
        """The page that has the decisions in other runs. ``record`` is the path of the intake record from there."""
        return tuple(self._page(record))

    def _page(self, record: str | None) -> Iterator[Block]:
        yield Heading(1, TITLE)
        if self.supplied:
            yield Para(("Target ", Code(self.supplied.target), ", snapshot ", Code(self.supplied.snapshot_id),
                        ", run ", Code(self.supplied.run_id), "."))
        yield Notice("No finding was judged", (self._result, *self._meaning))
        yield Heading(2, "Why")
        yield Bullets(tuple(self._causes()))
        if self.supplied:
            yield from _supplied(self.supplied, record)

    def _causes(self) -> Iterator[Line]:
        for row in self.causes:
            yield ("No model for ", *codes(row.contracts), f": {row.text}") if row.contracts else row.text


def _supplied(supplied: Supplied, record: str | None) -> Iterator[Block]:
    yield Heading(2, f"Findings without a decision ({fmt_int(supplied.count)})")
    yield Table(("Source", "Records", "Left out because they are not a finding to decide", "Findings"), tuple(
        (Code(row.source_id), fmt_int(row.records), fmt_int(row.left_out), fmt_int(len(row.findings)))
        for row in supplied.sources))
    rows = tuple((Code(name), Code(own), Code(row.source_id), place(places))
                 for row in supplied.sources for name, own, places in row.findings)
    if rows:
        yield Details(f"All {many(len(rows), 'finding')}", (
            Table(("Finding", "Its ID in the source", "Source", "Place"), rows),))
    yield Para(("How the findings were read: ", "intake record" if record is None else Link("intake record", record),
                "."))


def group(reasons: Sequence[tuple[str | None, str]]) -> tuple[Cause, ...]:
    """One cause for each different text, with every contract that has it. The most frequent text comes first."""
    contracts: defaultdict[str, list[str]] = defaultdict(list)
    for contract, text in reasons:
        contracts[text].extend((contract,) if contract is not None else ())
    order = Counter(text for _, text in reasons).most_common()
    return tuple(Cause(text, tuple(contracts[text])) for text, _ in order)
