"""Join what the sources report this round with the claims of the previous round.

A finding keeps one claim from round to round, so its decisions can be reused. When it is not
certain that a report and an earlier claim are the same finding, both are kept and the new one says
which earlier claim it may repeat. Nothing is merged or dropped because two claims look alike.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from enum import StrEnum
import re

from .bundle import RoundBundle, is_located
from .claims import Claim, ClaimSource
from .identity import SnapshotRef, SourceLocation
from .intake import SourceClaims
from .inventory import CallGraph
from .tracing import FollowedClaim, functions_at
from .vocabulary import TraceStatus

CARRIED_SOURCE_PREFIX = "previous-round-"
_AGAIN = re.compile(r"\.again-\d+$")
_COMPARED = ("source_kind", "source_finding_id", "upstream_state", "upstream_refs", "title", "statement", "cwe",
             "property_class", "locations", "alert", "history")


class ClaimOrigin(StrEnum):
    NEW = "new"
    CONTINUED = "continued"
    CARRIED = "carried"


@dataclass(frozen=True, slots=True)
class JoinedClaim:
    """One claim of the new set and where it came from.

    ``reported`` is the claim exactly as a source reported it this round; a carried claim has none.
    ``changed`` names the fields in which that report differs from the claim that is continued.
    """

    claim: Claim
    origin: ClaimOrigin
    reported: Claim | None = None
    followed: FollowedClaim | None = None
    changed: tuple[str, ...] = ()
    may_repeat: tuple[str, ...] = ()
    note: str | None = None

    @property
    def is_lost(self) -> bool:
        return self.followed is not None and _is_lost(self.followed)


def _is_lost(followed: FollowedClaim) -> bool:
    return followed.status in (TraceStatus.REMOVED, TraceStatus.UNKNOWN)


def _same_source(one: SnapshotRef | None, other: SnapshotRef | None) -> bool:
    return one is not None and other is not None and one.same_source(other)


def _stem(claim_id: str) -> str:
    """The part of an ID that repeats of it share. It leaves room for the suffix."""
    return _AGAIN.sub("", claim_id)[:180]


def _rule(claim: Claim) -> str | None:
    return claim.alert.rule_id if claim.alert else None


def _wording(claim: Claim) -> tuple[object, ...]:
    return claim.source_kind, claim.title, claim.statement, claim.cwe, claim.property_class, _rule(claim)


def _lines(claim: Claim) -> list[SourceLocation]:
    return [replace(place, line_sha256=None) for place in claim.locations]


def _line_text(claim: Claim) -> list[tuple[object, ...]] | None:
    places = [(place.path, place.function, place.line_sha256) for place in claim.locations]
    return places if places and all(place[2] for place in places) else None


def _weaknesses(claim: Claim) -> set[str]:
    return {name for name in (claim.cwe, _rule(claim)) if name is not None}


class _Joiner:
    def __init__(self, parts: Sequence[SourceClaims], previous: RoundBundle | None,
                 followed: Mapping[str, FollowedClaim], graph: CallGraph | None) -> None:
        self.parts, self.followed, self.graph = parts, followed, graph
        self.earlier = {row.claim_id: row for row in previous.claims.claims} if previous else {}
        if set(self.earlier) != set(followed):
            raise ValueError("every claim of the previous round must be followed to the current code")
        self.earlier_sources = {row.source_id: row for row in previous.claims.sources} if previous else {}
        self.sources = {row.source.source_id: row.source for row in parts}
        self.old_functions = {row.key for row in previous.inventory.functions} if previous else frozenset()
        self.reported_ids = {claim.claim_id for row in parts for claim in row.claims}
        self.assigned: set[str] = set()
        self.continued: set[str] = set()
        self.families: defaultdict[str, list[Claim]] = defaultdict(list)
        self.by_content: defaultdict[str, list[Claim]] = defaultdict(list)
        for claim in self.earlier.values():
            self.families[_stem(claim.claim_id)].append(claim)
            for digest in {claim.content_sha256, followed[claim.claim_id].claim.content_sha256}:
                self.by_content[digest].append(claim)

    def functions(self, claim: Claim) -> frozenset[str]:
        """The compiled functions a report is about, when it is about the current code."""
        if self.graph is None or not _same_source(claim.snapshot, self.graph.inventory.snapshot):
            return frozenset()
        return frozenset(key for place in claim.locations for key in functions_at(place, self.graph))

    def _is_same_record(self, report: Claim, earlier: Claim) -> bool:
        """Whether both were read from the same entry of the same file."""
        now, then = self.sources[report.source_id], self.earlier_sources[earlier.source_id]
        return now == then and report.source_finding_id == earlier.source_finding_id

    def _continues(self, report: Claim, earlier: Claim, functions: frozenset[str]) -> bool:
        followed = self.followed[earlier.claim_id]
        if _wording(report) != _wording(earlier):
            return False
        if _is_lost(followed) and self.graph is not None and is_located(report, self.graph):
            # Only this report can still be decided, so it must not disappear into a lost claim.
            return False
        return (self._is_same_record(report, earlier)
                or (_same_source(report.snapshot, earlier.snapshot) and _lines(report) == _lines(earlier))
                or report.content_sha256 in (earlier.content_sha256, followed.claim.content_sha256)
                or (_line_text(report) is not None
                    and _line_text(report) in (_line_text(earlier), _line_text(followed.claim)))
                or (bool(functions) and functions <= set(followed.functions)))

    def _family(self, report: Claim) -> list[Claim]:
        return sorted(self.families[_stem(report.claim_id)], key=lambda row: (
            row.source_id != report.source_id, row.claim_id != report.claim_id))

    def _same_content(self, report: Claim) -> list[Claim]:
        """Earlier claims with this content. Only their line numbers can tell them apart."""
        return sorted(self.by_content[report.content_sha256], key=lambda row: (
            _lines(report) != _lines(self.followed[row.claim_id].claim)))

    def _match(self, report: Claim, candidates: Iterable[Claim], functions: frozenset[str]) -> Claim | None:
        for earlier in candidates:
            if earlier.claim_id not in self.continued and self._continues(report, earlier, functions):
                self.continued.add(earlier.claim_id)
                return earlier
        return None

    def _continue(self, report: Claim, earlier: Claim) -> JoinedClaim:
        """The followed claim is used as it is, because later records refer to it by content."""
        followed = self.followed[earlier.claim_id]
        return JoinedClaim(
            replace(followed.claim, source_id=report.source_id), ClaimOrigin.CONTINUED, report, followed,
            tuple(name for name in _COMPARED if getattr(report, name) != getattr(followed.claim, name)),
            tuple(row.claim_id for row in self.by_content[report.content_sha256] if row is not earlier))

    def _new(self, report: Claim) -> JoinedClaim:
        claim_id = report.claim_id
        same_id = [row.claim_id for row in self._family(report)]
        note = None
        if claim_id in self.earlier or claim_id in self.assigned:
            note = (f"The ID {claim_id} belongs to an earlier claim that this report does not certainly repeat. "
                    "Both are kept." if claim_id in self.earlier else
                    f"The ID {claim_id} was reported more than once this round. Every report is kept.")
            if claim_id not in self.earlier:
                same_id.append(claim_id)
            number = 2
            while claim_id in self.earlier or claim_id in self.assigned or claim_id in self.reported_ids:
                claim_id = f"{_stem(report.claim_id)}.again-{number}"
                number += 1
        self.assigned.add(claim_id)
        same_content = [row.claim_id for row in self.by_content[report.content_sha256]]
        return JoinedClaim(replace(report, claim_id=claim_id), ClaimOrigin.NEW, report,
                           may_repeat=tuple(dict.fromkeys((*same_id, *same_content))), note=note)

    def join(self) -> list[JoinedClaim]:
        reports = [(claim, self.functions(claim)) for row in self.parts for claim in row.claims]
        matches = [self._match(claim, self._family(claim), functions) for claim, functions in reports]
        rows = []
        for (claim, functions), earlier in zip(reports, matches):
            earlier = earlier or self._match(claim, self._same_content(claim), functions)
            rows.append(self._continue(claim, earlier) if earlier else self._new(claim))
        for claim_id in self.earlier:
            if claim_id not in self.continued:
                followed = self.followed[claim_id]
                source_id = f"{CARRIED_SOURCE_PREFIX}{followed.claim.source_kind.value}"
                rows.append(JoinedClaim(replace(followed.claim, source_id=source_id), ClaimOrigin.CARRIED,
                                        followed=followed))
        return self._name_repeats(rows)

    def _name_repeats(self, rows: list[JoinedClaim]) -> list[JoinedClaim]:
        """List the claims each new one may repeat: the same weakness in the same function, or a
        claim whose code was lost where this one's code is new or in the same file."""
        about = [frozenset(row.followed.functions) if row.followed and not row.is_lost
                 else frozenset() if row.followed else self.functions(row.claim) for row in rows]
        by_place: defaultdict[tuple[str, str], list[str]] = defaultdict(list)
        lost: defaultdict[str, list[tuple[str, set[str]]]] = defaultdict(list)
        for row, functions in zip(rows, about):
            for weakness in _weaknesses(row.claim):
                if row.is_lost:
                    lost[weakness].append((row.claim.claim_id, {place.path for place in row.claim.locations}))
                for key in functions:
                    by_place[weakness, key].append(row.claim.claim_id)
        named = []
        for row, functions in zip(rows, about):
            if row.origin is not ClaimOrigin.NEW:
                named.append(row)
                continue
            paths = {place.path for place in row.claim.locations}
            is_new_code = bool(functions - self.old_functions)
            found = [*row.may_repeat]
            for weakness in sorted(_weaknesses(row.claim)):
                found += [claim_id for key in sorted(functions) for claim_id in by_place[weakness, key]]
                found += [claim_id for claim_id, places in lost[weakness] if is_new_code or places & paths]
            named.append(replace(row, may_repeat=tuple(
                claim_id for claim_id in dict.fromkeys(found) if claim_id != row.claim.claim_id)))
        return named


def join_claims(parts: Sequence[SourceClaims], previous: RoundBundle | None = None,
                followed: Mapping[str, FollowedClaim] | None = None,
                graph: CallGraph | None = None) -> tuple[tuple[JoinedClaim, ...], tuple[SourceClaims, ...]]:
    """Every claim of the new round, and the same claims by source, ready for ``combine``.

    ``followed`` comes from ``follow_claims``. Earlier claims that no source reports are carried
    under a source of their own, so that each is decided again and none ends silently.
    """
    if any(row.source.source_id.startswith(CARRIED_SOURCE_PREFIX) for row in parts):
        raise ValueError(f"a source ID must not start with {CARRIED_SOURCE_PREFIX}")
    rows = _Joiner(parts, previous, followed or {}, graph).join()
    of_source: defaultdict[str, list[Claim]] = defaultdict(list)
    for row in rows:
        of_source[row.claim.source_id].append(row.claim)
    result = [replace(part, claims=tuple(of_source.pop(part.source.source_id, ()))) for part in parts]
    for source_id, claims in of_source.items():
        assert previous is not None
        result.append(SourceClaims(ClaimSource(source_id, claims[0].source_kind, previous.claims.identity_sha256,
                                               len(claims)), tuple(claims)))
    return tuple(rows), tuple(result)
