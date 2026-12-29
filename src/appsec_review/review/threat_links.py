"""What the accepted threat model says about the files of a package: their trust boundaries and named checks.

Both package builders place files the same way: a boundary is a package's own only when every file of the package is
in it and in no other. Anything else names the candidates and the reason instead of a guess. The facts are routing
context, never evidence.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from appsec_review.retrieval.boundary_members import boundary_members


QUERY_SET = "threat_boundaries"
MAX_BOUNDARIES_PER_PACKAGE = 8
MAX_SHOWN = 8
UNASSIGNED = "unassigned"
BOUNDARY_ROLE = "trust_boundary"
MODEL_CHECK_ROLE = "model_check"
MEMBER_FILES = "member_files"
DATA_FLOW = "data_flow"
_UNPLACED_REASONS: Mapping[str, str] = {
    "none": "no accepted trust boundary lists a file of this package",
    "ambiguous": "the files of this package are in more than one trust boundary; candidates lists them",
    "partial": "only a part of what this package covers is in the trust boundary; candidates lists it",
}
_FROM_THE_FLOWS = "from the operation's data flow; "
_CANDIDATES_BY_FILE = "the candidates are from the file map"
_CHECK_NOTE = "a place to look, not evidence that the check is right or wrong"


@dataclass(frozen=True, slots=True)
class CutBoundary:
    """A boundary whose file list the index cut, and the components that the dropped files can belong to."""
    boundary_id: str
    omitted: int
    total: int
    components: frozenset[str] | None

    def may_hold(self, path: str, components: Iterable[str],
                 boundary_files: Mapping[str, Mapping[str, bool]]) -> bool:
        if self.boundary_id in boundary_files.get(path, {}):
            return False
        owners = {item for item in components if item != UNASSIGNED and not item.startswith("disposition:")}
        return self.components is None or not owners or not owners.isdisjoint(self.components)

    @property
    def reason(self) -> str:
        return (f"{self.omitted} of {self.total} files are missing from the file list of this trust boundary, "
                "so a file that is not listed there can still belong to it")


def boundary_files(payloads: Iterable[Mapping[str, Any]]) -> tuple[dict[str, dict[str, bool]], list[CutBoundary]]:
    """For each file, the trust boundaries that hold it and whether evidence about the boundary itself names it.

    The second value lists the boundaries whose own file list is not whole.
    """
    found: dict[str, dict[str, bool]] = {}
    cut: list[CutBoundary] = []
    for payload in payloads:
        result = payload.get("result")
        if payload.get("fact_type") != "threat_boundary" or not isinstance(result, Mapping):
            continue
        cited = set(boundary_members(result, "evidence_paths"))
        listed = boundary_members(result, "source_paths")
        for path in listed:
            held = found.setdefault(path, {})
            held[result["boundary_id"]] = held.get(result["boundary_id"], False) or path in cited
        total = result.get("source_path_count")
        if type(total) is int and total > len(listed):
            # The components were counted over every file, if the index knew the owners at all.
            owned = any(link.get("files") for link in result.get("component_links") or () if isinstance(link, Mapping))
            cut.append(CutBoundary(str(result["boundary_id"]), total - len(listed), total,
                                   frozenset(boundary_members(result, "component_ids")) if owned else None))
    return found, sorted(cut, key=lambda item: item.boundary_id)


def place_files(located: Sequence[str | None], files_of: Mapping[str, Mapping[str, bool]],
                cut: Sequence[CutBoundary] = (), *,
                limit: int | None = MAX_BOUNDARIES_PER_PACKAGE) -> tuple[str | None, dict[str, Any]]:
    """The boundary of a package if all its files are in one and in no other, and every candidate otherwise.

    ``located`` has one path, or ``None``, for each thing the package is about. ``cut`` holds the boundaries that may
    have lost a file of the package.
    """
    paths = sorted({path for path in located if path})
    files: Counter[str] = Counter()
    cited: Counter[str] = Counter()
    for path in paths:
        for boundary_id, is_cited in files_of.get(path, {}).items():
            files[boundary_id] += 1
            cited[boundary_id] += is_cited
    if not paths:
        state = "unknown"
    elif not files:
        state = "none"
    elif len(files) > 1:
        state = "ambiguous"
    else:
        state = "unique" if files.total() == len(paths) and all(located) else "partial"
    if cut and state != "ambiguous":
        state = "unknown"
    ordered = sorted(files, key=lambda item: (-files[item], -cited[item], item))
    return (ordered[0] if state == "unique" else None), {
        "state": state, "package_files": len(paths), "total": len(ordered),
        "candidates": [{"boundary_id": item, "files": files[item], "evidence_files": cited[item]}
                       for item in ordered[:limit]]}


def reduced_record(record: Mapping[str, Any]) -> dict[str, Any]:
    """A placement record without its candidates, for a package that has no room for them."""
    reason = record["reason"]
    if reason is not None:
        reason = (reason.replace("; candidates lists", "; omitted_rows.jsonl lists")
                  .replace(_CANDIDATES_BY_FILE, "the candidates in omitted_rows.jsonl are from the file map"))
    return {"state": record["state"], "total": record["total"], "basis": record["basis"], "reason": reason}


@dataclass(frozen=True, slots=True)
class Fact:
    identity: str
    shard_sha256: str
    result: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class Placement:
    """Where a package sits: its boundary if there is one, what its scope says about it, and what goes with it.

    ``listing`` is ``record`` with every candidate.
    """
    boundary_id: str | None
    record: Mapping[str, Any]
    listing: Mapping[str, Any]
    facts: tuple[Fact, ...] = ()
    cut: tuple[CutBoundary, ...] = ()


@dataclass(frozen=True, slots=True)
class ThreatLinks:
    """The accepted boundary and check facts of a review scope, by file."""
    available: bool = False
    files: Mapping[str, Mapping[str, bool]] = field(default_factory=dict)
    cut: tuple[CutBoundary, ...] = ()
    boundaries: Mapping[str, Fact] = field(default_factory=dict)
    checks: Mapping[str, tuple[Fact, ...]] = field(default_factory=dict)

    @classmethod
    def load(cls, scope: Any) -> "ThreatLinks":
        shards = [shard for shard in getattr(scope, "shards", ()) if shard.get("name") == "precomputed"
                  and (shard.get("producer") or {}).get("query_set") == QUERY_SET]
        payloads: list[Mapping[str, Any]] = []
        boundaries: dict[str, Fact] = {}
        checks: dict[str, list[Fact]] = {}
        for shard in shards:
            sha = scope.shard_sha256(shard)
            for row in scope.store.entities((shard,), kinds=("precomputed_fact",)):
                payload = row["payload"]
                result = payload.get("result")
                if payload.get("query_set") != QUERY_SET or not isinstance(result, Mapping):
                    continue
                fact = Fact(row["identity"], sha, result)
                if payload.get("fact_type") == "threat_boundary":
                    payloads.append(payload)
                    boundaries.setdefault(str(result["boundary_id"]), fact)
                elif payload.get("fact_type") == "model_check":
                    checks.setdefault(str(result["path"]), []).append(fact)
        files, cut = boundary_files(payloads)
        return cls(bool(shards), files, tuple(cut), boundaries, {
            path: tuple(sorted(found, key=lambda item: (
                item.result.get("start_line") or 0, item.result.get("end_line") or 0, item.identity)))
            for path, found in sorted(checks.items())})

    def place(self, scope: Any, located: Sequence[str | None], *, flow_boundary: str | None = None) -> Placement:
        """The boundary of the things at ``located``; ``flow_boundary`` is the one their own data flows cross."""
        cut: tuple[CutBoundary, ...] = ()
        if self.available:
            cut = tuple(item for item in self.cut if any(
                item.may_hold(path, self._owners(scope, path), self.files) for path in sorted(set(filter(None, located)))))
            found, listing = place_files(located, self.files, cut, limit=None)
            reason = ("the package names no source file" if not any(located) else _UNPLACED_REASONS.get(listing["state"]) or (
                "the file list of a trust boundary that may hold these files was cut; coverage_gaps names it"))
        else:
            found, listing = place_files((), {})
            listing["package_files"] = len(set(filter(None, located)))
            reason = "the run has no accepted trust boundary facts"
        boundary = flow_boundary or found
        if boundary == found and found is not None:
            reason = None
        elif flow_boundary:                          # the state is the file map's, which gives another answer or none
            reason = _FROM_THE_FLOWS + (_CANDIDATES_BY_FILE if listing["candidates"] else reason)
        listing = {**listing, "basis": (DATA_FLOW if flow_boundary else MEMBER_FILES) if boundary else None,
                   "reason": reason}
        record = {**listing, "candidates": listing["candidates"][:MAX_BOUNDARIES_PER_PACKAGE]}
        named = dict.fromkeys([*([boundary] if boundary else []),
                               *(item["boundary_id"] for item in record["candidates"])])
        return Placement(
            boundary, record, listing,
            tuple(self.boundaries[item] for item in named if item in self.boundaries), cut)

    @staticmethod
    def _owners(scope: Any, path: str) -> tuple[str, ...]:
        # Without the decided owners of the files the folder's component is a guess the boundary was not counted from.
        if getattr(scope, "file_owners", None) is None:
            return ()
        return tuple(item.component_id for item in scope.components_for(path))

    @staticmethod
    def shown(role: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        """What a view says about a boundary or check in its package's context; the index has the rest."""
        result = payload["result"]
        if role == BOUNDARY_ROLE:
            return {BOUNDARY_ROLE: {key: result.get(key) for key in ("boundary_id", "name", "trust_level")}}
        listed = {key: list(result.get(key) or ()) for key in ("interactions", "proves", "boundary_ids")}
        # Retrieval takes every "path" out of a fact's result; the file of a check is its subject.
        return {"path": payload["subject_path"], "line": result.get("start_line"), "end_line": result.get("end_line"),
                MODEL_CHECK_ROLE: {
                    "authority": result.get("authority"), "note": _CHECK_NOTE,
                    **{key: items[:MAX_SHOWN] for key, items in listed.items()},
                    **({"omitted": omitted} if (omitted := {
                        key: len(items) - MAX_SHOWN for key, items in listed.items() if len(items) > MAX_SHOWN}) else {})}}

    def checks_of(self, paths: Iterable[str], operation: Mapping[str, Any] | None = None) -> tuple[Fact, ...]:
        """The checks the threat model names in ``paths``; for an operation those on its lines."""
        if operation is None:
            return tuple(fact for path in dict.fromkeys(paths) for fact in self.checks.get(path, ()))
        start, end = int(operation["start_line"]), int(operation["end_line"])
        return tuple(fact for fact in self.checks.get(str(operation["path"]), ())
                     if (fact.result.get("start_line") or 0) <= end
                     and (fact.result.get("end_line") or fact.result.get("start_line") or 0) >= start)


__all__ = ["BOUNDARY_ROLE", "CutBoundary", "DATA_FLOW", "Fact", "MAX_BOUNDARIES_PER_PACKAGE", "MEMBER_FILES",
           "MODEL_CHECK_ROLE", "Placement", "QUERY_SET", "ThreatLinks", "UNASSIGNED", "boundary_files", "place_files",
           "reduced_record"]
