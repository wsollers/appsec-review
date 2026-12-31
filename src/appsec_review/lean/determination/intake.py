"""Turn vulnerability lists, commit-history leads and CodeQL SARIF into the same claims.

Every input record becomes a claim or a listed exclusion. Nothing is capped or dropped, and nothing
here judges whether a finding is right. Findings of an earlier review run are read beside the job
that owns their format, in ``jobs/job_lean_finding_verification/run_claims.py``.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from functools import cached_property
from hashlib import sha256
import json
from pathlib import Path
import posixpath
from typing import Any
from urllib.parse import unquote, urlsplit

from appsec_review.storage.atomic import canonical_json_sha256

from ._fields import is_source_path, plain
from .claims import (
    Alert,
    Claim,
    ClaimSet,
    ClaimSource,
    ExcludedRecord,
    FlowStep,
    VulnerabilityList,
)
from .identity import NamedValue, SnapshotRef, SourceLocation, lines_sha256
from .rules import hint_for
from .vocabulary import ClaimGap, ClaimSourceKind, ExclusionReason

_ROOT_BASES = frozenset({"%SRCROOT%", "SRCROOT"})
_NOT_FINDINGS = frozenset({"pass", "informational", "notApplicable"})
_WITHHELD = frozenset({"requires login"})  # what Semgrep writes instead of the code without an account


class SourceTree:
    """The files of one snapshot. The caller is responsible for giving the right one."""

    def __init__(self, root: Path) -> None:
        self._root = Path(root).resolve(strict=True)
        self._files: dict[str, bytes | None] = {}

    def including(self, files: Mapping[str, bytes]) -> SourceTree:
        """This tree with files that the build generated, at the paths an inventory gives them."""
        if not files:
            return self
        tree = SourceTree(self._root)
        tree._files = {**self._files, **files}
        return tree

    def content(self, path: str) -> bytes | None:
        """A file's bytes, or ``None`` when the snapshot has no such file inside its root."""
        if path not in self._files:
            found = (self._root / path).resolve()
            inside = is_source_path(path) and found.is_relative_to(self._root) and found.is_file()
            self._files[path] = found.read_bytes() if inside else None
        return self._files[path]

    def digest(self, path: str) -> str | None:
        content = self.content(path)
        return None if content is None else sha256(content).hexdigest()

    def locate(self, place: SourceLocation) -> tuple[SourceLocation, bool]:
        """The place with its line digest, and whether the snapshot has that place and that text."""
        content = self.content(place.path)
        if content is None:
            return place, False
        if place.start_line is None:
            return place, True
        digest = lines_sha256(content, place.start_line, place.end_line or place.start_line)
        if digest is None or place.line_sha256 not in (None, digest):
            return place, False
        return replace(place, line_sha256=digest), True


@dataclass(frozen=True, slots=True)
class SourceClaims:
    """What one source contributed."""

    source: ClaimSource
    claims: tuple[Claim, ...]
    excluded: tuple[ExcludedRecord, ...] = ()


def combine(claim_set_id: str, target: str, parts: Iterable[SourceClaims]) -> ClaimSet:
    """One claim set from several sources. A claim ID used by two sources is an error."""
    rows = tuple(parts)
    return ClaimSet.from_mapping(ClaimSet(
        claim_set_id, target, tuple(row.source for row in rows),
        tuple(claim for row in rows for claim in row.claims),
        tuple(item for row in rows for item in row.excluded),
    ).to_dict())


def finish_claim(claim: Claim, tree: SourceTree | None, *, stale: bool = False) -> Claim:
    """Check the claim's places against the source, record its gaps and validate it.

    ``stale`` is set when the caller already knows that a place was read from different text.
    """
    if tree is not None:
        located = [tree.locate(place) for place in claim.locations]
        claim = replace(claim, locations=tuple(place for place, _ in located))
        stale = stale or not all(found for _, found in located)
    claim = claim.with_gaps(*([ClaimGap.LOCATION_NOT_IN_SNAPSHOT] if stale else []))
    return Claim.from_mapping(plain(claim), f"claim {claim.claim_id}")


def clean_text(value: object, limit: int) -> str | None:
    """Tool or model wording made safe to store: control characters out, overlong text cut."""
    if not isinstance(value, str):
        return None
    text = "".join(ch if ch.isprintable() or ch in "\n\t" else " " for ch in value).strip()
    return (text if len(text) <= limit else f"{text[:limit - 1]}\u2026") or None


def read_vulnerability_list(content: bytes, trees: Mapping[str, SourceTree] | None = None) -> SourceClaims:
    """Claims from a standalone list or from history leads. ``trees`` maps snapshot IDs to source.

    A finding keeps its ID as the claim ID, so an ID must keep its meaning from round to round.
    """
    listed = VulnerabilityList.from_mapping(json.loads(content))
    snapshots = {row.snapshot_id: row for row in listed.snapshots}
    unknown = sorted(set(trees or ()) - set(snapshots))
    if unknown:
        raise ValueError(f"source was given for snapshots the list does not name: {unknown}")
    claims = tuple(finish_claim(
        Claim(row.finding_id, listed.list_id, listed.source_kind, row.finding_id, None, (),
              snapshots[row.snapshot_id], row.title, row.statement, row.cwe, row.property_class,
              row.locations, None, row.history, hint_for(None, row.cwe), ()),
        (trees or {}).get(row.snapshot_id)) for row in listed.findings)
    return SourceClaims(ClaimSource(listed.list_id, listed.source_kind, sha256(content).hexdigest(),
                                    len(claims)), claims)


def _mapping(value: object) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _rows(value: object) -> Sequence[Any]:
    return value if isinstance(value, list) else ()


def _resolved(row: object, table: Sequence[Any]) -> Mapping[str, Any]:
    """A SARIF object that may refer to a shared one by ``index``."""
    found = _mapping(row)
    index = found.get("index")
    shared = _mapping(table[index]) if type(index) is int and 0 <= index < len(table) else {}
    return {**shared, **found}


@dataclass(frozen=True, slots=True)
class CarriedText:
    """Source text that a scan has for a region. Columns are those of the region, if it has any."""

    text: str
    start_line: int
    end_line: int
    start_column: int | None
    end_column: int | None

    @classmethod
    def of(cls, raw: object) -> CarriedText | None:
        """The text of a SARIF region, or ``None`` when it has none that can be compared."""
        region = _mapping(raw)
        text = _mapping(region.get("snippet")).get("text")
        numbers = [region.get(name) for name in ("startLine", "endLine", "startColumn", "endColumn")]
        start, end, *columns = (row if type(row) is int and row > 0 else None for row in numbers)
        if not isinstance(text, str) or not text.strip() or text.strip() in _WITHHELD or start is None:
            return None
        return cls(text, start, end or start, *columns)


@dataclass(frozen=True, slots=True)
class CarriedPlace:
    """A place inside the target that a scan names, and what the scan has of the file there."""

    location: SourceLocation
    in_data_flow: bool
    hashes: Mapping[str, str]
    texts: tuple[CarriedText, ...]


class SarifRun:
    """One ``runs[]`` entry and the shared tables its results refer to."""

    def __init__(self, raw: object, where: str) -> None:
        self.raw, self.where = _mapping(raw), where
        tool = _mapping(self.raw.get("tool"))
        self.driver, self.packs = _mapping(tool.get("driver")), _rows(tool.get("extensions"))
        self.tool = clean_text(self.driver.get("name"), 200)
        if self.tool is None:
            raise ValueError(f"{where} does not name its tool")
        if not isinstance(self.raw.get("results"), list):
            raise ValueError(f"{where} has no results, so its scan did not finish")
        self.rules = {rule["id"]: rule for part in (*self.packs, self.driver)
                      for rule in _rows(_mapping(part).get("rules")) if isinstance(_mapping(rule).get("id"), str)}
        self.bases = _mapping(self.raw.get("originalUriBaseIds"))
        self.artifacts = [_mapping(_mapping(row).get("location")) for row in _rows(self.raw.get("artifacts"))]
        self.steps = _rows(self.raw.get("threadFlowLocations"))
        self.revisions = {row["revisionId"] for row in map(_mapping, _rows(self.raw.get("versionControlProvenance")))
                          if isinstance(row.get("revisionId"), str)}

    def snapshot(self, target: str, given: SnapshotRef | None) -> SnapshotRef | None:
        if given is None and len(self.revisions) == 1:
            revision = next(iter(self.revisions))
            return SnapshotRef.from_mapping({"target": target, "snapshot_id": revision, "git_sha": revision})
        if given is not None and given.git_sha and self.revisions and given.git_sha not in self.revisions:
            raise ValueError(f"{self.where} scanned {sorted(self.revisions)}, not {given.git_sha}")
        return given

    def path(self, artifact: object) -> tuple[str | None, str]:
        """The path inside the target when the artifact is there, and the URI as written."""
        row = _resolved(artifact, self.artifacts)
        uri, base = row.get("uri"), row.get("uriBaseId")
        if not isinstance(uri, str) or not uri:
            raise ValueError("a location names no file")
        full, seen = uri, set()
        while isinstance(base, str) and base not in _ROOT_BASES and not urlsplit(full).scheme:
            parent = _mapping(self.bases.get(base))
            if base in seen or not isinstance(parent.get("uri"), str):
                return None, uri
            seen.add(base)
            full, base = parent["uri"] + full, parent.get("uriBaseId")
        for name in _ROOT_BASES:
            root = _mapping(self.bases.get(name)).get("uri")
            if isinstance(root, str) and root.endswith("/"):
                full = full.removeprefix(root)
        if urlsplit(full).scheme:
            return None, uri
        path = posixpath.normpath(unquote(full))
        return (path if is_source_path(path) else None), uri

    def place(self, location: object) -> tuple[SourceLocation | None, str]:
        row = _mapping(location)
        physical = _mapping(row.get("physicalLocation"))
        path, uri = self.path(physical.get("artifactLocation"))
        if path is None:
            return None, uri
        region = _mapping(physical.get("region"))
        start = region.get("startLine")
        function = next((name for item in map(_mapping, _rows(row.get("logicalLocations")))
                         if item.get("kind") in ("function", "member")
                         for name in [item.get("fullyQualifiedName") or item.get("name")] if name), None)
        return SourceLocation.from_mapping({
            "path": path, "start_line": start, "end_line": region.get("endLine", start),
            "start_column": region.get("startColumn"), "function": function}, "location"), uri

    @cached_property
    def hashes(self) -> Mapping[str, Mapping[str, str]]:
        """The hashes that the scan has of each file inside the target, by path and algorithm."""
        found: dict[str, dict[str, str]] = {}
        for raw in map(_mapping, _rows(self.raw.get("artifacts"))):
            rows = {str(name).lower().replace("-", ""): value.lower()
                    for name, value in _mapping(raw.get("hashes")).items() if isinstance(value, str)}
            if rows and _mapping(raw.get("location")).get("uri"):
                path, _ = self.path(raw["location"])
                if path is not None:
                    found.setdefault(path, {}).update(rows)
        return found

    def carried(self, result: Mapping[str, Any]) -> tuple[CarriedPlace, ...]:
        """Every place of an alert and of its data flows that is inside the target."""
        flows = [_mapping(_resolved(step, self.steps).get("location"))
                 for flow in _rows(result.get("codeFlows")) for thread in _rows(_mapping(flow).get("threadFlows"))
                 for step in _rows(_mapping(thread).get("locations"))]
        found = []
        for in_data_flow, rows in ((False, _rows(result.get("locations"))), (True, flows)):
            for physical in (_mapping(_mapping(row).get("physicalLocation")) for row in rows):
                place = self.place({"physicalLocation": physical})[0] if physical else None
                if place is not None:
                    texts = [CarriedText.of(physical.get(name)) for name in ("region", "contextRegion")]
                    found.append(CarriedPlace(place, in_data_flow, self.hashes.get(place.path, {}),
                                              tuple(row for row in texts if row is not None)))
        return tuple(found)

    def places(self, result: Mapping[str, Any]) -> tuple[SourceLocation, ...]:
        found = [self.place(row) for row in _rows(result.get("locations"))]
        outside = [uri for place, uri in found if place is None]
        if outside:
            raise ValueError(f"the alert is outside the target, at {outside[0]}")
        return tuple(place for place, _ in found if place is not None)

    def flow(self, thread: object, tree: SourceTree | None) -> tuple[FlowStep, ...]:
        steps = []
        for raw in _rows(_mapping(thread).get("locations")):
            location = _mapping(_resolved(raw, self.steps).get("location"))
            message = clean_text(_mapping(location.get("message")).get("text"), 10_000)
            place = None
            if location.get("physicalLocation") is not None:
                place, uri = self.place(location)
                if place is None:
                    message = clean_text(f"{message or ''} (outside the target: {uri})", 20_000)
                elif tree is not None:
                    place, _ = tree.locate(place)
            steps.append(FlowStep(place, message))
        return tuple(steps)

    def rule_id(self, result: Mapping[str, Any]) -> str:
        reference = _mapping(result.get("rule"))
        found = result.get("ruleId") or reference.get("id")
        if found is None:
            part = _mapping(reference.get("toolComponent")).get("index")
            owner = _mapping(self.packs[part]) if type(part) is int and 0 <= part < len(self.packs) else self.driver
            index = reference.get("index", result.get("ruleIndex"))
            found = _resolved({"index": index}, _rows(owner.get("rules"))).get("id")
        if not isinstance(found, str):
            raise ValueError("the result names no rule")
        return found

    def alert(self, result: Mapping[str, Any], query_suite: str | None, tree: SourceTree | None) -> Alert:
        rule_id = self.rule_id(result)
        rule = _mapping(self.rules.get(rule_id))
        described = _mapping(rule.get("shortDescription")).get("text")
        properties = _mapping(result.get("properties"))
        states = [_mapping(row).get("status", "accepted") for row in _rows(result.get("suppressions"))]
        return Alert(
            self.tool or "", clean_text(self.driver.get("semanticVersion") or self.driver.get("version"), 200),
            query_suite,
            tuple(NamedValue(clean_text(pack.get("name"), 200) or "unnamed",
                             clean_text(pack.get("semanticVersion") or pack.get("version"), 200) or "unstated")
                  for pack in map(_mapping, self.packs)),
            clean_text(_mapping(self.raw.get("automationDetails")).get("id"), 1000), rule_id,
            clean_text(described or rule.get("name"), 1000),
            result.get("level") or _mapping(rule.get("defaultConfiguration")).get("level"),
            tuple(NamedValue(str(name), str(value)) for field in ("fingerprints", "partialFingerprints")
                  for name, value in sorted(_mapping(result.get(field)).items())),
            clean_text(properties.get("github/alertUrl") or result.get("hostedViewerUri"), 2000),
            bool(states) and all(state == "accepted" for state in states),
            tuple(self.flow(thread, tree) for flow in _rows(result.get("codeFlows"))
                  for thread in _rows(_mapping(flow).get("threadFlows"))),
        )

    def weakness(self, rule_id: str) -> str | None:
        """The rule's weakness when its tags name exactly one."""
        tags = _rows(_mapping(_mapping(self.rules.get(rule_id)).get("properties")).get("tags"))
        found = {tag.rsplit("-", 1)[1].lstrip("0") for tag in tags
                 if isinstance(tag, str) and tag.lower().startswith("external/cwe/cwe-")}
        return f"CWE-{found.pop()}" if len(found) == 1 else None


def _alert_id(source_id: str, alert: Alert, places: tuple[SourceLocation, ...], statement: str | None) -> str:
    """An ID that stays the same while CodeQL's own line fingerprint does."""
    line_hash = next((row.value for row in alert.fingerprints if row.name == "primaryLocationLineHash"), None)
    where = ([places[0].path if places else None, line_hash] if line_hash is not None
             else [plain(places), statement])
    return f"alert-{canonical_json_sha256([source_id, alert.tool, alert.rule_id, *where])[:32]}"


def read_sarif(content: bytes, *, source_id: str, target: str, snapshot: SnapshotRef | None = None,
               query_suite: str | None = None, tree: SourceTree | None = None) -> SourceClaims:
    """One claim per alert in a SARIF 2.1.0 file, as CodeQL and GitHub code scanning write it.

    ``source_id`` is part of each claim ID and must stay the same from round to round. SARIF does
    not record which query suite ran, so ``query_suite`` is only what the caller knows. A file that
    names a different commit than ``snapshot`` is refused.
    """
    document = _mapping(json.loads(content))
    if document.get("version") != "2.1.0" or not isinstance(document.get("runs"), list):
        raise ValueError("expected a SARIF 2.1.0 file with runs")
    claims: list[Claim] = []
    excluded: list[ExcludedRecord] = []
    used: Counter[str] = Counter()
    for run_index, raw_run in enumerate(document["runs"]):
        run = SarifRun(raw_run, f"runs[{run_index}]")
        about = run.snapshot(target, snapshot)
        for index, raw in enumerate(run.raw["results"]):
            record, result = f"{run.where}.results[{index}]", _mapping(raw)
            kind = result.get("kind", "fail")
            if kind in _NOT_FINDINGS:
                excluded.append(ExcludedRecord(source_id, record, ExclusionReason.NOT_A_FINDING,
                                               f"The result's kind is {kind}."))
                continue
            if result.get("baselineState") == "absent":
                excluded.append(ExcludedRecord(source_id, record, ExclusionReason.ABSENT_IN_BASELINE,
                                               "The alert is no longer present in this scan."))
                continue
            try:
                alert = run.alert(result, query_suite, tree)
                places = run.places(result)
                statement = clean_text(_mapping(result.get("message")).get("text"), 20_000)
                claim_id = _alert_id(source_id, alert, places, statement)
                repeat = used[claim_id] + 1
                claim = finish_claim(Claim(
                    claim_id if repeat == 1 else f"{claim_id}-{repeat}", source_id, ClaimSourceKind.SARIF,
                    record, None, (), about, alert.rule_name or alert.rule_id, statement,
                    run.weakness(alert.rule_id), None, places, alert, None, hint_for(alert.rule_id, None), ()),
                    tree)
            except ValueError as error:
                excluded.append(ExcludedRecord(source_id, record, ExclusionReason.UNREADABLE,
                                               clean_text(str(error), 2000) or "unreadable"))
                continue
            used[claim_id] = repeat
            claims.append(claim)
    return SourceClaims(ClaimSource(source_id, ClaimSourceKind.SARIF, sha256(content).hexdigest(),
                                    len(claims) + len(excluded)), tuple(claims), tuple(excluded))
