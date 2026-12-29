"""An accepted review on disk with chosen issues, for the jobs that read the filtered issue stream."""
from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from appsec_review.config import VettingSettings
from appsec_review.review.issue_stream import (
    IssueGateWriter, IssueRecord, Rating, Reachability, decide, merge_records,
)
from appsec_review.review.ship_block import SEVERITY_PROVIDER
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.storage import atomic_json, file_sha256

REVIEW = "job_inference_security_review"
HIGH_AND_ABOVE = VettingSettings()
REACHABLE = Reachability("reachable", "call_path")
#: Only where the setting takes the core's answer as proof. Without it: held, like an issue whose paths miss a fact.
NOT_REACHABLE = Reachability("not_reachable")
NO_ROUTE_FOUND = Reachability("no_route_found")
MISSING_FACT = Reachability("missing_fact", reasons=("class_of_the_object",))
FILE_NOT_BUILT = Reachability("file_not_built", reasons=("source_file_not_compiled",))
FILE_NOT_PARSED = Reachability("file_not_parsed", reasons=("line_check_file_not_parsed",))
UNKNOWN = Reachability("unknown", reasons=("unresolved_calls",))
MODEL_JUDGED = Reachability("model_judged", "model_judged", judgments=("question-1",))
#: A model rated it low although its weakness type is usually critical: kept for that, or set aside all the same.
KEPT = Rating("low", "medium", "cheap-model", "only a small write", critical_type="CWE-787", goes_on=True)
USUALLY_CRITICAL = Rating("low", "low", "cheap-model", "only a small write", critical_type="CWE-787")
#: Nobody could rate it. It is known to be exploited, so it goes on all the same.
EXPLOITED = Rating(goes_on=True)
NO_PATH_BY_MODEL = Reachability("set_aside_by_model", "model_judged", judgments=("question-1", "question-2"))


def claim_id(name: str) -> str:
    return "claim-" + hashlib.sha256(name.encode()).hexdigest()


def gate_record(name: str, *, lane: str = "lead", package_id: str = "package-1", rating: Rating = Rating("high", "high"),
                reachability: Reachability | None = REACHABLE, leads: tuple[str, ...] = (),
                vetting: VettingSettings = HIGH_AND_ABOVE) -> IssueRecord:
    return decide(issue_id=claim_id(name), lane=lane, package_id=package_id, weaknesses=("CWE-787",),
                  statement=f"{name} writes past its buffer",
                  locations=({"path": f"src/{name}.c", "start_line": 3, "end_line": 9, "function": name},),
                  rating=rating, reachability=reachability, leads=leads, vetting=vetting)


def lead_id(name: str) -> str:
    return "asr:tool_observation:" + hashlib.sha256(name.encode()).hexdigest()


def lead_record(name: str, *, rating: Rating = Rating("low", "low"), tool: str = "codeql",
                vetting: VettingSettings = HIGH_AND_ABOVE) -> IssueRecord:
    """A tool's lead that was scored before any package was made for it."""
    return decide(issue_id=lead_id(name), lane="lead", package_id="", weaknesses=(), statement=f"{tool}: {name}",
                  locations=({"path": f"src/{name}.c", "start_line": 3},), rating=rating, tools=(tool,),
                  vetting=vetting)


def complete(attempt: Path) -> None:
    write_instance_status(
        attempt, run_id=attempt.parents[3].name, job_id=attempt.parents[1].name, instance="default", attempt_id=attempt.name,
        terminal_status="SUCCEEDED", started_at="2026-01-01T00:00:00Z", completed_at="2026-01-01T00:00:01Z",
        duration_ms=1000)
    flip_current_symlink(attempt.parent, attempt.name)


def write_vetted(out: Path, vetted: Iterable[Mapping[str, Any]]) -> None:
    """The review's own outputs for claims with this ``claim_id`` and ``state``. No gate, and none is scored."""
    atomic_json(out / "claim_ledger/projection.json", {
        "claims": [{key: row[key] for key in ("claim_id", "state")} for row in vetted]})
    atomic_json(out / "scores_and_findings/scores.json", {"scores": []})
    atomic_json(out / "scores_and_findings/inference-review-handoff.json", {})


def publish_vetted(run_root: Path, vetted: Iterable[Mapping[str, Any]]) -> None:
    """A finished review with :func:`write_vetted`'s outputs. May be repeated with other states."""
    attempt = run_root / "jobs" / REVIEW / "default" / "attempt_0001"
    write_vetted(attempt / "out", vetted)
    complete(attempt)


@dataclass
class AcceptedReview:
    """Add issues, then :meth:`publish`. ``final`` is the severity after vetting, a level or a pair of ends."""

    run_root: Path
    vetting: VettingSettings = HIGH_AND_ABOVE
    claims: list[dict[str, Any]] = field(default_factory=list)
    scores: list[dict[str, Any]] = field(default_factory=list)
    findings: list[dict[str, Any]] = field(default_factory=list)
    propositions: list[dict[str, Any]] = field(default_factory=list)
    promoted: list[dict[str, Any]] = field(default_factory=list)
    has_gate: bool = False

    @property
    def attempt(self) -> Path:
        return self.run_root / "jobs" / REVIEW / "default" / "attempt_0001"

    def gate(self, *records: IssueRecord) -> None:
        self.has_gate = True
        for record in records:
            IssueGateWriter(self.attempt, record.lane).add(record)

    def _claim(self, name: str, state: str) -> dict[str, Any]:
        return {"claim_id": claim_id(name), "lane": "lead", "package_id": "package-1", "state": state,
                "affected_entities": [f"file:src/{name}.c", f"symbol:{name}"], "weakness_cwe": "CWE-787",
                "security_predicate": "memory_corruption", "preconditions": [],
                "statement": f"{name} writes past its buffer"}

    def _finding(self, name: str, state: str, severity: Mapping[str, Any], directory: str) -> dict[str, str]:
        finding_id = "finding-" + hashlib.sha256(f"{directory}{name}".encode()).hexdigest()
        path = self.attempt / "out" / directory / f"{finding_id}.json"
        atomic_json(path, {
            "schema": "appsec-review/finding-package/2", "finding_package_id": finding_id, "claim_id": claim_id(name),
            "state": state, "title": name, "lane": "lead",
            "ship_block": {"inputs": {"technical_severity": dict(severity)}}})
        return {"finding_package_id": finding_id, "sha256": file_sha256(path),
                "path": path.relative_to(self.run_root).as_posix()}

    def sast(self, name: str, state: str = "confirmed", final: str | tuple[str, str] | None = "high") -> str:
        """A claim of the ledger; confirmed and supported ones get a finding package and a score."""
        self.claims.append(self._claim(name, state))
        if state in ("confirmed", "supported"):
            ends = final if isinstance(final, tuple) else (final, final)
            rating = None if isinstance(final, tuple) else final
            severity = {"rating": rating, "severity_floor": ends[0], "severity_ceiling": ends[1]}
            finding = self._finding(name, state, severity, "scores_and_findings/findings")
            self.findings.append({"claim_id": claim_id(name), "state": state, **finding})
            self.scores.append({"score_id": f"score-{name}", "claim_id": claim_id(name), "provider": SEVERITY_PROVIDER,
                                "technical_severity": rating, "severity_assessment": severity})
        return claim_id(name)

    def club(self, name: str, state: str = "confirmed", rating: str | None = None, default: str = "medium") -> str:
        """A checked proposition. ``default`` is the severity that the club takes from the CWE alone."""
        proposition = {"claim_id": claim_id(name), "proposition_id": f"proposition-{name}", "state": state,
                       "cwe_id": "CWE-787", "security_predicate": "memory_corruption",
                       "affected_entities": [f"file:src/{name}.c", f"symbol:{name}"]}
        self.propositions.append(proposition)
        if state in ("confirmed", "supported"):
            severity = {"rating": rating, "severity_floor": rating or default, "severity_ceiling": rating}
            finding = self._finding(name, state, severity, "independent_club_verification/promoted/findings")
            self.promoted.append({
                **proposition, "finding_package_id": finding["finding_package_id"], "severity": rating or default,
                "statement": f"{name} writes past its buffer", "weakness_cwe": "CWE-787",
                "finding_package": {"path": finding["path"], "sha256": finding["sha256"]}})
        return claim_id(name)

    def verified(self) -> dict[str, Any]:
        """The finding packages as an accepted review lists them, the club's too for a claim that both have."""
        club = [{"claim_id": row["claim_id"], "state": row["state"], "finding_package_id": row["finding_package_id"],
                 **row["finding_package"]} for row in self.promoted]
        packages = [*self.findings, *club]
        return {"packages": packages, "partition": {
            state: [row["finding_package_id"] for row in packages if row["state"] == state]
            for state in ("confirmed", "supported")}}

    def publish(self) -> Path:
        out = self.attempt / "out"
        atomic_json(out / "claim_ledger/projection.json", {"claims": sorted(self.claims, key=lambda c: c["claim_id"])})
        (out / "claim_ledger/claim-ledger.jsonl").write_text("".join(
            json.dumps({"kind": "claim_proposed", "subject_id": row["claim_id"], "body": {"claim": row}}) + "\n"
            for row in self.claims), encoding="utf-8")
        atomic_json(out / "scores_and_findings/scores.json", {"scores": self.scores})
        atomic_json(out / "scores_and_findings/inference-review-handoff.json", {
            name: [{key: row[key] for key in ("claim_id", "finding_package_id", "sha256")}
                   for row in self.findings if row["state"] == state]
            for name, state in (("remediation_intake", "confirmed"), ("verification_backlog", "supported"))})
        if self.propositions:
            club = out / "independent_club_verification"
            atomic_json(club / "report.json", {"schema": "appsec-review/independent-club-verification/1",
                                               "propositions": self.propositions})
            atomic_json(club / "promoted/promoted-downstream.json", {
                "schema": "appsec-review/independent-club-promoted-downstream/1", "items": self.promoted})
            atomic_json(club / "preverified-propositions.json", {
                "schema": "appsec-review/independent-club-preverified-propositions/1", "items": [
                {"claim": {**self._claim("", row["state"]), **{key: row[key] for key in ("claim_id", "affected_entities")}},
                 "proposition": {}} for row in self.propositions]})
        if self.has_gate:
            merge_records(self.attempt, out / "issue_gate", vetting=self.vetting,
                          weakness_titles={"CWE-787": "Out-of-bounds Write", "CWE-22": "Path Traversal"})
        complete(self.attempt)
        configuration = self.run_root / "data/configuration"
        if self.has_gate and not configuration.exists():
            atomic_json(configuration / "resolved.json", {"vetting": self.vetting.view()})
            atomic_json(configuration / "manifest.json", {"resolved_sha256": file_sha256(configuration / "resolved.json")})
        return self.run_root


#: The issues of :func:`every_case` that later stages work on, and the vetted ones that they don't.
GOES_ON = ("rated_high", "never_rated", "model_judged", "found_twice", "club_only")
STAYS = ("rated_low", "no_route", "fact_missing", "no_path_by_model", "medium_after_vetting", "club_medium_after_vetting")


def every_case(run_root: Path, state: str = "supported") -> AcceptedReview:
    """A review with one issue per way through the gate, all of them vetted to ``state``. Not published yet."""
    review = AcceptedReview(run_root)
    review.gate(
        gate_record("rated_high"), gate_record("never_rated", rating=EXPLOITED),
        gate_record("model_judged", reachability=MODEL_JUDGED), gate_record("found_twice"),
        gate_record("found_twice", lane="club"), gate_record("club_only", lane="club"),
        gate_record("rated_low", rating=Rating("low", "low")), gate_record("no_route", reachability=NO_ROUTE_FOUND),
        gate_record("fact_missing", reachability=MISSING_FACT),
        gate_record("no_path_by_model", reachability=NO_PATH_BY_MODEL), gate_record("medium_after_vetting"),
        gate_record("club_medium_after_vetting", lane="club"))
    for name in ("rated_high", "model_judged", "found_twice", "rated_low", "no_route", "fact_missing", "no_path_by_model"):
        review.sast(name, state)
    review.sast("never_rated", state, None)
    review.sast("medium_after_vetting", state, "medium")
    review.club("found_twice", state, "high")
    review.club("club_only", state)
    review.club("club_medium_after_vetting", state, "medium")
    return review


def claim_ids(names: Iterable[str]) -> list[str]:
    return sorted(claim_id(name) for name in names)


def review_documents(events: Iterable[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    """What the review publishes next to these ledger events: the claims in their last state, none of them scored."""
    claims: dict[str, dict[str, Any]] = {}
    for event in events:
        body = event.get("body", {})
        if event.get("kind") == "claim_proposed":
            claims[body["claim"]["claim_id"]] = dict(body["claim"])
        elif event.get("kind") == "state_transition" and event["subject_id"] in claims:
            claims[event["subject_id"]]["state"] = body["to_state"]
    return {"claim_ledger/projection.json": {"claims": [claims[key] for key in sorted(claims)]},
            "scores_and_findings/scores.json": {"scores": []},
            "scores_and_findings/inference-review-handoff.json": {}}


def rows(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
