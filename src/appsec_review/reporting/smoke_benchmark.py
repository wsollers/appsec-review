"""Measure a known smoke run against its own key and retained historical measurements."""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
import re
from typing import Any, Iterator

from appsec_review.observability.findings import history, stability
from appsec_review.reporting.benchmark_evidence import (
    Admission, Attempt, Evidence, binding, blue_counts, is_digest, proposal_counts,
    repository, require, sha256,
)
from appsec_review.reporting.smoke_score import REVIEW_JOB
from appsec_review.storage import canonical_json

SCHEMA = "appsec-review/smoke-benchmark/1"
MAX_RUNS = 24
RUNS_PER_SHEET = 8
VERIFICATION = "data/verification"
CONFIG = "data/configuration/resolved.json"
TRIAGE_FIELDS = ("survived_confirmed", "survived_supported", "dismissed_by_adjudication", "no_claim_raised", "unresolved")
CASE_CLASSES = {"true_positive_code": "code", "true_positive_dependency": "dependencies",
                "false_positive": "traps", "fixed_code": "fixed", "fixed_dependency": "fixed"}


@dataclass
class Row:
    run_id: str
    snapshot_sha256: str
    sources: dict[str, str] = field(default_factory=dict)
    gaps: list[str] = field(default_factory=list)
    revision: str | None = None
    model: str | None = None
    key_sha256: str | None = None
    configuration: dict[str, int] = field(default_factory=dict)
    report_image: dict[str, str] | None = None
    confirmed: dict[str, int] | None = None
    generated: int | None = None
    triage: dict[str, int] | None = None
    refuted: list[int] | None = None
    keyed: dict[str, list[int]] | None = None
    team: dict[str, Any] = field(default_factory=dict)
    stability_vs_prior: dict | None = None


@contextmanager
def measurement(row: Row, name: str) -> Iterator[None]:
    try:
        yield
    except (OSError, ValueError, TypeError, KeyError) as exc:
        row.gaps.append(f"{name}: {str(exc)[:180]}")


def keyed_counts(score: dict, eff: dict, revision: str) -> dict[str, list[int]]:
    a, b = score.get("answer_key") or {}, eff.get("answer_key") or {}
    require(a.get("commit") == revision == b.get("commit") and is_digest(a.get("sha256"))
            and is_digest(b.get("answer_key_sha256")), "absent or different revision key")
    items = score["keyed"]["items"]
    pos, neg = eff["keyed"]["planted_positives"], eff["keyed"]["planted_negatives"]
    cases = {(i["id"], i["class"]) for i in items}
    require(len(cases) == len(items) == len(pos) + len(neg) == a["planted"] == b["planted_count"]
            and cases == {(i["id"], i["class"]) for i in pos + neg}, "keyed case inventories disagree")
    result = {k: [0, 0] for k in ("code", "dependencies", "traps", "fixed")}
    for rows, positive in ((pos, True), (neg, False)):
        for item in rows:
            category = CASE_CLASSES[item["class"]]
            require(positive == (category in ("code", "dependencies")), "wrong keyed item class")
            hit, miss = ("MATCHED", "MISSED") if positive else ("FALSE_ALARM", "CLEANLY_REJECTED")
            require(item["reconciliation"] in (hit, miss), "unmeasured keyed disposition")
            counts = result[category]
            counts[0] += int(item["reconciliation"] == hit)
            counts[1] += 1
    tp = result["code"][0] + result["dependencies"][0]
    fp = result["traps"][0] + result["fixed"][0]
    result["precision"] = [tp, tp + fp]
    result["false_alarms"] = [fp, result["traps"][1] + result["fixed"][1]]
    return result


def generated_count(doc: dict, run_id: str) -> int:
    require(doc["run_id"] == run_id and doc["schema"] == "appsec-review/poc-generation/2",
            "PoC job identity mismatch")
    return len({c["claim_id"] for c in doc["candidates"]
                if c["state"] == "confirmed" and c["status"] == "artifact_generated"})


def confirmed_counts(snap: dict) -> dict[str, int]:
    return {s: len({f["finding_id"] for f in snap["findings"] if f["state"] == "confirmed" and f["severity"] == s})
            for s in ("critical", "high")}


def triage_counts(summary: dict) -> dict:
    t = summary["triage_reduction"]
    parts = t["admitted_dispositions"]
    require(t["available"] is True and set(parts) == set(TRIAGE_FIELDS)
            and all(type(n) is int and n >= 0 for n in parts.values())
            and sum(parts.values()) == t["leads"]["admitted"], "incomplete admitted lead partition")
    return {**parts, "admitted": sum(parts.values())}


def original_lanes(items: list[dict], attempt: Attempt) -> dict:
    """The lane that first proposed each keyed claim. Only the review's own package manifest names lanes: the
    packages of ``job_review_package_assembly`` are others, with other ids."""
    packages = attempt.doc("steps/packages/tasks/assemble_hunt_packages/assembly/package-manifest.json")
    return proposal_counts(items, attempt.doc("steps/merge/tasks/claims/merge.json"), packages)


def _measure(row: Row, ev: Evidence, snap: dict, metadata: dict, current: Admission | None,
             scores: tuple[dict, dict] | None) -> None:
    row.confirmed = confirmed_counts(snap)
    row.model = (metadata.get("model_telemetry") or {}).get("primary_model")
    with measurement(row, "settings"):
        require(is_digest(snap["configuration_sha256"]), "no frozen configuration hash")
        jobs = ev.doc(CONFIG, pin=snap["configuration_sha256"])["jobs"]
        report = jobs.get("job_final_report_publication", {}).get("settings", {})
        if isinstance(report.get("image_tag"), str) and re.fullmatch(r"sha256:[a-f0-9]{64}", str(report.get("image_id"))):
            row.report_image = {"tag": report["image_tag"], "id": report["image_id"]}
        settings = jobs[REVIEW_JOB]["settings"]
        row.configuration = {k: n for k, n in (
            ("hunt_max_units", settings.get("lanes", {}).get("hunt_max_units")),
            ("review_teams", settings.get("teams", {}).get("review_teams")),
        ) if type(n) is int}
    with measurement(row, "generated"):
        doc = Attempt(ev, "job_poc_generation").doc("steps/publish/tasks/publish_handoff/poc-generation.json")
        row.generated = generated_count(doc, row.run_id)
    with measurement(row, "triage"):
        summary = ev.doc("data/telemetry/summary.json")
        require(summary.get("run_id") == row.run_id, "foreign telemetry")
        row.triage = triage_counts(summary)
        if summary["triage_reduction"].get("review_incomplete"):
            row.gaps.append("scanner triage: review incomplete; dispositions include unresolved leads")
    eff = None
    with measurement(row, "effectiveness"):
        eff = scores[1] if scores else ev.run_doc(f"{VERIFICATION}/smoke-effectiveness.json", "appsec-review/smoke-effectiveness/1")
        states = {c["claim_id"]: c["status"] for c in eff["adjudicated_findings"]}
        require(len(states) == eff["funnel"]["claims_total"], "claim population incomplete")
        row.refuted = [sum(v == "refuted" for v in states.values()), len(states)]
    if eff is None:
        return
    with measurement(row, "keyed"):
        score = scores[0] if scores else ev.run_doc(f"{VERIFICATION}/smoke-score.json", "appsec-review/smoke-score/1")
        keyed = keyed_counts(score, eff, row.revision)
        digest = eff["answer_key"]["answer_key_sha256"]
        require(current is None or (digest, score["answer_key"]["sha256"])
                == (current.key_sha256, current.canonical_key_sha256), "score does not bind admitted host key")
        scorecard = f"{VERIFICATION}/smoke-scorecard-receipt.json"
        if scores is None and (ev.root / scorecard).exists():
            receipt = ev.run_doc(scorecard, "appsec-review/smoke-scorecard-receipt/1")
            require(receipt["score_sha256"] == sha256(canonical_json(score)), "scorecard hash mismatch")
        row.key_sha256 = digest
        available = score["keyed"]["publication_available"]
        require(available["report"] and available["gate"] and available["claim_projection"],
                "claim, gate or report publication unavailable")
        row.keyed = keyed
    if row.key_sha256 is None:
        return
    attempt = None
    with measurement(row, "review attempt"):
        require(score["keyed"]["publication_available"]["claim_projection"], "claim projection unavailable")
        attempt = Attempt(ev, REVIEW_JOB)
    if attempt is None:
        return
    items = score["keyed"]["items"]
    with measurement(row, "original lanes"):
        row.team.update(original_lanes(items, attempt))
    with measurement(row, "blue decisions"):
        row.team.update(blue_counts(items, attempt))
        if row.team["false_challenged"] is None:
            row.gaps.append("blue challenges: failed exposed review without a decisive challenge receipt")


def change_events(rows: list[Row]) -> list[dict]:
    events = []
    for before, after in zip(rows, rows[1:]):
        def changed(label: str, a: Any, b: Any, refs: list[str]) -> None:
            if a is not None and b is not None and a != b:
                events.append({"first_run_id": after.run_id, "label": label, "before": a, "after": b,
                               "source_refs": refs})
        changed("Target revision", before.revision, after.revision,
                [before.snapshot_sha256, after.snapshot_sha256])
        label = "Answer key"
        if before.keyed and after.keyed and before.keyed["code"][1] != after.keyed["code"][1]:
            label += f" ({before.keyed['code'][1]} to {after.keyed['code'][1]} planted code cases)"
        changed(label, before.key_sha256, after.key_sha256,
                [before.key_sha256, after.key_sha256])
        for name, title in (("review_teams", "Review teams"), ("hunt_max_units", "Hunt unit cap")):
            changed(title, before.configuration.get(name), after.configuration.get(name),
                    [r.sources[CONFIG] for r in (before, after) if CONFIG in r.sources])
    return events


def _operator_events(guide: Path, repo: str, run_ids: set[str]) -> list[dict]:
    name = "benchmark-events.json"
    if not (guide / name).exists():
        return []
    evidence = Evidence(guide)
    doc = evidence.doc(name, limit=256 << 10)
    require(doc.get("schema") == "appsec-review/benchmark-events/1" and isinstance(doc.get("events"), list)
            and len(doc["events"]) <= 256, "invalid operator event catalog")
    events = []
    for e in doc["events"]:
        if repository(e["repository"]) != repo or e["first_run_id"] not in run_ids:
            continue
        require(isinstance(e["label"], str) and 0 < len(e["label"].strip()) <= 80
                and all(c.isprintable() for c in e["label"]) and is_digest(e["source_sha256"]),
                "invalid operator event label or pin")
        evidence.read(e["source_ref"], pin=e["source_sha256"], limit=1 << 20)
        events.append({"first_run_id": e["first_run_id"], "label": e["label"], "source": e["source_ref"],
                       "source_refs": [evidence.sources[name], e["source_sha256"]]})
    return events


def measure_benchmark(run: Path, admission: Admission, *, runs_dir: Path, history_root: Path,
                      guide: Path, ror: dict, scores: tuple[dict, dict] | None = None) -> dict:
    require(ror["current_run_id"] == run.name, "wrong reporting cohort")
    series = [r for r in ror["per_run_series"] if r["run_id"] <= run.name]
    require(series and series[-1]["run_id"] == run.name, "current run absent from published history")
    rows = []
    prior = None
    verified = []
    eligible_pairs = 0
    for meta in series[-MAX_RUNS:]:
        rid, pin = meta["run_id"], meta["snapshot_sha256"]
        require(bool(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}", rid)) and is_digest(pin),
                "invalid archive identity")
        root = run if rid == run.name else runs_dir / rid
        row = Row(rid, pin)
        ev = Evidence(root, row.sources)
        rows.append(row)
        with measurement(row, "archive identity"):
            require(not root.is_symlink(), "linked run directory")
            repo, rev = binding(ev)
            require(repo == admission.repository and rev == meta["source_revision"], "foreign archive row")
            Attempt(ev, "job_final_publication_gate")
            if rid == run.name:
                require(ev.target_snapshot == admission.target_snapshot and ev.sources == admission.sources,
                        "accepted identity changed during measurement")
            snap = history.read_snapshot(history_root, ror["target_id"], pin)
            require((snap["run_id"], snap["source_revision"], snap["stage"]) == (rid, rev, "published"),
                    "foreign finding snapshot")
            row.revision = rev
        if row.revision is None:
            prior = None
            continue
        if prior is not None:
            ok, differing = stability.comparable(prior, snap)
            row.stability_vs_prior = {"run_id": prior["run_id"], "eligible": ok, "differing": differing}
        elif len(rows) > 1:
            row.stability_vs_prior = {"run_id": rows[-2].run_id, "eligible": None, "differing": ["identity_unavailable"]}
        eligible_pairs += sum(stability.comparable(other, snap)[0] for other in verified)
        verified.append(stability.comparison_key(snap))
        prior = snap
        if rid != run.name:
            # A blind deployment publishes no per-case key data. Recover its previously measured
            # aggregate row only when both the receipt and the still-accepted source pins agree.
            previous = "data/efficacy/smoke-benchmark"
            if (root / previous / "benchmark.receipt.json").is_file():
                with measurement(row, "retained benchmark"):
                    admission_pins = ev.sources.copy()
                    receipt = ev.run_doc(f"{previous}/benchmark.receipt.json", "appsec-review/smoke-benchmark-receipt/1")
                    digest = receipt.get("measurement_sha256")
                    require(is_digest(digest), "no receipted measurement")
                    terminal = receipt.get("delivery")
                    if terminal is not None:
                        Attempt(ev, "job_final_report_publication")
                        pins = {k.split("/")[2]: v for k, v in ev.sources.items() if k.endswith("/handoff.json")}
                        require(terminal.get("handoffs") == pins and sha256(canonical_json(terminal))
                                == receipt.get("delivery_sha256"), "historical final publication changed")
                    saved = ev.doc(f"{previous}/benchmark.json", pin=digest)
                    record = saved["rows"][-1]
                    require(saved["schema"] == SCHEMA and saved["run_id"] == record["run_id"] == rid
                            and saved["repository"] == repo and saved["source_revision"] == rev
                            and record["revision"] == rev and record["snapshot_sha256"] == pin
                            and saved["target_snapshot"] == ev.target_snapshot
                            and admission_pins == saved["admission_sources"]
                            and record["key_sha256"] == saved["answer_key_sha256"]
                            and is_digest(record["key_sha256"]), "retained row differs from accepted run")
                    retained = Row(**record)
                    retained.stability_vs_prior = row.stability_vs_prior
                    retained.sources.update(ev.sources)
                    rows[-1] = retained
                    continue
        _measure(row, ev, snap, meta, admission if rid == run.name else None, scores if rid == run.name else None)
    require(rows[-1].revision == admission.revision, "current archive no longer matches admitted repository revision")
    events = change_events(rows)
    with measurement(rows[-1], "operator events"):
        events.extend(_operator_events(guide, admission.repository, {r.run_id for r in rows if r.revision}))
    events.sort(key=lambda e: (e["first_run_id"], e["label"]))
    return {"schema": SCHEMA, "run_id": run.name, "repository": admission.repository,
            "source_revision": admission.revision, "target_snapshot": admission.target_snapshot,
            "answer_key_sha256": admission.key_sha256,
            "admission_sources": admission.sources, "run_over_run_sha256": sha256(canonical_json(ror)),
            "stability_pairs": {"eligible": eligible_pairs, "assessed": len(verified) * (len(verified) - 1) // 2,
                                "possible": len(rows) * (len(rows) - 1) // 2},
            "omitted_earlier_runs": max(0, len(series) - len(rows)), "rows": [asdict(r) for r in rows],
            "events": [dict(e, key=f"E{i}") for i, e in enumerate(events, 1)]}
