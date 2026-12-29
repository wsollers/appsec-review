"""Offline evidence and publication contracts for the operator benchmark."""
from dataclasses import asdict
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config.efficacy_report import EfficacyReportSettings
from appsec_review.reporting.benchmark_evidence import (
    Attempt, BenchmarkGap, Evidence, admit, blue_counts, proposal_counts, sha256,
)
from appsec_review.reporting.benchmark_publication import DIRECTORY, publish_benchmark
from appsec_review.reporting.benchmark_job import CATALOG_ENV, delivery, finish_benchmark
from appsec_review.reporting.benchmark_scorer import PLATFORM_MOUNTS, RUNS, scorer_command
from appsec_review.reporting.smoke_benchmark import (
    CONFIG, SCHEMA, Row, _operator_events, change_events, confirmed_counts, generated_count, keyed_counts, original_lanes,
    triage_counts,
)
from appsec_review.storage import canonical_json

ROOT = Path(__file__).resolve().parents[2]
REV = "2" * 40


def _attempt(run, job, files):
    base = run / "data/jobs" / job
    directory = base / "attempts/attempt_0001"
    directory.mkdir(parents=True)
    refs = []
    for name, value in files.items():
        path = directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        raw = value if isinstance(value, bytes) else canonical_json(value)
        path.write_bytes(raw)
        refs.append({"path": path.relative_to(run).as_posix(), "sha256": sha256(raw)})
    handoff = directory / "handoff.json"
    data = canonical_json({"run_id": run.name, "status": "ACCEPTED", "job_id": job, "target_snapshot": "b"*64,
                           "attempt_id": directory.name, "artifacts": refs})
    handoff.write_bytes(data)
    (base / "latest.json").write_bytes(canonical_json({"handoff_path": handoff.relative_to(run).as_posix(),
                                                      "attempt_id": directory.name, "handoff_sha256": sha256(data)}))
    return directory


def test_only_unique_exact_key_and_pinned_binding_admit(tmp_path):
    run, guide = tmp_path / "run", tmp_path / "guide"
    guide.mkdir()
    key = {"schema": "appsec-review/smoke-answer-key/1", "repository": "https://github.com/acme/smoke",
           "commit": REV, "planted": []}
    path = guide / "answer-key.json"
    binding = {"schema": "appsec-review/source-history-binding/1", "binding": "exact",
               "source": {"source_count": 1, "root": ".", "github_repository": "acme/smoke"}, "snapshot_commit": REV}
    directory = _attempt(run, "job_source_history_analysis", {"binding.json": binding})
    _attempt(run, "job_final_publication_gate", {})
    for bad in ({"repository": "other/smoke"}, {"repository": "https://other.invalid/acme/smoke"},
                {"commit": REV[:12]}, {"commit": None}):
        path.write_bytes(canonical_json({**key, **bad}))
        with pytest.raises(BenchmarkGap, match="no unique operator key"):
            admit(run, guide)
    path.write_bytes(canonical_json(key))
    assert admit(run, guide).key_path == path
    (guide / "duplicate").mkdir()
    duplicate = guide / "duplicate/answer-key.json"
    duplicate.write_bytes(path.read_bytes())
    with pytest.raises(BenchmarkGap, match="no unique operator key"):
        admit(run, guide)
    duplicate.unlink()
    (directory / "binding.json").write_bytes(canonical_json({**binding, "binding": "partial"}))
    with pytest.raises(BenchmarkGap, match="hash mismatch"):
        admit(run, guide)


def test_distinct_generated_claims_and_complete_triage_partition():
    pending = {"finding_id": "f", "severity": "critical", "state": "supported", "bucket": "verification_backlog"}
    assert confirmed_counts({"findings": [pending]}) == {"critical": 0, "high": 0}
    candidate = {"claim_id": "c1", "state": "confirmed", "status": "artifact_generated"}
    assert generated_count({"run_id": "r", "schema": "appsec-review/poc-generation/2", "candidates": [
        candidate, candidate, dict(candidate, claim_id="c2", state="supported"),
        dict(candidate, claim_id="c3", status="insufficient_evidence")]}, "r") == 1
    t = {"available": True, "leads": {"admitted": 4}, "admitted_dispositions": {
        "survived_confirmed": 1, "survived_supported": 1, "dismissed_by_adjudication": 0,
        "no_claim_raised": 1, "unresolved": 1}}
    assert triage_counts({"triage_reduction": t})["unresolved"] == 1
    t["leads"]["admitted"] = 5
    with pytest.raises(BenchmarkGap, match="partition"):
        triage_counts({"triage_reduction": t})


def test_per_run_key_denominators_and_duplicate_origin_credit():
    items = [{"id": i, "class": k, "claims": [{"claim_id": "c"}] if i in (0, 3) else []} for i, k in
             enumerate(("true_positive_code", "true_positive_code", "true_positive_dependency", "false_positive", "fixed_code"))]
    score = {"answer_key": {"commit": REV, "sha256": "1"*64, "planted": 5}, "keyed": {"items": items}}
    recon = [dict(it, reconciliation=v) for it, v in zip(items, ("MATCHED", "MISSED", "MATCHED", "FALSE_ALARM",
                                                                 "CLEANLY_REJECTED"), strict=True)]
    eff = {"answer_key": {"commit": REV, "answer_key_sha256": "3"*64, "planted_count": 5},
           "keyed": {"planted_positives": recon[:3], "planted_negatives": recon[3:]}}
    assert keyed_counts(score, eff, REV) == {"code": [1, 2], "dependencies": [1, 1], "traps": [1, 1],
                                              "fixed": [0, 1], "false_alarms": [1, 2], "precision": [2, 3]}
    counts = proposal_counts(items, {"proposal_packages": {"c": ["p"]}, "duplicate_proposals": {"c": {"hunt": 2}}},
                             {"packages": [{"package_id": "p", "lane": "lead"}]})
    assert counts == {"hunt_code": [1, 2], "lead_code": [1, 2], "hunt_traps": [1, 1], "lead_traps": [1, 1]}
    with pytest.raises(BenchmarkGap, match="revision"):
        keyed_counts(score, eff, "4"*40)


def test_original_lanes_come_only_from_the_manifest_of_the_review_itself(tmp_path):
    run = tmp_path / "2026-12-06-0001"

    def instance(job, files):
        directory = run / "jobs" / job / "default/attempt_0001"
        files = {**files, "status.json": {
            "schema": "appsec-review/instance-status/1", "run_id": run.name, "job_id": job, "instance": "default",
            "attempt_id": "attempt_0001", "state": "completed", "terminal_status": "SUCCEEDED",
            "source_fingerprint": "a" * 64}}
        for name, value in files.items():
            (directory / name).parent.mkdir(parents=True, exist_ok=True)
            (directory / name).write_bytes(canonical_json(value))
        (directory.parent / "current").symlink_to("attempt_0001")
        return directory

    items = [{"id": 0, "class": "true_positive_code", "claims": [{"claim_id": "c"}]}]
    manifest = {"packages": [{"package_id": "p", "lane": "lead"}]}
    review = instance("job_inference_security_review", {
        "out/review_packages/assembly/package-manifest.json": manifest,
        "out/claim_ledger/merge.json": {"proposal_packages": {"c": ["p"]}, "duplicate_proposals": {}}})
    instance("job_review_package_assembly", {"out/review_packages/manifest.json": {"packages": [{"package_id": "p"}]}})
    counts = original_lanes(items, Attempt(Evidence(run), "job_inference_security_review"))
    assert (counts["lead_code"], counts["hunt_code"]) == ([1, 1], [0, 1])
    (review / "out/review_packages/assembly/package-manifest.json").unlink()
    with pytest.raises(BenchmarkGap, match="unbound artifact: steps/packages/.*/package-manifest.json"):
        original_lanes(items, Attempt(Evidence(run), "job_inference_security_review"))


def test_challenge_is_not_refutation_and_decisive_blue_counts_exposed_claims_once(tmp_path):
    run = tmp_path / "r"
    files, events, decisions = {}, [], []
    for i, (cid, final, counted) in enumerate((("trap", "confirmed", False), ("true", "refuted", True),
                                               ("both", "refuted", True), ("trap", "confirmed", False))):
        cell = f"cell-{i}"
        rel = f"rel-{i}"
        receipt = {"result": {"disposition": "contradicts"}, "cell_id": cell, "status": "succeeded"}
        files[f"cells/{cell}/attempt-1.json"] = receipt
        events.extend([{"kind": "cell_terminal", "body": {"cell": {
            "cell_id": cell, "role": "blue_team_refuter", "status": "succeeded", "claim_id": cid,
            "attempts": 1, "receipt_sha256": sha256(canonical_json(receipt))}}},
                       {"kind": "relation_added", "body": {"relation": {"relation_id": rel, "producing_cell_id": cell}}}])
        decisions.append({"claim_id": cid, "state": final, "counted_relation_ids": [rel] if counted else [],
                          "predicates": [{"required": True, "contradicting": [rel]}]})
    files.update({"steps/hunt_review/tasks/teams/ledger.jsonl": b"".join(map(canonical_json, events)),
                  "steps/lead_review/tasks/teams/ledger.jsonl": b"",
                  "steps/adjudicate/tasks/apply_policy/adjudications.json": {"adjudications": decisions}})
    _attempt(run, "job_inference_security_review", files)
    items = [{"class": k, "claims": [{"claim_id": x} for x in ids]} for k, ids in
             (("true_positive_code", ("true", "both")), ("false_positive", ("trap", "both", "unexposed")))]
    assert blue_counts(items, Attempt(Evidence(run), "job_inference_security_review")) == {
        "ambiguous_claims_excluded": 1, "true_refuted": [1, 1], "false_refuted": [0, 1], "false_challenged": [1, 1]}


def test_change_markers_use_settings_not_outcomes_and_do_not_bridge_gaps():
    rows = [Row(str(i), str(i)*64, sources={CONFIG: str(i)*64}) for i in range(4)]
    for row, cap, teams in zip(rows, (10, 10, None, 20), (3, 7, None, 7), strict=True):
        row.configuration = {"hunt_max_units": cap, "review_teams": teams}
    rows[0].generated, rows[1].generated = 0, 10
    assert change_events(rows) == [{"first_run_id": "1", "label": "Review teams", "before": 3, "after": 7,
                                    "source_refs": ["0"*64, "1"*64]}]


def test_process_marker_requires_resolving_operator_source(tmp_path):
    note = tmp_path / "decision.txt"
    note.write_text("Second review starts at r2.")
    event = {"repository": "acme/smoke", "first_run_id": "r2", "label": "Second review",
             "source_ref": note.name, "source_sha256": sha256(note.read_bytes())}
    (tmp_path / "benchmark-events.json").write_bytes(canonical_json(
        {"schema": "appsec-review/benchmark-events/1", "events": [event]}))
    assert _operator_events(tmp_path, "acme/smoke", {"r1"}) == []
    assert _operator_events(tmp_path, "acme/smoke", {"r1", "r2"})[0]["label"] == "Second review"
    note.write_text("Replaced evidence.")
    with pytest.raises(BenchmarkGap, match="hash mismatch"):
        _operator_events(tmp_path, "acme/smoke", {"r1", "r2"})


def test_pdf_stages_exact_generated_pngs_and_no_pdf_removes_old_output(tmp_path):
    run = tmp_path / "r"
    pin = {"tag": "appsec-review/tool-report-latex:1.0.0", "id": "sha256:" + "f"*64}
    payload = {"schema": SCHEMA, "repository": "acme/smoke", "source_revision": REV, "run_id": run.name,
               "answer_key_sha256": "a"*64, "events": [], "rows": [asdict(Row(run.name, "b"*64, report_image=pin))],
               "omitted_earlier_runs": 0, "stability_pairs": {"eligible": 0, "assessed": 0, "possible": 0}}
    pins = {}

    class PdfExecutor:
        def __init__(self, catalog, root):
            assert catalog.tool("tool-report-latex").expected_image_id == pin["id"]

        def execute(self, request):
            tex = (request.target_root / "report.tex").read_text()
            for path in request.target_root.glob("*.png"):
                assert f"{{{path.name}}}" in tex and path.read_bytes().startswith(b"\x89PNG")
                pins[path.name] = sha256(path.read_bytes())
            (request.scratch_root / "report.pdf").write_bytes(b"%PDF-1.6\nsynthetic benchmark renderer result\n%%EOF")
            return SimpleNamespace(terminal_status="SUCCEEDED", exit_code=0, timed_out=False, oom_killed=False,
                                   file_size_limit_reached=False, image_id="sha256:" + "f"*64)

    kw = dict(repository_root=ROOT, executor_factory=PdfExecutor)
    result = publish_benchmark(run, payload, EfficacyReportSettings(), render_pdf=True, **kw)
    assert result["status"] == "rendered" and len(pins) == 4 and result["chart_sha256"] == pins
    assert result["measurement_sha256"] == sha256((run / DIRECTORY / "benchmark.json").read_bytes())
    result = publish_benchmark(run, payload, EfficacyReportSettings(), render_pdf=False, **kw)
    assert result["status"] == "latex_only" and not (run / DIRECTORY / "benchmark.pdf").exists()
    payload["rows"][0]["report_image"] = None
    result = publish_benchmark(run, payload, EfficacyReportSettings(), render_pdf=True, **kw)
    assert result["status"] == "render_failed" and "frozen report image pin" in result["execution"]["error"]
    assert not (run / DIRECTORY / "benchmark.pdf").exists()


def test_scorer_has_only_allowlisted_mounts_and_immutable_image():
    image = "sha256:" + "d"*64
    mounts = [{"Type": "bind", "Destination": dest, "Source": f"/host{dest}", "RW": False}
              for dest in (*PLATFORM_MOUNTS, "/root/.config", "/var/run/docker.sock", "/opt/app/targets")]
    mounts.append({"Type": "bind", "Destination": str(RUNS), "Source": "/host/opt/app/runs", "RW": True})
    parent = {"Image": image, "Mounts": mounts}
    def command():
        return scorer_command(parent, image, "../guide", RUNS / "r/data/efficacy/.scoring-test", ["r"],
                              name="appsec-benchmark-test", user="1000:1000", module_policy="1")
    args = command()
    binds = [args[i+1] for i, value in enumerate(args) if value == "--mount"]
    assert set(b.split("dst=")[1].split(",")[0] for b in binds) == {*PLATFORM_MOUNTS, str(RUNS), "/operator-guide", "/benchmark-output"}
    assert all(b.endswith(",readonly") for b in binds if "dst=/benchmark-output" not in b)
    assert args[args.index("--network")+1] == "none" and "APPSEC_REVIEW_REQUIRE_SIGNED_MODULES=1" in args
    parent["Image"] = "sha256:" + "e"*64
    with pytest.raises(BenchmarkGap, match="image differs"):
        command()


def test_completion_skip_redelivery_and_report_only_retry(tmp_path, monkeypatch):
    from appsec_review.reporting import benchmark_scorer
    run, guide = tmp_path / "r", tmp_path / "unmounted-guide"
    binding_doc = {"schema": "appsec-review/source-history-binding/1", "binding": "exact",
                   "source": {"source_count": 1, "root": ".", "github_repository": "acme/smoke"}, "snapshot_commit": REV}
    _attempt(run, "job_source_history_analysis", {"binding.json": binding_doc})
    _attempt(run, "job_final_publication_gate", {})
    _attempt(run, "job_final_report_publication", {})
    summary = run / "data/telemetry/summary.json"
    summary.parent.mkdir()
    summary.write_bytes(canonical_json({"schema": "appsec-review/run-metrics/7", "run_id": run.name,
                                        "event_counts": {"RUN_COMPLETED": 1}}))
    kw = dict(repository_root=ROOT, runs_dir=tmp_path, history_root=tmp_path/"history", guide=guide,
              ror={"current_run_id": run.name}, render_pdf=True)
    settings = EfficacyReportSettings()
    key = "a"*64
    measured = []
    def scorer(root, runs, history, catalog, context, ror, timeout):
        measured.append(context)
        return {"schema": SCHEMA, "repository": "acme/smoke", "source_revision": REV, "run_id": run.name,
                "target_snapshot": context["target_snapshot"], "answer_key_sha256": key, "events": [],
                "rows": [asdict(Row(run.name, "b"*64))], "run_over_run_sha256": sha256(canonical_json(ror)),
                "omitted_earlier_runs": 0, "stability_pairs": {"eligible": 0, "assessed": 0, "possible": 0}}
    monkeypatch.setattr(benchmark_scorer, "launch", scorer)
    monkeypatch.setenv(CATALOG_ENV, json.dumps({"keys": {f"other/smoke@{REV}": key}, "guide_setting": settings.smoke_guide_dir}))
    assert finish_benchmark(run, settings, **kw)[0] is None
    monkeypatch.setenv(CATALOG_ENV, json.dumps({"keys": {f"acme/smoke@{REV}": key}, "guide_setting": settings.smoke_guide_dir}))
    assert finish_benchmark(run, settings, completed_handoffs={}, **kw)[0] is None
    assert measured == [] and not (run / DIRECTORY).exists()
    handoffs = delivery(run, key)["handoffs"]
    first, _ = finish_benchmark(run, settings, completed_handoffs=handoffs, **kw)
    assert first["status"] == "render_failed"  # missing frozen LaTeX pin
    kw["render_pdf"] = False
    repaired, _ = finish_benchmark(run, settings, **kw)
    assert repaired["status"] == "latex_only" and len(measured) == 1
    stamp = (run / DIRECTORY / "benchmark.receipt.json").stat().st_mtime_ns
    assert finish_benchmark(run, settings, completed_handoffs=handoffs, **kw)[0] == repaired
    assert (run / DIRECTORY / "benchmark.receipt.json").stat().st_mtime_ns == stamp and len(measured) == 1
    (run / DIRECTORY / "team-scorecard-1.png").unlink()
    assert finish_benchmark(run, settings, **kw)[0]["status"] == "latex_only"
    assert len(measured) == 2 and (run / DIRECTORY / "team-scorecard-1.png").is_file()
