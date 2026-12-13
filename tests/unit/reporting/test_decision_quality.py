"""Operator exports over inert, published documents only."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from appsec_review.jobs.artifacts import (
    CLAIM_LEDGER, FINAL_REPORT_PUBLICATIONS, HISTORY_DOCUMENTS, PROJECT_BUILD_DISPATCH, REVIEW_ACCEPTED_SCOPE,
)
from appsec_review.reporting.decision_quality import LABEL_SCHEMA
from appsec_review.reporting.smoke_score import REVIEW_JOB, main
from appsec_review.review.team_contracts import HuntCohort, HuntScopeAccounting
from appsec_review.runtime.artifacts import INSTANCE_STATUS_SCHEMA, Artifact
from appsec_review.storage.atomic import atomic_json, canonical_json_sha256, file_sha256


def _cohort(tmp_path: Path, *, origins=("hunt",), run_id="run") -> tuple[Path, Path]:
    root = tmp_path / run_id
    revision, target, manifest, ledger = "1" * 40, "2" * 64, "3" * 64, "4" * 64
    repository = "example/synthetic"

    def publish(artifact: Artifact, name: str, value: dict) -> Path:
        instance = root / "jobs" / artifact.job / "default"
        attempt = instance / "attempt_0001"
        path = attempt / "out" / artifact.name / name
        atomic_json(path, {"schema": artifact.schema, **value})
        path.chmod(0o444)
        if not (instance / "current").exists():
            atomic_json(attempt / "status.json", {
                "schema": INSTANCE_STATUS_SCHEMA, "terminal_status": "SUCCEEDED", "job_id": artifact.job,
                "instance": "default", "run_id": root.name, "attempt_id": attempt.name,
                "started_at": "2026-10-10T11:12:00Z", "completed_at": "2026-10-10T11:13:00Z",
            })
            (instance / "current").symlink_to(attempt.name, target_is_directory=True)
        return path

    publish(HISTORY_DOCUMENTS, "resolve_sources-bind_snapshot-binding.json", {
        "schema": "appsec-review/source-history-binding/1", "binding": "exact", "snapshot_commit": revision,
        "source": {"root": ".", "source_count": 1, "github_repository": repository},
    })
    publish(HISTORY_DOCUMENTS, "analyze-rank-hotspots.json", {
        "schema": "appsec-review/history-hotspots/2",
        "snapshot": {"snapshot_commit": revision, "target_snapshot": target},
    })
    publish(PROJECT_BUILD_DISPATCH, "accepted-project-build-dispatch.json", {"source_fingerprint": target})
    publish(REVIEW_ACCEPTED_SCOPE, "accepted-scope.json", {
        "run_id": root.name, "target_snapshot": target, "manifest_sha256": manifest,
    })
    projection = publish(CLAIM_LEDGER, "projection.json", {
        "schema": "appsec-review/claim-projection/1", "ledger_head_sha256": ledger,
        "claims": [{"claim_id": "claim-one", "state": "confirmed", "lane": "lead",
                    "package_id": "finding_lead-a", "origin_submissions": [{"lane": lane} for lane in origins]}],
        "cells": {}, "relations": {}, "judge_verdicts": {},
    })
    publish(CLAIM_LEDGER, "ledger-head-receipt.json", {
        "schema": "appsec-review/claim-ledger-head/1", "ledger_head_sha256": ledger,
        "projection_file_sha256": file_sha256(projection),
    })
    publish(FINAL_REPORT_PUBLICATIONS, "final-report.json", {
        "run_id": root.name, "provenance": {"accepted_manifest_sha256": manifest, "ledger_head_sha256": ledger,
                                            "configuration_sha256": "5" * 64},
        "findings": [{"claim_id": "claim-one", "finding_package_id": "finding-one", "bucket": "publishable",
                      "state": "confirmed", "adjudication_id": "adjudication-one", "missing_predicates": []}],
        "verification_backlog": [], "withheld": [],
    })
    key = tmp_path / "key.json"
    atomic_json(key, {
        "schema": "appsec-review/smoke-answer-key/1", "commit": revision, "repository": repository,
        "version": "1", "planted": [{"id": "A", "class": "true_positive_code", "file": "sample",
                                    "span": {"start_line": 2, "end_line": 2}, "expected_disposition": "reported"}],
    })
    return root, key


def _dispatch(root: Path, attempt: str, usage: dict, *, sequence=1, dispatched=True, model=None) -> None:
    identity = {"job_id": REVIEW_JOB, "attempt_id": attempt}
    scope = root / "data" / "inference-executions" / canonical_json_sha256(identity)
    atomic_json(scope / "exec" / f"{sequence:06d}.json", {
        "schema": "appsec-review/model-execution-receipt/1", **identity, "run_id": root.name,
        "execution_id": "exec", "sequence": sequence, "dispatched": dispatched,
        "served_provider": "fixture" if model else None, "served_model": model,
        "status": "SUCCEEDED" if dispatched else "FAILED",
        "usage": {"source": "provider", **usage},
    })


@pytest.mark.parametrize("lanes,origin", [(("hunt",), "hunt"), (("lead", "hunt"), "both"), ((), "unknown")])
def test_export_preserves_history_and_counts_original_lane_outside_site(tmp_path, lanes, origin):
    root, key = _cohort(tmp_path, origins=lanes)
    _dispatch(root, "attempt_0001", {"input_tokens": 100, "output_tokens": 25})
    _dispatch(root, "attempt_0001", {"source": "replay", "input_tokens": 300}, sequence=2)
    _dispatch(root, "attempt_0001", {}, sequence=3, dispatched=False)
    _dispatch(root, "attempt_0002", {"input_tokens": 800, "output_tokens": 50})
    frozen = {path: file_sha256(path) for path in root.rglob("*") if path.is_file()}
    args = ["--run", str(root), "--answer-key", str(key), "--decision-quality"]
    first, second = tmp_path / "first", tmp_path / "second"
    assert main([*args, str(first)]) == 0
    before = json.loads((first / "decision-quality.json").read_bytes())
    assert before["decisions"]["counts"]["unlabelled"] == 1
    assert before["publication_coverage"]["unlinked_claim_ids"] == ["claim-one"]
    assert before["review_resources"]["tokens_per_correct_disposition"] is None
    assert before["requests"]["available"] is False
    assert before["hunt_scope"]["completed_units_count"] is None
    assert "Request accounting unavailable" in (first / "decision-quality.md").read_text(encoding="utf-8")
    labels = tmp_path / "labels.json"
    atomic_json(labels, {"schema": LABEL_SCHEMA, "binding": before["binding"], "labels": [
        {"id": "A", "claim_id": "claim-one", "outcome": "grounded_positive", "reference": "audit:1"},
    ]})
    assert main([*args, str(second), "--decision-labels", str(labels)]) == 0
    after = json.loads((second / "decision-quality.json").read_bytes())
    assert after["mechanical"]["true_positive_code"] == {"no_match": 1}
    assert after["origins"] == {origin: {"grounded_positive": 1}}
    assert after["publication_coverage"] == {"published_claims": 1, "linked_claims": 1, "unlinked_claim_ids": []}
    assert after["decisions"]["items"][0]["publication"]["adjudication_id"] == "adjudication-one"
    assert after["decisions"]["items"][0]["claim_overlaps"] is False
    assert after["review_resources"]["observed_dispatches"] == 1
    assert after["review_resources"]["replays"] == after["review_resources"]["undispatched"] == 1
    assert after["review_resources"]["tokens_per_correct_disposition"] == 125
    assert after["review_resources"]["wall_seconds"] == 60
    assert "grounded_positive" in (second / "decision-quality.md").read_text(encoding="utf-8")
    assert {path: file_sha256(path) for path in root.rglob("*") if path.is_file()} == frozen


def test_scope_counts_units_instead_of_gap_reasons_and_requires_sealed_accounting(tmp_path):
    root, key = _cohort(tmp_path)
    accounting = HuntScopeAccounting(
        HuntCohort.INDEPENDENT_SCANNER_BLIND, True, ("unit-a", "unit-b"), ("unit-a", "unit-b"), ("unit-a",),
        (("unit-b", "gap-1"), ("unit-b", "gap-2")),
    )
    path = (root / "jobs" / REVIEW_JOB / "default" / "current" / "out" / CLAIM_LEDGER.name
            / "hunt-scope-accounting.json")
    atomic_json(path, accounting.to_json())
    path.chmod(0o444)
    args = ["--run", str(root), "--answer-key", str(key), "--decision-quality"]
    out = tmp_path / "summary"
    assert main([*args, str(out)]) == 0
    scope = json.loads((out / "decision-quality.json").read_bytes())["hunt_scope"]
    assert scope["incomplete_units_count"] == scope["completed_units_count"] == 1
    assert scope["assigned_units_count"] == 2 and scope["scope_complete"] is False
    path.chmod(0o644)
    assert main([*args, str(tmp_path / "unsealed")]) == 2
    assert not (tmp_path / "unsealed").exists()


def test_partial_usage_and_stale_labels_never_produce_a_complete_score(tmp_path, capsys):
    root, key = _cohort(tmp_path)
    _dispatch(root, "attempt_0001", {"input_tokens": 40})
    args = ["--run", str(root), "--answer-key", str(key), "--decision-quality"]
    first, second = tmp_path / "first", tmp_path / "second"
    assert main([*args, str(first)]) == 0
    doc = json.loads((first / "decision-quality.json").read_bytes())
    assert doc["review_resources"]["observed_token_lower_bound"] == 40
    assert doc["review_resources"]["reported_tokens"] is None
    labels = tmp_path / "labels.json"
    atomic_json(labels, {"schema": LABEL_SCHEMA, "binding": {**doc["binding"], "build_sha256": "0" * 64},
                         "labels": []})
    assert main([*args, str(second), "--decision-labels", str(labels)]) == 2
    assert "binding.build_sha256" in capsys.readouterr().err
    assert not second.exists()


@pytest.mark.parametrize("conflict", ["run", "existing", "revision"])
def test_export_refuses_misplaced_output_or_mismatched_key(tmp_path, conflict):
    root, key = _cohort(tmp_path)
    out = root / "private" if conflict == "run" else tmp_path / "export"
    if conflict == "existing":
        out.mkdir()
    if conflict == "revision":
        atomic_json(key, {**json.loads(key.read_bytes()), "commit": "a" * 40})
    assert main(["--run", str(root), "--answer-key", str(key), "--decision-quality", str(out)]) == 2
    assert not (out / "decision-quality.json").exists()


@pytest.mark.parametrize("conflict", ["snapshot", "ledger", "projection", "unsealed", "state", "bucket"])
def test_export_rejects_inconsistent_or_unsealed_publications(tmp_path, conflict):
    root, key = _cohort(tmp_path)
    output = tmp_path / "out"
    if conflict == "snapshot":
        artifact, filename = PROJECT_BUILD_DISPATCH, "accepted-project-build-dispatch.json"
    elif conflict == "projection":
        artifact, filename = CLAIM_LEDGER, "projection.json"
    else:
        artifact, filename = FINAL_REPORT_PUBLICATIONS, "final-report.json"
    path = root / "jobs" / artifact.job / "default" / "current" / "out" / artifact.name / filename
    doc = json.loads(path.read_bytes())
    if conflict == "snapshot":
        doc["source_fingerprint"] = "0" * 64
    elif conflict == "ledger":
        doc["provenance"]["ledger_head_sha256"] = "0" * 64
    elif conflict == "projection":
        doc["claims"][0]["origin_submissions"] = []
    elif conflict == "state":
        doc["findings"][0]["state"] = "supported"
    elif conflict == "bucket":
        doc["findings"][0]["bucket"] = "withheld"
    atomic_json(path, doc)
    if conflict != "unsealed":
        path.chmod(0o444)
    assert main(["--run", str(root), "--answer-key", str(key), "--decision-quality", str(output)]) == 2
    assert not output.exists()


def test_missing_receipt_keeps_observed_tokens_but_suppresses_total(tmp_path):
    root, key = _cohort(tmp_path)
    _dispatch(root, "attempt_0001", {"input_tokens": 70, "output_tokens": 11}, sequence=2)
    output = tmp_path / "out"
    assert main(["--run", str(root), "--answer-key", str(key), "--decision-quality", str(output)]) == 0
    resources = json.loads((output / "decision-quality.json").read_bytes())["review_resources"]
    assert resources["sequence_gaps"] == 1
    assert resources["observed_token_lower_bound"] == 81
    assert resources["reported_tokens"] is None


def test_withholding_a_confirmed_package_is_not_an_explicit_negative(tmp_path, capsys):
    root, key = _cohort(tmp_path)
    artifact = FINAL_REPORT_PUBLICATIONS
    path = root / "jobs" / artifact.job / "default" / "current" / "out" / artifact.name / "final-report.json"
    report = json.loads(path.read_bytes())
    package = report["findings"].pop()
    report["withheld"].append({**package, "bucket": "withheld", "withheld_reasons": ["attack_chain_unavailable"]})
    atomic_json(path, report)
    path.chmod(0o444)
    args = ["--run", str(root), "--answer-key", str(key), "--decision-quality"]
    first, second = tmp_path / "first", tmp_path / "second"
    assert main([*args, str(first)]) == 0
    binding = json.loads((first / "decision-quality.json").read_bytes())["binding"]
    labels = tmp_path / "labels.json"
    atomic_json(labels, {"schema": LABEL_SCHEMA, "binding": binding, "labels": [
        {"id": "A", "claim_id": "claim-one", "outcome": "unsupported_negative", "reference": "audit:2"},
    ]})
    assert main([*args, str(second), "--decision-labels", str(labels)]) == 2
    assert "no explicit negative decision" in capsys.readouterr().err
    assert not second.exists()


@pytest.mark.parametrize("options", [
    ["--decision-labels", "labels"], ["--decision-quality", "out"],
    ["--decision-quality", "out", "--answer-key", "key", "--pdf"],
    ["--decision-quality", "out", "--answer-key", "key", "--compare", "other"],
], ids=["orphan-labels", "no-key", "pdf", "comparison"])
def test_alternate_export_cannot_trigger_normal_scoring(tmp_path, options):
    with pytest.raises(SystemExit) as error:
        main(["--run", str(tmp_path), *options])
    assert error.value.code == 2
    assert not list(tmp_path.iterdir())


def _arm(directory: Path, arm: str) -> tuple[Path, Path, Path]:
    root, key = _cohort(directory, run_id=arm)
    document = json.loads(key.read_bytes())
    document["planted"].extend([
        {"id": item, "class": kind, "file": "sample", "span": {"start_line": line, "end_line": line},
         "expected_disposition": "squelched"}
        for line, (item, kind) in enumerate((("B", "false_positive"), ("C", "fixed_code"),
                                            ("D", "fixed_code")), start=3)
    ])
    atomic_json(key, document)
    _dispatch(root, "attempt_0001", {"input_tokens": 60, "output_tokens": 10})
    if arm == "candidate":
        _dispatch(root, "attempt_0001", {"input_tokens": 40}, sequence=2)
    out = directory / "unlabelled"
    assert main(["--run", str(root), "--answer-key", str(key), "--decision-quality", str(out)]) == 0
    binding = json.loads((out / "decision-quality.json").read_bytes())["binding"]
    baseline = {"A": "missing_final", "B": "grounded_negative", "C": "justified_abstention"}
    candidate = {"A": "grounded_positive", "B": "unsupported_negative", "C": "grounded_negative",
                 "D": "grounded_negative"}
    outcomes = baseline if arm == "baseline" else candidate
    labels = directory / "labels.json"
    atomic_json(labels, {
        "schema": "appsec-review/decision-labels/2", "binding": binding, "traces": [],
        "labels": [{"id": k, "outcome": v, "reference": f"audit:{arm}#{k}",
                    "claim_id": "claim-one" if v == "grounded_positive" else None}
                   for k, v in reversed(outcomes.items())],
        "pairing": {"arm": arm, "held_out": True, "independent": True, "protocol_sha256": "1" * 64,
                    "model_sha256": "2" * 64, "questions_sha256": "3" * 64,
                    "permitted_evidence_sha256": "4" * 64, "read_budget_sha256": "5" * 64,
                    "clusters": {"A": "shared", "B": "shared", "C": "other", "D": "other"}},
    })
    return root, key, labels


def _pair(tmp_path: Path) -> list[str]:
    base, _, before = _arm(tmp_path / "b", "baseline")
    run, key, after = _arm(tmp_path / "c", "candidate")
    return ["--run", str(run), "--answer-key", str(key), "--decision-labels", str(after),
            "--decision-baseline", str(base), "--baseline-labels", str(before)]


def test_pair_preserves_losses_shared_answers_missing_grades_and_partial_cost(tmp_path):
    args = _pair(tmp_path)
    status = Path(args[1]) / "jobs" / REVIEW_JOB / "default" / "current" / "status.json"
    atomic_json(status, {**json.loads(status.read_bytes()), "completed_at": "2026-10-10T11:11:00Z"})
    out = tmp_path / "result"
    assert main([*args, "--decision-quality", str(out)]) == 0
    doc = json.loads((out / "decision-quality.json").read_bytes())
    pair = doc["comparison"]
    assert pair["counts"] == {"gain": 1, "loss": 1, "changed_correct": 1, "changed_other": 0,
                              "unpaired": 1, "unchanged": 0}
    assert [r["id"] for r in pair["items"]] == ["A", "B", "C", "D"]
    assert pair["items"][0]["candidate_claim_id"] == "claim-one"
    assert pair["paired"] == 3 and len(pair["clusters"]) == 2
    assert pair["clusters"]["shared"]["gain"] == pair["clusters"]["shared"]["loss"] == 1
    assert pair["by_class"]["false_positive"]["loss"] == 1
    assert pair["paired_outcomes"]["grounded_negative"] == {"baseline": 1, "candidate": 1, "entered": 1, "left": 1}
    assert pair["paired_outcomes"]["missing_final"] == {"baseline": 1, "candidate": 0, "entered": 0, "left": 1}
    assert pair["paired_outcomes"]["unsupported_negative"]["candidate"] == 1
    assert pair["resources"]["reported_tokens"] == {"baseline": 70, "candidate": None, "delta": None}
    assert pair["resources"]["wall_seconds"] == {"baseline": 60, "candidate": None, "delta": None}
    assert pair["resources"]["observed_dispatches"]["delta"] == 1
    assert pair["observed_model_sets_match"] is None
    assert doc["traces"]["counts"]["fixed_code"]["unknown"] == 2
    assert "3 of 4" in (out / "decision-quality.md").read_text(encoding="utf-8")


def test_long_operator_references_and_distinct_cluster_suffixes_round_trip(tmp_path):
    root, key, path = _arm(tmp_path, "candidate")
    labels = json.loads(path.read_bytes())
    reference = "audit:" + "a" * 256 + "#record"
    labels["labels"][0]["reference"] = reference
    prefix = "response-" + "b" * 128
    labels["pairing"]["clusters"].update(A=prefix + "-1", B=prefix + "-2")
    atomic_json(path, labels)
    out = tmp_path / "audited"
    assert main(["--run", str(root), "--answer-key", str(key), "--decision-labels", str(path),
                 "--decision-quality", str(out)]) == 0
    doc = json.loads((out / "decision-quality.json").read_bytes())
    assert doc["pairing"]["clusters"] == labels["pairing"]["clusters"]
    by_id = {row["id"]: row["reference"] for row in doc["decisions"]["items"]}
    assert by_id[labels["labels"][0]["id"]] == reference


def test_trace_without_pairing_preserves_grade_and_unknown_earlier_boundaries(tmp_path):
    root, key, path = _arm(tmp_path, "candidate")
    labels = json.loads(path.read_bytes())
    labels["pairing"] = None
    labels["traces"] = [{
        "id": "C", "fact_reference": "audit:C#fact",
        "reviewer_opportunity": {"status": "UNKNOWN", "reference": "audit:C#opportunity"},
        "publication_justified": {"status": "YES", "reference": "audit:C#publication"},
        "boundaries": {"delivered": {"status": "NO", "reference": "audit:C#delivery"}},
    }]
    atomic_json(path, labels)
    out = tmp_path / "audited"
    assert main(["--run", str(root), "--answer-key", str(key), "--decision-labels", str(path),
                 "--decision-quality", str(out)]) == 0
    doc = json.loads((out / "decision-quality.json").read_bytes())
    assert "comparison" not in doc and doc["decisions"]["items"][2]["outcome"] == "grounded_negative"
    trace = doc["traces"]["items"][2]
    assert trace["first_break"] == "unknown" and trace["first_evidenced_no"] == "delivered"
    assert trace["publication_justified"]["status"] == "YES"


@pytest.mark.parametrize("mismatch", ["clusters", "held_out", "arm", "read_budget_sha256", "build", "output",
                                      "served_model", "split_claim"])
def test_pair_rejects_changed_controls_and_protects_both_runs(tmp_path, mismatch):
    args = _pair(tmp_path)
    baseline = Path(args[args.index("--decision-baseline") + 1])
    path = Path(args[args.index("--baseline-labels") + 1])
    labels = json.loads(path.read_bytes())
    out = tmp_path / "out"
    if mismatch == "output":
        out = baseline / "out"
    elif mismatch == "served_model":
        candidate = Path(args[args.index("--run") + 1])
        _dispatch(baseline, "attempt_0001", {}, model="model-a")
        _dispatch(candidate, "attempt_0001", {}, model="model-b")
        _dispatch(candidate, "attempt_0001", {}, sequence=2, model="model-b")
    elif mismatch == "split_claim":
        for row in labels["labels"]:
            if row["id"] in ("A", "C"):
                row.update(claim_id="claim-one", outcome="unsupported_positive")
    elif mismatch == "build":
        spec = PROJECT_BUILD_DISPATCH
        dispatch = baseline / "jobs" / spec.job / "default" / "current" / "out" / spec.name
        build_path = dispatch / "accepted-project-build-dispatch.json"
        build = {**json.loads(build_path.read_bytes()), "images": ["different"]}
        atomic_json(build_path, build)
        build_path.chmod(0o444)
        labels["binding"]["build_sha256"] = canonical_json_sha256(build)
    elif mismatch == "clusters":
        labels["pairing"]["clusters"]["B"] = "separate"
    elif mismatch == "held_out":
        labels["pairing"]["held_out"] = False
    else:
        labels["pairing"][mismatch] = "candidate" if mismatch == "arm" else "f" * 64
    atomic_json(path, labels)
    assert main([*args, "--decision-quality", str(out)]) == 2
    assert not out.exists()


def test_baseline_option_without_paired_labels_cannot_write_a_legacy_score(tmp_path):
    with pytest.raises(SystemExit) as error:
        main(["--run", str(tmp_path), "--decision-baseline", str(tmp_path / "baseline")])
    assert error.value.code == 2
    assert not list(tmp_path.iterdir())
