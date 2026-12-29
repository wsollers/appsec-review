"""Unit tests for [reporting.efficacy_report], target identity, archival, RoR reporting, and hooks."""

from __future__ import annotations

import ast
from collections.abc import Sequence
from dataclasses import dataclass, fields
import hashlib
import json
import logging
from pathlib import Path
import sqlite3
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config import EfficacyReportSettings, load_config, parse_efficacy_report
from appsec_review.jobs.artifacts import (
    HISTORY_DOCUMENTS,
    REVIEW_INTAKE,
    TARGET_ACQUISITION,
    TARGET_ACQUISITION_PLAN,
    TARGET_ACQUISITION_SYSTEM_MANIFEST,
)
from appsec_review.observability.findings import contracts, history, lifecycle
from appsec_review.observability.findings.identity import fingerprint
from appsec_review.observability.findings.target_identity import normalize_target_id, resolve_target_identity
from appsec_review.reporting import efficacy_finalize
from appsec_review.reporting.__main__ import main as reporting_main
from appsec_review.reporting.efficacy_finalize import finalize_efficacy_report, run_efficacy_finalization
from appsec_review.reporting.html import render_html
from appsec_review.reporting.latex import render_latex
from appsec_review.reporting.run_over_run_report import (
    JSON_NAME,
    LATEST_JSON_NAME,
    LATEST_MD_NAME,
    MD_NAME,
    PDF_NAME,
    RECEIPT_NAME,
    RECEIPT_SCHEMA,
    SCHEMA,
    TEX_NAME,
    archive_target_run,
    build_run_over_run_document,
    build_run_over_run_report,
    render_run_over_run_markdown,
    write_run_over_run_outputs,
)
from appsec_review.reporting.smoke_score import DOSSIER_JOB, GATE_JOB, GRAPH_JOB, REPORT_JOB, REVIEW_JOB
from appsec_review.runtime.artifacts import INSTANCE_STATUS_SCHEMA, Artifact, write_run_metadata

ROOT = Path(__file__).resolve().parents[2]
TEMPLATE = ROOT / "containers" / "report" / "latex" / "template"
ATTEMPT = "attempt_0001"
FAKE_PDF = b"%PDF-1.5\nfixture-ror-efficacy\n%%EOF\n"


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _write_json(path: Path, value: Any) -> dict[str, Any]:
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = json.dumps(value, sort_keys=True).encode("utf-8")
    path.write_bytes(raw)
    return {"path": None, "sha256": _sha(raw), "size_bytes": len(raw)}


@dataclass
class _FakeExecResult:
    exit_code: int = 0
    timed_out: bool = False
    oom_killed: bool = False
    file_size_limit_reached: bool = False
    terminal_status: str = "SUCCEEDED"
    image_id: str = "sha256:" + "8" * 64


def _fake_executor_factory(seen: list[Any], *, pdf_bytes: bytes = FAKE_PDF):
    class FakeExecutor:
        def __init__(self, catalog: Any, root: Path) -> None:
            self.catalog = catalog
            self.root = root

        def execute(self, request: Any) -> _FakeExecResult:
            seen.append(request)
            (request.scratch_root / "report.pdf").write_bytes(pdf_bytes)
            (request.scratch_root / "report.log").write_bytes(b"This is LuaHBTeX\n")
            (request.scratch_root / "report.pdfinfo.txt").write_bytes(b"Pages:          3\n")
            return _FakeExecResult()

    return FakeExecutor


def _handoff(run: Path, job: str, outputs: dict[str, str], *, steps: tuple[str, ...] = ("publish",), extra: dict[str, Any] | None = None) -> Path:
    attempt = run / "data" / "jobs" / job / "attempts" / ATTEMPT
    outcomes_ref = _write_json(
        attempt / "outcomes.json",
        {"schema": "appsec-review/job-outcomes/1", "job_id": job, "attempt_id": ATTEMPT, "gaps": []},
    )
    outcomes_ref["path"] = f"data/jobs/{job}/attempts/{ATTEMPT}/outcomes.json"
    body = {
        "schema": "appsec-review/job-handoff/2",
        "job_id": job,
        "attempt_id": ATTEMPT,
        "status": "ACCEPTED",
        "completion_status": "SUCCEEDED",
        "execution_status": "SUCCEEDED",
        "terminal_status": "succeeded",
        "started_at": "2026-11-27T02:00:00+00:00",
        "completed_at": "2026-11-27T02:02:00+00:00",
        "coverage": {"disposition": "complete", "gap_count": 0},
        "outcomes": outcomes_ref,
        "outputs": {u: {"terminal_status": st} for u, st in outputs.items()},
        **(extra or {}),
    }
    ref = _write_json(attempt / "handoff.json", body)
    _write_json(
        run / "data" / "jobs" / job / "latest.json",
        {
            "schema": "appsec-review/latest-handoff/1",
            "attempt_id": ATTEMPT,
            "handoff_path": f"data/jobs/{job}/attempts/{ATTEMPT}/handoff.json",
            "handoff_sha256": ref["sha256"],
        },
    )
    for step in steps:
        _write_json(
            attempt / "steps" / step / "lifecycle.json",
            {
                "step_id": step,
                "status": "SUCCEEDED",
                "duration_ms": 50,
                "started_at": "2026-11-27T02:00:00+00:00",
                "completed_at": "2026-11-27T02:01:00+00:00",
            },
        )
    return attempt


def _write_source_shard(path: Path, snapshot: str, files: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.executescript(
        """
        PRAGMA journal_mode = OFF; PRAGMA synchronous = OFF;
        CREATE TABLE metadata(key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
        CREATE TABLE entities(identity TEXT PRIMARY KEY, kind TEXT NOT NULL, native_id TEXT NOT NULL,
            name TEXT NOT NULL, text TEXT NOT NULL, payload_json TEXT NOT NULL) WITHOUT ROWID;
        CREATE TABLE locations(location_id TEXT NOT NULL, entity_id TEXT PRIMARY KEY, target_snapshot TEXT NOT NULL,
            path TEXT NOT NULL, file_sha256 TEXT NOT NULL, start_byte INTEGER NOT NULL, end_byte INTEGER NOT NULL,
            start_line INTEGER NOT NULL, end_line INTEGER NOT NULL, start_column INTEGER NOT NULL,
            end_column INTEGER NOT NULL, producer_location_json TEXT NOT NULL, mapping_method TEXT NOT NULL,
            confidence REAL NOT NULL, ambiguous INTEGER NOT NULL) WITHOUT ROWID;
        CREATE TABLE relations(relation_id TEXT PRIMARY KEY, kind TEXT NOT NULL, source_id TEXT NOT NULL,
            target_id TEXT NOT NULL, exact INTEGER NOT NULL, confidence REAL NOT NULL, ambiguity TEXT,
            payload_json TEXT NOT NULL) WITHOUT ROWID;
        CREATE TABLE coverage(area TEXT NOT NULL, status TEXT NOT NULL, gap TEXT, PRIMARY KEY(area, status, gap));
        """
    )
    for idx, (f_path, file_sha) in enumerate(sorted(files.items()), start=1):
        eid = f"asr:source_file:{idx:02d}" + "a1" * 31
        con.execute("INSERT INTO entities VALUES (?,?,?,?,?,?)", (eid, "source_file", f_path, f_path, "", json.dumps({"language": "C", "sha256": file_sha})))
        con.execute(
            "INSERT INTO locations VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (f"loc:{idx}", eid, snapshot, f_path, file_sha, 0, 1, 1, 100, 1, 1, "{}", "fixture-exact", 1.0, 0),
        )
    con.execute("INSERT INTO coverage VALUES ('fixture', 'complete', NULL)")
    con.execute("INSERT INTO metadata VALUES ('target_snapshot', ?)", (snapshot,))
    con.commit()
    con.close()


def _build_synthetic_run(
    runs_dir: Path,
    run_id: str,
    *,
    repo: str = "acme/target-alpha",
    commit: str = "1" * 40,
    findings_spec: list[tuple[str, str, int, str, str, str]],
    file_hashes: dict[str, str] | None = None,
    include_gate: bool = True,
) -> Path:
    """Build a fast synthetic run with findings_spec = [(fid, path, line, cwe, severity, lane), ...]."""
    run = runs_dir / run_id
    snapshot = _sha(f"{repo}:{commit}".encode())
    files = file_hashes or {"src/a.c": "a" * 64, "src/b.c": "b" * 64, "src/c.c": "c" * 64}

    _write_json(
        run / "data" / "configuration" / "resolved.json",
        {
            "reporting": {"efficacy_report": {"enabled": True, "render_pdf": False}},
            "jobs": {
                REVIEW_JOB: {
                    "name": REVIEW_JOB,
                    "settings": {
                        "source_dispositions": {"vendored": ["**/third_party/**"], "test": ["**/tests/**"]},
                        "budgets": {"max_output_tokens": 500000, "max_model_turns": 500},
                    },
                }
            },
        },
    )
    binding_rel = f"data/jobs/job_source_history_analysis/attempts/{ATTEMPT}/binding.json"
    binding_ref = _write_json(
        run / binding_rel,
        {"schema": "appsec-review/source-history-binding/1", "binding": "exact", "snapshot_commit": commit,
         "source": {"github_repository": repo}},
    )
    binding_ref["path"] = binding_rel
    _handoff(run, "job_source_history_analysis", {"bind.publish": "SUCCEEDED"}, extra={"artifacts": [binding_ref]})

    src_rel = "data/indices/source/src.sqlite"
    _write_source_shard(run / src_rel, snapshot, files)
    manifest_ref = _write_json(
        run / "data" / "indices" / "manifests" / "tags.json",
        {
            "schema": "appsec-review/retrieval-index/2",
            "run_id": run_id,
            "target_snapshot": snapshot,
            "indexes": [
                {
                    "name": "source",
                    "shard_id": "default",
                    "relative_path": src_rel,
                    "sha256": _sha((run / src_rel).read_bytes()),
                    "fingerprint": "f" * 64,
                    "producer": {"job": "job_target_catalog"},
                    "gaps": [],
                    "schema": "appsec-review/retrieval-index/2",
                }
            ],
        },
    )
    _write_json(
        run / "data" / "indices" / "accepted.json",
        {
            "schema": "appsec-review/accepted-index-set/1",
            "run_id": run_id,
            "manifest_path": "data/indices/manifests/tags.json",
            "manifest_sha256": manifest_ref["sha256"],
            "handoff_path": f"data/jobs/job_security_tagging/attempts/{ATTEMPT}/handoff.json",
            "handoff_sha256": "0" * 64,
        },
    )
    _handoff(run, "job_security_tagging", {"publication.publish_handoff": "SUCCEEDED"})
    _handoff(run, "job_review_prioritization", {"prioritize.score": "SUCCEEDED"})
    _handoff(run, GRAPH_JOB, {"acceptance.publish_handoff": "SUCCEEDED"}, steps=("acceptance",))

    rev_attempt = _handoff(
        run,
        REVIEW_JOB,
        {"packages.assemble_lead_packages": "SUCCEEDED", "publication.publish_handoff": "SUCCEEDED"},
        steps=("packages", "publication"),
    )
    assembly = rev_attempt / "steps" / "packages" / "tasks" / "assemble_lead_packages" / "assembly"
    source_ids = [f"asr:source_file:{idx:02d}" + "a1" * 31 for idx in range(1, len(files) + 1)]
    unit_doc = {"schema": "appsec-review/package-unit-context/2", "unit_key": "unit-1", "scope": {"component_id": "comp:1", "source_ids": source_ids}}
    unit_raw = json.dumps(unit_doc, sort_keys=True).encode("utf-8")
    unit_sha = _sha(unit_raw)
    (assembly / "unit-context").mkdir(parents=True, exist_ok=True)
    (assembly / "unit-context" / f"{unit_sha}.json").write_bytes(unit_raw)

    _write_json(assembly / "packages" / "finding_lead-1.json", {"package_id": "finding_lead-1", "kind": "finding_lead", "lane": "lead", "lead_menu": [], "scope": {"source_ids": source_ids}, "unit_context": None})
    _write_json(assembly / "packages" / "hunt-1.json", {"package_id": "hunt-1", "kind": "hunt", "lane": "hunt", "lead_menu": [], "scope": {}, "unit_context": {"schema": unit_doc["schema"], "path": f"unit-context/{unit_sha}.json", "sha256": unit_sha}})
    _write_json(
        assembly / "package-manifest.json",
        {
            "schema": "appsec-review/review-package-manifest/1",
            "run_id": run_id,
            "admission": [],
            "packages": [
                {"package_id": "finding_lead-1", "kind": "finding_lead", "lane": "lead", "unit_key": None},
                {"package_id": "hunt-1", "kind": "hunt", "lane": "hunt", "unit_key": "unit-1"},
            ],
            "units": [{"unit_key": "unit-1", "source_ids": source_ids, "hunted": True, "package_ids": ["hunt-1"]}],
            "counts": {"dispositions": {"files": {"first_party": len(files)}}},
        },
    )

    claims = []
    relations = []
    proposal_packages: dict[str, list[str]] = {}
    gate_packages = []
    report_findings = []
    for idx, (fid, f_path, line, cwe, sev, lane) in enumerate(findings_spec, start=1):
        cid = f"claim-{fid}"
        pkg_id = "hunt-1" if lane == "hunt" else "finding_lead-1"
        claims.append({"claim_id": cid, "lane": lane, "package_id": pkg_id, "state": "confirmed", "weakness_cwe": cwe, "affected_entities": [], "state_history": []})
        relations.append(
            {
                "relation_id": f"rel-{idx}",
                "claim_id": cid,
                "entity_id": "asr:call_site:" + f"{idx:02d}" * 32,
                "entity_kind": "call_site",
                "kind": "supports",
                "predicate": "affected_construct",
                "locator": f"{f_path}:{line}-{line}#b0-1@{snapshot}",
            }
        )
        proposal_packages[cid] = [pkg_id]
        _write_json(
            rev_attempt / "steps" / "publication" / "tasks" / "publish_handoff" / "findings" / f"{fid}.json",
            {"schema": "appsec-review/finding-package/2", "finding_package_id": fid, "claim_id": cid, "state": "confirmed", "technical_severity": sev, "title": f"Issue {fid}"},
        )
        gate_packages.append({"finding_package_id": fid, "claim_id": cid, "state": "confirmed", "bucket": "publishable", "severity": sev})
        report_findings.append({"finding_package_id": fid, "claim_id": cid})

    _write_json(
        rev_attempt / "steps" / "publication" / "tasks" / "publish_claim_ledger" / "projection.json",
        {"schema": "appsec-review/claim-projection/1", "ledger_head_sha256": "2" * 64, "claims": claims, "relations": relations, "cells": {"c-hunt": [{"cell_id": "c-hunt", "lane": "hunt", "package_id": "hunt-1", "role": "hypothesis_hunter", "status": "succeeded"}]}, "gaps": [], "evidence_requests": [], "judge_verdicts": {}},
    )
    _write_json(rev_attempt / "steps" / "merge" / "tasks" / "claims" / "merge.json", {"proposal_packages": proposal_packages})
    _handoff(run, DOSSIER_JOB, {"dossiers.create": "SUCCEEDED"}, steps=("dossiers",))

    if include_gate:
        gate_attempt = _handoff(run, GATE_JOB, {"acceptance.publish_handoff": "SUCCEEDED"}, steps=("acceptance",))
        _write_json(
            gate_attempt / "steps" / "acceptance" / "tasks" / "publish_handoff" / "final-publication-gate.json",
            {"schema": "appsec-review/final-publication-gate/2", "run_id": run_id, "packages": gate_packages},
        )
        rep_attempt = _handoff(run, REPORT_JOB, {"acceptance.publish_handoff": "SUCCEEDED"}, steps=("report",))
        _write_json(
            rep_attempt / "steps" / "report" / "tasks" / "build" / "final-report.json",
            {"schema": "appsec-review/final-report/2", "run_id": run_id, "findings": report_findings},
        )
    return run


def test_efficacy_report_config_defaults_roundtrip_and_validation(tmp_path: Path) -> None:
    defaults = EfficacyReportSettings()
    assert parse_efficacy_report(None) == defaults
    assert parse_efficacy_report({}) == defaults
    field_names = {f.name for f in fields(EfficacyReportSettings)}
    assert "image_id" not in field_names and "image_tag" not in field_names

    cfg = load_config(ROOT / "appsec-review.toml")
    assert cfg.efficacy_report == defaults
    resolved_eff = json.loads(cfg.resolved_json)["reporting"]["efficacy_report"]
    assert parse_efficacy_report(resolved_eff) == defaults

    custom = parse_efficacy_report(
        {
            "enabled": False,
            "render_pdf": False,
            "auto_smoke_score": False,
            "history_dir": "custom/history",
            "smoke_guide_dir": "custom/guide",
            "timeout_seconds": 120,
            "max_tex_bytes": 1_048_576,
            "max_pdf_bytes": 2_097_152,
        }
    )
    assert custom.enabled is False
    assert custom.render_pdf is False
    assert custom.auto_smoke_score is False
    assert custom.history_dir == "custom/history"
    assert custom.timeout_seconds == 120

    with pytest.raises(ValueError):
        parse_efficacy_report({"enabled": "yes"})
    with pytest.raises(ValueError):
        parse_efficacy_report({"timeout_seconds": 0})
    with pytest.raises(ValueError):
        parse_efficacy_report({"max_tex_bytes": -5})
    with pytest.raises(ValueError):
        parse_efficacy_report({"unknown_option": True})


def test_resolve_target_identity_precedence_and_normalization(tmp_path: Path) -> None:
    assert history._TARGET.fullmatch(normalize_target_id("My Org/Strange__Repo!!Name"))

    # 1. Resolved from job_source_history_analysis -> binding.json
    run1 = tmp_path / "2026-11-27-0001"
    hist_att = _handoff(run1, "job_source_history_analysis", {"bind.publish": "SUCCEEDED"})
    _write_json(
        hist_att / "binding.json",
        {
            "schema": "appsec-review/source-history-binding/1",
            "binding": "exact",
            "snapshot_commit": "bededb650d0c576e27b0041e9f675040b9a7bd97",
            "source": {"github_repository": "wsollers/appsec-review-smoke-cpp"},
        },
    )
    id1 = resolve_target_identity(run1, repository_root=tmp_path)
    assert id1.target_id == "appsec-review-smoke-cpp"
    assert id1.source_revision == "bededb650d0c576e27b0041e9f675040b9a7bd97"
    assert id1.repository == "wsollers/appsec-review-smoke-cpp"
    assert history._TARGET.fullmatch(id1.target_id)

    # 2. Fallback to job_review_intake -> handoff.json source_fingerprint
    run2 = tmp_path / "2026-11-27-0002"
    fp = "ab" * 32
    _handoff(run2, "job_review_intake", {"intake.publish": "SUCCEEDED"}, extra={"source_fingerprint": fp})
    id2 = resolve_target_identity(run2, repository_root=tmp_path)
    assert id2.target_id == f"target-{fp[:16]}"
    assert id2.source_revision == fp
    assert history._TARGET.fullmatch(id2.target_id)

    # 3. Empty run falls back deterministically
    run3 = tmp_path / "2026-11-27-0003"
    (run3 / "data").mkdir(parents=True)
    id3 = resolve_target_identity(run3, repository_root=tmp_path)
    assert id3.target_id == "unknown-target"
    assert id3.source_revision == "unknown-revision"
    assert history._TARGET.fullmatch(id3.target_id)


def _publish(run: Path, documents: list[tuple[Artifact, str, dict[str, Any]]], fingerprint: str = "none") -> None:
    """Publish documents as the producing jobs do: a completed attempt behind ``current``."""
    for artifact, name, document in documents:
        attempt = run / "jobs" / artifact.job / "default" / "attempt_0001"
        _write_json(attempt / "out" / artifact.name / name, {"run_id": run.name, **document})
        _write_json(attempt / "status.json", {"schema": INSTANCE_STATUS_SCHEMA, "job_id": artifact.job,
                                              "instance": "default", "attempt": 1, "terminal_status": "SUCCEEDED",
                                              "source_fingerprint": fingerprint})
        current = attempt.parent / "current"
        if not current.is_symlink():
            current.symlink_to(attempt.name)


def _binding(commit: str | None, repository: str | None = None, *, root: str = ".", count: int = 1,
             name: str = "bind_snapshot", binding: str = "exact", divergent: Sequence[str] = (),
             untracked: Sequence[str] = ()) -> tuple[Artifact, str, dict[str, Any]]:
    return HISTORY_DOCUMENTS, f"resolve_sources-{name}-binding.json", {
        "schema": "appsec-review/source-history-binding/1", "binding": binding, "snapshot_commit": commit,
        "divergent_paths": list(divergent), "untracked_paths": list(untracked),
        "source": {"source_id": root, "root": root, "source_count": count, "github_repository": repository,
                   "pinned_revision": None}}


NOT_REQUESTED = [
    (TARGET_ACQUISITION, "target-acquisition-handoff.json",
     {"schema": TARGET_ACQUISITION.schema, "status": "NOT_REQUESTED", "system_id": None, "components": {}}),
    (TARGET_ACQUISITION_PLAN, "target-acquisition-plan.json",
     {"schema": TARGET_ACQUISITION_PLAN.schema, "requested": False}),
]
ONE, TWO = "1" * 40, "2" * 40


@pytest.mark.parametrize(("bindings", "target", "repository", "commit"), [
    pytest.param([_binding(ONE, "acme/widget")], "widget", "acme/widget", ONE, id="one-source"),
    pytest.param([_binding(ONE)], f"target-{ONE[:16]}", None, ONE, id="no-repository"),
    pytest.param([_binding(ONE, "acme/widget", count=2), _binding(ONE, "acme/part", root="part", count=2, name="bind_2")],
                 "widget", "acme/widget", ONE, id="same-commit-twice"),
    pytest.param([_binding(ONE, "acme/widget", count=2), _binding(TWO, "acme/part", root="part", count=2, name="bind_2")],
                 "widget", "acme/widget", None, id="different-commits"),
    pytest.param([_binding(ONE, "acme/one", root="a", count=2), _binding(TWO, "acme/two", root="b", count=2, name="b")],
                 "unknown-target", None, None, id="no-source-at-the-root"),
    pytest.param([_binding(ONE, "acme/widget", count=2)], "widget", "acme/widget", None, id="one-binding-missing"),
    pytest.param([_binding(ONE, "acme/other", binding="unrelated")], "unknown-target", None, None, id="unrelated"),
])
def test_target_identity_from_published_bindings(
    tmp_path: Path, bindings: list[Any], target: str, repository: str | None, commit: str | None
) -> None:
    run = tmp_path / "2026-11-27-0001"
    other = (HISTORY_DOCUMENTS, "analyze-binding.json", {"schema": "appsec-review/other/1", "snapshot_commit": TWO})
    _publish(run, [*NOT_REQUESTED, *bindings, other])
    found = resolve_target_identity(run, repository_root=tmp_path)
    assert (found.target_id, found.repository, found.snapshot_commit) == (target, repository, commit)
    assert found.source_revision == (commit or "unknown-revision")


def test_a_run_that_starts_with_a_known_source_digest_still_reads_its_commit_from_the_binding(tmp_path: Path) -> None:
    commit, digest = "a" * 40, "b" * 64
    write_run_metadata(tmp_path, run_id="run-1", target_sha=digest)
    _publish(tmp_path, [_binding(commit, "example/widget")])
    identity = resolve_target_identity(tmp_path)
    assert (identity.snapshot_commit, identity.source_revision, identity.source_fingerprint) == (commit, commit, digest)


def _acquired(commits: dict[str, str], acquired: dict[str, str] | None) -> list[tuple[Artifact, str, dict[str, Any]]]:
    spec = {"components": {name: {"kind": "git", "url": f"https://github.com/acme/{name}.git", "commit": commit}
                           for name, commit in commits.items()}}
    documents = [
        (TARGET_ACQUISITION, "target-acquisition-handoff.json",
         {"schema": TARGET_ACQUISITION.schema, "status": "SUCCEEDED", "system_id": "widget-system",
          "components": {name: {"path": name} for name in commits}}),
        (TARGET_ACQUISITION_PLAN, "target-acquisition-plan.json",
         {"schema": TARGET_ACQUISITION_PLAN.schema, "requested": True, "system_id": "widget-system", "spec": spec}),
    ]
    if acquired is not None:
        documents.append((TARGET_ACQUISITION_SYSTEM_MANIFEST, "target-system-acquisition.json", {
            "schema": TARGET_ACQUISITION_SYSTEM_MANIFEST.schema, "system_id": "widget-system", "spec": spec,
            "identity": {name: {"identity": {"kind": "git", "commit": commit}} for name, commit in acquired.items()}}))
    return documents


@pytest.mark.parametrize(("commits", "acquired", "repository", "commit"), [
    pytest.param({"widget": ONE}, None, "acme/widget", ONE, id="plan-only"),
    pytest.param({"widget": ONE}, {"widget": TWO}, "acme/widget", TWO, id="what-was-acquired"),
    pytest.param({"widget": ONE, "part": TWO}, {"widget": ONE, "part": TWO}, None, None, id="several-components"),
])
def test_target_identity_from_published_acquisition(
    tmp_path: Path, commits: dict[str, str], acquired: dict[str, str] | None, repository: str | None, commit: str | None
) -> None:
    run = tmp_path / "2026-11-27-0001"
    _publish(run, _acquired(commits, acquired))
    found = resolve_target_identity(run, repository_root=tmp_path)
    assert (found.target_id, found.repository, found.snapshot_commit) == ("widget-system", repository, commit)


FINGERPRINT = "ab" * 32


def _intake(*reasons: str) -> tuple[Artifact, str, dict[str, Any]]:
    return REVIEW_INTAKE, "review-intake.json", {
        "schema": REVIEW_INTAKE.schema, "fingerprint": {"acquisition": {"gaps": [
            {"path": ".", "reason": reason} for reason in reasons]}}}


CHANGED_FILE = _binding(ONE, "acme/widget", binding="partial", divergent=["src/a.c"])
UNTRACKED_FILE = _binding(ONE, "acme/widget", binding="partial", untracked=["src/local.c"])


@pytest.mark.parametrize(("bindings", "fingerprint", "revision"), [
    pytest.param([_binding(ONE, "acme/widget")], FINGERPRINT, ONE, id="exact"),
    pytest.param([CHANGED_FILE], FINGERPRINT, FINGERPRINT, id="one-changed-file"),
    pytest.param([UNTRACKED_FILE], FINGERPRINT, FINGERPRINT, id="one-untracked-file"),
    pytest.param([CHANGED_FILE], "none", "unknown-revision", id="no-fingerprint"),
    pytest.param([_binding(ONE, "acme/widget", count=2),
                  _binding(ONE, "acme/part", root="part", count=2, name="bind_2", binding="partial")],
                 FINGERPRINT, FINGERPRINT, id="one-of-two-sources-changed"),
])
def test_the_source_revision_is_the_commit_only_if_the_reviewed_files_are(
    tmp_path: Path, bindings: list[Any], fingerprint: str, revision: str
) -> None:
    run = tmp_path / "2026-11-27-0001"
    _publish(run, [*NOT_REQUESTED, *bindings], fingerprint)
    found = resolve_target_identity(run, repository_root=tmp_path)
    assert (found.snapshot_commit, found.source_revision) == (ONE, revision)


@pytest.mark.parametrize(("reasons", "revision"), [
    pytest.param([], ONE, id="unchanged"),
    pytest.param(["submodule_not_materialized"], ONE, id="other-gap"),
    pytest.param(["target_changed_since_acquisition"], FINGERPRINT, id="changed-before-intake"),
    pytest.param(["component_verification_failed"], FINGERPRINT, id="changed-before-the-run"),
])
def test_an_acquired_target_without_a_binding_is_its_commit_until_intake_says_it_changed(
    tmp_path: Path, reasons: list[str], revision: str
) -> None:
    run = tmp_path / "2026-11-27-0001"
    _publish(run, [*_acquired({"widget": ONE}, {"widget": ONE}), _intake(*reasons)], FINGERPRINT)
    found = resolve_target_identity(run, repository_root=tmp_path)
    assert (found.snapshot_commit, found.source_revision) == (ONE, revision)


def test_incomplete_run_without_publication_gate_skips_cleanly(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    history_root = tmp_path / "history"
    incomplete = _build_synthetic_run(
        runs_dir,
        "2026-11-27-0001",
        findings_spec=[("F1", "src/a.c", 10, "CWE-78", "high", "lead")],
        include_gate=False,
    )
    res = archive_target_run(incomplete, history_root=history_root, repository_root=tmp_path)
    assert res["status"] == "skipped_incomplete_run"
    assert not history_root.exists()

    called: list[Any] = []
    assert (
        finalize_efficacy_report(
            incomplete,
            EfficacyReportSettings(history_dir=str(history_root)),
            runs_dir=runs_dir,
            repository_root=tmp_path,
            renderer=lambda *a, **kw: called.append((a, kw)) or {"status": "rendered"},
        )
        is None
    )
    assert called == []


def test_strict_target_isolation_and_idempotent_rearchival(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    history_root = tmp_path / "history"

    alpha_1 = _build_synthetic_run(
        runs_dir,
        "2026-11-27-0001",
        repo="acme/target-alpha",
        commit="1" * 40,
        findings_spec=[("FA1", "src/a.c", 10, "CWE-78", "critical", "lead")],
    )
    alpha_2 = _build_synthetic_run(
        runs_dir,
        "2026-11-27-0002",
        repo="acme/target-alpha",
        commit="2" * 40,
        findings_spec=[
            ("FA1", "src/a.c", 10, "CWE-78", "critical", "lead"),
            ("FA2", "src/b.c", 22, "CWE-287", "high", "hunt"),
        ],
    )
    beta_1 = _build_synthetic_run(
        runs_dir,
        "2026-11-27-0003",
        repo="acme/target-beta",
        commit="3" * 40,
        findings_spec=[("FB1", "src/c.c", 44, "CWE-416", "medium", "hunt")],
    )

    r_a1 = archive_target_run(alpha_1, history_root=history_root, repository_root=tmp_path)
    r_a2 = archive_target_run(alpha_2, history_root=history_root, repository_root=tmp_path)
    r_b1 = archive_target_run(beta_1, history_root=history_root, repository_root=tmp_path)

    assert r_a1["status"] == "published"
    assert r_a2["status"] == "published"
    assert r_b1["status"] == "published"

    # Re-archiving alpha_2 is 100% idempotent (uses cached scorecard, no duplicate snapshot)
    r_a2_repeat = archive_target_run(alpha_2, history_root=history_root, repository_root=tmp_path)
    assert r_a2_repeat["status"] == "already_archived"
    assert len(history.load_history(history_root, "target-alpha")["snapshots"]) == 2
    assert len(history.load_history(history_root, "target-beta")["snapshots"]) == 1

    ror_alpha = build_run_over_run_report(target_id="target-alpha", history_root=history_root, runs_dir=runs_dir)
    ror_beta = build_run_over_run_report(target_id="target-beta", history_root=history_root, runs_dir=runs_dir)

    assert ror_alpha["schema"] == SCHEMA
    assert ror_alpha["cohort_size"] == 2
    assert [r["run_id"] for r in ror_alpha["per_run_series"]] == ["2026-11-27-0001", "2026-11-27-0002"]

    assert ror_beta["cohort_size"] == 1
    assert [r["run_id"] for r in ror_beta["per_run_series"]] == ["2026-11-27-0003"]


def test_multi_run_lifecycle_transitions_jaccard_rendering_and_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from appsec_review.observability.findings import coverage_adapter
    from appsec_review.observability.findings.coverage_adapter import CoverageDocuments

    runs_dir = tmp_path / "runs"
    history_root = tmp_path / "history"
    run_hashes = {
        "2026-11-27-0011": {"src/a.c": "a1" * 32, "src/b.c": "b1" * 32, "src/c.c": "c1" * 32},
        "2026-11-27-0012": {"src/a.c": "a1" * 32, "src/b.c": "b2" * 32, "src/c.c": "c1" * 32},
        "2026-11-27-0013": {"src/a.c": "a1" * 32, "src/b.c": "b3" * 32, "src/c.c": "c1" * 32},
    }

    def _cov_docs(run_path: Path) -> CoverageDocuments:
        fh = run_hashes[Path(run_path).name]
        sids = [f"asr:source_file:{p}" for p in sorted(fh)]
        return CoverageDocuments(
            catalog={f"asr:source_file:{p}": {"path": p, "sha256": h, "built": True} for p, h in fh.items()},
            packages=[{"package_id": "hunt-1", "source_ids": sids}],
            cells={"c-1": [{"cell_id": "c-1", "lane": "hunt", "package_id": "hunt-1", "role": sorted(coverage_adapter.RED_ROLES)[0], "status": "succeeded"}]},
            units=[{"unit_key": "unit-1", "hunted": True}],
            tags=[],
        )

    monkeypatch.setitem(coverage_adapter.coverage_from_run.__kwdefaults__, "loader", _cov_docs)

    # Run 1: F-PERSIST (a.c:10) + F-TRANS (b.c:20)
    r1 = _build_synthetic_run(
        runs_dir,
        "2026-11-27-0011",
        repo="acme/target-alpha",
        commit="1" * 40,
        findings_spec=[
            ("F-PERSIST", "src/a.c", 10, "CWE-78", "critical", "lead"),
            ("F-TRANS", "src/b.c", 20, "CWE-89", "high", "lead"),
        ],
        file_hashes={"src/a.c": "a1" * 32, "src/b.c": "b1" * 32, "src/c.c": "c1" * 32},
    )
    # Run 2: F-TRANS disappears after b.c changes, but no targeted recheck established a fix.
    r2 = _build_synthetic_run(
        runs_dir,
        "2026-11-27-0012",
        repo="acme/target-alpha",
        commit="2" * 40,
        findings_spec=[
            ("F-PERSIST", "src/a.c", 10, "CWE-78", "critical", "lead"),
            ("F-NEW", "src/c.c", 30, "CWE-416", "medium", "hunt"),
        ],
        file_hashes={"src/a.c": "a1" * 32, "src/b.c": "b2" * 32, "src/c.c": "c1" * 32},
    )
    # Run 3: F-TRANS reappears; the new revision is not a controlled repeat of the prior run.
    r3 = _build_synthetic_run(
        runs_dir,
        "2026-11-27-0013",
        repo="acme/target-alpha",
        commit="3" * 40,
        findings_spec=[
            ("F-PERSIST", "src/a.c", 10, "CWE-78", "critical", "lead"),
            ("F-NEW", "src/c.c", 30, "CWE-416", "medium", "hunt"),
            ("F-TRANS", "src/b.c", 20, "CWE-89", "high", "lead"),
        ],
        file_hashes={"src/a.c": "a1" * 32, "src/b.c": "b3" * 32, "src/c.c": "c1" * 32},
    )

    archive_target_run(r1, history_root=history_root, repository_root=tmp_path)
    archive_target_run(r2, history_root=history_root, repository_root=tmp_path)
    seen: list[Any] = []
    settings = EfficacyReportSettings(
        enabled=True,
        render_pdf=True,
        auto_smoke_score=True,
        history_dir=str(history_root),
        smoke_guide_dir=str(tmp_path / "no-smoke-guide"),
    )
    res3 = run_efficacy_finalization(
        r3,
        settings,
        runs_dir=runs_dir,
        repository_root=ROOT,
        executor_factory=_fake_executor_factory(seen),
    )

    assert res3["status"] == "rendered"
    assert res3["cohort_size"] == 3
    assert len(seen) == 1

    ror = res3["ror_payload"]
    s1, s2, s3 = ror["per_run_series"]
    assert s1["lifecycle"] == {"available": False, "reason": "no_prior_run"}
    assert s1["jaccard_stability_vs_prior"] is None
    assert s2["lifecycle"]["persisting"] == 1
    assert s2["lifecycle"]["new"] == 1
    assert s2["lifecycle"]["fix_candidate"] == 1 and s2["lifecycle"]["fixed"] == 0
    assert s2["raw_relocated_overlap_vs_prior"] == contracts.ratio(1, 3)
    assert s3["lifecycle"]["persisting"] == 2
    assert s3["lifecycle"]["reappeared"] == s3["lifecycle"]["new"] == 1
    assert s3["lifecycle"]["regressed"] == 0
    assert s3["raw_relocated_overlap_vs_prior"] == contracts.ratio(2, 3)
    assert s2["jaccard_stability_vs_prior"] is s3["jaccard_stability_vs_prior"] is None
    assert all("source_revision" in pair["differing"] for pair in ror["stability_summary"]["adjacent"])
    assert ror["stability_summary"]["mean_adjacent_jaccard"] == {"value": None, "valid_count": 0, "total_count": 2}

    md = render_run_over_run_markdown(ror)
    assert "Run-over-Run" in md and "2026-11-27-0013" in md
    doc = build_run_over_run_document(ror)
    assert r"\documentclass" in render_latex(doc, TEMPLATE)
    html = render_html(doc)
    for rendered in (md, html):
        assert "2026-11-27-0013" in rendered and "n/a (0/2 valid pairs)" in rendered
        assert "33.3% (1/3)" in rendered and "incomparable: source_revision" in rendered
        assert "Proven fixed" in rendered and "Fix candidate" in rendered and "Of new: reappeared" in rendered

    eff_dir = r3 / "data" / "efficacy"
    assert (eff_dir / JSON_NAME).is_file()
    assert (eff_dir / MD_NAME).is_file()
    assert (eff_dir / TEX_NAME).is_file()
    assert (eff_dir / PDF_NAME).read_bytes() == FAKE_PDF
    receipt = json.loads((eff_dir / RECEIPT_NAME).read_text(encoding="utf-8"))
    assert receipt["schema"] == RECEIPT_SCHEMA and receipt["status"] == "rendered"
    assert (history_root / "target-alpha" / LATEST_JSON_NAME).is_file()
    assert (history_root / "target-alpha" / LATEST_MD_NAME).is_file()

    # CLI subcommand `efficacy --format md --out <dir>` exports cleanly without Docker
    export_dir = tmp_path / "cli-export"
    _write_json(
        r3 / "data" / "configuration" / "resolved.json",
        {
            "reporting": {
                "efficacy_report": {
                    "enabled": True,
                    "render_pdf": False,
                    "auto_smoke_score": True,
                    "history_dir": str(history_root),
                    "smoke_guide_dir": str(tmp_path / "no-smoke-guide"),
                }
            },
            "jobs": {
                REVIEW_JOB: {
                    "name": REVIEW_JOB,
                    "settings": {
                        "source_dispositions": {"vendored": ["**/third_party/**"], "test": ["**/tests/**"]},
                        "budgets": {"max_output_tokens": 500000, "max_model_turns": 500},
                    },
                }
            },
        },
    )
    code = reporting_main(
        ["efficacy", "--run", "2026-11-27-0013", "--runs-dir", str(runs_dir), "--format", "md", "--out", str(export_dir)]
    )
    assert code == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["status"] == "latex_only"
    assert (export_dir / MD_NAME).is_file()
    assert (export_dir / JSON_NAME).is_file()


def _report_snapshot(
    run_id: str, names: str, *, model: str | None = "3" * 64, directory: str = "src",
) -> dict[str, Any]:
    return contracts.build_snapshot(
        run_id=run_id, target_id="sample", source_revision="rev-a", fingerprint=fingerprint,
        configuration_sha256="1" * 64, guidance_sha256="2" * 64, model_sha256=model,
        reviewed_units={f"{directory}/{name}.c": name * 64 for name in "ab"},
        findings=[{"finding_id": name, "state": "confirmed",
                   "locations": [{"path": f"{directory}/{name}.c", "start_line": 1, "function": f"read_{name}"}]}
                  for name in names],
    )


def test_only_earlier_published_rechecks_establish_regressions(tmp_path: Path) -> None:
    first, missing, returned, checked, latest = [
        _report_snapshot(f"run-{n}", names) for n, names in enumerate(("abc", "", "ab", "", "ab"), 1)
    ]
    for snap in (first, missing, returned, checked, latest):
        history.publish_snapshot(tmp_path, snap)
    # A recheck from another stage is not a fix in the published lifecycle.
    other = lifecycle.classify({**first, "stage": "verified"}, {**missing, "stage": "verified"})
    history.publish_lifecycle(tmp_path, "sample", lifecycle.apply_rechecks(other, {"a": {"outcome": "fixed"}}))
    pair = lifecycle.classify(returned, checked)
    history.publish_lifecycle(tmp_path, "sample", pair)
    for fid, outcome in (("a", "fixed"), ("b", "still_present")):
        history.publish_lifecycle(tmp_path, "sample", lifecycle.apply_rechecks(pair, {fid: {"outcome": outcome}}))

    report = build_run_over_run_report(target_id="sample", history_root=tmp_path)
    _, absent, unproven, rechecked, after_fix = [r["lifecycle"] for r in report["per_run_series"]]
    assert (absent["not_redetected"], absent["not_covered"], absent["fixed"], absent["prior_count"]) == (2, 1, 0, 3)
    assert (unproven["reappeared"], unproven["regressed"]) == (2, 0)
    assert (rechecked["fixed"], rechecked["still_present"], rechecked["not_redetected"]) == (1, 1, 0)
    assert (after_fix["new"], after_fix["reappeared"], after_fix["regressed"], after_fix["current_count"]) == (1, 1, 1, 2)


def test_incomparable_neighbor_does_not_hide_a_valid_nonadjacent_pair(tmp_path: Path) -> None:
    for snap in (_report_snapshot("r1", "ab"), _report_snapshot("r2", "ab", model=None), _report_snapshot("r3", "a")):
        history.publish_snapshot(tmp_path, snap)
    report = build_run_over_run_report(target_id="sample", history_root=tmp_path)
    series = report["stability_summary"]
    assert [pair["differing"] for pair in series["adjacent"]] == [["model_sha256"], ["model_sha256"]]
    assert series["mean_adjacent_jaccard"] == {"value": None, "valid_count": 0, "total_count": 2}
    assert series["mean_pairwise"] == {
        "value": 0.5, "valid_count": 1, "total_count": 3, "incomparable_pairs": 2, "both_empty_pairs": 0,
    }
    assert [row["raw_relocated_overlap_vs_prior"]["value"] for row in report["per_run_series"]] == [None, 1.0, 0.5]
    assert "50.0% (1/3 valid pairs)" in render_run_over_run_markdown(report)


def test_republished_findings_have_exact_overlap_without_evidence_of_independent_trials(tmp_path: Path) -> None:
    snapshot = _report_snapshot("r1", "ab")
    history.publish_snapshot(tmp_path, snapshot)
    history.publish_snapshot(tmp_path, {**snapshot, "run_id": "r2"})

    report = build_run_over_run_report(target_id="sample", history_root=tmp_path)
    series = report["stability_summary"]
    (pair,) = series["adjacent"]
    assert pair["status"] == "valid" and pair["jaccard"] == contracts.ratio(2, 2)
    assert [(r["run_id"], r["jaccard_stability_vs_prior"]) for r in report["per_run_series"]] == [
        ("r1", None), ("r2", 1.0),
    ]
    assert series["execution_independence"] == contracts.unavailable(
        "finding_producer_attempt_lineage_not_in_snapshots"
    )
    assert series["model_variance"] == contracts.unavailable("independent_model_trials_not_established")

    kpis = render_run_over_run_markdown(report).split("## 2.", 1)[0]
    for rendered in (kpis, render_html(build_run_over_run_document(report))):
        assert "100.0% (1/1 valid pairs)" in rendered
        assert "republishing retained results" in rendered
        assert "neither establishes independent model trials nor measures model variance" in rendered


def test_controlled_overlap_preserves_measured_zero_and_empty_denominators(tmp_path: Path) -> None:
    for snap in (_report_snapshot("r1", "ab"), _report_snapshot("r2", "a"), _report_snapshot("r3", "a", directory="lib"),
                 _report_snapshot("r4", ""), _report_snapshot("r5", "")):
        history.publish_snapshot(tmp_path, snap)
    report = build_run_over_run_report(target_id="sample", history_root=tmp_path)
    rows = report["per_run_series"]
    assert [row["jaccard_stability_vs_prior"] for row in rows] == [None, 0.5, 0.0, 0.0, None]
    assert rows[2]["raw_relocated_overlap_vs_prior"] == contracts.ratio(1, 1)
    series = report["stability_summary"]
    assert series["mean_adjacent_jaccard"] == {"value": pytest.approx(1 / 6, abs=1e-6), "valid_count": 3, "total_count": 4}
    assert series["adjacent"][-1]["status"] == "both_empty"
    assert rows[-1]["raw_relocated_overlap_vs_prior"] == contracts.ratio(0, 0)
    md = render_run_over_run_markdown(report)
    assert "0.0% (0/1)" in md and "n/a (0/0)" in md and "16.7% (3/4 valid pairs)" in md


def test_dagster_complete_and_graph_runner_hook_ordering_and_error_safety(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # 1. Verify AST invariant in adapter.py: write_run_metrics -> finalize_telemetry_report -> finalize_efficacy_report
    tree = ast.parse((ROOT / "src/appsec_review/orchestration/dagster/adapter.py").read_text(encoding="utf-8"))
    complete = next(node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef) and node.name == "complete")
    body = [ast.unparse(stmt) for stmt in complete.body]
    metrics_idx = next(
        index for index, stmt in enumerate(complete.body)
        if isinstance(stmt, ast.Try) and [ast.unparse(item) for item in stmt.body] == ["write_run_metrics(run_root)"]
    )
    assert body[metrics_idx + 1] == (
        "finalize_telemetry_report(run_root, run_cfg.telemetry_report, repository_root=run_cfg.runtime.repository_root)"
    )
    assert body[metrics_idx + 2] == (
        "finalize_efficacy_report(run_root, run_cfg.efficacy_report, runs_dir=run_cfg.runtime.runs_dir, "
        "repository_root=run_cfg.runtime.repository_root, completed_handoffs=completed_attempts)"
    )

    # 2. Verify GraphRunner._finish() calls write_run_metrics -> finalize_telemetry_report -> finalize_efficacy_report
    from appsec_review.runtime import graph as graph_mod
    import appsec_review.jobs.build_iterations as bi_mod
    import appsec_review.reporting.telemetry_finalize as tf_mod

    order: list[str] = []
    monkeypatch.setattr(bi_mod, "finish_build_workspaces", lambda *_a, **_k: order.append("workspaces"))
    monkeypatch.setattr(graph_mod, "write_run_metrics", lambda *_a, **_k: order.append("metrics"))
    monkeypatch.setattr(tf_mod, "finalize_telemetry_report", lambda *_a, **_k: order.append("telemetry"))
    monkeypatch.setattr(efficacy_finalize, "finalize_efficacy_report", lambda *_a, **_k: order.append("efficacy"))

    dummy_runner = SimpleNamespace(
        config=SimpleNamespace(
            build_workspaces=SimpleNamespace(),
            telemetry_report=SimpleNamespace(),
            efficacy_report=EfficacyReportSettings(),
            runtime=SimpleNamespace(runs_dir=tmp_path / "runs", repository_root=tmp_path),
        )
    )
    graph_mod.GraphRunner._finish(dummy_runner, tmp_path / "runs" / "2026-11-27-0001")
    assert order == ["workspaces", "metrics", "telemetry", "efficacy"]

    # 3. Verify finalize_efficacy_report swallows unexpected renderer exceptions, redacts detail, and never writes pipeline.jsonl
    run_ok = _build_synthetic_run(
        tmp_path / "runs2",
        "2026-11-27-0099",
        findings_spec=[("F1", "src/a.c", 10, "CWE-78", "high", "lead")],
    )

    def _boom(*_args: Any, **_kwargs: Any) -> dict[str, Any]:
        raise RuntimeError("sensitive internal token")

    with caplog.at_level(logging.WARNING, logger=efficacy_finalize.__name__):
        out = finalize_efficacy_report(run_ok, EfficacyReportSettings(), renderer=_boom)
    assert out is None
    assert len(caplog.records) == 1
    msg = caplog.records[0].getMessage()
    assert "2026-11-27-0099" in msg and "RuntimeError" in msg and "sensitive internal token" not in msg
    assert not (run_ok / "data" / "logs" / "pipeline.jsonl").exists()
