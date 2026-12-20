"""Focused unit tests for the 5-artifact interactive Job-Card HTML report suite."""
from __future__ import annotations

import hashlib
from html.parser import HTMLParser
import json
from pathlib import Path
import re
from typing import Any

import pytest

from appsec_review.reporting.__main__ import main as reporting_main
from appsec_review.reporting.suite import (
    SUITE_ARTIFACTS,
    SUITE_KEYS,
    SUITE_SUMMARY_FILENAME,
    SUITE_SUMMARY_SCHEMA,
    finalize_report_suite,
    parse_suite_selection,
    render_report_suite,
    write_report_suite,
)


class _StrictHTMLTagCheck(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=False)
        self.tags: list[str] = []
        self.attrs: list[tuple[str, str | None]] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.tags.append(tag.lower())
        self.attrs.extend((k.lower(), v) for k, v in attrs)


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = [json.dumps(row) for row in rows]
    path.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")


def _make_sealed_job(
    run_root: Path,
    job_id: str,
    *,
    instance: str = "default",
    terminal_status: str = "succeeded",
    outputs: dict[str, Any] | None = None,
    gaps: list[dict[str, Any]] | None = None,
) -> Path:
    attempt_dir = run_root / "jobs" / job_id / instance / "attempt_0001"
    attempt_dir.mkdir(parents=True, exist_ok=True)
    _write_json(
        attempt_dir / "status.json",
        {
            "schema_version": "appsec-review/instance-status/1",
            "job_id": job_id,
            "instance": instance,
            "terminal_status": terminal_status,
            "started_at": "2026-12-18T10:00:00+00:00",
            "completed_at": "2026-12-18T10:02:00+00:00",
            "duration_seconds": 120.0,
        },
    )
    if gaps:
        _write_jsonl(attempt_dir / "gaps.jsonl", gaps)
    for rel_path, content in (outputs or {}).items():
        dest = attempt_dir / "out" / rel_path
        dest.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, (dict, list)):
            dest.write_text(json.dumps(content), encoding="utf-8")
        else:
            dest.write_text(str(content), encoding="utf-8")
    current = run_root / "jobs" / job_id / instance / "current"
    if not current.exists():
        # Copy or symlink cleanly across Windows/Linux without requiring symlink privileges
        try:
            current.symlink_to(attempt_dir, target_is_directory=True)
        except OSError:
            import shutil

            shutil.copytree(attempt_dir, current)
    return current


def _build_synthetic_run(
    runs_dir: Path,
    run_id: str,
    *,
    model_name: str = "gemini-4-neon",
    fallback_model: str | None = "gemini-4-hydrogen",
    duration_s: float = 1800.0,
    with_findings: bool = True,
    xss_payload: str | None = None,
) -> Path:
    run_root = runs_dir / run_id
    (run_root / "data").mkdir(parents=True, exist_ok=True)
    target_label = xss_payload or "/workspace/demo-target"
    gap_reason = f"parser_timeout {xss_payload}" if xss_payload else "parser_timeout"

    _write_json(
        run_root / "data" / "configuration" / "resolved.json",
        {
            "run_id": run_id,
            "profile": "synthetic-test-profile",
            "target": {"path": target_label, "commit_sha": "deadbeef1234"},
            "models": {"default": model_name},
        },
    )

    llm_by_model: dict[str, Any] = {
        model_name: {
            "calls": 180,
            "input_tokens": 900_000,
            "output_tokens": 85_000,
            "cached_input_tokens": 620_000,
            "elapsed_ms_total": 420_000,
            "errors": 2,
            "timeouts": 1,
        }
    }
    if fallback_model:
        llm_by_model[fallback_model] = {
            "calls": 24,
            "input_tokens": 110_000,
            "output_tokens": 12_000,
            "cached_input_tokens": 70_000,
            "elapsed_ms_total": 48_000,
            "errors": 0,
            "timeouts": 0,
        }

    jobs_summary = {
        "job_target_ingestion": {
            "status": "succeeded",
            "duration_seconds": 35.0,
            "started_at": "2026-12-18T10:00:00+00:00",
            "completed_at": "2026-12-18T10:00:35+00:00",
            "gaps": 0,
        },
        "job_semgrep_scan": {
            "status": "succeeded",
            "duration_seconds": 95.0,
            "started_at": "2026-12-18T10:00:35+00:00",
            "completed_at": "2026-12-18T10:02:10+00:00",
            "gaps": 1,
        },
        "job_isr_verification": {
            "status": "succeeded",
            "duration_seconds": 540.0,
            "started_at": "2026-12-18T10:02:10+00:00",
            "completed_at": "2026-12-18T10:11:10+00:00",
            "gaps": 1,
        },
        "job_remediation_planning": {
            "status": "succeeded",
            "duration_seconds": 210.0,
            "started_at": "2026-12-18T10:11:10+00:00",
            "completed_at": "2026-12-18T10:14:40+00:00",
            "gaps": 0,
        },
    }

    _write_json(
        run_root / "data" / "metrics" / "summary.json",
        {
            "run_id": run_id,
            "status": "completed",
            "wall_clock_duration_s": duration_s,
            "started_at": "2026-12-18T10:00:00+00:00",
            "completed_at": "2026-12-18T10:30:00+00:00",
            "jobs": jobs_summary,
            "llm": {
                "total_calls": sum(v["calls"] for v in llm_by_model.values()),
                "by_model": llm_by_model,
            },
            "tools": {
                "total_calls": 420,
                "by_tool": {
                    "code_search": {"calls": 260, "errors": 0, "elapsed_ms_total": 18_400},
                    "read_file": {"calls": 160, "errors": 1, "elapsed_ms_total": 4_900},
                },
            },
        },
    )

    _make_sealed_job(
        run_root,
        "job_semgrep_scan",
        gaps=[
            {
                "schema_version": "appsec-review/producer-gap/1",
                "job_id": "job_semgrep_scan",
                "category": "parser_limitation",
                "reason": gap_reason,
                "severity": "warning",
            }
        ],
    )

    if with_findings:
        title_1 = f"Heap buffer overflow in parser {xss_payload}" if xss_payload else "Heap buffer overflow in parser"
        poc_snippet = (
            f"/* {xss_payload} */\nint main() {{ return 0; }}"
            if xss_payload
            else "int main(void) { char buf[4]; return buf[0]; }"
        )
        diff_text = (
            f"--- a/src/parser.c\n+++ b/src/parser.c\n@@ -10,3 +10,4 @@\n-  memcpy(dst, src, len);\n"
            f"+  if (len <= sizeof(dst)) memcpy(dst, src, len); /* {xss_payload or 'bounded'} */\n"
        )
        _make_sealed_job(
            run_root,
            "job_isr_verification",
            outputs={
                "findings/findings.json": {
                    "findings": [
                        {
                            "finding_id": "F-001",
                            "title": title_1,
                            "severity": "high",
                            "verdict": "confirmed",
                            "file_path": f"src/{xss_payload or 'parser.c'}",
                            "line_number": 42,
                            "cwe_id": "CWE-122",
                            "asvs_control": "V5.4.1",
                            "source_lane": "sast_critical",
                            "blue_team_verdict": "confirmed",
                            "verifier_verdict": "confirmed",
                            "judge_verdict": "confirmed",
                        },
                        {
                            "finding_id": "F-002",
                            "title": "Blind auth bypass in admin handler",
                            "severity": None,
                            "verdict": "confirmed",
                            "file_path": "src/auth.c",
                            "line_number": 88,
                            "cwe_id": "CWE-287",
                            "asvs_control": "V2.1.1",
                            "source_lane": "hunt_club",
                            "blind_only": True,
                        },
                    ]
                }
            },
            gaps=[
                {
                    "schema_version": "appsec-review/producer-gap/1",
                    "job_id": "job_isr_verification",
                    "category": "model_timeout",
                    "reason": "cell_deadline_exceeded",
                    "severity": "warning",
                }
            ],
        )
        _make_sealed_job(
            run_root,
            "job_remediation_planning",
            outputs={
                "remediation_plans/plans.json": {
                    "plans": [
                        {
                            "finding_id": "F-001",
                            "violated_invariant": "Destination buffer length unchecked",
                            "corrected_invariant": "Bounds verified before memcpy",
                            "unified_diff": diff_text,
                        }
                    ]
                }
            },
        )
        _make_sealed_job(
            run_root,
            "job_remediation_validation",
            outputs={
                "validation_receipts/receipts.json": {
                    "receipts": [
                        {
                            "finding_id": "F-001",
                            "status": "validated",
                            "build_checked": True,
                            "static_checked": True,
                        }
                    ]
                }
            },
        )
        _make_sealed_job(
            run_root,
            "job_poc_generation",
            outputs={
                "pocs/pocs.json": {
                    "pocs": [
                        {
                            "finding_id": "F-001",
                            "status": "compile_verified",
                            "execution_status": "not_performed_by_policy",
                            "language": "c",
                            "code_snippet": poc_snippet,
                        }
                    ]
                }
            },
        )

        _write_json(
            run_root / "data" / "telemetry" / "trackers" / "tracker-summary.json",
            {
                "run_id": run_id,
                "critical_sast": {"total": 1, "real_issue": 1, "not_an_issue": 0, "unclear": 0},
                "hunt_and_blind": {"total": 1, "real_issue": 1, "not_an_issue": 0, "unclear": 0, "blind_only": 1},
                "verifier_leads": {"total": 2, "real_issue": 2, "not_an_issue": 0, "unclear": 0},
            },
        )
        _write_json(
            run_root / "data" / "telemetry" / "trackers" / "critical-sast-tracker.json",
            {
                "rows": [
                    {
                        "id": "F-001",
                        "title": title_1,
                        "verdict": "real_issue",
                        "severity": "high",
                        "file_path": f"src/{xss_payload or 'parser.c'}",
                        "line": 42,
                        "cwe": "CWE-122",
                        "asvs": "V5.4.1",
                        "tool": "semgrep",
                    }
                ]
            },
        )
        _write_json(
            run_root / "data" / "telemetry" / "trackers" / "hunt-and-blind-tracker.json",
            {
                "rows": [
                    {
                        "id": "F-002",
                        "title": "Blind auth bypass in admin handler",
                        "verdict": "real_issue",
                        "severity": None,
                        "blind_only": True,
                        "file_path": "src/auth.c",
                        "line": 88,
                        "cwe": "CWE-287",
                        "asvs": "V2.1.1",
                        "lane": "hunt_club",
                    }
                ]
            },
        )
    return run_root


def _snapshot_tree(root: Path) -> dict[str, tuple[int, str]]:
    snap: dict[str, tuple[int, str]] = {}
    for p in sorted(root.rglob("*")):
        if p.is_file():
            data = p.read_bytes()
            snap[str(p.relative_to(root))] = (len(data), hashlib.sha256(data).hexdigest())
    return snap


def _assert_clean_html(html: str) -> None:
    assert html.lstrip().lower().startswith("<!doctype html>")
    assert "&amp;amp;" not in html
    # Zero external http(s) asset references
    assert not re.search(r"""(?:src|href)\s*=\s*["']https?://""", html, re.IGNORECASE)
    assert not re.search(r"""url\(\s*["']?https?://""", html, re.IGNORECASE)
    parser = _StrictHTMLTagCheck()
    parser.feed(html)
    assert "html" in parser.tags and "body" in parser.tags


def test_parse_suite_selection_validation() -> None:
    assert parse_suite_selection(None) == SUITE_KEYS
    assert parse_suite_selection("dev,metrics") == ("metrics", "dev")
    assert parse_suite_selection(["perf", "ror,model"]) == ("ror", "model", "perf")
    with pytest.raises(ValueError, match="unknown report suite key"):
        parse_suite_selection("metrics,scrum")


def test_write_report_suite_multi_run_atomic_and_read_only(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    _build_synthetic_run(runs_dir, "2026-12-17-0001", model_name="gpt-6.2-astra", fallback_model=None, duration_s=2400.0)
    primary = _build_synthetic_run(runs_dir, "2026-12-18-0001", model_name="gemini-4-neon", duration_s=1800.0)
    before = _snapshot_tree(runs_dir)

    out_dir = tmp_path / "out-suite"
    summary = write_report_suite(primary, out_dir=out_dir, runs_dir=runs_dir)

    # Strict read-only guarantee on runs_dir when out_dir is separate
    assert _snapshot_tree(runs_dir) == before

    assert summary["schema_version"] == SUITE_SUMMARY_SCHEMA
    assert summary["status"] == "rendered"
    assert summary["run_id"] == "2026-12-18-0001"
    assert "2026-12-17-0001" in summary["peer_run_ids"]
    assert (out_dir / SUITE_SUMMARY_FILENAME).is_file()

    for key, filename, _title in SUITE_ARTIFACTS:
        artifact_path = out_dir / filename
        assert artifact_path.is_file(), f"missing {filename}"
        payload = artifact_path.read_bytes()
        meta = summary["artifacts"][key]
        assert meta["bytes"] == len(payload)
        assert meta["sha256"] == hashlib.sha256(payload).hexdigest()
        html = payload.decode("utf-8")
        _assert_clean_html(html)

    # Epistemic honesty: unrated blind finding must not have fabricated severity
    dev_html = (out_dir / "developer-remediation-workbench.html").read_text(encoding="utf-8")
    assert "Unrated (Blind)" in dev_html


def test_xss_and_script_breakout_escaping_across_all_five_artifacts(tmp_path: Path) -> None:
    payload = "</script><img src=x onerror=alert(1)>"
    runs_dir = tmp_path / "runs"
    primary = _build_synthetic_run(runs_dir, "2026-12-18-xss1", xss_payload=payload)

    rendered = render_report_suite(primary, runs_dir=runs_dir)
    for key in SUITE_KEYS:
        html = rendered["artifacts"][key]["html"]
        _assert_clean_html(html)
        assert payload not in html, f"raw XSS payload leaked in {key}"
        assert "<img src=x onerror=alert(1)>" not in html, f"unescaped img tag in {key}"


def test_empty_single_run_degrades_gracefully(tmp_path: Path) -> None:
    runs_dir = tmp_path / "runs"
    run_root = runs_dir / "2026-12-19-empty"
    (run_root / "data").mkdir(parents=True)

    rendered = render_report_suite(run_root, runs_dir=runs_dir)
    assert rendered["run_id"] == "2026-12-19-empty"
    assert rendered["peer_run_ids"] == []
    for key in SUITE_KEYS:
        _assert_clean_html(rendered["artifacts"][key]["html"])


def test_cli_suite_subcommand_and_subset_only(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    runs_dir = tmp_path / "runs"
    _build_synthetic_run(runs_dir, "2026-12-18-cli1")
    out_dir = tmp_path / "cli-out"

    rc = reporting_main(
        [
            "suite",
            "--run",
            "2026-12-18-cli1",
            "--runs-dir",
            str(runs_dir),
            "--only",
            "metrics,dev",
            "--out",
            str(out_dir),
        ]
    )
    assert rc == 0
    captured = json.loads(capsys.readouterr().out)
    assert captured["selected_keys"] == ["metrics", "dev"]
    assert (out_dir / "metrics-telemetry-report.html").is_file()
    assert (out_dir / "developer-remediation-workbench.html").is_file()
    assert not (out_dir / "run-over-run-report.html").exists()

    rc_bad = reporting_main(
        ["suite", "--run", "2026-12-18-cli1", "--runs-dir", str(runs_dir), "--only", "bogus", "--out", str(out_dir)]
    )
    assert rc_bad == 2


def test_finalize_report_suite_best_effort_never_raises(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # Non-run directory cleanly returns None
    assert finalize_report_suite(tmp_path / "missing-run") is None

    # Internal renderer failure is swallowed and returns None
    run_root = tmp_path / "broken-run"
    (run_root / "data").mkdir(parents=True)
    import appsec_review.reporting.suite as suite_mod

    def _boom(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("simulated renderer failure")

    monkeypatch.setattr(suite_mod, "write_report_suite", _boom)
    assert finalize_report_suite(run_root) is None


def test_remediation_extractors_resolve_nested_finding_claim_id(tmp_path: Path) -> None:
    from appsec_review.reporting.suite import _run_extractor as rx

    run_root = tmp_path / "run-nested-claim-id"
    plan_att = run_root / "jobs" / "job_remediation_planning" / "default" / "attempt_0001"
    (plan_att / "out" / "remediation_planning_summary").mkdir(parents=True)
    (plan_att / "out" / "remediation_proposals" / "0").mkdir(parents=True)
    (plan_att / "status.json").write_text(json.dumps({"terminal_status": "SUCCEEDED"}), encoding="utf-8")
    (plan_att.parent / "current").symlink_to("attempt_0001")
    finding_ref = {"claim_id": "claim-nested-001", "finding_package_id": "finding-nested-001", "sha256": "a" * 64}
    (plan_att / "out" / "remediation_planning_summary" / "remediation-planning.json").write_text(
        json.dumps({"items": [{"finding": finding_ref, "status": "proposal_generated", "reason": "guard"}]}),
        encoding="utf-8",
    )
    (plan_att / "out" / "remediation_proposals" / "0" / "plan.json").write_text(
        json.dumps({"finding": finding_ref, "status": "proposal_generated", "violated_invariant": "inv"}),
        encoding="utf-8",
    )

    val_att = run_root / "jobs" / "job_remediation_validation" / "default" / "attempt_0001"
    (val_att / "out" / "remediation_validation_summary").mkdir(parents=True)
    (val_att / "out" / "remediation_validation_receipts" / "0").mkdir(parents=True)
    (val_att / "status.json").write_text(json.dumps({"terminal_status": "SUCCEEDED"}), encoding="utf-8")
    (val_att.parent / "current").symlink_to("attempt_0001")
    (val_att / "out" / "remediation_validation_summary" / "remediation-validations.json").write_text(
        json.dumps({"items": [{"finding": finding_ref, "status": "build_checked", "reason": "compiled"}]}),
        encoding="utf-8",
    )
    (val_att / "out" / "remediation_validation_receipts" / "0" / "validation.json").write_text(
        json.dumps({"finding": finding_ref, "status": "build_checked", "reason": "compiled"}),
        encoding="utf-8",
    )

    proposals = rx._read_remediation_proposals(run_root)
    validations = rx._read_remediation_validations(run_root)
    assert set(proposals) == {"claim-nested-001"}
    assert proposals["claim-nested-001"]["violated_invariant"] == "inv"
    assert set(validations) == {"claim-nested-001"}
    assert validations["claim-nested-001"]["status"] == "build_checked"
