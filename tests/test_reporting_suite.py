"""Focused unit tests for the 6-artifact interactive Job-Card HTML report suite."""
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
    assert SUITE_KEYS == ("metrics", "ror", "model", "perf", "dev", "lean")
    assert parse_suite_selection(None) == SUITE_KEYS
    assert parse_suite_selection("lean,dev,metrics") == ("metrics", "dev", "lean")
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


def test_nested_poc_candidates_extraction_slim_command_long_source_and_omitted_isolation(
    tmp_path: Path,
) -> None:
    from appsec_review.reporting.suite import extract_findings_bundle

    run_root = tmp_path / "run-poc-nested"
    (run_root / "data").mkdir(parents=True)
    cid_verified = "claim-" + "a" * 64
    cid_omitted = "claim-" + "b" * 64

    _make_sealed_job(
        run_root,
        "job_inference_security_review",
        outputs={
            "scores_and_findings/findings/finding-001.json": {
                "schema": "appsec-review/finding-package/2",
                "finding_package_id": "finding-001",
                "claim_id": cid_verified,
                "title": "Heap overflow in packet decoder",
                "state": "confirmed",
                "lane": "lead",
                "scores": [{"band": "critical"}],
                "direct_evidence": ["ev-1", "ev-2"],
            },
            "scores_and_findings/findings/finding-002.json": {
                "schema": "appsec-review/finding-package/2",
                "finding_package_id": "finding-002",
                "claim_id": cid_omitted,
                "title": "Secondary check in packet decoder",
                "state": "confirmed",
                "lane": "hunt",
                "scores": [{"band": "high"}],
                "direct_evidence": ["ev-3"],
            },
        },
    )

    body_lines = [f"    buf[{i % 16}] = static_cast<char>({i} & 0xff);" for i in range(110)]
    long_poc_cpp = (
        "#include <cstdint>\nint trigger_overflow(char* buf) {\n"
        + "\n".join(body_lines)
        + "\n    /* SENTINEL_PAST_4000_CHARS */\n    return buf[0];\n}\n"
    )
    assert 4000 < len(long_poc_cpp) < 8000

    cand_rel = f"poc_reproducers/candidates/{cid_verified}"
    _make_sealed_job(
        run_root,
        "job_poc_generation",
        outputs={
            "poc_generation_summary/poc-generation.json": {
                "schema": "appsec-review/poc-generation/2",
                "run_id": "run-poc-nested",
                "execution": "not_performed_by_policy",
                "execution_policy": "nothing is linked into an executable and nothing is run",
                "runtime_verified": False,
                "candidates": [
                    {
                        "claim_id": cid_verified,
                        "status": "compile_verified",
                        "description": "Triggers heap write past packet frame",
                        "reason": "Syntax-only compile check succeeded",
                        "runtime_verified": False,
                    }
                ],
                "omitted_claims": [cid_omitted],
            },
            f"{cand_rel}/poc_packet_overflow.cpp": long_poc_cpp,
            f"{cand_rel}/repro_standalone.cpp": "int main() { return 0; }\n",
            f"{cand_rel}/slim_reproducer.json": {
                "claim_id": cid_verified,
                "status": "compile_verified",
                "file_name": "repro_standalone.cpp",
                "one_line_command": "clang++ -std=c++20 -fsyntax-only repro_standalone.cpp",
                "entrypoint": "trigger_overflow",
                "control_entrypoint": "safe_packet_bounds",
            },
            f"{cand_rel}/README.md": (
                "# Packet Overflow Reproducer\nCompile-only harness.\n\n## Source\n```cpp\n// duplicate\n```\n"
            ),
        },
    )

    bundle = extract_findings_bundle(run_root)
    by_claim = {f["claim_id"]: f for f in bundle["findings"]}

    assert "candidates" not in by_claim
    assert all(f["short_id"] != "candidates" for f in bundle["findings"])

    f_ver = by_claim[cid_verified]
    assert f_ver["poc_status"] == "compile_verified"
    assert f_ver["has_poc_code"] is True
    assert f_ver["poc_code_filename"] == "poc_packet_overflow.cpp"
    assert f_ver["poc_standalone_filename"] == "repro_standalone.cpp"
    assert "SENTINEL_PAST_4000_CHARS" in f_ver["poc_code_snippet"]
    assert len(f_ver["poc_code_snippet"]) == len(long_poc_cpp)
    assert f_ver["poc_one_line_command"] == "clang++ -std=c++20 -fsyntax-only repro_standalone.cpp"
    assert f_ver["poc_entrypoint"] == "trigger_overflow"
    assert f_ver["poc_control_entrypoint"] == "safe_packet_bounds"
    assert "Packet Overflow Reproducer" in f_ver["poc_readme"]
    assert "// duplicate" not in f_ver["poc_readme"]

    f_om = by_claim[cid_omitted]
    assert f_om["poc_omitted_by_budget"] is True
    assert f_om["poc_status"] == "none"


def test_finding_package_v2_direct_evidence_club_promoted_ship_block_and_attack_chains(
    tmp_path: Path,
) -> None:
    from appsec_review.reporting.suite import extract_findings_bundle

    run_root = tmp_path / "run-isr-v2"
    (run_root / "data").mkdir(parents=True)
    cid_isr = "claim-" + "1" * 64
    cid_club = "claim-" + "2" * 64

    _make_sealed_job(
        run_root,
        "job_inference_security_review",
        outputs={
            "scores_and_findings/findings/finding-isr.json": {
                "schema": "appsec-review/finding-package/2",
                "finding_package_id": "finding-isr",
                "claim_id": cid_isr,
                "title": "Missing auth check on tokenmint",
                "state": "confirmed",
                "lane": "lead",
                "direct_evidence": ["ev-1", "ev-2", "ev-3", "ev-4"],
                "analyst_assessed_evidence": ["ev-a1", "ev-a2"],
                "ship_block": {
                    "status": "ship_blocking",
                    "reasons": ["technical_severity_high", "claim_confirmed"],
                    "inputs": {"technical_severity": {"rating": "critical", "severity_floor": "high"}},
                },
            },
            "independent_club_verification/promoted/findings/finding-club.json": {
                "schema": "appsec-review/finding-package/2",
                "finding_package_id": "finding-club",
                "claim_id": cid_club,
                "title": "Club promoted privilege escalation",
                "state": "supported",
                "lane": "club",
                "direct_evidence": ["ev-c1", "ev-c2", "ev-c3"],
                "analyst_assessed_evidence": ["ev-ca1"],
                "ship_block": {
                    "status": "needs_verification",
                    "reasons": ["distinct_verifier_pending"],
                    "inputs": {"technical_severity": {"rating": "high", "severity_floor": "high"}},
                },
            },
            "attack_chains/chain-alpha.json": {
                "chain_id": "chain-alpha",
                "status": "confirmed",
                "composed_severity": "critical",
                "objective": "Token mint to admin command execution",
                "component_claim_ids": [cid_isr, cid_club],
                "steps": [
                    {"claim_id": cid_isr, "role": "initial_access", "summary": "Mint forged token"},
                    {"claim_id": cid_club, "role": "privilege_escalation", "summary": "Invoke admin endpoint"},
                ],
            },
        },
    )

    bundle = extract_findings_bundle(run_root)
    by_claim = {f["claim_id"]: f for f in bundle["findings"]}

    assert bundle["summary"]["attack_chains_count"] == 1
    assert by_claim[cid_isr]["direct_evidence_count"] == 4
    assert by_claim[cid_isr]["analyst_evidence_count"] == 2
    assert by_claim[cid_isr]["ship_block_status"] == "ship_blocking"
    assert "technical_severity_high" in by_claim[cid_isr]["ship_block_reasons"]
    assert len(by_claim[cid_isr]["attack_chains"]) == 1

    assert by_claim[cid_club]["direct_evidence_count"] == 3
    assert by_claim[cid_club]["analyst_evidence_count"] == 1
    assert by_claim[cid_club]["ship_block_status"] == "needs_verification"
    assert len(by_claim[cid_club]["attack_chains"]) == 1


def test_judge_verdict_mapping_isr_cells_validation_receipts_and_byte_accurate_unified_diff(
    tmp_path: Path,
) -> None:
    from appsec_review.reporting.suite import extract_findings_bundle, render_developer_workbench_html

    run_root = tmp_path / "run-judge-diff"
    (run_root / "data").mkdir(parents=True)
    cid_1 = "claim-" + "3" * 64
    cid_2 = "claim-" + "4" * 64

    src_lines = [f"// header_line_{i} ? utf8 marker ?" for i in range(1, 21)]
    src_lines.extend([
        "int copy_data(char* dst, const char* src, int n) {",
        "    if (!dst || !src) return -1;",
        "    memcpy(dst, src, n);",
        "    dst[n] = 0;",
        "    return 0;",
        "}",
    ])
    full_src = "\n".join(src_lines) + "\n"
    raw_src_bytes = full_src.encode("utf-8")
    target_old = "    memcpy(dst, src, n);\n    dst[n] = 0;"
    target_new = "    if (n < 0 || n >= 64) return -1;\n    memcpy(dst, src, static_cast<size_t>(n));\n    dst[n] = 0;"
    b_start = raw_src_bytes.index(target_old.encode("utf-8"))
    b_end = b_start + len(target_old.encode("utf-8"))

    isr_cur = _make_sealed_job(
        run_root,
        "job_inference_security_review",
        outputs={
            "scores_and_findings/findings/finding-1.json": {
                "schema": "appsec-review/finding-package/2",
                "finding_package_id": "finding-1",
                "claim_id": cid_1,
                "title": "Signed length overflow in copy_data",
                "state": "confirmed",
                "lane": "lead",
                "judge_verdict": {
                    "verdict": "confirmed",
                    "disagrees_with_state": True,
                    "judges": [{"reason": "Signed negative n wraps size_t in memcpy"}],
                },
                "direct_evidence": ["ev-10"],
            },
            "scores_and_findings/findings/finding-2.json": {
                "schema": "appsec-review/finding-package/2",
                "finding_package_id": "finding-2",
                "claim_id": cid_2,
                "title": "Legacy repr verdict check",
                "state": "supported",
                "lane": "hunt",
                "judge_verdict": "{'verdict': 'supported', 'reason': 'Parsed from dict repr'}",
                "direct_evidence": ["ev-11"],
            },
        },
    )
    isr_att = isr_cur.resolve()
    _write_json(
        isr_att / "cells" / "cell-blue-01" / "attempt-1.json",
        {
            "attempt": 1,
            "status": "succeeded",
            "result": {
                "schema": "appsec-review/blue-result/1",
                "claim_id": cid_1,
                "disposition": "narrows",
                "rationale": "Caller may pass negative length when header decode fails.",
            },
        },
    )
    _write_json(
        isr_att / "cells" / "cell-ver-01" / "attempt-1.json",
        {
            "attempt": 1,
            "status": "succeeded",
            "result": {
                "schema": "appsec-review/verifier-result/1",
                "claim_id": cid_1,
                "proposed_disposition": "confirmed",
                "rationale": "Confirmed unchecked signed int n before memcpy.",
            },
        },
    )
    _write_json(
        isr_att / "cells" / "cell-judge-01" / "attempt-1.json",
        {
            "attempt": 1,
            "status": "succeeded",
            "result": {
                "schema": "appsec-review/judge-result/1",
                "claim_id": cid_1,
                "verdict": "confirmed",
                "rationale": "Cell judge concurs.",
            },
        },
    )

    f_ref = {"claim_id": cid_1, "finding_package_id": "finding-1", "sha256": "e" * 64}
    patch_rel = "jobs/job_remediation_planning/default/attempt_0001/out/remediation_proposals/0/patch.json"
    sctx_rel = "jobs/job_remediation_planning/default/attempt_0001/out/remediation_proposals/0/source-context.json"
    _make_sealed_job(
        run_root,
        "job_remediation_planning",
        outputs={
            "remediation_planning_summary/remediation-planning.json": {
                "items": [{"finding": f_ref, "status": "proposal_generated", "reason": "Bound signed n"}]
            },
            "remediation_proposals/0/plan.json": {
                "finding": f_ref,
                "status": "proposal_generated",
                "violated_invariant": "n >= 0 && n < 64",
                "corrected_invariant": "Explicit bounds check on n",
                "patch": {"path": patch_rel, "sha256": "f" * 64},
                "provenance": {"source_context": {"path": sctx_rel, "sha256": "1" * 64}},
            },
            "remediation_proposals/0/patch.json": {
                "files": [
                    {
                        "path": "src/copy.cpp",
                        "edits": [{"start": b_start, "end": b_end, "old": target_old, "new": target_new}],
                    }
                ]
            },
            "remediation_proposals/0/source-context.json": {
                "files": [{"path": "src/copy.cpp", "text": full_src}]
            },
        },
    )
    _make_sealed_job(
        run_root,
        "job_remediation_validation",
        outputs={
            "remediation_validation_summary/remediation-validations.json": {
                "items": [{"finding": f_ref, "status": "build_checked", "reason": "Syntax compile passed"}]
            },
            "remediation_validation_receipts/0/validation.json": {
                "finding": f_ref,
                "status": "build_checked",
                "reason": "Syntax compile passed",
            },
            "remediation_validation_receipts/0/build-comparison.json": {
                "status": "passed",
                "reason": "baseline and patched syntax-only compile checks passed",
                "baseline": {"exit_code": 0, "timed_out": False},
                "patched": {"exit_code": 0, "timed_out": False},
                "tool": {"compiler": "/usr/bin/clang++"},
            },
            "remediation_validation_receipts/0/static-checks.json": {
                "patched": "passed",
                "checks": ["utf8_source", "guard_text_patterns"],
                "static_patch_validation": {
                    "validation_tier": "static_checked",
                    "guard_pattern_detected": True,
                    "function_names_preserved": True,
                    "lexical_checks_passed": True,
                },
            },
        },
    )

    bundle = extract_findings_bundle(run_root)
    by_claim = {f["claim_id"]: f for f in bundle["findings"]}

    f1 = by_claim[cid_1]
    assert f1["judge_verdict"] == "confirmed"
    assert f1["judge_disagrees"] is True
    assert "Signed negative n wraps size_t in memcpy" in f1["judge_rationale"]
    assert f1["blue_stance"] == "narrows"
    assert "negative length" in f1["blue_rationale"]
    assert f1["verifier_stance"] == "confirmed"
    assert "unchecked signed int n" in f1["verifier_rationale"]

    f2 = by_claim[cid_2]
    assert f2["judge_verdict"] == "supported"
    assert "{'" not in f2["judge_verdict"]

    bc = f1["build_comparison"]
    assert bc["reason"] == "baseline and patched syntax-only compile checks passed"
    assert bc["baseline"]["exit_code"] == 0
    assert bc["patched"]["exit_code"] == 0
    assert bc["tool"]["compiler"] == "/usr/bin/clang++"
    assert f1["static_checks"]["guard_pattern_detected"] is True

    hunks = f1["diff"]["files"][0]["hunks"]
    assert len(hunks) == 1
    hdr = hunks[0]["diff_lines"][0]
    m = re.match(r"^@@ -(\d+),(\d+) \+(\d+),(\d+) @@", hdr)
    assert m is not None, f"unexpected hunk header: {hdr}"
    assert int(m.group(1)) == 20  # 3 context lines before line 23 (23 - 3 = 20)

    wb_html = render_developer_workbench_html(bundle)
    assert "[object Object]" not in wb_html
    assert "{'" not in wb_html


def test_multi_dispatch_wall_semantic_jobs_snapshot_preflight_exclusion_and_stale_tracker_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from appsec_review.reporting.suite import extract_multi_run_bundle
    from appsec_review.reporting.suite._common import discover_peer_runs
    from appsec_review.reporting.suite import _run_extractor as rx

    runs_dir = tmp_path / "runs"

    # Connectivity-only preflight run -> must be excluded from peer discovery
    preflight = runs_dir / "2026-12-19-0001"
    (preflight / "data").mkdir(parents=True)
    _make_sealed_job(preflight, "job_model_connectivity")

    # Primary multi-dispatch run with unit-* instances and <redacted:68 chars> in gap
    primary = runs_dir / "2026-12-19-0002"
    (primary / "data" / "configuration").mkdir(parents=True)
    _write_json(
        primary / "data" / "configuration" / "resolved.json",
        {"run_id": "2026-12-19-0002", "profile": "prod"},
    )

    # Dispatch 1: 10:00 -> 10:05 (300s), semantic job with default + unit-01 + unit-02
    for inst in ("default", "unit-01", "unit-02"):
        att = primary / "jobs" / "job_codeql_analysis" / inst / "attempt_0001"
        att.mkdir(parents=True)
        _write_json(
            att / "status.json",
            {
                "terminal_status": "COMPLETED_WITH_GAPS",
                "started_at": "2026-12-19T10:00:00+00:00",
                "completed_at": "2026-12-19T10:05:00+00:00",
                "duration_seconds": 300.0,
            },
        )
        if inst == "default":
            _write_jsonl(
                att / "gaps.jsonl",
                [{"code": "tool_gap", "message": "Token <redacted:68 chars> failed auth"}],
            )
        (att.parent / "current").symlink_to("attempt_0001")

    # Dispatch 2 after 1h idle gap: 11:05 -> 11:10 (300s)
    att2 = primary / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    att2.mkdir(parents=True)
    _write_json(
        att2 / "status.json",
        {
            "terminal_status": "SUCCEEDED",
            "started_at": "2026-12-19T11:05:00+00:00",
            "completed_at": "2026-12-19T11:10:00+00:00",
            "duration_seconds": 300.0,
        },
    )
    (att2.parent / "current").symlink_to("attempt_0001")

    peers = discover_peer_runs(primary, runs_dir=runs_dir)
    assert [p.name for p in peers] == ["2026-12-19-0002"]

    multi = extract_multi_run_bundle(primary, runs_dir=runs_dir)
    sec1 = multi["extracted_data"]["section_1_run_over_run_summary"][0]
    assert sec1["wall_clock_duration_s"] == 4200.0
    assert sec1["active_dispatch_wall_s"] == 600.0
    assert sec1["inter_dispatch_idle_s"] == 3600.0
    assert sec1["jobs_snapshot"]["total"] == 2
    assert sec1["jobs_snapshot"]["completed"] == 2
    assert sec1["jobs_snapshot"]["instances_total"] == 4
    assert "<redacted:" not in json.dumps(multi)

    # Stale-tracker guard: real-pipeline layout with legacy tracker lacking remediation/poc_detail
    (primary / "jobs" / "job_evidence_collection").mkdir(parents=True)
    _write_json(
        primary / "data" / "telemetry" / "trackers" / "critical-sast-tracker.json",
        {"findings": [{"finding_number": 1, "status": "real_issue"}], "summary": {"total_findings": 1}},
    )
    _write_json(
        primary / "data" / "telemetry" / "trackers" / "hunt-and-blind-vulns-tracker.json",
        {"vulnerabilities": [{"row_number": 1, "status": "real_issue"}], "summary": {"total_rows": 1}},
    )
    _write_json(
        primary / "data" / "telemetry" / "trackers" / "tracker-summary.json",
        {"observed_at": "2026-12-19T10:01:00+00:00"},
    )

    import appsec_review.reporting.live_issue_trackers as lit

    def _fake_render(*_a: Any, **_k: Any) -> dict[str, Any]:
        fresh_sast = {
            "findings": [{"finding_number": 1, "status": "not_an_issue", "remediation": None, "poc_detail": None}],
            "summary": {"total_findings": 1, "not_an_issue": 1, "real_issue": 0, "undetermined": 0},
        }
        return {
            "summary": {"observed_at": "2026-12-19T11:10:00+00:00"},
            "files": {"critical-sast-tracker.json": json.dumps(fresh_sast).encode("utf-8")},
        }

    monkeypatch.setattr(lit, "render_issue_tracker_artifacts", _fake_render)
    loaded_tr, src = rx._load_trackers_ro(primary)
    assert src == "in_memory:render_issue_tracker_artifacts"
    assert loaded_tr["critical_sast"]["summary"]["not_an_issue"] == 1


def test_truth_audit_passes_valid_run_and_fails_on_injected_defects(tmp_path: Path) -> None:
    from appsec_review.reporting.suite import (
        audit_html_text_integrity,
        audit_run_html_truth,
        render_report_suite,
    )

    run_root = tmp_path / "runs" / "2026-12-19-truth"
    (run_root / "data" / "configuration").mkdir(parents=True)
    _write_json(
        run_root / "data" / "configuration" / "resolved.json",
        {"run_id": "2026-12-19-truth", "profile": "test-truth"},
    )
    _write_json(
        run_root / "data" / "telemetry" / "summary.json",
        {
            "run_id": "2026-12-19-truth",
            "model_invocations": [
                {"job_id": "job_inference_security_review", "served_model": "gemini-4-neon", "terminal_status": "SUCCEEDED", "input_tokens": 1200, "output_tokens": 300},
                {"job_id": "job_poc_generation", "served_model": "gemini-4-neon", "terminal_status": "SUCCEEDED", "input_tokens": 800, "output_tokens": 200},
            ],
            "model_tokens": {"input_tokens": 2000, "output_tokens": 500, "cache_tokens": 400},
            "retrieval_queries": {"count": 42},
            "event_counts": {"LLM_RESPONSE_REMEDIATION_STARTED": 1},
        },
    )

    cid = "claim-" + "9" * 64
    f_ref = {"claim_id": cid, "finding_package_id": "finding-999", "sha256": "9" * 64}
    _make_sealed_job(
        run_root,
        "job_inference_security_review",
        outputs={
            "scores_and_findings/findings/finding-999.json": {
                "schema": "appsec-review/finding-package/2",
                "finding_package_id": "finding-999",
                "claim_id": cid,
                "title": "Buffer overread in frame parser",
                "state": "confirmed",
                "lane": "lead",
                "scores": [{"band": "high"}],
                "direct_evidence": ["ev-901", "ev-902"],
            }
        },
    )
    _make_sealed_job(
        run_root,
        "job_poc_generation",
        outputs={
            "poc_generation_summary/poc-generation.json": {
                "candidates": [{"claim_id": cid, "status": "compile_verified"}],
                "omitted_claims": [],
            },
            f"poc_reproducers/candidates/{cid}/poc_frame.cpp": "int main() { return 0; }\n",
            f"poc_reproducers/candidates/{cid}/slim_reproducer.json": {
                "claim_id": cid,
                "one_line_command": "clang++ -fsyntax-only poc_frame.cpp",
            },
        },
    )
    patch_rel = "jobs/job_remediation_planning/default/attempt_0001/out/remediation_proposals/0/patch.json"
    sctx_rel = "jobs/job_remediation_planning/default/attempt_0001/out/remediation_proposals/0/source-context.json"
    _make_sealed_job(
        run_root,
        "job_remediation_planning",
        outputs={
            "remediation_planning_summary/remediation-planning.json": {
                "items": [{"finding": f_ref, "status": "proposal_generated"}]
            },
            "remediation_proposals/0/plan.json": {
                "finding": f_ref,
                "status": "proposal_generated",
                "patch": {"path": patch_rel, "sha256": "1" * 64},
                "provenance": {"source_context": {"path": sctx_rel, "sha256": "2" * 64}},
            },
            "remediation_proposals/0/patch.json": {
                "files": [{"path": "src/frame.cpp", "edits": [{"start": 0, "end": 11, "old": "int x = -1;", "new": "int x = 0;"}]}]
            },
            "remediation_proposals/0/source-context.json": {
                "files": [{"path": "src/frame.cpp", "text": "int x = -1;\nreturn x;\n"}]
            },
        },
    )
    _make_sealed_job(
        run_root,
        "job_remediation_validation",
        outputs={
            "remediation_validation_summary/remediation-validations.json": {
                "items": [{"finding": f_ref, "status": "build_checked"}]
            },
            "remediation_validation_receipts/0/validation.json": {"finding": f_ref, "status": "build_checked"},
            "remediation_validation_receipts/0/build-comparison.json": {"status": "passed", "reason": "compile ok"},
            "remediation_validation_receipts/0/static-checks.json": {"patched": "passed", "checks": ["utf8_source"]},
        },
    )

    suite = render_report_suite(run_root, runs_dir=run_root.parent)
    html_map = {entry["filename"]: entry["html"] for entry in suite["artifacts"].values()}

    clean_report = audit_run_html_truth(run_root, rendered_html_by_name=html_map)
    assert clean_report.passed is True, clean_report.format_summary()
    assert clean_report.failed_checks == []

    # 1. Inject <redacted:12 chars> -> must fail cleanly
    bad_red = dict(html_map)
    bad_red["metrics-telemetry-report.html"] = bad_red["metrics-telemetry-report.html"].replace(
        "</body>", "<p>Token <redacted:12 chars></p></body>"
    )
    rep_red = audit_run_html_truth(run_root, rendered_html_by_name=bad_red)
    assert rep_red.passed is False
    assert any("zero_redacted_placeholders" in c.name for c in rep_red.failed_checks)

    # 2. Inject [object Object] -> must fail cleanly
    bad_obj = dict(html_map)
    bad_obj["developer-remediation-workbench.html"] = bad_obj["developer-remediation-workbench.html"].replace(
        "</body>", "<div>[object Object]</div></body>"
    )
    rep_obj = audit_run_html_truth(run_root, rendered_html_by_name=bad_obj)
    assert rep_obj.passed is False
    assert any("zero_object_object" in c.name for c in rep_obj.failed_checks)

    # 3. Inject missing PoC code in embedded workbench JSON -> must fail cleanly
    bad_poc = dict(html_map)
    bad_poc["developer-remediation-workbench.html"] = re.sub(
        r'"poc_with_code":\s*1', '"poc_with_code":0', bad_poc["developer-remediation-workbench.html"]
    )
    bad_poc["developer-remediation-workbench.html"] = re.sub(
        r'"has_poc_code":\s*true', '"has_poc_code":false', bad_poc["developer-remediation-workbench.html"]
    )
    rep_poc = audit_run_html_truth(run_root, rendered_html_by_name=bad_poc)
    assert rep_poc.passed is False
    assert any("embedded_poc_code_present" in c.name for c in rep_poc.failed_checks)

    # 4. Verify legitimate C++/sanitizer/JS prose passes while real DOM leaks fail
    legit_html = (
        "<!doctype html><html><body>"
        "<p>Handles IEEE-754 NaN via std::isnan(x) under -fsanitize=address,undefined to prevent undefined behavior.</p>"
        "<script>if (typeof window !== 'undefined' && window.x === undefined) {}</script>"
        "</body></html>"
    )
    assert all(c.passed for c in audit_html_text_integrity("sample.html", legit_html))

    leaky_sast_html = (
        "<!doctype html><html><body>"
        '<span class="badge" data-state="unknown">UNK</span>'
        "<p>Observed at 1970-01-01T00:00:00+00:00 owasp-gap:[REDACTED] (CWE-120) (CWE-120)</p>"
        "<p>Tainted call to [printf](1) gives <td>NaN</td> and <span>undefined</span></p>"
        "</body></html>"
    )
    failed_names = {c.name for c in audit_html_text_integrity("critical-sast-tracker.html", leaky_sast_html) if not c.passed}
    assert {
        "critical-sast-tracker.html:zero_dom_nan_leaks",
        "critical-sast-tracker.html:zero_dom_undefined_leaks",
        "critical-sast-tracker.html:zero_unknown_state_badges",
        "critical-sast-tracker.html:zero_epoch_1970_banners",
        "critical-sast-tracker.html:zero_owasp_gap_redacted",
        "critical-sast-tracker.html:zero_unstripped_sarif_links",
        "critical-sast-tracker.html:zero_duplicate_cwe_parens",
    } <= failed_names


def test_lean_verification_full_fixture_and_truth_audit_invariants(tmp_path: Path) -> None:
    from appsec_review.reporting.suite import (
        audit_run_html_truth,
        extract_lean_bundle,
        render_report_suite,
    )

    target_dir = tmp_path / "target-cpp"
    (target_dir / "app" / "src").mkdir(parents=True)
    (target_dir / "src").mkdir(parents=True)
    (target_dir / "formalization").mkdir(parents=True)

    econ_cpp = (
        "// economy.cpp\n"
        "int relay_credits(int amount) {\n"
        "  if (amount < 0) return 0;\n"
        "  return amount;\n"
        "}\n"
    )
    api_cpp = (
        "// api.cpp\n"
        "int parse_timeout(int ms) {\n"
        "  return ms > 0 ? ms : 1000;\n"
        "}\n"
        "int unmodeled_frame_copy(char *dst, const char *src, int len) {\n"
        "  return len;\n"
        "}\n"
    )
    req_cpp = (
        "// request.cpp\n"
        "void log_request(const char *fmt_user) {\n"
        "  // CWE-134 format string sink\n"
        "}\n"
    )
    (target_dir / "app" / "src" / "economy.cpp").write_text(econ_cpp, encoding="utf-8")
    (target_dir / "app" / "src" / "api.cpp").write_text(api_cpp, encoding="utf-8")
    (target_dir / "src" / "request.cpp").write_text(req_cpp, encoding="utf-8")

    econ_sha = hashlib.sha256("".join(econ_cpp.splitlines(keepends=True)[1:5]).encode("utf-8")).hexdigest()
    api_sha = hashlib.sha256("".join(api_cpp.splitlines(keepends=True)[1:4]).encode("utf-8")).hexdigest()
    check_sources = (
        "#!/usr/bin/env bash\n"
        "check() { true; }\n"
        f"check app/src/economy.cpp '2,5p' {econ_sha}\n"
        f"check app/src/api.cpp '2,4p' {api_sha}\n"
    )
    (target_dir / "formalization" / "check-sources.sh").write_text(check_sources, encoding="utf-8")

    run_root = tmp_path / "runs" / "2026-12-21-lean-full"
    (run_root / "data" / "configuration").mkdir(parents=True)
    _write_json(
        run_root / "data" / "configuration" / "resolved.json",
        {
            "run_id": "2026-12-21-lean-full",
            "profile": "copilot-prod-neon-hydrogen",
            "target": {"path": str(target_dir), "commit_sha": "abcdef0123456789"},
            "jobs": {
                "job_lean_formalization": {"settings": {"enabled": True, "memory": "4g", "lean_num_threads": 2}},
                "job_lean_finding_verification": {
                    "settings": {"enabled": True, "models": {"default": {"provider": "copilot-sdk", "model": "gemini-4-neon"}}}
                },
            },
        },
    )
    _write_json(
        run_root / "data" / "telemetry" / "summary.json",
        {
            "run_id": "2026-12-21-lean-full",
            "model_invocations": [
                {
                    "job_id": "job_lean_finding_verification",
                    "role": "lean_obligation_writer",
                    "served_model": "gemini-4-neon",
                    "terminal_status": "SUCCEEDED",
                    "input_tokens": 4200,
                    "output_tokens": 900,
                }
            ],
            "model_tokens": {"input_tokens": 4200, "output_tokens": 900},
            "retrieval_queries": {"count": 7},
        },
    )

    _make_sealed_job(
        run_root,
        "job_lean_formalization",
        terminal_status="SUCCEEDED",
        outputs={
            "lean_formalization_summary/lean-formalization-summary.json": {
                "schema": "appsec-review/lean-formalization-summary/1",
                "run_id": "2026-12-21-lean-full",
                "status": "verified",
                "formalization_present": True,
                "formalization_root": "formalization",
                "lake_package_dir": "formalization/LEAN",
                "toolchain": "leanprover/lean4:v4.37.1",
                "package_name": "photo",
                "roots": ["Services", "Albums", "Flows"],
                "excerpt_checks": {
                    "script_present": True,
                    "total": 2,
                    "matched": 2,
                    "mismatched": 0,
                    "missing_files": 0,
                },
                "build_verified": True,
                "leanchecker_verified": True,
                "axiom_audit": {
                    "checked": True,
                    "passed": True,
                    "forbidden_axioms_found": [],
                    "declarations_audited": 3,
                },
                "negative_controls": [
                    {"path": "formalization/counterexamples/AxisSwap.lean", "passed": True, "forbidden_axioms": []}
                ],
                "cache_published": True,
                "counts": {
                    "modeled_files_count": 2,
                    "excluded_files_count": 1,
                    "unsupported_files_count": 1,
                    "laws_count": 2,
                    "gaps_count": 0,
                },
                "gaps": [],
            },
            "lean_formalization_coverage/lean-formalization-coverage.json": {
                "schema": "appsec-review/lean-formalization-coverage/1",
                "run_id": "2026-12-21-lean-full",
                "status": "available",
                "files": [
                    {
                        "path": "app/src/economy.cpp",
                        "coverage_status": "Partial",
                        "model_fidelity": "whole_value_model",
                        "excerpt_verified": True,
                        "expected_sha256": econ_sha,
                        "observed_sha256": econ_sha,
                        "modeled_line_ranges": [[2, 5]],
                        "laws": ["D"],
                        "lean_modules": ["Services"],
                        "notes": "D: 2-5 relay_credits whole value model.",
                    },
                    {
                        "path": "app/src/api.cpp",
                        "coverage_status": "Partial",
                        "model_fidelity": "projection",
                        "excerpt_verified": True,
                        "expected_sha256": api_sha,
                        "observed_sha256": api_sha,
                        "modeled_line_ranges": [[2, 4]],
                        "laws": ["A"],
                        "lean_modules": ["Albums", "Flows"],
                        "notes": "A and original P1-P3: 2-4 timeout projection; framing omitted.",
                    },
                    {
                        "path": "src/request.cpp",
                        "coverage_status": "Excluded",
                        "model_fidelity": "unmodeled",
                        "excerpt_verified": False,
                        "expected_sha256": None,
                        "observed_sha256": None,
                        "modeled_line_ranges": [],
                        "laws": [],
                        "lean_modules": [],
                        "notes": "HTTP request logger excluded from formalization.",
                    },
                    {
                        "path": "app/src/routes.hpp",
                        "coverage_status": "Unsupported",
                        "model_fidelity": "unmodeled",
                        "excerpt_verified": False,
                        "expected_sha256": None,
                        "observed_sha256": None,
                        "modeled_line_ranges": [],
                        "laws": [],
                        "lean_modules": [],
                        "notes": "Header declarations only.",
                    },
                ],
                "laws": [
                    {"law_id": "A", "lean_modules": ["Albums", "Flows"], "summary": "Timeout & album ordering law"},
                    {"law_id": "D", "lean_modules": ["Services"], "summary": "Non-negative credit relay law"},
                ],
                "whole_value_models": [
                    {"symbols": ["relay_credits"], "lean_modules": ["Services"], "assumptions": "Bounded 32-bit int"}
                ],
                "projections": [
                    {"symbols": ["parse_timeout"], "lean_modules": ["Albums"], "assumptions": "Omits socket framing"}
                ],
            },
            "lean_formalization_tool_io/01_lake_build/receipt.json": {
                "schema": "appsec-review/container-execution/1",
                "tool_id": "tool-lean",
                "image_tag": "appsec-review/tool-lean:4.37.1",
                "image_digest": "sha256:" + "a" * 64,
                "exit_code": 0,
                "started_at": "2026-12-21T10:00:00Z",
                "completed_at": "2026-12-21T10:00:08Z",
                "limits": {"cpus": "2", "memory": "4g", "memory_swap": "4g", "network": "none", "root_filesystem": "read-only", "pids": 256},
            },
            "lean_formalization_tool_io/03_axiom_audit/stdout.txt": (
                "'Services.relayNonNeg' depends on axioms: [propext]\n"
                "'Albums.timeoutPos' does not depend on any axioms\n"
                "'Flows.appendOrder' depends on axioms: [propext, Quot.sound]\n"
            ),
            "lean_formalization_tool_io/04_negative_00_AxisSwap/stdout.txt": (
                "'Photo.swapRejected' depends on axioms: [propext, Classical.choice, Quot.sound]\n"
            ),
        },
    )

    cid_cex = "claim-" + "1" * 64
    cid_ref = "claim-" + "2" * 64
    cid_mod = "claim-" + "3" * 64
    cid_inc = "claim-" + "4" * 64
    cid_unm = "claim-" + "5" * 64

    _make_sealed_job(
        run_root,
        "job_inference_security_review",
        outputs={
            "scores_and_findings/findings/finding-001.json": {
                "schema": "appsec-review/finding-package/2",
                "finding_package_id": "finding-001",
                "claim_id": cid_cex,
                "title": "Negative timeout bypasses clamp (CWE-20)",
                "state": "confirmed",
                "lane": "lead",
                "scores": [{"band": "high"}],
                "locations": [{"path": "app/src/api.cpp", "start_line": 2, "end_line": 4}],
                "direct_evidence": ["ev-1"],
            },
            "scores_and_findings/findings/finding-002.json": {
                "schema": "appsec-review/finding-package/2",
                "finding_package_id": "finding-002",
                "claim_id": cid_ref,
                "title": "Claimed negative credit relay in relay_credits (CWE-190)",
                "state": "supported",
                "lane": "blind",
                "scores": [{"band": "medium"}],
                "locations": [{"path": "app/src/economy.cpp", "start_line": 2, "end_line": 4}],
                "direct_evidence": ["ev-2"],
            },
            "scores_and_findings/findings/finding-003.json": {
                "schema": "appsec-review/finding-package/2",
                "finding_package_id": "finding-003",
                "claim_id": cid_mod,
                "title": "Unmodeled frame copy overflow in api.cpp (CWE-120)",
                "state": "confirmed",
                "origin_source": "independent_club_verification",
                "scores": [{"band": "critical"}],
                "locations": [{"path": "app/src/api.cpp", "start_line": 5, "end_line": 7}],
                "direct_evidence": ["ev-3"],
            },
            "scores_and_findings/findings/finding-004.json": {
                "schema": "appsec-review/finding-package/2",
                "finding_package_id": "finding-004",
                "claim_id": cid_inc,
                "title": "Complex sequence invariant in api.cpp",
                "state": "supported",
                "lane": "blind",
                "scores": [{"band": "medium"}],
                "locations": [{"path": "app/src/api.cpp", "start_line": 3, "end_line": 3}],
                "direct_evidence": ["ev-4"],
            },
            "scores_and_findings/findings/finding-005.json": {
                "schema": "appsec-review/finding-package/2",
                "finding_package_id": "finding-005",
                "claim_id": cid_unm,
                "title": "Format string injection in log_request (CWE-134)",
                "state": "confirmed",
                "origin_source": "independent_club_verification",
                "scores": [{"band": "critical"}],
                "locations": [{"path": "src/request.cpp", "start_line": 2, "end_line": 3}],
                "direct_evidence": ["ev-5"],
            },
        },
    )

    cex_lean_mod = (
        "import Albums\n\n"
        "theorem timeout_zero_counterexample : ∃ ms : Int, ms = 0 ∧ ¬ (ms > 0) := ⟨0, rfl, by omega⟩\n\n"
        "#print axioms timeout_zero_counterexample\n"
    )
    ref_lean_mod = (
        "import Services\n\n"
        "theorem relay_credits_nonneg (amount : Int) : (if amount < 0 then 0 else amount) ≥ 0 := by omega\n\n"
        "#print axioms relay_credits_nonneg\n"
    )
    mod_lean_mod = (
        "import Albums\n\n"
        "theorem parse_timeout_model_safe (ms : Int) : (if ms > 0 then ms else 1000) > 0 := by omega\n\n"
        "#print axioms parse_timeout_model_safe\n"
    )

    lfv_base = "jobs/job_lean_finding_verification/default/attempt_0001/out"
    res1 = {
        "schema": "appsec-review/lean-finding-result/1",
        "run_id": "2026-12-21-lean-full",
        "claim_id": cid_cex,
        "finding_package_id": "finding-001",
        "finding_package_sha256": "1" * 64,
        "verdict": "corroborated_by_counterexample",
        "proof_strength": "COUNTEREXAMPLE_CHECKED",
        "correspondence_status": "SOURCE_CORRESPONDENCE_ASSUMED",
        "obligation_kind": "counterexample_witness",
        "declaration_name": "timeout_zero_counterexample",
        "lean_modules": ["Albums"],
        "affected_files": ["app/src/api.cpp"],
        "kernel_checked": True,
        "leanchecker_verified": True,
        "axioms_used": [],
        "forbidden_axioms": [],
        "witness_ref": {"path": f"{lfv_base}/lean_finding_witnesses/0000_cex.json", "sha256": "a" * 64},
        "summary": "Kernel-checked counterexample witness ms = 0.",
        "gaps": [],
    }
    wit1 = {
        "schema": "appsec-review/lean-counterexample-witness/1",
        "run_id": "2026-12-21-lean-full",
        "claim_id": cid_cex,
        "finding_package_id": "finding-001",
        "finding_package_sha256": "1" * 64,
        "declaration_name": "timeout_zero_counterexample",
        "lean_modules": ["Albums"],
        "lean_source": "theorem timeout_zero_counterexample : ∃ ms : Int, ms = 0 ∧ ¬ (ms > 0) := ⟨0, rfl, by omega⟩",
        "axioms_used": [],
        "witness_bindings": [
            {"parameter": "ms", "lean_value": "0", "concrete_summary": "Zero-millisecond input triggers fallback branch"}
        ],
        "expected_violation": "Violates strict positive caller timeout assumption.",
    }
    res2 = {
        "schema": "appsec-review/lean-finding-result/1",
        "run_id": "2026-12-21-lean-full",
        "claim_id": cid_ref,
        "finding_package_id": "finding-002",
        "finding_package_sha256": "2" * 64,
        "verdict": "refuted_by_proof",
        "proof_strength": "SOURCE_PROPERTY_PROVEN",
        "correspondence_status": "EXCERPT_SHA256_VERIFIED",
        "obligation_kind": "safety_theorem",
        "declaration_name": "relay_credits_nonneg",
        "lean_modules": ["Services"],
        "affected_files": ["app/src/economy.cpp"],
        "kernel_checked": True,
        "leanchecker_verified": True,
        "axioms_used": ["propext"],
        "forbidden_axioms": [],
        "witness_ref": None,
        "summary": "Universal safety theorem over SHA-256-verified whole-value model proves non-negative return.",
        "gaps": [],
    }
    res3 = {
        "schema": "appsec-review/lean-finding-result/1",
        "run_id": "2026-12-21-lean-full",
        "claim_id": cid_mod,
        "finding_package_id": "finding-003",
        "finding_package_sha256": "3" * 64,
        "verdict": "model_proven_correspondence_assumed",
        "proof_strength": "MODEL_PROVEN",
        "correspondence_status": "SOURCE_CORRESPONDENCE_ASSUMED",
        "obligation_kind": "safety_theorem",
        "declaration_name": "parse_timeout_model_safe",
        "lean_modules": ["Albums"],
        "affected_files": ["app/src/api.cpp"],
        "kernel_checked": True,
        "leanchecker_verified": True,
        "axioms_used": [],
        "forbidden_axioms": [],
        "witness_ref": None,
        "summary": "Projection law holds on timeout math, while C++ bug is in unmodeled frame copy lines 5-7.",
        "gaps": [],
    }
    res4 = {
        "schema": "appsec-review/lean-finding-result/1",
        "run_id": "2026-12-21-lean-full",
        "claim_id": cid_inc,
        "finding_package_id": "finding-004",
        "finding_package_sha256": "4" * 64,
        "verdict": "inconclusive",
        "proof_strength": "NONE",
        "correspondence_status": "SOURCE_CORRESPONDENCE_ASSUMED",
        "obligation_kind": "none",
        "declaration_name": None,
        "lean_modules": ["Albums"],
        "affected_files": ["app/src/api.cpp"],
        "kernel_checked": False,
        "leanchecker_verified": False,
        "axioms_used": [],
        "forbidden_axioms": [],
        "witness_ref": None,
        "summary": "Insufficient specification to express sequence invariant without new axioms.",
        "gaps": [],
    }
    res5 = {
        "schema": "appsec-review/lean-finding-result/1",
        "run_id": "2026-12-21-lean-full",
        "claim_id": cid_unm,
        "finding_package_id": "finding-005",
        "finding_package_sha256": "5" * 64,
        "verdict": "unmodeled_scope",
        "proof_strength": "NONE",
        "correspondence_status": "UNMODELED",
        "obligation_kind": "none",
        "declaration_name": None,
        "lean_modules": [],
        "affected_files": ["src/request.cpp"],
        "kernel_checked": False,
        "leanchecker_verified": False,
        "axioms_used": [],
        "forbidden_axioms": [],
        "witness_ref": None,
        "summary": "src/request.cpp is Excluded in coverage.md.",
        "gaps": [],
    }

    _make_sealed_job(
        run_root,
        "job_lean_finding_verification",
        terminal_status="SUCCEEDED",
        outputs={
            "lean_finding_results/0000_cex.json": res1,
            "lean_finding_witnesses/0000_cex.json": wit1,
            "lean_verification_cells/cells/0000_cex/_AppsecFindingCheck.lean": cex_lean_mod,
            "lean_verification_cells/cells/0000_cex/kernel-receipt.json": {
                "schema": "appsec-review/lean-verification-receipt/1",
                "claim_id": cid_cex,
                "lean_check": {"ok": True, "status": "succeeded", "exit_code": 0, "stdout": "'timeout_zero_counterexample' does not depend on any axioms\n", "stderr": ""},
                "leanchecker": {"ok": True, "status": "succeeded", "exit_code": 0, "stdout": "", "stderr": ""},
            },
            "lean_verification_cells/cells/0000_cex/formulation-receipt.json": {
                "schema": "appsec-review/lean-verification-receipt/1",
                "claim_id": cid_cex,
                "status": "succeeded",
                "attempts": 2,
                "remediation_attempts_used": 1,
            },
            "lean_finding_results/0001_ref.json": res2,
            "lean_verification_cells/cells/0001_ref/_AppsecFindingCheck.lean": ref_lean_mod,
            "lean_verification_cells/cells/0001_ref/kernel-receipt.json": {
                "schema": "appsec-review/lean-verification-receipt/1",
                "claim_id": cid_ref,
                "lean_check": {"ok": True, "status": "succeeded", "exit_code": 0, "stdout": "'relay_credits_nonneg' depends on axioms: [propext]\n", "stderr": ""},
                "leanchecker": {"ok": True, "status": "succeeded", "exit_code": 0, "stdout": "", "stderr": ""},
            },
            "lean_finding_results/0002_mod.json": res3,
            "lean_verification_cells/cells/0002_mod/_AppsecFindingCheck.lean": mod_lean_mod,
            "lean_verification_cells/cells/0002_mod/kernel-receipt.json": {
                "schema": "appsec-review/lean-verification-receipt/1",
                "claim_id": cid_mod,
                "lean_check": {"ok": True, "status": "succeeded", "exit_code": 0, "stdout": "'parse_timeout_model_safe' does not depend on any axioms\n", "stderr": ""},
                "leanchecker": {"ok": True, "status": "succeeded", "exit_code": 0, "stdout": "", "stderr": ""},
            },
            "lean_finding_results/0003_inc.json": res4,
            "lean_finding_results/0004_unm.json": res5,
            "lean_finding_verification_summary/lean-finding-verification-summary.json": {
                "schema": "appsec-review/lean-finding-verification-summary/1",
                "run_id": "2026-12-21-lean-full",
                "status": "completed",
                "formalization_status": "verified",
                "upstream_review_handoff": None,
                "upstream_formalization_summary": None,
                "counts": {
                    "total_candidates": 5,
                    "modeled_candidates": 4,
                    "corroborated_count": 1,
                    "refuted_source_proven_count": 1,
                    "model_proven_assumed_count": 1,
                    "unmodeled_count": 1,
                    "inconclusive_count": 1,
                    "witnesses_count": 1,
                    "gaps_count": 0,
                },
                "items": [
                    {
                        "claim_id": cid_cex,
                        "finding_package_id": "finding-001",
                        "finding_package_sha256": "1" * 64,
                        "verdict": "corroborated_by_counterexample",
                        "proof_strength": "COUNTEREXAMPLE_CHECKED",
                        "correspondence_status": "SOURCE_CORRESPONDENCE_ASSUMED",
                        "result_ref": {"path": f"{lfv_base}/lean_finding_results/0000_cex.json", "sha256": "b" * 64},
                        "witness_ref": {"path": f"{lfv_base}/lean_finding_witnesses/0000_cex.json", "sha256": "a" * 64},
                    },
                    {
                        "claim_id": cid_ref,
                        "finding_package_id": "finding-002",
                        "finding_package_sha256": "2" * 64,
                        "verdict": "refuted_by_proof",
                        "proof_strength": "SOURCE_PROPERTY_PROVEN",
                        "correspondence_status": "EXCERPT_SHA256_VERIFIED",
                        "result_ref": {"path": f"{lfv_base}/lean_finding_results/0001_ref.json", "sha256": "c" * 64},
                        "witness_ref": None,
                    },
                    {
                        "claim_id": cid_mod,
                        "finding_package_id": "finding-003",
                        "finding_package_sha256": "3" * 64,
                        "verdict": "model_proven_correspondence_assumed",
                        "proof_strength": "MODEL_PROVEN",
                        "correspondence_status": "SOURCE_CORRESPONDENCE_ASSUMED",
                        "result_ref": {"path": f"{lfv_base}/lean_finding_results/0002_mod.json", "sha256": "d" * 64},
                        "witness_ref": None,
                    },
                    {
                        "claim_id": cid_inc,
                        "finding_package_id": "finding-004",
                        "finding_package_sha256": "4" * 64,
                        "verdict": "inconclusive",
                        "proof_strength": "NONE",
                        "correspondence_status": "SOURCE_CORRESPONDENCE_ASSUMED",
                        "result_ref": {"path": f"{lfv_base}/lean_finding_results/0003_inc.json", "sha256": "e" * 64},
                        "witness_ref": None,
                    },
                    {
                        "claim_id": cid_unm,
                        "finding_package_id": "finding-005",
                        "finding_package_sha256": "5" * 64,
                        "verdict": "unmodeled_scope",
                        "proof_strength": "NONE",
                        "correspondence_status": "UNMODELED",
                        "result_ref": {"path": f"{lfv_base}/lean_finding_results/0004_unm.json", "sha256": "f" * 64},
                        "witness_ref": None,
                    },
                ],
                "gaps": [],
            },
        },
    )

    lean_bundle = extract_lean_bundle(run_root)
    assert lean_bundle["summary"]["excerpts_matched"] == 2
    assert lean_bundle["summary"]["excerpts_total"] == 2
    assert lean_bundle["summary"]["whole_value_files_count"] == 1
    assert lean_bundle["summary"]["projection_files_count"] == 1
    assert {lw["law_id"] for lw in lean_bundle["crossover"]["law_intersections"]} >= {"A", "D", "P1", "P2", "P3"}
    # ROI backlog ranks unmodeled/projection files with confirmed critical findings at the top
    assert lean_bundle["roi_backlog"][0]["path"] in {"app/src/api.cpp", "src/request.cpp"}

    # Verify C++ excerpt line-range awareness: cid_mod (lines 5-7 of api.cpp) is OUTSIDE modeled range [2, 4]!
    mod_item = next(v for v in lean_bundle["vetted_findings"] if v["claim_id"] == cid_mod)
    assert mod_item["cpp_excerpt"]["in_modeled_range"] == "outside"
    assert "unmodeled_frame_copy" in mod_item["cpp_excerpt"]["text"]

    suite = render_report_suite(run_root, runs_dir=run_root.parent)
    assert set(suite["artifacts"]) == {"metrics", "ror", "model", "perf", "dev", "lean"}
    html_map = {entry["filename"]: entry["html"] for entry in suite["artifacts"].values()}
    lean_html = html_map["lean-verification-report.html"]
    _assert_clean_html(lean_html)
    assert "timeout_zero_counterexample" in lean_html
    assert "relay_credits_nonneg" in lean_html
    assert "Zero-millisecond input triggers fallback branch" in lean_html
    assert "AxisSwap.lean" in lean_html

    clean_audit = audit_run_html_truth(run_root, rendered_html_by_name=html_map)
    assert clean_audit.passed is True, clean_audit.format_summary()

    # Tamper 1: Drift excerpt count in KPI -> must fail formalization_counts_match_raw
    bad_ex = dict(html_map)
    bad_ex["lean-verification-report.html"] = lean_html.replace(
        '<div class="kpi-val">2/2</div>', '<div class="kpi-val">1/2</div>', 1
    )
    rep_ex = audit_run_html_truth(run_root, rendered_html_by_name=bad_ex)
    assert rep_ex.passed is False
    assert any("formalization_counts_match_raw" in c.name for c in rep_ex.failed_checks)

    # Tamper 2: Drift corroborated outcome count -> must fail finding_verification_outcomes_match_raw
    bad_ver = dict(html_map)
    bad_ver["lean-verification-report.html"] = re.sub(
        r'"corroborated_count":\s*1', '"corroborated_count":0', lean_html
    )
    rep_ver = audit_run_html_truth(run_root, rendered_html_by_name=bad_ver)
    assert rep_ver.passed is False
    assert any("finding_verification_outcomes_match_raw" in c.name for c in rep_ver.failed_checks)

    # Tamper 3: Empty a rendered .lean module <pre> block -> must fail lean_module_code_blocks_non_empty
    bad_mod = dict(html_map)
    bad_mod["lean-verification-report.html"] = re.sub(
        r'(<pre[^>]*\blean-code-pre\b[^>]*>)[\s\S]*?(</pre>)',
        r"\1<code></code>\2",
        lean_html,
        count=1,
    )
    rep_mod = audit_run_html_truth(run_root, rendered_html_by_name=bad_mod)
    assert rep_mod.passed is False
    assert any("lean_module_code_blocks_non_empty" in c.name for c in rep_mod.failed_checks)


def test_lean_verification_pre_lean_historical_and_midflight_states(tmp_path: Path) -> None:
    from appsec_review.reporting.suite import audit_run_html_truth, write_report_suite

    # (A) Pre-Lean historical run: neither job configured or present -> NOT_APPLICABLE
    runs_dir = tmp_path / "runs"
    hist_run = _build_synthetic_run(runs_dir, "2026-12-19-pre-lean")
    hist_out = tmp_path / "hist-out"
    write_report_suite(hist_run, out_dir=hist_out, runs_dir=runs_dir, only="lean")
    hist_html = (hist_out / "lean-verification-report.html").read_text(encoding="utf-8")
    _assert_clean_html(hist_html)
    assert "NOT_APPLICABLE" in hist_html
    hist_audit = audit_run_html_truth(
        hist_run,
        rendered_html_by_name={"lean-verification-report.html": hist_html},
        compare_runs=(hist_run,),
    )
    assert hist_audit.passed is True, hist_audit.format_summary()

    # (B) Mid-flight run: job_lean_formalization sealed (15/15, 82 theorems), job_lean_finding_verification PENDING
    mid_run = runs_dir / "2026-12-21-midflight"
    (mid_run / "data" / "configuration").mkdir(parents=True)
    _write_json(
        mid_run / "data" / "configuration" / "resolved.json",
        {
            "run_id": "2026-12-21-midflight",
            "profile": "copilot-prod-neon-hydrogen",
            "jobs": {
                "job_lean_formalization": {"settings": {"enabled": True}},
                "job_lean_finding_verification": {"settings": {"enabled": True}},
            },
        },
    )
    _make_sealed_job(
        mid_run,
        "job_lean_formalization",
        terminal_status="SUCCEEDED",
        outputs={
            "lean_formalization_summary/lean-formalization-summary.json": {
                "schema": "appsec-review/lean-formalization-summary/1",
                "run_id": "2026-12-21-midflight",
                "status": "verified",
                "formalization_present": True,
                "formalization_root": "formalization",
                "lake_package_dir": "formalization/LEAN",
                "toolchain": "leanprover/lean4:v4.37.1",
                "package_name": "photo",
                "roots": ["Spec", "Albums"],
                "excerpt_checks": {"script_present": True, "total": 15, "matched": 15, "mismatched": 0, "missing_files": 0},
                "build_verified": True,
                "leanchecker_verified": True,
                "axiom_audit": {"checked": True, "passed": True, "forbidden_axioms_found": [], "declarations_audited": 82},
                "negative_controls": [{"path": "formalization/counterexamples/AxisSwap.lean", "passed": True, "forbidden_axioms": []}],
                "cache_published": True,
                "counts": {"modeled_files_count": 14, "excluded_files_count": 21, "unsupported_files_count": 3, "laws_count": 8, "gaps_count": 0},
                "gaps": [],
            },
            "lean_formalization_coverage/lean-formalization-coverage.json": {
                "schema": "appsec-review/lean-formalization-coverage/1",
                "run_id": "2026-12-21-midflight",
                "status": "available",
                "files": [
                    *[
                        {
                            "path": f"app/src/wvm_{i}.cpp",
                            "coverage_status": "Partial",
                            "model_fidelity": "whole_value_model",
                            "excerpt_verified": True,
                            "expected_sha256": f"{i:064x}",
                            "observed_sha256": f"{i:064x}",
                            "modeled_line_ranges": [[1, 10]],
                            "laws": ["D"],
                            "lean_modules": ["Spec"],
                            "notes": "whole value",
                        }
                        for i in range(1, 4)
                    ],
                    *[
                        {
                            "path": f"app/src/proj_{i}.cpp",
                            "coverage_status": "Partial",
                            "model_fidelity": "projection",
                            "excerpt_verified": True,
                            "expected_sha256": f"{100 + i:064x}",
                            "observed_sha256": f"{100 + i:064x}",
                            "modeled_line_ranges": [[1, 8]],
                            "laws": ["A"],
                            "lean_modules": ["Albums"],
                            "notes": "projection",
                        }
                        for i in range(1, 12)
                    ],
                ],
                "laws": [{"law_id": "A", "lean_modules": ["Albums"], "summary": "Law A"}],
                "whole_value_models": [],
                "projections": [],
            },
        },
    )
    mid_out = tmp_path / "mid-out"
    write_report_suite(mid_run, out_dir=mid_out, only="lean", compare_runs=(mid_run,))
    mid_html = (mid_out / "lean-verification-report.html").read_text(encoding="utf-8")
    _assert_clean_html(mid_html)
    assert ">15/15<" in mid_html
    assert ">82<" in mid_html
    assert "PENDING" in mid_html
    mid_audit = audit_run_html_truth(
        mid_run,
        rendered_html_by_name={"lean-verification-report.html": mid_html},
        compare_runs=(mid_run,),
    )
    assert mid_audit.passed is True, mid_audit.format_summary()


def test_lean_verification_live_run_2026_12_21_0003_read_only(tmp_path: Path) -> None:
    from appsec_review.reporting.suite import audit_run_html_truth, write_report_suite

    live_run = Path("/home/wsollers/projects/appsec-review/runs/2026-12-21-0003")
    if not (live_run / "jobs" / "job_lean_formalization" / "default" / "current").is_dir():
        pytest.skip("host run /home/wsollers/projects/appsec-review/runs/2026-12-21-0003 not present")

    lf_cur = live_run / "jobs" / "job_lean_formalization" / "default" / "current"
    before_lf = _snapshot_tree(lf_cur)

    out_dir = tmp_path / "live-2026-12-21-0003-lean"
    summary = write_report_suite(
        live_run,
        out_dir=out_dir,
        only="lean",
        compare_runs=(live_run,),
    )
    assert _snapshot_tree(lf_cur) == before_lf
    assert summary["selected_keys"] == ["lean"]

    html_path = out_dir / "lean-verification-report.html"
    assert html_path.is_file()
    html = html_path.read_text(encoding="utf-8")
    _assert_clean_html(html)
    assert ">15/15<" in html
    assert ">82<" in html
    assert "AxisSwap.lean" in html
    assert "leanprover/lean4:v4.37.1" in html

    audit = audit_run_html_truth(
        live_run,
        rendered_html_by_name={"lean-verification-report.html": html},
        compare_runs=(live_run,),
    )
    assert audit.passed is True, audit.format_summary()
