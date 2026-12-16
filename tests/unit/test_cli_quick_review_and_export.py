"""Focused unit regressions for ``quick-review``, ``export-github``, and operator profile parity."""
from __future__ import annotations

import ast
import base64
import gzip
import hashlib
import json
from pathlib import Path
import re
import runpy
import shutil
import socket
import sys
from typing import Any

import pytest

from appsec_review import cli
from appsec_review.cli import parse_unified_diff_changed_lines
from appsec_review.config import PROFILE_ENVIRONMENT, PROFILES, load_config
from appsec_review.jobs.artifacts import FINAL_REPORT_PUBLICATIONS, FINAL_REPORT_SARIF
from appsec_review.reporting.sarif_export import export_sarif_bundle
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.signing import policy as signing_policy
from appsec_review.signing.images import DisabledImageVerifier
from appsec_review.storage import atomic_bytes, atomic_json

ROOT = Path(__file__).resolve().parents[2]


def _stage_checkout_config(
    tmp_path: Path,
    *,
    extra_toml: str = "",
    enforce_signing: bool = False,
) -> Path:
    cfg_dir = tmp_path / "checkout"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    raw = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    if enforce_signing:
        raw = raw.replace('image_enforcement = "disabled"', 'image_enforcement = "required"', 1)
    if extra_toml:
        raw = raw.rstrip() + "\n\n" + extra_toml.strip() + "\n"
    cfg_path = cfg_dir / "appsec-review.toml"
    cfg_path.write_text(raw, encoding="utf-8")
    shutil.copytree(ROOT / "profiles", cfg_dir / "profiles", dirs_exist_ok=True)
    return cfg_path


def _publish_attempt_files(
    run_root: Path,
    job_id: str,
    files: dict[str, bytes | str | dict[str, Any]],
    *,
    instance: str = "default",
    attempt_id: str = "attempt_0001",
) -> dict[str, Path]:
    inst_dir = run_root / "jobs" / job_id / instance
    attempt_dir = inst_dir / attempt_id
    attempt_dir.mkdir(parents=True, exist_ok=True)
    written: dict[str, Path] = {}
    for rel_out, payload in files.items():
        dest = attempt_dir / "out" / rel_out
        if isinstance(payload, bytes):
            atomic_bytes(dest, payload)
        elif isinstance(payload, str):
            atomic_bytes(dest, payload.encode("utf-8"))
        else:
            atomic_json(dest, payload)
        written[rel_out] = dest
    write_instance_status(
        attempt_dir,
        run_id=run_root.name,
        job_id=job_id,
        instance=instance,
        attempt_id=attempt_id,
        terminal_status="SUCCEEDED",
        started_at="2026-12-16T01:00:00+00:00",
        completed_at="2026-12-16T01:00:02+00:00",
        duration_ms=2000,
    )
    flip_current_symlink(inst_dir, attempt_id)
    return written


def _seed_published_report_and_funnel(run_root: Path, *, profile: str = "copilot-fast-triage") -> None:
    run_root.mkdir(parents=True, exist_ok=True)
    atomic_json(
        run_root / "run.json",
        {
            "run_id": run_root.name,
            "profile": profile,
            "target_git_sha": "a" * 40,
        },
    )
    events_dir = run_root / "data" / "logs"
    events_dir.mkdir(parents=True, exist_ok=True)
    model_event = {
        "sequence": 1,
        "event_id": "ev-1",
        "event_type": "MODEL_CALL_COMPLETED",
        "run_id": run_root.name,
        "job_id": "job_inference_security_review",
        "attempt_id": "attempt_0001",
        "timestamp": "2026-12-16T01:00:01+00:00",
        "details": {
            "model_invocation_id": "inv-1",
            "served_provider": "copilot-sdk",
            "served_model": "gemini-4-carbon",
            "input_tokens": 100_000,
            "output_tokens": 10_000,
            "cache_tokens": 0,
        },
    }
    (events_dir / "pipeline.jsonl").write_text(json.dumps(model_event) + "\n", encoding="utf-8")

    _publish_attempt_files(
        run_root,
        "job_inference_security_review",
        {
            "sast/sast-alert-accounting.json": {
                "eligible_total": 8,
                "excluded_out_of_scope_total": 2,
                "by_scanner": {"semgrep": {"eligible": 8, "admitted": 5}},
                "by_severity": {
                    "medium": {"eligible": 4, "admitted": 2},
                    "low": {"eligible": 2, "admitted": 1},
                },
            },
            "packages/package-manifest.json": {
                "packages": [{"package_id": "pkg-1"}, {"package_id": "pkg-2"}],
                "counts": {"non_lead_observations": 0},
            },
            "handoff/inference-review-handoff.json": {
                "schema": "appsec-review/inference-review-handoff/3",
                "accounting": {
                    "claims_total": 3,
                    "claims_by_state": {"confirmed": 1, "supported": 1, "rejected": 1},
                },
                "partition": {"confirmed": ["claim-1"], "supported": ["claim-2"]},
            },
        },
    )

    sarif_bundle = export_sarif_bundle(
        [
            {
                "finding_package_id": "finding-0001",
                "claim_id": "claim-0001",
                "title": "SQL injection in lookup_user",
                "description": "Unsanitized user input interpolated into SQL query.",
                "severity": "high",
                "cwe_ids": ["CWE-89"],
                "path": "src/auth.py",
                "start_line": 12,
                "end_line": 12,
            }
        ],
        run_id=run_root.name,
    )
    final_report = {
        "schema": "appsec-review/final-report/4",
        "run_id": run_root.name,
        "provenance": {"configuration_profile": {"name": profile}},
        "summary": {"package_counts": {"total": 2, "confirmed": 1, "supported": 1}},
        "findings": [
            {
                "finding_package_id": "finding-0001",
                "claim_id": "claim-0001",
                "title": "SQL injection in lookup_user",
                "state": "confirmed",
                "severity": "high",
                "cwe_ids": ["CWE-89"],
                "path": "src/auth.py",
                "start_line": 12,
                "end_line": 12,
            }
        ],
    }
    _publish_attempt_files(
        run_root,
        FINAL_REPORT_PUBLICATIONS.job,
        {
            f"{FINAL_REPORT_PUBLICATIONS.name}/final-report.json": final_report,
            f"{FINAL_REPORT_PUBLICATIONS.name}/final-report.md": "# Final Security Report\n",
            f"{FINAL_REPORT_PUBLICATIONS.name}/final-report.html": "<html><body>Report</body></html>\n",
            f"{FINAL_REPORT_SARIF.name}/findings.sarif": sarif_bundle.sarif_bytes,
        },
    )


def test_quick_review_defaults_to_copilot_fast_triage_and_outputs_report_sarif_and_funnel(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv(PROFILE_ENVIRONMENT, raising=False)
    monkeypatch.setattr(socket, "gethostname", lambda: "wsollers1.local")
    cfg_path = _stage_checkout_config(tmp_path)
    target = tmp_path / "target_repo"
    target.mkdir()
    (target / "app.py").write_text("print('hi')\n", encoding="utf-8")

    captured: dict[str, Any] = {}

    class FakeGraphRunner:
        def __init__(self, config, jobs, *, dependencies=None, max_workers=4):
            captured["config"] = config
            captured["job_ids"] = tuple(j.job_id for j in jobs)
            captured["dependencies"] = dependencies
            captured["init_max_workers"] = max_workers

        def run(self, *, target_root=None, source_fingerprint="none", run_id=None, max_workers=None, **_kw):
            captured["target_root"] = target_root
            captured["source_fingerprint"] = source_fingerprint
            captured["run_id"] = run_id
            captured["run_max_workers"] = max_workers
            allocated_id = run_id or "2026-12-16-0001"
            run_root = captured["config"].runtime.runs_dir / allocated_id
            _seed_published_report_and_funnel(run_root, profile=captured["config"].profile)
            return {
                "run_id": allocated_id,
                "status": "SUCCEEDED",
                "decisions": [],
                "jobs": {},
            }

    monkeypatch.setattr(cli, "GraphRunner", FakeGraphRunner)

    rc = cli.main(["--config", str(cfg_path), "quick-review", str(target), "--max-workers", "6"])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)

    assert payload["profile"] == "copilot-fast-triage"
    assert captured["config"].profile == "copilot-fast-triage"
    assert captured["init_max_workers"] == 6
    assert captured["run_max_workers"] == 6
    assert payload["max_workers"] == 6
    assert payload["run_id"] == "2026-12-16-0001"
    assert payload["status"] == "SUCCEEDED"
    assert "job_independent_review_club" not in captured["job_ids"]
    assert captured["dependencies"] is not None
    assert "binary_prestage" not in payload

    outputs = payload["outputs"]
    assert outputs["final_report_html"] is not None and Path(outputs["final_report_html"]).is_file()
    assert outputs["final_report_markdown"] is not None and Path(outputs["final_report_markdown"]).is_file()
    assert outputs["final_report_json"] is not None and Path(outputs["final_report_json"]).is_file()
    assert outputs["findings_sarif"] is not None and Path(outputs["findings_sarif"]).is_file()

    funnel_summary = payload["funnel_summary"]
    stages = funnel_summary["stages"]
    assert len(stages) == 10
    assert stages["raw_sast_observations"] == 10
    assert stages["in_scope_leads"] == 8
    assert stages["triaged_admitted"] == 5
    assert stages["review_packages"] == 2
    assert stages["analyzed_claims"] == 3
    assert stages["verified_claims"] == 2
    assert stages["confirmed_findings"] == 1
    assert funnel_summary["estimated_usd_cost"] == pytest.approx(0.175)
    assert funnel_summary["cost_per_confirmed_finding"] == pytest.approx(0.175)
    assert funnel_summary["truncation_and_exclusions"]["skipped_medium_leads"] == 2


def test_quick_review_profile_precedence_and_zero_ceremony_signing_and_pin_overrides(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv(PROFILE_ENVIRONMENT, raising=False)
    cfg_path = _stage_checkout_config(tmp_path, enforce_signing=True)
    target = tmp_path / "repo"
    target.mkdir()
    (target / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")

    observed: list[dict[str, Any]] = []

    class InspectingGraphRunner:
        def __init__(self, config, jobs, *, dependencies=None, max_workers=4):
            verifier = signing_policy.default_image_verifier()
            observed.append({
                "profile": config.profile,
                "image_enforced": config.signing.image_enforced,
                "verifier_is_disabled": isinstance(verifier, DisabledImageVerifier),
                "job_ids": tuple(j.job_id for j in jobs),
                "max_workers": max_workers,
                "resolved_signing": json.loads(config.resolved_json)["signing"]["image_enforcement"],
                "dependencies": dependencies,
                "runs_dir": config.runtime.runs_dir,
            })

        def run(self, *, run_id=None, **_kw):
            rid = run_id or f"2026-12-16-{len(observed):04d}"
            (observed[-1]["runs_dir"] / rid).mkdir(parents=True, exist_ok=True)
            return {"run_id": rid, "status": "SUCCEEDED", "decisions": [], "jobs": {}}

    monkeypatch.setattr(cli, "GraphRunner", InspectingGraphRunner)
    prior_override = signing_policy._override

    # 1. Subcommand --profile + --skip-image-pin-check overrides required signing to disabled
    assert cli.main([
        "--config", str(cfg_path),
        "quick-review", str(target),
        "--profile", "fast-triage",
        "--skip-image-pin-check",
    ]) == 0
    out_1 = json.loads(capsys.readouterr().out)
    assert observed[-1]["profile"] == "fast-triage"
    assert observed[-1]["image_enforced"] is False
    assert observed[-1]["resolved_signing"] == "disabled"
    assert observed[-1]["verifier_is_disabled"] is True
    assert "job_image_pin_verification" not in observed[-1]["job_ids"]
    assert "job_target_acquisition" in observed[-1]["job_ids"]
    assert out_1["outputs"] == {
        "final_report_html": None,
        "final_report_markdown": None,
        "final_report_json": None,
        "findings_sarif": None,
    }

    # Global verifier state is cleanly restored after quick-review finishes
    assert signing_policy._override is prior_override

    # 2. Root --profile + --skip-preflight-gates + --enforce-signing
    assert cli.main([
        "--config", str(cfg_path),
        "--profile", "dev",
        "quick-review", str(target),
        "--skip-preflight-gates",
        "--enforce-signing",
    ]) == 0
    capsys.readouterr()
    assert observed[-1]["profile"] == "dev"
    assert observed[-1]["image_enforced"] is True
    assert observed[-1]["resolved_signing"] == "required"
    assert observed[-1]["verifier_is_disabled"] is False
    assert signing_policy._override is prior_override
    assert "job_image_pin_verification" not in observed[-1]["job_ids"]
    assert "job_target_acquisition" not in observed[-1]["job_ids"]


def test_quick_review_resumes_recorded_profile_and_compiler_target_in_place(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv(PROFILE_ENVIRONMENT, raising=False)
    cfg_path = _stage_checkout_config(tmp_path)
    loaded_dev = load_config(cfg_path)
    target = tmp_path / "resume_target"
    target.mkdir()
    (target / "main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")

    run_id = "2026-12-16-0077"
    manifest_dir = loaded_dev.runtime.runs_dir / run_id / "data" / "configuration"
    manifest_dir.mkdir(parents=True, exist_ok=True)
    atomic_json(
        manifest_dir / "manifest.json",
        {
            "schema": "appsec-review/run-configuration/3",
            "selection": {
                "profile": "fast-triage",
                "compiler_target": "msvc",
                "overlay": None,
            },
        },
    )

    seen_Invocation: dict[str, Any] = {}

    class ResumeCheckingGraphRunner:
        def __init__(self, config, jobs, *, dependencies=None, max_workers=4):
            seen_Invocation["profile"] = config.profile
            seen_Invocation["compiler_target"] = config.compiler_target.value
            seen_Invocation["max_workers"] = max_workers

        def run(self, *, run_id=None, **_kw):
            seen_Invocation["run_id"] = run_id
            return {"run_id": run_id, "status": "SUCCEEDED", "decisions": [], "jobs": {}}

    monkeypatch.setattr(cli, "GraphRunner", ResumeCheckingGraphRunner)

    assert cli.main(["--config", str(cfg_path), "quick-review", str(target), "--run-id", run_id]) == 0
    resumed_out = json.loads(capsys.readouterr().out)
    assert seen_Invocation == {
        "profile": "fast-triage",
        "compiler_target": "msvc",
        "max_workers": 4,
        "run_id": run_id,
    }
    assert resumed_out["profile"] == "fast-triage"
    assert resumed_out["run_id"] == run_id


def test_quick_review_decompile_binaries_hook_and_unverified_binary_hint(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv(PROFILE_ENVIRONMENT, raising=False)
    target = tmp_path / "native_target"
    target.mkdir()
    elf_file = target / "lib" / "libvendor.so"
    elf_file.parent.mkdir()
    elf_bytes = b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * 57
    elf_file.write_bytes(elf_bytes)
    elf_sha = hashlib.sha256(elf_bytes).hexdigest()

    extra_toml = f"""
[[binary_decompilation.binaries]]
id = "vendor-so"
path = "{elf_file.as_posix()}"
sha256 = "{elf_sha}"
authorization = "unit-test"
required = false
"""
    cfg_path = _stage_checkout_config(tmp_path, extra_toml=extra_toml)

    call_order: list[str] = []
    prestage_calls: list[dict[str, Any]] = []

    def fake_prestage(config, target_root, *, force=False, auto_discover=False, authorization=None, **_kw):
        call_order.append("prestage")
        prestage_calls.append({
            "target_root": target_root,
            "force": force,
            "auto_discover": auto_discover,
            "authorization": authorization,
        })
        return {
            "schema": "appsec-review/binary-decompilation-prestage/1",
            "status": "SUCCEEDED",
            "decompiled": [{"binary_id": "vendor-so", "binary_sha256": elf_sha}],
            "verified": [],
            "discovered_unconfigured": [],
            "gaps": [],
        }

    class OrderRecordingGraphRunner:
        def __init__(self, config, jobs, **_kw):
            self.config = config

        def run(self, *, run_id=None, **_kw):
            call_order.append("graph_run")
            rid = run_id or "2026-12-16-0009"
            (self.config.runtime.runs_dir / rid).mkdir(parents=True, exist_ok=True)
            return {"run_id": rid, "status": "SUCCEEDED", "decisions": [], "jobs": {}}

    monkeypatch.setattr(cli, "prestage_binaries_for_target", fake_prestage)
    monkeypatch.setattr(cli, "GraphRunner", OrderRecordingGraphRunner)

    # With --decompile-binaries --force-decompile: runs prestage before GraphRunner
    assert cli.main([
        "--config", str(cfg_path),
        "quick-review", str(target),
        "--decompile-binaries",
        "--force-decompile",
    ]) == 0
    with_decompile = json.loads(capsys.readouterr().out)
    assert call_order == ["prestage", "graph_run"]
    assert prestage_calls == [{
        "target_root": target.resolve(),
        "force": True,
        "auto_discover": True,
        "authorization": "cli:quick-review",
    }]
    assert with_decompile["binary_prestage"]["status"] == "SUCCEEDED"
    assert with_decompile["binary_prestage"]["decompiled"][0]["binary_id"] == "vendor-so"

    # Without --decompile-binaries: checks existing publications and emits hint when unverified
    call_order.clear()
    assert cli.main(["--config", str(cfg_path), "quick-review", str(target), "--run-id", "2026-12-16-0010"]) == 0
    without_decompile = json.loads(capsys.readouterr().out)
    assert call_order == ["graph_run"]
    assert "binary_prestage" not in without_decompile
    assert len(without_decompile["binary_publications"]["unverified"]) == 1
    assert without_decompile["binary_publications"]["unverified"][0]["binary_id"] == "vendor-so"
    assert "--decompile-binaries" in without_decompile["binary_publications"]["hint"]


def test_quick_review_rejects_invalid_target_and_flag_combinations(tmp_path: Path) -> None:
    cfg_path = _stage_checkout_config(tmp_path)
    missing = tmp_path / "does_not_exist"
    regular_file = tmp_path / "not_a_dir.txt"
    regular_file.write_text("x", encoding="utf-8")
    valid_dir = tmp_path / "valid_target"
    valid_dir.mkdir()

    for bad_argv in (
        ["--config", str(cfg_path), "quick-review", str(missing)],
        ["--config", str(cfg_path), "quick-review", str(regular_file)],
        ["--config", str(cfg_path), "quick-review", str(valid_dir), "--max-workers", "0"],
        ["--config", str(cfg_path), "quick-review", str(valid_dir), "--force-decompile"],
        ["--config", str(cfg_path), "--profile", "dev", "quick-review", str(valid_dir), "--profile", "prod"],
    ):
        with pytest.raises(SystemExit) as exc:
            cli.main(bad_argv)
        assert exc.value.code == 2


def test_unified_diff_parser_extracts_exact_added_hunk_lines() -> None:
    diff_text = (
        "diff --git a/src/auth.py b/src/auth.py\n"
        "index 1111111..2222222 100644\n"
        "--- a/src/auth.py\n"
        "+++ b/src/auth.py\t2026-12-16 03:00:00 +0000\n"
        "@@ -10,4 +10,5 @@ def lookup_user(db, name):\n"
        "     prefix = 'SELECT * FROM users'\n"
        "-    sql = prefix + name\n"
        "+    sql = f\"{prefix} WHERE name = '{name}'\"\n"
        "+    ++counter\n"
        "     return db.execute(sql)\n"
        "     # trailing context\n"
        "diff --git a/src/removed.py b/src/removed.py\n"
        "deleted file mode 100644\n"
        "--- a/src/removed.py\n"
        "+++ /dev/null\n"
        "@@ -1,2 +0,0 @@\n"
        "-old_a\n"
        "-old_b\n"
        "diff --git a/src/added.py b/src/added.py\n"
        "new file mode 100644\n"
        "--- /dev/null\n"
        "+++ b/src/added.py\n"
        "@@ -0,0 +1,2 @@\n"
        "+line_one = 1\n"
        "+line_two = 2\n"
    )
    parsed = parse_unified_diff_changed_lines(diff_text)
    assert parsed == {
        "src/auth.py": {11, 12},
        "src/added.py": {1, 2},
    }


def test_export_github_cli_writes_bundle_and_filters_inline_comments_by_diff_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.delenv(PROFILE_ENVIRONMENT, raising=False)
    cfg_path = _stage_checkout_config(tmp_path)
    loaded = load_config(cfg_path)
    run_id = "2026-12-16-0042"
    run_root = loaded.runtime.runs_dir / run_id
    run_root.mkdir(parents=True, exist_ok=True)

    auth_py = (
        "def lookup_user(cursor, user_id: str):\n"
        "    query = f\"SELECT * FROM users WHERE id = '{user_id}'\"\n"
        "    cursor.execute(query)\n"
        "    return cursor.fetchone()\n"
    )
    auth_bytes = auth_py.encode("utf-8")
    auth_sha = hashlib.sha256(auth_bytes).hexdigest()
    old_snip = "    query = f\"SELECT * FROM users WHERE id = '{user_id}'\"\n    cursor.execute(query)\n"
    new_snip = "    cursor.execute(\"SELECT * FROM users WHERE id = %s\", (user_id,))\n"
    edit_start = auth_bytes.index(old_snip.encode("utf-8"))
    edit_end = edit_start + len(old_snip.encode("utf-8"))

    _publish_attempt_files(
        run_root,
        "job_remediation_planning",
        {
            "remediation_proposals/finding-0001/source-context.json": {
                "finding": {"finding_package_id": "finding-0001", "claim_id": "claim-0001"},
                "files": [{"path": "src/auth.py", "sha256": auth_sha, "text": auth_py}],
            },
            "remediation_proposals/finding-0001/patch.json": {
                "schema": "appsec-review/remediation-exact-patch/1",
                "files": [
                    {
                        "path": "src/auth.py",
                        "before_sha256": auth_sha,
                        "absence_proof": False,
                        "edits": [{"start": edit_start, "end": edit_end, "old": old_snip, "new": new_snip}],
                    }
                ],
            },
        },
    )

    sarif_bundle = export_sarif_bundle(
        [
            {
                "finding_package_id": "finding-0001",
                "claim_id": "claim-0001",
                "title": "SQL injection in lookup_user",
                "description": "String-formatted SQL query.",
                "severity": "critical",
                "cwe_ids": ["CWE-89"],
                "path": "src/auth.py",
                "start_line": 2,
                "end_line": 3,
            },
            {
                "finding_package_id": "finding-0002",
                "claim_id": "claim-0002",
                "title": "Hardcoded token in legacy helper",
                "description": "Static bearer secret in source.",
                "severity": "high",
                "cwe_ids": ["CWE-798"],
                "path": "src/legacy.py",
                "start_line": 40,
                "end_line": 40,
            },
        ],
        run_id=run_id,
    )
    _publish_attempt_files(
        run_root,
        FINAL_REPORT_PUBLICATIONS.job,
        {
            f"{FINAL_REPORT_PUBLICATIONS.name}/final-report.json": {
                "schema": "appsec-review/final-report/4",
                "run_id": run_id,
                "executive_posture": {"release_readiness": "DO_NOT_SHIP"},
                "findings": [
                    {
                        "finding_package_id": "finding-0001",
                        "claim_id": "claim-0001",
                        "title": "SQL injection in lookup_user",
                        "state": "confirmed",
                        "severity": "critical",
                        "cwe_ids": ["CWE-89"],
                        "path": "src/auth.py",
                        "start_line": 2,
                        "end_line": 3,
                        "ship_block": {"status": "ship_blocking", "technical_severity": "critical"},
                    },
                    {
                        "finding_package_id": "finding-0002",
                        "claim_id": "claim-0002",
                        "title": "Hardcoded token in legacy helper",
                        "state": "confirmed",
                        "severity": "high",
                        "cwe_ids": ["CWE-798"],
                        "path": "src/legacy.py",
                        "start_line": 40,
                        "end_line": 40,
                    },
                ],
            },
            f"{FINAL_REPORT_SARIF.name}/findings.sarif": sarif_bundle.sarif_bytes,
        },
    )

    diff_file = tmp_path / "pr42.diff"
    diff_file.write_text(
        "diff --git a/src/auth.py b/src/auth.py\n"
        "--- a/src/auth.py\n"
        "+++ b/src/auth.py\n"
        "@@ -1,4 +1,4 @@\n"
        " def lookup_user(cursor, user_id: str):\n"
        "-    old_line = 1\n"
        "+    query = f\"SELECT * FROM users WHERE id = '{user_id}'\"\n"
        "+    cursor.execute(query)\n"
        "     return cursor.fetchone()\n",
        encoding="utf-8",
    )
    custom_out = tmp_path / "gh_export_out"
    commit_sha = "0123456789abcdef0123456789abcdef01234567"

    rc = cli.main([
        "--config", str(cfg_path),
        "export-github",
        "--run-id", run_id,
        "--output-dir", str(custom_out),
        "--repo", "acme/payments",
        "--pr-number", "42",
        "--commit-sha", commit_sha,
        "--ref", "refs/pull/42/head",
        "--diff-file", str(diff_file),
    ])
    assert rc == 0
    manifest = json.loads(capsys.readouterr().out)

    assert manifest["schema"] == "appsec-review/github-export-bundle/1"
    assert manifest["run_id"] == run_id
    assert manifest["output_dir"] == str(custom_out.resolve())
    assert manifest["target"] == {
        "repo": "acme/payments",
        "pr_number": 42,
        "commit_sha": commit_sha,
        "ref": "refs/pull/42/head",
        "diff_filtered": True,
    }
    assert manifest["counts"] == {
        "confirmed_findings": 2,
        "inline_comments": 1,
        "off_diff_findings": 1,
        "issues": 2,
        "sarif_results": 2,
        "suggestions_generated": 1,
    }
    assert manifest["gh_commands"]["placeholders"] == []
    assert "repos/acme/payments/pulls/42/reviews" in manifest["gh_pr_review_command"]
    assert "repos/acme/payments/code-scanning/sarifs" in manifest["gh_sarif_upload_command"]
    assert len(manifest["gh_issue_create_commands"]) == 2

    pr_payload = json.loads(Path(manifest["files"]["pr-review-comments.json"]["path"]).read_text(encoding="utf-8"))
    assert pr_payload["commit_id"] == commit_sha
    assert len(pr_payload["comments"]) == 1
    assert pr_payload["comments"][0]["path"] == "src/auth.py"
    assert pr_payload["comments"][0]["start_line"] == 2
    assert pr_payload["comments"][0]["line"] == 3
    assert "```suggestion" in pr_payload["comments"][0]["body"]
    assert "Hardcoded token in legacy helper" in pr_payload["body"]

    issues_json = json.loads(Path(manifest["files"]["issues.json"]["path"]).read_text(encoding="utf-8"))
    assert len(issues_json) == 2
    assert Path(manifest["files"]["issues.md"]["path"]).is_file()

    sarif_upload = json.loads(Path(manifest["files"]["sarif-upload.json"]["path"]).read_text(encoding="utf-8"))
    assert sarif_upload["commit_sha"] == commit_sha
    assert sarif_upload["ref"] == "refs/pull/42/head"
    decoded_sarif = json.loads(gzip.decompress(base64.b64decode(sarif_upload["sarif"])).decode("utf-8"))
    assert decoded_sarif["version"] == "2.1.0"


def test_operator_profiles_align_across_loader_host_ops_and_powershell_scripts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    host_path = ROOT / "deploy" / "dagster" / "bin" / "host.py"
    host_ns = runpy.run_path(str(host_path))
    assert tuple(host_ns["RUNTIME_PROFILES"]) == PROFILES
    assert set(host_ns["COPILOT_PROFILES"]) == {p for p in PROFILES if p.startswith("copilot-")}
    assert "fast-triage" in host_ns["RUNTIME_PROFILES"]
    assert "fast-triage" not in host_ns["COPILOT_PROFILES"]
    assert "copilot-fast-triage" in host_ns["RUNTIME_PROFILES"]
    assert "copilot-fast-triage" in host_ns["COPILOT_PROFILES"]
    assert host_ns["provider_overlay"]("wsl", "copilot-fast-triage") == "compose.copilot.yaml"
    assert host_ns["provider_overlay"]("wsl", "fast-triage") == "compose.claude.yaml"

    tree = ast.parse(host_path.read_text(encoding="utf-8"))
    literal_runtime = next(
        ast.literal_eval(node.value)
        for node in tree.body
        if isinstance(node, ast.Assign)
        and any(isinstance(t, ast.Name) and t.id == "RUNTIME_PROFILES" for t in node.targets)
    )
    assert tuple(literal_runtime) == PROFILES

    bin_dir = str((ROOT / "deploy" / "dagster" / "bin").resolve())
    monkeypatch.syspath_prepend(bin_dir)
    sys.modules.pop("ops", None)
    sys.modules.pop("host", None)
    import ops  # type: ignore[import-not-found]

    assert tuple(ops.PROFILES) == PROFILES
    assert {"fast-triage", "copilot-fast-triage"} <= set(ops.FAST_TRIAGE_PROFILES)
    assert "45m/50M-token fast-triage" in ops.profile_notice("fast-triage")
    assert "Gemini 4 Carbon" in ops.profile_notice("copilot-fast-triage")

    for ps_name in ("stack-start.ps1", "stack-restart.ps1", "stack-rebuild.ps1", "review-start.ps1"):
        ps_bytes = (ROOT / "scripts" / ps_name).read_bytes()
        assert b"\r\n" not in ps_bytes, f"{ps_name} must retain LF line endings"
        match = re.search(r"\[ValidateSet\(([^)]*)\)\]\[string\]\$Profile", ps_bytes.decode("utf-8"))
        assert match is not None, f"missing Profile ValidateSet in {ps_name}"
        assert re.findall(r"'([^']+)'", match.group(1)) == list(PROFILES)
