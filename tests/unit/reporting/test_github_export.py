"""Focused unit tests for ``appsec_review.reporting.github_export``."""
from __future__ import annotations

import base64
import gzip
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.reporting.github_export import (
    COMMIT_SHA_PLACEHOLDER,
    ISSUES_JSON_FILENAME,
    ISSUES_MARKDOWN_FILENAME,
    MANIFEST_FILENAME,
    PR_NUMBER_PLACEHOLDER,
    PR_REVIEW_COMMENTS_FILENAME,
    REF_PLACEHOLDER,
    REPO_PLACEHOLDER,
    SARIF_FILENAME,
    SARIF_UPLOAD_FILENAME,
    SCHEMA,
    export_github_bundle,
)
from appsec_review.reporting.sarif_export import export_sarif_bundle
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.storage import atomic_bytes, atomic_json


def _publish_instance_attempt(
    run_root: Path,
    job_id: str,
    files: dict[str, bytes | dict[str, Any]],
    *,
    instance: str = "default",
    attempt_id: str = "attempt_0001",
) -> dict[str, dict[str, str]]:
    inst_dir = run_root / "jobs" / job_id / instance
    attempt_dir = inst_dir / attempt_id
    attempt_dir.mkdir(parents=True, exist_ok=True)
    refs: dict[str, dict[str, str]] = {}
    for rel_out, content in files.items():
        dest = attempt_dir / "out" / rel_out
        if isinstance(content, bytes):
            raw = content
            atomic_bytes(dest, raw)
        else:
            atomic_json(dest, content)
            raw = dest.read_bytes()
        canonical_rel = f"jobs/{job_id}/{instance}/current/out/{rel_out}"
        refs[rel_out] = {
            "path": canonical_rel,
            "sha256": hashlib.sha256(raw).hexdigest(),
        }
    write_instance_status(
        attempt_dir,
        run_id=run_root.name,
        job_id=job_id,
        instance=instance,
        attempt_id=attempt_id,
        terminal_status="SUCCEEDED",
        started_at="2026-12-16T00:00:00+00:00",
        completed_at="2026-12-16T00:00:01+00:00",
        duration_ms=1000,
    )
    flip_current_symlink(inst_dir, attempt_id)
    return refs


def _build_realistic_run(tmp_path: Path) -> tuple[Path, bytes, dict[str, str]]:
    run_id = "2026-12-16-0001"
    run_root = tmp_path / "runs" / run_id
    run_root.mkdir(parents=True)

    f1_pkg_id = "finding-" + "1" * 64
    f1_claim_id = "claim-" + "a" * 64
    f1_sha = "b" * 64

    f2_pkg_id = "finding-" + "2" * 64
    f2_claim_id = "claim-" + "c" * 64
    f2_sha = "d" * 64

    f3_pkg_id = "finding-" + "3" * 64
    f3_claim_id = "claim-" + "e" * 64
    f3_sha = "f" * 64

    frame_c_text = (
        "#include <string.h>\n"
        "#include <stddef.h>\n"
        "\n"
        "int decode_frame(char *dst, size_t dst_cap, const char *src, size_t user_len) {\n"
        "    if (!dst || !src) {\n"
        "        return -1;\n"
        "    }\n"
        "    memcpy(dst, src, user_len);\n"
        "    dst[user_len] = '\\0';\n"
        "    return 0;\n"
        "}\n"
    )
    frame_c_bytes = frame_c_text.encode("utf-8")
    frame_c_sha = hashlib.sha256(frame_c_bytes).hexdigest()
    f1_old = "    memcpy(dst, src, user_len);\n    dst[user_len] = '\\0';\n"
    f1_new = (
        "    if (user_len >= dst_cap) {\n"
        "        return -1;\n"
        "    }\n"
        "    memcpy(dst, src, user_len);\n"
        "    dst[user_len] = '\\0';\n"
    )
    f1_start = frame_c_bytes.index(f1_old.encode("utf-8"))
    f1_end = f1_start + len(f1_old.encode("utf-8"))

    orders_py_text = (
        "def fetch_order(cursor, order_id: str):\n"
        "    query = f\"SELECT * FROM orders WHERE id = '{order_id}'\"\n"
        "    cursor.execute(query)\n"
        "    return cursor.fetchone()\n"
    )
    orders_py_bytes = orders_py_text.encode("utf-8")
    orders_py_sha = hashlib.sha256(orders_py_bytes).hexdigest()
    f2_old = "    query = f\"SELECT * FROM orders WHERE id = '{order_id}'\"\n    cursor.execute(query)\n"
    f2_new = "    cursor.execute(\"SELECT * FROM orders WHERE id = %s\", (order_id,))\n"
    f2_start = orders_py_bytes.index(f2_old.encode("utf-8"))
    f2_end = f2_start + len(f2_old.encode("utf-8"))

    f1_cmd = "clang -fsanitize=address,undefined -fno-omit-frame-pointer -g -O1 -I. repro_standalone.c src/parser/frame.c -o repro_standalone && ./repro_standalone"
    f2_cmd = "PYTHONPATH=. python3 repro_standalone.py"

    # 1. PoC reproducers (slim_reproducer.json + sandbox-execution.json)
    _publish_instance_attempt(
        run_root,
        "job_poc_generation",
        {
            f"poc_reproducers/{f1_claim_id}/slim_reproducer.json": {
                "schema": "appsec-review/poc-slim-reproducer/1",
                "claim_id": f1_claim_id,
                "language": "c",
                "file_name": "repro_standalone.c",
                "entrypoint": "test_frame_overflow",
                "control_entrypoint": "control_frame_valid",
                "one_line_command": f1_cmd,
            },
            f"poc_reproducers/{f1_claim_id}/sandbox-execution.json": {
                "schema": "appsec-review/poc-sandbox-execution/1",
                "claim_id": f1_claim_id,
                "status": "reproduced",
                "crash_reproduced": True,
                "negative_control_passed": True,
            },
            f"poc_reproducers/{f2_claim_id}/slim_reproducer.json": {
                "schema": "appsec-review/poc-slim-reproducer/1",
                "claim_id": f2_claim_id,
                "language": "python",
                "file_name": "repro_standalone.py",
                "entrypoint": "test_sqli_order",
                "control_entrypoint": "control_safe_order",
                "one_line_command": f2_cmd,
            },
        },
    )

    # 2. Remediation planning proposals (exact UTF-8 patches + source-context)
    f1_patch = {
        "schema": "appsec-review/remediation-exact-patch/1",
        "files": [
            {
                "path": "src/parser/frame.c",
                "before_sha256": frame_c_sha,
                "absence_proof": False,
                "edits": [
                    {
                        "start": f1_start,
                        "end": f1_end,
                        "old": f1_old,
                        "new": f1_new,
                    }
                ],
            }
        ],
    }
    f2_patch = {
        "schema": "appsec-review/remediation-exact-patch/1",
        "files": [
            {
                "path": "src/db/orders.py",
                "before_sha256": orders_py_sha,
                "absence_proof": False,
                "edits": [
                    {
                        "start": f2_start,
                        "end": f2_end,
                        "old": f2_old,
                        "new": f2_new,
                    }
                ],
            }
        ],
    }

    plan_refs = _publish_instance_attempt(
        run_root,
        "job_remediation_planning",
        {
            "remediation_proposals/0/patch.json": f1_patch,
            "remediation_proposals/0/source-context.json": {
                "finding": {"claim_id": f1_claim_id, "finding_package_id": f1_pkg_id, "sha256": f1_sha},
                "files": [{"path": "src/parser/frame.c", "sha256": frame_c_sha, "text": frame_c_text}],
            },
            "remediation_proposals/1/patch.json": f2_patch,
            "remediation_proposals/1/source-context.json": {
                "finding": {"claim_id": f2_claim_id, "finding_package_id": f2_pkg_id, "sha256": f2_sha},
                "files": [{"path": "src/db/orders.py", "sha256": orders_py_sha, "text": orders_py_text}],
            },
        },
    )
    # Add plan.json referencing patch + source-context
    plan_refs = _publish_instance_attempt(
        run_root,
        "job_remediation_planning",
        {
            "remediation_proposals/0/patch.json": f1_patch,
            "remediation_proposals/0/source-context.json": {
                "finding": {"claim_id": f1_claim_id, "finding_package_id": f1_pkg_id, "sha256": f1_sha},
                "files": [{"path": "src/parser/frame.c", "sha256": frame_c_sha, "text": frame_c_text}],
            },
            "remediation_proposals/0/plan.json": {
                "schema": "appsec-review/remediation-plan/1",
                "run_id": run_id,
                "finding": {"claim_id": f1_claim_id, "finding_package_id": f1_pkg_id, "sha256": f1_sha},
                "status": "proposal_generated",
                "reason": "Enforce bounds check against dst_cap before memcpy and NUL terminator.",
                "violated_invariant": "user_len is copied into dst without checking user_len < dst_cap.",
                "corrected_invariant": "user_len < dst_cap is enforced prior to memcpy and dst[user_len] write.",
                "validation_checks": ["Verify oversized frame returns -1 without heap/stack corruption."],
                "patch": plan_refs["remediation_proposals/0/patch.json"],
                "provenance": {"source_context": plan_refs["remediation_proposals/0/source-context.json"]},
            },
            "remediation_proposals/1/patch.json": f2_patch,
            "remediation_proposals/1/source-context.json": {
                "finding": {"claim_id": f2_claim_id, "finding_package_id": f2_pkg_id, "sha256": f2_sha},
                "files": [{"path": "src/db/orders.py", "sha256": orders_py_sha, "text": orders_py_text}],
            },
            "remediation_proposals/1/plan.json": {
                "schema": "appsec-review/remediation-plan/1",
                "run_id": run_id,
                "finding": {"claim_id": f2_claim_id, "finding_package_id": f2_pkg_id, "sha256": f2_sha},
                "status": "proposal_generated",
                "reason": "Replace f-string SQL interpolation with parameterized query.",
                "violated_invariant": "Untrusted order_id is interpolated directly into SQL string.",
                "corrected_invariant": "order_id is bound as a query parameter.",
                "validation_checks": ["Verify quote characters in order_id do not alter SQL AST."],
                "patch": plan_refs["remediation_proposals/1/patch.json"],
                "provenance": {"source_context": plan_refs["remediation_proposals/1/source-context.json"]},
            },
        },
        attempt_id="attempt_0002",
    )

    # 3. Remediation validation + sandbox-repro-validation.json
    val_refs = _publish_instance_attempt(
        run_root,
        "job_remediation_validation",
        {
            "remediation_validation_receipts/0/sandbox-repro-validation.json": {
                "schema": "appsec-review/remediation-sandbox-repro-validation/1",
                "run_id": run_id,
                "finding": {"claim_id": f1_claim_id, "finding_package_id": f1_pkg_id, "sha256": f1_sha},
                "status": "verified",
                "patch_stops_repro": True,
                "pre_patch_crash_reproduced": True,
                "reason": "Patched binary exited 0 under ASan; unpatched crashed.",
            },
        },
    )
    val_refs = _publish_instance_attempt(
        run_root,
        "job_remediation_validation",
        {
            "remediation_validation_receipts/0/sandbox-repro-validation.json": {
                "schema": "appsec-review/remediation-sandbox-repro-validation/1",
                "run_id": run_id,
                "finding": {"claim_id": f1_claim_id, "finding_package_id": f1_pkg_id, "sha256": f1_sha},
                "status": "verified",
                "patch_stops_repro": True,
                "pre_patch_crash_reproduced": True,
                "reason": "Patched binary exited 0 under ASan; unpatched crashed.",
            },
            "remediation_validation_receipts/0/validation.json": {
                "schema": "appsec-review/remediation-validation/1",
                "run_id": run_id,
                "finding": {"claim_id": f1_claim_id, "finding_package_id": f1_pkg_id, "sha256": f1_sha},
                "plan": plan_refs["remediation_proposals/0/plan.json"],
                "patch": plan_refs["remediation_proposals/0/patch.json"],
                "status": "build_checked",
                "reason": "Pinned native syntax and isolated sandbox PoC re-verification passed; patch_stops_repro=true",
                "checks": {
                    "regression_compile": {
                        "status": "passed",
                        "artifact": val_refs["remediation_validation_receipts/0/sandbox-repro-validation.json"],
                    }
                },
            },
            "remediation_validation_receipts/1/validation.json": {
                "schema": "appsec-review/remediation-validation/1",
                "run_id": run_id,
                "finding": {"claim_id": f2_claim_id, "finding_package_id": f2_pkg_id, "sha256": f2_sha},
                "plan": plan_refs["remediation_proposals/1/plan.json"],
                "patch": plan_refs["remediation_proposals/1/patch.json"],
                "status": "static_checked",
                "reason": "Python AST and semantic checks passed.",
                "checks": {},
            },
        },
        attempt_id="attempt_0002",
    )

    # 4. Dossiers
    dossier_refs = _publish_instance_attempt(
        run_root,
        "job_dossier_publication",
        {
            "dossier_publications/d1.json": {
                "schema": "appsec-review/finding-dossier/1",
                "dossier_id": "dossier-" + "1" * 64,
                "run_id": run_id,
                "kind": "confirmed_finding",
                "visibility": "protected_developer",
                "finding": {"claim_id": f1_claim_id, "finding_package_id": f1_pkg_id, "sha256": f1_sha},
                "title": "Out-of-bounds write in decode_frame",
                "state": "confirmed",
                "statement": "Unchecked user_len in decode_frame allows heap/buffer overwrite past dst_cap.",
                "weakness_cwe": "CWE-787",
                "security_predicate": "missing_or_ineffective_guard",
                "classification_badge": {
                    "severity": "critical",
                    "weakness_cwe": "CWE-787",
                    "owasp_2025": "A02:2025",
                    "radar_domain_id": "memory_native_safety",
                    "radar_domain_label": "Memory & Native Safety",
                    "ship_block_status": "ship_blocking",
                },
                "sources": [{"path": "src/parser/frame.c", "start_line": 8, "end_line": 9}],
            },
            "dossier_publications/d2.json": {
                "schema": "appsec-review/finding-dossier/1",
                "dossier_id": "dossier-" + "2" * 64,
                "run_id": run_id,
                "kind": "confirmed_finding",
                "visibility": "protected_developer",
                "finding": {"claim_id": f2_claim_id, "finding_package_id": f2_pkg_id, "sha256": f2_sha},
                "title": "SQL injection in fetch_order",
                "state": "confirmed",
                "statement": "Unsanitized order_id is formatted into raw SQL query.",
                "weakness_cwe": "CWE-89",
                "security_predicate": "attacker_input_control",
                "classification_badge": {
                    "severity": "high",
                    "weakness_cwe": "CWE-89",
                    "owasp_2025": "A05:2025",
                    "radar_domain_id": "injection_command_query",
                    "radar_domain_label": "Injection",
                    "ship_block_status": "ship_blocking",
                },
                "sources": [{"path": "src/db/orders.py", "start_line": 2, "end_line": 3}],
            },
            "dossier_publications/d3.json": {
                "schema": "appsec-review/finding-dossier/1",
                "dossier_id": "dossier-" + "3" * 64,
                "run_id": run_id,
                "kind": "confirmed_finding",
                "visibility": "protected_developer",
                "finding": {"claim_id": f3_claim_id, "finding_package_id": f3_pkg_id, "sha256": f3_sha},
                "title": "Path traversal in legacy archive extractor",
                "state": "confirmed",
                "statement": "Archive entry names containing '..' are joined without canonical root containment.",
                "weakness_cwe": "CWE-22",
                "security_predicate": "missing_or_ineffective_guard",
                "classification_badge": {
                    "severity": "medium",
                    "weakness_cwe": "CWE-22",
                    "owasp_2025": "A01:2025",
                    "radar_domain_id": "authz_access_control",
                    "radar_domain_label": "Authorization & Access Control",
                    "ship_block_status": "not_ship_blocking",
                },
                "sources": [{"path": "src/legacy/archive.py", "start_line": 42, "end_line": 42}],
            },
        },
    )

    # 5. SARIF + final-report.json
    sarif_bundle = export_sarif_bundle(
        [
            {
                "finding_package_id": f1_pkg_id,
                "claim_id": f1_claim_id,
                "title": "Out-of-bounds write in decode_frame",
                "severity": "critical",
                "cwe": "CWE-787",
                "path": "src/parser/frame.c",
                "start_line": 8,
                "end_line": 9,
            },
            {
                "finding_package_id": f2_pkg_id,
                "claim_id": f2_claim_id,
                "title": "SQL injection in fetch_order",
                "severity": "high",
                "cwe": "CWE-89",
                "path": "src/db/orders.py",
                "start_line": 2,
                "end_line": 3,
            },
            {
                "finding_package_id": f3_pkg_id,
                "claim_id": f3_claim_id,
                "title": "Path traversal in legacy archive extractor",
                "severity": "medium",
                "cwe": "CWE-22",
                "path": "src/legacy/archive.py",
                "start_line": 42,
                "end_line": 42,
            },
        ],
        run_id=run_id,
    )

    final_report = {
        "schema": "appsec-review/final-report/4",
        "run_id": run_id,
        "status": {
            "review": "COMPLETE",
            "review_incomplete": False,
            "publication": "PUBLISHABLE",
            "review_complete": True,
        },
        "executive_posture": {"release_readiness": "BLOCK_RELEASE"},
        "findings": [
            {
                "finding_package_id": f1_pkg_id,
                "claim_id": f1_claim_id,
                "sha256": f1_sha,
                "path": f"jobs/job_inference_security_review/default/current/out/scores_and_findings/{f1_pkg_id}.json",
                "state": "confirmed",
                "title": "Out-of-bounds write in decode_frame",
                "ship_block": {
                    "policy": "ship-block-policy/1",
                    "status": "ship_blocking",
                    "technical_severity": "critical",
                    "reasons": ["confirmed_critical_severity"],
                },
            },
            {
                "finding_package_id": f2_pkg_id,
                "claim_id": f2_claim_id,
                "sha256": f2_sha,
                "path": f"jobs/job_inference_security_review/default/current/out/scores_and_findings/{f2_pkg_id}.json",
                "state": "confirmed",
                "title": "SQL injection in fetch_order",
                "ship_block": {
                    "policy": "ship-block-policy/1",
                    "status": "ship_blocking",
                    "technical_severity": "high",
                    "reasons": ["confirmed_high_severity"],
                },
            },
            {
                "finding_package_id": f3_pkg_id,
                "claim_id": f3_claim_id,
                "sha256": f3_sha,
                "path": f"jobs/job_inference_security_review/default/current/out/scores_and_findings/{f3_pkg_id}.json",
                "state": "confirmed",
                "title": "Path traversal in legacy archive extractor",
                "ship_block": {
                    "policy": "ship-block-policy/1",
                    "status": "not_ship_blocking",
                    "technical_severity": "medium",
                    "reasons": [],
                },
            },
        ],
        "attack_chains": {
            "status": "available",
            "reason": "1 confirmed chain",
            "items": [
                {
                    "chain_id": "chain-" + "9" * 64,
                    "status": "confirmed",
                    "component_claim_ids": [f1_claim_id, f3_claim_id],
                }
            ],
        },
        "poc_outcomes": {
            "status": "available",
            "reason": "PoC outcomes",
            "items": [
                {"claim_id": f1_claim_id, "finding_package_id": f1_pkg_id, "status": "compile_verified"},
                {"claim_id": f2_claim_id, "finding_package_id": f2_pkg_id, "status": "compile_verified"},
            ],
        },
        "remediation_planning": {
            "status": "available",
            "reason": "Remediation plans",
            "items": [
                {
                    "finding": {"claim_id": f1_claim_id, "finding_package_id": f1_pkg_id, "sha256": f1_sha},
                    "status": "proposal_generated",
                    "plan": plan_refs["remediation_proposals/0/plan.json"],
                },
                {
                    "finding": {"claim_id": f2_claim_id, "finding_package_id": f2_pkg_id, "sha256": f2_sha},
                    "status": "proposal_generated",
                    "plan": plan_refs["remediation_proposals/1/plan.json"],
                },
            ],
        },
        "remediation_validation": {
            "status": "available",
            "reason": "Remediation validations",
            "items": [
                {
                    "finding": {"claim_id": f1_claim_id, "finding_package_id": f1_pkg_id, "sha256": f1_sha},
                    "status": "build_checked",
                    "validation": val_refs["remediation_validation_receipts/0/validation.json"],
                },
                {
                    "finding": {"claim_id": f2_claim_id, "finding_package_id": f2_pkg_id, "sha256": f2_sha},
                    "status": "static_checked",
                    "validation": val_refs["remediation_validation_receipts/1/validation.json"],
                },
            ],
        },
        "dossiers": {
            "status": "available",
            "reason": "Dossiers",
            "items": [
                {
                    "dossier_id": "dossier-" + "1" * 64,
                    "kind": "confirmed_finding",
                    "finding": {"claim_id": f1_claim_id, "finding_package_id": f1_pkg_id, "sha256": f1_sha},
                    "files": {"json": dossier_refs["dossier_publications/d1.json"]},
                },
                {
                    "dossier_id": "dossier-" + "2" * 64,
                    "kind": "confirmed_finding",
                    "finding": {"claim_id": f2_claim_id, "finding_package_id": f2_pkg_id, "sha256": f2_sha},
                    "files": {"json": dossier_refs["dossier_publications/d2.json"]},
                },
                {
                    "dossier_id": "dossier-" + "3" * 64,
                    "kind": "confirmed_finding",
                    "finding": {"claim_id": f3_claim_id, "finding_package_id": f3_pkg_id, "sha256": f3_sha},
                    "files": {"json": dossier_refs["dossier_publications/d3.json"]},
                },
            ],
        },
    }

    _publish_instance_attempt(
        run_root,
        "job_final_report_publication",
        {
            "final_report_publications/final-report.json": final_report,
            f"final_report_sarif/{SARIF_FILENAME}": sarif_bundle.sarif_bytes,
        },
    )

    return run_root, sarif_bundle.sarif_bytes, {"f1_cmd": f1_cmd, "f2_cmd": f2_cmd}


def test_export_github_bundle_end_to_end_diff_filtering_suggestions_and_sarif_roundtrip(
    tmp_path: Path,
) -> None:
    run_root, expected_sarif_bytes, expected_cmds = _build_realistic_run(tmp_path)
    commit_sha = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"

    # Provide changed_lines covering Finding 1 (src/parser/frame.c:8-9) and Finding 2 (src/db/orders.py:2-3),
    # while leaving Finding 3 (src/legacy/archive.py:42) outside the PR diff.
    manifest = export_github_bundle(
        run_root,
        repo="octo-org/demo-service",
        commit_sha=commit_sha,
        ref="refs/pull/42/head",
        pr_number=42,
        changed_lines={
            "./src/parser/frame.c": [7, 8, 9, 10],
            "src/db/orders.py": {1, 2, 3},
        },
    )

    default_out = run_root / "exports" / "github"
    assert manifest["schema"] == SCHEMA
    assert manifest["run_id"] == "2026-12-16-0001"
    assert Path(manifest["output_dir"]) == default_out
    assert json.loads((default_out / MANIFEST_FILENAME).read_text(encoding="utf-8")) == manifest

    assert manifest["counts"] == {
        "confirmed_findings": 3,
        "inline_comments": 2,
        "off_diff_findings": 1,
        "issues": 3,
        "sarif_results": 3,
        "suggestions_generated": 2,
    }

    # Verify every file in manifest exists and matches its recorded SHA-256 and byte length.
    for filename in (
        PR_REVIEW_COMMENTS_FILENAME,
        ISSUES_JSON_FILENAME,
        ISSUES_MARKDOWN_FILENAME,
        SARIF_UPLOAD_FILENAME,
        SARIF_FILENAME,
    ):
        entry = manifest["files"][filename]
        raw = Path(entry["path"]).read_bytes()
        assert len(raw) == entry["size_bytes"]
        assert hashlib.sha256(raw).hexdigest() == entry["sha256"]

    # 1. Verify pr-review-comments.json
    pr_review = json.loads((default_out / PR_REVIEW_COMMENTS_FILENAME).read_text(encoding="utf-8"))
    assert pr_review["event"] == "COMMENT"
    assert pr_review["commit_id"] == commit_sha
    assert len(pr_review["comments"]) == 2

    # Sorted by path: src/db/orders.py then src/parser/frame.c
    c_orders, c_frame = pr_review["comments"]
    assert c_orders["path"] == "src/db/orders.py"
    assert c_orders["start_line"] == 2
    assert c_orders["start_side"] == "RIGHT"
    assert c_orders["line"] == 3
    assert c_orders["side"] == "RIGHT"
    assert "CWE-89" in c_orders["body"]
    assert expected_cmds["f2_cmd"] in c_orders["body"]
    assert "```suggestion\n    cursor.execute(\"SELECT * FROM orders WHERE id = %s\", (order_id,))\n```" in c_orders["body"]

    assert c_frame["path"] == "src/parser/frame.c"
    assert c_frame["start_line"] == 8
    assert c_frame["start_side"] == "RIGHT"
    assert c_frame["line"] == 9
    assert c_frame["side"] == "RIGHT"
    assert "CRITICAL" in c_frame["body"]
    assert "CWE-787" in c_frame["body"]
    assert "build_checked" in c_frame["body"]
    assert "patch_stops_repro=true" in c_frame["body"]
    assert expected_cmds["f1_cmd"] in c_frame["body"]
    assert (
        "```suggestion\n"
        "    if (user_len >= dst_cap) {\n"
        "        return -1;\n"
        "    }\n"
        "    memcpy(dst, src, user_len);\n"
        "    dst[user_len] = '\\0';\n"
        "```"
    ) in c_frame["body"]

    # Off-diff finding 3 is in review body, never in inline comments.
    assert all(c["path"] != "src/legacy/archive.py" for c in pr_review["comments"])
    assert "### Off-Diff Findings" in pr_review["body"]
    assert "src/legacy/archive.py:42" in pr_review["body"]
    assert "CWE-22" in pr_review["body"]

    # 2. Verify issues.json & issues.md
    issues = json.loads((default_out / ISSUES_JSON_FILENAME).read_text(encoding="utf-8"))
    assert len(issues) == 3
    assert [i["severity"] for i in issues] == ["critical", "high", "medium"]
    crit_issue = issues[0]
    assert crit_issue["cwe_ids"] == ["CWE-787"]
    assert "ship-blocking" in crit_issue["labels"]
    assert expected_cmds["f1_cmd"] in crit_issue["body"]
    assert "@@" in crit_issue["body"]
    assert "+    if (user_len >= dst_cap) {" in crit_issue["body"]
    assert "memory_native_safety" in crit_issue["body"]
    assert "chain-" + "9" * 64 in crit_issue["body"]
    issues_md = (default_out / ISSUES_MARKDOWN_FILENAME).read_text(encoding="utf-8")
    assert crit_issue["title"] in issues_md

    # 3. Verify sarif-upload.json round-trip & deterministic mtime=0 gzip encoding
    sarif_upload = json.loads((default_out / SARIF_UPLOAD_FILENAME).read_text(encoding="utf-8"))
    assert set(sarif_upload.keys()) == {"commit_sha", "ref", "sarif", "tool_name"}
    assert sarif_upload["tool_name"] == "appsec-review"
    assert sarif_upload["commit_sha"] == commit_sha
    assert sarif_upload["ref"] == "refs/pull/42/head"
    gzip_bytes = base64.b64decode(sarif_upload["sarif"])
    assert gzip_bytes[:2] == b"\x1f\x8b"
    assert gzip_bytes[4:8] == b"\x00\x00\x00\x00"  # deterministic mtime=0
    assert gzip.decompress(gzip_bytes) == expected_sarif_bytes
    assert (default_out / SARIF_FILENAME).read_bytes() == expected_sarif_bytes

    # 4. Verify gh CLI commands & deterministic re-export byte identity
    assert "repos/octo-org/demo-service/pulls/42/reviews" in manifest["gh_pr_review_command"]
    assert "repos/octo-org/demo-service/code-scanning/sarifs" in manifest["gh_sarif_upload_command"]
    assert len(manifest["gh_issue_create_commands"]) == 3
    assert manifest["gh_commands"]["placeholders"] == []

    second_out = tmp_path / "second-export"
    second_manifest = export_github_bundle(
        run_root,
        second_out,
        repo="octo-org/demo-service",
        commit_sha=commit_sha,
        ref="refs/pull/42/head",
        pr_number=42,
        changed_lines={
            "src/db/orders.py": [3, 2, 1],
            "src/parser/frame.c": [10, 9, 8, 7],
        },
    )
    for filename in (
        PR_REVIEW_COMMENTS_FILENAME,
        ISSUES_JSON_FILENAME,
        ISSUES_MARKDOWN_FILENAME,
        SARIF_UPLOAD_FILENAME,
        SARIF_FILENAME,
    ):
        assert second_manifest["files"][filename]["sha256"] == manifest["files"][filename]["sha256"]


def test_single_line_suggestion_omits_start_line_and_rejected_patch_omits_suggestion(
    tmp_path: Path,
) -> None:
    run_id = "2026-12-16-0002"
    run_root = tmp_path / "runs" / run_id
    run_root.mkdir(parents=True)

    f_ok_pkg = "finding-" + "4" * 64
    f_ok_claim = "claim-" + "4" * 64
    f_rej_pkg = "finding-" + "5" * 64
    f_rej_claim = "claim-" + "5" * 64
    sha_stub = "0" * 64

    app_py = "import os\n\ndef run_cmd(arg: str) -> None:\n    os.system(arg)\n"
    app_sha = hashlib.sha256(app_py.encode("utf-8")).hexdigest()
    old_line = "    os.system(arg)\n"
    new_line = "    raise RuntimeError('shell execution disabled')\n"
    st = app_py.encode("utf-8").index(old_line.encode("utf-8"))
    en = st + len(old_line.encode("utf-8"))

    patch_doc = {
        "schema": "appsec-review/remediation-exact-patch/1",
        "files": [
            {
                "path": "src/app.py",
                "before_sha256": app_sha,
                "absence_proof": False,
                "edits": [{"start": st, "end": en, "old": old_line, "new": new_line}],
            }
        ],
    }

    _publish_instance_attempt(
        run_root,
        "job_remediation_planning",
        {
            "remediation_proposals/0/patch.json": patch_doc,
            "remediation_proposals/0/source-context.json": {
                "finding": {"claim_id": f_ok_claim, "finding_package_id": f_ok_pkg, "sha256": sha_stub},
                "files": [{"path": "src/app.py", "sha256": app_sha, "text": app_py}],
            },
            "remediation_proposals/1/patch.json": patch_doc,
            "remediation_proposals/1/source-context.json": {
                "finding": {"claim_id": f_rej_claim, "finding_package_id": f_rej_pkg, "sha256": sha_stub},
                "files": [{"path": "src/app.py", "sha256": app_sha, "text": app_py}],
            },
        },
    )

    final_report = {
        "schema": "appsec-review/final-report/4",
        "run_id": run_id,
        "findings": [
            {
                "finding_package_id": f_ok_pkg,
                "claim_id": f_ok_claim,
                "sha256": sha_stub,
                "state": "confirmed",
                "title": "OS command injection",
                "source_path": "src/app.py",
                "start_line": 4,
                "end_line": 4,
                "cwe": "CWE-78",
                "ship_block": {"policy": "ship-block-policy/1", "status": "ship_blocking", "technical_severity": "critical", "reasons": []},
            },
            {
                "finding_package_id": f_rej_pkg,
                "claim_id": f_rej_claim,
                "sha256": sha_stub,
                "state": "confirmed",
                "title": "Rejected patch finding",
                "source_path": "src/app.py",
                "start_line": 4,
                "end_line": 4,
                "cwe": "CWE-78",
                "ship_block": {"policy": "ship-block-policy/1", "status": "not_ship_blocking", "technical_severity": "low", "reasons": []},
            },
        ],
        "remediation_validation": {
            "status": "available",
            "reason": "validations",
            "items": [
                {
                    "finding": {"claim_id": f_ok_claim, "finding_package_id": f_ok_pkg, "sha256": sha_stub},
                    "status": "build_checked",
                    "validation": None,
                },
                {
                    "finding": {"claim_id": f_rej_claim, "finding_package_id": f_rej_pkg, "sha256": sha_stub},
                    "status": "rejected",
                    "validation": None,
                },
            ],
        },
    }
    _publish_instance_attempt(
        run_root,
        "job_final_report_publication",
        {"final_report_publications/final-report.json": final_report},
    )

    out_dir = tmp_path / "custom-export"
    manifest = export_github_bundle(run_root, out_dir)
    assert manifest["counts"]["suggestions_generated"] == 1
    assert set(manifest["gh_commands"]["placeholders"]) == {
        REPO_PLACEHOLDER,
        PR_NUMBER_PLACEHOLDER,
        COMMIT_SHA_PLACEHOLDER,
        REF_PLACEHOLDER,
    }

    pr_review = json.loads((out_dir / PR_REVIEW_COMMENTS_FILENAME).read_text(encoding="utf-8"))
    assert "commit_id" not in pr_review
    assert len(pr_review["comments"]) == 2
    c_ok = next(c for c in pr_review["comments"] if "OS command injection" in c["body"])
    c_rej = next(c for c in pr_review["comments"] if "Rejected patch finding" in c["body"])

    # Single-line comment must NOT set start_line/start_side.
    assert c_ok["line"] == 4
    assert "start_line" not in c_ok
    assert "start_side" not in c_ok
    assert "```suggestion\n    raise RuntimeError('shell execution disabled')\n```" in c_ok["body"]
    # Rejected patch must NOT emit a suggestion block.
    assert "```suggestion" not in c_rej["body"]

    with pytest.raises(ValueError, match="repo"):
        export_github_bundle(run_root, out_dir, repo="not-a-valid-repo")
    with pytest.raises(ValueError, match="pr_number"):
        export_github_bundle(run_root, out_dir, pr_number=True)  # type: ignore[arg-type]


@pytest.mark.parametrize("value", ["%s", "[redacted]", "[REDACTED]", "<redacted:9 chars>"])
def test_a_patch_that_only_the_dossier_has_is_a_suggestion_only_without_a_hidden_part(tmp_path: Path, value: str) -> None:
    run_root = tmp_path / "runs" / "2026-12-30-0001"
    run_root.mkdir(parents=True)
    title = "Hard-coded password (`src/net/login.cpp:42`, `kDefaultPassword`)"
    finding = {"finding_package_id": "finding-" + "6" * 64, "claim_id": "claim-" + "6" * 64, "sha256": "0" * 64}
    old = "    start();\n"
    dossier = {
        "schema": "appsec-review/dossier/1",
        "kind": "confirmed_finding",
        "finding": finding,
        "sources": [{"path": "src/net/login.cpp", "start_line": 42, "end_line": 42, "excerpt": old}],
        "remediation": [{"patch": {
            "schema": "appsec-review/remediation-exact-patch/1",
            "files": [{"path": "src/net/login.cpp", "before_sha256": "a" * 64, "absence_proof": False, "edits": [
                {"start": 0, "end": len(old), "old": old, "new": f'    login(user, "{value}");\n'}]}],
        }}],
        "remediation_guide": {"validation_tier": "build_checked"},
    }
    _publish_instance_attempt(run_root, "job_dossier_publication", {"dossier_publications/0/dossier.json": dossier})
    _publish_instance_attempt(run_root, "job_final_report_publication", {
        "final_report_publications/final-report.json": {
            "schema": "appsec-review/final-report/4",
            "run_id": run_root.name,
            "findings": [{**finding, "state": "confirmed", "title": title, "cwe": "CWE-798",
                          "source_path": "src/net/login.cpp", "start_line": 42, "end_line": 42}],
        },
    })

    manifest = export_github_bundle(run_root, tmp_path / "export")

    [comment] = json.loads((tmp_path / "export" / PR_REVIEW_COMMENTS_FILENAME).read_text(encoding="utf-8"))["comments"]
    usable = value == "%s"
    assert manifest["counts"]["suggestions_generated"] == int(usable)
    assert ("```suggestion" in comment["body"]) is usable
    assert (comment["path"], comment["line"]) == ("src/net/login.cpp", 42)
    assert title in comment["body"] and "CWE-798" in comment["body"]
