from __future__ import annotations

import json
from pathlib import Path

from appsec_review.codeql.runtime import CodeQLImageResolver, RUNNER_ASSET
from appsec_review.jobs import build_recipe_replay as brr
from appsec_review.jobs.job_code_graph_index import scopes as cg_scopes
from appsec_review.storage import platform_file_sha256
from appsec_review.storage.atomic import canonical_json, canonical_json_sha256


def test_build_recipe_replay_accepts_jobs_evidence_prefix(tmp_path: Path) -> None:
    payload = {"ok": True}
    raw = canonical_json(payload)
    sha = canonical_json_sha256(payload)
    rel = "jobs/job_project_build/default/attempt_0001/out/evidence/log.json"
    target = tmp_path / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(raw)
    ref = {"path": rel, "sha256": sha, "size_bytes": len(raw)}

    assert brr._verify_evidence(tmp_path, ref) == target.resolve()
    assert brr._read(tmp_path, ref) == payload


def test_reuse_checkpoint_recognizes_t5275_terminal_status(tmp_path: Path) -> None:
    prev_attempt = tmp_path / "jobs" / "job_code_graph_index" / "default" / "attempt_0001"
    ckpt_dir = prev_attempt / "out" / cg_scopes.CODE_GRAPH_CHECKPOINTS.name
    ckpt_dir.mkdir(parents=True, exist_ok=True)
    (prev_attempt / "status.json").write_text(
        json.dumps({"schema": "appsec-review/instance-status/1", "terminal_status": "SUCCEEDED"}),
        encoding="utf-8",
    )
    ckpt_payload = {
        "schema": cg_scopes.CHECKPOINT_SCHEMA,
        "scope_id": "cpp-root",
        "scope_identity": "abc123",
        "completed_stages": ["ast"],
    }
    (ckpt_dir / cg_scopes._checkpoint_filename("cpp-root")).write_text(
        json.dumps(ckpt_payload),
        encoding="utf-8",
    )
    # _load_valid_checkpoint validates schema/fields; verify attempt_0001 is inspected rather than skipped
    cur_dir = tmp_path / "jobs" / "job_code_graph_index" / "default" / "attempt_0002" / "out" / cg_scopes.CODE_GRAPH_CHECKPOINTS.name
    cur_dir.mkdir(parents=True, exist_ok=True)
    observed: list[Path] = []
    orig_loader = cg_scopes._load_valid_checkpoint
    try:
        cg_scopes._load_valid_checkpoint = lambda rr, p, sid, ident: (observed.append(p) or {"reused_from": str(p)})  # type: ignore[assignment]
        res = cg_scopes.reuse_checkpoint(
            tmp_path, "cpp-root", "abc123", attempt_id="attempt_0002", checkpoints_dir=cur_dir
        )
    finally:
        cg_scopes._load_valid_checkpoint = orig_loader  # type: ignore[assignment]
    assert res is not None
    assert any("attempt_0001" in p.as_posix() for p in observed)


def test_codeql_runner_asset_uses_platform_file_sha256(tmp_path: Path) -> None:
    asset = tmp_path / RUNNER_ASSET
    asset.parent.mkdir(parents=True, exist_ok=True)
    asset.write_bytes(b"#!/usr/bin/env python3\r\nprint('hi')\r\n")
    resolver = object.__new__(CodeQLImageResolver)
    resolver.repository_root = tmp_path
    assert resolver._runner_asset_sha256() == platform_file_sha256(asset)
