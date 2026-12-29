"""Focused <10s unit regressions for opt-in sandbox PoC post-patch re-verification & RV-F01 custody."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config.remediation import RemediationValidationSettings
from appsec_review.container_runtime import build_executor
from appsec_review.jobs.artifacts import POC_GENERATION_SUMMARY, POC_REPRODUCERS
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json
from appsec_review.jobs.completion_contracts import nonexecution_assurance
from appsec_review.jobs.engineering_contracts import POC_GENERATION_SCHEMA
from appsec_review.jobs.job_poc_generation import buildctx
from appsec_review.jobs.job_poc_generation.poc_execution_gate import (
    SANDBOX_EXECUTION_SCHEMA,
    SANDBOX_REPRO_VALIDATION_SCHEMA,
)
from appsec_review.jobs.job_poc_generation.statuses import STATUSES as POC_STATUSES
from appsec_review.jobs.job_remediation_validation import CONSUMES, build_job
from appsec_review.jobs.job_remediation_validation import job as val_job_mod
from appsec_review.runtime import JobContext
from appsec_review.storage import atomic_bytes, atomic_json
from tests import remediation_support as support
from tests.issue_stream_support import publish_vetted
from .test_coverage_edges import _seed_env
from .test_execution_receipts import _first_error


def _seed_poc_instance(
    root: Path,
    review_doc: dict[str, Any],
    *,
    claim_id: str,
    finding_package_id: str,
    finding_sha256: str,
    with_pre_patch_receipt: bool = True,
) -> None:
    """Publish a schema-valid accepted PoC instance under ``jobs/job_poc_generation/default/current/``."""
    hex64 = "1" * 64
    valid_claim = claim_id if claim_id.startswith("claim-") and len(claim_id) == 70 else f"claim-{hex64}"
    att_dir = root / "jobs" / "job_poc_generation" / "default" / "attempt_0001"
    cand_dir = att_dir / "out" / POC_REPRODUCERS.name / "candidates" / valid_claim
    sum_dir = att_dir / "out" / POC_GENERATION_SUMMARY.name

    poc_c_text = (
        "// Generated PoC harness\n"
        "void p(char *s);\n"
        "void poc_trigger_overflow(void) {\n"
        '    char overlong[32] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";\n'
        "    p(overlong);\n"
        "}\n"
        "void poc_safe_control(void) {\n"
        '    char safe[4] = "ok";\n'
        "    p(safe);\n"
        "}\n"
    )
    src_path = cand_dir / "poc_trigger_overflow.c"
    atomic_bytes(src_path, poc_c_text.encode("utf-8"))
    src_ref = artifact_ref(root, src_path)

    compile_payload: dict[str, Any] = {
        "schema": "appsec-review/poc-compile/1",
        "claim_id": valid_claim,
        "status": "compile_verified",
        "reason": "ok",
        "execution_policy": "nothing is linked into an executable and nothing is run",
        "steps": [],
        "objects": {},
        "symbol_check": None,
        "policy": {"schema": "appsec-review/poc-policy/1", "verdict": "passed", "violations": []},
        "gaps": [],
    }
    if with_pre_patch_receipt:
        pre_sbx = {
            "schema": SANDBOX_EXECUTION_SCHEMA,
            "claim_id": valid_claim,
            "status": "reproduced",
            "reason": "AddressSanitizer stack-buffer-overflow on unpatched p()",
            "crash_reproduced": True,
            "negative_control_passed": True,
            "sanitizer_flags": ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"],
            "isolation": {
                "network": "none",
                "cap_drop": ["ALL"],
                "no_new_privileges": True,
                "read_only_rootfs": True,
                "read_only_workspace": True,
                "scratch_tmpfs": "/tmp:rw,noexec,nosuid,size=256m",
                "timeout_seconds": 30,
                "output_bytes": 65536,
                "host_execution": False,
            },
            "link_step": {"step": "link", "exit_code": 0, "timed_out": False},
            "trigger": {"entrypoint": "poc_trigger_overflow", "exit_code": 77, "crashed": True, "sanitizer_detected": True},
            "negative_control": {"entrypoint": "poc_safe_control", "exit_code": 0, "crashed": False, "sanitizer_detected": False},
        }
        sbx_path = cand_dir / "sandbox-execution.json"
        atomic_json(sbx_path, pre_sbx)
        sbx_ref = artifact_ref(root, sbx_path)
        compile_payload["sandbox_execution"] = {**pre_sbx, "receipt": sbx_ref}

    compile_path = cand_dir / "compile.json"
    atomic_json(compile_path, compile_payload)
    readme_path = cand_dir / "README.md"
    atomic_bytes(readme_path, b"# PoC\n")
    prov_path = cand_dir / "provenance.json"
    atomic_json(
        prov_path,
        {
            "schema": "appsec-review/poc-provenance/2",
            "run_id": root.name,
            **nonexecution_assurance(),
            "claim_id": valid_claim,
            "package_id": f"finding_lead-{hex64}",
            "finding_package": {"finding_package_id": finding_package_id, "sha256": finding_sha256},
            "state": "confirmed",
            "judge_verdict": "red_correct",
            "poc_basis_sha256": "5" * 64,
            "brief_sha256": "6" * 64,
            "package_sha256": "7" * 64,
            "source_sha256": src_ref["sha256"],
            "settings_sha256": "8" * 64,
            "status": "compile_verified",
            "model": {"provider": "claude-cli", "model": "claude-haiku-5-5", "reasoning": "high"},
            "upstream": {},
            "source_tree": None,
            "image": {"image_id": None},
            "files": {
                "source": {"name": src_path.name, "sha256": src_ref["sha256"]},
                "compile": {"name": "compile.json"},
                "readme": {"name": "README.md"},
            },
        },
    )

    counts = {st: (1 if st == "compile_verified" else 0) for st in POC_STATUSES}
    poc_summary = {
        "schema": POC_GENERATION_SCHEMA,
        "run_id": root.name,
        "upstream": {
            "review_job_handoff": review_doc["inputs"]["job_handoff"],
            "review_handoff": review_doc["inputs"]["review_handoff"],
            "manifest": {"path": "data/seed/scope-manifest.json", "sha256": "9" * 64},
            "language_build_handoff_sha256": "b" * 64,
        },
        **nonexecution_assurance(),
        "execution_policy": "nothing is linked into an executable and nothing is run",
        "settings_sha256": "8" * 64,
        "counts": {"candidates": 1, "omitted": 0, "by_status": counts},
        "candidates": [
            {
                "claim_id": valid_claim,
                "package_id": f"finding_lead-{hex64}",
                "state": "confirmed",
                **nonexecution_assurance(),
                "judge_verdict": "red_correct",
                "finding_package": {"finding_package_id": finding_package_id, "sha256": finding_sha256},
                "poc_basis_sha256": "5" * 64,
                "status": "compile_verified",
                "reason": "ok",
                "description": "compile_verified: poc_trigger_overflow",
                "functions": {
                    "test_function": "poc_trigger_overflow",
                    "negative_control": "poc_safe_control",
                    "expected_observation": "stack-buffer-overflow",
                },
                "files": {
                    "source": src_ref,
                    "compile": artifact_ref(root, compile_path),
                    "readme": artifact_ref(root, readme_path),
                    "provenance": artifact_ref(root, prov_path),
                },
                "brief": None,
                "writer_receipt": None,
                "gaps": [],
            }
        ],
        "omitted_claims": [],
        "gaps": [],
    }
    atomic_json(sum_dir / "poc-generation.json", poc_summary)
    atomic_json(
        att_dir / "status.json",
        {
            "schema": "appsec-review/instance-status/1",
            "job_id": "job_poc_generation",
            "instance": "default",
            "attempt_id": "attempt_0001",
            "terminal_status": "SUCCEEDED",
        },
    )
    curr = root / "jobs" / "job_poc_generation" / "default" / "current"
    curr.symlink_to("attempt_0001", target_is_directory=True)


def test_consumes_declares_poc_artifacts_and_preserves_default_settings_hash() -> None:
    assert POC_GENERATION_SUMMARY in CONSUMES
    assert POC_REPRODUCERS in CONSUMES
    assert val_job_mod.POC_HARNESSES is POC_REPRODUCERS

    base_map = support.validation_settings()
    s_default = RemediationValidationSettings.from_mapping(base_map)
    s_false = RemediationValidationSettings.from_mapping(
        {**base_map, "execute_in_sandbox": False, "sandbox_timeout_seconds": 60}
    )
    s_true = RemediationValidationSettings.from_mapping(
        {**base_map, "execute_in_sandbox": True, "sandbox_timeout_seconds": 60}
    )
    assert s_default.execute_in_sandbox is False
    assert s_default.settings_sha256() == s_false.settings_sha256()
    assert s_true.settings_sha256() != s_default.settings_sha256()


@pytest.mark.parametrize(
    ("with_pre_receipt", "patched_crashes", "expected_stops", "expected_val_status", "expected_check_status"),
    [
        (True, False, True, "build_checked", "passed"),
        (True, True, False, "rejected", "failed"),
        (False, False, True, "build_checked", "passed"),
        (True, False, None, "build_checked", "unavailable"),
    ],
    ids=["patch-stops-repro", "asan-crash-persists", "baseline-and-patched-replay", "no-room-for-the-third-copy"],
)
def test_opt_in_sandbox_reverification_proves_patch_stops_repro_without_workspace_contamination(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    with_pre_receipt: bool,
    patched_crashes: bool,
    expected_stops: bool | None,
    expected_val_status: str,
    expected_check_status: str,
) -> None:
    # Seed a schema-valid 64-hex claim/finding identity so poc-generation schema validation passes strictly
    env = _seed_env(tmp_path, monkeypatch)
    # Rewrite claim-1 / finding-1 in seeded env with 64-hex schema-valid IDs? Let's check what IDs _seed_env created!
    # Wait: poc-generation.schema.json requires claim-[0-9a-f]{64} and finding-[0-9a-f]{64}!
    # So let's seed _seed_env with schema-valid 64-hex claim_id & finding_package_id!
    del env
    hex1 = "1" * 64
    cid = f"claim-{hex1}"
    fid = f"finding-{hex1}"
    fsha = "2" * 64

    # Build a clean environment using _seed_env and patch its finding IDs before planning runs
    import copy
    import hashlib
    from appsec_review.config.loader import JobConfig, StepConfig, TaskConfig
    from appsec_review.indexing.store import AcceptedHandoff
    from appsec_review.jobs import accepted_review
    from appsec_review.jobs.completion_contracts import REMEDIATION_PLANNING_JOB, REMEDIATION_VALIDATION_JOB
    from appsec_review.jobs.job_remediation_planning import build_job as build_planning_job, job as planning_job
    from appsec_review.jobs.job_remediation_validation import inputs as validation_inputs
    from appsec_review.observability import EventLog

    root = tmp_path / "run-sbx-val"
    ws = root / "data" / "workspace"
    src_file = ws / "native/src/parse.c"
    src_file.parent.mkdir(parents=True, exist_ok=True)
    src_file.write_text("void p(char *s) {\n  char b[8];\n  strcpy(b, s);\n}\n", encoding="utf-8")
    src_sha = hashlib.sha256(src_file.read_bytes()).hexdigest()
    ws_manifest = {"native/src/parse.c": src_sha}
    builds = support.builds_for(root, ws, ws_manifest)

    def _w(rel: str, doc: object) -> dict[str, str]:
        p = root / "data" / "seed" / rel
        atomic_json(p, doc)
        return artifact_ref(root, p)

    proj_ref = _w("projection.json", {"relations": {cid: [{"relation_id": "evrel-1", "entity_id": "entity-1"}]}})
    s_man_ref = _w("scope-manifest.json", {"run_id": root.name})
    scope_ref = _w("scope.json", {"manifest_path": s_man_ref["path"], "manifest_sha256": s_man_ref["sha256"]})
    jh_ref = _w("job-handoff.json", {"outputs": {"scope.accept_manifest": {"artifact": scope_ref}}})
    rh_ref = _w("review-handoff.json", {"run_id": root.name})
    b_ref = _w("bound-item.json", {"ok": True})
    review_doc = {
        "run_id": root.name,
        "partition": {"confirmed": [fid], "supported": []},
        "packages": [
            {
                "claim_id": cid,
                "finding_package_id": fid,
                "sha256": fsha,
                "adjudication_id": "adj-1",
                "state": "confirmed",
                "title": "Buffer copy overflow",
                "direct_evidence": ["evrel-1"],
            }
        ],
        "inputs": {"projection": proj_ref, "job_handoff": jh_ref, "review_handoff": rh_ref},
        "bindings": [b_ref],
    }
    publish_vetted(root, review_doc["packages"])
    monkeypatch.setattr(
        accepted_review, "load_accepted_review", lambda *_a, **_kw: SimpleNamespace(document=copy.deepcopy(review_doc))
    )

    class _Core:
        def find(self, *, identity: str, limit: int = 1) -> dict[str, Any]:
            return {"results": [{"entity_id": identity, "location": {"path": "native/src/parse.c", "file_sha256": src_sha}}]}

    def _mk_ctx(job_id: str, name: str, topo: dict[str, tuple[str, ...]], cfg_dict: dict[str, Any]) -> JobContext:
        step_map = {s: StepConfig(s, 1, {}, {t[0]: TaskConfig(t[0], 1, {})}) for s, t in topo.items()}
        cfg = JobConfig(job_id, name, 1, None, cfg_dict, step_map)
        att = root / "jobs" / job_id / "default" / "attempt_0001"
        att.mkdir(parents=True, exist_ok=True)
        return JobContext(
            run_id=root.name,
            attempt_id="attempt_0001",
            trigger="test",
            repository_root=support.ROOT,
            run_root=root,
            attempt_root=att,
            metadata_root=att,
            orchestration={},
            config=cfg,
            events=EventLog(att / "events.jsonl"),
            produces=val_job_mod.PRODUCES if job_id == REMEDIATION_VALIDATION_JOB else (),
            consumes=val_job_mod.CONSUMES if job_id == REMEDIATION_VALIDATION_JOB else (),
        )

    p_job = build_planning_job(
        infer=support.Writer(),
        builds_factory=lambda _r: builds,
        core_factory=lambda _r, _rev: _Core(),
        repository_root=support.ROOT,
    )
    p_res = p_job.execute(_mk_ctx(planning_job.JOB_ID, "remediation_planning", planning_job.TOPOLOGY, support.planning_settings()))
    assert not p_res["failed_units"], p_res
    p_handoff = {"job_id": REMEDIATION_PLANNING_JOB, "outputs": {"acceptance.publish_handoff": p_res["outputs"]["acceptance.publish_handoff"]}}
    p_href = _w("planning-handoff.json", p_handoff)
    monkeypatch.setattr(
        validation_inputs,
        "accepted_handoff",
        lambda _r, _j: AcceptedHandoff(REMEDIATION_PLANNING_JOB, p_handoff, p_href["sha256"], p_href["path"]),
    )

    _seed_poc_instance(
        root,
        review_doc,
        claim_id=cid,
        finding_package_id=fid,
        finding_sha256=fsha,
        with_pre_patch_receipt=with_pre_receipt,
    )

    unit = builds.locate("native/src/parse.c").unit
    docker_runs: list[tuple[str, ...]] = []

    def scripted_runner(argv: Any, _timeout: int) -> tuple[int, bytes, bytes, bool]:
        cmd = tuple(argv)
        if cmd[:3] == ("docker", "image", "inspect"):
            return 0, unit.image_id.encode("utf-8"), b"", False
        if cmd[:2] == ("docker", "inspect"):
            return 0, b'[{"Destination":"/","Source":"/"}]', b"", False
        if cmd[:2] == ("docker", "rm"):
            return 0, b"", b"", False
        if cmd[:3] == ("docker", "container", "inspect"):
            return 1, b"", f"No such container: {cmd[3]}".encode("utf-8"), False
        assert cmd[:2] == ("docker", "run"), cmd
        docker_runs.append(cmd)
        ep_idx = cmd.index("--entrypoint")
        entrypoint = cmd[ep_idx + 1]
        inner_args = cmd[ep_idx + 3:]
        mount_spec = cmd[cmd.index("--mount") + 1]
        ws_host = Path(dict(p.split("=", 1) for p in mount_spec.split(",") if "=" in p)["src"])

        if "-fsyntax-only" in inner_args:
            return 0, b"syntax ok", b"", False
        if "-o" in inner_args:
            assert "-fsanitize=address,undefined" in inner_args
            assert "-fno-omit-frame-pointer" in inner_args
            out_container = inner_args[inner_args.index("-o") + 1]
            dest = ws_host / out_container.removeprefix("/workspace/")
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(b"\x7fELF sandbox bin")
            return 0, b"", b"", False
        if entrypoint.endswith("/repro_standalone"):
            assert cmd[cmd.index("--network") + 1] == "none"
            assert cmd[cmd.index("--cap-drop") + 1] == "ALL"
            assert cmd[cmd.index("--security-opt") + 1] == "no-new-privileges"
            assert "--read-only" in cmd[:ep_idx]
            assert ",readonly" in mount_spec
            if "--control" in inner_args:
                return 0, b"", b"", False
            is_baseline_tree = ws_host.name == "baseline"
            if is_baseline_tree or patched_crashes:
                return (
                    77,
                    b"",
                    b"==99==ERROR: AddressSanitizer: stack-buffer-overflow\nSUMMARY: AddressSanitizer: stack-buffer-overflow parse.c:3\n",
                    False,
                )
            return 0, b"", b"", False
        raise AssertionError(f"unexpected docker run: {cmd}")

    monkeypatch.setattr(build_executor, "_run", scripted_runner)
    monkeypatch.setattr(build_executor, "default_image_verifier", lambda: SimpleNamespace(verify=lambda *_a, **_kw: None))

    val_settings = {**support.validation_settings(), "execute_in_sandbox": True, "sandbox_timeout_seconds": 20}
    val_ctx = _mk_ctx(REMEDIATION_VALIDATION_JOB, "remediation_validation", val_job_mod.TOPOLOGY, val_settings)
    v_job = build_job(infer=support.Writer(), builds_factory=lambda _r: builds, repository_root=support.ROOT)

    before_bytes = src_file.read_bytes()
    if expected_stops is None:
        monkeypatch.setattr(buildctx.shutil, "disk_usage", lambda _path: SimpleNamespace(free=2 * len(before_bytes)))
    with _first_error(root / "metadata", monkeypatch) as guardian:
        res = v_job.execute(val_ctx)
        assert not res["failed_units"], res
        assert not guardian.stopped.is_set()
        assert guardian.state["first_error"] is None

    summary = read_bound_json(root, res["outputs"]["acceptance.publish_handoff"]["artifact"])
    row = summary["items"][0]
    assert row["status"] == expected_val_status
    val_doc = read_bound_json(root, row["validation"])
    assert val_doc["checks"]["regression_compile"]["status"] == expected_check_status
    assert val_doc["checks"]["runtime_regression"]["status"] == "not_performed_by_policy"
    if expected_stops is None:
        assert "3 copies of it are needed together" in val_doc["checks"]["regression_compile"]["reason"]
        return
    repro_ref = val_doc["checks"]["regression_compile"]["artifact"]
    assert repro_ref is not None
    assert val_doc["checks"]["runtime_regression"]["artifact"] == repro_ref

    repro_doc = read_bound_json(root, repro_ref)
    assert repro_doc["schema"] == SANDBOX_REPRO_VALIDATION_SCHEMA
    assert repro_doc["patch_stops_repro"] is expected_stops
    assert repro_doc["pre_patch_crash_reproduced"] is True
    assert repro_doc["pre_patch_basis"] == ("poc_sandbox_receipt" if with_pre_receipt else "baseline_sandbox_replay")
    assert repro_doc["post_patch"]["negative_control_passed"] is True

    assert src_file.read_bytes() == before_bytes
    assert not list(val_ctx.attempt_root.rglob("scratch"))
    assert any("repro_standalone" in " ".join(c) for c in docker_runs)
