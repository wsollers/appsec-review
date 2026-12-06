"""Tests for development input-override configuration guards, JobContext overrides, and GraphRunner invalidation."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import tomllib

import pytest

from appsec_review.config import load_config
from appsec_review.config.development import OVERRIDE_DIRECTORY, parse_job_development
from appsec_review.config.operational import MaterialConfigurationChange, operational_changes
from appsec_review.runtime import Artifact, GraphRunner, Job, JobRunner, TargetAccess, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import completed_instances
from appsec_review.runtime.development import lookup_function
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.repair import prepare_topological_restart
from appsec_review.runtime.resume import ResumePlanner, job_config_sha256
from appsec_review.storage import atomic_json
from tests.release_support import write_release
from tests.test_job_runtime import write_config

ROOT = Path(__file__).resolve().parents[1]


def _write_pipeline_configs(
    root: Path,
    job_ids: tuple[str, ...],
    *,
    dev_overrides_toml: str = "",
    extra_base_toml: str = "",
) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    (root / "profiles").mkdir(parents=True, exist_ok=True)
    config_path = write_config(root)
    extra_lines = [
        "",
        "[jobs.job_target_analysis_plan]",
        'name = "target_analysis_plan"',
        "workers = 1",
        "",
        "[jobs.job_target_analysis_plan.settings.model]",
        'provider = "copilot-sdk"',
        'model = "claude-haiku-5.5"',
        "",
    ]
    for job_id in job_ids:
        if job_id != "job_fixture":
            extra_lines.extend([
                f"[jobs.{job_id}]",
                f'name = "{job_id}"',
                "workers = 1",
                "",
            ])
    if extra_base_toml:
        extra_lines.append(extra_base_toml)
    with config_path.open("a", encoding="utf-8") as stream:
        stream.write("\n".join(extra_lines) + "\n")

    profile_body = (
        "[jobs.job_target_analysis_plan.settings.model]\n"
        'provider = "copilot-sdk"\n'
        'model = "claude-haiku-5.5"\n'
    )
    if dev_overrides_toml:
        profile_body += "\n" + dev_overrides_toml.strip() + "\n"
    (root / "profiles" / "copilot-dev.toml").write_text(profile_body, encoding="utf-8")
    (root / "profiles" / "prod.toml").write_text(profile_body, encoding="utf-8")

    write_release(root / "releases" / "platform", ("job_fixture", "job_target_analysis_plan", *job_ids))
    return config_path


def _three_stage_jobs(repo_root: Path, runs_seen: dict[str, list[dict]] | None = None):
    seen = runs_seen if runs_seen is not None else {"job_stage1": [], "job_stage2": [], "job_stage3": []}
    s1_art = Artifact(job="job_stage1", name="stage1_payload", pattern="payload.json", kind="json")
    s2_art = Artifact(job="job_stage2", name="stage2_payload", pattern="payload.json", kind="json")
    s3_art = Artifact(job="job_stage3", name="stage3_payload", pattern="payload.json", kind="json")

    def run_s1(unit: UnitContext):
        payload = {"stage": 1, "message": "clean_stage1", "attempt": unit.job.attempt_id}
        seen["job_stage1"].append(payload)
        unit.job.write_json(s1_art, "payload.json", payload)
        return payload

    def run_s2(unit: UnitContext):
        dev_cfg = unit.job.config.development
        if dev_cfg and dev_cfg.input_overrides:
            repl = repo_root / dev_cfg.input_overrides[0].replacement
            upstream_doc = json.loads(repl.read_text(encoding="utf-8"))
            mode = "dev_override"
        else:
            inp = unit.job.inputs(s1_art)[0]
            upstream_doc = json.loads(inp.path.read_text(encoding="utf-8"))
            mode = "canonical"
        payload = {"stage": 2, "mode": mode, "upstream_message": upstream_doc["message"], "attempt": unit.job.attempt_id}
        seen["job_stage2"].append(payload)
        unit.job.write_json(s2_art, "payload.json", payload)
        return payload

    def run_s3(unit: UnitContext):
        inp = unit.job.inputs(s2_art)[0]
        s2_doc = json.loads(inp.path.read_text(encoding="utf-8"))
        payload = {
            "stage": 3,
            "s2_mode": s2_doc["mode"],
            "upstream_message": s2_doc["upstream_message"],
            "attempt": unit.job.attempt_id,
        }
        seen["job_stage3"].append(payload)
        unit.job.write_json(s3_art, "payload.json", payload)
        return payload

    u1 = (Unit("work.only", run_s1),)
    u2 = (Unit("work.only", run_s2),)
    u3 = (Unit("work.only", run_s3),)
    job1 = Job("job_stage1", "job_stage1", UnitExecutor(u1), units=u1, target_access=TargetAccess.NONE, produces=(s1_art,))
    job2 = Job("job_stage2", "job_stage2", UnitExecutor(u2), units=u2, target_access=TargetAccess.NONE, consumes=(s1_art,), produces=(s2_art,))
    job3 = Job("job_stage3", "job_stage3", UnitExecutor(u3), units=u3, target_access=TargetAccess.NONE, consumes=(s2_art,), produces=(s3_art,))
    deps = {"job_stage1": (), "job_stage2": ("job_stage1",), "job_stage3": ("job_stage2",)}
    return (job1, job2, job3), deps, (s1_art, s2_art, s3_art)


def test_checked_in_recipe_has_no_development_blocks_and_layer_guards_reject_misuse(tmp_path: Path) -> None:
    raw = tomllib.loads((ROOT / "appsec-review.toml").read_text(encoding="utf-8"))
    for job_id, body in raw.get("jobs", {}).items():
        assert "development" not in body, f"checked-in appsec-review.toml must not define jobs.{job_id}.development"

    override_block = (
        "[[jobs.job_stage2.development.input_overrides]]\n"
        'producer = "job_stage1"\n'
        'output_kind = "stage1_payload"\n'
        'artifact = "jobs/job_stage1/default/attempt_0001/out/stage1_payload/payload.json"\n'
        f'replacement = "{OVERRIDE_DIRECTORY}/job_stage2/payload.json"\n'
    )

    base_cfg = _write_pipeline_configs(
        tmp_path / "base_reject", ("job_stage1", "job_stage2"), extra_base_toml=override_block
    )
    with pytest.raises(ValueError, match="not allowed in the base configuration"):
        load_config(base_cfg)

    prod_cfg = _write_pipeline_configs(
        tmp_path / "prod_reject", ("job_stage1", "job_stage2"), dev_overrides_toml=override_block
    )
    with pytest.raises(ValueError, match="not allowed in the non-development profile prod"):
        load_config(prod_cfg, profile="prod")

    overlay_dir = tmp_path / "overlay_reject"
    clean_cfg = _write_pipeline_configs(overlay_dir, ("job_stage1", "job_stage2"))
    overlay_file = overlay_dir / "overlay.toml"
    overlay_file.write_text(override_block, encoding="utf-8")
    with pytest.raises(ValueError, match="not allowed in the capacity overlay"):
        load_config(clean_cfg, profile="copilot-dev", overlay=overlay_file)

    loaded_clean = load_config(clean_cfg, profile="copilot-dev")
    before_doc = json.loads(loaded_clean.resolved_json)
    after_overlay_doc = deepcopy(before_doc)
    after_overlay_doc["configuration_overlay"] = {
        "layer": "capacity_overlay",
        "path": str(overlay_file),
        "sha256": "a" * 64,
        "keys": ["jobs.job_stage2.development.input_overrides"],
        "document": tomllib.loads(override_block),
    }
    with pytest.raises(MaterialConfigurationChange, match="development"):
        operational_changes(before_doc, after_overlay_doc)

    after_non_dev = deepcopy(before_doc)
    after_non_dev["configuration_profile"]["name"] = "prod"
    after_non_dev["jobs"]["job_stage2"]["development"] = tomllib.loads(override_block)["jobs"]["job_stage2"][
        "development"
    ]
    with pytest.raises(MaterialConfigurationChange, match="development profile"):
        operational_changes(before_doc, after_non_dev)


def test_parse_and_resolve_development_inputs_reject_unsafe_paths_symlinks_and_missing_files(tmp_path: Path) -> None:
    valid = {
        "input_overrides": [
            {
                "producer": "job_stage1",
                "output_kind": "stage1_payload",
                "artifact": "jobs/job_stage1/default/attempt_0001/out/stage1_payload/payload.json",
                "replacement": f"{OVERRIDE_DIRECTORY}/job_stage2/payload.json",
            }
        ],
    }
    parsed = parse_job_development("job_stage2", valid)
    assert len(parsed.input_overrides) == 1

    for bad_override, match in [
        (
            {**valid["input_overrides"][0], "artifact": "jobs/job_stage1/default/attempt_0001/status.json"},
            "control or signing",
        ),
        ({**valid["input_overrides"][0], "replacement": f"{OVERRIDE_DIRECTORY}/job_stage2/evil.py"}, "executable code"),
        (
            {**valid["input_overrides"][0], "replacement": f"{OVERRIDE_DIRECTORY}/job_stage2/../escape.json"},
            "canonical relative path",
        ),
        ({**valid["input_overrides"][0], "replacement": "outside/job_stage2/payload.json"}, OVERRIDE_DIRECTORY),
        ({**valid["input_overrides"][0], "producer": "job_stage2"}, "another job"),
        ({**valid["input_overrides"][0], "output_kind": "handoff"}, "handoff envelope"),
    ]:
        with pytest.raises(ValueError, match=match):
            parse_job_development("job_stage2", {"input_overrides": [bad_override]})


def test_check_lookup_and_attempt_wide_input_file_consistency(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="appsec_review"):
        lookup_function("os.path:join")
    with pytest.raises(ValueError, match="appsec_review"):
        lookup_function("appsec_review.runtime.development")
    resolved_fn = lookup_function("appsec_review.runtime.development:lookup_function")
    assert resolved_fn is lookup_function

    s1_art = Artifact(job="job_stage1", name="stage1_payload", pattern="*.json", kind="json")
    cfg_path = _write_pipeline_configs(tmp_path, ("job_stage1", "job_stage2"))
    cfg = load_config(cfg_path, profile="copilot-dev")
    override_file = tmp_path / OVERRIDE_DIRECTORY / "job_stage2" / "edited.json"
    override_file.parent.mkdir(parents=True, exist_ok=True)
    atomic_json(override_file, {"message": "edited_once"})

    run_root = tmp_path / "runs" / "2026-12-06-0010"
    attempt_dir = run_root / "jobs" / "job_stage2" / "default" / "attempt_0001"
    attempt_dir.mkdir(parents=True, exist_ok=True)
    from types import SimpleNamespace

    ctx = JobContext(
        run_id="2026-12-06-0010",
        attempt_id="attempt_0001",
        trigger="manual",
        repository_root=tmp_path,
        run_root=run_root,
        attempt_root=attempt_dir,
        metadata_root=attempt_dir,
        orchestration={},
        config=cfg.job("job_stage2"),
        events=SimpleNamespace(write=lambda *a, **kw: None),
        target_root=None,
        source_fingerprint="none",
        consumes=(s1_art,),
        development_inputs=(
            {
                "upstream_job": "job_stage1",
                "artifact": "stage1_payload",
                "source_path": str(override_file),
            },
        ),
    )
    resolved = ctx.inputs(s1_art)
    assert len(resolved) == 1
    assert resolved[0].instance == "dev"
    assert json.loads(resolved[0].path.read_text(encoding="utf-8"))["message"] == "edited_once"


def test_end_to_end_development_taint_inheritance_non_dev_refusal_and_full_clearing_on_restart(tmp_path: Path) -> None:
    seen: dict[str, list[dict]] = {"job_stage1": [], "job_stage2": [], "job_stage3": []}
    repo = tmp_path / "repo"
    jobs, deps, _arts = _three_stage_jobs(repo, seen)
    cfg_path = _write_pipeline_configs(repo, ("job_stage1", "job_stage2", "job_stage3"))
    clean_cfg = load_config(cfg_path, profile="copilot-dev")

    first = GraphRunner(clean_cfg, jobs, dependencies=deps).run(
        target_root=tmp_path, source_fingerprint="none"
    )
    run_id = first["run_id"]
    assert first["jobs"]["job_stage3"]["attempt_id"] == "attempt_0001"
    assert seen["job_stage3"][-1] == {
        "stage": 3,
        "s2_mode": "canonical",
        "upstream_message": "clean_stage1",
        "attempt": "attempt_0001",
    }

    repl = repo / OVERRIDE_DIRECTORY / "job_stage2" / "payload.json"
    repl.parent.mkdir(parents=True, exist_ok=True)
    atomic_json(repl, {"stage": 1, "message": "dev_injected"})
    override_toml = (
        "[[jobs.job_stage2.development.input_overrides]]\n"
        'producer = "job_stage1"\n'
        'output_kind = "stage1_payload"\n'
        'artifact = "jobs/job_stage1/default/attempt_0001/out/stage1_payload/payload.json"\n'
        f'replacement = "{OVERRIDE_DIRECTORY}/job_stage2/payload.json"\n'
    )
    _write_pipeline_configs(repo, ("job_stage1", "job_stage2", "job_stage3"), dev_overrides_toml=override_toml)
    dev_cfg = load_config(cfg_path, profile="copilot-dev")

    deltas = operational_changes(json.loads(clean_cfg.resolved_json), json.loads(dev_cfg.resolved_json))
    assert [(d["job_id"], d["category"]) for d in deltas if d["job_id"]] == [("job_stage2", "development")]
    assert job_config_sha256(clean_cfg, "job_stage2") != job_config_sha256(dev_cfg, "job_stage2")

    second = GraphRunner(dev_cfg, jobs, dependencies=deps).run(
        target_root=tmp_path, source_fingerprint="none", run_id=run_id
    )
    assert second["jobs"]["job_stage1"]["reused"] is True
    assert second["jobs"]["job_stage2"]["attempt_id"] == "attempt_0002"
    assert second["jobs"]["job_stage3"]["attempt_id"] == "attempt_0002"
    assert seen["job_stage3"][-1]["upstream_message"] == "dev_injected"

    # Removing override invalidates job_stage2 and downstream job_stage3 again cleanly
    _write_pipeline_configs(repo, ("job_stage1", "job_stage2", "job_stage3"))
    restored_cfg = load_config(cfg_path, profile="copilot-dev")
    third = GraphRunner(restored_cfg, jobs, dependencies=deps).run(
        target_root=tmp_path, source_fingerprint="none", run_id=run_id
    )
    assert third["jobs"]["job_stage1"]["reused"] is True
    assert third["jobs"]["job_stage2"]["attempt_id"] == "attempt_0003"
    assert third["jobs"]["job_stage3"]["attempt_id"] == "attempt_0003"
    assert seen["job_stage3"][-1]["upstream_message"] == "clean_stage1"


def test_restart_from_top_clears_all_development_tainted_flags(tmp_path: Path) -> None:
    seen: dict[str, list[dict]] = {"job_stage1": [], "job_stage2": [], "job_stage3": []}
    repo = tmp_path / "repo"
    jobs, deps, _arts = _three_stage_jobs(repo, seen)
    repl = repo / OVERRIDE_DIRECTORY / "job_stage2" / "payload.json"
    repl.parent.mkdir(parents=True, exist_ok=True)
    atomic_json(repl, {"stage": 1, "message": "dev_injected"})
    override_toml = (
        "[[jobs.job_stage2.development.input_overrides]]\n"
        'producer = "job_stage1"\n'
        'output_kind = "stage1_payload"\n'
        'artifact = "jobs/job_stage1/default/attempt_0001/out/stage1_payload/payload.json"\n'
        f'replacement = "{OVERRIDE_DIRECTORY}/job_stage2/payload.json"\n'
    )
    cfg_path = _write_pipeline_configs(
        repo, ("job_stage1", "job_stage2", "job_stage3"), dev_overrides_toml=override_toml
    )
    dev_cfg = load_config(cfg_path, profile="copilot-dev")
    first = GraphRunner(dev_cfg, jobs, dependencies=deps).run(target_root=tmp_path, source_fingerprint="none")
    run_id = first["run_id"]

    _write_pipeline_configs(repo, ("job_stage1", "job_stage2", "job_stage3"))
    clean_cfg = load_config(cfg_path, profile="copilot-dev")
    run_root = clean_cfg.runtime.runs_dir / run_id
    unlinked = prepare_topological_restart(run_root, "job_stage1", deps)
    assert set(unlinked["invalidated_jobs"]) == {"job_stage1", "job_stage2", "job_stage3"}
    for job_id in ("job_stage1", "job_stage2", "job_stage3"):
        assert completed_instances(run_root, job_id) == []

    restarted = GraphRunner(clean_cfg, jobs, dependencies=deps).run(
        target_root=tmp_path, source_fingerprint="none", run_id=run_id, restart_from_job="job_stage1"
    )
    for job_id in ("job_stage1", "job_stage2", "job_stage3"):
        assert restarted["jobs"][job_id]["attempt_id"] == "attempt_0002"
    assert seen["job_stage3"][-1]["s2_mode"] == "canonical"
    assert seen["job_stage3"][-1]["upstream_message"] == "clean_stage1"


def test_shared_artifacts_never_reuse_development_tainted_computation_after_clean_restart(tmp_path: Path) -> None:
    seen: dict[str, list[dict]] = {"job_stage1": [], "job_stage2": [], "job_stage3": []}
    repo = tmp_path / "repo"
    jobs, deps, _arts = _three_stage_jobs(repo, seen)
    repl = repo / OVERRIDE_DIRECTORY / "job_stage2" / "payload.json"
    repl.parent.mkdir(parents=True, exist_ok=True)
    atomic_json(repl, {"stage": 1, "message": "dev_cached_candidate"})
    override_toml = (
        "[[jobs.job_stage2.development.input_overrides]]\n"
        'producer = "job_stage1"\n'
        'output_kind = "stage1_payload"\n'
        'artifact = "jobs/job_stage1/default/attempt_0001/out/stage1_payload/payload.json"\n'
        f'replacement = "{OVERRIDE_DIRECTORY}/job_stage2/payload.json"\n'
    )
    cfg_path = _write_pipeline_configs(
        repo, ("job_stage1", "job_stage2", "job_stage3"), dev_overrides_toml=override_toml
    )
    dev_cfg = load_config(cfg_path, profile="copilot-dev")
    first = GraphRunner(dev_cfg, jobs, dependencies=deps).run(target_root=tmp_path, source_fingerprint="none")
    run_id = first["run_id"]

    _write_pipeline_configs(repo, ("job_stage1", "job_stage2", "job_stage3"))
    clean_cfg = load_config(cfg_path, profile="copilot-dev")
    run_root = clean_cfg.runtime.runs_dir / run_id
    decisions = {
        d.job_id: d
        for d in ResumePlanner(clean_cfg, run_root, jobs, "none", dependencies=deps).plan(emit_event=False)
    }
    assert decisions["job_stage1"].action == "REUSE"
    assert decisions["job_stage2"].action == "RUN"
    assert decisions["job_stage3"].action == "RUN"
