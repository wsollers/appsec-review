"""job_sanitizer_build: ASan/UBSan rebuild of accepted native units, proven from the produced ELF."""

from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import shutil

import pytest

from appsec_review.config import load_config
from appsec_review.container_runtime import BuildProfile
from appsec_review.indexing.inventory import InventoryInputs, build_inventory
from appsec_review.indexing.store import accepted_handoff
from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.job_language_build import build_job as build_language, load_accepted_language_build
from appsec_review.jobs.job_project_build import build_job as build_projects
from appsec_review.jobs.job_review_intake import build_job as build_intake
from appsec_review.jobs.job_sanitizer_build import JOB_ID, build_job
from appsec_review.jobs.job_sanitizer_build.settings import SanitizerBuildSettings
from appsec_review.jobs.job_target_analysis_plan import build_job as build_plan
from appsec_review.jobs.job_target_catalog import build_job as build_catalog
from appsec_review.runtime.artifacts import unseal_tree
from appsec_review.storage import file_sha256
from tests.capture_fakes import capturing_fake
from tests.integration._subgraph import SubgraphRunner
from tests.integration.job_language_build.test_language_build_graph import (
    ImageResolver,
    NativeExecutor,
    NativeRecipeModel,
    _fixture,
    native_language_executor,
)
from tests.sanitizer_support import DockerFake

ROOT = Path(__file__).resolve().parents[3]
SETTINGS = {
    "enabled": True,
    "workers": 1,
    "sanitizers": ["address", "undefined"],
    "extra_flags": ["-fno-omit-frame-pointer", "-g", "-O1"],
    "required_evidence": ["address"],
    "build_systems": ["cmake", "autotools", "meson", "make"],
    "build_environment": {"ASAN_OPTIONS": "detect_leaks=0"},
    "command_timeout_seconds": 60,
    "output_bytes": 1_000_000,
    "artifact_count_limit": 100,
    "max_units": 4,
}


def _settings(**overrides) -> SanitizerBuildSettings:
    return SanitizerBuildSettings.from_mapping({**deepcopy(SETTINGS), **overrides})


def _accepted(base: Path):
    config, target = _fixture(base)
    fingerprint = source_fingerprint(target)
    upstream = SubgraphRunner(
        config,
        [build_intake(), build_catalog(), build_plan(infer=NativeRecipeModel().complete)],
    ).run(target_root=target, source_fingerprint=fingerprint)
    project = build_projects(
        executor_factory=lambda unit, profile: native_language_executor(profile, []),
        image_resolver_factory=lambda unit: ImageResolver(target, releases=unit.job.review_policy.releases),
    )
    SubgraphRunner(config, [project]).run(
        target_root=target,
        source_fingerprint=fingerprint,
        run_id=upstream["run_id"],
    )
    run_id = upstream["run_id"]
    SubgraphRunner(
        config,
        [build_language(executor_factory=lambda unit, profile: native_language_executor(profile, []))],
    ).run(target_root=target, source_fingerprint=fingerprint, run_id=run_id)
    return base, fingerprint, run_id


@pytest.fixture(scope="module")
def accepted_base(tmp_path_factory):
    return _accepted(tmp_path_factory.mktemp("accepted"))


def _clone(accepted_base, tmp_path: Path):
    base, fingerprint, run_id = accepted_base
    root = tmp_path / "copy"
    shutil.copytree(base, root, symlinks=True)
    unseal_tree(root)
    return load_config(root / "appsec-review.toml"), root / "target", fingerprint, run_id


def _sanitize(accepted_base, tmp_path: Path, *, mode: str = "honor_env", fail_ordinal: int | None = None):
    config, target, fingerprint, run_id = _clone(accepted_base, tmp_path)
    fakes: list[DockerFake] = []

    def factory(unit, profile: BuildProfile):
        fake = DockerFake(profile, mode=mode, fail_ordinal=fail_ordinal)
        fakes.append(fake)
        return fake.executor()

    outcome = SubgraphRunner(config, [build_job(executor_factory=factory)]).run(
        target_root=target,
        source_fingerprint=fingerprint,
        run_id=run_id,
    )
    return config, outcome, config.runtime.runs_dir / run_id, fakes


def _summary(outcome, run_root: Path) -> dict:
    job = outcome["jobs"][JOB_ID]
    result = json.loads((Path(job["attempt_root"]) / "result.json").read_text(encoding="utf-8"))
    artifact = result["outputs"]["acceptance.publish_handoff"]["artifact"]
    assert file_sha256(run_root / artifact["path"]) == artifact["sha256"]
    return json.loads((run_root / artifact["path"]).read_text(encoding="utf-8"))


def test_sanitizer_rebuild_publishes_a_hash_bound_instrumented_catalog(accepted_base, tmp_path: Path) -> None:
    _config, outcome, run_root, _fakes = _sanitize(accepted_base, tmp_path)
    assert outcome["jobs"][JOB_ID]["status"]["status"] == "SUCCEEDED"
    summary = _summary(outcome, run_root)
    assert summary["schema"] == "appsec-review/sanitizer-build-handoff/1"
    assert summary["gaps"] == [] and summary["counts"]["instrumented_units"] == 1
    assert "no produced binary was loaded or executed" in summary["execution_policy"]
    unit = summary["units"][0]
    assert unit["terminal_status"] == "SUCCEEDED" and unit["instrumented"] is True
    assert unit["flags"] == ["-fsanitize=address,undefined", "-fno-omit-frame-pointer", "-g", "-O1"]
    assert unit["workspace"].endswith("/out/sanitizer_build_workspaces/rebuild/workspace")
    by_path = {item["workspace_path"]: item for item in unit["outputs"]}
    assert set(by_path) == {"native/build/sample", "native/build/CMakeFiles/sample.dir/main.cpp.o"}
    executable = by_path["native/build/sample"]
    assert executable["kind"] == "executable" and executable["instrumented"] is True
    assert file_sha256(run_root / executable["path"]) == executable["sha256"]
    assert executable["evidence"]["sanitizers"]["address"]["runtime_referenced"] is True
    assert executable["evidence"]["sanitizers"]["undefined"]["runtime_referenced"] is True
    assert not executable["baseline"]["runtime_referenced"]
    assert unit["excluded_bookkeeping"]["counts"] == {"cmake-compiler-identification": 1}
    assert unit["build_output_dispositions"]["schema"] == "appsec-review/build-output-dispositions/1"
    assert unit["build_output_dispositions"]["bookkeeping"] == unit["excluded_bookkeeping"]
    assert summary["build_outputs_policy"] == unit["build_output_dispositions"]["policy_identity"]
    assert unit["outputs_sha256"]
    for command in unit["commands"]:
        assert file_sha256(run_root / command["stdout"]["path"]) == command["stdout"]["sha256"]
    assert file_sha256(run_root / unit["workspace_manifest"]["path"]) == unit["workspace_manifest"]["sha256"]
    assert file_sha256(run_root / unit["replay"]["path"]) == unit["replay"]["sha256"]


def test_rebuild_replays_the_accepted_commands_with_the_flags_in_the_environment(
    accepted_base, tmp_path: Path
) -> None:
    _config, outcome, _run_root, fakes = _sanitize(accepted_base, tmp_path)
    assert outcome["jobs"][JOB_ID]["status"]["status"] == "SUCCEEDED"
    runs = fakes[0].runs
    assert [run["command"] for run in runs] == [
        ("cmake", "-S", ".", "-B", "build", "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"),
        ("cmake", "--build", "build"),
    ]
    assert {run["workdir"] for run in runs} == {"native"}
    flags = "-fsanitize=address,undefined -fno-omit-frame-pointer -g -O1"
    for run in runs:
        assert run["environment"]["CFLAGS"] == f"{flags} -g"
        for variable in ("CXXFLAGS", "LDFLAGS"):
            assert run["environment"][variable] == flags
        assert run["environment"]["ASAN_OPTIONS"] == "detect_leaks=0"
        docker = run["docker"]
        assert "--cap-drop" in docker and docker[docker.index("--cap-drop") + 1] == "ALL"
        assert docker[docker.index("--user") + 1].split(":")[0] != "0"
        assert "no-new-privileges" in docker and "--read-only" in docker


def test_only_build_tools_run_and_never_a_produced_binary(accepted_base, tmp_path: Path) -> None:
    _config, _outcome, run_root, fakes = _sanitize(accepted_base, tmp_path)
    produced = {path.name for path in (run_root / "jobs" / JOB_ID).rglob("*") if path.is_file()}
    assert "sample" in produced
    for run in fakes[0].runs:
        assert Path(run["command"][0]).name == "cmake"
        assert not ({Path(argument).name for argument in run["command"]} & {"sample", "main.cpp.o", "a.out"})


def test_normal_build_tree_and_downstream_consumers_are_untouched(accepted_base, tmp_path: Path) -> None:
    config, target, fingerprint, run_id = _clone(accepted_base, tmp_path)
    run_root = config.runtime.runs_dir / run_id
    accepted = load_accepted_language_build(run_root)
    normal = run_root / accepted["receipts"][0]["workspace"]

    def tree() -> dict[str, str]:
        return {path.relative_to(normal).as_posix(): file_sha256(path) for path in normal.rglob("*") if path.is_file()}

    before = tree()
    outcome = SubgraphRunner(
        config,
        [build_job(executor_factory=lambda unit, profile: DockerFake(profile).executor())],
    ).run(target_root=target, source_fingerprint=fingerprint, run_id=run_id)
    assert outcome["jobs"][JOB_ID]["status"]["status"] == "SUCCEEDED"
    assert tree() == before
    assert (
        load_accepted_language_build(run_root)["language_build_handoff_sha256"]
        == accepted["language_build_handoff_sha256"]
    )
    summary = _summary(outcome, run_root)
    assert (run_root / summary["units"][0]["workspace"]).is_dir()


def test_every_file_the_job_writes_is_claimed_by_a_dataset_declaration(accepted_base, tmp_path: Path) -> None:
    config, _outcome, run_root, _fakes = _sanitize(accepted_base, tmp_path)
    active_jobs = sorted(p.name for p in (run_root / "jobs").iterdir() if p.is_dir())
    job_steps = {jid: tuple(config.job(jid).steps) for jid in active_jobs if jid in config.jobs}
    declarations = {jid: ARTIFACTS_BY_JOB[jid] for jid in active_jobs if jid in ARTIFACTS_BY_JOB}
    handoffs = {jid: accepted_handoff(run_root, jid) for jid in active_jobs}
    inventory = build_inventory(
        InventoryInputs(
            run_root=run_root,
            run_id=run_root.name,
            target_snapshot="none",
            job_steps=job_steps,
            declarations=declarations,
            handoffs=handoffs,
            artifacts=declarations,
        )
    )
    assert inventory["run_tree"]["unaccounted_count"] == 0
    mine = [v for v in inventory["audit"]["violations"] if JOB_ID in json.dumps(v)]
    assert mine == [], mine
    kinds = {row["output_kind"] for row in inventory["rows"] if row["job_id"] == JOB_ID}
    assert {"sanitizer_build_summary", "sanitizer_build_workspaces"} <= kinds


def _only_unit(outcome, run_root: Path) -> tuple[dict, dict]:
    summary = _summary(outcome, run_root)
    return summary, summary["units"][0]


def test_flags_the_build_ignored_are_a_gap_not_a_clean_result(accepted_base, tmp_path: Path) -> None:
    _config, outcome, run_root, _fakes = _sanitize(accepted_base, tmp_path, mode="ignore_env")
    summary, unit = _only_unit(outcome, run_root)
    assert outcome["status"] == "COMPLETED_WITH_GAPS"
    assert unit["terminal_status"] == "COMPLETED_WITH_GAPS" and unit["instrumented"] is False
    assert any("no address sanitizer runtime reference" in gap and "the build did not take the flags" in gap for gap in unit["gaps"])
    assert all(output["instrumented"] is False for output in unit["outputs"])
    assert summary["counts"]["instrumented_units"] == 0 and summary["counts"]["instrumented_outputs"] == 0
    assert any(gap.startswith(unit["build_unit_id"]) for gap in summary["gaps"])


def test_a_stripped_instrumented_binary_cannot_be_proven(accepted_base, tmp_path: Path) -> None:
    _config, outcome, run_root, _fakes = _sanitize(accepted_base, tmp_path, mode="stripped")
    _summary_doc, unit = _only_unit(outcome, run_root)
    assert outcome["status"] == "COMPLETED_WITH_GAPS" and unit["instrumented"] is False
    assert any("no symbol tables" in gap for gap in unit["gaps"])


def test_a_build_that_produces_no_binaries_is_a_gap(accepted_base, tmp_path: Path) -> None:
    _config, outcome, run_root, _fakes = _sanitize(accepted_base, tmp_path, mode="no_binaries")
    _summary_doc, unit = _only_unit(outcome, run_root)
    assert outcome["status"] == "COMPLETED_WITH_GAPS" and unit["outputs"] == []
    assert any("produced no native objects" in gap for gap in unit["gaps"])


def test_a_failed_instrumented_build_is_a_failed_unit_with_a_named_gap(accepted_base, tmp_path: Path) -> None:
    _config, outcome, run_root, _fakes = _sanitize(accepted_base, tmp_path, fail_ordinal=2)
    summary, unit = _only_unit(outcome, run_root)
    assert outcome["status"] == "COMPLETED_WITH_GAPS"
    assert unit["terminal_status"] == "FAILED" and unit["instrumented"] is False and unit["outputs"] == []
    assert unit["gaps"] == ["instrumented build command 2 exited 2"]
    assert [item["exit_code"] for item in unit["commands"]] == [0, 2]
    assert summary["counts"]["instrumented_outputs"] == 0


def test_a_missing_sanitizer_runtime_in_the_build_image_is_named(accepted_base, tmp_path: Path) -> None:
    _config, outcome, run_root, _fakes = _sanitize(accepted_base, tmp_path, mode="missing_runtime", fail_ordinal=2)
    _summary_doc, unit = _only_unit(outcome, run_root)
    assert unit["terminal_status"] == "FAILED"
    assert unit["gaps"] == [
        "instrumented build command 2 exited 1; the build image lacks the sanitizer runtime libclang_rt.asan-x86_64.a"
    ]
