"""Focused unit regressions for ``--no-build`` / ``copilot-prod-neon-no-build`` source-only reviews."""
from __future__ import annotations

import ast
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import sqlite3
from typing import Any

import pytest

from appsec_review import cli
from appsec_review.applicability import (
    ApplicabilityAction,
    ProcessingDisposition,
    ProcessingFeature,
    ReasonCode,
    evaluate_applicability,
    facts_from_build_unit,
)
from appsec_review.config import (
    LanguageBuildSettings,
    NO_BUILD_TAG,
    PROFILES,
    ProcessingMode,
    load_config,
    profile_override_keys,
    semantic_settings_sha256,
)
from appsec_review.config.run_selection import PROFILE_TAG, RunConfigurations
from appsec_review.jobs.engineering_contracts import FINAL_PUBLICATION_GATE_SCHEMA
from appsec_review.jobs.job_codeql_analysis.planning import build_codeql_plan
from appsec_review.jobs.job_final_publication_gate import classify as gate_classify
from appsec_review.jobs.job_final_report_publication.contracts import FINAL_REPORT_SCHEMA_SHA256
from appsec_review.jobs.job_final_report_publication.render import render_markdown
from appsec_review.jobs.job_final_report_publication.report import build_report
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.job_sanitizer_build import job as sanitizer_job
from appsec_review.observability import EventLog
from appsec_review.observability.funnel import (
    compute_report_funnel,
    compute_run_funnel,
    render_funnel_markdown_section,
)
from appsec_review.reporting.executive_report import executive_document, render_executive_html
from appsec_review.retrieval import write_manifest
from appsec_review.runtime import JobContext, UnitContext
from appsec_review.runtime.configuration import configuration_snapshot
from appsec_review.runtime.runner import JobRunner
from appsec_review.storage import atomic_json
from tests.handoff_fixture import write_fixture_handoff
from tests.operator_support import FakeDagster, Sandbox
from tests.unit.review.test_team_contracts import EXPECTED_DEFAULT_SEMANTIC_SHA256
from tests.unit.review_decision_audit_wiring.helpers import verified_document

ROOT = Path(__file__).resolve().parents[3]


def _stage_checkout(tmp_path: Path) -> Path:
    checkout = tmp_path / "checkout"
    checkout.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(ROOT / "appsec-review.toml", checkout / "appsec-review.toml")
    shutil.copytree(ROOT / "profiles", checkout / "profiles", dirs_exist_ok=True)
    return checkout / "appsec-review.toml"


def test_default_no_build_false_is_byte_identical_and_preserves_semantic_sha(tmp_path: Path) -> None:
    cfg_implicit = load_config(ROOT / "appsec-review.toml", profile="dev", overlay="")
    cfg_explicit = load_config(ROOT / "appsec-review.toml", profile="dev", overlay="", no_build=False)

    assert cfg_implicit.no_build is False
    assert cfg_explicit.no_build is False
    assert cfg_implicit.resolved_json == cfg_explicit.resolved_json
    assert cfg_implicit.resolved_sha256 == cfg_explicit.resolved_sha256

    resolved = json.loads(cfg_explicit.resolved_json)
    assert "no_build" not in resolved
    assert resolved["build_capture"]["mode"] == "required"
    assert cfg_explicit.build_capture.mode is ProcessingMode.REQUIRED

    isr = cfg_explicit.job("job_inference_security_review").typed_settings
    assert semantic_settings_sha256(isr) == EXPECTED_DEFAULT_SEMANTIC_SHA256

    runs_dir = tmp_path / "runs"
    bound_cfg = replace(
        cfg_explicit,
        runtime=replace(cfg_explicit.runtime, runs_dir=runs_dir, metadata_dir=runs_dir / "metadata"),
    )
    run_root = runs_dir / "2026-12-16-0001"
    run_root.mkdir(parents=True)
    target = tmp_path / "target"
    target.mkdir()
    JobRunner(bound_cfg)._bind_configuration(run_root, target_root=target, source_fingerprint="a" * 64)
    manifest = json.loads((run_root / "data/configuration/manifest.json").read_text(encoding="utf-8"))
    assert "no_build" not in manifest["selection"]


def test_no_build_flag_and_copilot_prod_neon_no_build_profile_disable_builds_and_roundtrip_snapshot(
    tmp_path: Path,
) -> None:
    neon_base = load_config(ROOT / "appsec-review.toml", profile="copilot-prod-neon", overlay="")
    neon_flag = load_config(ROOT / "appsec-review.toml", profile="copilot-prod-neon", overlay="", no_build=True)
    neon_prof = load_config(ROOT / "appsec-review.toml", profile="copilot-prod-neon-no-build", overlay="")

    assert neon_base.no_build is False
    assert neon_base.build_capture.mode is ProcessingMode.REQUIRED

    for cfg in (neon_flag, neon_prof):
        assert cfg.no_build is True
        assert cfg.build_capture.mode is ProcessingMode.DISABLED
        resolved = json.loads(cfg.resolved_json)
        assert resolved["no_build"] is True
        assert resolved["build_capture"]["mode"] == "disabled"
        lb_typed = cfg.job("job_language_build").typed_settings
        assert isinstance(lb_typed, LanguageBuildSettings)
        assert lb_typed.compiler_artifact_collection_mode is ProcessingMode.DISABLED
        for lang in ("native", "go", "dotnet", "rust", "node", "python", "java", "php", "wasm"):
            assert lb_typed.compiler_artifact_mode(lang) is ProcessingMode.DISABLED
        assert (
            resolved["jobs"]["job_inference_security_review"]
            == json.loads(neon_base.resolved_json)["jobs"]["job_inference_security_review"]
        )

    assert profile_override_keys({"build_capture": {"mode": "disabled"}}) == ("build_capture.mode",)
    with pytest.raises(ValueError, match="must be one of: required, auto, disabled"):
        profile_override_keys({"build_capture": {"mode": "invalid"}})
    with pytest.raises(ValueError, match="rejected: build_capture.backend"):
        profile_override_keys({"build_capture": {"mode": "disabled", "backend": "ptrace"}})

    runs_dir = tmp_path / "runs"
    bound_cfg = replace(
        neon_flag,
        runtime=replace(neon_flag.runtime, runs_dir=runs_dir, metadata_dir=runs_dir / "metadata"),
    )
    run_root = runs_dir / "2026-12-16-0002"
    run_root.mkdir(parents=True)
    target = tmp_path / "target"
    target.mkdir()
    JobRunner(bound_cfg)._bind_configuration(run_root, target_root=target, source_fingerprint="b" * 64)
    manifest = json.loads((run_root / "data/configuration/manifest.json").read_text(encoding="utf-8"))
    assert manifest["selection"]["no_build"] is True
    snap = configuration_snapshot(run_root)
    reloaded = load_config(_snapshot=snap)
    assert reloaded.no_build is True
    assert reloaded.resolved_sha256 == neon_flag.resolved_sha256


def test_run_configurations_for_tags_resolves_no_build_and_guards_native(monkeypatch: pytest.MonkeyPatch) -> None:
    base = load_config(ROOT / "appsec-review.toml", profile="copilot-prod", overlay="")
    configs = RunConfigurations(base)

    normal = configs.for_tags({PROFILE_TAG: "copilot-prod-neon"})
    no_build_tagged = configs.for_tags({PROFILE_TAG: "copilot-prod-neon", NO_BUILD_TAG: "true"})
    no_build_profile = configs.for_tags({PROFILE_TAG: "copilot-prod-neon-no-build"})

    assert normal.no_build is False
    assert no_build_tagged.no_build is True
    assert no_build_tagged.build_capture.mode is ProcessingMode.DISABLED
    assert no_build_profile.no_build is True
    assert normal.resolved_sha256 != no_build_tagged.resolved_sha256

    with pytest.raises(ValueError, match="appsec/no_build"):
        configs.for_tags({NO_BUILD_TAG: "invalid"})

    import appsec_review.config.native_dagster as native_mod

    monkeypatch.setattr(native_mod, "native_execution_requested", lambda: True)
    with pytest.raises(ValueError, match="native execution"):
        configs.for_tags({NO_BUILD_TAG: "true"})


def test_operator_cli_ps1_and_schema_parity(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    assert "copilot-prod-neon-no-build" in PROFILES

    host_ns = runpy.run_path(str(ROOT / "deploy/dagster/bin/host.py"))
    assert "copilot-prod-neon-no-build" in host_ns["COPILOT_PROFILES"]
    assert tuple(host_ns["RUNTIME_PROFILES"]) == PROFILES

    bin_dir = str(ROOT / "deploy/dagster/bin")
    monkeypatch.syspath_prepend(bin_dir)
    ops_tree = ast.parse((ROOT / "deploy/dagster/bin/ops.py").read_text(encoding="utf-8"))
    ops_assigns = {
        target.id: ast.literal_eval(node.value)
        for node in ops_tree.body
        if isinstance(node, ast.Assign)
        for target in node.targets
        if isinstance(target, ast.Name) and target.id in {"PROD_PROFILES", "PROFILE_NOTICE_MODELS", "NO_BUILD_TAG"}
    }
    assert "copilot-prod-neon-no-build" in ops_assigns["PROD_PROFILES"]
    assert "copilot-prod-neon-no-build" in ops_assigns["PROFILE_NOTICE_MODELS"]
    assert ops_assigns["NO_BUILD_TAG"] == NO_BUILD_TAG

    import ops
    import review_run

    parsed_ops = ops.build_parser().parse_args(["review-start", "--no-build", "--dry-run"])
    assert parsed_ops.no_build is True

    if os.name != "nt":
        server = FakeDagster()
        try:
            class ImageSandbox(Sandbox):
                def save(self) -> None:
                    for item in self.state.get("containers", []):
                        item["Image"] = "sha256:" + "2" * 64
                    super().save()

            sbx = ImageSandbox(tmp_path / "ops_sbx", server)
            (sbx.repo / "targets/appsec-multi-vuln").mkdir(parents=True)
            (sbx.repo / "targets/appsec-multi-vuln/main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
            (sbx.repo / "profiles").mkdir()
            for prof in ops.PROFILES:
                if prof != "dev":
                    (sbx.repo / "profiles" / f"{prof}.toml").write_text("# test\n", encoding="utf-8")
            fake_git = sbx.bin / "git"
            fake_git.write_text(
                "#!/usr/bin/env python3\nimport sys\nargs = sys.argv[1:]\n"
                "if args[2:] == ['rev-parse', '--show-toplevel']: print(args[1])\n"
                "elif args[2:] == ['rev-parse', 'HEAD']: print('1' * 40)\n"
                "elif args[2:4] == ['status', '--porcelain']: print('')\n"
                "else: sys.exit(1)\n",
                encoding="utf-8",
            )
            fake_git.chmod(0o755)
            sbx.stack(settings={ops.PROFILE_VARIABLE: "copilot-prod-neon"})
            server.runs()

            dry = sbx.run("review-start", "--no-build", "--dry-run")
            assert dry.returncode == 0, dry.stdout + dry.stderr
            assert "build:     disabled (--no-build; source-only)" in dry.stdout
            assert '"appsec/no_build": "true"' in dry.stdout

            launched = sbx.run("review-start", "--no-build", "--no-probe", "--id-wait", "0")
            assert launched.returncode == 0, launched.stdout + launched.stderr
            sub = review_run.read_submission(sbx.repo)
            assert sub is not None
            assert sub["identity"]["configuration"]["no_build"] is True
        finally:
            server.close()

    for ps1_name in ("stack-start", "stack-restart", "stack-rebuild", "review-start"):
        ps1_text = (ROOT / "scripts" / f"{ps1_name}.ps1").read_text(encoding="utf-8")
        assert "\r" not in ps1_text
        match = re.search(r"\[ValidateSet\(([^)]*)\)\]\[string\]\$Profile", ps1_text)
        assert match is not None
        assert re.findall(r"'([^']+)'", match.group(1)) == list(PROFILES)
    assert "[switch]$NoBuild" in (ROOT / "scripts/review-start.ps1").read_text(encoding="utf-8")

    schema_path = ROOT / "docs/schemas/final-report/final-report-v4.schema.json"
    assert (
        hashlib.sha256(schema_path.read_bytes()).hexdigest()
        == FINAL_REPORT_SCHEMA_SHA256["final-report-v4.schema.json"]
    )
    schema_doc = json.loads(schema_path.read_text(encoding="utf-8"))
    prof_enum = schema_doc["properties"]["provenance"]["properties"]["configuration_profile"]["properties"]["name"]["enum"]
    assert "copilot-prod-neon-no-build" in prof_enum

    p = cli.parser()
    assert p.parse_args(["start", "--target", "t", "--no-build"]).no_build is True
    assert p.parse_args(["quick-review", "t", "--no-build"]).no_build is True
    assert p.parse_args(["run", "job_target_catalog", "--no-build"]).no_build is True

    cfg_path = _stage_checkout(tmp_path)
    target = tmp_path / "target_repo"
    target.mkdir()
    (target / "app.py").write_text("print(1)\n", encoding="utf-8")

    seen_configs: list[Any] = []

    class RecordingGraphRunner:
        def __init__(self, config: Any, jobs: Any, **_kw: Any) -> None:
            seen_configs.append(config)

        def plan(self, run_id: str, *_a: Any, **_kw: Any) -> list[Any]:
            return []

        def run(
            self,
            *,
            target_root: Path | None = None,
            source_fingerprint: str | None = None,
            run_id: str | None = None,
            **_kw: Any,
        ) -> dict[str, Any]:
            rid = run_id or "2026-12-16-0099"
            rroot = seen_configs[-1].runtime.runs_dir / rid
            rroot.mkdir(parents=True, exist_ok=True)
            JobRunner(seen_configs[-1])._bind_configuration(
                rroot, target_root=target_root or target, source_fingerprint=source_fingerprint or ("c" * 64)
            )
            return {"run_id": rid, "status": "SUCCEEDED", "decisions": [], "jobs": {}}

    monkeypatch.setattr(cli, "GraphRunner", RecordingGraphRunner)
    assert cli.main(["--config", str(cfg_path), "start", "--target", str(target), "--no-build"]) == 0
    assert seen_configs[-1].no_build is True

    assert cli.main(["--config", str(cfg_path), "plan-resume", "--run-id", "2026-12-16-0099", "--target", str(target)]) == 0
    assert seen_configs[-1].no_build is True
    assert cli.main(["--config", str(cfg_path), "resume", "--run-id", "2026-12-16-0099", "--target", str(target)]) == 0
    assert seen_configs[-1].no_build is True


def test_project_build_sanitizer_build_and_codeql_planning_under_no_build(tmp_path: Path) -> None:
    cfg = load_config(ROOT / "appsec-review.toml", profile="copilot-prod-neon", overlay="", no_build=True)
    assert cfg.build_capture.mode is ProcessingMode.DISABLED

    unit_desc = {
        "build_unit_id": "native-cmake-root",
        "family": "native",
        "root": ".",
        "build_system": "cmake",
        "descriptor_package": {
            "documents": [{"path": "CMakeLists.txt", "sha256": "1" * 64, "content": "project(demo C)\n"}],
            "inventory": [],
            "gaps": [],
        },
    }
    facts = facts_from_build_unit(unit_desc)
    decision = evaluate_applicability(
        feature=ProcessingFeature.BUILD_CAPTURE,
        policy=cfg.build_capture.mode.value,
        facts=facts,
        configuration_sha256=cfg.resolved_sha256,
    )
    assert decision.action is ApplicabilityAction.SKIP
    assert decision.disposition is ProcessingDisposition.SKIPPED_POLICY
    assert decision.reason_code is ReasonCode.POLICY_DISABLED

    run_root = tmp_path / "2026-12-16-0101"
    target = tmp_path / "target"
    target.mkdir(parents=True)
    (target / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    snapshot = "d" * 64

    lb_attempt = run_root / "jobs/job_language_build/default/attempt_0001"
    atomic_json(
        lb_attempt / "out/topology_refinement_inputs/topology-refinement.json",
        {"schema": "appsec-review/topology-refinement/1", "units": []},
    )
    ba_db = lb_attempt / "out/build_actions/build-actions.sqlite"
    ba_db.parent.mkdir(parents=True, exist_ok=True)
    sqlite3.connect(ba_db).close()
    manifest_path = lb_attempt / "publish_handoff/acceptance/language-build-attempt_0001.json"
    write_manifest(manifest_path, run_id=run_root.name, target_snapshot=snapshot, target_root=target, indexes=[])
    lb_receipts = [
        {
            "schema": "appsec-review/language-build-receipt/2",
            "build_unit_id": "native-cmake-root",
            "family": "native",
            "root": ".",
            "build_system": "cmake",
            "artifacts": [],
            "commands": [],
            "processing_decisions": [decision.as_dict()],
            "terminal_status": "SKIPPED_POLICY",
            "gaps": [],
        },
        {
            "schema": "appsec-review/language-build-receipt/2",
            "build_unit_id": "python-app",
            "family": "python",
            "root": "pyapp",
            "build_system": "pyproject",
            "artifacts": [],
            "commands": [],
            "processing_decisions": [],
            "terminal_status": "SKIPPED_POLICY",
            "gaps": [],
        },
    ]
    lb_doc = lb_attempt / "out/language_build_receipts/accepted-language-builds.json"
    atomic_json(
        lb_doc,
        {
            "schema": "appsec-review/language-build-handoff/2",
            "source_fingerprint": snapshot,
            "receipts": lb_receipts,
        },
    )
    write_fixture_handoff(
        run_root,
        lb_attempt / "handoff.json",
        {
            "job_id": "job_language_build",
            "attempt_id": "attempt_0001",
            "completion_status": "SUCCEEDED",
            "outputs": {
                "acceptance.publish_handoff": {
                    "artifact": sanitizer_job._artifact(run_root, lb_doc),
                    "index_manifest": sanitizer_job._artifact(run_root, manifest_path),
                }
            },
            "outcomes": {"disposition": "complete", "gap_count": 0, "retry_required": False},
            "upstream_handoff_sha256": {},
        },
        target_snapshot=snapshot,
    )

    container_invocations: list[Any] = []

    def forbidden_executor(*args: Any, **kwargs: Any) -> Any:
        container_invocations.append((args, kwargs))
        raise AssertionError("sanitizer build must not invoke any container when build_capture is disabled")

    san_job = sanitizer_job.build_job(executor_factory=forbidden_executor)
    san_attempt = run_root / "jobs" / sanitizer_job.JOB_ID / "default" / "attempt_0001"
    san_job_cfg = replace(cfg.job(sanitizer_job.JOB_ID), build_capture=cfg.build_capture)
    job_ctx = JobContext(
        run_id=run_root.name,
        attempt_id="attempt_0001",
        trigger="unit",
        repository_root=ROOT,
        run_root=run_root,
        attempt_root=san_attempt,
        metadata_root=tmp_path / "metadata",
        orchestration={"system": "unit", "run_id": "no-build-test"},
        config=san_job_cfg,
        events=EventLog(san_attempt / "logs/events.jsonl"),
        target_root=target,
        source_fingerprint=snapshot,
        produces=sanitizer_job.PRODUCES,
        consumes=sanitizer_job.CONSUMES,
    )
    san_outputs: dict[str, Any] = {}
    for unit in san_job.units:
        step, task = unit.unit_id.split(".")
        udir = san_attempt / task / step
        udir.mkdir(parents=True, exist_ok=True)
        san_outputs[unit.unit_id] = unit.handler(UnitContext(job_ctx, unit.unit_id, step, task, udir, san_outputs))

    assert container_invocations == []
    assert san_outputs["load.accepted_native"]["planned"] == []
    assert san_outputs["load.accepted_native"]["terminal_status"] == "SKIPPED_POLICY"
    assert san_outputs["build.units"]["terminal_status"] == "SKIPPED_POLICY"
    assert san_outputs["acceptance.publish_handoff"]["terminal_status"] == "SKIPPED_POLICY"
    assert san_outputs["build.units"]["gaps"] == []
    san_summary = json.loads(
        (run_root / san_outputs["acceptance.publish_handoff"]["artifact"]["path"]).read_text(encoding="utf-8")
    )
    assert san_summary["disposition"] == "SKIPPED_POLICY"
    native_skip = next(u for u in san_summary["not_applicable_units"] if u["build_unit_id"] == "native-cmake-root")
    assert native_skip["disposition"] == "SKIPPED_POLICY"

    files = (
        {"path": "src/main.c", "sha256": "1" * 64, "size_bytes": 42},
        {"path": "pyapp/server.py", "sha256": "2" * 64, "size_bytes": 64},
        {"path": "web/index.js", "sha256": "3" * 64, "size_bytes": 50},
        {"path": ".github/workflows/ci.yml", "sha256": "4" * 64, "size_bytes": 80},
    )
    plan = build_codeql_plan(
        source_fingerprint=snapshot,
        files=files,
        receipts=lb_receipts,
        supported_extractors=("cpp", "python", "javascript", "actions"),
        source_image_id="sha256:" + "9" * 64,
        projects=({"root": "pyapp"}, {"root": "web"}),
        configuration_sha256=cfg.resolved_sha256,
        build_capture_disabled=True,
    )
    assert plan.gaps == ()
    scope_langs = {scope.language: scope for scope in plan.scopes}
    assert set(scope_langs) == {"python", "javascript", "actions"}
    for scope in plan.scopes:
        assert scope.mode == "none"
        assert scope.commands_permitted is False
    cpp_na = [entry for entry in plan.non_applicable if entry["language"] == "cpp"]
    assert len(cpp_na) == 1 and cpp_na[0]["status"] == "SKIPPED_POLICY"
    cpp_decisions = [d for d in plan.decisions if d["language"] == "cpp"]
    assert len(cpp_decisions) == 1 and cpp_decisions[0]["disposition"] == "SKIPPED_POLICY"


def test_funnel_and_reports_surface_no_build_source_only_condition(tmp_path: Path) -> None:
    cfg = load_config(ROOT / "appsec-review.toml", profile="copilot-prod-neon-no-build", overlay="")
    runs_dir = tmp_path / "runs"
    bound_cfg = replace(
        cfg,
        runtime=replace(cfg.runtime, runs_dir=runs_dir, metadata_dir=runs_dir / "metadata"),
    )
    run_root = runs_dir / "2026-12-16-0202"
    run_root.mkdir(parents=True)
    target = tmp_path / "target"
    target.mkdir()
    JobRunner(bound_cfg)._bind_configuration(run_root, target_root=target, source_fingerprint="e" * 64)

    funnel = compute_run_funnel(run_root)
    assert funnel["build_mode"] == "disabled"
    assert funnel["context_condition"] == "source_only"

    md_section = "\n".join(render_funnel_markdown_section(funnel))
    assert "build mode `disabled` (`source_only`)" in md_section

    enabled_cfg = load_config(ROOT / "appsec-review.toml", profile="copilot-prod-neon", overlay="")
    enabled_root = runs_dir / "2026-12-16-0203"
    enabled_root.mkdir(parents=True)
    JobRunner(
        replace(enabled_cfg, runtime=replace(enabled_cfg.runtime, runs_dir=runs_dir, metadata_dir=runs_dir / "metadata"))
    )._bind_configuration(enabled_root, target_root=target, source_fingerprint="e" * 64)
    enabled_funnel = compute_run_funnel(enabled_root)
    assert enabled_funnel["build_mode"] == "enabled"
    assert enabled_funnel["context_condition"] == "build_context"

    verified = verified_document()
    gate = gate_classify.gate_document(FINAL_PUBLICATION_GATE_SCHEMA, verified, gate_classify.classify(verified))
    report = build_report(
        gate,
        gate_handoff={"path": "jobs/g/handoff.json", "sha256": "5" * 64},
        gate_document={"path": "jobs/g/gate.json", "sha256": "6" * 64},
        configuration_profile={"name": "copilot-prod-neon-no-build", "sha256": cfg.profile_sha256},
        run_funnel=funnel,
    )
    assert report["effectiveness_funnel"]["build_mode"] == "disabled"
    assert report["effectiveness_funnel"]["context_condition"] == "source_only"
    assert SchemaSet(ROOT / "docs/schemas/final-report").errors("final-report-v4", report) == []

    rep_funnel = compute_report_funnel(report)
    assert rep_funnel["build_mode"] == "disabled"
    assert rep_funnel["context_condition"] == "source_only"

    md_report = render_markdown(report, evidence_ids=16, gap_ids=16)
    assert "build mode `disabled` (`source_only`" in md_report

    exec_doc = executive_document(report, ())
    assert "Build mode: disabled (source_only / --no-build)" in repr(exec_doc)

    html = render_executive_html(report, ())
    assert 'data-build-mode="disabled">Build Mode: Source-Only (--no-build)</span>' in html
    assert "Build: source_only" in html
