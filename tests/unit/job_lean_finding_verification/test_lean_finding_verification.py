"""Focused (<10s) unit tests for `job_lean_finding_verification`, guidance, response contracts, and sound verdicts."""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import replace
from datetime import datetime, timezone
import json
from pathlib import Path
from types import MappingProxyType
from typing import Any

import pytest

from appsec_review.config import JobConfig, StepConfig, TaskConfig, load_config
from appsec_review.guidance import load_registry, load_runtime_skill, render_prompt, verify_bundle
from appsec_review.guidance.skills import RUNTIME_AUDIENCE, front_matter, runtime_skill_records
from appsec_review.guidance.workers import SPECIALIZED_WORKERS, publish_worker_guidance, worker_bundle
from appsec_review.inference import (
    ModelOutputError,
    ModelRequest,
    ModelResult,
    ProviderError,
    compile_request_response_contract,
)
from appsec_review.inference.request import plan_prompt
from appsec_review.inference.response_contract import compile_response_contract
from appsec_review.inference.response_remediation import (
    REMEDIATION_STARTED_EVENT,
    REMEDIATION_SUCCEEDED_EVENT,
)
from appsec_review.interchange import ProducerStatus
from appsec_review.jobs.job_lean_finding_verification import (
    CHECK_FILENAME,
    CONSUMES,
    JOB_ID,
    LEAN_FINDING_RESULTS,
    LEAN_FINDING_VERIFICATION_SUMMARY,
    LEAN_FINDING_WITNESSES,
    LEAN_VERIFICATION_CELLS,
    PRODUCES,
    TOPOLOGY,
    build_job,
    obligations,
)
from appsec_review.lean import (
    LEAN_COUNTEREXAMPLE_WITNESS_SCHEMA,
    LEAN_FINDING_RESULT_SCHEMA,
    LEAN_FINDING_VERIFICATION_SUMMARY_SCHEMA,
    LEAN_FORMALIZATION_COVERAGE_SCHEMA,
    LEAN_FORMALIZATION_SUMMARY_SCHEMA,
    LEAN_OBLIGATION_PROPOSAL_SCHEMA,
    LeanCommandOutcome,
    validate_lean_document,
)
from appsec_review.observability.events import PipelineLog
from appsec_review.runtime import JobRunner
from appsec_review.runtime.artifacts import (
    flip_current_symlink,
    resolve_artifact_inputs,
    resolve_current_attempt,
    seal_tree,
    unseal_tree,
    write_instance_status,
)
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.storage import atomic_json, file_sha256
from tests.issue_stream_support import GOES_ON, claim_ids, every_case

ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture(autouse=True)
def _unseal_tmp_on_teardown(tmp_path: Path):
    yield
    if tmp_path.exists():
        unseal_tree(tmp_path)


def make_job_runner(
    tmp_path: Path,
    settings_overrides: Mapping[str, Any] | None = None,
) -> JobRunner:
    base_cfg = load_config(ROOT / "appsec-review.toml")
    steps = MappingProxyType({
        step_id: StepConfig(
            step_id=step_id,
            workers=2 if step_id in {"formulate", "check"} else 1,
            settings=MappingProxyType({}),
            tasks=MappingProxyType({
                task_id: TaskConfig(task_id=task_id, workers=1, settings=MappingProxyType({}))
                for task_id in task_ids
            }),
        )
        for step_id, task_ids in TOPOLOGY.items()
    })
    default_settings: dict[str, Any] = {
        "enabled": True,
        "workers": 2,
        "max_candidates": 64,
        "require_leanchecker": True,
        "enable_model_formulation": True,
    }
    if settings_overrides:
        default_settings.update(dict(settings_overrides))
    lean_job_cfg = JobConfig(
        job_id=JOB_ID,
        name="lean_finding_verification",
        workers=2,
        schedule=None,
        settings=MappingProxyType(default_settings),
        steps=steps,
    )
    runtime_cfg = replace(
        base_cfg.runtime,
        runs_dir=tmp_path / "runs",
        data_dir=tmp_path / "data",
        metadata_dir=tmp_path / "runs" / "metadata",
    )
    cfg = replace(
        base_cfg,
        runtime=runtime_cfg,
        jobs=MappingProxyType({**base_cfg.jobs, JOB_ID: lean_job_cfg}),
    )
    return JobRunner(cfg, oom_guard=False)


def seed_minimal_index_manifest(run_root: Path) -> None:
    if (run_root / "jobs" / "job_review_data_indexing" / "default" / "current").exists():
        return
    seed_upstream_attempt(
        run_root,
        "job_review_data_indexing",
        files={
            "index_manifest/retrieval-manifest.json": {
                "schema": "appsec-review/retrieval-manifest/2",
                "run_id": run_root.name,
                "target_snapshot": "f" * 64,
                "target_root": str(run_root),
                "indexes": [],
                "upstream_manifests": [],
            }
        },
    )


def seed_upstream_attempt(
    run_root: Path,
    job_id: str,
    *,
    terminal_status: str = "SUCCEEDED",
    files: Mapping[str, Any] = MappingProxyType({}),
    dirs: Mapping[str, Mapping[str, str]] = MappingProxyType({}),
) -> Path:
    if job_id != "job_review_data_indexing":
        seed_minimal_index_manifest(run_root)
    attempt_dir = run_root / "jobs" / job_id / "default" / "attempt_0001"
    out_dir = attempt_dir / "out"
    out_dir.mkdir(parents=True, exist_ok=True)
    for rel_file, payload in files.items():
        dest = out_dir / rel_file
        dest.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(payload, (dict, list)):
            atomic_json(dest, payload)
        elif isinstance(payload, bytes):
            dest.write_bytes(payload)
        else:
            dest.write_text(str(payload), encoding="utf-8")
    for rel_dir, dir_files in dirs.items():
        base = out_dir / rel_dir
        base.mkdir(parents=True, exist_ok=True)
        for sub_rel, text in dir_files.items():
            target_f = base / sub_rel
            target_f.parent.mkdir(parents=True, exist_ok=True)
            target_f.write_text(text, encoding="utf-8")
    seal_tree(out_dir)
    stamp = datetime.now(timezone.utc).isoformat()
    write_instance_status(
        attempt_dir,
        run_id=run_root.name,
        job_id=job_id,
        instance="default",
        attempt_id="attempt_0001",
        terminal_status=terminal_status,
        started_at=stamp,
        completed_at=stamp,
        duration_ms=5,
    )
    flip_current_symlink(attempt_dir.parent, "attempt_0001")
    return attempt_dir


def formalization_summary_fixture(
    run_id: str,
    *,
    status: str = "verified",
    cache_published: bool = True,
) -> dict[str, Any]:
    present = status != "not_applicable"
    return {
        "schema": LEAN_FORMALIZATION_SUMMARY_SCHEMA,
        "run_id": run_id,
        "status": status,
        "formalization_present": present,
        "formalization_root": "formalization" if present else None,
        "lake_package_dir": "formalization/LEAN" if present else None,
        "toolchain": "leanprover/lean4:v4.37.1" if present else None,
        "package_name": "TargetSpec" if present else None,
        "roots": ["TargetSpec"] if present else [],
        "excerpt_checks": {
            "script_present": present,
            "total": 2 if present else 0,
            "matched": 2 if status == "verified" else 0,
            "mismatched": 0,
            "missing_files": 0,
        },
        "build_verified": status == "verified",
        "leanchecker_verified": status == "verified",
        "axiom_audit": {
            "checked": status == "verified",
            "passed": status == "verified",
            "forbidden_axioms_found": [],
            "declarations_audited": 4 if status == "verified" else 0,
        },
        "negative_controls": [],
        "cache_published": cache_published if present else False,
        "counts": {
            "modeled_files_count": 2 if present else 0,
            "excluded_files_count": 1 if present else 0,
            "unsupported_files_count": 0,
            "laws_count": 2 if present else 0,
            "gaps_count": 0 if status != "degraded" else 1,
        },
        "gaps": ["formalization degraded"] if status == "degraded" else [],
    }


def formalization_coverage_fixture(run_id: str) -> dict[str, Any]:
    return {
        "schema": LEAN_FORMALIZATION_COVERAGE_SCHEMA,
        "run_id": run_id,
        "status": "available",
        "files": [
            {
                "path": "src/axis.cpp",
                "coverage_status": "Partial",
                "model_fidelity": "whole_value_model",
                "excerpt_verified": True,
                "expected_sha256": "a" * 64,
                "observed_sha256": "a" * 64,
                "modeled_line_ranges": [[1, 60]],
                "laws": ["L-AxisOrder"],
                "lean_modules": ["TargetSpec.Axis"],
                "notes": "Whole-value coordinate swap model.",
            },
            {
                "path": "src/clamp.cpp",
                "coverage_status": "Partial",
                "model_fidelity": "whole_value_model",
                "excerpt_verified": True,
                "expected_sha256": "b" * 64,
                "observed_sha256": "b" * 64,
                "modeled_line_ranges": [[10, 50]],
                "laws": ["L-ClampBounds"],
                "lean_modules": ["TargetSpec.Clamp"],
                "notes": "Verified whole-value clamping implementation.",
            },
            {
                "path": "src/session_proj.cpp",
                "coverage_status": "Partial",
                "model_fidelity": "projection",
                "excerpt_verified": True,
                "expected_sha256": "c" * 64,
                "observed_sha256": "c" * 64,
                "modeled_line_ranges": [[1, 80]],
                "laws": ["L-SessionState"],
                "lean_modules": ["TargetSpec.SessionProj"],
                "notes": "Abstract state projection omitting allocator side effects.",
            },
            {
                "path": "src/codec.cpp",
                "coverage_status": "Excluded",
                "model_fidelity": "unmodeled",
                "excerpt_verified": False,
                "expected_sha256": None,
                "observed_sha256": None,
                "modeled_line_ranges": [],
                "laws": [],
                "lean_modules": [],
                "notes": "Excluded binary codec.",
            },
        ],
        "laws": [
            {
                "law_id": "L-AxisOrder",
                "lean_modules": ["TargetSpec.Axis"],
                "summary": "Coordinate axis ordering preserves (x, y) identity when unswapped.",
            },
            {
                "law_id": "L-ClampBounds",
                "lean_modules": ["TargetSpec.Clamp"],
                "summary": "Clamped byte output never exceeds 255.",
            },
        ],
        "whole_value_models": [
            {
                "symbols": ["axis_transform", "clamp_byte"],
                "lean_modules": ["TargetSpec.Axis", "TargetSpec.Clamp"],
                "assumptions": "Pure integer arithmetic without side effects.",
            }
        ],
        "projections": [
            {
                "symbols": ["session_step"],
                "lean_modules": ["TargetSpec.SessionProj"],
                "assumptions": "Projects session state tag only.",
            }
        ],
    }


def lake_cache_fixture() -> dict[str, str]:
    return {
        "lakefile.lean": "import Lake\nopen Lake DSL\npackage TargetSpec\n",
        "lean-toolchain": "leanprover/lean4:v4.37.1\n",
        "TargetSpec/Axis.lean": (
            "namespace TargetSpec\n"
            "structure Point2D where\n  x : Nat\n  y : Nat\n  deriving DecidableEq\n"
            "def Admitted (p : Point2D) : Prop := p.x < 10 ∧ p.y < 10\n"
            "instance (p : Point2D) : Decidable (Admitted p) := inferInstanceAs (Decidable (_ ∧ _))\n"
            "def swapAxes (p : Point2D) : Point2D := { x := p.y, y := p.x }\n"
            "end TargetSpec\n"
        ),
        "TargetSpec/Clamp.lean": (
            "namespace TargetSpec\n"
            "def clampByte (n : Nat) : Nat := min n 255\n"
            "theorem clampByte_le (n : Nat) : clampByte n ≤ 255 := Nat.min_le_right n 255\n"
            "end TargetSpec\n"
        ),
        "TargetSpec/SessionProj.lean": (
            "namespace TargetSpec\n"
            "def stepValid (s : Nat) : Bool := s ≤ 10\n"
            "end TargetSpec\n"
        ),
        ".lake/build/lib/TargetSpec/Axis.olean": "sealed-olean-placeholder",
    }


def seed_review_findings(
    run_root: Path,
    findings_spec: Sequence[Mapping[str, Any]],
) -> None:
    fp_files: dict[str, Any] = {}
    fp_list: list[dict[str, str]] = []
    claims: list[dict[str, Any]] = []
    relations: dict[str, list[dict[str, Any]]] = {}

    for idx, spec in enumerate(findings_spec, start=1):
        cid = str(spec["claim_id"])
        fp_id = str(spec.get("finding_package_id") or f"finding_package-{idx:064d}")
        fp_doc = {
            "schema": "appsec-review/finding-package/2",
            "finding_package_id": fp_id,
            "claim_id": cid,
            "state": spec.get("state", "confirmed"),
            "title": spec.get("title", cid),
            "direct_evidence": [f"rel-{idx}"],
            "analyst_assessed_evidence": [],
        }
        raw_fp_bytes = json.dumps(fp_doc, sort_keys=True, separators=(",", ":")).encode("utf-8") + b"\n"
        fp_sha = __import__("hashlib").sha256(raw_fp_bytes).hexdigest()
        fp_files[f"scores_and_findings/findings/{fp_id}.json"] = raw_fp_bytes
        fp_list.append({"finding_package_id": fp_id, "sha256": fp_sha})
        claims.append({
            "claim_id": cid,
            "state": spec.get("state", "confirmed"),
            "weakness_cwe": spec.get("cwe", "CWE-682"),
            "security_predicate": spec.get("security_predicate", "integer_error"),
            "statement": spec.get("statement", f"Property check for {cid}"),
            "affected_entities": [],
        })
        relations[cid] = [
            {
                "relation_id": f"rel-{idx}-{j}",
                "claim_id": cid,
                "kind": "supports",
                "locator": loc,
            }
            for j, loc in enumerate(spec["locators"], start=1)
        ]

    handoff_doc = {
        "schema": "appsec-review/inference-review-handoff/3",
        "run_id": run_root.name,
        "finding_packages": fp_list,
        "poc_candidates": [],
    }
    fp_files["scores_and_findings/inference-review-handoff.json"] = handoff_doc
    fp_files["claim_ledger/projection.json"] = {
        "schema": "appsec-review/claim-projection/1",
        "claims": claims,
        "relations": relations,
    }
    fp_files["accepted_scope/accepted-scope.json"] = {
        "schema": "appsec-review/inference-review-accepted-scope/1",
        "run_id": run_root.name,
    }
    seed_upstream_attempt(run_root, "job_inference_security_review", files=fp_files)


class FakeLeanRunner:
    """Deterministic offline double for `LeanContainerRunner`."""

    def __init__(
        self,
        *,
        axioms_by_decl: Mapping[str, Sequence[str]] | None = None,
        fail_decls: frozenset[str] = frozenset(),
    ) -> None:
        self.axioms_by_decl = {k: tuple(v) for k, v in (axioms_by_decl or {}).items()}
        self.fail_decls = fail_decls
        self.calls: list[tuple[tuple[str, ...], str]] = []

    def lean_flags(self) -> tuple[str, ...]:
        return ("-DwarningAsError=true", "-M", "3072", "-T", "200000")

    def execute(
        self,
        argv: Sequence[str],
        *,
        target_mount_dir: Path,
        scratch_dir: Path,
        working_directory: str = "/scratch",
        extra_mounts: Sequence[Any] = (),
        environment: Mapping[str, str] | None = None,
    ) -> LeanCommandOutcome:
        del target_mount_dir, working_directory, extra_mounts, environment
        argv_t = tuple(str(x) for x in argv)
        check_file = scratch_dir / CHECK_FILENAME
        module_text = check_file.read_text(encoding="utf-8") if check_file.is_file() else ""
        self.calls.append((argv_t, module_text))

        if argv_t[-1] == "leanchecker":
            return LeanCommandOutcome(
                ok=True,
                status="succeeded",
                exit_code=0,
                stdout="leanchecker replay ok\n",
                stderr="",
                receipt_path=None,
            )

        decl = ""
        for line in reversed(module_text.splitlines()):
            if line.startswith("#print axioms "):
                decl = line.removeprefix("#print axioms ").strip()
                break
        if decl in self.fail_decls:
            return LeanCommandOutcome(
                ok=False,
                status="nonzero_exit",
                exit_code=1,
                stdout="",
                stderr=f"{CHECK_FILENAME}:4:2: error: unsolved goals in {decl}\n",
                receipt_path=None,
                error_detail=f"unsolved goals in {decl}",
            )
        axioms = self.axioms_by_decl.get(decl, ("propext",))
        stdout_line = (
            f"'{decl}' does not depend on any axioms\n"
            if not axioms
            else f"'{decl}' depends on axioms: [{', '.join(axioms)}]\n"
        )
        return LeanCommandOutcome(
            ok=True,
            status="succeeded",
            exit_code=0,
            stdout=stdout_line,
            stderr="",
            receipt_path=None,
        )


def test_job_contract_and_guidance_bundle_registration(tmp_path: Path) -> None:
    job = build_job(repository_root=ROOT)
    assert job.job_id == "job_lean_finding_verification"
    assert job.produces == PRODUCES == (
        LEAN_FINDING_VERIFICATION_SUMMARY,
        LEAN_FINDING_RESULTS,
        LEAN_FINDING_WITNESSES,
        LEAN_VERIFICATION_CELLS,
    )
    assert job.consumes == CONSUMES
    assert job.dispatch is DispatchClass.REVIEW_GRAPH
    assert job.target_access is TargetAccess.ACCEPTED_EVIDENCE
    assert job.strict_gaps is False
    assert [u.unit_id for u in job.units] == [
        "load.select_candidates",
        "formulate.lean_obligations",
        "check.kernel_verify",
        "acceptance.publish_handoff",
    ]

    assert "lean_obligation" in SPECIALIZED_WORKERS
    worker = SPECIALIZED_WORKERS["lean_obligation"]
    assert (worker.job, worker.role, worker.task, worker.response, worker.citation, worker.skill) == (
        "job_lean_finding_verification",
        "lean_obligation_writer",
        "formulate_lean_obligation",
        LEAN_OBLIGATION_PROPOSAL_SCHEMA,
        "modeled_symbol",
        "lean-finding-verification",
    )

    registry = load_registry(ROOT)
    assert "lean_obligation_writer" in registry["roles"]
    skill_records = runtime_skill_records(registry)
    assert skill_records["lean-finding-verification"]["jobs"] == ("job_lean_finding_verification",)
    skill = load_runtime_skill(ROOT, "lean-finding-verification", job_id=JOB_ID, fallback_to_package=False)
    fm = front_matter(skill.text)
    assert fm["name"] == "lean-finding-verification" and fm["audience"] == RUNTIME_AUDIENCE

    bundle = worker_bundle(ROOT, "lean_obligation")
    assert verify_bundle(bundle) == bundle["sha256"]
    prompt = render_prompt(bundle)
    assert "Admitted" in prompt and "Meets" in prompt
    pinned_text, pinned_sha = publish_worker_guidance(
        ROOT,
        tmp_path / "run-guidance",
        "lean_obligation",
        model={"provider": "claude-cli", "model": "claude-sonnet-4-6", "reasoning": "high"},
    )
    assert len(pinned_sha) == 64 and "lean-finding-verification" in pinned_text


def test_response_contract_and_three_attempt_remediation(tmp_path: Path) -> None:
    contract = compile_response_contract(LEAN_OBLIGATION_PROPOSAL_SCHEMA, role="lean_obligation_writer")
    assert contract["response_schema"] == LEAN_OBLIGATION_PROPOSAL_SCHEMA
    assert contract["closed_json_object_only"] is True
    assert set(contract["enumerated_fields"]) >= {"disposition", "obligation_kind"}
    disp_spec = contract["enumerated_fields"]["disposition"]
    assert disp_spec["allowed"] == ["formulated", "unmodeled_scope", "insufficient_specification"]
    assert all(len(disp_spec["meanings"][k]) >= 20 for k in disp_spec["allowed"])
    kind_spec = contract["enumerated_fields"]["obligation_kind"]
    assert kind_spec["allowed"] == ["counterexample_witness", "safety_theorem", "none"]
    assert all(len(kind_spec["meanings"][k]) >= 20 for k in kind_spec["allowed"])
    assert any("sorry" in inv and "native_decide" in inv for inv in contract["relational_invariants"])

    runner = make_job_runner(tmp_path)
    run_id, run_root = runner.runs.create(datetime(2026, 12, 21, tzinfo=timezone.utc))
    seed_upstream_attempt(
        run_root,
        "job_lean_formalization",
        files={
            "lean_formalization_summary/summary.json": formalization_summary_fixture(run_id),
            "lean_formalization_coverage/coverage.json": formalization_coverage_fixture(run_id),
        },
        dirs={"lean_build_cache": lake_cache_fixture()},
    )
    seed_review_findings(
        run_root,
        [{"claim_id": "claim-axis-rem", "locators": ["src/axis.cpp:12-20"]}],
    )

    calls: list[ModelRequest] = []
    valid_proposal = {
        "schema": LEAN_OBLIGATION_PROPOSAL_SCHEMA,
        "disposition": "formulated",
        "obligation_kind": "counterexample_witness",
        "lean_imports": ["TargetSpec.Axis"],
        "declaration_name": "appsec_axis_witness",
        "lean_source": (
            "theorem appsec_axis_witness : ∃ p : TargetSpec.Point2D, "
            "TargetSpec.Admitted p ∧ TargetSpec.swapAxes p ≠ p := by\n"
            "  refine ⟨{ x := 1, y := 2 }, ?_, ?_⟩ <;> decide"
        ),
        "modeled_symbols": ["TargetSpec.Point2D", "TargetSpec.swapAxes"],
        "witness_bindings": [
            {
                "parameter": "p",
                "lean_value": "{ x := 1, y := 2 }",
                "concrete_summary": "Asymmetric point (1, 2) swapped to (2, 1).",
            }
        ],
        "rationale": "Constructive counterexample witness for coordinate swap.",
    }
    bad_sorry_and_enum = {
        **valid_proposal,
        "obligation_kind": "safety_theorem",
        "lean_source": "theorem appsec_axis_witness : True := by sorry",
    }

    def scripted_infer(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        assert compile_request_response_contract(req)["response_schema"] == LEAN_OBLIGATION_PROPOSAL_SCHEMA
        calls.append(req)
        n = len(calls)
        if n == 1:
            raise ModelOutputError(
                "malformed obligation JSON",
                raw_response='{"schema": "appsec-review/lean-obligation-proposal/1", broken',
                rejected_output='{"schema": "appsec-review/lean-obligation-proposal/1", broken',
                failure_class="no_json_object",
            )
        if n == 2:
            return ModelResult(bad_sorry_and_enum, raw_response=json.dumps(bad_sorry_and_enum))
        return ModelResult(valid_proposal, raw_response=json.dumps(valid_proposal))

    fake_lean = FakeLeanRunner()
    job = build_job(infer=scripted_infer, runner_factory=lambda: fake_lean, repository_root=ROOT)
    outcome = runner.run(job, run_id=run_id)

    assert outcome["status"]["terminal_status"] == ProducerStatus.SUCCEEDED.value
    assert len(calls) == 3
    assert calls[0].remediation_attempt == 0 and calls[0].repair_errors == ()
    rep1 = plan_prompt(calls[1])["repair"]
    assert rep1["attempt"] == 1 and rep1["fault_cause"] == "json_parse_error"
    assert "disposition" in rep1["expected_response_contract"]["enumerated_fields"]
    rep2 = plan_prompt(calls[2])["repair"]
    assert rep2["attempt"] == 2
    assert any("sorry" in err for err in rep2["validation_errors"])

    events, _ = PipelineLog(run_root).read()
    rem_events = [
        ev["event_type"]
        for ev in events
        if ev.get("event_type") in {REMEDIATION_STARTED_EVENT, REMEDIATION_SUCCEEDED_EVENT}
    ]
    assert rem_events == [
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_STARTED_EVENT,
        REMEDIATION_SUCCEEDED_EVENT,
    ]


def test_not_applicable_fast_path_when_formalization_absent(tmp_path: Path) -> None:
    runner = make_job_runner(tmp_path)
    run_id, run_root = runner.runs.create(datetime(2026, 12, 21, tzinfo=timezone.utc))
    seed_upstream_attempt(
        run_root,
        "job_lean_formalization",
        terminal_status="NOT_APPLICABLE",
        files={
            "lean_formalization_summary/summary.json": formalization_summary_fixture(
                run_id, status="not_applicable", cache_published=False
            ),
        },
    )

    def fail_if_called(*_a: Any, **_kw: Any) -> Any:
        pytest.fail("LLM or tool-lean must not be called when formalization is NOT_APPLICABLE")

    job = build_job(infer=fail_if_called, runner_factory=fail_if_called, repository_root=ROOT)
    outcome = runner.run(job, run_id=run_id)

    assert outcome["status"]["terminal_status"] == ProducerStatus.NOT_APPLICABLE.value
    current = resolve_current_attempt(run_root, JOB_ID, "default")
    assert current is not None and current.name == "attempt_0001"
    summary_inputs = resolve_artifact_inputs(run_root, LEAN_FINDING_VERIFICATION_SUMMARY)
    assert len(summary_inputs) == 1
    summary_doc = summary_inputs[0].read_json()
    assert validate_lean_document("lean-finding-verification-summary.schema.json", summary_doc, ROOT) == []
    assert summary_doc["status"] == "not_applicable"
    assert summary_doc["formalization_status"] == "not_applicable"
    assert summary_doc["counts"]["total_candidates"] == 0


def test_forked_findings_sound_epistemic_verdicts_and_excluded_fast_skip(tmp_path: Path) -> None:
    runner = make_job_runner(tmp_path)
    run_id, run_root = runner.runs.create(datetime(2026, 12, 21, tzinfo=timezone.utc))
    seed_upstream_attempt(
        run_root,
        "job_lean_formalization",
        files={
            "lean_formalization_summary/summary.json": formalization_summary_fixture(run_id),
            "lean_formalization_coverage/coverage.json": formalization_coverage_fixture(run_id),
        },
        dirs={"lean_build_cache": lake_cache_fixture()},
    )
    seed_review_findings(
        run_root,
        [
            {"claim_id": "claim-1-axis-swap", "locators": ["src/axis.cpp:15-25"]},
            {"claim_id": "claim-2-clamp-whole", "locators": ["src/clamp.cpp:18-30"]},
            {"claim_id": "claim-3-session-proj", "locators": ["src/session_proj.cpp:20-35"]},
            {"claim_id": "claim-4-excluded-codec", "locators": ["src/codec.cpp:40-55"]},
        ],
    )

    seen_llm_claims: list[str] = []

    def infer_by_claim(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        cid = str(req.summary["candidate_property"]["claim_id"])
        seen_llm_claims.append(cid)
        if cid == "claim-1-axis-swap":
            return ModelResult({
                "schema": LEAN_OBLIGATION_PROPOSAL_SCHEMA,
                "disposition": "formulated",
                "obligation_kind": "counterexample_witness",
                "lean_imports": ["TargetSpec.Axis"],
                "declaration_name": "witness_axis_swap",
                "lean_source": (
                    "theorem witness_axis_swap : ∃ p : TargetSpec.Point2D, "
                    "TargetSpec.Admitted p ∧ TargetSpec.swapAxes p ≠ p := by\n"
                    "  refine ⟨{ x := 1, y := 2 }, ?_, ?_⟩ <;> decide"
                ),
                "modeled_symbols": ["TargetSpec.swapAxes"],
                "witness_bindings": [
                    {
                        "parameter": "p",
                        "lean_value": "{ x := 1, y := 2 }",
                        "concrete_summary": "Point (1, 2) swaps to (2, 1).",
                    }
                ],
                "rationale": "Axis swap violates coordinate identity on asymmetric point (1, 2).",
            })
        if cid == "claim-2-clamp-whole":
            return ModelResult({
                "schema": LEAN_OBLIGATION_PROPOSAL_SCHEMA,
                "disposition": "formulated",
                "obligation_kind": "safety_theorem",
                "lean_imports": ["TargetSpec.Clamp"],
                "declaration_name": "safety_clamp_le_255",
                "lean_source": (
                    "theorem safety_clamp_le_255 : ∀ n : Nat, TargetSpec.clampByte n ≤ 255 := by\n"
                    "  intro n\n  exact TargetSpec.clampByte_le n"
                ),
                "modeled_symbols": ["TargetSpec.clampByte", "TargetSpec.clampByte_le"],
                "witness_bindings": [],
                "rationale": "Clamped value is bounded by 255 for all Nat inputs.",
            })
        if cid == "claim-3-session-proj":
            return ModelResult({
                "schema": LEAN_OBLIGATION_PROPOSAL_SCHEMA,
                "disposition": "formulated",
                "obligation_kind": "safety_theorem",
                "lean_imports": ["TargetSpec.SessionProj"],
                "declaration_name": "safety_session_proj",
                "lean_source": (
                    "theorem safety_session_proj : ∀ s : Nat, s ≤ 10 → TargetSpec.stepValid s = true := by\n"
                    "  intro s hs\n  simp [TargetSpec.stepValid, hs]"
                ),
                "modeled_symbols": ["TargetSpec.stepValid"],
                "witness_bindings": [],
                "rationale": "Projected session tag remains within bound.",
            })
        raise AssertionError(f"unexpected LLM call for excluded/unmodeled claim: {cid}")

    fake_lean = FakeLeanRunner()
    job = build_job(infer=infer_by_claim, runner_factory=lambda: fake_lean, repository_root=ROOT)
    outcome = runner.run(job, run_id=run_id)

    assert outcome["status"]["terminal_status"] == ProducerStatus.SUCCEEDED.value
    # Excluded file (`src/codec.cpp`) never called LLM or Lean!
    assert "claim-4-excluded-codec" not in seen_llm_claims
    assert sorted(seen_llm_claims) == [
        "claim-1-axis-swap",
        "claim-2-clamp-whole",
        "claim-3-session-proj",
    ]
    # 3 modeled obligations * (1 lean + 1 leanchecker) = 6 container commands
    assert len(fake_lean.calls) == 6

    summary_doc = resolve_artifact_inputs(run_root, LEAN_FINDING_VERIFICATION_SUMMARY)[0].read_json()
    assert validate_lean_document("lean-finding-verification-summary.schema.json", summary_doc, ROOT) == []
    assert summary_doc["status"] == "completed"
    assert summary_doc["counts"] == {
        "total_candidates": 4,
        "modeled_candidates": 3,
        "corroborated_count": 1,
        "refuted_source_proven_count": 1,
        "model_proven_assumed_count": 1,
        "unmodeled_count": 1,
        "inconclusive_count": 0,
        "witnesses_count": 1,
        "gaps_count": 0,
    }

    by_claim = {row["claim_id"]: row for row in summary_doc["items"]}
    assert by_claim["claim-1-axis-swap"]["verdict"] == "corroborated_by_counterexample"
    assert by_claim["claim-1-axis-swap"]["proof_strength"] == "COUNTEREXAMPLE_CHECKED"
    assert by_claim["claim-1-axis-swap"]["witness_ref"] is not None

    assert by_claim["claim-2-clamp-whole"]["verdict"] == "refuted_by_proof"
    assert by_claim["claim-2-clamp-whole"]["proof_strength"] == "SOURCE_PROPERTY_PROVEN"
    assert by_claim["claim-2-clamp-whole"]["correspondence_status"] == "EXCERPT_SHA256_VERIFIED"

    assert by_claim["claim-3-session-proj"]["verdict"] == "model_proven_correspondence_assumed"
    assert by_claim["claim-3-session-proj"]["proof_strength"] == "MODEL_PROVEN"
    assert by_claim["claim-3-session-proj"]["correspondence_status"] == "SOURCE_CORRESPONDENCE_ASSUMED"

    assert by_claim["claim-4-excluded-codec"]["verdict"] == "unmodeled_scope"
    assert by_claim["claim-4-excluded-codec"]["proof_strength"] == "NONE"
    assert by_claim["claim-4-excluded-codec"]["correspondence_status"] == "UNMODELED"

    witness_inputs = resolve_artifact_inputs(run_root, LEAN_FINDING_WITNESSES)
    assert len(witness_inputs) == 1
    w_doc = witness_inputs[0].read_json()
    assert w_doc["schema"] == LEAN_COUNTEREXAMPLE_WITNESS_SCHEMA
    assert validate_lean_document("lean-counterexample-witness.schema.json", w_doc, ROOT) == []
    assert w_doc["claim_id"] == "claim-1-axis-swap"
    assert w_doc["witness_bindings"][0]["lean_value"] == "{ x := 1, y := 2 }"
    assert file_sha256(witness_inputs[0].path) == by_claim["claim-1-axis-swap"]["witness_ref"]["sha256"]

    result_inputs = resolve_artifact_inputs(run_root, LEAN_FINDING_RESULTS)
    assert len(result_inputs) == 4
    for res_item in result_inputs:
        res_doc = res_item.read_json()
        assert res_doc["schema"] == LEAN_FINDING_RESULT_SCHEMA
        assert validate_lean_document("lean-finding-result.schema.json", res_doc, ROOT) == []


def test_sorryax_and_native_decide_safety_proofs_rejected_to_inconclusive(tmp_path: Path) -> None:
    runner = make_job_runner(tmp_path, {"workers": 1, "formulation_workers": 1})
    run_id, run_root = runner.runs.create(datetime(2026, 12, 21, tzinfo=timezone.utc))
    seed_upstream_attempt(
        run_root,
        "job_lean_formalization",
        files={
            "lean_formalization_summary/summary.json": formalization_summary_fixture(run_id),
            "lean_formalization_coverage/coverage.json": formalization_coverage_fixture(run_id),
        },
        dirs={"lean_build_cache": lake_cache_fixture()},
    )
    seed_review_findings(
        run_root,
        [
            {"claim_id": "claim-hidden-sorryax", "locators": ["src/clamp.cpp:15-20"]},
            {"claim_id": "claim-native-decide", "locators": ["src/axis.cpp:10-20"]},
        ],
    )

    def unsound_infer(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        cid = str(req.summary["candidate_property"]["claim_id"])
        if cid == "claim-hidden-sorryax":
            # Syntactically clean Lean text whose imported/macro proof relies on `sorryAx` at kernel axiom audit
            return ModelResult({
                "schema": LEAN_OBLIGATION_PROPOSAL_SCHEMA,
                "disposition": "formulated",
                "obligation_kind": "safety_theorem",
                "lean_imports": ["TargetSpec.Clamp"],
                "declaration_name": "thm_uses_hidden_sorryax",
                "lean_source": (
                    "theorem thm_uses_hidden_sorryax : ∀ n : Nat, TargetSpec.clampByte n ≤ 255 := by\n"
                    "  intro n\n  exact TargetSpec.clampByte_le n"
                ),
                "modeled_symbols": ["TargetSpec.clampByte"],
                "witness_bindings": [],
                "rationale": "Attempted theorem whose kernel axiom trace includes sorryAx.",
            })
        # Attempted `native_decide` in safety proof
        return ModelResult({
            "schema": LEAN_OBLIGATION_PROPOSAL_SCHEMA,
            "disposition": "formulated",
            "obligation_kind": "safety_theorem",
            "lean_imports": ["TargetSpec.Axis"],
            "declaration_name": "thm_native_decide",
            "lean_source": "theorem thm_native_decide : True := by native_decide",
            "modeled_symbols": ["TargetSpec.swapAxes"],
            "witness_bindings": [],
            "rationale": "Attempted native_decide proof.",
        })

    fake_lean = FakeLeanRunner(
        axioms_by_decl={"thm_uses_hidden_sorryax": ("propext", "sorryAx")},
    )
    job = build_job(infer=unsound_infer, runner_factory=lambda: fake_lean, repository_root=ROOT)
    outcome = runner.run(job, run_id=run_id)

    assert outcome["status"]["terminal_status"] == ProducerStatus.COMPLETED_WITH_GAPS.value
    summary_doc = resolve_artifact_inputs(run_root, LEAN_FINDING_VERIFICATION_SUMMARY)[0].read_json()
    by_claim = {row["claim_id"]: row for row in summary_doc["items"]}
    assert by_claim["claim-hidden-sorryax"]["verdict"] == "inconclusive"
    assert by_claim["claim-hidden-sorryax"]["proof_strength"] == "NONE"
    assert by_claim["claim-native-decide"]["verdict"] == "inconclusive"
    assert by_claim["claim-native-decide"]["proof_strength"] == "NONE"

    res_by_claim = {
        item.read_json()["claim_id"]: item.read_json()
        for item in resolve_artifact_inputs(run_root, LEAN_FINDING_RESULTS)
    }
    assert "sorryAx" in res_by_claim["claim-hidden-sorryax"]["forbidden_axioms"]
    assert summary_doc["counts"]["refuted_source_proven_count"] == 0
    assert summary_doc["counts"]["inconclusive_count"] == 2


def test_out_of_span_and_excerpt_mismatch_never_claim_source_property_proven(tmp_path: Path) -> None:
    runner = make_job_runner(tmp_path)
    run_id, run_root = runner.runs.create(datetime(2026, 12, 21, tzinfo=timezone.utc))
    cov = formalization_coverage_fixture(run_id)
    cov["files"].append({
        "path": "src/drifted.cpp",
        "coverage_status": "Partial",
        "model_fidelity": "whole_value_model",
        "excerpt_verified": False,
        "expected_sha256": "d" * 64,
        "observed_sha256": "e" * 64,
        "modeled_line_ranges": [[1, 40]],
        "laws": ["L-ClampBounds"],
        "lean_modules": ["TargetSpec.Clamp"],
        "notes": "Drifted excerpt digest.",
    })
    seed_upstream_attempt(
        run_root,
        "job_lean_formalization",
        files={
            "lean_formalization_summary/summary.json": formalization_summary_fixture(run_id),
            "lean_formalization_coverage/coverage.json": cov,
        },
        dirs={"lean_build_cache": lake_cache_fixture()},
    )
    seed_review_findings(
        run_root,
        [
            {"claim_id": "claim-outside-span", "locators": ["src/clamp.cpp:75-85"]},
            {"claim_id": "claim-excerpt-drift", "locators": ["src/drifted.cpp:10-20"]},
        ],
    )

    def safety_infer(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        cid = str(req.summary["candidate_property"]["claim_id"])
        decl = "thm_span" if cid == "claim-outside-span" else "thm_drift"
        return ModelResult({
            "schema": LEAN_OBLIGATION_PROPOSAL_SCHEMA,
            "disposition": "formulated",
            "obligation_kind": "safety_theorem",
            "lean_imports": ["TargetSpec.Clamp"],
            "declaration_name": decl,
            "lean_source": f"theorem {decl} : ∀ n : Nat, TargetSpec.clampByte n ≤ 255 := TargetSpec.clampByte_le",
            "modeled_symbols": ["TargetSpec.clampByte"],
            "witness_bindings": [],
            "rationale": "Model safety theorem.",
        })

    job = build_job(infer=safety_infer, runner_factory=FakeLeanRunner, repository_root=ROOT)
    outcome = runner.run(job, run_id=run_id)
    assert outcome["status"]["terminal_status"] == ProducerStatus.SUCCEEDED.value
    summary_doc = resolve_artifact_inputs(run_root, LEAN_FINDING_VERIFICATION_SUMMARY)[0].read_json()
    by_claim = {row["claim_id"]: row for row in summary_doc["items"]}

    assert by_claim["claim-outside-span"]["verdict"] == "model_proven_correspondence_assumed"
    assert by_claim["claim-outside-span"]["proof_strength"] == "MODEL_PROVEN"
    assert by_claim["claim-outside-span"]["correspondence_status"] == "SOURCE_CORRESPONDENCE_ASSUMED"

    assert by_claim["claim-excerpt-drift"]["verdict"] == "model_proven_correspondence_assumed"
    assert by_claim["claim-excerpt-drift"]["proof_strength"] == "MODEL_PROVEN"
    assert by_claim["claim-excerpt-drift"]["correspondence_status"] == "EXCERPT_MISMATCH"


def test_independent_club_promoted_and_claim_ledger_fallback_selection(tmp_path: Path) -> None:
    runner = make_job_runner(tmp_path)
    run_id, run_root = runner.runs.create(datetime(2026, 12, 21, tzinfo=timezone.utc))
    seed_upstream_attempt(
        run_root,
        "job_lean_formalization",
        files={
            "lean_formalization_summary/summary.json": formalization_summary_fixture(run_id),
            "lean_formalization_coverage/coverage.json": formalization_coverage_fixture(run_id),
        },
        dirs={"lean_build_cache": lake_cache_fixture()},
    )
    club_fp_id = "finding_package-" + "9" * 64
    club_fp_doc = {
        "schema": "appsec-review/finding-package/2",
        "finding_package_id": club_fp_id,
        "claim_id": "claim-club-promoted",
        "state": "confirmed",
        "title": "Club promoted clamp finding",
    }
    club_fp_rel = f"jobs/job_inference_security_review/default/attempt_0001/out/independent_club_verification/promoted/findings/{club_fp_id}.json"
    seed_upstream_attempt(
        run_root,
        "job_inference_security_review",
        files={
            "independent_club_verification/report.json": {
                "propositions": [{"claim_id": "claim-club-promoted", "state": "confirmed"}]},
            "independent_club_verification/promoted/findings/" + f"{club_fp_id}.json": club_fp_doc,
            "independent_club_verification/promoted/promoted-downstream.json": {
                "schema": "appsec-review/independent-club-promoted-downstream/1",
                "run_id": run_id,
                "items": [
                    {
                        "claim_id": "claim-club-promoted",
                        "finding_package_id": club_fp_id,
                        "state": "confirmed",
                        "weakness_cwe": "CWE-682",
                        "security_predicate": "integer_error",
                        "statement": "Club promoted clamp invariant",
                        "finding_package": {"path": club_fp_rel, "sha256": "0" * 64},
                        "locators": ["src/clamp.cpp:20-25"],
                    }
                ],
            },
            "claim_ledger/projection.json": {
                "schema": "appsec-review/claim-projection/1",
                "claims": [
                    {
                        "claim_id": "claim-ledger-fallback",
                        "state": "supported",
                        "weakness_cwe": "CWE-20",
                        "security_predicate": "other",
                        "statement": "Fallback ledger claim in excluded codec",
                        "affected_entities": [],
                    }
                ],
                "relations": {
                    "claim-ledger-fallback": [
                        {
                            "relation_id": "rel-fb-1",
                            "claim_id": "claim-ledger-fallback",
                            "kind": "supports",
                            "locator": "src/codec.cpp:12-16",
                        }
                    ]
                },
            },
        },
    )

    def club_infer(_req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        return ModelResult({
            "schema": LEAN_OBLIGATION_PROPOSAL_SCHEMA,
            "disposition": "formulated",
            "obligation_kind": "safety_theorem",
            "lean_imports": ["TargetSpec.Clamp"],
            "declaration_name": "thm_club_clamp",
            "lean_source": "theorem thm_club_clamp : ∀ n : Nat, TargetSpec.clampByte n ≤ 255 := TargetSpec.clampByte_le",
            "modeled_symbols": ["TargetSpec.clampByte"],
            "witness_bindings": [],
            "rationale": "Whole-value safety proof for club promoted finding.",
        })

    job = build_job(infer=club_infer, runner_factory=FakeLeanRunner, repository_root=ROOT)
    outcome = runner.run(job, run_id=run_id)
    assert outcome["status"]["terminal_status"] == ProducerStatus.SUCCEEDED.value
    summary_doc = resolve_artifact_inputs(run_root, LEAN_FINDING_VERIFICATION_SUMMARY)[0].read_json()
    by_claim = {row["claim_id"]: row for row in summary_doc["items"]}
    assert by_claim["claim-club-promoted"]["finding_package_id"] == club_fp_id
    assert by_claim["claim-club-promoted"]["verdict"] == "refuted_by_proof"
    assert by_claim["claim-ledger-fallback"]["finding_package_id"] is None
    assert by_claim["claim-ledger-fallback"]["verdict"] == "unmodeled_scope"


def test_only_issues_of_the_filtered_stream_are_candidates(tmp_path: Path) -> None:
    runner = make_job_runner(tmp_path)
    run_id, run_root = runner.runs.create(datetime(2026, 12, 21, tzinfo=timezone.utc))
    seed_upstream_attempt(run_root, "job_lean_formalization", files={
        "lean_formalization_summary/summary.json": formalization_summary_fixture(run_id),
        "lean_formalization_coverage/coverage.json": formalization_coverage_fixture(run_id),
    }, dirs={"lean_build_cache": lake_cache_fixture()})
    every_case(run_root).publish()
    runner.run(build_job(infer=None, runner_factory=FakeLeanRunner, repository_root=ROOT), run_id=run_id)
    summary = resolve_artifact_inputs(run_root, LEAN_FINDING_VERIFICATION_SUMMARY)[0].read_json()
    assert sorted(row["claim_id"] for row in summary["items"]) == claim_ids(GOES_ON)


@pytest.mark.parametrize("max_candidates,checked", [("all", 70), (3, 3)], ids=["all", "integer"])
def test_every_finding_is_checked_and_an_integer_limit_names_the_waiting_ones(
    tmp_path: Path, max_candidates: int | str, checked: int
) -> None:
    runner = make_job_runner(tmp_path, {"max_candidates": max_candidates})
    run_id, run_root = runner.runs.create(datetime(2026, 12, 21, tzinfo=timezone.utc))
    claims = [f"claim-{index:03d}" for index in range(70)]
    seed_upstream_attempt(
        run_root,
        "job_lean_formalization",
        files={
            "lean_formalization_summary/summary.json": formalization_summary_fixture(run_id),
            "lean_formalization_coverage/coverage.json": formalization_coverage_fixture(run_id),
        },
        dirs={"lean_build_cache": lake_cache_fixture()},
    )
    seed_upstream_attempt(run_root, "job_inference_security_review", files={"claim_ledger/projection.json": {
        "schema": "appsec-review/claim-projection/1", "relations": {},
        "claims": [{"claim_id": claim, "state": "supported", "weakness_cwe": "CWE-20", "statement": claim,
                    "security_predicate": "other", "affected_entities": []} for claim in claims]}})
    outcome = runner.run(build_job(infer=None, runner_factory=FakeLeanRunner, repository_root=ROOT), run_id=run_id)
    summary = resolve_artifact_inputs(run_root, LEAN_FINDING_VERIFICATION_SUMMARY)[0].read_json()
    assert [row["claim_id"] for row in summary["items"]] == claims[:checked]
    work = summary["work_accounting"]
    assert (work["total"], work["done"], work["failed"], work["waiting"]) == (70, checked, 0, 70 - checked)
    assert [row["id"] for row in work["unfinished"]] == claims[checked:]
    if checked < 70:
        assert outcome["status"]["terminal_status"] == ProducerStatus.COMPLETED_WITH_GAPS.value
        assert any(gap.startswith("lean_candidates_unfinished: 0 failed and 67 waiting of 70") for gap in summary["gaps"])


@pytest.mark.parametrize("room", [1_000_000, 16_000], ids=["all-fit", "part"])
def test_a_finding_in_more_than_64_files_names_every_file_and_counts_the_excerpts_without_room(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, room: int
) -> None:
    monkeypatch.setattr(obligations, "_read_source_lines_by_path", lambda _context, paths: {
        path: [f"int line_{number} = {number};" for number in range(1, 81)] for path in paths})
    runner = make_job_runner(tmp_path, {"models": {"default": {
        "provider": "copilot-sdk", "model": "claude-opus-5.6", "reasoning": "high", "max_input_tokens": room}}})
    run_id, run_root = runner.runs.create(datetime(2026, 12, 29, tzinfo=timezone.utc))
    seed_upstream_attempt(run_root, "job_lean_formalization", files={
        "lean_formalization_summary/summary.json": formalization_summary_fixture(run_id),
        "lean_formalization_coverage/coverage.json": formalization_coverage_fixture(run_id),
    }, dirs={"lean_build_cache": lake_cache_fixture()})
    # In sorted order the one modeled file comes after all the others.
    files = [*(f"src/a_{number:03d}.cpp" for number in range(70)), "src/clamp.cpp"]
    seed_review_findings(run_root, [{"claim_id": "claim-clamp", "locators": [f"{path}:10-20" for path in files]}])
    asked: list[ModelRequest] = []

    def infer(request: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        asked.append(request)
        return ModelResult({
            "schema": LEAN_OBLIGATION_PROPOSAL_SCHEMA, "disposition": "insufficient_specification",
            "obligation_kind": "none", "lean_imports": [], "declaration_name": None, "lean_source": None,
            "modeled_symbols": [], "witness_bindings": [], "rationale": "The model does not express this property."})

    runner.run(build_job(infer=infer, runner_factory=FakeLeanRunner, repository_root=ROOT), run_id=run_id)

    request, = asked
    result, = (item.read_json() for item in resolve_artifact_inputs(run_root, LEAN_FINDING_RESULTS))
    assert result["affected_files"] == request.summary["candidate_property"]["affected_files"] == files
    given = list(dict.fromkeys(excerpt["path"] for excerpt in request.summary["source_excerpts"]))
    assert given[0] == "src/clamp.cpp"
    size = len(json.dumps(plan_prompt(request), sort_keys=True))
    if room == 1_000_000:
        assert given[1:] == files[:-1] and "source_excerpts_left_out" not in request.summary
        assert not any("affected source files" in gap for gap in result["gaps"])
    else:
        missing = f"{71 - len(given)} of the 71 affected source files"
        assert 1 < len(given) < 71 and size <= room * 4
        assert request.summary["source_excerpts_left_out"] == f"{missing} had no room here"
        assert f"{missing} did not fit the prompt (max_input_tokens)" in result["gaps"]


_OPUS, _NEON, _HELIUM = "claude-opus-5.6", "gemini-4-neon", "gemini-helium"
_EVERY_MODEL = (_OPUS, _NEON, _HELIUM, "gemini-4-hydrogen", "claude-opus-5.5")


@pytest.mark.parametrize("stage", ["formulation", "kernel-repair"])
@pytest.mark.parametrize("refusing", [(_OPUS, _NEON), _EVERY_MODEL], ids=["answered", "all-refuse"])
def test_a_refused_obligation_goes_to_the_fallback_models(
    tmp_path: Path, stage: str, refusing: tuple[str, ...],
) -> None:
    runner = make_job_runner(tmp_path, {
        "models": {"default": {"provider": "copilot-sdk", "model": _OPUS, "reasoning": "high"}},
        "retry": {"max_attempts": 2, "retry_on_timeout": True, "retry_on_provider_error": True,
                  "retry_on_invalid_output": True},
    })
    run_id, run_root = runner.runs.create(datetime(2026, 12, 23, tzinfo=timezone.utc))
    seed_upstream_attempt(
        run_root,
        "job_lean_formalization",
        files={
            "lean_formalization_summary/summary.json": formalization_summary_fixture(run_id),
            "lean_formalization_coverage/coverage.json": formalization_coverage_fixture(run_id),
        },
        dirs={"lean_build_cache": lake_cache_fixture()},
    )
    seed_review_findings(run_root, [{"claim_id": "claim-axis", "locators": ["src/axis.cpp:12-20"]}])

    def proposal(name: str) -> dict[str, Any]:
        return {
            "schema": LEAN_OBLIGATION_PROPOSAL_SCHEMA, "disposition": "formulated",
            "obligation_kind": "counterexample_witness", "lean_imports": ["TargetSpec.Axis"],
            "declaration_name": name,
            "lean_source": (
                f"theorem {name} : ∃ p : TargetSpec.Point2D, "
                "TargetSpec.Admitted p ∧ TargetSpec.swapAxes p ≠ p := by\n"
                "  refine ?{ x := 1, y := 2 }, ?_, ?_? <;> decide"
            ),
            "modeled_symbols": ["TargetSpec.swapAxes"],
            "witness_bindings": [{"parameter": "p", "lean_value": "{ x := 1, y := 2 }",
                                  "concrete_summary": "Point (1, 2) swaps to (2, 1)."}],
            "rationale": "Counterexample for the coordinate swap.",
        }

    refused_stage: list[ModelRequest] = []

    def models(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        if (stage == "kernel-repair") != bool(req.remediation_attempt):
            return ModelResult(proposal("does_not_compile"))
        refused_stage.append(req)
        if req.model in refusing:
            raise ProviderError(
                "The model returned no content because the response was blocked by content filtering.",
                retryable=True, code="content_filter")
        return ModelResult(proposal("axis_witness"), served_model=req.model)

    fake_lean = FakeLeanRunner(fail_decls=frozenset({"does_not_compile"}))
    runner.run(build_job(infer=models, runner_factory=lambda: fake_lean, repository_root=ROOT), run_id=run_id)

    answered = _HELIUM if refusing != _EVERY_MODEL else None
    # Every model gets the unchanged request once, although the job allows two attempts.
    assert [req.model for req in refused_stage] == list(_EVERY_MODEL if answered is None else _EVERY_MODEL[:3])
    assert {plan_prompt(req) == plan_prompt(refused_stage[0]) for req in refused_stage} == {True}

    name = "formulation-receipt.json" if stage == "formulation" else "kernel-receipt.json"
    receipt = json.loads(next((run_root / "jobs" / JOB_ID).rglob(name)).read_text(encoding="utf-8"))
    assert receipt["refusal_fallback"] == {
        "requested_model": _OPUS, "answered_model": answered, "refused_models": list(refusing), "failed_models": []}

    item, = resolve_artifact_inputs(run_root, LEAN_FINDING_RESULTS)
    finding = item.read_json()
    assert (finding["verdict"] == "inconclusive") == (answered is None)
    assert any(", ".join(_EVERY_MODEL) in gap for gap in finding["gaps"]) == (answered is None)

    events, _ = PipelineLog(run_root).read()
    ended = [event["details"]["model"] for event in events if event["event_type"] == "MODEL_CALL_COMPLETED"]
    assert ended == ([_OPUS] if stage == "kernel-repair" else []) + [req.model for req in refused_stage]
