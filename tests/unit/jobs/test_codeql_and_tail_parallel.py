"""Wave-19 Chunk 59 focused regressions: CodeQL & tail publication parallelism."""
from __future__ import annotations

import copy
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import threading
import time
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.codeql.runtime import CodeQLImage, action_resources
from appsec_review.config import load_config
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.job_codeql_analysis import build_codeql_plan, job as codeql_job
from appsec_review.jobs.job_dossier_publication import JOB_ID as DOSSIER_JOB_ID, build_job as build_dossier_job
from appsec_review.jobs.job_dossier_publication import inputs as dossier_inputs
from appsec_review.jobs.job_dossier_publication.job import (
    CONSUMES as DOSSIER_CONSUMES,
    PRODUCES as DOSSIER_PRODUCES,
    TOPOLOGY as DOSSIER_TOPOLOGY,
    verify_publication,
)
from appsec_review.jobs.job_final_report_publication import build_job as build_final_report_job
from appsec_review.jobs.job_openvex_export import dependencies as openvex_deps, inputs as openvex_inputs, job as openvex_job
from appsec_review.jobs.job_openvex_export.contracts import ExportError
from appsec_review.jobs.job_remediation_planning import build_job as build_remediation_planning_job
from appsec_review.observability import EventLog
from appsec_review.orchestration.topology import upstream_closure, wave1_dependencies
from appsec_review.reporting.dossier_render import render_dossier
from appsec_review.reporting.executive_candidates import CANDIDATE_IDS
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    SourceLocation,
    write_manifest,
)
from appsec_review.runtime import JobContext
from appsec_review.runtime.registry import builtin_registry
from appsec_review.runtime.resources import Reservation, reserve_execution
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.shared import reference
from tests.codeql_database_support import archive_workspace, record_query_selection
from tests.dossier_fixture import seed as dossier_seed, settings as dossier_settings
from tests.openvex_input_support import AcceptedInputDisk
from tests.test_openvex_job_units import ExportUnits
from tests.unit.job_codeql_analysis.test_coverage_closure import (
    REQUIRED as CODEQL_REQUIRED,
    SeededExecutor,
    _catalog_input,
    _publish_input,
)
from tests.unit.job_codeql_analysis.test_handlers import _make_unit as _make_codeql_unit
from tests.unit.job_final_report_publication.test_report_and_render import _candidate_job_fixture

REPO_ROOT = Path(__file__).resolve().parents[3]


def test_codeql_analysis_starts_without_unconsumed_p4_jobs_and_poc_parallels_remediation() -> None:
    registry = builtin_registry()
    registered = set(registry.job_ids())
    deps = wave1_dependencies(registered)
    assert deps is not None

    codeql = registry.build("job_codeql_analysis")
    codeql_closure = set(upstream_closure("job_codeql_analysis", deps, registered))
    unconsumed_p4 = {
        "job_debug_symbol_indexing",
        "job_artifact_security_analysis",
        "job_change_context_analysis",
        "job_post_build_security_assessment",
        "job_clang_static_analysis",
        "job_cpg_analysis",
        "job_svf_alias_analysis",
    }
    assert unconsumed_p4.isdisjoint(codeql.consumed_jobs)
    assert unconsumed_p4.isdisjoint(codeql.schedule_after)
    assert unconsumed_p4.isdisjoint(codeql_closure)

    required_codeql_upstreams = {
        "job_target_catalog",
        "job_language_build",
        "job_evidence_collection",
        "job_tree_sitter_ast",
        "job_cpp_compiled_analysis",
    }
    assert required_codeql_upstreams <= codeql_closure

    remediation = build_remediation_planning_job()
    assert "job_poc_generation" not in remediation.schedule_after
    assert "job_poc_generation" not in remediation.consumed_jobs
    assert deps["job_poc_generation"] == ("job_lean_finding_verification",)
    assert deps["job_remediation_planning"] == ("job_inference_security_review",)
    assert "job_poc_generation" not in upstream_closure("job_remediation_planning", deps, registered)
    assert {"job_poc_generation", "job_remediation_planning"} <= set(
        upstream_closure("job_dossier_publication", deps, registered)
    )
    assert {"job_poc_generation", "job_remediation_planning"} <= set(
        upstream_closure("job_final_publication_gate", deps, registered)
    )


def test_codeql_export_runs_three_scopes_at_once_when_the_budget_holds_their_reservations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from appsec_review.config.codeql import CodeQLExecutionMode

    shipped = load_config(REPO_ROOT / "appsec-review.toml")
    budget = shipped.review_policy.resources
    assert (budget.cpu, budget.memory_mb, budget.io_slots) == (12, 16384, 6)

    shipped_settings = shipped.job("job_codeql_analysis").typed_settings
    assert shipped_settings.concurrency >= 3
    export_runtime = codeql_job._export_execution_settings(shipped_settings)
    exp_threads, exp_ram = action_resources(export_runtime, "export")
    export_reservation = Reservation(exp_threads, exp_ram + 1024 + budget.staging_memory_mb)
    assert (exp_threads, exp_ram) == (6, 8192)
    assert export_reservation.cpu <= budget.cpu
    assert export_reservation.memory_mb <= budget.memory_mb
    assert 3 * export_reservation.io_slots <= budget.io_slots
    roomy = replace(budget, cpu=3 * export_reservation.cpu, memory_mb=3 * export_reservation.memory_mb)

    unit = _make_codeql_unit(tmp_path)
    unit.job.review_policy = replace(shipped.review_policy, resources=roomy)
    root, target = unit.job.run_root, unit.job.target_root
    repo_files = {
        "app/main.py": "def handle_py(x):\n    return x\n",
        "web/app.js": "export function handleJs(x) { return x; }\n",
        "svc/app.rb": "def handle_rb(x)\n  x\nend\n",
    }
    for rel, body in repo_files.items():
        fpath = target / rel
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text(body, encoding="utf-8")

    unit.job.source_fingerprint = source_fingerprint(target)
    unit.job.evidence_target_snapshot = unit.job.source_fingerprint
    unit.job.config.job_id = "job_codeql_analysis"
    unit.job.upstream_handoffs = {}

    langs = dict(shipped_settings.languages)
    for lang in ("python", "javascript", "ruby"):
        langs[lang] = replace(langs[lang], additional_queries=(), custom_queries=())
    langs["actions"] = replace(langs["actions"], enabled=False, mode=CodeQLExecutionMode.DISABLED)
    unit.job.config.typed_settings = replace(
        shipped_settings,
        preinstalled_runtimes=(),
        languages=langs,
    )
    settings = unit.job.config.typed_settings

    for producer in CODEQL_REQUIRED:
        if producer == "job_language_build":
            doc = root / "jobs/job_language_build/default/attempt_0001/out/language_build_receipts/accepted-language-builds.json"
            atomic_json(
                doc,
                {
                    "schema": "appsec-review/language-build-handoff/2",
                    "source_fingerprint": unit.job.source_fingerprint,
                    "receipts": [],
                },
            )
            _publish_input(unit, producer, {"acceptance.publish_handoff": {"artifact": reference(root, doc)}})
        elif producer == "job_target_catalog":
            _catalog_input(unit)
        else:
            _publish_input(unit, producer, {})

    catalog = codeql_job.load_target_catalog(root, intake_target_root=False)
    build = codeql_job.load_accepted_language_build(root)
    plan = build_codeql_plan(
        source_fingerprint=unit.job.source_fingerprint,
        files=catalog.files,
        projects=catalog.projects,
        receipts=build["receipts"],
        supported_extractors=("python", "javascript", "ruby"),
        source_image_id=settings.source_image_id,
        language_modes={k: (v.mode.value if v.enabled else "disabled") for k, v in settings.languages.items()},
    )
    assert len(plan.scopes) == 3
    plan_path = unit.job.attempt_root / "out/codeql_plan_and_summary/plan.json"
    atomic_json(plan_path, plan.as_dict())

    obs_path = root / "data/indices/observations/export-parallel-seeds.sqlite"
    builder = IndexBuilder(
        obs_path,
        name="observations",
        shard_id="export-parallel-seeds",
        target_snapshot=unit.job.source_fingerprint,
        fingerprint="d" * 64,
    )
    for rel in repo_files:
        sha = file_sha256(target / rel)
        ident = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, unit.job.source_fingerprint, {"path": rel})
        builder.add_entity(
            EntityRecord(
                ident,
                rel,
                "semgrep.seed",
                "seed",
                {"tool_id": "tool-semgrep", "category": "source_sast", "native_severity": "HIGH"},
                SourceLocation(unit.job.source_fingerprint, rel, sha, 0, 10, 1, 1, 1, 10, {}, "exact", 1.0),
            )
        )
    obs_sha = builder.build()
    shard = IndexIdentity(
        "observations",
        "appsec-review/retrieval-index/2",
        obs_sha,
        "d" * 64,
        obs_path.relative_to(root).as_posix(),
        {"job": "job_evidence_collection"},
        (),
        "export-parallel-seeds",
    )
    manifest = root / "data/indices/manifests/upstream.json"
    write_manifest(manifest, run_id=unit.job.run_id, target_snapshot=unit.job.source_fingerprint, target_root=target, indexes=[shard])
    unit.job.input_manifest_path, unit.job.input_manifest_sha256 = manifest, file_sha256(manifest)
    ref = reference(root, manifest)
    _publish_input(unit, "job_evidence_collection", {"publish.main": {"index_manifest": ref}}, artifacts=[reference(root, obs_path)])
    unit._stored["plan.inventory"] = {"plan": reference(root, plan_path), "upstream_manifests": [ref]}
    unit.job.orchestration = {"system": "unit", "run_id": "codeql-export-parallel"}
    atomic_json(
        unit.job.attempt_root / "claim.json",
        {
            "run_id": unit.job.run_id,
            "job_id": "job_codeql_analysis",
            "attempt_id": unit.job.attempt_id,
            "attempt_path": unit.job.attempt_root.relative_to(root).as_posix(),
            "orchestration": unit.job.orchestration,
        },
    )

    image = CodeQLImage(
        "appsec-review/codeql-runtime-image/2",
        "fixture",
        settings.source_image_id,
        settings.source_image_id,
        "fixture:1",
        settings.source_image_id,
        "fixture:1",
        "10001:10001",
        "codeql-rel-1",
        "runner-rel-1",
        False,
        "manifest.json",
    )
    monkeypatch.setattr(codeql_job, "_resolve_image", lambda *_a, **_kw: (image, b"", b""))
    monkeypatch.setattr(codeql_job, "_make_workspace_accessible", lambda *_a, **_kw: None)
    codeql_job._PRECOMPILED.clear()

    lock = threading.Lock()
    export_barrier = threading.Barrier(3, timeout=5.0)
    active_exports = 0
    max_concurrent_exports = 0
    seen_export_args: list[tuple[int, int]] = []

    class ConcurrentExportEngine:
        def __init__(self, *, image: Any, run_root: Path, settings: Any, **_kw: Any) -> None:
            self.settings = settings

        def execute(self, action: str, argv: tuple[str, ...], *, scratch_root: Path, database_source: Path | None = None) -> Any:
            nonlocal active_exports, max_concurrent_exports
            threads, ram_mb = action_resources(self.settings, action)
            with reserve_execution(
                cpu=str(threads),
                memory=f"{ram_mb + 1024}m",
                action=f"codeql.{action}",
                timeout_seconds=60,
            ):
                if action == "database":
                    lang = argv[argv.index("--language") + 1]
                    db = scratch_root / "database"
                    db.mkdir(parents=True, exist_ok=True)
                    (db / "codeql-database.yml").write_text(f"primaryLanguage: {lang}\n", encoding="utf-8")
                    archive_workspace(scratch_root)
                    atomic_json(scratch_root / "executions/database/receipt.json", {"schema": "appsec-review/codeql-execution/2", "action": "database"})
                    return SimpleNamespace(exit_code=0, timed_out=False, duration_ms=1, stdout_truncated=False, stderr_truncated=False)
                if action == "query":
                    atomic_json(
                        scratch_root / "sarif/results.sarif",
                        {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "CodeQL"}}, "results": []}]},
                    )
                    record_query_selection(scratch_root)
                    atomic_json(scratch_root / "executions/query/receipt.json", {"schema": "appsec-review/codeql-execution/2", "action": "query"})
                    return SimpleNamespace(exit_code=0, timed_out=False, duration_ms=1, stdout_truncated=False, stderr_truncated=False)
                if action == "compile":
                    lang = argv[argv.index("--language") + 1]
                    return SeededExecutor({}, [], language=lang).execute(action, argv, scratch_root=scratch_root)
                if action == "export":
                    values = dict(zip(argv[::2], argv[1::2]))
                    lang = values["--language"]
                    with lock:
                        active_exports += 1
                        max_concurrent_exports = max(max_concurrent_exports, active_exports)
                        seen_export_args.append((int(values["--threads"]), int(values["--ram"])))
                    try:
                        export_barrier.wait()
                        with lock:
                            max_concurrent_exports = max(max_concurrent_exports, active_exports)
                        fname = {"python": "app/main.py", "javascript": "web/app.js", "ruby": "svc/app.rb"}[lang]
                        helper = SeededExecutor({(fname, 1, 1): ["fn"]}, [["fn", fname, 1, 1, 0]], language=lang)
                        return helper.execute(action, argv, scratch_root=scratch_root)
                    finally:
                        with lock:
                            active_exports -= 1
                raise AssertionError(f"unexpected action: {action}")

    monkeypatch.setattr(codeql_job, "CodeQLExecutor", ConcurrentExportEngine)
    from appsec_review.storage import shared

    with shared.publication_scope(unit.job):
        out = codeql_job.build_job().units[1].handler(unit)

    assert [item["export_status"] for item in out["exports"]] == ["SUCCEEDED", "SUCCEEDED", "SUCCEEDED"]
    assert max_concurrent_exports >= 3
    assert seen_export_args == [(6, 8192), (6, 8192), (6, 8192)]


def _build_six_dossier_fixture(root: Path, monkeypatch: pytest.MonkeyPatch) -> Any:
    def _write(name: str, value: Any) -> dict[str, str]:
        path = root / "data" / "seed" / name
        atomic_json(path, value)
        return artifact_ref(root, path)

    base_source = dossier_seed(root)
    packages = []
    claims = []
    relations_by_claim: dict[str, list[dict[str, Any]]] = {}

    for idx in range(6):
        finding = copy.deepcopy(base_source["finding"])
        claim = copy.deepcopy(base_source["claim"])
        claim_id = f"claim-{idx:02d}"
        pkg_id = f"fpkg-{idx:02d}"
        finding["claim_id"] = claim["claim_id"] = claim_id
        finding["finding_package_id"] = pkg_id
        finding["title"] = f"Confirmed finding {idx}"
        claim["statement"] = f"Validated finding statement {idx}."
        rels = copy.deepcopy(base_source["relations"])
        f_ref = _write(f"finding-{idx}.json", finding)
        finding.update(f_ref)
        packages.append(finding)
        claims.append(claim)
        relations_by_claim[claim_id] = rels

    projection_ref = _write("projection.json", {"claims": claims, "relations": relations_by_claim})
    manifest = _write("manifest.json", {"run_id": root.name, "indexes": []})
    scope = _write("scope.json", {"manifest_path": manifest["path"], "manifest_sha256": manifest["sha256"]})
    review_ref = _write("review.json", {"run_id": root.name})
    review_doc = {"job_id": dossier_inputs.REVIEW_JOB, "outputs": {"scope.accept_manifest": {"artifact": scope}}}
    review_path = root / "data" / "seed" / "review-job.json"
    atomic_json(review_path, review_doc)
    review_job_ref = artifact_ref(root, review_path)
    accepted = {
        dossier_inputs.REVIEW_JOB: SimpleNamespace(
            path=review_job_ref["path"], sha256=review_job_ref["sha256"], handoff=review_doc
        )
    }
    monkeypatch.setattr(dossier_inputs, "accepted_handoff", lambda _r, j: accepted.get(j))

    verified = {
        "run_id": root.name,
        "packages": packages,
        "inputs": {
            "projection": projection_ref,
            "review_handoff": review_ref,
            "job_handoff": {"path": review_job_ref["path"], "sha256": review_job_ref["sha256"]},
        },
        "review": {"ledger_head_sha256": "a" * 64, "configuration_sha256": "b" * 64},
    }

    class _Core:
        def read_excerpt(self, *, identity: str, context_lines: int) -> dict[str, Any]:
            return {"results": base_source["excerpts"], "coverage_gaps": [], "truncated": False}

    return SimpleNamespace(root=root, verified=verified, core=_Core())


def test_dossier_publication_renders_six_dossiers_in_parallel_byte_identically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from appsec_review.reporting.dossier_render import (
        RECEIPT_SCHEMA,
        render_dossier_markdown,
        template_identity,
    )
    from appsec_review.reporting.dossiers import dossier_document
    from appsec_review.reporting.html import render_html
    from appsec_review.reporting.latex import render_latex
    from appsec_review.storage import canonical_json

    pdf_payload = b"%PDF-1.5\n" + b"deterministic-dossier-pdf " * 4 + b"\n%%EOF\n"
    tpl_dir = REPO_ROOT / "containers" / "report" / "latex" / "template"
    tpl_ident = template_identity(tpl_dir)

    def _run_mode(sub_name: str, *, max_workers: int, latency_base: float) -> tuple[bytes, dict[str, Any], int, float]:
        run_root = tmp_path / sub_name / "run-1"
        fx = _build_six_dossier_fixture(run_root, monkeypatch)
        lock = threading.Lock()
        active = 0
        peak = 0
        first_start: float | None = None
        last_end: float = 0.0

        def _renderer(r_root: Path, out_dir: Path, model: Any, *, settings: Any, repository_root: Path) -> dict[str, Any]:
            nonlocal active, peak, first_start, last_end
            pkg_id = str(model["finding"]["finding_package_id"])
            idx = int(pkg_id.rsplit("-", 1)[-1])
            with lock:
                if first_start is None:
                    first_start = time.monotonic()
                active += 1
                peak = max(peak, active)
            try:
                if latency_base > 0:
                    time.sleep(latency_base - idx * 0.005)
                out_dir.mkdir(parents=True, exist_ok=True)
                doc = dossier_document(model)
                json_p = out_dir / "dossier.json"
                tex_p = out_dir / "dossier.tex"
                md_p = out_dir / "dossier.md"
                html_p = out_dir / "dossier.html"
                pdf_p = out_dir / "dossier.pdf"
                rec_p = out_dir / "receipt.json"
                json_p.write_bytes(canonical_json(model))
                tex_p.write_bytes(f"% {model['dossier_id']}\n".encode("utf-8"))
                md_p.write_bytes(render_dossier_markdown(model).encode("utf-8"))
                html_p.write_bytes(render_html(doc).encode("utf-8"))
                pdf_p.write_bytes(pdf_payload)
                files = {
                    "json": artifact_ref(r_root, json_p),
                    "latex": artifact_ref(r_root, tex_p),
                    "pdf": artifact_ref(r_root, pdf_p),
                }
                formats = {
                    "markdown": artifact_ref(r_root, md_p),
                    "html": artifact_ref(r_root, html_p),
                }
                receipt = {
                    "schema": RECEIPT_SCHEMA,
                    "dossier_id": model["dossier_id"],
                    "run_id": model["run_id"],
                    "status": "rendered",
                    "visibility": "protected_developer",
                    "files": files,
                    "additional_formats": formats,
                    "renderer": model["renderer"],
                    "source_date_epoch": 0,
                    "template": tpl_ident,
                    "tool": {"id": "tool-report-latex", "tag": settings.image_tag, "image_id": settings.image_id},
                    "settings_sha256": settings.settings_sha256(),
                    "execution": None,
                    "gaps": [],
                    "policy": {
                        "network": "none",
                        "shell_escape": False,
                        "input_read_only": True,
                        "template_read_only": True,
                        "generated_code_execution": "not_performed_by_policy",
                    },
                }
                rec_p.write_bytes(canonical_json(receipt))
                return {
                    "dossier_id": model["dossier_id"],
                    "kind": model["kind"],
                    "finding": model["finding"],
                    "status": "rendered",
                    "files": {**files, "receipt": artifact_ref(r_root, rec_p)},
                    "gap_ids": sorted(set(model["gaps"])),
                }
            finally:
                with lock:
                    active -= 1
                    last_end = time.monotonic()

        cfg = SimpleNamespace(
            job_id=DOSSIER_JOB_ID,
            settings=dossier_settings(render_pdf=True, max_dossiers=10).identity(),
            steps=DOSSIER_TOPOLOGY,
            step=lambda key: SimpleNamespace(tasks=DOSSIER_TOPOLOGY[key]),
        )
        attempt = run_root / "jobs" / DOSSIER_JOB_ID / "default" / "attempt_0001"
        attempt.mkdir(parents=True, exist_ok=True)
        ctx = JobContext(
            run_id=run_root.name,
            attempt_id="attempt_0001",
            trigger="test",
            repository_root=REPO_ROOT,
            run_root=run_root,
            attempt_root=attempt,
            metadata_root=attempt,
            orchestration={},
            config=cfg,
            events=EventLog(attempt / "events.jsonl"),
            produces=DOSSIER_PRODUCES,
            consumes=DOSSIER_CONSUMES,
        )
        job = build_dossier_job(
            repository_root=REPO_ROOT,
            review_loader=lambda *_a, **_kw: SimpleNamespace(document=fx.verified),
            core_factory=lambda *_a: fx.core,
            renderer=_renderer,
            max_workers=max_workers,
        )
        load_out = job.units[0].handler(SimpleNamespace(job=ctx, unit_id="load.verify_inputs", unit_root=attempt / "load", output=lambda _k: {}))
        t0 = time.monotonic()
        create_out = job.units[1].handler(SimpleNamespace(job=ctx, unit_id="dossiers.create", unit_root=attempt / "create", output={"load.verify_inputs": load_out}.__getitem__))
        elapsed = (last_end - first_start) if first_start is not None else (time.monotonic() - t0)
        pub_out = job.units[2].handler(SimpleNamespace(job=ctx, unit_id="acceptance.publish_handoff", unit_root=attempt / "publish", output={"load.verify_inputs": load_out, "dossiers.create": create_out}.__getitem__))
        result = {"failed_units": [], "outputs": {"acceptance.publish_handoff": pub_out}}
        assert not result["failed_units"], result
        pub_ref = result["outputs"]["acceptance.publish_handoff"]["artifact"]
        manifest_bytes = (run_root / pub_ref["path"]).read_bytes()
        summary = read_bound_json(run_root, pub_ref)
        verify_publication(run_root, summary)
        return manifest_bytes, summary, peak, elapsed

    par_bytes, par_summary, par_peak, par_elapsed = _run_mode("parallel", max_workers=4, latency_base=0.12)
    ser_bytes, ser_summary, ser_peak, _ser_elapsed = _run_mode("serial", max_workers=1, latency_base=0.0)

    assert par_peak >= 3
    assert par_elapsed < 0.40, f"expected concurrent 2-wave dossier render <0.40s, got {par_elapsed:.3f}s"
    assert ser_peak == 1
    assert par_bytes == ser_bytes
    assert [item["finding"]["finding_package_id"] for item in par_summary["items"]] == [
        f"fpkg-{i:02d}" for i in range(6)
    ]
    assert par_summary == ser_summary


def test_final_report_publication_renders_pdfs_concurrently_and_byte_identically(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from appsec_review.container_runtime.executor import CommandOutcome, ContainerExecutor

    image_id = "sha256:" + "ab" * 32
    pdf_bytes = b"%PDF-1.5\n" + b"executive-parallel-pdf " * 4 + b"\n%%EOF\n"

    def _run_report_mode(sub_name: str, *, max_workers: int, sleep_s: float) -> tuple[dict[str, Any], Path, int]:
        fx, _dossier = _candidate_job_fixture(tmp_path / sub_name, monkeypatch, render_pdf=True)
        lock = threading.Lock()
        active = 0
        peak = 0

        class _Exec(ContainerExecutor):
            def _docker_bind_source(self, path: Path) -> Path:
                return path

        def _factory(catalog: Any, root: Path) -> ContainerExecutor:
            def _runner(argv: Any, _timeout: int) -> CommandOutcome:
                nonlocal active, peak
                if argv[1:3] == ("image", "inspect"):
                    return CommandOutcome(0, image_id.encode("utf-8"), b"")
                if "run" in argv:
                    mounts = [argv[i + 1] for i, val in enumerate(argv) if val == "--mount"]
                    spec = next(item for item in mounts if "dst=/scratch" in item)
                    scratch = Path(spec.split("src=", 1)[1].split(",dst=")[0])
                    with lock:
                        active += 1
                        peak = max(peak, active)
                    try:
                        if sleep_s > 0:
                            jitter = 0.02 if scratch.name == "scratch" else 0.0
                            time.sleep(sleep_s + jitter)
                        (scratch / "report.log").write_bytes(b"xelatex log\n")
                        (scratch / "report.pdfinfo.txt").write_bytes(b"Pages: 5\n")
                        (scratch / "report.pdf").write_bytes(pdf_bytes)
                    finally:
                        with lock:
                            active -= 1
                    return CommandOutcome(0, b"ok", b"")
                return CommandOutcome(0, b"", b"")

            return _Exec(catalog, root, runner=_runner)

        built = build_final_report_job(repository_root=REPO_ROOT, executor_factory=_factory, max_workers=max_workers)
        outputs: dict[str, Any] = {}
        for unit in built.units:
            outputs[unit.unit_id] = unit.handler(fx.unit(unit.unit_id, outputs))
        return outputs, fx.root, peak

    par_outputs, par_root, par_peak = _run_report_mode("par", max_workers=4, sleep_s=0.06)
    ser_outputs, ser_root, ser_peak = _run_report_mode("ser", max_workers=1, sleep_s=0.0)

    assert par_peak >= 3
    assert ser_peak == 1
    assert par_outputs["acceptance.publish_handoff"]["terminal_status"] == "SUCCEEDED"
    assert par_outputs["report.render_pdf"]["pdf_sha256"] == ser_outputs["report.render_pdf"]["pdf_sha256"]
    for cid in CANDIDATE_IDS:
        assert (
            par_outputs["report.render_pdf"]["executive_candidates"][cid]["pdf_sha256"]
            == ser_outputs["report.render_pdf"]["executive_candidates"][cid]["pdf_sha256"]
        )
        par_rec = (par_root / par_outputs["report.render_pdf"]["executive_candidates"][cid]["files"]["latex"]["path"]).read_bytes()
        ser_rec = (ser_root / ser_outputs["report.render_pdf"]["executive_candidates"][cid]["files"]["latex"]["path"]).read_bytes()
        assert par_rec == ser_rec


def test_openvex_export_reuses_verified_load_payload_while_preserving_independent_acceptance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tests.test_openvex_metrics import (
        _DEPENDENCY_JOB,
        _dependency,
        _patch_historical_immutable_pins,
        _produced_reachability,
    )

    _patch_historical_immutable_pins(monkeypatch)
    disk = AcceptedInputDisk(tmp_path, monkeypatch)
    _, dep_accepted = _dependency(disk, document=_produced_reachability(disk, scenario="reachable"))
    units = ExportUnits(disk)
    pins = {
        openvex_inputs.GATE_JOB: disk.gate_job_ref["sha256"],
        openvex_inputs.REVIEW_JOB: disk.review_job_ref["sha256"],
        _DEPENDENCY_JOB: dep_accepted["sha256"],
    }

    reprove_calls = 0
    dep_proj_calls = 0
    orig_reprove = openvex_job.reprove_inputs
    orig_dep_proj = openvex_deps.dependency_projection

    def _counting_reprove(*args: Any, **kwargs: Any) -> Any:
        nonlocal reprove_calls
        reprove_calls += 1
        return orig_reprove(*args, **kwargs)

    def _counting_dep_proj(*args: Any, **kwargs: Any) -> Any:
        nonlocal dep_proj_calls
        dep_proj_calls += 1
        return orig_dep_proj(*args, **kwargs)

    monkeypatch.setattr(openvex_job, "reprove_inputs", _counting_reprove)
    monkeypatch.setattr(openvex_deps, "dependency_projection", _counting_dep_proj)

    with openvex_inputs.pinned_upstream_scope(pins):
        load_out = units.execute("load.verify_inputs")
        assert reprove_calls == 0
        assert dep_proj_calls == 1
        assert "dependency_projection" in load_out
        staged_path = disk.root / load_out["dependency_projection"]["path"]
        assert staged_path.is_file()
        assert hashlib.sha256(staged_path.read_bytes()).hexdigest() == load_out["dependency_projection"]["sha256"]

        asm_out = units.execute("export.assemble")
        # export.assemble must reuse load's verified payload + dependency projection without re-proving!
        assert reprove_calls == 0
        assert dep_proj_calls == 1
        assert asm_out["dependencies"] is not None

        pub_out = units.execute("acceptance.publish_handoff")
        # acceptance.publish_handoff must still independently re-prove inputs and dependency projection!
        assert reprove_calls == 1
        assert dep_proj_calls == 2
        assert pub_out["terminal_status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}

        # Tampering with the published VEX document must still fail acceptance closed.
        doc_path = disk.root / asm_out["document"]["path"]
        original_doc = doc_path.read_bytes()
        doc_path.write_bytes(original_doc + b" ")
        with pytest.raises(ExportError):
            units.execute("acceptance.publish_handoff")
        doc_path.write_bytes(original_doc)

        # Tampering with an upstream gate input after export.assemble must also fail acceptance closed.
        gate_path = disk.root / disk.gate_ref["path"]
        gate_path.write_bytes(gate_path.read_bytes() + b" ")
        with pytest.raises(ExportError):
            units.execute("acceptance.publish_handoff")
