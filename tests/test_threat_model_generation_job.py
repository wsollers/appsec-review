"""Pure contract, configuration, and admissibility helpers for job_threat_model_generation.

Whole-job JobRunner integration cases live in
``tests/integration/job_threat_model_generation/test_threat_model_jobrunner.py``; direct
unit-level contract and handler suites live under ``tests/unit/job_threat_model_generation/``.
"""
from __future__ import annotations

from pathlib import Path
import shutil
from typing import Any

import pytest

from appsec_review.cli import main
from appsec_review.config import load_config
from appsec_review.jobs.job_threat_model_generation.job import CONSUMES, PRODUCES, SCHEDULE_AFTER, TOPOLOGY
from appsec_review.orchestration.topology import describe_wave1
from appsec_review.retrieval import EntityKind
from appsec_review.review import evidence as admissibility
from appsec_review.runtime import job_is_enabled
from appsec_review.runtime.contracts import TargetAccess
from appsec_review.runtime.registry import builtin_registry
from appsec_review.threat_model.contract import JOB_ID, Limits
from appsec_review.threat_model.index_view import DECLARED_INPUTS, _infer_legacy_shard_owner
from tests.threat_model_support import with_socket_arguments

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "threat_model" / "client_server_c"
CATALOG = "job_target_catalog"
SETTINGS = "[jobs.job_threat_model_generation.settings]\nenabled = true\n"
REPORT_SETTINGS = "[jobs.job_threat_model_report.settings]\nenabled = true\n"


def _config(tmp_path: Path, *, enabled: bool = True, edit: Any = None, profile: str | None = None):
    """The real configuration under ``tmp_path``, optionally overriding ``enabled``."""
    text = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    assert text.count(SETTINGS) == 1, "the committed configuration keeps the job enabled"
    assert text.count(REPORT_SETTINGS) == 1, "the committed configuration keeps the report job enabled"
    if not enabled:
        text = text.replace(SETTINGS, SETTINGS.replace("true", "false"))
        text = text.replace(REPORT_SETTINGS, REPORT_SETTINGS.replace("true", "false"))
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / "appsec-review.toml").write_text(edit(text) if edit else text, encoding="utf-8")
    shutil.copytree(ROOT / "data" / "reference" / "threat-model", tmp_path / "data" / "reference" / "threat-model",
                    dirs_exist_ok=True)
    if profile is None:
        return load_config(tmp_path / "appsec-review.toml")
    (tmp_path / "profiles").mkdir()
    return load_config(tmp_path / "appsec-review.toml", profile=profile)


def test_job_is_registered_configured_and_in_the_graph_before_indexing_without_blocking_on_owasp(tmp_path: Path) -> None:
    from appsec_review.orchestration.dagster.adapter import _pool_for

    config = _config(tmp_path)
    registry = builtin_registry()
    registry.require_matches(config.jobs, surface="threat-model test")
    jobs = {item["job_id"]: item for item in describe_wave1(config, registry)["jobs"]}
    order = list(jobs)
    assert order.index(JOB_ID) < order.index("job_review_data_indexing")
    assert order.index(JOB_ID) < order.index("job_threat_model_report")
    assert "job_owasp_control_assessment" in jobs[JOB_ID]["dependencies"]
    assert "job_cbmc_analysis" not in jobs[JOB_ID]["dependencies"]
    assert jobs["job_threat_model_report"]["dependencies"] == [JOB_ID]
    assert "job_threat_model_report" not in jobs["job_review_data_indexing"]["dependencies"]
    assert sorted({item["job"] for item in jobs[JOB_ID]["consumes"]}) == sorted(
        {producer for producer, _ in DECLARED_INPUTS}
    )
    indexing_consumed_jobs = {item["job"] for item in jobs["job_review_data_indexing"]["consumes"]}
    assert JOB_ID in indexing_consumed_jobs
    assert "job_threat_model_report" not in indexing_consumed_jobs

    configured = config.jobs[JOB_ID]
    assert configured.name == "threat_model_generation" and configured.workers == 2
    assert {step: tuple(configured.step(step).tasks) for step in configured.steps} == dict(TOPOLOGY)
    job = registry.build(JOB_ID)
    assert [unit.unit_id for unit in job.units] == [f"{step}.{task}" for step, tasks in TOPOLOGY.items() for task in tasks]
    assert job.strict_gaps is True and job.stop_on_fault is True and job.name == configured.name
    assert not {"inference", "deterministic", "inspection", "provenance"} & set(TOPOLOGY)
    assert {_pool_for(unit.unit_id, JOB_ID) for unit in job.units} == {"application", "lifecycle"}

    assert job.target_access is TargetAccess.ACCEPTED_EVIDENCE
    assert job.schedule_after == SCHEDULE_AFTER == (
        "job_dependency_intelligence", "job_security_tagging",
        "job_ci_configuration_analysis", "job_evidence_collection",
        "job_code_graph_index", "job_cpp_symbol_index", "job_svf_alias_analysis",
        "job_codeql_analysis", "job_clang_static_analysis", "job_cpp_compiled_analysis",
        "job_binary_evidence_indexing", "job_artifact_security_analysis",
        "job_post_build_security_assessment",
    )
    assert {(item.job, item.name) for item in job.consumes} == set(DECLARED_INPUTS)
    assert CATALOG in {item.job for item in job.consumes if not item.optional}


def test_default_configuration_enables_the_job_and_a_disabled_override_is_not_dispatched(tmp_path: Path) -> None:
    config = load_config(ROOT / "appsec-review.toml")
    assert config.jobs[JOB_ID].settings["enabled"] is True and job_is_enabled(config, JOB_ID)
    assert config.jobs[JOB_ID].typed_settings.limits == Limits()
    enabled_jobs = {item["job_id"]: item for item in describe_wave1(config, builtin_registry())["jobs"]}
    assert JOB_ID in enabled_jobs
    assert enabled_jobs["job_threat_model_report"]["dependencies"] == [JOB_ID]
    assert "job_threat_model_report" not in enabled_jobs["job_review_data_indexing"]["dependencies"]
    assert JOB_ID in {item["job"] for item in enabled_jobs["job_review_data_indexing"]["consumes"]}

    disabled_dir = tmp_path / "disabled"
    disabled_config = _config(disabled_dir, enabled=False)
    assert disabled_config.jobs[JOB_ID].settings["enabled"] is False and not job_is_enabled(disabled_config, JOB_ID)
    jobs = {item["job_id"]: item for item in describe_wave1(disabled_config, builtin_registry())["jobs"]}
    assert JOB_ID not in jobs
    assert "job_threat_model_report" not in jobs
    assert JOB_ID not in jobs["job_review_data_indexing"]["dependencies"]
    with pytest.raises(ValueError, match=f"job is disabled by configuration: {JOB_ID}"):
        main(["--config", str(disabled_dir / "appsec-review.toml"), "run", JOB_ID])

    orphan_report_dir = tmp_path / "orphan-report"
    orphan_report_cfg = _config(
        orphan_report_dir,
        enabled=True,
        edit=lambda raw: raw.replace(SETTINGS, SETTINGS.replace("true", "false")),
    )
    with pytest.raises(ValueError, match="job_threat_model_report requires enabled job_threat_model_generation"):
        describe_wave1(orphan_report_cfg, builtin_registry())


def test_generated_entity_kinds_are_indirect_under_review_admissibility() -> None:
    kinds = {kind.value for kind in EntityKind}
    generated = ("generated_dfd_element", "generated_flow", "generated_threat", "generated_trust_boundary",
                 "generated_entry_point", "threat", "dfd_element", "trust_boundary")
    predicates = sorted(admissibility.Predicate, key=str)
    assert predicates
    for name in generated:
        assert name not in kinds
        for predicate in predicates:
            with pytest.raises(ValueError):
                admissibility.classify(name, predicate)
    assert not any("generated" in kind or "threat" in kind or "dfd" in kind for kind in kinds)
    listed = set(admissibility.DIRECT_KINDS) | set(admissibility.MAPPED_KINDS) | set(admissibility.GRAPH_KINDS)
    unlisted = sorted(set(EntityKind) - listed, key=str)
    assert unlisted
    assert all(admissibility.classify(kind, predicate) is admissibility.Admissibility.INDIRECT
               for kind in unlisted for predicate in predicates)
    from appsec_review.review.tool_rules import predicates_for
    assert predicates_for("source_sast", "threat-model-stride", "TM-S-001", "point") == ()
    assert predicates_for("source_sast", "threat-model-stride", "TM-S-001", "path") == ()
    assert [item.name for item in PRODUCES if item.kind == "sqlite"] == ["threat_model_observations"]
    assert len(CONSUMES) == len(DECLARED_INPUTS)


def test_job_runner_executes_generation_and_report_end_to_end(tmp_path: Path) -> None:
    """Real JobRunner execution, shard binding, report handoff, and immutable artifact inventory."""
    from dataclasses import asdict
    from datetime import UTC, datetime
    import hashlib as _hl

    from appsec_review.indexing.inventory import InventoryInputs, build_inventory
    from appsec_review.indexing.store import accepted_handoff
    from appsec_review.jobs.job_review_intake.job import source_fingerprint
    from appsec_review.jobs.job_threat_model_report import build_job as build_report_job
    from appsec_review.retrieval import EntityKind, LogicalIdentity, SourceLocation
    from appsec_review.retrieval.index import (
        EntityRecord, IndexBuilder, IndexIdentity, index_fingerprint, write_manifest,
    )
    from appsec_review.runtime import Job, JobRunner, Unit
    from appsec_review.storage import file_sha256
    from tests.release_support import write_release

    repo = tmp_path / "repo"
    repo.mkdir()
    shutil.copytree(ROOT / "data" / "reference" / "threat-model", repo / "data" / "reference" / "threat-model")
    shutil.copytree(ROOT / "data" / "reference" / "owasp", repo / "data" / "reference" / "owasp")
    shutil.copytree(ROOT / "docs" / "schemas", repo / "docs" / "schemas")
    shutil.copytree(
        ROOT / "containers" / "report" / "latex" / "template",
        repo / "containers" / "report" / "latex" / "template",
    )
    write_release(repo, builtin_registry().job_ids())

    raw_toml = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    raw_toml = raw_toml.replace('runs_root = "runs"', f'runs_root = "{(tmp_path / "runs").as_posix()}"')
    raw_toml = raw_toml.replace("render_pdf = true", "render_pdf = false")
    cfg_path = repo / "appsec-review.toml"
    cfg_path.write_text(raw_toml, encoding="utf-8")
    config = load_config(cfg_path)
    runner = JobRunner(config)

    target = tmp_path / "target"
    target.mkdir()
    (target / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.20)\nproject(srv C)\nadd_executable(srv server.c)\n",
        encoding="utf-8",
    )
    server_bytes = b"int main(void) { listen(0, 1); accept(0, 0, 0); recv(0, 0, 0, 0); }\n"
    (target / "server.c").write_bytes(server_bytes)
    snapshot = source_fingerprint(target)
    srv_sha = _hl.sha256(server_bytes).hexdigest()
    run_id, run_root = runner.runs.create(datetime(2026, 12, 2, tzinfo=UTC))

    def publish_stub_shards(job_id: str, specs: list[tuple[str, str, str | None, str, list[EntityRecord]]]) -> str:
        reg_job = builtin_registry().build(job_id)
        by_name = {art.name: art for art in reg_job.produces}
        built_idents: list[IndexIdentity] = []
        units = []

        for idx_i, (step_name, idx_name, shard_id, cov_domain, entities) in enumerate(specs):
            u_id = f"{step_name}.emit_{idx_name}"
            is_last = idx_i == len(specs) - 1
            owner_name = _infer_legacy_shard_owner(job_id, idx_name, shard_id or "default")
            owner_art = by_name[owner_name]

            def make_h(u_id=u_id, idx_name=idx_name, shard_id=shard_id, cov_domain=cov_domain,
                       entities=entities, is_last=is_last, owner_art=owner_art):
                def handler(unit):
                    fp = index_fingerprint(
                        name=idx_name, target_snapshot=snapshot, producer_artifacts=[{"j": job_id, "u": u_id}],
                        tool_identity={"job": job_id}, parser_identity="p/1", normalizer_identity="n/1", mapping_identity="m/1",
                    )
                    shard_path = unit.job.open_sqlite_output(owner_art, f"{shard_id or 'default'}.sqlite")
                    b = IndexBuilder(shard_path, name=idx_name, fingerprint=fp, target_snapshot=snapshot, shard_id=shard_id or "default")
                    records, relations = with_socket_arguments(entities)
                    for ent in records:
                        b.add_entity(ent)
                    for relation in relations:
                        b.add_relation(relation)
                    b.add_coverage(cov_domain, "complete")
                    sha = b.build()
                    ident = IndexIdentity(
                        name=idx_name, schema="appsec-review/retrieval-index/2", sha256=sha,
                        fingerprint=fp, relative_path=shard_path.relative_to(unit.job.run_root).as_posix(),
                        producer={"job": job_id, "unit": u_id}, shard_id=shard_id or "default",
                    )
                    built_idents.append(ident)
                    s_ref = {"path": ident.relative_path, "sha256": sha, "size_bytes": shard_path.stat().st_size}
                    artifacts = {"shard": s_ref}
                    out = {
                        "schema": "appsec-review/test-shard/1",
                        "artifacts": artifacts,
                        "index_identity": asdict(ident),
                        "gaps": [],
                        "terminal_status": "SUCCEEDED",
                    }
                    if is_last:
                        manifest_art = next((a for a in reg_job.produces if "manifest" in a.name), None)
                        if manifest_art is not None:
                            m_path = unit.job.output_file(manifest_art, "index-manifest.json")
                        else:
                            m_path = unit.job.run_root / "data" / "indices" / "manifests" / f"{job_id}-{unit.job.attempt_id}.json"
                        write_manifest(m_path, run_id=unit.job.run_id, target_snapshot=snapshot, target_root=target, indexes=built_idents)
                        m_ref = {"path": m_path.relative_to(unit.job.run_root).as_posix(), "sha256": file_sha256(m_path),
                                 "size_bytes": m_path.stat().st_size}
                        artifacts["manifest"] = m_ref
                        out["index_manifest"] = m_ref
                    return out
                return handler

            units.append(Unit(u_id, make_h()))

        optional_produces = tuple(
            art if art.name in {
                _infer_legacy_shard_owner(job_id, s[1], s[2] or "default") for s in specs
            } else type(art)(art.job, art.name, art.pattern, art.kind, optional=True, description=art.description)
            for art in reg_job.produces
        )
        stub_job = Job(
            job_id, config.jobs[job_id].name,
            lambda ctx: {"outputs": {}},
            units=tuple(units),
            produces=optional_produces,
            target_access=reg_job.target_access,
        )
        cl = runner.begin_attempt(stub_job, run_id=run_id, target_root=target, source_fingerprint=snapshot)
        for u in stub_job.units:
            runner.execute_or_reuse_unit(stub_job, cl, u.unit_id)
        ho = runner.finalize_attempt(stub_job, cl)
        assert ho["status"]["status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
        acc = accepted_handoff(run_root, job_id)
        assert acc is not None
        return acc.sha256

    loc0 = SourceLocation(snapshot, "server.c", srv_sha, 0, len(server_bytes), 1, 1, 1, len(server_bytes), {}, "u", 1.0)
    cat_sha = publish_stub_shards(
        CATALOG,
        [
            ("retrieval_indexes", "source", None, "source_catalog", [
                EntityRecord(
                    LogicalIdentity.derive(EntityKind.SOURCE_FILE, snapshot, {"p": "server.c"}),
                    "server.c", "source_file", "server.c",
                    {"path": "server.c", "language": "c", "classification": "first_party", "role": "production"},
                    loc0,
                ),
            ]),
            ("retrieval_indexes", "components", None, "component_inventory", [
                EntityRecord(
                    LogicalIdentity.derive(EntityKind.COMPONENT, snapshot, {"id": "component:srv"}),
                    "srv", "executable", "srv executable",
                    {"component_id": "component:srv", "kind": "executable", "languages": ["c"],
                     "root": ".", "manifests": ["CMakeLists.txt"], "file_count": 1, "files": ["server.c"]},
                    loc0,
                ),
            ]),
            ("retrieval_indexes", "analysis", "declarations", "declaration_symbols", []),
            ("retrieval_indexes", "documents", None, "target_documents", []),
            ("publish_catalog", "build", None, "build_context", []),
        ],
    )
    ast_sha = publish_stub_shards(
        "job_tree_sitter_ast",
        [
            ("parse", "analysis", "tree-sitter", "tree_sitter_ast", [
                EntityRecord(
                    LogicalIdentity.derive(EntityKind.AST_NODE, snapshot, {"c": "listen"}),
                    "server.c:listen", "call_expression", "call_expression listen",
                    {"schema": "appsec-review/tree-sitter-normalizer/1", "grammar_native_type": "call_expression",
                     "language": "c", "syntax_only": True,
                     "syntax": {"category": "call_expression", "written_name": "listen", "enclosing_definition": None,
                                "syntactic_qualifiers": [], "resolution": "unresolved"}},
                    SourceLocation(snapshot, "server.c", srv_sha, 17, 23, 1, 1, 18, 24, {}, "u", 1.0),
                ),
            ]),
        ],
    )

    pins = {CATALOG: cat_sha, "job_tree_sitter_ast": ast_sha}
    tm_job = builtin_registry().build(JOB_ID)
    from appsec_review.runtime.artifacts import INSTANCE_STATUS_SCHEMA
    from appsec_review.storage import atomic_json
    for req_job in sorted({a.job for a in tm_job.consumes if not a.optional} - set(pins)):
        st_dir = run_root / "jobs" / req_job / "default" / "attempt_0001"
        atomic_json(st_dir / "status.json", {
            "schema": INSTANCE_STATUS_SCHEMA,
            "run_id": run_id,
            "job_id": req_job,
            "instance": "default",
            "attempt_id": "attempt_0001",
            "terminal_status": "SUCCEEDED",
            "source_fingerprint": snapshot,
        })
        (st_dir.parent / "current").symlink_to("attempt_0001")
    claim_tm = runner.begin_attempt(tm_job, run_id=run_id, target_root=None, source_fingerprint=snapshot, upstream_handoffs=pins)
    tm_handoff = runner.execute_handler_attempt(tm_job, claim_tm)
    assert tm_handoff["status"]["status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
    assert (run_root / "jobs" / JOB_ID / "default" / "current" / "status.json").is_file()
    acc_tm = accepted_handoff(run_root, JOB_ID)
    assert acc_tm is not None
    tm_sha = acc_tm.sha256

    rep_job = build_report_job()
    claim_rep = runner.begin_attempt(
        rep_job, run_id=run_id, target_root=None, source_fingerprint=snapshot,
        upstream_handoffs={JOB_ID: tm_sha},
    )
    rep_handoff = runner.execute_handler_attempt(rep_job, claim_rep)
    assert rep_handoff["status"]["status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
    assert (run_root / "jobs" / "job_threat_model_report" / "default" / "current" / "status.json").is_file()

    inv = build_inventory(
        InventoryInputs(
            run_root=run_root,
            run_id=run_id,
            target_snapshot=snapshot,
            job_steps={
                JOB_ID: ("publish",),
                "job_threat_model_report": ("publish",),
            },
            artifacts={
                JOB_ID: tm_job.produces,
                "job_threat_model_report": tuple(
                    type(a)(a.job, a.name, a.pattern, a.kind, optional=True, description=a.description)
                    if a.name == "threat_model_pdf" else a
                    for a in rep_job.produces
                ),
            },
        )
    )
    assert inv["audit"]["status"] == "PASSED", inv["audit"]["violations"]
    assert inv["run_tree"]["unaccounted_count"] == 0
