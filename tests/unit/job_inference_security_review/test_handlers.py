"""Direct per-unit handler tests for job_inference_security_review (job.py + audit.py)."""
from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
import hashlib
import json
import os
from importlib import import_module
from pathlib import Path
import shutil
from types import MappingProxyType, SimpleNamespace

import pytest

from appsec_review.config import VettingSettings, load_config
from appsec_review.jobs.project_sources import ProjectListing
from appsec_review.jobs.artifacts import INDEPENDENT_CLUB_VERIFICATION
from appsec_review.jobs.job_inference_security_review import audit as job_audit, independent_club_bridge
from appsec_review.jobs.job_inference_security_review.audit import AuditInputs
from appsec_review.inference import ModelResult
from appsec_review.jobs.job_inference_security_review.job import JOB_ID, PRODUCES, TOPOLOGY, _read, build_job
from appsec_review.observability import EventLog
from appsec_review.reachability.published import PublishedStores
from appsec_review.reachability.store import Builder, Function, Gap, Root
from appsec_review.retrieval.core import resolve_accepted_manifest
from appsec_review.retrieval.worker_process import open_retrieval_core
from appsec_review.review import scoring_total
from appsec_review.review.decision_audit.publication import AuditUnavailable
from appsec_review.review.lead_filters import LeadFilters, StylisticRuleClass
from appsec_review.review.lead_first_check import (
    RESULT_SCHEMA as FIRST_CHECK_RESULT, ROLE as FIRST_CHECKER, LeadCheckOutageError, ReachabilityMissingError,
    UnusableAnswersError, VettingNotConfiguredError,
)
from appsec_review.review.lead_triage_settings import FirstCheckSettings
from appsec_review.review.issue_stream import IssueGateWriter, Rating, _rows_root
from appsec_review.review.ledger import LedgerWriter
from appsec_review.review.models import (
    CellRecord, CellStatus, Claim, ClaimState, IntegrityError, Lane, Role, SecurityPredicate,
)
from appsec_review.review.pre_vetting import budget_end
from appsec_review.review.reach_judgment_sources import AcceptedFunctionSources
from appsec_review.review.repeated_patterns import RepeatedPattern
from appsec_review.review.ship_block import SEVERITY_PROVIDER
from appsec_review.runtime.artifacts import INSTANCE_STATUS_SCHEMA
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.units import UnitContext
from appsec_review.storage import atomic_json, bounded_file_lock, file_sha256
from appsec_review.storage.shared import REQUESTS, publication_scope
from appsec_review.storage.validation import validation_scope
from tests.fixtures.inference_review.acceptance import ROOT
from tests.fixtures.inference_review.builder import FILES
from tests.fixtures.inference_review.fake_infer import ScriptedInfer
from tests.issue_stream_support import NOT_REACHABLE, REACHABLE, claim_id, gate_record
from tests.review.test_attack_chain_job import ChainInfer
from tests.review.test_team_handler import (
    NARRATIVES,
    build_accepted_index_set,
    job_tables,
    write_config,
)

EARLY_UNITS = (
    "scope.accept_manifest",
    "scope.assemble_scope",
    "triage.lead_severity",
    "packages.plan_hunt_campaign",
    "packages.assemble_lead_packages",
    "packages.assemble_hunt_packages",
    "lead_review.teams",
    "hunt_review.teams",
    "club_verification.verify_propositions",
    "merge.claims",
    "adjudicate.apply_policy",
    "scoring.score_claims",
)

LATE_UNITS = (
    "attack_chains.compose_candidates",
    "attack_chains.refute_edges",
    "attack_chains.verify_weakest_links",
    "completeness.audit",
    "publication.publish_claim_ledger",
    "publication.compare_approved_questions",
    "publication.publish_handoff",
)
from tests.conftest import open_lookups_in_process
from tests.unit.review.test_line_owners import DEFINITION, node, shard


@pytest.fixture(autouse=True)
def _no_fsync_in_unit_handlers(monkeypatch) -> None:
    # Storage durability is tested in storage unit/integration suites; unit handler tests check semantics.
    monkeypatch.setattr(os, "fsync", lambda _fd: None)


def _fast_infer(base_infer, *, zero_claims: bool = False):
    """Fast deterministic model stub that exercises every unit contract in <2s."""
    proposed_once: list[str] = []

    def _call(request, *, timeout_seconds):
        payload = request.task_input.get("input") or {}
        if request.role in {"red_team_analyst", "hypothesis_hunter"} and isinstance(payload.get("package"), dict):
            pkg = payload["package"]
            if zero_claims or pkg.get("kind") == "hunt" or proposed_once:
                return base_infer._red(request, [])
            proposed_once.append(request.cell_id)
            return base_infer(request, timeout_seconds=timeout_seconds)
        if request.role == "blue_team_refuter":
            return ScriptedInfer._final({"stance": "unresolved", "why": NARRATIVES["blue-guard"]})
        if request.role == "independent_verifier":
            return ScriptedInfer._final(
                {"disposition": "insufficient_evidence", "per_predicate": {}, "why": NARRATIVES["verifier"]}
            )
        return base_infer(request, timeout_seconds=timeout_seconds)

    return ChainInfer(inner=_call)


def _fast_settings(base_settings, *, triage_enabled: bool = False, budget_packages: int = 1):
    return replace(
        base_settings,
        teams=replace(base_settings.teams, review_teams=1, red_per_team=1, blue_per_team=1, verifier_per_team=1),
        lanes=replace(
            base_settings.lanes,
            lead_admission=("critical", "high", "unknown"),
            lead_admission_kev=False,
            hunt_max_units=1,
        ),
        rounds=replace(base_settings.rounds, max_rounds=1, stable_rounds_required=1, max_attack_chains=1),
        budgets=replace(base_settings.budgets, budget_team_packages=budget_packages),
        triage=replace(base_settings.triage, enabled=triage_enabled),
        result_cache=replace(base_settings.result_cache, enabled=False),
    )


def _make_job_ctx(run_root: Path, config_path: Path, run_id: str, job, *, typed_settings=None, attempt_id: str = "attempt-u1") -> JobContext:
    cfg_manifest_path = run_root / "data" / "configuration" / "manifest.json"
    manifest_doc = json.loads(cfg_manifest_path.read_text(encoding="utf-8"))
    if manifest_doc.get("schema") == "appsec-review/run-configuration/3":
        manifest_doc["schema"] = "appsec-review/run-configuration/2"
        atomic_json(cfg_manifest_path, manifest_doc)
    resolved_doc = json.loads((run_root / "data" / "configuration" / "resolved.json").read_text(encoding="utf-8"))
    with validation_scope(run_root):
        in_manifest_path, in_manifest_sha = resolve_accepted_manifest(run_root)
    target_snapshot = json.loads(in_manifest_path.read_text(encoding="utf-8"))["target_snapshot"]

    cfg = load_config(config_path).job(JOB_ID)
    cfg = replace(
        cfg,
        settings=resolved_doc["jobs"][JOB_ID]["settings"],
        typed_settings=typed_settings if typed_settings is not None else cfg.typed_settings,
    )
    attempt_rel = f"jobs/{JOB_ID}/default/{attempt_id}"
    attempt_root = run_root / attempt_rel
    attempt_root.mkdir(parents=True, exist_ok=True)
    (attempt_root / "claim.json").write_text(
        json.dumps(
            {
                "schema": "appsec-review/attempt-claim/2",
                "run_id": run_id,
                "job_id": JOB_ID,
                "instance": "default",
                "attempt_id": attempt_id,
                "attempt_path": attempt_rel,
                "orchestration": {},
                "repository_root": str(ROOT),
                "source_fingerprint": "none",
                "evidence_target_snapshot": target_snapshot,
                "input_manifest_path": in_manifest_path.relative_to(run_root).as_posix(),
                "input_manifest_sha256": in_manifest_sha,
                "resolved_config_sha256": manifest_doc["resolved_sha256"],
                "upstream_attempts": {},
            }
        ),
        encoding="utf-8",
    )
    return JobContext(
        run_id=run_id,
        attempt_id=attempt_id,
        trigger="cli",
        repository_root=ROOT,
        run_root=run_root,
        attempt_root=attempt_root,
        metadata_root=attempt_root / "meta",
        orchestration={},
        config=cfg,
        events=EventLog(attempt_root / "events.jsonl"),
        produces=PRODUCES,
        evidence_target_snapshot=target_snapshot,
        source_fingerprint="none",
        resolved_config_sha256=manifest_doc["resolved_sha256"],
        input_manifest_path=in_manifest_path,
        input_manifest_sha256=in_manifest_sha,
    )


def _run_unit(job, job_ctx: JobContext, unit_id: str, outputs: dict) -> dict:
    unit = next(item for item in job.units if item.unit_id == unit_id)
    step_id, task_id = unit_id.split(".", 1)
    unit_root = job_ctx.attempt_root / "steps" / step_id / "tasks" / task_id
    unit_root.mkdir(parents=True, exist_ok=True)
    u_ctx = UnitContext(
        job=job_ctx,
        unit_id=unit_id,
        step_id=step_id,
        task_id=task_id,
        unit_root=unit_root,
        outputs=outputs,
    )
    with publication_scope(job_ctx):
        return dict(unit.handler(u_ctx))


@pytest.fixture(scope="session")
def _index_template(tmp_path_factory):
    basetemp = Path(tmp_path_factory.getbasetemp())
    session_root = basetemp.parent if basetemp.name.startswith("popen-gw") else basetemp
    # Reuse team-handler-template if already materialized on this xdist session, else build minimal index set.
    shared_ready = session_root / "team-handler-template" / "ready.json"
    if shared_ready.is_file():
        meta = json.loads(shared_ready.read_text(encoding="utf-8"))
        return SimpleNamespace(
            base=session_root / "team-handler-template",
            run_id=meta["run_id"],
            ids=dict(meta["ids"]),
        )
    base = session_root / "isr-unit-index-template"
    ready = base / "ready.json"
    with pytest.MonkeyPatch.context() as mp:
        mp.delenv("APPSEC_REVIEW_CONFIG_OVERLAY", raising=False)
        mp.setattr(os, "fsync", lambda _fd: None)
        with bounded_file_lock(session_root / "isr-unit-index-template.lock", 60.0):
            if not ready.is_file():
                shutil.rmtree(base, ignore_errors=True)
                base.mkdir(parents=True, exist_ok=True)
                config = write_config(
                    base,
                    base / "runs",
                    overrides={"backoff_seconds": [0]},
                    extra=job_tables("job_third_party_data_sync"),
                )
                built = build_accepted_index_set(base, config=config, publish_v1_packages=False)
                ready.write_text(json.dumps({"run_id": built.run_id, "ids": dict(built.ids)}), encoding="utf-8")
    meta = json.loads(ready.read_text(encoding="utf-8"))
    return SimpleNamespace(base=base, run_id=meta["run_id"], ids=dict(meta["ids"]))


@pytest.fixture(scope="session")
def _packages_template(tmp_path_factory, _index_template):
    basetemp = Path(tmp_path_factory.getbasetemp())
    session_root = basetemp.parent if basetemp.name.startswith("popen-gw") else basetemp
    base = session_root / "isr-unit-packages-template"
    ready = base / "packages-outputs.json"
    with pytest.MonkeyPatch.context() as mp:
        mp.delenv("APPSEC_REVIEW_CONFIG_OVERLAY", raising=False)
        mp.setattr(os, "fsync", lambda _fd: None)
        open_lookups_in_process(mp)
        with bounded_file_lock(session_root / "isr-unit-packages-template.lock", 60.0):
            if not ready.is_file():
                shutil.rmtree(base, ignore_errors=True)
                base.mkdir(parents=True, exist_ok=True)
                run_root = base / "runs" / _index_template.run_id
                shutil.copytree(_index_template.base / "runs" / _index_template.run_id, run_root)
                config_path = write_config(
                    base,
                    base / "runs",
                    overrides={"backoff_seconds": [0]},
                    extra=job_tables("job_third_party_data_sync"),
                )
                base_s = load_config(config_path).job(JOB_ID).typed_settings
                settings = _fast_settings(base_s, triage_enabled=False, budget_packages=1)
                settings = replace(
                    settings,
                    lanes=replace(settings.lanes, lead_admission=("critical", "high", "unknown"), lead_admission_kev=False, hunt_max_units=0),
                    packages=replace(settings.packages, slice_strategies=("lexical_identifiers",)),
                )
                infer = _fast_infer(ScriptedInfer({"ids": _index_template.ids}), zero_claims=True)
                job = build_job(infer=infer, repository_root=ROOT)
                job_ctx = _make_job_ctx(run_root, config_path, _index_template.run_id, job, typed_settings=settings)
                outputs: dict[str, dict] = {}
                for uid in EARLY_UNITS[:6]:
                    outputs[uid] = _run_unit(job, job_ctx, uid, outputs)
                ready.write_text(
                    json.dumps({"run_id": _index_template.run_id, "ids": _index_template.ids, "outputs": outputs}),
                    encoding="utf-8",
                )
    meta = json.loads(ready.read_text(encoding="utf-8"))
    return SimpleNamespace(base=base, run_id=meta["run_id"], ids=dict(meta["ids"]), outputs=meta["outputs"])


@pytest.fixture(scope="session")
def _early_units_template(tmp_path_factory, _packages_template):
    basetemp = Path(tmp_path_factory.getbasetemp())
    session_root = basetemp.parent if basetemp.name.startswith("popen-gw") else basetemp
    base = session_root / "isr-unit-early-template"
    ready = base / "early-outputs.json"
    with pytest.MonkeyPatch.context() as mp:
        mp.delenv("APPSEC_REVIEW_CONFIG_OVERLAY", raising=False)
        mp.setattr(os, "fsync", lambda _fd: None)
        open_lookups_in_process(mp)
        with bounded_file_lock(session_root / "isr-unit-early-template.lock", 60.0):
            if not ready.is_file():
                shutil.rmtree(base, ignore_errors=True)
                base.mkdir(parents=True, exist_ok=True)
                run_root = base / "runs" / _packages_template.run_id
                shutil.copytree(_packages_template.base / "runs" / _packages_template.run_id, run_root)
                config_path = write_config(
                    base,
                    base / "runs",
                    overrides={"backoff_seconds": [0]},
                    extra=job_tables("job_third_party_data_sync"),
                )
                base_s = load_config(config_path).job(JOB_ID).typed_settings
                settings = _fast_settings(base_s, triage_enabled=False, budget_packages=1)
                settings = replace(
                    settings,
                    lanes=replace(settings.lanes, lead_admission=("critical", "high", "unknown"), lead_admission_kev=False, hunt_max_units=0),
                    packages=replace(settings.packages, slice_strategies=("lexical_identifiers",)),
                )
                infer = _fast_infer(ScriptedInfer({"ids": _packages_template.ids}), zero_claims=True)
                job = build_job(infer=infer, repository_root=ROOT)
                job_ctx = _make_job_ctx(
                    run_root, config_path, _packages_template.run_id, job, typed_settings=settings
                )
                outputs: dict[str, dict] = dict(_packages_template.outputs)
                for uid in EARLY_UNITS[6:]:
                    outputs[uid] = _run_unit(job, job_ctx, uid, outputs)
                ready.write_text(
                    json.dumps({"run_id": _packages_template.run_id, "ids": _packages_template.ids, "outputs": outputs}),
                    encoding="utf-8",
                )
    meta = json.loads(ready.read_text(encoding="utf-8"))
    return SimpleNamespace(base=base, run_id=meta["run_id"], ids=dict(meta["ids"]), outputs=meta["outputs"])


def _clone_workspace(template_base: Path, run_id: str, tmp_path: Path):
    work = tmp_path / "work"
    run_root = work / "runs" / run_id
    shutil.copytree(template_base / "runs" / run_id, run_root)
    config_path = write_config(
        work,
        work / "runs",
        overrides={"backoff_seconds": [0]},
        extra=job_tables("job_third_party_data_sync"),
    )
    return config_path, run_root


@pytest.mark.usefixtures("lookups_in_process")
def test_scope_and_package_units_execute_directly_and_reject_manifest_drift(_index_template, tmp_path) -> None:
    assert tuple(f"{step}.{task}" for step, tasks in TOPOLOGY.items() for task in tasks) == EARLY_UNITS + LATE_UNITS
    config_path, run_root = _clone_workspace(_index_template.base, _index_template.run_id, tmp_path)
    base_settings = load_config(config_path).job(JOB_ID).typed_settings
    fast_settings = _fast_settings(base_settings, triage_enabled=False, budget_packages=1)
    job = build_job(infer=_fast_infer(ScriptedInfer({"ids": _index_template.ids})), repository_root=ROOT)
    job_ctx = _make_job_ctx(run_root, config_path, _index_template.run_id, job, typed_settings=fast_settings)

    outputs: dict[str, dict] = {}
    for uid in EARLY_UNITS[:6]:
        outputs[uid] = _run_unit(job, job_ctx, uid, outputs)
        assert outputs[uid]["terminal_status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}

    # The fixture's tagging saved no source lists: the job says so, and no hunt package names it (its identity would change).
    assert ("security_tagging", "project_sources", "missing") in {
        (gap["producer"], gap["scope"], gap["state"]) for gap in outputs["scope.assemble_scope"]["scope_gaps"]}
    written = (run_root / outputs["packages.assemble_hunt_packages"]["artifact"]["path"]).read_text(encoding="utf-8")
    assert "project_sources" not in written

    drifted = {
        **outputs,
        "scope.accept_manifest": {**outputs["scope.accept_manifest"], "manifest_sha256": "f" * 64},
    }
    with pytest.raises(IntegrityError, match="accepted manifest changed during the review attempt"):
        _run_unit(job, job_ctx, "scope.assemble_scope", drifted)


def test_review_scope_takes_file_owners_from_the_tagging_documents(_index_template, tmp_path) -> None:
    from appsec_review.jobs.job_inference_security_review.job import _scope
    from appsec_review.jobs.job_security_tagging.producers import ownership_rules

    config_path, run_root = _clone_workspace(_index_template.base, _index_template.run_id, tmp_path)
    job_ctx = _make_job_ctx(run_root, config_path, _index_template.run_id, build_job(repository_root=ROOT))
    unit = UnitContext(job=job_ctx, unit_id="scope.accept_manifest", step_id="scope", task_id="accept_manifest",
                       unit_root=job_ctx.attempt_root, outputs={})
    before = _scope(unit)
    path = "native/src/parse.c"
    assert before.component_for(path).component_id == "component:0002"

    # The fixture's own "default" attempt holds only the tag index that the accepted manifest pins.
    attempt = run_root / "jobs" / "job_security_tagging" / "documents" / "attempt_0001"
    documents = attempt / "out" / "tagging_documents"
    documents.mkdir(parents=True)
    (documents / "scope.json").write_text(json.dumps({
        "schema": "appsec-review/tag-scope/3", "target_snapshot": before.target_snapshot,
        "project": {"logical_id": "p"},
        "components": [{"component_id": item.component_id, "logical_id": item.identity, "root": item.root,
                        "manifest": f"{item.root}/project", "ecosystem": None} for item in before.components],
        "ownership_rules": ownership_rules(),
        "project_sources": ProjectListing({path: ("component:0001",)}, frozenset({"component:0001"})).record(),
    }), encoding="utf-8")
    (documents / "collation.json").write_text(json.dumps({"components": [
        {"component_id": "component:0001", "target_classes": ["target:network-service"]}]}), encoding="utf-8")
    atomic_json(attempt / "status.json", {"schema": INSTANCE_STATUS_SCHEMA, "terminal_status": "SUCCEEDED"})
    (attempt.parent / "current").symlink_to(attempt.name)
    after = _scope(unit)
    assert [item.component_id for item in after.components_for(path)] == ["component:0001", "component:0002"]
    assert after.component_for("native/src/io.c") == before.component_for("native/src/io.c")


@pytest.mark.usefixtures("lookups_in_process")
def test_lane_units_execute_directly(_packages_template, tmp_path) -> None:
    config_path, run_root = _clone_workspace(_packages_template.base, _packages_template.run_id, tmp_path)
    base_settings = load_config(config_path).job(JOB_ID).typed_settings
    fast_settings = replace(
        _fast_settings(base_settings, triage_enabled=False, budget_packages=1),
        lanes=replace(base_settings.lanes, lead_admission=("critical", "high", "unknown"), lead_admission_kev=False, hunt_max_units=0),
        decision_audit=replace(base_settings.decision_audit, enabled=False),
    )
    infer = _fast_infer(ScriptedInfer({"ids": _packages_template.ids}), zero_claims=True)
    job = build_job(infer=infer, repository_root=ROOT)
    job_ctx = _make_job_ctx(
        run_root, config_path, _packages_template.run_id, job, typed_settings=fast_settings, attempt_id="attempt-u2a"
    )

    outputs: dict[str, dict] = dict(_packages_template.outputs)
    for uid in EARLY_UNITS[6:8]:
        outputs[uid] = _run_unit(job, job_ctx, uid, outputs)
        assert outputs[uid]["terminal_status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}


@pytest.mark.usefixtures("lookups_in_process")
def test_merge_adjudicate_and_score_units_and_tamper_guards(_early_units_template, tmp_path) -> None:
    config_path, run_root = _clone_workspace(_early_units_template.base, _early_units_template.run_id, tmp_path)
    base_settings = load_config(config_path).job(JOB_ID).typed_settings
    fast_settings = _fast_settings(base_settings, triage_enabled=False, budget_packages=1)
    infer = _fast_infer(ScriptedInfer({"ids": _early_units_template.ids}), zero_claims=True)
    job = build_job(infer=infer, repository_root=ROOT)
    job_ctx = _make_job_ctx(
        run_root, config_path, _early_units_template.run_id, job, typed_settings=fast_settings, attempt_id="attempt-u2b"
    )

    outputs: dict[str, dict] = {k: v for k, v in _early_units_template.outputs.items() if k in EARLY_UNITS[:7]}
    for uid in EARLY_UNITS[7:]:
        outputs[uid] = _run_unit(job, job_ctx, uid, outputs)
        assert outputs[uid]["terminal_status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}

    # Shard tamper guard in merge.claims
    bad_shard = {
        **outputs,
        "lead_review.teams": {
            **outputs["lead_review.teams"],
            "ledger_shard": {**outputs["lead_review.teams"]["ledger_shard"], "sha256": "0" * 64},
        },
    }
    with pytest.raises(IntegrityError, match="ledger shard changed after its unit sealed it"):
        _run_unit(job, job_ctx, "merge.claims", bad_shard)

    # Merge ledger head tamper guard in adjudicate.apply_policy
    merge_doc_path = job_ctx.run_root / outputs["merge.claims"]["artifact"]["path"]
    tampered_merge = job_ctx.attempt_root / "tampered-merge.json"
    atomic_json(tampered_merge, {**json.loads(merge_doc_path.read_text(encoding="utf-8")), "ledger_head_sha256": "0" * 64})
    bad_merge = {
        **outputs,
        "merge.claims": {
            **outputs["merge.claims"],
            "artifact": {
                "path": tampered_merge.relative_to(job_ctx.run_root).as_posix(),
                "sha256": file_sha256(tampered_merge),
                "size_bytes": tampered_merge.stat().st_size,
            },
        },
    }
    with pytest.raises(IntegrityError, match="lane ledger changed between merge and adjudication"):
        _run_unit(job, job_ctx, "adjudicate.apply_policy", bad_merge)

    # The call budget ended before every claim had a score: the review is incomplete and says why
    writer = IssueGateWriter(job_ctx.attempt_root, "hunt")
    for number in range(4):
        writer.add(gate_record(f"open-{number}", lane="hunt", rating=Rating(cause="budget")))
    ended = _run_unit(job, job_ctx, "merge.claims", outputs)
    assert not any("claim_scoring" in gap for gap in outputs["merge.claims"]["gaps"])
    assert ended["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert [gap.partition(":")[0] for gap in ended["gaps"] if "the review's call budget is used up (4)" in gap] == [
        "claim_scoring_unfinished"]
    merged = json.loads((job_ctx.run_root / ended["artifact"]["path"]).read_text(encoding="utf-8"))
    assert merged["accounting"]["claim_scoring"]["waiting"] == 4        # what the published result repeats

    # No claim about a lead has a rating, although the hunt's have one: a gap if every model refused, else no result
    def few(attempt: str, *causes: str) -> JobContext:
        context = replace(job_ctx, attempt_root=job_ctx.attempt_root.with_name(attempt))
        for lane, ratings in (("lead", [Rating(cause=cause) for cause in causes]), ("hunt", [Rating("high", "high")] * 3)):
            writer = IssueGateWriter(context.attempt_root, lane)
            for number, rating in enumerate(ratings):
                writer.add(gate_record(f"{lane}-{number}", lane=lane, package_id=f"{lane}-package-0", rating=rating))
        return context

    unrated = _run_unit(job, few("attempt-u2", "refused", "second_opinion_refused"), "merge.claims", outputs)
    assert unrated["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert [gap for gap in unrated["gaps"] if gap.startswith("claim_scoring")] == [
        "claim_scoring_unrated: none of the claims about leads (2) has a rating: refused: 1, second_opinion_refused: 1. "
        "Those that are held as not scored were not vetted"]
    with pytest.raises(UnusableAnswersError, match="none of the claims about leads \\(2\\) has a rating: "):
        _run_unit(job, few("attempt-u3", "refused", "timeout"), "merge.claims", outputs)

    # Claims of both lanes that no model rated: few in each lane and package, too many together
    for lane in ("lead", "hunt"):
        writer = IssueGateWriter(job_ctx.attempt_root, lane)
        for number in range(6):
            writer.add(gate_record(f"{lane}-{number}", lane=lane, package_id=f"{lane}-package-{number % 2}",
                                   rating=Rating(cause="refused")))
    with pytest.raises(UnusableAnswersError, match="scoring stopped: 12 of"):
        _run_unit(job, job_ctx, "merge.claims", outputs)


def test_a_fault_of_a_whole_lane_fails_its_step_and_the_second_try_starts_clean(_index_template, tmp_path, monkeypatch) -> None:
    # In this process a core costs no helper start-up.
    monkeypatch.setattr("appsec_review.jobs.job_inference_security_review.job.open_worker_core", open_retrieval_core)
    config_path, run_root = _clone_workspace(_index_template.base, _index_template.run_id, tmp_path)
    base_settings = load_config(config_path).job(JOB_ID).typed_settings
    fast_settings = _fast_settings(base_settings, triage_enabled=True)
    job = build_job(infer=_fast_infer(ScriptedInfer({"ids": _index_template.ids})), repository_root=ROOT)
    job_ctx = _make_job_ctx(run_root, config_path, _index_template.run_id, job, typed_settings=fast_settings)

    outputs: dict[str, dict] = {}
    for uid in (
        "scope.accept_manifest",
        "scope.assemble_scope",
        "triage.lead_severity",
        "packages.plan_hunt_campaign",
        "packages.assemble_lead_packages",
    ):
        outputs[uid] = _run_unit(job, job_ctx, uid, outputs)

    assert _read(job_ctx.run_root, outputs["triage.lead_severity"]["artifact"])["enabled"] is True
    pkg_count = len(_read(job_ctx.run_root, outputs["packages.assemble_lead_packages"]["artifact"])["packages"])
    assert pkg_count >= 1

    def full_disk(*_args, ledger_path, **_kwargs):
        ledger_path.write_text('{"half": "written"}\n', encoding="utf-8")
        raise OSError("simulated disk hiccup")

    with monkeypatch.context() as patched:
        patched.setattr("appsec_review.jobs.job_inference_security_review.job.run_lane", full_disk)
        with pytest.raises(OSError, match="disk hiccup"):
            _run_unit(job, job_ctx, "lead_review.teams", outputs)

    lead_out = _run_unit(job, job_ctx, "lead_review.teams", outputs)
    document = _read(job_ctx.run_root, lead_out["artifact"])
    assert len(document["packages"]) == pkg_count and document["launched"]
    ledger = job_ctx.run_root / document["ledger_shard"]["path"]
    assert file_sha256(ledger) == document["ledger_shard"]["sha256"] and b"half" not in ledger.read_bytes()


def test_first_check_admits_what_looks_real_and_records_the_rest(_index_template, tmp_path, monkeypatch) -> None:
    # Three steps open a core; in this process that costs no helper start-up (test_lead_first_check compares both).
    monkeypatch.setattr("appsec_review.jobs.job_inference_security_review.job.open_worker_core", open_retrieval_core)
    config_path, run_root = _clone_workspace(_index_template.base, _index_template.run_id, tmp_path)
    ids = _index_template.ids
    base_settings = load_config(config_path).job(JOB_ID).typed_settings
    settings = _fast_settings(base_settings)
    settings = replace(
        settings,
        lanes=replace(settings.lanes, lead_admission=("critical", "high")),
        first_check=FirstCheckSettings(True, 4, model_profile="triage"),
        lead_filters=LeadFilters((StylisticRuleClass("tool-semgrep", rule_ids=("py.assert",), reason="style only"),)),
    )
    asked: list[dict] = []
    other_roles = _fast_infer(ScriptedInfer({"ids": ids}))

    def infer(request, *, timeout_seconds):
        if request.role != FIRST_CHECKER:
            return other_roles(request, timeout_seconds=timeout_seconds)
        asked.extend(request.task_input["findings"])
        return ModelResult({"schema": FIRST_CHECK_RESULT, "items": [
            {"lead_id": finding["lead_id"], "evidence": ["O1"], "reason": "Judged from the observation.",
             "severity": "high", "ceiling": None, "lines": [],
             "answer": "looks_real" if finding["lead_id"] == ids["sast_medium"] else "does_not_look_real"}
            for finding in request.task_input["findings"] if finding["lead_id"] != ids["sast_unknown"]]})

    job = build_job(infer=infer, repository_root=ROOT)
    job_ctx = _make_job_ctx(run_root, config_path, _index_template.run_id, job, typed_settings=settings)
    outputs: dict[str, dict] = {}
    for uid in EARLY_UNITS[:5]:
        outputs[uid] = _run_unit(job, job_ctx, uid, outputs)

    triage = outputs["triage.lead_severity"]
    block = _read(job_ctx.run_root, triage["artifact"])["first_check"]
    rows = {row["lead_id"]: row for row in block["leads"]}
    manifest = _read(job_ctx.run_root, outputs["packages.assemble_lead_packages"]["artifact"])
    admission = {entry["lead_id"]: entry for entry in manifest["admission"]}
    excluded = {lead_id for lead_id, entry in admission.items() if entry["residual_coverage"] == "outside_review_scope"}

    assert ids["sast_low"] in excluded and set(rows) == set(admission) - excluded
    assert not {finding["lead_id"] for finding in asked} & excluded
    # Admitted leads are asked about, too, unless a published CVSS score rates them.
    by_cvss = {lead_id for lead_id, row in rows.items()
               if row["state"] == "admitted_rated" and row["score"]["basis"] == "cvss"}
    assert by_cvss and {finding["lead_id"] for finding in asked} == set(rows) - by_cvss
    # The scanner's medium keeps its severity and gets a package for the check's reason alone.
    medium = admission[ids["sast_medium"]]
    assert (medium["status"], medium["reasons"], medium["reported_severity"], medium["assessed_severity"]) == (
        "admitted", ["first_check_looks_real"], "medium", None)
    assert any(ids["sast_medium"] in json.dumps(_read(job_ctx.run_root, package)) for package in manifest["packages"]
               if package["lane"] == "lead")
    # Nobody could score this lead, so it waits. The gap says so, and no package names it as a lead to review.
    unknown = admission[ids["sast_unknown"]]
    assert (unknown["status"], unknown["reasons"], unknown["residual_coverage"]) == ("not_admitted", [], "first_check_not_scored")
    assert not any(ids["sast_unknown"] in json.dumps(_read(job_ctx.run_root, package)) for package in manifest["packages"]
                   if package["lane"] == "lead")
    assert any("held as not scored" in gap for gap in triage["gaps"])
    assert rows[ids["sast_unknown"]]["gap"]["code"] == "first_check_failed:missing_item"
    assert {entry["residual_coverage"] for lead_id, entry in admission.items()
            if rows.get(lead_id, {}).get("state") == "does_not_look_real"} == {"first_check_does_not_look_real"}
    assert triage["terminal_status"] == "COMPLETED_WITH_GAPS" and triage["first_check"] == block["counts"]


@pytest.mark.parametrize("triage_enabled", [False, True])
def test_the_gate_settles_the_leads_that_were_checked_and_not_the_further_sites_of_a_pattern(
        _index_template, tmp_path, monkeypatch, triage_enabled) -> None:
    """A further site is never checked, so the gate must not miss it. Triage can change which lead is one."""
    monkeypatch.setattr("appsec_review.jobs.job_inference_security_review.job.open_worker_core", open_retrieval_core)
    config_path, run_root = _clone_workspace(_index_template.base, _index_template.run_id, tmp_path)
    settings = _fast_settings(load_config(config_path).job(JOB_ID).typed_settings, triage_enabled=triage_enabled)
    settings = replace(settings, first_check=FirstCheckSettings(True, 4, model_profile="triage"))
    groups: list[tuple[str, str]] = []

    def grouped(leads, _source_lines):
        found = sorted(leads, key=lambda lead: lead.observation_id)
        assessed = any(lead.triage_state is not None for lead in found)
        kept, member = (found[1], found[0]) if assessed else (found[0], found[1])
        groups.append((kept.observation_id, member.observation_id))
        return (RepeatedPattern("repeated-pattern-0123456789abcdef", kept.scanner, str(kept.rule_id), kept.reported_severity,
                                str(kept.message), "shape", (kept.observation_id,), (member.observation_id,)),)

    monkeypatch.setattr("appsec_review.review.lead_families.group_repeated_patterns", grouped)
    other_roles = _fast_infer(ScriptedInfer({"ids": _index_template.ids}))

    def infer(request, *, timeout_seconds):
        if request.role != FIRST_CHECKER:
            return other_roles(request, timeout_seconds=timeout_seconds)
        return ModelResult({"schema": FIRST_CHECK_RESULT, "items": [
            {"lead_id": finding["lead_id"], "evidence": ["O1"], "reason": "Judged from the observation.", "answer": "looks_real",
             "severity": "high", "ceiling": None, "lines": []} for finding in request.task_input["findings"]]})

    job = build_job(infer=infer, repository_root=ROOT)
    job_ctx = _make_job_ctx(run_root, config_path, _index_template.run_id, job, typed_settings=settings)
    outputs: dict[str, dict] = {}
    for uid in EARLY_UNITS[:5]:
        outputs[uid] = _run_unit(job, job_ctx, uid, outputs)

    assert len(set(groups)) == (2 if triage_enabled else 1)
    kept, member = groups[-1]
    rows = {row["lead_id"] for row in _read(job_ctx.run_root, outputs["triage.lead_severity"]["artifact"])["first_check"]["leads"]}
    assert kept in rows and member not in rows
    admission = {entry["lead_id"]: entry for entry in _read(
        job_ctx.run_root, outputs["packages.assemble_lead_packages"]["artifact"])["admission"]}
    assert (admission[member]["status"], admission[member]["canonical_lead_id"]) == ("not_admitted", kept)


def _parse_output(run_root, monkeypatch, *, first: int = 2) -> None:
    """Tree-sitter output for ``native/src/parse.c`` with a function from line ``first`` to 4."""
    module = "appsec_review.jobs.job_inference_security_review.job"
    given = shard(run_root, {"native/src/parse.c": ([node(DEFINITION, first, 4)], None)},
                  hashlib.sha256(FILES["native/src/parse.c"][1].encode()).hexdigest())
    accept = import_module(module).accept_manifest

    def accept_manifest(*args, **options):
        scope = accept(*args, **options)
        return replace(scope, shards=(*scope.shards, given))

    monkeypatch.setattr(f"{module}.accept_manifest", accept_manifest)
    monkeypatch.setattr("appsec_review.review.reach_judgment_sources.syntax_shards", lambda _core: [given])
    # This run has no code graph, which names a function's file. Its path finds it, too.
    find = AcceptedFunctionSources._code_file
    monkeypatch.setattr(AcceptedFunctionSources, "_code_file", lambda sources, path, _name: find(sources, path, ""))


def test_the_program_store_decides_which_rated_leads_get_a_package(_index_template, tmp_path, monkeypatch) -> None:
    """The gate in the running job: a lead in a function that no input reaches is recorded, not packaged, if the parser
    confirms that its line is in that function."""
    monkeypatch.setattr("appsec_review.jobs.job_inference_security_review.job.open_worker_core", open_retrieval_core)
    config_path, run_root = _clone_workspace(_index_template.base, _index_template.run_id, tmp_path)
    ids = _index_template.ids
    base = _fast_settings(load_config(config_path).job(JOB_ID).typed_settings)
    settings = replace(base, lanes=replace(base.lanes, lead_admission=("critical", "high")),
                       first_check=FirstCheckSettings(True, 4, model_profile="triage"),
                       reach_judgments=replace(base.reach_judgments, enabled=False))
    other_roles = _fast_infer(ScriptedInfer({"ids": ids}))
    roles: Counter[str] = Counter()

    def infer(request, *, timeout_seconds):
        roles[request.role] += 1
        if request.role != FIRST_CHECKER:
            return other_roles(request, timeout_seconds=timeout_seconds)
        return ModelResult({"schema": FIRST_CHECK_RESULT, "items": [
            {"lead_id": finding["lead_id"], "evidence": ["O1"], "reason": "Judged from the observation.", "answer": "looks_real",
             "severity": "high", "ceiling": None, "lines": []} for finding in request.task_input["findings"]]})

    def admitted(*functions, attempt, stops=None, gaps=()):
        found = PublishedStores()
        if functions:
            store = tmp_path / f"{attempt}.sqlite"
            with Builder(store, build="server", producer="test") as builder:
                builder.add_functions(Function(*function, True, False) for function in functions)
                builder.add_roots([Root("main", "main")])
                builder.add_gaps(gaps)
                builder.finish(complete=True)
            found = PublishedStores((store,), ({"path": store.name},))
        monkeypatch.setattr("appsec_review.jobs.job_inference_security_review.job.published_stores", lambda *_roots: found)
        job = build_job(infer=infer, repository_root=ROOT)
        job_ctx = _make_job_ctx(run_root, config_path, _index_template.run_id, job, typed_settings=settings, attempt_id=attempt)
        outputs: dict[str, dict] = {}
        if stops:
            strict = replace(job_ctx, config=replace(job_ctx.config, vetting=VettingSettings()))
            for uid in ("scope.accept_manifest", "triage.lead_severity"):       # a restart can begin with the second one
                with pytest.raises(ReachabilityMissingError, match=stops):
                    _run_unit(job, strict, uid, outputs)
            return None
        for uid in EARLY_UNITS[:5]:
            outputs[uid] = _run_unit(job, job_ctx, uid, outputs)
        manifest = _read(job_ctx.run_root, outputs["packages.assemble_lead_packages"]["artifact"])
        packaged = {ids["sast_critical"] for package in manifest["packages"] if package["lane"] == "lead"
                    and ids["sast_critical"] in json.dumps(_read(job_ctx.run_root, package))}
        limits = [gap for gap in outputs["triage.lead_severity"]["gaps"] if gap.startswith("reachability")]
        return next(row for row in manifest["admission"] if row["lead_id"] == ids["sast_critical"]), packaged, limits

    main, unused = ("main", "main", "server.cpp", 1, 9), ("unused", "unused", "native/src/parse.c", 2, 4)
    # Nothing is paid for, not even the scores, without the parser's output or without a C++ database for the C file.
    admitted(main, unused, attempt="attempt-stops", stops="no tree-sitter output")
    admitted(attempt="attempt-no-database", stops=r"no C\+\+ database for the target's C and C\+\+ files")
    assert not roles

    lead, packaged, limits = admitted(main, unused, attempt="attempt-not-parsed")
    assert lead["status"] == "admitted" and packaged
    assert limits == ["reachability can't set any C++ finding aside: the run has no tree-sitter output to check the lines with"]

    _parse_output(run_root, monkeypatch)
    lead, packaged, limits = admitted(main, attempt="attempt-other", gaps=[Gap("source_file_not_compiled", path=unused[2])])
    assert (lead["status"], lead["residual_coverage"]) == ("not_admitted", "first_check_file_not_built") and not packaged
    assert limits == []

    lead, packaged, limits = admitted(main, attempt="attempt-unseen")           # the store says nothing about the lead's C file
    assert lead["status"] == "admitted" and packaged and limits == []

    lead, packaged, limits = admitted(main, unused, attempt="attempt-unused")
    assert (lead["status"], lead["residual_coverage"]) == ("not_admitted", "first_check_no_route_found") and not packaged
    assert limits == []


def test_a_configuration_without_the_vetting_table_pays_for_nothing(_packages_template, tmp_path, monkeypatch) -> None:
    """As in a run that was frozen before the table existed. Switching both filters off on purpose lets the review go on."""
    monkeypatch.setattr("appsec_review.jobs.job_inference_security_review.job.open_worker_core", open_retrieval_core)
    config_path, run_root = _clone_workspace(_packages_template.base, _packages_template.run_id, tmp_path)
    settings = _fast_settings(load_config(config_path).job(JOB_ID).typed_settings)
    settings = replace(settings, first_check=FirstCheckSettings(True, 4, model_profile="triage"))
    roles: Counter[str] = Counter()

    def infer(request, *, timeout_seconds):
        roles[request.role] += 1
        return ModelResult({"schema": FIRST_CHECK_RESULT, "items": [
            {"lead_id": finding["lead_id"], "evidence": ["O1"], "reason": "Judged from the observation.", "answer": "looks_real",
             "severity": "high", "ceiling": None, "lines": []} for finding in request.task_input["findings"]]})

    job = build_job(infer=infer, repository_root=ROOT)
    outputs = {uid: _packages_template.outputs[uid] for uid in EARLY_UNITS[:2]}
    shutil.rmtree(run_root / REQUESTS)          # the template's answers would be used again
    with_table = config_path.read_text()
    config_path.write_text(with_table.replace("[vetting]\nallow_missing_reachability = true\n", ""))
    frozen = _make_job_ctx(run_root, config_path, _packages_template.run_id, job, typed_settings=settings, attempt_id="attempt-old")
    # The lanes and the attack chains refuse as well: a restart can begin with them.
    for uid in ("triage.lead_severity", "lead_review.teams", "attack_chains.compose_candidates"):
        with pytest.raises(VettingNotConfiguredError, match="current configuration"):
            _run_unit(job, frozen, uid, dict(_packages_template.outputs))
    assert not roles

    config_path.write_text(with_table.replace("allow_missing_reachability = true", (
        'severities = ["critical", "high", "medium", "low", "info"]\nreachable_only = false')))
    everything = _make_job_ctx(run_root, config_path, _packages_template.run_id, job, typed_settings=settings, attempt_id="attempt-all")
    assert "first_check" in _run_unit(job, everything, "triage.lead_severity", outputs)
    assert set(roles) == {FIRST_CHECKER}


@pytest.mark.usefixtures("lookups_in_process")
def test_the_issue_gate_decides_which_claims_a_lane_vets(_packages_template, tmp_path, monkeypatch) -> None:
    """The gate in the running lane: a claim in a function no input reaches stops there; without a model the job stops."""
    module = "appsec_review.jobs.job_inference_security_review.job"
    monkeypatch.setattr(f"{module}.open_worker_core", open_retrieval_core)
    config_path, run_root = _clone_workspace(_packages_template.base, _packages_template.run_id, tmp_path)
    base = load_config(config_path).job(JOB_ID).typed_settings
    settings = replace(
        _fast_settings(base, triage_enabled=False, budget_packages=1),
        lanes=replace(base.lanes, lead_admission=("critical", "high", "unknown"), lead_admission_kev=False, hunt_max_units=0),
        decision_audit=replace(base.decision_audit, enabled=False),
        reach_judgments=replace(base.reach_judgments, enabled=False),
    )
    store = tmp_path / "store.sqlite"
    # The scripted claim names the file, so its line is 1.
    with Builder(store, build="server", producer="test") as builder:
        builder.add_functions([Function("main", "main", "server.cpp", 1, 9, True, False),
                               Function("unused", "unused", "native/src/parse.c", 1, 4, True, False)])
        builder.add_roots([Root("main", "main")])
        builder.finish(complete=True)
    monkeypatch.setattr(f"{module}.published_stores", lambda *_roots: PublishedStores((store,), ({"path": store.name},)))

    def review(attempt: str, settings=settings):
        roles: Counter[str] = Counter()
        scripted = _fast_infer(ScriptedInfer({"ids": _packages_template.ids}), zero_claims=False)

        def infer(request, *, timeout_seconds):
            roles[request.role] += 1
            return scripted(request, timeout_seconds=timeout_seconds)

        job = build_job(infer=infer, repository_root=ROOT)
        job_ctx = _make_job_ctx(run_root, config_path, _packages_template.run_id, job, typed_settings=settings, attempt_id=attempt)
        return _run_unit(job, job_ctx, "lead_review.teams", dict(_packages_template.outputs)), roles

    _parse_output(run_root, monkeypatch, first=1)
    lane, roles = review("attempt-dead")
    document = _read(run_root, lane["artifact"])
    assert [(row["decision"], row["reason"]) for rows in document["triage"].values() for row in rows] == [
        ("set_aside", "no_route_found")]
    assert document["proposals"] == {} and Role.INDEPENDENT_VERIFIER.value not in roles

    with pytest.raises(IntegrityError, match="max_rounds"):
        review("attempt-rounds", replace(settings, rounds=replace(settings.rounds, max_rounds=2)))

    def unreachable(*_arguments, **_options):
        raise LeadCheckOutageError("no model answers")

    monkeypatch.setattr("appsec_review.review.claim_gate.score_issues", unreachable)
    with pytest.raises(LeadCheckOutageError, match="no model answers"):
        review("attempt-outage")


@dataclass(frozen=True)
class _Found:
    """A finding of the review: where it is, how it was judged and what the gate said about it."""

    entity: str
    state: ClaimState = ClaimState.SUPPORTED
    severity: str = "high"
    reachable: bool = True
    recorded: bool = True


#: The program of the fixture's C files: ``p`` calls ``q``, and nothing connects ``r`` with either.
_PROGRAM = {"p": ("native/src/parse.c", 2, 4), "q": ("native/src/parse.c", 5, 5), "r": ("native/src/io.c", 1, 4)}


def _composed(template, tmp_path: Path, monkeypatch, found: Mapping[str, _Found], *, store: bool = True,
              gaps: Sequence[str] = (), gate_ran: bool = True) -> tuple[set[frozenset[str]], dict, dict]:
    """Run the job's composition step on ``found``: the pairs the model was asked about, its document and its event."""
    module = "appsec_review.jobs.job_inference_security_review.job"
    config_path, run_root = _clone_workspace(template.base, template.run_id, tmp_path)
    base = load_config(config_path).job(JOB_ID).typed_settings
    settings = _fast_settings(base)
    settings = replace(
        settings, rounds=replace(settings.rounds, max_attack_chains=4),
        attack_chains=replace(settings.attack_chains, continuity_producers=("job_native_continuity/native-export/1",)))
    names = {claim_id(name): name for name in found}
    asked: set[frozenset[str]] = set()
    scripted = ScriptedInfer({"ids": template.ids})

    def infer(request, *, timeout_seconds):
        assert request.task_input["task"] == "chain_composer"
        asked.update(frozenset((names[pair["from_claim_id"]], names[pair["to_claim_id"]]))
                     for pair in request.task_input["input"]["admitted_pairs"])
        return scripted(request, timeout_seconds=timeout_seconds)

    job = build_job(infer=infer, repository_root=ROOT)
    job_ctx = _make_job_ctx(run_root, config_path, template.run_id, job, typed_settings=settings)

    outputs: dict[str, dict] = {}
    for unit_id in EARLY_UNITS[:2]:
        outputs[unit_id] = _run_unit(job, job_ctx, unit_id, outputs)

    def reference(path: Path) -> dict:
        return {"path": path.relative_to(run_root).as_posix(), "sha256": file_sha256(path),
                "size_bytes": path.stat().st_size}

    def written(name: str, document: Mapping) -> dict:
        path = job_ctx.attempt_root / name
        atomic_json(path, document)
        return reference(path)

    writer = LedgerWriter(job_ctx.attempt_root / "found.jsonl", "lead_review.teams")
    if not gate_ran:                # accepting the inputs opened it
        shutil.rmtree(_rows_root(job_ctx.attempt_root))
    gate = IssueGateWriter(job_ctx.attempt_root, "lead") if gate_ran else None
    adjudications, scores = [], []
    for name, finding in found.items():
        cid, adjudication = claim_id(name), "adjudication-" + claim_id(name).removeprefix("claim-")
        writer.cell_terminal(CellRecord(
            cell_id="cell-" + cid.removeprefix("claim-"), lane=Lane.LEAD, package_id="package-1",
            role=Role.RED_TEAM_ANALYST, persona="generalist", stack_profile="generic", task="lead_red",
            claim_id=None, status=CellStatus.SUCCEEDED, attempts=1))
        writer.propose_claim(Claim(cid, Lane.LEAD, "package-1", (template.ids[finding.entity],), "CWE-22",
                                   SecurityPredicate.PATH_TRAVERSAL, (), name))
        writer.transition(cid, ClaimState.PROPOSED, ClaimState.SUPPORTED, reason="adjudication",
                          adjudication_id=adjudication)
        if finding.state is ClaimState.CONFIRMED:
            writer.transition(cid, ClaimState.SUPPORTED, ClaimState.CONFIRMED, reason="adjudication",
                              adjudication_id=adjudication)
        adjudications.append({"claim_id": cid, "state": finding.state.value, "adjudication_id": adjudication,
                              "predicates": []})
        scores.append({"score_id": f"score-{name}", "claim_id": cid, "provider": SEVERITY_PROVIDER,
                       "technical_severity": finding.severity})
        if gate is not None and finding.recorded:
            gate.add(gate_record(name, reachability=REACHABLE if finding.reachable else NOT_REACHABLE))
    writer.seal()
    empty = LedgerWriter(job_ctx.attempt_root / "empty.jsonl", "hunt_review.teams")
    empty.seal()
    written("out/scores_and_findings/scores.json", {"scores": scores})
    outputs |= {unit_id: {"ledger_shard": reference(empty.path), "artifact": written(f"{unit_id}.json", {})}
                for unit_id in ("hunt_review.teams", "scoring.score_claims")}
    outputs["lead_review.teams"] = {"ledger_shard": reference(writer.path), "artifact": written("lead.json", {})}
    outputs["adjudicate.apply_policy"] = {"ledger_shard": reference(empty.path),
                                          "artifact": written("records.json", {"adjudications": adjudications})}
    outputs["packages.assemble_hunt_packages"] = {
        "artifact": written("packages.json", {"accepted_cwe_ids": [], "rule_predicates": {}})}

    published = PublishedStores((), (), tuple(gaps))
    if store:
        path = tmp_path / "program.sqlite"
        with Builder(path, build="server", producer="test") as builder:
            builder.add_functions([Function(name, name, *place, True, False) for name, place in _PROGRAM.items()])
            builder.add_roots([Root("p", "main")])
            builder.add_edges([("p", "q", "direct_call", "native/src/parse.c", 3, "")])
            builder.finish(complete=True)
        published = PublishedStores((path,), ({"path": path.name},), tuple(gaps))
    monkeypatch.setattr(f"{module}.published_stores", lambda *_roots: published)
    monkeypatch.setattr(f"{module}.open_worker_core", open_retrieval_core)

    unit = _run_unit(job, job_ctx, "attack_chains.compose_candidates", outputs)
    [event] = [row for row in map(json.loads, (job_ctx.attempt_root / "events.jsonl").read_text().splitlines())
               if row["event"] == "INFERENCE_REVIEW_ATTACK_CHAIN_COMPOSITION_COMPLETED"]
    return asked, _read(run_root, unit["artifact"]), event


_CONFIRMED_IN_P = _Found("sast_critical", ClaimState.CONFIRMED)


@pytest.mark.usefixtures("lookups_in_process")
def test_the_job_asks_only_about_findings_that_the_programs_calls_join(_index_template, tmp_path, monkeypatch) -> None:
    asked, document, event = _composed(_index_template, tmp_path, monkeypatch, {
        "writes": _CONFIRMED_IN_P, "called": _Found("codeql_high"), "elsewhere": _Found("sast_suppressed"),
        "too_low": _Found("codeql_high", severity="medium")})
    assert asked == {frozenset({"writes", "called"})}
    assert not [gap for gap in document["gaps"] if "link_unknown:call_path" in gap]
    assert document["links"]["left_out_below_vetting_severity"] == 1
    assert (event["findings"], event["pairs"]) == (3, document["links"]["pairs"])


@pytest.mark.usefixtures("lookups_in_process")
@pytest.mark.parametrize("store", [False, True])
def test_a_missing_program_store_is_a_named_gap_and_joins_nothing(
        _index_template, tmp_path, monkeypatch, store) -> None:
    lost = "reachability: no program store for the C++ database 0123456789ab of client"
    asked, document, _event = _composed(_index_template, tmp_path, monkeypatch, {
        "writes": _CONFIRMED_IN_P, "called": _Found("codeql_high"), "elsewhere": _Found("sast_suppressed")},
        store=store, gaps=(lost,))
    # The store that is there still joins what it shows; only what it doesn't show stays unknown.
    assert asked == ({frozenset({"writes", "called"})} if store else set())
    assert any("link_unknown:call_path" in gap and lost in gap for gap in document["gaps"]), document["gaps"]


@pytest.mark.usefixtures("lookups_in_process")
def test_a_finding_that_the_gate_set_aside_enters_no_pair(_index_template, tmp_path, monkeypatch) -> None:
    asked, document, event = _composed(_index_template, tmp_path, monkeypatch, {
        "writes": _CONFIRMED_IN_P, "called": _Found("codeql_high"),
        "set_aside": _Found("codeql_high", ClaimState.CONFIRMED, reachable=False)})
    assert asked == {frozenset({"writes", "called"})}
    assert document["links"]["left_out_not_admitted"] == 1 and event["findings"] == 2
    assert any("1 of 3 supported or confirmed findings were set aside" in gap for gap in document["gaps"])


@pytest.mark.usefixtures("lookups_in_process")
def test_a_finding_that_the_gate_has_no_record_of_enters_no_pair(_index_template, tmp_path, monkeypatch) -> None:
    asked, document, event = _composed(_index_template, tmp_path, monkeypatch, {
        "writes": _CONFIRMED_IN_P, "called": _Found("codeql_high"),
        "lost": _Found("codeql_high", ClaimState.CONFIRMED, recorded=False)})
    assert asked == {frozenset({"writes", "called"})} and event["findings"] == 2
    assert document["links"]["left_out_without_gate_record"] == [claim_id("lost")]
    assert any("1 of 3 supported or confirmed findings have no record" in gap for gap in document["gaps"])


@pytest.mark.usefixtures("lookups_in_process")
def test_an_attempt_without_gate_records_composes_no_chain(_index_template, tmp_path, monkeypatch) -> None:
    with pytest.raises(IntegrityError, match="no records"):
        _composed(_index_template, tmp_path, monkeypatch, {"writes": _CONFIRMED_IN_P, "called": _Found("codeql_high")},
                  gate_ran=False)


def test_an_admitted_lead_is_checked_first_and_stays_out_only_after_a_no(_index_template, tmp_path, monkeypatch) -> None:
    monkeypatch.setattr("appsec_review.jobs.job_inference_security_review.job.open_worker_core", open_retrieval_core)
    config_path, run_root = _clone_workspace(_index_template.base, _index_template.run_id, tmp_path)
    ids = _index_template.ids
    settings = _fast_settings(load_config(config_path).job(JOB_ID).typed_settings)
    settings = replace(settings, lanes=replace(settings.lanes, lead_admission=("critical", "high")),
                       first_check=FirstCheckSettings(True, 4, model_profile="triage", check_admitted="all"))
    other_roles = _fast_infer(ScriptedInfer({"ids": ids}))

    def infer(request, *, timeout_seconds):
        if request.role != FIRST_CHECKER:
            return other_roles(request, timeout_seconds=timeout_seconds)
        return ModelResult({"schema": FIRST_CHECK_RESULT, "items": [
            {"lead_id": finding["lead_id"], "evidence": ["O1"], "reason": "Judged from the observation.",
             "answer": "does_not_look_real" if finding["lead_id"] == ids["sast_high"] else "looks_real",
             "severity": "high", "ceiling": None, "lines": []}
            for finding in request.task_input["findings"]]})

    job = build_job(infer=infer, repository_root=ROOT)
    job_ctx = _make_job_ctx(run_root, config_path, _index_template.run_id, job, typed_settings=settings)
    questions = run_root / scoring_total.FILE               # a count that nobody can read, which the log has to say
    questions.parent.mkdir(parents=True, exist_ok=True)
    questions.write_bytes(b"not a database" * 100)
    outputs: dict[str, dict] = {}
    for uid in EARLY_UNITS[:5]:
        outputs[uid] = _run_unit(job, job_ctx, uid, outputs)

    logged = map(json.loads, (job_ctx.attempt_root / "events.jsonl").read_text().splitlines())
    assert [event["file"] for event in logged if event["event"] == scoring_total.FAILED_EVENT] == [questions.as_posix()]
    packages = outputs["packages.assemble_lead_packages"]
    admission = {entry["lead_id"]: entry for entry in _read(job_ctx.run_root, packages["artifact"])["admission"]}
    assert (admission[ids["codeql_high"]]["status"], admission[ids["codeql_high"]]["reasons"]) == (
        "admitted", ["reported_severity", "first_check_looks_real"])
    refused = admission[ids["sast_high"]]
    assert (refused["status"], refused["reasons"], refused["residual_coverage"]) == (
        "not_admitted", [], "first_check_does_not_look_real")
    excluded = _read(job_ctx.run_root, packages["excluded_leads"])
    assert excluded["policy"]["first_check"] == {"enabled": True, "check_admitted": "all"}
    assert [row["first_check"]["would_admit"] for row in excluded["leads"] if row["lead_id"] == ids["sast_high"]] == [
        ["reported_severity"]]


@pytest.mark.usefixtures("lookups_in_process")
def test_late_synthesis_and_publication_units_execute_directly(_early_units_template, tmp_path, monkeypatch) -> None:
    config_path, run_root = _clone_workspace(_early_units_template.base, _early_units_template.run_id, tmp_path)
    base_settings = load_config(config_path).job(JOB_ID).typed_settings
    fast_settings = _fast_settings(base_settings, triage_enabled=False, budget_packages=1)
    job = build_job(infer=_fast_infer(ScriptedInfer({"ids": _early_units_template.ids})), repository_root=ROOT)
    job_ctx = _make_job_ctx(run_root, config_path, _early_units_template.run_id, job, typed_settings=fast_settings)

    # The call budget ended before every claim of the club had a score
    unscored = "club_claim_scoring_unfinished: 0 failed and 2 waiting of 5: the review's call budget is used up (2)"
    unrated = "club_claim_scoring_unrated: none of the claims of the club (3) has a rating: refused: 3"
    lane_unrated = "claim_scoring_unrated: none of the claims about leads (3) has a rating: refused: 3"
    written = {}
    for name, document in (("preverified", {}), ("report", {"propositions": []})):
        path = job_ctx.output_dir(INDEPENDENT_CLUB_VERIFICATION) / f"{name}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        atomic_json(path, document)
        written[name] = {"path": path.relative_to(run_root).as_posix(), "sha256": file_sha256(path),
                         "size_bytes": path.stat().st_size}
    monkeypatch.setattr(
        independent_club_bridge, "finalize_independent_club_verification",
        lambda **_options: independent_club_bridge.IndependentClubVerificationResult(
            report_ref=written["report"], counts={}, gaps=(unscored, unrated, "independent_club_verifier:prop-1:REFUSED")))

    outputs: dict[str, dict] = {
        **_early_units_template.outputs,
        "club_verification.verify_propositions": {"enabled": True, "preverified": written["preverified"]}}
    merged = outputs["merge.claims"]
    # The merged document says that the budget ended before every claim of the lanes had a score
    document = _read(run_root, merged["artifact"])
    document["accounting"] = {**document.get("accounting", {}),
                              "claim_scoring": budget_end("claim_scoring", {"a": "budget", "b": "budget", "c": None})}
    unfinished_merge = job_ctx.attempt_root / "unfinished-merge.json"
    atomic_json(unfinished_merge, document)
    lane_unfinished = "claim_scoring_unfinished: 0 failed and 2 waiting of 3: the review's call budget is used up (2)"
    outputs["merge.claims"] = {
        **merged, "gaps": [*merged["gaps"], lane_unrated, "claim scope: something else"],
        "artifact": {"path": unfinished_merge.relative_to(run_root).as_posix(), "sha256": file_sha256(unfinished_merge),
                     "size_bytes": unfinished_merge.stat().st_size}}
    for uid in LATE_UNITS:
        outputs[uid] = _run_unit(job, job_ctx, uid, outputs)

    handoff_out = outputs["publication.publish_handoff"]
    assert handoff_out["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert [gap for gap in handoff_out["gaps"] if "club" in gap] == [
        "independent_review_club: blind verification or upstream club reported coverage gaps", unscored, unrated]
    assert [gap for gap in handoff_out["gaps"] if gap.startswith("claim")] == [lane_unfinished, lane_unrated]
    handoff_doc = _read(job_ctx.run_root, handoff_out["artifact"])
    assert handoff_doc["schema"] == "appsec-review/inference-review-handoff/3"

    # Completeness tamper guard in publish_claim_ledger
    comp_doc_path = job_ctx.run_root / outputs["completeness.audit"]["artifact"]["path"]
    tampered_comp = job_ctx.attempt_root / "tampered-completeness.json"
    atomic_json(tampered_comp, {**json.loads(comp_doc_path.read_text(encoding="utf-8")), "ledger_head_sha256": "0" * 64})
    bad_comp = {
        **outputs,
        "completeness.audit": {
            **outputs["completeness.audit"],
            "artifact": {
                "path": tampered_comp.relative_to(job_ctx.run_root).as_posix(),
                "sha256": file_sha256(tampered_comp),
                "size_bytes": tampered_comp.stat().st_size,
            },
        },
    }
    with pytest.raises(IntegrityError, match="ledger changed between"):
        _run_unit(job, job_ctx, "publication.publish_claim_ledger", bad_comp)

    # Duplicate chain cell identity guard in completeness.audit
    compose_doc_path = job_ctx.run_root / outputs["attack_chains.compose_candidates"]["artifact"]["path"]
    refute_doc_path = job_ctx.run_root / outputs["attack_chains.refute_edges"]["artifact"]["path"]
    tampered_compose = job_ctx.attempt_root / "tampered-compose.json"
    tampered_refute = job_ctx.attempt_root / "tampered-refute.json"
    atomic_json(tampered_compose, {**json.loads(compose_doc_path.read_text(encoding="utf-8")), "expected_cells": {"cell-dup": "hunt"}})
    atomic_json(tampered_refute, {**json.loads(refute_doc_path.read_text(encoding="utf-8")), "expected_cells": {"cell-dup": "hunt"}})
    dup_chain_outputs = {
        **outputs,
        "attack_chains.compose_candidates": {
            **outputs["attack_chains.compose_candidates"],
            "artifact": {
                "path": tampered_compose.relative_to(job_ctx.run_root).as_posix(),
                "sha256": file_sha256(tampered_compose),
                "size_bytes": tampered_compose.stat().st_size,
            },
        },
        "attack_chains.refute_edges": {
            **outputs["attack_chains.refute_edges"],
            "artifact": {
                "path": tampered_refute.relative_to(job_ctx.run_root).as_posix(),
                "sha256": file_sha256(tampered_refute),
                "size_bytes": tampered_refute.stat().st_size,
            },
        },
    }
    with pytest.raises(IntegrityError, match="duplicate"):
        _run_unit(job, job_ctx, "completeness.audit", dup_chain_outputs)


@pytest.mark.usefixtures("lookups_in_process")
@pytest.mark.parametrize("second", ["second-model", None], ids=["two-verifiers", "one-verifier"])
def test_a_claim_that_a_verifier_rejects_is_published_apart_from_the_confirmed(
        _packages_template, tmp_path, monkeypatch, second) -> None:
    slots = ("verifier", "verifier_second") if second else ("verifier",)
    monkeypatch.setattr("appsec_review.jobs.job_inference_security_review.job.open_worker_core", open_retrieval_core)
    config_path, run_root = _clone_workspace(_packages_template.base, _packages_template.run_id, tmp_path)
    config_path.write_text(config_path.read_text().replace("allow_missing_reachability = true", (
        'severities = ["critical", "high", "medium", "low", "info"]\nreachable_only = false')))
    settings = _fast_settings(load_config(config_path).job(JOB_ID).typed_settings)
    settings = replace(
        settings, lanes=replace(settings.lanes, hunt_max_units=0),
        models=MappingProxyType({**settings.models, "verifier_second": replace(
            settings.models["verifier"], model="second-model")}),
        verification=replace(settings.verification, independent_verifiers=slots))
    scripted = ScriptedInfer({"ids": _packages_template.ids})
    undecided = _fast_infer(scripted)

    def infer(request, *, timeout_seconds):
        if request.role == "independent_verifier" and request.model != "second-model":
            answer = scripted(request, timeout_seconds=timeout_seconds)
            if final := answer.proposal.get("result"):
                final["disposition"] = "contradicted"
                for entry in final["per_predicate"].values():
                    entry["stance"] = "contradicts"
            return answer
        return undecided(request, timeout_seconds=timeout_seconds)

    job = build_job(infer=ChainInfer(inner=infer), repository_root=ROOT)
    job_ctx = _make_job_ctx(run_root, config_path, _packages_template.run_id, job, typed_settings=settings)
    outputs = {uid: _packages_template.outputs[uid] for uid in EARLY_UNITS[:6]}
    for uid in (*EARLY_UNITS[6:], *LATE_UNITS):
        outputs[uid] = _run_unit(job, job_ctx, uid, outputs)

    handoff = _read(job_ctx.run_root, outputs["publication.publish_handoff"]["artifact"])
    results = json.loads((job_ctx.run_root / handoff["verifier_results"]["path"]).read_text(encoding="utf-8"))
    assert [slot["model"] for slot in results["verifiers"]][1:] == [second][:len(slots) - 1]
    assert [row["outcome"] for row in results["claims"]] == ["verifiers_disagree" if second else "verifier_disagrees"]
    assert {entry["result"] for entry in results["claims"][0]["verifiers"]} == {"reject", *(["undecided"] if second else [])}
    assert handoff["accounting"]["claims_by_state"]["confirmed"] == 0
    assert handoff["finding_packages"] == handoff["score_packages"] == handoff["remediation_intake"] == []


@pytest.mark.usefixtures("lookups_in_process")
def test_audit_publish_rejects_disagreeing_lane_warrants_and_obligations(_early_units_template, tmp_path, monkeypatch) -> None:
    config_path, run_root = _clone_workspace(_early_units_template.base, _early_units_template.run_id, tmp_path)
    base_settings = load_config(config_path).job(JOB_ID).typed_settings
    fast_settings = _fast_settings(base_settings, triage_enabled=False, budget_packages=1)
    job = build_job(infer=_fast_infer(ScriptedInfer({"ids": _early_units_template.ids})), repository_root=ROOT)
    job_ctx = _make_job_ctx(run_root, config_path, _early_units_template.run_id, job, typed_settings=fast_settings)

    outputs: dict[str, dict] = dict(_early_units_template.outputs)
    for uid in LATE_UNITS[:-1]:
        outputs[uid] = _run_unit(job, job_ctx, uid, outputs)

    captured: list[tuple] = []

    def _capture_audit(*, run_root, attempt_root, origin, scope, collection, inputs, settings):
        captured.append((run_root, attempt_root, origin, scope, collection, inputs, settings))
        raise AuditUnavailable("input_unavailable: skip encryption")

    monkeypatch.setattr(job_audit, "publish_decision_audit", _capture_audit)
    outputs["publication.publish_handoff"] = _run_unit(job, job_ctx, "publication.publish_handoff", outputs)
    assert outputs["publication.publish_handoff"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert any("decision_audit_input_unavailable" in str(g) for g in outputs["publication.publish_handoff"]["gaps"])

    run_root_cap, attempt_root, origin, scope, collection, audit_inputs, audit_settings = captured[0]

    lead_lane_path = run_root_cap / audit_inputs.lanes[0]["path"]
    lead_lane_doc = json.loads(lead_lane_path.read_text(encoding="utf-8"))
    tampered_lane = attempt_root / "units" / "lead_review" / "teams" / "lane-tampered-w.json"
    atomic_json(tampered_lane, {**lead_lane_doc, "warrants": {"path": "x", "sha256": "0" * 64}})
    bad_inputs: AuditInputs = replace(
        audit_inputs,
        lanes=(
            {"path": tampered_lane.relative_to(run_root_cap).as_posix(), "sha256": file_sha256(tampered_lane)},
            audit_inputs.lanes[1],
        ),
    )
    with pytest.raises(IntegrityError, match="disagree on predicate warrant production"):
        job_audit._publish(
            run_root=run_root_cap,
            attempt_root=attempt_root,
            origin=origin,
            scope=scope,
            collection=collection,
            inputs=bad_inputs,
            settings=audit_settings,
        )

    tampered_ob = attempt_root / "units" / "lead_review" / "teams" / "lane-tampered-ob.json"
    atomic_json(tampered_ob, {**lead_lane_doc, "evidence_obligations": None})
    bad_ob_inputs: AuditInputs = replace(
        audit_inputs,
        lanes=(
            {"path": tampered_ob.relative_to(run_root_cap).as_posix(), "sha256": file_sha256(tampered_ob)},
            audit_inputs.lanes[1],
        ),
    )
    with pytest.raises(IntegrityError, match="disagree on evidence obligation production"):
        job_audit._publish(
            run_root=run_root_cap,
            attempt_root=attempt_root,
            origin=origin,
            scope=scope,
            collection=collection,
            inputs=bad_ob_inputs,
            settings=audit_settings,
        )
