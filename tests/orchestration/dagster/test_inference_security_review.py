"""Dagster acceptance for ``job_inference_security_review`` slice 1 (design "Slice 1 definition of done")."""
from __future__ import annotations

import dataclasses
from datetime import datetime
import json
from pathlib import Path
import re
import shutil

import pytest

pytest.importorskip("dagster")

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from appsec_review.config import load_config
from appsec_review.guidance import load_registry
from appsec_review.jobs.job_inference_security_review.job import package_entities
from appsec_review.review import provider_outage
from appsec_review.review.capability import (
    FORBIDDEN_PARAMETERS, IN_PROCESS_TOOLS, TOOL_SCHEMAS, CellCapability, with_entities,
)
from appsec_review.review.models import ClaimState, IntegrityError, Role
from appsec_review.review.ship_block import ShipBlockInputs, decide as decide_ship_block
from appsec_review.runtime.artifacts import resolve_current_attempt, unit_step_dir, unseal_tree
from appsec_review.runtime.runner import JobRunner
from appsec_review.storage import file_sha256
from tests.fixtures.inference_review.acceptance import (
    JOB, ROOT, build_registry, define_job, write_config, write_overlay, write_scenario,
)
from tests.fixtures.inference_review.builder import build_accepted_index_set, shard_path
from tests.fixtures.inference_review.fake_infer import NARRATIVES

R1_UNITS = (
    "scope.accept_manifest", "scope.assemble_scope", "packages.plan_hunt_campaign",
    "packages.assemble_lead_packages", "packages.assemble_hunt_packages",
    "lead_review.teams", "hunt_review.teams", "merge.claims",
    "adjudicate.apply_policy", "scoring.score_claims", "completeness.audit",
    "publication.publish_claim_ledger", "publication.compare_approved_questions", "publication.publish_handoff",
)
SCHEMAS = ROOT / "docs" / "schemas" / "inference-security-review"
FAST_REVIEW_SENTINEL = "# fast-review-no-hunting"
NO_HUNTING_SENTINEL = "# no-hunting-only"
NO_TRIAGE_SENTINEL = "# no-triage"

_RECEIPT_DERIVED_ID = re.compile(r"^(?:evrel|finding|score|adjudication|judge)-[0-9a-f]{64}$")


@pytest.fixture(autouse=True)
def _noop_fsync(monkeypatch) -> None:
    import appsec_review.inference.recording as rec_mod
    import appsec_review.storage.atomic as atomic_mod

    monkeypatch.setattr(atomic_mod.os, "fsync", lambda _fd: None)
    monkeypatch.setattr(rec_mod.os, "fsync", lambda _fd: None)


@pytest.fixture(scope="module")
def _base_index_template(tmp_path_factory):
    import fcntl
    import pickle

    base_tmp = tmp_path_factory.getbasetemp()
    # Under xdist, getbasetemp() is <basetemp>/gwN; share in parent <basetemp>
    shared_parent = base_tmp.parent if base_tmp.name.startswith(("gw", "popen-gw")) else base_tmp
    shared_parent.mkdir(parents=True, exist_ok=True)
    lock_file = shared_parent / "_index_tpl.lock"
    tpl_root = shared_parent / "_index_tpl_v1"
    meta_file = shared_parent / "_index_tpl_v1.pkl"
    with lock_file.open("w") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        if not meta_file.is_file() or not tpl_root.is_dir():
            if tpl_root.exists():
                unseal_tree(tpl_root)
                shutil.rmtree(tpl_root, ignore_errors=True)
            tpl_root.mkdir(parents=True, exist_ok=True)
            tpl_cfg = write_config(tpl_root, tpl_root / "runs")
            tpl_fx = build_accepted_index_set(tpl_root, history_change_count=9, config=tpl_cfg)
            meta_file.write_bytes(pickle.dumps(tpl_fx))
        else:
            tpl_fx = pickle.loads(meta_file.read_bytes())
    return tpl_root, tpl_fx


@pytest.fixture(scope="module")
def _shard_index_template(tmp_path_factory):
    import fcntl
    import pickle

    base_tmp = tmp_path_factory.getbasetemp()
    shared_parent = base_tmp.parent if base_tmp.name.startswith(("gw", "popen-gw")) else base_tmp
    shared_parent.mkdir(parents=True, exist_ok=True)
    lock_file = shared_parent / "_index_tpl_10.lock"
    tpl_root = shared_parent / "_index_tpl_v10"
    meta_file = shared_parent / "_index_tpl_v10.pkl"
    with lock_file.open("w") as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        if not meta_file.is_file() or not tpl_root.is_dir():
            if tpl_root.exists():
                unseal_tree(tpl_root)
                shutil.rmtree(tpl_root, ignore_errors=True)
            tpl_root.mkdir(parents=True, exist_ok=True)
            tpl_cfg = write_config(tpl_root, tpl_root / "runs")
            tpl_fx = build_accepted_index_set(tpl_root, history_change_count=10, config=tpl_cfg)
            meta_file.write_bytes(pickle.dumps(tpl_fx))
        else:
            tpl_fx = pickle.loads(meta_file.read_bytes())
    return tpl_root, tpl_fx


@pytest.fixture(scope="module")
def _schema_registry() -> Registry:
    documents = [json.loads(path.read_text()) for path in SCHEMAS.glob("*.schema.json")]
    return Registry().with_resources((item["$id"], Resource.from_contents(item)) for item in documents)


def _clone_template(tpl_root: Path, tpl_fx, base: Path):
    shutil.copytree(tpl_root, base, symlinks=True, dirs_exist_ok=True)
    updates = {}
    for f in dataclasses.fields(tpl_fx):
        val = getattr(tpl_fx, f.name)
        if isinstance(val, Path) and val.is_relative_to(tpl_root):
            updates[f.name] = base / val.relative_to(tpl_root)
    return dataclasses.replace(tpl_fx, **updates)


def _prepare(base: Path, logs: Path, monkeypatch, *, teams: int, cells: Path | None = None,
             history_change_count: int = 9, config_overrides=None, config_extra: str = "",
             verifier_profile: str = "default", template=None, **scenario):
    if base.exists():
        unseal_tree(base)
    shutil.rmtree(base, ignore_errors=True)
    logs.mkdir(parents=True, exist_ok=True)
    merged_overrides = {
        "backoff_seconds": [0, 0],
        "budget_team_packages": 8,
        **dict(config_overrides or {}),
    }
    if template is not None:
        fixture = _clone_template(template[0], template[1], base)
        cfg_frozen = fixture.run_root / "data" / "configuration"
        if cfg_frozen.exists():
            unseal_tree(cfg_frozen)
            shutil.rmtree(cfg_frozen)
    else:
        base.mkdir(parents=True)
    if True:
        monkeypatch.setenv("APPSEC_REVIEW_CONFIG_OVERLAY", str(write_overlay(base, teams)))
        config = write_config(base, base / "runs", overrides=merged_overrides, extra=config_extra)
        raw_cfg = (
            config.read_text(encoding="utf-8")
            .replace('model_profile = "verifier"', f'model_profile = "{verifier_profile}"', 1)
            .replace(f"[jobs.{JOB}.settings.decision_audit]\nenabled = true", f"[jobs.{JOB}.settings.decision_audit]\nenabled = false", 1)
            .replace(f"[jobs.{JOB}.settings.result_cache]\nenabled = true", f"[jobs.{JOB}.settings.result_cache]\nenabled = false", 1)
        )
        if FAST_REVIEW_SENTINEL in config_extra or NO_HUNTING_SENTINEL in config_extra:
            raw_cfg = raw_cfg.replace(
                f"[jobs.{JOB}.settings.hunting]\nenabled = true",
                f"[jobs.{JOB}.settings.hunting]\nenabled = false",
                1,
            )
        if FAST_REVIEW_SENTINEL in config_extra:
            raw_cfg = raw_cfg.replace(
                f"[jobs.{JOB}.settings.roles.adjudication_judge]\nenabled = true",
                f"[jobs.{JOB}.settings.roles.adjudication_judge]\nenabled = false",
                1,
            ).replace(
                "max_attack_chains = 50",
                "max_attack_chains = 0",
                1,
            )
        if NO_TRIAGE_SENTINEL in config_extra:
            raw_cfg = raw_cfg.replace(
                f"[jobs.{JOB}.settings.triage]\nenabled = true",
                f"[jobs.{JOB}.settings.triage]\nenabled = false",
                1,
            )
        config.write_text(raw_cfg, encoding="utf-8")
        if template is None:
            fixture = build_accepted_index_set(base, history_change_count=history_change_count, config=config)
    if cells is not None:
        seed_dir = fixture.run_root / "jobs" / JOB / "default" / "_seed_cells"
        seed_dir.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(cells, seed_dir)
    monkeypatch.setenv("APPSEC_C7_CONFIG", str(config))
    monkeypatch.setenv("APPSEC_C7_SCENARIO", str(write_scenario(
        logs, fixture.ids, calls=str(logs / "calls.jsonl"), captures=str(logs / "captures"), **scenario)))
    return fixture, config


def _tags(fixture) -> dict[str, str]:
    return {"appsec/application_run_id": fixture.run_id}


_CACHED_DAGSTER_JOBS: dict[tuple[str, str], object] = {}


def _cached_define_job():
    import os
    cfg_path = os.environ["APPSEC_C7_CONFIG"]
    key = (cfg_path, file_sha256(Path(cfg_path)))
    cached = _CACHED_DAGSTER_JOBS.get(key)
    if cached is None:
        if len(_CACHED_DAGSTER_JOBS) >= 4:
            _CACHED_DAGSTER_JOBS.clear()
        cached = define_job()
        _CACHED_DAGSTER_JOBS[key] = cached
    return cached


def _multiprocess(fixture, dagster_root: Path, *, op_selection: list[str] | None = None) -> None:
    import dagster._core.executor.multiprocess as _dag_mp
    from dagster import DagsterInstance, execute_job, reconstructable

    _cached_define_job()
    _dag_mp.STEP_ITERATION_INTERVAL = 0.02
    dagster_root.mkdir(parents=True, exist_ok=True)
    with DagsterInstance.local_temp(tempdir=str(dagster_root)) as instance:
        result = execute_job(
            reconstructable(_cached_define_job),
            instance=instance,
            tags=_tags(fixture),
            op_selection=op_selection,
        )
        assert result.success


def _in_process(fixture, *, success: bool = True):
    result = _cached_define_job().execute_in_process(tags=_tags(fixture), raise_on_error=False)
    assert result.success is success
    return result


def _attempt(fixture) -> Path:
    inst = fixture.run_root / "jobs" / JOB / "default"
    return sorted(p for p in inst.iterdir() if p.is_dir() and not p.is_symlink() and p.name.startswith("attempt_"))[-1]


def _json(path: Path):
    return json.loads(path.read_text(encoding="utf-8"))


def _unit(attempt: Path, unit_id: str) -> Path:
    return unit_step_dir(attempt, unit_id)


def _handoff(attempt: Path) -> dict:
    return _json(attempt / "out" / "scores_and_findings" / "inference-review-handoff.json")


def _strip_volatile(value):
    if isinstance(value, str):
        if _RECEIPT_DERIVED_ID.match(value):
            return f"{value.split('-', 1)[0]}-<receipt-derived>"
        return value
    if isinstance(value, list):
        items = [_strip_volatile(item) for item in value]
        if items and all(isinstance(item, dict) for item in items):
            return sorted(items, key=lambda item: json.dumps(item, sort_keys=True))
        return items
    if isinstance(value, dict):
        dropped = {
            "ledger_head_sha256", "projection_sha256", "retrieval_receipt_sha256",
            "receipt_sha256", "sha256", "path", "file", "relation_id",
            "finding_package_id", "score_id", "event_content_sha256",
        }
        return {k: _strip_volatile(v) for k, v in value.items() if k not in dropped}
    return value


def _canonical(attempt: Path) -> dict:
    handoff = _handoff(attempt)
    projection = _json(attempt / "out" / "claim_ledger" / "projection.json")
    return {
        "package_manifest": handoff["package_manifest_sha256"],
        "handoff": _strip_volatile(handoff),
        "claims": _strip_volatile(projection["claims"]),
        "cells": _strip_volatile(projection["cells"]),
        "gaps": _strip_volatile(projection["gaps"]),
    }


def _calls(logs: Path) -> list[dict]:
    path = logs / "calls.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []


_CACHED_JOB = None


def _cached_job():
    global _CACHED_JOB
    if _CACHED_JOB is None:
        _CACHED_JOB = build_registry().build(JOB)
    return _CACHED_JOB


def _runner_attempt(config: Path, fixture, *, stop_before: str | None = None):
    job = _cached_job()
    runner = JobRunner(load_config(config))
    inst = fixture.run_root / "jobs" / JOB / "default"
    prior_cells = None
    if inst.is_dir():
        seed = inst / "_seed_cells"
        if seed.is_dir():
            prior_cells = seed
        else:
            priors = sorted(p for p in inst.iterdir() if p.is_dir() and not p.is_symlink() and p.name.startswith("attempt_"))
            if priors and (priors[-1] / "cells").is_dir():
                prior_cells = priors[-1] / "cells"
    claim = runner.begin_attempt(job, run_id=fixture.run_id, trigger="manual_rerun")
    if prior_cells is not None and prior_cells.is_dir():
        dst_cells = (fixture.run_root / claim["attempt_path"]) / "cells"
        shutil.copytree(prior_cells, dst_cells, dirs_exist_ok=True)
        unseal_tree(dst_cells)
        if prior_cells.name == "_seed_cells":
            shutil.rmtree(prior_cells)
    outputs: dict[str, dict] = {}
    for unit in job.units:
        if unit.unit_id == stop_before:
            return runner, job, claim, outputs
        outputs[unit.unit_id] = dict(runner.execute_or_reuse_unit(job, claim, unit.unit_id))
    return runner.finalize_attempt(job, claim), job, claim


def _validator(name: str, registry: Registry | None = None) -> Draft202012Validator:
    if registry is None:
        documents = [json.loads(path.read_text()) for path in SCHEMAS.glob("*.schema.json")]
        registry = Registry().with_resources((item["$id"], Resource.from_contents(item)) for item in documents)
    return Draft202012Validator(json.loads((SCHEMAS / f"{name}.schema.json").read_text()), registry=registry)


def _failed_cells(attempt: Path) -> set[str]:
    proj_path = attempt / "out" / "claim_ledger" / "projection.json"
    if proj_path.is_file():
        projection = _json(proj_path)
    else:
        from appsec_review.jobs.job_inference_security_review import stages
        from appsec_review.review.ledger import project

        run_root = attempt.parents[3]
        shards = [
            run_root / _json(attempt / "out" / "review_cells" / f"{lane_name}-lane.json")["ledger_shard"]["path"]
            for lane_name in ("lead", "hunt")
        ]
        projection = project(stages.merge_verified(shards).events).to_json()
    return {
        cell_id for cell_id, records in projection["cells"].items()
        if records[0]["status"] not in {"succeeded", "not_launched"}
    }


def test_manifest_naming_an_evaluator_root_fails_startup_and_blocks_publication(tmp_path: Path, monkeypatch, _base_index_template, _shard_index_template) -> None:
    fixture, _config = _prepare(tmp_path / "appsec-multi-vuln-guide" / "review", tmp_path / "logs", monkeypatch, teams=1)
    _in_process(fixture, success=False)
    attempt = _attempt(fixture)
    status = _json(_unit(attempt, "scope.accept_manifest") / "status.json")
    assert status["status"] == "FAILED" and status["error"]["type"] == "IntegrityError"
    assert resolve_current_attempt(fixture.run_root, JOB, "default") is None
    assert not (tmp_path / "logs" / "calls.jsonl").exists()


def test_slice1_post_review_shard_tamper_blocks_publication(tmp_path: Path, monkeypatch, _base_index_template) -> None:
    base, logs = tmp_path / "review", tmp_path / "logs"
    fixture, config = _prepare(
        base, logs, monkeypatch, teams=2, template=_base_index_template,
        config_overrides={"budget_team_packages": 2}, config_extra=FAST_REVIEW_SENTINEL + NO_TRIAGE_SENTINEL,
    )
    _runner_attempt(config, fixture)
    accepted_before = resolve_current_attempt(fixture.run_root, JOB, "default")
    assert accepted_before is not None

    runner, job, claim, _partial = _runner_attempt(config, fixture, stop_before="publication.publish_claim_ledger")
    bad_hist = shard_path(fixture, "history", "git-history")
    unseal_tree(bad_hist.parent)
    with bad_hist.open("ab") as handle:
        handle.write(b"tampered")
    with pytest.raises(IntegrityError):
        runner.execute_or_reuse_unit(job, claim, "publication.publish_claim_ledger")
    with pytest.raises(ValueError):
        runner.finalize_attempt(job, claim)
    assert resolve_current_attempt(fixture.run_root, JOB, "default") == accepted_before


VERIFIER_PROFILE = f"""
[jobs.{JOB}.settings.models.verifier_custom]
provider = "claude-cli"
model = "verifier-test-model"
reasoning = "high"
max_input_tokens = 32000
max_output_tokens = 8000
max_queries = 40
max_turns = 12
timeout_seconds = 600
"""


def test_a_distinct_verifier_profile_moves_the_pending_finding_to_ship_blocking(
    tmp_path: Path, monkeypatch, _base_index_template, _schema_registry
) -> None:
    fixture, config = _prepare(
        tmp_path / "review", tmp_path / "logs", monkeypatch, teams=2, template=_base_index_template,
        config_extra=FAST_REVIEW_SENTINEL + VERIFIER_PROFILE, verifier_profile="verifier_custom",
    )
    settings = load_config(config).job(JOB).typed_settings
    assert settings.profile_for(Role.INDEPENDENT_VERIFIER).model == "verifier-test-model"
    _runner_attempt(config, fixture)
    attempt = _attempt(fixture)
    handoff = _handoff(attempt)
    _validator("handoff", _schema_registry).validate(handoff)
    assert handoff["verification"]["distinct"] is True and handoff["verification"]["warning"] is None
    findings = _findings(attempt, handoff)
    confirmed = [item for item in findings.values() if item["state"] == "confirmed"]
    assert len(confirmed) == 1
    assert confirmed[0]["independence"]["verifier_model_distinct"] is True
    assert confirmed[0]["ship_block"]["conditions"]["verifier_model_distinct"] is True
    shared_decision = decide_ship_block(ShipBlockInputs(
        claim_state=ClaimState.CONFIRMED, technical_severity="critical", severity_score_id="score-1",
        lead_families=("ci_rule",), kev_listed=None, verifier_model_distinct=False,
    ))
    distinct_decision = decide_ship_block(ShipBlockInputs(
        claim_state=ClaimState.CONFIRMED, technical_severity="critical", severity_score_id="score-1",
        lead_families=("ci_rule",), kev_listed=None, verifier_model_distinct=True,
    ))
    assert shared_decision.status.value == "ship_blocking_pending_distinct_verification"
    assert distinct_decision.status.value == "ship_blocking"
    finding_validator = _validator("finding-package", _schema_registry)
    for item in findings.values():
        finding_validator.validate(item)
    verifier_captures = [
        _json(path) for path in sorted((tmp_path / "logs" / "captures").glob("*.json"))
        if _json(path)["role"] == "independent_verifier"
    ]
    assert verifier_captures and {doc["model"] for doc in verifier_captures} == {"verifier-test-model"}


def test_forcing_a_whole_lane_to_fail_publishes_a_degraded_incomplete_handoff(
    tmp_path: Path, monkeypatch, _base_index_template, _schema_registry
) -> None:
    fixture, _config = _prepare(
        tmp_path / "review", tmp_path / "logs", monkeypatch, teams=4, template=_base_index_template,
        config_overrides={"budget_team_packages": 10}, config_extra=FAST_REVIEW_SENTINEL, unusable_roles=["hypothesis_hunter"],
    )
    _in_process(fixture)
    handoff = _handoff(_attempt(fixture))
    _validator("handoff", _schema_registry).validate(handoff)
    lanes = {item["lane"]: item for item in handoff["accounting"]["lanes"]}
    assert handoff["status"] == "DEGRADED" and handoff["accounting"]["review_incomplete"] is True
    assert lanes["hunt"]["outcome"] == "FAILED" and lanes["hunt"]["review_incomplete"] is True
    assert lanes["hunt"]["cells_by_status"]["invalid"] == lanes["hunt"]["packages_expected"] >= 2
    assert lanes["hunt"]["claims_total"] == 0
    assert lanes["lead"]["outcome"] == "DEGRADED" and handoff["accounting"]["claims_by_state"]["confirmed"] == 1
    assert handoff["accounting"]["gaps_by_class"]["schema_error"] >= 2


def test_a_provider_that_answers_no_hunter_stops_the_review(
    tmp_path: Path, monkeypatch, _base_index_template, _schema_registry
) -> None:
    fixture, _config = _prepare(
        tmp_path / "review", tmp_path / "logs", monkeypatch, teams=4, template=_base_index_template,
        config_overrides={"budget_team_packages": 10}, config_extra=FAST_REVIEW_SENTINEL, fail_roles=["hypothesis_hunter"],
    )
    monkeypatch.setattr(provider_outage, "STOPPING_PACKAGES", 1)        # the hunt lane has only a few packages
    _in_process(fixture, success=False)
    assert resolve_current_attempt(fixture.run_root, JOB, "default") is None


def test_slice1_acceptance_handoff_contracts(
    tmp_path: Path, monkeypatch, _base_index_template, _schema_registry
) -> None:
    base, logs = tmp_path / "review", tmp_path / "logs-1"
    fixture, _config = _prepare(
        base, logs, monkeypatch, teams=2, template=_base_index_template,
        config_overrides={"budget_team_packages": 7}, config_extra=NO_HUNTING_SENTINEL)
    _in_process(fixture)
    attempt = _attempt(fixture)

    graph = define_job().graph
    names = {node.name for node in graph.node_defs}
    assert {f"standalone__inference_security_review__{unit.replace('.', '__')}" for unit in R1_UNITS} <= names
    statuses = {unit: _json(_unit(attempt, unit) / "status.json") for unit in R1_UNITS}
    assert {value["status"] for value in statuses.values()} == {"SUCCEEDED"}
    assert _json(attempt / "claim.json")["orchestration"]["system"] == "dagster"

    handoff = _handoff(attempt)
    _validator("handoff", _schema_registry).validate(handoff)
    accounting = handoff["accounting"]
    assert accounting["exact"] and handoff["status"] == "DEGRADED" and accounting["review_incomplete"] is False
    states = accounting["claims_by_state"]
    assert all(states[state] >= 1 for state in ("confirmed", "supported", "insufficient_evidence")), states
    assert states["duplicate"] == 0
    lanes = {item["lane"]: item for item in accounting["lanes"]}
    assert accounting["duplicate_proposals"] == 1 and lanes["hunt"]["duplicate_proposals"] == 1
    assert sum(lane["cells_by_status"]["failed"] for lane in lanes.values()) >= 1
    assert accounting["gaps_by_class"]["worker_gap"] >= 1
    assert lanes["hunt"]["cells_by_status"]["not_launched"] >= 1 and accounting["gaps_by_class"]["budget_gap"] >= 1
    assert accounting["gaps_by_class"].get("authority_error", 0) == 0
    projection = _json(attempt / "out" / "claim_ledger" / "projection.json")
    not_launched = [records[0] for records in projection["cells"].values() if records[0]["status"] == "not_launched"]
    budget_gaps = {gap["gap_id"] for gap in projection["gaps"] if gap["gap_class"] == "budget_gap"}
    assert not_launched and all(set(record["gap_ids"]) <= budget_gaps for record in not_launched)
    worker_gaps = [gap for gap in projection["gaps"] if gap["gap_class"] == "worker_gap"]
    assert any(gap["subject_id"].startswith("cell-") for gap in worker_gaps)
    finding_validator = _validator("finding-package", _schema_registry)
    score_validator = _validator("score-package", _schema_registry)
    for item in handoff["finding_packages"]:
        path = attempt / "out" / "scores_and_findings" / "findings" / f"{item['finding_package_id']}.json"
        assert file_sha256(path) == item["sha256"]
        finding_validator.validate(_json(path))
    for item in handoff["score_packages"]:
        score_validator.validate(_json(attempt / "out" / "scores_and_findings" / "scores" / f"{item['score_id']}.json"))
    coverage = _json(fixture.run_root / handoff["coverage_matrix"]["path"])
    assert {row["status"] for row in coverage["rows"]} == {"reviewed", "gap", "not_launched"}
    assert any(
        row["reason"] == "below_hunt_cutoff" or str(row["reason"]).startswith("beyond_hunt_max_units")
        for row in coverage["rows"]
    )
    _assert_ship_block_and_remediation_intake(attempt, handoff)
    _assert_verifier_blind(logs)
    _assert_capabilities_isolated(fixture, attempt)
    _assert_reference_enrichment(fixture, attempt)


def test_slice1_capacity_invariance(tmp_path: Path, monkeypatch, _base_index_template) -> None:
    base = tmp_path / "review"
    logs_1 = tmp_path / "logs-1"
    fx_1, cfg_1 = _prepare(
        base, logs_1, monkeypatch, teams=1, template=_base_index_template,
        config_overrides={"budget_team_packages": 2}, config_extra=FAST_REVIEW_SENTINEL + NO_TRIAGE_SENTINEL,
    )
    _runner_attempt(cfg_1, fx_1)
    first = _canonical(_attempt(fx_1))

    unseal_tree(base)
    shutil.rmtree(base)
    monkeypatch.setitem(globals(), "_CACHED_JOB", None)  # it still holds the deleted attempt's open files
    logs_5 = tmp_path / "logs-5"
    fx_5, cfg_5 = _prepare(
        base, logs_5, monkeypatch, teams=5, template=_base_index_template,
        config_overrides={"budget_team_packages": 2}, config_extra=FAST_REVIEW_SENTINEL + NO_TRIAGE_SENTINEL,
    )
    assert load_config(cfg_5).job(JOB).typed_settings.teams.review_teams == 5
    _runner_attempt(cfg_5, fx_5)
    assert _canonical(_attempt(fx_5)) == first
    assert len(_calls(logs_5)) == len(_calls(logs_1))


def test_slice1_failed_cell_selective_retry(tmp_path: Path, monkeypatch, _base_index_template) -> None:
    logs = tmp_path / "logs"
    fx, cfg = _prepare(
        tmp_path / "review", logs, monkeypatch, teams=2, template=_base_index_template,
        config_overrides={"budget_team_packages": 8}, config_extra=FAST_REVIEW_SENTINEL + NO_TRIAGE_SENTINEL,
    )
    _runner_attempt(cfg, fx, stop_before="merge.claims")

    failed = _failed_cells(_attempt(fx))
    before = len(_calls(logs))
    outcome, _job, _claim = _runner_attempt(cfg, fx)
    rerun = {item["cell_id"] for item in _calls(logs)[before:]}
    assert failed and rerun == failed | {"provider-health"}      # and the question whether the provider works again
    for lane_name in ("lead", "hunt"):
        lane_doc = _json(_attempt(fx) / "out" / "review_cells" / f"{lane_name}-lane.json")
        assert lane_doc["counts"]["cells_run"] == len(failed & set(lane_doc["expected_cells"]))
    assert outcome["status"]["status"] == "COMPLETED_WITH_GAPS"


def _findings(attempt: Path, handoff: dict) -> dict[str, dict]:
    root = attempt / "out" / "scores_and_findings" / "findings"
    return {item["finding_package_id"]: _json(root / f"{item['finding_package_id']}.json")
            for item in handoff["finding_packages"]}


def _assert_ship_block_and_remediation_intake(attempt: Path, handoff: dict) -> None:
    findings = _findings(attempt, handoff)
    summary = handoff["ship_block"]
    assert summary["policy"] == "ship-block-policy/1"
    assert summary["by_status"]["ship_blocking"] == 0
    assert summary["by_status"]["decision_pending"] == len(findings) >= 3
    assert sum(summary["by_lane"]["hunt"].values()) + sum(summary["by_lane"]["lead"].values()) == len(findings)
    for package in findings.values():
        lane = summary["by_lane"][package["lane"]]
        assert lane[package["ship_block"]["status"]] >= 1
        assert package["ship_block"]["displayed_context"]["decides"] is False
        assert package["independence"]["verifier_model_distinct"] is False
        assert package["ship_block"]["citations"]["score_ids"] == [
            package["ship_block"]["inputs"]["technical_severity"]["score_id"]]
    assert handoff["verification"]["distinct"] is False and handoff["verification"]["warning"]
    intake = {item["finding_package_id"] for item in handoff["remediation_intake"]}
    backlog = {item["finding_package_id"]: item for item in handoff["verification_backlog"]}
    assert intake == {key for key, item in findings.items() if item["state"] == "confirmed"} and intake
    assert set(backlog) == {key for key, item in findings.items() if item["state"] == "supported"} and backlog
    for key, item in backlog.items():
        assert item["label"] == "unconfirmed" and item["missing_predicates"] == findings[key]["missing_predicates"]
        assert item["missing_predicates"]
    assert [item["job_id"] for item in handoff["planned_consumers"]] == [
        "job_remediation_planning", "job_remediation_validation", "job_final_publication_gate",
        "job_openvex_export", "job_final_report_publication"]


def _assert_reference_enrichment(fixture, attempt: Path) -> None:
    schema = json.loads((ROOT / "docs" / "schemas" / "review-packages.schema.json").read_text())
    validator = Draft202012Validator(schema)
    leads, hunts = [], []
    for lane in ("lead", "hunt"):
        document = _json(attempt / "out" / "review_packages" / f"{lane}-packages.json")
        assert document["cwe_reference"]["source"] == "mitre_catalog" and document["cwe_reference"]["gap"] is None
        assert {"CWE-120", "CWE-89", "CWE-416"} <= set(document["accepted_cwe_ids"])
        for item in document["packages"]:
            package = _json(fixture.run_root / item["path"])
            validator.validate(package)
            (leads if lane == "lead" else hunts).extend(package["lead_menu"])
    enriched = [lead for lead in leads if lead["advisory_context"]
                and any(advisory["nvd"] and advisory["nvd"][0]["cvss"] for advisory in lead["advisory_context"]["advisories"])
                and lead["advisory_context"]["summary"]["kev_listed"] is True
                and lead["advisory_context"]["summary"]["epss_percentile"] is not None]
    assert [lead["observation_id"] for lead in enriched] == [fixture.ids["dep_high"]]
    assert any(gap.startswith("stale_feed:") for lead in leads if lead["advisory_context"]
               for advisory in lead["advisory_context"]["advisories"] for gap in advisory["gaps"])
    assert any(weakness["source"] == "mitre_catalog" and weakness["abstraction"] for lead in leads
               for weakness in lead["weaknesses"])
    compact = [lead["advisory_summary"] for lead in hunts if lead["advisory_summary"]]
    assert compact and all(set(item) == {"cve_ids", "kev_listed", "epss_percentile", "max_cvss"} for item in compact)
    scoring = attempt / "out" / "scores_and_findings"
    scores = _json(scoring / "scores.json")
    snapshot = fixture.feed_pins["mitre"]["snapshot_id"]
    assert scores["impact_class"]["rule"] == "cwe-impact-derivation/1"
    assert scores["impact_class"]["catalog"]["status"] == "current"
    assert scores["impact_class"]["catalog"]["snapshot_id"] == snapshot
    derived = []
    for item in scores["scores"]:
        package = _json(scoring / "scores" / item["file"])
        impact = [factor for factor in package["factors"] if factor["factor"] == "impact_class"]
        cited = [citation for citation in package["factor_citations"] if citation["factor"] == "impact_class"]
        if impact and impact[0]["detail"]["basis"] == ["derived"]:
            assert impact[0]["detail"]["catalog_snapshot"] == [snapshot]
            assert cited[0]["references"] and all(reference.startswith(f"mitre-cwe:{snapshot}:")
                                                  for reference in cited[0]["references"])
            derived.append(impact[0]["value"])
    assert derived


def _assert_verifier_blind(logs: Path) -> None:
    captures = sorted((logs / "captures").glob("*.json"))
    verifier_paths = [path for path in captures if _json(path)["role"] == "independent_verifier"]
    assert verifier_paths
    markers = [value for key, value in NARRATIVES.items() if key not in {"verifier", "blue"}]
    markers += [NARRATIVES["blue"].split("{claim}")[0]]
    for path in verifier_paths:
        text = path.read_text()
        request = json.loads(text)
        assert "statement" not in request["task_input"]["input"]["claim"]
        assert not any(marker in text for marker in markers), path.name
        assert "for the scripted review" not in text


def _assert_capabilities_isolated(fixture, attempt: Path) -> None:
    roles = load_registry(ROOT)["roles"]
    guide = "appsec-multi-vuln-guide"
    for lane in ("lead", "hunt"):
        document = _json(attempt / "out" / "review_cells" / f"{lane}-lane.json")
        granted = package_entities(
            fixture.run_root, _json(attempt / "out" / "review_packages" / f"{lane}-packages.json"))
        for row in (with_entities(record, document["entity_sets"]) for record in document["capabilities"]):
            navigation = {"expand", "read_source"} if row["role"] in {
                "red_team_analyst", "hypothesis_hunter", "blue_team_refuter", "independent_verifier"} else {"expand"}
            assert set(row["tools"]) <= (set(roles[row["role"]]["tools"]) | navigation) & IN_PROCESS_TOOLS
            assert set(row["entities"]) <= set(granted[row["package_id"]])
            assert not row["entity_prefixes"] and guide not in json.dumps(row)
            assert all(set(TOOL_SCHEMAS[tool]["properties"]) & FORBIDDEN_PARAMETERS <= {"path"} for tool in row["tools"])
            capability = CellCapability.issue(
                **{key: row[key] for key in (
                    "run_id", "manifest_sha256", "package_id", "package_sha256", "round", "tools", "indexes",
                    "entities", "entity_prefixes", "graph_scopes", "max_queries", "max_turns", "page_size",
                    "max_depth", "max_result_bytes",
                ) if key in row},
                read_view_sha256=row.get("read_view_sha256"),
                scanner_blind=row.get("scanner_blind", False),
                role=Role(row["role"]),
            )
            assert capability.capability_sha256 == row["capability_sha256"]
            outside = fixture.ids["advisory_fact"]
            assert outside not in row["entities"]
            always_denied = [
                {"tool": "find", "parameters": {"path": f"../{guide}/expected.json"}},
                {"tool": "find", "parameters": {"name": f"/{guide}/expected.json"}},
            ]
            if capability.read_view_sha256 is None:
                always_denied.append({"tool": "find", "parameters": {"identity": outside}})
            for request in always_denied:
                assert hasattr(capability.authorize(request), "code"), request
    receipts = list((attempt / "cells").glob("*/attempt-*.json"))
    assert receipts and not any(guide in path.read_text() for path in receipts)


def test_slice1_lanes_run_in_parallel_under_dagster_multiprocess(
    tmp_path: Path, monkeypatch, _base_index_template
) -> None:
    base, logs = tmp_path / "review", tmp_path / "logs-parallel"
    gate = "{run}/jobs/" + JOB + "/default/attempt_*/teams/hunt_review/status.json"
    fixture, _config = _prepare(
        base, logs, monkeypatch, teams=1, template=_base_index_template,
        config_overrides={"budget_team_packages": 2}, config_extra=FAST_REVIEW_SENTINEL + NO_TRIAGE_SENTINEL,
        gate=gate.format(run=(base / "runs" / "2026-10-12-0001").as_posix()),
    )
    lane_prefix = [
        "standalone__inference_security_review__begin",
        *(
            f"standalone__inference_security_review__{unit.replace('.', '__')}"
            for unit in (
                "scope.accept_manifest", "scope.assemble_scope", "triage.lead_severity",
                "packages.plan_hunt_campaign", "packages.assemble_lead_packages",
                "packages.assemble_hunt_packages", "lead_review.teams", "hunt_review.teams",
            )
        ),
    ]
    _multiprocess(fixture, tmp_path / "dagster-parallel", op_selection=lane_prefix)
    attempt = _attempt(fixture)
    lead = _json(_unit(attempt, "lead_review.teams") / "status.json")
    hunt = _json(_unit(attempt, "hunt_review.teams") / "status.json")
    stamp = datetime.fromisoformat
    assert lead["status"] == "SUCCEEDED" and hunt["status"] == "SUCCEEDED"
    assert stamp(lead["started_at"]) < stamp(hunt["completed_at"])
    assert stamp(hunt["started_at"]) < stamp(lead["completed_at"])
    assert _json(attempt / "claim.json")["orchestration"]["system"] == "dagster"


def test_slice1_shard_invalidation_selective_cell_reuse(tmp_path: Path, monkeypatch, _base_index_template, _shard_index_template) -> None:
    overrides = {"budget_team_packages": 8}
    base_seed, logs_seed = tmp_path / "review-seed", tmp_path / "logs-seed"
    fx_seed, cfg_seed = _prepare(
        base_seed, logs_seed, monkeypatch, teams=1, template=_base_index_template,
        config_overrides=overrides, config_extra=FAST_REVIEW_SENTINEL + NO_TRIAGE_SENTINEL,
    )
    _r1, _j1, c1, _ = _runner_attempt(cfg_seed, fx_seed, stop_before="merge.claims")
    seed_attempt = _attempt(fx_seed)
    failed = _failed_cells(seed_attempt)
    cells = tmp_path / "cells-kept"
    shutil.copytree(seed_attempt / "cells", cells)

    base, logs_shard = tmp_path / "review-shard", tmp_path / "logs-shard"
    fixture, config = _prepare(
        base, logs_shard, monkeypatch, teams=1, template=_shard_index_template, cells=cells, history_change_count=10,
        config_overrides=overrides, config_extra=FAST_REVIEW_SENTINEL + NO_TRIAGE_SENTINEL,
    )
    _r2, _j2, c2, _ = _runner_attempt(config, fixture, stop_before="merge.claims")
    attempt = _attempt(fixture)
    hunt_doc = _json(attempt / "out" / "review_cells" / "hunt-lane.json")
    lead_doc = _json(attempt / "out" / "review_cells" / "lead-lane.json")
    packages = _json(attempt / "out" / "review_packages" / "hunt-packages.json")["packages"]
    native = next(item["package_id"] for item in packages if "history" in " ".join(item["dependency_shards"]))
    unaffected = next(item["package_id"] for item in packages if "history" not in " ".join(item["dependency_shards"]))
    native_cells = {row["cell_id"] for row in hunt_doc["capabilities"] if row["package_id"] == native}
    unaffected_red = {
        row["cell_id"] for row in hunt_doc["capabilities"]
        if row["package_id"] == unaffected and row["role"] in {"hypothesis_hunter", "control_auditor"}
    }
    called = {item["cell_id"] for item in _calls(logs_shard)}
    assert native_cells and native_cells <= called
    assert unaffected_red and unaffected_red.isdisjoint(called - failed)
    assert hunt_doc["counts"]["cells_reused"] >= len(unaffected_red - failed)
    assert lead_doc["counts"]["cells_reused"] == 0
    assert lead_doc["counts"]["cells_run"] == len(lead_doc["expected_cells"])


STATUSES = ("ship_blocking", "ship_blocking_pending_distinct_verification", "needs_verification",
            "decision_pending", "not_ship_blocking")
