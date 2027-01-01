"""Focused unit tests for cooperating streaming Club bridge concurrency and SAST-blind re-analysis bounces."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import re
import threading
from types import SimpleNamespace
from typing import Any, Mapping

import pytest

from appsec_review.config import load_config
from appsec_review.config.inference_review import parse_inference_review_settings
from appsec_review.inference import ModelResult, ProviderError, ReviewModelRequest
from appsec_review.jobs.artifacts import INDEPENDENT_CLUB_VERIFICATION
from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.jobs.job_inference_security_review import independent_club_bridge as club_bridge
from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
    INDEPENDENT_CLUB_VERIFICATION_SCHEMA,
    PREVERIFIED_CLUB_PROPOSITIONS_SCHEMA,
    load_promoted_club_findings,
    verify_independent_club_propositions,
)
from appsec_review.jobs.job_inference_security_review.job import JOB_ID, PRODUCES, _read, build_job
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.observability import EventLog
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind as IndexRelation,
    RelationRecord,
    SourceLocation,
    write_manifest,
)
from appsec_review.retrieval.core import resolve_accepted_manifest
from appsec_review.retrieval.index import IndexSelection
from appsec_review.review.asked_source import lines_shown
from appsec_review.review.capability import TOOL_OBSERVATION_PREFIX
from appsec_review.review.claims import claim_identity
from appsec_review.review.identity import sha256_hex
from appsec_review.review.independent_club import (
    BOARD_SCHEMA,
    COHORT_ACCOUNTING_SCHEMA,
    FOLLOWUP_LEDGER_SCHEMA,
    HANDOFF_SCHEMA as CLUB_HANDOFF_SCHEMA,
    JOB_ID as CLUB_JOB_ID,
    JOB_SCHEMA as CLUB_JOB_SCHEMA,
    PROPOSITION_HANDOFF_SCHEMA,
    NeutralVerifierProposition,
)
from appsec_review.review.ledger import Projection
from appsec_review.review.models import Predicate, Role, SecurityPredicate
from appsec_review.review.scope import AcceptedScope, SourceFile
from appsec_review.review.value_checks import CHECK, Spot
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.runtime.job import JobContext
from appsec_review.storage import atomic_json, file_sha256
from appsec_review.storage.shared import publication_scope
from appsec_review.storage.validation import validation_scope
from tests.config_support import toml_document
from tests.fixtures.inference_review.fake_infer import ScriptedInfer, red_result
from tests.review.test_team_handler import build_accepted_index_set, job_tables, write_config

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "a" * 64
FINGERPRINT = "b" * 64
LEDGER_HEAD = "d" * 64


@pytest.fixture(autouse=True)
def _no_fsync(monkeypatch: pytest.MonkeyPatch) -> None:
    import appsec_review.inference.recording as rec_mod
    import appsec_review.storage.atomic as atomic_mod

    monkeypatch.setattr(os, "fsync", lambda _fd: None)
    monkeypatch.setattr(atomic_mod.os, "fsync", lambda _fd: None)
    monkeypatch.setattr(rec_mod.os, "fsync", lambda _fd: None)


def _loc(snapshot: str, path: str, file_sha: str, start_line: int = 1, end_line: int = 8) -> SourceLocation:
    return SourceLocation(
        snapshot,
        path,
        file_sha,
        0,
        64,
        start_line,
        end_line,
        1,
        2,
        {"tool": "fixture"},
        "exact",
        1.0,
    )


def _write_bound_ref(run_root: Path, rel_path: str, doc: Mapping[str, Any]) -> dict[str, Any]:
    path = run_root / rel_path
    atomic_json(path, doc)
    return {
        "path": rel_path,
        "sha256": file_sha256(path),
        "size_bytes": path.stat().st_size,
    }


def _publish_completed_instance(
    run_root: Path,
    job_id: str,
    *,
    source_fingerprint: str = SNAPSHOT,
    attempt_id: str = "attempt_0001",
    outputs: Mapping[str, Any] | None = None,
) -> Path:
    inst_dir = run_root / "jobs" / job_id / "default"
    attempt_dir = inst_dir / attempt_id
    attempt_dir.mkdir(parents=True, exist_ok=True)
    if outputs is not None:
        atomic_json(attempt_dir / "result.json", {"outputs": dict(outputs)})
    write_instance_status(
        attempt_dir,
        run_id=run_root.name,
        job_id=job_id,
        instance="default",
        attempt_id=attempt_id,
        terminal_status="SUCCEEDED",
        source_fingerprint=source_fingerprint,
        started_at="2026-12-15T00:00:00Z",
        completed_at="2026-12-15T00:00:05Z",
        duration_ms=5000,
    )
    flip_current_symlink(inst_dir, attempt_id)
    return attempt_dir


def _labels_by_kind(req: ReviewModelRequest) -> dict[str, str]:
    inp = req.task_input["input"]
    by_kind: dict[str, str] = {}
    for row in inp["area_entities"]:
        by_kind.setdefault(str(row["kind"]), str(row["label"]))
    return by_kind


def _publish_club_handoff(
    run_root: Path,
    *,
    target_snapshot: str,
    manifest_sha: str,
    prod_pairs: tuple[tuple[str, str], ...],
    board_items: list[dict[str, Any]],
    propositions: list[NeutralVerifierProposition],
    issue_decisions: dict[str, Any] | None = None,
) -> None:
    selection = IndexSelection(producer_indexes=prod_pairs, custody_outputs=())
    read_view_sha = selection.view_identity(manifest_sha)
    club_base = "jobs/job_independent_review_club/default/attempt_0001/out"

    board_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_board_and_coverage/board.json",
        {
            "schema": BOARD_SCHEMA,
            "run_id": run_root.name,
            "read_view_sha256": read_view_sha,
            "binary_evidence_present": False,
            "index_selection": {
                "producer_indexes": [list(p) for p in prod_pairs],
                "custody_outputs": [],
            },
            "board_items": board_items,
        },
    )
    obs_ref = _write_bound_ref(
        run_root,
        f"{club_base}/sealed_observations/observations.json",
        {"schema": "appsec-review/independent-club-observation/1", "items": []},
    )
    blue_ref = _write_bound_ref(
        run_root,
        f"{club_base}/embedded_blue_challenges/challenges.json",
        {"schema": "appsec-review/independent-club-challenge/1", "items": []},
    )
    followup_ref = _write_bound_ref(
        run_root,
        f"{club_base}/autonomous_followup_ledger/followup-ledger.json",
        {"schema": FOLLOWUP_LEDGER_SCHEMA, "items": []},
    )
    vh_ref = _write_bound_ref(
        run_root,
        f"{club_base}/verifier_handoffs/verifier-handoffs.json",
        {
            "schema": PROPOSITION_HANDOFF_SCHEMA,
            "propositions": [p.to_dict() for p in propositions],
            "verifier_views": [p.verifier_view() for p in propositions],
            **({"issue_decisions": issue_decisions} if issue_decisions is not None else {}),
        },
    )
    acct_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_accounting_and_metrics/accounting.json",
        {
            "schema": COHORT_ACCOUNTING_SCHEMA,
            "sast_blind": True,
            "leaked_sast_fields": [],
            "verifier_handoffs_emitted": len(propositions),
        },
    )
    metrics_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_accounting_and_metrics/metrics.json",
        {"schema": "appsec-review/independent-club-metrics/1"},
    )
    timeline_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_operator_timeline/timeline.json",
        {"schema": "appsec-review/independent-club-timeline/1", "events": []},
    )
    summary_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_accounting_and_metrics/handoff.json",
        {
            "schema": CLUB_HANDOFF_SCHEMA,
            "run_id": run_root.name,
            "attempt_id": "attempt_0001",
            "target_snapshot": target_snapshot.removeprefix("target-sha256:"),
            "accepted_manifest_sha256": manifest_sha,
            "read_view_sha256": read_view_sha,
            "semantic_settings_sha256": "e" * 64,
            "sast_blind": True,
            "board": board_ref,
            "sealed_observations": obs_ref,
            "blue_challenges": blue_ref,
            "followup_ledger": followup_ref,
            "verifier_handoffs": vh_ref,
            "accounting": acct_ref,
            "metrics": metrics_ref,
            "timeline": timeline_ref,
            "gap_ids": [],
        },
    )
    _publish_completed_instance(
        run_root,
        CLUB_JOB_ID,
        source_fingerprint=target_snapshot,
        outputs={
            "publication.publish_handoff": {
                "schema": CLUB_JOB_SCHEMA,
                "artifact": summary_ref,
            }
        },
    )


def _build_two_hop_club_fixture(
    tmp_path: Path,
    *,
    include_second_hop: bool,
    max_reanalysis_bounces: int,
    other_files: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    run_root = tmp_path / "2026-12-15-0001"
    target_root = tmp_path / "target_src"

    worker_rel = "src/service/worker.cpp"
    worker_text = (
        "int dispatch_job(const char* cmd) {\n"
        "    return run_worker_cmd(cmd);\n"
        "}\n"
        "int run_worker_cmd(const char* cmd) {\n"
        "    return exec_shell_sink(cmd);\n"
        "}\n"
    )
    ingress_rel = "src/ingress/api_gateway.cpp"
    ingress_text = (
        "int http_post_job(const char* untrusted_body) {\n"
        "    return dispatch_job(untrusted_body);\n"
        "}\n"
    )

    files = {worker_rel: worker_text, **(other_files or {})}
    if include_second_hop:
        files[ingress_rel] = ingress_text

    source_entities: list[EntityRecord] = []
    scope_files: list[SourceFile] = []
    file_shas: dict[str, str] = {}
    src_ids: dict[str, str] = {}

    for rel_path, content in sorted(files.items()):
        disk = target_root / rel_path
        disk.parent.mkdir(parents=True, exist_ok=True)
        raw_bytes = content.encode("utf-8")
        disk.write_bytes(raw_bytes)
        f_sha = hashlib.sha256(raw_bytes).hexdigest()
        file_shas[rel_path] = f_sha
        s_ident = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": rel_path})
        src_ids[rel_path] = s_ident.value
        source_entities.append(
            EntityRecord(
                s_ident,
                rel_path,
                rel_path,
                content,
                {"path": rel_path, "sha256": f_sha},
                _loc(SNAPSHOT, rel_path, f_sha, 1, max(1, len(content.splitlines()))),
            )
        )
        scope_files.append(SourceFile(rel_path, s_ident.value, "cpp"))

    source_shard_path = run_root / "data" / "indices" / "source" / "source-default.sqlite"
    source_shard_path.parent.mkdir(parents=True, exist_ok=True)
    src_builder = IndexBuilder(
        source_shard_path,
        name="source",
        fingerprint=FINGERPRINT,
        target_snapshot=SNAPSHOT,
        shard_id="source-default",
    )
    for ent in sorted(source_entities, key=lambda item: item.identity.value):
        src_builder.add_entity(ent)
    src_shard_sha = src_builder.build()
    src_index = IndexIdentity(
        "source",
        "appsec-review/retrieval-index/2",
        src_shard_sha,
        FINGERPRINT,
        source_shard_path.relative_to(run_root).as_posix(),
        {"job": "job_target_catalog"},
        (),
        "source-default",
    )

    ent_caller1 = LogicalIdentity.derive(EntityKind.CALL_SITE, SNAPSHOT, {"k": "dispatch_job"}).value
    ent_sym = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"k": "run_worker_cmd"}).value
    ent_sink = LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"k": "exec_shell_sink"}).value
    ent_entry2 = LogicalIdentity.derive(EntityKind.ENTRY_POINT, SNAPSHOT, {"k": "http_post_job"}).value

    graph_entities = [
        EntityRecord(
            LogicalIdentity.parse(ent_caller1),
            "call_site:dispatch_job",
            "dispatch_job",
            f"dispatch_job at {worker_rel}:1",
            {"admissibility": {"direct_eligible": True}, "result": {"function": "dispatch_job"}},
            _loc(SNAPSHOT, worker_rel, file_shas[worker_rel], 1, 3),
        ),
        EntityRecord(
            LogicalIdentity.parse(ent_sym),
            "symbol:run_worker_cmd",
            "run_worker_cmd",
            f"run_worker_cmd at {worker_rel}:4",
            {"admissibility": {"direct_eligible": True}, "result": {"function": "run_worker_cmd"}},
            _loc(SNAPSHOT, worker_rel, file_shas[worker_rel], 4, 6),
        ),
        EntityRecord(
            LogicalIdentity.parse(ent_sink),
            "sink_site:exec_shell_sink",
            "exec_shell_sink",
            f"exec_shell_sink at {worker_rel}:5",
            {"admissibility": {"direct_eligible": True}, "result": {"function": "run_worker_cmd"}},
            _loc(SNAPSHOT, worker_rel, file_shas[worker_rel], 5, 6),
        ),
    ]
    if include_second_hop:
        graph_entities.append(
            EntityRecord(
                LogicalIdentity.parse(ent_entry2),
                "entry_point:http_post_job",
                "http_post_job",
                f"http_post_job at {ingress_rel}:1",
                {"admissibility": {"direct_eligible": True}, "result": {"function": "http_post_job"}},
                _loc(SNAPSHOT, ingress_rel, file_shas[ingress_rel], 1, 3),
            )
        )

    graph_shard_path = run_root / "data" / "indices" / "graph" / "graph-default.sqlite"
    graph_shard_path.parent.mkdir(parents=True, exist_ok=True)
    graph_builder = IndexBuilder(
        graph_shard_path,
        name="graph",
        fingerprint=FINGERPRINT,
        target_snapshot=SNAPSHOT,
        shard_id="graph-default",
    )
    for ent in sorted(graph_entities, key=lambda item: item.identity.value):
        graph_builder.add_entity(ent)
    if include_second_hop:
        graph_builder.add_relation(
            RelationRecord(
                kind=IndexRelation.CALLS,
                source_id=ent_entry2,
                target_id=ent_caller1,
                exact=True,
                confidence=1.0,
                payload={"hop": 1},
            )
        )
    graph_shard_sha = graph_builder.build()
    graph_index = IndexIdentity(
        "graph",
        "appsec-review/retrieval-index/2",
        graph_shard_sha,
        FINGERPRINT,
        graph_shard_path.relative_to(run_root).as_posix(),
        {"job": "job_code_graph_index"},
        (),
        "graph-default",
    )

    # Also build an observations shard with a SAST tool_observation to verify strict SAST-blindness across bounces.
    sast_obs_ident = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"rule": "semgrep.cmdi"})
    obs_shard_path = run_root / "data" / "indices" / "observations" / "obs-default.sqlite"
    obs_shard_path.parent.mkdir(parents=True, exist_ok=True)
    obs_builder = IndexBuilder(
        obs_shard_path,
        name="observations",
        fingerprint=FINGERPRINT,
        target_snapshot=SNAPSHOT,
        shard_id="obs-default",
    )
    obs_builder.add_entity(
        EntityRecord(
            sast_obs_ident,
            "semgrep:1",
            "semgrep.cmdi",
            "SAST command injection alert",
            {"rule_id": "semgrep.cmdi", "severity": "HIGH"},
            _loc(SNAPSHOT, worker_rel, file_shas[worker_rel], 5, 5),
        )
    )
    obs_builder.add_relation(
        RelationRecord(
            kind=IndexRelation.OBSERVED_AT,
            source_id=sast_obs_ident.value,
            target_id=ent_caller1,
            exact=True,
            confidence=1.0,
            payload={},
        )
    )
    obs_shard_sha = obs_builder.build()
    obs_index = IndexIdentity(
        "observations",
        "appsec-review/retrieval-index/2",
        obs_shard_sha,
        FINGERPRINT,
        obs_shard_path.relative_to(run_root).as_posix(),
        {"job": "job_evidence_collection"},
        (),
        "obs-default",
    )

    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=(src_index, graph_index, obs_index),
    )
    manifest_sha = file_sha256(manifest_path)

    affected = (ent_sym, ent_sink)
    cid = claim_identity(affected, "CWE-78", SecurityPredicate.COMMAND_INJECTION)
    prop = NeutralVerifierProposition(
        proposition_id="prop-bounce-cmdi",
        claim_id=cid,
        area_id="area:worker",
        component_id="component:worker",
        neutral_predicate="Worker dispatch_job forwards command string into run_worker_cmd and exec_shell_sink.",
        security_predicate=SecurityPredicate.COMMAND_INJECTION,
        cwe_id="CWE-78",
        required_predicates=(
            Predicate.AFFECTED_CONSTRUCT,
            Predicate.ATTACKER_INPUT_CONTROL,
            Predicate.SOURCE_TO_SINK_REACHABILITY,
            Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        ),
        affected_entities=affected,
        admitted_evidence_ids=(ent_caller1, ent_sym, ent_sink),
        graph_scopes=(),
        disputed_by_embedded_blue=True,
        blue_disposition=None,
        forbidden_markers=("secret-club-debate-prose-marker",),
        origin_actor_records=(
            {
                "actor_id": "actor-" + sha256_hex({"origin": "club-bounce-team"}),
                "provider": "origin-provider",
                "model": "origin-club-model",
                "conversation_id": "club-conv-bounce-1",
            },
        ),
    )

    prod_pairs = (("job_target_catalog", "source"), ("job_code_graph_index", "graph"))
    board_items = [
        {
            "area_id": "area:worker",
            "component_id": "component:worker",
            "source_paths": [worker_rel],
            "entity_ids": sorted({src_ids[worker_rel], ent_caller1, ent_sym, ent_sink}),
        }
    ]
    _publish_club_handoff(
        run_root,
        target_snapshot=SNAPSHOT,
        manifest_sha=manifest_sha,
        prod_pairs=prod_pairs,
        board_items=board_items,
        propositions=[prop],
    )

    isr_attempt = run_root / "jobs" / JOB_ID / "default" / "attempt_0001"
    unit = SimpleNamespace(
        job=SimpleNamespace(
            run_root=run_root,
            run_id=run_root.name,
            attempt_id="attempt_0001",
            attempt_root=isr_attempt,
            events=EventLog(isr_attempt / "events.jsonl"),
            output_dir=lambda art: isr_attempt / "out" / art.name,
            record_gap=lambda gap, **_named: recorded_gaps.append(gap),
        ),
        unit_id="club.verify",
        recorded_gaps=(recorded_gaps := []),
    )
    scope = AcceptedScope(
        run_id=run_root.name,
        run_root=run_root,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
        target_snapshot=SNAPSHOT,
        shards=(),
        components=(),
        build_units=(),
        source_files=tuple(scope_files),
        producers=(),
        freshness={},
        gaps=(),
    )
    raw_toml = toml_document(REPO_ROOT / "appsec-review.toml")
    base_settings = parse_inference_review_settings(raw_toml["jobs"][JOB_ID]["settings"])
    settings = replace(
        base_settings,
        rounds=replace(base_settings.rounds, max_reanalysis_bounces=max_reanalysis_bounces),
    )
    schemas = SchemaSet(REPO_ROOT / SCHEMA_DIRECTORY)
    projection = Projection(head=LEDGER_HEAD, claims={}, relations={}, gaps=(), cells={})
    return {
        "run_root": run_root,
        "unit": unit,
        "scope": scope,
        "settings": settings,
        "schemas": schemas,
        "projection": projection,
        "prop": prop,
        "ent_entry2": ent_entry2,
        "sast_obs_id": sast_obs_ident.value,
        "isr_out_dir": isr_attempt / "out" / INDEPENDENT_CLUB_VERIFICATION.name,
    }


@pytest.mark.usefixtures("lookups_in_process")
def test_club_verification_runs_concurrently_with_lane_teams_in_job_execution(tmp_path: Path) -> None:
    work = tmp_path / "work"
    work.mkdir(parents=True, exist_ok=True)
    config_path = write_config(
        work,
        work / "runs",
        overrides={"backoff_seconds": [0]},
        extra=job_tables("job_third_party_data_sync"),
    )
    raw_cfg = (
        config_path.read_text(encoding="utf-8")
        .replace(f"[jobs.{JOB_ID}.settings.decision_audit]\nenabled = true", f"[jobs.{JOB_ID}.settings.decision_audit]\nenabled = false", 1)
        .replace(f"[jobs.{JOB_ID}.settings.result_cache]\nenabled = true", f"[jobs.{JOB_ID}.settings.result_cache]\nenabled = false", 1)
        .replace(f"[jobs.{JOB_ID}.settings.hunting]\nenabled = true", f"[jobs.{JOB_ID}.settings.hunting]\nenabled = false", 1)
        .replace(f"[jobs.{JOB_ID}.settings.triage]\nenabled = true", f"[jobs.{JOB_ID}.settings.triage]\nenabled = false", 1)
    )
    config_path.write_text(raw_cfg, encoding="utf-8")
    built = build_accepted_index_set(work, config=config_path, publish_v1_packages=False)
    run_root = built.run_root

    cfg_manifest_path = run_root / "data" / "configuration" / "manifest.json"
    cfg_manifest_doc = json.loads(cfg_manifest_path.read_text(encoding="utf-8"))
    if cfg_manifest_doc.get("schema") == "appsec-review/run-configuration/3":
        cfg_manifest_doc["schema"] = "appsec-review/run-configuration/2"
        atomic_json(cfg_manifest_path, cfg_manifest_doc)

    with validation_scope(run_root):
        base_manifest_path, _ = resolve_accepted_manifest(run_root)
    base_manifest_doc = json.loads(base_manifest_path.read_text(encoding="utf-8"))
    target_snapshot = str(base_manifest_doc["target_snapshot"])

    # Add a small graph shard for the Club proposition alongside the existing accepted indexes.
    src_rel = "native/src/parse.c"
    src_bytes = (Path(str(base_manifest_doc["target_root"])) / src_rel).read_bytes()
    src_sha = hashlib.sha256(src_bytes).hexdigest()
    src_file_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, target_snapshot, {"native": src_rel}).value
    ent_entry = LogicalIdentity.derive(EntityKind.ENTRY_POINT, target_snapshot, {"club": "entry"}).value
    ent_call = LogicalIdentity.derive(EntityKind.CALL_SITE, target_snapshot, {"club": "call"}).value
    ent_sym = LogicalIdentity.derive(EntityKind.SYMBOL, target_snapshot, {"club": "sym"}).value
    ent_sink = LogicalIdentity.derive(EntityKind.SINK_SITE, target_snapshot, {"club": "sink"}).value

    graph_shard_path = run_root / "data" / "indices" / "graph" / "club-graph.sqlite"
    graph_shard_path.parent.mkdir(parents=True, exist_ok=True)
    g_builder = IndexBuilder(
        graph_shard_path,
        name="graph",
        fingerprint=FINGERPRINT,
        target_snapshot=target_snapshot,
        shard_id="club-graph",
    )
    for eid, kind_name, fn_name, ln in (
        (ent_entry, "entry_point", "p_entry", 2),
        (ent_call, "call_site", "p_call", 3),
        (ent_sym, "symbol", "p", 2),
        (ent_sink, "sink_site", "strcpy_sink", 3),
    ):
        g_builder.add_entity(
            EntityRecord(
                LogicalIdentity.parse(eid),
                f"{kind_name}:{fn_name}",
                fn_name,
                f"{fn_name} at {src_rel}:{ln}",
                {"admissibility": {"direct_eligible": True}, "result": {"function": "p"}},
                _loc(target_snapshot, src_rel, src_sha, ln, ln + 1),
            )
        )
    g_sha = g_builder.build()
    graph_idx = IndexIdentity(
        "graph",
        "appsec-review/retrieval-index/2",
        g_sha,
        FINGERPRINT,
        graph_shard_path.relative_to(run_root).as_posix(),
        {"job": "job_code_graph_index"},
        (),
        "club-graph",
    )

    attempt_id = "attempt_0001"
    attempt_rel = f"jobs/{JOB_ID}/default/{attempt_id}"
    attempt_root = run_root / attempt_rel
    merged_manifest_path = attempt_root / "inputs" / "retrieval-manifest.json"
    existing_indexes = [
        IndexIdentity(**{**raw, "gaps": tuple(raw.get("gaps", ()))})
        for raw in base_manifest_doc["indexes"]
    ]
    write_manifest(
        merged_manifest_path,
        run_id=built.run_id,
        target_snapshot=target_snapshot,
        target_root=Path(str(base_manifest_doc["target_root"])),
        indexes=(*existing_indexes, graph_idx),
    )
    merged_manifest_sha = file_sha256(merged_manifest_path)

    source_prod_job = next(
        str((raw.get("producer") or {}).get("job"))
        for raw in base_manifest_doc["indexes"]
        if raw["name"] == "source"
    )
    affected = (ent_sym, ent_sink)
    club_claim_id = claim_identity(affected, "CWE-78", SecurityPredicate.COMMAND_INJECTION)
    prop = NeutralVerifierProposition(
        proposition_id="prop-concurrent-1",
        claim_id=club_claim_id,
        area_id="area:native",
        component_id="component:native",
        neutral_predicate="Function p passes s into command sink without sanitization.",
        security_predicate=SecurityPredicate.COMMAND_INJECTION,
        cwe_id="CWE-78",
        required_predicates=(
            Predicate.AFFECTED_CONSTRUCT,
            Predicate.ATTACKER_INPUT_CONTROL,
            Predicate.SOURCE_TO_SINK_REACHABILITY,
            Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        ),
        affected_entities=affected,
        admitted_evidence_ids=(ent_entry, ent_call, ent_sym, ent_sink),
        graph_scopes=(),
        disputed_by_embedded_blue=False,
        blue_disposition=None,
        forbidden_markers=("secret-club-marker-concurrent",),
        origin_actor_records=(
            {
                "actor_id": "actor-" + sha256_hex({"origin": "concurrent"}),
                "provider": "origin-provider",
                "model": "origin-club-model",
                "conversation_id": "club-conv-concurrent",
            },
        ),
    )
    _publish_club_handoff(
        run_root,
        target_snapshot=target_snapshot,
        manifest_sha=merged_manifest_sha,
        prod_pairs=((source_prod_job, "source"), ("job_code_graph_index", "graph")),
        board_items=[
            {
                "area_id": "area:native",
                "component_id": "component:native",
                "source_paths": [src_rel],
                "entity_ids": sorted({src_file_id, ent_entry, ent_call, ent_sym, ent_sink}),
            }
        ],
        propositions=[prop],
    )

    club_verifier_entered = threading.Event()
    lane_red_entered = threading.Event()
    club_verifier_calls: list[str] = []
    calls_lock = threading.Lock()

    def concurrent_infer(request: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        if request.schema == "appsec-review/pre-vetting-score-result/1":
            return ScriptedInfer({"ids": {}})(request, timeout_seconds=timeout_seconds)
        claim_block = (request.task_input.get("input") or {}).get("claim")
        if (
            request.role == "independent_verifier"
            and isinstance(claim_block, Mapping)
            and "proposition_id" in claim_block
        ):
            with calls_lock:
                club_verifier_calls.append(request.cell_id)
            club_verifier_entered.set()
            by_kind = _labels_by_kind(request)
            entry_lbl = by_kind.get("entry_point") or next(iter(by_kind.values()))
            call_lbl = by_kind.get("call_site") or entry_lbl
            sym_lbl = by_kind.get("symbol") or call_lbl
            sink_lbl = by_kind.get("sink_site") or sym_lbl
            compact = {
                "schema": "appsec-review/verifier-compact/1",
                "disposition": "confirmed",
                "why": "Concurrent blind verifier confirmed construct, input, and reachability.",
                "per_predicate": {
                    "affected_construct": {"stance": "supports", "cites": [sink_lbl, sym_lbl], "why": "Sink verified."},
                    "attacker_input_control": {"stance": "supports", "cites": [entry_lbl], "why": "Entry verified."},
                    "source_to_sink_reachability": {"stance": "supports", "cites": [call_lbl], "why": "Call verified."},
                    "missing_or_ineffective_guard": {"stance": "supports", "cites": [sym_lbl], "why": "No guard."},
                },
            }
            return ModelResult(proposal={"action": "final", "result": compact}, input_tokens=80, output_tokens=40)

        if request.role in {"red_team_analyst", "hypothesis_hunter"}:
            lane_red_entered.set()
            assert club_verifier_entered.wait(timeout=5.0), (
                "club_verification did not run concurrently while lead_review.teams was executing"
            )
            return ScriptedInfer._final(red_result(request.task_input, []))

        raise AssertionError(f"unexpected model role in minimal concurrent run: {request.role}")

    loaded = load_config(config_path)
    base_settings = loaded.job(JOB_ID).typed_settings
    fast_settings = replace(
        base_settings,
        teams=replace(base_settings.teams, review_teams=1, red_per_team=1, blue_per_team=1, verifier_per_team=1),
        lanes=replace(
            base_settings.lanes,
            lead_admission=("critical", "high"),
            lead_admission_kev=False,
            hunt_max_units=0,
        ),
        rounds=replace(base_settings.rounds, max_rounds=1, stable_rounds_required=1, max_attack_chains=0),
        budgets=replace(base_settings.budgets, budget_team_packages=1),
        triage=replace(base_settings.triage, enabled=False),
        first_check=replace(base_settings.first_check, enabled=False),
        hunting=replace(base_settings.hunting, enabled=False),
        packages=replace(base_settings.packages, slice_strategies=("lexical_identifiers",)),
        decision_audit=replace(base_settings.decision_audit, enabled=False),
        result_cache=replace(base_settings.result_cache, enabled=False),
    )

    resolved_doc = json.loads((run_root / "data" / "configuration" / "resolved.json").read_text(encoding="utf-8"))
    job_cfg = replace(
        loaded.job(JOB_ID),
        settings=resolved_doc["jobs"][JOB_ID]["settings"],
        typed_settings=fast_settings,
    )
    atomic_json(
        attempt_root / "claim.json",
        {
            "schema": "appsec-review/attempt-claim/2",
            "run_id": built.run_id,
            "job_id": JOB_ID,
            "instance": "default",
            "attempt_id": attempt_id,
            "attempt_path": attempt_rel,
            "orchestration": {},
            "repository_root": str(REPO_ROOT),
            "source_fingerprint": "none",
            "evidence_target_snapshot": target_snapshot,
            "input_manifest_path": merged_manifest_path.relative_to(run_root).as_posix(),
            "input_manifest_sha256": merged_manifest_sha,
            "resolved_config_sha256": cfg_manifest_doc["resolved_sha256"],
            "upstream_attempts": {},
        },
    )

    job = build_job(infer=concurrent_infer, repository_root=REPO_ROOT)
    job_ctx = JobContext(
        run_id=built.run_id,
        attempt_id=attempt_id,
        trigger="cli",
        repository_root=REPO_ROOT,
        run_root=run_root,
        attempt_root=attempt_root,
        metadata_root=attempt_root / "meta",
        orchestration={},
        config=job_cfg,
        events=EventLog(attempt_root / "events.jsonl"),
        produces=PRODUCES,
        evidence_target_snapshot=target_snapshot,
        source_fingerprint="none",
        resolved_config_sha256=cfg_manifest_doc["resolved_sha256"],
        input_manifest_path=merged_manifest_path,
        input_manifest_sha256=merged_manifest_sha,
    )

    with publication_scope(job_ctx):
        exec_result = job.handler(job_ctx)

    assert lane_red_entered.is_set()
    assert club_verifier_entered.is_set()
    assert len(club_verifier_calls) == 1

    outputs = exec_result["outputs"]
    club_unit_out = outputs["club_verification.verify_propositions"]
    assert club_unit_out["enabled"] is True
    assert club_unit_out["propositions_total"] == 1
    assert club_unit_out["not_vetted"] == 0
    preverified_doc = _read(run_root, club_unit_out["preverified"])
    assert preverified_doc["schema"] == PREVERIFIED_CLUB_PROPOSITIONS_SCHEMA

    pub_out = outputs["publication.publish_handoff"]
    assert "independent_club_verification" in pub_out
    report_doc = _read(run_root, pub_out["independent_club_verification"])
    assert report_doc["schema"] == INDEPENDENT_CLUB_VERIFICATION_SCHEMA
    assert report_doc["counts"]["confirmed"] == 1
    assert report_doc["counts"]["promoted_findings"] == 1


def test_club_bridge_streaming_and_sast_blind_reanalysis_bounce_upgrades_to_confirmed(tmp_path: Path) -> None:
    fx = _build_two_hop_club_fixture(tmp_path, include_second_hop=True, max_reanalysis_bounces=2)
    captured_requests: list[ReviewModelRequest] = []
    pass0_rationale = "PASS0_PRIVATE_VERIFIER_RATIONALE_DO_NOT_LEAK"

    def bounce_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        captured_requests.append(req)
        req_round = int(req.task_input["round"])
        serialized_input = json.dumps(req.task_input["input"], sort_keys=True)
        serialized_grant = json.dumps(req.task_input["capability"], sort_keys=True)
        assert TOOL_OBSERVATION_PREFIX not in serialized_input
        assert TOOL_OBSERVATION_PREFIX not in serialized_grant
        assert fx["sast_obs_id"] not in serialized_input
        assert "secret-club-debate-prose-marker" not in serialized_input
        assert pass0_rationale not in serialized_input
        assert set(req.task_input["input"]["claim"].keys()) == {
            "proposition_id",
            "claim_id",
            "area_id",
            "component_id",
            "security_predicate",
            "weakness_cwe",
            "required_predicates",
            "hypothesis",
            "affected",
        }

        by_kind = _labels_by_kind(req)
        call_lbl = by_kind["call_site"]
        sym_lbl = by_kind["symbol"]
        sink_lbl = by_kind["sink_site"]

        if req_round == 0:
            assert "entry_point" not in by_kind
            compact = {
                "schema": "appsec-review/verifier-compact/1",
                "disposition": "supported",
                "why": pass0_rationale,
                "per_predicate": {
                    "affected_construct": {"stance": "supports", "cites": [sink_lbl, sym_lbl], "why": "Sink verified."},
                    "attacker_input_control": {"stance": "unresolved", "cites": [], "why": "Caller entry outside slice."},
                    "source_to_sink_reachability": {"stance": "supports", "cites": [call_lbl], "why": "Call verified."},
                    "missing_or_ineffective_guard": {"stance": "supports", "cites": [sym_lbl], "why": "No guard."},
                },
            }
            return ModelResult(proposal={"action": "final", "result": compact}, input_tokens=90, output_tokens=45)

        assert req_round == 1
        assert "entry_point" in by_kind
        excerpt_paths = {row.get("path") for row in req.task_input["input"].get("module_source_excerpts", ())}
        assert "src/ingress/api_gateway.cpp" in excerpt_paths
        entry_lbl = by_kind["entry_point"]
        compact = {
            "schema": "appsec-review/verifier-compact/1",
            "disposition": "confirmed",
            "why": "Widened SAST-blind slice verified HTTP entry point reaching dispatch_job and sink unguarded.",
            "per_predicate": {
                "affected_construct": {"stance": "supports", "cites": [sink_lbl, sym_lbl], "why": "Sink verified."},
                "attacker_input_control": {"stance": "supports", "cites": [entry_lbl], "why": "Entry verified."},
                "source_to_sink_reachability": {"stance": "supports", "cites": [call_lbl], "why": "Call verified."},
                "missing_or_ineffective_guard": {"stance": "supports", "cites": [sym_lbl], "why": "No guard."},
            },
        }
        return ModelResult(proposal={"action": "final", "result": compact}, input_tokens=110, output_tokens=55)

    res = verify_independent_club_propositions(
        unit=fx["unit"],
        scope=fx["scope"],
        settings=fx["settings"],
        repository_root=REPO_ROOT,
        infer=bounce_infer,
        schemas=fx["schemas"],
        projection=fx["projection"],
    )
    assert res is not None
    assert [int(r.task_input["round"]) for r in captured_requests] == [0, 1]
    assert res.counts["confirmed"] == 1
    assert res.counts["supported"] == 0
    assert res.counts["verifier_independent"] == 1
    assert res.counts["promoted_findings"] == 1

    report_doc = read_bound_json(fx["run_root"], res.report_ref)
    prop_rec = report_doc["propositions"][0]
    assert prop_rec["state"] == "confirmed"
    assert prop_rec["deciding_row"] == "r5_confirmed"
    assert prop_rec["verifier_independent"] is True
    assert prop_rec["verifier_model_distinct"] is True

    settled_done = list((fx["isr_out_dir"] / "handoff_spool" / "settled_done").glob("*.json"))
    assert len(settled_done) == 1


def test_club_bridge_reanalysis_short_circuits_when_no_new_sast_blind_entities_exist(tmp_path: Path) -> None:
    fx = _build_two_hop_club_fixture(tmp_path, include_second_hop=False, max_reanalysis_bounces=2)
    captured_rounds: list[int] = []

    def single_pass_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        captured_rounds.append(int(req.task_input["round"]))
        by_kind = _labels_by_kind(req)
        call_lbl = by_kind["call_site"]
        sym_lbl = by_kind["symbol"]
        sink_lbl = by_kind["sink_site"]
        compact = {
            "schema": "appsec-review/verifier-compact/1",
            "disposition": "supported",
            "why": "Only local worker slice exists; no upstream entry point in repository.",
            "per_predicate": {
                "affected_construct": {"stance": "supports", "cites": [sink_lbl, sym_lbl], "why": "Sink verified."},
                "attacker_input_control": {"stance": "unresolved", "cites": [], "why": "No entry point."},
                "source_to_sink_reachability": {"stance": "supports", "cites": [call_lbl], "why": "Call verified."},
                "missing_or_ineffective_guard": {"stance": "supports", "cites": [sym_lbl], "why": "No guard."},
            },
        }
        return ModelResult(proposal={"action": "final", "result": compact}, input_tokens=85, output_tokens=40)

    res = verify_independent_club_propositions(
        unit=fx["unit"],
        scope=fx["scope"],
        settings=fx["settings"],
        repository_root=REPO_ROOT,
        infer=single_pass_infer,
        schemas=fx["schemas"],
        projection=fx["projection"],
    )
    assert res is not None
    assert captured_rounds == [0]
    assert res.counts["supported"] == 1
    assert res.counts["confirmed"] == 0


NEON, OPUS = "gemini-4-neon", "claude-opus-5.6"


@pytest.mark.parametrize(("answers", "state", "outcome"), [
    ({}, "confirmed", "confirmed"),
    ({NEON: "reject", OPUS: "reject"}, "not_reachable", "refuted"),
    ({OPUS: "reject"}, "insufficient_evidence", "verifiers_disagree"),
    ({NEON: "undecided"}, "insufficient_evidence", "verifiers_disagree"),
    ({OPUS: "fail"}, "insufficient_evidence", "verifier_missing"),
])
def test_club_proposition_needs_both_verifiers(tmp_path: Path, answers, state, outcome) -> None:
    fx = _build_two_hop_club_fixture(tmp_path, include_second_hop=True, max_reanalysis_bounces=2)
    base = fx["settings"]
    verifier = base.profile_for(Role.INDEPENDENT_VERIFIER)
    settings = replace(
        base,
        models={**base.models, "verifier": replace(verifier, model=OPUS, max_turns=verifier.max_turns + 1),
                "verifier_second": replace(verifier, model=NEON)},
        verification=replace(base.verification, independent_verifiers=("verifier", "verifier_second")),
        retry=replace(base.retry, max_attempts=1),
    )
    seen: list[ReviewModelRequest] = []

    def infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        if req.role == "provider-health":
            return ModelResult({"status": "OK"})
        seen.append(req)
        shown = json.dumps([req.guidance_text, req.task_input], sort_keys=True, default=str)
        assert NEON not in shown and OPUS not in shown and "PRIVATE-WHY" not in shown
        by_kind = _labels_by_kind(req)
        entry = by_kind.get("entry_point")
        answer = answers.get(req.model) if entry else None
        if answer == "fail":
            raise ProviderError("scripted verifier outage", retryable=False)
        stance = {"reject": "contradicts", "undecided": "unresolved"}.get(answer, "supports")
        cites = {
            "affected_construct": [by_kind["sink_site"], by_kind["symbol"]],
            "attacker_input_control": [entry] if entry else [],
            "source_to_sink_reachability": [by_kind["call_site"]],
            "missing_or_ineffective_guard": [by_kind["symbol"]],
        }
        return ModelResult(proposal={"action": "final", "result": {
            "schema": "appsec-review/verifier-compact/1",
            "disposition": {"reject": "contradicted", "undecided": "insufficient_evidence"}.get(
                answer, "confirmed" if entry else "supported"),
            "why": f"PRIVATE-WHY {req.model}",
            "per_predicate": {
                name: {"stance": stance if labels else "unresolved",
                       "cites": labels if stance != "unresolved" else [], "why": "Read."}
                for name, labels in cites.items()},
        }}, input_tokens=90, output_tokens=45)

    res = verify_independent_club_propositions(
        unit=fx["unit"], scope=fx["scope"], settings=settings, repository_root=REPO_ROOT, infer=infer,
        schemas=fx["schemas"], projection=fx["projection"],
    )
    assert {(req.model, int(req.task_input["round"])) for req in seen} == {
        (OPUS, 0), (OPUS, 1), (NEON, 0), (NEON, 1)}
    assert len({req.cell_id for req in seen}) == 4

    report = read_bound_json(fx["run_root"], res.report_ref)
    record = report["propositions"][0]
    assert record["state"] == state
    assert record["verifier_panel"]["outcome"] == outcome
    assert res.counts["verifier_decisions"] == {outcome: 1}
    assert res.counts["promoted_findings"] == (1 if outcome == "confirmed" else 0)
    assert [(row["verifier"]["model"], row["verifier"]["position"]) for row in record["verifiers"]] == [
        (OPUS, 0), (NEON, 0), (OPUS, 1), (NEON, 1)]
    rows = {row["verifier"]["model"]: row for row in record["verifiers"]}       # the last round of each
    assert all([look["look"] for look in item["looks"]] == [1, 2] for item in record["verifier_panel"]["verifiers"])
    assert {row["verifier_cell_id"] for row in rows.values()} == {
        req.cell_id for req in seen if req.task_input["round"] == 1}
    for model, row in rows.items():
        failed = answers.get(model) == "fail"
        assert row["verifier"]["answered"] is not failed
        assert (row["verifier_request_check"] is None) is failed
        assert row["finder_models"] == ["origin-provider/origin-club-model"]
        if not failed:
            assert row["verifier"]["rationale"].startswith(f"PRIVATE-WHY {model}")
            check = read_bound_json(fx["run_root"], row["verifier_request_check"])
            assert check["contains_forbidden_marker"] is False
    relation_ids = [row["relation_id"] for row in record["resolved_relations"]]
    assert len(relation_ids) == len(set(relation_ids))
    if outcome == "verifier_missing":
        assert any("only one of two verifiers answered" in str(gap) for gap in record["gaps"])
        assert any(":verifier:failed" in str(gap) for gap in res.gaps)
        assert [req.model for req in seen if req.task_input["round"] == 1].count(OPUS) == 2      # asked once more
    assert [(gap["reason"], gap["scope_id"]) for gap in fx["unit"].recorded_gaps] == (
        [("not checked: no answer from the provider (club.verify)", record["proposition_id"])]
        if outcome == "verifier_missing" else [])
    if outcome == "confirmed":
        assert {row["producing_cell_id"] for row in record["resolved_relations"]} == {req.cell_id for req in seen}
        _publish_completed_instance(fx["run_root"], JOB_ID)
        (finding,) = load_promoted_club_findings(fx["run_root"]).findings.values()
        independence = finding["independence"]
        assert [row["result"] for row in independence["verifiers"]] == ["confirm", "confirm"]


def test_club_verifier_request_must_not_name_the_other_verifiers_cell(tmp_path: Path, monkeypatch) -> None:
    fx = _build_two_hop_club_fixture(tmp_path, include_second_hop=False, max_reanalysis_bounces=0)
    base = fx["settings"]
    verifier = base.profile_for(Role.INDEPENDENT_VERIFIER)
    settings = replace(
        base,
        models={**base.models, "verifier": replace(verifier, model=OPUS, max_turns=verifier.max_turns + 1),
                "verifier_second": replace(verifier, model=NEON)},
        verification=replace(base.verification, independent_verifiers=("verifier", "verifier_second")),
    )
    others: dict[str, set[str]] = {}
    real = club_bridge.verify_independence

    def spy(verifier_actor, other_actors, *args, **kwargs):
        others[verifier_actor.conversation_id] = {actor.conversation_id for actor in other_actors}
        return real(verifier_actor, other_actors, *args, **kwargs)

    monkeypatch.setattr(club_bridge, "verify_independence", spy)
    unresolved = {"stance": "unresolved", "cites": [], "why": "Not shown."}
    verify_independent_club_propositions(
        unit=fx["unit"], scope=fx["scope"], settings=settings, repository_root=REPO_ROOT, schemas=fx["schemas"],
        projection=fx["projection"],
        infer=lambda req, *, timeout_seconds: ModelResult(proposal={"action": "final", "result": {
            "schema": "appsec-review/verifier-compact/1", "disposition": "insufficient_evidence", "why": "Not shown.",
            "per_predicate": {name.value: unresolved for name in fx["prop"].required_predicates}}},
            input_tokens=1, output_tokens=1),
    )
    first, second = others
    assert second in others[first] and first in others[second]


def test_a_refused_check_is_asked_of_the_propositions_author_last(tmp_path: Path, monkeypatch) -> None:
    fx = _build_two_hop_club_fixture(tmp_path, include_second_hop=False, max_reanalysis_bounces=0)
    given: list[tuple[str, ...]] = []
    real = club_bridge.run_cell

    def spy(*args, **options):
        given.append(options["refusal_models"])
        return real(*args, **options)

    monkeypatch.setattr(club_bridge, "run_cell", spy)
    monkeypatch.setattr(club_bridge, "resolve_refusal_fallback_models", lambda **_options: ("origin-club-model", NEON))
    unresolved = {"stance": "unresolved", "cites": [], "why": "The guard is not shown."}
    verify_independent_club_propositions(
        unit=fx["unit"], scope=fx["scope"], settings=fx["settings"], repository_root=REPO_ROOT, schemas=fx["schemas"],
        projection=fx["projection"],
        infer=lambda req, *, timeout_seconds: ModelResult(proposal={"action": "final", "result": {
            "schema": "appsec-review/verifier-compact/1", "disposition": "insufficient_evidence",
            "why": "The guard is not shown.",
            "per_predicate": {name.value: unresolved for name in fx["prop"].required_predicates}}},
            input_tokens=1, output_tokens=1),
    )
    assert given and set(given) == {(NEON, "origin-club-model")}


@pytest.mark.parametrize(("second", "state", "changed"), [
    ("cannot tell", "insufficient_evidence", True), ("fail", "confirmed", False)])
def test_a_verifiers_answer_of_an_earlier_round_is_never_lost(tmp_path: Path, second, state, changed) -> None:
    """The first verifier confirms before the round that the other one asked for."""
    fx = _build_two_hop_club_fixture(tmp_path, include_second_hop=True, max_reanalysis_bounces=2)
    base = fx["settings"]
    verifier = base.profile_for(Role.INDEPENDENT_VERIFIER)
    settings = replace(
        base,
        models={**base.models, "verifier": replace(verifier, model=OPUS, max_turns=verifier.max_turns + 1),
                "verifier_second": replace(verifier, model=NEON)},
        verification=replace(base.verification, independent_verifiers=("verifier", "verifier_second")),
        retry=replace(base.retry, max_attempts=1),
    )

    def infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        if req.role == "provider-health":
            return ModelResult({"status": "OK"})
        by_kind, last = _labels_by_kind(req), req.task_input["round"] == 1
        assert "PRIVATE-WHY" not in json.dumps([req.guidance_text, req.task_input], default=str)
        if last and req.model == OPUS and second == "fail":
            raise ProviderError("scripted verifier outage", retryable=False)
        sure = req.model == OPUS and not last or req.model == NEON and last
        cites = {name.value: [by_kind["sink_site"], by_kind["call_site"]] for name in fx["prop"].required_predicates}
        return ModelResult(proposal={"action": "final", "result": {
            "schema": "appsec-review/verifier-compact/1", "disposition": "confirmed" if sure else "insufficient_evidence",
            "why": f"PRIVATE-WHY {req.model} {int(last)}",
            "per_predicate": {name: {"stance": "supports" if sure else "unresolved", "cites": labels if sure else [],
                                     "why": "Read."} for name, labels in cites.items()},
            **({} if sure else {"evidence_requests": [{
                "predicate": "source_to_sink_reachability", "requested_kind": "dataflow", "anchors": [by_kind["sink_site"]],
                "question": "Which caller passes the value?"}]}),
        }}, input_tokens=1, output_tokens=1)

    res = verify_independent_club_propositions(
        unit=fx["unit"], scope=fx["scope"], settings=settings, repository_root=REPO_ROOT, infer=infer,
        schemas=fx["schemas"], projection=fx["projection"],
    )
    record = read_bound_json(fx["run_root"], res.report_ref)["propositions"][0]
    assert record["state"] == state
    opus = next(item for item in record["verifier_panel"]["verifiers"] if item["configured"]["model"] == OPUS)
    assert [look["result"] for look in opus["looks"]] == ["confirm", "undecided" if changed else "missing"]
    assert opus["looks"][0]["rationale"].startswith(f"PRIVATE-WHY {OPUS} 0") and opus["looks"][0]["supports"]
    assert opus["changed"] is changed
    assert ("it confirmed the claim at look 1 and could not tell at look 2" if changed else
            "its answer at look 1 stands") in opus["reason"]
    assert ("it said that this was missing: Which caller passes the value?" in opus["reason"]) is changed


@pytest.mark.parametrize(("asked", "rounds"), [
    ("Lines 1-3 of src/service/limits.cpp are not shown.", [0, 1]),
    ("Lines 1-3 of src/generated/protocol.cpp are not shown.", [0]),
    ("Whether the operator exposes the port is not known.", [0]),
    ("Lines 1-2000 of src/service/limits.cpp and lines 2001-4000 of src/service/limits.cpp are not shown.", [0, 1, 2]),
], ids=["in-the-snapshot", "not-in-the-snapshot", "names-no-place", "more-than-a-request-holds"])
def test_a_place_named_as_missing_starts_a_round_only_when_its_source_can_be_given(tmp_path: Path, asked, rounds) -> None:
    fx = _build_two_hop_club_fixture(tmp_path, include_second_hop=False, max_reanalysis_bounces=2, other_files={
        "src/service/limits.cpp": "int command_allowed(const char* cmd) {\n    return cmd != nullptr;\n}\n"
                                  + "extern int limit_of_one_more_kind_of_command;\n" * 4000})
    seen: list[ReviewModelRequest] = []

    def infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        seen.append(req)
        assert "PRIVATE-WHY" not in json.dumps([req.guidance_text, req.task_input], default=str)
        by_kind = _labels_by_kind(req)
        cites = {name.value: [by_kind["sink_site"], by_kind["symbol"]] for name in fx["prop"].required_predicates}
        open_point = "missing_or_ineffective_guard"
        return ModelResult(proposal={"action": "final", "result": {
            "schema": "appsec-review/verifier-compact/1", "disposition": "insufficient_evidence", "why": "PRIVATE-WHY",
            "per_predicate": {name: {"stance": "supports", "cites": labels, "why": "Read."} if name != open_point else
                              {"stance": "unresolved", "cites": [], "why": "PRIVATE-WHY", "missing": [asked]}
                              for name, labels in cites.items()},
        }}, input_tokens=1, output_tokens=1)

    verify_independent_club_propositions(
        unit=fx["unit"], scope=fx["scope"], settings=fx["settings"], repository_root=REPO_ROOT, infer=infer,
        schemas=fx["schemas"], projection=fx["projection"],
    )
    assert [req.task_input["round"] for req in seen] == rounds
    first, *later = (req.task_input["input"] for req in seen)
    assert "command_allowed" not in json.dumps(first) and first["calls_around_the_claim"]
    for given in later:
        rows = given["source_lines"]
        window = fx["settings"].profile_for(Role.INDEPENDENT_VERIFIER).max_input_tokens
        assert len(json.dumps(rows)) < window * 0.45    # about two fifths, so the verifier can still read more
        assert {row["path"] for row in rows} == {"src/service/limits.cpp"}
        assert {1, 2, 3} <= lines_shown([*given["module_source_excerpts"], *rows])["src/service/limits.cpp"]
        assert all(re.match(r"\d+\| ", line) for row in rows for line in row["excerpt"].split("\n"))


@pytest.mark.parametrize(("case", "looks", "row", "unread"), [
    ("confirms", 2, "r5_confirmed", None),
    ("two_verifiers", 2, "r5_confirmed", None),
    ("no_room_again", 2, "r5_confirmed", "named"),
    ("second_look_fails", 2, "r6_supported", "blocks"),
    ("rejects", 1, "r4_direct_contradiction", None),
    ("in_no_index", 1, "r5_confirmed", "named"),
    ("nothing_left_out", 1, "r5_confirmed", None),
])
def test_a_check_left_out_for_room_gets_one_more_look_without_any_reanalysis(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str, looks: int, row: str, unread: str | None,
) -> None:
    fx = _build_two_hop_club_fixture(tmp_path, include_second_hop=False, max_reanalysis_bounces=0, other_files={
        "src/service/limits.cpp": "int command_allowed(const char* cmd) {\n    return cmd != nullptr;\n}\n"})
    first_context = club_bridge.claim_context

    def context(*args: Any, **options: Any) -> Any:
        found = first_context(*args, **options)
        change = {"hidden": ("limit_of() is in no index",)} if case == "in_no_index" else {"spots": (
            Spot(CHECK, "src/service/limits.cpp", 2, "command_allowed", (1, 3), ("cmd",), entry=True),)}
        return found if case == "nothing_left_out" else replace(found, checks=replace(found.checks, values=("cmd",), **change))

    monkeypatch.setattr(club_bridge, "claim_context", context)
    if case == "no_room_again":
        monkeypatch.setattr(club_bridge, "handed_source_room", lambda *args, **options: 10)
    settings, verifiers = fx["settings"], 1
    if case == "two_verifiers":
        verifier, verifiers = settings.profile_for(Role.INDEPENDENT_VERIFIER), 2
        settings = replace(
            settings, models={**settings.models, "verifier": replace(verifier, model=OPUS, max_turns=verifier.max_turns + 1),
                              "verifier_second": replace(verifier, model=NEON)},
            verification=replace(settings.verification, independent_verifiers=("verifier", "verifier_second")))
    seen: list[ReviewModelRequest] = []

    def infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        if req.role == "provider-health":
            return ModelResult({"status": "OK"})
        seen.append(req)
        if case == "second_look_fails" and len(seen) > 1:
            raise ProviderError("scripted verifier outage", retryable=False)
        by_kind = _labels_by_kind(req)
        cites = [by_kind["sink_site"], by_kind["symbol"]]
        points = {name.value: {"stance": "supports", "cites": cites, "why": "Read."} for name in fx["prop"].required_predicates}
        if case == "rejects":
            points["missing_or_ineffective_guard"] = {"stance": "contradicts", "cites": cites, "why": "It is checked."}
        return ModelResult(proposal={"action": "final", "result": {
            "schema": "appsec-review/verifier-compact/1", "disposition": "contradicted" if case == "rejects" else "confirmed",
            "why": "Read.", "per_predicate": points}}, input_tokens=1, output_tokens=1)

    result = verify_independent_club_propositions(
        unit=fx["unit"], scope=fx["scope"], repository_root=REPO_ROOT, infer=infer,
        settings=settings, schemas=fx["schemas"], projection=fx["projection"],
    )
    # A provider that fails is asked once more within the same round.
    rounds = sorted([*range(looks), *[1] * (case == "second_look_fails")] * verifiers)
    assert [req.task_input["round"] for req in seen] == rounds
    asked = [json.dumps(req.task_input["input"]) for req in seen]
    assert "return cmd != nullptr" not in asked[0]
    assert ("return cmd != nullptr" in asked[-1]) == (looks == 2 and case != "no_room_again")

    record = read_bound_json(fx["run_root"], result.report_ref)["propositions"][0]
    elsewhere = record.get("checks_elsewhere", {})
    place = "limit_of() is in no index" if case == "in_no_index" else "src/service/limits.cpp:2 in command_allowed"
    assert record["deciding_row"] == row
    assert elsewhere.get("not_read", []) == ([place] if unread == "named" else [])
    assert elsewhere.get("unread", []) == ([place] if unread == "blocks" else [])
