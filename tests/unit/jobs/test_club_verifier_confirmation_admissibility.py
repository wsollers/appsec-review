"""Focused unit tests for Wave-11 Chunk 32 Independent Club verifier confirmation admissibility."""
from __future__ import annotations

from dataclasses import replace
import hashlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping

import pytest

from appsec_review.graph.bounds import compiled_function_has_no_guard
from appsec_review.config.inference_review import parse_inference_review_settings
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.jobs import verifier_results_view
from appsec_review.jobs.artifacts import INDEPENDENT_CLUB_VERIFICATION
from appsec_review.jobs.bound_artifacts import read_bound_json
from appsec_review.jobs.job_inference_security_review import independent_club_bridge
from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
    INDEPENDENT_CLUB_VERIFICATION_SCHEMA,
    _qualify_sast_blind_verifier_relation,
    _recorded_bound_check,
    _tool_confirms_zero_bounds_guard,
    lookup_sast_blind_dfd_peer_entities,
    verify_independent_club_propositions,
)
from appsec_review.jobs.job_inference_security_review.job import _ship_block_reader
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_inference_security_review.teams import _qualify_blind_construct_relation, _relations
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind as IndexRelation,
    RelationRecord,
    RetrievalCore,
    SourceLocation,
    write_manifest,
)
from appsec_review.retrieval.index import IndexSelection
from appsec_review.review.capability import TOOL_OBSERVATION_PREFIX
from appsec_review.review.claims import claim_identity
from appsec_review.review.evidence import resolve_relation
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
from appsec_review.review.models import (
    Admissibility,
    Claim,
    EvidenceRelation,
    Lane,
    Predicate,
    RelationKind,
    Role,
    SecurityPredicate,
)
from appsec_review.review.verifier_models import VerifierSlot
from appsec_review.review.scope import AcceptedScope, SourceFile
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.storage import atomic_json, file_sha256
from tests.config_support import toml_document

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "a" * 64
FINGERPRINT = "b" * 64
LEDGER_HEAD = "d" * 64


def _loc(path: str, file_sha: str, start_line: int, end_line: int) -> SourceLocation:
    return SourceLocation(
        SNAPSHOT,
        path,
        file_sha,
        0,
        32,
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
        source_fingerprint=SNAPSHOT,
        started_at="2026-12-15T00:00:00Z",
        completed_at="2026-12-15T00:00:05Z",
        duration_ms=5000,
    )
    flip_current_symlink(inst_dir, attempt_id)
    return attempt_dir


def _build_multi_file_fixture(
    root_dir: Path,
    *,
    files: Mapping[str, str],
    source_extra_entities: list[EntityRecord] | None = None,
    graph_entities: list[EntityRecord] | None = None,
    graph_relations: tuple[RelationRecord, ...] = (),
    graph_coverage: Mapping[str, tuple[str, str]] | None = None,
    binary_entities: list[EntityRecord] | None = None,
    observation_entities: list[EntityRecord] | None = None,
    board_items: list[dict[str, Any]],
    propositions: list[NeutralVerifierProposition],
) -> dict[str, Any]:
    run_root = root_dir / "2026-12-15-0001"
    target_root = root_dir / "target_src"
    file_shas: dict[str, str] = {}
    source_entities: list[EntityRecord] = []
    scope_files: list[SourceFile] = []

    for rel_path, content in sorted(files.items()):
        disk = target_root / rel_path
        disk.parent.mkdir(parents=True, exist_ok=True)
        raw_bytes = content.encode("utf-8")
        disk.write_bytes(raw_bytes)
        f_sha = hashlib.sha256(raw_bytes).hexdigest()
        file_shas[rel_path] = f_sha
        line_count = max(1, len(content.splitlines()))
        s_ident = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": rel_path})
        source_entities.append(
            EntityRecord(
                s_ident,
                rel_path,
                rel_path,
                content,
                {"path": rel_path, "sha256": f_sha},
                _loc(rel_path, f_sha, 1, line_count),
            )
        )
        lang = "javascript" if rel_path.endswith(".js") else "cpp"
        scope_files.append(SourceFile(rel_path, s_ident.value, lang))

    for extra_ent in source_extra_entities or ():
        source_entities.append(extra_ent)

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
    indexes: list[IndexIdentity] = [
        IndexIdentity(
            "source",
            "appsec-review/retrieval-index/2",
            src_shard_sha,
            FINGERPRINT,
            source_shard_path.relative_to(run_root).as_posix(),
            {"job": "job_target_catalog"},
            (),
            "source-default",
        )
    ]
    prod_pairs: list[tuple[str, str]] = [("job_target_catalog", "source")]

    if graph_entities is not None:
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
        for relation in graph_relations:
            graph_builder.add_relation(relation)
        for area, (status, gap) in (graph_coverage or {}).items():
            graph_builder.add_coverage(area, status, gap)
        graph_shard_sha = graph_builder.build()
        indexes.append(
            IndexIdentity(
                "graph",
                "appsec-review/retrieval-index/2",
                graph_shard_sha,
                FINGERPRINT,
                graph_shard_path.relative_to(run_root).as_posix(),
                {"job": "job_code_graph_index"},
                (),
                "graph-default",
            )
        )
        prod_pairs.append(("job_code_graph_index", "graph"))

    if binary_entities:
        bin_shard_path = run_root / "data" / "indices" / "binary" / "binary-default.sqlite"
        bin_shard_path.parent.mkdir(parents=True, exist_ok=True)
        bin_builder = IndexBuilder(
            bin_shard_path,
            name="binary",
            fingerprint=FINGERPRINT,
            target_snapshot=SNAPSHOT,
            shard_id="binary-default",
        )
        for ent in sorted(binary_entities, key=lambda item: item.identity.value):
            bin_builder.add_entity(ent)
        bin_shard_sha = bin_builder.build()
        indexes.append(
            IndexIdentity(
                "binary",
                "appsec-review/retrieval-index/2",
                bin_shard_sha,
                FINGERPRINT,
                bin_shard_path.relative_to(run_root).as_posix(),
                {"job": "job_post_build_security_assessment"},
                (),
                "binary-default",
            )
        )
        prod_pairs.append(("job_post_build_security_assessment", "binary"))

    if observation_entities:
        obs_shard_path = run_root / "data" / "indices" / "observations" / "obs-default.sqlite"
        obs_shard_path.parent.mkdir(parents=True, exist_ok=True)
        obs_builder = IndexBuilder(
            obs_shard_path,
            name="observations",
            fingerprint=FINGERPRINT,
            target_snapshot=SNAPSHOT,
            shard_id="obs-default",
        )
        for ent in sorted(observation_entities, key=lambda item: item.identity.value):
            obs_builder.add_entity(ent)
        obs_shard_sha = obs_builder.build()
        indexes.append(
            IndexIdentity(
                "observations",
                "appsec-review/retrieval-index/2",
                obs_shard_sha,
                FINGERPRINT,
                obs_shard_path.relative_to(run_root).as_posix(),
                {"job": "job_evidence_collection"},
                (),
                "obs-default",
            )
        )

    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=tuple(indexes),
    )
    manifest_sha = file_sha256(manifest_path)

    selection = IndexSelection(producer_indexes=tuple(prod_pairs), custody_outputs=())
    read_view_sha = selection.view_identity(manifest_sha)

    club_base = "jobs/job_independent_review_club/default/attempt_0001/out"
    board_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_board_and_coverage/board.json",
        {
            "schema": BOARD_SCHEMA,
            "run_id": run_root.name,
            "read_view_sha256": read_view_sha,
            "binary_evidence_present": bool(binary_entities),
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
            "target_snapshot": SNAPSHOT,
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
        outputs={
            "publication.publish_handoff": {
                "schema": CLUB_JOB_SCHEMA,
                "artifact": summary_ref,
            }
        },
    )

    isr_attempt = run_root / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    unit = SimpleNamespace(
        job=SimpleNamespace(
            run_root=run_root,
            run_id=run_root.name,
            attempt_id="attempt_0001",
            attempt_root=isr_attempt,
            output_dir=lambda art: isr_attempt / "out" / art.name,
        )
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
    base_settings = parse_inference_review_settings(raw_toml["jobs"]["job_inference_security_review"]["settings"])
    verifier_role = replace(base_settings.roles[Role.INDEPENDENT_VERIFIER], workers=1)
    settings = replace(
        base_settings,
        roles={**base_settings.roles, Role.INDEPENDENT_VERIFIER: verifier_role},
    )
    schemas = SchemaSet(REPO_ROOT / SCHEMA_DIRECTORY)
    projection = Projection(head=LEDGER_HEAD, claims={}, relations={}, gaps=(), cells={})
    return {
        "run_root": run_root,
        "manifest_path": manifest_path,
        "manifest_sha": manifest_sha,
        "selection": selection,
        "file_shas": file_shas,
        "unit": unit,
        "scope": scope,
        "settings": settings,
        "schemas": schemas,
        "projection": projection,
        "out_dir": isr_attempt / "out" / INDEPENDENT_CLUB_VERIFICATION.name,
    }


def _make_prop(
    prop_id: str,
    *,
    area_id: str,
    component_id: str,
    cwe_id: str | None,
    security_predicate: SecurityPredicate,
    statement: str,
    affected_entities: tuple[str, ...],
    admitted_evidence_ids: tuple[str, ...],
) -> NeutralVerifierProposition:
    cid = claim_identity(affected_entities, cwe_id, security_predicate)
    return NeutralVerifierProposition(
        proposition_id=prop_id,
        claim_id=cid,
        area_id=area_id,
        component_id=component_id,
        neutral_predicate=statement,
        security_predicate=security_predicate,
        cwe_id=cwe_id,
        required_predicates=(
            Predicate.AFFECTED_CONSTRUCT,
            Predicate.ATTACKER_INPUT_CONTROL,
            Predicate.SOURCE_TO_SINK_REACHABILITY,
            Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        ),
        affected_entities=affected_entities,
        admitted_evidence_ids=admitted_evidence_ids,
        graph_scopes=("call_graph", "dataflow"),
        disputed_by_embedded_blue=False,
        blue_disposition=None,
        forbidden_markers=(f"secret-club-marker-{prop_id}",),
        origin_actor_records=(
            {
                "actor_id": "actor-" + sha256_hex({"origin": prop_id}),
                "provider": "origin-provider",
                "model": "origin-club-model",
                "conversation_id": f"club-conv-{prop_id}",
            },
        ),
    )


def _label_for(req: ReviewModelRequest, *, kind: str, path: str | None = None, name: str | None = None) -> str:
    for row in req.task_input["input"]["area_entities"]:
        if row.get("kind") != kind:
            continue
        if path is not None and row.get("path") != path:
            continue
        if name is not None and row.get("name") != name:
            continue
        return str(row["label"])
    raise AssertionError(f"missing area_entity kind={kind!r} path={path!r} name={name!r}")


def test_cwe843_memory_corruption_type_confusion_upgrades_construct_to_r5_confirmed(tmp_path: Path) -> None:
    src_rel = "app/src/json_filter.cpp"
    src_text = (
        "int evaluate_json_filter(FilterNode* node, const char* raw) {\n"
        "    if (raw == nullptr) return -1;\n"
        "    return node->as.fn_ptr(raw);\n"
        "}\n"
    )
    src_sha = hashlib.sha256(src_text.encode("utf-8")).hexdigest()
    src_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": src_rel}).value

    ent_entry = LogicalIdentity.derive(EntityKind.ENTRY_POINT, SNAPSHOT, {"f": "filter_entry"})
    ent_call = LogicalIdentity.derive(EntityKind.CALL_SITE, SNAPSHOT, {"f": "filter_call"})
    ent_sym = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"f": "evaluate_json_filter"})
    ent_ast = LogicalIdentity.derive(EntityKind.AST_NODE, SNAPSHOT, {"f": "union_access"})
    ent_sink = LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"f": "union_call"})
    ent_guard = LogicalIdentity.derive(EntityKind.GUARD_FACT, SNAPSHOT, {"f": "null_check"})

    graph_entities = [
        EntityRecord(ent_entry, "entry:0", "evaluate_json_filter", "entry", {"scope": {"scope_id": "call_graph"}}, _loc(src_rel, src_sha, 1, 1)),
        EntityRecord(ent_call, "call:0", "dispatch_filter", "call", {"scope": {"scope_id": "call_graph"}}, _loc(src_rel, src_sha, 1, 3)),
        EntityRecord(ent_sym, "sym:0", "evaluate_json_filter", "sym", {"scope": {"scope_id": "call_graph"}}, _loc(src_rel, src_sha, 1, 4)),
        EntityRecord(ent_ast, "ast:0", "node->as.fn_ptr", "ast", {"scope": {"scope_id": "call_graph"}}, _loc(src_rel, src_sha, 3, 3)),
        EntityRecord(ent_sink, "sink:0", "indirect_call", "sink", {"scope": {"scope_id": "dataflow"}}, _loc(src_rel, src_sha, 3, 3)),
        EntityRecord(
            ent_guard,
            "guard:0",
            "raw != nullptr",
            "guard",
            {"scope": {"scope_id": "dataflow"}, "result": {"guard_state": "dominating", "function": "evaluate_json_filter"}},
            _loc(src_rel, src_sha, 2, 2),
        ),
    ]

    prop = _make_prop(
        "prop-cwe843",
        area_id="area:filter",
        component_id="component:filter",
        cwe_id="CWE-843",
        security_predicate=SecurityPredicate.MEMORY_CORRUPTION,
        statement="evaluate_json_filter reads union member fn_ptr without checking active tag discriminant.",
        affected_entities=(ent_sym.value, ent_sink.value),
        admitted_evidence_ids=(ent_entry.value, ent_call.value, ent_sym.value, ent_ast.value, ent_sink.value),
    )

    fx = _build_multi_file_fixture(
        tmp_path,
        files={src_rel: src_text},
        graph_entities=graph_entities,
        board_items=[
            {
                "area_id": "area:filter",
                "component_id": "component:filter",
                "source_paths": [src_rel],
                "entity_ids": [src_id, *(e.identity.value for e in graph_entities)],
            }
        ],
        propositions=[prop],
    )

    pillar_claim = Claim(
        claim_id=prop.claim_id,
        lane=Lane.HUNT,
        package_id="pkg-test",
        affected_entities=prop.affected_entities,
        weakness_cwe="CWE-20",
        security_predicate=SecurityPredicate.MEMORY_CORRUPTION,
        preconditions=(),
        statement=prop.neutral_predicate,
    )
    sample_rel = EvidenceRelation(
        relation_id="evidence_relation-" + "1" * 64,
        claim_id=prop.claim_id,
        predicate=Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        kind=RelationKind.SUPPORTS,
        entity_id=ent_ast.value,
        entity_kind="ast_node",
        admissibility=Admissibility.ANALYST_ASSESSED,
        shard_id="graph/graph-default",
        content_sha256="2" * 64,
        locator=f"{src_rel}:3-3",
        complete=True,
        producing_cell_id="cell-" + "3" * 64,
        retrieval_receipt_sha256="4" * 64,
    )
    assert (
        _qualify_sast_blind_verifier_relation(sample_rel, pillar_claim, RelationKind.SUPPORTS).admissibility
        is Admissibility.ANALYST_ASSESSED
    )

    def fake_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        sink_lbl = _label_for(req, kind="sink_site", path=src_rel)
        entry_lbl = _label_for(req, kind="entry_point", path=src_rel)
        call_lbl = _label_for(req, kind="call_site", path=src_rel)
        sym_lbl = _label_for(req, kind="symbol", path=src_rel)
        ast_lbl = _label_for(req, kind="ast_node", path=src_rel)
        compact = {
            "schema": "appsec-review/verifier-compact/1",
            "disposition": "confirmed",
            "why": "Union member accessed without tag check.",
            "per_predicate": {
                "affected_construct": {"stance": "supports", "cites": [sink_lbl], "why": "Indirect call sink."},
                "attacker_input_control": {"stance": "supports", "cites": [entry_lbl], "why": "Untrusted filter."},
                "source_to_sink_reachability": {"stance": "supports", "cites": [call_lbl], "why": "Direct call."},
                "missing_or_ineffective_guard": {"stance": "supports", "cites": [sym_lbl, ast_lbl], "why": "No tag check."},
            },
        }
        return ModelResult(proposal={"action": "final", "result": compact})

    res = verify_independent_club_propositions(
        unit=fx["unit"],
        scope=fx["scope"],
        settings=fx["settings"],
        repository_root=REPO_ROOT,
        infer=fake_infer,
        schemas=fx["schemas"],
        projection=fx["projection"],
    )
    assert res is not None
    assert res.counts["confirmed"] == 1
    report_doc = read_bound_json(fx["run_root"], res.report_ref)
    assert report_doc["schema"] == INDEPENDENT_CLUB_VERIFICATION_SCHEMA
    rec = report_doc["propositions"][0]
    assert (rec["state"], rec["deciding_row"]) == ("confirmed", "r5_confirmed")
    guard_rels = [r for r in rec["resolved_relations"] if r["predicate"] == "missing_or_ineffective_guard"]
    assert len(guard_rels) == 2
    assert all(r["admissibility"] == "direct_for_mapped_predicate" for r in guard_rels)


@pytest.mark.parametrize("facts", ["no-guard", "unrelated-guard", "nonzero-check", "opaque-check", "bounding-check",
                                   "not-analysed"])
def test_numeric_cwe120_confirms_only_an_analysed_unguarded_sink(
        tmp_path: Path, facts: str, monkeypatch: pytest.MonkeyPatch) -> None:
    unguarded = facts in ("no-guard", "unrelated-guard", "nonzero-check")
    copy_rel = "app/src/copy_handler.cpp"
    copy_text = (
        "void safe_prefix_copy(char* dst, const char* src, unsigned n) {\n"
        "    if (n < 32) { memcpy(dst, src, n); }\n"
        "}\n"
        "void CopyHandler_handle(char* dst, const char* src) {\n"
        "    strcpy(dst, src);\n"
        "}\n"
    )
    frame_rel = "app/src/frame.cpp"
    frame_text = (
        "void frame_fill(char* data, const char* src, unsigned n) {\n"
        "    if (n < 64) {\n"
        "        memcpy(data, src, n);\n"
        "    }\n"
        "}\n"
    )
    copy_sha = hashlib.sha256(copy_text.encode("utf-8")).hexdigest()
    frame_sha = hashlib.sha256(frame_text.encode("utf-8")).hexdigest()
    copy_src_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": copy_rel}).value
    frame_src_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": frame_rel}).value

    other_sym = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"fn": "safe_prefix_copy"})
    other_guard = LogicalIdentity.derive(EntityKind.GUARD_FACT, SNAPSHOT, {"fn": "safe_prefix_guard"})
    copy_entry = LogicalIdentity.derive(EntityKind.ENTRY_POINT, SNAPSHOT, {"fn": "CopyHandler_entry"})
    copy_call = LogicalIdentity.derive(EntityKind.CALL_SITE, SNAPSHOT, {"fn": "CopyHandler_call"})
    copy_sym = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"fn": "CopyHandler_handle"})
    copy_sink = LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"fn": "CopyHandler_strcpy"})

    copy_guard = LogicalIdentity.derive(EntityKind.GUARD_FACT, SNAPSHOT, {"fn": "CopyHandler_no_guard"})
    copy_range = LogicalIdentity.derive(EntityKind.RANGE_FACT, SNAPSHOT, {"fn": "CopyHandler_no_range"})

    frame_entry = LogicalIdentity.derive(EntityKind.ENTRY_POINT, SNAPSHOT, {"fn": "frame_entry"})
    frame_call = LogicalIdentity.derive(EntityKind.CALL_SITE, SNAPSHOT, {"fn": "frame_call"})
    frame_sym = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"fn": "frame_fill"})
    frame_sink = LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"fn": "frame_memcpy"})
    frame_guard = LogicalIdentity.derive(EntityKind.GUARD_FACT, SNAPSHOT, {"fn": "frame_if_n_lt_64"})

    graph_entities = [
        EntityRecord(other_sym, "sym:other", "safe_prefix_copy", "sym", {"scope": {"scope_id": "call_graph"}}, _loc(copy_rel, copy_sha, 1, 3)),
        EntityRecord(
            other_guard,
            "guard:other",
            "n < 32",
            "guard",
            {"scope": {"scope_id": "dataflow"}, "result": {"guard_state": "dominating", "function": "safe_prefix_copy"}},
            _loc(copy_rel, copy_sha, 2, 2),
        ),
        EntityRecord(copy_entry, "entry:copy", "CopyHandler_handle", "entry", {"scope": {"scope_id": "call_graph"}}, _loc(copy_rel, copy_sha, 4, 4)),
        EntityRecord(copy_call, "call:copy", "CopyHandler_handle", "call", {"scope": {"scope_id": "call_graph"}}, _loc(copy_rel, copy_sha, 4, 6)),
        EntityRecord(copy_sym, "sym:copy", "CopyHandler_handle", "sym", {"scope": {"scope_id": "call_graph"}}, _loc(copy_rel, copy_sha, 4, 6)),
        EntityRecord(
            copy_sink,
            "sink:copy",
            "strcpy",
            "sink",
            {"scope": {"scope_id": "dataflow", "language": "cpp"},
             "result": {"enclosing_function": {"symbol": copy_sym.value, "display": "CopyHandler_handle"}}},
            _loc(copy_rel, copy_sha, 5, 5),
        ),
        EntityRecord(frame_entry, "entry:frame", "frame_fill", "entry", {"scope": {"scope_id": "call_graph"}}, _loc(frame_rel, frame_sha, 1, 1)),
        EntityRecord(frame_call, "call:frame", "frame_fill", "call", {"scope": {"scope_id": "call_graph"}}, _loc(frame_rel, frame_sha, 1, 5)),
        EntityRecord(frame_sym, "sym:frame", "frame_fill", "sym", {"scope": {"scope_id": "call_graph"}}, _loc(frame_rel, frame_sha, 1, 5)),
        EntityRecord(
            frame_sink,
            "sink:frame",
            "memcpy",
            "sink",
            {"scope": {"scope_id": "dataflow"}, "result": {"enclosing_function": {"symbol": frame_sym.value, "display": "frame_fill"}}},
            _loc(frame_rel, frame_sha, 3, 3),
        ),
        EntityRecord(
            frame_guard,
            "guard:frame",
            "n < 64",
            "guard",
            {
                "scope": {"scope_id": "dataflow"},
                "result": {
                    "guard_state": "dominating",
                    "sink": {"sink_site": frame_sink.value},
                    "function": "frame_fill",
                },
            },
            _loc(frame_rel, frame_sha, 2, 2),
        ),
    ]
    graph_relations: tuple[RelationRecord, ...] = ()
    guard_result, range_result = {
        "no-guard": (
            {"guard_state": "none", "condition": None, "constrains_sink_operand": False},
            {"applicability": "not_applicable", "interval": None},
        ),
        "unrelated-guard": (
            {"guard_state": "dominating", "condition": {"text": "ready"}, "constrains_sink_operand": False},
            {"applicability": "integral", "interval": {"lower": 0, "upper": 18446744073709551615}},
        ),
        "nonzero-check": (
            {"guard_state": "dominating", "condition": {"text": "src != 0"}, "polarity": "true_branch",
             "comparison": {"operator": "!=", "operands": []}, "constrains_sink_operand": True},
            {"applicability": "not_applicable", "interval": None},
        ),
        "opaque-check": (
            {"guard_state": "dominating", "condition": {"text": "fits(src)"}, "polarity": "true_branch",
             "comparison": None, "constrains_sink_operand": True},
            {"applicability": "not_applicable", "interval": None},
        ),
        "bounding-check": (
            {"guard_state": "dominating", "condition": {"text": "n < 16"}, "polarity": "true_branch",
             "comparison": {"operator": "<", "operands": [{"role": "lhs"}, {"role": "rhs", "kind": "constant", "value": 16}]},
             "constrains_sink_operand": True, "destination": {"object_bytes": 16}},
            {"applicability": "not_applicable", "interval": None},
        ),
        "not-analysed": (None, None),
    }[facts]
    if guard_result is not None and range_result is not None:
        for identity, name, relation, result in (
            (copy_guard, "guard", IndexRelation.GUARDS, guard_result),
            (copy_range, "range", IndexRelation.DERIVED_FROM, range_result),
        ):
            graph_entities.append(EntityRecord(
                identity, name, name, "fact",
                {"scope": {"scope_id": "dataflow", "language": "cpp"}, "gaps": [],
                 "result": {"sink": {"sink_site": copy_sink.value}, **result}},
                _loc(copy_rel, copy_sha, 5, 5)))
            graph_relations += (RelationRecord(relation, identity.value, copy_sink.value, True, 1.0),)

    prop_unguarded = _make_prop(
        "prop-copy-unguarded",
        area_id="area:copy",
        component_id="component:copy",
        cwe_id="CWE-120",
        security_predicate=SecurityPredicate.MEMORY_CORRUPTION,
        statement="CopyHandler_handle copies unbounded src into fixed buffer via strcpy with zero guard.",
        affected_entities=(copy_sym.value, copy_sink.value),
        admitted_evidence_ids=(copy_entry.value, copy_call.value, copy_sym.value, copy_sink.value),
    )
    prop_guarded = _make_prop(
        "prop-frame-guarded",
        area_id="area:frame",
        component_id="component:frame",
        cwe_id="CWE-120",
        security_predicate=SecurityPredicate.MEMORY_CORRUPTION,
        statement="frame_fill copies src into data buffer.",
        affected_entities=(frame_sym.value, frame_sink.value),
        admitted_evidence_ids=(frame_entry.value, frame_call.value, frame_sym.value, frame_sink.value),
    )

    fx = _build_multi_file_fixture(
        tmp_path,
        files={copy_rel: copy_text, frame_rel: frame_text},
        graph_entities=graph_entities,
        graph_relations=graph_relations,
        graph_coverage={f"graph:dataflow:{family}": ("partial", "seeded_neighborhood: facts cover some functions")
                        for family in ("guard_fact", "range_fact")},
        board_items=[
            {
                "area_id": "area:copy",
                "component_id": "component:copy",
                "source_paths": [copy_rel],
                "entity_ids": [copy_src_id, copy_entry.value, copy_call.value, copy_sym.value, copy_sink.value],
            },
            {
                "area_id": "area:frame",
                "component_id": "component:frame",
                "source_paths": [frame_rel],
                "entity_ids": [frame_src_id, frame_entry.value, frame_call.value, frame_sym.value, frame_sink.value],
            },
        ],
        propositions=[prop_unguarded, prop_guarded],
    )

    with RetrievalCore(
        fx["run_root"].parent,
        fx["run_root"].name,
        manifest_path=fx["manifest_path"],
        manifest_sha256=fx["manifest_sha"],
        selection=fx["selection"],
    ) as core:
        claim_copy = Claim(
            claim_id=prop_unguarded.claim_id,
            lane=Lane.HUNT,
            package_id="pkg-copy",
            affected_entities=prop_unguarded.affected_entities,
            weakness_cwe="CWE-120",
            security_predicate=SecurityPredicate.MEMORY_CORRUPTION,
            preconditions=(),
            statement=prop_unguarded.neutral_predicate,
        )
        rel_copy = resolve_relation(
            core,
            claim_id=claim_copy.claim_id,
            predicate=Predicate.MISSING_OR_INEFFECTIVE_GUARD,
            kind=RelationKind.SUPPORTS,
            entity_id=copy_sym.value,
            producing_cell_id="cell-" + "1" * 64,
            retrieval_receipt_sha256="2" * 64,
            role=Role.INDEPENDENT_VERIFIER.value,
        )
        assert isinstance(rel_copy, EvidenceRelation)
        assert _tool_confirms_zero_bounds_guard(core, rel_copy, claim_copy) is unguarded
        alone, beside_another = (_qualify_sast_blind_verifier_relation(
            rel_copy, claim_copy, RelationKind.SUPPORTS, blind_raw_core=core, name_bound_check=named)
            for named in (False, True))
        lane_alone, lane_beside_another = (_qualify_blind_construct_relation(
            core, rel_copy, claim_copy, RelationKind.SUPPORTS, role=Role.INDEPENDENT_VERIFIER, name_bound_check=named)
            for named in (False, True))
        if unguarded:
            assert alone == beside_another and alone.admissibility is Admissibility.DIRECT_FOR_MAPPED_PREDICATE
        else:
            assert alone == lane_alone == rel_copy
            named = {"opaque-check": "machine_check:inconclusive", "bounding-check": "machine_check:bound_recorded",
                     "not-analysed": "machine_check:not_analysed"}[facts]
            for tagged in (beside_another, lane_beside_another):
                assert tagged == replace(rel_copy, relation_id=tagged.relation_id, reason=named)

        claim_frame = Claim(
            claim_id=prop_guarded.claim_id,
            lane=Lane.HUNT,
            package_id="pkg-frame",
            affected_entities=prop_guarded.affected_entities,
            weakness_cwe="CWE-120",
            security_predicate=SecurityPredicate.MEMORY_CORRUPTION,
            preconditions=(),
            statement=prop_guarded.neutral_predicate,
        )
        rel_frame = resolve_relation(
            core,
            claim_id=claim_frame.claim_id,
            predicate=Predicate.MISSING_OR_INEFFECTIVE_GUARD,
            kind=RelationKind.SUPPORTS,
            entity_id=frame_sym.value,
            producing_cell_id="cell-" + "3" * 64,
            retrieval_receipt_sha256="4" * 64,
            role=Role.INDEPENDENT_VERIFIER.value,
        )
        assert isinstance(rel_frame, EvidenceRelation)
        assert _tool_confirms_zero_bounds_guard(core, rel_frame, claim_frame) is False

    def fake_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        prop_id = str(req.task_input["input"]["claim"]["proposition_id"])
        target_path = copy_rel if prop_id == "prop-copy-unguarded" else frame_rel
        sink_lbl = _label_for(req, kind="sink_site", path=target_path)
        entry_lbl = _label_for(req, kind="entry_point", path=target_path)
        call_lbl = _label_for(req, kind="call_site", path=target_path)
        sym_lbl = _label_for(req, kind="symbol", path=target_path)
        compact = {
            "schema": "appsec-review/verifier-compact/1",
            "disposition": "confirmed",
            "why": "Verifier cites bare symbol on missing_or_ineffective_guard.",
            "per_predicate": {
                "affected_construct": {"stance": "supports", "cites": [sink_lbl], "why": "Sink verified."},
                "attacker_input_control": {"stance": "supports", "cites": [entry_lbl], "why": "Entry verified."},
                "source_to_sink_reachability": {"stance": "supports", "cites": [call_lbl], "why": "Call verified."},
                "missing_or_ineffective_guard": {"stance": "supports", "cites": [sym_lbl], "why": "Cited symbol."},
            },
        }
        return ModelResult(proposal={"action": "final", "result": compact})

    bound_checks: list[object] = []

    def recorded(*args: Any) -> Any:
        bound_checks.append(args)
        return _recorded_bound_check(*args)

    monkeypatch.setattr(independent_club_bridge, "_recorded_bound_check", recorded)
    res = verify_independent_club_propositions(
        unit=fx["unit"],
        scope=fx["scope"],
        settings=fx["settings"],
        repository_root=REPO_ROOT,
        infer=fake_infer,
        schemas=fx["schemas"],
        projection=fx["projection"],
    )
    assert res is not None
    assert res.counts["confirmed"] == (1 if unguarded else 0)
    assert res.counts["supported"] == (1 if unguarded else 2)
    report_doc = read_bound_json(fx["run_root"], res.report_ref)
    by_prop = {r["proposition_id"]: r for r in report_doc["propositions"]}
    assert (by_prop["prop-copy-unguarded"]["state"], by_prop["prop-copy-unguarded"]["deciding_row"]) == (
        ("confirmed", "r5_confirmed") if unguarded else ("supported", "r6_supported")
    )
    assert (by_prop["prop-frame-guarded"]["state"], by_prop["prop-frame-guarded"]["deciding_row"]) == (
        "supported",
        "r6_supported",
    )
    guarded_mig = [
        r for r in by_prop["prop-frame-guarded"]["resolved_relations"]
        if r["predicate"] == "missing_or_ineffective_guard"
    ]
    assert len(guarded_mig) == 1
    assert guarded_mig[0]["admissibility"] == "analyst_assessed"
    assert not bound_checks

    verifier = fx["settings"].profile_for(Role.INDEPENDENT_VERIFIER)
    pair_settings = replace(
        fx["settings"],
        models={**fx["settings"].models, "verifier": replace(verifier, model="claude-opus-5.6"),
                "verifier_second": replace(verifier, model="gemini-4-neon")},
        verification=replace(fx["settings"].verification, independent_verifiers=("verifier", "verifier_second")))
    pair = verify_independent_club_propositions(
        unit=fx["unit"],
        scope=fx["scope"],
        settings=pair_settings,
        repository_root=REPO_ROOT,
        infer=fake_infer,
        schemas=fx["schemas"],
        projection=fx["projection"],
    )
    row = {r["proposition_id"]: r for r in read_bound_json(fx["run_root"], pair.report_ref)["propositions"]}[
        "prop-copy-unguarded"]
    unchecked = ("supported", "confirmed_without_machine_check")
    assert (row["state"], row["verifier_panel"]["outcome"]) == {
        "opaque-check": unchecked, "not-analysed": unchecked,
        "bounding-check": ("insufficient_evidence", "verifiers_undecided")}.get(facts, ("confirmed", "confirmed"))
    assert bound_checks
    published = {item["proposition_id"]: read_bound_json(fx["run_root"], item["finding_package"])
                 for item in read_bound_json(fx["run_root"], pair.report_ref)["promoted_findings"]}
    if facts == "bounding-check":
        assert "prop-copy-unguarded" not in published
    else:
        finding = published["prop-copy-unguarded"]
        assert finding["label"] == row["verifier_panel"]["outcome"]
        assert ("confirmed_by_all_verifiers_without_machine_check" in finding["ship_block"]["reasons"]) is not unguarded
        # The list for a person has exactly the claims that no machine check could judge, with their finding's severity.
        report = read_bound_json(fx["run_root"], pair.report_ref)
        listed = verifier_results_view.build(
            run_id="r", ledger_head_sha256="0" * 64, slots=pair_settings.verifier_slots(), adjudications=[], titles={},
            club=report["propositions"], ship_block_of=_ship_block_reader(fx["run_root"], tmp_path, [], report),
        )[verifier_results_view.UNCHECKED_LIST]
        assert {entry["claim_id"]: entry["severity"]["rating"] for entry in listed} == {
            published[item["proposition_id"]]["claim_id"]:
                published[item["proposition_id"]]["ship_block"]["inputs"]["technical_severity"]["rating"]
            for item in report["propositions"] if item["verifier_panel"]["outcome"] == unchecked[1]}
        assert [entry["severity"]["rating"] for entry in listed if entry["claim_id"] == row["claim_id"]] == (
            [] if unguarded else ["high"])


@pytest.mark.parametrize("bounded,free", [("first", "second"), ("second", "first")])
def test_the_bound_is_read_at_the_sink_that_is_meant(tmp_path: Path, bounded: str, free: str) -> None:
    """Two copies in one function: one with a recorded bound, one without any recorded fact and only partly covered."""
    path = "app/src/put.cpp"
    text = ("void put(char* out, const char* src, unsigned n) {\n"
            "    char tmp[16];\n"
            "    if (n < 16) {\n"
            "    copy(out);\n"
            "    strcpy(tmp, src);\n"
            "    strcpy(out, src); }\n"
            "}\n")
    sha = hashlib.sha256(text.encode()).hexdigest()
    lines = {"first": 5, "second": 6}

    def identity(kind: EntityKind, name: str) -> LogicalIdentity:
        return LogicalIdentity.derive(kind, SNAPSHOT, {"put": name})

    function, guard = identity(EntityKind.SYMBOL, "function"), identity(EntityKind.GUARD_FACT, "guard")
    sinks = {name: identity(EntityKind.SINK_SITE, name) for name in lines}
    nodes = {name: identity(EntityKind.AST_NODE, name) for name in lines}
    whole, entry, call = (identity(kind, "whole") for kind in (EntityKind.AST_NODE, EntityKind.ENTRY_POINT, EntityKind.CALL_SITE))
    block = identity(EntityKind.AST_NODE, "block")
    scope = {"scope": {"scope_id": "dataflow", "language": "cpp"}}
    entities = [EntityRecord(function, "sym:put", "put", "sym", {"scope": {"scope_id": "call_graph"}}, _loc(path, sha, 1, 7))]
    entities += [
        EntityRecord(whole, "ast:put", "function_definition", "ast", {}, _loc(path, sha, 1, 7)),
        EntityRecord(block, "ast:block", "if_statement", "ast", {}, _loc(path, sha, 3, 6)),
        EntityRecord(entry, "entry:put", "put", "entry", {"scope": {"scope_id": "call_graph"}}, _loc(path, sha, 1, 1)),
        EntityRecord(call, "call:put", "put", "call", {"scope": {"scope_id": "call_graph"}}, _loc(path, sha, 1, 7))]
    for name, line in lines.items():
        entities += [
            EntityRecord(sinks[name], f"sink:{name}", "strcpy", "sink",
                         {**scope, "gaps": ["partial_coverage"] if name == free else [],
                          "result": {"enclosing_function": {"symbol": function.value, "display": "put"}}},
                         _loc(path, sha, line, line)),
            EntityRecord(nodes[name], f"ast:{name}", "strcpy", "ast", {}, _loc(path, sha, line, line))]
    entities.append(EntityRecord(guard, "guard", "guard", "fact", {**scope, "gaps": [], "result": {
        "sink": {"sink_site": sinks[bounded].value}, "guard_state": "dominating", "condition": {"text": "n < 16"},
        "polarity": "true_branch", "constrains_sink_operand": True, "destination": {"object_bytes": 16},
        "comparison": {"operator": "<", "operands": [{"role": "lhs"}, {"role": "rhs", "kind": "constant", "value": 16}]},
    }}, _loc(path, sha, 3, 3)))
    prop = _make_prop("prop-put", area_id="area:put", component_id="component:put", cwe_id="CWE-120",
                      security_predicate=SecurityPredicate.MEMORY_CORRUPTION, statement="put copies src unbounded.",
                      affected_entities=(function.value,), admitted_evidence_ids=(function.value, entry.value, call.value))
    source_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": path}).value
    fx = _build_multi_file_fixture(
        tmp_path, files={path: text}, graph_entities=entities,
        graph_relations=(RelationRecord(IndexRelation.GUARDS, guard.value, sinks[bounded].value, True, 1.0),),
        graph_coverage={f"graph:dataflow:{family}": ("partial", "facts cover some functions")
                        for family in ("guard_fact", "range_fact")},
        board_items=[{"area_id": "area:put", "component_id": "component:put", "source_paths": [path],
                      "entity_ids": [source_id, function.value, entry.value, call.value,
                                     *(item.value for item in sinks.values())]}],
        propositions=[prop])
    recorded, unknown = "machine_check:bound_recorded", "machine_check:not_analysed"
    cases = [  # what the claim names beside the function, what is cited for the missing bound, what else is cited
        ((sinks[bounded],), function, (), recorded),
        ((sinks[free],), function, (), unknown),
        ((sinks[bounded],), nodes[free], (), recorded),
        ((), sinks[bounded], (), recorded),
        ((), sinks[free], (), unknown),
        ((), function, (sinks[bounded],), recorded),
        ((), function, (sinks[free],), unknown),
        ((sinks[free],), function, (sinks[bounded],), recorded),    # two sinks named: which one is meant is open
        ((), function, (), recorded),                               # none named: every sink of the function may be
        ((), nodes[bounded], (), recorded),
        ((), nodes[free], (), unknown),                             # the cited lines come before the whole function
        ((), nodes[bounded], (sinks[free],), recorded),             # the missing guard is cited at the bounded copy
        ((sinks[free],), nodes[bounded], (), recorded),
        ((nodes[bounded],), function, (sinks[free],), recorded),    # the claim names the bounded copy's line
        ((nodes[bounded],), nodes[free], (), recorded),
        ((nodes[free],), nodes[free], (sinks[free],), unknown),
        ((sinks[free],), whole, (), unknown),                       # a whole function names no copy in it
        ((sinks[free], whole), function, (), unknown),
        ((whole,), whole, (), recorded),
        ((sinks[free],), block, (sinks[free],), unknown),           # neither does a block with both copies
        ((sinks[free], block), nodes[free], (), unknown),
        ((sinks[free],), block, (sinks[bounded],), recorded),
        ((), block, (), recorded),
    ]
    with RetrievalCore(fx["run_root"].parent, fx["run_root"].name, manifest_path=fx["manifest_path"],
                       manifest_sha256=fx["manifest_sha"], selection=fx["selection"]) as core:
        for number, (named, cited, also, expected) in enumerate(cases):
            claim = Claim(claim_id=prop.claim_id, lane=Lane.HUNT, package_id="pkg-put",
                          affected_entities=(function.value, *(item.value for item in named)), weakness_cwe="CWE-120",
                          security_predicate=SecurityPredicate.MEMORY_CORRUPTION, preconditions=(), statement="copy")
            relation = resolve_relation(
                core, claim_id=claim.claim_id, predicate=Predicate.MISSING_OR_INEFFECTIVE_GUARD,
                kind=RelationKind.SUPPORTS, entity_id=cited.value, producing_cell_id="cell-" + "1" * 64,
                retrieval_receipt_sha256="2" * 64, role=Role.INDEPENDENT_VERIFIER.value)
            assert isinstance(relation, EvidenceRelation)
            answer = {cited.value, *(item.value for item in also)}
            for several, reason in ((True, expected), (False, relation.reason)):
                club = _qualify_sast_blind_verifier_relation(relation, claim, RelationKind.SUPPORTS, blind_raw_core=core,
                                                             name_bound_check=several, cited=answer)
                lane = _qualify_blind_construct_relation(core, relation, claim, RelationKind.SUPPORTS, cited=answer,
                                                         role=Role.INDEPENDENT_VERIFIER, name_bound_check=several)
                assert (club.reason, lane.reason) == (reason, reason), number
                assert club.admissibility is lane.admissibility is relation.admissibility

            # The way of the review lanes from a verifier's answer, with two configured verifiers and with one.
            items = [{"predicate": Predicate.MISSING_OR_INEFFECTIVE_GUARD.value, "kind": "supports", "entity_id": cited.value},
                     *({"predicate": Predicate.AFFECTED_CONSTRUCT.value, "kind": "supports", "entity_id": item.value}
                       for item in also)]
            for role, verifiers, reason in ((Role.INDEPENDENT_VERIFIER, ("a", "b"), expected),
                                            (Role.INDEPENDENT_VERIFIER, ("a",), relation.reason),
                                            (Role.HYPOTHESIS_HUNTER, ("a", "b"), relation.reason)):
                cell = SimpleNamespace(cell_id="cell-" + "1" * 64, evidence_core=core, spec=SimpleNamespace(role=role),
                                       capability=SimpleNamespace(scanner_blind=True),
                                       record=SimpleNamespace(receipt_sha256="2" * 64))
                settings = SimpleNamespace(
                    warrants=None, verification=SimpleNamespace(independent_verifiers=verifiers),
                    verifier_slots=lambda names=verifiers: tuple(VerifierSlot(name, "synthetic", name) for name in names))
                context = SimpleNamespace(core=core, rule_predicates={}, settings=settings)
                rows, _ = _relations(context, cell, claim.claim_id, items, answer, claim=claim)
                bound, = (row for row in rows if row.predicate is Predicate.MISSING_OR_INEFFECTIVE_GUARD)
                assert bound.reason == reason, (number, role, verifiers)

    # The way of the club from a verifier's answer: the copy it cites elsewhere in its answer is the one it means.
    def infer(request: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        sink, = (row["label"] for row in request.task_input["input"]["area_entities"]
                 if row["kind"] == "sink_site" and row["lines"] == f"{lines[free]}-{lines[free]}")
        cites = {"affected_construct": sink, "attacker_input_control": _label_for(request, kind="entry_point"),
                 "source_to_sink_reachability": _label_for(request, kind="call_site"),
                 "missing_or_ineffective_guard": _label_for(request, kind="symbol")}
        return ModelResult(proposal={"action": "final", "result": {
            "schema": "appsec-review/verifier-compact/1", "disposition": "confirmed", "why": "The copy has no bound.",
            "per_predicate": {point: {"stance": "supports", "cites": [label], "why": "Read."}
                              for point, label in cites.items()}}})

    verifier = fx["settings"].profile_for(Role.INDEPENDENT_VERIFIER)
    settings = replace(
        fx["settings"], models={**fx["settings"].models, "verifier": replace(verifier, model="claude-opus-5.6"),
                                "verifier_second": replace(verifier, model="gemini-4-neon")},
        verification=replace(fx["settings"].verification, independent_verifiers=("verifier", "verifier_second")))
    result = verify_independent_club_propositions(
        unit=fx["unit"], scope=fx["scope"], settings=settings, repository_root=REPO_ROOT, infer=infer,
        schemas=fx["schemas"], projection=fx["projection"])
    row, = read_bound_json(fx["run_root"], result.report_ref)["propositions"]
    assert row["verifier_panel"]["outcome"] == "confirmed_without_machine_check"


def test_numeric_cwe120_without_graph_or_cfg_coverage_fails_closed(tmp_path: Path) -> None:
    caller_rel = "app/src/router.cpp"
    caller_text = "void route_packet(const char* pkt) { legacy_copy(pkt); }\n"
    uncovered_rel = "app/src/uncovered_legacy.cpp"
    uncovered_text = "void legacy_copy(const char* pkt) { char buf[16]; strcpy(buf, pkt); }\n"

    caller_sha = hashlib.sha256(caller_text.encode("utf-8")).hexdigest()
    uncovered_sha = hashlib.sha256(uncovered_text.encode("utf-8")).hexdigest()
    caller_src_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": caller_rel}).value
    uncovered_src_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": uncovered_rel}).value

    ent_entry = LogicalIdentity.derive(EntityKind.ENTRY_POINT, SNAPSHOT, {"u": "router_entry"})
    ent_call = LogicalIdentity.derive(EntityKind.CALL_SITE, SNAPSHOT, {"u": "router_call"})
    ent_uncovered_sym = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"u": "legacy_copy_sym"})
    ent_bin_unguarded = LogicalIdentity.derive(EntityKind.BINARY_FUNCTION, SNAPSHOT, {"u": "bin_unguarded"})
    ent_bin_guarded = LogicalIdentity.derive(EntityKind.BINARY_FUNCTION, SNAPSHOT, {"u": "bin_guarded"})

    prop = _make_prop(
        "prop-uncovered",
        area_id="area:legacy",
        component_id="component:legacy",
        cwe_id="CWE-120",
        security_predicate=SecurityPredicate.MEMORY_CORRUPTION,
        statement="legacy_copy copies pkt into buf without graph or CFG coverage on uncovered_legacy.cpp.",
        affected_entities=(ent_uncovered_sym.value,),
        admitted_evidence_ids=(ent_entry.value, ent_call.value, ent_uncovered_sym.value),
    )

    fx = _build_multi_file_fixture(
        tmp_path,
        files={caller_rel: caller_text, uncovered_rel: uncovered_text},
        source_extra_entities=[
            EntityRecord(
                ent_uncovered_sym,
                "sym:uncovered",
                "legacy_copy",
                "legacy_copy",
                {"function": "legacy_copy"},
                _loc(uncovered_rel, uncovered_sha, 1, 1),
            )
        ],
        graph_entities=[
            EntityRecord(ent_entry, "entry:r", "route_packet", "entry", {"scope": {"scope_id": "call_graph"}}, _loc(caller_rel, caller_sha, 1, 1)),
            EntityRecord(ent_call, "call:r", "legacy_copy_call", "call", {"scope": {"scope_id": "call_graph"}}, _loc(caller_rel, caller_sha, 1, 1)),
        ],
        binary_entities=[
            EntityRecord(
                ent_bin_unguarded,
                "bin:0",
                "raw_bin_copy",
                "raw_bin_copy",
                {"producer": "peelf_dissection", "dominating_guards": [],
                 "cfg_summary": {"block_count": 1, "edge_count": 0, "cyclomatic_complexity": 1}},
                None,
            ),
            EntityRecord(
                ent_bin_guarded,
                "bin:1",
                "guarded_bin_copy",
                "guarded_bin_copy",
                {"producer": "peelf_dissection", "dominating_guards": [{"address": "0x401010", "comparison": "cmp rdx, 16"}]},
                None,
            ),
        ],
        board_items=[
            {
                "area_id": "area:legacy",
                "component_id": "component:legacy",
                "source_paths": [caller_rel, uncovered_rel],
                "entity_ids": [
                    caller_src_id,
                    uncovered_src_id,
                    ent_entry.value,
                    ent_call.value,
                    ent_uncovered_sym.value,
                ],
            }
        ],
        propositions=[prop],
    )

    with RetrievalCore(
        fx["run_root"].parent,
        fx["run_root"].name,
        manifest_path=fx["manifest_path"],
        manifest_sha256=fx["manifest_sha"],
        selection=fx["selection"],
    ) as core:
        claim = Claim(
            claim_id=prop.claim_id,
            lane=Lane.HUNT,
            package_id="pkg-legacy",
            affected_entities=prop.affected_entities,
            weakness_cwe="CWE-120",
            security_predicate=SecurityPredicate.MEMORY_CORRUPTION,
            preconditions=(),
            statement=prop.neutral_predicate,
        )
        rel_uncovered = resolve_relation(
            core,
            claim_id=claim.claim_id,
            predicate=Predicate.MISSING_OR_INEFFECTIVE_GUARD,
            kind=RelationKind.SUPPORTS,
            entity_id=ent_uncovered_sym.value,
            producing_cell_id="cell-" + "5" * 64,
            retrieval_receipt_sha256="6" * 64,
            role=Role.INDEPENDENT_VERIFIER.value,
        )
        assert isinstance(rel_uncovered, EvidenceRelation)
        assert _tool_confirms_zero_bounds_guard(core, rel_uncovered, claim) is False

        rel_bin_ok = replace(
            rel_uncovered,
            entity_id=ent_bin_unguarded.value,
            entity_kind="binary_function",
            locator="binary/binary-default:" + ent_bin_unguarded.value,
        )
        rel_bin_no = replace(
            rel_uncovered,
            entity_id=ent_bin_guarded.value,
            entity_kind="binary_function",
            locator="binary/binary-default:" + ent_bin_guarded.value,
        )
        assert _tool_confirms_zero_bounds_guard(core, rel_bin_ok, claim) is True
        assert _tool_confirms_zero_bounds_guard(core, rel_bin_no, claim) is False

    def fake_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        sym_lbl = _label_for(req, kind="symbol", path=uncovered_rel)
        entry_lbl = _label_for(req, kind="entry_point", path=caller_rel)
        call_lbl = _label_for(req, kind="call_site", path=caller_rel)
        compact = {
            "schema": "appsec-review/verifier-compact/1",
            "disposition": "confirmed",
            "why": "Attempted confirmation without graph/cfg coverage on sink file.",
            "per_predicate": {
                "affected_construct": {"stance": "supports", "cites": [sym_lbl], "why": "Symbol located."},
                "attacker_input_control": {"stance": "supports", "cites": [entry_lbl], "why": "Entry located."},
                "source_to_sink_reachability": {"stance": "supports", "cites": [call_lbl], "why": "Call located."},
                "missing_or_ineffective_guard": {"stance": "supports", "cites": [sym_lbl], "why": "No tool coverage."},
            },
        }
        return ModelResult(proposal={"action": "final", "result": compact})

    res = verify_independent_club_propositions(
        unit=fx["unit"],
        scope=fx["scope"],
        settings=fx["settings"],
        repository_root=REPO_ROOT,
        infer=fake_infer,
        schemas=fx["schemas"],
        projection=fx["projection"],
    )
    assert res is not None
    assert res.counts["confirmed"] == 0
    assert res.counts["supported"] == 1
    report_doc = read_bound_json(fx["run_root"], res.report_ref)
    rec = report_doc["propositions"][0]
    assert (rec["state"], rec["deciding_row"]) == ("supported", "r6_supported")


def test_dfd_peer_route_lookup_grants_backend_motd_entities_and_confirms_cwe79(tmp_path: Path) -> None:
    web_rel = "web/public/camera.js"
    web_text = (
        "export async function refreshBanner() {\n"
        '    const resp = await fetch("/api/motd");\n'
        "    const body = await resp.text();\n"
        '    document.getElementById("motd").innerHTML = body;\n'
        "}\n"
    )
    api_rel = "app/src/api.cpp"
    api_text = (
        "void register_motd_routes(Router& r) {\n"
        '    r.post("/api/motd", [](const Request& req, Response& res) {\n'
        "        g_motd_banner = req.body();\n"
        "    });\n"
        '    r.get("/api/motd", [](const Request&, Response& res) {\n'
        "        res.send_raw(g_motd_banner);\n"
        "    });\n"
        "}\n"
    )
    eval_decoy_rel = "appsec-multi-vuln-guide/motd_answer.md"
    eval_decoy_text = "Guide mentions /api/motd stored XSS answer key.\n"
    guidance_decoy_rel = "AGENTS.md"
    guidance_decoy_text = "Target guidance mentioning /api/motd.\n"

    files = {
        web_rel: web_text,
        api_rel: api_text,
        eval_decoy_rel: eval_decoy_text,
        guidance_decoy_rel: guidance_decoy_text,
    }
    web_sha = hashlib.sha256(web_text.encode("utf-8")).hexdigest()
    api_sha = hashlib.sha256(api_text.encode("utf-8")).hexdigest()

    web_src_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": web_rel}).value
    api_src_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": api_rel}).value

    web_sym = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"w": "refreshBanner"})
    web_sink = LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"w": "innerHTML_sink"})
    api_entry = LogicalIdentity.derive(EntityKind.ENTRY_POINT, SNAPSHOT, {"a": "post_api_motd_entry"})
    api_sym = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"a": "register_motd_routes"})
    api_sink = LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"a": "send_raw_motd"})
    sast_obs = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"sast": "semgrep_motd"})

    graph_entities = [
        EntityRecord(web_sym, "sym:web", "refreshBanner", "refreshBanner", {"scope": {"scope_id": "js:web"}}, _loc(web_rel, web_sha, 1, 5)),
        EntityRecord(web_sink, "sink:web", "innerHTML", "innerHTML", {"scope": {"scope_id": "js:web"}}, _loc(web_rel, web_sha, 4, 4)),
        EntityRecord(
            api_entry,
            "entry:api",
            "POST /api/motd",
            "POST /api/motd req.body",
            {"scope": {"scope_id": "cpp:app"}},
            _loc(api_rel, api_sha, 2, 4),
        ),
        EntityRecord(
            api_sym,
            "sym:api",
            "register_motd_routes",
            "register_motd_routes /api/motd",
            {"scope": {"scope_id": "cpp:app"}},
            _loc(api_rel, api_sha, 1, 8),
        ),
        EntityRecord(
            api_sink,
            "sink:api",
            "res.send_raw",
            "send_raw /api/motd",
            {"scope": {"scope_id": "cpp:app"}},
            _loc(api_rel, api_sha, 6, 6),
        ),
    ]
    observation_entities = [
        EntityRecord(
            sast_obs,
            "sast:motd",
            "semgrep.xss.motd",
            "SAST finding on /api/motd in app/src/api.cpp",
            {"rule": "xss"},
            _loc(api_rel, api_sha, 2, 6),
        )
    ]

    prop = NeutralVerifierProposition(
        proposition_id="prop-camera-motd-xss",
        claim_id=claim_identity((web_sym.value, web_sink.value), "CWE-79", SecurityPredicate.INJECTION),
        area_id="area:component:0001:web",
        component_id="component:0001:web",
        neutral_predicate="refreshBanner in web/public/camera.js assigns response text to innerHTML without HTML escaping.",
        security_predicate=SecurityPredicate.INJECTION,
        cwe_id="CWE-79",
        required_predicates=(
            Predicate.AFFECTED_CONSTRUCT,
            Predicate.ATTACKER_INPUT_CONTROL,
            Predicate.SOURCE_TO_SINK_REACHABILITY,
            Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        ),
        affected_entities=(web_sym.value, web_sink.value),
        admitted_evidence_ids=(web_sym.value, web_sink.value),
        graph_scopes=("js:web",),
        disputed_by_embedded_blue=False,
        blue_disposition=None,
        forbidden_markers=("secret-club-marker-motd",),
        origin_actor_records=(
            {
                "actor_id": "actor-" + sha256_hex({"origin": "motd"}),
                "provider": "origin-provider",
                "model": "origin-club-model",
                "conversation_id": "club-conv-motd",
            },
        ),
    )

    fx = _build_multi_file_fixture(
        tmp_path,
        files=files,
        graph_entities=graph_entities,
        observation_entities=observation_entities,
        board_items=[
            {
                "area_id": "area:component:0001:web",
                "component_id": "component:0001:web",
                "source_paths": [web_rel],
                "graph_scopes": ["js:web"],
                "entity_ids": [web_src_id, web_sym.value, web_sink.value],
            },
            {
                "area_id": "area:component:0002:app",
                "component_id": "component:0002:app",
                "source_paths": [api_rel],
                "graph_scopes": ["cpp:app"],
                "entity_ids": [api_src_id, api_entry.value, api_sym.value, api_sink.value],
            },
        ],
        propositions=[prop],
    )

    with RetrievalCore(
        fx["run_root"].parent,
        fx["run_root"].name,
        manifest_path=fx["manifest_path"],
        manifest_sha256=fx["manifest_sha"],
    ) as raw_core_with_obs:
        peer_ids, peer_excerpts = lookup_sast_blind_dfd_peer_entities(
            raw_core_with_obs,
            area_paths=[web_rel],
            excerpts=[{"label": "A1", "path": web_rel, "truncated": False, "excerpt": web_text}],
            neutral_predicate=prop.neutral_predicate,
        )

    assert not any(eid.startswith(TOOL_OBSERVATION_PREFIX) for eid in peer_ids)
    assert set(peer_ids) >= {api_src_id, api_entry.value, api_sym.value, api_sink.value}
    assert web_src_id not in peer_ids
    assert len(peer_excerpts) == 1
    assert peer_excerpts[0]["path"] == api_rel
    assert peer_excerpts[0]["matched_routes"] == ["/api/motd"]
    assert 'r.post("/api/motd"' in peer_excerpts[0]["excerpt"]
    assert sum(len(ex["excerpt"]) for ex in peer_excerpts) <= 8_000

    seen_peer_excerpts: list[dict[str, Any]] = []

    def fake_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        inp = req.task_input["input"]
        peer_ex = inp.get("cross_component_route_excerpts") or []
        seen_peer_excerpts.extend(peer_ex)
        assert len(peer_ex) == 1
        assert peer_ex[0]["path"] == api_rel
        assert str(peer_ex[0]["label"]).startswith("A")
        assert "asr:" not in str(peer_ex[0])

        web_sink_lbl = _label_for(req, kind="sink_site", path=web_rel)
        web_sym_lbl = _label_for(req, kind="symbol", path=web_rel)
        api_entry_lbl = _label_for(req, kind="entry_point", path=api_rel)
        api_sym_lbl = _label_for(req, kind="symbol", path=api_rel)

        compact = {
            "schema": "appsec-review/verifier-compact/1",
            "disposition": "confirmed",
            "why": "POST /api/motd stores untrusted body returned by GET /api/motd and assigned to innerHTML.",
            "per_predicate": {
                "affected_construct": {"stance": "supports", "cites": [web_sink_lbl], "why": "innerHTML assignment."},
                "attacker_input_control": {"stance": "supports", "cites": [api_entry_lbl], "why": "POST /api/motd body."},
                "source_to_sink_reachability": {"stance": "supports", "cites": [api_sym_lbl, web_sym_lbl], "why": "Route flow."},
                "missing_or_ineffective_guard": {"stance": "supports", "cites": [web_sym_lbl], "why": "No escaping."},
            },
        }
        return ModelResult(proposal={"action": "final", "result": compact})

    res = verify_independent_club_propositions(
        unit=fx["unit"],
        scope=fx["scope"],
        settings=fx["settings"],
        repository_root=REPO_ROOT,
        infer=fake_infer,
        schemas=fx["schemas"],
        projection=fx["projection"],
    )
    assert res is not None
    assert len(seen_peer_excerpts) == 1
    assert res.counts["confirmed"] == 1
    assert res.counts["supported"] == 0
    assert res.counts["promoted_findings"] == 1

    report_doc = read_bound_json(fx["run_root"], res.report_ref)
    rec = report_doc["propositions"][0]
    assert (rec["state"], rec["deciding_row"]) == ("confirmed", "r5_confirmed")
    assert rec["verifier_independent"] is True
    assert rec["gaps"] == []
    cited_eids = {r["entity_id"] for r in rec["resolved_relations"]}
    assert api_entry.value in cited_eids
    assert api_sym.value in cited_eids


def test_tool_confirms_zero_bounds_guard_checks_cfg_guards_and_range_facts() -> None:
    sym_id = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"cfg": "fn_sym"}).value
    claim = Claim(
        claim_id=claim_identity((sym_id,), "CWE-787", SecurityPredicate.MEMORY_CORRUPTION),
        lane=Lane.HUNT,
        package_id="pkg-cfg",
        affected_entities=(sym_id,),
        weakness_cwe="CWE-787",
        security_predicate=SecurityPredicate.MEMORY_CORRUPTION,
        preconditions=(),
        statement="Unbounded write in cfg_only_target.cpp.",
    )
    rel = EvidenceRelation(
        relation_id="evidence_relation-" + "7" * 64,
        claim_id=claim.claim_id,
        predicate=Predicate.MISSING_OR_INEFFECTIVE_GUARD,
        kind=RelationKind.SUPPORTS,
        entity_id=sym_id,
        entity_kind="symbol",
        admissibility=Admissibility.ANALYST_ASSESSED,
        shard_id="analysis/ts-default",
        content_sha256="8" * 64,
        locator="app/src/cfg_only_target.cpp:10-16",
        complete=True,
        producing_cell_id="cell-" + "9" * 64,
        retrieval_receipt_sha256="a" * 64,
    )

    class _StubCfgCore:
        scanner_blind = True

        def __init__(self, *, guard_count: int, dom_results: list[dict[str, Any]], range_rows: list[dict[str, Any]]) -> None:
            self.indexes = {"analysis": [{}], "graph": [{}]}
            self._guard_count = guard_count
            self._dom_results = dom_results
            self._range_rows = range_rows

        def find(self, *, identity: str | None = None, kind: str | None = None, path: str | None = None, **_kw: Any) -> dict[str, Any]:
            if identity is not None:
                return {"results": [{"identity": sym_id, "kind": "symbol", "index": "analysis", "location": {"path": "app/src/cfg_only_target.cpp", "start_line": 10, "end_line": 16}}], "truncated": False, "status": "ok"}
            if kind is None and path == "app/src/cfg_only_target.cpp":
                return {"results": list(self._range_rows), "truncated": False, "status": "ok"}
            return {"results": [], "truncated": False, "status": "ok"}

        def query_cfg_function(self, *, path: str | None = None, **_kw: Any) -> dict[str, Any]:
            assert path == "app/src/cfg_only_target.cpp"
            return {
                "results": [
                    {
                        "function_id": "cfgfn:write_payload",
                        "path": "app/src/cfg_only_target.cpp",
                        "function_name": "write_payload",
                        "start_line": 10,
                        "end_line": 16,
                        "guard_count": self._guard_count,
                        "nodes": [],
                    }
                ],
                "truncated": False,
                "status": "ok",
            }

        def query_guard_dominators(self, **_kw: Any) -> dict[str, Any]:
            return {"results": list(self._dom_results), "truncated": False, "status": "ok"}

    assert _tool_confirms_zero_bounds_guard(_StubCfgCore(guard_count=0, dom_results=[], range_rows=[]), rel, claim) is True
    assert _tool_confirms_zero_bounds_guard(_StubCfgCore(guard_count=1, dom_results=[], range_rows=[]), rel, claim) is False
    assert _tool_confirms_zero_bounds_guard(
        _StubCfgCore(guard_count=0, dom_results=[{"node_id": "b1", "start_line": 11, "end_line": 11}], range_rows=[]),
        rel,
        claim,
    ) is False
    range_ent_id = LogicalIdentity.derive(EntityKind.RANGE_FACT, SNAPSHOT, {"cfg": "rf"}).value
    assert _tool_confirms_zero_bounds_guard(
        _StubCfgCore(
            guard_count=0,
            dom_results=[],
            range_rows=[
                {
                    "identity": range_ent_id,
                    "kind": "range_fact",
                    "index": "graph",
                    "location": {"path": "app/src/cfg_only_target.cpp", "start_line": 12, "end_line": 12},
                    "payload": {"result": {"applicability": "integral", "interval": {"lower": 0, "upper": 63}}},
                }
            ],
        ),
        rel,
        claim,
    ) is False

    # A lookup that did not answer in full is not an answer of "no guard".
    def broken(tool: str, **changes: Any) -> _StubCfgCore:
        core = _StubCfgCore(guard_count=0, dom_results=[], range_rows=[])
        answer = getattr(core, tool)

        def reply(**kwargs: Any) -> dict[str, Any]:
            if "raises" in changes:
                raise changes["raises"]
            return {**answer(**kwargs), **changes}

        setattr(core, tool, reply)
        return core

    timeout = {"status": "timeout", "results": [], "truncated": True,
               "coverage_gaps": ["query execution-time budget exceeded"]}
    for tool in ("find", "query_cfg_function", "query_guard_dominators"):
        assert _tool_confirms_zero_bounds_guard(broken(tool), rel, claim) is True
        for failure in (timeout, {"raises": RuntimeError("shard unavailable")}, {"truncated": True}):
            assert _tool_confirms_zero_bounds_guard(broken(tool, **failure), rel, claim) is False, (tool, failure)
    for tool in ("query_cfg_function", "query_guard_dominators"):
        unindexed = {"results": [], "truncated": True, "coverage_gaps": ["CFG lookup index is missing"]}
        assert _tool_confirms_zero_bounds_guard(broken(tool, **unindexed), rel, claim) is False, tool
        gap = {"coverage_gaps": ["app/src/cfg_only_target.cpp: cfgfn:write_payload: cfg_node_limit_reached"]}
        assert _tool_confirms_zero_bounds_guard(broken(tool, **gap), rel, claim) is False, tool


@pytest.mark.parametrize("payload,expected", [
    ({"dominating_guards": [], "cfg_summary": {"block_count": 3, "cyclomatic_complexity": 1}}, True),
    ({"dominating_guards": [], "cfg_summary": {"block_count": 4, "cyclomatic_complexity": 2}}, False),
    ({"dominating_guards": [], "cfg_summary": {"block_count": 0, "cyclomatic_complexity": 0}}, False),
    ({"dominating_guards": [], "cfg_summary": {}}, False),
    ({"dominating_guards": []}, False),
    ({"cfg_summary": {"block_count": 3, "cyclomatic_complexity": 1}}, False),
    ({"dominating_guards": ["cmp"], "cfg_summary": {"block_count": 1, "cyclomatic_complexity": 1}}, False),
])
def test_an_empty_compiled_guard_list_needs_a_read_control_flow(payload: dict[str, Any], expected: bool) -> None:
    assert compiled_function_has_no_guard(payload) is expected
