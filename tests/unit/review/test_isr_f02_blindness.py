"""Focused unit regressions for ISR-F02: fail-closed verifier & judge blindness across all paths."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
from types import MappingProxyType, SimpleNamespace

import pytest

from appsec_review.config.inference_review import parse_inference_review_settings
from appsec_review.inference import ModelResult
from appsec_review.jobs.job_inference_security_review import teams
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.retrieval import RetrievalCore
from appsec_review.review.adjudication import DecidingRow, PredicateOutcome, adjudicate
from appsec_review.review.cells import TURN_SCHEMA, reuse_or_run
from appsec_review.review.claims import normalize_claim
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.independence import (
    UNVERIFIED_VERIFIER_REQUEST_SENTINEL,
    VERIFIER_REQUEST_CHECK_SCHEMA,
    VERIFIER_STRUCTURE_CAPTURE_SCHEMA,
    ActorRecord,
    blindness_receipt_passed,
    evaluate_independence,
    is_valid_verifier_request_check,
    verify_independence,
)
from appsec_review.review.models import (
    Admissibility,
    CellStatus,
    ClaimState,
    EvidenceRelation,
    GapClass,
    JudgePredicateVerdict,
    JudgeVerdict,
    JudgeVerdictValue,
    Lane,
    Predicate,
    RelationKind,
    Role,
)
from appsec_review.review.obligations import ALWAYS_REQUIRED, required_predicates_for
from tests.review.test_cells import capability, spec
from tests.review.test_evidence import RUN_ID, _accepted_fixture

REPO_ROOT = Path(__file__).resolve().parents[3]
CLAIM_ID = "claim-" + "2" * 64
RECEIPT_SHA = "a" * 64
RED_ACTOR = ActorRecord("actor-red", "copilot-sdk", "gemini-4-carbon", "conv-red", cache_key="cache-red")
BLUE_ACTOR = ActorRecord("actor-blue", "copilot-sdk", "gpt-6.3-astra", "conv-blue", cache_key="cache-blue")
VERIFIER_ACTOR = ActorRecord("actor-ver", "copilot-sdk", "gpt-6.3-astra", "conv-ver", cache_key="cache-ver")


def _direct_relation(
    claim_id: str,
    predicate: Predicate,
    *,
    producing_cell_id: str = "cell-verifier",
    kind: RelationKind = RelationKind.SUPPORTS,
    receipt_sha: str | None = RECEIPT_SHA,
    entity_id: str | None = None,
) -> EvidenceRelation:
    ent = entity_id or ("asr:source_span:" + "b" * 64)
    rid = make_id(
        "evidence_relation",
        1,
        {"c": claim_id, "p": predicate.value, "k": kind.value, "cell": producing_cell_id, "r": receipt_sha},
    )
    return EvidenceRelation(
        relation_id=rid,
        claim_id=claim_id,
        predicate=predicate,
        kind=kind,
        entity_id=ent,
        entity_kind="source_span",
        admissibility=Admissibility.DIRECT,
        shard_id="analysis/default",
        content_sha256="c" * 64,
        locator="src/sql.c:10-12",
        complete=True,
        producing_cell_id=producing_cell_id,
        retrieval_receipt_sha256=receipt_sha,
    )


def _valid_request_check(
    cell_id: str = "cell-verifier",
    attempt: int = 1,
    markers_sha256: str = "d" * 64,
) -> dict[str, object]:
    return {
        "schema": VERIFIER_REQUEST_CHECK_SCHEMA,
        "cell_id": cell_id,
        "attempt": attempt,
        "markers_sha256": markers_sha256,
        "request_sha256s": ["e" * 64],
        "contains_forbidden_marker": False,
    }


def _valid_structure_capture() -> dict[str, object]:
    return {
        "schema": VERIFIER_STRUCTURE_CAPTURE_SCHEMA,
        "actor_distinct": True,
        "conversation_fresh": True,
        "prior_response_absent": True,
        "shared_actor_cache_absent": True,
        "request_check": {"path": "cells/cell-verifier/independence-attempt-1.json", "sha256": "f" * 64},
        "request_markers_absent": True,
    }


@pytest.mark.parametrize(
    "bad_receipt",
    [
        None,
        {},
        [],
        "passed",
        1,
        True,
        {"passed": False, "request_check": {"path": "cells/x.json", "sha256": "f" * 64}},
        {"passed": None, "request_check": {"path": "cells/x.json", "sha256": "f" * 64}},
        {"passed": 1, "request_check": {"path": "cells/x.json", "sha256": "f" * 64}},
        {"passed": "true", "request_check": {"path": "cells/x.json", "sha256": "f" * 64}},
        {"passed": True},
        {"passed": True, "request_check": None},
        {"passed": {"value": None}, "request_check": {"value": {"path": "cells/x.json", "sha256": "f" * 64}}},
        {"passed": {"value": True}, "request_check": {"value": None}},
        {**_valid_request_check(), "contains_forbidden_marker": True},
        {**_valid_request_check(), "contains_forbidden_marker": None},
        {**_valid_request_check(), "contains_forbidden_marker": 0},
        {**_valid_request_check(), "attempt": True},
        {**_valid_request_check(), "request_sha256s": []},
        {**_valid_structure_capture(), "request_check": None},
        {**_valid_structure_capture(), "request_markers_absent": False},
        {**_valid_structure_capture(), "actor_distinct": None},
    ],
)
def test_blindness_receipt_passed_and_evaluate_independence_fail_closed(bad_receipt: object) -> None:
    assert blindness_receipt_passed(bad_receipt) is False

    rels = [_direct_relation(CLAIM_ID, p) for p in ALWAYS_REQUIRED]
    ok, gaps = evaluate_independence(
        VERIFIER_ACTOR,
        [RED_ACTOR],
        b'{"claim_id": "clean"}',
        ["red secret narrative"],
        rels,
        ALWAYS_REQUIRED,
        {RECEIPT_SHA},
        claim_id=CLAIM_ID,
        blindness_audit=bad_receipt,
    )
    assert ok is False
    assert [g.reason for g in gaps] == ["verifier_request_check_unavailable"]


@pytest.mark.parametrize(
    "bad_bytes",
    [
        None,
        b"",
        bytearray(),
        UNVERIFIED_VERIFIER_REQUEST_SENTINEL,
        b'{"claim":1}' + UNVERIFIED_VERIFIER_REQUEST_SENTINEL,
    ],
)
def test_verify_independence_rejects_missing_empty_and_sentinel_bytes_even_without_markers(
    bad_bytes: bytes | bytearray | None,
) -> None:
    rels = [_direct_relation(CLAIM_ID, p) for p in ALWAYS_REQUIRED]
    # Even with zero narrative markers and zero other actors, missing/empty/sentinel bytes MUST fail closed.
    ok_default, gaps_default = evaluate_independence(
        VERIFIER_ACTOR,
        verifier_relations=rels,
        required_predicates=ALWAYS_REQUIRED,
        verifier_receipts={RECEIPT_SHA},
        claim_id=CLAIM_ID,
    )
    assert ok_default is False
    assert [g.reason for g in gaps_default] == ["verifier_request_check_unavailable"]

    ok, gaps = verify_independence(
        VERIFIER_ACTOR,
        [],
        bad_bytes,
        [],
        rels,
        ALWAYS_REQUIRED,
        {RECEIPT_SHA},
        claim_id=CLAIM_ID,
    )
    assert ok is False
    assert [g.reason for g in gaps] == ["verifier_request_check_unavailable"]

    # Valid replayed_request_check explicitly authorizes replay without fresh bytes.
    valid_check = _valid_request_check()
    assert is_valid_verifier_request_check(valid_check) is True
    assert blindness_receipt_passed(valid_check) is True
    assert blindness_receipt_passed(_valid_structure_capture()) is True
    ok_replay, gaps_replay = verify_independence(
        VERIFIER_ACTOR,
        [RED_ACTOR],
        None,
        ["red narrative"],
        rels,
        ALWAYS_REQUIRED,
        {RECEIPT_SHA},
        claim_id=CLAIM_ID,
        replayed_request_check=valid_check,
        blindness_audit=_valid_structure_capture(),
    )
    assert ok_replay is True and gaps_replay == []


@pytest.mark.parametrize(
    "unverified_indep, bad_receipt",
    [
        (False, _valid_structure_capture()),
        (None, _valid_structure_capture()),
        (1, _valid_structure_capture()),
        ({"passed": False}, _valid_structure_capture()),
        (True, None),
        (True, {}),
        (True, {"passed": False, "request_check": {"path": "cells/v.json", "sha256": "a" * 64}}),
        (True, {"passed": None, "request_check": {"path": "cells/v.json", "sha256": "a" * 64}}),
        (True, {**_valid_structure_capture(), "request_check": None}),
    ],
)
def test_adjudicate_r5_and_r3_tiebreak_never_confirm_without_verified_blindness(
    unverified_indep: object,
    bad_receipt: object,
) -> None:
    ent = "asr:source_span:" + "b" * 64
    claim = normalize_claim(
        lane=Lane.LEAD,
        package_id="pkg-1",
        affected_entities=[ent],
        weakness_cwe="CWE-120",
        security_predicate="memory_corruption",
        preconditions=["attacker_controls_request_field"],
        statement="short",
        accepted_cwe_ids={"CWE-120"},
    ).claim
    req_preds = required_predicates_for(claim)
    guard = Predicate.MISSING_OR_INEFFECTIVE_GUARD

    red_rels = [_direct_relation(claim.claim_id, p, producing_cell_id="cell-red", entity_id=ent) for p in req_preds]
    ver_rels = [_direct_relation(claim.claim_id, p, producing_cell_id="cell-ver", entity_id=ent) for p in req_preds]
    blue_contra = _direct_relation(
        claim.claim_id,
        guard,
        producing_cell_id="cell-blue",
        kind=RelationKind.CONTRADICTS,
        entity_id=ent,
    )
    judge_red = JudgeVerdict(
        verdict_id=make_id("judge_verdict", 1, {"claim_id": claim.claim_id, "cell_id": "cell-judge"}),
        claim_id=claim.claim_id,
        verdict=JudgeVerdictValue.RED_CORRECT,
        per_predicate=(JudgePredicateVerdict(guard, JudgeVerdictValue.RED_CORRECT, (ent,)),),
        reason="red cited exact span",
        cell_id="cell-judge",
        judge_model_distinct=True,
    )

    # R5 path (uncontested support): must stay SUPPORTED, never CONFIRMED.
    r5_decision = adjudicate(
        claim,
        [*red_rels, *ver_rels],
        unverified_indep,  # type: ignore[arg-type]
        {ent},
        (),
        verifier_cell_ids={"cell-ver"},
        blindness_receipt=bad_receipt,
    )
    assert r5_decision.verifier_independent is False
    assert r5_decision.state is ClaimState.SUPPORTED
    assert r5_decision.deciding_row is DecidingRow.SUPPORTED

    # R3 tie-break path (Blue contradicts guard, Judge says RED_CORRECT): must stay CONFLICTED / INSUFFICIENT_EVIDENCE.
    r3_decision = adjudicate(
        claim,
        [*red_rels, *ver_rels, blue_contra],
        unverified_indep,  # type: ignore[arg-type]
        {ent},
        (),
        verifier_cell_ids={"cell-ver"},
        judge_verdicts=(judge_red,),
        r3_tiebreak_enabled=True,
        blindness_receipt=bad_receipt,
    )
    assert r3_decision.verifier_independent is False
    assert r3_decision.state is ClaimState.INSUFFICIENT_EVIDENCE
    assert r3_decision.deciding_row is DecidingRow.UNRESOLVED_CONTRADICTION
    by_pred = {s.predicate: s for s in r3_decision.predicates}
    assert by_pred[guard].outcome is PredicateOutcome.CONFLICTED


def test_adjudicate_r3_tiebreak_rejects_verifier_relation_without_retrieval_receipt() -> None:
    ent = "asr:source_span:" + "b" * 64
    claim = normalize_claim(
        lane=Lane.LEAD,
        package_id="pkg-1",
        affected_entities=[ent],
        weakness_cwe="CWE-120",
        security_predicate="memory_corruption",
        preconditions=["attacker_controls_request_field"],
        statement="short",
        accepted_cwe_ids={"CWE-120"},
    ).claim
    req_preds = required_predicates_for(claim)
    guard = Predicate.MISSING_OR_INEFFECTIVE_GUARD

    red_rels = [_direct_relation(claim.claim_id, p, producing_cell_id="cell-red", entity_id=ent) for p in req_preds]
    ver_rels = [
        _direct_relation(
            claim.claim_id,
            p,
            producing_cell_id="cell-ver",
            receipt_sha=None if p is guard else RECEIPT_SHA,
            entity_id=ent,
        )
        for p in req_preds
    ]
    blue_contra = _direct_relation(
        claim.claim_id,
        guard,
        producing_cell_id="cell-blue",
        kind=RelationKind.CONTRADICTS,
        entity_id=ent,
    )
    judge_red = JudgeVerdict(
        verdict_id=make_id("judge_verdict", 1, {"claim_id": claim.claim_id, "cell_id": "cell-judge"}),
        claim_id=claim.claim_id,
        verdict=JudgeVerdictValue.RED_CORRECT,
        per_predicate=(JudgePredicateVerdict(guard, JudgeVerdictValue.RED_CORRECT, (ent,)),),
        reason="red cited exact span",
        cell_id="cell-judge",
        judge_model_distinct=True,
    )
    decision = adjudicate(
        claim,
        [*red_rels, *ver_rels, blue_contra],
        True,
        {ent},
        (),
        verifier_cell_ids={"cell-ver"},
        judge_verdicts=(judge_red,),
        r3_tiebreak_enabled=True,
    )
    assert decision.state is ClaimState.INSUFFICIENT_EVIDENCE
    assert decision.deciding_row is DecidingRow.UNRESOLVED_CONTRADICTION


@pytest.mark.parametrize(
    "damage",
    [
        "missing",
        "null",
        "empty-object",
        "contains-true",
        "contains-null",
        "attempt-bool",
        "stale-markers",
    ],
)
def test_batch_and_streaming_finalize_package_fail_closed_across_r5_and_r3_tiebreak(
    tmp_path: Path,
    damage: str,
) -> None:
    runs, ids, _source = _accepted_fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    claim = normalize_claim(
        lane=Lane.LEAD,
        package_id="package-1",
        affected_entities=[ids["span"]],
        weakness_cwe="CWE-89",
        security_predicate="sql_injection",
        preconditions=["attacker_controls_request_field"],
        statement="short",
        accepted_cwe_ids={"CWE-89"},
    ).claim
    predicates = tuple(sorted(required_predicates_for(claim), key=lambda item: item.value))
    contested = predicates[0]
    schemas = SchemaSet(REPO_ROOT / SCHEMA_DIRECTORY)

    import tomllib
    raw_settings = tomllib.loads((REPO_ROOT / "appsec-review.toml").read_text(encoding="utf-8"))["jobs"][
        "job_inference_security_review"
    ]["settings"]
    base_settings = parse_inference_review_settings(raw_settings)
    judge_cfg = base_settings.roles[Role.ADJUDICATION_JUDGE]
    tiebreak_settings = replace(
        base_settings,
        roles=MappingProxyType({
            **base_settings.roles,
            Role.ADJUDICATION_JUDGE: replace(judge_cfg, when="conflict", r3_tiebreak_enabled=True),
        }),
    )

    receipts_root = runs / RUN_ID / "cells"
    ctx = SimpleNamespace(
        run_root=runs / RUN_ID,
        receipts_root=receipts_root,
        attempt_id="attempt_0001",
        core=core,
        schemas=schemas,
        settings=tiebreak_settings,
        rule_predicates={ids["observation"]: predicates},
        resolves=lambda _eid: True,
        budget=SimpleNamespace(cell_launch_allowed=lambda: True, usage_exhausted=lambda: None),
    )

    def _make_cell(role: Role, task_name: str, out_schema: str) -> teams._Cell:
        return teams._Cell(
            spec(
                manifest_sha256=core.manifest_sha256,
                lane=Lane.LEAD,
                role=role,
                claim_id=claim.claim_id if role is not Role.RED_TEAM_ANALYST else None,
                task=task_name,
                task_input={"claim_id": claim.claim_id, "task": task_name},
                evidence_set=(ids["observation"],),
                output_schema=out_schema,
            ),
            capability(
                manifest_sha256=core.manifest_sha256,
                role=role,
                indexes=("observations",),
                tools=("find",),
                entities=(ids["observation"],),
            ),
            "verifier" if role is Role.INDEPENDENT_VERIFIER else "default",
        )

    red = _make_cell(Role.RED_TEAM_ANALYST, "lead_red_stack", "appsec-review/red-discovery-result/1")
    red.record = SimpleNamespace(
        cell_id=red.cell_id,
        role=Role.RED_TEAM_ANALYST,
        claim_id=None,
        status=CellStatus.SUCCEEDED,
        attempts=1,
        receipt_sha256="1" * 64,
        task="lead_red_stack",
    )

    blue = _make_cell(Role.BLUE_TEAM_REFUTER, "blue_control", "appsec-review/blue-result/1")
    blue_replies = [
        {"action": "retrieve", "requests": [{"tool": "find", "parameters": {"identity": ids["observation"]}}]},
        {
            "action": "final",
            "result": {
                "schema": "appsec-review/blue-result/1",
                "claim_id": claim.claim_id,
                "task": "blue_control",
                "disposition": "contradicts",
                "rationale": "short",
                "citations": {contested.value: [ids["observation"]]},
                "proposed_relations": [
                    {
                        "predicate": contested.value,
                        "kind": "contradicts",
                        "entity_id": ids["observation"],
                        "rationale": "guard",
                    }
                ],
                "evidence_requests": [],
            },
        },
    ]
    ctx.infer = lambda _req, *, timeout_seconds: ModelResult(
        {"schema": TURN_SCHEMA, **blue_replies.pop(0)}, input_tokens=50, output_tokens=10
    )
    blue_guard = teams._Guard(ctx, blue, None, capture=False)
    blue_out = reuse_or_run(
        blue.spec,
        infer=blue_guard.dispatch,
        core=core,
        capability=blue.capability,
        receipts_root=receipts_root,
        validate_final=teams._validator(SimpleNamespace(schemas=schemas), Role.BLUE_TEAM_REFUTER, claim_id=claim.claim_id, task="blue_control"),
        max_attempts=1,
    )
    assert blue_out.record.status is CellStatus.SUCCEEDED
    blue.record, blue.outcome = blue_out.record, blue_out

    def _run_verifier(previous: teams._Cell | None = None) -> teams._Cell:
        ver = (
            teams._Cell(previous.spec, previous.capability, "verifier")
            if previous is not None
            else _make_cell(Role.INDEPENDENT_VERIFIER, "blind_verifier", "appsec-review/verifier-result/1")
        )
        ver_replies = [
            {"action": "retrieve", "requests": [{"tool": "find", "parameters": {"identity": ids["observation"]}}]},
            {
                "action": "final",
                "result": {
                    "schema": "appsec-review/verifier-result/1",
                    "claim_id": claim.claim_id,
                    "citations": {p.value: [ids["observation"]] for p in predicates},
                    "proposed_relations": [
                        {
                            "predicate": p.value,
                            "kind": "supports",
                            "entity_id": ids["observation"],
                            "rationale": "obs",
                        }
                        for p in predicates
                    ],
                    "evidence_requests": [],
                    "rationale": "obs",
                    "proposed_disposition": "confirmed",
                },
            },
        ]

        def _ver_infer(_req, *, timeout_seconds):
            assert previous is None, "reused verifier must not dispatch a fresh model call"
            return ModelResult({"schema": TURN_SCHEMA, **ver_replies.pop(0)}, input_tokens=50, output_tokens=10)

        ctx.infer = _ver_infer
        guard = teams._Guard(ctx, ver, None, capture=True)
        out = reuse_or_run(
            ver.spec,
            infer=guard.dispatch,
            core=core,
            capability=ver.capability,
            receipts_root=receipts_root,
            validate_final=teams._validator(SimpleNamespace(schemas=schemas), Role.INDEPENDENT_VERIFIER, claim_id=claim.claim_id),
            max_attempts=1,
        )
        assert out.record.status is CellStatus.SUCCEEDED
        ver.record, ver.outcome = out.record, out
        return ver

    # 1) Fresh run writes a valid verifier-request-check/1 sidecar and confirms under R3 tie-break.
    fresh_ver = _run_verifier()
    red_rels, _ = teams._relations(
        ctx,
        red,
        claim.claim_id,
        [{"predicate": p.value, "kind": "supports", "entity_id": ids["observation"]} for p in predicates],
        {ids["observation"]},
        claim=claim,
    )
    judge_verdict = JudgeVerdict(
        verdict_id=make_id("judge_verdict", 1, {"claim_id": claim.claim_id, "cell_id": "cell-judge-1"}),
        claim_id=claim.claim_id,
        verdict=JudgeVerdictValue.RED_CORRECT,
        per_predicate=tuple(JudgePredicateVerdict(p, JudgeVerdictValue.RED_CORRECT, (ids["observation"],)) for p in predicates),
        reason="red verified",
        cell_id="cell-judge-1",
        judge_model_distinct=True,
    )

    group = {"claim": claim, "cells": [red], "narratives": []}
    work = teams.PackageWork(
        package_id="package-1",
        lane=Lane.LEAD,
        sha256="0" * 64,
        document={},
        rank=(0, "package-1"),
        basis="0" * 64,
        entities=(ids["span"], ids["observation"]),
        unit_key=None,
    )
    batch_fresh = teams.TeamResult("package-1", Lane.LEAD, None, launched=True)
    batch_fresh.claims.append(claim)
    batch_fresh.relations.extend(red_rels)
    batch_fresh.judge_verdicts.append(judge_verdict)
    teams._review(ctx, group, (blue,), fresh_ver, batch_fresh)
    fresh_decisions = teams._claim_adjudications(ctx, work, batch_fresh)
    assert fresh_decisions[0][2].state is ClaimState.CONFIRMED
    assert fresh_decisions[0][2].deciding_row is DecidingRow.CONFIRMED

    # 2) Corrupt/remove the persisted verifier-request-check/1 sidecar before cell reuse.
    sidecar = receipts_root / fresh_ver.cell_id / f"independence-attempt-{fresh_ver.record.attempts}.json"
    orig_doc = json.loads(sidecar.read_text(encoding="utf-8"))
    if damage == "missing":
        sidecar.unlink()
    elif damage == "null":
        sidecar.write_text("null", encoding="utf-8")
    elif damage == "empty-object":
        sidecar.write_text("{}", encoding="utf-8")
    elif damage == "contains-true":
        sidecar.write_text(json.dumps({**orig_doc, "contains_forbidden_marker": True}), encoding="utf-8")
    elif damage == "contains-null":
        sidecar.write_text(json.dumps({**orig_doc, "contains_forbidden_marker": None}), encoding="utf-8")
    elif damage == "attempt-bool":
        sidecar.write_text(json.dumps({**orig_doc, "attempt": True}), encoding="utf-8")
    elif damage == "stale-markers":
        sidecar.write_text(json.dumps({**orig_doc, "markers_sha256": "9" * 64}), encoding="utf-8")

    reused_ver = _run_verifier(previous=fresh_ver)
    assert reused_ver.outcome.reused is True and reused_ver.requests == []

    # 2a) Batch _review + _claim_adjudications with R3 tie-break enabled MUST fail closed.
    batch_reused = teams.TeamResult("package-1", Lane.LEAD, None, launched=True)
    batch_reused.claims.append(claim)
    batch_reused.relations.extend(red_rels)
    batch_reused.judge_verdicts.append(judge_verdict)
    teams._review(ctx, group, (blue,), reused_ver, batch_reused)
    reused_decisions = teams._claim_adjudications(ctx, work, batch_reused)
    assert reused_decisions[0][2].verifier_independent is False
    assert reused_decisions[0][2].state is ClaimState.INSUFFICIENT_EVIDENCE
    assert reused_decisions[0][2].deciding_row is DecidingRow.UNRESOLVED_CONTRADICTION
    assert any(g.reason == "verifier_request_check_unavailable" for g in batch_reused.gaps)
    assert batch_reused.independence[claim.claim_id][0]["audit"]["request_check"] is None

    # 2b) Streaming provisional check AND _finalize_streaming_package MUST also fail closed!
    others = [teams._actor(red), teams._actor(blue)]
    markers = [o.actor_id for o in others]
    marker_digest = sha256_hex(sorted(set(markers)))
    prov_bytes, prov_check = teams._provisional_verifier_evidence(ctx, reused_ver, marker_digest)
    assert prov_bytes is None and prov_check is None

    ver_rels, _ = teams._relations(
        ctx,
        reused_ver,
        claim.claim_id,
        [{"predicate": p.value, "kind": "supports", "entity_id": ids["observation"]} for p in predicates],
        {ids["observation"]},
        claim=claim,
    )
    blue_rels, _ = teams._relations(
        ctx,
        blue,
        claim.claim_id,
        [{"predicate": contested.value, "kind": "contradicts", "entity_id": ids["observation"]}],
        {ids["observation"]},
        claim=claim,
    )

    pkg_state = teams._new_streaming_package_state(ctx, 0, work, launch=True, not_launched_reason="")
    pkg_state.entered_team_body = True
    pkg_state.result.claims.append(claim)
    pkg_state.result.cells.extend([red.record, blue.record, reused_ver.record])
    pkg_state.result.capabilities.extend([
        {"cell_id": red.cell_id, "round": 0, "role": Role.RED_TEAM_ANALYST.value},
        {"cell_id": blue.cell_id, "round": 0, "role": Role.BLUE_TEAM_REFUTER.value},
        {"cell_id": reused_ver.cell_id, "round": 0, "role": Role.INDEPENDENT_VERIFIER.value},
        {"cell_id": "cell-judge-1", "round": 0, "role": Role.ADJUDICATION_JUDGE.value},
    ])
    pkg_state.result.relations.extend([*red_rels, *blue_rels, *ver_rels])
    pkg_state.result.judge_verdicts.append(judge_verdict)
    cs = teams._StreamingClaimState(
        claim=claim,
        persona="generalist",
        origin_red_cell=red,
        support=1,
        admitted=True,
    )
    cs.pass0_red_entries.append((0, red))
    cs.blue_runs.append((0, (blue,)))
    cs.verifier_runs.append((0, (blue,), reused_ver, ver_rels, False))
    pkg_state.claims_by_id[claim.claim_id] = cs

    teams._finalize_streaming_package(pkg_state, ())
    stream_indep_row = pkg_state.result.independence[claim.claim_id][0]
    assert stream_indep_row["independent"] is False
    assert stream_indep_row["audit"]["request_check"] is None
    assert any(g.reason == "verifier_request_check_unavailable" for g in pkg_state.result.gaps)
    # Round seed state must NOT contain any confirmed seed from unverified blindness!
    assert pkg_state.result.seeds == []
    stream_decisions = teams._claim_adjudications(ctx, work, pkg_state.result)
    assert stream_decisions[0][2].verifier_independent is False
    assert stream_decisions[0][2].state is ClaimState.INSUFFICIENT_EVIDENCE
    assert stream_decisions[0][2].deciding_row is DecidingRow.UNRESOLVED_CONTRADICTION


@pytest.mark.parametrize(
    "judge_damage",
    [
        "missing",
        "null",
        "list",
        "contains-null",
        "contains-zero",
        "attempt-bool",
        "empty-requests",
        "stale-markers",
    ],
)
def test_judge_request_blind_and_provisional_judge_blind_fail_closed_on_malformed_sidecar(
    tmp_path: Path,
    judge_damage: str,
) -> None:
    receipt_path = tmp_path / "cells" / "cell-judge-9" / "receipt-1.json"
    receipt_path.parent.mkdir(parents=True)
    receipt_path.write_text("{}", encoding="utf-8")
    markers = ("actor-red", "red_team_analyst")
    digest = sha256_hex(list(markers))
    sidecar = receipt_path.with_name("judge-request-check-1.json")

    valid = {
        "schema": "appsec-review/judge-request-check/1",
        "cell_id": "cell-judge-9",
        "attempt": 1,
        "markers_sha256": digest,
        "request_sha256s": ["a" * 64],
        "contains_forbidden_marker": False,
        "leaked": [],
    }
    sidecar.write_text(json.dumps(valid), encoding="utf-8")

    j_cell = SimpleNamespace(
        cell_id="cell-judge-9",
        requests=[],
        record=SimpleNamespace(attempts=1, status=CellStatus.SUCCEEDED),
        outcome=SimpleNamespace(receipt_paths=(receipt_path,)),
    )
    plan = teams._JudgePlan(
        group={"claim": SimpleNamespace(claim_id=CLAIM_ID), "cells": []},
        cell=j_cell,  # type: ignore[arg-type]
        assignment={"A": "red", "B": "blue"},
        blues=(),
        markers=markers,
        index=0,
    )
    assert teams._provisional_judge_blind(plan) is True
    assert teams._judge_request_blind(plan) == (True, "")

    if judge_damage == "missing":
        sidecar.unlink()
    elif judge_damage == "null":
        sidecar.write_text("null", encoding="utf-8")
    elif judge_damage == "list":
        sidecar.write_text('["not-a-dict"]', encoding="utf-8")
    elif judge_damage == "contains-null":
        sidecar.write_text(json.dumps({**valid, "contains_forbidden_marker": None}), encoding="utf-8")
    elif judge_damage == "contains-zero":
        sidecar.write_text(json.dumps({**valid, "contains_forbidden_marker": 0}), encoding="utf-8")
    elif judge_damage == "attempt-bool":
        sidecar.write_text(json.dumps({**valid, "attempt": True}), encoding="utf-8")
    elif judge_damage == "empty-requests":
        sidecar.write_text(json.dumps({**valid, "request_sha256s": []}), encoding="utf-8")
    elif judge_damage == "stale-markers":
        sidecar.write_text(json.dumps({**valid, "markers_sha256": "b" * 64}), encoding="utf-8")

    assert teams._provisional_judge_blind(plan) is False
    assert teams._judge_request_blind(plan) == (False, "judge_request_unverified")
