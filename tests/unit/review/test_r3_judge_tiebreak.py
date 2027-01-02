from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config.inference_review import (
    AdjudicationJudgeSettings,
    JudgeSettings,
    parse_inference_review_settings,
    semantic_settings_sha256,
    semantic_settings_view,
)
from appsec_review.jobs.job_inference_security_review import stages
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_inference_security_review.teams import TeamResult, _plan_judges, _round_state
from appsec_review.review.adjudication import (
    POLICY_SHA256,
    R3_TIEBREAK_RULE_VERSION,
    WARRANT_POLICY_SHA256,
    DecidingRow,
    PredicateOutcome,
    adjudicate,
    classify_blue_claim,
    policy_sha256,
    summarize_blue_adjudication,
)
from appsec_review.review.decision_audit import contracts as audit_contracts
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.judge import PROVENANCE as JUDGE_PROVENANCE, selected
from appsec_review.review.ledger import LedgerWriter, project
from appsec_review.review.models import (
    Admissibility,
    CellRecord,
    CellStatus,
    Claim,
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
from appsec_review.review.obligations import ALWAYS_REQUIRED
from appsec_review.review.scoring.factors import factor_input
from appsec_review.review.team_contracts import BlueClaimClassification
from tests.config_support import toml_document

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = SchemaSet(REPO_ROOT / SCHEMA_DIRECTORY)
EXPECTED_PRE_520A924_SEMANTIC_SHA256 = "62a28bfefc56345ffd629c38589845b5b9e3fab3190843f28a6750901a653742"
EXPECTED_CHECKED_IN_SEMANTIC_SHA256 = "4b361ce924ba8eea458bf6a0c26e34c1aa42bb038bd3735e29a0cb930f20974d"


def _raw_inference_settings() -> dict:
    doc = toml_document(REPO_ROOT / "appsec-review.toml")
    return copy.deepcopy(doc["jobs"]["job_inference_security_review"]["settings"])


def _entity(name: str) -> str:
    return f"asr:source_span:{sha256_hex(name)}"


def _cell_id(name: str) -> str:
    return make_id("cell", 1, {"name": name})


def _make_claim(key: str, *, cwe: str | None = "CWE-120") -> Claim:
    entities = (_entity(key),)
    preconditions = ("attacker_controls_request_field",)
    claim_id = make_id(
        "claim",
        1,
        {"entities": entities, "cwe": cwe, "security_predicate": "memory_corruption", "preconditions": preconditions},
    )
    return Claim(
        claim_id=claim_id,
        lane=Lane.LEAD,
        package_id="pkg-lead-1",
        affected_entities=entities,
        weakness_cwe=cwe,
        security_predicate="memory_corruption",
        preconditions=preconditions,
        statement=f"unchecked copy in {key}",
        origin_cell_ids=(_cell_id(f"red-{key}"),),
    )


def _make_relation(
    claim: Claim,
    tag: str,
    *,
    predicate: Predicate,
    kind: RelationKind = RelationKind.SUPPORTS,
    producing_cell_id: str,
    provenance: str | None = None,
) -> EvidenceRelation:
    return EvidenceRelation(
        relation_id=make_id(
            "evidence_relation",
            1,
            {"claim": claim.claim_id, "p": predicate.value, "k": kind.value, "cell": producing_cell_id, "tag": tag},
        ),
        claim_id=claim.claim_id,
        predicate=predicate,
        kind=kind,
        entity_id=claim.affected_entities[0],
        entity_kind="source_span",
        admissibility=Admissibility.DIRECT,
        shard_id="analysis/default",
        content_sha256=sha256_hex(f"content:{tag}:{predicate.value}"),
        locator="src/handler.c:10-14",
        complete=True,
        producing_cell_id=producing_cell_id,
        retrieval_receipt_sha256=sha256_hex(f"receipt:{producing_cell_id}"),
        provenance=provenance,
    )


def _make_cell(
    cell_id: str,
    *,
    role: Role,
    claim_id: str | None,
    status: CellStatus = CellStatus.SUCCEEDED,
    side_map: tuple[tuple[str, str], ...] | None = None,
) -> CellRecord:
    task = {
        Role.RED_TEAM_ANALYST: "lead_red_stack",
        Role.BLUE_TEAM_REFUTER: "blue_control",
        Role.INDEPENDENT_VERIFIER: "verify_claim",
        Role.ADJUDICATION_JUDGE: "adjudicate_claim",
    }[role]
    return CellRecord(
        cell_id=cell_id,
        lane=Lane.LEAD,
        package_id="pkg-lead-1",
        role=role,
        persona="generalist" if role is Role.ADJUDICATION_JUDGE else "memory_safety_native",
        stack_profile="cpp_rpc_service",
        task=task,
        claim_id=claim_id,
        status=status,
        attempts=1,
        gap_ids=(),
        receipt_sha256=sha256_hex(f"receipt:{cell_id}"),
        side_map=side_map,
    )


def _make_judge_verdict(
    claim: Claim,
    cell_id: str,
    verdict: JudgeVerdictValue,
    per_predicate: dict[Predicate, JudgeVerdictValue] | None = None,
) -> JudgeVerdict:
    entries = tuple(
        JudgePredicateVerdict(pred, val, (claim.affected_entities[0],))
        for pred, val in sorted((per_predicate or {}).items(), key=lambda pair: pair[0].value)
    )
    return JudgeVerdict(
        verdict_id=make_id("judge_verdict", 1, {"claim_id": claim.claim_id, "cell_id": cell_id}),
        claim_id=claim.claim_id,
        verdict=verdict,
        per_predicate=entries,
        reason="cited source span settles the contested predicate",
        cell_id=cell_id,
        judge_model_distinct=True,
    )


def _audit_relation_refs(
    claim: Claim,
    relations: list[EvidenceRelation],
    cell_roles: dict[str, Role],
    counted_ids: set[str],
) -> tuple[audit_contracts.RelationRef, ...]:
    refs = []
    for rel in relations:
        role = Role.ADJUDICATION_JUDGE if rel.provenance == JUDGE_PROVENANCE else cell_roles[rel.producing_cell_id]
        counted = rel.relation_id in counted_ids
        noncounted = (
            None
            if counted
            else (
                audit_contracts.NoncountedReason.JUDGE_NONDECIDING
                if role is Role.ADJUDICATION_JUDGE
                else audit_contracts.NoncountedReason.NOT_EVALUATED
            )
        )
        source = audit_contracts.SourceRef(
            "run-1",
            "projection.json",
            "a" * 64,
            audit_contracts.Link(rel.relation_id, None),
            (audit_contracts.EvidenceUse.CITED,),
        )
        refs.append(
            audit_contracts.RelationRef(
                rel.relation_id,
                claim.claim_id,
                rel.predicate,
                rel.kind,
                rel.producing_cell_id,
                role,
                rel.admissibility,
                counted,
                noncounted,
                source,
            )
        )
    return tuple(refs)


def test_default_policy_and_semantic_hashes_unchanged_and_conflict_stays_r3() -> None:
    assert R3_TIEBREAK_RULE_VERSION == "r3-verifier-judge-tiebreak/1"
    assert policy_sha256() == POLICY_SHA256
    assert policy_sha256(warrant_policy_enabled=True) == WARRANT_POLICY_SHA256
    tiebreak_hash = policy_sha256(r3_tiebreak_enabled=True)
    both_hash = policy_sha256(warrant_policy_enabled=True, r3_tiebreak_enabled=True)
    assert len({POLICY_SHA256, WARRANT_POLICY_SHA256, tiebreak_hash, both_hash}) == 4

    raw = _raw_inference_settings()
    default_settings = parse_inference_review_settings(raw)
    assert isinstance(default_settings.judge, JudgeSettings)
    assert AdjudicationJudgeSettings is JudgeSettings
    assert default_settings.judge.r3_tiebreak_enabled is False
    assert default_settings.r3_tiebreak_enabled is False
    view = semantic_settings_view(default_settings)
    assert "r3_tiebreak_enabled" not in view["settings"]["roles"]["adjudication_judge"]
    assert semantic_settings_sha256(default_settings) == EXPECTED_CHECKED_IN_SEMANTIC_SHA256
    pre_520_raw = copy.deepcopy(raw)
    # The first check with its second opinion and third look, the rating and the reachability questions are newer than that hash; triage.max_leads was still set.
    del pre_520_raw["first_check"], pre_520_raw["models"]["first_check"], pre_520_raw["models"]["third_look"]
    del pre_520_raw["models"]["second_opinion"]
    del pre_520_raw["pre_vetting"], pre_520_raw["reach_judgments"]
    pre_520_raw["triage"]["max_leads"] = 5000
    pre_520_raw["routing"]["persona_rule"] = "persona-routing/1"
    pre_520_raw["poc_candidates"] = {"accept_partly": False, "risk_ratings": ["medium", "high", "critical"]}
    pre_520_view = semantic_settings_view(parse_inference_review_settings(pre_520_raw))
    # A hunt package then had a fixed number of leads, and a lead view no called functions.
    for name in ("max_view_setup_bytes", "max_view_setup_lines"):
        pre_520_view["settings"]["packages"].pop(name, None)
    pre_520_view["settings"]["packages"]["hunt_menu_partition_size"] = 25
    encoded = json.dumps(pre_520_view, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    assert hashlib.sha256(encoded).hexdigest() == EXPECTED_PRE_520A924_SEMANTIC_SHA256

    claim = _make_claim("default-off")
    red_id, blue_id, ver_id, judge_id = (_cell_id(f"default-{n}") for n in ("red", "blue", "ver", "judge"))
    guard = Predicate.MISSING_OR_INEFFECTIVE_GUARD
    relations = [
        *[_make_relation(claim, "red", predicate=p, producing_cell_id=red_id) for p in ALWAYS_REQUIRED],
        *[_make_relation(claim, "ver", predicate=p, producing_cell_id=ver_id) for p in ALWAYS_REQUIRED],
        _make_relation(claim, "blue", predicate=guard, kind=RelationKind.CONTRADICTS, producing_cell_id=blue_id),
    ]
    verdict = _make_judge_verdict(claim, judge_id, JudgeVerdictValue.RED_CORRECT, {guard: JudgeVerdictValue.RED_CORRECT})
    decision = adjudicate(
        claim,
        relations,
        True,
        claim.affected_entities,
        (),
        verifier_cell_ids={ver_id},
        judge_verdicts=(verdict,),
        r3_tiebreak_enabled=False,
    )
    assert decision.policy_sha256 == POLICY_SHA256
    assert decision.state is ClaimState.INSUFFICIENT_EVIDENCE
    assert decision.deciding_row is DecidingRow.UNRESOLVED_CONTRADICTION
    by_pred = {s.predicate: s for s in decision.predicates}
    assert by_pred[guard].outcome is PredicateOutcome.CONFLICTED
    assert by_pred[guard].supporting and by_pred[guard].contradicting
    assert [(g.gap_class, g.predicate, g.reason) for g in decision.gaps] == [
        (GapClass.EVIDENCE_GAP, guard, "unresolved_contradiction")
    ]
    blue_summary = classify_blue_claim(
        claim_id=claim.claim_id,
        final_state=decision.state,
        deciding_row=decision.deciding_row,
        blue_cells=(_make_cell(blue_id, role=Role.BLUE_TEAM_REFUTER, claim_id=claim.claim_id),),
        relations=relations,
    )
    assert blue_summary.classification is BlueClaimClassification.UNRESOLVED_CHALLENGE


@pytest.mark.parametrize(
    "overall, per_pred",
    [
        (JudgeVerdictValue.RED_CORRECT, None),
        (JudgeVerdictValue.RED_CORRECT, {Predicate.MISSING_OR_INEFFECTIVE_GUARD: JudgeVerdictValue.RED_CORRECT}),
        (JudgeVerdictValue.PARTLY, {Predicate.MISSING_OR_INEFFECTIVE_GUARD: JudgeVerdictValue.RED_CORRECT}),
    ],
    ids=["overall-red", "explicit-red", "partly-explicit-red"],
)
def test_tiebreak_to_satisfied_confirms_and_records_overridden_challenge(overall, per_pred) -> None:
    claim = _make_claim(f"red-wins-{overall.value}")
    red_id, blue_id, ver_id, judge_id = (_cell_id(f"rw-{n}") for n in ("red", "blue", "ver", "judge"))
    guard = Predicate.MISSING_OR_INEFFECTIVE_GUARD
    blue_contra = _make_relation(
        claim, "blue", predicate=guard, kind=RelationKind.CONTRADICTS, producing_cell_id=blue_id
    )
    relations = [
        *[_make_relation(claim, "red", predicate=p, producing_cell_id=red_id) for p in ALWAYS_REQUIRED],
        *[_make_relation(claim, "ver", predicate=p, producing_cell_id=ver_id) for p in ALWAYS_REQUIRED],
        blue_contra,
    ]
    verdict = _make_judge_verdict(claim, judge_id, overall, per_pred)
    decision = adjudicate(
        claim,
        relations,
        True,
        claim.affected_entities,
        (),
        verifier_cell_ids={ver_id},
        judge_verdicts=(verdict,),
        r3_tiebreak_enabled=True,
    )
    assert decision.state is ClaimState.CONFIRMED
    assert decision.deciding_row is DecidingRow.CONFIRMED
    assert decision.policy_sha256 == policy_sha256(r3_tiebreak_enabled=True)
    assert decision.gaps == ()

    by_pred = {s.predicate: s for s in decision.predicates}
    assert by_pred[guard].outcome is PredicateOutcome.SATISFIED
    assert by_pred[guard].contradicting == ()
    assert len(by_pred[guard].supporting) == 2
    assert blue_contra.relation_id not in decision.counted_relation_ids

    blue_summary = classify_blue_claim(
        claim_id=claim.claim_id,
        final_state=decision.state,
        deciding_row=decision.deciding_row,
        origin_lanes=(Lane.LEAD,),
        proposal_packages=("pkg-lead-1",),
        blue_cells=(_make_cell(blue_id, role=Role.BLUE_TEAM_REFUTER, claim_id=claim.claim_id),),
        relations=relations,
    )
    assert blue_summary.classification is BlueClaimClassification.OVERRIDDEN_CHALLENGE
    assert blue_summary.direct_challenge is True
    assert blue_summary.retained is True
    assert blue_summary.decisive_refutation is False
    assert blue_summary.unresolved_challenge is False

    cell_roles = {
        red_id: Role.RED_TEAM_ANALYST,
        blue_id: Role.BLUE_TEAM_REFUTER,
        ver_id: Role.INDEPENDENT_VERIFIER,
    }
    refs = _audit_relation_refs(claim, relations, cell_roles, set(decision.counted_relation_ids))
    assert audit_contracts.deciding_roles(decision.deciding_row, ALWAYS_REQUIRED, refs) == (
        Role.INDEPENDENT_VERIFIER,
        Role.RED_TEAM_ANALYST,
    )
    fi = factor_input(
        claim_id=claim.claim_id,
        adjudication_id=decision.adjudication_id,
        claim_state=decision.state,
        weakness_cwe=claim.weakness_cwe,
        affected_entities=claim.affected_entities,
        predicates=stages.adjudication_json(decision)["predicates"],
        relations=relations,
    )
    assert {r.relation_id for r in fi.supporting} == set(decision.counted_relation_ids)


@pytest.mark.parametrize(
    "contested, expected_state, overall, per_pred",
    [
        (Predicate.MISSING_OR_INEFFECTIVE_GUARD, ClaimState.CONTRADICTED, JudgeVerdictValue.BLUE_CORRECT, None),
        (
            Predicate.SOURCE_TO_SINK_REACHABILITY,
            ClaimState.NOT_REACHABLE,
            JudgeVerdictValue.PARTLY,
            {Predicate.SOURCE_TO_SINK_REACHABILITY: JudgeVerdictValue.BLUE_CORRECT},
        ),
    ],
    ids=["guard-contradicted", "reachability-not-reachable"],
)
def test_tiebreak_to_contradicted_refutes_and_records_decisive_refutation(
    contested: Predicate,
    expected_state: ClaimState,
    overall: JudgeVerdictValue,
    per_pred: dict[Predicate, JudgeVerdictValue] | None,
) -> None:
    claim = _make_claim(f"blue-wins-{contested.value}")
    red_id, blue_id, ver_id, judge_id = (_cell_id(f"bw-{n}") for n in ("red", "blue", "ver", "judge"))
    red_contested = _make_relation(claim, "red", predicate=contested, producing_cell_id=red_id)
    other_preds = [p for p in ALWAYS_REQUIRED if p is not contested]
    relations = [
        red_contested,
        *[_make_relation(claim, "red", predicate=p, producing_cell_id=red_id) for p in other_preds],
        *[_make_relation(claim, "ver", predicate=p, producing_cell_id=ver_id) for p in other_preds],
        _make_relation(claim, "blue", predicate=contested, kind=RelationKind.CONTRADICTS, producing_cell_id=blue_id),
        _make_relation(claim, "ver", predicate=contested, kind=RelationKind.CONTRADICTS, producing_cell_id=ver_id),
    ]
    verdict = _make_judge_verdict(claim, judge_id, overall, per_pred)
    decision = adjudicate(
        claim,
        relations,
        False,
        claim.affected_entities,
        (),
        verifier_cell_ids={ver_id},
        judge_verdicts=(verdict,),
        r3_tiebreak_enabled=True,
    )
    assert decision.state is expected_state
    assert decision.deciding_row is DecidingRow.DIRECT_CONTRADICTION
    assert decision.gaps == ()

    by_pred = {s.predicate: s for s in decision.predicates}
    assert by_pred[contested].outcome is PredicateOutcome.CONTRADICTED
    assert by_pred[contested].supporting == ()
    assert len(by_pred[contested].contradicting) == 2
    assert red_contested.relation_id not in decision.counted_relation_ids

    blue_summary = classify_blue_claim(
        claim_id=claim.claim_id,
        final_state=decision.state,
        deciding_row=decision.deciding_row,
        blue_cells=(_make_cell(blue_id, role=Role.BLUE_TEAM_REFUTER, claim_id=claim.claim_id),),
        relations=relations,
    )
    assert blue_summary.classification is BlueClaimClassification.DECISIVE_REFUTATION
    assert blue_summary.decisive_refutation is True
    assert blue_summary.retained is False
    assert blue_summary.unresolved_challenge is False

    cell_roles = {
        red_id: Role.RED_TEAM_ANALYST,
        blue_id: Role.BLUE_TEAM_REFUTER,
        ver_id: Role.INDEPENDENT_VERIFIER,
    }
    refs = _audit_relation_refs(claim, relations, cell_roles, set(decision.counted_relation_ids))
    assert audit_contracts.deciding_roles(decision.deciding_row, ALWAYS_REQUIRED, refs) == (
        Role.BLUE_TEAM_REFUTER,
        Role.INDEPENDENT_VERIFIER,
    )


@pytest.mark.parametrize(
    "case",
    [
        "verifier_not_independent",
        "verifier_lacks_support_on_contested",
        "verifier_also_contradicted",
        "no_verifier_cells",
        "judge_unresolved",
        "judge_neither",
        "judge_blue_against_verifier_support",
        "judge_red_overall_but_unresolved_on_predicate",
        "judge_partly_without_contested_predicate",
        "multiple_judges_disagree",
        "no_judge_verdicts",
        "only_judge_provenance_support",
    ],
)
def test_tiebreak_fails_closed_when_any_precondition_is_missing(case: str) -> None:
    claim = _make_claim(f"fail-closed-{case}")
    red_id, blue_id, ver_id, judge_id = (_cell_id(f"fc-{n}") for n in ("red", "blue", "ver", "judge"))
    guard = Predicate.MISSING_OR_INEFFECTIVE_GUARD
    other_preds = [p for p in ALWAYS_REQUIRED if p is not guard]

    relations = [
        *[_make_relation(claim, "red", predicate=p, producing_cell_id=red_id) for p in ALWAYS_REQUIRED],
        *[_make_relation(claim, "ver", predicate=p, producing_cell_id=ver_id) for p in other_preds],
        _make_relation(claim, "blue", predicate=guard, kind=RelationKind.CONTRADICTS, producing_cell_id=blue_id),
    ]
    independent = True
    verifier_cells = {ver_id}
    verdicts: tuple[JudgeVerdict, ...] = (
        _make_judge_verdict(claim, judge_id, JudgeVerdictValue.RED_CORRECT, {guard: JudgeVerdictValue.RED_CORRECT}),
    )

    if case == "verifier_not_independent":
        relations.append(_make_relation(claim, "ver", predicate=guard, producing_cell_id=ver_id))
        independent = False
    elif case == "verifier_lacks_support_on_contested":
        pass
    elif case == "verifier_also_contradicted":
        relations.append(_make_relation(claim, "ver-s", predicate=guard, producing_cell_id=ver_id))
        relations.append(
            _make_relation(claim, "ver-c", predicate=guard, kind=RelationKind.CONTRADICTS, producing_cell_id=ver_id)
        )
    elif case == "no_verifier_cells":
        relations.append(_make_relation(claim, "ver", predicate=guard, producing_cell_id=ver_id))
        verifier_cells = set()
    elif case == "judge_unresolved":
        relations.append(_make_relation(claim, "ver", predicate=guard, producing_cell_id=ver_id))
        verdicts = (_make_judge_verdict(claim, judge_id, JudgeVerdictValue.UNRESOLVED),)
    elif case == "judge_neither":
        relations.append(_make_relation(claim, "ver", predicate=guard, producing_cell_id=ver_id))
        verdicts = (_make_judge_verdict(claim, judge_id, JudgeVerdictValue.NEITHER),)
    elif case == "judge_blue_against_verifier_support":
        relations.append(_make_relation(claim, "ver", predicate=guard, producing_cell_id=ver_id))
        verdicts = (_make_judge_verdict(claim, judge_id, JudgeVerdictValue.BLUE_CORRECT),)
    elif case == "judge_red_overall_but_unresolved_on_predicate":
        relations.append(_make_relation(claim, "ver", predicate=guard, producing_cell_id=ver_id))
        verdicts = (
            _make_judge_verdict(
                claim,
                judge_id,
                JudgeVerdictValue.RED_CORRECT,
                {
                    Predicate.AFFECTED_CONSTRUCT: JudgeVerdictValue.RED_CORRECT,
                    guard: JudgeVerdictValue.UNRESOLVED,
                },
            ),
        )
    elif case == "judge_partly_without_contested_predicate":
        relations.append(_make_relation(claim, "ver", predicate=guard, producing_cell_id=ver_id))
        verdicts = (
            _make_judge_verdict(
                claim,
                judge_id,
                JudgeVerdictValue.PARTLY,
                {Predicate.AFFECTED_CONSTRUCT: JudgeVerdictValue.RED_CORRECT},
            ),
        )
    elif case == "multiple_judges_disagree":
        relations.append(_make_relation(claim, "ver", predicate=guard, producing_cell_id=ver_id))
        judge_2 = _cell_id("fc-judge-2")
        verdicts = (
            _make_judge_verdict(claim, judge_id, JudgeVerdictValue.RED_CORRECT),
            _make_judge_verdict(claim, judge_2, JudgeVerdictValue.UNRESOLVED),
        )
    elif case == "no_judge_verdicts":
        relations.append(_make_relation(claim, "ver", predicate=guard, producing_cell_id=ver_id))
        verdicts = ()
    elif case == "only_judge_provenance_support":
        relations.append(
            _make_relation(
                claim,
                "judge-cite",
                predicate=guard,
                producing_cell_id=ver_id,
                provenance=JUDGE_PROVENANCE,
            )
        )

    decision = adjudicate(
        claim,
        relations,
        independent,
        claim.affected_entities,
        (),
        verifier_cell_ids=verifier_cells,
        judge_verdicts=verdicts,
        r3_tiebreak_enabled=True,
    )
    assert decision.state is ClaimState.INSUFFICIENT_EVIDENCE
    assert decision.deciding_row is DecidingRow.UNRESOLVED_CONTRADICTION
    by_pred = {s.predicate: s for s in decision.predicates}
    assert by_pred[guard].outcome is PredicateOutcome.CONFLICTED
    assert by_pred[guard].supporting and by_pred[guard].contradicting


@pytest.mark.parametrize(
    "red_affirmed, blue_dispositions, expected",
    [
        (False, ["contradicts"], False),
        (True, [], False),
        (True, [None, None], False),
        (True, ["unresolved", None], False),
        (True, ["supports", "supports"], False),
        (True, ["supports", "unresolved", None], False),
        (True, ["contradicts", None], True),
        (True, ["qualifies", "supports"], True),
        (True, ["supports", "contradicts"], True),
    ],
)
def test_conflict_selection_and_config_parsing(
    red_affirmed: bool,
    blue_dispositions: list[str | None],
    expected: bool,
) -> None:
    assert selected("conflict", red_affirmed=red_affirmed, blue_dispositions=blue_dispositions) is expected


def test_config_parses_conflict_when_and_r3_tiebreak_and_team_helpers() -> None:
    raw = _raw_inference_settings()
    raw["roles"]["adjudication_judge"]["when"] = "conflict"
    raw["roles"]["adjudication_judge"]["r3_tiebreak_enabled"] = True
    parsed = parse_inference_review_settings(raw)
    assert parsed.judge is not None
    assert parsed.judge.when == "conflict"
    assert parsed.judge.r3_tiebreak_enabled is True
    assert parsed.r3_tiebreak_enabled is True
    view = semantic_settings_view(parsed)
    assert view["settings"]["roles"]["adjudication_judge"]["when"] == "conflict"
    assert view["settings"]["roles"]["adjudication_judge"]["r3_tiebreak_enabled"] is True
    assert semantic_settings_sha256(parsed) != EXPECTED_CHECKED_IN_SEMANTIC_SHA256

    bad_when = _raw_inference_settings()
    bad_when["roles"]["adjudication_judge"]["when"] = "maybe"
    with pytest.raises(ValueError, match="when must be one of"):
        parse_inference_review_settings(bad_when)

    bad_flag = _raw_inference_settings()
    bad_flag["roles"]["adjudication_judge"]["r3_tiebreak_enabled"] = "yes"
    with pytest.raises(ValueError, match="Boolean"):
        parse_inference_review_settings(bad_flag)

    claim = _make_claim("team-round")
    red_id, blue_id, ver_id, judge_id = (_cell_id(f"tr-{n}") for n in ("red", "blue", "ver", "judge"))
    guard = Predicate.MISSING_OR_INEFFECTIVE_GUARD
    relations = [
        *[_make_relation(claim, "red", predicate=p, producing_cell_id=red_id) for p in ALWAYS_REQUIRED],
        *[_make_relation(claim, "ver", predicate=p, producing_cell_id=ver_id) for p in ALWAYS_REQUIRED],
        _make_relation(claim, "blue", predicate=guard, kind=RelationKind.CONTRADICTS, producing_cell_id=blue_id),
    ]
    team = TeamResult(package_id="pkg-lead-1", lane=Lane.LEAD, unit_key=None, launched=True)
    team.claims.append(claim)
    team.relations.extend(relations)
    team.cells.extend(
        [
            _make_cell(red_id, role=Role.RED_TEAM_ANALYST, claim_id=None),
            _make_cell(blue_id, role=Role.BLUE_TEAM_REFUTER, claim_id=claim.claim_id),
            _make_cell(ver_id, role=Role.INDEPENDENT_VERIFIER, claim_id=claim.claim_id),
            _make_cell(
                judge_id, role=Role.ADJUDICATION_JUDGE, claim_id=claim.claim_id, side_map=(("A", "red"), ("B", "blue"))
            ),
        ]
    )
    team.independence[claim.claim_id] = [{"verifier_cell_id": ver_id, "independent": True, "status": "succeeded"}]
    team.judge_verdicts.append(_make_judge_verdict(claim, judge_id, JudgeVerdictValue.RED_CORRECT))

    ctx_on = SimpleNamespace(settings=parsed, resolves=lambda _eid: True)
    work = SimpleNamespace(
        entities=frozenset(claim.affected_entities), round_index=0, document={}, package_id="pkg-lead-1"
    )
    known_on, _ = _round_state(ctx_on, work, team)
    assert [item["state"] for item in known_on] == [ClaimState.CONFIRMED.value]

    ctx_off = SimpleNamespace(
        settings=parse_inference_review_settings(_raw_inference_settings()), resolves=lambda _eid: True
    )
    known_off, _ = _round_state(ctx_off, work, team)
    assert known_off == []

    group = {
        "claim": claim,
        "cells": [],
        "items": [
            (
                None,
                {"statement": "s", "evidence_ids": ["e1"]},
                {
                    "evidence_refs": [
                        {"local_id": "e1", "predicate": "affected_construct", "entity_id": claim.affected_entities[0]}
                    ]
                },
                set(),
            )
        ],
    }
    blue_unresolved = SimpleNamespace(
        record=SimpleNamespace(status=CellStatus.SUCCEEDED),
        outcome=SimpleNamespace(result={"disposition": "unresolved", "rationale": "open", "proposed_relations": []}),
    )
    plan_ctx = SimpleNamespace(settings=parsed, profile=lambda role: parsed.profile_for(role))
    plan_result = TeamResult(package_id="pkg-lead-1", lane=Lane.LEAD, unit_key=None, launched=True)
    plans = _plan_judges(plan_ctx, work, {}, [(group, (blue_unresolved,), None)], plan_result)
    assert plans == []
    assert plan_result.judging[claim.claim_id] == {"selected": False, "reason": "no_conflict"}


def test_stages_apply_policy_end_to_end_and_schema_validation(tmp_path: Path) -> None:
    settings = parse_inference_review_settings(_raw_inference_settings())
    c_red = _make_claim("e2e-red-wins")
    c_blue = _make_claim("e2e-blue-wins")
    c_open = _make_claim("e2e-unresolved")

    shard = tmp_path / "lead.jsonl"
    writer = LedgerWriter(shard, "lead_review.teams")
    independence: dict[str, list[dict]] = {}
    proposals: dict[str, list[str]] = {}
    pkg_entities: list[str] = []

    for tag, claim, ver_supports_contested, judge_outcome in (
        ("r", c_red, True, JudgeVerdictValue.RED_CORRECT),
        ("b", c_blue, False, JudgeVerdictValue.BLUE_CORRECT),
        ("u", c_open, True, JudgeVerdictValue.UNRESOLVED),
    ):
        proposals[claim.claim_id] = ["pkg-lead-1"]
        pkg_entities.extend(claim.affected_entities)
        red_id = claim.origin_cell_ids[0]
        blue_id = _cell_id(f"e2e-blue-{tag}")
        ver_id = _cell_id(f"e2e-ver-{tag}")
        judge_id = _cell_id(f"e2e-judge-{tag}")
        contested = Predicate.SOURCE_TO_SINK_REACHABILITY if tag == "b" else Predicate.MISSING_OR_INEFFECTIVE_GUARD

        writer.propose_claim(claim)
        for p in ALWAYS_REQUIRED:
            writer.add_relation(_make_relation(claim, f"red-{tag}", predicate=p, producing_cell_id=red_id))
            if p is not contested or ver_supports_contested:
                writer.add_relation(_make_relation(claim, f"ver-{tag}", predicate=p, producing_cell_id=ver_id))
            else:
                writer.add_relation(
                    _make_relation(
                        claim, f"ver-contra-{tag}", predicate=p, kind=RelationKind.CONTRADICTS, producing_cell_id=ver_id
                    )
                )
        writer.add_relation(
            _make_relation(
                claim, f"blue-{tag}", predicate=contested, kind=RelationKind.CONTRADICTS, producing_cell_id=blue_id
            )
        )
        writer.judge_verdict(_make_judge_verdict(claim, judge_id, judge_outcome))
        writer.cell_terminal(_make_cell(red_id, role=Role.RED_TEAM_ANALYST, claim_id=None))
        writer.cell_terminal(_make_cell(blue_id, role=Role.BLUE_TEAM_REFUTER, claim_id=claim.claim_id))
        writer.cell_terminal(_make_cell(ver_id, role=Role.INDEPENDENT_VERIFIER, claim_id=claim.claim_id))
        writer.cell_terminal(
            _make_cell(
                judge_id, role=Role.ADJUDICATION_JUDGE, claim_id=claim.claim_id, side_map=(("A", "red"), ("B", "blue"))
            )
        )
        independence[claim.claim_id] = [
            {
                "verifier_cell_id": ver_id,
                "independent": ver_supports_contested,
                "provider_distinct": True,
                "verifier_model_distinct": True,
                "review_id": make_id("review", 1, {"cell_id": ver_id, "claim_id": claim.claim_id}),
                "gap_ids": [],
                "status": "succeeded",
            }
        ]
    writer.seal()

    lane_doc = {"proposals": proposals, "independence": independence, "verifier_gaps": {}}
    merged = stages.merge_claims([lane_doc], [shard], {"pkg-lead-1": sorted(set(pkg_entities))}, [])
    pre_proj = project(stages.merge_verified([shard]).events)

    off_shard = tmp_path / "adj-off.jsonl"
    off_doc = stages.apply_policy(merged, pre_proj, off_shard, "adjudicate.apply_policy", r3_tiebreak_enabled=False)
    assert off_doc["policy_sha256"] == POLICY_SHA256
    assert off_doc["states"] == {"insufficient_evidence": 3}

    on_shard = tmp_path / "adj-on.jsonl"
    on_doc = stages.apply_policy(merged, pre_proj, on_shard, "adjudicate.apply_policy", r3_tiebreak_enabled=True)
    assert on_doc["schema"] == "appsec-review/inference-review-adjudications/1"
    assert on_doc["policy_sha256"] == policy_sha256(r3_tiebreak_enabled=True)
    assert on_doc["states"] == {"confirmed": 1, "insufficient_evidence": 1, "not_reachable": 1}

    by_claim = {row["claim_id"]: row for row in on_doc["adjudications"]}
    assert by_claim[c_red.claim_id]["state"] == "confirmed"
    assert by_claim[c_red.claim_id]["deciding_row"] == "r5_confirmed"
    assert by_claim[c_blue.claim_id]["state"] == "not_reachable"
    assert by_claim[c_blue.claim_id]["deciding_row"] == "r4_direct_contradiction"
    assert by_claim[c_open.claim_id]["state"] == "insufficient_evidence"
    assert by_claim[c_open.claim_id]["deciding_row"] == "r3_unresolved_contradiction"

    for line in on_shard.read_text(encoding="utf-8").splitlines():
        SCHEMAS.validate("ledger-event", json.loads(line))

    post_proj = project(stages.merge_verified([shard, on_shard]).events)
    scores_dir = tmp_path / "scores"
    scores_shard = tmp_path / "scores.jsonl"
    scores_doc = stages.score_claims(
        on_doc["adjudications"],
        post_proj,
        settings.scoring.cwe_impact_overrides,
        scores_dir,
        scores_shard,
        "scoring.score_claims",
        SCHEMAS,
        scoring=settings.scoring,
    )
    assert len(scores_doc["scores"]) >= 1
    for score_meta in scores_doc["scores"]:
        pkg = json.loads((scores_dir / score_meta["file"]).read_text(encoding="utf-8"))
        SCHEMAS.validate("score-package", pkg)
        assert pkg["policy_sha256"] == policy_sha256(r3_tiebreak_enabled=True)

    final_proj = project(stages.merge_verified([shard, on_shard, scores_shard]).events)
    findings_dir = tmp_path / "findings"
    findings = stages.finding_packages(
        final_proj,
        on_doc["adjudications"],
        merged,
        scores_doc["scores"],
        manifest_sha256="b" * 64,
        out_dir=findings_dir,
        schemas=SCHEMAS,
    )
    assert [f["claim_id"] for f in findings] == [c_red.claim_id]
    finding_pkg = json.loads((findings_dir / findings[0]["file"]).read_text(encoding="utf-8"))
    SCHEMAS.validate("finding-package", finding_pkg)

    blue_summary = summarize_blue_adjudication(pre_proj, on_doc["adjudications"])
    assert blue_summary["counts"]["overridden_challenges"] == 1
    assert blue_summary["counts"]["decisive_refutations"] == 1
    assert blue_summary["counts"]["unresolved_challenges"] == 1
