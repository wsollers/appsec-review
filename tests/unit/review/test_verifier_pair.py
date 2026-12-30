"""``independent-verifiers/3``: how the blind answers of two verifiers decide one claim."""
from __future__ import annotations

import errno
from dataclasses import replace
from types import SimpleNamespace

import pytest

from appsec_review.jobs.job_inference_security_review import stages
from appsec_review.jobs.job_inference_security_review.stages import adjudication_json
from appsec_review.reporting._tracker_common import _panel_words
from appsec_review.review.adjudication import DecidingRow, adjudicate, policy_sha256
from appsec_review.review.evidence import BoundCheck, bound_check, read_sinks, sinks_shown_unguarded
from appsec_review.review.identity import make_id, sha256_hex
from appsec_review.review.lane_accounting import lane_accounting
from appsec_review.review.ledger import LedgerWriter, project
from appsec_review.review.models import (
    Admissibility, CellRecord, CellStatus, Claim, ClaimState, EvidenceRelation, JudgePredicateVerdict, JudgeVerdict,
    JudgeVerdictValue, Lane, Predicate, RelationKind, Role,
)
from appsec_review.review.obligations import required_predicates_for
from appsec_review.review.packages import SCA_TIER_VERSION_FIXED
from appsec_review.review.verifier_models import (
    VerifierSlot, allowed_stand_ins, model_family, same_model, stand_in_allowed, stand_ins_for,
)
from appsec_review.review.verifier_pair import (
    MAX_REASON_CHARS, PanelOutcome, VerifierAnswer, VerifierPanel, answer_from_row, every_verifier_answered, panel_counts,
    cell_answer, record_answer, verifier_summary,
)

SLOTS = (VerifierSlot("verifier", "copilot-sdk", "claude-opus-5.6"),
         VerifierSlot("verifier_second", "copilot-sdk", "gemini-4-neon"))
SITE = f"asr:source_span:{sha256_hex('site')}"
CLAIM = Claim(claim_id=make_id("claim", 1, {"n": "pair"}), lane=Lane.LEAD, package_id="p", affected_entities=(SITE,),
              weakness_cwe="CWE-120", security_predicate="memory_corruption", preconditions=(), statement="copy",
              origin_cell_ids=(make_id("cell", 1, {"n": "red"}),))
REQUIRED = required_predicates_for(CLAIM)
GUARD = Predicate.MISSING_OR_INEFFECTIVE_GUARD
PLACE, REACH = Predicate.AFFECTED_CONSTRUCT, Predicate.SOURCE_TO_SINK_REACHABILITY
FINDER = ("copilot-sdk/gemini-4-neon",)


def _cell(name):
    return make_id("cell", 1, {"n": name})


def _relation(cell, predicate, lines, *, kind=RelationKind.SUPPORTS, complete=True, entity=None, entity_kind="source_span",
              path="src/handler.c"):
    start, end = lines
    entity = entity or f"asr:{entity_kind}:{sha256_hex(f'{path}:{predicate.value}:{start}-{end}')}"
    return EvidenceRelation(
        relation_id=make_id("evidence_relation", 1, {"c": cell, "p": predicate.value, "k": kind.value, "l": lines, "e": entity}),
        claim_id=CLAIM.claim_id, predicate=predicate, kind=kind, entity_id=entity, entity_kind=entity_kind,
        admissibility=Admissibility.DIRECT, shard_id="analysis/default", content_sha256=sha256_hex("x"),
        locator=f"{path}:{start}-{end}#b{start}-{end}@{sha256_hex(path)}", complete=complete, producing_cell_id=_cell(cell),
        retrieval_receipt_sha256=sha256_hex(cell))


def _supports(cell, *, base=100, **changed):
    """One citation of its own for every required point; ``changed`` replaces the options of one predicate."""
    return [_relation(cell, predicate, (base + 10 * index, base + 10 * index + 2), **changed.get(predicate.value, {}))
            for index, predicate in enumerate(REQUIRED)]


def _answer(cell, slot, disposition="confirmed", **changed):
    values = {"slot": slot.name, "cell_id": _cell(cell), "answered": True, "blind": True, "provider": slot.provider,
              "model": slot.model, "position": 0, "rationale": f"why {cell}", "disposition": disposition}
    return VerifierAnswer(**{**values, **changed})


def _decide(relations, answers, finders=FINDER, **kwargs):
    return adjudicate(CLAIM, relations, True, {SITE}, verifier_panel=VerifierPanel(
        SLOTS, tuple(answers), finders), **kwargs)


def _fault(cell, place, reach, guard, **options):
    """A confirmation at the given lines; a point is ``(start, end)`` or ``(start, end, relation options)``."""
    lines = {PLACE: place, REACH: reach, GUARD: guard}
    return [_relation(cell, item, lines.get(item, (1, 2))[:2], **{**options, **dict(*lines.get(item, ())[2:])})
            for item in REQUIRED]


def _both(first="confirmed", second="confirmed"):
    return [_answer("a", SLOTS[0], first), _answer("b", SLOTS[1], second)]


def _reasons(decision):
    return {item.reason for item in decision.gaps}


def _assert_open(decision, outcome, reason):
    assert decision.verifier_panel["outcome"] == outcome.value
    assert (decision.state, decision.deciding_row) == (ClaimState.INSUFFICIENT_EVIDENCE, DecidingRow.INSUFFICIENT_EVIDENCE)
    assert reason in _reasons(decision) and not decision.verifier_independent


def test_both_confirm_the_same_fault_is_confirmed_and_records_who_answered():
    decision = _decide([*_supports("a"), *_supports("b")], _both())
    assert (decision.state, decision.deciding_row) == (ClaimState.CONFIRMED, DecidingRow.CONFIRMED)
    panel = adjudication_json(decision, 0)["verifier_panel"]
    assert panel["outcome"] == "confirmed" and panel["distinct_from_finders"] is True
    assert panel["finder_models"] == ["copilot-sdk/gemini-4-neon"]
    assert [item["answered_by"]["model"] for item in panel["verifiers"]] == ["claude-opus-5.6", "gemini-4-neon"]
    assert all(len(item["supports"]) == len(REQUIRED) for item in panel["verifiers"])


def test_both_reject_is_refuted_even_beside_the_finders_own_support():
    rejects = [_relation(cell, GUARD, (130, 131), kind=RelationKind.CONTRADICTS) for cell in ("a", "b")]
    decision = _decide([*_supports("red"), *rejects], _both("contradicted", "contradicted"))
    assert decision.deciding_row is DecidingRow.DIRECT_CONTRADICTION and decision.state is ClaimState.CONTRADICTED
    assert decision.verifier_panel["outcome"] == "refuted" and decision.verifier_panel["overruled_relation_ids"]



def test_a_split_stays_open_with_both_reasons():
    reject = _relation("b", GUARD, (130, 131), kind=RelationKind.CONTRADICTS)
    judge = JudgeVerdict("judge-1", CLAIM.claim_id, JudgeVerdictValue.RED_CORRECT, tuple(
        JudgePredicateVerdict(item, JudgeVerdictValue.RED_CORRECT, ()) for item in REQUIRED), "r", _cell("judge"), True)
    decision = _decide([*_supports("a"), reject], _both("confirmed", "contradicted"), r3_tiebreak_enabled=True,
                       judge_verdicts=(judge,),
                       verifier_cell_ids={_cell("a"), _cell("b")})
    _assert_open(decision, PanelOutcome.DISAGREE, "verifiers disagree")
    panel = decision.verifier_panel
    assert [(item["result"], item["rationale"]) for item in panel["verifiers"]] == [("confirm", "why a"), ("reject", "why b")]
    assert panel["verifiers"][1]["contradicts"][0]["locator"].startswith("src/handler.c:130-131")


@pytest.mark.parametrize("answer,relations", [
    ({"disposition": "insufficient_evidence"}, "all"),
    ({"disposition": "confirmed"}, "bad_citation"),
    ({"disposition": "confirmed"}, "none"),
], ids=["cannot-tell", "bad-citation", "no-citation"])
def test_one_undecided_verifier_is_a_split(answer, relations):
    second = {"all": _supports("b"), "none": [],
              "bad_citation": _supports("b", **{GUARD.value: {"complete": False}})}[relations]
    decision = _decide([*_supports("a"), *second], [_answer("a", SLOTS[0]), _answer("b", SLOTS[1], **answer)])
    _assert_open(decision, PanelOutcome.DISAGREE, "verifiers disagree")
    assert decision.verifier_panel["verifiers"][1]["result"] == "undecided"


@pytest.mark.parametrize("changed,reason", [
    ({"answered": False, "reason": "refused"}, "refused"),
    ({"blind": False}, "the verifier's request was not proven blind"),
    ({"model": "claude-opus-5.5"}, "the stand-in model claude-opus-5.5 is not independent of the other verifier"),
    ({"model": "claude-opus-5.6"}, "the stand-in model claude-opus-5.6 is not independent of the other verifier"),
], ids=["refused", "not-blind", "same-family-stand-in", "same-model-stand-in"])
def test_one_missing_verifier_is_a_named_gap(changed, reason):
    decision = _decide([*_supports("a"), *_supports("b")], [_answer("a", SLOTS[0]), _answer("b", SLOTS[1], **changed)])
    _assert_open(decision, PanelOutcome.MISSING, "only one of two verifiers answered")
    assert decision.verifier_panel["verifiers"][1]["reason"] == reason
    assert decision.verifier_panel["verifiers_answered"] == 1


@pytest.mark.parametrize("found", [True, False], ids=["finder-and-refuter", "refuter-alone"])
def test_no_verifier_answer_is_never_an_issue_nor_a_refutation(found):
    _assert_open(_decide(_supports("red"), []), PanelOutcome.NONE_ANSWERED, "no verifier answered")
    refuted = [*(_supports("red") if found else ()), _relation("blue", GUARD, (130, 131), kind=RelationKind.CONTRADICTS)]
    for answers in ([], [replace(item, answered=False) for item in _both()]):
        _assert_open(_decide(refuted, answers), PanelOutcome.NONE_ANSWERED, "no verifier answered")


def test_a_claim_confirmed_only_by_models_that_found_it_is_not_confirmed():
    relations = [*_supports("a"), *_supports("b")]
    both_found = ("copilot-sdk/claude-opus-5-6", "copilot-sdk/gemini-4-neon")
    decision = _decide(relations, _both(), finders=both_found)
    _assert_open(decision, PanelOutcome.ONLY_FINDERS, "every confirming verifier also found the claim")
    # The shipped verifiers: the finders' own model may be one of the two, the other one then decides nothing alone.
    for finders in (FINDER, both_found[:1], ("copilot-sdk/gpt-6.3-astra", *FINDER), ()):
        assert _decide(relations, _both(), finders=finders).state is ClaimState.CONFIRMED


def test_a_stand_in_of_a_third_family_member_answers_and_is_recorded():
    decision = _decide([*_supports("a"), *_supports("b")],
                       [_answer("a", SLOTS[0]), _answer("b", SLOTS[1], model="gemini-4-hydrogen")])
    second = decision.verifier_panel["verifiers"][1]
    assert decision.state is ClaimState.CONFIRMED and second["stand_in"] is True
    assert (second["configured"]["model"], second["answered_by"]["model"]) == ("gemini-4-neon", "gemini-4-hydrogen")


def test_two_confirmations_of_different_faults_are_no_agreement():
    decision = _decide([*_supports("a"), *_supports("b", base=900)], _both())
    _assert_open(decision, PanelOutcome.DIFFERENT_FAULTS, "verifiers confirm different faults")


def test_a_shared_function_alone_is_not_the_same_fault():
    function = {"entity": f"asr:symbol:{sha256_hex('f')}", "entity_kind": "symbol"}
    mine, other = [[_relation(cell, item, (90, 990), **function) if item is Predicate.AFFECTED_CONSTRUCT
                    else _relation(cell, item, (base, base + 1)) for item in REQUIRED]
                   for cell, base in (("a", 100), ("b", 900))]
    _assert_open(_decide([*mine, *other], _both()), PanelOutcome.DIFFERENT_FAULTS, "verifiers confirm different faults")
    # The same guard line inside that function is.
    other = [_relation("b", item, (101, 101)) if item is not Predicate.AFFECTED_CONSTRUCT else other[index]
             for index, item in enumerate(REQUIRED)]
    assert _decide([*mine, *other], _both()).state is ClaimState.CONFIRMED


FUNCTION = (90, 400, {"entity": f"asr:symbol:{sha256_hex('handle')}", "entity_kind": "symbol"})
CALLER = (20, 20, {"entity": f"asr:source_span:{sha256_hex('caller')}"})
FILE = (1, 900, {"entity": f"asr:source_file:{sha256_hex('file')}", "entity_kind": "source_file"})
HEADER = {"path": "include/frame.h"}


@pytest.mark.parametrize("first,second,how", [
    (((100, 102), (110, 111), (120, 121)), ((100, 102), (112, 112), (122, 123)), ("same_entity", "adjacent_lines")),
    (((100, 100), (110, 110), (120, 120)), ((101, 103), (110, 110), (125, 125)), ("adjacent_lines", "same_entity")),
    (((12, 14, HEADER), (110, 110), (120, 120)), (FUNCTION, (12, 13, HEADER), (120, 120)),
     ("cited_as_mechanism", "same_entity")),
    ((FUNCTION, (110, 110), (120, 121)), (FUNCTION, (300, 300), (121, 122)), ("same_function", "overlapping_lines")),
], ids=["guard-one-line-off", "sink-one-line-off", "header-or-source", "function-and-the-same-guard"])
def test_the_same_fault_cited_a_little_differently_is_agreement(first, second, how):
    decision = _decide([*_fault("a", *first), *_fault("b", *second)], _both())
    assert decision.state is ClaimState.CONFIRMED
    assert decision.verifier_panel["same_fault"] == dict(zip(("place", "mechanism"), how))


@pytest.mark.parametrize("first,second", [
    # A missing permission check and an overflow in one function, both reached from the same call.
    ((FUNCTION, CALLER, (110, 111)), (FUNCTION, CALLER, (240, 241))),
    ((FUNCTION, (110, 110), (120, 120)), (FUNCTION, (111, 111), (121, 121))),
    ((FUNCTION, FUNCTION, FUNCTION), (FUNCTION, FUNCTION, FUNCTION)),
    ((FILE, (110, 110), (120, 120)), (FILE, (310, 310), (320, 320))),
    (((100, 102), (110, 110), (120, 120)), ((240, 242), (250, 250), (260, 260))),
], ids=["other-check-same-caller", "only-neighbouring-lines", "only-the-function-named", "only-the-file", "other-lines"])
def test_different_faults_in_one_function_or_file_are_no_agreement(first, second):
    decision = _decide([*_fault("a", *first), *_fault("b", *second)], _both())
    _assert_open(decision, PanelOutcome.DIFFERENT_FAULTS, "verifiers confirm different faults")
    assert decision.verifier_panel["same_fault"] is None


MECHANISM = ((110, 110), (120, 120))
THE_CLAIM = _relation("red", PLACE, (100, 102), entity=SITE)       # what the finder cited names the file


@pytest.mark.parametrize("whole,lined,named,agree", [
    ((FILE, *MECHANISM), ((100, 102), *MECHANISM), True, True),
    ((FILE, (110, 110), (120, 121)), ((100, 102), (300, 300), (121, 122)), True, True),
    ((FILE, *MECHANISM), ((100, 102), *MECHANISM), False, False),
    ((FILE, *MECHANISM), ((100, 102, HEADER), *MECHANISM), True, False),
    ((FILE, (110, 110), (120, 120)), ((100, 102), (310, 310), (320, 320)), True, False),
    ((FILE, (110, 110), (120, 120)), ((100, 102), (111, 111), (121, 121)), True, False),
    ((FILE, FILE, FILE), ((100, 102), *MECHANISM), True, True),
    ((FILE, FILE, FILE), ((100, 102), *MECHANISM), False, False),
    ((FILE, FILE, FILE), ((100, 102, HEADER), *MECHANISM), True, False),
    ((FILE, FILE, FILE), ((100, 102), (110, 110, HEADER), (120, 120, HEADER)), True, False),
], ids=["same-lines", "same-guard", "claim-names-another-file", "line-in-another-file", "other-lines",
        "only-neighbouring-lines", "file-throughout", "file-throughout-another-file-named",
        "file-throughout-line-elsewhere", "file-throughout-mechanism-elsewhere"])
@pytest.mark.parametrize("swapped", [False, True], ids=["file-first", "line-first"])
def test_a_whole_file_the_claim_names_meets_the_lines_in_it_unless_other_lines_are_the_mechanism(whole, lined, named, agree, swapped):
    first, second = (lined, whole) if swapped else (whole, lined)
    claimed = THE_CLAIM if named else replace(THE_CLAIM, locator=THE_CLAIM.locator.replace("handler", "other"))
    decision = _decide([claimed, *_fault("a", *first), *_fault("b", *second)], _both())
    if agree:
        assert decision.state is ClaimState.CONFIRMED
        assert decision.verifier_panel["same_fault"]["place"] == "line_in_named_file"
    else:
        _assert_open(decision, PanelOutcome.DIFFERENT_FAULTS, "verifiers confirm different faults")


THE_FILE = _relation("red", PLACE, (1, 900), entity=SITE, entity_kind="source_file")
HANDLER = _relation("red", PLACE, FUNCTION[:2], entity=SITE, entity_kind="symbol")
WHOLE_FILE = (FILE, FILE, FILE)


@pytest.mark.parametrize("claimed,whole,place,agree", [
    ([_relation("red", PLACE, (12, 12), entity=SITE)], WHOLE_FILE, (12, 12), True),
    ([_relation("red", PLACE, (12, 12), entity=SITE)], WHOLE_FILE, (300, 300), False),
    ([_relation("red", PLACE, (12, 12), entity=SITE)], WHOLE_FILE, (13, 13), False),
    ([_relation("red", PLACE, (12, 12))], WHOLE_FILE, (300, 300), False),
    ([_relation("red", GUARD, (12, 12))], WHOLE_FILE, (300, 300), False),
    ([THE_FILE], WHOLE_FILE, (300, 300), True),
    ([THE_FILE, _relation("red", PLACE, (12, 12))], WHOLE_FILE, (300, 300), False),
    ([THE_FILE, _relation("red", GUARD, (12, 12))], WHOLE_FILE, (300, 300), False),
    ([THE_FILE, _relation("red", GUARD, (12, 12))], WHOLE_FILE, (12, 12), True),
    ([HANDLER], WHOLE_FILE, (300, 300), False),
    ([HANDLER], (FILE, *MECHANISM), (300, 300), True),
    ([HANDLER], (FILE, *MECHANISM), (500, 500), False),
    ([], WHOLE_FILE, (300, 300), False),
], ids=["named-setting", "other-setting", "next-setting", "place-not-named", "only-a-guard-line",
        "the-file-itself", "the-file-and-a-place", "the-file-and-a-guard", "that-guard-line", "file-throughout-in-the-function", "same-guard-in-the-function",
        "same-guard-outside-the-function", "nothing-in-the-file"])
@pytest.mark.parametrize("swapped", [False, True], ids=["file-first", "line-first"])
def test_a_whole_file_confirms_only_the_place_the_claim_states(claimed, whole, place, agree, swapped):
    lined = (place, *(MECHANISM if whole is not WHOLE_FILE else (place, place)))
    first, second = (lined, whole) if swapped else (whole, lined)
    decision = _decide([*claimed, *_fault("a", *first), *_fault("b", *second)], _both())
    if agree:
        assert decision.state is ClaimState.CONFIRMED
    else:
        _assert_open(decision, PanelOutcome.DIFFERENT_FAULTS, "verifiers confirm different faults")


def test_a_file_both_cite_as_the_place_meets_the_lines_only_one_of_them_adds():
    more = [*_fault("b", (100, 102), *MECHANISM), _relation("b", PLACE, FILE[:2], **FILE[2])]
    decision = _decide([THE_CLAIM, *_fault("a", FILE, FILE, FILE), *more], _both())
    assert decision.verifier_panel["same_fault"] == {"place": "line_in_named_file", "mechanism": "in_named_file"}


def test_a_verifier_that_cites_the_whole_file_and_another_line_named_another_place():
    mine = [*_fault("a", FILE, *MECHANISM), _relation("a", PLACE, (700, 701))]
    _assert_open(_decide([THE_CLAIM, *mine, *_fault("b", (100, 102), *MECHANISM)], _both()),
                 PanelOutcome.DIFFERENT_FAULTS, "verifiers confirm different faults")


def _unchecked(cell, check=BoundCheck.NOT_ANALYSED, **options):
    """A confirmation whose cited missing bound no machine check could judge."""
    return [replace(item, admissibility=Admissibility.ANALYST_ASSESSED, reason=check.value) if item.predicate is GUARD
            else item for item in _supports(cell, **options)]


BLUE_DOUBT = _relation("blue", REACH, (110, 111), kind=RelationKind.CONTRADICTS)


@pytest.mark.parametrize("relations,checks,gap", [
    ([*_unchecked("a"), *_unchecked("b")], ["not_analysed", "not_analysed"], "is tied to the access itself"),
    ([*_supports("a"), *_unchecked("b", BoundCheck.INCONCLUSIVE)], [None, "inconclusive"], "does not settle"),
    ([*_unchecked("a"), *_unchecked("b"), BLUE_DOUBT], ["not_analysed", "not_analysed"], "is tied to the access itself"),
], ids=["neither-checked", "one-checked", "refuter-overruled"])
def test_both_confirm_without_a_machine_check_is_supported_and_names_the_check(relations, checks, gap):
    decision = _decide(relations, _both())
    assert (decision.state, decision.deciding_row) == (ClaimState.SUPPORTED, DecidingRow.SUPPORTED)
    panel = adjudication_json(decision, 0)["verifier_panel"]
    assert panel["outcome"] == "confirmed_without_machine_check"
    assert [item.get("machine_check") for item in panel["verifiers"]] == [
        check and f"machine_check:{check}" for check in checks]
    named, = decision.gaps
    assert named.reason.startswith("machine check missing: ") and gap in named.reason
    assert named.predicate is GUARD


@pytest.mark.parametrize("second,answer,outcome,reason", [
    ([_relation("b", GUARD, (130, 131), kind=RelationKind.CONTRADICTS)], "contradicted", PanelOutcome.DISAGREE,
     "verifiers disagree"),
    (_unchecked("b"), "insufficient_evidence", PanelOutcome.DISAGREE, "verifiers disagree"),
    (_unchecked("b", **{GUARD.value: {"complete": False}}), "confirmed", PanelOutcome.DISAGREE, "verifiers disagree"),
    ([replace(item, retrieval_receipt_sha256=None) if item.predicate is GUARD else item for item in _unchecked("b")],
     "confirmed", PanelOutcome.DISAGREE, "verifiers disagree"),
    (_unchecked("b", base=900), "confirmed", PanelOutcome.DIFFERENT_FAULTS, "verifiers confirm different faults"),
], ids=["reject", "undecided", "incomplete-citation", "citation-without-receipt", "different-faults"])
def test_a_missing_machine_check_replaces_no_second_confirmation(second, answer, outcome, reason):
    _assert_open(_decide([*_unchecked("a"), *second], _both("confirmed", answer)), outcome, reason)


def test_a_missing_machine_check_does_not_excuse_a_finder_only_confirmation():
    found_by_both = tuple(f"{slot.provider}/{slot.model}" for slot in SLOTS)
    _assert_open(_decide([*_unchecked("a"), *_unchecked("b")], _both(), finders=found_by_both),
                 PanelOutcome.ONLY_FINDERS, "every confirming verifier also found the claim")
    # As for a full confirmation, one of the two may run on the model that found the claim.
    for finder in found_by_both:
        decision = _decide([*_unchecked("a"), *_unchecked("b")], _both(), finders=(finder,))
        assert decision.verifier_panel["outcome"] == PanelOutcome.CONFIRMED_UNCHECKED.value


@pytest.mark.parametrize("relations", [
    [*_unchecked("a", BoundCheck.BOUND_RECORDED), *_unchecked("b", BoundCheck.BOUND_RECORDED)],
    [*_unchecked("a"), *_unchecked("b"),
     _relation("blue", GUARD, (118, 118), kind=RelationKind.CONTRADICTS, entity_kind="guard_fact")],
], ids=["at-the-cited-code", "cited-by-the-refuter"])
def test_a_recorded_bound_is_not_a_missing_check(relations):
    decision = _decide(relations, _both())
    _assert_open(decision, PanelOutcome.UNDECIDED, "no verifier could decide")
    assert {item["reason"] for item in decision.verifier_panel["verifiers"]} == {
        "a recorded fact shows a bound for the code it cites"}


def test_a_recorded_fact_against_any_required_point_keeps_an_unchecked_claim_open():
    fact = _relation("blue", REACH, (110, 111), kind=RelationKind.CONTRADICTS, entity_kind="dataflow_path")
    decision = _decide([*_unchecked("a"), *_unchecked("b"), fact], _both())
    _assert_open(decision, PanelOutcome.UNDECIDED, "no verifier could decide")
    assert {item["reason"] for item in decision.verifier_panel["verifiers"]} == {
        "a recorded fact speaks against source_to_sink_reachability"}
    # A model's own reading of the fact is no recorded fact, and full confirmations keep their rule.
    read = replace(fact, admissibility=Admissibility.ANALYST_ASSESSED)
    assert _decide([*_unchecked("a"), *_unchecked("b"), read], _both()).state is ClaimState.SUPPORTED
    assert _decide([*_supports("a"), *_supports("b"), fact], _both()).state is ClaimState.CONFIRMED


@pytest.mark.parametrize(("error", "raised"), [
    (FileNotFoundError(errno.ENOENT, "no such file"), False), (UnicodeDecodeError("utf-8", b"\xff", 0, 1, "not text"), False),
    (OSError(errno.EMFILE, "too many open files"), True), (OSError(errno.EIO, "I/O error"), True), (MemoryError(), True),
    (RuntimeError("can't start new thread"), True)], ids=lambda value: value if isinstance(value, bool) else repr(value))
def test_a_fault_of_the_machine_is_no_missing_machine_check(error, raised):
    def fails(**_parameters):
        raise error
    core = SimpleNamespace(find=fails, trace=fails, limits=SimpleNamespace(max_results=100))
    [relation] = [item for item in _unchecked("a") if item.predicate is GUARD]
    sink = {"identity": "asr:sink_site:1", "payload": {"scope": {"scope_id": "dataflow"}}}
    for look, unread in ((lambda: read_sinks(core, "src/handler.c"), None), (lambda: sinks_shown_unguarded(core, [sink]), False),
                         (lambda: bound_check(core, relation, CLAIM), BoundCheck.NOT_ANALYSED)):
        if raised:
            with pytest.raises(type(error)) as found:
                look()
            assert found.value is error
        else:
            assert look() is unread


def _look(position, said):
    """One look of the second verifier: its answer and what it cites."""
    cell = f"b{position}"
    if said in {"failed", "not blind"}:
        failed = said == "failed"
        return (_answer(cell, SLOTS[1], position=position, answered=not failed, blind=failed, reason="timed out"),
                [] if failed else _supports(cell))
    disposition, cites = {
        "confirm": ("confirmed", _supports(cell)), "cannot tell": ("insufficient_evidence", _supports(cell)[:1]),
        "reject": ("contradicted", [_relation(cell, GUARD, (130, 131), kind=RelationKind.CONTRADICTS)])}[said]
    return _answer(cell, SLOTS[1], disposition, position=position), cites


@pytest.mark.parametrize("looks,outcome,reason", [
    (("confirm", "cannot tell"), "verifiers_disagree", "it confirmed the claim at look 1 and could not tell at look 2"),
    (("confirm", "reject"), "verifiers_disagree", "it confirmed the claim at look 1 and rejected the claim at look 2"),
    (("reject", "cannot tell"), "verifiers_disagree", "it rejected the claim at look 1 and could not tell at look 2"),
    (("cannot tell", "confirm"), "confirmed", "it could not tell at look 1 and confirmed the claim at look 2"),
    (("reject", "confirm"), "confirmed", "it rejected the claim at look 1 and confirmed the claim at look 2"),
    (("confirm", "confirm"), "confirmed", None),
    (("confirm", "failed"), "confirmed", "its answer at look 1 stands; look 2 gave none (timed out)"),
    (("reject", "failed"), "verifiers_disagree", "its answer at look 1 stands; look 2 gave none (timed out)"),
    (("confirm", "cannot tell", "failed"), "verifier_missing", "timed out"),
    (("cannot tell", "failed"), "verifier_missing", "timed out"),
    (("confirm", "not blind"), "verifier_missing", None),
], ids=["withdrawn", "turned_against", "rejection_withdrawn", "decided_later", "changed_to_confirm", "confirmed_twice",
        "confirmed_then_failed", "rejected_then_failed", "withdrawn_then_failed", "never_decided", "confirmed_then_unusable"])
def test_what_stands_when_a_verifier_looks_more_than_once(looks, outcome, reason):
    pairs = [_look(position, said) for position, said in enumerate(looks)]
    decision = _decide([*_supports("a"), *(item for _answer, cites in pairs for item in cites)],
                       [_answer("a", SLOTS[0]), *(answer for answer, _cites in pairs)])
    first, second = decision.verifier_panel["verifiers"]
    assert decision.verifier_panel["outcome"] == outcome
    assert (decision.state is ClaimState.CONFIRMED) == (outcome == "confirmed")
    assert "looks" not in first
    if reason is not None:
        assert second["reason"].startswith(reason)
    # Every answer stays in the record with its own reason and citations, and a change says so.
    words = {"confirm": "confirm", "reject": "reject", "cannot tell": "undecided"}
    assert [(item["look"], item["result"]) for item in second["looks"]] == [
        (index + 1, words.get(said, "missing")) for index, said in enumerate(looks)]
    assert [item["rationale"] for item in second["looks"] if item["result"] != "missing"] == [
        f"why b{index}" for index, said in enumerate(looks) if said in words]
    assert all(item["supports"] or item["contradicts"] for item in second["looks"] if item["result"] in {"confirm", "reject"})
    assert second["changed"] == (len({said for said in looks if said in words}) > 1)


def test_an_undecided_verifier_says_what_it_did_not_see():
    result = {"rationale": "why b", "proposed_disposition": "insufficient_evidence"}
    said = ["src/a.c:1-9\nis not shown", "x" * 500, "third", "fourth"]
    answer = cell_answer(SLOTS[1].name, _cell("b"), result=result, status="succeeded", gaps=(), missing=said,
                         provider=SLOTS[1].provider, model=SLOTS[1].model, position=0)
    assert answer.missing == ("src/a.c:1-9 is not shown", "x" * 200, "third")
    row = {"verifier_cell_id": answer.cell_id, "verifier": record_answer(answer)}
    assert answer_from_row(row) == answer
    decision = _decide([*_supports("a"), *_supports("b")[:1]], [_answer("a", SLOTS[0]), answer])
    reason = decision.verifier_panel["verifiers"][1]["reason"]
    assert reason.startswith("no usable citation of its own for ")
    assert "; it said that this was missing: src/a.c:1-9 is not shown / xxx" in reason
    # One that decided needs no excuse, and an answer without any keeps its record.
    decision = _decide([*_supports("a"), *_supports("b")], [_answer("a", SLOTS[0]), _answer("b", SLOTS[1], missing=("x",))])
    assert decision.verifier_panel["verifiers"][1]["reason"] is None
    assert "missing" not in record_answer(_answer("b", SLOTS[1]))


def test_the_tracker_shows_one_answer_per_verifier_and_its_change():
    first, second = _look(0, "confirm"), _look(1, "cannot tell")
    answers = [_answer("a", SLOTS[0]), first[0], second[0]]
    decision = _decide([*_supports("a"), *first[1], *second[1]], answers)
    stance, words = _panel_words(VerifierPanel(SLOTS, tuple(answers), FINDER), decision.verifier_panel)
    assert stance not in {"confirmed", "supported"}
    assert "why b1 (it confirmed the claim at look 1 and could not tell at look 2" in words
    assert "why a" in words and "why b0" not in words


def test_the_tracker_says_that_an_earlier_confirmation_stands():
    first, second = _look(0, "confirm"), _look(1, "failed")
    answers = [_answer("a", SLOTS[0]), first[0], second[0]]
    decision = _decide([*_supports("a"), *first[1]], answers)
    _stance, words = _panel_words(VerifierPanel(SLOTS, tuple(answers), FINDER), decision.verifier_panel)
    assert "why b0 (its answer at look 1 stands; look 2 gave none (timed out))" in words
    said = verifier_summary({"verifier_panel": decision.verifier_panel})
    assert [item.get("reason") for item in said] == [None, "its answer at look 1 stands; look 2 gave none (timed out)"]
    failed = replace(second[0], reason="x" * 5000)
    decision = _decide([*_supports("a"), *first[1]], [*answers[:2], failed])
    [_first, long] = verifier_summary({"verifier_panel": decision.verifier_panel})
    assert long["reason"].startswith("its answer at look 1 stands; ") and len(long["reason"]) == MAX_REASON_CHARS


def test_one_verifier_keeps_its_policy_and_record():
    relations = _supports("a")
    decision = adjudicate(CLAIM, relations, True, {SITE})
    assert decision.state is ClaimState.CONFIRMED and decision.verifier_panel is None
    assert "verifier_panel" not in adjudication_json(decision, 0)
    assert VerifierPanel.from_rows(SLOTS[:1], [{"verifier_cell_id": _cell("a"), "independent": True}]) is None
    assert decision.policy_sha256 == policy_sha256() != policy_sha256(verifier_panel=True)
    assert panel_counts([adjudication_json(decision, 0)]) == {}


def test_rows_carry_an_answer_there_and_back():
    answer = _answer("b", SLOTS[1], "contradicted", model="gemini-4-hydrogen", position=2)
    row = {"verifier_cell_id": answer.cell_id, "verifier": record_answer(answer), "finder_models": ["p/m"]}
    assert answer_from_row(row) == answer
    assert answer_from_row({**row, "audit": {"schema": "other"}}).blind is False
    assert VerifierPanel.from_rows(SLOTS, [row]) == VerifierPanel(SLOTS, (answer,), ("p/m",))


def test_stand_ins_keep_the_verifiers_in_different_families():
    models = ("gemini-4-neon", "gemini-helium", "gemini-4-hydrogen", "claude-opus-5.5")
    assert allowed_stand_ins(models, {"gemini-4-neon"}) == ("claude-opus-5.5",)
    assert allowed_stand_ins(models, {"claude-opus-5.6"}) == models[:3]
    assert same_model("claude-opus-5.6", "Claude-Opus-5-6") and not stand_in_allowed("gpt-5", {"o3"})
    assert model_family("house-model-1") != model_family("other-model-1")
    assert [stand_ins_for(SLOTS, slot.name, models) for slot in SLOTS] == [("claude-opus-5.5",), models[:3]]


def test_two_refused_verifiers_never_ask_stand_ins_that_would_not_count_together():
    slots = (SLOTS[0], replace(SLOTS[1], model="gpt-6.3-astra"))
    neon = ("gemini-4-neon", "gemini-helium")
    assert [stand_ins_for(slots, slot.name, neon) for slot in slots] == [neon, ()]
    assert [stand_ins_for(slots, slot.name, (*neon, "grok-4.7")) for slot in slots] == [neon, ("grok-4.7",)]


def test_a_claim_is_finished_only_when_every_verifier_answered():
    def rows(*answers):
        return [{"verifier_cell_id": answer.cell_id, "verifier": record_answer(answer)} for answer in answers]

    first, second = _both()
    failed = replace(second, answered=False)
    assert every_verifier_answered(SLOTS, rows(first, second)) and every_verifier_answered(SLOTS[:1], [])
    assert not every_verifier_answered(SLOTS, rows(first)) and not every_verifier_answered(SLOTS, rows(first, failed))
    assert every_verifier_answered(SLOTS, rows(first, failed, replace(second, position=1)))
    later = replace(failed, position=1)
    assert every_verifier_answered(SLOTS, rows(first, second, later))
    assert not every_verifier_answered(SLOTS, rows(first, replace(second, disposition="insufficient_evidence"), later))
    cell = CellRecord(_cell("a"), Lane.LEAD, "p", Role.INDEPENDENT_VERIFIER, "persona", "stack", "verify", CLAIM.claim_id,
                      CellStatus.SUCCEEDED, 1)
    for unanswered, done in (((), 1), ((CLAIM.claim_id,), 0)):
        claims = lane_accounting("lead", packages=(), claims=[CLAIM.claim_id], cells=[cell], judging={},
                                 unanswered=unanswered)["claims"]
        assert claims["done"] == done


def test_the_policy_stage_applies_the_pair_from_the_lane_rows(tmp_path):
    shard = tmp_path / "lead.jsonl"
    writer = LedgerWriter(shard, "lead_review.teams")
    writer.propose_claim(CLAIM)
    for relation in (*_supports("a"), _relation("b", GUARD, (130, 131), kind=RelationKind.CONTRADICTS)):
        writer.add_relation(relation)
    writer.seal()
    rows = [{"verifier_cell_id": answer.cell_id, "independent": answer.cell_id == _cell("a"), "status": "succeeded",
             "gap_ids": [], "verifier": record_answer(answer), "finder_models": ["copilot-sdk/gemini-4-neon"]}
            for answer in _both("confirmed", "contradicted")]
    lane = {"proposals": {CLAIM.claim_id: ["p"]}, "independence": {CLAIM.claim_id: rows}, "verifier_gaps": {}}
    merged = stages.merge_claims([lane], [shard], {"p": [SITE]}, [])
    projection = project(stages.merge_verified([shard]).events)

    def applied(name, **kwargs):
        return stages.apply_policy(merged, projection, tmp_path / name, "adjudicate.apply_policy", **kwargs)

    pair, single = applied("pair", verifier_slots=SLOTS), applied("one", verifier_slots=SLOTS[:1])
    assert pair["states"] == {"insufficient_evidence": 1}
    assert pair["verifier_decisions"]["verifiers_disagree"] == 1
    assert pair["adjudications"][0]["verifier_panel"]["finder_models"] == ["copilot-sdk/gemini-4-neon"]
    assert pair["policy_sha256"] == policy_sha256(verifier_panel=True)
    assert "verifier_decisions" not in single and "verifier_panel" not in single["adjudications"][0]
    assert single == applied("none")


def test_an_unaffected_dependency_version_rules_a_jointly_confirmed_claim_out(tmp_path):
    shard = tmp_path / "lead.jsonl"
    writer = LedgerWriter(shard, "lead_review.teams")
    writer.propose_claim(CLAIM)
    for relation in (*_supports("a"), *_supports("b")):
        writer.add_relation(relation)
    writer.seal()
    rows = [{"verifier_cell_id": answer.cell_id, "independent": True, "status": "succeeded", "gap_ids": [],
             "verifier": record_answer(answer), "finder_models": list(FINDER)} for answer in _both()]
    lane = {"proposals": {CLAIM.claim_id: ["p"]}, "independence": {CLAIM.claim_id: rows}, "verifier_gaps": {}}
    merged = stages.merge_claims([lane], [shard], {"p": [SITE]}, [])
    projection = project(stages.merge_verified([shard]).events)
    for tier, state, outcome in ((None, "confirmed", "confirmed"),
                                 (SCA_TIER_VERSION_FIXED, "contradicted", "confirmed_then_ruled_out")):
        row, = stages.apply_policy(merged, projection, tmp_path / outcome, "adjudicate.apply_policy",
                                   sca_tiers={CLAIM.claim_id: tier} if tier else {},
                                   verifier_slots=SLOTS)["adjudications"]
        assert (row["state"], row["verifier_panel"]["outcome"]) == (state, outcome)
