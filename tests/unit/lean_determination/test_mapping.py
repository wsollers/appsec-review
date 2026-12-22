"""Which claims get a statement, and why the others do not."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.claims import Alert, Claim
from appsec_review.lean.determination.identity import SourceLocation
from appsec_review.lean.determination.inventory import IncompleteUnit
from appsec_review.lean.determination.proposition import FrozenProposition, Property, check_proposition
from appsec_review.lean.determination.result import DeterminationResult
from tests.unit.lean_determination.examples import CLAIM_PLACE, FUNCTIONS, PATH, Target, claim, closed, lead
from tests.unit.lean_determination.scenes import NO_UB, SCALE, Scene, T, ensures

R, K, D = V.UndecidedReason, V.ModelErrorKind, V.DependencyKind
READ, PARSE, SERVE = FUNCTIONS
NEEDS = ("plain(p, n.toNat)",)
IN_READ = replace(CLAIM_PLACE, start_line=4, function="read_u16")


def about(rule: str | None = "CWE-125", target: Target = Target(), **changes: object) -> Claim:
    return claim(target, cwe=rule, hint=None, **changes)


def refused(result: FrozenProposition | DeterminationResult, reason: V.UndecidedReason, *parts: str) -> None:
    assert isinstance(result, DeterminationResult)
    closed(result)
    assert (result.outcome, result.undecided_reason) == (V.Outcome.UNDECIDED, reason), result.explanation
    for part in parts:
        assert part in f"{result.undecided_subject} {result.explanation}"


def test_memory_claim_becomes_one_proposition() -> None:
    scene, row = Scene.of(*NEEDS), about()
    frozen = closed(scene.frozen(row))
    assert check_proposition(frozen, row, scene.contract, scene.manifest) == ()
    assert frozen.claimed_error_kinds == (K.OUT_OF_BOUNDS_READ,)
    assert (frozen.model_functions, frozen.precondition_ids) == (("parse", "read_u16"), ("p0",))
    assert scene.frozen(row).to_dict() == frozen.to_dict()


@pytest.mark.parametrize("rule", ["CWE-306", "CWE-400", "CWE-862", "CWE-99999"])
def test_rule_without_an_honest_template_is_named(rule: str) -> None:
    asked = Property(T.GUARDED_EFFECT, effect="result.toInt = 0", guard="n.toNat ≥ 2")
    refused(Scene.of(*NEEDS).freeze(about(rule), asked), R.RULE_NOT_MAPPED, rule)


def test_an_alert_is_judged_by_its_own_rule() -> None:
    alert = Alert("CodeQL", "2", None, (), None, "cpp/no-such-rule", None, "warning", (), None, False, ())
    refused(Scene.of(*NEEDS).freeze(about("CWE-125", alert=alert)), R.RULE_NOT_MAPPED, "cpp/no-such-rule")


def test_claim_without_a_failure_needs_a_chosen_one() -> None:
    scene, kinds = Scene.of(*NEEDS), (K.OUT_OF_BOUNDS_READ,)
    refused(scene.freeze(lead(Target()), claimed_error_kinds=kinds), R.NO_CLAIMED_FAILURE)
    refused(scene.freeze(lead(Target()), derived_failure="reads past p"), R.PROPERTY_NOT_EXPRESSIBLE,
            "claimed_error_kinds")
    frozen = scene.frozen(lead(Target()), claimed_error_kinds=kinds, derived_failure="reads past p")
    assert frozen.mapping.derived_failure == "reads past p"
    refused(scene.freeze(about(), derived_failure="something else"), R.PROPERTY_NOT_EXPRESSIBLE, "derived_failure")


def test_choice_cannot_change_which_fault_is_claimed() -> None:
    refused(Scene.of(*NEEDS).freeze(about(), claimed_error_kinds=(K.NULL_DEREFERENCE,)),
            R.PROPERTY_NOT_EXPRESSIBLE, "out_of_bounds_read")


EXACT = "count.toNat * each.toNat"


@pytest.mark.parametrize(("rule", "text", "honest"), [
    ("CWE-190", f"result.toNat = {EXACT}", True),
    ("CWE-190", f"result.toNat ≥ {EXACT}", True),
    ("CWE-190", f"{EXACT} ≤ result.toNat", True),
    ("CWE-190", f"result.toInt ≠ 0 → result.toNat = {EXACT}", True),
    ("CWE-190", f"result.toNat ≤ {EXACT}", False),
    ("CWE-190", "result.toNat ≤ 1000", False),
    ("CWE-190", f"result.toNat = {EXACT} ∨ result.toInt = -1", True),
    ("CWE-190", f"result.toNat = {EXACT} ∨ count.toNat > 9", False),
    ("CWE-190", f"count.toNat < 9 → result.toNat = {EXACT}", False),
    ("CWE-190", f"result.toNat = {EXACT} ∨ result.toNat ≤ {EXACT}", False),
    ("CWE-190", f"(count.toNat < 9 → result.toNat = 0) ∧ result.toNat = {EXACT}", True),
    ("CWE-190", "result.toNat ≥ count.toNat - each.toNat", False),
    ("CWE-191", "result.toNat ≤ count.toNat - each.toNat", True),
    ("CWE-191", "result.toNat ≥ count.toNat - each.toNat", False),
    ("CWE-197", f"result.toNat ≥ {EXACT}", False),
], ids=["equal", "at-least", "turned", "conditional", "at-most", "constant", "error-code", "input-way-out",
        "input-condition", "weaker-way-out", "one-exact-part", "negative", "underflow", "underflow-at-least",
        "truncation-at-least"])
def test_wraparound_needs_a_property_that_a_wrapped_value_breaks(rule: str, text: str, honest: bool) -> None:
    """A wrapped product is smaller than the exact one, so "at most the exact product" would hide it."""
    result = Scene.of(parameters=SCALE).freeze(about(rule), ensures(text))
    if honest:
        assert isinstance(result, FrozenProposition), result.explanation
    else:
        refused(result, R.PROPERTY_NOT_EXPRESSIBLE, "exact")


def test_wraparound_is_not_answered_by_the_absence_of_undefined_behaviour() -> None:
    refused(Scene.of(parameters=SCALE).freeze(about("CWE-190"), NO_UB), R.PROPERTY_NOT_EXPRESSIBLE, "wraps around")


def test_fault_that_the_model_cannot_report_is_not_shown_absent() -> None:
    target = Target()
    scene = Scene.of(*NEEDS, target=target)
    manifest = replace(scene.manifest, functions=tuple(
        replace(row, possible_errors=()) for row in scene.manifest.functions))
    refused(replace(scene, manifest=manifest).freeze(about()), R.PROPERTY_NOT_EXPRESSIBLE, "no operation")


def test_null_claim_disputes_that_memory_never_runs_out() -> None:
    scene = Scene.of("allocations_succeed", possible_errors=(K.NULL_DEREFERENCE,))
    assert scene.frozen(about("CWE-476")).disputed_assumption_ids == ("caller-length",)


@pytest.mark.parametrize(("pin", "covered"), [
    (None, False), ((D.DIRECT_CALLERS, "read_u16"), True), ((D.TRANSITIVE_CALLERS, "read_u16"), True),
    ((D.PROGRAM, "program"), True), ((D.DIRECT_CALLERS, "parse"), False),
], ids=["none", "direct", "transitive", "program", "another-function"])
def test_claim_in_a_helper_needs_its_callers_recorded(pin: tuple[V.DependencyKind, str] | None, covered: bool) -> None:
    """Without the record, a caller added later would leave the decision standing."""
    result = Scene.of(*NEEDS, pin=pin).freeze(about(locations=(IN_READ,)))
    if covered:
        assert isinstance(result, FrozenProposition), result.explanation
    else:
        refused(result, R.FUNCTION_NOT_IN_SCOPE, "direct_callers of read_u16")


@pytest.mark.parametrize(("functions", "incomplete", "why"), [
    ((READ, PARSE, replace(SERVE, callees=("parse", "read_u16"))), (), "also called by serve"),
    ((replace(READ, address_taken=True), PARSE, SERVE), (), "through a pointer"),
    (FUNCTIONS, (IncompleteUnit("src/other.cpp", "does not compile"),), "did not compile"),
], ids=["second-caller", "function-pointer", "missing-unit"])
def test_claim_in_a_helper_needs_every_way_into_it_covered(functions: tuple, incomplete: tuple, why: str) -> None:
    target = Target(functions=functions, incomplete=incomplete)
    scene = Scene.of(*NEEDS, target=target, pin=(D.PROGRAM, "program"))
    refused(scene.freeze(about(target=target, locations=(IN_READ,))), R.FUNCTION_NOT_IN_SCOPE, why)


def test_every_claimed_place_has_to_be_covered() -> None:
    scene = Scene.of(*NEEDS)
    in_serve = replace(CLAIM_PLACE, start_line=24, function="serve")
    refused(scene.freeze(about(locations=(CLAIM_PLACE, in_serve))), R.FUNCTION_NOT_IN_SCOPE, "serve")
    nowhere = SourceLocation(PATH, 400, None, None, None, None)
    refused(scene.freeze(about(locations=(nowhere,))), R.CODE_NOT_TRACEABLE, f"{PATH}:400")


def test_function_has_to_be_target_code_with_a_complete_model() -> None:
    scene = Scene.of(*NEEDS)
    refused(scene.freeze(about(), function_id="serve"), R.FUNCTION_NOT_IN_SCOPE, "serve")
    generated = Scene.of(*NEEDS, compiler_generated=True)
    refused(generated.freeze(about()), R.FUNCTION_NOT_IN_SCOPE, "own source")
    target = Target(not_modeled=frozenset({"parse", "read_u16"}))
    refused(Scene.of(*NEEDS, target=target, model_symbol=None, result_type=None).freeze(about(target=target)),
            R.FUNCTION_NOT_MODELED, "parse", "asm at line 3")


def test_records_of_different_source_are_not_combined() -> None:
    refused(Scene.of(*NEEDS).freeze(about(target=Target("two"))), R.SNAPSHOT_MISMATCH, "contract")
    refused(Scene.of(*NEEDS).freeze(about(locations=())), R.INCOMPLETE_CLAIM, "location")


def test_choice_that_cannot_be_recorded_is_undecided() -> None:
    refused(Scene.of(*NEEDS).freeze(about(), disputed_assumption_ids=("no-such",)), R.PROPERTY_NOT_EXPRESSIBLE)
