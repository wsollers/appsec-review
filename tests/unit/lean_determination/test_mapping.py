"""Which claims get a statement, and why the others do not."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.claims import Alert, Claim, PropertyHint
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


@pytest.mark.parametrize("rule", ["CWE-306", "CWE-400", "CWE-862"])
def test_rule_without_an_honest_template_is_named(rule: str) -> None:
    asked = Property(T.GUARDED_EFFECT, effect="result.toInt = 0", guard="n.toNat ≥ 2")
    refused(Scene.of(*NEEDS).freeze(about(rule), asked), R.RULE_NOT_MAPPED, rule)


def test_an_alert_is_judged_by_its_own_rule() -> None:
    alert = Alert("CodeQL", "2", None, (), None, "cpp/no-such-rule", None, "warning", (), None, False, ())
    refused(Scene.of(*NEEDS).freeze(about("CWE-125", alert=alert)), R.RULE_NOT_MAPPED, "cpp/no-such-rule")


def test_claim_without_a_failure_needs_a_chosen_one() -> None:
    scene, kinds = Scene.of(*NEEDS), (K.OUT_OF_BOUNDS_READ,)
    refused(scene.freeze(lead(Target()), claimed_error_kinds=kinds), R.NO_CLAIMED_FAILURE)
    refused(scene.freeze(lead(Target()), derived_failure="reads past p", failure_classes=(V.FailureClass.OUT_OF_BOUNDS,)),
            R.PROPERTY_NOT_EXPRESSIBLE, "claimed_error_kinds")
    frozen = scene.frozen(lead(Target()), claimed_error_kinds=kinds, derived_failure="reads past p")
    assert frozen.mapping.derived_failure == "reads past p"
    refused(scene.freeze(about(), derived_failure="something else"), R.PROPERTY_NOT_EXPRESSIBLE, "derived_failure")


@pytest.mark.parametrize(("row", "asked", "choice"), [
    (about(None), NO_UB, {"claimed_error_kinds": (K.OUT_OF_BOUNDS_READ,)}),
    (about("CWE-20"), ensures("result.toNat = 0"), {}),
    (lead(Target()), NO_UB, {"claimed_error_kinds": (K.OUT_OF_BOUNDS_READ,), "derived_failure": "reads past p"}),
], ids=["words", "rule-without-failure", "lead"])
def test_without_a_rule_the_author_has_to_name_the_kind_of_failure(row: Claim, asked: Property, choice: dict) -> None:
    scene = Scene.of(*NEEDS)
    scene.frozen(row, asked, **choice)
    refused(scene.freeze(row, asked, failure_classes=(), **choice), R.NO_CLAIMED_FAILURE, "the author finds no failure")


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
    ("CWE-190", "result.toNat = total(i, 4, count.toNat * i if i < each.toNat)", True),
    ("CWE-190", "result.toNat = total(i, 4, count.toNat * i if i < result.toNat)", False),
    ("CWE-190", "result.toNat ≥ total(i, 4, count.toNat - i)", False),
    ("CWE-191", "result.toNat ≤ count.toNat - each.toNat", True),
    ("CWE-191", "result.toNat ≥ count.toNat - each.toNat", False),
    ("CWE-197", f"result.toNat ≥ {EXACT}", False),
], ids=["equal", "at-least", "turned", "conditional", "at-most", "constant", "error-code", "input-way-out",
        "input-condition", "weaker-way-out", "one-exact-part", "negative", "sum", "sum-chosen-by-the-result", "negative-sum",
        "underflow", "underflow-at-least",
        "truncation-at-least"])
def test_wraparound_needs_a_property_that_a_wrapped_value_breaks(rule: str, text: str, honest: bool) -> None:
    """A wrapped product is smaller than the exact one, so "at most the exact product" would hide it."""
    result = Scene.of(parameters=SCALE).freeze(about(rule), ensures(text))
    if honest:
        assert isinstance(result, FrozenProposition), result.explanation
    else:
        refused(result, R.PROPERTY_NOT_EXPRESSIBLE, "exact")


@pytest.mark.parametrize(("sign", "honest"), [("=", True), ("≥", True), ("≤", False)], ids=["equal", "at-least", "at-most"])
def test_wraparound_in_each_element_needs_the_exact_value_too(sign: str, honest: bool) -> None:
    result = Scene.of(*NEEDS).freeze(about("CWE-190"), ensures(f"every(i, 4, u8(out + i) {sign} old(u8(p + i)) + 1)"))
    if honest:
        assert isinstance(result, FrozenProposition), result.explanation
    else:
        refused(result, R.PROPERTY_NOT_EXPRESSIBLE, "exact")


@pytest.mark.parametrize(("text", "warned"), [
    ("unchanged(out, 1)", False), ("result.toInt ≠ 0 → u8(out) > 0", True), ("result.toNat = old(u8(p))", False),
], ids=["unchanged", "output-only", "input"])
def test_property_that_names_no_input_is_accepted_and_pointed_out(text: str, warned: bool) -> None:
    result = Scene.of(*NEEDS).freeze(about(None), ensures(text))
    assert isinstance(result, FrozenProposition), result.explanation
    assert any("does not depend on any input" in line for line in result.reading) is warned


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


THROWS = Property(T.NO_UNDEFINED_BEHAVIOR, may_throw=True)
GRANTS = Property(T.GUARDED_EFFECT, effect="result.toInt = 0", guard="n.toNat ≥ 2", may_throw=True)


def test_accepting_an_exception_is_part_of_the_frozen_statement() -> None:
    scene, row = Scene.of(*NEEDS), about()
    plain, chosen = scene.frozen(row), closed(scene.frozen(row, THROWS))
    assert not plain.property.may_throw and chosen.property.may_throw
    assert plain.ref != chosen.ref and plain.statement.source != chosen.statement.source
    assert check_proposition(chosen, row, scene.contract, scene.manifest) == ()
    with pytest.raises(ValueError, match="not what its property"):
        scene.reading(row, replace(chosen, property=NO_UB))


@pytest.mark.parametrize(("rule", "changes", "why"), [
    ("CWE-248", {}, "CWE-248"),
    ("CWE-617", {}, "CWE-617"),
    ("CWE-703", {}, "CWE-703"),
    ("CWE-755", {}, "CWE-755"),
    ("CWE-400", {"alert": Alert("CodeQL", "2", None, (), None, "cpp/data-decompression-bomb", None, "warning", (),
                                None, False, ())}, "CWE-400"),
    ("CWE-125", {"statement": "A short packet makes parse throw std::out_of_range."}, "throw"),
    ("CWE-125", {"statement": "Nothing catches the length_error for a long packet."}, "length_error"),
    ("CWE-125", {"title": "Reachable assertion in parse"}, "assert"),
    ("CWE-125", {"statement": "parse should never throw."}, "throw"),
    (None, {"statement": "A short packet crashes the server."}, "crash"),
    (None, {"statement": "A short packet is a denial of service."}, "denial of service"),
    (None, {"property_class": "availability"}, "availability"),
    (None, {"statement": None}, "names no failure"),
    ("CWE-20", {"statement": None}, "names no failure"),
    ("CWE-20", {"statement": "A bad length terminates the process."}, "terminates"),
], ids=lambda value: value if isinstance(value, str) and value.startswith("CWE") else "")
def test_exception_is_not_accepted_when_it_could_be_the_failure(rule: str | None, changes: dict, why: str) -> None:
    row = about(rule, **changes)
    row = replace(row, hint=PropertyHint((T.GUARDED_EFFECT,), (), "chosen"))
    derived = {"derived_failure": "parse accepts a short packet"} if row.statement is None else {}
    refused(Scene.of(*NEEDS).freeze(row, GRANTS, **derived), R.PROPERTY_NOT_EXPRESSIBLE, "may_throw", why)


@pytest.mark.parametrize(("rule", "asked", "statement"), [
    ("CWE-125", THROWS, "A short packet makes parse read past the buffer, which can crash the server."),
    ("CWE-125", THROWS, "parse reads past the buffer. It does not throw an exception for a short packet."),
    ("CWE-20", replace(ensures("result.toInt = 0 → n.toNat ≥ 2"), may_throw=True),
     "parse accepts a packet without a check of its length."),
    (None, GRANTS, "parse accepts a short packet instead of throwing."),
], ids=["crash-of-a-bad-read", "missing-throw", "missing-check", "no-rule"])
def test_exception_is_accepted_when_the_claimed_failure_is_something_else(
        rule: str | None, asked: Property, statement: str) -> None:
    changes = {} if rule else {"claimed_error_kinds": ()}
    result = Scene.of(*NEEDS).freeze(about(rule, statement=statement), asked, **changes)
    assert isinstance(result, FrozenProposition), result.explanation
    assert result.property.may_throw


def test_crash_can_be_the_exception_when_the_claim_is_not_undefined_behaviour() -> None:
    asked = Property(T.BOUNDED_OUTPUT, measure="allocated()", bound="100", may_throw=True)
    scene = Scene.of(*NEEDS)
    assert isinstance(scene.freeze(about("CWE-789", statement="The size is not checked."), asked), FrozenProposition)
    refused(scene.freeze(about("CWE-789", statement="A large size crashes the server."), asked),
            R.PROPERTY_NOT_EXPRESSIBLE, "may_throw", "crash")


STOPS = Property(T.NO_UNDEFINED_BEHAVIOR, may_abort=True)
STOPPING = Scene.of(*NEEDS, possible_errors=tuple(sorted(K))).ending("assert_failed")


def test_accepting_a_stop_is_part_of_the_frozen_statement() -> None:
    row = about()
    plain, chosen = STOPPING.frozen(row), closed(STOPPING.frozen(row, STOPS))
    assert not plain.property.may_abort and chosen.property.may_abort
    assert plain.ref != chosen.ref and plain.statement.source != chosen.statement.source
    assert any("THE PROGRAM MAY STOP" in line for line in chosen.reading)
    assert check_proposition(chosen, row, STOPPING.contract, STOPPING.manifest) == ()


BOMB = Alert("CodeQL", "2", None, (), None, "cpp/data-decompression-bomb", None, "warning", (), None, False, ())


@pytest.mark.parametrize(("rule", "changes", "why"), [
    ("CWE-248", {}, "CWE-248"),
    ("CWE-617", {}, "CWE-617"),
    ("CWE-755", {}, "CWE-755"),
    ("CWE-789", {}, "CWE-789"),
    ("CWE-409", {"alert": BOMB}, "CWE-409"),
    (None, {"alert": BOMB}, "about exhaustion"),
    ("CWE-125", {"statement": "A short packet makes parse read past the buffer, which can crash the server."}, "crash"),
    ("CWE-125", {"statement": "A short packet takes the whole server down."}, "takes the whole server down"),
    ("CWE-125", {"statement": "A short packet causes a segfault."}, "segfault"),
    ("CWE-125", {"title": "Reachable dbg_assert in parse"}, "assert"),
    ("CWE-125", {"statement": "Nothing catches the length_error for a long packet."}, "length_error"),
    (None, {"property_class": "availability"}, "availability"),
    (None, {"statement": None}, "names no failure"),
    ("CWE-20", {"statement": None}, "names no failure"),
], ids=lambda value: value if isinstance(value, str) and value.startswith("CWE") else "")
def test_stop_is_not_accepted_when_it_could_be_the_failure(rule: str | None, changes: dict, why: str) -> None:
    row = replace(about(rule, **changes), hint=PropertyHint((T.GUARDED_EFFECT,), (), "chosen"))
    derived = {"derived_failure": "parse accepts a short packet"} if row.statement is None else {}
    result = STOPPING.freeze(row, replace(GRANTS, may_throw=False, may_abort=True), **derived)
    refused(result, R.STOP_NOT_ACCEPTED, "may_abort", why)
    assert result.undecided_subject == STOPPING.frozen(about()).function_id


@pytest.mark.parametrize(("rule", "kind"), [
    ("CWE-476", K.NULL_DEREFERENCE), ("CWE-369", K.DIVISION_BY_ZERO)], ids=["null", "zero"])
def test_stop_is_no_answer_to_a_failure_that_only_stops_the_program(rule: str, kind: V.ModelErrorKind) -> None:
    row = about(rule, statement="A short packet leads here with a bad value.")
    assert isinstance(STOPPING.freeze(row), FrozenProposition)
    refused(STOPPING.freeze(row, STOPS), R.STOP_NOT_ACCEPTED, "may_abort", kind.value)


@pytest.mark.parametrize(("rule", "asked", "statement"), [
    ("CWE-125", STOPS, "A short packet makes parse read past the buffer."),
    ("CWE-787", STOPS, "A long packet makes parse write past the output, which can run code of the sender."),
    ("CWE-20", replace(ensures("result.toInt = 0 → n.toNat ≥ 2"), may_abort=True),
     "parse accepts a packet without a check of its length."),
], ids=["read", "write", "missing-check"])
def test_stop_is_accepted_when_the_claimed_failure_is_something_else(
        rule: str, asked: Property, statement: str) -> None:
    result = STOPPING.freeze(about(rule, statement=statement), asked)
    assert isinstance(result, FrozenProposition), result.explanation
    assert result.property.may_abort


STARTING = Scene.of(*NEEDS, possible_errors=tuple(sorted(K)), outside={
    "execv": ("i32 (ptr, ptr)", "returns or ends; ensures result.toInt = -1")})


@pytest.mark.parametrize(("rule", "statement", "why"), [
    ("CWE-20", "A packet makes parse start another program.", "'start'"),
    ("CWE-20", "parse accepts a packet without a check, and its text ends up in a command.", "'command'"),
    ("CWE-20", "The arguments of execv come from the packet.", "'execv'"),
    ("CWE-20", "parse accepts a packet without a check of its length.", None),
    ("CWE-347", "parse accepts a packet without a check of its signature.", None),
])
def test_starting_another_program_is_not_a_proper_end_when_it_could_be_the_failure(
        rule: str, statement: str, why: str | None) -> None:
    asked = replace(GRANTS, may_throw=False, may_abort=True)
    row = replace(about(rule, statement=statement), hint=PropertyHint((T.GUARDED_EFFECT,), (), "chosen"))
    if why is None:
        assert isinstance(STARTING.freeze(row, asked), FrozenProposition)
    else:
        refused(STARTING.freeze(row, asked), R.STOP_NOT_ACCEPTED, "may_abort: ", why, "execv ends this program")
    assert isinstance(STARTING.freeze(row, replace(asked, may_abort=False)), FrozenProposition)
    assert isinstance(STOPPING.freeze(row, asked), FrozenProposition)


def test_starting_another_program_is_not_a_proper_end_for_a_rule_about_it() -> None:
    row = replace(about("CWE-426", statement="A packet is used without a check."),
                  hint=PropertyHint((T.GUARDED_EFFECT,), (), "chosen"))
    asked = replace(GRANTS, may_throw=False, may_abort=True)
    refused(STARTING.freeze(row, asked), R.STOP_NOT_ACCEPTED, "may_abort: CWE-426 is about what a program starts")


def releasing(needs: str = "") -> Scene:
    return Scene.of(*NEEDS, possible_errors=tuple(sorted(K)), outside={
        "fclose": ("i32 (ptr)", f"returns{needs}; releases arg1"), "clock": ("i64 ()", "returns")})


@pytest.mark.parametrize("needs", ["", "; requires from_heap(arg1)", "; requires from_malloc(arg1)"],
                         ids=["open", "heap", "malloc"])
@pytest.mark.parametrize(("rule", "statement", "why"), [
    ("CWE-762", "A packet leads to undefined behaviour.", "CWE-762"),
    ("CWE-763", "A packet leads to undefined behaviour.", "CWE-763"),
    ("CWE-590", "A packet leads to undefined behaviour.", "CWE-590"),
    (None, "parse closes with fclose a file that popen opened, which is a mismatched release.", "mismatch"),
    (None, "parse uses the wrong function to release the handle.", "wrong function to release"),
    (None, "parse frees a pointer to the stack.", "frees a pointer to the stack"),
    (None, "parse passes a pointer that was not allocated on the heap to fclose.", "not allocated on the heap"),
    (None, "The handle was opened with popen.", "opened with"),
    (None, "parse calls fclose instead of pclose.", "instead of"),
    ("CWE-415", "The pointer may be into the middle of the buffer when it is freed.", "middle"),
    (None, "A packet makes parse pass a pointer that it must not pass to fclose.", "does not say that it is a second one"),
])
def test_wrong_way_to_release_is_not_judged_by_a_clause_that_does_not_check_it(
        rule: str | None, statement: str, why: str, needs: str) -> None:
    row = replace(about(rule, statement=statement), hint=PropertyHint((T.NO_UNDEFINED_BEHAVIOR,), (K.INVALID_FREE,), "chosen"))
    result = releasing(needs).freeze(row)
    refused(result, R.DISPUTED_ASSUMPTION, why, "fclose is outside the model")
    assert result.undecided_subject == "external:fclose"
    assert isinstance(Scene.of(*NEEDS, possible_errors=tuple(sorted(K))).freeze(row), FrozenProposition)


@pytest.mark.parametrize(("rule", "statement"), [
    ("CWE-415", "A packet makes parse release the same pointer on two paths."),
    (None, "A packet makes parse free the pointer twice."),
    ("CWE-416", "A packet makes parse use the buffer after fclose released it."),
    ("CWE-125", "A short packet makes parse read past the buffer."),
])
def test_other_failures_can_be_judged_although_something_is_released(rule: str | None, statement: str) -> None:
    row = about(rule, statement=statement)
    if rule is None:
        row = replace(row, hint=PropertyHint((T.NO_UNDEFINED_BEHAVIOR,), (K.INVALID_FREE,), "chosen"))
    result = releasing("; requires from_heap(arg1)").freeze(row)
    assert isinstance(result, FrozenProposition), result.explanation


@pytest.mark.parametrize("rule", ["CWE-590", "CWE-761", "CWE-762", "CWE-763"])
def test_a_rule_about_the_wrong_way_to_release_needs_a_kind_and_a_clause_that_checks_it(rule: str) -> None:
    row, faults = about(rule), (K.INVALID_FREE,)
    refused(releasing().freeze(row, failure_classes=(), claimed_error_kinds=faults), R.NO_CLAIMED_FAILURE)
    refused(releasing().freeze(row, claimed_error_kinds=faults), R.DISPUTED_ASSUMPTION, "fclose")
