"""A pass whose own limitation names what it still depends on is no pass."""
from __future__ import annotations

import pytest

from appsec_review.owasp_workbench import unmet_condition
from appsec_review.owasp_workbench.assessment import accept_obligations
from appsec_review.owasp_workbench.stages import Stage, stage_contract

from .test_subject_acceptance import SQL, package_for, proposal_for


@pytest.mark.parametrize("limitation", [
    "The loop over count indexing slots[i] lacks a MAX_SLOTS check inside Copy (SetCount clamps externally).",
    "Line 12 indexes scale[kind] using the loaded kind without a bounds check against KIND_COUNT.",
    "size + 1 uses unchecked 32-bit unsigned addition.",
    "The body of Session::LastOptions is not shown and is relied on to return only what was sent to this user.",
    "Rejection of negative amounts depends on the configured minimum being positive.",
    "Boundedness relies on callers supplying the true capacity.",
    "Assumes that callers bound the size.",
    "The write is in range; this holds only if the caller has checked the length.",
    "The copy fits provided that the index is below capacity.",
    "The count is assumed to be within the array.",
    "Authorization depends on the dispatcher.",
    "The index never reaches the length check.",
    "The write runs without a bounds check, which is required.",
    "There is no explicit capacity check, and the count is never above the limit only because callers clamp it.",
    "No explicit bounds check is needed, the callers clamp the index.",
    "No bounds check is needed if callers clamp the index.",
    "A length check is not required as long as the sender limits it.",
    "The loop is safe only if the index is in range.",
    "The lookup is outside the retrieved source; the product has no explicit overflow guard.",
    "The product has no explicit overflow guard; its use is outside of the shown code.",
])
def test_a_pass_that_names_an_unmet_condition_stays_open(accepted, limitation):
    boundary = accepted({"app.py": SQL})
    item = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    package = package_for(item)
    result = accept_obligations(package, proposal_for(
        package, item["reference"], limitations=["Tests were not run.", limitation]), boundary.resolver)[0]
    assert result["outcome"] == "cannot_verify"
    assert [gap for gap in result["gaps"] if limitation in gap]
    failed = accept_obligations(package, proposal_for(
        package, item["reference"], "not_satisfied", limitations=[limitation]), boundary.resolver)[0]
    assert failed["outcome"] == "not_satisfied"


@pytest.mark.parametrize("limitation", [
    "The possible caller Dispatch is not relied on.",
    "The body of Validate is not shown; Execute enforces the bound itself before the copy.",
    "The caller's buffer size is not shown but is checked against the length in line 4.",
    "A missing null check of the other parameter is a separate concern outside this question.",
    "The other loop has no bounds check, which is unrelated to this copy.",
    "Only the static source was assessed; runtime configuration is not known.",
    "An allocation failure is not handled.",
    "No explicit overflow check is needed because both operands are 8-bit.",
    "The index is never out of range: it is clamped.",
    "The length does not exceed the limit of the buffer.",
    "The index never reaches the array limit.",
    "The conclusion does not rely on callers checking the size.",
    "The result does not depend on callers.",
    "The assessment relies solely on checks inside Execute.",
    "Assumes that the name is a non-null, NUL-terminated string.",
    "No size is assumed.",
    "Callers are not shown, but the conclusion depends only on the constant size in line 4.",
    "The loop continues only while the index is in range.",
    "Two virtual calls are not part of the capacity check of the copy.",
    "Possible callers are not relied upon because the bound is enforced in the constructor.",
    "The product is computed without an overflow check (arithmetic, not BOLA).",
    "The length of the name lacks validation, which is an input concern rather than object authorization.",
    "The product has no explicit overflow guard, which is outside this question.",
    "No bounds check is needed because both operands are 8-bit.",
])
def test_an_ordinary_limitation_leaves_the_pass(limitation):
    assert unmet_condition.gap([limitation]) is None


@pytest.mark.parametrize(("limitation", "stands"), [
    ("Assumes that the size is bounded; it is checked in line 3.", True),
    ("Assumes that the size is bounded; it is checked in lines 3-30.", False),
    ("Assumes that the size is bounded; it is not checked in line 3.", False),
    ("Assumes that the size is bounded; Copy checks it.", True),
    ("Assumes that the size is bounded; it is clamped in Copy().", True),
    ("Assumes that the size is bounded; Resize checks it.", False),
    ("Lacks a MAX_SLOTS check; Copy clamps externally.", False),
    pytest.param(f"Assumes that the size is bounded; it is checked in line {'9' * 5000}.", False, id="endless-line"),
    pytest.param(f"Assumes that the size is bounded; it is checked in lines 3-{'9' * 5000}.", False, id="endless-range"),
    ("The function has no explicit bounds check on the index; the pointer is checked in line 3.", False),
    ("There is no explicit capacity check on the count. Copy checks the pointer first.", False),
    ("The function has no explicit bounds check on the index; the count is checked in line 3.", False),
    ("The function has no explicit bounds check on the index and assumes that the size is bounded; the size is checked in "
     "line 3.", False),
    ("Assumes that the size is bounded. Assumes that the index is bounded; it is checked in line 3.", False),
    ("Assumes that the size is bounded; it is checked in line 3 only in debug builds.", False),
    ("The function has no explicit bounds check on the slot index; the table index is checked in line 3.", False),
    ("The function has no explicit bounds check on the index; the index is checked in line 3.", True),
    ("There is no explicit capacity check on the count. Copy checks the count first.", True),
    ("The function has no explicit bounds check on the count; the count is checked against zero in line 3.", False),
    ("The function has no explicit bounds check on the count; the count is checked for alignment in line 3.", False),
    ("The function has no explicit bounds check on the count; the count is checked against the source length in line 3.",
     False),
    ("The function has no explicit bounds check on the count; the count is checked in one branch in line 3.", False),
    ("The function has no explicit bounds check on the count; the count is checked once the write is done in line 3.",
     False),
    ("Assumes that the size is bounded; neither Fill nor Copy checks the size.", False),
    ("Assumes that the size and the index are bounded; it is checked in line 3.", False),
    ("Assumes that the flags of the caller are valid; the flags are checked in line 3.", False),
])
def test_a_condition_that_the_cited_code_enforces_is_met(limitation, stands):
    assert (unmet_condition.gap([limitation], lines=[(2, 9)], names=["Store::Copy"]) is None) is stands


@pytest.mark.parametrize("outcome", ["satisfied", "not_applicable"])
def test_a_condition_in_the_cited_code_of_an_answer_is_met(accepted, outcome):
    boundary = accepted({"app.py": SQL})
    item = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    package = package_for(item)
    line = item["reference"]["locator"]["lines"][0]
    for where, expected in ((f"line {line}", outcome), ("line 9000", "cannot_verify")):
        result, *_ = accept_obligations(package, proposal_for(
            package, item["reference"], outcome, supporting=[item["reference"]], contradictory=[], limitations=[
                f"Assumes that callers bound the size, which is checked in {where}."]), boundary.resolver)
        assert result["outcome"] == expected


def test_both_flows_tell_the_model_where_an_unshown_condition_goes(settings):
    assert "in assumptions" in unmet_condition.RULE.format(field="assumptions")
    contract = stage_contract(Stage.ASSESS, {"row": ["obligation"]}, settings)
    assert "in basis" in contract["unshown_condition"]
