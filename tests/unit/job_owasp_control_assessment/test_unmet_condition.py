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
    # That the same sentence plays a missing check down counts for nothing.
    "The clamp is not part of the retrieved code, so the length check cannot be confirmed.",
    "The bounds check is not part of the shown code.",
    "The function relies on its callers to check the length rather than doing an overflow check.",
    "The caller's buffer size is not shown but is checked against the length in line 4.",
    "The other loop has no bounds check, which is unrelated to this copy.",
    "The product has no explicit overflow guard, which is outside this question.",
    "The product is computed without an overflow check (arithmetic, not BOLA).",
    "No bounds check is needed because both operands are 8-bit.",
    "The function has no explicit bounds check on the index; the index is checked in line 3.",
    "Assumes that the size is bounded; Copy checks it.",
    "The pointer is not null-checked and the length is not checked (null dereference, not a buffer overflow).",
    "The table is freed without a bounds check on the index, causing a use-after-free, not a buffer overflow.",
    "pName is not null-checked in Copy, and callers have to check the length.",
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
    "A missing null check of the other parameter is a separate concern outside this question.",
    "Only the static source was assessed; runtime configuration is not known.",
    "An allocation failure is not handled.",
    "The length does not exceed the limit of the buffer.",
    "The index never reaches the array limit.",
    "The result does not depend on callers.",
    "The assessment relies solely on checks inside Execute.",
    "Assumes that the name is a non-null, NUL-terminated string.",
    "Callers are not shown, but the conclusion depends only on the constant size in line 4.",
    "The clamp is part of the retrieved code.",
    "The bounds check is part of the shown code.",
    "The function checks the length before the copy.",
    "pName is not null-checked in Copy.",
])
def test_an_ordinary_limitation_leaves_the_pass(limitation):
    assert unmet_condition.gap([limitation]) is None


@pytest.mark.parametrize("rationale, stands", [
    ("Copy writes 8 bytes. The clamp is not part of the retrieved code, so the length check cannot be confirmed.", False),
    ("The bounds check is not part of the shown code.", False),
    ("The bounds check is part of the shown code.", True),
    ("The copy fits as long as the index is below capacity.", False),
    ("The copy fits because the index is below capacity.", True),
    ("The copy fits, provided the index is in range.", False),
    ("It stores the kernel-provided handle with its fixed size.", True),
    ("Assumes that the sender bounds the size.", False),
    ("The code sets the size itself.", True),
    ("The table is a constant, and no loop checks a count here.", True),
])
def test_a_condition_in_the_rationale_counts_too(accepted, rationale, stands):
    boundary = accepted({"app.py": SQL})
    item = boundary.resolver.materialize(boundary.files[0].identity, component_id="api")
    package = package_for(item)
    result = accept_obligations(package, proposal_for(
        package, item["reference"], rationale=rationale), boundary.resolver)[0]
    assert result["outcome"] == ("satisfied" if stands else "cannot_verify"), result["gaps"]


def test_both_flows_tell_the_model_where_an_unshown_condition_goes(settings):
    assert "in assumptions" in unmet_condition.RULE.format(field="assumptions")
    contract = stage_contract(Stage.ASSESS, {"row": ["obligation"]}, settings)
    assert "in basis" in contract["unshown_condition"]
