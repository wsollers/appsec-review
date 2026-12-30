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
])
def test_an_ordinary_limitation_leaves_the_pass(limitation):
    assert unmet_condition.gap([limitation]) is None


def test_both_flows_tell_the_model_where_an_unshown_condition_goes(settings):
    assert "in assumptions" in unmet_condition.RULE.format(field="assumptions")
    contract = stage_contract(Stage.ASSESS, {"row": ["obligation"]}, settings)
    assert "in basis" in contract["unshown_condition"]
