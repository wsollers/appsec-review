"""A question says whether its answer depends on the callers of the named code."""
from __future__ import annotations

import json

import pytest

from appsec_review.inference import ModelResult
from appsec_review.inference.wire_codec import encode_request_for_wire
from appsec_review.owasp_workbench.evidence import component_evidence
from appsec_review.owasp_workbench.obligations import CALLER_RULES
from tests.unit.job_owasp_control_assessment.test_audit_assessment import PROFILE, unknown_turn
from tests.unit.job_owasp_control_assessment.test_request_code import HANDLER, _package
from tests.unit.job_owasp_control_assessment.test_reviewer_independence import run

COPY = ("void set_label(const char *text) {\n  char label[8];\n  strncpy(label, text, sizeof(label) - 1);\n"
        "  label[sizeof(label) - 1] = 0;\n}\n")


@pytest.mark.parametrize(("control", "kind"), [("V1.4.1", "local"), ("V8.3.1", "callers")])
def test_both_models_read_the_rule_of_the_question_and_only_that_rule(accepted, settings, tmp_path, control, kind):
    fixture = accepted({"src/label.cpp": COPY, "src/move.cpp": HANDLER},
                       languages={"src/label.cpp": "C++", "src/move.cpp": "C++"})
    evidence, _ = component_evidence(fixture.resolver, "api", fixture.files, settings)
    prompts = []

    def infer(request, **_):
        prompts.append((request.role, encode_request_for_wire(request)[0].task_input))
        return ModelResult(unknown_turn(request))

    run((fixture, _package(fixture, evidence, control), settings), tmp_path, infer,
        reviewer_profile={**PROFILE, "model": "another"})
    assert prompts
    for _, sent in prompts:
        assert sent["contract"]["caller_dependence"] == {kind: CALLER_RULES[kind]}
        assert f'"caller_dependence": "{kind}"' in json.dumps(sent)
