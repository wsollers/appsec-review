"""Answers that hold only while a build option or a runtime setting has its shipped value."""
from __future__ import annotations

import pytest

from appsec_review.inference import ModelResult
from appsec_review.owasp_workbench import assessment, missing_source, named_code, side_context, switches
from tests.unit.job_owasp_control_assessment.test_disputed_leads import judged, review_all
from tests.unit.job_owasp_control_assessment.test_earlier_failures import failed_before  # noqa: F401
from tests.unit.job_owasp_control_assessment.test_missing_source import CLASSES, undecided
from tests.unit.job_owasp_control_assessment.test_missing_source import whole as over
from tests.unit.job_owasp_control_assessment.test_reviewer_independence import case, run  # noqa: F401
from tests.unit.job_owasp_control_assessment.test_second_failure_check import CHECKER
from tests.unit.job_owasp_control_assessment.test_whole_source import whole

ASKED = """bool Trade::Run(int id) {
    if (CheckEnabled(id) && !IsOwner(id)) return false;
    if (bStrict) Audit(id);
#if WITH_LIMITS
    if (id > LIMIT) return false;
#endif
    Move(id);
    return true;
}
"""
FILES = {"trade.cpp": ASKED, "checks.cpp": """static const int kSwitchedOff[] = { 3, 4 };
bool CheckEnabled(int id) {
    for (int off : kSwitchedOff) if (off == id) return false;
    return true;
}
""", "settings.cpp": "static bool bStrict = true;\n", "build.h": "#define WITH_LIMITS 1\n"}
SAYS = "The check is only made if CheckEnabled is enabled. The setting bStrict is not shown. WITH_LIMITS is a build option."


def found(said=SAYS, files=(), names=("CheckEnabled", "bStrict", "WITH_LIMITS")):
    return switches.entries(whole({**FILES, **dict(files)}), [ASKED], said=said, names=names, own="Trade", hide=lambda text: text)


def test_a_switch_is_given_with_what_the_source_sets_it_to():
    function, values, *others = found()
    assert (function["kind"], function["name"], function["path"]) == ("switch", "CheckEnabled", "checks.cpp")
    assert (values["kind"], values["name"]) == ("named_code", "kSwitchedOff") and "{ 3, 4 }" in values["text"]
    setting = next(entry for entry in others if entry["name"] == "bStrict")
    option = next(entry for entry in others if entry["name"] == "WITH_LIMITS")
    assert setting["kind"] == option["kind"] == "switch" and "true" in setting["text"]
    assert option["definitions"][0]["definition"].split()[-1] == "1"


@pytest.mark.parametrize(("said", "files"), [
    ("CheckEnabled is enabled.", {"other.cpp": "bool CheckEnabled(int id) { return false; }\n"}),  # which one is shipped?
    ("The setting bStrict is not shown.", {"settings.cpp": "extern bool bStrict;\n"}),
    ("The setting bStrict is not shown.", {"settings.cpp": "static bool bStrict = ReadIt();\n"}),
    ("The setting bStrict is not shown.", {"other.cpp": "#define DECIDE(name) bool name = false;\nDECIDE(bStrict)\n"}),
    ("bStrict is not shown.", {}),  # not spoken of as a switch
    ("The setting bOther is not shown.", {"other.cpp": "static bool bOther = true;\n"}),  # decides nothing in the asked function
    ("WITH_LIMITS is a build option.", {"build.h": "\n"}),
    ("WITH_LIMITS is a build option.", {"build.h": "#ifdef FULL\n#define WITH_LIMITS 1\n#else\n#define WITH_LIMITS 0\n#endif\n"}),
], ids=["two", "declared", "computed", "by-macro", "no-switch", "elsewhere", "build-files", "two-builds"])
def test_what_is_no_switch_with_one_shipped_value_is_not_given(said, files):
    assert found(said, files, names=("CheckEnabled", "bStrict", "bOther", "WITH_LIMITS")) == []


def test_only_a_line_feed_ends_the_line_that_a_switch_decides():
    source = whole({"settings.cpp": "static bool bStrict = true;\n"})
    entry, = switches.entries(source, ["if (Ready() \f&& bStrict) Run();"], said="The setting bStrict is on.", names=["bStrict"],
                              own="", hide=str)
    assert entry["name"] == "bStrict"


def test_further_switches_are_named_without_their_code():
    names = [f"bSwitch{number}" for number in range(switches.MAX_SWITCHES + 2)]
    source = whole({"settings.cpp": "".join(f"static bool {name} = true;\n" for name in names)})
    found = switches.entries(source, [f"if ({' && '.join(names)}) Run();"], said=" ".join(f"The setting {name} is on." for name in names),
                             names=names, own="", hide=str)
    assert [entry["name"] for entry in found] == names and {entry["kind"] for entry in found} == {"switch"}
    assert [switches.has_code(entry) for entry in found] == [True] * switches.MAX_SWITCHES + [False] * 2


def test_an_undecided_answer_that_speaks_of_a_switch_gets_it_once(monkeypatch):
    monkeypatch.setitem(CLASSES, "app/b.cpp", "bool Own::run(int id) {\n    if (!CheckEnabled(id)) return true;\n}\n")
    monkeypatch.setitem(CLASSES, "app/checks.cpp", "bool CheckEnabled(int id) { return id != 3; }\n")
    proposal, packages, source = undecided("The check is skipped if CheckEnabled is disabled, which is not shown.")

    def given(*transcript):
        return missing_source.missing_definitions(proposal, packages, {}, open_source=source, listed=(),
                                                  transcript=transcript, whole=over(source, tuple(CLASSES)))
    entry, = given()
    assert (entry["kind"], entry["name"], entry["obligation_ids"]) == ("switch", "CheckEnabled", ["o"])
    assert given({"definitions": [entry]}) == []
    rule = side_context.rule([entry])
    assert "`Holds only while NAME is as shipped.`" in rule
    assert "as shipped" not in side_context.rule([{**entry, "kind": named_code.NAMED_CODE}])


HOLDS = "Holds only while `CheckEnabled` is as shipped."


def answers(case, limitations, outcome="satisfied", other="satisfied", served=None):  # noqa: F811
    """The answers of both models, with these limitations of the first question by role."""
    verdicts = {"control_assessor": [outcome] + ["satisfied"] * 3, "independent_reviewer": [other] + ["satisfied"] * 3}
    first = next(item["obligation_id"] for item in case[1]["proof_obligations"] if item["supported"])
    infer = judged(case, verdicts)

    def with_limits(request, **about):
        result = infer(request, **about)
        for row in result.proposal["results"]:
            for item in row["obligations"]:
                if item["obligation_id"] == first:
                    item["limitations"] = list(limitations.get(request.role, ()))
        return ModelResult(result.proposal, served_model=served or request.model)
    return with_limits


def judge(case, tmp_path, limitations, *, entry=None, checker=None, **about):  # noqa: F811
    package = case[1]
    item = next(item for item in package["proof_obligations"] if item["supported"])
    given = {"kind": "switch", "name": "CheckEnabled", "path": "checks.cpp", "lines": [2, 5], "text": "bool CheckEnabled() {...}",
             "primary_evidence_ids": item["evidence_ids"][:1], **(entry or {})}
    package["call_context"] = {"rule": "linked", "links": [], **(package.get("call_context") or {}), "context": [given]}
    row, = run(case, tmp_path, answers(case, limitations, **about), failure_profile=checker, **review_all(case))["results"]
    return row, next(answer for answer in row["obligations"] if answer["obligation"]["obligation_id"] == item["obligation_id"])


BOTH = {"control_assessor": [HOLDS], "independent_reviewer": [HOLDS]}


@pytest.mark.parametrize("limitations", [
    {"control_assessor": [HOLDS]}, {"independent_reviewer": [HOLDS]}, {}], ids=["assessor", "reviewer", "none"])
def test_a_switch_that_a_model_does_not_name_leaves_the_question_open(case, tmp_path, limitations):  # noqa: F811
    row, answer = judge(case, tmp_path, limitations)
    assert answer["final_outcome"] == row["status"] == "cannot_verify"


def test_a_switch_as_shipped_is_a_result_of_its_own_and_no_pass(case, tmp_path):  # noqa: F811
    row, answer = judge(case, tmp_path, {**BOTH, "independent_reviewer": ["Read from the text. " + HOLDS]})
    assert answer["final_outcome"] == answer["disposition"] == "depends_on_switch"
    assert answer["depends_on_switch"] == ["CheckEnabled"] and not answer["evidence_requests"]
    assert row["status"] == "cannot_verify" and row["coverage_completeness"] == "partial"
    assert row["verification_status"] == "unresolved" and not row["lead_eligible"]
    assert switches.HOLDS_AS_SHIPPED + "CheckEnabled" in row["gaps"]


@pytest.mark.parametrize("questions", [1, 2])
def test_a_row_with_such_an_answer_is_not_satisfied(case, tmp_path, questions):  # noqa: F811
    package = case[1]
    package["proof_obligations"] = [item for item in package["proof_obligations"] if item["supported"]][:questions]
    row, _ = judge(case, tmp_path, {}, entry={"primary_evidence_ids": []})
    assert row["status"] == "satisfied"
    row, _ = judge(case, tmp_path / "limited", BOTH)
    assert row["status"] == "cannot_verify" and row["coverage_completeness"] == "partial"
    assert f"1 {assessment.SOME_DEPEND_ON_SWITCH}" in row["gaps"] and assessment.CONTROL_UNRESOLVED not in row["gaps"]


@pytest.mark.parametrize("limitation, open_", [
    ("Safe only if kEnableLimits keeps its default value.", True),
    ("Holds only in shipping builds.", True),
    ("Only correct when WITH_LIMITS is 1.", True),
    ("Holds while the setting is on.", True),
    ("kEnableLimits has a default value.", False),
    ("The shipping build was read.", False),
    ("WITH_LIMITS is 1 in the shown file.", False),
    ("The copy is correct when the count is 1.", False),
])
def test_a_pass_that_needs_a_value_or_build_without_the_sentence_is_open(limitation, open_):
    assert switches.unnamed(["Read from the text. " + limitation]) is open_


def test_both_answers_must_find_the_code_right():
    assert switches.of_both({"outcome": "cannot_verify", "depends_on_switch": ["b"]}, {"outcome": "cannot_verify"}) == []
    assert switches.of_both({"outcome": "cannot_verify", "depends_on_switch": ["b"]},
                            {"outcome": "cannot_verify", "depends_on_switch": ["a"]}) == ["a", "b"]
    assert switches.of_both({"outcome": "satisfied"}, {"outcome": "satisfied"}) == []


@pytest.mark.parametrize(("limitations", "about"), [
    (BOTH, {"entry": {"name": "Another"}}),
    (BOTH, {"entry": {"kind": "named_code"}}),
    (BOTH, {"entry": {"text": side_context.NO_ROOM}}),
    (BOTH, {"entry": {"primary_evidence_ids": ["of-another-question"]}}),
    (BOTH, {"other": "cannot_verify"}),
    (BOTH, {"served": "gpt-6-astra"}),
    (BOTH, {"outcome": "not_applicable", "other": "not_applicable"}),
    ({**BOTH, "independent_reviewer": [HOLDS, "Assumes that callers bound the size."]}, {}),
    ({"control_assessor": ["It holds in the program as shipped."]}, {}),
], ids=["other-name", "no-switch", "no-room", "other-question", "reviewer-open", "one-model", "not-applicable", "more-missing", "unnamed"])
def test_in_doubt_such_an_answer_stays_undecided(case, tmp_path, limitations, about):  # noqa: F811
    row, answer = judge(case, tmp_path, limitations, **about)
    assert answer["final_outcome"] == "cannot_verify" and answer["disposition"] != "depends_on_switch"
    assert row["status"] == "cannot_verify"


def test_an_earlier_failure_that_is_not_settled_stays_open(failed_before, tmp_path):  # noqa: F811
    row, answer = judge(failed_before, tmp_path, BOTH, checker=CHECKER)
    assert answer["final_outcome"] == "cannot_verify" and answer["disposition"] == "unresolved"


def test_a_failure_as_shipped_stays_a_failure(case, tmp_path):  # noqa: F811
    row, answer = judge(case, tmp_path, BOTH, outcome="not_satisfied", other="not_satisfied")
    assert answer["final_outcome"] == "not_satisfied" == row["status"]
