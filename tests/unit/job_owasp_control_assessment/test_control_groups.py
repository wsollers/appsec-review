"""A group of controls may be sampled, given to a cheaper model or left out; what is not asked is never clean."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path

import pytest

from appsec_review.config.loader import load_config
from appsec_review.config.operational import MaterialConfigurationChange, operational_changes
from appsec_review.config.owasp import ControlGroups, GroupEffort, OwaspSettings, parse_settings
from appsec_review.owasp_workbench import control_groups
from tests.unit.job_owasp_control_assessment.support import ScriptedAssessment, accepted_fixture, execute
from tests.unit.job_owasp_control_assessment.test_disputed_leads import judged
from tests.unit.job_owasp_control_assessment.test_first_pass import QUICK
from tests.unit.job_owasp_control_assessment.test_repeats import shared
from tests.unit.job_owasp_control_assessment.test_reviewer_independence import PROFILE, case, run
from tests.unit.job_owasp_control_assessment.test_review_share_and_rounds import body

JOB = "job_owasp_control_assessment"
ROOT = Path(__file__).resolve().parents[3]
SATISFIED = {"control_assessor": ["satisfied"] * 4, "independent_reviewer": ["satisfied"] * 4}


def low(package, **changes):
    return ControlGroups(low=(package["control"]["id"],), **changes)


def supported(package):
    return [item for item in package["proof_obligations"] if item["supported"]]


def assess(case, tmp_path, groups, **profiles):  # noqa: F811
    calls = []
    script = judged(case, SATISFIED)

    def infer(request, **options):
        calls.append(request)
        return script(request, **options)

    result = run((case[0], case[1], replace(case[2], control_groups=groups)), tmp_path, infer, **profiles)
    return result, calls


@pytest.mark.parametrize(("effort", "left", "reason"), [
    (GroupEffort.OFF, 4, "do not ask controls of the low group"),
    (GroupEffort.SAMPLE, 4, "outside the 0 share that is asked of the low group"),
])
def test_what_is_not_asked_is_counted_and_not_clean(case, tmp_path, effort, left, reason):  # noqa: F811
    package = deepcopy(case[1])
    groups = low(package, low_effort=effort, sample_share=0.0)
    assert control_groups.leave_out([package], groups) == {package["control"]["id"]: left}
    result, calls = assess((case[0], package, case[2]), tmp_path, groups)
    assert not calls
    row, = result["results"]
    assert (row["status"], row["coverage_completeness"], row["lead_eligible"]) == ("cannot_verify", "partial", False)
    assert any("not assessed" in gap and reason in gap for gap in row["gaps"])


def test_a_partly_asked_control_is_not_satisfied_by_the_answers_it_got(case, tmp_path):  # noqa: F811
    package = deepcopy(case[1])
    drawn = sorted(control_groups.digest(["control_group_sample", package["control"]["id"], item["subject"]["name"], *(
        item["subject"]["locator"][key] for key in ("path", "file_sha256", "lines"))]) for item in supported(package))
    # A share between the second and the third draw asks exactly two of the four.
    groups = low(package, low_effort=GroupEffort.SAMPLE, sample_share=int(drawn[2][:16], 16) / 2 ** 64)
    assert control_groups.leave_out([package], groups) == {package["control"]["id"]: 2}
    result, _ = assess((case[0], package, case[2]), tmp_path, groups)
    row, = result["results"]
    outcomes = [item["final_outcome"] for item in row["obligations"] if item["obligation"].get("subject")]
    assert sorted(outcomes) == ["cannot_verify", "cannot_verify", "satisfied", "satisfied"]
    assert (row["status"], row["coverage_completeness"]) == ("cannot_verify", "partial")


def test_components_with_the_same_function_sample_it_alike(shared):  # noqa: F811
    _, packages, _ = shared
    one, two = packages["one"][0], packages["two"][0]
    groups = low(one, low_effort=GroupEffort.SAMPLE, sample_share=0.5)
    control_groups.leave_out([one, two], groups)
    names = [{item["subject"]["name"] for item in supported(package)} for package in (one, two)]
    assert names[0] == names[1]


@pytest.mark.parametrize("groups", [
    ControlGroups(), ControlGroups(low=("OTHER",), low_effort=GroupEffort.OFF),
])
def test_a_control_asked_in_full_is_not_touched(case, groups):  # noqa: F811
    before = case[1]["proof_obligations"]
    assert control_groups.leave_out([case[1]], groups) == {}
    assert case[1]["proof_obligations"] is before


def test_a_cheaper_model_answers_its_group_and_the_reviewer_still_checks(case, tmp_path):  # noqa: F811
    groups = low(case[1], low_effort=GroupEffort.MODEL, model_profile="quick")
    result, calls = assess(case, tmp_path, groups, group_profile=QUICK)
    assert {request.model for request in calls if request.role == "control_assessor"} == {"quick"}
    assert {request.model for request in calls if request.role == "independent_reviewer"}.isdisjoint({"quick"})
    assert result["results"][0]["verification_status"] == "independently_assessed"


def test_the_assessor_takes_over_what_the_cheaper_model_cannot_answer(case, tmp_path):  # noqa: F811
    groups = low(case[1], low_effort=GroupEffort.MODEL, model_profile="quick")
    script, models = judged(case, SATISFIED), []

    def infer(request, **options):
        models.append(request.model)
        if request.model == "quick":
            raise TimeoutError("no answer")
        return script(request, **options)

    result = run((case[0], case[1], replace(case[2], control_groups=groups)), tmp_path, infer,
                 group_profile={**QUICK, "provider": PROFILE["provider"]})
    assert models[0] == "quick" and PROFILE["model"] in models
    assert result["results"][0]["verification_status"] == "independently_assessed"


def test_other_controls_keep_their_requests(case, tmp_path):  # noqa: F811
    plain, grouped = (assess(case, tmp_path / name, groups, group_profile=profile)[1] for name, groups, profile in (
        ("plain", ControlGroups(), None),
        ("grouped", ControlGroups(low=("OTHER",), low_effort=GroupEffort.MODEL, model_profile="quick"), QUICK)))
    assert sorted(map(body, plain)) == sorted(map(body, grouped))


@pytest.fixture(scope="module")
def resolved():
    return json.loads(load_config(ROOT / "appsec-review.toml").resolved_json)


def test_chosen_controls_are_a_plain_list_and_admitted_for_an_existing_run(resolved):
    raw = resolved["jobs"][JOB]["settings"]
    for wrong in ({"only_controls": "V8.2.2"}, {"skip_controls": [""]}, {"only_controls": ["V8.2.2", "V8.2.2"]},
                  {"only_controls": ["V8.2.2"], "skip_controls": ["V8.2.1"]}):
        with pytest.raises(ValueError, match="only_controls|skip_controls"):
            parse_settings({**raw, **wrong})
    old, changed = deepcopy(resolved), deepcopy(resolved)
    del old["jobs"][JOB]["settings"]["only_controls"]
    assert not operational_changes(old, resolved)
    changed["jobs"][JOB]["settings"]["only_controls"] = ["V8.2.2"]
    assert [(item["path"][-1], item["category"]) for item in operational_changes(old, changed)] == [
        ("only_controls", "coverage")]


def test_as_shipped_every_control_is_asked_in_full(resolved):
    groups = parse_settings(resolved["jobs"][JOB]["settings"]).control_groups
    assert {groups.low_effort, groups.medium_effort, groups.high_effort} == {GroupEffort.FULL}
    # Secrets in logs and failing open can be serious, and so can a control nobody has judged yet.
    assert {groups.group(name) for name in ("V16.2.5", "V16.5.2", "V16.5.3", "V99.1.1")} == {"high"}
    catalog = json.loads((ROOT / "data/reference/owasp/catalogs/asvs-5.0.0.json").read_text(encoding="utf-8"))
    assert {*groups.low, *groups.medium} <= {record["id"] for record in catalog["records"]}


@pytest.mark.parametrize("wrong", [
    {"low": ["V1"], "medium": ["V1"]}, {"low": "V1"}, {"low_effort": "some"}, {"low_effort": "model"},
    {"sample_share": 1.5}, {"sample_share": True}, {"model_profile": "absent"}, {"unknown": 1},
])
def test_a_wrong_setting_is_refused(resolved, wrong):
    with pytest.raises(ValueError):
        parse_settings({**resolved["jobs"][JOB]["settings"], "control_groups": wrong})


def test_an_existing_run_admits_a_change(resolved):
    old, changed = deepcopy(resolved), deepcopy(resolved)
    del old["jobs"][JOB]["settings"]["control_groups"]
    assert parse_settings(old["jobs"][JOB]["settings"]).control_groups == ControlGroups()
    changed["jobs"][JOB]["settings"]["control_groups"]["low_effort"] = "off"
    changes = {item["path"][-1]: item for item in operational_changes(old, changed)}
    assert set(changes) == {"low", "medium", "low_effort"}
    assert {item["category"] for item in changes.values()} == {"coverage"}
    changed["jobs"][JOB]["settings"]["control_groups"]["low_effort"] = "none"
    with pytest.raises(MaterialConfigurationChange):
        operational_changes(old, changed)


def test_a_sample_always_asks_about_a_secret_in_a_log_call():
    def question(number, argument):
        return ({"obligation_id": f"o{number}", "supported": True, "evidence_ids": [f"e{number}"]},
                {"evidence_id": f"e{number}", "source_subject": {"language": "c-cpp", "name": "Send"},
                 "excerpt": f'void Send() {{\n  LOG_INFO("sent {{}}", {argument});\n}}'})

    def package(control):
        items, records = zip(question(1, "sessionId"), question(2, "packetCount"))
        return {"row_id": "row", "control": {"id": control}, "proof_obligations": list(items),
                "evidence_references": list(records)}

    def asked(control, effort, share=0.0):
        packages = [package(control)]
        groups = ControlGroups(high_effort=effort, sample_share=share)
        control_groups.leave_out(packages, groups)
        return ([item["obligation_id"] for item in supported(packages[0])],
                [item["obligation_id"] for item in control_groups.asked_beyond_sample(packages, groups)])

    assert asked("V16.2.5", GroupEffort.SAMPLE) == (["o1"], ["o1"])
    assert asked("V16.2.5", GroupEffort.SAMPLE, 1.0) == (["o1", "o2"], [])  # Drawn, so part of the random share.
    assert asked("V16.5.3", GroupEffort.SAMPLE) == ([], [])
    assert asked("V16.2.5", GroupEffort.OFF) == ([], [])


def test_the_job_publishes_what_it_left_out_by_control(tmp_path):
    fixture = accepted_fixture(tmp_path)
    transport = ScriptedAssessment()
    outputs = execute(fixture, transport, changes={"control_groups": {"high_effort": "off"}})
    published = json.loads((fixture.run_root / outputs["publication.publish_handoff"]["artifact"]["path"]).read_text(
        encoding="utf-8"))
    coverage = published["coverage"]
    assert not transport.calls and coverage["assessed_rows"] == 0
    assert coverage["questions_asked_beyond_sample"] == []
    assert coverage["questions_left_out_by_control_group"] == sum(coverage["questions_left_out_by_control"].values()) > 0
    assert any("the settings do not ask controls of the high group" in item["reason"]
               for item in published["non_dispatch_dispositions"])
    assert not any(row["control_status"] == "satisfied"
                   for row in outputs["join.deterministic_join"]["joined"]["results"])
    assert published["coverage_disposition"] == "partial"
