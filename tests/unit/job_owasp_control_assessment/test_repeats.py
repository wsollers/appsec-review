"""The same question about the same source is asked for one component and answered for all that hold it."""
from __future__ import annotations

from dataclasses import replace

import json

import pytest

from appsec_review.indexing.products import control_evidence_candidate
from appsec_review.jobs.job_owasp_control_assessment.job import coverage_disposition
from appsec_review.owasp_workbench import assessment, control_groups, earlier_failures, evidence
from appsec_review.owasp_workbench.evidence import component_evidence
from appsec_review.owasp_workbench.repeats import ask_once, record_repeats
from appsec_review.review.scope import Component
from tests.unit.job_owasp_control_assessment.support import ScriptedAssessment, accepted_fixture, execute
from tests.unit.job_owasp_control_assessment.test_audit_assessment import (
    BATCH, PROFILE, REVIEWER, ROOT, assessment_package,
)
from tests.unit.job_owasp_control_assessment.test_disputed_leads import judged
from tests.unit.job_owasp_control_assessment.test_linked_classes import SERVER, STORE
from tests.unit.job_owasp_control_assessment.test_review_share_and_rounds import always_reading
from tests.unit.job_owasp_control_assessment.test_reviewer_independence import SOURCE
from tests.unit.job_owasp_control_assessment.test_subject_acceptance import PROCEDURES, instantiate, package_for

ASSESSOR = {"control_assessor": ["not_satisfied", "satisfied", "cannot_verify", "satisfied"],
            "independent_reviewer": ["not_satisfied", "not_satisfied", "cannot_verify", "satisfied"]}


@pytest.fixture
def shared(accepted, settings):
    """Two components built from one folder, one batch each; `api` may read more files."""
    boundary = accepted({"app.py": SOURCE, "other.py": "x = 1\n"})
    boundary.scope.components += (Component("tool", ".", "component"),)
    rule = PROCEDURES[0]

    def package(component):
        items, _ = component_evidence(boundary.resolver, component, boundary.files[:1], settings)
        row = {"row_id": f"row-{component}", "control_identity": f"{rule.family}:{rule.version}:{rule.control}",
               "component_id": component, "run_id": "unit-run", "target_id": items[0]["reference"]["target_snapshot"],
               "evidence_mode": "static_source"}
        base = assessment_package(items[0], row_id=row["row_id"])
        return {**base, "component": {"component_id": component, "roles": ["server"]}, "evidence_references": items,
                "proof_obligations": instantiate(package_for(items[0])["control"], row, items, max_subjects=8)}

    packages = {"one": [package("tool")], "two": [package("api")]}
    packages["two"][0]["expansion_identities"] += [boundary.files[1].identity]
    return boundary, packages, settings


def assess(shared, tmp_path, infer):
    """Every batch as the job runs it, then the shared answers; returns the rows by component."""
    boundary, packages, settings = shared
    common = {"repository_root": ROOT, "run_root": tmp_path, "settings": settings, "worker_profile": PROFILE,
              "reviewer_profile": REVIEWER, "resolver": boundary.resolver}
    batches = [assessment.run_batch(**common, batch={**BATCH, "batch_id": name}, packages=items, infer=infer)
               for name, items in packages.items()]
    rows = [row for batch in batches for row in batch["results"]]
    return {row["row_id"][4:]: row for row in record_repeats(packages, batches, rows, **common)}


def supported(package):
    return [item for item in package["proof_obligations"] if item["supported"]]


def test_an_answer_is_recorded_for_every_component_with_its_own_citations(shared, tmp_path):
    _, packages, _ = shared
    assert ask_once(packages) == 4
    assert not supported(packages["one"][0]) and len(supported(packages["two"][0])) == 4
    asked = []
    script = judged((None, packages["two"][0], None), ASSESSOR)

    def infer(request, **options):
        asked.extend(row["row_id"] for row in request.task_input["packages"])
        return script(request, **options)

    rows = assess(shared, tmp_path, infer)
    assert set(asked) == {"row-api"}
    api, tool = rows["api"], rows["tool"]
    for key in ("status", "verification_status", "coverage_completeness", "lead_eligible"):
        assert tool[key] == api[key]
    assert [(item["outcome"], item["disposition"], item["final_outcome"]) for item in tool["obligations"]] == [
        (item["outcome"], item["disposition"], item["final_outcome"]) for item in api["obligations"]]
    assert {item["component_id"] for item in tool["evidence_used"]} == {"tool"}
    assert {item["component_id"] for item in api["evidence_used"]} == {"api"}
    assert (tool["worker_attempt_count"], tool["execution_completion"]) == (0, "reused")
    assert any("4 answer(s) are those given for another component" in item for item in tool["limitations"])
    assert "shared_answers" not in api
    assert {item["obligation_id"]: (item["asked_row_id"], item["asked_obligation_id"])
            for item in tool["shared_answers"]} == {
        copy["obligation"]["obligation_id"]: ("row-api", asked_one["obligation"]["obligation_id"])
        for copy, asked_one in zip(tool["obligations"], api["obligations"], strict=True)
        if copy["obligation"]["supported"]}
    assert [gap for gap in tool["gaps"] if "not selected" in gap] == [
        gap for gap in api["gaps"] if "not selected" in gap] != []


@pytest.mark.parametrize("found_before", [True, False])
def test_a_reviewers_answer_alone_is_shared_only_for_an_earlier_failure(shared, tmp_path, found_before):
    boundary, packages, settings = shared
    ask_once(packages)
    copy, asked = packages["one"][0], packages["two"][0]
    identity = next(item["obligation_id"] for item in copy["proof_obligations"] if "not_asked" in item)
    if found_before:
        reference = copy["evidence_references"][0]["reference"]
        copy[earlier_failures.FINDINGS] = {identity: {
            "attempt": "attempt_0001", "text": "load: failed before", "reason": "The name is joined into the query.",
            "cited": [{key: reference[key] for key in ("source_identity", "locator")}]}}
    common = {"repository_root": ROOT, "run_root": tmp_path, "settings": settings, "worker_profile": PROFILE,
              "reviewer_profile": REVIEWER, "resolver": boundary.resolver}
    batch = assessment.run_batch(**common, batch={**BATCH, "batch_id": "two"}, packages=[asked],
                                 infer=judged((None, asked, None), {role: ["satisfied"] * 4 for role in ASSESSOR}))
    batch["worker"]["proposal"] = None
    for answer in batch["results"][0]["obligations"]:
        answer["gaps"] = []  # Nothing was against what the asked row says.
    row = record_repeats(packages, [batch], [capped("row-tool"), *batch["results"]], **common)[0]
    assert row.get("shared_answer_count", 0) == (1 if found_before else 0)


@pytest.mark.parametrize(("own", "reviewer", "status"), [
    (None, "not_applicable", "not_applicable"), (None, "satisfied", "cannot_verify"),
    (None, "cannot_verify", "cannot_verify"),
    ("satisfied", "not_applicable", "cannot_verify"), ("not_satisfied", "not_applicable", "not_satisfied")])
def test_a_shared_question_that_does_not_apply_is_never_a_pass(shared, tmp_path, own, reviewer, status):
    _, packages, _ = shared
    for package in (packages["one"][0], packages["two"][0]):
        package["proof_obligations"] = supported(package)
    if own:
        first = packages["one"][0]["proof_obligations"][0]["evidence_ids"][0]
        packages["one"][0]["evidence_references"] = [
            {**item, "limitations": ["own"]} if item["evidence_id"] == first else item
            for item in packages["one"][0]["evidence_references"]]
    assert ask_once(packages) == (3 if own else 4)
    scripts = {"row-api": judged((None, packages["two"][0], None), {
        "control_assessor": ["not_applicable"] * 4, "independent_reviewer": [reviewer] * 4}),
        "row-tool": judged((None, packages["one"][0], None), {role: [own] for role in ASSESSOR})}
    row = assess(shared, tmp_path, lambda request, **options: scripts[
        request.task_input["packages"][0]["row_id"]](request, **options))["tool"]
    assert row["status"] == status and row["shared_answer_count"] == (3 if own else 4)
    assert [item["final_outcome"] for item in row["obligations"]] == (
        [own] if own else []) + [{"satisfied": "no_failure_found"}.get(reviewer, reviewer)] * (3 if own else 4)
    assert any(assessment.SOME_NOT_APPLICABLE in gap for gap in row["gaps"]) is (own == "satisfied")
    assert row["lead_eligible"] is (own == "not_satisfied")
    published = {**row, "applicability": "applicable", "control_status": row["status"]}
    # A row that does not apply is counted by itself and is no context about an assessed subject.
    assert control_evidence_candidate(published) is (status != "not_applicable")
    assert coverage_disposition([published]) == ("partial" if status == "cannot_verify" else "complete")


@pytest.mark.parametrize("difference", ["caller", "evidence"])
def test_a_component_whose_own_context_differs_is_asked_separately(shared, difference):
    _, packages, _ = shared
    package = packages["one"][0]
    first = supported(package)[0]["evidence_ids"][0]
    if difference == "caller":
        package["call_context"] = {"rule": "linked", "links": [], "unknown": [
            {"primary_evidence_ids": [first], "reason": "no call in the graph"}]}
    else:
        package["evidence_references"] = [
            {**item, "excerpt": item["excerpt"] + "#"} if item["evidence_id"] == first else item
            for item in package["evidence_references"]]
    assert ask_once(packages) == 3


def test_the_role_of_a_component_does_not_ask_the_same_code_twice(shared):
    _, packages, _ = shared
    packages["one"][0]["component"]["roles"] = ["client"]
    assert ask_once(packages) == 4


@pytest.mark.parametrize("question_set", [None, "messages"])
def test_the_rule_for_paid_requests_keeps_what_differs_except_in_question_sets(shared, question_set):
    _, packages, _ = shared
    package = packages["one"][0]
    package["component"]["roles"] = ["client"]
    if question_set:
        for item in (package, packages["two"][0]):
            item["question_set"] = question_set
    assert ask_once(packages, wider=False) == (4 if question_set else 0)


def test_the_rule_for_paid_requests_still_asks_equal_questions_once(shared):
    _, packages, _ = shared
    assert ask_once(packages, wider=False) == 4


def test_a_component_that_only_tests_does_not_ask_for_the_others(shared):
    _, packages, _ = shared
    packages["two"][0]["component"]["roles"] = ["test_development_only"]
    assert ask_once(packages) == 4
    assert not supported(packages["two"][0]) and len(supported(packages["one"][0])) == 4


def shown_a_helper(package, name):
    """Give the first question of a package a linked callee that the other component doesn't hold."""
    package["evidence_references"] = [*package["evidence_references"], {
        **package["evidence_references"][0], "evidence_id": name, "excerpt": f"def {name}(): pass"}]
    package["call_context"] = {"rule": "linked", "unknown": [], "links": [{
        "primary_evidence_id": supported(package)[0]["evidence_ids"][0], "evidence_id": name, "relation": "callee"}]}


def test_two_components_that_each_hold_source_the_other_lacks_are_both_asked(shared):
    _, packages, _ = shared
    shown_a_helper(packages["one"][0], "check_owner")
    shown_a_helper(packages["two"][0], "write_log")
    assert ask_once(packages) == 3
    assert [len(supported(packages[name][0])) for name in ("one", "two")] == [1, 4]


def test_the_component_that_faces_the_network_asks_and_the_copy_names_the_other_roles(shared, tmp_path):
    _, packages, _ = shared
    packages["one"][0]["component"]["roles"] = ["network", "storage"]
    assert ask_once(packages) == 4 and len(supported(packages["one"][0])) == 4
    script = judged((None, packages["one"][0], None), ASSESSOR)
    copy = assess(shared, tmp_path, script)["api"]
    assert "component tool, for which it was asked, has the roles network, storage; this one has server" in copy[
        "limitations"]


def test_the_component_that_is_shown_more_source_asks(shared):
    _, packages, _ = shared
    package = packages["one"][0]
    first = supported(package)[0]
    package["evidence_references"] = [*package["evidence_references"], {
        **package["evidence_references"][0], "evidence_id": "more", "excerpt": "def helper(): pass"}]
    package["call_context"] = {"rule": "linked", "unknown": [], "links": [{
        "primary_evidence_id": first["evidence_ids"][0], "evidence_id": "more", "relation": "callee"}]}
    assert ask_once(packages) == 4 and first in supported(package)


def test_without_an_answer_the_copy_names_the_component_that_was_asked(shared, tmp_path):
    _, packages, _ = shared
    ask_once(packages)

    def infer(request, **_):
        raise TimeoutError("model unavailable")

    row = assess(shared, tmp_path, infer)["tool"]
    assert row["status"] == "cannot_verify" and not row["lead_eligible"]
    assert [item["obligation"]["not_asked"]["component_id"] for item in row["obligations"]
            if "not_asked" in item["obligation"]] == ["api"] * 4
    assert any("asked once, for component api" in gap for gap in row["gaps"])


def test_a_row_keeps_its_own_answers_beside_the_shared_ones(shared, tmp_path):
    _, packages, _ = shared
    first = supported(packages["one"][0])[0]["evidence_ids"][0]
    packages["one"][0]["evidence_references"] = [
        {**item, "limitations": ["own"]} if item["evidence_id"] == first else item
        for item in packages["one"][0]["evidence_references"]]
    assert ask_once(packages) == 3
    own = supported(packages["one"][0])[0]["obligation_id"]
    scripts = {"row-api": judged((None, packages["two"][0], None), ASSESSOR),
               "row-tool": judged((None, packages["one"][0], None), {
                   "control_assessor": ["satisfied"], "independent_reviewer": ["satisfied"]})}
    sent = []

    def infer(request, **options):
        [package] = request.task_input["packages"]
        sent.append((package["row_id"], len(request.task_input["evidence"])))
        return scripts[package["row_id"]](request, **options)

    row = assess(shared, tmp_path, infer)["tool"]
    # The own question travels with its own source only.
    assert {count for name, count in sent if name == "row-tool"} == {1}
    outcomes = {item["obligation"]["obligation_id"]: item["final_outcome"] for item in row["obligations"]
                if item["obligation"]["supported"]}
    assert outcomes.pop(own) == "satisfied"
    assert sorted(outcomes.values()) == ["cannot_verify", "cannot_verify", "satisfied"]
    assert row["execution_completion"] == "succeeded" and row["worker_attempt_count"] > 0


def test_a_row_whose_own_question_ran_out_of_rounds_still_takes_the_shared_answers(shared, tmp_path):
    boundary, packages, settings = shared
    first = supported(packages["one"][0])[0]["evidence_ids"][0]
    packages["one"][0]["evidence_references"] = [
        {**item, "limitations": ["own"]} if item["evidence_id"] == first else item
        for item in packages["one"][0]["evidence_references"]]
    packages["one"][0]["expansion_identities"] += [boundary.files[1].identity]
    assert ask_once(packages) == 3
    own = supported(packages["one"][0])[0]["obligation_id"]
    script, reading = judged((None, packages["two"][0], None), ASSESSOR), always_reading([])

    def infer(request, **options):
        [package] = request.task_input["packages"]
        return (reading if package["row_id"] == "row-tool" else script)(request, **options)

    rows = assess((boundary, packages, replace(settings, max_turns=4, max_assessor_rounds=2)), tmp_path, infer)
    row = rows["tool"]
    outcomes = {item["obligation"]["obligation_id"]: item["final_outcome"] for item in row["obligations"]
                if item["obligation"]["supported"]}
    assert outcomes.pop(own) == "cannot_verify"
    assert sorted(outcomes.values()) == ["cannot_verify", "cannot_verify", "satisfied"]
    assert row["execution_completion"] == "round_limit"
    assert any("worker: round_limit" in gap for gap in row["gaps"])


def one_question_in_a_second_batch(packages):
    """`api` asks its last question in a batch of its own; `tool` still repeats all four."""
    ask_once(packages)
    row, last = packages["two"][0], supported(packages["two"][0])[-1]["obligation_id"]
    later = {**row, "row_id": "row-late", "proof_obligations": [
        item for item in row["proof_obligations"] if item["obligation_id"] == last]}
    row["proof_obligations"] = [item for item in row["proof_obligations"] if item["obligation_id"] != last]
    for item in packages["one"][0]["proof_obligations"]:
        if (item.get("not_asked") or {}).get("obligation_id") == last:
            item["not_asked"]["row_id"] = "row-late"
    packages["late"] = [later]


CAPPED = "batch not launched: max_batches cap; row remains accounted and unresolved"


def capped(row_id):
    """The row the job writes for a batch it never launched: no answers and no counts."""
    return {"row_id": row_id, "status": "cannot_verify", "execution_completion": "not_dispatched",
            "verification_status": "pending", "coverage_completeness": "unresolved", "gaps": [CAPPED],
            "observations": [], "disagreements": [], "evidence_used": [], "lead_eligible": False}


@pytest.mark.parametrize(("late", "completion", "gap"), [
    ("capped", "not_dispatched", CAPPED), ("round_limit", "round_limit", "worker: round_limit"),
    ("answered", "reused", None)])
def test_a_row_that_was_never_launched_says_which_shared_answers_are_missing(
        shared, tmp_path, late, completion, gap):
    boundary, packages, settings = shared
    one_question_in_a_second_batch(packages)
    common = {"repository_root": ROOT, "run_root": tmp_path, "worker_profile": PROFILE, "reviewer_profile": REVIEWER,
              "settings": replace(settings, max_turns=4, max_assessor_rounds=2), "resolver": boundary.resolver}
    satisfied = {role: ["satisfied"] * 4 for role in ASSESSOR}
    scripts = {"two": judged((None, packages["two"][0], None), satisfied)}
    if late != "capped":
        scripts["late"] = (always_reading([]) if late == "round_limit"
                           else judged((None, packages["late"][0], None), satisfied))
    batches = [assessment.run_batch(**common, batch={**BATCH, "batch_id": name}, packages=packages[name], infer=infer)
               for name, infer in scripts.items()]
    results = [capped("row-tool"), *(row for batch in batches for row in batch["results"])]
    if late == "capped":
        results.append(capped("row-late"))
    row = record_repeats(packages, batches, results, **common)[0]
    assert (row["worker_attempt_count"], row["reviewer_attempt_count"]) == (0, 0)
    assert row["shared_answer_count"] == (4 if late == "answered" else 3)
    assert control_evidence_candidate({**row, "applicability": "applicable", "control_status": row["status"]})
    assert row["execution_completion"] == completion
    outcomes = [item["outcome"] for item in row["obligations"] if item["obligation"]["supported"]]
    assert outcomes == ["satisfied"] * (4 if late == "answered" else 3)
    assert any(text.startswith(gap) for text in row["gaps"]) if gap else CAPPED not in row["gaps"]


def test_a_source_the_other_component_cannot_read_is_not_taken_over(shared, tmp_path, monkeypatch):
    boundary, packages, _ = shared
    ask_once(packages)
    script = judged((None, packages["two"][0], None), {role: ["satisfied"] * 4 for role in ASSESSOR})
    real = boundary.resolver.materialize

    def materialize(identity, *, component_id, **options):
        if component_id == "tool":
            raise ValueError("source belongs to another component")
        return real(identity, component_id=component_id, **options)

    monkeypatch.setattr(boundary.resolver, "materialize", materialize)
    rows = assess(shared, tmp_path, script)
    outcomes = {name: {item["final_outcome"] for item in row["obligations"] if item["obligation"]["supported"]}
                for name, row in rows.items()}
    assert outcomes == {"api": {"satisfied"}, "tool": {"cannot_verify"}}
    assert not rows["tool"]["evidence_used"]


def test_one_component_alone_changes_nothing(shared):
    _, packages, settings = shared
    before = packages["two"][0]["proof_obligations"]
    assert ask_once({"two": packages["two"]}) == 0
    assert packages["two"][0]["proof_obligations"] is before
    assert assessment.asked_package(packages["two"][0]) is packages["two"][0]


def one_store_in_two_components(tmp_path):
    return accepted_fixture(tmp_path, facets="native-network-service", extra_files={
        "native/CMakeLists.txt": ("CMake", "add_executable(server src/main.cpp)\n"
                                           "target_link_libraries(server store)\n"),
        "native/src/main.cpp": ("C++", SERVER), "store/store.cpp": ("C++", STORE),
        "store/CMakeLists.txt": ("CMake", "add_library(store store.cpp)\n")}, extra_components={
            "component:0003": ("store", "store/CMakeLists.txt"), "component:0004": ("store", "store/CMakeLists.txt")})


def test_the_job_asks_shared_source_once_and_publishes_the_count(tmp_path):
    fixture = one_store_in_two_components(tmp_path)
    transport = ScriptedAssessment()
    outputs = execute(fixture, transport)
    published = json.loads((fixture.run_root / outputs["publication.publish_handoff"]["artifact"]["path"]).read_text(
        encoding="utf-8"))
    assert published["coverage"]["repeated_questions"] == 1
    assert published["coverage"]["repeated_questions_without_an_answer"] == 0
    rows = {row["component_id"]: row for row in outputs["join.deterministic_join"]["joined"]["results"]
            if row["control_identity"] == "ASVS:5.0.0:V1.2.4"}
    first, second = rows["component:0003"], rows["component:0004"]
    assert (first["worker_attempt_count"], second["worker_attempt_count"]) == (1, 0)
    assert first["control_status"] == second["control_status"] == "not_satisfied"
    assert first["lead_eligible"] and second["lead_eligible"]
    assert not any(package["component"]["component_id"] == "component:0004"
                   for call in transport.calls for package in call.task_input["packages"])


def coverage_of(fixture, changes=None):
    outputs = execute(fixture, ScriptedAssessment(), changes=changes)
    return json.loads((fixture.run_root / outputs["publication.publish_handoff"]["artifact"]["path"]).read_text(
        encoding="utf-8"))["coverage"]


@pytest.mark.parametrize(("changes", "bundled", "reason"), [
    ({}, False, "repeated_questions"), ({"max_batches": 2}, False, "questions_in_batches_not_run"),
    ({"control_groups": {"high_effort": "sample", "sample_share": 0.5}}, False, "questions_left_out_by_control_group"),
    ({}, True, "questions_not_asked_by_reason"),
])
def test_every_question_is_asked_or_counted_under_its_reason(tmp_path, monkeypatch, changes, bundled, reason):
    if bundled:
        monkeypatch.setattr(evidence, "_library_files", lambda *_: {"store/store.cpp": {"name": "Store", "version": "2"}})
    coverage = coverage_of(one_store_in_two_components(tmp_path), changes)
    not_asked = sum(sum(counts.values()) for counts in coverage["questions_not_asked_by_reason"].values())
    assert coverage[reason] and coverage["questions_asked"]
    assert coverage["questions"] == (
        coverage["questions_asked"] + coverage["questions_in_batches_not_run"] + coverage["repeated_questions"]
        + coverage["questions_left_out_by_control_group"] + not_asked)


def test_a_chosen_question_that_another_component_shares_is_not_part_of_the_drawn_share(tmp_path, monkeypatch):
    monkeypatch.setattr(control_groups, "logs_secret", lambda *_: True)
    coverage = coverage_of(one_store_in_two_components(tmp_path),
                           {"control_groups": {"high_effort": "sample", "sample_share": 0.0}})
    assert coverage["repeated_questions"] == 1
    assert len(coverage["questions_asked_beyond_sample"]) == coverage["questions"]


def test_a_repeat_whose_question_was_left_out_by_the_cap_is_not_assessed(tmp_path):
    fixture = one_store_in_two_components(tmp_path)
    transport = ScriptedAssessment()
    outputs = execute(fixture, transport, changes={"max_batches": 2})
    joined = outputs["join.deterministic_join"]["joined"]["results"]
    rows = {row["component_id"]: row for row in joined if row["control_identity"] == "ASVS:5.0.0:V1.2.4"}
    asked = {package["component"]["component_id"] for call in transport.calls for package in call.task_input["packages"]}
    # The cap takes one batch of each component before a second one, and the shared store comes last.
    assert asked == {"component:0001", "component:0002"}
    for name in ("component:0003", "component:0004"):
        row = rows[name]
        assert (row["control_status"], row["execution_completion"]) == ("cannot_verify", "not_dispatched")
        assert not row["evidence_used"] and not row["lead_eligible"]
    assert any("no answer to that question was accepted" in gap for gap in rows["component:0004"]["gaps"])
