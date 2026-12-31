"""Passes that rest on given code that is uncertain."""
from __future__ import annotations

import pytest

from appsec_review.owasp_workbench import open_entries, side_context
from appsec_review.owasp_workbench.assessment import accept_obligations
from appsec_review.owasp_workbench.evidence import component_evidence
from tests.unit.job_owasp_control_assessment.test_subject_acceptance import SQL, package_for, proposal_for

USES = {"kind": "member_uses", "name": "Table::pRows", "path": "table.h", "lines": [9, 9], "all_uses": False, "text": "x"}
LATER = {"kind": "queued_work", "name": "Worker::Run", "path": "work.cpp", "lines": [4, 8], "match": "possible", "text": "x"}
CHECK = {"kind": "named_code", "name": "First::CheckIndex", "path": "src/first.cpp", "lines": [10, 20], "found_as": "one_of_several",
         "match": "possible", "text": "bool First::CheckIndex(int at) {}"}
SWITCH = {"kind": "switch", "name": "bStrict", "path": "settings.cpp", "lines": [3, 3], "text": "bool bStrict = true;"}
SURE = {"match": "exact", "found_as": "only_definition"}


@pytest.mark.parametrize("entry, sure, rationales", [
    (USES, {"all_uses": True}, [
        "No remaining pointers to the buffer exist after the release.", "Every pointer to the rows dies with the table.",
        "pRows does not outlive the table.", "The pointer is released once."]),
    (LATER, None, [
        "The queued callback drops items that belong to another account.", "The worker filters out foreign items.",
        "Only items that belong to the sender are traded later.", "The owner is checked before the request is stored."]),
    (CHECK, SURE, ["CheckIndex rejects every index above the array.", "The index is checked in first.cpp."]),
    (SWITCH, None, ["The check runs because bStrict is true by default."]),
], ids=["member-uses", "later-work", "called-function", "switch"])
def test_no_wording_makes_a_pass_of_an_uncertain_entry(accepted, settings, entry, sure, rationales):
    boundary = accepted({"app.py": SQL})
    [item], _ = component_evidence(boundary.resolver, "api", boundary.files, settings)
    package = package_for(item)

    def outcome(rationale, *entries):
        looked_up = [{"component_id": "api", "context": {**one, "primary_evidence_ids": [item["evidence_id"]]}} for one in entries]
        [answer] = accept_obligations(package, proposal_for(package, item["reference"], rationale=rationale), boundary.resolver,
                                      looked_up=looked_up)
        assert answer["outcome"] == "satisfied" or any(entry["name"] in gap and entry["path"] in gap for gap in answer["gaps"])
        return answer["outcome"]

    for rationale in rationales:
        assert outcome(rationale, entry) == "cannot_verify", rationale
        assert outcome(rationale) == "satisfied", rationale
        assert sure is None or outcome(rationale, {**entry, **sure}) == "satisfied", rationale


def held(entry, said, *, asked="Own::Run", cited=(), as_shipped=(), evidence_ids=("e",)):
    return bool(open_entries.gaps([{**entry, "primary_evidence_ids": ["e"]}], [said], evidence_ids=evidence_ids, asked=[asked],
                                  cited=cited, as_shipped=as_shipped))


@pytest.mark.parametrize("said, asked, holds", [
    ("The index is a constant.", "Own::Run", False),
    ("Rechecks and CheckIndexes are other words.", "Own::Run", False),
    ("First rejects it.", "Own::Run", True),
    ("First loads it.", "First::Run", False),
    ("Own::CheckIndex rejects it.", "Own::CheckIndex", False),
    ("CheckIndex rejects it.", "Own::CheckIndex", True),
    ("First::CheckIndex rejects it.", "app::First::CheckIndex", True),
    ("It is checked (first.cpp:12).", "Own::Run", True),
    ("It is checked in first.cpp, lines 2-10.", "Own::Run", True),
    ("It is checked (first.cpp:30).", "Own::Run", False),
    ("It is checked in notfirst.cpp.", "Own::Run", False),
])
def test_an_entry_counts_when_its_name_class_file_or_lines_are_used(said, asked, holds):
    assert held(CHECK, said, asked=asked) is holds


@pytest.mark.parametrize("path, lines, holds", [("src/first.cpp", [20, 22], True), ("src/first.cpp", [21, 22], False), ("other.cpp", [10, 20], False)])
def test_a_citation_of_uncertain_code_holds_the_pass(path, lines, holds):
    assert held(CHECK, "It is checked.", cited=[{"path": path, "lines": lines}]) is holds


@pytest.mark.parametrize("change, holds", [
    ({}, False), ({"text": side_context.NO_ROOM}, True), ({"text": "bool f() {\n[lines 151-160 not shown]"}, True),
    ({"found_as": "declared", "text": "bool CheckIndex(int at);"}, True), ({"found_as": "declared", "text": "int CheckIndex;"}, False),
    ({"kind": "definition", "text": side_context.NO_ROOM}, True), ({"kind": "macro", "definitions": []}, True),
    ({"looked_for": "vendor::CheckIndex", "match": "possible"}, True), ({"also_not_shown": ["Other::Size at a.cpp:3"]}, True)])
def test_code_that_was_not_given_in_full_carries_no_pass(change, holds):
    assert held({**CHECK, **SURE, **change}, "CheckIndex rejects it.") is holds


def test_names_that_were_only_listed_carry_no_pass():
    assert held({**CHECK, "also_not_shown": ["Other::Size at a.cpp:3"]}, "Size bounds it.")
    assert held({"kind": "named_code", "name": "Left", "match": "possible", "not_looked_for": ["Left", "Right"], "text": "x"}, "Right bounds it.")


def test_unnamed_code_that_was_not_given_in_full_carries_no_pass():
    lines = {"kind": "definition", "path": "limits.h", "lines": [3, 3]}
    [gap] = open_entries.gaps([{**lines, "text": side_context.NO_ROOM, "primary_evidence_ids": ["e"]}], ["The index is bounded."],
                              evidence_ids=["e"], asked=["Own::Run"], cited=(), as_shipped=())
    assert gap.endswith("unnamed code at limits.h:3-3")
    assert held({"kind": "named_code", "name": "unnamed code", "also_not_shown": ["unnamed code at limits.h:3"]}, "The index is bounded.")
    assert not held({**lines, "text": "const int kRows = 4;"}, "kRows bounds the index.")


@pytest.mark.parametrize("entry", [
    {"kind": "macro", "definitions": [{"definition": "#define ROWS 4"}], "further_definitions": 1},
    {"kind": "macro", "definitions": [{"definition": "#define ROWS 4"}], "list_may_be_incomplete": ["not all files were read"]},
    {"kind": "macro", "definitions": [{"note": "defined outside the reviewed source"}], "further_definitions": 0},
    {"kind": "macro", "definitions": [{"definition": "#define ROWS 4 ..."}], "further_definitions": 0},
    {"kind": "macro_expansion", "definitions": [{"definition": "#define ROWS LINES", "uses": [{"name": "LINES", "note": "not reviewed"}]}]},
    {"kind": "macro_expansion", "definitions": [{"definition": "#define ROWS LINES", "further_uses": 2}]},
    {"kind": "macro_expansion", "definitions": [{"definition": "#define ROWS 4", "limit": "not settled"}]},
    {"kind": "macro_expansion", "definitions": [{"definition": "#define ROWS 4"}], "not_established": [{"reason": "no record"}]},
    {"kind": "macro_function", "text": "int ROWS() {\n[lines 4-9 not shown]"},
    {"kind": "call", "relation": "callee", "match": "exact", "text": "int ROWS() {\n[lines 4-9 not shown]"},
    {"kind": "log_helper", "ambiguous": True, "text": "int ROWS() { return 4; }"},
], ids=["further", "list", "note", "cut", "used-macro", "further-used", "limit", "not-established", "macro-function", "called", "ambiguous"])
def test_every_kind_of_entry_says_itself_that_it_is_uncertain(entry):
    entry = {"name": "ROWS", **entry}
    assert held(entry, "ROWS bounds the index.") and not held(entry, "The index is a constant.")
    sure = {"definitions": [{"definition": "#define ROWS 4"}]} if "definitions" in entry else {"text": "int ROWS() { return 4; }"}
    assert not held({**entry, **sure, "further_definitions": 0, "list_may_be_incomplete": [], "not_established": [], "ambiguous": False},
                    "ROWS bounds the index.")


def test_a_macro_that_the_compiler_replaced_by_nothing_or_left_out_is_known_without_its_text():
    empty = {"note": "source left out", "expands_to_no_code": True}
    recorded = {"kind": "macro_expansion", "name": "TRACE", "definitions": [empty]}
    possible = {"kind": "macro", "name": "TRACE", "definitions": [{"note": "source left out"}]}

    def reasons(*entries):
        return open_entries.gaps([{**entry, "primary_evidence_ids": ["e"]} for entry in entries], ["TRACE is no code."],
                                 evidence_ids=["e"], asked=["Own::Run"], cited=(), as_shipped=())
    assert not reasons(recorded) and not reasons(possible, recorded)
    left_out = {"definitions": [], "not_compiled": [{"builds": ["server"], "lines": [3], "directive": 2}]}
    assert not reasons(possible, {**recorded, **left_out})
    assert reasons(possible) and reasons(possible, {**recorded, "name": "OTHER"})
    for unsure in ({"definitions": [{**empty, "limit": "not settled"}]}, {"definitions": [empty, {"note": "source left out"}]},
                   {"definitions": []}, {**left_out, "not_established": [{"reason": "not looked up"}]},
                   {"not_established": [{"reason": "not looked up"}]}):
        assert reasons({**recorded, **unsure}) and reasons(possible, {**recorded, **unsure})


def test_an_answer_that_says_it_depends_on_the_switch_is_not_held_for_it():
    assert held(SWITCH, "bStrict is on.") and not held(SWITCH, "bStrict is on.", as_shipped=["bStrict"])
    assert not held(SWITCH, "It is bounded.") and not held(SWITCH, "bStrict is on.", evidence_ids=["other"])
