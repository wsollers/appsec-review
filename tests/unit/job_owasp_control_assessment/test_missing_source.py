"""An answer that calls readable source missing is not taken before that source was read."""
from __future__ import annotations

from dataclasses import replace
import errno
import sqlite3
from types import SimpleNamespace

import pytest

from appsec_review.inference import ModelResult
from appsec_review.machine_faults import MachineFault
from appsec_review.owasp_workbench import assessment, macros, missing_source, side_context, subject_selection, whole_source
from appsec_review.owasp_workbench.assessment import ModelOutputError
from appsec_review.owasp_workbench.evidence import EvidenceLookupError
from appsec_review.owasp_workbench.macros import Macros
from appsec_review.retrieval.source_resolution import SourceUnreadable
from tests.unit.job_owasp_control_assessment.test_audit_assessment import (
    BATCH, PROFILE, ROOT, assessment_package, unknown_turn,
)
from tests.unit.job_owasp_control_assessment.test_preprocessor import LINUX, build
from tests.unit.job_owasp_control_assessment.test_refused_answers import (  # noqa: F401
    COPILOT, REFUSAL, asked, fallbacks,
)

LISTED = "def clean_name(name):\n    return name.strip()\n\n\ndef unrelated():\n    return 1\n"
ROUTES = "def show_user(request):\n    return find_user(request.db, clean_name(request.name))\n\n\ndef other():\n    return 2\n"
QUERY = "def find_user(db, name):\n    return db.execute(\"select * from users where name = '%s'\" % name)\n"


@pytest.fixture
def case(accepted, settings):
    boundary = accepted({"app.py": QUERY, "names.py": LISTED, "routes.py": ROUTES, "unlisted.py": "def hidden_check():\n    pass\n"})
    first, *others = boundary.files
    package = assessment_package(boundary.resolver.materialize(first.identity, component_id="api"))
    package["expansion_identities"] += [item.identity for item in others if item.path != "unlisted.py"]
    for item in package["proof_obligations"]:
        if item["supported"]:
            item["subject"] = {**(item.get("subject") or {}), "name": "find_user"}
    return boundary, package, replace(settings, cannot_verify_review_share=0.0, max_turns=4, max_assessor_rounds=3)


def assess(case, tmp_path, reason, *, fail_after=None, profile=PROFILE, **limits):
    boundary, package, settings = case
    calls = []

    def infer(request, **_):
        calls.append(request)
        if fail_after and len(calls) > fail_after:
            raise ModelOutputError("no usable answer")
        turn = unknown_turn(request)
        for item in turn["results"][0]["obligations"]:
            text = reason if isinstance(reason, str) else reason[min(len(calls), len(reason)) - 1]
            item["rationale"] = f"{text} (answer {len(calls)})"
        return ModelResult(turn)

    result = assessment.run_batch(
        repository_root=ROOT, run_root=tmp_path, batch=BATCH, packages=[package],
        settings=replace(settings, **limits), worker_profile=profile, reviewer_profile=None,
        resolver=boundary.resolver, infer=infer)
    rationale, = {item["rationale"] for item in result["results"][0]["obligations"] if item.get("rationale")}
    return calls, result, rationale


def read(request):
    return [record["excerpt"] for entry in request.transcript for record in entry.get("evidence", ())
            if "excerpt" in record]


@pytest.mark.parametrize("reason, given", [
    ("The body of clean_name is not in the evidence", "def clean_name"),
    ("The callers were not supplied, so the origin of name is unknown", "def show_user"),
    ("names.py was not supplied", "def clean_name"),
])
def test_source_called_missing_is_read_before_the_answer_counts(case, tmp_path, reason, given):
    calls, result, rationale = assess(case, tmp_path, reason)
    first, second = calls  # The second answer says the same again and is taken: this happens once.
    assert not read(first) and [given in text for text in read(second)] == [True]
    if not reason.startswith("names.py"):
        assert "unrelated" not in read(second)[0] and "def other" not in read(second)[0]
    assert second.transcript[0] == {"read_first": missing_source.READ_FIRST}
    assert rationale.endswith("(answer 2)") and result["worker"]["status"] == "succeeded"
    assert result["worker"]["retrieval_requests"] == 1


@pytest.mark.parametrize("reason, limits", [
    ("hidden_check is defined in unlisted.py, which was not supplied", {}),
    ("The name may be unsafe", {}),
    ("The body of find_user does not settle it", {}),
    ("The body of clean_name is not in the evidence", {"max_queries": 0}),
])
def test_no_extra_turn_without_something_to_read_or_a_lookup_to_use_it(case, tmp_path, reason, limits):
    calls, result, _ = assess(case, tmp_path, reason, **limits)
    assert len(calls) == 1 and result["worker"]["status"] == "succeeded"


def test_the_last_round_is_followed_by_one_that_takes_only_verdicts(case, tmp_path):
    calls, result, rationale = assess(case, tmp_path, "The body of clean_name is not in the evidence",
                                      max_assessor_rounds=1)
    assert len(calls) == 2 and rationale.endswith("(answer 2)") and result["worker"]["status"] == "succeeded"
    assert calls[1].task_input["remaining_budget"]["final_required"]
    assert calls[1].task_input["contract"]["actions"] == ["final"]


def test_the_first_answer_stands_when_the_turn_after_it_fails(case, tmp_path):
    calls, result, rationale = assess(case, tmp_path, "The body of clean_name is not in the evidence", fail_after=1)
    assert len(calls) > 1 and rationale.endswith("(answer 1)")
    assert result["worker"]["status"] == "succeeded"


IN_TURN = ("The body of clean_name is not in the evidence", "The callers were not supplied",
           "The body of `unrelated` is not in the evidence")


@pytest.mark.parametrize("fail_after, taken", [(None, 3), (2, 2)], ids=["at-most-twice", "newest-answer-stands"])
def test_an_answer_that_then_misses_something_else_gets_that_too(case, tmp_path, fail_after, taken):
    calls, result, rationale = assess(case, tmp_path, IN_TURN, fail_after=fail_after)
    second, third = calls[1:3]
    assert not any("def show_user" in text for text in read(second))
    assert any("def clean_name" in text for text in read(second)) and any("def show_user" in text for text in read(third))
    assert rationale.endswith(f"(answer {taken})") and result["worker"]["status"] == "succeeded"
    if fail_after is None:
        assert len(calls) == 3 and "def unrelated" not in str([read(call) for call in calls])


@pytest.mark.parametrize("limits", [{"max_turns": 1}, {"max_turns": 1, "max_assessor_rounds": 1}, {"max_assessor_rounds": 1}],
                         ids=["one-turn", "one-turn-and-round", "one-round"])
def test_both_readings_get_their_turn_when_the_settings_leave_none(case, tmp_path, limits):
    calls, result, rationale = assess(case, tmp_path, IN_TURN, profile={**PROFILE, "retries": 0}, **limits)
    assert len(calls) == 3 and rationale.endswith("(answer 3)") and result["worker"]["status"] == "succeeded"
    assert any("def show_user" in text for text in read(calls[2]))


def test_what_is_in_no_readable_source_is_named_in_the_answer(case, tmp_path):
    case[0].resolver.whole_source = whole_source.WholeSource(case[0].resolver.scope.source_files, open_source=case[0].resolver.source_text)
    _, result, _ = assess(case, tmp_path, "The bodies of clean_name() and lost_check() are not in the evidence")
    said, = {text for item in result["results"][0]["obligations"] for text in item["limitations"]
             if text.startswith(missing_source.NOT_FOUND)}
    assert said == missing_source.NOT_FOUND + "lost_check"


CLASSES = {
    "app/a.cpp": "bool First::Validate() {\n    return true;\n}\nbool Second::Validate() {\n    return true;\n}\n",
    "app/b.cpp": "void Own::run() {\n    Validate();\n}\nbool Third::Validate() {\n    return a;\n}\n"
                 "bool Own::Validate() {\n    return b;\n}\n",
}


def whole(source, files=tuple(CLASSES)):
    return whole_source.WholeSource([SimpleNamespace(path=path, identity=path, language="C++") for path in files],
                                    open_source=source)


def told(proposal, packages, source, files=tuple(CLASSES), **limits):
    row, = missing_source.with_not_found(proposal, packages, (), source and whole(source, files),
                                         **{"max_items": 9, "max_chars": 900, **limits})["results"]
    return row["obligations"][0]["limitations"]


def undecided(rationale, reached=(), **answer):
    record = {"evidence_id": "e", "source_subject": {"language": missing_source.C_CPP, "name": "Own::run"},
              "reference": {"source_identity": "app/b.cpp", "locator": {"path": "app/b.cpp", "file_sha256": "s", "lines": [1, 3]}}}
    package = {"row_id": "r", "component": {"component_id": "c"}, "evidence_references": [record],
               "proof_obligations": [{"obligation_id": "o", "evidence_ids": ["e"], "supported": True,
                                      "subject": {"name": "Own::run"}}], "called_functions": {"e": list(reached)}}
    item = {"obligation_id": "o", "outcome": "cannot_verify", "evidence_requests": [], "limitations": [], "assumptions": [],
            "rationale": rationale, **answer}

    class Source(Read):
        sha256 = "s"

        def __init__(self, path):
            self.path, self.lines = path, CLASSES[path].splitlines()
            self.subjects = subject_selection.parse_subjects(CLASSES[path], language=self.language)

    return {"results": [{"row_id": "r", "obligations": [item]}]}, [package], Source


def looked_up(*args, **answer):
    proposal, packages, source = undecided(*args, **answer)
    found = missing_source.missing_source(proposal, packages, (), (), CLASSES, open_source=source, most=2, max_lines=100)
    return [(request["source_identity"], request["locator"]["lines"]) for request in found]


OWN, THIRD = ("app/b.cpp", [7, 9]), ("app/b.cpp", [4, 6])


def test_a_function_of_another_class_does_not_take_the_place_of_the_missing_one():
    assert looked_up("The body of Third::Validate is missing.") == [THIRD]
    assert looked_up("Something is missing.", assumptions=["Third::Validate in b.cpp checks the owner."]) == [THIRD]
    assert looked_up("The body of `Validate` is missing.")[0] == OWN  # the class of the asked function
    assert looked_up("The body of Gone::Validate is missing.")[0] == THIRD  # nothing better


def test_every_readable_file_is_searched_and_the_own_one_comes_first():
    listed = [f"app/other{number}.cpp" for number in range(60)]
    proposal, packages, source = undecided("The body of `Validate` and of Gone::check() is missing.")
    opened = []

    def read(identity):
        opened.append(identity)
        return source("app/a.cpp" if identity in listed else identity)

    given = missing_source.missing_source(proposal, packages, (), (), [*listed, "app/b.cpp"], open_source=read, most=2,
                                          max_lines=100)
    assert (given[0]["source_identity"], given[0]["locator"]["lines"]) == OWN and len(set(opened)) == 61
    assert told(proposal, packages, source) == [missing_source.NOT_FOUND + "Gone::check"]


def test_only_a_search_of_the_whole_source_says_that_something_is_nowhere():
    proposal, packages, source = undecided("The body of Gone::check() is missing.")

    def partly(identity):
        if identity == "app/a.cpp":
            raise ValueError("not readable")
        return source(identity)

    assert told(proposal, packages, None) == told(proposal, packages, partly) == []


def test_a_name_in_a_form_that_is_not_understood_is_said_to_be_open():
    proposal, packages, source = undecided("The body of Gone::check() is missing.")

    class Using(source):
        def __init__(self, path):
            super().__init__(path)
            self.lines = [*self.lines, "using Gone::check;"]

    assert told(proposal, packages, Using) == [missing_source.NOT_UNDERSTOOD + "Gone::check"]
    assert told(proposal, packages, source) == [missing_source.NOT_FOUND + "Gone::check"]


def test_a_failing_disk_is_not_a_function_that_is_nowhere():
    proposal, packages, _ = undecided("The body of Gone::check() is missing.")

    def broken(identity):
        raise OSError(errno.EIO, "the disk doesn't answer")

    with pytest.raises(OSError, match="doesn't answer"):
        told(proposal, packages, broken)


def test_a_lookup_that_failed_through_the_disk_is_not_a_function_that_is_nowhere():
    proposal, packages, _ = undecided("The body of Gone::check() is missing.")
    failed = EvidenceLookupError("citation lookup did not complete")

    def broken(identity):
        raise failed

    assert told(proposal, packages, broken) == []
    failed.__cause__ = sqlite3.OperationalError("disk I/O error")
    with pytest.raises(MachineFault, match="disk I/O error"):
        told(proposal, packages, broken)


@pytest.mark.parametrize("fault", [OSError(errno.EMFILE, "too many open files"), OSError(errno.EIO, "disk")], ids=str)
def test_a_file_is_not_passed_over_through_a_fault_of_the_machine(fault):
    reached = {"name": "Second::Validate", "identity": "app/a.cpp", "path": "app/a.cpp", "file_sha256": "s", "lines": [4, 6],
               "readable": False, "through": ["Check"]}
    errors = []

    def look(name, reached, search, *arguments, **options):
        proposal, packages, source = undecided(f"The body of {name} is missing.", reached)

        def read(identity):
            if errors:
                raise errors[0]
            return source(identity)

        return search(proposal, packages, *arguments, open_source=read, **options)

    for asked in (
            ("Third::Validate", [], missing_source.missing_source, (), (), CLASSES),
            ("Second::Validate", [reached], missing_source.missing_definitions, None)):
        options = {"most": 2, "max_lines": 100} if len(asked) > 4 else {"listed": ["app/b.cpp"]}
        errors[:] = []
        assert look(*asked, **options)
        errors[:] = [fault]
        with pytest.raises(OSError) as raised:
            look(*asked, **options)
        assert raised.value is fault
        errors[:] = [SourceUnreadable("indexed source cannot be opened: gone")]
        assert not look(*asked, **options)


def test_the_function_that_an_established_call_leads_to_comes_first():
    reached = {"name": "Second::Validate", "identity": "app/a.cpp", "path": "app/a.cpp", "file_sha256": "s", "lines": [4, 6],
               "readable": True}
    assert looked_up("The body of `Validate` is missing.", [reached])[0] == ("app/a.cpp", [4, 6])


def test_an_established_callee_of_another_component_is_given_as_plain_code():
    reached = {"name": "Second::Validate", "identity": "app/a.cpp", "path": "app/a.cpp", "file_sha256": "s", "lines": [4, 6],
               "readable": False, "through": ["Check"]}
    proposal, packages, source = undecided("The body of Second::Validate is missing.", [reached])
    entry, = missing_source.missing_definitions(proposal, packages, None, open_source=source, listed=["app/b.cpp"])
    assert (entry["kind"], entry["match"], entry["through"], entry["asked"]) == (
        side_context.CALL, "exact", ["Check"], ["Own::run"])
    assert "bool Second::Validate()" in entry["text"] and "First" not in entry["text"]
    again = [{"definitions": [entry]}]
    assert missing_source.missing_definitions(proposal, packages, None, open_source=source, listed=["app/b.cpp"],
                                              transcript=again) == []


def test_a_namesake_of_another_class_is_not_what_was_missing():
    proposal, packages, source = undecided("The bodies of Gone::Validate and Third::Validate are missing. " + " ".join(
        f"Lost::part{number} is missing." for number in range(9)))
    assert told(proposal, packages, source, max_items=5, max_chars=400) == [
        missing_source.NOT_FOUND + "Gone::Validate, Lost::part0, Lost::part1, Lost::part2 and 6 more"]


def given(monkeypatch, said, files, transcript=()):
    for path, text in files.items():
        monkeypatch.setitem(CLASSES, path, text)
    proposal, packages, source = undecided(said)
    return missing_source.missing_definitions(proposal, packages, {}, open_source=source, listed=(), transcript=transcript,
                                              whole=whole(source, tuple(CLASSES)))


LONG = "int FreeRows(int a) {\n" + "".join(f"    a += {'1' * 150}{number};\n" for number in range(110)) + "    return a;\n}\n"


def test_a_second_definition_without_room_leaves_the_first_only_possible(monkeypatch):
    short, long = given(monkeypatch, "The body of FreeRows is missing.", {"app/c.cpp": "int FreeRows(int a) {\n    return a;\n}\n", "lib/d.cpp": LONG})
    assert (short["path"], short["match"], short["one_of"]) == ("app/c.cpp", "possible", 2)
    assert (long["path"], long["match"], long["text"]) == ("lib/d.cpp", "possible", side_context.NO_ROOM)


def test_code_that_another_function_was_given_counts_for_this_one_too(monkeypatch):
    before = [{"definitions": [{"kind": "definition_by_name", "name": "Other::FreeRows", "path": "x.cpp", "lines": [1, 2],
                                "match": "possible", "text": "x", "asked": ["Other::Run"]}]}]
    files = {"a.cpp": "void One::FreeRows()\n{\n}\n", "b.cpp": "void Two::FreeRows()\n{\n}\n"}
    found = given(monkeypatch, "The body of FreeRows is missing.", files, transcript=before)
    assert found and all(entry["match"] == "possible" and entry["primary_evidence_ids"] for entry in found)


def test_code_without_room_is_named_with_its_place_and_size_once(monkeypatch):
    entry, = given(monkeypatch, "The body of FreeRows is missing.", {"lib/d.cpp": LONG})
    assert (entry["name"], entry["path"], entry["lines"], entry["text"]) == ("FreeRows", "lib/d.cpp", [1, 113], side_context.NO_ROOM)
    assert entry["bytes"] > missing_source.MAX_DEFINITION_BYTES
    assert given(monkeypatch, "The body of FreeRows is missing.", {}, transcript=[{"definitions": [entry]}]) == []


def test_everything_that_is_left_out_is_named(monkeypatch):
    names = [f"FreeRow{number}" for number in range(12)]
    monkeypatch.setattr(missing_source, "MAX_UNSENT", 2)
    monkeypatch.setattr(missing_source, "MAX_DEFINITION_BYTES", 0)
    *named, rest = given(monkeypatch, f"The bodies of {', '.join(names)} are missing.", {
        "lib/d.cpp": "".join(f"int {name}(int a) {{\n    return a;\n}}\n" for name in names)})
    assert [entry["name"] for entry in named] == names[:2] and rest["match"] == "possible"
    assert rest["also_not_shown"] == [f"{name} at lib/d.cpp:{3 * at + 1}" for at, name in enumerate(names) if at >= 2]


def test_a_refusal_reads_nothing_and_the_next_model_may_read_once(case, tmp_path, fallbacks):  # noqa: F811
    boundary, package, settings = case
    supported = next(item for item in package["proof_obligations"] if item["supported"])
    package["proof_obligations"].append({**supported, "obligation_id": "another-question"})
    calls = []

    def infer(request, **_):
        calls.append(request)
        turn = unknown_turn(request)
        for item in turn["results"][0]["obligations"]:
            if item["obligation_id"] != "another-question":
                item["rationale"] = "The name may be unsafe."
            elif request.model == PROFILE["model"]:
                item.update(REFUSAL, evidence_requests=[])
                item["rationale"] += " The body of clean_name is not in the evidence."
            else:
                item["rationale"] = "The body of clean_name is not in the evidence."
        return ModelResult(turn, served_model=request.model)

    result = assessment.run_batch(
        repository_root=ROOT, run_root=tmp_path, batch=BATCH, packages=[package], settings=settings, infer=infer,
        worker_profile=COPILOT["worker_profile"], reviewer_profile=None, resolver=boundary.resolver)
    assert [(call.model, bool(read(call)), len(asked(call))) for call in calls] == [
        (PROFILE["model"], False, 2), ("third", False, 1), ("third", True, 1)]
    row, = result["results"]
    assert result["terminal_state"] == "succeeded" and not [gap for gap in row["gaps"] if "refused" in gap]


HEADER = """#pragma once
#define KEEP_LINE(x) \\
    keep(__FILE__, \\
         x)
static constexpr int kMaxRows =
    16;
enum Mode {
    kFast = 1,
};
char lastName[kMaxRows];
typedef int RowId;
void other() {
    const int kInner = 2;
}
int total = kMaxRows;
"""


@pytest.mark.parametrize("name, lines", [
    ("KEEP_LINE", None), ("kMaxRows", [5, 6]), ("kFast", [8, 8]), ("lastName", [10, 10]), ("RowId", [11, 11]),
    ("kInner", None), ("total_rows", None),
])
def test_constants_and_array_sizes_are_found_where_they_are_defined(accepted, name, lines):
    header = accepted({"app/rows.h": HEADER}, languages={"app/rows.h": "C++"})
    source = header.resolver.source_text(header.files[0].identity)
    assert missing_source._spans(source, {name}, set()) == ([tuple(lines)] if lines else [])


def test_a_macro_without_room_is_named_first_and_given_in_the_extra_turn():
    macro = {"kind": "macro", "name": "KEEP_LINE", "further_definitions": 1, "definitions": [
        {"path": "app/rows.h", "line": 2, "definition": "#define KEEP_LINE(x) keep(x)"}]}
    large = {**macro, "name": "KEEP_ALL", "definitions": [
        {**macro["definitions"][0], "definition": "#define KEEP_ALL " + "a" * missing_source.MAX_DEFINITION_BYTES}]}
    record = {"evidence_id": "e", "source_subject": {"language": missing_source.C_CPP, "name": "run"},
              "reference": {"source_identity": "main", "locator": {"path": "app/main.cpp", "lines": [1, 4]}}}
    package = {"row_id": "r", "component": {"component_id": "c"}, "evidence_references": [record],
               "proof_obligations": [{"obligation_id": "o", "evidence_ids": ["e"]}], "call_context": {"context": [
                   {**side_context.only_named(macro), "primary_evidence_ids": ["e"]}]}}
    answer = {"obligation_id": "o", "outcome": "cannot_verify", "evidence_requests": [], "limitations": [],
              "rationale": "The definitions of KEEP_LINE and KEEP_ALL are missing."}
    found = missing_source.missing_definitions(
        {"results": [{"row_id": "r", "obligations": [answer]}]}, [package],
        {"entries": {"k": macro, "l": large}, "used": {"e": {"KEEP_LINE": ["k"], "KEEP_ALL": ["l"]}}, "files": [],
         "around": {}}, open_source=lambda _: None, listed=())
    assert [(entry["name"], len(entry["definitions"]), entry["further_definitions"]) for entry in found] == [
        ("KEEP_LINE", 1, 1), ("KEEP_ALL", 0, 2)]


LIMITED = {
    "app/main.cpp": '#include "names.h"\nvoid run(char *name) {\n    keep(name);\n}\n',
    "app/names.h": "#ifdef SMALL_BUILD\n#define NAME_LIMIT 16\n#endif\n"
                   "#ifdef SMALL_BUILD\nstatic const int kRows = 4;\n#endif\n",
    "app/sizes.h": "#define NAME_LIMIT 65536\n",
}


class Read:
    language = missing_source.C_CPP

    def __init__(self, path):
        self.path, self.lines = path, LIMITED[path].splitlines()
        self.subjects = subject_selection.parse_subjects(LIMITED[path], language=self.language)


def limited(said, definitions, listed=(), **options):
    record = {"evidence_id": "e", "source_subject": {"language": missing_source.C_CPP, "name": "run"},
              "reference": {"source_identity": "app/main.cpp", "locator": {"path": "app/main.cpp", "lines": [2, 4]}}}
    package = {"row_id": "r", "component": {"component_id": "c"}, "evidence_references": [record],
               "proof_obligations": [{"obligation_id": "o", "evidence_ids": ["e"]}]}
    answer = {"obligation_id": "o", "outcome": "cannot_verify", "evidence_requests": [], "limitations": [],
              "rationale": f"The value of {said} is missing."}
    return missing_source.missing_definitions({"results": [{"row_id": "r", "obligations": [answer]}]}, [package],
                                              definitions, open_source=Read, listed=listed, **options)


def test_a_macro_called_missing_is_given_with_its_conditions_builds_and_other_definitions(tmp_path):
    known = Macros({"small": build(tmp_path / "small", LINUX, LIMITED, options="-DSMALL_BUILD"),
                    "large": build(tmp_path / "large", LINUX, {**LIMITED, "app/names.h": "\n"}),
                    "tool": build(tmp_path / "tool", LINUX, {
                        "app/main.cpp": "int a;\n", "app/tool.h": "#define NAME_LIMIT 1\n"})}, paths=LIMITED, read=LIMITED.get)
    table = {"entries": {}, "used": {}, "files": ["app/names.h"], "around": {"app/main.cpp": [0]},
             "readers": {"app/main.cpp": ["large", "small"]}, "defined": macros.indexed(known, {"app/names.h"}, str)}
    entry, = limited("NAME_LIMIT", table)
    first, second = entry["definitions"]
    assert first == {"path": "app/names.h", "line": 2, "definition": "#define NAME_LIMIT 16", "read_by": ["small"],
                     "conditions": ["defined(SMALL_BUILD)"]}
    assert (second["definition"], second["read_by"]) == ("#define NAME_LIMIT 65536", ["large", "small"])
    assert entry["further_definitions"] == 0 and entry["includes_not_followed"]
    table["readers"] = {"app/main.cpp": ["large"]}
    table["defined"]["NAME_LIMIT"]["definitions"][1]["read_by"] = ["small"]
    table["defined"]["NAME_LIMIT"]["further_definitions"] = 1
    assert (limited("NAME_LIMIT", table)[0]["further_definitions"], limited("NAME_LIMIT", table)[0]["definitions"]) == (1, [])
    constant, = limited("kRows", table)
    assert constant["conditions"] == ["defined(SMALL_BUILD)"] and constant["text"] == "static const int kRows = 4;"


def test_a_macro_in_a_readable_file_is_never_given_as_a_bare_line():
    entry, = limited("NAME_LIMIT", None, listed=["app/names.h", "app/sizes.h"])
    assert [(item["definition"], item.get("conditions")) for item in entry["definitions"]] == [
        ("#define NAME_LIMIT 16", ["defined(SMALL_BUILD)"]), ("#define NAME_LIMIT 65536", None)]
    assert entry["list_may_be_incomplete"] == [macros.FILES_ONLY] and entry["other_meaning"] == macros.NOT_SEARCHED


def test_a_macro_that_was_not_followed_is_given_from_the_builds(tmp_path):
    known = Macros({"small": build(tmp_path, LINUX, LIMITED)})
    table = {"entries": {"k": {"kind": "macro", "name": "NAME_LIMIT", "definitions": [], "further_definitions": 2,
                               "not_followed": True}}, "used": {"e": {"NAME_LIMIT": ["k"]}}, "files": [], "around": {},
             "readers": {"app/main.cpp": ["small"]}, "defined": macros.indexed(known, {"app/names.h"}, str)}
    entry, = limited("NAME_LIMIT", table)
    assert [item["definition"] for item in entry["definitions"]] == ["#define NAME_LIMIT 16", "#define NAME_LIMIT 65536"]
    assert "not_followed" not in entry


def test_a_long_definition_is_cut_after_its_credentials_were_hidden():
    key = "hunter2hunter2hunter"
    text = "#define NAME_LIMIT " + "a" * 552 + f' api_key = "{key}"\n'
    entry = macros.in_files({"app/names.h": text}, {"NAME_LIMIT"}, missing_source._hide)[0]
    assert "hunter" not in str(entry)
    LIMITED["app/long.h"] = text
    try:
        entry, = limited("NAME_LIMIT", None, listed=["app/long.h"])
    finally:
        del LIMITED["app/long.h"]
    assert "NAME_LIMIT" in str(entry) and "hunter" not in str(entry)


def test_a_credential_in_the_condition_around_a_constant_is_hidden(monkeypatch):
    condition = 'api_key = "hunter2hunter2hunter"'
    monkeypatch.setitem(LIMITED, "app/names.h", f"#if {condition}\nstatic const int kRows = 4;\n#endif\n")
    table = {"entries": {}, "used": {}, "files": ["app/names.h"], "around": {"app/main.cpp": [0]}, "readers": {}, "defined": {}}
    entry, = limited("kRows", table)
    assert entry["conditions"] and "hunter" not in str(entry)


def test_unnamed_code_that_is_left_out_is_listed_with_its_place(monkeypatch):
    monkeypatch.setattr(missing_source, "MAX_DEFINITION_BYTES", 0)
    monkeypatch.setattr(missing_source, "MAX_UNSENT", 0)
    monkeypatch.setitem(LIMITED, "app/names.h", "static const int kRows = 4;\n")
    table = {"entries": {}, "used": {}, "files": ["app/names.h"], "around": {"app/main.cpp": [0]}, "readers": {}, "defined": {}}
    entry, = limited("kRows", table, whole=whole(Read, files=()))
    assert entry["also_not_shown"] == ["unnamed code at app/names.h:1"]


def test_a_constant_that_is_also_defined_elsewhere_says_so(tmp_path):
    files = {**LIMITED, **{f"far/rows{number}.h": f"\nconstexpr int kRows = {number};\n" for number in range(4)}}
    known = Macros({"small": build(tmp_path, LINUX, files)}, paths=files, read=files.get)
    table = {"entries": {}, "used": {}, "files": ["app/names.h"], "around": {"app/main.cpp": [0]}, "readers": {}, "defined": {},
             "constants": known.constants({"app/names.h"})}
    entry, = limited("kRows", table)
    assert entry["also_defined_at"] == [{"path": f"far/rows{number}.h", "line": 2} for number in range(3)]
    assert entry["further_places"] == 1 and "`also_defined_at`" in side_context.rule([{"kind": missing_source.DEFINITION}])
    assert known.constants({"app/main.cpp"}) == {}
