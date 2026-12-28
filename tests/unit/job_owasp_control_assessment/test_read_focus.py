"""A long file is given as the lines the questions are about, not as its first lines."""
from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.config.owasp import ReviewFlow
from appsec_review.inference import ModelResult
from appsec_review.owasp_workbench import assessment
from appsec_review.owasp_workbench.read_focus import (
    ASKED, CALLED, CALLER, DECLARED, START, TYPE, ReadFocus, SourceText, subtract,
)
from appsec_review.owasp_workbench.subject_selection import C_CPP, parse_subjects
from tests.unit.job_owasp_control_assessment.test_audit_assessment import (
    BATCH, PROFILE, ROOT, assessment_package, unknown_turn,
)

APP = ("def handler(cursor, user):\n    if check_access(user):\n"
       "        return cursor.execute('SELECT * FROM users WHERE id = ' + user)\n")
FILLER = "".join(f"def unrelated_{number}():\n    return {number}\n\n" for number in range(400))
CHECK = "def check_access(user):\n    allowed = user.role == 'admin'\n    return allowed\n"
LONG = FILLER + CHECK + "\n\n" + "".join(f"tail_{number} = {number}\n" for number in range(40))
FIRST = FILLER.count("\n") + 1


@pytest.fixture
def case(accepted, settings):
    def make(files, **limits):
        boundary = accepted({"app.py": APP, **files})
        boundary.resolver.max_source_lines = 800
        package = assessment_package(boundary.resolver.materialize(boundary.files[0].identity, component_id="api"))
        package["expansion_identities"] += [item.identity for item in boundary.files[1:]]
        return boundary, package, replace(settings, **{"max_source_lines": 800, "max_queries": 60, "max_turns": 4,
                                                       "max_assessor_rounds": 4,
                                                       "max_requests_per_turn": 24, **limits})
    return make


def run(case, tmp_path, answers, **changes):
    """Answer each turn from `answers` (a list of reads), then give a final answer; returns the requests seen."""
    boundary, package, limits = case
    seen = []

    def infer(request, **_):
        seen.append(request)
        if len(seen) <= len(answers):
            return ModelResult({"schema": assessment.TURN_SCHEMA, "action": "retrieve", "requests": answers[len(seen) - 1]})
        return ModelResult(unknown_turn(request))

    result = assessment.run_batch(**{
        "repository_root": ROOT, "run_root": tmp_path, "batch": BATCH, "packages": [package],
        "settings": replace(limits, review_flow=ReviewFlow.DIRECT),
        "worker_profile": {**PROFILE, "max_input_tokens": 200_000},
        "reviewer_profile": {**PROFILE, "model": "inert-reviewer", "max_input_tokens": 256_000},
        "resolver": boundary.resolver, "infer": infer, "independent": False, **changes})
    assert result["worker"]["status"] == "succeeded"
    return seen, result


def lines_given(request):
    return [item["reference"]["locator"]["lines"] for item in request.transcript[-1]["evidence"] if "reference" in item]


def test_a_cut_read_returns_the_named_function_near_the_end_of_the_file(case, tmp_path):
    ready = case({"access.py": LONG})
    identity = ready[0].files[1].identity
    whole = [{"source_identity": identity, "locator": None}]
    seen, result = run(ready, tmp_path, [
        whole, [{"source_identity": identity, "locator": {"lines": [FIRST + 5, 9_999]}}], whole])

    note, *pieces = seen[1].transcript[-1]["evidence"]
    piece = next(item for item in pieces if item["reference"]["locator"]["lines"] == [FIRST, FIRST + 2])
    assert piece["excerpt"] == CHECK.rstrip("\n") and not piece["truncated"]
    assert [1, 800] not in lines_given(seen[1])
    assert f"access.py has {LONG.count(chr(10))} lines" in note["gap"] and f"{FIRST}-{FIRST + 2}" in note["gap"]
    assert '"locator": {"lines": [first, last]}' in note["how_to_read_more"]
    assert "unrelated_399 1198-1199" in note["other_definitions"]
    # The short locator is completed from the accepted record and ends with the file.
    assert lines_given(seen[2]) == [[FIRST + 5, LONG.count("\n")]]
    # Asking for the whole file again brings no line twice.
    again, *rest = seen[3].transcript[-1]["evidence"]
    assert not rest and "already given" in again["gap"]
    [obligation] = [item for item in result["results"][0]["obligations"] if item["obligation"]["supported"]]
    # There was room for more: the file was only too long, and that is what the answer's note says.
    assert any("only the lines chosen for the questions were given: access.py" in note
               for note in obligation["limitations"])
    assert not any("lack of room" in note for note in obligation["limitations"])
    assert "unread_sources" not in result["worker"]["parts"][0]


def test_whole_files_that_do_not_fit_together_give_their_relevant_lines(case, tmp_path):
    wide = "".join(f"value_{number} = compute({number})  # {'x' * 60}\n" for number in range(700))
    ready = case({f"part_{number}.py": f"# {number}\n{wide}{CHECK}" for number in range(12)})
    requests = [{"source_identity": item.identity, "locator": None} for item in ready[0].files[1:]]
    few, _ = run(ready, tmp_path / "few", [requests[:1]])
    assert lines_given(few[1]) == [[1, 704]]
    seen, _ = run(ready, tmp_path / "all", [requests])
    assert lines_given(seen[1]) == [[702, 704]] * 12


C_SOURCE = """#include <stdio.h>
#define MAX_NAME 32

struct account {
    int role;
};

static int check(struct account *a) {
    return a->role;
}

int serve(struct account *a) {
    char name[MAX_NAME];
    return check(a);
}

int entry(void) {
    if (serve(0)) return 1;
    return 0;
}

/* serve(0) is only mentioned here */
int other(void) {
    return 0;
}
"""


def focus_on(excerpt, *, path="lib.c", lines=(12, 15), name="serve"):
    subject = {"name": name, "kind": "function", "language": C_CPP,
               "locator": {"path": path, "file_sha256": "f", "lines": list(lines)}}
    return ReadFocus.of([{"evidence_references": [{
        "evidence_id": "e", "excerpt": excerpt, "source_subject": subject, "reference": {"locator": subject["locator"]}}],
        "proof_obligations": [{"supported": True, "subject": subject, "evidence_ids": ["e"] if excerpt else []}]}], [])


def source(text, path="lib.c"):
    return SourceText(path, "f", text.splitlines(), parse_subjects(text, language=C_CPP), C_CPP)


def test_pieces_are_the_called_function_the_caller_the_type_and_the_macro():
    body = "\n".join(C_SOURCE.splitlines()[11:15])
    found = {(piece.first, piece.last): piece.rank for piece in focus_on(body).pieces(source(C_SOURCE), max_lines=800)}
    assert found[(8, 10)] == CALLED and found[(17, 20)] == CALLER and found[(4, 6)] == TYPE
    assert DECLARED in found.values() and not any(first <= 22 <= last for first, last in found)
    # The asked function itself is already in the package.
    assert ASKED not in found.values() and all(last < 12 or first > 15 for first, last in found)


def test_the_asked_function_comes_first_and_the_start_of_the_file_last():
    first, *_ = focus_on("").pieces(source(C_SOURCE), max_lines=800)
    assert (first.first, first.last, first.rank) == (12, 15, ASKED)
    unrelated = "int nothing(void) {\n    return 0;\n}\n" * 100
    only, = focus_on("int serve(void);", path="other.c", lines=(1, 1)).pieces(source(unrelated), max_lines=800)
    assert (only.first, only.last, only.rank) == (1, 120, START)


def test_a_function_longer_than_one_read_is_given_in_part_and_not_left_out():
    filler = "".join(f"    step({number});\n" for number in range(60))
    text = f"int called(void) {{\n{filler}    return 0;\n}}\nint caller(void) {{\n{filler}    serve(0);\n{filler}}}\n"
    call = text.splitlines().index("    serve(0);") + 1
    body = "int serve(int a) {\n    return called();\n}"
    pieces = focus_on(body, path="other.c", lines=(1, 3)).pieces(source(text), max_lines=40)
    found = {piece.rank: piece for piece in pieces}
    assert (found[CALLED].first, found[CALLED].last) == (1, 40)
    assert found[CALLER].first < call < found[CALLER].last and found[CALLER].last - found[CALLER].first == 39


def test_subtract_leaves_only_lines_that_were_not_given():
    assert subtract((1, 10), [(3, 4), (4, 6), (10, 12)]) == [(1, 2), (7, 9)]
    assert subtract((3, 4), [(1, 9)]) == []
