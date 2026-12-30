"""Who calls an asked function: when an answer may rest on that, and what one that misses callers gets."""
from __future__ import annotations

import pytest

from appsec_review.owasp_workbench import batching, known_callers, missing_source, relied_on, side_context, subject_selection
from appsec_review.owasp_workbench.engine import package_identity
from appsec_review.owasp_workbench.known_callers import KNOWN_CALLERS, of_calls
from appsec_review.reachability import Edge, Function, Gap
from appsec_review.reachability.callers import ProgramCallers
from appsec_review.storage import canonical_json
from tests.reachability.test_reachability_core import build

from .test_call_context import _questions, world  # noqa: F401
from .test_missing_source import undecided
from .test_program_callers import FUNCTIONS, INPUT, NAMED, SOURCES, WAY, _answer, stores  # noqa: F401

DIRECT = (WAY[0], WAY[1]._replace(kind="direct_call"))
OTHER = Edge("check", "parse", "direct_call", "src/serve.cpp", 11)
ALL = "Its callers Server::forward and Tool::check check the text first."
LOST = Gap("caller_files_missing", path="src/lost.cpp")


@pytest.fixture
def lacking(tmp_path):
    """Program stores that say what they lack."""
    def make(*gaps):
        return lambda *edges, functions=FUNCTIONS, roots=(INPUT,): ProgramCallers([build(
            tmp_path / "store", edges, roots, functions=functions, gaps=gaps)])
    return make


@pytest.mark.parametrize("outcome", ["satisfied", "not_applicable"])
@pytest.mark.parametrize("rationale, edges, reason", [
    (NAMED, DIRECT, None), (ALL, (*DIRECT, OTHER), None),
    (NAMED, (*DIRECT, OTHER), "rests on 1 of 2 known callers"),
    ("Every call site checks it first.", (*DIRECT, OTHER), "without saying which"),
    ("It bounds the copy by the size of its own buffer.", (*DIRECT, OTHER), None),
    ("It returns only what belongs to the caller.", (*DIRECT, OTHER), None),
    ("It returns only the caller's own rows.", (*DIRECT, OTHER), None)],
    ids=["the-only-one", "all", "one-of-two", "none-named", "local", "to-the-caller", "of-the-caller"])
def test_a_pass_that_rests_on_callers_rests_on_all_of_them(world, stores, rationale, edges, reason, outcome):  # noqa: F811
    result = _answer(world, stores, rationale, *edges, outcome=outcome)
    assert result["outcome"] == ("cannot_verify" if reason else outcome), result["gaps"]
    assert (reason is None and not result["gaps"]) or any(reason in gap for gap in result["gaps"])


def test_one_caller_with_an_established_call_carries_a_defect(world, stores):  # noqa: F811
    result = _answer(world, stores, NAMED, *DIRECT, OTHER, outcome="not_satisfied")
    assert (result["outcome"], result["gaps"]) == ("not_satisfied", [])


@pytest.mark.parametrize("gap, said", [
    (Gap("callers_not_recorded", "parse"), "calls to this function may be missing"),
    (Gap("callers_not_recorded", path="src/loader.cpp"), "calls to this function may be missing"),
    (Gap("callers_not_recorded", "forward"), None), (LOST, None)],
    ids=["function", "its-file", "another-function", "program"])
def test_callers_that_can_be_missing_carry_no_pass(world, lacking, gap, said):  # noqa: F811
    result = _answer(world, lacking(gap), NAMED, *DIRECT)
    assert result["outcome"] == ("cannot_verify" if said else "satisfied")
    assert bool(said) == any(str(said) in text for text in result["gaps"])
    assert (gap is LOST) == any("couldn't be exported" in text for text in result["limitations"])


def test_a_pass_that_speaks_of_callers_needs_a_known_one(world, stores):  # noqa: F811
    result = _answer(world, stores, "The callers check the text first.")
    assert result["outcome"] == "cannot_verify" and any("no call of it is recorded" in gap for gap in result["gaps"])


def _known(*callers, name="Loader::parse", complete=True, above=False):
    """The known callers of a function in src/loader.cpp lines 40-60, each with its place in src/serve.cpp."""
    entries = [{"name": called, "path": "src/serve.cpp", "line": at, "lines": [at, at + 5], "match": "exact"}
               for called, at in callers]
    return {**of_calls(name, entries, because=() if complete else ["r"], limits=(), builds=["server"]),
            **({"above": True} if above else {})}


def _gap(rationale, *known, cited=(), asked="Loader::parse"):
    record = {"evidence_id": "e1", "source_subject": {"name": asked},
              "reference": {"locator": {"path": "src/loader.cpp", "lines": [40, 60]}}}
    callers = relied_on.callers({"context": []}, {"e1": record}, ["e1"], known=known)
    return relied_on.all_callers(callers, rationale, cited)[0]


def test_a_cited_caller_counts_as_named_when_the_rationale_speaks_of_callers():
    known = _known(("Server::forward", 10), ("Tool::check", 20))
    first, both = [("src/serve.cpp", [10, 15])], [("src/serve.cpp", [10, 15]), ("src/serve.cpp", [20, 25])]
    assert "rests on 1 of 2" in _gap("The exact callers (E6) check it.", known, cited=first)[0]
    assert _gap("The exact callers (E6 and E7) check it.", known, cited=both) == []
    assert _gap("It checks its own buffer.", known, cited=first) == []


@pytest.mark.parametrize("said, all_named", [("Tool::check", True), ("`check`", True), ("check()", True), ("it does check", False)])
def test_a_plain_word_does_not_name_a_caller_of_several(said, all_named):
    known = _known(("Server::forward", 10), ("Tool::check", 20))
    assert (_gap(f"Server::forward and {said} the size first.", known) == []) is all_named
    assert _gap("The check in it is enough, as Tool does the rest.", _known(("Tool::check", 20))) == []


def test_the_name_of_a_class_names_no_constructor_that_calls():
    known = _known(("Loader::Loader", 10), ("Saver::Saver", 20))
    assert _gap("Loader::parse copies sizeof(Loader) bytes and a Saver has as many.", known) == []
    assert "rests on 1 of 2" in _gap("The Saver constructor checks the size.", known)[0]


def test_the_file_of_a_class_names_no_constructor_when_other_lines_are_given():
    known = _known(("Loader::Loader", 10), complete=False)
    assert _gap("The array in src/serve.cpp:50 has as many entries as the loop writes.", known) == []
    assert "there can be others" in _gap("The text at src/serve.cpp:10 is checked.", known)[0]


def test_a_caller_of_a_caller_counts_only_with_all_on_both_levels():
    direct, above = _known(("Server::forward", 10)), _known(("Server::serve", 30), ("Tool::fill", 40), name="Server::forward", above=True)
    assert "rests on 1 of 2" in _gap("Server::forward gets its text from Server::serve, which checks it.", direct, above)[0]
    assert _gap("Server::forward gets it from Server::serve and Tool::fill, which check it.", direct, above) == []


SERVE = {"name": "Second::Validate", "identity": "app/a.cpp", "path": "app/a.cpp", "file_sha256": "s", "lines": [4, 6],
         "line": 5, "match": "exact"}
DISPATCHER = {**SERVE, "name": "First::Validate", "lines": [1, 3], "line": 2, "match": "possible", "call": "virtual",
              "reason": "there can be others", "toward": ["lambda"]}


def _given(rationale, *known, before=(), packages=None):
    proposal, own, source = undecided(rationale)
    own[0][KNOWN_CALLERS] = {"e": list(known)}
    return missing_source.missing_definitions(proposal, own, None, open_source=source, listed=[],
                                              transcript=[{"definitions": list(before)}])


def test_an_answer_that_misses_callers_gets_their_code_and_if_they_are_all():
    known = of_calls("Own::run", [SERVE], because=(), limits=("lost",), builds=("server",))
    code, listed = _given("The callers are not shown.", known)
    assert (code["kind"], code["relation"], code["match"], code["call_line"], code["asked"]) == (
        side_context.CALL, "caller", "exact", 5, ["Own::run"])
    assert "bool Second::Validate()" in code["text"] and "First" not in code["text"]
    assert (listed["complete"], listed["limits"], listed["text"]) == (True, ["lost"], "app/a.cpp:5 Second::Validate")
    assert _given("The callers are not shown.", known, before=[code, listed]) == []
    assert _given("The size is not known.", known) == []


def test_known_callers_leave_the_lookups_for_other_missing_source():
    proposal, packages, source = undecided("The callers are not shown, and neither is the body of First::Validate.")

    def looked_up(identity):  # app/c.cpp calls another function of the same name
        return source(identity) if identity != "app/c.cpp" else type("Calls", (source,), {"__init__": calls})(identity)

    def calls(self, path):
        text = "void other() {\n    x.run();\n}\n"
        self.path, self.lines = path, text.splitlines()
        self.subjects = subject_selection.parse_subjects(text, language=self.language)

    def places():
        return [request["source_identity"] for request in missing_source.missing_source(
            proposal, packages, (), (), ["app/a.cpp", "app/b.cpp", "app/c.cpp"], open_source=looked_up, most=6, max_lines=100)]

    assert sorted(places()) == ["app/a.cpp", "app/c.cpp"]
    packages[0][KNOWN_CALLERS] = {"e": [of_calls("Own::run", [SERVE], because=(), limits=(), builds=())]}
    assert places() == ["app/a.cpp"]


def test_a_list_says_what_stays_open_and_which_code_is_not_given():
    lost = {"name": "gone", "path": "lib/x.h", "line": 9, "match": "exact"}
    by_table = {key: value for key, value in DISPATCHER.items() if key != "toward"}
    known = of_calls("Own::run", [SERVE, by_table, lost], because=("r",), limits=(), builds=("server",))
    listed = _given("Nothing shows who calls it: the callers are missing.", known)[-1]
    assert listed["complete"] is False and listed["because"] == [
        "r", "the code around 1 of these calls can't be shown", "1 of these calls are only possible"]
    assert listed["text"].split("\n")[1:] == [
        "app/a.cpp:2 First::Validate [possible, virtual]", "lib/x.h:9 gone [not given]"]
    assert "one caller with an established call that shows the fault is enough" in side_context.rule([listed])


def test_a_dispatcher_of_two_asked_functions_is_given_once():
    proposal, packages, source = undecided("The callers are not shown.")
    package, (row,) = packages[0], proposal["results"]
    package["evidence_references"].append({"evidence_id": "e2", "source_subject": {
        "language": missing_source.C_CPP, "name": "Own::Validate"}, "reference": {"source_identity": "app/b.cpp", "locator": {"path": "app/b.cpp", "file_sha256": "s", "lines": [7, 9]}}})
    package["proof_obligations"].append({"obligation_id": "o2", "evidence_ids": ["e2"], "supported": True,
                                         "subject": {"name": "Own::Validate"}})
    row["obligations"].append({**row["obligations"][0], "obligation_id": "o2"})
    package[KNOWN_CALLERS] = {identity: [of_calls(name, [{**DISPATCHER, "toward": [name]}], because=(), limits=(), builds=())]
                              for identity, name in (("e", "Own::run"), ("e2", "Own::Validate"))}
    found = missing_source.missing_definitions(proposal, packages, None, open_source=source, listed=[])
    code, = (entry for entry in found if entry["kind"] == side_context.CALL)
    assert (code["match"], code["asked"], "toward" in code) == ("possible", ["Own::run", "Own::Validate"], False)
    assert [entry["name"] for entry in found if entry["kind"] == KNOWN_CALLERS] == ["Own::run", "Own::Validate"]


def test_known_callers_stay_out_of_the_request_and_of_the_identity(world, stores):  # noqa: F811
    package, _ = world(SOURCES).package("V16.5.1", stores=stores(*DIRECT, OTHER))
    question = next(value for name, value in _questions(package).items() if name.endswith("parse"))
    asked, *above = package[KNOWN_CALLERS][question["evidence_ids"][0]]
    assert sorted(caller["name"] for caller in asked["callers"] if "toward" not in caller) == ["Server::forward", "Tool::check"]
    assert asked["complete"] and [item["name"] for item in above if item["above"]] == ["Server::forward"]
    bare = {key: value for key, value in package.items() if key != KNOWN_CALLERS}
    assert canonical_json(batching.assemble([package])) == canonical_json(batching.assemble([bare]))
    assert package_identity(package) == package_identity(bare)
    other = [item for item in package["proof_obligations"] if item is not question]
    assert question["evidence_ids"][0] not in batching._slice_package_obligations(package, other).get(KNOWN_CALLERS, {})


@pytest.mark.parametrize("text, speaks", [
    ("The call sites are not shown.", True), ("Upstream checks are unknown.", True), ("The dispatcher is not given.", True),
    ("The body of recall() is missing.", False), ("It is called twice.", False)])
def test_only_words_about_callers_ask_for_callers(text, speaks):
    assert bool(known_callers.SPEAKS_OF_CALLERS.search(text)) is speaks
