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
    """Program stores that say what they lack; ``text`` is that of the file that was not read fully."""
    def make(*gaps, text=None):
        texts = {} if text is None else {LOST.path: [text]}
        return lambda *edges, functions=FUNCTIONS, roots=(INPUT,): ProgramCallers([build(
            tmp_path / "store", edges, roots, functions=functions, gaps=gaps)], texts=lambda _, path: texts.get(path, ()))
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
    (Gap("callers_not_recorded", "forward"), None), (LOST, "src/lost.cpp can't be read fully")],
    ids=["function", "its-file", "another-function", "file-without-text"])
def test_callers_that_can_be_missing_carry_no_pass(world, lacking, gap, said):  # noqa: F811
    result = _answer(world, lacking(gap), NAMED, *DIRECT)
    assert result["outcome"] == ("cannot_verify" if said else "satisfied")
    assert bool(said) == any(str(said) in text for text in result["gaps"])


@pytest.mark.parametrize("broken", [False, True], ids=["no-store", "store-that-can't-be-read"])
def test_a_build_without_a_usable_store_can_have_more_callers(world, stores, tmp_path, broken):  # noqa: F811
    (bad := tmp_path / "bad").write_text("no store")
    good = stores(*DIRECT)._paths
    found = ProgramCallers([*good, bad]) if broken else ProgramCallers(good, ["reachability: no program store for the C++ database 1"])
    package, _ = world(SOURCES).package("V16.5.1", stores=found)
    question = next(value for name, value in _questions(package).items() if name.endswith("parse"))
    asked = package[KNOWN_CALLERS][question["evidence_ids"][0]][0]
    assert not asked["complete"]
    assert asked["because"] == ["the program store bad can't be used (StoreError)" if broken else "no program store for the C++ database 1"]


@pytest.mark.parametrize("text, stands", [(b"int reparse;", True), (b"#define ALL(x) x->parse()", False)])
def test_a_file_that_was_not_read_fully_blocks_a_pass_only_if_it_can_name_the_function(world, lacking, text, stands):  # noqa: F811
    result = _answer(world, lacking(LOST, text=text), NAMED, *DIRECT)
    assert result["outcome"] == ("satisfied" if stands else "cannot_verify")
    assert any("their text doesn't name this function" in item for item in result["limitations"]) is stands
    assert any("src/lost.cpp" in gap and "can name this function" in gap for gap in result["gaps"]) is not stands


def test_a_pass_that_speaks_of_callers_needs_a_known_one(world, stores):  # noqa: F811
    result = _answer(world, stores, "The callers check the text first.")
    assert result["outcome"] == "cannot_verify" and any("no call of it is recorded" in gap for gap in result["gaps"])


def _known(*callers, name="Loader::parse", complete=True, above=False):
    """The known callers of a function in src/loader.cpp lines 40-60, each with its place in src/serve.cpp."""
    entries = [{"name": called, "path": "src/serve.cpp", "line": at, "lines": [at, at + 5], "match": "exact"}
               for called, at in callers]
    return {**of_calls(name, entries, because=() if complete else ["r"], limits=(), builds=["server"]),
            **({"above": True} if above else {})}


def _gap(rationale, *known, cited=(), asked="Loader::parse", given=None, local=False):
    """What is against an answer that has the code of all callers, or only of those ``given``."""
    record = {"evidence_id": "e1", "source_subject": {"name": asked},
              "reference": {"locator": {"path": "src/loader.cpp", "lines": [40, 60]}}}
    callers = relied_on.callers({"context": []}, {"e1": record}, ["e1"], known=known, local=local)
    places = [known_callers.place_of(caller) for level in known for caller in level["callers"]] if given is None else given
    return relied_on.all_callers(callers, rationale, cited, places)[0]


def test_a_cited_caller_counts_as_named_when_the_rationale_speaks_of_callers():
    known = _known(("Server::forward", 10), ("Tool::check", 20))
    first, both = [("src/serve.cpp", [10, 15])], [("src/serve.cpp", [10, 15]), ("src/serve.cpp", [20, 25])]
    assert "rests on 1 of 2" in _gap("The exact callers (E6) check it.", known, cited=first)[0]
    assert _gap("The exact callers (E6 and E7) check it.", known, cited=both) == []
    assert _gap("It checks its own buffer.", known, cited=first) == []


@pytest.mark.parametrize("rationale, rests", [
    ("The caller's authorization check covers this path.", True), ("Length is caller-validated before the copy.", True),
    ("The length check is left to the callers, which reject longer text.", True), ("The size is passed to callers that limit it.", True),
    ("Every call passes a constant size.", True), ("All entry points validate it.", True),
    ("It checks the size and returns an error to its caller.", False), ("The caller's buffer is checked against 8 bytes.", False),
    ("All calls to memcpy in it are bounded.", False), ("The text is validated before this function is called.", True),
    ("It is safe thanks to the caller's sanitization.", True), ("It is safe thanks to the callers.", True),
    ("It checks the size and hands the result to the caller.", False),
    ("The checked text goes to the caller's buffer.", False),
    ("The caller's limit parameter is compared in line 4.", False),
    ("The callers' limit check comes first.", True)])
def test_words_for_what_callers_get_hide_no_check_that_they_do(rationale, rests):
    known = _known(("Server::forward", 10), ("Tool::check", 20))
    assert bool(_gap(rationale, known)) is rests


@pytest.mark.parametrize("rationale, local, rests", [
    ("The copy length equals the capacity regardless of callers.", True, False),
    ("The size is a constant that matches the array, irrespective of the callers.", True, False),
    ("The copy length equals the capacity regardless of callers.", False, True),
    ("The size is a constant, regardless of callers.", True, True),  # what fits is not said
    ("It is not shown that the bound holds regardless of the callers.", True, True),
    ("It is not shown that the length equals the capacity regardless of the callers.", True, True),
    ("The copy length equals the capacity regardless of callers if they pass a valid one.", True, True),
    ("The copy length should be bounded regardless of the callers.", True, True),
    ("This does not hold; it is not independent of its callers.", True, True),
    ("Regardless of callers it is safe, and each caller checks the size.", True, True),
    ("Regardless of callers it is safe, as Server::forward checks the size.", True, True)])
def test_an_answer_that_holds_whoever_calls_rests_on_no_caller(rationale, local, rests):
    known = _known(("Server::forward", 10), ("Tool::check", 20))
    assert bool(_gap(rationale, known, local=local)) is rests


@pytest.mark.parametrize("asked, caller, rests", [
    ("Loader::~Loader", "Loader::Loader", False), ("Loader::parse", "Loader::Loader", True),
    ("Loader::~Loader", "Saver::Saver", True)])
def test_a_constructor_is_no_caller_of_the_destructor_of_its_class(asked, caller, rests):
    known = _known((caller, 10), ("Tool::check", 20), name=asked)
    assert bool(_gap(f"{caller} alone sets the member.", known, asked=asked)) is rests


@pytest.mark.parametrize("caller, named", [("Loader::Loader", False), ("Saver::Saver", True)])
def test_a_constructor_is_no_possible_caller_of_the_destructor_of_its_class(caller, named):
    callers = _only_possible(caller)
    assert callers.possible and bool(relied_on.only_possible(callers, f"{caller} alone sets the member.")) is named


def _only_possible(caller, **more):
    known = _known((caller, 10), name="Loader::~Loader")
    known["callers"][0]["match"] = "possible"
    record = {"evidence_id": "e1", "source_subject": {"name": "Loader::~Loader"},
              "reference": {"locator": {"path": "src/loader.cpp", "lines": [40, 60]}}}
    return relied_on.callers({"context": []}, {"e1": record}, ["e1"], known=[known], **more)


@pytest.mark.parametrize("rationale, local, rests", [
    ("The copy length equals the capacity regardless of callers.", True, False),
    ("The copy length equals the capacity regardless of callers.", False, True),
    ("The copy length equals the capacity, which the callers check.", True, True)])
def test_an_answer_that_holds_whoever_calls_rests_on_no_possible_caller(rationale, local, rests):
    assert bool(relied_on.of_callers(_only_possible("Server::forward", local=local), rationale)) is rests


def test_with_a_cited_caller_no_word_about_callers_is_passed_over():
    known = _known(("Server::forward", 10), ("Tool::check", 20))
    assert "rests on 1 of 2" in _gap("The bound is that of the caller's buffer.", known, cited=[("src/serve.cpp", [10, 15])])[0]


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


@pytest.mark.parametrize("number, given", [(1, 1), (3, 3), (4, 0)])
def test_an_answer_that_misses_something_else_gets_the_callers_if_they_are_few(number, given):
    calls = [SERVE, DISPATCHER, {**SERVE, "name": "Own::Validate", "identity": "app/b.cpp", "path": "app/b.cpp",
                                 "lines": [7, 9], "line": 8}, {**SERVE, "line": 6}][:number]
    known, above = of_calls("Own::run", calls, because=(), limits=(), builds=()), {
        **of_calls("Second::Validate", [DISPATCHER], because=(), limits=(), builds=()), "above": True}
    found = _given("The size is not known.", known, above)
    assert [entry["call_line"] for entry in found if entry["kind"] == side_context.CALL] == [call["line"] for call in calls][:given]
    assert _given("The size is not known.", known, above, before=found) == []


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


@pytest.mark.parametrize("rationale", ["Server::forward and Tool::check bound it.", "Every caller, so Server::forward and Tool::check, does."])
@pytest.mark.parametrize("given, unread", [
    (["src/serve.cpp:10"], "Tool::check"), ([], "Server::forward"), (["src/serve.cpp:10", "src/serve.cpp:20"], None)],
    ids=["one", "none", "both"])
def test_the_name_of_a_caller_is_not_its_code(rationale, given, unread):
    gaps = _gap(rationale, _known(("Server::forward", 10), ("Tool::check", 20)), given=given)
    assert [relied_on.NO_CODE in gap and unread in gap for gap in gaps] == ([True] if unread else [])


def test_a_caller_that_calls_twice_needs_both_calls():
    twice = _known(("Server::forward", 10))
    twice["callers"].append({**twice["callers"][0], "line": 14})
    assert relied_on.NO_CODE in _gap("Server::forward checks it.", twice, given=["src/serve.cpp:10"])[0]
    assert _gap("Server::forward checks it.", twice, given=["src/serve.cpp:10", "src/serve.cpp:14"]) == []


def test_the_only_caller_needs_its_code_without_being_named_and_its_limits_stay():
    known = {**_known(("Server::forward", 10)), "limits": ["lost"]}
    assert relied_on.NO_CODE in _gap("Its caller checks the size.", known, given=[])[0]
    record = {"evidence_id": "e1", "source_subject": {"name": "Loader::parse"},
              "reference": {"locator": {"path": "src/loader.cpp", "lines": [40, 60]}}}
    found = relied_on.callers({"context": []}, {"e1": record}, ["e1"], known=[known])
    assert relied_on.all_callers(found, "Its caller checks the size.", (), ["src/serve.cpp:10"]) == (
        [], ["callers of Loader::parse: lost"])


PLACE = {"name": "Server::forward", "path": "src/serve.cpp", "line": 25, "lines": [10, 90], "match": "exact"}


@pytest.mark.parametrize("has, given", [
    ({"record": [10, 90]}, True), ({"record": [1, 99]}, True), ({"record": [10, 80]}, False), ({"record": [10, 90], "cut": True}, False),
    ({"text": "void forward() {}", "call_line": 70}, True), ({"text": side_context.NO_ROOM, "call_line": 25}, False),
    ({"text": "[14 lines not shown]\nparse();", "call_line": 25}, True), ({"text": "[14 lines not shown]\nparse();", "call_line": 70}, False),
    ({"text": "void forward() {}", "call_line": 25, "other": True}, False), ({}, False)],
    ids=["whole", "file", "part", "cut", "whole-beside", "no-room", "around-this-call", "around-another-call", "of-another-question", "none"])
@pytest.mark.parametrize("later", [False, True], ids=["first-request", "read-later"])
def test_what_counts_as_the_code_of_a_caller(has, given, later):
    own = {"evidence_id": "e", "source_subject": {"name": "parse"}, "excerpt": "x",
           "reference": {"locator": {"path": "src/loader.cpp", "lines": [1, 7]}}}
    record = {"evidence_id": "c", "excerpt": "code", "reference": {"locator": {"path": "src/serve.cpp", "lines": has.get("record")}},
              "limitations": ["excerpt character cap"] if has.get("cut") else []}
    beside = {"path": "src/serve.cpp", "lines": [10, 90], "primary_evidence_ids": ["other" if "other" in has else "e"], **has}
    records, entries = [record] if "record" in has else [], [beside] if "text" in has else []
    package = {"row_id": "r", "evidence_references": [own, *([] if later else records)],
               "proof_obligations": [{"obligation_id": "o", "evidence_ids": ["e"]}],
               "call_context": {"context": [] if later else entries},
               KNOWN_CALLERS: {"e": [of_calls("parse", [PLACE], because=(), limits=(), builds=())]}}
    transcript = [{"evidence": records}, {"definitions": entries}] if later else []
    assert known_callers.given_callers([package], transcript) == {"r": {"o": ["src/serve.cpp:25"] if given else []}}
    # The request can hold less than the package does.
    view = {"packages": [{"row_id": "r", "evidence_ids": ["e"]}], "evidence": {"e": own}}
    assert bool(known_callers.given_callers([package], transcript, view)["r"]["o"]) is (given and later)


@pytest.mark.parametrize("outcome, given, stands", [
    ("satisfied", [], False), ("not_applicable", [], False), ("not_satisfied", [], True), ("satisfied", ["src/serve.cpp:8"], True)])
def test_a_pass_on_a_caller_whose_code_the_answer_had_not_is_open(world, stores, monkeypatch, outcome, given, stands):  # noqa: F811
    from . import test_program_callers as helper

    real = helper.accept_obligations
    monkeypatch.setattr(helper, "accept_obligations", lambda package, proposal, resolver: real(package, proposal, resolver, answered_by={
        item["obligation_id"]: {"callers_given": given} for item in proposal["obligations"]}))
    result = _answer(world, stores, NAMED, *DIRECT, outcome=outcome)
    assert result["outcome"] == (outcome if stands else "cannot_verify")
    assert any(relied_on.NO_CODE in gap and "Server::forward" in gap for gap in result["gaps"]) is not stands
