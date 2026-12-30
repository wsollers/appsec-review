"""Callers that only the program stores know: what a question gets of them, and what is never claimed."""
from __future__ import annotations

from functools import partial

import pytest

from appsec_review.owasp_workbench import assessment, batching, call_context, relied_on, side_context
from appsec_review.owasp_workbench.assessment import accept_obligations
from appsec_review.owasp_workbench.call_context import exact_link
from appsec_review.reachability import Edge, Function, Root
from appsec_review.reachability.callers import ProgramCallers
from appsec_review.storage import canonical_json
from tests.reachability.test_reachability_core import build

from .test_call_context import ASKED, _asked, _links, _questions, world  # noqa: F401

INPUT = Root("serve", "untrusted_input", source="network", detail="receive")
SOURCES = {
    "src/loader.cpp": ASKED,
    "src/serve.cpp": ("void Server::serve(int socket) {\n  char data[64];\n  receive(socket, data);\n  forward(data);\n}\n"
                      "bool Server::forward(const char *text) {\n  if (!may_load(text)) return false;\n"
                      "  return source->parse(text);\n}\n"
                      "void Tool::check(Base *base) {\n  base->parse(\"x\");\n}\n"
                      "void Tool::fill() {\n  hook = &Loader::parse;\n}\n"),
}
FUNCTIONS = (Function("parse", "Loader::parse(const char *)", "src/loader.cpp", 1, 7),
             Function("serve", "Server::serve(int)", "src/serve.cpp", 1, 5),
             Function("forward", "Server::forward(const char *)", "src/serve.cpp", 6, 9),
             Function("check", "Tool::check(Base *)", "src/serve.cpp", 10, 12),
             Function("fill", "Tool::fill()", "src/serve.cpp", 13, 15))
WAY = (Edge("serve", "forward", "direct_call", "src/serve.cpp", 4),
       Edge("forward", "parse", "virtual_call_single", "src/serve.cpp", 8))
CHECK = Edge("check", "parse", "pointer_call", "src/serve.cpp", 11)


@pytest.fixture
def stores(tmp_path):
    def make(*edges, functions=FUNCTIONS, roots=(INPUT,), builds=("server",), gaps=(), others=()):
        return ProgramCallers([build(tmp_path / f"store-{name}", edges if name == builds[0] else others, roots,
                                     functions=functions, name=name) for name in builds], gaps)
    return make


def _of_kind(package, kind):
    """What the question about the method in ``ASKED`` got of this kind."""
    primary = next(item for item in package["evidence_references"]
                   if item["reference"]["locator"]["path"] == "src/loader.cpp")["evidence_id"]
    return [entry for entry in package["call_context"].get("context", ())
            if entry["kind"] == kind and primary in entry["primary_evidence_ids"]]


def test_a_call_through_a_base_class_is_possible_and_the_way_of_the_input_goes_along(world, stores):  # noqa: F811
    package, _ = world(SOURCES).package(stores=stores(*WAY))
    link, = _links(package).values()
    assert (link["match"], link["call"], link["call_line"], "builds" in link) == ("possible", "virtual", 8, False)
    assert "one function is known that it can run" in link["reason"]
    route, = _of_kind(package, "input_route")
    assert route["from"] == "network" and route["text"].split("\n") == [
        "src/serve.cpp:4 serve: forward(data);", "src/serve.cpp:8 forward: return source->parse(text); [virtual, possible]"]
    above, = (entry for entry in _of_kind(package, "call") if entry["relation"] == "caller")
    assert (above["name"], above["toward"], above["match"]) == ("Server::serve", ["forward"], "possible")
    assert "a later call on the way to the asked function is only possible" in above["reason"]
    passed, = (entry for entry in _of_kind(package, "call_sites") if entry.get("toward"))
    assert passed["text"] == "src/serve.cpp:4 serve: forward(data); [possible]"
    context = package["call_context"]
    assert "A check in a caller marked `possible`, or above a `possible` step, settles nothing" in context["rule"]
    assert "other functions than the known one can run" in context["rule"] and "holds for this way only" in context["context_rule"]
    question = next(value for name, value in _questions(package).items() if name.endswith("parse"))
    records = {item["evidence_id"]: item for item in package["evidence_references"]}
    assert exact_link(context, records[question["evidence_ids"][0]], records[link["evidence_id"]]) is None


def test_an_established_way_stays_established_all_along(world, stores):  # noqa: F811
    direct = WAY[1]._replace(kind="direct_call")
    package, _ = world(SOURCES).package(stores=stores(WAY[0], direct))
    above, = (entry for entry in _of_kind(package, "call") if entry["relation"] == "caller")
    passed, = (entry for entry in _of_kind(package, "call_sites") if entry.get("toward"))
    assert above["match"] == "exact" and "reason" not in above and "possible" not in passed["text"]
    assert "settles nothing: the asked function can" not in package["call_context"]["rule"]


def _answer(world, stores, rationale, *edges, outcome="satisfied", sources=SOURCES, functions=FUNCTIONS,  # noqa: F811
            cite=None, graph=None, own=True, control="V16.5.1"):
    """What is accepted of an answer that cites only the asked function, or also the linked one called ``cite``, which
    without ``own`` is the only one. With ``graph`` the calls that it adds are the only known ones."""
    item = world(sources)
    if graph:
        graph(item)
    package, _ = item.package(control, stores=None if graph else stores(*edges, functions=functions, **(
        {} if control == "V16.5.1" else {"roots": ()})))
    question = next(value for name, value in _questions(package).items() if name.endswith(functions[0].name.partition("(")[0]))
    cited = [record["reference"] for record in package["evidence_references"]
             if own and record["evidence_id"] == question["evidence_ids"][0]]
    cited += [record["reference"] for record in package["evidence_references"]
              if cite and record.get("source_subject", {}).get("name") == cite]
    assert len(cited) == own + bool(cite)
    adverse = outcome == "not_satisfied"
    proposals = [{"obligation_id": value["obligation_id"], "subject_id": value["subject_id"],
                  "outcome": outcome if value is question else "cannot_verify",
                  "supporting": cited if value is question and not adverse else [],
                  "contradictory": cited if value is question and adverse else [], "hypotheses": [], "assumptions": [],
                  "evidence_requests": [], "limitations": [], "rationale": rationale if value is question else "r"}
                 for value in package["proof_obligations"] if value["supported"]]
    return next(result for result in accept_obligations(package, {"obligations": proposals}, item.resolver)
                if result["obligation"]["obligation_id"] == question["obligation_id"])


NAMED = "The caller Server::forward at src/serve.cpp lines 6-9 checks may_load before the call."


@pytest.mark.parametrize("outcome", ["satisfied", "not_applicable"])
@pytest.mark.parametrize("rationale", [
    NAMED, "`forward` checks may_load first.", "The function in src/serve.cpp checks may_load first.",
    "The permission is checked in serve.cpp:7.", "Server::serve only takes loaded data."],
    ids=["name", "short", "path", "line", "further-up"])
def test_a_control_does_not_pass_on_a_caller_that_is_only_possible(world, stores, rationale, outcome):  # noqa: F811
    result = _answer(world, stores, rationale, *WAY, outcome=outcome)
    assert result["outcome"] == "cannot_verify"
    assert any("rests on a caller that is only possible" in reason for reason in result["gaps"])


@pytest.mark.parametrize("rationale", ["The function checks the length of its own text before the copy.",
                                       "Loader::parse at src/loader.cpp lines 1-7 bounds the copy in line 6."],
                         ids=["no-place", "own-place"])
def test_an_answer_that_names_no_possible_caller_stands(world, stores, rationale):  # noqa: F811
    result = _answer(world, stores, rationale, *WAY)
    assert (result["outcome"], result["gaps"]) == ("satisfied", [])


@pytest.mark.parametrize(("rationale", "named"), [
    ("Loader::parse at src/Loader.cpp lines 5-9 only reads its own buffer.", False),
    ("Loader::parse is safe because Loader::Loader sets the limit.", True),
    ("The Loader constructor sets the limit.", True)], ids=["class-and-file", "constructor", "in-words"])
def test_the_class_of_the_asked_function_is_not_its_constructor(rationale, named):
    record = {"evidence_id": "e1", "source_subject": {"name": "Loader::parse"},
              "reference": {"locator": {"path": "src/Loader.cpp", "lines": [5, 9]}}}
    entry = {"kind": "call", "relation": "caller", "name": "Loader::Loader", "path": "src/Loader.cpp", "lines": [1, 3],
             "match": "possible", "primary_evidence_ids": ["e1"], "text": ""}
    known = relied_on.callers({"context": [entry]}, {"e1": record}, ["e1"])
    assert bool(relied_on.only_possible(known, rationale)) is named


def _known(*entries, asked="Loader::parse"):
    """The callers of the asked function in lines 40-60: name, lines and whether the call is established."""
    record = {"evidence_id": "e1", "source_subject": {"name": asked},
              "reference": {"locator": {"path": "src/box.cpp", "lines": [40, 60]}}}
    return relied_on.callers({"context": [
        {"kind": "call", "relation": "caller", "name": name, "path": "src/box.cpp", "lines": lines,
         "match": "exact" if sure else "possible", "primary_evidence_ids": ["e1"], "text": ""}
        for name, lines, sure in entries]}, {"e1": record}, ["e1"])


@pytest.mark.parametrize(("other", "named"), [(("Loader::open", [10, 14], True), True),
                                              (("open", [5, 5], True), False)], ids=["another-class", "same-lines"])
def test_a_namesake_with_an_established_call_does_not_establish_another_caller(other, named):
    known = _known(("Saver::open", [1, 8], False), other)
    assert bool(relied_on.only_possible(known, "Saver::open checks may first.")) is named


@pytest.mark.parametrize("rationale, named", [("The caller `parse` checks may first.", True),
                                              ("It is only called by the parse of the saver.", True),
                                              ("parse checks its own buffer.", False)])
def test_a_caller_with_the_name_of_the_asked_function_counts_when_it_is_called_a_caller(rationale, named):
    known = _known(("Saver::parse", [1, 8], False))
    assert bool(relied_on.only_possible(known, rationale)) is named


@pytest.mark.parametrize("ending", ["tpp", "txx", "c++", "h++"])
def test_a_place_in_a_file_with_a_rare_ending_is_seen(ending):
    record = {"evidence_id": "e1", "source_subject": {"name": "Loader::parse"},
              "reference": {"locator": {"path": "src/loader.cpp", "lines": [1, 7]}}}
    entry = {"kind": "call", "relation": "caller", "name": "Server::forward", "path": f"src/serve.{ending}",
             "lines": [6, 9], "match": "possible", "primary_evidence_ids": ["e1"], "text": ""}
    known = relied_on.callers({"context": [entry]}, {"e1": record}, ["e1"])
    assert relied_on.only_possible(known, f"The permission is checked in src/serve.{ending}:7.")


def test_an_endless_line_number_in_an_answer_is_no_error():
    known = _known(("Saver::open", [1, 8], False))
    assert not relied_on.only_possible(known, f"It is checked at line {'9' * 5000}.")
    assert relied_on.only_possible(known, f"It is checked at lines {'9' * 5000} and 7.")


SPOKEN = ["The callers check permission before the call.", "Every call site checks it.", "It is checked upstream.",
          "The dispatcher checks it first.", "It is only called by code that checks.", "The call_sites entry shows a check.",
          "The input route has a check."]


@pytest.mark.parametrize("outcome", ["satisfied", "not_applicable"])
@pytest.mark.parametrize("rationale", SPOKEN)
def test_a_control_does_not_pass_on_callers_without_a_name(world, stores, rationale, outcome):  # noqa: F811
    result = _answer(world, stores, rationale, *WAY, outcome=outcome)
    assert result["outcome"] == "cannot_verify"
    assert any("the rationale speaks of callers" in reason for reason in result["gaps"])


@pytest.mark.parametrize("rationale, edges, outcome", [
    (SPOKEN[0], (WAY[0], WAY[1]._replace(kind="direct_call")), "satisfied"),
    (SPOKEN[0], WAY, "not_satisfied"),
    ("Dispatcher::ready only recalls its own value.", WAY, "satisfied")],
    ids=["established-caller", "defect", "class-name"])
def test_words_about_callers_block_only_a_pass_on_possible_ones(world, stores, rationale, edges, outcome):  # noqa: F811
    result = _answer(world, stores, rationale, *edges, outcome=outcome)
    assert (result["outcome"], result["gaps"]) == (outcome, [])


@pytest.mark.parametrize("outcome, taken", [("satisfied", "cannot_verify"), ("not_satisfied", "not_satisfied")])
def test_a_cited_caller_is_not_established_by_a_call_that_only_looks_plain(world, stores, outcome, taken):  # noqa: F811
    result = _answer(world, stores, "The own code decides it.", Edge("forward", "parse", "pointer_call", "src/serve.cpp", 3),
                     outcome=outcome, cite="forward", sources=PLAIN, functions=PLAIN_FUNCTIONS)
    assert result["outcome"] == taken
    assert any("the cited caller is only possible" in said for said in result["gaps" if taken != outcome else "limitations"])


PLAIN = {"src/loader.cpp": ASKED.replace("Loader::", ""),
         "src/serve.cpp": "bool forward(const char *text) {\n  if (!may_load(text)) return false;\n  return parse(text);\n}\n"}
PLAIN_FUNCTIONS = (Function("parse", "parse(const char *)", "src/loader.cpp", 1, 7),
                   Function("forward", "forward(const char *)", "src/serve.cpp", 1, 4))


def _indirect_in_graph(item, *, scope=("Loader::", "Server::"), at=(6, 8), dispatch="virtual_resolved", candidates=1):
    asked, caller = f"{scope[0]}parse(const char *)", f"{scope[1]}forward(const char *)"
    item.graph.symbol(asked, "src/loader.cpp", 1)
    item.graph.symbol(caller, "src/serve.cpp", at[0])
    item.graph.call(caller, asked, "src/serve.cpp", at[1], dispatch=dispatch, candidates=candidates)


@pytest.mark.parametrize("graph", [None, _indirect_in_graph], ids=["store", "graph"])
def test_a_defect_that_also_cites_a_possible_caller_of_a_class_stands(world, stores, graph):  # noqa: F811
    result = _answer(world, stores, "The copy has no bound.", *WAY, outcome="not_satisfied", cite="Server::forward",
                     graph=graph)
    assert (result["outcome"], result["gaps"]) == ("not_satisfied", [])
    assert len([said for said in result["limitations"] if "the cited caller is only possible" in said]) == 1
    assert [check["prerequisite_binding"]["kind"] for check in result["citation_checks"]
            if "prerequisite_binding" in check] == ["possible_caller"]


@pytest.mark.parametrize("outcome", ["satisfied", "not_applicable"])
def test_a_possible_caller_of_a_class_is_no_evidence_for_a_pass(world, stores, outcome):  # noqa: F811
    result = _answer(world, stores, "The own code decides it.", *WAY, outcome=outcome, cite="Server::forward")
    assert result["outcome"] == "cannot_verify" and result["gaps"]


@pytest.mark.parametrize("outcome, taken", [("not_satisfied", "not_satisfied"), ("satisfied", "cannot_verify"),
                                            ("not_applicable", "cannot_verify")])
def test_a_citation_that_no_call_ties_to_the_asked_function_takes_no_defect_away(world, stores, outcome, taken):  # noqa: F811
    result = _answer(world, stores, "The copy has no bound.", *WAY[:1], outcome=outcome, cite="Server::serve")
    assert result["outcome"] == taken
    said = [text for text in result["limitations"] if "no call between it and the asked function is known" in text]
    assert len(said) == (outcome == taken) and bool(result["gaps"]) is not (outcome == taken)
    assert all("src/serve.cpp lines 1-5" in text for text in said)
    alone = _answer(world, stores, "The copy has no bound.", *WAY[:1], outcome=outcome, cite="Server::serve", own=False)
    assert alone["outcome"] == "cannot_verify" and not alone["contradictory"]


def test_a_defect_that_cites_code_with_a_call_of_that_name_needs_the_link(world, stores):  # noqa: F811
    """The finding can rest on that caller, and nothing says that it calls the asked function and not another one."""
    result = _answer(world, stores, "The copy has no bound.", *WAY[:1], outcome="not_satisfied", cite="Server::forward")
    assert result["outcome"] == "cannot_verify" and "semantic prerequisite adapter" in " ".join(result["gaps"])


@pytest.mark.parametrize("text, call", [
    ("class Loader {\n  void parse(const char *text) const;\n};", False), ("  virtual bool parse(int a, int b) = 0;", False),
    ("  void parse(int a);\n  void run() { parse(2); }", True), ("  return parse(text);", True), ("  loader.parse(text);", True),
    ("  auto x = parse(text);", True), ("  else parse(text);", True), ("bool parse(const char *text) { return true; }", True),
    ("  // parse(text)\n  int size;", False), ("  hook = &Loader::parse;", True), ("  parse<int>(text);", True),
    ("  case parse(text): break;", True), ("  delete parse(text);", True), ("  CALL(parse, text);", True),
    ("  void reparse(int a);\n  int parser;", False)])
def test_a_declaration_of_the_asked_function_is_no_call_of_it(text, call):
    assert assessment._may_call({"excerpt": text}, {"source_subject": {"name": "Loader::parse"}}) is call


@pytest.mark.parametrize("asked, text, call", [
    ("Loader::Loader", "  Loader one{text};", True), ("Loader::~Loader", "  std::unique_ptr<Loader> one;", True),
    ("Box<int>::Box", "  Box one{text};", True), ("Loader::Loader", "  Saver one{text};", False), ("Loader::operator()", "  (*this)(text);", True),
    ("Loader::operator bool", "  if (one) run();", True), ("Loader::operators", "  if (one) run();", False)])
def test_functions_that_are_called_without_their_name(asked, text, call):
    assert assessment._may_call({"excerpt": text}, {"source_subject": {"name": asked}}) is call


@pytest.mark.parametrize("asked, cited, call", [
    ("void Loader::run() { return check(1); }", "Saver::check", True), ("void Loader::run() { other(1); }", "Saver::check", False),
    ("Loader::Loader(int a) : Saver(a) {}", "Saver::Saver", True), ("void check::run() { other(1); }", "Saver::check", False)])
def test_what_the_asked_function_may_run_counts_too(asked, cited, call):
    assert assessment._may_call(
        {"excerpt": "void f() {}", "source_subject": {"name": cited, "kind": "function"}},
        {"excerpt": asked, "source_subject": {"name": "Loader::run", "kind": "function"}}) is call


def test_a_defect_that_cites_a_namesake_of_a_called_function_needs_the_link(world, stores):  # noqa: F811
    """The asked function calls the check of its own class, and the finding can rest on that of another one."""
    body = "check(const char *text) {\n  if (!text) { log_error(text); return false; }\n  return true;\n}\n"
    sources = {**SOURCES, "src/loader.cpp": ASKED.replace("return true", "return check(text)"),
               "src/check.cpp": f"bool Loader::{body}bool Saver::{body}"}
    functions = (*FUNCTIONS, Function("lcheck", "Loader::check(const char *)", "src/check.cpp", 1, 4),
                 Function("scheck", "Saver::check(const char *)", "src/check.cpp", 5, 8))
    result = _answer(world, stores, "The failed check is not logged.", Edge("parse", "lcheck", "direct_call", "src/loader.cpp", 6),
                     outcome="not_satisfied", cite="Saver::check", sources=sources, functions=functions, control="V16.5.3")
    assert result["outcome"] == "cannot_verify" and "semantic prerequisite adapter" in " ".join(result["gaps"])


def test_a_defect_needs_a_citation_of_the_asked_function_itself(world, stores):  # noqa: F811
    result = _answer(world, stores, "The copy has no bound.", *WAY, outcome="not_satisfied", cite="Server::forward", own=False)
    assert result["outcome"] == "cannot_verify"
    assert any("requires primary subject evidence" in reason for reason in result["gaps"])


@pytest.mark.parametrize("dispatch, candidates", [("virtual_resolved", 1), ("function_pointer_resolved", 3)])
@pytest.mark.parametrize("outcome, taken", [("satisfied", "cannot_verify"), ("not_applicable", "cannot_verify"),
                                            ("not_satisfied", "not_satisfied")])
def test_an_indirect_call_that_only_the_graph_has_establishes_no_caller(  # noqa: F811
        world, stores, outcome, taken, dispatch, candidates):
    result = _answer(world, stores, "The caller forward checks may_load.", outcome=outcome, cite="forward", sources=PLAIN,
                     functions=PLAIN_FUNCTIONS, graph=partial(_indirect_in_graph, scope=("", ""), at=(1, 3),
                                                             dispatch=dispatch, candidates=candidates))
    assert result["outcome"] == taken
    said = result["gaps" if taken != outcome else "limitations"]
    assert any("the cited caller is only possible" in reason for reason in said)
    assert any("forward" in reason and "is only possible" in reason for reason in said)


def _calls_in_graph(item, *, scope=("Loader::", "Reader::"), dispatch="virtual_resolved", candidates=1):
    asked, called = f"{scope[0]}parse(const char *)", f"{scope[1]}read(const char *)"
    item.merged.symbol(asked, "src/loader.cpp", 1, 7)
    item.merged.symbol(called, "src/read.cpp", 1, 4)
    item.merged.call(asked, called, "src/loader.cpp", 6, dispatch=dispatch, candidates=candidates)


CALLING = {"src/loader.cpp": ASKED.replace("return true", "return source->read(text)"),
           "src/read.cpp": "bool Reader::read(const char *text) {\n  if (!may_load(text)) return false;\n  return text[0];\n}\n"}
PLAIN_CALLING = {"src/loader.cpp": ASKED.replace("Loader::", "").replace("return true", "return read(text)"),
                 "src/read.cpp": CALLING["src/read.cpp"].replace("Reader::", "")}


@pytest.mark.parametrize("outcome, own, taken", [
    ("not_satisfied", True, "not_satisfied"), ("not_satisfied", False, "cannot_verify"),
    ("satisfied", True, "cannot_verify"), ("not_applicable", True, "cannot_verify")],
    ids=["defect", "defect-without-own-citation", "satisfied", "not-applicable"])
def test_a_possible_called_function_of_a_class_only_limits_a_defect(world, stores, outcome, own, taken):  # noqa: F811
    result = _answer(world, stores, "The own code decides it.", outcome=outcome, cite="Reader::read", own=own,
                     sources=CALLING, graph=_calls_in_graph)
    assert (result["outcome"], bool(result["gaps"])) == (taken, taken != outcome)
    said = [reason for reason in result["limitations"] if "the cited called function is only possible" in reason]
    assert len(said) == (taken == "not_satisfied")


@pytest.mark.parametrize("dispatch, candidates, outcome, taken", [
    ("function_pointer_resolved", 3, "satisfied", "cannot_verify"),
    ("function_pointer_resolved", 3, "not_applicable", "cannot_verify"),
    ("function_pointer_resolved", 3, "not_satisfied", "not_satisfied"),
    ("direct", 1, "satisfied", "satisfied")])
def test_an_indirect_call_that_looks_plain_establishes_no_called_function(  # noqa: F811
        world, stores, dispatch, candidates, outcome, taken):
    result = _answer(world, stores, "The own code decides it.", outcome=outcome, cite="read", sources=PLAIN_CALLING,
                     graph=partial(_calls_in_graph, scope=("", ""), dispatch=dispatch, candidates=candidates),
                     functions=PLAIN_FUNCTIONS)
    assert (result["outcome"], bool(result["gaps"])) == (taken, taken != outcome)
    said = result["gaps" if taken != outcome else "limitations"]
    assert any("the cited called function is only possible" in reason for reason in said) is (dispatch != "direct")


def test_a_plain_call_read_from_the_source_text_still_counts(world, stores):  # noqa: F811
    def graph(item):
        item.merged.symbol("parse", "src/loader.cpp", 1, 7)
        item.merged.symbol("forward", "src/serve.cpp", 1, 4)
        item.merged.call("forward", "parse", "src/serve.cpp", 3, "free_function")

    result = _answer(world, stores, "The caller forward checks may_load.", cite="forward", sources=PLAIN,
                     functions=PLAIN_FUNCTIONS, graph=graph)
    gap, = result["gaps"]
    assert "there can be others: " in gap and "only possible" not in gap  # Without a program store nobody knows them all.


def test_a_request_without_a_possible_caller_keeps_the_words_it_had():
    old = ("`context` holds code read from the reviewed source for the questions of its `primary_evidence_ids`. It has no "
           "evidence identity, so it cannot be cited: cite the asked function, and name the path and lines of the context "
           "in the rationale. That is enough for a prerequisite or criterion it settles, and none of it needs to be "
           "requested again.")
    macro = {"kind": "macro_function", "text": "a line [possible]"}
    called = {"kind": "call", "relation": "caller", "match": "exact"}
    assert side_context.rule([macro]).startswith(f"{old} A `macro_function` is called by")
    for other in (called, {**called, "relation": "callee", "match": "possible"}):
        assert side_context.rule([macro, other]).startswith(f"{old} A `caller` calls")
    listed = {"kind": "call_sites", "text": "src/a.cpp:4 run: open(); [possible]"}
    for possible in ({**called, "match": "possible"}, listed, {**listed, "kind": "input_route"}):
        assert "what is marked `possible` settles none" in side_context.rule([macro, possible])


def test_an_established_caller_may_be_named(world, stores):  # noqa: F811
    result = _answer(world, stores, NAMED, WAY[0], WAY[1]._replace(kind="direct_call"))
    assert not any("only possible" in reason for reason in result["gaps"])


def test_a_defect_stands_but_its_way_is_not_called_established(world, stores):  # noqa: F811
    result = _answer(world, stores, NAMED, *WAY, outcome="not_satisfied")
    assert (result["outcome"], result["gaps"]) == ("not_satisfied", [])
    assert any("is not established" in said and "forward" in said for said in result["limitations"])


def test_a_function_above_a_hidden_possible_step_is_only_possible(world, stores):  # noqa: F811
    middle = [Function(f"m{at}", f"m{at}()", "src/other.cpp", 10 * at + 1, 10 * at + 5) for at in range(12)]
    names = ["serve", *(item.key for item in middle), "forward"]
    edges = [Edge(one, other, "virtual_call" if one == "m5" else "direct_call", "src/other.cpp", 1)
             for one, other in zip(names, names[1:])]
    direct = WAY[1]._replace(kind="direct_call")
    functions = (*FUNCTIONS, *middle)
    package, _ = world(SOURCES).package(stores=stores(*edges, direct, functions=functions))
    route, = _of_kind(package, "input_route")
    assert route["text"].split("\n")[3] == "[6 function(s) not shown, with a possible step]"
    assert _answer(world, stores, "m1 checks may_load first.", *edges, direct,
                   functions=functions)["outcome"] == "cannot_verify"
    assert _answer(world, stores, "m11 checks may_load first.", *edges, direct,
                   functions=functions)["outcome"] == "satisfied"


@pytest.mark.parametrize("kind, dispatch, said", [("virtual_call_single", "virtual_resolved", "virtual"),
                                                  ("pointer_call", "function_pointer_resolved", "pointer")])
def test_a_single_known_target_never_makes_an_indirect_call_established(world, stores, kind, dispatch, said):  # noqa: F811
    item = world(SOURCES)
    _asked(item)
    item.graph.symbol("Server::forward(const char *)", "src/serve.cpp", 6)
    item.graph.call("Server::forward(const char *)", "Loader::parse(const char *)", "src/serve.cpp", 8,
                    dispatch=dispatch, candidates=1)
    link, = _links(item.package()[0]).values()
    assert link["match"] == "possible" and "there can be others" in link["reason"]
    package, _ = item.package(stores=stores(WAY[0], WAY[1]._replace(kind=kind)))
    assert [(link["match"], link["call"]) for link in _links(package).values()] == [("possible", said)]


@pytest.mark.parametrize("kind, said", [("virtual_call_single", "virtual"), ("pointer_call", "pointer")])
def test_the_store_corrects_a_graph_that_calls_an_indirect_call_established(world, stores, kind, said):  # noqa: F811
    item = world(SOURCES)
    _asked(item)
    item.graph.symbol("Server::forward(const char *)", "src/serve.cpp", 6)
    item.graph.call("Server::forward(const char *)", "Loader::parse(const char *)", "src/serve.cpp", 8)
    assert [link["match"] for link in _links(item.package()[0]).values()] == ["exact"]
    package, _ = item.package(stores=stores(WAY[0], WAY[1]._replace(kind=kind)))
    assert [(link["match"], link["call"]) for link in _links(package).values()] == [("possible", said)]


def test_the_way_of_the_input_comes_first_and_the_rest_is_counted(world, stores, monkeypatch):  # noqa: F811
    monkeypatch.setattr(call_context, "MAX_FUNCTIONS", 1)
    monkeypatch.setattr(call_context, "MAX_PARTS", 0)
    monkeypatch.setattr(call_context, "MAX_SITES", 1)
    direct = Edge("check", "parse", "direct_call", "src/serve.cpp", 11)
    named = Edge("fill", "parse", "address_taken", "src/serve.cpp", 14)
    package, _ = world(SOURCES).package(stores=stores(*WAY, direct, named))
    assert [name.split("::")[-1] for name in _links(package)] == ["forward"]
    sites, = (entry for entry in _of_kind(package, "call_sites") if "toward" not in entry)
    assert (sites["recorded"], sites["not_listed"]) == (3, 1)
    assert sites["text"] == 'src/serve.cpp:11 check: base->parse("x");'


def test_the_builds_that_have_a_call_are_named_unless_all_have_it(world, stores):  # noqa: F811
    package, _ = world(SOURCES).package(stores=stores(*WAY, CHECK, builds=("server", "client"), others=WAY))
    links = {name.split("::")[-1]: link for name, link in _links(package).items()}
    assert links["check"]["builds"] == ["server"] and links["check"]["call"] == "pointer" and "builds" not in links["forward"]


def test_a_missing_store_is_a_named_gap_and_the_question_stays(world, stores):  # noqa: F811
    item = world(SOURCES)
    without, _ = item.package()
    package, provider = item.package(stores=ProgramCallers((), ["reachability: no program store for the C++ database 1"]))
    assert _questions(package).keys() == _questions(without).keys()
    assert package["call_context"] == without["call_context"]
    said, = (reason for reason in provider.gaps() if "no program store" in reason)
    assert "the C++ database 1" in said and provider.gaps()[said] == {("api", "V16.5.1")}


def test_nothing_is_concluded_from_a_missing_call(world, stores):  # noqa: F811
    package, provider = world(SOURCES, graph=False).package(stores=stores(roots=()))
    context = package["call_context"]
    assert not _of_kind(package, "input_route")
    said = " ".join([item["reason"] for item in context["unknown"]] + [*provider.gaps()])
    assert "neither the code graph nor the program stores have a call to it" in said
    assert "both leave out calls" in said and "callers are not excluded" in said


def test_a_function_that_is_not_where_the_store_says_is_not_shown(world, stores):  # noqa: F811
    moved = [*FUNCTIONS[:2], FUNCTIONS[2]._replace(name="Server::pass(const char *)"), *FUNCTIONS[3:]]
    package, provider = world(SOURCES).package(stores=stores(*WAY, functions=moved))
    (name, link), = _links(package).items()
    assert (name, link["match"], link["toward"]) == ("Server::serve", "possible", ["pass"])
    route, = _of_kind(package, "input_route")
    assert route["text"].split("\n")[1] == "pass: calls the next one; its source can't be shown [virtual, possible]"
    assert any("source" in reason for reason in provider.gaps())


def test_a_way_without_a_single_call_is_not_sent(world, stores):  # noqa: F811
    returned = Edge("forward", "parse", "input_returned", "src/serve.cpp", 8)
    package, _ = world(SOURCES).package(stores=stores(returned, roots=(INPUT._replace(function="forward"),)))
    assert not _of_kind(package, "input_route")
    package, _ = world(SOURCES).package(stores=stores(WAY[0], returned))
    route, = _of_kind(package, "input_route")
    assert route["text"].split("\n") == ["src/serve.cpp:4 serve: forward(data);", "forward: hands the input back to the next one"]


def test_a_long_way_keeps_its_start_and_its_end(world, stores):  # noqa: F811
    middle = [Function(f"m{at}", f"m{at}()", "src/other.cpp", 10 * at + 1, 10 * at + 5) for at in range(12)]
    names = ["serve", *(item.key for item in middle), "forward"]
    edges = [Edge(one, other, "direct_call", "src/other.cpp", 1) for one, other in zip(names, names[1:])]
    package, _ = world(SOURCES).package(stores=stores(*edges, WAY[1], functions=(*FUNCTIONS, *middle)))
    route, = _of_kind(package, "input_route")
    lines = route["text"].split("\n")
    assert len(lines) == 9 and lines[3] == "[6 function(s) not shown]"
    assert lines[0].startswith("serve") and "forward" in lines[-1]


LISTED = {**SOURCES, "src/list.inl": "ENTRY(Other)\nENTRY(Parse) // password = \"hunter2hunter2\"\n"}
MADE = Function("made", "Tool::fill()::lambda_2", "src/list.inl", 2, 2)
RUN = Function("run", "lib::function<int>::operator()(int)", "lib/function.h", 200, 209)
BY_LIST = (Edge("made", "parse", "direct_call", "src/list.inl", 2), Edge("run", "made", "virtual_call", "lib/function.h", 205),
           Edge("forward", "run", "direct_call", "src/serve.cpp", 8), WAY[0])


def test_a_caller_from_a_macro_list_shows_its_line_and_who_runs_it(world, stores):  # noqa: F811
    package, _ = world(LISTED).package(stores=stores(*BY_LIST, functions=(*FUNCTIONS, MADE, RUN)))
    link, = _links(package).values()
    assert (link["match"], link["call"], link["toward"]) == ("possible", "virtual", ["operator", "lambda_2"])
    assert "library code" in link["reason"]
    sites, = (entry for entry in _of_kind(package, "call_sites") if "toward" not in entry)
    assert sites["text"].startswith("src/list.inl:2 lambda_2 in fill: ENTRY(Parse)")
    assert sites["text"].endswith("[only this line is readable]") and "hunter2" not in sites["text"]
    rule = package["call_context"]["rule"]
    assert "doesn't call the asked function itself" in rule and "other functions than the known one can run" in rule


def test_too_many_places_behind_library_code_are_said_and_not_chosen_from(world, stores, monkeypatch):  # noqa: F811
    monkeypatch.setattr("appsec_review.reachability.callers.MAX_BEYOND", 0)
    package, _ = world(LISTED).package(stores=stores(*BY_LIST, functions=(*FUNCTIONS, MADE, RUN)))
    assert not _links(package)
    sites, = _of_kind(package, "call_sites")
    assert "[there can be more functions behind it than are named]" in sites["text"]


# Access control: what a method calls. By their names alone the graph can't tell the overloads and classes apart.
ORDERS = {
    "src/order.cpp": ("bool DeleteOrderMsg::check_owner(int user) {\n  return owner == user;\n}\n"
                      "bool DeleteOrderMsg::check_owner(const Item &item) {\n  return item.owner == owner;\n}\n"
                      "void DeleteOrderMsg::Execute(const PeerConnection& connection) const {\n  Player* player = connection.GetPlayer();\n"
                      "  if (!check_owner(player)) return;\n  rule->check_access(player);\n  DeleteItems(orderId, player);\n}\n"),
    "src/other.cpp": ("bool Other::check_owner(int user) {\n  return true;\n}\n"
                      "bool Rule::check_access(int user) {\n  return user > 0;\n}\n"),
}
ORDER_FUNCTIONS = (Function("delete", "DeleteOrderMsg::Execute(const PeerConnection &)", "src/order.cpp", 7, 12),
                   Function("by_user", "DeleteOrderMsg::check_owner(int)", "src/order.cpp", 1, 3),
                   Function("by_item", "DeleteOrderMsg::check_owner(const Item &)", "src/order.cpp", 4, 6),
                   Function("other", "Other::check_owner(int)", "src/other.cpp", 1, 3),
                   Function("rule", "Rule::check_access(int)", "src/other.cpp", 4, 6))
OWN_CHECK = Edge("delete", "by_user", "direct_call", "src/order.cpp", 9)
RULE = Edge("delete", "rule", "virtual_call_single", "src/order.cpp", 10)


def _callees(world, stores, *edges, functions=ORDER_FUNCTIONS, sources=ORDERS, **options):  # noqa: F811
    package, _ = world(sources).package("V8.2.2", stores=stores(*edges, functions=functions, roots=(), **options))
    primary = next(item["evidence_id"] for item in package["evidence_references"]
                   if item["source_subject"]["name"].endswith("Execute"))
    records = {item["evidence_id"]: item for item in package["evidence_references"]}
    links = {(records[link["evidence_id"]]["source_subject"]["name"], *records[link["evidence_id"]]["reference"]["locator"]["lines"]): link
             for link in package["call_context"]["links"]
             if link["primary_evidence_id"] == primary and link["relation"] == "callee"}
    return links, package


def test_a_direct_call_is_established_with_the_overload_and_class_that_the_compiler_chose(world, stores):  # noqa: F811
    links, _ = _callees(world, stores, OWN_CHECK, RULE)
    assert {place: link["match"] for place, link in links.items()} == {
        ("DeleteOrderMsg::check_owner", 1, 3): "exact", ("Rule::check_access", 4, 6): "possible"}
    rule = links["Rule::check_access", 4, 6]
    assert rule["call"] == "virtual" and "the class of the object decides" in rule["reason"]
    assert not {"call", "reason", "builds"} & links["DeleteOrderMsg::check_owner", 1, 3].keys()


def test_a_call_seen_in_one_build_says_so_and_two_different_words_give_the_weaker(world, stores):  # noqa: F811
    links, _ = _callees(world, stores, OWN_CHECK, RULE, builds=("server", "client"),
                        others=(RULE._replace(kind="direct_call"),))
    assert links["DeleteOrderMsg::check_owner", 1, 3]["builds"] == ["server"]
    assert links["Rule::check_access", 4, 6]["match"] == "possible"


@pytest.mark.parametrize("kind, how", [("virtual_call_single", "virtual"), ("pointer_call", "pointer")])
def test_the_graph_does_not_establish_a_call_that_the_store_knows_to_be_indirect(world, stores, kind, how):  # noqa: F811
    item = world(ORDERS)
    item.merged.symbol("DeleteOrderMsg::Execute", "src/order.cpp", 7, 12)
    item.merged.symbol("Rule::check_access", "src/other.cpp", 4, 6)
    item.merged.call("DeleteOrderMsg::Execute", "Rule::check_access", "src/order.cpp", 10, dispatch="direct")

    def link(**options):
        package, _ = item.package("V8.2.2", **options)
        names = {record["evidence_id"]: record["source_subject"]["name"] for record in package["evidence_references"]}
        found, = (link for link in package["call_context"]["links"]
                  if link["relation"] == "callee" and names[link["evidence_id"]] == "Rule::check_access")
        return found["match"], found.get("call")
    assert link() == ("exact", None)
    assert link(stores=stores(RULE._replace(kind=kind), functions=ORDER_FUNCTIONS, roots=())) == ("possible", how)


def test_a_call_that_can_run_many_functions_is_named_and_counted_and_none_is_sent(world, stores):  # noqa: F811
    many = tuple(Function(f"rule{at}", f"Rule{at}::check_access(int)", "src/other.cpp", 4, 6) for at in range(12))
    links, package = _callees(world, stores, OWN_CHECK, *(
        RULE._replace(target=item.key, kind="virtual_call") for item in many), functions=(*ORDER_FUNCTIONS, *many))
    assert set(links) == {("DeleteOrderMsg::check_owner", 1, 3)}
    entry, = (item for item in package["call_context"]["context"] if item["kind"] == "open_calls")
    assert entry["text"].startswith("line 10: [virtual] 12 functions, such as Rule0::check_access(int), ")
    assert entry["text"].count("check_access") == 8 and "which one runs is not known" in package["call_context"]["context_rule"]


def test_a_call_that_only_some_instances_of_a_template_make_is_possible(world, stores):  # noqa: F811
    links, _ = _callees(world, stores, OWN_CHECK, functions=(
        *ORDER_FUNCTIONS, Function("delete2", "DeleteOrderMsg::Execute(const PeerConnection &)", "src/order.cpp", 7, 12)))
    assert links["DeleteOrderMsg::check_owner", 1, 3]["match"] == "possible"
    assert "every instance of a template" in links["DeleteOrderMsg::check_owner", 1, 3]["reason"]


def test_the_same_question_ends_its_lookup_after_the_same_work(world, stores, monkeypatch):  # noqa: F811
    monkeypatch.setattr(call_context, "_WORK_STEP", 1)
    monkeypatch.setattr(call_context, "_MAX_WORK", 3)
    item = world(ORDERS)
    item.merged.symbol("DeleteOrderMsg::Execute", "src/order.cpp", 7, 12)
    package, provider = item.package("V8.2.2", stores=stores(OWN_CHECK, functions=ORDER_FUNCTIONS, roots=()))
    assert any("did not finish" in gap for gap in provider.gaps())
    assert not package["call_context"]["links"]


CHECKS = (OWN_CHECK, RULE)
MANY = tuple(Function(f"rule{at}", f"Rule{at}::check_access(int)", "src/other.cpp", 4, 6) for at in range(12))
OPEN_CHECK = (OWN_CHECK, *(RULE._replace(target=item.key, kind="virtual_call") for item in MANY))


@pytest.mark.parametrize("rationale, edges, stands", [
    ("`rule->check_access` refuses a foreign order.", CHECKS, False),
    ("Line 10 calls Rule::check_access, which refuses it.", CHECKS, False),
    ("The access is checked in src/other.cpp lines 4-6.", CHECKS, False),
    ("check_access refuses it, whichever class it is of.", OPEN_CHECK, False),
    ("DeleteOrderMsg::check_owner refuses a foreign order.", CHECKS, True),
    ("Line 9 returns when check_owner (src/order.cpp:1-3) is false.", CHECKS, True),
    ("Rule is only read and the order is checked in line 9.", CHECKS, True)],
    ids=["short", "class", "lines", "one-of-many", "established", "established-lines", "class-alone"])
@pytest.mark.parametrize("outcome", ["satisfied", "not_applicable", "not_satisfied"])
def test_a_control_does_not_pass_on_a_named_function_that_is_only_possibly_called(  # noqa: F811
        world, stores, rationale, edges, stands, outcome):
    result = _answer(world, stores, rationale, *edges, outcome=outcome, sources=ORDERS,
                     functions=(*ORDER_FUNCTIONS, *(MANY if edges is OPEN_CHECK else ())), control="V8.2.2")
    kept = stands or outcome == "not_satisfied"
    assert (result["outcome"], bool(result["gaps"])) == (outcome if kept else "cannot_verify", not kept)
    assert any("rests on a called function that is only possible" in gap for gap in result["gaps"]) is not kept
    assert any("a call that is only possible is not established" in text for text in result["limitations"]) is (
        kept and not stands)


def test_only_a_request_with_a_possible_called_function_says_what_that_means(world, stores):  # noqa: F811
    for edges, said in ((CHECKS, True), (OPEN_CHECK, True), ((OWN_CHECK,), False)):
        _, package = _callees(world, stores, *edges, functions=(*ORDER_FUNCTIONS, *(MANY if edges is OPEN_CHECK else ())))
        assert (call_context.POSSIBLE_CALLED in package["call_context"]["rule"]) is said


@pytest.mark.parametrize("rationale, named", [
    ("The array holds Item pointers and its length is a byte.", False), ("Item::Item sets the length to zero.", True),
    ("The `Item` constructor sets the length to zero.", True), ("The constructor of Item sets it.", True)])
def test_the_name_of_a_class_does_not_name_its_constructor(rationale, named):
    known = relied_on.Callers([relied_on.Caller(("Store::Copy",), "src/a.cpp", (1, 9), True)], [], [], [],
                              [relied_on.Caller(("Item::Item(int)",), "src/item.cpp", (4, 6), False)])
    assert bool(relied_on.only_possibly_called(known, rationale)) is named


DEEP = {
    "src/order.cpp": ("void DeleteOrderMsg::Execute(const PeerConnection& connection) const {\n  Player* player = connection.GetPlayer();\n"
                      "  DeleteItems(orderId, player);\n  rule->check_access(player);\n}\n"
                      "void DeleteOrderMsg::DeleteItems(int id, Player* player) {\n  Store::Erase(id);\n}\n"),
    "src/store.cpp": ("void Store::Erase(int id) {\n  if (!Owns(id)) return;\n  rows.erase(id);\n}\n"
                      "bool Store::Owns(int id) {\n  return Deepest(id);\n}\n"
                      "bool Deepest(int id) {\n  return id > 0;\n}\n"
                      "bool Rule::check_access(int id) {\n  return Hidden(id);\n}\n"
                      "bool Rule::Hidden(int id) {\n  return id > 1;\n}\n"),
}
DEEP_FUNCTIONS = (Function("execute", "DeleteOrderMsg::Execute(const PeerConnection &)", "src/order.cpp", 1, 5),
                  Function("remove", "DeleteOrderMsg::DeleteItems(int, Player *)", "src/order.cpp", 6, 8),
                  Function("erase", "Store::Erase(int)", "src/store.cpp", 1, 4),
                  Function("owns", "Store::Owns(int)", "src/store.cpp", 5, 7),
                  Function("deepest", "Deepest(int)", "src/store.cpp", 8, 10),
                  Function("rule", "Rule::check_access(int)", "src/store.cpp", 11, 13),
                  Function("hidden", "Rule::Hidden(int)", "src/store.cpp", 14, 16))
DEEP_CALLS = (Edge("execute", "remove", "direct_call", "src/order.cpp", 3),
              Edge("execute", "rule", "virtual_call_single", "src/order.cpp", 4),
              Edge("remove", "erase", "direct_call", "src/order.cpp", 7),
              Edge("erase", "owns", "direct_call", "src/store.cpp", 2),
              Edge("owns", "deepest", "direct_call", "src/store.cpp", 6),
              Edge("rule", "hidden", "direct_call", "src/store.cpp", 12))


def _deep(world, stores):  # noqa: F811
    item = world(DEEP)
    package, _ = item.package("V8.2.2", stores=stores(*DEEP_CALLS, functions=DEEP_FUNCTIONS, roots=()))
    question = next(value for name, value in _questions(package).items() if name.endswith("Execute"))
    return item, package, question


def test_functions_behind_established_calls_are_known_without_being_sent(world, stores):  # noqa: F811
    _, package, question = _deep(world, stores)
    behind = package[call_context.REACHED][question["evidence_ids"][0]]
    assert [(entry["name"], entry["lines"], entry.get("through"), entry["readable"]) for entry in behind] == [
        ("DeleteOrderMsg::DeleteItems", [6, 8], None, True), ("Store::Erase", [1, 4], ["DeleteItems"], True),
        ("Store::Owns", [5, 7], ["DeleteItems", "Erase"], True)]
    request = batching.assemble([package])
    assert call_context.REACHED not in canonical_json(request).decode()
    other = [item for item in package["proof_obligations"] if item is not question]
    assert question["evidence_ids"][0] not in batching._slice_package_obligations(package, other).get(call_context.REACHED, {})


def test_only_calls_that_one_build_has_all_of_lead_to_a_function_behind(world, stores):  # noqa: F811
    first, second = DEEP_CALLS[0], DEEP_CALLS[2]
    names = {}
    for case, own, others in (("both", (first, second), (first, second)), ("apart", (first,), (second,)),
                              ("one", (first, second), (first,))):
        package, _ = world(DEEP).package("V8.2.2", stores=stores(
            *own, others=others, builds=("server", "client"), functions=DEEP_FUNCTIONS, roots=()))
        question = next(value for name, value in _questions(package).items() if name.endswith("Execute"))
        names[case] = [(entry["name"], entry.get("builds"))
                       for entry in package[call_context.REACHED][question["evidence_ids"][0]]]
    assert names == {"both": [("DeleteOrderMsg::DeleteItems", None), ("Store::Erase", None)],
                     "apart": [("DeleteOrderMsg::DeleteItems", ["server"])],
                     "one": [("DeleteOrderMsg::DeleteItems", None), ("Store::Erase", ["server"])]}


@pytest.mark.parametrize("change", [{"file_sha256": "0" * 64}, {"name": "Store::Other"}], ids=["bytes", "name"])
def test_a_looked_up_function_is_linked_only_with_the_same_bytes_and_name(world, stores, change):  # noqa: F811
    item, package, question = _deep(world, stores)
    primary = next(record for record in package["evidence_references"]
                   if record["evidence_id"] == question["evidence_ids"][0])
    known = package[call_context.REACHED][primary["evidence_id"]]
    entry = next(entry for entry in known if entry["name"] == "Store::Erase")
    whole = item.resolver.materialize(entry["identity"], component_id="api")["reference"]["locator"]
    record = item.resolver.materialize(entry["identity"], component_id="api", locator={**whole, "lines": entry["lines"]})
    assert call_context.reached_link(package, primary, record)["through"] == ["DeleteItems"]
    changed = {**package, call_context.REACHED: {primary["evidence_id"]: [{**entry, **change}]}}
    assert call_context.reached_link(changed, primary, record) is None


@pytest.mark.parametrize("lines, outcome, taken", [
    ([1, 4], "satisfied", "satisfied"), ([1, 4], "not_satisfied", "not_satisfied"),
    ([14, 16], "satisfied", "cannot_verify"), ([14, 16], "not_satisfied", "not_satisfied")],
    ids=["reached-pass", "reached-defect", "behind-a-virtual-call-pass", "behind-a-virtual-call-defect"])
def test_a_function_that_was_looked_up_counts_when_established_calls_lead_to_it(  # noqa: F811
        world, stores, lines, outcome, taken):
    item, package, question = _deep(world, stores)
    identity = next(entry["identity"] for entry in package[call_context.REACHED][question["evidence_ids"][0]]
                    if entry["path"] == "src/store.cpp")
    whole = item.resolver.materialize(identity, component_id="api")["reference"]["locator"]
    looked_up = item.resolver.materialize(identity, component_id="api", locator={**whole, "lines": lines})
    own = next(record["reference"] for record in package["evidence_references"]
               if record["evidence_id"] == question["evidence_ids"][0])
    cited, adverse = [own, looked_up["reference"]], outcome == "not_satisfied"
    proposals = [{"obligation_id": value["obligation_id"], "subject_id": value["subject_id"],
                  "outcome": outcome if value is question else "cannot_verify",
                  "supporting": cited if value is question and not adverse else [],
                  "contradictory": cited if value is question and adverse else [], "hypotheses": [], "assumptions": [],
                  "evidence_requests": [], "limitations": [], "rationale": "The functions it calls decide it."}
                 for value in package["proof_obligations"] if value["supported"]]
    result = next(result for result in accept_obligations(package, {"obligations": proposals}, item.resolver)
                  if result["obligation"]["obligation_id"] == question["obligation_id"])
    assert (result["outcome"], bool(result["gaps"])) == (taken, taken != outcome)
    only_limited = outcome == "not_satisfied" and lines == [14, 16]
    assert any("only possible" in text for text in result["limitations"]) == only_limited
