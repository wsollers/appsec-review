"""Callers that only the program stores know: what a question gets of them, and what is never claimed."""
from __future__ import annotations

import pytest

from appsec_review.owasp_workbench import call_context
from appsec_review.owasp_workbench.call_context import exact_link
from appsec_review.reachability import Edge, Function, Root
from appsec_review.reachability.callers import ProgramCallers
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
    assert (above["name"], above["toward"], above["match"]) == ("Server::serve", ["forward"], "exact")
    context = package["call_context"]
    assert "other functions than the known one can run" in context["rule"] and "holds for this way only" in context["context_rule"]
    question = next(value for name, value in _questions(package).items() if name.endswith("parse"))
    records = {item["evidence_id"]: item for item in package["evidence_references"]}
    assert exact_link(context, records[question["evidence_ids"][0]], records[link["evidence_id"]]) is None


def test_the_store_corrects_a_graph_that_calls_a_virtual_call_established(world, stores):  # noqa: F811
    item = world(SOURCES)
    _asked(item)
    item.graph.symbol("Server::forward(const char *)", "src/serve.cpp", 6)
    item.graph.call("Server::forward(const char *)", "Loader::parse(const char *)", "src/serve.cpp", 8)
    assert [link["match"] for link in _links(item.package()[0]).values()] == ["exact"]
    package, _ = item.package(stores=stores(*WAY))
    assert [(link["match"], link["call"]) for link in _links(package).values()] == [("possible", "virtual")]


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
    assert "[itself called from too many places to name]" in sites["text"]
