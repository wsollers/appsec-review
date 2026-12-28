"""Callers from the accepted code graph travel with a question as labelled, bounded context."""
from __future__ import annotations

import json
import sqlite3
from time import monotonic
from types import SimpleNamespace

import pytest

from appsec_review.inference.request import ReviewModelRequest
from appsec_review.inference.wire_codec import encode_request_for_wire
from appsec_review.owasp_workbench import call_context
from appsec_review.owasp_workbench.assessment import TURN_SCHEMA, accept_obligations
from appsec_review.owasp_workbench.batching import _slice_package_obligations, assemble, trim
from appsec_review.owasp_workbench.call_context import CallContext
from appsec_review.owasp_workbench.engine import build_finding_packages
from appsec_review.owasp_workbench.evidence import component_evidence
from appsec_review.owasp_workbench.obligations import PROCEDURES
from appsec_review.review.scope import Component

_SCHEMA = """
CREATE TABLE entities(identity TEXT PRIMARY KEY, kind TEXT, native_id TEXT, name TEXT, text TEXT, payload_json TEXT);
CREATE TABLE locations(entity_id TEXT PRIMARY KEY, path TEXT, file_sha256 TEXT, start_line INT, end_line INT,
                       ambiguous INT);
CREATE TABLE relations(relation_id INTEGER PRIMARY KEY, kind TEXT, source_id TEXT, target_id TEXT, exact INT,
                       ambiguity TEXT, payload_json TEXT);
"""
ASKED = ("bool Loader::parse(const char *text) {\n  if (!text) {\n    log_error(\"no text\");\n    return false;\n"
         "  }\n  return true;\n}\n")
SOURCES = {
    "src/loader.cpp": ASKED,
    "src/app.cpp": ("namespace {\nint boot(Loader &loader) {\n  if (!loader.parse(0))\n    return 1;\n  return 0;\n}\n}\n"
                    "void Shell::poll(Loader &loader) {\n  loader.parse(\"x\");\n}\n"),
}


class Graph:
    """A small call-site index part with the real tables."""

    def __init__(self, path, fixture):
        self.path, self.sites = path, 0
        self.sha = {row["location"]["path"]: row["location"]["file_sha256"]
                    for row in fixture.rows if row["location"]}
        self.database = sqlite3.connect(path)
        self.database.executescript(_SCHEMA)

    def symbol(self, name, path, line):
        self.database.execute("INSERT INTO entities VALUES(?,'symbol','',?,'','{}')", (name, name))
        if path:
            self.database.execute("INSERT INTO locations VALUES(?,?,?,?,?,0)",
                                  (name, path, self.sha.get(path, "0" * 64), line, line))

    def call(self, caller, callee, path, line, *, exact=1, ambiguous=0, ambiguity=None, dispatch="direct", candidates=1):
        self.sites += 1
        site = f"site-{self.sites:04}"
        payload = {"result": {"callee": {"dispatch": dispatch, "candidate_count": candidates}}}
        self.database.execute("INSERT INTO entities VALUES(?,'call_site','','','',?)", (site, json.dumps(payload)))
        if path:
            self.database.execute("INSERT INTO locations VALUES(?,?,?,?,?,?)",
                                  (site, path, self.sha.get(path, "0" * 64), line, line, ambiguous))
        self.database.execute("INSERT INTO relations VALUES(NULL,'CALLS',?,?,?,?,'{}')", (site, callee, exact, ambiguity))
        if caller:
            self.database.execute("INSERT INTO relations VALUES(NULL,'CONTAINS',?,?,1,NULL,'{}')", (caller, site))


@pytest.fixture
def world(accepted, settings, tmp_path):
    def make(sources=SOURCES, *, graph=True):
        fixture = accepted(sources, languages=dict.fromkeys(sources, "C++"))
        core = fixture.resolver.core
        core.clock, core.limits, core.indexes = monotonic, SimpleNamespace(timeout_ms=5000), {}
        parts = Graph(tmp_path / f"graph-{len(list(tmp_path.glob('graph-*')))}.sqlite", fixture)
        if graph:
            core.indexes = {"graph": [{"producer": {"family": "call_site"}}, {"producer": {"family": "data_flow"}}]}

        def connect(shard, deadline):
            assert shard["producer"]["family"] == "call_site"
            return sqlite3.connect(f"file:{parts.path}?mode=ro", uri=True)
        core._database = connect
        evidence, _ = component_evidence(fixture.resolver, "api", fixture.files, settings)

        def package(control_id="V16.5.1", *, callers=True):
            parts.database.commit()
            provider = CallContext(lambda: fixture.resolver, evidence) if callers else None
            rule = next(item for item in PROCEDURES if item.control == control_id)
            identity = f"ASVS:5.0.0:{control_id}"
            row = {"row_id": "r", "target_id": fixture.scope.target_snapshot, "project_id": "project",
                   "component_id": "api", "standard": "ASVS", "version": "5.0.0", "profile": "L2",
                   "control_identity": identity, "control_id": control_id, "evidence_mode": "static_source",
                   "required_tools": []}
            control = {"control_identity": identity, "family": "ASVS", "id": control_id, "version": "5.0.0",
                       "title": "control", "text": rule.control_text}
            result, = build_finding_packages(
                {"batch_id": "batch", "row_ids": ["r"], "required_tools": []}, [row], [control],
                [{"component_id": "api", "roles": ["network_service"], "evidence": [],
                  "source_support": {"languages": ["c-cpp"]}}], evidence,
                retrieval_manifest={}, assessment_mode="assessment", max_subjects=40, call_context=provider)
            return result, provider
        return SimpleNamespace(graph=parts, package=package, resolver=fixture.resolver, fixture=fixture)
    return make


def _questions(package):
    return {item["subject"]["source_subject"]["name"]: item for item in package["proof_obligations"]
            if item["supported"]}


def _links(package):
    """Linked caller name ? link, for the asked method of ``SOURCES``."""
    records = {item["evidence_id"]: item for item in package["evidence_references"]}
    return {records[link["evidence_id"]]["source_subject"]["name"]: link
            for link in package.get("call_context", {}).get("links", ())
            if records[link["primary_evidence_id"]]["reference"]["locator"]["path"] == "src/loader.cpp"}


def _asked(item):
    item.graph.symbol("Loader::parse(const char *)", "src/loader.cpp", 1)
    item.graph.symbol("(unnamed namespace)::boot(Loader &)", "src/app.cpp", 2)
    item.graph.symbol("Shell::poll(Loader &)", "src/app.cpp", 8)


def test_methods_and_unnamed_namespace_functions_are_linked_by_symbol(world):
    item = world()
    _asked(item)
    item.graph.call("(unnamed namespace)::boot(Loader &)", "Loader::parse(const char *)", "src/app.cpp", 3)
    # A call without a place of its own is found through its caller's symbol.
    item.graph.call("Shell::poll(Loader &)", "Loader::parse(const char *)", None, None, exact=0,
                    ambiguity="matched by name")
    package, provider = item.package()
    links = _links(package)
    assert {name.split("::")[-1]: link["match"] for name, link in links.items()} == {"boot": "exact", "poll": "possible"}
    boot, poll = (next(link for name, link in links.items() if name.endswith(end)) for end in ("boot", "poll"))
    assert boot["call_line"] == 3 and "reason" not in boot
    assert poll["reason"] == "matched by name" and "call_line" not in poll
    assert "never the assessed subject" in package["call_context"]["rule"]
    question = next(value for name, value in _questions(package).items() if name.endswith("parse"))
    assert not {boot["evidence_id"], poll["evidence_id"]} & set(question["evidence_ids"])
    for record in package["evidence_references"]:
        assert record["component_id"] == "api" and record["reference"]["source_identity"]
    assert not any("over the bound" in reason or "no direct caller of 1" in reason for reason in provider.gaps())


@pytest.mark.parametrize("change, reason", [
    ({"dispatch": "virtual_resolved", "candidates": 4}, "an indirect call with 4 possible targets"),
    ({"ambiguous": 1}, "approximately"),
])
def test_a_call_the_graph_does_not_establish_is_only_possible(world, change, reason):
    item = world()
    _asked(item)
    item.graph.call("Shell::poll(Loader &)", "Loader::parse(const char *)", "src/app.cpp", 9, **change)
    link, = _links(item.package()[0]).values()
    assert link["match"] == "possible" and reason in link["reason"]


def test_a_control_that_needs_no_caller_keeps_its_exact_package(world):
    item = world({**SOURCES, "src/run.c": "int run(const char *line) {\n  return system(line);\n}\n"})
    item.resolver.core._database = None
    package, provider = item.package("V1.2.5")
    assert package == item.package("V1.2.5", callers=False)[0]
    assert _questions(package) and not provider.gaps()


@pytest.mark.parametrize("prepare, expected", [
    (None, "holds no call facts"),
    (lambda graph: None, "has no function at the place of"),
    (lambda graph: graph.symbol("Loader::parse(const char *)", "src/loader.cpp", 1), "records no direct caller of"),
])
def test_an_unanswered_lookup_is_counted_and_leaves_the_question(world, prepare, expected):
    item = world({"src/loader.cpp": ASKED}, graph=prepare is not None)
    if prepare:
        prepare(item.graph)
    package, provider = item.package()
    assert package == item.package(callers=False)[0]
    (reason, places), = provider.gaps().items()
    assert expected in reason and "1 asked function(s)" in reason
    assert places == {("api", "V16.5.1")}


def test_an_interrupted_lookup_is_a_gap(world, monkeypatch):
    item = world({"src/loader.cpp": ASKED})

    def stop(*_):
        raise sqlite3.OperationalError("interrupted")
    monkeypatch.setattr(call_context, "read_packed", stop)
    reason, = item.package()[1].gaps()
    assert "did not finish" in reason


def test_callers_over_the_bound_are_counted_and_established_calls_come_first(world):
    names = [f"use{number}" for number in range(6)]
    item = world({"src/loader.cpp": ASKED,
                  "src/many.c": "".join(f"void {name}(void) {{\n  go();\n}}\n" for name in names)})
    item.graph.symbol("Loader::parse(const char *)", "src/loader.cpp", 1)
    for number, name in enumerate(names):
        item.graph.symbol(name, "src/many.c", 3 * number + 1)
        for _ in range(2):
            item.graph.call(name, "Loader::parse(const char *)", "src/many.c", 3 * number + 2, exact=int(number > 2))
    package, provider = item.package()
    assert set(_links(package)) == {"use3", "use4", "use5"}
    reason, = provider.gaps()
    assert "3 caller(s) of 1 asked function(s) are over the bound of 3 functions" in reason


def test_large_callers_and_a_caller_without_source_are_counted(world):
    body = f"  // {'x' * 90}\n" * 95
    item = world({"src/loader.cpp": ASKED, **{
        f"src/{name}.c": f"void {name}(void) {{\n{body}  go();\n}}\n" for name in ("one", "two")}})
    item.graph.symbol("Loader::parse(const char *)", "src/loader.cpp", 1)
    for path, line in (("src/one.c", 97), ("src/two.c", 97), ("generated/other.c", 4)):
        item.graph.call(None, "Loader::parse(const char *)", path, line)
    package, provider = item.package()
    assert set(_links(package)) == {"one"}
    assert any("1 caller(s) of 1 asked function(s) are over the bound" in reason for reason in provider.gaps())
    assert any("1 caller(s) of 1 asked function(s) have no readable" in reason for reason in provider.gaps())


def test_recursion_and_declarations_are_not_callers(world):
    item = world({"src/loader.cpp": ASKED, "src/loader.hpp": "\nbool parse(const char *);\n"})
    item.graph.symbol("Loader::parse(const char *)", "src/loader.cpp", 1)
    item.graph.call(None, "Loader::parse(const char *)", "src/loader.cpp", 6)
    item.graph.call(None, "Loader::parse(const char *)", "src/loader.hpp", 2, ambiguous=1)
    package, provider = item.package()
    assert "call_context" not in package
    reason, = provider.gaps()
    assert "records no direct caller" in reason


def test_a_caller_in_another_component_is_not_sent(world, monkeypatch):
    item = world()
    _asked(item)
    item.graph.call("Shell::poll(Loader &)", "Loader::parse(const char *)", "src/app.cpp", 9)
    package, _ = item.package()
    assert _links(package)
    real = item.resolver._component
    monkeypatch.setattr(item.resolver, "_component", lambda entity, component: (
        "tools" if entity["location"]["path"] == "src/app.cpp" else real(entity, component)))
    package, provider = item.package()
    assert not _links(package)
    assert any("1 caller(s) of 1 asked function(s) belong to another component" in reason for reason in provider.gaps())


def _two_questions(world):
    item = world({**SOURCES, "src/other.cpp": ASKED.replace("Loader", "Reader"),
                  "src/use.cpp": "void tick(Reader &reader) {\n  reader.parse(\"x\");\n}\n"})
    _asked(item)
    item.graph.symbol("Reader::parse(const char *)", "src/other.cpp", 1)
    item.graph.call("Shell::poll(Loader &)", "Loader::parse(const char *)", "src/app.cpp", 9)
    item.graph.call(None, "Reader::parse(const char *)", "src/use.cpp", 2, exact=0)
    return item, item.package()[0]


def test_a_part_carries_only_the_callers_of_its_own_questions(world):
    _, package = _two_questions(world)
    links = package["call_context"]["links"]
    assert len(links) == 2
    for question in (item for item in package["proof_obligations"] if item["supported"]):
        part = _slice_package_obligations(package, [question])
        own = [link for link in links if link["primary_evidence_id"] in question["evidence_ids"]]
        assert part.get("call_context", {}).get("links", []) == own
        assert {item["evidence_id"] for item in part["evidence_references"]} == {
            *question["evidence_ids"], *(link["evidence_id"] for link in own)}


def test_trimmed_callers_take_their_links_with_them(world):
    _, package = _two_questions(world)
    size = len(json.dumps(assemble((package,))))
    view, _, _ = trim(assemble((package,)), estimate=lambda value: len(json.dumps(value)), budget=1, before=size)
    assert "call_context" not in view["packages"][0]
    assert all(set(item["evidence_ids"]) <= set(view["evidence"]) for item in view["packages"][0]["proof_obligations"]
               if item["supported"])


def _wire(*packages):
    request = ReviewModelRequest(
        schema=TURN_SCHEMA, role="control_assessor", persona="api_web", stack_profile="owasp",
        guidance_bundle_sha256="0" * 64, guidance_text="Assess.",
        task_input={"mode": "assessment", **assemble(packages), "contract": {"schema": TURN_SCHEMA}},
        transcript=(), provider="copilot-sdk", model="gemini-4-carbon", reasoning="high",
        max_input_tokens=200_000, max_output_tokens=32_768)
    return encode_request_for_wire(request)[0].task_input


def test_the_request_labels_callers_and_keeps_them_apart_from_the_subject(world):
    _, package = _two_questions(world)
    other = {**{key: value for key, value in package.items() if key != "call_context"}, "row_id": "r2"}
    task = _wire(package, other)
    row, plain = task["packages"]
    assert row["call_context"]["rule"] == call_context.RULE and "call_context" not in plain
    for link in row["call_context"]["links"]:
        question = next(item for item in row["proof_obligations"] if link["primary_evidence_id"] in item["evidence_ids"])
        assert link["evidence_id"] in task["evidence"]
        assert (link["evidence_id"] in question["decisive_evidence_ids"]) == (link["match"] == "exact")
        assert (link["evidence_id"] in question["context_only_evidence_ids"]) == (link["match"] == "possible")
        assert question.get("primary_evidence_ids", question["decisive_evidence_ids"]) == question["evidence_ids"]


def test_a_row_is_not_offered_the_callers_of_another_row(world):
    _, package = _two_questions(world)
    linked = {link["evidence_id"] for link in package["call_context"]["links"]}
    alone = {**{key: value for key, value in package.items() if key != "call_context"}, "row_id": "r2",
             "evidence_references": [item for item in package["evidence_references"] if item["evidence_id"] not in linked]}
    task = _wire(package, alone)
    aliases = {link["evidence_id"] for link in task["packages"][0]["call_context"]["links"]}
    for question in task["packages"][1]["proof_obligations"]:
        assert not aliases & {*question["decisive_evidence_ids"], *question["context_only_evidence_ids"]}


def test_only_an_established_caller_can_support_a_prerequisite(world):
    item, package = _two_questions(world)
    records = {record["evidence_id"]: record["reference"] for record in package["evidence_references"]}
    linked = {link["primary_evidence_id"]: link for link in package["call_context"]["links"]}
    proposals = []
    for question in (value for value in package["proof_obligations"] if value["supported"]):
        link = linked.get(question["evidence_ids"][0])
        cited = [*question["evidence_ids"], *([link["evidence_id"]] if link else [])]
        proposals.append({"obligation_id": question["obligation_id"], "subject_id": question["subject_id"],
                          "outcome": "satisfied", "supporting": [records[identity] for identity in cited],
                          "contradictory": [], "hypotheses": [], "assumptions": [], "evidence_requests": [],
                          "limitations": [], "rationale": "r"})
    results = accept_obligations(package, {"obligations": proposals}, item.resolver)
    outcomes = {}
    for result in results:
        link = linked.get((result["obligation"].get("evidence_ids") or [None])[0])
        if link:
            outcomes[link["match"]] = result
    assert outcomes["exact"]["outcome"] == "satisfied", outcomes["exact"]["gaps"]
    binding = outcomes["exact"]["citation_checks"][1]["prerequisite_binding"]
    assert binding["kind"] == "caller" and binding["call_line"] == 9
    assert outcomes["possible"]["outcome"] == "cannot_verify"
