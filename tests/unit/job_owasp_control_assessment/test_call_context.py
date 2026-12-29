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


class MergedGraph:
    """The merged graph as its published index part: calls the compiler resolved and calls read from the text."""

    def __init__(self, path, sha):
        self.path, self.sha = path, sha
        self.database = sqlite3.connect(path)
        self.database.executescript(_SCHEMA.replace("relation_id INTEGER", "relation_id TEXT")
                                    + "CREATE INDEX locations_path_entity ON locations(path, entity_id);")

    def symbol(self, name, path, first, last=None, *, key=None):
        self.database.execute("INSERT INTO entities VALUES(?,'symbol','',?,'','{}')",
                              (f"asr:symbol:{key or name}", name))
        self.database.execute("INSERT INTO locations VALUES(?,?,?,?,?,0)",
                              (f"asr:symbol:{key or name}", path, self.sha.get(path, "0" * 64), first, last or first))

    def call(self, caller, callee, path, line, how="receiver_type", *, dispatch=None, candidates=1):
        """A call read from the text and resolved ``how``, or with ``dispatch`` one the compiler recorded."""
        number = self.database.execute("SELECT count(*) FROM relations").fetchone()[0]
        evidence = ({"result": {"callee": {"dispatch": dispatch, "candidate_count": candidates}}} if dispatch
                    else {"call_resolution": how})
        edge = {"edge_subtype": "codeql_call" if dispatch else "syntactic_call", "exact": bool(dispatch), "line": line,
                "location": {"path": path, "file_sha256": self.sha[path]}, "evidence": [evidence]}
        self.database.execute("INSERT INTO relations VALUES(?,'CALLS',?,?,?,NULL,?)", (
            f"asr:relation:{number:04}", f"asr:symbol:{caller}", f"asr:symbol:{callee}", int(bool(dispatch)),
            json.dumps({"cpg_edges_json": json.dumps([edge])})))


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
        merged = MergedGraph(tmp_path / f"merged-{parts.path.name}", parts.sha)
        if graph:
            core.indexes = {"graph": [{"producer": {"family": "call_site"}}, {"producer": {"family": "data_flow"}}],
                            "analysis": [{"shard_id": "alternate-cpg"}, {"shard_id": "findings"}]}

        def connect(shard, deadline):
            assert shard.get("shard_id") == "alternate-cpg" or shard["producer"]["family"] == "call_site"
            opened = merged if "shard_id" in shard else parts
            return sqlite3.connect(f"{opened.path.as_uri()}?mode=ro", uri=True)
        core._database = connect
        evidence, _ = component_evidence(fixture.resolver, "api", fixture.files, settings)

        def package(control_id="V16.5.1", *, callers=True, macros=None, stores=None, **bounds):
            parts.database.commit()
            merged.database.commit()
            provider = CallContext(lambda: fixture.resolver, evidence, macros=macros and macros(evidence),
                                   stores=stores) if callers else None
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
                retrieval_manifest={}, assessment_mode="assessment", max_subjects=40, call_context=provider,
                **bounds)
            return result, provider
        return SimpleNamespace(graph=parts, merged=merged, package=package, resolver=fixture.resolver, fixture=fixture,
                               evidence=evidence)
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


NEAR = {
    "src/run.c": "int run(const char *line) {\n  write_log(line);\n  if (!check_line(line)) return 1;\n"
                 "  set_last(line);\n  trace(line);\n  return system(line);\n}\n",
    "src/parts.cpp": "void write_log(const char *a) {\n  puts(a);\n}\nbool check_line(const char *a) {\n"
                     "  return a[0] == 'l';\n}\nvoid set_last(const char *a) {\n  last = a;\n}\n"
                     "void trace(const char *a) {\n  puts(a);\n}\n",
    "src/user.cpp": "void Shell::start() {\n  run(\"ls\");\n}\n"}


def _near(world, how="qualified"):
    item = world(NEAR)
    item.merged.symbol("run", "src/run.c", 1, 7)
    item.merged.symbol("start", "src/user.cpp", 1, 3)
    for name, first, line in (("write_log", 1, 2), ("check_line", 4, 3), ("set_last", 7, 4), ("trace", 10, 5)):
        item.merged.symbol(name, "src/parts.cpp", first, first + 2)
        item.merged.call("run", name, "src/run.c", line, how)
    item.merged.call("start", "run", "src/user.cpp", 2, how)
    return item


def _linked_to(package, path):
    records = {item["evidence_id"]: item for item in package["evidence_references"]}
    return [(link["relation"], records[link["evidence_id"]]["source_subject"]["name"].split("::")[-1])
            for link in package.get("call_context", {}).get("links", ())
            if records[link["primary_evidence_id"]]["reference"]["locator"]["path"] == path]


def test_a_question_the_code_itself_decides_gets_what_it_calls_checks_first_and_no_caller(world, monkeypatch):
    monkeypatch.setitem(NEAR, "src/run.c", NEAR["src/run.c"].replace("system(line)", "system(last)"))
    package, provider = _near(world).package("V1.2.5")
    assert _linked_to(package, "src/run.c") == [
        ("callee", "check_line"), ("callee", "set_last"), ("callee", "write_log")]
    # The rest is visible as a call in the asked function; it is neither a gap nor an unknown caller.
    assert "unknown" not in package["call_context"] and not provider.gaps()
    assert "called by it" in package["call_context"]["rule"]


def test_a_question_about_a_value_from_a_parameter_gets_the_nearest_callers(world):
    package, _ = _near(world).package("V1.2.5")
    assert ("caller", "start") in _linked_to(package, "src/run.c")


def test_a_question_that_depends_on_the_callers_gets_them_too_within_smaller_bounds(world, monkeypatch):
    monkeypatch.setitem(NEAR, "src/run.c", NEAR["src/run.c"].replace("system(line)", 'fopen(line, "r") != 0'))
    package, _ = _near(world).package("V5.3.2")
    assert _linked_to(package, "src/run.c") == [
        ("callee", "check_line"), ("callee", "set_last"), ("callee", "write_log"), ("caller", "start")]
    monkeypatch.setattr(call_context, "NEAR_BYTES", 1)
    package, provider = _near(world).package("V5.3.2")
    assert not _linked_to(package, "src/run.c")
    assert any("1 caller(s) of 1 asked function(s) are over the bound" in reason for reason in provider.gaps())


def test_logging_questions_get_the_shared_logging_function_first_and_once(world):
    item = world({
        "src/run.c": "".join(f"void run{n}(const char *a) {{\n  check_line(a);\n  is_ready(a);\n  has_room(a);\n"
                             "  write_log(a);\n}\n" for n in range(3)),
        "src/parts.cpp": "".join(f"void {name}(const char *a) {{\n  puts(a);\n}}\n"
                                 for name in ("check_line", "is_ready", "has_room", "write_log"))})
    for name, first in (("check_line", 1), ("is_ready", 4), ("has_room", 7), ("write_log", 10)):
        item.merged.symbol(name, "src/parts.cpp", first, first + 2)
    for n in range(3):
        item.merged.symbol(f"run{n}", "src/run.c", 6 * n + 1, 6 * n + 6)
        for line, name in enumerate(("check_line", "is_ready", "has_room", "write_log"), 2):
            item.merged.call(f"run{n}", name, "src/run.c", 6 * n + line, "qualified")
    package, _ = item.package("V16.2.1")
    linked = _linked_to(package, "src/run.c")
    assert len(linked) == 9 and [name for _, name in linked].count("write_log") == 3
    names = [record["source_subject"]["name"] for record in assemble((package,))["evidence"].values()]
    assert names.count("write_log") == 1


def _table(files, tmp_path):
    """The macros of two builds that read ``files``; the second one switches logging off."""
    from appsec_review.owasp_workbench import macros

    from .test_preprocessor import LINUX, build

    known = macros.Macros({name: build(tmp_path / name, LINUX, files, options=options, sources=("src/run.cpp",))
                           for name, options in (("server", ""), ("client", "-DQUIET_BUILD"))})
    return lambda evidence: macros.table(known, evidence, source=lambda _: None)


def test_logging_questions_get_the_possible_definitions_once_and_other_requests_stay_the_same(world, tmp_path):
    header = ("#ifdef QUIET_BUILD\n#define LOG_ERROR(...)\n#else\n"
              "#define LOG_ERROR(...) put_entry(__FILE__, __VA_ARGS__)\n#endif\n")
    text = '#include "report.h"\n' + "".join(
        f"bool run{n}(const char *a) {{\n  if (!a) {{\n    LOG_ERROR(a);\n    return false;\n  }}\n  return true;\n}}\n"
        for n in range(2))
    item = world({"src/run.cpp": text})
    table = _table({"src/run.cpp": text, "src/report.h": header}, tmp_path)
    package, _ = item.package("V16.2.1", macros=table)
    entry, = package["call_context"]["context"]
    assert len(_questions(package)) == len(entry["primary_evidence_ids"]) == 2
    silent, written = entry["definitions"]
    assert "put_entry" in written["definition"] and written["conditions"] == ["not (defined(QUIET_BUILD))"]
    assert silent["definition"] == "#define LOG_ERROR(...)" and silent["read_by"] == ["client", "server"]
    rule = package["call_context"]["context_rule"]
    assert "holds for every definition listed" in rule
    sent = json.dumps(_wire(package))
    assert sent.count("put_entry(__FILE__") == 1
    # A question about an error path is not about what the log line writes.
    assert item.package("V16.5.3", macros=table)[0] == item.package("V16.5.3")[0]
    assert item.package("V1.2.5", macros=table)[0] == item.package("V1.2.5")[0]
    plain = world()
    assert plain.package("V16.2.1", macros=table)[0] == plain.package("V16.2.1")[0]


def _listed(view):
    return [view["expansion_paths"].get(identity) for identity in view["packages"][0]["expansion_identities"]]


def test_the_readable_files_name_the_header_and_the_callers_that_were_not_sent(world, monkeypatch):
    monkeypatch.setitem(NEAR, "src/run.c", NEAR["src/run.c"].replace("system(line)", 'fopen(line, "r") != 0'))
    for path in ("src/run.h", "src/other.h", "src/user.hpp"):
        monkeypatch.setitem(NEAR, path, "int run(const char *line);\n")
    package, _ = _near(world).package("V5.3.2", max_evidence_bytes=100_000)
    # The caller and the called functions are sent, so only the header is new; the asked file comes first.
    assert _listed(assemble((package,)))[:2] == ["src/run.c", "src/run.h"]
    monkeypatch.setattr(call_context, "NEAR_BYTES", 1)
    package, _ = _near(world).package("V5.3.2", max_evidence_bytes=100_000)
    listed = _listed(assemble((package,)))
    assert listed[:4] == ["src/run.c", "src/run.h", "src/parts.cpp", "src/user.cpp"]
    assert "src/other.h" not in listed
    wired = _wire(package)
    alias = {path: name for name, path in wired["expansion_paths"].items()}
    assert {alias["src/run.h"], alias["src/user.cpp"]} <= set(wired["packages"][0]["expansion_identities"])


def test_a_header_of_the_same_name_elsewhere_is_listed_only_while_it_is_nearly_unique(world, monkeypatch):
    monkeypatch.setitem(NEAR, "include/run.h", "int run(const char *line);\n")
    package, _ = _near(world).package("V1.2.5")
    assert "include/run.h" in _listed(assemble((package,)))
    for folder in ("a", "b"):
        monkeypatch.setitem(NEAR, f"{folder}/run.h", "int run(const char *line);\n")
    package, _ = _near(world).package("V1.2.5")
    assert not [path for path in _listed(assemble((package,))) if path and path.endswith("run.h")]


def test_called_checks_and_callers_are_the_last_context_a_full_request_gives_up(world, monkeypatch):
    monkeypatch.setitem(NEAR, "src/run.c", NEAR["src/run.c"].replace("system(line)", "system(last)"))
    package, _ = _near(world).package("V1.2.5")
    view = assemble((package,))
    size = len(json.dumps(view))
    trimmed, _, after = trim(view, estimate=lambda value: len(json.dumps(value)), budget=size - 1_500, before=size)
    assert after < size
    assert [name for _, name in _linked_to({**package, **trimmed["packages"][0],
                                            "evidence_references": list(trimmed["evidence"].values())},
                                           "src/run.c")] == ["check_line"]


def test_optional_context_that_does_not_fit_makes_room_for_what_does(world):
    item = world(NEAR | {"src/run.c": NEAR["src/run.c"] + "bool check_line(const char *a) {\n  return a[0];\n}\n"
                         + "void trace(const char *a) {\n" + "  puts(a);\n" * 80 + "}\n"})
    package, _ = item.package("V1.2.5", callers=False)
    sizes = {record["source_subject"]["name"]: len(json.dumps(record)) for record in package["evidence_references"]}
    assert {"run", "check_line", "trace"} <= set(sizes)
    bounded, _ = item.package("V1.2.5", callers=False, max_evidence_bytes=sizes["run"] + sizes["check_line"] + 200)
    names = {record["source_subject"]["name"] for record in bounded["evidence_references"]}
    assert "check_line" in names and "trace" not in names


@pytest.mark.parametrize("prepare, expected, said", [
    (None, "holds no call facts", "holds no call facts"),
    (lambda graph: None, "has no function at the place of", "has no function at this place"),
    (lambda graph: graph.symbol("Loader::parse(const char *)", "src/loader.cpp", 1), "records no direct caller of",
     "no call to it from another function"),
], ids=["no-graph", "no-function", "no-caller"])
def test_an_unanswered_lookup_is_counted_and_said_in_the_question(world, prepare, expected, said):
    item = world({"src/loader.cpp": ASKED}, graph=prepare is not None)
    if prepare:
        prepare(item.graph)
    package, provider = item.package()
    context, plain = package["call_context"], item.package(callers=False)[0]
    question, = _questions(package).values()
    (unknown,), links = context["unknown"], context["links"]
    assert not links and unknown["primary_evidence_ids"] == question["evidence_ids"] and said in unknown["reason"]
    assert all(package[key] == plain[key] for key in ("evidence_references", "proof_obligations"))
    (reason, places), = provider.gaps().items()
    assert expected in reason and "1 asked function(s)" in reason
    assert places == {("api", "V16.5.1")}


def test_an_interrupted_lookup_is_a_gap(world, monkeypatch):
    item = world({"src/loader.cpp": ASKED})

    def stop(*_):
        raise sqlite3.OperationalError("interrupted")
    monkeypatch.setattr(call_context, "read_packed", stop)
    package, provider = item.package()
    reason, = provider.gaps()
    assert "did not finish" in reason and "did not finish" in package["call_context"]["unknown"][0]["reason"]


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
    # Two more fit as plain lines; the last one is counted.
    *parts, listed = package["call_context"]["context"]
    assert len(parts) == call_context.MAX_PARTS
    # Its call is listed all the same.
    assert (listed["kind"], listed["recorded"], listed["text"]) == ("call_sites", 6, "src/many.c:8 use2: go(); [possible]")
    reason, = provider.gaps()
    assert "1 caller(s) of 1 asked function(s) are over the bound of 3 functions" in reason


PASSED = {
    "src/loader.cpp": ASKED,
    "src/one.cpp": ("bool Outer::open(Loader &loader, const char *name) {\n  return loader.parse(name);\n}\n"
                    "void Outer::fixed(Loader &loader) {\n  if (!loader.parse(\"a.txt\"))\n    stop();\n}\n"),
    "src/two.cpp": ("void menu(Outer &outer) {\n  outer.open(loader, \"b.txt\");\n}\n"
                    "void typed(Outer &outer) {\n  std::string password = \"hunter2hunter2\"; outer.open(loader, input());\n}\n"),
}


def test_calls_are_listed_with_what_they_pass_and_followed_where_a_caller_only_hands_it_on(world, monkeypatch):
    monkeypatch.setattr(call_context, "MAX_FUNCTIONS", 0)
    monkeypatch.setattr(call_context, "MAX_PARTS", 0)
    item = world(PASSED)
    for name, path, first, last in (("parse", "src/loader.cpp", 1, 7), ("open", "src/one.cpp", 1, 3),
                                    ("fixed", "src/one.cpp", 4, 7), ("menu", "src/two.cpp", 1, 3),
                                    ("typed", "src/two.cpp", 4, 6)):
        item.merged.symbol(name, path, first, last)
    item.merged.call("open", "parse", "src/one.cpp", 2, dispatch="direct")
    item.merged.call("fixed", "parse", "src/one.cpp", 5)
    item.merged.call("menu", "open", "src/two.cpp", 2, dispatch="direct")
    item.merged.call("typed", "open", "src/two.cpp", 5, dispatch="direct")
    item.merged.call("typed", "parse", "src/two.cpp", 5, "name_only")
    context = item.package()[0]["call_context"]
    direct, further = context["context"]
    assert (direct["name"], direct["recorded"], direct["by_name_only"], "toward" in direct) == ("parse", 2, 1, False)
    assert direct["text"].split("\n") == [
        "src/one.cpp:2 open: return loader.parse(name);",
        "src/one.cpp:5 fixed: if (!loader.parse(\"a.txt\")) stop(); [possible]"]
    # `fixed` decides what is read, `open` does not.
    assert (further["name"], further["toward"], further["recorded"]) == ("open", ["parse"], 2)
    assert further["text"].startswith("src/two.cpp:2 menu: outer.open(loader, \"b.txt\");\n")
    assert "input()" in further["text"] and "hunter2" not in further["text"]
    assert "can hold a check" in context["context_rule"]


def test_the_list_leaves_out_what_a_linked_caller_shows_and_stays_within_its_bound(world, monkeypatch):
    item = world(PASSED)
    item.merged.symbol("parse", "src/loader.cpp", 1, 7)
    item.merged.symbol("fixed", "src/one.cpp", 4, 7)
    item.merged.call("fixed", "parse", "src/one.cpp", 5)
    assert _links(item.package()[0]) and "context" not in item.package()[0]["call_context"]
    monkeypatch.setattr(call_context, "MAX_FUNCTIONS", 0)
    monkeypatch.setattr(call_context, "MAX_PARTS", 0)
    monkeypatch.setattr(call_context, "SITE_BYTES", 20)
    entry, = item.package()[0]["call_context"]["context"]
    assert (entry["recorded"], entry["not_listed"], entry["text"]) == (1, 1, "[no call is listed]")


def test_a_known_call_without_readable_source_is_named_by_its_place(world, monkeypatch):
    monkeypatch.setattr(call_context, "MAX_FUNCTIONS", 0)
    monkeypatch.setattr(call_context, "MAX_PARTS", 0)
    item = world(PASSED)
    item.merged.symbol("parse", "src/loader.cpp", 1, 7)
    item.merged.symbol("fixed", "src/one.cpp", 4, 7)
    item.merged.call("fixed", "parse", "src/one.cpp", 5)
    for name, line in (("made", 4), ("made_too", 9)):
        item.merged.sha["generated/other.cpp"] = "0" * 64
        item.merged.symbol(name, "generated/other.cpp", line - 1, line + 1)
        item.merged.call(name, "parse", "generated/other.cpp", line, **({"dispatch": "direct"} if name == "made" else {}))
    entry, = item.package()[0]["call_context"]["context"]
    # What can be shown comes first.
    lines = ['src/one.cpp:5 fixed: if (!loader.parse("a.txt")) stop(); [possible]',
             "generated/other.cpp:4 made: [source not shown]",
             "generated/other.cpp:9 made_too: [possible] [source not shown]"]
    assert entry["text"].split("\n") == lines
    assert entry["recorded"] == 3 and "not_listed" not in entry
    monkeypatch.setattr(call_context, "MAX_SITES", 2)
    entry, = item.package()[0]["call_context"]["context"]
    assert entry["text"].split("\n") == lines[:2] and (entry["recorded"], entry["not_listed"]) == (3, 1)


def test_large_callers_and_a_caller_without_source_are_counted(world):
    body = f"  // {'x' * 90}\n" * 95
    item = world({"src/loader.cpp": ASKED, **{
        f"src/{name}.c": f"void {name}(void) {{\n{body}  go();\n}}\n" for name in ("one", "two")}})
    item.graph.symbol("Loader::parse(const char *)", "src/loader.cpp", 1)
    for path, line in (("src/one.c", 97), ("src/two.c", 97), ("generated/other.c", 4)):
        item.graph.call(None, "Loader::parse(const char *)", path, line)
    package, provider = item.package()
    assert set(_links(package)) == {"one"}
    part, listed = package["call_context"]["context"]
    assert listed["text"].split("\n")[-1] == "generated/other.c:4: [source not shown]"
    assert (part["name"], part["lines"], part["call_line"]) == ("two", [1, 98], 97)
    assert part["text"].startswith("void two(void) {") and "[lines 7-72 not shown]" in part["text"]
    assert part["text"].endswith("  go();\n}") and len(part["text"]) < 4_000
    assert any("1 caller(s) of 1 asked function(s) have no readable" in reason for reason in provider.gaps())


def test_recursion_and_declarations_are_not_callers(world):
    item = world({"src/loader.cpp": ASKED, "src/loader.hpp": "\nbool parse(const char *);\n"})
    item.graph.symbol("Loader::parse(const char *)", "src/loader.cpp", 1)
    item.graph.call(None, "Loader::parse(const char *)", "src/loader.cpp", 6)
    item.graph.call(None, "Loader::parse(const char *)", "src/loader.hpp", 2, ambiguous=1)
    package, provider = item.package()
    assert not package["call_context"]["links"]
    reason, = provider.gaps()
    assert "records no direct caller" in reason


def test_a_caller_in_another_component_goes_along_without_being_evidence(world, monkeypatch):
    item = world()
    _asked(item)
    item.graph.call("Shell::poll(Loader &)", "Loader::parse(const char *)", "src/app.cpp", 9)
    package, _ = item.package()
    assert _links(package)
    real = item.resolver._component
    monkeypatch.setattr(item.resolver, "_component", lambda entity, component: (
        "tools" if entity["location"]["path"] == "src/app.cpp" else real(entity, component)))
    package, _ = item.package()
    context = package["call_context"]
    asked = next(row for name, row in _questions(package).items() if name.endswith("parse"))
    assert not _links(package) and "cannot be cited" in context["context_rule"]
    assert not [entry for entry in context.get("unknown", ()) if set(entry["primary_evidence_ids"]) & set(
        asked["evidence_ids"])]
    part, = context["context"]
    assert part["primary_evidence_ids"] == asked["evidence_ids"] and part["relation"] == "caller"
    assert (part["path"], part["lines"], part["call_line"]) == ("src/app.cpp", [8, 10], 9)
    assert part["text"] == "void Shell::poll(Loader &loader) {\n  loader.parse(\"x\");\n}"
    # The model sees the same short name for the asked function as in the evidence table.
    wired = _wire(package)
    alias, = wired["packages"][0]["call_context"]["context"][0]["primary_evidence_ids"]
    assert alias in wired["evidence"] and alias not in asked["evidence_ids"]
    # A part of the request without that question loses the entry with it.
    rest = [row for row in package["proof_obligations"] if row is not asked]
    assert "context" not in _slice_package_obligations(package, rest).get("call_context", {})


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
        assert part["call_context"]["links"] == own
        assert {item["evidence_id"] for item in part["evidence_references"]} == {
            *question["evidence_ids"], *(link["evidence_id"] for link in own)}


def test_trimmed_callers_take_their_links_with_them_and_are_said_to_be_missing(world):
    _, package = _two_questions(world)
    size = len(json.dumps(assemble((package,))))
    view, _, _ = trim(assemble((package,)), estimate=lambda value: len(json.dumps(value)), budget=1, before=size)
    context = view["packages"][0]["call_context"]
    left_out, = (entry for entry in context["unknown"] if "did not fit" in entry["reason"])
    assert not context["links"] and set(left_out["primary_evidence_ids"]) == {
        link["primary_evidence_id"] for link in package["call_context"]["links"]}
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
    assert row["call_context"]["rule"] == call_context.RULE + call_context.POSSIBLE_CALLER and "call_context" not in plain
    for link in row["call_context"]["links"]:
        question = next(item for item in row["proof_obligations"] if link["primary_evidence_id"] in item["evidence_ids"])
        assert link["evidence_id"] in task["evidence"]
        assert (link["evidence_id"] in question["decisive_evidence_ids"]) == (link["match"] == "exact")
        assert (link["evidence_id"] in question["context_only_evidence_ids"]) == (link["match"] == "possible")
        assert question.get("primary_evidence_ids", question["decisive_evidence_ids"]) == question["evidence_ids"]


def test_the_request_says_which_question_has_unknown_callers(world):
    item = world({**SOURCES, "src/other.cpp": ASKED.replace("Loader", "Reader")})
    _asked(item)
    item.graph.call("Shell::poll(Loader &)", "Loader::parse(const char *)", "src/app.cpp", 9)
    package, _ = item.package()
    asked = {name.split("::")[0]: question for name, question in _questions(package).items()}
    row, = _wire(package)["packages"]
    context = row["call_context"]
    sent = {question["obligation_id"]: wired for question, wired in zip(package["proof_obligations"],
                                                                        row["proof_obligations"], strict=True)}
    (unknown,), (link,) = context["unknown"], context["links"]
    assert "no function at this place" in unknown["reason"]
    assert unknown["primary_evidence_ids"] == sent[asked["Reader"]["obligation_id"]]["evidence_ids"]
    assert [link["primary_evidence_id"]] == sent[asked["Loader"]["obligation_id"]]["evidence_ids"]
    for name, stays in (("Reader", "unknown"), ("Loader", "links")):
        part = _slice_package_obligations(package, [asked[name]])["call_context"]
        assert part[stays] == package["call_context"][stays] and bool(part["links"]) == (stays == "links")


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


TEXT = "the call was read from the source text, not confirmed by a compiler, and matched by "


def test_a_function_only_in_the_merged_graph_gets_its_callers_as_possible(world):
    item = world()
    item.merged.symbol("parse", "src/loader.cpp", 1, 7)
    item.merged.symbol("boot", "src/app.cpp", 2, 6)
    item.merged.symbol("poll", "src/app.cpp", 8, 10)
    item.merged.call("boot", "parse", "src/app.cpp", 3, "name_only")
    item.merged.call("poll", "parse", "src/app.cpp", 9)
    package, _ = item.package()
    links = {name.split("::")[-1]: link for name, link in _links(package).items()}
    assert {name: (link["match"], link["reason"], link["call_line"]) for name, link in links.items()} == {
        "poll": ("possible", TEXT + "name and the type of the object it is called on", 9),
        "boot": ("possible", TEXT + "name only", 3)}
    # The weakest match comes last, so the bound cuts it first.
    order = [link["evidence_id"] for link in package["call_context"]["links"]]
    assert order.index(links["poll"]["evidence_id"]) < order.index(links["boot"]["evidence_id"])


def test_an_indirect_call_with_many_targets_comes_after_a_named_call(world, monkeypatch):
    monkeypatch.setattr(call_context, "MAX_FUNCTIONS", 1)
    monkeypatch.setattr(call_context, "MAX_PARTS", 0)
    item = world()
    _asked(item)
    item.graph.call("(unnamed namespace)::boot(Loader &)", "Loader::parse(const char *)", "src/app.cpp", 3,
                    dispatch="function_pointer_resolved", candidates=90)
    item.merged.symbol("parse", "src/loader.cpp", 1, 7)
    item.merged.symbol("poll", "src/app.cpp", 8, 10)
    item.merged.call("poll", "parse", "src/app.cpp", 9, "qualified")
    package, provider = item.package()
    (_, link), = _links(package).items()
    assert link["reason"] == TEXT + "its qualified name" and link["call_line"] == 9
    assert any("over the bound" in reason for reason in provider.gaps())


def test_a_call_in_both_sources_is_sent_once_as_the_compiler_established_it(world):
    item = world()
    _asked(item)
    item.graph.call("Shell::poll(Loader &)", "Loader::parse(const char *)", "src/app.cpp", 9)
    item.merged.symbol("parse", "src/loader.cpp", 1, 7)
    item.merged.symbol("poll", "src/app.cpp", 8, 10)
    item.merged.call("poll", "parse", "src/app.cpp", 9, "name_only")
    link, = _links(item.package()[0]).values()
    assert link["match"] == "exact" and "reason" not in link


OVERLOADS = {
    "src/loader.cpp": "namespace {\nbool parse(const char *text) {\n  if (!text) {\n    log_error(\"no text\");\n"
                      "    return false;\n  }\n  return true;\n}\nbool parse(int code) {\n  if (!code) {\n"
                      "    log_error(\"no code\");\n    return false;\n  }\n  return true;\n}\n}\n",
    "src/app.cpp": "void one() {\n  parse(\"x\");\n}\nvoid two() {\n  parse(2);\n}\n"}


def test_overloads_in_an_unnamed_namespace_keep_their_own_callers(world):
    item = world(OVERLOADS)
    for key, first, last in (("text", 2, 8), ("code", 9, 15)):
        item.merged.symbol("(unnamed namespace)::parse", "src/loader.cpp", first, last, key=key)
    item.merged.symbol("one", "src/app.cpp", 1, 3)
    item.merged.symbol("two", "src/app.cpp", 4, 6)
    item.merged.call("one", "text", "src/app.cpp", 2, dispatch="direct")
    item.merged.call("two", "code", "src/app.cpp", 5, dispatch="direct")
    package, _ = item.package()
    records = {record["evidence_id"]: record for record in package["evidence_references"]}
    assert {(records[link["primary_evidence_id"]]["reference"]["locator"]["lines"][0],
             records[link["evidence_id"]]["source_subject"]["name"], link["match"])
            for link in package["call_context"]["links"]} >= {(2, "one", "exact"), (9, "two", "exact")}
    assert len({link["primary_evidence_id"] for link in package["call_context"]["links"]}) == 2


@pytest.mark.parametrize("dispatch, candidates, match", [
    ("template_instantiation", 1, "exact"), ("virtual_resolved", 1, "possible"), ("virtual_resolved", 3, "possible")])
def test_template_and_virtual_calls_of_the_merged_graph(world, dispatch, candidates, match):
    item = world()
    item.merged.symbol("parse<char>", "src/loader.cpp", 1, 7, key="parse")
    item.merged.symbol("poll", "src/app.cpp", 8, 10)
    item.merged.call("poll", "parse", "src/app.cpp", 9, dispatch=dispatch, candidates=candidates)
    link, = _links(item.package()[0]).values()
    assert link["match"] == match
    assert link.get("reason") == (
        None if match == "exact" else "an indirect call with 3 possible targets" if candidates == 3 else
        "an indirect call; one function is known that it can run, and there can be others")


def test_a_function_the_graph_does_not_name_is_matched_by_place_but_a_lambda_in_it_is_not(world):
    item = world()
    item.merged.symbol("<anonymous@3>", "src/loader.cpp", 3, 4, key="lambda")
    item.merged.symbol("poll", "src/app.cpp", 8, 10)
    item.merged.call("poll", "lambda", "src/app.cpp", 9, dispatch="direct")
    package, provider = item.package()
    assert not _links(package) and any("no function at the place" in reason for reason in provider.gaps())
    item.merged.symbol("<anonymous@1>", "src/loader.cpp", 1, 7, key="operator")
    item.merged.call("poll", "operator", "src/app.cpp", 9, dispatch="direct")
    link, = _links(item.package()[0]).values()
    assert link["match"] == "possible" and "matched only by its place" in link["reason"]


HANDLER = {
    "src/handler.cpp": ("void MoveBoxMsg::Execute(const PeerConnection& connection) const {\n"
                        "  Player* player = connection.GetPlayer();\n  if (!Ready(player, boxId))\n    return;\n"
                        "  MoveItems(boxId, player);\n  LogStats(boxId);\n}\n"),
    "src/box.cpp": ("bool CanOpenBox(Player* player, int box) {\n  return OwnerOf(box) == player;\n}\n"
                    "void MoveItems(int box, Player* player) {\n  player->Add(TakeAll(box));\n}\n"
                    "void LogStats(int box) {\n  stats[box]++;\n}\n"
                    "bool ValidateBox(int box) {\n  return box > 0;\n}\n"
                    "void Dispatch(PeerConnection& connection, Msg& msg) {\n  msg.Execute(connection);\n}\n"),
}


def test_an_access_question_carries_the_checks_and_changes_the_handler_calls(world):
    item = world(HANDLER)
    for name, path, first, last in (("MoveBoxMsg::Execute", "src/handler.cpp", 1, 7), ("CanOpenBox", "src/box.cpp", 1, 3),
                                    ("MoveItems", "src/box.cpp", 4, 6), ("LogStats", "src/box.cpp", 7, 9),
                                    ("ValidateBox", "src/box.cpp", 10, 12), ("Dispatch", "src/box.cpp", 13, 15)):
        item.merged.symbol(name, path, first, last)
    execute = "MoveBoxMsg::Execute"
    item.merged.call(execute, "CanOpenBox", "src/handler.cpp", 3, dispatch="direct")
    item.merged.call(execute, "MoveItems", "src/handler.cpp", 5, dispatch="direct")
    item.merged.call(execute, "LogStats", "src/handler.cpp", 6, dispatch="direct")
    item.merged.call(execute, "ValidateBox", "src/handler.cpp", 3, how="name_only")
    item.merged.call("Dispatch", execute, "src/box.cpp", 14)
    package, _ = item.package("V8.2.2")
    records = {row["evidence_id"]: row["source_subject"]["name"] for row in package["evidence_references"]}
    linked = {(link["relation"], records[link["evidence_id"]]) for link in package["call_context"]["links"]}
    # Not what only the name matches; that is said by name.
    assert linked == {("callee", "CanOpenBox"), ("callee", "MoveItems"), ("callee", "LogStats"), ("caller", "Dispatch")}
    assert [records[link["evidence_id"]] for link in package["call_context"]["links"]][:3] == [
        "CanOpenBox", "MoveItems", "LogStats"]
    assert "a check that is not shown can still exist" in package["call_context"]["rule"]
    question, = (row for row in package["proof_obligations"] if row["supported"])
    assert [records[identity] for identity in question["evidence_ids"]] == [execute]


TRADE = {
    "src/trade.cpp": ("void TradeMsg::Execute(const PeerConnection& connection) const {\n"
                      "  if (!Vet(connection, boxId))\n    return;\n  if (CheckTrade(connection, boxId))\n"
                      "    service->Trade(connection, boxId);\n  IsKnown(boxId);\n}\n"),
    "src/rules.cpp": ("bool Vet(const PeerConnection& c, int box) {\n  int a = c.id;\n  a += box;\n  a += 1;\n  return a > 3;\n}\n"
                      "bool CheckTrade(const PeerConnection& c, int box) {\n  int a = c.id;\n  a += box;\n  Count(a);\n"
                      "  return IsOwner(c, box);\n}\n"
                      "void Count(int a) {\n  total += a;\n}\n"
                      "bool IsOwner(const PeerConnection& c, int box) {\n  return owners[box] == c.id;\n}\n"),
    "src/service.cpp": ("void Service::Trade(const PeerConnection& c, int box) {\n  impl->Trade(c, box);\n}\n"
                        "void ServiceImpl::Trade(const PeerConnection& c, int box) {\n  int a = c.id;\n  a += box;\n  a += 1;\n"
                        "  boxes[box] = a;\n}\n"),
}


def _trade(world, how="receiver_type"):
    item = world(TRADE)
    for name, path, first, last in (
            ("TradeMsg::Execute", "src/trade.cpp", 1, 7), ("Vet", "src/rules.cpp", 1, 6), ("CheckTrade", "src/rules.cpp", 7, 12),
            ("Count", "src/rules.cpp", 13, 15), ("IsOwner", "src/rules.cpp", 16, 18), ("Service::Trade", "src/service.cpp", 1, 3),
            ("ServiceImpl::Trade", "src/service.cpp", 4, 9)):
        item.merged.symbol(name, path, first, last)
    for caller, callee, path, line in (
            ("TradeMsg::Execute", "Vet", "src/trade.cpp", 2), ("TradeMsg::Execute", "CheckTrade", "src/trade.cpp", 4),
            ("TradeMsg::Execute", "Service::Trade", "src/trade.cpp", 5), ("CheckTrade", "Count", "src/rules.cpp", 10),
            ("CheckTrade", "IsOwner", "src/rules.cpp", 11)):
        item.merged.call(caller, callee, path, line, dispatch="direct")
    item.merged.call("Service::Trade", "ServiceImpl::Trade", "src/service.cpp", 2, how)
    return item


def _called(package):
    records = {row["evidence_id"]: row["source_subject"]["name"] for row in package["evidence_references"]}
    return {records[link["evidence_id"]]: link for link in package.get("call_context", {}).get("links", ())
            if link["relation"] == "callee"}


def test_an_access_question_reaches_checks_and_changes_behind_the_functions_it_calls(world):
    package, provider = _trade(world).package("V8.2.2")
    called = _called(package)
    # ``Vet`` counts as a check because a condition rests on it. ``Count`` has nothing to do with a check.
    assert set(called) == {"Vet", "CheckTrade", "IsOwner", "Service::Trade", "ServiceImpl::Trade"}
    assert called["IsOwner"]["through"] == ["CheckTrade"] and called["IsOwner"]["match"] == "exact"
    assert called["ServiceImpl::Trade"]["through"] == ["Trade"] and "through" not in called["Vet"]
    # One step that is not established makes the end of the way only possible.
    assert called["ServiceImpl::Trade"]["match"] == "possible"
    assert "one or more calls further away" in package["call_context"]["rule"]
    unknown, = package["call_context"]["unknown"]
    assert "meant by `IsKnown`; each can be a macro" in unknown["reason"] and "CheckTrade" not in unknown["reason"]
    assert any(reason.startswith("callee context: 1 function(s) that by their name check") for reason in provider.gaps())


def test_checks_that_nothing_is_known_about_are_all_counted(world):
    names = [f"IsAllowed{at}" for at in range(call_context._MAX_UNFOUND + 3)]
    item = world({"src/open.cpp": "void OpenMsg::Execute(const PeerConnection& connection) const {\n" + "".join(
        f"  if (!{name}(connection))\n    return;\n" for name in names) + "  Open(boxId);\n}\n"})
    item.merged.symbol("OpenMsg::Execute", "src/open.cpp", 1, 2 * len(names) + 3)
    package, provider = item.package("V8.2.2")
    unknown, = package["call_context"]["unknown"]
    assert "`IsAllowed5` and 3 more; each can be" in unknown["reason"] and "IsAllowed6" not in unknown["reason"]
    assert any(reason.startswith(f"callee context: {len(names)} function(s) that by their name check") for reason in provider.gaps())


def test_what_a_handler_hands_its_data_to_comes_before_what_it_only_reads(world):
    readers = ("Color", "Depth", "Shade", "Width")
    item = world({
        "src/note.cpp": ("void NoteMsg::Execute(const PeerConnection& connection) const {\n" + "".join(f"  int v{name} = {name}();\n" for name in readers)
                         + "  Shelf::instance().Stack(noteId);\n  MoveItems(noteId, connection.player);\n}\n"),
        "src/shelf.cpp": "".join(f"int {name}() {{\n  return {at};\n}}\n" for at, name in enumerate(readers))
                         + "void Stack(int note) {\n  notes[note] = 1;\n}\n"})
    item.merged.symbol("NoteMsg::Execute", "src/note.cpp", 1, 8)
    for at, name in enumerate((*readers, "Stack")):
        item.merged.symbol(name, "src/shelf.cpp", 3 * at + 1, 3 * at + 3)
        item.merged.call("NoteMsg::Execute", name, "src/note.cpp", at + 2, dispatch="direct")
    called = list(_called(item.package("V8.2.2")[0]))
    assert called[0] == "Stack" and len(called) == call_context.NEAR_CALLEES


def test_only_access_questions_follow_calls_further(world):
    links = _trade(world).package("V16.2.1")[0].get("call_context", {}).get("links", ())
    assert not any("through" in link for link in links)


def test_called_functions_over_the_bound_are_a_counted_gap(world, monkeypatch):
    monkeypatch.setattr(call_context, "MAX_CALLEES", 1)
    monkeypatch.setattr(call_context, "MAX_PARTS", 0)
    item = world(HANDLER)
    item.merged.symbol("MoveBoxMsg::Execute", "src/handler.cpp", 1, 7)
    item.merged.symbol("CanOpenBox", "src/box.cpp", 1, 3)
    item.merged.symbol("MoveItems", "src/box.cpp", 4, 6)
    item.merged.call("MoveBoxMsg::Execute", "MoveItems", "src/handler.cpp", 5, dispatch="direct")
    item.merged.call("MoveBoxMsg::Execute", "CanOpenBox", "src/handler.cpp", 3, dispatch="direct")
    package, provider = item.package("V8.2.2")
    records = {row["evidence_id"]: row["source_subject"]["name"] for row in package["evidence_references"]}
    assert [records[link["evidence_id"]] for link in package["call_context"]["links"]] == ["CanOpenBox"]
    assert any(reason.startswith("callee context: 1 checking or changing function(s)") and "over the bound" in reason
               for reason in provider.gaps())


def test_a_handler_that_calls_no_check_shows_what_it_hands_its_work_to(world):
    item = world(HANDLER)
    item.merged.symbol("MoveBoxMsg::Execute", "src/handler.cpp", 1, 7)
    item.merged.symbol("LogStats", "src/box.cpp", 7, 9)
    item.merged.call("MoveBoxMsg::Execute", "LogStats", "src/handler.cpp", 6, dispatch="direct")
    package, provider = item.package("V8.2.2")
    records = {row["evidence_id"]: row["source_subject"]["name"] for row in package["evidence_references"]}
    assert [records[link["evidence_id"]] for link in package["call_context"]["links"]] == ["LogStats"]
    # It is still said and counted that no check was found among them.
    assert "no call from this function to a checking" in package["call_context"]["unknown"][0]["reason"]
    assert any("checking or changing" in reason for reason in provider.gaps())
