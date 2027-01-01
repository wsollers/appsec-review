"""``query_input_routes``: what reviewers are told about outside input, and what they are never told."""
from __future__ import annotations

import json
import os

import pytest

from appsec_review.jobs.job_input_route_index import job as producer
from appsec_review.reachability import Edge, Function, Gap, Root, Unresolved
from appsec_review.reachability import input_routes
from appsec_review.reachability.declared import PROBLEMS
from appsec_review.reachability.input_routes import build as build_index
from appsec_review.retrieval import RetrievalCore, input_routes as module
from appsec_review.retrieval._query_work import CursorError, RequestError
from appsec_review.retrieval.by_name import lookup
from appsec_review.retrieval.workers import open_worker_core
from appsec_review.runtime.artifacts import INSTANCE_STATUS_SCHEMA
from appsec_review.storage import file_sha256
from tests.reachability.test_reachability_core import MAIN, build
from tests.test_retrieval_core import RUN_ID, _fixture


def function(name, first, path="src/auth.c"):
    return Function(name, name, path, first, first + 8, True, False)


FUNCTIONS = [function("receive", 10, "src/net/socket.c"), function("parse", 30, "src/net/socket.c"), function("authenticate", 1),
             function("check", 20), function("alone", 40), function("AGENTS", 1, "AGENTS.md"), function("main", 50)]
RECEIVE = Root("receive", "untrusted_input", source="network", detail="recv, argument 1", path="src/net/socket.c", line=12)
ARGUMENTS = Root("main", "untrusted_input", source="command_line", detail="argv", path="src/auth.c", line=51)
CARRIED = Root("parse", "untrusted_input", "data_flow", "network", "parameter 0")
EDGES = [Edge("receive", "parse", "direct_call", "src/net/socket.c", 14), Edge("parse", "authenticate", "direct_call", "src/net/socket.c", 33),
         Edge("authenticate", "check", "pointer_call", "src/auth.c", 2), Edge("receive", "AGENTS", "direct_call", "src/net/socket.c", 15),
         Edge("AGENTS", "check", "direct_call", "AGENTS.md", 2)]


@pytest.fixture(autouse=True)
def _forget():
    yield
    for item in module._OPEN.values():
        for routes in item.builds:
            routes.close()
    module._OPEN.clear()


def publish(run_root, stores, *, gaps=(), enabled=True):
    """What the job leaves behind for these stores."""
    attempt = run_root / "jobs" / producer.JOB_ID / "default/attempt_0001"
    rows = []
    for name in ("input_route_indexes", "input_route_summary"):
        (attempt / "out" / name).mkdir(parents=True)
    for store in stores:
        index = attempt / "out/input_route_indexes" / f"{store.stem}.routes"
        meta = build_index(store, index)
        rows.append({"build": meta["build"], "scope_id": store.stem, "database_identity": "a" * 64,
                     "index": {"file": index.name, "sha256": file_sha256(index), "size_bytes": index.stat().st_size},
                     "store": {"path": os.path.relpath(store, run_root), "sha256": file_sha256(store), "program_sha256": meta["program_sha256"]},
                     "entries": meta["entries"], "complete": meta["complete"], "input_facts_missing": meta["input_facts_missing"]})
    (attempt / "out/input_route_summary" / producer.SUMMARY_FILENAME).write_text(json.dumps(
        {"schema": producer.SCHEMA, "enabled": enabled, "builds": rows, "gaps": list(gaps), "warnings": []}))
    (attempt / "status.json").write_text(json.dumps({"schema": INSTANCE_STATUS_SCHEMA, "terminal_status": "SUCCEEDED"}))
    (attempt.parent / "current").symlink_to(attempt.name)


@pytest.fixture
def make(tmp_path):
    runs, ids = _fixture(tmp_path)
    run_root = runs / RUN_ID

    def core(edges=EDGES, builds=("server",), **options):
        stores = [build(run_root / f"{name}.sqlite", edges, (RECEIVE, ARGUMENTS, CARRIED), functions=FUNCTIONS, name=name, **options)
                  for name in builds]
        publish(run_root, stores)
        return RetrievalCore(runs, RUN_ID)
    core.runs, core.run_root, core.ids = runs, run_root, ids
    return core


def ask(core, **request):
    return lookup(core, module.TOOL)(**request)


def names(answer):
    return [row["name"] for row in answer["results"]]


def told(answer):
    return " | ".join(answer["coverage_gaps"])


def test_entry_places_are_listed_and_those_left_out_are_counted(make):
    core = make()
    answer = ask(core, mode="entries")
    assert [(row["name"], row["input"]["kind"], row["location"]["start_line"], row["builds"]) for row in answer["results"]] == [
        ("receive", "network", 12, ["server"]), ("main", "command_line", 51, ["server"])]
    assert "1 function(s) that get data passed on" in told(answer)
    assert names(ask(core, mode="entries", include_passed_on=True)) == ["receive", "main", "parse"]
    assert names(ask(core, mode="entries", input_kind="command_line")) == ["main"]
    assert names(ask(core, mode="entries", folder="src/net")) == ["receive"]
    assert names(ask(core, mode="entries", path="src/auth.c")) == ["main"]
    nothing = ask(core, mode="entries", folder="src/ne")
    assert nothing["results"] == [] and "Others can exist" in told(nothing)


def test_a_route_begins_where_the_input_comes_in_and_says_how_sure_each_step_is(make):
    core = make()
    row, *others = ask(core, mode="routes", path="src/auth.c", line=3)["results"]
    assert row["name"] == "authenticate" and row["certainty"] == "exact" and row["distance"] == 2
    assert row["input"] == {"kind": "network", "arrives": "read", "detail": "recv, argument 1", "path": "src/net/socket.c", "line": 12}
    assert row["steps"] == [
        {"function": "receive", "path": "src/net/socket.c", "line": 10},
        {"function": "parse", "path": "src/net/socket.c", "line": 30, "called_at": "src/net/socket.c:14", "how": "direct", "certainty": "exact"},
        {"function": "authenticate", "path": "src/auth.c", "line": 1, "called_at": "src/net/socket.c:33", "how": "direct",
         "certainty": "exact"}]
    # The source file's identity makes the row citable like other source evidence.
    assert row["identity"] == make.ids["file"] and row["index"] == "source"
    assert all("not that a given value comes from outside" in item["note"] for item in (row, *others))


def test_a_function_without_a_known_route_is_never_a_row(make):
    core = make()
    answer = ask(core, mode="routes", function_name="alone")
    assert answer["results"] == []
    assert "no route of outside input is known for alone. That does not show that outside input can't get there. src/auth.c:40" in told(answer)
    unknown = ask(core, mode="routes", function_name="nobody")
    assert unknown["results"] == [] and "no function named nobody" in told(unknown)
    elsewhere = ask(core, mode="routes", path="web/index.js", line=3)
    assert elsewhere["results"] == [] and "other languages are not covered" in told(elsewhere)


def test_a_file_gives_the_best_route_of_each_function_the_nearest_first(make):
    answer = ask(make(), mode="routes", path="src/auth.c")
    assert names(answer) == ["main", "authenticate", "check"]
    assert "no route of outside input is known for alone" in told(answer)


def test_steps_in_hidden_files_are_counted_but_not_shown(make):
    core = make()
    answer = ask(core, mode="routes", function_name="check")
    assert [(row["certainty"], [step["function"] for step in row["steps"]]) for row in answer["results"]] == [
        ("possible", ["receive", "check"]), ("possible", ["receive", "parse", "authenticate", "check"])]
    assert "1 step(s) are left out" in answer["results"][0]["note"] and "called_at" not in answer["results"][0]["steps"][1]
    reached = ask(core, mode="reaches", function_name="receive")
    assert "AGENTS" not in json.dumps([answer["results"], reached["results"], reached["coverage_gaps"]])
    assert "1 place(s) are left out" in told(reached)


def test_what_an_entry_place_reaches(make):
    core = make(unresolved=[Unresolved("parse", "?", "src/net/socket.c", 35, "pointer")])
    answer = ask(core, mode="reaches", path="src/net/socket.c", line=12)
    assert [(row["distance"], row["name"], row["certainty"], row["through"].get("function")) for row in answer["results"]] == [
        (1, "parse", "exact", "receive"), (2, "authenticate", "exact", "parse"), (2, "check", "possible", None)]
    assert "1 call(s) on the way have no known target" in told(answer)
    assert names(ask(core, mode="reaches", path="src/net/socket.c", folder="src/net")) == ["parse"]
    other = ask(core, mode="reaches", function_name="authenticate")
    assert names(other) == ["check"] and "not a known entry place" in told(other)
    nowhere = ask(core, mode="reaches", function_name="check")
    assert nowhere["results"] == [] and "no function is known to be reached" in told(nowhere)


@pytest.mark.parametrize("request_", [{"mode": "routes", "function_name": "check"}, {"mode": "reaches", "function_name": "receive"},
                                      {"mode": "entries", "include_passed_on": True}, {"mode": "routes", "path": "src/auth.c"}],
                         ids=["routes", "reaches", "entries", "file"])
def test_pages_together_are_the_whole_list(make, request_):
    core = make(builds=("client", "server"))
    whole = ask(core, **request_)
    assert whole["pagination"]["next_cursor"] is None and all(row["builds"] == ["client", "server"] for row in whole["results"])
    rows, cursor = [], None
    while True:
        page = ask(core, **request_, limit=1, cursor=cursor)
        rows += page["results"]
        if (cursor := page["pagination"]["next_cursor"]) is None:
            break
    assert rows == whole["results"] and len(rows) > 1
    with pytest.raises(CursorError):
        ask(core, mode="entries", input_kind="file", limit=1,
                                cursor=ask(core, **request_, limit=1)["pagination"]["next_cursor"])


def test_without_the_index_the_answer_names_the_gap(make):
    core = RetrievalCore(make.runs, RUN_ID)
    for request in ({"mode": "entries"}, {"mode": "routes", "function_name": "check"}):
        answer = ask(core, **request)
        assert answer["results"] == [] and "nothing follows from that about any code: job_input_route_index has not finished" in told(answer)
    publish(make.run_root, [], gaps=["reachability: no program store for the C++ database"])
    assert "no program store for the C++ database" in told(ask(core, mode="entries"))


def test_a_store_that_changed_is_not_read(make):
    core = make()
    assert names(ask(core, mode="entries"))
    with (make.run_root / "server.sqlite").open("ab") as stream:
        stream.write(b"x")
    answer = ask(core, mode="entries")
    assert answer["results"] == [] and "is not the file that was recorded" in told(answer)


def test_a_build_that_failed_to_open_once_is_tried_again(make, monkeypatch):
    core, real, opened_files = make(builds=("client", "server")), module.Routes, []

    def routes(index, store):
        opened_files.append(store.stem)
        if opened_files == ["client", "server"]:
            raise OSError(5, "Input/output error")
        return real(index, store)
    monkeypatch.setattr(module, "Routes", routes)
    monkeypatch.setattr(module, "settled_state", lambda path: (path.stat().st_size,))     # the files of the test are too new
    first = ask(core, mode="entries")
    assert {tuple(row["builds"]) for row in first["results"]} == {("client",)} and "build server: OSError" in told(first)
    second = ask(core, mode="entries")
    assert {tuple(row["builds"]) for row in second["results"]} == {("client", "server")} and "unavailable" not in told(second)
    ask(core, mode="entries")
    # The one that was open stays open, and with all of them open nothing is opened again.
    assert opened_files == ["client", "server", "server"]


def test_a_file_that_is_not_the_recorded_one_is_hashed_again_only_when_it_changes(make, monkeypatch):
    core, hashed = make(builds=("client", "server")), []
    store = make.run_root / "server.sqlite"
    good = store.read_bytes()
    store.write_bytes(good + b"x")

    def sha256(path):
        hashed.append(path.name)
        return file_sha256(path)
    monkeypatch.setattr(module, "file_sha256", sha256)
    monkeypatch.setattr(module, "settled_state", lambda path: (path.stat().st_size,))     # the files of the test are too new
    for _again in range(3):
        answer = ask(core, mode="entries")
        assert {tuple(row["builds"]) for row in answer["results"]} == {("client",)}
        assert "server.sqlite is not the file that was recorded" in told(answer)
    assert hashed.count("server.sqlite") == hashed.count("client.sqlite") == 1
    store.write_bytes(good)
    assert {tuple(row["builds"]) for row in ask(core, mode="entries")["results"]} == {("client", "server")}
    assert hashed.count("server.sqlite") == 2 and hashed.count("client.sqlite") == 1


def test_callers_that_were_not_looked_at_are_a_named_gap(make, monkeypatch):
    core = make()
    assert "were looked at" not in told(ask(core, mode="routes", function_name="check"))
    for name in (module, input_routes):
        monkeypatch.setattr(name, "OTHER_WAYS", 1)
    assert "only 1 of the 2 recorded calls to this function were looked at" in told(ask(core, mode="routes", function_name="check"))


def test_a_build_that_was_read_incompletely_is_named(make):
    assert "build server was not read completely" in told(ask(make(complete=False), mode="entries"))


def test_a_declared_entry_point_without_a_function_does_not_make_the_build_incompletely_read(make):
    def gap(name, reason="no_such_function"):
        return Gap("input_facts_missing", name=name, detail=f"declared by the operator: {PROBLEMS[reason]}")
    text = told(ask(make(gaps=[gap("Old::take"), gap("Old::give"), gap("parse", "overload_not_known")]), mode="entries"))
    assert "2 entry point(s) that the operator declared match no function of it" in text and "Old::give, Old::take" in text
    assert "1 entry point(s) that the operator declared can't be told apart" in text and "was not read completely" not in text


def test_a_query_that_is_missing_still_counts_as_read_incompletely(make):
    gaps = [Gap("input_facts_missing", name="Old::take", detail=f"declared by the operator: {PROBLEMS['no_such_function']}"),
            Gap("input_facts_missing", detail="input_parameters: missing")]
    assert "build server was not read completely" in told(ask(make(gaps=gaps), mode="entries"))


def test_a_lookup_worker_gives_the_same_answer_or_a_named_gap(make):
    here = ask(make(), mode="routes", function_name="check")
    with open_worker_core(make.run_root) as core:
        there = ask(core, mode="routes", function_name="check")
        assert there["results"] == here["results"] != [] and there["coverage_gaps"] == here["coverage_gaps"]
    with open_worker_core(make.run_root, stopping=lambda: True, workers_allowed=lambda _live, _waiting: 0) as core:
        unanswered = ask(core, mode="entries")
    assert (unanswered["status"], unanswered["results"]) == ("timeout", []) and "lookup unanswered" in told(unanswered)


def test_a_lookup_that_runs_out_of_time_says_so(make, monkeypatch):
    core = make()
    monkeypatch.setattr(module, "LIMIT_S", 0.0)
    monkeypatch.setattr(module, "_entries", lambda _builds, _request, _wanted, check: (setattr(core, "clock", lambda: 1e9), check()))
    answer = ask(core, mode="entries")
    assert (answer["status"], answer["results"]) == ("timeout", []) and "time budget" in told(answer)


@pytest.mark.parametrize("request_, reason", [
    ({"mode": "routes"}, "needs function_name or a file"), ({"mode": "reaches"}, "needs function_name or a file"),
    ({"mode": "entries", "line": 3}, "line needs the path"), ({"mode": "routes", "function_name": "a", "input_kind": "file"}, "only be used"),
    ({"mode": "all"}, "mode must be one of"), ({"mode": "entries", "limit": 101}, "limit")])
def test_a_request_that_makes_no_sense_is_refused(make, request_, reason):
    with pytest.raises(RequestError, match=reason):
        ask(RetrievalCore(make.runs, RUN_ID), **request_)


def test_the_meaning_of_a_missing_route_survives_long_names():
    """A review cell shows the first 200 characters of a gap."""
    from appsec_review.retrieval import input_routes as lookup

    request = lookup._Request("routes", None, "src/" + "deep/" * 60 + "file.cpp", 12, None, None, False)
    assert len(request.place) <= lookup._BRIEF and request.place.endswith("file.cpp:12")
    long = lookup._brief("space::" * 60 + "function")
    text = f"no route of outside input is known for {long}. {lookup.NO_ROUTE}"
    assert len(text) <= 200
