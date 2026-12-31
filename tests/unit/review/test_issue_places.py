"""An issue is judged at the finder's places and at the functions that its rating and its evidence cite."""
from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from appsec_review.config import VettingSettings
from appsec_review.jobs.review_scope_view import _function
from appsec_review.machine_faults import MachineFault
from appsec_review.reachability.published import PublishedStores
from appsec_review.reachability.store import Gap
from appsec_review.review.cited_code import Cited, CitedCode
from appsec_review.review.issue_gate import (
    BEST, EVIDENCE, FINDER, FINDER_REACHED, KNOWN_EXPLOITED, NO_FUNCTION_CITED, NO_LINE_CITED, RANGE_TOO_LONG, RATING, ScoredIssue,
    reach_totals,
)
from appsec_review.review.issue_stream import IssueRecord, Rating, merge_records, read_records
from appsec_review.review.line_owners import LAMBDA, ParsedFile
from appsec_review.review.reach_judgment_estimate import FolderSources
from appsec_review.review.reach_judgment_sources import AcceptedFunctionSources
from appsec_review.review.red_discovery import source_lines
from tests.issue_stream_support import gate_record
from tests.unit.review.test_issue_gate import HIGH, Judge, Step, gate
from tests.unit.review.test_reach_judgments import Core, build, node
from tests.unit.review.test_reach_outside_code import SCRIPT_READ, Model, source_folder

RULED_OUT = ("not_reachable", "set_aside_by_model", "no_route_found", "missing_fact", "file_not_built", "file_not_parsed")


class PlaceJudge(Judge):
    """Takes the state from the file name, as ``Judge``, or from a file ``<state>-<anything>.c``.

    Without a model, a place that a model would rule out stays unknown.
    """

    STATES = (*Judge.STATES, *(state for state in RULED_OUT if state not in Judge.STATES))

    def __init__(self) -> None:
        super().__init__()
        self.passes: list[tuple[bool, list[str]]] = []

    def __call__(self, stores, items, output, *, free: bool = False) -> dict:
        self.passes.append((free, [f"{item.get('path')}:{item.get('line')}" for item in items]))
        states = [Path(item.get("path", "")).stem.partition("-")[0] for item in items]
        return super().__call__(stores, [
            {**item, "path": "unknown.c" if free and state == "set_aside_by_model" else f"{state}.c"}
            for item, state in zip(items, states, strict=True)], output)


def cited_code(path: str, first: int, last: int | None = None) -> Cited:
    """Ten lines for each function, and none from line 90 on."""
    starts = sorted({first, *(line for line in range(first, (last or first) + 1) if line % 10 == 1)})
    parts = tuple(CitedCode(line, (begin, begin + 9), f"f{begin}") if line < 90 else CitedCode(line, ())
                  for line in starts for begin in [(line - 1) // 10 * 10 + 1])
    return Cited(parts) if len(parts) < 4 else Cited(parts[:1], whole=False)


def cited(*lines: str, **changes) -> Rating:
    return replace(HIGH, lines=lines, **changes)


def found(name: str, *places: tuple[str, int], rating: Rating = HIGH, **options) -> ScoredIssue:
    return ScoredIssue(name, ("CWE-787",), f"{name} writes too far",
                       tuple({"path": path, "start_line": line} for path, line in places), rating, **options)


def settle(tmp_path: Path, judge, *issues: ScoredIssue, lane: str = "hunt", at=cited_code, **options) -> dict[str, IssueRecord]:
    return gate(tmp_path, judge, cited_code=at, **options).settle(lane, "p", list(issues))


def places(record: IssueRecord) -> list[tuple]:
    return [(f"{row['path']}:{row['line']}", row["function"], tuple(row["from"]), row["state"]) for row in record.places]


@pytest.mark.parametrize("lane", ["hunt", "lead", "club"])
def test_an_issue_at_the_wrong_function_goes_on_if_input_reaches_the_cited_one(tmp_path, lane) -> None:
    judge = PlaceJudge()
    record = settle(tmp_path, judge, found("a", ("set_aside_by_model.c", 5), rating=cited("reachable.c:33", "reachable.c:36")),
                    lane=lane)["a"]
    assert (record.outcome, record.reachability.state) == ("passed", "reachable")
    assert places(record) == [("set_aside_by_model.c:5", "f1", (FINDER,), "set_aside_by_model"),
                              ("reachable.c:33", "f31", (RATING,), "reachable")]          # the function once
    assert judge.passes == [(False, ["set_aside_by_model.c:5"]), (False, ["reachable.c:33"])]
    assert [row["path"] for row in record.locations] == ["set_aside_by_model.c"]          # the finder's stay as they were


def test_an_issue_without_a_place_is_judged_where_its_rating_points(tmp_path) -> None:
    records = settle(tmp_path, PlaceJudge(), found("a", rating=cited("reachable.c:33")), found("b", rating=cited("not_reachable.c:33")))
    assert [(record.outcome, record.reachability.state) for record in records.values()] == [
        ("passed", "reachable"), ("passed", "unknown")]
    assert places(records["a"])[0] == ("None:None", "", (FINDER,), "unknown")


@pytest.mark.parametrize("state", RULED_OUT)
def test_only_an_issue_that_is_ruled_out_at_every_place_is_held(tmp_path, state) -> None:
    held = f"{state}.c"
    records = settle(
        tmp_path, PlaceJudge(),
        found("all", (held, 5), rating=cited(f"{state}-1.c:15", f"{state}-2.c:25")),
        found("open", (held, 5), rating=cited(f"{state}-1.c:15", "unknown.c:25")),
        found("reached", (held, 5), rating=cited("unknown.c:25", "reachable.c:25")))
    assert {name: record.reachability.state for name, record in records.items()} == {
        "all": state, "open": "unknown", "reached": "reachable"}
    assert records["all"].outcome != "passed" and {records["open"].outcome, records["reached"].outcome} == {"passed"}
    assert [row["state"] for row in records["all"].places] == [state] * 3


def test_a_no_counts_only_for_the_function_it_was_given_for(tmp_path) -> None:
    judge = PlaceJudge()
    records = settle(tmp_path, judge, found("a", ("set_aside_by_model.c", 5), rating=cited("set_aside_by_model.c:15", "unknown.c:25")),
                     found("b", ("set_aside_by_model.c", 5)))
    assert judge.passes == [(False, ["set_aside_by_model.c:5"] * 2), (False, ["set_aside_by_model.c:15", "unknown.c:25"])]
    assert {name: record.outcome for name, record in records.items()} == {"a": "passed", "b": "set_aside_by_model"}


@pytest.mark.parametrize("line", ["not_reachable.c:95", "deploy.yml:95"])
def test_a_cited_line_in_no_function_is_unknown_and_not_asked_about(tmp_path, line) -> None:
    judge = PlaceJudge()
    record = settle(tmp_path, judge, found("a", ("not_reachable.c", 5), rating=cited(line, "set_aside_by_model.c:5")))["a"]
    assert (record.outcome, record.reachability.state, record.reachability.reasons) == ("passed", "unknown", (NO_FUNCTION_CITED,))
    # It goes on either way, so no model is paid for the other place.
    assert judge.passes == [(False, ["not_reachable.c:5"]), (True, ["set_aside_by_model.c:5"])]


def test_the_exact_lines_of_the_evidence_count_as_well(tmp_path) -> None:
    lines = ({"path": "reachable.c", "start_line": 15, "end_line": 16}, {"path": "not_reachable.c", "start_line": 6})
    record = settle(tmp_path, PlaceJudge(), found("a", ("not_reachable.c", 5), evidence=lines))["a"]
    assert places(record) == [("not_reachable.c:5", "f1", (FINDER, EVIDENCE), "not_reachable"),
                              ("reachable.c:15", "f11", (EVIDENCE,), "reachable")]
    assert (record.outcome, record.places_note) == ("passed", NO_LINE_CITED)


def test_only_exact_source_lines_that_support_a_claim_are_its_evidence() -> None:
    def ref(name: str, relation: str, **locator) -> dict:
        return {"local_id": name, "entity_id": f"asr:symbol:{name}", "predicate": "affected_construct", "relation": relation,
                "shard_id": None, "shard_sha256": None, "locator": locator}

    lines = {"kind": "source_line", "path": "a.c", "start_line": 4, "end_line": 6}
    result = {"evidence_refs": [ref("one", "supports", **lines), ref("two", "contradicts", **{**lines, "path": "b.c"}),
                                ref("three", "supports", kind="entity"), ref("not_cited", "supports", **{**lines, "path": "c.c"})]}
    proposal = {"evidence_ids": ["one", "two", "three"], "counterevidence_ids": [], "taint_path_ids": []}
    assert source_lines(result, proposal) == [("a.c", 4, 6)]


def test_the_finders_places_are_asked_about_with_the_same_items_as_without_ratings(tmp_path) -> None:
    issues = [found("a", ("unknown.c", 5), ("reachable.c", 15), rating=cited("unknown.c:7", "elsewhere.c:33")),
              found("b", ("unknown-2.c", 5), rating=cited("elsewhere.c:33")), found("c", ("set_aside_by_model.c", 5))]
    asked = []
    for name, at in (("before", None), ("after", cited_code)):
        first = []

        def ask(stores, items, output, *, first=first, judge=PlaceJudge(), **options):
            first.append([dict(item) for item in items])
            return judge(stores, items, output, **options)

        settle(tmp_path / name, ask, *issues, at=at)
        asked.append(first)
    before, after = asked
    assert before == after[:1] and len(before[0]) == 4 and len(after) > 1


def test_an_issue_that_input_reaches_at_the_finders_place_is_asked_about_nowhere_else(tmp_path) -> None:
    judge = PlaceJudge()
    records = settle(tmp_path, judge, found("a", ("reachable.c", 5), rating=cited("unknown.c:15")), found("b", ("unknown.c", 5)))
    assert len(judge.passes) == 1
    assert {name: (len(record.places), record.places_note) for name, record in records.items()} == {
        "a": (1, FINDER_REACHED), "b": (1, NO_LINE_CITED)}


def test_a_route_to_the_cited_function_is_seen_without_paying_a_model(tmp_path) -> None:
    judge = PlaceJudge()
    records = settle(tmp_path, judge, found("a", ("unknown.c", 5), rating=cited("reachable.c:15")),
                     found("b", ("unknown.c", 5), rating=cited("set_aside_by_model.c:15")))
    assert {name: record.reachability.state for name, record in records.items()} == {"a": "reachable", "b": "unknown"}
    assert judge.passes[1:] == [(True, ["reachable.c:15", "set_aside_by_model.c:15"])]


def test_what_was_learned_without_a_model_is_no_answer_to_a_question(tmp_path) -> None:
    judge = PlaceJudge()
    shared = gate(tmp_path, judge, cited_code=cited_code)
    lines = cited("set_aside_by_model.c:15")
    first = shared.settle("hunt", "p", [found("a", ("unknown.c", 5), rating=lines)])["a"]
    second = shared.settle("hunt", "q", [replace(found("a", ("not_reachable.c", 5), rating=lines), issue_id="b")])["b"]
    assert (first.outcome, second.outcome) == ("passed", "set_aside_by_model")
    assert [free for free, _asked in judge.passes] == [False, True, False, False]


def test_a_secret_and_a_run_without_programs_record_no_place(tmp_path) -> None:
    judge = PlaceJudge()
    lines = cited("not_reachable.c:15")
    secret = replace(found("secret", ("not_reachable.c", 5), rating=lines), weaknesses=("CWE-798",))
    assert settle(tmp_path / "a", judge, secret)["secret"].outcome == "passed"
    record = settle(tmp_path / "b", judge, found("a", ("not_reachable.c", 5), rating=lines),
                    vetting=VettingSettings(reachable_only=False))["a"]
    assert (record.outcome, record.places, judge.passes) == ("passed", (), [])


def test_a_library_that_is_known_to_be_exploited_waits_for_no_build_of_any_place(tmp_path) -> None:
    record = settle(tmp_path, PlaceJudge(), found(
        "a", ("file_not_built.c", 5), rating=cited("file_not_built-2.c:15"), known_exploited=True))["a"]
    assert (record.outcome, record.reachability.state) == ("passed", "unknown")


def test_a_further_place_never_holds_an_issue_that_goes_on(tmp_path) -> None:
    """Every pair of what can be found at the finder's place and at the cited one, for each kind of issue."""
    kinds = {"ordinary": {}, "exploited": {"known_exploited": True}, "secret": {"weaknesses": ("CWE-798",)},
             "unscored": {"rating": Rating()}}
    issues = []
    for kind, changes in kinds.items():
        for finder in BEST:
            alone = replace(found(f"{kind} {finder}", (f"{finder}.c", 5)), **changes)
            issues += [alone, *(replace(alone, issue_id=f"{alone.issue_id} {cited_one}", rating=replace(
                alone.rating, lines=(f"{cited_one}-2.c:15",))) for cited_one in BEST)]
    records = settle(tmp_path, PlaceJudge(), *issues)
    for one in issues:
        kind, finder, *further = one.issue_id.split()
        if further:
            without, with_it = records[f"{kind} {finder}"], records[one.issue_id]
            assert with_it.goes_on or not without.goes_on, one.issue_id
            if kind in ("ordinary", "exploited"):
                assert with_it.goes_on == (without.goes_on or records[f"{kind} {further[0]}"].goes_on), one.issue_id
    assert {kind: [finder for finder in BEST if records[f"{kind} {finder}"].goes_on] for kind in kinds} == {
        "ordinary": ["reachable", "model_judged", "unknown"],
        "exploited": ["reachable", "model_judged", "unknown", "file_not_built"], "secret": list(BEST), "unscored": []}


@pytest.mark.parametrize("last", [16, 25])
def test_a_range_of_the_evidence_counts_in_every_function_that_it_touches(tmp_path, last) -> None:
    judge = PlaceJudge()
    record = settle(tmp_path, judge, found("a", ("not_reachable.c", 5), evidence=(
        {"path": "not_reachable.c", "start_line": 8, "end_line": last},)))["a"]
    assert [row[:3] for row in places(record)] == [
        ("not_reachable.c:5", "f1", (FINDER, EVIDENCE)), ("not_reachable.c:11", "f11", (EVIDENCE,)),
        ("not_reachable.c:21", "f21", (EVIDENCE,))][:last // 10 + 1]
    assert record.outcome == "not_reachable"


@pytest.mark.parametrize("lane", ["hunt", "lead", "club"])
def test_a_range_over_too_many_functions_is_unknown_and_named(tmp_path, lane) -> None:
    judge = PlaceJudge()
    record = settle(tmp_path, judge, found("a", ("not_reachable.c", 5), evidence=(
        {"path": "not_reachable.c", "start_line": 8, "end_line": 80},)), lane=lane)["a"]
    assert (record.outcome, record.reachability.state, record.reachability.reasons) == ("passed", "unknown", (RANGE_TOO_LONG,))
    assert record.places_note == f"{NO_LINE_CITED}, {RANGE_TOO_LONG}"
    assert places(record)[1:] == [("not_reachable.c:8", "", (EVIDENCE,), "unknown")] and len(judge.passes) == 1


def test_a_fault_of_the_machine_at_a_cited_line_stops_the_job(tmp_path) -> None:
    class Broken(Core):
        def find(self, **_options):
            raise ValueError("the search failed") from MemoryError("no room")

    sources = AcceptedFunctionSources(Broken({"reachable.c": ["int f() {", "}"]}), job_id="job")
    with pytest.raises(MachineFault):
        settle(tmp_path, PlaceJudge(), found("a", ("not_reachable.c", 5), rating=cited("reachable.c:1")), at=sources.cited_code)


def test_every_place_is_published_and_older_records_are_read_without_them(tmp_path) -> None:
    record = settle(tmp_path, PlaceJudge(), found("a", ("not_reachable.c", 5), rating=cited("unknown.c:15")))["a"]
    merge_records(tmp_path, tmp_path / "out", vetting=VettingSettings())
    read, = read_records(tmp_path / "out" / "records.jsonl")
    assert places(read) == places(record) == [
        ("not_reachable.c:5", "f1", (FINDER,), "not_reachable"), ("unknown.c:15", "f11", (RATING,), "unknown")]
    older = json.loads(json.dumps(gate_record("old").view()))
    assert not {"places", "places_note"} & set(older)
    assert (IssueRecord.from_view(older).places, IssueRecord.from_view(older).places_note) == ((), "")


def test_the_report_never_gives_the_finders_place_the_name_of_a_cited_function(tmp_path) -> None:
    issues = [found("a", ("unknown.c", 5), rating=cited("reachable.c:15")), found("b", ("unknown.c", 95), rating=cited("reachable.c:15"))]
    records = settle(tmp_path, PlaceJudge(), *issues)
    route = ({"name": "main"}, {"name": "f11"})
    shown = {name: _function(replace(record, reachability=replace(record.reachability, path=route)), record.locations[0])
             for name, record in records.items()}
    assert shown == {"a": "f1", "b": ""}
    assert _function(gate_record("old", reachability=replace(records["a"].reachability, path=route)), {"path": "x.c"}) == "f11"


# -- with the review's own steps ---------------------------------------------------------------------------------------
def test_the_real_steps_find_the_cited_function_and_ask_no_model_when_free(tmp_path) -> None:
    model = Model(lambda *_: "yes")
    given = Step(tmp_path, model)
    assert given.step.cited_code("src/server.cpp", 4) == Cited((CitedCode(4, (3, 6), "serve"),))
    row = {"item": "a", "path": SCRIPT_READ["path"], "line": SCRIPT_READ["line"], "statement": "A path is opened."}
    summary = given.step(given.stores.paths, [row], tmp_path / "free.jsonl", free=True)
    assert (model.requests, summary["calls"], summary["stopped"]) == ([], 0, None)
    given.step(given.stores.paths, [row], tmp_path / "asked.jsonl")
    assert len(model.requests) == 1


def test_a_free_pass_is_no_outage(tmp_path) -> None:
    given = Step(tmp_path, Model(lambda *_: "yes"))
    shared = gate(tmp_path / "attempt", given.step, stores=given.stores, cited_code=given.step.cited_code)
    record = shared.settle("hunt", "p", [found("a", rating=cited("src/server.cpp:4"))])["a"]
    assert (record.outcome, record.reachability.state) == ("passed", "reachable")
    assert record.places[1]["function"] == "serve"
    assert reach_totals(tmp_path / "attempt")["passes"] == 2


class Folder(FolderSources):
    """The source with what tree-sitter found in each file; it didn't parse the others."""

    def __init__(self, root: Path, trees: dict[str, ParsedFile]) -> None:
        super().__init__(root)
        self.trees, self.read = trees, []

    def parsed(self, path: str, *, name: str) -> ParsedFile | None:
        self.read.append(path)
        return self.trees.get(path)


def real(tmp_path: Path, trees: dict[str, ParsedFile], *, enabled: bool = True, model: Model | None = None):
    """The review's own steps over a server that calls ``run`` through a pointer, ``spare`` never, and doesn't build ``nobuild``."""
    names = {name: f"src/{name}.cpp" for name in ("main", "reader", "run", "dead", "spare")}
    text = "int {}(char *arg)\n{{\n\tauto next = [&]() {{\n\t\treturn use(arg);\n\t}};\n\tnext();\n\treturn 0;\n\n}}\n"
    source_folder(tmp_path, {path: text.format(name) for name, path in (*names.items(), ("nobuild", "src/nobuild.cpp"))})
    store = build(tmp_path / "calls.sqlite", [("main", "reader"), ("reader", "run", "pointer_call"), ("dead", "spare", "direct_call")],
                  files=names, gaps=[Gap("source_file_not_compiled", path="src/nobuild.cpp")])
    sources = Folder(tmp_path / "source", trees)
    given = Step(tmp_path, model or Model(lambda *_: "no"))
    given.step._open = lambda: (sources, lambda: None)
    given.step._calls["settings"] = replace(given.step._calls["settings"], enabled=enabled)
    return gate(tmp_path / "attempt", given.step, stores=PublishedStores((store,), ({"build": "server"},)),
                cited_code=given.step.cited_code), sources


@pytest.mark.parametrize("enabled", [True, False])
def test_a_cited_file_that_was_not_parsed_holds_no_library_that_is_known_to_be_exploited(tmp_path, enabled) -> None:
    shared, _sources = real(tmp_path, {}, enabled=enabled)
    issues = [found(name, ("src/nobuild.cpp", 3), rating=cited("src/run.cpp:2"), known_exploited=name == "exploited")
              for name in ("exploited", "other")]
    records = shared.settle("lead", "p", issues)
    assert {name: [row["state"] for row in record.places] for name, record in records.items()} == {
        name: ["file_not_built", "file_not_parsed"] for name in records}
    assert (records["exploited"].outcome, records["exploited"].reachability.reasons[0]) == ("passed", KNOWN_EXPLOITED)
    assert records["other"].outcome == "file_not_parsed"


def test_a_lambda_in_the_finders_function_is_a_place_of_its_own(tmp_path) -> None:
    trees = {"src/spare.cpp": ParsedFile({node("function_definition", 1, 9), node(LAMBDA, 3, 5)._replace(start=310)})}
    shared, _sources = real(tmp_path, trees)
    records = shared.settle("hunt", "p", [found("inside", ("src/spare.cpp", 1), rating=cited("src/spare.cpp:4")),
                                          found("beside", ("src/spare.cpp", 1), rating=cited("src/spare.cpp:7"))])
    assert [(row["line"], row["from"]) for row in records["inside"].places] == [(1, [FINDER]), (4, [RATING])]
    assert [(row["line"], row["from"]) for row in records["beside"].places] == [(1, [FINDER, RATING])]
    # Nothing calls the function. The store doesn't have the lambda, so who calls that isn't known.
    assert {name: record.reachability.state for name, record in records.items()} == {"inside": "unknown", "beside": "not_reachable"}


def test_a_file_is_searched_for_its_functions_once(tmp_path) -> None:
    shared, sources = real(tmp_path, {"src/spare.cpp": ParsedFile({node("function_definition", 1, 9)})})
    lines = tuple({"path": "src/spare.cpp", "start_line": line, "end_line": line + 1} for line in range(1, 9))
    shared.settle("hunt", "p", [found(name, ("src/spare.cpp", 1), rating=cited("src/spare.cpp:4"), evidence=lines) for name in "abc"])
    assert sources._functions.cache_info().misses == 1 and sources._functions.cache_info().hits > 20
    assert sources.read.count("src/spare.cpp") < 10
