"""The builder, view and routing side of the lists a package shortens: nothing it leaves out is out of reach."""
from __future__ import annotations

import json
from pathlib import Path
import re
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.inference.request import ModelResult
from appsec_review.jobs.job_inference_security_review import teams
from appsec_review.reporting.sources import RunReader
from appsec_review.retrieval import RetrievalCore
from appsec_review.review.cell_retrieval import adapt_graph_request, sanitize_retrieval_response
from appsec_review.review.hunt_plan import CAMPAIGN_RULE
from appsec_review.review.models import CellStatus, Lane, Role
from appsec_review.review.package_view import (
    OMITTED_ROWS_FILE, UNIT_CONTEXT_FILE, ViewLimits, build_view, page_of_rows)
from appsec_review.review.packages import (
    PackageSettings, _Assembler, _tag_reach, assemble_packages, publish_packages, resolve_package_document,
    section_routes, verify_package_manifest)
from appsec_review.review.scope import accept_manifest
from appsec_review.review.lead_families import collect_leads
from appsec_review.review.units import context_entry
from tests.review.test_cells import LEAD, SPAN, TURN_SCHEMA, ScriptedInfer, capability, final, retrieve, run, spec
from tests.review.test_full_lists import _hub_run
from tests.review.test_packages_graph_context import PERSONAS, attach_graph
from tests.fixtures.inference_review.builder import build_accepted_index_set

ROOT = Path(__file__).resolve().parents[2]
LIMITS = ViewLimits(48 * 1024, 160, 6)
REVIEWERS = (Role.HYPOTHESIS_HUNTER, Role.RED_TEAM_ANALYST, Role.BLUE_TEAM_REFUTER, Role.INDEPENDENT_VERIFIER,
             Role.ADJUDICATION_JUDGE)


@pytest.fixture(scope="module")
def accepted(tmp_path_factory):
    fixture = build_accepted_index_set(tmp_path_factory.mktemp("lists"))
    attach_graph(fixture)
    return fixture


@pytest.fixture(scope="module")
def whole(accepted) -> dict[str, dict[str, Any]]:
    """Every lead package with room for all of its lists, by its lead group."""
    settings = PackageSettings(max_context_entries=100_000, max_package_bytes=4 * 1024 * 1024)
    assembly = assemble_packages(accept_manifest(accepted.run_root), settings)
    return {package.partition_key: package.document() for package in assembly.packages if package.kind == "finding_lead"}


@pytest.fixture(scope="module")
def shortened(accepted, tmp_path_factory) -> tuple[Path, dict[str, tuple[dict[str, Any], dict[str, Any]]]]:
    """The same packages with room for one context entry, published: body as stored and as a consumer reads it."""
    assembly = assemble_packages(accept_manifest(accepted.run_root), PackageSettings(max_context_entries=1))
    attempt = tmp_path_factory.mktemp("run") / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    manifest = publish_packages(assembly, attempt / "out" / "review_packages" / "assembly")
    verify_package_manifest(manifest)
    found = {}
    for package in assembly.packages:
        if package.kind == "finding_lead":
            stored = manifest.parent / "packages" / f"{package.package_id}.json"
            found[package.partition_key] = (json.loads(stored.read_text(encoding="utf-8")), resolve_package_document(stored))
    return attempt.parents[3], found


def _ids(document: dict[str, Any]) -> set[tuple[str, str]]:
    return {(entry["role"], entry["id"]) for entry in document["context"]}


def test_every_list_a_lead_package_shortens_is_stored_beside_it(whole, shortened) -> None:
    _run, found = shortened
    assert set(found) == set(whole)
    cut = [key for key, (body, _resolved) in found.items() if body["truncation"]["omitted_context"]]
    assert cut
    for key in cut:
        body, resolved = found[key]
        assert _ids(body) < _ids(whole[key]) == _ids(resolved)
        assert {gap["gap_id"] for gap in whole[key]["coverage_gaps"]} <= {gap["gap_id"] for gap in resolved["coverage_gaps"]}
        assert resolved["retrieval"]["entity_ids"] == whole[key]["retrieval"]["entity_ids"]
        assert "; unit_context.jsonl lists all of them" in next(
            gap["reason"] for gap in body["coverage_gaps"] if "max_context_entries" in gap["reason"])
    assert all(document["unit_context"] is None for document in whole.values())


def test_the_reviewer_pages_through_every_context_entry_and_the_last_page_ends_the_list(accepted, whole, shortened) -> None:
    core = RetrievalCore(accepted.runs_dir, accepted.run_id)
    key, (_body, resolved) = max(shortened[1].items(), key=lambda item: len(item[1][1]["context"]))
    view = build_view(resolved, core, LIMITS)
    rows, offset, pages = [], 0, 0
    while offset is not None:
        page = page_of_rows(view.files, UNIT_CONTEXT_FILE, offset, 400)
        rows, offset, pages = rows + page["rows"], page["next_offset"], pages + 1
    assert pages > 1
    listed = {(row["role"], row["ref"]) for row in rows}
    assert len(rows) == len(listed)
    # What is missing here stands in the view itself: the leads and the neighborhood rows, under their labels.
    assert listed <= _ids(whole[key]) and {ref for _role, ref in _ids(whole[key]) - listed} <= set(view.labels.values())
    names = {row["identity"]: row["payload"]["tag"] for row in core.find(kind="tag_assignment", limit=100)["results"]}
    tags = {row["ref"]: row["tag"] for row in rows if row["kind"] == "tag_assignment"}
    assert tags and tags.items() <= names.items()


def test_a_context_entry_is_listed_with_its_name_and_place(accepted, shortened) -> None:
    core = RetrievalCore(accepted.runs_dir, accepted.run_id)
    entries = {entry["id"]: entry for _body, resolved in shortened[1].values() for entry in resolved["context"]}
    placed = 0
    for row in core.find(kind="tag_assignment", limit=100)["results"]:
        if (entry := entries.get(row["identity"])) is None:
            continue
        place = row["location"] or {"path": row["payload"]["subject"].get("path")}
        assert entry["tag"] == row["payload"]["tag"] and entry.get("path") == place.get("path")
        assert entry.get("line") == place.get("start_line")
        placed += "path" in entry
    assert placed
    named = {entry["kind"] for entry in entries.values() if "name" in entry}
    assert named and "tag_assignment" not in named


def test_a_hunter_without_scanner_results_is_not_told_where_a_scanner_reported_something(accepted) -> None:
    scope, settings = accept_manifest(accepted.run_root), PackageSettings()
    assembler = _Assembler(scope, settings, collect_leads(scope))
    on_result, other = sorted(assembler.tag_names)[:2]
    assembler.tags_on_tool_results = {on_result}
    entries = [context_entry(identity, "tag") for identity in (on_result, other)]
    hidden, shown = assembler.listed_context(entries, scanner_blind=True)
    assert hidden == {"id": on_result, "kind": "tag_assignment", "role": "tag"} and shown["tag"] and shown["path"]
    assert all(row["tag"] and row["path"] for row in assembler.listed_context(entries))


@pytest.mark.parametrize("first", ["without", "other"])
def test_an_entry_is_listed_with_its_name_whatever_was_listed_before(accepted, first) -> None:
    """One process lists the entry first without its shard or under another one, another process lists it alone."""
    scope, settings = accept_manifest(accepted.run_root), PackageSettings()
    leads = collect_leads(scope)
    alone, later = (_Assembler(scope, settings, leads) for _ in range(2))
    fact = min((fact for fact in alone.graph.facts.values() if fact.kind == "sink_site" and fact.path),
               key=lambda item: item.identity)
    entry = context_entry(fact.identity, "sink_site", fact.shard_sha256)
    other = next(str(shard["sha256"]) for shard in scope.shards if shard["sha256"] != fact.shard_sha256)
    before = context_entry(fact.identity, "sink_site", None if first == "without" else other)

    later.listed_context([before])
    [listed] = later.listed_context([entry])

    assert listed["path"] == fact.path
    assert listed == alone.listed_context([entry])[0]
    [without] = later.listed_context([context_entry(fact.identity, "sink_site")])
    assert without["path"] == fact.path


def test_routing_reads_every_tag_component_and_build_unit_of_a_shortened_package(accepted, whole, shortened) -> None:
    core = RetrievalCore(accepted.runs_dir, accepted.run_id)
    names = {row["identity"]: row["payload"]["tag"] for row in core.find(kind="tag_assignment", limit=100)["results"]}
    asked: list[str] = []

    def find(**parameters: Any) -> dict[str, Any]:
        asked.append(parameters["identity"])
        return core.find(**parameters)

    def routes(document: dict[str, Any], known: dict[str, str]) -> list[dict[str, Any]]:
        ctx = SimpleNamespace(source_languages={}, build_unit_languages={}, entity_name=known.get, _names=known,
                              covers=PERSONAS, available_sources=(), core=SimpleNamespace(find=find),
                              settings=SimpleNamespace(teams=SimpleNamespace(red_per_team=3)))
        work = teams.PackageWork("lead-1", Lane.LEAD, "1" * 64, document, (0, "lead"), "1" * 64, (), None)
        return [route(ctx, work) for route in (teams.route, teams._route_without_sqlite)]

    compared = 0
    for key, (body, resolved) in shortened[1].items():
        if not body["truncation"]["omitted_context"]:
            continue
        asked.clear()
        expected = routes(whole[key], names)
        places = list(asked)
        asked.clear()
        # The names of the tags come from the stored list: nothing has looked them up yet.
        routed = routes(resolved, {})
        assert asked == places
        for got, want in zip(routed, expected, strict=True):
            assert {field: got.get(field) for field in ("tags", "facets", "persona", "stack", "expected_personas")} == {
                field: want.get(field) for field in ("tags", "facets", "persona", "stack", "expected_personas")}
        compared += bool(routed[0]["tags"]) and bool(places)
    assert compared


def test_a_package_names_all_its_tags_by_how_near_they_are_to_its_leads(whole, shortened) -> None:
    """The tag of another line of the file is not one of the lead's line, and shortening the package changes nothing."""
    assert {key: body["routing_tags"] for key, (body, _resolved) in shortened[1].items()} == {
        key: document["routing_tags"] for key, document in whole.items()}
    lead = SimpleNamespace(path="src/a.c", start_line=10)
    subject = {"kind": "source_span"}
    rows = {
        "at": _tag_reach(subject, [{"path": "src/a.c", "span": {"start_line": 9, "end_line": 11}}]),
        "below": _tag_reach(subject, [{"path": "src/a.c", "span": {"start_line": 11, "end_line": None}}]),
        "other": _tag_reach(subject, [{"path": "src/b.c", "span": {"start_line": 10}}]),
        "file": _tag_reach({"kind": "source_file"}, []), "all": _tag_reach({"kind": "component"}, []),
    }
    assembler = SimpleNamespace(tag_names={key: f"func:{key}" for key in rows}, tag_reach=rows)
    assert _Assembler.routing_names(assembler, [SimpleNamespace(id=key) for key in rows], [lead]) == {
        "line": ["func:at"], "file": ["func:below", "func:file", "func:other"], "component": ["func:all"]}


def test_a_report_reads_the_complete_lists_of_a_shortened_package(whole, shortened) -> None:
    run_dir, found = shortened
    key, (body, _resolved) = next(item for item in found.items() if item[1][0]["truncation"]["omitted_context"])
    reader = RunReader(run_dir)
    _path, document = reader.assembled_package(body["package_id"])
    assert _ids(document) == _ids(whole[key]) and reader.gaps == []


def _granted(role: Role) -> set[str]:
    registry = json.loads((ROOT / "pipeline" / "guidance" / "registry.json").read_text(encoding="utf-8"))
    return {*registry["roles"][role.value]["tools"], "expand"}


@pytest.mark.parametrize("role", REVIEWERS, ids=lambda role: role.value)
def test_a_gap_names_only_lookups_the_role_has(accepted, whole, shortened, role: Role) -> None:
    core = RetrievalCore(accepted.runs_dir, accepted.run_id)
    every_section = section_routes(("callees", "callers", "flows", "entries", "sinks", "guards", "ranges", "slice",
                                    "corroboration"), 3)
    _body, resolved = next(item for item in shortened[1].values() if item[0]["truncation"]["omitted_context"])
    own = {"gap_id": "gap-1", "producer": "code_graph_neighborhood", "scope": resolved["scope"]["partition_key"],
           "state": "truncated", "reason": "9 of 12 neighborhood rows omitted to respect max_package_bytes" + every_section}
    package = {**resolved, "coverage_gaps": [own, *resolved["coverage_gaps"]]}
    # The scanner-blind verifier has no scanner results to ask for.
    for blind in {False, role is Role.INDEPENDENT_VERIFIER}:
        view = build_view(package, core, LIMITS, scanner_blind=blind)
        text = "\n".join((*(row["text"] for row in view.document["material_gaps"]),
                          *(row["reason"] for row in view.files.get("gaps.jsonl", ()))))
        named = set(re.findall(r"\b(?:query_\w+|read_excerpt|expand|find|search|trace)\b", text))
        assert {"query_code_graph", "read_excerpt"} <= named <= _granted(role)
        assert ("tool_observation" in text) is not blind
        assert set(re.findall(r"\w+\.jsonl", text)) <= set(view.files)


def test_a_gap_reaches_the_reviewer_to_its_last_word(accepted, shortened) -> None:
    core = RetrievalCore(accepted.runs_dir, accepted.run_id)
    _body, resolved = next(iter(shortened[1].values()))
    own, other = ({"gap_id": f"gap-{n}", "producer": "code_graph", "scope": resolved["scope"]["partition_key"],
                   "state": state, "reason": "x" * 400 + section_routes(("callees",), 3)}
                  for n, state in enumerate(("truncated", "partial")))
    view = build_view({**resolved, "coverage_gaps": [own, other]}, core, LIMITS)
    texts = [row["text"] for row in view.document["material_gaps"]]
    assert any(text.endswith(own["reason"]) for text in texts)
    [clipped] = [text for text in texts if text.startswith("code_graph: partial")]
    assert clipped.endswith("(whole text in gaps.jsonl)")
    assert view.files["gaps.jsonl"] == (other,)


def test_a_hunter_may_name_and_page_through_every_file_of_its_campaign_area(accepted) -> None:
    core = RetrievalCore(accepted.runs_dir, accepted.run_id)
    assembly = assemble_packages(accept_manifest(accepted.run_root), PackageSettings())
    hunt = next(package.resolved() for package in assembly.packages if package.kind == "hunt")
    functions = [{"identity": f"asr:symbol:{n:064x}", "name": f"handler_{n}", "path": f"src/campaign_{n}.c", "line": n + 1}
                 for n in range(450)]
    area = {"rule": CAMPAIGN_RULE, "plan_id": "plan-" + "a" * 64, "area_id": "area-a", "title": "t", "mission": "m", "weakness_classes": [],
            "priority": 1, "agents": 1, "functions": functions[:5], "entry_points": []}
    view = build_view({**hunt, "campaign_area": area, "campaign_listing": {"functions": functions, "entry_points": []}},
                      core, LIMITS)
    assert {row["path"] for row in functions} <= set(view.locator_paths)
    shown = {row["name"] for row in view.document["campaign_area"]["functions"]}
    beside = {row["name"]: row["ref"] for row in view.files[OMITTED_ROWS_FILE] if row["section"] == "campaign_functions"}
    assert not shown & set(beside) and shown | set(beside) == {row["name"] for row in functions}
    assert beside["handler_449"] == functions[449]["identity"]
    # Two functions of one name on one line are two rows, and a view without room for them lists them as well.
    twins = {"functions": [*functions[:5], {**functions[4], "identity": f"asr:symbol:{999:064x}"}], "entry_points": []}
    for limits in (LIMITS, ViewLimits(1_000, 160, 6)):
        view = build_view({**hunt, "campaign_area": area, "campaign_listing": twins}, core, limits)
        inline = view.document["campaign_area"]["functions"]
        listed = [row["ref"] for row in view.files[OMITTED_ROWS_FILE] if row["section"] == "campaign_functions"]
        assert sorted(listed) == sorted(row["identity"] for row in twins["functions"][len(inline):])
    assert not inline and view.document["omitted"]["campaign_functions"] == 5


def test_a_view_states_first_what_its_package_cut_and_equal_gaps_once(accepted) -> None:
    core = RetrievalCore(accepted.runs_dir, accepted.run_id)
    assembly = assemble_packages(accept_manifest(accepted.run_root), PackageSettings())
    hunt = next(package.resolved() for package in assembly.packages if package.kind == "hunt")
    key = hunt["scope"]["partition_key"]
    gap = {"producer": "esbmc", "state": "unavailable", "scope": key}
    seeds = [{**gap, "gap_id": f"gap:{n}", "scope": f"{key}#seed-{n}", "reason": "No result for this seed."} for n in range(30)]
    others = [{**gap, "gap_id": f"gap:other-{n}", "reason": f"No result for file {n}."} for n in range(20)]
    cut = {**gap, "gap_id": "gap:zz", "producer": "lane_b_hunt", "state": "truncated",
           "reason": "3 rows omitted; omitted_rows.jsonl lists them"}
    callers = {**gap, "gap_id": "gap:zy", "producer": "code_graph_callers", "reason": "No call site reaches f."}
    view = build_view({**hunt, "coverage_gaps": [*seeds, *others, callers, cut]}, core, LIMITS)
    texts = [row["text"] for row in view.document["material_gaps"]]
    assert texts[0] == f"lane_b_hunt: truncated: {cut['reason']}"
    assert texts[1] == "code_graph_callers: unavailable: No call site reaches f."
    assert texts[2] == "esbmc: unavailable: No result for this seed. (x30, scopes in gaps.jsonl)"
    counts = view.document["gap_counts"]
    assert counts["stored"] == 52 == counts["inline"] + counts["file"] and counts["inline"] == 1 + 1 + 30 + 9
    assert {row["gap_id"] for row in view.files["gaps.jsonl"]} == {row["gap_id"] for row in (*seeds, *others[9:])}


# -- lookups -----------------------------------------------------------------------------------------------------

@pytest.fixture(scope="module")
def hub(tmp_path_factory):
    return _hub_run(tmp_path_factory.mktemp("hub"))


@pytest.mark.parametrize("code", ("invalid_cursor", "invalid_request"))
def test_a_request_the_index_refuses_is_answered_and_never_stops_the_review(hub, tmp_path, monkeypatch, code) -> None:
    from appsec_review.retrieval._query_work import RequestError
    from appsec_review.runtime import execution_safety as safety
    core, ids = hub
    monkeypatch.setattr(safety, "active", lambda: True)
    bad = {"tool": "search", "parameters": {"query": "peer"}}
    if code == "invalid_cursor":
        bad["parameters"]["cursor"] = "not-a-cursor"
    else:
        def refuse(**_parameters: Any) -> None:
            raise RequestError("result limit exceeds bound")
        monkeypatch.setattr(core, "search", refuse)
    manifest = core.manifest_sha256
    infer = ScriptedInfer(retrieve(bad), final(LEAD))
    outcome = run(tmp_path, infer, core=core, cell_spec=spec(manifest_sha256=manifest),
                  cap=capability(run_id=core.run_id, manifest_sha256=manifest, indexes=("graph",), tools=("search",),
                                 entities=(LEAD, ids["hub"])))
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.gaps == ()
    [answer] = infer.requests[1].transcript[-1]["responses"]
    assert (answer["status"], answer["code"]) == ("denied", code)


def test_the_callers_of_a_lead_are_those_of_the_function_around_it() -> None:
    symbol, lead = "asr:symbol:" + "5" * 64, LEAD
    span = {"path": "src/a.c", "start_line": 1, "end_line": 40}

    class Core:
        def find(self, **parameters: Any) -> dict[str, Any]:
            if parameters.get("identity") == lead:
                return {"results": [{"identity": lead, "kind": "tool_observation", "payload": {},
                                     "location": {"path": "src/a.c", "start_line": 12, "end_line": 12}}]}
            if parameters.get("kind") == "symbol":
                return {"results": [{"identity": symbol, "kind": "symbol", "name": "f", "location": span,
                                     "payload": {"result": {"definition": True, "extent": span}}}]}
            return {"results": []}

    asked = {"tool": "query_code_graph", "parameters": {"mode": "callers", "subject": lead}}
    open_eyes = capability(tools=("query_code_graph",), indexes=("graph",), entities=(lead, symbol))
    adapted, notes = adapt_graph_request(Core(), asked, capability=open_eyes)
    assert adapted["parameters"]["subject"] == symbol and notes
    assert adapt_graph_request(Core(), asked, scanner_blind=True)[0] == asked


def test_rows_hidden_from_a_scanner_blind_role_do_not_end_its_list() -> None:
    page = {"results": [{"identity": LEAD, "kind": "tool_observation"}, {"identity": SPAN, "kind": "source_span"}],
            "pagination": {"next_cursor": "signed"}, "truncated": True, "coverage_gaps": []}
    cleaned = sanitize_retrieval_response("search", page, scanner_blind=True)
    assert [row["identity"] for row in cleaned["results"]] == [SPAN]
    assert cleaned["pagination"]["next_cursor"] == "signed"


def test_a_list_that_makes_no_progress_is_charged_and_ends(tmp_path) -> None:
    class Stuck:
        """An index that hands out the same position for ever."""
        manifest_sha256 = "1" * 64

        def search(self, **parameters: Any) -> dict[str, Any]:
            return {"tool": "search", "results": [], "pagination": {"next_cursor": "same"}, "coverage_gaps": [],
                    "truncated": True, "duration_ms": 1}

    asked = {"tool": "search", "parameters": {"query": "peer"}}
    onward = {"tool": "search", "parameters": {"query": "peer", "cursor": "same"}}

    class Insistent:
        requests: list[Any] = []

        def __call__(self, request: Any, *, timeout_seconds: int):
            self.requests.append(request)
            state = request.transcript[-1] if request.transcript else {}
            turn = final(LEAD) if state.get("final_required") else retrieve(onward if self.requests[1:] else asked)
            return ModelResult({"schema": TURN_SCHEMA, **turn}, input_tokens=100, output_tokens=10)

    infer = Insistent()
    outcome = run(tmp_path, infer, core=Stuck(), cap=capability(max_queries=4, max_turns=4))
    assert outcome.record.status is CellStatus.SUCCEEDED
    assert outcome.counts["queries"] <= 4 and len(infer.requests) <= 6
