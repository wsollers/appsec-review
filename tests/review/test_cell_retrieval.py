"""Locator, ``expand`` authorization, denial shapes and the forgiving ``query_code_graph`` interface."""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from appsec_review.retrieval.core import RetrievalGap
from appsec_review.review.capability import (
    FORBIDDEN_PARAMETERS, AuthorityDenied, Authorized, CellCapability,
)
from appsec_review.review.cell_retrieval import adapt_graph_request, corrected_shape, expand_plan
from appsec_review.review.cells import MAX_IDENTICAL_DENIALS, _Attempt, _retrieve

SYMBOL = "asr:symbol:" + "1" * 64
CALLEE = "asr:symbol:" + "2" * 64
CALL = "asr:call_site:" + "3" * 64
SINK = "asr:sink_site:" + "4" * 64
GUARD = "asr:guard_fact:" + "5" * 64
OBSERVATION = "asr:tool_observation:" + "6" * 64


def capability(*more_tools: str) -> CellCapability:
    return CellCapability.issue(
        run_id="2026-10-12-0001", manifest_sha256="1" * 64, package_id="p", package_sha256="2" * 64,
        role="red_team_analyst", round=0, tools=("find", "expand", "query_observations", "query_codeql",
                                                 "query_code_graph", "search", *more_tools),
        indexes=("source", "observations", "graph", "precomputed", *(("analysis",) if more_tools else ())), entities=(SYMBOL, CALL, SINK, GUARD, OBSERVATION),
        max_queries=8, max_turns=4, page_size=10, max_depth=3, max_result_bytes=16384)


def authorize(request, **kwargs):
    return capability().authorize(request, **kwargs)


@pytest.mark.parametrize("name", sorted(FORBIDDEN_PARAMETERS))
def test_filesystem_regex_and_query_language_parameters_stay_forbidden(name: str) -> None:
    decision = authorize({"tool": "find", "parameters": {name: "src/a.c"}}, locator_paths={"src/a.c"})
    assert isinstance(decision, AuthorityDenied) and decision.code == "forbidden_parameter"


def test_a_locator_is_resolved_only_inside_the_package_scope() -> None:
    paths = {"src/a.c"}
    ok = authorize({"tool": "find", "parameters": {"locator": {"path": "src/a.c", "line": 16}}}, locator_paths=paths)
    assert isinstance(ok, Authorized) and ok.line == 16
    assert ok.parameters["path"] == "src/a.c" and "locator" not in ok.parameters
    observed = authorize({"tool": "query_observations", "parameters": {"locator": {"path": "src/a.c", "line": 16}}},
                         locator_paths=paths)
    assert observed.parameters["start_line"] == observed.parameters["end_line"] == 16
    assert authorize({"tool": "query_codeql", "parameters": {"locator": {"path": "src/a.c", "line": 2}}},
                     locator_paths=paths).parameters["path"] == "src/a.c"
    cases = {
        "entity_out_of_scope": {"locator": {"path": "src/b.c", "line": 1}},
        "path_like_value": {"locator": {"path": "../etc/passwd", "line": 1}},
        "invalid_locator": {"locator": {"path": "src/a.c", "line": 0}},
    }
    for code, parameters in cases.items():
        decision = authorize({"tool": "find", "parameters": parameters}, locator_paths=paths)
        assert isinstance(decision, AuthorityDenied) and decision.code == code, code
    assert authorize({"tool": "search", "parameters": {"query": "x", "locator": {"path": "src/a.c", "line": 1}}},
                     locator_paths=paths).code == "schema_violation"
    assert authorize({"tool": "find", "parameters": {"locator": {"path": "src/a.c", "line": 1}}}).code == "entity_out_of_scope"


def test_a_locator_without_a_line_names_the_whole_file() -> None:
    whole = {"locator": {"path": "src/a.c"}}
    for tool in ("find", "query_observations", "query_codeql"):
        ok = authorize({"tool": tool, "parameters": whole}, locator_paths={"src/a.c"})
        assert isinstance(ok, Authorized) and ok.line is None and ok.parameters["path"] == "src/a.c"
        assert not {"start_line", "end_line", "line"} & set(ok.parameters)
        assert authorize({"tool": tool, "parameters": whole}).code == "entity_out_of_scope"
    for tool in ("query_cfg_function", "query_guard_dominators", "query_cpg_slice"):
        decision = capability(tool).authorize({"tool": tool, "parameters": whole}, locator_paths={"src/a.c"})
        assert isinstance(decision, AuthorityDenied) and decision.code == "invalid_locator"
        shape = corrected_shape({"tool": tool, "parameters": whole}, "invalid_locator", (tool,))
        assert set(shape["parameters"]["locator"]) == {"path", "line"} and "note" not in shape


def test_expand_takes_exactly_one_of_label_ref_or_files() -> None:
    labels = {"K1": SINK}
    by_label = authorize({"tool": "expand", "parameters": {"label": "K1"}}, labels=labels)
    assert isinstance(by_label, Authorized) and by_label.parameters == {"ref": SINK}
    assert authorize({"tool": "expand", "parameters": {"label": "K2"}}, labels=labels).code == "unknown_label"
    assert authorize({"tool": "expand", "parameters": {"ref": "asr:sink_site:" + "9" * 64}}).code == "entity_out_of_scope"
    assert authorize({"tool": "expand", "parameters": {}}).code == "schema_violation"
    assert authorize({"tool": "expand", "parameters": {"ref": SINK, "files": "gaps.jsonl"}}).code == "schema_violation"
    assert isinstance(authorize({"tool": "expand", "parameters": {"files": "gaps.jsonl", "offset": 5}}), Authorized)


def test_corrected_shapes_name_a_well_formed_request() -> None:
    assert corrected_shape({"tool": "find", "parameters": {"path": "src/a.c"}}, "forbidden_parameter", ("find",)) == {
        "tool": "find", "parameters": {"locator": {"path": "src/a.c", "line": "<line number>"}},
        "note": "leave out line for the whole file"}
    assert corrected_shape({"tool": "shell"}, "unknown_tool", ("find", "expand"))["use_one_of"] == ["expand", "find"]
    shape = corrected_shape({"tool": "query_code_graph", "parameters": {"mode": "guards", "subject": CALL}},
                            "schema_violation", ("query_code_graph",))
    assert shape["parameters"]["mode"] == "guards" and "sink_site" in shape["parameters"]["subject"]
    assert corrected_shape("nonsense", "malformed_request", ("find",))["use_one_of"] == ["find"]


class GraphCore:
    """find() answers for a call site, a sink, a guard and a located tool observation."""

    def __init__(self, sinks_on_line=1) -> None:
        self.sinks_on_line = sinks_on_line

    def find(self, **parameters):
        identity = parameters.get("identity")
        rows = {
            CALL: {"identity": CALL, "kind": "call_site", "payload": {"result": {
                "caller": {"symbol": SYMBOL}, "callee": {"symbol": CALLEE}}}},
            SINK: {"identity": SINK, "kind": "sink_site", "payload": {"result": {"enclosing_function": {"symbol": SYMBOL}}}},
            GUARD: {"identity": GUARD, "kind": "guard_fact", "payload": {"result": {"sink": {"sink_site": SINK}}}},
            OBSERVATION: {"identity": OBSERVATION, "kind": "tool_observation", "payload": {},
                          "location": {"path": "src/a.c", "start_line": 16, "end_line": 16}}}
        if identity:
            return {"results": [rows[identity]] if identity in rows else []}
        sinks = [{"identity": f"asr:sink_site:{index:064x}", "location": {"start_line": 16}}
                 for index in range(self.sinks_on_line)]
        return {"results": sinks}


def adapted(mode: str, subject: str, core=None, **extra):
    return adapt_graph_request(core or GraphCore(), {"tool": "query_code_graph",
                                                    "parameters": {"mode": mode, "subject": subject, **extra}})


def test_query_code_graph_repairs_only_what_is_deterministic() -> None:
    request, notes = adapted("callers", CALL)
    assert request["parameters"]["subject"] == CALLEE and "call_site" in notes[0]
    assert adapted("callees", CALL)[0]["parameters"]["subject"] == SYMBOL
    assert adapted("callers", SINK)[0]["parameters"]["subject"] == SYMBOL
    assert adapted("guards", GUARD)[0]["parameters"]["subject"] == SINK
    mapped = adapted("guards", OBSERVATION)[0]["parameters"]["subject"]
    assert mapped.startswith("asr:sink_site:")
    assert adapted("guards", OBSERVATION, GraphCore(sinks_on_line=2))[1] == []            # two sinks: ambiguous
    request, notes = adapted("guards", SINK, depth=2)
    assert "depth" not in request["parameters"] and "depth applies only" in notes[0]
    assert adapted("callers", SYMBOL, depth=2)[1] == []                                    # already well formed
    assert adapt_graph_request(GraphCore(), {"tool": "find", "parameters": {}}) == ({"tool": "find", "parameters": {}}, [])


class PagedCore(GraphCore):
    """Answers the search for the sinks of a line with ``pages``, one per call; an exception is raised."""

    def __init__(self, *pages) -> None:
        super().__init__()
        self.pages, self.cursors = iter(pages), []

    def find(self, **parameters):
        if parameters.get("identity"):
            return super().find(**parameters)
        self.cursors.append(parameters.get("cursor"))
        page = next(self.pages)
        if isinstance(page, Exception):
            raise page
        return page


def _page(*sinks: int, cursor: str | None = None, truncated: bool = False, status: str = "ok"):
    rows = [{"identity": f"asr:sink_site:{index:064x}", "location": {"start_line": 16}} for index in sinks]
    return {"status": status, "results": rows, "truncated": truncated, "pagination": {"next_cursor": cursor}}


def _guards_of_observation(*pages):
    core, gaps = PagedCore(*pages), []
    request, notes = adapt_graph_request(
        core, {"tool": "query_code_graph", "parameters": {"mode": "guards", "subject": OBSERVATION}}, gaps_out=gaps)
    return core, request["parameters"]["subject"], bool(notes), gaps


def test_a_subject_is_mapped_from_the_rows_of_every_page() -> None:
    first = _page(cursor="next", truncated=True)
    core, subject, changed, gaps = _guards_of_observation(first, _page(7))
    assert (subject, changed, gaps) == (f"asr:sink_site:{7:064x}", True, []) and core.cursors == [None, "next"]
    assert _guards_of_observation(_page(7, cursor="next", truncated=True), _page(8))[1:] == (OBSERVATION, False, [])


@pytest.mark.parametrize(("pages", "reason"), [
    ((RetrievalGap("lookup unanswered: worker lost"),), "RetrievalGap"),
    ((_page(status="timeout", truncated=True),), "timeout"),
    ((_page(7, cursor="next", truncated=True), _page(status="timeout", truncated=True)), "timeout"),
    ((_page(7, truncated=True),), "not every row was returned"),
], ids=["lost", "timeout", "timeout-on-page-two", "cut"])
def test_a_subject_lookup_without_a_complete_answer_is_unanswered(pages, reason) -> None:
    _, subject, changed, gaps = _guards_of_observation(*pages)
    assert (subject, changed) == (OBSERVATION, False)
    assert gaps == ["lookup unanswered: which subject of mode guards this tool_observation stands for "
                    f"could not be looked up ({reason})"]


def test_an_unanswered_subject_lookup_is_a_gap_and_not_a_denial_of_the_request() -> None:
    attempt, entry = _Attempt(1), {"retrievals": []}
    lost = [RetrievalGap("lookup unanswered: worker lost")] * MAX_IDENTICAL_DENIALS
    core = PagedCore(*lost, _page(7), _page(7))
    spec = SimpleNamespace(view=None, round=1)
    request = {"tool": "query_code_graph", "parameters": {"mode": "guards", "subject": OBSERVATION}}
    for number in range(1, len(lost) + 1):
        answer = _retrieve(spec, "cell", attempt, capability(), core, number, 1, request, entry)
        assert answer["status"] == "tool_error" and answer["coverage_gaps"][0].startswith("lookup unanswered: ")
        assert (len(attempt.gaps), attempt.denials, attempt.repeated) == (number, 0, None)
    assert [call["status"] for call in entry["retrievals"]] == ["tool_error"] * len(lost)


def test_expand_runs_typed_queries_for_the_kind_of_item() -> None:
    assert [step[0] for step in expand_plan(SINK, max_depth=4)] == ["find"] + ["query_code_graph"] * 3
    plan = expand_plan(SYMBOL, max_depth=2)
    assert [params.get("mode") for _tool, params in plan[1:]] == ["callers", "callees", "sinks"]
    assert plan[1][1]["depth"] == 2
    assert expand_plan(GUARD, max_depth=2) == [("find", {"identity": GUARD})]


def test_expand_logs_one_cell_query_and_attributes_find_and_trace(tmp_path):
    import json
    from appsec_review.retrieval import RetrievalCore
    from tests.review.test_cells import ScriptedInfer, capability as cell_cap, final, retrieve, run, spec
    from tests.test_retrieval_core import RUN_ID, _fixture

    runs, ids = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    ref = ids["file"]
    cap = cell_cap(manifest_sha256=core.manifest_sha256, tools=("expand", "find", "trace"),
                   indexes=("source",), entities=(ref,))
    infer = ScriptedInfer(retrieve({"tool": "expand", "parameters": {"ref": ref}}), final(ref))
    outcome = run(tmp_path, infer, cell_spec=spec(manifest_sha256=core.manifest_sha256), cap=cap, core=core)
    receipt = json.loads(outcome.receipt_paths[0].read_text())
    [call] = receipt["turns"][0]["retrievals"]
    assert call["status"] == "executed" and receipt["status"] == "succeeded"
    events, _ = core.log.read()
    cell = [e for e in events if e["details"].get("cell_id") == outcome.record.cell_id]
    [parent] = [e["details"] for e in cell if e["event_type"] == "RETRIEVAL_QUERY"]
    assert parent["mcp_tool"] == "expand" and parent["query_sha256"] == call["filter_sha256"]
    assert parent["result_count"] == call["result_count"] and parent["caller_kind"] == "review_cell"
    children = [e["details"] for e in cell if e["event_type"] == "RETRIEVAL_SUBOP_COMPLETED"]
    assert {c["mcp_tool"] for c in children} == {"find", "trace"}
    assert all(c["parent_tool"] == "expand" and c["parent_query_sha256"] == parent["query_sha256"]
               for c in children)

    # A subsequent job-level identity lookup has no stale cell/parent metadata; a cached answer emits no query.
    from threading import Lock
    from types import SimpleNamespace
    from appsec_review.jobs.job_inference_security_review.teams import ReviewContext
    ctx = SimpleNamespace(core=core, _resolves={}, _lock=Lock())
    assert ReviewContext.resolves(ctx, ref) and ReviewContext.resolves(ctx, ref)
    events, _ = core.log.read()
    [lookup] = [event for event in events if event["details"].get("caller_kind") == "identity_resolution"]
    assert lookup["event_type"] == "RETRIEVAL_QUERY" and lookup["job_id"] == "job_inference_security_review"
    assert lookup["details"].get("cell_id") is None and lookup["details"].get("parent_tool") is None


def test_resolve_evidence_non_evidence_redirects_to_find() -> None:
    hint = corrected_shape(
        {"tool": "resolve_evidence", "parameters": {"identity": SYMBOL}},
        "schema_violation",
        ("find", "resolve_evidence"),
        scanner_blind=True,
    )
    assert hint["tool"] == "find" and hint["parameters"] == {"identity": SYMBOL}
    fallback = corrected_shape(
        {"tool": "resolve_evidence", "parameters": {"identity": SYMBOL}},
        "schema_violation",
        ("resolve_evidence",),
        scanner_blind=True,
    )
    assert fallback["tool"] == "resolve_evidence"
    assert "tool_observation" not in fallback["parameters"]["identity"]
