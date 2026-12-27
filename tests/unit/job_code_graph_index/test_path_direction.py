"""Paths of the code graph describe runs that can happen: data returns to callers only before the first call."""
from __future__ import annotations

from array import array
import random

import pytest

from appsec_review.jobs.job_code_graph_index import alternate_cpg as alt
from appsec_review.jobs.job_code_graph_index import path_selection as chosen
from appsec_review.jobs.job_code_graph_index.cpg_spill import BucketSpill, SortedRecords, SpillArea
from appsec_review.jobs.job_code_graph_index.flow_direction import (
    STEP_CALL,
    STEP_KEEP,
    STEP_RETURN,
    STEP_UNKNOWN,
    FlowCalls,
    reported_direction,
)
from appsec_review.jobs.job_code_graph_index.function_identity import same_definitions
from tests.unit.job_code_graph_index.test_alternate_cpg import _validator
from tests.unit.job_code_graph_index.test_graph_truth import _query_core, _wide

LINES = {"handler": 1, "warn": 11, "copy_text": 21}


def _program(*, calls, flow=("warn", "copy_text"), entries=("handler", "warn")):
    """Functions of ten lines each, the calls between them, one data flow, and a sink in ``copy_text``."""
    return alt.synthesize_alternate_cpg(
        clangd_symbols=[{"identity": name, "kind": "Function", "name": name, "path": "src/a.cpp", "start_line": line,
                         "end_line": line + 8} for name, line in LINES.items()],
        clangd_relations=[{"kind": "CALLS", "source_id": source, "target_id": target, "payload": {
            "locations": [{"path": "src/a.cpp", "line": LINES[source] + 5, "column": 1}], "occurrences": 1}}
                          for source, target in calls],
        codeql_facts=[
            {"kind": "dataflow_path", "language": "cpp", "producer": {"name": "codeql-export"},
             "steps": [{"path": "src/a.cpp", "start_line": LINES[name] + 5} for name in flow]},
            {"kind": "sink_site", "language": "cpp", "path": "src/a.cpp", "start_line": 27, "name": "strcpy",
             "sink_class": "memory_corruption", "producer": {"name": "codeql-export"}}],
        route_entrypoints=[{"route_pattern": f"/{name}", "http_method": "POST", "handler_symbol": name,
                            "path": "src/a.cpp", "line": LINES[name], "framework": "x", "language": "cpp"}
                           for name in entries],
        run_id="2026-11-19-0001", target_snapshot="a" * 64)


def _routes(cpg, paths):
    names = {node["node_id"]: node["name"] for node in cpg["nodes"]}
    return {(tuple(names[path["source_id"]] if not position else names[path["hops"][position - 1]["target_id"]]
                   for position in range(path["hop_count"])), path["path_kind"])
            for path in paths if names[path["source_id"]] in LINES}


def test_data_returned_to_one_caller_does_not_lead_another_caller_there():
    cpg = _program(calls=[("handler", "warn"), ("copy_text", "warn")])

    assert _routes(cpg, cpg["paths"]) == {(("warn", "copy_text"), "returns_first")}
    assert [edge["flow_direction"] for edge in cpg["edges"] if edge["edge_kind"] == "TAINT_STEP"] == ["return"]
    [path] = [path for path in cpg["paths"] if path["path_kind"] == "returns_first"][:1]
    assert [hop.get("flow_direction") for hop in path["hops"]] == ["return", None]


def test_a_flow_into_a_called_function_continues_a_path():
    cpg = _program(calls=[("handler", "warn"), ("warn", "copy_text")])
    assert _routes(cpg, cpg["paths"]) == {(("warn", "copy_text"), "calls"), (("handler", "warn", "copy_text"), "calls")}


def test_a_flow_that_no_call_explains_is_counted_and_marks_its_paths():
    cpg = _program(calls=[("handler", "warn")])
    assert _routes(cpg, cpg["paths"]) == {(("warn", "copy_text"), "unproven_flow"),
                                          (("handler", "warn", "copy_text"), "unproven_flow")}
    assert not any(path["exact"] for path in cpg["paths"] if path["path_kind"] == "unproven_flow")
    assert any(gap.startswith("alternate_cpg_flow_direction_unknown: 1 of 1 ") for gap in cpg["gaps"])


@pytest.mark.parametrize("arguments", [{"source": "handler", "sink": "strcpy"}, {"sink": "strcpy"},
                                       {"source": "warn", "sink": "strcpy"}, {"entrypoint_only": True}])
@pytest.mark.parametrize("marked", [True, False])
def test_a_published_graph_gives_the_same_paths_with_and_without_directions(tmp_path, arguments, marked):
    cpg = _program(calls=[("handler", "warn"), ("copy_text", "warn")])
    for edge in () if marked else cpg["edges"]:
        edge.pop("flow_direction", None)
    core = _query_core(tmp_path, cpg)

    response = core.query_call_paths(**arguments)

    routes = _routes(cpg, response["results"])
    assert not any(route[0][0] == "handler" for route in routes)
    assert ((("warn", "copy_text"), "returns_first") in routes) is (arguments.get("source") != "handler")
    expected = alt.find_interprocedural_paths(cpg, **arguments)
    assert [path["path_id"] for path in response["results"]] == [path["path_id"] for path in expected]


def _legal_sinks(graph, sinks, state, visited=frozenset()):
    """Every sink on a way that visits no function twice, with the fewest calls to it, by trying all of them."""
    position, best = state % graph.nodes, {}
    if position in sinks:
        return {position: 0}
    for number in graph.forward.at(position):
        after = chosen._state_after(state, number, graph)
        if after is None or after % graph.nodes in visited | {position}:
            continue
        for sink, calls in _legal_sinks(graph, sinks, after, visited | {position}).items():
            best[sink] = min(best.get(sink, 99), calls + (not graph.marks[number] & 1))
    return best


def _random_graph(seed):
    dice = random.Random(seed)
    nodes, sinks = 8, {6, 7}
    pairs = sorted({(dice.randrange(6), dice.randrange(8)) for _ in range(14)})
    steps = [(source, target, STEP_KEEP if target in sinks else
              dice.choice([STEP_CALL, STEP_CALL, STEP_RETURN, STEP_RETURN, STEP_KEEP, STEP_UNKNOWN]))
             for source, target in pairs if source != target]
    sources, targets = array("I", [step[0] for step in steps]), array("I", [step[1] for step in steps])
    marks = array("B", [chosen.edge_mark(3, free=target in sinks, step=step) for _source, target, step in steps])
    return steps, sinks, chosen.PathGraph(nodes, sources, targets, marks, chosen.GroupedEdges(sources, nodes),
                                          chosen.GroupedEdges(targets, nodes))


def test_no_possible_path_is_lost_and_no_impossible_one_found():
    seen = 0
    for seed in range(400):
        steps, sinks, graph = _random_graph(seed)
        distance = chosen.sink_distances(graph, sorted(sinks))
        legal = [_legal_sinks(graph, sinks, state) for state in range(2 * graph.nodes)]
        assert list(distance) == [min(found.values(), default=chosen.NO_SINK) for found in legal], seed
        starts = [chosen.StartFunction((position,), 0, ("cpp",)) for position in range(6) if legal[position]]
        paths = chosen.select_paths(graph, starts, sorted(sinks), distance, max_hops=8, max_paths=100,
                                    states=10**6, states_each=1000, edges=10**6).paths
        assert {(path.positions[0], path.positions[-1]) for path in paths} == {
            (position, sink) for position in range(6) for sink in legal[position]}, seed
        nodes = [{"node_id": str(index), "node_kind": "sink" if index in sinks else "function", "name": str(index),
                  "path": "a.cpp", "start_line": index + 1, "language": "cpp", "is_entrypoint": index not in sinks}
                 for index in range(graph.nodes)]
        kinds = {STEP_CALL: ("CALLS", None), STEP_RETURN: ("TAINT_STEP", "return"), STEP_KEEP: ("TAINT_STEP", "both"),
                 STEP_UNKNOWN: ("TAINT_STEP", "unknown")}
        edges = [{"edge_id": f"{source}>{target}", "source_id": str(source), "target_id": str(target),
                  "edge_kind": "FN_TO_SINK" if target in sinks else kinds[step][0], "flow_direction": kinds[step][1],
                  "resolution_tier": "syntactic_fallback"} for source, target, step in steps]
        for arguments in ({"entrypoint_only": True}, {"sink": "6"}, {"source": "0"}):
            records = alt.find_interprocedural_paths({"nodes": nodes, "edges": edges}, max_paths=1000, **arguments)
            assert {(int(path["source_id"]), int(path["sink_id"])) for path in records} >= {
                (position, sink) for position in range(6) for sink in legal[position]
                if arguments.get("source", str(position)) == str(position)
                and arguments.get("sink", str(sink)) == str(sink)}, (seed, arguments)
            for record in records:
                classes = [hop.get("flow_direction") for hop in record["hops"] if hop["edge_kind"] != "FN_TO_SINK"]
                calls = [index for index, value in enumerate(classes) if value in (None, "unknown")]
                assert not calls or "return" not in classes[calls[0]:], (seed, record)
        seen += len(paths)
    assert seen > 500


def test_a_producer_that_names_the_direction_is_believed():
    into = {"source_name": "outer", "parameters": ["const char* text"], "start_line": 10}
    assert reported_direction({"role": "call"}, line=30, **into) == "call"
    assert reported_direction({"message": "text"}, line=10, **into) == "call"
    assert reported_direction({"message": "call to outer"}, line=14, **into) == "return"
    assert reported_direction({"message": "text"}, line=30, **into) is None


def test_two_functions_that_call_each_other_are_told_apart_by_the_lines():
    calls = FlowCalls([("a", "b")], lambda _node: ())
    for source, target, line in (("a", "b", 5), ("b", "a", 25)):
        calls.add({"source_id": source, "target_id": target, "line": line, "resolution_tier": "codeql_semantic"})
    assert calls.direction("a", "b", line=21, from_line=5) == "call"
    assert calls.direction("a", "b", line=25, from_line=7) == "return"
    assert calls.direction("a", "b", line=22, from_line=7) == "both"


def _node(node_id, start, end, qualified_name="ns::Box::put", **location):
    return {"node_id": node_id, "path": "a.cpp", "name": "put", "language": "cpp", "start_line": start, "end_line": end,
            "qualified_name": qualified_name, "location": location}


def test_nodes_are_one_definition_only_by_place_and_name():
    def groups(*nodes):
        return {frozenset(found.nodes) for found in same_definitions(nodes)}

    whole, name = _node("whole", 10, 30), _node("name", 12, 12, "Box::put")
    assert groups(whole, name) == {frozenset({"whole", "name"})}
    assert groups(whole, _node("other", 12, 12, "Bag::put")) == set()
    assert groups(whole, _node("overload", 32, 50)) == set()
    assert groups(whole, _node("declared", 4, 4)) == set()
    one, two = (_node(key, 10, 10, start_byte=start, end_byte=start + 20) for key, start in (("one", 0), ("two", 30)))
    assert groups(one, two, _node("name", 10, 10)) == set()
    # On one line, the name's place in the text tells which one it is.
    assert groups(one, two, _node("name", 10, 10, start_byte=33, end_byte=36)) == {frozenset({"two", "name"})}


def test_a_class_is_not_its_constructor_and_a_left_out_scope_is_no_other_function():
    def groups(*nodes):
        return {frozenset(found.nodes) for found in same_definitions(nodes)}

    parsed = {"producers": ["tree_sitter"]}
    the_class = _node("class", 10, 14, "Box::put", start_byte=0, end_byte=90) | parsed
    constructor = _node("constructor", 12, 12, "Box::put::put", start_byte=40, end_byte=60) | parsed
    name = _node("name", 12, 12, "Box::put::put", start_byte=40, end_byte=43)
    assert groups(the_class, constructor, name) == {frozenset({"constructor", "name"})}
    assert groups(the_class, name) == set()

    whole = _node("whole", 10, 30, "Outer::put", start_byte=0, end_byte=90) | parsed
    assert groups(whole, _node("name", 10, 10, "Outer::Inner::put", start_byte=5, end_byte=8)) == {
        frozenset({"whole", "name"})}
    assert groups(whole, _node("name", 10, 10, "Other::put", start_byte=5, end_byte=8)) == set()


def test_a_path_through_one_instance_of_a_template_does_not_go_on_from_another_one(tmp_path):
    """``warn`` is a template. The handler calls one instance of it, and another one calls ``copy_text``."""
    def program(*, own_sink):
        cpg = _program(calls=[("handler", "warn"), ("warn", "copy_text")], flow=("handler", "warn"),
                       entries=("handler",))
        nodes = {node["name"]: node for node in cpg["nodes"] if node["name"] in LINES}
        template = nodes["warn"]
        used, other = ({**template, "node_id": f"{template['node_id']}:{kind}", "end_line": template["start_line"],
                        "qualified_name": f"warn<{kind}>", "producers": ["codeql"]} for kind in ("char", "int"))
        template["producers"] = ["tree_sitter"]
        cpg["nodes"] += [used, other]
        for edge in list(cpg["edges"]):
            if edge["target_id"] == template["node_id"]:
                edge["target_id"] = used["node_id"]
            elif edge["source_id"] == template["node_id"]:
                edge["source_id"] = other["node_id"]
            elif own_sink and edge["source_id"] == nodes["copy_text"]["node_id"]:
                cpg["edges"].append({**edge, "edge_id": edge["edge_id"] + ":own", "source_id": template["node_id"]})
        cpg["nodes"].sort(key=lambda node: node["node_id"])
        cpg["edges"].sort(key=lambda edge: edge["edge_id"])
        return cpg

    for own_sink, routes in ((False, set()), (True, {(("handler", "warn"), "calls")})):
        cpg = program(own_sink=own_sink)
        (tmp_path / str(own_sink)).mkdir()
        core = _query_core(tmp_path / str(own_sink), cpg)
        for arguments in ({"entrypoint_only": True}, {"source": "handler"}, {"sink": "strcpy"}):
            paths = alt.find_interprocedural_paths(cpg, **arguments)
            assert {route for route in _routes(cpg, paths) if route[0][0] == "handler"} == routes
            assert core.query_call_paths(**arguments)["results"] == paths
        selected = alt.find_interprocedural_paths(cpg, entrypoint_only=True, wide=True)
        assert _routes(cpg, selected) == routes
        assert _stored_paths(tmp_path, cpg, entrypoint_only=True, wide=True) == selected
        # Whoever calls the template itself may mean the instance that goes on.
        [call] = [edge for edge in cpg["edges"] if edge["edge_kind"] == "CALLS" and edge["target_id"].endswith(":char")]
        call["target_id"] = call["target_id"].removesuffix(":char")
        paths = alt.find_interprocedural_paths(cpg, entrypoint_only=True)
        assert (("handler", "warn", "copy_text"), "calls") in _routes(cpg, paths)


def _split(cpg, *names):
    """Store each of these functions twice, as two producers do: one node has the entry flag and the incoming edges,
    the other one has the lines and the outgoing edges. Both have the calls."""
    twins = {}
    for node in [node for node in cpg["nodes"] if node["name"] in names]:
        twin = {**node, "node_id": node["node_id"] + ":lines", "is_entrypoint": False}
        node["end_line"] = node["start_line"]
        cpg["nodes"].append(twin)
        twins[node["node_id"]] = twin["node_id"]
    for edge in [edge for edge in cpg["edges"] if edge["source_id"] in twins]:
        if edge["edge_kind"] == "CALLS":
            cpg["edges"].append({**edge, "edge_id": edge["edge_id"] + ":same"})
        edge["source_id"] = twins[edge["source_id"]]
    cpg["nodes"].sort(key=lambda node: node["node_id"])
    cpg["edges"].sort(key=lambda edge: edge["edge_id"])
    return twins


def _stored_paths(root, cpg, **arguments):
    """The paths of a build that keeps its records on disk."""
    stored = {}
    with SpillArea(root) as area:
        for records, identity in (("nodes", "node_id"), ("edges", "edge_id")):
            file = area.file()
            spill = BucketSpill(file)
            for record in cpg[records]:
                spill.add(record[identity], record)
            stored[records] = SortedRecords(file, spill)
        view = alt._SpilledCpgView(stored["nodes"], stored["edges"], {})
        return alt.find_interprocedural_paths(cpg, view=view, **arguments)


@pytest.mark.parametrize("names", [("warn",), ("handler",), ("copy_text",), ("handler", "warn", "copy_text")])
def test_a_function_stored_as_several_nodes_is_one_function_on_a_path(tmp_path, names):
    cpg = _program(calls=[("handler", "warn"), ("warn", "copy_text")], entries=("handler",))
    whole = _routes(cpg, alt.find_interprocedural_paths(cpg, entrypoint_only=True))
    assert whole == {(("handler", "warn", "copy_text"), "calls")}

    pairs = [set(pair) for pair in _split(cpg, *names).items()]
    entries = {node["node_id"] for node in cpg["nodes"] if node["is_entrypoint"]}

    core = _query_core(tmp_path, cpg)
    for arguments in ({"entrypoint_only": True}, {"sink": "strcpy"}, {"source": "handler"}):
        paths = alt.find_interprocedural_paths(cpg, **arguments)
        assert _routes(cpg, paths) >= whole
        # The second call edge does not add a second path.
        assert len(paths) == len({(path["source_id"], *(hop["target_id"] for hop in path["hops"])) for path in paths})
        for path in paths:
            ends = [path["source_id"], *(hop["target_id"] for hop in path["hops"])]
            assert [hop["source_id"] for hop in path["hops"]] == ends[:-1] and path["sink_id"] == ends[-1]
            for hop in path["hops"]:
                assert {hop["source_id"], hop.get("edge_source_id", hop["source_id"])} in ({hop["source_id"]}, *pairs)
                assert {hop["target_id"], hop.get("edge_target_id", hop["target_id"])} in ({hop["target_id"]}, *pairs)
        assert any(key in hop for path in paths for hop in path["hops"] for key in alt.MOVED_ENDS)
        assert core.query_call_paths(**arguments)["results"] == paths
    selected = alt.find_interprocedural_paths(cpg, entrypoint_only=True, wide=True)
    assert _routes(cpg, selected) == whole and {path["source_id"] for path in selected} <= entries
    assert _stored_paths(tmp_path, cpg, entrypoint_only=True, wide=True) == selected
    assert not [error for path in selected for error in _validator().iter_errors(path)]


def test_two_functions_with_one_name_stay_two_functions():
    cpg = _program(calls=[("handler", "warn")], flow=("handler", "warn"), entries=("handler",))
    nodes = {node["name"]: node for node in cpg["nodes"] if node["name"] in LINES}
    nodes["copy_text"]["name"] = "warn"   # The function with the sink is now an overload of the one that is called.
    assert alt.find_interprocedural_paths(cpg, entrypoint_only=True) == []
    assert alt.find_interprocedural_paths(cpg, entrypoint_only=True, wide=True) == []


def test_listed_entry_points_without_a_path_are_named_as_not_assessed():
    functions = {("src/a.cpp", line): f"on_message_{line}" for line in range(1, 201)}
    [gap] = alt._declared_without_path(functions, {("src/a.cpp", 1)})
    assert gap.startswith("alternate_cpg_declared_entry_without_path: 199 of 200 listed entry point function(s) have no "
                          "stored path to a sink: no path found, not assessed: on_message_2 (src/a.cpp:2), ")
    named = gap.count("on_message_")
    assert gap.endswith(f", and {199 - named} more, all with declared_entry_points in the graph")
    assert named > 20 and len(gap) < 1200
    assert alt._declared_without_path(functions, set(functions)) == []


def _named_graph(steps, sinks, weak=()):
    """A graph of (source, target) names. An edge to a sink says what a function does; every other one is a call."""
    names = sorted({name for step in steps for name in step})
    at = {name: position for position, name in enumerate(names)}
    sources, targets = array("I", [at[step[0]] for step in steps]), array("I", [at[step[1]] for step in steps])
    marks = array("B", [chosen.edge_mark(0, free=step[1] in sinks, name_only=step in weak,
                                          step=STEP_KEEP if step[1] in sinks else STEP_CALL) for step in steps])
    return at, names, chosen.PathGraph(len(names), sources, targets, marks, chosen.GroupedEdges(sources, len(names)),
                                       chosen.GroupedEdges(targets, len(names)))


def _chosen_routes(steps, starts, sinks, *, weak=(), max_paths):
    at, names, graph = _named_graph(steps, sinks, weak)
    positions = sorted(at[sink] for sink in sinks)
    selection = chosen.select_paths(
        graph, [chosen.StartFunction((at[start],), 0, ("cpp",)) for start in starts], positions,
        chosen.sink_distances(graph, positions), max_hops=8, max_paths=max_paths, states=10**6, states_each=1000,
        edges=10**6)
    return ["".join(names[position] for position in path.positions) for path in selection.paths], selection


def test_a_route_of_known_calls_comes_before_a_shorter_one_by_name_only():
    steps = [("a", "b"), ("b", "X"), ("a", "c"), ("c", "d"), ("d", "Y"), ("e", "b")]
    routes, _ = _chosen_routes(steps, "ae", "XY", weak={("a", "b"), ("e", "b")}, max_paths=2)
    assert routes == ["acdY", "ebX"]   # The start that has only the weak one keeps it.
    routes, _ = _chosen_routes(steps, "ae", "XY", weak={("a", "b"), ("e", "b")}, max_paths=9)
    assert sorted(routes) == ["abX", "acdY", "ebX"]


def test_a_helper_that_every_start_reaches_does_not_hide_the_other_sinks():
    starts = "abcdef"
    steps = [(start, "h") for start in starts] + [("h", "H")]
    steps += [step for start in starts for step in ((start, start + "1"), (start + "1", start + "2"),
                                                    (start + "2", start.upper()))]
    routes, selection = _chosen_routes(steps, starts, {"H", *starts.upper()}, max_paths=len(starts))
    assert sum(route.endswith("hH") for route in routes) == 1
    assert len({route[0] for route in routes}) == len(starts)
    assert selection.partly_stored == len(starts)


def test_a_path_is_worth_what_its_weakest_step_is():
    cpg = _program(calls=[("handler", "warn"), ("warn", "copy_text")], entries=("handler",))
    [call] = [edge for edge in cpg["edges"] if edge["edge_kind"] == "CALLS"
              and edge["resolution_tier"] != "syntactic_fallback"][:1]
    for edge in cpg["edges"]:
        edge["resolution_tier"] = "codeql_semantic"
    [path] = alt.find_interprocedural_paths(cpg, entrypoint_only=True)
    assert path["resolution_tier"] == "codeql_semantic"
    call["resolution_tier"] = "syntactic_fallback"
    [path] = alt.find_interprocedural_paths(cpg, entrypoint_only=True)
    assert (path["resolution_tier"], path["exact"]) == ("syntactic_fallback", False)


def test_a_path_goes_on_into_a_closure_and_does_not_call_it_a_call(tmp_path):
    cpg = _program(calls=[("handler", "warn"), ("warn", "copy_text")], flow=("handler", "warn"), entries=("handler",))
    into = {node["node_id"] for node in cpg["nodes"] if node["name"] == "copy_text"}
    [edge] = [edge for edge in cpg["edges"] if edge["edge_kind"] == "CALLS" and edge["target_id"] in into]
    edge.update(edge_kind="REFERENCES")
    core_root = tmp_path / "plain"
    core_root.mkdir()
    assert alt.find_interprocedural_paths(cpg, entrypoint_only=True) == []
    assert _stored_paths(core_root, cpg, entrypoint_only=True, wide=True) == []
    assert _query_core(core_root, cpg).query_call_paths(entrypoint_only=True)["results"] == []

    edge["edge_subtype"] = "lambda_defined_in"
    core = _query_core(tmp_path, cpg)
    for arguments in ({"entrypoint_only": True}, {"source": "handler"}, {"sink": "strcpy"}):
        paths = alt.find_interprocedural_paths(cpg, **arguments)
        assert (("handler", "warn", "copy_text"), "unproven_flow") in _routes(cpg, paths)
        assert core.query_call_paths(**arguments)["results"] == paths
    [path] = alt.find_interprocedural_paths(cpg, entrypoint_only=True, wide=True)
    assert [(hop["edge_kind"], hop.get("edge_subtype")) for hop in path["hops"][1:]] == [
        ("REFERENCES", "lambda_defined_in"), ("FN_TO_SINK", None)]
    assert _stored_paths(tmp_path, cpg, entrypoint_only=True, wide=True) == [path]
    assert not path["exact"] and not list(_validator().iter_errors(path))


def _classed_routes(steps, starts, classes, *, weak=(), tools="", max_paths=2000, max_hops=8, states_each=1000):
    """The chosen routes, one name per step. ``classes`` gives the class of each sink, ``tools`` are support code."""
    at, names, graph = _named_graph(steps, classes, weak)
    positions = sorted(at[sink] for sink in classes)
    selection = chosen.select_paths(
        graph, [chosen.StartFunction((at[start],), chosen.FIRST_SUPPORT_RANK * (start in tools), ("cpp",))
                for start in starts], positions, chosen.sink_distances(graph, positions), max_hops=max_hops,
        max_paths=max_paths, states=10**6, states_each=states_each, edges=10**6,
        class_of={at[sink]: key for sink, key in classes.items()})
    routes = [[names[position] for position in path.positions] for path in selection.paths]
    assert len(routes) == len({tuple(route) for route in routes}) <= max_paths
    return routes, selection


COMMON, RARE = ("cpp", "common"), ("cpp", "rare")


def test_a_rare_class_is_not_crowded_out_by_a_common_one():
    starts = "abcd"
    steps = [(start, f"{start}{number}") for start in starts for number in range(5)]
    classes = {target: COMMON for _source, target in steps}
    steps += [("b", "f"), ("f", "g"), ("g", "R"), ("c", "f")]
    routes, _ = _classed_routes(steps, starts, classes | {"R": RARE}, max_paths=len(starts))
    assert sorted(route[0] for route in routes) == [*starts]   # Every start still has its path.
    assert [route for route in routes if route[-1] == "R"] == [["b", "f", "g", "R"]]


@pytest.mark.parametrize(("states_each", "max_paths"), [(1000, 100), (20, 2000)])
def test_hundreds_of_common_sinks_before_a_rare_one_do_not_hide_it(states_each, max_paths):
    # The first case has more common sinks than a start looks at, the second one stops at its work limit before.
    steps = [step for number in range(400) for step in (("a", f"f{number}"), (f"f{number}", f"S{number}"))]
    classes = {f"S{number}": COMMON for number in range(400)} | {"R": RARE}
    steps += [("f399", "g"), ("g", "h"), ("h", "R")]
    routes, selection = _classed_routes(steps, "a", classes, states_each=states_each, max_paths=max_paths)
    assert ["a", "f399", "g", "h", "R"] in routes
    assert bool(selection.stopped) == (states_each == 20)


def test_a_class_gets_paths_from_other_starts_to_other_functions():
    steps = [(start, f"{start}{number}") for start in "abcdef" for number in range(50)]
    classes = {target: COMMON for _source, target in steps}
    steps += [("a", "p"), ("b", "p"), ("c", "q"), ("p", "P"), ("p", "P2"), ("q", "Q")]
    routes, _ = _classed_routes(steps, "abcdef", classes | dict.fromkeys(("P", "P2", "Q"), RARE), max_paths=24)
    rare = [route for route in routes if route[-1] in {"P", "P2", "Q"}]
    assert {route[1] for route in rare} == {"p", "q"} and {route[0] for route in rare} == {*"abc"}
    assert len(routes) == 24 and len(rare) < 12


def test_more_classes_than_room_share_it_between_the_languages():
    classes = {f"C{number:02}": ("cpp", f"class{number:02}") for number in range(30)}
    classes |= {f"J{number}": ("java", f"class{number}") for number in range(4)}
    steps = [(start, sink) for start in "abc" for sink in classes]
    routes, _ = _classed_routes(steps, "abc", classes, max_paths=10)
    assert len(routes) == 10 and {route[0] for route in routes} == {*"abc"}
    kept = {classes[route[-1]] for route in routes}
    assert len(kept) == 10 and {key for key in kept if key[0] == "java"} == {classes[f"J{n}"] for n in range(4)}


def test_tools_give_a_class_only_what_no_other_start_reaches():
    steps = [(start, f"{start}{number}") for start in "abctu" for number in range(20)]
    classes = {target: COMMON for _source, target in steps} | {"T": ("cpp", "tools"), "R": RARE}
    steps += [("t", "T"), ("t", "R"), ("a", "f"), ("f", "g"), ("g", "R")]
    routes, _ = _classed_routes(steps, "tuabc", classes, tools="tu", max_paths=8)
    assert [route[0] for route in routes if route[-1] == "R"] == ["a"]
    assert [route[0] for route in routes if route[-1] == "T"] == ["t"]
    assert len(routes) == 8 and sum(route[0] in "tu" for route in routes) <= 2


def test_a_class_prefers_a_longer_way_of_known_calls():
    steps = [("a", "b"), ("b", "R"), ("c", "d"), ("d", "e"), ("e", "R")]
    steps += [(start, f"{start}{number}") for start in "ac" for number in range(9)]
    classes = {target: COMMON for _source, target in steps[5:]} | {"R": RARE}
    routes, _ = _classed_routes(steps, "ac", classes, weak={("a", "b")}, max_paths=2)
    assert [route for route in routes if route[-1] == "R"] == [["c", "d", "e", "R"]]
    routes, _ = _classed_routes(steps, "ac", classes, weak={("a", "b"), ("c", "d")}, max_paths=3)
    assert [route for route in routes if route[-1] == "R"] == [["a", "b", "R"]]


def test_the_choice_does_not_depend_on_the_order_of_the_sinks():
    rng = random.Random(7)
    names = [f"n{number}" for number in range(60)]
    classes = {f"S{number}": ("cpp" if number % 3 else "java", f"class{number % 7}") for number in range(40)}
    steps = sorted({(rng.choice(names), rng.choice(names)) for _ in range(150)})
    steps += [(rng.choice(names), sink) for sink in classes]
    chosen_routes, _ = _classed_routes(steps, names[:12], classes, max_paths=25)
    again, _ = _classed_routes(steps, names[:12], dict(reversed(classes.items())), max_paths=25)
    assert again == chosen_routes and len(again) == 25


def _program_with_command(calls, name_only=()):
    """``_program``, also with a sink of another class in ``warn``. The calls in ``name_only`` are guesses."""
    cpg = _program(calls=calls, flow=("copy_text", "copy_text"), entries=("handler",))
    names = {node["node_id"]: node["name"] for node in cpg["nodes"]}
    [warn] = [node["node_id"] for node in cpg["nodes"] if node["name"] == "warn" and node["node_kind"] == "function"]
    [sink] = [node for node in cpg["nodes"] if node["node_kind"] == "sink"]
    [edge] = [edge for edge in cpg["edges"] if edge["edge_kind"] == "FN_TO_SINK"]
    cpg["nodes"].append({**sink, "node_id": sink["node_id"] + ":own", "sink_class": "command_injection"})
    cpg["edges"].append({**edge, "edge_id": edge["edge_id"] + ":own", "source_id": warn,
                         "target_id": sink["node_id"] + ":own"})
    for call in cpg["edges"]:
        if (names.get(call["source_id"]), names.get(call["target_id"])) in name_only:
            call["evidence"] = [{"call_resolution": "name_only", "name_only": True}]
    cpg["nodes"].sort(key=lambda node: node["node_id"])
    cpg["edges"].sort(key=lambda edge: edge["edge_id"])
    return cpg


@pytest.mark.parametrize(("calls", "name_only", "limits", "gap"), [
    ([("handler", "warn"), ("warn", "copy_text")], (), {}, None),
    ([("handler", "warn")], (), {},
     "without_path: 1 class(es) of sinks have no stored path, because no entry point leads to them in this graph. "
     "Not assessed: cpp memory_corruption (1 sink)"),
    ([("handler", "warn"), ("warn", "copy_text")], (), {"max_hops": 1},
     "without_path: 1 class(es) of sinks have no stored path, because each entry point that leads to them needs more "
     "than the limit of 1 calls. Not assessed: cpp memory_corruption (1 sink, shortest way 2 calls)"),
    ([("handler", "warn"), ("warn", "copy_text")], (), {"max_paths": 1},
     "without_path: 1 class(es) of sinks have no stored path, because at most 1 paths are stored. "
     "Not assessed: cpp memory_corruption (1 sink, shortest way 2 calls)"),
    ([("handler", "warn"), ("warn", "copy_text")], [("warn", "copy_text")], {},
     "weak_paths_only: 1 class(es) of sinks have only stored paths with a weak step, which is a call linked by name "
     "only, a return or a flow of unknown direction. Not proven routes: "
     "cpp memory_corruption (1 sink, shortest way 2 calls, none without a weak step)"),
    ([("handler", "warn"), ("warn", "copy_text"), ("handler", "copy_text")], [("handler", "copy_text")],
     {"max_hops": 1},
     "weak_paths_only: 1 class(es) of sinks have only stored paths with a weak step, which is a call linked by name "
     "only, a return or a flow of unknown direction. Not proven routes: "
     "cpp memory_corruption (1 sink, shortest way 1 call, 2 without a weak step)"),
], ids=["all_stored", "no_start", "too_far", "no_room", "weak_only", "weak_within_the_limit"])
def test_a_class_without_a_good_path_is_named_with_the_reason(tmp_path, calls, name_only, limits, gap):
    cpg = _program_with_command(calls, name_only)
    diagnostics = {}
    arguments = {"entrypoint_only": True, "wide": True, **limits}
    paths = alt.find_interprocedural_paths(cpg, diagnostics=diagnostics, **arguments)
    gaps = [text for text in diagnostics["gaps"] if text.startswith("alternate_cpg_sink_class_")]
    assert gaps == ([f"alternate_cpg_sink_class_{gap}"] if gap else [])
    assert alt.bucket_call_site_coverage_gaps(gaps) == gaps   # It is published as it is.
    on_disk = {}
    assert _stored_paths(tmp_path, cpg, diagnostics=on_disk, **arguments) == paths
    assert on_disk["gaps"] == diagnostics["gaps"]


def test_the_gaps_of_many_classes_stay_short():
    found = {("cpp" if number % 9 else "java", f"class_{number}"): chosen.ClassGap(reason, calls)
             for number in range(300)
             for reason, calls in [[(chosen.NO_START, None), (chosen.TOO_FAR, 11 + number)][number % 2]]}
    gaps = alt._class_gap_texts(found, dict.fromkeys(found, 2), start="entry point", limit=10, max_paths=2000)
    assert len(gaps) == 2 and all(" more" in gap and "java class_" in gap for gap in gaps)
    assert sum(len(gap.encode()) for gap in gaps) < 1500
    assert "cpp class_1 (2 sinks, shortest way 12 calls" in gaps[1]   # What is nearest to the limit is named first.
