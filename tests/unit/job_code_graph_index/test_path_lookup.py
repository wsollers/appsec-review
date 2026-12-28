"""Path lookups find each kind of sink that lies within the call limit, or say why there is no path to it."""
from __future__ import annotations

import random

import pytest

from appsec_review.jobs.job_code_graph_index import alternate_cpg as alt
from appsec_review.retrieval import cpg_index
from tests.unit.job_code_graph_index.test_graph_truth import _functions, _query_core
from tests.unit.job_code_graph_index.test_path_direction import _program


def _crowded(calls, *, sinks, by_name=(), common=1200):
    """A graph with more sinks of a common class next to the entry point than a search over all paths looks at.

    ``calls`` is like ``"entry>a a>b"``, ``by_name`` says which of them only a name links. ``sinks`` has the class of
    the sink in some functions."""
    pairs = [tuple(call.split(">")) for call in calls.split()]
    names = sorted({name for pair in pairs for name in pair} | set(sinks))
    cpg = alt.synthesize_alternate_cpg(symbol_declarations=_functions(
        *names, *(f"common_{index}" for index in range(common)), *(f"sink_in_{name}" for name in sinks)))
    ids = {node["name"]: node["node_id"] for node in cpg["nodes"]}
    classes = {f"sink_in_{name}": kind for name, kind in sinks.items()}
    for node in cpg["nodes"]:
        node["is_entrypoint"] = node["name"] == "entry"
        if node["name"] not in names:
            node.update(node_kind="sink", sink_class=classes.get(node["name"], "common"))
    steps = [("entry", f"common_{index}") for index in range(common)]
    steps += [(name, f"sink_in_{name}") for name in sinks]
    cpg["edges"] = [{"edge_id": f"{source}>{target}", "edge_kind": kind, "source_id": ids[source],
                     "target_id": ids[target], "resolution_tier": "syntactic_fallback",
                     **({"evidence": [{"call_resolution": "name_only", "name_only": True}]}
                        if f"{source}>{target}" in by_name else {})}
                    for kind, group in (("CALLS", pairs), ("FN_TO_SINK", steps)) for source, target in group]
    cpg["paths"] = []
    return cpg


def _way(path):
    return " ".join(hop["edge_id"] for hop in path["hops"])


@pytest.mark.parametrize("search", [
    {"entrypoint_only": True, "sink_class": "rare"}, {"source": "entry", "sink_class": "rare"},
    {"source": "entry", "sink": "sink_in_b"}, {"source": "entry", "sink": "sink_in_b", "sink_class": "rare"},
])
def test_a_lookup_finds_the_sinks_that_it_asks_for_behind_many_common_ones(tmp_path, search):
    core = _query_core(tmp_path, _crowded("entry>a a>b", sinks={"b": "rare"}))

    response = core.query_call_paths(max_hops=2, **search)

    assert [_way(path) for path in response["results"]] == ["entry>a a>b b>sink_in_b"]
    assert not any("no Alternate CPG" in gap or "weak step" in gap for gap in response["coverage_gaps"])


def test_a_lookup_without_a_filter_shows_each_class_first_and_each_path_once(tmp_path):
    core = _query_core(tmp_path, _crowded("entry>a a>b b>c", sinks={"b": "rare", "a": "other", "c": "far"}))

    pages = [core.query_call_paths(source="entry", max_hops=2, limit=20)]
    for _page in range(2):
        cursor = pages[-1]["pagination"]["next_cursor"]
        pages.append(core.query_call_paths(source="entry", max_hops=2, limit=20, cursor=cursor))

    paths = [path for page in pages for path in page["results"]]
    assert [path["sink_class"] for path in paths[:4]] == ["common", "other", "rare", "common"]
    assert len({path["path_id"] for path in paths}) == len(paths) == 60
    assert all(page["coverage_gaps"][0].startswith(
        "no Alternate CPG inter-procedural path matched within max_hops=2 for 1 kind(s) of sinks: there is none of at "
        "most 2 calls; the shortest way needs 3 calls: python far (1 sink, 3 calls)") for page in pages)


@pytest.mark.parametrize(("calls", "by_name", "max_hops", "ways"), [
    ("entry>a a>b entry>b", {"entry>b"}, 2, ["entry>a a>b b>sink_in_b"]),
    ("entry>a a>b entry>b", {"entry>b"}, 1, ["entry>b b>sink_in_b"]),
    ("entry>a a>b", {"a>b"}, 2, ["entry>a a>b b>sink_in_b"]),
], ids=["longer_way_of_known_calls", "that_is_too_long", "only_by_name"])
def test_a_lookup_prefers_a_way_of_known_calls(tmp_path, calls, by_name, max_hops, ways):
    core = _query_core(tmp_path, _crowded(calls, sinks={"b": "rare"}, by_name=by_name))

    response = core.query_call_paths(source="entry", sink_class="rare", max_hops=max_hops)

    assert [_way(path) for path in response["results"]] == ways
    # A guessed call stays one that a reader can see.
    guessed = [hop["edge_id"] for path in response["results"] for hop in path["hops"]
               if any(item.get("name_only") for item in hop.get("evidence", ()))]
    assert guessed == [step for step in ways[0].split() if step in by_name]


@pytest.mark.parametrize(("calls", "work", "reason"), [
    ("entry>a b>c", None, "this graph has no way from these starts to these sinks"),
    ("entry>a a>b b>c", None, "there is none of at most 2 calls; the shortest way needs 3 calls"),
    ("entry>a a>b b>c", 3, "the search stopped at its limit, so it is not known if there is one"),
    ("entry>a a>c", 3, "the search stopped at its limit, so it is not known if there is one"),
], ids=["no_way", "too_far", "cut", "cut_before_a_way"])
def test_a_lookup_without_a_path_says_why(tmp_path, monkeypatch, calls, work, reason):
    if work:
        monkeypatch.setattr(cpg_index, "MAX_OUTLINE_WORK", work)
    core = _query_core(tmp_path, _crowded(calls, sinks={"c": "rare"}))

    response = core.query_call_paths(source="entry", sink_class="rare", max_hops=2)

    assert response["results"] == []
    assert response["coverage_gaps"][0] == (
        f"no Alternate CPG inter-procedural path matched within max_hops=2: {reason}. "
        "Calls that the graph lacks, such as unresolved dynamic dispatch, are not excluded")


@pytest.mark.parametrize("calls", [
    [("handler", "warn"), ("warn", "copy_text")], [("handler", "warn"), ("copy_text", "warn")]])
def test_a_graph_without_directions_gets_the_same_answers_from_the_search_for_a_way(tmp_path, monkeypatch, calls):
    monkeypatch.setattr(alt, "MAX_PATH_STATES", 1)
    answers = []
    for name in ("marked", "older"):
        cpg = _program(calls=calls)
        for edge in cpg["edges"] if name == "older" else ():
            edge.pop("flow_direction", None)
        (tmp_path / name).mkdir()
        core = _query_core(tmp_path / name, cpg)
        responses = [core.query_call_paths(sink_class="memory_corruption", source=source)
                     for source in ("handler", "warn")]
        answers.append([([path["path_id"] for path in response["results"]], response["coverage_gaps"])
                        for response in responses])

    assert answers[0] == answers[1]
    # What `copy_text` returns to `warn` does not go on to `handler`, which also calls `warn`.
    assert [bool(paths) for paths, _gaps in answers[0]] == [calls[1][0] == "warn", True]


def _random_program(seed):
    dice = random.Random(seed)
    functions = 9
    cpg = alt.synthesize_alternate_cpg(symbol_declarations=_functions(*(f"f{index:02}" for index in range(functions + 3))))
    nodes = sorted(cpg["nodes"], key=lambda node: node["name"])
    for index, node in enumerate(nodes):
        node["is_entrypoint"] = index < 2
        if index >= functions:
            node.update(node_kind="sink", sink_class="aab"[index - functions])
    cpg["edges"], cpg["paths"] = [], []
    for source, target in sorted({(dice.randrange(functions), dice.randrange(functions + 3)) for _ in range(18)}):
        kind = "FN_TO_SINK" if target >= functions else dice.choice(["CALLS", "CALLS", "by_name", "return", "unknown"])
        cpg["edges"].append({
            "edge_id": f"{source}>{target}", "source_id": nodes[source]["node_id"], "target_id": nodes[target]["node_id"],
            "resolution_tier": "syntactic_fallback", "edge_kind": "CALLS" if kind == "by_name" else kind,
            **({"evidence": [{"call_resolution": "name_only", "name_only": True}]} if kind == "by_name" else {}),
            **({"edge_kind": "TAINT_STEP", "flow_direction": kind} if kind in ("return", "unknown") else {})})
    weak = {edge["edge_id"] for edge in cpg["edges"] if "evidence" in edge or "flow_direction" in edge}
    return cpg, weak


def test_the_search_for_a_way_agrees_with_a_search_over_all_paths(tmp_path, monkeypatch):
    seen = {"found": 0, "too_far": 0, "no_way": 0}
    for seed in range(20):
        cpg, weak = _random_program(seed)
        (tmp_path / str(seed)).mkdir()
        core = _query_core(tmp_path / str(seed), cpg)
        for search in ({"entrypoint_only": True, "sink_class": "a"}, {"source": "f01", "sink_class": "b"},
                       {"source": "f00", "sink": "f09"}, {"sink_class": "b"}):
            every = alt.find_interprocedural_paths(cpg, max_hops=16, max_paths=10_000, **search)
            calls = {path["path_id"]: sum(hop["edge_kind"] != "FN_TO_SINK" for hop in path["hops"]) for path in every}
            sure = {path["path_id"] for path in every if not any(hop["edge_id"] in weak for hop in path["hops"])}
            for max_hops in (1, 3):
                with monkeypatch.context() as patch:
                    patch.setattr(alt, "MAX_PATH_STATES", 1)
                    response = core.query_call_paths(max_hops=max_hops, limit=50, **search)
                where, first_gap = (seed, search, max_hops), "".join(response["coverage_gaps"][:1])
                found = [path["path_id"] for path in response["results"]]
                within = {path for path, count in calls.items() if count <= max_hops}
                assert set(found) <= within and bool(found) == bool(within), where
                if found:
                    assert (found[0] in sure) is bool(within & sure), where
                elif calls:
                    assert f"the shortest way needs {min(calls.values())} calls" in first_gap, where
                else:
                    assert "this graph has no way" in first_gap, where
                seen["found" if found else "too_far" if calls else "no_way"] += 1
    assert min(seen.values()) >= 5, seen
