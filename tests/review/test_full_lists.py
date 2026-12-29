"""A list that a package shortens can be read to its end: page by page, each entry once, whatever the lookup budget."""
from __future__ import annotations

from collections import deque
import itertools
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.graph import contract as c
from appsec_review.inference.request import ModelResult
from appsec_review.retrieval import EntityKind, EntityRecord, LogicalIdentity, RelationKind, RelationRecord, RetrievalCore
from appsec_review.retrieval.short_rows import line_bytes
from appsec_review.review.cells import (
    DEFAULT_BATCH_TOOL_MAX_RESPONSE_BYTES, GREEDY_TOOL_MAX_RESPONSE_BYTES, run_cell)
from appsec_review.review.context_rows import list_context
from appsec_review.review.models import CellStatus, Role
from appsec_review.review.package_view import UNIT_CONTEXT_FILE
from tests.review.test_cells import (
    LEAD, SPAN, TURN_SCHEMA, FakeCore, ScriptedInfer, capability, final, retrieve, run, spec, validate, view_for)
from tests.test_retrieval_code_graph import (
    RUN_ID, SCOPE, SNAPSHOT, _fact, _identities, _relation, _run_with_clangd_partner, _span, _symbol, build_graph_run)

CALLS = 130
#: The lookups and turns each role gets for DDNet (jobs.job_inference_security_review, copilot-dev).
BUDGETS = {Role.HYPOTHESIS_HUNTER: (60, 16), Role.RED_TEAM_ANALYST: (60, 16), Role.BLUE_TEAM_REFUTER: (60, 16),
           Role.ADJUDICATION_JUDGE: (60, 16), Role.INDEPENDENT_VERIFIER: (40, 6)}


class ListReader:
    """A scripted model that reads every list it asked for to its end, only by what the answers say."""

    def __init__(self, *asked: dict[str, Any], cited: tuple[str, ...] = (), then: Any = None) -> None:
        self.waiting = deque(enumerate(asked))
        self.then = then                         # what to ask, given this reader, once the lists are read
        self.sent: list[tuple[int, dict[str, Any]]] = []
        self.pages: list[list[dict[str, Any]]] = [[] for _ in asked]
        self.cited, self.requests = cited, []

    def rows(self, place: int = 0) -> list[Any]:
        return [row for page in self.pages[place] for row in page["results"]]

    def __call__(self, request: Any, *, timeout_seconds: int) -> ModelResult:
        self.requests.append(request)
        state = request.transcript[-1] if request.transcript else {}
        transcript_answers = state.get("responses", ())
        for (place, asked), answer in zip(self.sent, transcript_answers, strict=True):
            if answer["status"] == "skipped":
                self.waiting.append((place, asked))
                continue
            assert answer["status"] == "ok", answer
            self.pages[place].append(answer)
            onward = [{"tool": asked["tool"], "parameters": {**asked["parameters"], key: answer[source]}}
                      for key, source in (("cursor", "next_cursor"), ("offset", "next_offset"))
                      if answer.get(source) is not None] + answer.get("continue_with", [])
            assert bool(onward) is not answer["list_complete"]
            self.waiting.extend((place, item) for item in onward)
        if not self.waiting and transcript_answers and self.then is not None:
            for asked in self.then(self, state):
                self.waiting.append((len(self.pages), asked))
                self.pages.append([])
            self.then = None
        assert not (self.waiting and state.get("final_required")), "the cell must not end while a list is open"
        self.sent = [self.waiting.popleft() for _ in range(min(len(self.waiting), state.get("max_requests_this_turn", 32)))]
        turn = retrieve(*(asked for _, asked in self.sent)) if self.sent else final(*self.cited)
        size = len(json.dumps([dict(entry) for entry in request.transcript], default=str))
        return ModelResult({"schema": TURN_SCHEMA, **turn}, input_tokens=size // 4, output_tokens=50)


def read_identities(outcome: Any, rows: list[Any]) -> list[str]:
    """The identity of each row that was read, from its label when the row is one line."""
    labels = json.loads(outcome.receipt_paths[-1].read_text(encoding="utf-8"))["label_table"]["retrieved"]
    return [labels[row.split(" | ")[0]] if isinstance(row, str) else row["identity"] for row in rows]


def _hub_run(tmp_path: Path) -> tuple[RetrievalCore, dict[str, str]]:
    """``hub`` has 130 callers and calls 130 functions; 130 tool observations lie on its line and three on line 9."""
    hub = _symbol({"function": "hub"}, "hub", 1, "src/hub.c")
    others = [_symbol({"function": f"peer_{n}"}, f"peer_{n}", n + 2, "src/hub.c") for n in range(CALLS)]

    def call(caller: EntityRecord, callee: EntityRecord, start: int) -> EntityRecord:
        native = {"scope_id": SCOPE, "caller_symbol": caller.identity.value, "path": "src/hub.c", "start_byte": start,
                  "end_byte": start + 4, "callee_name": callee.name}
        return _fact(c.Family.CALL_SITE, native, f"{caller.name}->{callee.name}", {
            "caller": {"symbol": caller.identity.value, "display": caller.name},
            "callee": {"symbol": callee.identity.value, "display": callee.name, "dispatch": "direct", "candidate_count": 1},
            "argument_count": 0, "in_loop": False}, _span(2, start, start + 4, path="src/hub.c"))

    sites, relations = [], []
    for n, other in enumerate(others):
        for caller, callee, start in ((other, hub, 1000 + 10 * n), (hub, other, 5000 + 10 * n)):
            site = call(caller, callee, start)
            sites.append(site)
            relations += [_relation(RelationKind.CONTAINS, caller.identity.value, site.identity.value),
                          _relation(RelationKind.CALLS, site.identity.value, callee.identity.value)]
    observed = [EntityRecord(LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"n": n}), f"semgrep:{n}",
                             "rule", "alert", {"producer": "semgrep"}, _span(line, n, n + 1, path="src/hub.c"))
                for n, line in enumerate([1] * CALLS + [9] * 3)]
    runs, _ids = build_graph_run(tmp_path, extra_shards=[
        (c.GRAPH_INDEX, "cpp-main.hub", [hub, *others, *sites], relations), ("observations", "semgrep-hub", observed, [])])
    return RetrievalCore(runs, RUN_ID), {"hub": hub.identity.value}


@pytest.fixture(scope="module")
def hub(tmp_path_factory):
    return _hub_run(tmp_path_factory.mktemp("hub"))


LISTS = {
    "callers": lambda ids: ("query_code_graph", {"mode": "callers", "subject": ids["hub"], "depth": 1}),
    "callees": lambda ids: ("query_code_graph", {"mode": "callees", "subject": ids["hub"], "depth": 3}),
    "symbols": lambda ids: ("find", {"kind": "symbol"}),
    "words": lambda ids: ("search", {"query": "peer", "kinds": ["symbol"]}),
    "observations": lambda ids: ("query_observations", {"path": "src/hub.c"}),
}


@pytest.mark.parametrize("name", LISTS)
def test_changing_page_sizes_return_every_entry_exactly_once(hub, name: str) -> None:
    core, ids = hub
    tool, parameters = LISTS[name](ids)

    def read(sizes) -> list[str]:
        found, cursor = [], None
        for size in itertools.cycle(sizes):
            page = getattr(core, tool)(**parameters, limit=size, cursor=cursor)
            assert len(page["results"]) == size or page["pagination"]["next_cursor"] is None
            found += _identities(page)
            cursor = page["pagination"]["next_cursor"]
            if cursor is None:
                return found

    mixed = read((1, 7, 20, 3, 50))
    assert len(mixed) == len(set(mixed)) >= CALLS
    assert mixed == read((10,)) == read((100,))


def _graph_cell(core: RetrievalCore, ids: dict[str, str], role: Role, infer: Any, tmp_path: Path, **limits: Any):
    queries, turns = BUDGETS[role]
    values = dict(run_id=RUN_ID, manifest_sha256=core.manifest_sha256, role=role, tools=("find", "query_code_graph", "expand"),
                  indexes=("graph",), graph_scopes=(SCOPE,), entities=(ids["hub"], LEAD), max_queries=queries,
                  max_turns=turns, page_size=20, max_depth=3, max_result_bytes=None)
    cell = spec(manifest_sha256=core.manifest_sha256, role=role, evidence_set=(LEAD,), max_input_tokens=128_000,
                view=view_for(labels={"L1": LEAD, "S1": ids["hub"]}, packaged_refs=frozenset({LEAD, ids["hub"]}),
                              locator_paths=frozenset({"src/hub.c"})))
    return run_cell(cell, infer=infer, core=core, capability=capability(**{**values, **limits}),
                    receipts_root=tmp_path / "cells", validate_final=validate)


@pytest.mark.parametrize("mode", ("callers", "callees"))
@pytest.mark.parametrize("role", BUDGETS, ids=lambda role: role.value)
def test_a_cell_reads_a_graph_list_to_its_end_for_one_lookup(hub, tmp_path: Path, role: Role, mode: str) -> None:
    core, ids = hub
    asked = {"tool": "query_code_graph", "parameters": {"mode": mode, "subject": "S1", "depth": 1}}
    reader = ListReader(asked, cited=(LEAD,))
    outcome = _graph_cell(core, ids, role, reader, tmp_path, max_result_bytes=4_000)
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.gaps == ()
    read = read_identities(outcome, reader.rows())
    whole = core.query_code_graph(mode=mode, subject=ids["hub"], depth=1, limit=100)
    rest = core.query_code_graph(mode=mode, subject=ids["hub"], depth=1, limit=100,
                                 cursor=whole["pagination"]["next_cursor"])
    assert read == _identities(whole) + _identities(rest) and len(read) == CALLS
    assert [page["list_complete"] for page in reader.pages[0]] == [False] * (len(reader.pages[0]) - 1) + [True]
    assert outcome.counts["queries"] == 1 and len(reader.pages[0]) > 1


@pytest.mark.parametrize("role", BUDGETS, ids=lambda role: role.value)
def test_the_other_tools_results_on_a_line_come_on_one_page(hub, tmp_path: Path, role: Role) -> None:
    """A hunter has no grant for the whole index (``teams._cell``); the package names the file, not these results."""
    core, ids = hub
    reader = ListReader({"tool": "find", "parameters": {
        "kind": "tool_observation", "locator": {"path": "src/hub.c", "line": 9}}}, cited=(LEAD,))
    outcome = _graph_cell(core, ids, role, reader, tmp_path, tools=("find",), indexes=("observations",), graph_scopes=(),
                          read_view_sha256=None if role is Role.HYPOTHESIS_HUNTER else core.read_view_sha256)
    assert outcome.record.status is CellStatus.SUCCEEDED
    assert [(len(page["results"]), page["list_complete"], page["withheld_out_of_scope"]) for page in reader.pages[0]] \
        == [(3, True, 0)]
    assert {row["location"]["start_line"] for row in reader.rows()} == {9}


def test_an_answer_cut_by_its_bytes_goes_on_at_the_first_row_left_out(hub, tmp_path: Path) -> None:
    core, ids = hub
    asked = {"tool": "query_code_graph", "parameters": {"mode": "callers", "subject": "S1", "depth": 1, "limit": 20}}
    reader = ListReader(asked, cited=(LEAD,))
    outcome = _graph_cell(core, ids, Role.RED_TEAM_ANALYST, reader, tmp_path, max_result_bytes=2_000)
    assert outcome.record.status is CellStatus.SUCCEEDED
    read = read_identities(outcome, reader.rows())
    assert len(read) == len(set(read)) == CALLS
    first, *_ = pages = reader.pages[0]
    assert 1 <= len(first["results"]) < 20 and len({len(page["results"]) for page in pages}) > 1
    assert outcome.counts["queries"] == 1


@pytest.mark.parametrize("name", ("symbols", "words"))
def test_a_cells_only_first_request_brings_a_page_and_the_rest_of_the_list_through_the_cursor(
        hub, tmp_path: Path, name: str) -> None:
    core, ids = hub
    tool, parameters = LISTS[name](ids)
    whole = getattr(core, tool)(**parameters, limit=100)
    assert len(json.dumps(whole["results"])) > 2 * GREEDY_TOOL_MAX_RESPONSE_BYTES

    def read(folder: str, **limits: Any) -> tuple[ListReader, Any]:
        reader = ListReader({"tool": tool, "parameters": parameters}, cited=(LEAD,))
        return reader, _graph_cell(core, ids, Role.RED_TEAM_ANALYST, reader, tmp_path / folder,
                                   tools=("find", "search"), **limits)

    reader, outcome = read("pages")
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.counts["queries"] == 1
    assert max(len(json.dumps(page)) for page in reader.pages[0]) <= GREEDY_TOOL_MAX_RESPONSE_BYTES + 256
    found = read_identities(outcome, reader.rows())
    rest = getattr(core, tool)(**parameters, limit=100, cursor=whole["pagination"]["next_cursor"])
    assert found == _identities(whole) + _identities(rest)
    # A caller that sets its own limit for an answer keeps it.
    own, _ = read("own", max_result_bytes=65_536)
    assert len(json.dumps(own.pages[0][0])) > GREEDY_TOOL_MAX_RESPONSE_BYTES + 256


#: Entries of the inner list of each ``wide`` symbol, about 100 bytes each: only the third doesn't fit a page.
WIDE = (3, 4, 450, 5, 6)


@pytest.fixture(scope="module")
def wide(tmp_path_factory):
    rows = [EntityRecord(LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"wide": n}), f"wide:{n}", f"wide_{n}",
                         f"function wide_{n}", {"scope": {"scope_id": SCOPE},
                                                 "uses": [{"n": use, "text": "u" * 80} for use in range(count)]},
                         _span(n + 1, n * 10, n * 10 + 5, path="src/wide.c")) for n, count in enumerate(WIDE)]
    runs, _ids = build_graph_run(tmp_path_factory.mktemp("wide"), extra_shards=[(c.GRAPH_INDEX, "cpp-main.wide", rows, [])])
    return RetrievalCore(runs, RUN_ID), [row.identity.value for row in rows]


@pytest.mark.parametrize(("tool", "parameters"), [
    ("find", {"kind": "symbol"}), ("expand", {"label": "S1"})], ids=("list", "expand"))
def test_a_row_larger_than_a_page_comes_alone_and_whole(wide, tmp_path: Path, tool: str, parameters: dict[str, Any]) -> None:
    core, ids = wide
    reader = ListReader({"tool": tool, "parameters": parameters}, cited=(LEAD,))
    outcome = _graph_cell(core, {"hub": ids[2]}, Role.RED_TEAM_ANALYST, reader, tmp_path, tools=("find", "query_code_graph", "expand"))
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.gaps == ()
    rows = [row for row in reader.rows() if not isinstance(row, str)]
    uses = {row["identity"]: len(row["payload"]["uses"]) for row in rows if row["identity"] in ids}
    assert not any("shortened" in row for row in rows)
    if tool == "expand":
        assert uses == {ids[2]: WIDE[2]}
        return
    assert uses == dict(zip(ids, WIDE, strict=True)) and len(rows) == len({row["identity"] for row in rows})
    assert [len(page["results"]) for page in reader.pages[0] if len(json.dumps(page)) > GREEDY_TOOL_MAX_RESPONSE_BYTES + 256] == [1]


def test_every_other_list_tool_brings_a_page_and_goes_on_when_it_is_asked_first(tmp_path: Path) -> None:
    """``query_call_paths`` gave 87 rows, 634 KB and no cursor for one DDNet function."""
    notes = ["alternate_cpg: partial: frontier reached", "alternate_cpg: 3 calls without a target"]

    class Paths(FakeCore):
        run_id, read_view_sha256 = "2026-10-12-0001", "4" * 64

        def query_call_paths(self, *, limit: int = 100, cursor: str | None = None, **_other: Any) -> dict[str, Any]:
            first = int(cursor or 0)
            rows = [{"record_type": "cpg_path", "n": n, "hops": [{"path": "src/a.c", "text": "h" * 700}] * 10}
                    for n in range(87)]
            more = first + limit < len(rows)
            return {**self._envelope("query_call_paths", rows[first:first + limit]),
                    "pagination": {"next_cursor": str(first + limit) if more else None}, "truncated": more,
                    "coverage_gaps": notes}

    reader = ListReader({"tool": "query_call_paths", "parameters": {"source": SPAN}}, cited=(LEAD,))
    outcome = run(tmp_path, reader, core=Paths(), cell_spec=spec(max_input_tokens=1_000_000), cap=capability(
        tools=("query_call_paths",), indexes=("analysis",), max_result_bytes=None, page_size=100,
        read_view_sha256=Paths.read_view_sha256))
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.counts["queries"] == 1
    assert [row["n"] for row in reader.rows()] == list(range(87)) and reader.pages[0][0]["list_complete"] is False
    assert max(len(json.dumps(page)) for page in reader.pages[0]) <= DEFAULT_BATCH_TOOL_MAX_RESPONSE_BYTES + 256
    # That the list itself is incomplete is said once, on the first page; the pages after it say only that there is more.
    assert [(page["coverage_gaps"], page["gaps_truncated"]) for page in reader.pages[0]] \
        == [(notes, False)] + [([], True)] * (len(reader.pages[0]) - 1)


def test_expand_names_the_requests_that_bring_the_rows_it_left_out(hub, tmp_path: Path) -> None:
    core, ids = hub
    reader = ListReader({"tool": "expand", "parameters": {"label": "S1"}}, cited=(LEAD,))
    outcome = _graph_cell(core, ids, Role.INDEPENDENT_VERIFIER, reader, tmp_path)
    assert outcome.record.status is CellStatus.SUCCEEDED
    sites = set(read_identities(outcome, [row for row in reader.rows()
                                          if isinstance(row, str) or row["kind"] == "call_site"]))
    everything = set()
    for mode in ("callers", "callees"):
        cursor = None
        while True:
            page = core.query_code_graph(mode=mode, subject=ids["hub"], depth=1, limit=100, cursor=cursor)
            everything |= set(_identities(page))
            if (cursor := page["pagination"]["next_cursor"]) is None:
                break
    assert everything <= sites and len(everything) == 2 * CALLS
    assert reader.pages[0][0]["list_complete"] is False and outcome.counts["queries"] == 1


@pytest.mark.parametrize("role", BUDGETS, ids=lambda role: role.value)
def test_a_cell_can_list_the_calls_with_an_unknown_target_through_the_cursor_it_gets(tmp_path: Path, role: Role) -> None:
    """``parse`` has two callers; the answer names the calls whose target is unknown by their number only."""
    runs, ids, *_ = _run_with_clangd_partner(tmp_path, 60)
    core, seen = RetrievalCore(runs, RUN_ID), []

    def follow(reader: ListReader, _state: Any) -> list[dict[str, Any]]:
        seen.extend(pages[0] for pages in reader.pages)
        return [{"tool": "query_code_graph", "parameters": {
            "mode": "callers", "subject": "S1", "depth": depth, "cursor": answer["unknown_target_cursor"]}}
            for answer, depth in zip(seen, (1, 3), strict=True)]

    reader = ListReader({"tool": "query_code_graph", "parameters": {"mode": "callers", "subject": "S1"}},
                        {"tool": "expand", "parameters": {"label": "S1"}}, cited=(LEAD,), then=follow)
    outcome = _graph_cell(core, {"hub": ids["sym_parse"]}, role, reader, tmp_path, max_result_bytes=4_000)
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.gaps == ()
    callers, expanded = seen
    assert callers["list_complete"] and len(callers["results"]) == callers["totals"]["rows"] == 2
    assert "repeat this request with unknown_target_cursor" in callers["not_listed"]
    assert "send query_code_graph with mode callers, depth 3 and this subject" in expanded["not_listed"]
    everything = core.query_code_graph(mode="callers", subject=ids["sym_parse"], depth=2, limit=100)["results"]
    unknown = [row["identity"] for row in everything if row.get("closure_role")]
    for place, answer in ((2, callers), (3, expanded)):
        assert f"not in this list: {len(unknown)}." in answer["not_listed"]
        assert read_identities(outcome, reader.rows(place)) == unknown and len(reader.pages[place]) > 1
        assert all("have an unknown target" in page["columns"] and "not_listed" not in page for page in reader.pages[place])
    assert outcome.counts["queries"] == 4


def test_several_lists_are_read_side_by_side(hub, tmp_path: Path) -> None:
    core, ids = hub
    reader = ListReader(*({"tool": "query_code_graph", "parameters": {"mode": mode, "subject": "S1", "depth": 1}}
                          for mode in ("callers", "callees")), cited=(LEAD,))
    outcome = _graph_cell(core, ids, Role.INDEPENDENT_VERIFIER, reader, tmp_path)
    assert outcome.record.status is CellStatus.SUCCEEDED
    for place in (0, 1):
        read = read_identities(outcome, reader.rows(place))
        assert len(read) == len(set(read)) == CALLS
    assert outcome.counts["queries"] == 2


@pytest.mark.parametrize("role", BUDGETS, ids=lambda role: role.value)
def test_the_longest_ddnet_package_list_is_read_to_its_end_by_every_role(tmp_path: Path, role: Role) -> None:
    """Hunt package ``901fbfb5e397`` of DDNet run 2026-12-26-0002: 9,862 context entries, 494 pages of 20."""
    rows = tuple({"id": f"asr:dependency_package:{n:064x}", "kind": "dependency_package", "role": "dependency"}
                 for n in range(9_862))
    queries, turns = BUDGETS[role]
    reader = ListReader({"tool": "expand", "parameters": {"files": UNIT_CONTEXT_FILE, "offset": 0}}, cited=(LEAD,))
    outcome = run(tmp_path, reader, cell_spec=spec(role=role, view=view_for(files={UNIT_CONTEXT_FILE: rows}),
                                                   max_input_tokens=128_000),
                  cap=capability(role=role, tools=("find", "expand"), max_queries=queries, max_turns=turns,
                                 page_size=20, max_result_bytes=None))
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.gaps == ()
    assert reader.rows() == list(rows)
    last = reader.pages[0][-1]
    assert last["list_complete"] is True and last["next_offset"] is None and last["count"] == 9_862
    assert outcome.counts["queries"] == 1 and len(reader.pages[0]) > turns


def _listed_view(files: int, own: dict[str, tuple[tuple[int, int], ...]]):
    """A unit of ``files`` files with a tag on every tenth line, a dependency and an entry the package assessed."""
    entries = [{"ref": f"asr:tag_assignment:{file * 1000 + line:064x}", "kind": "tag_assignment", "role": "tag",
                "tag": f"cwe:{119 + line % 3}", "path": f"src/f{file}.c", "line": line}
               for file in range(files) for line in range(10, 310, 10)]
    entries += [{"ref": f"asr:tag_assignment:{10**7 + n:064x}", "kind": "tag_assignment", "role": "tag",
                 "tag": "gap:crosswalk-unmapped", "path": "src/far.c", "line": n} for n in range(1, 1_001)]
    entries += [{"ref": f"asr:dependency_package:{1:064x}", "kind": "dependency_package", "role": "dependency", "name": "zlib"},
                {"ref": f"asr:sink_site:{2:064x}", "kind": "sink_site", "role": "sink", "name": "network",
                 "control_assessment": {"state": "control_absent"}}]
    listing = list_context(entries, own)
    return entries, view_for(files={UNIT_CONTEXT_FILE: listing.rows}, own_lines=own, context_lines=listing.lines,
                             context_totals=listing.totals)


@pytest.mark.parametrize("role", BUDGETS, ids=lambda role: role.value)
def test_every_context_entry_can_be_read_from_the_grouped_list_for_one_lookup(tmp_path: Path, role: Role) -> None:
    entries, view = _listed_view(250, {"src/f7.c": ((1, 100),)})
    queries, turns = BUDGETS[role]

    def every_group(reader: ListReader, _state: Any) -> list[dict[str, Any]]:
        return [{"tool": "expand", "parameters": {"label": row.split(" | ")[0]}}
                for row in reader.rows() if row.startswith("U")]

    reader = ListReader({"tool": "expand", "parameters": {"files": UNIT_CONTEXT_FILE, "offset": 0}}, cited=(LEAD,),
                        then=every_group)
    outcome = run(tmp_path, reader, cell_spec=spec(role=role, view=view, max_input_tokens=2_000_000),
                  cap=capability(role=role, tools=("find", "expand"), max_queries=queries, max_turns=turns,
                                 page_size=20, max_result_bytes=None))
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.gaps == ()
    first, *others = reader.pages[0]
    assert first["totals"] == view.context_totals and first["totals"]["entries"] == len(entries)
    assert others and all(set(page["totals"]) == {"entries", "lines"} for page in others)
    assert first["count"] == len(view.context_lines) == len(reader.rows()) < len(entries) // 5
    # The package's own file comes first, line by line; behind the groups is every other entry.
    assert [row.split(" | ")[2] for row in reader.rows()[:30]] == [f"src/f7.c:{line}" for line in range(10, 310, 10)]
    single = [row for row in reader.rows() if not row.startswith("U")]
    behind = [row for place in range(1, len(reader.pages)) for row in reader.rows(place)]
    read = read_identities(outcome, [*single, *behind])
    assert len(read) == len(set(read)) and set(read) == {entry["ref"] for entry in entries}
    assert outcome.counts["queries"] == 1


def test_an_entry_from_a_group_can_be_cited_and_an_unknown_group_is_refused(tmp_path: Path) -> None:
    entries, view = _listed_view(3, {"src/f0.c": ((1, 400),)})
    group = next(line for line in view.context_lines if "count" in line)

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        if not request.transcript:
            turn = retrieve({"tool": "expand", "parameters": {"label": group["label"]}},
                            {"tool": "expand", "parameters": {"label": "U999"}})
        else:
            listed, unknown = request.transcript[-1]["responses"]
            assert unknown["status"] == "denied" and unknown["code"] == "unknown_label"
            assert listed["list_complete"] is True and len(listed["results"]) == group["count"]
            turn = final(listed["results"][-1].split(" | ")[0])
        return ModelResult({"schema": TURN_SCHEMA, **turn}, input_tokens=100, output_tokens=10)

    outcome = run(tmp_path, infer, cell_spec=spec(view=view), cap=capability(tools=("find", "expand")))
    assert outcome.record.status is CellStatus.SUCCEEDED, outcome.gaps
    last = view.files[UNIT_CONTEXT_FILE][group["start"] + group["count"] - 1]["ref"]
    assert last in json.dumps(outcome.receipt_paths[-1].read_text(encoding="utf-8"))


def test_expanding_an_entry_gives_what_only_the_package_records_about_it(tmp_path: Path) -> None:
    _entries, view = _listed_view(1, {"src/f0.c": ((1, 400),)})
    seen: list[dict[str, Any]] = []

    def infer(request: Any, *, timeout_seconds: int) -> ModelResult:
        if not request.transcript:
            turn = retrieve({"tool": "expand", "parameters": {"files": UNIT_CONTEXT_FILE}})
        elif not seen:
            page = request.transcript[-1]["responses"][0]
            label = next(row for row in page["results"] if "sink network" in row).split(" | ")[0]
            seen.append(page)
            turn = retrieve({"tool": "expand", "parameters": {"label": label}})
        else:
            seen.append(request.transcript[-1]["responses"][0])
            turn = final(LEAD)
        return ModelResult({"schema": TURN_SCHEMA, **turn}, input_tokens=100, output_tokens=10)

    outcome = run(tmp_path, infer, cell_spec=spec(view=view), cap=capability(tools=("find", "expand")))
    assert outcome.record.status is CellStatus.SUCCEEDED, outcome.gaps
    assert "control_absent" in json.dumps(seen[-1])


def test_results_of_one_scanner_are_read_to_the_end_nearest_first(hub) -> None:
    core, _ids = hub
    read = {}
    for own in ({}, {"src/hub.c": ((8, 8),)}):
        whole = core.query_observations(scanner="semgrep", limit=100, _cell_rows=1_000, _own_lines=own)
        assert whole["pagination"]["next_cursor"] is None and whole["list_totals"] == {
            "rows": CALLS + 3, "by_tool": {"semgrep": CALLS + 3}, "by_reported_severity": {"unknown": CALLS + 3}}
        found, cursor = [], None
        for room in itertools.cycle((1, 700, 6_000)):
            page = core.query_observations(scanner="semgrep", limit=20, cursor=cursor, _cell_bytes=room, _own_lines=own)
            assert page["results"] and page["one_line"] is True
            found += _identities(page)
            if (cursor := page["pagination"]["next_cursor"]) is None:
                break
        assert found == _identities(whole) and len(found) == len(set(found)) == CALLS + 3
        read[bool(own)] = whole["results"]
    assert [row["location"]["start_line"] for row in read[True]] == [9] * 3 + [1] * CALLS


def test_no_result_of_a_scanner_is_a_named_gap_and_never_an_empty_answer(hub) -> None:
    core, _ids = hub
    for asked in ({"_cell_bytes": 5_000}, {"limit": 20}):
        page = core.query_observations(scanner="cppcheck", **asked)
        assert page["results"] == [] and "not proof of absence" in page["coverage_gaps"][0]
    assert core.query_observations(scanner="cppcheck", _cell_bytes=5_000)["list_totals"]["other_scanners"] == {
        "semgrep": CALLS + 3, "codeql": 3}


def test_a_cell_is_told_each_time_that_a_scanner_has_no_result(hub, tmp_path: Path) -> None:
    core, ids = hub
    reader = ListReader(*({"tool": "query_observations", "parameters": {"scanner": name}} for name in ("cppcheck", "infer")))
    outcome = _graph_cell(core, ids, Role.HYPOTHESIS_HUNTER, reader, tmp_path, tools=("query_observations",),
                          indexes=("graph", "observations"))
    assert outcome.record.status is CellStatus.SUCCEEDED
    for (answer,) in reader.pages:
        assert answer["results"] == [] and "not proof of absence" in answer["coverage_gaps"][0]
        assert answer["totals"]["other_scanners"] == {"semgrep": CALLS + 3, "codeql": 3}


def test_a_short_list_of_tool_results_is_given_in_full(hub) -> None:
    core, _ids = hub
    page = core.query_observations(path="src/hub.c", start_line=9, _cell_bytes=20_000)
    assert len(page["results"]) == 3 and page["one_line"] is False
    assert all(row["payload"] for row in page["results"])


def test_reading_on_leaves_the_lookup_budget_for_other_questions(hub, tmp_path: Path) -> None:
    core, ids = hub
    callers = {"tool": "query_code_graph", "parameters": {"mode": "callers", "subject": "S1", "depth": 1}}

    class ThenAsks(ListReader):
        asked_after = False

        def __call__(self, request, *, timeout_seconds):
            result = super().__call__(request, timeout_seconds=timeout_seconds)
            if result.proposal["action"] == "final" and not self.asked_after:
                self.asked_after = True
                assert request.transcript[-1]["remaining_queries"] == 1
                self.sent, self.pages = [(1, {})], [*self.pages, []]
                self.sent = [(1, {"tool": "query_code_graph", "parameters": {
                    "mode": "callees", "subject": "S1", "depth": 1}})]
                return ModelResult({"schema": TURN_SCHEMA, **retrieve(self.sent[0][1])}, input_tokens=100, output_tokens=10)
            return result

    reader = ThenAsks(callers, cited=(LEAD,))
    outcome = _graph_cell(core, ids, Role.INDEPENDENT_VERIFIER, reader, tmp_path, max_queries=2, max_turns=3)
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.counts["queries"] == 2
    assert len(reader.rows(0)) == len(reader.rows(1)) == CALLS


def test_a_page_holds_as_many_rows_as_fit_and_never_none(hub) -> None:
    core, ids = hub
    asked = {"mode": "callers", "subject": ids["hub"], "depth": 3}
    whole, cursor = [], None
    while True:
        page = core.query_code_graph(**asked, limit=100, cursor=cursor)
        whole += _identities(page)
        if (cursor := page["pagination"]["next_cursor"]) is None:
            break
    found, sizes, cursor = [], [], None
    for room in itertools.cycle((1, 900, 5_000, 300)):
        page = core.query_code_graph(**asked, limit=100, cursor=cursor, _cell_bytes=room)
        assert page["results"] and page["list_totals"] == {
            "rows": 2 * CALLS, "by_depth": {"1": CALLS, "2": CALLS}, "unknown_target": 0}
        assert len(page["results"]) == 1 or sum(line_bytes(row, "callers") for row in page["results"]) <= room
        sizes.append(len(page["results"]))
        found += _identities(page)
        if (cursor := page["pagination"]["next_cursor"]) is None:
            break
    assert found == whole and len(found) == len(set(found)) == 2 * CALLS
    assert sizes[0] == 1 and sizes[2] > sizes[1] > sizes[3] > 0


def test_a_long_list_is_one_line_per_row_nearest_first(hub, tmp_path: Path) -> None:
    core, ids = hub
    reader = ListReader({"tool": "query_code_graph", "parameters": {"mode": "callers", "subject": "S1", "depth": 3}},
                        cited=(LEAD,))
    outcome = _graph_cell(core, ids, Role.BLUE_TEAM_REFUTER, reader, tmp_path)
    page, = reader.pages[0]
    assert page["totals"] == {"rows": 2 * CALLS, "by_depth": {"1": CALLS, "2": CALLS}, "unknown_target": 0}
    assert "expand(label=...)" in page["columns"]
    parts = [row.split(" | ") for row in page["results"]]
    assert {(name, place) for _, name, place, depth, _ in parts if depth == "depth 1"} \
        == {(f"peer_{n}", "src/hub.c:2") for n in range(CALLS)}
    assert [depth for *_, depth, _ in parts] == ["depth 1"] * CALLS + ["depth 2"] * CALLS
    assert len({label for label, *_ in parts}) == 2 * CALLS == len(set(read_identities(outcome, page["results"])))


@pytest.mark.parametrize("role", BUDGETS, ids=lambda role: role.value)
def test_every_line_of_a_list_can_be_expanded_after_the_last_query(hub, tmp_path: Path, role: Role) -> None:
    core, ids = hub

    def full_rows(reader: ListReader, state: Any) -> list[dict[str, Any]]:
        assert state["remaining_queries"] == 0 and state["continuations_only"] is True
        return [{"tool": "expand", "parameters": {"label": row.split(" | ")[0]}} for row in reader.rows()]

    reader = ListReader({"tool": "query_code_graph", "parameters": {"mode": "callees", "subject": "S1", "depth": 1}},
                        cited=(LEAD,), then=full_rows)
    outcome = _graph_cell(core, ids, role, reader, tmp_path, max_queries=1, max_turns=2)
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.counts["queries"] == 1
    shown = [pages[0]["results"][0] for pages in reader.pages[1:]]
    assert [row["identity"] for row in shown] == read_identities(outcome, reader.rows()) and len(shown) == CALLS
    assert {row["payload"]["result"]["callee"]["display"] for row in shown} == {f"peer_{n}" for n in range(CALLS)}


def test_the_second_expand_of_a_line_is_an_ordinary_query(hub, tmp_path: Path) -> None:
    core, ids = hub
    listed = {"tool": "query_code_graph", "parameters": {"mode": "callees", "subject": "S1", "depth": 1}}
    first, other = ({"tool": "expand", "parameters": {"label": label}} for label in ("Q1", "Q2"))
    requests = []

    def infer(request, *, timeout_seconds):
        requests.append(request)
        turn = [retrieve(listed), retrieve(first), retrieve(first, other), final(LEAD)][len(requests) - 1]
        return ModelResult({"schema": TURN_SCHEMA, **turn}, input_tokens=100, output_tokens=10)

    outcome = _graph_cell(core, ids, Role.INDEPENDENT_VERIFIER, infer, tmp_path, max_queries=3, max_turns=3)
    assert outcome.record.status is CellStatus.SUCCEEDED
    assert [request.transcript[-1]["remaining_queries"] for request in requests[1:]] == [2, 2, 1]
