"""The club starts with the areas closest to outside input, and leaves no area out because it has no known route."""
from __future__ import annotations

import pytest

from appsec_review.jobs.job_independent_review_club.area_input import AreaInput, by_outside_input, input_order
from appsec_review.jobs.job_independent_review_club.coordination import ClubCoordinationStore
from appsec_review.jobs.job_independent_review_club.manager import _shown_area
from appsec_review.reachability import Edge, Root
from appsec_review.retrieval.input_routes import NO_ROUTE
from appsec_review.review.independent_club import ComponentBoardItem, SelectionProvenance, SourceRange
from tests.reachability.test_reachability_core import build
from tests.unit.retrieval.test_input_routes_lookup import EDGES, FUNCTIONS, RECEIVE, _forget, function, publish  # noqa: F401


def area(name, *paths, ranges=()):
    return ComponentBoardItem(
        area_id=f"area_{name}", component_id=name, name=name, ownership="first_party", untagged_first_party=False,
        selection_provenance=next(iter(SelectionProvenance)), behavior_tags=(), available_sources=(), missing_sources=(),
        shared_boundaries=(), pii_metadata=(), entity_ids=(), graph_scopes=(), source_paths=paths,
        source_ranges=tuple(SourceRange(paths[0], *span) for span in ranges))


NEAR, FAR_OFF = AreaInput(distance=(0, 0), covered=True), AreaInput(distance=(5, 5), covered=True)
PASSED = AreaInput(distance=(0xFFFFFFFF, 0), covered=True)
NONE, OTHER = AreaInput(covered=True), AreaInput()


@pytest.fixture
def board(tmp_path):
    functions = [*FUNCTIONS, function("lonely", 1, "src/lonely.c"), function("far", 5, "src/far.c")]
    store = build(tmp_path / "server.sqlite", [*EDGES, Edge("check", "far", "direct_call", "src/auth.c", 24)], (RECEIVE,),
                  functions=functions, name="server")
    publish(tmp_path, [store])
    return tmp_path


def test_areas_are_ordered_by_distance_and_keep_their_order_at_the_same_one():
    assert input_order([PASSED, FAR_OFF, NEAR, FAR_OFF, NEAR]) == [2, 4, 1, 3, 0]


@pytest.mark.parametrize("missing", [NONE, OTHER])
def test_areas_without_a_known_route_have_their_share_at_every_length_of_the_list(missing):
    known = [FAR_OFF] * 12 + [missing] * 4
    order = input_order(known)
    assert sorted(order) == list(range(16))
    for length in range(1, 17):
        assert sum(known[at] is missing for at in order[:length]) == length // 4
    # With a cap of one or two the closest area is still there.
    assert order[0] == 0


def test_areas_that_no_build_covers_keep_their_part_of_the_list():
    known = [NEAR] * 4 + [OTHER] * 12
    order = input_order(known)
    for length in range(1, 17):
        assert sum(known[at] is OTHER for at in order[:length]) == length * 3 // 4
    assert input_order([OTHER, NONE, OTHER]) == [0, 1, 2] and input_order([NEAR, NEAR]) == [0, 1] and input_order([]) == []


def test_each_area_says_where_input_enters_or_how_it_gets_there_or_that_nothing_is_known(board):
    items = [area("web", "web/index.js"), area("lonely", "src/lonely.c"), area("far", "src/far.c"),
             area("auth", "src/auth.c"), area("net", "src/net/socket.c")]
    ordered, routed, gaps = by_outside_input(board, items)
    assert [item.name for item in ordered] == ["net", "auth", "far", "web", "lonely"] and not gaps
    assert routed == {"area_net", "area_auth", "area_far"}
    hints = {item.name: item.outside_input[0] for item in ordered}
    assert hints["net"] == ("Outside input enters this area at 1 known place(s): network input in receive "
                            "(src/net/socket.c:12). Others can exist.")
    assert hints["auth"] == ("Nearest known route of outside input, 2 step(s): from network input in receive (src/net/socket.c:12) "
                             "to authenticate (src/auth.c:1); every step is exact. Others can exist.")
    assert "not every step is established" in hints["far"]
    assert hints["lonely"].endswith(NO_ROUTE)
    assert "C and C++ builds only" in hints["web"] and "Nothing is known" in hints["web"]


def test_an_area_that_is_a_part_of_a_file_gets_only_what_is_known_of_its_lines(board):
    first, second = area("first", "src/auth.c", ranges=[(1, 15)]), area("second", "src/auth.c", ranges=[(35, 60)])
    ordered, routed, _gaps = by_outside_input(board, [second, first])
    assert routed == {"area_first"} and [item.name for item in ordered] == ["first", "second"]
    assert NO_ROUTE in ordered[1].outside_input[0]


def test_a_place_in_a_hidden_file_is_not_named(tmp_path):
    start = Root("AGENTS", "untrusted_input", source="network", detail="recv, argument 1", path="AGENTS.md", line=2)
    publish(tmp_path, [build(tmp_path / "server.sqlite", [Edge("AGENTS", "check", "direct_call", "AGENTS.md", 2)], (start,),
                             functions=FUNCTIONS, name="server")])
    ordered, _routed, _gaps = by_outside_input(tmp_path, [area("auth", "src/auth.c")])
    assert "AGENTS" not in ordered[0].outside_input[0] and "not shown to reviewers" in ordered[0].outside_input[0]


def test_without_the_index_the_order_stays_and_the_gap_is_named(tmp_path):
    items = [area("b", "src/auth.c"), area("a", "src/net/socket.c")]
    ordered, routed, gaps = by_outside_input(tmp_path, items)
    assert ordered == items and not routed and "job_input_route_index has not finished" in gaps[0]
    # Nothing is missing for a target without C and C++.
    assert by_outside_input(tmp_path, [area("web", "web/index.js")])[2] == []


def test_the_hint_reaches_the_store_of_the_teams_and_their_turns(board, tmp_path):
    ordered, _routed, _gaps = by_outside_input(board, [area("auth", "src/auth.c")])
    store = ClubCoordinationStore(tmp_path / "club.sqlite", run_id="2026-12-26-8101", attempt_id="attempt_0001")
    store.seed_board(ordered)
    (row,) = store.list_board()
    assert list(row["outside_input"]) == list(ordered[0].outside_input)
    assert _shown_area(store.get_board_item("area_auth"))["outside_input"] == list(ordered[0].outside_input)
