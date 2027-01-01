"""The club starts with the areas closest to outside input, and leaves no area out because it has no known route."""
from __future__ import annotations

import pytest

from appsec_review.jobs.job_independent_review_club.area_input import (
    FROM_LOCAL, FROM_PASSED_ON, FROM_REMOTE, GROUPS, NO_KNOWN_ROUTE, NOT_COVERED, AreaInput, Way, by_outside_input, turns,
)
from appsec_review.jobs.job_independent_review_club.area_slices import split_file
from appsec_review.jobs.job_independent_review_club.coordination import ClubCoordinationStore
from appsec_review.jobs.job_independent_review_club.manager import _shown_area
from appsec_review.jobs.job_independent_review_club.message_handlers import MessageHandlers
from appsec_review.jobs.job_independent_review_club.same_source import FirstCopies, recorded_defines
from appsec_review.reachability import Edge, Function, Root
from appsec_review.retrieval.input_routes import NO_ROUTE
from appsec_review.review.independent_club import ComponentBoardItem, SelectionProvenance, SourceRange
from tests.reachability.test_reachability_core import build
from tests.unit.retrieval.test_input_routes_lookup import EDGES, FUNCTIONS, RECEIVE, _forget, function, publish  # noqa: F401


def input_order(*given) -> list[int]:
    return [at for at, _group in turns(*given)]


def area(name, *paths, ranges=()):
    return ComponentBoardItem(
        area_id=f"area_{name}", component_id=name, name=name, ownership="first_party", untagged_first_party=False,
        selection_provenance=next(iter(SelectionProvenance)), behavior_tags=(), available_sources=(), missing_sources=(),
        shared_boundaries=(), pii_metadata=(), entity_ids=(), graph_scopes=(), source_paths=paths,
        source_ranges=tuple(SourceRange(paths[0], *span) for span in ranges))


def ways(found):
    return [(way.group, way.distance, way.exact) for way in found.ways]


def reached(*ways):
    return AreaInput(ways=tuple(Way(*way) for way in ways), covered=True)


NETWORK, FILE, PASSED = (reached((group, 0)) for group in (FROM_REMOTE, FROM_LOCAL, FROM_PASSED_ON))
NONE, OTHER = AreaInput(covered=True), AreaInput()


@pytest.fixture
def board(tmp_path):
    functions = [*FUNCTIONS, function("lonely", 1, "src/lonely.c"), function("far", 5, "src/far.c")]
    store = build(tmp_path / "server.sqlite", [*EDGES, Edge("check", "far", "direct_call", "src/auth.c", 24)], (RECEIVE,),
                  functions=functions, name="server")
    publish(tmp_path, [store])
    return tmp_path


def counts(known, order, length):
    chosen = [known[at].group for at in order[:length]]
    return [chosen.count(group) for group in GROUPS]


def test_each_kind_of_area_has_its_share_wherever_the_list_is_cut():
    known = [*[NONE] * 60, *[PASSED] * 60, *[FILE] * 60, *[NETWORK] * 60]
    order = input_order(known)
    assert sorted(order) == list(range(240))
    assert [counts(known, order, length) for length in (1, 10, 40, 100)] == [[1, 0, 0, 0, 0], [6, 2, 1, 1, 0], [24, 8, 4, 4, 0], [60, 20, 10, 10, 0]]
    for length in range(1, 241):
        network, file, passed, none, _other = counts(known, order, length)
        assert network == 60 or network >= length * 6 // 10 - 1 and file >= length * 2 // 10 - 1 and passed >= length // 10 - 1
        assert none <= min(file, passed) or none > 0 and file == passed == 60


def test_areas_with_passed_on_data_come_before_those_without_a_route_at_every_cut():
    known = [*[NONE] * 60, *[PASSED] * 60, *[NETWORK] * 60]
    order = input_order(known)
    assert counts(known, order, 40) == [30, 0, 5, 5, 0]
    for length in range(1, 181):
        _network, _file, passed, none, _other = counts(known, order, length)
        assert passed >= none or passed == 60


@pytest.mark.parametrize(("network", "file", "passed", "none", "other", "wanted"), [
    (60, 10, 10, 20, 900, [3, 1, 0, 0, 36]),        # the index of the main build is missing
    (60, 10, 10, 20, 100, [12, 4, 2, 2, 20]),
    (60, 0, 0, 0, 20, [30, 0, 0, 0, 10]),
    (0, 0, 0, 60, 60, [0, 0, 0, 20, 20]),
    (60, 60, 60, 60, 0, [24, 8, 4, 4, 0]),
])
def test_areas_that_no_build_covers_get_their_part_of_the_list(network, file, passed, none, other, wanted):
    known = [*[NETWORK] * network, *[FILE] * file, *[PASSED] * passed, *[NONE] * none, *[OTHER] * other]
    order = input_order(known)
    assert sorted(order) == list(range(len(known)))
    assert counts(known, order, 40) == wanted
    assert [counts(known, order, length)[4] for length in range(1, len(known) + 1)] == [
        length * other // len(known) for length in range(1, len(known) + 1)]


def test_without_anything_measured_the_order_stays():
    assert input_order([OTHER] * 3) == input_order([NONE] * 3) == [0, 1, 2] and input_order([NETWORK, NETWORK]) == [0, 1] and input_order([]) == []


def test_a_file_reader_keeps_its_early_place_if_the_network_gets_there_from_far_off():
    both = reached((FROM_REMOTE, 14), (FROM_LOCAL, 0))
    known = [*[reached((FROM_REMOTE, 1))] * 30, both, *[reached((FROM_LOCAL, 7))] * 5]
    assert input_order(known).index(30) < 5 and sorted(input_order(known)) == list(range(36))
    # The other way round it's the network that puts the area first.
    assert input_order([NETWORK, *[FILE] * 9, reached((FROM_REMOTE, 1), (FROM_LOCAL, 9))]).index(10) < 4


def test_an_established_way_comes_before_a_possible_one_then_a_short_one_and_only_then_the_exposure_decides():
    known = [reached((FROM_REMOTE, calls, exact)) for calls, exact in ((1, False), (4, True), (0, True), (1, True), (1, True))]
    assert input_order(known, [(0,), (1,), (9,), (5,), (2,)]) == [2, 4, 3, 1, 0]


def test_a_function_that_is_called_from_everywhere_counts_as_further_from_the_input():
    known = [reached((FROM_REMOTE, calls, True, callers)) for calls, callers in ((1, 250), (1, 12), (1, 9), (2, 3), (3, 1), (0, 250))]
    assert input_order(known) == [5, 2, 1, 3, 0, 4]


def test_one_place_that_leads_everywhere_takes_turns_with_the_others():
    known = [*[reached((FROM_REMOTE, 1, True, 1, "hub"))] * 5, *(reached((FROM_REMOTE, 1, True, 1, name)) for name in ("a", "b"))]
    assert input_order(known, [(0,)] * 5 + [(1,)] * 2) == [0, 5, 6, 1, 2, 3, 4]


def test_every_second_turn_of_the_remote_kind_goes_to_a_declared_message_handler_even_without_a_route():
    handler, reached_handler = (AreaInput(ways=found.ways, covered=True, handles_messages=True) for found in (NONE, reached((FROM_REMOTE, 7))))
    order = turns([*[NETWORK] * 6, handler, reached_handler])
    assert [at for at, _kind in order] == [7, 0, 6, 1, 2, 3, 4, 5] and dict(order)[6] == FROM_REMOTE


MESSAGES = ("Buy", "Sell", "Move")
LISTED = "".join(f"MSG_TO_SERVER({name}Msg)\n" for name in MESSAGES)
HANDLING = "".join(f"void {name}Msg::Execute() {{\n  Apply(id);\n}}\n" for name in MESSAGES)


@pytest.mark.parametrize(("listed", "wanted"), [(LISTED, {1, 3}), ("int limit;\n", set())], ids=["a message list", "no list"])
def test_only_areas_with_lines_of_a_declared_message_handler_are_marked(tmp_path, listed, wanted):
    sources = {"src/list.inl": listed, "src/shop.cpp": HANDLING + "int Total() {\n  return 1;\n}\n"}
    functions = [*(Function(f"{name}Msg::Execute", f"{name}Msg::Execute", "src/shop.cpp", 3 * at + 1, 3 * at + 3, True, False)
                   for at, name in enumerate(MESSAGES)), Function("Total", "Total", "src/shop.cpp", 10, 12, True, False)]
    publish(tmp_path, [build(tmp_path / "server.sqlite", [], (), functions=functions, name="server")])
    messages = MessageHandlers(lambda path: sources[path].splitlines())
    for path, text in sources.items():
        messages.see(path, text.splitlines())
    items = [area("list", "src/list.inl"), area("whole", "src/shop.cpp"), area("total", "src/shop.cpp", ranges=[(10, 12)]),
             area("sell", "src/shop.cpp", ranges=[(5, 5)])]
    _ordered, known, _gaps = by_outside_input(tmp_path, items, messages=messages)
    assert {at for at, item in enumerate(items) if known[item.area_id].handles_messages} == wanted


def test_each_area_says_where_input_enters_or_how_it_gets_there_or_that_nothing_is_known(board):
    items = [area("web", "web/index.js"), area("lonely", "src/lonely.c"), area("far", "src/far.c"),
             area("auth", "src/auth.c"), area("net", "src/net/socket.c")]
    ordered, known, gaps = by_outside_input(board, items)
    assert [item.name for item in ordered] == ["net", "auth", "far", "lonely", "web"] and not gaps
    assert {name: ways(found) for name, found in known.items()} == {
        "area_net": [(FROM_REMOTE, 0, True)], "area_auth": [(FROM_REMOTE, 2, True)], "area_far": [(FROM_REMOTE, 3, True)],
        "area_lonely": [], "area_web": []}
    assert [known[name].ways[0].start for name in ("area_net", "area_auth")] == ["src/net/socket.c", "receive (src/net/socket.c)"]
    hints = {item.name: item.outside_input[0] for item in ordered}
    assert hints["net"] == ("Outside input enters this area at 1 known place(s): network input in receive "
                            "(src/net/socket.c:12). Others can exist.")
    assert hints["auth"] == ("Nearest known route of outside input, 2 step(s): from network input in receive (src/net/socket.c:12) "
                             "to authenticate (src/auth.c:1); every step is exact. Others can exist.")
    assert "not every step is established" in hints["far"]
    assert hints["lonely"].endswith(NO_ROUTE)
    assert hints["web"].startswith("No index of outside-input routes covers this area") and "Nothing is known" in hints["web"]


def test_an_area_of_a_build_without_an_index_is_not_said_to_be_in_no_build(tmp_path):
    publish(tmp_path, [build(tmp_path / "server.sqlite", EDGES, (RECEIVE,), functions=FUNCTIONS, name="server",
                             build_files=("src/auth.c", "src/net/socket.c", "src/net/limits.h"))],
            gaps=["input routes: there is no index for the build client of client"])
    ordered, _known, gaps = by_outside_input(tmp_path, [area("client", "client/view.cpp"), area("limits", "src/net/limits.h")])
    hints = {item.name: item.outside_input[0] for item in ordered}
    assert "can be missing for a build" in hints["client"] and "is in one" not in hints["client"] and "build client" in gaps[0]
    # A header without a function is in the build all the same.
    assert hints["limits"].startswith("No route of outside input to this area is known") and hints["limits"].endswith(NO_ROUTE)


@pytest.mark.parametrize("build_files", [(), ("src/auth.c", "src/net/socket.c")], ids=["older store", "store with its files"])
def test_a_file_that_the_index_only_knows_as_left_out_of_the_build_is_not_covered(tmp_path, build_files):
    publish(tmp_path, [build(tmp_path / "server.sqlite", EDGES, (RECEIVE,), functions=FUNCTIONS, name="server", build_files=build_files,
                             gaps=[("source_file_not_compiled", "", path) for path in ("tool/Main.cs", "src/other_platform.c")])])
    _ordered, known, _gaps = by_outside_input(tmp_path, [area("tool", "tool/Main.cs"), area("other", "src/other_platform.c"),
                                                         area("auth", "src/auth.c")])
    assert {name: found.group for name, found in known.items()} == {
        "area_tool": NOT_COVERED, "area_other": NOT_COVERED, "area_auth": FROM_REMOTE}


def test_a_long_function_that_was_cut_has_its_input_in_the_part_with_the_place(tmp_path):
    path, lines = "src/server.c", ["void on_message(int peer) {", *["    step(peer, buffer, sizeof buffer, state);  // one of many"] * 1198, "}"]
    long_one = Function("on_message", "on_message", path, 1, 1200, True, False)
    entry = Root("on_message", "untrusted_input", source="network", detail="recv, argument 1", path=path, line=900)
    publish(tmp_path, [build(tmp_path / "server.sqlite", [Edge("on_message", "check", "direct_call", path, 950)], (entry,),
                             functions=[*FUNCTIONS, long_one], name="server")])
    parts = split_file(path, lines, [(1, 1200)], [(1, 1200)])
    assert len(parts) > 2
    items = [area(f"part{at}", path, ranges=[(part.start_line, part.end_line)]) for at, part in enumerate(parts)]
    ordered, known, _gaps = by_outside_input(tmp_path, items)
    assert {(found.group, found.distance) for found in known.values()} == {(FROM_REMOTE, 0)}
    for item in ordered:
        (part,), hint = item.source_ranges, item.outside_input[0]
        assert "(src/server.c:900)" in hint
        assert hint.startswith("Outside input enters this area" if part.start_line <= 900 <= part.end_line else "A part of a function")


def test_the_nearest_route_is_named_and_an_exact_one_next_to_it(tmp_path):
    edges = [*EDGES, Edge("receive", "authenticate", "pointer_call", "src/net/socket.c", 16)]
    publish(tmp_path, [build(tmp_path / "server.sqlite", edges, (RECEIVE,), functions=FUNCTIONS, name="server")])
    (item,), known, _gaps = by_outside_input(tmp_path, [area("auth", "src/auth.c")])
    assert item.outside_input == (
        "Nearest known route of outside input, 1 step(s): from network input in receive (src/net/socket.c:12) to authenticate "
        "(src/auth.c:1); not every step is established. Another one, 2 step(s) from network input in receive (src/net/socket.c:12), "
        "is exact in every step. Others can exist.",)
    # The order counts the established one.
    assert ways(known["area_auth"]) == [(FROM_REMOTE, 2, True)]


def test_an_area_that_reads_a_file_also_says_how_the_network_gets_there(tmp_path):
    reads = Root("check", "untrusted_input", source="file", detail="fread, argument 0", path="src/auth.c", line=22)
    publish(tmp_path, [build(tmp_path / "server.sqlite", EDGES, (RECEIVE, reads), functions=FUNCTIONS, name="server")])
    (item,), known, _gaps = by_outside_input(tmp_path, [area("auth", "src/auth.c")])
    assert ways(known["area_auth"]) == [(FROM_REMOTE, 2, True), (FROM_LOCAL, 0, True)]
    assert "file input in check" in item.outside_input[0] and "network input in receive" in item.outside_input[1]


def test_an_area_that_is_a_part_of_a_file_gets_only_what_is_known_of_its_lines(board):
    first, second = area("first", "src/auth.c", ranges=[(1, 15)]), area("second", "src/auth.c", ranges=[(35, 60)])
    ordered, known, _gaps = by_outside_input(board, [second, first])
    assert [known[item.area_id].group for item in ordered] == [FROM_REMOTE, NO_KNOWN_ROUTE] and [item.name for item in ordered] == ["first", "second"]
    assert NO_ROUTE in ordered[1].outside_input[0]


def test_a_place_in_a_hidden_file_is_not_named(tmp_path):
    start = Root("AGENTS", "untrusted_input", source="network", detail="recv, argument 1", path="AGENTS.md", line=2)
    publish(tmp_path, [build(tmp_path / "server.sqlite", [Edge("AGENTS", "check", "direct_call", "AGENTS.md", 2)], (start,),
                             functions=FUNCTIONS, name="server")])
    ordered, _routed, _gaps = by_outside_input(tmp_path, [area("auth", "src/auth.c")])
    assert "AGENTS" not in ordered[0].outside_input[0] and "not shown to reviewers" in ordered[0].outside_input[0]


def test_without_the_index_the_order_stays_and_the_gap_is_named(tmp_path):
    items = [area("b", "src/auth.c"), area("a", "src/net/socket.c")]
    ordered, known, gaps = by_outside_input(tmp_path, items)
    assert ordered == items and not known and "job_input_route_index has not finished" in gaps[0]
    # Nothing is missing for a target without C and C++.
    assert by_outside_input(tmp_path, [area("web", "web/index.js")])[2] == []


def test_the_hint_reaches_the_store_of_the_teams_and_their_turns(board, tmp_path):
    ordered, _routed, _gaps = by_outside_input(board, [area("auth", "src/auth.c")])
    store = ClubCoordinationStore(tmp_path / "club.sqlite", run_id="2026-12-26-8101", attempt_id="attempt_0001")
    store.seed_board(ordered)
    (row,) = store.list_board()
    assert list(row["outside_input"]) == list(ordered[0].outside_input)
    assert _shown_area(store.get_board_item("area_auth"))["outside_input"] == list(ordered[0].outside_input)


def test_areas_that_repeat_the_source_of_an_earlier_one_come_after_all_others_of_every_kind():
    #  Two copies of six files with network input, and two areas of each other kind.
    known = [*[NETWORK] * 12, FILE, FILE, PASSED, PASSED, NONE, NONE]
    items = [*(area(f"{project}{at}", f"src/{at}.c") for project in "ab" for at in range(6)), *(area(f"o{at}", f"src/o{at}.c") for at in range(6))]
    order = input_order(known, None, FirstCopies(items).take)
    assert sorted(order) == list(range(18)) and order[12:] == list(range(6, 12))
    assert counts(known, order, 6) == [3, 1, 1, 1, 0]
    #  The copies take turns by kind as well.
    copied = input_order([NETWORK, NONE] * 2, None, FirstCopies([area(str(at), f"src/{at % 2}.c") for at in range(4)]).take)
    assert copied == [0, 1, 2, 3]


def test_the_area_with_all_the_lines_can_also_be_behind_without_an_index(tmp_path):
    items = [area("one", "src/auth.c"), area("again", "src/auth.c"), area("two", "src/net/socket.c")]
    copies = FirstCopies(items)
    ordered, known, _gaps = by_outside_input(tmp_path, items, copies=copies)
    assert [item.name for item in ordered] == ["one", "two", "again"] and not known
    assert copies.same_as == {"area_again": "area_one"}


@pytest.mark.parametrize(("first", "second", "repeats"), [
    (area("x", "a.c", "b.c"), area("y", "b.c"), True),
    (area("x", "b.c"), area("y", "a.c", "b.c"), False),
    (area("x", "a.c"), area("y", "a.c", ranges=[(5, 9)]), True),
    (area("x", "a.c", ranges=[(5, 9)]), area("y", "a.c"), False),
    (area("x", "a.c", ranges=[(1, 50), (70, 99)]), area("y", "a.c", ranges=[(1, 20), (70, 99)]), True),
    (area("x", "a.c", ranges=[(1, 50)]), area("y", "a.c", ranges=[(40, 60)]), False),
    (area("x", "a.c", ranges=[(1, 50)]), area("y", "a.c", ranges=[(2, 3), (60, 61)]), False),
    (area("x", "a.c", ranges=[(7, 7, 1, 90)]), area("y", "a.c", ranges=[(7, 7, 91, 180)]), False),
    (area("x", "a.c", ranges=[(7, 7, 1, 90)]), area("y", "a.c", ranges=[(7, 7)]), False),
    (area("x"), area("y"), False),
])
def test_only_an_area_with_all_lines_in_one_earlier_area_is_a_repeat(first, second, repeats):
    copies = FirstCopies([first, second])
    assert copies.take(0) and copies.take(1) is not repeats
    assert copies.same_as == ({"area_y": "area_x"} if repeats else {})


def compiled(path, *tokens):
    return {"source_inputs": [f"target:{path}"],
            "command_facts": [{"ordered_tokens": [{"kind": kind, "safe_value": value} for kind, value in tokens]}]}


def test_both_areas_say_that_their_source_is_the_same_and_whether_the_defines_differ(tmp_path):
    items = [area("one", "a.c", "b.c"), area("again", "a.c", "b.c"), area("plain", "c.c"), area("more", "c.c"), area("own", "d.c")]
    defines = recorded_defines([
        compiled("a.c", ("define", "/DSERVER=1"), ("warning", "/W4")), compiled("a.c", ("define", "/DCLIENT=1")),
        compiled("c.c", ("define", "/DSERVER=1"), ("warning", "/W4")), compiled("c.c", ("define", "-DSERVER=1"))])
    copies = FirstCopies(items, defines)
    assert [copies.take(at) for at in range(5)] == [True, False, True, False, True]
    one, again, plain, more, own = copies.noted(items)
    assert "1 later area(s) have the same source lines" in one.same_source[0]
    assert "also in area_one (one)" in again.same_source[0]
    assert one.same_source[1] == again.same_source[1] and "different defines for 1 of its 2 file(s), such as a.c" in one.same_source[1]
    assert plain.same_source[1] == more.same_source[1] and "doesn't prove" in plain.same_source[1]
    assert own.same_source == () and "same_source" not in own.to_dict()
    store = ClubCoordinationStore(tmp_path / "club.sqlite", run_id="2026-12-26-8101", attempt_id="attempt_0001")
    store.seed_board([again])
    assert list(store.list_board()[0]["same_source"]) == list(again.same_source)
    assert _shown_area(store.get_board_item("area_again"))["same_source"] == list(again.same_source)
