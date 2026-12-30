"""Questions about places that the network reaches come first, and what a limit leaves out is named."""
from __future__ import annotations

from appsec_review.owasp_workbench.engine import admit_batches
from appsec_review.owasp_workbench.network_order import (
    MAY_BE_NETWORK, NETWORK, NO_BUILD, OTHER_INPUT, UNKNOWN, batches_by_reach, count_by_reach, keep_first, places_by_reach)
from appsec_review.reachability import Root

from .test_program_callers import CHECK, WAY, stores  # noqa: F401

PARSE, SERVE, FORWARD, TOOL = ("src/loader.cpp", 1, 7), ("src/serve.cpp", 1, 5), ("src/serve.cpp", 6, 9), ("src/serve.cpp", 10, 12)
NAMES = {PARSE: "Loader::parse", SERVE: "Server::serve", FORWARD: "Server::forward", TOOL: "Tool::check"}
ELSEWHERE = ("src/other.cpp", 1, 3)


def package(control, *places, row="row", component="one"):
    return {"standard": "ASVS", "row_id": row, "control": {"id": control}, "component": {"component_id": component},
            "routing_context": [], "proof_obligations": [
                {"obligation_id": f"{row}-{number}", "supported": True, "evidence_ids": [], "subject": {
                    "name": NAMES.get(place, "other"), "locator": {"path": place[0], "lines": list(place[1:])}}}
                for number, place in enumerate(places)]}


def test_a_shown_way_comes_before_a_possible_one_and_unknown_places_stay(stores) -> None:  # noqa: F811
    packages = [package("V1.2.5", TOOL, PARSE, FORWARD, SERVE, ELSEWHERE)]
    way = (WAY[0], WAY[1]._replace(kind="pointer_call"), CHECK)
    ranks = places_by_reach(packages, stores(*way))
    assert ranks == {SERVE: NETWORK, FORWARD: NETWORK, PARSE: MAY_BE_NETWORK, TOOL: UNKNOWN, ELSEWHERE: NO_BUILD}
    # A store that is missing could know a way, so its absence says nothing about a function.
    assert places_by_reach(packages, stores(*way, gaps=("a build has no store",)))[ELSEWHERE] == UNKNOWN
    assert set(places_by_reach(packages, None).values()) == {UNKNOWN}


def test_input_from_elsewhere_comes_after_the_network_and_a_declared_handler_counts_as_possible(stores) -> None:  # noqa: F811
    known = stores(*WAY, roots=(Root("serve", "untrusted_input", source="file", detail="read"),))
    ranks = places_by_reach([package("V1.2.5", SERVE, TOOL)], known, {TOOL})
    assert ranks == {SERVE: OTHER_INPUT, TOOL: MAY_BE_NETWORK}


def test_the_batch_with_the_nearest_place_is_admitted_first() -> None:
    packages = {"a": [package("V1.4.1", TOOL)], "b": [package("V16.2.5", SERVE)], "c": [package("V8.2.1", ELSEWHERE)]}
    near = batches_by_reach(packages, {TOOL: UNKNOWN, SERVE: NETWORK, ELSEWHERE: NO_BUILD})
    batches = [{"batch_id": name} for name in packages]
    assert near == {"a": UNKNOWN, "b": NETWORK, "c": NO_BUILD}
    assert admit_batches(batches, packages, 1, near) == {"b"} and admit_batches(batches, packages, 2, near) == {"a", "b"}
    assert admit_batches(batches, packages, 1) != {"b"}  # Without the order, logging comes last.


def test_a_limit_keeps_the_nearest_places_and_names_the_others() -> None:
    first, second = package("V1.4.1", TOOL, SERVE, row="first"), package("V1.4.2", PARSE, ELSEWHERE, row="second")
    copy = package("V1.4.1", TOOL, row="copy", component="two")
    copy["proof_obligations"][0].update(supported=False, not_asked={"row_id": "first", "obligation_id": "first-0"})
    ranks, packages = {SERVE: NETWORK, PARSE: MAY_BE_NETWORK, TOOL: UNKNOWN, ELSEWHERE: NO_BUILD}, [first, second, copy]
    assert keep_first(packages, ranks, 0) == {} == keep_first(packages, ranks, 4)
    assert keep_first(packages, ranks, 2) == {"V1.4.1": 1, "V1.4.2": 1}
    assert [[item["supported"] for item in value["proof_obligations"]] for value in packages] == [
        [False, True], [True, False], [False]]
    left = first["proof_obligations"][0]
    assert left["not_asked"] == {"why": "max_questions", "limit": 2} and "not checked" in left["reason"]
    # The component that would have taken this answer has none either.
    assert copy["proof_obligations"][0]["not_asked"] == left["not_asked"]
    assert count_by_reach([first, second], ranks) == {
        "network": {"asked": 1, "not_checked": 0}, "possibly_network": {"asked": 1, "not_checked": 0},
        "unknown": {"asked": 0, "not_checked": 1}, "in_no_reviewed_build": {"asked": 0, "not_checked": 1}}
