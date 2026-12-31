"""The question a finding or a proof asks: what does this line do to memory, and can I trust an empty answer?"""

from __future__ import annotations

from appsec_review.memory_introspection.lookup import FOUND, NOT_COVERED, NOTHING_FOUND, MemoryLookup
from appsec_review.memory_introspection.records import MemoryRecords

from .support import line_of, records


def lookup(found: MemoryRecords) -> MemoryLookup:
    return MemoryLookup(found.operations, found.wrappers, found.allocators, found.disagreements, found.coverage)


def test_a_line_gives_its_operation_roles_chain_and_allocator() -> None:
    answer = lookup(records(("allocators",))).at("allocators.cpp", line_of("allocators.cpp", "delete player"))
    assert answer["state"] == FOUND and answer["coverage"].startswith("compiled")
    operation, = answer["operations"]
    assert (operation["operation"], operation["chain"]) == ("release", ["Player::operator delete"])
    assert [role["role"] for role in operation["roles"]] == ["released"]
    pool, = answer["allocators"]
    assert pool["kind"] == "fixed_pool" and pool["lifetime_ends"] == ["individual_release", "slot_reuse"]


def test_a_line_inside_an_allocator_names_that_allocator() -> None:
    answer = lookup(records(("allocators",))).at("allocators.cpp", line_of("allocators.cpp", "~Arena()"))
    assert {(part["allocator"], part["part"]) for part in answer["allocator_functions"]} == {("arena:Arena::current", "release_all")}


def test_silence_means_something_only_where_there_is_evidence() -> None:
    known = lookup(records(("allocators",)))
    line = line_of("allocators.cpp", "return start;")
    assert known.at("allocators.cpp", line)["state"] == NOTHING_FOUND
    assert known.at("elsewhere.cpp", 1)["state"] == NOT_COVERED
    unread = lookup(records(("other_system",), read=False))
    answer = unread.at("other_system.cpp", line_of("other_system.cpp", "return malloc"))
    assert answer["state"] == NOT_COVERED and "the build does not compile them" in answer["coverage"]


def test_a_shared_header_function_is_found_at_both_of_its_places() -> None:
    known = lookup(records(("client", "server")))
    for name in ("client.cpp", "server.cpp"):
        line = line_of(name, "operator new")
        assert {item["symbol"] for item in known.at(name, line)["wrappers"]} == {"_ZN4BodynwEm"}


def test_two_programs_keep_allocators_of_the_same_name_apart() -> None:
    one = records(("allocators",))
    rows = [{**row, "program": program} for program in ("game", "tools") for row in one.allocators]
    operations = [{**row, "program": "tools"} for row in one.operations]
    known = MemoryLookup(operations, (), rows, (), one.coverage)
    answer = known.at("allocators.cpp", line_of("allocators.cpp", "delete player"))
    assert [row["program"] for row in answer["allocators"]] == ["tools"]
