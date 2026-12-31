"""Allocators are recognised by what they do. Each kind has its own lifetime rule, which a proof needs."""

from __future__ import annotations

from typing import Any

import pytest

from .support import line_of, records

FILE = "allocators.cpp"
NAMES = ("allocators",)


def allocator(identity: str, **routes: bool) -> dict[str, Any]:
    return next(row for row in records(NAMES, **routes).allocators if row["id"] == identity)


def named(row: dict[str, Any], part: str) -> set[str]:
    return {function["function"] for function in row["functions"][part]}


@pytest.mark.parametrize(("identity", "allocate", "ends", "storage"), [
    ("arena:Arena::current", {"Arena::Take"}, {"release_all"}, ("heap", "malloc")),
    ("fixed_pool:gs_PoolUsedPlayer[]", {"Player::operator new"}, {"individual_release", "slot_reuse"}, ("static", "gs_PoolDataPlayer")),
    ("class_heap:Entity", {"Entity::operator new"}, {"individual_release"}, ("heap", "malloc")),
    ("free_list:NodeList::head", {"NodeList::Get"}, {"individual_release", "slot_reuse"}, None),
    ("free_list:Sounds::first_free", {"Sounds::AllocSample"}, {"individual_release", "slot_reuse"}, None),
    ("ring:Ring::at", {"Ring::Allocate"}, {"overwrite_on_wrap"}, None),
    ("static_buffer:Describe::text", {"Describe"}, {"overwrite_on_next_call"}, None),
    ("growable_slot:Menu::buttons", {"Menu::NewButton"}, {"moved_by_growth"}, None),
], ids=lambda value: value.replace(":", "-") if isinstance(value, str) else None)
def test_each_kind_is_found_with_its_lifetime_rule(identity: str, allocate: set[str], ends: set[str],
                                                  storage: tuple[str, str] | None) -> None:
    row = allocator(identity)
    assert row["status"] == "confirmed" and row["kind"] == identity.split(":")[0]
    assert named(row, "allocate") == allocate
    assert ends <= set(row["lifetime_ends"])
    if storage:
        assert storage in {(item["from"], item["name"]) for item in row["backing"]}


def test_the_matching_release_is_recorded_for_each_kind() -> None:
    assert named(allocator("arena:Arena::current"), "release_all") >= {"Arena::Reset", "Arena::~Arena"}
    assert named(allocator("arena:Arena::current"), "release") == set()
    assert named(allocator("fixed_pool:gs_PoolUsedPlayer[]"), "release") == {"Player::operator delete"}
    assert allocator("fixed_pool:gs_PoolUsedPlayer[]")["released_by_standard"] == []
    assert named(allocator("class_heap:Entity"), "release") == {"Entity::operator delete"}
    assert named(allocator("free_list:NodeList::head"), "release") == {"NodeList::Put"}
    assert named(allocator("free_list:Sounds::first_free"), "release") == {"Sounds::FreeSample"}
    assert named(allocator("growable_slot:Menu::buttons"), "release_all") == {"Menu::Clear"}


def test_an_allocator_that_hands_out_slot_numbers_is_found_and_its_uses_are_a_named_gap() -> None:
    row = allocator("free_list:Containers::first_free")
    assert (row["status"], row["hands_out"], row["operations"]) == ("confirmed", "handle", 0)
    assert named(row, "allocate") == {"Containers::CreateContainer"} and named(row, "release") == {"Containers::DeleteContainer"}
    [gap] = [gap for gap in records(NAMES).gaps if gap["code"] == "memory_slot_number_uses_not_followed"]
    assert gap["allocators"] == [row["id"]]


def test_functions_that_only_resemble_an_allocator_are_not_confirmed() -> None:
    confirmed = {name for row in records(NAMES).allocators if row["status"] == "confirmed" for name in named(row, "allocate")}
    assert confirmed.isdisjoint({"Resize", "Find", "Word", "Unpacker::Raw"})


def test_a_source_match_that_the_compiled_code_contradicts_is_a_disagreement() -> None:
    [row] = [row for row in records(NAMES).allocators if row["status"] == "disputed"]
    assert named(row, "allocate") == {"Raw"} and row["evidence"] == ["source"]
    [disagreement] = records(NAMES).disagreements
    assert (disagreement["path"], disagreement["line"]) == (FILE, line_of(FILE, "*Raw(int count)"))
    assert {account["route"] for account in disagreement["accounts"]} == {"compiled", "source"}


def test_a_source_match_alone_stays_a_candidate() -> None:
    rows = records(NAMES, compiled=False).allocators
    assert rows and not [row["id"] for row in rows if row["status"] == "confirmed"]


def test_uses_name_the_allocator_and_plain_heap_calls_do_not() -> None:
    uses = {row["line"]: row for row in records(NAMES).operations if row["function"].startswith("use")}
    expected = {
        "new (3) Player": ("allocate", "fixed_pool"), "delete player": ("release", "fixed_pool"),
        "new Entity": ("allocate", "class_heap"), "delete entity": ("release", "class_heap"),
        "arena.Take": ("allocate", "arena"), "arena.Reset": ("release_all", "arena"), "ring.Allocate": ("allocate", "ring"),
        "menu.NewButton": ("allocate", "growable_slot"), "menu.Clear": ("release_all", "growable_slot"),
        "sounds.FreeSample": ("release", "free_list"),
    }
    found = {text: (uses[line]["operation"], uses[line]["allocator_kind"]) for text in expected
             if (line := line_of(FILE, text)) in uses}
    assert found == expected


def test_macro_bodies_keep_the_position_people_can_open() -> None:
    rows = records(NAMES).operations
    use = [row for row in rows if row["line"] == line_of(FILE, "MACRO_POOL(Player")]
    assert {(row["operation"], row["written"]) for row in use} == {("fill", "macro")}
    body = {row["line"] for row in rows if row["function"].startswith("TYPE::")}
    lines = [number for number in range(line_of(FILE, "#define MACRO_POOL"), line_of(FILE, "struct Player"))
             if number in body]
    assert lines == [32, 38]


def test_a_free_list_seen_filling_itself_has_no_known_backing() -> None:
    assert allocator("free_list:NodeList::head")["backing"] == [{"from": "unknown", "name": ""}]


def test_two_definitions_of_a_class_heap_are_both_listed() -> None:
    [row] = [row for row in records(("server", "client")).allocators if row["id"] == "class_heap:Body"]
    assert {function["path"] for function in row["functions"]["allocate"]} == {"server.cpp", "client.cpp"}
