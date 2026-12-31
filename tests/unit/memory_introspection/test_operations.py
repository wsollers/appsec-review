"""What each call site does to memory, how that was established, and what stays unknown."""

from __future__ import annotations

from collections import Counter
from typing import Any

import pytest

from .support import line_of, records

FILE = "calls.cpp"
NAMES = ("calls",)
PROGRAMS = ("client", "other_system", "server")


def at(text: str, names: tuple[str, ...] = NAMES, file: str = FILE, **routes: bool) -> list[dict[str, Any]]:
    line = line_of(file, text)
    return [row for row in records(names, **routes).operations if (row["path"], row["line"]) == (file, line)]


def one(text: str, **where: Any) -> dict[str, Any]:
    [row] = at(text, **where)
    return row


def role(row: dict[str, Any], name: str) -> dict[str, Any]:
    return next(item for item in row["roles"] if item["role"] == name)


def wrapper(function: str, operation: str) -> list[dict[str, Any]]:
    return [row for row in records(NAMES).wrappers if row["function"].split("(")[0] == function and row["operation"] == operation]


def gaps(names: tuple[str, ...], **routes: bool) -> dict[str, dict[str, Any]]:
    return {row["code"]: row for row in records(names, **routes).gaps}


def test_a_wrapped_copy_records_its_chain_and_roles() -> None:
    row = one("mem_copy(buffer, input, length)")
    assert (row["operation"], row["underlying"], row["chain"]) == ("copy", "memcpy", ["mem_copy", "memcpy"])
    assert {item["role"]: item["argument"] for item in row["roles"]} == {"destination": 0, "source": 1, "size": 2}
    assert role(row, "destination")["object"] == {"kind": "parameter", "name": "buffer", "type": "char*"}
    assert row["agreement"]["state"] == "agreed" and row["evidence"] == ["compiled", "source"]


def test_fill_and_compare_are_recorded_without_a_tag() -> None:
    fill, compares = one("mem_zero(buffer, 16)"), at("if (str_same(buffer, input)")
    assert fill["operation"] == "fill" and role(fill, "size")["constant"] == 16
    assert {(row["callee"], row["underlying"]) for row in compares} == {("str_same", "strcmp"), ("memcmp", "memcmp")}
    assert all(row["tag"] is None and row["tag_note"] == "no tag today" for row in (fill, *compares))
    assert one("mem_copy(buffer, input, length)")["tag"] == "c_copy_sink/1"


def test_a_struct_assignment_is_the_compilers_copy() -> None:
    assert one("{ *out = *in; }")["written"] == "compiler"
    assert one("  assign_state(a, b)")["written"] == "compiler"
    assert one("  copy_state(a, b)")["written"] == "source"
    assert [row["compiler_made"] for row in wrapper("assign_state", "copy")] == [True]
    assert [row["compiler_made"] for row in wrapper("copy_state", "copy")] == [False]


def test_wrapper_ids_are_unique_when_one_function_copies_twice() -> None:
    assert len(wrapper("run", "copy")) == 3
    counts = Counter(row["id"] for row in records(NAMES).wrappers)
    assert not [identity for identity, count in counts.items() if count > 1]


def test_new_memory_is_followed_through_a_local_that_a_callee_only_reads() -> None:
    assert [row["returns_memory"] for row in wrapper("make_kept", "allocate")] == ["return value"]
    assert wrapper("make_lost", "allocate") == []


@pytest.mark.parametrize(("text", "size"), [
    ("stream->Read(block, 4)", 4), ("owner->Get()->Read", 5), ("stream->Read(block, 6)", 6),
], ids=["interface", "virtual-getter", "untyped-pointer"])
def test_virtual_calls_reach_the_implementation(text: str, size: int) -> None:
    row = one(text)
    assert row["chain"] == ["File::Read", "mem_copy", "memcpy"] and row["reached"] == "virtual call"
    assert role(row, "size")["constant"] == size


def test_a_virtual_delete_releases_the_object() -> None:
    row = one("{ delete stream; }")
    assert (row["operation"], row["underlying"], row["reached"]) == ("release", "operator delete", "virtual destructor")


def test_a_copy_into_the_object_itself_is_not_the_callers_operation() -> None:
    assert one("{ mem_copy(data, from, size); }")["operation"] == "copy"
    assert at("packer->Add(text, 8)") == []


def test_handlers_of_two_template_instances_do_not_mix() -> None:
    assert at("(*number)(4)") == []
    assert one("(*pointer)(block)")["chain"][-2:] == ["on_pointer", "free"]


def test_a_pointer_set_by_a_condition_can_mean_either_function() -> None:
    rows = at("{ finish(block); }")
    assert {row["chain"][0]: row["operation"] for row in rows} == {"finish_free": "release", "finish_clear": "fill"}
    assert [row["possible_targets"] for row in rows] == [2, 2]


def test_a_call_nobody_can_follow_is_a_gap() -> None:
    assert at("{ done(block); }") == []
    gap = gaps(NAMES)["memory_indirect_call_unresolved"]
    assert "function pointer passed in" in gap["message"]


def test_code_the_build_leaves_out_comes_from_source_alone() -> None:
    row = one("mem_zero(&value")
    assert row["evidence"] == ["source"] and row["agreement"]["state"] == "source_only"
    assert row["chain"] == ["mem_zero", "memset"]


def test_each_route_works_alone_and_says_what_is_missing() -> None:
    compiled, read = one("mem_zero(buffer, 16)", read=False), one("mem_zero(buffer, 16)", compiled=False)
    assert compiled["id"] == read["id"] == one("mem_zero(buffer, 16)")["id"]
    assert (compiled["evidence"], read["evidence"]) == (["compiled"], ["source"])
    assert "memory_source_route_missing" in gaps(NAMES, read=False)
    assert "memory_compiled_route_missing" in gaps(NAMES, compiled=False)


def test_machine_code_confirms_calls_and_its_silence_is_no_disagreement() -> None:
    assert one("void mem_copy(void *to", machine_code=True)["evidence"] == ["compiled", "source", "object_code"]
    inlined = one("mem_copy(buffer, input, length)", machine_code=True)
    assert inlined["evidence"] == ["compiled", "source"] and inlined["agreement"]["state"] == "agreed"
    assert records(NAMES, machine_code=True).disagreements == []


def test_an_operation_only_machine_code_shows_is_kept_and_reported() -> None:
    rows = [row for row in records(NAMES, compiled=False, read=False, machine_code=True).operations]
    assert rows and {tuple(row["evidence"]) for row in rows} == {("object_code",)}
    assert {row["agreement"]["state"] for row in rows} == {"object_only"} and not any(row["roles"] for row in rows)
    assert "memory_operation_arguments_unknown" in gaps(NAMES, compiled=False, read=False, machine_code=True)


def test_same_named_classes_of_two_programs_stay_apart_where_the_call_allows() -> None:
    assert at("body->Reset();", PROGRAMS, "server.cpp") == []
    assert one("{ body->Destroy(); }", names=PROGRAMS, file="client.cpp")["chain"][0] == "Body::Destroy"
    assert "Body" in gaps(PROGRAMS)["memory_class_name_shared"]["message"]


def test_coverage_tells_no_code_from_no_evidence() -> None:
    rows = {row["path"]: row for row in records((*NAMES, *PROGRAMS)).coverage}
    assert {path: row["compiled"] for path, row in rows.items()} == {
        "calls.cpp": "in part", "client.cpp": "yes", "server.cpp": "yes", "other_system.cpp": "no", "types.h": "nothing to compile"}
    assert rows["other_system.cpp"]["why_not_compiled"] == "the build does not compile them"
    assert [item["function"] for item in rows["calls.cpp"]["functions"] if not item["compiled"]] == ["left_out"]
