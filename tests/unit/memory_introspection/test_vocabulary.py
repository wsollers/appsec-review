"""Standard names must be recognised in every spelling a compiler or linker gives them, and nothing else."""

from __future__ import annotations

import pytest

from appsec_review.memory_introspection import vocabulary as v

SPELLINGS = [
    ("??2@YAPEAX_K@Z", "operator new", v.ALLOCATE),
    ("??3@YAXPEAX@Z", "operator delete", v.RELEASE),
    ("??_U@YAPEAX_K@Z", "operator new[]", v.ALLOCATE),
    ("??_V@YAXPEAX@Z", "operator delete[]", v.RELEASE),
    ("_Z6mallocm", "malloc", v.ALLOCATE),
    ("_ZdaPv", "operator delete[]", v.RELEASE),
    ("_ZdlPvm", "operator delete", v.RELEASE),
    ("_Znwm", "operator new", v.ALLOCATE),
    ("__builtin_memcpy", "memcpy", v.COPY),
    ("__imp_malloc", "malloc", v.ALLOCATE),
    ("memcmp", "memcmp", v.COMPARE),
    ("memset", "memset", v.FILL),
]


@pytest.mark.parametrize(("symbol", "name", "operation"), SPELLINGS, ids=[row[0] for row in SPELLINGS])
def test_a_standard_function_is_known_by_each_spelling(symbol: str, name: str, operation: str) -> None:
    found = v.standard(symbol)
    assert found is not None and (found.name, found.operation) == (name, operation)


@pytest.mark.parametrize("symbol", ["", "_ZN4Heap4freeEPv", "_ZnwmPv", "my_malloc", "?free@Heap@@QEAAXPEAX@Z"],
                         ids=["empty", "member_free", "placement_new", "prefixed", "msvc_member_free"])
def test_other_functions_with_a_similar_name_are_not_standard(symbol: str) -> None:
    assert v.standard(symbol) is None


def test_a_fortified_copy_stands_for_the_plain_one() -> None:
    assert v.unchecked("__memcpy_chk") == "memcpy"
    assert v.unchecked("__made_up_chk") == "__made_up_chk"


def test_container_members_keep_their_container() -> None:
    assert v.container_member("std::vector<Menu::Button, std::allocator<Menu::Button> >::emplace_back<>") == ("vector", "emplace_back")
    assert v.container_member("Menu::vector_of_buttons") is None
