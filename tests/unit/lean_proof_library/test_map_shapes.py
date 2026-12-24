"""Lemmas for the ``std::map`` functions of a model: recognized by their text, whatever they are called."""
from __future__ import annotations

from collections.abc import Callable, Mapping
from pathlib import Path
import re

import pytest

from appsec_review.lean.map_lemmas.shapes import MapFunctions, map_functions

#: The functions behind ``find``, ``end``, ``!=`` and ``erase`` of ``std::map<unsigned long, unsigned long>``, as the
#: generator wrote them.
_PARTS = re.split(r"^-- (Model\.\S+)\n", Path(__file__).with_name("map_model.txt").read_text("utf-8"), flags=re.M)
MODEL = dict(zip(_PARTS[1::2], _PARTS[2::2], strict=True))
FIND, END, DIFFER, ERASE = (f"Model.src_t_cpp.{name}" for name in (
    "find_7deba2c8", "end_2c812838", "operator_edb7ed7b", "erase_176c9331"))
LOWER_BOUND, ERASE_AUX = "Model.src_t_cpp.M_lower_bound_2f9e6b32", "Model.src_t_cpp.M_erase_aux_742df68b"


def offered(made: MapFunctions) -> dict[str, list[str]]:
    return {row.function: [one.name for one in row.lemmas if one.offered] for row in made.found}


def changed(name: str, old: str, new: str) -> dict[str, str]:
    assert MODEL[name].count(old) == 1
    return MODEL | {name: MODEL[name].replace(old, new)}


def renamed(rename: Callable[[str], str]) -> dict[str, str]:
    return {rename(name): rename(text) for name, text in MODEL.items()}


def test_each_function_that_a_program_calls_gets_a_lemma() -> None:
    made = map_functions(MODEL)
    assert offered(made) == {FIND: ["find"], END: ["map_end"], DIFFER: ["differ"], ERASE: ["ends", "erase"]}
    assert made.unknown == ()
    (find,) = (row.lemmas[-1] for row in made.found if row.function == FIND)
    assert f"wp ({FIND}.run fuel (.loc c i) (.loc d j)) Q E m" in find.statement
    assert "(keys : ∀ b ∈ ns, Number 8 m (.dyn b) 32)" in find.statement, "it says how these keys are read"


def test_only_functions_that_the_proof_can_reach_get_one() -> None:
    assert offered(map_functions(MODEL, [END])) == {END: ["map_end"]}


@pytest.mark.parametrize("rename", [
    lambda text: re.sub(r"_[0-9a-f]{8}\b", lambda row: f"_{int(row[0][1:], 16) ^ 0xffffffff:08x}", text),
    lambda text: re.sub(r"\bM_lower_bound_", "somewhere_", text),
    lambda text: re.sub(r"\b(call\d?|x\d|add_ptr3?|retval|position_2)\b", r"\1_9", text),
], ids=["suffixes", "function", "variables"])
def test_names_do_not_matter(rename: Callable[[str], str]) -> None:
    made = map_functions(renamed(rename))
    assert offered(made) == {rename(name): rows for name, rows in offered(map_functions(MODEL)).items()}
    assert made.unknown == ()


@pytest.mark.parametrize("texts, lost, tells", [
    (changed(LOWER_BOUND, "loop_while_cond_next (call4, y_2)", "loop_while_cond_next (call4, x_2)"), FIND, "M_lower_bound"),
    (changed(LOWER_BOUND, "if call2 then do", "if (!call2) then do"), FIND, "M_lower_bound"),
    (changed(ERASE_AUX, "    storeInt 8 M_node_count (x2 + 0xffffffffffffffff#64) 8 (site 8)\n", ""), ERASE, "M_erase_aux"),
    (changed(ERASE_AUX, "0xffffffffffffffff#64", "0xfffffffffffffffe#64"), ERASE, "M_erase_aux"),
    ({name: text for name, text in MODEL.items() if name != LOWER_BOUND}, FIND, "M_lower_bound"),
], ids=["wrong-place", "other-way", "count-kept", "count-by-two", "without-its-text"])
def test_a_function_with_another_text_gets_a_reason_instead(texts: Mapping[str, str], lost: str, tells: str) -> None:
    made = map_functions(texts)
    assert lost not in offered(made) and set(offered(made)) >= {FIND, END, DIFFER, ERASE} - {lost}
    (row,) = made.unknown
    assert (row.function, row.cpp_name[:9]) == (lost, "_ZNSt3map") and tells in row.reason


def test_a_function_outside_the_library_with_the_same_text_is_left_alone() -> None:
    """The getter of a member at offset 8 has the text of ``end``."""
    texts = {name: re.sub(r"Generated from `_ZNSt3map\w+3endEv`", "Generated from `_ZN6Ballot5topicEv`", text)
             for name, text in MODEL.items()}
    made = map_functions(texts)
    assert END not in offered(made) and made.unknown == ()