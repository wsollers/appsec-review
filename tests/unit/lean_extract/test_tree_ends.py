"""The checks that a use of a tree node is not a use of the end of the tree."""

from __future__ import annotations

import pytest

from appsec_review.lean.extract.library import Library
from tests.unit.lean_extract.programs import model, project

DECLARED = """
declare ptr @_ZSt18_Rb_tree_incrementPKSt18_Rb_tree_node_base(ptr noundef)
declare ptr @_ZSt18_Rb_tree_decrementPSt18_Rb_tree_node_base(ptr noundef)
declare ptr @_ZSt28_Rb_tree_rebalance_for_erasePSt18_Rb_tree_node_baseRS_(ptr noundef, ptr noundef)
"""


@pytest.mark.parametrize(("call", "check", "step"), [
    ("@_ZSt18_Rb_tree_incrementPKSt18_Rb_tree_node_base(ptr noundef %p)", "StdTree.checkElement p", "StdTree.increment p"),
    ("@_ZSt18_Rb_tree_decrementPSt18_Rb_tree_node_base(ptr noundef %p)", "StdTree.checkPrevious p", "StdTree.decrement p"),
    ("@_ZSt28_Rb_tree_rebalance_for_erasePSt18_Rb_tree_node_baseRS_(ptr noundef %p, ptr noundef %q)",
     "StdTree.checkElement p", "StdTree.rebalanceForErase p q"),
], ids=["next", "previous", "erase"])
def test_a_step_from_the_end_of_a_tree_is_checked_first(call: str, check: str, step: str) -> None:
    text = model(f"{DECLARED}define dso_local ptr @f(ptr noundef %p, ptr noundef %q) {{\n  %r = call ptr {call}\n  ret ptr %r\n}}\n")
    assert text.count("StdTree.check") == 1 and text.index(check) < text.index(step)


@pytest.mark.parametrize(("symbol", "checked"), [
    ("_ZNSt13_Rb_tree_nodeISt4pairIKi4ItemEE9_M_valptrEv", True),
    ("_ZNKSt13_Rb_tree_nodeIiE9_M_valptrEv", True),
    ("_ZNSt10_List_nodeIiE9_M_valptrEv", False),
    ("_ZN4game13_Rb_tree_nodeIiE9_M_valptrEv", False),
], ids=["value", "constant", "list", "own-class"])
def test_the_element_of_a_tree_node_is_checked_before_it_is_used(symbol: str, checked: bool) -> None:
    text = f"""
define linkonce_odr dso_local ptr @{symbol}(ptr noundef %this) {{
  %value = getelementptr inbounds i8, ptr %this, i64 32
  ret ptr %value
}}
"""
    written = Library(project(text)).module(("0.cpp", symbol)).text
    assert ("StdTree.checkElement this" in written) is checked
