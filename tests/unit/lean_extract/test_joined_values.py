"""Values that several blocks give: each must stay with the path that it comes from."""

from __future__ import annotations

import pytest

from appsec_review.lean.extract.ssa import Graph, promote

from .programs import model, project, refusals

# bool f(int a, int b) { return a > 0 && b < 10; }, as Clang writes it without names for values.
BOTH = """
define dso_local noundef zeroext i1 @f(i32 noundef %0, i32 noundef %1) {
  %3 = icmp sgt i32 %0, 0
  br i1 %3, label %4, label %6

4:
  %5 = icmp slt i32 %1, 10
  br label %6

6:
  %7 = phi i1 [ false, %2 ], [ %5, %4 ]
  ret i1 %7
}
"""


def graph(text: str) -> Graph:
    code = project(text).units["0.cpp"].module.function("f")
    assert code is not None
    return promote(code)


def test_an_unlabelled_first_block_counts_the_unnamed_parameters() -> None:
    found = graph(BOTH)
    assert sorted(found.order) == ["2", "4", "6"]
    (joined,) = found.phis["6"]
    assert {block: value and value.data for block, value in joined.incoming.items()} == {"2": 0, "4": "5"}
    text = model(BOTH)
    assert "if (BitVec.slt 0#32 x0) then" in text and "(BitVec.slt x1 10#32)" in text and "pure false" in text


@pytest.mark.parametrize(("parameters", "first"), [("", "0"), ("i32 noundef %a", "0"), ("i32 noundef %a, i32 noundef %0", "1"),
                                                   ("i32 noundef, i32 noundef", "2")])
def test_named_parameters_do_not_count(parameters: str, first: str) -> None:
    assert graph(f"define dso_local void @f({parameters}) {{\n  ret void\n}}\n").order == [first]


@pytest.mark.parametrize(("written", "why"), [
    ("[ false, %9 ], [ %5, %4 ]", "comes from block %9"),
    ("[ false, %2 ], [ %5, %4 ], [ true, %6 ]", "comes from block %6"),
    ("[ %5, %4 ]", "not given for block %2"),
])
def test_a_value_from_a_block_that_does_not_lead_here_refuses_the_function(written: str, why: str) -> None:
    text = BOTH.replace("[ false, %2 ], [ %5, %4 ]", written)
    assert text != BOTH
    ((construct, detail),) = refusals(project(text), "f")
    assert construct == "compiled form that could not be read" and why in detail


def test_a_value_from_a_block_that_never_runs_is_left_out() -> None:
    text = BOTH.replace("[ %5, %4 ]", "[ %5, %4 ], [ true, %8 ]").replace("  ret i1 %7\n", "  ret i1 %7\n\n8:\n  br label %6\n")
    (joined,) = graph(text).phis["6"]
    assert set(joined.incoming) == {"2", "4"}
    assert not refusals(project(text), "f")
