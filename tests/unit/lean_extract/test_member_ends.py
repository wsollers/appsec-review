"""A called function gets the end of the array member that an argument points into."""

from __future__ import annotations

import pytest

from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.limits import Limits

from .programs import project

ROW = """
%struct.Row = type { i32, [8 x i8], i32 }
declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)
define dso_local void @clear(ptr noundef %p, i64 noundef %n) {
  call void @llvm.memset.p0.i64(ptr align 1 %p, i8 0, i64 %n, i1 false)
  ret void
}
define dso_local void @twice(i64 noundef %n, ptr noundef %p) {
  call void @clear(ptr noundef %p, i64 noundef %n)
  ret void
}
"""
CALL = """
define dso_local void @f(ptr noundef %r, i64 noundef %n) {{
  %name = getelementptr inbounds %struct.Row, ptr %r, i32 0, i32 1, i64 0
  {how}
  ret void
}}
"""


def text(source: str, name: str) -> str:
    return Library(project(source)).module(("0.cpp", name)).text


@pytest.mark.parametrize(
    ("how", "printed"),
    [
        ("call void @clear(ptr noundef %name, i64 noundef %n)", ".runWithin name n (some 8)"),
        ("call void @twice(i64 noundef %n, ptr noundef %name)", ".runWithin n name (some 8)"),
        ("call void @clear(ptr noundef %r, i64 noundef %n)", ".runWithin r n r'left"),
    ],
    ids=["a-member", "a-member-two-calls", "a-parameter"],
)
def test_the_call_names_what_is_left_of_the_member(how: str, printed: str) -> None:
    assert printed in text(ROW + CALL.format(how=how), "f")


def test_an_argument_without_a_known_end_leaves_the_call_as_it_was() -> None:
    moved = "%q = getelementptr inbounds i8, ptr %name, i64 %n\n  call void @clear(ptr noundef %q, i64 noundef %n)"
    f = text(ROW + CALL.format(how=moved), "f")
    assert ".run q n\n" in f and "Within" not in f


def test_run_keeps_its_parameters_and_knows_no_end() -> None:
    clear = text(ROW, "clear")
    assert "def runWithin (p : Ptr) (n : BitVec 64) (p'left : Option Nat) : M Unit := do" in clear
    assert "def run (p : Ptr) (n : BitVec 64) : M Unit :=\n  runWithin p n none\n" in clear


CYCLE = """
define dso_local void @again(ptr noundef %p, i64 noundef %n) {
  call void @clear(ptr noundef %p, i64 noundef %n)
  %more = icmp ugt i64 %n, 9
  br i1 %more, label %next, label %done
next:
  call void @again(ptr noundef %p, i64 noundef 9)
  br label %done
done:
  ret void
}
"""


def test_a_function_that_calls_itself_gets_no_ends_and_its_accesses_stay_listed() -> None:
    p = project(ROW + CYCLE + CALL.format(how="call void @again(ptr noundef %name, i64 noundef 8)"))
    assert "left" not in Library(p).module(("0.cpp", "again")).text
    assert [x.function[1] for x in Limits(Library(p)).places(("0.cpp", "f"))] == ["clear"]


#: The linker name of ``std::string::_S_copy_chars(char*, const char*, const char*)``, whose rule takes no end.
COPY = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13_S_copy_charsEPcPKcS7_"
BOTH = f"""
declare void @{COPY}(ptr, ptr, ptr)
define dso_local void @both(ptr noundef %p, ptr noundef %from, ptr noundef %to) {{
  call void @llvm.memset.p0.i64(ptr align 1 %p, i8 0, i64 8, i1 false)
  call void @{COPY}(ptr noundef %p, ptr noundef %from, ptr noundef %to)
  ret void
}}
"""


def test_an_access_whose_rule_takes_no_end_stays_listed_next_to_one_that_does() -> None:
    call = "call void @both(ptr noundef %name, ptr noundef %r, ptr noundef %r)"
    lib = Library(project(ROW + BOTH + CALL.format(how=call)))
    assert "'left" in lib.module(("0.cpp", "both")).text
    assert [x.access for x in Limits(lib).places(("0.cpp", "f"))] == ["library_call"]
