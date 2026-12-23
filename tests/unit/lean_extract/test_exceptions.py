"""Functions that throw, catch and rethrow C++ exceptions."""

from __future__ import annotations

import pytest

from appsec_review.lean.extract.library import Library

from .programs import project, refusals

RUNTIME = """
@_ZTISt13runtime_error = external constant ptr
@_ZTIi = external constant ptr
declare i32 @__gxx_personality_v0(...)
declare ptr @__cxa_allocate_exception(i64)
declare void @__cxa_throw(ptr, ptr, ptr)
declare ptr @__cxa_begin_catch(ptr)
declare void @__cxa_end_catch()
declare void @__cxa_rethrow()
declare void @_ZNSt13runtime_errorC1EPKc(ptr, ptr)
declare void @_ZNSt13runtime_errorD1Ev(ptr)
define dso_local void @risky(i32 noundef %n) {
  %b = icmp eq i32 %n, 0
  br i1 %b, label %bad, label %good
bad:
  %e = call ptr @__cxa_allocate_exception(i64 4)
  store i32 %n, ptr %e
  call void @__cxa_throw(ptr %e, ptr @_ZTIi, ptr null)
  unreachable
good:
  ret void
}
"""


def guarded(clause: str, handler: str) -> str:
    return f"""
define dso_local i32 @guarded(i32 noundef %n) personality ptr @__gxx_personality_v0 {{
  invoke void @risky(i32 noundef %n) to label %fine unwind label %pad
fine:
  ret i32 0
pad:
  %x = landingpad {{ ptr, i32 }} {clause}
  %p = extractvalue {{ ptr, i32 }} %x, 0
  %which = extractvalue {{ ptr, i32 }} %x, 1
  {handler}
}}
"""


SWALLOW = """%c = call ptr @__cxa_begin_catch(ptr %p)
  call void @__cxa_end_catch()
  ret i32 %which"""


def test_a_handler_for_everything_begins_and_ends_and_the_function_returns() -> None:
    text = Library(project(RUNTIME + guarded("catch ptr null", SWALLOW))).module(("0.cpp", "guarded")).text
    begin, end = text.index("Exn.beginCatch "), text.index("Exn.endCatch ")
    assert text.index("M.invoke ") < begin < end
    assert "1#32" in text[end:]


@pytest.mark.parametrize(
    ("clause", "why"),
    [
        ("catch ptr @_ZTIi", ("typed exception handler", "_ZTIi")),
        ("catch ptr @_ZTIi catch ptr null", ("typed exception handler", "_ZTIi")),
        ("filter [0 x ptr] zeroinitializer", ("exception specification", "")),
    ],
    ids=["typed", "typed-first", "filter"],
)
def test_a_handler_that_chooses_by_type_is_refused(clause: str, why: tuple[str, str]) -> None:
    assert refusals(project(RUNTIME + guarded(clause, SWALLOW)), "guarded") == [why]


def test_a_rethrow_that_depends_on_the_caller_is_refused() -> None:
    again = "\ndefine dso_local void @again() {\n  call void @__cxa_rethrow()\n  unreachable\n}\n"
    assert refusals(project(RUNTIME + again), "again") == [("rethrow outside a handler", "")]


def test_a_throw_records_the_destructor_of_the_exception() -> None:
    fail = """
define dso_local void @fail(ptr noundef %what) {
  %e = call ptr @__cxa_allocate_exception(i64 16)
  call void @_ZNSt13runtime_errorC1EPKc(ptr %e, ptr %what)
  call void @__cxa_throw(ptr %e, ptr @_ZTISt13runtime_error, ptr @_ZNSt13runtime_errorD1Ev)
  unreachable
}
"""
    lib = Library(project(RUNTIME + fail))
    text = lib.module(("0.cpp", "fail")).text
    assert 'Exn.raise e "std::runtime_error" (Ptr.loc (.code "_ZNSt13runtime_errorD1Ev") 0) ' in text
    assert "Exn.runtimeError e what " in text
    assert not lib.externals(("0.cpp", "fail"))
    assert 'Exn.raise e "_ZTIi" Ptr.null ' in lib.module(("0.cpp", "risky")).text
