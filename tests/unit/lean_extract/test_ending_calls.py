"""Calls that do not come back: a named end of the program, or a refusal when the program goes on."""

from __future__ import annotations

import pytest

from appsec_review.lean.extract.translate import Translated

from .programs import project, refusals

CALLER = """
define dso_local void @f(i32 noundef %n) #1 {
entry:
  %c = icmp eq i32 %n, 0
  br i1 %c, label %stop, label %done
stop:
  call void @END(ARG) #0
  unreachable
done:
  ret void
}
attributes #0 = { noreturn nounwind }
attributes #1 = { mustprogress nounwind }
"""


def caller(symbol: str, argument: str = "") -> str:
    return CALLER.replace("END", symbol).replace("ARG", argument)


def test_a_call_that_ends_the_program_is_a_named_end() -> None:
    result = project(caller("quit") + "declare void @quit() #0\n").translate("0.cpp", "f")
    assert isinstance(result, Translated)
    assert list(result.endings) == ["quit"]
    assert not result.externals


@pytest.mark.parametrize("symbol", ["longjmp", "pthread_exit", "siglongjmp"])
def test_leaving_without_ending_the_program_is_refused(symbol: str) -> None:
    text = caller(symbol, "ptr null") + f"declare void @{symbol}(ptr) #0\n"
    assert refusals(project(text), "f") == [("jump out of the function", symbol)]


def test_a_noreturn_function_that_jumps_in_another_unit_is_refused() -> None:
    body = """
define dso_local void @quit() #0 {
  call void @inner()
  unreachable
}
define internal void @inner() {
  call void @longjmp(ptr null, i32 1) #0
  unreachable
}
declare void @longjmp(ptr, i32) #0
attributes #0 = { noreturn nounwind }
"""
    p = project(caller("quit") + "declare void @quit() #0\n", body, boundary=("quit",))
    assert refusals(p, "f") == [("jump out of the function", "quit calls longjmp")]


def test_a_call_that_can_return_twice_is_refused() -> None:
    text = """
define dso_local i32 @f(ptr noundef %p) {
  %r = call i32 @_setjmp(ptr noundef %p) #0
  ret i32 %r
}
declare i32 @_setjmp(ptr noundef) #0
attributes #0 = { nounwind returns_twice }
"""
    assert refusals(project(text), "f") == [("call that can return twice", "_setjmp")]
