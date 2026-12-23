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


PLAIN = """
define dso_local void @f() #0 {
  call void @SYMBOL(i32 noundef 1) #1
  unreachable
}
declare void @SYMBOL(i32 noundef) #1
attributes #0 = { mustprogress WORDS }
attributes #1 = { noreturn }
"""


@pytest.mark.parametrize(
    ("symbol", "words", "ends"),
    [
        ("_exit", "", True),
        ("quick_exit", "", True),
        # Nothing says that these cannot throw. The caller's own promise does.
        ("exit", "", False),
        ("fail", "", False),
        ("fail", "nounwind", True),
    ],
)
def test_a_function_that_may_throw_is_not_an_end_of_the_program(symbol: str, words: str, ends: bool) -> None:
    result = project(PLAIN.replace("SYMBOL", symbol).replace("WORDS", words)).translate("0.cpp", "f")
    assert isinstance(result, Translated)
    named = result.endings if ends else result.externals
    assert dict(named) == {symbol: ("void (i32)",)}
    assert not (result.externals if ends else result.endings)


def test_each_form_of_a_call_is_named() -> None:
    """An assumption covers one way to call a function. Other argument types need another one."""
    text = """
define dso_local i32 @f(i32 noundef %n, ptr noundef %p) {
  %a = call i32 @log(i32 noundef %n)
  %b = call i32 @log(i32 noundef %a)
  %c = call i32 @log(ptr noundef %p)
  ret i32 %c
}
declare i32 @log(...)
"""
    result = project(text).translate("0.cpp", "f")
    assert isinstance(result, Translated)
    assert dict(result.externals) == {"log": ("i32 (i32)", "i32 (ptr)")}
