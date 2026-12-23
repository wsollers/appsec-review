"""A function that returns a reference must not return null, and the model says so at the right statement."""

from __future__ import annotations

from appsec_review.lean.extract.library import Library

from .programs import project

TWO_RETURNS = """
define dso_local RESULT ptr @f(ptr noundef %a, ptr noundef %b, i32 noundef %n) {
entry:
  %retval = alloca ptr, align 8
  %c = icmp eq i32 %n, 0
  br i1 %c, label %first, label %second
first:
  store ptr %a, ptr %retval, align 8
  br label %done
second:
  store ptr %b, ptr %retval, align 8
  br label %done
done:
  %r = load ptr, ptr %retval, align 8
  ret ptr %r
}
"""


def module(text: str, words: str) -> str:
    return Library(project(text.replace("RESULT", words))).module(("0.cpp", "f")).text


def test_each_return_statement_checks_its_own_reference() -> None:
    text = module(TWO_RETURNS, "noundef nonnull align 4 dereferenceable(4)")
    checks = [line.strip() for line in text.splitlines() if "checkRef" in line]
    assert len(checks) == 2
    assert "a" in checks[0].split() and "b" in checks[1].split()


def test_a_returned_pointer_may_be_null() -> None:
    assert "checkRef" not in module(TWO_RETURNS, "noundef")


def test_one_return_statement_checks_the_returned_value() -> None:
    text = "define dso_local RESULT ptr @f(ptr noundef %a) {\n  ret ptr %a\n}\n"
    assert module(text, "noundef nonnull align 4 dereferenceable(4)").count("checkRef") == 1
