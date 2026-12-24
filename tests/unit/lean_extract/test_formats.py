"""``printf`` formats: constant ones as a list of pieces, others read from memory when the model runs."""

from __future__ import annotations

import pytest

from appsec_review.lean.extract.library import support_modules
from appsec_review.lean.extract.outcomes import library_errors

from .programs import assumptions, model, project, refusals

STRING = "_ZN9__gnu_cxx12__to_xstringINSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEcEET_PFiPT0_mPKS8_P13__va_list_tagEmSB_z"


def printed(text: str, passed: str, parameters: str = "", initializer: str = "") -> str:
    """``f`` writes ``passed`` to ``%out`` with the constant format ``text``."""
    initializer = initializer or f'c"{text}\\00"'
    return (
        f"@format = private unnamed_addr constant [{len(text) + 1} x i8] {initializer}, align 1\n"
        f"define i32 @f(ptr %out, i64 %n{parameters}) {{\n"
        f"  %r = call i32 (ptr, i64, ptr, ...) @snprintf(ptr %out, i64 %n, ptr @format{passed})\n  ret i32 %r\n}}\n"
        "declare i32 @snprintf(ptr, i64, ptr, ...)\n"
    )


def given(passed: str = "", parameters: str = "") -> str:
    """``f`` takes the format from its caller."""
    return printed("", passed, f", ptr %t{parameters}").replace("ptr @format", "ptr %t")


@pytest.mark.parametrize(
    ("directive", "piece"),
    [
        ("%f", ".num d .f 6 0 false"),
        ("%1.15g", ".num d .g 15 1 false"),
        ("%010.2lf", ".num d .f 2 10 true"),
        ("%.e", ".num d .e 0 0 false"),
    ],
)
def test_a_number_is_printed_with_its_precision_and_width(directive: str, piece: str) -> None:
    p = printed(directive, ", double %d", ", double %d")
    assert f"[{piece}]" in model(p)
    assert "model:float-environment" in assumptions(project(p))


@pytest.mark.parametrize("directive", ["%-8f", "%+f", "%.*f", "%*f", "%G", "%a", "%Lf", "%2147483648f"])
def test_a_directive_without_a_rule_is_refused(directive: str) -> None:
    [(construct, _)] = refusals(project(printed(directive, ", double %d", ", double %d")), "f")
    assert construct == "format directive"


@pytest.mark.parametrize(
    ("directive", "passed", "construct"),
    [
        ("%f", ", i64 %x", "format argument of the wrong type"),
        ("%d", ", double 1.0", "format argument of the wrong type"),
        ("%f", "", "format string with too few arguments"),
        ("%s", ", ptr byval({ i64, i64, i64 }) align 8 %p", "format argument of the wrong type"),
    ],
)
def test_an_argument_that_does_not_fit_is_refused(directive: str, passed: str, construct: str) -> None:
    [(found, _)] = refusals(project(printed(directive, passed, ", i64 %x, ptr %p")), "f")
    assert found == construct


def test_a_format_from_the_caller_is_read_when_the_model_runs() -> None:
    text = model(given(", i32 %x, ptr %s, double %d, i64 7", ", i32 %x, ptr %s, double %d"))
    assert "let format : List Libc.Fmt ← Libc.formatAt t [.int 32 x, .ptr s s'left, .num d, .int 64 7#64] t'left (site 0)" in text
    assert "Libc.snprintf out n format out'left (site 1)" in text


def test_an_array_member_limits_the_format_and_its_text() -> None:
    member = "getelementptr inbounds { [8 x i8], [4 x i8] }, ptr %p, i64 0, i32"
    text = model(
        "define i32 @f(ptr %out, ptr %p) {\n"
        f"  %t = {member} 0, i64 0\n  %s = {member} 1, i64 1\n"
        "  %r = call i32 (ptr, i64, ptr, ...) @snprintf(ptr %out, i64 9, ptr %t, ptr %s)\n  ret i32 %r\n}\n"
        "declare i32 @snprintf(ptr, i64, ptr, ...)\n"
    )
    assert "[.ptr s (some 3)] (some 8)" in text


def test_only_a_format_with_a_number_relies_on_the_rounding_mode() -> None:
    assert "model:float-environment" in assumptions(project(given(", double %d", ", double %d")))
    assert "model:float-environment" not in assumptions(project(given(", i32 %x", ", i32 %x")))


@pytest.mark.parametrize("initializer", ["undef", 'c"ab"'])
def test_a_constant_without_a_readable_end_is_left_to_the_model(initializer: str) -> None:
    assert "Libc.formatAt (Ptr.loc" in model(printed("a", "", initializer=initializer))


def test_a_wrong_argument_can_be_undefined_behavior_when_the_model_runs() -> None:
    assert "libPrecondition" in library_errors(support_modules())["CxxModel.Libc.formatAt"]


def test_an_error_that_a_look_at_memory_keeps_to_itself_is_not_listed() -> None:
    """The check looks at links that may be unreadable and only ever reports that there is no element."""
    errors = library_errors(support_modules())
    assert errors["CxxModel.StdTree.checkElement"] == errors["CxxModel.StdTree.checkPrevious"] == {"noElement"}
    assert {"nullDeref", "oobRead"} <= errors["CxxModel.StdTree.looksLikeHeader"]


def to_text(printer: str) -> str:
    return (
        '@format = private unnamed_addr constant [3 x i8] c"%f\\00", align 1\n'
        "define void @f(ptr %r, double %d) {\n"
        f"  call void (ptr, ptr, i64, ptr, ...) @{STRING}(ptr sret({{ ptr, i64, [16 x i8] }}) align 8 %r, "
        f"ptr {printer}, i64 328, ptr @format, double %d)\n  ret void\n}}\n"
        f"declare void @{STRING}(ptr, ptr, i64, ptr, ...)\n"
        "declare i32 @vsnprintf(ptr, i64, ptr, ptr)\ndeclare i32 @other(ptr, i64, ptr, ptr)\n"
    )


def test_a_number_becomes_a_library_string() -> None:
    assert "StdString.toText r 328#64 [.num d .f 6 0 false] (site 0)" in model(to_text("@vsnprintf"))


def test_a_library_string_from_another_function_is_refused() -> None:
    [(construct, _)] = refusals(project(to_text("@other")), "f")
    assert construct == "format function other than vsnprintf"


def test_an_address_in_a_constant_expression_is_an_ordinary_address() -> None:
    table = "@table = private constant [4 x i8] c\"abcd\", align 1\n"
    body = "define i64 @f(ptr %p) {{\n  %x = ptrtoint ptr %p to i64\n  %r = {} i64 %x, ptrtoint (ptr @table to i64)\n  ret i64 %r\n}}\n"
    assert "ptrDiff p (Ptr.loc (.glob " in model(table + body.format("sub"))
    assert refusals(project(table + body.format("add")), "f") == [("pointer converted to an integer", "")]
