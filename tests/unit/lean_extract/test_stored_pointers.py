"""Whether a function uses memory through a pointer that it did not get as an argument.

A condition can say that a pointer kept in memory leads into the object of an argument. That is harmless
only if no code follows that pointer, so each way to follow one has a case here."""

from __future__ import annotations

import re

import pytest

from appsec_review.lean.extract.contracts import LIBC, SPECIAL
from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.limits import FOLLOWS, LEAVES_TEXT, Limits
from appsec_review.lean.extract.translate import Refused, Translated

from .programs import project
from .test_exceptions import CLASSES, RUNTIME, catching, thrower
from .test_library_contracts import lean_definitions
from .test_limits import UNIT, compiled

STRING = "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE"
OF_CONST = STRING.replace("_ZN", "_ZNK")
#: An object with a pointer that may lead to its own ``text``.
COMMON = f"""
%struct.Log = type {{ ptr, i64, [16 x i8], i64 }}
@kept = dso_local global ptr null, align 8
@text = dso_local global [8 x i8] zeroinitializer, align 1
declare void @llvm.memcpy.p0.p0.i64(ptr, ptr, i64, i1)
declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)
declare i64 @strlen(ptr)
declare ptr @malloc(i64)
declare void @free(ptr)
declare ptr @_ZSt18_Rb_tree_incrementPSt18_Rb_tree_node_base(ptr)
declare i64 @{OF_CONST}4sizeEv(ptr)
declare ptr @{OF_CONST}5c_strEv(ptr)
declare ptr @{STRING}5beginEv(ptr)
declare i32 @{OF_CONST}7compareEPKc(ptr, ptr)
declare void @{STRING}9push_backEc(ptr, i8)
declare void @{STRING}5clearEv(ptr)
declare void @{STRING}C1ERKS4_(ptr, ptr)
declare void @{STRING}D1Ev(ptr)
declare ptr @allocate(i64)
declare void @report(ptr)
declare void @count(i64)
declare {{ ptr, i64 }} @split(i64)
define dso_local ptr @stored_in(ptr noundef %p) {{
  %q = load ptr, ptr %p, align 8
  ret ptr %q
}}
define dso_local void @clear_at(ptr noundef %p) {{
  store i8 0, ptr %p, align 1
  ret void
}}
define dso_local void @keep(ptr noundef %p) {{
  store ptr %p, ptr @kept, align 8
  ret void
}}
define dso_local void @clear_kept() {{
  %q = load ptr, ptr @kept, align 8
  store i8 0, ptr %q, align 1
  ret void
}}
define internal i32 @by_number(i64 %c.coerce) {{
  %p = inttoptr i64 %c.coerce to ptr
  %v = load i32, ptr %p, align 4
  ret i32 %v
}}
"""
FUNCTION = "define dso_local void @f(ptr noundef %p, ptr noundef %o, i64 noundef %n) {{\nentry:\n{}\n  ret void\n}}\n"

USED = {
    "read": "%q = load ptr, ptr %p\n %v = load i8, ptr %q",
    "written": "%q = load ptr, ptr %p\n store i8 0, ptr %q",
    "moved": "%q = load ptr, ptr %p\n %r = getelementptr i8, ptr %q, i64 %n\n store i8 0, ptr %r",
    "one-of-two": "%q = load ptr, ptr %p\n %c = icmp eq i64 %n, 0\n %r = select i1 %c, ptr %q, ptr %p\n store i8 0, ptr %r",
    "copied-from": "%q = load ptr, ptr %p\n call void @llvm.memcpy.p0.p0.i64(ptr %o, ptr %q, i64 1, i1 false)",
    "filled": "%q = load ptr, ptr %p\n call void @llvm.memset.p0.i64(ptr %q, i8 0, i64 %n, i1 false)",
    "measured-text": "%q = load ptr, ptr %p\n %v = call i64 @strlen(ptr %q)",
    "bytes-copied": "%x = alloca ptr\n call void @llvm.memcpy.p0.p0.i64(ptr %x, ptr %p, i64 8, i1 false)\n %q = load ptr, ptr %x\n"
    " store i8 0, ptr %q",
    "at-an-unknown-place": "%a = getelementptr i8, ptr %p, i64 %n\n %q = load ptr, ptr %a\n store i8 0, ptr %q",
    "returned-by-a-function": "%q = call ptr @stored_in(ptr %p)\n store i8 0, ptr %q",
    "passed-to-a-function": "%q = load ptr, ptr %p\n call void @clear_at(ptr %q)",
    "kept-for-a-function": "%q = load ptr, ptr %p\n call void @keep(ptr %q)\n call void @clear_kept()",
    "an-argument-kept-for-a-function": "call void @keep(ptr %p)\n call void @clear_kept()",
    "behind-a-pointer-to-a-function": "%c = icmp eq i64 %n, 0\n %g = select i1 %c, ptr @clear_at, ptr null\n"
    " %q = load ptr, ptr %p\n call void %g(ptr %q)",
    "in-a-pair": "%q = load ptr, ptr %p\n %a = insertvalue { ptr, i64 } undef, ptr %q, 0\n"
    " %b = insertvalue { ptr, i64 } %a, i64 %n, 1\n %r = extractvalue { ptr, i64 } %b, 0\n store i8 0, ptr %r",
    "pair-from-outside": "%b = call { ptr, i64 } @split(i64 %n)\n %q = extractvalue { ptr, i64 } %b, 0\n store i8 0, ptr %q",
    "result-from-outside": "%q = call ptr @allocate(i64 %n)\n store i8 0, ptr %q",
    "given-to-outside": "%q = load ptr, ptr %p\n call void @report(ptr %q)",
    "object-given-to-outside": "call void @report(ptr %p)",
    "tree-step": "%q = call ptr @_ZSt18_Rb_tree_incrementPSt18_Rb_tree_node_base(ptr %p)",
    "string-compared": f"%v = call i32 @{OF_CONST}7compareEPKc(ptr %p, ptr %o)",
    "string-extended": f"call void @{STRING}9push_backEc(ptr %p, i8 0)",
    "string-cleared": f"call void @{STRING}5clearEv(ptr %p)",
    "string-copied": f"call void @{STRING}C1ERKS4_(ptr %o, ptr %p)",
    "string-read": f"%q = call ptr @{OF_CONST}5c_strEv(ptr %p)\n %v = load i8, ptr %q",
    "string-stepped-through": f"%q = call ptr @{STRING}5beginEv(ptr %p)\n %r = getelementptr i8, ptr %q, i64 %n\n %v = load i8, ptr %r",
}
NUMBERS = {
    "read-from-memory": "%i = load i64, ptr %p\n %q = inttoptr i64 %i to ptr\n store i8 0, ptr %q",
    "passed-on": "%i = load i64, ptr %p\n %v = call i32 @by_number(i64 %i)",
    "calculated": "%i = ptrtoint ptr %p to i64\n %j = add i64 %i, %n\n %q = inttoptr i64 %j to ptr\n store i8 0, ptr %q",
}
UNUSED = {
    "own-members": "%q = getelementptr inbounds %struct.Log, ptr %p, i32 0, i32 2, i64 %n\n store i8 0, ptr %q",
    "both-arguments": "%v = load i8, ptr %p\n store i8 %v, ptr %o",
    "an-argument-in-a-pair": "%a = insertvalue { ptr, i64 } undef, ptr %p, 0\n %b = insertvalue { ptr, i64 } %a, i64 %n, 1\n"
    " %r = extractvalue { ptr, i64 } %b, 0\n store i8 0, ptr %r",
    "own-memory": "%x = alloca [8 x i8]\n store i64 0, ptr %x\n %q = call ptr @malloc(i64 8)\n store i64 0, ptr %q",
    "a-variable": "store i8 0, ptr @text",
    "loaded": "%q = load ptr, ptr %p\n %c = icmp eq ptr %q, null",
    "compared": "%q = load ptr, ptr %p\n %r = getelementptr i8, ptr %p, i64 16\n %c = icmp eq ptr %q, %r",
    "moved-in-memory": "%q = load ptr, ptr %p\n store ptr %q, ptr %o",
    "kept": "%q = load ptr, ptr %p\n call void @keep(ptr %q)",
    "returned-and-dropped": "%x = alloca ptr\n store ptr %p, ptr %x\n %q = call ptr @stored_in(ptr %x)",
    "released": "%q = load ptr, ptr %p\n call void @free(ptr %q)",
    "argument-passed-as-a-number": "%i = ptrtoint ptr %p to i64\n %v = call i32 @by_number(i64 %i)",
    "number-given-to-outside": "%v = load i64, ptr %p\n call void @count(i64 %v)",
    "string-measured": f"%v = call i64 @{OF_CONST}4sizeEv(ptr %p)",
    "string-text-looked-up": f"%q = call ptr @{OF_CONST}5c_strEv(ptr %p)\n %c = icmp eq ptr %q, null",
    "string-destroyed": f"call void @{STRING}D1Ev(ptr %p)",
}


def follows(text: str, name: str = "f") -> bool:
    p = project(text)
    result = p.translate("0.cpp", name)
    assert isinstance(result, Translated), result
    return Limits(Library(p)).uses_stored_pointers(("0.cpp", name))


@pytest.mark.parametrize("name", USED)
def test_code_that_follows_a_stored_pointer_is_found(name: str) -> None:
    assert follows(COMMON + FUNCTION.format(USED[name]))


@pytest.mark.parametrize("name", UNUSED)
def test_code_that_only_moves_a_stored_pointer_does_not_follow_it(name: str) -> None:
    assert not follows(COMMON + FUNCTION.format(UNUSED[name]))


@pytest.mark.parametrize("name", NUMBERS)
def test_a_function_that_makes_a_pointer_from_a_number_has_no_model(name: str) -> None:
    result = project(COMMON + FUNCTION.format(NUMBERS[name])).translate("0.cpp", "f")
    assert isinstance(result, Refused)
    assert "integer converted to a pointer" in {reason.construct for reason in result.reasons}


@pytest.mark.parametrize(
    ("name", "found"),
    [
        ("right_first_byte", False),
        ("right_two_calls", False),
        ("right_variable", False),
        ("right_called_member", True),
        ("right_virtual_base", True),
        ("right_outside", True),
    ],
)
def test_compiled_code_gets_the_same_answers(name: str, found: bool) -> None:
    limits, names = compiled()
    assert limits.uses_stored_pointers((UNIT, names[name])) is found


def test_the_question_leaves_the_list_of_unchecked_accesses_as_it_is() -> None:
    limits = Limits(Library(project(COMMON + FUNCTION.format(USED["read"]))))
    key = ("0.cpp", "f")
    assert (limits.places(key), limits.uses_stored_pointers(key), limits.places(key)) == ([], True, [])


def test_an_access_that_may_leave_a_part_counts_because_nothing_is_certain_about_it() -> None:
    body = "%q = getelementptr inbounds %struct.Log, ptr %p, i32 0, i32 2\n" + (
        " call void @llvm.memset.p0.i64(ptr %q, i8 0, i64 %n, i1 false)")
    assert follows(COMMON + FUNCTION.format(body))


def test_a_handler_follows_a_pointer_by_looking_at_the_exception_or_by_ending() -> None:
    def handler(body: str) -> bool:
        begin = "%c = call ptr @__cxa_begin_catch(ptr %p)\n  "
        return follows(RUNTIME + CLASSES + thrower("_ZTI4Base") + catching("catch ptr @_ZTI4Base", body=begin + body), "guarded")

    assert not handler("ret i32 %which")
    assert handler("%v = load i64, ptr %c\n  ret i32 %which")
    # Whatever was caught is destroyed here, and an exception of the library counts the owners of its text.
    assert handler("call void @__cxa_end_catch()\n  ret i32 %which")


@pytest.mark.parametrize("symbol", ["_ZNSt13runtime_errorD2Ev", "_ZNSt12out_of_rangeD1Ev"])
def test_destroying_an_exception_of_the_library_follows_the_pointer_to_its_text(symbol: str) -> None:
    assert follows(f"declare void @{symbol}(ptr)\n" + FUNCTION.format(f"call void @{symbol}(ptr %p)"))


def test_each_rule_that_loads_a_pointer_is_known_to_follow_it() -> None:
    """A rule for a string or for the tree under ``std::map`` is judged by its own table or function."""
    texts = lean_definitions()
    loading = {".loadPtr"}
    assert loading <= texts.keys()

    def uses(name: str, other: str) -> bool:
        space, _, short = other.rpartition(".")
        near = space in ("", "Libc", name.rpartition(".")[0])
        wanted = f"(?:{re.escape(other)}|{re.escape(short)})" if near else re.escape(other)
        return re.search(rf"(?<![\w.]){wanted}(?![\w'])", texts[name]) is not None

    while more := {name for name in texts if name not in loading and any(uses(name, other) for other in loading)}:
        loading |= more
    rules = {rule.op for rule in LIBC.values()} | {op for op, *_ in SPECIAL.values()}
    assert {op for op in loading & rules if not op.startswith(("StdString.", "StdTree."))} == FOLLOWS


def test_each_rule_for_a_string_is_known_to_leave_the_text_alone_or_counts_as_following_it() -> None:
    rules = {rule.op.removeprefix("StdString.") for rule in LIBC.values() if rule.op.startswith("StdString.")}
    assert LEAVES_TEXT <= rules
    assert {"appendN", "assignMove", "compareStr", "findChar", "reserve", "setLength", "substr"} <= rules - LEAVES_TEXT
