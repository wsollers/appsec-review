"""When a call becomes a rule of the support library, and what the rule is told."""

from __future__ import annotations

import re

import pytest

from appsec_review.lean.compare.calls import NoGenerator, results
from appsec_review.lean.extract import contracts
from appsec_review.lean.extract.library import SUPPORT, Library
from appsec_review.lean.extract.translate import Project, Translated

from .programs import project, refusals

COMPARE = """
define dso_local i32 @f(ptr noundef %p, ptr noundef %q) {
  %r = call i32 @memcmp(ptr noundef %p, ptr noundef %q, i64 noundef 4)
  ret i32 %r
}
"""
OWN = "define WORDS i32 @memcmp(ptr noundef %p, ptr noundef %q, i64 noundef %n) {\n  ret i32 7\n}\n"
DECLARED = "declare i32 @memcmp(ptr noundef, ptr noundef, i64 noundef)\n"


def model(p: Project, symbol: str = "f") -> tuple[Translated, str]:
    result = p.translate("0.cpp", symbol)
    assert isinstance(result, Translated), result
    return result, Library(p).module(("0.cpp", symbol)).text


@pytest.mark.parametrize("words", ["dso_local", "internal", "weak dso_local"])
def test_a_function_the_program_defines_is_not_replaced_by_a_rule(words: str) -> None:
    result, text = model(project(COMPARE + OWN.replace("WORDS", words)))
    assert result.callees == [("0.cpp", "memcmp")]
    assert "Libc.memcmp" not in text


def test_a_definition_in_another_unit_counts_too() -> None:
    result, _ = model(project(COMPARE + DECLARED, OWN.replace("WORDS", "dso_local")))
    assert result.callees == [("1.cpp", "memcmp")]


@pytest.mark.parametrize("rest", [DECLARED, OWN.replace("WORDS", "available_externally dso_local")], ids=["declared", "copy"])
def test_the_library_function_has_a_rule(rest: str) -> None:
    result, text = model(project(COMPARE + rest))
    assert result.contracts == ["memcmp"]
    assert "Libc.memcmp p q 4#64 p'left q'left" in text


def test_the_checksum_keeps_its_rule_although_the_program_compiles_it() -> None:
    body = """
define dso_local i64 @f(ptr noundef %p) {
  %r = call i64 @crc32(i64 noundef 0, ptr noundef %p, i32 noundef 4)
  ret i64 %r
}
define dso_local i64 @crc32(i64 noundef %c, ptr noundef %p, i32 noundef %n) {
  ret i64 0
}
"""
    assert model(project(body))[0].contracts == ["crc32"]


THROWS = """
@.msg = private unnamed_addr constant [4 x i8] c"abcTAIL", align 1
define dso_local void @f(ptr noundef %p) {
  call void @_ZSt20__throw_length_errorPKc(ptr noundef ARG) #0
  unreachable
}
declare void @_ZSt20__throw_length_errorPKc(ptr noundef) #0
attributes #0 = { noreturn }
"""


@pytest.mark.parametrize(
    ("argument", "tail", "rule"),
    [
        ("@.msg", r"\00", 'Libc.throwStd "std::length_error"'),
        ("@.msg", "d", 'Libc.throwMsg "std::length_error"'),
        ("%p", r"\00", "Libc.throwMsg \"std::length_error\" p p'left"),
    ],
    ids=["text", "no-end", "pointer"],
)
def test_the_message_of_an_exception_is_read_unless_it_is_a_constant_text(argument: str, tail: str, rule: str) -> None:
    assert rule in model(project(THROWS.replace("ARG", argument).replace("TAIL", tail)))[1]


VIEW = "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEcvSt17basic_string_viewIcS2_EEv"
VIEWS = f"""
define dso_local PART @f(ptr noundef %p) {{
  %v = call PAIR @{VIEW}(ptr noundef nonnull align 8 dereferenceable(32) %p)
  %r = extractvalue PAIR %v, AT
  ret PART %r
}}
declare PAIR @{VIEW}(ptr noundef nonnull align 8 dereferenceable(32))
"""


@pytest.mark.parametrize("at", [0, 1])
def test_a_rule_can_return_a_length_and_a_pointer(at: int) -> None:
    views = VIEWS.replace("PAIR", "{ i64, ptr }").replace("PART", ("i64", "ptr")[at]).replace("AT", str(at))
    text = model(project(views))[1]
    assert "StdString.view p" in text and "(ext : Ext)" not in text
    assert f"pure v.{at + 1}" in text


def test_a_rule_is_not_used_for_a_declaration_with_other_registers() -> None:
    swapped = VIEWS.replace("PAIR", "{ ptr, i64 }").replace("PART", "ptr").replace("AT", "0")
    assert refusals(project(swapped), "f") == [("declaration that disagrees with its contract", VIEW)]


def test_text_in_a_member_is_limited_to_the_member() -> None:
    text = r"""
%struct.s = type { [8 x i8], [8 x i8] }
@.fmt = private unnamed_addr constant [3 x i8] c"%s\00", align 1
define dso_local i64 @f(ptr noundef %p, ptr noundef %out) {
  %name = getelementptr inbounds %struct.s, ptr %p, i32 0, i32 0
  %text = getelementptr inbounds [8 x i8], ptr %name, i64 0, i64 0
  %r = call i32 (ptr, i64, ptr, ...) @snprintf(ptr noundef %out, i64 noundef 4, ptr noundef @.fmt, ptr noundef %text)
  %n = call i64 @strlen(ptr noundef %text)
  ret i64 %n
}
declare i32 @snprintf(ptr noundef, i64 noundef, ptr noundef, ...)
declare i64 @strlen(ptr noundef)
"""
    lines = model(project(text))[1].splitlines()
    assert [("(some 8)" in line) for line in lines if "Libc.snprintf" in line or "Libc.strlen" in line] == [True, True]


@pytest.mark.parametrize(
    ("packed", "fields", "pieces"),
    [(False, (("int", 8), ("ptr",)), 2), (True, (("ptr",),), 1), (False, (("int", 32), ("int", 32)), 0)],
)
def test_the_registers_of_a_returned_structure(packed: bool, fields: tuple[tuple[object, ...], ...], pieces: int) -> None:
    ret = ("struct", packed, fields)
    if pieces:
        assert results(ret, lambda t: t) == list(fields)
    else:
        with pytest.raises(NoGenerator):
            results(ret, lambda t: t)


def lean_definitions() -> dict[str, str]:
    """The text of each definition in the support library, by its name with the namespace."""
    found = {}
    for file in sorted(SUPPORT.glob("CxxModel/*.lean")):
        text = re.sub(r"/-.*?-/|--[^\n]*", "", file.read_text("utf-8"), flags=re.S)
        space = re.search(r"^namespace CxxModel\.?(\S*)", text, re.M)
        for part in re.split(r"^(?=[@\w])", text, flags=re.M):
            if named := re.match(r"(?:@\[[^\]]*\]\s*)?(?:(?:private|partial) )*def (\S+)", part):
                found[f"{space[1] if space else ''}.{named[1]}"] = part[named.end():]
    return found


def test_every_rule_that_gets_memory_from_operator_new_says_so() -> None:
    texts = lean_definitions()
    rules = {rule.op for rule in contracts.LIBC.values()}
    assert rules <= texts.keys()
    # An exception of the library has its text in such memory, although ``Libc.throwStd`` leaves that out.
    allocating = {"Libc.opNew", "Libc.throwStd"}
    while more := {name for name, text in texts.items() if name not in allocating and any(
            re.search(rf"(?<![\w.])(?:{re.escape(other)}|{re.escape(other.rpartition('.')[2])})(?![\w'])", text)
            for other in allocating)}:
        allocating |= more
    assert contracts.ALLOCATES == (allocating & rules) - {"Libc.throwStd"}
