"""Constants, addresses in constants and addresses of functions, and what stays refused."""

from __future__ import annotations

import pytest

from appsec_review.lean.extract.leanprint import block_text
from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.statics import Address, GlobalData
from appsec_review.lean.extract.translate import Project, Refused, Translated

from .programs import project, refusals

READ = """
define dso_local ptr @f() {
  ret ptr @SYMBOL
}
"""


def read(symbol: str) -> str:
    return READ.replace("SYMBOL", symbol)


def translated(p: Project, symbol: str = "f", unit: str = "0.cpp") -> Translated:
    result = p.translate(unit, symbol)
    assert isinstance(result, Translated), result
    return result


def text_of(t: Translated, p: Project) -> str:
    return Library(p).module((t.unit, t.symbol)).text


def stored(g: GlobalData) -> dict[int, Address]:
    """The addresses in a constant by offset."""
    return {i: x[0] for i, x in enumerate(g.data) if isinstance(x, tuple) and x[1] == 0}


def test_a_constant_without_addresses_is_a_list_of_byte_values() -> None:
    text = "@k = dso_local constant { i8, i32 } { i8 7, i32 258 }, align 4\n" + read("k")
    assert block_text(translated(project(text)).globals["k"]) == (
        "{ Block.ofNats 4 [7, 256, 256, 256, 2, 1, 0, 0] with named := true }"
    )


@pytest.mark.parametrize("mark", ["", "local_unnamed_addr ", "unnamed_addr "])
def test_only_constants_whose_address_has_a_meaning_have_their_own(mark: str) -> None:
    t = translated(project(f"@k = linkonce_odr {mark}constant i8 7, align 1\n" + read("k")))
    assert t.globals["k"].named is (mark != "unnamed_addr ")
    assert ("with named := true" in block_text(t.globals["k"])) is (mark != "unnamed_addr ")


def test_a_literal_has_no_name() -> None:
    t = translated(project('@.str = private unnamed_addr constant [2 x i8] c"a\\00", align 1\n' + read(".str")))
    assert [block_text(g) for g in t.globals.values()] == ["Block.ofNats 1 [97, 0]"]


def test_a_table_of_addresses_brings_everything_it_leads_to() -> None:
    text = """
@word = private unnamed_addr constant [3 x i8] c"ab\\00", align 1
@inner = internal constant [2 x i32] [i32 1, i32 2], align 4
@table = dso_local constant { i64, ptr, ptr, ptr } { i64 5, ptr @word, ptr getelementptr inbounds ([2 x i32], ptr @inner, i64 0, i64 1), ptr @g }, align 8
define dso_local void @g() {
  ret void
}
""" + read("table")
    t = translated(project(text))
    (word,) = [n for n in t.globals if n.startswith("const_")]
    assert set(t.globals) == {"table", word, "inner@0.cpp"}
    assert stored(t.globals["table"]) == {
        8: Address(word),
        16: Address("inner@0.cpp", 4),
        24: Address("g", code=True),
    }
    assert block_text(t.globals["table"]) == (
        "{ Block.ofParts 8 [.bytes [5, 0, 0, 0, 0, 0, 0, 0], "
        f'.ptr (.loc (.glob "{word}") 0), .ptr (.loc (.glob "inner@0.cpp") 4), .ptr (.loc (.code "g") 0)] '
        "with named := true }"
    )


def test_file_local_symbols_of_two_units_stay_apart() -> None:
    text = """
@k = internal constant i32 VALUE, align 4
define internal void @h() {
  ret void
}
define dso_local ptr @NAME(i1 %c) {
  %r = select i1 %c, ptr @k, ptr @h
  ret ptr %r
}
"""
    p = project(text.replace("VALUE", "1").replace("NAME", "a"), text.replace("VALUE", "2").replace("NAME", "b"))
    a, b = translated(p, "a"), translated(p, "b", "1.cpp")
    assert a.globals["k@0.cpp"].data == (1, 0, 0, 0)
    assert b.globals["k@1.cpp"].data == (2, 0, 0, 0)
    assert '(.code "h@0.cpp")' in text_of(a, p)
    assert '(.code "h@1.cpp")' in text_of(b, p)


def test_a_constant_of_another_unit_has_its_contents() -> None:
    p = project("@k = external constant i32, align 4\n" + read("k"), "@k = dso_local constant i32 9, align 4\n")
    assert translated(p).globals["k"].data == (9, 0, 0, 0)


def test_units_that_disagree_about_a_constant_are_refused() -> None:
    k = "@k = linkonce_odr constant i32 VALUE, align 4\n"
    p = project(k.replace("VALUE", "1") + read("k"), k.replace("VALUE", "2"))
    assert refusals(p, "f") == [("global variable with several different definitions", "k")]


STORAGE = [
    ("@v = external global [0 x i32], align 4", "external global variable"),
    ("%T = type opaque\n@v = external global %T, align 1", "external global variable"),
    ("@v = extern_weak global i32, align 4", "symbol that may be absent"),
]


@pytest.mark.parametrize(("line", "construct"), STORAGE, ids=[str(i) for i in range(len(STORAGE))])
@pytest.mark.parametrize("through", [False, True], ids=["direct", "constant"])
def test_storage_without_a_description_is_refused(line: str, construct: str, through: bool) -> None:
    text = line + "\n@k = dso_local constant ptr @v, align 8\n" + read("k" if through else "v")
    assert refusals(project(text), "f") == [(construct, "v")]


def test_type_data_of_the_library_is_only_an_address() -> None:
    text = """
@_ZTVN10__cxxabiv117__class_type_infoE = external global [0 x ptr]
@_ZTS1A = linkonce_odr dso_local constant [3 x i8] c"1A\\00", align 1
@_ZTI1A = linkonce_odr dso_local constant { ptr, ptr } { ptr getelementptr inbounds (ptr, ptr @_ZTVN10__cxxabiv117__class_type_infoE, i64 2), ptr @_ZTS1A }, align 8
""" + read("_ZTI1A")
    t = translated(project(text))
    assert set(t.globals) == {"_ZTI1A", "_ZTS1A"}
    assert stored(t.globals["_ZTI1A"])[0] == Address("_ZTVN10__cxxabiv117__class_type_infoE", 16)


def test_a_function_without_a_model_is_still_an_address() -> None:
    p = project("declare void @out()\n" + read("out"))
    assert '(Ptr.loc (.code "out") 0)' in text_of(translated(p), p)


def test_a_function_that_may_be_absent_is_refused() -> None:
    assert refusals(project("declare extern_weak void @out()\n" + read("out")), "f") == [
        ("symbol that may be absent", "out")
    ]


@pytest.mark.parametrize(
    ("contents", "construct"),
    [
        ("i64 ptrtoint (ptr @g to i64)", "constant that contains an address"),
        ("x86_fp80 0xK3FFF8000000000000000", "floating point"),
        ("<2 x i32> <i32 1, i32 2>", "compiled form that could not be read"),
    ],
    ids=["number-of-address", "long-double", "vector"],
)
def test_contents_without_an_exact_form_are_refused(contents: str, construct: str) -> None:
    text = f"@k = dso_local constant {contents}, align 16\ndeclare void @g()\n" + read("k")
    assert [c for c, _ in refusals(project(text), "f")] == [construct]


def test_a_stored_nan_keeps_its_exact_bits() -> None:
    text = "@k = dso_local constant double 0x7FF8000000000001, align 8\n" + read("k")
    assert block_text(translated(project(text)).globals["k"]) == (
        "{ Block.ofNats 8 [1, 0, 0, 0, 0, 0, 248, 127] with named := true }")


def test_a_format_with_a_byte_that_is_not_text_is_read_when_it_is_used() -> None:
    text = """
@fmt = private constant { [1 x i8], [1 x i8], [1 x i8] } { [1 x i8] c"a", [1 x i8] undef, [1 x i8] zeroinitializer }, align 1
define dso_local i32 @f(ptr noundef %p) {
  %r = call i32 (ptr, i64, ptr, ...) @snprintf(ptr noundef %p, i64 noundef 4, ptr noundef @fmt)
  ret i32 %r
}
declare i32 @snprintf(ptr, i64, ptr, ...)
"""
    p = project(text)
    assert "Libc.formatAt" in text_of(translated(p), p)


@pytest.mark.parametrize(("operand", "answer"), [("%n", "let r : Bool ← openAnswer"), ("3", "pure true")], ids=["value", "literal"])
def test_is_constant_is_open_for_a_value(operand: str, answer: str) -> None:
    text = f"""
define dso_local i1 @f(i64 %n) {{
  %r = call i1 @llvm.is.constant.i64(i64 {operand})
  ret i1 %r
}}
declare i1 @llvm.is.constant.i64(i64)
"""
    p = project(text)
    assert answer in text_of(translated(p), p)


def test_an_unsupported_table_does_not_hide_the_reason() -> None:
    result = project("@k = dso_local constant [5000 x i8] zeroinitializer, align 1\n" + read("k")).translate("0.cpp", "f")
    assert isinstance(result, Refused)
    assert result.reasons[0].construct == "large constant table"
