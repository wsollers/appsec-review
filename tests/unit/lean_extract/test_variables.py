"""Variables that exist for the whole run: a model names them and does not say what they hold."""

from __future__ import annotations

import pytest

from appsec_review.lean.extract.debuginfo import declared_const, variable_text
from appsec_review.lean.extract.inventory import Places, UnitDigests
from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.statics import Storage
from appsec_review.lean.extract.translate import Project, Translated

from .programs import model, project, refusals

COUNT = """
define LINKAGE i32 @NAME() {
  %a = load i32, ptr @v, align 4
  %b = add i32 %a, 1
  store i32 %b, ptr @v, align 4
  ret i32 %a
}
"""


def count(name: str = "f", linkage: str = "dso_local") -> str:
    return COUNT.replace("NAME", name).replace("LINKAGE", linkage)


def translated(p: Project, symbol: str = "f", unit: str = "0.cpp") -> Translated:
    result = p.translate(unit, symbol)
    assert isinstance(result, Translated), result
    return result


def text_of(p: Project, symbol: str = "f") -> str:
    return Library(p).module(("0.cpp", symbol)).text


def test_a_model_never_says_what_a_variable_starts_with() -> None:
    texts = [text_of(project(f"@v = dso_local global i32 {n}, align 4\n" + count())) for n in (1, 7)]
    assert texts[0] == texts[1]
    assert 'def state : List Storage := [\n  { name := "v", align := 4, size := 4 }]' in texts[0]
    assert "def globals : List (String × Block) := [\n]" in texts[0]
    assert '(.glob "v")' in texts[0]


def test_a_model_without_variables_does_not_mention_them() -> None:
    assert "Storage" not in text_of(project("define dso_local void @f() {\n  ret void\n}\n"))


@pytest.mark.parametrize(
    "line",
    [
        "@v = internal thread_local global i32 7, align 4",
        "@v = external thread_local global i32, align 4",
    ],
)
def test_a_thread_local_variable_is_one_variable(line: str) -> None:
    text = (
        line
        + """
define dso_local i32 @f() {
  %p = call align 4 ptr @llvm.threadlocal.address.p0(ptr align 4 @v)
  store i32 1, ptr %p, align 4
  %q = call align 4 ptr @llvm.threadlocal.address.p0(ptr align 4 @v)
  %r = load i32, ptr %q, align 4
  ret i32 %r
}
declare ptr @llvm.threadlocal.address.p0(ptr)
"""
    )
    p = project(text)
    (name,) = translated(p).state
    assert text_of(p).count(f'(.glob "{name}")') == 2


def test_a_caller_lists_the_variables_of_what_it_calls() -> None:
    text = """
@v = internal global i32 1, align 4
define dso_local i32 @f() {
  %r = call i32 @g()
  ret i32 %r
}
""" + count("g", "internal")
    assert list(translated(project(text)).state) == ["v@0.cpp"]


def test_a_variable_that_only_an_address_leads_to_is_listed() -> None:
    text = """
@v = internal global i32 1, align 4
@k = dso_local constant ptr @v, align 8
define dso_local i32 @f() {
  %p = load ptr, ptr @k, align 8
  %r = load i32, ptr %p, align 4
  ret i32 %r
}
"""
    t = translated(project(text))
    assert (list(t.globals), list(t.state)) == (["k"], ["v@0.cpp"])


def test_a_variable_of_another_unit_is_described_by_its_definition() -> None:
    p = project("@v = external global i32, align 4\n" + count(), "@v = dso_local global i32 1, align 16\n")
    assert translated(p).state == {"v": Storage("v", 16, 4, False, "1.cpp", "v")}


@pytest.mark.parametrize(
    ("line", "constant", "defined"),
    [
        ("@v = external global i32, align 4", False, False),
        ("@v = external constant i32, align 4", True, False),
        ("@v = weak constant i32 1, align 4", True, True),
    ],
)
def test_storage_without_a_final_definition_has_unknown_contents(
    line: str, constant: bool, defined: bool
) -> None:
    p = project(line + "\n" + count())
    assert translated(p).state == {"v": Storage("v", 4, 4, constant, "0.cpp", "v", defined=defined)}
    assert ("const := true" in text_of(p)) is constant


@pytest.mark.parametrize(
    ("other", "construct"),
    [
        ("@v = external global [0 x i32], align 4", None),
        ("@v = external global i64, align 8", "global variable with several different declarations"),
        ("@v = extern_weak global i32, align 4", "symbol that may be absent"),
        ("@w = dso_local global i32 1, align 4\n@v = alias i32, ptr @w", "external global variable"),
    ],
)
def test_every_declaration_counts_whichever_unit_comes_first(other: str, construct: str | None) -> None:
    units = ["@v = external global i32, align 4\n" + count(), other + "\n"]
    for order in (units, units[::-1]):
        p = project(*order)
        unit = f"{order.index(units[0])}.cpp"
        if construct is None:
            assert translated(p, unit=unit).state["v"].size == 4
        else:
            assert refusals(p, "f", unit) == [(construct, "v")]


@pytest.mark.parametrize(
    ("kind", "own"), [("internal global", True), ("internal constant", False), ("global", False)]
)
def test_copies_that_use_a_file_local_variable_stay_apart(kind: str, own: bool) -> None:
    text = f"@v = {kind} i32 1, align 4\ndefine linkonce_odr ptr @f() {{\n  ret ptr @v\n}}\n"
    module = project(text).units["0.cpp"].module
    assert UnitDigests(module).function("f").own_state is own


def test_a_variable_is_shown_with_its_source_name_and_type() -> None:
    text = """
@v = dso_local global ptr null, align 8, !dbg !1
@w = dso_local global i32 0, align 4
!1 = !DIGlobalVariableExpression(var: !2, expr: !DIExpression())
!2 = distinct !DIGlobalVariable(name: "ms_File", linkageName: "v", scope: !3, type: !6, isDefinition: true, declaration: !4)
!3 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14)
!4 = !DIDerivedType(tag: DW_TAG_member, name: "ms_File", scope: !5, baseType: !6, flags: DIFlagStaticMember)
!5 = !DICompositeType(tag: DW_TAG_class_type, name: "CNet")
!6 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !7, size: 64)
!7 = !DIBasicType(name: "char", size: 8, encoding: DW_ATE_signed_char)
"""
    module = project(text).units["0.cpp"].module
    scope = Places(module).scope
    assert variable_text(module, "v", scope) == ("CNet::ms_File", "char *")
    assert variable_text(module, "w", scope) == ("w", "type not recorded")


@pytest.mark.parametrize(("ref", "expected"), [
    ("!3", False), ("!4", True), ("!5", False), ("!6", True), ("!7", True), ("!9", True), ("!99", None),
], ids=["int", "const-int", "pointer-to-const", "const-pointer", "alias-of-const", "array-of-const", "no-type"])
def test_what_cpp_calls_const_is_read_from_the_type_of_the_variable_itself(ref: str, expected: bool | None) -> None:
    text = f"""
@v = internal global i32 0, align 4, !dbg !1
!1 = !DIGlobalVariableExpression(var: !2, expr: !DIExpression())
!2 = distinct !DIGlobalVariable(name: "v", type: {ref}, isLocal: true, isDefinition: true)
!3 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!4 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !3)
!5 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !4, size: 64)
!6 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !5)
!7 = !DIDerivedType(tag: DW_TAG_typedef, name: "Fixed", baseType: !4)
!8 = !DISubrange(count: 3)
!9 = !DICompositeType(tag: DW_TAG_array_type, baseType: !7, elements: !{{!8}})
"""
    assert declared_const(project(text).units["0.cpp"].module, "v") is expected


FIRST_USE = """
@_ZZ1fvE1v = internal global i32 0, align 4
@_ZGVZ1fvE1v = internal global i64 0, align 8
@__dso_handle = external hidden global i8
define dso_local i32 @f() {
  %1 = load atomic i8, ptr @_ZGVZ1fvE1v acquire, align 8
  %2 = icmp eq i8 %1, 0
  br i1 %2, label %3, label %8
3:
  %4 = call i32 @__cxa_guard_acquire(ptr @_ZGVZ1fvE1v)
  %5 = icmp ne i32 %4, 0
  br i1 %5, label %6, label %8
6:
  store i32 9, ptr @_ZZ1fvE1v, align 4
  %7 = call i32 @__cxa_atexit(ptr @h, ptr @_ZZ1fvE1v, ptr @__dso_handle)
  call void @__cxa_guard_release(ptr @_ZGVZ1fvE1v)
  br label %8
8:
  %9 = load i32, ptr @_ZZ1fvE1v, align 4
  ret i32 %9
}
declare i32 @__cxa_guard_acquire(ptr)
declare void @__cxa_guard_release(ptr)
declare i32 @__cxa_atexit(ptr, ptr, ptr)
declare void @h(ptr)
"""


def test_a_local_static_is_set_up_by_the_call_that_finds_it_unready() -> None:
    p = project(FIRST_USE)
    t = translated(p)
    assert sorted(t.state) == ["_ZGVZ1fvE1v@0.cpp", "_ZZ1fvE1v@0.cpp"]
    assert t.contracts == ["__cxa_guard_acquire", "__cxa_atexit", "__cxa_guard_release"]
    text = text_of(p)
    steps = [text.index(f"Libc.{x}") for x in ("guardTest", "guardAcquire", "atExit", "guardRelease")]
    assert steps == sorted(steps)


def test_the_result_of_registering_an_exit_function_is_not_made_up() -> None:
    text = """
define dso_local i32 @f() {
  %r = call i32 @__cxa_atexit(ptr @h, ptr null, ptr null)
  ret i32 %r
}
declare i32 @__cxa_atexit(ptr, ptr, ptr)
declare void @h(ptr)
"""
    assert refusals(project(text), "f") == [("result that the model leaves out", "__cxa_atexit")]


def test_only_guards_are_read_as_guards() -> None:
    for name, call in (("v", "loadInt 1"), ("_ZGVZ1fvE1x", "Libc.guardTest")):
        text = f"@{name} = internal global i8 0, align 8\ndefine dso_local i8 @f() {{\n  %r = load atomic i8, ptr @{name} acquire, align 8\n  ret i8 %r\n}}\n"
        used = {x for x in ("loadInt 1", "Libc.guardTest") if x in model(text)}
        assert used == {call}


def test_functions_that_call_each_other_name_the_variables_of_all_of_them() -> None:
    body = """
define dso_local void @{me}() {{
  store i32 1, ptr @{v}, align 4
  call void @{other}()
  ret void
}}
declare void @{other}()
"""
    units = [
        "@v = dso_local global i32 0, align 4\n" + body.format(me="a", other="b", v="v"),
        "@w = dso_local global i32 0, align 4\n" + body.format(me="b", other="a", v="w"),
    ]
    p = project(*units)
    assert set(translated(p, "a").state) == set(translated(p, "b", "1.cpp").state) == {"v", "w"}
    text = Library(p).module(("0.cpp", "a")).text
    assert (
        'def state : List Storage := [\n  { name := "v", align := 4, size := 4 },\n'
        '  { name := "w", align := 4, size := 4 }]'
    ) in text
    assert "def state : List Storage := Model.x0_cpp.a.state" in text
