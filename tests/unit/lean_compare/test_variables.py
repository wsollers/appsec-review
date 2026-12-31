"""What the program's variables hold: a case chooses it, and both sides have to agree on it afterwards."""

from __future__ import annotations

from dataclasses import replace
from types import MappingProxyType

import pytest

from appsec_review.lean.compare import variables
from appsec_review.lean.compare.controls import choose, counting_printer
from appsec_review.lean.compare.inputs import Case as Input
from appsec_review.lean.compare.inputs import Generator, NoGenerator
from appsec_review.lean.compare.judge import Case, Run, judge, parse
from appsec_review.lean.compare.run import Comparer, Comparison, _Plan
from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.pointed_variables import storage
from appsec_review.lean.extract.translate import Project, Translated

from ..lean_extract.programs import project

PROGRAM = """
@v = dso_local global i32 5, align 4, !dbg !0
define dso_local i32 @f(ptr noundef %p) !dbg !10 {
  call void @llvm.dbg.value(metadata ptr %p, metadata !14, metadata !DIExpression()), !dbg !15
  %a = load i32, ptr %p, align 4
  store i32 %a, ptr @v, align 4
  ret i32 %a
}
declare void @llvm.dbg.value(metadata, metadata, metadata)
!llvm.dbg.cu = !{!2}
!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())
!1 = distinct !DIGlobalVariable(name: "v", scope: !2, file: !3, line: 1, type: !4, isLocal: false, isDefinition: true)
!2 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_17, file: !3, producer: "clang")
!3 = !DIFile(filename: "0.cpp", directory: "/target")
!4 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!10 = distinct !DISubprogram(name: "f", scope: !3, file: !3, line: 2, type: !11, unit: !2, retainedNodes: !16)
!11 = !DISubroutineType(types: !12)
!12 = !{!4, !13}
!13 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !4, size: 64)
!14 = !DILocalVariable(name: "p", arg: 1, scope: !10, file: !3, line: 2, type: !13)
!15 = !DILocation(line: 2, column: 1, scope: !10)
!16 = !{!14}
"""
GUARDED = """
@_ZGVZ1fvE1x = internal global i64 0, align 8
@_ZZ1fvE1x = internal global i32 0, align 4
define dso_local i32 @f() {
  %t = load atomic i8, ptr @_ZGVZ1fvE1x acquire, align 8
  %c = icmp eq i8 %t, 0
  br i1 %c, label %check, label %end
check:
  %n = call i32 @__cxa_guard_acquire(ptr @_ZGVZ1fvE1x)
  %d = icmp ne i32 %n, 0
  br i1 %d, label %set, label %end
set:
  store i32 7, ptr @_ZZ1fvE1x, align 4
  call void @__cxa_guard_release(ptr @_ZGVZ1fvE1x)
  br label %end
end:
  %r = load i32, ptr @_ZZ1fvE1x, align 4
  ret i32 %r
}
declare i32 @__cxa_guard_acquire(ptr)
declare void @__cxa_guard_release(ptr)
"""


def model(p: Project, symbol: str = "f") -> Translated:
    result = p.translate("0.cpp", symbol)
    assert isinstance(result, Translated), result
    return result


def cases(p: Project, count: int = 60) -> list[Input]:
    t = model(p)
    used = variables.variables(p.statics, t.state)
    unit = p.units["0.cpp"]
    return Generator(unit.module, unit.layout, t.function, [t.function], "m", 1, used).generate(count)


def test_a_variable_is_the_last_buffer_with_varied_contents() -> None:
    made = cases(project(PROGRAM))
    held = set()
    for c in made:
        assert variables.places(c) == {"g:v": len(c.buffers) - 1}
        assert (len(c.buffers[-1].data), c.buffers[-1].align) == (4, 4)
        held.add(tuple(c.buffers[-1].data))
    assert (5, 0, 0, 0) in held and len(held) > 10
    into = [c for c in made if c.args[0][:2] == ("p", len(c.buffers) - 1)]
    assert into and len(into) < len(made)


def test_a_guard_only_says_whether_the_set_up_is_done() -> None:
    held = {
        tuple(c.buffers[variables.places(c)["g:_ZGVZ1fvE1x@0.cpp"]].data) for c in cases(project(GUARDED))
    }
    assert held == {(done, *[0] * 7) for done in (0, 1)}


def test_a_first_use_variable_gets_all_three_wrong_guards() -> None:
    counted = counting_printer()
    Library(project(GUARDED)).variant(("0.cpp", "f"), "", counted)
    assert sum("first-use" in name for name, _ in choose(counted, 12)) == 3


@pytest.mark.parametrize(
    ("text", "reason"),
    [
        ("@v = external constant i32, align 4", "does not show what the constant v holds"),
        ("@v = dso_local global [9000 x i8] zeroinitializer, align 4", "its variables have 9000 bytes"),
    ],
    ids=["unknown-constant", "too-large"],
)
def test_contents_that_no_case_can_set(text: str, reason: str) -> None:
    p = project(text + "\ndefine dso_local i32 @f() {\n  %a = load i32, ptr @v, align 4\n  ret i32 %a\n}\n")
    with pytest.raises(NoGenerator, match=reason):
        cases(p)


CASE = Case(0, frozenset(), frozenset(), lambda site: None, variables=MappingProxyType({"g:v": 0}))


def native(text: str) -> Run:
    run = parse(text)[1]
    run.symbols = parse("symbols addresses g:v=4010")[1].symbols
    return run


@pytest.mark.parametrize(
    ("answer", "result"),
    [
        ("i 1 R g:v v 4 1 07000000 ]", "value"),
        ("i 1 R g:v v 4 1 08000000 ]", "mismatch"),
        ("i 1", "mismatch"),
    ],
    ids=["same", "other-contents", "not-printed"],
)
def test_contents_have_to_agree(answer: str, result: str) -> None:
    run = native("1.0 ok i 1 R 0 v 4 1 07000000 ]")
    assert judge(run, parse(f"1.0.0 ok {answer}")[1], None, CASE).result == result


@pytest.mark.parametrize(
    ("line", "found"),
    [
        ("@v = dso_local global i32 1, align 4", '__attribute__((weak)) char lx_v0[] __asm__("v");'),
        ("@v = dso_local thread_local global i32 1, align 4", '__thread char lx_v0[] __asm__("v");'),
        ("@v = external global i32, align 4", 'return dlsym(RTLD_DEFAULT, "v");'),
    ],
    ids=["defined", "thread-local", "library"],
)
def test_how_the_native_side_finds_a_variable(line: str, found: str) -> None:
    p = project(line + "\ndefine dso_local i32 @f() {\n  %a = load i32, ptr @v, align 4\n  ret i32 %a\n}\n")
    assert found in variables.native_variables(model(p).state)


def test_a_file_local_variable_whose_symbol_is_not_unique_has_no_address() -> None:
    line = "@v = internal global i32 1, align 4\n"
    p = project(
        line + "define dso_local i32 @f() {\n  %a = load i32, ptr @v, align 4\n  ret i32 %a\n}\n", line
    )
    state = model(p).state
    assert variables.shared_names(p.statics, state, ["0.cpp"]) == set()
    assert variables.shared_names(p.statics, state, ["0.cpp", "1.cpp"]) == {"v@0.cpp"}
    assert "return nullptr;" in variables.native_variables(state, ["v@0.cpp"])


def test_the_table_of_addresses_leaves_variables_out() -> None:
    comparer = Comparer(Library(project(PROGRAM)), None, None, None, None)  # type: ignore[arg-type]
    plan = comparer.plan(("0.cpp", "f"), 1, 1, 0)
    assert isinstance(plan, _Plan) and isinstance(plan.result, Comparison)
    assert list(comparer.variables([plan])) == ["v"]
    assert comparer.symbols("0.cpp", [], [plan]) == {}


def test_a_variable_that_only_the_caller_asks_about_is_set_and_linked() -> None:
    library = Library(project(PROGRAM, "@w = dso_local global i32 3, align 4\n"))
    comparer = Comparer(library, None, None, None, None)  # type: ignore[arg-type]
    w = storage(library.project.statics, "w")
    assert w is not None
    found = {}
    for name, beside in (("own", {}), ("more", {"w": w})):
        plan = comparer.plan(("0.cpp", "f"), 40, 1, 2, beside=beside)
        assert isinstance(plan, _Plan)
        kinds = {tuple(b.kind for b in case.buffers if b.kind.startswith("g:")) for case in plan.cases}
        found[name] = kinds, list(comparer.variables([plan])), comparer.linked_units("0.cpp", [plan])
    assert found == {"own": ({("g:v",)}, ["v"], []), "more": ({("g:v", "g:w")}, ["v", "w"], ["1.cpp"])}


ASKING = project(
    "declare ptr @__errno_location()\ndefine dso_local i32 @f() {\n  %p = call ptr @__errno_location()\n"
    "  %a = load i32, ptr %p, align 4\n  ret i32 %a\n}\ndefine dso_local i32 @g() {\n  ret i32 0\n}\n",
    boundary=("__errno_location",),
)


def test_errno_is_a_variable_of_a_function_that_asks_for_it() -> None:
    comparer = Comparer(Library(ASKING), None, None, None, None)  # type: ignore[arg-type]
    plan = comparer.plan(("0.cpp", "f"), 40, 1, 0, answers=True)
    assert isinstance(plan, _Plan)
    last = [case.buffers[-1] for case in plan.cases]
    assert {b.kind for b in last} == {"g:(errno)"}
    assert {(len(b.data), tuple(b.data[1:]), None in b.data) for b in last} == {(4, (0, 0, 0), False)}
    assert len({b.data[0] for b in last}) > 4
    assert "return &errno;" in variables.native_variables(comparer.variables([plan]))
    assert comparer.symbols("0.cpp", [], [plan]) == {}
    other = comparer.plan(("0.cpp", "g"), 1, 1, 0, answers=True)
    assert isinstance(other, _Plan) and comparer.variables([other]) == {}


def test_which_variables_have_pointers_in_them() -> None:
    types = {"a": "i64", "b": "ptr", "c": "[2 x %pair]", "d": "[4 x i32]", "e": "{ i32, [2 x i32] }"}
    lines = ["%pair = type { i32, ptr }", *(f"@{name} = global {kind} zeroinitializer, align 8" for name, kind in types.items()),
             "define i32 @f() {", *(f"  %{name} = load i32, ptr @{name}, align 4" for name in types), "  ret i32 %a", "}"]
    p = project("\n".join(lines))
    state = model(p).state
    assert sorted(state) == [*types]
    assert variables.with_pointers(p.statics, variables.with_errno(state, "0.cpp", ["__errno_location"])) == ["b", "c"]


@pytest.mark.parametrize(("private", "result"), [(frozenset({0}), "value"), (frozenset(), "mismatch")], ids=["skipped", "compared"])
def test_the_last_value_of_a_variable_can_be_left_out(private: frozenset[int], result: str) -> None:
    run = native("1.0 ok i 1 R 0 v 4 1 07000000 ]")
    mine = parse("1.0.0 ok i 1 R g:v v 4 1 08000000 ]")[1]
    assert judge(run, mine, None, replace(CASE, private=private)).result == result
