"""Generated inputs that refer to functions and virtual tables, and the models they are compared with."""

from __future__ import annotations

import re

import pytest

from appsec_review.lean.compare import variables
from appsec_review.lean.compare.controls import CONTROLS
from appsec_review.lean.compare.inputs import Case, Generator, NoGenerator
from appsec_review.lean.compare.pointees import Handler, Pointees
from appsec_review.lean.compare.run import Comparer, _Plan, swapped
from appsec_review.lean.extract.library import Library

from ..lean_extract.programs import project

#: ``int apply(int (*f)(int), int n)``, ``void poke(Base *b)`` and ``int run(std::function<int(int)> &f)``.
PROGRAM = """
%struct.Leaf = type { ptr, i32, [4 x i8] }
@_ZTV4Leaf = dso_local unnamed_addr constant { [3 x ptr] } { [3 x ptr] [ptr null, ptr null, ptr @_ZN4Leaf4pokeEv] }, align 8
@_ZTV4Base = dso_local unnamed_addr constant { [3 x ptr] } { [3 x ptr] [ptr null, ptr null, ptr @__cxa_pure_virtual] }, align 8
@used = dso_local global [6 x ptr] [ptr @twice, ptr @thrice, ptr @negate, ptr @wide, ptr @other, ptr @loud], align 8
@before = dso_local global i32 0, align 4, !dbg !60
declare void @__cxa_pure_virtual()
declare void @print(i32 noundef)
define dso_local i32 @apply(ptr noundef %f, i32 noundef %n) !dbg !20 {
  %r = call i32 %f(i32 noundef %n)
  ret i32 %r
}
define dso_local i32 @twice(i32 noundef %n) !dbg !21 {
  %r = shl i32 %n, 1
  ret i32 %r
}
define dso_local i32 @thrice(i32 noundef %n) !dbg !22 {
  %r = mul i32 %n, 3
  ret i32 %r
}
define dso_local i32 @negate(i32 noundef %n) !dbg !23 {
  %r = sub i32 0, %n
  ret i32 %r
}
define dso_local i32 @wide(i64 noundef %n) !dbg !24 {
  ret i32 0
}
define dso_local i32 @other(i32 noundef %n) !dbg !25 {
  ret i32 0
}
define dso_local i32 @loud(i32 noundef %n) !dbg !26 {
  call void @print(i32 noundef %n)
  ret i32 0
}
define dso_local i32 @quiet(i32 noundef %n) !dbg !27 {
  ret i32 5
}
define dso_local i32 @last(i32 noundef %n) !dbg !30 {
  %o = load i32, ptr @before, align 4
  store i32 %n, ptr @before, align 4
  ret i32 %o
}
define dso_local i32 @keep(ptr noundef %f, i32 noundef %n) !dbg !31 {
  %r = call i32 %f(i32 noundef %n)
  store i32 %r, ptr @before, align 4
  ret i32 %r
}
define dso_local void @_ZN4Leaf4pokeEv(ptr noundef nonnull align 8 %this) !dbg !28 {
  %a = getelementptr inbounds %struct.Leaf, ptr %this, i32 0, i32 1
  store i32 7, ptr %a, align 8
  ret void
}
define dso_local void @poke(ptr noundef %b) !dbg !29 {
  %t = load ptr, ptr %b, align 8
  %f = load ptr, ptr %t, align 8
  call void %f(ptr noundef nonnull align 8 %b)
  ret void
}
!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2}
!0 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !1, producer: "x", isOptimized: false, emissionKind: FullDebug)
!1 = !DIFile(filename: "a.cpp", directory: "/target")
!2 = !{i32 2, !"Debug Info Version", i32 3}
!3 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!4 = !DIBasicType(name: "long", size: 64, encoding: DW_ATE_signed)
!5 = !DIBasicType(name: "unsigned int", size: 32, encoding: DW_ATE_unsigned)
!6 = !DISubroutineType(types: !7)
!7 = !{!3, !3}
!8 = !DISubroutineType(types: !9)
!9 = !{!3, !4}
!10 = !DISubroutineType(types: !11)
!11 = !{!3, !5}
!12 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !6, size: 64)
!13 = !DISubroutineType(types: !14)
!14 = !{!3, !12, !3}
!20 = distinct !DISubprogram(name: "apply", scope: !1, file: !1, line: 1, type: !13, unit: !0)
!21 = distinct !DISubprogram(name: "twice", scope: !1, file: !1, line: 2, type: !6, unit: !0)
!22 = distinct !DISubprogram(name: "thrice", scope: !1, file: !1, line: 3, type: !6, unit: !0)
!23 = distinct !DISubprogram(name: "negate", scope: !1, file: !1, line: 4, type: !6, unit: !0)
!24 = distinct !DISubprogram(name: "wide", scope: !1, file: !1, line: 5, type: !8, unit: !0)
!25 = distinct !DISubprogram(name: "other", scope: !1, file: !1, line: 6, type: !10, unit: !0)
!26 = distinct !DISubprogram(name: "loud", scope: !1, file: !1, line: 7, type: !6, unit: !0)
!27 = distinct !DISubprogram(name: "quiet", scope: !1, file: !1, line: 8, type: !6, unit: !0)
!28 = distinct !DISubprogram(name: "poke", linkageName: "_ZN4Leaf4pokeEv", scope: !41, file: !1, line: 9, type: !50, unit: !0)
!29 = distinct !DISubprogram(name: "poke", scope: !1, file: !1, line: 10, type: !52, unit: !0)
!30 = distinct !DISubprogram(name: "last", scope: !1, file: !1, line: 11, type: !6, unit: !0)
!31 = distinct !DISubprogram(name: "keep", scope: !1, file: !1, line: 12, type: !13, unit: !0)
!40 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Base", file: !1, line: 20, size: 64, elements: !42, vtableHolder: !40, identifier: "_ZTS4Base")
!41 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Leaf", file: !1, line: 21, size: 128, elements: !43, vtableHolder: !40, identifier: "_ZTS4Leaf")
!42 = !{!44}
!43 = !{!45, !46}
!44 = !DIDerivedType(tag: DW_TAG_member, name: "_vptr$Base", scope: !1, file: !1, baseType: !47, size: 64, flags: DIFlagArtificial)
!45 = !DIDerivedType(tag: DW_TAG_inheritance, scope: !41, baseType: !40, flags: DIFlagPublic, extraData: i32 0)
!46 = !DIDerivedType(tag: DW_TAG_member, name: "seen", scope: !41, file: !1, line: 22, baseType: !3, size: 32, offset: 64)
!47 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !48, size: 64)
!48 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "__vtbl_ptr_type", baseType: !6, size: 64)
!50 = !DISubroutineType(types: !51)
!51 = !{null, !53}
!52 = !DISubroutineType(types: !54)
!53 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !41, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!54 = !{null, !55}
!55 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !40, size: 64)
!60 = !DIGlobalVariableExpression(var: !61, expr: !DIExpression())
!61 = distinct !DIGlobalVariable(name: "before", scope: !0, file: !1, line: 13, type: !3, isLocal: false, isDefinition: true)
"""


@pytest.fixture
def library() -> Library:
    return Library(project(PROGRAM))


def cases(library: Library, symbol: str, with_pointees: bool = True) -> list[Case]:
    unit = library.project.units["0.cpp"]
    used = variables.variables(library.project.statics, library.state(("0.cpp", symbol)))
    fn = unit.module.function(symbol)
    return Generator(
        unit.module, unit.layout, fn, [fn], "m", 1, used, Pointees(library) if with_pointees else None, "0.cpp"
    ).generate(200)


def test_a_function_pointer_only_gets_functions_of_its_own_type_that_the_model_can_run(library: Library) -> None:
    # ``other`` has the same machine type and another C++ type. ``loud`` leaves the model. ``wide`` does not fit.
    # ``last`` uses a variable, which only a case for ``last`` itself sets.
    assert Pointees(library).functions("0.cpp", "0.cpp", 6) == ("negate", "thrice", "twice", "quiet")
    found = cases(library, "apply")
    assert {x for c in found for x in c.names} == {"f:negate", "f:thrice", "f:twice", "f:quiet"}
    assert any(c.args[0][0] == "n" for c in found)
    assert re.search(r" 2 p @f:\w+ 0 i [0-9a-f]+$", next(c for c in found if c.names).line("0", 0))


def test_the_functions_that_a_contract_names_are_the_ones_tried(library: Library) -> None:
    found = Pointees(library)
    assert found.naming(["thrice", "quiet"]).functions("0.cpp", "0.cpp", 6) == ("quiet", "thrice")
    # Neither fits: one has another type and the model cannot run the other. Then the usual ones are used.
    assert found.naming(["wide", "loud"]).functions("0.cpp", "0.cpp", 6) == found.functions("0.cpp", "0.cpp", 6)


def test_every_named_callable_of_a_std_function_is_tried(library: Library) -> None:
    found = Pointees(library)
    known = [Handler(f"manager{i}", f"invoker{i}", "0.cpp", None, on_heap=i % 2 == 1) for i in range(8)]
    found._stored[("0.cpp", "")] = tuple(known)
    assert found.stored("0.cpp", "0.cpp", None) == (known[0], known[2], known[1], known[3])
    named = found.naming(["invoker4", "manager5", "invoker6"])
    assert named.stored("0.cpp", "0.cpp", None) == (known[4], known[5], known[6])


def test_which_callables_there_are_does_not_depend_on_what_a_contract_names(monkeypatch: pytest.MonkeyPatch) -> None:
    release = """
declare void @_ZdlPv(ptr noundef)
define dso_local i32 @release(i32 noundef %n) {
  call void @_ZdlPv(ptr noundef null)
  ret i32 0
}
"""
    monkeypatch.setattr(Pointees, "_handlers", lambda *_: iter([("apply", "twice", "0.cpp", "", None)]))
    monkeypatch.setattr(Pointees, "usable", lambda *_: True)
    plain, naming = (Library(project(release + PROGRAM), given=lambda _, names=names: names) for names in ((), ("release",)))
    assert "_ZdlPv" in naming.contracts(("0.cpp", "apply")) - plain.contracts(("0.cpp", "apply"))
    assert Pointees(naming).stored("0.cpp", "0.cpp", None) == Pointees(plain).stored("0.cpp", "0.cpp", None)


def test_inputs_with_the_named_functions_need_no_wider_model() -> None:
    library = Library(project(PROGRAM), given=lambda key: ("twice", "quiet"))
    p = plan(library, "apply")
    assert {x for c in p.cases for x in c.names} == {"f:quiet", "f:twice"}
    assert p.result.given == () and p.module is library.entry(("0.cpp", "apply"))


def test_an_object_gets_the_virtual_table_of_a_class_that_can_exist(library: Library) -> None:
    # ``Base`` has a virtual function without a body, so only ``Leaf`` can be created.
    found = [c for c in cases(library, "poke") if c.args[0][0] == "p"]
    assert found
    for c in found:
        assert c.buffers[0].links == {0: ("g:_ZTV4Leaf", 16)}
        assert len(c.buffers[0].data) == 16 and c.buffers[0].kind == "n"


@pytest.mark.parametrize("symbol", ["apply", "poke"])
def test_without_the_build_such_types_have_no_generator(library: Library, symbol: str) -> None:
    with pytest.raises(NoGenerator):
        cases(library, symbol, with_pointees=False)


def plan(library: Library, symbol: str, controls: int = 12) -> _Plan:
    comparer = Comparer(library, None, None, None, None)  # type: ignore[arg-type]
    comparer.capture = type("Capture", (), {"units": {}})()
    found = comparer.plan(("0.cpp", symbol), 40, 1, controls)
    assert isinstance(found, _Plan), found.reason
    return found


def test_the_compared_model_lists_what_the_inputs_name_and_the_published_one_stays(library: Library) -> None:
    key = ("0.cpp", "apply")
    published = library.entry(key)
    p = plan(library, "apply")
    assert p.result.given == ("negate", "quiet", "thrice", "twice")
    assert published.name.endswith(".Closed") and "twice" not in published.text
    assert library.entry(key) is published and library.given(key) == ()
    assert p.module.name == published.name.removesuffix("Closed") + "Compared"
    assert all(f'("{n}", Callable.apply Model.' in p.module.text for n in p.result.given)
    assert p.library.module(key).text == library.module(key).text


def test_nothing_changes_for_inputs_that_name_no_function(library: Library) -> None:
    p = plan(library, "twice")
    assert p.library is library and p.module is library.entry(("0.cpp", "twice")) and p.result.given == ()


@pytest.mark.parametrize("symbol, looked_up", [("twice", False), ("apply", True), ("keep", True), ("poke", True)])
def test_a_plan_says_whether_it_looked_for_functions_behind_a_pointer(
        library: Library, symbol: str, looked_up: bool) -> None:
    assert plan(library, symbol).result.looked_up is looked_up


def test_a_wrong_model_leads_to_another_function_of_the_same_type(library: Library) -> None:
    p = plan(library, "apply")
    name, wrong = p.variants[0]
    assert name == "a pointer leads to another function" and wrong.name.endswith(".Swapped")
    row = re.compile(r'\("(\w+)", (Callable\.apply \S+)\)?')
    right, other = dict(row.findall(p.module.text)), dict(row.findall(wrong.text))
    assert other == right | {"negate": right["quiet"], "quiet": right["negate"]}


def test_two_functions_of_different_types_are_never_exchanged() -> None:
    text = PROGRAM.replace("call i32 %f(i32 noundef %n)", "call i32 @first(ptr %f)", 1) + """
define dso_local i32 @first(ptr noundef %f) {
  %a = call i32 %f(i32 noundef 1)
  %b = call i32 %f(i64 noundef 1)
  ret i32 %b
}
"""
    lib = Library(project(text), given=lambda _: ["twice", "wide"])
    table = lib.table(("0.cpp", "apply"))
    assert table is not None and [e.name for e in table.entries] == ["twice", "wide"]
    assert swapped(lib, table, ()) is None


def test_every_way_to_call_wrongly_has_a_wrong_model(library: Library) -> None:
    expected = [c.name for c in CONTROLS if c.name.startswith("a call through")]
    assert len(expected) == 3
    assert set(expected) <= {name for name, _ in plan(library, "apply").variants}


def test_symbols_and_units_include_what_the_inputs_name(library: Library) -> None:
    comparer = Comparer(library, None, None, None, None)  # type: ignore[arg-type]
    names = comparer.named([plan(library, "apply")])
    assert names == {f"f:{n}": ("0.cpp", n) for n in ("negate", "quiet", "thrice", "twice")}


def test_an_address_that_is_a_name_keeps_it_when_a_variable_moves_to_the_end(library: Library) -> None:
    found = cases(library, "keep")
    assert all(c.buffers[-1].kind == "g:before" for c in found)
    assert {x for c in found for x in c.names} == {"f:negate", "f:thrice", "f:twice", "f:quiet"}
