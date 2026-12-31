"""Inputs, limits and wrong models for functions that call themselves."""

from __future__ import annotations

from appsec_review.lean.compare.controls import CONTROLS, printer_for
from appsec_review.lean.compare.inputs import MAX_BUFFERS, Case, Generator
from appsec_review.lean.compare.run import FUEL, NESTED_FUEL, step_limit
from appsec_review.lean.extract.leanprint import Printer
from appsec_review.lean.extract.library import Library

from ..lean_extract.programs import project
from ..lean_extract.test_recursion import COUNT, call

LINKED = """
define dso_local void @walk(ptr noundef %x) !dbg !4 {
  ret void
}
!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!3}
!0 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !1, emissionKind: FullDebug)
!1 = !DIFile(filename: "0.cpp", directory: "/")
!3 = !{i32 2, !"Debug Info Version", i32 3}
!4 = distinct !DISubprogram(name: "walk", scope: !1, file: !1, line: 1, type: !5, unit: !0)
!5 = !DISubroutineType(types: !6)
!6 = !{null, !7}
!7 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !8, size: 64)
!8 = !DICompositeType(tag: DW_TAG_class_type, name: "NAME", file: !1, size: SIZE, elements: !9, templateParams: !10)
!9 = !{}
!10 = !{!11, !11}
!11 = !DITemplateTypeParameter(name: "T", type: !12)
!12 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
"""


def cases(name: str, bits: int) -> list[Case]:
    unit = project(LINKED.replace("NAME", name).replace("SIZE", str(bits))).units["0.cpp"]
    return Generator(unit.module, unit.layout, unit.module.function("walk"), [], "h", 1).generate(60)


def test_a_map_holds_a_tree_with_correct_links() -> None:
    sizes = set()
    for case in cases("_Rb_tree<int, int>", 384):
        kind, tree, _ = case.args[0]
        if kind != "p" or 24 not in case.buffers[tree].links:  # null, or points at too little storage
            continue
        links, order = case.buffers[tree].links, []

        def visit(to: tuple[int, int] | None, parent: tuple[int, int]) -> None:
            if to is not None:
                node = case.buffers[to[0]].links
                assert node[8] == parent
                visit(node.get(16), to)
                order.append(to)
                visit(node.get(24), to)

        head = (tree, 8)
        visit(links.get(16), head)
        assert (links[24], links[32]) == ((order[0], order[-1]) if order else (head, head))
        if root := links.get(16):
            assert case.buffers[root[0]].data[:4] == [1, 0, 0, 0]  # black
        count = bytes(b or 0 for b in case.buffers[tree].data[40:48])
        assert int.from_bytes(count, "little") == len(order)
        sizes.add(len(order))
    assert {0, 1, 5} <= sizes


def test_a_linked_structure_always_fits_in_a_case() -> None:
    made = cases("_Rb_tree_node<int>", 320)
    assert max(len(case.buffers) for case in made) > 8
    assert all(len(case.buffers) <= MAX_BUFFERS for case in made)


def test_an_argument_gets_storage_after_an_object_full_of_pointers() -> None:
    text = LINKED.replace("@walk(ptr noundef %x)", "@walk(ptr noundef %x, ptr noundef %y)")
    text = text.replace("!6 = !{null, !7}", "!6 = !{null, !7, !15}").replace("elements: !9,", "elements: !13,")
    text = text.replace("NAME", "Table").replace("SIZE", str(64 * 200)) + """
!13 = !{!14}
!14 = !DIDerivedType(tag: DW_TAG_member, name: "slots", scope: !8, file: !1, baseType: !16, size: 12800)
!15 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !12, size: 64)
!16 = !DICompositeType(tag: DW_TAG_array_type, baseType: !15, size: 12800, elements: !17)
!17 = !{!18}
!18 = !DISubrange(count: 200)
"""
    unit = project(text).units["0.cpp"]
    made = Generator(unit.module, unit.layout, unit.module.function("walk"), [], "h", 1).generate(30)
    assert sum(case.args[1][0] == "p" for case in made) > 20


def test_only_a_recursive_model_gets_the_low_limit_and_the_wrong_model_for_nested_calls() -> None:
    library = Library(project(COUNT + call("outer", "count")))
    count, outer = ("0.cpp", "count"), ("0.cpp", "outer")
    assert (step_limit(library, count), step_limit(library, outer)) == (NESTED_FUEL, NESTED_FUEL)
    wrong = next(c for c in CONTROLS if c.rule == "nested")
    printer = printer_for(wrong, None)
    text = library.variant(count, ".C0", printer).text
    assert "| 0 => fun _ => pure default" in text and ".within fuel 2 n" in text
    assert "outOfFuel" not in text
    assert library.variant(outer, ".C0", printer).text == library.variant(outer, ".C0", Printer()).text
