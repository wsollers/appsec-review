"""Generated iterators, vectors and strings: which storage they share and where they point."""

from __future__ import annotations

import pytest

from appsec_review.lean.compare.inputs import Case, Generator, NoGenerator
from appsec_review.lean.extract.library import Library

from ..lean_extract.programs import project

#: ``long apart(const It &a, const It &b)``, ``void put(vector<int> &v, It pos, It first, It last)``,
#: ``void scan(string &s, Text at)``, ``void drop(_Vector_base<int> &v)`` and ``void plain(int *a, int *b)``.
PROGRAM = """
declare void @llvm.dbg.declare(metadata, metadata, metadata)
define dso_local i64 @apart(ptr noundef nonnull align 8 %a, ptr noundef nonnull align 8 %b) !dbg !20 {
  %a.addr = alloca ptr, align 8
  store ptr %a, ptr %a.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %a.addr, metadata !61, metadata !DIExpression()), !dbg !80
  %b.addr = alloca ptr, align 8
  store ptr %b, ptr %b.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %b.addr, metadata !62, metadata !DIExpression()), !dbg !80
  ret i64 0
}
define dso_local void @put(ptr noundef nonnull align 8 %v, ptr %pos.coerce, ptr %first.coerce, ptr %last.coerce) !dbg !21 {
  %v.addr = alloca ptr, align 8
  store ptr %v, ptr %v.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %v.addr, metadata !64, metadata !DIExpression()), !dbg !80
  %pos = alloca ptr, align 8
  call void @llvm.dbg.declare(metadata ptr %pos, metadata !65, metadata !DIExpression()), !dbg !80
  %first = alloca ptr, align 8
  call void @llvm.dbg.declare(metadata ptr %first, metadata !66, metadata !DIExpression()), !dbg !80
  %last = alloca ptr, align 8
  call void @llvm.dbg.declare(metadata ptr %last, metadata !67, metadata !DIExpression()), !dbg !80
  ret void
}
define dso_local void @scan(ptr noundef nonnull align 8 %s, ptr %at.coerce) !dbg !22 {
  %s.addr = alloca ptr, align 8
  store ptr %s, ptr %s.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %s.addr, metadata !69, metadata !DIExpression()), !dbg !80
  %at = alloca ptr, align 8
  call void @llvm.dbg.declare(metadata ptr %at, metadata !70, metadata !DIExpression()), !dbg !80
  ret void
}
define dso_local void @drop(ptr noundef nonnull align 8 %v) !dbg !23 {
  %v.addr = alloca ptr, align 8
  store ptr %v, ptr %v.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %v.addr, metadata !72, metadata !DIExpression()), !dbg !80
  ret void
}
define dso_local void @plain(ptr noundef %a, ptr noundef %b) !dbg !24 {
  %a.addr = alloca ptr, align 8
  store ptr %a, ptr %a.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %a.addr, metadata !74, metadata !DIExpression()), !dbg !80
  %b.addr = alloca ptr, align 8
  store ptr %b, ptr %b.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %b.addr, metadata !75, metadata !DIExpression()), !dbg !80
  ret void
}
!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2}
!0 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !1, producer: "x", isOptimized: false, emissionKind: FullDebug)
!1 = !DIFile(filename: "a.cpp", directory: "/target")
!2 = !{i32 2, !"Debug Info Version", i32 3}
!3 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!4 = !DIBasicType(name: "long", size: 64, encoding: DW_ATE_signed)
!5 = !DIBasicType(name: "char", size: 8, encoding: DW_ATE_signed_char)
!6 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !3, size: 64)
!7 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !8, size: 64)
!8 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !5)
!10 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "It", file: !1, size: 64, elements: !11, identifier: "It")
!11 = !{!12}
!12 = !DIDerivedType(tag: DW_TAG_member, name: "_M_current", scope: !10, file: !1, baseType: !6, size: 64)
!13 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "Text", file: !1, size: 64, elements: !14, identifier: "Text")
!14 = !{!15}
!15 = !DIDerivedType(tag: DW_TAG_member, name: "_M_current", scope: !13, file: !1, baseType: !7, size: 64)
!16 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "vector<int, std::allocator<int> >", file: !1, size: 192, elements: !30, templateParams: !31, identifier: "V")
!17 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "basic_string<char>", file: !1, size: 256, elements: !30, templateParams: !32, identifier: "S")
!18 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "_Vector_base<int, std::allocator<int> >", file: !1, size: 192, elements: !33, templateParams: !31, identifier: "B")
!20 = distinct !DISubprogram(name: "apart", scope: !1, file: !1, line: 1, type: !40, unit: !0, retainedNodes: !60)
!21 = distinct !DISubprogram(name: "put", scope: !1, file: !1, line: 2, type: !42, unit: !0, retainedNodes: !63)
!22 = distinct !DISubprogram(name: "scan", scope: !1, file: !1, line: 3, type: !44, unit: !0, retainedNodes: !68)
!23 = distinct !DISubprogram(name: "drop", scope: !1, file: !1, line: 4, type: !46, unit: !0, retainedNodes: !71)
!24 = distinct !DISubprogram(name: "plain", scope: !1, file: !1, line: 5, type: !48, unit: !0, retainedNodes: !73)
!30 = !{}
!31 = !{!34}
!32 = !{!35}
!33 = !{!36, !37, !38}
!34 = !DITemplateTypeParameter(name: "_Tp", type: !3)
!35 = !DITemplateTypeParameter(name: "_CharT", type: !5)
!36 = !DIDerivedType(tag: DW_TAG_member, name: "_M_start", scope: !18, file: !1, baseType: !6, size: 64)
!37 = !DIDerivedType(tag: DW_TAG_member, name: "_M_finish", scope: !18, file: !1, baseType: !6, size: 64, offset: 64)
!38 = !DIDerivedType(tag: DW_TAG_member, name: "_M_end_of_storage", scope: !18, file: !1, baseType: !6, size: 64, offset: 128)
!40 = !DISubroutineType(types: !41)
!41 = !{!4, !50, !50}
!42 = !DISubroutineType(types: !43)
!43 = !{null, !51, !10, !10, !10}
!44 = !DISubroutineType(types: !45)
!45 = !{null, !52, !13}
!46 = !DISubroutineType(types: !47)
!47 = !{null, !53}
!48 = !DISubroutineType(types: !49)
!49 = !{null, !6, !6}
!50 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !10, size: 64)
!51 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !16, size: 64)
!52 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !17, size: 64)
!53 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !18, size: 64)
!60 = !{!61, !62}
!61 = !DILocalVariable(name: "a", arg: 1, scope: !20, file: !1, line: 1, type: !50)
!62 = !DILocalVariable(name: "b", arg: 2, scope: !20, file: !1, line: 1, type: !50)
!63 = !{!64, !65, !66, !67}
!64 = !DILocalVariable(name: "v", arg: 1, scope: !21, file: !1, line: 2, type: !51)
!65 = !DILocalVariable(name: "pos", arg: 2, scope: !21, file: !1, line: 2, type: !10)
!66 = !DILocalVariable(name: "first", arg: 3, scope: !21, file: !1, line: 2, type: !10)
!67 = !DILocalVariable(name: "last", arg: 4, scope: !21, file: !1, line: 2, type: !10)
!68 = !{!69, !70}
!69 = !DILocalVariable(name: "s", arg: 1, scope: !22, file: !1, line: 3, type: !52)
!70 = !DILocalVariable(name: "at", arg: 2, scope: !22, file: !1, line: 3, type: !13)
!71 = !{!72}
!72 = !DILocalVariable(name: "v", arg: 1, scope: !23, file: !1, line: 4, type: !53)
!73 = !{!74, !75}
!74 = !DILocalVariable(name: "a", arg: 1, scope: !24, file: !1, line: 5, type: !6)
!75 = !DILocalVariable(name: "b", arg: 2, scope: !24, file: !1, line: 5, type: !6)
!80 = !DILocation(line: 1, scope: !20)
"""


@pytest.fixture(scope="module")
def library() -> Library:
    return Library(project(PROGRAM))


def cases(library: Library, symbol: str) -> list[Case]:
    unit = library.project.units["0.cpp"]
    fn = unit.module.function(symbol)
    return Generator(unit.module, unit.layout, fn, [fn], "m", 1).generate(400)


def share(hits: list[bool]) -> float:
    return sum(hits) / len(hits)


def test_two_iterators_mostly_go_through_the_same_elements(library: Library) -> None:
    links = [[c.buffers[a[1]].links for a in c.args] for c in cases(library, "apart")]
    pairs = [[one[0], other[0]] for one, other in links if one and other]
    assert len(pairs) > 300  # An iterator can also hold a null pointer.
    same = [a[0] == b[0] for a, b in pairs]
    assert 0.6 < share(same) < 0.95
    # The distance between them is positive, negative and zero.
    apart = {(a[1] > b[1]) - (a[1] < b[1]) for a, b in pairs if a[0] == b[0]}
    assert apart == {-1, 0, 1}


def test_an_iterator_stands_at_the_start_in_the_middle_and_at_the_end(library: Library) -> None:
    at = set()
    for c in cases(library, "apart"):
        if 0 not in c.buffers[c.args[0][1]].links:
            continue
        to, offset = c.buffers[c.args[0][1]].links[0]
        n = len(c.buffers[to].data)
        assert offset % 4 == 0 and 0 <= offset <= n
        at |= {"start"} if n and not offset else {"end"} if n and offset == n else {"middle"} if n else set()
    assert at == {"start", "middle", "end"}


def test_a_position_is_in_the_vector_and_a_range_often_somewhere_else(library: Library) -> None:
    inside, elsewhere, whole, ordered = [], [], [], []
    for c in cases(library, "put"):
        _, pos, first, last = c.args
        links = c.buffers[c.args[0][1]].links
        if 0 not in links:
            continue
        storage, (_, end) = links[0][0], links[8]
        inside.append(pos[1] == storage)
        elsewhere.append(first[1] != storage)
        whole.append(first[1] == last[1])
        if first[1] == last[1]:
            ordered.append(first[2] <= last[2])
        # No iterator into the vector leaves its elements for the spare storage behind them.
        assert all(a[1] != storage or a[2] <= end for a in (pos, first, last))
    assert share(inside) > 0.6
    assert 0.3 < share(elsewhere) < 0.9
    assert share(whole) > 0.5
    assert 0.7 < share(ordered) < 1


def test_an_iterator_into_a_string_finds_short_and_long_text(library: Library) -> None:
    short = long = 0
    for c in cases(library, "scan"):
        text = c.args[0][1]
        to, start = c.buffers[text].links[0]
        size = int.from_bytes(bytes(x or 0 for x in c.buffers[text].data[8:16]), "little")
        if c.args[1][:2] == ("p", to) and None not in c.buffers[text].data[8:16]:
            assert start <= c.args[1][2] <= start + size
            short, long = short + (to == text), long + (to != text)
    assert short > 50 and long > 50


def test_the_storage_of_a_vector_base_is_mostly_that_of_a_vector(library: Library) -> None:
    rows = [c.buffers[c.args[0][1]].links for c in cases(library, "drop")]
    full = [r for r in rows if len(r) == 3]
    in_order = [len({to for to, _ in r.values()}) == 1 and r[0][1] == 0 and r[8][1] <= r[16][1] for r in full]
    # The rest tests what the function does with pointers that make no vector.
    assert 0.6 < share(in_order) < 1


def test_pointers_without_such_a_name_start_at_their_buffer(library: Library) -> None:
    assert all(c.args[0][0] == "n" or c.args[0][2] == 0 for c in cases(library, "plain"))


def test_a_choice_that_is_taken_back_leaves_no_sequence_behind(library: Library) -> None:
    unit = library.project.units["0.cpp"]
    fn = unit.module.function("apart")
    g = Generator(unit.module, unit.layout, fn, [fn], "m", 1)

    def make(n: int) -> int:
        b = g.buffer("m", [0] * 8)
        g.elements(3, b, 0, 8)
        if n:
            raise NoGenerator("not this one")
        return b

    for _ in range(20):
        g.one_of((0, 1), make)
    assert [q.buffer for q in g.sequences[3]] == list(range(20))


#: ``int named(const Named &n)``, where ``Named`` has one member. Its type is only declared in the debug
#: information, as clang does for templates that another file instantiates.
DECLARED = """
declare void @llvm.dbg.declare(metadata, metadata, metadata)
define dso_local i32 @named(ptr noundef nonnull align 8 %n) !dbg !20 {
  %n.addr = alloca ptr, align 8
  store ptr %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !61, metadata !DIExpression()), !dbg !80
  ret i32 0
}
!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2}
!0 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !1, producer: "x", isOptimized: false, emissionKind: FullDebug)
!1 = !DIFile(filename: "a.cpp", directory: "/target")
!2 = !{i32 2, !"Debug Info Version", i32 3}
!3 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!5 = !DIBasicType(name: "char", size: 8, encoding: DW_ATE_signed_char)
!10 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Named", file: !1, size: 256, elements: !11, identifier: "Named")
!11 = !{!12}
!12 = !DIDerivedType(tag: DW_TAG_member, name: "name", scope: !10, file: !1, baseType: !13, size: 256)
!13 = !DICompositeType(tag: DW_TAG_class_type, name: "NAME", file: !1, size: 256, flags: DIFlagFwdDecl | DIFlagNonTrivial, templateParams: !14, identifier: "S")
!14 = !{!15}
!15 = !DITemplateTypeParameter(name: "_CharT", type: !5)
!20 = distinct !DISubprogram(name: "named", scope: !1, file: !1, line: 1, type: !40, unit: !0, retainedNodes: !60)
!40 = !DISubroutineType(types: !41)
!41 = !{!3, !50}
!50 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !10, size: 64)
!60 = !{!61}
!61 = !DILocalVariable(name: "n", arg: 1, scope: !20, file: !1, line: 1, type: !50)
!80 = !DILocation(line: 1, scope: !20)
"""


def test_a_string_that_the_unit_only_declares_still_gets_a_text() -> None:
    texts = []
    for c in cases(Library(project(DECLARED.replace("NAME", "basic_string<char>"))), "named"):
        b = c.args[0][1]
        to, at = c.buffers[b].links[0]
        size = int.from_bytes(bytes(x or 0 for x in c.buffers[b].data[8:16]), "little")
        texts.append(bytes(x or 0 for x in c.buffers[to].data[at : at + size]))
    assert len({*texts}) > 20 and {len(t) > 15 for t in texts} == {True, False}


def test_another_type_that_the_unit_only_declares_is_a_reason_for_no_input() -> None:
    """It must not stay unset without a word."""
    with pytest.raises(NoGenerator, match="type Hidden is incomplete"):
        cases(Library(project(DECLARED.replace("NAME", "Hidden"))), "named")
