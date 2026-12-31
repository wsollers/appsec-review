"""Structures with unused bytes that travel in a register."""

from __future__ import annotations

from collections.abc import Iterable
from types import SimpleNamespace
from typing import Any, cast

import pytest

from appsec_review.lean.determination.model import RegisterLayout, RegisterMember
from appsec_review.lean.extract import manifest
from appsec_review.lean.extract.held import Held, Member, held
from appsec_review.lean.extract.indirect import Table
from appsec_review.lean.extract.inventory import Places
from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.translate import Project, Translated

from .programs import project, refusals

TYPES = """
!0 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_17, file: !1, emissionKind: FullDebug)
!1 = !DIFile(filename: "0.cpp", directory: "/target")
!2 = !DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)
!3 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!4 = !DIBasicType(name: "short", size: 16, encoding: DW_ATE_signed)
!10 = !DICompositeType(tag: DW_TAG_structure_type, name: "Answer", file: !1, line: 1, size: 64, elements: !11)
!11 = !{!12, !13}
!12 = !DIDerivedType(tag: DW_TAG_member, name: "ok", scope: !10, file: !1, line: 1, baseType: !2, size: 8)
!13 = !DIDerivedType(tag: DW_TAG_member, name: "n", scope: !10, file: !1, line: 1, baseType: !3, size: 32, offset: 32)
!14 = !DIDerivedType(tag: DW_TAG_typedef, name: "Alias", file: !1, line: 2, baseType: !10)
!20 = !DICompositeType(tag: DW_TAG_structure_type, name: "Tail", file: !1, line: 3, size: 32, elements: !21)
!21 = !{!22, !23, !24}
!22 = !DIDerivedType(tag: DW_TAG_member, name: "a", scope: !20, file: !1, line: 3, baseType: !4, size: 16)
!23 = !DIDerivedType(tag: DW_TAG_member, name: "b", scope: !20, file: !1, line: 3, baseType: !2, size: 8, offset: 16)
!24 = !DIDerivedType(tag: DW_TAG_member, name: "count", scope: !20, file: !1, line: 3, baseType: !3, flags: DIFlagStaticMember)
!30 = !DICompositeType(tag: DW_TAG_structure_type, name: "Full", file: !1, line: 4, size: 64, elements: !31)
!31 = !{!32, !33}
!32 = !DIDerivedType(tag: DW_TAG_member, name: "a", scope: !30, file: !1, line: 4, baseType: !3, size: 32)
!33 = !DIDerivedType(tag: DW_TAG_member, name: "b", scope: !30, file: !1, line: 4, baseType: !3, size: 32, offset: 32)
!40 = !DICompositeType(tag: DW_TAG_structure_type, name: "Maybe", file: !1, line: 5, size: 64, elements: !41)
!41 = !{!42, !43}
!42 = !DIDerivedType(tag: DW_TAG_member, name: "u", scope: !40, file: !1, line: 5, baseType: !44, size: 32)
!43 = !DIDerivedType(tag: DW_TAG_member, name: "set", scope: !40, file: !1, line: 5, baseType: !2, size: 8, offset: 32)
!44 = !DICompositeType(tag: DW_TAG_union_type, name: "U", file: !1, line: 5, size: 32, elements: !45)
!45 = !{!46, !47}
!46 = !DIDerivedType(tag: DW_TAG_member, name: "none", scope: !44, file: !1, line: 5, baseType: !2, size: 8)
!47 = !DIDerivedType(tag: DW_TAG_member, name: "some", scope: !44, file: !1, line: 5, baseType: !3, size: 32)
!50 = !DICompositeType(tag: DW_TAG_structure_type, name: "Bits", file: !1, line: 6, size: 32, elements: !51)
!51 = !{!52, !53}
!52 = !DIDerivedType(tag: DW_TAG_member, name: "x", scope: !50, file: !1, line: 6, baseType: !3, size: 3, flags: DIFlagBitField, extraData: i64 0)
!53 = !DIDerivedType(tag: DW_TAG_member, name: "y", scope: !50, file: !1, line: 6, baseType: !3, size: 10, offset: 3, flags: DIFlagBitField, extraData: i64 0)
!60 = !DICompositeType(tag: DW_TAG_structure_type, name: "Child", file: !1, line: 7, size: 64, elements: !61)
!61 = !{!62, !63}
!62 = !DIDerivedType(tag: DW_TAG_inheritance, scope: !60, baseType: !20, extraData: i32 0)
!63 = !DIDerivedType(tag: DW_TAG_member, name: "pair", scope: !60, file: !1, line: 7, baseType: !64, size: 32, offset: 32)
!64 = !DICompositeType(tag: DW_TAG_array_type, baseType: !4, size: 32, elements: !65)
!65 = !{!66}
!66 = !DISubrange(count: 2)
!70 = !DICompositeType(tag: DW_TAG_structure_type, name: "Hidden", file: !1, line: 8, flags: DIFlagFwdDecl)
!71 = !DICompositeType(tag: DW_TAG_structure_type, name: "Large", file: !1, line: 9, size: 128, elements: !72)
!72 = !{!12, !73}
!73 = !DIDerivedType(tag: DW_TAG_member, name: "n", scope: !71, file: !1, line: 9, baseType: !3, size: 32, offset: 64)
!80 = !DISubroutineType(types: !81)
!81 = !{!10}
!82 = !DISubroutineType(types: !83)
!83 = !{!3, !14}
!84 = !DISubroutineType(types: !85)
!85 = !{!30}
!86 = !DISubroutineType(types: !87)
!87 = !{!20}
!88 = !DISubroutineType(types: !89)
!89 = !{!3}
!llvm.dbg.cu = !{!0}
!90 = distinct !DISubprogram(name: "make", scope: !1, file: !1, line: 10, type: !80, unit: !0)
!91 = distinct !DISubprogram(name: "take", scope: !1, file: !1, line: 11, type: !82, unit: !0)
!92 = !DILocalVariable(name: "a", arg: 1, scope: !91, file: !1, line: 11, type: !14)
!93 = !DILocation(line: 11, scope: !91)
!94 = distinct !DISubprogram(name: "full", scope: !1, file: !1, line: 12, type: !84, unit: !0)
!95 = distinct !DISubprogram(name: "tail", scope: !1, file: !1, line: 13, type: !86, unit: !0)
!96 = distinct !DISubprogram(name: "relay", scope: !1, file: !1, line: 14, type: !80, unit: !0)
!97 = distinct !DISubprogram(name: "other", scope: !1, file: !1, line: 15, type: !88, unit: !0)
"""
PROGRAM = """
%struct.Answer = type { i8, i32 }
%class.Tail = type <{ i16, i8, i8 }>
%struct.Full = type { i32, i32 }
declare void @llvm.dbg.declare(metadata, metadata, metadata)
declare i64 @unknown()
declare void @give(i64)
define dso_local i64 @make() !dbg !90 {
  %retval = alloca %struct.Answer, align 4
  %n = getelementptr inbounds %struct.Answer, ptr %retval, i32 0, i32 1
  store i32 5, ptr %n, align 4
  %r = load i64, ptr %retval, align 4
  ret i64 %r
}
define dso_local i32 @take(i64 %a.coerce) !dbg !91 {
  %a = alloca %struct.Answer, align 4
  store i64 %a.coerce, ptr %a, align 4
  call void @llvm.dbg.declare(metadata ptr %a, metadata !92, metadata !DIExpression()), !dbg !93
  %n = getelementptr inbounds %struct.Answer, ptr %a, i32 0, i32 1
  %r = load i32, ptr %n, align 4
  ret i32 %r
}
define dso_local i32 @both() !dbg !97 {
  %tmp = alloca %struct.Answer, align 4
  %x = call i64 @make()
  store i64 %x, ptr %tmp, align 4
  %y = load i64, ptr %tmp, align 4
  %r = call i32 @take(i64 %y)
  ret i32 %r
}
define dso_local i64 @relay() !dbg !96 {
  %x = call i64 @make()
  ret i64 %x
}
define dso_local i64 @full() !dbg !94 {
  %retval = alloca %struct.Full, align 4
  %r = load i64, ptr %retval, align 4
  ret i64 %r
}
define dso_local i32 @tail() !dbg !95 {
  %retval = alloca %class.Tail, align 2
  %r = load i32, ptr %retval, align 2
  ret i32 %r
}
define dso_local i64 @adds() !dbg !97 {
  %x = call i64 @make()
  %y = add i64 %x, 1
  ret i64 %y
}
define dso_local void @outside() !dbg !97 {
  %x = call i64 @make()
  call void @give(i64 %x)
  ret void
}
define dso_local void @reads() !dbg !97 {
  %tmp = alloca %struct.Answer, align 4
  %x = load i64, ptr %tmp, align 4
  call void @give(i64 %x)
  ret void
}
define dso_local i64 @number() !dbg !96 {
  ret i64 7
}
define dso_local i64 @joined(i1 zeroext %b) !dbg !96 {
entry:
  %x = call i64 @make()
  br i1 %b, label %yes, label %no
yes:
  br label %no
no:
  %y = phi i64 [ %x, %entry ], [ 0, %yes ]
  ret i64 %y
}
define dso_local i64 @through(i1 zeroext %b) !dbg !97 {
  %f = select i1 %b, ptr @make, ptr @unknown
  %x = call i64 %f()
  ret i64 %x
}
"""
PADDED = "aggregate passed in registers with padding"


@pytest.fixture(scope="module")
def program() -> Project:
    return project(PROGRAM + TYPES)


def spec(p: Project, ref: int, offset: int = 0, size: int = 8, alone: bool = True) -> tuple[tuple[int, int], ...] | None:
    found = held(p.units["0.cpp"].module, ref, offset, size, alone)
    return found and found.ranges


def text(p: Project, *symbols: str) -> Iterable[str]:
    library = Library(p)
    for symbol in symbols:
        assert isinstance(p.translate("0.cpp", symbol), Translated), refusals(p, symbol)
        yield library.module(("0.cpp", symbol)).text


def test_the_bytes_of_members_come_from_the_debug_type(program: Project) -> None:
    assert spec(program, 10) == ((0, 1), (4, 4))
    assert spec(program, 14) == ((0, 1), (4, 4)), "a typedef"
    assert spec(program, 20, size=4) == ((0, 3),), "a static member has no bytes in an object"
    assert spec(program, 30) is None, "members use every byte"
    assert spec(program, 40) == ((0, 5),), "any part of a union may be in use"
    assert spec(program, 50, size=4) is None, "bit-fields have no bytes of their own"
    assert spec(program, 60) == ((0, 3), (4, 4)), "a base class and an array"
    assert spec(program, 71, 0, alone=False) == ((0, 1),)
    assert spec(program, 71, 8, alone=False) == ((0, 4),)


@pytest.mark.parametrize(("ref", "offset", "size"), [(3, 0, 8), (70, 0, 8), (71, 0, 8), (10, 2, 4), (99, 0, 8)])
def test_a_type_that_does_not_fit_or_is_not_known_is_no_such_structure(
    program: Project, ref: int, offset: int, size: int
) -> None:
    assert spec(program, ref, offset, size) is None


def test_members_are_named_and_parts_of_a_union_are_marked(program: Project) -> None:
    assert held(program.units["0.cpp"].module, 40, 0, 8, True) == Held(
        8, (Member("u.none", 0, 1, True), Member("u.some", 0, 4, True), Member("set", 4, 1))
    )


def test_the_manifest_lists_the_members_of_each_such_register(program: Project) -> None:
    builder = cast(Any, SimpleNamespace(program=SimpleNamespace(
        project=program, places={"0.cpp": Places(program.units["0.cpp"].module)})))  # fmt: skip
    members = (RegisterMember("ok", "bool", 0, 1, False), RegisterMember("n", "int", 4, 4, False))
    for symbol, name in (("make", None), ("take", "a")):
        t = program.translate("0.cpp", symbol)
        assert isinstance(t, Translated)
        assert manifest._Builder.registers(builder, t) == (RegisterLayout(name, 8, members),)
    t = program.translate("0.cpp", "full")
    assert isinstance(t, Translated) and manifest._Builder.registers(builder, t) == ()


def test_a_renamed_member_makes_another_model(program: Project) -> None:
    renamed = Library(project(PROGRAM + TYPES.replace('name: "ok"', 'name: "good"')))
    before = Library(program)
    for symbol, same in (("make", False), ("take", False), ("full", True)):
        key = ("0.cpp", symbol)
        assert before.texts(key) == renamed.texts(key)
        assert (manifest.model_digest(before, key, "0" * 64) == manifest.model_digest(renamed, key, "0" * 64)) is same


def test_a_structure_with_unused_bytes_is_moved_byte_by_byte(program: Project) -> None:
    make, take, both, relay = text(program, "make", "take", "both", "relay")
    assert "def run : M (Held 8)" in make
    assert ": Held 8 ← loadHeld 8 [(0, 1), (4, 4)] retval 4" in make
    assert "def run (a : Held 8) : M (BitVec 32)" in take
    assert "storeHeld 8 a_2 a 4" in take
    assert "loadInt 4" in take, "a member is still read and checked on its own"
    assert "storeHeld 8 tmp x 4" in both
    assert "y : Held 8 ← loadHeld 8 [(0, 1), (4, 4)] tmp 4" in both
    assert "def run : M (Held 8)" in relay


def test_padding_that_the_compiler_shows_as_a_member_is_found(program: Project) -> None:
    (tail,) = text(program, "tail")
    assert "loadHeld 4 [(0, 3)] retval 2" in tail


def test_a_structure_without_unused_bytes_stays_a_number(program: Project) -> None:
    (full,) = text(program, "full")
    assert "def run : M (BitVec 64)" in full and "loadInt 8 retval" in full
    assert "Held" not in full


@pytest.mark.parametrize("symbol", ["adds", "outside", "reads", "number", "joined"])
def test_every_other_use_of_such_a_register_is_refused(program: Project, symbol: str) -> None:
    assert [construct for construct, _ in refusals(program, symbol)] == [PADDED]


def test_a_pointer_cannot_lead_to_a_function_that_returns_one(program: Project) -> None:
    library = Library(program)
    assert isinstance(program.translate("0.cpp", "through"), Translated)
    table = library.table(("0.cpp", "through"))
    assert isinstance(table, Table)
    assert [(e.name, e.why) for e in table.entries if e.why] == [
        ("make", "which receives or returns a struct with unused bytes in a register")
    ]
