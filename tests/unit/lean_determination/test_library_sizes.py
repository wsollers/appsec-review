"""Sizes of library types, compared with the debug information of compiled files."""
from __future__ import annotations

import pytest

from appsec_review.lean.determination.libraries import TypeSize
from appsec_review.lean.determination.library_sizes import wrong_sizes
from appsec_review.lean.extract.llir import Module

from .boxes import SIZES, box

BUILD = """
!1 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "Box", size: 128, elements: !2)
!2 = !{!3, !4}
!3 = !DIDerivedType(tag: DW_TAG_member, name: "data", scope: !1, baseType: !5, size: 64)
!4 = !DIDerivedType(tag: DW_TAG_member, name: "kind", scope: !1, baseType: !6, size: 32, offset: 64)
!5 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !1, size: 64)
!6 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!7 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "const_iterator", scope: !1, size: 64, elements: !8)
!8 = !{!9}
!9 = !DIDerivedType(tag: DW_TAG_member, name: "at", scope: !7, baseType: !5, size: 64)
"""


def wrong(build: str = BUILD, sizes: tuple[TypeSize, ...] = SIZES) -> tuple[str, ...]:
    return wrong_sizes(box(sizes=sizes)[1], [Module(build)])


def test_right_sizes_are_accepted() -> None:
    assert wrong() == ()


@pytest.mark.parametrize("row", [TypeSize("box", 12, 8), TypeSize("box", 16, 4)])
def test_other_size_or_alignment_is_refused(row: TypeSize) -> None:
    assert wrong(sizes=(row, SIZES[1])) == (
        f"box: the contract says {row.bytes} bytes, aligned to {row.align}, and in the build it has 16 bytes, aligned to 8.",)


def test_value_ends_with_its_last_member() -> None:
    build = BUILD.replace('scope: !1, size: 64, elements: !8)', 'scope: !1, size: 128, elements: !8)').replace(
        "!8 = !{!9}", '!8 = !{!9, !10}\n!10 = !DIDerivedType(tag: DW_TAG_member, name: "is_end", scope: !7, baseType: !11, '
        'size: 8, offset: 64)\n!11 = !DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)')
    assert wrong(build, (SIZES[0], TypeSize("place", 9, 8))) == ()
    assert "9 bytes" in wrong(build, (SIZES[0], TypeSize("place", 16, 8)))[0]
    gap = build.replace("offset: 64)\n!11", "offset: 96)\n!11")
    assert "gap between its members" in wrong(gap, (SIZES[0], TypeSize("place", 13, 8)))[0]


def test_type_that_the_build_does_not_know_is_refused() -> None:
    assert "no debug information about Box::const_iterator" in wrong(BUILD.replace('"const_iterator"', '"other"'))[0]


def test_files_that_disagree_are_refused() -> None:
    use = box()[1]
    other = Module(BUILD.replace("size: 128", "size: 192"))
    assert "16 bytes, aligned to 8 and 24 bytes" in " ".join(wrong_sizes(use, [Module(BUILD), other]))


DECLARED = BUILD.replace("!3 = !DIDerivedType(tag: DW_TAG_member, name: \"data\", scope: !1, baseType: !5",
                         "!3 = !DIDerivedType(tag: DW_TAG_member, name: \"data\", scope: !1, baseType: !12") + \
    '!12 = !DICompositeType(tag: DW_TAG_structure_type, name: "Part", size: 64, flags: DIFlagFwdDecl)\n'


def test_member_that_is_only_declared_does_not_hide_an_alignment() -> None:
    assert "does not say what the 8 bytes at 0 are" in wrong(DECLARED)[0]


def test_file_that_only_declares_a_member_leaves_the_measuring_to_the_others() -> None:
    use = box()[1]
    assert wrong_sizes(use, [Module(DECLARED), Module(BUILD)]) == ()
    larger = Module(DECLARED.replace("size: 128", "size: 192"))
    assert wrong_sizes(use, [larger, Module(BUILD)]) == (
        "box: the files of the build disagree about it. It has 16 and 24 bytes in them.",)
