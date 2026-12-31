"""Whether a compiled function is known to get an object as ``this``."""

from __future__ import annotations

import pytest

from appsec_review.lean.extract.inventory import Places

from .programs import project

#: What clang 18 writes for ``struct Box { void put(); static void fill(Box *to); };``, as far as it matters here.
DEBUG = """
!2 = !DIFile(filename: "box.cpp", directory: "/src")
!3 = !DICompositeType(tag: DW_TAG_structure_type, name: "Box", file: !2, line: 1)
!4 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !3, size: 64)
!5 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !3, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!6 = !DISubroutineType(types: !7)
!7 = !{null, !4}
!8 = !DISubroutineType(types: !9)
!9 = !{null, !5}
!10 = !DISubroutineType(types: !11)
!11 = !{null}
!12 = !DISubprogram(name: "fill", scope: !3, file: !2, line: 3, type: !6, flags: DIFlagPrototyped | DIFlagStaticMember, spFlags: 0)
!13 = !DISubprogram(name: "put", scope: !3, file: !2, line: 2, type: !8, flags: DIFlagPrototyped, spFlags: 0)
!14 = !DISubprogram(name: "put", scope: !3, file: !2, line: 2, type: !6, flags: DIFlagPrototyped, spFlags: 0)
"""


@pytest.mark.parametrize("scope, typed, declared, expected", [
    ("!3", "!6", "!12", False), ("!3", "!10", "!12", False), ("!3", "!8", "!13", True), ("!3", "!6", "!14", None),
    ("!3", "!6", None, None), ("!3", "!99", "!14", None), ("!2", "!6", None, None),
], ids=["static", "static-without-parameters", "ordinary", "explicit-object", "no-declaration", "no-type", "no-member"])
def test_only_a_static_declaration_says_that_a_member_receives_no_object(
    scope: str, typed: str, declared: str | None, expected: bool | None,
) -> None:
    last = f", declaration: {declared}" if declared else ""
    text = ("define void @f(ptr %p) !dbg !1 {\n  ret void\n}\n" + DEBUG + "!1 = distinct !DISubprogram(name: \"f\", "
            f"scope: {scope}, file: !2, line: 5, type: {typed}, spFlags: DISPFlagDefinition{last})\n")
    assert Places(project(text).units["0.cpp"].module).of("f").receives_object is expected


def test_nothing_is_known_without_debug_information() -> None:
    module = project("define void @f(ptr %p) {\n  ret void\n}\n").units["0.cpp"].module
    assert Places(module).of("f").receives_object is None
