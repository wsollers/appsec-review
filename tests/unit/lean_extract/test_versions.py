"""Whether two compiled units of one file have the same code."""
from __future__ import annotations

import re

import pytest

from appsec_review.lean.extract.versions import same_code

CODE = """source_filename = "a.cpp"
%struct.packet = type { i32, i32 }
@limit = dso_local global i32 7, align 4, !dbg !20
@name = private unnamed_addr constant [3 x i8] c"ab\\00", align 1

; Function Attrs: noinline
define dso_local i32 @low(i32 noundef %x) #0 !dbg !10 {
entry:
  %x.addr = alloca i32, align 4
  store i32 %x, ptr %x.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %x.addr, metadata !14, metadata !DIExpression()), !dbg !15
  %0 = load i32, ptr %x.addr, align 4, !dbg !16
  %call = call i32 @other(i32 noundef %0) #2, !dbg !16
  ret i32 %call, !dbg !16
}

declare void @llvm.dbg.declare(metadata, metadata, metadata) #1

declare i32 @other(i32 noundef) #1

attributes #0 = { noinline }
attributes #1 = { nounwind }
attributes #2 = { cold }

!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2}
!0 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !1, producer: "clang", emissionKind: FullDebug)
!1 = !DIFile(filename: "/target/a.cpp", directory: "/target")
!2 = !{i32 2, !"Debug Info Version", i32 3}
!3 = !DISubroutineType(types: !4)
!4 = !{!5, !5}
!5 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!10 = distinct !DISubprogram(name: "low", scope: !1, file: !1, line: 5, type: !3, scopeLine: 5, spFlags: DISPFlagDefinition, unit: !0)
!14 = !DILocalVariable(name: "x", arg: 1, scope: !10, file: !1, line: 5, type: !5)
!15 = !DILocation(line: 5, column: 13, scope: !10)
!16 = !DILocation(line: 6, column: 3, scope: !10)
!20 = !DIGlobalVariableExpression(var: !21, expr: !DIExpression())
!21 = distinct !DIGlobalVariable(name: "limit", scope: !0, file: !1, line: 3, type: !5, isLocal: false, isDefinition: true)
"""


def renumbered(text: str) -> str:
    return re.sub(r"!(\d+)", lambda found: f"!{int(found[1]) + 40}", text)


def groups(text: str) -> str:
    """The same attributes under other numbers."""
    return re.sub(r"#(\d)\b", lambda found: f"#{int(found[1]) + 7}", text)


def swapped(text: str) -> str:
    lines = text.split("\n")
    lines[2], lines[3] = lines[3], lines[2]
    return "\n".join(lines)


@pytest.mark.parametrize("other", [
    renumbered(CODE), groups(CODE), swapped(CODE), CODE.replace('source_filename = "a.cpp"', 'source_filename = "./a.cpp"'),
    CODE.replace("!15 = !DILocation(line: 5,", "!15 = !DILocation(line: 4,"),
], ids=["debug-numbers", "attribute-numbers", "order-of-variables", "file-name", "place-of-a-parameter"])
def test_what_only_numbers_or_orders_the_code_is_no_difference(other: str) -> None:
    assert other != CODE and same_code(CODE, other) and same_code(other, CODE)


@pytest.mark.parametrize("old, new", [
    ("ret i32 %call", "ret i32 %0"),
    ("global i32 7", "global i32 8"),
    ('c"ab\\00"', 'c"ac\\00"'),
    ("type { i32, i32 }", "type { i32, i64 }"),
    ("attributes #2 = { cold }", "attributes #2 = { noreturn }"),
    ("attributes #0 = { noinline }", "attributes #0 = { noinline nounwind }"),
    ("declare i32 @other(i32 noundef) #1", "declare i32 @other(i32 noundef) #1\ndeclare void @more()"),
    ("!16 = !DILocation(line: 6,", "!16 = !DILocation(line: 7,"),
    ('!DILocalVariable(name: "x", arg: 1', '!DILocalVariable(name: "y", arg: 1'),
    ('name: "int", size: 32, encoding: DW_ATE_signed', 'name: "int", size: 64, encoding: DW_ATE_signed'),
    ("define dso_local i32 @low", "define internal i32 @low"),
    ("@limit = dso_local global", '@low2 = dso_local alias i32 (i32), ptr @low\n@limit = dso_local global'),
], ids=["statement", "start-value", "text", "layout", "attribute-of-a-call", "attribute-of-a-function", "declaration",
        "line", "variable", "type", "linkage", "alias"])
def test_any_other_change_is_a_difference(old: str, new: str) -> None:
    assert old in CODE
    other = CODE.replace(old, new)
    assert not same_code(CODE, other) and not same_code(other, CODE)


def test_the_order_counts_beside_assembly() -> None:
    text = 'module asm ".globl hook"\n' + CODE
    assert same_code(text, renumbered(text)) and not same_code(text, text.replace("%struct", "@z = global i32 1\n%struct"))
    lines = text.split("\n")
    lines[3], lines[4] = lines[4], lines[3]
    assert not same_code(text, "\n".join(lines))


def test_code_that_cannot_be_read_is_never_the_same() -> None:
    broken = CODE.replace("define dso_local i32 @low(", "define dso_local i32 low(")
    assert not same_code(broken, broken)
