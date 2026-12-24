"""Reading which source lines each basic block of a compiled function runs."""

from pathlib import Path

import pytest

from appsec_review.lean.extract.harness.blocks import tables


def guard(n: int, at: int = 0) -> str:
    where = f"inttoptr (i64 add (i64 ptrtoint (ptr @__sancov_gen_.1 to i64), i64 {4 * n}) to ptr)" if n else "@__sancov_gen_.1"
    return f"  call void @__sanitizer_cov_trace_pc_guard(ptr {where}) #3" + (f", !dbg !{at}" if at else "")


TEXT = f"""\
@"alias$1" = dso_local unnamed_addr alias i32 (i32), ptr @f
declare i32 @use(i32)

define dso_local i32 @f(i32 noundef %x) #0 personality ptr @__gxx_personality_v0 !dbg !5 {{
entry:
  %a = alloca i32, align 4
{guard(0, 10)}
  call void @llvm.dbg.declare(metadata ptr %a, metadata !9, metadata !DIExpression()), !dbg !13
  store i32 %x, ptr %a, align 4, !dbg !11
  %0 = icmp ne i32 %x, 0, !dbg !11, !nosanitize !4
  br i1 %0, label %entry.cont_crit_edge, label %handler, !dbg !11, !prof !8, !nosanitize !4

entry.cont_crit_edge:                             ; preds = %entry
{guard(1, 11)}
  br label %cont, !dbg !11

handler:                                          ; preds = %entry
{guard(2, 11)}
  call void @__ubsan_handle_divrem_overflow_abort(ptr @2, i64 1, i64 2) #12, !dbg !11, !nosanitize !4
  unreachable, !dbg !11, !nosanitize !4

cont:                                             ; preds = %entry.cont_crit_edge
{guard(3, 12)}
  store i32 1, ptr %a, align 4, !dbg !12
  %1 = invoke noundef i32 @use(i32 noundef 1)
          to label %next unwind label %lpad, !dbg !13
  
next:                                             ; preds = %cont
{guard(4, 14)}
  store i32 2, ptr %a, align 4, !dbg !14
  %2 = call i32 @use(i32 2), !dbg !14
  store i32 3, ptr %a, align 4, !dbg !15
  switch i32 %2, label %done [
    i32 0, label %"other.1"
    i32 1, label %done
  ], !dbg !16

"other.1":                                        ; preds = %next
{guard(5)}
  store i32 4, ptr %a, align 4, !dbg !17
  br label %done, !dbg !18

lpad:                                             ; preds = %cont
{guard(6, 13)}
  %3 = landingpad {{ ptr, i32 }}
          cleanup
          catch ptr @_ZTIi, !dbg !13
  br i1 %0, label %catch, label %resume, !dbg !13

catch:                                            ; preds = %lpad
{guard(7, 19)}
  %4 = call ptr @__cxa_begin_catch(ptr null) #12, !dbg !19
  br label %done, !dbg !19

resume:                                           ; preds = %lpad
{guard(8, 20)}
  resume {{ ptr, i32 }} %3, !dbg !20

done:                                             ; preds = %next, %other.1, %catch
{guard(9, 20)}
  ret i32 0, !dbg !20
}}

define internal void @"quoted name"() !dbg !6 {{
  call void @__sanitizer_cov_trace_pc_guard(ptr @__sancov_gen_.2) #3, !dbg !21
  call void %5(i32 1), !dbg !21
  ret void, !dbg !22
}}

define internal void @odd() !dbg !6 {{
entry:
  call void @__sanitizer_cov_trace_pc_guard(ptr inttoptr (i64 add (i64 ptrtoint (ptr @__sancov_gen_.3 to i64), i64 4) to ptr)) #3
  ret void
}}

!0 = !{{}}
!1 = !DIFile(filename: "../src/a.cpp", directory: "/target/build", checksumkind: CSK_MD5, checksum: "00")
!2 = !DIFile(filename: "/usr/include/x\\22y.h", directory: "")
!3 = !{{!"ThinLTO", i32 0}}
!4 = !{{}}
!5 = distinct !DISubprogram(name: "f", linkageName: "f", scope: !1, file: !1, line: 1, type: !4, scopeLine: 2, unit: !4)
!6 = distinct !DISubprogram(name: "q", scope: !2, file: !2, line: 7, type: !4, scopeLine: 7, unit: !4)
!7 = distinct !DILexicalBlock(scope: !5, file: !1, line: 3, column: 3)
!8 = !{{!"branch_weights", i32 1048575, i32 1}}
!9 = !DILocalVariable(name: "a", scope: !5, file: !1, line: 99, type: !4)
!10 = !DILocation(line: 1, scope: !5)
!11 = !DILocation(line: 2, column: 5, scope: !5)
!12 = !DILocation(line: 3, column: 5, scope: !7)
!13 = !DILocation(line: 4, column: 5, scope: !7)
!14 = !DILocation(line: 5, column: 5, scope: !5)
!15 = !DILocation(line: 6, column: 5, scope: !5)
!16 = !DILocation(line: 7, column: 5, scope: !5)
!17 = distinct !DILocation(line: 30, column: 1, scope: !6, inlinedAt: !16)
!18 = !DILocation(line: 0, scope: !5)
!19 = !DILocation(line: 8, column: 5, scope: !5)
!20 = !DILocation(line: 9, column: 1, scope: !5)
!21 = !DILocation(line: 7, column: 1, scope: !6)
!22 = !DILocation(line: 8, column: 1, scope: !6)
"""
HEADER = '/usr/include/x"y.h'


@pytest.fixture
def module(tmp_path: Path) -> Path:
    path = tmp_path / "module.ll"
    path.write_text(TEXT)
    return path


def test_the_lines_of_each_block_in_the_order_of_the_guards(module):
    rows = tables(module, ["f"])["f"]
    assert {file for row in rows for file, _ in row["lines"]} == {"/target/src/a.cpp", HEADER}
    assert [(row["kind"], [line for _, line in row["lines"]], row["call"]) for row in rows] == [
        ("code", [1, 2], None),
        ("edge", [2], None),
        ("report", [2], None),
        ("code", [3, 4], 2),
        ("code", [5, 6, 7], 1),
        ("code", [30], None),
        ("unwind", [4], None),
        ("code", [8], 1),
        ("unwind", [9], None),
        ("code", [9], None),
    ]
    assert [n for n, row in enumerate(rows) if row["pad"]] == [6]


def test_functions_are_found_under_every_name(module):
    found = tables(module, ["alias$1", "quoted name", "not here"])
    assert set(found) == {"alias$1", "quoted name"}
    assert found["alias$1"] == tables(module, ["f"])["f"]
    assert found["quoted name"] == [{"kind": "code", "lines": [(HEADER, 7), (HEADER, 8)], "call": 1, "pad": False}]


def test_a_function_whose_guards_are_not_as_expected_is_left_out(module):
    assert tables(module, ["odd"]) == {}
