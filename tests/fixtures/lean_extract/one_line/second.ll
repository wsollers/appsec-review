; ModuleID = 'second.cpp'
source_filename = "second.cpp"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

$_Z9next_stepi = comdat any

; Function Attrs: mustprogress noinline uwtable
define dso_local noundef i32 @_Z11steps_twicei(i32 noundef %n) #0 !dbg !10 {
entry:
  %n.addr = alloca i32, align 4
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !15, metadata !DIExpression()), !dbg !16
  %0 = load i32, ptr %n.addr, align 4, !dbg !17
  %call = call noundef i32 @_Z9next_stepi(i32 noundef %0), !dbg !18
  %call1 = call noundef i32 @_Z9next_stepi(i32 noundef %call), !dbg !19
  ret i32 %call1, !dbg !20
}

; Function Attrs: nocallback nofree nosync nounwind speculatable willreturn memory(none)
declare void @llvm.dbg.declare(metadata, metadata, metadata) #1

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i32 @_Z9next_stepi(i32 noundef %n) #2 comdat !dbg !21 {
entry:
  %n.addr = alloca i32, align 4
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !23, metadata !DIExpression()), !dbg !24
  %0 = load i32, ptr %n.addr, align 4, !dbg !25
  %add = add nsw i32 %0, 2, !dbg !26
  ret i32 %add, !dbg !27
}

attributes #0 = { mustprogress noinline uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { nocallback nofree nosync nounwind speculatable willreturn memory(none) }
attributes #2 = { mustprogress noinline nounwind uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }

!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2, !3, !4, !5, !6, !7, !8}
!llvm.ident = !{!9}

!0 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !1, producer: "Ubuntu clang version 18.1.3 (1ubuntu1)", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug, splitDebugInlining: false, nameTableKind: None)
!1 = !DIFile(filename: "second.cpp", directory: "/target", checksumkind: CSK_MD5, checksum: "f8fd2a1720862343bbb111583c1ba1af")
!2 = !{i32 7, !"Dwarf Version", i32 5}
!3 = !{i32 2, !"Debug Info Version", i32 3}
!4 = !{i32 1, !"wchar_size", i32 4}
!5 = !{i32 8, !"PIC Level", i32 2}
!6 = !{i32 7, !"PIE Level", i32 2}
!7 = !{i32 7, !"uwtable", i32 2}
!8 = !{i32 7, !"frame-pointer", i32 2}
!9 = !{!"Ubuntu clang version 18.1.3 (1ubuntu1)"}
!10 = distinct !DISubprogram(name: "steps_twice", linkageName: "_Z11steps_twicei", scope: !1, file: !1, line: 4, type: !11, scopeLine: 4, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0, retainedNodes: !14)
!11 = !DISubroutineType(types: !12)
!12 = !{!13, !13}
!13 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!14 = !{}
!15 = !DILocalVariable(name: "n", arg: 1, scope: !10, file: !1, line: 4, type: !13)
!16 = !DILocation(line: 4, column: 21, scope: !10)
!17 = !DILocation(line: 4, column: 53, scope: !10)
!18 = !DILocation(line: 4, column: 43, scope: !10)
!19 = !DILocation(line: 4, column: 33, scope: !10)
!20 = !DILocation(line: 4, column: 26, scope: !10)
!21 = distinct !DISubprogram(name: "next_step", linkageName: "_Z9next_stepi", scope: !22, file: !22, line: 3, type: !11, scopeLine: 3, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0, retainedNodes: !14)
!22 = !DIFile(filename: "./shared.hpp", directory: "/target", checksumkind: CSK_MD5, checksum: "7a4dffb42c4e86ed30aecf3fb3c7884c")
!23 = !DILocalVariable(name: "n", arg: 1, scope: !21, file: !22, line: 3, type: !13)
!24 = !DILocation(line: 3, column: 26, scope: !21)
!25 = !DILocation(line: 3, column: 38, scope: !21)
!26 = !DILocation(line: 3, column: 40, scope: !21)
!27 = !DILocation(line: 3, column: 31, scope: !21)
