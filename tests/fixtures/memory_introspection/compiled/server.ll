; ModuleID = '/target/source/server.cpp'
source_filename = "/target/source/server.cpp"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

%struct.Body = type { ptr, ptr }

$_ZN4BodynwEm = comdat any

$_ZN4BodyC2Ev = comdat any

$_ZN4BodyD2Ev = comdat any

$_ZN4BodyD0Ev = comdat any

$_ZN4Body5ResetEv = comdat any

$_ZN4Body4TickEv = comdat any

$_ZN4BodydlEPv = comdat any

$__clang_call_terminate = comdat any

$_ZTV4Body = comdat any

$_ZTS4Body = comdat any

$_ZTI4Body = comdat any

@_ZTV4Body = linkonce_odr dso_local unnamed_addr constant { [6 x ptr] } { [6 x ptr] [ptr null, ptr @_ZTI4Body, ptr @_ZN4BodyD2Ev, ptr @_ZN4BodyD0Ev, ptr @_ZN4Body5ResetEv, ptr @_ZN4Body4TickEv] }, comdat, align 8
@_ZTVN10__cxxabiv117__class_type_infoE = external global [0 x ptr]
@_ZTS4Body = linkonce_odr dso_local constant [6 x i8] c"4Body\00", comdat, align 1
@_ZTI4Body = linkonce_odr dso_local constant { ptr, ptr } { ptr getelementptr inbounds (ptr, ptr @_ZTVN10__cxxabiv117__class_type_infoE, i64 2), ptr @_ZTS4Body }, comdat, align 8

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local void @_Z9reset_allP4Body(ptr noundef %0) #0 !dbg !10 {
  %2 = alloca ptr, align 8
  %3 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !39, metadata !DIExpression()), !dbg !40
  call void @llvm.dbg.declare(metadata ptr %3, metadata !41, metadata !DIExpression()), !dbg !43
  %4 = load ptr, ptr %2, align 8, !dbg !44
  store ptr %4, ptr %3, align 8, !dbg !43
  br label %5, !dbg !45

5:                                                ; preds = %13, %1
  %6 = load ptr, ptr %3, align 8, !dbg !46
  %7 = icmp ne ptr %6, null, !dbg !46
  br i1 %7, label %8, label %17, !dbg !48

8:                                                ; preds = %5
  %9 = load ptr, ptr %3, align 8, !dbg !49
  %10 = load ptr, ptr %9, align 8, !dbg !50
  %11 = getelementptr inbounds ptr, ptr %10, i64 2, !dbg !50
  %12 = load ptr, ptr %11, align 8, !dbg !50
  call void %12(ptr noundef nonnull align 8 dereferenceable(16) %9), !dbg !50
  br label %13, !dbg !49

13:                                               ; preds = %8
  %14 = load ptr, ptr %3, align 8, !dbg !51
  %15 = getelementptr inbounds %struct.Body, ptr %14, i32 0, i32 1, !dbg !52
  %16 = load ptr, ptr %15, align 8, !dbg !52
  store ptr %16, ptr %3, align 8, !dbg !53
  br label %5, !dbg !54, !llvm.loop !55

17:                                               ; preds = %5
  ret void, !dbg !58
}

; Function Attrs: nocallback nofree nosync nounwind speculatable willreturn memory(none)
declare void @llvm.dbg.declare(metadata, metadata, metadata) #1

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local noundef ptr @_Z12spawn_serverv() #0 !dbg !59 {
  %1 = call noundef ptr @_ZN4BodynwEm(i64 noundef 16), !dbg !62, !heapallocsite !15
  call void @_ZN4BodyC2Ev(ptr noundef nonnull align 8 dereferenceable(16) %1) #6, !dbg !63
  ret ptr %1, !dbg !64
}

; Function Attrs: mustprogress noinline optnone uwtable
define linkonce_odr dso_local noundef ptr @_ZN4BodynwEm(i64 noundef %0) #0 comdat align 2 !dbg !65 {
  %2 = alloca i64, align 8
  store i64 %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !66, metadata !DIExpression()), !dbg !67
  %3 = load i64, ptr %2, align 8, !dbg !68
  %4 = call ptr @malloc(i64 noundef %3) #7, !dbg !69
  ret ptr %4, !dbg !70
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN4BodyC2Ev(ptr noundef nonnull align 8 dereferenceable(16) %0) unnamed_addr #2 comdat align 2 !dbg !71 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !73, metadata !DIExpression()), !dbg !74
  %3 = load ptr, ptr %2, align 8
  store ptr getelementptr inbounds ({ [6 x ptr] }, ptr @_ZTV4Body, i32 0, inrange i32 0, i32 2), ptr %3, align 8, !dbg !75
  ret void, !dbg !75
}

; Function Attrs: allocsize(0)
declare ptr @malloc(i64 noundef) #3

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN4BodyD2Ev(ptr noundef nonnull align 8 dereferenceable(16) %0) unnamed_addr #2 comdat align 2 !dbg !76 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !77, metadata !DIExpression()), !dbg !78
  %3 = load ptr, ptr %2, align 8
  ret void, !dbg !79
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN4BodyD0Ev(ptr noundef nonnull align 8 dereferenceable(16) %0) unnamed_addr #2 comdat align 2 !dbg !80 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !81, metadata !DIExpression()), !dbg !82
  %3 = load ptr, ptr %2, align 8
  call void @_ZN4BodyD2Ev(ptr noundef nonnull align 8 dereferenceable(16) %3) #6, !dbg !83
  call void @_ZN4BodydlEPv(ptr noundef %3) #6, !dbg !83
  ret void, !dbg !84
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN4Body5ResetEv(ptr noundef nonnull align 8 dereferenceable(16) %0) unnamed_addr #2 comdat align 2 !dbg !85 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !86, metadata !DIExpression()), !dbg !87
  %3 = load ptr, ptr %2, align 8
  %4 = getelementptr inbounds %struct.Body, ptr %3, i32 0, i32 1, !dbg !88
  store ptr null, ptr %4, align 8, !dbg !89
  ret void, !dbg !90
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN4Body4TickEv(ptr noundef nonnull align 8 dereferenceable(16) %0) unnamed_addr #2 comdat align 2 !dbg !91 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !92, metadata !DIExpression()), !dbg !93
  %3 = load ptr, ptr %2, align 8
  ret void, !dbg !94
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN4BodydlEPv(ptr noundef %0) #2 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !95 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !96, metadata !DIExpression()), !dbg !97
  %3 = load ptr, ptr %2, align 8, !dbg !98
  invoke void @free(ptr noundef %3)
          to label %4 unwind label %5, !dbg !99

4:                                                ; preds = %1
  ret void, !dbg !100

5:                                                ; preds = %1
  %6 = landingpad { ptr, i32 }
          catch ptr null, !dbg !99
  %7 = extractvalue { ptr, i32 } %6, 0, !dbg !99
  call void @__clang_call_terminate(ptr %7) #8, !dbg !99
  unreachable, !dbg !99
}

declare void @free(ptr noundef) #4

declare i32 @__gxx_personality_v0(...)

; Function Attrs: noinline noreturn nounwind uwtable
define linkonce_odr hidden void @__clang_call_terminate(ptr noundef %0) #5 comdat {
  %2 = call ptr @__cxa_begin_catch(ptr %0) #6
  call void @_ZSt9terminatev() #8
  unreachable
}

declare ptr @__cxa_begin_catch(ptr)

declare void @_ZSt9terminatev()

attributes #0 = { mustprogress noinline optnone uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { nocallback nofree nosync nounwind speculatable willreturn memory(none) }
attributes #2 = { mustprogress noinline nounwind optnone uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #3 = { allocsize(0) "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #4 = { "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #5 = { noinline noreturn nounwind uwtable "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #6 = { nounwind }
attributes #7 = { allocsize(0) }
attributes #8 = { noreturn nounwind }

!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2, !3, !4, !5, !6, !7, !8}
!llvm.ident = !{!9}

!0 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !1, producer: "Ubuntu clang version 18.1.3 (1ubuntu1)", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug, splitDebugInlining: false, nameTableKind: None)
!1 = !DIFile(filename: "/target/source/server.cpp", directory: "/target/source", checksumkind: CSK_MD5, checksum: "3fa0f84ede5c65c2bf3b498bf856564d")
!2 = !{i32 7, !"Dwarf Version", i32 5}
!3 = !{i32 2, !"Debug Info Version", i32 3}
!4 = !{i32 1, !"wchar_size", i32 4}
!5 = !{i32 8, !"PIC Level", i32 2}
!6 = !{i32 7, !"PIE Level", i32 2}
!7 = !{i32 7, !"uwtable", i32 2}
!8 = !{i32 7, !"frame-pointer", i32 2}
!9 = !{!"Ubuntu clang version 18.1.3 (1ubuntu1)"}
!10 = distinct !DISubprogram(name: "reset_all", linkageName: "_Z9reset_allP4Body", scope: !11, file: !11, line: 14, type: !12, scopeLine: 14, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0, retainedNodes: !38)
!11 = !DIFile(filename: "server.cpp", directory: "/target/source", checksumkind: CSK_MD5, checksum: "3fa0f84ede5c65c2bf3b498bf856564d")
!12 = !DISubroutineType(types: !13)
!13 = !{null, !14}
!14 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !15, size: 64)
!15 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Body", file: !11, line: 5, size: 128, flags: DIFlagTypePassByReference | DIFlagNonTrivial, elements: !16, vtableHolder: !15, identifier: "_ZTS4Body")
!16 = !{!17, !23, !24, !29, !32, !36, !37}
!17 = !DIDerivedType(tag: DW_TAG_member, name: "_vptr$Body", scope: !11, file: !11, baseType: !18, size: 64, flags: DIFlagArtificial)
!18 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !19, size: 64)
!19 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "__vtbl_ptr_type", baseType: !20, size: 64)
!20 = !DISubroutineType(types: !21)
!21 = !{!22}
!22 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!23 = !DIDerivedType(tag: DW_TAG_member, name: "next", scope: !15, file: !11, line: 6, baseType: !14, size: 64, offset: 64)
!24 = !DISubprogram(name: "operator new", linkageName: "_ZN4BodynwEm", scope: !15, file: !11, line: 7, type: !25, scopeLine: 7, flags: DIFlagPrototyped | DIFlagStaticMember, spFlags: 0)
!25 = !DISubroutineType(types: !26)
!26 = !{!27, !28}
!27 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)
!28 = !DIBasicType(name: "unsigned long", size: 64, encoding: DW_ATE_unsigned)
!29 = !DISubprogram(name: "operator delete", linkageName: "_ZN4BodydlEPv", scope: !15, file: !11, line: 8, type: !30, scopeLine: 8, flags: DIFlagPrototyped | DIFlagStaticMember, spFlags: 0)
!30 = !DISubroutineType(types: !31)
!31 = !{null, !27}
!32 = !DISubprogram(name: "~Body", scope: !15, file: !11, line: 9, type: !33, scopeLine: 9, containingType: !15, virtualIndex: 0, flags: DIFlagPrototyped, spFlags: DISPFlagVirtual)
!33 = !DISubroutineType(types: !34)
!34 = !{null, !35}
!35 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !15, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!36 = !DISubprogram(name: "Reset", linkageName: "_ZN4Body5ResetEv", scope: !15, file: !11, line: 10, type: !33, scopeLine: 10, containingType: !15, virtualIndex: 2, flags: DIFlagPrototyped, spFlags: DISPFlagVirtual)
!37 = !DISubprogram(name: "Tick", linkageName: "_ZN4Body4TickEv", scope: !15, file: !11, line: 11, type: !33, scopeLine: 11, containingType: !15, virtualIndex: 3, flags: DIFlagPrototyped, spFlags: DISPFlagVirtual)
!38 = !{}
!39 = !DILocalVariable(name: "first", arg: 1, scope: !10, file: !11, line: 14, type: !14)
!40 = !DILocation(line: 14, column: 22, scope: !10)
!41 = !DILocalVariable(name: "body", scope: !42, file: !11, line: 15, type: !14)
!42 = distinct !DILexicalBlock(scope: !10, file: !11, line: 15, column: 3)
!43 = !DILocation(line: 15, column: 14, scope: !42)
!44 = !DILocation(line: 15, column: 21, scope: !42)
!45 = !DILocation(line: 15, column: 8, scope: !42)
!46 = !DILocation(line: 15, column: 28, scope: !47)
!47 = distinct !DILexicalBlock(scope: !42, file: !11, line: 15, column: 3)
!48 = !DILocation(line: 15, column: 3, scope: !42)
!49 = !DILocation(line: 16, column: 5, scope: !47)
!50 = !DILocation(line: 16, column: 11, scope: !47)
!51 = !DILocation(line: 15, column: 41, scope: !47)
!52 = !DILocation(line: 15, column: 47, scope: !47)
!53 = !DILocation(line: 15, column: 39, scope: !47)
!54 = !DILocation(line: 15, column: 3, scope: !47)
!55 = distinct !{!55, !48, !56, !57}
!56 = !DILocation(line: 16, column: 17, scope: !42)
!57 = !{!"llvm.loop.mustprogress"}
!58 = !DILocation(line: 17, column: 1, scope: !10)
!59 = distinct !DISubprogram(name: "spawn_server", linkageName: "_Z12spawn_serverv", scope: !11, file: !11, line: 18, type: !60, scopeLine: 18, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!60 = !DISubroutineType(types: !61)
!61 = !{!14}
!62 = !DILocation(line: 18, column: 31, scope: !59)
!63 = !DILocation(line: 18, column: 35, scope: !59)
!64 = !DILocation(line: 18, column: 24, scope: !59)
!65 = distinct !DISubprogram(name: "operator new", linkageName: "_ZN4BodynwEm", scope: !15, file: !11, line: 7, type: !25, scopeLine: 7, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0, declaration: !24, retainedNodes: !38)
!66 = !DILocalVariable(name: "size", arg: 1, scope: !65, file: !11, line: 7, type: !28)
!67 = !DILocation(line: 7, column: 36, scope: !65)
!68 = !DILocation(line: 7, column: 58, scope: !65)
!69 = !DILocation(line: 7, column: 51, scope: !65)
!70 = !DILocation(line: 7, column: 44, scope: !65)
!71 = distinct !DISubprogram(name: "Body", linkageName: "_ZN4BodyC2Ev", scope: !15, file: !11, line: 5, type: !33, scopeLine: 5, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0, declaration: !72, retainedNodes: !38)
!72 = !DISubprogram(name: "Body", scope: !15, type: !33, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: 0)
!73 = !DILocalVariable(name: "this", arg: 1, scope: !71, type: !14, flags: DIFlagArtificial | DIFlagObjectPointer)
!74 = !DILocation(line: 0, scope: !71)
!75 = !DILocation(line: 5, column: 8, scope: !71)
!76 = distinct !DISubprogram(name: "~Body", linkageName: "_ZN4BodyD2Ev", scope: !15, file: !11, line: 9, type: !33, scopeLine: 9, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0, declaration: !32, retainedNodes: !38)
!77 = !DILocalVariable(name: "this", arg: 1, scope: !76, type: !14, flags: DIFlagArtificial | DIFlagObjectPointer)
!78 = !DILocation(line: 0, scope: !76)
!79 = !DILocation(line: 9, column: 20, scope: !76)
!80 = distinct !DISubprogram(name: "~Body", linkageName: "_ZN4BodyD0Ev", scope: !15, file: !11, line: 9, type: !33, scopeLine: 9, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0, declaration: !32, retainedNodes: !38)
!81 = !DILocalVariable(name: "this", arg: 1, scope: !80, type: !14, flags: DIFlagArtificial | DIFlagObjectPointer)
!82 = !DILocation(line: 0, scope: !80)
!83 = !DILocation(line: 9, column: 19, scope: !80)
!84 = !DILocation(line: 9, column: 20, scope: !80)
!85 = distinct !DISubprogram(name: "Reset", linkageName: "_ZN4Body5ResetEv", scope: !15, file: !11, line: 10, type: !33, scopeLine: 10, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0, declaration: !36, retainedNodes: !38)
!86 = !DILocalVariable(name: "this", arg: 1, scope: !85, type: !14, flags: DIFlagArtificial | DIFlagObjectPointer)
!87 = !DILocation(line: 0, scope: !85)
!88 = !DILocation(line: 10, column: 26, scope: !85)
!89 = !DILocation(line: 10, column: 31, scope: !85)
!90 = !DILocation(line: 10, column: 42, scope: !85)
!91 = distinct !DISubprogram(name: "Tick", linkageName: "_ZN4Body4TickEv", scope: !15, file: !11, line: 11, type: !33, scopeLine: 11, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0, declaration: !37, retainedNodes: !38)
!92 = !DILocalVariable(name: "this", arg: 1, scope: !91, type: !14, flags: DIFlagArtificial | DIFlagObjectPointer)
!93 = !DILocation(line: 0, scope: !91)
!94 = !DILocation(line: 11, column: 24, scope: !91)
!95 = distinct !DISubprogram(name: "operator delete", linkageName: "_ZN4BodydlEPv", scope: !15, file: !11, line: 8, type: !30, scopeLine: 8, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0, declaration: !29, retainedNodes: !38)
!96 = !DILocalVariable(name: "p", arg: 1, scope: !95, file: !11, line: 8, type: !27)
!97 = !DILocation(line: 8, column: 30, scope: !95)
!98 = !DILocation(line: 8, column: 40, scope: !95)
!99 = !DILocation(line: 8, column: 35, scope: !95)
!100 = !DILocation(line: 8, column: 44, scope: !95)
