; ModuleID = '/target/source/client.cpp'
source_filename = "/target/source/client.cpp"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

$_ZN4BodynwEm = comdat any

$_ZN4BodyC2Ev = comdat any

$_ZN4BodyD2Ev = comdat any

$_ZN4BodyD0Ev = comdat any

$_ZN4Body7DestroyEv = comdat any

$_ZN4BodydlEPv = comdat any

$__clang_call_terminate = comdat any

$_ZTV4Body = comdat any

$_ZTS4Body = comdat any

$_ZTI4Body = comdat any

@_ZTV4Body = linkonce_odr dso_local unnamed_addr constant { [5 x ptr] } { [5 x ptr] [ptr null, ptr @_ZTI4Body, ptr @_ZN4BodyD2Ev, ptr @_ZN4BodyD0Ev, ptr @_ZN4Body7DestroyEv] }, comdat, align 8
@_ZTVN10__cxxabiv117__class_type_infoE = external global [0 x ptr]
@_ZTS4Body = linkonce_odr dso_local constant [6 x i8] c"4Body\00", comdat, align 1
@_ZTI4Body = linkonce_odr dso_local constant { ptr, ptr } { ptr getelementptr inbounds (ptr, ptr @_ZTVN10__cxxabiv117__class_type_infoE, i64 2), ptr @_ZTS4Body }, comdat, align 8

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local void @_Z7destroyP4Body(ptr noundef %0) #0 !dbg !10 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !38, metadata !DIExpression()), !dbg !39
  %3 = load ptr, ptr %2, align 8, !dbg !40
  %4 = load ptr, ptr %3, align 8, !dbg !41
  %5 = getelementptr inbounds ptr, ptr %4, i64 2, !dbg !41
  %6 = load ptr, ptr %5, align 8, !dbg !41
  call void %6(ptr noundef nonnull align 8 dereferenceable(16) %3), !dbg !41
  ret void, !dbg !42
}

; Function Attrs: nocallback nofree nosync nounwind speculatable willreturn memory(none)
declare void @llvm.dbg.declare(metadata, metadata, metadata) #1

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local noundef ptr @_Z12spawn_clientv() #0 !dbg !43 {
  %1 = call noundef ptr @_ZN4BodynwEm(i64 noundef 16), !dbg !46, !heapallocsite !15
  call void @_ZN4BodyC2Ev(ptr noundef nonnull align 8 dereferenceable(16) %1) #6, !dbg !47
  ret ptr %1, !dbg !48
}

; Function Attrs: mustprogress noinline optnone uwtable
define linkonce_odr dso_local noundef ptr @_ZN4BodynwEm(i64 noundef %0) #0 comdat align 2 !dbg !49 {
  %2 = alloca i64, align 8
  store i64 %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !50, metadata !DIExpression()), !dbg !51
  %3 = load i64, ptr %2, align 8, !dbg !52
  %4 = call ptr @malloc(i64 noundef %3) #7, !dbg !53
  ret ptr %4, !dbg !54
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN4BodyC2Ev(ptr noundef nonnull align 8 dereferenceable(16) %0) unnamed_addr #2 comdat align 2 !dbg !55 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !57, metadata !DIExpression()), !dbg !58
  %3 = load ptr, ptr %2, align 8
  store ptr getelementptr inbounds ({ [5 x ptr] }, ptr @_ZTV4Body, i32 0, inrange i32 0, i32 2), ptr %3, align 8, !dbg !59
  ret void, !dbg !59
}

; Function Attrs: allocsize(0)
declare ptr @malloc(i64 noundef) #3

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN4BodyD2Ev(ptr noundef nonnull align 8 dereferenceable(16) %0) unnamed_addr #2 comdat align 2 !dbg !60 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !61, metadata !DIExpression()), !dbg !62
  %3 = load ptr, ptr %2, align 8
  ret void, !dbg !63
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN4BodyD0Ev(ptr noundef nonnull align 8 dereferenceable(16) %0) unnamed_addr #2 comdat align 2 !dbg !64 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !65, metadata !DIExpression()), !dbg !66
  %3 = load ptr, ptr %2, align 8
  call void @_ZN4BodyD2Ev(ptr noundef nonnull align 8 dereferenceable(16) %3) #6, !dbg !67
  call void @_ZN4BodydlEPv(ptr noundef %3) #6, !dbg !67
  ret void, !dbg !68
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN4Body7DestroyEv(ptr noundef nonnull align 8 dereferenceable(16) %0) unnamed_addr #2 comdat align 2 !dbg !69 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !70, metadata !DIExpression()), !dbg !71
  %3 = load ptr, ptr %2, align 8
  %4 = icmp eq ptr %3, null, !dbg !72
  br i1 %4, label %9, label %5, !dbg !72

5:                                                ; preds = %1
  %6 = load ptr, ptr %3, align 8, !dbg !72
  %7 = getelementptr inbounds ptr, ptr %6, i64 1, !dbg !72
  %8 = load ptr, ptr %7, align 8, !dbg !72
  call void %8(ptr noundef nonnull align 8 dereferenceable(16) %3) #6, !dbg !72
  br label %9, !dbg !72

9:                                                ; preds = %5, %1
  ret void, !dbg !73
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN4BodydlEPv(ptr noundef %0) #2 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !74 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !75, metadata !DIExpression()), !dbg !76
  %3 = load ptr, ptr %2, align 8, !dbg !77
  invoke void @free(ptr noundef %3)
          to label %4 unwind label %5, !dbg !78

4:                                                ; preds = %1
  ret void, !dbg !79

5:                                                ; preds = %1
  %6 = landingpad { ptr, i32 }
          catch ptr null, !dbg !78
  %7 = extractvalue { ptr, i32 } %6, 0, !dbg !78
  call void @__clang_call_terminate(ptr %7) #8, !dbg !78
  unreachable, !dbg !78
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
!1 = !DIFile(filename: "/target/source/client.cpp", directory: "/target/source", checksumkind: CSK_MD5, checksum: "761dc825935a1898228d580ce1b33dca")
!2 = !{i32 7, !"Dwarf Version", i32 5}
!3 = !{i32 2, !"Debug Info Version", i32 3}
!4 = !{i32 1, !"wchar_size", i32 4}
!5 = !{i32 8, !"PIC Level", i32 2}
!6 = !{i32 7, !"PIE Level", i32 2}
!7 = !{i32 7, !"uwtable", i32 2}
!8 = !{i32 7, !"frame-pointer", i32 2}
!9 = !{!"Ubuntu clang version 18.1.3 (1ubuntu1)"}
!10 = distinct !DISubprogram(name: "destroy", linkageName: "_Z7destroyP4Body", scope: !11, file: !11, line: 13, type: !12, scopeLine: 13, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0, retainedNodes: !37)
!11 = !DIFile(filename: "client.cpp", directory: "/target/source", checksumkind: CSK_MD5, checksum: "761dc825935a1898228d580ce1b33dca")
!12 = !DISubroutineType(types: !13)
!13 = !{null, !14}
!14 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !15, size: 64)
!15 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Body", file: !11, line: 5, size: 128, flags: DIFlagTypePassByReference | DIFlagNonTrivial, elements: !16, vtableHolder: !15, identifier: "_ZTS4Body")
!16 = !{!17, !23, !24, !29, !32, !36}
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
!36 = !DISubprogram(name: "Destroy", linkageName: "_ZN4Body7DestroyEv", scope: !15, file: !11, line: 10, type: !33, scopeLine: 10, containingType: !15, virtualIndex: 2, flags: DIFlagPrototyped, spFlags: DISPFlagVirtual)
!37 = !{}
!38 = !DILocalVariable(name: "body", arg: 1, scope: !10, file: !11, line: 13, type: !14)
!39 = !DILocation(line: 13, column: 20, scope: !10)
!40 = !DILocation(line: 13, column: 28, scope: !10)
!41 = !DILocation(line: 13, column: 34, scope: !10)
!42 = !DILocation(line: 13, column: 45, scope: !10)
!43 = distinct !DISubprogram(name: "spawn_client", linkageName: "_Z12spawn_clientv", scope: !11, file: !11, line: 14, type: !44, scopeLine: 14, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!44 = !DISubroutineType(types: !45)
!45 = !{!14}
!46 = !DILocation(line: 14, column: 31, scope: !43)
!47 = !DILocation(line: 14, column: 35, scope: !43)
!48 = !DILocation(line: 14, column: 24, scope: !43)
!49 = distinct !DISubprogram(name: "operator new", linkageName: "_ZN4BodynwEm", scope: !15, file: !11, line: 7, type: !25, scopeLine: 7, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0, declaration: !24, retainedNodes: !37)
!50 = !DILocalVariable(name: "size", arg: 1, scope: !49, file: !11, line: 7, type: !28)
!51 = !DILocation(line: 7, column: 36, scope: !49)
!52 = !DILocation(line: 7, column: 58, scope: !49)
!53 = !DILocation(line: 7, column: 51, scope: !49)
!54 = !DILocation(line: 7, column: 44, scope: !49)
!55 = distinct !DISubprogram(name: "Body", linkageName: "_ZN4BodyC2Ev", scope: !15, file: !11, line: 5, type: !33, scopeLine: 5, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0, declaration: !56, retainedNodes: !37)
!56 = !DISubprogram(name: "Body", scope: !15, type: !33, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: 0)
!57 = !DILocalVariable(name: "this", arg: 1, scope: !55, type: !14, flags: DIFlagArtificial | DIFlagObjectPointer)
!58 = !DILocation(line: 0, scope: !55)
!59 = !DILocation(line: 5, column: 8, scope: !55)
!60 = distinct !DISubprogram(name: "~Body", linkageName: "_ZN4BodyD2Ev", scope: !15, file: !11, line: 9, type: !33, scopeLine: 9, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0, declaration: !32, retainedNodes: !37)
!61 = !DILocalVariable(name: "this", arg: 1, scope: !60, type: !14, flags: DIFlagArtificial | DIFlagObjectPointer)
!62 = !DILocation(line: 0, scope: !60)
!63 = !DILocation(line: 9, column: 20, scope: !60)
!64 = distinct !DISubprogram(name: "~Body", linkageName: "_ZN4BodyD0Ev", scope: !15, file: !11, line: 9, type: !33, scopeLine: 9, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0, declaration: !32, retainedNodes: !37)
!65 = !DILocalVariable(name: "this", arg: 1, scope: !64, type: !14, flags: DIFlagArtificial | DIFlagObjectPointer)
!66 = !DILocation(line: 0, scope: !64)
!67 = !DILocation(line: 9, column: 19, scope: !64)
!68 = !DILocation(line: 9, column: 20, scope: !64)
!69 = distinct !DISubprogram(name: "Destroy", linkageName: "_ZN4Body7DestroyEv", scope: !15, file: !11, line: 10, type: !33, scopeLine: 10, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0, declaration: !36, retainedNodes: !37)
!70 = !DILocalVariable(name: "this", arg: 1, scope: !69, type: !14, flags: DIFlagArtificial | DIFlagObjectPointer)
!71 = !DILocation(line: 0, scope: !69)
!72 = !DILocation(line: 10, column: 28, scope: !69)
!73 = !DILocation(line: 10, column: 41, scope: !69)
!74 = distinct !DISubprogram(name: "operator delete", linkageName: "_ZN4BodydlEPv", scope: !15, file: !11, line: 8, type: !30, scopeLine: 8, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0, declaration: !29, retainedNodes: !37)
!75 = !DILocalVariable(name: "p", arg: 1, scope: !74, file: !11, line: 8, type: !27)
!76 = !DILocation(line: 8, column: 30, scope: !74)
!77 = !DILocation(line: 8, column: 40, scope: !74)
!78 = !DILocation(line: 8, column: 35, scope: !74)
!79 = !DILocation(line: 8, column: 44, scope: !74)
