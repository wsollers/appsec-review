; ModuleID = 'outside.cpp'
source_filename = "outside.cpp"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

%struct.Packet = type { i32, [12 x i8], [8 x i8], ptr, ptr }

@.str = private unnamed_addr constant [5 x i8] c"done\00", align 1, !dbg !0
@.str.1 = private unnamed_addr constant [4 x i8] c"bad\00", align 1, !dbg !8

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z18right_whole_memberP6Packet(ptr noundef %p) #0 !dbg !23 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !43, metadata !DIExpression()), !dbg !44
  %0 = load ptr, ptr %p.addr, align 8, !dbg !45
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !46
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !45
  call void @fill(ptr noundef %arraydecay, i64 noundef 12), !dbg !47
  ret void, !dbg !48
}

; Function Attrs: nocallback nofree nosync nounwind speculatable willreturn memory(none)
declare void @llvm.dbg.declare(metadata, metadata, metadata) #1

declare void @fill(ptr noundef, i64 noundef) #2

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z22right_rest_of_a_memberP6Packet(ptr noundef %p) #0 !dbg !49 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !50, metadata !DIExpression()), !dbg !51
  %0 = load ptr, ptr %p.addr, align 8, !dbg !52
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !53
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !52
  %add.ptr = getelementptr inbounds i8, ptr %arraydecay, i64 4, !dbg !54
  call void @fill(ptr noundef %add.ptr, i64 noundef 8), !dbg !55
  ret void, !dbg !56
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z17right_fixed_rangeP6Packet(ptr noundef %p) #0 !dbg !57 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !58, metadata !DIExpression()), !dbg !59
  %0 = load ptr, ptr %p.addr, align 8, !dbg !60
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !61
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !60
  %add.ptr = getelementptr inbounds i8, ptr %arraydecay, i64 2, !dbg !62
  call void @put(ptr noundef %add.ptr), !dbg !63
  ret void, !dbg !64
}

declare void @put(ptr noundef) #2

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z25right_number_with_a_limitP6Packetj(ptr noundef %p, i32 noundef %n) #0 !dbg !65 {
entry:
  %p.addr = alloca ptr, align 8
  %n.addr = alloca i32, align 4
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !69, metadata !DIExpression()), !dbg !70
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !71, metadata !DIExpression()), !dbg !72
  %0 = load ptr, ptr %p.addr, align 8, !dbg !73
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !74
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !73
  %1 = load i32, ptr %n.addr, align 4, !dbg !75
  %rem = urem i32 %1, 13, !dbg !76
  %conv = zext i32 %rem to i64, !dbg !75
  call void @fill(ptr noundef %arraydecay, i64 noundef %conv), !dbg !77
  ret void, !dbg !78
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z22right_several_elementsP6Packet(ptr noundef %p) #0 !dbg !79 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !80, metadata !DIExpression()), !dbg !81
  %0 = load ptr, ptr %p.addr, align 8, !dbg !82
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !83
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !82
  call void @clear(ptr noundef %arraydecay, i32 noundef 3), !dbg !84
  ret void, !dbg !85
}

declare void @clear(ptr noundef, i32 noundef) #2

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z19right_nothing_namedP6Packet(ptr noundef %p) #0 !dbg !86 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !87, metadata !DIExpression()), !dbg !88
  %0 = load ptr, ptr %p.addr, align 8, !dbg !89
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !90
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !89
  %1 = load ptr, ptr %p.addr, align 8, !dbg !91
  %text = getelementptr inbounds %struct.Packet, ptr %1, i32 0, i32 4, !dbg !92
  store ptr %arraydecay, ptr %text, align 8, !dbg !93
  call void @say(ptr noundef @.str), !dbg !94
  ret void, !dbg !95
}

declare void @say(ptr noundef) #2

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z18end_of_the_programP6Packet(ptr noundef %p) #3 !dbg !96 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !97, metadata !DIExpression()), !dbg !98
  %0 = load ptr, ptr %p.addr, align 8, !dbg !99
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !100
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !99
  %1 = load ptr, ptr %p.addr, align 8, !dbg !101
  %text = getelementptr inbounds %struct.Packet, ptr %1, i32 0, i32 4, !dbg !102
  store ptr %arraydecay, ptr %text, align 8, !dbg !103
  %2 = load ptr, ptr %p.addr, align 8, !dbg !104
  %kind = getelementptr inbounds %struct.Packet, ptr %2, i32 0, i32 0, !dbg !106
  %3 = load i32, ptr %kind, align 8, !dbg !106
  %tobool = icmp ne i32 %3, 0, !dbg !104
  br i1 %tobool, label %if.then, label %if.end, !dbg !107

if.then:                                          ; preds = %entry
  call void @_Z4stopPKc(ptr noundef @.str.1) #5, !dbg !108
  unreachable, !dbg !108

if.end:                                           ; preds = %entry
  %4 = load ptr, ptr %p.addr, align 8, !dbg !109
  %text1 = getelementptr inbounds %struct.Packet, ptr %4, i32 0, i32 4, !dbg !110
  %5 = load ptr, ptr %text1, align 8, !dbg !110
  store i8 0, ptr %5, align 1, !dbg !111
  ret void, !dbg !112
}

; Function Attrs: noreturn nounwind
declare void @_Z4stopPKc(ptr noundef) #4

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z27right_first_byte_afterwardsP6Packet(ptr noundef %p) #0 !dbg !113 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !114, metadata !DIExpression()), !dbg !115
  %0 = load ptr, ptr %p.addr, align 8, !dbg !116
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !117
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !116
  %1 = load ptr, ptr %p.addr, align 8, !dbg !118
  %text = getelementptr inbounds %struct.Packet, ptr %1, i32 0, i32 4, !dbg !119
  store ptr %arraydecay, ptr %text, align 8, !dbg !120
  call void @say(ptr noundef @.str), !dbg !121
  %2 = load ptr, ptr %p.addr, align 8, !dbg !122
  %text1 = getelementptr inbounds %struct.Packet, ptr %2, i32 0, i32 4, !dbg !123
  %3 = load ptr, ptr %text1, align 8, !dbg !123
  store i8 0, ptr %3, align 1, !dbg !124
  ret void, !dbg !125
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z23wrong_one_byte_too_manyP6Packet(ptr noundef %p) #0 !dbg !126 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !127, metadata !DIExpression()), !dbg !128
  %0 = load ptr, ptr %p.addr, align 8, !dbg !129
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !130
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !129
  call void @fill(ptr noundef %arraydecay, i64 noundef 13), !dbg !131
  ret void, !dbg !132
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z25wrong_start_in_the_memberP6Packet(ptr noundef %p) #0 !dbg !133 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !134, metadata !DIExpression()), !dbg !135
  %0 = load ptr, ptr %p.addr, align 8, !dbg !136
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !137
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !136
  %add.ptr = getelementptr inbounds i8, ptr %arraydecay, i64 1, !dbg !138
  call void @fill(ptr noundef %add.ptr, i64 noundef 12), !dbg !139
  ret void, !dbg !140
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z17wrong_fixed_rangeP6Packet(ptr noundef %p) #0 !dbg !141 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !142, metadata !DIExpression()), !dbg !143
  %0 = load ptr, ptr %p.addr, align 8, !dbg !144
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !145
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !144
  %add.ptr = getelementptr inbounds i8, ptr %arraydecay, i64 3, !dbg !146
  call void @put(ptr noundef %add.ptr), !dbg !147
  ret void, !dbg !148
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z26wrong_length_of_the_callerP6Packetm(ptr noundef %p, i64 noundef %n) #0 !dbg !149 {
entry:
  %p.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !153, metadata !DIExpression()), !dbg !154
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !155, metadata !DIExpression()), !dbg !156
  %0 = load ptr, ptr %p.addr, align 8, !dbg !157
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !158
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !157
  %1 = load i64, ptr %n.addr, align 8, !dbg !159
  call void @fill(ptr noundef %arraydecay, i64 noundef %1), !dbg !160
  ret void, !dbg !161
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z25wrong_number_with_a_limitP6Packetj(ptr noundef %p, i32 noundef %n) #0 !dbg !162 {
entry:
  %p.addr = alloca ptr, align 8
  %n.addr = alloca i32, align 4
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !163, metadata !DIExpression()), !dbg !164
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !165, metadata !DIExpression()), !dbg !166
  %0 = load ptr, ptr %p.addr, align 8, !dbg !167
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !168
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !167
  %1 = load i32, ptr %n.addr, align 4, !dbg !169
  %rem = urem i32 %1, 14, !dbg !170
  %conv = zext i32 %rem to i64, !dbg !169
  call void @fill(ptr noundef %arraydecay, i64 noundef %conv), !dbg !171
  ret void, !dbg !172
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z22wrong_several_elementsP6Packet(ptr noundef %p) #0 !dbg !173 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !174, metadata !DIExpression()), !dbg !175
  %0 = load ptr, ptr %p.addr, align 8, !dbg !176
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !177
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !176
  call void @clear(ptr noundef %arraydecay, i32 noundef 4), !dbg !178
  ret void, !dbg !179
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z22wrong_text_in_a_memberP6Packet(ptr noundef %p) #0 !dbg !180 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !181, metadata !DIExpression()), !dbg !182
  %0 = load ptr, ptr %p.addr, align 8, !dbg !183
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !184
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !183
  call void @say(ptr noundef %arraydecay), !dbg !185
  ret void, !dbg !186
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z23wrong_pointer_in_memoryP6Packet(ptr noundef %p) #0 !dbg !187 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !188, metadata !DIExpression()), !dbg !189
  %0 = load ptr, ptr %p.addr, align 8, !dbg !190
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !191
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !190
  %1 = load ptr, ptr %p.addr, align 8, !dbg !192
  %text = getelementptr inbounds %struct.Packet, ptr %1, i32 0, i32 4, !dbg !193
  store ptr %arraydecay, ptr %text, align 8, !dbg !194
  %2 = load ptr, ptr %p.addr, align 8, !dbg !195
  call void @behind(ptr noundef %2), !dbg !196
  ret void, !dbg !197
}

declare void @behind(ptr noundef) #2

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z12wrong_resultP6Packet(ptr noundef %p) #0 !dbg !198 {
entry:
  %p.addr = alloca ptr, align 8
  %q = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !199, metadata !DIExpression()), !dbg !200
  call void @llvm.dbg.declare(metadata ptr %q, metadata !201, metadata !DIExpression()), !dbg !202
  %0 = load ptr, ptr %p.addr, align 8, !dbg !203
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !204
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !203
  %call = call ptr @same(ptr noundef %arraydecay), !dbg !205
  store ptr %call, ptr %q, align 8, !dbg !202
  %1 = load ptr, ptr %q, align 8, !dbg !206
  store i8 0, ptr %1, align 1, !dbg !207
  ret void, !dbg !208
}

declare ptr @same(ptr noundef) #2

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z23wrong_pointer_it_storedP6Packet(ptr noundef %p) #0 !dbg !209 {
entry:
  %p.addr = alloca ptr, align 8
  %q = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !210, metadata !DIExpression()), !dbg !211
  call void @llvm.dbg.declare(metadata ptr %q, metadata !212, metadata !DIExpression()), !dbg !213
  %0 = load ptr, ptr %p.addr, align 8, !dbg !214
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !215
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !214
  call void @find(ptr noundef %arraydecay, ptr noundef %q), !dbg !216
  %1 = load ptr, ptr %q, align 8, !dbg !217
  store i8 0, ptr %1, align 1, !dbg !218
  ret void, !dbg !219
}

declare void @find(ptr noundef, ptr noundef) #2

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z27wrong_without_a_descriptionP6Packet(ptr noundef %p) #0 !dbg !220 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !221, metadata !DIExpression()), !dbg !222
  %0 = load ptr, ptr %p.addr, align 8, !dbg !223
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !224
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !223
  call void @anything(ptr noundef %arraydecay), !dbg !225
  ret void, !dbg !226
}

declare void @anything(ptr noundef) #2

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z22wrong_text_for_the_endP6Packet(ptr noundef %p) #3 !dbg !227 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !228, metadata !DIExpression()), !dbg !229
  %0 = load ptr, ptr %p.addr, align 8, !dbg !230
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !231
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !230
  call void @_Z4stopPKc(ptr noundef %arraydecay) #5, !dbg !232
  unreachable, !dbg !232
}

attributes #0 = { mustprogress noinline uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { nocallback nofree nosync nounwind speculatable willreturn memory(none) }
attributes #2 = { "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #3 = { mustprogress noinline nounwind uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #4 = { noreturn nounwind "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #5 = { noreturn nounwind }

!llvm.dbg.cu = !{!13}
!llvm.module.flags = !{!15, !16, !17, !18, !19, !20, !21}
!llvm.ident = !{!22}

!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())
!1 = distinct !DIGlobalVariable(scope: null, file: !2, line: 24, type: !3, isLocal: true, isDefinition: true)
!2 = !DIFile(filename: "outside.cpp", directory: "/w", checksumkind: CSK_MD5, checksum: "b1f7725836b30ea3a52c244cede7c091")
!3 = !DICompositeType(tag: DW_TAG_array_type, baseType: !4, size: 40, elements: !6)
!4 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !5)
!5 = !DIBasicType(name: "char", size: 8, encoding: DW_ATE_signed_char)
!6 = !{!7}
!7 = !DISubrange(count: 5)
!8 = !DIGlobalVariableExpression(var: !9, expr: !DIExpression())
!9 = distinct !DIGlobalVariable(scope: null, file: !2, line: 28, type: !10, isLocal: true, isDefinition: true)
!10 = !DICompositeType(tag: DW_TAG_array_type, baseType: !4, size: 32, elements: !11)
!11 = !{!12}
!12 = !DISubrange(count: 4)
!13 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !2, producer: "Ubuntu clang version 18.1.3 (1ubuntu1)", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug, globals: !14, splitDebugInlining: false, nameTableKind: None)
!14 = !{!0, !8}
!15 = !{i32 7, !"Dwarf Version", i32 5}
!16 = !{i32 2, !"Debug Info Version", i32 3}
!17 = !{i32 1, !"wchar_size", i32 4}
!18 = !{i32 8, !"PIC Level", i32 2}
!19 = !{i32 7, !"PIE Level", i32 2}
!20 = !{i32 7, !"uwtable", i32 2}
!21 = !{i32 7, !"frame-pointer", i32 2}
!22 = !{!"Ubuntu clang version 18.1.3 (1ubuntu1)"}
!23 = distinct !DISubprogram(name: "right_whole_member", linkageName: "_Z18right_whole_memberP6Packet", scope: !2, file: !2, line: 17, type: !24, scopeLine: 17, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !42)
!24 = !DISubroutineType(types: !25)
!25 = !{null, !26}
!26 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !27, size: 64)
!27 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Packet", file: !2, line: 5, size: 320, flags: DIFlagTypePassByValue, elements: !28, identifier: "_ZTS6Packet")
!28 = !{!29, !31, !35, !39, !40}
!29 = !DIDerivedType(tag: DW_TAG_member, name: "kind", scope: !27, file: !2, line: 5, baseType: !30, size: 32)
!30 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!31 = !DIDerivedType(tag: DW_TAG_member, name: "token", scope: !27, file: !2, line: 5, baseType: !32, size: 96, offset: 32)
!32 = !DICompositeType(tag: DW_TAG_array_type, baseType: !5, size: 96, elements: !33)
!33 = !{!34}
!34 = !DISubrange(count: 12)
!35 = !DIDerivedType(tag: DW_TAG_member, name: "rest", scope: !27, file: !2, line: 5, baseType: !36, size: 64, offset: 128)
!36 = !DICompositeType(tag: DW_TAG_array_type, baseType: !5, size: 64, elements: !37)
!37 = !{!38}
!38 = !DISubrange(count: 8)
!39 = !DIDerivedType(tag: DW_TAG_member, name: "next", scope: !27, file: !2, line: 5, baseType: !26, size: 64, offset: 192)
!40 = !DIDerivedType(tag: DW_TAG_member, name: "text", scope: !27, file: !2, line: 5, baseType: !41, size: 64, offset: 256)
!41 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !5, size: 64)
!42 = !{}
!43 = !DILocalVariable(name: "p", arg: 1, scope: !23, file: !2, line: 17, type: !26)
!44 = !DILocation(line: 17, column: 33, scope: !23)
!45 = !DILocation(line: 17, column: 43, scope: !23)
!46 = !DILocation(line: 17, column: 46, scope: !23)
!47 = !DILocation(line: 17, column: 38, scope: !23)
!48 = !DILocation(line: 17, column: 58, scope: !23)
!49 = distinct !DISubprogram(name: "right_rest_of_a_member", linkageName: "_Z22right_rest_of_a_memberP6Packet", scope: !2, file: !2, line: 18, type: !24, scopeLine: 18, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !42)
!50 = !DILocalVariable(name: "p", arg: 1, scope: !49, file: !2, line: 18, type: !26)
!51 = !DILocation(line: 18, column: 37, scope: !49)
!52 = !DILocation(line: 18, column: 47, scope: !49)
!53 = !DILocation(line: 18, column: 50, scope: !49)
!54 = !DILocation(line: 18, column: 56, scope: !49)
!55 = !DILocation(line: 18, column: 42, scope: !49)
!56 = !DILocation(line: 18, column: 65, scope: !49)
!57 = distinct !DISubprogram(name: "right_fixed_range", linkageName: "_Z17right_fixed_rangeP6Packet", scope: !2, file: !2, line: 19, type: !24, scopeLine: 19, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !42)
!58 = !DILocalVariable(name: "p", arg: 1, scope: !57, file: !2, line: 19, type: !26)
!59 = !DILocation(line: 19, column: 32, scope: !57)
!60 = !DILocation(line: 19, column: 41, scope: !57)
!61 = !DILocation(line: 19, column: 44, scope: !57)
!62 = !DILocation(line: 19, column: 50, scope: !57)
!63 = !DILocation(line: 19, column: 37, scope: !57)
!64 = !DILocation(line: 19, column: 56, scope: !57)
!65 = distinct !DISubprogram(name: "right_number_with_a_limit", linkageName: "_Z25right_number_with_a_limitP6Packetj", scope: !2, file: !2, line: 20, type: !66, scopeLine: 20, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !42)
!66 = !DISubroutineType(types: !67)
!67 = !{null, !26, !68}
!68 = !DIBasicType(name: "unsigned int", size: 32, encoding: DW_ATE_unsigned)
!69 = !DILocalVariable(name: "p", arg: 1, scope: !65, file: !2, line: 20, type: !26)
!70 = !DILocation(line: 20, column: 40, scope: !65)
!71 = !DILocalVariable(name: "n", arg: 2, scope: !65, file: !2, line: 20, type: !68)
!72 = !DILocation(line: 20, column: 52, scope: !65)
!73 = !DILocation(line: 20, column: 62, scope: !65)
!74 = !DILocation(line: 20, column: 65, scope: !65)
!75 = !DILocation(line: 20, column: 72, scope: !65)
!76 = !DILocation(line: 20, column: 74, scope: !65)
!77 = !DILocation(line: 20, column: 57, scope: !65)
!78 = !DILocation(line: 20, column: 81, scope: !65)
!79 = distinct !DISubprogram(name: "right_several_elements", linkageName: "_Z22right_several_elementsP6Packet", scope: !2, file: !2, line: 21, type: !24, scopeLine: 21, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !42)
!80 = !DILocalVariable(name: "p", arg: 1, scope: !79, file: !2, line: 21, type: !26)
!81 = !DILocation(line: 21, column: 37, scope: !79)
!82 = !DILocation(line: 21, column: 48, scope: !79)
!83 = !DILocation(line: 21, column: 51, scope: !79)
!84 = !DILocation(line: 21, column: 42, scope: !79)
!85 = !DILocation(line: 21, column: 62, scope: !79)
!86 = distinct !DISubprogram(name: "right_nothing_named", linkageName: "_Z19right_nothing_namedP6Packet", scope: !2, file: !2, line: 22, type: !24, scopeLine: 22, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !42)
!87 = !DILocalVariable(name: "p", arg: 1, scope: !86, file: !2, line: 22, type: !26)
!88 = !DILocation(line: 22, column: 34, scope: !86)
!89 = !DILocation(line: 23, column: 13, scope: !86)
!90 = !DILocation(line: 23, column: 16, scope: !86)
!91 = !DILocation(line: 23, column: 3, scope: !86)
!92 = !DILocation(line: 23, column: 6, scope: !86)
!93 = !DILocation(line: 23, column: 11, scope: !86)
!94 = !DILocation(line: 24, column: 3, scope: !86)
!95 = !DILocation(line: 25, column: 1, scope: !86)
!96 = distinct !DISubprogram(name: "end_of_the_program", linkageName: "_Z18end_of_the_programP6Packet", scope: !2, file: !2, line: 26, type: !24, scopeLine: 26, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !42)
!97 = !DILocalVariable(name: "p", arg: 1, scope: !96, file: !2, line: 26, type: !26)
!98 = !DILocation(line: 26, column: 33, scope: !96)
!99 = !DILocation(line: 27, column: 13, scope: !96)
!100 = !DILocation(line: 27, column: 16, scope: !96)
!101 = !DILocation(line: 27, column: 3, scope: !96)
!102 = !DILocation(line: 27, column: 6, scope: !96)
!103 = !DILocation(line: 27, column: 11, scope: !96)
!104 = !DILocation(line: 28, column: 7, scope: !105)
!105 = distinct !DILexicalBlock(scope: !96, file: !2, line: 28, column: 7)
!106 = !DILocation(line: 28, column: 10, scope: !105)
!107 = !DILocation(line: 28, column: 7, scope: !96)
!108 = !DILocation(line: 28, column: 16, scope: !105)
!109 = !DILocation(line: 29, column: 4, scope: !96)
!110 = !DILocation(line: 29, column: 7, scope: !96)
!111 = !DILocation(line: 29, column: 12, scope: !96)
!112 = !DILocation(line: 30, column: 1, scope: !96)
!113 = distinct !DISubprogram(name: "right_first_byte_afterwards", linkageName: "_Z27right_first_byte_afterwardsP6Packet", scope: !2, file: !2, line: 31, type: !24, scopeLine: 31, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !42)
!114 = !DILocalVariable(name: "p", arg: 1, scope: !113, file: !2, line: 31, type: !26)
!115 = !DILocation(line: 31, column: 42, scope: !113)
!116 = !DILocation(line: 32, column: 13, scope: !113)
!117 = !DILocation(line: 32, column: 16, scope: !113)
!118 = !DILocation(line: 32, column: 3, scope: !113)
!119 = !DILocation(line: 32, column: 6, scope: !113)
!120 = !DILocation(line: 32, column: 11, scope: !113)
!121 = !DILocation(line: 33, column: 3, scope: !113)
!122 = !DILocation(line: 34, column: 4, scope: !113)
!123 = !DILocation(line: 34, column: 7, scope: !113)
!124 = !DILocation(line: 34, column: 12, scope: !113)
!125 = !DILocation(line: 35, column: 1, scope: !113)
!126 = distinct !DISubprogram(name: "wrong_one_byte_too_many", linkageName: "_Z23wrong_one_byte_too_manyP6Packet", scope: !2, file: !2, line: 37, type: !24, scopeLine: 37, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !42)
!127 = !DILocalVariable(name: "p", arg: 1, scope: !126, file: !2, line: 37, type: !26)
!128 = !DILocation(line: 37, column: 38, scope: !126)
!129 = !DILocation(line: 38, column: 8, scope: !126)
!130 = !DILocation(line: 38, column: 11, scope: !126)
!131 = !DILocation(line: 38, column: 3, scope: !126)
!132 = !DILocation(line: 39, column: 1, scope: !126)
!133 = distinct !DISubprogram(name: "wrong_start_in_the_member", linkageName: "_Z25wrong_start_in_the_memberP6Packet", scope: !2, file: !2, line: 40, type: !24, scopeLine: 40, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !42)
!134 = !DILocalVariable(name: "p", arg: 1, scope: !133, file: !2, line: 40, type: !26)
!135 = !DILocation(line: 40, column: 40, scope: !133)
!136 = !DILocation(line: 41, column: 8, scope: !133)
!137 = !DILocation(line: 41, column: 11, scope: !133)
!138 = !DILocation(line: 41, column: 17, scope: !133)
!139 = !DILocation(line: 41, column: 3, scope: !133)
!140 = !DILocation(line: 42, column: 1, scope: !133)
!141 = distinct !DISubprogram(name: "wrong_fixed_range", linkageName: "_Z17wrong_fixed_rangeP6Packet", scope: !2, file: !2, line: 43, type: !24, scopeLine: 43, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !42)
!142 = !DILocalVariable(name: "p", arg: 1, scope: !141, file: !2, line: 43, type: !26)
!143 = !DILocation(line: 43, column: 32, scope: !141)
!144 = !DILocation(line: 44, column: 7, scope: !141)
!145 = !DILocation(line: 44, column: 10, scope: !141)
!146 = !DILocation(line: 44, column: 16, scope: !141)
!147 = !DILocation(line: 44, column: 3, scope: !141)
!148 = !DILocation(line: 45, column: 1, scope: !141)
!149 = distinct !DISubprogram(name: "wrong_length_of_the_caller", linkageName: "_Z26wrong_length_of_the_callerP6Packetm", scope: !2, file: !2, line: 46, type: !150, scopeLine: 46, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !42)
!150 = !DISubroutineType(types: !151)
!151 = !{null, !26, !152}
!152 = !DIBasicType(name: "unsigned long", size: 64, encoding: DW_ATE_unsigned)
!153 = !DILocalVariable(name: "p", arg: 1, scope: !149, file: !2, line: 46, type: !26)
!154 = !DILocation(line: 46, column: 41, scope: !149)
!155 = !DILocalVariable(name: "n", arg: 2, scope: !149, file: !2, line: 46, type: !152)
!156 = !DILocation(line: 46, column: 58, scope: !149)
!157 = !DILocation(line: 47, column: 8, scope: !149)
!158 = !DILocation(line: 47, column: 11, scope: !149)
!159 = !DILocation(line: 47, column: 18, scope: !149)
!160 = !DILocation(line: 47, column: 3, scope: !149)
!161 = !DILocation(line: 48, column: 1, scope: !149)
!162 = distinct !DISubprogram(name: "wrong_number_with_a_limit", linkageName: "_Z25wrong_number_with_a_limitP6Packetj", scope: !2, file: !2, line: 49, type: !66, scopeLine: 49, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !42)
!163 = !DILocalVariable(name: "p", arg: 1, scope: !162, file: !2, line: 49, type: !26)
!164 = !DILocation(line: 49, column: 40, scope: !162)
!165 = !DILocalVariable(name: "n", arg: 2, scope: !162, file: !2, line: 49, type: !68)
!166 = !DILocation(line: 49, column: 52, scope: !162)
!167 = !DILocation(line: 50, column: 8, scope: !162)
!168 = !DILocation(line: 50, column: 11, scope: !162)
!169 = !DILocation(line: 50, column: 18, scope: !162)
!170 = !DILocation(line: 50, column: 20, scope: !162)
!171 = !DILocation(line: 50, column: 3, scope: !162)
!172 = !DILocation(line: 51, column: 1, scope: !162)
!173 = distinct !DISubprogram(name: "wrong_several_elements", linkageName: "_Z22wrong_several_elementsP6Packet", scope: !2, file: !2, line: 52, type: !24, scopeLine: 52, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !42)
!174 = !DILocalVariable(name: "p", arg: 1, scope: !173, file: !2, line: 52, type: !26)
!175 = !DILocation(line: 52, column: 37, scope: !173)
!176 = !DILocation(line: 53, column: 9, scope: !173)
!177 = !DILocation(line: 53, column: 12, scope: !173)
!178 = !DILocation(line: 53, column: 3, scope: !173)
!179 = !DILocation(line: 54, column: 1, scope: !173)
!180 = distinct !DISubprogram(name: "wrong_text_in_a_member", linkageName: "_Z22wrong_text_in_a_memberP6Packet", scope: !2, file: !2, line: 55, type: !24, scopeLine: 55, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !42)
!181 = !DILocalVariable(name: "p", arg: 1, scope: !180, file: !2, line: 55, type: !26)
!182 = !DILocation(line: 55, column: 37, scope: !180)
!183 = !DILocation(line: 56, column: 7, scope: !180)
!184 = !DILocation(line: 56, column: 10, scope: !180)
!185 = !DILocation(line: 56, column: 3, scope: !180)
!186 = !DILocation(line: 57, column: 1, scope: !180)
!187 = distinct !DISubprogram(name: "wrong_pointer_in_memory", linkageName: "_Z23wrong_pointer_in_memoryP6Packet", scope: !2, file: !2, line: 58, type: !24, scopeLine: 58, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !42)
!188 = !DILocalVariable(name: "p", arg: 1, scope: !187, file: !2, line: 58, type: !26)
!189 = !DILocation(line: 58, column: 38, scope: !187)
!190 = !DILocation(line: 59, column: 13, scope: !187)
!191 = !DILocation(line: 59, column: 16, scope: !187)
!192 = !DILocation(line: 59, column: 3, scope: !187)
!193 = !DILocation(line: 59, column: 6, scope: !187)
!194 = !DILocation(line: 59, column: 11, scope: !187)
!195 = !DILocation(line: 60, column: 10, scope: !187)
!196 = !DILocation(line: 60, column: 3, scope: !187)
!197 = !DILocation(line: 61, column: 1, scope: !187)
!198 = distinct !DISubprogram(name: "wrong_result", linkageName: "_Z12wrong_resultP6Packet", scope: !2, file: !2, line: 62, type: !24, scopeLine: 62, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !42)
!199 = !DILocalVariable(name: "p", arg: 1, scope: !198, file: !2, line: 62, type: !26)
!200 = !DILocation(line: 62, column: 27, scope: !198)
!201 = !DILocalVariable(name: "q", scope: !198, file: !2, line: 63, type: !41)
!202 = !DILocation(line: 63, column: 9, scope: !198)
!203 = !DILocation(line: 63, column: 18, scope: !198)
!204 = !DILocation(line: 63, column: 21, scope: !198)
!205 = !DILocation(line: 63, column: 13, scope: !198)
!206 = !DILocation(line: 64, column: 4, scope: !198)
!207 = !DILocation(line: 64, column: 6, scope: !198)
!208 = !DILocation(line: 65, column: 1, scope: !198)
!209 = distinct !DISubprogram(name: "wrong_pointer_it_stored", linkageName: "_Z23wrong_pointer_it_storedP6Packet", scope: !2, file: !2, line: 66, type: !24, scopeLine: 66, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !42)
!210 = !DILocalVariable(name: "p", arg: 1, scope: !209, file: !2, line: 66, type: !26)
!211 = !DILocation(line: 66, column: 38, scope: !209)
!212 = !DILocalVariable(name: "q", scope: !209, file: !2, line: 67, type: !41)
!213 = !DILocation(line: 67, column: 9, scope: !209)
!214 = !DILocation(line: 68, column: 8, scope: !209)
!215 = !DILocation(line: 68, column: 11, scope: !209)
!216 = !DILocation(line: 68, column: 3, scope: !209)
!217 = !DILocation(line: 69, column: 4, scope: !209)
!218 = !DILocation(line: 69, column: 6, scope: !209)
!219 = !DILocation(line: 70, column: 1, scope: !209)
!220 = distinct !DISubprogram(name: "wrong_without_a_description", linkageName: "_Z27wrong_without_a_descriptionP6Packet", scope: !2, file: !2, line: 71, type: !24, scopeLine: 71, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !42)
!221 = !DILocalVariable(name: "p", arg: 1, scope: !220, file: !2, line: 71, type: !26)
!222 = !DILocation(line: 71, column: 42, scope: !220)
!223 = !DILocation(line: 72, column: 12, scope: !220)
!224 = !DILocation(line: 72, column: 15, scope: !220)
!225 = !DILocation(line: 72, column: 3, scope: !220)
!226 = !DILocation(line: 73, column: 1, scope: !220)
!227 = distinct !DISubprogram(name: "wrong_text_for_the_end", linkageName: "_Z22wrong_text_for_the_endP6Packet", scope: !2, file: !2, line: 74, type: !24, scopeLine: 74, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !42)
!228 = !DILocalVariable(name: "p", arg: 1, scope: !227, file: !2, line: 74, type: !26)
!229 = !DILocation(line: 74, column: 37, scope: !227)
!230 = !DILocation(line: 75, column: 8, scope: !227)
!231 = !DILocation(line: 75, column: 11, scope: !227)
!232 = !DILocation(line: 75, column: 3, scope: !227)
