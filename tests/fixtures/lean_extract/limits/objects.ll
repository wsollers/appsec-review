; ModuleID = 'objects.cpp'
source_filename = "objects.cpp"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

%struct.Row = type { i32, [8 x i8] }
%struct.Only = type { [8 x i8] }
%struct.Middle = type { [8 x i8], i32 }
%struct.Padded = type { i64, [5 x i8] }
%struct.Pair = type { %struct.Row, i32 }
%struct.Wide = type { %struct.Row, i32 }
%struct.Owner = type { ptr }
%struct.Cursor = type { ptr }

@_ZL5AGAIN = internal constant [1 x ptr] [ptr @_Z21not_through_a_pointerP3Rowj], align 8, !dbg !0

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z8own_lastP3Rowj(ptr noundef %r, i32 noundef %i) #0 !dbg !32 {
entry:
  %r.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  store ptr %r, ptr %r.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %r.addr, metadata !34, metadata !DIExpression()), !dbg !35
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !36, metadata !DIExpression()), !dbg !37
  %0 = load ptr, ptr %r.addr, align 8, !dbg !38
  %name = getelementptr inbounds %struct.Row, ptr %0, i32 0, i32 1, !dbg !39
  %arraydecay = getelementptr inbounds [8 x i8], ptr %name, i64 0, i64 0, !dbg !38
  %1 = load i32, ptr %i.addr, align 4, !dbg !40
  call void @_ZL3putPcj(ptr noundef %arraydecay, i32 noundef %1), !dbg !41
  ret void, !dbg !42
}

; Function Attrs: nocallback nofree nosync nounwind speculatable willreturn memory(none)
declare void @llvm.dbg.declare(metadata, metadata, metadata) #1

; Function Attrs: mustprogress noinline nounwind uwtable
define internal void @_ZL3putPcj(ptr noundef %p, i32 noundef %i) #2 !dbg !43 {
entry:
  %p.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !47, metadata !DIExpression()), !dbg !48
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !49, metadata !DIExpression()), !dbg !50
  %0 = load ptr, ptr %p.addr, align 8, !dbg !51
  %1 = load i32, ptr %i.addr, align 4, !dbg !52
  %idxprom = zext i32 %1 to i64, !dbg !51
  %arrayidx = getelementptr inbounds i8, ptr %0, i64 %idxprom, !dbg !51
  store i8 0, ptr %arrayidx, align 1, !dbg !53
  ret void, !dbg !54
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z13own_referenceR3Rowj(ptr noundef nonnull align 4 dereferenceable(12) %r, i32 noundef %i) #0 !dbg !55 {
entry:
  %r.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  store ptr %r, ptr %r.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %r.addr, metadata !59, metadata !DIExpression()), !dbg !60
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !61, metadata !DIExpression()), !dbg !62
  %0 = load ptr, ptr %r.addr, align 8, !dbg !63
  %name = getelementptr inbounds %struct.Row, ptr %0, i32 0, i32 1, !dbg !64
  %arraydecay = getelementptr inbounds [8 x i8], ptr %name, i64 0, i64 0, !dbg !63
  %1 = load i32, ptr %i.addr, align 4, !dbg !65
  call void @_ZL3putPcj(ptr noundef %arraydecay, i32 noundef %1), !dbg !66
  ret void, !dbg !67
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z13own_two_callsP3Rowj(ptr noundef %r, i32 noundef %i) #0 !dbg !68 {
entry:
  %r.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  store ptr %r, ptr %r.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %r.addr, metadata !69, metadata !DIExpression()), !dbg !70
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !71, metadata !DIExpression()), !dbg !72
  %0 = load ptr, ptr %r.addr, align 8, !dbg !73
  %1 = load i32, ptr %i.addr, align 4, !dbg !74
  call void @_ZL7put_rowP3Rowj(ptr noundef %0, i32 noundef %1), !dbg !75
  ret void, !dbg !76
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal void @_ZL7put_rowP3Rowj(ptr noundef %r, i32 noundef %i) #2 !dbg !77 {
entry:
  %r.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  store ptr %r, ptr %r.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %r.addr, metadata !78, metadata !DIExpression()), !dbg !79
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !80, metadata !DIExpression()), !dbg !81
  %0 = load ptr, ptr %r.addr, align 8, !dbg !82
  %name = getelementptr inbounds %struct.Row, ptr %0, i32 0, i32 1, !dbg !83
  %arraydecay = getelementptr inbounds [8 x i8], ptr %name, i64 0, i64 0, !dbg !82
  %1 = load i32, ptr %i.addr, align 4, !dbg !84
  call void @_ZL3putPcj(ptr noundef %arraydecay, i32 noundef %1), !dbg !85
  ret void, !dbg !86
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z13own_both_endsP4Onlyi(ptr noundef %o, i32 noundef %i) #0 !dbg !87 {
entry:
  %o.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  store ptr %o, ptr %o.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %o.addr, metadata !94, metadata !DIExpression()), !dbg !95
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !96, metadata !DIExpression()), !dbg !97
  %0 = load ptr, ptr %o.addr, align 8, !dbg !98
  %data = getelementptr inbounds %struct.Only, ptr %0, i32 0, i32 0, !dbg !99
  %arraydecay = getelementptr inbounds [8 x i8], ptr %data, i64 0, i64 0, !dbg !98
  %1 = load i32, ptr %i.addr, align 4, !dbg !100
  call void @_ZL7put_anyPci(ptr noundef %arraydecay, i32 noundef %1), !dbg !101
  ret void, !dbg !102
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal void @_ZL7put_anyPci(ptr noundef %p, i32 noundef %i) #2 !dbg !103 {
entry:
  %p.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !106, metadata !DIExpression()), !dbg !107
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !108, metadata !DIExpression()), !dbg !109
  %0 = load ptr, ptr %p.addr, align 8, !dbg !110
  %1 = load i32, ptr %i.addr, align 4, !dbg !111
  %idxprom = sext i32 %1 to i64, !dbg !110
  %arrayidx = getelementptr inbounds i8, ptr %0, i64 %idxprom, !dbg !110
  store i8 0, ptr %arrayidx, align 1, !dbg !112
  ret void, !dbg !113
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z20own_before_the_firstP6Middle(ptr noundef %m) #2 !dbg !114 {
entry:
  %m.addr = alloca ptr, align 8
  %p = alloca ptr, align 8
  store ptr %m, ptr %m.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %m.addr, metadata !122, metadata !DIExpression()), !dbg !123
  call void @llvm.dbg.declare(metadata ptr %p, metadata !124, metadata !DIExpression()), !dbg !125
  %0 = load ptr, ptr %m.addr, align 8, !dbg !126
  %name = getelementptr inbounds %struct.Middle, ptr %0, i32 0, i32 0, !dbg !127
  %arraydecay = getelementptr inbounds [8 x i8], ptr %name, i64 0, i64 0, !dbg !126
  store ptr %arraydecay, ptr %p, align 8, !dbg !125
  %1 = load ptr, ptr %p, align 8, !dbg !128
  %arrayidx = getelementptr inbounds i8, ptr %1, i64 -1, !dbg !128
  store i8 0, ptr %arrayidx, align 1, !dbg !129
  ret void, !dbg !130
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z22own_largest_of_a_unionP6Eitherj(ptr noundef %u, i32 noundef %i) #0 !dbg !131 {
entry:
  %u.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  store ptr %u, ptr %u.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %u.addr, metadata !142, metadata !DIExpression()), !dbg !143
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !144, metadata !DIExpression()), !dbg !145
  %0 = load ptr, ptr %u.addr, align 8, !dbg !146
  %arraydecay = getelementptr inbounds [8 x i8], ptr %0, i64 0, i64 0, !dbg !146
  %1 = load i32, ptr %i.addr, align 4, !dbg !147
  call void @_ZL3putPcj(ptr noundef %arraydecay, i32 noundef %1), !dbg !148
  ret void, !dbg !149
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z17own_later_elementP3Rowjj(ptr noundef %r, i32 noundef %n, i32 noundef %i) #0 !dbg !150 {
entry:
  %r.addr = alloca ptr, align 8
  %n.addr = alloca i32, align 4
  %i.addr = alloca i32, align 4
  store ptr %r, ptr %r.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %r.addr, metadata !153, metadata !DIExpression()), !dbg !154
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !155, metadata !DIExpression()), !dbg !156
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !157, metadata !DIExpression()), !dbg !158
  %0 = load ptr, ptr %r.addr, align 8, !dbg !159
  %1 = load i32, ptr %n.addr, align 4, !dbg !160
  %idxprom = zext i32 %1 to i64, !dbg !159
  %arrayidx = getelementptr inbounds %struct.Row, ptr %0, i64 %idxprom, !dbg !159
  %name = getelementptr inbounds %struct.Row, ptr %arrayidx, i32 0, i32 1, !dbg !161
  %arraydecay = getelementptr inbounds [8 x i8], ptr %name, i64 0, i64 0, !dbg !159
  %2 = load i32, ptr %i.addr, align 4, !dbg !162
  call void @_ZL3putPcj(ptr noundef %arraydecay, i32 noundef %2), !dbg !163
  ret void, !dbg !164
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z9own_againP3Rowj(ptr noundef %r, i32 noundef %i) #0 !dbg !165 {
entry:
  %r.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  store ptr %r, ptr %r.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %r.addr, metadata !166, metadata !DIExpression()), !dbg !167
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !168, metadata !DIExpression()), !dbg !169
  %0 = load i32, ptr %i.addr, align 4, !dbg !170
  %cmp = icmp ugt i32 %0, 8, !dbg !172
  br i1 %cmp, label %if.then, label %if.end, !dbg !173

if.then:                                          ; preds = %entry
  %1 = load ptr, ptr %r.addr, align 8, !dbg !174
  %2 = load i32, ptr %i.addr, align 4, !dbg !175
  %sub = sub i32 %2, 1, !dbg !176
  call void @_Z9own_againP3Rowj(ptr noundef %1, i32 noundef %sub), !dbg !177
  br label %if.end, !dbg !177

if.end:                                           ; preds = %if.then, %entry
  %3 = load ptr, ptr %r.addr, align 8, !dbg !178
  %name = getelementptr inbounds %struct.Row, ptr %3, i32 0, i32 1, !dbg !179
  %arraydecay = getelementptr inbounds [8 x i8], ptr %name, i64 0, i64 0, !dbg !178
  %4 = load i32, ptr %i.addr, align 4, !dbg !180
  call void @_ZL3putPcj(ptr noundef %arraydecay, i32 noundef %4), !dbg !181
  ret void, !dbg !182
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z10own_eitherP3RowS0_bj(ptr noundef %a, ptr noundef %b, i1 noundef zeroext %first, i32 noundef %i) #0 !dbg !183 {
entry:
  %a.addr = alloca ptr, align 8
  %b.addr = alloca ptr, align 8
  %first.addr = alloca i8, align 1
  %i.addr = alloca i32, align 4
  store ptr %a, ptr %a.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %a.addr, metadata !187, metadata !DIExpression()), !dbg !188
  store ptr %b, ptr %b.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %b.addr, metadata !189, metadata !DIExpression()), !dbg !190
  %frombool = zext i1 %first to i8
  store i8 %frombool, ptr %first.addr, align 1
  call void @llvm.dbg.declare(metadata ptr %first.addr, metadata !191, metadata !DIExpression()), !dbg !192
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !193, metadata !DIExpression()), !dbg !194
  %0 = load i8, ptr %first.addr, align 1, !dbg !195
  %tobool = trunc i8 %0 to i1, !dbg !195
  br i1 %tobool, label %cond.true, label %cond.false, !dbg !195

cond.true:                                        ; preds = %entry
  %1 = load ptr, ptr %a.addr, align 8, !dbg !196
  %name = getelementptr inbounds %struct.Row, ptr %1, i32 0, i32 1, !dbg !197
  br label %cond.end, !dbg !195

cond.false:                                       ; preds = %entry
  %2 = load ptr, ptr %b.addr, align 8, !dbg !198
  %name1 = getelementptr inbounds %struct.Row, ptr %2, i32 0, i32 1, !dbg !199
  br label %cond.end, !dbg !195

cond.end:                                         ; preds = %cond.false, %cond.true
  %cond-lvalue = phi ptr [ %name, %cond.true ], [ %name1, %cond.false ], !dbg !195
  %arraydecay = getelementptr inbounds [8 x i8], ptr %cond-lvalue, i64 0, i64 0, !dbg !195
  %3 = load i32, ptr %i.addr, align 4, !dbg !200
  call void @_ZL3putPcj(ptr noundef %arraydecay, i32 noundef %3), !dbg !201
  ret void, !dbg !202
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z10own_secondP6MiddleP3Rowj(ptr noundef %m, ptr noundef %r, i32 noundef %i) #0 !dbg !203 {
entry:
  %m.addr = alloca ptr, align 8
  %r.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  store ptr %m, ptr %m.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %m.addr, metadata !206, metadata !DIExpression()), !dbg !207
  store ptr %r, ptr %r.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %r.addr, metadata !208, metadata !DIExpression()), !dbg !209
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !210, metadata !DIExpression()), !dbg !211
  %0 = load ptr, ptr %m.addr, align 8, !dbg !212
  %last = getelementptr inbounds %struct.Middle, ptr %0, i32 0, i32 1, !dbg !213
  store i32 1, ptr %last, align 4, !dbg !214
  %1 = load ptr, ptr %r.addr, align 8, !dbg !215
  %name = getelementptr inbounds %struct.Row, ptr %1, i32 0, i32 1, !dbg !216
  %arraydecay = getelementptr inbounds [8 x i8], ptr %name, i64 0, i64 0, !dbg !215
  %2 = load i32, ptr %i.addr, align 4, !dbg !217
  call void @_ZL3putPcj(ptr noundef %arraydecay, i32 noundef %2), !dbg !218
  ret void, !dbg !219
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z15part_one_of_twoP6MiddleP3Rowj(ptr noundef %m, ptr noundef %r, i32 noundef %i) #0 !dbg !220 {
entry:
  %m.addr = alloca ptr, align 8
  %r.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  %p = alloca ptr, align 8
  store ptr %m, ptr %m.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %m.addr, metadata !221, metadata !DIExpression()), !dbg !222
  store ptr %r, ptr %r.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %r.addr, metadata !223, metadata !DIExpression()), !dbg !224
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !225, metadata !DIExpression()), !dbg !226
  %0 = load ptr, ptr %m.addr, align 8, !dbg !227
  %name = getelementptr inbounds %struct.Middle, ptr %0, i32 0, i32 0, !dbg !228
  %arraydecay = getelementptr inbounds [8 x i8], ptr %name, i64 0, i64 0, !dbg !227
  %1 = load i32, ptr %i.addr, align 4, !dbg !229
  call void @_ZL3putPcj(ptr noundef %arraydecay, i32 noundef %1), !dbg !230
  call void @llvm.dbg.declare(metadata ptr %p, metadata !231, metadata !DIExpression()), !dbg !232
  %2 = load ptr, ptr %r.addr, align 8, !dbg !233
  %name1 = getelementptr inbounds %struct.Row, ptr %2, i32 0, i32 1, !dbg !234
  %arraydecay2 = getelementptr inbounds [8 x i8], ptr %name1, i64 0, i64 0, !dbg !233
  store ptr %arraydecay2, ptr %p, align 8, !dbg !232
  %3 = load ptr, ptr %p, align 8, !dbg !235
  %4 = load i32, ptr %i.addr, align 4, !dbg !236
  %idxprom = zext i32 %4 to i64, !dbg !235
  %arrayidx = getelementptr inbounds i8, ptr %3, i64 %idxprom, !dbg !235
  store i8 0, ptr %arrayidx, align 1, !dbg !237
  ret void, !dbg !238
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z12not_the_lastP6Middlej(ptr noundef %m, i32 noundef %i) #0 !dbg !239 {
entry:
  %m.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  store ptr %m, ptr %m.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %m.addr, metadata !242, metadata !DIExpression()), !dbg !243
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !244, metadata !DIExpression()), !dbg !245
  %0 = load ptr, ptr %m.addr, align 8, !dbg !246
  %name = getelementptr inbounds %struct.Middle, ptr %0, i32 0, i32 0, !dbg !247
  %arraydecay = getelementptr inbounds [8 x i8], ptr %name, i64 0, i64 0, !dbg !246
  %1 = load i32, ptr %i.addr, align 4, !dbg !248
  call void @_ZL3putPcj(ptr noundef %arraydecay, i32 noundef %1), !dbg !249
  ret void, !dbg !250
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z18not_before_paddingP6Paddedj(ptr noundef %p, i32 noundef %i) #0 !dbg !251 {
entry:
  %p.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !263, metadata !DIExpression()), !dbg !264
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !265, metadata !DIExpression()), !dbg !266
  %0 = load ptr, ptr %p.addr, align 8, !dbg !267
  %name = getelementptr inbounds %struct.Padded, ptr %0, i32 0, i32 1, !dbg !268
  %arraydecay = getelementptr inbounds [5 x i8], ptr %name, i64 0, i64 0, !dbg !267
  %1 = load i32, ptr %i.addr, align 4, !dbg !269
  call void @_ZL3putPcj(ptr noundef %arraydecay, i32 noundef %1), !dbg !270
  ret void, !dbg !271
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z12not_in_frontP3Rowi(ptr noundef %r, i32 noundef %i) #0 !dbg !272 {
entry:
  %r.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  store ptr %r, ptr %r.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %r.addr, metadata !275, metadata !DIExpression()), !dbg !276
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !277, metadata !DIExpression()), !dbg !278
  %0 = load ptr, ptr %r.addr, align 8, !dbg !279
  %name = getelementptr inbounds %struct.Row, ptr %0, i32 0, i32 1, !dbg !280
  %arraydecay = getelementptr inbounds [8 x i8], ptr %name, i64 0, i64 0, !dbg !279
  %1 = load i32, ptr %i.addr, align 4, !dbg !281
  call void @_ZL7put_anyPci(ptr noundef %arraydecay, i32 noundef %1), !dbg !282
  ret void, !dbg !283
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z22not_smaller_of_a_unionP6Eitherj(ptr noundef %u, i32 noundef %i) #0 !dbg !284 {
entry:
  %u.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  store ptr %u, ptr %u.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %u.addr, metadata !285, metadata !DIExpression()), !dbg !286
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !287, metadata !DIExpression()), !dbg !288
  %0 = load ptr, ptr %u.addr, align 8, !dbg !289
  %arraydecay = getelementptr inbounds [4 x i8], ptr %0, i64 0, i64 0, !dbg !289
  %1 = load i32, ptr %i.addr, align 4, !dbg !290
  call void @_ZL3putPcj(ptr noundef %arraydecay, i32 noundef %1), !dbg !291
  ret void, !dbg !292
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z12not_a_memberP4Pairj(ptr noundef %p, i32 noundef %i) #0 !dbg !293 {
entry:
  %p.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !301, metadata !DIExpression()), !dbg !302
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !303, metadata !DIExpression()), !dbg !304
  %0 = load ptr, ptr %p.addr, align 8, !dbg !305
  %first = getelementptr inbounds %struct.Pair, ptr %0, i32 0, i32 0, !dbg !306
  %1 = load i32, ptr %i.addr, align 4, !dbg !307
  call void @_ZL7put_rowP3Rowj(ptr noundef %first, i32 noundef %1), !dbg !308
  ret void, !dbg !309
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z10not_a_baseP4Widej(ptr noundef %w, i32 noundef %i) #0 !dbg !310 {
entry:
  %w.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  store ptr %w, ptr %w.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %w.addr, metadata !318, metadata !DIExpression()), !dbg !319
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !320, metadata !DIExpression()), !dbg !321
  %0 = load ptr, ptr %w.addr, align 8, !dbg !322
  %more = getelementptr inbounds %struct.Wide, ptr %0, i32 0, i32 1, !dbg !323
  store i32 1, ptr %more, align 4, !dbg !324
  %1 = load ptr, ptr %w.addr, align 8, !dbg !325
  %2 = load i32, ptr %i.addr, align 4, !dbg !326
  call void @_ZL7put_rowP3Rowj(ptr noundef %1, i32 noundef %2), !dbg !327
  ret void, !dbg !328
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z15not_from_memoryP5Ownerj(ptr noundef %o, i32 noundef %i) #0 !dbg !329 {
entry:
  %o.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  store ptr %o, ptr %o.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %o.addr, metadata !336, metadata !DIExpression()), !dbg !337
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !338, metadata !DIExpression()), !dbg !339
  %0 = load ptr, ptr %o.addr, align 8, !dbg !340
  %row = getelementptr inbounds %struct.Owner, ptr %0, i32 0, i32 0, !dbg !341
  %1 = load ptr, ptr %row, align 8, !dbg !341
  %name = getelementptr inbounds %struct.Row, ptr %1, i32 0, i32 1, !dbg !342
  %arraydecay = getelementptr inbounds [8 x i8], ptr %name, i64 0, i64 0, !dbg !340
  %2 = load i32, ptr %i.addr, align 4, !dbg !343
  call void @_ZL3putPcj(ptr noundef %arraydecay, i32 noundef %2), !dbg !344
  ret void, !dbg !345
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z18not_in_a_structure6Cursorj(ptr %c.coerce, i32 noundef %i) #0 !dbg !346 {
entry:
  %c = alloca %struct.Cursor, align 8
  %i.addr = alloca i32, align 4
  %coerce.dive = getelementptr inbounds %struct.Cursor, ptr %c, i32 0, i32 0
  store ptr %c.coerce, ptr %coerce.dive, align 8
  call void @llvm.dbg.declare(metadata ptr %c, metadata !352, metadata !DIExpression()), !dbg !353
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !354, metadata !DIExpression()), !dbg !355
  %at = getelementptr inbounds %struct.Cursor, ptr %c, i32 0, i32 0, !dbg !356
  %0 = load ptr, ptr %at, align 8, !dbg !356
  %name = getelementptr inbounds %struct.Row, ptr %0, i32 0, i32 1, !dbg !357
  %arraydecay = getelementptr inbounds [8 x i8], ptr %name, i64 0, i64 0, !dbg !358
  %1 = load i32, ptr %i.addr, align 4, !dbg !359
  call void @_ZL3putPcj(ptr noundef %arraydecay, i32 noundef %1), !dbg !360
  ret void, !dbg !361
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z19not_earlier_elementP3Rowij(ptr noundef %r, i32 noundef %n, i32 noundef %i) #0 !dbg !362 {
entry:
  %r.addr = alloca ptr, align 8
  %n.addr = alloca i32, align 4
  %i.addr = alloca i32, align 4
  store ptr %r, ptr %r.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %r.addr, metadata !365, metadata !DIExpression()), !dbg !366
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !367, metadata !DIExpression()), !dbg !368
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !369, metadata !DIExpression()), !dbg !370
  %0 = load ptr, ptr %r.addr, align 8, !dbg !371
  %1 = load i32, ptr %n.addr, align 4, !dbg !372
  %idxprom = sext i32 %1 to i64, !dbg !371
  %arrayidx = getelementptr inbounds %struct.Row, ptr %0, i64 %idxprom, !dbg !371
  %name = getelementptr inbounds %struct.Row, ptr %arrayidx, i32 0, i32 1, !dbg !373
  %arraydecay = getelementptr inbounds [8 x i8], ptr %name, i64 0, i64 0, !dbg !371
  %2 = load i32, ptr %i.addr, align 4, !dbg !374
  call void @_ZL3putPcj(ptr noundef %arraydecay, i32 noundef %2), !dbg !375
  ret void, !dbg !376
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z12not_a_resultj(i32 noundef %i) #0 !dbg !377 {
entry:
  %i.addr = alloca i32, align 4
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !380, metadata !DIExpression()), !dbg !381
  %call = call ptr @fetch(), !dbg !382
  %name = getelementptr inbounds %struct.Row, ptr %call, i32 0, i32 1, !dbg !383
  %arraydecay = getelementptr inbounds [8 x i8], ptr %name, i64 0, i64 0, !dbg !382
  %0 = load i32, ptr %i.addr, align 4, !dbg !384
  call void @_ZL3putPcj(ptr noundef %arraydecay, i32 noundef %0), !dbg !385
  ret void, !dbg !386
}

declare ptr @fetch() #3

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z12not_declaredPvj(ptr noundef %p, i32 noundef %i) #0 !dbg !387 {
entry:
  %p.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !391, metadata !DIExpression()), !dbg !392
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !393, metadata !DIExpression()), !dbg !394
  %0 = load ptr, ptr %p.addr, align 8, !dbg !395
  %name = getelementptr inbounds %struct.Row, ptr %0, i32 0, i32 1, !dbg !396
  %arraydecay = getelementptr inbounds [8 x i8], ptr %name, i64 0, i64 0, !dbg !397
  %1 = load i32, ptr %i.addr, align 4, !dbg !398
  call void @_ZL3putPcj(ptr noundef %arraydecay, i32 noundef %1), !dbg !399
  ret void, !dbg !400
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z9not_againP3RowP4Pairj(ptr noundef %r, ptr noundef %p, i32 noundef %i) #0 !dbg !401 {
entry:
  %r.addr = alloca ptr, align 8
  %p.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  store ptr %r, ptr %r.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %r.addr, metadata !404, metadata !DIExpression()), !dbg !405
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !406, metadata !DIExpression()), !dbg !407
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !408, metadata !DIExpression()), !dbg !409
  %0 = load i32, ptr %i.addr, align 4, !dbg !410
  %cmp = icmp ugt i32 %0, 8, !dbg !412
  br i1 %cmp, label %if.then, label %if.end, !dbg !413

if.then:                                          ; preds = %entry
  %1 = load ptr, ptr %p.addr, align 8, !dbg !414
  %first = getelementptr inbounds %struct.Pair, ptr %1, i32 0, i32 0, !dbg !415
  %2 = load ptr, ptr %p.addr, align 8, !dbg !416
  %3 = load i32, ptr %i.addr, align 4, !dbg !417
  %sub = sub i32 %3, 1, !dbg !418
  call void @_Z9not_againP3RowP4Pairj(ptr noundef %first, ptr noundef %2, i32 noundef %sub), !dbg !419
  br label %if.end, !dbg !419

if.end:                                           ; preds = %if.then, %entry
  %4 = load ptr, ptr %r.addr, align 8, !dbg !420
  %name = getelementptr inbounds %struct.Row, ptr %4, i32 0, i32 1, !dbg !421
  %arraydecay = getelementptr inbounds [8 x i8], ptr %name, i64 0, i64 0, !dbg !420
  %5 = load i32, ptr %i.addr, align 4, !dbg !422
  call void @_ZL3putPcj(ptr noundef %arraydecay, i32 noundef %5), !dbg !423
  ret void, !dbg !424
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z21not_through_a_pointerP3Rowj(ptr noundef %r, i32 noundef %i) #0 !dbg !425 {
entry:
  %r.addr = alloca ptr, align 8
  %i.addr = alloca i32, align 4
  store ptr %r, ptr %r.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %r.addr, metadata !426, metadata !DIExpression()), !dbg !427
  store i32 %i, ptr %i.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %i.addr, metadata !428, metadata !DIExpression()), !dbg !429
  %0 = load i32, ptr %i.addr, align 4, !dbg !430
  %cmp = icmp ugt i32 %0, 8, !dbg !432
  br i1 %cmp, label %if.then, label %if.end, !dbg !433

if.then:                                          ; preds = %entry
  %1 = load i32, ptr %i.addr, align 4, !dbg !434
  %and = and i32 %1, 0, !dbg !435
  %idxprom = zext i32 %and to i64, !dbg !436
  %arrayidx = getelementptr inbounds [1 x ptr], ptr @_ZL5AGAIN, i64 0, i64 %idxprom, !dbg !436
  %2 = load ptr, ptr %arrayidx, align 8, !dbg !436
  %3 = load ptr, ptr %r.addr, align 8, !dbg !437
  %4 = load i32, ptr %i.addr, align 4, !dbg !438
  %sub = sub i32 %4, 1, !dbg !439
  call void %2(ptr noundef %3, i32 noundef %sub), !dbg !436
  br label %if.end, !dbg !436

if.end:                                           ; preds = %if.then, %entry
  %5 = load ptr, ptr %r.addr, align 8, !dbg !440
  %name = getelementptr inbounds %struct.Row, ptr %5, i32 0, i32 1, !dbg !441
  %arraydecay = getelementptr inbounds [8 x i8], ptr %name, i64 0, i64 0, !dbg !440
  %6 = load i32, ptr %i.addr, align 4, !dbg !442
  call void @_ZL3putPcj(ptr noundef %arraydecay, i32 noundef %6), !dbg !443
  ret void, !dbg !444
}

attributes #0 = { mustprogress noinline uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { nocallback nofree nosync nounwind speculatable willreturn memory(none) }
attributes #2 = { mustprogress noinline nounwind uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #3 = { "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }

!llvm.dbg.cu = !{!2}
!llvm.module.flags = !{!24, !25, !26, !27, !28, !29, !30}
!llvm.ident = !{!31}

!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())
!1 = distinct !DIGlobalVariable(name: "AGAIN", linkageName: "_ZL5AGAIN", scope: !2, file: !3, line: 75, type: !16, isLocal: true, isDefinition: true)
!2 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !3, producer: "Ubuntu clang version 18.1.3 (1ubuntu1)", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug, retainedTypes: !4, globals: !15, splitDebugInlining: false, nameTableKind: None)
!3 = !DIFile(filename: "objects.cpp", directory: "/w", checksumkind: CSK_MD5, checksum: "5317fa77fd69b82fe5f459452e24d751")
!4 = !{!5}
!5 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !6, size: 64)
!6 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Row", file: !3, line: 5, size: 96, flags: DIFlagTypePassByValue, elements: !7, identifier: "_ZTS3Row")
!7 = !{!8, !10}
!8 = !DIDerivedType(tag: DW_TAG_member, name: "id", scope: !6, file: !3, line: 5, baseType: !9, size: 32)
!9 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!10 = !DIDerivedType(tag: DW_TAG_member, name: "name", scope: !6, file: !3, line: 5, baseType: !11, size: 64, offset: 32)
!11 = !DICompositeType(tag: DW_TAG_array_type, baseType: !12, size: 64, elements: !13)
!12 = !DIBasicType(name: "char", size: 8, encoding: DW_ATE_signed_char)
!13 = !{!14}
!14 = !DISubrange(count: 8)
!15 = !{!0}
!16 = !DICompositeType(tag: DW_TAG_array_type, baseType: !17, size: 64, elements: !22)
!17 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !18)
!18 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !19, size: 64)
!19 = !DISubroutineType(types: !20)
!20 = !{null, !5, !21}
!21 = !DIBasicType(name: "unsigned int", size: 32, encoding: DW_ATE_unsigned)
!22 = !{!23}
!23 = !DISubrange(count: 1)
!24 = !{i32 7, !"Dwarf Version", i32 5}
!25 = !{i32 2, !"Debug Info Version", i32 3}
!26 = !{i32 1, !"wchar_size", i32 4}
!27 = !{i32 8, !"PIC Level", i32 2}
!28 = !{i32 7, !"PIE Level", i32 2}
!29 = !{i32 7, !"uwtable", i32 2}
!30 = !{i32 7, !"frame-pointer", i32 2}
!31 = !{!"Ubuntu clang version 18.1.3 (1ubuntu1)"}
!32 = distinct !DISubprogram(name: "own_last", linkageName: "_Z8own_lastP3Rowj", scope: !3, file: !3, line: 23, type: !19, scopeLine: 23, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!33 = !{}
!34 = !DILocalVariable(name: "r", arg: 1, scope: !32, file: !3, line: 23, type: !5)
!35 = !DILocation(line: 23, column: 20, scope: !32)
!36 = !DILocalVariable(name: "i", arg: 2, scope: !32, file: !3, line: 23, type: !21)
!37 = !DILocation(line: 23, column: 32, scope: !32)
!38 = !DILocation(line: 23, column: 41, scope: !32)
!39 = !DILocation(line: 23, column: 44, scope: !32)
!40 = !DILocation(line: 23, column: 50, scope: !32)
!41 = !DILocation(line: 23, column: 37, scope: !32)
!42 = !DILocation(line: 23, column: 54, scope: !32)
!43 = distinct !DISubprogram(name: "put", linkageName: "_ZL3putPcj", scope: !3, file: !3, line: 17, type: !44, scopeLine: 17, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !2, retainedNodes: !33)
!44 = !DISubroutineType(types: !45)
!45 = !{null, !46, !21}
!46 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !12, size: 64)
!47 = !DILocalVariable(name: "p", arg: 1, scope: !43, file: !3, line: 17, type: !46)
!48 = !DILocation(line: 17, column: 23, scope: !43)
!49 = !DILocalVariable(name: "i", arg: 2, scope: !43, file: !3, line: 17, type: !21)
!50 = !DILocation(line: 17, column: 35, scope: !43)
!51 = !DILocation(line: 17, column: 40, scope: !43)
!52 = !DILocation(line: 17, column: 42, scope: !43)
!53 = !DILocation(line: 17, column: 45, scope: !43)
!54 = !DILocation(line: 17, column: 50, scope: !43)
!55 = distinct !DISubprogram(name: "own_reference", linkageName: "_Z13own_referenceR3Rowj", scope: !3, file: !3, line: 24, type: !56, scopeLine: 24, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!56 = !DISubroutineType(types: !57)
!57 = !{null, !58, !21}
!58 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !6, size: 64)
!59 = !DILocalVariable(name: "r", arg: 1, scope: !55, file: !3, line: 24, type: !58)
!60 = !DILocation(line: 24, column: 25, scope: !55)
!61 = !DILocalVariable(name: "i", arg: 2, scope: !55, file: !3, line: 24, type: !21)
!62 = !DILocation(line: 24, column: 37, scope: !55)
!63 = !DILocation(line: 24, column: 46, scope: !55)
!64 = !DILocation(line: 24, column: 48, scope: !55)
!65 = !DILocation(line: 24, column: 54, scope: !55)
!66 = !DILocation(line: 24, column: 42, scope: !55)
!67 = !DILocation(line: 24, column: 58, scope: !55)
!68 = distinct !DISubprogram(name: "own_two_calls", linkageName: "_Z13own_two_callsP3Rowj", scope: !3, file: !3, line: 25, type: !19, scopeLine: 25, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!69 = !DILocalVariable(name: "r", arg: 1, scope: !68, file: !3, line: 25, type: !5)
!70 = !DILocation(line: 25, column: 25, scope: !68)
!71 = !DILocalVariable(name: "i", arg: 2, scope: !68, file: !3, line: 25, type: !21)
!72 = !DILocation(line: 25, column: 37, scope: !68)
!73 = !DILocation(line: 25, column: 50, scope: !68)
!74 = !DILocation(line: 25, column: 53, scope: !68)
!75 = !DILocation(line: 25, column: 42, scope: !68)
!76 = !DILocation(line: 25, column: 57, scope: !68)
!77 = distinct !DISubprogram(name: "put_row", linkageName: "_ZL7put_rowP3Rowj", scope: !3, file: !3, line: 19, type: !19, scopeLine: 19, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !2, retainedNodes: !33)
!78 = !DILocalVariable(name: "r", arg: 1, scope: !77, file: !3, line: 19, type: !5)
!79 = !DILocation(line: 19, column: 26, scope: !77)
!80 = !DILocalVariable(name: "i", arg: 2, scope: !77, file: !3, line: 19, type: !21)
!81 = !DILocation(line: 19, column: 38, scope: !77)
!82 = !DILocation(line: 19, column: 47, scope: !77)
!83 = !DILocation(line: 19, column: 50, scope: !77)
!84 = !DILocation(line: 19, column: 56, scope: !77)
!85 = !DILocation(line: 19, column: 43, scope: !77)
!86 = !DILocation(line: 19, column: 60, scope: !77)
!87 = distinct !DISubprogram(name: "own_both_ends", linkageName: "_Z13own_both_endsP4Onlyi", scope: !3, file: !3, line: 26, type: !88, scopeLine: 26, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!88 = !DISubroutineType(types: !89)
!89 = !{null, !90, !9}
!90 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !91, size: 64)
!91 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Only", file: !3, line: 6, size: 64, flags: DIFlagTypePassByValue, elements: !92, identifier: "_ZTS4Only")
!92 = !{!93}
!93 = !DIDerivedType(tag: DW_TAG_member, name: "data", scope: !91, file: !3, line: 6, baseType: !11, size: 64)
!94 = !DILocalVariable(name: "o", arg: 1, scope: !87, file: !3, line: 26, type: !90)
!95 = !DILocation(line: 26, column: 26, scope: !87)
!96 = !DILocalVariable(name: "i", arg: 2, scope: !87, file: !3, line: 26, type: !9)
!97 = !DILocation(line: 26, column: 33, scope: !87)
!98 = !DILocation(line: 26, column: 46, scope: !87)
!99 = !DILocation(line: 26, column: 49, scope: !87)
!100 = !DILocation(line: 26, column: 55, scope: !87)
!101 = !DILocation(line: 26, column: 38, scope: !87)
!102 = !DILocation(line: 26, column: 59, scope: !87)
!103 = distinct !DISubprogram(name: "put_any", linkageName: "_ZL7put_anyPci", scope: !3, file: !3, line: 18, type: !104, scopeLine: 18, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !2, retainedNodes: !33)
!104 = !DISubroutineType(types: !105)
!105 = !{null, !46, !9}
!106 = !DILocalVariable(name: "p", arg: 1, scope: !103, file: !3, line: 18, type: !46)
!107 = !DILocation(line: 18, column: 27, scope: !103)
!108 = !DILocalVariable(name: "i", arg: 2, scope: !103, file: !3, line: 18, type: !9)
!109 = !DILocation(line: 18, column: 34, scope: !103)
!110 = !DILocation(line: 18, column: 39, scope: !103)
!111 = !DILocation(line: 18, column: 41, scope: !103)
!112 = !DILocation(line: 18, column: 44, scope: !103)
!113 = !DILocation(line: 18, column: 49, scope: !103)
!114 = distinct !DISubprogram(name: "own_before_the_first", linkageName: "_Z20own_before_the_firstP6Middle", scope: !3, file: !3, line: 27, type: !115, scopeLine: 27, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!115 = !DISubroutineType(types: !116)
!116 = !{null, !117}
!117 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !118, size: 64)
!118 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Middle", file: !3, line: 7, size: 96, flags: DIFlagTypePassByValue, elements: !119, identifier: "_ZTS6Middle")
!119 = !{!120, !121}
!120 = !DIDerivedType(tag: DW_TAG_member, name: "name", scope: !118, file: !3, line: 7, baseType: !11, size: 64)
!121 = !DIDerivedType(tag: DW_TAG_member, name: "last", scope: !118, file: !3, line: 7, baseType: !9, size: 32, offset: 64)
!122 = !DILocalVariable(name: "m", arg: 1, scope: !114, file: !3, line: 27, type: !117)
!123 = !DILocation(line: 27, column: 35, scope: !114)
!124 = !DILocalVariable(name: "p", scope: !114, file: !3, line: 28, type: !46)
!125 = !DILocation(line: 28, column: 11, scope: !114)
!126 = !DILocation(line: 28, column: 15, scope: !114)
!127 = !DILocation(line: 28, column: 18, scope: !114)
!128 = !DILocation(line: 29, column: 5, scope: !114)
!129 = !DILocation(line: 29, column: 11, scope: !114)
!130 = !DILocation(line: 30, column: 1, scope: !114)
!131 = distinct !DISubprogram(name: "own_largest_of_a_union", linkageName: "_Z22own_largest_of_a_unionP6Eitherj", scope: !3, file: !3, line: 31, type: !132, scopeLine: 31, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!132 = !DISubroutineType(types: !133)
!133 = !{null, !134, !21}
!134 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !135, size: 64)
!135 = distinct !DICompositeType(tag: DW_TAG_union_type, name: "Either", file: !3, line: 12, size: 64, flags: DIFlagTypePassByValue, elements: !136, identifier: "_ZTS6Either")
!136 = !{!137, !141}
!137 = !DIDerivedType(tag: DW_TAG_member, name: "small", scope: !135, file: !3, line: 12, baseType: !138, size: 32)
!138 = !DICompositeType(tag: DW_TAG_array_type, baseType: !12, size: 32, elements: !139)
!139 = !{!140}
!140 = !DISubrange(count: 4)
!141 = !DIDerivedType(tag: DW_TAG_member, name: "wide", scope: !135, file: !3, line: 12, baseType: !11, size: 64)
!142 = !DILocalVariable(name: "u", arg: 1, scope: !131, file: !3, line: 31, type: !134)
!143 = !DILocation(line: 31, column: 37, scope: !131)
!144 = !DILocalVariable(name: "i", arg: 2, scope: !131, file: !3, line: 31, type: !21)
!145 = !DILocation(line: 31, column: 49, scope: !131)
!146 = !DILocation(line: 31, column: 58, scope: !131)
!147 = !DILocation(line: 31, column: 67, scope: !131)
!148 = !DILocation(line: 31, column: 54, scope: !131)
!149 = !DILocation(line: 31, column: 71, scope: !131)
!150 = distinct !DISubprogram(name: "own_later_element", linkageName: "_Z17own_later_elementP3Rowjj", scope: !3, file: !3, line: 32, type: !151, scopeLine: 32, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!151 = !DISubroutineType(types: !152)
!152 = !{null, !5, !21, !21}
!153 = !DILocalVariable(name: "r", arg: 1, scope: !150, file: !3, line: 32, type: !5)
!154 = !DILocation(line: 32, column: 29, scope: !150)
!155 = !DILocalVariable(name: "n", arg: 2, scope: !150, file: !3, line: 32, type: !21)
!156 = !DILocation(line: 32, column: 41, scope: !150)
!157 = !DILocalVariable(name: "i", arg: 3, scope: !150, file: !3, line: 32, type: !21)
!158 = !DILocation(line: 32, column: 53, scope: !150)
!159 = !DILocation(line: 32, column: 62, scope: !150)
!160 = !DILocation(line: 32, column: 64, scope: !150)
!161 = !DILocation(line: 32, column: 67, scope: !150)
!162 = !DILocation(line: 32, column: 73, scope: !150)
!163 = !DILocation(line: 32, column: 58, scope: !150)
!164 = !DILocation(line: 32, column: 77, scope: !150)
!165 = distinct !DISubprogram(name: "own_again", linkageName: "_Z9own_againP3Rowj", scope: !3, file: !3, line: 33, type: !19, scopeLine: 33, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!166 = !DILocalVariable(name: "r", arg: 1, scope: !165, file: !3, line: 33, type: !5)
!167 = !DILocation(line: 33, column: 21, scope: !165)
!168 = !DILocalVariable(name: "i", arg: 2, scope: !165, file: !3, line: 33, type: !21)
!169 = !DILocation(line: 33, column: 33, scope: !165)
!170 = !DILocation(line: 34, column: 9, scope: !171)
!171 = distinct !DILexicalBlock(scope: !165, file: !3, line: 34, column: 9)
!172 = !DILocation(line: 34, column: 11, scope: !171)
!173 = !DILocation(line: 34, column: 9, scope: !165)
!174 = !DILocation(line: 34, column: 26, scope: !171)
!175 = !DILocation(line: 34, column: 29, scope: !171)
!176 = !DILocation(line: 34, column: 31, scope: !171)
!177 = !DILocation(line: 34, column: 16, scope: !171)
!178 = !DILocation(line: 35, column: 9, scope: !165)
!179 = !DILocation(line: 35, column: 12, scope: !165)
!180 = !DILocation(line: 35, column: 18, scope: !165)
!181 = !DILocation(line: 35, column: 5, scope: !165)
!182 = !DILocation(line: 36, column: 1, scope: !165)
!183 = distinct !DISubprogram(name: "own_either", linkageName: "_Z10own_eitherP3RowS0_bj", scope: !3, file: !3, line: 40, type: !184, scopeLine: 40, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!184 = !DISubroutineType(types: !185)
!185 = !{null, !5, !5, !186, !21}
!186 = !DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)
!187 = !DILocalVariable(name: "a", arg: 1, scope: !183, file: !3, line: 40, type: !5)
!188 = !DILocation(line: 40, column: 22, scope: !183)
!189 = !DILocalVariable(name: "b", arg: 2, scope: !183, file: !3, line: 40, type: !5)
!190 = !DILocation(line: 40, column: 30, scope: !183)
!191 = !DILocalVariable(name: "first", arg: 3, scope: !183, file: !3, line: 40, type: !186)
!192 = !DILocation(line: 40, column: 38, scope: !183)
!193 = !DILocalVariable(name: "i", arg: 4, scope: !183, file: !3, line: 40, type: !21)
!194 = !DILocation(line: 40, column: 54, scope: !183)
!195 = !DILocation(line: 40, column: 63, scope: !183)
!196 = !DILocation(line: 40, column: 71, scope: !183)
!197 = !DILocation(line: 40, column: 74, scope: !183)
!198 = !DILocation(line: 40, column: 81, scope: !183)
!199 = !DILocation(line: 40, column: 84, scope: !183)
!200 = !DILocation(line: 40, column: 90, scope: !183)
!201 = !DILocation(line: 40, column: 59, scope: !183)
!202 = !DILocation(line: 40, column: 94, scope: !183)
!203 = distinct !DISubprogram(name: "own_second", linkageName: "_Z10own_secondP6MiddleP3Rowj", scope: !3, file: !3, line: 41, type: !204, scopeLine: 41, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!204 = !DISubroutineType(types: !205)
!205 = !{null, !117, !5, !21}
!206 = !DILocalVariable(name: "m", arg: 1, scope: !203, file: !3, line: 41, type: !117)
!207 = !DILocation(line: 41, column: 25, scope: !203)
!208 = !DILocalVariable(name: "r", arg: 2, scope: !203, file: !3, line: 41, type: !5)
!209 = !DILocation(line: 41, column: 33, scope: !203)
!210 = !DILocalVariable(name: "i", arg: 3, scope: !203, file: !3, line: 41, type: !21)
!211 = !DILocation(line: 41, column: 45, scope: !203)
!212 = !DILocation(line: 42, column: 5, scope: !203)
!213 = !DILocation(line: 42, column: 8, scope: !203)
!214 = !DILocation(line: 42, column: 13, scope: !203)
!215 = !DILocation(line: 43, column: 9, scope: !203)
!216 = !DILocation(line: 43, column: 12, scope: !203)
!217 = !DILocation(line: 43, column: 18, scope: !203)
!218 = !DILocation(line: 43, column: 5, scope: !203)
!219 = !DILocation(line: 44, column: 1, scope: !203)
!220 = distinct !DISubprogram(name: "part_one_of_two", linkageName: "_Z15part_one_of_twoP6MiddleP3Rowj", scope: !3, file: !3, line: 45, type: !204, scopeLine: 45, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!221 = !DILocalVariable(name: "m", arg: 1, scope: !220, file: !3, line: 45, type: !117)
!222 = !DILocation(line: 45, column: 30, scope: !220)
!223 = !DILocalVariable(name: "r", arg: 2, scope: !220, file: !3, line: 45, type: !5)
!224 = !DILocation(line: 45, column: 38, scope: !220)
!225 = !DILocalVariable(name: "i", arg: 3, scope: !220, file: !3, line: 45, type: !21)
!226 = !DILocation(line: 45, column: 50, scope: !220)
!227 = !DILocation(line: 46, column: 9, scope: !220)
!228 = !DILocation(line: 46, column: 12, scope: !220)
!229 = !DILocation(line: 46, column: 18, scope: !220)
!230 = !DILocation(line: 46, column: 5, scope: !220)
!231 = !DILocalVariable(name: "p", scope: !220, file: !3, line: 47, type: !46)
!232 = !DILocation(line: 47, column: 11, scope: !220)
!233 = !DILocation(line: 47, column: 15, scope: !220)
!234 = !DILocation(line: 47, column: 18, scope: !220)
!235 = !DILocation(line: 48, column: 5, scope: !220)
!236 = !DILocation(line: 48, column: 7, scope: !220)
!237 = !DILocation(line: 48, column: 10, scope: !220)
!238 = !DILocation(line: 49, column: 1, scope: !220)
!239 = distinct !DISubprogram(name: "not_the_last", linkageName: "_Z12not_the_lastP6Middlej", scope: !3, file: !3, line: 53, type: !240, scopeLine: 53, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!240 = !DISubroutineType(types: !241)
!241 = !{null, !117, !21}
!242 = !DILocalVariable(name: "m", arg: 1, scope: !239, file: !3, line: 53, type: !117)
!243 = !DILocation(line: 53, column: 27, scope: !239)
!244 = !DILocalVariable(name: "i", arg: 2, scope: !239, file: !3, line: 53, type: !21)
!245 = !DILocation(line: 53, column: 39, scope: !239)
!246 = !DILocation(line: 53, column: 48, scope: !239)
!247 = !DILocation(line: 53, column: 51, scope: !239)
!248 = !DILocation(line: 53, column: 57, scope: !239)
!249 = !DILocation(line: 53, column: 44, scope: !239)
!250 = !DILocation(line: 53, column: 61, scope: !239)
!251 = distinct !DISubprogram(name: "not_before_padding", linkageName: "_Z18not_before_paddingP6Paddedj", scope: !3, file: !3, line: 54, type: !252, scopeLine: 54, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!252 = !DISubroutineType(types: !253)
!253 = !{null, !254, !21}
!254 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !255, size: 64)
!255 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Padded", file: !3, line: 8, size: 128, flags: DIFlagTypePassByValue, elements: !256, identifier: "_ZTS6Padded")
!256 = !{!257, !259}
!257 = !DIDerivedType(tag: DW_TAG_member, name: "id", scope: !255, file: !3, line: 8, baseType: !258, size: 64)
!258 = !DIBasicType(name: "long", size: 64, encoding: DW_ATE_signed)
!259 = !DIDerivedType(tag: DW_TAG_member, name: "name", scope: !255, file: !3, line: 8, baseType: !260, size: 40, offset: 64)
!260 = !DICompositeType(tag: DW_TAG_array_type, baseType: !12, size: 40, elements: !261)
!261 = !{!262}
!262 = !DISubrange(count: 5)
!263 = !DILocalVariable(name: "p", arg: 1, scope: !251, file: !3, line: 54, type: !254)
!264 = !DILocation(line: 54, column: 33, scope: !251)
!265 = !DILocalVariable(name: "i", arg: 2, scope: !251, file: !3, line: 54, type: !21)
!266 = !DILocation(line: 54, column: 45, scope: !251)
!267 = !DILocation(line: 54, column: 54, scope: !251)
!268 = !DILocation(line: 54, column: 57, scope: !251)
!269 = !DILocation(line: 54, column: 63, scope: !251)
!270 = !DILocation(line: 54, column: 50, scope: !251)
!271 = !DILocation(line: 54, column: 67, scope: !251)
!272 = distinct !DISubprogram(name: "not_in_front", linkageName: "_Z12not_in_frontP3Rowi", scope: !3, file: !3, line: 55, type: !273, scopeLine: 55, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!273 = !DISubroutineType(types: !274)
!274 = !{null, !5, !9}
!275 = !DILocalVariable(name: "r", arg: 1, scope: !272, file: !3, line: 55, type: !5)
!276 = !DILocation(line: 55, column: 24, scope: !272)
!277 = !DILocalVariable(name: "i", arg: 2, scope: !272, file: !3, line: 55, type: !9)
!278 = !DILocation(line: 55, column: 31, scope: !272)
!279 = !DILocation(line: 55, column: 44, scope: !272)
!280 = !DILocation(line: 55, column: 47, scope: !272)
!281 = !DILocation(line: 55, column: 53, scope: !272)
!282 = !DILocation(line: 55, column: 36, scope: !272)
!283 = !DILocation(line: 55, column: 57, scope: !272)
!284 = distinct !DISubprogram(name: "not_smaller_of_a_union", linkageName: "_Z22not_smaller_of_a_unionP6Eitherj", scope: !3, file: !3, line: 56, type: !132, scopeLine: 56, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!285 = !DILocalVariable(name: "u", arg: 1, scope: !284, file: !3, line: 56, type: !134)
!286 = !DILocation(line: 56, column: 37, scope: !284)
!287 = !DILocalVariable(name: "i", arg: 2, scope: !284, file: !3, line: 56, type: !21)
!288 = !DILocation(line: 56, column: 49, scope: !284)
!289 = !DILocation(line: 56, column: 58, scope: !284)
!290 = !DILocation(line: 56, column: 68, scope: !284)
!291 = !DILocation(line: 56, column: 54, scope: !284)
!292 = !DILocation(line: 56, column: 72, scope: !284)
!293 = distinct !DISubprogram(name: "not_a_member", linkageName: "_Z12not_a_memberP4Pairj", scope: !3, file: !3, line: 60, type: !294, scopeLine: 60, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!294 = !DISubroutineType(types: !295)
!295 = !{null, !296, !21}
!296 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !297, size: 64)
!297 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Pair", file: !3, line: 9, size: 128, flags: DIFlagTypePassByValue, elements: !298, identifier: "_ZTS4Pair")
!298 = !{!299, !300}
!299 = !DIDerivedType(tag: DW_TAG_member, name: "first", scope: !297, file: !3, line: 9, baseType: !6, size: 96)
!300 = !DIDerivedType(tag: DW_TAG_member, name: "more", scope: !297, file: !3, line: 9, baseType: !9, size: 32, offset: 96)
!301 = !DILocalVariable(name: "p", arg: 1, scope: !293, file: !3, line: 60, type: !296)
!302 = !DILocation(line: 60, column: 25, scope: !293)
!303 = !DILocalVariable(name: "i", arg: 2, scope: !293, file: !3, line: 60, type: !21)
!304 = !DILocation(line: 60, column: 37, scope: !293)
!305 = !DILocation(line: 60, column: 51, scope: !293)
!306 = !DILocation(line: 60, column: 54, scope: !293)
!307 = !DILocation(line: 60, column: 61, scope: !293)
!308 = !DILocation(line: 60, column: 42, scope: !293)
!309 = !DILocation(line: 60, column: 65, scope: !293)
!310 = distinct !DISubprogram(name: "not_a_base", linkageName: "_Z10not_a_baseP4Widej", scope: !3, file: !3, line: 61, type: !311, scopeLine: 61, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!311 = !DISubroutineType(types: !312)
!312 = !{null, !313, !21}
!313 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !314, size: 64)
!314 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Wide", file: !3, line: 10, size: 128, flags: DIFlagTypePassByValue, elements: !315, identifier: "_ZTS4Wide")
!315 = !{!316, !317}
!316 = !DIDerivedType(tag: DW_TAG_inheritance, scope: !314, baseType: !6, extraData: i32 0)
!317 = !DIDerivedType(tag: DW_TAG_member, name: "more", scope: !314, file: !3, line: 10, baseType: !9, size: 32, offset: 96)
!318 = !DILocalVariable(name: "w", arg: 1, scope: !310, file: !3, line: 61, type: !313)
!319 = !DILocation(line: 61, column: 23, scope: !310)
!320 = !DILocalVariable(name: "i", arg: 2, scope: !310, file: !3, line: 61, type: !21)
!321 = !DILocation(line: 61, column: 35, scope: !310)
!322 = !DILocation(line: 62, column: 5, scope: !310)
!323 = !DILocation(line: 62, column: 8, scope: !310)
!324 = !DILocation(line: 62, column: 13, scope: !310)
!325 = !DILocation(line: 63, column: 13, scope: !310)
!326 = !DILocation(line: 63, column: 16, scope: !310)
!327 = !DILocation(line: 63, column: 5, scope: !310)
!328 = !DILocation(line: 64, column: 1, scope: !310)
!329 = distinct !DISubprogram(name: "not_from_memory", linkageName: "_Z15not_from_memoryP5Ownerj", scope: !3, file: !3, line: 65, type: !330, scopeLine: 65, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!330 = !DISubroutineType(types: !331)
!331 = !{null, !332, !21}
!332 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !333, size: 64)
!333 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Owner", file: !3, line: 11, size: 64, flags: DIFlagTypePassByValue, elements: !334, identifier: "_ZTS5Owner")
!334 = !{!335}
!335 = !DIDerivedType(tag: DW_TAG_member, name: "row", scope: !333, file: !3, line: 11, baseType: !5, size: 64)
!336 = !DILocalVariable(name: "o", arg: 1, scope: !329, file: !3, line: 65, type: !332)
!337 = !DILocation(line: 65, column: 29, scope: !329)
!338 = !DILocalVariable(name: "i", arg: 2, scope: !329, file: !3, line: 65, type: !21)
!339 = !DILocation(line: 65, column: 41, scope: !329)
!340 = !DILocation(line: 65, column: 50, scope: !329)
!341 = !DILocation(line: 65, column: 53, scope: !329)
!342 = !DILocation(line: 65, column: 58, scope: !329)
!343 = !DILocation(line: 65, column: 64, scope: !329)
!344 = !DILocation(line: 65, column: 46, scope: !329)
!345 = !DILocation(line: 65, column: 68, scope: !329)
!346 = distinct !DISubprogram(name: "not_in_a_structure", linkageName: "_Z18not_in_a_structure6Cursorj", scope: !3, file: !3, line: 66, type: !347, scopeLine: 66, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!347 = !DISubroutineType(types: !348)
!348 = !{null, !349, !21}
!349 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Cursor", file: !3, line: 13, size: 64, flags: DIFlagTypePassByValue, elements: !350, identifier: "_ZTS6Cursor")
!350 = !{!351}
!351 = !DIDerivedType(tag: DW_TAG_member, name: "at", scope: !349, file: !3, line: 13, baseType: !5, size: 64)
!352 = !DILocalVariable(name: "c", arg: 1, scope: !346, file: !3, line: 66, type: !349)
!353 = !DILocation(line: 66, column: 32, scope: !346)
!354 = !DILocalVariable(name: "i", arg: 2, scope: !346, file: !3, line: 66, type: !21)
!355 = !DILocation(line: 66, column: 44, scope: !346)
!356 = !DILocation(line: 66, column: 55, scope: !346)
!357 = !DILocation(line: 66, column: 59, scope: !346)
!358 = !DILocation(line: 66, column: 53, scope: !346)
!359 = !DILocation(line: 66, column: 65, scope: !346)
!360 = !DILocation(line: 66, column: 49, scope: !346)
!361 = !DILocation(line: 66, column: 69, scope: !346)
!362 = distinct !DISubprogram(name: "not_earlier_element", linkageName: "_Z19not_earlier_elementP3Rowij", scope: !3, file: !3, line: 67, type: !363, scopeLine: 67, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!363 = !DISubroutineType(types: !364)
!364 = !{null, !5, !9, !21}
!365 = !DILocalVariable(name: "r", arg: 1, scope: !362, file: !3, line: 67, type: !5)
!366 = !DILocation(line: 67, column: 31, scope: !362)
!367 = !DILocalVariable(name: "n", arg: 2, scope: !362, file: !3, line: 67, type: !9)
!368 = !DILocation(line: 67, column: 38, scope: !362)
!369 = !DILocalVariable(name: "i", arg: 3, scope: !362, file: !3, line: 67, type: !21)
!370 = !DILocation(line: 67, column: 50, scope: !362)
!371 = !DILocation(line: 67, column: 59, scope: !362)
!372 = !DILocation(line: 67, column: 61, scope: !362)
!373 = !DILocation(line: 67, column: 64, scope: !362)
!374 = !DILocation(line: 67, column: 70, scope: !362)
!375 = !DILocation(line: 67, column: 55, scope: !362)
!376 = !DILocation(line: 67, column: 74, scope: !362)
!377 = distinct !DISubprogram(name: "not_a_result", linkageName: "_Z12not_a_resultj", scope: !3, file: !3, line: 68, type: !378, scopeLine: 68, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!378 = !DISubroutineType(types: !379)
!379 = !{null, !21}
!380 = !DILocalVariable(name: "i", arg: 1, scope: !377, file: !3, line: 68, type: !21)
!381 = !DILocation(line: 68, column: 28, scope: !377)
!382 = !DILocation(line: 68, column: 37, scope: !377)
!383 = !DILocation(line: 68, column: 46, scope: !377)
!384 = !DILocation(line: 68, column: 52, scope: !377)
!385 = !DILocation(line: 68, column: 33, scope: !377)
!386 = !DILocation(line: 68, column: 56, scope: !377)
!387 = distinct !DISubprogram(name: "not_declared", linkageName: "_Z12not_declaredPvj", scope: !3, file: !3, line: 69, type: !388, scopeLine: 69, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!388 = !DISubroutineType(types: !389)
!389 = !{null, !390, !21}
!390 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)
!391 = !DILocalVariable(name: "p", arg: 1, scope: !387, file: !3, line: 69, type: !390)
!392 = !DILocation(line: 69, column: 25, scope: !387)
!393 = !DILocalVariable(name: "i", arg: 2, scope: !387, file: !3, line: 69, type: !21)
!394 = !DILocation(line: 69, column: 37, scope: !387)
!395 = !DILocation(line: 69, column: 65, scope: !387)
!396 = !DILocation(line: 69, column: 69, scope: !387)
!397 = !DILocation(line: 69, column: 46, scope: !387)
!398 = !DILocation(line: 69, column: 75, scope: !387)
!399 = !DILocation(line: 69, column: 42, scope: !387)
!400 = !DILocation(line: 69, column: 79, scope: !387)
!401 = distinct !DISubprogram(name: "not_again", linkageName: "_Z9not_againP3RowP4Pairj", scope: !3, file: !3, line: 70, type: !402, scopeLine: 70, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!402 = !DISubroutineType(types: !403)
!403 = !{null, !5, !296, !21}
!404 = !DILocalVariable(name: "r", arg: 1, scope: !401, file: !3, line: 70, type: !5)
!405 = !DILocation(line: 70, column: 21, scope: !401)
!406 = !DILocalVariable(name: "p", arg: 2, scope: !401, file: !3, line: 70, type: !296)
!407 = !DILocation(line: 70, column: 30, scope: !401)
!408 = !DILocalVariable(name: "i", arg: 3, scope: !401, file: !3, line: 70, type: !21)
!409 = !DILocation(line: 70, column: 42, scope: !401)
!410 = !DILocation(line: 71, column: 9, scope: !411)
!411 = distinct !DILexicalBlock(scope: !401, file: !3, line: 71, column: 9)
!412 = !DILocation(line: 71, column: 11, scope: !411)
!413 = !DILocation(line: 71, column: 9, scope: !401)
!414 = !DILocation(line: 71, column: 27, scope: !411)
!415 = !DILocation(line: 71, column: 30, scope: !411)
!416 = !DILocation(line: 71, column: 37, scope: !411)
!417 = !DILocation(line: 71, column: 40, scope: !411)
!418 = !DILocation(line: 71, column: 42, scope: !411)
!419 = !DILocation(line: 71, column: 16, scope: !411)
!420 = !DILocation(line: 72, column: 9, scope: !401)
!421 = !DILocation(line: 72, column: 12, scope: !401)
!422 = !DILocation(line: 72, column: 18, scope: !401)
!423 = !DILocation(line: 72, column: 5, scope: !401)
!424 = !DILocation(line: 73, column: 1, scope: !401)
!425 = distinct !DISubprogram(name: "not_through_a_pointer", linkageName: "_Z21not_through_a_pointerP3Rowj", scope: !3, file: !3, line: 76, type: !19, scopeLine: 76, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !33)
!426 = !DILocalVariable(name: "r", arg: 1, scope: !425, file: !3, line: 76, type: !5)
!427 = !DILocation(line: 76, column: 33, scope: !425)
!428 = !DILocalVariable(name: "i", arg: 2, scope: !425, file: !3, line: 76, type: !21)
!429 = !DILocation(line: 76, column: 45, scope: !425)
!430 = !DILocation(line: 77, column: 9, scope: !431)
!431 = distinct !DILexicalBlock(scope: !425, file: !3, line: 77, column: 9)
!432 = !DILocation(line: 77, column: 11, scope: !431)
!433 = !DILocation(line: 77, column: 9, scope: !425)
!434 = !DILocation(line: 77, column: 22, scope: !431)
!435 = !DILocation(line: 77, column: 24, scope: !431)
!436 = !DILocation(line: 77, column: 16, scope: !431)
!437 = !DILocation(line: 77, column: 29, scope: !431)
!438 = !DILocation(line: 77, column: 32, scope: !431)
!439 = !DILocation(line: 77, column: 34, scope: !431)
!440 = !DILocation(line: 78, column: 9, scope: !425)
!441 = !DILocation(line: 78, column: 12, scope: !425)
!442 = !DILocation(line: 78, column: 18, scope: !425)
!443 = !DILocation(line: 78, column: 5, scope: !425)
!444 = !DILocation(line: 79, column: 1, scope: !425)
