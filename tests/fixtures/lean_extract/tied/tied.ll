; ModuleID = 'tied.cpp'
source_filename = "tied.cpp"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

%struct.Log = type { ptr, i64, [16 x i8], i64 }
%struct.Row = type { [16 x i8] }

@kept = dso_local global ptr null, align 8, !dbg !0

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z2atPcS_m(ptr noundef %log, ptr noundef %0, i64 noundef %n) #0 !dbg !112 {
entry:
  %log.addr = alloca ptr, align 8
  %.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %log, ptr %log.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %log.addr, metadata !116, metadata !DIExpression()), !dbg !117
  store ptr %0, ptr %.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %.addr, metadata !118, metadata !DIExpression()), !dbg !119
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !120, metadata !DIExpression()), !dbg !121
  %1 = load ptr, ptr %log.addr, align 8, !dbg !122
  %2 = load i64, ptr %n.addr, align 8, !dbg !123
  %arrayidx = getelementptr inbounds i8, ptr %1, i64 %2, !dbg !122
  store i8 0, ptr %arrayidx, align 1, !dbg !124
  ret void, !dbg !125
}

; Function Attrs: nocallback nofree nosync nounwind speculatable willreturn memory(none)
declare void @llvm.dbg.declare(metadata, metadata, metadata) #1

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z8at_otherPcS_m(ptr noundef %0, ptr noundef %other, i64 noundef %n) #0 !dbg !126 {
entry:
  %.addr = alloca ptr, align 8
  %other.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %0, ptr %.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %.addr, metadata !127, metadata !DIExpression()), !dbg !128
  store ptr %other, ptr %other.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %other.addr, metadata !129, metadata !DIExpression()), !dbg !130
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !131, metadata !DIExpression()), !dbg !132
  %1 = load ptr, ptr %other.addr, align 8, !dbg !133
  %2 = load i64, ptr %n.addr, align 8, !dbg !134
  %arrayidx = getelementptr inbounds i8, ptr %1, i64 %2, !dbg !133
  store i8 0, ptr %arrayidx, align 1, !dbg !135
  ret void, !dbg !136
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z6at_ownP3LogPcm(ptr noundef %log, ptr noundef %0, i64 noundef %n) #0 !dbg !137 {
entry:
  %log.addr = alloca ptr, align 8
  %.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %log, ptr %log.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %log.addr, metadata !150, metadata !DIExpression()), !dbg !151
  store ptr %0, ptr %.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %.addr, metadata !152, metadata !DIExpression()), !dbg !153
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !154, metadata !DIExpression()), !dbg !155
  %1 = load ptr, ptr %log.addr, align 8, !dbg !156
  %own = getelementptr inbounds %struct.Log, ptr %1, i32 0, i32 2, !dbg !157
  %2 = load i64, ptr %n.addr, align 8, !dbg !158
  %arrayidx = getelementptr inbounds [16 x i8], ptr %own, i64 0, i64 %2, !dbg !156
  store i8 0, ptr %arrayidx, align 1, !dbg !159
  ret void, !dbg !160
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z9looked_atP3LogPcm(ptr noundef %log, ptr noundef %0, i64 noundef %n) #0 !dbg !161 {
entry:
  %log.addr = alloca ptr, align 8
  %.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  %raw = alloca ptr, align 8
  store ptr %log, ptr %log.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %log.addr, metadata !162, metadata !DIExpression()), !dbg !163
  store ptr %0, ptr %.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %.addr, metadata !164, metadata !DIExpression()), !dbg !165
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !166, metadata !DIExpression()), !dbg !167
  call void @llvm.dbg.declare(metadata ptr %raw, metadata !168, metadata !DIExpression()), !dbg !169
  %1 = load ptr, ptr %log.addr, align 8, !dbg !170
  store ptr %1, ptr %raw, align 8, !dbg !169
  %2 = load ptr, ptr %log.addr, align 8, !dbg !171
  %text = getelementptr inbounds %struct.Log, ptr %2, i32 0, i32 0, !dbg !173
  %3 = load ptr, ptr %text, align 8, !dbg !173
  %4 = load ptr, ptr %log.addr, align 8, !dbg !174
  %own = getelementptr inbounds %struct.Log, ptr %4, i32 0, i32 2, !dbg !175
  %arraydecay = getelementptr inbounds [16 x i8], ptr %own, i64 0, i64 0, !dbg !174
  %cmp = icmp eq ptr %3, %arraydecay, !dbg !176
  br i1 %cmp, label %if.then, label %if.end, !dbg !177

if.then:                                          ; preds = %entry
  %5 = load ptr, ptr %log.addr, align 8, !dbg !178
  %text1 = getelementptr inbounds %struct.Log, ptr %5, i32 0, i32 0, !dbg !179
  store ptr null, ptr %text1, align 8, !dbg !180
  br label %if.end, !dbg !178

if.end:                                           ; preds = %if.then, %entry
  %6 = load ptr, ptr %raw, align 8, !dbg !181
  %7 = load i64, ptr %n.addr, align 8, !dbg !182
  %arrayidx = getelementptr inbounds i8, ptr %6, i64 %7, !dbg !181
  store i8 0, ptr %arrayidx, align 1, !dbg !183
  ret void, !dbg !184
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z6in_rowP3RowPS0_m(ptr noundef %rows, ptr noundef %0, i64 noundef %n) #0 !dbg !185 {
entry:
  %rows.addr = alloca ptr, align 8
  %.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %rows, ptr %rows.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %rows.addr, metadata !193, metadata !DIExpression()), !dbg !194
  store ptr %0, ptr %.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %.addr, metadata !195, metadata !DIExpression()), !dbg !196
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !197, metadata !DIExpression()), !dbg !198
  %1 = load ptr, ptr %rows.addr, align 8, !dbg !199
  %arrayidx = getelementptr inbounds %struct.Row, ptr %1, i64 1, !dbg !199
  %name = getelementptr inbounds %struct.Row, ptr %arrayidx, i32 0, i32 0, !dbg !200
  %2 = load i64, ptr %n.addr, align 8, !dbg !201
  %arrayidx1 = getelementptr inbounds [16 x i8], ptr %name, i64 0, i64 %2, !dbg !199
  store i8 0, ptr %arrayidx1, align 1, !dbg !202
  ret void, !dbg !203
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z7at_textP3LogPcm(ptr noundef %log, ptr noundef %0, i64 noundef %n) #0 !dbg !204 {
entry:
  %log.addr = alloca ptr, align 8
  %.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %log, ptr %log.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %log.addr, metadata !205, metadata !DIExpression()), !dbg !206
  store ptr %0, ptr %.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %.addr, metadata !207, metadata !DIExpression()), !dbg !208
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !209, metadata !DIExpression()), !dbg !210
  %1 = load ptr, ptr %log.addr, align 8, !dbg !211
  %text = getelementptr inbounds %struct.Log, ptr %1, i32 0, i32 0, !dbg !212
  %2 = load ptr, ptr %text, align 8, !dbg !212
  %3 = load i64, ptr %n.addr, align 8, !dbg !213
  %arrayidx = getelementptr inbounds i8, ptr %2, i64 %3, !dbg !211
  store i8 0, ptr %arrayidx, align 1, !dbg !214
  ret void, !dbg !215
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z6at_rowPcPS_m(ptr noundef %0, ptr noundef %names, i64 noundef %n) #0 !dbg !216 {
entry:
  %.addr = alloca ptr, align 8
  %names.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %0, ptr %.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %.addr, metadata !220, metadata !DIExpression()), !dbg !221
  store ptr %names, ptr %names.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %names.addr, metadata !222, metadata !DIExpression()), !dbg !223
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !224, metadata !DIExpression()), !dbg !225
  %1 = load ptr, ptr %names.addr, align 8, !dbg !226
  %arrayidx = getelementptr inbounds ptr, ptr %1, i64 1, !dbg !226
  %2 = load ptr, ptr %arrayidx, align 8, !dbg !226
  %3 = load i64, ptr %n.addr, align 8, !dbg !227
  %arrayidx1 = getelementptr inbounds i8, ptr %2, i64 %3, !dbg !226
  store i8 0, ptr %arrayidx1, align 1, !dbg !228
  ret void, !dbg !229
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z14at_unknown_rowPcPS_m(ptr noundef %0, ptr noundef %names, i64 noundef %n) #0 !dbg !230 {
entry:
  %.addr = alloca ptr, align 8
  %names.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %0, ptr %.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %.addr, metadata !231, metadata !DIExpression()), !dbg !232
  store ptr %names, ptr %names.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %names.addr, metadata !233, metadata !DIExpression()), !dbg !234
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !235, metadata !DIExpression()), !dbg !236
  %1 = load ptr, ptr %names.addr, align 8, !dbg !237
  %2 = load i64, ptr %n.addr, align 8, !dbg !238
  %arrayidx = getelementptr inbounds ptr, ptr %1, i64 %2, !dbg !237
  %3 = load ptr, ptr %arrayidx, align 8, !dbg !237
  %arrayidx1 = getelementptr inbounds i8, ptr %3, i64 16, !dbg !237
  store i8 0, ptr %arrayidx1, align 1, !dbg !239
  ret void, !dbg !240
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z13at_one_of_twoP3LogPcm(ptr noundef %log, ptr noundef %other, i64 noundef %n) #0 !dbg !241 {
entry:
  %log.addr = alloca ptr, align 8
  %other.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %log, ptr %log.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %log.addr, metadata !242, metadata !DIExpression()), !dbg !243
  store ptr %other, ptr %other.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %other.addr, metadata !244, metadata !DIExpression()), !dbg !245
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !246, metadata !DIExpression()), !dbg !247
  %0 = load i64, ptr %n.addr, align 8, !dbg !248
  %cmp = icmp ugt i64 %0, 9, !dbg !249
  br i1 %cmp, label %cond.true, label %cond.false, !dbg !248

cond.true:                                        ; preds = %entry
  %1 = load ptr, ptr %log.addr, align 8, !dbg !250
  %text = getelementptr inbounds %struct.Log, ptr %1, i32 0, i32 0, !dbg !251
  %2 = load ptr, ptr %text, align 8, !dbg !251
  br label %cond.end, !dbg !248

cond.false:                                       ; preds = %entry
  %3 = load ptr, ptr %other.addr, align 8, !dbg !252
  br label %cond.end, !dbg !248

cond.end:                                         ; preds = %cond.false, %cond.true
  %cond = phi ptr [ %2, %cond.true ], [ %3, %cond.false ], !dbg !248
  %4 = load i64, ptr %n.addr, align 8, !dbg !253
  %arrayidx = getelementptr inbounds i8, ptr %cond, i64 %4, !dbg !254
  store i8 0, ptr %arrayidx, align 1, !dbg !255
  ret void, !dbg !256
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z11copied_fromP3LogPcm(ptr noundef %log, ptr noundef %other, i64 noundef %n) #0 !dbg !257 {
entry:
  %log.addr = alloca ptr, align 8
  %other.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %log, ptr %log.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %log.addr, metadata !258, metadata !DIExpression()), !dbg !259
  store ptr %other, ptr %other.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %other.addr, metadata !260, metadata !DIExpression()), !dbg !261
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !262, metadata !DIExpression()), !dbg !263
  %0 = load ptr, ptr %other.addr, align 8, !dbg !264
  %1 = load ptr, ptr %log.addr, align 8, !dbg !265
  %text = getelementptr inbounds %struct.Log, ptr %1, i32 0, i32 0, !dbg !266
  %2 = load ptr, ptr %text, align 8, !dbg !266
  %3 = load i64, ptr %n.addr, align 8, !dbg !267
  call void @llvm.memcpy.p0.p0.i64(ptr align 1 %0, ptr align 1 %2, i64 %3, i1 false), !dbg !268
  ret void, !dbg !269
}

; Function Attrs: nocallback nofree nounwind willreturn memory(argmem: readwrite)
declare void @llvm.memcpy.p0.p0.i64(ptr noalias nocapture writeonly, ptr noalias nocapture readonly, i64, i1 immarg) #2

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z6filledP3LogPcm(ptr noundef %log, ptr noundef %0, i64 noundef %n) #0 !dbg !270 {
entry:
  %log.addr = alloca ptr, align 8
  %.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %log, ptr %log.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %log.addr, metadata !271, metadata !DIExpression()), !dbg !272
  store ptr %0, ptr %.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %.addr, metadata !273, metadata !DIExpression()), !dbg !274
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !275, metadata !DIExpression()), !dbg !276
  %1 = load ptr, ptr %log.addr, align 8, !dbg !277
  %text = getelementptr inbounds %struct.Log, ptr %1, i32 0, i32 0, !dbg !278
  %2 = load ptr, ptr %text, align 8, !dbg !278
  %3 = load i64, ptr %n.addr, align 8, !dbg !279
  call void @llvm.memset.p0.i64(ptr align 1 %2, i8 0, i64 %3, i1 false), !dbg !280
  ret void, !dbg !281
}

; Function Attrs: nocallback nofree nounwind willreturn memory(argmem: write)
declare void @llvm.memset.p0.i64(ptr nocapture writeonly, i8, i64, i1 immarg) #3

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z13read_as_bytesP3LogPcm(ptr noundef %log, ptr noundef %0, i64 noundef %n) #0 !dbg !282 {
entry:
  %log.addr = alloca ptr, align 8
  %.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  %text = alloca ptr, align 8
  store ptr %log, ptr %log.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %log.addr, metadata !283, metadata !DIExpression()), !dbg !284
  store ptr %0, ptr %.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %.addr, metadata !285, metadata !DIExpression()), !dbg !286
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !287, metadata !DIExpression()), !dbg !288
  call void @llvm.dbg.declare(metadata ptr %text, metadata !289, metadata !DIExpression()), !dbg !290
  %1 = load ptr, ptr %log.addr, align 8, !dbg !291
  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %text, ptr align 8 %1, i64 8, i1 false), !dbg !292
  %2 = load ptr, ptr %text, align 8, !dbg !293
  %3 = load i64, ptr %n.addr, align 8, !dbg !294
  %arrayidx = getelementptr inbounds i8, ptr %2, i64 %3, !dbg !293
  store i8 0, ptr %arrayidx, align 1, !dbg !295
  ret void, !dbg !296
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local noundef ptr @_Z4textP3Log(ptr noundef %log) #0 !dbg !297 {
entry:
  %log.addr = alloca ptr, align 8
  store ptr %log, ptr %log.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %log.addr, metadata !300, metadata !DIExpression()), !dbg !301
  %0 = load ptr, ptr %log.addr, align 8, !dbg !302
  %text = getelementptr inbounds %struct.Log, ptr %0, i32 0, i32 0, !dbg !303
  %1 = load ptr, ptr %text, align 8, !dbg !303
  ret ptr %1, !dbg !304
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z8returnedP3LogPcm(ptr noundef %log, ptr noundef %0, i64 noundef %n) #0 !dbg !305 {
entry:
  %log.addr = alloca ptr, align 8
  %.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %log, ptr %log.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %log.addr, metadata !306, metadata !DIExpression()), !dbg !307
  store ptr %0, ptr %.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %.addr, metadata !308, metadata !DIExpression()), !dbg !309
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !310, metadata !DIExpression()), !dbg !311
  %1 = load ptr, ptr %log.addr, align 8, !dbg !312
  %call = call noundef ptr @_Z4textP3Log(ptr noundef %1), !dbg !313
  %2 = load i64, ptr %n.addr, align 8, !dbg !314
  %arrayidx = getelementptr inbounds i8, ptr %call, i64 %2, !dbg !313
  store i8 0, ptr %arrayidx, align 1, !dbg !315
  ret void, !dbg !316
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z5clearPcm(ptr noundef %p, i64 noundef %n) #0 !dbg !317 {
entry:
  %p.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !320, metadata !DIExpression()), !dbg !321
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !322, metadata !DIExpression()), !dbg !323
  %0 = load ptr, ptr %p.addr, align 8, !dbg !324
  %1 = load i64, ptr %n.addr, align 8, !dbg !325
  %arrayidx = getelementptr inbounds i8, ptr %0, i64 %1, !dbg !324
  store i8 0, ptr %arrayidx, align 1, !dbg !326
  ret void, !dbg !327
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z6passedP3LogPcm(ptr noundef %log, ptr noundef %0, i64 noundef %n) #0 !dbg !328 {
entry:
  %log.addr = alloca ptr, align 8
  %.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %log, ptr %log.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %log.addr, metadata !329, metadata !DIExpression()), !dbg !330
  store ptr %0, ptr %.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %.addr, metadata !331, metadata !DIExpression()), !dbg !332
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !333, metadata !DIExpression()), !dbg !334
  %1 = load ptr, ptr %log.addr, align 8, !dbg !335
  %text = getelementptr inbounds %struct.Log, ptr %1, i32 0, i32 0, !dbg !336
  %2 = load ptr, ptr %text, align 8, !dbg !336
  %3 = load i64, ptr %n.addr, align 8, !dbg !337
  call void @_Z5clearPcm(ptr noundef %2, i64 noundef %3), !dbg !338
  ret void, !dbg !339
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z21passed_over_a_pointerP3LogPcm(ptr noundef %log, ptr noundef %0, i64 noundef %n) #4 !dbg !340 {
entry:
  %log.addr = alloca ptr, align 8
  %.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  %f = alloca ptr, align 8
  store ptr %log, ptr %log.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %log.addr, metadata !341, metadata !DIExpression()), !dbg !342
  store ptr %0, ptr %.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %.addr, metadata !343, metadata !DIExpression()), !dbg !344
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !345, metadata !DIExpression()), !dbg !346
  call void @llvm.dbg.declare(metadata ptr %f, metadata !347, metadata !DIExpression()), !dbg !349
  %1 = load i64, ptr %n.addr, align 8, !dbg !350
  %cmp = icmp ugt i64 %1, 9, !dbg !351
  %2 = zext i1 %cmp to i64, !dbg !350
  %cond = select i1 %cmp, ptr @_Z5clearPcm, ptr null, !dbg !350
  store ptr %cond, ptr %f, align 8, !dbg !349
  %3 = load ptr, ptr %f, align 8, !dbg !352
  %4 = load ptr, ptr %log.addr, align 8, !dbg !353
  %text = getelementptr inbounds %struct.Log, ptr %4, i32 0, i32 0, !dbg !354
  %5 = load ptr, ptr %text, align 8, !dbg !354
  %6 = load i64, ptr %n.addr, align 8, !dbg !355
  call void %3(ptr noundef %5, i64 noundef %6), !dbg !352
  ret void, !dbg !356
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z4keepP3Log(ptr noundef %log) #0 !dbg !357 {
entry:
  %log.addr = alloca ptr, align 8
  store ptr %log, ptr %log.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %log.addr, metadata !360, metadata !DIExpression()), !dbg !361
  %0 = load ptr, ptr %log.addr, align 8, !dbg !362
  %text = getelementptr inbounds %struct.Log, ptr %0, i32 0, i32 0, !dbg !363
  %1 = load ptr, ptr %text, align 8, !dbg !363
  store ptr %1, ptr @kept, align 8, !dbg !364
  ret void, !dbg !365
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z10clear_keptm(i64 noundef %n) #0 !dbg !366 {
entry:
  %n.addr = alloca i64, align 8
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !369, metadata !DIExpression()), !dbg !370
  %0 = load ptr, ptr @kept, align 8, !dbg !371
  %1 = load i64, ptr %n.addr, align 8, !dbg !372
  %arrayidx = getelementptr inbounds i8, ptr %0, i64 %1, !dbg !371
  store i8 0, ptr %arrayidx, align 1, !dbg !373
  ret void, !dbg !374
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z6storedP3LogPcm(ptr noundef %log, ptr noundef %0, i64 noundef %n) #0 !dbg !375 {
entry:
  %log.addr = alloca ptr, align 8
  %.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %log, ptr %log.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %log.addr, metadata !376, metadata !DIExpression()), !dbg !377
  store ptr %0, ptr %.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %.addr, metadata !378, metadata !DIExpression()), !dbg !379
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !380, metadata !DIExpression()), !dbg !381
  %1 = load ptr, ptr %log.addr, align 8, !dbg !382
  call void @_Z4keepP3Log(ptr noundef %1), !dbg !383
  %2 = load i64, ptr %n.addr, align 8, !dbg !384
  call void @_Z10clear_keptm(i64 noundef %2), !dbg !385
  ret void, !dbg !386
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z10given_awayP3LogPcm(ptr noundef %log, ptr noundef %0, i64 noundef %n) #4 !dbg !387 {
entry:
  %log.addr = alloca ptr, align 8
  %.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %log, ptr %log.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %log.addr, metadata !388, metadata !DIExpression()), !dbg !389
  store ptr %0, ptr %.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %.addr, metadata !390, metadata !DIExpression()), !dbg !391
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !392, metadata !DIExpression()), !dbg !393
  %1 = load ptr, ptr %log.addr, align 8, !dbg !394
  call void @_Z6reportP3Log(ptr noundef %1), !dbg !395
  %2 = load i64, ptr %n.addr, align 8, !dbg !396
  %3 = load ptr, ptr %log.addr, align 8, !dbg !397
  %number = getelementptr inbounds %struct.Log, ptr %3, i32 0, i32 3, !dbg !398
  store i64 %2, ptr %number, align 8, !dbg !399
  ret void, !dbg !400
}

declare void @_Z6reportP3Log(ptr noundef) #5

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z12from_outsideP3LogPcm(ptr noundef %log, ptr noundef %0, i64 noundef %n) #4 !dbg !401 {
entry:
  %log.addr = alloca ptr, align 8
  %.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %log, ptr %log.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %log.addr, metadata !402, metadata !DIExpression()), !dbg !403
  store ptr %0, ptr %.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %.addr, metadata !404, metadata !DIExpression()), !dbg !405
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !406, metadata !DIExpression()), !dbg !407
  %1 = load ptr, ptr %log.addr, align 8, !dbg !408
  %call = call noundef ptr @_Z7text_ofP3Log(ptr noundef %1), !dbg !409
  %2 = load i64, ptr %n.addr, align 8, !dbg !410
  %arrayidx = getelementptr inbounds i8, ptr %call, i64 %2, !dbg !409
  store i8 0, ptr %arrayidx, align 1, !dbg !411
  ret void, !dbg !412
}

declare noundef ptr @_Z7text_ofP3Log(ptr noundef) #5

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z10only_askedP3LogPcm(ptr noundef %log, ptr noundef %0, i64 noundef %n) #4 !dbg !413 {
entry:
  %log.addr = alloca ptr, align 8
  %.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %log, ptr %log.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %log.addr, metadata !414, metadata !DIExpression()), !dbg !415
  store ptr %0, ptr %.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %.addr, metadata !416, metadata !DIExpression()), !dbg !417
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !418, metadata !DIExpression()), !dbg !419
  %1 = load ptr, ptr %log.addr, align 8, !dbg !420
  %call = call noundef ptr @_Z7text_ofP3Log(ptr noundef %1), !dbg !421
  %cmp = icmp eq ptr %call, null, !dbg !422
  br i1 %cmp, label %cond.true, label %cond.false, !dbg !421

cond.true:                                        ; preds = %entry
  %2 = load i64, ptr %n.addr, align 8, !dbg !423
  br label %cond.end, !dbg !421

cond.false:                                       ; preds = %entry
  br label %cond.end, !dbg !421

cond.end:                                         ; preds = %cond.false, %cond.true
  %cond = phi i64 [ %2, %cond.true ], [ 0, %cond.false ], !dbg !421
  %3 = load ptr, ptr %log.addr, align 8, !dbg !424
  %number = getelementptr inbounds %struct.Log, ptr %3, i32 0, i32 3, !dbg !425
  store i64 %cond, ptr %number, align 8, !dbg !426
  ret void, !dbg !427
}

attributes #0 = { mustprogress noinline nounwind uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { nocallback nofree nosync nounwind speculatable willreturn memory(none) }
attributes #2 = { nocallback nofree nounwind willreturn memory(argmem: readwrite) }
attributes #3 = { nocallback nofree nounwind willreturn memory(argmem: write) }
attributes #4 = { mustprogress noinline uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #5 = { "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }

!llvm.dbg.cu = !{!2}
!llvm.module.flags = !{!104, !105, !106, !107, !108, !109, !110}
!llvm.ident = !{!111}

!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())
!1 = distinct !DIGlobalVariable(name: "kept", scope: !2, file: !3, line: 13, type: !5, isLocal: false, isDefinition: true)
!2 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !3, producer: "Ubuntu clang version 18.1.3 (1ubuntu1)", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug, retainedTypes: !4, globals: !7, imports: !8, splitDebugInlining: false, nameTableKind: None)
!3 = !DIFile(filename: "tied.cpp", directory: "/w", checksumkind: CSK_MD5, checksum: "2a913efe7542bd131edca690c4cc40a9")
!4 = !{!5}
!5 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !6, size: 64)
!6 = !DIBasicType(name: "char", size: 8, encoding: DW_ATE_signed_char)
!7 = !{!0}
!8 = !{!9, !15, !27, !31, !38, !42, !46, !54, !58, !60, !62, !66, !70, !74, !78, !82, !84, !86, !88, !92, !96, !100, !102}
!9 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !11, file: !14, line: 58)
!10 = !DINamespace(name: "std", scope: null)
!11 = !DIDerivedType(tag: DW_TAG_typedef, name: "max_align_t", file: !12, line: 24, baseType: !13)
!12 = !DIFile(filename: "/usr/lib/llvm-18/lib/clang/18/include/__stddef_max_align_t.h", directory: "", checksumkind: CSK_MD5, checksum: "3c0a2f19d136d39aa835c737c7105def")
!13 = !DICompositeType(tag: DW_TAG_structure_type, file: !12, line: 19, size: 256, flags: DIFlagFwdDecl, identifier: "_ZTS11max_align_t")
!14 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/cstddef", directory: "")
!15 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !16, file: !26, line: 77)
!16 = !DISubprogram(name: "memchr", scope: !17, file: !17, line: 89, type: !18, flags: DIFlagPrototyped, spFlags: 0)
!17 = !DIFile(filename: "/usr/include/string.h", directory: "", checksumkind: CSK_MD5, checksum: "165db1185644f68894fa9e0d17055d70")
!18 = !DISubroutineType(types: !19)
!19 = !{!20, !20, !22, !23}
!20 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !21, size: 64)
!21 = !DIDerivedType(tag: DW_TAG_const_type, baseType: null)
!22 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!23 = !DIDerivedType(tag: DW_TAG_typedef, name: "size_t", file: !24, line: 18, baseType: !25)
!24 = !DIFile(filename: "/usr/lib/llvm-18/lib/clang/18/include/__stddef_size_t.h", directory: "", checksumkind: CSK_MD5, checksum: "2c44e821a2b1951cde2eb0fb2e656867")
!25 = !DIBasicType(name: "unsigned long", size: 64, encoding: DW_ATE_unsigned)
!26 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/cstring", directory: "")
!27 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !28, file: !26, line: 78)
!28 = !DISubprogram(name: "memcmp", scope: !17, file: !17, line: 64, type: !29, flags: DIFlagPrototyped, spFlags: 0)
!29 = !DISubroutineType(types: !30)
!30 = !{!22, !20, !20, !23}
!31 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !32, file: !26, line: 79)
!32 = !DISubprogram(name: "memcpy", scope: !17, file: !17, line: 43, type: !33, flags: DIFlagPrototyped, spFlags: 0)
!33 = !DISubroutineType(types: !34)
!34 = !{!35, !36, !37, !23}
!35 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)
!36 = !DIDerivedType(tag: DW_TAG_restrict_type, baseType: !35)
!37 = !DIDerivedType(tag: DW_TAG_restrict_type, baseType: !20)
!38 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !39, file: !26, line: 80)
!39 = !DISubprogram(name: "memmove", scope: !17, file: !17, line: 47, type: !40, flags: DIFlagPrototyped, spFlags: 0)
!40 = !DISubroutineType(types: !41)
!41 = !{!35, !35, !20, !23}
!42 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !43, file: !26, line: 81)
!43 = !DISubprogram(name: "memset", scope: !17, file: !17, line: 61, type: !44, flags: DIFlagPrototyped, spFlags: 0)
!44 = !DISubroutineType(types: !45)
!45 = !{!35, !35, !22, !23}
!46 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !47, file: !26, line: 82)
!47 = !DISubprogram(name: "strcat", scope: !17, file: !17, line: 149, type: !48, flags: DIFlagPrototyped, spFlags: 0)
!48 = !DISubroutineType(types: !49)
!49 = !{!5, !50, !51}
!50 = !DIDerivedType(tag: DW_TAG_restrict_type, baseType: !5)
!51 = !DIDerivedType(tag: DW_TAG_restrict_type, baseType: !52)
!52 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !53, size: 64)
!53 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !6)
!54 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !55, file: !26, line: 83)
!55 = !DISubprogram(name: "strcmp", scope: !17, file: !17, line: 156, type: !56, flags: DIFlagPrototyped, spFlags: 0)
!56 = !DISubroutineType(types: !57)
!57 = !{!22, !52, !52}
!58 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !59, file: !26, line: 84)
!59 = !DISubprogram(name: "strcoll", scope: !17, file: !17, line: 163, type: !56, flags: DIFlagPrototyped, spFlags: 0)
!60 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !61, file: !26, line: 85)
!61 = !DISubprogram(name: "strcpy", scope: !17, file: !17, line: 141, type: !48, flags: DIFlagPrototyped, spFlags: 0)
!62 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !63, file: !26, line: 86)
!63 = !DISubprogram(name: "strcspn", scope: !17, file: !17, line: 293, type: !64, flags: DIFlagPrototyped, spFlags: 0)
!64 = !DISubroutineType(types: !65)
!65 = !{!23, !52, !52}
!66 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !67, file: !26, line: 87)
!67 = !DISubprogram(name: "strerror", scope: !17, file: !17, line: 419, type: !68, flags: DIFlagPrototyped, spFlags: 0)
!68 = !DISubroutineType(types: !69)
!69 = !{!5, !22}
!70 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !71, file: !26, line: 88)
!71 = !DISubprogram(name: "strlen", scope: !17, file: !17, line: 407, type: !72, flags: DIFlagPrototyped, spFlags: 0)
!72 = !DISubroutineType(types: !73)
!73 = !{!23, !52}
!74 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !75, file: !26, line: 89)
!75 = !DISubprogram(name: "strncat", scope: !17, file: !17, line: 152, type: !76, flags: DIFlagPrototyped, spFlags: 0)
!76 = !DISubroutineType(types: !77)
!77 = !{!5, !50, !51, !23}
!78 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !79, file: !26, line: 90)
!79 = !DISubprogram(name: "strncmp", scope: !17, file: !17, line: 159, type: !80, flags: DIFlagPrototyped, spFlags: 0)
!80 = !DISubroutineType(types: !81)
!81 = !{!22, !52, !52, !23}
!82 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !83, file: !26, line: 91)
!83 = !DISubprogram(name: "strncpy", scope: !17, file: !17, line: 144, type: !76, flags: DIFlagPrototyped, spFlags: 0)
!84 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !85, file: !26, line: 92)
!85 = !DISubprogram(name: "strspn", scope: !17, file: !17, line: 297, type: !64, flags: DIFlagPrototyped, spFlags: 0)
!86 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !87, file: !26, line: 93)
!87 = !DISubprogram(name: "strtok", scope: !17, file: !17, line: 356, type: !48, flags: DIFlagPrototyped, spFlags: 0)
!88 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !89, file: !26, line: 94)
!89 = !DISubprogram(name: "strxfrm", scope: !17, file: !17, line: 166, type: !90, flags: DIFlagPrototyped, spFlags: 0)
!90 = !DISubroutineType(types: !91)
!91 = !{!23, !50, !51, !23}
!92 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !93, file: !26, line: 95)
!93 = !DISubprogram(name: "strchr", scope: !17, file: !17, line: 228, type: !94, flags: DIFlagPrototyped, spFlags: 0)
!94 = !DISubroutineType(types: !95)
!95 = !{!52, !52, !22}
!96 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !97, file: !26, line: 96)
!97 = !DISubprogram(name: "strpbrk", scope: !17, file: !17, line: 305, type: !98, flags: DIFlagPrototyped, spFlags: 0)
!98 = !DISubroutineType(types: !99)
!99 = !{!52, !52, !52}
!100 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !101, file: !26, line: 97)
!101 = !DISubprogram(name: "strrchr", scope: !17, file: !17, line: 255, type: !94, flags: DIFlagPrototyped, spFlags: 0)
!102 = !DIImportedEntity(tag: DW_TAG_imported_declaration, scope: !10, entity: !103, file: !26, line: 98)
!103 = !DISubprogram(name: "strstr", scope: !17, file: !17, line: 332, type: !98, flags: DIFlagPrototyped, spFlags: 0)
!104 = !{i32 7, !"Dwarf Version", i32 5}
!105 = !{i32 2, !"Debug Info Version", i32 3}
!106 = !{i32 1, !"wchar_size", i32 4}
!107 = !{i32 8, !"PIC Level", i32 2}
!108 = !{i32 7, !"PIE Level", i32 2}
!109 = !{i32 7, !"uwtable", i32 2}
!110 = !{i32 7, !"frame-pointer", i32 2}
!111 = !{!"Ubuntu clang version 18.1.3 (1ubuntu1)"}
!112 = distinct !DISubprogram(name: "at", linkageName: "_Z2atPcS_m", scope: !3, file: !3, line: 18, type: !113, scopeLine: 18, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!113 = !DISubroutineType(types: !114)
!114 = !{null, !5, !5, !23}
!115 = !{}
!116 = !DILocalVariable(name: "log", arg: 1, scope: !112, file: !3, line: 18, type: !5)
!117 = !DILocation(line: 18, column: 15, scope: !112)
!118 = !DILocalVariable(arg: 2, scope: !112, file: !3, line: 18, type: !5)
!119 = !DILocation(line: 18, column: 26, scope: !112)
!120 = !DILocalVariable(name: "n", arg: 3, scope: !112, file: !3, line: 18, type: !23)
!121 = !DILocation(line: 18, column: 35, scope: !112)
!122 = !DILocation(line: 18, column: 40, scope: !112)
!123 = !DILocation(line: 18, column: 44, scope: !112)
!124 = !DILocation(line: 18, column: 47, scope: !112)
!125 = !DILocation(line: 18, column: 52, scope: !112)
!126 = distinct !DISubprogram(name: "at_other", linkageName: "_Z8at_otherPcS_m", scope: !3, file: !3, line: 19, type: !113, scopeLine: 19, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!127 = !DILocalVariable(arg: 1, scope: !126, file: !3, line: 19, type: !5)
!128 = !DILocation(line: 19, column: 21, scope: !126)
!129 = !DILocalVariable(name: "other", arg: 2, scope: !126, file: !3, line: 19, type: !5)
!130 = !DILocation(line: 19, column: 29, scope: !126)
!131 = !DILocalVariable(name: "n", arg: 3, scope: !126, file: !3, line: 19, type: !23)
!132 = !DILocation(line: 19, column: 43, scope: !126)
!133 = !DILocation(line: 19, column: 48, scope: !126)
!134 = !DILocation(line: 19, column: 54, scope: !126)
!135 = !DILocation(line: 19, column: 57, scope: !126)
!136 = !DILocation(line: 19, column: 62, scope: !126)
!137 = distinct !DISubprogram(name: "at_own", linkageName: "_Z6at_ownP3LogPcm", scope: !3, file: !3, line: 20, type: !138, scopeLine: 20, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!138 = !DISubroutineType(types: !139)
!139 = !{null, !140, !5, !23}
!140 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !141, size: 64)
!141 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Log", file: !3, line: 10, size: 320, flags: DIFlagTypePassByValue, elements: !142, identifier: "_ZTS3Log")
!142 = !{!143, !144, !145, !149}
!143 = !DIDerivedType(tag: DW_TAG_member, name: "text", scope: !141, file: !3, line: 10, baseType: !5, size: 64)
!144 = !DIDerivedType(tag: DW_TAG_member, name: "size", scope: !141, file: !3, line: 10, baseType: !23, size: 64, offset: 64)
!145 = !DIDerivedType(tag: DW_TAG_member, name: "own", scope: !141, file: !3, line: 10, baseType: !146, size: 128, offset: 128)
!146 = !DICompositeType(tag: DW_TAG_array_type, baseType: !6, size: 128, elements: !147)
!147 = !{!148}
!148 = !DISubrange(count: 16)
!149 = !DIDerivedType(tag: DW_TAG_member, name: "number", scope: !141, file: !3, line: 10, baseType: !23, size: 64, offset: 256)
!150 = !DILocalVariable(name: "log", arg: 1, scope: !137, file: !3, line: 20, type: !140)
!151 = !DILocation(line: 20, column: 18, scope: !137)
!152 = !DILocalVariable(arg: 2, scope: !137, file: !3, line: 20, type: !5)
!153 = !DILocation(line: 20, column: 29, scope: !137)
!154 = !DILocalVariable(name: "n", arg: 3, scope: !137, file: !3, line: 20, type: !23)
!155 = !DILocation(line: 20, column: 38, scope: !137)
!156 = !DILocation(line: 20, column: 43, scope: !137)
!157 = !DILocation(line: 20, column: 48, scope: !137)
!158 = !DILocation(line: 20, column: 52, scope: !137)
!159 = !DILocation(line: 20, column: 55, scope: !137)
!160 = !DILocation(line: 20, column: 60, scope: !137)
!161 = distinct !DISubprogram(name: "looked_at", linkageName: "_Z9looked_atP3LogPcm", scope: !3, file: !3, line: 21, type: !138, scopeLine: 21, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!162 = !DILocalVariable(name: "log", arg: 1, scope: !161, file: !3, line: 21, type: !140)
!163 = !DILocation(line: 21, column: 21, scope: !161)
!164 = !DILocalVariable(arg: 2, scope: !161, file: !3, line: 21, type: !5)
!165 = !DILocation(line: 21, column: 32, scope: !161)
!166 = !DILocalVariable(name: "n", arg: 3, scope: !161, file: !3, line: 21, type: !23)
!167 = !DILocation(line: 21, column: 41, scope: !161)
!168 = !DILocalVariable(name: "raw", scope: !161, file: !3, line: 22, type: !5)
!169 = !DILocation(line: 22, column: 9, scope: !161)
!170 = !DILocation(line: 22, column: 40, scope: !161)
!171 = !DILocation(line: 23, column: 7, scope: !172)
!172 = distinct !DILexicalBlock(scope: !161, file: !3, line: 23, column: 7)
!173 = !DILocation(line: 23, column: 12, scope: !172)
!174 = !DILocation(line: 23, column: 20, scope: !172)
!175 = !DILocation(line: 23, column: 25, scope: !172)
!176 = !DILocation(line: 23, column: 17, scope: !172)
!177 = !DILocation(line: 23, column: 7, scope: !161)
!178 = !DILocation(line: 23, column: 30, scope: !172)
!179 = !DILocation(line: 23, column: 35, scope: !172)
!180 = !DILocation(line: 23, column: 40, scope: !172)
!181 = !DILocation(line: 24, column: 3, scope: !161)
!182 = !DILocation(line: 24, column: 7, scope: !161)
!183 = !DILocation(line: 24, column: 10, scope: !161)
!184 = !DILocation(line: 25, column: 1, scope: !161)
!185 = distinct !DISubprogram(name: "in_row", linkageName: "_Z6in_rowP3RowPS0_m", scope: !3, file: !3, line: 26, type: !186, scopeLine: 26, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!186 = !DISubroutineType(types: !187)
!187 = !{null, !188, !192, !23}
!188 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !189, size: 64)
!189 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Row", file: !3, line: 11, size: 128, flags: DIFlagTypePassByValue, elements: !190, identifier: "_ZTS3Row")
!190 = !{!191}
!191 = !DIDerivedType(tag: DW_TAG_member, name: "name", scope: !189, file: !3, line: 11, baseType: !146, size: 128)
!192 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !188, size: 64)
!193 = !DILocalVariable(name: "rows", arg: 1, scope: !185, file: !3, line: 26, type: !188)
!194 = !DILocation(line: 26, column: 18, scope: !185)
!195 = !DILocalVariable(arg: 2, scope: !185, file: !3, line: 26, type: !192)
!196 = !DILocation(line: 26, column: 30, scope: !185)
!197 = !DILocalVariable(name: "n", arg: 3, scope: !185, file: !3, line: 26, type: !23)
!198 = !DILocation(line: 26, column: 39, scope: !185)
!199 = !DILocation(line: 26, column: 44, scope: !185)
!200 = !DILocation(line: 26, column: 52, scope: !185)
!201 = !DILocation(line: 26, column: 57, scope: !185)
!202 = !DILocation(line: 26, column: 60, scope: !185)
!203 = !DILocation(line: 26, column: 65, scope: !185)
!204 = distinct !DISubprogram(name: "at_text", linkageName: "_Z7at_textP3LogPcm", scope: !3, file: !3, line: 29, type: !138, scopeLine: 29, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!205 = !DILocalVariable(name: "log", arg: 1, scope: !204, file: !3, line: 29, type: !140)
!206 = !DILocation(line: 29, column: 19, scope: !204)
!207 = !DILocalVariable(arg: 2, scope: !204, file: !3, line: 29, type: !5)
!208 = !DILocation(line: 29, column: 30, scope: !204)
!209 = !DILocalVariable(name: "n", arg: 3, scope: !204, file: !3, line: 29, type: !23)
!210 = !DILocation(line: 29, column: 39, scope: !204)
!211 = !DILocation(line: 29, column: 44, scope: !204)
!212 = !DILocation(line: 29, column: 49, scope: !204)
!213 = !DILocation(line: 29, column: 54, scope: !204)
!214 = !DILocation(line: 29, column: 57, scope: !204)
!215 = !DILocation(line: 29, column: 62, scope: !204)
!216 = distinct !DISubprogram(name: "at_row", linkageName: "_Z6at_rowPcPS_m", scope: !3, file: !3, line: 30, type: !217, scopeLine: 30, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!217 = !DISubroutineType(types: !218)
!218 = !{null, !5, !219, !23}
!219 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !5, size: 64)
!220 = !DILocalVariable(arg: 1, scope: !216, file: !3, line: 30, type: !5)
!221 = !DILocation(line: 30, column: 19, scope: !216)
!222 = !DILocalVariable(name: "names", arg: 2, scope: !216, file: !3, line: 30, type: !219)
!223 = !DILocation(line: 30, column: 28, scope: !216)
!224 = !DILocalVariable(name: "n", arg: 3, scope: !216, file: !3, line: 30, type: !23)
!225 = !DILocation(line: 30, column: 42, scope: !216)
!226 = !DILocation(line: 30, column: 47, scope: !216)
!227 = !DILocation(line: 30, column: 56, scope: !216)
!228 = !DILocation(line: 30, column: 59, scope: !216)
!229 = !DILocation(line: 30, column: 64, scope: !216)
!230 = distinct !DISubprogram(name: "at_unknown_row", linkageName: "_Z14at_unknown_rowPcPS_m", scope: !3, file: !3, line: 31, type: !217, scopeLine: 31, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!231 = !DILocalVariable(arg: 1, scope: !230, file: !3, line: 31, type: !5)
!232 = !DILocation(line: 31, column: 27, scope: !230)
!233 = !DILocalVariable(name: "names", arg: 2, scope: !230, file: !3, line: 31, type: !219)
!234 = !DILocation(line: 31, column: 36, scope: !230)
!235 = !DILocalVariable(name: "n", arg: 3, scope: !230, file: !3, line: 31, type: !23)
!236 = !DILocation(line: 31, column: 50, scope: !230)
!237 = !DILocation(line: 31, column: 55, scope: !230)
!238 = !DILocation(line: 31, column: 61, scope: !230)
!239 = !DILocation(line: 31, column: 68, scope: !230)
!240 = !DILocation(line: 31, column: 73, scope: !230)
!241 = distinct !DISubprogram(name: "at_one_of_two", linkageName: "_Z13at_one_of_twoP3LogPcm", scope: !3, file: !3, line: 32, type: !138, scopeLine: 32, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!242 = !DILocalVariable(name: "log", arg: 1, scope: !241, file: !3, line: 32, type: !140)
!243 = !DILocation(line: 32, column: 25, scope: !241)
!244 = !DILocalVariable(name: "other", arg: 2, scope: !241, file: !3, line: 32, type: !5)
!245 = !DILocation(line: 32, column: 36, scope: !241)
!246 = !DILocalVariable(name: "n", arg: 3, scope: !241, file: !3, line: 32, type: !23)
!247 = !DILocation(line: 32, column: 50, scope: !241)
!248 = !DILocation(line: 32, column: 56, scope: !241)
!249 = !DILocation(line: 32, column: 58, scope: !241)
!250 = !DILocation(line: 32, column: 64, scope: !241)
!251 = !DILocation(line: 32, column: 69, scope: !241)
!252 = !DILocation(line: 32, column: 76, scope: !241)
!253 = !DILocation(line: 32, column: 83, scope: !241)
!254 = !DILocation(line: 32, column: 55, scope: !241)
!255 = !DILocation(line: 32, column: 86, scope: !241)
!256 = !DILocation(line: 32, column: 91, scope: !241)
!257 = distinct !DISubprogram(name: "copied_from", linkageName: "_Z11copied_fromP3LogPcm", scope: !3, file: !3, line: 33, type: !138, scopeLine: 33, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!258 = !DILocalVariable(name: "log", arg: 1, scope: !257, file: !3, line: 33, type: !140)
!259 = !DILocation(line: 33, column: 23, scope: !257)
!260 = !DILocalVariable(name: "other", arg: 2, scope: !257, file: !3, line: 33, type: !5)
!261 = !DILocation(line: 33, column: 34, scope: !257)
!262 = !DILocalVariable(name: "n", arg: 3, scope: !257, file: !3, line: 33, type: !23)
!263 = !DILocation(line: 33, column: 48, scope: !257)
!264 = !DILocation(line: 33, column: 60, scope: !257)
!265 = !DILocation(line: 33, column: 67, scope: !257)
!266 = !DILocation(line: 33, column: 72, scope: !257)
!267 = !DILocation(line: 33, column: 78, scope: !257)
!268 = !DILocation(line: 33, column: 53, scope: !257)
!269 = !DILocation(line: 33, column: 82, scope: !257)
!270 = distinct !DISubprogram(name: "filled", linkageName: "_Z6filledP3LogPcm", scope: !3, file: !3, line: 34, type: !138, scopeLine: 34, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!271 = !DILocalVariable(name: "log", arg: 1, scope: !270, file: !3, line: 34, type: !140)
!272 = !DILocation(line: 34, column: 18, scope: !270)
!273 = !DILocalVariable(arg: 2, scope: !270, file: !3, line: 34, type: !5)
!274 = !DILocation(line: 34, column: 29, scope: !270)
!275 = !DILocalVariable(name: "n", arg: 3, scope: !270, file: !3, line: 34, type: !23)
!276 = !DILocation(line: 34, column: 38, scope: !270)
!277 = !DILocation(line: 34, column: 50, scope: !270)
!278 = !DILocation(line: 34, column: 55, scope: !270)
!279 = !DILocation(line: 34, column: 64, scope: !270)
!280 = !DILocation(line: 34, column: 43, scope: !270)
!281 = !DILocation(line: 34, column: 68, scope: !270)
!282 = distinct !DISubprogram(name: "read_as_bytes", linkageName: "_Z13read_as_bytesP3LogPcm", scope: !3, file: !3, line: 35, type: !138, scopeLine: 35, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!283 = !DILocalVariable(name: "log", arg: 1, scope: !282, file: !3, line: 35, type: !140)
!284 = !DILocation(line: 35, column: 25, scope: !282)
!285 = !DILocalVariable(arg: 2, scope: !282, file: !3, line: 35, type: !5)
!286 = !DILocation(line: 35, column: 36, scope: !282)
!287 = !DILocalVariable(name: "n", arg: 3, scope: !282, file: !3, line: 35, type: !23)
!288 = !DILocation(line: 35, column: 45, scope: !282)
!289 = !DILocalVariable(name: "text", scope: !282, file: !3, line: 36, type: !5)
!290 = !DILocation(line: 36, column: 9, scope: !282)
!291 = !DILocation(line: 37, column: 17, scope: !282)
!292 = !DILocation(line: 37, column: 3, scope: !282)
!293 = !DILocation(line: 38, column: 3, scope: !282)
!294 = !DILocation(line: 38, column: 8, scope: !282)
!295 = !DILocation(line: 38, column: 11, scope: !282)
!296 = !DILocation(line: 39, column: 1, scope: !282)
!297 = distinct !DISubprogram(name: "text", linkageName: "_Z4textP3Log", scope: !3, file: !3, line: 40, type: !298, scopeLine: 40, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!298 = !DISubroutineType(types: !299)
!299 = !{!5, !140}
!300 = !DILocalVariable(name: "log", arg: 1, scope: !297, file: !3, line: 40, type: !140)
!301 = !DILocation(line: 40, column: 17, scope: !297)
!302 = !DILocation(line: 40, column: 31, scope: !297)
!303 = !DILocation(line: 40, column: 36, scope: !297)
!304 = !DILocation(line: 40, column: 24, scope: !297)
!305 = distinct !DISubprogram(name: "returned", linkageName: "_Z8returnedP3LogPcm", scope: !3, file: !3, line: 41, type: !138, scopeLine: 41, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!306 = !DILocalVariable(name: "log", arg: 1, scope: !305, file: !3, line: 41, type: !140)
!307 = !DILocation(line: 41, column: 20, scope: !305)
!308 = !DILocalVariable(arg: 2, scope: !305, file: !3, line: 41, type: !5)
!309 = !DILocation(line: 41, column: 31, scope: !305)
!310 = !DILocalVariable(name: "n", arg: 3, scope: !305, file: !3, line: 41, type: !23)
!311 = !DILocation(line: 41, column: 40, scope: !305)
!312 = !DILocation(line: 41, column: 50, scope: !305)
!313 = !DILocation(line: 41, column: 45, scope: !305)
!314 = !DILocation(line: 41, column: 55, scope: !305)
!315 = !DILocation(line: 41, column: 58, scope: !305)
!316 = !DILocation(line: 41, column: 63, scope: !305)
!317 = distinct !DISubprogram(name: "clear", linkageName: "_Z5clearPcm", scope: !3, file: !3, line: 42, type: !318, scopeLine: 42, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!318 = !DISubroutineType(types: !319)
!319 = !{null, !5, !23}
!320 = !DILocalVariable(name: "p", arg: 1, scope: !317, file: !3, line: 42, type: !5)
!321 = !DILocation(line: 42, column: 18, scope: !317)
!322 = !DILocalVariable(name: "n", arg: 2, scope: !317, file: !3, line: 42, type: !23)
!323 = !DILocation(line: 42, column: 28, scope: !317)
!324 = !DILocation(line: 42, column: 33, scope: !317)
!325 = !DILocation(line: 42, column: 35, scope: !317)
!326 = !DILocation(line: 42, column: 38, scope: !317)
!327 = !DILocation(line: 42, column: 43, scope: !317)
!328 = distinct !DISubprogram(name: "passed", linkageName: "_Z6passedP3LogPcm", scope: !3, file: !3, line: 43, type: !138, scopeLine: 43, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!329 = !DILocalVariable(name: "log", arg: 1, scope: !328, file: !3, line: 43, type: !140)
!330 = !DILocation(line: 43, column: 18, scope: !328)
!331 = !DILocalVariable(arg: 2, scope: !328, file: !3, line: 43, type: !5)
!332 = !DILocation(line: 43, column: 29, scope: !328)
!333 = !DILocalVariable(name: "n", arg: 3, scope: !328, file: !3, line: 43, type: !23)
!334 = !DILocation(line: 43, column: 38, scope: !328)
!335 = !DILocation(line: 43, column: 49, scope: !328)
!336 = !DILocation(line: 43, column: 54, scope: !328)
!337 = !DILocation(line: 43, column: 60, scope: !328)
!338 = !DILocation(line: 43, column: 43, scope: !328)
!339 = !DILocation(line: 43, column: 64, scope: !328)
!340 = distinct !DISubprogram(name: "passed_over_a_pointer", linkageName: "_Z21passed_over_a_pointerP3LogPcm", scope: !3, file: !3, line: 44, type: !138, scopeLine: 44, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!341 = !DILocalVariable(name: "log", arg: 1, scope: !340, file: !3, line: 44, type: !140)
!342 = !DILocation(line: 44, column: 33, scope: !340)
!343 = !DILocalVariable(arg: 2, scope: !340, file: !3, line: 44, type: !5)
!344 = !DILocation(line: 44, column: 44, scope: !340)
!345 = !DILocalVariable(name: "n", arg: 3, scope: !340, file: !3, line: 44, type: !23)
!346 = !DILocation(line: 44, column: 53, scope: !340)
!347 = !DILocalVariable(name: "f", scope: !340, file: !3, line: 45, type: !348)
!348 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !318, size: 64)
!349 = !DILocation(line: 45, column: 10, scope: !340)
!350 = !DILocation(line: 45, column: 31, scope: !340)
!351 = !DILocation(line: 45, column: 33, scope: !340)
!352 = !DILocation(line: 46, column: 3, scope: !340)
!353 = !DILocation(line: 46, column: 5, scope: !340)
!354 = !DILocation(line: 46, column: 10, scope: !340)
!355 = !DILocation(line: 46, column: 16, scope: !340)
!356 = !DILocation(line: 47, column: 1, scope: !340)
!357 = distinct !DISubprogram(name: "keep", linkageName: "_Z4keepP3Log", scope: !3, file: !3, line: 48, type: !358, scopeLine: 48, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!358 = !DISubroutineType(types: !359)
!359 = !{null, !140}
!360 = !DILocalVariable(name: "log", arg: 1, scope: !357, file: !3, line: 48, type: !140)
!361 = !DILocation(line: 48, column: 16, scope: !357)
!362 = !DILocation(line: 48, column: 30, scope: !357)
!363 = !DILocation(line: 48, column: 35, scope: !357)
!364 = !DILocation(line: 48, column: 28, scope: !357)
!365 = !DILocation(line: 48, column: 41, scope: !357)
!366 = distinct !DISubprogram(name: "clear_kept", linkageName: "_Z10clear_keptm", scope: !3, file: !3, line: 49, type: !367, scopeLine: 49, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!367 = !DISubroutineType(types: !368)
!368 = !{null, !23}
!369 = !DILocalVariable(name: "n", arg: 1, scope: !366, file: !3, line: 49, type: !23)
!370 = !DILocation(line: 49, column: 24, scope: !366)
!371 = !DILocation(line: 49, column: 29, scope: !366)
!372 = !DILocation(line: 49, column: 34, scope: !366)
!373 = !DILocation(line: 49, column: 37, scope: !366)
!374 = !DILocation(line: 49, column: 42, scope: !366)
!375 = distinct !DISubprogram(name: "stored", linkageName: "_Z6storedP3LogPcm", scope: !3, file: !3, line: 50, type: !138, scopeLine: 50, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!376 = !DILocalVariable(name: "log", arg: 1, scope: !375, file: !3, line: 50, type: !140)
!377 = !DILocation(line: 50, column: 18, scope: !375)
!378 = !DILocalVariable(arg: 2, scope: !375, file: !3, line: 50, type: !5)
!379 = !DILocation(line: 50, column: 29, scope: !375)
!380 = !DILocalVariable(name: "n", arg: 3, scope: !375, file: !3, line: 50, type: !23)
!381 = !DILocation(line: 50, column: 38, scope: !375)
!382 = !DILocation(line: 50, column: 48, scope: !375)
!383 = !DILocation(line: 50, column: 43, scope: !375)
!384 = !DILocation(line: 50, column: 65, scope: !375)
!385 = !DILocation(line: 50, column: 54, scope: !375)
!386 = !DILocation(line: 50, column: 69, scope: !375)
!387 = distinct !DISubprogram(name: "given_away", linkageName: "_Z10given_awayP3LogPcm", scope: !3, file: !3, line: 51, type: !138, scopeLine: 51, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!388 = !DILocalVariable(name: "log", arg: 1, scope: !387, file: !3, line: 51, type: !140)
!389 = !DILocation(line: 51, column: 22, scope: !387)
!390 = !DILocalVariable(arg: 2, scope: !387, file: !3, line: 51, type: !5)
!391 = !DILocation(line: 51, column: 33, scope: !387)
!392 = !DILocalVariable(name: "n", arg: 3, scope: !387, file: !3, line: 51, type: !23)
!393 = !DILocation(line: 51, column: 42, scope: !387)
!394 = !DILocation(line: 51, column: 54, scope: !387)
!395 = !DILocation(line: 51, column: 47, scope: !387)
!396 = !DILocation(line: 51, column: 74, scope: !387)
!397 = !DILocation(line: 51, column: 60, scope: !387)
!398 = !DILocation(line: 51, column: 65, scope: !387)
!399 = !DILocation(line: 51, column: 72, scope: !387)
!400 = !DILocation(line: 51, column: 77, scope: !387)
!401 = distinct !DISubprogram(name: "from_outside", linkageName: "_Z12from_outsideP3LogPcm", scope: !3, file: !3, line: 52, type: !138, scopeLine: 52, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!402 = !DILocalVariable(name: "log", arg: 1, scope: !401, file: !3, line: 52, type: !140)
!403 = !DILocation(line: 52, column: 24, scope: !401)
!404 = !DILocalVariable(arg: 2, scope: !401, file: !3, line: 52, type: !5)
!405 = !DILocation(line: 52, column: 35, scope: !401)
!406 = !DILocalVariable(name: "n", arg: 3, scope: !401, file: !3, line: 52, type: !23)
!407 = !DILocation(line: 52, column: 44, scope: !401)
!408 = !DILocation(line: 52, column: 57, scope: !401)
!409 = !DILocation(line: 52, column: 49, scope: !401)
!410 = !DILocation(line: 52, column: 62, scope: !401)
!411 = !DILocation(line: 52, column: 65, scope: !401)
!412 = !DILocation(line: 52, column: 70, scope: !401)
!413 = distinct !DISubprogram(name: "only_asked", linkageName: "_Z10only_askedP3LogPcm", scope: !3, file: !3, line: 53, type: !138, scopeLine: 53, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !115)
!414 = !DILocalVariable(name: "log", arg: 1, scope: !413, file: !3, line: 53, type: !140)
!415 = !DILocation(line: 53, column: 22, scope: !413)
!416 = !DILocalVariable(arg: 2, scope: !413, file: !3, line: 53, type: !5)
!417 = !DILocation(line: 53, column: 33, scope: !413)
!418 = !DILocalVariable(name: "n", arg: 3, scope: !413, file: !3, line: 53, type: !23)
!419 = !DILocation(line: 53, column: 42, scope: !413)
!420 = !DILocation(line: 53, column: 69, scope: !413)
!421 = !DILocation(line: 53, column: 61, scope: !413)
!422 = !DILocation(line: 53, column: 74, scope: !413)
!423 = !DILocation(line: 53, column: 87, scope: !413)
!424 = !DILocation(line: 53, column: 47, scope: !413)
!425 = !DILocation(line: 53, column: 52, scope: !413)
!426 = !DILocation(line: 53, column: 59, scope: !413)
!427 = !DILocation(line: 53, column: 94, scope: !413)
