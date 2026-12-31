; ModuleID = '/target/source/allocators.cpp'
source_filename = "/target/source/allocators.cpp"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

%struct.Image = type { i32, i32, ptr }
%struct.Button = type { i32, i32 }
%"class.std::vector" = type { ptr, i64, i64 }
%class.Arena = type { ptr, ptr, ptr }
%class.NodeList = type { ptr }
%class.Sounds = type <{ %"class.std::vector.0", i32, [4 x i8] }>
%"class.std::vector.0" = type { ptr, i64, i64 }
%class.Ring = type { [1024 x i8], i32 }
%class.Menu = type { %"class.std::vector" }
%struct.Unpacker = type { ptr, i32, i32 }
%struct.Node = type { ptr, i32 }
%struct.Sample = type { ptr, i32 }
%class.Containers = type <{ %"class.std::vector.0", i32, [4 x i8] }>

$_ZNKSt6vectorI6ButtonE4sizeEv = comdat any

$_ZNSt6vectorI6ButtonE9push_backERKS0_ = comdat any

$_ZNSt6vectorI6ButtonEixEm = comdat any

$_ZN5ArenaC2Ev = comdat any

$_ZN5Arena4TakeEj = comdat any

$_ZN5Arena5ResetEv = comdat any

$_ZN6EntitynwEm = comdat any

$_ZN6EntitydlEPv = comdat any

$_ZN8NodeList3PutEP4Node = comdat any

$_ZN8NodeList3GetEv = comdat any

$_ZN6SoundsC2Ev = comdat any

$_ZN6Sounds11AllocSampleEv = comdat any

$_ZN6Sounds10FreeSampleEi = comdat any

$_ZN4Ring8AllocateEj = comdat any

$_ZN4MenuC2Ev = comdat any

$_ZN4Menu9NewButtonEv = comdat any

$_ZN4Menu5ClearEv = comdat any

$_ZNSt6vectorI6ButtonEC2Ev = comdat any

$_ZN8Unpacker3RawEi = comdat any

$_ZN5ArenaD2Ev = comdat any

$_ZN10Containers15DeleteContainerEi = comdat any

$_ZN10Containers15CreateContainerEv = comdat any

$__clang_call_terminate = comdat any

$_ZNSt6vectorI6SampleEC2Ev = comdat any

$_ZNSt6vectorI6SampleEixEm = comdat any

$_ZNSt6vectorI6ButtonE12emplace_backEv = comdat any

$_ZNSt6vectorI6ButtonE4backEv = comdat any

$_ZNSt6vectorI6ButtonE4growEv = comdat any

$_ZNSt6vectorI6ButtonE5clearEv = comdat any

@_ZL17gs_PoolUsedPlayer = internal global [16 x i32] zeroinitializer, align 16, !dbg !0
@_ZL17gs_PoolDataPlayer = internal global [16 x [8 x i8]] zeroinitializer, align 16, !dbg !149
@_ZZ8DescribeiE4text = internal global [32 x i8] zeroinitializer, align 16, !dbg !133
@.str = private unnamed_addr constant [3 x i8] c"%d\00", align 1, !dbg !144
@__const._Z3usev.image = private unnamed_addr constant %struct.Image { i32 1, i32 1, ptr null }, align 8

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define dso_local noundef ptr @_ZN6PlayernwEmi(i64 noundef %0, i32 noundef %1) #0 align 2 !dbg !165 {
  %3 = alloca ptr, align 8
  %4 = alloca i64, align 8
  %5 = alloca i32, align 4
  store i64 %0, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !176, metadata !DIExpression()), !dbg !177
  store i32 %1, ptr %5, align 4
  call void @llvm.dbg.declare(metadata ptr %5, metadata !178, metadata !DIExpression()), !dbg !177
  %6 = load i32, ptr %5, align 4, !dbg !179
  %7 = sext i32 %6 to i64, !dbg !179
  %8 = getelementptr inbounds [16 x i32], ptr @_ZL17gs_PoolUsedPlayer, i64 0, i64 %7, !dbg !179
  %9 = load i32, ptr %8, align 4, !dbg !179
  %10 = icmp ne i32 %9, 0, !dbg !179
  br i1 %10, label %11, label %12, !dbg !177

11:                                               ; preds = %2
  store ptr null, ptr %3, align 8, !dbg !179
  br label %24, !dbg !179

12:                                               ; preds = %2
  %13 = load i32, ptr %5, align 4, !dbg !177
  %14 = sext i32 %13 to i64, !dbg !177
  %15 = getelementptr inbounds [16 x i32], ptr @_ZL17gs_PoolUsedPlayer, i64 0, i64 %14, !dbg !177
  store i32 1, ptr %15, align 4, !dbg !177
  %16 = load i32, ptr %5, align 4, !dbg !177
  %17 = sext i32 %16 to i64, !dbg !177
  %18 = getelementptr inbounds [16 x [8 x i8]], ptr @_ZL17gs_PoolDataPlayer, i64 0, i64 %17, !dbg !177
  %19 = getelementptr inbounds [8 x i8], ptr %18, i64 0, i64 0, !dbg !177
  call void @llvm.memset.p0.i64(ptr align 8 %19, i8 0, i64 8, i1 false), !dbg !177
  %20 = load i32, ptr %5, align 4, !dbg !177
  %21 = sext i32 %20 to i64, !dbg !177
  %22 = getelementptr inbounds [16 x [8 x i8]], ptr @_ZL17gs_PoolDataPlayer, i64 0, i64 %21, !dbg !177
  %23 = getelementptr inbounds [8 x i8], ptr %22, i64 0, i64 0, !dbg !177
  store ptr %23, ptr %3, align 8, !dbg !177
  br label %24, !dbg !177

24:                                               ; preds = %12, %11
  %25 = load ptr, ptr %3, align 8, !dbg !177
  ret ptr %25, !dbg !177
}

; Function Attrs: nocallback nofree nosync nounwind speculatable willreturn memory(none)
declare void @llvm.dbg.declare(metadata, metadata, metadata) #1

; Function Attrs: nocallback nofree nounwind willreturn memory(argmem: write)
declare void @llvm.memset.p0.i64(ptr nocapture writeonly, i8, i64, i1 immarg) #2

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define dso_local void @_ZN6PlayerdlEPv(ptr noundef %0) #0 align 2 !dbg !181 {
  %2 = alloca ptr, align 8
  %3 = alloca i32, align 4
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !182, metadata !DIExpression()), !dbg !183
  call void @llvm.dbg.declare(metadata ptr %3, metadata !184, metadata !DIExpression()), !dbg !183
  %4 = load ptr, ptr %2, align 8, !dbg !183
  %5 = ptrtoint ptr %4 to i64, !dbg !183
  %6 = sub i64 %5, ptrtoint (ptr @_ZL17gs_PoolDataPlayer to i64), !dbg !183
  %7 = udiv i64 %6, 8, !dbg !183
  %8 = trunc i64 %7 to i32, !dbg !183
  store i32 %8, ptr %3, align 4, !dbg !183
  %9 = load i32, ptr %3, align 4, !dbg !183
  %10 = sext i32 %9 to i64, !dbg !183
  %11 = getelementptr inbounds [16 x i32], ptr @_ZL17gs_PoolUsedPlayer, i64 0, i64 %10, !dbg !183
  store i32 0, ptr %11, align 4, !dbg !183
  %12 = load i32, ptr %3, align 4, !dbg !183
  %13 = sext i32 %12 to i64, !dbg !183
  %14 = getelementptr inbounds [16 x [8 x i8]], ptr @_ZL17gs_PoolDataPlayer, i64 0, i64 %13, !dbg !183
  %15 = getelementptr inbounds [8 x i8], ptr %14, i64 0, i64 0, !dbg !183
  call void @llvm.memset.p0.i64(ptr align 8 %15, i8 0, i64 8, i1 false), !dbg !183
  ret void, !dbg !183
}

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local noundef ptr @_Z8Describei(i32 noundef %0) #3 !dbg !135 {
  %2 = alloca i32, align 4
  store i32 %0, ptr %2, align 4
  call void @llvm.dbg.declare(metadata ptr %2, metadata !185, metadata !DIExpression()), !dbg !186
  %3 = load i32, ptr %2, align 4, !dbg !187
  %4 = call i32 (ptr, i64, ptr, ...) @snprintf(ptr noundef @_ZZ8DescribeiE4text, i64 noundef 32, ptr noundef @.str, i32 noundef %3), !dbg !188
  ret ptr @_ZZ8DescribeiE4text, !dbg !189
}

declare i32 @snprintf(ptr noundef, i64 noundef, ptr noundef, ...) #4

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local noundef ptr @_Z6ResizePK5Imagei(ptr noundef %0, i32 noundef %1) #3 !dbg !190 {
  %3 = alloca ptr, align 8
  %4 = alloca i32, align 4
  %5 = alloca ptr, align 8
  %6 = alloca i32, align 4
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !200, metadata !DIExpression()), !dbg !201
  store i32 %1, ptr %4, align 4
  call void @llvm.dbg.declare(metadata ptr %4, metadata !202, metadata !DIExpression()), !dbg !203
  call void @llvm.dbg.declare(metadata ptr %5, metadata !204, metadata !DIExpression()), !dbg !205
  %7 = load i32, ptr %4, align 4, !dbg !206
  %8 = load ptr, ptr %3, align 8, !dbg !207
  %9 = getelementptr inbounds %struct.Image, ptr %8, i32 0, i32 1, !dbg !208
  %10 = load i32, ptr %9, align 4, !dbg !208
  %11 = mul nsw i32 %7, %10, !dbg !209
  %12 = sext i32 %11 to i64, !dbg !206
  %13 = call ptr @malloc(i64 noundef %12) #8, !dbg !210
  store ptr %13, ptr %5, align 8, !dbg !205
  call void @llvm.dbg.declare(metadata ptr %6, metadata !211, metadata !DIExpression()), !dbg !213
  store i32 0, ptr %6, align 4, !dbg !213
  br label %14, !dbg !214

14:                                               ; preds = %42, %2
  %15 = load i32, ptr %6, align 4, !dbg !215
  %16 = load i32, ptr %4, align 4, !dbg !217
  %17 = load ptr, ptr %3, align 8, !dbg !218
  %18 = getelementptr inbounds %struct.Image, ptr %17, i32 0, i32 1, !dbg !219
  %19 = load i32, ptr %18, align 4, !dbg !219
  %20 = mul nsw i32 %16, %19, !dbg !220
  %21 = icmp slt i32 %15, %20, !dbg !221
  br i1 %21, label %22, label %45, !dbg !222

22:                                               ; preds = %14
  %23 = load ptr, ptr %3, align 8, !dbg !223
  %24 = getelementptr inbounds %struct.Image, ptr %23, i32 0, i32 2, !dbg !224
  %25 = load ptr, ptr %24, align 8, !dbg !224
  %26 = load i32, ptr %6, align 4, !dbg !225
  %27 = load ptr, ptr %3, align 8, !dbg !226
  %28 = getelementptr inbounds %struct.Image, ptr %27, i32 0, i32 0, !dbg !227
  %29 = load i32, ptr %28, align 8, !dbg !227
  %30 = load ptr, ptr %3, align 8, !dbg !228
  %31 = getelementptr inbounds %struct.Image, ptr %30, i32 0, i32 1, !dbg !229
  %32 = load i32, ptr %31, align 4, !dbg !229
  %33 = mul nsw i32 %29, %32, !dbg !230
  %34 = srem i32 %26, %33, !dbg !231
  %35 = sext i32 %34 to i64, !dbg !223
  %36 = getelementptr inbounds i8, ptr %25, i64 %35, !dbg !223
  %37 = load i8, ptr %36, align 1, !dbg !223
  %38 = load ptr, ptr %5, align 8, !dbg !232
  %39 = load i32, ptr %6, align 4, !dbg !233
  %40 = sext i32 %39 to i64, !dbg !232
  %41 = getelementptr inbounds i8, ptr %38, i64 %40, !dbg !232
  store i8 %37, ptr %41, align 1, !dbg !234
  br label %42, !dbg !232

42:                                               ; preds = %22
  %43 = load i32, ptr %6, align 4, !dbg !235
  %44 = add nsw i32 %43, 1, !dbg !235
  store i32 %44, ptr %6, align 4, !dbg !235
  br label %14, !dbg !236, !llvm.loop !237

45:                                               ; preds = %14
  %46 = load ptr, ptr %5, align 8, !dbg !240
  ret ptr %46, !dbg !241
}

; Function Attrs: allocsize(0)
declare ptr @malloc(i64 noundef) #5

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local noundef ptr @_Z4FindRSt6vectorI6ButtonEi(ptr noundef nonnull align 8 dereferenceable(24) %0, i32 noundef %1) #3 !dbg !242 {
  %3 = alloca ptr, align 8
  %4 = alloca i32, align 4
  %5 = alloca %struct.Button, align 4
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !246, metadata !DIExpression()), !dbg !247
  store i32 %1, ptr %4, align 4
  call void @llvm.dbg.declare(metadata ptr %4, metadata !248, metadata !DIExpression()), !dbg !249
  br label %6, !dbg !250

6:                                                ; preds = %12, %2
  %7 = load ptr, ptr %3, align 8, !dbg !251
  %8 = call noundef i64 @_ZNKSt6vectorI6ButtonE4sizeEv(ptr noundef nonnull align 8 dereferenceable(24) %7), !dbg !252
  %9 = load i32, ptr %4, align 4, !dbg !253
  %10 = sext i32 %9 to i64, !dbg !253
  %11 = icmp ule i64 %8, %10, !dbg !254
  br i1 %11, label %12, label %14, !dbg !250

12:                                               ; preds = %6
  %13 = load ptr, ptr %3, align 8, !dbg !255
  call void @llvm.memset.p0.i64(ptr align 4 %5, i8 0, i64 8, i1 false), !dbg !256
  call void @_ZNSt6vectorI6ButtonE9push_backERKS0_(ptr noundef nonnull align 8 dereferenceable(24) %13, ptr noundef nonnull align 4 dereferenceable(8) %5), !dbg !257
  br label %6, !dbg !250, !llvm.loop !258

14:                                               ; preds = %6
  %15 = load ptr, ptr %3, align 8, !dbg !260
  %16 = load i32, ptr %4, align 4, !dbg !261
  %17 = sext i32 %16 to i64, !dbg !261
  %18 = call noundef nonnull align 4 dereferenceable(8) ptr @_ZNSt6vectorI6ButtonEixEm(ptr noundef nonnull align 8 dereferenceable(24) %15, i64 noundef %17), !dbg !260
  ret ptr %18, !dbg !262
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local noundef i64 @_ZNKSt6vectorI6ButtonE4sizeEv(ptr noundef nonnull align 8 dereferenceable(24) %0) #0 comdat align 2 !dbg !263 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !264, metadata !DIExpression()), !dbg !266
  %3 = load ptr, ptr %2, align 8
  %4 = getelementptr inbounds %"class.std::vector", ptr %3, i32 0, i32 1, !dbg !267
  %5 = load i64, ptr %4, align 8, !dbg !267
  ret i64 %5, !dbg !268
}

; Function Attrs: mustprogress noinline optnone uwtable
define linkonce_odr dso_local void @_ZNSt6vectorI6ButtonE9push_backERKS0_(ptr noundef nonnull align 8 dereferenceable(24) %0, ptr noundef nonnull align 4 dereferenceable(8) %1) #3 comdat align 2 !dbg !269 {
  %3 = alloca ptr, align 8
  %4 = alloca ptr, align 8
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !270, metadata !DIExpression()), !dbg !272
  store ptr %1, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !273, metadata !DIExpression()), !dbg !274
  %5 = load ptr, ptr %3, align 8
  call void @_ZNSt6vectorI6ButtonE4growEv(ptr noundef nonnull align 8 dereferenceable(24) %5), !dbg !275
  %6 = load ptr, ptr %4, align 8, !dbg !276
  %7 = getelementptr inbounds %"class.std::vector", ptr %5, i32 0, i32 0, !dbg !277
  %8 = load ptr, ptr %7, align 8, !dbg !277
  %9 = getelementptr inbounds %"class.std::vector", ptr %5, i32 0, i32 1, !dbg !278
  %10 = load i64, ptr %9, align 8, !dbg !279
  %11 = add i64 %10, 1, !dbg !279
  store i64 %11, ptr %9, align 8, !dbg !279
  %12 = getelementptr inbounds %struct.Button, ptr %8, i64 %10, !dbg !277
  call void @llvm.memcpy.p0.p0.i64(ptr align 4 %12, ptr align 4 %6, i64 8, i1 false), !dbg !280
  ret void, !dbg !281
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local noundef nonnull align 4 dereferenceable(8) ptr @_ZNSt6vectorI6ButtonEixEm(ptr noundef nonnull align 8 dereferenceable(24) %0, i64 noundef %1) #0 comdat align 2 !dbg !282 {
  %3 = alloca ptr, align 8
  %4 = alloca i64, align 8
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !283, metadata !DIExpression()), !dbg !284
  store i64 %1, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !285, metadata !DIExpression()), !dbg !286
  %5 = load ptr, ptr %3, align 8
  %6 = getelementptr inbounds %"class.std::vector", ptr %5, i32 0, i32 0, !dbg !287
  %7 = load ptr, ptr %6, align 8, !dbg !287
  %8 = load i64, ptr %4, align 8, !dbg !288
  %9 = getelementptr inbounds %struct.Button, ptr %7, i64 %8, !dbg !287
  ret ptr %9, !dbg !289
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define dso_local noundef ptr @_Z4WordPPKc(ptr noundef %0) #0 !dbg !290 {
  %2 = alloca ptr, align 8
  %3 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !294, metadata !DIExpression()), !dbg !295
  call void @llvm.dbg.declare(metadata ptr %3, metadata !296, metadata !DIExpression()), !dbg !297
  %4 = load ptr, ptr %2, align 8, !dbg !298
  %5 = load ptr, ptr %4, align 8, !dbg !299
  store ptr %5, ptr %3, align 8, !dbg !297
  br label %6, !dbg !300

6:                                                ; preds = %19, %1
  %7 = load ptr, ptr %2, align 8, !dbg !301
  %8 = load ptr, ptr %7, align 8, !dbg !302
  %9 = load i8, ptr %8, align 1, !dbg !303
  %10 = icmp ne i8 %9, 0, !dbg !303
  br i1 %10, label %11, label %17, !dbg !304

11:                                               ; preds = %6
  %12 = load ptr, ptr %2, align 8, !dbg !305
  %13 = load ptr, ptr %12, align 8, !dbg !306
  %14 = load i8, ptr %13, align 1, !dbg !307
  %15 = sext i8 %14 to i32, !dbg !307
  %16 = icmp ne i32 %15, 32, !dbg !308
  br label %17

17:                                               ; preds = %11, %6
  %18 = phi i1 [ false, %6 ], [ %16, %11 ], !dbg !309
  br i1 %18, label %19, label %23, !dbg !300

19:                                               ; preds = %17
  %20 = load ptr, ptr %2, align 8, !dbg !310
  %21 = load ptr, ptr %20, align 8, !dbg !311
  %22 = getelementptr inbounds i8, ptr %21, i32 1, !dbg !311
  store ptr %22, ptr %20, align 8, !dbg !311
  br label %6, !dbg !300, !llvm.loop !312

23:                                               ; preds = %17
  %24 = load ptr, ptr %3, align 8, !dbg !313
  ret ptr %24, !dbg !314
}

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local noundef i32 @_Z3usev() #3 personality ptr @__gxx_personality_v0 !dbg !315 {
  %1 = alloca %class.Arena, align 8
  %2 = alloca ptr, align 8
  %3 = alloca i32, align 4
  %4 = alloca ptr, align 8
  %5 = alloca ptr, align 8
  %6 = alloca %class.NodeList, align 8
  %7 = alloca %class.Sounds, align 8
  %8 = alloca %class.Ring, align 4
  %9 = alloca %class.Menu, align 8
  %10 = alloca %"class.std::vector", align 8
  %11 = alloca ptr, align 8
  %12 = alloca %struct.Unpacker, align 8
  %13 = alloca %struct.Image, align 8
  call void @llvm.dbg.declare(metadata ptr %1, metadata !318, metadata !DIExpression()), !dbg !319
  call void @_ZN5ArenaC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %1), !dbg !319
  %14 = invoke noundef ptr @_ZN5Arena4TakeEj(ptr noundef nonnull align 8 dereferenceable(24) %1, i32 noundef 8)
          to label %15 unwind label %52, !dbg !320

15:                                               ; preds = %0
  invoke void @_ZN5Arena5ResetEv(ptr noundef nonnull align 8 dereferenceable(24) %1)
          to label %16 unwind label %52, !dbg !321

16:                                               ; preds = %15
  call void @llvm.dbg.declare(metadata ptr %4, metadata !322, metadata !DIExpression()), !dbg !324
  %17 = call noundef ptr @_ZN6PlayernwEmi(i64 noundef 8, i32 noundef 3), !dbg !325, !heapallocsite !166
  store ptr %17, ptr %4, align 8, !dbg !324
  %18 = load ptr, ptr %4, align 8, !dbg !326
  %19 = icmp eq ptr %18, null, !dbg !327
  br i1 %19, label %21, label %20, !dbg !327

20:                                               ; preds = %16
  call void @_ZN6PlayerdlEPv(ptr noundef %18) #9, !dbg !327
  br label %21, !dbg !327

21:                                               ; preds = %20, %16
  call void @llvm.dbg.declare(metadata ptr %5, metadata !328, metadata !DIExpression()), !dbg !337
  %22 = invoke noundef ptr @_ZN6EntitynwEm(i64 noundef 4)
          to label %23 unwind label %52, !dbg !338, !heapallocsite !330

23:                                               ; preds = %21
  store ptr %22, ptr %5, align 8, !dbg !337
  %24 = load ptr, ptr %5, align 8, !dbg !339
  %25 = icmp eq ptr %24, null, !dbg !340
  br i1 %25, label %27, label %26, !dbg !340

26:                                               ; preds = %23
  call void @_ZN6EntitydlEPv(ptr noundef %24) #9, !dbg !340
  br label %27, !dbg !340

27:                                               ; preds = %26, %23
  call void @llvm.dbg.declare(metadata ptr %6, metadata !341, metadata !DIExpression()), !dbg !357
  %28 = invoke noundef ptr @_ZN8NodeList3GetEv(ptr noundef nonnull align 8 dereferenceable(8) %6)
          to label %29 unwind label %52, !dbg !358

29:                                               ; preds = %27
  invoke void @_ZN8NodeList3PutEP4Node(ptr noundef nonnull align 8 dereferenceable(8) %6, ptr noundef %28)
          to label %30 unwind label %52, !dbg !359

30:                                               ; preds = %29
  call void @llvm.dbg.declare(metadata ptr %7, metadata !360, metadata !DIExpression()), !dbg !361
  invoke void @_ZN6SoundsC2Ev(ptr noundef nonnull align 8 dereferenceable(28) %7)
          to label %31 unwind label %52, !dbg !361

31:                                               ; preds = %30
  %32 = invoke noundef ptr @_ZN6Sounds11AllocSampleEv(ptr noundef nonnull align 8 dereferenceable(28) %7)
          to label %33 unwind label %52, !dbg !362

33:                                               ; preds = %31
  invoke void @_ZN6Sounds10FreeSampleEi(ptr noundef nonnull align 8 dereferenceable(28) %7, i32 noundef 1)
          to label %34 unwind label %52, !dbg !363

34:                                               ; preds = %33
  call void @llvm.dbg.declare(metadata ptr %8, metadata !364, metadata !DIExpression()), !dbg !376
  %35 = invoke noundef ptr @_ZN4Ring8AllocateEj(ptr noundef nonnull align 4 dereferenceable(1028) %8, i32 noundef 4)
          to label %36 unwind label %52, !dbg !377

36:                                               ; preds = %34
  call void @llvm.dbg.declare(metadata ptr %9, metadata !378, metadata !DIExpression()), !dbg !379
  invoke void @_ZN4MenuC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %9)
          to label %37 unwind label %52, !dbg !379

37:                                               ; preds = %36
  %38 = invoke noundef ptr @_ZN4Menu9NewButtonEv(ptr noundef nonnull align 8 dereferenceable(24) %9)
          to label %39 unwind label %52, !dbg !380

39:                                               ; preds = %37
  invoke void @_ZN4Menu5ClearEv(ptr noundef nonnull align 8 dereferenceable(24) %9)
          to label %40 unwind label %52, !dbg !381

40:                                               ; preds = %39
  call void @llvm.dbg.declare(metadata ptr %10, metadata !382, metadata !DIExpression()), !dbg !383
  invoke void @_ZNSt6vectorI6ButtonEC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %10)
          to label %41 unwind label %52, !dbg !383

41:                                               ; preds = %40
  %42 = invoke noundef ptr @_Z4FindRSt6vectorI6ButtonEi(ptr noundef nonnull align 8 dereferenceable(24) %10, i32 noundef 2)
          to label %43 unwind label %52, !dbg !384

43:                                               ; preds = %41
  call void @llvm.dbg.declare(metadata ptr %11, metadata !385, metadata !DIExpression()), !dbg !386
  %44 = invoke noundef ptr @_Z8Describei(i32 noundef 4)
          to label %45 unwind label %52, !dbg !387

45:                                               ; preds = %43
  store ptr %44, ptr %11, align 8, !dbg !386
  %46 = call noundef ptr @_Z4WordPPKc(ptr noundef %11), !dbg !388
  call void @llvm.dbg.declare(metadata ptr %12, metadata !389, metadata !DIExpression()), !dbg !401
  call void @llvm.memset.p0.i64(ptr align 8 %12, i8 0, i64 16, i1 false), !dbg !401
  %47 = invoke noundef ptr @_ZN8Unpacker3RawEi(ptr noundef nonnull align 8 dereferenceable(16) %12, i32 noundef 4)
          to label %48 unwind label %52, !dbg !402

48:                                               ; preds = %45
  call void @llvm.dbg.declare(metadata ptr %13, metadata !403, metadata !DIExpression()), !dbg !404
  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %13, ptr align 8 @__const._Z3usev.image, i64 16, i1 false), !dbg !404
  %49 = invoke noundef ptr @_Z6ResizePK5Imagei(ptr noundef %13, i32 noundef 2)
          to label %50 unwind label %52, !dbg !405

50:                                               ; preds = %48
  invoke void @free(ptr noundef %49)
          to label %51 unwind label %52, !dbg !406

51:                                               ; preds = %50
  call void @_ZN5ArenaD2Ev(ptr noundef nonnull align 8 dereferenceable(24) %1) #9, !dbg !407
  ret i32 0, !dbg !407

52:                                               ; preds = %50, %48, %45, %43, %41, %40, %39, %37, %36, %34, %33, %31, %30, %29, %27, %21, %15, %0
  %53 = landingpad { ptr, i32 }
          cleanup, !dbg !407
  %54 = extractvalue { ptr, i32 } %53, 0, !dbg !407
  store ptr %54, ptr %2, align 8, !dbg !407
  %55 = extractvalue { ptr, i32 } %53, 1, !dbg !407
  store i32 %55, ptr %3, align 4, !dbg !407
  call void @_ZN5ArenaD2Ev(ptr noundef nonnull align 8 dereferenceable(24) %1) #9, !dbg !407
  br label %56, !dbg !407

56:                                               ; preds = %52
  %57 = load ptr, ptr %2, align 8, !dbg !407
  %58 = load i32, ptr %3, align 4, !dbg !407
  %59 = insertvalue { ptr, i32 } poison, ptr %57, 0, !dbg !407
  %60 = insertvalue { ptr, i32 } %59, i32 %58, 1, !dbg !407
  resume { ptr, i32 } %60, !dbg !407
}

; Function Attrs: mustprogress noinline optnone uwtable
define linkonce_odr dso_local void @_ZN5ArenaC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %0) unnamed_addr #3 comdat align 2 !dbg !408 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !409, metadata !DIExpression()), !dbg !411
  %3 = load ptr, ptr %2, align 8
  %4 = getelementptr inbounds %class.Arena, ptr %3, i32 0, i32 0, !dbg !412
  %5 = call ptr @malloc(i64 noundef 4096) #8, !dbg !413
  store ptr %5, ptr %4, align 8, !dbg !412
  %6 = getelementptr inbounds %class.Arena, ptr %3, i32 0, i32 1, !dbg !414
  %7 = getelementptr inbounds %class.Arena, ptr %3, i32 0, i32 0, !dbg !415
  %8 = load ptr, ptr %7, align 8, !dbg !415
  store ptr %8, ptr %6, align 8, !dbg !414
  %9 = getelementptr inbounds %class.Arena, ptr %3, i32 0, i32 2, !dbg !416
  %10 = getelementptr inbounds %class.Arena, ptr %3, i32 0, i32 0, !dbg !417
  %11 = load ptr, ptr %10, align 8, !dbg !417
  %12 = getelementptr inbounds i8, ptr %11, i64 4096, !dbg !418
  store ptr %12, ptr %9, align 8, !dbg !416
  ret void, !dbg !419
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local noundef ptr @_ZN5Arena4TakeEj(ptr noundef nonnull align 8 dereferenceable(24) %0, i32 noundef %1) #0 comdat align 2 !dbg !420 {
  %3 = alloca ptr, align 8
  %4 = alloca ptr, align 8
  %5 = alloca i32, align 4
  %6 = alloca ptr, align 8
  store ptr %0, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !421, metadata !DIExpression()), !dbg !422
  store i32 %1, ptr %5, align 4
  call void @llvm.dbg.declare(metadata ptr %5, metadata !423, metadata !DIExpression()), !dbg !424
  %7 = load ptr, ptr %4, align 8
  %8 = getelementptr inbounds %class.Arena, ptr %7, i32 0, i32 1, !dbg !425
  %9 = load ptr, ptr %8, align 8, !dbg !425
  %10 = load i32, ptr %5, align 4, !dbg !427
  %11 = zext i32 %10 to i64, !dbg !428
  %12 = getelementptr inbounds i8, ptr %9, i64 %11, !dbg !428
  %13 = getelementptr inbounds %class.Arena, ptr %7, i32 0, i32 2, !dbg !429
  %14 = load ptr, ptr %13, align 8, !dbg !429
  %15 = icmp ugt ptr %12, %14, !dbg !430
  br i1 %15, label %16, label %17, !dbg !431

16:                                               ; preds = %2
  store ptr null, ptr %3, align 8, !dbg !432
  br label %26, !dbg !432

17:                                               ; preds = %2
  call void @llvm.dbg.declare(metadata ptr %6, metadata !433, metadata !DIExpression()), !dbg !434
  %18 = getelementptr inbounds %class.Arena, ptr %7, i32 0, i32 1, !dbg !435
  %19 = load ptr, ptr %18, align 8, !dbg !435
  store ptr %19, ptr %6, align 8, !dbg !434
  %20 = load i32, ptr %5, align 4, !dbg !436
  %21 = getelementptr inbounds %class.Arena, ptr %7, i32 0, i32 1, !dbg !437
  %22 = load ptr, ptr %21, align 8, !dbg !438
  %23 = zext i32 %20 to i64, !dbg !438
  %24 = getelementptr inbounds i8, ptr %22, i64 %23, !dbg !438
  store ptr %24, ptr %21, align 8, !dbg !438
  %25 = load ptr, ptr %6, align 8, !dbg !439
  store ptr %25, ptr %3, align 8, !dbg !440
  br label %26, !dbg !440

26:                                               ; preds = %17, %16
  %27 = load ptr, ptr %3, align 8, !dbg !441
  ret ptr %27, !dbg !441
}

declare i32 @__gxx_personality_v0(...)

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN5Arena5ResetEv(ptr noundef nonnull align 8 dereferenceable(24) %0) #0 comdat align 2 !dbg !442 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !443, metadata !DIExpression()), !dbg !444
  %3 = load ptr, ptr %2, align 8
  %4 = getelementptr inbounds %class.Arena, ptr %3, i32 0, i32 0, !dbg !445
  %5 = load ptr, ptr %4, align 8, !dbg !445
  %6 = getelementptr inbounds %class.Arena, ptr %3, i32 0, i32 1, !dbg !446
  store ptr %5, ptr %6, align 8, !dbg !447
  ret void, !dbg !448
}

; Function Attrs: mustprogress noinline optnone uwtable
define linkonce_odr dso_local noundef ptr @_ZN6EntitynwEm(i64 noundef %0) #3 comdat align 2 !dbg !449 {
  %2 = alloca i64, align 8
  %3 = alloca ptr, align 8
  store i64 %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !450, metadata !DIExpression()), !dbg !451
  call void @llvm.dbg.declare(metadata ptr %3, metadata !452, metadata !DIExpression()), !dbg !453
  %4 = load i64, ptr %2, align 8, !dbg !454
  %5 = call ptr @malloc(i64 noundef %4) #8, !dbg !455
  store ptr %5, ptr %3, align 8, !dbg !453
  %6 = load ptr, ptr %3, align 8, !dbg !456
  %7 = load i64, ptr %2, align 8, !dbg !457
  call void @llvm.memset.p0.i64(ptr align 1 %6, i8 0, i64 %7, i1 false), !dbg !458
  %8 = load ptr, ptr %3, align 8, !dbg !459
  ret ptr %8, !dbg !460
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN6EntitydlEPv(ptr noundef %0) #0 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !461 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !462, metadata !DIExpression()), !dbg !463
  %3 = load ptr, ptr %2, align 8, !dbg !464
  invoke void @free(ptr noundef %3)
          to label %4 unwind label %5, !dbg !465

4:                                                ; preds = %1
  ret void, !dbg !466

5:                                                ; preds = %1
  %6 = landingpad { ptr, i32 }
          catch ptr null, !dbg !465
  %7 = extractvalue { ptr, i32 } %6, 0, !dbg !465
  call void @__clang_call_terminate(ptr %7) #10, !dbg !465
  unreachable, !dbg !465
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN8NodeList3PutEP4Node(ptr noundef nonnull align 8 dereferenceable(8) %0, ptr noundef %1) #0 comdat align 2 !dbg !467 {
  %3 = alloca ptr, align 8
  %4 = alloca ptr, align 8
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !468, metadata !DIExpression()), !dbg !470
  store ptr %1, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !471, metadata !DIExpression()), !dbg !472
  %5 = load ptr, ptr %3, align 8
  %6 = getelementptr inbounds %class.NodeList, ptr %5, i32 0, i32 0, !dbg !473
  %7 = load ptr, ptr %6, align 8, !dbg !473
  %8 = load ptr, ptr %4, align 8, !dbg !474
  %9 = getelementptr inbounds %struct.Node, ptr %8, i32 0, i32 0, !dbg !475
  store ptr %7, ptr %9, align 8, !dbg !476
  %10 = load ptr, ptr %4, align 8, !dbg !477
  %11 = getelementptr inbounds %class.NodeList, ptr %5, i32 0, i32 0, !dbg !478
  store ptr %10, ptr %11, align 8, !dbg !479
  ret void, !dbg !480
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local noundef ptr @_ZN8NodeList3GetEv(ptr noundef nonnull align 8 dereferenceable(8) %0) #0 comdat align 2 !dbg !481 {
  %2 = alloca ptr, align 8
  %3 = alloca ptr, align 8
  %4 = alloca ptr, align 8
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !482, metadata !DIExpression()), !dbg !483
  %5 = load ptr, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !484, metadata !DIExpression()), !dbg !485
  %6 = getelementptr inbounds %class.NodeList, ptr %5, i32 0, i32 0, !dbg !486
  %7 = load ptr, ptr %6, align 8, !dbg !486
  store ptr %7, ptr %4, align 8, !dbg !485
  %8 = load ptr, ptr %4, align 8, !dbg !487
  %9 = icmp ne ptr %8, null, !dbg !487
  br i1 %9, label %11, label %10, !dbg !489

10:                                               ; preds = %1
  store ptr null, ptr %2, align 8, !dbg !490
  br label %17, !dbg !490

11:                                               ; preds = %1
  %12 = load ptr, ptr %4, align 8, !dbg !491
  %13 = getelementptr inbounds %struct.Node, ptr %12, i32 0, i32 0, !dbg !492
  %14 = load ptr, ptr %13, align 8, !dbg !492
  %15 = getelementptr inbounds %class.NodeList, ptr %5, i32 0, i32 0, !dbg !493
  store ptr %14, ptr %15, align 8, !dbg !494
  %16 = load ptr, ptr %4, align 8, !dbg !495
  store ptr %16, ptr %2, align 8, !dbg !496
  br label %17, !dbg !496

17:                                               ; preds = %11, %10
  %18 = load ptr, ptr %2, align 8, !dbg !497
  ret ptr %18, !dbg !497
}

; Function Attrs: mustprogress noinline optnone uwtable
define linkonce_odr dso_local void @_ZN6SoundsC2Ev(ptr noundef nonnull align 8 dereferenceable(28) %0) unnamed_addr #3 comdat align 2 !dbg !498 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !502, metadata !DIExpression()), !dbg !504
  %3 = load ptr, ptr %2, align 8
  %4 = getelementptr inbounds %class.Sounds, ptr %3, i32 0, i32 0, !dbg !505
  call void @_ZNSt6vectorI6SampleEC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %4), !dbg !505
  ret void, !dbg !505
}

; Function Attrs: mustprogress noinline optnone uwtable
define linkonce_odr dso_local noundef ptr @_ZN6Sounds11AllocSampleEv(ptr noundef nonnull align 8 dereferenceable(28) %0) #3 comdat align 2 !dbg !506 {
  %2 = alloca ptr, align 8
  %3 = alloca ptr, align 8
  %4 = alloca ptr, align 8
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !507, metadata !DIExpression()), !dbg !508
  %5 = load ptr, ptr %3, align 8
  %6 = getelementptr inbounds %class.Sounds, ptr %5, i32 0, i32 1, !dbg !509
  %7 = load i32, ptr %6, align 8, !dbg !509
  %8 = icmp slt i32 %7, 0, !dbg !511
  br i1 %8, label %9, label %10, !dbg !512

9:                                                ; preds = %1
  store ptr null, ptr %2, align 8, !dbg !513
  br label %21, !dbg !513

10:                                               ; preds = %1
  call void @llvm.dbg.declare(metadata ptr %4, metadata !514, metadata !DIExpression()), !dbg !515
  %11 = getelementptr inbounds %class.Sounds, ptr %5, i32 0, i32 0, !dbg !516
  %12 = getelementptr inbounds %class.Sounds, ptr %5, i32 0, i32 1, !dbg !517
  %13 = load i32, ptr %12, align 8, !dbg !517
  %14 = sext i32 %13 to i64, !dbg !517
  %15 = call noundef nonnull align 8 dereferenceable(16) ptr @_ZNSt6vectorI6SampleEixEm(ptr noundef nonnull align 8 dereferenceable(24) %11, i64 noundef %14), !dbg !516
  store ptr %15, ptr %4, align 8, !dbg !515
  %16 = load ptr, ptr %4, align 8, !dbg !518
  %17 = getelementptr inbounds %struct.Sample, ptr %16, i32 0, i32 1, !dbg !519
  %18 = load i32, ptr %17, align 8, !dbg !519
  %19 = getelementptr inbounds %class.Sounds, ptr %5, i32 0, i32 1, !dbg !520
  store i32 %18, ptr %19, align 8, !dbg !521
  %20 = load ptr, ptr %4, align 8, !dbg !522
  store ptr %20, ptr %2, align 8, !dbg !523
  br label %21, !dbg !523

21:                                               ; preds = %10, %9
  %22 = load ptr, ptr %2, align 8, !dbg !524
  ret ptr %22, !dbg !524
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN6Sounds10FreeSampleEi(ptr noundef nonnull align 8 dereferenceable(28) %0, i32 noundef %1) #0 comdat align 2 !dbg !525 {
  %3 = alloca ptr, align 8
  %4 = alloca i32, align 4
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !526, metadata !DIExpression()), !dbg !527
  store i32 %1, ptr %4, align 4
  call void @llvm.dbg.declare(metadata ptr %4, metadata !528, metadata !DIExpression()), !dbg !529
  %5 = load ptr, ptr %3, align 8
  %6 = getelementptr inbounds %class.Sounds, ptr %5, i32 0, i32 1, !dbg !530
  %7 = load i32, ptr %6, align 8, !dbg !530
  %8 = getelementptr inbounds %class.Sounds, ptr %5, i32 0, i32 0, !dbg !531
  %9 = load i32, ptr %4, align 4, !dbg !532
  %10 = sext i32 %9 to i64, !dbg !532
  %11 = call noundef nonnull align 8 dereferenceable(16) ptr @_ZNSt6vectorI6SampleEixEm(ptr noundef nonnull align 8 dereferenceable(24) %8, i64 noundef %10), !dbg !531
  %12 = getelementptr inbounds %struct.Sample, ptr %11, i32 0, i32 1, !dbg !533
  store i32 %7, ptr %12, align 8, !dbg !534
  %13 = load i32, ptr %4, align 4, !dbg !535
  %14 = getelementptr inbounds %class.Sounds, ptr %5, i32 0, i32 1, !dbg !536
  store i32 %13, ptr %14, align 8, !dbg !537
  ret void, !dbg !538
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local noundef ptr @_ZN4Ring8AllocateEj(ptr noundef nonnull align 4 dereferenceable(1028) %0, i32 noundef %1) #0 comdat align 2 !dbg !539 {
  %3 = alloca ptr, align 8
  %4 = alloca i32, align 4
  %5 = alloca ptr, align 8
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !540, metadata !DIExpression()), !dbg !542
  store i32 %1, ptr %4, align 4
  call void @llvm.dbg.declare(metadata ptr %4, metadata !543, metadata !DIExpression()), !dbg !544
  %6 = load ptr, ptr %3, align 8
  %7 = getelementptr inbounds %class.Ring, ptr %6, i32 0, i32 1, !dbg !545
  %8 = load i32, ptr %7, align 4, !dbg !545
  %9 = load i32, ptr %4, align 4, !dbg !547
  %10 = add i32 %8, %9, !dbg !548
  %11 = zext i32 %10 to i64, !dbg !545
  %12 = icmp ugt i64 %11, 1024, !dbg !549
  br i1 %12, label %13, label %15, !dbg !550

13:                                               ; preds = %2
  %14 = getelementptr inbounds %class.Ring, ptr %6, i32 0, i32 1, !dbg !551
  store i32 0, ptr %14, align 4, !dbg !552
  br label %15, !dbg !551

15:                                               ; preds = %13, %2
  call void @llvm.dbg.declare(metadata ptr %5, metadata !553, metadata !DIExpression()), !dbg !554
  %16 = getelementptr inbounds %class.Ring, ptr %6, i32 0, i32 0, !dbg !555
  %17 = getelementptr inbounds [1024 x i8], ptr %16, i64 0, i64 0, !dbg !555
  %18 = getelementptr inbounds %class.Ring, ptr %6, i32 0, i32 1, !dbg !556
  %19 = load i32, ptr %18, align 4, !dbg !556
  %20 = zext i32 %19 to i64, !dbg !557
  %21 = getelementptr inbounds i8, ptr %17, i64 %20, !dbg !557
  store ptr %21, ptr %5, align 8, !dbg !554
  %22 = load i32, ptr %4, align 4, !dbg !558
  %23 = getelementptr inbounds %class.Ring, ptr %6, i32 0, i32 1, !dbg !559
  %24 = load i32, ptr %23, align 4, !dbg !560
  %25 = add i32 %24, %22, !dbg !560
  store i32 %25, ptr %23, align 4, !dbg !560
  %26 = load ptr, ptr %5, align 8, !dbg !561
  ret ptr %26, !dbg !562
}

; Function Attrs: mustprogress noinline optnone uwtable
define linkonce_odr dso_local void @_ZN4MenuC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %0) unnamed_addr #3 comdat align 2 !dbg !563 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !565, metadata !DIExpression()), !dbg !567
  %3 = load ptr, ptr %2, align 8
  %4 = getelementptr inbounds %class.Menu, ptr %3, i32 0, i32 0, !dbg !568
  call void @_ZNSt6vectorI6ButtonEC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %4), !dbg !568
  ret void, !dbg !568
}

; Function Attrs: mustprogress noinline optnone uwtable
define linkonce_odr dso_local noundef ptr @_ZN4Menu9NewButtonEv(ptr noundef nonnull align 8 dereferenceable(24) %0) #3 comdat align 2 !dbg !569 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !570, metadata !DIExpression()), !dbg !571
  %3 = load ptr, ptr %2, align 8
  %4 = getelementptr inbounds %class.Menu, ptr %3, i32 0, i32 0, !dbg !572
  %5 = call noundef nonnull align 4 dereferenceable(8) ptr @_ZNSt6vectorI6ButtonE12emplace_backEv(ptr noundef nonnull align 8 dereferenceable(24) %4), !dbg !573
  %6 = getelementptr inbounds %class.Menu, ptr %3, i32 0, i32 0, !dbg !574
  %7 = call noundef nonnull align 4 dereferenceable(8) ptr @_ZNSt6vectorI6ButtonE4backEv(ptr noundef nonnull align 8 dereferenceable(24) %6), !dbg !575
  ret ptr %7, !dbg !576
}

; Function Attrs: mustprogress noinline optnone uwtable
define linkonce_odr dso_local void @_ZN4Menu5ClearEv(ptr noundef nonnull align 8 dereferenceable(24) %0) #3 comdat align 2 !dbg !577 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !578, metadata !DIExpression()), !dbg !579
  %3 = load ptr, ptr %2, align 8
  %4 = getelementptr inbounds %class.Menu, ptr %3, i32 0, i32 0, !dbg !580
  call void @_ZNSt6vectorI6ButtonE5clearEv(ptr noundef nonnull align 8 dereferenceable(24) %4), !dbg !581
  ret void, !dbg !582
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZNSt6vectorI6ButtonEC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %0) unnamed_addr #0 comdat align 2 !dbg !583 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !584, metadata !DIExpression()), !dbg !585
  %3 = load ptr, ptr %2, align 8
  %4 = getelementptr inbounds %"class.std::vector", ptr %3, i32 0, i32 0, !dbg !586
  store ptr null, ptr %4, align 8, !dbg !586
  %5 = getelementptr inbounds %"class.std::vector", ptr %3, i32 0, i32 1, !dbg !587
  store i64 0, ptr %5, align 8, !dbg !587
  %6 = getelementptr inbounds %"class.std::vector", ptr %3, i32 0, i32 2, !dbg !588
  store i64 0, ptr %6, align 8, !dbg !588
  ret void, !dbg !589
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local noundef ptr @_ZN8Unpacker3RawEi(ptr noundef nonnull align 8 dereferenceable(16) %0, i32 noundef %1) #0 comdat align 2 !dbg !590 {
  %3 = alloca ptr, align 8
  %4 = alloca ptr, align 8
  %5 = alloca i32, align 4
  %6 = alloca ptr, align 8
  store ptr %0, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !591, metadata !DIExpression()), !dbg !593
  store i32 %1, ptr %5, align 4
  call void @llvm.dbg.declare(metadata ptr %5, metadata !594, metadata !DIExpression()), !dbg !595
  %7 = load ptr, ptr %4, align 8
  %8 = getelementptr inbounds %struct.Unpacker, ptr %7, i32 0, i32 1, !dbg !596
  %9 = load i32, ptr %8, align 8, !dbg !596
  %10 = load i32, ptr %5, align 4, !dbg !598
  %11 = add nsw i32 %9, %10, !dbg !599
  %12 = getelementptr inbounds %struct.Unpacker, ptr %7, i32 0, i32 2, !dbg !600
  %13 = load i32, ptr %12, align 4, !dbg !600
  %14 = icmp sgt i32 %11, %13, !dbg !601
  br i1 %14, label %15, label %16, !dbg !602

15:                                               ; preds = %2
  store ptr null, ptr %3, align 8, !dbg !603
  br label %28, !dbg !603

16:                                               ; preds = %2
  call void @llvm.dbg.declare(metadata ptr %6, metadata !604, metadata !DIExpression()), !dbg !605
  %17 = getelementptr inbounds %struct.Unpacker, ptr %7, i32 0, i32 0, !dbg !606
  %18 = load ptr, ptr %17, align 8, !dbg !606
  %19 = getelementptr inbounds %struct.Unpacker, ptr %7, i32 0, i32 1, !dbg !607
  %20 = load i32, ptr %19, align 8, !dbg !607
  %21 = sext i32 %20 to i64, !dbg !608
  %22 = getelementptr inbounds i8, ptr %18, i64 %21, !dbg !608
  store ptr %22, ptr %6, align 8, !dbg !605
  %23 = load i32, ptr %5, align 4, !dbg !609
  %24 = getelementptr inbounds %struct.Unpacker, ptr %7, i32 0, i32 1, !dbg !610
  %25 = load i32, ptr %24, align 8, !dbg !611
  %26 = add nsw i32 %25, %23, !dbg !611
  store i32 %26, ptr %24, align 8, !dbg !611
  %27 = load ptr, ptr %6, align 8, !dbg !612
  store ptr %27, ptr %3, align 8, !dbg !613
  br label %28, !dbg !613

28:                                               ; preds = %16, %15
  %29 = load ptr, ptr %3, align 8, !dbg !614
  ret ptr %29, !dbg !614
}

; Function Attrs: nocallback nofree nounwind willreturn memory(argmem: readwrite)
declare void @llvm.memcpy.p0.p0.i64(ptr noalias nocapture writeonly, ptr noalias nocapture readonly, i64, i1 immarg) #6

declare void @free(ptr noundef) #4

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN5ArenaD2Ev(ptr noundef nonnull align 8 dereferenceable(24) %0) unnamed_addr #0 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !615 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !616, metadata !DIExpression()), !dbg !617
  %3 = load ptr, ptr %2, align 8
  %4 = getelementptr inbounds %class.Arena, ptr %3, i32 0, i32 0, !dbg !618
  %5 = load ptr, ptr %4, align 8, !dbg !618
  invoke void @free(ptr noundef %5)
          to label %6 unwind label %7, !dbg !620

6:                                                ; preds = %1
  ret void, !dbg !621

7:                                                ; preds = %1
  %8 = landingpad { ptr, i32 }
          catch ptr null, !dbg !620
  %9 = extractvalue { ptr, i32 } %8, 0, !dbg !620
  call void @__clang_call_terminate(ptr %9) #10, !dbg !620
  unreachable, !dbg !620
}

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local void @_Z11use_numbersR10Containers(ptr noundef nonnull align 8 dereferenceable(28) %0) #3 !dbg !622 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !637, metadata !DIExpression()), !dbg !638
  %3 = load ptr, ptr %2, align 8, !dbg !639
  %4 = load ptr, ptr %2, align 8, !dbg !640
  %5 = call noundef i32 @_ZN10Containers15CreateContainerEv(ptr noundef nonnull align 8 dereferenceable(28) %4), !dbg !641
  call void @_ZN10Containers15DeleteContainerEi(ptr noundef nonnull align 8 dereferenceable(28) %3, i32 noundef %5), !dbg !642
  ret void, !dbg !643
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN10Containers15DeleteContainerEi(ptr noundef nonnull align 8 dereferenceable(28) %0, i32 noundef %1) #0 comdat align 2 !dbg !644 {
  %3 = alloca ptr, align 8
  %4 = alloca i32, align 4
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !645, metadata !DIExpression()), !dbg !647
  store i32 %1, ptr %4, align 4
  call void @llvm.dbg.declare(metadata ptr %4, metadata !648, metadata !DIExpression()), !dbg !649
  %5 = load ptr, ptr %3, align 8
  %6 = getelementptr inbounds %class.Containers, ptr %5, i32 0, i32 1, !dbg !650
  %7 = load i32, ptr %6, align 8, !dbg !650
  %8 = getelementptr inbounds %class.Containers, ptr %5, i32 0, i32 0, !dbg !651
  %9 = load i32, ptr %4, align 4, !dbg !652
  %10 = sext i32 %9 to i64, !dbg !652
  %11 = call noundef nonnull align 8 dereferenceable(16) ptr @_ZNSt6vectorI6SampleEixEm(ptr noundef nonnull align 8 dereferenceable(24) %8, i64 noundef %10), !dbg !651
  %12 = getelementptr inbounds %struct.Sample, ptr %11, i32 0, i32 1, !dbg !653
  store i32 %7, ptr %12, align 8, !dbg !654
  %13 = load i32, ptr %4, align 4, !dbg !655
  %14 = getelementptr inbounds %class.Containers, ptr %5, i32 0, i32 1, !dbg !656
  store i32 %13, ptr %14, align 8, !dbg !657
  ret void, !dbg !658
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local noundef i32 @_ZN10Containers15CreateContainerEv(ptr noundef nonnull align 8 dereferenceable(28) %0) #0 comdat align 2 !dbg !659 {
  %2 = alloca i32, align 4
  %3 = alloca ptr, align 8
  %4 = alloca i32, align 4
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !660, metadata !DIExpression()), !dbg !661
  %5 = load ptr, ptr %3, align 8
  %6 = getelementptr inbounds %class.Containers, ptr %5, i32 0, i32 1, !dbg !662
  %7 = load i32, ptr %6, align 8, !dbg !662
  %8 = icmp slt i32 %7, 0, !dbg !664
  br i1 %8, label %9, label %10, !dbg !665

9:                                                ; preds = %1
  store i32 -1, ptr %2, align 4, !dbg !666
  br label %21, !dbg !666

10:                                               ; preds = %1
  call void @llvm.dbg.declare(metadata ptr %4, metadata !667, metadata !DIExpression()), !dbg !668
  %11 = getelementptr inbounds %class.Containers, ptr %5, i32 0, i32 1, !dbg !669
  %12 = load i32, ptr %11, align 8, !dbg !669
  store i32 %12, ptr %4, align 4, !dbg !668
  %13 = getelementptr inbounds %class.Containers, ptr %5, i32 0, i32 0, !dbg !670
  %14 = load i32, ptr %4, align 4, !dbg !671
  %15 = sext i32 %14 to i64, !dbg !671
  %16 = call noundef nonnull align 8 dereferenceable(16) ptr @_ZNSt6vectorI6SampleEixEm(ptr noundef nonnull align 8 dereferenceable(24) %13, i64 noundef %15), !dbg !670
  %17 = getelementptr inbounds %struct.Sample, ptr %16, i32 0, i32 1, !dbg !672
  %18 = load i32, ptr %17, align 8, !dbg !672
  %19 = getelementptr inbounds %class.Containers, ptr %5, i32 0, i32 1, !dbg !673
  store i32 %18, ptr %19, align 8, !dbg !674
  %20 = load i32, ptr %4, align 4, !dbg !675
  store i32 %20, ptr %2, align 4, !dbg !676
  br label %21, !dbg !676

21:                                               ; preds = %10, %9
  %22 = load i32, ptr %2, align 4, !dbg !677
  ret i32 %22, !dbg !677
}

; Function Attrs: noinline noreturn nounwind uwtable
define linkonce_odr hidden void @__clang_call_terminate(ptr noundef %0) #7 comdat {
  %2 = call ptr @__cxa_begin_catch(ptr %0) #9
  call void @_ZSt9terminatev() #10
  unreachable
}

declare ptr @__cxa_begin_catch(ptr)

declare void @_ZSt9terminatev()

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZNSt6vectorI6SampleEC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %0) unnamed_addr #0 comdat align 2 !dbg !678 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !679, metadata !DIExpression()), !dbg !681
  %3 = load ptr, ptr %2, align 8
  %4 = getelementptr inbounds %"class.std::vector.0", ptr %3, i32 0, i32 0, !dbg !682
  store ptr null, ptr %4, align 8, !dbg !682
  %5 = getelementptr inbounds %"class.std::vector.0", ptr %3, i32 0, i32 1, !dbg !683
  store i64 0, ptr %5, align 8, !dbg !683
  %6 = getelementptr inbounds %"class.std::vector.0", ptr %3, i32 0, i32 2, !dbg !684
  store i64 0, ptr %6, align 8, !dbg !684
  ret void, !dbg !685
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(16) ptr @_ZNSt6vectorI6SampleEixEm(ptr noundef nonnull align 8 dereferenceable(24) %0, i64 noundef %1) #0 comdat align 2 !dbg !686 {
  %3 = alloca ptr, align 8
  %4 = alloca i64, align 8
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !687, metadata !DIExpression()), !dbg !688
  store i64 %1, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !689, metadata !DIExpression()), !dbg !690
  %5 = load ptr, ptr %3, align 8
  %6 = getelementptr inbounds %"class.std::vector.0", ptr %5, i32 0, i32 0, !dbg !691
  %7 = load ptr, ptr %6, align 8, !dbg !691
  %8 = load i64, ptr %4, align 8, !dbg !692
  %9 = getelementptr inbounds %struct.Sample, ptr %7, i64 %8, !dbg !691
  ret ptr %9, !dbg !693
}

; Function Attrs: mustprogress noinline optnone uwtable
define linkonce_odr dso_local noundef nonnull align 4 dereferenceable(8) ptr @_ZNSt6vectorI6ButtonE12emplace_backEv(ptr noundef nonnull align 8 dereferenceable(24) %0) #3 comdat align 2 !dbg !694 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !695, metadata !DIExpression()), !dbg !696
  %3 = load ptr, ptr %2, align 8
  call void @_ZNSt6vectorI6ButtonE4growEv(ptr noundef nonnull align 8 dereferenceable(24) %3), !dbg !697
  %4 = getelementptr inbounds %"class.std::vector", ptr %3, i32 0, i32 0, !dbg !698
  %5 = load ptr, ptr %4, align 8, !dbg !698
  %6 = getelementptr inbounds %"class.std::vector", ptr %3, i32 0, i32 1, !dbg !699
  %7 = load i64, ptr %6, align 8, !dbg !700
  %8 = add i64 %7, 1, !dbg !700
  store i64 %8, ptr %6, align 8, !dbg !700
  %9 = getelementptr inbounds %struct.Button, ptr %5, i64 %7, !dbg !698
  ret ptr %9, !dbg !701
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local noundef nonnull align 4 dereferenceable(8) ptr @_ZNSt6vectorI6ButtonE4backEv(ptr noundef nonnull align 8 dereferenceable(24) %0) #0 comdat align 2 !dbg !702 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !703, metadata !DIExpression()), !dbg !704
  %3 = load ptr, ptr %2, align 8
  %4 = getelementptr inbounds %"class.std::vector", ptr %3, i32 0, i32 0, !dbg !705
  %5 = load ptr, ptr %4, align 8, !dbg !705
  %6 = getelementptr inbounds %"class.std::vector", ptr %3, i32 0, i32 1, !dbg !706
  %7 = load i64, ptr %6, align 8, !dbg !706
  %8 = sub i64 %7, 1, !dbg !707
  %9 = getelementptr inbounds %struct.Button, ptr %5, i64 %8, !dbg !705
  ret ptr %9, !dbg !708
}

; Function Attrs: mustprogress noinline optnone uwtable
define linkonce_odr dso_local void @_ZNSt6vectorI6ButtonE4growEv(ptr noundef nonnull align 8 dereferenceable(24) %0) #3 comdat align 2 !dbg !709 {
  %2 = alloca ptr, align 8
  %3 = alloca ptr, align 8
  %4 = alloca i64, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !710, metadata !DIExpression()), !dbg !711
  %5 = load ptr, ptr %2, align 8
  %6 = getelementptr inbounds %"class.std::vector", ptr %5, i32 0, i32 1, !dbg !712
  %7 = load i64, ptr %6, align 8, !dbg !712
  %8 = getelementptr inbounds %"class.std::vector", ptr %5, i32 0, i32 2, !dbg !714
  %9 = load i64, ptr %8, align 8, !dbg !714
  %10 = icmp ult i64 %7, %9, !dbg !715
  br i1 %10, label %11, label %12, !dbg !716

11:                                               ; preds = %1
  br label %49, !dbg !717

12:                                               ; preds = %1
  %13 = getelementptr inbounds %"class.std::vector", ptr %5, i32 0, i32 2, !dbg !718
  %14 = load i64, ptr %13, align 8, !dbg !718
  %15 = icmp ne i64 %14, 0, !dbg !718
  br i1 %15, label %16, label %20, !dbg !718

16:                                               ; preds = %12
  %17 = getelementptr inbounds %"class.std::vector", ptr %5, i32 0, i32 2, !dbg !719
  %18 = load i64, ptr %17, align 8, !dbg !719
  %19 = mul i64 %18, 2, !dbg !720
  br label %21, !dbg !718

20:                                               ; preds = %12
  br label %21, !dbg !718

21:                                               ; preds = %20, %16
  %22 = phi i64 [ %19, %16 ], [ 4, %20 ], !dbg !718
  %23 = getelementptr inbounds %"class.std::vector", ptr %5, i32 0, i32 2, !dbg !721
  store i64 %22, ptr %23, align 8, !dbg !722
  call void @llvm.dbg.declare(metadata ptr %3, metadata !723, metadata !DIExpression()), !dbg !724
  %24 = getelementptr inbounds %"class.std::vector", ptr %5, i32 0, i32 2, !dbg !725
  %25 = load i64, ptr %24, align 8, !dbg !725
  %26 = mul i64 %25, 8, !dbg !726
  %27 = call ptr @malloc(i64 noundef %26) #8, !dbg !727
  store ptr %27, ptr %3, align 8, !dbg !724
  call void @llvm.dbg.declare(metadata ptr %4, metadata !728, metadata !DIExpression()), !dbg !730
  store i64 0, ptr %4, align 8, !dbg !730
  br label %28, !dbg !731

28:                                               ; preds = %41, %21
  %29 = load i64, ptr %4, align 8, !dbg !732
  %30 = getelementptr inbounds %"class.std::vector", ptr %5, i32 0, i32 1, !dbg !734
  %31 = load i64, ptr %30, align 8, !dbg !734
  %32 = icmp ult i64 %29, %31, !dbg !735
  br i1 %32, label %33, label %44, !dbg !736

33:                                               ; preds = %28
  %34 = getelementptr inbounds %"class.std::vector", ptr %5, i32 0, i32 0, !dbg !737
  %35 = load ptr, ptr %34, align 8, !dbg !737
  %36 = load i64, ptr %4, align 8, !dbg !738
  %37 = getelementptr inbounds %struct.Button, ptr %35, i64 %36, !dbg !737
  %38 = load ptr, ptr %3, align 8, !dbg !739
  %39 = load i64, ptr %4, align 8, !dbg !740
  %40 = getelementptr inbounds %struct.Button, ptr %38, i64 %39, !dbg !739
  call void @llvm.memcpy.p0.p0.i64(ptr align 4 %40, ptr align 4 %37, i64 8, i1 false), !dbg !741
  br label %41, !dbg !739

41:                                               ; preds = %33
  %42 = load i64, ptr %4, align 8, !dbg !742
  %43 = add i64 %42, 1, !dbg !742
  store i64 %43, ptr %4, align 8, !dbg !742
  br label %28, !dbg !743, !llvm.loop !744

44:                                               ; preds = %28
  %45 = getelementptr inbounds %"class.std::vector", ptr %5, i32 0, i32 0, !dbg !746
  %46 = load ptr, ptr %45, align 8, !dbg !746
  call void @free(ptr noundef %46), !dbg !747
  %47 = load ptr, ptr %3, align 8, !dbg !748
  %48 = getelementptr inbounds %"class.std::vector", ptr %5, i32 0, i32 0, !dbg !749
  store ptr %47, ptr %48, align 8, !dbg !750
  br label %49, !dbg !751

49:                                               ; preds = %44, %11
  ret void, !dbg !751
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZNSt6vectorI6ButtonE5clearEv(ptr noundef nonnull align 8 dereferenceable(24) %0) #0 comdat align 2 !dbg !752 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !753, metadata !DIExpression()), !dbg !754
  %3 = load ptr, ptr %2, align 8
  %4 = getelementptr inbounds %"class.std::vector", ptr %3, i32 0, i32 1, !dbg !755
  store i64 0, ptr %4, align 8, !dbg !756
  ret void, !dbg !757
}

attributes #0 = { mustprogress noinline nounwind optnone uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { nocallback nofree nosync nounwind speculatable willreturn memory(none) }
attributes #2 = { nocallback nofree nounwind willreturn memory(argmem: write) }
attributes #3 = { mustprogress noinline optnone uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #4 = { "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #5 = { allocsize(0) "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #6 = { nocallback nofree nounwind willreturn memory(argmem: readwrite) }
attributes #7 = { noinline noreturn nounwind uwtable "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #8 = { allocsize(0) }
attributes #9 = { nounwind }
attributes #10 = { noreturn nounwind }

!llvm.dbg.cu = !{!2}
!llvm.module.flags = !{!157, !158, !159, !160, !161, !162, !163}
!llvm.ident = !{!164}

!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())
!1 = distinct !DIGlobalVariable(name: "gs_PoolUsedPlayer", linkageName: "_ZL17gs_PoolUsedPlayer", scope: !2, file: !13, line: 46, type: !155, isLocal: true, isDefinition: true)
!2 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !3, producer: "Ubuntu clang version 18.1.3 (1ubuntu1)", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug, retainedTypes: !4, globals: !132, splitDebugInlining: false, nameTableKind: None)
!3 = !DIFile(filename: "/target/source/allocators.cpp", directory: "/target/source", checksumkind: CSK_MD5, checksum: "a7233874510a9040ee33bf723d11bc24")
!4 = !{!5, !6, !8, !10, !11, !17, !33, !36, !88, !91}
!5 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!6 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !7, size: 64)
!7 = !DIBasicType(name: "char", size: 8, encoding: DW_ATE_signed_char)
!8 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !9, size: 64)
!9 = !DIBasicType(name: "unsigned char", size: 8, encoding: DW_ATE_unsigned_char)
!10 = !DIBasicType(name: "unsigned long", size: 64, encoding: DW_ATE_unsigned)
!11 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !12, size: 64)
!12 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Button", file: !13, line: 130, size: 64, flags: DIFlagTypePassByValue, elements: !14, identifier: "_ZTS6Button")
!13 = !DIFile(filename: "allocators.cpp", directory: "/target/source", checksumkind: CSK_MD5, checksum: "a7233874510a9040ee33bf723d11bc24")
!14 = !{!15, !16}
!15 = !DIDerivedType(tag: DW_TAG_member, name: "x", scope: !12, file: !13, line: 131, baseType: !5, size: 32)
!16 = !DIDerivedType(tag: DW_TAG_member, name: "y", scope: !12, file: !13, line: 131, baseType: !5, size: 32, offset: 32)
!17 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "Arena", file: !13, line: 7, size: 192, flags: DIFlagTypePassByReference | DIFlagNonTrivial, elements: !18, identifier: "_ZTS5Arena")
!18 = !{!19, !20, !21, !22, !26, !27, !32}
!19 = !DIDerivedType(tag: DW_TAG_member, name: "start", scope: !17, file: !13, line: 21, baseType: !6, size: 64)
!20 = !DIDerivedType(tag: DW_TAG_member, name: "current", scope: !17, file: !13, line: 21, baseType: !6, size: 64, offset: 64)
!21 = !DIDerivedType(tag: DW_TAG_member, name: "end", scope: !17, file: !13, line: 21, baseType: !6, size: 64, offset: 128)
!22 = !DISubprogram(name: "Arena", scope: !17, file: !13, line: 9, type: !23, scopeLine: 9, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!23 = !DISubroutineType(types: !24)
!24 = !{null, !25}
!25 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !17, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!26 = !DISubprogram(name: "~Arena", scope: !17, file: !13, line: 10, type: !23, scopeLine: 10, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!27 = !DISubprogram(name: "Take", linkageName: "_ZN5Arena4TakeEj", scope: !17, file: !13, line: 11, type: !28, scopeLine: 11, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!28 = !DISubroutineType(types: !29)
!29 = !{!30, !25, !31}
!30 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)
!31 = !DIBasicType(name: "unsigned int", size: 32, encoding: DW_ATE_unsigned)
!32 = !DISubprogram(name: "Reset", linkageName: "_ZN5Arena5ResetEv", scope: !17, file: !13, line: 18, type: !23, scopeLine: 18, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!33 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "Sounds", file: !13, line: 87, size: 256, flags: DIFlagTypePassByValue | DIFlagNonTrivial, elements: !34, identifier: "_ZTS6Sounds")
!34 = !{!35, !80, !81, !85}
!35 = !DIDerivedType(tag: DW_TAG_member, name: "samples", scope: !33, file: !13, line: 102, baseType: !36, size: 192)
!36 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "vector<Sample>", scope: !38, file: !37, line: 6, size: 192, flags: DIFlagTypePassByValue | DIFlagNonTrivial, elements: !39, templateParams: !78, identifier: "_ZTSSt6vectorI6SampleE")
!37 = !DIFile(filename: "/usr/include/mini/vector", directory: "", checksumkind: CSK_MD5, checksum: "c685115068e887db7cb5d1d7c0c72572")
!38 = !DINamespace(name: "std", scope: null)
!39 = !{!40, !48, !49, !50, !54, !58, !61, !62, !67, !68, !73, !77}
!40 = !DIDerivedType(tag: DW_TAG_member, name: "first", scope: !36, file: !37, line: 25, baseType: !41, size: 64)
!41 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !42, size: 64)
!42 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Sample", file: !13, line: 83, size: 128, flags: DIFlagTypePassByValue, elements: !43, identifier: "_ZTS6Sample")
!43 = !{!44, !47}
!44 = !DIDerivedType(tag: DW_TAG_member, name: "data", scope: !42, file: !13, line: 84, baseType: !45, size: 64)
!45 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !46, size: 64)
!46 = !DIBasicType(name: "short", size: 16, encoding: DW_ATE_signed)
!47 = !DIDerivedType(tag: DW_TAG_member, name: "next_free", scope: !42, file: !13, line: 85, baseType: !5, size: 32, offset: 64)
!48 = !DIDerivedType(tag: DW_TAG_member, name: "count", scope: !36, file: !37, line: 26, baseType: !10, size: 64, offset: 64)
!49 = !DIDerivedType(tag: DW_TAG_member, name: "room", scope: !36, file: !37, line: 26, baseType: !10, size: 64, offset: 128)
!50 = !DISubprogram(name: "vector", scope: !36, file: !37, line: 8, type: !51, scopeLine: 8, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!51 = !DISubroutineType(types: !52)
!52 = !{null, !53}
!53 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !36, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!54 = !DISubprogram(name: "operator[]", linkageName: "_ZNSt6vectorI6SampleEixEm", scope: !36, file: !37, line: 9, type: !55, scopeLine: 9, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!55 = !DISubroutineType(types: !56)
!56 = !{!57, !53, !10}
!57 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !42, size: 64)
!58 = !DISubprogram(name: "back", linkageName: "_ZNSt6vectorI6SampleE4backEv", scope: !36, file: !37, line: 10, type: !59, scopeLine: 10, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!59 = !DISubroutineType(types: !60)
!60 = !{!57, !53}
!61 = !DISubprogram(name: "emplace_back", linkageName: "_ZNSt6vectorI6SampleE12emplace_backEv", scope: !36, file: !37, line: 11, type: !59, scopeLine: 11, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!62 = !DISubprogram(name: "push_back", linkageName: "_ZNSt6vectorI6SampleE9push_backERKS0_", scope: !36, file: !37, line: 15, type: !63, scopeLine: 15, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!63 = !DISubroutineType(types: !64)
!64 = !{null, !53, !65}
!65 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !66, size: 64)
!66 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !42)
!67 = !DISubprogram(name: "clear", linkageName: "_ZNSt6vectorI6SampleE5clearEv", scope: !36, file: !37, line: 19, type: !51, scopeLine: 19, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!68 = !DISubprogram(name: "size", linkageName: "_ZNKSt6vectorI6SampleE4sizeEv", scope: !36, file: !37, line: 20, type: !69, scopeLine: 20, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!69 = !DISubroutineType(types: !70)
!70 = !{!10, !71}
!71 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !72, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!72 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !36)
!73 = !DISubprogram(name: "empty", linkageName: "_ZNKSt6vectorI6SampleE5emptyEv", scope: !36, file: !37, line: 21, type: !74, scopeLine: 21, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!74 = !DISubroutineType(types: !75)
!75 = !{!76, !71}
!76 = !DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)
!77 = !DISubprogram(name: "grow", linkageName: "_ZNSt6vectorI6SampleE4growEv", scope: !36, file: !37, line: 24, type: !51, scopeLine: 24, flags: DIFlagPrototyped, spFlags: 0)
!78 = !{!79}
!79 = !DITemplateTypeParameter(name: "T", type: !42)
!80 = !DIDerivedType(tag: DW_TAG_member, name: "first_free", scope: !33, file: !13, line: 103, baseType: !5, size: 32, offset: 192)
!81 = !DISubprogram(name: "AllocSample", linkageName: "_ZN6Sounds11AllocSampleEv", scope: !33, file: !13, line: 89, type: !82, scopeLine: 89, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!82 = !DISubroutineType(types: !83)
!83 = !{!41, !84}
!84 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !33, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!85 = !DISubprogram(name: "FreeSample", linkageName: "_ZN6Sounds10FreeSampleEi", scope: !33, file: !13, line: 96, type: !86, scopeLine: 96, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!86 = !DISubroutineType(types: !87)
!87 = !{null, !84, !5}
!88 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "Menu", file: !13, line: 133, size: 192, flags: DIFlagTypePassByValue | DIFlagNonTrivial, elements: !89, identifier: "_ZTS4Menu")
!89 = !{!90, !125, !129}
!90 = !DIDerivedType(tag: DW_TAG_member, name: "buttons", scope: !88, file: !13, line: 142, baseType: !91, size: 192)
!91 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "vector<Button>", scope: !38, file: !37, line: 6, size: 192, flags: DIFlagTypePassByValue | DIFlagNonTrivial, elements: !92, templateParams: !123, identifier: "_ZTSSt6vectorI6ButtonE")
!92 = !{!93, !94, !95, !96, !100, !104, !107, !108, !113, !114, !119, !122}
!93 = !DIDerivedType(tag: DW_TAG_member, name: "first", scope: !91, file: !37, line: 25, baseType: !11, size: 64)
!94 = !DIDerivedType(tag: DW_TAG_member, name: "count", scope: !91, file: !37, line: 26, baseType: !10, size: 64, offset: 64)
!95 = !DIDerivedType(tag: DW_TAG_member, name: "room", scope: !91, file: !37, line: 26, baseType: !10, size: 64, offset: 128)
!96 = !DISubprogram(name: "vector", scope: !91, file: !37, line: 8, type: !97, scopeLine: 8, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!97 = !DISubroutineType(types: !98)
!98 = !{null, !99}
!99 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !91, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!100 = !DISubprogram(name: "operator[]", linkageName: "_ZNSt6vectorI6ButtonEixEm", scope: !91, file: !37, line: 9, type: !101, scopeLine: 9, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!101 = !DISubroutineType(types: !102)
!102 = !{!103, !99, !10}
!103 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !12, size: 64)
!104 = !DISubprogram(name: "back", linkageName: "_ZNSt6vectorI6ButtonE4backEv", scope: !91, file: !37, line: 10, type: !105, scopeLine: 10, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!105 = !DISubroutineType(types: !106)
!106 = !{!103, !99}
!107 = !DISubprogram(name: "emplace_back", linkageName: "_ZNSt6vectorI6ButtonE12emplace_backEv", scope: !91, file: !37, line: 11, type: !105, scopeLine: 11, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!108 = !DISubprogram(name: "push_back", linkageName: "_ZNSt6vectorI6ButtonE9push_backERKS0_", scope: !91, file: !37, line: 15, type: !109, scopeLine: 15, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!109 = !DISubroutineType(types: !110)
!110 = !{null, !99, !111}
!111 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !112, size: 64)
!112 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !12)
!113 = !DISubprogram(name: "clear", linkageName: "_ZNSt6vectorI6ButtonE5clearEv", scope: !91, file: !37, line: 19, type: !97, scopeLine: 19, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!114 = !DISubprogram(name: "size", linkageName: "_ZNKSt6vectorI6ButtonE4sizeEv", scope: !91, file: !37, line: 20, type: !115, scopeLine: 20, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!115 = !DISubroutineType(types: !116)
!116 = !{!10, !117}
!117 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !118, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!118 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !91)
!119 = !DISubprogram(name: "empty", linkageName: "_ZNKSt6vectorI6ButtonE5emptyEv", scope: !91, file: !37, line: 21, type: !120, scopeLine: 21, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!120 = !DISubroutineType(types: !121)
!121 = !{!76, !117}
!122 = !DISubprogram(name: "grow", linkageName: "_ZNSt6vectorI6ButtonE4growEv", scope: !91, file: !37, line: 28, type: !97, scopeLine: 28, flags: DIFlagPrototyped, spFlags: 0)
!123 = !{!124}
!124 = !DITemplateTypeParameter(name: "T", type: !12)
!125 = !DISubprogram(name: "NewButton", linkageName: "_ZN4Menu9NewButtonEv", scope: !88, file: !13, line: 135, type: !126, scopeLine: 135, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!126 = !DISubroutineType(types: !127)
!127 = !{!11, !128}
!128 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !88, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!129 = !DISubprogram(name: "Clear", linkageName: "_ZN4Menu5ClearEv", scope: !88, file: !13, line: 139, type: !130, scopeLine: 139, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!130 = !DISubroutineType(types: !131)
!131 = !{null, !128}
!132 = !{!133, !144, !0, !149}
!133 = !DIGlobalVariableExpression(var: !134, expr: !DIExpression())
!134 = distinct !DIGlobalVariable(name: "text", scope: !135, file: !13, line: 124, type: !141, isLocal: true, isDefinition: true)
!135 = distinct !DISubprogram(name: "Describe", linkageName: "_Z8Describei", scope: !13, file: !13, line: 123, type: !136, scopeLine: 123, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !140)
!136 = !DISubroutineType(types: !137)
!137 = !{!138, !5}
!138 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !139, size: 64)
!139 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !7)
!140 = !{}
!141 = !DICompositeType(tag: DW_TAG_array_type, baseType: !7, size: 256, elements: !142)
!142 = !{!143}
!143 = !DISubrange(count: 32)
!144 = !DIGlobalVariableExpression(var: !145, expr: !DIExpression())
!145 = distinct !DIGlobalVariable(scope: null, file: !13, line: 125, type: !146, isLocal: true, isDefinition: true)
!146 = !DICompositeType(tag: DW_TAG_array_type, baseType: !139, size: 24, elements: !147)
!147 = !{!148}
!148 = !DISubrange(count: 3)
!149 = !DIGlobalVariableExpression(var: !150, expr: !DIExpression())
!150 = distinct !DIGlobalVariable(name: "gs_PoolDataPlayer", linkageName: "_ZL17gs_PoolDataPlayer", scope: !2, file: !13, line: 46, type: !151, isLocal: true, isDefinition: true)
!151 = !DICompositeType(tag: DW_TAG_array_type, baseType: !7, size: 1024, elements: !152)
!152 = !{!153, !154}
!153 = !DISubrange(count: 16)
!154 = !DISubrange(count: 8)
!155 = !DICompositeType(tag: DW_TAG_array_type, baseType: !5, size: 512, elements: !156)
!156 = !{!153}
!157 = !{i32 7, !"Dwarf Version", i32 5}
!158 = !{i32 2, !"Debug Info Version", i32 3}
!159 = !{i32 1, !"wchar_size", i32 4}
!160 = !{i32 8, !"PIC Level", i32 2}
!161 = !{i32 7, !"PIE Level", i32 2}
!162 = !{i32 7, !"uwtable", i32 2}
!163 = !{i32 7, !"frame-pointer", i32 2}
!164 = !{!"Ubuntu clang version 18.1.3 (1ubuntu1)"}
!165 = distinct !DISubprogram(name: "operator new", linkageName: "_ZN6PlayernwEmi", scope: !166, file: !13, line: 46, type: !171, scopeLine: 46, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !170, retainedNodes: !140)
!166 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Player", file: !13, line: 41, size: 64, flags: DIFlagTypePassByValue, elements: !167, identifier: "_ZTS6Player")
!167 = !{!168, !169, !170, !173}
!168 = !DIDerivedType(tag: DW_TAG_member, name: "health", scope: !166, file: !13, line: 42, baseType: !5, size: 32)
!169 = !DIDerivedType(tag: DW_TAG_member, name: "armour", scope: !166, file: !13, line: 42, baseType: !5, size: 32, offset: 32)
!170 = !DISubprogram(name: "operator new", linkageName: "_ZN6PlayernwEmi", scope: !166, file: !13, line: 43, type: !171, scopeLine: 43, flags: DIFlagPrototyped | DIFlagStaticMember, spFlags: 0)
!171 = !DISubroutineType(types: !172)
!172 = !{!30, !10, !5}
!173 = !DISubprogram(name: "operator delete", linkageName: "_ZN6PlayerdlEPv", scope: !166, file: !13, line: 44, type: !174, scopeLine: 44, flags: DIFlagPrototyped | DIFlagStaticMember, spFlags: 0)
!174 = !DISubroutineType(types: !175)
!175 = !{null, !30}
!176 = !DILocalVariable(arg: 1, scope: !165, file: !13, line: 46, type: !10)
!177 = !DILocation(line: 46, column: 1, scope: !165)
!178 = !DILocalVariable(name: "id", arg: 2, scope: !165, file: !13, line: 46, type: !5)
!179 = !DILocation(line: 46, column: 1, scope: !180)
!180 = distinct !DILexicalBlock(scope: !165, file: !13, line: 46, column: 1)
!181 = distinct !DISubprogram(name: "operator delete", linkageName: "_ZN6PlayerdlEPv", scope: !166, file: !13, line: 46, type: !174, scopeLine: 46, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !173, retainedNodes: !140)
!182 = !DILocalVariable(name: "p", arg: 1, scope: !181, file: !13, line: 46, type: !30)
!183 = !DILocation(line: 46, column: 1, scope: !181)
!184 = !DILocalVariable(name: "id", scope: !181, file: !13, line: 46, type: !5)
!185 = !DILocalVariable(name: "value", arg: 1, scope: !135, file: !13, line: 123, type: !5)
!186 = !DILocation(line: 123, column: 26, scope: !135)
!187 = !DILocation(line: 125, column: 38, scope: !135)
!188 = !DILocation(line: 125, column: 3, scope: !135)
!189 = !DILocation(line: 126, column: 3, scope: !135)
!190 = distinct !DISubprogram(name: "Resize", linkageName: "_Z6ResizePK5Imagei", scope: !13, file: !13, line: 152, type: !191, scopeLine: 152, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !140)
!191 = !DISubroutineType(types: !192)
!192 = !{!8, !193, !5}
!193 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !194, size: 64)
!194 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !195)
!195 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Image", file: !13, line: 147, size: 128, flags: DIFlagTypePassByValue, elements: !196, identifier: "_ZTS5Image")
!196 = !{!197, !198, !199}
!197 = !DIDerivedType(tag: DW_TAG_member, name: "width", scope: !195, file: !13, line: 148, baseType: !5, size: 32)
!198 = !DIDerivedType(tag: DW_TAG_member, name: "height", scope: !195, file: !13, line: 148, baseType: !5, size: 32, offset: 32)
!199 = !DIDerivedType(tag: DW_TAG_member, name: "pixels", scope: !195, file: !13, line: 149, baseType: !8, size: 64, offset: 64)
!200 = !DILocalVariable(name: "image", arg: 1, scope: !190, file: !13, line: 152, type: !193)
!201 = !DILocation(line: 152, column: 36, scope: !190)
!202 = !DILocalVariable(name: "width", arg: 2, scope: !190, file: !13, line: 152, type: !5)
!203 = !DILocation(line: 152, column: 47, scope: !190)
!204 = !DILocalVariable(name: "pixels", scope: !190, file: !13, line: 153, type: !8)
!205 = !DILocation(line: 153, column: 18, scope: !190)
!206 = !DILocation(line: 153, column: 51, scope: !190)
!207 = !DILocation(line: 153, column: 59, scope: !190)
!208 = !DILocation(line: 153, column: 66, scope: !190)
!209 = !DILocation(line: 153, column: 57, scope: !190)
!210 = !DILocation(line: 153, column: 44, scope: !190)
!211 = !DILocalVariable(name: "i", scope: !212, file: !13, line: 154, type: !5)
!212 = distinct !DILexicalBlock(scope: !190, file: !13, line: 154, column: 3)
!213 = !DILocation(line: 154, column: 12, scope: !212)
!214 = !DILocation(line: 154, column: 8, scope: !212)
!215 = !DILocation(line: 154, column: 19, scope: !216)
!216 = distinct !DILexicalBlock(scope: !212, file: !13, line: 154, column: 3)
!217 = !DILocation(line: 154, column: 23, scope: !216)
!218 = !DILocation(line: 154, column: 31, scope: !216)
!219 = !DILocation(line: 154, column: 38, scope: !216)
!220 = !DILocation(line: 154, column: 29, scope: !216)
!221 = !DILocation(line: 154, column: 21, scope: !216)
!222 = !DILocation(line: 154, column: 3, scope: !212)
!223 = !DILocation(line: 155, column: 17, scope: !216)
!224 = !DILocation(line: 155, column: 24, scope: !216)
!225 = !DILocation(line: 155, column: 31, scope: !216)
!226 = !DILocation(line: 155, column: 36, scope: !216)
!227 = !DILocation(line: 155, column: 43, scope: !216)
!228 = !DILocation(line: 155, column: 51, scope: !216)
!229 = !DILocation(line: 155, column: 58, scope: !216)
!230 = !DILocation(line: 155, column: 49, scope: !216)
!231 = !DILocation(line: 155, column: 33, scope: !216)
!232 = !DILocation(line: 155, column: 5, scope: !216)
!233 = !DILocation(line: 155, column: 12, scope: !216)
!234 = !DILocation(line: 155, column: 15, scope: !216)
!235 = !DILocation(line: 154, column: 47, scope: !216)
!236 = !DILocation(line: 154, column: 3, scope: !216)
!237 = distinct !{!237, !222, !238, !239}
!238 = !DILocation(line: 155, column: 65, scope: !212)
!239 = !{!"llvm.loop.mustprogress"}
!240 = !DILocation(line: 156, column: 10, scope: !190)
!241 = !DILocation(line: 156, column: 3, scope: !190)
!242 = distinct !DISubprogram(name: "Find", linkageName: "_Z4FindRSt6vectorI6ButtonEi", scope: !13, file: !13, line: 160, type: !243, scopeLine: 160, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !140)
!243 = !DISubroutineType(types: !244)
!244 = !{!11, !245, !5}
!245 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !91, size: 64)
!246 = !DILocalVariable(name: "buttons", arg: 1, scope: !242, file: !13, line: 160, type: !245)
!247 = !DILocation(line: 160, column: 35, scope: !242)
!248 = !DILocalVariable(name: "index", arg: 2, scope: !242, file: !13, line: 160, type: !5)
!249 = !DILocation(line: 160, column: 48, scope: !242)
!250 = !DILocation(line: 161, column: 3, scope: !242)
!251 = !DILocation(line: 161, column: 10, scope: !242)
!252 = !DILocation(line: 161, column: 18, scope: !242)
!253 = !DILocation(line: 161, column: 43, scope: !242)
!254 = !DILocation(line: 161, column: 25, scope: !242)
!255 = !DILocation(line: 162, column: 5, scope: !242)
!256 = !DILocation(line: 162, column: 23, scope: !242)
!257 = !DILocation(line: 162, column: 13, scope: !242)
!258 = distinct !{!258, !250, !259, !239}
!259 = !DILocation(line: 162, column: 31, scope: !242)
!260 = !DILocation(line: 163, column: 11, scope: !242)
!261 = !DILocation(line: 163, column: 19, scope: !242)
!262 = !DILocation(line: 163, column: 3, scope: !242)
!263 = distinct !DISubprogram(name: "size", linkageName: "_ZNKSt6vectorI6ButtonE4sizeEv", scope: !91, file: !37, line: 20, type: !115, scopeLine: 20, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !114, retainedNodes: !140)
!264 = !DILocalVariable(name: "this", arg: 1, scope: !263, type: !265, flags: DIFlagArtificial | DIFlagObjectPointer)
!265 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !118, size: 64)
!266 = !DILocation(line: 0, scope: !263)
!267 = !DILocation(line: 20, column: 39, scope: !263)
!268 = !DILocation(line: 20, column: 32, scope: !263)
!269 = distinct !DISubprogram(name: "push_back", linkageName: "_ZNSt6vectorI6ButtonE9push_backERKS0_", scope: !91, file: !37, line: 15, type: !109, scopeLine: 15, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !108, retainedNodes: !140)
!270 = !DILocalVariable(name: "this", arg: 1, scope: !269, type: !271, flags: DIFlagArtificial | DIFlagObjectPointer)
!271 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !91, size: 64)
!272 = !DILocation(line: 0, scope: !269)
!273 = !DILocalVariable(name: "value", arg: 2, scope: !269, file: !37, line: 15, type: !111)
!274 = !DILocation(line: 15, column: 27, scope: !269)
!275 = !DILocation(line: 16, column: 5, scope: !269)
!276 = !DILocation(line: 17, column: 22, scope: !269)
!277 = !DILocation(line: 17, column: 5, scope: !269)
!278 = !DILocation(line: 17, column: 11, scope: !269)
!279 = !DILocation(line: 17, column: 16, scope: !269)
!280 = !DILocation(line: 17, column: 20, scope: !269)
!281 = !DILocation(line: 18, column: 3, scope: !269)
!282 = distinct !DISubprogram(name: "operator[]", linkageName: "_ZNSt6vectorI6ButtonEixEm", scope: !91, file: !37, line: 9, type: !101, scopeLine: 9, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !100, retainedNodes: !140)
!283 = !DILocalVariable(name: "this", arg: 1, scope: !282, type: !271, flags: DIFlagArtificial | DIFlagObjectPointer)
!284 = !DILocation(line: 0, scope: !282)
!285 = !DILocalVariable(name: "n", arg: 2, scope: !282, file: !37, line: 9, type: !10)
!286 = !DILocation(line: 9, column: 31, scope: !282)
!287 = !DILocation(line: 9, column: 43, scope: !282)
!288 = !DILocation(line: 9, column: 49, scope: !282)
!289 = !DILocation(line: 9, column: 36, scope: !282)
!290 = distinct !DISubprogram(name: "Word", linkageName: "_Z4WordPPKc", scope: !13, file: !13, line: 167, type: !291, scopeLine: 167, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !140)
!291 = !DISubroutineType(types: !292)
!292 = !{!138, !293}
!293 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !138, size: 64)
!294 = !DILocalVariable(name: "text", arg: 1, scope: !290, file: !13, line: 167, type: !293)
!295 = !DILocation(line: 167, column: 31, scope: !290)
!296 = !DILocalVariable(name: "start", scope: !290, file: !13, line: 168, type: !138)
!297 = !DILocation(line: 168, column: 15, scope: !290)
!298 = !DILocation(line: 168, column: 24, scope: !290)
!299 = !DILocation(line: 168, column: 23, scope: !290)
!300 = !DILocation(line: 169, column: 3, scope: !290)
!301 = !DILocation(line: 169, column: 12, scope: !290)
!302 = !DILocation(line: 169, column: 11, scope: !290)
!303 = !DILocation(line: 169, column: 10, scope: !290)
!304 = !DILocation(line: 169, column: 17, scope: !290)
!305 = !DILocation(line: 169, column: 22, scope: !290)
!306 = !DILocation(line: 169, column: 21, scope: !290)
!307 = !DILocation(line: 169, column: 20, scope: !290)
!308 = !DILocation(line: 169, column: 27, scope: !290)
!309 = !DILocation(line: 0, scope: !290)
!310 = !DILocation(line: 170, column: 7, scope: !290)
!311 = !DILocation(line: 170, column: 12, scope: !290)
!312 = distinct !{!312, !300, !311, !239}
!313 = !DILocation(line: 171, column: 10, scope: !290)
!314 = !DILocation(line: 171, column: 3, scope: !290)
!315 = distinct !DISubprogram(name: "use", linkageName: "_Z3usev", scope: !13, file: !13, line: 187, type: !316, scopeLine: 187, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !140)
!316 = !DISubroutineType(types: !317)
!317 = !{!5}
!318 = !DILocalVariable(name: "arena", scope: !315, file: !13, line: 188, type: !17)
!319 = !DILocation(line: 188, column: 9, scope: !315)
!320 = !DILocation(line: 189, column: 9, scope: !315)
!321 = !DILocation(line: 190, column: 9, scope: !315)
!322 = !DILocalVariable(name: "player", scope: !315, file: !13, line: 191, type: !323)
!323 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !166, size: 64)
!324 = !DILocation(line: 191, column: 11, scope: !315)
!325 = !DILocation(line: 191, column: 20, scope: !315)
!326 = !DILocation(line: 192, column: 10, scope: !315)
!327 = !DILocation(line: 192, column: 3, scope: !315)
!328 = !DILocalVariable(name: "entity", scope: !315, file: !13, line: 193, type: !329)
!329 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !330, size: 64)
!330 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Entity", file: !13, line: 49, size: 32, flags: DIFlagTypePassByValue, elements: !331, identifier: "_ZTS6Entity")
!331 = !{!332, !333, !336}
!332 = !DIDerivedType(tag: DW_TAG_member, name: "kind", scope: !330, file: !13, line: 50, baseType: !5, size: 32)
!333 = !DISubprogram(name: "operator new", linkageName: "_ZN6EntitynwEm", scope: !330, file: !13, line: 51, type: !334, scopeLine: 51, flags: DIFlagPrototyped | DIFlagStaticMember, spFlags: 0)
!334 = !DISubroutineType(types: !335)
!335 = !{!30, !10}
!336 = !DISubprogram(name: "operator delete", linkageName: "_ZN6EntitydlEPv", scope: !330, file: !13, line: 56, type: !174, scopeLine: 56, flags: DIFlagPrototyped | DIFlagStaticMember, spFlags: 0)
!337 = !DILocation(line: 193, column: 11, scope: !315)
!338 = !DILocation(line: 193, column: 20, scope: !315)
!339 = !DILocation(line: 194, column: 10, scope: !315)
!340 = !DILocation(line: 194, column: 3, scope: !315)
!341 = !DILocalVariable(name: "nodes", scope: !315, file: !13, line: 195, type: !342)
!342 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "NodeList", file: !13, line: 64, size: 64, flags: DIFlagTypePassByValue, elements: !343, identifier: "_ZTS8NodeList")
!343 = !{!344, !350, !354}
!344 = !DIDerivedType(tag: DW_TAG_member, name: "head", scope: !342, file: !13, line: 79, baseType: !345, size: 64)
!345 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !346, size: 64)
!346 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Node", file: !13, line: 60, size: 128, flags: DIFlagTypePassByValue, elements: !347, identifier: "_ZTS4Node")
!347 = !{!348, !349}
!348 = !DIDerivedType(tag: DW_TAG_member, name: "next", scope: !346, file: !13, line: 61, baseType: !345, size: 64)
!349 = !DIDerivedType(tag: DW_TAG_member, name: "value", scope: !346, file: !13, line: 62, baseType: !5, size: 32, offset: 64)
!350 = !DISubprogram(name: "Get", linkageName: "_ZN8NodeList3GetEv", scope: !342, file: !13, line: 66, type: !351, scopeLine: 66, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!351 = !DISubroutineType(types: !352)
!352 = !{!345, !353}
!353 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !342, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!354 = !DISubprogram(name: "Put", linkageName: "_ZN8NodeList3PutEP4Node", scope: !342, file: !13, line: 73, type: !355, scopeLine: 73, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!355 = !DISubroutineType(types: !356)
!356 = !{null, !353, !345}
!357 = !DILocation(line: 195, column: 12, scope: !315)
!358 = !DILocation(line: 196, column: 19, scope: !315)
!359 = !DILocation(line: 196, column: 9, scope: !315)
!360 = !DILocalVariable(name: "sounds", scope: !315, file: !13, line: 197, type: !33)
!361 = !DILocation(line: 197, column: 10, scope: !315)
!362 = !DILocation(line: 198, column: 10, scope: !315)
!363 = !DILocation(line: 199, column: 10, scope: !315)
!364 = !DILocalVariable(name: "ring", scope: !315, file: !13, line: 200, type: !365)
!365 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "Ring", file: !13, line: 107, size: 8224, flags: DIFlagTypePassByValue, elements: !366, identifier: "_ZTS4Ring")
!366 = !{!367, !371, !372}
!367 = !DIDerivedType(tag: DW_TAG_member, name: "buffer", scope: !365, file: !13, line: 118, baseType: !368, size: 8192)
!368 = !DICompositeType(tag: DW_TAG_array_type, baseType: !7, size: 8192, elements: !369)
!369 = !{!370}
!370 = !DISubrange(count: 1024)
!371 = !DIDerivedType(tag: DW_TAG_member, name: "at", scope: !365, file: !13, line: 119, baseType: !31, size: 32, offset: 8192)
!372 = !DISubprogram(name: "Allocate", linkageName: "_ZN4Ring8AllocateEj", scope: !365, file: !13, line: 109, type: !373, scopeLine: 109, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!373 = !DISubroutineType(types: !374)
!374 = !{!30, !375, !31}
!375 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !365, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!376 = !DILocation(line: 200, column: 8, scope: !315)
!377 = !DILocation(line: 201, column: 8, scope: !315)
!378 = !DILocalVariable(name: "menu", scope: !315, file: !13, line: 202, type: !88)
!379 = !DILocation(line: 202, column: 8, scope: !315)
!380 = !DILocation(line: 203, column: 8, scope: !315)
!381 = !DILocation(line: 204, column: 8, scope: !315)
!382 = !DILocalVariable(name: "list", scope: !315, file: !13, line: 205, type: !91)
!383 = !DILocation(line: 205, column: 23, scope: !315)
!384 = !DILocation(line: 206, column: 3, scope: !315)
!385 = !DILocalVariable(name: "text", scope: !315, file: !13, line: 207, type: !138)
!386 = !DILocation(line: 207, column: 15, scope: !315)
!387 = !DILocation(line: 207, column: 22, scope: !315)
!388 = !DILocation(line: 208, column: 3, scope: !315)
!389 = !DILocalVariable(name: "unpacker", scope: !315, file: !13, line: 209, type: !390)
!390 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Unpacker", file: !13, line: 175, size: 128, flags: DIFlagTypePassByValue, elements: !391, identifier: "_ZTS8Unpacker")
!391 = !{!392, !395, !396, !397}
!392 = !DIDerivedType(tag: DW_TAG_member, name: "data", scope: !390, file: !13, line: 176, baseType: !393, size: 64)
!393 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !394, size: 64)
!394 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !9)
!395 = !DIDerivedType(tag: DW_TAG_member, name: "offset", scope: !390, file: !13, line: 177, baseType: !5, size: 32, offset: 64)
!396 = !DIDerivedType(tag: DW_TAG_member, name: "size", scope: !390, file: !13, line: 177, baseType: !5, size: 32, offset: 96)
!397 = !DISubprogram(name: "Raw", linkageName: "_ZN8Unpacker3RawEi", scope: !390, file: !13, line: 178, type: !398, scopeLine: 178, flags: DIFlagPrototyped, spFlags: 0)
!398 = !DISubroutineType(types: !399)
!399 = !{!393, !400, !5}
!400 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !390, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!401 = !DILocation(line: 209, column: 12, scope: !315)
!402 = !DILocation(line: 210, column: 12, scope: !315)
!403 = !DILocalVariable(name: "image", scope: !315, file: !13, line: 211, type: !195)
!404 = !DILocation(line: 211, column: 9, scope: !315)
!405 = !DILocation(line: 212, column: 8, scope: !315)
!406 = !DILocation(line: 212, column: 3, scope: !315)
!407 = !DILocation(line: 214, column: 1, scope: !315)
!408 = distinct !DISubprogram(name: "Arena", linkageName: "_ZN5ArenaC2Ev", scope: !17, file: !13, line: 9, type: !23, scopeLine: 9, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !22, retainedNodes: !140)
!409 = !DILocalVariable(name: "this", arg: 1, scope: !408, type: !410, flags: DIFlagArtificial | DIFlagObjectPointer)
!410 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !17, size: 64)
!411 = !DILocation(line: 0, scope: !408)
!412 = !DILocation(line: 9, column: 13, scope: !408)
!413 = !DILocation(line: 9, column: 27, scope: !408)
!414 = !DILocation(line: 9, column: 42, scope: !408)
!415 = !DILocation(line: 9, column: 50, scope: !408)
!416 = !DILocation(line: 9, column: 58, scope: !408)
!417 = !DILocation(line: 9, column: 62, scope: !408)
!418 = !DILocation(line: 9, column: 68, scope: !408)
!419 = !DILocation(line: 9, column: 77, scope: !408)
!420 = distinct !DISubprogram(name: "Take", linkageName: "_ZN5Arena4TakeEj", scope: !17, file: !13, line: 11, type: !28, scopeLine: 11, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !27, retainedNodes: !140)
!421 = !DILocalVariable(name: "this", arg: 1, scope: !420, type: !410, flags: DIFlagArtificial | DIFlagObjectPointer)
!422 = !DILocation(line: 0, scope: !420)
!423 = !DILocalVariable(name: "size", arg: 2, scope: !420, file: !13, line: 11, type: !31)
!424 = !DILocation(line: 11, column: 23, scope: !420)
!425 = !DILocation(line: 12, column: 9, scope: !426)
!426 = distinct !DILexicalBlock(scope: !420, file: !13, line: 12, column: 9)
!427 = !DILocation(line: 12, column: 19, scope: !426)
!428 = !DILocation(line: 12, column: 17, scope: !426)
!429 = !DILocation(line: 12, column: 26, scope: !426)
!430 = !DILocation(line: 12, column: 24, scope: !426)
!431 = !DILocation(line: 12, column: 9, scope: !420)
!432 = !DILocation(line: 13, column: 7, scope: !426)
!433 = !DILocalVariable(name: "result", scope: !420, file: !13, line: 14, type: !6)
!434 = !DILocation(line: 14, column: 11, scope: !420)
!435 = !DILocation(line: 14, column: 20, scope: !420)
!436 = !DILocation(line: 15, column: 16, scope: !420)
!437 = !DILocation(line: 15, column: 5, scope: !420)
!438 = !DILocation(line: 15, column: 13, scope: !420)
!439 = !DILocation(line: 16, column: 12, scope: !420)
!440 = !DILocation(line: 16, column: 5, scope: !420)
!441 = !DILocation(line: 17, column: 3, scope: !420)
!442 = distinct !DISubprogram(name: "Reset", linkageName: "_ZN5Arena5ResetEv", scope: !17, file: !13, line: 18, type: !23, scopeLine: 18, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !32, retainedNodes: !140)
!443 = !DILocalVariable(name: "this", arg: 1, scope: !442, type: !410, flags: DIFlagArtificial | DIFlagObjectPointer)
!444 = !DILocation(line: 0, scope: !442)
!445 = !DILocation(line: 18, column: 28, scope: !442)
!446 = !DILocation(line: 18, column: 18, scope: !442)
!447 = !DILocation(line: 18, column: 26, scope: !442)
!448 = !DILocation(line: 18, column: 35, scope: !442)
!449 = distinct !DISubprogram(name: "operator new", linkageName: "_ZN6EntitynwEm", scope: !330, file: !13, line: 51, type: !334, scopeLine: 51, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !333, retainedNodes: !140)
!450 = !DILocalVariable(name: "size", arg: 1, scope: !449, file: !13, line: 51, type: !10)
!451 = !DILocation(line: 51, column: 36, scope: !449)
!452 = !DILocalVariable(name: "p", scope: !449, file: !13, line: 52, type: !30)
!453 = !DILocation(line: 52, column: 11, scope: !449)
!454 = !DILocation(line: 52, column: 22, scope: !449)
!455 = !DILocation(line: 52, column: 15, scope: !449)
!456 = !DILocation(line: 53, column: 12, scope: !449)
!457 = !DILocation(line: 53, column: 18, scope: !449)
!458 = !DILocation(line: 53, column: 5, scope: !449)
!459 = !DILocation(line: 54, column: 12, scope: !449)
!460 = !DILocation(line: 54, column: 5, scope: !449)
!461 = distinct !DISubprogram(name: "operator delete", linkageName: "_ZN6EntitydlEPv", scope: !330, file: !13, line: 56, type: !174, scopeLine: 56, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !336, retainedNodes: !140)
!462 = !DILocalVariable(name: "p", arg: 1, scope: !461, file: !13, line: 56, type: !30)
!463 = !DILocation(line: 56, column: 30, scope: !461)
!464 = !DILocation(line: 56, column: 40, scope: !461)
!465 = !DILocation(line: 56, column: 35, scope: !461)
!466 = !DILocation(line: 56, column: 44, scope: !461)
!467 = distinct !DISubprogram(name: "Put", linkageName: "_ZN8NodeList3PutEP4Node", scope: !342, file: !13, line: 73, type: !355, scopeLine: 73, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !354, retainedNodes: !140)
!468 = !DILocalVariable(name: "this", arg: 1, scope: !467, type: !469, flags: DIFlagArtificial | DIFlagObjectPointer)
!469 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !342, size: 64)
!470 = !DILocation(line: 0, scope: !467)
!471 = !DILocalVariable(name: "node", arg: 2, scope: !467, file: !13, line: 73, type: !345)
!472 = !DILocation(line: 73, column: 18, scope: !467)
!473 = !DILocation(line: 74, column: 18, scope: !467)
!474 = !DILocation(line: 74, column: 5, scope: !467)
!475 = !DILocation(line: 74, column: 11, scope: !467)
!476 = !DILocation(line: 74, column: 16, scope: !467)
!477 = !DILocation(line: 75, column: 12, scope: !467)
!478 = !DILocation(line: 75, column: 5, scope: !467)
!479 = !DILocation(line: 75, column: 10, scope: !467)
!480 = !DILocation(line: 76, column: 3, scope: !467)
!481 = distinct !DISubprogram(name: "Get", linkageName: "_ZN8NodeList3GetEv", scope: !342, file: !13, line: 66, type: !351, scopeLine: 66, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !350, retainedNodes: !140)
!482 = !DILocalVariable(name: "this", arg: 1, scope: !481, type: !469, flags: DIFlagArtificial | DIFlagObjectPointer)
!483 = !DILocation(line: 0, scope: !481)
!484 = !DILocalVariable(name: "node", scope: !481, file: !13, line: 67, type: !345)
!485 = !DILocation(line: 67, column: 11, scope: !481)
!486 = !DILocation(line: 67, column: 18, scope: !481)
!487 = !DILocation(line: 68, column: 10, scope: !488)
!488 = distinct !DILexicalBlock(scope: !481, file: !13, line: 68, column: 9)
!489 = !DILocation(line: 68, column: 9, scope: !481)
!490 = !DILocation(line: 69, column: 7, scope: !488)
!491 = !DILocation(line: 70, column: 12, scope: !481)
!492 = !DILocation(line: 70, column: 18, scope: !481)
!493 = !DILocation(line: 70, column: 5, scope: !481)
!494 = !DILocation(line: 70, column: 10, scope: !481)
!495 = !DILocation(line: 71, column: 12, scope: !481)
!496 = !DILocation(line: 71, column: 5, scope: !481)
!497 = !DILocation(line: 72, column: 3, scope: !481)
!498 = distinct !DISubprogram(name: "Sounds", linkageName: "_ZN6SoundsC2Ev", scope: !33, file: !13, line: 87, type: !499, scopeLine: 87, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !501, retainedNodes: !140)
!499 = !DISubroutineType(types: !500)
!500 = !{null, !84}
!501 = !DISubprogram(name: "Sounds", scope: !33, type: !499, flags: DIFlagPublic | DIFlagArtificial | DIFlagPrototyped, spFlags: 0)
!502 = !DILocalVariable(name: "this", arg: 1, scope: !498, type: !503, flags: DIFlagArtificial | DIFlagObjectPointer)
!503 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !33, size: 64)
!504 = !DILocation(line: 0, scope: !498)
!505 = !DILocation(line: 87, column: 7, scope: !498)
!506 = distinct !DISubprogram(name: "AllocSample", linkageName: "_ZN6Sounds11AllocSampleEv", scope: !33, file: !13, line: 89, type: !82, scopeLine: 89, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !81, retainedNodes: !140)
!507 = !DILocalVariable(name: "this", arg: 1, scope: !506, type: !503, flags: DIFlagArtificial | DIFlagObjectPointer)
!508 = !DILocation(line: 0, scope: !506)
!509 = !DILocation(line: 90, column: 9, scope: !510)
!510 = distinct !DILexicalBlock(scope: !506, file: !13, line: 90, column: 9)
!511 = !DILocation(line: 90, column: 20, scope: !510)
!512 = !DILocation(line: 90, column: 9, scope: !506)
!513 = !DILocation(line: 91, column: 7, scope: !510)
!514 = !DILocalVariable(name: "sample", scope: !506, file: !13, line: 92, type: !41)
!515 = !DILocation(line: 92, column: 13, scope: !506)
!516 = !DILocation(line: 92, column: 23, scope: !506)
!517 = !DILocation(line: 92, column: 31, scope: !506)
!518 = !DILocation(line: 93, column: 18, scope: !506)
!519 = !DILocation(line: 93, column: 26, scope: !506)
!520 = !DILocation(line: 93, column: 5, scope: !506)
!521 = !DILocation(line: 93, column: 16, scope: !506)
!522 = !DILocation(line: 94, column: 12, scope: !506)
!523 = !DILocation(line: 94, column: 5, scope: !506)
!524 = !DILocation(line: 95, column: 3, scope: !506)
!525 = distinct !DISubprogram(name: "FreeSample", linkageName: "_ZN6Sounds10FreeSampleEi", scope: !33, file: !13, line: 96, type: !86, scopeLine: 96, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !85, retainedNodes: !140)
!526 = !DILocalVariable(name: "this", arg: 1, scope: !525, type: !503, flags: DIFlagArtificial | DIFlagObjectPointer)
!527 = !DILocation(line: 0, scope: !525)
!528 = !DILocalVariable(name: "index", arg: 2, scope: !525, file: !13, line: 96, type: !5)
!529 = !DILocation(line: 96, column: 23, scope: !525)
!530 = !DILocation(line: 97, column: 32, scope: !525)
!531 = !DILocation(line: 97, column: 5, scope: !525)
!532 = !DILocation(line: 97, column: 13, scope: !525)
!533 = !DILocation(line: 97, column: 20, scope: !525)
!534 = !DILocation(line: 97, column: 30, scope: !525)
!535 = !DILocation(line: 98, column: 18, scope: !525)
!536 = !DILocation(line: 98, column: 5, scope: !525)
!537 = !DILocation(line: 98, column: 16, scope: !525)
!538 = !DILocation(line: 99, column: 3, scope: !525)
!539 = distinct !DISubprogram(name: "Allocate", linkageName: "_ZN4Ring8AllocateEj", scope: !365, file: !13, line: 109, type: !373, scopeLine: 109, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !372, retainedNodes: !140)
!540 = !DILocalVariable(name: "this", arg: 1, scope: !539, type: !541, flags: DIFlagArtificial | DIFlagObjectPointer)
!541 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !365, size: 64)
!542 = !DILocation(line: 0, scope: !539)
!543 = !DILocalVariable(name: "size", arg: 2, scope: !539, file: !13, line: 109, type: !31)
!544 = !DILocation(line: 109, column: 27, scope: !539)
!545 = !DILocation(line: 110, column: 9, scope: !546)
!546 = distinct !DILexicalBlock(scope: !539, file: !13, line: 110, column: 9)
!547 = !DILocation(line: 110, column: 14, scope: !546)
!548 = !DILocation(line: 110, column: 12, scope: !546)
!549 = !DILocation(line: 110, column: 19, scope: !546)
!550 = !DILocation(line: 110, column: 9, scope: !539)
!551 = !DILocation(line: 111, column: 7, scope: !546)
!552 = !DILocation(line: 111, column: 10, scope: !546)
!553 = !DILocalVariable(name: "result", scope: !539, file: !13, line: 112, type: !6)
!554 = !DILocation(line: 112, column: 11, scope: !539)
!555 = !DILocation(line: 112, column: 20, scope: !539)
!556 = !DILocation(line: 112, column: 29, scope: !539)
!557 = !DILocation(line: 112, column: 27, scope: !539)
!558 = !DILocation(line: 113, column: 11, scope: !539)
!559 = !DILocation(line: 113, column: 5, scope: !539)
!560 = !DILocation(line: 113, column: 8, scope: !539)
!561 = !DILocation(line: 114, column: 12, scope: !539)
!562 = !DILocation(line: 114, column: 5, scope: !539)
!563 = distinct !DISubprogram(name: "Menu", linkageName: "_ZN4MenuC2Ev", scope: !88, file: !13, line: 133, type: !130, scopeLine: 133, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !564, retainedNodes: !140)
!564 = !DISubprogram(name: "Menu", scope: !88, type: !130, flags: DIFlagPublic | DIFlagArtificial | DIFlagPrototyped, spFlags: 0)
!565 = !DILocalVariable(name: "this", arg: 1, scope: !563, type: !566, flags: DIFlagArtificial | DIFlagObjectPointer)
!566 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !88, size: 64)
!567 = !DILocation(line: 0, scope: !563)
!568 = !DILocation(line: 133, column: 7, scope: !563)
!569 = distinct !DISubprogram(name: "NewButton", linkageName: "_ZN4Menu9NewButtonEv", scope: !88, file: !13, line: 135, type: !126, scopeLine: 135, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !125, retainedNodes: !140)
!570 = !DILocalVariable(name: "this", arg: 1, scope: !569, type: !566, flags: DIFlagArtificial | DIFlagObjectPointer)
!571 = !DILocation(line: 0, scope: !569)
!572 = !DILocation(line: 136, column: 5, scope: !569)
!573 = !DILocation(line: 136, column: 13, scope: !569)
!574 = !DILocation(line: 137, column: 13, scope: !569)
!575 = !DILocation(line: 137, column: 21, scope: !569)
!576 = !DILocation(line: 137, column: 5, scope: !569)
!577 = distinct !DISubprogram(name: "Clear", linkageName: "_ZN4Menu5ClearEv", scope: !88, file: !13, line: 139, type: !130, scopeLine: 139, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !129, retainedNodes: !140)
!578 = !DILocalVariable(name: "this", arg: 1, scope: !577, type: !566, flags: DIFlagArtificial | DIFlagObjectPointer)
!579 = !DILocation(line: 0, scope: !577)
!580 = !DILocation(line: 139, column: 18, scope: !577)
!581 = !DILocation(line: 139, column: 26, scope: !577)
!582 = !DILocation(line: 139, column: 35, scope: !577)
!583 = distinct !DISubprogram(name: "vector", linkageName: "_ZNSt6vectorI6ButtonEC2Ev", scope: !91, file: !37, line: 8, type: !97, scopeLine: 8, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !96, retainedNodes: !140)
!584 = !DILocalVariable(name: "this", arg: 1, scope: !583, type: !271, flags: DIFlagArtificial | DIFlagObjectPointer)
!585 = !DILocation(line: 0, scope: !583)
!586 = !DILocation(line: 8, column: 14, scope: !583)
!587 = !DILocation(line: 8, column: 30, scope: !583)
!588 = !DILocation(line: 8, column: 40, scope: !583)
!589 = !DILocation(line: 8, column: 49, scope: !583)
!590 = distinct !DISubprogram(name: "Raw", linkageName: "_ZN8Unpacker3RawEi", scope: !390, file: !13, line: 178, type: !398, scopeLine: 178, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !397, retainedNodes: !140)
!591 = !DILocalVariable(name: "this", arg: 1, scope: !590, type: !592, flags: DIFlagArtificial | DIFlagObjectPointer)
!592 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !390, size: 64)
!593 = !DILocation(line: 0, scope: !590)
!594 = !DILocalVariable(name: "count", arg: 2, scope: !590, file: !13, line: 178, type: !5)
!595 = !DILocation(line: 178, column: 32, scope: !590)
!596 = !DILocation(line: 179, column: 9, scope: !597)
!597 = distinct !DILexicalBlock(scope: !590, file: !13, line: 179, column: 9)
!598 = !DILocation(line: 179, column: 18, scope: !597)
!599 = !DILocation(line: 179, column: 16, scope: !597)
!600 = !DILocation(line: 179, column: 26, scope: !597)
!601 = !DILocation(line: 179, column: 24, scope: !597)
!602 = !DILocation(line: 179, column: 9, scope: !590)
!603 = !DILocation(line: 180, column: 7, scope: !597)
!604 = !DILocalVariable(name: "result", scope: !590, file: !13, line: 181, type: !393)
!605 = !DILocation(line: 181, column: 26, scope: !590)
!606 = !DILocation(line: 181, column: 35, scope: !590)
!607 = !DILocation(line: 181, column: 42, scope: !590)
!608 = !DILocation(line: 181, column: 40, scope: !590)
!609 = !DILocation(line: 182, column: 15, scope: !590)
!610 = !DILocation(line: 182, column: 5, scope: !590)
!611 = !DILocation(line: 182, column: 12, scope: !590)
!612 = !DILocation(line: 183, column: 12, scope: !590)
!613 = !DILocation(line: 183, column: 5, scope: !590)
!614 = !DILocation(line: 184, column: 3, scope: !590)
!615 = distinct !DISubprogram(name: "~Arena", linkageName: "_ZN5ArenaD2Ev", scope: !17, file: !13, line: 10, type: !23, scopeLine: 10, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !26, retainedNodes: !140)
!616 = !DILocalVariable(name: "this", arg: 1, scope: !615, type: !410, flags: DIFlagArtificial | DIFlagObjectPointer)
!617 = !DILocation(line: 0, scope: !615)
!618 = !DILocation(line: 10, column: 19, scope: !619)
!619 = distinct !DILexicalBlock(scope: !615, file: !13, line: 10, column: 12)
!620 = !DILocation(line: 10, column: 14, scope: !619)
!621 = !DILocation(line: 10, column: 27, scope: !615)
!622 = distinct !DISubprogram(name: "use_numbers", linkageName: "_Z11use_numbersR10Containers", scope: !13, file: !13, line: 236, type: !623, scopeLine: 236, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !140)
!623 = !DISubroutineType(types: !624)
!624 = !{null, !625}
!625 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !626, size: 64)
!626 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "Containers", file: !13, line: 217, size: 256, flags: DIFlagTypePassByValue | DIFlagNonTrivial, elements: !627, identifier: "_ZTS10Containers")
!627 = !{!628, !629, !630, !634}
!628 = !DIDerivedType(tag: DW_TAG_member, name: "slots", scope: !626, file: !13, line: 232, baseType: !36, size: 192)
!629 = !DIDerivedType(tag: DW_TAG_member, name: "first_free", scope: !626, file: !13, line: 233, baseType: !5, size: 32, offset: 192)
!630 = !DISubprogram(name: "CreateContainer", linkageName: "_ZN10Containers15CreateContainerEv", scope: !626, file: !13, line: 219, type: !631, scopeLine: 219, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!631 = !DISubroutineType(types: !632)
!632 = !{!5, !633}
!633 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !626, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!634 = !DISubprogram(name: "DeleteContainer", linkageName: "_ZN10Containers15DeleteContainerEi", scope: !626, file: !13, line: 226, type: !635, scopeLine: 226, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!635 = !DISubroutineType(types: !636)
!636 = !{null, !633, !5}
!637 = !DILocalVariable(name: "containers", arg: 1, scope: !622, file: !13, line: 236, type: !625)
!638 = !DILocation(line: 236, column: 30, scope: !622)
!639 = !DILocation(line: 237, column: 3, scope: !622)
!640 = !DILocation(line: 237, column: 30, scope: !622)
!641 = !DILocation(line: 237, column: 41, scope: !622)
!642 = !DILocation(line: 237, column: 14, scope: !622)
!643 = !DILocation(line: 238, column: 1, scope: !622)
!644 = distinct !DISubprogram(name: "DeleteContainer", linkageName: "_ZN10Containers15DeleteContainerEi", scope: !626, file: !13, line: 226, type: !635, scopeLine: 226, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !634, retainedNodes: !140)
!645 = !DILocalVariable(name: "this", arg: 1, scope: !644, type: !646, flags: DIFlagArtificial | DIFlagObjectPointer)
!646 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !626, size: 64)
!647 = !DILocation(line: 0, scope: !644)
!648 = !DILocalVariable(name: "index", arg: 2, scope: !644, file: !13, line: 226, type: !5)
!649 = !DILocation(line: 226, column: 28, scope: !644)
!650 = !DILocation(line: 227, column: 30, scope: !644)
!651 = !DILocation(line: 227, column: 5, scope: !644)
!652 = !DILocation(line: 227, column: 11, scope: !644)
!653 = !DILocation(line: 227, column: 18, scope: !644)
!654 = !DILocation(line: 227, column: 28, scope: !644)
!655 = !DILocation(line: 228, column: 18, scope: !644)
!656 = !DILocation(line: 228, column: 5, scope: !644)
!657 = !DILocation(line: 228, column: 16, scope: !644)
!658 = !DILocation(line: 229, column: 3, scope: !644)
!659 = distinct !DISubprogram(name: "CreateContainer", linkageName: "_ZN10Containers15CreateContainerEv", scope: !626, file: !13, line: 219, type: !631, scopeLine: 219, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !630, retainedNodes: !140)
!660 = !DILocalVariable(name: "this", arg: 1, scope: !659, type: !646, flags: DIFlagArtificial | DIFlagObjectPointer)
!661 = !DILocation(line: 0, scope: !659)
!662 = !DILocation(line: 220, column: 9, scope: !663)
!663 = distinct !DILexicalBlock(scope: !659, file: !13, line: 220, column: 9)
!664 = !DILocation(line: 220, column: 20, scope: !663)
!665 = !DILocation(line: 220, column: 9, scope: !659)
!666 = !DILocation(line: 221, column: 7, scope: !663)
!667 = !DILocalVariable(name: "index", scope: !659, file: !13, line: 222, type: !5)
!668 = !DILocation(line: 222, column: 9, scope: !659)
!669 = !DILocation(line: 222, column: 17, scope: !659)
!670 = !DILocation(line: 223, column: 18, scope: !659)
!671 = !DILocation(line: 223, column: 24, scope: !659)
!672 = !DILocation(line: 223, column: 31, scope: !659)
!673 = !DILocation(line: 223, column: 5, scope: !659)
!674 = !DILocation(line: 223, column: 16, scope: !659)
!675 = !DILocation(line: 224, column: 12, scope: !659)
!676 = !DILocation(line: 224, column: 5, scope: !659)
!677 = !DILocation(line: 225, column: 3, scope: !659)
!678 = distinct !DISubprogram(name: "vector", linkageName: "_ZNSt6vectorI6SampleEC2Ev", scope: !36, file: !37, line: 8, type: !51, scopeLine: 8, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !50, retainedNodes: !140)
!679 = !DILocalVariable(name: "this", arg: 1, scope: !678, type: !680, flags: DIFlagArtificial | DIFlagObjectPointer)
!680 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !36, size: 64)
!681 = !DILocation(line: 0, scope: !678)
!682 = !DILocation(line: 8, column: 14, scope: !678)
!683 = !DILocation(line: 8, column: 30, scope: !678)
!684 = !DILocation(line: 8, column: 40, scope: !678)
!685 = !DILocation(line: 8, column: 49, scope: !678)
!686 = distinct !DISubprogram(name: "operator[]", linkageName: "_ZNSt6vectorI6SampleEixEm", scope: !36, file: !37, line: 9, type: !55, scopeLine: 9, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !54, retainedNodes: !140)
!687 = !DILocalVariable(name: "this", arg: 1, scope: !686, type: !680, flags: DIFlagArtificial | DIFlagObjectPointer)
!688 = !DILocation(line: 0, scope: !686)
!689 = !DILocalVariable(name: "n", arg: 2, scope: !686, file: !37, line: 9, type: !10)
!690 = !DILocation(line: 9, column: 31, scope: !686)
!691 = !DILocation(line: 9, column: 43, scope: !686)
!692 = !DILocation(line: 9, column: 49, scope: !686)
!693 = !DILocation(line: 9, column: 36, scope: !686)
!694 = distinct !DISubprogram(name: "emplace_back", linkageName: "_ZNSt6vectorI6ButtonE12emplace_backEv", scope: !91, file: !37, line: 11, type: !105, scopeLine: 11, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !107, retainedNodes: !140)
!695 = !DILocalVariable(name: "this", arg: 1, scope: !694, type: !271, flags: DIFlagArtificial | DIFlagObjectPointer)
!696 = !DILocation(line: 0, scope: !694)
!697 = !DILocation(line: 12, column: 5, scope: !694)
!698 = !DILocation(line: 13, column: 12, scope: !694)
!699 = !DILocation(line: 13, column: 18, scope: !694)
!700 = !DILocation(line: 13, column: 23, scope: !694)
!701 = !DILocation(line: 13, column: 5, scope: !694)
!702 = distinct !DISubprogram(name: "back", linkageName: "_ZNSt6vectorI6ButtonE4backEv", scope: !91, file: !37, line: 10, type: !105, scopeLine: 10, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !104, retainedNodes: !140)
!703 = !DILocalVariable(name: "this", arg: 1, scope: !702, type: !271, flags: DIFlagArtificial | DIFlagObjectPointer)
!704 = !DILocation(line: 0, scope: !702)
!705 = !DILocation(line: 10, column: 22, scope: !702)
!706 = !DILocation(line: 10, column: 28, scope: !702)
!707 = !DILocation(line: 10, column: 34, scope: !702)
!708 = !DILocation(line: 10, column: 15, scope: !702)
!709 = distinct !DISubprogram(name: "grow", linkageName: "_ZNSt6vectorI6ButtonE4growEv", scope: !91, file: !37, line: 28, type: !97, scopeLine: 28, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !122, retainedNodes: !140)
!710 = !DILocalVariable(name: "this", arg: 1, scope: !709, type: !271, flags: DIFlagArtificial | DIFlagObjectPointer)
!711 = !DILocation(line: 0, scope: !709)
!712 = !DILocation(line: 29, column: 7, scope: !713)
!713 = distinct !DILexicalBlock(scope: !709, file: !37, line: 29, column: 7)
!714 = !DILocation(line: 29, column: 15, scope: !713)
!715 = !DILocation(line: 29, column: 13, scope: !713)
!716 = !DILocation(line: 29, column: 7, scope: !709)
!717 = !DILocation(line: 30, column: 5, scope: !713)
!718 = !DILocation(line: 31, column: 10, scope: !709)
!719 = !DILocation(line: 31, column: 17, scope: !709)
!720 = !DILocation(line: 31, column: 22, scope: !709)
!721 = !DILocation(line: 31, column: 3, scope: !709)
!722 = !DILocation(line: 31, column: 8, scope: !709)
!723 = !DILocalVariable(name: "wider", scope: !709, file: !37, line: 32, type: !11)
!724 = !DILocation(line: 32, column: 6, scope: !709)
!725 = !DILocation(line: 32, column: 26, scope: !709)
!726 = !DILocation(line: 32, column: 31, scope: !709)
!727 = !DILocation(line: 32, column: 19, scope: !709)
!728 = !DILocalVariable(name: "i", scope: !729, file: !37, line: 33, type: !10)
!729 = distinct !DILexicalBlock(scope: !709, file: !37, line: 33, column: 3)
!730 = !DILocation(line: 33, column: 22, scope: !729)
!731 = !DILocation(line: 33, column: 8, scope: !729)
!732 = !DILocation(line: 33, column: 29, scope: !733)
!733 = distinct !DILexicalBlock(scope: !729, file: !37, line: 33, column: 3)
!734 = !DILocation(line: 33, column: 33, scope: !733)
!735 = !DILocation(line: 33, column: 31, scope: !733)
!736 = !DILocation(line: 33, column: 3, scope: !729)
!737 = !DILocation(line: 34, column: 16, scope: !733)
!738 = !DILocation(line: 34, column: 22, scope: !733)
!739 = !DILocation(line: 34, column: 5, scope: !733)
!740 = !DILocation(line: 34, column: 11, scope: !733)
!741 = !DILocation(line: 34, column: 14, scope: !733)
!742 = !DILocation(line: 33, column: 41, scope: !733)
!743 = !DILocation(line: 33, column: 3, scope: !733)
!744 = distinct !{!744, !736, !745, !239}
!745 = !DILocation(line: 34, column: 23, scope: !729)
!746 = !DILocation(line: 35, column: 8, scope: !709)
!747 = !DILocation(line: 35, column: 3, scope: !709)
!748 = !DILocation(line: 36, column: 11, scope: !709)
!749 = !DILocation(line: 36, column: 3, scope: !709)
!750 = !DILocation(line: 36, column: 9, scope: !709)
!751 = !DILocation(line: 37, column: 1, scope: !709)
!752 = distinct !DISubprogram(name: "clear", linkageName: "_ZNSt6vectorI6ButtonE5clearEv", scope: !91, file: !37, line: 19, type: !97, scopeLine: 19, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !113, retainedNodes: !140)
!753 = !DILocalVariable(name: "this", arg: 1, scope: !752, type: !271, flags: DIFlagArtificial | DIFlagObjectPointer)
!754 = !DILocation(line: 0, scope: !752)
!755 = !DILocation(line: 19, column: 18, scope: !752)
!756 = !DILocation(line: 19, column: 24, scope: !752)
!757 = !DILocation(line: 19, column: 29, scope: !752)
