; ModuleID = '/target/source/calls.cpp'
source_filename = "/target/source/calls.cpp"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

%struct.List = type { [4 x ptr], i32 }
%struct.File = type { %struct.Stream, [64 x i8] }
%struct.Stream = type { ptr }
%struct.Packer = type { [64 x i8] }
%struct.Handler = type { ptr }
%struct.Handler.0 = type { ptr }
%struct.Owner = type { ptr, ptr }

$_ZN4FileC2Ev = comdat any

$_ZN5OwnerC2Ev = comdat any

$_ZN6Packer3AddEPKvj = comdat any

$_ZN7HandlerIiEclEi = comdat any

$_ZN7HandlerIPvEclES0_ = comdat any

$_ZN4FileD2Ev = comdat any

$_ZN4FileD0Ev = comdat any

$_ZN6StreamC2Ev = comdat any

$_ZN6StreamD2Ev = comdat any

$_ZN6StreamD0Ev = comdat any

$_ZN5Owner3GetEv = comdat any

$_ZTS6Stream = comdat any

$_ZTI6Stream = comdat any

$_ZTV6Stream = comdat any

$_ZTV5Owner = comdat any

$_ZTS5Owner = comdat any

$_ZTI5Owner = comdat any

@.str = private unnamed_addr constant [3 x i8] c"%d\00", align 1, !dbg !0
@finish = dso_local global ptr null, align 8, !dbg !8
@_ZTV4File = dso_local unnamed_addr constant { [5 x ptr] } { [5 x ptr] [ptr null, ptr @_ZTI4File, ptr @_ZN4FileD2Ev, ptr @_ZN4FileD0Ev, ptr @_ZN4File4ReadEPvj] }, align 8
@_ZTVN10__cxxabiv120__si_class_type_infoE = external global [0 x ptr]
@_ZTS4File = dso_local constant [6 x i8] c"4File\00", align 1
@_ZTVN10__cxxabiv117__class_type_infoE = external global [0 x ptr]
@_ZTS6Stream = linkonce_odr dso_local constant [8 x i8] c"6Stream\00", comdat, align 1
@_ZTI6Stream = linkonce_odr dso_local constant { ptr, ptr } { ptr getelementptr inbounds (ptr, ptr @_ZTVN10__cxxabiv117__class_type_infoE, i64 2), ptr @_ZTS6Stream }, comdat, align 8
@_ZTI4File = dso_local constant { ptr, ptr, ptr } { ptr getelementptr inbounds (ptr, ptr @_ZTVN10__cxxabiv120__si_class_type_infoE, i64 2), ptr @_ZTS4File, ptr @_ZTI6Stream }, align 8
@_ZTV6Stream = linkonce_odr dso_local unnamed_addr constant { [5 x ptr] } { [5 x ptr] [ptr null, ptr @_ZTI6Stream, ptr @_ZN6StreamD2Ev, ptr @_ZN6StreamD0Ev, ptr @__cxa_pure_virtual] }, comdat, align 8
@_ZTV5Owner = linkonce_odr dso_local unnamed_addr constant { [3 x ptr] } { [3 x ptr] [ptr null, ptr @_ZTI5Owner, ptr @_ZN5Owner3GetEv] }, comdat, align 8
@_ZTS5Owner = linkonce_odr dso_local constant [7 x i8] c"5Owner\00", comdat, align 1
@_ZTI5Owner = linkonce_odr dso_local constant { ptr, ptr } { ptr getelementptr inbounds (ptr, ptr @_ZTVN10__cxxabiv117__class_type_infoE, i64 2), ptr @_ZTS5Owner }, comdat, align 8

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define dso_local void @_Z8mem_copyPvPKvj(ptr noundef %0, ptr noundef %1, i32 noundef %2) #0 !dbg !43 {
  %4 = alloca ptr, align 8
  %5 = alloca ptr, align 8
  %6 = alloca i32, align 4
  store ptr %0, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !49, metadata !DIExpression()), !dbg !50
  store ptr %1, ptr %5, align 8
  call void @llvm.dbg.declare(metadata ptr %5, metadata !51, metadata !DIExpression()), !dbg !52
  store i32 %2, ptr %6, align 4
  call void @llvm.dbg.declare(metadata ptr %6, metadata !53, metadata !DIExpression()), !dbg !54
  %7 = load ptr, ptr %4, align 8, !dbg !55
  %8 = load ptr, ptr %5, align 8, !dbg !56
  %9 = load i32, ptr %6, align 4, !dbg !57
  %10 = zext i32 %9 to i64, !dbg !57
  call void @llvm.memcpy.p0.p0.i64(ptr align 1 %7, ptr align 1 %8, i64 %10, i1 false), !dbg !58
  ret void, !dbg !59
}

; Function Attrs: nocallback nofree nosync nounwind speculatable willreturn memory(none)
declare void @llvm.dbg.declare(metadata, metadata, metadata) #1

; Function Attrs: nocallback nofree nounwind willreturn memory(argmem: readwrite)
declare void @llvm.memcpy.p0.p0.i64(ptr noalias nocapture writeonly, ptr noalias nocapture readonly, i64, i1 immarg) #2

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define dso_local void @_Z8mem_zeroPvj(ptr noundef %0, i32 noundef %1) #0 !dbg !60 {
  %3 = alloca ptr, align 8
  %4 = alloca i32, align 4
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !63, metadata !DIExpression()), !dbg !64
  store i32 %1, ptr %4, align 4
  call void @llvm.dbg.declare(metadata ptr %4, metadata !65, metadata !DIExpression()), !dbg !66
  %5 = load ptr, ptr %3, align 8, !dbg !67
  %6 = load i32, ptr %4, align 4, !dbg !68
  %7 = zext i32 %6 to i64, !dbg !68
  call void @llvm.memset.p0.i64(ptr align 1 %5, i8 0, i64 %7, i1 false), !dbg !69
  ret void, !dbg !70
}

; Function Attrs: nocallback nofree nounwind willreturn memory(argmem: write)
declare void @llvm.memset.p0.i64(ptr nocapture writeonly, i8, i64, i1 immarg) #3

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local noundef i32 @_Z8str_samePKcS0_(ptr noundef %0, ptr noundef %1) #4 !dbg !71 {
  %3 = alloca ptr, align 8
  %4 = alloca ptr, align 8
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !75, metadata !DIExpression()), !dbg !76
  store ptr %1, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !77, metadata !DIExpression()), !dbg !78
  %5 = load ptr, ptr %3, align 8, !dbg !79
  %6 = load ptr, ptr %4, align 8, !dbg !80
  %7 = call i32 @strcmp(ptr noundef %5, ptr noundef %6), !dbg !81
  %8 = icmp eq i32 %7, 0, !dbg !82
  %9 = zext i1 %8 to i32, !dbg !81
  ret i32 %9, !dbg !83
}

declare i32 @strcmp(ptr noundef, ptr noundef) #5

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local noundef ptr @_Z13checked_allocj(i32 noundef %0) #4 !dbg !84 {
  %2 = alloca i32, align 4
  store i32 %0, ptr %2, align 4
  call void @llvm.dbg.declare(metadata ptr %2, metadata !87, metadata !DIExpression()), !dbg !88
  %3 = load i32, ptr %2, align 4, !dbg !89
  %4 = zext i32 %3 to i64, !dbg !89
  %5 = call ptr @malloc(i64 noundef %4) #10, !dbg !90
  ret ptr %5, !dbg !91
}

; Function Attrs: allocsize(0)
declare ptr @malloc(i64 noundef) #6

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define dso_local void @_Z12assign_stateP5StatePKS_(ptr noundef %0, ptr noundef %1) #0 !dbg !92 {
  %3 = alloca ptr, align 8
  %4 = alloca ptr, align 8
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !104, metadata !DIExpression()), !dbg !105
  store ptr %1, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !106, metadata !DIExpression()), !dbg !107
  %5 = load ptr, ptr %4, align 8, !dbg !108
  %6 = load ptr, ptr %3, align 8, !dbg !109
  call void @llvm.memcpy.p0.p0.i64(ptr align 4 %6, ptr align 4 %5, i64 80, i1 false), !dbg !110
  ret void, !dbg !111
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define dso_local void @_Z10copy_stateP5StatePKS_(ptr noundef %0, ptr noundef %1) #0 !dbg !112 {
  %3 = alloca ptr, align 8
  %4 = alloca ptr, align 8
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !113, metadata !DIExpression()), !dbg !114
  store ptr %1, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !115, metadata !DIExpression()), !dbg !116
  %5 = load ptr, ptr %3, align 8, !dbg !117
  %6 = load ptr, ptr %4, align 8, !dbg !118
  call void @_Z8mem_copyPvPKvj(ptr noundef %5, ptr noundef %6, i32 noundef 80), !dbg !119
  ret void, !dbg !120
}

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local void @_Z3runPcPKcjP5StateS3_(ptr noundef %0, ptr noundef %1, i32 noundef %2, ptr noundef %3, ptr noundef %4) #4 !dbg !121 {
  %6 = alloca ptr, align 8
  %7 = alloca ptr, align 8
  %8 = alloca i32, align 4
  %9 = alloca ptr, align 8
  %10 = alloca ptr, align 8
  %11 = alloca ptr, align 8
  store ptr %0, ptr %6, align 8
  call void @llvm.dbg.declare(metadata ptr %6, metadata !125, metadata !DIExpression()), !dbg !126
  store ptr %1, ptr %7, align 8
  call void @llvm.dbg.declare(metadata ptr %7, metadata !127, metadata !DIExpression()), !dbg !128
  store i32 %2, ptr %8, align 4
  call void @llvm.dbg.declare(metadata ptr %8, metadata !129, metadata !DIExpression()), !dbg !130
  store ptr %3, ptr %9, align 8
  call void @llvm.dbg.declare(metadata ptr %9, metadata !131, metadata !DIExpression()), !dbg !132
  store ptr %4, ptr %10, align 8
  call void @llvm.dbg.declare(metadata ptr %10, metadata !133, metadata !DIExpression()), !dbg !134
  %12 = load ptr, ptr %6, align 8, !dbg !135
  %13 = load ptr, ptr %7, align 8, !dbg !136
  %14 = load i32, ptr %8, align 4, !dbg !137
  call void @_Z8mem_copyPvPKvj(ptr noundef %12, ptr noundef %13, i32 noundef %14), !dbg !138
  %15 = load ptr, ptr %6, align 8, !dbg !139
  call void @_Z8mem_zeroPvj(ptr noundef %15, i32 noundef 16), !dbg !140
  %16 = load ptr, ptr %6, align 8, !dbg !141
  %17 = load ptr, ptr %7, align 8, !dbg !143
  %18 = call noundef i32 @_Z8str_samePKcS0_(ptr noundef %16, ptr noundef %17), !dbg !144
  %19 = icmp ne i32 %18, 0, !dbg !144
  br i1 %19, label %27, label %20, !dbg !145

20:                                               ; preds = %5
  %21 = load ptr, ptr %6, align 8, !dbg !146
  %22 = load ptr, ptr %7, align 8, !dbg !147
  %23 = load i32, ptr %8, align 4, !dbg !148
  %24 = zext i32 %23 to i64, !dbg !148
  %25 = call i32 @memcmp(ptr noundef %21, ptr noundef %22, i64 noundef %24), !dbg !149
  %26 = icmp eq i32 %25, 0, !dbg !150
  br i1 %26, label %27, label %28, !dbg !151

27:                                               ; preds = %20, %5
  br label %36, !dbg !152

28:                                               ; preds = %20
  %29 = load ptr, ptr %9, align 8, !dbg !153
  %30 = load ptr, ptr %10, align 8, !dbg !154
  call void @_Z12assign_stateP5StatePKS_(ptr noundef %29, ptr noundef %30), !dbg !155
  %31 = load ptr, ptr %9, align 8, !dbg !156
  %32 = load ptr, ptr %10, align 8, !dbg !157
  call void @_Z10copy_stateP5StatePKS_(ptr noundef %31, ptr noundef %32), !dbg !158
  call void @llvm.dbg.declare(metadata ptr %11, metadata !159, metadata !DIExpression()), !dbg !160
  %33 = load i32, ptr %8, align 4, !dbg !161
  %34 = call noundef ptr @_Z13checked_allocj(i32 noundef %33), !dbg !162
  store ptr %34, ptr %11, align 8, !dbg !160
  %35 = load ptr, ptr %11, align 8, !dbg !163
  call void @free(ptr noundef %35), !dbg !164
  br label %36, !dbg !165

36:                                               ; preds = %28, %27
  ret void, !dbg !165
}

declare i32 @memcmp(ptr noundef, ptr noundef, i64 noundef) #5

declare void @free(ptr noundef) #5

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define dso_local void @_Z4keepP4ListPKPv(ptr noundef %0, ptr noundef %1) #0 !dbg !166 {
  %3 = alloca ptr, align 8
  %4 = alloca ptr, align 8
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !179, metadata !DIExpression()), !dbg !180
  store ptr %1, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !181, metadata !DIExpression()), !dbg !182
  %5 = load ptr, ptr %4, align 8, !dbg !183
  %6 = load ptr, ptr %5, align 8, !dbg !184
  %7 = load ptr, ptr %3, align 8, !dbg !185
  %8 = getelementptr inbounds %struct.List, ptr %7, i32 0, i32 0, !dbg !186
  %9 = load ptr, ptr %3, align 8, !dbg !187
  %10 = getelementptr inbounds %struct.List, ptr %9, i32 0, i32 1, !dbg !188
  %11 = load i32, ptr %10, align 8, !dbg !189
  %12 = add nsw i32 %11, 1, !dbg !189
  store i32 %12, ptr %10, align 8, !dbg !189
  %13 = sext i32 %11 to i64, !dbg !185
  %14 = getelementptr inbounds [4 x ptr], ptr %8, i64 0, i64 %13, !dbg !185
  store ptr %6, ptr %14, align 8, !dbg !190
  ret void, !dbg !191
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define dso_local void @_Z6changePPv(ptr noundef %0) #0 !dbg !192 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !196, metadata !DIExpression()), !dbg !197
  %3 = load ptr, ptr %2, align 8, !dbg !198
  store ptr null, ptr %3, align 8, !dbg !199
  ret void, !dbg !200
}

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local noundef ptr @_Z9make_keptP4List(ptr noundef %0) #4 !dbg !201 {
  %2 = alloca ptr, align 8
  %3 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !204, metadata !DIExpression()), !dbg !205
  call void @llvm.dbg.declare(metadata ptr %3, metadata !206, metadata !DIExpression()), !dbg !207
  %4 = call ptr @malloc(i64 noundef 32) #10, !dbg !208
  store ptr %4, ptr %3, align 8, !dbg !207
  %5 = load ptr, ptr %2, align 8, !dbg !209
  call void @_Z4keepP4ListPKPv(ptr noundef %5, ptr noundef %3), !dbg !210
  %6 = load ptr, ptr %3, align 8, !dbg !211
  ret ptr %6, !dbg !212
}

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local noundef ptr @_Z9make_lostv() #4 !dbg !213 {
  %1 = alloca ptr, align 8
  call void @llvm.dbg.declare(metadata ptr %1, metadata !216, metadata !DIExpression()), !dbg !217
  %2 = call ptr @malloc(i64 noundef 32) #10, !dbg !218
  store ptr %2, ptr %1, align 8, !dbg !217
  call void @_Z6changePPv(ptr noundef %1), !dbg !219
  %3 = load ptr, ptr %1, align 8, !dbg !220
  ret ptr %3, !dbg !221
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define dso_local void @_ZN4File4ReadEPvj(ptr noundef nonnull align 8 dereferenceable(72) %0, ptr noundef %1, i32 noundef %2) unnamed_addr #0 align 2 !dbg !222 {
  %4 = alloca ptr, align 8
  %5 = alloca ptr, align 8
  %6 = alloca i32, align 4
  store ptr %0, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !234, metadata !DIExpression()), !dbg !236
  store ptr %1, ptr %5, align 8
  call void @llvm.dbg.declare(metadata ptr %5, metadata !237, metadata !DIExpression()), !dbg !238
  store i32 %2, ptr %6, align 4
  call void @llvm.dbg.declare(metadata ptr %6, metadata !239, metadata !DIExpression()), !dbg !240
  %7 = load ptr, ptr %4, align 8
  %8 = load ptr, ptr %5, align 8, !dbg !241
  %9 = getelementptr inbounds %struct.File, ptr %7, i32 0, i32 1, !dbg !242
  %10 = getelementptr inbounds [64 x i8], ptr %9, i64 0, i64 0, !dbg !242
  %11 = load i32, ptr %6, align 4, !dbg !243
  call void @_Z8mem_copyPvPKvj(ptr noundef %8, ptr noundef %10, i32 noundef %11), !dbg !244
  ret void, !dbg !245
}

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local void @_Z4loadP6StreamPc(ptr noundef %0, ptr noundef %1) #4 !dbg !246 {
  %3 = alloca ptr, align 8
  %4 = alloca ptr, align 8
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !249, metadata !DIExpression()), !dbg !250
  store ptr %1, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !251, metadata !DIExpression()), !dbg !252
  %5 = load ptr, ptr %3, align 8, !dbg !253
  %6 = load ptr, ptr %4, align 8, !dbg !254
  %7 = load ptr, ptr %5, align 8, !dbg !255
  %8 = getelementptr inbounds ptr, ptr %7, i64 2, !dbg !255
  %9 = load ptr, ptr %8, align 8, !dbg !255
  call void %9(ptr noundef nonnull align 8 dereferenceable(8) %5, ptr noundef %6, i32 noundef 4), !dbg !255
  ret void, !dbg !256
}

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local void @_Z12load_throughP5OwnerPc(ptr noundef %0, ptr noundef %1) #4 !dbg !257 {
  %3 = alloca ptr, align 8
  %4 = alloca ptr, align 8
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !269, metadata !DIExpression()), !dbg !270
  store ptr %1, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !271, metadata !DIExpression()), !dbg !272
  %5 = load ptr, ptr %3, align 8, !dbg !273
  %6 = load ptr, ptr %5, align 8, !dbg !274
  %7 = getelementptr inbounds ptr, ptr %6, i64 0, !dbg !274
  %8 = load ptr, ptr %7, align 8, !dbg !274
  %9 = call noundef ptr %8(ptr noundef nonnull align 8 dereferenceable(16) %5), !dbg !274
  %10 = load ptr, ptr %4, align 8, !dbg !275
  %11 = load ptr, ptr %9, align 8, !dbg !276
  %12 = getelementptr inbounds ptr, ptr %11, i64 2, !dbg !276
  %13 = load ptr, ptr %12, align 8, !dbg !276
  call void %13(ptr noundef nonnull align 8 dereferenceable(8) %9, ptr noundef %10, i32 noundef 5), !dbg !276
  ret void, !dbg !277
}

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local void @_Z12load_untypedPvPc(ptr noundef %0, ptr noundef %1) #4 !dbg !278 {
  %3 = alloca ptr, align 8
  %4 = alloca ptr, align 8
  %5 = alloca ptr, align 8
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !281, metadata !DIExpression()), !dbg !282
  store ptr %1, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !283, metadata !DIExpression()), !dbg !284
  call void @llvm.dbg.declare(metadata ptr %5, metadata !285, metadata !DIExpression()), !dbg !286
  %6 = load ptr, ptr %3, align 8, !dbg !287
  store ptr %6, ptr %5, align 8, !dbg !286
  %7 = load ptr, ptr %5, align 8, !dbg !288
  %8 = load ptr, ptr %4, align 8, !dbg !289
  %9 = load ptr, ptr %7, align 8, !dbg !290
  %10 = getelementptr inbounds ptr, ptr %9, i64 2, !dbg !290
  %11 = load ptr, ptr %10, align 8, !dbg !290
  call void %11(ptr noundef nonnull align 8 dereferenceable(8) %7, ptr noundef %8, i32 noundef 6), !dbg !290
  ret void, !dbg !291
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define dso_local void @_Z5closeP6Stream(ptr noundef %0) #0 !dbg !292 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !295, metadata !DIExpression()), !dbg !296
  %3 = load ptr, ptr %2, align 8, !dbg !297
  %4 = icmp eq ptr %3, null, !dbg !298
  br i1 %4, label %9, label %5, !dbg !298

5:                                                ; preds = %1
  %6 = load ptr, ptr %3, align 8, !dbg !298
  %7 = getelementptr inbounds ptr, ptr %6, i64 1, !dbg !298
  %8 = load ptr, ptr %7, align 8, !dbg !298
  call void %8(ptr noundef nonnull align 8 dereferenceable(8) %3) #11, !dbg !298
  br label %9, !dbg !298

9:                                                ; preds = %5, %1
  ret void, !dbg !299
}

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local noundef ptr @_Z9open_filev() #4 !dbg !300 {
  %1 = call noalias noundef nonnull ptr @_Znwm(i64 noundef 72) #12, !dbg !302, !heapallocsite !223
  call void @_ZN4FileC2Ev(ptr noundef nonnull align 8 dereferenceable(72) %1) #11, !dbg !303
  ret ptr %1, !dbg !304
}

; Function Attrs: nobuiltin allocsize(0)
declare noundef nonnull ptr @_Znwm(i64 noundef) #7

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN4FileC2Ev(ptr noundef nonnull align 8 dereferenceable(72) %0) unnamed_addr #0 comdat align 2 !dbg !305 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !309, metadata !DIExpression()), !dbg !310
  %3 = load ptr, ptr %2, align 8
  call void @_ZN6StreamC2Ev(ptr noundef nonnull align 8 dereferenceable(8) %3) #11, !dbg !311
  store ptr getelementptr inbounds ({ [5 x ptr] }, ptr @_ZTV4File, i32 0, inrange i32 0, i32 2), ptr %3, align 8, !dbg !311
  ret void, !dbg !311
}

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local noundef ptr @_Z3ownv() #4 !dbg !312 {
  %1 = call noalias noundef nonnull ptr @_Znwm(i64 noundef 16) #12, !dbg !315, !heapallocsite !261
  call void @_ZN5OwnerC2Ev(ptr noundef nonnull align 8 dereferenceable(16) %1) #11, !dbg !316
  ret ptr %1, !dbg !317
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN5OwnerC2Ev(ptr noundef nonnull align 8 dereferenceable(16) %0) unnamed_addr #0 comdat align 2 !dbg !318 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !322, metadata !DIExpression()), !dbg !323
  %3 = load ptr, ptr %2, align 8
  store ptr getelementptr inbounds ({ [3 x ptr] }, ptr @_ZTV5Owner, i32 0, inrange i32 0, i32 2), ptr %3, align 8, !dbg !324
  ret void, !dbg !324
}

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local void @_Z4packP6PackerPKc(ptr noundef %0, ptr noundef %1) #4 !dbg !325 {
  %3 = alloca ptr, align 8
  %4 = alloca ptr, align 8
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !336, metadata !DIExpression()), !dbg !337
  store ptr %1, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !338, metadata !DIExpression()), !dbg !339
  %5 = load ptr, ptr %3, align 8, !dbg !340
  %6 = load ptr, ptr %4, align 8, !dbg !341
  call void @_ZN6Packer3AddEPKvj(ptr noundef nonnull align 1 dereferenceable(64) %5, ptr noundef %6, i32 noundef 8), !dbg !342
  ret void, !dbg !343
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN6Packer3AddEPKvj(ptr noundef nonnull align 1 dereferenceable(64) %0, ptr noundef %1, i32 noundef %2) #0 comdat align 2 !dbg !344 {
  %4 = alloca ptr, align 8
  %5 = alloca ptr, align 8
  %6 = alloca i32, align 4
  store ptr %0, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !345, metadata !DIExpression()), !dbg !346
  store ptr %1, ptr %5, align 8
  call void @llvm.dbg.declare(metadata ptr %5, metadata !347, metadata !DIExpression()), !dbg !348
  store i32 %2, ptr %6, align 4
  call void @llvm.dbg.declare(metadata ptr %6, metadata !349, metadata !DIExpression()), !dbg !350
  %7 = load ptr, ptr %4, align 8
  %8 = getelementptr inbounds %struct.Packer, ptr %7, i32 0, i32 0, !dbg !351
  %9 = getelementptr inbounds [64 x i8], ptr %8, i64 0, i64 0, !dbg !351
  %10 = load ptr, ptr %5, align 8, !dbg !352
  %11 = load i32, ptr %6, align 4, !dbg !353
  call void @_Z8mem_copyPvPKvj(ptr noundef %9, ptr noundef %10, i32 noundef %11), !dbg !354
  ret void, !dbg !355
}

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local void @_Z9on_numberi(i32 noundef %0) #4 !dbg !356 {
  %2 = alloca i32, align 4
  %3 = alloca [8 x i8], align 1
  store i32 %0, ptr %2, align 4
  call void @llvm.dbg.declare(metadata ptr %2, metadata !359, metadata !DIExpression()), !dbg !360
  call void @llvm.dbg.declare(metadata ptr %3, metadata !361, metadata !DIExpression()), !dbg !365
  %4 = getelementptr inbounds [8 x i8], ptr %3, i64 0, i64 0, !dbg !366
  %5 = load i32, ptr %2, align 4, !dbg !367
  %6 = call i32 (ptr, i64, ptr, ...) @snprintf(ptr noundef %4, i64 noundef 8, ptr noundef @.str, i32 noundef %5), !dbg !368
  ret void, !dbg !369
}

declare i32 @snprintf(ptr noundef, i64 noundef, ptr noundef, ...) #5

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local void @_Z10on_pointerPv(ptr noundef %0) #4 !dbg !370 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !371, metadata !DIExpression()), !dbg !372
  %3 = load ptr, ptr %2, align 8, !dbg !373
  call void @free(ptr noundef %3), !dbg !374
  ret void, !dbg !375
}

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local void @_Z8handlersP7HandlerIiEPS_IPvES2_(ptr noundef %0, ptr noundef %1, ptr noundef %2) #4 !dbg !376 {
  %4 = alloca ptr, align 8
  %5 = alloca ptr, align 8
  %6 = alloca ptr, align 8
  store ptr %0, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !400, metadata !DIExpression()), !dbg !401
  store ptr %1, ptr %5, align 8
  call void @llvm.dbg.declare(metadata ptr %5, metadata !402, metadata !DIExpression()), !dbg !403
  store ptr %2, ptr %6, align 8
  call void @llvm.dbg.declare(metadata ptr %6, metadata !404, metadata !DIExpression()), !dbg !405
  %7 = load ptr, ptr %4, align 8, !dbg !406
  %8 = getelementptr inbounds %struct.Handler, ptr %7, i32 0, i32 0, !dbg !407
  store ptr @_Z9on_numberi, ptr %8, align 8, !dbg !408
  %9 = load ptr, ptr %5, align 8, !dbg !409
  %10 = getelementptr inbounds %struct.Handler.0, ptr %9, i32 0, i32 0, !dbg !410
  store ptr @_Z10on_pointerPv, ptr %10, align 8, !dbg !411
  %11 = load ptr, ptr %4, align 8, !dbg !412
  call void @_ZN7HandlerIiEclEi(ptr noundef nonnull align 8 dereferenceable(8) %11, i32 noundef 4), !dbg !413
  %12 = load ptr, ptr %5, align 8, !dbg !414
  %13 = load ptr, ptr %6, align 8, !dbg !415
  call void @_ZN7HandlerIPvEclES0_(ptr noundef nonnull align 8 dereferenceable(8) %12, ptr noundef %13), !dbg !416
  ret void, !dbg !417
}

; Function Attrs: mustprogress noinline optnone uwtable
define linkonce_odr dso_local void @_ZN7HandlerIiEclEi(ptr noundef nonnull align 8 dereferenceable(8) %0, i32 noundef %1) #4 comdat align 2 !dbg !418 {
  %3 = alloca ptr, align 8
  %4 = alloca i32, align 4
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !419, metadata !DIExpression()), !dbg !420
  store i32 %1, ptr %4, align 4
  call void @llvm.dbg.declare(metadata ptr %4, metadata !421, metadata !DIExpression()), !dbg !422
  %5 = load ptr, ptr %3, align 8
  %6 = getelementptr inbounds %struct.Handler, ptr %5, i32 0, i32 0, !dbg !423
  %7 = load ptr, ptr %6, align 8, !dbg !423
  %8 = load i32, ptr %4, align 4, !dbg !424
  call void %7(i32 noundef %8), !dbg !423
  ret void, !dbg !425
}

; Function Attrs: mustprogress noinline optnone uwtable
define linkonce_odr dso_local void @_ZN7HandlerIPvEclES0_(ptr noundef nonnull align 8 dereferenceable(8) %0, ptr noundef %1) #4 comdat align 2 !dbg !426 {
  %3 = alloca ptr, align 8
  %4 = alloca ptr, align 8
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !427, metadata !DIExpression()), !dbg !428
  store ptr %1, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !429, metadata !DIExpression()), !dbg !430
  %5 = load ptr, ptr %3, align 8
  %6 = getelementptr inbounds %struct.Handler.0, ptr %5, i32 0, i32 0, !dbg !431
  %7 = load ptr, ptr %6, align 8, !dbg !431
  %8 = load ptr, ptr %4, align 8, !dbg !432
  call void %7(ptr noundef %8), !dbg !431
  ret void, !dbg !433
}

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local void @_Z11finish_freePv(ptr noundef %0) #4 !dbg !434 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !435, metadata !DIExpression()), !dbg !436
  %3 = load ptr, ptr %2, align 8, !dbg !437
  call void @free(ptr noundef %3), !dbg !438
  ret void, !dbg !439
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define dso_local void @_Z12finish_clearPv(ptr noundef %0) #0 !dbg !440 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !441, metadata !DIExpression()), !dbg !442
  %3 = load ptr, ptr %2, align 8, !dbg !443
  call void @llvm.memset.p0.i64(ptr align 1 %3, i8 0, i64 8, i1 false), !dbg !444
  ret void, !dbg !445
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define dso_local void @_Z6choosei(i32 noundef %0) #0 !dbg !446 {
  %2 = alloca i32, align 4
  store i32 %0, ptr %2, align 4
  call void @llvm.dbg.declare(metadata ptr %2, metadata !447, metadata !DIExpression()), !dbg !448
  %3 = load i32, ptr %2, align 4, !dbg !449
  %4 = icmp ne i32 %3, 0, !dbg !449
  br i1 %4, label %5, label %6, !dbg !449

5:                                                ; preds = %1
  br label %7, !dbg !449

6:                                                ; preds = %1
  br label %7, !dbg !449

7:                                                ; preds = %6, %5
  %8 = phi ptr [ @_Z11finish_freePv, %5 ], [ @_Z12finish_clearPv, %6 ], !dbg !449
  store ptr %8, ptr @finish, align 8, !dbg !450
  ret void, !dbg !451
}

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local void @_Z10finish_anyPv(ptr noundef %0) #4 !dbg !452 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !453, metadata !DIExpression()), !dbg !454
  %3 = load ptr, ptr @finish, align 8, !dbg !455
  %4 = load ptr, ptr %2, align 8, !dbg !456
  call void %3(ptr noundef %4), !dbg !455
  ret void, !dbg !457
}

; Function Attrs: mustprogress noinline optnone uwtable
define dso_local void @_Z14unknown_targetPFvPvES_(ptr noundef %0, ptr noundef %1) #4 !dbg !458 {
  %3 = alloca ptr, align 8
  %4 = alloca ptr, align 8
  store ptr %0, ptr %3, align 8
  call void @llvm.dbg.declare(metadata ptr %3, metadata !461, metadata !DIExpression()), !dbg !462
  store ptr %1, ptr %4, align 8
  call void @llvm.dbg.declare(metadata ptr %4, metadata !463, metadata !DIExpression()), !dbg !464
  %5 = load ptr, ptr %3, align 8, !dbg !465
  %6 = load ptr, ptr %4, align 8, !dbg !466
  call void %5(ptr noundef %6), !dbg !465
  ret void, !dbg !467
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define dso_local noundef i32 @_Z19only_when_debuggingi(i32 noundef %0) #0 !dbg !468 {
  %2 = alloca i32, align 4
  store i32 %0, ptr %2, align 4
  call void @llvm.dbg.declare(metadata ptr %2, metadata !471, metadata !DIExpression()), !dbg !472
  %3 = load i32, ptr %2, align 4, !dbg !473
  ret i32 %3, !dbg !474
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN4FileD2Ev(ptr noundef nonnull align 8 dereferenceable(72) %0) unnamed_addr #0 comdat align 2 !dbg !475 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !477, metadata !DIExpression()), !dbg !478
  %3 = load ptr, ptr %2, align 8
  call void @_ZN6StreamD2Ev(ptr noundef nonnull align 8 dereferenceable(8) %3) #11, !dbg !479
  ret void, !dbg !481
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN4FileD0Ev(ptr noundef nonnull align 8 dereferenceable(72) %0) unnamed_addr #0 comdat align 2 !dbg !482 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !483, metadata !DIExpression()), !dbg !484
  %3 = load ptr, ptr %2, align 8
  call void @_ZN4FileD2Ev(ptr noundef nonnull align 8 dereferenceable(72) %3) #11, !dbg !485
  call void @_ZdlPv(ptr noundef %3) #13, !dbg !485
  ret void, !dbg !485
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN6StreamC2Ev(ptr noundef nonnull align 8 dereferenceable(8) %0) unnamed_addr #0 comdat align 2 !dbg !486 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !488, metadata !DIExpression()), !dbg !489
  %3 = load ptr, ptr %2, align 8
  store ptr getelementptr inbounds ({ [5 x ptr] }, ptr @_ZTV6Stream, i32 0, inrange i32 0, i32 2), ptr %3, align 8, !dbg !490
  ret void, !dbg !490
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN6StreamD2Ev(ptr noundef nonnull align 8 dereferenceable(8) %0) unnamed_addr #0 comdat align 2 !dbg !491 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !492, metadata !DIExpression()), !dbg !493
  %3 = load ptr, ptr %2, align 8
  ret void, !dbg !494
}

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local void @_ZN6StreamD0Ev(ptr noundef nonnull align 8 dereferenceable(8) %0) unnamed_addr #0 comdat align 2 !dbg !495 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !496, metadata !DIExpression()), !dbg !497
  %3 = load ptr, ptr %2, align 8
  call void @llvm.trap() #14, !dbg !498
  unreachable, !dbg !498
}

declare void @__cxa_pure_virtual() unnamed_addr

; Function Attrs: cold noreturn nounwind memory(inaccessiblemem: write)
declare void @llvm.trap() #8

; Function Attrs: mustprogress noinline nounwind optnone uwtable
define linkonce_odr dso_local noundef ptr @_ZN5Owner3GetEv(ptr noundef nonnull align 8 dereferenceable(16) %0) unnamed_addr #0 comdat align 2 !dbg !499 {
  %2 = alloca ptr, align 8
  store ptr %0, ptr %2, align 8
  call void @llvm.dbg.declare(metadata ptr %2, metadata !500, metadata !DIExpression()), !dbg !501
  %3 = load ptr, ptr %2, align 8
  %4 = getelementptr inbounds %struct.Owner, ptr %3, i32 0, i32 1, !dbg !502
  %5 = load ptr, ptr %4, align 8, !dbg !502
  ret ptr %5, !dbg !503
}

; Function Attrs: nobuiltin nounwind
declare void @_ZdlPv(ptr noundef) #9

attributes #0 = { mustprogress noinline nounwind optnone uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { nocallback nofree nosync nounwind speculatable willreturn memory(none) }
attributes #2 = { nocallback nofree nounwind willreturn memory(argmem: readwrite) }
attributes #3 = { nocallback nofree nounwind willreturn memory(argmem: write) }
attributes #4 = { mustprogress noinline optnone uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #5 = { "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #6 = { allocsize(0) "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #7 = { nobuiltin allocsize(0) "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #8 = { cold noreturn nounwind memory(inaccessiblemem: write) }
attributes #9 = { nobuiltin nounwind "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #10 = { allocsize(0) }
attributes #11 = { nounwind }
attributes #12 = { builtin allocsize(0) }
attributes #13 = { builtin nounwind }
attributes #14 = { noreturn nounwind }

!llvm.dbg.cu = !{!10}
!llvm.module.flags = !{!35, !36, !37, !38, !39, !40, !41}
!llvm.ident = !{!42}

!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())
!1 = distinct !DIGlobalVariable(scope: null, file: !2, line: 96, type: !3, isLocal: true, isDefinition: true)
!2 = !DIFile(filename: "calls.cpp", directory: "/target/source", checksumkind: CSK_MD5, checksum: "1b2ebe69cf417185f38950acf82384a4")
!3 = !DICompositeType(tag: DW_TAG_array_type, baseType: !4, size: 24, elements: !6)
!4 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !5)
!5 = !DIBasicType(name: "char", size: 8, encoding: DW_ATE_signed_char)
!6 = !{!7}
!7 = !DISubrange(count: 3)
!8 = !DIGlobalVariableExpression(var: !9, expr: !DIExpression())
!9 = distinct !DIGlobalVariable(name: "finish", scope: !10, file: !2, line: 107, type: !32, isLocal: false, isDefinition: true)
!10 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !11, producer: "Ubuntu clang version 18.1.3 (1ubuntu1)", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug, retainedTypes: !12, globals: !31, splitDebugInlining: false, nameTableKind: None)
!11 = !DIFile(filename: "/target/source/calls.cpp", directory: "/target/source", checksumkind: CSK_MD5, checksum: "1b2ebe69cf417185f38950acf82384a4")
!12 = !{!13}
!13 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !14, size: 64)
!14 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Stream", file: !2, line: 55, size: 64, flags: DIFlagTypePassByReference | DIFlagNonTrivial, elements: !15, vtableHolder: !14, identifier: "_ZTS6Stream")
!15 = !{!16, !22, !26}
!16 = !DIDerivedType(tag: DW_TAG_member, name: "_vptr$Stream", scope: !2, file: !2, baseType: !17, size: 64, flags: DIFlagArtificial)
!17 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !18, size: 64)
!18 = !DIDerivedType(tag: DW_TAG_pointer_type, name: "__vtbl_ptr_type", baseType: !19, size: 64)
!19 = !DISubroutineType(types: !20)
!20 = !{!21}
!21 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!22 = !DISubprogram(name: "~Stream", scope: !14, file: !2, line: 56, type: !23, scopeLine: 56, containingType: !14, virtualIndex: 0, flags: DIFlagPrototyped, spFlags: DISPFlagVirtual)
!23 = !DISubroutineType(types: !24)
!24 = !{null, !25}
!25 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !14, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!26 = !DISubprogram(name: "Read", linkageName: "_ZN6Stream4ReadEPvj", scope: !14, file: !2, line: 57, type: !27, scopeLine: 57, containingType: !14, virtualIndex: 2, flags: DIFlagPrototyped, spFlags: DISPFlagPureVirtual)
!27 = !DISubroutineType(types: !28)
!28 = !{null, !25, !29, !30}
!29 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: null, size: 64)
!30 = !DIBasicType(name: "unsigned int", size: 32, encoding: DW_ATE_unsigned)
!31 = !{!0, !8}
!32 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !33, size: 64)
!33 = !DISubroutineType(types: !34)
!34 = !{null, !29}
!35 = !{i32 7, !"Dwarf Version", i32 5}
!36 = !{i32 2, !"Debug Info Version", i32 3}
!37 = !{i32 1, !"wchar_size", i32 4}
!38 = !{i32 8, !"PIC Level", i32 2}
!39 = !{i32 7, !"PIE Level", i32 2}
!40 = !{i32 7, !"uwtable", i32 2}
!41 = !{i32 7, !"frame-pointer", i32 2}
!42 = !{!"Ubuntu clang version 18.1.3 (1ubuntu1)"}
!43 = distinct !DISubprogram(name: "mem_copy", linkageName: "_Z8mem_copyPvPKvj", scope: !2, file: !2, line: 12, type: !44, scopeLine: 12, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!44 = !DISubroutineType(types: !45)
!45 = !{null, !29, !46, !30}
!46 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !47, size: 64)
!47 = !DIDerivedType(tag: DW_TAG_const_type, baseType: null)
!48 = !{}
!49 = !DILocalVariable(name: "to", arg: 1, scope: !43, file: !2, line: 12, type: !29)
!50 = !DILocation(line: 12, column: 21, scope: !43)
!51 = !DILocalVariable(name: "from", arg: 2, scope: !43, file: !2, line: 12, type: !46)
!52 = !DILocation(line: 12, column: 37, scope: !43)
!53 = !DILocalVariable(name: "size", arg: 3, scope: !43, file: !2, line: 12, type: !30)
!54 = !DILocation(line: 12, column: 52, scope: !43)
!55 = !DILocation(line: 12, column: 67, scope: !43)
!56 = !DILocation(line: 12, column: 71, scope: !43)
!57 = !DILocation(line: 12, column: 77, scope: !43)
!58 = !DILocation(line: 12, column: 60, scope: !43)
!59 = !DILocation(line: 12, column: 84, scope: !43)
!60 = distinct !DISubprogram(name: "mem_zero", linkageName: "_Z8mem_zeroPvj", scope: !2, file: !2, line: 13, type: !61, scopeLine: 13, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!61 = !DISubroutineType(types: !62)
!62 = !{null, !29, !30}
!63 = !DILocalVariable(name: "block", arg: 1, scope: !60, file: !2, line: 13, type: !29)
!64 = !DILocation(line: 13, column: 21, scope: !60)
!65 = !DILocalVariable(name: "size", arg: 2, scope: !60, file: !2, line: 13, type: !30)
!66 = !DILocation(line: 13, column: 37, scope: !60)
!67 = !DILocation(line: 13, column: 52, scope: !60)
!68 = !DILocation(line: 13, column: 62, scope: !60)
!69 = !DILocation(line: 13, column: 45, scope: !60)
!70 = !DILocation(line: 13, column: 69, scope: !60)
!71 = distinct !DISubprogram(name: "str_same", linkageName: "_Z8str_samePKcS0_", scope: !2, file: !2, line: 14, type: !72, scopeLine: 14, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!72 = !DISubroutineType(types: !73)
!73 = !{!21, !74, !74}
!74 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !4, size: 64)
!75 = !DILocalVariable(name: "a", arg: 1, scope: !71, file: !2, line: 14, type: !74)
!76 = !DILocation(line: 14, column: 26, scope: !71)
!77 = !DILocalVariable(name: "b", arg: 2, scope: !71, file: !2, line: 14, type: !74)
!78 = !DILocation(line: 14, column: 41, scope: !71)
!79 = !DILocation(line: 14, column: 60, scope: !71)
!80 = !DILocation(line: 14, column: 63, scope: !71)
!81 = !DILocation(line: 14, column: 53, scope: !71)
!82 = !DILocation(line: 14, column: 66, scope: !71)
!83 = !DILocation(line: 14, column: 46, scope: !71)
!84 = distinct !DISubprogram(name: "checked_alloc", linkageName: "_Z13checked_allocj", scope: !2, file: !2, line: 15, type: !85, scopeLine: 15, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!85 = !DISubroutineType(types: !86)
!86 = !{!29, !30}
!87 = !DILocalVariable(name: "size", arg: 1, scope: !84, file: !2, line: 15, type: !30)
!88 = !DILocation(line: 15, column: 30, scope: !84)
!89 = !DILocation(line: 15, column: 52, scope: !84)
!90 = !DILocation(line: 15, column: 45, scope: !84)
!91 = !DILocation(line: 15, column: 38, scope: !84)
!92 = distinct !DISubprogram(name: "assign_state", linkageName: "_Z12assign_stateP5StatePKS_", scope: !2, file: !2, line: 21, type: !93, scopeLine: 21, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!93 = !DISubroutineType(types: !94)
!94 = !{null, !95, !102}
!95 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !96, size: 64)
!96 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "State", file: !2, line: 17, size: 640, flags: DIFlagTypePassByValue, elements: !97, identifier: "_ZTS5State")
!97 = !{!98}
!98 = !DIDerivedType(tag: DW_TAG_member, name: "values", scope: !96, file: !2, line: 18, baseType: !99, size: 640)
!99 = !DICompositeType(tag: DW_TAG_array_type, baseType: !21, size: 640, elements: !100)
!100 = !{!101}
!101 = !DISubrange(count: 20)
!102 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !103, size: 64)
!103 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !96)
!104 = !DILocalVariable(name: "out", arg: 1, scope: !92, file: !2, line: 21, type: !95)
!105 = !DILocation(line: 21, column: 26, scope: !92)
!106 = !DILocalVariable(name: "in", arg: 2, scope: !92, file: !2, line: 21, type: !102)
!107 = !DILocation(line: 21, column: 44, scope: !92)
!108 = !DILocation(line: 21, column: 58, scope: !92)
!109 = !DILocation(line: 21, column: 51, scope: !92)
!110 = !DILocation(line: 21, column: 55, scope: !92)
!111 = !DILocation(line: 21, column: 62, scope: !92)
!112 = distinct !DISubprogram(name: "copy_state", linkageName: "_Z10copy_stateP5StatePKS_", scope: !2, file: !2, line: 23, type: !93, scopeLine: 23, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!113 = !DILocalVariable(name: "out", arg: 1, scope: !112, file: !2, line: 23, type: !95)
!114 = !DILocation(line: 23, column: 24, scope: !112)
!115 = !DILocalVariable(name: "in", arg: 2, scope: !112, file: !2, line: 23, type: !102)
!116 = !DILocation(line: 23, column: 42, scope: !112)
!117 = !DILocation(line: 23, column: 57, scope: !112)
!118 = !DILocation(line: 23, column: 62, scope: !112)
!119 = !DILocation(line: 23, column: 48, scope: !112)
!120 = !DILocation(line: 23, column: 80, scope: !112)
!121 = distinct !DISubprogram(name: "run", linkageName: "_Z3runPcPKcjP5StateS3_", scope: !2, file: !2, line: 25, type: !122, scopeLine: 25, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!122 = !DISubroutineType(types: !123)
!123 = !{null, !124, !74, !30, !95, !95}
!124 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !5, size: 64)
!125 = !DILocalVariable(name: "buffer", arg: 1, scope: !121, file: !2, line: 25, type: !124)
!126 = !DILocation(line: 25, column: 16, scope: !121)
!127 = !DILocalVariable(name: "input", arg: 2, scope: !121, file: !2, line: 25, type: !74)
!128 = !DILocation(line: 25, column: 36, scope: !121)
!129 = !DILocalVariable(name: "length", arg: 3, scope: !121, file: !2, line: 25, type: !30)
!130 = !DILocation(line: 25, column: 52, scope: !121)
!131 = !DILocalVariable(name: "a", arg: 4, scope: !121, file: !2, line: 25, type: !95)
!132 = !DILocation(line: 25, column: 67, scope: !121)
!133 = !DILocalVariable(name: "b", arg: 5, scope: !121, file: !2, line: 25, type: !95)
!134 = !DILocation(line: 25, column: 77, scope: !121)
!135 = !DILocation(line: 26, column: 12, scope: !121)
!136 = !DILocation(line: 26, column: 20, scope: !121)
!137 = !DILocation(line: 26, column: 27, scope: !121)
!138 = !DILocation(line: 26, column: 3, scope: !121)
!139 = !DILocation(line: 27, column: 12, scope: !121)
!140 = !DILocation(line: 27, column: 3, scope: !121)
!141 = !DILocation(line: 28, column: 16, scope: !142)
!142 = distinct !DILexicalBlock(scope: !121, file: !2, line: 28, column: 7)
!143 = !DILocation(line: 28, column: 24, scope: !142)
!144 = !DILocation(line: 28, column: 7, scope: !142)
!145 = !DILocation(line: 28, column: 31, scope: !142)
!146 = !DILocation(line: 28, column: 41, scope: !142)
!147 = !DILocation(line: 28, column: 49, scope: !142)
!148 = !DILocation(line: 28, column: 56, scope: !142)
!149 = !DILocation(line: 28, column: 34, scope: !142)
!150 = !DILocation(line: 28, column: 64, scope: !142)
!151 = !DILocation(line: 28, column: 7, scope: !121)
!152 = !DILocation(line: 29, column: 5, scope: !142)
!153 = !DILocation(line: 30, column: 16, scope: !121)
!154 = !DILocation(line: 30, column: 19, scope: !121)
!155 = !DILocation(line: 30, column: 3, scope: !121)
!156 = !DILocation(line: 31, column: 14, scope: !121)
!157 = !DILocation(line: 31, column: 17, scope: !121)
!158 = !DILocation(line: 31, column: 3, scope: !121)
!159 = !DILocalVariable(name: "block", scope: !121, file: !2, line: 32, type: !29)
!160 = !DILocation(line: 32, column: 9, scope: !121)
!161 = !DILocation(line: 32, column: 31, scope: !121)
!162 = !DILocation(line: 32, column: 17, scope: !121)
!163 = !DILocation(line: 33, column: 8, scope: !121)
!164 = !DILocation(line: 33, column: 3, scope: !121)
!165 = !DILocation(line: 34, column: 1, scope: !121)
!166 = distinct !DISubprogram(name: "keep", linkageName: "_Z4keepP4ListPKPv", scope: !2, file: !2, line: 41, type: !167, scopeLine: 41, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!167 = !DISubroutineType(types: !168)
!168 = !{null, !169, !177}
!169 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !170, size: 64)
!170 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "List", file: !2, line: 37, size: 320, flags: DIFlagTypePassByValue, elements: !171, identifier: "_ZTS4List")
!171 = !{!172, !176}
!172 = !DIDerivedType(tag: DW_TAG_member, name: "items", scope: !170, file: !2, line: 38, baseType: !173, size: 256)
!173 = !DICompositeType(tag: DW_TAG_array_type, baseType: !29, size: 256, elements: !174)
!174 = !{!175}
!175 = !DISubrange(count: 4)
!176 = !DIDerivedType(tag: DW_TAG_member, name: "count", scope: !170, file: !2, line: 39, baseType: !21, size: 32, offset: 256)
!177 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !178, size: 64)
!178 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !29)
!179 = !DILocalVariable(name: "list", arg: 1, scope: !166, file: !2, line: 41, type: !169)
!180 = !DILocation(line: 41, column: 17, scope: !166)
!181 = !DILocalVariable(name: "item", arg: 2, scope: !166, file: !2, line: 41, type: !177)
!182 = !DILocation(line: 41, column: 36, scope: !166)
!183 = !DILocation(line: 41, column: 74, scope: !166)
!184 = !DILocation(line: 41, column: 73, scope: !166)
!185 = !DILocation(line: 41, column: 44, scope: !166)
!186 = !DILocation(line: 41, column: 50, scope: !166)
!187 = !DILocation(line: 41, column: 56, scope: !166)
!188 = !DILocation(line: 41, column: 62, scope: !166)
!189 = !DILocation(line: 41, column: 67, scope: !166)
!190 = !DILocation(line: 41, column: 71, scope: !166)
!191 = !DILocation(line: 41, column: 80, scope: !166)
!192 = distinct !DISubprogram(name: "change", linkageName: "_Z6changePPv", scope: !2, file: !2, line: 42, type: !193, scopeLine: 42, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!193 = !DISubroutineType(types: !194)
!194 = !{null, !195}
!195 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !29, size: 64)
!196 = !DILocalVariable(name: "item", arg: 1, scope: !192, file: !2, line: 42, type: !195)
!197 = !DILocation(line: 42, column: 20, scope: !192)
!198 = !DILocation(line: 42, column: 29, scope: !192)
!199 = !DILocation(line: 42, column: 34, scope: !192)
!200 = !DILocation(line: 42, column: 45, scope: !192)
!201 = distinct !DISubprogram(name: "make_kept", linkageName: "_Z9make_keptP4List", scope: !2, file: !2, line: 43, type: !202, scopeLine: 43, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!202 = !DISubroutineType(types: !203)
!203 = !{!29, !169}
!204 = !DILocalVariable(name: "list", arg: 1, scope: !201, file: !2, line: 43, type: !169)
!205 = !DILocation(line: 43, column: 23, scope: !201)
!206 = !DILocalVariable(name: "made", scope: !201, file: !2, line: 44, type: !29)
!207 = !DILocation(line: 44, column: 9, scope: !201)
!208 = !DILocation(line: 44, column: 16, scope: !201)
!209 = !DILocation(line: 45, column: 8, scope: !201)
!210 = !DILocation(line: 45, column: 3, scope: !201)
!211 = !DILocation(line: 46, column: 10, scope: !201)
!212 = !DILocation(line: 46, column: 3, scope: !201)
!213 = distinct !DISubprogram(name: "make_lost", linkageName: "_Z9make_lostv", scope: !2, file: !2, line: 48, type: !214, scopeLine: 48, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!214 = !DISubroutineType(types: !215)
!215 = !{!29}
!216 = !DILocalVariable(name: "made", scope: !213, file: !2, line: 49, type: !29)
!217 = !DILocation(line: 49, column: 9, scope: !213)
!218 = !DILocation(line: 49, column: 16, scope: !213)
!219 = !DILocation(line: 50, column: 3, scope: !213)
!220 = !DILocation(line: 51, column: 10, scope: !213)
!221 = !DILocation(line: 51, column: 3, scope: !213)
!222 = distinct !DISubprogram(name: "Read", linkageName: "_ZN4File4ReadEPvj", scope: !223, file: !2, line: 67, type: !231, scopeLine: 67, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, declaration: !230, retainedNodes: !48)
!223 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "File", file: !2, line: 59, size: 576, flags: DIFlagTypePassByReference | DIFlagNonTrivial, elements: !224, vtableHolder: !14)
!224 = !{!225, !226, !230}
!225 = !DIDerivedType(tag: DW_TAG_inheritance, scope: !223, baseType: !14, extraData: i32 0)
!226 = !DIDerivedType(tag: DW_TAG_member, name: "buffer", scope: !223, file: !2, line: 60, baseType: !227, size: 512, offset: 64)
!227 = !DICompositeType(tag: DW_TAG_array_type, baseType: !5, size: 512, elements: !228)
!228 = !{!229}
!229 = !DISubrange(count: 64)
!230 = !DISubprogram(name: "Read", linkageName: "_ZN4File4ReadEPvj", scope: !223, file: !2, line: 61, type: !231, scopeLine: 61, containingType: !223, virtualIndex: 2, flags: DIFlagPrototyped, spFlags: DISPFlagVirtual)
!231 = !DISubroutineType(types: !232)
!232 = !{null, !233, !29, !30}
!233 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !223, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!234 = !DILocalVariable(name: "this", arg: 1, scope: !222, type: !235, flags: DIFlagArtificial | DIFlagObjectPointer)
!235 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !223, size: 64)
!236 = !DILocation(line: 0, scope: !222)
!237 = !DILocalVariable(name: "to", arg: 2, scope: !222, file: !2, line: 67, type: !29)
!238 = !DILocation(line: 67, column: 23, scope: !222)
!239 = !DILocalVariable(name: "size", arg: 3, scope: !222, file: !2, line: 67, type: !30)
!240 = !DILocation(line: 67, column: 36, scope: !222)
!241 = !DILocation(line: 67, column: 53, scope: !222)
!242 = !DILocation(line: 67, column: 57, scope: !222)
!243 = !DILocation(line: 67, column: 65, scope: !222)
!244 = !DILocation(line: 67, column: 44, scope: !222)
!245 = !DILocation(line: 67, column: 72, scope: !222)
!246 = distinct !DISubprogram(name: "load", linkageName: "_Z4loadP6StreamPc", scope: !2, file: !2, line: 72, type: !247, scopeLine: 72, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!247 = !DISubroutineType(types: !248)
!248 = !{null, !13, !124}
!249 = !DILocalVariable(name: "stream", arg: 1, scope: !246, file: !2, line: 72, type: !13)
!250 = !DILocation(line: 72, column: 19, scope: !246)
!251 = !DILocalVariable(name: "block", arg: 2, scope: !246, file: !2, line: 72, type: !124)
!252 = !DILocation(line: 72, column: 33, scope: !246)
!253 = !DILocation(line: 72, column: 42, scope: !246)
!254 = !DILocation(line: 72, column: 55, scope: !246)
!255 = !DILocation(line: 72, column: 50, scope: !246)
!256 = !DILocation(line: 72, column: 66, scope: !246)
!257 = distinct !DISubprogram(name: "load_through", linkageName: "_Z12load_throughP5OwnerPc", scope: !2, file: !2, line: 73, type: !258, scopeLine: 73, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!258 = !DISubroutineType(types: !259)
!259 = !{null, !260, !124}
!260 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !261, size: 64)
!261 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Owner", file: !2, line: 68, size: 128, flags: DIFlagTypePassByReference | DIFlagNonTrivial, elements: !262, vtableHolder: !261, identifier: "_ZTS5Owner")
!262 = !{!263, !264, !265}
!263 = !DIDerivedType(tag: DW_TAG_member, name: "_vptr$Owner", scope: !2, file: !2, baseType: !17, size: 64, flags: DIFlagArtificial)
!264 = !DIDerivedType(tag: DW_TAG_member, name: "stream", scope: !261, file: !2, line: 69, baseType: !13, size: 64, offset: 64)
!265 = !DISubprogram(name: "Get", linkageName: "_ZN5Owner3GetEv", scope: !261, file: !2, line: 70, type: !266, scopeLine: 70, containingType: !261, virtualIndex: 0, flags: DIFlagPrototyped, spFlags: DISPFlagVirtual)
!266 = !DISubroutineType(types: !267)
!267 = !{!13, !268}
!268 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !261, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!269 = !DILocalVariable(name: "owner", arg: 1, scope: !257, file: !2, line: 73, type: !260)
!270 = !DILocation(line: 73, column: 26, scope: !257)
!271 = !DILocalVariable(name: "block", arg: 2, scope: !257, file: !2, line: 73, type: !124)
!272 = !DILocation(line: 73, column: 39, scope: !257)
!273 = !DILocation(line: 73, column: 48, scope: !257)
!274 = !DILocation(line: 73, column: 55, scope: !257)
!275 = !DILocation(line: 73, column: 67, scope: !257)
!276 = !DILocation(line: 73, column: 62, scope: !257)
!277 = !DILocation(line: 73, column: 78, scope: !257)
!278 = distinct !DISubprogram(name: "load_untyped", linkageName: "_Z12load_untypedPvPc", scope: !2, file: !2, line: 74, type: !279, scopeLine: 74, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!279 = !DISubroutineType(types: !280)
!280 = !{null, !29, !124}
!281 = !DILocalVariable(name: "user", arg: 1, scope: !278, file: !2, line: 74, type: !29)
!282 = !DILocation(line: 74, column: 25, scope: !278)
!283 = !DILocalVariable(name: "block", arg: 2, scope: !278, file: !2, line: 74, type: !124)
!284 = !DILocation(line: 74, column: 37, scope: !278)
!285 = !DILocalVariable(name: "stream", scope: !278, file: !2, line: 75, type: !13)
!286 = !DILocation(line: 75, column: 11, scope: !278)
!287 = !DILocation(line: 75, column: 30, scope: !278)
!288 = !DILocation(line: 76, column: 3, scope: !278)
!289 = !DILocation(line: 76, column: 16, scope: !278)
!290 = !DILocation(line: 76, column: 11, scope: !278)
!291 = !DILocation(line: 77, column: 1, scope: !278)
!292 = distinct !DISubprogram(name: "close", linkageName: "_Z5closeP6Stream", scope: !2, file: !2, line: 78, type: !293, scopeLine: 78, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!293 = !DISubroutineType(types: !294)
!294 = !{null, !13}
!295 = !DILocalVariable(name: "stream", arg: 1, scope: !292, file: !2, line: 78, type: !13)
!296 = !DILocation(line: 78, column: 20, scope: !292)
!297 = !DILocation(line: 78, column: 37, scope: !292)
!298 = !DILocation(line: 78, column: 30, scope: !292)
!299 = !DILocation(line: 78, column: 45, scope: !292)
!300 = distinct !DISubprogram(name: "open_file", linkageName: "_Z9open_filev", scope: !2, file: !2, line: 79, type: !301, scopeLine: 79, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10)
!301 = !DISubroutineType(types: !12)
!302 = !DILocation(line: 79, column: 30, scope: !300)
!303 = !DILocation(line: 79, column: 34, scope: !300)
!304 = !DILocation(line: 79, column: 23, scope: !300)
!305 = distinct !DISubprogram(name: "File", linkageName: "_ZN4FileC2Ev", scope: !223, file: !2, line: 59, type: !306, scopeLine: 59, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, declaration: !308, retainedNodes: !48)
!306 = !DISubroutineType(types: !307)
!307 = !{null, !233}
!308 = !DISubprogram(name: "File", scope: !223, type: !306, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: 0)
!309 = !DILocalVariable(name: "this", arg: 1, scope: !305, type: !235, flags: DIFlagArtificial | DIFlagObjectPointer)
!310 = !DILocation(line: 0, scope: !305)
!311 = !DILocation(line: 59, column: 8, scope: !305)
!312 = distinct !DISubprogram(name: "own", linkageName: "_Z3ownv", scope: !2, file: !2, line: 80, type: !313, scopeLine: 80, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10)
!313 = !DISubroutineType(types: !314)
!314 = !{!260}
!315 = !DILocation(line: 80, column: 23, scope: !312)
!316 = !DILocation(line: 80, column: 27, scope: !312)
!317 = !DILocation(line: 80, column: 16, scope: !312)
!318 = distinct !DISubprogram(name: "Owner", linkageName: "_ZN5OwnerC2Ev", scope: !261, file: !2, line: 68, type: !319, scopeLine: 68, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, declaration: !321, retainedNodes: !48)
!319 = !DISubroutineType(types: !320)
!320 = !{null, !268}
!321 = !DISubprogram(name: "Owner", scope: !261, type: !319, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: 0)
!322 = !DILocalVariable(name: "this", arg: 1, scope: !318, type: !260, flags: DIFlagArtificial | DIFlagObjectPointer)
!323 = !DILocation(line: 0, scope: !318)
!324 = !DILocation(line: 68, column: 8, scope: !318)
!325 = distinct !DISubprogram(name: "pack", linkageName: "_Z4packP6PackerPKc", scope: !2, file: !2, line: 87, type: !326, scopeLine: 87, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!326 = !DISubroutineType(types: !327)
!327 = !{null, !328, !74}
!328 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !329, size: 64)
!329 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Packer", file: !2, line: 83, size: 512, flags: DIFlagTypePassByValue, elements: !330, identifier: "_ZTS6Packer")
!330 = !{!331, !332}
!331 = !DIDerivedType(tag: DW_TAG_member, name: "data", scope: !329, file: !2, line: 84, baseType: !227, size: 512)
!332 = !DISubprogram(name: "Add", linkageName: "_ZN6Packer3AddEPKvj", scope: !329, file: !2, line: 85, type: !333, scopeLine: 85, flags: DIFlagPrototyped, spFlags: 0)
!333 = !DISubroutineType(types: !334)
!334 = !{null, !335, !46, !30}
!335 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !329, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!336 = !DILocalVariable(name: "packer", arg: 1, scope: !325, file: !2, line: 87, type: !328)
!337 = !DILocation(line: 87, column: 19, scope: !325)
!338 = !DILocalVariable(name: "text", arg: 2, scope: !325, file: !2, line: 87, type: !74)
!339 = !DILocation(line: 87, column: 39, scope: !325)
!340 = !DILocation(line: 87, column: 47, scope: !325)
!341 = !DILocation(line: 87, column: 59, scope: !325)
!342 = !DILocation(line: 87, column: 55, scope: !325)
!343 = !DILocation(line: 87, column: 69, scope: !325)
!344 = distinct !DISubprogram(name: "Add", linkageName: "_ZN6Packer3AddEPKvj", scope: !329, file: !2, line: 85, type: !333, scopeLine: 85, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, declaration: !332, retainedNodes: !48)
!345 = !DILocalVariable(name: "this", arg: 1, scope: !344, type: !328, flags: DIFlagArtificial | DIFlagObjectPointer)
!346 = !DILocation(line: 0, scope: !344)
!347 = !DILocalVariable(name: "from", arg: 2, scope: !344, file: !2, line: 85, type: !46)
!348 = !DILocation(line: 85, column: 24, scope: !344)
!349 = !DILocalVariable(name: "size", arg: 3, scope: !344, file: !2, line: 85, type: !30)
!350 = !DILocation(line: 85, column: 39, scope: !344)
!351 = !DILocation(line: 85, column: 56, scope: !344)
!352 = !DILocation(line: 85, column: 62, scope: !344)
!353 = !DILocation(line: 85, column: 68, scope: !344)
!354 = !DILocation(line: 85, column: 47, scope: !344)
!355 = !DILocation(line: 85, column: 75, scope: !344)
!356 = distinct !DISubprogram(name: "on_number", linkageName: "_Z9on_numberi", scope: !2, file: !2, line: 94, type: !357, scopeLine: 94, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!357 = !DISubroutineType(types: !358)
!358 = !{null, !21}
!359 = !DILocalVariable(name: "value", arg: 1, scope: !356, file: !2, line: 94, type: !21)
!360 = !DILocation(line: 94, column: 20, scope: !356)
!361 = !DILocalVariable(name: "text", scope: !356, file: !2, line: 95, type: !362)
!362 = !DICompositeType(tag: DW_TAG_array_type, baseType: !5, size: 64, elements: !363)
!363 = !{!364}
!364 = !DISubrange(count: 8)
!365 = !DILocation(line: 95, column: 8, scope: !356)
!366 = !DILocation(line: 96, column: 12, scope: !356)
!367 = !DILocation(line: 96, column: 38, scope: !356)
!368 = !DILocation(line: 96, column: 3, scope: !356)
!369 = !DILocation(line: 97, column: 1, scope: !356)
!370 = distinct !DISubprogram(name: "on_pointer", linkageName: "_Z10on_pointerPv", scope: !2, file: !2, line: 98, type: !33, scopeLine: 98, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!371 = !DILocalVariable(name: "value", arg: 1, scope: !370, file: !2, line: 98, type: !29)
!372 = !DILocation(line: 98, column: 23, scope: !370)
!373 = !DILocation(line: 98, column: 37, scope: !370)
!374 = !DILocation(line: 98, column: 32, scope: !370)
!375 = !DILocation(line: 98, column: 45, scope: !370)
!376 = distinct !DISubprogram(name: "handlers", linkageName: "_Z8handlersP7HandlerIiEPS_IPvES2_", scope: !2, file: !2, line: 99, type: !377, scopeLine: 99, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!377 = !DISubroutineType(types: !378)
!378 = !{null, !379, !390, !29}
!379 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !380, size: 64)
!380 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Handler<int>", file: !2, line: 90, size: 64, flags: DIFlagTypePassByValue, elements: !381, templateParams: !388, identifier: "_ZTS7HandlerIiE")
!381 = !{!382, !384}
!382 = !DIDerivedType(tag: DW_TAG_member, name: "call", scope: !380, file: !2, line: 91, baseType: !383, size: 64)
!383 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !357, size: 64)
!384 = !DISubprogram(name: "operator()", linkageName: "_ZN7HandlerIiEclEi", scope: !380, file: !2, line: 92, type: !385, scopeLine: 92, flags: DIFlagPrototyped, spFlags: 0)
!385 = !DISubroutineType(types: !386)
!386 = !{null, !387, !21}
!387 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !380, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!388 = !{!389}
!389 = !DITemplateTypeParameter(name: "Argument", type: !21)
!390 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !391, size: 64)
!391 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Handler<void *>", file: !2, line: 90, size: 64, flags: DIFlagTypePassByValue, elements: !392, templateParams: !398, identifier: "_ZTS7HandlerIPvE")
!392 = !{!393, !394}
!393 = !DIDerivedType(tag: DW_TAG_member, name: "call", scope: !391, file: !2, line: 91, baseType: !32, size: 64)
!394 = !DISubprogram(name: "operator()", linkageName: "_ZN7HandlerIPvEclES0_", scope: !391, file: !2, line: 92, type: !395, scopeLine: 92, flags: DIFlagPrototyped, spFlags: 0)
!395 = !DISubroutineType(types: !396)
!396 = !{null, !397, !29}
!397 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !391, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!398 = !{!399}
!399 = !DITemplateTypeParameter(name: "Argument", type: !29)
!400 = !DILocalVariable(name: "number", arg: 1, scope: !376, file: !2, line: 99, type: !379)
!401 = !DILocation(line: 99, column: 29, scope: !376)
!402 = !DILocalVariable(name: "pointer", arg: 2, scope: !376, file: !2, line: 99, type: !390)
!403 = !DILocation(line: 99, column: 54, scope: !376)
!404 = !DILocalVariable(name: "block", arg: 3, scope: !376, file: !2, line: 99, type: !29)
!405 = !DILocation(line: 99, column: 69, scope: !376)
!406 = !DILocation(line: 100, column: 3, scope: !376)
!407 = !DILocation(line: 100, column: 11, scope: !376)
!408 = !DILocation(line: 100, column: 16, scope: !376)
!409 = !DILocation(line: 101, column: 3, scope: !376)
!410 = !DILocation(line: 101, column: 12, scope: !376)
!411 = !DILocation(line: 101, column: 17, scope: !376)
!412 = !DILocation(line: 102, column: 5, scope: !376)
!413 = !DILocation(line: 102, column: 3, scope: !376)
!414 = !DILocation(line: 103, column: 5, scope: !376)
!415 = !DILocation(line: 103, column: 14, scope: !376)
!416 = !DILocation(line: 103, column: 3, scope: !376)
!417 = !DILocation(line: 104, column: 1, scope: !376)
!418 = distinct !DISubprogram(name: "operator()", linkageName: "_ZN7HandlerIiEclEi", scope: !380, file: !2, line: 92, type: !385, scopeLine: 92, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, declaration: !384, retainedNodes: !48)
!419 = !DILocalVariable(name: "this", arg: 1, scope: !418, type: !379, flags: DIFlagArtificial | DIFlagObjectPointer)
!420 = !DILocation(line: 0, scope: !418)
!421 = !DILocalVariable(name: "argument", arg: 2, scope: !418, file: !2, line: 92, type: !21)
!422 = !DILocation(line: 92, column: 28, scope: !418)
!423 = !DILocation(line: 92, column: 40, scope: !418)
!424 = !DILocation(line: 92, column: 45, scope: !418)
!425 = !DILocation(line: 92, column: 56, scope: !418)
!426 = distinct !DISubprogram(name: "operator()", linkageName: "_ZN7HandlerIPvEclES0_", scope: !391, file: !2, line: 92, type: !395, scopeLine: 92, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, declaration: !394, retainedNodes: !48)
!427 = !DILocalVariable(name: "this", arg: 1, scope: !426, type: !390, flags: DIFlagArtificial | DIFlagObjectPointer)
!428 = !DILocation(line: 0, scope: !426)
!429 = !DILocalVariable(name: "argument", arg: 2, scope: !426, file: !2, line: 92, type: !29)
!430 = !DILocation(line: 92, column: 28, scope: !426)
!431 = !DILocation(line: 92, column: 40, scope: !426)
!432 = !DILocation(line: 92, column: 45, scope: !426)
!433 = !DILocation(line: 92, column: 56, scope: !426)
!434 = distinct !DISubprogram(name: "finish_free", linkageName: "_Z11finish_freePv", scope: !2, file: !2, line: 108, type: !33, scopeLine: 108, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!435 = !DILocalVariable(name: "block", arg: 1, scope: !434, file: !2, line: 108, type: !29)
!436 = !DILocation(line: 108, column: 24, scope: !434)
!437 = !DILocation(line: 108, column: 38, scope: !434)
!438 = !DILocation(line: 108, column: 33, scope: !434)
!439 = !DILocation(line: 108, column: 46, scope: !434)
!440 = distinct !DISubprogram(name: "finish_clear", linkageName: "_Z12finish_clearPv", scope: !2, file: !2, line: 109, type: !33, scopeLine: 109, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!441 = !DILocalVariable(name: "block", arg: 1, scope: !440, file: !2, line: 109, type: !29)
!442 = !DILocation(line: 109, column: 25, scope: !440)
!443 = !DILocation(line: 109, column: 41, scope: !440)
!444 = !DILocation(line: 109, column: 34, scope: !440)
!445 = !DILocation(line: 109, column: 55, scope: !440)
!446 = distinct !DISubprogram(name: "choose", linkageName: "_Z6choosei", scope: !2, file: !2, line: 110, type: !357, scopeLine: 110, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!447 = !DILocalVariable(name: "how", arg: 1, scope: !446, file: !2, line: 110, type: !21)
!448 = !DILocation(line: 110, column: 17, scope: !446)
!449 = !DILocation(line: 110, column: 33, scope: !446)
!450 = !DILocation(line: 110, column: 31, scope: !446)
!451 = !DILocation(line: 110, column: 67, scope: !446)
!452 = distinct !DISubprogram(name: "finish_any", linkageName: "_Z10finish_anyPv", scope: !2, file: !2, line: 111, type: !33, scopeLine: 111, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!453 = !DILocalVariable(name: "block", arg: 1, scope: !452, file: !2, line: 111, type: !29)
!454 = !DILocation(line: 111, column: 23, scope: !452)
!455 = !DILocation(line: 111, column: 32, scope: !452)
!456 = !DILocation(line: 111, column: 39, scope: !452)
!457 = !DILocation(line: 111, column: 47, scope: !452)
!458 = distinct !DISubprogram(name: "unknown_target", linkageName: "_Z14unknown_targetPFvPvES_", scope: !2, file: !2, line: 112, type: !459, scopeLine: 112, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!459 = !DISubroutineType(types: !460)
!460 = !{null, !32, !29}
!461 = !DILocalVariable(name: "done", arg: 1, scope: !458, file: !2, line: 112, type: !32)
!462 = !DILocation(line: 112, column: 28, scope: !458)
!463 = !DILocalVariable(name: "block", arg: 2, scope: !458, file: !2, line: 112, type: !29)
!464 = !DILocation(line: 112, column: 49, scope: !458)
!465 = !DILocation(line: 112, column: 58, scope: !458)
!466 = !DILocation(line: 112, column: 63, scope: !458)
!467 = !DILocation(line: 112, column: 71, scope: !458)
!468 = distinct !DISubprogram(name: "only_when_debugging", linkageName: "_Z19only_when_debuggingi", scope: !2, file: !2, line: 114, type: !469, scopeLine: 114, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, retainedNodes: !48)
!469 = !DISubroutineType(types: !470)
!470 = !{!21, !21}
!471 = !DILocalVariable(name: "value", arg: 1, scope: !468, file: !2, line: 114, type: !21)
!472 = !DILocation(line: 114, column: 29, scope: !468)
!473 = !DILocation(line: 118, column: 10, scope: !468)
!474 = !DILocation(line: 118, column: 3, scope: !468)
!475 = distinct !DISubprogram(name: "~File", linkageName: "_ZN4FileD2Ev", scope: !223, file: !2, line: 59, type: !306, scopeLine: 59, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, declaration: !476, retainedNodes: !48)
!476 = !DISubprogram(name: "~File", scope: !223, type: !306, containingType: !223, virtualIndex: 0, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagVirtual)
!477 = !DILocalVariable(name: "this", arg: 1, scope: !475, type: !235, flags: DIFlagArtificial | DIFlagObjectPointer)
!478 = !DILocation(line: 0, scope: !475)
!479 = !DILocation(line: 59, column: 8, scope: !480)
!480 = distinct !DILexicalBlock(scope: !475, file: !2, line: 59, column: 8)
!481 = !DILocation(line: 59, column: 8, scope: !475)
!482 = distinct !DISubprogram(name: "~File", linkageName: "_ZN4FileD0Ev", scope: !223, file: !2, line: 59, type: !306, scopeLine: 59, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, declaration: !476, retainedNodes: !48)
!483 = !DILocalVariable(name: "this", arg: 1, scope: !482, type: !235, flags: DIFlagArtificial | DIFlagObjectPointer)
!484 = !DILocation(line: 0, scope: !482)
!485 = !DILocation(line: 59, column: 8, scope: !482)
!486 = distinct !DISubprogram(name: "Stream", linkageName: "_ZN6StreamC2Ev", scope: !14, file: !2, line: 55, type: !23, scopeLine: 55, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, declaration: !487, retainedNodes: !48)
!487 = !DISubprogram(name: "Stream", scope: !14, type: !23, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: 0)
!488 = !DILocalVariable(name: "this", arg: 1, scope: !486, type: !13, flags: DIFlagArtificial | DIFlagObjectPointer)
!489 = !DILocation(line: 0, scope: !486)
!490 = !DILocation(line: 55, column: 8, scope: !486)
!491 = distinct !DISubprogram(name: "~Stream", linkageName: "_ZN6StreamD2Ev", scope: !14, file: !2, line: 56, type: !23, scopeLine: 56, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, declaration: !22, retainedNodes: !48)
!492 = !DILocalVariable(name: "this", arg: 1, scope: !491, type: !13, flags: DIFlagArtificial | DIFlagObjectPointer)
!493 = !DILocation(line: 0, scope: !491)
!494 = !DILocation(line: 56, column: 22, scope: !491)
!495 = distinct !DISubprogram(name: "~Stream", linkageName: "_ZN6StreamD0Ev", scope: !14, file: !2, line: 56, type: !23, scopeLine: 56, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, declaration: !22, retainedNodes: !48)
!496 = !DILocalVariable(name: "this", arg: 1, scope: !495, type: !13, flags: DIFlagArtificial | DIFlagObjectPointer)
!497 = !DILocation(line: 0, scope: !495)
!498 = !DILocation(line: 56, column: 21, scope: !495)
!499 = distinct !DISubprogram(name: "Get", linkageName: "_ZN5Owner3GetEv", scope: !261, file: !2, line: 70, type: !266, scopeLine: 70, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !10, declaration: !265, retainedNodes: !48)
!500 = !DILocalVariable(name: "this", arg: 1, scope: !499, type: !260, flags: DIFlagArtificial | DIFlagObjectPointer)
!501 = !DILocation(line: 0, scope: !499)
!502 = !DILocation(line: 70, column: 34, scope: !499)
!503 = !DILocation(line: 70, column: 27, scope: !499)
