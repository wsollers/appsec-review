; ModuleID = 'lines.cpp'
source_filename = "lines.cpp"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

%class.Server = type { i32, i32, i32 }
%struct.Counter = type { i32, i32 }
%class.anon = type { ptr, ptr }
%struct.Local = type { i32, i32 }
%struct.Plain = type { i32, i32 }
%struct.Box = type { [4 x i32] }

$_ZN7CounterC2Ev = comdat any

$_ZN7CounterD2Ev = comdat any

$_ZN5PlainC2Ev = comdat any

$_ZN3BoxIiE3putERKii = comdat any

$_ZN5Plain3sumEv = comdat any

$_ZN6Server2idEi = comdat any

$_ZNK6Server4portEv = comdat any

$__clang_call_terminate = comdat any

@first = dso_local global %class.Server zeroinitializer, align 4, !dbg !0
@llvm.global_ctors = appending global [1 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 65535, ptr @_GLOBAL__sub_I_lines.cpp, ptr null }]

@_ZN6ServerC1Ei = dso_local unnamed_addr alias void (ptr, i32), ptr @_ZN6ServerC2Ei

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_ZN6ServerC2Ei(ptr noundef nonnull align 4 dereferenceable(12) %this, i32 noundef %port) unnamed_addr #0 align 2 !dbg !62 {
entry:
  %this.addr = alloca ptr, align 8
  %port.addr = alloca i32, align 4
  store ptr %this, ptr %this.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %this.addr, metadata !63, metadata !DIExpression()), !dbg !65
  store i32 %port, ptr %port.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %port.addr, metadata !66, metadata !DIExpression()), !dbg !67
  %this1 = load ptr, ptr %this.addr, align 8
  %early = getelementptr inbounds %class.Server, ptr %this1, i32 0, i32 0, !dbg !68
  %call = call noundef i32 @_Z7next_idv(), !dbg !70
  store i32 %call, ptr %early, align 4, !dbg !68
  %port_ = getelementptr inbounds %class.Server, ptr %this1, i32 0, i32 1, !dbg !71
  store i32 0, ptr %port_, align 4, !dbg !71
  %late = getelementptr inbounds %class.Server, ptr %this1, i32 0, i32 2, !dbg !72
  %call2 = call noundef i32 @_Z7next_idv(), !dbg !73
  store i32 %call2, ptr %late, align 4, !dbg !72
  %0 = load i32, ptr %port.addr, align 4, !dbg !74
  %port_3 = getelementptr inbounds %class.Server, ptr %this1, i32 0, i32 1, !dbg !77
  store i32 %0, ptr %port_3, align 4, !dbg !78
  ret void, !dbg !79
}

; Function Attrs: nocallback nofree nosync nounwind speculatable willreturn memory(none)
declare void @llvm.dbg.declare(metadata, metadata, metadata) #1

declare noundef i32 @_Z7next_idv() #2

; Function Attrs: noinline uwtable
define internal void @__cxx_global_var_init() #3 section ".text.startup" !dbg !80 {
entry:
  call void @_ZN6ServerC1Ei(ptr noundef nonnull align 4 dereferenceable(12) @first, i32 noundef 1), !dbg !83
  ret void, !dbg !84
}

; Function Attrs: mustprogress noinline uwtable
define dso_local noundef i32 @_Z27last_line_is_not_the_returni(i32 noundef %n) #0 personality ptr @__gxx_personality_v0 !dbg !85 {
entry:
  %n.addr = alloca i32, align 4
  %counter = alloca %struct.Counter, align 4
  %second = alloca %struct.Counter, align 4
  %exn.slot = alloca ptr, align 8
  %ehselector.slot = alloca i32, align 4
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !86, metadata !DIExpression()), !dbg !87
  call void @llvm.lifetime.start.p0(i64 8, ptr %counter) #7, !dbg !88
  call void @llvm.dbg.declare(metadata ptr %counter, metadata !89, metadata !DIExpression()), !dbg !90
  call void @_ZN7CounterC2Ev(ptr noundef nonnull align 4 dereferenceable(8) %counter), !dbg !90
  %0 = load i32, ptr %n.addr, align 4, !dbg !91
  %cmp = icmp sgt i32 %0, 0, !dbg !93
  br i1 %cmp, label %if.then, label %if.end, !dbg !94

if.then:                                          ; preds = %entry
  call void @llvm.lifetime.start.p0(i64 8, ptr %second) #7, !dbg !95
  call void @llvm.dbg.declare(metadata ptr %second, metadata !97, metadata !DIExpression()), !dbg !98
  invoke void @_ZN7CounterC2Ev(ptr noundef nonnull align 4 dereferenceable(8) %second)
          to label %invoke.cont unwind label %lpad, !dbg !98

invoke.cont:                                      ; preds = %if.then
  %after = getelementptr inbounds %struct.Counter, ptr %second, i32 0, i32 1, !dbg !99
  %1 = load i32, ptr %after, align 4, !dbg !99
  %2 = load i32, ptr %n.addr, align 4, !dbg !100
  %add = add nsw i32 %2, %1, !dbg !100
  store i32 %add, ptr %n.addr, align 4, !dbg !100
  call void @_ZN7CounterD2Ev(ptr noundef nonnull align 4 dereferenceable(8) %second) #7, !dbg !101
  call void @llvm.lifetime.end.p0(i64 8, ptr %second) #7, !dbg !101
  br label %if.end, !dbg !102

lpad:                                             ; preds = %if.then
  %3 = landingpad { ptr, i32 }
          cleanup, !dbg !103
  %4 = extractvalue { ptr, i32 } %3, 0, !dbg !103
  store ptr %4, ptr %exn.slot, align 8, !dbg !103
  %5 = extractvalue { ptr, i32 } %3, 1, !dbg !103
  store i32 %5, ptr %ehselector.slot, align 4, !dbg !103
  call void @llvm.lifetime.end.p0(i64 8, ptr %second) #7, !dbg !101
  call void @_ZN7CounterD2Ev(ptr noundef nonnull align 4 dereferenceable(8) %counter) #7, !dbg !104
  call void @llvm.lifetime.end.p0(i64 8, ptr %counter) #7, !dbg !104
  br label %eh.resume, !dbg !104

if.end:                                           ; preds = %invoke.cont, %entry
  %6 = load i32, ptr %n.addr, align 4, !dbg !105
  %before = getelementptr inbounds %struct.Counter, ptr %counter, i32 0, i32 0, !dbg !106
  %7 = load i32, ptr %before, align 4, !dbg !106
  %add1 = add nsw i32 %6, %7, !dbg !107
  call void @_ZN7CounterD2Ev(ptr noundef nonnull align 4 dereferenceable(8) %counter) #7, !dbg !104
  call void @llvm.lifetime.end.p0(i64 8, ptr %counter) #7, !dbg !104
  ret i32 %add1, !dbg !104

eh.resume:                                        ; preds = %lpad
  %exn = load ptr, ptr %exn.slot, align 8, !dbg !104
  %sel = load i32, ptr %ehselector.slot, align 4, !dbg !104
  %lpad.val = insertvalue { ptr, i32 } poison, ptr %exn, 0, !dbg !104
  %lpad.val2 = insertvalue { ptr, i32 } %lpad.val, i32 %sel, 1, !dbg !104
  resume { ptr, i32 } %lpad.val2, !dbg !104
}

; Function Attrs: nocallback nofree nosync nounwind willreturn memory(argmem: readwrite)
declare void @llvm.lifetime.start.p0(i64 immarg, ptr nocapture) #4

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZN7CounterC2Ev(ptr noundef nonnull align 4 dereferenceable(8) %this) unnamed_addr #0 comdat align 2 !dbg !108 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %this.addr, metadata !109, metadata !DIExpression()), !dbg !111
  %this1 = load ptr, ptr %this.addr, align 8
  %before = getelementptr inbounds %struct.Counter, ptr %this1, i32 0, i32 0, !dbg !112
  %call = call noundef i32 @_Z7next_idv(), !dbg !113
  store i32 %call, ptr %before, align 4, !dbg !112
  %after = getelementptr inbounds %struct.Counter, ptr %this1, i32 0, i32 1, !dbg !114
  %call2 = call noundef i32 @_Z7next_idv(), !dbg !115
  store i32 %call2, ptr %after, align 4, !dbg !114
  %before3 = getelementptr inbounds %struct.Counter, ptr %this1, i32 0, i32 0, !dbg !116
  %0 = load i32, ptr %before3, align 4, !dbg !118
  %add = add nsw i32 %0, 1, !dbg !118
  store i32 %add, ptr %before3, align 4, !dbg !118
  ret void, !dbg !119
}

declare i32 @__gxx_personality_v0(...)

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7CounterD2Ev(ptr noundef nonnull align 4 dereferenceable(8) %this) unnamed_addr #5 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !120 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %this.addr, metadata !121, metadata !DIExpression()), !dbg !122
  %this1 = load ptr, ptr %this.addr, align 8
  %call = invoke noundef i32 @_Z7next_idv()
          to label %invoke.cont unwind label %terminate.lpad, !dbg !123

invoke.cont:                                      ; preds = %entry
  ret void, !dbg !125

terminate.lpad:                                   ; preds = %entry
  %0 = landingpad { ptr, i32 }
          catch ptr null, !dbg !123
  %1 = extractvalue { ptr, i32 } %0, 0, !dbg !123
  call void @__clang_call_terminate(ptr %1) #8, !dbg !123
  unreachable, !dbg !123
}

; Function Attrs: nocallback nofree nosync nounwind willreturn memory(argmem: readwrite)
declare void @llvm.lifetime.end.p0(i64 immarg, ptr nocapture) #4

; Function Attrs: mustprogress noinline uwtable
define dso_local noundef i32 @_Z13with_a_lambdai(i32 noundef %n) #0 !dbg !126 {
entry:
  %n.addr = alloca i32, align 4
  %total = alloca i32, align 4
  %add = alloca %class.anon, align 8
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !127, metadata !DIExpression()), !dbg !128
  call void @llvm.lifetime.start.p0(i64 4, ptr %total) #7, !dbg !129
  call void @llvm.dbg.declare(metadata ptr %total, metadata !130, metadata !DIExpression()), !dbg !131
  store i32 0, ptr %total, align 4, !dbg !131
  call void @llvm.lifetime.start.p0(i64 16, ptr %add) #7, !dbg !132
  call void @llvm.dbg.declare(metadata ptr %add, metadata !133, metadata !DIExpression()), !dbg !139
  %0 = getelementptr inbounds %class.anon, ptr %add, i32 0, i32 0, !dbg !140
  store ptr %total, ptr %0, align 8, !dbg !140
  %1 = getelementptr inbounds %class.anon, ptr %add, i32 0, i32 1, !dbg !140
  store ptr %n.addr, ptr %1, align 8, !dbg !140
  %2 = load i32, ptr %n.addr, align 4, !dbg !141
  %call = call noundef i32 @"_ZZ13with_a_lambdaiENK3$_0clEi"(ptr noundef nonnull align 8 dereferenceable(16) %add, i32 noundef %2), !dbg !142
  call void @llvm.lifetime.end.p0(i64 16, ptr %add) #7, !dbg !143
  call void @llvm.lifetime.end.p0(i64 4, ptr %total) #7, !dbg !143
  ret i32 %call, !dbg !144
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal noundef i32 @"_ZZ13with_a_lambdaiENK3$_0clEi"(ptr noundef nonnull align 8 dereferenceable(16) %this, i32 noundef %x) #5 align 2 !dbg !145 {
entry:
  %this.addr = alloca ptr, align 8
  %x.addr = alloca i32, align 4
  store ptr %this, ptr %this.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %this.addr, metadata !151, metadata !DIExpression()), !dbg !153
  store i32 %x, ptr %x.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %x.addr, metadata !154, metadata !DIExpression()), !dbg !155
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load i32, ptr %x.addr, align 4, !dbg !156
  %1 = getelementptr inbounds %class.anon, ptr %this1, i32 0, i32 0, !dbg !157
  %2 = load ptr, ptr %1, align 8, !dbg !157
  %3 = load i32, ptr %2, align 4, !dbg !158
  %add = add nsw i32 %3, %0, !dbg !158
  store i32 %add, ptr %2, align 4, !dbg !158
  %4 = getelementptr inbounds %class.anon, ptr %this1, i32 0, i32 1, !dbg !159
  %5 = load ptr, ptr %4, align 8, !dbg !159
  %6 = load i32, ptr %5, align 4, !dbg !160
  %sub = sub nsw i32 %6, 1, !dbg !160
  store i32 %sub, ptr %5, align 4, !dbg !160
  %7 = getelementptr inbounds %class.anon, ptr %this1, i32 0, i32 0, !dbg !161
  %8 = load ptr, ptr %7, align 8, !dbg !161
  %9 = load i32, ptr %8, align 4, !dbg !161
  ret i32 %9, !dbg !162
}

; Function Attrs: mustprogress noinline uwtable
define dso_local noundef i32 @_Z18with_a_local_classi(i32 noundef %n) #0 !dbg !34 {
entry:
  %n.addr = alloca i32, align 4
  %local = alloca %struct.Local, align 4
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !163, metadata !DIExpression()), !dbg !164
  call void @llvm.lifetime.start.p0(i64 8, ptr %local) #7, !dbg !165
  call void @llvm.dbg.declare(metadata ptr %local, metadata !166, metadata !DIExpression()), !dbg !167
  call void @_ZZ18with_a_local_classiEN5LocalC2Ev(ptr noundef nonnull align 4 dereferenceable(8) %local), !dbg !167
  %call = call noundef i32 @_ZZ18with_a_local_classiEN5Local3getEv(ptr noundef nonnull align 4 dereferenceable(8) %local), !dbg !168
  %0 = load i32, ptr %n.addr, align 4, !dbg !169
  %add = add nsw i32 %call, %0, !dbg !170
  call void @llvm.lifetime.end.p0(i64 8, ptr %local) #7, !dbg !171
  ret i32 %add, !dbg !172
}

; Function Attrs: mustprogress noinline uwtable
define internal void @_ZZ18with_a_local_classiEN5LocalC2Ev(ptr noundef nonnull align 4 dereferenceable(8) %this) unnamed_addr #0 align 2 !dbg !173 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %this.addr, metadata !177, metadata !DIExpression()), !dbg !179
  %this1 = load ptr, ptr %this.addr, align 8
  %value = getelementptr inbounds %struct.Local, ptr %this1, i32 0, i32 0, !dbg !180
  %call = call noundef i32 @_Z7next_idv(), !dbg !181
  store i32 %call, ptr %value, align 4, !dbg !180
  %more = getelementptr inbounds %struct.Local, ptr %this1, i32 0, i32 1, !dbg !182
  %call2 = call noundef i32 @_Z7next_idv(), !dbg !183
  store i32 %call2, ptr %more, align 4, !dbg !182
  ret void, !dbg !184
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal noundef i32 @_ZZ18with_a_local_classiEN5Local3getEv(ptr noundef nonnull align 4 dereferenceable(8) %this) #5 align 2 !dbg !185 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %this.addr, metadata !186, metadata !DIExpression()), !dbg !187
  %this1 = load ptr, ptr %this.addr, align 8
  %value = getelementptr inbounds %struct.Local, ptr %this1, i32 0, i32 0, !dbg !188
  %0 = load i32, ptr %value, align 4, !dbg !188
  ret i32 %0, !dbg !189
}

; Function Attrs: mustprogress noinline uwtable
define dso_local noundef i32 @_Z23with_a_default_argumentv() #0 !dbg !190 {
entry:
  %plain = alloca %struct.Plain, align 4
  %box = alloca %struct.Box, align 4
  %ref.tmp = alloca i32, align 4
  call void @llvm.lifetime.start.p0(i64 8, ptr %plain) #7, !dbg !193
  call void @llvm.dbg.declare(metadata ptr %plain, metadata !194, metadata !DIExpression()), !dbg !195
  call void @_ZN5PlainC2Ev(ptr noundef nonnull align 4 dereferenceable(8) %plain), !dbg !195
  call void @llvm.lifetime.start.p0(i64 16, ptr %box) #7, !dbg !196
  call void @llvm.dbg.declare(metadata ptr %box, metadata !197, metadata !DIExpression()), !dbg !212
  call void @llvm.lifetime.start.p0(i64 4, ptr %ref.tmp) #7, !dbg !213
  %call = call noundef i32 @_ZN5Plain3sumEv(ptr noundef nonnull align 4 dereferenceable(8) %plain), !dbg !214
  store i32 %call, ptr %ref.tmp, align 4, !dbg !213
  call void @_ZN3BoxIiE3putERKii(ptr noundef nonnull align 4 dereferenceable(16) %box, ptr noundef nonnull align 4 dereferenceable(4) %ref.tmp, i32 noundef 1), !dbg !215
  call void @llvm.lifetime.end.p0(i64 4, ptr %ref.tmp) #7, !dbg !216
  %call1 = call noundef i32 @_Z7next_idv(), !dbg !217
  %call2 = call noundef i32 @_ZN6Server2idEi(ptr noundef nonnull align 4 dereferenceable(12) @first, i32 noundef %call1), !dbg !217
  %call3 = call noundef i32 @_ZNK6Server4portEv(ptr noundef nonnull align 4 dereferenceable(12) @first), !dbg !218
  %add = add nsw i32 %call2, %call3, !dbg !219
  %rows = getelementptr inbounds %struct.Box, ptr %box, i32 0, i32 0, !dbg !220
  %arrayidx = getelementptr inbounds [4 x i32], ptr %rows, i64 0, i64 1, !dbg !221
  %0 = load i32, ptr %arrayidx, align 4, !dbg !221
  %add4 = add nsw i32 %add, %0, !dbg !222
  call void @llvm.lifetime.end.p0(i64 16, ptr %box) #7, !dbg !223
  call void @llvm.lifetime.end.p0(i64 8, ptr %plain) #7, !dbg !223
  ret i32 %add4, !dbg !224
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZN5PlainC2Ev(ptr noundef nonnull align 4 dereferenceable(8) %this) unnamed_addr #0 comdat align 2 !dbg !225 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %this.addr, metadata !229, metadata !DIExpression()), !dbg !231
  %this1 = load ptr, ptr %this.addr, align 8
  %first = getelementptr inbounds %struct.Plain, ptr %this1, i32 0, i32 0, !dbg !232
  %call = call noundef i32 @_Z7next_idv(), !dbg !233
  store i32 %call, ptr %first, align 4, !dbg !232
  %last = getelementptr inbounds %struct.Plain, ptr %this1, i32 0, i32 1, !dbg !234
  %call2 = call noundef i32 @_Z7next_idv(), !dbg !235
  store i32 %call2, ptr %last, align 4, !dbg !234
  ret void, !dbg !236
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN3BoxIiE3putERKii(ptr noundef nonnull align 4 dereferenceable(16) %this, ptr noundef nonnull align 4 dereferenceable(4) %value, i32 noundef %where) #5 comdat align 2 !dbg !237 {
entry:
  %this.addr = alloca ptr, align 8
  %value.addr = alloca ptr, align 8
  %where.addr = alloca i32, align 4
  store ptr %this, ptr %this.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %this.addr, metadata !239, metadata !DIExpression()), !dbg !241
  store ptr %value, ptr %value.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %value.addr, metadata !242, metadata !DIExpression()), !dbg !243
  store i32 %where, ptr %where.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %where.addr, metadata !244, metadata !DIExpression()), !dbg !245
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %value.addr, align 8, !dbg !246
  %1 = load i32, ptr %0, align 4, !dbg !246
  %rows = getelementptr inbounds %struct.Box, ptr %this1, i32 0, i32 0, !dbg !247
  %2 = load i32, ptr %where.addr, align 4, !dbg !248
  %idxprom = sext i32 %2 to i64, !dbg !247
  %arrayidx = getelementptr inbounds [4 x i32], ptr %rows, i64 0, i64 %idxprom, !dbg !247
  store i32 %1, ptr %arrayidx, align 4, !dbg !249
  ret void, !dbg !250
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i32 @_ZN5Plain3sumEv(ptr noundef nonnull align 4 dereferenceable(8) %this) #5 comdat align 2 !dbg !251 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %this.addr, metadata !252, metadata !DIExpression()), !dbg !253
  %this1 = load ptr, ptr %this.addr, align 8
  %first = getelementptr inbounds %struct.Plain, ptr %this1, i32 0, i32 0, !dbg !254
  %0 = load i32, ptr %first, align 4, !dbg !254
  %last = getelementptr inbounds %struct.Plain, ptr %this1, i32 0, i32 1, !dbg !255
  %1 = load i32, ptr %last, align 4, !dbg !255
  %add = add nsw i32 %0, %1, !dbg !256
  ret i32 %add, !dbg !257
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i32 @_ZN6Server2idEi(ptr noundef nonnull align 4 dereferenceable(12) %this, i32 noundef %extra) #5 comdat align 2 !dbg !258 {
entry:
  %this.addr = alloca ptr, align 8
  %extra.addr = alloca i32, align 4
  store ptr %this, ptr %this.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %this.addr, metadata !259, metadata !DIExpression()), !dbg !260
  store i32 %extra, ptr %extra.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %extra.addr, metadata !261, metadata !DIExpression()), !dbg !262
  %this1 = load ptr, ptr %this.addr, align 8
  %late = getelementptr inbounds %class.Server, ptr %this1, i32 0, i32 2, !dbg !263
  %0 = load i32, ptr %late, align 4, !dbg !263
  %1 = load i32, ptr %extra.addr, align 4, !dbg !264
  %add = add nsw i32 %0, %1, !dbg !265
  ret i32 %add, !dbg !266
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i32 @_ZNK6Server4portEv(ptr noundef nonnull align 4 dereferenceable(12) %this) #5 comdat align 2 !dbg !267 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %this.addr, metadata !268, metadata !DIExpression()), !dbg !270
  %this1 = load ptr, ptr %this.addr, align 8
  %port_ = getelementptr inbounds %class.Server, ptr %this1, i32 0, i32 1, !dbg !271
  %0 = load i32, ptr %port_, align 4, !dbg !271
  ret i32 %0, !dbg !272
}

; Function Attrs: noinline noreturn nounwind uwtable
define linkonce_odr hidden void @__clang_call_terminate(ptr noundef %0) #6 comdat {
  %2 = call ptr @__cxa_begin_catch(ptr %0) #7
  call void @_ZSt9terminatev() #8
  unreachable
}

declare ptr @__cxa_begin_catch(ptr)

declare void @_ZSt9terminatev()

; Function Attrs: noinline uwtable
define internal void @_GLOBAL__sub_I_lines.cpp() #3 section ".text.startup" !dbg !273 {
entry:
  call void @__cxx_global_var_init(), !dbg !275
  ret void
}

attributes #0 = { mustprogress noinline uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { nocallback nofree nosync nounwind speculatable willreturn memory(none) }
attributes #2 = { "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #3 = { noinline uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #4 = { nocallback nofree nosync nounwind willreturn memory(argmem: readwrite) }
attributes #5 = { mustprogress noinline nounwind uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #6 = { noinline noreturn nounwind uwtable "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #7 = { nounwind }
attributes #8 = { noreturn nounwind }

!llvm.dbg.cu = !{!2}
!llvm.module.flags = !{!54, !55, !56, !57, !58, !59, !60}
!llvm.ident = !{!61}

!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())
!1 = distinct !DIGlobalVariable(name: "first", scope: !2, file: !3, line: 8, type: !5, isLocal: false, isDefinition: true)
!2 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !3, producer: "Ubuntu clang version 18.1.3 (1ubuntu1)", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug, retainedTypes: !4, globals: !53, splitDebugInlining: false, nameTableKind: None)
!3 = !DIFile(filename: "lines.cpp", directory: "/target", checksumkind: CSK_MD5, checksum: "e16c5c2d9a67504a096e83d56c11f482")
!4 = !{!5, !24, !33, !45}
!5 = distinct !DICompositeType(tag: DW_TAG_class_type, name: "Server", file: !6, line: 4, size: 96, flags: DIFlagTypePassByValue | DIFlagNonTrivial, elements: !7, identifier: "_ZTS6Server")
!6 = !DIFile(filename: "./server.hpp", directory: "/target", checksumkind: CSK_MD5, checksum: "f50606c433eec68cc9bdabd976874ae4")
!7 = !{!8, !10, !11, !12, !16, !21}
!8 = !DIDerivedType(tag: DW_TAG_member, name: "early", scope: !5, file: !6, line: 7, baseType: !9, size: 32, flags: DIFlagPublic)
!9 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!10 = !DIDerivedType(tag: DW_TAG_member, name: "port_", scope: !5, file: !6, line: 18, baseType: !9, size: 32, offset: 32)
!11 = !DIDerivedType(tag: DW_TAG_member, name: "late", scope: !5, file: !6, line: 19, baseType: !9, size: 32, offset: 64)
!12 = !DISubprogram(name: "Server", scope: !5, file: !6, line: 6, type: !13, scopeLine: 6, flags: DIFlagPublic | DIFlagExplicit | DIFlagPrototyped, spFlags: 0)
!13 = !DISubroutineType(types: !14)
!14 = !{null, !15, !9}
!15 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !5, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!16 = !DISubprogram(name: "port", linkageName: "_ZNK6Server4portEv", scope: !5, file: !6, line: 9, type: !17, scopeLine: 9, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!17 = !DISubroutineType(types: !18)
!18 = !{!9, !19}
!19 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !20, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!20 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !5)
!21 = !DISubprogram(name: "id", linkageName: "_ZN6Server2idEi", scope: !5, file: !6, line: 13, type: !22, scopeLine: 13, flags: DIFlagPublic | DIFlagPrototyped, spFlags: 0)
!22 = !DISubroutineType(types: !23)
!23 = !{!9, !15, !9}
!24 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Counter", file: !6, line: 29, size: 64, flags: DIFlagTypePassByReference | DIFlagNonTrivial, elements: !25, identifier: "_ZTS7Counter")
!25 = !{!26, !27, !28, !32}
!26 = !DIDerivedType(tag: DW_TAG_member, name: "before", scope: !24, file: !6, line: 30, baseType: !9, size: 32)
!27 = !DIDerivedType(tag: DW_TAG_member, name: "after", scope: !24, file: !6, line: 34, baseType: !9, size: 32, offset: 32)
!28 = !DISubprogram(name: "Counter", scope: !24, file: !6, line: 31, type: !29, scopeLine: 31, flags: DIFlagPrototyped, spFlags: 0)
!29 = !DISubroutineType(types: !30)
!30 = !{null, !31}
!31 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !24, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!32 = !DISubprogram(name: "~Counter", scope: !24, file: !6, line: 35, type: !29, scopeLine: 35, flags: DIFlagPrototyped, spFlags: 0)
!33 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Local", scope: !34, file: !3, line: 30, size: 64, flags: DIFlagTypePassByValue | DIFlagNonTrivial, elements: !38)
!34 = distinct !DISubprogram(name: "with_a_local_class", linkageName: "_Z18with_a_local_classi", scope: !3, file: !3, line: 29, type: !35, scopeLine: 29, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !37)
!35 = !DISubroutineType(types: !36)
!36 = !{!9, !9}
!37 = !{}
!38 = !{!39, !40, !41}
!39 = !DIDerivedType(tag: DW_TAG_member, name: "value", scope: !33, file: !3, line: 31, baseType: !9, size: 32)
!40 = !DIDerivedType(tag: DW_TAG_member, name: "more", scope: !33, file: !3, line: 33, baseType: !9, size: 32, offset: 32)
!41 = !DISubprogram(name: "get", scope: !33, file: !3, line: 32, type: !42, scopeLine: 32, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit)
!42 = !DISubroutineType(types: !43)
!43 = !{!9, !44}
!44 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !33, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!45 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Plain", file: !6, line: 23, size: 64, flags: DIFlagTypePassByValue | DIFlagNonTrivial, elements: !46, identifier: "_ZTS5Plain")
!46 = !{!47, !48, !49}
!47 = !DIDerivedType(tag: DW_TAG_member, name: "first", scope: !45, file: !6, line: 24, baseType: !9, size: 32)
!48 = !DIDerivedType(tag: DW_TAG_member, name: "last", scope: !45, file: !6, line: 26, baseType: !9, size: 32, offset: 32)
!49 = !DISubprogram(name: "sum", linkageName: "_ZN5Plain3sumEv", scope: !45, file: !6, line: 25, type: !50, scopeLine: 25, flags: DIFlagPrototyped, spFlags: 0)
!50 = !DISubroutineType(types: !51)
!51 = !{!9, !52}
!52 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !45, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!53 = !{!0}
!54 = !{i32 7, !"Dwarf Version", i32 5}
!55 = !{i32 2, !"Debug Info Version", i32 3}
!56 = !{i32 1, !"wchar_size", i32 4}
!57 = !{i32 8, !"PIC Level", i32 2}
!58 = !{i32 7, !"PIE Level", i32 2}
!59 = !{i32 7, !"uwtable", i32 2}
!60 = !{i32 7, !"frame-pointer", i32 2}
!61 = !{!"Ubuntu clang version 18.1.3 (1ubuntu1)"}
!62 = distinct !DISubprogram(name: "Server", linkageName: "_ZN6ServerC2Ei", scope: !5, file: !3, line: 4, type: !13, scopeLine: 4, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !12, retainedNodes: !37)
!63 = !DILocalVariable(name: "this", arg: 1, scope: !62, type: !64, flags: DIFlagArtificial | DIFlagObjectPointer)
!64 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !5, size: 64)
!65 = !DILocation(line: 0, scope: !62)
!66 = !DILocalVariable(name: "port", arg: 2, scope: !62, file: !3, line: 4, type: !9)
!67 = !DILocation(line: 4, column: 20, scope: !62)
!68 = !DILocation(line: 7, column: 9, scope: !69)
!69 = !DILexicalBlockFile(scope: !62, file: !6, discriminator: 0)
!70 = !DILocation(line: 7, column: 17, scope: !69)
!71 = !DILocation(line: 18, column: 9, scope: !69)
!72 = !DILocation(line: 19, column: 9, scope: !69)
!73 = !DILocation(line: 19, column: 16, scope: !69)
!74 = !DILocation(line: 5, column: 13, scope: !75)
!75 = distinct !DILexicalBlock(scope: !76, file: !3, line: 4, column: 26)
!76 = !DILexicalBlockFile(scope: !62, file: !3, discriminator: 0)
!77 = !DILocation(line: 5, column: 5, scope: !75)
!78 = !DILocation(line: 5, column: 11, scope: !75)
!79 = !DILocation(line: 6, column: 1, scope: !76)
!80 = distinct !DISubprogram(name: "__cxx_global_var_init", scope: !3, file: !3, type: !81, flags: DIFlagArtificial, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !2)
!81 = !DISubroutineType(types: !82)
!82 = !{null}
!83 = !DILocation(line: 8, column: 8, scope: !80)
!84 = !DILocation(line: 8, column: 14, scope: !80)
!85 = distinct !DISubprogram(name: "last_line_is_not_the_return", linkageName: "_Z27last_line_is_not_the_returni", scope: !3, file: !3, line: 10, type: !35, scopeLine: 10, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !37)
!86 = !DILocalVariable(name: "n", arg: 1, scope: !85, file: !3, line: 10, type: !9)
!87 = !DILocation(line: 10, column: 37, scope: !85)
!88 = !DILocation(line: 11, column: 5, scope: !85)
!89 = !DILocalVariable(name: "counter", scope: !85, file: !3, line: 11, type: !24)
!90 = !DILocation(line: 11, column: 13, scope: !85)
!91 = !DILocation(line: 12, column: 9, scope: !92)
!92 = distinct !DILexicalBlock(scope: !85, file: !3, line: 12, column: 9)
!93 = !DILocation(line: 12, column: 11, scope: !92)
!94 = !DILocation(line: 12, column: 9, scope: !85)
!95 = !DILocation(line: 13, column: 9, scope: !96)
!96 = distinct !DILexicalBlock(scope: !92, file: !3, line: 12, column: 16)
!97 = !DILocalVariable(name: "second", scope: !96, file: !3, line: 13, type: !24)
!98 = !DILocation(line: 13, column: 17, scope: !96)
!99 = !DILocation(line: 14, column: 21, scope: !96)
!100 = !DILocation(line: 14, column: 11, scope: !96)
!101 = !DILocation(line: 15, column: 5, scope: !92)
!102 = !DILocation(line: 15, column: 5, scope: !96)
!103 = !DILocation(line: 17, column: 1, scope: !96)
!104 = !DILocation(line: 17, column: 1, scope: !85)
!105 = !DILocation(line: 16, column: 12, scope: !85)
!106 = !DILocation(line: 16, column: 24, scope: !85)
!107 = !DILocation(line: 16, column: 14, scope: !85)
!108 = distinct !DISubprogram(name: "Counter", linkageName: "_ZN7CounterC2Ev", scope: !24, file: !6, line: 31, type: !29, scopeLine: 31, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !28, retainedNodes: !37)
!109 = !DILocalVariable(name: "this", arg: 1, scope: !108, type: !110, flags: DIFlagArtificial | DIFlagObjectPointer)
!110 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !24, size: 64)
!111 = !DILocation(line: 0, scope: !108)
!112 = !DILocation(line: 30, column: 9, scope: !108)
!113 = !DILocation(line: 30, column: 18, scope: !108)
!114 = !DILocation(line: 34, column: 9, scope: !108)
!115 = !DILocation(line: 34, column: 17, scope: !108)
!116 = !DILocation(line: 32, column: 9, scope: !117)
!117 = distinct !DILexicalBlock(scope: !108, file: !6, line: 31, column: 15)
!118 = !DILocation(line: 32, column: 16, scope: !117)
!119 = !DILocation(line: 33, column: 5, scope: !108)
!120 = distinct !DISubprogram(name: "~Counter", linkageName: "_ZN7CounterD2Ev", scope: !24, file: !6, line: 35, type: !29, scopeLine: 35, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !32, retainedNodes: !37)
!121 = !DILocalVariable(name: "this", arg: 1, scope: !120, type: !110, flags: DIFlagArtificial | DIFlagObjectPointer)
!122 = !DILocation(line: 0, scope: !120)
!123 = !DILocation(line: 36, column: 9, scope: !124)
!124 = distinct !DILexicalBlock(scope: !120, file: !6, line: 35, column: 16)
!125 = !DILocation(line: 37, column: 5, scope: !120)
!126 = distinct !DISubprogram(name: "with_a_lambda", linkageName: "_Z13with_a_lambdai", scope: !3, file: !3, line: 19, type: !35, scopeLine: 19, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !37)
!127 = !DILocalVariable(name: "n", arg: 1, scope: !126, file: !3, line: 19, type: !9)
!128 = !DILocation(line: 19, column: 23, scope: !126)
!129 = !DILocation(line: 20, column: 5, scope: !126)
!130 = !DILocalVariable(name: "total", scope: !126, file: !3, line: 20, type: !9)
!131 = !DILocation(line: 20, column: 9, scope: !126)
!132 = !DILocation(line: 21, column: 5, scope: !126)
!133 = !DILocalVariable(name: "add", scope: !126, file: !3, line: 21, type: !134)
!134 = distinct !DICompositeType(tag: DW_TAG_class_type, scope: !126, file: !3, line: 21, size: 128, flags: DIFlagTypePassByValue | DIFlagNonTrivial, elements: !135)
!135 = !{!136, !138}
!136 = !DIDerivedType(tag: DW_TAG_member, name: "total", scope: !134, file: !3, line: 22, baseType: !137, size: 64)
!137 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !9, size: 64)
!138 = !DIDerivedType(tag: DW_TAG_member, name: "n", scope: !134, file: !3, line: 23, baseType: !137, size: 64, offset: 64)
!139 = !DILocation(line: 21, column: 10, scope: !126)
!140 = !DILocation(line: 21, column: 16, scope: !126)
!141 = !DILocation(line: 26, column: 16, scope: !126)
!142 = !DILocation(line: 26, column: 12, scope: !126)
!143 = !DILocation(line: 27, column: 1, scope: !126)
!144 = !DILocation(line: 26, column: 5, scope: !126)
!145 = distinct !DISubprogram(name: "operator()", linkageName: "_ZZ13with_a_lambdaiENK3$_0clEi", scope: !134, file: !3, line: 21, type: !146, scopeLine: 21, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !2, declaration: !150, retainedNodes: !37)
!146 = !DISubroutineType(types: !147)
!147 = !{!9, !148, !9}
!148 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !149, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!149 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !134)
!150 = !DISubprogram(name: "operator()", scope: !134, file: !3, line: 21, type: !146, scopeLine: 21, flags: DIFlagPublic | DIFlagPrototyped, spFlags: DISPFlagLocalToUnit)
!151 = !DILocalVariable(name: "this", arg: 1, scope: !145, type: !152, flags: DIFlagArtificial | DIFlagObjectPointer)
!152 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !149, size: 64)
!153 = !DILocation(line: 0, scope: !145)
!154 = !DILocalVariable(name: "x", arg: 2, scope: !145, file: !3, line: 21, type: !9)
!155 = !DILocation(line: 21, column: 24, scope: !145)
!156 = !DILocation(line: 22, column: 18, scope: !145)
!157 = !DILocation(line: 22, column: 9, scope: !145)
!158 = !DILocation(line: 22, column: 15, scope: !145)
!159 = !DILocation(line: 23, column: 9, scope: !145)
!160 = !DILocation(line: 23, column: 11, scope: !145)
!161 = !DILocation(line: 24, column: 16, scope: !145)
!162 = !DILocation(line: 24, column: 9, scope: !145)
!163 = !DILocalVariable(name: "n", arg: 1, scope: !34, file: !3, line: 29, type: !9)
!164 = !DILocation(line: 29, column: 28, scope: !34)
!165 = !DILocation(line: 30, column: 5, scope: !34)
!166 = !DILocalVariable(name: "local", scope: !34, file: !3, line: 34, type: !33)
!167 = !DILocation(line: 34, column: 7, scope: !34)
!168 = !DILocation(line: 35, column: 18, scope: !34)
!169 = !DILocation(line: 35, column: 26, scope: !34)
!170 = !DILocation(line: 35, column: 24, scope: !34)
!171 = !DILocation(line: 36, column: 1, scope: !34)
!172 = !DILocation(line: 35, column: 5, scope: !34)
!173 = distinct !DISubprogram(name: "Local", linkageName: "_ZZ18with_a_local_classiEN5LocalC2Ev", scope: !33, file: !3, line: 30, type: !174, scopeLine: 30, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !2, declaration: !176, retainedNodes: !37)
!174 = !DISubroutineType(types: !175)
!175 = !{null, !44}
!176 = !DISubprogram(name: "Local", scope: !33, type: !174, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagLocalToUnit)
!177 = !DILocalVariable(name: "this", arg: 1, scope: !173, type: !178, flags: DIFlagArtificial | DIFlagObjectPointer)
!178 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !33, size: 64)
!179 = !DILocation(line: 0, scope: !173)
!180 = !DILocation(line: 31, column: 13, scope: !173)
!181 = !DILocation(line: 31, column: 21, scope: !173)
!182 = !DILocation(line: 33, column: 13, scope: !173)
!183 = !DILocation(line: 33, column: 20, scope: !173)
!184 = !DILocation(line: 30, column: 12, scope: !173)
!185 = distinct !DISubprogram(name: "get", linkageName: "_ZZ18with_a_local_classiEN5Local3getEv", scope: !33, file: !3, line: 32, type: !42, scopeLine: 32, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !2, declaration: !41, retainedNodes: !37)
!186 = !DILocalVariable(name: "this", arg: 1, scope: !185, type: !178, flags: DIFlagArtificial | DIFlagObjectPointer)
!187 = !DILocation(line: 0, scope: !185)
!188 = !DILocation(line: 32, column: 28, scope: !185)
!189 = !DILocation(line: 32, column: 21, scope: !185)
!190 = distinct !DISubprogram(name: "with_a_default_argument", linkageName: "_Z23with_a_default_argumentv", scope: !3, file: !3, line: 38, type: !191, scopeLine: 38, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !37)
!191 = !DISubroutineType(types: !192)
!192 = !{!9}
!193 = !DILocation(line: 39, column: 5, scope: !190)
!194 = !DILocalVariable(name: "plain", scope: !190, file: !3, line: 39, type: !45)
!195 = !DILocation(line: 39, column: 11, scope: !190)
!196 = !DILocation(line: 40, column: 5, scope: !190)
!197 = !DILocalVariable(name: "box", scope: !190, file: !3, line: 40, type: !198)
!198 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Box<int>", file: !6, line: 41, size: 128, flags: DIFlagTypePassByValue, elements: !199, templateParams: !210, identifier: "_ZTS3BoxIiE")
!199 = !{!200, !204}
!200 = !DIDerivedType(tag: DW_TAG_member, name: "rows", scope: !198, file: !6, line: 43, baseType: !201, size: 128)
!201 = !DICompositeType(tag: DW_TAG_array_type, baseType: !9, size: 128, elements: !202)
!202 = !{!203}
!203 = !DISubrange(count: 4)
!204 = !DISubprogram(name: "put", linkageName: "_ZN3BoxIiE3putERKii", scope: !198, file: !6, line: 42, type: !205, scopeLine: 42, flags: DIFlagPrototyped, spFlags: 0)
!205 = !DISubroutineType(types: !206)
!206 = !{null, !207, !208, !9}
!207 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !198, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!208 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !209, size: 64)
!209 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !9)
!210 = !{!211}
!211 = !DITemplateTypeParameter(name: "T", type: !9)
!212 = !DILocation(line: 40, column: 14, scope: !190)
!213 = !DILocation(line: 41, column: 13, scope: !190)
!214 = !DILocation(line: 41, column: 19, scope: !190)
!215 = !DILocation(line: 41, column: 9, scope: !190)
!216 = !DILocation(line: 41, column: 5, scope: !190)
!217 = !DILocation(line: 42, column: 18, scope: !190)
!218 = !DILocation(line: 42, column: 31, scope: !190)
!219 = !DILocation(line: 42, column: 23, scope: !190)
!220 = !DILocation(line: 42, column: 44, scope: !190)
!221 = !DILocation(line: 42, column: 40, scope: !190)
!222 = !DILocation(line: 42, column: 38, scope: !190)
!223 = !DILocation(line: 43, column: 1, scope: !190)
!224 = !DILocation(line: 42, column: 5, scope: !190)
!225 = distinct !DISubprogram(name: "Plain", linkageName: "_ZN5PlainC2Ev", scope: !45, file: !6, line: 23, type: !226, scopeLine: 23, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !228, retainedNodes: !37)
!226 = !DISubroutineType(types: !227)
!227 = !{null, !52}
!228 = !DISubprogram(name: "Plain", scope: !45, type: !226, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: 0)
!229 = !DILocalVariable(name: "this", arg: 1, scope: !225, type: !230, flags: DIFlagArtificial | DIFlagObjectPointer)
!230 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !45, size: 64)
!231 = !DILocation(line: 0, scope: !225)
!232 = !DILocation(line: 24, column: 9, scope: !225)
!233 = !DILocation(line: 24, column: 17, scope: !225)
!234 = !DILocation(line: 26, column: 9, scope: !225)
!235 = !DILocation(line: 26, column: 16, scope: !225)
!236 = !DILocation(line: 23, column: 8, scope: !225)
!237 = distinct !DISubprogram(name: "put", linkageName: "_ZN3BoxIiE3putERKii", scope: !198, file: !238, line: 3, type: !205, scopeLine: 3, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !204, retainedNodes: !37)
!238 = !DIFile(filename: "./box.tcc", directory: "/target", checksumkind: CSK_MD5, checksum: "ac2a64abd8b6a92ce8d30de827ecc06e")
!239 = !DILocalVariable(name: "this", arg: 1, scope: !237, type: !240, flags: DIFlagArtificial | DIFlagObjectPointer)
!240 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !198, size: 64)
!241 = !DILocation(line: 0, scope: !237)
!242 = !DILocalVariable(name: "value", arg: 2, scope: !237, file: !6, line: 42, type: !208)
!243 = !DILocation(line: 42, column: 23, scope: !237)
!244 = !DILocalVariable(name: "where", arg: 3, scope: !237, file: !6, line: 42, type: !9)
!245 = !DILocation(line: 42, column: 34, scope: !237)
!246 = !DILocation(line: 4, column: 19, scope: !237)
!247 = !DILocation(line: 4, column: 5, scope: !237)
!248 = !DILocation(line: 4, column: 10, scope: !237)
!249 = !DILocation(line: 4, column: 17, scope: !237)
!250 = !DILocation(line: 5, column: 1, scope: !237)
!251 = distinct !DISubprogram(name: "sum", linkageName: "_ZN5Plain3sumEv", scope: !45, file: !6, line: 25, type: !50, scopeLine: 25, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !49, retainedNodes: !37)
!252 = !DILocalVariable(name: "this", arg: 1, scope: !251, type: !230, flags: DIFlagArtificial | DIFlagObjectPointer)
!253 = !DILocation(line: 0, scope: !251)
!254 = !DILocation(line: 25, column: 24, scope: !251)
!255 = !DILocation(line: 25, column: 32, scope: !251)
!256 = !DILocation(line: 25, column: 30, scope: !251)
!257 = !DILocation(line: 25, column: 17, scope: !251)
!258 = distinct !DISubprogram(name: "id", linkageName: "_ZN6Server2idEi", scope: !5, file: !6, line: 13, type: !22, scopeLine: 13, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !21, retainedNodes: !37)
!259 = !DILocalVariable(name: "this", arg: 1, scope: !258, type: !64, flags: DIFlagArtificial | DIFlagObjectPointer)
!260 = !DILocation(line: 0, scope: !258)
!261 = !DILocalVariable(name: "extra", arg: 2, scope: !258, file: !6, line: 13, type: !9)
!262 = !DILocation(line: 13, column: 16, scope: !258)
!263 = !DILocation(line: 14, column: 16, scope: !258)
!264 = !DILocation(line: 14, column: 23, scope: !258)
!265 = !DILocation(line: 14, column: 21, scope: !258)
!266 = !DILocation(line: 14, column: 9, scope: !258)
!267 = distinct !DISubprogram(name: "port", linkageName: "_ZNK6Server4portEv", scope: !5, file: !6, line: 9, type: !17, scopeLine: 9, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, declaration: !16, retainedNodes: !37)
!268 = !DILocalVariable(name: "this", arg: 1, scope: !267, type: !269, flags: DIFlagArtificial | DIFlagObjectPointer)
!269 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !20, size: 64)
!270 = !DILocation(line: 0, scope: !267)
!271 = !DILocation(line: 10, column: 16, scope: !267)
!272 = !DILocation(line: 10, column: 9, scope: !267)
!273 = distinct !DISubprogram(linkageName: "_GLOBAL__sub_I_lines.cpp", scope: !3, file: !3, type: !274, flags: DIFlagArtificial, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !2)
!274 = !DISubroutineType(types: !37)
!275 = !DILocation(line: 0, scope: !273)
