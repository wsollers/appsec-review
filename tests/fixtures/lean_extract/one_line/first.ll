; ModuleID = 'first.cpp'
source_filename = "first.cpp"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

%struct.Handle = type { i32 }
%class.anon = type { ptr }
%class.anon.0 = type { i8 }
%class.anon.1 = type { ptr }

$_Z9next_stepi = comdat any

$__clang_call_terminate = comdat any

$_Z5twiceIlET_S0_ = comdat any

$_Z5twiceIiET_S0_ = comdat any

@from_a_list = dso_local global i32 0, align 4, !dbg !0
@handle = dso_local global %struct.Handle zeroinitializer, align 4, !dbg !7
@__dso_handle = external hidden global i8
@llvm.global_ctors = appending global [1 x { i32, ptr, ptr }] [{ i32, ptr, ptr } { i32 65535, ptr @_GLOBAL__sub_I_first.cpp, ptr null }]

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local noundef i32 @_Z12first_of_twoi(i32 noundef %n) #0 !dbg !24 {
entry:
  %n.addr = alloca i32, align 4
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !28, metadata !DIExpression()), !dbg !29
  %0 = load i32, ptr %n.addr, align 4, !dbg !30
  %add = add nsw i32 %0, 1, !dbg !31
  ret i32 %add, !dbg !32
}

; Function Attrs: nocallback nofree nosync nounwind speculatable willreturn memory(none)
declare void @llvm.dbg.declare(metadata, metadata, metadata) #1

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local noundef i32 @_Z13second_of_twoi(i32 noundef %n) #0 !dbg !33 {
entry:
  %n.addr = alloca i32, align 4
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !34, metadata !DIExpression()), !dbg !35
  %0 = load i32, ptr %n.addr, align 4, !dbg !36
  %sub = sub nsw i32 %0, 1, !dbg !37
  ret i32 %sub, !dbg !38
}

; Function Attrs: mustprogress noinline uwtable
define dso_local noundef i32 @_Z13with_a_lambdai(i32 noundef %n) #2 !dbg !39 {
entry:
  %n.addr = alloca i32, align 4
  %add = alloca %class.anon, align 8
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !40, metadata !DIExpression()), !dbg !41
  call void @llvm.lifetime.start.p0(i64 8, ptr %add) #6, !dbg !42
  call void @llvm.dbg.declare(metadata ptr %add, metadata !43, metadata !DIExpression()), !dbg !48
  %0 = getelementptr inbounds %class.anon, ptr %add, i32 0, i32 0, !dbg !49
  store ptr %n.addr, ptr %0, align 8, !dbg !49
  %1 = load i32, ptr %n.addr, align 4, !dbg !50
  %call = call noundef i32 @"_ZZ13with_a_lambdaiENK3$_0clEi"(ptr noundef nonnull align 8 dereferenceable(8) %add, i32 noundef %1), !dbg !51
  call void @llvm.lifetime.end.p0(i64 8, ptr %add) #6, !dbg !52
  ret i32 %call, !dbg !53
}

; Function Attrs: nocallback nofree nosync nounwind willreturn memory(argmem: readwrite)
declare void @llvm.lifetime.start.p0(i64 immarg, ptr nocapture) #3

; Function Attrs: mustprogress noinline nounwind uwtable
define internal noundef i32 @"_ZZ13with_a_lambdaiENK3$_0clEi"(ptr noundef nonnull align 8 dereferenceable(8) %this, i32 noundef %x) #0 align 2 !dbg !54 {
entry:
  %this.addr = alloca ptr, align 8
  %x.addr = alloca i32, align 4
  store ptr %this, ptr %this.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %this.addr, metadata !60, metadata !DIExpression()), !dbg !62
  store i32 %x, ptr %x.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %x.addr, metadata !63, metadata !DIExpression()), !dbg !64
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load i32, ptr %x.addr, align 4, !dbg !65
  %1 = getelementptr inbounds %class.anon, ptr %this1, i32 0, i32 0, !dbg !66
  %2 = load ptr, ptr %1, align 8, !dbg !66
  %3 = load i32, ptr %2, align 4, !dbg !67
  %add = add nsw i32 %3, %0, !dbg !67
  store i32 %add, ptr %2, align 4, !dbg !67
  ret i32 %add, !dbg !68
}

; Function Attrs: nocallback nofree nosync nounwind willreturn memory(argmem: readwrite)
declare void @llvm.lifetime.end.p0(i64 immarg, ptr nocapture) #3

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local noundef i32 @_Z9ends_herePii(ptr noundef %rows, i32 noundef %n) #0 !dbg !69 {
entry:
  %rows.addr = alloca ptr, align 8
  %n.addr = alloca i32, align 4
  store ptr %rows, ptr %rows.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %rows.addr, metadata !73, metadata !DIExpression()), !dbg !74
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !75, metadata !DIExpression()), !dbg !76
  %0 = load ptr, ptr %rows.addr, align 8, !dbg !77
  %1 = load i32, ptr %n.addr, align 4, !dbg !78
  %idxprom = sext i32 %1 to i64, !dbg !77
  %arrayidx = getelementptr inbounds i32, ptr %0, i64 %idxprom, !dbg !77
  store i32 0, ptr %arrayidx, align 4, !dbg !79
  %2 = load i32, ptr %n.addr, align 4, !dbg !80
  ret i32 %2, !dbg !81
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local noundef i32 @_Z11begins_herei(i32 noundef %n) #0 !dbg !82 {
entry:
  %n.addr = alloca i32, align 4
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !83, metadata !DIExpression()), !dbg !84
  %0 = load i32, ptr %n.addr, align 4, !dbg !85
  %mul = mul nsw i32 %0, 2, !dbg !86
  ret i32 %mul, !dbg !87
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local noundef i32 @_Z13never_returnsi(i32 noundef %n) #0 !dbg !88 {
entry:
  %n.addr = alloca i32, align 4
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !89, metadata !DIExpression()), !dbg !90
  br label %while.body, !dbg !91

while.body:                                       ; preds = %entry, %while.body
  %0 = load i32, ptr %n.addr, align 4, !dbg !92
  %inc = add nsw i32 %0, 1, !dbg !92
  store i32 %inc, ptr %n.addr, align 4, !dbg !92
  br label %while.body, !dbg !91, !llvm.loop !93
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local noundef i32 @_Z11comes_afteri(i32 noundef %n) #0 !dbg !96 {
entry:
  %n.addr = alloca i32, align 4
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !97, metadata !DIExpression()), !dbg !98
  %0 = load i32, ptr %n.addr, align 4, !dbg !99
  %mul = mul nsw i32 %0, 3, !dbg !100
  ret i32 %mul, !dbg !101
}

; Function Attrs: noinline uwtable
define internal void @__cxx_global_var_init() #4 section ".text.startup" !dbg !102 {
entry:
  %agg.tmp = alloca %class.anon.0, align 1
  %call = call noundef i32 @"_Z6scaledI3$_1EiT_i"(i32 noundef 1000000), !dbg !105
  store i32 %call, ptr @from_a_list, align 4, !dbg !106
  ret void, !dbg !107
}

; Function Attrs: mustprogress noinline uwtable
define internal noundef i32 @"_Z6scaledI3$_1EiT_i"(i32 noundef %limit) #2 !dbg !108 {
entry:
  %f = alloca %class.anon.0, align 1
  %limit.addr = alloca i32, align 4
  call void @llvm.dbg.declare(metadata ptr %f, metadata !114, metadata !DIExpression()), !dbg !115
  store i32 %limit, ptr %limit.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %limit.addr, metadata !116, metadata !DIExpression()), !dbg !117
  %0 = load i32, ptr %limit.addr, align 4, !dbg !118
  %call = call noundef i32 @"_ZNK3$_1clEi"(ptr noundef nonnull align 1 dereferenceable(1) %f, i32 noundef %0), !dbg !119
  ret i32 %call, !dbg !120
}

; Function Attrs: noinline uwtable
define internal void @__cxx_global_var_init.1() #4 section ".text.startup" !dbg !121 {
entry:
  %0 = call i32 @__cxa_atexit(ptr @_ZN6HandleD1Ev, ptr @handle, ptr @__dso_handle) #6, !dbg !122
  ret void, !dbg !122
}

; Function Attrs: nounwind
declare void @_ZN6HandleD1Ev(ptr noundef nonnull align 4 dereferenceable(4)) unnamed_addr #5

; Function Attrs: nounwind
declare i32 @__cxa_atexit(ptr, ptr, ptr) #6

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local noundef i32 @_Z15uses_everythingi(i32 noundef %n) #0 personality ptr @__gxx_personality_v0 !dbg !123 {
entry:
  %n.addr = alloca i32, align 4
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !124, metadata !DIExpression()), !dbg !125
  %0 = load i32, ptr %n.addr, align 4, !dbg !126
  %call = invoke noundef i32 @_Z9next_stepi(i32 noundef %0)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !127

invoke.cont:                                      ; preds = %entry
  %call2 = invoke noundef i64 @_Z5twiceIlET_S0_(i64 noundef 2)
          to label %invoke.cont1 unwind label %terminate.lpad, !dbg !128

invoke.cont1:                                     ; preds = %invoke.cont
  %conv = trunc i64 %call2 to i32, !dbg !128
  %add = add nsw i32 %call, %conv, !dbg !129
  %1 = load i32, ptr %n.addr, align 4, !dbg !130
  %call4 = invoke noundef i32 @_Z5twiceIiET_S0_(i32 noundef %1)
          to label %invoke.cont3 unwind label %terminate.lpad, !dbg !131

invoke.cont3:                                     ; preds = %invoke.cont1
  %add5 = add nsw i32 %add, %call4, !dbg !132
  %2 = load i32, ptr %n.addr, align 4, !dbg !133
  %call7 = invoke noundef zeroext i1 @_ZN12_GLOBAL__N_111in_progressEi(i32 noundef %2)
          to label %invoke.cont6 unwind label %terminate.lpad, !dbg !134

invoke.cont6:                                     ; preds = %invoke.cont3
  %conv8 = zext i1 %call7 to i32, !dbg !134
  %add9 = add nsw i32 %add5, %conv8, !dbg !135
  %3 = load i32, ptr @handle, align 4, !dbg !136
  %add10 = add nsw i32 %add9, %3, !dbg !137
  ret i32 %add10, !dbg !138

terminate.lpad:                                   ; preds = %invoke.cont3, %invoke.cont1, %invoke.cont, %entry
  %4 = landingpad { ptr, i32 }
          catch ptr null, !dbg !127
  %5 = extractvalue { ptr, i32 } %4, 0, !dbg !127
  call void @__clang_call_terminate(ptr %5) #8, !dbg !127
  unreachable, !dbg !127
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i32 @_Z9next_stepi(i32 noundef %n) #0 comdat !dbg !139 {
entry:
  %n.addr = alloca i32, align 4
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !141, metadata !DIExpression()), !dbg !142
  %0 = load i32, ptr %n.addr, align 4, !dbg !143
  %add = add nsw i32 %0, 1, !dbg !144
  ret i32 %add, !dbg !145
}

declare i32 @__gxx_personality_v0(...)

; Function Attrs: noinline noreturn nounwind uwtable
define linkonce_odr hidden void @__clang_call_terminate(ptr noundef %0) #7 comdat {
  %2 = call ptr @__cxa_begin_catch(ptr %0) #6
  call void @_ZSt9terminatev() #8
  unreachable
}

declare ptr @__cxa_begin_catch(ptr)

declare void @_ZSt9terminatev()

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i64 @_Z5twiceIlET_S0_(i64 noundef %n) #0 comdat !dbg !146 {
entry:
  %n.addr = alloca i64, align 8
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !152, metadata !DIExpression()), !dbg !153
  %0 = load i64, ptr %n.addr, align 8, !dbg !154
  %1 = load i64, ptr %n.addr, align 8, !dbg !155
  %add = add nsw i64 %0, %1, !dbg !156
  ret i64 %add, !dbg !157
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i32 @_Z5twiceIiET_S0_(i32 noundef %n) #0 comdat !dbg !158 {
entry:
  %n.addr = alloca i32, align 4
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !161, metadata !DIExpression()), !dbg !162
  %0 = load i32, ptr %n.addr, align 4, !dbg !163
  %1 = load i32, ptr %n.addr, align 4, !dbg !164
  %add = add nsw i32 %0, %1, !dbg !165
  ret i32 %add, !dbg !166
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal noundef zeroext i1 @_ZN12_GLOBAL__N_111in_progressEi(i32 noundef %error) #0 !dbg !167 {
entry:
  %error.addr = alloca i32, align 4
  store i32 %error, ptr %error.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %error.addr, metadata !172, metadata !DIExpression()), !dbg !173
  %0 = load i32, ptr %error.addr, align 4, !dbg !174
  %cmp = icmp eq i32 %0, 115, !dbg !175
  ret i1 %cmp, !dbg !176
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local noundef i32 @_Z16in_both_branchesi(i32 noundef %n) #0 !dbg !177 {
entry:
  %retval = alloca i32, align 4
  %n.addr = alloca i32, align 4
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !178, metadata !DIExpression()), !dbg !179
  %0 = load i32, ptr %n.addr, align 4, !dbg !180
  %tobool = icmp ne i32 %0, 0, !dbg !180
  br i1 %tobool, label %if.then, label %if.else, !dbg !182

if.then:                                          ; preds = %entry
  store i32 1, ptr %retval, align 4, !dbg !183
  br label %return, !dbg !183

if.else:                                          ; preds = %entry
  store i32 2, ptr %retval, align 4, !dbg !185
  br label %return, !dbg !185

return:                                           ; preds = %if.else, %if.then
  %1 = load i32, ptr %retval, align 4, !dbg !187
  ret i32 %1, !dbg !187
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local noundef i32 @_Z14after_branchesi(i32 noundef %n) #0 !dbg !188 {
entry:
  %n.addr = alloca i32, align 4
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !189, metadata !DIExpression()), !dbg !190
  %0 = load i32, ptr %n.addr, align 4, !dbg !191
  %add = add nsw i32 %0, 4, !dbg !192
  ret i32 %add, !dbg !193
}

; Function Attrs: mustprogress noinline uwtable
define dso_local noundef i32 @_Z15passes_a_lambdai(i32 noundef %n) #2 !dbg !194 {
entry:
  %n.addr = alloca i32, align 4
  %agg.tmp = alloca %class.anon.1, align 8
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !195, metadata !DIExpression()), !dbg !196
  %0 = getelementptr inbounds %class.anon.1, ptr %agg.tmp, i32 0, i32 0, !dbg !197
  store ptr %n.addr, ptr %0, align 8, !dbg !197
  %1 = load i32, ptr %n.addr, align 4, !dbg !198
  %coerce.dive = getelementptr inbounds %class.anon.1, ptr %agg.tmp, i32 0, i32 0, !dbg !199
  %2 = load ptr, ptr %coerce.dive, align 8, !dbg !199
  %call = call noundef i32 @"_Z6scaledIZ15passes_a_lambdaiE3$_0EiT_i"(ptr %2, i32 noundef %1), !dbg !199
  ret i32 %call, !dbg !200
}

; Function Attrs: mustprogress noinline uwtable
define internal noundef i32 @"_Z6scaledIZ15passes_a_lambdaiE3$_0EiT_i"(ptr %f.coerce, i32 noundef %limit) #2 !dbg !201 {
entry:
  %f = alloca %class.anon.1, align 8
  %limit.addr = alloca i32, align 4
  %coerce.dive = getelementptr inbounds %class.anon.1, ptr %f, i32 0, i32 0
  store ptr %f.coerce, ptr %coerce.dive, align 8
  call void @llvm.dbg.declare(metadata ptr %f, metadata !209, metadata !DIExpression()), !dbg !210
  store i32 %limit, ptr %limit.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %limit.addr, metadata !211, metadata !DIExpression()), !dbg !212
  %0 = load i32, ptr %limit.addr, align 4, !dbg !213
  %call = call noundef i32 @"_ZZ15passes_a_lambdaiENK3$_0clEi"(ptr noundef nonnull align 8 dereferenceable(8) %f, i32 noundef %0), !dbg !214
  ret i32 %call, !dbg !215
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local noundef i32 @_Z14after_a_lambdai(i32 noundef %n) #0 !dbg !216 {
entry:
  %n.addr = alloca i32, align 4
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !217, metadata !DIExpression()), !dbg !218
  %0 = load i32, ptr %n.addr, align 4, !dbg !219
  %add = add nsw i32 %0, 5, !dbg !220
  ret i32 %add, !dbg !221
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal noundef i32 @"_ZNK3$_1clEi"(ptr noundef nonnull align 1 dereferenceable(1) %this, i32 noundef %x) #0 align 2 !dbg !222 {
entry:
  %this.addr = alloca ptr, align 8
  %x.addr = alloca i32, align 4
  store ptr %this, ptr %this.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %this.addr, metadata !228, metadata !DIExpression()), !dbg !230
  store i32 %x, ptr %x.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %x.addr, metadata !231, metadata !DIExpression()), !dbg !232
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load i32, ptr %x.addr, align 4, !dbg !233
  %add = add nsw i32 %0, 1, !dbg !234
  ret i32 %add, !dbg !235
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal noundef i32 @"_ZZ15passes_a_lambdaiENK3$_0clEi"(ptr noundef nonnull align 8 dereferenceable(8) %this, i32 noundef %x) #0 align 2 !dbg !236 {
entry:
  %this.addr = alloca ptr, align 8
  %x.addr = alloca i32, align 4
  store ptr %this, ptr %this.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %this.addr, metadata !242, metadata !DIExpression()), !dbg !244
  store i32 %x, ptr %x.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %x.addr, metadata !245, metadata !DIExpression()), !dbg !246
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load i32, ptr %x.addr, align 4, !dbg !247
  %1 = getelementptr inbounds %class.anon.1, ptr %this1, i32 0, i32 0, !dbg !248
  %2 = load ptr, ptr %1, align 8, !dbg !248
  %3 = load i32, ptr %2, align 4, !dbg !248
  %add = add nsw i32 %0, %3, !dbg !249
  ret i32 %add, !dbg !250
}

; Function Attrs: noinline uwtable
define internal void @_GLOBAL__sub_I_first.cpp() #4 section ".text.startup" !dbg !251 {
entry:
  call void @__cxx_global_var_init(), !dbg !253
  call void @__cxx_global_var_init.1(), !dbg !253
  ret void
}

attributes #0 = { mustprogress noinline nounwind uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { nocallback nofree nosync nounwind speculatable willreturn memory(none) }
attributes #2 = { mustprogress noinline uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #3 = { nocallback nofree nosync nounwind willreturn memory(argmem: readwrite) }
attributes #4 = { noinline uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #5 = { nounwind "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #6 = { nounwind }
attributes #7 = { noinline noreturn nounwind uwtable "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #8 = { noreturn nounwind }

!llvm.dbg.cu = !{!2}
!llvm.module.flags = !{!16, !17, !18, !19, !20, !21, !22}
!llvm.ident = !{!23}

!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())
!1 = distinct !DIGlobalVariable(name: "from_a_list", scope: !2, file: !3, line: 24, type: !5, isLocal: false, isDefinition: true)
!2 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !3, producer: "Ubuntu clang version 18.1.3 (1ubuntu1)", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug, retainedTypes: !4, globals: !6, splitDebugInlining: false, nameTableKind: None)
!3 = !DIFile(filename: "first.cpp", directory: "/target", checksumkind: CSK_MD5, checksum: "ef5401ae01a559dc165b8137742027b6")
!4 = !{!5}
!5 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!6 = !{!0, !7}
!7 = !DIGlobalVariableExpression(var: !8, expr: !DIExpression())
!8 = distinct !DIGlobalVariable(name: "handle", scope: !2, file: !3, line: 32, type: !9, isLocal: false, isDefinition: true)
!9 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Handle", file: !3, line: 28, size: 32, flags: DIFlagTypePassByReference | DIFlagNonTrivial, elements: !10, identifier: "_ZTS6Handle")
!10 = !{!11, !12}
!11 = !DIDerivedType(tag: DW_TAG_member, name: "number", scope: !9, file: !3, line: 29, baseType: !5, size: 32)
!12 = !DISubprogram(name: "~Handle", scope: !9, file: !3, line: 30, type: !13, scopeLine: 30, flags: DIFlagPrototyped, spFlags: 0)
!13 = !DISubroutineType(types: !14)
!14 = !{null, !15}
!15 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !9, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!16 = !{i32 7, !"Dwarf Version", i32 5}
!17 = !{i32 2, !"Debug Info Version", i32 3}
!18 = !{i32 1, !"wchar_size", i32 4}
!19 = !{i32 8, !"PIC Level", i32 2}
!20 = !{i32 7, !"PIE Level", i32 2}
!21 = !{i32 7, !"uwtable", i32 2}
!22 = !{i32 7, !"frame-pointer", i32 2}
!23 = !{!"Ubuntu clang version 18.1.3 (1ubuntu1)"}
!24 = distinct !DISubprogram(name: "first_of_two", linkageName: "_Z12first_of_twoi", scope: !3, file: !3, line: 8, type: !25, scopeLine: 8, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !27)
!25 = !DISubroutineType(types: !26)
!26 = !{!5, !5}
!27 = !{}
!28 = !DILocalVariable(name: "n", arg: 1, scope: !24, file: !3, line: 8, type: !5)
!29 = !DILocation(line: 8, column: 22, scope: !24)
!30 = !DILocation(line: 8, column: 34, scope: !24)
!31 = !DILocation(line: 8, column: 36, scope: !24)
!32 = !DILocation(line: 8, column: 27, scope: !24)
!33 = distinct !DISubprogram(name: "second_of_two", linkageName: "_Z13second_of_twoi", scope: !3, file: !3, line: 8, type: !25, scopeLine: 8, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !27)
!34 = !DILocalVariable(name: "n", arg: 1, scope: !33, file: !3, line: 8, type: !5)
!35 = !DILocation(line: 8, column: 65, scope: !33)
!36 = !DILocation(line: 8, column: 77, scope: !33)
!37 = !DILocation(line: 8, column: 79, scope: !33)
!38 = !DILocation(line: 8, column: 70, scope: !33)
!39 = distinct !DISubprogram(name: "with_a_lambda", linkageName: "_Z13with_a_lambdai", scope: !3, file: !3, line: 10, type: !25, scopeLine: 10, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !27)
!40 = !DILocalVariable(name: "n", arg: 1, scope: !39, file: !3, line: 10, type: !5)
!41 = !DILocation(line: 10, column: 23, scope: !39)
!42 = !DILocation(line: 10, column: 28, scope: !39)
!43 = !DILocalVariable(name: "add", scope: !39, file: !3, line: 10, type: !44)
!44 = distinct !DICompositeType(tag: DW_TAG_class_type, scope: !39, file: !3, line: 10, size: 64, flags: DIFlagTypePassByValue | DIFlagNonTrivial, elements: !45)
!45 = !{!46}
!46 = !DIDerivedType(tag: DW_TAG_member, name: "n", scope: !44, file: !3, line: 10, baseType: !47, size: 64)
!47 = !DIDerivedType(tag: DW_TAG_reference_type, baseType: !5, size: 64)
!48 = !DILocation(line: 10, column: 33, scope: !39)
!49 = !DILocation(line: 10, column: 39, scope: !39)
!50 = !DILocation(line: 10, column: 81, scope: !39)
!51 = !DILocation(line: 10, column: 77, scope: !39)
!52 = !DILocation(line: 10, column: 85, scope: !39)
!53 = !DILocation(line: 10, column: 70, scope: !39)
!54 = distinct !DISubprogram(name: "operator()", linkageName: "_ZZ13with_a_lambdaiENK3$_0clEi", scope: !44, file: !3, line: 10, type: !55, scopeLine: 10, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !2, declaration: !59, retainedNodes: !27)
!55 = !DISubroutineType(types: !56)
!56 = !{!5, !57, !5}
!57 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !58, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!58 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !44)
!59 = !DISubprogram(name: "operator()", scope: !44, file: !3, line: 10, type: !55, scopeLine: 10, flags: DIFlagPublic | DIFlagPrototyped, spFlags: DISPFlagLocalToUnit)
!60 = !DILocalVariable(name: "this", arg: 1, scope: !54, type: !61, flags: DIFlagArtificial | DIFlagObjectPointer)
!61 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !58, size: 64)
!62 = !DILocation(line: 0, scope: !54)
!63 = !DILocalVariable(name: "x", arg: 2, scope: !54, file: !3, line: 10, type: !5)
!64 = !DILocation(line: 10, column: 47, scope: !54)
!65 = !DILocation(line: 10, column: 64, scope: !54)
!66 = !DILocation(line: 10, column: 59, scope: !54)
!67 = !DILocation(line: 10, column: 61, scope: !54)
!68 = !DILocation(line: 10, column: 52, scope: !54)
!69 = distinct !DISubprogram(name: "ends_here", linkageName: "_Z9ends_herePii", scope: !3, file: !3, line: 12, type: !70, scopeLine: 12, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !27)
!70 = !DISubroutineType(types: !71)
!71 = !{!5, !72, !5}
!72 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !5, size: 64)
!73 = !DILocalVariable(name: "rows", arg: 1, scope: !69, file: !3, line: 12, type: !72)
!74 = !DILocation(line: 12, column: 20, scope: !69)
!75 = !DILocalVariable(name: "n", arg: 2, scope: !69, file: !3, line: 12, type: !5)
!76 = !DILocation(line: 12, column: 30, scope: !69)
!77 = !DILocation(line: 13, column: 5, scope: !69)
!78 = !DILocation(line: 13, column: 10, scope: !69)
!79 = !DILocation(line: 13, column: 13, scope: !69)
!80 = !DILocation(line: 14, column: 12, scope: !69)
!81 = !DILocation(line: 14, column: 5, scope: !69)
!82 = distinct !DISubprogram(name: "begins_here", linkageName: "_Z11begins_herei", scope: !3, file: !3, line: 15, type: !25, scopeLine: 15, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !27)
!83 = !DILocalVariable(name: "n", arg: 1, scope: !82, file: !3, line: 15, type: !5)
!84 = !DILocation(line: 15, column: 23, scope: !82)
!85 = !DILocation(line: 15, column: 35, scope: !82)
!86 = !DILocation(line: 15, column: 37, scope: !82)
!87 = !DILocation(line: 15, column: 28, scope: !82)
!88 = distinct !DISubprogram(name: "never_returns", linkageName: "_Z13never_returnsi", scope: !3, file: !3, line: 17, type: !25, scopeLine: 17, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !27)
!89 = !DILocalVariable(name: "n", arg: 1, scope: !88, file: !3, line: 17, type: !5)
!90 = !DILocation(line: 17, column: 23, scope: !88)
!91 = !DILocation(line: 18, column: 5, scope: !88)
!92 = !DILocation(line: 19, column: 9, scope: !88)
!93 = distinct !{!93, !91, !94, !95}
!94 = !DILocation(line: 19, column: 11, scope: !88)
!95 = !{!"llvm.loop.mustprogress"}
!96 = distinct !DISubprogram(name: "comes_after", linkageName: "_Z11comes_afteri", scope: !3, file: !3, line: 20, type: !25, scopeLine: 20, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !27)
!97 = !DILocalVariable(name: "n", arg: 1, scope: !96, file: !3, line: 20, type: !5)
!98 = !DILocation(line: 20, column: 23, scope: !96)
!99 = !DILocation(line: 20, column: 35, scope: !96)
!100 = !DILocation(line: 20, column: 37, scope: !96)
!101 = !DILocation(line: 20, column: 28, scope: !96)
!102 = distinct !DISubprogram(name: "__cxx_global_var_init", scope: !3, file: !3, type: !103, flags: DIFlagArtificial, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !2)
!103 = !DISubroutineType(types: !104)
!104 = !{null}
!105 = !DILocation(line: 24, column: 19, scope: !102)
!106 = !DILocation(line: 0, scope: !102)
!107 = !DILocation(line: 26, column: 5, scope: !102)
!108 = distinct !DISubprogram(name: "scaled<(lambda at first.cpp:25:5)>", linkageName: "_Z6scaledI3$_1EiT_i", scope: !3, file: !3, line: 22, type: !109, scopeLine: 22, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !2, templateParams: !112, retainedNodes: !27)
!109 = !DISubroutineType(types: !110)
!110 = !{!5, !111, !5}
!111 = distinct !DICompositeType(tag: DW_TAG_class_type, file: !3, line: 25, size: 8, flags: DIFlagTypePassByValue | DIFlagNonTrivial, elements: !27)
!112 = !{!113}
!113 = !DITemplateTypeParameter(name: "F", type: !111)
!114 = !DILocalVariable(name: "f", arg: 1, scope: !108, file: !3, line: 22, type: !111)
!115 = !DILocation(line: 22, column: 36, scope: !108)
!116 = !DILocalVariable(name: "limit", arg: 2, scope: !108, file: !3, line: 22, type: !5)
!117 = !DILocation(line: 22, column: 43, scope: !108)
!118 = !DILocation(line: 22, column: 61, scope: !108)
!119 = !DILocation(line: 22, column: 59, scope: !108)
!120 = !DILocation(line: 22, column: 52, scope: !108)
!121 = distinct !DISubprogram(name: "__cxx_global_var_init.1", scope: !3, file: !3, type: !103, flags: DIFlagArtificial, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !2)
!122 = !DILocation(line: 0, scope: !121)
!123 = distinct !DISubprogram(name: "uses_everything", linkageName: "_Z15uses_everythingi", scope: !3, file: !3, line: 34, type: !25, scopeLine: 34, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !27)
!124 = !DILocalVariable(name: "n", arg: 1, scope: !123, file: !3, line: 34, type: !5)
!125 = !DILocation(line: 34, column: 25, scope: !123)
!126 = !DILocation(line: 35, column: 22, scope: !123)
!127 = !DILocation(line: 35, column: 12, scope: !123)
!128 = !DILocation(line: 35, column: 44, scope: !123)
!129 = !DILocation(line: 35, column: 25, scope: !123)
!130 = !DILocation(line: 35, column: 63, scope: !123)
!131 = !DILocation(line: 35, column: 57, scope: !123)
!132 = !DILocation(line: 35, column: 55, scope: !123)
!133 = !DILocation(line: 35, column: 80, scope: !123)
!134 = !DILocation(line: 35, column: 68, scope: !123)
!135 = !DILocation(line: 35, column: 66, scope: !123)
!136 = !DILocation(line: 35, column: 92, scope: !123)
!137 = !DILocation(line: 35, column: 83, scope: !123)
!138 = !DILocation(line: 35, column: 5, scope: !123)
!139 = distinct !DISubprogram(name: "next_step", linkageName: "_Z9next_stepi", scope: !140, file: !140, line: 3, type: !25, scopeLine: 3, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !27)
!140 = !DIFile(filename: "./shared.hpp", directory: "/target", checksumkind: CSK_MD5, checksum: "7a4dffb42c4e86ed30aecf3fb3c7884c")
!141 = !DILocalVariable(name: "n", arg: 1, scope: !139, file: !140, line: 3, type: !5)
!142 = !DILocation(line: 3, column: 26, scope: !139)
!143 = !DILocation(line: 3, column: 38, scope: !139)
!144 = !DILocation(line: 3, column: 40, scope: !139)
!145 = !DILocation(line: 3, column: 31, scope: !139)
!146 = distinct !DISubprogram(name: "twice<long>", linkageName: "_Z5twiceIlET_S0_", scope: !140, file: !140, line: 5, type: !147, scopeLine: 5, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, templateParams: !150, retainedNodes: !27)
!147 = !DISubroutineType(types: !148)
!148 = !{!149, !149}
!149 = !DIBasicType(name: "long", size: 64, encoding: DW_ATE_signed)
!150 = !{!151}
!151 = !DITemplateTypeParameter(name: "T", type: !149)
!152 = !DILocalVariable(name: "n", arg: 1, scope: !146, file: !140, line: 5, type: !149)
!153 = !DILocation(line: 5, column: 33, scope: !146)
!154 = !DILocation(line: 5, column: 45, scope: !146)
!155 = !DILocation(line: 5, column: 49, scope: !146)
!156 = !DILocation(line: 5, column: 47, scope: !146)
!157 = !DILocation(line: 5, column: 38, scope: !146)
!158 = distinct !DISubprogram(name: "twice<int>", linkageName: "_Z5twiceIiET_S0_", scope: !140, file: !140, line: 5, type: !25, scopeLine: 5, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, templateParams: !159, retainedNodes: !27)
!159 = !{!160}
!160 = !DITemplateTypeParameter(name: "T", type: !5)
!161 = !DILocalVariable(name: "n", arg: 1, scope: !158, file: !140, line: 5, type: !5)
!162 = !DILocation(line: 5, column: 33, scope: !158)
!163 = !DILocation(line: 5, column: 45, scope: !158)
!164 = !DILocation(line: 5, column: 49, scope: !158)
!165 = !DILocation(line: 5, column: 47, scope: !158)
!166 = !DILocation(line: 5, column: 38, scope: !158)
!167 = distinct !DISubprogram(name: "in_progress", linkageName: "_ZN12_GLOBAL__N_111in_progressEi", scope: !168, file: !3, line: 5, type: !169, scopeLine: 5, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !2, retainedNodes: !27)
!168 = !DINamespace(scope: null)
!169 = !DISubroutineType(types: !170)
!170 = !{!171, !5}
!171 = !DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)
!172 = !DILocalVariable(name: "error", arg: 1, scope: !167, file: !3, line: 5, type: !5)
!173 = !DILocation(line: 5, column: 22, scope: !167)
!174 = !DILocation(line: 5, column: 38, scope: !167)
!175 = !DILocation(line: 5, column: 44, scope: !167)
!176 = !DILocation(line: 5, column: 31, scope: !167)
!177 = distinct !DISubprogram(name: "in_both_branches", linkageName: "_Z16in_both_branchesi", scope: !3, file: !3, line: 38, type: !25, scopeLine: 38, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !27)
!178 = !DILocalVariable(name: "n", arg: 1, scope: !177, file: !3, line: 38, type: !5)
!179 = !DILocation(line: 38, column: 26, scope: !177)
!180 = !DILocation(line: 39, column: 9, scope: !181)
!181 = distinct !DILexicalBlock(scope: !177, file: !3, line: 39, column: 9)
!182 = !DILocation(line: 39, column: 9, scope: !177)
!183 = !DILocation(line: 40, column: 9, scope: !184)
!184 = distinct !DILexicalBlock(scope: !181, file: !3, line: 39, column: 12)
!185 = !DILocation(line: 42, column: 9, scope: !186)
!186 = distinct !DILexicalBlock(scope: !181, file: !3, line: 41, column: 12)
!187 = !DILocation(line: 44, column: 1, scope: !177)
!188 = distinct !DISubprogram(name: "after_branches", linkageName: "_Z14after_branchesi", scope: !3, file: !3, line: 44, type: !25, scopeLine: 44, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !27)
!189 = !DILocalVariable(name: "n", arg: 1, scope: !188, file: !3, line: 44, type: !5)
!190 = !DILocation(line: 44, column: 26, scope: !188)
!191 = !DILocation(line: 44, column: 38, scope: !188)
!192 = !DILocation(line: 44, column: 40, scope: !188)
!193 = !DILocation(line: 44, column: 31, scope: !188)
!194 = distinct !DISubprogram(name: "passes_a_lambda", linkageName: "_Z15passes_a_lambdai", scope: !3, file: !3, line: 46, type: !25, scopeLine: 46, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !27)
!195 = !DILocalVariable(name: "n", arg: 1, scope: !194, file: !3, line: 46, type: !5)
!196 = !DILocation(line: 46, column: 25, scope: !194)
!197 = !DILocation(line: 47, column: 19, scope: !194)
!198 = !DILocation(line: 49, column: 8, scope: !194)
!199 = !DILocation(line: 47, column: 12, scope: !194)
!200 = !DILocation(line: 47, column: 5, scope: !194)
!201 = distinct !DISubprogram(name: "scaled<(lambda at first.cpp:47:19)>", linkageName: "_Z6scaledIZ15passes_a_lambdaiE3$_0EiT_i", scope: !3, file: !3, line: 22, type: !202, scopeLine: 22, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !2, templateParams: !207, retainedNodes: !27)
!202 = !DISubroutineType(types: !203)
!203 = !{!5, !204, !5}
!204 = distinct !DICompositeType(tag: DW_TAG_class_type, scope: !194, file: !3, line: 47, size: 64, flags: DIFlagTypePassByValue | DIFlagNonTrivial, elements: !205)
!205 = !{!206}
!206 = !DIDerivedType(tag: DW_TAG_member, name: "n", scope: !204, file: !3, line: 48, baseType: !47, size: 64)
!207 = !{!208}
!208 = !DITemplateTypeParameter(name: "F", type: !204)
!209 = !DILocalVariable(name: "f", arg: 1, scope: !201, file: !3, line: 22, type: !204)
!210 = !DILocation(line: 22, column: 36, scope: !201)
!211 = !DILocalVariable(name: "limit", arg: 2, scope: !201, file: !3, line: 22, type: !5)
!212 = !DILocation(line: 22, column: 43, scope: !201)
!213 = !DILocation(line: 22, column: 61, scope: !201)
!214 = !DILocation(line: 22, column: 59, scope: !201)
!215 = !DILocation(line: 22, column: 52, scope: !201)
!216 = distinct !DISubprogram(name: "after_a_lambda", linkageName: "_Z14after_a_lambdai", scope: !3, file: !3, line: 50, type: !25, scopeLine: 50, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !2, retainedNodes: !27)
!217 = !DILocalVariable(name: "n", arg: 1, scope: !216, file: !3, line: 50, type: !5)
!218 = !DILocation(line: 50, column: 26, scope: !216)
!219 = !DILocation(line: 50, column: 38, scope: !216)
!220 = !DILocation(line: 50, column: 40, scope: !216)
!221 = !DILocation(line: 50, column: 31, scope: !216)
!222 = distinct !DISubprogram(name: "operator()", linkageName: "_ZNK3$_1clEi", scope: !111, file: !3, line: 25, type: !223, scopeLine: 25, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !2, declaration: !227, retainedNodes: !27)
!223 = !DISubroutineType(types: !224)
!224 = !{!5, !225, !5}
!225 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !226, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!226 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !111)
!227 = !DISubprogram(name: "operator()", linkageName: "_ZNK3$_1clEi", scope: !111, file: !3, line: 25, type: !223, scopeLine: 25, flags: DIFlagPublic | DIFlagPrototyped, spFlags: DISPFlagLocalToUnit)
!228 = !DILocalVariable(name: "this", arg: 1, scope: !222, type: !229, flags: DIFlagArtificial | DIFlagObjectPointer)
!229 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !226, size: 64)
!230 = !DILocation(line: 0, scope: !222)
!231 = !DILocalVariable(name: "x", arg: 2, scope: !222, file: !3, line: 25, type: !5)
!232 = !DILocation(line: 25, column: 12, scope: !222)
!233 = !DILocation(line: 25, column: 24, scope: !222)
!234 = !DILocation(line: 25, column: 26, scope: !222)
!235 = !DILocation(line: 25, column: 17, scope: !222)
!236 = distinct !DISubprogram(name: "operator()", linkageName: "_ZZ15passes_a_lambdaiENK3$_0clEi", scope: !204, file: !3, line: 47, type: !237, scopeLine: 47, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !2, declaration: !241, retainedNodes: !27)
!237 = !DISubroutineType(types: !238)
!238 = !{!5, !239, !5}
!239 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !240, size: 64, flags: DIFlagArtificial | DIFlagObjectPointer)
!240 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !204)
!241 = !DISubprogram(name: "operator()", scope: !204, file: !3, line: 47, type: !237, scopeLine: 47, flags: DIFlagPublic | DIFlagPrototyped, spFlags: DISPFlagLocalToUnit)
!242 = !DILocalVariable(name: "this", arg: 1, scope: !236, type: !243, flags: DIFlagArtificial | DIFlagObjectPointer)
!243 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !240, size: 64)
!244 = !DILocation(line: 0, scope: !236)
!245 = !DILocalVariable(name: "x", arg: 2, scope: !236, file: !3, line: 47, type: !5)
!246 = !DILocation(line: 47, column: 27, scope: !236)
!247 = !DILocation(line: 48, column: 16, scope: !236)
!248 = !DILocation(line: 48, column: 20, scope: !236)
!249 = !DILocation(line: 48, column: 18, scope: !236)
!250 = !DILocation(line: 48, column: 9, scope: !236)
!251 = distinct !DISubprogram(linkageName: "_GLOBAL__sub_I_first.cpp", scope: !3, file: !3, type: !252, flags: DIFlagArtificial, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !2)
!252 = !DISubroutineType(types: !27)
!253 = !DILocation(line: 0, scope: !251)
