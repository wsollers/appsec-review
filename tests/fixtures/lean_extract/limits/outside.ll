; ModuleID = 'outside.cpp'
source_filename = "outside.cpp"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

%struct.Packet = type { i32, [12 x i8], [8 x i8], ptr, ptr }

$_ZN5SizedILm12EE4sizeEv = comdat any

$_ZN5SizedILm3EE4sizeEv = comdat any

$_ZN5SizedILm13EE4sizeEv = comdat any

$_ZN5SizedILm4EE4sizeEv = comdat any

@.str = private unnamed_addr constant [5 x i8] c"done\00", align 1, !dbg !0
@.str.1 = private unnamed_addr constant [4 x i8] c"bad\00", align 1, !dbg !8

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local noundef i64 @_Z10one_or_twob(i1 noundef zeroext %one) #0 !dbg !23 {
entry:
  %retval = alloca i64, align 8
  %one.addr = alloca i8, align 1
  %frombool = zext i1 %one to i8
  store i8 %frombool, ptr %one.addr, align 1
  call void @llvm.dbg.declare(metadata ptr %one.addr, metadata !29, metadata !DIExpression()), !dbg !30
  %0 = load i8, ptr %one.addr, align 1, !dbg !31
  %tobool = trunc i8 %0 to i1, !dbg !31
  br i1 %tobool, label %if.then, label %if.end, !dbg !33

if.then:                                          ; preds = %entry
  store i64 12, ptr %retval, align 8, !dbg !34
  br label %return, !dbg !34

if.end:                                           ; preds = %entry
  store i64 13, ptr %retval, align 8, !dbg !35
  br label %return, !dbg !35

return:                                           ; preds = %if.end, %if.then
  %1 = load i64, ptr %retval, align 8, !dbg !36
  ret i64 %1, !dbg !36
}

; Function Attrs: nocallback nofree nosync nounwind speculatable willreturn memory(none)
declare void @llvm.dbg.declare(metadata, metadata, metadata) #1

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local noundef i64 @_Z5givenm(i64 noundef %n) #0 !dbg !37 {
entry:
  %n.addr = alloca i64, align 8
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !40, metadata !DIExpression()), !dbg !41
  %0 = load i64, ptr %n.addr, align 8, !dbg !42
  ret i64 %0, !dbg !43
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z18right_whole_memberP6Packet(ptr noundef %p) #2 !dbg !44 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !63, metadata !DIExpression()), !dbg !64
  %0 = load ptr, ptr %p.addr, align 8, !dbg !65
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !66
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !65
  call void @fill(ptr noundef %arraydecay, i64 noundef 12), !dbg !67
  ret void, !dbg !68
}

declare void @fill(ptr noundef, i64 noundef) #3

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z22right_rest_of_a_memberP6Packet(ptr noundef %p) #2 !dbg !69 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !70, metadata !DIExpression()), !dbg !71
  %0 = load ptr, ptr %p.addr, align 8, !dbg !72
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !73
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !72
  %add.ptr = getelementptr inbounds i8, ptr %arraydecay, i64 4, !dbg !74
  call void @fill(ptr noundef %add.ptr, i64 noundef 8), !dbg !75
  ret void, !dbg !76
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z17right_fixed_rangeP6Packet(ptr noundef %p) #2 !dbg !77 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !78, metadata !DIExpression()), !dbg !79
  %0 = load ptr, ptr %p.addr, align 8, !dbg !80
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !81
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !80
  %add.ptr = getelementptr inbounds i8, ptr %arraydecay, i64 2, !dbg !82
  call void @put(ptr noundef %add.ptr), !dbg !83
  ret void, !dbg !84
}

declare void @put(ptr noundef) #3

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z25right_number_with_a_limitP6Packetj(ptr noundef %p, i32 noundef %n) #2 !dbg !85 {
entry:
  %p.addr = alloca ptr, align 8
  %n.addr = alloca i32, align 4
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !89, metadata !DIExpression()), !dbg !90
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !91, metadata !DIExpression()), !dbg !92
  %0 = load ptr, ptr %p.addr, align 8, !dbg !93
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !94
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !93
  %1 = load i32, ptr %n.addr, align 4, !dbg !95
  %rem = urem i32 %1, 13, !dbg !96
  %conv = zext i32 %rem to i64, !dbg !95
  call void @fill(ptr noundef %arraydecay, i64 noundef %conv), !dbg !97
  ret void, !dbg !98
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z22right_several_elementsP6Packet(ptr noundef %p) #2 !dbg !99 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !100, metadata !DIExpression()), !dbg !101
  %0 = load ptr, ptr %p.addr, align 8, !dbg !102
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !103
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !102
  call void @clear(ptr noundef %arraydecay, i32 noundef 3), !dbg !104
  ret void, !dbg !105
}

declare void @clear(ptr noundef, i32 noundef) #3

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z19right_nothing_namedP6Packet(ptr noundef %p) #2 !dbg !106 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !107, metadata !DIExpression()), !dbg !108
  %0 = load ptr, ptr %p.addr, align 8, !dbg !109
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !110
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !109
  %1 = load ptr, ptr %p.addr, align 8, !dbg !111
  %text = getelementptr inbounds %struct.Packet, ptr %1, i32 0, i32 4, !dbg !112
  store ptr %arraydecay, ptr %text, align 8, !dbg !113
  call void @say(ptr noundef @.str), !dbg !114
  ret void, !dbg !115
}

declare void @say(ptr noundef) #3

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z24right_number_from_a_callP6Packet(ptr noundef %p) #2 !dbg !116 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !117, metadata !DIExpression()), !dbg !118
  %0 = load ptr, ptr %p.addr, align 8, !dbg !119
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !120
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !119
  %call = call noundef i64 @_ZN5SizedILm12EE4sizeEv(), !dbg !121
  call void @fill(ptr noundef %arraydecay, i64 noundef %call), !dbg !122
  ret void, !dbg !123
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZN5SizedILm12EE4sizeEv() #0 comdat align 2 !dbg !124 {
entry:
  ret i64 12, !dbg !132
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z26right_number_cut_to_an_intP6Packet(ptr noundef %p) #2 !dbg !133 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !134, metadata !DIExpression()), !dbg !135
  %0 = load ptr, ptr %p.addr, align 8, !dbg !136
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !137
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !136
  %call = call noundef i64 @_ZN5SizedILm3EE4sizeEv(), !dbg !138
  %conv = trunc i64 %call to i32, !dbg !138
  call void @clear(ptr noundef %arraydecay, i32 noundef %conv), !dbg !139
  ret void, !dbg !140
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZN5SizedILm3EE4sizeEv() #0 comdat align 2 !dbg !141 {
entry:
  ret i64 3, !dbg !147
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z29right_variable_of_the_programP6Packet(ptr noundef %p) #2 !dbg !148 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !149, metadata !DIExpression()), !dbg !150
  %0 = load ptr, ptr %p.addr, align 8, !dbg !151
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !152
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !151
  %1 = load ptr, ptr %p.addr, align 8, !dbg !153
  %text = getelementptr inbounds %struct.Packet, ptr %1, i32 0, i32 4, !dbg !154
  store ptr %arraydecay, ptr %text, align 8, !dbg !155
  call void @note(ptr noundef @.str), !dbg !156
  ret void, !dbg !157
}

declare void @note(ptr noundef) #3

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z18end_of_the_programP6Packet(ptr noundef %p) #0 !dbg !158 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !159, metadata !DIExpression()), !dbg !160
  %0 = load ptr, ptr %p.addr, align 8, !dbg !161
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !162
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !161
  %1 = load ptr, ptr %p.addr, align 8, !dbg !163
  %text = getelementptr inbounds %struct.Packet, ptr %1, i32 0, i32 4, !dbg !164
  store ptr %arraydecay, ptr %text, align 8, !dbg !165
  %2 = load ptr, ptr %p.addr, align 8, !dbg !166
  %kind = getelementptr inbounds %struct.Packet, ptr %2, i32 0, i32 0, !dbg !168
  %3 = load i32, ptr %kind, align 8, !dbg !168
  %tobool = icmp ne i32 %3, 0, !dbg !166
  br i1 %tobool, label %if.then, label %if.end, !dbg !169

if.then:                                          ; preds = %entry
  call void @_Z4stopPKc(ptr noundef @.str.1) #5, !dbg !170
  unreachable, !dbg !170

if.end:                                           ; preds = %entry
  %4 = load ptr, ptr %p.addr, align 8, !dbg !171
  %text1 = getelementptr inbounds %struct.Packet, ptr %4, i32 0, i32 4, !dbg !172
  %5 = load ptr, ptr %text1, align 8, !dbg !172
  store i8 0, ptr %5, align 1, !dbg !173
  ret void, !dbg !174
}

; Function Attrs: noreturn nounwind
declare void @_Z4stopPKc(ptr noundef) #4

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z27right_first_byte_afterwardsP6Packet(ptr noundef %p) #2 !dbg !175 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !176, metadata !DIExpression()), !dbg !177
  %0 = load ptr, ptr %p.addr, align 8, !dbg !178
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !179
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !178
  %1 = load ptr, ptr %p.addr, align 8, !dbg !180
  %text = getelementptr inbounds %struct.Packet, ptr %1, i32 0, i32 4, !dbg !181
  store ptr %arraydecay, ptr %text, align 8, !dbg !182
  call void @say(ptr noundef @.str), !dbg !183
  %2 = load ptr, ptr %p.addr, align 8, !dbg !184
  %text1 = getelementptr inbounds %struct.Packet, ptr %2, i32 0, i32 4, !dbg !185
  %3 = load ptr, ptr %text1, align 8, !dbg !185
  store i8 0, ptr %3, align 1, !dbg !186
  ret void, !dbg !187
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z23wrong_one_byte_too_manyP6Packet(ptr noundef %p) #2 !dbg !188 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !189, metadata !DIExpression()), !dbg !190
  %0 = load ptr, ptr %p.addr, align 8, !dbg !191
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !192
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !191
  call void @fill(ptr noundef %arraydecay, i64 noundef 13), !dbg !193
  ret void, !dbg !194
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z25wrong_start_in_the_memberP6Packet(ptr noundef %p) #2 !dbg !195 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !196, metadata !DIExpression()), !dbg !197
  %0 = load ptr, ptr %p.addr, align 8, !dbg !198
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !199
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !198
  %add.ptr = getelementptr inbounds i8, ptr %arraydecay, i64 1, !dbg !200
  call void @fill(ptr noundef %add.ptr, i64 noundef 12), !dbg !201
  ret void, !dbg !202
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z17wrong_fixed_rangeP6Packet(ptr noundef %p) #2 !dbg !203 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !204, metadata !DIExpression()), !dbg !205
  %0 = load ptr, ptr %p.addr, align 8, !dbg !206
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !207
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !206
  %add.ptr = getelementptr inbounds i8, ptr %arraydecay, i64 3, !dbg !208
  call void @put(ptr noundef %add.ptr), !dbg !209
  ret void, !dbg !210
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z26wrong_length_of_the_callerP6Packetm(ptr noundef %p, i64 noundef %n) #2 !dbg !211 {
entry:
  %p.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !214, metadata !DIExpression()), !dbg !215
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !216, metadata !DIExpression()), !dbg !217
  %0 = load ptr, ptr %p.addr, align 8, !dbg !218
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !219
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !218
  %1 = load i64, ptr %n.addr, align 8, !dbg !220
  call void @fill(ptr noundef %arraydecay, i64 noundef %1), !dbg !221
  ret void, !dbg !222
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z25wrong_number_with_a_limitP6Packetj(ptr noundef %p, i32 noundef %n) #2 !dbg !223 {
entry:
  %p.addr = alloca ptr, align 8
  %n.addr = alloca i32, align 4
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !224, metadata !DIExpression()), !dbg !225
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !226, metadata !DIExpression()), !dbg !227
  %0 = load ptr, ptr %p.addr, align 8, !dbg !228
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !229
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !228
  %1 = load i32, ptr %n.addr, align 4, !dbg !230
  %rem = urem i32 %1, 14, !dbg !231
  %conv = zext i32 %rem to i64, !dbg !230
  call void @fill(ptr noundef %arraydecay, i64 noundef %conv), !dbg !232
  ret void, !dbg !233
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z24wrong_number_from_a_callP6Packet(ptr noundef %p) #2 !dbg !234 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !235, metadata !DIExpression()), !dbg !236
  %0 = load ptr, ptr %p.addr, align 8, !dbg !237
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !238
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !237
  %call = call noundef i64 @_ZN5SizedILm13EE4sizeEv(), !dbg !239
  call void @fill(ptr noundef %arraydecay, i64 noundef %call), !dbg !240
  ret void, !dbg !241
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZN5SizedILm13EE4sizeEv() #0 comdat align 2 !dbg !242 {
entry:
  ret i64 13, !dbg !248
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z26wrong_number_cut_to_an_intP6Packet(ptr noundef %p) #2 !dbg !249 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !250, metadata !DIExpression()), !dbg !251
  %0 = load ptr, ptr %p.addr, align 8, !dbg !252
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !253
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !252
  %call = call noundef i64 @_ZN5SizedILm4EE4sizeEv(), !dbg !254
  %conv = trunc i64 %call to i32, !dbg !254
  call void @clear(ptr noundef %arraydecay, i32 noundef %conv), !dbg !255
  ret void, !dbg !256
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZN5SizedILm4EE4sizeEv() #0 comdat align 2 !dbg !257 {
entry:
  ret i64 4, !dbg !263
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z26wrong_number_beyond_an_intP6Packetm(ptr noundef %p, i64 noundef %n) #2 !dbg !264 {
entry:
  %p.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !265, metadata !DIExpression()), !dbg !266
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !267, metadata !DIExpression()), !dbg !268
  %0 = load ptr, ptr %p.addr, align 8, !dbg !269
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !270
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !269
  %1 = load i64, ptr %n.addr, align 8, !dbg !271
  %and = and i64 %1, 4294967295, !dbg !272
  %conv = trunc i64 %and to i32, !dbg !271
  call void @clear(ptr noundef %arraydecay, i32 noundef %conv), !dbg !273
  ret void, !dbg !274
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z24wrong_one_of_two_numbersP6Packetb(ptr noundef %p, i1 noundef zeroext %one) #2 !dbg !275 {
entry:
  %p.addr = alloca ptr, align 8
  %one.addr = alloca i8, align 1
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !278, metadata !DIExpression()), !dbg !279
  %frombool = zext i1 %one to i8
  store i8 %frombool, ptr %one.addr, align 1
  call void @llvm.dbg.declare(metadata ptr %one.addr, metadata !280, metadata !DIExpression()), !dbg !281
  %0 = load ptr, ptr %p.addr, align 8, !dbg !282
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !283
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !282
  %1 = load i8, ptr %one.addr, align 1, !dbg !284
  %tobool = trunc i8 %1 to i1, !dbg !284
  %call = call noundef i64 @_Z10one_or_twob(i1 noundef zeroext %tobool), !dbg !285
  call void @fill(ptr noundef %arraydecay, i64 noundef %call), !dbg !286
  ret void, !dbg !287
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z30wrong_number_that_is_passed_onP6Packetm(ptr noundef %p, i64 noundef %n) #2 !dbg !288 {
entry:
  %p.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !289, metadata !DIExpression()), !dbg !290
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !291, metadata !DIExpression()), !dbg !292
  %0 = load ptr, ptr %p.addr, align 8, !dbg !293
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !294
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !293
  %1 = load i64, ptr %n.addr, align 8, !dbg !295
  %call = call noundef i64 @_Z5givenm(i64 noundef %1), !dbg !296
  call void @fill(ptr noundef %arraydecay, i64 noundef %call), !dbg !297
  ret void, !dbg !298
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z25wrong_number_from_outsideP6Packet(ptr noundef %p) #2 !dbg !299 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !300, metadata !DIExpression()), !dbg !301
  %0 = load ptr, ptr %p.addr, align 8, !dbg !302
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !303
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !302
  %call = call i64 @number(), !dbg !304
  call void @fill(ptr noundef %arraydecay, i64 noundef %call), !dbg !305
  ret void, !dbg !306
}

declare i64 @number() #3

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z22wrong_several_elementsP6Packet(ptr noundef %p) #2 !dbg !307 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !308, metadata !DIExpression()), !dbg !309
  %0 = load ptr, ptr %p.addr, align 8, !dbg !310
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !311
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !310
  call void @clear(ptr noundef %arraydecay, i32 noundef 4), !dbg !312
  ret void, !dbg !313
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z22wrong_text_in_a_memberP6Packet(ptr noundef %p) #2 !dbg !314 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !315, metadata !DIExpression()), !dbg !316
  %0 = load ptr, ptr %p.addr, align 8, !dbg !317
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !318
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !317
  call void @say(ptr noundef %arraydecay), !dbg !319
  ret void, !dbg !320
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z23wrong_pointer_in_memoryP6Packet(ptr noundef %p) #2 !dbg !321 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !322, metadata !DIExpression()), !dbg !323
  %0 = load ptr, ptr %p.addr, align 8, !dbg !324
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !325
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !324
  %1 = load ptr, ptr %p.addr, align 8, !dbg !326
  %text = getelementptr inbounds %struct.Packet, ptr %1, i32 0, i32 4, !dbg !327
  store ptr %arraydecay, ptr %text, align 8, !dbg !328
  %2 = load ptr, ptr %p.addr, align 8, !dbg !329
  call void @behind(ptr noundef %2), !dbg !330
  ret void, !dbg !331
}

declare void @behind(ptr noundef) #3

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z12wrong_resultP6Packet(ptr noundef %p) #2 !dbg !332 {
entry:
  %p.addr = alloca ptr, align 8
  %q = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !333, metadata !DIExpression()), !dbg !334
  call void @llvm.dbg.declare(metadata ptr %q, metadata !335, metadata !DIExpression()), !dbg !336
  %0 = load ptr, ptr %p.addr, align 8, !dbg !337
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !338
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !337
  %call = call ptr @same(ptr noundef %arraydecay), !dbg !339
  store ptr %call, ptr %q, align 8, !dbg !336
  %1 = load ptr, ptr %q, align 8, !dbg !340
  store i8 0, ptr %1, align 1, !dbg !341
  ret void, !dbg !342
}

declare ptr @same(ptr noundef) #3

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z23wrong_pointer_it_storedP6Packet(ptr noundef %p) #2 !dbg !343 {
entry:
  %p.addr = alloca ptr, align 8
  %q = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !344, metadata !DIExpression()), !dbg !345
  call void @llvm.dbg.declare(metadata ptr %q, metadata !346, metadata !DIExpression()), !dbg !347
  %0 = load ptr, ptr %p.addr, align 8, !dbg !348
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !349
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !348
  call void @find(ptr noundef %arraydecay, ptr noundef %q), !dbg !350
  %1 = load ptr, ptr %q, align 8, !dbg !351
  store i8 0, ptr %1, align 1, !dbg !352
  ret void, !dbg !353
}

declare void @find(ptr noundef, ptr noundef) #3

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z27wrong_without_a_descriptionP6Packet(ptr noundef %p) #2 !dbg !354 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !355, metadata !DIExpression()), !dbg !356
  %0 = load ptr, ptr %p.addr, align 8, !dbg !357
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !358
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !357
  call void @anything(ptr noundef %arraydecay), !dbg !359
  ret void, !dbg !360
}

declare void @anything(ptr noundef) #3

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z22wrong_text_for_the_endP6Packet(ptr noundef %p) #0 !dbg !361 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !362, metadata !DIExpression()), !dbg !363
  %0 = load ptr, ptr %p.addr, align 8, !dbg !364
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !365
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !364
  call void @_Z4stopPKc(ptr noundef %arraydecay) #5, !dbg !366
  unreachable, !dbg !366
}

attributes #0 = { mustprogress noinline nounwind uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { nocallback nofree nosync nounwind speculatable willreturn memory(none) }
attributes #2 = { mustprogress noinline uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #3 = { "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #4 = { noreturn nounwind "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #5 = { noreturn nounwind }

!llvm.dbg.cu = !{!13}
!llvm.module.flags = !{!15, !16, !17, !18, !19, !20, !21}
!llvm.ident = !{!22}

!0 = !DIGlobalVariableExpression(var: !1, expr: !DIExpression())
!1 = distinct !DIGlobalVariable(scope: null, file: !2, line: 29, type: !3, isLocal: true, isDefinition: true)
!2 = !DIFile(filename: "outside.cpp", directory: "/w", checksumkind: CSK_MD5, checksum: "ebe7a4e0340e64a2429f38c4244ac515")
!3 = !DICompositeType(tag: DW_TAG_array_type, baseType: !4, size: 40, elements: !6)
!4 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !5)
!5 = !DIBasicType(name: "char", size: 8, encoding: DW_ATE_signed_char)
!6 = !{!7}
!7 = !DISubrange(count: 5)
!8 = !DIGlobalVariableExpression(var: !9, expr: !DIExpression())
!9 = distinct !DIGlobalVariable(scope: null, file: !2, line: 39, type: !10, isLocal: true, isDefinition: true)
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
!23 = distinct !DISubprogram(name: "one_or_two", linkageName: "_Z10one_or_twob", scope: !2, file: !2, line: 7, type: !24, scopeLine: 7, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!24 = !DISubroutineType(types: !25)
!25 = !{!26, !27}
!26 = !DIBasicType(name: "unsigned long", size: 64, encoding: DW_ATE_unsigned)
!27 = !DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)
!28 = !{}
!29 = !DILocalVariable(name: "one", arg: 1, scope: !23, file: !2, line: 7, type: !27)
!30 = !DILocation(line: 7, column: 31, scope: !23)
!31 = !DILocation(line: 7, column: 42, scope: !32)
!32 = distinct !DILexicalBlock(scope: !23, file: !2, line: 7, column: 42)
!33 = !DILocation(line: 7, column: 42, scope: !23)
!34 = !DILocation(line: 7, column: 47, scope: !32)
!35 = !DILocation(line: 7, column: 58, scope: !23)
!36 = !DILocation(line: 7, column: 69, scope: !23)
!37 = distinct !DISubprogram(name: "given", linkageName: "_Z5givenm", scope: !2, file: !2, line: 8, type: !38, scopeLine: 8, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!38 = !DISubroutineType(types: !39)
!39 = !{!26, !26}
!40 = !DILocalVariable(name: "n", arg: 1, scope: !37, file: !2, line: 8, type: !26)
!41 = !DILocation(line: 8, column: 35, scope: !37)
!42 = !DILocation(line: 8, column: 47, scope: !37)
!43 = !DILocation(line: 8, column: 40, scope: !37)
!44 = distinct !DISubprogram(name: "right_whole_member", linkageName: "_Z18right_whole_memberP6Packet", scope: !2, file: !2, line: 22, type: !45, scopeLine: 22, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!45 = !DISubroutineType(types: !46)
!46 = !{null, !47}
!47 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !48, size: 64)
!48 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Packet", file: !2, line: 5, size: 320, flags: DIFlagTypePassByValue, elements: !49, identifier: "_ZTS6Packet")
!49 = !{!50, !52, !56, !60, !61}
!50 = !DIDerivedType(tag: DW_TAG_member, name: "kind", scope: !48, file: !2, line: 5, baseType: !51, size: 32)
!51 = !DIBasicType(name: "int", size: 32, encoding: DW_ATE_signed)
!52 = !DIDerivedType(tag: DW_TAG_member, name: "token", scope: !48, file: !2, line: 5, baseType: !53, size: 96, offset: 32)
!53 = !DICompositeType(tag: DW_TAG_array_type, baseType: !5, size: 96, elements: !54)
!54 = !{!55}
!55 = !DISubrange(count: 12)
!56 = !DIDerivedType(tag: DW_TAG_member, name: "rest", scope: !48, file: !2, line: 5, baseType: !57, size: 64, offset: 128)
!57 = !DICompositeType(tag: DW_TAG_array_type, baseType: !5, size: 64, elements: !58)
!58 = !{!59}
!59 = !DISubrange(count: 8)
!60 = !DIDerivedType(tag: DW_TAG_member, name: "next", scope: !48, file: !2, line: 5, baseType: !47, size: 64, offset: 192)
!61 = !DIDerivedType(tag: DW_TAG_member, name: "text", scope: !48, file: !2, line: 5, baseType: !62, size: 64, offset: 256)
!62 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !5, size: 64)
!63 = !DILocalVariable(name: "p", arg: 1, scope: !44, file: !2, line: 22, type: !47)
!64 = !DILocation(line: 22, column: 33, scope: !44)
!65 = !DILocation(line: 22, column: 43, scope: !44)
!66 = !DILocation(line: 22, column: 46, scope: !44)
!67 = !DILocation(line: 22, column: 38, scope: !44)
!68 = !DILocation(line: 22, column: 58, scope: !44)
!69 = distinct !DISubprogram(name: "right_rest_of_a_member", linkageName: "_Z22right_rest_of_a_memberP6Packet", scope: !2, file: !2, line: 23, type: !45, scopeLine: 23, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!70 = !DILocalVariable(name: "p", arg: 1, scope: !69, file: !2, line: 23, type: !47)
!71 = !DILocation(line: 23, column: 37, scope: !69)
!72 = !DILocation(line: 23, column: 47, scope: !69)
!73 = !DILocation(line: 23, column: 50, scope: !69)
!74 = !DILocation(line: 23, column: 56, scope: !69)
!75 = !DILocation(line: 23, column: 42, scope: !69)
!76 = !DILocation(line: 23, column: 65, scope: !69)
!77 = distinct !DISubprogram(name: "right_fixed_range", linkageName: "_Z17right_fixed_rangeP6Packet", scope: !2, file: !2, line: 24, type: !45, scopeLine: 24, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!78 = !DILocalVariable(name: "p", arg: 1, scope: !77, file: !2, line: 24, type: !47)
!79 = !DILocation(line: 24, column: 32, scope: !77)
!80 = !DILocation(line: 24, column: 41, scope: !77)
!81 = !DILocation(line: 24, column: 44, scope: !77)
!82 = !DILocation(line: 24, column: 50, scope: !77)
!83 = !DILocation(line: 24, column: 37, scope: !77)
!84 = !DILocation(line: 24, column: 56, scope: !77)
!85 = distinct !DISubprogram(name: "right_number_with_a_limit", linkageName: "_Z25right_number_with_a_limitP6Packetj", scope: !2, file: !2, line: 25, type: !86, scopeLine: 25, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!86 = !DISubroutineType(types: !87)
!87 = !{null, !47, !88}
!88 = !DIBasicType(name: "unsigned int", size: 32, encoding: DW_ATE_unsigned)
!89 = !DILocalVariable(name: "p", arg: 1, scope: !85, file: !2, line: 25, type: !47)
!90 = !DILocation(line: 25, column: 40, scope: !85)
!91 = !DILocalVariable(name: "n", arg: 2, scope: !85, file: !2, line: 25, type: !88)
!92 = !DILocation(line: 25, column: 52, scope: !85)
!93 = !DILocation(line: 25, column: 62, scope: !85)
!94 = !DILocation(line: 25, column: 65, scope: !85)
!95 = !DILocation(line: 25, column: 72, scope: !85)
!96 = !DILocation(line: 25, column: 74, scope: !85)
!97 = !DILocation(line: 25, column: 57, scope: !85)
!98 = !DILocation(line: 25, column: 81, scope: !85)
!99 = distinct !DISubprogram(name: "right_several_elements", linkageName: "_Z22right_several_elementsP6Packet", scope: !2, file: !2, line: 26, type: !45, scopeLine: 26, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!100 = !DILocalVariable(name: "p", arg: 1, scope: !99, file: !2, line: 26, type: !47)
!101 = !DILocation(line: 26, column: 37, scope: !99)
!102 = !DILocation(line: 26, column: 48, scope: !99)
!103 = !DILocation(line: 26, column: 51, scope: !99)
!104 = !DILocation(line: 26, column: 42, scope: !99)
!105 = !DILocation(line: 26, column: 62, scope: !99)
!106 = distinct !DISubprogram(name: "right_nothing_named", linkageName: "_Z19right_nothing_namedP6Packet", scope: !2, file: !2, line: 27, type: !45, scopeLine: 27, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!107 = !DILocalVariable(name: "p", arg: 1, scope: !106, file: !2, line: 27, type: !47)
!108 = !DILocation(line: 27, column: 34, scope: !106)
!109 = !DILocation(line: 28, column: 13, scope: !106)
!110 = !DILocation(line: 28, column: 16, scope: !106)
!111 = !DILocation(line: 28, column: 3, scope: !106)
!112 = !DILocation(line: 28, column: 6, scope: !106)
!113 = !DILocation(line: 28, column: 11, scope: !106)
!114 = !DILocation(line: 29, column: 3, scope: !106)
!115 = !DILocation(line: 30, column: 1, scope: !106)
!116 = distinct !DISubprogram(name: "right_number_from_a_call", linkageName: "_Z24right_number_from_a_callP6Packet", scope: !2, file: !2, line: 31, type: !45, scopeLine: 31, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!117 = !DILocalVariable(name: "p", arg: 1, scope: !116, file: !2, line: 31, type: !47)
!118 = !DILocation(line: 31, column: 39, scope: !116)
!119 = !DILocation(line: 31, column: 49, scope: !116)
!120 = !DILocation(line: 31, column: 52, scope: !116)
!121 = !DILocation(line: 31, column: 59, scope: !116)
!122 = !DILocation(line: 31, column: 44, scope: !116)
!123 = !DILocation(line: 31, column: 79, scope: !116)
!124 = distinct !DISubprogram(name: "size", linkageName: "_ZN5SizedILm12EE4sizeEv", scope: !125, file: !2, line: 6, type: !128, scopeLine: 6, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, declaration: !127)
!125 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Sized<12UL>", file: !2, line: 6, size: 8, flags: DIFlagTypePassByValue, elements: !126, templateParams: !130, identifier: "_ZTS5SizedILm12EE")
!126 = !{!127}
!127 = !DISubprogram(name: "size", linkageName: "_ZN5SizedILm12EE4sizeEv", scope: !125, file: !2, line: 6, type: !128, scopeLine: 6, flags: DIFlagPrototyped | DIFlagStaticMember, spFlags: 0)
!128 = !DISubroutineType(types: !129)
!129 = !{!26}
!130 = !{!131}
!131 = !DITemplateValueParameter(name: "N", type: !26, value: i64 12)
!132 = !DILocation(line: 6, column: 83, scope: !124)
!133 = distinct !DISubprogram(name: "right_number_cut_to_an_int", linkageName: "_Z26right_number_cut_to_an_intP6Packet", scope: !2, file: !2, line: 32, type: !45, scopeLine: 32, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!134 = !DILocalVariable(name: "p", arg: 1, scope: !133, file: !2, line: 32, type: !47)
!135 = !DILocation(line: 32, column: 41, scope: !133)
!136 = !DILocation(line: 32, column: 52, scope: !133)
!137 = !DILocation(line: 32, column: 55, scope: !133)
!138 = !DILocation(line: 32, column: 62, scope: !133)
!139 = !DILocation(line: 32, column: 46, scope: !133)
!140 = !DILocation(line: 32, column: 81, scope: !133)
!141 = distinct !DISubprogram(name: "size", linkageName: "_ZN5SizedILm3EE4sizeEv", scope: !142, file: !2, line: 6, type: !128, scopeLine: 6, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, declaration: !144)
!142 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Sized<3UL>", file: !2, line: 6, size: 8, flags: DIFlagTypePassByValue, elements: !143, templateParams: !145, identifier: "_ZTS5SizedILm3EE")
!143 = !{!144}
!144 = !DISubprogram(name: "size", linkageName: "_ZN5SizedILm3EE4sizeEv", scope: !142, file: !2, line: 6, type: !128, scopeLine: 6, flags: DIFlagPrototyped | DIFlagStaticMember, spFlags: 0)
!145 = !{!146}
!146 = !DITemplateValueParameter(name: "N", type: !26, value: i64 3)
!147 = !DILocation(line: 6, column: 83, scope: !141)
!148 = distinct !DISubprogram(name: "right_variable_of_the_program", linkageName: "_Z29right_variable_of_the_programP6Packet", scope: !2, file: !2, line: 33, type: !45, scopeLine: 33, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!149 = !DILocalVariable(name: "p", arg: 1, scope: !148, file: !2, line: 33, type: !47)
!150 = !DILocation(line: 33, column: 44, scope: !148)
!151 = !DILocation(line: 34, column: 13, scope: !148)
!152 = !DILocation(line: 34, column: 16, scope: !148)
!153 = !DILocation(line: 34, column: 3, scope: !148)
!154 = !DILocation(line: 34, column: 6, scope: !148)
!155 = !DILocation(line: 34, column: 11, scope: !148)
!156 = !DILocation(line: 35, column: 3, scope: !148)
!157 = !DILocation(line: 36, column: 1, scope: !148)
!158 = distinct !DISubprogram(name: "end_of_the_program", linkageName: "_Z18end_of_the_programP6Packet", scope: !2, file: !2, line: 37, type: !45, scopeLine: 37, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!159 = !DILocalVariable(name: "p", arg: 1, scope: !158, file: !2, line: 37, type: !47)
!160 = !DILocation(line: 37, column: 33, scope: !158)
!161 = !DILocation(line: 38, column: 13, scope: !158)
!162 = !DILocation(line: 38, column: 16, scope: !158)
!163 = !DILocation(line: 38, column: 3, scope: !158)
!164 = !DILocation(line: 38, column: 6, scope: !158)
!165 = !DILocation(line: 38, column: 11, scope: !158)
!166 = !DILocation(line: 39, column: 7, scope: !167)
!167 = distinct !DILexicalBlock(scope: !158, file: !2, line: 39, column: 7)
!168 = !DILocation(line: 39, column: 10, scope: !167)
!169 = !DILocation(line: 39, column: 7, scope: !158)
!170 = !DILocation(line: 39, column: 16, scope: !167)
!171 = !DILocation(line: 40, column: 4, scope: !158)
!172 = !DILocation(line: 40, column: 7, scope: !158)
!173 = !DILocation(line: 40, column: 12, scope: !158)
!174 = !DILocation(line: 41, column: 1, scope: !158)
!175 = distinct !DISubprogram(name: "right_first_byte_afterwards", linkageName: "_Z27right_first_byte_afterwardsP6Packet", scope: !2, file: !2, line: 42, type: !45, scopeLine: 42, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!176 = !DILocalVariable(name: "p", arg: 1, scope: !175, file: !2, line: 42, type: !47)
!177 = !DILocation(line: 42, column: 42, scope: !175)
!178 = !DILocation(line: 43, column: 13, scope: !175)
!179 = !DILocation(line: 43, column: 16, scope: !175)
!180 = !DILocation(line: 43, column: 3, scope: !175)
!181 = !DILocation(line: 43, column: 6, scope: !175)
!182 = !DILocation(line: 43, column: 11, scope: !175)
!183 = !DILocation(line: 44, column: 3, scope: !175)
!184 = !DILocation(line: 45, column: 4, scope: !175)
!185 = !DILocation(line: 45, column: 7, scope: !175)
!186 = !DILocation(line: 45, column: 12, scope: !175)
!187 = !DILocation(line: 46, column: 1, scope: !175)
!188 = distinct !DISubprogram(name: "wrong_one_byte_too_many", linkageName: "_Z23wrong_one_byte_too_manyP6Packet", scope: !2, file: !2, line: 48, type: !45, scopeLine: 48, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!189 = !DILocalVariable(name: "p", arg: 1, scope: !188, file: !2, line: 48, type: !47)
!190 = !DILocation(line: 48, column: 38, scope: !188)
!191 = !DILocation(line: 49, column: 8, scope: !188)
!192 = !DILocation(line: 49, column: 11, scope: !188)
!193 = !DILocation(line: 49, column: 3, scope: !188)
!194 = !DILocation(line: 50, column: 1, scope: !188)
!195 = distinct !DISubprogram(name: "wrong_start_in_the_member", linkageName: "_Z25wrong_start_in_the_memberP6Packet", scope: !2, file: !2, line: 51, type: !45, scopeLine: 51, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!196 = !DILocalVariable(name: "p", arg: 1, scope: !195, file: !2, line: 51, type: !47)
!197 = !DILocation(line: 51, column: 40, scope: !195)
!198 = !DILocation(line: 52, column: 8, scope: !195)
!199 = !DILocation(line: 52, column: 11, scope: !195)
!200 = !DILocation(line: 52, column: 17, scope: !195)
!201 = !DILocation(line: 52, column: 3, scope: !195)
!202 = !DILocation(line: 53, column: 1, scope: !195)
!203 = distinct !DISubprogram(name: "wrong_fixed_range", linkageName: "_Z17wrong_fixed_rangeP6Packet", scope: !2, file: !2, line: 54, type: !45, scopeLine: 54, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!204 = !DILocalVariable(name: "p", arg: 1, scope: !203, file: !2, line: 54, type: !47)
!205 = !DILocation(line: 54, column: 32, scope: !203)
!206 = !DILocation(line: 55, column: 7, scope: !203)
!207 = !DILocation(line: 55, column: 10, scope: !203)
!208 = !DILocation(line: 55, column: 16, scope: !203)
!209 = !DILocation(line: 55, column: 3, scope: !203)
!210 = !DILocation(line: 56, column: 1, scope: !203)
!211 = distinct !DISubprogram(name: "wrong_length_of_the_caller", linkageName: "_Z26wrong_length_of_the_callerP6Packetm", scope: !2, file: !2, line: 57, type: !212, scopeLine: 57, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!212 = !DISubroutineType(types: !213)
!213 = !{null, !47, !26}
!214 = !DILocalVariable(name: "p", arg: 1, scope: !211, file: !2, line: 57, type: !47)
!215 = !DILocation(line: 57, column: 41, scope: !211)
!216 = !DILocalVariable(name: "n", arg: 2, scope: !211, file: !2, line: 57, type: !26)
!217 = !DILocation(line: 57, column: 58, scope: !211)
!218 = !DILocation(line: 58, column: 8, scope: !211)
!219 = !DILocation(line: 58, column: 11, scope: !211)
!220 = !DILocation(line: 58, column: 18, scope: !211)
!221 = !DILocation(line: 58, column: 3, scope: !211)
!222 = !DILocation(line: 59, column: 1, scope: !211)
!223 = distinct !DISubprogram(name: "wrong_number_with_a_limit", linkageName: "_Z25wrong_number_with_a_limitP6Packetj", scope: !2, file: !2, line: 60, type: !86, scopeLine: 60, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!224 = !DILocalVariable(name: "p", arg: 1, scope: !223, file: !2, line: 60, type: !47)
!225 = !DILocation(line: 60, column: 40, scope: !223)
!226 = !DILocalVariable(name: "n", arg: 2, scope: !223, file: !2, line: 60, type: !88)
!227 = !DILocation(line: 60, column: 52, scope: !223)
!228 = !DILocation(line: 61, column: 8, scope: !223)
!229 = !DILocation(line: 61, column: 11, scope: !223)
!230 = !DILocation(line: 61, column: 18, scope: !223)
!231 = !DILocation(line: 61, column: 20, scope: !223)
!232 = !DILocation(line: 61, column: 3, scope: !223)
!233 = !DILocation(line: 62, column: 1, scope: !223)
!234 = distinct !DISubprogram(name: "wrong_number_from_a_call", linkageName: "_Z24wrong_number_from_a_callP6Packet", scope: !2, file: !2, line: 63, type: !45, scopeLine: 63, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!235 = !DILocalVariable(name: "p", arg: 1, scope: !234, file: !2, line: 63, type: !47)
!236 = !DILocation(line: 63, column: 39, scope: !234)
!237 = !DILocation(line: 64, column: 8, scope: !234)
!238 = !DILocation(line: 64, column: 11, scope: !234)
!239 = !DILocation(line: 64, column: 18, scope: !234)
!240 = !DILocation(line: 64, column: 3, scope: !234)
!241 = !DILocation(line: 65, column: 1, scope: !234)
!242 = distinct !DISubprogram(name: "size", linkageName: "_ZN5SizedILm13EE4sizeEv", scope: !243, file: !2, line: 6, type: !128, scopeLine: 6, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, declaration: !245)
!243 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Sized<13UL>", file: !2, line: 6, size: 8, flags: DIFlagTypePassByValue, elements: !244, templateParams: !246, identifier: "_ZTS5SizedILm13EE")
!244 = !{!245}
!245 = !DISubprogram(name: "size", linkageName: "_ZN5SizedILm13EE4sizeEv", scope: !243, file: !2, line: 6, type: !128, scopeLine: 6, flags: DIFlagPrototyped | DIFlagStaticMember, spFlags: 0)
!246 = !{!247}
!247 = !DITemplateValueParameter(name: "N", type: !26, value: i64 13)
!248 = !DILocation(line: 6, column: 83, scope: !242)
!249 = distinct !DISubprogram(name: "wrong_number_cut_to_an_int", linkageName: "_Z26wrong_number_cut_to_an_intP6Packet", scope: !2, file: !2, line: 66, type: !45, scopeLine: 66, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!250 = !DILocalVariable(name: "p", arg: 1, scope: !249, file: !2, line: 66, type: !47)
!251 = !DILocation(line: 66, column: 41, scope: !249)
!252 = !DILocation(line: 67, column: 9, scope: !249)
!253 = !DILocation(line: 67, column: 12, scope: !249)
!254 = !DILocation(line: 67, column: 19, scope: !249)
!255 = !DILocation(line: 67, column: 3, scope: !249)
!256 = !DILocation(line: 68, column: 1, scope: !249)
!257 = distinct !DISubprogram(name: "size", linkageName: "_ZN5SizedILm4EE4sizeEv", scope: !258, file: !2, line: 6, type: !128, scopeLine: 6, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, declaration: !260)
!258 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Sized<4UL>", file: !2, line: 6, size: 8, flags: DIFlagTypePassByValue, elements: !259, templateParams: !261, identifier: "_ZTS5SizedILm4EE")
!259 = !{!260}
!260 = !DISubprogram(name: "size", linkageName: "_ZN5SizedILm4EE4sizeEv", scope: !258, file: !2, line: 6, type: !128, scopeLine: 6, flags: DIFlagPrototyped | DIFlagStaticMember, spFlags: 0)
!261 = !{!262}
!262 = !DITemplateValueParameter(name: "N", type: !26, value: i64 4)
!263 = !DILocation(line: 6, column: 83, scope: !257)
!264 = distinct !DISubprogram(name: "wrong_number_beyond_an_int", linkageName: "_Z26wrong_number_beyond_an_intP6Packetm", scope: !2, file: !2, line: 69, type: !212, scopeLine: 69, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!265 = !DILocalVariable(name: "p", arg: 1, scope: !264, file: !2, line: 69, type: !47)
!266 = !DILocation(line: 69, column: 41, scope: !264)
!267 = !DILocalVariable(name: "n", arg: 2, scope: !264, file: !2, line: 69, type: !26)
!268 = !DILocation(line: 69, column: 58, scope: !264)
!269 = !DILocation(line: 70, column: 9, scope: !264)
!270 = !DILocation(line: 70, column: 12, scope: !264)
!271 = !DILocation(line: 70, column: 19, scope: !264)
!272 = !DILocation(line: 70, column: 21, scope: !264)
!273 = !DILocation(line: 70, column: 3, scope: !264)
!274 = !DILocation(line: 71, column: 1, scope: !264)
!275 = distinct !DISubprogram(name: "wrong_one_of_two_numbers", linkageName: "_Z24wrong_one_of_two_numbersP6Packetb", scope: !2, file: !2, line: 72, type: !276, scopeLine: 72, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!276 = !DISubroutineType(types: !277)
!277 = !{null, !47, !27}
!278 = !DILocalVariable(name: "p", arg: 1, scope: !275, file: !2, line: 72, type: !47)
!279 = !DILocation(line: 72, column: 39, scope: !275)
!280 = !DILocalVariable(name: "one", arg: 2, scope: !275, file: !2, line: 72, type: !27)
!281 = !DILocation(line: 72, column: 47, scope: !275)
!282 = !DILocation(line: 73, column: 8, scope: !275)
!283 = !DILocation(line: 73, column: 11, scope: !275)
!284 = !DILocation(line: 73, column: 29, scope: !275)
!285 = !DILocation(line: 73, column: 18, scope: !275)
!286 = !DILocation(line: 73, column: 3, scope: !275)
!287 = !DILocation(line: 74, column: 1, scope: !275)
!288 = distinct !DISubprogram(name: "wrong_number_that_is_passed_on", linkageName: "_Z30wrong_number_that_is_passed_onP6Packetm", scope: !2, file: !2, line: 75, type: !212, scopeLine: 75, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!289 = !DILocalVariable(name: "p", arg: 1, scope: !288, file: !2, line: 75, type: !47)
!290 = !DILocation(line: 75, column: 45, scope: !288)
!291 = !DILocalVariable(name: "n", arg: 2, scope: !288, file: !2, line: 75, type: !26)
!292 = !DILocation(line: 75, column: 62, scope: !288)
!293 = !DILocation(line: 76, column: 8, scope: !288)
!294 = !DILocation(line: 76, column: 11, scope: !288)
!295 = !DILocation(line: 76, column: 24, scope: !288)
!296 = !DILocation(line: 76, column: 18, scope: !288)
!297 = !DILocation(line: 76, column: 3, scope: !288)
!298 = !DILocation(line: 77, column: 1, scope: !288)
!299 = distinct !DISubprogram(name: "wrong_number_from_outside", linkageName: "_Z25wrong_number_from_outsideP6Packet", scope: !2, file: !2, line: 78, type: !45, scopeLine: 78, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!300 = !DILocalVariable(name: "p", arg: 1, scope: !299, file: !2, line: 78, type: !47)
!301 = !DILocation(line: 78, column: 40, scope: !299)
!302 = !DILocation(line: 79, column: 8, scope: !299)
!303 = !DILocation(line: 79, column: 11, scope: !299)
!304 = !DILocation(line: 79, column: 18, scope: !299)
!305 = !DILocation(line: 79, column: 3, scope: !299)
!306 = !DILocation(line: 80, column: 1, scope: !299)
!307 = distinct !DISubprogram(name: "wrong_several_elements", linkageName: "_Z22wrong_several_elementsP6Packet", scope: !2, file: !2, line: 81, type: !45, scopeLine: 81, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!308 = !DILocalVariable(name: "p", arg: 1, scope: !307, file: !2, line: 81, type: !47)
!309 = !DILocation(line: 81, column: 37, scope: !307)
!310 = !DILocation(line: 82, column: 9, scope: !307)
!311 = !DILocation(line: 82, column: 12, scope: !307)
!312 = !DILocation(line: 82, column: 3, scope: !307)
!313 = !DILocation(line: 83, column: 1, scope: !307)
!314 = distinct !DISubprogram(name: "wrong_text_in_a_member", linkageName: "_Z22wrong_text_in_a_memberP6Packet", scope: !2, file: !2, line: 84, type: !45, scopeLine: 84, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!315 = !DILocalVariable(name: "p", arg: 1, scope: !314, file: !2, line: 84, type: !47)
!316 = !DILocation(line: 84, column: 37, scope: !314)
!317 = !DILocation(line: 85, column: 7, scope: !314)
!318 = !DILocation(line: 85, column: 10, scope: !314)
!319 = !DILocation(line: 85, column: 3, scope: !314)
!320 = !DILocation(line: 86, column: 1, scope: !314)
!321 = distinct !DISubprogram(name: "wrong_pointer_in_memory", linkageName: "_Z23wrong_pointer_in_memoryP6Packet", scope: !2, file: !2, line: 87, type: !45, scopeLine: 87, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!322 = !DILocalVariable(name: "p", arg: 1, scope: !321, file: !2, line: 87, type: !47)
!323 = !DILocation(line: 87, column: 38, scope: !321)
!324 = !DILocation(line: 88, column: 13, scope: !321)
!325 = !DILocation(line: 88, column: 16, scope: !321)
!326 = !DILocation(line: 88, column: 3, scope: !321)
!327 = !DILocation(line: 88, column: 6, scope: !321)
!328 = !DILocation(line: 88, column: 11, scope: !321)
!329 = !DILocation(line: 89, column: 10, scope: !321)
!330 = !DILocation(line: 89, column: 3, scope: !321)
!331 = !DILocation(line: 90, column: 1, scope: !321)
!332 = distinct !DISubprogram(name: "wrong_result", linkageName: "_Z12wrong_resultP6Packet", scope: !2, file: !2, line: 91, type: !45, scopeLine: 91, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!333 = !DILocalVariable(name: "p", arg: 1, scope: !332, file: !2, line: 91, type: !47)
!334 = !DILocation(line: 91, column: 27, scope: !332)
!335 = !DILocalVariable(name: "q", scope: !332, file: !2, line: 92, type: !62)
!336 = !DILocation(line: 92, column: 9, scope: !332)
!337 = !DILocation(line: 92, column: 18, scope: !332)
!338 = !DILocation(line: 92, column: 21, scope: !332)
!339 = !DILocation(line: 92, column: 13, scope: !332)
!340 = !DILocation(line: 93, column: 4, scope: !332)
!341 = !DILocation(line: 93, column: 6, scope: !332)
!342 = !DILocation(line: 94, column: 1, scope: !332)
!343 = distinct !DISubprogram(name: "wrong_pointer_it_stored", linkageName: "_Z23wrong_pointer_it_storedP6Packet", scope: !2, file: !2, line: 95, type: !45, scopeLine: 95, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!344 = !DILocalVariable(name: "p", arg: 1, scope: !343, file: !2, line: 95, type: !47)
!345 = !DILocation(line: 95, column: 38, scope: !343)
!346 = !DILocalVariable(name: "q", scope: !343, file: !2, line: 96, type: !62)
!347 = !DILocation(line: 96, column: 9, scope: !343)
!348 = !DILocation(line: 97, column: 8, scope: !343)
!349 = !DILocation(line: 97, column: 11, scope: !343)
!350 = !DILocation(line: 97, column: 3, scope: !343)
!351 = !DILocation(line: 98, column: 4, scope: !343)
!352 = !DILocation(line: 98, column: 6, scope: !343)
!353 = !DILocation(line: 99, column: 1, scope: !343)
!354 = distinct !DISubprogram(name: "wrong_without_a_description", linkageName: "_Z27wrong_without_a_descriptionP6Packet", scope: !2, file: !2, line: 100, type: !45, scopeLine: 100, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!355 = !DILocalVariable(name: "p", arg: 1, scope: !354, file: !2, line: 100, type: !47)
!356 = !DILocation(line: 100, column: 42, scope: !354)
!357 = !DILocation(line: 101, column: 12, scope: !354)
!358 = !DILocation(line: 101, column: 15, scope: !354)
!359 = !DILocation(line: 101, column: 3, scope: !354)
!360 = !DILocation(line: 102, column: 1, scope: !354)
!361 = distinct !DISubprogram(name: "wrong_text_for_the_end", linkageName: "_Z22wrong_text_for_the_endP6Packet", scope: !2, file: !2, line: 103, type: !45, scopeLine: 103, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!362 = !DILocalVariable(name: "p", arg: 1, scope: !361, file: !2, line: 103, type: !47)
!363 = !DILocation(line: 103, column: 37, scope: !361)
!364 = !DILocation(line: 104, column: 8, scope: !361)
!365 = !DILocation(line: 104, column: 11, scope: !361)
!366 = !DILocation(line: 104, column: 3, scope: !361)
