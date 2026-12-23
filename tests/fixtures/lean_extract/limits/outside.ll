; ModuleID = 'outside.cpp'
source_filename = "outside.cpp"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

%struct.Packet = type { i32, [12 x i8], [8 x i8], ptr, ptr }

$_ZN5SizedILm12EE4sizeEv = comdat any

$_ZN5SizedILm13EE4sizeEv = comdat any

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

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z18end_of_the_programP6Packet(ptr noundef %p) #0 !dbg !133 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !134, metadata !DIExpression()), !dbg !135
  %0 = load ptr, ptr %p.addr, align 8, !dbg !136
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !137
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !136
  %1 = load ptr, ptr %p.addr, align 8, !dbg !138
  %text = getelementptr inbounds %struct.Packet, ptr %1, i32 0, i32 4, !dbg !139
  store ptr %arraydecay, ptr %text, align 8, !dbg !140
  %2 = load ptr, ptr %p.addr, align 8, !dbg !141
  %kind = getelementptr inbounds %struct.Packet, ptr %2, i32 0, i32 0, !dbg !143
  %3 = load i32, ptr %kind, align 8, !dbg !143
  %tobool = icmp ne i32 %3, 0, !dbg !141
  br i1 %tobool, label %if.then, label %if.end, !dbg !144

if.then:                                          ; preds = %entry
  call void @_Z4stopPKc(ptr noundef @.str.1) #5, !dbg !145
  unreachable, !dbg !145

if.end:                                           ; preds = %entry
  %4 = load ptr, ptr %p.addr, align 8, !dbg !146
  %text1 = getelementptr inbounds %struct.Packet, ptr %4, i32 0, i32 4, !dbg !147
  %5 = load ptr, ptr %text1, align 8, !dbg !147
  store i8 0, ptr %5, align 1, !dbg !148
  ret void, !dbg !149
}

; Function Attrs: noreturn nounwind
declare void @_Z4stopPKc(ptr noundef) #4

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z27right_first_byte_afterwardsP6Packet(ptr noundef %p) #2 !dbg !150 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !151, metadata !DIExpression()), !dbg !152
  %0 = load ptr, ptr %p.addr, align 8, !dbg !153
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !154
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !153
  %1 = load ptr, ptr %p.addr, align 8, !dbg !155
  %text = getelementptr inbounds %struct.Packet, ptr %1, i32 0, i32 4, !dbg !156
  store ptr %arraydecay, ptr %text, align 8, !dbg !157
  call void @say(ptr noundef @.str), !dbg !158
  %2 = load ptr, ptr %p.addr, align 8, !dbg !159
  %text1 = getelementptr inbounds %struct.Packet, ptr %2, i32 0, i32 4, !dbg !160
  %3 = load ptr, ptr %text1, align 8, !dbg !160
  store i8 0, ptr %3, align 1, !dbg !161
  ret void, !dbg !162
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z23wrong_one_byte_too_manyP6Packet(ptr noundef %p) #2 !dbg !163 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !164, metadata !DIExpression()), !dbg !165
  %0 = load ptr, ptr %p.addr, align 8, !dbg !166
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !167
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !166
  call void @fill(ptr noundef %arraydecay, i64 noundef 13), !dbg !168
  ret void, !dbg !169
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z25wrong_start_in_the_memberP6Packet(ptr noundef %p) #2 !dbg !170 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !171, metadata !DIExpression()), !dbg !172
  %0 = load ptr, ptr %p.addr, align 8, !dbg !173
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !174
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !173
  %add.ptr = getelementptr inbounds i8, ptr %arraydecay, i64 1, !dbg !175
  call void @fill(ptr noundef %add.ptr, i64 noundef 12), !dbg !176
  ret void, !dbg !177
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z17wrong_fixed_rangeP6Packet(ptr noundef %p) #2 !dbg !178 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !179, metadata !DIExpression()), !dbg !180
  %0 = load ptr, ptr %p.addr, align 8, !dbg !181
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !182
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !181
  %add.ptr = getelementptr inbounds i8, ptr %arraydecay, i64 3, !dbg !183
  call void @put(ptr noundef %add.ptr), !dbg !184
  ret void, !dbg !185
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z26wrong_length_of_the_callerP6Packetm(ptr noundef %p, i64 noundef %n) #2 !dbg !186 {
entry:
  %p.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !189, metadata !DIExpression()), !dbg !190
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !191, metadata !DIExpression()), !dbg !192
  %0 = load ptr, ptr %p.addr, align 8, !dbg !193
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !194
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !193
  %1 = load i64, ptr %n.addr, align 8, !dbg !195
  call void @fill(ptr noundef %arraydecay, i64 noundef %1), !dbg !196
  ret void, !dbg !197
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z25wrong_number_with_a_limitP6Packetj(ptr noundef %p, i32 noundef %n) #2 !dbg !198 {
entry:
  %p.addr = alloca ptr, align 8
  %n.addr = alloca i32, align 4
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !199, metadata !DIExpression()), !dbg !200
  store i32 %n, ptr %n.addr, align 4
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !201, metadata !DIExpression()), !dbg !202
  %0 = load ptr, ptr %p.addr, align 8, !dbg !203
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !204
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !203
  %1 = load i32, ptr %n.addr, align 4, !dbg !205
  %rem = urem i32 %1, 14, !dbg !206
  %conv = zext i32 %rem to i64, !dbg !205
  call void @fill(ptr noundef %arraydecay, i64 noundef %conv), !dbg !207
  ret void, !dbg !208
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z24wrong_number_from_a_callP6Packet(ptr noundef %p) #2 !dbg !209 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !210, metadata !DIExpression()), !dbg !211
  %0 = load ptr, ptr %p.addr, align 8, !dbg !212
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !213
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !212
  %call = call noundef i64 @_ZN5SizedILm13EE4sizeEv(), !dbg !214
  call void @fill(ptr noundef %arraydecay, i64 noundef %call), !dbg !215
  ret void, !dbg !216
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZN5SizedILm13EE4sizeEv() #0 comdat align 2 !dbg !217 {
entry:
  ret i64 13, !dbg !223
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z24wrong_one_of_two_numbersP6Packetb(ptr noundef %p, i1 noundef zeroext %one) #2 !dbg !224 {
entry:
  %p.addr = alloca ptr, align 8
  %one.addr = alloca i8, align 1
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !227, metadata !DIExpression()), !dbg !228
  %frombool = zext i1 %one to i8
  store i8 %frombool, ptr %one.addr, align 1
  call void @llvm.dbg.declare(metadata ptr %one.addr, metadata !229, metadata !DIExpression()), !dbg !230
  %0 = load ptr, ptr %p.addr, align 8, !dbg !231
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !232
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !231
  %1 = load i8, ptr %one.addr, align 1, !dbg !233
  %tobool = trunc i8 %1 to i1, !dbg !233
  %call = call noundef i64 @_Z10one_or_twob(i1 noundef zeroext %tobool), !dbg !234
  call void @fill(ptr noundef %arraydecay, i64 noundef %call), !dbg !235
  ret void, !dbg !236
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z30wrong_number_that_is_passed_onP6Packetm(ptr noundef %p, i64 noundef %n) #2 !dbg !237 {
entry:
  %p.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !238, metadata !DIExpression()), !dbg !239
  store i64 %n, ptr %n.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %n.addr, metadata !240, metadata !DIExpression()), !dbg !241
  %0 = load ptr, ptr %p.addr, align 8, !dbg !242
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !243
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !242
  %1 = load i64, ptr %n.addr, align 8, !dbg !244
  %call = call noundef i64 @_Z5givenm(i64 noundef %1), !dbg !245
  call void @fill(ptr noundef %arraydecay, i64 noundef %call), !dbg !246
  ret void, !dbg !247
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z25wrong_number_from_outsideP6Packet(ptr noundef %p) #2 !dbg !248 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !249, metadata !DIExpression()), !dbg !250
  %0 = load ptr, ptr %p.addr, align 8, !dbg !251
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !252
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !251
  %call = call i64 @number(), !dbg !253
  call void @fill(ptr noundef %arraydecay, i64 noundef %call), !dbg !254
  ret void, !dbg !255
}

declare i64 @number() #3

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z22wrong_several_elementsP6Packet(ptr noundef %p) #2 !dbg !256 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !257, metadata !DIExpression()), !dbg !258
  %0 = load ptr, ptr %p.addr, align 8, !dbg !259
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !260
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !259
  call void @clear(ptr noundef %arraydecay, i32 noundef 4), !dbg !261
  ret void, !dbg !262
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z22wrong_text_in_a_memberP6Packet(ptr noundef %p) #2 !dbg !263 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !264, metadata !DIExpression()), !dbg !265
  %0 = load ptr, ptr %p.addr, align 8, !dbg !266
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !267
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !266
  call void @say(ptr noundef %arraydecay), !dbg !268
  ret void, !dbg !269
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z23wrong_pointer_in_memoryP6Packet(ptr noundef %p) #2 !dbg !270 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !271, metadata !DIExpression()), !dbg !272
  %0 = load ptr, ptr %p.addr, align 8, !dbg !273
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !274
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !273
  %1 = load ptr, ptr %p.addr, align 8, !dbg !275
  %text = getelementptr inbounds %struct.Packet, ptr %1, i32 0, i32 4, !dbg !276
  store ptr %arraydecay, ptr %text, align 8, !dbg !277
  %2 = load ptr, ptr %p.addr, align 8, !dbg !278
  call void @behind(ptr noundef %2), !dbg !279
  ret void, !dbg !280
}

declare void @behind(ptr noundef) #3

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z12wrong_resultP6Packet(ptr noundef %p) #2 !dbg !281 {
entry:
  %p.addr = alloca ptr, align 8
  %q = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !282, metadata !DIExpression()), !dbg !283
  call void @llvm.dbg.declare(metadata ptr %q, metadata !284, metadata !DIExpression()), !dbg !285
  %0 = load ptr, ptr %p.addr, align 8, !dbg !286
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !287
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !286
  %call = call ptr @same(ptr noundef %arraydecay), !dbg !288
  store ptr %call, ptr %q, align 8, !dbg !285
  %1 = load ptr, ptr %q, align 8, !dbg !289
  store i8 0, ptr %1, align 1, !dbg !290
  ret void, !dbg !291
}

declare ptr @same(ptr noundef) #3

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z23wrong_pointer_it_storedP6Packet(ptr noundef %p) #2 !dbg !292 {
entry:
  %p.addr = alloca ptr, align 8
  %q = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !293, metadata !DIExpression()), !dbg !294
  call void @llvm.dbg.declare(metadata ptr %q, metadata !295, metadata !DIExpression()), !dbg !296
  %0 = load ptr, ptr %p.addr, align 8, !dbg !297
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !298
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !297
  call void @find(ptr noundef %arraydecay, ptr noundef %q), !dbg !299
  %1 = load ptr, ptr %q, align 8, !dbg !300
  store i8 0, ptr %1, align 1, !dbg !301
  ret void, !dbg !302
}

declare void @find(ptr noundef, ptr noundef) #3

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z27wrong_without_a_descriptionP6Packet(ptr noundef %p) #2 !dbg !303 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !304, metadata !DIExpression()), !dbg !305
  %0 = load ptr, ptr %p.addr, align 8, !dbg !306
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !307
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !306
  call void @anything(ptr noundef %arraydecay), !dbg !308
  ret void, !dbg !309
}

declare void @anything(ptr noundef) #3

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z22wrong_text_for_the_endP6Packet(ptr noundef %p) #0 !dbg !310 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  call void @llvm.dbg.declare(metadata ptr %p.addr, metadata !311, metadata !DIExpression()), !dbg !312
  %0 = load ptr, ptr %p.addr, align 8, !dbg !313
  %token = getelementptr inbounds %struct.Packet, ptr %0, i32 0, i32 1, !dbg !314
  %arraydecay = getelementptr inbounds [12 x i8], ptr %token, i64 0, i64 0, !dbg !313
  call void @_Z4stopPKc(ptr noundef %arraydecay) #5, !dbg !315
  unreachable, !dbg !315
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
!1 = distinct !DIGlobalVariable(scope: null, file: !2, line: 28, type: !3, isLocal: true, isDefinition: true)
!2 = !DIFile(filename: "outside.cpp", directory: "/w", checksumkind: CSK_MD5, checksum: "ff0e4d0b6769d8e036958f794fb49778")
!3 = !DICompositeType(tag: DW_TAG_array_type, baseType: !4, size: 40, elements: !6)
!4 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !5)
!5 = !DIBasicType(name: "char", size: 8, encoding: DW_ATE_signed_char)
!6 = !{!7}
!7 = !DISubrange(count: 5)
!8 = !DIGlobalVariableExpression(var: !9, expr: !DIExpression())
!9 = distinct !DIGlobalVariable(scope: null, file: !2, line: 33, type: !10, isLocal: true, isDefinition: true)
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
!44 = distinct !DISubprogram(name: "right_whole_member", linkageName: "_Z18right_whole_memberP6Packet", scope: !2, file: !2, line: 21, type: !45, scopeLine: 21, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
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
!63 = !DILocalVariable(name: "p", arg: 1, scope: !44, file: !2, line: 21, type: !47)
!64 = !DILocation(line: 21, column: 33, scope: !44)
!65 = !DILocation(line: 21, column: 43, scope: !44)
!66 = !DILocation(line: 21, column: 46, scope: !44)
!67 = !DILocation(line: 21, column: 38, scope: !44)
!68 = !DILocation(line: 21, column: 58, scope: !44)
!69 = distinct !DISubprogram(name: "right_rest_of_a_member", linkageName: "_Z22right_rest_of_a_memberP6Packet", scope: !2, file: !2, line: 22, type: !45, scopeLine: 22, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!70 = !DILocalVariable(name: "p", arg: 1, scope: !69, file: !2, line: 22, type: !47)
!71 = !DILocation(line: 22, column: 37, scope: !69)
!72 = !DILocation(line: 22, column: 47, scope: !69)
!73 = !DILocation(line: 22, column: 50, scope: !69)
!74 = !DILocation(line: 22, column: 56, scope: !69)
!75 = !DILocation(line: 22, column: 42, scope: !69)
!76 = !DILocation(line: 22, column: 65, scope: !69)
!77 = distinct !DISubprogram(name: "right_fixed_range", linkageName: "_Z17right_fixed_rangeP6Packet", scope: !2, file: !2, line: 23, type: !45, scopeLine: 23, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!78 = !DILocalVariable(name: "p", arg: 1, scope: !77, file: !2, line: 23, type: !47)
!79 = !DILocation(line: 23, column: 32, scope: !77)
!80 = !DILocation(line: 23, column: 41, scope: !77)
!81 = !DILocation(line: 23, column: 44, scope: !77)
!82 = !DILocation(line: 23, column: 50, scope: !77)
!83 = !DILocation(line: 23, column: 37, scope: !77)
!84 = !DILocation(line: 23, column: 56, scope: !77)
!85 = distinct !DISubprogram(name: "right_number_with_a_limit", linkageName: "_Z25right_number_with_a_limitP6Packetj", scope: !2, file: !2, line: 24, type: !86, scopeLine: 24, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!86 = !DISubroutineType(types: !87)
!87 = !{null, !47, !88}
!88 = !DIBasicType(name: "unsigned int", size: 32, encoding: DW_ATE_unsigned)
!89 = !DILocalVariable(name: "p", arg: 1, scope: !85, file: !2, line: 24, type: !47)
!90 = !DILocation(line: 24, column: 40, scope: !85)
!91 = !DILocalVariable(name: "n", arg: 2, scope: !85, file: !2, line: 24, type: !88)
!92 = !DILocation(line: 24, column: 52, scope: !85)
!93 = !DILocation(line: 24, column: 62, scope: !85)
!94 = !DILocation(line: 24, column: 65, scope: !85)
!95 = !DILocation(line: 24, column: 72, scope: !85)
!96 = !DILocation(line: 24, column: 74, scope: !85)
!97 = !DILocation(line: 24, column: 57, scope: !85)
!98 = !DILocation(line: 24, column: 81, scope: !85)
!99 = distinct !DISubprogram(name: "right_several_elements", linkageName: "_Z22right_several_elementsP6Packet", scope: !2, file: !2, line: 25, type: !45, scopeLine: 25, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!100 = !DILocalVariable(name: "p", arg: 1, scope: !99, file: !2, line: 25, type: !47)
!101 = !DILocation(line: 25, column: 37, scope: !99)
!102 = !DILocation(line: 25, column: 48, scope: !99)
!103 = !DILocation(line: 25, column: 51, scope: !99)
!104 = !DILocation(line: 25, column: 42, scope: !99)
!105 = !DILocation(line: 25, column: 62, scope: !99)
!106 = distinct !DISubprogram(name: "right_nothing_named", linkageName: "_Z19right_nothing_namedP6Packet", scope: !2, file: !2, line: 26, type: !45, scopeLine: 26, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!107 = !DILocalVariable(name: "p", arg: 1, scope: !106, file: !2, line: 26, type: !47)
!108 = !DILocation(line: 26, column: 34, scope: !106)
!109 = !DILocation(line: 27, column: 13, scope: !106)
!110 = !DILocation(line: 27, column: 16, scope: !106)
!111 = !DILocation(line: 27, column: 3, scope: !106)
!112 = !DILocation(line: 27, column: 6, scope: !106)
!113 = !DILocation(line: 27, column: 11, scope: !106)
!114 = !DILocation(line: 28, column: 3, scope: !106)
!115 = !DILocation(line: 29, column: 1, scope: !106)
!116 = distinct !DISubprogram(name: "right_number_from_a_call", linkageName: "_Z24right_number_from_a_callP6Packet", scope: !2, file: !2, line: 30, type: !45, scopeLine: 30, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!117 = !DILocalVariable(name: "p", arg: 1, scope: !116, file: !2, line: 30, type: !47)
!118 = !DILocation(line: 30, column: 39, scope: !116)
!119 = !DILocation(line: 30, column: 49, scope: !116)
!120 = !DILocation(line: 30, column: 52, scope: !116)
!121 = !DILocation(line: 30, column: 59, scope: !116)
!122 = !DILocation(line: 30, column: 44, scope: !116)
!123 = !DILocation(line: 30, column: 79, scope: !116)
!124 = distinct !DISubprogram(name: "size", linkageName: "_ZN5SizedILm12EE4sizeEv", scope: !125, file: !2, line: 6, type: !128, scopeLine: 6, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, declaration: !127)
!125 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Sized<12UL>", file: !2, line: 6, size: 8, flags: DIFlagTypePassByValue, elements: !126, templateParams: !130, identifier: "_ZTS5SizedILm12EE")
!126 = !{!127}
!127 = !DISubprogram(name: "size", linkageName: "_ZN5SizedILm12EE4sizeEv", scope: !125, file: !2, line: 6, type: !128, scopeLine: 6, flags: DIFlagPrototyped | DIFlagStaticMember, spFlags: 0)
!128 = !DISubroutineType(types: !129)
!129 = !{!26}
!130 = !{!131}
!131 = !DITemplateValueParameter(name: "N", type: !26, value: i64 12)
!132 = !DILocation(line: 6, column: 83, scope: !124)
!133 = distinct !DISubprogram(name: "end_of_the_program", linkageName: "_Z18end_of_the_programP6Packet", scope: !2, file: !2, line: 31, type: !45, scopeLine: 31, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!134 = !DILocalVariable(name: "p", arg: 1, scope: !133, file: !2, line: 31, type: !47)
!135 = !DILocation(line: 31, column: 33, scope: !133)
!136 = !DILocation(line: 32, column: 13, scope: !133)
!137 = !DILocation(line: 32, column: 16, scope: !133)
!138 = !DILocation(line: 32, column: 3, scope: !133)
!139 = !DILocation(line: 32, column: 6, scope: !133)
!140 = !DILocation(line: 32, column: 11, scope: !133)
!141 = !DILocation(line: 33, column: 7, scope: !142)
!142 = distinct !DILexicalBlock(scope: !133, file: !2, line: 33, column: 7)
!143 = !DILocation(line: 33, column: 10, scope: !142)
!144 = !DILocation(line: 33, column: 7, scope: !133)
!145 = !DILocation(line: 33, column: 16, scope: !142)
!146 = !DILocation(line: 34, column: 4, scope: !133)
!147 = !DILocation(line: 34, column: 7, scope: !133)
!148 = !DILocation(line: 34, column: 12, scope: !133)
!149 = !DILocation(line: 35, column: 1, scope: !133)
!150 = distinct !DISubprogram(name: "right_first_byte_afterwards", linkageName: "_Z27right_first_byte_afterwardsP6Packet", scope: !2, file: !2, line: 36, type: !45, scopeLine: 36, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!151 = !DILocalVariable(name: "p", arg: 1, scope: !150, file: !2, line: 36, type: !47)
!152 = !DILocation(line: 36, column: 42, scope: !150)
!153 = !DILocation(line: 37, column: 13, scope: !150)
!154 = !DILocation(line: 37, column: 16, scope: !150)
!155 = !DILocation(line: 37, column: 3, scope: !150)
!156 = !DILocation(line: 37, column: 6, scope: !150)
!157 = !DILocation(line: 37, column: 11, scope: !150)
!158 = !DILocation(line: 38, column: 3, scope: !150)
!159 = !DILocation(line: 39, column: 4, scope: !150)
!160 = !DILocation(line: 39, column: 7, scope: !150)
!161 = !DILocation(line: 39, column: 12, scope: !150)
!162 = !DILocation(line: 40, column: 1, scope: !150)
!163 = distinct !DISubprogram(name: "wrong_one_byte_too_many", linkageName: "_Z23wrong_one_byte_too_manyP6Packet", scope: !2, file: !2, line: 42, type: !45, scopeLine: 42, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!164 = !DILocalVariable(name: "p", arg: 1, scope: !163, file: !2, line: 42, type: !47)
!165 = !DILocation(line: 42, column: 38, scope: !163)
!166 = !DILocation(line: 43, column: 8, scope: !163)
!167 = !DILocation(line: 43, column: 11, scope: !163)
!168 = !DILocation(line: 43, column: 3, scope: !163)
!169 = !DILocation(line: 44, column: 1, scope: !163)
!170 = distinct !DISubprogram(name: "wrong_start_in_the_member", linkageName: "_Z25wrong_start_in_the_memberP6Packet", scope: !2, file: !2, line: 45, type: !45, scopeLine: 45, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!171 = !DILocalVariable(name: "p", arg: 1, scope: !170, file: !2, line: 45, type: !47)
!172 = !DILocation(line: 45, column: 40, scope: !170)
!173 = !DILocation(line: 46, column: 8, scope: !170)
!174 = !DILocation(line: 46, column: 11, scope: !170)
!175 = !DILocation(line: 46, column: 17, scope: !170)
!176 = !DILocation(line: 46, column: 3, scope: !170)
!177 = !DILocation(line: 47, column: 1, scope: !170)
!178 = distinct !DISubprogram(name: "wrong_fixed_range", linkageName: "_Z17wrong_fixed_rangeP6Packet", scope: !2, file: !2, line: 48, type: !45, scopeLine: 48, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!179 = !DILocalVariable(name: "p", arg: 1, scope: !178, file: !2, line: 48, type: !47)
!180 = !DILocation(line: 48, column: 32, scope: !178)
!181 = !DILocation(line: 49, column: 7, scope: !178)
!182 = !DILocation(line: 49, column: 10, scope: !178)
!183 = !DILocation(line: 49, column: 16, scope: !178)
!184 = !DILocation(line: 49, column: 3, scope: !178)
!185 = !DILocation(line: 50, column: 1, scope: !178)
!186 = distinct !DISubprogram(name: "wrong_length_of_the_caller", linkageName: "_Z26wrong_length_of_the_callerP6Packetm", scope: !2, file: !2, line: 51, type: !187, scopeLine: 51, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!187 = !DISubroutineType(types: !188)
!188 = !{null, !47, !26}
!189 = !DILocalVariable(name: "p", arg: 1, scope: !186, file: !2, line: 51, type: !47)
!190 = !DILocation(line: 51, column: 41, scope: !186)
!191 = !DILocalVariable(name: "n", arg: 2, scope: !186, file: !2, line: 51, type: !26)
!192 = !DILocation(line: 51, column: 58, scope: !186)
!193 = !DILocation(line: 52, column: 8, scope: !186)
!194 = !DILocation(line: 52, column: 11, scope: !186)
!195 = !DILocation(line: 52, column: 18, scope: !186)
!196 = !DILocation(line: 52, column: 3, scope: !186)
!197 = !DILocation(line: 53, column: 1, scope: !186)
!198 = distinct !DISubprogram(name: "wrong_number_with_a_limit", linkageName: "_Z25wrong_number_with_a_limitP6Packetj", scope: !2, file: !2, line: 54, type: !86, scopeLine: 54, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!199 = !DILocalVariable(name: "p", arg: 1, scope: !198, file: !2, line: 54, type: !47)
!200 = !DILocation(line: 54, column: 40, scope: !198)
!201 = !DILocalVariable(name: "n", arg: 2, scope: !198, file: !2, line: 54, type: !88)
!202 = !DILocation(line: 54, column: 52, scope: !198)
!203 = !DILocation(line: 55, column: 8, scope: !198)
!204 = !DILocation(line: 55, column: 11, scope: !198)
!205 = !DILocation(line: 55, column: 18, scope: !198)
!206 = !DILocation(line: 55, column: 20, scope: !198)
!207 = !DILocation(line: 55, column: 3, scope: !198)
!208 = !DILocation(line: 56, column: 1, scope: !198)
!209 = distinct !DISubprogram(name: "wrong_number_from_a_call", linkageName: "_Z24wrong_number_from_a_callP6Packet", scope: !2, file: !2, line: 57, type: !45, scopeLine: 57, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!210 = !DILocalVariable(name: "p", arg: 1, scope: !209, file: !2, line: 57, type: !47)
!211 = !DILocation(line: 57, column: 39, scope: !209)
!212 = !DILocation(line: 58, column: 8, scope: !209)
!213 = !DILocation(line: 58, column: 11, scope: !209)
!214 = !DILocation(line: 58, column: 18, scope: !209)
!215 = !DILocation(line: 58, column: 3, scope: !209)
!216 = !DILocation(line: 59, column: 1, scope: !209)
!217 = distinct !DISubprogram(name: "size", linkageName: "_ZN5SizedILm13EE4sizeEv", scope: !218, file: !2, line: 6, type: !128, scopeLine: 6, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, declaration: !220)
!218 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "Sized<13UL>", file: !2, line: 6, size: 8, flags: DIFlagTypePassByValue, elements: !219, templateParams: !221, identifier: "_ZTS5SizedILm13EE")
!219 = !{!220}
!220 = !DISubprogram(name: "size", linkageName: "_ZN5SizedILm13EE4sizeEv", scope: !218, file: !2, line: 6, type: !128, scopeLine: 6, flags: DIFlagPrototyped | DIFlagStaticMember, spFlags: 0)
!221 = !{!222}
!222 = !DITemplateValueParameter(name: "N", type: !26, value: i64 13)
!223 = !DILocation(line: 6, column: 83, scope: !217)
!224 = distinct !DISubprogram(name: "wrong_one_of_two_numbers", linkageName: "_Z24wrong_one_of_two_numbersP6Packetb", scope: !2, file: !2, line: 60, type: !225, scopeLine: 60, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!225 = !DISubroutineType(types: !226)
!226 = !{null, !47, !27}
!227 = !DILocalVariable(name: "p", arg: 1, scope: !224, file: !2, line: 60, type: !47)
!228 = !DILocation(line: 60, column: 39, scope: !224)
!229 = !DILocalVariable(name: "one", arg: 2, scope: !224, file: !2, line: 60, type: !27)
!230 = !DILocation(line: 60, column: 47, scope: !224)
!231 = !DILocation(line: 61, column: 8, scope: !224)
!232 = !DILocation(line: 61, column: 11, scope: !224)
!233 = !DILocation(line: 61, column: 29, scope: !224)
!234 = !DILocation(line: 61, column: 18, scope: !224)
!235 = !DILocation(line: 61, column: 3, scope: !224)
!236 = !DILocation(line: 62, column: 1, scope: !224)
!237 = distinct !DISubprogram(name: "wrong_number_that_is_passed_on", linkageName: "_Z30wrong_number_that_is_passed_onP6Packetm", scope: !2, file: !2, line: 63, type: !187, scopeLine: 63, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!238 = !DILocalVariable(name: "p", arg: 1, scope: !237, file: !2, line: 63, type: !47)
!239 = !DILocation(line: 63, column: 45, scope: !237)
!240 = !DILocalVariable(name: "n", arg: 2, scope: !237, file: !2, line: 63, type: !26)
!241 = !DILocation(line: 63, column: 62, scope: !237)
!242 = !DILocation(line: 64, column: 8, scope: !237)
!243 = !DILocation(line: 64, column: 11, scope: !237)
!244 = !DILocation(line: 64, column: 24, scope: !237)
!245 = !DILocation(line: 64, column: 18, scope: !237)
!246 = !DILocation(line: 64, column: 3, scope: !237)
!247 = !DILocation(line: 65, column: 1, scope: !237)
!248 = distinct !DISubprogram(name: "wrong_number_from_outside", linkageName: "_Z25wrong_number_from_outsideP6Packet", scope: !2, file: !2, line: 66, type: !45, scopeLine: 66, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!249 = !DILocalVariable(name: "p", arg: 1, scope: !248, file: !2, line: 66, type: !47)
!250 = !DILocation(line: 66, column: 40, scope: !248)
!251 = !DILocation(line: 67, column: 8, scope: !248)
!252 = !DILocation(line: 67, column: 11, scope: !248)
!253 = !DILocation(line: 67, column: 18, scope: !248)
!254 = !DILocation(line: 67, column: 3, scope: !248)
!255 = !DILocation(line: 68, column: 1, scope: !248)
!256 = distinct !DISubprogram(name: "wrong_several_elements", linkageName: "_Z22wrong_several_elementsP6Packet", scope: !2, file: !2, line: 69, type: !45, scopeLine: 69, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!257 = !DILocalVariable(name: "p", arg: 1, scope: !256, file: !2, line: 69, type: !47)
!258 = !DILocation(line: 69, column: 37, scope: !256)
!259 = !DILocation(line: 70, column: 9, scope: !256)
!260 = !DILocation(line: 70, column: 12, scope: !256)
!261 = !DILocation(line: 70, column: 3, scope: !256)
!262 = !DILocation(line: 71, column: 1, scope: !256)
!263 = distinct !DISubprogram(name: "wrong_text_in_a_member", linkageName: "_Z22wrong_text_in_a_memberP6Packet", scope: !2, file: !2, line: 72, type: !45, scopeLine: 72, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!264 = !DILocalVariable(name: "p", arg: 1, scope: !263, file: !2, line: 72, type: !47)
!265 = !DILocation(line: 72, column: 37, scope: !263)
!266 = !DILocation(line: 73, column: 7, scope: !263)
!267 = !DILocation(line: 73, column: 10, scope: !263)
!268 = !DILocation(line: 73, column: 3, scope: !263)
!269 = !DILocation(line: 74, column: 1, scope: !263)
!270 = distinct !DISubprogram(name: "wrong_pointer_in_memory", linkageName: "_Z23wrong_pointer_in_memoryP6Packet", scope: !2, file: !2, line: 75, type: !45, scopeLine: 75, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!271 = !DILocalVariable(name: "p", arg: 1, scope: !270, file: !2, line: 75, type: !47)
!272 = !DILocation(line: 75, column: 38, scope: !270)
!273 = !DILocation(line: 76, column: 13, scope: !270)
!274 = !DILocation(line: 76, column: 16, scope: !270)
!275 = !DILocation(line: 76, column: 3, scope: !270)
!276 = !DILocation(line: 76, column: 6, scope: !270)
!277 = !DILocation(line: 76, column: 11, scope: !270)
!278 = !DILocation(line: 77, column: 10, scope: !270)
!279 = !DILocation(line: 77, column: 3, scope: !270)
!280 = !DILocation(line: 78, column: 1, scope: !270)
!281 = distinct !DISubprogram(name: "wrong_result", linkageName: "_Z12wrong_resultP6Packet", scope: !2, file: !2, line: 79, type: !45, scopeLine: 79, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!282 = !DILocalVariable(name: "p", arg: 1, scope: !281, file: !2, line: 79, type: !47)
!283 = !DILocation(line: 79, column: 27, scope: !281)
!284 = !DILocalVariable(name: "q", scope: !281, file: !2, line: 80, type: !62)
!285 = !DILocation(line: 80, column: 9, scope: !281)
!286 = !DILocation(line: 80, column: 18, scope: !281)
!287 = !DILocation(line: 80, column: 21, scope: !281)
!288 = !DILocation(line: 80, column: 13, scope: !281)
!289 = !DILocation(line: 81, column: 4, scope: !281)
!290 = !DILocation(line: 81, column: 6, scope: !281)
!291 = !DILocation(line: 82, column: 1, scope: !281)
!292 = distinct !DISubprogram(name: "wrong_pointer_it_stored", linkageName: "_Z23wrong_pointer_it_storedP6Packet", scope: !2, file: !2, line: 83, type: !45, scopeLine: 83, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!293 = !DILocalVariable(name: "p", arg: 1, scope: !292, file: !2, line: 83, type: !47)
!294 = !DILocation(line: 83, column: 38, scope: !292)
!295 = !DILocalVariable(name: "q", scope: !292, file: !2, line: 84, type: !62)
!296 = !DILocation(line: 84, column: 9, scope: !292)
!297 = !DILocation(line: 85, column: 8, scope: !292)
!298 = !DILocation(line: 85, column: 11, scope: !292)
!299 = !DILocation(line: 85, column: 3, scope: !292)
!300 = !DILocation(line: 86, column: 4, scope: !292)
!301 = !DILocation(line: 86, column: 6, scope: !292)
!302 = !DILocation(line: 87, column: 1, scope: !292)
!303 = distinct !DISubprogram(name: "wrong_without_a_description", linkageName: "_Z27wrong_without_a_descriptionP6Packet", scope: !2, file: !2, line: 88, type: !45, scopeLine: 88, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!304 = !DILocalVariable(name: "p", arg: 1, scope: !303, file: !2, line: 88, type: !47)
!305 = !DILocation(line: 88, column: 42, scope: !303)
!306 = !DILocation(line: 89, column: 12, scope: !303)
!307 = !DILocation(line: 89, column: 15, scope: !303)
!308 = !DILocation(line: 89, column: 3, scope: !303)
!309 = !DILocation(line: 90, column: 1, scope: !303)
!310 = distinct !DISubprogram(name: "wrong_text_for_the_end", linkageName: "_Z22wrong_text_for_the_endP6Packet", scope: !2, file: !2, line: 91, type: !45, scopeLine: 91, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !13, retainedNodes: !28)
!311 = !DILocalVariable(name: "p", arg: 1, scope: !310, file: !2, line: 91, type: !47)
!312 = !DILocation(line: 91, column: 37, scope: !310)
!313 = !DILocation(line: 92, column: 8, scope: !310)
!314 = !DILocation(line: 92, column: 11, scope: !310)
!315 = !DILocation(line: 92, column: 3, scope: !310)
