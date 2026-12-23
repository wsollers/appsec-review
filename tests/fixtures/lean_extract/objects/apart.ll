; ModuleID = 'src/apart.cpp'
source_filename = "src/apart.cpp"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

%"struct.std::piecewise_construct_t" = type { i8 }
%struct.Server = type { %"class.std::map", %"class.std::map" }
%"class.std::map" = type { %"class.std::_Rb_tree" }
%"class.std::_Rb_tree" = type { %"struct.std::_Rb_tree<int, std::pair<const int, Score *>, std::_Select1st<std::pair<const int, Score *>>, std::less<int>>::_Rb_tree_impl" }
%"struct.std::_Rb_tree<int, std::pair<const int, Score *>, std::_Select1st<std::pair<const int, Score *>>, std::less<int>>::_Rb_tree_impl" = type { %"struct.std::_Rb_tree_key_compare", %"struct.std::_Rb_tree_header" }
%"struct.std::_Rb_tree_key_compare" = type { %"struct.std::less" }
%"struct.std::less" = type { i8 }
%"struct.std::_Rb_tree_header" = type { %"struct.std::_Rb_tree_node_base", i64 }
%"struct.std::_Rb_tree_node_base" = type { i32, ptr, ptr, ptr }
%"struct.std::_Rb_tree_iterator" = type { ptr }
%"struct.std::_Rb_tree_const_iterator" = type { ptr }
%"class.std::tuple" = type { %"struct.std::_Tuple_impl" }
%"struct.std::_Tuple_impl" = type { %"struct.std::_Head_base" }
%"struct.std::_Head_base" = type { ptr }
%"class.std::tuple.3" = type { i8 }
%"struct.std::pair" = type { i32, ptr }
%struct.Score = type { i32 }
%struct.Named = type <{ %"class.std::__cxx11::basic_string", i32, [4 x i8] }>
%"class.std::__cxx11::basic_string" = type { %"struct.std::__cxx11::basic_string<char>::_Alloc_hider", i64, %union.anon }
%"struct.std::__cxx11::basic_string<char>::_Alloc_hider" = type { ptr }
%union.anon = type { i64, [8 x i8] }
%struct.Tagged = type <{ %"class.std::__cxx11::basic_string", i32, [4 x i8] }>
%struct.Setting = type { i64 }
%"class.std::allocator.0" = type { i8 }
%"struct.std::_Rb_tree_node" = type { %"struct.std::_Rb_tree_node_base", %"struct.__gnu_cxx::__aligned_membuf" }
%"struct.__gnu_cxx::__aligned_membuf" = type { [16 x i8] }
%"struct.std::_Rb_tree<int, std::pair<const int, Score *>, std::_Select1st<std::pair<const int, Score *>>, std::less<int>>::_Auto_node" = type { ptr, ptr }
%"struct.std::pair.4" = type { ptr, ptr }
%"struct.std::_Select1st" = type { i8 }
%"struct.std::_Index_tuple" = type { i8 }
%"struct.std::_Index_tuple.6" = type { i8 }

$_ZNSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEEixEOi = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEixEm = comdat any

$_ZNSt3pmr15memory_resource10deallocateEPvmm = comdat any

$_ZN6ServerC2Ev = comdat any

$_ZN5ScoreC2Ev = comdat any

$_ZN5NamedC2Ev = comdat any

$_ZN6TaggedC2Ev = comdat any

$_ZN7SettingC2Ev = comdat any

$_ZN6TaggedD2Ev = comdat any

$_ZN5NamedD2Ev = comdat any

$_ZN6ServerD2Ev = comdat any

$_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_M_dataEv = comdat any

$_ZNSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEEC2Ev = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EEC2Ev = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE13_Rb_tree_implIS8_Lb1EEC2Ev = comdat any

$_ZNSaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEEC2Ev = comdat any

$_ZNSt20_Rb_tree_key_compareISt4lessIiEEC2Ev = comdat any

$_ZNSt15_Rb_tree_headerC2Ev = comdat any

$_ZNSt15__new_allocatorISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEEC2Ev = comdat any

$_ZNSt15_Rb_tree_header8_M_resetEv = comdat any

$__clang_call_terminate = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC2Ev = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13_M_local_dataEv = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE12_Alloc_hiderC2EPcOS3_ = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE17_M_init_local_bufEv = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13_M_set_lengthEm = comdat any

$_ZNSt19__ptr_traits_ptr_toIPccLb0EE10pointer_toERc = comdat any

$_ZNSt15__new_allocatorIcEC2Ev = comdat any

$_ZNSt15__new_allocatorIcEC2ERKS0_ = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_lengthEm = comdat any

$_ZNSt11char_traitsIcE6assignERcRKc = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED2Ev = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE10_M_disposeEv = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE12_Alloc_hiderD2Ev = comdat any

$_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE11_M_is_localEv = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE10_M_destroyEm = comdat any

$_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13_M_local_dataEv = comdat any

$_ZNSt19__ptr_traits_ptr_toIPKcS0_Lb0EE10pointer_toERS0_ = comdat any

$_ZNSt16allocator_traitsISaIcEE10deallocateERS0_Pcm = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE16_M_get_allocatorEv = comdat any

$_ZNSt15__new_allocatorIcE10deallocateEPcm = comdat any

$_ZNSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEED2Ev = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EED2Ev = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE8_M_eraseEPSt13_Rb_tree_nodeIS4_E = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE8_M_beginEv = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE13_Rb_tree_implIS8_Lb1EED2Ev = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE8_S_rightEPSt18_Rb_tree_node_base = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE7_S_leftEPSt18_Rb_tree_node_base = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE12_M_drop_nodeEPSt13_Rb_tree_nodeIS4_E = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE15_M_destroy_nodeEPSt13_Rb_tree_nodeIS4_E = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE11_M_put_nodeEPSt13_Rb_tree_nodeIS4_E = comdat any

$_ZNSt16allocator_traitsISaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEEE7destroyIS5_EEvRS7_PT_ = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE21_M_get_Node_allocatorEv = comdat any

$_ZNSt13_Rb_tree_nodeISt4pairIKiP5ScoreEE9_M_valptrEv = comdat any

$_ZSt10destroy_atISt4pairIKiP5ScoreEEvPT_ = comdat any

$_ZN9__gnu_cxx16__aligned_membufISt4pairIKiP5ScoreEE6_M_ptrEv = comdat any

$_ZN9__gnu_cxx16__aligned_membufISt4pairIKiP5ScoreEE7_M_addrEv = comdat any

$_ZNSt16allocator_traitsISaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEEE10deallocateERS7_PS6_m = comdat any

$_ZNSaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEE10deallocateEPS5_m = comdat any

$_ZNSt15__new_allocatorISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEE10deallocateEPS6_m = comdat any

$_ZNKSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE9_M_mbeginEv = comdat any

$_ZNSaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEED2Ev = comdat any

$_ZNSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEE11lower_boundERS5_ = comdat any

$_ZSteqRKSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEES7_ = comdat any

$_ZNSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEE3endEv = comdat any

$_ZNKSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEE8key_compEv = comdat any

$_ZNKSt4lessIiEclERKiS2_ = comdat any

$_ZNKSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEEdeEv = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE22_M_emplace_hint_uniqueIJRKSt21piecewise_construct_tSt5tupleIJOiEESF_IJEEEEESt17_Rb_tree_iteratorIS4_ESt23_Rb_tree_const_iteratorIS4_EDpOT_ = comdat any

$_ZNSt23_Rb_tree_const_iteratorISt4pairIKiP5ScoreEEC2ERKSt17_Rb_tree_iteratorIS4_E = comdat any

$_ZSt16forward_as_tupleIJiEESt5tupleIJDpOT_EES3_ = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE11lower_boundERS1_ = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE14_M_lower_boundEPSt13_Rb_tree_nodeIS4_EPSt18_Rb_tree_node_baseRS1_ = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_M_endEv = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_S_keyEPKSt13_Rb_tree_nodeIS4_E = comdat any

$_ZNSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEEC2EPSt18_Rb_tree_node_base = comdat any

$_ZNKSt10_Select1stISt4pairIKiP5ScoreEEclERKS4_ = comdat any

$_ZNKSt13_Rb_tree_nodeISt4pairIKiP5ScoreEE9_M_valptrEv = comdat any

$_ZNK9__gnu_cxx16__aligned_membufISt4pairIKiP5ScoreEE6_M_ptrEv = comdat any

$_ZNK9__gnu_cxx16__aligned_membufISt4pairIKiP5ScoreEE7_M_addrEv = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE3endEv = comdat any

$_ZNKSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE8key_compEv = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE10_Auto_nodeC2IJRKSt21piecewise_construct_tSt5tupleIJOiEESG_IJEEEEERSA_DpOT_ = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE29_M_get_insert_hint_unique_posESt23_Rb_tree_const_iteratorIS4_ERS1_ = comdat any

$_ZNKSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE10_Auto_node6_M_keyEv = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE10_Auto_node9_M_insertES0_IPSt18_Rb_tree_node_baseSD_E = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE10_Auto_nodeD2Ev = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE14_M_create_nodeIJRKSt21piecewise_construct_tSt5tupleIJOiEESF_IJEEEEEPSt13_Rb_tree_nodeIS4_EDpOT_ = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE11_M_get_nodeEv = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE17_M_construct_nodeIJRKSt21piecewise_construct_tSt5tupleIJOiEESF_IJEEEEEvPSt13_Rb_tree_nodeIS4_EDpOT_ = comdat any

$_ZNSt16allocator_traitsISaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEEE8allocateERS7_m = comdat any

$_ZNSaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEE8allocateEm = comdat any

$_ZNSt15__new_allocatorISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEE8allocateEmPKv = comdat any

$_ZNKSt15__new_allocatorISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEE11_M_max_sizeEv = comdat any

$_ZNSt16allocator_traitsISaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEEE9constructIS5_JRKSt21piecewise_construct_tSt5tupleIJOiEESD_IJEEEEEvRS7_PT_DpOT0_ = comdat any

$_ZSt12construct_atISt4pairIKiP5ScoreEJRKSt21piecewise_construct_tSt5tupleIJOiEES8_IJEEEEDTgsnwcvPvLi0E_T_pispclsr3stdE7declvalIT0_EEEEPSD_DpOSE_ = comdat any

$_ZNSt5tupleIJOiEEC2EOS1_ = comdat any

$_ZNSt4pairIKiP5ScoreEC2IJOiEJEEESt21piecewise_construct_tSt5tupleIJDpT_EES7_IJDpT0_EE = comdat any

$_ZNSt11_Tuple_implILm0EJOiEEC2EOS1_ = comdat any

$_ZNSt4pairIKiP5ScoreEC2IJOiEJLm0EEJETpTnmJEEERSt5tupleIJDpT_EERS6_IJDpT1_EESt12_Index_tupleIJXspT0_EEESF_IJXspT2_EEE = comdat any

$_ZSt3getILm0EJOiEERNSt13tuple_elementIXT_ESt5tupleIJDpT0_EEE4typeERS5_ = comdat any

$_ZSt12__get_helperILm0EOiJEERT0_RSt11_Tuple_implIXT_EJS1_DpT1_EE = comdat any

$_ZNSt11_Tuple_implILm0EJOiEE7_M_headERS1_ = comdat any

$_ZNSt10_Head_baseILm0EOiLb0EE7_M_headERS1_ = comdat any

$_ZNKSt23_Rb_tree_const_iteratorISt4pairIKiP5ScoreEE13_M_const_castEv = comdat any

$_ZNKSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE4sizeEv = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_S_keyEPKSt18_Rb_tree_node_base = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE12_M_rightmostEv = comdat any

$_ZNSt4pairIPSt18_Rb_tree_node_baseS1_EC2ERKS1_S4_Qcl16_S_constructibleIRKT_RKT0_EE = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE24_M_get_insert_unique_posERS1_ = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE11_M_leftmostEv = comdat any

$_ZNSt4pairIPSt18_Rb_tree_node_baseS1_EC2IRS1_S4_Qaacl16_S_constructibleITL0__TL0_0_EEntcl10_S_danglesIS5_S6_EEEEOT_OT0_ = comdat any

$_ZNSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEEmmEv = comdat any

$_ZNSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEEppEv = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE5beginEv = comdat any

$_ZNSt4pairIPSt18_Rb_tree_node_baseS1_EC2IRPSt13_Rb_tree_nodeIS_IKiP5ScoreEERS1_Qaacl16_S_constructibleITL0__TL0_0_EEntcl10_S_danglesISD_SE_EEEEOT_OT0_ = comdat any

$_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE14_M_insert_nodeEPSt18_Rb_tree_node_baseSC_PSt13_Rb_tree_nodeIS4_E = comdat any

$_ZNSt5tupleIJOiEEC2IJiELb1ETnNSt9enable_ifIXclsr4_TCCIXT0_EEE29__is_implicitly_constructibleIDpT_EEEbE4typeELb1EEEDpOS4_ = comdat any

$_ZNSt11_Tuple_implILm0EJOiEEC2IiEEOT_ = comdat any

$_ZNSt10_Head_baseILm0EOiLb0EEC2IiEEOT_ = comdat any

$_ZSt19piecewise_construct = comdat any

@never_set = dso_local global ptr null, align 8
@_ZSt19piecewise_construct = linkonce_odr dso_local constant %"struct.std::piecewise_construct_t" zeroinitializer, comdat, align 1
@.src = private unnamed_addr constant [83 x i8] c"/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/stl_tree.h\00", align 1
@0 = private unnamed_addr constant { i16, i16, [7 x i8] } { i16 0, i16 6, [7 x i8] c"'bool'\00" }

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z9add_scoreR6ServerP5Score(ptr noundef nonnull align 8 dereferenceable(96) %s, ptr noundef %score) #0 !dbg !10 {
entry:
  %s.addr = alloca ptr, align 8
  %score.addr = alloca ptr, align 8
  %ref.tmp = alloca i32, align 4
  store ptr %s, ptr %s.addr, align 8
  store ptr %score, ptr %score.addr, align 8
  %0 = load ptr, ptr %score.addr, align 8, !dbg !13
  %1 = load ptr, ptr %s.addr, align 8, !dbg !14
  %scores = getelementptr inbounds %struct.Server, ptr %1, i32 0, i32 0, !dbg !15
  call void @llvm.lifetime.start.p0(i64 4, ptr %ref.tmp) #15, !dbg !16
  store i32 1, ptr %ref.tmp, align 4, !dbg !16
  %call = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEEixEOi(ptr noundef nonnull align 8 dereferenceable(48) %scores, ptr noundef nonnull align 4 dereferenceable(4) %ref.tmp), !dbg !14
  store ptr %0, ptr %call, align 8, !dbg !17
  call void @llvm.lifetime.end.p0(i64 4, ptr %ref.tmp) #15, !dbg !14
  ret void, !dbg !18
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEEixEOi(ptr noundef nonnull align 8 dereferenceable(48) %this, ptr noundef nonnull align 4 dereferenceable(4) %__k) #0 comdat align 2 !dbg !19 {
entry:
  %this.addr = alloca ptr, align 8
  %__k.addr = alloca ptr, align 8
  %__i = alloca %"struct.std::_Rb_tree_iterator", align 8
  %ref.tmp = alloca %"struct.std::_Rb_tree_iterator", align 8
  %ref.tmp5 = alloca %"struct.std::less", align 1
  %cleanup.cond = alloca i1, align 1
  %undef.agg.tmp = alloca %"struct.std::less", align 1
  %ref.tmp8 = alloca %"struct.std::_Rb_tree_iterator", align 8
  %agg.tmp = alloca %"struct.std::_Rb_tree_const_iterator", align 8
  %ref.tmp9 = alloca %"class.std::tuple", align 8
  %ref.tmp10 = alloca %"class.std::tuple.3", align 1
  store ptr %this, ptr %this.addr, align 8
  store ptr %__k, ptr %__k.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %__i) #15, !dbg !21
  %0 = load ptr, ptr %__k.addr, align 8, !dbg !22
  %call = call ptr @_ZNSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEE11lower_boundERS5_(ptr noundef nonnull align 8 dereferenceable(48) %this1, ptr noundef nonnull align 4 dereferenceable(4) %0), !dbg !23
  %coerce.dive = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %__i, i32 0, i32 0, !dbg !23
  store ptr %call, ptr %coerce.dive, align 8, !dbg !23
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp) #15, !dbg !24
  %call2 = call ptr @_ZNSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEE3endEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !24
  %coerce.dive3 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %ref.tmp, i32 0, i32 0, !dbg !24
  store ptr %call2, ptr %coerce.dive3, align 8, !dbg !24
  %call4 = call noundef zeroext i1 @_ZSteqRKSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEES7_(ptr noundef nonnull align 8 dereferenceable(8) %__i, ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp) #15, !dbg !25
  store i1 false, ptr %cleanup.cond, align 1
  br i1 %call4, label %lor.end, label %lor.rhs, !dbg !26

lor.rhs:                                          ; preds = %entry
  call void @llvm.lifetime.start.p0(i64 1, ptr %ref.tmp5) #15, !dbg !27
  store i1 true, ptr %cleanup.cond, align 1, !dbg !27
  call void @_ZNKSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEE8key_compEv(ptr noundef nonnull align 8 dereferenceable(48) %this1), !dbg !27
  %1 = load ptr, ptr %__k.addr, align 8, !dbg !28
  %call6 = call noundef nonnull align 8 dereferenceable(16) ptr @_ZNKSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEEdeEv(ptr noundef nonnull align 8 dereferenceable(8) %__i) #15, !dbg !29
  %first = getelementptr inbounds %"struct.std::pair", ptr %call6, i32 0, i32 0, !dbg !30
  %call7 = call noundef zeroext i1 @_ZNKSt4lessIiEclERKiS2_(ptr noundef nonnull align 1 dereferenceable(1) %ref.tmp5, ptr noundef nonnull align 4 dereferenceable(4) %1, ptr noundef nonnull align 4 dereferenceable(4) %first), !dbg !27
  br label %lor.end, !dbg !26

lor.end:                                          ; preds = %lor.rhs, %entry
  %2 = phi i1 [ true, %entry ], [ %call7, %lor.rhs ]
  %cleanup.is_active = load i1, ptr %cleanup.cond, align 1, !dbg !31
  br i1 %cleanup.is_active, label %cleanup.action, label %cleanup.done, !dbg !31

cleanup.action:                                   ; preds = %lor.end
  call void @llvm.lifetime.end.p0(i64 1, ptr %ref.tmp5) #15, !dbg !31
  br label %cleanup.done, !dbg !31

cleanup.done:                                     ; preds = %cleanup.action, %lor.end
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp) #15, !dbg !31
  br i1 %2, label %if.then, label %if.end, !dbg !31

if.then:                                          ; preds = %cleanup.done
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp8) #15, !dbg !32
  %_M_t = getelementptr inbounds %"class.std::map", ptr %this1, i32 0, i32 0, !dbg !32
  call void @_ZNSt23_Rb_tree_const_iteratorISt4pairIKiP5ScoreEEC2ERKSt17_Rb_tree_iteratorIS4_E(ptr noundef nonnull align 8 dereferenceable(8) %agg.tmp, ptr noundef nonnull align 8 dereferenceable(8) %__i) #15, !dbg !33
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp9) #15, !dbg !34
  %3 = load ptr, ptr %__k.addr, align 8, !dbg !35
  call void @_ZSt16forward_as_tupleIJiEESt5tupleIJDpOT_EES3_(ptr dead_on_unwind writable sret(%"class.std::tuple") align 8 %ref.tmp9, ptr noundef nonnull align 4 dereferenceable(4) %3) #15, !dbg !34
  call void @llvm.lifetime.start.p0(i64 1, ptr %ref.tmp10) #15, !dbg !36
  %coerce.dive11 = getelementptr inbounds %"struct.std::_Rb_tree_const_iterator", ptr %agg.tmp, i32 0, i32 0, !dbg !37
  %4 = load ptr, ptr %coerce.dive11, align 8, !dbg !37
  %call12 = call ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE22_M_emplace_hint_uniqueIJRKSt21piecewise_construct_tSt5tupleIJOiEESF_IJEEEEESt17_Rb_tree_iteratorIS4_ESt23_Rb_tree_const_iteratorIS4_EDpOT_(ptr noundef nonnull align 8 dereferenceable(48) %_M_t, ptr %4, ptr noundef nonnull align 1 dereferenceable(1) @_ZSt19piecewise_construct, ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp9, ptr noundef nonnull align 1 dereferenceable(1) %ref.tmp10), !dbg !37
  %coerce.dive13 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %ref.tmp8, i32 0, i32 0, !dbg !37
  store ptr %call12, ptr %coerce.dive13, align 8, !dbg !37
  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %__i, ptr align 8 %ref.tmp8, i64 8, i1 false), !dbg !38
  call void @llvm.lifetime.end.p0(i64 1, ptr %ref.tmp10) #15, !dbg !39
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp9) #15, !dbg !39
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp8) #15, !dbg !39
  br label %if.end, !dbg !39

if.end:                                           ; preds = %if.then, %cleanup.done
  %call14 = call noundef nonnull align 8 dereferenceable(16) ptr @_ZNKSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEEdeEv(ptr noundef nonnull align 8 dereferenceable(8) %__i) #15, !dbg !40
  %second = getelementptr inbounds %"struct.std::pair", ptr %call14, i32 0, i32 1, !dbg !41
  call void @llvm.lifetime.end.p0(i64 8, ptr %__i) #15, !dbg !42
  ret ptr %second, !dbg !43
}

; Function Attrs: nocallback nofree nosync nounwind willreturn memory(argmem: readwrite)
declare void @llvm.lifetime.start.p0(i64 immarg, ptr nocapture) #1

; Function Attrs: nocallback nofree nosync nounwind willreturn memory(argmem: readwrite)
declare void @llvm.lifetime.end.p0(i64 immarg, ptr nocapture) #1

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z9add_limitR6ServerP5Score(ptr noundef nonnull align 8 dereferenceable(96) %s, ptr noundef %limit) #0 !dbg !44 {
entry:
  %s.addr = alloca ptr, align 8
  %limit.addr = alloca ptr, align 8
  %ref.tmp = alloca i32, align 4
  store ptr %s, ptr %s.addr, align 8
  store ptr %limit, ptr %limit.addr, align 8
  %0 = load ptr, ptr %limit.addr, align 8, !dbg !45
  %1 = load ptr, ptr %s.addr, align 8, !dbg !46
  %limits = getelementptr inbounds %struct.Server, ptr %1, i32 0, i32 1, !dbg !47
  call void @llvm.lifetime.start.p0(i64 4, ptr %ref.tmp) #15, !dbg !48
  store i32 1, ptr %ref.tmp, align 4, !dbg !48
  %call = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEEixEOi(ptr noundef nonnull align 8 dereferenceable(48) %limits, ptr noundef nonnull align 4 dereferenceable(4) %ref.tmp), !dbg !46
  store ptr %0, ptr %call, align 8, !dbg !49
  call void @llvm.lifetime.end.p0(i64 4, ptr %ref.tmp) #15, !dbg !46
  ret void, !dbg !50
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z15may_write_scoreR6Server(ptr noundef nonnull align 8 dereferenceable(96) %s) #0 !dbg !51 {
entry:
  %s.addr = alloca ptr, align 8
  %ref.tmp = alloca i32, align 4
  store ptr %s, ptr %s.addr, align 8
  %0 = load ptr, ptr %s.addr, align 8, !dbg !52
  %scores = getelementptr inbounds %struct.Server, ptr %0, i32 0, i32 0, !dbg !53
  call void @llvm.lifetime.start.p0(i64 4, ptr %ref.tmp) #15, !dbg !54
  store i32 1, ptr %ref.tmp, align 4, !dbg !54
  %call = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEEixEOi(ptr noundef nonnull align 8 dereferenceable(48) %scores, ptr noundef nonnull align 4 dereferenceable(4) %ref.tmp), !dbg !52
  %1 = load ptr, ptr %call, align 8, !dbg !52
  %points = getelementptr inbounds %struct.Score, ptr %1, i32 0, i32 0, !dbg !55
  store i32 1, ptr %points, align 4, !dbg !56
  call void @llvm.lifetime.end.p0(i64 4, ptr %ref.tmp) #15, !dbg !52
  ret void, !dbg !57
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z17other_write_limitR6Server(ptr noundef nonnull align 8 dereferenceable(96) %s) #0 !dbg !58 {
entry:
  %s.addr = alloca ptr, align 8
  %ref.tmp = alloca i32, align 4
  store ptr %s, ptr %s.addr, align 8
  %0 = load ptr, ptr %s.addr, align 8, !dbg !59
  %limits = getelementptr inbounds %struct.Server, ptr %0, i32 0, i32 1, !dbg !60
  call void @llvm.lifetime.start.p0(i64 4, ptr %ref.tmp) #15, !dbg !61
  store i32 1, ptr %ref.tmp, align 4, !dbg !61
  %call = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEEixEOi(ptr noundef nonnull align 8 dereferenceable(48) %limits, ptr noundef nonnull align 4 dereferenceable(4) %ref.tmp), !dbg !59
  %1 = load ptr, ptr %call, align 8, !dbg !59
  %points = getelementptr inbounds %struct.Score, ptr %1, i32 0, i32 0, !dbg !62
  store i32 1, ptr %points, align 4, !dbg !63
  call void @llvm.lifetime.end.p0(i64 4, ptr %ref.tmp) #15, !dbg !59
  ret void, !dbg !64
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z14may_leave_textP5Namedi(ptr noundef %n, i32 noundef %k) #0 !dbg !65 {
entry:
  %n.addr = alloca ptr, align 8
  %k.addr = alloca i32, align 4
  store ptr %n, ptr %n.addr, align 8
  store i32 %k, ptr %k.addr, align 4
  %0 = load ptr, ptr %n.addr, align 8, !dbg !66
  %name = getelementptr inbounds %struct.Named, ptr %0, i32 0, i32 0, !dbg !67
  %1 = load i32, ptr %k.addr, align 4, !dbg !68
  %conv = sext i32 %1 to i64, !dbg !68
  %call = call noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEixEm(ptr noundef nonnull align 8 dereferenceable(32) %name, i64 noundef %conv), !dbg !66
  store i8 120, ptr %call, align 1, !dbg !69
  ret void, !dbg !70
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEixEm(ptr noundef nonnull align 8 dereferenceable(32) %this, i64 noundef %__pos) #0 comdat align 2 !dbg !71 {
entry:
  %this.addr = alloca ptr, align 8
  %__pos.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__pos, ptr %__pos.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  br label %do.body, !dbg !73

do.body:                                          ; preds = %entry
  br label %do.end, !dbg !73

do.end:                                           ; preds = %do.body
  %call = call noundef ptr @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_M_dataEv(ptr noundef nonnull align 8 dereferenceable(32) %this1), !dbg !74
  %0 = load i64, ptr %__pos.addr, align 8, !dbg !75
  %arrayidx = getelementptr inbounds i8, ptr %call, i64 %0, !dbg !74
  ret ptr %arrayidx, !dbg !76
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z16other_leave_textP6Taggedi(ptr noundef %t, i32 noundef %k) #0 !dbg !77 {
entry:
  %t.addr = alloca ptr, align 8
  %k.addr = alloca i32, align 4
  store ptr %t, ptr %t.addr, align 8
  store i32 %k, ptr %k.addr, align 4
  %0 = load ptr, ptr %t.addr, align 8, !dbg !78
  %name = getelementptr inbounds %struct.Tagged, ptr %0, i32 0, i32 0, !dbg !79
  %1 = load i32, ptr %k.addr, align 4, !dbg !80
  %conv = sext i32 %1 to i64, !dbg !80
  %call = call noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEixEm(ptr noundef nonnull align 8 dereferenceable(32) %name, i64 noundef %conv), !dbg !78
  store i8 120, ptr %call, align 1, !dbg !81
  ret void, !dbg !82
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z9may_countP5Named(ptr noundef %n) #2 !dbg !83 {
entry:
  %n.addr = alloca ptr, align 8
  store ptr %n, ptr %n.addr, align 8
  %0 = load ptr, ptr %n.addr, align 8, !dbg !84
  %hits = getelementptr inbounds %struct.Named, ptr %0, i32 0, i32 1, !dbg !85
  store i32 1, ptr %hits, align 8, !dbg !86
  ret void, !dbg !87
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z11may_releasePNSt3pmr15memory_resourceEP5Score(ptr noundef %memory, ptr noundef %s) #0 !dbg !88 {
entry:
  %memory.addr = alloca ptr, align 8
  %s.addr = alloca ptr, align 8
  store ptr %memory, ptr %memory.addr, align 8
  store ptr %s, ptr %s.addr, align 8
  %0 = load ptr, ptr %memory.addr, align 8, !dbg !89
  %1 = load ptr, ptr %s.addr, align 8, !dbg !90
  call void @_ZNSt3pmr15memory_resource10deallocateEPvmm(ptr noundef nonnull align 8 dereferenceable(8) %0, ptr noundef %1, i64 noundef 4, i64 noundef 16), !dbg !91
  ret void, !dbg !92
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNSt3pmr15memory_resource10deallocateEPvmm(ptr noundef nonnull align 8 dereferenceable(8) %this, ptr noundef nonnull %__p, i64 noundef %__bytes, i64 noundef %__alignment) #0 comdat align 2 !dbg !93 {
entry:
  %this.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__bytes.addr = alloca i64, align 8
  %__alignment.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store i64 %__bytes, ptr %__bytes.addr, align 8
  store i64 %__alignment, ptr %__alignment.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !95
  %1 = load i64, ptr %__bytes.addr, align 8, !dbg !96
  %2 = load i64, ptr %__alignment.addr, align 8, !dbg !97
  %vtable = load ptr, ptr %this1, align 8, !dbg !98
  %vfn = getelementptr inbounds ptr, ptr %vtable, i64 3, !dbg !98
  %3 = load ptr, ptr %vfn, align 8, !dbg !98
  call void %3(ptr noundef nonnull align 8 dereferenceable(8) %this1, ptr noundef %0, i64 noundef %1, i64 noundef %2), !dbg !98
  ret void, !dbg !99
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z19other_calls_nothingPi(ptr noundef %n) #0 !dbg !100 {
entry:
  %n.addr = alloca ptr, align 8
  store ptr %n, ptr %n.addr, align 8
  %0 = load ptr, ptr @never_set, align 8, !dbg !101
  %1 = load ptr, ptr %n.addr, align 8, !dbg !102
  call void %0(ptr noundef %1), !dbg !101
  ret void, !dbg !103
}

; Function Attrs: mustprogress noinline norecurse uwtable
define dso_local noundef i32 @main(i32 noundef %argc, ptr noundef %0) #3 personality ptr @__gxx_personality_v0 !dbg !104 {
entry:
  %retval = alloca i32, align 4
  %argc.addr = alloca i32, align 4
  %.addr = alloca ptr, align 8
  %server = alloca %struct.Server, align 8
  %score = alloca ptr, align 8
  %exn.slot = alloca ptr, align 8
  %ehselector.slot = alloca i32, align 4
  %limit = alloca ptr, align 8
  %named = alloca %struct.Named, align 8
  %tagged = alloca %struct.Tagged, align 8
  %released = alloca %struct.Score, align 4
  %setting = alloca %struct.Setting, align 8
  %number = alloca i32, align 4
  store i32 0, ptr %retval, align 4
  store i32 %argc, ptr %argc.addr, align 4
  store ptr %0, ptr %.addr, align 8
  call void @llvm.lifetime.start.p0(i64 96, ptr %server) #15, !dbg !105
  call void @_ZN6ServerC2Ev(ptr noundef nonnull align 8 dereferenceable(96) %server) #15, !dbg !106
  call void @llvm.lifetime.start.p0(i64 8, ptr %score) #15, !dbg !107
  %call = invoke noalias noundef nonnull ptr @_Znwm(i64 noundef 4) #16
          to label %invoke.cont unwind label %lpad, !dbg !108

invoke.cont:                                      ; preds = %entry
  call void @_ZN5ScoreC2Ev(ptr noundef nonnull align 4 dereferenceable(4) %call) #15, !dbg !109
  store ptr %call, ptr %score, align 8, !dbg !110
  call void @llvm.lifetime.start.p0(i64 8, ptr %limit) #15, !dbg !107
  %call3 = invoke noalias noundef nonnull ptr @_Znwm(i64 noundef 4) #16
          to label %invoke.cont2 unwind label %lpad1, !dbg !111

invoke.cont2:                                     ; preds = %invoke.cont
  call void @_ZN5ScoreC2Ev(ptr noundef nonnull align 4 dereferenceable(4) %call3) #15, !dbg !112
  store ptr %call3, ptr %limit, align 8, !dbg !113
  %1 = load ptr, ptr %score, align 8, !dbg !114
  invoke void @_Z9add_scoreR6ServerP5Score(ptr noundef nonnull align 8 dereferenceable(96) %server, ptr noundef %1)
          to label %invoke.cont4 unwind label %lpad1, !dbg !115

invoke.cont4:                                     ; preds = %invoke.cont2
  %2 = load ptr, ptr %limit, align 8, !dbg !116
  invoke void @_Z9add_limitR6ServerP5Score(ptr noundef nonnull align 8 dereferenceable(96) %server, ptr noundef %2)
          to label %invoke.cont5 unwind label %lpad1, !dbg !117

invoke.cont5:                                     ; preds = %invoke.cont4
  invoke void @_Z15may_write_scoreR6Server(ptr noundef nonnull align 8 dereferenceable(96) %server)
          to label %invoke.cont6 unwind label %lpad1, !dbg !118

invoke.cont6:                                     ; preds = %invoke.cont5
  invoke void @_Z17other_write_limitR6Server(ptr noundef nonnull align 8 dereferenceable(96) %server)
          to label %invoke.cont7 unwind label %lpad1, !dbg !119

invoke.cont7:                                     ; preds = %invoke.cont6
  call void @llvm.lifetime.start.p0(i64 40, ptr %named) #15, !dbg !120
  call void @_ZN5NamedC2Ev(ptr noundef nonnull align 8 dereferenceable(36) %named) #15, !dbg !121
  call void @llvm.lifetime.start.p0(i64 40, ptr %tagged) #15, !dbg !122
  call void @_ZN6TaggedC2Ev(ptr noundef nonnull align 8 dereferenceable(36) %tagged) #15, !dbg !123
  %3 = load i32, ptr %argc.addr, align 4, !dbg !124
  invoke void @_Z14may_leave_textP5Namedi(ptr noundef %named, i32 noundef %3)
          to label %invoke.cont9 unwind label %lpad8, !dbg !125

invoke.cont9:                                     ; preds = %invoke.cont7
  %4 = load i32, ptr %argc.addr, align 4, !dbg !126
  invoke void @_Z16other_leave_textP6Taggedi(ptr noundef %tagged, i32 noundef %4)
          to label %invoke.cont10 unwind label %lpad8, !dbg !127

invoke.cont10:                                    ; preds = %invoke.cont9
  call void @_Z9may_countP5Named(ptr noundef %named), !dbg !128
  call void @llvm.lifetime.start.p0(i64 4, ptr %released) #15, !dbg !129
  call void @_ZN5ScoreC2Ev(ptr noundef nonnull align 4 dereferenceable(4) %released) #15, !dbg !130
  %call11 = call noundef nonnull ptr @_ZNSt3pmr19new_delete_resourceEv() #17, !dbg !131
  invoke void @_Z11may_releasePNSt3pmr15memory_resourceEP5Score(ptr noundef %call11, ptr noundef %released)
          to label %invoke.cont13 unwind label %lpad12, !dbg !132

invoke.cont13:                                    ; preds = %invoke.cont10
  call void @llvm.lifetime.start.p0(i64 8, ptr %setting) #15, !dbg !133
  call void @_ZN7SettingC2Ev(ptr noundef nonnull align 8 dereferenceable(8) %setting) #15, !dbg !134
  call void @llvm.lifetime.start.p0(i64 4, ptr %number) #15, !dbg !135
  %value = getelementptr inbounds %struct.Setting, ptr %setting, i32 0, i32 0, !dbg !136
  %5 = load i64, ptr %value, align 8, !dbg !136
  %conv = trunc i64 %5 to i32, !dbg !137
  store i32 %conv, ptr %number, align 4, !dbg !138
  invoke void @_Z19other_calls_nothingPi(ptr noundef %number)
          to label %invoke.cont15 unwind label %lpad14, !dbg !139

invoke.cont15:                                    ; preds = %invoke.cont13
  %6 = load i32, ptr %number, align 4, !dbg !140
  store i32 %6, ptr %retval, align 4, !dbg !141
  call void @llvm.lifetime.end.p0(i64 4, ptr %number) #15, !dbg !142
  call void @llvm.lifetime.end.p0(i64 8, ptr %setting) #15, !dbg !142
  call void @llvm.lifetime.end.p0(i64 4, ptr %released) #15, !dbg !142
  call void @_ZN6TaggedD2Ev(ptr noundef nonnull align 8 dereferenceable(36) %tagged) #15, !dbg !142
  call void @llvm.lifetime.end.p0(i64 40, ptr %tagged) #15, !dbg !142
  call void @_ZN5NamedD2Ev(ptr noundef nonnull align 8 dereferenceable(36) %named) #15, !dbg !142
  call void @llvm.lifetime.end.p0(i64 40, ptr %named) #15, !dbg !142
  call void @llvm.lifetime.end.p0(i64 8, ptr %limit) #15, !dbg !142
  call void @llvm.lifetime.end.p0(i64 8, ptr %score) #15, !dbg !142
  call void @_ZN6ServerD2Ev(ptr noundef nonnull align 8 dereferenceable(96) %server) #15, !dbg !142
  call void @llvm.lifetime.end.p0(i64 96, ptr %server) #15, !dbg !142
  %7 = load i32, ptr %retval, align 4, !dbg !142
  ret i32 %7, !dbg !142

lpad:                                             ; preds = %entry
  %8 = landingpad { ptr, i32 }
          cleanup, !dbg !142
  %9 = extractvalue { ptr, i32 } %8, 0, !dbg !142
  store ptr %9, ptr %exn.slot, align 8, !dbg !142
  %10 = extractvalue { ptr, i32 } %8, 1, !dbg !142
  store i32 %10, ptr %ehselector.slot, align 4, !dbg !142
  br label %ehcleanup21, !dbg !142

lpad1:                                            ; preds = %invoke.cont6, %invoke.cont5, %invoke.cont4, %invoke.cont2, %invoke.cont
  %11 = landingpad { ptr, i32 }
          cleanup, !dbg !142
  %12 = extractvalue { ptr, i32 } %11, 0, !dbg !142
  store ptr %12, ptr %exn.slot, align 8, !dbg !142
  %13 = extractvalue { ptr, i32 } %11, 1, !dbg !142
  store i32 %13, ptr %ehselector.slot, align 4, !dbg !142
  br label %ehcleanup20, !dbg !142

lpad8:                                            ; preds = %invoke.cont9, %invoke.cont7
  %14 = landingpad { ptr, i32 }
          cleanup, !dbg !142
  %15 = extractvalue { ptr, i32 } %14, 0, !dbg !142
  store ptr %15, ptr %exn.slot, align 8, !dbg !142
  %16 = extractvalue { ptr, i32 } %14, 1, !dbg !142
  store i32 %16, ptr %ehselector.slot, align 4, !dbg !142
  br label %ehcleanup16, !dbg !142

lpad12:                                           ; preds = %invoke.cont10
  %17 = landingpad { ptr, i32 }
          cleanup, !dbg !142
  %18 = extractvalue { ptr, i32 } %17, 0, !dbg !142
  store ptr %18, ptr %exn.slot, align 8, !dbg !142
  %19 = extractvalue { ptr, i32 } %17, 1, !dbg !142
  store i32 %19, ptr %ehselector.slot, align 4, !dbg !142
  br label %ehcleanup, !dbg !142

lpad14:                                           ; preds = %invoke.cont13
  %20 = landingpad { ptr, i32 }
          cleanup, !dbg !142
  %21 = extractvalue { ptr, i32 } %20, 0, !dbg !142
  store ptr %21, ptr %exn.slot, align 8, !dbg !142
  %22 = extractvalue { ptr, i32 } %20, 1, !dbg !142
  store i32 %22, ptr %ehselector.slot, align 4, !dbg !142
  call void @llvm.lifetime.end.p0(i64 4, ptr %number) #15, !dbg !142
  call void @llvm.lifetime.end.p0(i64 8, ptr %setting) #15, !dbg !142
  br label %ehcleanup, !dbg !142

ehcleanup:                                        ; preds = %lpad14, %lpad12
  call void @llvm.lifetime.end.p0(i64 4, ptr %released) #15, !dbg !142
  br label %ehcleanup16, !dbg !142

ehcleanup16:                                      ; preds = %ehcleanup, %lpad8
  call void @_ZN6TaggedD2Ev(ptr noundef nonnull align 8 dereferenceable(36) %tagged) #15, !dbg !142
  call void @llvm.lifetime.end.p0(i64 40, ptr %tagged) #15, !dbg !142
  call void @_ZN5NamedD2Ev(ptr noundef nonnull align 8 dereferenceable(36) %named) #15, !dbg !142
  call void @llvm.lifetime.end.p0(i64 40, ptr %named) #15, !dbg !142
  br label %ehcleanup20, !dbg !142

ehcleanup20:                                      ; preds = %ehcleanup16, %lpad1
  call void @llvm.lifetime.end.p0(i64 8, ptr %limit) #15, !dbg !142
  br label %ehcleanup21, !dbg !142

ehcleanup21:                                      ; preds = %ehcleanup20, %lpad
  call void @llvm.lifetime.end.p0(i64 8, ptr %score) #15, !dbg !142
  call void @_ZN6ServerD2Ev(ptr noundef nonnull align 8 dereferenceable(96) %server) #15, !dbg !142
  call void @llvm.lifetime.end.p0(i64 96, ptr %server) #15, !dbg !142
  br label %eh.resume, !dbg !142

eh.resume:                                        ; preds = %ehcleanup21
  %exn = load ptr, ptr %exn.slot, align 8, !dbg !142
  %sel = load i32, ptr %ehselector.slot, align 4, !dbg !142
  %lpad.val = insertvalue { ptr, i32 } poison, ptr %exn, 0, !dbg !142
  %lpad.val24 = insertvalue { ptr, i32 } %lpad.val, i32 %sel, 1, !dbg !142
  resume { ptr, i32 } %lpad.val24, !dbg !142
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN6ServerC2Ev(ptr noundef nonnull align 8 dereferenceable(96) %this) unnamed_addr #2 comdat align 2 !dbg !143 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %scores = getelementptr inbounds %struct.Server, ptr %this1, i32 0, i32 0, !dbg !144
  call void @_ZNSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEEC2Ev(ptr noundef nonnull align 8 dereferenceable(48) %scores) #15, !dbg !144
  %limits = getelementptr inbounds %struct.Server, ptr %this1, i32 0, i32 1, !dbg !144
  call void @_ZNSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEEC2Ev(ptr noundef nonnull align 8 dereferenceable(48) %limits) #15, !dbg !144
  ret void, !dbg !144
}

; Function Attrs: nobuiltin allocsize(0)
declare noundef nonnull ptr @_Znwm(i64 noundef) #4

declare i32 @__gxx_personality_v0(...)

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN5ScoreC2Ev(ptr noundef nonnull align 4 dereferenceable(4) %this) unnamed_addr #2 comdat align 2 !dbg !145 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %points = getelementptr inbounds %struct.Score, ptr %this1, i32 0, i32 0, !dbg !146
  store i32 0, ptr %points, align 4, !dbg !146
  ret void, !dbg !147
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN5NamedC2Ev(ptr noundef nonnull align 8 dereferenceable(36) %this) unnamed_addr #2 comdat align 2 !dbg !148 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %name = getelementptr inbounds %struct.Named, ptr %this1, i32 0, i32 0, !dbg !149
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #15, !dbg !149
  %hits = getelementptr inbounds %struct.Named, ptr %this1, i32 0, i32 1, !dbg !150
  store i32 0, ptr %hits, align 8, !dbg !150
  ret void, !dbg !149
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN6TaggedC2Ev(ptr noundef nonnull align 8 dereferenceable(36) %this) unnamed_addr #2 comdat align 2 !dbg !151 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %name = getelementptr inbounds %struct.Tagged, ptr %this1, i32 0, i32 0, !dbg !152
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #15, !dbg !152
  %hits = getelementptr inbounds %struct.Tagged, ptr %this1, i32 0, i32 1, !dbg !153
  store i32 0, ptr %hits, align 8, !dbg !153
  ret void, !dbg !152
}

; Function Attrs: nounwind willreturn memory(none)
declare noundef nonnull ptr @_ZNSt3pmr19new_delete_resourceEv() #5

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7SettingC2Ev(ptr noundef nonnull align 8 dereferenceable(8) %this) unnamed_addr #2 comdat align 2 !dbg !154 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %value = getelementptr inbounds %struct.Setting, ptr %this1, i32 0, i32 0, !dbg !155
  store i64 0, ptr %value, align 8, !dbg !155
  ret void, !dbg !156
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN6TaggedD2Ev(ptr noundef nonnull align 8 dereferenceable(36) %this) unnamed_addr #2 comdat align 2 !dbg !157 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %name = getelementptr inbounds %struct.Tagged, ptr %this1, i32 0, i32 0, !dbg !158
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #15, !dbg !158
  ret void, !dbg !158
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN5NamedD2Ev(ptr noundef nonnull align 8 dereferenceable(36) %this) unnamed_addr #2 comdat align 2 !dbg !159 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %name = getelementptr inbounds %struct.Named, ptr %this1, i32 0, i32 0, !dbg !160
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #15, !dbg !160
  ret void, !dbg !160
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN6ServerD2Ev(ptr noundef nonnull align 8 dereferenceable(96) %this) unnamed_addr #2 comdat align 2 !dbg !161 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %limits = getelementptr inbounds %struct.Server, ptr %this1, i32 0, i32 1, !dbg !162
  call void @_ZNSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEED2Ev(ptr noundef nonnull align 8 dereferenceable(48) %limits) #15, !dbg !162
  %scores = getelementptr inbounds %struct.Server, ptr %this1, i32 0, i32 0, !dbg !162
  call void @_ZNSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEED2Ev(ptr noundef nonnull align 8 dereferenceable(48) %scores) #15, !dbg !162
  ret void, !dbg !162
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_M_dataEv(ptr noundef nonnull align 8 dereferenceable(32) %this) #2 comdat align 2 !dbg !163 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_dataplus = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 0, !dbg !164
  %_M_p = getelementptr inbounds %"struct.std::__cxx11::basic_string<char>::_Alloc_hider", ptr %_M_dataplus, i32 0, i32 0, !dbg !165
  %0 = load ptr, ptr %_M_p, align 8, !dbg !165
  ret ptr %0, !dbg !166
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEEC2Ev(ptr noundef nonnull align 8 dereferenceable(48) %this) unnamed_addr #2 comdat align 2 !dbg !167 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_t = getelementptr inbounds %"class.std::map", ptr %this1, i32 0, i32 0, !dbg !168
  call void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EEC2Ev(ptr noundef nonnull align 8 dereferenceable(48) %_M_t) #15, !dbg !168
  ret void, !dbg !169
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EEC2Ev(ptr noundef nonnull align 8 dereferenceable(48) %this) unnamed_addr #2 comdat align 2 !dbg !170 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !172
  call void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE13_Rb_tree_implIS8_Lb1EEC2Ev(ptr noundef nonnull align 8 dereferenceable(48) %_M_impl) #15, !dbg !172
  ret void, !dbg !173
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE13_Rb_tree_implIS8_Lb1EEC2Ev(ptr noundef nonnull align 8 dereferenceable(48) %this) unnamed_addr #2 comdat align 2 !dbg !174 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @_ZNSaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this1) #15, !dbg !175
  call void @_ZNSt20_Rb_tree_key_compareISt4lessIiEEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this1) #15, !dbg !176
  %0 = getelementptr inbounds i8, ptr %this1, i64 8, !dbg !177
  call void @_ZNSt15_Rb_tree_headerC2Ev(ptr noundef nonnull align 8 dereferenceable(40) %0) #15, !dbg !176
  ret void, !dbg !178
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local void @_ZNSaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this) unnamed_addr #6 comdat align 2 !dbg !179 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @_ZNSt15__new_allocatorISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this1) #15, !dbg !181
  ret void, !dbg !182
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt20_Rb_tree_key_compareISt4lessIiEEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this) unnamed_addr #2 comdat align 2 !dbg !183 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_key_compare = getelementptr inbounds %"struct.std::_Rb_tree_key_compare", ptr %this1, i32 0, i32 0, !dbg !184
  ret void, !dbg !185
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt15_Rb_tree_headerC2Ev(ptr noundef nonnull align 8 dereferenceable(40) %this) unnamed_addr #2 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !186 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_header = getelementptr inbounds %"struct.std::_Rb_tree_header", ptr %this1, i32 0, i32 0, !dbg !187
  %_M_header2 = getelementptr inbounds %"struct.std::_Rb_tree_header", ptr %this1, i32 0, i32 0, !dbg !188
  %_M_color = getelementptr inbounds %"struct.std::_Rb_tree_node_base", ptr %_M_header2, i32 0, i32 0, !dbg !189
  store i32 0, ptr %_M_color, align 8, !dbg !190
  invoke void @_ZNSt15_Rb_tree_header8_M_resetEv(ptr noundef nonnull align 8 dereferenceable(40) %this1)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !191

invoke.cont:                                      ; preds = %entry
  ret void, !dbg !192

terminate.lpad:                                   ; preds = %entry
  %0 = landingpad { ptr, i32 }
          catch ptr null, !dbg !191
  %1 = extractvalue { ptr, i32 } %0, 0, !dbg !191
  call void @__clang_call_terminate(ptr %1) #18, !dbg !191
  unreachable, !dbg !191
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local void @_ZNSt15__new_allocatorISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this) unnamed_addr #6 comdat align 2 !dbg !193 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  ret void, !dbg !195
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt15_Rb_tree_header8_M_resetEv(ptr noundef nonnull align 8 dereferenceable(40) %this) #2 comdat align 2 !dbg !196 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_header = getelementptr inbounds %"struct.std::_Rb_tree_header", ptr %this1, i32 0, i32 0, !dbg !197
  %_M_parent = getelementptr inbounds %"struct.std::_Rb_tree_node_base", ptr %_M_header, i32 0, i32 1, !dbg !198
  store ptr null, ptr %_M_parent, align 8, !dbg !199
  %_M_header2 = getelementptr inbounds %"struct.std::_Rb_tree_header", ptr %this1, i32 0, i32 0, !dbg !200
  %_M_header3 = getelementptr inbounds %"struct.std::_Rb_tree_header", ptr %this1, i32 0, i32 0, !dbg !201
  %_M_left = getelementptr inbounds %"struct.std::_Rb_tree_node_base", ptr %_M_header3, i32 0, i32 2, !dbg !202
  store ptr %_M_header2, ptr %_M_left, align 8, !dbg !203
  %_M_header4 = getelementptr inbounds %"struct.std::_Rb_tree_header", ptr %this1, i32 0, i32 0, !dbg !204
  %_M_header5 = getelementptr inbounds %"struct.std::_Rb_tree_header", ptr %this1, i32 0, i32 0, !dbg !205
  %_M_right = getelementptr inbounds %"struct.std::_Rb_tree_node_base", ptr %_M_header5, i32 0, i32 3, !dbg !206
  store ptr %_M_header4, ptr %_M_right, align 8, !dbg !207
  %_M_node_count = getelementptr inbounds %"struct.std::_Rb_tree_header", ptr %this1, i32 0, i32 1, !dbg !208
  store i64 0, ptr %_M_node_count, align 8, !dbg !209
  ret void, !dbg !210
}

; Function Attrs: noinline noreturn nounwind uwtable
define linkonce_odr hidden void @__clang_call_terminate(ptr noundef %0) #7 comdat {
  %2 = call ptr @__cxa_begin_catch(ptr %0) #15
  call void @_ZSt9terminatev() #18
  unreachable
}

declare ptr @__cxa_begin_catch(ptr)

declare void @_ZSt9terminatev()

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC2Ev(ptr noundef nonnull align 8 dereferenceable(32) %this) unnamed_addr #2 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !211 {
entry:
  %this.addr = alloca ptr, align 8
  %ref.tmp = alloca %"class.std::allocator.0", align 1
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_dataplus = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 0, !dbg !212
  %call = invoke noundef ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13_M_local_dataEv(ptr noundef nonnull align 8 dereferenceable(32) %this1)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !213

invoke.cont:                                      ; preds = %entry
  call void @llvm.lifetime.start.p0(i64 1, ptr %ref.tmp) #15, !dbg !212
  call void @_ZNSaIcEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %ref.tmp) #15, !dbg !212
  invoke void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE12_Alloc_hiderC2EPcOS3_(ptr noundef nonnull align 8 dereferenceable(8) %_M_dataplus, ptr noundef %call, ptr noundef nonnull align 1 dereferenceable(1) %ref.tmp)
          to label %invoke.cont2 unwind label %terminate.lpad, !dbg !212

invoke.cont2:                                     ; preds = %invoke.cont
  call void @_ZNSaIcED2Ev(ptr noundef nonnull align 1 dereferenceable(1) %ref.tmp) #15, !dbg !212
  call void @llvm.lifetime.end.p0(i64 1, ptr %ref.tmp) #15, !dbg !212
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE17_M_init_local_bufEv(ptr noundef nonnull align 8 dereferenceable(32) %this1) #15, !dbg !214
  invoke void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13_M_set_lengthEm(ptr noundef nonnull align 8 dereferenceable(32) %this1, i64 noundef 0)
          to label %invoke.cont3 unwind label %terminate.lpad, !dbg !215

invoke.cont3:                                     ; preds = %invoke.cont2
  ret void, !dbg !216

terminate.lpad:                                   ; preds = %invoke.cont2, %invoke.cont, %entry
  %0 = landingpad { ptr, i32 }
          catch ptr null, !dbg !213
  %1 = extractvalue { ptr, i32 } %0, 0, !dbg !213
  call void @__clang_call_terminate(ptr %1) #18, !dbg !213
  unreachable, !dbg !213
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13_M_local_dataEv(ptr noundef nonnull align 8 dereferenceable(32) %this) #2 comdat align 2 !dbg !217 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 2, !dbg !218
  %arraydecay = getelementptr inbounds [16 x i8], ptr %0, i64 0, i64 0, !dbg !219
  %call = call noundef ptr @_ZNSt19__ptr_traits_ptr_toIPccLb0EE10pointer_toERc(ptr noundef nonnull align 1 dereferenceable(1) %arraydecay) #15, !dbg !220
  ret ptr %call, !dbg !221
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define available_externally void @_ZNSaIcEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this) unnamed_addr #6 align 2 !dbg !222 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @_ZNSt15__new_allocatorIcEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this1) #15, !dbg !223
  ret void, !dbg !224
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE12_Alloc_hiderC2EPcOS3_(ptr noundef nonnull align 8 dereferenceable(8) %this, ptr noundef %__dat, ptr noundef nonnull align 1 dereferenceable(1) %__a) unnamed_addr #2 comdat align 2 !dbg !225 {
entry:
  %this.addr = alloca ptr, align 8
  %__dat.addr = alloca ptr, align 8
  %__a.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__dat, ptr %__dat.addr, align 8
  store ptr %__a, ptr %__a.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__a.addr, align 8, !dbg !226
  call void @_ZNSaIcEC2ERKS_(ptr noundef nonnull align 1 dereferenceable(1) %this1, ptr noundef nonnull align 1 dereferenceable(1) %0) #15, !dbg !227
  %_M_p = getelementptr inbounds %"struct.std::__cxx11::basic_string<char>::_Alloc_hider", ptr %this1, i32 0, i32 0, !dbg !228
  %1 = load ptr, ptr %__dat.addr, align 8, !dbg !229
  store ptr %1, ptr %_M_p, align 8, !dbg !228
  ret void, !dbg !230
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define available_externally void @_ZNSaIcED2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this) unnamed_addr #6 align 2 !dbg !231 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  ret void, !dbg !232
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE17_M_init_local_bufEv(ptr noundef nonnull align 8 dereferenceable(32) %this) #6 comdat align 2 !dbg !233 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  ret void, !dbg !234
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13_M_set_lengthEm(ptr noundef nonnull align 8 dereferenceable(32) %this, i64 noundef %__n) #0 comdat align 2 !dbg !235 {
entry:
  %this.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  %ref.tmp = alloca i8, align 1
  store ptr %this, ptr %this.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load i64, ptr %__n.addr, align 8, !dbg !236
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_lengthEm(ptr noundef nonnull align 8 dereferenceable(32) %this1, i64 noundef %0), !dbg !237
  %call = call noundef ptr @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_M_dataEv(ptr noundef nonnull align 8 dereferenceable(32) %this1), !dbg !238
  %1 = load i64, ptr %__n.addr, align 8, !dbg !239
  %arrayidx = getelementptr inbounds i8, ptr %call, i64 %1, !dbg !238
  call void @llvm.lifetime.start.p0(i64 1, ptr %ref.tmp) #15, !dbg !240
  store i8 0, ptr %ref.tmp, align 1, !dbg !240
  call void @_ZNSt11char_traitsIcE6assignERcRKc(ptr noundef nonnull align 1 dereferenceable(1) %arrayidx, ptr noundef nonnull align 1 dereferenceable(1) %ref.tmp) #15, !dbg !241
  call void @llvm.lifetime.end.p0(i64 1, ptr %ref.tmp) #15, !dbg !241
  ret void, !dbg !242
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt19__ptr_traits_ptr_toIPccLb0EE10pointer_toERc(ptr noundef nonnull align 1 dereferenceable(1) %__r) #2 comdat align 2 !dbg !243 {
entry:
  %__r.addr = alloca ptr, align 8
  store ptr %__r, ptr %__r.addr, align 8
  %0 = load ptr, ptr %__r.addr, align 8, !dbg !245
  ret ptr %0, !dbg !246
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local void @_ZNSt15__new_allocatorIcEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this) unnamed_addr #6 comdat align 2 !dbg !247 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  ret void, !dbg !248
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define available_externally void @_ZNSaIcEC2ERKS_(ptr noundef nonnull align 1 dereferenceable(1) %this, ptr noundef nonnull align 1 dereferenceable(1) %__a) unnamed_addr #6 align 2 !dbg !249 {
entry:
  %this.addr = alloca ptr, align 8
  %__a.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__a, ptr %__a.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__a.addr, align 8, !dbg !250
  call void @_ZNSt15__new_allocatorIcEC2ERKS0_(ptr noundef nonnull align 1 dereferenceable(1) %this1, ptr noundef nonnull align 1 dereferenceable(1) %0) #15, !dbg !251
  ret void, !dbg !252
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local void @_ZNSt15__new_allocatorIcEC2ERKS0_(ptr noundef nonnull align 1 dereferenceable(1) %this, ptr noundef nonnull align 1 dereferenceable(1) %0) unnamed_addr #6 comdat align 2 !dbg !253 {
entry:
  %this.addr = alloca ptr, align 8
  %.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %0, ptr %.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  ret void, !dbg !254
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_lengthEm(ptr noundef nonnull align 8 dereferenceable(32) %this, i64 noundef %__length) #2 comdat align 2 !dbg !255 {
entry:
  %this.addr = alloca ptr, align 8
  %__length.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__length, ptr %__length.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load i64, ptr %__length.addr, align 8, !dbg !256
  %_M_string_length = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 1, !dbg !257
  store i64 %0, ptr %_M_string_length, align 8, !dbg !258
  ret void, !dbg !259
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt11char_traitsIcE6assignERcRKc(ptr noundef nonnull align 1 dereferenceable(1) %__c1, ptr noundef nonnull align 1 dereferenceable(1) %__c2) #2 comdat align 2 !dbg !260 {
entry:
  %__c1.addr = alloca ptr, align 8
  %__c2.addr = alloca ptr, align 8
  store ptr %__c1, ptr %__c1.addr, align 8
  store ptr %__c2, ptr %__c2.addr, align 8
  %0 = load ptr, ptr %__c2.addr, align 8, !dbg !262
  %1 = load i8, ptr %0, align 1, !dbg !262
  %2 = load ptr, ptr %__c1.addr, align 8, !dbg !263
  store i8 %1, ptr %2, align 1, !dbg !264
  ret void, !dbg !265
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED2Ev(ptr noundef nonnull align 8 dereferenceable(32) %this) unnamed_addr #2 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !266 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  invoke void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE10_M_disposeEv(ptr noundef nonnull align 8 dereferenceable(32) %this1)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !267

invoke.cont:                                      ; preds = %entry
  %_M_dataplus = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 0, !dbg !268
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE12_Alloc_hiderD2Ev(ptr noundef nonnull align 8 dereferenceable(8) %_M_dataplus) #15, !dbg !268
  ret void, !dbg !268

terminate.lpad:                                   ; preds = %entry
  %0 = landingpad { ptr, i32 }
          catch ptr null, !dbg !267
  %1 = extractvalue { ptr, i32 } %0, 0, !dbg !267
  call void @__clang_call_terminate(ptr %1) #18, !dbg !267
  unreachable, !dbg !267
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE10_M_disposeEv(ptr noundef nonnull align 8 dereferenceable(32) %this) #0 comdat align 2 !dbg !269 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef zeroext i1 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE11_M_is_localEv(ptr noundef nonnull align 8 dereferenceable(32) %this1), !dbg !270
  br i1 %call, label %if.end, label %if.then, !dbg !271

if.then:                                          ; preds = %entry
  %0 = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 2, !dbg !272
  %1 = load i64, ptr %0, align 8, !dbg !272
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE10_M_destroyEm(ptr noundef nonnull align 8 dereferenceable(32) %this1, i64 noundef %1) #15, !dbg !273
  br label %if.end, !dbg !273

if.end:                                           ; preds = %if.then, %entry
  ret void, !dbg !274
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE12_Alloc_hiderD2Ev(ptr noundef nonnull align 8 dereferenceable(8) %this) unnamed_addr #2 comdat align 2 !dbg !275 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @_ZNSaIcED2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this1) #15, !dbg !276
  ret void, !dbg !276
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef zeroext i1 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE11_M_is_localEv(ptr noundef nonnull align 8 dereferenceable(32) %this) #0 comdat align 2 !dbg !277 {
entry:
  %retval = alloca i1, align 1
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef ptr @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_M_dataEv(ptr noundef nonnull align 8 dereferenceable(32) %this1), !dbg !278
  %call2 = call noundef ptr @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13_M_local_dataEv(ptr noundef nonnull align 8 dereferenceable(32) %this1), !dbg !279
  %cmp = icmp eq ptr %call, %call2, !dbg !280
  br i1 %cmp, label %if.then, label %if.end5, !dbg !278

if.then:                                          ; preds = %entry
  %_M_string_length = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 1, !dbg !281
  %0 = load i64, ptr %_M_string_length, align 8, !dbg !281
  %cmp3 = icmp ugt i64 %0, 15, !dbg !282
  br i1 %cmp3, label %if.then4, label %if.end, !dbg !281

if.then4:                                         ; preds = %if.then
  unreachable, !dbg !283

if.end:                                           ; preds = %if.then
  store i1 true, ptr %retval, align 1, !dbg !284
  br label %return, !dbg !284

if.end5:                                          ; preds = %entry
  store i1 false, ptr %retval, align 1, !dbg !285
  br label %return, !dbg !285

return:                                           ; preds = %if.end5, %if.end
  %1 = load i1, ptr %retval, align 1, !dbg !286
  ret i1 %1, !dbg !286
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE10_M_destroyEm(ptr noundef nonnull align 8 dereferenceable(32) %this, i64 noundef %__size) #2 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !287 {
entry:
  %this.addr = alloca ptr, align 8
  %__size.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__size, ptr %__size.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = invoke noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE16_M_get_allocatorEv(ptr noundef nonnull align 8 dereferenceable(32) %this1)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !288

invoke.cont:                                      ; preds = %entry
  %call2 = call noundef ptr @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_M_dataEv(ptr noundef nonnull align 8 dereferenceable(32) %this1), !dbg !289
  %0 = load i64, ptr %__size.addr, align 8, !dbg !290
  %add = add i64 %0, 1, !dbg !291
  invoke void @_ZNSt16allocator_traitsISaIcEE10deallocateERS0_Pcm(ptr noundef nonnull align 1 dereferenceable(1) %call, ptr noundef %call2, i64 noundef %add)
          to label %invoke.cont3 unwind label %terminate.lpad, !dbg !292

invoke.cont3:                                     ; preds = %invoke.cont
  ret void, !dbg !293

terminate.lpad:                                   ; preds = %invoke.cont, %entry
  %1 = landingpad { ptr, i32 }
          catch ptr null, !dbg !288
  %2 = extractvalue { ptr, i32 } %1, 0, !dbg !288
  call void @__clang_call_terminate(ptr %2) #18, !dbg !288
  unreachable, !dbg !288
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13_M_local_dataEv(ptr noundef nonnull align 8 dereferenceable(32) %this) #2 comdat align 2 !dbg !294 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 2, !dbg !295
  %arraydecay = getelementptr inbounds [16 x i8], ptr %0, i64 0, i64 0, !dbg !296
  %call = call noundef ptr @_ZNSt19__ptr_traits_ptr_toIPKcS0_Lb0EE10pointer_toERS0_(ptr noundef nonnull align 1 dereferenceable(1) %arraydecay) #15, !dbg !297
  ret ptr %call, !dbg !298
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt19__ptr_traits_ptr_toIPKcS0_Lb0EE10pointer_toERS0_(ptr noundef nonnull align 1 dereferenceable(1) %__r) #2 comdat align 2 !dbg !299 {
entry:
  %__r.addr = alloca ptr, align 8
  store ptr %__r, ptr %__r.addr, align 8
  %0 = load ptr, ptr %__r.addr, align 8, !dbg !300
  ret ptr %0, !dbg !301
}

; Function Attrs: alwaysinline mustprogress uwtable
define linkonce_odr dso_local void @_ZNSt16allocator_traitsISaIcEE10deallocateERS0_Pcm(ptr noundef nonnull align 1 dereferenceable(1) %__a, ptr noundef %__p, i64 noundef %__n) #8 comdat align 2 !dbg !302 {
entry:
  %__a.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %__a, ptr %__a.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %0 = load ptr, ptr %__a.addr, align 8, !dbg !304
  %1 = load ptr, ptr %__p.addr, align 8, !dbg !305
  %2 = load i64, ptr %__n.addr, align 8, !dbg !306
  call void @_ZNSaIcE10deallocateEPcm(ptr noundef nonnull align 1 dereferenceable(1) %0, ptr noundef %1, i64 noundef %2), !dbg !307
  ret void, !dbg !308
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE16_M_get_allocatorEv(ptr noundef nonnull align 8 dereferenceable(32) %this) #2 comdat align 2 !dbg !309 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_dataplus = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 0, !dbg !310
  ret ptr %_M_dataplus, !dbg !311
}

; Function Attrs: alwaysinline mustprogress uwtable
define available_externally void @_ZNSaIcE10deallocateEPcm(ptr noundef nonnull align 1 dereferenceable(1) %this, ptr noundef %__p, i64 noundef %__n) #8 align 2 !dbg !312 {
entry:
  %this.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !313
  %1 = load i64, ptr %__n.addr, align 8, !dbg !314
  call void @_ZNSt15__new_allocatorIcE10deallocateEPcm(ptr noundef nonnull align 1 dereferenceable(1) %this1, ptr noundef %0, i64 noundef %1), !dbg !315
  ret void, !dbg !316
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt15__new_allocatorIcE10deallocateEPcm(ptr noundef nonnull align 1 dereferenceable(1) %this, ptr noundef %__p, i64 noundef %__n) #2 comdat align 2 !dbg !317 {
entry:
  %this.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !318
  call void @_ZdlPv(ptr noundef %0) #19, !dbg !319
  ret void, !dbg !320
}

; Function Attrs: nobuiltin nounwind
declare void @_ZdlPv(ptr noundef) #9

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEED2Ev(ptr noundef nonnull align 8 dereferenceable(48) %this) unnamed_addr #2 comdat align 2 !dbg !321 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_t = getelementptr inbounds %"class.std::map", ptr %this1, i32 0, i32 0, !dbg !322
  call void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EED2Ev(ptr noundef nonnull align 8 dereferenceable(48) %_M_t) #15, !dbg !322
  ret void, !dbg !322
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EED2Ev(ptr noundef nonnull align 8 dereferenceable(48) %this) unnamed_addr #2 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !323 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE8_M_beginEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !324
  invoke void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE8_M_eraseEPSt13_Rb_tree_nodeIS4_E(ptr noundef nonnull align 8 dereferenceable(48) %this1, ptr noundef %call)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !325

invoke.cont:                                      ; preds = %entry
  %_M_impl = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !326
  call void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE13_Rb_tree_implIS8_Lb1EED2Ev(ptr noundef nonnull align 8 dereferenceable(48) %_M_impl) #15, !dbg !326
  ret void, !dbg !326

terminate.lpad:                                   ; preds = %entry
  %0 = landingpad { ptr, i32 }
          catch ptr null, !dbg !325
  %1 = extractvalue { ptr, i32 } %0, 0, !dbg !325
  call void @__clang_call_terminate(ptr %1) #18, !dbg !325
  unreachable, !dbg !325
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE8_M_eraseEPSt13_Rb_tree_nodeIS4_E(ptr noundef nonnull align 8 dereferenceable(48) %this, ptr noundef %__x) #0 comdat align 2 !dbg !327 {
entry:
  %this.addr = alloca ptr, align 8
  %__x.addr = alloca ptr, align 8
  %__y = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__x, ptr %__x.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  br label %while.cond, !dbg !328

while.cond:                                       ; preds = %while.body, %entry
  %0 = load ptr, ptr %__x.addr, align 8, !dbg !329
  %cmp = icmp ne ptr %0, null, !dbg !330
  br i1 %cmp, label %while.body, label %while.end, !dbg !328

while.body:                                       ; preds = %while.cond
  %1 = load ptr, ptr %__x.addr, align 8, !dbg !331
  %call = call noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE8_S_rightEPSt18_Rb_tree_node_base(ptr noundef %1) #15, !dbg !332
  call void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE8_M_eraseEPSt13_Rb_tree_nodeIS4_E(ptr noundef nonnull align 8 dereferenceable(48) %this1, ptr noundef %call), !dbg !333
  call void @llvm.lifetime.start.p0(i64 8, ptr %__y) #15, !dbg !334
  %2 = load ptr, ptr %__x.addr, align 8, !dbg !335
  %call2 = call noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE7_S_leftEPSt18_Rb_tree_node_base(ptr noundef %2) #15, !dbg !336
  store ptr %call2, ptr %__y, align 8, !dbg !337
  %3 = load ptr, ptr %__x.addr, align 8, !dbg !338
  call void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE12_M_drop_nodeEPSt13_Rb_tree_nodeIS4_E(ptr noundef nonnull align 8 dereferenceable(48) %this1, ptr noundef %3) #15, !dbg !339
  %4 = load ptr, ptr %__y, align 8, !dbg !340
  store ptr %4, ptr %__x.addr, align 8, !dbg !341
  call void @llvm.lifetime.end.p0(i64 8, ptr %__y) #15, !dbg !342
  br label %while.cond, !dbg !328, !llvm.loop !343

while.end:                                        ; preds = %while.cond
  ret void, !dbg !345
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE8_M_beginEv(ptr noundef nonnull align 8 dereferenceable(48) %this) #2 comdat align 2 !dbg !346 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef ptr @_ZNKSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE9_M_mbeginEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !347
  ret ptr %call, !dbg !348
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE13_Rb_tree_implIS8_Lb1EED2Ev(ptr noundef nonnull align 8 dereferenceable(48) %this) unnamed_addr #2 comdat align 2 !dbg !349 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @_ZNSaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEED2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this1) #15, !dbg !350
  ret void, !dbg !350
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE8_S_rightEPSt18_Rb_tree_node_base(ptr noundef %__x) #2 comdat align 2 !dbg !351 {
entry:
  %__x.addr = alloca ptr, align 8
  store ptr %__x, ptr %__x.addr, align 8
  %0 = load ptr, ptr %__x.addr, align 8, !dbg !352
  %_M_right = getelementptr inbounds %"struct.std::_Rb_tree_node_base", ptr %0, i32 0, i32 3, !dbg !353
  %1 = load ptr, ptr %_M_right, align 8, !dbg !353
  ret ptr %1, !dbg !354
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE7_S_leftEPSt18_Rb_tree_node_base(ptr noundef %__x) #2 comdat align 2 !dbg !355 {
entry:
  %__x.addr = alloca ptr, align 8
  store ptr %__x, ptr %__x.addr, align 8
  %0 = load ptr, ptr %__x.addr, align 8, !dbg !356
  %_M_left = getelementptr inbounds %"struct.std::_Rb_tree_node_base", ptr %0, i32 0, i32 2, !dbg !357
  %1 = load ptr, ptr %_M_left, align 8, !dbg !357
  ret ptr %1, !dbg !358
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE12_M_drop_nodeEPSt13_Rb_tree_nodeIS4_E(ptr noundef nonnull align 8 dereferenceable(48) %this, ptr noundef %__p) #2 comdat align 2 !dbg !359 {
entry:
  %this.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !360
  call void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE15_M_destroy_nodeEPSt13_Rb_tree_nodeIS4_E(ptr noundef nonnull align 8 dereferenceable(48) %this1, ptr noundef %0) #15, !dbg !361
  %1 = load ptr, ptr %__p.addr, align 8, !dbg !362
  call void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE11_M_put_nodeEPSt13_Rb_tree_nodeIS4_E(ptr noundef nonnull align 8 dereferenceable(48) %this1, ptr noundef %1) #15, !dbg !363
  ret void, !dbg !364
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE15_M_destroy_nodeEPSt13_Rb_tree_nodeIS4_E(ptr noundef nonnull align 8 dereferenceable(48) %this, ptr noundef %__p) #2 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !365 {
entry:
  %this.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE21_M_get_Node_allocatorEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !366
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !367
  %call2 = invoke noundef ptr @_ZNSt13_Rb_tree_nodeISt4pairIKiP5ScoreEE9_M_valptrEv(ptr noundef nonnull align 8 dereferenceable(48) %0)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !368

invoke.cont:                                      ; preds = %entry
  call void @_ZNSt16allocator_traitsISaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEEE7destroyIS5_EEvRS7_PT_(ptr noundef nonnull align 1 dereferenceable(1) %call, ptr noundef %call2) #15, !dbg !369
  %1 = load ptr, ptr %__p.addr, align 8, !dbg !370
  ret void, !dbg !371

terminate.lpad:                                   ; preds = %entry
  %2 = landingpad { ptr, i32 }
          catch ptr null, !dbg !368
  %3 = extractvalue { ptr, i32 } %2, 0, !dbg !368
  call void @__clang_call_terminate(ptr %3) #18, !dbg !368
  unreachable, !dbg !368
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE11_M_put_nodeEPSt13_Rb_tree_nodeIS4_E(ptr noundef nonnull align 8 dereferenceable(48) %this, ptr noundef %__p) #2 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !372 {
entry:
  %this.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE21_M_get_Node_allocatorEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !373
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !374
  invoke void @_ZNSt16allocator_traitsISaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEEE10deallocateERS7_PS6_m(ptr noundef nonnull align 1 dereferenceable(1) %call, ptr noundef %0, i64 noundef 1)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !375

invoke.cont:                                      ; preds = %entry
  ret void, !dbg !376

terminate.lpad:                                   ; preds = %entry
  %1 = landingpad { ptr, i32 }
          catch ptr null, !dbg !375
  %2 = extractvalue { ptr, i32 } %1, 0, !dbg !375
  call void @__clang_call_terminate(ptr %2) #18, !dbg !375
  unreachable, !dbg !375
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local void @_ZNSt16allocator_traitsISaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEEE7destroyIS5_EEvRS7_PT_(ptr noundef nonnull align 1 dereferenceable(1) %__a, ptr noundef %__p) #6 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !377 {
entry:
  %__a.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  store ptr %__a, ptr %__a.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !378
  invoke void @_ZSt10destroy_atISt4pairIKiP5ScoreEEvPT_(ptr noundef %0)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !379

invoke.cont:                                      ; preds = %entry
  ret void, !dbg !380

terminate.lpad:                                   ; preds = %entry
  %1 = landingpad { ptr, i32 }
          catch ptr null, !dbg !379
  %2 = extractvalue { ptr, i32 } %1, 0, !dbg !379
  call void @__clang_call_terminate(ptr %2) #18, !dbg !379
  unreachable, !dbg !379
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE21_M_get_Node_allocatorEv(ptr noundef nonnull align 8 dereferenceable(48) %this) #2 comdat align 2 !dbg !381 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !382
  ret ptr %_M_impl, !dbg !383
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt13_Rb_tree_nodeISt4pairIKiP5ScoreEE9_M_valptrEv(ptr noundef nonnull align 8 dereferenceable(48) %this) #2 comdat align 2 !dbg !384 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_storage = getelementptr inbounds %"struct.std::_Rb_tree_node", ptr %this1, i32 0, i32 1, !dbg !385
  %call = call noundef ptr @_ZN9__gnu_cxx16__aligned_membufISt4pairIKiP5ScoreEE6_M_ptrEv(ptr noundef nonnull align 8 dereferenceable(16) %_M_storage) #15, !dbg !386
  ret ptr %call, !dbg !387
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZSt10destroy_atISt4pairIKiP5ScoreEEvPT_(ptr noundef %__location) #2 comdat !dbg !388 {
entry:
  %__location.addr = alloca ptr, align 8
  store ptr %__location, ptr %__location.addr, align 8
  %0 = load ptr, ptr %__location.addr, align 8, !dbg !390
  ret void, !dbg !391
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZN9__gnu_cxx16__aligned_membufISt4pairIKiP5ScoreEE6_M_ptrEv(ptr noundef nonnull align 8 dereferenceable(16) %this) #2 comdat align 2 !dbg !392 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef ptr @_ZN9__gnu_cxx16__aligned_membufISt4pairIKiP5ScoreEE7_M_addrEv(ptr noundef nonnull align 8 dereferenceable(16) %this1) #15, !dbg !394
  ret ptr %call, !dbg !395
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZN9__gnu_cxx16__aligned_membufISt4pairIKiP5ScoreEE7_M_addrEv(ptr noundef nonnull align 8 dereferenceable(16) %this) #2 comdat align 2 !dbg !396 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_storage = getelementptr inbounds %"struct.__gnu_cxx::__aligned_membuf", ptr %this1, i32 0, i32 0, !dbg !397
  ret ptr %_M_storage, !dbg !398
}

; Function Attrs: alwaysinline mustprogress uwtable
define linkonce_odr dso_local void @_ZNSt16allocator_traitsISaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEEE10deallocateERS7_PS6_m(ptr noundef nonnull align 1 dereferenceable(1) %__a, ptr noundef %__p, i64 noundef %__n) #8 comdat align 2 !dbg !399 {
entry:
  %__a.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %__a, ptr %__a.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %0 = load ptr, ptr %__a.addr, align 8, !dbg !400
  %1 = load ptr, ptr %__p.addr, align 8, !dbg !401
  %2 = load i64, ptr %__n.addr, align 8, !dbg !402
  call void @_ZNSaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEE10deallocateEPS5_m(ptr noundef nonnull align 1 dereferenceable(1) %0, ptr noundef %1, i64 noundef %2), !dbg !403
  ret void, !dbg !404
}

; Function Attrs: alwaysinline mustprogress uwtable
define linkonce_odr dso_local void @_ZNSaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEE10deallocateEPS5_m(ptr noundef nonnull align 1 dereferenceable(1) %this, ptr noundef %__p, i64 noundef %__n) #8 comdat align 2 !dbg !405 {
entry:
  %this.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !406
  %1 = load i64, ptr %__n.addr, align 8, !dbg !407
  call void @_ZNSt15__new_allocatorISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEE10deallocateEPS6_m(ptr noundef nonnull align 1 dereferenceable(1) %this1, ptr noundef %0, i64 noundef %1), !dbg !408
  ret void, !dbg !409
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt15__new_allocatorISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEE10deallocateEPS6_m(ptr noundef nonnull align 1 dereferenceable(1) %this, ptr noundef %__p, i64 noundef %__n) #2 comdat align 2 !dbg !410 {
entry:
  %this.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !411
  call void @_ZdlPv(ptr noundef %0) #19, !dbg !412
  ret void, !dbg !413
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNKSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE9_M_mbeginEv(ptr noundef nonnull align 8 dereferenceable(48) %this) #2 comdat align 2 !dbg !414 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !415
  %add.ptr = getelementptr inbounds i8, ptr %_M_impl, i64 8, !dbg !416
  %_M_header = getelementptr inbounds %"struct.std::_Rb_tree_header", ptr %add.ptr, i32 0, i32 0, !dbg !417
  %_M_parent = getelementptr inbounds %"struct.std::_Rb_tree_node_base", ptr %_M_header, i32 0, i32 1, !dbg !418
  %0 = load ptr, ptr %_M_parent, align 8, !dbg !418
  ret ptr %0, !dbg !419
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local void @_ZNSaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEED2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this) unnamed_addr #6 comdat align 2 !dbg !420 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  ret void, !dbg !421
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local ptr @_ZNSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEE11lower_boundERS5_(ptr noundef nonnull align 8 dereferenceable(48) %this, ptr noundef nonnull align 4 dereferenceable(4) %__x) #0 comdat align 2 !dbg !422 {
entry:
  %retval = alloca %"struct.std::_Rb_tree_iterator", align 8
  %this.addr = alloca ptr, align 8
  %__x.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__x, ptr %__x.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_t = getelementptr inbounds %"class.std::map", ptr %this1, i32 0, i32 0, !dbg !423
  %0 = load ptr, ptr %__x.addr, align 8, !dbg !424
  %call = call ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE11lower_boundERS1_(ptr noundef nonnull align 8 dereferenceable(48) %_M_t, ptr noundef nonnull align 4 dereferenceable(4) %0), !dbg !425
  %coerce.dive = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %retval, i32 0, i32 0, !dbg !425
  store ptr %call, ptr %coerce.dive, align 8, !dbg !425
  %coerce.dive2 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %retval, i32 0, i32 0, !dbg !426
  %1 = load ptr, ptr %coerce.dive2, align 8, !dbg !426
  ret ptr %1, !dbg !426
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef zeroext i1 @_ZSteqRKSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEES7_(ptr noundef nonnull align 8 dereferenceable(8) %__x, ptr noundef nonnull align 8 dereferenceable(8) %__y) #2 comdat !dbg !427 {
entry:
  %__x.addr = alloca ptr, align 8
  %__y.addr = alloca ptr, align 8
  store ptr %__x, ptr %__x.addr, align 8
  store ptr %__y, ptr %__y.addr, align 8
  %0 = load ptr, ptr %__x.addr, align 8, !dbg !428
  %_M_node = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %0, i32 0, i32 0, !dbg !429
  %1 = load ptr, ptr %_M_node, align 8, !dbg !429
  %2 = load ptr, ptr %__y.addr, align 8, !dbg !430
  %_M_node1 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %2, i32 0, i32 0, !dbg !431
  %3 = load ptr, ptr %_M_node1, align 8, !dbg !431
  %cmp = icmp eq ptr %1, %3, !dbg !432
  ret i1 %cmp, !dbg !433
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local ptr @_ZNSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEE3endEv(ptr noundef nonnull align 8 dereferenceable(48) %this) #2 comdat align 2 !dbg !434 {
entry:
  %retval = alloca %"struct.std::_Rb_tree_iterator", align 8
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_t = getelementptr inbounds %"class.std::map", ptr %this1, i32 0, i32 0, !dbg !435
  %call = call ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE3endEv(ptr noundef nonnull align 8 dereferenceable(48) %_M_t) #15, !dbg !436
  %coerce.dive = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %retval, i32 0, i32 0, !dbg !436
  store ptr %call, ptr %coerce.dive, align 8, !dbg !436
  %coerce.dive2 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %retval, i32 0, i32 0, !dbg !437
  %0 = load ptr, ptr %coerce.dive2, align 8, !dbg !437
  ret ptr %0, !dbg !437
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNKSt3mapIiP5ScoreSt4lessIiESaISt4pairIKiS1_EEE8key_compEv(ptr noundef nonnull align 8 dereferenceable(48) %this) #0 comdat align 2 !dbg !438 {
entry:
  %this.addr = alloca ptr, align 8
  %undef.agg.tmp = alloca %"struct.std::less", align 1
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_t = getelementptr inbounds %"class.std::map", ptr %this1, i32 0, i32 0, !dbg !439
  call void @_ZNKSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE8key_compEv(ptr noundef nonnull align 8 dereferenceable(48) %_M_t), !dbg !440
  ret void, !dbg !441
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef zeroext i1 @_ZNKSt4lessIiEclERKiS2_(ptr noundef nonnull align 1 dereferenceable(1) %this, ptr noundef nonnull align 4 dereferenceable(4) %__x, ptr noundef nonnull align 4 dereferenceable(4) %__y) #2 comdat align 2 !dbg !442 {
entry:
  %this.addr = alloca ptr, align 8
  %__x.addr = alloca ptr, align 8
  %__y.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__x, ptr %__x.addr, align 8
  store ptr %__y, ptr %__y.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__x.addr, align 8, !dbg !444
  %1 = load i32, ptr %0, align 4, !dbg !444
  %2 = load ptr, ptr %__y.addr, align 8, !dbg !445
  %3 = load i32, ptr %2, align 4, !dbg !445
  %cmp = icmp slt i32 %1, %3, !dbg !446
  ret i1 %cmp, !dbg !447
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(16) ptr @_ZNKSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEEdeEv(ptr noundef nonnull align 8 dereferenceable(8) %this) #2 comdat align 2 !dbg !448 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_node = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %this1, i32 0, i32 0, !dbg !449
  %0 = load ptr, ptr %_M_node, align 8, !dbg !449
  %call = call noundef ptr @_ZNSt13_Rb_tree_nodeISt4pairIKiP5ScoreEE9_M_valptrEv(ptr noundef nonnull align 8 dereferenceable(48) %0), !dbg !450
  ret ptr %call, !dbg !451
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE22_M_emplace_hint_uniqueIJRKSt21piecewise_construct_tSt5tupleIJOiEESF_IJEEEEESt17_Rb_tree_iteratorIS4_ESt23_Rb_tree_const_iteratorIS4_EDpOT_(ptr noundef nonnull align 8 dereferenceable(48) %this, ptr %__pos.coerce, ptr noundef nonnull align 1 dereferenceable(1) %__args, ptr noundef nonnull align 8 dereferenceable(8) %__args1, ptr noundef nonnull align 1 dereferenceable(1) %__args3) #0 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !452 {
entry:
  %retval = alloca %"struct.std::_Rb_tree_iterator", align 8
  %__pos = alloca %"struct.std::_Rb_tree_const_iterator", align 8
  %this.addr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  %__args.addr2 = alloca ptr, align 8
  %__args.addr4 = alloca ptr, align 8
  %__z = alloca %"struct.std::_Rb_tree<int, std::pair<const int, Score *>, std::_Select1st<std::pair<const int, Score *>>, std::less<int>>::_Auto_node", align 8
  %__res = alloca %"struct.std::pair.4", align 8
  %agg.tmp = alloca %"struct.std::_Rb_tree_const_iterator", align 8
  %exn.slot = alloca ptr, align 8
  %ehselector.slot = alloca i32, align 4
  %agg.tmp9 = alloca %"struct.std::pair.4", align 8
  %cleanup.dest.slot = alloca i32, align 4
  %coerce.dive = getelementptr inbounds %"struct.std::_Rb_tree_const_iterator", ptr %__pos, i32 0, i32 0
  store ptr %__pos.coerce, ptr %coerce.dive, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  store ptr %__args1, ptr %__args.addr2, align 8
  store ptr %__args3, ptr %__args.addr4, align 8
  %this5 = load ptr, ptr %this.addr, align 8
  call void @llvm.lifetime.start.p0(i64 16, ptr %__z) #15, !dbg !453
  %0 = load ptr, ptr %__args.addr, align 8, !dbg !454
  %1 = load ptr, ptr %__args.addr2, align 8, !dbg !454
  %2 = load ptr, ptr %__args.addr4, align 8, !dbg !454
  call void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE10_Auto_nodeC2IJRKSt21piecewise_construct_tSt5tupleIJOiEESG_IJEEEEERSA_DpOT_(ptr noundef nonnull align 8 dereferenceable(16) %__z, ptr noundef nonnull align 8 dereferenceable(48) %this5, ptr noundef nonnull align 1 dereferenceable(1) %0, ptr noundef nonnull align 8 dereferenceable(8) %1, ptr noundef nonnull align 1 dereferenceable(1) %2), !dbg !455
  call void @llvm.lifetime.start.p0(i64 16, ptr %__res) #15, !dbg !456
  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %agg.tmp, ptr align 8 %__pos, i64 8, i1 false), !dbg !457
  %call = invoke noundef nonnull align 4 dereferenceable(4) ptr @_ZNKSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE10_Auto_node6_M_keyEv(ptr noundef nonnull align 8 dereferenceable(16) %__z)
          to label %invoke.cont unwind label %lpad, !dbg !458

invoke.cont:                                      ; preds = %entry
  %coerce.dive6 = getelementptr inbounds %"struct.std::_Rb_tree_const_iterator", ptr %agg.tmp, i32 0, i32 0, !dbg !459
  %3 = load ptr, ptr %coerce.dive6, align 8, !dbg !459
  %call8 = invoke { ptr, ptr } @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE29_M_get_insert_hint_unique_posESt23_Rb_tree_const_iteratorIS4_ERS1_(ptr noundef nonnull align 8 dereferenceable(48) %this5, ptr %3, ptr noundef nonnull align 4 dereferenceable(4) %call)
          to label %invoke.cont7 unwind label %lpad, !dbg !459

invoke.cont7:                                     ; preds = %invoke.cont
  %4 = getelementptr inbounds { ptr, ptr }, ptr %__res, i32 0, i32 0, !dbg !459
  %5 = extractvalue { ptr, ptr } %call8, 0, !dbg !459
  store ptr %5, ptr %4, align 8, !dbg !459
  %6 = getelementptr inbounds { ptr, ptr }, ptr %__res, i32 0, i32 1, !dbg !459
  %7 = extractvalue { ptr, ptr } %call8, 1, !dbg !459
  store ptr %7, ptr %6, align 8, !dbg !459
  %second = getelementptr inbounds %"struct.std::pair.4", ptr %__res, i32 0, i32 1, !dbg !460
  %8 = load ptr, ptr %second, align 8, !dbg !460
  %tobool = icmp ne ptr %8, null, !dbg !461
  br i1 %tobool, label %if.then, label %if.end, !dbg !461

if.then:                                          ; preds = %invoke.cont7
  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %agg.tmp9, ptr align 8 %__res, i64 16, i1 false), !dbg !462
  %9 = getelementptr inbounds { ptr, ptr }, ptr %agg.tmp9, i32 0, i32 0, !dbg !463
  %10 = load ptr, ptr %9, align 8, !dbg !463
  %11 = getelementptr inbounds { ptr, ptr }, ptr %agg.tmp9, i32 0, i32 1, !dbg !463
  %12 = load ptr, ptr %11, align 8, !dbg !463
  %call11 = invoke ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE10_Auto_node9_M_insertES0_IPSt18_Rb_tree_node_baseSD_E(ptr noundef nonnull align 8 dereferenceable(16) %__z, ptr %10, ptr %12)
          to label %invoke.cont10 unwind label %lpad, !dbg !463

invoke.cont10:                                    ; preds = %if.then
  %coerce.dive12 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %retval, i32 0, i32 0, !dbg !463
  store ptr %call11, ptr %coerce.dive12, align 8, !dbg !463
  store i32 1, ptr %cleanup.dest.slot, align 4
  br label %cleanup, !dbg !464

lpad:                                             ; preds = %if.then, %invoke.cont, %entry
  %13 = landingpad { ptr, i32 }
          cleanup, !dbg !465
  %14 = extractvalue { ptr, i32 } %13, 0, !dbg !465
  store ptr %14, ptr %exn.slot, align 8, !dbg !465
  %15 = extractvalue { ptr, i32 } %13, 1, !dbg !465
  store i32 %15, ptr %ehselector.slot, align 4, !dbg !465
  call void @llvm.lifetime.end.p0(i64 16, ptr %__res) #15, !dbg !465
  call void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE10_Auto_nodeD2Ev(ptr noundef nonnull align 8 dereferenceable(16) %__z) #15, !dbg !465
  call void @llvm.lifetime.end.p0(i64 16, ptr %__z) #15, !dbg !465
  br label %eh.resume, !dbg !465

if.end:                                           ; preds = %invoke.cont7
  %first = getelementptr inbounds %"struct.std::pair.4", ptr %__res, i32 0, i32 0, !dbg !466
  %16 = load ptr, ptr %first, align 8, !dbg !466
  call void @_ZNSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEEC2EPSt18_Rb_tree_node_base(ptr noundef nonnull align 8 dereferenceable(8) %retval, ptr noundef %16) #15, !dbg !467
  store i32 1, ptr %cleanup.dest.slot, align 4
  br label %cleanup, !dbg !468

cleanup:                                          ; preds = %if.end, %invoke.cont10
  call void @llvm.lifetime.end.p0(i64 16, ptr %__res) #15, !dbg !465
  call void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE10_Auto_nodeD2Ev(ptr noundef nonnull align 8 dereferenceable(16) %__z) #15, !dbg !465
  call void @llvm.lifetime.end.p0(i64 16, ptr %__z) #15, !dbg !465
  %coerce.dive15 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %retval, i32 0, i32 0, !dbg !465
  %17 = load ptr, ptr %coerce.dive15, align 8, !dbg !465
  ret ptr %17, !dbg !465

eh.resume:                                        ; preds = %lpad
  %exn = load ptr, ptr %exn.slot, align 8, !dbg !465
  %sel = load i32, ptr %ehselector.slot, align 4, !dbg !465
  %lpad.val = insertvalue { ptr, i32 } poison, ptr %exn, 0, !dbg !465
  %lpad.val16 = insertvalue { ptr, i32 } %lpad.val, i32 %sel, 1, !dbg !465
  resume { ptr, i32 } %lpad.val16, !dbg !465
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt23_Rb_tree_const_iteratorISt4pairIKiP5ScoreEEC2ERKSt17_Rb_tree_iteratorIS4_E(ptr noundef nonnull align 8 dereferenceable(8) %this, ptr noundef nonnull align 8 dereferenceable(8) %__it) unnamed_addr #2 comdat align 2 !dbg !469 {
entry:
  %this.addr = alloca ptr, align 8
  %__it.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__it, ptr %__it.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_node = getelementptr inbounds %"struct.std::_Rb_tree_const_iterator", ptr %this1, i32 0, i32 0, !dbg !470
  %0 = load ptr, ptr %__it.addr, align 8, !dbg !471
  %_M_node2 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %0, i32 0, i32 0, !dbg !472
  %1 = load ptr, ptr %_M_node2, align 8, !dbg !472
  store ptr %1, ptr %_M_node, align 8, !dbg !470
  ret void, !dbg !473
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZSt16forward_as_tupleIJiEESt5tupleIJDpOT_EES3_(ptr dead_on_unwind noalias writable sret(%"class.std::tuple") align 8 %agg.result, ptr noundef nonnull align 4 dereferenceable(4) %__args) #2 comdat !dbg !474 {
entry:
  %result.ptr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  store ptr %agg.result, ptr %result.ptr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  %0 = load ptr, ptr %__args.addr, align 8, !dbg !476
  call void @_ZNSt5tupleIJOiEEC2IJiELb1ETnNSt9enable_ifIXclsr4_TCCIXT0_EEE29__is_implicitly_constructibleIDpT_EEEbE4typeELb1EEEDpOS4_(ptr noundef nonnull align 8 dereferenceable(8) %agg.result, ptr noundef nonnull align 4 dereferenceable(4) %0) #15, !dbg !477
  ret void, !dbg !478
}

; Function Attrs: nocallback nofree nounwind willreturn memory(argmem: readwrite)
declare void @llvm.memcpy.p0.p0.i64(ptr noalias nocapture writeonly, ptr noalias nocapture readonly, i64, i1 immarg) #10

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE11lower_boundERS1_(ptr noundef nonnull align 8 dereferenceable(48) %this, ptr noundef nonnull align 4 dereferenceable(4) %__k) #0 comdat align 2 !dbg !479 {
entry:
  %retval = alloca %"struct.std::_Rb_tree_iterator", align 8
  %this.addr = alloca ptr, align 8
  %__k.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__k, ptr %__k.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE8_M_beginEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !480
  %call2 = call noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_M_endEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !481
  %0 = load ptr, ptr %__k.addr, align 8, !dbg !482
  %call3 = call ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE14_M_lower_boundEPSt13_Rb_tree_nodeIS4_EPSt18_Rb_tree_node_baseRS1_(ptr noundef nonnull align 8 dereferenceable(48) %this1, ptr noundef %call, ptr noundef %call2, ptr noundef nonnull align 4 dereferenceable(4) %0), !dbg !483
  %coerce.dive = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %retval, i32 0, i32 0, !dbg !483
  store ptr %call3, ptr %coerce.dive, align 8, !dbg !483
  %coerce.dive4 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %retval, i32 0, i32 0, !dbg !484
  %1 = load ptr, ptr %coerce.dive4, align 8, !dbg !484
  ret ptr %1, !dbg !484
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE14_M_lower_boundEPSt13_Rb_tree_nodeIS4_EPSt18_Rb_tree_node_baseRS1_(ptr noundef nonnull align 8 dereferenceable(48) %this, ptr noundef %__x, ptr noundef %__y, ptr noundef nonnull align 4 dereferenceable(4) %__k) #0 comdat align 2 !dbg !485 {
entry:
  %retval = alloca %"struct.std::_Rb_tree_iterator", align 8
  %this.addr = alloca ptr, align 8
  %__x.addr = alloca ptr, align 8
  %__y.addr = alloca ptr, align 8
  %__k.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__x, ptr %__x.addr, align 8
  store ptr %__y, ptr %__y.addr, align 8
  store ptr %__k, ptr %__k.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  br label %while.cond, !dbg !486

while.cond:                                       ; preds = %if.end, %entry
  %0 = load ptr, ptr %__x.addr, align 8, !dbg !487
  %cmp = icmp ne ptr %0, null, !dbg !488
  br i1 %cmp, label %while.body, label %while.end, !dbg !486

while.body:                                       ; preds = %while.cond
  %_M_impl = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !489
  %_M_key_compare = getelementptr inbounds %"struct.std::_Rb_tree_key_compare", ptr %_M_impl, i32 0, i32 0, !dbg !490
  %1 = load ptr, ptr %__x.addr, align 8, !dbg !491
  %call = call noundef nonnull align 4 dereferenceable(4) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_S_keyEPKSt13_Rb_tree_nodeIS4_E(ptr noundef %1), !dbg !492
  %2 = load ptr, ptr %__k.addr, align 8, !dbg !493
  %call2 = call noundef zeroext i1 @_ZNKSt4lessIiEclERKiS2_(ptr noundef nonnull align 1 dereferenceable(1) %_M_key_compare, ptr noundef nonnull align 4 dereferenceable(4) %call, ptr noundef nonnull align 4 dereferenceable(4) %2), !dbg !489
  br i1 %call2, label %if.else, label %if.then, !dbg !494

if.then:                                          ; preds = %while.body
  %3 = load ptr, ptr %__x.addr, align 8, !dbg !495
  store ptr %3, ptr %__y.addr, align 8, !dbg !496
  %4 = load ptr, ptr %__x.addr, align 8, !dbg !497
  %call3 = call noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE7_S_leftEPSt18_Rb_tree_node_base(ptr noundef %4) #15, !dbg !498
  store ptr %call3, ptr %__x.addr, align 8, !dbg !499
  br label %if.end, !dbg !500

if.else:                                          ; preds = %while.body
  %5 = load ptr, ptr %__x.addr, align 8, !dbg !501
  %call4 = call noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE8_S_rightEPSt18_Rb_tree_node_base(ptr noundef %5) #15, !dbg !502
  store ptr %call4, ptr %__x.addr, align 8, !dbg !503
  br label %if.end

if.end:                                           ; preds = %if.else, %if.then
  br label %while.cond, !dbg !486, !llvm.loop !504

while.end:                                        ; preds = %while.cond
  %6 = load ptr, ptr %__y.addr, align 8, !dbg !506
  call void @_ZNSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEEC2EPSt18_Rb_tree_node_base(ptr noundef nonnull align 8 dereferenceable(8) %retval, ptr noundef %6) #15, !dbg !507
  %coerce.dive = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %retval, i32 0, i32 0, !dbg !508
  %7 = load ptr, ptr %coerce.dive, align 8, !dbg !508
  ret ptr %7, !dbg !508
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_M_endEv(ptr noundef nonnull align 8 dereferenceable(48) %this) #2 comdat align 2 !dbg !509 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !510
  %add.ptr = getelementptr inbounds i8, ptr %_M_impl, i64 8, !dbg !511
  %_M_header = getelementptr inbounds %"struct.std::_Rb_tree_header", ptr %add.ptr, i32 0, i32 0, !dbg !512
  ret ptr %_M_header, !dbg !513
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef nonnull align 4 dereferenceable(4) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_S_keyEPKSt13_Rb_tree_nodeIS4_E(ptr noundef %__x) #0 comdat align 2 !dbg !514 {
entry:
  %__x.addr = alloca ptr, align 8
  %ref.tmp = alloca %"struct.std::_Select1st", align 1
  store ptr %__x, ptr %__x.addr, align 8
  call void @llvm.lifetime.start.p0(i64 1, ptr %ref.tmp) #15, !dbg !515
  %0 = load ptr, ptr %__x.addr, align 8, !dbg !516
  %call = call noundef ptr @_ZNKSt13_Rb_tree_nodeISt4pairIKiP5ScoreEE9_M_valptrEv(ptr noundef nonnull align 8 dereferenceable(48) %0), !dbg !517
  %call1 = call noundef nonnull align 4 dereferenceable(4) ptr @_ZNKSt10_Select1stISt4pairIKiP5ScoreEEclERKS4_(ptr noundef nonnull align 1 dereferenceable(1) %ref.tmp, ptr noundef nonnull align 8 dereferenceable(16) %call), !dbg !515
  call void @llvm.lifetime.end.p0(i64 1, ptr %ref.tmp) #15, !dbg !518
  ret ptr %call1, !dbg !518
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEEC2EPSt18_Rb_tree_node_base(ptr noundef nonnull align 8 dereferenceable(8) %this, ptr noundef %__x) unnamed_addr #2 comdat align 2 !dbg !519 {
entry:
  %this.addr = alloca ptr, align 8
  %__x.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__x, ptr %__x.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_node = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %this1, i32 0, i32 0, !dbg !520
  %0 = load ptr, ptr %__x.addr, align 8, !dbg !521
  store ptr %0, ptr %_M_node, align 8, !dbg !520
  ret void, !dbg !522
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 4 dereferenceable(4) ptr @_ZNKSt10_Select1stISt4pairIKiP5ScoreEEclERKS4_(ptr noundef nonnull align 1 dereferenceable(1) %this, ptr noundef nonnull align 8 dereferenceable(16) %__x) #2 comdat align 2 !dbg !523 {
entry:
  %this.addr = alloca ptr, align 8
  %__x.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__x, ptr %__x.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__x.addr, align 8, !dbg !524
  %first = getelementptr inbounds %"struct.std::pair", ptr %0, i32 0, i32 0, !dbg !525
  ret ptr %first, !dbg !526
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNKSt13_Rb_tree_nodeISt4pairIKiP5ScoreEE9_M_valptrEv(ptr noundef nonnull align 8 dereferenceable(48) %this) #2 comdat align 2 !dbg !527 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_storage = getelementptr inbounds %"struct.std::_Rb_tree_node", ptr %this1, i32 0, i32 1, !dbg !528
  %call = call noundef ptr @_ZNK9__gnu_cxx16__aligned_membufISt4pairIKiP5ScoreEE6_M_ptrEv(ptr noundef nonnull align 8 dereferenceable(16) %_M_storage) #15, !dbg !529
  ret ptr %call, !dbg !530
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNK9__gnu_cxx16__aligned_membufISt4pairIKiP5ScoreEE6_M_ptrEv(ptr noundef nonnull align 8 dereferenceable(16) %this) #2 comdat align 2 !dbg !531 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef ptr @_ZNK9__gnu_cxx16__aligned_membufISt4pairIKiP5ScoreEE7_M_addrEv(ptr noundef nonnull align 8 dereferenceable(16) %this1) #15, !dbg !532
  ret ptr %call, !dbg !533
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNK9__gnu_cxx16__aligned_membufISt4pairIKiP5ScoreEE7_M_addrEv(ptr noundef nonnull align 8 dereferenceable(16) %this) #2 comdat align 2 !dbg !534 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_storage = getelementptr inbounds %"struct.__gnu_cxx::__aligned_membuf", ptr %this1, i32 0, i32 0, !dbg !535
  ret ptr %_M_storage, !dbg !536
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE3endEv(ptr noundef nonnull align 8 dereferenceable(48) %this) #2 comdat align 2 !dbg !537 {
entry:
  %retval = alloca %"struct.std::_Rb_tree_iterator", align 8
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !538
  %add.ptr = getelementptr inbounds i8, ptr %_M_impl, i64 8, !dbg !539
  %_M_header = getelementptr inbounds %"struct.std::_Rb_tree_header", ptr %add.ptr, i32 0, i32 0, !dbg !540
  call void @_ZNSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEEC2EPSt18_Rb_tree_node_base(ptr noundef nonnull align 8 dereferenceable(8) %retval, ptr noundef %_M_header) #15, !dbg !541
  %coerce.dive = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %retval, i32 0, i32 0, !dbg !542
  %0 = load ptr, ptr %coerce.dive, align 8, !dbg !542
  ret ptr %0, !dbg !542
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNKSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE8key_compEv(ptr noundef nonnull align 8 dereferenceable(48) %this) #2 comdat align 2 !dbg !543 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !544
  %_M_key_compare = getelementptr inbounds %"struct.std::_Rb_tree_key_compare", ptr %_M_impl, i32 0, i32 0, !dbg !545
  ret void, !dbg !546
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE10_Auto_nodeC2IJRKSt21piecewise_construct_tSt5tupleIJOiEESG_IJEEEEERSA_DpOT_(ptr noundef nonnull align 8 dereferenceable(16) %this, ptr noundef nonnull align 8 dereferenceable(48) %__t, ptr noundef nonnull align 1 dereferenceable(1) %__args, ptr noundef nonnull align 8 dereferenceable(8) %__args1, ptr noundef nonnull align 1 dereferenceable(1) %__args3) unnamed_addr #0 comdat align 2 !dbg !547 {
entry:
  %this.addr = alloca ptr, align 8
  %__t.addr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  %__args.addr2 = alloca ptr, align 8
  %__args.addr4 = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__t, ptr %__t.addr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  store ptr %__args1, ptr %__args.addr2, align 8
  store ptr %__args3, ptr %__args.addr4, align 8
  %this5 = load ptr, ptr %this.addr, align 8
  %_M_t = getelementptr inbounds %"struct.std::_Rb_tree<int, std::pair<const int, Score *>, std::_Select1st<std::pair<const int, Score *>>, std::less<int>>::_Auto_node", ptr %this5, i32 0, i32 0, !dbg !548
  %0 = load ptr, ptr %__t.addr, align 8, !dbg !549
  store ptr %0, ptr %_M_t, align 8, !dbg !548
  %_M_node = getelementptr inbounds %"struct.std::_Rb_tree<int, std::pair<const int, Score *>, std::_Select1st<std::pair<const int, Score *>>, std::less<int>>::_Auto_node", ptr %this5, i32 0, i32 1, !dbg !550
  %1 = load ptr, ptr %__t.addr, align 8, !dbg !551
  %2 = load ptr, ptr %__args.addr, align 8, !dbg !552
  %3 = load ptr, ptr %__args.addr2, align 8, !dbg !552
  %4 = load ptr, ptr %__args.addr4, align 8, !dbg !552
  %call = call noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE14_M_create_nodeIJRKSt21piecewise_construct_tSt5tupleIJOiEESF_IJEEEEEPSt13_Rb_tree_nodeIS4_EDpOT_(ptr noundef nonnull align 8 dereferenceable(48) %1, ptr noundef nonnull align 1 dereferenceable(1) %2, ptr noundef nonnull align 8 dereferenceable(8) %3, ptr noundef nonnull align 1 dereferenceable(1) %4), !dbg !553
  store ptr %call, ptr %_M_node, align 8, !dbg !550
  ret void, !dbg !554
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local { ptr, ptr } @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE29_M_get_insert_hint_unique_posESt23_Rb_tree_const_iteratorIS4_ERS1_(ptr noundef nonnull align 8 dereferenceable(48) %this, ptr %__position.coerce, ptr noundef nonnull align 4 dereferenceable(4) %__k) #0 comdat align 2 !dbg !555 {
entry:
  %retval = alloca %"struct.std::pair.4", align 8
  %__position = alloca %"struct.std::_Rb_tree_const_iterator", align 8
  %this.addr = alloca ptr, align 8
  %__k.addr = alloca ptr, align 8
  %__pos = alloca %"struct.std::_Rb_tree_iterator", align 8
  %ref.tmp = alloca ptr, align 8
  %cleanup.dest.slot = alloca i32, align 4
  %__before = alloca %"struct.std::_Rb_tree_iterator", align 8
  %ref.tmp37 = alloca ptr, align 8
  %__after = alloca %"struct.std::_Rb_tree_iterator", align 8
  %ref.tmp55 = alloca ptr, align 8
  %ref.tmp69 = alloca ptr, align 8
  %ref.tmp79 = alloca ptr, align 8
  %coerce.dive = getelementptr inbounds %"struct.std::_Rb_tree_const_iterator", ptr %__position, i32 0, i32 0
  store ptr %__position.coerce, ptr %coerce.dive, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__k, ptr %__k.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %__pos) #15, !dbg !556
  %call = call ptr @_ZNKSt23_Rb_tree_const_iteratorISt4pairIKiP5ScoreEE13_M_const_castEv(ptr noundef nonnull align 8 dereferenceable(8) %__position) #15, !dbg !557
  %coerce.dive2 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %__pos, i32 0, i32 0, !dbg !557
  store ptr %call, ptr %coerce.dive2, align 8, !dbg !557
  %_M_node = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %__pos, i32 0, i32 0, !dbg !558
  %0 = load ptr, ptr %_M_node, align 8, !dbg !558
  %call3 = call noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_M_endEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !559
  %cmp = icmp eq ptr %0, %call3, !dbg !560
  br i1 %cmp, label %if.then, label %if.else12, !dbg !561

if.then:                                          ; preds = %entry
  %call4 = call noundef i64 @_ZNKSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE4sizeEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !562
  %cmp5 = icmp ugt i64 %call4, 0, !dbg !563
  br i1 %cmp5, label %land.lhs.true, label %if.else, !dbg !564

land.lhs.true:                                    ; preds = %if.then
  %_M_impl = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !565
  %_M_key_compare = getelementptr inbounds %"struct.std::_Rb_tree_key_compare", ptr %_M_impl, i32 0, i32 0, !dbg !566
  %call6 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE12_M_rightmostEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !567
  %1 = load ptr, ptr %call6, align 8, !dbg !567
  %call7 = call noundef nonnull align 4 dereferenceable(4) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_S_keyEPKSt18_Rb_tree_node_base(ptr noundef %1), !dbg !568
  %2 = load ptr, ptr %__k.addr, align 8, !dbg !569
  %call8 = call noundef zeroext i1 @_ZNKSt4lessIiEclERKiS2_(ptr noundef nonnull align 1 dereferenceable(1) %_M_key_compare, ptr noundef nonnull align 4 dereferenceable(4) %call7, ptr noundef nonnull align 4 dereferenceable(4) %2), !dbg !565
  br i1 %call8, label %if.then9, label %if.else, !dbg !562

if.then9:                                         ; preds = %land.lhs.true
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp) #15, !dbg !570
  store ptr null, ptr %ref.tmp, align 8, !dbg !570
  %call10 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE12_M_rightmostEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !571
  call void @_ZNSt4pairIPSt18_Rb_tree_node_baseS1_EC2ERKS1_S4_Qcl16_S_constructibleIRKT_RKT0_EE(ptr noundef nonnull align 8 dereferenceable(16) %retval, ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp, ptr noundef nonnull align 8 dereferenceable(8) %call10) #15, !dbg !572
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp) #15, !dbg !573
  store i32 1, ptr %cleanup.dest.slot, align 4
  br label %cleanup80, !dbg !573

if.else:                                          ; preds = %land.lhs.true, %if.then
  %3 = load ptr, ptr %__k.addr, align 8, !dbg !574
  %call11 = call { ptr, ptr } @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE24_M_get_insert_unique_posERS1_(ptr noundef nonnull align 8 dereferenceable(48) %this1, ptr noundef nonnull align 4 dereferenceable(4) %3), !dbg !575
  %4 = getelementptr inbounds { ptr, ptr }, ptr %retval, i32 0, i32 0, !dbg !575
  %5 = extractvalue { ptr, ptr } %call11, 0, !dbg !575
  store ptr %5, ptr %4, align 8, !dbg !575
  %6 = getelementptr inbounds { ptr, ptr }, ptr %retval, i32 0, i32 1, !dbg !575
  %7 = extractvalue { ptr, ptr } %call11, 1, !dbg !575
  store ptr %7, ptr %6, align 8, !dbg !575
  store i32 1, ptr %cleanup.dest.slot, align 4
  br label %cleanup80, !dbg !576

if.else12:                                        ; preds = %entry
  %_M_impl13 = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !577
  %_M_key_compare14 = getelementptr inbounds %"struct.std::_Rb_tree_key_compare", ptr %_M_impl13, i32 0, i32 0, !dbg !578
  %8 = load ptr, ptr %__k.addr, align 8, !dbg !579
  %_M_node15 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %__pos, i32 0, i32 0, !dbg !580
  %9 = load ptr, ptr %_M_node15, align 8, !dbg !580
  %call16 = call noundef nonnull align 4 dereferenceable(4) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_S_keyEPKSt18_Rb_tree_node_base(ptr noundef %9), !dbg !581
  %call17 = call noundef zeroext i1 @_ZNKSt4lessIiEclERKiS2_(ptr noundef nonnull align 1 dereferenceable(1) %_M_key_compare14, ptr noundef nonnull align 4 dereferenceable(4) %8, ptr noundef nonnull align 4 dereferenceable(4) %call16), !dbg !577
  br i1 %call17, label %if.then18, label %if.else44, !dbg !577

if.then18:                                        ; preds = %if.else12
  call void @llvm.lifetime.start.p0(i64 8, ptr %__before) #15, !dbg !582
  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %__before, ptr align 8 %__pos, i64 8, i1 false), !dbg !583
  %_M_node19 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %__pos, i32 0, i32 0, !dbg !584
  %10 = load ptr, ptr %_M_node19, align 8, !dbg !584
  %call20 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE11_M_leftmostEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !585
  %11 = load ptr, ptr %call20, align 8, !dbg !585
  %cmp21 = icmp eq ptr %10, %11, !dbg !586
  br i1 %cmp21, label %if.then22, label %if.else25, !dbg !587

if.then22:                                        ; preds = %if.then18
  %call23 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE11_M_leftmostEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !588
  %call24 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE11_M_leftmostEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !589
  call void @_ZNSt4pairIPSt18_Rb_tree_node_baseS1_EC2IRS1_S4_Qaacl16_S_constructibleITL0__TL0_0_EEntcl10_S_danglesIS5_S6_EEEEOT_OT0_(ptr noundef nonnull align 8 dereferenceable(16) %retval, ptr noundef nonnull align 8 dereferenceable(8) %call23, ptr noundef nonnull align 8 dereferenceable(8) %call24) #15, !dbg !590
  store i32 1, ptr %cleanup.dest.slot, align 4
  br label %cleanup, !dbg !591

if.else25:                                        ; preds = %if.then18
  %_M_impl26 = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !592
  %_M_key_compare27 = getelementptr inbounds %"struct.std::_Rb_tree_key_compare", ptr %_M_impl26, i32 0, i32 0, !dbg !593
  %call28 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEEmmEv(ptr noundef nonnull align 8 dereferenceable(8) %__before) #15, !dbg !594
  %_M_node29 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %call28, i32 0, i32 0, !dbg !595
  %12 = load ptr, ptr %_M_node29, align 8, !dbg !595
  %call30 = call noundef nonnull align 4 dereferenceable(4) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_S_keyEPKSt18_Rb_tree_node_base(ptr noundef %12), !dbg !596
  %13 = load ptr, ptr %__k.addr, align 8, !dbg !597
  %call31 = call noundef zeroext i1 @_ZNKSt4lessIiEclERKiS2_(ptr noundef nonnull align 1 dereferenceable(1) %_M_key_compare27, ptr noundef nonnull align 4 dereferenceable(4) %call30, ptr noundef nonnull align 4 dereferenceable(4) %13), !dbg !592
  br i1 %call31, label %if.then32, label %if.else42, !dbg !592

if.then32:                                        ; preds = %if.else25
  %_M_node33 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %__before, i32 0, i32 0, !dbg !598
  %14 = load ptr, ptr %_M_node33, align 8, !dbg !598
  %call34 = call noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE8_S_rightEPSt18_Rb_tree_node_base(ptr noundef %14) #15, !dbg !599
  %cmp35 = icmp eq ptr %call34, null, !dbg !600
  br i1 %cmp35, label %if.then36, label %if.else39, !dbg !599

if.then36:                                        ; preds = %if.then32
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp37) #15, !dbg !601
  store ptr null, ptr %ref.tmp37, align 8, !dbg !601
  %_M_node38 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %__before, i32 0, i32 0, !dbg !602
  call void @_ZNSt4pairIPSt18_Rb_tree_node_baseS1_EC2ERKS1_S4_Qcl16_S_constructibleIRKT_RKT0_EE(ptr noundef nonnull align 8 dereferenceable(16) %retval, ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp37, ptr noundef nonnull align 8 dereferenceable(8) %_M_node38) #15, !dbg !603
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp37) #15, !dbg !604
  store i32 1, ptr %cleanup.dest.slot, align 4
  br label %cleanup, !dbg !604

if.else39:                                        ; preds = %if.then32
  %_M_node40 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %__pos, i32 0, i32 0, !dbg !605
  %_M_node41 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %__pos, i32 0, i32 0, !dbg !606
  call void @_ZNSt4pairIPSt18_Rb_tree_node_baseS1_EC2IRS1_S4_Qaacl16_S_constructibleITL0__TL0_0_EEntcl10_S_danglesIS5_S6_EEEEOT_OT0_(ptr noundef nonnull align 8 dereferenceable(16) %retval, ptr noundef nonnull align 8 dereferenceable(8) %_M_node40, ptr noundef nonnull align 8 dereferenceable(8) %_M_node41) #15, !dbg !607
  store i32 1, ptr %cleanup.dest.slot, align 4
  br label %cleanup, !dbg !608

if.else42:                                        ; preds = %if.else25
  %15 = load ptr, ptr %__k.addr, align 8, !dbg !609
  %call43 = call { ptr, ptr } @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE24_M_get_insert_unique_posERS1_(ptr noundef nonnull align 8 dereferenceable(48) %this1, ptr noundef nonnull align 4 dereferenceable(4) %15), !dbg !610
  %16 = getelementptr inbounds { ptr, ptr }, ptr %retval, i32 0, i32 0, !dbg !610
  %17 = extractvalue { ptr, ptr } %call43, 0, !dbg !610
  store ptr %17, ptr %16, align 8, !dbg !610
  %18 = getelementptr inbounds { ptr, ptr }, ptr %retval, i32 0, i32 1, !dbg !610
  %19 = extractvalue { ptr, ptr } %call43, 1, !dbg !610
  store ptr %19, ptr %18, align 8, !dbg !610
  store i32 1, ptr %cleanup.dest.slot, align 4
  br label %cleanup, !dbg !611

cleanup:                                          ; preds = %if.else42, %if.else39, %if.then36, %if.then22
  call void @llvm.lifetime.end.p0(i64 8, ptr %__before) #15, !dbg !612
  br label %cleanup80

if.else44:                                        ; preds = %if.else12
  %_M_impl45 = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !613
  %_M_key_compare46 = getelementptr inbounds %"struct.std::_Rb_tree_key_compare", ptr %_M_impl45, i32 0, i32 0, !dbg !614
  %_M_node47 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %__pos, i32 0, i32 0, !dbg !615
  %20 = load ptr, ptr %_M_node47, align 8, !dbg !615
  %call48 = call noundef nonnull align 4 dereferenceable(4) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_S_keyEPKSt18_Rb_tree_node_base(ptr noundef %20), !dbg !616
  %21 = load ptr, ptr %__k.addr, align 8, !dbg !617
  %call49 = call noundef zeroext i1 @_ZNKSt4lessIiEclERKiS2_(ptr noundef nonnull align 1 dereferenceable(1) %_M_key_compare46, ptr noundef nonnull align 4 dereferenceable(4) %call48, ptr noundef nonnull align 4 dereferenceable(4) %21), !dbg !613
  br i1 %call49, label %if.then50, label %if.else77, !dbg !613

if.then50:                                        ; preds = %if.else44
  call void @llvm.lifetime.start.p0(i64 8, ptr %__after) #15, !dbg !618
  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %__after, ptr align 8 %__pos, i64 8, i1 false), !dbg !619
  %_M_node51 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %__pos, i32 0, i32 0, !dbg !620
  %22 = load ptr, ptr %_M_node51, align 8, !dbg !620
  %call52 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE12_M_rightmostEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !621
  %23 = load ptr, ptr %call52, align 8, !dbg !621
  %cmp53 = icmp eq ptr %22, %23, !dbg !622
  br i1 %cmp53, label %if.then54, label %if.else57, !dbg !623

if.then54:                                        ; preds = %if.then50
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp55) #15, !dbg !624
  store ptr null, ptr %ref.tmp55, align 8, !dbg !624
  %call56 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE12_M_rightmostEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !625
  call void @_ZNSt4pairIPSt18_Rb_tree_node_baseS1_EC2ERKS1_S4_Qcl16_S_constructibleIRKT_RKT0_EE(ptr noundef nonnull align 8 dereferenceable(16) %retval, ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp55, ptr noundef nonnull align 8 dereferenceable(8) %call56) #15, !dbg !626
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp55) #15, !dbg !627
  store i32 1, ptr %cleanup.dest.slot, align 4
  br label %cleanup76, !dbg !627

if.else57:                                        ; preds = %if.then50
  %_M_impl58 = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !628
  %_M_key_compare59 = getelementptr inbounds %"struct.std::_Rb_tree_key_compare", ptr %_M_impl58, i32 0, i32 0, !dbg !629
  %24 = load ptr, ptr %__k.addr, align 8, !dbg !630
  %call60 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEEppEv(ptr noundef nonnull align 8 dereferenceable(8) %__after) #15, !dbg !631
  %_M_node61 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %call60, i32 0, i32 0, !dbg !632
  %25 = load ptr, ptr %_M_node61, align 8, !dbg !632
  %call62 = call noundef nonnull align 4 dereferenceable(4) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_S_keyEPKSt18_Rb_tree_node_base(ptr noundef %25), !dbg !633
  %call63 = call noundef zeroext i1 @_ZNKSt4lessIiEclERKiS2_(ptr noundef nonnull align 1 dereferenceable(1) %_M_key_compare59, ptr noundef nonnull align 4 dereferenceable(4) %24, ptr noundef nonnull align 4 dereferenceable(4) %call62), !dbg !628
  br i1 %call63, label %if.then64, label %if.else74, !dbg !628

if.then64:                                        ; preds = %if.else57
  %_M_node65 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %__pos, i32 0, i32 0, !dbg !634
  %26 = load ptr, ptr %_M_node65, align 8, !dbg !634
  %call66 = call noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE8_S_rightEPSt18_Rb_tree_node_base(ptr noundef %26) #15, !dbg !635
  %cmp67 = icmp eq ptr %call66, null, !dbg !636
  br i1 %cmp67, label %if.then68, label %if.else71, !dbg !635

if.then68:                                        ; preds = %if.then64
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp69) #15, !dbg !637
  store ptr null, ptr %ref.tmp69, align 8, !dbg !637
  %_M_node70 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %__pos, i32 0, i32 0, !dbg !638
  call void @_ZNSt4pairIPSt18_Rb_tree_node_baseS1_EC2ERKS1_S4_Qcl16_S_constructibleIRKT_RKT0_EE(ptr noundef nonnull align 8 dereferenceable(16) %retval, ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp69, ptr noundef nonnull align 8 dereferenceable(8) %_M_node70) #15, !dbg !639
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp69) #15, !dbg !640
  store i32 1, ptr %cleanup.dest.slot, align 4
  br label %cleanup76, !dbg !640

if.else71:                                        ; preds = %if.then64
  %_M_node72 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %__after, i32 0, i32 0, !dbg !641
  %_M_node73 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %__after, i32 0, i32 0, !dbg !642
  call void @_ZNSt4pairIPSt18_Rb_tree_node_baseS1_EC2IRS1_S4_Qaacl16_S_constructibleITL0__TL0_0_EEntcl10_S_danglesIS5_S6_EEEEOT_OT0_(ptr noundef nonnull align 8 dereferenceable(16) %retval, ptr noundef nonnull align 8 dereferenceable(8) %_M_node72, ptr noundef nonnull align 8 dereferenceable(8) %_M_node73) #15, !dbg !643
  store i32 1, ptr %cleanup.dest.slot, align 4
  br label %cleanup76, !dbg !644

if.else74:                                        ; preds = %if.else57
  %27 = load ptr, ptr %__k.addr, align 8, !dbg !645
  %call75 = call { ptr, ptr } @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE24_M_get_insert_unique_posERS1_(ptr noundef nonnull align 8 dereferenceable(48) %this1, ptr noundef nonnull align 4 dereferenceable(4) %27), !dbg !646
  %28 = getelementptr inbounds { ptr, ptr }, ptr %retval, i32 0, i32 0, !dbg !646
  %29 = extractvalue { ptr, ptr } %call75, 0, !dbg !646
  store ptr %29, ptr %28, align 8, !dbg !646
  %30 = getelementptr inbounds { ptr, ptr }, ptr %retval, i32 0, i32 1, !dbg !646
  %31 = extractvalue { ptr, ptr } %call75, 1, !dbg !646
  store ptr %31, ptr %30, align 8, !dbg !646
  store i32 1, ptr %cleanup.dest.slot, align 4
  br label %cleanup76, !dbg !647

cleanup76:                                        ; preds = %if.else74, %if.else71, %if.then68, %if.then54
  call void @llvm.lifetime.end.p0(i64 8, ptr %__after) #15, !dbg !648
  br label %cleanup80

if.else77:                                        ; preds = %if.else44
  %_M_node78 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %__pos, i32 0, i32 0, !dbg !649
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp79) #15, !dbg !650
  store ptr null, ptr %ref.tmp79, align 8, !dbg !650
  call void @_ZNSt4pairIPSt18_Rb_tree_node_baseS1_EC2ERKS1_S4_Qcl16_S_constructibleIRKT_RKT0_EE(ptr noundef nonnull align 8 dereferenceable(16) %retval, ptr noundef nonnull align 8 dereferenceable(8) %_M_node78, ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp79) #15, !dbg !651
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp79) #15, !dbg !652
  store i32 1, ptr %cleanup.dest.slot, align 4
  br label %cleanup80, !dbg !652

cleanup80:                                        ; preds = %if.else77, %cleanup76, %cleanup, %if.else, %if.then9
  call void @llvm.lifetime.end.p0(i64 8, ptr %__pos) #15, !dbg !653
  %32 = load { ptr, ptr }, ptr %retval, align 8, !dbg !653
  ret { ptr, ptr } %32, !dbg !653
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef nonnull align 4 dereferenceable(4) ptr @_ZNKSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE10_Auto_node6_M_keyEv(ptr noundef nonnull align 8 dereferenceable(16) %this) #0 comdat align 2 !dbg !654 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_node = getelementptr inbounds %"struct.std::_Rb_tree<int, std::pair<const int, Score *>, std::_Select1st<std::pair<const int, Score *>>, std::less<int>>::_Auto_node", ptr %this1, i32 0, i32 1, !dbg !655
  %0 = load ptr, ptr %_M_node, align 8, !dbg !655
  %call = call noundef nonnull align 4 dereferenceable(4) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_S_keyEPKSt13_Rb_tree_nodeIS4_E(ptr noundef %0), !dbg !656
  ret ptr %call, !dbg !657
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE10_Auto_node9_M_insertES0_IPSt18_Rb_tree_node_baseSD_E(ptr noundef nonnull align 8 dereferenceable(16) %this, ptr %__p.coerce0, ptr %__p.coerce1) #0 comdat align 2 !dbg !658 {
entry:
  %retval = alloca %"struct.std::_Rb_tree_iterator", align 8
  %__p = alloca %"struct.std::pair.4", align 8
  %this.addr = alloca ptr, align 8
  %0 = getelementptr inbounds { ptr, ptr }, ptr %__p, i32 0, i32 0
  store ptr %__p.coerce0, ptr %0, align 8
  %1 = getelementptr inbounds { ptr, ptr }, ptr %__p, i32 0, i32 1
  store ptr %__p.coerce1, ptr %1, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_t = getelementptr inbounds %"struct.std::_Rb_tree<int, std::pair<const int, Score *>, std::_Select1st<std::pair<const int, Score *>>, std::less<int>>::_Auto_node", ptr %this1, i32 0, i32 0, !dbg !659
  %2 = load ptr, ptr %_M_t, align 8, !dbg !659
  %first = getelementptr inbounds %"struct.std::pair.4", ptr %__p, i32 0, i32 0, !dbg !660
  %3 = load ptr, ptr %first, align 8, !dbg !660
  %second = getelementptr inbounds %"struct.std::pair.4", ptr %__p, i32 0, i32 1, !dbg !661
  %4 = load ptr, ptr %second, align 8, !dbg !661
  %_M_node = getelementptr inbounds %"struct.std::_Rb_tree<int, std::pair<const int, Score *>, std::_Select1st<std::pair<const int, Score *>>, std::less<int>>::_Auto_node", ptr %this1, i32 0, i32 1, !dbg !662
  %5 = load ptr, ptr %_M_node, align 8, !dbg !662
  %call = call ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE14_M_insert_nodeEPSt18_Rb_tree_node_baseSC_PSt13_Rb_tree_nodeIS4_E(ptr noundef nonnull align 8 dereferenceable(48) %2, ptr noundef %3, ptr noundef %4, ptr noundef %5), !dbg !663
  %coerce.dive = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %retval, i32 0, i32 0, !dbg !663
  store ptr %call, ptr %coerce.dive, align 8, !dbg !663
  %_M_node2 = getelementptr inbounds %"struct.std::_Rb_tree<int, std::pair<const int, Score *>, std::_Select1st<std::pair<const int, Score *>>, std::less<int>>::_Auto_node", ptr %this1, i32 0, i32 1, !dbg !664
  store ptr null, ptr %_M_node2, align 8, !dbg !665
  %coerce.dive3 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %retval, i32 0, i32 0, !dbg !666
  %6 = load ptr, ptr %coerce.dive3, align 8, !dbg !666
  ret ptr %6, !dbg !666
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE10_Auto_nodeD2Ev(ptr noundef nonnull align 8 dereferenceable(16) %this) unnamed_addr #2 comdat align 2 !dbg !667 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_node = getelementptr inbounds %"struct.std::_Rb_tree<int, std::pair<const int, Score *>, std::_Select1st<std::pair<const int, Score *>>, std::less<int>>::_Auto_node", ptr %this1, i32 0, i32 1, !dbg !668
  %0 = load ptr, ptr %_M_node, align 8, !dbg !668
  %tobool = icmp ne ptr %0, null, !dbg !668
  br i1 %tobool, label %if.then, label %if.end, !dbg !668

if.then:                                          ; preds = %entry
  %_M_t = getelementptr inbounds %"struct.std::_Rb_tree<int, std::pair<const int, Score *>, std::_Select1st<std::pair<const int, Score *>>, std::less<int>>::_Auto_node", ptr %this1, i32 0, i32 0, !dbg !669
  %1 = load ptr, ptr %_M_t, align 8, !dbg !669
  %_M_node2 = getelementptr inbounds %"struct.std::_Rb_tree<int, std::pair<const int, Score *>, std::_Select1st<std::pair<const int, Score *>>, std::less<int>>::_Auto_node", ptr %this1, i32 0, i32 1, !dbg !670
  %2 = load ptr, ptr %_M_node2, align 8, !dbg !670
  call void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE12_M_drop_nodeEPSt13_Rb_tree_nodeIS4_E(ptr noundef nonnull align 8 dereferenceable(48) %1, ptr noundef %2) #15, !dbg !671
  br label %if.end, !dbg !669

if.end:                                           ; preds = %if.then, %entry
  ret void, !dbg !672
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE14_M_create_nodeIJRKSt21piecewise_construct_tSt5tupleIJOiEESF_IJEEEEEPSt13_Rb_tree_nodeIS4_EDpOT_(ptr noundef nonnull align 8 dereferenceable(48) %this, ptr noundef nonnull align 1 dereferenceable(1) %__args, ptr noundef nonnull align 8 dereferenceable(8) %__args1, ptr noundef nonnull align 1 dereferenceable(1) %__args3) #0 comdat align 2 !dbg !673 {
entry:
  %this.addr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  %__args.addr2 = alloca ptr, align 8
  %__args.addr4 = alloca ptr, align 8
  %__tmp = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  store ptr %__args1, ptr %__args.addr2, align 8
  store ptr %__args3, ptr %__args.addr4, align 8
  %this5 = load ptr, ptr %this.addr, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %__tmp) #15, !dbg !674
  %call = call noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE11_M_get_nodeEv(ptr noundef nonnull align 8 dereferenceable(48) %this5), !dbg !675
  store ptr %call, ptr %__tmp, align 8, !dbg !676
  %0 = load ptr, ptr %__tmp, align 8, !dbg !677
  %1 = load ptr, ptr %__args.addr, align 8, !dbg !678
  %2 = load ptr, ptr %__args.addr2, align 8, !dbg !678
  %3 = load ptr, ptr %__args.addr4, align 8, !dbg !678
  call void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE17_M_construct_nodeIJRKSt21piecewise_construct_tSt5tupleIJOiEESF_IJEEEEEvPSt13_Rb_tree_nodeIS4_EDpOT_(ptr noundef nonnull align 8 dereferenceable(48) %this5, ptr noundef %0, ptr noundef nonnull align 1 dereferenceable(1) %1, ptr noundef nonnull align 8 dereferenceable(8) %2, ptr noundef nonnull align 1 dereferenceable(1) %3), !dbg !679
  %4 = load ptr, ptr %__tmp, align 8, !dbg !680
  call void @llvm.lifetime.end.p0(i64 8, ptr %__tmp) #15, !dbg !681
  ret ptr %4, !dbg !682
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE11_M_get_nodeEv(ptr noundef nonnull align 8 dereferenceable(48) %this) #0 comdat align 2 !dbg !683 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE21_M_get_Node_allocatorEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !684
  %call2 = call noundef ptr @_ZNSt16allocator_traitsISaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEEE8allocateERS7_m(ptr noundef nonnull align 1 dereferenceable(1) %call, i64 noundef 1), !dbg !685
  ret ptr %call2, !dbg !686
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE17_M_construct_nodeIJRKSt21piecewise_construct_tSt5tupleIJOiEESF_IJEEEEEvPSt13_Rb_tree_nodeIS4_EDpOT_(ptr noundef nonnull align 8 dereferenceable(48) %this, ptr noundef %__node, ptr noundef nonnull align 1 dereferenceable(1) %__args, ptr noundef nonnull align 8 dereferenceable(8) %__args1, ptr noundef nonnull align 1 dereferenceable(1) %__args3) #0 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !687 {
entry:
  %this.addr = alloca ptr, align 8
  %__node.addr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  %__args.addr2 = alloca ptr, align 8
  %__args.addr4 = alloca ptr, align 8
  %exn.slot = alloca ptr, align 8
  %ehselector.slot = alloca i32, align 4
  store ptr %this, ptr %this.addr, align 8
  store ptr %__node, ptr %__node.addr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  store ptr %__args1, ptr %__args.addr2, align 8
  store ptr %__args3, ptr %__args.addr4, align 8
  %this5 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__node.addr, align 8, !dbg !688
  %call = call noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE21_M_get_Node_allocatorEv(ptr noundef nonnull align 8 dereferenceable(48) %this5) #15, !dbg !689
  %1 = load ptr, ptr %__node.addr, align 8, !dbg !690
  %call6 = call noundef ptr @_ZNSt13_Rb_tree_nodeISt4pairIKiP5ScoreEE9_M_valptrEv(ptr noundef nonnull align 8 dereferenceable(48) %1), !dbg !691
  %2 = load ptr, ptr %__args.addr, align 8, !dbg !692
  %3 = load ptr, ptr %__args.addr2, align 8, !dbg !692
  %4 = load ptr, ptr %__args.addr4, align 8, !dbg !692
  invoke void @_ZNSt16allocator_traitsISaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEEE9constructIS5_JRKSt21piecewise_construct_tSt5tupleIJOiEESD_IJEEEEEvRS7_PT_DpOT0_(ptr noundef nonnull align 1 dereferenceable(1) %call, ptr noundef %call6, ptr noundef nonnull align 1 dereferenceable(1) %2, ptr noundef nonnull align 8 dereferenceable(8) %3, ptr noundef nonnull align 1 dereferenceable(1) %4)
          to label %invoke.cont unwind label %lpad, !dbg !693

invoke.cont:                                      ; preds = %entry
  br label %try.cont, !dbg !694

lpad:                                             ; preds = %entry
  %5 = landingpad { ptr, i32 }
          catch ptr null, !dbg !695
  %6 = extractvalue { ptr, i32 } %5, 0, !dbg !695
  store ptr %6, ptr %exn.slot, align 8, !dbg !695
  %7 = extractvalue { ptr, i32 } %5, 1, !dbg !695
  store i32 %7, ptr %ehselector.slot, align 4, !dbg !695
  br label %catch, !dbg !695

catch:                                            ; preds = %lpad
  %exn = load ptr, ptr %exn.slot, align 8, !dbg !694
  %8 = call ptr @__cxa_begin_catch(ptr %exn) #15, !dbg !694
  %9 = load ptr, ptr %__node.addr, align 8, !dbg !696
  %10 = load ptr, ptr %__node.addr, align 8, !dbg !697
  call void @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE11_M_put_nodeEPSt13_Rb_tree_nodeIS4_E(ptr noundef nonnull align 8 dereferenceable(48) %this5, ptr noundef %10) #15, !dbg !698
  invoke void @__cxa_rethrow() #20
          to label %unreachable unwind label %lpad7, !dbg !699

lpad7:                                            ; preds = %catch
  %11 = landingpad { ptr, i32 }
          cleanup, !dbg !695
  %12 = extractvalue { ptr, i32 } %11, 0, !dbg !695
  store ptr %12, ptr %exn.slot, align 8, !dbg !695
  %13 = extractvalue { ptr, i32 } %11, 1, !dbg !695
  store i32 %13, ptr %ehselector.slot, align 4, !dbg !695
  invoke void @__cxa_end_catch()
          to label %invoke.cont8 unwind label %terminate.lpad, !dbg !700

invoke.cont8:                                     ; preds = %lpad7
  br label %eh.resume, !dbg !700

try.cont:                                         ; preds = %invoke.cont
  ret void, !dbg !695

eh.resume:                                        ; preds = %invoke.cont8
  %exn9 = load ptr, ptr %exn.slot, align 8, !dbg !700
  %sel = load i32, ptr %ehselector.slot, align 4, !dbg !700
  %lpad.val = insertvalue { ptr, i32 } poison, ptr %exn9, 0, !dbg !700
  %lpad.val10 = insertvalue { ptr, i32 } %lpad.val, i32 %sel, 1, !dbg !700
  resume { ptr, i32 } %lpad.val10, !dbg !700

terminate.lpad:                                   ; preds = %lpad7
  %14 = landingpad { ptr, i32 }
          catch ptr null, !dbg !700
  %15 = extractvalue { ptr, i32 } %14, 0, !dbg !700
  call void @__clang_call_terminate(ptr %15) #18, !dbg !700
  unreachable, !dbg !700

unreachable:                                      ; preds = %catch
  unreachable
}

; Function Attrs: alwaysinline mustprogress uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt16allocator_traitsISaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEEE8allocateERS7_m(ptr noundef nonnull align 1 dereferenceable(1) %__a, i64 noundef %__n) #8 comdat align 2 !dbg !701 {
entry:
  %__a.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %__a, ptr %__a.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %0 = load ptr, ptr %__a.addr, align 8, !dbg !702
  %1 = load i64, ptr %__n.addr, align 8, !dbg !703
  %call = call noundef ptr @_ZNSaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEE8allocateEm(ptr noundef nonnull align 1 dereferenceable(1) %0, i64 noundef %1), !dbg !704
  ret ptr %call, !dbg !705
}

; Function Attrs: alwaysinline mustprogress uwtable
define linkonce_odr dso_local noundef ptr @_ZNSaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEE8allocateEm(ptr noundef nonnull align 1 dereferenceable(1) %this, i64 noundef %__n) #8 comdat align 2 !dbg !706 {
entry:
  %this.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load i64, ptr %__n.addr, align 8, !dbg !707
  %call = call noundef ptr @_ZNSt15__new_allocatorISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEE8allocateEmPKv(ptr noundef nonnull align 1 dereferenceable(1) %this1, i64 noundef %0, ptr noundef null), !dbg !708
  ret ptr %call, !dbg !709
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt15__new_allocatorISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEE8allocateEmPKv(ptr noundef nonnull align 1 dereferenceable(1) %this, i64 noundef %__n, ptr noundef %0) #0 comdat align 2 !dbg !710 {
entry:
  %this.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  %.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  store ptr %0, ptr %.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %1 = load i64, ptr %__n.addr, align 8, !dbg !711
  %call = call noundef i64 @_ZNKSt15__new_allocatorISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEE11_M_max_sizeEv(ptr noundef nonnull align 1 dereferenceable(1) %this1) #15, !dbg !712
  %cmp = icmp ugt i64 %1, %call, !dbg !713
  br i1 %cmp, label %if.then, label %if.end4, !dbg !714

if.then:                                          ; preds = %entry
  %2 = load i64, ptr %__n.addr, align 8, !dbg !715
  %cmp2 = icmp ugt i64 %2, 384307168202282325, !dbg !716
  br i1 %cmp2, label %if.then3, label %if.end, !dbg !715

if.then3:                                         ; preds = %if.then
  call void @_ZSt28__throw_bad_array_new_lengthv() #20, !dbg !717
  unreachable, !dbg !717

if.end:                                           ; preds = %if.then
  call void @_ZSt17__throw_bad_allocv() #20, !dbg !718
  unreachable, !dbg !718

if.end4:                                          ; preds = %entry
  %3 = load i64, ptr %__n.addr, align 8, !dbg !719
  %mul = mul i64 %3, 48, !dbg !720
  %call5 = call noalias noundef nonnull ptr @_Znwm(i64 noundef %mul) #16, !dbg !721
  ret ptr %call5, !dbg !722
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZNKSt15__new_allocatorISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEE11_M_max_sizeEv(ptr noundef nonnull align 1 dereferenceable(1) %this) #6 comdat align 2 !dbg !723 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  ret i64 192153584101141162, !dbg !724
}

; Function Attrs: noreturn
declare void @_ZSt28__throw_bad_array_new_lengthv() #11

; Function Attrs: noreturn
declare void @_ZSt17__throw_bad_allocv() #11

; Function Attrs: alwaysinline mustprogress uwtable
define linkonce_odr dso_local void @_ZNSt16allocator_traitsISaISt13_Rb_tree_nodeISt4pairIKiP5ScoreEEEE9constructIS5_JRKSt21piecewise_construct_tSt5tupleIJOiEESD_IJEEEEEvRS7_PT_DpOT0_(ptr noundef nonnull align 1 dereferenceable(1) %__a, ptr noundef %__p, ptr noundef nonnull align 1 dereferenceable(1) %__args, ptr noundef nonnull align 8 dereferenceable(8) %__args1, ptr noundef nonnull align 1 dereferenceable(1) %__args3) #8 comdat align 2 !dbg !725 {
entry:
  %__a.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  %__args.addr2 = alloca ptr, align 8
  %__args.addr4 = alloca ptr, align 8
  store ptr %__a, ptr %__a.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  store ptr %__args1, ptr %__args.addr2, align 8
  store ptr %__args3, ptr %__args.addr4, align 8
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !726
  %1 = load ptr, ptr %__args.addr, align 8, !dbg !727
  %2 = load ptr, ptr %__args.addr2, align 8, !dbg !727
  %3 = load ptr, ptr %__args.addr4, align 8, !dbg !727
  %call = call noundef ptr @_ZSt12construct_atISt4pairIKiP5ScoreEJRKSt21piecewise_construct_tSt5tupleIJOiEES8_IJEEEEDTgsnwcvPvLi0E_T_pispclsr3stdE7declvalIT0_EEEEPSD_DpOSE_(ptr noundef %0, ptr noundef nonnull align 1 dereferenceable(1) %1, ptr noundef nonnull align 8 dereferenceable(8) %2, ptr noundef nonnull align 1 dereferenceable(1) %3), !dbg !728
  ret void, !dbg !729
}

declare void @__cxa_rethrow()

declare void @__cxa_end_catch()

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef ptr @_ZSt12construct_atISt4pairIKiP5ScoreEJRKSt21piecewise_construct_tSt5tupleIJOiEES8_IJEEEEDTgsnwcvPvLi0E_T_pispclsr3stdE7declvalIT0_EEEEPSD_DpOSE_(ptr noundef %__location, ptr noundef nonnull align 1 dereferenceable(1) %__args, ptr noundef nonnull align 8 dereferenceable(8) %__args1, ptr noundef nonnull align 1 dereferenceable(1) %__args3) #0 comdat !dbg !730 {
entry:
  %__location.addr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  %__args.addr2 = alloca ptr, align 8
  %__args.addr4 = alloca ptr, align 8
  %agg.tmp = alloca %"struct.std::piecewise_construct_t", align 1
  %agg.tmp5 = alloca %"class.std::tuple", align 8
  %agg.tmp6 = alloca %"class.std::tuple.3", align 1
  store ptr %__location, ptr %__location.addr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  store ptr %__args1, ptr %__args.addr2, align 8
  store ptr %__args3, ptr %__args.addr4, align 8
  %0 = load ptr, ptr %__location.addr, align 8, !dbg !731
  %1 = load ptr, ptr %__args.addr, align 8, !dbg !732
  %2 = load ptr, ptr %__args.addr2, align 8, !dbg !732
  call void @_ZNSt5tupleIJOiEEC2EOS1_(ptr noundef nonnull align 8 dereferenceable(8) %agg.tmp5, ptr noundef nonnull align 8 dereferenceable(8) %2) #15, !dbg !733
  %3 = load ptr, ptr %__args.addr4, align 8, !dbg !732
  call void @_ZNSt4pairIKiP5ScoreEC2IJOiEJEEESt21piecewise_construct_tSt5tupleIJDpT_EES7_IJDpT0_EE(ptr noundef nonnull align 8 dereferenceable(16) %0, ptr noundef %agg.tmp5), !dbg !734
  ret ptr %0, !dbg !735
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt5tupleIJOiEEC2EOS1_(ptr noundef nonnull align 8 dereferenceable(8) %this, ptr noundef nonnull align 8 dereferenceable(8) %0) unnamed_addr #2 comdat align 2 !dbg !736 {
entry:
  %this.addr = alloca ptr, align 8
  %.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %0, ptr %.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %1 = load ptr, ptr %.addr, align 8, !dbg !737
  call void @_ZNSt11_Tuple_implILm0EJOiEEC2EOS1_(ptr noundef nonnull align 8 dereferenceable(8) %this1, ptr noundef nonnull align 8 dereferenceable(8) %1) #15, !dbg !737
  ret void, !dbg !738
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNSt4pairIKiP5ScoreEC2IJOiEJEEESt21piecewise_construct_tSt5tupleIJDpT_EES7_IJDpT0_EE(ptr noundef nonnull align 8 dereferenceable(16) %this, ptr noundef %__first) unnamed_addr #0 comdat align 2 !dbg !739 {
entry:
  %0 = alloca %"struct.std::piecewise_construct_t", align 1
  %__second = alloca %"class.std::tuple.3", align 1
  %this.addr = alloca ptr, align 8
  %__first.indirect_addr = alloca ptr, align 8
  %agg.tmp = alloca %"struct.std::_Index_tuple", align 1
  %agg.tmp3 = alloca %"struct.std::_Index_tuple.6", align 1
  store ptr %this, ptr %this.addr, align 8
  store ptr %__first, ptr %__first.indirect_addr, align 8
  %this2 = load ptr, ptr %this.addr, align 8
  call void @_ZNSt4pairIKiP5ScoreEC2IJOiEJLm0EEJETpTnmJEEERSt5tupleIJDpT_EERS6_IJDpT1_EESt12_Index_tupleIJXspT0_EEESF_IJXspT2_EEE(ptr noundef nonnull align 8 dereferenceable(16) %this2, ptr noundef nonnull align 8 dereferenceable(8) %__first, ptr noundef nonnull align 1 dereferenceable(1) %__second), !dbg !740
  ret void, !dbg !741
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt11_Tuple_implILm0EJOiEEC2EOS1_(ptr noundef nonnull align 8 dereferenceable(8) %this, ptr noundef nonnull align 8 dereferenceable(8) %__in) unnamed_addr #2 comdat align 2 !dbg !742 {
entry:
  %this.addr = alloca ptr, align 8
  %__in.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__in, ptr %__in.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__in.addr, align 8, !dbg !743
  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %this1, ptr align 8 %0, i64 8, i1 false), !dbg !744
  ret void, !dbg !745
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt4pairIKiP5ScoreEC2IJOiEJLm0EEJETpTnmJEEERSt5tupleIJDpT_EERS6_IJDpT1_EESt12_Index_tupleIJXspT0_EEESF_IJXspT2_EEE(ptr noundef nonnull align 8 dereferenceable(16) %this, ptr noundef nonnull align 8 dereferenceable(8) %__tuple1, ptr noundef nonnull align 1 dereferenceable(1) %__tuple2) unnamed_addr #2 comdat align 2 !dbg !746 {
entry:
  %0 = alloca %"struct.std::_Index_tuple", align 1
  %1 = alloca %"struct.std::_Index_tuple.6", align 1
  %this.addr = alloca ptr, align 8
  %__tuple1.addr = alloca ptr, align 8
  %__tuple2.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__tuple1, ptr %__tuple1.addr, align 8
  store ptr %__tuple2, ptr %__tuple2.addr, align 8
  %this2 = load ptr, ptr %this.addr, align 8
  %first = getelementptr inbounds %"struct.std::pair", ptr %this2, i32 0, i32 0, !dbg !747
  %2 = load ptr, ptr %__tuple1.addr, align 8, !dbg !748
  %call = call noundef nonnull align 4 dereferenceable(4) ptr @_ZSt3getILm0EJOiEERNSt13tuple_elementIXT_ESt5tupleIJDpT0_EEE4typeERS5_(ptr noundef nonnull align 8 dereferenceable(8) %2) #15, !dbg !749
  %3 = load i32, ptr %call, align 4, !dbg !750
  store i32 %3, ptr %first, align 8, !dbg !747
  %second = getelementptr inbounds %"struct.std::pair", ptr %this2, i32 0, i32 1, !dbg !751
  store ptr null, ptr %second, align 8, !dbg !751
  ret void, !dbg !752
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 4 dereferenceable(4) ptr @_ZSt3getILm0EJOiEERNSt13tuple_elementIXT_ESt5tupleIJDpT0_EEE4typeERS5_(ptr noundef nonnull align 8 dereferenceable(8) %__t) #2 comdat !dbg !753 {
entry:
  %__t.addr = alloca ptr, align 8
  store ptr %__t, ptr %__t.addr, align 8
  %0 = load ptr, ptr %__t.addr, align 8, !dbg !754
  %call = call noundef nonnull align 4 dereferenceable(4) ptr @_ZSt12__get_helperILm0EOiJEERT0_RSt11_Tuple_implIXT_EJS1_DpT1_EE(ptr noundef nonnull align 8 dereferenceable(8) %0) #15, !dbg !755
  ret ptr %call, !dbg !756
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 4 dereferenceable(4) ptr @_ZSt12__get_helperILm0EOiJEERT0_RSt11_Tuple_implIXT_EJS1_DpT1_EE(ptr noundef nonnull align 8 dereferenceable(8) %__t) #2 comdat !dbg !757 {
entry:
  %__t.addr = alloca ptr, align 8
  store ptr %__t, ptr %__t.addr, align 8
  %0 = load ptr, ptr %__t.addr, align 8, !dbg !758
  %call = call noundef nonnull align 4 dereferenceable(4) ptr @_ZNSt11_Tuple_implILm0EJOiEE7_M_headERS1_(ptr noundef nonnull align 8 dereferenceable(8) %0) #15, !dbg !759
  ret ptr %call, !dbg !760
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 4 dereferenceable(4) ptr @_ZNSt11_Tuple_implILm0EJOiEE7_M_headERS1_(ptr noundef nonnull align 8 dereferenceable(8) %__t) #2 comdat align 2 !dbg !761 {
entry:
  %__t.addr = alloca ptr, align 8
  store ptr %__t, ptr %__t.addr, align 8
  %0 = load ptr, ptr %__t.addr, align 8, !dbg !762
  %call = call noundef nonnull align 4 dereferenceable(4) ptr @_ZNSt10_Head_baseILm0EOiLb0EE7_M_headERS1_(ptr noundef nonnull align 8 dereferenceable(8) %0) #15, !dbg !763
  ret ptr %call, !dbg !764
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 4 dereferenceable(4) ptr @_ZNSt10_Head_baseILm0EOiLb0EE7_M_headERS1_(ptr noundef nonnull align 8 dereferenceable(8) %__b) #2 comdat align 2 !dbg !765 {
entry:
  %__b.addr = alloca ptr, align 8
  store ptr %__b, ptr %__b.addr, align 8
  %0 = load ptr, ptr %__b.addr, align 8, !dbg !766
  %_M_head_impl = getelementptr inbounds %"struct.std::_Head_base", ptr %0, i32 0, i32 0, !dbg !767
  %1 = load ptr, ptr %_M_head_impl, align 8, !dbg !767
  ret ptr %1, !dbg !768
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local ptr @_ZNKSt23_Rb_tree_const_iteratorISt4pairIKiP5ScoreEE13_M_const_castEv(ptr noundef nonnull align 8 dereferenceable(8) %this) #2 comdat align 2 !dbg !769 {
entry:
  %retval = alloca %"struct.std::_Rb_tree_iterator", align 8
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_node = getelementptr inbounds %"struct.std::_Rb_tree_const_iterator", ptr %this1, i32 0, i32 0, !dbg !770
  %0 = load ptr, ptr %_M_node, align 8, !dbg !770
  call void @_ZNSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEEC2EPSt18_Rb_tree_node_base(ptr noundef nonnull align 8 dereferenceable(8) %retval, ptr noundef %0) #15, !dbg !771
  %coerce.dive = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %retval, i32 0, i32 0, !dbg !772
  %1 = load ptr, ptr %coerce.dive, align 8, !dbg !772
  ret ptr %1, !dbg !772
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZNKSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE4sizeEv(ptr noundef nonnull align 8 dereferenceable(48) %this) #2 comdat align 2 !dbg !773 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !774
  %add.ptr = getelementptr inbounds i8, ptr %_M_impl, i64 8, !dbg !774
  %_M_node_count = getelementptr inbounds %"struct.std::_Rb_tree_header", ptr %add.ptr, i32 0, i32 1, !dbg !775
  %0 = load i64, ptr %_M_node_count, align 8, !dbg !775
  ret i64 %0, !dbg !776
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef nonnull align 4 dereferenceable(4) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_S_keyEPKSt18_Rb_tree_node_base(ptr noundef %__x) #0 comdat align 2 !dbg !777 {
entry:
  %__x.addr = alloca ptr, align 8
  store ptr %__x, ptr %__x.addr, align 8
  %0 = load ptr, ptr %__x.addr, align 8, !dbg !778
  %call = call noundef nonnull align 4 dereferenceable(4) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_S_keyEPKSt13_Rb_tree_nodeIS4_E(ptr noundef %0), !dbg !779
  ret ptr %call, !dbg !780
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE12_M_rightmostEv(ptr noundef nonnull align 8 dereferenceable(48) %this) #2 comdat align 2 !dbg !781 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !782
  %add.ptr = getelementptr inbounds i8, ptr %_M_impl, i64 8, !dbg !783
  %_M_header = getelementptr inbounds %"struct.std::_Rb_tree_header", ptr %add.ptr, i32 0, i32 0, !dbg !784
  %_M_right = getelementptr inbounds %"struct.std::_Rb_tree_node_base", ptr %_M_header, i32 0, i32 3, !dbg !785
  ret ptr %_M_right, !dbg !786
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt4pairIPSt18_Rb_tree_node_baseS1_EC2ERKS1_S4_Qcl16_S_constructibleIRKT_RKT0_EE(ptr noundef nonnull align 8 dereferenceable(16) %this, ptr noundef nonnull align 8 dereferenceable(8) %__x, ptr noundef nonnull align 8 dereferenceable(8) %__y) unnamed_addr #2 comdat align 2 !dbg !787 {
entry:
  %this.addr = alloca ptr, align 8
  %__x.addr = alloca ptr, align 8
  %__y.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__x, ptr %__x.addr, align 8
  store ptr %__y, ptr %__y.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %first = getelementptr inbounds %"struct.std::pair.4", ptr %this1, i32 0, i32 0, !dbg !789
  %0 = load ptr, ptr %__x.addr, align 8, !dbg !790
  %1 = load ptr, ptr %0, align 8, !dbg !790
  store ptr %1, ptr %first, align 8, !dbg !789
  %second = getelementptr inbounds %"struct.std::pair.4", ptr %this1, i32 0, i32 1, !dbg !791
  %2 = load ptr, ptr %__y.addr, align 8, !dbg !792
  %3 = load ptr, ptr %2, align 8, !dbg !792
  store ptr %3, ptr %second, align 8, !dbg !791
  ret void, !dbg !793
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local { ptr, ptr } @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE24_M_get_insert_unique_posERS1_(ptr noundef nonnull align 8 dereferenceable(48) %this, ptr noundef nonnull align 4 dereferenceable(4) %__k) #0 comdat align 2 !dbg !794 {
entry:
  %retval = alloca %"struct.std::pair.4", align 8
  %this.addr = alloca ptr, align 8
  %__k.addr = alloca ptr, align 8
  %__x = alloca ptr, align 8
  %__y = alloca ptr, align 8
  %__comp = alloca i8, align 1
  %__j = alloca %"struct.std::_Rb_tree_iterator", align 8
  %ref.tmp = alloca %"struct.std::_Rb_tree_iterator", align 8
  %cleanup.dest.slot = alloca i32, align 4
  %ref.tmp22 = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__k, ptr %__k.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %__x) #15, !dbg !795
  %call = call noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE8_M_beginEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !796
  store ptr %call, ptr %__x, align 8, !dbg !797
  call void @llvm.lifetime.start.p0(i64 8, ptr %__y) #15, !dbg !798
  %call2 = call noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_M_endEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !799
  store ptr %call2, ptr %__y, align 8, !dbg !800
  call void @llvm.lifetime.start.p0(i64 1, ptr %__comp) #15, !dbg !801
  store i8 1, ptr %__comp, align 1, !dbg !802
  br label %while.cond, !dbg !803

while.cond:                                       ; preds = %cond.end, %entry
  %0 = load ptr, ptr %__x, align 8, !dbg !804
  %cmp = icmp ne ptr %0, null, !dbg !805
  br i1 %cmp, label %while.body, label %while.end, !dbg !803

while.body:                                       ; preds = %while.cond
  %1 = load ptr, ptr %__x, align 8, !dbg !806
  store ptr %1, ptr %__y, align 8, !dbg !807
  %_M_impl = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !808
  %_M_key_compare = getelementptr inbounds %"struct.std::_Rb_tree_key_compare", ptr %_M_impl, i32 0, i32 0, !dbg !809
  %2 = load ptr, ptr %__k.addr, align 8, !dbg !810
  %3 = load ptr, ptr %__x, align 8, !dbg !811
  %call3 = call noundef nonnull align 4 dereferenceable(4) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_S_keyEPKSt13_Rb_tree_nodeIS4_E(ptr noundef %3), !dbg !812
  %call4 = call noundef zeroext i1 @_ZNKSt4lessIiEclERKiS2_(ptr noundef nonnull align 1 dereferenceable(1) %_M_key_compare, ptr noundef nonnull align 4 dereferenceable(4) %2, ptr noundef nonnull align 4 dereferenceable(4) %call3), !dbg !808
  %frombool = zext i1 %call4 to i8, !dbg !813
  store i8 %frombool, ptr %__comp, align 1, !dbg !813
  %4 = load i8, ptr %__comp, align 1, !dbg !814
  %5 = icmp ule i8 %4, 1, !dbg !814, !nosanitize !12
  %6 = zext i8 %4 to i64, !dbg !814, !nosanitize !12
  br i1 %5, label %cont, label %trap, !dbg !814, !nosanitize !12

trap:                                             ; preds = %while.body
  call void @llvm.ubsantrap(i8 10) #18, !dbg !814, !nosanitize !12
  unreachable, !dbg !814, !nosanitize !12

cont:                                             ; preds = %while.body
  %tobool = trunc i8 %4 to i1, !dbg !814
  br i1 %tobool, label %cond.true, label %cond.false, !dbg !814

cond.true:                                        ; preds = %cont
  %7 = load ptr, ptr %__x, align 8, !dbg !815
  %call5 = call noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE7_S_leftEPSt18_Rb_tree_node_base(ptr noundef %7) #15, !dbg !816
  br label %cond.end, !dbg !814

cond.false:                                       ; preds = %cont
  %8 = load ptr, ptr %__x, align 8, !dbg !817
  %call6 = call noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE8_S_rightEPSt18_Rb_tree_node_base(ptr noundef %8) #15, !dbg !818
  br label %cond.end, !dbg !814

cond.end:                                         ; preds = %cond.false, %cond.true
  %cond = phi ptr [ %call5, %cond.true ], [ %call6, %cond.false ], !dbg !814
  store ptr %cond, ptr %__x, align 8, !dbg !819
  br label %while.cond, !dbg !803, !llvm.loop !820

while.end:                                        ; preds = %while.cond
  call void @llvm.lifetime.start.p0(i64 8, ptr %__j) #15, !dbg !822
  %9 = load ptr, ptr %__y, align 8, !dbg !823
  call void @_ZNSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEEC2EPSt18_Rb_tree_node_base(ptr noundef nonnull align 8 dereferenceable(8) %__j, ptr noundef %9) #15, !dbg !824
  %10 = load i8, ptr %__comp, align 1, !dbg !825
  %11 = icmp ule i8 %10, 1, !dbg !825, !nosanitize !12
  %12 = zext i8 %10 to i64, !dbg !825, !nosanitize !12
  br i1 %11, label %cont8, label %trap7, !dbg !825, !nosanitize !12

trap7:                                            ; preds = %while.end
  call void @llvm.ubsantrap(i8 10) #18, !dbg !825, !nosanitize !12
  unreachable, !dbg !825, !nosanitize !12

cont8:                                            ; preds = %while.end
  %tobool9 = trunc i8 %10 to i1, !dbg !825
  br i1 %tobool9, label %if.then, label %if.end14, !dbg !825

if.then:                                          ; preds = %cont8
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp) #15, !dbg !826
  %call10 = call ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE5beginEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !826
  %coerce.dive = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %ref.tmp, i32 0, i32 0, !dbg !826
  store ptr %call10, ptr %coerce.dive, align 8, !dbg !826
  %call11 = call noundef zeroext i1 @_ZSteqRKSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEES7_(ptr noundef nonnull align 8 dereferenceable(8) %__j, ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp) #15, !dbg !827
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp) #15, !dbg !828
  br i1 %call11, label %if.then12, label %if.else, !dbg !828

if.then12:                                        ; preds = %if.then
  call void @_ZNSt4pairIPSt18_Rb_tree_node_baseS1_EC2IRPSt13_Rb_tree_nodeIS_IKiP5ScoreEERS1_Qaacl16_S_constructibleITL0__TL0_0_EEntcl10_S_danglesISD_SE_EEEEOT_OT0_(ptr noundef nonnull align 8 dereferenceable(16) %retval, ptr noundef nonnull align 8 dereferenceable(8) %__x, ptr noundef nonnull align 8 dereferenceable(8) %__y) #15, !dbg !829
  store i32 1, ptr %cleanup.dest.slot, align 4
  br label %cleanup, !dbg !830

if.else:                                          ; preds = %if.then
  %call13 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEEmmEv(ptr noundef nonnull align 8 dereferenceable(8) %__j) #15, !dbg !831
  br label %if.end

if.end:                                           ; preds = %if.else
  br label %if.end14, !dbg !832

if.end14:                                         ; preds = %if.end, %cont8
  %_M_impl15 = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !833
  %_M_key_compare16 = getelementptr inbounds %"struct.std::_Rb_tree_key_compare", ptr %_M_impl15, i32 0, i32 0, !dbg !834
  %_M_node = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %__j, i32 0, i32 0, !dbg !835
  %13 = load ptr, ptr %_M_node, align 8, !dbg !835
  %call17 = call noundef nonnull align 4 dereferenceable(4) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_S_keyEPKSt18_Rb_tree_node_base(ptr noundef %13), !dbg !836
  %14 = load ptr, ptr %__k.addr, align 8, !dbg !837
  %call18 = call noundef zeroext i1 @_ZNKSt4lessIiEclERKiS2_(ptr noundef nonnull align 1 dereferenceable(1) %_M_key_compare16, ptr noundef nonnull align 4 dereferenceable(4) %call17, ptr noundef nonnull align 4 dereferenceable(4) %14), !dbg !833
  br i1 %call18, label %if.then19, label %if.end20, !dbg !833

if.then19:                                        ; preds = %if.end14
  call void @_ZNSt4pairIPSt18_Rb_tree_node_baseS1_EC2IRPSt13_Rb_tree_nodeIS_IKiP5ScoreEERS1_Qaacl16_S_constructibleITL0__TL0_0_EEntcl10_S_danglesISD_SE_EEEEOT_OT0_(ptr noundef nonnull align 8 dereferenceable(16) %retval, ptr noundef nonnull align 8 dereferenceable(8) %__x, ptr noundef nonnull align 8 dereferenceable(8) %__y) #15, !dbg !838
  store i32 1, ptr %cleanup.dest.slot, align 4
  br label %cleanup, !dbg !839

if.end20:                                         ; preds = %if.end14
  %_M_node21 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %__j, i32 0, i32 0, !dbg !840
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp22) #15, !dbg !841
  store ptr null, ptr %ref.tmp22, align 8, !dbg !841
  call void @_ZNSt4pairIPSt18_Rb_tree_node_baseS1_EC2ERKS1_S4_Qcl16_S_constructibleIRKT_RKT0_EE(ptr noundef nonnull align 8 dereferenceable(16) %retval, ptr noundef nonnull align 8 dereferenceable(8) %_M_node21, ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp22) #15, !dbg !842
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp22) #15, !dbg !843
  store i32 1, ptr %cleanup.dest.slot, align 4
  br label %cleanup, !dbg !843

cleanup:                                          ; preds = %if.end20, %if.then19, %if.then12
  call void @llvm.lifetime.end.p0(i64 8, ptr %__j) #15, !dbg !844
  call void @llvm.lifetime.end.p0(i64 1, ptr %__comp) #15, !dbg !844
  call void @llvm.lifetime.end.p0(i64 8, ptr %__y) #15, !dbg !844
  call void @llvm.lifetime.end.p0(i64 8, ptr %__x) #15, !dbg !844
  %15 = load { ptr, ptr }, ptr %retval, align 8, !dbg !844
  ret { ptr, ptr } %15, !dbg !844
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE11_M_leftmostEv(ptr noundef nonnull align 8 dereferenceable(48) %this) #2 comdat align 2 !dbg !845 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !846
  %add.ptr = getelementptr inbounds i8, ptr %_M_impl, i64 8, !dbg !847
  %_M_header = getelementptr inbounds %"struct.std::_Rb_tree_header", ptr %add.ptr, i32 0, i32 0, !dbg !848
  %_M_left = getelementptr inbounds %"struct.std::_Rb_tree_node_base", ptr %_M_header, i32 0, i32 2, !dbg !849
  ret ptr %_M_left, !dbg !850
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt4pairIPSt18_Rb_tree_node_baseS1_EC2IRS1_S4_Qaacl16_S_constructibleITL0__TL0_0_EEntcl10_S_danglesIS5_S6_EEEEOT_OT0_(ptr noundef nonnull align 8 dereferenceable(16) %this, ptr noundef nonnull align 8 dereferenceable(8) %__x, ptr noundef nonnull align 8 dereferenceable(8) %__y) unnamed_addr #2 comdat align 2 !dbg !851 {
entry:
  %this.addr = alloca ptr, align 8
  %__x.addr = alloca ptr, align 8
  %__y.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__x, ptr %__x.addr, align 8
  store ptr %__y, ptr %__y.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %first = getelementptr inbounds %"struct.std::pair.4", ptr %this1, i32 0, i32 0, !dbg !852
  %0 = load ptr, ptr %__x.addr, align 8, !dbg !853
  %1 = load ptr, ptr %0, align 8, !dbg !854
  store ptr %1, ptr %first, align 8, !dbg !852
  %second = getelementptr inbounds %"struct.std::pair.4", ptr %this1, i32 0, i32 1, !dbg !855
  %2 = load ptr, ptr %__y.addr, align 8, !dbg !856
  %3 = load ptr, ptr %2, align 8, !dbg !857
  store ptr %3, ptr %second, align 8, !dbg !855
  ret void, !dbg !858
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEEmmEv(ptr noundef nonnull align 8 dereferenceable(8) %this) #2 comdat align 2 !dbg !859 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_node = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %this1, i32 0, i32 0, !dbg !860
  %0 = load ptr, ptr %_M_node, align 8, !dbg !860
  %call = call noundef ptr @_ZSt18_Rb_tree_decrementPSt18_Rb_tree_node_base(ptr noundef %0) #21, !dbg !861
  %_M_node2 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %this1, i32 0, i32 0, !dbg !862
  store ptr %call, ptr %_M_node2, align 8, !dbg !863
  ret ptr %this1, !dbg !864
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEEppEv(ptr noundef nonnull align 8 dereferenceable(8) %this) #2 comdat align 2 !dbg !865 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_node = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %this1, i32 0, i32 0, !dbg !866
  %0 = load ptr, ptr %_M_node, align 8, !dbg !866
  %call = call noundef ptr @_ZSt18_Rb_tree_incrementPSt18_Rb_tree_node_base(ptr noundef %0) #21, !dbg !867
  %_M_node2 = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %this1, i32 0, i32 0, !dbg !868
  store ptr %call, ptr %_M_node2, align 8, !dbg !869
  ret ptr %this1, !dbg !870
}

; Function Attrs: cold noreturn nounwind
declare void @llvm.ubsantrap(i8 immarg) #12

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE5beginEv(ptr noundef nonnull align 8 dereferenceable(48) %this) #2 comdat align 2 !dbg !871 {
entry:
  %retval = alloca %"struct.std::_Rb_tree_iterator", align 8
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !872
  %add.ptr = getelementptr inbounds i8, ptr %_M_impl, i64 8, !dbg !873
  %_M_header = getelementptr inbounds %"struct.std::_Rb_tree_header", ptr %add.ptr, i32 0, i32 0, !dbg !874
  %_M_left = getelementptr inbounds %"struct.std::_Rb_tree_node_base", ptr %_M_header, i32 0, i32 2, !dbg !875
  %0 = load ptr, ptr %_M_left, align 8, !dbg !875
  call void @_ZNSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEEC2EPSt18_Rb_tree_node_base(ptr noundef nonnull align 8 dereferenceable(8) %retval, ptr noundef %0) #15, !dbg !876
  %coerce.dive = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %retval, i32 0, i32 0, !dbg !877
  %1 = load ptr, ptr %coerce.dive, align 8, !dbg !877
  ret ptr %1, !dbg !877
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt4pairIPSt18_Rb_tree_node_baseS1_EC2IRPSt13_Rb_tree_nodeIS_IKiP5ScoreEERS1_Qaacl16_S_constructibleITL0__TL0_0_EEntcl10_S_danglesISD_SE_EEEEOT_OT0_(ptr noundef nonnull align 8 dereferenceable(16) %this, ptr noundef nonnull align 8 dereferenceable(8) %__x, ptr noundef nonnull align 8 dereferenceable(8) %__y) unnamed_addr #2 comdat align 2 !dbg !878 {
entry:
  %this.addr = alloca ptr, align 8
  %__x.addr = alloca ptr, align 8
  %__y.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__x, ptr %__x.addr, align 8
  store ptr %__y, ptr %__y.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %first = getelementptr inbounds %"struct.std::pair.4", ptr %this1, i32 0, i32 0, !dbg !879
  %0 = load ptr, ptr %__x.addr, align 8, !dbg !880
  %1 = load ptr, ptr %0, align 8, !dbg !881
  store ptr %1, ptr %first, align 8, !dbg !879
  %second = getelementptr inbounds %"struct.std::pair.4", ptr %this1, i32 0, i32 1, !dbg !882
  %2 = load ptr, ptr %__y.addr, align 8, !dbg !883
  %3 = load ptr, ptr %2, align 8, !dbg !884
  store ptr %3, ptr %second, align 8, !dbg !882
  ret void, !dbg !885
}

; Function Attrs: nounwind willreturn memory(read)
declare noundef ptr @_ZSt18_Rb_tree_decrementPSt18_Rb_tree_node_base(ptr noundef) #13

; Function Attrs: nounwind willreturn memory(read)
declare noundef ptr @_ZSt18_Rb_tree_incrementPSt18_Rb_tree_node_base(ptr noundef) #13

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE14_M_insert_nodeEPSt18_Rb_tree_node_baseSC_PSt13_Rb_tree_nodeIS4_E(ptr noundef nonnull align 8 dereferenceable(48) %this, ptr noundef %__x, ptr noundef %__p, ptr noundef %__z) #0 comdat align 2 !dbg !886 {
entry:
  %retval = alloca %"struct.std::_Rb_tree_iterator", align 8
  %this.addr = alloca ptr, align 8
  %__x.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__z.addr = alloca ptr, align 8
  %__insert_left = alloca i8, align 1
  store ptr %this, ptr %this.addr, align 8
  store ptr %__x, ptr %__x.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store ptr %__z, ptr %__z.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @llvm.lifetime.start.p0(i64 1, ptr %__insert_left) #15, !dbg !887
  %0 = load ptr, ptr %__x.addr, align 8, !dbg !888
  %cmp = icmp ne ptr %0, null, !dbg !889
  br i1 %cmp, label %lor.end, label %lor.lhs.false, !dbg !890

lor.lhs.false:                                    ; preds = %entry
  %1 = load ptr, ptr %__p.addr, align 8, !dbg !891
  %call = call noundef ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_M_endEv(ptr noundef nonnull align 8 dereferenceable(48) %this1) #15, !dbg !892
  %cmp2 = icmp eq ptr %1, %call, !dbg !893
  br i1 %cmp2, label %lor.end, label %lor.rhs, !dbg !894

lor.rhs:                                          ; preds = %lor.lhs.false
  %_M_impl = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !895
  %_M_key_compare = getelementptr inbounds %"struct.std::_Rb_tree_key_compare", ptr %_M_impl, i32 0, i32 0, !dbg !896
  %2 = load ptr, ptr %__z.addr, align 8, !dbg !897
  %call3 = call noundef nonnull align 4 dereferenceable(4) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_S_keyEPKSt13_Rb_tree_nodeIS4_E(ptr noundef %2), !dbg !898
  %3 = load ptr, ptr %__p.addr, align 8, !dbg !899
  %call4 = call noundef nonnull align 4 dereferenceable(4) ptr @_ZNSt8_Rb_treeIiSt4pairIKiP5ScoreESt10_Select1stIS4_ESt4lessIiESaIS4_EE6_S_keyEPKSt18_Rb_tree_node_base(ptr noundef %3), !dbg !900
  %call5 = call noundef zeroext i1 @_ZNKSt4lessIiEclERKiS2_(ptr noundef nonnull align 1 dereferenceable(1) %_M_key_compare, ptr noundef nonnull align 4 dereferenceable(4) %call3, ptr noundef nonnull align 4 dereferenceable(4) %call4), !dbg !895
  br label %lor.end, !dbg !894

lor.end:                                          ; preds = %lor.rhs, %lor.lhs.false, %entry
  %4 = phi i1 [ true, %lor.lhs.false ], [ true, %entry ], [ %call5, %lor.rhs ]
  %frombool = zext i1 %4 to i8, !dbg !901
  store i8 %frombool, ptr %__insert_left, align 1, !dbg !901
  %5 = load i8, ptr %__insert_left, align 1, !dbg !902
  %6 = icmp ule i8 %5, 1, !dbg !902, !nosanitize !12
  %7 = zext i8 %5 to i64, !dbg !902, !nosanitize !12
  br i1 %6, label %cont, label %trap, !dbg !902, !nosanitize !12

trap:                                             ; preds = %lor.end
  call void @llvm.ubsantrap(i8 10) #18, !dbg !902, !nosanitize !12
  unreachable, !dbg !902, !nosanitize !12

cont:                                             ; preds = %lor.end
  %tobool = trunc i8 %5 to i1, !dbg !902
  %8 = load ptr, ptr %__z.addr, align 8, !dbg !903
  %9 = load ptr, ptr %__p.addr, align 8, !dbg !904
  %_M_impl6 = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !905
  %add.ptr = getelementptr inbounds i8, ptr %_M_impl6, i64 8, !dbg !906
  %_M_header = getelementptr inbounds %"struct.std::_Rb_tree_header", ptr %add.ptr, i32 0, i32 0, !dbg !907
  call void @_ZSt29_Rb_tree_insert_and_rebalancebPSt18_Rb_tree_node_baseS0_RS_(i1 noundef zeroext %tobool, ptr noundef %8, ptr noundef %9, ptr noundef nonnull align 8 dereferenceable(32) %_M_header) #15, !dbg !908
  %_M_impl7 = getelementptr inbounds %"class.std::_Rb_tree", ptr %this1, i32 0, i32 0, !dbg !909
  %add.ptr8 = getelementptr inbounds i8, ptr %_M_impl7, i64 8, !dbg !909
  %_M_node_count = getelementptr inbounds %"struct.std::_Rb_tree_header", ptr %add.ptr8, i32 0, i32 1, !dbg !910
  %10 = load i64, ptr %_M_node_count, align 8, !dbg !911
  %inc = add i64 %10, 1, !dbg !911
  store i64 %inc, ptr %_M_node_count, align 8, !dbg !911
  %11 = load ptr, ptr %__z.addr, align 8, !dbg !912
  call void @_ZNSt17_Rb_tree_iteratorISt4pairIKiP5ScoreEEC2EPSt18_Rb_tree_node_base(ptr noundef nonnull align 8 dereferenceable(8) %retval, ptr noundef %11) #15, !dbg !913
  call void @llvm.lifetime.end.p0(i64 1, ptr %__insert_left) #15, !dbg !914
  %coerce.dive = getelementptr inbounds %"struct.std::_Rb_tree_iterator", ptr %retval, i32 0, i32 0, !dbg !914
  %12 = load ptr, ptr %coerce.dive, align 8, !dbg !914
  ret ptr %12, !dbg !914
}

; Function Attrs: nounwind
declare void @_ZSt29_Rb_tree_insert_and_rebalancebPSt18_Rb_tree_node_baseS0_RS_(i1 noundef zeroext, ptr noundef, ptr noundef, ptr noundef nonnull align 8 dereferenceable(32)) #14

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt5tupleIJOiEEC2IJiELb1ETnNSt9enable_ifIXclsr4_TCCIXT0_EEE29__is_implicitly_constructibleIDpT_EEEbE4typeELb1EEEDpOS4_(ptr noundef nonnull align 8 dereferenceable(8) %this, ptr noundef nonnull align 4 dereferenceable(4) %__elements) unnamed_addr #2 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !915 {
entry:
  %this.addr = alloca ptr, align 8
  %__elements.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__elements, ptr %__elements.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__elements.addr, align 8, !dbg !916
  invoke void @_ZNSt11_Tuple_implILm0EJOiEEC2IiEEOT_(ptr noundef nonnull align 8 dereferenceable(8) %this1, ptr noundef nonnull align 4 dereferenceable(4) %0)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !917

invoke.cont:                                      ; preds = %entry
  ret void, !dbg !918

terminate.lpad:                                   ; preds = %entry
  %1 = landingpad { ptr, i32 }
          catch ptr null, !dbg !917
  %2 = extractvalue { ptr, i32 } %1, 0, !dbg !917
  call void @__clang_call_terminate(ptr %2) #18, !dbg !917
  unreachable, !dbg !917
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNSt11_Tuple_implILm0EJOiEEC2IiEEOT_(ptr noundef nonnull align 8 dereferenceable(8) %this, ptr noundef nonnull align 4 dereferenceable(4) %__head) unnamed_addr #0 comdat align 2 !dbg !919 {
entry:
  %this.addr = alloca ptr, align 8
  %__head.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__head, ptr %__head.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__head.addr, align 8, !dbg !920
  call void @_ZNSt10_Head_baseILm0EOiLb0EEC2IiEEOT_(ptr noundef nonnull align 8 dereferenceable(8) %this1, ptr noundef nonnull align 4 dereferenceable(4) %0), !dbg !921
  ret void, !dbg !922
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt10_Head_baseILm0EOiLb0EEC2IiEEOT_(ptr noundef nonnull align 8 dereferenceable(8) %this, ptr noundef nonnull align 4 dereferenceable(4) %__h) unnamed_addr #2 comdat align 2 !dbg !923 {
entry:
  %this.addr = alloca ptr, align 8
  %__h.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__h, ptr %__h.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_head_impl = getelementptr inbounds %"struct.std::_Head_base", ptr %this1, i32 0, i32 0, !dbg !924
  %0 = load ptr, ptr %__h.addr, align 8, !dbg !925
  store ptr %0, ptr %_M_head_impl, align 8, !dbg !924
  ret void, !dbg !926
}

attributes #0 = { mustprogress noinline uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { nocallback nofree nosync nounwind willreturn memory(argmem: readwrite) }
attributes #2 = { mustprogress noinline nounwind uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #3 = { mustprogress noinline norecurse uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #4 = { nobuiltin allocsize(0) "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #5 = { nounwind willreturn memory(none) "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #6 = { alwaysinline mustprogress nounwind uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #7 = { noinline noreturn nounwind uwtable "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #8 = { alwaysinline mustprogress uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #9 = { nobuiltin nounwind "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #10 = { nocallback nofree nounwind willreturn memory(argmem: readwrite) }
attributes #11 = { noreturn "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #12 = { cold noreturn nounwind }
attributes #13 = { nounwind willreturn memory(read) "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #14 = { nounwind "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #15 = { nounwind }
attributes #16 = { builtin allocsize(0) }
attributes #17 = { nounwind willreturn memory(none) }
attributes #18 = { noreturn nounwind }
attributes #19 = { builtin nounwind }
attributes #20 = { noreturn }
attributes #21 = { nounwind willreturn memory(read) }

!llvm.dbg.cu = !{!0}
!llvm.linker.options = !{}
!llvm.module.flags = !{!2, !3, !4, !5, !6, !7, !8}
!llvm.ident = !{!9}

!0 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !1, producer: "Ubuntu clang version 18.1.3 (1ubuntu1)", isOptimized: false, runtimeVersion: 0, emissionKind: LineTablesOnly, splitDebugInlining: false, nameTableKind: None)
!1 = !DIFile(filename: "src/apart.cpp", directory: "/target", checksumkind: CSK_MD5, checksum: "b8fd89bb8723f3ee77c9dd4be2242e99")
!2 = !{i32 7, !"Dwarf Version", i32 5}
!3 = !{i32 2, !"Debug Info Version", i32 3}
!4 = !{i32 1, !"wchar_size", i32 4}
!5 = !{i32 8, !"PIC Level", i32 2}
!6 = !{i32 7, !"PIE Level", i32 2}
!7 = !{i32 7, !"uwtable", i32 2}
!8 = !{i32 7, !"frame-pointer", i32 2}
!9 = !{!"Ubuntu clang version 18.1.3 (1ubuntu1)"}
!10 = distinct !DISubprogram(name: "add_score", scope: !1, file: !1, line: 15, type: !11, scopeLine: 15, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!11 = !DISubroutineType(types: !12)
!12 = !{}
!13 = !DILocation(line: 15, column: 57, scope: !10)
!14 = !DILocation(line: 15, column: 43, scope: !10)
!15 = !DILocation(line: 15, column: 45, scope: !10)
!16 = !DILocation(line: 15, column: 52, scope: !10)
!17 = !DILocation(line: 15, column: 55, scope: !10)
!18 = !DILocation(line: 15, column: 64, scope: !10)
!19 = distinct !DISubprogram(name: "operator[]", scope: !20, file: !20, line: 524, type: !11, scopeLine: 525, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!20 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/stl_map.h", directory: "", checksumkind: CSK_MD5, checksum: "c4df460e330dbfd383b0f347b37e5c6e")
!21 = !DILocation(line: 529, column: 2, scope: !19)
!22 = !DILocation(line: 529, column: 29, scope: !19)
!23 = !DILocation(line: 529, column: 17, scope: !19)
!24 = !DILocation(line: 531, column: 13, scope: !19)
!25 = !DILocation(line: 531, column: 10, scope: !19)
!26 = !DILocation(line: 531, column: 19, scope: !19)
!27 = !DILocation(line: 531, column: 22, scope: !19)
!28 = !DILocation(line: 531, column: 33, scope: !19)
!29 = !DILocation(line: 531, column: 39, scope: !19)
!30 = !DILocation(line: 531, column: 45, scope: !19)
!31 = !DILocation(line: 531, column: 6, scope: !19)
!32 = !DILocation(line: 532, column: 10, scope: !19)
!33 = !DILocation(line: 532, column: 38, scope: !19)
!34 = !DILocation(line: 533, column: 6, scope: !19)
!35 = !DILocation(line: 533, column: 38, scope: !19)
!36 = !DILocation(line: 534, column: 6, scope: !19)
!37 = !DILocation(line: 532, column: 15, scope: !19)
!38 = !DILocation(line: 532, column: 8, scope: !19)
!39 = !DILocation(line: 532, column: 4, scope: !19)
!40 = !DILocation(line: 535, column: 10, scope: !19)
!41 = !DILocation(line: 535, column: 16, scope: !19)
!42 = !DILocation(line: 536, column: 7, scope: !19)
!43 = !DILocation(line: 535, column: 2, scope: !19)
!44 = distinct !DISubprogram(name: "add_limit", scope: !1, file: !1, line: 16, type: !11, scopeLine: 16, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!45 = !DILocation(line: 16, column: 57, scope: !44)
!46 = !DILocation(line: 16, column: 43, scope: !44)
!47 = !DILocation(line: 16, column: 45, scope: !44)
!48 = !DILocation(line: 16, column: 52, scope: !44)
!49 = !DILocation(line: 16, column: 55, scope: !44)
!50 = !DILocation(line: 16, column: 64, scope: !44)
!51 = distinct !DISubprogram(name: "may_write_score", scope: !1, file: !1, line: 17, type: !11, scopeLine: 17, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!52 = !DILocation(line: 17, column: 35, scope: !51)
!53 = !DILocation(line: 17, column: 37, scope: !51)
!54 = !DILocation(line: 17, column: 44, scope: !51)
!55 = !DILocation(line: 17, column: 48, scope: !51)
!56 = !DILocation(line: 17, column: 55, scope: !51)
!57 = !DILocation(line: 17, column: 60, scope: !51)
!58 = distinct !DISubprogram(name: "other_write_limit", scope: !1, file: !1, line: 18, type: !11, scopeLine: 18, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!59 = !DILocation(line: 18, column: 37, scope: !58)
!60 = !DILocation(line: 18, column: 39, scope: !58)
!61 = !DILocation(line: 18, column: 46, scope: !58)
!62 = !DILocation(line: 18, column: 50, scope: !58)
!63 = !DILocation(line: 18, column: 57, scope: !58)
!64 = !DILocation(line: 18, column: 62, scope: !58)
!65 = distinct !DISubprogram(name: "may_leave_text", scope: !1, file: !1, line: 29, type: !11, scopeLine: 29, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!66 = !DILocation(line: 29, column: 40, scope: !65)
!67 = !DILocation(line: 29, column: 43, scope: !65)
!68 = !DILocation(line: 29, column: 48, scope: !65)
!69 = !DILocation(line: 29, column: 51, scope: !65)
!70 = !DILocation(line: 29, column: 58, scope: !65)
!71 = distinct !DISubprogram(name: "operator[]", scope: !72, file: !72, line: 1254, type: !11, scopeLine: 1255, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!72 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/basic_string.h", directory: "")
!73 = !DILocation(line: 1258, column: 2, scope: !71)
!74 = !DILocation(line: 1261, column: 9, scope: !71)
!75 = !DILocation(line: 1261, column: 19, scope: !71)
!76 = !DILocation(line: 1261, column: 2, scope: !71)
!77 = distinct !DISubprogram(name: "other_leave_text", scope: !1, file: !1, line: 30, type: !11, scopeLine: 30, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!78 = !DILocation(line: 30, column: 43, scope: !77)
!79 = !DILocation(line: 30, column: 46, scope: !77)
!80 = !DILocation(line: 30, column: 51, scope: !77)
!81 = !DILocation(line: 30, column: 54, scope: !77)
!82 = !DILocation(line: 30, column: 61, scope: !77)
!83 = distinct !DISubprogram(name: "may_count", scope: !1, file: !1, line: 31, type: !11, scopeLine: 31, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!84 = !DILocation(line: 31, column: 28, scope: !83)
!85 = !DILocation(line: 31, column: 31, scope: !83)
!86 = !DILocation(line: 31, column: 36, scope: !83)
!87 = !DILocation(line: 31, column: 41, scope: !83)
!88 = distinct !DISubprogram(name: "may_release", scope: !1, file: !1, line: 34, type: !11, scopeLine: 34, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!89 = !DILocation(line: 34, column: 65, scope: !88)
!90 = !DILocation(line: 34, column: 84, scope: !88)
!91 = !DILocation(line: 34, column: 73, scope: !88)
!92 = !DILocation(line: 34, column: 99, scope: !88)
!93 = distinct !DISubprogram(name: "deallocate", scope: !94, file: !94, line: 79, type: !11, scopeLine: 81, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!94 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/memory_resource.h", directory: "")
!95 = !DILocation(line: 81, column: 28, scope: !93)
!96 = !DILocation(line: 81, column: 33, scope: !93)
!97 = !DILocation(line: 81, column: 42, scope: !93)
!98 = !DILocation(line: 81, column: 14, scope: !93)
!99 = !DILocation(line: 81, column: 7, scope: !93)
!100 = distinct !DISubprogram(name: "other_calls_nothing", scope: !1, file: !1, line: 38, type: !11, scopeLine: 38, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!101 = !DILocation(line: 38, column: 36, scope: !100)
!102 = !DILocation(line: 38, column: 46, scope: !100)
!103 = !DILocation(line: 38, column: 50, scope: !100)
!104 = distinct !DISubprogram(name: "main", scope: !1, file: !1, line: 40, type: !11, scopeLine: 40, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!105 = !DILocation(line: 41, column: 5, scope: !104)
!106 = !DILocation(line: 41, column: 12, scope: !104)
!107 = !DILocation(line: 42, column: 5, scope: !104)
!108 = !DILocation(line: 42, column: 20, scope: !104)
!109 = !DILocation(line: 42, column: 24, scope: !104)
!110 = !DILocation(line: 42, column: 12, scope: !104)
!111 = !DILocation(line: 42, column: 40, scope: !104)
!112 = !DILocation(line: 42, column: 44, scope: !104)
!113 = !DILocation(line: 42, column: 32, scope: !104)
!114 = !DILocation(line: 43, column: 23, scope: !104)
!115 = !DILocation(line: 43, column: 5, scope: !104)
!116 = !DILocation(line: 44, column: 23, scope: !104)
!117 = !DILocation(line: 44, column: 5, scope: !104)
!118 = !DILocation(line: 45, column: 5, scope: !104)
!119 = !DILocation(line: 46, column: 5, scope: !104)
!120 = !DILocation(line: 48, column: 5, scope: !104)
!121 = !DILocation(line: 48, column: 11, scope: !104)
!122 = !DILocation(line: 49, column: 5, scope: !104)
!123 = !DILocation(line: 49, column: 12, scope: !104)
!124 = !DILocation(line: 50, column: 28, scope: !104)
!125 = !DILocation(line: 50, column: 5, scope: !104)
!126 = !DILocation(line: 51, column: 31, scope: !104)
!127 = !DILocation(line: 51, column: 5, scope: !104)
!128 = !DILocation(line: 52, column: 5, scope: !104)
!129 = !DILocation(line: 54, column: 5, scope: !104)
!130 = !DILocation(line: 54, column: 11, scope: !104)
!131 = !DILocation(line: 55, column: 17, scope: !104)
!132 = !DILocation(line: 55, column: 5, scope: !104)
!133 = !DILocation(line: 57, column: 5, scope: !104)
!134 = !DILocation(line: 57, column: 13, scope: !104)
!135 = !DILocation(line: 58, column: 5, scope: !104)
!136 = !DILocation(line: 58, column: 43, scope: !104)
!137 = !DILocation(line: 58, column: 35, scope: !104)
!138 = !DILocation(line: 58, column: 9, scope: !104)
!139 = !DILocation(line: 59, column: 5, scope: !104)
!140 = !DILocation(line: 60, column: 12, scope: !104)
!141 = !DILocation(line: 60, column: 5, scope: !104)
!142 = !DILocation(line: 61, column: 1, scope: !104)
!143 = distinct !DISubprogram(name: "Server", scope: !1, file: !1, line: 11, type: !11, scopeLine: 11, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!144 = !DILocation(line: 11, column: 8, scope: !143)
!145 = distinct !DISubprogram(name: "Score", scope: !1, file: !1, line: 7, type: !11, scopeLine: 7, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!146 = !DILocation(line: 7, column: 20, scope: !145)
!147 = !DILocation(line: 7, column: 8, scope: !145)
!148 = distinct !DISubprogram(name: "Named", scope: !1, file: !1, line: 21, type: !11, scopeLine: 21, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!149 = !DILocation(line: 21, column: 8, scope: !148)
!150 = !DILocation(line: 23, column: 9, scope: !148)
!151 = distinct !DISubprogram(name: "Tagged", scope: !1, file: !1, line: 25, type: !11, scopeLine: 25, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!152 = !DILocation(line: 25, column: 8, scope: !151)
!153 = !DILocation(line: 27, column: 9, scope: !151)
!154 = distinct !DISubprogram(name: "Setting", scope: !1, file: !1, line: 8, type: !11, scopeLine: 8, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!155 = !DILocation(line: 8, column: 23, scope: !154)
!156 = !DILocation(line: 8, column: 8, scope: !154)
!157 = distinct !DISubprogram(name: "~Tagged", scope: !1, file: !1, line: 25, type: !11, scopeLine: 25, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!158 = !DILocation(line: 25, column: 8, scope: !157)
!159 = distinct !DISubprogram(name: "~Named", scope: !1, file: !1, line: 21, type: !11, scopeLine: 21, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!160 = !DILocation(line: 21, column: 8, scope: !159)
!161 = distinct !DISubprogram(name: "~Server", scope: !1, file: !1, line: 11, type: !11, scopeLine: 11, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!162 = !DILocation(line: 11, column: 8, scope: !161)
!163 = distinct !DISubprogram(name: "_M_data", scope: !72, file: !72, line: 222, type: !11, scopeLine: 223, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!164 = !DILocation(line: 223, column: 16, scope: !163)
!165 = !DILocation(line: 223, column: 28, scope: !163)
!166 = !DILocation(line: 223, column: 9, scope: !163)
!167 = distinct !DISubprogram(name: "map", scope: !20, file: !20, line: 197, type: !11, scopeLine: 197, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!168 = !DILocation(line: 197, column: 7, scope: !167)
!169 = !DILocation(line: 197, column: 21, scope: !167)
!170 = distinct !DISubprogram(name: "_Rb_tree", scope: !171, file: !171, line: 930, type: !11, scopeLine: 930, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!171 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/stl_tree.h", directory: "")
!172 = !DILocation(line: 930, column: 7, scope: !170)
!173 = !DILocation(line: 930, column: 26, scope: !170)
!174 = distinct !DISubprogram(name: "_Rb_tree_impl", scope: !171, file: !171, line: 669, type: !11, scopeLine: 674, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!175 = !DILocation(line: 673, column: 6, scope: !174)
!176 = !DILocation(line: 669, column: 4, scope: !174)
!177 = !DILocation(line: 674, column: 4, scope: !174)
!178 = !DILocation(line: 674, column: 6, scope: !174)
!179 = distinct !DISubprogram(name: "allocator", scope: !180, file: !180, line: 163, type: !11, scopeLine: 163, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!180 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/allocator.h", directory: "", checksumkind: CSK_MD5, checksum: "9c5b773ad00830bea46f2a8fa4ac22e7")
!181 = !DILocation(line: 163, column: 7, scope: !179)
!182 = !DILocation(line: 163, column: 38, scope: !179)
!183 = distinct !DISubprogram(name: "_Rb_tree_key_compare", scope: !171, file: !171, line: 146, type: !11, scopeLine: 150, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!184 = !DILocation(line: 149, column: 9, scope: !183)
!185 = !DILocation(line: 150, column: 9, scope: !183)
!186 = distinct !DISubprogram(name: "_Rb_tree_header", scope: !171, file: !171, line: 173, type: !11, scopeLine: 174, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!187 = !DILocation(line: 173, column: 5, scope: !186)
!188 = !DILocation(line: 175, column: 7, scope: !186)
!189 = !DILocation(line: 175, column: 17, scope: !186)
!190 = !DILocation(line: 175, column: 26, scope: !186)
!191 = !DILocation(line: 176, column: 7, scope: !186)
!192 = !DILocation(line: 177, column: 5, scope: !186)
!193 = distinct !DISubprogram(name: "__new_allocator", scope: !194, file: !194, line: 88, type: !11, scopeLine: 88, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!194 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/new_allocator.h", directory: "", checksumkind: CSK_MD5, checksum: "c7892ebb1170c1f49c5be98396a83230")
!195 = !DILocation(line: 88, column: 49, scope: !193)
!196 = distinct !DISubprogram(name: "_M_reset", scope: !171, file: !171, line: 206, type: !11, scopeLine: 207, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!197 = !DILocation(line: 208, column: 7, scope: !196)
!198 = !DILocation(line: 208, column: 17, scope: !196)
!199 = !DILocation(line: 208, column: 27, scope: !196)
!200 = !DILocation(line: 209, column: 28, scope: !196)
!201 = !DILocation(line: 209, column: 7, scope: !196)
!202 = !DILocation(line: 209, column: 17, scope: !196)
!203 = !DILocation(line: 209, column: 25, scope: !196)
!204 = !DILocation(line: 210, column: 29, scope: !196)
!205 = !DILocation(line: 210, column: 7, scope: !196)
!206 = !DILocation(line: 210, column: 17, scope: !196)
!207 = !DILocation(line: 210, column: 26, scope: !196)
!208 = !DILocation(line: 211, column: 7, scope: !196)
!209 = !DILocation(line: 211, column: 21, scope: !196)
!210 = !DILocation(line: 212, column: 5, scope: !196)
!211 = distinct !DISubprogram(name: "basic_string", scope: !72, file: !72, line: 522, type: !11, scopeLine: 525, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!212 = !DILocation(line: 524, column: 9, scope: !211)
!213 = !DILocation(line: 524, column: 21, scope: !211)
!214 = !DILocation(line: 526, column: 2, scope: !211)
!215 = !DILocation(line: 527, column: 2, scope: !211)
!216 = !DILocation(line: 528, column: 7, scope: !211)
!217 = distinct !DISubprogram(name: "_M_local_data", scope: !72, file: !72, line: 227, type: !11, scopeLine: 228, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!218 = !DILocation(line: 230, column: 51, scope: !217)
!219 = !DILocation(line: 230, column: 50, scope: !217)
!220 = !DILocation(line: 230, column: 9, scope: !217)
!221 = !DILocation(line: 230, column: 2, scope: !217)
!222 = distinct !DISubprogram(name: "allocator", scope: !180, file: !180, line: 163, type: !11, scopeLine: 163, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!223 = !DILocation(line: 163, column: 7, scope: !222)
!224 = !DILocation(line: 163, column: 38, scope: !222)
!225 = distinct !DISubprogram(name: "_Alloc_hider", scope: !72, file: !72, line: 192, type: !11, scopeLine: 193, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!226 = !DILocation(line: 193, column: 29, scope: !225)
!227 = !DILocation(line: 193, column: 4, scope: !225)
!228 = !DILocation(line: 193, column: 36, scope: !225)
!229 = !DILocation(line: 193, column: 41, scope: !225)
!230 = !DILocation(line: 193, column: 50, scope: !225)
!231 = distinct !DISubprogram(name: "~allocator", scope: !180, file: !180, line: 184, type: !11, scopeLine: 184, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!232 = !DILocation(line: 184, column: 39, scope: !231)
!233 = distinct !DISubprogram(name: "_M_init_local_buf", scope: !72, file: !72, line: 348, type: !11, scopeLine: 349, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!234 = !DILocation(line: 355, column: 7, scope: !233)
!235 = distinct !DISubprogram(name: "_M_set_length", scope: !72, file: !72, line: 254, type: !11, scopeLine: 255, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!236 = !DILocation(line: 256, column: 12, scope: !235)
!237 = !DILocation(line: 256, column: 2, scope: !235)
!238 = !DILocation(line: 257, column: 22, scope: !235)
!239 = !DILocation(line: 257, column: 32, scope: !235)
!240 = !DILocation(line: 257, column: 38, scope: !235)
!241 = !DILocation(line: 257, column: 2, scope: !235)
!242 = !DILocation(line: 258, column: 7, scope: !235)
!243 = distinct !DISubprogram(name: "pointer_to", scope: !244, file: !244, line: 141, type: !11, scopeLine: 142, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!244 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/ptr_traits.h", directory: "", checksumkind: CSK_MD5, checksum: "36ff2fd79ae09b6c831df559a05ae8eb")
!245 = !DILocation(line: 142, column: 31, scope: !243)
!246 = !DILocation(line: 142, column: 9, scope: !243)
!247 = distinct !DISubprogram(name: "__new_allocator", scope: !194, file: !194, line: 88, type: !11, scopeLine: 88, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!248 = !DILocation(line: 88, column: 49, scope: !247)
!249 = distinct !DISubprogram(name: "allocator", scope: !180, file: !180, line: 167, type: !11, scopeLine: 168, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!250 = !DILocation(line: 168, column: 31, scope: !249)
!251 = !DILocation(line: 168, column: 9, scope: !249)
!252 = !DILocation(line: 168, column: 38, scope: !249)
!253 = distinct !DISubprogram(name: "__new_allocator", scope: !194, file: !194, line: 92, type: !11, scopeLine: 92, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!254 = !DILocation(line: 92, column: 71, scope: !253)
!255 = distinct !DISubprogram(name: "_M_length", scope: !72, file: !72, line: 217, type: !11, scopeLine: 218, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!256 = !DILocation(line: 218, column: 28, scope: !255)
!257 = !DILocation(line: 218, column: 9, scope: !255)
!258 = !DILocation(line: 218, column: 26, scope: !255)
!259 = !DILocation(line: 218, column: 38, scope: !255)
!260 = distinct !DISubprogram(name: "assign", scope: !261, file: !261, line: 351, type: !11, scopeLine: 352, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!261 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/char_traits.h", directory: "")
!262 = !DILocation(line: 358, column: 9, scope: !260)
!263 = !DILocation(line: 358, column: 2, scope: !260)
!264 = !DILocation(line: 358, column: 7, scope: !260)
!265 = !DILocation(line: 359, column: 7, scope: !260)
!266 = distinct !DISubprogram(name: "~basic_string", scope: !72, file: !72, line: 803, type: !11, scopeLine: 804, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!267 = !DILocation(line: 804, column: 9, scope: !266)
!268 = !DILocation(line: 804, column: 23, scope: !266)
!269 = distinct !DISubprogram(name: "_M_dispose", scope: !72, file: !72, line: 280, type: !11, scopeLine: 281, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!270 = !DILocation(line: 282, column: 7, scope: !269)
!271 = !DILocation(line: 282, column: 6, scope: !269)
!272 = !DILocation(line: 283, column: 15, scope: !269)
!273 = !DILocation(line: 283, column: 4, scope: !269)
!274 = !DILocation(line: 284, column: 7, scope: !269)
!275 = distinct !DISubprogram(name: "~_Alloc_hider", scope: !72, file: !72, line: 181, type: !11, scopeLine: 181, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!276 = !DILocation(line: 181, column: 14, scope: !275)
!277 = distinct !DISubprogram(name: "_M_is_local", scope: !72, file: !72, line: 262, type: !11, scopeLine: 263, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!278 = !DILocation(line: 264, column: 6, scope: !277)
!279 = !DILocation(line: 264, column: 19, scope: !277)
!280 = !DILocation(line: 264, column: 16, scope: !277)
!281 = !DILocation(line: 266, column: 10, scope: !277)
!282 = !DILocation(line: 266, column: 27, scope: !277)
!283 = !DILocation(line: 267, column: 8, scope: !277)
!284 = !DILocation(line: 268, column: 6, scope: !277)
!285 = !DILocation(line: 270, column: 2, scope: !277)
!286 = !DILocation(line: 271, column: 7, scope: !277)
!287 = distinct !DISubprogram(name: "_M_destroy", scope: !72, file: !72, line: 288, type: !11, scopeLine: 289, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!288 = !DILocation(line: 289, column: 35, scope: !287)
!289 = !DILocation(line: 289, column: 55, scope: !287)
!290 = !DILocation(line: 289, column: 66, scope: !287)
!291 = !DILocation(line: 289, column: 73, scope: !287)
!292 = !DILocation(line: 289, column: 9, scope: !287)
!293 = !DILocation(line: 289, column: 79, scope: !287)
!294 = distinct !DISubprogram(name: "_M_local_data", scope: !72, file: !72, line: 238, type: !11, scopeLine: 239, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!295 = !DILocation(line: 241, column: 57, scope: !294)
!296 = !DILocation(line: 241, column: 56, scope: !294)
!297 = !DILocation(line: 241, column: 9, scope: !294)
!298 = !DILocation(line: 241, column: 2, scope: !294)
!299 = distinct !DISubprogram(name: "pointer_to", scope: !244, file: !244, line: 141, type: !11, scopeLine: 142, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!300 = !DILocation(line: 142, column: 31, scope: !299)
!301 = !DILocation(line: 142, column: 9, scope: !299)
!302 = distinct !DISubprogram(name: "deallocate", scope: !303, file: !303, line: 516, type: !11, scopeLine: 517, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!303 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/alloc_traits.h", directory: "", checksumkind: CSK_MD5, checksum: "ba5569b3568669c1c77efc18640dd1aa")
!304 = !DILocation(line: 517, column: 9, scope: !302)
!305 = !DILocation(line: 517, column: 24, scope: !302)
!306 = !DILocation(line: 517, column: 29, scope: !302)
!307 = !DILocation(line: 517, column: 13, scope: !302)
!308 = !DILocation(line: 517, column: 35, scope: !302)
!309 = distinct !DISubprogram(name: "_M_get_allocator", scope: !72, file: !72, line: 336, type: !11, scopeLine: 337, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!310 = !DILocation(line: 337, column: 16, scope: !309)
!311 = !DILocation(line: 337, column: 9, scope: !309)
!312 = distinct !DISubprogram(name: "deallocate", scope: !180, file: !180, line: 203, type: !11, scopeLine: 204, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!313 = !DILocation(line: 210, column: 36, scope: !312)
!314 = !DILocation(line: 210, column: 41, scope: !312)
!315 = !DILocation(line: 210, column: 25, scope: !312)
!316 = !DILocation(line: 211, column: 7, scope: !312)
!317 = distinct !DISubprogram(name: "deallocate", scope: !194, file: !194, line: 156, type: !11, scopeLine: 157, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!318 = !DILocation(line: 172, column: 27, scope: !317)
!319 = !DILocation(line: 172, column: 2, scope: !317)
!320 = !DILocation(line: 173, column: 7, scope: !317)
!321 = distinct !DISubprogram(name: "~map", scope: !20, file: !20, line: 314, type: !11, scopeLine: 314, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!322 = !DILocation(line: 314, column: 22, scope: !321)
!323 = distinct !DISubprogram(name: "~_Rb_tree", scope: !171, file: !171, line: 985, type: !11, scopeLine: 986, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!324 = !DILocation(line: 986, column: 18, scope: !323)
!325 = !DILocation(line: 986, column: 9, scope: !323)
!326 = !DILocation(line: 986, column: 31, scope: !323)
!327 = distinct !DISubprogram(name: "_M_erase", scope: !171, file: !171, line: 1931, type: !11, scopeLine: 1932, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!328 = !DILocation(line: 1934, column: 7, scope: !327)
!329 = !DILocation(line: 1934, column: 14, scope: !327)
!330 = !DILocation(line: 1934, column: 18, scope: !327)
!331 = !DILocation(line: 1936, column: 22, scope: !327)
!332 = !DILocation(line: 1936, column: 13, scope: !327)
!333 = !DILocation(line: 1936, column: 4, scope: !327)
!334 = !DILocation(line: 1937, column: 4, scope: !327)
!335 = !DILocation(line: 1937, column: 29, scope: !327)
!336 = !DILocation(line: 1937, column: 21, scope: !327)
!337 = !DILocation(line: 1937, column: 15, scope: !327)
!338 = !DILocation(line: 1938, column: 17, scope: !327)
!339 = !DILocation(line: 1938, column: 4, scope: !327)
!340 = !DILocation(line: 1939, column: 10, scope: !327)
!341 = !DILocation(line: 1939, column: 8, scope: !327)
!342 = !DILocation(line: 1940, column: 2, scope: !327)
!343 = distinct !{!343, !328, !342, !344}
!344 = !{!"llvm.loop.mustprogress"}
!345 = !DILocation(line: 1941, column: 5, scope: !327)
!346 = distinct !DISubprogram(name: "_M_begin", scope: !171, file: !171, line: 740, type: !11, scopeLine: 741, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!347 = !DILocation(line: 741, column: 16, scope: !346)
!348 = !DILocation(line: 741, column: 9, scope: !346)
!349 = distinct !DISubprogram(name: "~_Rb_tree_impl", scope: !171, file: !171, line: 662, type: !11, scopeLine: 662, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!350 = !DILocation(line: 662, column: 9, scope: !349)
!351 = distinct !DISubprogram(name: "_S_right", scope: !171, file: !171, line: 789, type: !11, scopeLine: 790, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!352 = !DILocation(line: 790, column: 40, scope: !351)
!353 = !DILocation(line: 790, column: 45, scope: !351)
!354 = !DILocation(line: 790, column: 9, scope: !351)
!355 = distinct !DISubprogram(name: "_S_left", scope: !171, file: !171, line: 781, type: !11, scopeLine: 782, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!356 = !DILocation(line: 782, column: 40, scope: !355)
!357 = !DILocation(line: 782, column: 45, scope: !355)
!358 = !DILocation(line: 782, column: 9, scope: !355)
!359 = distinct !DISubprogram(name: "_M_drop_node", scope: !171, file: !171, line: 631, type: !11, scopeLine: 632, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!360 = !DILocation(line: 633, column: 18, scope: !359)
!361 = !DILocation(line: 633, column: 2, scope: !359)
!362 = !DILocation(line: 634, column: 14, scope: !359)
!363 = !DILocation(line: 634, column: 2, scope: !359)
!364 = !DILocation(line: 635, column: 7, scope: !359)
!365 = distinct !DISubprogram(name: "_M_destroy_node", scope: !171, file: !171, line: 620, type: !11, scopeLine: 621, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!366 = !DILocation(line: 625, column: 25, scope: !365)
!367 = !DILocation(line: 625, column: 50, scope: !365)
!368 = !DILocation(line: 625, column: 55, scope: !365)
!369 = !DILocation(line: 625, column: 2, scope: !365)
!370 = !DILocation(line: 626, column: 2, scope: !365)
!371 = !DILocation(line: 628, column: 7, scope: !365)
!372 = distinct !DISubprogram(name: "_M_put_node", scope: !171, file: !171, line: 566, type: !11, scopeLine: 567, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!373 = !DILocation(line: 567, column: 35, scope: !372)
!374 = !DILocation(line: 567, column: 60, scope: !372)
!375 = !DILocation(line: 567, column: 9, scope: !372)
!376 = !DILocation(line: 567, column: 69, scope: !372)
!377 = distinct !DISubprogram(name: "destroy<std::pair<const int, Score *> >", scope: !303, file: !303, line: 554, type: !11, scopeLine: 556, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!378 = !DILocation(line: 560, column: 20, scope: !377)
!379 = !DILocation(line: 560, column: 4, scope: !377)
!380 = !DILocation(line: 562, column: 2, scope: !377)
!381 = distinct !DISubprogram(name: "_M_get_Node_allocator", scope: !171, file: !171, line: 549, type: !11, scopeLine: 550, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!382 = !DILocation(line: 550, column: 22, scope: !381)
!383 = !DILocation(line: 550, column: 9, scope: !381)
!384 = distinct !DISubprogram(name: "_M_valptr", scope: !171, file: !171, line: 234, type: !11, scopeLine: 235, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!385 = !DILocation(line: 235, column: 16, scope: !384)
!386 = !DILocation(line: 235, column: 27, scope: !384)
!387 = !DILocation(line: 235, column: 9, scope: !384)
!388 = distinct !DISubprogram(name: "destroy_at<std::pair<const int, Score *> >", scope: !389, file: !389, line: 80, type: !11, scopeLine: 81, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!389 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/stl_construct.h", directory: "", checksumkind: CSK_MD5, checksum: "2692aca002018b5b1663c464dddaf63f")
!390 = !DILocation(line: 88, column: 2, scope: !388)
!391 = !DILocation(line: 89, column: 5, scope: !388)
!392 = distinct !DISubprogram(name: "_M_ptr", scope: !393, file: !393, line: 72, type: !11, scopeLine: 73, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!393 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/ext/aligned_buffer.h", directory: "")
!394 = !DILocation(line: 73, column: 34, scope: !392)
!395 = !DILocation(line: 73, column: 9, scope: !392)
!396 = distinct !DISubprogram(name: "_M_addr", scope: !393, file: !393, line: 64, type: !11, scopeLine: 65, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!397 = !DILocation(line: 65, column: 36, scope: !396)
!398 = !DILocation(line: 65, column: 9, scope: !396)
!399 = distinct !DISubprogram(name: "deallocate", scope: !303, file: !303, line: 516, type: !11, scopeLine: 517, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!400 = !DILocation(line: 517, column: 9, scope: !399)
!401 = !DILocation(line: 517, column: 24, scope: !399)
!402 = !DILocation(line: 517, column: 29, scope: !399)
!403 = !DILocation(line: 517, column: 13, scope: !399)
!404 = !DILocation(line: 517, column: 35, scope: !399)
!405 = distinct !DISubprogram(name: "deallocate", scope: !180, file: !180, line: 203, type: !11, scopeLine: 204, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!406 = !DILocation(line: 210, column: 36, scope: !405)
!407 = !DILocation(line: 210, column: 41, scope: !405)
!408 = !DILocation(line: 210, column: 25, scope: !405)
!409 = !DILocation(line: 211, column: 7, scope: !405)
!410 = distinct !DISubprogram(name: "deallocate", scope: !194, file: !194, line: 156, type: !11, scopeLine: 157, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!411 = !DILocation(line: 172, column: 27, scope: !410)
!412 = !DILocation(line: 172, column: 2, scope: !410)
!413 = !DILocation(line: 173, column: 7, scope: !410)
!414 = distinct !DISubprogram(name: "_M_mbegin", scope: !171, file: !171, line: 736, type: !11, scopeLine: 737, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!415 = !DILocation(line: 737, column: 46, scope: !414)
!416 = !DILocation(line: 737, column: 40, scope: !414)
!417 = !DILocation(line: 737, column: 54, scope: !414)
!418 = !DILocation(line: 737, column: 64, scope: !414)
!419 = !DILocation(line: 737, column: 9, scope: !414)
!420 = distinct !DISubprogram(name: "~allocator", scope: !180, file: !180, line: 184, type: !11, scopeLine: 184, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!421 = !DILocation(line: 184, column: 39, scope: !420)
!422 = distinct !DISubprogram(name: "lower_bound", scope: !20, file: !20, line: 1308, type: !11, scopeLine: 1309, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!423 = !DILocation(line: 1309, column: 16, scope: !422)
!424 = !DILocation(line: 1309, column: 33, scope: !422)
!425 = !DILocation(line: 1309, column: 21, scope: !422)
!426 = !DILocation(line: 1309, column: 9, scope: !422)
!427 = distinct !DISubprogram(name: "operator==", scope: !171, file: !171, line: 315, type: !11, scopeLine: 316, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!428 = !DILocation(line: 316, column: 16, scope: !427)
!429 = !DILocation(line: 316, column: 20, scope: !427)
!430 = !DILocation(line: 316, column: 31, scope: !427)
!431 = !DILocation(line: 316, column: 35, scope: !427)
!432 = !DILocation(line: 316, column: 28, scope: !427)
!433 = !DILocation(line: 316, column: 9, scope: !427)
!434 = distinct !DISubprogram(name: "end", scope: !20, file: !20, line: 386, type: !11, scopeLine: 387, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!435 = !DILocation(line: 387, column: 16, scope: !434)
!436 = !DILocation(line: 387, column: 21, scope: !434)
!437 = !DILocation(line: 387, column: 9, scope: !434)
!438 = distinct !DISubprogram(name: "key_comp", scope: !20, file: !20, line: 1192, type: !11, scopeLine: 1193, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!439 = !DILocation(line: 1193, column: 16, scope: !438)
!440 = !DILocation(line: 1193, column: 21, scope: !438)
!441 = !DILocation(line: 1193, column: 9, scope: !438)
!442 = distinct !DISubprogram(name: "operator()", scope: !443, file: !443, line: 407, type: !11, scopeLine: 408, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!443 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/stl_function.h", directory: "", checksumkind: CSK_MD5, checksum: "60507e6d5f3434ae5ce86363f622a178")
!444 = !DILocation(line: 408, column: 16, scope: !442)
!445 = !DILocation(line: 408, column: 22, scope: !442)
!446 = !DILocation(line: 408, column: 20, scope: !442)
!447 = !DILocation(line: 408, column: 9, scope: !442)
!448 = distinct !DISubprogram(name: "operator*", scope: !171, file: !171, line: 277, type: !11, scopeLine: 278, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!449 = !DILocation(line: 278, column: 41, scope: !448)
!450 = !DILocation(line: 278, column: 51, scope: !448)
!451 = !DILocation(line: 278, column: 9, scope: !448)
!452 = distinct !DISubprogram(name: "_M_emplace_hint_unique<const std::piecewise_construct_t &, std::tuple<int &&>, std::tuple<> >", scope: !171, file: !171, line: 2459, type: !11, scopeLine: 2461, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!453 = !DILocation(line: 2462, column: 2, scope: !452)
!454 = !DILocation(line: 2462, column: 44, scope: !452)
!455 = !DILocation(line: 2462, column: 13, scope: !452)
!456 = !DILocation(line: 2463, column: 2, scope: !452)
!457 = !DILocation(line: 2463, column: 45, scope: !452)
!458 = !DILocation(line: 2463, column: 56, scope: !452)
!459 = !DILocation(line: 2463, column: 15, scope: !452)
!460 = !DILocation(line: 2464, column: 12, scope: !452)
!461 = !DILocation(line: 2464, column: 6, scope: !452)
!462 = !DILocation(line: 2465, column: 25, scope: !452)
!463 = !DILocation(line: 2465, column: 15, scope: !452)
!464 = !DILocation(line: 2465, column: 4, scope: !452)
!465 = !DILocation(line: 2467, column: 7, scope: !452)
!466 = !DILocation(line: 2466, column: 24, scope: !452)
!467 = !DILocation(line: 2466, column: 9, scope: !452)
!468 = !DILocation(line: 2466, column: 2, scope: !452)
!469 = distinct !DISubprogram(name: "_Rb_tree_const_iterator", scope: !171, file: !171, line: 350, type: !11, scopeLine: 351, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!470 = !DILocation(line: 351, column: 9, scope: !469)
!471 = !DILocation(line: 351, column: 17, scope: !469)
!472 = !DILocation(line: 351, column: 22, scope: !469)
!473 = !DILocation(line: 351, column: 33, scope: !469)
!474 = distinct !DISubprogram(name: "forward_as_tuple<int>", scope: !475, file: !475, line: 2013, type: !11, scopeLine: 2014, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!475 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/tuple", directory: "")
!476 = !DILocation(line: 2014, column: 60, scope: !474)
!477 = !DILocation(line: 2014, column: 14, scope: !474)
!478 = !DILocation(line: 2014, column: 7, scope: !474)
!479 = distinct !DISubprogram(name: "lower_bound", scope: !171, file: !171, line: 1270, type: !11, scopeLine: 1271, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!480 = !DILocation(line: 1271, column: 31, scope: !479)
!481 = !DILocation(line: 1271, column: 43, scope: !479)
!482 = !DILocation(line: 1271, column: 53, scope: !479)
!483 = !DILocation(line: 1271, column: 16, scope: !479)
!484 = !DILocation(line: 1271, column: 9, scope: !479)
!485 = distinct !DISubprogram(name: "_M_lower_bound", scope: !171, file: !171, line: 1948, type: !11, scopeLine: 1950, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!486 = !DILocation(line: 1951, column: 7, scope: !485)
!487 = !DILocation(line: 1951, column: 14, scope: !485)
!488 = !DILocation(line: 1951, column: 18, scope: !485)
!489 = !DILocation(line: 1952, column: 7, scope: !485)
!490 = !DILocation(line: 1952, column: 15, scope: !485)
!491 = !DILocation(line: 1952, column: 37, scope: !485)
!492 = !DILocation(line: 1952, column: 30, scope: !485)
!493 = !DILocation(line: 1952, column: 43, scope: !485)
!494 = !DILocation(line: 1952, column: 6, scope: !485)
!495 = !DILocation(line: 1953, column: 10, scope: !485)
!496 = !DILocation(line: 1953, column: 8, scope: !485)
!497 = !DILocation(line: 1953, column: 29, scope: !485)
!498 = !DILocation(line: 1953, column: 21, scope: !485)
!499 = !DILocation(line: 1953, column: 19, scope: !485)
!500 = !DILocation(line: 1953, column: 4, scope: !485)
!501 = !DILocation(line: 1955, column: 19, scope: !485)
!502 = !DILocation(line: 1955, column: 10, scope: !485)
!503 = !DILocation(line: 1955, column: 8, scope: !485)
!504 = distinct !{!504, !486, !505, !344}
!505 = !DILocation(line: 1955, column: 22, scope: !485)
!506 = !DILocation(line: 1956, column: 23, scope: !485)
!507 = !DILocation(line: 1956, column: 14, scope: !485)
!508 = !DILocation(line: 1956, column: 7, scope: !485)
!509 = distinct !DISubprogram(name: "_M_end", scope: !171, file: !171, line: 751, type: !11, scopeLine: 752, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!510 = !DILocation(line: 752, column: 23, scope: !509)
!511 = !DILocation(line: 752, column: 17, scope: !509)
!512 = !DILocation(line: 752, column: 31, scope: !509)
!513 = !DILocation(line: 752, column: 9, scope: !509)
!514 = distinct !DISubprogram(name: "_S_key", scope: !171, file: !171, line: 759, type: !11, scopeLine: 760, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!515 = !DILocation(line: 777, column: 9, scope: !514)
!516 = !DILocation(line: 777, column: 24, scope: !514)
!517 = !DILocation(line: 777, column: 29, scope: !514)
!518 = !DILocation(line: 777, column: 2, scope: !514)
!519 = distinct !DISubprogram(name: "_Rb_tree_iterator", scope: !171, file: !171, line: 273, type: !11, scopeLine: 274, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!520 = !DILocation(line: 274, column: 9, scope: !519)
!521 = !DILocation(line: 274, column: 17, scope: !519)
!522 = !DILocation(line: 274, column: 24, scope: !519)
!523 = distinct !DISubprogram(name: "operator()", scope: !443, file: !443, line: 1182, type: !11, scopeLine: 1183, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!524 = !DILocation(line: 1183, column: 16, scope: !523)
!525 = !DILocation(line: 1183, column: 20, scope: !523)
!526 = !DILocation(line: 1183, column: 9, scope: !523)
!527 = distinct !DISubprogram(name: "_M_valptr", scope: !171, file: !171, line: 238, type: !11, scopeLine: 239, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!528 = !DILocation(line: 239, column: 16, scope: !527)
!529 = !DILocation(line: 239, column: 27, scope: !527)
!530 = !DILocation(line: 239, column: 9, scope: !527)
!531 = distinct !DISubprogram(name: "_M_ptr", scope: !393, file: !393, line: 76, type: !11, scopeLine: 77, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!532 = !DILocation(line: 77, column: 40, scope: !531)
!533 = !DILocation(line: 77, column: 9, scope: !531)
!534 = distinct !DISubprogram(name: "_M_addr", scope: !393, file: !393, line: 68, type: !11, scopeLine: 69, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!535 = !DILocation(line: 69, column: 42, scope: !534)
!536 = !DILocation(line: 69, column: 9, scope: !534)
!537 = distinct !DISubprogram(name: "end", scope: !171, file: !171, line: 1005, type: !11, scopeLine: 1006, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!538 = !DILocation(line: 1006, column: 32, scope: !537)
!539 = !DILocation(line: 1006, column: 26, scope: !537)
!540 = !DILocation(line: 1006, column: 40, scope: !537)
!541 = !DILocation(line: 1006, column: 16, scope: !537)
!542 = !DILocation(line: 1006, column: 9, scope: !537)
!543 = distinct !DISubprogram(name: "key_comp", scope: !171, file: !171, line: 993, type: !11, scopeLine: 994, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!544 = !DILocation(line: 994, column: 16, scope: !543)
!545 = !DILocation(line: 994, column: 24, scope: !543)
!546 = !DILocation(line: 994, column: 9, scope: !543)
!547 = distinct !DISubprogram(name: "_Auto_node<const std::piecewise_construct_t &, std::tuple<int &&>, std::tuple<> >", scope: !171, file: !171, line: 1635, type: !11, scopeLine: 1638, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!548 = !DILocation(line: 1636, column: 6, scope: !547)
!549 = !DILocation(line: 1636, column: 11, scope: !547)
!550 = !DILocation(line: 1637, column: 6, scope: !547)
!551 = !DILocation(line: 1637, column: 14, scope: !547)
!552 = !DILocation(line: 1637, column: 53, scope: !547)
!553 = !DILocation(line: 1637, column: 18, scope: !547)
!554 = !DILocation(line: 1638, column: 6, scope: !547)
!555 = distinct !DISubprogram(name: "_M_get_insert_hint_unique_pos", scope: !171, file: !171, line: 2211, type: !11, scopeLine: 2213, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!556 = !DILocation(line: 2214, column: 7, scope: !555)
!557 = !DILocation(line: 2214, column: 35, scope: !555)
!558 = !DILocation(line: 2218, column: 17, scope: !555)
!559 = !DILocation(line: 2218, column: 28, scope: !555)
!560 = !DILocation(line: 2218, column: 25, scope: !555)
!561 = !DILocation(line: 2218, column: 11, scope: !555)
!562 = !DILocation(line: 2220, column: 8, scope: !555)
!563 = !DILocation(line: 2220, column: 15, scope: !555)
!564 = !DILocation(line: 2221, column: 8, scope: !555)
!565 = !DILocation(line: 2221, column: 11, scope: !555)
!566 = !DILocation(line: 2221, column: 19, scope: !555)
!567 = !DILocation(line: 2221, column: 41, scope: !555)
!568 = !DILocation(line: 2221, column: 34, scope: !555)
!569 = !DILocation(line: 2221, column: 58, scope: !555)
!570 = !DILocation(line: 2222, column: 18, scope: !555)
!571 = !DILocation(line: 2222, column: 21, scope: !555)
!572 = !DILocation(line: 2222, column: 13, scope: !555)
!573 = !DILocation(line: 2222, column: 6, scope: !555)
!574 = !DILocation(line: 2224, column: 38, scope: !555)
!575 = !DILocation(line: 2224, column: 13, scope: !555)
!576 = !DILocation(line: 2224, column: 6, scope: !555)
!577 = !DILocation(line: 2226, column: 16, scope: !555)
!578 = !DILocation(line: 2226, column: 24, scope: !555)
!579 = !DILocation(line: 2226, column: 39, scope: !555)
!580 = !DILocation(line: 2226, column: 57, scope: !555)
!581 = !DILocation(line: 2226, column: 44, scope: !555)
!582 = !DILocation(line: 2229, column: 4, scope: !555)
!583 = !DILocation(line: 2229, column: 24, scope: !555)
!584 = !DILocation(line: 2230, column: 14, scope: !555)
!585 = !DILocation(line: 2230, column: 25, scope: !555)
!586 = !DILocation(line: 2230, column: 22, scope: !555)
!587 = !DILocation(line: 2230, column: 8, scope: !555)
!588 = !DILocation(line: 2231, column: 18, scope: !555)
!589 = !DILocation(line: 2231, column: 33, scope: !555)
!590 = !DILocation(line: 2231, column: 13, scope: !555)
!591 = !DILocation(line: 2231, column: 6, scope: !555)
!592 = !DILocation(line: 2232, column: 13, scope: !555)
!593 = !DILocation(line: 2232, column: 21, scope: !555)
!594 = !DILocation(line: 2232, column: 44, scope: !555)
!595 = !DILocation(line: 2232, column: 56, scope: !555)
!596 = !DILocation(line: 2232, column: 36, scope: !555)
!597 = !DILocation(line: 2232, column: 66, scope: !555)
!598 = !DILocation(line: 2234, column: 30, scope: !555)
!599 = !DILocation(line: 2234, column: 12, scope: !555)
!600 = !DILocation(line: 2234, column: 39, scope: !555)
!601 = !DILocation(line: 2235, column: 15, scope: !555)
!602 = !DILocation(line: 2235, column: 27, scope: !555)
!603 = !DILocation(line: 2235, column: 10, scope: !555)
!604 = !DILocation(line: 2235, column: 3, scope: !555)
!605 = !DILocation(line: 2237, column: 21, scope: !555)
!606 = !DILocation(line: 2237, column: 36, scope: !555)
!607 = !DILocation(line: 2237, column: 10, scope: !555)
!608 = !DILocation(line: 2237, column: 3, scope: !555)
!609 = !DILocation(line: 2240, column: 38, scope: !555)
!610 = !DILocation(line: 2240, column: 13, scope: !555)
!611 = !DILocation(line: 2240, column: 6, scope: !555)
!612 = !DILocation(line: 2241, column: 2, scope: !555)
!613 = !DILocation(line: 2242, column: 16, scope: !555)
!614 = !DILocation(line: 2242, column: 24, scope: !555)
!615 = !DILocation(line: 2242, column: 52, scope: !555)
!616 = !DILocation(line: 2242, column: 39, scope: !555)
!617 = !DILocation(line: 2242, column: 62, scope: !555)
!618 = !DILocation(line: 2245, column: 4, scope: !555)
!619 = !DILocation(line: 2245, column: 23, scope: !555)
!620 = !DILocation(line: 2246, column: 14, scope: !555)
!621 = !DILocation(line: 2246, column: 25, scope: !555)
!622 = !DILocation(line: 2246, column: 22, scope: !555)
!623 = !DILocation(line: 2246, column: 8, scope: !555)
!624 = !DILocation(line: 2247, column: 18, scope: !555)
!625 = !DILocation(line: 2247, column: 21, scope: !555)
!626 = !DILocation(line: 2247, column: 13, scope: !555)
!627 = !DILocation(line: 2247, column: 6, scope: !555)
!628 = !DILocation(line: 2248, column: 13, scope: !555)
!629 = !DILocation(line: 2248, column: 21, scope: !555)
!630 = !DILocation(line: 2248, column: 36, scope: !555)
!631 = !DILocation(line: 2248, column: 49, scope: !555)
!632 = !DILocation(line: 2248, column: 60, scope: !555)
!633 = !DILocation(line: 2248, column: 41, scope: !555)
!634 = !DILocation(line: 2250, column: 27, scope: !555)
!635 = !DILocation(line: 2250, column: 12, scope: !555)
!636 = !DILocation(line: 2250, column: 36, scope: !555)
!637 = !DILocation(line: 2251, column: 15, scope: !555)
!638 = !DILocation(line: 2251, column: 24, scope: !555)
!639 = !DILocation(line: 2251, column: 10, scope: !555)
!640 = !DILocation(line: 2251, column: 3, scope: !555)
!641 = !DILocation(line: 2253, column: 23, scope: !555)
!642 = !DILocation(line: 2253, column: 40, scope: !555)
!643 = !DILocation(line: 2253, column: 10, scope: !555)
!644 = !DILocation(line: 2253, column: 3, scope: !555)
!645 = !DILocation(line: 2256, column: 38, scope: !555)
!646 = !DILocation(line: 2256, column: 13, scope: !555)
!647 = !DILocation(line: 2256, column: 6, scope: !555)
!648 = !DILocation(line: 2257, column: 2, scope: !555)
!649 = !DILocation(line: 2260, column: 20, scope: !555)
!650 = !DILocation(line: 2260, column: 29, scope: !555)
!651 = !DILocation(line: 2260, column: 9, scope: !555)
!652 = !DILocation(line: 2260, column: 2, scope: !555)
!653 = !DILocation(line: 2261, column: 5, scope: !555)
!654 = distinct !DISubprogram(name: "_M_key", scope: !171, file: !171, line: 1651, type: !11, scopeLine: 1652, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!655 = !DILocation(line: 1652, column: 18, scope: !654)
!656 = !DILocation(line: 1652, column: 11, scope: !654)
!657 = !DILocation(line: 1652, column: 4, scope: !654)
!658 = distinct !DISubprogram(name: "_M_insert", scope: !171, file: !171, line: 1655, type: !11, scopeLine: 1656, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!659 = !DILocation(line: 1657, column: 16, scope: !658)
!660 = !DILocation(line: 1657, column: 40, scope: !658)
!661 = !DILocation(line: 1657, column: 51, scope: !658)
!662 = !DILocation(line: 1657, column: 59, scope: !658)
!663 = !DILocation(line: 1657, column: 21, scope: !658)
!664 = !DILocation(line: 1658, column: 4, scope: !658)
!665 = !DILocation(line: 1658, column: 12, scope: !658)
!666 = !DILocation(line: 1659, column: 4, scope: !658)
!667 = distinct !DISubprogram(name: "~_Auto_node", scope: !171, file: !171, line: 1640, type: !11, scopeLine: 1641, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!668 = !DILocation(line: 1642, column: 8, scope: !667)
!669 = !DILocation(line: 1643, column: 6, scope: !667)
!670 = !DILocation(line: 1643, column: 24, scope: !667)
!671 = !DILocation(line: 1643, column: 11, scope: !667)
!672 = !DILocation(line: 1644, column: 2, scope: !667)
!673 = distinct !DISubprogram(name: "_M_create_node<const std::piecewise_construct_t &, std::tuple<int &&>, std::tuple<> >", scope: !171, file: !171, line: 611, type: !11, scopeLine: 612, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!674 = !DILocation(line: 613, column: 4, scope: !673)
!675 = !DILocation(line: 613, column: 23, scope: !673)
!676 = !DILocation(line: 613, column: 15, scope: !673)
!677 = !DILocation(line: 614, column: 22, scope: !673)
!678 = !DILocation(line: 614, column: 49, scope: !673)
!679 = !DILocation(line: 614, column: 4, scope: !673)
!680 = !DILocation(line: 615, column: 11, scope: !673)
!681 = !DILocation(line: 616, column: 2, scope: !673)
!682 = !DILocation(line: 615, column: 4, scope: !673)
!683 = distinct !DISubprogram(name: "_M_get_node", scope: !171, file: !171, line: 562, type: !11, scopeLine: 563, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!684 = !DILocation(line: 563, column: 40, scope: !683)
!685 = !DILocation(line: 563, column: 16, scope: !683)
!686 = !DILocation(line: 563, column: 9, scope: !683)
!687 = distinct !DISubprogram(name: "_M_construct_node<const std::piecewise_construct_t &, std::tuple<int &&>, std::tuple<> >", scope: !171, file: !171, line: 592, type: !11, scopeLine: 593, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!688 = !DILocation(line: 596, column: 14, scope: !687)
!689 = !DILocation(line: 597, column: 33, scope: !687)
!690 = !DILocation(line: 598, column: 12, scope: !687)
!691 = !DILocation(line: 598, column: 20, scope: !687)
!692 = !DILocation(line: 599, column: 32, scope: !687)
!693 = !DILocation(line: 597, column: 8, scope: !687)
!694 = !DILocation(line: 600, column: 6, scope: !687)
!695 = !DILocation(line: 607, column: 2, scope: !687)
!696 = !DILocation(line: 603, column: 8, scope: !687)
!697 = !DILocation(line: 604, column: 20, scope: !687)
!698 = !DILocation(line: 604, column: 8, scope: !687)
!699 = !DILocation(line: 605, column: 8, scope: !687)
!700 = !DILocation(line: 606, column: 6, scope: !687)
!701 = distinct !DISubprogram(name: "allocate", scope: !303, file: !303, line: 481, type: !11, scopeLine: 482, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!702 = !DILocation(line: 482, column: 16, scope: !701)
!703 = !DILocation(line: 482, column: 29, scope: !701)
!704 = !DILocation(line: 482, column: 20, scope: !701)
!705 = !DILocation(line: 482, column: 9, scope: !701)
!706 = distinct !DISubprogram(name: "allocate", scope: !180, file: !180, line: 189, type: !11, scopeLine: 190, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!707 = !DILocation(line: 198, column: 41, scope: !706)
!708 = !DILocation(line: 198, column: 32, scope: !706)
!709 = !DILocation(line: 198, column: 2, scope: !706)
!710 = distinct !DISubprogram(name: "allocate", scope: !194, file: !194, line: 126, type: !11, scopeLine: 127, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!711 = !DILocation(line: 134, column: 23, scope: !710)
!712 = !DILocation(line: 134, column: 35, scope: !710)
!713 = !DILocation(line: 134, column: 27, scope: !710)
!714 = !DILocation(line: 134, column: 6, scope: !710)
!715 = !DILocation(line: 138, column: 10, scope: !710)
!716 = !DILocation(line: 138, column: 14, scope: !710)
!717 = !DILocation(line: 139, column: 8, scope: !710)
!718 = !DILocation(line: 140, column: 6, scope: !710)
!719 = !DILocation(line: 151, column: 49, scope: !710)
!720 = !DILocation(line: 151, column: 53, scope: !710)
!721 = !DILocation(line: 151, column: 27, scope: !710)
!722 = !DILocation(line: 151, column: 2, scope: !710)
!723 = distinct !DISubprogram(name: "_M_max_size", scope: !194, file: !194, line: 230, type: !11, scopeLine: 231, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!724 = !DILocation(line: 233, column: 2, scope: !723)
!725 = distinct !DISubprogram(name: "construct<std::pair<const int, Score *>, const std::piecewise_construct_t &, std::tuple<int &&>, std::tuple<> >", scope: !303, file: !303, line: 533, type: !11, scopeLine: 536, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!726 = !DILocation(line: 540, column: 22, scope: !725)
!727 = !DILocation(line: 540, column: 47, scope: !725)
!728 = !DILocation(line: 540, column: 4, scope: !725)
!729 = !DILocation(line: 542, column: 2, scope: !725)
!730 = distinct !DISubprogram(name: "construct_at<std::pair<const int, Score *>, const std::piecewise_construct_t &, std::tuple<int &&>, std::tuple<> >", scope: !389, file: !389, line: 94, type: !11, scopeLine: 97, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!731 = !DILocation(line: 97, column: 27, scope: !730)
!732 = !DILocation(line: 97, column: 63, scope: !730)
!733 = !DILocation(line: 97, column: 43, scope: !730)
!734 = !DILocation(line: 97, column: 39, scope: !730)
!735 = !DILocation(line: 97, column: 7, scope: !730)
!736 = distinct !DISubprogram(name: "tuple", scope: !475, file: !475, line: 903, type: !11, scopeLine: 903, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!737 = !DILocation(line: 903, column: 17, scope: !736)
!738 = !DILocation(line: 903, column: 40, scope: !736)
!739 = distinct !DISubprogram(name: "pair<int &&>", scope: !475, file: !475, line: 2253, type: !11, scopeLine: 2258, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!740 = !DILocation(line: 2255, column: 9, scope: !739)
!741 = !DILocation(line: 2258, column: 9, scope: !739)
!742 = distinct !DISubprogram(name: "_Tuple_impl", scope: !475, file: !475, line: 527, type: !11, scopeLine: 530, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!743 = !DILocation(line: 529, column: 36, scope: !742)
!744 = !DILocation(line: 529, column: 9, scope: !742)
!745 = !DILocation(line: 530, column: 9, scope: !742)
!746 = distinct !DISubprogram(name: "pair<int &&, 0UL>", scope: !475, file: !475, line: 2265, type: !11, scopeLine: 2269, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!747 = !DILocation(line: 2267, column: 9, scope: !746)
!748 = !DILocation(line: 2267, column: 56, scope: !746)
!749 = !DILocation(line: 2267, column: 36, scope: !746)
!750 = !DILocation(line: 2267, column: 15, scope: !746)
!751 = !DILocation(line: 2268, column: 2, scope: !746)
!752 = !DILocation(line: 2269, column: 9, scope: !746)
!753 = distinct !DISubprogram(name: "get<0UL, int &&>", scope: !475, file: !475, line: 1803, type: !11, scopeLine: 1804, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!754 = !DILocation(line: 1804, column: 37, scope: !753)
!755 = !DILocation(line: 1804, column: 14, scope: !753)
!756 = !DILocation(line: 1804, column: 7, scope: !753)
!757 = distinct !DISubprogram(name: "__get_helper<0UL, int &&>", scope: !475, file: !475, line: 1787, type: !11, scopeLine: 1788, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!758 = !DILocation(line: 1788, column: 57, scope: !757)
!759 = !DILocation(line: 1788, column: 14, scope: !757)
!760 = !DILocation(line: 1788, column: 7, scope: !757)
!761 = distinct !DISubprogram(name: "_M_head", scope: !475, file: !475, line: 497, type: !11, scopeLine: 497, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!762 = !DILocation(line: 497, column: 66, scope: !761)
!763 = !DILocation(line: 497, column: 51, scope: !761)
!764 = !DILocation(line: 497, column: 44, scope: !761)
!765 = distinct !DISubprogram(name: "_M_head", scope: !475, file: !475, line: 234, type: !11, scopeLine: 234, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!766 = !DILocation(line: 234, column: 50, scope: !765)
!767 = !DILocation(line: 234, column: 54, scope: !765)
!768 = !DILocation(line: 234, column: 43, scope: !765)
!769 = distinct !DISubprogram(name: "_M_const_cast", scope: !171, file: !171, line: 354, type: !11, scopeLine: 355, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!770 = !DILocation(line: 355, column: 66, scope: !769)
!771 = !DILocation(line: 355, column: 16, scope: !769)
!772 = !DILocation(line: 355, column: 9, scope: !769)
!773 = distinct !DISubprogram(name: "size", scope: !171, file: !171, line: 1033, type: !11, scopeLine: 1034, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!774 = !DILocation(line: 1034, column: 16, scope: !773)
!775 = !DILocation(line: 1034, column: 24, scope: !773)
!776 = !DILocation(line: 1034, column: 9, scope: !773)
!777 = distinct !DISubprogram(name: "_S_key", scope: !171, file: !171, line: 797, type: !11, scopeLine: 798, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!778 = !DILocation(line: 798, column: 53, scope: !777)
!779 = !DILocation(line: 798, column: 16, scope: !777)
!780 = !DILocation(line: 798, column: 9, scope: !777)
!781 = distinct !DISubprogram(name: "_M_rightmost", scope: !171, file: !171, line: 728, type: !11, scopeLine: 729, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!782 = !DILocation(line: 729, column: 22, scope: !781)
!783 = !DILocation(line: 729, column: 16, scope: !781)
!784 = !DILocation(line: 729, column: 30, scope: !781)
!785 = !DILocation(line: 729, column: 40, scope: !781)
!786 = !DILocation(line: 729, column: 9, scope: !781)
!787 = distinct !DISubprogram(name: "pair", scope: !788, file: !788, line: 305, type: !11, scopeLine: 309, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!788 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/stl_pair.h", directory: "", checksumkind: CSK_MD5, checksum: "73730f2e40d95437864180754ecd0b92")
!789 = !DILocation(line: 308, column: 9, scope: !787)
!790 = !DILocation(line: 308, column: 15, scope: !787)
!791 = !DILocation(line: 308, column: 21, scope: !787)
!792 = !DILocation(line: 308, column: 28, scope: !787)
!793 = !DILocation(line: 309, column: 9, scope: !787)
!794 = distinct !DISubprogram(name: "_M_get_insert_unique_pos", scope: !171, file: !171, line: 2109, type: !11, scopeLine: 2110, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!795 = !DILocation(line: 2112, column: 7, scope: !794)
!796 = !DILocation(line: 2112, column: 24, scope: !794)
!797 = !DILocation(line: 2112, column: 18, scope: !794)
!798 = !DILocation(line: 2113, column: 7, scope: !794)
!799 = !DILocation(line: 2113, column: 23, scope: !794)
!800 = !DILocation(line: 2113, column: 17, scope: !794)
!801 = !DILocation(line: 2114, column: 7, scope: !794)
!802 = !DILocation(line: 2114, column: 12, scope: !794)
!803 = !DILocation(line: 2115, column: 7, scope: !794)
!804 = !DILocation(line: 2115, column: 14, scope: !794)
!805 = !DILocation(line: 2115, column: 18, scope: !794)
!806 = !DILocation(line: 2117, column: 10, scope: !794)
!807 = !DILocation(line: 2117, column: 8, scope: !794)
!808 = !DILocation(line: 2118, column: 13, scope: !794)
!809 = !DILocation(line: 2118, column: 21, scope: !794)
!810 = !DILocation(line: 2118, column: 36, scope: !794)
!811 = !DILocation(line: 2118, column: 48, scope: !794)
!812 = !DILocation(line: 2118, column: 41, scope: !794)
!813 = !DILocation(line: 2118, column: 11, scope: !794)
!814 = !DILocation(line: 2119, column: 10, scope: !794)
!815 = !DILocation(line: 2119, column: 27, scope: !794)
!816 = !DILocation(line: 2119, column: 19, scope: !794)
!817 = !DILocation(line: 2119, column: 43, scope: !794)
!818 = !DILocation(line: 2119, column: 34, scope: !794)
!819 = !DILocation(line: 2119, column: 8, scope: !794)
!820 = distinct !{!820, !803, !821, !344}
!821 = !DILocation(line: 2120, column: 2, scope: !794)
!822 = !DILocation(line: 2121, column: 7, scope: !794)
!823 = !DILocation(line: 2121, column: 31, scope: !794)
!824 = !DILocation(line: 2121, column: 22, scope: !794)
!825 = !DILocation(line: 2122, column: 11, scope: !794)
!826 = !DILocation(line: 2124, column: 15, scope: !794)
!827 = !DILocation(line: 2124, column: 12, scope: !794)
!828 = !DILocation(line: 2124, column: 8, scope: !794)
!829 = !DILocation(line: 2125, column: 13, scope: !794)
!830 = !DILocation(line: 2125, column: 6, scope: !794)
!831 = !DILocation(line: 2127, column: 6, scope: !794)
!832 = !DILocation(line: 2128, column: 2, scope: !794)
!833 = !DILocation(line: 2129, column: 11, scope: !794)
!834 = !DILocation(line: 2129, column: 19, scope: !794)
!835 = !DILocation(line: 2129, column: 45, scope: !794)
!836 = !DILocation(line: 2129, column: 34, scope: !794)
!837 = !DILocation(line: 2129, column: 55, scope: !794)
!838 = !DILocation(line: 2130, column: 9, scope: !794)
!839 = !DILocation(line: 2130, column: 2, scope: !794)
!840 = !DILocation(line: 2131, column: 23, scope: !794)
!841 = !DILocation(line: 2131, column: 32, scope: !794)
!842 = !DILocation(line: 2131, column: 14, scope: !794)
!843 = !DILocation(line: 2131, column: 7, scope: !794)
!844 = !DILocation(line: 2132, column: 5, scope: !794)
!845 = distinct !DISubprogram(name: "_M_leftmost", scope: !171, file: !171, line: 720, type: !11, scopeLine: 721, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!846 = !DILocation(line: 721, column: 22, scope: !845)
!847 = !DILocation(line: 721, column: 16, scope: !845)
!848 = !DILocation(line: 721, column: 30, scope: !845)
!849 = !DILocation(line: 721, column: 40, scope: !845)
!850 = !DILocation(line: 721, column: 9, scope: !845)
!851 = distinct !DISubprogram(name: "pair<std::_Rb_tree_node_base *&, std::_Rb_tree_node_base *&>", scope: !788, file: !788, line: 315, type: !11, scopeLine: 318, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!852 = !DILocation(line: 317, column: 4, scope: !851)
!853 = !DILocation(line: 317, column: 28, scope: !851)
!854 = !DILocation(line: 317, column: 10, scope: !851)
!855 = !DILocation(line: 317, column: 35, scope: !851)
!856 = !DILocation(line: 317, column: 60, scope: !851)
!857 = !DILocation(line: 317, column: 42, scope: !851)
!858 = !DILocation(line: 318, column: 4, scope: !851)
!859 = distinct !DISubprogram(name: "operator--", scope: !171, file: !171, line: 300, type: !11, scopeLine: 301, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!860 = !DILocation(line: 302, column: 31, scope: !859)
!861 = !DILocation(line: 302, column: 12, scope: !859)
!862 = !DILocation(line: 302, column: 2, scope: !859)
!863 = !DILocation(line: 302, column: 10, scope: !859)
!864 = !DILocation(line: 303, column: 2, scope: !859)
!865 = distinct !DISubprogram(name: "operator++", scope: !171, file: !171, line: 285, type: !11, scopeLine: 286, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!866 = !DILocation(line: 287, column: 31, scope: !865)
!867 = !DILocation(line: 287, column: 12, scope: !865)
!868 = !DILocation(line: 287, column: 2, scope: !865)
!869 = !DILocation(line: 287, column: 10, scope: !865)
!870 = !DILocation(line: 288, column: 2, scope: !865)
!871 = distinct !DISubprogram(name: "begin", scope: !171, file: !171, line: 997, type: !11, scopeLine: 998, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!872 = !DILocation(line: 998, column: 31, scope: !871)
!873 = !DILocation(line: 998, column: 25, scope: !871)
!874 = !DILocation(line: 998, column: 39, scope: !871)
!875 = !DILocation(line: 998, column: 49, scope: !871)
!876 = !DILocation(line: 998, column: 16, scope: !871)
!877 = !DILocation(line: 998, column: 9, scope: !871)
!878 = distinct !DISubprogram(name: "pair<std::_Rb_tree_node<std::pair<const int, Score *> > *&, std::_Rb_tree_node_base *&>", scope: !788, file: !788, line: 315, type: !11, scopeLine: 318, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!879 = !DILocation(line: 317, column: 4, scope: !878)
!880 = !DILocation(line: 317, column: 28, scope: !878)
!881 = !DILocation(line: 317, column: 10, scope: !878)
!882 = !DILocation(line: 317, column: 35, scope: !878)
!883 = !DILocation(line: 317, column: 60, scope: !878)
!884 = !DILocation(line: 317, column: 42, scope: !878)
!885 = !DILocation(line: 318, column: 4, scope: !878)
!886 = distinct !DISubprogram(name: "_M_insert_node", scope: !171, file: !171, line: 2378, type: !11, scopeLine: 2380, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!887 = !DILocation(line: 2381, column: 7, scope: !886)
!888 = !DILocation(line: 2381, column: 29, scope: !886)
!889 = !DILocation(line: 2381, column: 33, scope: !886)
!890 = !DILocation(line: 2381, column: 38, scope: !886)
!891 = !DILocation(line: 2381, column: 41, scope: !886)
!892 = !DILocation(line: 2381, column: 48, scope: !886)
!893 = !DILocation(line: 2381, column: 45, scope: !886)
!894 = !DILocation(line: 2382, column: 8, scope: !886)
!895 = !DILocation(line: 2382, column: 11, scope: !886)
!896 = !DILocation(line: 2382, column: 19, scope: !886)
!897 = !DILocation(line: 2382, column: 41, scope: !886)
!898 = !DILocation(line: 2382, column: 34, scope: !886)
!899 = !DILocation(line: 2383, column: 20, scope: !886)
!900 = !DILocation(line: 2383, column: 13, scope: !886)
!901 = !DILocation(line: 2381, column: 12, scope: !886)
!902 = !DILocation(line: 2385, column: 37, scope: !886)
!903 = !DILocation(line: 2385, column: 52, scope: !886)
!904 = !DILocation(line: 2385, column: 57, scope: !886)
!905 = !DILocation(line: 2386, column: 15, scope: !886)
!906 = !DILocation(line: 2386, column: 9, scope: !886)
!907 = !DILocation(line: 2386, column: 23, scope: !886)
!908 = !DILocation(line: 2385, column: 7, scope: !886)
!909 = !DILocation(line: 2387, column: 9, scope: !886)
!910 = !DILocation(line: 2387, column: 17, scope: !886)
!911 = !DILocation(line: 2387, column: 7, scope: !886)
!912 = !DILocation(line: 2388, column: 23, scope: !886)
!913 = !DILocation(line: 2388, column: 14, scope: !886)
!914 = !DILocation(line: 2389, column: 5, scope: !886)
!915 = distinct !DISubprogram(name: "tuple<int, true, true>", scope: !475, file: !475, line: 889, type: !11, scopeLine: 891, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!916 = !DILocation(line: 891, column: 40, scope: !915)
!917 = !DILocation(line: 891, column: 4, scope: !915)
!918 = !DILocation(line: 891, column: 58, scope: !915)
!919 = distinct !DISubprogram(name: "_Tuple_impl<int>", scope: !475, file: !475, line: 513, type: !11, scopeLine: 515, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!920 = !DILocation(line: 514, column: 31, scope: !919)
!921 = !DILocation(line: 514, column: 4, scope: !919)
!922 = !DILocation(line: 515, column: 4, scope: !919)
!923 = distinct !DISubprogram(name: "_Head_base<int>", scope: !475, file: !475, line: 200, type: !11, scopeLine: 201, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!924 = !DILocation(line: 201, column: 4, scope: !923)
!925 = !DILocation(line: 201, column: 38, scope: !923)
!926 = !DILocation(line: 201, column: 46, scope: !923)
