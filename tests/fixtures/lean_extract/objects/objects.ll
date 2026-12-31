; ModuleID = 'src/objects.cpp'
source_filename = "src/objects.cpp"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

%struct.Counter = type <{ i32, [4 x i8], ptr, %"class.std::__cxx11::basic_string", i32, [4 x i8] }>
%"class.std::__cxx11::basic_string" = type { %"struct.std::__cxx11::basic_string<char>::_Alloc_hider", i64, %union.anon }
%"struct.std::__cxx11::basic_string<char>::_Alloc_hider" = type { ptr }
%union.anon = type { i64, [8 x i8] }
%struct.Owner = type { i64, ptr, ptr }
%struct.Counter.0 = type <{ i32, [4 x i8], ptr, %"class.std::__cxx11::basic_string", i32, [4 x i8] }>
%struct.Counter.2 = type <{ i32, [4 x i8], ptr, %"class.std::__cxx11::basic_string", i32, [4 x i8] }>
%struct.Table = type { %"class.std::vector", %"class.std::vector.9" }
%"class.std::vector" = type { %"struct.std::_Vector_base" }
%"struct.std::_Vector_base" = type { %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl" }
%"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl" = type { %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data" }
%"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data" = type { ptr, ptr, ptr }
%"class.std::vector.9" = type { %"struct.std::_Vector_base.10" }
%"struct.std::_Vector_base.10" = type { %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl" }
%"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl" = type { %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data" }
%"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data" = type { ptr, ptr, ptr }
%struct.Counter.4 = type <{ i32, [4 x i8], ptr, %"class.std::__cxx11::basic_string", i32, [4 x i8] }>
%struct.Counter.14 = type <{ i32, [4 x i8], ptr, %"class.std::__cxx11::basic_string", i32, [4 x i8] }>
%struct.Derived = type { %struct.Base, [4 x i8], %struct.Counter.16 }
%struct.Base = type { i32 }
%struct.Counter.16 = type <{ i32, [4 x i8], ptr, %"class.std::__cxx11::basic_string", i32, [4 x i8] }>
%struct.Whole = type { %struct.Counter.16, i32, [4 x i8] }
%struct.Counter.18 = type <{ i32, [4 x i8], ptr, %"class.std::__cxx11::basic_string", i32, [4 x i8] }>
%"class.std::function" = type { %"class.std::_Function_base", ptr }
%"class.std::_Function_base" = type { %"union.std::_Any_data", ptr }
%"union.std::_Any_data" = type { %"union.std::_Nocopy_types" }
%"union.std::_Nocopy_types" = type { { i64, i64 } }
%struct.Counter.20 = type <{ i32, [4 x i8], ptr, %"class.std::__cxx11::basic_string", i32, [4 x i8] }>
%struct.Counter.22 = type <{ i32, [4 x i8], ptr, %"class.std::__cxx11::basic_string", i32, [4 x i8] }>
%struct.Counter.24 = type <{ i32, [4 x i8], ptr, %"class.std::__cxx11::basic_string", i32, [4 x i8] }>
%struct.Holds = type { %struct.Shape, ptr }
%struct.Shape = type { ptr }
%struct.Apart = type { %struct.Shape, ptr }
%class.anon = type { ptr }
%class.anon.26 = type { ptr }
%"class.std::allocator" = type { i8 }
%"class.__gnu_cxx::__normal_iterator" = type { ptr }
%"class.__gnu_cxx::__normal_iterator.27" = type { ptr }
%"struct.std::integral_constant" = type { i8 }
%"struct.std::__invoke_other" = type { i8 }

$_ZNSt6vectorIP7CounterILi3EESaIS2_EEixEm = comdat any

$_ZNSt6vectorIPiSaIS0_EEixEm = comdat any

$_ZNKSt8functionIFviEEclEi = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEpLEPKc = comdat any

$_ZN7CounterILi0EEC2Ev = comdat any

$_ZN7CounterILi1EEC2Ev = comdat any

$_ZN7CounterILi2EEC2Ev = comdat any

$_ZN5TableC2Ev = comdat any

$_ZNSt6vectorIP7CounterILi3EESaIS2_EE9push_backEOS2_ = comdat any

$_ZN7CounterILi3EEC2Ev = comdat any

$_ZNSt6vectorIPiSaIS0_EE9push_backEOS0_ = comdat any

$_ZN7CounterILi4EEC2Ev = comdat any

$_ZN7DerivedC2Ev = comdat any

$_ZN5WholeC2Ev = comdat any

$_ZN7CounterILi6EEC2Ev = comdat any

$_ZN5HoldsC2Ev = comdat any

$_ZN5ApartC2Ev = comdat any

$_ZNSt8functionIFviEED2Ev = comdat any

$_ZN7CounterILi7EEC2Ev = comdat any

$_ZN7CounterILi8EEC2Ev = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC2Ev = comdat any

$_ZN7CounterILi9EEC2Ev = comdat any

$_ZN7CounterILi9EED2Ev = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED2Ev = comdat any

$_ZN7CounterILi8EED2Ev = comdat any

$_ZN7CounterILi7EED2Ev = comdat any

$_ZN7CounterILi6EED2Ev = comdat any

$_ZN5WholeD2Ev = comdat any

$_ZN7DerivedD2Ev = comdat any

$_ZN7CounterILi4EED2Ev = comdat any

$_ZN5TableD2Ev = comdat any

$_ZN7CounterILi2EED2Ev = comdat any

$_ZN7CounterILi1EED2Ev = comdat any

$_ZN7CounterILi0EED2Ev = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE6appendEPKc = comdat any

$_ZNSt11char_traitsIcE6lengthEPKc = comdat any

$_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE15_M_check_lengthEmmPKc = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_appendEPKcm = comdat any

$_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE8max_sizeEv = comdat any

$_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4sizeEv = comdat any

$_ZNSt16allocator_traitsISaIcEE8max_sizeERKS0_ = comdat any

$_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE16_M_get_allocatorEv = comdat any

$__clang_call_terminate = comdat any

$_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE8capacityEv = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_S_copyEPcPKcm = comdat any

$_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_M_dataEv = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_mutateEmmPKcm = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13_M_set_lengthEm = comdat any

$_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE11_M_is_localEv = comdat any

$_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13_M_local_dataEv = comdat any

$_ZNSt19__ptr_traits_ptr_toIPKcS0_Lb0EE10pointer_toERS0_ = comdat any

$_ZNSt11char_traitsIcE6assignERcRKc = comdat any

$_ZNSt11char_traitsIcE4copyEPcPKcm = comdat any

$_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE6lengthEv = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_createERmm = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE10_M_disposeEv = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_M_dataEPc = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE11_M_capacityEm = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE11_S_allocateERS3_m = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE16_M_get_allocatorEv = comdat any

$_ZNSt16allocator_traitsISaIcEE8allocateERS0_m = comdat any

$_ZNSt15__new_allocatorIcE8allocateEmPKv = comdat any

$_ZNKSt15__new_allocatorIcE11_M_max_sizeEv = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE10_M_destroyEm = comdat any

$_ZNSt16allocator_traitsISaIcEE10deallocateERS0_Pcm = comdat any

$_ZNSt15__new_allocatorIcE10deallocateEPcm = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_lengthEm = comdat any

$_ZNSt6vectorIP7CounterILi3EESaIS2_EEC2Ev = comdat any

$_ZNSt6vectorIPiSaIS0_EEC2Ev = comdat any

$_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EEC2Ev = comdat any

$_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE12_Vector_implC2EvQ26is_default_constructible_vIN9__gnu_cxx14__alloc_traitsIT0_NS8_10value_typeEE6rebindIT_E5otherEE = comdat any

$_ZNSaIP7CounterILi3EEEC2Ev = comdat any

$_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE17_Vector_impl_dataC2Ev = comdat any

$_ZNSt15__new_allocatorIP7CounterILi3EEEC2Ev = comdat any

$_ZNSt12_Vector_baseIPiSaIS0_EEC2Ev = comdat any

$_ZNSt12_Vector_baseIPiSaIS0_EE12_Vector_implC2EvQ26is_default_constructible_vIN9__gnu_cxx14__alloc_traitsIT0_NS6_10value_typeEE6rebindIT_E5otherEE = comdat any

$_ZNSaIPiEC2Ev = comdat any

$_ZNSt12_Vector_baseIPiSaIS0_EE17_Vector_impl_dataC2Ev = comdat any

$_ZNSt15__new_allocatorIPiEC2Ev = comdat any

$_ZNSt6vectorIP7CounterILi3EESaIS2_EE12emplace_backIJS2_EEERS2_DpOT_ = comdat any

$_ZNSt16allocator_traitsISaIP7CounterILi3EEEE9constructIS2_JS2_EEEvRS3_PT_DpOT0_ = comdat any

$_ZNSt6vectorIP7CounterILi3EESaIS2_EE17_M_realloc_insertIJS2_EEEvN9__gnu_cxx17__normal_iteratorIPS2_S4_EEDpOT_ = comdat any

$_ZNSt6vectorIP7CounterILi3EESaIS2_EE3endEv = comdat any

$_ZNSt6vectorIP7CounterILi3EESaIS2_EE4backEv = comdat any

$_ZSt12construct_atIP7CounterILi3EEJS2_EEDTgsnwcvPvLi0E_T_pispclsr3stdE7declvalIT0_EEEEPS4_DpOS5_ = comdat any

$_ZNKSt6vectorIP7CounterILi3EESaIS2_EE12_M_check_lenEmPKc = comdat any

$_ZN9__gnu_cxxmiIPP7CounterILi3EESt6vectorIS3_SaIS3_EEEENS_17__normal_iteratorIT_T0_E15difference_typeERKSB_SE_ = comdat any

$_ZNSt6vectorIP7CounterILi3EESaIS2_EE5beginEv = comdat any

$_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE11_M_allocateEm = comdat any

$_ZNSt6vectorIP7CounterILi3EESaIS2_EE11_S_relocateEPS2_S5_S5_RS3_ = comdat any

$_ZNK9__gnu_cxx17__normal_iteratorIPP7CounterILi3EESt6vectorIS3_SaIS3_EEE4baseEv = comdat any

$_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE19_M_get_Tp_allocatorEv = comdat any

$_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE13_M_deallocateEPS2_m = comdat any

$_ZNKSt6vectorIP7CounterILi3EESaIS2_EE8max_sizeEv = comdat any

$_ZNKSt6vectorIP7CounterILi3EESaIS2_EE4sizeEv = comdat any

$_ZSt3maxImERKT_S2_S2_ = comdat any

$_ZNSt6vectorIP7CounterILi3EESaIS2_EE11_S_max_sizeERKS3_ = comdat any

$_ZNKSt12_Vector_baseIP7CounterILi3EESaIS2_EE19_M_get_Tp_allocatorEv = comdat any

$_ZNSt16allocator_traitsISaIP7CounterILi3EEEE8max_sizeERKS3_ = comdat any

$_ZSt3minImERKT_S2_S2_ = comdat any

$_ZN9__gnu_cxx17__normal_iteratorIPP7CounterILi3EESt6vectorIS3_SaIS3_EEEC2ERKS4_ = comdat any

$_ZNSt16allocator_traitsISaIP7CounterILi3EEEE8allocateERS3_m = comdat any

$_ZNSaIP7CounterILi3EEE8allocateEm = comdat any

$_ZNSt15__new_allocatorIP7CounterILi3EEE8allocateEmPKv = comdat any

$_ZNKSt15__new_allocatorIP7CounterILi3EEE11_M_max_sizeEv = comdat any

$_ZSt12__relocate_aIPP7CounterILi3EES3_SaIS2_EET0_T_S6_S5_RT1_ = comdat any

$_ZSt14__relocate_a_1IP7CounterILi3EES2_ENSt9enable_ifIXsr3std24__is_bitwise_relocatableIT_EE5valueEPS4_E4typeES5_S5_S5_RSaIT0_E = comdat any

$_ZSt12__niter_baseIPP7CounterILi3EEET_S4_ = comdat any

$_ZNSt16allocator_traitsISaIP7CounterILi3EEEE10deallocateERS3_PS2_m = comdat any

$_ZNSaIP7CounterILi3EEE10deallocateEPS1_m = comdat any

$_ZNSt15__new_allocatorIP7CounterILi3EEE10deallocateEPS2_m = comdat any

$_ZNK9__gnu_cxx17__normal_iteratorIPP7CounterILi3EESt6vectorIS3_SaIS3_EEEmiEl = comdat any

$_ZNK9__gnu_cxx17__normal_iteratorIPP7CounterILi3EESt6vectorIS3_SaIS3_EEEdeEv = comdat any

$_ZNSt6vectorIPiSaIS0_EE12emplace_backIJS0_EEERS0_DpOT_ = comdat any

$_ZNSt16allocator_traitsISaIPiEE9constructIS0_JS0_EEEvRS1_PT_DpOT0_ = comdat any

$_ZNSt6vectorIPiSaIS0_EE17_M_realloc_insertIJS0_EEEvN9__gnu_cxx17__normal_iteratorIPS0_S2_EEDpOT_ = comdat any

$_ZNSt6vectorIPiSaIS0_EE3endEv = comdat any

$_ZNSt6vectorIPiSaIS0_EE4backEv = comdat any

$_ZSt12construct_atIPiJS0_EEDTgsnwcvPvLi0E_T_pispclsr3stdE7declvalIT0_EEEEPS2_DpOS3_ = comdat any

$_ZNKSt6vectorIPiSaIS0_EE12_M_check_lenEmPKc = comdat any

$_ZN9__gnu_cxxmiIPPiSt6vectorIS1_SaIS1_EEEENS_17__normal_iteratorIT_T0_E15difference_typeERKS9_SC_ = comdat any

$_ZNSt6vectorIPiSaIS0_EE5beginEv = comdat any

$_ZNSt12_Vector_baseIPiSaIS0_EE11_M_allocateEm = comdat any

$_ZNSt6vectorIPiSaIS0_EE11_S_relocateEPS0_S3_S3_RS1_ = comdat any

$_ZNK9__gnu_cxx17__normal_iteratorIPPiSt6vectorIS1_SaIS1_EEE4baseEv = comdat any

$_ZNSt12_Vector_baseIPiSaIS0_EE19_M_get_Tp_allocatorEv = comdat any

$_ZNSt12_Vector_baseIPiSaIS0_EE13_M_deallocateEPS0_m = comdat any

$_ZNKSt6vectorIPiSaIS0_EE8max_sizeEv = comdat any

$_ZNKSt6vectorIPiSaIS0_EE4sizeEv = comdat any

$_ZNSt6vectorIPiSaIS0_EE11_S_max_sizeERKS1_ = comdat any

$_ZNKSt12_Vector_baseIPiSaIS0_EE19_M_get_Tp_allocatorEv = comdat any

$_ZNSt16allocator_traitsISaIPiEE8max_sizeERKS1_ = comdat any

$_ZN9__gnu_cxx17__normal_iteratorIPPiSt6vectorIS1_SaIS1_EEEC2ERKS2_ = comdat any

$_ZNSt16allocator_traitsISaIPiEE8allocateERS1_m = comdat any

$_ZNSaIPiE8allocateEm = comdat any

$_ZNSt15__new_allocatorIPiE8allocateEmPKv = comdat any

$_ZNKSt15__new_allocatorIPiE11_M_max_sizeEv = comdat any

$_ZSt12__relocate_aIPPiS1_SaIS0_EET0_T_S4_S3_RT1_ = comdat any

$_ZSt14__relocate_a_1IPiS0_ENSt9enable_ifIXsr3std24__is_bitwise_relocatableIT_EE5valueEPS2_E4typeES3_S3_S3_RSaIT0_E = comdat any

$_ZSt12__niter_baseIPPiET_S2_ = comdat any

$_ZNSt16allocator_traitsISaIPiEE10deallocateERS1_PS0_m = comdat any

$_ZNSaIPiE10deallocateEPS_m = comdat any

$_ZNSt15__new_allocatorIPiE10deallocateEPS0_m = comdat any

$_ZNK9__gnu_cxx17__normal_iteratorIPPiSt6vectorIS1_SaIS1_EEEmiEl = comdat any

$_ZNK9__gnu_cxx17__normal_iteratorIPPiSt6vectorIS1_SaIS1_EEEdeEv = comdat any

$_ZN4BaseC2Ev = comdat any

$_ZN7CounterILi5EEC2Ev = comdat any

$_ZN5ShapeC2Ev = comdat any

$_ZN5Holds5touchEv = comdat any

$_ZN5Apart5touchEv = comdat any

$_ZNSt14_Function_baseD2Ev = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13_M_local_dataEv = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE12_Alloc_hiderC2EPcOS3_ = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE17_M_init_local_bufEv = comdat any

$_ZNSt19__ptr_traits_ptr_toIPccLb0EE10pointer_toERc = comdat any

$_ZNSt15__new_allocatorIcEC2Ev = comdat any

$_ZNSt15__new_allocatorIcEC2ERKS0_ = comdat any

$_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE12_Alloc_hiderD2Ev = comdat any

$_ZN7CounterILi5EED2Ev = comdat any

$_ZNSt6vectorIPiSaIS0_EED2Ev = comdat any

$_ZNSt6vectorIP7CounterILi3EESaIS2_EED2Ev = comdat any

$_ZSt8_DestroyIPPiS0_EvT_S2_RSaIT0_E = comdat any

$_ZNSt12_Vector_baseIPiSaIS0_EED2Ev = comdat any

$_ZSt8_DestroyIPPiEvT_S2_ = comdat any

$_ZNSt12_Destroy_auxILb1EE9__destroyIPPiEEvT_S4_ = comdat any

$_ZNSt12_Vector_baseIPiSaIS0_EE12_Vector_implD2Ev = comdat any

$_ZNSaIPiED2Ev = comdat any

$_ZSt8_DestroyIPP7CounterILi3EES2_EvT_S4_RSaIT0_E = comdat any

$_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EED2Ev = comdat any

$_ZSt8_DestroyIPP7CounterILi3EEEvT_S4_ = comdat any

$_ZNSt12_Destroy_auxILb1EE9__destroyIPP7CounterILi3EEEEvT_S6_ = comdat any

$_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE12_Vector_implD2Ev = comdat any

$_ZNSaIP7CounterILi3EEED2Ev = comdat any

$_ZNKSt14_Function_base8_M_emptyEv = comdat any

$_ZNSt14_Function_baseC2Ev = comdat any

$_ZNSt9_Any_data9_M_accessEv = comdat any

$_ZNKSt9_Any_data9_M_accessEv = comdat any

$_ZNSt9_Any_data9_M_accessIPKSt9type_infoEERT_v = comdat any

$_ZTV5Holds = comdat any

$_ZTS5Holds = comdat any

$_ZTS5Shape = comdat any

$_ZTI5Shape = comdat any

$_ZTI5Holds = comdat any

$_ZTV5Shape = comdat any

$_ZTV5Apart = comdat any

$_ZTS5Apart = comdat any

$_ZTI5Apart = comdat any

@current = dso_local global ptr null, align 8
@total = dso_local global i32 0, align 4
@.str = private unnamed_addr constant [2 x i8] c"x\00", align 1
@.str.1 = private unnamed_addr constant [21 x i8] c"basic_string::append\00", align 1
@.str.2 = private unnamed_addr constant [24 x i8] c"basic_string::_M_create\00", align 1
@.str.3 = private unnamed_addr constant [26 x i8] c"vector::_M_realloc_insert\00", align 1
@_ZTV5Holds = linkonce_odr dso_local unnamed_addr constant { [3 x ptr] } { [3 x ptr] [ptr null, ptr @_ZTI5Holds, ptr @_ZN5Holds5touchEv] }, comdat, align 8
@_ZTVN10__cxxabiv120__si_class_type_infoE = external global [0 x ptr]
@_ZTS5Holds = linkonce_odr dso_local constant [7 x i8] c"5Holds\00", comdat, align 1
@_ZTVN10__cxxabiv117__class_type_infoE = external global [0 x ptr]
@_ZTS5Shape = linkonce_odr dso_local constant [7 x i8] c"5Shape\00", comdat, align 1
@_ZTI5Shape = linkonce_odr dso_local constant { ptr, ptr } { ptr getelementptr inbounds (ptr, ptr @_ZTVN10__cxxabiv117__class_type_infoE, i64 2), ptr @_ZTS5Shape }, comdat, align 8
@_ZTI5Holds = linkonce_odr dso_local constant { ptr, ptr, ptr } { ptr getelementptr inbounds (ptr, ptr @_ZTVN10__cxxabiv120__si_class_type_infoE, i64 2), ptr @_ZTS5Holds, ptr @_ZTI5Shape }, comdat, align 8
@_ZTV5Shape = linkonce_odr dso_local unnamed_addr constant { [3 x ptr] } { [3 x ptr] [ptr null, ptr @_ZTI5Shape, ptr @__cxa_pure_virtual] }, comdat, align 8
@_ZTV5Apart = linkonce_odr dso_local unnamed_addr constant { [3 x ptr] } { [3 x ptr] [ptr null, ptr @_ZTI5Apart, ptr @_ZN5Apart5touchEv] }, comdat, align 8
@_ZTS5Apart = linkonce_odr dso_local constant [7 x i8] c"5Apart\00", comdat, align 1
@_ZTI5Apart = linkonce_odr dso_local constant { ptr, ptr, ptr } { ptr getelementptr inbounds (ptr, ptr @_ZTVN10__cxxabiv120__si_class_type_infoE, i64 2), ptr @_ZTS5Apart, ptr @_ZTI5Shape }, comdat, align 8
@.src = private unnamed_addr constant [87 x i8] c"/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/std_function.h\00", align 1
@0 = private unnamed_addr constant { i16, i16, [21 x i8] } { i16 0, i16 10, [21 x i8] c"'_Manager_operation'\00" }
@"_ZTSZ4mainE3$_0" = internal constant [12 x i8] c"Z4mainE3$_0\00", align 1
@"_ZTIZ4mainE3$_0" = internal constant { ptr, ptr } { ptr getelementptr inbounds (ptr, ptr @_ZTVN10__cxxabiv117__class_type_infoE, i64 2), ptr @"_ZTSZ4mainE3$_0" }, align 8
@"_ZTSZ4mainE3$_1" = internal constant [12 x i8] c"Z4mainE3$_1\00", align 1
@"_ZTIZ4mainE3$_1" = internal constant { ptr, ptr } { ptr getelementptr inbounds (ptr, ptr @_ZTVN10__cxxabiv117__class_type_infoE, i64 2), ptr @"_ZTSZ4mainE3$_1" }, align 8

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z18may_write_directlyP7CounterILi0EE(ptr noundef %c) #0 !dbg !10 {
entry:
  %c.addr = alloca ptr, align 8
  store ptr %c, ptr %c.addr, align 8
  %0 = load ptr, ptr %c.addr, align 8, !dbg !13
  %hits = getelementptr inbounds %struct.Counter, ptr %0, i32 0, i32 0, !dbg !14
  store i32 1, ptr %hits, align 8, !dbg !15
  ret void, !dbg !16
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z20other_write_directlyPi(ptr noundef %n) #0 !dbg !17 {
entry:
  %n.addr = alloca ptr, align 8
  store ptr %n, ptr %n.addr, align 8
  %0 = load ptr, ptr %n.addr, align 8, !dbg !18
  store i32 1, ptr %0, align 4, !dbg !19
  ret void, !dbg !20
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local noundef i32 @_Z16other_only_readsPK7CounterILi0EE(ptr noundef %c) #0 !dbg !21 {
entry:
  %c.addr = alloca ptr, align 8
  store ptr %c, ptr %c.addr, align 8
  %0 = load ptr, ptr %c.addr, align 8, !dbg !22
  %hits = getelementptr inbounds %struct.Counter, ptr %0, i32 0, i32 0, !dbg !23
  %1 = load i32, ptr %hits, align 8, !dbg !23
  ret i32 %1, !dbg !24
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z11other_fieldP7CounterILi0EE(ptr noundef %c) #0 !dbg !25 {
entry:
  %c.addr = alloca ptr, align 8
  store ptr %c, ptr %c.addr, align 8
  %0 = load ptr, ptr %c.addr, align 8, !dbg !26
  %last = getelementptr inbounds %struct.Counter, ptr %0, i32 0, i32 4, !dbg !27
  store i32 1, ptr %last, align 8, !dbg !28
  ret void, !dbg !29
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z17may_overflow_intoP7CounterILi0EEi(ptr noundef %c, i32 noundef %n) #0 !dbg !30 {
entry:
  %c.addr = alloca ptr, align 8
  %n.addr = alloca i32, align 4
  store ptr %c, ptr %c.addr, align 8
  store i32 %n, ptr %n.addr, align 4
  %0 = load ptr, ptr %c.addr, align 8, !dbg !31
  %last = getelementptr inbounds %struct.Counter, ptr %0, i32 0, i32 4, !dbg !32
  %1 = load i32, ptr %n.addr, align 4, !dbg !33
  %idxprom = sext i32 %1 to i64, !dbg !34
  %arrayidx = getelementptr inbounds i32, ptr %last, i64 %idxprom, !dbg !34
  store i32 1, ptr %arrayidx, align 4, !dbg !35
  ret void, !dbg !36
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z23may_write_through_fieldP5Owner(ptr noundef %o) #0 !dbg !37 {
entry:
  %o.addr = alloca ptr, align 8
  store ptr %o, ptr %o.addr, align 8
  %0 = load ptr, ptr %o.addr, align 8, !dbg !38
  %counter = getelementptr inbounds %struct.Owner, ptr %0, i32 0, i32 1, !dbg !39
  %1 = load ptr, ptr %counter, align 8, !dbg !39
  %hits = getelementptr inbounds %struct.Counter.0, ptr %1, i32 0, i32 0, !dbg !40
  store i32 2, ptr %hits, align 8, !dbg !41
  ret void, !dbg !42
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z25other_write_through_fieldP5Owner(ptr noundef %o) #0 !dbg !43 {
entry:
  %o.addr = alloca ptr, align 8
  store ptr %o, ptr %o.addr, align 8
  %0 = load ptr, ptr %o.addr, align 8, !dbg !44
  %number = getelementptr inbounds %struct.Owner, ptr %0, i32 0, i32 2, !dbg !45
  %1 = load ptr, ptr %number, align 8, !dbg !45
  store i32 2, ptr %1, align 4, !dbg !46
  ret void, !dbg !47
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z26may_write_through_variablev() #0 !dbg !48 {
entry:
  %0 = load ptr, ptr @current, align 8, !dbg !49
  %hits = getelementptr inbounds %struct.Counter.2, ptr %0, i32 0, i32 0, !dbg !50
  store i32 3, ptr %hits, align 8, !dbg !51
  ret void, !dbg !52
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z28other_write_through_variablev() #0 !dbg !53 {
entry:
  store i32 3, ptr @total, align 4, !dbg !54
  ret void, !dbg !55
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z24may_write_through_vectorR5Table(ptr noundef nonnull align 8 dereferenceable(48) %t) #0 !dbg !56 {
entry:
  %t.addr = alloca ptr, align 8
  store ptr %t, ptr %t.addr, align 8
  %0 = load ptr, ptr %t.addr, align 8, !dbg !57
  %list = getelementptr inbounds %struct.Table, ptr %0, i32 0, i32 0, !dbg !58
  %call = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt6vectorIP7CounterILi3EESaIS2_EEixEm(ptr noundef nonnull align 8 dereferenceable(24) %list, i64 noundef 0) #16, !dbg !57
  %1 = load ptr, ptr %call, align 8, !dbg !57
  %hits = getelementptr inbounds %struct.Counter.4, ptr %1, i32 0, i32 0, !dbg !59
  store i32 4, ptr %hits, align 8, !dbg !60
  ret void, !dbg !61
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt6vectorIP7CounterILi3EESaIS2_EEixEm(ptr noundef nonnull align 8 dereferenceable(24) %this, i64 noundef %__n) #0 comdat align 2 !dbg !62 {
entry:
  %this.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !64
  %_M_start = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %_M_impl, i32 0, i32 0, !dbg !65
  %0 = load ptr, ptr %_M_start, align 8, !dbg !65
  %1 = load i64, ptr %__n.addr, align 8, !dbg !66
  %add.ptr = getelementptr inbounds ptr, ptr %0, i64 %1, !dbg !67
  ret ptr %add.ptr, !dbg !68
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z26other_write_through_vectorR5Table(ptr noundef nonnull align 8 dereferenceable(48) %t) #0 !dbg !69 {
entry:
  %t.addr = alloca ptr, align 8
  store ptr %t, ptr %t.addr, align 8
  %0 = load ptr, ptr %t.addr, align 8, !dbg !70
  %numbers = getelementptr inbounds %struct.Table, ptr %0, i32 0, i32 1, !dbg !71
  %call = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt6vectorIPiSaIS0_EEixEm(ptr noundef nonnull align 8 dereferenceable(24) %numbers, i64 noundef 0) #16, !dbg !70
  %1 = load ptr, ptr %call, align 8, !dbg !70
  store i32 4, ptr %1, align 4, !dbg !72
  ret void, !dbg !73
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt6vectorIPiSaIS0_EEixEm(ptr noundef nonnull align 8 dereferenceable(24) %this, i64 noundef %__n) #0 comdat align 2 !dbg !74 {
entry:
  %this.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !75
  %_M_start = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %_M_impl, i32 0, i32 0, !dbg !76
  %0 = load ptr, ptr %_M_start, align 8, !dbg !76
  %1 = load i64, ptr %__n.addr, align 8, !dbg !77
  %add.ptr = getelementptr inbounds ptr, ptr %0, i64 %1, !dbg !78
  ret ptr %add.ptr, !dbg !79
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z22may_write_through_voidPv(ptr noundef %p) #0 !dbg !80 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  %0 = load ptr, ptr %p.addr, align 8, !dbg !81
  %hits = getelementptr inbounds %struct.Counter.14, ptr %0, i32 0, i32 0, !dbg !82
  store i32 5, ptr %hits, align 8, !dbg !83
  ret void, !dbg !84
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z24may_write_through_numberm(i64 noundef %n) #0 !dbg !85 {
entry:
  %n.addr = alloca i64, align 8
  store i64 %n, ptr %n.addr, align 8
  %0 = load i64, ptr %n.addr, align 8, !dbg !86
  %1 = inttoptr i64 %0 to ptr, !dbg !87
  %hits = getelementptr inbounds %struct.Counter.14, ptr %1, i32 0, i32 0, !dbg !88
  store i32 5, ptr %hits, align 8, !dbg !89
  ret void, !dbg !90
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z24other_write_through_voidPv(ptr noundef %p) #0 !dbg !91 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  %0 = load ptr, ptr %p.addr, align 8, !dbg !92
  store i32 5, ptr %0, align 4, !dbg !93
  ret void, !dbg !94
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z9may_clearPvm(ptr noundef %p, i64 noundef %n) #0 !dbg !95 {
entry:
  %p.addr = alloca ptr, align 8
  %n.addr = alloca i64, align 8
  store ptr %p, ptr %p.addr, align 8
  store i64 %n, ptr %n.addr, align 8
  %0 = load ptr, ptr %p.addr, align 8, !dbg !96
  %1 = load i64, ptr %n.addr, align 8, !dbg !97
  call void @llvm.memset.p0.i64(ptr align 1 %0, i8 0, i64 %1, i1 false), !dbg !98
  ret void, !dbg !99
}

; Function Attrs: nocallback nofree nounwind willreturn memory(argmem: write)
declare void @llvm.memset.p0.i64(ptr nocapture writeonly, i8, i64, i1 immarg) #1

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z22may_write_through_baseP4Base(ptr noundef %b) #0 !dbg !100 {
entry:
  %b.addr = alloca ptr, align 8
  store ptr %b, ptr %b.addr, align 8
  %0 = load ptr, ptr %b.addr, align 8, !dbg !101
  %counter = getelementptr inbounds %struct.Derived, ptr %0, i32 0, i32 2, !dbg !102
  %hits = getelementptr inbounds %struct.Counter.16, ptr %counter, i32 0, i32 0, !dbg !103
  store i32 6, ptr %hits, align 8, !dbg !104
  ret void, !dbg !105
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z23may_write_through_firstPi(ptr noundef %n) #0 !dbg !106 {
entry:
  %n.addr = alloca ptr, align 8
  store ptr %n, ptr %n.addr, align 8
  %0 = load ptr, ptr %n.addr, align 8, !dbg !107
  store i32 6, ptr %0, align 4, !dbg !108
  ret void, !dbg !109
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z18other_write_besideP5Whole(ptr noundef %w) #0 !dbg !110 {
entry:
  %w.addr = alloca ptr, align 8
  store ptr %w, ptr %w.addr, align 8
  %0 = load ptr, ptr %w.addr, align 8, !dbg !111
  %last = getelementptr inbounds %struct.Whole, ptr %0, i32 0, i32 1, !dbg !112
  store i32 6, ptr %last, align 8, !dbg !113
  ret void, !dbg !114
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z21may_write_when_calledPv(ptr noundef %p) #0 !dbg !115 {
entry:
  %p.addr = alloca ptr, align 8
  store ptr %p, ptr %p.addr, align 8
  %0 = load ptr, ptr %p.addr, align 8, !dbg !116
  %hits = getelementptr inbounds %struct.Counter.18, ptr %0, i32 0, i32 0, !dbg !117
  store i32 7, ptr %hits, align 8, !dbg !118
  ret void, !dbg !119
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z5callsPFvPvES_(ptr noundef %f, ptr noundef %p) #2 !dbg !120 {
entry:
  %f.addr = alloca ptr, align 8
  %p.addr = alloca ptr, align 8
  store ptr %f, ptr %f.addr, align 8
  store ptr %p, ptr %p.addr, align 8
  %0 = load ptr, ptr %f.addr, align 8, !dbg !121
  %1 = load ptr, ptr %p.addr, align 8, !dbg !122
  call void %0(ptr noundef %1), !dbg !121
  ret void, !dbg !123
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z7run_allRKSt8functionIFviEE(ptr noundef nonnull align 8 dereferenceable(32) %f) #2 !dbg !124 {
entry:
  %f.addr = alloca ptr, align 8
  store ptr %f, ptr %f.addr, align 8
  %0 = load ptr, ptr %f.addr, align 8, !dbg !125
  call void @_ZNKSt8functionIFviEEclEi(ptr noundef nonnull align 8 dereferenceable(32) %0, i32 noundef 7), !dbg !125
  ret void, !dbg !126
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNKSt8functionIFviEEclEi(ptr noundef nonnull align 8 dereferenceable(32) %this, i32 noundef %__args) #2 comdat align 2 !dbg !127 {
entry:
  %this.addr = alloca ptr, align 8
  %__args.addr = alloca i32, align 4
  store ptr %this, ptr %this.addr, align 8
  store i32 %__args, ptr %__args.addr, align 4
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef zeroext i1 @_ZNKSt14_Function_base8_M_emptyEv(ptr noundef nonnull align 8 dereferenceable(24) %this1), !dbg !129
  br i1 %call, label %if.then, label %if.end, !dbg !129

if.then:                                          ; preds = %entry
  call void @_ZSt25__throw_bad_function_callv() #17, !dbg !130
  unreachable, !dbg !130

if.end:                                           ; preds = %entry
  %_M_invoker = getelementptr inbounds %"class.std::function", ptr %this1, i32 0, i32 1, !dbg !131
  %0 = load ptr, ptr %_M_invoker, align 8, !dbg !131
  %_M_functor = getelementptr inbounds %"class.std::_Function_base", ptr %this1, i32 0, i32 0, !dbg !132
  call void %0(ptr noundef nonnull align 8 dereferenceable(16) %_M_functor, ptr noundef nonnull align 4 dereferenceable(4) %__args.addr), !dbg !131
  ret void, !dbg !133
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z19other_with_functionRKSt8functionIFviEE(ptr noundef nonnull align 8 dereferenceable(32) %f) #2 !dbg !134 {
entry:
  %f.addr = alloca ptr, align 8
  store ptr %f, ptr %f.addr, align 8
  %0 = load ptr, ptr %f.addr, align 8, !dbg !135
  call void @_ZNKSt8functionIFviEEclEi(ptr noundef nonnull align 8 dereferenceable(32) %0, i32 noundef 8), !dbg !135
  ret void, !dbg !136
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z30may_write_what_outside_returnsv() #2 !dbg !137 {
entry:
  %call = call ptr @made_elsewhere(), !dbg !138
  %hits = getelementptr inbounds %struct.Counter.20, ptr %call, i32 0, i32 0, !dbg !139
  store i32 8, ptr %hits, align 8, !dbg !140
  ret void, !dbg !141
}

declare ptr @made_elsewhere() #3

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z15may_write_cellsP7CounterILi8EE(ptr noundef %c) #0 !dbg !142 {
entry:
  %c.addr = alloca ptr, align 8
  store ptr %c, ptr %c.addr, align 8
  %0 = load ptr, ptr %c.addr, align 8, !dbg !143
  %cells = getelementptr inbounds %struct.Counter.22, ptr %0, i32 0, i32 2, !dbg !144
  %1 = load ptr, ptr %cells, align 8, !dbg !144
  %arrayidx = getelementptr inbounds i32, ptr %1, i64 2, !dbg !143
  store i32 9, ptr %arrayidx, align 4, !dbg !145
  ret void, !dbg !146
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z17may_release_cellsP7CounterILi8EE(ptr noundef %c) #0 !dbg !147 {
entry:
  %c.addr = alloca ptr, align 8
  store ptr %c, ptr %c.addr, align 8
  %0 = load ptr, ptr %c.addr, align 8, !dbg !148
  %cells = getelementptr inbounds %struct.Counter.22, ptr %0, i32 0, i32 2, !dbg !149
  %1 = load ptr, ptr %cells, align 8, !dbg !149
  call void @free(ptr noundef %1) #16, !dbg !150
  ret void, !dbg !151
}

; Function Attrs: nounwind
declare void @free(ptr noundef) #4

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z15may_change_nameP7CounterILi8EE(ptr noundef %c) #2 !dbg !152 {
entry:
  %c.addr = alloca ptr, align 8
  store ptr %c, ptr %c.addr, align 8
  %0 = load ptr, ptr %c.addr, align 8, !dbg !153
  %name = getelementptr inbounds %struct.Counter.22, ptr %0, i32 0, i32 3, !dbg !154
  %call = call noundef nonnull align 8 dereferenceable(32) ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEpLEPKc(ptr noundef nonnull align 8 dereferenceable(32) %name, ptr noundef @.str), !dbg !155
  ret void, !dbg !156
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(32) ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEpLEPKc(ptr noundef nonnull align 8 dereferenceable(32) %this, ptr noundef %__s) #2 comdat align 2 !dbg !157 {
entry:
  %this.addr = alloca ptr, align 8
  %__s.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__s, ptr %__s.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__s.addr, align 8, !dbg !159
  %call = call noundef nonnull align 8 dereferenceable(32) ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE6appendEPKc(ptr noundef nonnull align 8 dereferenceable(32) %this1, ptr noundef %0), !dbg !160
  ret ptr %call, !dbg !161
}

; Function Attrs: mustprogress noinline uwtable
define dso_local void @_Z17other_change_nameRNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE(ptr noundef nonnull align 8 dereferenceable(32) %s) #2 !dbg !162 {
entry:
  %s.addr = alloca ptr, align 8
  store ptr %s, ptr %s.addr, align 8
  %0 = load ptr, ptr %s.addr, align 8, !dbg !163
  %call = call noundef nonnull align 8 dereferenceable(32) ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEpLEPKc(ptr noundef nonnull align 8 dereferenceable(32) %0, ptr noundef @.str), !dbg !164
  ret void, !dbg !165
}

; Function Attrs: mustprogress noinline nounwind uwtable
define dso_local void @_Z10never_runsP7CounterILi9EE(ptr noundef %c) #0 !dbg !166 {
entry:
  %c.addr = alloca ptr, align 8
  store ptr %c, ptr %c.addr, align 8
  %0 = load ptr, ptr %c.addr, align 8, !dbg !167
  %hits = getelementptr inbounds %struct.Counter.24, ptr %0, i32 0, i32 0, !dbg !168
  store i32 10, ptr %hits, align 8, !dbg !169
  ret void, !dbg !170
}

; Function Attrs: mustprogress noinline norecurse uwtable
define dso_local noundef i32 @main(i32 noundef %argc, ptr noundef %0) #5 personality ptr @__gxx_personality_v0 !dbg !171 {
entry:
  %retval = alloca i32, align 4
  %argc.addr = alloca i32, align 4
  %.addr = alloca ptr, align 8
  %number = alloca i32, align 4
  %c0 = alloca %struct.Counter, align 8
  %c1 = alloca %struct.Counter.0, align 8
  %owner = alloca %struct.Owner, align 8
  %c2 = alloca %struct.Counter.2, align 8
  %table = alloca %struct.Table, align 8
  %ref.tmp = alloca ptr, align 8
  %exn.slot = alloca ptr, align 8
  %ehselector.slot = alloca i32, align 4
  %ref.tmp4 = alloca ptr, align 8
  %c4 = alloca %struct.Counter.14, align 8
  %derived = alloca %struct.Derived, align 8
  %whole = alloca %struct.Whole, align 8
  %c6 = alloca %struct.Counter.18, align 8
  %holds = alloca %struct.Holds, align 8
  %apart = alloca %struct.Apart, align 8
  %shapes = alloca [2 x ptr], align 16
  %__range1 = alloca ptr, align 8
  %__begin1 = alloca ptr, align 8
  %__end1 = alloca ptr, align 8
  %s = alloca ptr, align 8
  %ref.tmp17 = alloca %"class.std::function", align 8
  %ref.tmp18 = alloca %class.anon, align 8
  %ref.tmp21 = alloca %"class.std::function", align 8
  %ref.tmp22 = alloca %class.anon.26, align 8
  %c7 = alloca %struct.Counter.20, align 8
  %c8 = alloca %struct.Counter.22, align 8
  %text = alloca %"class.std::__cxx11::basic_string", align 8
  %c9 = alloca %struct.Counter.24, align 8
  store i32 0, ptr %retval, align 4
  store i32 %argc, ptr %argc.addr, align 4
  store ptr %0, ptr %.addr, align 8
  call void @llvm.lifetime.start.p0(i64 4, ptr %number) #16, !dbg !172
  store i32 0, ptr %number, align 4, !dbg !173
  call void @llvm.lifetime.start.p0(i64 56, ptr %c0) #16, !dbg !174
  call void @_ZN7CounterILi0EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c0) #16, !dbg !175
  call void @_Z18may_write_directlyP7CounterILi0EE(ptr noundef %c0), !dbg !176
  call void @_Z20other_write_directlyPi(ptr noundef %number), !dbg !177
  %call = call noundef i32 @_Z16other_only_readsPK7CounterILi0EE(ptr noundef %c0), !dbg !178
  call void @_Z11other_fieldP7CounterILi0EE(ptr noundef %c0), !dbg !179
  %1 = load i32, ptr %argc.addr, align 4, !dbg !180
  call void @_Z17may_overflow_intoP7CounterILi0EEi(ptr noundef %c0, i32 noundef %1), !dbg !181
  call void @llvm.lifetime.start.p0(i64 56, ptr %c1) #16, !dbg !182
  call void @_ZN7CounterILi1EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c1) #16, !dbg !183
  call void @llvm.lifetime.start.p0(i64 24, ptr %owner) #16, !dbg !184
  %before = getelementptr inbounds %struct.Owner, ptr %owner, i32 0, i32 0, !dbg !185
  store i64 1, ptr %before, align 8, !dbg !185
  %counter = getelementptr inbounds %struct.Owner, ptr %owner, i32 0, i32 1, !dbg !185
  store ptr %c1, ptr %counter, align 8, !dbg !185
  %number1 = getelementptr inbounds %struct.Owner, ptr %owner, i32 0, i32 2, !dbg !185
  store ptr %number, ptr %number1, align 8, !dbg !185
  call void @_Z23may_write_through_fieldP5Owner(ptr noundef %owner), !dbg !186
  call void @_Z25other_write_through_fieldP5Owner(ptr noundef %owner), !dbg !187
  call void @llvm.lifetime.start.p0(i64 56, ptr %c2) #16, !dbg !188
  call void @_ZN7CounterILi2EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c2) #16, !dbg !189
  store ptr %c2, ptr @current, align 8, !dbg !190
  call void @_Z26may_write_through_variablev(), !dbg !191
  call void @_Z28other_write_through_variablev(), !dbg !192
  call void @llvm.lifetime.start.p0(i64 48, ptr %table) #16, !dbg !193
  call void @_ZN5TableC2Ev(ptr noundef nonnull align 8 dereferenceable(48) %table) #16, !dbg !194
  %list = getelementptr inbounds %struct.Table, ptr %table, i32 0, i32 0, !dbg !195
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp) #16, !dbg !196
  %call2 = invoke noalias noundef nonnull ptr @_Znwm(i64 noundef 56) #18
          to label %invoke.cont unwind label %lpad, !dbg !196

invoke.cont:                                      ; preds = %entry
  call void @_ZN7CounterILi3EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %call2) #16, !dbg !197
  store ptr %call2, ptr %ref.tmp, align 8, !dbg !196
  invoke void @_ZNSt6vectorIP7CounterILi3EESaIS2_EE9push_backEOS2_(ptr noundef nonnull align 8 dereferenceable(24) %list, ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp)
          to label %invoke.cont3 unwind label %lpad, !dbg !198

invoke.cont3:                                     ; preds = %invoke.cont
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp) #16, !dbg !199
  %numbers = getelementptr inbounds %struct.Table, ptr %table, i32 0, i32 1, !dbg !200
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp4) #16, !dbg !201
  %call7 = invoke noalias noundef nonnull ptr @_Znwm(i64 noundef 4) #18
          to label %invoke.cont6 unwind label %lpad5, !dbg !201

invoke.cont6:                                     ; preds = %invoke.cont3
  store ptr %call7, ptr %ref.tmp4, align 8, !dbg !201
  invoke void @_ZNSt6vectorIPiSaIS0_EE9push_backEOS0_(ptr noundef nonnull align 8 dereferenceable(24) %numbers, ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp4)
          to label %invoke.cont8 unwind label %lpad5, !dbg !202

invoke.cont8:                                     ; preds = %invoke.cont6
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp4) #16, !dbg !203
  call void @_Z24may_write_through_vectorR5Table(ptr noundef nonnull align 8 dereferenceable(48) %table), !dbg !204
  call void @_Z26other_write_through_vectorR5Table(ptr noundef nonnull align 8 dereferenceable(48) %table), !dbg !205
  call void @llvm.lifetime.start.p0(i64 56, ptr %c4) #16, !dbg !206
  call void @_ZN7CounterILi4EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c4) #16, !dbg !207
  call void @_Z22may_write_through_voidPv(ptr noundef %c4), !dbg !208
  %2 = ptrtoint ptr %c4 to i64, !dbg !209
  call void @_Z24may_write_through_numberm(i64 noundef %2), !dbg !210
  call void @_Z24other_write_through_voidPv(ptr noundef %number), !dbg !211
  %hits = getelementptr inbounds %struct.Counter.14, ptr %c4, i32 0, i32 0, !dbg !212
  call void @_Z9may_clearPvm(ptr noundef %hits, i64 noundef 4), !dbg !213
  call void @llvm.lifetime.start.p0(i64 64, ptr %derived) #16, !dbg !214
  call void @_ZN7DerivedC2Ev(ptr noundef nonnull align 8 dereferenceable(64) %derived) #16, !dbg !215
  call void @llvm.lifetime.start.p0(i64 64, ptr %whole) #16, !dbg !216
  call void @_ZN5WholeC2Ev(ptr noundef nonnull align 8 dereferenceable(60) %whole) #16, !dbg !217
  call void @_Z22may_write_through_baseP4Base(ptr noundef %derived), !dbg !218
  %first = getelementptr inbounds %struct.Whole, ptr %whole, i32 0, i32 0, !dbg !219
  %hits9 = getelementptr inbounds %struct.Counter.16, ptr %first, i32 0, i32 0, !dbg !220
  call void @_Z23may_write_through_firstPi(ptr noundef %hits9), !dbg !221
  call void @_Z18other_write_besideP5Whole(ptr noundef %whole), !dbg !222
  call void @llvm.lifetime.start.p0(i64 56, ptr %c6) #16, !dbg !223
  call void @_ZN7CounterILi6EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c6) #16, !dbg !224
  invoke void @_Z5callsPFvPvES_(ptr noundef @_Z21may_write_when_calledPv, ptr noundef %c6)
          to label %invoke.cont11 unwind label %lpad10, !dbg !225

invoke.cont11:                                    ; preds = %invoke.cont8
  call void @llvm.lifetime.start.p0(i64 16, ptr %holds) #16, !dbg !226
  call void @_ZN5HoldsC2Ev(ptr noundef nonnull align 8 dereferenceable(16) %holds) #16, !dbg !227
  %counter12 = getelementptr inbounds %struct.Holds, ptr %holds, i32 0, i32 1, !dbg !228
  store ptr %c6, ptr %counter12, align 8, !dbg !229
  call void @llvm.lifetime.start.p0(i64 16, ptr %apart) #16, !dbg !230
  call void @_ZN5ApartC2Ev(ptr noundef nonnull align 8 dereferenceable(16) %apart) #16, !dbg !231
  %number13 = getelementptr inbounds %struct.Apart, ptr %apart, i32 0, i32 1, !dbg !232
  store ptr %number, ptr %number13, align 8, !dbg !233
  call void @llvm.lifetime.start.p0(i64 16, ptr %shapes) #16, !dbg !234
  %arrayinit.begin = getelementptr inbounds [2 x ptr], ptr %shapes, i64 0, i64 0, !dbg !235
  store ptr %holds, ptr %arrayinit.begin, align 8, !dbg !235
  %arrayinit.element = getelementptr inbounds ptr, ptr %arrayinit.begin, i64 1, !dbg !235
  store ptr %apart, ptr %arrayinit.element, align 8, !dbg !235
  call void @llvm.lifetime.start.p0(i64 8, ptr %__range1) #16, !dbg !236
  store ptr %shapes, ptr %__range1, align 8, !dbg !236
  call void @llvm.lifetime.start.p0(i64 8, ptr %__begin1) #16, !dbg !237
  %3 = load ptr, ptr %__range1, align 8, !dbg !237
  %arraydecay = getelementptr inbounds [2 x ptr], ptr %3, i64 0, i64 0, !dbg !237
  store ptr %arraydecay, ptr %__begin1, align 8, !dbg !237
  call void @llvm.lifetime.start.p0(i64 8, ptr %__end1) #16, !dbg !237
  %4 = load ptr, ptr %__range1, align 8, !dbg !237
  %arraydecay14 = getelementptr inbounds [2 x ptr], ptr %4, i64 0, i64 0, !dbg !237
  %add.ptr = getelementptr inbounds ptr, ptr %arraydecay14, i64 2, !dbg !237
  store ptr %add.ptr, ptr %__end1, align 8, !dbg !237
  br label %for.cond, !dbg !237

for.cond:                                         ; preds = %for.inc, %invoke.cont11
  %5 = load ptr, ptr %__begin1, align 8, !dbg !237
  %6 = load ptr, ptr %__end1, align 8, !dbg !237
  %cmp = icmp ne ptr %5, %6, !dbg !237
  br i1 %cmp, label %for.body, label %for.cond.cleanup, !dbg !237

for.cond.cleanup:                                 ; preds = %for.cond
  call void @llvm.lifetime.end.p0(i64 8, ptr %__end1) #16, !dbg !237
  call void @llvm.lifetime.end.p0(i64 8, ptr %__begin1) #16, !dbg !237
  call void @llvm.lifetime.end.p0(i64 8, ptr %__range1) #16, !dbg !237
  br label %for.end

lpad:                                             ; preds = %invoke.cont, %entry
  %7 = landingpad { ptr, i32 }
          cleanup, !dbg !238
  %8 = extractvalue { ptr, i32 } %7, 0, !dbg !238
  store ptr %8, ptr %exn.slot, align 8, !dbg !238
  %9 = extractvalue { ptr, i32 } %7, 1, !dbg !238
  store i32 %9, ptr %ehselector.slot, align 4, !dbg !238
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp) #16, !dbg !199
  br label %ehcleanup46, !dbg !199

lpad5:                                            ; preds = %invoke.cont6, %invoke.cont3
  %10 = landingpad { ptr, i32 }
          cleanup, !dbg !238
  %11 = extractvalue { ptr, i32 } %10, 0, !dbg !238
  store ptr %11, ptr %exn.slot, align 8, !dbg !238
  %12 = extractvalue { ptr, i32 } %10, 1, !dbg !238
  store i32 %12, ptr %ehselector.slot, align 4, !dbg !238
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp4) #16, !dbg !203
  br label %ehcleanup46, !dbg !203

lpad10:                                           ; preds = %invoke.cont8
  %13 = landingpad { ptr, i32 }
          cleanup, !dbg !238
  %14 = extractvalue { ptr, i32 } %13, 0, !dbg !238
  store ptr %14, ptr %exn.slot, align 8, !dbg !238
  %15 = extractvalue { ptr, i32 } %13, 1, !dbg !238
  store i32 %15, ptr %ehselector.slot, align 4, !dbg !238
  br label %ehcleanup38, !dbg !238

for.body:                                         ; preds = %for.cond
  call void @llvm.lifetime.start.p0(i64 8, ptr %s) #16, !dbg !239
  %16 = load ptr, ptr %__begin1, align 8, !dbg !237
  %17 = load ptr, ptr %16, align 8, !dbg !237
  store ptr %17, ptr %s, align 8, !dbg !240
  %18 = load ptr, ptr %s, align 8, !dbg !241
  %vtable = load ptr, ptr %18, align 8, !dbg !242
  %vfn = getelementptr inbounds ptr, ptr %vtable, i64 0, !dbg !242
  %19 = load ptr, ptr %vfn, align 8, !dbg !242
  invoke void %19(ptr noundef nonnull align 8 dereferenceable(8) %18)
          to label %invoke.cont16 unwind label %lpad15, !dbg !242

invoke.cont16:                                    ; preds = %for.body
  call void @llvm.lifetime.end.p0(i64 8, ptr %s) #16, !dbg !243
  br label %for.inc, !dbg !244

for.inc:                                          ; preds = %invoke.cont16
  %20 = load ptr, ptr %__begin1, align 8, !dbg !237
  %incdec.ptr = getelementptr inbounds ptr, ptr %20, i32 1, !dbg !237
  store ptr %incdec.ptr, ptr %__begin1, align 8, !dbg !237
  br label %for.cond, !dbg !237, !llvm.loop !245

lpad15:                                           ; preds = %for.body
  %21 = landingpad { ptr, i32 }
          cleanup, !dbg !238
  %22 = extractvalue { ptr, i32 } %21, 0, !dbg !238
  store ptr %22, ptr %exn.slot, align 8, !dbg !238
  %23 = extractvalue { ptr, i32 } %21, 1, !dbg !238
  store i32 %23, ptr %ehselector.slot, align 4, !dbg !238
  call void @llvm.lifetime.end.p0(i64 8, ptr %s) #16, !dbg !243
  call void @llvm.lifetime.end.p0(i64 8, ptr %__end1) #16, !dbg !237
  call void @llvm.lifetime.end.p0(i64 8, ptr %__begin1) #16, !dbg !237
  call void @llvm.lifetime.end.p0(i64 8, ptr %__range1) #16, !dbg !237
  br label %ehcleanup35, !dbg !237

for.end:                                          ; preds = %for.cond.cleanup
  call void @llvm.lifetime.start.p0(i64 32, ptr %ref.tmp17) #16, !dbg !246
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp18) #16, !dbg !246
  %24 = getelementptr inbounds %class.anon, ptr %ref.tmp18, i32 0, i32 0, !dbg !246
  store ptr %c6, ptr %24, align 8, !dbg !246
  call void @"_ZNSt8functionIFviEEC2IZ4mainE3$_0vEEOT_"(ptr noundef nonnull align 8 dereferenceable(32) %ref.tmp17, ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp18) #16, !dbg !246
  invoke void @_Z7run_allRKSt8functionIFviEE(ptr noundef nonnull align 8 dereferenceable(32) %ref.tmp17)
          to label %invoke.cont20 unwind label %lpad19, !dbg !247

invoke.cont20:                                    ; preds = %for.end
  call void @_ZNSt8functionIFviEED2Ev(ptr noundef nonnull align 8 dereferenceable(32) %ref.tmp17) #16, !dbg !247
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp18) #16, !dbg !247
  call void @llvm.lifetime.end.p0(i64 32, ptr %ref.tmp17) #16, !dbg !247
  call void @llvm.lifetime.start.p0(i64 32, ptr %ref.tmp21) #16, !dbg !248
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp22) #16, !dbg !248
  %25 = getelementptr inbounds %class.anon.26, ptr %ref.tmp22, i32 0, i32 0, !dbg !248
  store ptr %number, ptr %25, align 8, !dbg !248
  call void @"_ZNSt8functionIFviEEC2IZ4mainE3$_1vEEOT_"(ptr noundef nonnull align 8 dereferenceable(32) %ref.tmp21, ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp22) #16, !dbg !248
  invoke void @_Z19other_with_functionRKSt8functionIFviEE(ptr noundef nonnull align 8 dereferenceable(32) %ref.tmp21)
          to label %invoke.cont24 unwind label %lpad23, !dbg !249

invoke.cont24:                                    ; preds = %invoke.cont20
  call void @_ZNSt8functionIFviEED2Ev(ptr noundef nonnull align 8 dereferenceable(32) %ref.tmp21) #16, !dbg !249
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp22) #16, !dbg !249
  call void @llvm.lifetime.end.p0(i64 32, ptr %ref.tmp21) #16, !dbg !249
  call void @llvm.lifetime.start.p0(i64 56, ptr %c7) #16, !dbg !250
  call void @_ZN7CounterILi7EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c7) #16, !dbg !251
  invoke void @given_away(ptr noundef %c7)
          to label %invoke.cont26 unwind label %lpad25, !dbg !252

invoke.cont26:                                    ; preds = %invoke.cont24
  invoke void @_Z30may_write_what_outside_returnsv()
          to label %invoke.cont27 unwind label %lpad25, !dbg !253

invoke.cont27:                                    ; preds = %invoke.cont26
  call void @llvm.lifetime.start.p0(i64 56, ptr %c8) #16, !dbg !254
  call void @_ZN7CounterILi8EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c8) #16, !dbg !255
  call void @_Z15may_write_cellsP7CounterILi8EE(ptr noundef %c8), !dbg !256
  invoke void @_Z15may_change_nameP7CounterILi8EE(ptr noundef %c8)
          to label %invoke.cont29 unwind label %lpad28, !dbg !257

invoke.cont29:                                    ; preds = %invoke.cont27
  call void @_Z17may_release_cellsP7CounterILi8EE(ptr noundef %c8), !dbg !258
  call void @llvm.lifetime.start.p0(i64 32, ptr %text) #16, !dbg !259
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC2Ev(ptr noundef nonnull align 8 dereferenceable(32) %text) #16, !dbg !260
  invoke void @_Z17other_change_nameRNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE(ptr noundef nonnull align 8 dereferenceable(32) %text)
          to label %invoke.cont31 unwind label %lpad30, !dbg !261

invoke.cont31:                                    ; preds = %invoke.cont29
  call void @llvm.lifetime.start.p0(i64 56, ptr %c9) #16, !dbg !262
  call void @_ZN7CounterILi9EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c9) #16, !dbg !263
  %26 = load i32, ptr %argc.addr, align 4, !dbg !264
  %last = getelementptr inbounds %struct.Counter.24, ptr %c9, i32 0, i32 4, !dbg !265
  store i32 %26, ptr %last, align 8, !dbg !266
  %27 = load i32, ptr %number, align 4, !dbg !267
  store i32 %27, ptr %retval, align 4, !dbg !268
  call void @_ZN7CounterILi9EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c9) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 56, ptr %c9) #16, !dbg !238
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED2Ev(ptr noundef nonnull align 8 dereferenceable(32) %text) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 32, ptr %text) #16, !dbg !238
  call void @_ZN7CounterILi8EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c8) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 56, ptr %c8) #16, !dbg !238
  call void @_ZN7CounterILi7EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c7) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 56, ptr %c7) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 16, ptr %shapes) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 16, ptr %apart) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 16, ptr %holds) #16, !dbg !238
  call void @_ZN7CounterILi6EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c6) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 56, ptr %c6) #16, !dbg !238
  call void @_ZN5WholeD2Ev(ptr noundef nonnull align 8 dereferenceable(60) %whole) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 64, ptr %whole) #16, !dbg !238
  call void @_ZN7DerivedD2Ev(ptr noundef nonnull align 8 dereferenceable(64) %derived) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 64, ptr %derived) #16, !dbg !238
  call void @_ZN7CounterILi4EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c4) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 56, ptr %c4) #16, !dbg !238
  call void @_ZN5TableD2Ev(ptr noundef nonnull align 8 dereferenceable(48) %table) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 48, ptr %table) #16, !dbg !238
  call void @_ZN7CounterILi2EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c2) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 56, ptr %c2) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 24, ptr %owner) #16, !dbg !238
  call void @_ZN7CounterILi1EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c1) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 56, ptr %c1) #16, !dbg !238
  call void @_ZN7CounterILi0EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c0) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 56, ptr %c0) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 4, ptr %number) #16, !dbg !238
  %28 = load i32, ptr %retval, align 4, !dbg !238
  ret i32 %28, !dbg !238

lpad19:                                           ; preds = %for.end
  %29 = landingpad { ptr, i32 }
          cleanup, !dbg !238
  %30 = extractvalue { ptr, i32 } %29, 0, !dbg !238
  store ptr %30, ptr %exn.slot, align 8, !dbg !238
  %31 = extractvalue { ptr, i32 } %29, 1, !dbg !238
  store i32 %31, ptr %ehselector.slot, align 4, !dbg !238
  call void @_ZNSt8functionIFviEED2Ev(ptr noundef nonnull align 8 dereferenceable(32) %ref.tmp17) #16, !dbg !247
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp18) #16, !dbg !247
  call void @llvm.lifetime.end.p0(i64 32, ptr %ref.tmp17) #16, !dbg !247
  br label %ehcleanup35, !dbg !247

lpad23:                                           ; preds = %invoke.cont20
  %32 = landingpad { ptr, i32 }
          cleanup, !dbg !238
  %33 = extractvalue { ptr, i32 } %32, 0, !dbg !238
  store ptr %33, ptr %exn.slot, align 8, !dbg !238
  %34 = extractvalue { ptr, i32 } %32, 1, !dbg !238
  store i32 %34, ptr %ehselector.slot, align 4, !dbg !238
  call void @_ZNSt8functionIFviEED2Ev(ptr noundef nonnull align 8 dereferenceable(32) %ref.tmp21) #16, !dbg !249
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp22) #16, !dbg !249
  call void @llvm.lifetime.end.p0(i64 32, ptr %ref.tmp21) #16, !dbg !249
  br label %ehcleanup35, !dbg !249

lpad25:                                           ; preds = %invoke.cont26, %invoke.cont24
  %35 = landingpad { ptr, i32 }
          cleanup, !dbg !238
  %36 = extractvalue { ptr, i32 } %35, 0, !dbg !238
  store ptr %36, ptr %exn.slot, align 8, !dbg !238
  %37 = extractvalue { ptr, i32 } %35, 1, !dbg !238
  store i32 %37, ptr %ehselector.slot, align 4, !dbg !238
  br label %ehcleanup33, !dbg !238

lpad28:                                           ; preds = %invoke.cont27
  %38 = landingpad { ptr, i32 }
          cleanup, !dbg !238
  %39 = extractvalue { ptr, i32 } %38, 0, !dbg !238
  store ptr %39, ptr %exn.slot, align 8, !dbg !238
  %40 = extractvalue { ptr, i32 } %38, 1, !dbg !238
  store i32 %40, ptr %ehselector.slot, align 4, !dbg !238
  br label %ehcleanup, !dbg !238

lpad30:                                           ; preds = %invoke.cont29
  %41 = landingpad { ptr, i32 }
          cleanup, !dbg !238
  %42 = extractvalue { ptr, i32 } %41, 0, !dbg !238
  store ptr %42, ptr %exn.slot, align 8, !dbg !238
  %43 = extractvalue { ptr, i32 } %41, 1, !dbg !238
  store i32 %43, ptr %ehselector.slot, align 4, !dbg !238
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED2Ev(ptr noundef nonnull align 8 dereferenceable(32) %text) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 32, ptr %text) #16, !dbg !238
  br label %ehcleanup, !dbg !238

ehcleanup:                                        ; preds = %lpad30, %lpad28
  call void @_ZN7CounterILi8EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c8) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 56, ptr %c8) #16, !dbg !238
  br label %ehcleanup33, !dbg !238

ehcleanup33:                                      ; preds = %ehcleanup, %lpad25
  call void @_ZN7CounterILi7EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c7) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 56, ptr %c7) #16, !dbg !238
  br label %ehcleanup35, !dbg !238

ehcleanup35:                                      ; preds = %ehcleanup33, %lpad23, %lpad19, %lpad15
  call void @llvm.lifetime.end.p0(i64 16, ptr %shapes) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 16, ptr %apart) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 16, ptr %holds) #16, !dbg !238
  br label %ehcleanup38, !dbg !238

ehcleanup38:                                      ; preds = %ehcleanup35, %lpad10
  call void @_ZN7CounterILi6EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c6) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 56, ptr %c6) #16, !dbg !238
  call void @_ZN5WholeD2Ev(ptr noundef nonnull align 8 dereferenceable(60) %whole) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 64, ptr %whole) #16, !dbg !238
  call void @_ZN7DerivedD2Ev(ptr noundef nonnull align 8 dereferenceable(64) %derived) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 64, ptr %derived) #16, !dbg !238
  call void @_ZN7CounterILi4EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c4) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 56, ptr %c4) #16, !dbg !238
  br label %ehcleanup46, !dbg !238

ehcleanup46:                                      ; preds = %ehcleanup38, %lpad5, %lpad
  call void @_ZN5TableD2Ev(ptr noundef nonnull align 8 dereferenceable(48) %table) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 48, ptr %table) #16, !dbg !238
  call void @_ZN7CounterILi2EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c2) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 56, ptr %c2) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 24, ptr %owner) #16, !dbg !238
  call void @_ZN7CounterILi1EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c1) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 56, ptr %c1) #16, !dbg !238
  call void @_ZN7CounterILi0EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %c0) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 56, ptr %c0) #16, !dbg !238
  call void @llvm.lifetime.end.p0(i64 4, ptr %number) #16, !dbg !238
  br label %eh.resume, !dbg !238

eh.resume:                                        ; preds = %ehcleanup46
  %exn = load ptr, ptr %exn.slot, align 8, !dbg !238
  %sel = load i32, ptr %ehselector.slot, align 4, !dbg !238
  %lpad.val = insertvalue { ptr, i32 } poison, ptr %exn, 0, !dbg !238
  %lpad.val56 = insertvalue { ptr, i32 } %lpad.val, i32 %sel, 1, !dbg !238
  resume { ptr, i32 } %lpad.val56, !dbg !238
}

; Function Attrs: nocallback nofree nosync nounwind willreturn memory(argmem: readwrite)
declare void @llvm.lifetime.start.p0(i64 immarg, ptr nocapture) #6

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7CounterILi0EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %this) unnamed_addr #0 comdat align 2 !dbg !269 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %hits = getelementptr inbounds %struct.Counter, ptr %this1, i32 0, i32 0, !dbg !270
  store i32 0, ptr %hits, align 8, !dbg !270
  %cells = getelementptr inbounds %struct.Counter, ptr %this1, i32 0, i32 2, !dbg !271
  %call = call noalias ptr @malloc(i64 noundef 16) #19, !dbg !272
  store ptr %call, ptr %cells, align 8, !dbg !271
  %name = getelementptr inbounds %struct.Counter, ptr %this1, i32 0, i32 3, !dbg !273
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #16, !dbg !273
  %last = getelementptr inbounds %struct.Counter, ptr %this1, i32 0, i32 4, !dbg !274
  store i32 0, ptr %last, align 8, !dbg !274
  ret void, !dbg !273
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7CounterILi1EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %this) unnamed_addr #0 comdat align 2 !dbg !275 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %hits = getelementptr inbounds %struct.Counter.0, ptr %this1, i32 0, i32 0, !dbg !276
  store i32 0, ptr %hits, align 8, !dbg !276
  %cells = getelementptr inbounds %struct.Counter.0, ptr %this1, i32 0, i32 2, !dbg !277
  %call = call noalias ptr @malloc(i64 noundef 16) #19, !dbg !278
  store ptr %call, ptr %cells, align 8, !dbg !277
  %name = getelementptr inbounds %struct.Counter.0, ptr %this1, i32 0, i32 3, !dbg !279
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #16, !dbg !279
  %last = getelementptr inbounds %struct.Counter.0, ptr %this1, i32 0, i32 4, !dbg !280
  store i32 0, ptr %last, align 8, !dbg !280
  ret void, !dbg !279
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7CounterILi2EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %this) unnamed_addr #0 comdat align 2 !dbg !281 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %hits = getelementptr inbounds %struct.Counter.2, ptr %this1, i32 0, i32 0, !dbg !282
  store i32 0, ptr %hits, align 8, !dbg !282
  %cells = getelementptr inbounds %struct.Counter.2, ptr %this1, i32 0, i32 2, !dbg !283
  %call = call noalias ptr @malloc(i64 noundef 16) #19, !dbg !284
  store ptr %call, ptr %cells, align 8, !dbg !283
  %name = getelementptr inbounds %struct.Counter.2, ptr %this1, i32 0, i32 3, !dbg !285
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #16, !dbg !285
  %last = getelementptr inbounds %struct.Counter.2, ptr %this1, i32 0, i32 4, !dbg !286
  store i32 0, ptr %last, align 8, !dbg !286
  ret void, !dbg !285
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN5TableC2Ev(ptr noundef nonnull align 8 dereferenceable(48) %this) unnamed_addr #0 comdat align 2 !dbg !287 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %list = getelementptr inbounds %struct.Table, ptr %this1, i32 0, i32 0, !dbg !288
  call void @_ZNSt6vectorIP7CounterILi3EESaIS2_EEC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %list) #16, !dbg !288
  %numbers = getelementptr inbounds %struct.Table, ptr %this1, i32 0, i32 1, !dbg !288
  call void @_ZNSt6vectorIPiSaIS0_EEC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %numbers) #16, !dbg !288
  ret void, !dbg !288
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNSt6vectorIP7CounterILi3EESaIS2_EE9push_backEOS2_(ptr noundef nonnull align 8 dereferenceable(24) %this, ptr noundef nonnull align 8 dereferenceable(8) %__x) #2 comdat align 2 !dbg !289 {
entry:
  %this.addr = alloca ptr, align 8
  %__x.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__x, ptr %__x.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__x.addr, align 8, !dbg !290
  %call = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt6vectorIP7CounterILi3EESaIS2_EE12emplace_backIJS2_EEERS2_DpOT_(ptr noundef nonnull align 8 dereferenceable(24) %this1, ptr noundef nonnull align 8 dereferenceable(8) %0), !dbg !291
  ret void, !dbg !292
}

; Function Attrs: nobuiltin allocsize(0)
declare noundef nonnull ptr @_Znwm(i64 noundef) #7

declare i32 @__gxx_personality_v0(...)

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7CounterILi3EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %this) unnamed_addr #0 comdat align 2 !dbg !293 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %hits = getelementptr inbounds %struct.Counter.4, ptr %this1, i32 0, i32 0, !dbg !294
  store i32 0, ptr %hits, align 8, !dbg !294
  %cells = getelementptr inbounds %struct.Counter.4, ptr %this1, i32 0, i32 2, !dbg !295
  %call = call noalias ptr @malloc(i64 noundef 16) #19, !dbg !296
  store ptr %call, ptr %cells, align 8, !dbg !295
  %name = getelementptr inbounds %struct.Counter.4, ptr %this1, i32 0, i32 3, !dbg !297
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #16, !dbg !297
  %last = getelementptr inbounds %struct.Counter.4, ptr %this1, i32 0, i32 4, !dbg !298
  store i32 0, ptr %last, align 8, !dbg !298
  ret void, !dbg !297
}

; Function Attrs: nocallback nofree nosync nounwind willreturn memory(argmem: readwrite)
declare void @llvm.lifetime.end.p0(i64 immarg, ptr nocapture) #6

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNSt6vectorIPiSaIS0_EE9push_backEOS0_(ptr noundef nonnull align 8 dereferenceable(24) %this, ptr noundef nonnull align 8 dereferenceable(8) %__x) #2 comdat align 2 !dbg !299 {
entry:
  %this.addr = alloca ptr, align 8
  %__x.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__x, ptr %__x.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__x.addr, align 8, !dbg !300
  %call = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt6vectorIPiSaIS0_EE12emplace_backIJS0_EEERS0_DpOT_(ptr noundef nonnull align 8 dereferenceable(24) %this1, ptr noundef nonnull align 8 dereferenceable(8) %0), !dbg !301
  ret void, !dbg !302
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7CounterILi4EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %this) unnamed_addr #0 comdat align 2 !dbg !303 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %hits = getelementptr inbounds %struct.Counter.14, ptr %this1, i32 0, i32 0, !dbg !304
  store i32 0, ptr %hits, align 8, !dbg !304
  %cells = getelementptr inbounds %struct.Counter.14, ptr %this1, i32 0, i32 2, !dbg !305
  %call = call noalias ptr @malloc(i64 noundef 16) #19, !dbg !306
  store ptr %call, ptr %cells, align 8, !dbg !305
  %name = getelementptr inbounds %struct.Counter.14, ptr %this1, i32 0, i32 3, !dbg !307
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #16, !dbg !307
  %last = getelementptr inbounds %struct.Counter.14, ptr %this1, i32 0, i32 4, !dbg !308
  store i32 0, ptr %last, align 8, !dbg !308
  ret void, !dbg !307
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7DerivedC2Ev(ptr noundef nonnull align 8 dereferenceable(64) %this) unnamed_addr #0 comdat align 2 !dbg !309 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @_ZN4BaseC2Ev(ptr noundef nonnull align 4 dereferenceable(4) %this1) #16, !dbg !310
  %counter = getelementptr inbounds %struct.Derived, ptr %this1, i32 0, i32 2, !dbg !310
  call void @_ZN7CounterILi5EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %counter) #16, !dbg !310
  ret void, !dbg !310
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN5WholeC2Ev(ptr noundef nonnull align 8 dereferenceable(60) %this) unnamed_addr #0 comdat align 2 !dbg !311 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %first = getelementptr inbounds %struct.Whole, ptr %this1, i32 0, i32 0, !dbg !312
  call void @_ZN7CounterILi5EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %first) #16, !dbg !312
  ret void, !dbg !312
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7CounterILi6EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %this) unnamed_addr #0 comdat align 2 !dbg !313 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %hits = getelementptr inbounds %struct.Counter.18, ptr %this1, i32 0, i32 0, !dbg !314
  store i32 0, ptr %hits, align 8, !dbg !314
  %cells = getelementptr inbounds %struct.Counter.18, ptr %this1, i32 0, i32 2, !dbg !315
  %call = call noalias ptr @malloc(i64 noundef 16) #19, !dbg !316
  store ptr %call, ptr %cells, align 8, !dbg !315
  %name = getelementptr inbounds %struct.Counter.18, ptr %this1, i32 0, i32 3, !dbg !317
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #16, !dbg !317
  %last = getelementptr inbounds %struct.Counter.18, ptr %this1, i32 0, i32 4, !dbg !318
  store i32 0, ptr %last, align 8, !dbg !318
  ret void, !dbg !317
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN5HoldsC2Ev(ptr noundef nonnull align 8 dereferenceable(16) %this) unnamed_addr #0 comdat align 2 !dbg !319 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @_ZN5ShapeC2Ev(ptr noundef nonnull align 8 dereferenceable(8) %this1) #16, !dbg !320
  store ptr getelementptr inbounds ({ [3 x ptr] }, ptr @_ZTV5Holds, i32 0, inrange i32 0, i32 2), ptr %this1, align 8, !dbg !320
  %counter = getelementptr inbounds %struct.Holds, ptr %this1, i32 0, i32 1, !dbg !321
  store ptr null, ptr %counter, align 8, !dbg !321
  ret void, !dbg !320
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN5ApartC2Ev(ptr noundef nonnull align 8 dereferenceable(16) %this) unnamed_addr #0 comdat align 2 !dbg !322 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @_ZN5ShapeC2Ev(ptr noundef nonnull align 8 dereferenceable(8) %this1) #16, !dbg !323
  store ptr getelementptr inbounds ({ [3 x ptr] }, ptr @_ZTV5Apart, i32 0, inrange i32 0, i32 2), ptr %this1, align 8, !dbg !323
  %number = getelementptr inbounds %struct.Apart, ptr %this1, i32 0, i32 1, !dbg !324
  store ptr null, ptr %number, align 8, !dbg !324
  ret void, !dbg !323
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal void @"_ZNSt8functionIFviEEC2IZ4mainE3$_0vEEOT_"(ptr noundef nonnull align 8 dereferenceable(32) %this, ptr noundef nonnull align 8 dereferenceable(8) %__f) unnamed_addr #0 align 2 !dbg !325 {
entry:
  %this.addr = alloca ptr, align 8
  %__f.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__f, ptr %__f.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = getelementptr inbounds i8, ptr %this1, i64 0, !dbg !326
  call void @llvm.memset.p0.i64(ptr align 8 %0, i8 0, i64 24, i1 false), !dbg !326
  call void @_ZNSt14_Function_baseC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !326
  %_M_invoker = getelementptr inbounds %"class.std::function", ptr %this1, i32 0, i32 1, !dbg !327
  store ptr null, ptr %_M_invoker, align 8, !dbg !327
  %1 = load ptr, ptr %__f.addr, align 8, !dbg !328
  %call = call noundef zeroext i1 @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_0E21_M_not_empty_functionIS1_EEbRKT_"(ptr noundef nonnull align 8 dereferenceable(8) %1) #16, !dbg !329
  br i1 %call, label %if.then, label %if.end, !dbg !329

if.then:                                          ; preds = %entry
  %_M_functor = getelementptr inbounds %"class.std::_Function_base", ptr %this1, i32 0, i32 0, !dbg !330
  %2 = load ptr, ptr %__f.addr, align 8, !dbg !331
  call void @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_0E15_M_init_functorIS1_EEvRSt9_Any_dataOT_"(ptr noundef nonnull align 8 dereferenceable(16) %_M_functor, ptr noundef nonnull align 8 dereferenceable(8) %2) #16, !dbg !332
  %_M_invoker2 = getelementptr inbounds %"class.std::function", ptr %this1, i32 0, i32 1, !dbg !333
  store ptr @"_ZNSt17_Function_handlerIFviEZ4mainE3$_0E9_M_invokeERKSt9_Any_dataOi", ptr %_M_invoker2, align 8, !dbg !334
  %_M_manager = getelementptr inbounds %"class.std::_Function_base", ptr %this1, i32 0, i32 1, !dbg !335
  store ptr @"_ZNSt17_Function_handlerIFviEZ4mainE3$_0E10_M_managerERSt9_Any_dataRKS3_St18_Manager_operation", ptr %_M_manager, align 8, !dbg !336
  br label %if.end, !dbg !337

if.end:                                           ; preds = %if.then, %entry
  ret void, !dbg !338
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt8functionIFviEED2Ev(ptr noundef nonnull align 8 dereferenceable(32) %this) unnamed_addr #0 comdat align 2 !dbg !339 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @_ZNSt14_Function_baseD2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !340
  ret void, !dbg !340
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal void @"_ZNSt8functionIFviEEC2IZ4mainE3$_1vEEOT_"(ptr noundef nonnull align 8 dereferenceable(32) %this, ptr noundef nonnull align 8 dereferenceable(8) %__f) unnamed_addr #0 align 2 !dbg !341 {
entry:
  %this.addr = alloca ptr, align 8
  %__f.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__f, ptr %__f.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = getelementptr inbounds i8, ptr %this1, i64 0, !dbg !342
  call void @llvm.memset.p0.i64(ptr align 8 %0, i8 0, i64 24, i1 false), !dbg !342
  call void @_ZNSt14_Function_baseC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !342
  %_M_invoker = getelementptr inbounds %"class.std::function", ptr %this1, i32 0, i32 1, !dbg !343
  store ptr null, ptr %_M_invoker, align 8, !dbg !343
  %1 = load ptr, ptr %__f.addr, align 8, !dbg !344
  %call = call noundef zeroext i1 @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_1E21_M_not_empty_functionIS1_EEbRKT_"(ptr noundef nonnull align 8 dereferenceable(8) %1) #16, !dbg !345
  br i1 %call, label %if.then, label %if.end, !dbg !345

if.then:                                          ; preds = %entry
  %_M_functor = getelementptr inbounds %"class.std::_Function_base", ptr %this1, i32 0, i32 0, !dbg !346
  %2 = load ptr, ptr %__f.addr, align 8, !dbg !347
  call void @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_1E15_M_init_functorIS1_EEvRSt9_Any_dataOT_"(ptr noundef nonnull align 8 dereferenceable(16) %_M_functor, ptr noundef nonnull align 8 dereferenceable(8) %2) #16, !dbg !348
  %_M_invoker2 = getelementptr inbounds %"class.std::function", ptr %this1, i32 0, i32 1, !dbg !349
  store ptr @"_ZNSt17_Function_handlerIFviEZ4mainE3$_1E9_M_invokeERKSt9_Any_dataOi", ptr %_M_invoker2, align 8, !dbg !350
  %_M_manager = getelementptr inbounds %"class.std::_Function_base", ptr %this1, i32 0, i32 1, !dbg !351
  store ptr @"_ZNSt17_Function_handlerIFviEZ4mainE3$_1E10_M_managerERSt9_Any_dataRKS3_St18_Manager_operation", ptr %_M_manager, align 8, !dbg !352
  br label %if.end, !dbg !353

if.end:                                           ; preds = %if.then, %entry
  ret void, !dbg !354
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7CounterILi7EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %this) unnamed_addr #0 comdat align 2 !dbg !355 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %hits = getelementptr inbounds %struct.Counter.20, ptr %this1, i32 0, i32 0, !dbg !356
  store i32 0, ptr %hits, align 8, !dbg !356
  %cells = getelementptr inbounds %struct.Counter.20, ptr %this1, i32 0, i32 2, !dbg !357
  %call = call noalias ptr @malloc(i64 noundef 16) #19, !dbg !358
  store ptr %call, ptr %cells, align 8, !dbg !357
  %name = getelementptr inbounds %struct.Counter.20, ptr %this1, i32 0, i32 3, !dbg !359
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #16, !dbg !359
  %last = getelementptr inbounds %struct.Counter.20, ptr %this1, i32 0, i32 4, !dbg !360
  store i32 0, ptr %last, align 8, !dbg !360
  ret void, !dbg !359
}

declare void @given_away(ptr noundef) #3

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7CounterILi8EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %this) unnamed_addr #0 comdat align 2 !dbg !361 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %hits = getelementptr inbounds %struct.Counter.22, ptr %this1, i32 0, i32 0, !dbg !362
  store i32 0, ptr %hits, align 8, !dbg !362
  %cells = getelementptr inbounds %struct.Counter.22, ptr %this1, i32 0, i32 2, !dbg !363
  %call = call noalias ptr @malloc(i64 noundef 16) #19, !dbg !364
  store ptr %call, ptr %cells, align 8, !dbg !363
  %name = getelementptr inbounds %struct.Counter.22, ptr %this1, i32 0, i32 3, !dbg !365
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #16, !dbg !365
  %last = getelementptr inbounds %struct.Counter.22, ptr %this1, i32 0, i32 4, !dbg !366
  store i32 0, ptr %last, align 8, !dbg !366
  ret void, !dbg !365
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC2Ev(ptr noundef nonnull align 8 dereferenceable(32) %this) unnamed_addr #0 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !367 {
entry:
  %this.addr = alloca ptr, align 8
  %ref.tmp = alloca %"class.std::allocator", align 1
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_dataplus = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 0, !dbg !368
  %call = invoke noundef ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13_M_local_dataEv(ptr noundef nonnull align 8 dereferenceable(32) %this1)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !369

invoke.cont:                                      ; preds = %entry
  call void @llvm.lifetime.start.p0(i64 1, ptr %ref.tmp) #16, !dbg !368
  call void @_ZNSaIcEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %ref.tmp) #16, !dbg !368
  invoke void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE12_Alloc_hiderC2EPcOS3_(ptr noundef nonnull align 8 dereferenceable(8) %_M_dataplus, ptr noundef %call, ptr noundef nonnull align 1 dereferenceable(1) %ref.tmp)
          to label %invoke.cont2 unwind label %terminate.lpad, !dbg !368

invoke.cont2:                                     ; preds = %invoke.cont
  call void @_ZNSaIcED2Ev(ptr noundef nonnull align 1 dereferenceable(1) %ref.tmp) #16, !dbg !368
  call void @llvm.lifetime.end.p0(i64 1, ptr %ref.tmp) #16, !dbg !368
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE17_M_init_local_bufEv(ptr noundef nonnull align 8 dereferenceable(32) %this1) #16, !dbg !370
  invoke void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13_M_set_lengthEm(ptr noundef nonnull align 8 dereferenceable(32) %this1, i64 noundef 0)
          to label %invoke.cont3 unwind label %terminate.lpad, !dbg !371

invoke.cont3:                                     ; preds = %invoke.cont2
  ret void, !dbg !372

terminate.lpad:                                   ; preds = %invoke.cont2, %invoke.cont, %entry
  %0 = landingpad { ptr, i32 }
          catch ptr null, !dbg !369
  %1 = extractvalue { ptr, i32 } %0, 0, !dbg !369
  call void @__clang_call_terminate(ptr %1) #20, !dbg !369
  unreachable, !dbg !369
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7CounterILi9EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %this) unnamed_addr #0 comdat align 2 !dbg !373 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %hits = getelementptr inbounds %struct.Counter.24, ptr %this1, i32 0, i32 0, !dbg !374
  store i32 0, ptr %hits, align 8, !dbg !374
  %cells = getelementptr inbounds %struct.Counter.24, ptr %this1, i32 0, i32 2, !dbg !375
  %call = call noalias ptr @malloc(i64 noundef 16) #19, !dbg !376
  store ptr %call, ptr %cells, align 8, !dbg !375
  %name = getelementptr inbounds %struct.Counter.24, ptr %this1, i32 0, i32 3, !dbg !377
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #16, !dbg !377
  %last = getelementptr inbounds %struct.Counter.24, ptr %this1, i32 0, i32 4, !dbg !378
  store i32 0, ptr %last, align 8, !dbg !378
  ret void, !dbg !377
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7CounterILi9EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %this) unnamed_addr #0 comdat align 2 !dbg !379 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %name = getelementptr inbounds %struct.Counter.24, ptr %this1, i32 0, i32 3, !dbg !380
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #16, !dbg !380
  ret void, !dbg !380
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED2Ev(ptr noundef nonnull align 8 dereferenceable(32) %this) unnamed_addr #0 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !381 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  invoke void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE10_M_disposeEv(ptr noundef nonnull align 8 dereferenceable(32) %this1)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !382

invoke.cont:                                      ; preds = %entry
  %_M_dataplus = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 0, !dbg !383
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE12_Alloc_hiderD2Ev(ptr noundef nonnull align 8 dereferenceable(8) %_M_dataplus) #16, !dbg !383
  ret void, !dbg !383

terminate.lpad:                                   ; preds = %entry
  %0 = landingpad { ptr, i32 }
          catch ptr null, !dbg !382
  %1 = extractvalue { ptr, i32 } %0, 0, !dbg !382
  call void @__clang_call_terminate(ptr %1) #20, !dbg !382
  unreachable, !dbg !382
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7CounterILi8EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %this) unnamed_addr #0 comdat align 2 !dbg !384 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %name = getelementptr inbounds %struct.Counter.22, ptr %this1, i32 0, i32 3, !dbg !385
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #16, !dbg !385
  ret void, !dbg !385
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7CounterILi7EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %this) unnamed_addr #0 comdat align 2 !dbg !386 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %name = getelementptr inbounds %struct.Counter.20, ptr %this1, i32 0, i32 3, !dbg !387
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #16, !dbg !387
  ret void, !dbg !387
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7CounterILi6EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %this) unnamed_addr #0 comdat align 2 !dbg !388 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %name = getelementptr inbounds %struct.Counter.18, ptr %this1, i32 0, i32 3, !dbg !389
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #16, !dbg !389
  ret void, !dbg !389
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN5WholeD2Ev(ptr noundef nonnull align 8 dereferenceable(60) %this) unnamed_addr #0 comdat align 2 !dbg !390 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %first = getelementptr inbounds %struct.Whole, ptr %this1, i32 0, i32 0, !dbg !391
  call void @_ZN7CounterILi5EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %first) #16, !dbg !391
  ret void, !dbg !391
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7DerivedD2Ev(ptr noundef nonnull align 8 dereferenceable(64) %this) unnamed_addr #0 comdat align 2 !dbg !392 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %counter = getelementptr inbounds %struct.Derived, ptr %this1, i32 0, i32 2, !dbg !393
  call void @_ZN7CounterILi5EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %counter) #16, !dbg !393
  ret void, !dbg !393
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7CounterILi4EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %this) unnamed_addr #0 comdat align 2 !dbg !394 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %name = getelementptr inbounds %struct.Counter.14, ptr %this1, i32 0, i32 3, !dbg !395
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #16, !dbg !395
  ret void, !dbg !395
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN5TableD2Ev(ptr noundef nonnull align 8 dereferenceable(48) %this) unnamed_addr #0 comdat align 2 !dbg !396 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %numbers = getelementptr inbounds %struct.Table, ptr %this1, i32 0, i32 1, !dbg !397
  call void @_ZNSt6vectorIPiSaIS0_EED2Ev(ptr noundef nonnull align 8 dereferenceable(24) %numbers) #16, !dbg !397
  %list = getelementptr inbounds %struct.Table, ptr %this1, i32 0, i32 0, !dbg !397
  call void @_ZNSt6vectorIP7CounterILi3EESaIS2_EED2Ev(ptr noundef nonnull align 8 dereferenceable(24) %list) #16, !dbg !397
  ret void, !dbg !397
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7CounterILi2EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %this) unnamed_addr #0 comdat align 2 !dbg !398 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %name = getelementptr inbounds %struct.Counter.2, ptr %this1, i32 0, i32 3, !dbg !399
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #16, !dbg !399
  ret void, !dbg !399
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7CounterILi1EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %this) unnamed_addr #0 comdat align 2 !dbg !400 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %name = getelementptr inbounds %struct.Counter.0, ptr %this1, i32 0, i32 3, !dbg !401
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #16, !dbg !401
  ret void, !dbg !401
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7CounterILi0EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %this) unnamed_addr #0 comdat align 2 !dbg !402 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %name = getelementptr inbounds %struct.Counter, ptr %this1, i32 0, i32 3, !dbg !403
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #16, !dbg !403
  ret void, !dbg !403
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(32) ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE6appendEPKc(ptr noundef nonnull align 8 dereferenceable(32) %this, ptr noundef %__s) #2 comdat align 2 !dbg !404 {
entry:
  %this.addr = alloca ptr, align 8
  %__s.addr = alloca ptr, align 8
  %__n = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__s, ptr %__s.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %__n) #16, !dbg !405
  %0 = load ptr, ptr %__s.addr, align 8, !dbg !406
  %call = call noundef i64 @_ZNSt11char_traitsIcE6lengthEPKc(ptr noundef %0), !dbg !407
  store i64 %call, ptr %__n, align 8, !dbg !408
  %1 = load i64, ptr %__n, align 8, !dbg !409
  call void @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE15_M_check_lengthEmmPKc(ptr noundef nonnull align 8 dereferenceable(32) %this1, i64 noundef 0, i64 noundef %1, ptr noundef @.str.1), !dbg !410
  %2 = load ptr, ptr %__s.addr, align 8, !dbg !411
  %3 = load i64, ptr %__n, align 8, !dbg !412
  %call2 = call noundef nonnull align 8 dereferenceable(32) ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_appendEPKcm(ptr noundef nonnull align 8 dereferenceable(32) %this1, ptr noundef %2, i64 noundef %3), !dbg !413
  call void @llvm.lifetime.end.p0(i64 8, ptr %__n) #16, !dbg !414
  ret ptr %call2, !dbg !415
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZNSt11char_traitsIcE6lengthEPKc(ptr noundef %__s) #0 comdat align 2 !dbg !416 {
entry:
  %__s.addr = alloca ptr, align 8
  store ptr %__s, ptr %__s.addr, align 8
  %0 = load ptr, ptr %__s.addr, align 8, !dbg !418
  %call = call i64 @strlen(ptr noundef %0) #16, !dbg !419
  ret i64 %call, !dbg !420
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE15_M_check_lengthEmmPKc(ptr noundef nonnull align 8 dereferenceable(32) %this, i64 noundef %__n1, i64 noundef %__n2, ptr noundef %__s) #2 comdat align 2 !dbg !421 {
entry:
  %this.addr = alloca ptr, align 8
  %__n1.addr = alloca i64, align 8
  %__n2.addr = alloca i64, align 8
  %__s.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__n1, ptr %__n1.addr, align 8
  store i64 %__n2, ptr %__n2.addr, align 8
  store ptr %__s, ptr %__s.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef i64 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE8max_sizeEv(ptr noundef nonnull align 8 dereferenceable(32) %this1) #16, !dbg !422
  %call2 = call noundef i64 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4sizeEv(ptr noundef nonnull align 8 dereferenceable(32) %this1) #16, !dbg !423
  %0 = load i64, ptr %__n1.addr, align 8, !dbg !424
  %sub = sub i64 %call2, %0, !dbg !425
  %sub3 = sub i64 %call, %sub, !dbg !426
  %1 = load i64, ptr %__n2.addr, align 8, !dbg !427
  %cmp = icmp ult i64 %sub3, %1, !dbg !428
  br i1 %cmp, label %if.then, label %if.end, !dbg !429

if.then:                                          ; preds = %entry
  %2 = load ptr, ptr %__s.addr, align 8, !dbg !430
  call void @_ZSt20__throw_length_errorPKc(ptr noundef %2) #17, !dbg !431
  unreachable, !dbg !431

if.end:                                           ; preds = %entry
  ret void, !dbg !432
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(32) ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_appendEPKcm(ptr noundef nonnull align 8 dereferenceable(32) %this, ptr noundef %__s, i64 noundef %__n) #2 comdat align 2 !dbg !433 {
entry:
  %this.addr = alloca ptr, align 8
  %__s.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  %__len = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__s, ptr %__s.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %__len) #16, !dbg !435
  %0 = load i64, ptr %__n.addr, align 8, !dbg !436
  %call = call noundef i64 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4sizeEv(ptr noundef nonnull align 8 dereferenceable(32) %this1) #16, !dbg !437
  %add = add i64 %0, %call, !dbg !438
  store i64 %add, ptr %__len, align 8, !dbg !439
  %1 = load i64, ptr %__len, align 8, !dbg !440
  %call2 = call noundef i64 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE8capacityEv(ptr noundef nonnull align 8 dereferenceable(32) %this1) #16, !dbg !441
  %cmp = icmp ule i64 %1, %call2, !dbg !442
  br i1 %cmp, label %if.then, label %if.else, !dbg !440

if.then:                                          ; preds = %entry
  %2 = load i64, ptr %__n.addr, align 8, !dbg !443
  %tobool = icmp ne i64 %2, 0, !dbg !443
  br i1 %tobool, label %if.then3, label %if.end, !dbg !443

if.then3:                                         ; preds = %if.then
  %call4 = call noundef ptr @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_M_dataEv(ptr noundef nonnull align 8 dereferenceable(32) %this1), !dbg !444
  %call5 = call noundef i64 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4sizeEv(ptr noundef nonnull align 8 dereferenceable(32) %this1) #16, !dbg !445
  %add.ptr = getelementptr inbounds i8, ptr %call4, i64 %call5, !dbg !446
  %3 = load ptr, ptr %__s.addr, align 8, !dbg !447
  %4 = load i64, ptr %__n.addr, align 8, !dbg !448
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_S_copyEPcPKcm(ptr noundef %add.ptr, ptr noundef %3, i64 noundef %4), !dbg !449
  br label %if.end, !dbg !449

if.end:                                           ; preds = %if.then3, %if.then
  br label %if.end7, !dbg !450

if.else:                                          ; preds = %entry
  %call6 = call noundef i64 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4sizeEv(ptr noundef nonnull align 8 dereferenceable(32) %this1) #16, !dbg !451
  %5 = load ptr, ptr %__s.addr, align 8, !dbg !452
  %6 = load i64, ptr %__n.addr, align 8, !dbg !453
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_mutateEmmPKcm(ptr noundef nonnull align 8 dereferenceable(32) %this1, i64 noundef %call6, i64 noundef 0, ptr noundef %5, i64 noundef %6), !dbg !454
  br label %if.end7

if.end7:                                          ; preds = %if.else, %if.end
  %7 = load i64, ptr %__len, align 8, !dbg !455
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13_M_set_lengthEm(ptr noundef nonnull align 8 dereferenceable(32) %this1, i64 noundef %7), !dbg !456
  call void @llvm.lifetime.end.p0(i64 8, ptr %__len) #16, !dbg !457
  ret ptr %this1, !dbg !458
}

; Function Attrs: nounwind
declare i64 @strlen(ptr noundef) #4

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE8max_sizeEv(ptr noundef nonnull align 8 dereferenceable(32) %this) #0 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !459 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = invoke noundef nonnull align 1 dereferenceable(1) ptr @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE16_M_get_allocatorEv(ptr noundef nonnull align 8 dereferenceable(32) %this1)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !460

invoke.cont:                                      ; preds = %entry
  %call2 = call noundef i64 @_ZNSt16allocator_traitsISaIcEE8max_sizeERKS0_(ptr noundef nonnull align 1 dereferenceable(1) %call) #16, !dbg !461
  %sub = sub i64 %call2, 1, !dbg !462
  %div = udiv i64 %sub, 2, !dbg !463
  ret i64 %div, !dbg !464

terminate.lpad:                                   ; preds = %entry
  %0 = landingpad { ptr, i32 }
          catch ptr null, !dbg !460
  %1 = extractvalue { ptr, i32 } %0, 0, !dbg !460
  call void @__clang_call_terminate(ptr %1) #20, !dbg !460
  unreachable, !dbg !460
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4sizeEv(ptr noundef nonnull align 8 dereferenceable(32) %this) #0 comdat align 2 !dbg !465 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_string_length = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 1, !dbg !466
  %0 = load i64, ptr %_M_string_length, align 8, !dbg !466
  ret i64 %0, !dbg !467
}

; Function Attrs: noreturn
declare void @_ZSt20__throw_length_errorPKc(ptr noundef) #8

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZNSt16allocator_traitsISaIcEE8max_sizeERKS0_(ptr noundef nonnull align 1 dereferenceable(1) %__a) #9 comdat align 2 !dbg !468 {
entry:
  %__a.addr = alloca ptr, align 8
  store ptr %__a, ptr %__a.addr, align 8
  ret i64 -1, !dbg !470
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 1 dereferenceable(1) ptr @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE16_M_get_allocatorEv(ptr noundef nonnull align 8 dereferenceable(32) %this) #0 comdat align 2 !dbg !471 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_dataplus = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 0, !dbg !472
  ret ptr %_M_dataplus, !dbg !473
}

; Function Attrs: noinline noreturn nounwind uwtable
define linkonce_odr hidden void @__clang_call_terminate(ptr noundef %0) #10 comdat {
  %2 = call ptr @__cxa_begin_catch(ptr %0) #16
  call void @_ZSt9terminatev() #20
  unreachable
}

declare ptr @__cxa_begin_catch(ptr)

declare void @_ZSt9terminatev()

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE8capacityEv(ptr noundef nonnull align 8 dereferenceable(32) %this) #0 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !474 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = invoke noundef zeroext i1 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE11_M_is_localEv(ptr noundef nonnull align 8 dereferenceable(32) %this1)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !475

invoke.cont:                                      ; preds = %entry
  br i1 %call, label %cond.true, label %cond.false, !dbg !475

cond.true:                                        ; preds = %invoke.cont
  br label %cond.end, !dbg !475

cond.false:                                       ; preds = %invoke.cont
  %0 = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 2, !dbg !476
  %1 = load i64, ptr %0, align 8, !dbg !476
  br label %cond.end, !dbg !475

cond.end:                                         ; preds = %cond.false, %cond.true
  %cond = phi i64 [ 15, %cond.true ], [ %1, %cond.false ], !dbg !475
  ret i64 %cond, !dbg !477

terminate.lpad:                                   ; preds = %entry
  %2 = landingpad { ptr, i32 }
          catch ptr null, !dbg !475
  %3 = extractvalue { ptr, i32 } %2, 0, !dbg !475
  call void @__clang_call_terminate(ptr %3) #20, !dbg !475
  unreachable, !dbg !475
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_S_copyEPcPKcm(ptr noundef %__d, ptr noundef %__s, i64 noundef %__n) #2 comdat align 2 !dbg !478 {
entry:
  %__d.addr = alloca ptr, align 8
  %__s.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %__d, ptr %__d.addr, align 8
  store ptr %__s, ptr %__s.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %0 = load i64, ptr %__n.addr, align 8, !dbg !479
  %cmp = icmp eq i64 %0, 1, !dbg !480
  br i1 %cmp, label %if.then, label %if.else, !dbg !479

if.then:                                          ; preds = %entry
  %1 = load ptr, ptr %__d.addr, align 8, !dbg !481
  %2 = load ptr, ptr %__s.addr, align 8, !dbg !482
  call void @_ZNSt11char_traitsIcE6assignERcRKc(ptr noundef nonnull align 1 dereferenceable(1) %1, ptr noundef nonnull align 1 dereferenceable(1) %2) #16, !dbg !483
  br label %if.end, !dbg !483

if.else:                                          ; preds = %entry
  %3 = load ptr, ptr %__d.addr, align 8, !dbg !484
  %4 = load ptr, ptr %__s.addr, align 8, !dbg !485
  %5 = load i64, ptr %__n.addr, align 8, !dbg !486
  %call = call noundef ptr @_ZNSt11char_traitsIcE4copyEPcPKcm(ptr noundef %3, ptr noundef %4, i64 noundef %5), !dbg !487
  br label %if.end

if.end:                                           ; preds = %if.else, %if.then
  ret void, !dbg !488
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_M_dataEv(ptr noundef nonnull align 8 dereferenceable(32) %this) #0 comdat align 2 !dbg !489 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_dataplus = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 0, !dbg !490
  %_M_p = getelementptr inbounds %"struct.std::__cxx11::basic_string<char>::_Alloc_hider", ptr %_M_dataplus, i32 0, i32 0, !dbg !491
  %0 = load ptr, ptr %_M_p, align 8, !dbg !491
  ret ptr %0, !dbg !492
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_mutateEmmPKcm(ptr noundef nonnull align 8 dereferenceable(32) %this, i64 noundef %__pos, i64 noundef %__len1, ptr noundef %__s, i64 noundef %__len2) #2 comdat align 2 !dbg !493 {
entry:
  %this.addr = alloca ptr, align 8
  %__pos.addr = alloca i64, align 8
  %__len1.addr = alloca i64, align 8
  %__s.addr = alloca ptr, align 8
  %__len2.addr = alloca i64, align 8
  %__how_much = alloca i64, align 8
  %__new_capacity = alloca i64, align 8
  %__r = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__pos, ptr %__pos.addr, align 8
  store i64 %__len1, ptr %__len1.addr, align 8
  store ptr %__s, ptr %__s.addr, align 8
  store i64 %__len2, ptr %__len2.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %__how_much) #16, !dbg !494
  %call = call noundef i64 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE6lengthEv(ptr noundef nonnull align 8 dereferenceable(32) %this1) #16, !dbg !495
  %0 = load i64, ptr %__pos.addr, align 8, !dbg !496
  %sub = sub i64 %call, %0, !dbg !497
  %1 = load i64, ptr %__len1.addr, align 8, !dbg !498
  %sub2 = sub i64 %sub, %1, !dbg !499
  store i64 %sub2, ptr %__how_much, align 8, !dbg !500
  call void @llvm.lifetime.start.p0(i64 8, ptr %__new_capacity) #16, !dbg !501
  %call3 = call noundef i64 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE6lengthEv(ptr noundef nonnull align 8 dereferenceable(32) %this1) #16, !dbg !502
  %2 = load i64, ptr %__len2.addr, align 8, !dbg !503
  %add = add i64 %call3, %2, !dbg !504
  %3 = load i64, ptr %__len1.addr, align 8, !dbg !505
  %sub4 = sub i64 %add, %3, !dbg !506
  store i64 %sub4, ptr %__new_capacity, align 8, !dbg !507
  call void @llvm.lifetime.start.p0(i64 8, ptr %__r) #16, !dbg !508
  %call5 = call noundef i64 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE8capacityEv(ptr noundef nonnull align 8 dereferenceable(32) %this1) #16, !dbg !509
  %call6 = call noundef ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_createERmm(ptr noundef nonnull align 8 dereferenceable(32) %this1, ptr noundef nonnull align 8 dereferenceable(8) %__new_capacity, i64 noundef %call5), !dbg !510
  store ptr %call6, ptr %__r, align 8, !dbg !511
  %4 = load i64, ptr %__pos.addr, align 8, !dbg !512
  %tobool = icmp ne i64 %4, 0, !dbg !512
  br i1 %tobool, label %if.then, label %if.end, !dbg !512

if.then:                                          ; preds = %entry
  %5 = load ptr, ptr %__r, align 8, !dbg !513
  %call7 = call noundef ptr @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_M_dataEv(ptr noundef nonnull align 8 dereferenceable(32) %this1), !dbg !514
  %6 = load i64, ptr %__pos.addr, align 8, !dbg !515
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_S_copyEPcPKcm(ptr noundef %5, ptr noundef %call7, i64 noundef %6), !dbg !516
  br label %if.end, !dbg !516

if.end:                                           ; preds = %if.then, %entry
  %7 = load ptr, ptr %__s.addr, align 8, !dbg !517
  %tobool8 = icmp ne ptr %7, null, !dbg !517
  br i1 %tobool8, label %land.lhs.true, label %if.end11, !dbg !518

land.lhs.true:                                    ; preds = %if.end
  %8 = load i64, ptr %__len2.addr, align 8, !dbg !519
  %tobool9 = icmp ne i64 %8, 0, !dbg !519
  br i1 %tobool9, label %if.then10, label %if.end11, !dbg !517

if.then10:                                        ; preds = %land.lhs.true
  %9 = load ptr, ptr %__r, align 8, !dbg !520
  %10 = load i64, ptr %__pos.addr, align 8, !dbg !521
  %add.ptr = getelementptr inbounds i8, ptr %9, i64 %10, !dbg !522
  %11 = load ptr, ptr %__s.addr, align 8, !dbg !523
  %12 = load i64, ptr %__len2.addr, align 8, !dbg !524
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_S_copyEPcPKcm(ptr noundef %add.ptr, ptr noundef %11, i64 noundef %12), !dbg !525
  br label %if.end11, !dbg !525

if.end11:                                         ; preds = %if.then10, %land.lhs.true, %if.end
  %13 = load i64, ptr %__how_much, align 8, !dbg !526
  %tobool12 = icmp ne i64 %13, 0, !dbg !526
  br i1 %tobool12, label %if.then13, label %if.end19, !dbg !526

if.then13:                                        ; preds = %if.end11
  %14 = load ptr, ptr %__r, align 8, !dbg !527
  %15 = load i64, ptr %__pos.addr, align 8, !dbg !528
  %add.ptr14 = getelementptr inbounds i8, ptr %14, i64 %15, !dbg !529
  %16 = load i64, ptr %__len2.addr, align 8, !dbg !530
  %add.ptr15 = getelementptr inbounds i8, ptr %add.ptr14, i64 %16, !dbg !531
  %call16 = call noundef ptr @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_M_dataEv(ptr noundef nonnull align 8 dereferenceable(32) %this1), !dbg !532
  %17 = load i64, ptr %__pos.addr, align 8, !dbg !533
  %add.ptr17 = getelementptr inbounds i8, ptr %call16, i64 %17, !dbg !534
  %18 = load i64, ptr %__len1.addr, align 8, !dbg !535
  %add.ptr18 = getelementptr inbounds i8, ptr %add.ptr17, i64 %18, !dbg !536
  %19 = load i64, ptr %__how_much, align 8, !dbg !537
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_S_copyEPcPKcm(ptr noundef %add.ptr15, ptr noundef %add.ptr18, i64 noundef %19), !dbg !538
  br label %if.end19, !dbg !538

if.end19:                                         ; preds = %if.then13, %if.end11
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE10_M_disposeEv(ptr noundef nonnull align 8 dereferenceable(32) %this1), !dbg !539
  %20 = load ptr, ptr %__r, align 8, !dbg !540
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_M_dataEPc(ptr noundef nonnull align 8 dereferenceable(32) %this1, ptr noundef %20), !dbg !541
  %21 = load i64, ptr %__new_capacity, align 8, !dbg !542
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE11_M_capacityEm(ptr noundef nonnull align 8 dereferenceable(32) %this1, i64 noundef %21), !dbg !543
  call void @llvm.lifetime.end.p0(i64 8, ptr %__r) #16, !dbg !544
  call void @llvm.lifetime.end.p0(i64 8, ptr %__new_capacity) #16, !dbg !544
  call void @llvm.lifetime.end.p0(i64 8, ptr %__how_much) #16, !dbg !544
  ret void, !dbg !544
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13_M_set_lengthEm(ptr noundef nonnull align 8 dereferenceable(32) %this, i64 noundef %__n) #2 comdat align 2 !dbg !545 {
entry:
  %this.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  %ref.tmp = alloca i8, align 1
  store ptr %this, ptr %this.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load i64, ptr %__n.addr, align 8, !dbg !546
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_lengthEm(ptr noundef nonnull align 8 dereferenceable(32) %this1, i64 noundef %0), !dbg !547
  %call = call noundef ptr @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_M_dataEv(ptr noundef nonnull align 8 dereferenceable(32) %this1), !dbg !548
  %1 = load i64, ptr %__n.addr, align 8, !dbg !549
  %arrayidx = getelementptr inbounds i8, ptr %call, i64 %1, !dbg !548
  call void @llvm.lifetime.start.p0(i64 1, ptr %ref.tmp) #16, !dbg !550
  store i8 0, ptr %ref.tmp, align 1, !dbg !550
  call void @_ZNSt11char_traitsIcE6assignERcRKc(ptr noundef nonnull align 1 dereferenceable(1) %arrayidx, ptr noundef nonnull align 1 dereferenceable(1) %ref.tmp) #16, !dbg !551
  call void @llvm.lifetime.end.p0(i64 1, ptr %ref.tmp) #16, !dbg !551
  ret void, !dbg !552
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef zeroext i1 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE11_M_is_localEv(ptr noundef nonnull align 8 dereferenceable(32) %this) #2 comdat align 2 !dbg !553 {
entry:
  %retval = alloca i1, align 1
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef ptr @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_M_dataEv(ptr noundef nonnull align 8 dereferenceable(32) %this1), !dbg !554
  %call2 = call noundef ptr @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13_M_local_dataEv(ptr noundef nonnull align 8 dereferenceable(32) %this1), !dbg !555
  %cmp = icmp eq ptr %call, %call2, !dbg !556
  br i1 %cmp, label %if.then, label %if.end5, !dbg !554

if.then:                                          ; preds = %entry
  %_M_string_length = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 1, !dbg !557
  %0 = load i64, ptr %_M_string_length, align 8, !dbg !557
  %cmp3 = icmp ugt i64 %0, 15, !dbg !558
  br i1 %cmp3, label %if.then4, label %if.end, !dbg !557

if.then4:                                         ; preds = %if.then
  unreachable, !dbg !559

if.end:                                           ; preds = %if.then
  store i1 true, ptr %retval, align 1, !dbg !560
  br label %return, !dbg !560

if.end5:                                          ; preds = %entry
  store i1 false, ptr %retval, align 1, !dbg !561
  br label %return, !dbg !561

return:                                           ; preds = %if.end5, %if.end
  %1 = load i1, ptr %retval, align 1, !dbg !562
  ret i1 %1, !dbg !562
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13_M_local_dataEv(ptr noundef nonnull align 8 dereferenceable(32) %this) #0 comdat align 2 !dbg !563 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 2, !dbg !564
  %arraydecay = getelementptr inbounds [16 x i8], ptr %0, i64 0, i64 0, !dbg !565
  %call = call noundef ptr @_ZNSt19__ptr_traits_ptr_toIPKcS0_Lb0EE10pointer_toERS0_(ptr noundef nonnull align 1 dereferenceable(1) %arraydecay) #16, !dbg !566
  ret ptr %call, !dbg !567
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt19__ptr_traits_ptr_toIPKcS0_Lb0EE10pointer_toERS0_(ptr noundef nonnull align 1 dereferenceable(1) %__r) #0 comdat align 2 !dbg !568 {
entry:
  %__r.addr = alloca ptr, align 8
  store ptr %__r, ptr %__r.addr, align 8
  %0 = load ptr, ptr %__r.addr, align 8, !dbg !570
  ret ptr %0, !dbg !571
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt11char_traitsIcE6assignERcRKc(ptr noundef nonnull align 1 dereferenceable(1) %__c1, ptr noundef nonnull align 1 dereferenceable(1) %__c2) #0 comdat align 2 !dbg !572 {
entry:
  %__c1.addr = alloca ptr, align 8
  %__c2.addr = alloca ptr, align 8
  store ptr %__c1, ptr %__c1.addr, align 8
  store ptr %__c2, ptr %__c2.addr, align 8
  %0 = load ptr, ptr %__c2.addr, align 8, !dbg !573
  %1 = load i8, ptr %0, align 1, !dbg !573
  %2 = load ptr, ptr %__c1.addr, align 8, !dbg !574
  store i8 %1, ptr %2, align 1, !dbg !575
  ret void, !dbg !576
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt11char_traitsIcE4copyEPcPKcm(ptr noundef %__s1, ptr noundef %__s2, i64 noundef %__n) #0 comdat align 2 !dbg !577 {
entry:
  %retval = alloca ptr, align 8
  %__s1.addr = alloca ptr, align 8
  %__s2.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %__s1, ptr %__s1.addr, align 8
  store ptr %__s2, ptr %__s2.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %0 = load i64, ptr %__n.addr, align 8, !dbg !578
  %cmp = icmp eq i64 %0, 0, !dbg !579
  br i1 %cmp, label %if.then, label %if.end, !dbg !578

if.then:                                          ; preds = %entry
  %1 = load ptr, ptr %__s1.addr, align 8, !dbg !580
  store ptr %1, ptr %retval, align 8, !dbg !581
  br label %return, !dbg !581

if.end:                                           ; preds = %entry
  %2 = load ptr, ptr %__s1.addr, align 8, !dbg !582
  %3 = load ptr, ptr %__s2.addr, align 8, !dbg !583
  %4 = load i64, ptr %__n.addr, align 8, !dbg !584
  call void @llvm.memcpy.p0.p0.i64(ptr align 1 %2, ptr align 1 %3, i64 %4, i1 false), !dbg !585
  store ptr %2, ptr %retval, align 8, !dbg !586
  br label %return, !dbg !586

return:                                           ; preds = %if.end, %if.then
  %5 = load ptr, ptr %retval, align 8, !dbg !587
  ret ptr %5, !dbg !587
}

; Function Attrs: nocallback nofree nounwind willreturn memory(argmem: readwrite)
declare void @llvm.memcpy.p0.p0.i64(ptr noalias nocapture writeonly, ptr noalias nocapture readonly, i64, i1 immarg) #11

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE6lengthEv(ptr noundef nonnull align 8 dereferenceable(32) %this) #0 comdat align 2 !dbg !588 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_string_length = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 1, !dbg !589
  %0 = load i64, ptr %_M_string_length, align 8, !dbg !589
  ret i64 %0, !dbg !590
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_createERmm(ptr noundef nonnull align 8 dereferenceable(32) %this, ptr noundef nonnull align 8 dereferenceable(8) %__capacity, i64 noundef %__old_capacity) #2 comdat align 2 !dbg !591 {
entry:
  %this.addr = alloca ptr, align 8
  %__capacity.addr = alloca ptr, align 8
  %__old_capacity.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__capacity, ptr %__capacity.addr, align 8
  store i64 %__old_capacity, ptr %__old_capacity.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__capacity.addr, align 8, !dbg !592
  %1 = load i64, ptr %0, align 8, !dbg !592
  %call = call noundef i64 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE8max_sizeEv(ptr noundef nonnull align 8 dereferenceable(32) %this1) #16, !dbg !593
  %cmp = icmp ugt i64 %1, %call, !dbg !594
  br i1 %cmp, label %if.then, label %if.end, !dbg !592

if.then:                                          ; preds = %entry
  call void @_ZSt20__throw_length_errorPKc(ptr noundef @.str.2) #17, !dbg !595
  unreachable, !dbg !595

if.end:                                           ; preds = %entry
  %2 = load ptr, ptr %__capacity.addr, align 8, !dbg !596
  %3 = load i64, ptr %2, align 8, !dbg !596
  %4 = load i64, ptr %__old_capacity.addr, align 8, !dbg !597
  %cmp2 = icmp ugt i64 %3, %4, !dbg !598
  br i1 %cmp2, label %land.lhs.true, label %if.end11, !dbg !599

land.lhs.true:                                    ; preds = %if.end
  %5 = load ptr, ptr %__capacity.addr, align 8, !dbg !600
  %6 = load i64, ptr %5, align 8, !dbg !600
  %7 = load i64, ptr %__old_capacity.addr, align 8, !dbg !601
  %mul = mul i64 2, %7, !dbg !602
  %cmp3 = icmp ult i64 %6, %mul, !dbg !603
  br i1 %cmp3, label %if.then4, label %if.end11, !dbg !596

if.then4:                                         ; preds = %land.lhs.true
  %8 = load i64, ptr %__old_capacity.addr, align 8, !dbg !604
  %mul5 = mul i64 2, %8, !dbg !605
  %9 = load ptr, ptr %__capacity.addr, align 8, !dbg !606
  store i64 %mul5, ptr %9, align 8, !dbg !607
  %10 = load ptr, ptr %__capacity.addr, align 8, !dbg !608
  %11 = load i64, ptr %10, align 8, !dbg !608
  %call6 = call noundef i64 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE8max_sizeEv(ptr noundef nonnull align 8 dereferenceable(32) %this1) #16, !dbg !609
  %cmp7 = icmp ugt i64 %11, %call6, !dbg !610
  br i1 %cmp7, label %if.then8, label %if.end10, !dbg !608

if.then8:                                         ; preds = %if.then4
  %call9 = call noundef i64 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE8max_sizeEv(ptr noundef nonnull align 8 dereferenceable(32) %this1) #16, !dbg !611
  %12 = load ptr, ptr %__capacity.addr, align 8, !dbg !612
  store i64 %call9, ptr %12, align 8, !dbg !613
  br label %if.end10, !dbg !612

if.end10:                                         ; preds = %if.then8, %if.then4
  br label %if.end11, !dbg !614

if.end11:                                         ; preds = %if.end10, %land.lhs.true, %if.end
  %call12 = call noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE16_M_get_allocatorEv(ptr noundef nonnull align 8 dereferenceable(32) %this1), !dbg !615
  %13 = load ptr, ptr %__capacity.addr, align 8, !dbg !616
  %14 = load i64, ptr %13, align 8, !dbg !616
  %add = add i64 %14, 1, !dbg !617
  %call13 = call noundef ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE11_S_allocateERS3_m(ptr noundef nonnull align 1 dereferenceable(1) %call12, i64 noundef %add), !dbg !618
  ret ptr %call13, !dbg !619
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE10_M_disposeEv(ptr noundef nonnull align 8 dereferenceable(32) %this) #2 comdat align 2 !dbg !620 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef zeroext i1 @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE11_M_is_localEv(ptr noundef nonnull align 8 dereferenceable(32) %this1), !dbg !621
  br i1 %call, label %if.end, label %if.then, !dbg !622

if.then:                                          ; preds = %entry
  %0 = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 2, !dbg !623
  %1 = load i64, ptr %0, align 8, !dbg !623
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE10_M_destroyEm(ptr noundef nonnull align 8 dereferenceable(32) %this1, i64 noundef %1) #16, !dbg !624
  br label %if.end, !dbg !624

if.end:                                           ; preds = %if.then, %entry
  ret void, !dbg !625
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_M_dataEPc(ptr noundef nonnull align 8 dereferenceable(32) %this, ptr noundef %__p) #0 comdat align 2 !dbg !626 {
entry:
  %this.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !627
  %_M_dataplus = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 0, !dbg !628
  %_M_p = getelementptr inbounds %"struct.std::__cxx11::basic_string<char>::_Alloc_hider", ptr %_M_dataplus, i32 0, i32 0, !dbg !629
  store ptr %0, ptr %_M_p, align 8, !dbg !630
  ret void, !dbg !631
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE11_M_capacityEm(ptr noundef nonnull align 8 dereferenceable(32) %this, i64 noundef %__capacity) #0 comdat align 2 !dbg !632 {
entry:
  %this.addr = alloca ptr, align 8
  %__capacity.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__capacity, ptr %__capacity.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load i64, ptr %__capacity.addr, align 8, !dbg !633
  %1 = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 2, !dbg !634
  store i64 %0, ptr %1, align 8, !dbg !635
  ret void, !dbg !636
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE11_S_allocateERS3_m(ptr noundef nonnull align 1 dereferenceable(1) %__a, i64 noundef %__n) #2 comdat align 2 !dbg !637 {
entry:
  %__a.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  %__p = alloca ptr, align 8
  store ptr %__a, ptr %__a.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %__p) #16, !dbg !638
  %0 = load ptr, ptr %__a.addr, align 8, !dbg !639
  %1 = load i64, ptr %__n.addr, align 8, !dbg !640
  %call = call noundef ptr @_ZNSt16allocator_traitsISaIcEE8allocateERS0_m(ptr noundef nonnull align 1 dereferenceable(1) %0, i64 noundef %1), !dbg !641
  store ptr %call, ptr %__p, align 8, !dbg !642
  %2 = load ptr, ptr %__p, align 8, !dbg !643
  call void @llvm.lifetime.end.p0(i64 8, ptr %__p) #16, !dbg !644
  ret ptr %2, !dbg !645
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE16_M_get_allocatorEv(ptr noundef nonnull align 8 dereferenceable(32) %this) #0 comdat align 2 !dbg !646 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_dataplus = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 0, !dbg !647
  ret ptr %_M_dataplus, !dbg !648
}

; Function Attrs: alwaysinline mustprogress uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt16allocator_traitsISaIcEE8allocateERS0_m(ptr noundef nonnull align 1 dereferenceable(1) %__a, i64 noundef %__n) #12 comdat align 2 !dbg !649 {
entry:
  %__a.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %__a, ptr %__a.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %0 = load ptr, ptr %__a.addr, align 8, !dbg !650
  %1 = load i64, ptr %__n.addr, align 8, !dbg !651
  %call = call noundef ptr @_ZNSaIcE8allocateEm(ptr noundef nonnull align 1 dereferenceable(1) %0, i64 noundef %1), !dbg !652
  ret ptr %call, !dbg !653
}

; Function Attrs: alwaysinline mustprogress uwtable
define available_externally noundef ptr @_ZNSaIcE8allocateEm(ptr noundef nonnull align 1 dereferenceable(1) %this, i64 noundef %__n) #12 align 2 !dbg !654 {
entry:
  %this.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load i64, ptr %__n.addr, align 8, !dbg !656
  %call = call noundef ptr @_ZNSt15__new_allocatorIcE8allocateEmPKv(ptr noundef nonnull align 1 dereferenceable(1) %this1, i64 noundef %0, ptr noundef null), !dbg !657
  ret ptr %call, !dbg !658
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt15__new_allocatorIcE8allocateEmPKv(ptr noundef nonnull align 1 dereferenceable(1) %this, i64 noundef %__n, ptr noundef %0) #2 comdat align 2 !dbg !659 {
entry:
  %this.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  %.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  store ptr %0, ptr %.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %1 = load i64, ptr %__n.addr, align 8, !dbg !661
  %call = call noundef i64 @_ZNKSt15__new_allocatorIcE11_M_max_sizeEv(ptr noundef nonnull align 1 dereferenceable(1) %this1) #16, !dbg !662
  %cmp = icmp ugt i64 %1, %call, !dbg !663
  br i1 %cmp, label %if.then, label %if.end4, !dbg !664

if.then:                                          ; preds = %entry
  %2 = load i64, ptr %__n.addr, align 8, !dbg !665
  %cmp2 = icmp ugt i64 %2, -1, !dbg !666
  br i1 %cmp2, label %if.then3, label %if.end, !dbg !665

if.then3:                                         ; preds = %if.then
  call void @_ZSt28__throw_bad_array_new_lengthv() #17, !dbg !667
  unreachable, !dbg !667

if.end:                                           ; preds = %if.then
  call void @_ZSt17__throw_bad_allocv() #17, !dbg !668
  unreachable, !dbg !668

if.end4:                                          ; preds = %entry
  %3 = load i64, ptr %__n.addr, align 8, !dbg !669
  %mul = mul i64 %3, 1, !dbg !670
  %call5 = call noalias noundef nonnull ptr @_Znwm(i64 noundef %mul) #18, !dbg !671
  ret ptr %call5, !dbg !672
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZNKSt15__new_allocatorIcE11_M_max_sizeEv(ptr noundef nonnull align 1 dereferenceable(1) %this) #9 comdat align 2 !dbg !673 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  ret i64 9223372036854775807, !dbg !674
}

; Function Attrs: noreturn
declare void @_ZSt28__throw_bad_array_new_lengthv() #8

; Function Attrs: noreturn
declare void @_ZSt17__throw_bad_allocv() #8

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE10_M_destroyEm(ptr noundef nonnull align 8 dereferenceable(32) %this, i64 noundef %__size) #0 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !675 {
entry:
  %this.addr = alloca ptr, align 8
  %__size.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__size, ptr %__size.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE16_M_get_allocatorEv(ptr noundef nonnull align 8 dereferenceable(32) %this1), !dbg !676
  %call2 = call noundef ptr @_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE7_M_dataEv(ptr noundef nonnull align 8 dereferenceable(32) %this1), !dbg !677
  %0 = load i64, ptr %__size.addr, align 8, !dbg !678
  %add = add i64 %0, 1, !dbg !679
  invoke void @_ZNSt16allocator_traitsISaIcEE10deallocateERS0_Pcm(ptr noundef nonnull align 1 dereferenceable(1) %call, ptr noundef %call2, i64 noundef %add)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !680

invoke.cont:                                      ; preds = %entry
  ret void, !dbg !681

terminate.lpad:                                   ; preds = %entry
  %1 = landingpad { ptr, i32 }
          catch ptr null, !dbg !680
  %2 = extractvalue { ptr, i32 } %1, 0, !dbg !680
  call void @__clang_call_terminate(ptr %2) #20, !dbg !680
  unreachable, !dbg !680
}

; Function Attrs: alwaysinline mustprogress uwtable
define linkonce_odr dso_local void @_ZNSt16allocator_traitsISaIcEE10deallocateERS0_Pcm(ptr noundef nonnull align 1 dereferenceable(1) %__a, ptr noundef %__p, i64 noundef %__n) #12 comdat align 2 !dbg !682 {
entry:
  %__a.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %__a, ptr %__a.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %0 = load ptr, ptr %__a.addr, align 8, !dbg !683
  %1 = load ptr, ptr %__p.addr, align 8, !dbg !684
  %2 = load i64, ptr %__n.addr, align 8, !dbg !685
  call void @_ZNSaIcE10deallocateEPcm(ptr noundef nonnull align 1 dereferenceable(1) %0, ptr noundef %1, i64 noundef %2), !dbg !686
  ret void, !dbg !687
}

; Function Attrs: alwaysinline mustprogress uwtable
define available_externally void @_ZNSaIcE10deallocateEPcm(ptr noundef nonnull align 1 dereferenceable(1) %this, ptr noundef %__p, i64 noundef %__n) #12 align 2 !dbg !688 {
entry:
  %this.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !689
  %1 = load i64, ptr %__n.addr, align 8, !dbg !690
  call void @_ZNSt15__new_allocatorIcE10deallocateEPcm(ptr noundef nonnull align 1 dereferenceable(1) %this1, ptr noundef %0, i64 noundef %1), !dbg !691
  ret void, !dbg !692
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt15__new_allocatorIcE10deallocateEPcm(ptr noundef nonnull align 1 dereferenceable(1) %this, ptr noundef %__p, i64 noundef %__n) #0 comdat align 2 !dbg !693 {
entry:
  %this.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !694
  call void @_ZdlPv(ptr noundef %0) #21, !dbg !695
  ret void, !dbg !696
}

; Function Attrs: nobuiltin nounwind
declare void @_ZdlPv(ptr noundef) #13

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_lengthEm(ptr noundef nonnull align 8 dereferenceable(32) %this, i64 noundef %__length) #0 comdat align 2 !dbg !697 {
entry:
  %this.addr = alloca ptr, align 8
  %__length.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__length, ptr %__length.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load i64, ptr %__length.addr, align 8, !dbg !698
  %_M_string_length = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 1, !dbg !699
  store i64 %0, ptr %_M_string_length, align 8, !dbg !700
  ret void, !dbg !701
}

; Function Attrs: nounwind allocsize(0)
declare noalias ptr @malloc(i64 noundef) #14

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt6vectorIP7CounterILi3EESaIS2_EEC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this) unnamed_addr #0 comdat align 2 !dbg !702 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EEC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !703
  ret void, !dbg !704
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt6vectorIPiSaIS0_EEC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this) unnamed_addr #0 comdat align 2 !dbg !705 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @_ZNSt12_Vector_baseIPiSaIS0_EEC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !706
  ret void, !dbg !707
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EEC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this) unnamed_addr #0 comdat align 2 !dbg !708 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !709
  call void @_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE12_Vector_implC2EvQ26is_default_constructible_vIN9__gnu_cxx14__alloc_traitsIT0_NS8_10value_typeEE6rebindIT_E5otherEE(ptr noundef nonnull align 8 dereferenceable(24) %_M_impl) #16, !dbg !709
  ret void, !dbg !710
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE12_Vector_implC2EvQ26is_default_constructible_vIN9__gnu_cxx14__alloc_traitsIT0_NS8_10value_typeEE6rebindIT_E5otherEE(ptr noundef nonnull align 8 dereferenceable(24) %this) unnamed_addr #0 comdat align 2 !dbg !711 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @_ZNSaIP7CounterILi3EEEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this1) #16, !dbg !712
  call void @_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE17_Vector_impl_dataC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !713
  ret void, !dbg !714
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local void @_ZNSaIP7CounterILi3EEEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this) unnamed_addr #9 comdat align 2 !dbg !715 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @_ZNSt15__new_allocatorIP7CounterILi3EEEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this1) #16, !dbg !716
  ret void, !dbg !717
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE17_Vector_impl_dataC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this) unnamed_addr #0 comdat align 2 !dbg !718 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_start = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %this1, i32 0, i32 0, !dbg !719
  store ptr null, ptr %_M_start, align 8, !dbg !719
  %_M_finish = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %this1, i32 0, i32 1, !dbg !720
  store ptr null, ptr %_M_finish, align 8, !dbg !720
  %_M_end_of_storage = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %this1, i32 0, i32 2, !dbg !721
  store ptr null, ptr %_M_end_of_storage, align 8, !dbg !721
  ret void, !dbg !722
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local void @_ZNSt15__new_allocatorIP7CounterILi3EEEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this) unnamed_addr #9 comdat align 2 !dbg !723 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  ret void, !dbg !724
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt12_Vector_baseIPiSaIS0_EEC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this) unnamed_addr #0 comdat align 2 !dbg !725 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !726
  call void @_ZNSt12_Vector_baseIPiSaIS0_EE12_Vector_implC2EvQ26is_default_constructible_vIN9__gnu_cxx14__alloc_traitsIT0_NS6_10value_typeEE6rebindIT_E5otherEE(ptr noundef nonnull align 8 dereferenceable(24) %_M_impl) #16, !dbg !726
  ret void, !dbg !727
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt12_Vector_baseIPiSaIS0_EE12_Vector_implC2EvQ26is_default_constructible_vIN9__gnu_cxx14__alloc_traitsIT0_NS6_10value_typeEE6rebindIT_E5otherEE(ptr noundef nonnull align 8 dereferenceable(24) %this) unnamed_addr #0 comdat align 2 !dbg !728 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @_ZNSaIPiEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this1) #16, !dbg !729
  call void @_ZNSt12_Vector_baseIPiSaIS0_EE17_Vector_impl_dataC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !730
  ret void, !dbg !731
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local void @_ZNSaIPiEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this) unnamed_addr #9 comdat align 2 !dbg !732 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @_ZNSt15__new_allocatorIPiEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this1) #16, !dbg !733
  ret void, !dbg !734
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt12_Vector_baseIPiSaIS0_EE17_Vector_impl_dataC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this) unnamed_addr #0 comdat align 2 !dbg !735 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_start = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %this1, i32 0, i32 0, !dbg !736
  store ptr null, ptr %_M_start, align 8, !dbg !736
  %_M_finish = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %this1, i32 0, i32 1, !dbg !737
  store ptr null, ptr %_M_finish, align 8, !dbg !737
  %_M_end_of_storage = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %this1, i32 0, i32 2, !dbg !738
  store ptr null, ptr %_M_end_of_storage, align 8, !dbg !738
  ret void, !dbg !739
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local void @_ZNSt15__new_allocatorIPiEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this) unnamed_addr #9 comdat align 2 !dbg !740 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  ret void, !dbg !741
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt6vectorIP7CounterILi3EESaIS2_EE12emplace_backIJS2_EEERS2_DpOT_(ptr noundef nonnull align 8 dereferenceable(24) %this, ptr noundef nonnull align 8 dereferenceable(8) %__args) #2 comdat align 2 !dbg !742 {
entry:
  %this.addr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  %agg.tmp = alloca %"class.__gnu_cxx::__normal_iterator", align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !744
  %_M_finish = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %_M_impl, i32 0, i32 1, !dbg !745
  %0 = load ptr, ptr %_M_finish, align 8, !dbg !745
  %_M_impl2 = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !746
  %_M_end_of_storage = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %_M_impl2, i32 0, i32 2, !dbg !747
  %1 = load ptr, ptr %_M_end_of_storage, align 8, !dbg !747
  %cmp = icmp ne ptr %0, %1, !dbg !748
  br i1 %cmp, label %if.then, label %if.else, !dbg !749

if.then:                                          ; preds = %entry
  %_M_impl3 = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !750
  %_M_impl4 = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !751
  %_M_finish5 = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %_M_impl4, i32 0, i32 1, !dbg !752
  %2 = load ptr, ptr %_M_finish5, align 8, !dbg !752
  %3 = load ptr, ptr %__args.addr, align 8, !dbg !753
  call void @_ZNSt16allocator_traitsISaIP7CounterILi3EEEE9constructIS2_JS2_EEEvRS3_PT_DpOT0_(ptr noundef nonnull align 1 dereferenceable(1) %_M_impl3, ptr noundef %2, ptr noundef nonnull align 8 dereferenceable(8) %3) #16, !dbg !754
  %_M_impl6 = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !755
  %_M_finish7 = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %_M_impl6, i32 0, i32 1, !dbg !756
  %4 = load ptr, ptr %_M_finish7, align 8, !dbg !757
  %incdec.ptr = getelementptr inbounds ptr, ptr %4, i32 1, !dbg !757
  store ptr %incdec.ptr, ptr %_M_finish7, align 8, !dbg !757
  br label %if.end, !dbg !758

if.else:                                          ; preds = %entry
  %call = call ptr @_ZNSt6vectorIP7CounterILi3EESaIS2_EE3endEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !759
  %coerce.dive = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator", ptr %agg.tmp, i32 0, i32 0, !dbg !759
  store ptr %call, ptr %coerce.dive, align 8, !dbg !759
  %5 = load ptr, ptr %__args.addr, align 8, !dbg !760
  %coerce.dive8 = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator", ptr %agg.tmp, i32 0, i32 0, !dbg !761
  %6 = load ptr, ptr %coerce.dive8, align 8, !dbg !761
  call void @_ZNSt6vectorIP7CounterILi3EESaIS2_EE17_M_realloc_insertIJS2_EEEvN9__gnu_cxx17__normal_iteratorIPS2_S4_EEDpOT_(ptr noundef nonnull align 8 dereferenceable(24) %this1, ptr %6, ptr noundef nonnull align 8 dereferenceable(8) %5), !dbg !761
  br label %if.end

if.end:                                           ; preds = %if.else, %if.then
  %call9 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt6vectorIP7CounterILi3EESaIS2_EE4backEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !762
  ret ptr %call9, !dbg !763
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local void @_ZNSt16allocator_traitsISaIP7CounterILi3EEEE9constructIS2_JS2_EEEvRS3_PT_DpOT0_(ptr noundef nonnull align 1 dereferenceable(1) %__a, ptr noundef %__p, ptr noundef nonnull align 8 dereferenceable(8) %__args) #9 comdat align 2 !dbg !764 {
entry:
  %__a.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  store ptr %__a, ptr %__a.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !765
  %1 = load ptr, ptr %__args.addr, align 8, !dbg !766
  %call = call noundef ptr @_ZSt12construct_atIP7CounterILi3EEJS2_EEDTgsnwcvPvLi0E_T_pispclsr3stdE7declvalIT0_EEEEPS4_DpOS5_(ptr noundef %0, ptr noundef nonnull align 8 dereferenceable(8) %1) #16, !dbg !767
  ret void, !dbg !768
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNSt6vectorIP7CounterILi3EESaIS2_EE17_M_realloc_insertIJS2_EEEvN9__gnu_cxx17__normal_iteratorIPS2_S4_EEDpOT_(ptr noundef nonnull align 8 dereferenceable(24) %this, ptr %__position.coerce, ptr noundef nonnull align 8 dereferenceable(8) %__args) #2 comdat align 2 !dbg !769 {
entry:
  %__position = alloca %"class.__gnu_cxx::__normal_iterator", align 8
  %this.addr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  %__len = alloca i64, align 8
  %__old_start = alloca ptr, align 8
  %__old_finish = alloca ptr, align 8
  %__elems_before = alloca i64, align 8
  %ref.tmp = alloca %"class.__gnu_cxx::__normal_iterator", align 8
  %__new_start = alloca ptr, align 8
  %__new_finish = alloca ptr, align 8
  %coerce.dive = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator", ptr %__position, i32 0, i32 0
  store ptr %__position.coerce, ptr %coerce.dive, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %__len) #16, !dbg !770
  %call = call noundef i64 @_ZNKSt6vectorIP7CounterILi3EESaIS2_EE12_M_check_lenEmPKc(ptr noundef nonnull align 8 dereferenceable(24) %this1, i64 noundef 1, ptr noundef @.str.3), !dbg !771
  store i64 %call, ptr %__len, align 8, !dbg !772
  call void @llvm.lifetime.start.p0(i64 8, ptr %__old_start) #16, !dbg !773
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !774
  %_M_start = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %_M_impl, i32 0, i32 0, !dbg !775
  %0 = load ptr, ptr %_M_start, align 8, !dbg !775
  store ptr %0, ptr %__old_start, align 8, !dbg !776
  call void @llvm.lifetime.start.p0(i64 8, ptr %__old_finish) #16, !dbg !777
  %_M_impl2 = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !778
  %_M_finish = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %_M_impl2, i32 0, i32 1, !dbg !779
  %1 = load ptr, ptr %_M_finish, align 8, !dbg !779
  store ptr %1, ptr %__old_finish, align 8, !dbg !780
  call void @llvm.lifetime.start.p0(i64 8, ptr %__elems_before) #16, !dbg !781
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp) #16, !dbg !782
  %call3 = call ptr @_ZNSt6vectorIP7CounterILi3EESaIS2_EE5beginEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !782
  %coerce.dive4 = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator", ptr %ref.tmp, i32 0, i32 0, !dbg !782
  store ptr %call3, ptr %coerce.dive4, align 8, !dbg !782
  %call5 = call noundef i64 @_ZN9__gnu_cxxmiIPP7CounterILi3EESt6vectorIS3_SaIS3_EEEENS_17__normal_iteratorIT_T0_E15difference_typeERKSB_SE_(ptr noundef nonnull align 8 dereferenceable(8) %__position, ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp) #16, !dbg !783
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp) #16, !dbg !784
  store i64 %call5, ptr %__elems_before, align 8, !dbg !785
  call void @llvm.lifetime.start.p0(i64 8, ptr %__new_start) #16, !dbg !786
  %2 = load i64, ptr %__len, align 8, !dbg !787
  %call6 = call noundef ptr @_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE11_M_allocateEm(ptr noundef nonnull align 8 dereferenceable(24) %this1, i64 noundef %2), !dbg !788
  store ptr %call6, ptr %__new_start, align 8, !dbg !789
  call void @llvm.lifetime.start.p0(i64 8, ptr %__new_finish) #16, !dbg !790
  %3 = load ptr, ptr %__new_start, align 8, !dbg !791
  store ptr %3, ptr %__new_finish, align 8, !dbg !792
  %_M_impl7 = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !793
  %4 = load ptr, ptr %__new_start, align 8, !dbg !794
  %5 = load i64, ptr %__elems_before, align 8, !dbg !795
  %add.ptr = getelementptr inbounds ptr, ptr %4, i64 %5, !dbg !796
  %6 = load ptr, ptr %__args.addr, align 8, !dbg !797
  call void @_ZNSt16allocator_traitsISaIP7CounterILi3EEEE9constructIS2_JS2_EEEvRS3_PT_DpOT0_(ptr noundef nonnull align 1 dereferenceable(1) %_M_impl7, ptr noundef %add.ptr, ptr noundef nonnull align 8 dereferenceable(8) %6) #16, !dbg !798
  store ptr null, ptr %__new_finish, align 8, !dbg !799
  %7 = load ptr, ptr %__old_start, align 8, !dbg !800
  %call8 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNK9__gnu_cxx17__normal_iteratorIPP7CounterILi3EESt6vectorIS3_SaIS3_EEE4baseEv(ptr noundef nonnull align 8 dereferenceable(8) %__position) #16, !dbg !801
  %8 = load ptr, ptr %call8, align 8, !dbg !801
  %9 = load ptr, ptr %__new_start, align 8, !dbg !802
  %call9 = call noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE19_M_get_Tp_allocatorEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !803
  %call10 = call noundef ptr @_ZNSt6vectorIP7CounterILi3EESaIS2_EE11_S_relocateEPS2_S5_S5_RS3_(ptr noundef %7, ptr noundef %8, ptr noundef %9, ptr noundef nonnull align 1 dereferenceable(1) %call9) #16, !dbg !804
  store ptr %call10, ptr %__new_finish, align 8, !dbg !805
  %10 = load ptr, ptr %__new_finish, align 8, !dbg !806
  %incdec.ptr = getelementptr inbounds ptr, ptr %10, i32 1, !dbg !806
  store ptr %incdec.ptr, ptr %__new_finish, align 8, !dbg !806
  %call11 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNK9__gnu_cxx17__normal_iteratorIPP7CounterILi3EESt6vectorIS3_SaIS3_EEE4baseEv(ptr noundef nonnull align 8 dereferenceable(8) %__position) #16, !dbg !807
  %11 = load ptr, ptr %call11, align 8, !dbg !807
  %12 = load ptr, ptr %__old_finish, align 8, !dbg !808
  %13 = load ptr, ptr %__new_finish, align 8, !dbg !809
  %call12 = call noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE19_M_get_Tp_allocatorEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !810
  %call13 = call noundef ptr @_ZNSt6vectorIP7CounterILi3EESaIS2_EE11_S_relocateEPS2_S5_S5_RS3_(ptr noundef %11, ptr noundef %12, ptr noundef %13, ptr noundef nonnull align 1 dereferenceable(1) %call12) #16, !dbg !811
  store ptr %call13, ptr %__new_finish, align 8, !dbg !812
  %14 = load ptr, ptr %__old_start, align 8, !dbg !813
  %_M_impl14 = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !814
  %_M_end_of_storage = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %_M_impl14, i32 0, i32 2, !dbg !815
  %15 = load ptr, ptr %_M_end_of_storage, align 8, !dbg !815
  %16 = load ptr, ptr %__old_start, align 8, !dbg !816
  %sub.ptr.lhs.cast = ptrtoint ptr %15 to i64, !dbg !817
  %sub.ptr.rhs.cast = ptrtoint ptr %16 to i64, !dbg !817
  %sub.ptr.sub = sub i64 %sub.ptr.lhs.cast, %sub.ptr.rhs.cast, !dbg !817
  %sub.ptr.div = sdiv exact i64 %sub.ptr.sub, 8, !dbg !817
  call void @_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE13_M_deallocateEPS2_m(ptr noundef nonnull align 8 dereferenceable(24) %this1, ptr noundef %14, i64 noundef %sub.ptr.div), !dbg !818
  %17 = load ptr, ptr %__new_start, align 8, !dbg !819
  %_M_impl15 = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !820
  %_M_start16 = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %_M_impl15, i32 0, i32 0, !dbg !821
  store ptr %17, ptr %_M_start16, align 8, !dbg !822
  %18 = load ptr, ptr %__new_finish, align 8, !dbg !823
  %_M_impl17 = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !824
  %_M_finish18 = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %_M_impl17, i32 0, i32 1, !dbg !825
  store ptr %18, ptr %_M_finish18, align 8, !dbg !826
  %19 = load ptr, ptr %__new_start, align 8, !dbg !827
  %20 = load i64, ptr %__len, align 8, !dbg !828
  %add.ptr19 = getelementptr inbounds ptr, ptr %19, i64 %20, !dbg !829
  %_M_impl20 = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !830
  %_M_end_of_storage21 = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %_M_impl20, i32 0, i32 2, !dbg !831
  store ptr %add.ptr19, ptr %_M_end_of_storage21, align 8, !dbg !832
  call void @llvm.lifetime.end.p0(i64 8, ptr %__new_finish) #16, !dbg !833
  call void @llvm.lifetime.end.p0(i64 8, ptr %__new_start) #16, !dbg !833
  call void @llvm.lifetime.end.p0(i64 8, ptr %__elems_before) #16, !dbg !833
  call void @llvm.lifetime.end.p0(i64 8, ptr %__old_finish) #16, !dbg !833
  call void @llvm.lifetime.end.p0(i64 8, ptr %__old_start) #16, !dbg !833
  call void @llvm.lifetime.end.p0(i64 8, ptr %__len) #16, !dbg !833
  ret void, !dbg !833
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local ptr @_ZNSt6vectorIP7CounterILi3EESaIS2_EE3endEv(ptr noundef nonnull align 8 dereferenceable(24) %this) #0 comdat align 2 !dbg !834 {
entry:
  %retval = alloca %"class.__gnu_cxx::__normal_iterator", align 8
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !835
  %_M_finish = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %_M_impl, i32 0, i32 1, !dbg !836
  call void @_ZN9__gnu_cxx17__normal_iteratorIPP7CounterILi3EESt6vectorIS3_SaIS3_EEEC2ERKS4_(ptr noundef nonnull align 8 dereferenceable(8) %retval, ptr noundef nonnull align 8 dereferenceable(8) %_M_finish) #16, !dbg !837
  %coerce.dive = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator", ptr %retval, i32 0, i32 0, !dbg !838
  %0 = load ptr, ptr %coerce.dive, align 8, !dbg !838
  ret ptr %0, !dbg !838
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt6vectorIP7CounterILi3EESaIS2_EE4backEv(ptr noundef nonnull align 8 dereferenceable(24) %this) #0 comdat align 2 !dbg !839 {
entry:
  %this.addr = alloca ptr, align 8
  %ref.tmp = alloca %"class.__gnu_cxx::__normal_iterator", align 8
  %ref.tmp2 = alloca %"class.__gnu_cxx::__normal_iterator", align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp) #16, !dbg !840
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp2) #16, !dbg !841
  %call = call ptr @_ZNSt6vectorIP7CounterILi3EESaIS2_EE3endEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !841
  %coerce.dive = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator", ptr %ref.tmp2, i32 0, i32 0, !dbg !841
  store ptr %call, ptr %coerce.dive, align 8, !dbg !841
  %call3 = call ptr @_ZNK9__gnu_cxx17__normal_iteratorIPP7CounterILi3EESt6vectorIS3_SaIS3_EEEmiEl(ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp2, i64 noundef 1) #16, !dbg !842
  %coerce.dive4 = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator", ptr %ref.tmp, i32 0, i32 0, !dbg !842
  store ptr %call3, ptr %coerce.dive4, align 8, !dbg !842
  %call5 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNK9__gnu_cxx17__normal_iteratorIPP7CounterILi3EESt6vectorIS3_SaIS3_EEEdeEv(ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp) #16, !dbg !843
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp2) #16, !dbg !844
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp) #16, !dbg !844
  ret ptr %call5, !dbg !844
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZSt12construct_atIP7CounterILi3EEJS2_EEDTgsnwcvPvLi0E_T_pispclsr3stdE7declvalIT0_EEEEPS4_DpOS5_(ptr noundef %__location, ptr noundef nonnull align 8 dereferenceable(8) %__args) #0 comdat !dbg !845 {
entry:
  %__location.addr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  store ptr %__location, ptr %__location.addr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  %0 = load ptr, ptr %__location.addr, align 8, !dbg !847
  %1 = load ptr, ptr %__args.addr, align 8, !dbg !848
  %2 = load ptr, ptr %1, align 8, !dbg !849
  store ptr %2, ptr %0, align 8, !dbg !850
  ret ptr %0, !dbg !851
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef i64 @_ZNKSt6vectorIP7CounterILi3EESaIS2_EE12_M_check_lenEmPKc(ptr noundef nonnull align 8 dereferenceable(24) %this, i64 noundef %__n, ptr noundef %__s) #2 comdat align 2 !dbg !852 {
entry:
  %this.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  %__s.addr = alloca ptr, align 8
  %__len = alloca i64, align 8
  %ref.tmp = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  store ptr %__s, ptr %__s.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef i64 @_ZNKSt6vectorIP7CounterILi3EESaIS2_EE8max_sizeEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !853
  %call2 = call noundef i64 @_ZNKSt6vectorIP7CounterILi3EESaIS2_EE4sizeEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !854
  %sub = sub i64 %call, %call2, !dbg !855
  %0 = load i64, ptr %__n.addr, align 8, !dbg !856
  %cmp = icmp ult i64 %sub, %0, !dbg !857
  br i1 %cmp, label %if.then, label %if.end, !dbg !853

if.then:                                          ; preds = %entry
  %1 = load ptr, ptr %__s.addr, align 8, !dbg !858
  call void @_ZSt20__throw_length_errorPKc(ptr noundef %1) #17, !dbg !859
  unreachable, !dbg !859

if.end:                                           ; preds = %entry
  call void @llvm.lifetime.start.p0(i64 8, ptr %__len) #16, !dbg !860
  %call3 = call noundef i64 @_ZNKSt6vectorIP7CounterILi3EESaIS2_EE4sizeEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !861
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp) #16, !dbg !862
  %call4 = call noundef i64 @_ZNKSt6vectorIP7CounterILi3EESaIS2_EE4sizeEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !862
  store i64 %call4, ptr %ref.tmp, align 8, !dbg !862
  %call5 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZSt3maxImERKT_S2_S2_(ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp, ptr noundef nonnull align 8 dereferenceable(8) %__n.addr), !dbg !863
  %2 = load i64, ptr %call5, align 8, !dbg !863
  %add = add i64 %call3, %2, !dbg !864
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp) #16, !dbg !861
  store i64 %add, ptr %__len, align 8, !dbg !865
  %3 = load i64, ptr %__len, align 8, !dbg !866
  %call6 = call noundef i64 @_ZNKSt6vectorIP7CounterILi3EESaIS2_EE4sizeEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !867
  %cmp7 = icmp ult i64 %3, %call6, !dbg !868
  br i1 %cmp7, label %cond.true, label %lor.lhs.false, !dbg !869

lor.lhs.false:                                    ; preds = %if.end
  %4 = load i64, ptr %__len, align 8, !dbg !870
  %call8 = call noundef i64 @_ZNKSt6vectorIP7CounterILi3EESaIS2_EE8max_sizeEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !871
  %cmp9 = icmp ugt i64 %4, %call8, !dbg !872
  br i1 %cmp9, label %cond.true, label %cond.false, !dbg !873

cond.true:                                        ; preds = %lor.lhs.false, %if.end
  %call10 = call noundef i64 @_ZNKSt6vectorIP7CounterILi3EESaIS2_EE8max_sizeEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !874
  br label %cond.end, !dbg !873

cond.false:                                       ; preds = %lor.lhs.false
  %5 = load i64, ptr %__len, align 8, !dbg !875
  br label %cond.end, !dbg !873

cond.end:                                         ; preds = %cond.false, %cond.true
  %cond = phi i64 [ %call10, %cond.true ], [ %5, %cond.false ], !dbg !873
  call void @llvm.lifetime.end.p0(i64 8, ptr %__len) #16, !dbg !876
  ret i64 %cond, !dbg !877
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZN9__gnu_cxxmiIPP7CounterILi3EESt6vectorIS3_SaIS3_EEEENS_17__normal_iteratorIT_T0_E15difference_typeERKSB_SE_(ptr noundef nonnull align 8 dereferenceable(8) %__lhs, ptr noundef nonnull align 8 dereferenceable(8) %__rhs) #0 comdat !dbg !878 {
entry:
  %__lhs.addr = alloca ptr, align 8
  %__rhs.addr = alloca ptr, align 8
  store ptr %__lhs, ptr %__lhs.addr, align 8
  store ptr %__rhs, ptr %__rhs.addr, align 8
  %0 = load ptr, ptr %__lhs.addr, align 8, !dbg !880
  %call = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNK9__gnu_cxx17__normal_iteratorIPP7CounterILi3EESt6vectorIS3_SaIS3_EEE4baseEv(ptr noundef nonnull align 8 dereferenceable(8) %0) #16, !dbg !881
  %1 = load ptr, ptr %call, align 8, !dbg !881
  %2 = load ptr, ptr %__rhs.addr, align 8, !dbg !882
  %call1 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNK9__gnu_cxx17__normal_iteratorIPP7CounterILi3EESt6vectorIS3_SaIS3_EEE4baseEv(ptr noundef nonnull align 8 dereferenceable(8) %2) #16, !dbg !883
  %3 = load ptr, ptr %call1, align 8, !dbg !883
  %sub.ptr.lhs.cast = ptrtoint ptr %1 to i64, !dbg !884
  %sub.ptr.rhs.cast = ptrtoint ptr %3 to i64, !dbg !884
  %sub.ptr.sub = sub i64 %sub.ptr.lhs.cast, %sub.ptr.rhs.cast, !dbg !884
  %sub.ptr.div = sdiv exact i64 %sub.ptr.sub, 8, !dbg !884
  ret i64 %sub.ptr.div, !dbg !885
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local ptr @_ZNSt6vectorIP7CounterILi3EESaIS2_EE5beginEv(ptr noundef nonnull align 8 dereferenceable(24) %this) #0 comdat align 2 !dbg !886 {
entry:
  %retval = alloca %"class.__gnu_cxx::__normal_iterator", align 8
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !887
  %_M_start = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %_M_impl, i32 0, i32 0, !dbg !888
  call void @_ZN9__gnu_cxx17__normal_iteratorIPP7CounterILi3EESt6vectorIS3_SaIS3_EEEC2ERKS4_(ptr noundef nonnull align 8 dereferenceable(8) %retval, ptr noundef nonnull align 8 dereferenceable(8) %_M_start) #16, !dbg !889
  %coerce.dive = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator", ptr %retval, i32 0, i32 0, !dbg !890
  %0 = load ptr, ptr %coerce.dive, align 8, !dbg !890
  ret ptr %0, !dbg !890
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE11_M_allocateEm(ptr noundef nonnull align 8 dereferenceable(24) %this, i64 noundef %__n) #2 comdat align 2 !dbg !891 {
entry:
  %this.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load i64, ptr %__n.addr, align 8, !dbg !892
  %cmp = icmp ne i64 %0, 0, !dbg !893
  br i1 %cmp, label %cond.true, label %cond.false, !dbg !892

cond.true:                                        ; preds = %entry
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !894
  %1 = load i64, ptr %__n.addr, align 8, !dbg !895
  %call = call noundef ptr @_ZNSt16allocator_traitsISaIP7CounterILi3EEEE8allocateERS3_m(ptr noundef nonnull align 1 dereferenceable(1) %_M_impl, i64 noundef %1), !dbg !896
  br label %cond.end, !dbg !892

cond.false:                                       ; preds = %entry
  br label %cond.end, !dbg !892

cond.end:                                         ; preds = %cond.false, %cond.true
  %cond = phi ptr [ %call, %cond.true ], [ null, %cond.false ], !dbg !892
  ret ptr %cond, !dbg !897
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt6vectorIP7CounterILi3EESaIS2_EE11_S_relocateEPS2_S5_S5_RS3_(ptr noundef %__first, ptr noundef %__last, ptr noundef %__result, ptr noundef nonnull align 1 dereferenceable(1) %__alloc) #0 comdat align 2 !dbg !898 {
entry:
  %__first.addr = alloca ptr, align 8
  %__last.addr = alloca ptr, align 8
  %__result.addr = alloca ptr, align 8
  %__alloc.addr = alloca ptr, align 8
  store ptr %__first, ptr %__first.addr, align 8
  store ptr %__last, ptr %__last.addr, align 8
  store ptr %__result, ptr %__result.addr, align 8
  store ptr %__alloc, ptr %__alloc.addr, align 8
  %0 = load ptr, ptr %__first.addr, align 8, !dbg !899
  %1 = load ptr, ptr %__last.addr, align 8, !dbg !900
  %2 = load ptr, ptr %__result.addr, align 8, !dbg !901
  %3 = load ptr, ptr %__alloc.addr, align 8, !dbg !902
  %call = call noundef ptr @_ZSt12__relocate_aIPP7CounterILi3EES3_SaIS2_EET0_T_S6_S5_RT1_(ptr noundef %0, ptr noundef %1, ptr noundef %2, ptr noundef nonnull align 1 dereferenceable(1) %3) #16, !dbg !903
  ret ptr %call, !dbg !904
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(8) ptr @_ZNK9__gnu_cxx17__normal_iteratorIPP7CounterILi3EESt6vectorIS3_SaIS3_EEE4baseEv(ptr noundef nonnull align 8 dereferenceable(8) %this) #0 comdat align 2 !dbg !905 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_current = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator", ptr %this1, i32 0, i32 0, !dbg !906
  ret ptr %_M_current, !dbg !907
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE19_M_get_Tp_allocatorEv(ptr noundef nonnull align 8 dereferenceable(24) %this) #0 comdat align 2 !dbg !908 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !909
  ret ptr %_M_impl, !dbg !910
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE13_M_deallocateEPS2_m(ptr noundef nonnull align 8 dereferenceable(24) %this, ptr noundef %__p, i64 noundef %__n) #2 comdat align 2 !dbg !911 {
entry:
  %this.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !912
  %tobool = icmp ne ptr %0, null, !dbg !912
  br i1 %tobool, label %if.then, label %if.end, !dbg !912

if.then:                                          ; preds = %entry
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !913
  %1 = load ptr, ptr %__p.addr, align 8, !dbg !914
  %2 = load i64, ptr %__n.addr, align 8, !dbg !915
  call void @_ZNSt16allocator_traitsISaIP7CounterILi3EEEE10deallocateERS3_PS2_m(ptr noundef nonnull align 1 dereferenceable(1) %_M_impl, ptr noundef %1, i64 noundef %2), !dbg !916
  br label %if.end, !dbg !916

if.end:                                           ; preds = %if.then, %entry
  ret void, !dbg !917
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZNKSt6vectorIP7CounterILi3EESaIS2_EE8max_sizeEv(ptr noundef nonnull align 8 dereferenceable(24) %this) #0 comdat align 2 !dbg !918 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef nonnull align 1 dereferenceable(1) ptr @_ZNKSt12_Vector_baseIP7CounterILi3EESaIS2_EE19_M_get_Tp_allocatorEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !919
  %call2 = call noundef i64 @_ZNSt6vectorIP7CounterILi3EESaIS2_EE11_S_max_sizeERKS3_(ptr noundef nonnull align 1 dereferenceable(1) %call) #16, !dbg !920
  ret i64 %call2, !dbg !921
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZNKSt6vectorIP7CounterILi3EESaIS2_EE4sizeEv(ptr noundef nonnull align 8 dereferenceable(24) %this) #0 comdat align 2 !dbg !922 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !923
  %_M_finish = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %_M_impl, i32 0, i32 1, !dbg !924
  %0 = load ptr, ptr %_M_finish, align 8, !dbg !924
  %_M_impl2 = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !925
  %_M_start = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %_M_impl2, i32 0, i32 0, !dbg !926
  %1 = load ptr, ptr %_M_start, align 8, !dbg !926
  %sub.ptr.lhs.cast = ptrtoint ptr %0 to i64, !dbg !927
  %sub.ptr.rhs.cast = ptrtoint ptr %1 to i64, !dbg !927
  %sub.ptr.sub = sub i64 %sub.ptr.lhs.cast, %sub.ptr.rhs.cast, !dbg !927
  %sub.ptr.div = sdiv exact i64 %sub.ptr.sub, 8, !dbg !927
  ret i64 %sub.ptr.div, !dbg !928
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(8) ptr @_ZSt3maxImERKT_S2_S2_(ptr noundef nonnull align 8 dereferenceable(8) %__a, ptr noundef nonnull align 8 dereferenceable(8) %__b) #0 comdat !dbg !929 {
entry:
  %retval = alloca ptr, align 8
  %__a.addr = alloca ptr, align 8
  %__b.addr = alloca ptr, align 8
  store ptr %__a, ptr %__a.addr, align 8
  store ptr %__b, ptr %__b.addr, align 8
  %0 = load ptr, ptr %__a.addr, align 8, !dbg !931
  %1 = load i64, ptr %0, align 8, !dbg !931
  %2 = load ptr, ptr %__b.addr, align 8, !dbg !932
  %3 = load i64, ptr %2, align 8, !dbg !932
  %cmp = icmp ult i64 %1, %3, !dbg !933
  br i1 %cmp, label %if.then, label %if.end, !dbg !931

if.then:                                          ; preds = %entry
  %4 = load ptr, ptr %__b.addr, align 8, !dbg !934
  store ptr %4, ptr %retval, align 8, !dbg !935
  br label %return, !dbg !935

if.end:                                           ; preds = %entry
  %5 = load ptr, ptr %__a.addr, align 8, !dbg !936
  store ptr %5, ptr %retval, align 8, !dbg !937
  br label %return, !dbg !937

return:                                           ; preds = %if.end, %if.then
  %6 = load ptr, ptr %retval, align 8, !dbg !938
  ret ptr %6, !dbg !938
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZNSt6vectorIP7CounterILi3EESaIS2_EE11_S_max_sizeERKS3_(ptr noundef nonnull align 1 dereferenceable(1) %__a) #0 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !939 {
entry:
  %__a.addr = alloca ptr, align 8
  %__diffmax = alloca i64, align 8
  %__allocmax = alloca i64, align 8
  store ptr %__a, ptr %__a.addr, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %__diffmax) #16, !dbg !940
  store i64 1152921504606846975, ptr %__diffmax, align 8, !dbg !941
  call void @llvm.lifetime.start.p0(i64 8, ptr %__allocmax) #16, !dbg !942
  %0 = load ptr, ptr %__a.addr, align 8, !dbg !943
  %call = call noundef i64 @_ZNSt16allocator_traitsISaIP7CounterILi3EEEE8max_sizeERKS3_(ptr noundef nonnull align 1 dereferenceable(1) %0) #16, !dbg !944
  store i64 %call, ptr %__allocmax, align 8, !dbg !945
  %call1 = invoke noundef nonnull align 8 dereferenceable(8) ptr @_ZSt3minImERKT_S2_S2_(ptr noundef nonnull align 8 dereferenceable(8) %__diffmax, ptr noundef nonnull align 8 dereferenceable(8) %__allocmax)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !946

invoke.cont:                                      ; preds = %entry
  %1 = load i64, ptr %call1, align 8, !dbg !946
  call void @llvm.lifetime.end.p0(i64 8, ptr %__allocmax) #16, !dbg !947
  call void @llvm.lifetime.end.p0(i64 8, ptr %__diffmax) #16, !dbg !947
  ret i64 %1, !dbg !948

terminate.lpad:                                   ; preds = %entry
  %2 = landingpad { ptr, i32 }
          catch ptr null, !dbg !946
  %3 = extractvalue { ptr, i32 } %2, 0, !dbg !946
  call void @__clang_call_terminate(ptr %3) #20, !dbg !946
  unreachable, !dbg !946
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 1 dereferenceable(1) ptr @_ZNKSt12_Vector_baseIP7CounterILi3EESaIS2_EE19_M_get_Tp_allocatorEv(ptr noundef nonnull align 8 dereferenceable(24) %this) #0 comdat align 2 !dbg !949 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !950
  ret ptr %_M_impl, !dbg !951
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZNSt16allocator_traitsISaIP7CounterILi3EEEE8max_sizeERKS3_(ptr noundef nonnull align 1 dereferenceable(1) %__a) #9 comdat align 2 !dbg !952 {
entry:
  %__a.addr = alloca ptr, align 8
  store ptr %__a, ptr %__a.addr, align 8
  ret i64 2305843009213693951, !dbg !953
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(8) ptr @_ZSt3minImERKT_S2_S2_(ptr noundef nonnull align 8 dereferenceable(8) %__a, ptr noundef nonnull align 8 dereferenceable(8) %__b) #0 comdat !dbg !954 {
entry:
  %retval = alloca ptr, align 8
  %__a.addr = alloca ptr, align 8
  %__b.addr = alloca ptr, align 8
  store ptr %__a, ptr %__a.addr, align 8
  store ptr %__b, ptr %__b.addr, align 8
  %0 = load ptr, ptr %__b.addr, align 8, !dbg !955
  %1 = load i64, ptr %0, align 8, !dbg !955
  %2 = load ptr, ptr %__a.addr, align 8, !dbg !956
  %3 = load i64, ptr %2, align 8, !dbg !956
  %cmp = icmp ult i64 %1, %3, !dbg !957
  br i1 %cmp, label %if.then, label %if.end, !dbg !955

if.then:                                          ; preds = %entry
  %4 = load ptr, ptr %__b.addr, align 8, !dbg !958
  store ptr %4, ptr %retval, align 8, !dbg !959
  br label %return, !dbg !959

if.end:                                           ; preds = %entry
  %5 = load ptr, ptr %__a.addr, align 8, !dbg !960
  store ptr %5, ptr %retval, align 8, !dbg !961
  br label %return, !dbg !961

return:                                           ; preds = %if.end, %if.then
  %6 = load ptr, ptr %retval, align 8, !dbg !962
  ret ptr %6, !dbg !962
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN9__gnu_cxx17__normal_iteratorIPP7CounterILi3EESt6vectorIS3_SaIS3_EEEC2ERKS4_(ptr noundef nonnull align 8 dereferenceable(8) %this, ptr noundef nonnull align 8 dereferenceable(8) %__i) unnamed_addr #0 comdat align 2 !dbg !963 {
entry:
  %this.addr = alloca ptr, align 8
  %__i.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__i, ptr %__i.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_current = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator", ptr %this1, i32 0, i32 0, !dbg !964
  %0 = load ptr, ptr %__i.addr, align 8, !dbg !965
  %1 = load ptr, ptr %0, align 8, !dbg !965
  store ptr %1, ptr %_M_current, align 8, !dbg !964
  ret void, !dbg !966
}

; Function Attrs: alwaysinline mustprogress uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt16allocator_traitsISaIP7CounterILi3EEEE8allocateERS3_m(ptr noundef nonnull align 1 dereferenceable(1) %__a, i64 noundef %__n) #12 comdat align 2 !dbg !967 {
entry:
  %__a.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %__a, ptr %__a.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %0 = load ptr, ptr %__a.addr, align 8, !dbg !968
  %1 = load i64, ptr %__n.addr, align 8, !dbg !969
  %call = call noundef ptr @_ZNSaIP7CounterILi3EEE8allocateEm(ptr noundef nonnull align 1 dereferenceable(1) %0, i64 noundef %1), !dbg !970
  ret ptr %call, !dbg !971
}

; Function Attrs: alwaysinline mustprogress uwtable
define linkonce_odr dso_local noundef ptr @_ZNSaIP7CounterILi3EEE8allocateEm(ptr noundef nonnull align 1 dereferenceable(1) %this, i64 noundef %__n) #12 comdat align 2 !dbg !972 {
entry:
  %this.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load i64, ptr %__n.addr, align 8, !dbg !973
  %call = call noundef ptr @_ZNSt15__new_allocatorIP7CounterILi3EEE8allocateEmPKv(ptr noundef nonnull align 1 dereferenceable(1) %this1, i64 noundef %0, ptr noundef null), !dbg !974
  ret ptr %call, !dbg !975
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt15__new_allocatorIP7CounterILi3EEE8allocateEmPKv(ptr noundef nonnull align 1 dereferenceable(1) %this, i64 noundef %__n, ptr noundef %0) #2 comdat align 2 !dbg !976 {
entry:
  %this.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  %.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  store ptr %0, ptr %.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %1 = load i64, ptr %__n.addr, align 8, !dbg !977
  %call = call noundef i64 @_ZNKSt15__new_allocatorIP7CounterILi3EEE11_M_max_sizeEv(ptr noundef nonnull align 1 dereferenceable(1) %this1) #16, !dbg !978
  %cmp = icmp ugt i64 %1, %call, !dbg !979
  br i1 %cmp, label %if.then, label %if.end4, !dbg !980

if.then:                                          ; preds = %entry
  %2 = load i64, ptr %__n.addr, align 8, !dbg !981
  %cmp2 = icmp ugt i64 %2, 2305843009213693951, !dbg !982
  br i1 %cmp2, label %if.then3, label %if.end, !dbg !981

if.then3:                                         ; preds = %if.then
  call void @_ZSt28__throw_bad_array_new_lengthv() #17, !dbg !983
  unreachable, !dbg !983

if.end:                                           ; preds = %if.then
  call void @_ZSt17__throw_bad_allocv() #17, !dbg !984
  unreachable, !dbg !984

if.end4:                                          ; preds = %entry
  %3 = load i64, ptr %__n.addr, align 8, !dbg !985
  %mul = mul i64 %3, 8, !dbg !986
  %call5 = call noalias noundef nonnull ptr @_Znwm(i64 noundef %mul) #18, !dbg !987
  ret ptr %call5, !dbg !988
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZNKSt15__new_allocatorIP7CounterILi3EEE11_M_max_sizeEv(ptr noundef nonnull align 1 dereferenceable(1) %this) #9 comdat align 2 !dbg !989 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  ret i64 1152921504606846975, !dbg !990
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZSt12__relocate_aIPP7CounterILi3EES3_SaIS2_EET0_T_S6_S5_RT1_(ptr noundef %__first, ptr noundef %__last, ptr noundef %__result, ptr noundef nonnull align 1 dereferenceable(1) %__alloc) #0 comdat !dbg !991 {
entry:
  %__first.addr = alloca ptr, align 8
  %__last.addr = alloca ptr, align 8
  %__result.addr = alloca ptr, align 8
  %__alloc.addr = alloca ptr, align 8
  store ptr %__first, ptr %__first.addr, align 8
  store ptr %__last, ptr %__last.addr, align 8
  store ptr %__result, ptr %__result.addr, align 8
  store ptr %__alloc, ptr %__alloc.addr, align 8
  %0 = load ptr, ptr %__first.addr, align 8, !dbg !993
  %call = call noundef ptr @_ZSt12__niter_baseIPP7CounterILi3EEET_S4_(ptr noundef %0) #16, !dbg !994
  %1 = load ptr, ptr %__last.addr, align 8, !dbg !995
  %call1 = call noundef ptr @_ZSt12__niter_baseIPP7CounterILi3EEET_S4_(ptr noundef %1) #16, !dbg !996
  %2 = load ptr, ptr %__result.addr, align 8, !dbg !997
  %call2 = call noundef ptr @_ZSt12__niter_baseIPP7CounterILi3EEET_S4_(ptr noundef %2) #16, !dbg !998
  %3 = load ptr, ptr %__alloc.addr, align 8, !dbg !999
  %call3 = call noundef ptr @_ZSt14__relocate_a_1IP7CounterILi3EES2_ENSt9enable_ifIXsr3std24__is_bitwise_relocatableIT_EE5valueEPS4_E4typeES5_S5_S5_RSaIT0_E(ptr noundef %call, ptr noundef %call1, ptr noundef %call2, ptr noundef nonnull align 1 dereferenceable(1) %3) #16, !dbg !1000
  ret ptr %call3, !dbg !1001
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZSt14__relocate_a_1IP7CounterILi3EES2_ENSt9enable_ifIXsr3std24__is_bitwise_relocatableIT_EE5valueEPS4_E4typeES5_S5_S5_RSaIT0_E(ptr noundef %__first, ptr noundef %__last, ptr noundef %__result, ptr noundef nonnull align 1 dereferenceable(1) %__alloc) #0 comdat !dbg !1002 {
entry:
  %__first.addr = alloca ptr, align 8
  %__last.addr = alloca ptr, align 8
  %__result.addr = alloca ptr, align 8
  %__alloc.addr = alloca ptr, align 8
  %__count = alloca i64, align 8
  store ptr %__first, ptr %__first.addr, align 8
  store ptr %__last, ptr %__last.addr, align 8
  store ptr %__result, ptr %__result.addr, align 8
  store ptr %__alloc, ptr %__alloc.addr, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %__count) #16, !dbg !1003
  %0 = load ptr, ptr %__last.addr, align 8, !dbg !1004
  %1 = load ptr, ptr %__first.addr, align 8, !dbg !1005
  %sub.ptr.lhs.cast = ptrtoint ptr %0 to i64, !dbg !1006
  %sub.ptr.rhs.cast = ptrtoint ptr %1 to i64, !dbg !1006
  %sub.ptr.sub = sub i64 %sub.ptr.lhs.cast, %sub.ptr.rhs.cast, !dbg !1006
  %sub.ptr.div = sdiv exact i64 %sub.ptr.sub, 8, !dbg !1006
  store i64 %sub.ptr.div, ptr %__count, align 8, !dbg !1007
  %2 = load i64, ptr %__count, align 8, !dbg !1008
  %cmp = icmp sgt i64 %2, 0, !dbg !1009
  br i1 %cmp, label %if.then, label %if.end, !dbg !1008

if.then:                                          ; preds = %entry
  %3 = load ptr, ptr %__result.addr, align 8, !dbg !1010
  %4 = load ptr, ptr %__first.addr, align 8, !dbg !1011
  %5 = load i64, ptr %__count, align 8, !dbg !1012
  %mul = mul i64 %5, 8, !dbg !1013
  call void @llvm.memmove.p0.p0.i64(ptr align 8 %3, ptr align 8 %4, i64 %mul, i1 false), !dbg !1014
  br label %if.end, !dbg !1015

if.end:                                           ; preds = %if.then, %entry
  %6 = load ptr, ptr %__result.addr, align 8, !dbg !1016
  %7 = load i64, ptr %__count, align 8, !dbg !1017
  %add.ptr = getelementptr inbounds ptr, ptr %6, i64 %7, !dbg !1018
  call void @llvm.lifetime.end.p0(i64 8, ptr %__count) #16, !dbg !1019
  ret ptr %add.ptr, !dbg !1020
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZSt12__niter_baseIPP7CounterILi3EEET_S4_(ptr noundef %__it) #0 comdat !dbg !1021 {
entry:
  %__it.addr = alloca ptr, align 8
  store ptr %__it, ptr %__it.addr, align 8
  %0 = load ptr, ptr %__it.addr, align 8, !dbg !1022
  ret ptr %0, !dbg !1023
}

; Function Attrs: nocallback nofree nounwind willreturn memory(argmem: readwrite)
declare void @llvm.memmove.p0.p0.i64(ptr nocapture writeonly, ptr nocapture readonly, i64, i1 immarg) #11

; Function Attrs: alwaysinline mustprogress uwtable
define linkonce_odr dso_local void @_ZNSt16allocator_traitsISaIP7CounterILi3EEEE10deallocateERS3_PS2_m(ptr noundef nonnull align 1 dereferenceable(1) %__a, ptr noundef %__p, i64 noundef %__n) #12 comdat align 2 !dbg !1024 {
entry:
  %__a.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %__a, ptr %__a.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %0 = load ptr, ptr %__a.addr, align 8, !dbg !1025
  %1 = load ptr, ptr %__p.addr, align 8, !dbg !1026
  %2 = load i64, ptr %__n.addr, align 8, !dbg !1027
  call void @_ZNSaIP7CounterILi3EEE10deallocateEPS1_m(ptr noundef nonnull align 1 dereferenceable(1) %0, ptr noundef %1, i64 noundef %2), !dbg !1028
  ret void, !dbg !1029
}

; Function Attrs: alwaysinline mustprogress uwtable
define linkonce_odr dso_local void @_ZNSaIP7CounterILi3EEE10deallocateEPS1_m(ptr noundef nonnull align 1 dereferenceable(1) %this, ptr noundef %__p, i64 noundef %__n) #12 comdat align 2 !dbg !1030 {
entry:
  %this.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !1031
  %1 = load i64, ptr %__n.addr, align 8, !dbg !1032
  call void @_ZNSt15__new_allocatorIP7CounterILi3EEE10deallocateEPS2_m(ptr noundef nonnull align 1 dereferenceable(1) %this1, ptr noundef %0, i64 noundef %1), !dbg !1033
  ret void, !dbg !1034
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt15__new_allocatorIP7CounterILi3EEE10deallocateEPS2_m(ptr noundef nonnull align 1 dereferenceable(1) %this, ptr noundef %__p, i64 noundef %__n) #0 comdat align 2 !dbg !1035 {
entry:
  %this.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !1036
  call void @_ZdlPv(ptr noundef %0) #21, !dbg !1037
  ret void, !dbg !1038
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local ptr @_ZNK9__gnu_cxx17__normal_iteratorIPP7CounterILi3EESt6vectorIS3_SaIS3_EEEmiEl(ptr noundef nonnull align 8 dereferenceable(8) %this, i64 noundef %__n) #0 comdat align 2 !dbg !1039 {
entry:
  %retval = alloca %"class.__gnu_cxx::__normal_iterator", align 8
  %this.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  %ref.tmp = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp) #16, !dbg !1040
  %_M_current = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator", ptr %this1, i32 0, i32 0, !dbg !1040
  %0 = load ptr, ptr %_M_current, align 8, !dbg !1040
  %1 = load i64, ptr %__n.addr, align 8, !dbg !1041
  %idx.neg = sub i64 0, %1, !dbg !1042
  %add.ptr = getelementptr inbounds ptr, ptr %0, i64 %idx.neg, !dbg !1042
  store ptr %add.ptr, ptr %ref.tmp, align 8, !dbg !1040
  call void @_ZN9__gnu_cxx17__normal_iteratorIPP7CounterILi3EESt6vectorIS3_SaIS3_EEEC2ERKS4_(ptr noundef nonnull align 8 dereferenceable(8) %retval, ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp) #16, !dbg !1043
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp) #16, !dbg !1044
  %coerce.dive = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator", ptr %retval, i32 0, i32 0, !dbg !1044
  %2 = load ptr, ptr %coerce.dive, align 8, !dbg !1044
  ret ptr %2, !dbg !1044
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(8) ptr @_ZNK9__gnu_cxx17__normal_iteratorIPP7CounterILi3EESt6vectorIS3_SaIS3_EEEdeEv(ptr noundef nonnull align 8 dereferenceable(8) %this) #0 comdat align 2 !dbg !1045 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_current = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator", ptr %this1, i32 0, i32 0, !dbg !1046
  %0 = load ptr, ptr %_M_current, align 8, !dbg !1046
  ret ptr %0, !dbg !1047
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt6vectorIPiSaIS0_EE12emplace_backIJS0_EEERS0_DpOT_(ptr noundef nonnull align 8 dereferenceable(24) %this, ptr noundef nonnull align 8 dereferenceable(8) %__args) #2 comdat align 2 !dbg !1048 {
entry:
  %this.addr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  %agg.tmp = alloca %"class.__gnu_cxx::__normal_iterator.27", align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1049
  %_M_finish = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %_M_impl, i32 0, i32 1, !dbg !1050
  %0 = load ptr, ptr %_M_finish, align 8, !dbg !1050
  %_M_impl2 = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1051
  %_M_end_of_storage = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %_M_impl2, i32 0, i32 2, !dbg !1052
  %1 = load ptr, ptr %_M_end_of_storage, align 8, !dbg !1052
  %cmp = icmp ne ptr %0, %1, !dbg !1053
  br i1 %cmp, label %if.then, label %if.else, !dbg !1054

if.then:                                          ; preds = %entry
  %_M_impl3 = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1055
  %_M_impl4 = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1056
  %_M_finish5 = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %_M_impl4, i32 0, i32 1, !dbg !1057
  %2 = load ptr, ptr %_M_finish5, align 8, !dbg !1057
  %3 = load ptr, ptr %__args.addr, align 8, !dbg !1058
  call void @_ZNSt16allocator_traitsISaIPiEE9constructIS0_JS0_EEEvRS1_PT_DpOT0_(ptr noundef nonnull align 1 dereferenceable(1) %_M_impl3, ptr noundef %2, ptr noundef nonnull align 8 dereferenceable(8) %3) #16, !dbg !1059
  %_M_impl6 = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1060
  %_M_finish7 = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %_M_impl6, i32 0, i32 1, !dbg !1061
  %4 = load ptr, ptr %_M_finish7, align 8, !dbg !1062
  %incdec.ptr = getelementptr inbounds ptr, ptr %4, i32 1, !dbg !1062
  store ptr %incdec.ptr, ptr %_M_finish7, align 8, !dbg !1062
  br label %if.end, !dbg !1063

if.else:                                          ; preds = %entry
  %call = call ptr @_ZNSt6vectorIPiSaIS0_EE3endEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !1064
  %coerce.dive = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator.27", ptr %agg.tmp, i32 0, i32 0, !dbg !1064
  store ptr %call, ptr %coerce.dive, align 8, !dbg !1064
  %5 = load ptr, ptr %__args.addr, align 8, !dbg !1065
  %coerce.dive8 = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator.27", ptr %agg.tmp, i32 0, i32 0, !dbg !1066
  %6 = load ptr, ptr %coerce.dive8, align 8, !dbg !1066
  call void @_ZNSt6vectorIPiSaIS0_EE17_M_realloc_insertIJS0_EEEvN9__gnu_cxx17__normal_iteratorIPS0_S2_EEDpOT_(ptr noundef nonnull align 8 dereferenceable(24) %this1, ptr %6, ptr noundef nonnull align 8 dereferenceable(8) %5), !dbg !1066
  br label %if.end

if.end:                                           ; preds = %if.else, %if.then
  %call9 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt6vectorIPiSaIS0_EE4backEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !1067
  ret ptr %call9, !dbg !1068
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local void @_ZNSt16allocator_traitsISaIPiEE9constructIS0_JS0_EEEvRS1_PT_DpOT0_(ptr noundef nonnull align 1 dereferenceable(1) %__a, ptr noundef %__p, ptr noundef nonnull align 8 dereferenceable(8) %__args) #9 comdat align 2 !dbg !1069 {
entry:
  %__a.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  store ptr %__a, ptr %__a.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !1070
  %1 = load ptr, ptr %__args.addr, align 8, !dbg !1071
  %call = call noundef ptr @_ZSt12construct_atIPiJS0_EEDTgsnwcvPvLi0E_T_pispclsr3stdE7declvalIT0_EEEEPS2_DpOS3_(ptr noundef %0, ptr noundef nonnull align 8 dereferenceable(8) %1) #16, !dbg !1072
  ret void, !dbg !1073
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNSt6vectorIPiSaIS0_EE17_M_realloc_insertIJS0_EEEvN9__gnu_cxx17__normal_iteratorIPS0_S2_EEDpOT_(ptr noundef nonnull align 8 dereferenceable(24) %this, ptr %__position.coerce, ptr noundef nonnull align 8 dereferenceable(8) %__args) #2 comdat align 2 !dbg !1074 {
entry:
  %__position = alloca %"class.__gnu_cxx::__normal_iterator.27", align 8
  %this.addr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  %__len = alloca i64, align 8
  %__old_start = alloca ptr, align 8
  %__old_finish = alloca ptr, align 8
  %__elems_before = alloca i64, align 8
  %ref.tmp = alloca %"class.__gnu_cxx::__normal_iterator.27", align 8
  %__new_start = alloca ptr, align 8
  %__new_finish = alloca ptr, align 8
  %coerce.dive = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator.27", ptr %__position, i32 0, i32 0
  store ptr %__position.coerce, ptr %coerce.dive, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %__len) #16, !dbg !1075
  %call = call noundef i64 @_ZNKSt6vectorIPiSaIS0_EE12_M_check_lenEmPKc(ptr noundef nonnull align 8 dereferenceable(24) %this1, i64 noundef 1, ptr noundef @.str.3), !dbg !1076
  store i64 %call, ptr %__len, align 8, !dbg !1077
  call void @llvm.lifetime.start.p0(i64 8, ptr %__old_start) #16, !dbg !1078
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1079
  %_M_start = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %_M_impl, i32 0, i32 0, !dbg !1080
  %0 = load ptr, ptr %_M_start, align 8, !dbg !1080
  store ptr %0, ptr %__old_start, align 8, !dbg !1081
  call void @llvm.lifetime.start.p0(i64 8, ptr %__old_finish) #16, !dbg !1082
  %_M_impl2 = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1083
  %_M_finish = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %_M_impl2, i32 0, i32 1, !dbg !1084
  %1 = load ptr, ptr %_M_finish, align 8, !dbg !1084
  store ptr %1, ptr %__old_finish, align 8, !dbg !1085
  call void @llvm.lifetime.start.p0(i64 8, ptr %__elems_before) #16, !dbg !1086
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp) #16, !dbg !1087
  %call3 = call ptr @_ZNSt6vectorIPiSaIS0_EE5beginEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !1087
  %coerce.dive4 = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator.27", ptr %ref.tmp, i32 0, i32 0, !dbg !1087
  store ptr %call3, ptr %coerce.dive4, align 8, !dbg !1087
  %call5 = call noundef i64 @_ZN9__gnu_cxxmiIPPiSt6vectorIS1_SaIS1_EEEENS_17__normal_iteratorIT_T0_E15difference_typeERKS9_SC_(ptr noundef nonnull align 8 dereferenceable(8) %__position, ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp) #16, !dbg !1088
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp) #16, !dbg !1089
  store i64 %call5, ptr %__elems_before, align 8, !dbg !1090
  call void @llvm.lifetime.start.p0(i64 8, ptr %__new_start) #16, !dbg !1091
  %2 = load i64, ptr %__len, align 8, !dbg !1092
  %call6 = call noundef ptr @_ZNSt12_Vector_baseIPiSaIS0_EE11_M_allocateEm(ptr noundef nonnull align 8 dereferenceable(24) %this1, i64 noundef %2), !dbg !1093
  store ptr %call6, ptr %__new_start, align 8, !dbg !1094
  call void @llvm.lifetime.start.p0(i64 8, ptr %__new_finish) #16, !dbg !1095
  %3 = load ptr, ptr %__new_start, align 8, !dbg !1096
  store ptr %3, ptr %__new_finish, align 8, !dbg !1097
  %_M_impl7 = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1098
  %4 = load ptr, ptr %__new_start, align 8, !dbg !1099
  %5 = load i64, ptr %__elems_before, align 8, !dbg !1100
  %add.ptr = getelementptr inbounds ptr, ptr %4, i64 %5, !dbg !1101
  %6 = load ptr, ptr %__args.addr, align 8, !dbg !1102
  call void @_ZNSt16allocator_traitsISaIPiEE9constructIS0_JS0_EEEvRS1_PT_DpOT0_(ptr noundef nonnull align 1 dereferenceable(1) %_M_impl7, ptr noundef %add.ptr, ptr noundef nonnull align 8 dereferenceable(8) %6) #16, !dbg !1103
  store ptr null, ptr %__new_finish, align 8, !dbg !1104
  %7 = load ptr, ptr %__old_start, align 8, !dbg !1105
  %call8 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNK9__gnu_cxx17__normal_iteratorIPPiSt6vectorIS1_SaIS1_EEE4baseEv(ptr noundef nonnull align 8 dereferenceable(8) %__position) #16, !dbg !1106
  %8 = load ptr, ptr %call8, align 8, !dbg !1106
  %9 = load ptr, ptr %__new_start, align 8, !dbg !1107
  %call9 = call noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt12_Vector_baseIPiSaIS0_EE19_M_get_Tp_allocatorEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !1108
  %call10 = call noundef ptr @_ZNSt6vectorIPiSaIS0_EE11_S_relocateEPS0_S3_S3_RS1_(ptr noundef %7, ptr noundef %8, ptr noundef %9, ptr noundef nonnull align 1 dereferenceable(1) %call9) #16, !dbg !1109
  store ptr %call10, ptr %__new_finish, align 8, !dbg !1110
  %10 = load ptr, ptr %__new_finish, align 8, !dbg !1111
  %incdec.ptr = getelementptr inbounds ptr, ptr %10, i32 1, !dbg !1111
  store ptr %incdec.ptr, ptr %__new_finish, align 8, !dbg !1111
  %call11 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNK9__gnu_cxx17__normal_iteratorIPPiSt6vectorIS1_SaIS1_EEE4baseEv(ptr noundef nonnull align 8 dereferenceable(8) %__position) #16, !dbg !1112
  %11 = load ptr, ptr %call11, align 8, !dbg !1112
  %12 = load ptr, ptr %__old_finish, align 8, !dbg !1113
  %13 = load ptr, ptr %__new_finish, align 8, !dbg !1114
  %call12 = call noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt12_Vector_baseIPiSaIS0_EE19_M_get_Tp_allocatorEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !1115
  %call13 = call noundef ptr @_ZNSt6vectorIPiSaIS0_EE11_S_relocateEPS0_S3_S3_RS1_(ptr noundef %11, ptr noundef %12, ptr noundef %13, ptr noundef nonnull align 1 dereferenceable(1) %call12) #16, !dbg !1116
  store ptr %call13, ptr %__new_finish, align 8, !dbg !1117
  %14 = load ptr, ptr %__old_start, align 8, !dbg !1118
  %_M_impl14 = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1119
  %_M_end_of_storage = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %_M_impl14, i32 0, i32 2, !dbg !1120
  %15 = load ptr, ptr %_M_end_of_storage, align 8, !dbg !1120
  %16 = load ptr, ptr %__old_start, align 8, !dbg !1121
  %sub.ptr.lhs.cast = ptrtoint ptr %15 to i64, !dbg !1122
  %sub.ptr.rhs.cast = ptrtoint ptr %16 to i64, !dbg !1122
  %sub.ptr.sub = sub i64 %sub.ptr.lhs.cast, %sub.ptr.rhs.cast, !dbg !1122
  %sub.ptr.div = sdiv exact i64 %sub.ptr.sub, 8, !dbg !1122
  call void @_ZNSt12_Vector_baseIPiSaIS0_EE13_M_deallocateEPS0_m(ptr noundef nonnull align 8 dereferenceable(24) %this1, ptr noundef %14, i64 noundef %sub.ptr.div), !dbg !1123
  %17 = load ptr, ptr %__new_start, align 8, !dbg !1124
  %_M_impl15 = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1125
  %_M_start16 = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %_M_impl15, i32 0, i32 0, !dbg !1126
  store ptr %17, ptr %_M_start16, align 8, !dbg !1127
  %18 = load ptr, ptr %__new_finish, align 8, !dbg !1128
  %_M_impl17 = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1129
  %_M_finish18 = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %_M_impl17, i32 0, i32 1, !dbg !1130
  store ptr %18, ptr %_M_finish18, align 8, !dbg !1131
  %19 = load ptr, ptr %__new_start, align 8, !dbg !1132
  %20 = load i64, ptr %__len, align 8, !dbg !1133
  %add.ptr19 = getelementptr inbounds ptr, ptr %19, i64 %20, !dbg !1134
  %_M_impl20 = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1135
  %_M_end_of_storage21 = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %_M_impl20, i32 0, i32 2, !dbg !1136
  store ptr %add.ptr19, ptr %_M_end_of_storage21, align 8, !dbg !1137
  call void @llvm.lifetime.end.p0(i64 8, ptr %__new_finish) #16, !dbg !1138
  call void @llvm.lifetime.end.p0(i64 8, ptr %__new_start) #16, !dbg !1138
  call void @llvm.lifetime.end.p0(i64 8, ptr %__elems_before) #16, !dbg !1138
  call void @llvm.lifetime.end.p0(i64 8, ptr %__old_finish) #16, !dbg !1138
  call void @llvm.lifetime.end.p0(i64 8, ptr %__old_start) #16, !dbg !1138
  call void @llvm.lifetime.end.p0(i64 8, ptr %__len) #16, !dbg !1138
  ret void, !dbg !1138
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local ptr @_ZNSt6vectorIPiSaIS0_EE3endEv(ptr noundef nonnull align 8 dereferenceable(24) %this) #0 comdat align 2 !dbg !1139 {
entry:
  %retval = alloca %"class.__gnu_cxx::__normal_iterator.27", align 8
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1140
  %_M_finish = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %_M_impl, i32 0, i32 1, !dbg !1141
  call void @_ZN9__gnu_cxx17__normal_iteratorIPPiSt6vectorIS1_SaIS1_EEEC2ERKS2_(ptr noundef nonnull align 8 dereferenceable(8) %retval, ptr noundef nonnull align 8 dereferenceable(8) %_M_finish) #16, !dbg !1142
  %coerce.dive = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator.27", ptr %retval, i32 0, i32 0, !dbg !1143
  %0 = load ptr, ptr %coerce.dive, align 8, !dbg !1143
  ret ptr %0, !dbg !1143
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt6vectorIPiSaIS0_EE4backEv(ptr noundef nonnull align 8 dereferenceable(24) %this) #0 comdat align 2 !dbg !1144 {
entry:
  %this.addr = alloca ptr, align 8
  %ref.tmp = alloca %"class.__gnu_cxx::__normal_iterator.27", align 8
  %ref.tmp2 = alloca %"class.__gnu_cxx::__normal_iterator.27", align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp) #16, !dbg !1145
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp2) #16, !dbg !1146
  %call = call ptr @_ZNSt6vectorIPiSaIS0_EE3endEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !1146
  %coerce.dive = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator.27", ptr %ref.tmp2, i32 0, i32 0, !dbg !1146
  store ptr %call, ptr %coerce.dive, align 8, !dbg !1146
  %call3 = call ptr @_ZNK9__gnu_cxx17__normal_iteratorIPPiSt6vectorIS1_SaIS1_EEEmiEl(ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp2, i64 noundef 1) #16, !dbg !1147
  %coerce.dive4 = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator.27", ptr %ref.tmp, i32 0, i32 0, !dbg !1147
  store ptr %call3, ptr %coerce.dive4, align 8, !dbg !1147
  %call5 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNK9__gnu_cxx17__normal_iteratorIPPiSt6vectorIS1_SaIS1_EEEdeEv(ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp) #16, !dbg !1148
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp2) #16, !dbg !1149
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp) #16, !dbg !1149
  ret ptr %call5, !dbg !1149
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZSt12construct_atIPiJS0_EEDTgsnwcvPvLi0E_T_pispclsr3stdE7declvalIT0_EEEEPS2_DpOS3_(ptr noundef %__location, ptr noundef nonnull align 8 dereferenceable(8) %__args) #0 comdat !dbg !1150 {
entry:
  %__location.addr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  store ptr %__location, ptr %__location.addr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  %0 = load ptr, ptr %__location.addr, align 8, !dbg !1151
  %1 = load ptr, ptr %__args.addr, align 8, !dbg !1152
  %2 = load ptr, ptr %1, align 8, !dbg !1153
  store ptr %2, ptr %0, align 8, !dbg !1154
  ret ptr %0, !dbg !1155
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef i64 @_ZNKSt6vectorIPiSaIS0_EE12_M_check_lenEmPKc(ptr noundef nonnull align 8 dereferenceable(24) %this, i64 noundef %__n, ptr noundef %__s) #2 comdat align 2 !dbg !1156 {
entry:
  %this.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  %__s.addr = alloca ptr, align 8
  %__len = alloca i64, align 8
  %ref.tmp = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  store ptr %__s, ptr %__s.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef i64 @_ZNKSt6vectorIPiSaIS0_EE8max_sizeEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !1157
  %call2 = call noundef i64 @_ZNKSt6vectorIPiSaIS0_EE4sizeEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !1158
  %sub = sub i64 %call, %call2, !dbg !1159
  %0 = load i64, ptr %__n.addr, align 8, !dbg !1160
  %cmp = icmp ult i64 %sub, %0, !dbg !1161
  br i1 %cmp, label %if.then, label %if.end, !dbg !1157

if.then:                                          ; preds = %entry
  %1 = load ptr, ptr %__s.addr, align 8, !dbg !1162
  call void @_ZSt20__throw_length_errorPKc(ptr noundef %1) #17, !dbg !1163
  unreachable, !dbg !1163

if.end:                                           ; preds = %entry
  call void @llvm.lifetime.start.p0(i64 8, ptr %__len) #16, !dbg !1164
  %call3 = call noundef i64 @_ZNKSt6vectorIPiSaIS0_EE4sizeEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !1165
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp) #16, !dbg !1166
  %call4 = call noundef i64 @_ZNKSt6vectorIPiSaIS0_EE4sizeEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !1166
  store i64 %call4, ptr %ref.tmp, align 8, !dbg !1166
  %call5 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZSt3maxImERKT_S2_S2_(ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp, ptr noundef nonnull align 8 dereferenceable(8) %__n.addr), !dbg !1167
  %2 = load i64, ptr %call5, align 8, !dbg !1167
  %add = add i64 %call3, %2, !dbg !1168
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp) #16, !dbg !1165
  store i64 %add, ptr %__len, align 8, !dbg !1169
  %3 = load i64, ptr %__len, align 8, !dbg !1170
  %call6 = call noundef i64 @_ZNKSt6vectorIPiSaIS0_EE4sizeEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !1171
  %cmp7 = icmp ult i64 %3, %call6, !dbg !1172
  br i1 %cmp7, label %cond.true, label %lor.lhs.false, !dbg !1173

lor.lhs.false:                                    ; preds = %if.end
  %4 = load i64, ptr %__len, align 8, !dbg !1174
  %call8 = call noundef i64 @_ZNKSt6vectorIPiSaIS0_EE8max_sizeEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !1175
  %cmp9 = icmp ugt i64 %4, %call8, !dbg !1176
  br i1 %cmp9, label %cond.true, label %cond.false, !dbg !1177

cond.true:                                        ; preds = %lor.lhs.false, %if.end
  %call10 = call noundef i64 @_ZNKSt6vectorIPiSaIS0_EE8max_sizeEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !1178
  br label %cond.end, !dbg !1177

cond.false:                                       ; preds = %lor.lhs.false
  %5 = load i64, ptr %__len, align 8, !dbg !1179
  br label %cond.end, !dbg !1177

cond.end:                                         ; preds = %cond.false, %cond.true
  %cond = phi i64 [ %call10, %cond.true ], [ %5, %cond.false ], !dbg !1177
  call void @llvm.lifetime.end.p0(i64 8, ptr %__len) #16, !dbg !1180
  ret i64 %cond, !dbg !1181
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZN9__gnu_cxxmiIPPiSt6vectorIS1_SaIS1_EEEENS_17__normal_iteratorIT_T0_E15difference_typeERKS9_SC_(ptr noundef nonnull align 8 dereferenceable(8) %__lhs, ptr noundef nonnull align 8 dereferenceable(8) %__rhs) #0 comdat !dbg !1182 {
entry:
  %__lhs.addr = alloca ptr, align 8
  %__rhs.addr = alloca ptr, align 8
  store ptr %__lhs, ptr %__lhs.addr, align 8
  store ptr %__rhs, ptr %__rhs.addr, align 8
  %0 = load ptr, ptr %__lhs.addr, align 8, !dbg !1183
  %call = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNK9__gnu_cxx17__normal_iteratorIPPiSt6vectorIS1_SaIS1_EEE4baseEv(ptr noundef nonnull align 8 dereferenceable(8) %0) #16, !dbg !1184
  %1 = load ptr, ptr %call, align 8, !dbg !1184
  %2 = load ptr, ptr %__rhs.addr, align 8, !dbg !1185
  %call1 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNK9__gnu_cxx17__normal_iteratorIPPiSt6vectorIS1_SaIS1_EEE4baseEv(ptr noundef nonnull align 8 dereferenceable(8) %2) #16, !dbg !1186
  %3 = load ptr, ptr %call1, align 8, !dbg !1186
  %sub.ptr.lhs.cast = ptrtoint ptr %1 to i64, !dbg !1187
  %sub.ptr.rhs.cast = ptrtoint ptr %3 to i64, !dbg !1187
  %sub.ptr.sub = sub i64 %sub.ptr.lhs.cast, %sub.ptr.rhs.cast, !dbg !1187
  %sub.ptr.div = sdiv exact i64 %sub.ptr.sub, 8, !dbg !1187
  ret i64 %sub.ptr.div, !dbg !1188
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local ptr @_ZNSt6vectorIPiSaIS0_EE5beginEv(ptr noundef nonnull align 8 dereferenceable(24) %this) #0 comdat align 2 !dbg !1189 {
entry:
  %retval = alloca %"class.__gnu_cxx::__normal_iterator.27", align 8
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1190
  %_M_start = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %_M_impl, i32 0, i32 0, !dbg !1191
  call void @_ZN9__gnu_cxx17__normal_iteratorIPPiSt6vectorIS1_SaIS1_EEEC2ERKS2_(ptr noundef nonnull align 8 dereferenceable(8) %retval, ptr noundef nonnull align 8 dereferenceable(8) %_M_start) #16, !dbg !1192
  %coerce.dive = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator.27", ptr %retval, i32 0, i32 0, !dbg !1193
  %0 = load ptr, ptr %coerce.dive, align 8, !dbg !1193
  ret ptr %0, !dbg !1193
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt12_Vector_baseIPiSaIS0_EE11_M_allocateEm(ptr noundef nonnull align 8 dereferenceable(24) %this, i64 noundef %__n) #2 comdat align 2 !dbg !1194 {
entry:
  %this.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load i64, ptr %__n.addr, align 8, !dbg !1195
  %cmp = icmp ne i64 %0, 0, !dbg !1196
  br i1 %cmp, label %cond.true, label %cond.false, !dbg !1195

cond.true:                                        ; preds = %entry
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1197
  %1 = load i64, ptr %__n.addr, align 8, !dbg !1198
  %call = call noundef ptr @_ZNSt16allocator_traitsISaIPiEE8allocateERS1_m(ptr noundef nonnull align 1 dereferenceable(1) %_M_impl, i64 noundef %1), !dbg !1199
  br label %cond.end, !dbg !1195

cond.false:                                       ; preds = %entry
  br label %cond.end, !dbg !1195

cond.end:                                         ; preds = %cond.false, %cond.true
  %cond = phi ptr [ %call, %cond.true ], [ null, %cond.false ], !dbg !1195
  ret ptr %cond, !dbg !1200
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt6vectorIPiSaIS0_EE11_S_relocateEPS0_S3_S3_RS1_(ptr noundef %__first, ptr noundef %__last, ptr noundef %__result, ptr noundef nonnull align 1 dereferenceable(1) %__alloc) #0 comdat align 2 !dbg !1201 {
entry:
  %__first.addr = alloca ptr, align 8
  %__last.addr = alloca ptr, align 8
  %__result.addr = alloca ptr, align 8
  %__alloc.addr = alloca ptr, align 8
  store ptr %__first, ptr %__first.addr, align 8
  store ptr %__last, ptr %__last.addr, align 8
  store ptr %__result, ptr %__result.addr, align 8
  store ptr %__alloc, ptr %__alloc.addr, align 8
  %0 = load ptr, ptr %__first.addr, align 8, !dbg !1202
  %1 = load ptr, ptr %__last.addr, align 8, !dbg !1203
  %2 = load ptr, ptr %__result.addr, align 8, !dbg !1204
  %3 = load ptr, ptr %__alloc.addr, align 8, !dbg !1205
  %call = call noundef ptr @_ZSt12__relocate_aIPPiS1_SaIS0_EET0_T_S4_S3_RT1_(ptr noundef %0, ptr noundef %1, ptr noundef %2, ptr noundef nonnull align 1 dereferenceable(1) %3) #16, !dbg !1206
  ret ptr %call, !dbg !1207
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(8) ptr @_ZNK9__gnu_cxx17__normal_iteratorIPPiSt6vectorIS1_SaIS1_EEE4baseEv(ptr noundef nonnull align 8 dereferenceable(8) %this) #0 comdat align 2 !dbg !1208 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_current = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator.27", ptr %this1, i32 0, i32 0, !dbg !1209
  ret ptr %_M_current, !dbg !1210
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt12_Vector_baseIPiSaIS0_EE19_M_get_Tp_allocatorEv(ptr noundef nonnull align 8 dereferenceable(24) %this) #0 comdat align 2 !dbg !1211 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1212
  ret ptr %_M_impl, !dbg !1213
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZNSt12_Vector_baseIPiSaIS0_EE13_M_deallocateEPS0_m(ptr noundef nonnull align 8 dereferenceable(24) %this, ptr noundef %__p, i64 noundef %__n) #2 comdat align 2 !dbg !1214 {
entry:
  %this.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !1215
  %tobool = icmp ne ptr %0, null, !dbg !1215
  br i1 %tobool, label %if.then, label %if.end, !dbg !1215

if.then:                                          ; preds = %entry
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1216
  %1 = load ptr, ptr %__p.addr, align 8, !dbg !1217
  %2 = load i64, ptr %__n.addr, align 8, !dbg !1218
  call void @_ZNSt16allocator_traitsISaIPiEE10deallocateERS1_PS0_m(ptr noundef nonnull align 1 dereferenceable(1) %_M_impl, ptr noundef %1, i64 noundef %2), !dbg !1219
  br label %if.end, !dbg !1219

if.end:                                           ; preds = %if.then, %entry
  ret void, !dbg !1220
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZNKSt6vectorIPiSaIS0_EE8max_sizeEv(ptr noundef nonnull align 8 dereferenceable(24) %this) #0 comdat align 2 !dbg !1221 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef nonnull align 1 dereferenceable(1) ptr @_ZNKSt12_Vector_baseIPiSaIS0_EE19_M_get_Tp_allocatorEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !1222
  %call2 = call noundef i64 @_ZNSt6vectorIPiSaIS0_EE11_S_max_sizeERKS1_(ptr noundef nonnull align 1 dereferenceable(1) %call) #16, !dbg !1223
  ret i64 %call2, !dbg !1224
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZNKSt6vectorIPiSaIS0_EE4sizeEv(ptr noundef nonnull align 8 dereferenceable(24) %this) #0 comdat align 2 !dbg !1225 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1226
  %_M_finish = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %_M_impl, i32 0, i32 1, !dbg !1227
  %0 = load ptr, ptr %_M_finish, align 8, !dbg !1227
  %_M_impl2 = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1228
  %_M_start = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %_M_impl2, i32 0, i32 0, !dbg !1229
  %1 = load ptr, ptr %_M_start, align 8, !dbg !1229
  %sub.ptr.lhs.cast = ptrtoint ptr %0 to i64, !dbg !1230
  %sub.ptr.rhs.cast = ptrtoint ptr %1 to i64, !dbg !1230
  %sub.ptr.sub = sub i64 %sub.ptr.lhs.cast, %sub.ptr.rhs.cast, !dbg !1230
  %sub.ptr.div = sdiv exact i64 %sub.ptr.sub, 8, !dbg !1230
  ret i64 %sub.ptr.div, !dbg !1231
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZNSt6vectorIPiSaIS0_EE11_S_max_sizeERKS1_(ptr noundef nonnull align 1 dereferenceable(1) %__a) #0 comdat align 2 !dbg !1232 {
entry:
  %__a.addr = alloca ptr, align 8
  %__diffmax = alloca i64, align 8
  %__allocmax = alloca i64, align 8
  store ptr %__a, ptr %__a.addr, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %__diffmax) #16, !dbg !1233
  store i64 1152921504606846975, ptr %__diffmax, align 8, !dbg !1234
  call void @llvm.lifetime.start.p0(i64 8, ptr %__allocmax) #16, !dbg !1235
  %0 = load ptr, ptr %__a.addr, align 8, !dbg !1236
  %call = call noundef i64 @_ZNSt16allocator_traitsISaIPiEE8max_sizeERKS1_(ptr noundef nonnull align 1 dereferenceable(1) %0) #16, !dbg !1237
  store i64 %call, ptr %__allocmax, align 8, !dbg !1238
  %call1 = call noundef nonnull align 8 dereferenceable(8) ptr @_ZSt3minImERKT_S2_S2_(ptr noundef nonnull align 8 dereferenceable(8) %__diffmax, ptr noundef nonnull align 8 dereferenceable(8) %__allocmax), !dbg !1239
  %1 = load i64, ptr %call1, align 8, !dbg !1239
  call void @llvm.lifetime.end.p0(i64 8, ptr %__allocmax) #16, !dbg !1240
  call void @llvm.lifetime.end.p0(i64 8, ptr %__diffmax) #16, !dbg !1240
  ret i64 %1, !dbg !1241
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 1 dereferenceable(1) ptr @_ZNKSt12_Vector_baseIPiSaIS0_EE19_M_get_Tp_allocatorEv(ptr noundef nonnull align 8 dereferenceable(24) %this) #0 comdat align 2 !dbg !1242 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1243
  ret ptr %_M_impl, !dbg !1244
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZNSt16allocator_traitsISaIPiEE8max_sizeERKS1_(ptr noundef nonnull align 1 dereferenceable(1) %__a) #9 comdat align 2 !dbg !1245 {
entry:
  %__a.addr = alloca ptr, align 8
  store ptr %__a, ptr %__a.addr, align 8
  ret i64 2305843009213693951, !dbg !1246
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN9__gnu_cxx17__normal_iteratorIPPiSt6vectorIS1_SaIS1_EEEC2ERKS2_(ptr noundef nonnull align 8 dereferenceable(8) %this, ptr noundef nonnull align 8 dereferenceable(8) %__i) unnamed_addr #0 comdat align 2 !dbg !1247 {
entry:
  %this.addr = alloca ptr, align 8
  %__i.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__i, ptr %__i.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_current = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator.27", ptr %this1, i32 0, i32 0, !dbg !1248
  %0 = load ptr, ptr %__i.addr, align 8, !dbg !1249
  %1 = load ptr, ptr %0, align 8, !dbg !1249
  store ptr %1, ptr %_M_current, align 8, !dbg !1248
  ret void, !dbg !1250
}

; Function Attrs: alwaysinline mustprogress uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt16allocator_traitsISaIPiEE8allocateERS1_m(ptr noundef nonnull align 1 dereferenceable(1) %__a, i64 noundef %__n) #12 comdat align 2 !dbg !1251 {
entry:
  %__a.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %__a, ptr %__a.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %0 = load ptr, ptr %__a.addr, align 8, !dbg !1252
  %1 = load i64, ptr %__n.addr, align 8, !dbg !1253
  %call = call noundef ptr @_ZNSaIPiE8allocateEm(ptr noundef nonnull align 1 dereferenceable(1) %0, i64 noundef %1), !dbg !1254
  ret ptr %call, !dbg !1255
}

; Function Attrs: alwaysinline mustprogress uwtable
define linkonce_odr dso_local noundef ptr @_ZNSaIPiE8allocateEm(ptr noundef nonnull align 1 dereferenceable(1) %this, i64 noundef %__n) #12 comdat align 2 !dbg !1256 {
entry:
  %this.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load i64, ptr %__n.addr, align 8, !dbg !1257
  %call = call noundef ptr @_ZNSt15__new_allocatorIPiE8allocateEmPKv(ptr noundef nonnull align 1 dereferenceable(1) %this1, i64 noundef %0, ptr noundef null), !dbg !1258
  ret ptr %call, !dbg !1259
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt15__new_allocatorIPiE8allocateEmPKv(ptr noundef nonnull align 1 dereferenceable(1) %this, i64 noundef %__n, ptr noundef %0) #2 comdat align 2 !dbg !1260 {
entry:
  %this.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  %.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  store ptr %0, ptr %.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %1 = load i64, ptr %__n.addr, align 8, !dbg !1261
  %call = call noundef i64 @_ZNKSt15__new_allocatorIPiE11_M_max_sizeEv(ptr noundef nonnull align 1 dereferenceable(1) %this1) #16, !dbg !1262
  %cmp = icmp ugt i64 %1, %call, !dbg !1263
  br i1 %cmp, label %if.then, label %if.end4, !dbg !1264

if.then:                                          ; preds = %entry
  %2 = load i64, ptr %__n.addr, align 8, !dbg !1265
  %cmp2 = icmp ugt i64 %2, 2305843009213693951, !dbg !1266
  br i1 %cmp2, label %if.then3, label %if.end, !dbg !1265

if.then3:                                         ; preds = %if.then
  call void @_ZSt28__throw_bad_array_new_lengthv() #17, !dbg !1267
  unreachable, !dbg !1267

if.end:                                           ; preds = %if.then
  call void @_ZSt17__throw_bad_allocv() #17, !dbg !1268
  unreachable, !dbg !1268

if.end4:                                          ; preds = %entry
  %3 = load i64, ptr %__n.addr, align 8, !dbg !1269
  %mul = mul i64 %3, 8, !dbg !1270
  %call5 = call noalias noundef nonnull ptr @_Znwm(i64 noundef %mul) #18, !dbg !1271
  ret ptr %call5, !dbg !1272
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local noundef i64 @_ZNKSt15__new_allocatorIPiE11_M_max_sizeEv(ptr noundef nonnull align 1 dereferenceable(1) %this) #9 comdat align 2 !dbg !1273 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  ret i64 1152921504606846975, !dbg !1274
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZSt12__relocate_aIPPiS1_SaIS0_EET0_T_S4_S3_RT1_(ptr noundef %__first, ptr noundef %__last, ptr noundef %__result, ptr noundef nonnull align 1 dereferenceable(1) %__alloc) #0 comdat !dbg !1275 {
entry:
  %__first.addr = alloca ptr, align 8
  %__last.addr = alloca ptr, align 8
  %__result.addr = alloca ptr, align 8
  %__alloc.addr = alloca ptr, align 8
  store ptr %__first, ptr %__first.addr, align 8
  store ptr %__last, ptr %__last.addr, align 8
  store ptr %__result, ptr %__result.addr, align 8
  store ptr %__alloc, ptr %__alloc.addr, align 8
  %0 = load ptr, ptr %__first.addr, align 8, !dbg !1276
  %call = call noundef ptr @_ZSt12__niter_baseIPPiET_S2_(ptr noundef %0) #16, !dbg !1277
  %1 = load ptr, ptr %__last.addr, align 8, !dbg !1278
  %call1 = call noundef ptr @_ZSt12__niter_baseIPPiET_S2_(ptr noundef %1) #16, !dbg !1279
  %2 = load ptr, ptr %__result.addr, align 8, !dbg !1280
  %call2 = call noundef ptr @_ZSt12__niter_baseIPPiET_S2_(ptr noundef %2) #16, !dbg !1281
  %3 = load ptr, ptr %__alloc.addr, align 8, !dbg !1282
  %call3 = call noundef ptr @_ZSt14__relocate_a_1IPiS0_ENSt9enable_ifIXsr3std24__is_bitwise_relocatableIT_EE5valueEPS2_E4typeES3_S3_S3_RSaIT0_E(ptr noundef %call, ptr noundef %call1, ptr noundef %call2, ptr noundef nonnull align 1 dereferenceable(1) %3) #16, !dbg !1283
  ret ptr %call3, !dbg !1284
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZSt14__relocate_a_1IPiS0_ENSt9enable_ifIXsr3std24__is_bitwise_relocatableIT_EE5valueEPS2_E4typeES3_S3_S3_RSaIT0_E(ptr noundef %__first, ptr noundef %__last, ptr noundef %__result, ptr noundef nonnull align 1 dereferenceable(1) %__alloc) #0 comdat !dbg !1285 {
entry:
  %__first.addr = alloca ptr, align 8
  %__last.addr = alloca ptr, align 8
  %__result.addr = alloca ptr, align 8
  %__alloc.addr = alloca ptr, align 8
  %__count = alloca i64, align 8
  store ptr %__first, ptr %__first.addr, align 8
  store ptr %__last, ptr %__last.addr, align 8
  store ptr %__result, ptr %__result.addr, align 8
  store ptr %__alloc, ptr %__alloc.addr, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %__count) #16, !dbg !1286
  %0 = load ptr, ptr %__last.addr, align 8, !dbg !1287
  %1 = load ptr, ptr %__first.addr, align 8, !dbg !1288
  %sub.ptr.lhs.cast = ptrtoint ptr %0 to i64, !dbg !1289
  %sub.ptr.rhs.cast = ptrtoint ptr %1 to i64, !dbg !1289
  %sub.ptr.sub = sub i64 %sub.ptr.lhs.cast, %sub.ptr.rhs.cast, !dbg !1289
  %sub.ptr.div = sdiv exact i64 %sub.ptr.sub, 8, !dbg !1289
  store i64 %sub.ptr.div, ptr %__count, align 8, !dbg !1290
  %2 = load i64, ptr %__count, align 8, !dbg !1291
  %cmp = icmp sgt i64 %2, 0, !dbg !1292
  br i1 %cmp, label %if.then, label %if.end, !dbg !1291

if.then:                                          ; preds = %entry
  %3 = load ptr, ptr %__result.addr, align 8, !dbg !1293
  %4 = load ptr, ptr %__first.addr, align 8, !dbg !1294
  %5 = load i64, ptr %__count, align 8, !dbg !1295
  %mul = mul i64 %5, 8, !dbg !1296
  call void @llvm.memmove.p0.p0.i64(ptr align 8 %3, ptr align 8 %4, i64 %mul, i1 false), !dbg !1297
  br label %if.end, !dbg !1298

if.end:                                           ; preds = %if.then, %entry
  %6 = load ptr, ptr %__result.addr, align 8, !dbg !1299
  %7 = load i64, ptr %__count, align 8, !dbg !1300
  %add.ptr = getelementptr inbounds ptr, ptr %6, i64 %7, !dbg !1301
  call void @llvm.lifetime.end.p0(i64 8, ptr %__count) #16, !dbg !1302
  ret ptr %add.ptr, !dbg !1303
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZSt12__niter_baseIPPiET_S2_(ptr noundef %__it) #0 comdat !dbg !1304 {
entry:
  %__it.addr = alloca ptr, align 8
  store ptr %__it, ptr %__it.addr, align 8
  %0 = load ptr, ptr %__it.addr, align 8, !dbg !1305
  ret ptr %0, !dbg !1306
}

; Function Attrs: alwaysinline mustprogress uwtable
define linkonce_odr dso_local void @_ZNSt16allocator_traitsISaIPiEE10deallocateERS1_PS0_m(ptr noundef nonnull align 1 dereferenceable(1) %__a, ptr noundef %__p, i64 noundef %__n) #12 comdat align 2 !dbg !1307 {
entry:
  %__a.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %__a, ptr %__a.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %0 = load ptr, ptr %__a.addr, align 8, !dbg !1308
  %1 = load ptr, ptr %__p.addr, align 8, !dbg !1309
  %2 = load i64, ptr %__n.addr, align 8, !dbg !1310
  call void @_ZNSaIPiE10deallocateEPS_m(ptr noundef nonnull align 1 dereferenceable(1) %0, ptr noundef %1, i64 noundef %2), !dbg !1311
  ret void, !dbg !1312
}

; Function Attrs: alwaysinline mustprogress uwtable
define linkonce_odr dso_local void @_ZNSaIPiE10deallocateEPS_m(ptr noundef nonnull align 1 dereferenceable(1) %this, ptr noundef %__p, i64 noundef %__n) #12 comdat align 2 !dbg !1313 {
entry:
  %this.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !1314
  %1 = load i64, ptr %__n.addr, align 8, !dbg !1315
  call void @_ZNSt15__new_allocatorIPiE10deallocateEPS0_m(ptr noundef nonnull align 1 dereferenceable(1) %this1, ptr noundef %0, i64 noundef %1), !dbg !1316
  ret void, !dbg !1317
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt15__new_allocatorIPiE10deallocateEPS0_m(ptr noundef nonnull align 1 dereferenceable(1) %this, ptr noundef %__p, i64 noundef %__n) #0 comdat align 2 !dbg !1318 {
entry:
  %this.addr = alloca ptr, align 8
  %__p.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__p, ptr %__p.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__p.addr, align 8, !dbg !1319
  call void @_ZdlPv(ptr noundef %0) #21, !dbg !1320
  ret void, !dbg !1321
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local ptr @_ZNK9__gnu_cxx17__normal_iteratorIPPiSt6vectorIS1_SaIS1_EEEmiEl(ptr noundef nonnull align 8 dereferenceable(8) %this, i64 noundef %__n) #0 comdat align 2 !dbg !1322 {
entry:
  %retval = alloca %"class.__gnu_cxx::__normal_iterator.27", align 8
  %this.addr = alloca ptr, align 8
  %__n.addr = alloca i64, align 8
  %ref.tmp = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store i64 %__n, ptr %__n.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %ref.tmp) #16, !dbg !1323
  %_M_current = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator.27", ptr %this1, i32 0, i32 0, !dbg !1323
  %0 = load ptr, ptr %_M_current, align 8, !dbg !1323
  %1 = load i64, ptr %__n.addr, align 8, !dbg !1324
  %idx.neg = sub i64 0, %1, !dbg !1325
  %add.ptr = getelementptr inbounds ptr, ptr %0, i64 %idx.neg, !dbg !1325
  store ptr %add.ptr, ptr %ref.tmp, align 8, !dbg !1323
  call void @_ZN9__gnu_cxx17__normal_iteratorIPPiSt6vectorIS1_SaIS1_EEEC2ERKS2_(ptr noundef nonnull align 8 dereferenceable(8) %retval, ptr noundef nonnull align 8 dereferenceable(8) %ref.tmp) #16, !dbg !1326
  call void @llvm.lifetime.end.p0(i64 8, ptr %ref.tmp) #16, !dbg !1327
  %coerce.dive = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator.27", ptr %retval, i32 0, i32 0, !dbg !1327
  %2 = load ptr, ptr %coerce.dive, align 8, !dbg !1327
  ret ptr %2, !dbg !1327
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(8) ptr @_ZNK9__gnu_cxx17__normal_iteratorIPPiSt6vectorIS1_SaIS1_EEEdeEv(ptr noundef nonnull align 8 dereferenceable(8) %this) #0 comdat align 2 !dbg !1328 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_current = getelementptr inbounds %"class.__gnu_cxx::__normal_iterator.27", ptr %this1, i32 0, i32 0, !dbg !1329
  %0 = load ptr, ptr %_M_current, align 8, !dbg !1329
  ret ptr %0, !dbg !1330
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN4BaseC2Ev(ptr noundef nonnull align 4 dereferenceable(4) %this) unnamed_addr #0 comdat align 2 !dbg !1331 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %kind = getelementptr inbounds %struct.Base, ptr %this1, i32 0, i32 0, !dbg !1332
  store i32 0, ptr %kind, align 4, !dbg !1332
  ret void, !dbg !1333
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7CounterILi5EEC2Ev(ptr noundef nonnull align 8 dereferenceable(52) %this) unnamed_addr #0 comdat align 2 !dbg !1334 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %hits = getelementptr inbounds %struct.Counter.16, ptr %this1, i32 0, i32 0, !dbg !1335
  store i32 0, ptr %hits, align 8, !dbg !1335
  %cells = getelementptr inbounds %struct.Counter.16, ptr %this1, i32 0, i32 2, !dbg !1336
  %call = call noalias ptr @malloc(i64 noundef 16) #19, !dbg !1337
  store ptr %call, ptr %cells, align 8, !dbg !1336
  %name = getelementptr inbounds %struct.Counter.16, ptr %this1, i32 0, i32 3, !dbg !1338
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEC2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #16, !dbg !1338
  %last = getelementptr inbounds %struct.Counter.16, ptr %this1, i32 0, i32 4, !dbg !1339
  store i32 0, ptr %last, align 8, !dbg !1339
  ret void, !dbg !1338
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN5ShapeC2Ev(ptr noundef nonnull align 8 dereferenceable(8) %this) unnamed_addr #0 comdat align 2 !dbg !1340 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  store ptr getelementptr inbounds ({ [3 x ptr] }, ptr @_ZTV5Shape, i32 0, inrange i32 0, i32 2), ptr %this1, align 8, !dbg !1341
  ret void, !dbg !1341
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN5Holds5touchEv(ptr noundef nonnull align 8 dereferenceable(16) %this) unnamed_addr #0 comdat align 2 !dbg !1342 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %counter = getelementptr inbounds %struct.Holds, ptr %this1, i32 0, i32 1, !dbg !1343
  %0 = load ptr, ptr %counter, align 8, !dbg !1343
  %hits = getelementptr inbounds %struct.Counter.18, ptr %0, i32 0, i32 0, !dbg !1344
  store i32 7, ptr %hits, align 8, !dbg !1345
  ret void, !dbg !1346
}

declare void @__cxa_pure_virtual() unnamed_addr

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN5Apart5touchEv(ptr noundef nonnull align 8 dereferenceable(16) %this) unnamed_addr #0 comdat align 2 !dbg !1347 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %number = getelementptr inbounds %struct.Apart, ptr %this1, i32 0, i32 1, !dbg !1348
  %0 = load ptr, ptr %number, align 8, !dbg !1348
  store i32 7, ptr %0, align 4, !dbg !1349
  ret void, !dbg !1350
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt14_Function_baseD2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this) unnamed_addr #0 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !1351 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_manager = getelementptr inbounds %"class.std::_Function_base", ptr %this1, i32 0, i32 1, !dbg !1352
  %0 = load ptr, ptr %_M_manager, align 8, !dbg !1352
  %tobool = icmp ne ptr %0, null, !dbg !1352
  br i1 %tobool, label %if.then, label %if.end, !dbg !1352

if.then:                                          ; preds = %entry
  %_M_manager2 = getelementptr inbounds %"class.std::_Function_base", ptr %this1, i32 0, i32 1, !dbg !1353
  %1 = load ptr, ptr %_M_manager2, align 8, !dbg !1353
  %_M_functor = getelementptr inbounds %"class.std::_Function_base", ptr %this1, i32 0, i32 0, !dbg !1354
  %_M_functor3 = getelementptr inbounds %"class.std::_Function_base", ptr %this1, i32 0, i32 0, !dbg !1355
  %call = invoke noundef zeroext i1 %1(ptr noundef nonnull align 8 dereferenceable(16) %_M_functor, ptr noundef nonnull align 8 dereferenceable(16) %_M_functor3, i32 noundef 3)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !1353

invoke.cont:                                      ; preds = %if.then
  br label %if.end, !dbg !1353

if.end:                                           ; preds = %invoke.cont, %entry
  ret void, !dbg !1356

terminate.lpad:                                   ; preds = %if.then
  %2 = landingpad { ptr, i32 }
          catch ptr null, !dbg !1353
  %3 = extractvalue { ptr, i32 } %2, 0, !dbg !1353
  call void @__clang_call_terminate(ptr %3) #20, !dbg !1353
  unreachable, !dbg !1353
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE13_M_local_dataEv(ptr noundef nonnull align 8 dereferenceable(32) %this) #0 comdat align 2 !dbg !1357 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = getelementptr inbounds %"class.std::__cxx11::basic_string", ptr %this1, i32 0, i32 2, !dbg !1358
  %arraydecay = getelementptr inbounds [16 x i8], ptr %0, i64 0, i64 0, !dbg !1359
  %call = call noundef ptr @_ZNSt19__ptr_traits_ptr_toIPccLb0EE10pointer_toERc(ptr noundef nonnull align 1 dereferenceable(1) %arraydecay) #16, !dbg !1360
  ret ptr %call, !dbg !1361
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define available_externally void @_ZNSaIcEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this) unnamed_addr #9 align 2 !dbg !1362 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @_ZNSt15__new_allocatorIcEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this1) #16, !dbg !1363
  ret void, !dbg !1364
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE12_Alloc_hiderC2EPcOS3_(ptr noundef nonnull align 8 dereferenceable(8) %this, ptr noundef %__dat, ptr noundef nonnull align 1 dereferenceable(1) %__a) unnamed_addr #0 comdat align 2 !dbg !1365 {
entry:
  %this.addr = alloca ptr, align 8
  %__dat.addr = alloca ptr, align 8
  %__a.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__dat, ptr %__dat.addr, align 8
  store ptr %__a, ptr %__a.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__a.addr, align 8, !dbg !1366
  call void @_ZNSaIcEC2ERKS_(ptr noundef nonnull align 1 dereferenceable(1) %this1, ptr noundef nonnull align 1 dereferenceable(1) %0) #16, !dbg !1367
  %_M_p = getelementptr inbounds %"struct.std::__cxx11::basic_string<char>::_Alloc_hider", ptr %this1, i32 0, i32 0, !dbg !1368
  %1 = load ptr, ptr %__dat.addr, align 8, !dbg !1369
  store ptr %1, ptr %_M_p, align 8, !dbg !1368
  ret void, !dbg !1370
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define available_externally void @_ZNSaIcED2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this) unnamed_addr #9 align 2 !dbg !1371 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  ret void, !dbg !1372
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE17_M_init_local_bufEv(ptr noundef nonnull align 8 dereferenceable(32) %this) #9 comdat align 2 !dbg !1373 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  ret void, !dbg !1374
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt19__ptr_traits_ptr_toIPccLb0EE10pointer_toERc(ptr noundef nonnull align 1 dereferenceable(1) %__r) #0 comdat align 2 !dbg !1375 {
entry:
  %__r.addr = alloca ptr, align 8
  store ptr %__r, ptr %__r.addr, align 8
  %0 = load ptr, ptr %__r.addr, align 8, !dbg !1376
  ret ptr %0, !dbg !1377
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local void @_ZNSt15__new_allocatorIcEC2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this) unnamed_addr #9 comdat align 2 !dbg !1378 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  ret void, !dbg !1379
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define available_externally void @_ZNSaIcEC2ERKS_(ptr noundef nonnull align 1 dereferenceable(1) %this, ptr noundef nonnull align 1 dereferenceable(1) %__a) unnamed_addr #9 align 2 !dbg !1380 {
entry:
  %this.addr = alloca ptr, align 8
  %__a.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %__a, ptr %__a.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load ptr, ptr %__a.addr, align 8, !dbg !1381
  call void @_ZNSt15__new_allocatorIcEC2ERKS0_(ptr noundef nonnull align 1 dereferenceable(1) %this1, ptr noundef nonnull align 1 dereferenceable(1) %0) #16, !dbg !1382
  ret void, !dbg !1383
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local void @_ZNSt15__new_allocatorIcEC2ERKS0_(ptr noundef nonnull align 1 dereferenceable(1) %this, ptr noundef nonnull align 1 dereferenceable(1) %0) unnamed_addr #9 comdat align 2 !dbg !1384 {
entry:
  %this.addr = alloca ptr, align 8
  %.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  store ptr %0, ptr %.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  ret void, !dbg !1385
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE12_Alloc_hiderD2Ev(ptr noundef nonnull align 8 dereferenceable(8) %this) unnamed_addr #0 comdat align 2 !dbg !1386 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @_ZNSaIcED2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this1) #16, !dbg !1387
  ret void, !dbg !1387
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZN7CounterILi5EED2Ev(ptr noundef nonnull align 8 dereferenceable(52) %this) unnamed_addr #0 comdat align 2 !dbg !1388 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %name = getelementptr inbounds %struct.Counter.16, ptr %this1, i32 0, i32 3, !dbg !1389
  call void @_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED2Ev(ptr noundef nonnull align 8 dereferenceable(32) %name) #16, !dbg !1389
  ret void, !dbg !1389
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt6vectorIPiSaIS0_EED2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this) unnamed_addr #0 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !1390 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1391
  %_M_start = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %_M_impl, i32 0, i32 0, !dbg !1392
  %0 = load ptr, ptr %_M_start, align 8, !dbg !1392
  %_M_impl2 = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1393
  %_M_finish = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %_M_impl2, i32 0, i32 1, !dbg !1394
  %1 = load ptr, ptr %_M_finish, align 8, !dbg !1394
  %call = call noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt12_Vector_baseIPiSaIS0_EE19_M_get_Tp_allocatorEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !1395
  invoke void @_ZSt8_DestroyIPPiS0_EvT_S2_RSaIT0_E(ptr noundef %0, ptr noundef %1, ptr noundef nonnull align 1 dereferenceable(1) %call)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !1396

invoke.cont:                                      ; preds = %entry
  call void @_ZNSt12_Vector_baseIPiSaIS0_EED2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !1397
  ret void, !dbg !1397

terminate.lpad:                                   ; preds = %entry
  %2 = landingpad { ptr, i32 }
          catch ptr null, !dbg !1396
  %3 = extractvalue { ptr, i32 } %2, 0, !dbg !1396
  call void @__clang_call_terminate(ptr %3) #20, !dbg !1396
  unreachable, !dbg !1396
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt6vectorIP7CounterILi3EESaIS2_EED2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this) unnamed_addr #0 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !1398 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !1399
  %_M_start = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %_M_impl, i32 0, i32 0, !dbg !1400
  %0 = load ptr, ptr %_M_start, align 8, !dbg !1400
  %_M_impl2 = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !1401
  %_M_finish = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %_M_impl2, i32 0, i32 1, !dbg !1402
  %1 = load ptr, ptr %_M_finish, align 8, !dbg !1402
  %call = call noundef nonnull align 1 dereferenceable(1) ptr @_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE19_M_get_Tp_allocatorEv(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !1403
  invoke void @_ZSt8_DestroyIPP7CounterILi3EES2_EvT_S4_RSaIT0_E(ptr noundef %0, ptr noundef %1, ptr noundef nonnull align 1 dereferenceable(1) %call)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !1404

invoke.cont:                                      ; preds = %entry
  call void @_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EED2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this1) #16, !dbg !1405
  ret void, !dbg !1405

terminate.lpad:                                   ; preds = %entry
  %2 = landingpad { ptr, i32 }
          catch ptr null, !dbg !1404
  %3 = extractvalue { ptr, i32 } %2, 0, !dbg !1404
  call void @__clang_call_terminate(ptr %3) #20, !dbg !1404
  unreachable, !dbg !1404
}

; Function Attrs: alwaysinline mustprogress uwtable
define linkonce_odr dso_local void @_ZSt8_DestroyIPPiS0_EvT_S2_RSaIT0_E(ptr noundef %__first, ptr noundef %__last, ptr noundef nonnull align 1 dereferenceable(1) %0) #12 comdat !dbg !1406 {
entry:
  %__first.addr = alloca ptr, align 8
  %__last.addr = alloca ptr, align 8
  %.addr = alloca ptr, align 8
  store ptr %__first, ptr %__first.addr, align 8
  store ptr %__last, ptr %__last.addr, align 8
  store ptr %0, ptr %.addr, align 8
  %1 = load ptr, ptr %__first.addr, align 8, !dbg !1407
  %2 = load ptr, ptr %__last.addr, align 8, !dbg !1408
  call void @_ZSt8_DestroyIPPiEvT_S2_(ptr noundef %1, ptr noundef %2), !dbg !1409
  ret void, !dbg !1410
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt12_Vector_baseIPiSaIS0_EED2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this) unnamed_addr #0 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !1411 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1412
  %_M_start = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %_M_impl, i32 0, i32 0, !dbg !1413
  %0 = load ptr, ptr %_M_start, align 8, !dbg !1413
  %_M_impl2 = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1414
  %_M_end_of_storage = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %_M_impl2, i32 0, i32 2, !dbg !1415
  %1 = load ptr, ptr %_M_end_of_storage, align 8, !dbg !1415
  %_M_impl3 = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1416
  %_M_start4 = getelementptr inbounds %"struct.std::_Vector_base<int *, std::allocator<int *>>::_Vector_impl_data", ptr %_M_impl3, i32 0, i32 0, !dbg !1417
  %2 = load ptr, ptr %_M_start4, align 8, !dbg !1417
  %sub.ptr.lhs.cast = ptrtoint ptr %1 to i64, !dbg !1418
  %sub.ptr.rhs.cast = ptrtoint ptr %2 to i64, !dbg !1418
  %sub.ptr.sub = sub i64 %sub.ptr.lhs.cast, %sub.ptr.rhs.cast, !dbg !1418
  %sub.ptr.div = sdiv exact i64 %sub.ptr.sub, 8, !dbg !1418
  invoke void @_ZNSt12_Vector_baseIPiSaIS0_EE13_M_deallocateEPS0_m(ptr noundef nonnull align 8 dereferenceable(24) %this1, ptr noundef %0, i64 noundef %sub.ptr.div)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !1419

invoke.cont:                                      ; preds = %entry
  %_M_impl5 = getelementptr inbounds %"struct.std::_Vector_base.10", ptr %this1, i32 0, i32 0, !dbg !1420
  call void @_ZNSt12_Vector_baseIPiSaIS0_EE12_Vector_implD2Ev(ptr noundef nonnull align 8 dereferenceable(24) %_M_impl5) #16, !dbg !1420
  ret void, !dbg !1420

terminate.lpad:                                   ; preds = %entry
  %3 = landingpad { ptr, i32 }
          catch ptr null, !dbg !1419
  %4 = extractvalue { ptr, i32 } %3, 0, !dbg !1419
  call void @__clang_call_terminate(ptr %4) #20, !dbg !1419
  unreachable, !dbg !1419
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZSt8_DestroyIPPiEvT_S2_(ptr noundef %__first, ptr noundef %__last) #2 comdat !dbg !1421 {
entry:
  %__first.addr = alloca ptr, align 8
  %__last.addr = alloca ptr, align 8
  store ptr %__first, ptr %__first.addr, align 8
  store ptr %__last, ptr %__last.addr, align 8
  %0 = load ptr, ptr %__first.addr, align 8, !dbg !1422
  %1 = load ptr, ptr %__last.addr, align 8, !dbg !1423
  call void @_ZNSt12_Destroy_auxILb1EE9__destroyIPPiEEvT_S4_(ptr noundef %0, ptr noundef %1), !dbg !1424
  ret void, !dbg !1425
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt12_Destroy_auxILb1EE9__destroyIPPiEEvT_S4_(ptr noundef %0, ptr noundef %1) #0 comdat align 2 !dbg !1426 {
entry:
  %.addr = alloca ptr, align 8
  %.addr1 = alloca ptr, align 8
  store ptr %0, ptr %.addr, align 8
  store ptr %1, ptr %.addr1, align 8
  ret void, !dbg !1427
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt12_Vector_baseIPiSaIS0_EE12_Vector_implD2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this) unnamed_addr #0 comdat align 2 !dbg !1428 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @_ZNSaIPiED2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this1) #16, !dbg !1429
  ret void, !dbg !1429
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local void @_ZNSaIPiED2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this) unnamed_addr #9 comdat align 2 !dbg !1430 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  ret void, !dbg !1431
}

; Function Attrs: alwaysinline mustprogress uwtable
define linkonce_odr dso_local void @_ZSt8_DestroyIPP7CounterILi3EES2_EvT_S4_RSaIT0_E(ptr noundef %__first, ptr noundef %__last, ptr noundef nonnull align 1 dereferenceable(1) %0) #12 comdat !dbg !1432 {
entry:
  %__first.addr = alloca ptr, align 8
  %__last.addr = alloca ptr, align 8
  %.addr = alloca ptr, align 8
  store ptr %__first, ptr %__first.addr, align 8
  store ptr %__last, ptr %__last.addr, align 8
  store ptr %0, ptr %.addr, align 8
  %1 = load ptr, ptr %__first.addr, align 8, !dbg !1433
  %2 = load ptr, ptr %__last.addr, align 8, !dbg !1434
  call void @_ZSt8_DestroyIPP7CounterILi3EEEvT_S4_(ptr noundef %1, ptr noundef %2), !dbg !1435
  ret void, !dbg !1436
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EED2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this) unnamed_addr #0 comdat align 2 personality ptr @__gxx_personality_v0 !dbg !1437 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_impl = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !1438
  %_M_start = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %_M_impl, i32 0, i32 0, !dbg !1439
  %0 = load ptr, ptr %_M_start, align 8, !dbg !1439
  %_M_impl2 = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !1440
  %_M_end_of_storage = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %_M_impl2, i32 0, i32 2, !dbg !1441
  %1 = load ptr, ptr %_M_end_of_storage, align 8, !dbg !1441
  %_M_impl3 = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !1442
  %_M_start4 = getelementptr inbounds %"struct.std::_Vector_base<Counter<3> *, std::allocator<Counter<3> *>>::_Vector_impl_data", ptr %_M_impl3, i32 0, i32 0, !dbg !1443
  %2 = load ptr, ptr %_M_start4, align 8, !dbg !1443
  %sub.ptr.lhs.cast = ptrtoint ptr %1 to i64, !dbg !1444
  %sub.ptr.rhs.cast = ptrtoint ptr %2 to i64, !dbg !1444
  %sub.ptr.sub = sub i64 %sub.ptr.lhs.cast, %sub.ptr.rhs.cast, !dbg !1444
  %sub.ptr.div = sdiv exact i64 %sub.ptr.sub, 8, !dbg !1444
  invoke void @_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE13_M_deallocateEPS2_m(ptr noundef nonnull align 8 dereferenceable(24) %this1, ptr noundef %0, i64 noundef %sub.ptr.div)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !1445

invoke.cont:                                      ; preds = %entry
  %_M_impl5 = getelementptr inbounds %"struct.std::_Vector_base", ptr %this1, i32 0, i32 0, !dbg !1446
  call void @_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE12_Vector_implD2Ev(ptr noundef nonnull align 8 dereferenceable(24) %_M_impl5) #16, !dbg !1446
  ret void, !dbg !1446

terminate.lpad:                                   ; preds = %entry
  %3 = landingpad { ptr, i32 }
          catch ptr null, !dbg !1445
  %4 = extractvalue { ptr, i32 } %3, 0, !dbg !1445
  call void @__clang_call_terminate(ptr %4) #20, !dbg !1445
  unreachable, !dbg !1445
}

; Function Attrs: mustprogress noinline uwtable
define linkonce_odr dso_local void @_ZSt8_DestroyIPP7CounterILi3EEEvT_S4_(ptr noundef %__first, ptr noundef %__last) #2 comdat !dbg !1447 {
entry:
  %__first.addr = alloca ptr, align 8
  %__last.addr = alloca ptr, align 8
  store ptr %__first, ptr %__first.addr, align 8
  store ptr %__last, ptr %__last.addr, align 8
  %0 = load ptr, ptr %__first.addr, align 8, !dbg !1448
  %1 = load ptr, ptr %__last.addr, align 8, !dbg !1449
  call void @_ZNSt12_Destroy_auxILb1EE9__destroyIPP7CounterILi3EEEEvT_S6_(ptr noundef %0, ptr noundef %1), !dbg !1450
  ret void, !dbg !1451
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt12_Destroy_auxILb1EE9__destroyIPP7CounterILi3EEEEvT_S6_(ptr noundef %0, ptr noundef %1) #0 comdat align 2 !dbg !1452 {
entry:
  %.addr = alloca ptr, align 8
  %.addr1 = alloca ptr, align 8
  store ptr %0, ptr %.addr, align 8
  store ptr %1, ptr %.addr1, align 8
  ret void, !dbg !1453
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt12_Vector_baseIP7CounterILi3EESaIS2_EE12_Vector_implD2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this) unnamed_addr #0 comdat align 2 !dbg !1454 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  call void @_ZNSaIP7CounterILi3EEED2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this1) #16, !dbg !1455
  ret void, !dbg !1455
}

; Function Attrs: alwaysinline mustprogress nounwind uwtable
define linkonce_odr dso_local void @_ZNSaIP7CounterILi3EEED2Ev(ptr noundef nonnull align 1 dereferenceable(1) %this) unnamed_addr #9 comdat align 2 !dbg !1456 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  ret void, !dbg !1457
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef zeroext i1 @_ZNKSt14_Function_base8_M_emptyEv(ptr noundef nonnull align 8 dereferenceable(24) %this) #0 comdat align 2 !dbg !1458 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_manager = getelementptr inbounds %"class.std::_Function_base", ptr %this1, i32 0, i32 1, !dbg !1459
  %0 = load ptr, ptr %_M_manager, align 8, !dbg !1459
  %tobool = icmp ne ptr %0, null, !dbg !1459
  %lnot = xor i1 %tobool, true, !dbg !1460
  ret i1 %lnot, !dbg !1461
}

; Function Attrs: noreturn
declare void @_ZSt25__throw_bad_function_callv() #8

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local void @_ZNSt14_Function_baseC2Ev(ptr noundef nonnull align 8 dereferenceable(24) %this) unnamed_addr #0 comdat align 2 !dbg !1462 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %_M_functor = getelementptr inbounds %"class.std::_Function_base", ptr %this1, i32 0, i32 0, !dbg !1463
  store ptr null, ptr %_M_functor, align 8, !dbg !1464
  %_M_manager = getelementptr inbounds %"class.std::_Function_base", ptr %this1, i32 0, i32 1, !dbg !1465
  store ptr null, ptr %_M_manager, align 8, !dbg !1465
  ret void, !dbg !1466
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal noundef zeroext i1 @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_0E21_M_not_empty_functionIS1_EEbRKT_"(ptr noundef nonnull align 8 dereferenceable(8) %0) #0 align 2 !dbg !1467 {
entry:
  %.addr = alloca ptr, align 8
  store ptr %0, ptr %.addr, align 8
  ret i1 true, !dbg !1468
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal void @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_0E15_M_init_functorIS1_EEvRSt9_Any_dataOT_"(ptr noundef nonnull align 8 dereferenceable(16) %__functor, ptr noundef nonnull align 8 dereferenceable(8) %__f) #0 align 2 personality ptr @__gxx_personality_v0 !dbg !1469 {
entry:
  %__functor.addr = alloca ptr, align 8
  %__f.addr = alloca ptr, align 8
  %agg.tmp = alloca %"struct.std::integral_constant", align 1
  store ptr %__functor, ptr %__functor.addr, align 8
  store ptr %__f, ptr %__f.addr, align 8
  %0 = load ptr, ptr %__functor.addr, align 8, !dbg !1470
  %1 = load ptr, ptr %__f.addr, align 8, !dbg !1471
  invoke void @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_0E9_M_createIS1_EEvRSt9_Any_dataOT_St17integral_constantIbLb1EE"(ptr noundef nonnull align 8 dereferenceable(16) %0, ptr noundef nonnull align 8 dereferenceable(8) %1)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !1472

invoke.cont:                                      ; preds = %entry
  ret void, !dbg !1473

terminate.lpad:                                   ; preds = %entry
  %2 = landingpad { ptr, i32 }
          catch ptr null, !dbg !1472
  %3 = extractvalue { ptr, i32 } %2, 0, !dbg !1472
  call void @__clang_call_terminate(ptr %3) #20, !dbg !1472
  unreachable, !dbg !1472
}

; Function Attrs: mustprogress noinline uwtable
define internal void @"_ZNSt17_Function_handlerIFviEZ4mainE3$_0E9_M_invokeERKSt9_Any_dataOi"(ptr noundef nonnull align 8 dereferenceable(16) %__functor, ptr noundef nonnull align 4 dereferenceable(4) %__args) #2 align 2 !dbg !1474 {
entry:
  %__functor.addr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  store ptr %__functor, ptr %__functor.addr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  %0 = load ptr, ptr %__functor.addr, align 8, !dbg !1475
  %call = call noundef ptr @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_0E14_M_get_pointerERKSt9_Any_data"(ptr noundef nonnull align 8 dereferenceable(16) %0) #16, !dbg !1476
  %1 = load ptr, ptr %__args.addr, align 8, !dbg !1477
  call void @"_ZSt10__invoke_rIvRZ4mainE3$_0JiEENSt9enable_ifIX16is_invocable_r_vIT_T0_DpT1_EES3_E4typeEOS4_DpOS5_"(ptr noundef nonnull align 8 dereferenceable(8) %call, ptr noundef nonnull align 4 dereferenceable(4) %1), !dbg !1478
  ret void, !dbg !1479
}

; Function Attrs: mustprogress noinline uwtable
define internal noundef zeroext i1 @"_ZNSt17_Function_handlerIFviEZ4mainE3$_0E10_M_managerERSt9_Any_dataRKS3_St18_Manager_operation"(ptr noundef nonnull align 8 dereferenceable(16) %__dest, ptr noundef nonnull align 8 dereferenceable(16) %__source, i32 noundef %__op) #2 align 2 !dbg !1480 {
entry:
  %__dest.addr = alloca ptr, align 8
  %__source.addr = alloca ptr, align 8
  %__op.addr = alloca i32, align 4
  store ptr %__dest, ptr %__dest.addr, align 8
  store ptr %__source, ptr %__source.addr, align 8
  store i32 %__op, ptr %__op.addr, align 4
  %0 = load i32, ptr %__op.addr, align 4, !dbg !1481
  %1 = icmp ule i32 %0, 3, !dbg !1481, !nosanitize !12
  %2 = zext i32 %0 to i64, !dbg !1481, !nosanitize !12
  br i1 %1, label %cont, label %trap, !dbg !1481, !nosanitize !12

trap:                                             ; preds = %entry
  call void @llvm.ubsantrap(i8 10) #20, !dbg !1481, !nosanitize !12
  unreachable, !dbg !1481, !nosanitize !12

cont:                                             ; preds = %entry
  switch i32 %0, label %sw.default [
    i32 0, label %sw.bb
    i32 1, label %sw.bb1
  ], !dbg !1482

sw.bb:                                            ; preds = %cont
  %3 = load ptr, ptr %__dest.addr, align 8, !dbg !1483
  %call = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt9_Any_data9_M_accessIPKSt9type_infoEERT_v(ptr noundef nonnull align 8 dereferenceable(16) %3) #16, !dbg !1484
  store ptr @"_ZTIZ4mainE3$_0", ptr %call, align 8, !dbg !1485
  br label %sw.epilog, !dbg !1486

sw.bb1:                                           ; preds = %cont
  %4 = load ptr, ptr %__source.addr, align 8, !dbg !1487
  %call2 = call noundef ptr @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_0E14_M_get_pointerERKSt9_Any_data"(ptr noundef nonnull align 8 dereferenceable(16) %4) #16, !dbg !1488
  %5 = load ptr, ptr %__dest.addr, align 8, !dbg !1489
  %call3 = call noundef nonnull align 8 dereferenceable(8) ptr @"_ZNSt9_Any_data9_M_accessIPZ4mainE3$_0EERT_v"(ptr noundef nonnull align 8 dereferenceable(16) %5) #16, !dbg !1490
  store ptr %call2, ptr %call3, align 8, !dbg !1491
  br label %sw.epilog, !dbg !1492

sw.default:                                       ; preds = %cont
  %6 = load ptr, ptr %__dest.addr, align 8, !dbg !1493
  %7 = load ptr, ptr %__source.addr, align 8, !dbg !1494
  %8 = load i32, ptr %__op.addr, align 4, !dbg !1495
  %9 = icmp ule i32 %8, 3, !dbg !1495, !nosanitize !12
  %10 = zext i32 %8 to i64, !dbg !1495, !nosanitize !12
  br i1 %9, label %cont5, label %trap4, !dbg !1495, !nosanitize !12

trap4:                                            ; preds = %sw.default
  call void @llvm.ubsantrap(i8 10) #20, !dbg !1495, !nosanitize !12
  unreachable, !dbg !1495, !nosanitize !12

cont5:                                            ; preds = %sw.default
  %call6 = call noundef zeroext i1 @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_0E10_M_managerERSt9_Any_dataRKS3_St18_Manager_operation"(ptr noundef nonnull align 8 dereferenceable(16) %6, ptr noundef nonnull align 8 dereferenceable(16) %7, i32 noundef %8), !dbg !1496
  br label %sw.epilog, !dbg !1497

sw.epilog:                                        ; preds = %cont5, %sw.bb1, %sw.bb
  ret i1 false, !dbg !1498
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal void @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_0E9_M_createIS1_EEvRSt9_Any_dataOT_St17integral_constantIbLb1EE"(ptr noundef nonnull align 8 dereferenceable(16) %__dest, ptr noundef nonnull align 8 dereferenceable(8) %__f) #0 align 2 !dbg !1499 {
entry:
  %0 = alloca %"struct.std::integral_constant", align 1
  %__dest.addr = alloca ptr, align 8
  %__f.addr = alloca ptr, align 8
  store ptr %__dest, ptr %__dest.addr, align 8
  store ptr %__f, ptr %__f.addr, align 8
  %1 = load ptr, ptr %__dest.addr, align 8, !dbg !1500
  %call = call noundef ptr @_ZNSt9_Any_data9_M_accessEv(ptr noundef nonnull align 8 dereferenceable(16) %1) #16, !dbg !1501
  %2 = load ptr, ptr %__f.addr, align 8, !dbg !1502
  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %call, ptr align 8 %2, i64 8, i1 false), !dbg !1503
  ret void, !dbg !1504
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNSt9_Any_data9_M_accessEv(ptr noundef nonnull align 8 dereferenceable(16) %this) #0 comdat align 2 !dbg !1505 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %arrayidx = getelementptr inbounds [16 x i8], ptr %this1, i64 0, i64 0, !dbg !1506
  ret ptr %arrayidx, !dbg !1507
}

; Function Attrs: mustprogress noinline uwtable
define internal void @"_ZSt10__invoke_rIvRZ4mainE3$_0JiEENSt9enable_ifIX16is_invocable_r_vIT_T0_DpT1_EES3_E4typeEOS4_DpOS5_"(ptr noundef nonnull align 8 dereferenceable(8) %__fn, ptr noundef nonnull align 4 dereferenceable(4) %__args) #2 !dbg !1508 {
entry:
  %__fn.addr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  %agg.tmp = alloca %"struct.std::__invoke_other", align 1
  store ptr %__fn, ptr %__fn.addr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  %0 = load ptr, ptr %__fn.addr, align 8, !dbg !1510
  %1 = load ptr, ptr %__args.addr, align 8, !dbg !1511
  call void @"_ZSt13__invoke_implIvRZ4mainE3$_0JiEET_St14__invoke_otherOT0_DpOT1_"(ptr noundef nonnull align 8 dereferenceable(8) %0, ptr noundef nonnull align 4 dereferenceable(4) %1), !dbg !1512
  ret void, !dbg !1513
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal noundef ptr @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_0E14_M_get_pointerERKSt9_Any_data"(ptr noundef nonnull align 8 dereferenceable(16) %__source) #0 align 2 !dbg !1514 {
entry:
  %__source.addr = alloca ptr, align 8
  %__f = alloca ptr, align 8
  store ptr %__source, ptr %__source.addr, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %__f) #16, !dbg !1515
  %0 = load ptr, ptr %__source.addr, align 8, !dbg !1516
  %call = call noundef nonnull align 8 dereferenceable(8) ptr @"_ZNKSt9_Any_data9_M_accessIZ4mainE3$_0EERKT_v"(ptr noundef nonnull align 8 dereferenceable(16) %0) #16, !dbg !1517
  store ptr %call, ptr %__f, align 8, !dbg !1518
  %1 = load ptr, ptr %__f, align 8, !dbg !1519
  call void @llvm.lifetime.end.p0(i64 8, ptr %__f) #16, !dbg !1520
  ret ptr %1, !dbg !1521
}

; Function Attrs: mustprogress noinline uwtable
define internal void @"_ZSt13__invoke_implIvRZ4mainE3$_0JiEET_St14__invoke_otherOT0_DpOT1_"(ptr noundef nonnull align 8 dereferenceable(8) %__f, ptr noundef nonnull align 4 dereferenceable(4) %__args) #2 !dbg !1522 {
entry:
  %0 = alloca %"struct.std::__invoke_other", align 1
  %__f.addr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  store ptr %__f, ptr %__f.addr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  %1 = load ptr, ptr %__f.addr, align 8, !dbg !1523
  %2 = load ptr, ptr %__args.addr, align 8, !dbg !1524
  %3 = load i32, ptr %2, align 4, !dbg !1525
  call void @"_ZZ4mainENK3$_0clEi"(ptr noundef nonnull align 8 dereferenceable(8) %1, i32 noundef %3), !dbg !1526
  ret void, !dbg !1527
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal void @"_ZZ4mainENK3$_0clEi"(ptr noundef nonnull align 8 dereferenceable(8) %this, i32 noundef %n) #0 align 2 !dbg !1528 {
entry:
  %this.addr = alloca ptr, align 8
  %n.addr = alloca i32, align 4
  store ptr %this, ptr %this.addr, align 8
  store i32 %n, ptr %n.addr, align 4
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load i32, ptr %n.addr, align 4, !dbg !1529
  %1 = getelementptr inbounds %class.anon, ptr %this1, i32 0, i32 0, !dbg !1530
  %2 = load ptr, ptr %1, align 8, !dbg !1530
  %hits = getelementptr inbounds %struct.Counter.18, ptr %2, i32 0, i32 0, !dbg !1531
  store i32 %0, ptr %hits, align 8, !dbg !1532
  ret void, !dbg !1533
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal noundef nonnull align 8 dereferenceable(8) ptr @"_ZNKSt9_Any_data9_M_accessIZ4mainE3$_0EERKT_v"(ptr noundef nonnull align 8 dereferenceable(16) %this) #0 align 2 !dbg !1534 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef ptr @_ZNKSt9_Any_data9_M_accessEv(ptr noundef nonnull align 8 dereferenceable(16) %this1) #16, !dbg !1535
  ret ptr %call, !dbg !1536
}

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef ptr @_ZNKSt9_Any_data9_M_accessEv(ptr noundef nonnull align 8 dereferenceable(16) %this) #0 comdat align 2 !dbg !1537 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %arrayidx = getelementptr inbounds [16 x i8], ptr %this1, i64 0, i64 0, !dbg !1538
  ret ptr %arrayidx, !dbg !1539
}

; Function Attrs: cold noreturn nounwind
declare void @llvm.ubsantrap(i8 immarg) #15

; Function Attrs: mustprogress noinline nounwind uwtable
define linkonce_odr dso_local noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt9_Any_data9_M_accessIPKSt9type_infoEERT_v(ptr noundef nonnull align 8 dereferenceable(16) %this) #0 comdat align 2 !dbg !1540 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef ptr @_ZNSt9_Any_data9_M_accessEv(ptr noundef nonnull align 8 dereferenceable(16) %this1) #16, !dbg !1541
  ret ptr %call, !dbg !1542
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal noundef nonnull align 8 dereferenceable(8) ptr @"_ZNSt9_Any_data9_M_accessIPZ4mainE3$_0EERT_v"(ptr noundef nonnull align 8 dereferenceable(16) %this) #0 align 2 !dbg !1543 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef ptr @_ZNSt9_Any_data9_M_accessEv(ptr noundef nonnull align 8 dereferenceable(16) %this1) #16, !dbg !1544
  ret ptr %call, !dbg !1545
}

; Function Attrs: mustprogress noinline uwtable
define internal noundef zeroext i1 @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_0E10_M_managerERSt9_Any_dataRKS3_St18_Manager_operation"(ptr noundef nonnull align 8 dereferenceable(16) %__dest, ptr noundef nonnull align 8 dereferenceable(16) %__source, i32 noundef %__op) #2 align 2 !dbg !1546 {
entry:
  %__dest.addr = alloca ptr, align 8
  %__source.addr = alloca ptr, align 8
  %__op.addr = alloca i32, align 4
  %agg.tmp = alloca %"struct.std::integral_constant", align 1
  store ptr %__dest, ptr %__dest.addr, align 8
  store ptr %__source, ptr %__source.addr, align 8
  store i32 %__op, ptr %__op.addr, align 4
  %0 = load i32, ptr %__op.addr, align 4, !dbg !1547
  %1 = icmp ule i32 %0, 3, !dbg !1547, !nosanitize !12
  %2 = zext i32 %0 to i64, !dbg !1547, !nosanitize !12
  br i1 %1, label %cont, label %trap, !dbg !1547, !nosanitize !12

trap:                                             ; preds = %entry
  call void @llvm.ubsantrap(i8 10) #20, !dbg !1547, !nosanitize !12
  unreachable, !dbg !1547, !nosanitize !12

cont:                                             ; preds = %entry
  switch i32 %0, label %sw.epilog [
    i32 0, label %sw.bb
    i32 1, label %sw.bb1
    i32 2, label %sw.bb4
    i32 3, label %sw.bb6
  ], !dbg !1548

sw.bb:                                            ; preds = %cont
  %3 = load ptr, ptr %__dest.addr, align 8, !dbg !1549
  %call = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt9_Any_data9_M_accessIPKSt9type_infoEERT_v(ptr noundef nonnull align 8 dereferenceable(16) %3) #16, !dbg !1550
  store ptr @"_ZTIZ4mainE3$_0", ptr %call, align 8, !dbg !1551
  br label %sw.epilog, !dbg !1552

sw.bb1:                                           ; preds = %cont
  %4 = load ptr, ptr %__source.addr, align 8, !dbg !1553
  %call2 = call noundef ptr @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_0E14_M_get_pointerERKSt9_Any_data"(ptr noundef nonnull align 8 dereferenceable(16) %4) #16, !dbg !1554
  %5 = load ptr, ptr %__dest.addr, align 8, !dbg !1555
  %call3 = call noundef nonnull align 8 dereferenceable(8) ptr @"_ZNSt9_Any_data9_M_accessIPZ4mainE3$_0EERT_v"(ptr noundef nonnull align 8 dereferenceable(16) %5) #16, !dbg !1556
  store ptr %call2, ptr %call3, align 8, !dbg !1557
  br label %sw.epilog, !dbg !1558

sw.bb4:                                           ; preds = %cont
  %6 = load ptr, ptr %__dest.addr, align 8, !dbg !1559
  %7 = load ptr, ptr %__source.addr, align 8, !dbg !1560
  %call5 = call noundef ptr @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_0E14_M_get_pointerERKSt9_Any_data"(ptr noundef nonnull align 8 dereferenceable(16) %7) #16, !dbg !1561
  call void @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_0E15_M_init_functorIRKS1_EEvRSt9_Any_dataOT_"(ptr noundef nonnull align 8 dereferenceable(16) %6, ptr noundef nonnull align 8 dereferenceable(8) %call5) #16, !dbg !1562
  br label %sw.epilog, !dbg !1563

sw.bb6:                                           ; preds = %cont
  %8 = load ptr, ptr %__dest.addr, align 8, !dbg !1564
  call void @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_0E10_M_destroyERSt9_Any_dataSt17integral_constantIbLb1EE"(ptr noundef nonnull align 8 dereferenceable(16) %8), !dbg !1565
  br label %sw.epilog, !dbg !1566

sw.epilog:                                        ; preds = %cont, %sw.bb6, %sw.bb4, %sw.bb1, %sw.bb
  ret i1 false, !dbg !1567
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal void @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_0E15_M_init_functorIRKS1_EEvRSt9_Any_dataOT_"(ptr noundef nonnull align 8 dereferenceable(16) %__functor, ptr noundef nonnull align 8 dereferenceable(8) %__f) #0 align 2 personality ptr @__gxx_personality_v0 !dbg !1568 {
entry:
  %__functor.addr = alloca ptr, align 8
  %__f.addr = alloca ptr, align 8
  %agg.tmp = alloca %"struct.std::integral_constant", align 1
  store ptr %__functor, ptr %__functor.addr, align 8
  store ptr %__f, ptr %__f.addr, align 8
  %0 = load ptr, ptr %__functor.addr, align 8, !dbg !1569
  %1 = load ptr, ptr %__f.addr, align 8, !dbg !1570
  invoke void @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_0E9_M_createIRKS1_EEvRSt9_Any_dataOT_St17integral_constantIbLb1EE"(ptr noundef nonnull align 8 dereferenceable(16) %0, ptr noundef nonnull align 8 dereferenceable(8) %1)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !1571

invoke.cont:                                      ; preds = %entry
  ret void, !dbg !1572

terminate.lpad:                                   ; preds = %entry
  %2 = landingpad { ptr, i32 }
          catch ptr null, !dbg !1571
  %3 = extractvalue { ptr, i32 } %2, 0, !dbg !1571
  call void @__clang_call_terminate(ptr %3) #20, !dbg !1571
  unreachable, !dbg !1571
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal void @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_0E10_M_destroyERSt9_Any_dataSt17integral_constantIbLb1EE"(ptr noundef nonnull align 8 dereferenceable(16) %__victim) #0 align 2 !dbg !1573 {
entry:
  %0 = alloca %"struct.std::integral_constant", align 1
  %__victim.addr = alloca ptr, align 8
  store ptr %__victim, ptr %__victim.addr, align 8
  %1 = load ptr, ptr %__victim.addr, align 8, !dbg !1574
  %call = call noundef nonnull align 8 dereferenceable(8) ptr @"_ZNSt9_Any_data9_M_accessIZ4mainE3$_0EERT_v"(ptr noundef nonnull align 8 dereferenceable(16) %1) #16, !dbg !1575
  ret void, !dbg !1576
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal void @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_0E9_M_createIRKS1_EEvRSt9_Any_dataOT_St17integral_constantIbLb1EE"(ptr noundef nonnull align 8 dereferenceable(16) %__dest, ptr noundef nonnull align 8 dereferenceable(8) %__f) #0 align 2 !dbg !1577 {
entry:
  %0 = alloca %"struct.std::integral_constant", align 1
  %__dest.addr = alloca ptr, align 8
  %__f.addr = alloca ptr, align 8
  store ptr %__dest, ptr %__dest.addr, align 8
  store ptr %__f, ptr %__f.addr, align 8
  %1 = load ptr, ptr %__dest.addr, align 8, !dbg !1578
  %call = call noundef ptr @_ZNSt9_Any_data9_M_accessEv(ptr noundef nonnull align 8 dereferenceable(16) %1) #16, !dbg !1579
  %2 = load ptr, ptr %__f.addr, align 8, !dbg !1580
  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %call, ptr align 8 %2, i64 8, i1 false), !dbg !1581
  ret void, !dbg !1582
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal noundef nonnull align 8 dereferenceable(8) ptr @"_ZNSt9_Any_data9_M_accessIZ4mainE3$_0EERT_v"(ptr noundef nonnull align 8 dereferenceable(16) %this) #0 align 2 !dbg !1583 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef ptr @_ZNSt9_Any_data9_M_accessEv(ptr noundef nonnull align 8 dereferenceable(16) %this1) #16, !dbg !1584
  ret ptr %call, !dbg !1585
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal noundef zeroext i1 @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_1E21_M_not_empty_functionIS1_EEbRKT_"(ptr noundef nonnull align 8 dereferenceable(8) %0) #0 align 2 !dbg !1586 {
entry:
  %.addr = alloca ptr, align 8
  store ptr %0, ptr %.addr, align 8
  ret i1 true, !dbg !1587
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal void @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_1E15_M_init_functorIS1_EEvRSt9_Any_dataOT_"(ptr noundef nonnull align 8 dereferenceable(16) %__functor, ptr noundef nonnull align 8 dereferenceable(8) %__f) #0 align 2 personality ptr @__gxx_personality_v0 !dbg !1588 {
entry:
  %__functor.addr = alloca ptr, align 8
  %__f.addr = alloca ptr, align 8
  %agg.tmp = alloca %"struct.std::integral_constant", align 1
  store ptr %__functor, ptr %__functor.addr, align 8
  store ptr %__f, ptr %__f.addr, align 8
  %0 = load ptr, ptr %__functor.addr, align 8, !dbg !1589
  %1 = load ptr, ptr %__f.addr, align 8, !dbg !1590
  invoke void @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_1E9_M_createIS1_EEvRSt9_Any_dataOT_St17integral_constantIbLb1EE"(ptr noundef nonnull align 8 dereferenceable(16) %0, ptr noundef nonnull align 8 dereferenceable(8) %1)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !1591

invoke.cont:                                      ; preds = %entry
  ret void, !dbg !1592

terminate.lpad:                                   ; preds = %entry
  %2 = landingpad { ptr, i32 }
          catch ptr null, !dbg !1591
  %3 = extractvalue { ptr, i32 } %2, 0, !dbg !1591
  call void @__clang_call_terminate(ptr %3) #20, !dbg !1591
  unreachable, !dbg !1591
}

; Function Attrs: mustprogress noinline uwtable
define internal void @"_ZNSt17_Function_handlerIFviEZ4mainE3$_1E9_M_invokeERKSt9_Any_dataOi"(ptr noundef nonnull align 8 dereferenceable(16) %__functor, ptr noundef nonnull align 4 dereferenceable(4) %__args) #2 align 2 !dbg !1593 {
entry:
  %__functor.addr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  store ptr %__functor, ptr %__functor.addr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  %0 = load ptr, ptr %__functor.addr, align 8, !dbg !1594
  %call = call noundef ptr @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_1E14_M_get_pointerERKSt9_Any_data"(ptr noundef nonnull align 8 dereferenceable(16) %0) #16, !dbg !1595
  %1 = load ptr, ptr %__args.addr, align 8, !dbg !1596
  call void @"_ZSt10__invoke_rIvRZ4mainE3$_1JiEENSt9enable_ifIX16is_invocable_r_vIT_T0_DpT1_EES3_E4typeEOS4_DpOS5_"(ptr noundef nonnull align 8 dereferenceable(8) %call, ptr noundef nonnull align 4 dereferenceable(4) %1), !dbg !1597
  ret void, !dbg !1598
}

; Function Attrs: mustprogress noinline uwtable
define internal noundef zeroext i1 @"_ZNSt17_Function_handlerIFviEZ4mainE3$_1E10_M_managerERSt9_Any_dataRKS3_St18_Manager_operation"(ptr noundef nonnull align 8 dereferenceable(16) %__dest, ptr noundef nonnull align 8 dereferenceable(16) %__source, i32 noundef %__op) #2 align 2 !dbg !1599 {
entry:
  %__dest.addr = alloca ptr, align 8
  %__source.addr = alloca ptr, align 8
  %__op.addr = alloca i32, align 4
  store ptr %__dest, ptr %__dest.addr, align 8
  store ptr %__source, ptr %__source.addr, align 8
  store i32 %__op, ptr %__op.addr, align 4
  %0 = load i32, ptr %__op.addr, align 4, !dbg !1600
  %1 = icmp ule i32 %0, 3, !dbg !1600, !nosanitize !12
  %2 = zext i32 %0 to i64, !dbg !1600, !nosanitize !12
  br i1 %1, label %cont, label %trap, !dbg !1600, !nosanitize !12

trap:                                             ; preds = %entry
  call void @llvm.ubsantrap(i8 10) #20, !dbg !1600, !nosanitize !12
  unreachable, !dbg !1600, !nosanitize !12

cont:                                             ; preds = %entry
  switch i32 %0, label %sw.default [
    i32 0, label %sw.bb
    i32 1, label %sw.bb1
  ], !dbg !1601

sw.bb:                                            ; preds = %cont
  %3 = load ptr, ptr %__dest.addr, align 8, !dbg !1602
  %call = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt9_Any_data9_M_accessIPKSt9type_infoEERT_v(ptr noundef nonnull align 8 dereferenceable(16) %3) #16, !dbg !1603
  store ptr @"_ZTIZ4mainE3$_1", ptr %call, align 8, !dbg !1604
  br label %sw.epilog, !dbg !1605

sw.bb1:                                           ; preds = %cont
  %4 = load ptr, ptr %__source.addr, align 8, !dbg !1606
  %call2 = call noundef ptr @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_1E14_M_get_pointerERKSt9_Any_data"(ptr noundef nonnull align 8 dereferenceable(16) %4) #16, !dbg !1607
  %5 = load ptr, ptr %__dest.addr, align 8, !dbg !1608
  %call3 = call noundef nonnull align 8 dereferenceable(8) ptr @"_ZNSt9_Any_data9_M_accessIPZ4mainE3$_1EERT_v"(ptr noundef nonnull align 8 dereferenceable(16) %5) #16, !dbg !1609
  store ptr %call2, ptr %call3, align 8, !dbg !1610
  br label %sw.epilog, !dbg !1611

sw.default:                                       ; preds = %cont
  %6 = load ptr, ptr %__dest.addr, align 8, !dbg !1612
  %7 = load ptr, ptr %__source.addr, align 8, !dbg !1613
  %8 = load i32, ptr %__op.addr, align 4, !dbg !1614
  %9 = icmp ule i32 %8, 3, !dbg !1614, !nosanitize !12
  %10 = zext i32 %8 to i64, !dbg !1614, !nosanitize !12
  br i1 %9, label %cont5, label %trap4, !dbg !1614, !nosanitize !12

trap4:                                            ; preds = %sw.default
  call void @llvm.ubsantrap(i8 10) #20, !dbg !1614, !nosanitize !12
  unreachable, !dbg !1614, !nosanitize !12

cont5:                                            ; preds = %sw.default
  %call6 = call noundef zeroext i1 @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_1E10_M_managerERSt9_Any_dataRKS3_St18_Manager_operation"(ptr noundef nonnull align 8 dereferenceable(16) %6, ptr noundef nonnull align 8 dereferenceable(16) %7, i32 noundef %8), !dbg !1615
  br label %sw.epilog, !dbg !1616

sw.epilog:                                        ; preds = %cont5, %sw.bb1, %sw.bb
  ret i1 false, !dbg !1617
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal void @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_1E9_M_createIS1_EEvRSt9_Any_dataOT_St17integral_constantIbLb1EE"(ptr noundef nonnull align 8 dereferenceable(16) %__dest, ptr noundef nonnull align 8 dereferenceable(8) %__f) #0 align 2 !dbg !1618 {
entry:
  %0 = alloca %"struct.std::integral_constant", align 1
  %__dest.addr = alloca ptr, align 8
  %__f.addr = alloca ptr, align 8
  store ptr %__dest, ptr %__dest.addr, align 8
  store ptr %__f, ptr %__f.addr, align 8
  %1 = load ptr, ptr %__dest.addr, align 8, !dbg !1619
  %call = call noundef ptr @_ZNSt9_Any_data9_M_accessEv(ptr noundef nonnull align 8 dereferenceable(16) %1) #16, !dbg !1620
  %2 = load ptr, ptr %__f.addr, align 8, !dbg !1621
  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %call, ptr align 8 %2, i64 8, i1 false), !dbg !1622
  ret void, !dbg !1623
}

; Function Attrs: mustprogress noinline uwtable
define internal void @"_ZSt10__invoke_rIvRZ4mainE3$_1JiEENSt9enable_ifIX16is_invocable_r_vIT_T0_DpT1_EES3_E4typeEOS4_DpOS5_"(ptr noundef nonnull align 8 dereferenceable(8) %__fn, ptr noundef nonnull align 4 dereferenceable(4) %__args) #2 !dbg !1624 {
entry:
  %__fn.addr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  %agg.tmp = alloca %"struct.std::__invoke_other", align 1
  store ptr %__fn, ptr %__fn.addr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  %0 = load ptr, ptr %__fn.addr, align 8, !dbg !1625
  %1 = load ptr, ptr %__args.addr, align 8, !dbg !1626
  call void @"_ZSt13__invoke_implIvRZ4mainE3$_1JiEET_St14__invoke_otherOT0_DpOT1_"(ptr noundef nonnull align 8 dereferenceable(8) %0, ptr noundef nonnull align 4 dereferenceable(4) %1), !dbg !1627
  ret void, !dbg !1628
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal noundef ptr @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_1E14_M_get_pointerERKSt9_Any_data"(ptr noundef nonnull align 8 dereferenceable(16) %__source) #0 align 2 !dbg !1629 {
entry:
  %__source.addr = alloca ptr, align 8
  %__f = alloca ptr, align 8
  store ptr %__source, ptr %__source.addr, align 8
  call void @llvm.lifetime.start.p0(i64 8, ptr %__f) #16, !dbg !1630
  %0 = load ptr, ptr %__source.addr, align 8, !dbg !1631
  %call = call noundef nonnull align 8 dereferenceable(8) ptr @"_ZNKSt9_Any_data9_M_accessIZ4mainE3$_1EERKT_v"(ptr noundef nonnull align 8 dereferenceable(16) %0) #16, !dbg !1632
  store ptr %call, ptr %__f, align 8, !dbg !1633
  %1 = load ptr, ptr %__f, align 8, !dbg !1634
  call void @llvm.lifetime.end.p0(i64 8, ptr %__f) #16, !dbg !1635
  ret ptr %1, !dbg !1636
}

; Function Attrs: mustprogress noinline uwtable
define internal void @"_ZSt13__invoke_implIvRZ4mainE3$_1JiEET_St14__invoke_otherOT0_DpOT1_"(ptr noundef nonnull align 8 dereferenceable(8) %__f, ptr noundef nonnull align 4 dereferenceable(4) %__args) #2 !dbg !1637 {
entry:
  %0 = alloca %"struct.std::__invoke_other", align 1
  %__f.addr = alloca ptr, align 8
  %__args.addr = alloca ptr, align 8
  store ptr %__f, ptr %__f.addr, align 8
  store ptr %__args, ptr %__args.addr, align 8
  %1 = load ptr, ptr %__f.addr, align 8, !dbg !1638
  %2 = load ptr, ptr %__args.addr, align 8, !dbg !1639
  %3 = load i32, ptr %2, align 4, !dbg !1640
  call void @"_ZZ4mainENK3$_1clEi"(ptr noundef nonnull align 8 dereferenceable(8) %1, i32 noundef %3), !dbg !1641
  ret void, !dbg !1642
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal void @"_ZZ4mainENK3$_1clEi"(ptr noundef nonnull align 8 dereferenceable(8) %this, i32 noundef %n) #0 align 2 !dbg !1643 {
entry:
  %this.addr = alloca ptr, align 8
  %n.addr = alloca i32, align 4
  store ptr %this, ptr %this.addr, align 8
  store i32 %n, ptr %n.addr, align 4
  %this1 = load ptr, ptr %this.addr, align 8
  %0 = load i32, ptr %n.addr, align 4, !dbg !1644
  %1 = getelementptr inbounds %class.anon.26, ptr %this1, i32 0, i32 0, !dbg !1645
  %2 = load ptr, ptr %1, align 8, !dbg !1645
  store i32 %0, ptr %2, align 4, !dbg !1646
  ret void, !dbg !1647
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal noundef nonnull align 8 dereferenceable(8) ptr @"_ZNKSt9_Any_data9_M_accessIZ4mainE3$_1EERKT_v"(ptr noundef nonnull align 8 dereferenceable(16) %this) #0 align 2 !dbg !1648 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef ptr @_ZNKSt9_Any_data9_M_accessEv(ptr noundef nonnull align 8 dereferenceable(16) %this1) #16, !dbg !1649
  ret ptr %call, !dbg !1650
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal noundef nonnull align 8 dereferenceable(8) ptr @"_ZNSt9_Any_data9_M_accessIPZ4mainE3$_1EERT_v"(ptr noundef nonnull align 8 dereferenceable(16) %this) #0 align 2 !dbg !1651 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef ptr @_ZNSt9_Any_data9_M_accessEv(ptr noundef nonnull align 8 dereferenceable(16) %this1) #16, !dbg !1652
  ret ptr %call, !dbg !1653
}

; Function Attrs: mustprogress noinline uwtable
define internal noundef zeroext i1 @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_1E10_M_managerERSt9_Any_dataRKS3_St18_Manager_operation"(ptr noundef nonnull align 8 dereferenceable(16) %__dest, ptr noundef nonnull align 8 dereferenceable(16) %__source, i32 noundef %__op) #2 align 2 !dbg !1654 {
entry:
  %__dest.addr = alloca ptr, align 8
  %__source.addr = alloca ptr, align 8
  %__op.addr = alloca i32, align 4
  %agg.tmp = alloca %"struct.std::integral_constant", align 1
  store ptr %__dest, ptr %__dest.addr, align 8
  store ptr %__source, ptr %__source.addr, align 8
  store i32 %__op, ptr %__op.addr, align 4
  %0 = load i32, ptr %__op.addr, align 4, !dbg !1655
  %1 = icmp ule i32 %0, 3, !dbg !1655, !nosanitize !12
  %2 = zext i32 %0 to i64, !dbg !1655, !nosanitize !12
  br i1 %1, label %cont, label %trap, !dbg !1655, !nosanitize !12

trap:                                             ; preds = %entry
  call void @llvm.ubsantrap(i8 10) #20, !dbg !1655, !nosanitize !12
  unreachable, !dbg !1655, !nosanitize !12

cont:                                             ; preds = %entry
  switch i32 %0, label %sw.epilog [
    i32 0, label %sw.bb
    i32 1, label %sw.bb1
    i32 2, label %sw.bb4
    i32 3, label %sw.bb6
  ], !dbg !1656

sw.bb:                                            ; preds = %cont
  %3 = load ptr, ptr %__dest.addr, align 8, !dbg !1657
  %call = call noundef nonnull align 8 dereferenceable(8) ptr @_ZNSt9_Any_data9_M_accessIPKSt9type_infoEERT_v(ptr noundef nonnull align 8 dereferenceable(16) %3) #16, !dbg !1658
  store ptr @"_ZTIZ4mainE3$_1", ptr %call, align 8, !dbg !1659
  br label %sw.epilog, !dbg !1660

sw.bb1:                                           ; preds = %cont
  %4 = load ptr, ptr %__source.addr, align 8, !dbg !1661
  %call2 = call noundef ptr @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_1E14_M_get_pointerERKSt9_Any_data"(ptr noundef nonnull align 8 dereferenceable(16) %4) #16, !dbg !1662
  %5 = load ptr, ptr %__dest.addr, align 8, !dbg !1663
  %call3 = call noundef nonnull align 8 dereferenceable(8) ptr @"_ZNSt9_Any_data9_M_accessIPZ4mainE3$_1EERT_v"(ptr noundef nonnull align 8 dereferenceable(16) %5) #16, !dbg !1664
  store ptr %call2, ptr %call3, align 8, !dbg !1665
  br label %sw.epilog, !dbg !1666

sw.bb4:                                           ; preds = %cont
  %6 = load ptr, ptr %__dest.addr, align 8, !dbg !1667
  %7 = load ptr, ptr %__source.addr, align 8, !dbg !1668
  %call5 = call noundef ptr @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_1E14_M_get_pointerERKSt9_Any_data"(ptr noundef nonnull align 8 dereferenceable(16) %7) #16, !dbg !1669
  call void @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_1E15_M_init_functorIRKS1_EEvRSt9_Any_dataOT_"(ptr noundef nonnull align 8 dereferenceable(16) %6, ptr noundef nonnull align 8 dereferenceable(8) %call5) #16, !dbg !1670
  br label %sw.epilog, !dbg !1671

sw.bb6:                                           ; preds = %cont
  %8 = load ptr, ptr %__dest.addr, align 8, !dbg !1672
  call void @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_1E10_M_destroyERSt9_Any_dataSt17integral_constantIbLb1EE"(ptr noundef nonnull align 8 dereferenceable(16) %8), !dbg !1673
  br label %sw.epilog, !dbg !1674

sw.epilog:                                        ; preds = %cont, %sw.bb6, %sw.bb4, %sw.bb1, %sw.bb
  ret i1 false, !dbg !1675
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal void @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_1E15_M_init_functorIRKS1_EEvRSt9_Any_dataOT_"(ptr noundef nonnull align 8 dereferenceable(16) %__functor, ptr noundef nonnull align 8 dereferenceable(8) %__f) #0 align 2 personality ptr @__gxx_personality_v0 !dbg !1676 {
entry:
  %__functor.addr = alloca ptr, align 8
  %__f.addr = alloca ptr, align 8
  %agg.tmp = alloca %"struct.std::integral_constant", align 1
  store ptr %__functor, ptr %__functor.addr, align 8
  store ptr %__f, ptr %__f.addr, align 8
  %0 = load ptr, ptr %__functor.addr, align 8, !dbg !1677
  %1 = load ptr, ptr %__f.addr, align 8, !dbg !1678
  invoke void @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_1E9_M_createIRKS1_EEvRSt9_Any_dataOT_St17integral_constantIbLb1EE"(ptr noundef nonnull align 8 dereferenceable(16) %0, ptr noundef nonnull align 8 dereferenceable(8) %1)
          to label %invoke.cont unwind label %terminate.lpad, !dbg !1679

invoke.cont:                                      ; preds = %entry
  ret void, !dbg !1680

terminate.lpad:                                   ; preds = %entry
  %2 = landingpad { ptr, i32 }
          catch ptr null, !dbg !1679
  %3 = extractvalue { ptr, i32 } %2, 0, !dbg !1679
  call void @__clang_call_terminate(ptr %3) #20, !dbg !1679
  unreachable, !dbg !1679
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal void @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_1E10_M_destroyERSt9_Any_dataSt17integral_constantIbLb1EE"(ptr noundef nonnull align 8 dereferenceable(16) %__victim) #0 align 2 !dbg !1681 {
entry:
  %0 = alloca %"struct.std::integral_constant", align 1
  %__victim.addr = alloca ptr, align 8
  store ptr %__victim, ptr %__victim.addr, align 8
  %1 = load ptr, ptr %__victim.addr, align 8, !dbg !1682
  %call = call noundef nonnull align 8 dereferenceable(8) ptr @"_ZNSt9_Any_data9_M_accessIZ4mainE3$_1EERT_v"(ptr noundef nonnull align 8 dereferenceable(16) %1) #16, !dbg !1683
  ret void, !dbg !1684
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal void @"_ZNSt14_Function_base13_Base_managerIZ4mainE3$_1E9_M_createIRKS1_EEvRSt9_Any_dataOT_St17integral_constantIbLb1EE"(ptr noundef nonnull align 8 dereferenceable(16) %__dest, ptr noundef nonnull align 8 dereferenceable(8) %__f) #0 align 2 !dbg !1685 {
entry:
  %0 = alloca %"struct.std::integral_constant", align 1
  %__dest.addr = alloca ptr, align 8
  %__f.addr = alloca ptr, align 8
  store ptr %__dest, ptr %__dest.addr, align 8
  store ptr %__f, ptr %__f.addr, align 8
  %1 = load ptr, ptr %__dest.addr, align 8, !dbg !1686
  %call = call noundef ptr @_ZNSt9_Any_data9_M_accessEv(ptr noundef nonnull align 8 dereferenceable(16) %1) #16, !dbg !1687
  %2 = load ptr, ptr %__f.addr, align 8, !dbg !1688
  call void @llvm.memcpy.p0.p0.i64(ptr align 8 %call, ptr align 8 %2, i64 8, i1 false), !dbg !1689
  ret void, !dbg !1690
}

; Function Attrs: mustprogress noinline nounwind uwtable
define internal noundef nonnull align 8 dereferenceable(8) ptr @"_ZNSt9_Any_data9_M_accessIZ4mainE3$_1EERT_v"(ptr noundef nonnull align 8 dereferenceable(16) %this) #0 align 2 !dbg !1691 {
entry:
  %this.addr = alloca ptr, align 8
  store ptr %this, ptr %this.addr, align 8
  %this1 = load ptr, ptr %this.addr, align 8
  %call = call noundef ptr @_ZNSt9_Any_data9_M_accessEv(ptr noundef nonnull align 8 dereferenceable(16) %this1) #16, !dbg !1692
  ret ptr %call, !dbg !1693
}

attributes #0 = { mustprogress noinline nounwind uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #1 = { nocallback nofree nounwind willreturn memory(argmem: write) }
attributes #2 = { mustprogress noinline uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #3 = { "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #4 = { nounwind "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #5 = { mustprogress noinline norecurse uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #6 = { nocallback nofree nosync nounwind willreturn memory(argmem: readwrite) }
attributes #7 = { nobuiltin allocsize(0) "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #8 = { noreturn "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #9 = { alwaysinline mustprogress nounwind uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #10 = { noinline noreturn nounwind uwtable "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #11 = { nocallback nofree nounwind willreturn memory(argmem: readwrite) }
attributes #12 = { alwaysinline mustprogress uwtable "frame-pointer"="all" "min-legal-vector-width"="0" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #13 = { nobuiltin nounwind "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #14 = { nounwind allocsize(0) "frame-pointer"="all" "no-trapping-math"="true" "stack-protector-buffer-size"="8" "target-cpu"="x86-64" "target-features"="+cmov,+cx8,+fxsr,+mmx,+sse,+sse2,+x87" "tune-cpu"="generic" }
attributes #15 = { cold noreturn nounwind }
attributes #16 = { nounwind }
attributes #17 = { noreturn }
attributes #18 = { builtin allocsize(0) }
attributes #19 = { nounwind allocsize(0) }
attributes #20 = { noreturn nounwind }
attributes #21 = { builtin nounwind }

!llvm.dbg.cu = !{!0}
!llvm.linker.options = !{}
!llvm.module.flags = !{!2, !3, !4, !5, !6, !7, !8}
!llvm.ident = !{!9}

!0 = distinct !DICompileUnit(language: DW_LANG_C_plus_plus_14, file: !1, producer: "Ubuntu clang version 18.1.3 (1ubuntu1)", isOptimized: false, runtimeVersion: 0, emissionKind: LineTablesOnly, splitDebugInlining: false, nameTableKind: None)
!1 = !DIFile(filename: "src/objects.cpp", directory: "/target", checksumkind: CSK_MD5, checksum: "a873151e88b4ac792a6f814b8faa84b8")
!2 = !{i32 7, !"Dwarf Version", i32 5}
!3 = !{i32 2, !"Debug Info Version", i32 3}
!4 = !{i32 1, !"wchar_size", i32 4}
!5 = !{i32 8, !"PIC Level", i32 2}
!6 = !{i32 7, !"PIE Level", i32 2}
!7 = !{i32 7, !"uwtable", i32 2}
!8 = !{i32 7, !"frame-pointer", i32 2}
!9 = !{!"Ubuntu clang version 18.1.3 (1ubuntu1)"}
!10 = distinct !DISubprogram(name: "may_write_directly", scope: !1, file: !1, line: 22, type: !11, scopeLine: 22, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!11 = !DISubroutineType(types: !12)
!12 = !{}
!13 = !DILocation(line: 22, column: 42, scope: !10)
!14 = !DILocation(line: 22, column: 45, scope: !10)
!15 = !DILocation(line: 22, column: 50, scope: !10)
!16 = !DILocation(line: 22, column: 55, scope: !10)
!17 = distinct !DISubprogram(name: "other_write_directly", scope: !1, file: !1, line: 23, type: !11, scopeLine: 23, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!18 = !DILocation(line: 23, column: 38, scope: !17)
!19 = !DILocation(line: 23, column: 40, scope: !17)
!20 = !DILocation(line: 23, column: 45, scope: !17)
!21 = distinct !DISubprogram(name: "other_only_reads", scope: !1, file: !1, line: 24, type: !11, scopeLine: 24, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!22 = !DILocation(line: 24, column: 52, scope: !21)
!23 = !DILocation(line: 24, column: 55, scope: !21)
!24 = !DILocation(line: 24, column: 45, scope: !21)
!25 = distinct !DISubprogram(name: "other_field", scope: !1, file: !1, line: 25, type: !11, scopeLine: 25, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!26 = !DILocation(line: 25, column: 35, scope: !25)
!27 = !DILocation(line: 25, column: 38, scope: !25)
!28 = !DILocation(line: 25, column: 43, scope: !25)
!29 = !DILocation(line: 25, column: 48, scope: !25)
!30 = distinct !DISubprogram(name: "may_overflow_into", scope: !1, file: !1, line: 26, type: !11, scopeLine: 26, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!31 = !DILocation(line: 26, column: 50, scope: !30)
!32 = !DILocation(line: 26, column: 53, scope: !30)
!33 = !DILocation(line: 26, column: 59, scope: !30)
!34 = !DILocation(line: 26, column: 48, scope: !30)
!35 = !DILocation(line: 26, column: 62, scope: !30)
!36 = !DILocation(line: 26, column: 67, scope: !30)
!37 = distinct !DISubprogram(name: "may_write_through_field", scope: !1, file: !1, line: 34, type: !11, scopeLine: 34, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!38 = !DILocation(line: 34, column: 42, scope: !37)
!39 = !DILocation(line: 34, column: 45, scope: !37)
!40 = !DILocation(line: 34, column: 54, scope: !37)
!41 = !DILocation(line: 34, column: 59, scope: !37)
!42 = !DILocation(line: 34, column: 64, scope: !37)
!43 = distinct !DISubprogram(name: "other_write_through_field", scope: !1, file: !1, line: 35, type: !11, scopeLine: 35, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!44 = !DILocation(line: 35, column: 45, scope: !43)
!45 = !DILocation(line: 35, column: 48, scope: !43)
!46 = !DILocation(line: 35, column: 55, scope: !43)
!47 = !DILocation(line: 35, column: 60, scope: !43)
!48 = distinct !DISubprogram(name: "may_write_through_variable", scope: !1, file: !1, line: 40, type: !11, scopeLine: 40, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!49 = !DILocation(line: 40, column: 37, scope: !48)
!50 = !DILocation(line: 40, column: 46, scope: !48)
!51 = !DILocation(line: 40, column: 51, scope: !48)
!52 = !DILocation(line: 40, column: 56, scope: !48)
!53 = distinct !DISubprogram(name: "other_write_through_variable", scope: !1, file: !1, line: 41, type: !11, scopeLine: 41, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!54 = !DILocation(line: 41, column: 45, scope: !53)
!55 = !DILocation(line: 41, column: 50, scope: !53)
!56 = distinct !DISubprogram(name: "may_write_through_vector", scope: !1, file: !1, line: 48, type: !11, scopeLine: 48, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!57 = !DILocation(line: 48, column: 43, scope: !56)
!58 = !DILocation(line: 48, column: 45, scope: !56)
!59 = !DILocation(line: 48, column: 54, scope: !56)
!60 = !DILocation(line: 48, column: 59, scope: !56)
!61 = !DILocation(line: 48, column: 64, scope: !56)
!62 = distinct !DISubprogram(name: "operator[]", scope: !63, file: !63, line: 1126, type: !11, scopeLine: 1127, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!63 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/stl_vector.h", directory: "", checksumkind: CSK_MD5, checksum: "514164964ac06e2061e9e779d8cf420e")
!64 = !DILocation(line: 1129, column: 17, scope: !62)
!65 = !DILocation(line: 1129, column: 25, scope: !62)
!66 = !DILocation(line: 1129, column: 36, scope: !62)
!67 = !DILocation(line: 1129, column: 34, scope: !62)
!68 = !DILocation(line: 1129, column: 2, scope: !62)
!69 = distinct !DISubprogram(name: "other_write_through_vector", scope: !1, file: !1, line: 49, type: !11, scopeLine: 49, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!70 = !DILocation(line: 49, column: 46, scope: !69)
!71 = !DILocation(line: 49, column: 48, scope: !69)
!72 = !DILocation(line: 49, column: 59, scope: !69)
!73 = !DILocation(line: 49, column: 64, scope: !69)
!74 = distinct !DISubprogram(name: "operator[]", scope: !63, file: !63, line: 1126, type: !11, scopeLine: 1127, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!75 = !DILocation(line: 1129, column: 17, scope: !74)
!76 = !DILocation(line: 1129, column: 25, scope: !74)
!77 = !DILocation(line: 1129, column: 36, scope: !74)
!78 = !DILocation(line: 1129, column: 34, scope: !74)
!79 = !DILocation(line: 1129, column: 2, scope: !74)
!80 = distinct !DISubprogram(name: "may_write_through_void", scope: !1, file: !1, line: 52, type: !11, scopeLine: 52, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!81 = !DILocation(line: 52, column: 66, scope: !80)
!82 = !DILocation(line: 52, column: 70, scope: !80)
!83 = !DILocation(line: 52, column: 75, scope: !80)
!84 = !DILocation(line: 52, column: 80, scope: !80)
!85 = distinct !DISubprogram(name: "may_write_through_number", scope: !1, file: !1, line: 53, type: !11, scopeLine: 53, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!86 = !DILocation(line: 53, column: 82, scope: !85)
!87 = !DILocation(line: 53, column: 51, scope: !85)
!88 = !DILocation(line: 53, column: 86, scope: !85)
!89 = !DILocation(line: 53, column: 91, scope: !85)
!90 = !DILocation(line: 53, column: 96, scope: !85)
!91 = distinct !DISubprogram(name: "other_write_through_void", scope: !1, file: !1, line: 54, type: !11, scopeLine: 54, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!92 = !DILocation(line: 54, column: 62, scope: !91)
!93 = !DILocation(line: 54, column: 65, scope: !91)
!94 = !DILocation(line: 54, column: 70, scope: !91)
!95 = distinct !DISubprogram(name: "may_clear", scope: !1, file: !1, line: 55, type: !11, scopeLine: 55, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!96 = !DILocation(line: 55, column: 54, scope: !95)
!97 = !DILocation(line: 55, column: 60, scope: !95)
!98 = !DILocation(line: 55, column: 42, scope: !95)
!99 = !DILocation(line: 55, column: 64, scope: !95)
!100 = distinct !DISubprogram(name: "may_write_through_base", scope: !1, file: !1, line: 68, type: !11, scopeLine: 68, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!101 = !DILocation(line: 68, column: 63, scope: !100)
!102 = !DILocation(line: 68, column: 67, scope: !100)
!103 = !DILocation(line: 68, column: 75, scope: !100)
!104 = !DILocation(line: 68, column: 80, scope: !100)
!105 = !DILocation(line: 68, column: 85, scope: !100)
!106 = distinct !DISubprogram(name: "may_write_through_first", scope: !1, file: !1, line: 69, type: !11, scopeLine: 69, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!107 = !DILocation(line: 69, column: 41, scope: !106)
!108 = !DILocation(line: 69, column: 43, scope: !106)
!109 = !DILocation(line: 69, column: 48, scope: !106)
!110 = distinct !DISubprogram(name: "other_write_beside", scope: !1, file: !1, line: 70, type: !11, scopeLine: 70, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!111 = !DILocation(line: 70, column: 37, scope: !110)
!112 = !DILocation(line: 70, column: 40, scope: !110)
!113 = !DILocation(line: 70, column: 45, scope: !110)
!114 = !DILocation(line: 70, column: 50, scope: !110)
!115 = distinct !DISubprogram(name: "may_write_when_called", scope: !1, file: !1, line: 74, type: !11, scopeLine: 74, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!116 = !DILocation(line: 74, column: 65, scope: !115)
!117 = !DILocation(line: 74, column: 69, scope: !115)
!118 = !DILocation(line: 74, column: 74, scope: !115)
!119 = !DILocation(line: 74, column: 79, scope: !115)
!120 = distinct !DISubprogram(name: "calls", scope: !1, file: !1, line: 75, type: !11, scopeLine: 75, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!121 = !DILocation(line: 75, column: 35, scope: !120)
!122 = !DILocation(line: 75, column: 37, scope: !120)
!123 = !DILocation(line: 75, column: 41, scope: !120)
!124 = distinct !DISubprogram(name: "run_all", scope: !1, file: !1, line: 87, type: !11, scopeLine: 87, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!125 = !DILocation(line: 87, column: 51, scope: !124)
!126 = !DILocation(line: 87, column: 57, scope: !124)
!127 = distinct !DISubprogram(name: "operator()", scope: !128, file: !128, line: 587, type: !11, scopeLine: 588, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!128 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/std_function.h", directory: "")
!129 = !DILocation(line: 589, column: 6, scope: !127)
!130 = !DILocation(line: 590, column: 4, scope: !127)
!131 = !DILocation(line: 591, column: 9, scope: !127)
!132 = !DILocation(line: 591, column: 20, scope: !127)
!133 = !DILocation(line: 591, column: 2, scope: !127)
!134 = distinct !DISubprogram(name: "other_with_function", scope: !1, file: !1, line: 88, type: !11, scopeLine: 88, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!135 = !DILocation(line: 88, column: 63, scope: !134)
!136 = !DILocation(line: 88, column: 69, scope: !134)
!137 = distinct !DISubprogram(name: "may_write_what_outside_returns", scope: !1, file: !1, line: 93, type: !11, scopeLine: 93, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!138 = !DILocation(line: 93, column: 41, scope: !137)
!139 = !DILocation(line: 93, column: 59, scope: !137)
!140 = !DILocation(line: 93, column: 64, scope: !137)
!141 = !DILocation(line: 93, column: 69, scope: !137)
!142 = distinct !DISubprogram(name: "may_write_cells", scope: !1, file: !1, line: 96, type: !11, scopeLine: 96, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!143 = !DILocation(line: 96, column: 39, scope: !142)
!144 = !DILocation(line: 96, column: 42, scope: !142)
!145 = !DILocation(line: 96, column: 51, scope: !142)
!146 = !DILocation(line: 96, column: 56, scope: !142)
!147 = distinct !DISubprogram(name: "may_release_cells", scope: !1, file: !1, line: 97, type: !11, scopeLine: 97, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!148 = !DILocation(line: 97, column: 51, scope: !147)
!149 = !DILocation(line: 97, column: 54, scope: !147)
!150 = !DILocation(line: 97, column: 41, scope: !147)
!151 = !DILocation(line: 97, column: 62, scope: !147)
!152 = distinct !DISubprogram(name: "may_change_name", scope: !1, file: !1, line: 98, type: !11, scopeLine: 98, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!153 = !DILocation(line: 98, column: 39, scope: !152)
!154 = !DILocation(line: 98, column: 42, scope: !152)
!155 = !DILocation(line: 98, column: 47, scope: !152)
!156 = !DILocation(line: 98, column: 55, scope: !152)
!157 = distinct !DISubprogram(name: "operator+=", scope: !158, file: !158, line: 1376, type: !11, scopeLine: 1377, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!158 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/basic_string.h", directory: "")
!159 = !DILocation(line: 1377, column: 29, scope: !157)
!160 = !DILocation(line: 1377, column: 22, scope: !157)
!161 = !DILocation(line: 1377, column: 9, scope: !157)
!162 = distinct !DISubprogram(name: "other_change_name", scope: !1, file: !1, line: 99, type: !11, scopeLine: 99, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!163 = !DILocation(line: 99, column: 42, scope: !162)
!164 = !DILocation(line: 99, column: 44, scope: !162)
!165 = !DILocation(line: 99, column: 52, scope: !162)
!166 = distinct !DISubprogram(name: "never_runs", scope: !1, file: !1, line: 102, type: !11, scopeLine: 102, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!167 = !DILocation(line: 102, column: 34, scope: !166)
!168 = !DILocation(line: 102, column: 37, scope: !166)
!169 = !DILocation(line: 102, column: 42, scope: !166)
!170 = !DILocation(line: 102, column: 48, scope: !166)
!171 = distinct !DISubprogram(name: "main", scope: !1, file: !1, line: 104, type: !11, scopeLine: 104, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!172 = !DILocation(line: 105, column: 5, scope: !171)
!173 = !DILocation(line: 105, column: 9, scope: !171)
!174 = !DILocation(line: 106, column: 5, scope: !171)
!175 = !DILocation(line: 106, column: 16, scope: !171)
!176 = !DILocation(line: 107, column: 5, scope: !171)
!177 = !DILocation(line: 108, column: 5, scope: !171)
!178 = !DILocation(line: 109, column: 5, scope: !171)
!179 = !DILocation(line: 110, column: 5, scope: !171)
!180 = !DILocation(line: 111, column: 28, scope: !171)
!181 = !DILocation(line: 111, column: 5, scope: !171)
!182 = !DILocation(line: 113, column: 5, scope: !171)
!183 = !DILocation(line: 113, column: 16, scope: !171)
!184 = !DILocation(line: 114, column: 5, scope: !171)
!185 = !DILocation(line: 114, column: 16, scope: !171)
!186 = !DILocation(line: 115, column: 5, scope: !171)
!187 = !DILocation(line: 116, column: 5, scope: !171)
!188 = !DILocation(line: 118, column: 5, scope: !171)
!189 = !DILocation(line: 118, column: 16, scope: !171)
!190 = !DILocation(line: 119, column: 13, scope: !171)
!191 = !DILocation(line: 120, column: 5, scope: !171)
!192 = !DILocation(line: 121, column: 5, scope: !171)
!193 = !DILocation(line: 123, column: 5, scope: !171)
!194 = !DILocation(line: 123, column: 11, scope: !171)
!195 = !DILocation(line: 124, column: 11, scope: !171)
!196 = !DILocation(line: 124, column: 26, scope: !171)
!197 = !DILocation(line: 124, column: 30, scope: !171)
!198 = !DILocation(line: 124, column: 16, scope: !171)
!199 = !DILocation(line: 124, column: 5, scope: !171)
!200 = !DILocation(line: 125, column: 11, scope: !171)
!201 = !DILocation(line: 125, column: 29, scope: !171)
!202 = !DILocation(line: 125, column: 19, scope: !171)
!203 = !DILocation(line: 125, column: 5, scope: !171)
!204 = !DILocation(line: 126, column: 5, scope: !171)
!205 = !DILocation(line: 127, column: 5, scope: !171)
!206 = !DILocation(line: 129, column: 5, scope: !171)
!207 = !DILocation(line: 129, column: 16, scope: !171)
!208 = !DILocation(line: 130, column: 5, scope: !171)
!209 = !DILocation(line: 131, column: 30, scope: !171)
!210 = !DILocation(line: 131, column: 5, scope: !171)
!211 = !DILocation(line: 132, column: 5, scope: !171)
!212 = !DILocation(line: 133, column: 19, scope: !171)
!213 = !DILocation(line: 133, column: 5, scope: !171)
!214 = !DILocation(line: 135, column: 5, scope: !171)
!215 = !DILocation(line: 135, column: 13, scope: !171)
!216 = !DILocation(line: 136, column: 5, scope: !171)
!217 = !DILocation(line: 136, column: 11, scope: !171)
!218 = !DILocation(line: 137, column: 5, scope: !171)
!219 = !DILocation(line: 138, column: 36, scope: !171)
!220 = !DILocation(line: 138, column: 42, scope: !171)
!221 = !DILocation(line: 138, column: 5, scope: !171)
!222 = !DILocation(line: 139, column: 5, scope: !171)
!223 = !DILocation(line: 141, column: 5, scope: !171)
!224 = !DILocation(line: 141, column: 16, scope: !171)
!225 = !DILocation(line: 142, column: 5, scope: !171)
!226 = !DILocation(line: 143, column: 5, scope: !171)
!227 = !DILocation(line: 143, column: 11, scope: !171)
!228 = !DILocation(line: 144, column: 11, scope: !171)
!229 = !DILocation(line: 144, column: 19, scope: !171)
!230 = !DILocation(line: 145, column: 5, scope: !171)
!231 = !DILocation(line: 145, column: 11, scope: !171)
!232 = !DILocation(line: 146, column: 11, scope: !171)
!233 = !DILocation(line: 146, column: 18, scope: !171)
!234 = !DILocation(line: 147, column: 5, scope: !171)
!235 = !DILocation(line: 147, column: 23, scope: !171)
!236 = !DILocation(line: 148, column: 21, scope: !171)
!237 = !DILocation(line: 148, column: 19, scope: !171)
!238 = !DILocation(line: 166, column: 1, scope: !171)
!239 = !DILocation(line: 148, column: 10, scope: !171)
!240 = !DILocation(line: 148, column: 17, scope: !171)
!241 = !DILocation(line: 148, column: 29, scope: !171)
!242 = !DILocation(line: 148, column: 32, scope: !171)
!243 = !DILocation(line: 148, column: 38, scope: !171)
!244 = !DILocation(line: 148, column: 5, scope: !171)
!245 = distinct !{!245, !244, !243}
!246 = !DILocation(line: 149, column: 13, scope: !171)
!247 = !DILocation(line: 149, column: 5, scope: !171)
!248 = !DILocation(line: 150, column: 25, scope: !171)
!249 = !DILocation(line: 150, column: 5, scope: !171)
!250 = !DILocation(line: 152, column: 5, scope: !171)
!251 = !DILocation(line: 152, column: 16, scope: !171)
!252 = !DILocation(line: 153, column: 5, scope: !171)
!253 = !DILocation(line: 154, column: 5, scope: !171)
!254 = !DILocation(line: 156, column: 5, scope: !171)
!255 = !DILocation(line: 156, column: 16, scope: !171)
!256 = !DILocation(line: 157, column: 5, scope: !171)
!257 = !DILocation(line: 158, column: 5, scope: !171)
!258 = !DILocation(line: 159, column: 5, scope: !171)
!259 = !DILocation(line: 160, column: 5, scope: !171)
!260 = !DILocation(line: 160, column: 17, scope: !171)
!261 = !DILocation(line: 161, column: 5, scope: !171)
!262 = !DILocation(line: 163, column: 5, scope: !171)
!263 = !DILocation(line: 163, column: 16, scope: !171)
!264 = !DILocation(line: 164, column: 15, scope: !171)
!265 = !DILocation(line: 164, column: 8, scope: !171)
!266 = !DILocation(line: 164, column: 13, scope: !171)
!267 = !DILocation(line: 165, column: 12, scope: !171)
!268 = !DILocation(line: 165, column: 5, scope: !171)
!269 = distinct !DISubprogram(name: "Counter", scope: !1, file: !1, line: 14, type: !11, scopeLine: 14, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!270 = !DILocation(line: 15, column: 9, scope: !269)
!271 = !DILocation(line: 16, column: 10, scope: !269)
!272 = !DILocation(line: 16, column: 37, scope: !269)
!273 = !DILocation(line: 14, column: 25, scope: !269)
!274 = !DILocation(line: 18, column: 9, scope: !269)
!275 = distinct !DISubprogram(name: "Counter", scope: !1, file: !1, line: 14, type: !11, scopeLine: 14, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!276 = !DILocation(line: 15, column: 9, scope: !275)
!277 = !DILocation(line: 16, column: 10, scope: !275)
!278 = !DILocation(line: 16, column: 37, scope: !275)
!279 = !DILocation(line: 14, column: 25, scope: !275)
!280 = !DILocation(line: 18, column: 9, scope: !275)
!281 = distinct !DISubprogram(name: "Counter", scope: !1, file: !1, line: 14, type: !11, scopeLine: 14, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!282 = !DILocation(line: 15, column: 9, scope: !281)
!283 = !DILocation(line: 16, column: 10, scope: !281)
!284 = !DILocation(line: 16, column: 37, scope: !281)
!285 = !DILocation(line: 14, column: 25, scope: !281)
!286 = !DILocation(line: 18, column: 9, scope: !281)
!287 = distinct !DISubprogram(name: "Table", scope: !1, file: !1, line: 44, type: !11, scopeLine: 44, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!288 = !DILocation(line: 44, column: 8, scope: !287)
!289 = distinct !DISubprogram(name: "push_back", scope: !63, file: !63, line: 1298, type: !11, scopeLine: 1299, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!290 = !DILocation(line: 1299, column: 32, scope: !289)
!291 = !DILocation(line: 1299, column: 9, scope: !289)
!292 = !DILocation(line: 1299, column: 39, scope: !289)
!293 = distinct !DISubprogram(name: "Counter", scope: !1, file: !1, line: 14, type: !11, scopeLine: 14, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!294 = !DILocation(line: 15, column: 9, scope: !293)
!295 = !DILocation(line: 16, column: 10, scope: !293)
!296 = !DILocation(line: 16, column: 37, scope: !293)
!297 = !DILocation(line: 14, column: 25, scope: !293)
!298 = !DILocation(line: 18, column: 9, scope: !293)
!299 = distinct !DISubprogram(name: "push_back", scope: !63, file: !63, line: 1298, type: !11, scopeLine: 1299, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!300 = !DILocation(line: 1299, column: 32, scope: !299)
!301 = !DILocation(line: 1299, column: 9, scope: !299)
!302 = !DILocation(line: 1299, column: 39, scope: !299)
!303 = distinct !DISubprogram(name: "Counter", scope: !1, file: !1, line: 14, type: !11, scopeLine: 14, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!304 = !DILocation(line: 15, column: 9, scope: !303)
!305 = !DILocation(line: 16, column: 10, scope: !303)
!306 = !DILocation(line: 16, column: 37, scope: !303)
!307 = !DILocation(line: 14, column: 25, scope: !303)
!308 = !DILocation(line: 18, column: 9, scope: !303)
!309 = distinct !DISubprogram(name: "Derived", scope: !1, file: !1, line: 61, type: !11, scopeLine: 61, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!310 = !DILocation(line: 61, column: 8, scope: !309)
!311 = distinct !DISubprogram(name: "Whole", scope: !1, file: !1, line: 64, type: !11, scopeLine: 64, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!312 = !DILocation(line: 64, column: 8, scope: !311)
!313 = distinct !DISubprogram(name: "Counter", scope: !1, file: !1, line: 14, type: !11, scopeLine: 14, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!314 = !DILocation(line: 15, column: 9, scope: !313)
!315 = !DILocation(line: 16, column: 10, scope: !313)
!316 = !DILocation(line: 16, column: 37, scope: !313)
!317 = !DILocation(line: 14, column: 25, scope: !313)
!318 = !DILocation(line: 18, column: 9, scope: !313)
!319 = distinct !DISubprogram(name: "Holds", scope: !1, file: !1, line: 79, type: !11, scopeLine: 79, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!320 = !DILocation(line: 79, column: 8, scope: !319)
!321 = !DILocation(line: 80, column: 17, scope: !319)
!322 = distinct !DISubprogram(name: "Apart", scope: !1, file: !1, line: 83, type: !11, scopeLine: 83, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!323 = !DILocation(line: 83, column: 8, scope: !322)
!324 = !DILocation(line: 84, column: 10, scope: !322)
!325 = distinct !DISubprogram(name: "function<(lambda at src/objects.cpp:149:13), void>", scope: !128, file: !128, line: 435, type: !11, scopeLine: 438, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!326 = !DILocation(line: 437, column: 4, scope: !325)
!327 = !DILocation(line: 668, column: 21, scope: !325)
!328 = !DILocation(line: 447, column: 43, scope: !325)
!329 = !DILocation(line: 447, column: 8, scope: !325)
!330 = !DILocation(line: 449, column: 37, scope: !325)
!331 = !DILocation(line: 450, column: 32, scope: !325)
!332 = !DILocation(line: 449, column: 8, scope: !325)
!333 = !DILocation(line: 451, column: 8, scope: !325)
!334 = !DILocation(line: 451, column: 19, scope: !325)
!335 = !DILocation(line: 452, column: 8, scope: !325)
!336 = !DILocation(line: 452, column: 19, scope: !325)
!337 = !DILocation(line: 453, column: 6, scope: !325)
!338 = !DILocation(line: 454, column: 2, scope: !325)
!339 = distinct !DISubprogram(name: "~function", scope: !128, file: !128, line: 111, type: !11, scopeLine: 111, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!340 = !DILocation(line: 111, column: 11, scope: !339)
!341 = distinct !DISubprogram(name: "function<(lambda at src/objects.cpp:150:25), void>", scope: !128, file: !128, line: 435, type: !11, scopeLine: 438, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!342 = !DILocation(line: 437, column: 4, scope: !341)
!343 = !DILocation(line: 668, column: 21, scope: !341)
!344 = !DILocation(line: 447, column: 43, scope: !341)
!345 = !DILocation(line: 447, column: 8, scope: !341)
!346 = !DILocation(line: 449, column: 37, scope: !341)
!347 = !DILocation(line: 450, column: 32, scope: !341)
!348 = !DILocation(line: 449, column: 8, scope: !341)
!349 = !DILocation(line: 451, column: 8, scope: !341)
!350 = !DILocation(line: 451, column: 19, scope: !341)
!351 = !DILocation(line: 452, column: 8, scope: !341)
!352 = !DILocation(line: 452, column: 19, scope: !341)
!353 = !DILocation(line: 453, column: 6, scope: !341)
!354 = !DILocation(line: 454, column: 2, scope: !341)
!355 = distinct !DISubprogram(name: "Counter", scope: !1, file: !1, line: 14, type: !11, scopeLine: 14, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!356 = !DILocation(line: 15, column: 9, scope: !355)
!357 = !DILocation(line: 16, column: 10, scope: !355)
!358 = !DILocation(line: 16, column: 37, scope: !355)
!359 = !DILocation(line: 14, column: 25, scope: !355)
!360 = !DILocation(line: 18, column: 9, scope: !355)
!361 = distinct !DISubprogram(name: "Counter", scope: !1, file: !1, line: 14, type: !11, scopeLine: 14, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!362 = !DILocation(line: 15, column: 9, scope: !361)
!363 = !DILocation(line: 16, column: 10, scope: !361)
!364 = !DILocation(line: 16, column: 37, scope: !361)
!365 = !DILocation(line: 14, column: 25, scope: !361)
!366 = !DILocation(line: 18, column: 9, scope: !361)
!367 = distinct !DISubprogram(name: "basic_string", scope: !158, file: !158, line: 522, type: !11, scopeLine: 525, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!368 = !DILocation(line: 524, column: 9, scope: !367)
!369 = !DILocation(line: 524, column: 21, scope: !367)
!370 = !DILocation(line: 526, column: 2, scope: !367)
!371 = !DILocation(line: 527, column: 2, scope: !367)
!372 = !DILocation(line: 528, column: 7, scope: !367)
!373 = distinct !DISubprogram(name: "Counter", scope: !1, file: !1, line: 14, type: !11, scopeLine: 14, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!374 = !DILocation(line: 15, column: 9, scope: !373)
!375 = !DILocation(line: 16, column: 10, scope: !373)
!376 = !DILocation(line: 16, column: 37, scope: !373)
!377 = !DILocation(line: 14, column: 25, scope: !373)
!378 = !DILocation(line: 18, column: 9, scope: !373)
!379 = distinct !DISubprogram(name: "~Counter", scope: !1, file: !1, line: 14, type: !11, scopeLine: 14, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!380 = !DILocation(line: 14, column: 25, scope: !379)
!381 = distinct !DISubprogram(name: "~basic_string", scope: !158, file: !158, line: 803, type: !11, scopeLine: 804, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!382 = !DILocation(line: 804, column: 9, scope: !381)
!383 = !DILocation(line: 804, column: 23, scope: !381)
!384 = distinct !DISubprogram(name: "~Counter", scope: !1, file: !1, line: 14, type: !11, scopeLine: 14, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!385 = !DILocation(line: 14, column: 25, scope: !384)
!386 = distinct !DISubprogram(name: "~Counter", scope: !1, file: !1, line: 14, type: !11, scopeLine: 14, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!387 = !DILocation(line: 14, column: 25, scope: !386)
!388 = distinct !DISubprogram(name: "~Counter", scope: !1, file: !1, line: 14, type: !11, scopeLine: 14, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!389 = !DILocation(line: 14, column: 25, scope: !388)
!390 = distinct !DISubprogram(name: "~Whole", scope: !1, file: !1, line: 64, type: !11, scopeLine: 64, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!391 = !DILocation(line: 64, column: 8, scope: !390)
!392 = distinct !DISubprogram(name: "~Derived", scope: !1, file: !1, line: 61, type: !11, scopeLine: 61, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!393 = !DILocation(line: 61, column: 8, scope: !392)
!394 = distinct !DISubprogram(name: "~Counter", scope: !1, file: !1, line: 14, type: !11, scopeLine: 14, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!395 = !DILocation(line: 14, column: 25, scope: !394)
!396 = distinct !DISubprogram(name: "~Table", scope: !1, file: !1, line: 44, type: !11, scopeLine: 44, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!397 = !DILocation(line: 44, column: 8, scope: !396)
!398 = distinct !DISubprogram(name: "~Counter", scope: !1, file: !1, line: 14, type: !11, scopeLine: 14, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!399 = !DILocation(line: 14, column: 25, scope: !398)
!400 = distinct !DISubprogram(name: "~Counter", scope: !1, file: !1, line: 14, type: !11, scopeLine: 14, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!401 = !DILocation(line: 14, column: 25, scope: !400)
!402 = distinct !DISubprogram(name: "~Counter", scope: !1, file: !1, line: 14, type: !11, scopeLine: 14, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!403 = !DILocation(line: 14, column: 25, scope: !402)
!404 = distinct !DISubprogram(name: "append", scope: !158, file: !158, line: 1469, type: !11, scopeLine: 1470, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!405 = !DILocation(line: 1472, column: 2, scope: !404)
!406 = !DILocation(line: 1472, column: 44, scope: !404)
!407 = !DILocation(line: 1472, column: 24, scope: !404)
!408 = !DILocation(line: 1472, column: 18, scope: !404)
!409 = !DILocation(line: 1473, column: 32, scope: !404)
!410 = !DILocation(line: 1473, column: 2, scope: !404)
!411 = !DILocation(line: 1474, column: 19, scope: !404)
!412 = !DILocation(line: 1474, column: 24, scope: !404)
!413 = !DILocation(line: 1474, column: 9, scope: !404)
!414 = !DILocation(line: 1475, column: 7, scope: !404)
!415 = !DILocation(line: 1474, column: 2, scope: !404)
!416 = distinct !DISubprogram(name: "length", scope: !417, file: !417, line: 393, type: !11, scopeLine: 394, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!417 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/char_traits.h", directory: "")
!418 = !DILocation(line: 399, column: 26, scope: !416)
!419 = !DILocation(line: 399, column: 9, scope: !416)
!420 = !DILocation(line: 399, column: 2, scope: !416)
!421 = distinct !DISubprogram(name: "_M_check_length", scope: !158, file: !158, line: 397, type: !11, scopeLine: 398, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!422 = !DILocation(line: 399, column: 12, scope: !421)
!423 = !DILocation(line: 399, column: 32, scope: !421)
!424 = !DILocation(line: 399, column: 41, scope: !421)
!425 = !DILocation(line: 399, column: 39, scope: !421)
!426 = !DILocation(line: 399, column: 23, scope: !421)
!427 = !DILocation(line: 399, column: 49, scope: !421)
!428 = !DILocation(line: 399, column: 47, scope: !421)
!429 = !DILocation(line: 399, column: 6, scope: !421)
!430 = !DILocation(line: 400, column: 25, scope: !421)
!431 = !DILocation(line: 400, column: 4, scope: !421)
!432 = !DILocation(line: 401, column: 7, scope: !421)
!433 = distinct !DISubprogram(name: "_M_append", scope: !434, file: !434, line: 414, type: !11, scopeLine: 415, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!434 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/basic_string.tcc", directory: "")
!435 = !DILocation(line: 416, column: 7, scope: !433)
!436 = !DILocation(line: 416, column: 31, scope: !433)
!437 = !DILocation(line: 416, column: 43, scope: !433)
!438 = !DILocation(line: 416, column: 35, scope: !433)
!439 = !DILocation(line: 416, column: 23, scope: !433)
!440 = !DILocation(line: 418, column: 11, scope: !433)
!441 = !DILocation(line: 418, column: 26, scope: !433)
!442 = !DILocation(line: 418, column: 17, scope: !433)
!443 = !DILocation(line: 420, column: 8, scope: !433)
!444 = !DILocation(line: 421, column: 26, scope: !433)
!445 = !DILocation(line: 421, column: 44, scope: !433)
!446 = !DILocation(line: 421, column: 36, scope: !433)
!447 = !DILocation(line: 421, column: 52, scope: !433)
!448 = !DILocation(line: 421, column: 57, scope: !433)
!449 = !DILocation(line: 421, column: 6, scope: !433)
!450 = !DILocation(line: 422, column: 2, scope: !433)
!451 = !DILocation(line: 424, column: 24, scope: !433)
!452 = !DILocation(line: 424, column: 46, scope: !433)
!453 = !DILocation(line: 424, column: 51, scope: !433)
!454 = !DILocation(line: 424, column: 8, scope: !433)
!455 = !DILocation(line: 426, column: 27, scope: !433)
!456 = !DILocation(line: 426, column: 13, scope: !433)
!457 = !DILocation(line: 428, column: 5, scope: !433)
!458 = !DILocation(line: 427, column: 7, scope: !433)
!459 = distinct !DISubprogram(name: "max_size", scope: !158, file: !158, line: 1084, type: !11, scopeLine: 1085, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!460 = !DILocation(line: 1085, column: 41, scope: !459)
!461 = !DILocation(line: 1085, column: 17, scope: !459)
!462 = !DILocation(line: 1085, column: 61, scope: !459)
!463 = !DILocation(line: 1085, column: 66, scope: !459)
!464 = !DILocation(line: 1085, column: 9, scope: !459)
!465 = distinct !DISubprogram(name: "size", scope: !158, file: !158, line: 1071, type: !11, scopeLine: 1072, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!466 = !DILocation(line: 1072, column: 16, scope: !465)
!467 = !DILocation(line: 1072, column: 9, scope: !465)
!468 = distinct !DISubprogram(name: "max_size", scope: !469, file: !469, line: 571, type: !11, scopeLine: 572, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!469 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/alloc_traits.h", directory: "", checksumkind: CSK_MD5, checksum: "ba5569b3568669c1c77efc18640dd1aa")
!470 = !DILocation(line: 576, column: 2, scope: !468)
!471 = distinct !DISubprogram(name: "_M_get_allocator", scope: !158, file: !158, line: 341, type: !11, scopeLine: 342, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!472 = !DILocation(line: 342, column: 16, scope: !471)
!473 = !DILocation(line: 342, column: 9, scope: !471)
!474 = distinct !DISubprogram(name: "capacity", scope: !158, file: !158, line: 1169, type: !11, scopeLine: 1170, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!475 = !DILocation(line: 1171, column: 9, scope: !474)
!476 = !DILocation(line: 1172, column: 25, scope: !474)
!477 = !DILocation(line: 1171, column: 2, scope: !474)
!478 = distinct !DISubprogram(name: "_S_copy", scope: !158, file: !158, line: 425, type: !11, scopeLine: 426, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!479 = !DILocation(line: 427, column: 6, scope: !478)
!480 = !DILocation(line: 427, column: 10, scope: !478)
!481 = !DILocation(line: 428, column: 25, scope: !478)
!482 = !DILocation(line: 428, column: 31, scope: !478)
!483 = !DILocation(line: 428, column: 4, scope: !478)
!484 = !DILocation(line: 430, column: 22, scope: !478)
!485 = !DILocation(line: 430, column: 27, scope: !478)
!486 = !DILocation(line: 430, column: 32, scope: !478)
!487 = !DILocation(line: 430, column: 4, scope: !478)
!488 = !DILocation(line: 431, column: 7, scope: !478)
!489 = distinct !DISubprogram(name: "_M_data", scope: !158, file: !158, line: 222, type: !11, scopeLine: 223, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!490 = !DILocation(line: 223, column: 16, scope: !489)
!491 = !DILocation(line: 223, column: 28, scope: !489)
!492 = !DILocation(line: 223, column: 9, scope: !489)
!493 = distinct !DISubprogram(name: "_M_mutate", scope: !434, file: !434, line: 326, type: !11, scopeLine: 328, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!494 = !DILocation(line: 329, column: 7, scope: !493)
!495 = !DILocation(line: 329, column: 36, scope: !493)
!496 = !DILocation(line: 329, column: 47, scope: !493)
!497 = !DILocation(line: 329, column: 45, scope: !493)
!498 = !DILocation(line: 329, column: 55, scope: !493)
!499 = !DILocation(line: 329, column: 53, scope: !493)
!500 = !DILocation(line: 329, column: 23, scope: !493)
!501 = !DILocation(line: 331, column: 7, scope: !493)
!502 = !DILocation(line: 331, column: 34, scope: !493)
!503 = !DILocation(line: 331, column: 45, scope: !493)
!504 = !DILocation(line: 331, column: 43, scope: !493)
!505 = !DILocation(line: 331, column: 54, scope: !493)
!506 = !DILocation(line: 331, column: 52, scope: !493)
!507 = !DILocation(line: 331, column: 17, scope: !493)
!508 = !DILocation(line: 332, column: 7, scope: !493)
!509 = !DILocation(line: 332, column: 47, scope: !493)
!510 = !DILocation(line: 332, column: 21, scope: !493)
!511 = !DILocation(line: 332, column: 15, scope: !493)
!512 = !DILocation(line: 334, column: 11, scope: !493)
!513 = !DILocation(line: 335, column: 16, scope: !493)
!514 = !DILocation(line: 335, column: 21, scope: !493)
!515 = !DILocation(line: 335, column: 32, scope: !493)
!516 = !DILocation(line: 335, column: 2, scope: !493)
!517 = !DILocation(line: 336, column: 11, scope: !493)
!518 = !DILocation(line: 336, column: 15, scope: !493)
!519 = !DILocation(line: 336, column: 18, scope: !493)
!520 = !DILocation(line: 337, column: 16, scope: !493)
!521 = !DILocation(line: 337, column: 22, scope: !493)
!522 = !DILocation(line: 337, column: 20, scope: !493)
!523 = !DILocation(line: 337, column: 29, scope: !493)
!524 = !DILocation(line: 337, column: 34, scope: !493)
!525 = !DILocation(line: 337, column: 2, scope: !493)
!526 = !DILocation(line: 338, column: 11, scope: !493)
!527 = !DILocation(line: 339, column: 16, scope: !493)
!528 = !DILocation(line: 339, column: 22, scope: !493)
!529 = !DILocation(line: 339, column: 20, scope: !493)
!530 = !DILocation(line: 339, column: 30, scope: !493)
!531 = !DILocation(line: 339, column: 28, scope: !493)
!532 = !DILocation(line: 340, column: 9, scope: !493)
!533 = !DILocation(line: 340, column: 21, scope: !493)
!534 = !DILocation(line: 340, column: 19, scope: !493)
!535 = !DILocation(line: 340, column: 29, scope: !493)
!536 = !DILocation(line: 340, column: 27, scope: !493)
!537 = !DILocation(line: 340, column: 37, scope: !493)
!538 = !DILocation(line: 339, column: 2, scope: !493)
!539 = !DILocation(line: 342, column: 7, scope: !493)
!540 = !DILocation(line: 343, column: 15, scope: !493)
!541 = !DILocation(line: 343, column: 7, scope: !493)
!542 = !DILocation(line: 344, column: 19, scope: !493)
!543 = !DILocation(line: 344, column: 7, scope: !493)
!544 = !DILocation(line: 345, column: 5, scope: !493)
!545 = distinct !DISubprogram(name: "_M_set_length", scope: !158, file: !158, line: 254, type: !11, scopeLine: 255, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!546 = !DILocation(line: 256, column: 12, scope: !545)
!547 = !DILocation(line: 256, column: 2, scope: !545)
!548 = !DILocation(line: 257, column: 22, scope: !545)
!549 = !DILocation(line: 257, column: 32, scope: !545)
!550 = !DILocation(line: 257, column: 38, scope: !545)
!551 = !DILocation(line: 257, column: 2, scope: !545)
!552 = !DILocation(line: 258, column: 7, scope: !545)
!553 = distinct !DISubprogram(name: "_M_is_local", scope: !158, file: !158, line: 262, type: !11, scopeLine: 263, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!554 = !DILocation(line: 264, column: 6, scope: !553)
!555 = !DILocation(line: 264, column: 19, scope: !553)
!556 = !DILocation(line: 264, column: 16, scope: !553)
!557 = !DILocation(line: 266, column: 10, scope: !553)
!558 = !DILocation(line: 266, column: 27, scope: !553)
!559 = !DILocation(line: 267, column: 8, scope: !553)
!560 = !DILocation(line: 268, column: 6, scope: !553)
!561 = !DILocation(line: 270, column: 2, scope: !553)
!562 = !DILocation(line: 271, column: 7, scope: !553)
!563 = distinct !DISubprogram(name: "_M_local_data", scope: !158, file: !158, line: 238, type: !11, scopeLine: 239, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!564 = !DILocation(line: 241, column: 57, scope: !563)
!565 = !DILocation(line: 241, column: 56, scope: !563)
!566 = !DILocation(line: 241, column: 9, scope: !563)
!567 = !DILocation(line: 241, column: 2, scope: !563)
!568 = distinct !DISubprogram(name: "pointer_to", scope: !569, file: !569, line: 141, type: !11, scopeLine: 142, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!569 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/ptr_traits.h", directory: "", checksumkind: CSK_MD5, checksum: "36ff2fd79ae09b6c831df559a05ae8eb")
!570 = !DILocation(line: 142, column: 31, scope: !568)
!571 = !DILocation(line: 142, column: 9, scope: !568)
!572 = distinct !DISubprogram(name: "assign", scope: !417, file: !417, line: 351, type: !11, scopeLine: 352, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!573 = !DILocation(line: 358, column: 9, scope: !572)
!574 = !DILocation(line: 358, column: 2, scope: !572)
!575 = !DILocation(line: 358, column: 7, scope: !572)
!576 = !DILocation(line: 359, column: 7, scope: !572)
!577 = distinct !DISubprogram(name: "copy", scope: !417, file: !417, line: 427, type: !11, scopeLine: 428, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!578 = !DILocation(line: 429, column: 6, scope: !577)
!579 = !DILocation(line: 429, column: 10, scope: !577)
!580 = !DILocation(line: 430, column: 11, scope: !577)
!581 = !DILocation(line: 430, column: 4, scope: !577)
!582 = !DILocation(line: 435, column: 50, scope: !577)
!583 = !DILocation(line: 435, column: 56, scope: !577)
!584 = !DILocation(line: 435, column: 62, scope: !577)
!585 = !DILocation(line: 435, column: 33, scope: !577)
!586 = !DILocation(line: 435, column: 2, scope: !577)
!587 = !DILocation(line: 436, column: 7, scope: !577)
!588 = distinct !DISubprogram(name: "length", scope: !158, file: !158, line: 1078, type: !11, scopeLine: 1079, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!589 = !DILocation(line: 1079, column: 16, scope: !588)
!590 = !DILocation(line: 1079, column: 9, scope: !588)
!591 = distinct !DISubprogram(name: "_M_create", scope: !434, file: !434, line: 139, type: !11, scopeLine: 140, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!592 = !DILocation(line: 143, column: 11, scope: !591)
!593 = !DILocation(line: 143, column: 24, scope: !591)
!594 = !DILocation(line: 143, column: 22, scope: !591)
!595 = !DILocation(line: 144, column: 2, scope: !591)
!596 = !DILocation(line: 149, column: 11, scope: !591)
!597 = !DILocation(line: 149, column: 24, scope: !591)
!598 = !DILocation(line: 149, column: 22, scope: !591)
!599 = !DILocation(line: 149, column: 39, scope: !591)
!600 = !DILocation(line: 149, column: 42, scope: !591)
!601 = !DILocation(line: 149, column: 59, scope: !591)
!602 = !DILocation(line: 149, column: 57, scope: !591)
!603 = !DILocation(line: 149, column: 53, scope: !591)
!604 = !DILocation(line: 151, column: 21, scope: !591)
!605 = !DILocation(line: 151, column: 19, scope: !591)
!606 = !DILocation(line: 151, column: 4, scope: !591)
!607 = !DILocation(line: 151, column: 15, scope: !591)
!608 = !DILocation(line: 153, column: 8, scope: !591)
!609 = !DILocation(line: 153, column: 21, scope: !591)
!610 = !DILocation(line: 153, column: 19, scope: !591)
!611 = !DILocation(line: 154, column: 19, scope: !591)
!612 = !DILocation(line: 154, column: 6, scope: !591)
!613 = !DILocation(line: 154, column: 17, scope: !591)
!614 = !DILocation(line: 155, column: 2, scope: !591)
!615 = !DILocation(line: 159, column: 26, scope: !591)
!616 = !DILocation(line: 159, column: 46, scope: !591)
!617 = !DILocation(line: 159, column: 57, scope: !591)
!618 = !DILocation(line: 159, column: 14, scope: !591)
!619 = !DILocation(line: 159, column: 7, scope: !591)
!620 = distinct !DISubprogram(name: "_M_dispose", scope: !158, file: !158, line: 280, type: !11, scopeLine: 281, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!621 = !DILocation(line: 282, column: 7, scope: !620)
!622 = !DILocation(line: 282, column: 6, scope: !620)
!623 = !DILocation(line: 283, column: 15, scope: !620)
!624 = !DILocation(line: 283, column: 4, scope: !620)
!625 = !DILocation(line: 284, column: 7, scope: !620)
!626 = distinct !DISubprogram(name: "_M_data", scope: !158, file: !158, line: 212, type: !11, scopeLine: 213, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!627 = !DILocation(line: 213, column: 28, scope: !626)
!628 = !DILocation(line: 213, column: 9, scope: !626)
!629 = !DILocation(line: 213, column: 21, scope: !626)
!630 = !DILocation(line: 213, column: 26, scope: !626)
!631 = !DILocation(line: 213, column: 33, scope: !626)
!632 = distinct !DISubprogram(name: "_M_capacity", scope: !158, file: !158, line: 249, type: !11, scopeLine: 250, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!633 = !DILocation(line: 250, column: 33, scope: !632)
!634 = !DILocation(line: 250, column: 9, scope: !632)
!635 = !DILocation(line: 250, column: 31, scope: !632)
!636 = !DILocation(line: 250, column: 45, scope: !632)
!637 = distinct !DISubprogram(name: "_S_allocate", scope: !158, file: !158, line: 124, type: !11, scopeLine: 125, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!638 = !DILocation(line: 126, column: 2, scope: !637)
!639 = !DILocation(line: 126, column: 40, scope: !637)
!640 = !DILocation(line: 126, column: 45, scope: !637)
!641 = !DILocation(line: 126, column: 16, scope: !637)
!642 = !DILocation(line: 126, column: 10, scope: !637)
!643 = !DILocation(line: 136, column: 9, scope: !637)
!644 = !DILocation(line: 137, column: 7, scope: !637)
!645 = !DILocation(line: 136, column: 2, scope: !637)
!646 = distinct !DISubprogram(name: "_M_get_allocator", scope: !158, file: !158, line: 336, type: !11, scopeLine: 337, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!647 = !DILocation(line: 337, column: 16, scope: !646)
!648 = !DILocation(line: 337, column: 9, scope: !646)
!649 = distinct !DISubprogram(name: "allocate", scope: !469, file: !469, line: 481, type: !11, scopeLine: 482, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!650 = !DILocation(line: 482, column: 16, scope: !649)
!651 = !DILocation(line: 482, column: 29, scope: !649)
!652 = !DILocation(line: 482, column: 20, scope: !649)
!653 = !DILocation(line: 482, column: 9, scope: !649)
!654 = distinct !DISubprogram(name: "allocate", scope: !655, file: !655, line: 189, type: !11, scopeLine: 190, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!655 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/allocator.h", directory: "", checksumkind: CSK_MD5, checksum: "9c5b773ad00830bea46f2a8fa4ac22e7")
!656 = !DILocation(line: 198, column: 41, scope: !654)
!657 = !DILocation(line: 198, column: 32, scope: !654)
!658 = !DILocation(line: 198, column: 2, scope: !654)
!659 = distinct !DISubprogram(name: "allocate", scope: !660, file: !660, line: 126, type: !11, scopeLine: 127, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!660 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/new_allocator.h", directory: "", checksumkind: CSK_MD5, checksum: "c7892ebb1170c1f49c5be98396a83230")
!661 = !DILocation(line: 134, column: 23, scope: !659)
!662 = !DILocation(line: 134, column: 35, scope: !659)
!663 = !DILocation(line: 134, column: 27, scope: !659)
!664 = !DILocation(line: 134, column: 6, scope: !659)
!665 = !DILocation(line: 138, column: 10, scope: !659)
!666 = !DILocation(line: 138, column: 14, scope: !659)
!667 = !DILocation(line: 139, column: 8, scope: !659)
!668 = !DILocation(line: 140, column: 6, scope: !659)
!669 = !DILocation(line: 151, column: 49, scope: !659)
!670 = !DILocation(line: 151, column: 53, scope: !659)
!671 = !DILocation(line: 151, column: 27, scope: !659)
!672 = !DILocation(line: 151, column: 2, scope: !659)
!673 = distinct !DISubprogram(name: "_M_max_size", scope: !660, file: !660, line: 230, type: !11, scopeLine: 231, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!674 = !DILocation(line: 233, column: 2, scope: !673)
!675 = distinct !DISubprogram(name: "_M_destroy", scope: !158, file: !158, line: 288, type: !11, scopeLine: 289, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!676 = !DILocation(line: 289, column: 35, scope: !675)
!677 = !DILocation(line: 289, column: 55, scope: !675)
!678 = !DILocation(line: 289, column: 66, scope: !675)
!679 = !DILocation(line: 289, column: 73, scope: !675)
!680 = !DILocation(line: 289, column: 9, scope: !675)
!681 = !DILocation(line: 289, column: 79, scope: !675)
!682 = distinct !DISubprogram(name: "deallocate", scope: !469, file: !469, line: 516, type: !11, scopeLine: 517, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!683 = !DILocation(line: 517, column: 9, scope: !682)
!684 = !DILocation(line: 517, column: 24, scope: !682)
!685 = !DILocation(line: 517, column: 29, scope: !682)
!686 = !DILocation(line: 517, column: 13, scope: !682)
!687 = !DILocation(line: 517, column: 35, scope: !682)
!688 = distinct !DISubprogram(name: "deallocate", scope: !655, file: !655, line: 203, type: !11, scopeLine: 204, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!689 = !DILocation(line: 210, column: 36, scope: !688)
!690 = !DILocation(line: 210, column: 41, scope: !688)
!691 = !DILocation(line: 210, column: 25, scope: !688)
!692 = !DILocation(line: 211, column: 7, scope: !688)
!693 = distinct !DISubprogram(name: "deallocate", scope: !660, file: !660, line: 156, type: !11, scopeLine: 157, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!694 = !DILocation(line: 172, column: 27, scope: !693)
!695 = !DILocation(line: 172, column: 2, scope: !693)
!696 = !DILocation(line: 173, column: 7, scope: !693)
!697 = distinct !DISubprogram(name: "_M_length", scope: !158, file: !158, line: 217, type: !11, scopeLine: 218, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!698 = !DILocation(line: 218, column: 28, scope: !697)
!699 = !DILocation(line: 218, column: 9, scope: !697)
!700 = !DILocation(line: 218, column: 26, scope: !697)
!701 = !DILocation(line: 218, column: 38, scope: !697)
!702 = distinct !DISubprogram(name: "vector", scope: !63, file: !63, line: 531, type: !11, scopeLine: 531, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!703 = !DILocation(line: 531, column: 7, scope: !702)
!704 = !DILocation(line: 531, column: 24, scope: !702)
!705 = distinct !DISubprogram(name: "vector", scope: !63, file: !63, line: 531, type: !11, scopeLine: 531, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!706 = !DILocation(line: 531, column: 7, scope: !705)
!707 = !DILocation(line: 531, column: 24, scope: !705)
!708 = distinct !DISubprogram(name: "_Vector_base", scope: !63, file: !63, line: 315, type: !11, scopeLine: 315, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!709 = !DILocation(line: 315, column: 7, scope: !708)
!710 = !DILocation(line: 315, column: 30, scope: !708)
!711 = distinct !DISubprogram(name: "_Vector_impl", scope: !63, file: !63, line: 137, type: !11, scopeLine: 143, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!712 = !DILocation(line: 142, column: 4, scope: !711)
!713 = !DILocation(line: 137, column: 2, scope: !711)
!714 = !DILocation(line: 143, column: 4, scope: !711)
!715 = distinct !DISubprogram(name: "allocator", scope: !655, file: !655, line: 163, type: !11, scopeLine: 163, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!716 = !DILocation(line: 163, column: 7, scope: !715)
!717 = !DILocation(line: 163, column: 38, scope: !715)
!718 = distinct !DISubprogram(name: "_Vector_impl_data", scope: !63, file: !63, line: 99, type: !11, scopeLine: 101, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!719 = !DILocation(line: 100, column: 4, scope: !718)
!720 = !DILocation(line: 100, column: 16, scope: !718)
!721 = !DILocation(line: 100, column: 29, scope: !718)
!722 = !DILocation(line: 101, column: 4, scope: !718)
!723 = distinct !DISubprogram(name: "__new_allocator", scope: !660, file: !660, line: 88, type: !11, scopeLine: 88, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!724 = !DILocation(line: 88, column: 49, scope: !723)
!725 = distinct !DISubprogram(name: "_Vector_base", scope: !63, file: !63, line: 315, type: !11, scopeLine: 315, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!726 = !DILocation(line: 315, column: 7, scope: !725)
!727 = !DILocation(line: 315, column: 30, scope: !725)
!728 = distinct !DISubprogram(name: "_Vector_impl", scope: !63, file: !63, line: 137, type: !11, scopeLine: 143, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!729 = !DILocation(line: 142, column: 4, scope: !728)
!730 = !DILocation(line: 137, column: 2, scope: !728)
!731 = !DILocation(line: 143, column: 4, scope: !728)
!732 = distinct !DISubprogram(name: "allocator", scope: !655, file: !655, line: 163, type: !11, scopeLine: 163, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!733 = !DILocation(line: 163, column: 7, scope: !732)
!734 = !DILocation(line: 163, column: 38, scope: !732)
!735 = distinct !DISubprogram(name: "_Vector_impl_data", scope: !63, file: !63, line: 99, type: !11, scopeLine: 101, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!736 = !DILocation(line: 100, column: 4, scope: !735)
!737 = !DILocation(line: 100, column: 16, scope: !735)
!738 = !DILocation(line: 100, column: 29, scope: !735)
!739 = !DILocation(line: 101, column: 4, scope: !735)
!740 = distinct !DISubprogram(name: "__new_allocator", scope: !660, file: !660, line: 88, type: !11, scopeLine: 88, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!741 = !DILocation(line: 88, column: 49, scope: !740)
!742 = distinct !DISubprogram(name: "emplace_back<Counter<3> *>", scope: !743, file: !743, line: 112, type: !11, scopeLine: 113, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!743 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/vector.tcc", directory: "", checksumkind: CSK_MD5, checksum: "b0d28e6caeb7772f5e6ceabb9e69c4a6")
!744 = !DILocation(line: 114, column: 12, scope: !742)
!745 = !DILocation(line: 114, column: 20, scope: !742)
!746 = !DILocation(line: 114, column: 39, scope: !742)
!747 = !DILocation(line: 114, column: 47, scope: !742)
!748 = !DILocation(line: 114, column: 30, scope: !742)
!749 = !DILocation(line: 114, column: 6, scope: !742)
!750 = !DILocation(line: 117, column: 37, scope: !742)
!751 = !DILocation(line: 117, column: 52, scope: !742)
!752 = !DILocation(line: 117, column: 60, scope: !742)
!753 = !DILocation(line: 118, column: 30, scope: !742)
!754 = !DILocation(line: 117, column: 6, scope: !742)
!755 = !DILocation(line: 119, column: 14, scope: !742)
!756 = !DILocation(line: 119, column: 22, scope: !742)
!757 = !DILocation(line: 119, column: 6, scope: !742)
!758 = !DILocation(line: 121, column: 4, scope: !742)
!759 = !DILocation(line: 123, column: 22, scope: !742)
!760 = !DILocation(line: 123, column: 49, scope: !742)
!761 = !DILocation(line: 123, column: 4, scope: !742)
!762 = !DILocation(line: 125, column: 9, scope: !742)
!763 = !DILocation(line: 125, column: 2, scope: !742)
!764 = distinct !DISubprogram(name: "construct<Counter<3> *, Counter<3> *>", scope: !469, file: !469, line: 533, type: !11, scopeLine: 536, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!765 = !DILocation(line: 540, column: 22, scope: !764)
!766 = !DILocation(line: 540, column: 47, scope: !764)
!767 = !DILocation(line: 540, column: 4, scope: !764)
!768 = !DILocation(line: 542, column: 2, scope: !764)
!769 = distinct !DISubprogram(name: "_M_realloc_insert<Counter<3> *>", scope: !743, file: !743, line: 446, type: !11, scopeLine: 453, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!770 = !DILocation(line: 454, column: 7, scope: !769)
!771 = !DILocation(line: 455, column: 2, scope: !769)
!772 = !DILocation(line: 454, column: 23, scope: !769)
!773 = !DILocation(line: 456, column: 7, scope: !769)
!774 = !DILocation(line: 456, column: 35, scope: !769)
!775 = !DILocation(line: 456, column: 43, scope: !769)
!776 = !DILocation(line: 456, column: 15, scope: !769)
!777 = !DILocation(line: 457, column: 7, scope: !769)
!778 = !DILocation(line: 457, column: 36, scope: !769)
!779 = !DILocation(line: 457, column: 44, scope: !769)
!780 = !DILocation(line: 457, column: 15, scope: !769)
!781 = !DILocation(line: 458, column: 7, scope: !769)
!782 = !DILocation(line: 458, column: 53, scope: !769)
!783 = !DILocation(line: 458, column: 51, scope: !769)
!784 = !DILocation(line: 458, column: 40, scope: !769)
!785 = !DILocation(line: 458, column: 23, scope: !769)
!786 = !DILocation(line: 459, column: 7, scope: !769)
!787 = !DILocation(line: 459, column: 45, scope: !769)
!788 = !DILocation(line: 459, column: 33, scope: !769)
!789 = !DILocation(line: 459, column: 15, scope: !769)
!790 = !DILocation(line: 460, column: 7, scope: !769)
!791 = !DILocation(line: 460, column: 28, scope: !769)
!792 = !DILocation(line: 460, column: 15, scope: !769)
!793 = !DILocation(line: 468, column: 35, scope: !769)
!794 = !DILocation(line: 469, column: 8, scope: !769)
!795 = !DILocation(line: 469, column: 22, scope: !769)
!796 = !DILocation(line: 469, column: 20, scope: !769)
!797 = !DILocation(line: 471, column: 28, scope: !769)
!798 = !DILocation(line: 468, column: 4, scope: !769)
!799 = !DILocation(line: 475, column: 17, scope: !769)
!800 = !DILocation(line: 480, column: 35, scope: !769)
!801 = !DILocation(line: 480, column: 59, scope: !769)
!802 = !DILocation(line: 481, column: 7, scope: !769)
!803 = !DILocation(line: 481, column: 20, scope: !769)
!804 = !DILocation(line: 480, column: 23, scope: !769)
!805 = !DILocation(line: 480, column: 21, scope: !769)
!806 = !DILocation(line: 483, column: 8, scope: !769)
!807 = !DILocation(line: 485, column: 46, scope: !769)
!808 = !DILocation(line: 485, column: 54, scope: !769)
!809 = !DILocation(line: 486, column: 7, scope: !769)
!810 = !DILocation(line: 486, column: 21, scope: !769)
!811 = !DILocation(line: 485, column: 23, scope: !769)
!812 = !DILocation(line: 485, column: 21, scope: !769)
!813 = !DILocation(line: 519, column: 21, scope: !769)
!814 = !DILocation(line: 520, column: 13, scope: !769)
!815 = !DILocation(line: 520, column: 21, scope: !769)
!816 = !DILocation(line: 520, column: 41, scope: !769)
!817 = !DILocation(line: 520, column: 39, scope: !769)
!818 = !DILocation(line: 519, column: 7, scope: !769)
!819 = !DILocation(line: 521, column: 32, scope: !769)
!820 = !DILocation(line: 521, column: 13, scope: !769)
!821 = !DILocation(line: 521, column: 21, scope: !769)
!822 = !DILocation(line: 521, column: 30, scope: !769)
!823 = !DILocation(line: 522, column: 33, scope: !769)
!824 = !DILocation(line: 522, column: 13, scope: !769)
!825 = !DILocation(line: 522, column: 21, scope: !769)
!826 = !DILocation(line: 522, column: 31, scope: !769)
!827 = !DILocation(line: 523, column: 41, scope: !769)
!828 = !DILocation(line: 523, column: 55, scope: !769)
!829 = !DILocation(line: 523, column: 53, scope: !769)
!830 = !DILocation(line: 523, column: 13, scope: !769)
!831 = !DILocation(line: 523, column: 21, scope: !769)
!832 = !DILocation(line: 523, column: 39, scope: !769)
!833 = !DILocation(line: 524, column: 5, scope: !769)
!834 = distinct !DISubprogram(name: "end", scope: !63, file: !63, line: 893, type: !11, scopeLine: 894, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!835 = !DILocation(line: 894, column: 31, scope: !834)
!836 = !DILocation(line: 894, column: 39, scope: !834)
!837 = !DILocation(line: 894, column: 16, scope: !834)
!838 = !DILocation(line: 894, column: 9, scope: !834)
!839 = distinct !DISubprogram(name: "back", scope: !63, file: !63, line: 1233, type: !11, scopeLine: 1234, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!840 = !DILocation(line: 1236, column: 10, scope: !839)
!841 = !DILocation(line: 1236, column: 11, scope: !839)
!842 = !DILocation(line: 1236, column: 17, scope: !839)
!843 = !DILocation(line: 1236, column: 9, scope: !839)
!844 = !DILocation(line: 1236, column: 2, scope: !839)
!845 = distinct !DISubprogram(name: "construct_at<Counter<3> *, Counter<3> *>", scope: !846, file: !846, line: 94, type: !11, scopeLine: 97, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!846 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/stl_construct.h", directory: "", checksumkind: CSK_MD5, checksum: "2692aca002018b5b1663c464dddaf63f")
!847 = !DILocation(line: 97, column: 27, scope: !845)
!848 = !DILocation(line: 97, column: 63, scope: !845)
!849 = !DILocation(line: 97, column: 43, scope: !845)
!850 = !DILocation(line: 97, column: 14, scope: !845)
!851 = !DILocation(line: 97, column: 7, scope: !845)
!852 = distinct !DISubprogram(name: "_M_check_len", scope: !63, file: !63, line: 1896, type: !11, scopeLine: 1897, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!853 = !DILocation(line: 1898, column: 6, scope: !852)
!854 = !DILocation(line: 1898, column: 19, scope: !852)
!855 = !DILocation(line: 1898, column: 17, scope: !852)
!856 = !DILocation(line: 1898, column: 28, scope: !852)
!857 = !DILocation(line: 1898, column: 26, scope: !852)
!858 = !DILocation(line: 1899, column: 25, scope: !852)
!859 = !DILocation(line: 1899, column: 4, scope: !852)
!860 = !DILocation(line: 1901, column: 2, scope: !852)
!861 = !DILocation(line: 1901, column: 26, scope: !852)
!862 = !DILocation(line: 1901, column: 46, scope: !852)
!863 = !DILocation(line: 1901, column: 35, scope: !852)
!864 = !DILocation(line: 1901, column: 33, scope: !852)
!865 = !DILocation(line: 1901, column: 18, scope: !852)
!866 = !DILocation(line: 1902, column: 10, scope: !852)
!867 = !DILocation(line: 1902, column: 18, scope: !852)
!868 = !DILocation(line: 1902, column: 16, scope: !852)
!869 = !DILocation(line: 1902, column: 25, scope: !852)
!870 = !DILocation(line: 1902, column: 28, scope: !852)
!871 = !DILocation(line: 1902, column: 36, scope: !852)
!872 = !DILocation(line: 1902, column: 34, scope: !852)
!873 = !DILocation(line: 1902, column: 9, scope: !852)
!874 = !DILocation(line: 1902, column: 50, scope: !852)
!875 = !DILocation(line: 1902, column: 63, scope: !852)
!876 = !DILocation(line: 1903, column: 7, scope: !852)
!877 = !DILocation(line: 1902, column: 2, scope: !852)
!878 = distinct !DISubprogram(name: "operator-<Counter<3> **, std::vector<Counter<3> *, std::allocator<Counter<3> *> > >", scope: !879, file: !879, line: 1334, type: !11, scopeLine: 1337, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!879 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/stl_iterator.h", directory: "", checksumkind: CSK_MD5, checksum: "078d2c6e40695db2f690aeaa2795d719")
!880 = !DILocation(line: 1337, column: 14, scope: !878)
!881 = !DILocation(line: 1337, column: 20, scope: !878)
!882 = !DILocation(line: 1337, column: 29, scope: !878)
!883 = !DILocation(line: 1337, column: 35, scope: !878)
!884 = !DILocation(line: 1337, column: 27, scope: !878)
!885 = !DILocation(line: 1337, column: 7, scope: !878)
!886 = distinct !DISubprogram(name: "begin", scope: !63, file: !63, line: 873, type: !11, scopeLine: 874, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!887 = !DILocation(line: 874, column: 31, scope: !886)
!888 = !DILocation(line: 874, column: 39, scope: !886)
!889 = !DILocation(line: 874, column: 16, scope: !886)
!890 = !DILocation(line: 874, column: 9, scope: !886)
!891 = distinct !DISubprogram(name: "_M_allocate", scope: !63, file: !63, line: 378, type: !11, scopeLine: 379, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!892 = !DILocation(line: 381, column: 9, scope: !891)
!893 = !DILocation(line: 381, column: 13, scope: !891)
!894 = !DILocation(line: 381, column: 34, scope: !891)
!895 = !DILocation(line: 381, column: 43, scope: !891)
!896 = !DILocation(line: 381, column: 20, scope: !891)
!897 = !DILocation(line: 381, column: 2, scope: !891)
!898 = distinct !DISubprogram(name: "_S_relocate", scope: !63, file: !63, line: 504, type: !11, scopeLine: 506, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!899 = !DILocation(line: 509, column: 27, scope: !898)
!900 = !DILocation(line: 509, column: 36, scope: !898)
!901 = !DILocation(line: 509, column: 44, scope: !898)
!902 = !DILocation(line: 509, column: 54, scope: !898)
!903 = !DILocation(line: 509, column: 9, scope: !898)
!904 = !DILocation(line: 509, column: 2, scope: !898)
!905 = distinct !DISubprogram(name: "base", scope: !879, file: !879, line: 1162, type: !11, scopeLine: 1163, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!906 = !DILocation(line: 1163, column: 16, scope: !905)
!907 = !DILocation(line: 1163, column: 9, scope: !905)
!908 = distinct !DISubprogram(name: "_M_get_Tp_allocator", scope: !63, file: !63, line: 301, type: !11, scopeLine: 302, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!909 = !DILocation(line: 302, column: 22, scope: !908)
!910 = !DILocation(line: 302, column: 9, scope: !908)
!911 = distinct !DISubprogram(name: "_M_deallocate", scope: !63, file: !63, line: 386, type: !11, scopeLine: 387, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!912 = !DILocation(line: 389, column: 6, scope: !911)
!913 = !DILocation(line: 390, column: 20, scope: !911)
!914 = !DILocation(line: 390, column: 29, scope: !911)
!915 = !DILocation(line: 390, column: 34, scope: !911)
!916 = !DILocation(line: 390, column: 4, scope: !911)
!917 = !DILocation(line: 391, column: 7, scope: !911)
!918 = distinct !DISubprogram(name: "max_size", scope: !63, file: !63, line: 998, type: !11, scopeLine: 999, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!919 = !DILocation(line: 999, column: 28, scope: !918)
!920 = !DILocation(line: 999, column: 16, scope: !918)
!921 = !DILocation(line: 999, column: 9, scope: !918)
!922 = distinct !DISubprogram(name: "size", scope: !63, file: !63, line: 992, type: !11, scopeLine: 993, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!923 = !DILocation(line: 993, column: 32, scope: !922)
!924 = !DILocation(line: 993, column: 40, scope: !922)
!925 = !DILocation(line: 993, column: 58, scope: !922)
!926 = !DILocation(line: 993, column: 66, scope: !922)
!927 = !DILocation(line: 993, column: 50, scope: !922)
!928 = !DILocation(line: 993, column: 9, scope: !922)
!929 = distinct !DISubprogram(name: "max<unsigned long>", scope: !930, file: !930, line: 257, type: !11, scopeLine: 258, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!930 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/stl_algobase.h", directory: "", checksumkind: CSK_MD5, checksum: "574810298133f03eba3456d6f78306fe")
!931 = !DILocation(line: 262, column: 11, scope: !929)
!932 = !DILocation(line: 262, column: 17, scope: !929)
!933 = !DILocation(line: 262, column: 15, scope: !929)
!934 = !DILocation(line: 263, column: 9, scope: !929)
!935 = !DILocation(line: 263, column: 2, scope: !929)
!936 = !DILocation(line: 264, column: 14, scope: !929)
!937 = !DILocation(line: 264, column: 7, scope: !929)
!938 = !DILocation(line: 265, column: 5, scope: !929)
!939 = distinct !DISubprogram(name: "_S_max_size", scope: !63, file: !63, line: 1916, type: !11, scopeLine: 1917, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!940 = !DILocation(line: 1921, column: 2, scope: !939)
!941 = !DILocation(line: 1921, column: 15, scope: !939)
!942 = !DILocation(line: 1923, column: 2, scope: !939)
!943 = !DILocation(line: 1923, column: 52, scope: !939)
!944 = !DILocation(line: 1923, column: 28, scope: !939)
!945 = !DILocation(line: 1923, column: 15, scope: !939)
!946 = !DILocation(line: 1924, column: 9, scope: !939)
!947 = !DILocation(line: 1925, column: 7, scope: !939)
!948 = !DILocation(line: 1924, column: 2, scope: !939)
!949 = distinct !DISubprogram(name: "_M_get_Tp_allocator", scope: !63, file: !63, line: 306, type: !11, scopeLine: 307, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!950 = !DILocation(line: 307, column: 22, scope: !949)
!951 = !DILocation(line: 307, column: 9, scope: !949)
!952 = distinct !DISubprogram(name: "max_size", scope: !469, file: !469, line: 571, type: !11, scopeLine: 572, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!953 = !DILocation(line: 576, column: 2, scope: !952)
!954 = distinct !DISubprogram(name: "min<unsigned long>", scope: !930, file: !930, line: 233, type: !11, scopeLine: 234, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!955 = !DILocation(line: 238, column: 11, scope: !954)
!956 = !DILocation(line: 238, column: 17, scope: !954)
!957 = !DILocation(line: 238, column: 15, scope: !954)
!958 = !DILocation(line: 239, column: 9, scope: !954)
!959 = !DILocation(line: 239, column: 2, scope: !954)
!960 = !DILocation(line: 240, column: 14, scope: !954)
!961 = !DILocation(line: 240, column: 7, scope: !954)
!962 = !DILocation(line: 241, column: 5, scope: !954)
!963 = distinct !DISubprogram(name: "__normal_iterator", scope: !879, file: !879, line: 1076, type: !11, scopeLine: 1077, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!964 = !DILocation(line: 1077, column: 9, scope: !963)
!965 = !DILocation(line: 1077, column: 20, scope: !963)
!966 = !DILocation(line: 1077, column: 27, scope: !963)
!967 = distinct !DISubprogram(name: "allocate", scope: !469, file: !469, line: 481, type: !11, scopeLine: 482, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!968 = !DILocation(line: 482, column: 16, scope: !967)
!969 = !DILocation(line: 482, column: 29, scope: !967)
!970 = !DILocation(line: 482, column: 20, scope: !967)
!971 = !DILocation(line: 482, column: 9, scope: !967)
!972 = distinct !DISubprogram(name: "allocate", scope: !655, file: !655, line: 189, type: !11, scopeLine: 190, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!973 = !DILocation(line: 198, column: 41, scope: !972)
!974 = !DILocation(line: 198, column: 32, scope: !972)
!975 = !DILocation(line: 198, column: 2, scope: !972)
!976 = distinct !DISubprogram(name: "allocate", scope: !660, file: !660, line: 126, type: !11, scopeLine: 127, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!977 = !DILocation(line: 134, column: 23, scope: !976)
!978 = !DILocation(line: 134, column: 35, scope: !976)
!979 = !DILocation(line: 134, column: 27, scope: !976)
!980 = !DILocation(line: 134, column: 6, scope: !976)
!981 = !DILocation(line: 138, column: 10, scope: !976)
!982 = !DILocation(line: 138, column: 14, scope: !976)
!983 = !DILocation(line: 139, column: 8, scope: !976)
!984 = !DILocation(line: 140, column: 6, scope: !976)
!985 = !DILocation(line: 151, column: 49, scope: !976)
!986 = !DILocation(line: 151, column: 53, scope: !976)
!987 = !DILocation(line: 151, column: 27, scope: !976)
!988 = !DILocation(line: 151, column: 2, scope: !976)
!989 = distinct !DISubprogram(name: "_M_max_size", scope: !660, file: !660, line: 230, type: !11, scopeLine: 231, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!990 = !DILocation(line: 233, column: 2, scope: !989)
!991 = distinct !DISubprogram(name: "__relocate_a<Counter<3> **, Counter<3> **, std::allocator<Counter<3> *> >", scope: !992, file: !992, line: 1141, type: !11, scopeLine: 1146, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!992 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/stl_uninitialized.h", directory: "", checksumkind: CSK_MD5, checksum: "318d09ba72a8265560864b609bcb530f")
!993 = !DILocation(line: 1147, column: 52, scope: !991)
!994 = !DILocation(line: 1147, column: 34, scope: !991)
!995 = !DILocation(line: 1148, column: 24, scope: !991)
!996 = !DILocation(line: 1148, column: 6, scope: !991)
!997 = !DILocation(line: 1149, column: 24, scope: !991)
!998 = !DILocation(line: 1149, column: 6, scope: !991)
!999 = !DILocation(line: 1149, column: 35, scope: !991)
!1000 = !DILocation(line: 1147, column: 14, scope: !991)
!1001 = !DILocation(line: 1147, column: 7, scope: !991)
!1002 = distinct !DISubprogram(name: "__relocate_a_1<Counter<3> *, Counter<3> *>", scope: !992, file: !992, line: 1114, type: !11, scopeLine: 1117, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1003 = !DILocation(line: 1118, column: 7, scope: !1002)
!1004 = !DILocation(line: 1118, column: 27, scope: !1002)
!1005 = !DILocation(line: 1118, column: 36, scope: !1002)
!1006 = !DILocation(line: 1118, column: 34, scope: !1002)
!1007 = !DILocation(line: 1118, column: 17, scope: !1002)
!1008 = !DILocation(line: 1119, column: 11, scope: !1002)
!1009 = !DILocation(line: 1119, column: 19, scope: !1002)
!1010 = !DILocation(line: 1131, column: 22, scope: !1002)
!1011 = !DILocation(line: 1131, column: 32, scope: !1002)
!1012 = !DILocation(line: 1131, column: 41, scope: !1002)
!1013 = !DILocation(line: 1131, column: 49, scope: !1002)
!1014 = !DILocation(line: 1131, column: 4, scope: !1002)
!1015 = !DILocation(line: 1132, column: 2, scope: !1002)
!1016 = !DILocation(line: 1133, column: 14, scope: !1002)
!1017 = !DILocation(line: 1133, column: 25, scope: !1002)
!1018 = !DILocation(line: 1133, column: 23, scope: !1002)
!1019 = !DILocation(line: 1134, column: 5, scope: !1002)
!1020 = !DILocation(line: 1133, column: 7, scope: !1002)
!1021 = distinct !DISubprogram(name: "__niter_base<Counter<3> **>", scope: !930, file: !930, line: 316, type: !11, scopeLine: 318, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1022 = !DILocation(line: 318, column: 14, scope: !1021)
!1023 = !DILocation(line: 318, column: 7, scope: !1021)
!1024 = distinct !DISubprogram(name: "deallocate", scope: !469, file: !469, line: 516, type: !11, scopeLine: 517, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1025 = !DILocation(line: 517, column: 9, scope: !1024)
!1026 = !DILocation(line: 517, column: 24, scope: !1024)
!1027 = !DILocation(line: 517, column: 29, scope: !1024)
!1028 = !DILocation(line: 517, column: 13, scope: !1024)
!1029 = !DILocation(line: 517, column: 35, scope: !1024)
!1030 = distinct !DISubprogram(name: "deallocate", scope: !655, file: !655, line: 203, type: !11, scopeLine: 204, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1031 = !DILocation(line: 210, column: 36, scope: !1030)
!1032 = !DILocation(line: 210, column: 41, scope: !1030)
!1033 = !DILocation(line: 210, column: 25, scope: !1030)
!1034 = !DILocation(line: 211, column: 7, scope: !1030)
!1035 = distinct !DISubprogram(name: "deallocate", scope: !660, file: !660, line: 156, type: !11, scopeLine: 157, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1036 = !DILocation(line: 172, column: 27, scope: !1035)
!1037 = !DILocation(line: 172, column: 2, scope: !1035)
!1038 = !DILocation(line: 173, column: 7, scope: !1035)
!1039 = distinct !DISubprogram(name: "operator-", scope: !879, file: !879, line: 1157, type: !11, scopeLine: 1158, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1040 = !DILocation(line: 1158, column: 34, scope: !1039)
!1041 = !DILocation(line: 1158, column: 47, scope: !1039)
!1042 = !DILocation(line: 1158, column: 45, scope: !1039)
!1043 = !DILocation(line: 1158, column: 16, scope: !1039)
!1044 = !DILocation(line: 1158, column: 9, scope: !1039)
!1045 = distinct !DISubprogram(name: "operator*", scope: !879, file: !879, line: 1099, type: !11, scopeLine: 1100, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1046 = !DILocation(line: 1100, column: 17, scope: !1045)
!1047 = !DILocation(line: 1100, column: 9, scope: !1045)
!1048 = distinct !DISubprogram(name: "emplace_back<int *>", scope: !743, file: !743, line: 112, type: !11, scopeLine: 113, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1049 = !DILocation(line: 114, column: 12, scope: !1048)
!1050 = !DILocation(line: 114, column: 20, scope: !1048)
!1051 = !DILocation(line: 114, column: 39, scope: !1048)
!1052 = !DILocation(line: 114, column: 47, scope: !1048)
!1053 = !DILocation(line: 114, column: 30, scope: !1048)
!1054 = !DILocation(line: 114, column: 6, scope: !1048)
!1055 = !DILocation(line: 117, column: 37, scope: !1048)
!1056 = !DILocation(line: 117, column: 52, scope: !1048)
!1057 = !DILocation(line: 117, column: 60, scope: !1048)
!1058 = !DILocation(line: 118, column: 30, scope: !1048)
!1059 = !DILocation(line: 117, column: 6, scope: !1048)
!1060 = !DILocation(line: 119, column: 14, scope: !1048)
!1061 = !DILocation(line: 119, column: 22, scope: !1048)
!1062 = !DILocation(line: 119, column: 6, scope: !1048)
!1063 = !DILocation(line: 121, column: 4, scope: !1048)
!1064 = !DILocation(line: 123, column: 22, scope: !1048)
!1065 = !DILocation(line: 123, column: 49, scope: !1048)
!1066 = !DILocation(line: 123, column: 4, scope: !1048)
!1067 = !DILocation(line: 125, column: 9, scope: !1048)
!1068 = !DILocation(line: 125, column: 2, scope: !1048)
!1069 = distinct !DISubprogram(name: "construct<int *, int *>", scope: !469, file: !469, line: 533, type: !11, scopeLine: 536, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1070 = !DILocation(line: 540, column: 22, scope: !1069)
!1071 = !DILocation(line: 540, column: 47, scope: !1069)
!1072 = !DILocation(line: 540, column: 4, scope: !1069)
!1073 = !DILocation(line: 542, column: 2, scope: !1069)
!1074 = distinct !DISubprogram(name: "_M_realloc_insert<int *>", scope: !743, file: !743, line: 446, type: !11, scopeLine: 453, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1075 = !DILocation(line: 454, column: 7, scope: !1074)
!1076 = !DILocation(line: 455, column: 2, scope: !1074)
!1077 = !DILocation(line: 454, column: 23, scope: !1074)
!1078 = !DILocation(line: 456, column: 7, scope: !1074)
!1079 = !DILocation(line: 456, column: 35, scope: !1074)
!1080 = !DILocation(line: 456, column: 43, scope: !1074)
!1081 = !DILocation(line: 456, column: 15, scope: !1074)
!1082 = !DILocation(line: 457, column: 7, scope: !1074)
!1083 = !DILocation(line: 457, column: 36, scope: !1074)
!1084 = !DILocation(line: 457, column: 44, scope: !1074)
!1085 = !DILocation(line: 457, column: 15, scope: !1074)
!1086 = !DILocation(line: 458, column: 7, scope: !1074)
!1087 = !DILocation(line: 458, column: 53, scope: !1074)
!1088 = !DILocation(line: 458, column: 51, scope: !1074)
!1089 = !DILocation(line: 458, column: 40, scope: !1074)
!1090 = !DILocation(line: 458, column: 23, scope: !1074)
!1091 = !DILocation(line: 459, column: 7, scope: !1074)
!1092 = !DILocation(line: 459, column: 45, scope: !1074)
!1093 = !DILocation(line: 459, column: 33, scope: !1074)
!1094 = !DILocation(line: 459, column: 15, scope: !1074)
!1095 = !DILocation(line: 460, column: 7, scope: !1074)
!1096 = !DILocation(line: 460, column: 28, scope: !1074)
!1097 = !DILocation(line: 460, column: 15, scope: !1074)
!1098 = !DILocation(line: 468, column: 35, scope: !1074)
!1099 = !DILocation(line: 469, column: 8, scope: !1074)
!1100 = !DILocation(line: 469, column: 22, scope: !1074)
!1101 = !DILocation(line: 469, column: 20, scope: !1074)
!1102 = !DILocation(line: 471, column: 28, scope: !1074)
!1103 = !DILocation(line: 468, column: 4, scope: !1074)
!1104 = !DILocation(line: 475, column: 17, scope: !1074)
!1105 = !DILocation(line: 480, column: 35, scope: !1074)
!1106 = !DILocation(line: 480, column: 59, scope: !1074)
!1107 = !DILocation(line: 481, column: 7, scope: !1074)
!1108 = !DILocation(line: 481, column: 20, scope: !1074)
!1109 = !DILocation(line: 480, column: 23, scope: !1074)
!1110 = !DILocation(line: 480, column: 21, scope: !1074)
!1111 = !DILocation(line: 483, column: 8, scope: !1074)
!1112 = !DILocation(line: 485, column: 46, scope: !1074)
!1113 = !DILocation(line: 485, column: 54, scope: !1074)
!1114 = !DILocation(line: 486, column: 7, scope: !1074)
!1115 = !DILocation(line: 486, column: 21, scope: !1074)
!1116 = !DILocation(line: 485, column: 23, scope: !1074)
!1117 = !DILocation(line: 485, column: 21, scope: !1074)
!1118 = !DILocation(line: 519, column: 21, scope: !1074)
!1119 = !DILocation(line: 520, column: 13, scope: !1074)
!1120 = !DILocation(line: 520, column: 21, scope: !1074)
!1121 = !DILocation(line: 520, column: 41, scope: !1074)
!1122 = !DILocation(line: 520, column: 39, scope: !1074)
!1123 = !DILocation(line: 519, column: 7, scope: !1074)
!1124 = !DILocation(line: 521, column: 32, scope: !1074)
!1125 = !DILocation(line: 521, column: 13, scope: !1074)
!1126 = !DILocation(line: 521, column: 21, scope: !1074)
!1127 = !DILocation(line: 521, column: 30, scope: !1074)
!1128 = !DILocation(line: 522, column: 33, scope: !1074)
!1129 = !DILocation(line: 522, column: 13, scope: !1074)
!1130 = !DILocation(line: 522, column: 21, scope: !1074)
!1131 = !DILocation(line: 522, column: 31, scope: !1074)
!1132 = !DILocation(line: 523, column: 41, scope: !1074)
!1133 = !DILocation(line: 523, column: 55, scope: !1074)
!1134 = !DILocation(line: 523, column: 53, scope: !1074)
!1135 = !DILocation(line: 523, column: 13, scope: !1074)
!1136 = !DILocation(line: 523, column: 21, scope: !1074)
!1137 = !DILocation(line: 523, column: 39, scope: !1074)
!1138 = !DILocation(line: 524, column: 5, scope: !1074)
!1139 = distinct !DISubprogram(name: "end", scope: !63, file: !63, line: 893, type: !11, scopeLine: 894, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1140 = !DILocation(line: 894, column: 31, scope: !1139)
!1141 = !DILocation(line: 894, column: 39, scope: !1139)
!1142 = !DILocation(line: 894, column: 16, scope: !1139)
!1143 = !DILocation(line: 894, column: 9, scope: !1139)
!1144 = distinct !DISubprogram(name: "back", scope: !63, file: !63, line: 1233, type: !11, scopeLine: 1234, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1145 = !DILocation(line: 1236, column: 10, scope: !1144)
!1146 = !DILocation(line: 1236, column: 11, scope: !1144)
!1147 = !DILocation(line: 1236, column: 17, scope: !1144)
!1148 = !DILocation(line: 1236, column: 9, scope: !1144)
!1149 = !DILocation(line: 1236, column: 2, scope: !1144)
!1150 = distinct !DISubprogram(name: "construct_at<int *, int *>", scope: !846, file: !846, line: 94, type: !11, scopeLine: 97, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1151 = !DILocation(line: 97, column: 27, scope: !1150)
!1152 = !DILocation(line: 97, column: 63, scope: !1150)
!1153 = !DILocation(line: 97, column: 43, scope: !1150)
!1154 = !DILocation(line: 97, column: 14, scope: !1150)
!1155 = !DILocation(line: 97, column: 7, scope: !1150)
!1156 = distinct !DISubprogram(name: "_M_check_len", scope: !63, file: !63, line: 1896, type: !11, scopeLine: 1897, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1157 = !DILocation(line: 1898, column: 6, scope: !1156)
!1158 = !DILocation(line: 1898, column: 19, scope: !1156)
!1159 = !DILocation(line: 1898, column: 17, scope: !1156)
!1160 = !DILocation(line: 1898, column: 28, scope: !1156)
!1161 = !DILocation(line: 1898, column: 26, scope: !1156)
!1162 = !DILocation(line: 1899, column: 25, scope: !1156)
!1163 = !DILocation(line: 1899, column: 4, scope: !1156)
!1164 = !DILocation(line: 1901, column: 2, scope: !1156)
!1165 = !DILocation(line: 1901, column: 26, scope: !1156)
!1166 = !DILocation(line: 1901, column: 46, scope: !1156)
!1167 = !DILocation(line: 1901, column: 35, scope: !1156)
!1168 = !DILocation(line: 1901, column: 33, scope: !1156)
!1169 = !DILocation(line: 1901, column: 18, scope: !1156)
!1170 = !DILocation(line: 1902, column: 10, scope: !1156)
!1171 = !DILocation(line: 1902, column: 18, scope: !1156)
!1172 = !DILocation(line: 1902, column: 16, scope: !1156)
!1173 = !DILocation(line: 1902, column: 25, scope: !1156)
!1174 = !DILocation(line: 1902, column: 28, scope: !1156)
!1175 = !DILocation(line: 1902, column: 36, scope: !1156)
!1176 = !DILocation(line: 1902, column: 34, scope: !1156)
!1177 = !DILocation(line: 1902, column: 9, scope: !1156)
!1178 = !DILocation(line: 1902, column: 50, scope: !1156)
!1179 = !DILocation(line: 1902, column: 63, scope: !1156)
!1180 = !DILocation(line: 1903, column: 7, scope: !1156)
!1181 = !DILocation(line: 1902, column: 2, scope: !1156)
!1182 = distinct !DISubprogram(name: "operator-<int **, std::vector<int *, std::allocator<int *> > >", scope: !879, file: !879, line: 1334, type: !11, scopeLine: 1337, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1183 = !DILocation(line: 1337, column: 14, scope: !1182)
!1184 = !DILocation(line: 1337, column: 20, scope: !1182)
!1185 = !DILocation(line: 1337, column: 29, scope: !1182)
!1186 = !DILocation(line: 1337, column: 35, scope: !1182)
!1187 = !DILocation(line: 1337, column: 27, scope: !1182)
!1188 = !DILocation(line: 1337, column: 7, scope: !1182)
!1189 = distinct !DISubprogram(name: "begin", scope: !63, file: !63, line: 873, type: !11, scopeLine: 874, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1190 = !DILocation(line: 874, column: 31, scope: !1189)
!1191 = !DILocation(line: 874, column: 39, scope: !1189)
!1192 = !DILocation(line: 874, column: 16, scope: !1189)
!1193 = !DILocation(line: 874, column: 9, scope: !1189)
!1194 = distinct !DISubprogram(name: "_M_allocate", scope: !63, file: !63, line: 378, type: !11, scopeLine: 379, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1195 = !DILocation(line: 381, column: 9, scope: !1194)
!1196 = !DILocation(line: 381, column: 13, scope: !1194)
!1197 = !DILocation(line: 381, column: 34, scope: !1194)
!1198 = !DILocation(line: 381, column: 43, scope: !1194)
!1199 = !DILocation(line: 381, column: 20, scope: !1194)
!1200 = !DILocation(line: 381, column: 2, scope: !1194)
!1201 = distinct !DISubprogram(name: "_S_relocate", scope: !63, file: !63, line: 504, type: !11, scopeLine: 506, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1202 = !DILocation(line: 509, column: 27, scope: !1201)
!1203 = !DILocation(line: 509, column: 36, scope: !1201)
!1204 = !DILocation(line: 509, column: 44, scope: !1201)
!1205 = !DILocation(line: 509, column: 54, scope: !1201)
!1206 = !DILocation(line: 509, column: 9, scope: !1201)
!1207 = !DILocation(line: 509, column: 2, scope: !1201)
!1208 = distinct !DISubprogram(name: "base", scope: !879, file: !879, line: 1162, type: !11, scopeLine: 1163, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1209 = !DILocation(line: 1163, column: 16, scope: !1208)
!1210 = !DILocation(line: 1163, column: 9, scope: !1208)
!1211 = distinct !DISubprogram(name: "_M_get_Tp_allocator", scope: !63, file: !63, line: 301, type: !11, scopeLine: 302, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1212 = !DILocation(line: 302, column: 22, scope: !1211)
!1213 = !DILocation(line: 302, column: 9, scope: !1211)
!1214 = distinct !DISubprogram(name: "_M_deallocate", scope: !63, file: !63, line: 386, type: !11, scopeLine: 387, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1215 = !DILocation(line: 389, column: 6, scope: !1214)
!1216 = !DILocation(line: 390, column: 20, scope: !1214)
!1217 = !DILocation(line: 390, column: 29, scope: !1214)
!1218 = !DILocation(line: 390, column: 34, scope: !1214)
!1219 = !DILocation(line: 390, column: 4, scope: !1214)
!1220 = !DILocation(line: 391, column: 7, scope: !1214)
!1221 = distinct !DISubprogram(name: "max_size", scope: !63, file: !63, line: 998, type: !11, scopeLine: 999, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1222 = !DILocation(line: 999, column: 28, scope: !1221)
!1223 = !DILocation(line: 999, column: 16, scope: !1221)
!1224 = !DILocation(line: 999, column: 9, scope: !1221)
!1225 = distinct !DISubprogram(name: "size", scope: !63, file: !63, line: 992, type: !11, scopeLine: 993, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1226 = !DILocation(line: 993, column: 32, scope: !1225)
!1227 = !DILocation(line: 993, column: 40, scope: !1225)
!1228 = !DILocation(line: 993, column: 58, scope: !1225)
!1229 = !DILocation(line: 993, column: 66, scope: !1225)
!1230 = !DILocation(line: 993, column: 50, scope: !1225)
!1231 = !DILocation(line: 993, column: 9, scope: !1225)
!1232 = distinct !DISubprogram(name: "_S_max_size", scope: !63, file: !63, line: 1916, type: !11, scopeLine: 1917, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1233 = !DILocation(line: 1921, column: 2, scope: !1232)
!1234 = !DILocation(line: 1921, column: 15, scope: !1232)
!1235 = !DILocation(line: 1923, column: 2, scope: !1232)
!1236 = !DILocation(line: 1923, column: 52, scope: !1232)
!1237 = !DILocation(line: 1923, column: 28, scope: !1232)
!1238 = !DILocation(line: 1923, column: 15, scope: !1232)
!1239 = !DILocation(line: 1924, column: 9, scope: !1232)
!1240 = !DILocation(line: 1925, column: 7, scope: !1232)
!1241 = !DILocation(line: 1924, column: 2, scope: !1232)
!1242 = distinct !DISubprogram(name: "_M_get_Tp_allocator", scope: !63, file: !63, line: 306, type: !11, scopeLine: 307, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1243 = !DILocation(line: 307, column: 22, scope: !1242)
!1244 = !DILocation(line: 307, column: 9, scope: !1242)
!1245 = distinct !DISubprogram(name: "max_size", scope: !469, file: !469, line: 571, type: !11, scopeLine: 572, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1246 = !DILocation(line: 576, column: 2, scope: !1245)
!1247 = distinct !DISubprogram(name: "__normal_iterator", scope: !879, file: !879, line: 1076, type: !11, scopeLine: 1077, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1248 = !DILocation(line: 1077, column: 9, scope: !1247)
!1249 = !DILocation(line: 1077, column: 20, scope: !1247)
!1250 = !DILocation(line: 1077, column: 27, scope: !1247)
!1251 = distinct !DISubprogram(name: "allocate", scope: !469, file: !469, line: 481, type: !11, scopeLine: 482, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1252 = !DILocation(line: 482, column: 16, scope: !1251)
!1253 = !DILocation(line: 482, column: 29, scope: !1251)
!1254 = !DILocation(line: 482, column: 20, scope: !1251)
!1255 = !DILocation(line: 482, column: 9, scope: !1251)
!1256 = distinct !DISubprogram(name: "allocate", scope: !655, file: !655, line: 189, type: !11, scopeLine: 190, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1257 = !DILocation(line: 198, column: 41, scope: !1256)
!1258 = !DILocation(line: 198, column: 32, scope: !1256)
!1259 = !DILocation(line: 198, column: 2, scope: !1256)
!1260 = distinct !DISubprogram(name: "allocate", scope: !660, file: !660, line: 126, type: !11, scopeLine: 127, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1261 = !DILocation(line: 134, column: 23, scope: !1260)
!1262 = !DILocation(line: 134, column: 35, scope: !1260)
!1263 = !DILocation(line: 134, column: 27, scope: !1260)
!1264 = !DILocation(line: 134, column: 6, scope: !1260)
!1265 = !DILocation(line: 138, column: 10, scope: !1260)
!1266 = !DILocation(line: 138, column: 14, scope: !1260)
!1267 = !DILocation(line: 139, column: 8, scope: !1260)
!1268 = !DILocation(line: 140, column: 6, scope: !1260)
!1269 = !DILocation(line: 151, column: 49, scope: !1260)
!1270 = !DILocation(line: 151, column: 53, scope: !1260)
!1271 = !DILocation(line: 151, column: 27, scope: !1260)
!1272 = !DILocation(line: 151, column: 2, scope: !1260)
!1273 = distinct !DISubprogram(name: "_M_max_size", scope: !660, file: !660, line: 230, type: !11, scopeLine: 231, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1274 = !DILocation(line: 233, column: 2, scope: !1273)
!1275 = distinct !DISubprogram(name: "__relocate_a<int **, int **, std::allocator<int *> >", scope: !992, file: !992, line: 1141, type: !11, scopeLine: 1146, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1276 = !DILocation(line: 1147, column: 52, scope: !1275)
!1277 = !DILocation(line: 1147, column: 34, scope: !1275)
!1278 = !DILocation(line: 1148, column: 24, scope: !1275)
!1279 = !DILocation(line: 1148, column: 6, scope: !1275)
!1280 = !DILocation(line: 1149, column: 24, scope: !1275)
!1281 = !DILocation(line: 1149, column: 6, scope: !1275)
!1282 = !DILocation(line: 1149, column: 35, scope: !1275)
!1283 = !DILocation(line: 1147, column: 14, scope: !1275)
!1284 = !DILocation(line: 1147, column: 7, scope: !1275)
!1285 = distinct !DISubprogram(name: "__relocate_a_1<int *, int *>", scope: !992, file: !992, line: 1114, type: !11, scopeLine: 1117, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1286 = !DILocation(line: 1118, column: 7, scope: !1285)
!1287 = !DILocation(line: 1118, column: 27, scope: !1285)
!1288 = !DILocation(line: 1118, column: 36, scope: !1285)
!1289 = !DILocation(line: 1118, column: 34, scope: !1285)
!1290 = !DILocation(line: 1118, column: 17, scope: !1285)
!1291 = !DILocation(line: 1119, column: 11, scope: !1285)
!1292 = !DILocation(line: 1119, column: 19, scope: !1285)
!1293 = !DILocation(line: 1131, column: 22, scope: !1285)
!1294 = !DILocation(line: 1131, column: 32, scope: !1285)
!1295 = !DILocation(line: 1131, column: 41, scope: !1285)
!1296 = !DILocation(line: 1131, column: 49, scope: !1285)
!1297 = !DILocation(line: 1131, column: 4, scope: !1285)
!1298 = !DILocation(line: 1132, column: 2, scope: !1285)
!1299 = !DILocation(line: 1133, column: 14, scope: !1285)
!1300 = !DILocation(line: 1133, column: 25, scope: !1285)
!1301 = !DILocation(line: 1133, column: 23, scope: !1285)
!1302 = !DILocation(line: 1134, column: 5, scope: !1285)
!1303 = !DILocation(line: 1133, column: 7, scope: !1285)
!1304 = distinct !DISubprogram(name: "__niter_base<int **>", scope: !930, file: !930, line: 316, type: !11, scopeLine: 318, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1305 = !DILocation(line: 318, column: 14, scope: !1304)
!1306 = !DILocation(line: 318, column: 7, scope: !1304)
!1307 = distinct !DISubprogram(name: "deallocate", scope: !469, file: !469, line: 516, type: !11, scopeLine: 517, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1308 = !DILocation(line: 517, column: 9, scope: !1307)
!1309 = !DILocation(line: 517, column: 24, scope: !1307)
!1310 = !DILocation(line: 517, column: 29, scope: !1307)
!1311 = !DILocation(line: 517, column: 13, scope: !1307)
!1312 = !DILocation(line: 517, column: 35, scope: !1307)
!1313 = distinct !DISubprogram(name: "deallocate", scope: !655, file: !655, line: 203, type: !11, scopeLine: 204, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1314 = !DILocation(line: 210, column: 36, scope: !1313)
!1315 = !DILocation(line: 210, column: 41, scope: !1313)
!1316 = !DILocation(line: 210, column: 25, scope: !1313)
!1317 = !DILocation(line: 211, column: 7, scope: !1313)
!1318 = distinct !DISubprogram(name: "deallocate", scope: !660, file: !660, line: 156, type: !11, scopeLine: 157, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1319 = !DILocation(line: 172, column: 27, scope: !1318)
!1320 = !DILocation(line: 172, column: 2, scope: !1318)
!1321 = !DILocation(line: 173, column: 7, scope: !1318)
!1322 = distinct !DISubprogram(name: "operator-", scope: !879, file: !879, line: 1157, type: !11, scopeLine: 1158, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1323 = !DILocation(line: 1158, column: 34, scope: !1322)
!1324 = !DILocation(line: 1158, column: 47, scope: !1322)
!1325 = !DILocation(line: 1158, column: 45, scope: !1322)
!1326 = !DILocation(line: 1158, column: 16, scope: !1322)
!1327 = !DILocation(line: 1158, column: 9, scope: !1322)
!1328 = distinct !DISubprogram(name: "operator*", scope: !879, file: !879, line: 1099, type: !11, scopeLine: 1100, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1329 = !DILocation(line: 1100, column: 17, scope: !1328)
!1330 = !DILocation(line: 1100, column: 9, scope: !1328)
!1331 = distinct !DISubprogram(name: "Base", scope: !1, file: !1, line: 58, type: !11, scopeLine: 58, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1332 = !DILocation(line: 59, column: 9, scope: !1331)
!1333 = !DILocation(line: 58, column: 8, scope: !1331)
!1334 = distinct !DISubprogram(name: "Counter", scope: !1, file: !1, line: 14, type: !11, scopeLine: 14, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1335 = !DILocation(line: 15, column: 9, scope: !1334)
!1336 = !DILocation(line: 16, column: 10, scope: !1334)
!1337 = !DILocation(line: 16, column: 37, scope: !1334)
!1338 = !DILocation(line: 14, column: 25, scope: !1334)
!1339 = !DILocation(line: 18, column: 9, scope: !1334)
!1340 = distinct !DISubprogram(name: "Shape", scope: !1, file: !1, line: 76, type: !11, scopeLine: 76, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1341 = !DILocation(line: 76, column: 8, scope: !1340)
!1342 = distinct !DISubprogram(name: "touch", scope: !1, file: !1, line: 81, type: !11, scopeLine: 81, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1343 = !DILocation(line: 81, column: 29, scope: !1342)
!1344 = !DILocation(line: 81, column: 38, scope: !1342)
!1345 = !DILocation(line: 81, column: 43, scope: !1342)
!1346 = !DILocation(line: 81, column: 48, scope: !1342)
!1347 = distinct !DISubprogram(name: "touch", scope: !1, file: !1, line: 85, type: !11, scopeLine: 85, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1348 = !DILocation(line: 85, column: 30, scope: !1347)
!1349 = !DILocation(line: 85, column: 37, scope: !1347)
!1350 = !DILocation(line: 85, column: 42, scope: !1347)
!1351 = distinct !DISubprogram(name: "~_Function_base", scope: !128, file: !128, line: 241, type: !11, scopeLine: 242, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1352 = !DILocation(line: 243, column: 11, scope: !1351)
!1353 = !DILocation(line: 244, column: 2, scope: !1351)
!1354 = !DILocation(line: 244, column: 13, scope: !1351)
!1355 = !DILocation(line: 244, column: 25, scope: !1351)
!1356 = !DILocation(line: 245, column: 5, scope: !1351)
!1357 = distinct !DISubprogram(name: "_M_local_data", scope: !158, file: !158, line: 227, type: !11, scopeLine: 228, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1358 = !DILocation(line: 230, column: 51, scope: !1357)
!1359 = !DILocation(line: 230, column: 50, scope: !1357)
!1360 = !DILocation(line: 230, column: 9, scope: !1357)
!1361 = !DILocation(line: 230, column: 2, scope: !1357)
!1362 = distinct !DISubprogram(name: "allocator", scope: !655, file: !655, line: 163, type: !11, scopeLine: 163, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1363 = !DILocation(line: 163, column: 7, scope: !1362)
!1364 = !DILocation(line: 163, column: 38, scope: !1362)
!1365 = distinct !DISubprogram(name: "_Alloc_hider", scope: !158, file: !158, line: 192, type: !11, scopeLine: 193, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1366 = !DILocation(line: 193, column: 29, scope: !1365)
!1367 = !DILocation(line: 193, column: 4, scope: !1365)
!1368 = !DILocation(line: 193, column: 36, scope: !1365)
!1369 = !DILocation(line: 193, column: 41, scope: !1365)
!1370 = !DILocation(line: 193, column: 50, scope: !1365)
!1371 = distinct !DISubprogram(name: "~allocator", scope: !655, file: !655, line: 184, type: !11, scopeLine: 184, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1372 = !DILocation(line: 184, column: 39, scope: !1371)
!1373 = distinct !DISubprogram(name: "_M_init_local_buf", scope: !158, file: !158, line: 348, type: !11, scopeLine: 349, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1374 = !DILocation(line: 355, column: 7, scope: !1373)
!1375 = distinct !DISubprogram(name: "pointer_to", scope: !569, file: !569, line: 141, type: !11, scopeLine: 142, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1376 = !DILocation(line: 142, column: 31, scope: !1375)
!1377 = !DILocation(line: 142, column: 9, scope: !1375)
!1378 = distinct !DISubprogram(name: "__new_allocator", scope: !660, file: !660, line: 88, type: !11, scopeLine: 88, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1379 = !DILocation(line: 88, column: 49, scope: !1378)
!1380 = distinct !DISubprogram(name: "allocator", scope: !655, file: !655, line: 167, type: !11, scopeLine: 168, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1381 = !DILocation(line: 168, column: 31, scope: !1380)
!1382 = !DILocation(line: 168, column: 9, scope: !1380)
!1383 = !DILocation(line: 168, column: 38, scope: !1380)
!1384 = distinct !DISubprogram(name: "__new_allocator", scope: !660, file: !660, line: 92, type: !11, scopeLine: 92, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1385 = !DILocation(line: 92, column: 71, scope: !1384)
!1386 = distinct !DISubprogram(name: "~_Alloc_hider", scope: !158, file: !158, line: 181, type: !11, scopeLine: 181, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1387 = !DILocation(line: 181, column: 14, scope: !1386)
!1388 = distinct !DISubprogram(name: "~Counter", scope: !1, file: !1, line: 14, type: !11, scopeLine: 14, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1389 = !DILocation(line: 14, column: 25, scope: !1388)
!1390 = distinct !DISubprogram(name: "~vector", scope: !63, file: !63, line: 733, type: !11, scopeLine: 734, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1391 = !DILocation(line: 735, column: 22, scope: !1390)
!1392 = !DILocation(line: 735, column: 30, scope: !1390)
!1393 = !DILocation(line: 735, column: 46, scope: !1390)
!1394 = !DILocation(line: 735, column: 54, scope: !1390)
!1395 = !DILocation(line: 736, column: 9, scope: !1390)
!1396 = !DILocation(line: 735, column: 2, scope: !1390)
!1397 = !DILocation(line: 738, column: 7, scope: !1390)
!1398 = distinct !DISubprogram(name: "~vector", scope: !63, file: !63, line: 733, type: !11, scopeLine: 734, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1399 = !DILocation(line: 735, column: 22, scope: !1398)
!1400 = !DILocation(line: 735, column: 30, scope: !1398)
!1401 = !DILocation(line: 735, column: 46, scope: !1398)
!1402 = !DILocation(line: 735, column: 54, scope: !1398)
!1403 = !DILocation(line: 736, column: 9, scope: !1398)
!1404 = !DILocation(line: 735, column: 2, scope: !1398)
!1405 = !DILocation(line: 738, column: 7, scope: !1398)
!1406 = distinct !DISubprogram(name: "_Destroy<int **, int *>", scope: !469, file: !469, line: 945, type: !11, scopeLine: 947, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1407 = !DILocation(line: 948, column: 21, scope: !1406)
!1408 = !DILocation(line: 948, column: 30, scope: !1406)
!1409 = !DILocation(line: 948, column: 7, scope: !1406)
!1410 = !DILocation(line: 949, column: 5, scope: !1406)
!1411 = distinct !DISubprogram(name: "~_Vector_base", scope: !63, file: !63, line: 367, type: !11, scopeLine: 368, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1412 = !DILocation(line: 369, column: 16, scope: !1411)
!1413 = !DILocation(line: 369, column: 24, scope: !1411)
!1414 = !DILocation(line: 370, column: 9, scope: !1411)
!1415 = !DILocation(line: 370, column: 17, scope: !1411)
!1416 = !DILocation(line: 370, column: 37, scope: !1411)
!1417 = !DILocation(line: 370, column: 45, scope: !1411)
!1418 = !DILocation(line: 370, column: 35, scope: !1411)
!1419 = !DILocation(line: 369, column: 2, scope: !1411)
!1420 = !DILocation(line: 371, column: 7, scope: !1411)
!1421 = distinct !DISubprogram(name: "_Destroy<int **>", scope: !846, file: !846, line: 182, type: !11, scopeLine: 183, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1422 = !DILocation(line: 196, column: 12, scope: !1421)
!1423 = !DILocation(line: 196, column: 21, scope: !1421)
!1424 = !DILocation(line: 195, column: 7, scope: !1421)
!1425 = !DILocation(line: 197, column: 5, scope: !1421)
!1426 = distinct !DISubprogram(name: "__destroy<int **>", scope: !846, file: !846, line: 172, type: !11, scopeLine: 172, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1427 = !DILocation(line: 172, column: 57, scope: !1426)
!1428 = distinct !DISubprogram(name: "~_Vector_impl", scope: !63, file: !63, line: 133, type: !11, scopeLine: 133, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1429 = !DILocation(line: 133, column: 14, scope: !1428)
!1430 = distinct !DISubprogram(name: "~allocator", scope: !655, file: !655, line: 184, type: !11, scopeLine: 184, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1431 = !DILocation(line: 184, column: 39, scope: !1430)
!1432 = distinct !DISubprogram(name: "_Destroy<Counter<3> **, Counter<3> *>", scope: !469, file: !469, line: 945, type: !11, scopeLine: 947, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1433 = !DILocation(line: 948, column: 21, scope: !1432)
!1434 = !DILocation(line: 948, column: 30, scope: !1432)
!1435 = !DILocation(line: 948, column: 7, scope: !1432)
!1436 = !DILocation(line: 949, column: 5, scope: !1432)
!1437 = distinct !DISubprogram(name: "~_Vector_base", scope: !63, file: !63, line: 367, type: !11, scopeLine: 368, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1438 = !DILocation(line: 369, column: 16, scope: !1437)
!1439 = !DILocation(line: 369, column: 24, scope: !1437)
!1440 = !DILocation(line: 370, column: 9, scope: !1437)
!1441 = !DILocation(line: 370, column: 17, scope: !1437)
!1442 = !DILocation(line: 370, column: 37, scope: !1437)
!1443 = !DILocation(line: 370, column: 45, scope: !1437)
!1444 = !DILocation(line: 370, column: 35, scope: !1437)
!1445 = !DILocation(line: 369, column: 2, scope: !1437)
!1446 = !DILocation(line: 371, column: 7, scope: !1437)
!1447 = distinct !DISubprogram(name: "_Destroy<Counter<3> **>", scope: !846, file: !846, line: 182, type: !11, scopeLine: 183, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1448 = !DILocation(line: 196, column: 12, scope: !1447)
!1449 = !DILocation(line: 196, column: 21, scope: !1447)
!1450 = !DILocation(line: 195, column: 7, scope: !1447)
!1451 = !DILocation(line: 197, column: 5, scope: !1447)
!1452 = distinct !DISubprogram(name: "__destroy<Counter<3> **>", scope: !846, file: !846, line: 172, type: !11, scopeLine: 172, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1453 = !DILocation(line: 172, column: 57, scope: !1452)
!1454 = distinct !DISubprogram(name: "~_Vector_impl", scope: !63, file: !63, line: 133, type: !11, scopeLine: 133, flags: DIFlagArtificial | DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1455 = !DILocation(line: 133, column: 14, scope: !1454)
!1456 = distinct !DISubprogram(name: "~allocator", scope: !655, file: !655, line: 184, type: !11, scopeLine: 184, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1457 = !DILocation(line: 184, column: 39, scope: !1456)
!1458 = distinct !DISubprogram(name: "_M_empty", scope: !128, file: !128, line: 247, type: !11, scopeLine: 247, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1459 = !DILocation(line: 247, column: 37, scope: !1458)
!1460 = !DILocation(line: 247, column: 36, scope: !1458)
!1461 = !DILocation(line: 247, column: 29, scope: !1458)
!1462 = distinct !DISubprogram(name: "_Function_base", scope: !128, file: !128, line: 239, type: !11, scopeLine: 239, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1463 = !DILocation(line: 252, column: 19, scope: !1462)
!1464 = !DILocation(line: 252, column: 30, scope: !1462)
!1465 = !DILocation(line: 253, column: 19, scope: !1462)
!1466 = !DILocation(line: 239, column: 30, scope: !1462)
!1467 = distinct !DISubprogram(name: "_M_not_empty_function<(lambda at src/objects.cpp:149:13)>", scope: !128, file: !128, line: 235, type: !11, scopeLine: 236, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1468 = !DILocation(line: 236, column: 6, scope: !1467)
!1469 = distinct !DISubprogram(name: "_M_init_functor<(lambda at src/objects.cpp:149:13)>", scope: !128, file: !128, line: 211, type: !11, scopeLine: 214, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1470 = !DILocation(line: 215, column: 16, scope: !1469)
!1471 = !DILocation(line: 215, column: 45, scope: !1469)
!1472 = !DILocation(line: 215, column: 6, scope: !1469)
!1473 = !DILocation(line: 216, column: 4, scope: !1469)
!1474 = distinct !DISubprogram(name: "_M_invoke", scope: !128, file: !128, line: 288, type: !11, scopeLine: 289, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1475 = !DILocation(line: 290, column: 54, scope: !1474)
!1476 = !DILocation(line: 290, column: 32, scope: !1474)
!1477 = !DILocation(line: 291, column: 34, scope: !1474)
!1478 = !DILocation(line: 290, column: 9, scope: !1474)
!1479 = !DILocation(line: 290, column: 2, scope: !1474)
!1480 = distinct !DISubprogram(name: "_M_manager", scope: !128, file: !128, line: 267, type: !11, scopeLine: 269, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1481 = !DILocation(line: 270, column: 10, scope: !1480)
!1482 = !DILocation(line: 270, column: 2, scope: !1480)
!1483 = !DILocation(line: 274, column: 6, scope: !1480)
!1484 = !DILocation(line: 274, column: 13, scope: !1480)
!1485 = !DILocation(line: 274, column: 43, scope: !1480)
!1486 = !DILocation(line: 275, column: 6, scope: !1480)
!1487 = !DILocation(line: 278, column: 60, scope: !1480)
!1488 = !DILocation(line: 278, column: 38, scope: !1480)
!1489 = !DILocation(line: 278, column: 6, scope: !1480)
!1490 = !DILocation(line: 278, column: 13, scope: !1480)
!1491 = !DILocation(line: 278, column: 36, scope: !1480)
!1492 = !DILocation(line: 279, column: 6, scope: !1480)
!1493 = !DILocation(line: 282, column: 24, scope: !1480)
!1494 = !DILocation(line: 282, column: 32, scope: !1480)
!1495 = !DILocation(line: 282, column: 42, scope: !1480)
!1496 = !DILocation(line: 282, column: 6, scope: !1480)
!1497 = !DILocation(line: 283, column: 4, scope: !1480)
!1498 = !DILocation(line: 284, column: 2, scope: !1480)
!1499 = distinct !DISubprogram(name: "_M_create<(lambda at src/objects.cpp:149:13)>", scope: !128, file: !128, line: 150, type: !11, scopeLine: 151, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1500 = !DILocation(line: 152, column: 13, scope: !1499)
!1501 = !DILocation(line: 152, column: 20, scope: !1499)
!1502 = !DILocation(line: 152, column: 60, scope: !1499)
!1503 = !DILocation(line: 152, column: 33, scope: !1499)
!1504 = !DILocation(line: 153, column: 4, scope: !1499)
!1505 = distinct !DISubprogram(name: "_M_access", scope: !128, file: !128, line: 85, type: !11, scopeLine: 85, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1506 = !DILocation(line: 85, column: 54, scope: !1505)
!1507 = !DILocation(line: 85, column: 46, scope: !1505)
!1508 = distinct !DISubprogram(name: "__invoke_r<void, (lambda at src/objects.cpp:149:13) &, int>", scope: !1509, file: !1509, line: 104, type: !11, scopeLine: 106, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1509 = !DIFile(filename: "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/invoke.h", directory: "")
!1510 = !DILocation(line: 111, column: 62, scope: !1508)
!1511 = !DILocation(line: 112, column: 26, scope: !1508)
!1512 = !DILocation(line: 111, column: 2, scope: !1508)
!1513 = !DILocation(line: 117, column: 5, scope: !1508)
!1514 = distinct !DISubprogram(name: "_M_get_pointer", scope: !128, file: !128, line: 134, type: !11, scopeLine: 135, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1515 = !DILocation(line: 138, column: 8, scope: !1514)
!1516 = !DILocation(line: 138, column: 30, scope: !1514)
!1517 = !DILocation(line: 138, column: 39, scope: !1514)
!1518 = !DILocation(line: 138, column: 24, scope: !1514)
!1519 = !DILocation(line: 139, column: 54, scope: !1514)
!1520 = !DILocation(line: 140, column: 6, scope: !1514)
!1521 = !DILocation(line: 139, column: 8, scope: !1514)
!1522 = distinct !DISubprogram(name: "__invoke_impl<void, (lambda at src/objects.cpp:149:13) &, int>", scope: !1509, file: !1509, line: 60, type: !11, scopeLine: 61, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1523 = !DILocation(line: 61, column: 32, scope: !1522)
!1524 = !DILocation(line: 61, column: 57, scope: !1522)
!1525 = !DILocation(line: 61, column: 37, scope: !1522)
!1526 = !DILocation(line: 61, column: 14, scope: !1522)
!1527 = !DILocation(line: 61, column: 7, scope: !1522)
!1528 = distinct !DISubprogram(name: "operator()", scope: !1, file: !1, line: 149, type: !11, scopeLine: 149, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1529 = !DILocation(line: 149, column: 36, scope: !1528)
!1530 = !DILocation(line: 149, column: 26, scope: !1528)
!1531 = !DILocation(line: 149, column: 29, scope: !1528)
!1532 = !DILocation(line: 149, column: 34, scope: !1528)
!1533 = !DILocation(line: 149, column: 39, scope: !1528)
!1534 = distinct !DISubprogram(name: "_M_access<(lambda at src/objects.cpp:149:13)>", scope: !128, file: !128, line: 95, type: !11, scopeLine: 96, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1535 = !DILocation(line: 96, column: 41, scope: !1534)
!1536 = !DILocation(line: 96, column: 9, scope: !1534)
!1537 = distinct !DISubprogram(name: "_M_access", scope: !128, file: !128, line: 86, type: !11, scopeLine: 86, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1538 = !DILocation(line: 86, column: 54, scope: !1537)
!1539 = !DILocation(line: 86, column: 46, scope: !1537)
!1540 = distinct !DISubprogram(name: "_M_access<const std::type_info *>", scope: !128, file: !128, line: 90, type: !11, scopeLine: 91, flags: DIFlagPrototyped, spFlags: DISPFlagDefinition, unit: !0)
!1541 = !DILocation(line: 91, column: 35, scope: !1540)
!1542 = !DILocation(line: 91, column: 9, scope: !1540)
!1543 = distinct !DISubprogram(name: "_M_access<(lambda at src/objects.cpp:149:13) *>", scope: !128, file: !128, line: 90, type: !11, scopeLine: 91, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1544 = !DILocation(line: 91, column: 35, scope: !1543)
!1545 = !DILocation(line: 91, column: 9, scope: !1543)
!1546 = distinct !DISubprogram(name: "_M_manager", scope: !128, file: !128, line: 180, type: !11, scopeLine: 182, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1547 = !DILocation(line: 183, column: 12, scope: !1546)
!1548 = !DILocation(line: 183, column: 4, scope: !1546)
!1549 = !DILocation(line: 187, column: 8, scope: !1546)
!1550 = !DILocation(line: 187, column: 15, scope: !1546)
!1551 = !DILocation(line: 187, column: 45, scope: !1546)
!1552 = !DILocation(line: 191, column: 8, scope: !1546)
!1553 = !DILocation(line: 194, column: 55, scope: !1546)
!1554 = !DILocation(line: 194, column: 40, scope: !1546)
!1555 = !DILocation(line: 194, column: 8, scope: !1546)
!1556 = !DILocation(line: 194, column: 15, scope: !1546)
!1557 = !DILocation(line: 194, column: 38, scope: !1546)
!1558 = !DILocation(line: 195, column: 8, scope: !1546)
!1559 = !DILocation(line: 198, column: 24, scope: !1546)
!1560 = !DILocation(line: 199, column: 49, scope: !1546)
!1561 = !DILocation(line: 199, column: 34, scope: !1546)
!1562 = !DILocation(line: 198, column: 8, scope: !1546)
!1563 = !DILocation(line: 200, column: 8, scope: !1546)
!1564 = !DILocation(line: 203, column: 19, scope: !1546)
!1565 = !DILocation(line: 203, column: 8, scope: !1546)
!1566 = !DILocation(line: 204, column: 8, scope: !1546)
!1567 = !DILocation(line: 206, column: 4, scope: !1546)
!1568 = distinct !DISubprogram(name: "_M_init_functor<const (lambda at src/objects.cpp:149:13) &>", scope: !128, file: !128, line: 211, type: !11, scopeLine: 214, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1569 = !DILocation(line: 215, column: 16, scope: !1568)
!1570 = !DILocation(line: 215, column: 45, scope: !1568)
!1571 = !DILocation(line: 215, column: 6, scope: !1568)
!1572 = !DILocation(line: 216, column: 4, scope: !1568)
!1573 = distinct !DISubprogram(name: "_M_destroy", scope: !128, file: !128, line: 166, type: !11, scopeLine: 167, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1574 = !DILocation(line: 168, column: 4, scope: !1573)
!1575 = !DILocation(line: 168, column: 13, scope: !1573)
!1576 = !DILocation(line: 169, column: 2, scope: !1573)
!1577 = distinct !DISubprogram(name: "_M_create<const (lambda at src/objects.cpp:149:13) &>", scope: !128, file: !128, line: 150, type: !11, scopeLine: 151, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1578 = !DILocation(line: 152, column: 13, scope: !1577)
!1579 = !DILocation(line: 152, column: 20, scope: !1577)
!1580 = !DILocation(line: 152, column: 60, scope: !1577)
!1581 = !DILocation(line: 152, column: 33, scope: !1577)
!1582 = !DILocation(line: 153, column: 4, scope: !1577)
!1583 = distinct !DISubprogram(name: "_M_access<(lambda at src/objects.cpp:149:13)>", scope: !128, file: !128, line: 90, type: !11, scopeLine: 91, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1584 = !DILocation(line: 91, column: 35, scope: !1583)
!1585 = !DILocation(line: 91, column: 9, scope: !1583)
!1586 = distinct !DISubprogram(name: "_M_not_empty_function<(lambda at src/objects.cpp:150:25)>", scope: !128, file: !128, line: 235, type: !11, scopeLine: 236, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1587 = !DILocation(line: 236, column: 6, scope: !1586)
!1588 = distinct !DISubprogram(name: "_M_init_functor<(lambda at src/objects.cpp:150:25)>", scope: !128, file: !128, line: 211, type: !11, scopeLine: 214, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1589 = !DILocation(line: 215, column: 16, scope: !1588)
!1590 = !DILocation(line: 215, column: 45, scope: !1588)
!1591 = !DILocation(line: 215, column: 6, scope: !1588)
!1592 = !DILocation(line: 216, column: 4, scope: !1588)
!1593 = distinct !DISubprogram(name: "_M_invoke", scope: !128, file: !128, line: 288, type: !11, scopeLine: 289, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1594 = !DILocation(line: 290, column: 54, scope: !1593)
!1595 = !DILocation(line: 290, column: 32, scope: !1593)
!1596 = !DILocation(line: 291, column: 34, scope: !1593)
!1597 = !DILocation(line: 290, column: 9, scope: !1593)
!1598 = !DILocation(line: 290, column: 2, scope: !1593)
!1599 = distinct !DISubprogram(name: "_M_manager", scope: !128, file: !128, line: 267, type: !11, scopeLine: 269, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1600 = !DILocation(line: 270, column: 10, scope: !1599)
!1601 = !DILocation(line: 270, column: 2, scope: !1599)
!1602 = !DILocation(line: 274, column: 6, scope: !1599)
!1603 = !DILocation(line: 274, column: 13, scope: !1599)
!1604 = !DILocation(line: 274, column: 43, scope: !1599)
!1605 = !DILocation(line: 275, column: 6, scope: !1599)
!1606 = !DILocation(line: 278, column: 60, scope: !1599)
!1607 = !DILocation(line: 278, column: 38, scope: !1599)
!1608 = !DILocation(line: 278, column: 6, scope: !1599)
!1609 = !DILocation(line: 278, column: 13, scope: !1599)
!1610 = !DILocation(line: 278, column: 36, scope: !1599)
!1611 = !DILocation(line: 279, column: 6, scope: !1599)
!1612 = !DILocation(line: 282, column: 24, scope: !1599)
!1613 = !DILocation(line: 282, column: 32, scope: !1599)
!1614 = !DILocation(line: 282, column: 42, scope: !1599)
!1615 = !DILocation(line: 282, column: 6, scope: !1599)
!1616 = !DILocation(line: 283, column: 4, scope: !1599)
!1617 = !DILocation(line: 284, column: 2, scope: !1599)
!1618 = distinct !DISubprogram(name: "_M_create<(lambda at src/objects.cpp:150:25)>", scope: !128, file: !128, line: 150, type: !11, scopeLine: 151, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1619 = !DILocation(line: 152, column: 13, scope: !1618)
!1620 = !DILocation(line: 152, column: 20, scope: !1618)
!1621 = !DILocation(line: 152, column: 60, scope: !1618)
!1622 = !DILocation(line: 152, column: 33, scope: !1618)
!1623 = !DILocation(line: 153, column: 4, scope: !1618)
!1624 = distinct !DISubprogram(name: "__invoke_r<void, (lambda at src/objects.cpp:150:25) &, int>", scope: !1509, file: !1509, line: 104, type: !11, scopeLine: 106, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1625 = !DILocation(line: 111, column: 62, scope: !1624)
!1626 = !DILocation(line: 112, column: 26, scope: !1624)
!1627 = !DILocation(line: 111, column: 2, scope: !1624)
!1628 = !DILocation(line: 117, column: 5, scope: !1624)
!1629 = distinct !DISubprogram(name: "_M_get_pointer", scope: !128, file: !128, line: 134, type: !11, scopeLine: 135, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1630 = !DILocation(line: 138, column: 8, scope: !1629)
!1631 = !DILocation(line: 138, column: 30, scope: !1629)
!1632 = !DILocation(line: 138, column: 39, scope: !1629)
!1633 = !DILocation(line: 138, column: 24, scope: !1629)
!1634 = !DILocation(line: 139, column: 54, scope: !1629)
!1635 = !DILocation(line: 140, column: 6, scope: !1629)
!1636 = !DILocation(line: 139, column: 8, scope: !1629)
!1637 = distinct !DISubprogram(name: "__invoke_impl<void, (lambda at src/objects.cpp:150:25) &, int>", scope: !1509, file: !1509, line: 60, type: !11, scopeLine: 61, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1638 = !DILocation(line: 61, column: 32, scope: !1637)
!1639 = !DILocation(line: 61, column: 57, scope: !1637)
!1640 = !DILocation(line: 61, column: 37, scope: !1637)
!1641 = !DILocation(line: 61, column: 14, scope: !1637)
!1642 = !DILocation(line: 61, column: 7, scope: !1637)
!1643 = distinct !DISubprogram(name: "operator()", scope: !1, file: !1, line: 150, type: !11, scopeLine: 150, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1644 = !DILocation(line: 150, column: 47, scope: !1643)
!1645 = !DILocation(line: 150, column: 38, scope: !1643)
!1646 = !DILocation(line: 150, column: 45, scope: !1643)
!1647 = !DILocation(line: 150, column: 50, scope: !1643)
!1648 = distinct !DISubprogram(name: "_M_access<(lambda at src/objects.cpp:150:25)>", scope: !128, file: !128, line: 95, type: !11, scopeLine: 96, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1649 = !DILocation(line: 96, column: 41, scope: !1648)
!1650 = !DILocation(line: 96, column: 9, scope: !1648)
!1651 = distinct !DISubprogram(name: "_M_access<(lambda at src/objects.cpp:150:25) *>", scope: !128, file: !128, line: 90, type: !11, scopeLine: 91, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1652 = !DILocation(line: 91, column: 35, scope: !1651)
!1653 = !DILocation(line: 91, column: 9, scope: !1651)
!1654 = distinct !DISubprogram(name: "_M_manager", scope: !128, file: !128, line: 180, type: !11, scopeLine: 182, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1655 = !DILocation(line: 183, column: 12, scope: !1654)
!1656 = !DILocation(line: 183, column: 4, scope: !1654)
!1657 = !DILocation(line: 187, column: 8, scope: !1654)
!1658 = !DILocation(line: 187, column: 15, scope: !1654)
!1659 = !DILocation(line: 187, column: 45, scope: !1654)
!1660 = !DILocation(line: 191, column: 8, scope: !1654)
!1661 = !DILocation(line: 194, column: 55, scope: !1654)
!1662 = !DILocation(line: 194, column: 40, scope: !1654)
!1663 = !DILocation(line: 194, column: 8, scope: !1654)
!1664 = !DILocation(line: 194, column: 15, scope: !1654)
!1665 = !DILocation(line: 194, column: 38, scope: !1654)
!1666 = !DILocation(line: 195, column: 8, scope: !1654)
!1667 = !DILocation(line: 198, column: 24, scope: !1654)
!1668 = !DILocation(line: 199, column: 49, scope: !1654)
!1669 = !DILocation(line: 199, column: 34, scope: !1654)
!1670 = !DILocation(line: 198, column: 8, scope: !1654)
!1671 = !DILocation(line: 200, column: 8, scope: !1654)
!1672 = !DILocation(line: 203, column: 19, scope: !1654)
!1673 = !DILocation(line: 203, column: 8, scope: !1654)
!1674 = !DILocation(line: 204, column: 8, scope: !1654)
!1675 = !DILocation(line: 206, column: 4, scope: !1654)
!1676 = distinct !DISubprogram(name: "_M_init_functor<const (lambda at src/objects.cpp:150:25) &>", scope: !128, file: !128, line: 211, type: !11, scopeLine: 214, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1677 = !DILocation(line: 215, column: 16, scope: !1676)
!1678 = !DILocation(line: 215, column: 45, scope: !1676)
!1679 = !DILocation(line: 215, column: 6, scope: !1676)
!1680 = !DILocation(line: 216, column: 4, scope: !1676)
!1681 = distinct !DISubprogram(name: "_M_destroy", scope: !128, file: !128, line: 166, type: !11, scopeLine: 167, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1682 = !DILocation(line: 168, column: 4, scope: !1681)
!1683 = !DILocation(line: 168, column: 13, scope: !1681)
!1684 = !DILocation(line: 169, column: 2, scope: !1681)
!1685 = distinct !DISubprogram(name: "_M_create<const (lambda at src/objects.cpp:150:25) &>", scope: !128, file: !128, line: 150, type: !11, scopeLine: 151, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1686 = !DILocation(line: 152, column: 13, scope: !1685)
!1687 = !DILocation(line: 152, column: 20, scope: !1685)
!1688 = !DILocation(line: 152, column: 60, scope: !1685)
!1689 = !DILocation(line: 152, column: 33, scope: !1685)
!1690 = !DILocation(line: 153, column: 4, scope: !1685)
!1691 = distinct !DISubprogram(name: "_M_access<(lambda at src/objects.cpp:150:25)>", scope: !128, file: !128, line: 90, type: !11, scopeLine: 91, flags: DIFlagPrototyped, spFlags: DISPFlagLocalToUnit | DISPFlagDefinition, unit: !0)
!1692 = !DILocation(line: 91, column: 35, scope: !1691)
!1693 = !DILocation(line: 91, column: 9, scope: !1691)
