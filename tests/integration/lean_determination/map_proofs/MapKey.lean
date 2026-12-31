import CxxProof
import AppsecReviewProof.Maps
import Model.src_t_cpp.M_addr_186a2356
import Model.src_t_cpp.M_ptr_5ec2a852
import Model.src_t_cpp.M_valptr_24642a60
import Model.src_t_cpp.S_key_61d9022b
import Model.src_t_cpp.S_key_81b61c63
import Model.src_t_cpp.operator_d0b3d4de
import Model.src_t_cpp.operator_feba0146

/-! The key of a node and the comparison of two keys, for the proofs that search. -/
namespace Shared
open CxxModel CxxProof CxxMaps Model.src_t_cpp

variable {m : Mem} {E : Ends} {c r : BlockId} {i : Int} {ns : List Nat} {x : Ptr} {b : Nat} {A A' n n' : Nat} {K K' : Kind}

/-- The entry of a node. -/
theorem valptr {Q : Ptr → Mem → Prop} (hn : Blk m (.dyn b) .new 16 48) (q : Q (.loc (.dyn b) 32) m) :
    wp (M_valptr_24642a60.run (start b)) Q E m := by
  unfold M_valptr_24642a60.run M_ptr_5ec2a852.run M_addr_186a2356.run
  cxx_step wp_checkElement
  cxx_step wp_ptrAdd hn
  exact q

theorem select {Q : Ptr → Mem → Prop} (q : Q x m) : wp (operator_feba0146.run (.loc r 0) x) Q E m := q

theorem key_in (hn : Blk m (.dyn b) .new 16 48) : wp (S_key_81b61c63.run (start b))
    (fun x m' => x = .loc (.dyn b) 32 ∧ Quiet m m') E m := by
  unfold S_key_81b61c63.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r m1 hr hb s1
  cxx_step wp_lifetimeStart hb.local with m2 hb s2
  have q : Quiet m m2 := quiet_then s1 s2
  cxx_keep q at hn
  cxx_step wp_checkRef
  cxx_step valptr hn
  cxx_step wp_checkRef
  cxx_step select
  cxx_step wp_lifetimeEnd hb.local with m3 _ s3
  cxx_step wp_checkRef
  have q : Quiet m m3 := quiet_then q s3
  exact ⟨rfl, q.pop⟩

theorem key_ok (hn : Blk m (.dyn b) .new 16 48) : wp (S_key_61d9022b.run (start b))
    (fun x m' => x = .loc (.dyn b) 32 ∧ Quiet m m') E m := by
  unfold S_key_61d9022b.run
  cxx_step wp_imp (key_in hn) with x m1 ⟨rfl, q⟩
  cxx_step wp_checkRef
  exact ⟨rfl, q⟩

/-- `a < b` for two keys. -/
theorem less_ok {b c : BlockId} {i j : Int} (hb : Blk m b K A n) (hc : Blk m c K' A' n') (v : Nums m b i 8) (w : Nums m c j 8)
    (ha : A % 8 = 0 ∧ i % 8 = 0) (ha' : A' % 8 = 0 ∧ j % 8 = 0) :
    wp (operator_d0b3d4de.run x (.loc b i) (.loc c j)) (fun _ m' => m' = m) E m := by
  unfold operator_d0b3d4de.run
  cxx_step wp_loadNum hb v with a _
  cxx_step wp_loadNum hc w with a' _
  exact rfl

end Shared
