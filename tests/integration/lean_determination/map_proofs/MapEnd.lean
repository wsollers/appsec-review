import CxxProof
import AppsecReviewProof.Maps
import Model.src_t_cpp.Rb_tree_const_iterator_6ea779f3
import Model.src_t_cpp.end_7853a6da
import Model.src_t_cpp.end_cdb270a1

/-! `end()` of a constant map, for `MapWalk` and `MapSearch`. -/
namespace Shared
open CxxModel CxxProof CxxMaps Model.src_t_cpp

variable {m : Mem} {E : Ends} {c r : BlockId} {i : Int} {ns : List Nat} {x : Ptr}

/-- An iterator is made from a pointer. -/
theorem make (hb : Blk m r .stack 8 8) : wp (Rb_tree_const_iterator_6ea779f3.run (.loc r 0) x)
    (fun _ m' => Has m' r 0 (ptrBytes x) ∧ Same (outside r 0 8) m m') E m := by
  unfold Rb_tree_const_iterator_6ea779f3.run
  cxx_step wp_storePtr hb with m1 h1 s1
  exact ⟨h1, s1⟩

theorem end_in (h : nodes m 16 (.loc c i) = some ns) : wp (end_7853a6da.run (.loc c i))
    (fun x m' => x = .loc c (i + 8) ∧ Quiet m m') E m := by
  obtain ⟨_, _, _, _, _, e, hc, h0, h1, _⟩ := map_block h
  cases e
  unfold end_7853a6da.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r m1 hr hb s1
  cxx_keep s1 at hc
  cxx_step wp_ptrAdd hc
  cxx_step wp_imp (make hb) with - m2 ⟨v, s2⟩
  cxx_keep s2 at hb
  cxx_step wp_loadPtr hb v
  have q : Quiet m m2 := quiet_then s1 s2
  exact ⟨rfl, q.pop⟩

theorem end_ok (h : nodes m 16 (.loc c i) = some ns) : wp (end_cdb270a1.run (.loc c i))
    (fun x m' => x = .loc c (i + 8) ∧ Quiet m m') E m := by
  unfold end_cdb270a1.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r m1 hr hb s1
  cxx_step wp_imp (end_in (nodes_quiet h s1)) with x m2 ⟨ex, s2⟩
  cxx_keep s2 at hb
  cxx_step wp_storePtr hb with m3 v s3
  cxx_keep s3 at hb
  cxx_step wp_loadPtr hb v
  have q : Quiet m m3 := quiet_then (quiet_then s1 s2) s3
  exact ⟨ex, q.pop⟩

end Shared
