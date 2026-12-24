import CxxProof
import AppsecReviewProof.Maps
import AppsecReviewProof.MapKey
import Model.src_t_cpp.M_addr_5921856b
import Model.src_t_cpp.M_begin_7c6a8068
import Model.src_t_cpp.M_destroy_node_eaa8931b
import Model.src_t_cpp.M_drop_node_4871331e
import Model.src_t_cpp.M_end_4d83eb59
import Model.src_t_cpp.M_get_Node_allocator_bfc4ad77
import Model.src_t_cpp.M_lower_bound_2f9e6b32
import Model.src_t_cpp.M_mbegin_c3d9cfc2
import Model.src_t_cpp.M_ptr_42747b6c
import Model.src_t_cpp.M_put_node_d7fdc888
import Model.src_t_cpp.M_valptr_01c30cdf
import Model.src_t_cpp.Rb_tree_const_iterator_8ba100b5
import Model.src_t_cpp.Rb_tree_iterator_ef14312a
import Model.src_t_cpp.S_left_7f21971a
import Model.src_t_cpp.S_right_a5a22f19
import Model.src_t_cpp.deallocate_a19da5d3
import Model.src_t_cpp.deallocate_ad1b2d79
import Model.src_t_cpp.destroy_std_pair_const_unsigned_long_unsigned_long_471457e9
import Model.src_t_cpp.destroy_std_pair_const_unsigned_long_unsigned_long_b2340929
import Model.src_t_cpp.end_2c812838
import Model.src_t_cpp.end_7a201967
import Model.src_t_cpp.operator_0da2671e
import Model.src_t_cpp.operator_d0b3d4de
import Model.src_t_cpp.operator_d73eea4e

/-! Functions of a map that may be changed, for `MapInsert` and `MapErase`. -/
namespace Shared
open CxxModel CxxProof CxxMaps Model.src_t_cpp

variable {m m' : Mem} {E : Ends} {c r ra rz : BlockId} {i : Int} {ns l1 l2 : List Nat} {x y z hdr : Ptr} {b fuel : Nat} {A A' n n' : Nat} {K K' : Kind}
  {key : Nat → BitVec 64} {k v : BitVec 64} {o : Option Nat}

theorem right' {Q : Ptr → Mem → Prop} (hn : Blk m (.dyn b) .new 16 48) (hx : CxxObjects.pointer m (.loc (.dyn b) 24) = some x)
    (q : Q x m) : wp (S_right_a5a22f19.run (start b)) Q E m := by
  unfold S_right_a5a22f19.run
  cxx_step wp_ptrIndex
  cxx_step wp_child hn hx
  exact q

theorem left' {Q : Ptr → Mem → Prop} (hn : Blk m (.dyn b) .new 16 48) (hx : CxxObjects.pointer m (.loc (.dyn b) 16) = some x)
    (q : Q x m) : wp (S_left_7f21971a.run (start b)) Q E m := by
  unfold S_left_7f21971a.run
  cxx_step wp_ptrIndex
  cxx_step wp_child hn hx
  exact q

theorem make' (hb : Blk m r .stack 8 8) : wp (Rb_tree_iterator_ef14312a.run (.loc r 0) x)
    (fun _ m' => Has m' r 0 (ptrBytes x) ∧ Same (outside r 0 8) m m') E m := by
  unfold Rb_tree_iterator_ef14312a.run
  cxx_step wp_storePtr hb with m1 h1 s1
  exact ⟨h1, s1⟩

theorem mroot (h : nodes m 16 (.loc c i) = some ns) (hp : CxxObjects.pointer m (.loc c (i + 16)) = some x) :
    wp (M_mbegin_c3d9cfc2.run (.loc c i)) (fun y m' => y = x ∧ m' = m) E m := by
  obtain ⟨_, _, _, _, _, e, hc, h0, h1, _⟩ := map_block h
  cases e
  unfold M_mbegin_c3d9cfc2.run
  cxx_step wp_ptrIndex
  cxx_step wp_ptrField
  rw [show i + 8 + ((8 : Nat) : Int) = i + 16 by omega]
  cxx_step wp_pointer hp (header_aligned h (o := 16) (by decide))
  exact ⟨rfl, rfl⟩

theorem root' (h : nodes m 16 (.loc c i) = some ns) (hp : CxxObjects.pointer m (.loc c (i + 16)) = some x) :
    wp (M_begin_7c6a8068.run (.loc c i)) (fun y m' => y = x ∧ m' = m) E m := by
  unfold M_begin_7c6a8068.run
  cxx_step wp_imp (mroot h hp) with y _ ⟨rfl, rfl⟩
  exact ⟨rfl, rfl⟩

theorem header' (h : nodes m 16 (.loc c i) = some ns) : wp (M_end_4d83eb59.run (.loc c i))
    (fun x m' => x = .loc c (i + 8) ∧ m' = m) E m := by
  obtain ⟨_, _, _, _, _, e, hc, h0, h1, _⟩ := map_block h
  cases e
  unfold M_end_4d83eb59.run
  cxx_step wp_ptrAdd hc
  exact ⟨rfl, rfl⟩

theorem end_in' (h : nodes m 16 (.loc c i) = some ns) : wp (end_7a201967.run (.loc c i))
    (fun x m' => x = .loc c (i + 8) ∧ Quiet m m') E m := by
  obtain ⟨_, _, _, _, _, e, hc, h0, h1, _⟩ := map_block h
  cases e
  unfold end_7a201967.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r m1 hr hb s1
  cxx_keep s1 at hc
  cxx_step wp_ptrAdd hc
  cxx_step wp_imp (make' hb) with - m2 ⟨v, s2⟩
  cxx_keep s2 at hb
  cxx_step wp_loadPtr hb v
  have q : Quiet m m2 := quiet_then s1 s2
  exact ⟨rfl, q.pop⟩

theorem end' (h : nodes m 16 (.loc c i) = some ns) : wp (end_2c812838.run (.loc c i))
    (fun x m' => x = .loc c (i + 8) ∧ Quiet m m') E m := by
  unfold end_2c812838.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r m1 hr hb s1
  cxx_step wp_imp (end_in' (nodes_quiet h s1)) with x m2 ⟨ex, s2⟩
  cxx_keep s2 at hb
  cxx_step wp_storePtr hb with m3 v s3
  cxx_keep s3 at hb
  cxx_step wp_loadPtr hb v
  have q : Quiet m m3 := quiet_then (quiet_then s1 s2) s3
  exact ⟨ex, q.pop⟩

/-- `++it` -/
theorem next' {b j : Nat} (h : nodes m 16 (.loc c i) = some ns) (hj : ns[j]? = some b) (hr : Blk m r .stack 8 8)
    (v : Has m r 0 (ptrBytes (start b))) : wp (operator_d73eea4e.run (.loc r 0))
      (fun x m' => x = .loc r 0 ∧ Has m' r 0 (ptrBytes (startOr (.loc c (i + 8)) ns[j + 1]?)) ∧ Same (outside r 0 8) m m') E m := by
  unfold operator_d73eea4e.run
  cxx_step wp_loadPtr hr v
  cxx_step wp_checkElement
  cxx_step wp_increment h hj
  cxx_step wp_storePtr hr with m1 v1 s1
  exact ⟨rfl, v1, s1⟩

/-- `==` of two iterators. -/
theorem same_ok {r' : BlockId} {o o' : Option Nat} (h : nodes m 16 (.loc c i) = some ns) (ho : ∀ b, o = some b → b ∈ ns)
    (ho' : ∀ b, o' = some b → b ∈ ns) (hb : Blk m r .stack 8 8) (hb' : Blk m r' .stack 8 8)
    (v : Has m r 0 (ptrBytes (startOr (.loc c (i + 8)) o))) (v' : Has m r' 0 (ptrBytes (startOr (.loc c (i + 8)) o'))) :
    wp (operator_0da2671e.run (.loc r 0) (.loc r' 0)) (fun x m' => x = decide (o = o') ∧ m' = m) E m := by
  unfold operator_0da2671e.run
  cxx_step wp_loadPtr hb v
  cxx_step wp_loadPtr hb' v'
  cases o with
  | none =>
    cases o' with
    | none =>
      cxx_step CxxProof.wp_ptrEq
      exact ⟨by simp, rfl⟩
    | some b =>
      cxx_step wp_end_node h (ho' b rfl)
      exact ⟨rfl, rfl⟩
  | some a =>
    cases o' with
    | none =>
      cxx_step wp_node_end h (ho a rfl)
      exact ⟨rfl, rfl⟩
    | some b =>
      cxx_step wp_node_node h (ho a rfl) (ho' b rfl)
      exact ⟨by by_cases e : a = b <;> simp [e], rfl⟩

/-- `a < b` for two keys that are known. -/
theorem less_known {b c : BlockId} {i j : Int} {a a' : BitVec 64} (hb : Blk m b K A n) (hc : Blk m c K' A' n')
    (v : Has m b i (leBytes 8 a)) (w : Has m c j (leBytes 8 a')) (ha : A % 8 = 0 ∧ i % 8 = 0) (ha' : A' % 8 = 0 ∧ j % 8 = 0) :
    wp (operator_d0b3d4de.run x (.loc b i) (.loc c j)) (fun x m' => x = BitVec.ult a a' ∧ m' = m) E m := by
  unfold operator_d0b3d4de.run
  cxx_step wp_loadInt hb v
  cxx_step wp_loadInt hc w
  exact ⟨rfl, rfl⟩

theorem lower_search {t : Ptr} (vals : ∀ b ∈ ns, Nums m (.dyn b) 32 16) (hx : Sub m 16 x ns) (hr : Blk m r .stack 8 8)
    (key : Nums m r 0 8) (hf : ns.length < fuel) : wp (M_lower_bound_2f9e6b32.run fuel t x (.loc c i) (.loc r 0))
      (fun y m' => (∃ o, y = startOr (.loc c i) o ∧ ∀ b, o = some b → b ∈ ns) ∧ Quiet m m') E m := by
  unfold M_lower_bound_2f9e6b32.run
  rw [wp_withFrame]
  have hlt := hr.rank
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  refine wp_loop (fun k (s : Ptr × Ptr) m' => ∃ xs o, k = xs.length ∧ Sub m 16 s.1 xs ∧ (∀ b ∈ xs, b ∈ ns) ∧
    s.2 = startOr (.loc c i) o ∧ (∀ b, o = some b → b ∈ ns) ∧ Quiet m m' ∧ Blk m' r1 .stack 8 8)
    ?_ _ ns.length _ _ ?_ hf
  · rintro _ next ⟨x, y⟩ m' ⟨xs, o, rfl, hx, hs, ey, ho, q, b1⟩ ih
    unfold M_lower_bound_2f9e6b32.loop_while_cond
    dsimp only at hx ey ⊢
    subst ey
    rcases hx.cases with ⟨rfl, rfl⟩ | ⟨b, l, r', ls, rs, rfl, rfl, hn, hl, hr', sl, sr⟩
    · refine wp_if (fun e => nomatch e) fun _ => ?_
      cxx_step wp_imp (make' b1) with - m2 ⟨v, s2⟩
      cxx_keep s2 at b1
      cxx_step wp_loadPtr b1 v
      have q : Quiet m m2 := quiet_then q s2
      exact ⟨⟨o, rfl, ho⟩, q.pop⟩
    · have hn : Blk m (.dyn b) .new 16 48 := hn
      have hm : b ∈ ns := hs b (by simp)
      refine wp_if (fun _ => ?_) (fun e => absurd rfl e)
      cxx_step wp_imp (key_in (hn.same q)) with w m2 ⟨rfl, s2⟩
      cxx_keep s2 at b1
      have q : Quiet m m2 := quiet_then q s2
      cxx_step wp_checkRef
      cxx_step wp_imp (less_ok (hn.same q) (hr.same q) (((vals b hm).same q).sub (by cxx_side) (by cxx_side)) (key.same q)
        (by decide) (by decide)) with t _ rfl
      refine wp_if (fun _ => ?_) fun _ => ?_
      · cxx_step right' (hn.same q) (pointer_quiet hr' q)
        exact ih _ _ _ (by simp; omega) ⟨rs, o, rfl, sr, fun a ha => hs a (by simp [ha]), rfl, ho, q, b1⟩
      · cxx_step left' (hn.same q) (pointer_quiet hl q)
        exact ih _ _ _ (by simp <;> omega)
          ⟨ls, some b, rfl, sl, fun a ha => hs a (by simp [ha]), rfl, fun a ha => by cases ha; exact hm, q, b1⟩
  · exact ⟨ns, none, rfl, hx, fun _ h => h, rfl, nofun, s1, b1⟩

theorem valptr' {Q : Ptr → Mem → Prop} (hn : Blk m (.dyn b) .new 16 48) (q : Q (.loc (.dyn b) 32) m) :
    wp (M_valptr_01c30cdf.run (start b)) Q E m := by
  unfold M_valptr_01c30cdf.run M_ptr_42747b6c.run M_addr_5921856b.run
  cxx_step wp_checkElement
  cxx_step wp_ptrAdd hn
  exact q

theorem allocator {Q : Ptr → Mem → Prop} (q : Q x m) : wp (M_get_Node_allocator_bfc4ad77.run x) Q E m := q

theorem delete_ok {w : BitVec 64} (hn : Blk m (.dyn b) .new 16 48) : wp (deallocate_a19da5d3.run x (start b) w)
    (fun _ m' => Same (fun d _ => d ≠ .dyn b) m m') E m := by
  unfold deallocate_a19da5d3.run
  cxx_step wp_opDelete hn with m1 s1
  exact s1

theorem delete_in {w : BitVec 64} (hn : Blk m (.dyn b) .new 16 48) : wp (deallocate_ad1b2d79.run x (start b) w)
    (fun _ m' => Same (fun d _ => d ≠ .dyn b) m m') E m := by
  unfold deallocate_ad1b2d79.run
  cxx_step wp_imp (delete_ok hn) with - m1 s1
  exact s1

theorem put_node_ok (hn : Blk m (.dyn b) .new 16 48) : wp (M_put_node_d7fdc888.run (.loc c i) (start b))
    (fun _ m' => Same (fun d _ => d ≠ .dyn b) m m') E m := by
  unfold M_put_node_d7fdc888.run
  cxx_step allocator
  cxx_step wp_checkRef
  rw [wp_invoke]
  exact wp_imp (delete_in hn) fun _ _ h => h

theorem destroy_ok : wp (destroy_std_pair_const_unsigned_long_unsigned_long_b2340929.run x y) (fun _ m' => m' = m) E m := by
  unfold destroy_std_pair_const_unsigned_long_unsigned_long_b2340929.run destroy_std_pair_const_unsigned_long_unsigned_long_471457e9.run
  exact rfl

theorem destroy_node (hn : Blk m (.dyn b) .new 16 48) : wp (M_destroy_node_eaa8931b.run (.loc c i) (start b))
    (fun _ m' => m' = m) E m := by
  unfold M_destroy_node_eaa8931b.run
  cxx_step allocator
  cxx_step wp_checkRef
  cxx_step valptr' hn
  cxx_step wp_checkRef
  cxx_step wp_imp destroy_ok with - _ rfl
  exact rfl

theorem drop_node (hn : Blk m (.dyn b) .new 16 48) : wp (M_drop_node_4871331e.run (.loc c i) (start b))
    (fun _ m' => Same (fun d _ => d ≠ .dyn b) m m') E m := by
  unfold M_drop_node_4871331e.run
  cxx_step wp_imp (destroy_node hn) with - _ rfl
  cxx_step wp_imp (put_node_ok hn) with - m1 s1
  exact s1

theorem const_ok {r' : BlockId} (hb : Blk m r .stack 8 8) (hb' : Blk m r' .stack 8 8) (v : Has m r' 0 (ptrBytes x)) :
    wp (Rb_tree_const_iterator_8ba100b5.run (.loc r 0) (.loc r' 0))
      (fun _ m' => Has m' r 0 (ptrBytes x) ∧ Same (outside r 0 8) m m') E m := by
  unfold Rb_tree_const_iterator_8ba100b5.run
  cxx_step wp_loadPtr hb' v
  cxx_step wp_storePtr hb with m1 v1 s1
  exact ⟨v1, s1⟩

end Shared
