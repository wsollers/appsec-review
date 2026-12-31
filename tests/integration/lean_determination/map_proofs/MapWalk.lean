import CxxProof
import AppsecReviewProof.MapEnd
import Model.src_t_cpp.total_27b90e36

/-! `total` in `test_map_lemmas_lean.py` goes through a map and adds up its values. -/
namespace Total
open CxxModel CxxProof CxxMaps Model.src_t_cpp Shared

variable {m : Mem} {E : Ends} {c r : BlockId} {i : Int} {ns : List Nat} {x : Ptr}

theorem begin_in (h : nodes m 16 (.loc c i) = some ns) : wp (begin_b7ef7023.run (.loc c i))
    (fun x m' => x = startOr (.loc c (i + 8)) ns.head? ∧ Quiet m m') E m := by
  obtain ⟨_, _, _, _, _, e, hc, h0, h1, _⟩ := map_block h
  cases e
  unfold begin_b7ef7023.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r m1 hr hb s1
  cxx_step wp_ptrIndex
  cxx_step wp_ptrField
  cxx_step wp_first (nodes_quiet h s1)
  cxx_step wp_imp (make hb) with - m2 ⟨v, s2⟩
  cxx_keep s2 at hb
  cxx_step wp_loadPtr hb v
  have q : Quiet m m2 := quiet_then s1 s2
  exact ⟨rfl, q.pop⟩

theorem begin_ok (h : nodes m 16 (.loc c i) = some ns) : wp (begin_11d2aba2.run (.loc c i))
    (fun x m' => x = startOr (.loc c (i + 8)) ns.head? ∧ Quiet m m') E m := by
  unfold begin_11d2aba2.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r m1 hr hb s1
  cxx_step wp_imp (begin_in (nodes_quiet h s1)) with x m2 ⟨ex, s2⟩
  cxx_keep s2 at hb
  cxx_step wp_storePtr hb with m3 v s3
  cxx_keep s3 at hb
  cxx_step wp_loadPtr hb v
  have q : Quiet m m3 := quiet_then (quiet_then s1 s2) s3
  exact ⟨ex, q.pop⟩

/-- `it != end` -/
theorem differ {r' : BlockId} {o : Option Nat} (h : nodes m 16 (.loc c i) = some ns) (ho : ∀ b, o = some b → b ∈ ns)
    (hb : Blk m r .stack 8 8) (hb' : Blk m r' .stack 8 8) (v : Has m r 0 (ptrBytes (startOr (.loc c (i + 8)) o)))
    (v' : Has m r' 0 (ptrBytes (.loc c (i + 8)))) :
    wp (operator_9192cba1.run (.loc r 0) (.loc r' 0)) (fun x m' => x = o.isSome ∧ m' = m) E m := by
  unfold operator_9192cba1.run
  cxx_step wp_loadPtr hb v
  cxx_step wp_loadPtr hb' v'
  cases o with
  | none =>
    cxx_step CxxProof.wp_ptrEq
    exact ⟨by simp, rfl⟩
  | some b =>
    cxx_step wp_node_end h (ho b rfl)
    exact ⟨rfl, rfl⟩

/-- `*it` -/
theorem entry_ref {b : Nat} (hn : Blk m (.dyn b) .new 16 48) (hb : Blk m r .stack 8 8) (v : Has m r 0 (ptrBytes (start b))) :
    wp (operator_95618290.run (.loc r 0)) (fun x m' => x = .loc (.dyn b) 32 ∧ m' = m) E m := by
  unfold operator_95618290.run
  cxx_step wp_loadPtr hb v
  cxx_step wp_checkRef
  rw [wp_invoke]
  unfold M_valptr_24642a60.run M_ptr_5ec2a852.run M_addr_186a2356.run
  cxx_step wp_checkElement
  cxx_step wp_ptrAdd hn
  exact ⟨rfl, rfl⟩

/-- `++it` -/
theorem next_ok {b j : Nat} (h : nodes m 16 (.loc c i) = some ns) (hj : ns[j]? = some b) (hb : Blk m r .stack 8 8)
    (v : Has m r 0 (ptrBytes (start b))) : wp (operator_055123e7.run (.loc r 0))
      (fun _ m' => Has m' r 0 (ptrBytes (startOr (.loc c (i + 8)) ns[j + 1]?)) ∧ Same (outside r 0 8) m m') E m := by
  unfold operator_055123e7.run
  cxx_step wp_loadPtr hb v
  cxx_step wp_checkElement
  cxx_step wp_increment h hj
  cxx_step wp_storePtr hb with m1 v1 s1
  exact ⟨v1, s1⟩

theorem total_ok (h : nodes m 16 (.loc c i) = some ns) (vals : ∀ b ∈ ns, Nums m (.dyn b) 32 16) :
    wp (total_27b90e36.run (ns.length + 1) (.loc c i)) (fun _ m' => Quiet m m') {} m := by
  unfold total_27b90e36.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_step wp_alloca with r2 m2 e2 b2 s2
  cxx_keep s2 at b1
  cxx_step wp_lifetimeStart b1.local with m3 b1 s3
  cxx_keep s3 at b2
  have q : Quiet m m3 := quiet_then (quiet_then s1 s2) s3
  cxx_step wp_imp (begin_ok (nodes_quiet h q)) with x m4 ⟨ex, s4⟩
  cxx_keep s4 at b1 b2
  cxx_step wp_storePtr b1 with m5 v1 s5
  cxx_keep s5 at b1 b2
  cxx_step wp_lifetimeStart b2.local with m6 b2 s6
  cxx_keep s6 at b1 v1
  have q : Quiet m m6 := quiet_then (quiet_then (quiet_then q s4) s5) s6
  cxx_step wp_imp (end_ok (nodes_quiet h q)) with y m7 ⟨ey, s7⟩
  cxx_keep s7 at b1 b2 v1
  cxx_step wp_storePtr b2 with m8 v2 s8
  cxx_keep s8 at b1 b2 v1
  have q : Quiet m m8 := quiet_then (quiet_then q s7) s8
  subst ex ey
  refine wp_loop (fun k (_ : BitVec 64) m' => ∃ j, k = ns.length - j ∧ j ≤ ns.length ∧ Quiet m m' ∧ Blk m' r1 .stack 8 8 ∧
    Blk m' r2 .stack 8 8 ∧ Has m' r1 0 (ptrBytes (startOr (.loc c (i + 8)) ns[j]?)) ∧ Has m' r2 0 (ptrBytes (.loc c (i + 8))))
    ?_ _ ns.length _ _ ?_ (by omega)
  · rintro _ next n m' ⟨j, rfl, hj, q, b1, b2, v1, v2⟩ ih
    have h := nodes_quiet h q
    unfold total_27b90e36.loop_for_cond
    cxx_step wp_imp (differ h (fun b => List.mem_of_getElem?) b1 b2 v1 v2) with t m1 ⟨rfl, rfl⟩
    cases hb : ns[j]? with
    | none =>
      refine wp_if nofun fun _ => ?_
      cxx_step wp_lifetimeEnd b2.local with m2 _ s2
      cxx_keep s2 at b1
      cxx_step wp_lifetimeEnd b1.local with m3 _ s3
      have q : Quiet m m3 := quiet_then (quiet_then q s2) s3
      exact q.pop
    | some b =>
      rw [hb] at v1
      have hm := List.mem_of_getElem? hb
      have hn : Blk m1 (.dyn b) .new 16 48 := node_block h hm
      have hv := (vals b hm).same q
      have := (List.getElem?_eq_some_iff.mp hb).1
      refine wp_if (fun _ => ?_) (fun e => absurd rfl e)
      cxx_step wp_imp (entry_ref hn b1 v1) with t m2 ⟨rfl, rfl⟩
      cxx_step wp_ptrIndex
      cxx_step wp_loadNum hn hv with w _
      cxx_step wp_imp (next_ok h hb b1 v1) with - m3 ⟨v1, s3⟩
      cxx_keep s3 at b1 b2 v2
      exact ih _ _ _ (by omega) ⟨j + 1, rfl, by omega, quiet_then q s3, b1, b2, v1, v2⟩
  · exact ⟨0, rfl, by omega, q, b1, b2, by rwa [List.head?_eq_getElem?] at v1, v2⟩

end Total
