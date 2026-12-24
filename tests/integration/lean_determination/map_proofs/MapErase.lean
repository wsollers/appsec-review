import AppsecReviewProof.MapChange
import Model.src_t_cpp.drop_9d029622

/-! `drop` in `test_map_lemmas_lean.py` erases the entry that `find` returned. The map is valid afterwards. -/
namespace Drop
open CxxModel CxxProof CxxMaps Model.src_t_cpp Shared

variable {m m' : Mem} {E : Ends} {c r : BlockId} {i : Int} {ns l1 l2 : List Nat} {x : Ptr} {b fuel base : Nat} {k : BitVec 64}

/-- `find`: an entry or `end()`. -/
theorem find_in (h : nodes m 16 (.loc c i) = some ns) (vals : ∀ b ∈ ns, Nums m (.dyn b) 32 16) (hr : Blk m r .stack 8 8)
    (key : Nums m r 0 8) (hf : ns.length < fuel) : wp (find_11073545.run fuel (.loc c i) (.loc r 0))
      (fun y m' => (∃ o, y = startOr (.loc c (i + 8)) o ∧ ∀ b, o = some b → b ∈ ns) ∧ Quiet m m') E m := by
  unfold find_11073545.run
  rw [wp_withFrame]
  have hlt := hr.rank
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_step wp_alloca with r2 m2 e2 b2 s2
  cxx_keep s2 at b1
  cxx_step wp_alloca with r3 m3 e3 b3 s3
  cxx_keep s3 at b1 b2
  cxx_step wp_lifetimeStart b2.local with m4 b2 s4
  cxx_keep s4 at b1 b3
  have q : Quiet m m4 := quiet_then (quiet_then (quiet_then s1 s2) s3) s4
  obtain ⟨x, hx, sub⟩ := root_sub (nodes_quiet h q)
  cxx_step wp_imp (root' (nodes_quiet h q) hx) with x _ ⟨rfl, rfl⟩
  cxx_step wp_imp (header' (nodes_quiet h q)) with y _ ⟨rfl, rfl⟩
  cxx_step wp_imp (lower_search (fun b hb => (vals b hb).same q) sub (hr.same q) (key.same q) hf) with y m5 ⟨⟨o, rfl, ho⟩, s5⟩
  cxx_keep s5 at b1 b2 b3
  cxx_step wp_storePtr b2 with m6 v2 s6
  cxx_keep s6 at b1 b2 b3
  cxx_step wp_lifetimeStart b3.local with m7 b3 s7
  cxx_keep s7 at b1 b2 v2
  have q : Quiet m m7 := quiet_then (quiet_then (quiet_then q s5) s6) s7
  cxx_step wp_imp (end_in' (nodes_quiet h q)) with y m8 ⟨rfl, s8⟩
  cxx_keep s8 at b1 b2 b3 v2
  cxx_step wp_storePtr b3 with m9 v3 s9
  cxx_keep s9 at b1 b2 b3 v2
  have q : Quiet m m9 := quiet_then (quiet_then q s8) s9
  have done : ∀ {m'} {o : Option Nat}, Quiet m m' → Blk m' r1 .stack 8 8 → Blk m' r2 .stack 8 8 → Blk m' r3 .stack 8 8 →
      Has m' r1 0 (ptrBytes (startOr (.loc c (i + 8)) o)) → (∀ b, o = some b → b ∈ ns) →
      wp (find_11073545.at_cond_end (.loc r3 0) (.loc r2 0) (.loc r1 0)) (fun a m' =>
        (∃ o, a = startOr (.loc c (i + 8)) o ∧ ∀ b, o = some b → b ∈ ns) ∧ Quiet m (m'.popFrame m.dyn.size)) (E.pop m.dyn.size) m' := by
    intro m' o q b1 b2 b3 v1 ho
    unfold find_11073545.at_cond_end
    cxx_step wp_lifetimeEnd b3.local with m2 _ s2
    cxx_keep s2 at b1 b2 v1
    cxx_step wp_lifetimeEnd b2.local with m3 _ s3
    cxx_keep s3 at b1 v1
    cxx_step wp_loadPtr b1 v1
    have q : Quiet m m3 := quiet_then (quiet_then q s2) s3
    exact ⟨⟨o, rfl, ho⟩, q.pop⟩
  have miss : ∀ {m'}, Quiet m m' → Blk m' r1 .stack 8 8 → Blk m' r2 .stack 8 8 → Blk m' r3 .stack 8 8 →
      wp (find_11073545.at_cond_true (.loc c i) (.loc r1 0) (.loc r3 0) (.loc r2 0)) (fun a m' =>
        (∃ o, a = startOr (.loc c (i + 8)) o ∧ ∀ b, o = some b → b ∈ ns) ∧ Quiet m (m'.popFrame m.dyn.size)) (E.pop m.dyn.size) m' := by
    intro m' q b1 b2 b3
    unfold find_11073545.at_cond_true
    cxx_step wp_imp (end_in' (nodes_quiet h q)) with y m2 ⟨rfl, s2⟩
    cxx_keep s2 at b1 b2 b3
    cxx_step wp_storePtr b1 with m3 v1 s3
    cxx_keep s3 at b1 b2 b3
    exact done (o := none) (quiet_then (quiet_then q s2) s3) b1 b2 b3 v1 nofun
  cxx_step wp_imp (same_ok (o' := none) (nodes_quiet h q) ho nofun b2 b3 v2 v3) with t _ ⟨rfl, rfl⟩
  refine wp_if (fun _ => miss q b1 b2 b3) fun e => ?_
  cases o with
  | none => exact absurd (by simp) e
  | some b =>
    have hm := ho b rfl
    cxx_step wp_loadPtr b2 v2
    cxx_step wp_imp (key_ok (node_block (nodes_quiet h q) hm)) with w m10 ⟨rfl, s10⟩
    cxx_keep s10 at b1 b2 b3 v2
    have q : Quiet m m10 := quiet_then q s10
    have hn : Blk m10 (.dyn b) .new 16 48 := node_block (nodes_quiet h q) hm
    cxx_step wp_checkRef
    cxx_step wp_imp (less_ok (hr.same q) hn (key.same q) (((vals b hm).same q).sub (by cxx_side) (by cxx_side))
      (by decide) (by decide)) with t _ rfl
    refine wp_if (fun _ => miss q b1 b2 b3) fun _ => ?_
    cxx_step wp_memcpy b1 b2 with m11 c1 s11
    have v1 := c1.has v2 (by rw [length_ptrBytes]; decide)
    cxx_keep s11 at b1 b2 b3
    exact done (quiet_then q s11) b1 b2 b3 v1 ho

theorem find_ok (h : nodes m 16 (.loc c i) = some ns) (vals : ∀ b ∈ ns, Nums m (.dyn b) 32 16) (hr : Blk m r .stack 8 8)
    (key : Nums m r 0 8) (hf : ns.length < fuel) : wp (find_7deba2c8.run fuel (.loc c i) (.loc r 0))
      (fun y m' => (∃ o, y = startOr (.loc c (i + 8)) o ∧ ∀ b, o = some b → b ∈ ns) ∧ Quiet m m') E m := by
  unfold find_7deba2c8.run
  rw [wp_withFrame]
  have hlt := hr.rank
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_step wp_imp (find_in (nodes_quiet h s1) (fun b hb => (vals b hb).same s1) (hr.same s1) (key.same s1) hf) with y m2 ⟨hy, s2⟩
  cxx_keep s2 at b1
  cxx_step wp_storePtr b1 with m3 v1 s3
  cxx_keep s3 at b1
  cxx_step wp_loadPtr b1 v1
  have q : Quiet m m3 := quiet_then (quiet_then s1 s2) s3
  exact ⟨hy, q.pop⟩

/-- `it != end` -/
theorem differ_ok {r' : BlockId} {o : Option Nat} (h : nodes m 16 (.loc c i) = some ns) (ho : ∀ b, o = some b → b ∈ ns)
    (hb : Blk m r .stack 8 8) (hb' : Blk m r' .stack 8 8) (v : Has m r 0 (ptrBytes (startOr (.loc c (i + 8)) o)))
    (v' : Has m r' 0 (ptrBytes (.loc c (i + 8)))) :
    wp (operator_edb7ed7b.run (.loc r 0) (.loc r' 0)) (fun x m' => x = o.isSome ∧ m' = m) E m := by
  unfold operator_edb7ed7b.run
  cxx_step wp_loadPtr hb v
  cxx_step wp_loadPtr hb' v'
  cases o with
  | none =>
    cxx_step CxxProof.wp_ptrEq
    exact ⟨by simp, rfl⟩
  | some b =>
    cxx_step wp_node_end h (ho b rfl)
    exact ⟨rfl, rfl⟩

/-! ### Erasing

`base` is the number of blocks before the function was called. The erasing functions change only those, so that the caller's
variables, which are newer, stay as they are. -/

theorem low_of (h : nodes m 16 (.loc c i) = some ns) : rank c < (m.dyn.size : Int) ∧ ∀ a ∈ ns, a < m.dyn.size := by
  obtain ⟨_, _, _, _, _, e, hc, _⟩ := map_block h
  cases e
  refine ⟨hc.rank, fun a ha => ?_⟩
  have ra : (a : Int) < m.dyn.size := (node_block h ha).rank
  omega

theorem low_less (low : rank c < (base : Int) ∧ ∀ a ∈ l1 ++ b :: l2, a < base) : rank c < (base : Int) ∧ ∀ a ∈ l1 ++ l2, a < base :=
  ⟨low.1, fun a ha => low.2 a ((List.mem_append.1 ha).elim (List.mem_append_left _)
    fun h => List.mem_append_right _ (List.mem_cons_of_mem _ h))⟩

theorem keep_low {P : BlockId → Int → Prop} (h : nodes m 16 (.loc c i) = some ns) (low : rank c < (base : Int) ∧ ∀ a ∈ ns, a < base)
    (s : Same P m m') (hp : ∀ d j, rank d < (base : Int) → P d j) : nodes m' 16 (.loc c i) = some ns := by
  refine nodes_keep h s (fun d j e _ _ _ => ?_) fun a ha _ _ _ => hp _ _ ?_
  · cases e
    exact hp _ _ low.1
  · have := low.2 a ha
    show (a : Int) < base
    omega

theorem erase_aux (h : nodes m 16 (.loc c i) = some (l1 ++ b :: l2)) (low : rank c < (base : Int) ∧ ∀ a ∈ l1 ++ b :: l2, a < base)
    (hbase : base ≤ m.dyn.size) : wp (M_erase_aux_742df68b.run (.loc c i) (start b))
      (fun _ m' => nodes m' 16 (.loc c i) = some (l1 ++ l2) ∧ Same (fun d _ => (base : Int) ≤ rank d) m m') E m := by
  obtain ⟨_, _, _, _, _, e, hc, h0, h1, _⟩ := map_block h
  cases e
  obtain ⟨lc, ln⟩ := low
  have lb : rank (.dyn b) < (base : Int) := by
    have := ln b (by simp)
    show (b : Int) < base
    omega
  unfold M_erase_aux_742df68b.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_keep s1 at hc
  cxx_step wp_storePtr b1 with m2 v1 s2
  cxx_keep s2 at b1 hc
  cxx_step wp_loadPtr b1 v1
  cxx_step wp_ptrAdd hc
  have q : Quiet m m2 := quiet_then s1 s2
  cxx_step wp_checkElement
  cxx_step wp_erase (nodes_quiet h q) with m3 g hn s3
  replace hn : Blk m3 (.dyn b) .new 16 48 := hn
  have s3 : Same (fun d _ => (base : Int) ≤ rank d) m2 m3 := s3.mono fun d j _ hd =>
    around_of (p := .loc c i) (fun i' e => by cases e; omega) fun a ha e => by
      subst e
      have ra : rank (.dyn a) = (a : Int) := rfl
      have := ln a ha
      omega
  have s : Same (fun d _ => (base : Int) ≤ rank d) m m3 := q.trans s3 (fun _ _ _ _ => trivial) fun _ _ _ h => h
  cxx_step wp_imp (drop_node hn) with - m4 s4
  have g := g.keep s4 (fun _ _ _ => g.own) fun a ha _ _ _ e => g.gone (by cases e; exact ha)
  have s : Same (fun d _ => (base : Int) ≤ rank d) m m4 := s.trans s4 (fun _ _ _ h => h) fun _ _ _ h => ne_of_rank (by omega)
  cxx_step wp_ptrIndex
  cxx_step wp_ptrField
  cxx_step wp_erased_count g
  refine wp_then (wp_set_count g.tree (fun m5 h5 s5 => ?_) g.lowered)
  have s : Same (fun d _ => (base : Int) ≤ rank d) m m5 := s.trans s5 (fun _ _ _ h => h) fun _ _ _ h => .inl (ne_of_rank (by omega))
  exact ⟨nodes_pop h5, s.pop⟩

theorem erase_in (h : nodes m 16 (.loc c i) = some (l1 ++ b :: l2)) (low : rank c < (base : Int) ∧ ∀ a ∈ l1 ++ b :: l2, a < base)
    (hbase : base ≤ m.dyn.size) : wp (erase_72f5f98d.run (.loc c i) (start b))
      (fun _ m' => nodes m' 16 (.loc c i) = some (l1 ++ l2) ∧ Same (fun d _ => (base : Int) ≤ rank d) m m') E m := by
  have lc := low.1
  unfold erase_72f5f98d.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_step wp_alloca with r2 m2 e2 b2 s2
  cxx_keep s2 at b1
  cxx_step wp_alloca with r3 m3 e3 b3 s3
  cxx_keep s3 at b1 b2
  cxx_step wp_storePtr b2 with m4 v2 s4
  cxx_keep s4 at b1 b2 b3
  cxx_step wp_memcpy b1 b2 with m5 c5 s5
  have v1 := c5.has v2 (by rw [length_ptrBytes]; decide)
  cxx_keep s5 at b1 b2 b3 v2
  have q : Quiet m m5 := quiet_then (quiet_then (quiet_then (quiet_then s1 s2) s3) s4) s5
  cxx_step wp_imp (next' (j := l1.length) (nodes_quiet h q) (by simp) b1 v1) with w m6 ⟨rfl, v1, s6⟩
  cxx_keep s6 at b1 b2 b3 v2
  cxx_step wp_imp (const_ok b3 b2 v2) with - m7 ⟨v3, s7⟩
  cxx_keep s7 at b1 b2 b3 v1
  cxx_step wp_loadPtr b3 v3
  have q : Quiet m m7 := quiet_then (quiet_then q s6) s7
  cxx_step wp_imp (erase_aux (nodes_quiet h q) low (by have := q.size; omega)) with - m8 ⟨h8, s8⟩
  cxx_keep s8 at b1 v1
  cxx_step wp_loadPtr b1 v1
  have s : Same (fun d _ => (base : Int) ≤ rank d) m m8 := q.trans s8 (fun _ _ _ _ => trivial) fun _ _ _ h => h
  exact ⟨nodes_pop h8, s.pop⟩

theorem erase_map (h : nodes m 16 (.loc c i) = some (l1 ++ b :: l2)) (low : rank c < (base : Int) ∧ ∀ a ∈ l1 ++ b :: l2, a < base)
    (hbase : base ≤ m.dyn.size) : wp (erase_176c9331.run (.loc c i) (start b))
      (fun _ m' => nodes m' 16 (.loc c i) = some (l1 ++ l2) ∧ Same (fun d _ => (base : Int) ≤ rank d) m m') E m := by
  have lc := low.1
  unfold erase_176c9331.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_step wp_alloca with r2 m2 e2 b2 s2
  cxx_keep s2 at b1
  cxx_step wp_alloca with r3 m3 e3 b3 s3
  cxx_keep s3 at b1 b2
  cxx_step wp_storePtr b2 with m4 v2 s4
  cxx_keep s4 at b1 b2 b3
  cxx_step wp_memcpy b3 b2 with m5 c5 s5
  have v3 := c5.has v2 (by rw [length_ptrBytes]; decide)
  cxx_keep s5 at b1 b2 b3
  cxx_step wp_loadPtr b3 v3
  have q : Quiet m m5 := quiet_then (quiet_then (quiet_then (quiet_then s1 s2) s3) s4) s5
  cxx_step wp_imp (erase_in (nodes_quiet h q) low (by have := q.size; omega)) with w m6 ⟨h6, s6⟩
  cxx_keep s6 at b1
  cxx_step wp_storePtr b1 with m7 v1 s7
  cxx_keep s7 at b1
  cxx_step wp_loadPtr b1 v1
  have h7 := keep_low h6 (low_less low) s7 fun d j hd => .inl (ne_of_rank (by omega))
  have s : Same (fun d _ => (base : Int) ≤ rank d) m m6 := q.trans s6 (fun _ _ _ _ => trivial) fun _ _ _ h => h
  have s : Same (fun d _ => (base : Int) ≤ rank d) m m7 := s.trans s7 (fun _ _ _ h => h) fun _ _ h _ => .inl (ne_of_rank (by omega))
  exact ⟨nodes_pop h7, s.pop⟩

theorem drop_ok (h : nodes m 16 (.loc c i) = some ns) (vals : ∀ b ∈ ns, Nums m (.dyn b) 32 16) :
    wp (drop_9d029622.run (ns.length + 1) (.loc c i) k) (fun _ m' => ∃ ns', nodes m' 16 (.loc c i) = some ns' ∧
      (ns' = ns ∨ ∃ l1 b l2, ns = l1 ++ b :: l2 ∧ ns' = l1 ++ l2)) {} m := by
  have low := low_of h
  have lc := low.1
  unfold drop_9d029622.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_step wp_alloca with r2 m2 e2 b2 s2
  cxx_keep s2 at b1
  cxx_step wp_alloca with r3 m3 e3 b3 s3
  cxx_keep s3 at b1 b2
  cxx_step wp_alloca with r4 m4 e4 b4 s4
  cxx_keep s4 at b1 b2 b3
  cxx_step wp_alloca with r5 m5 e5 b5 s5
  cxx_keep s5 at b1 b2 b3 b4
  cxx_step wp_storeInt b1 with m6 v1 s6
  cxx_keep s6 at b1 b2 b3 b4 b5
  cxx_step wp_lifetimeStart b2.local with m7 b2 s7
  cxx_keep s7 at b1 b3 b4 b5 v1
  have q : Quiet m m7 := quiet_then (quiet_then (quiet_then (quiet_then (quiet_then (quiet_then s1 s2) s3) s4) s5) s6) s7
  cxx_step wp_imp (find_ok (nodes_quiet h q) (fun b hb => (vals b hb).same q) b1 v1.nums (Nat.lt_succ_self _))
    with y m8 ⟨⟨o, rfl, ho⟩, s8⟩
  cxx_keep s8 at b2 b3 b4 b5
  cxx_step wp_storePtr b2 with m9 v2 s9
  cxx_keep s9 at b2 b3 b4 b5
  cxx_step wp_lifetimeStart b3.local with m10 b3 s10
  cxx_keep s10 at b2 b4 b5 v2
  have q : Quiet m m10 := quiet_then (quiet_then (quiet_then q s8) s9) s10
  cxx_step wp_imp (end' (nodes_quiet h q)) with y m11 ⟨rfl, s11⟩
  cxx_keep s11 at b2 b3 b4 b5 v2
  cxx_step wp_storePtr b3 with m12 v3 s12
  cxx_keep s12 at b2 b3 b4 b5 v2
  have q : Quiet m m12 := quiet_then (quiet_then q s11) s12
  cxx_step wp_imp (differ_ok (nodes_quiet h q) ho b2 b3 v2 v3) with t _ ⟨rfl, rfl⟩
  cxx_step wp_lifetimeEnd b3.local with m13 _ s13
  cxx_keep s13 at b2 b4 b5 v2
  have q : Quiet m m13 := quiet_then q s13
  have fin : ∀ {m' : Mem} {ns' : List Nat}, nodes m' 16 (.loc c i) = some ns' → (rank c < (m.dyn.size : Int) ∧ ∀ a ∈ ns', a < m.dyn.size) →
      (ns' = ns ∨ ∃ l1 b l2, ns = l1 ++ b :: l2 ∧ ns' = l1 ++ l2) → Blk m' r2 .stack 8 8 →
      wp (drop_9d029622.at_if_end (.loc r2 0)) (fun _ m' => ∃ ns', nodes (m'.popFrame m.dyn.size) 16 (.loc c i) = some ns' ∧
        (ns' = ns ∨ ∃ l1 b l2, ns = l1 ++ b :: l2 ∧ ns' = l1 ++ l2)) (Ends.pop {} m.dyn.size) m' := by
    intro m' ns' h' low' e b2
    unfold drop_9d029622.at_if_end
    cxx_step wp_lifetimeEnd b2.local with n1 _ s1
    exact ⟨ns', nodes_pop (keep_low h' low' s1 fun d j hd => ne_of_rank (by omega)), e⟩
  refine wp_if (fun e => ?_) fun _ => fin (nodes_quiet h q) low (.inl rfl) b2
  cases o with
  | none => cases e
  | some b =>
    cxx_step wp_memcpy b4 b2 with m14 c14 s14
    have v4 := c14.has v2 (by rw [length_ptrBytes]; decide)
    cxx_keep s14 at b2 b4 b5
    cxx_step wp_loadPtr b4 v4
    have q : Quiet m m14 := quiet_then q s14
    obtain ⟨l1, l2, rfl⟩ := List.append_of_mem (ho b rfl)
    cxx_step wp_imp (erase_map (base := m.dyn.size) (nodes_quiet h q) low q.size) with w m15 ⟨h15, s15⟩
    cxx_keep s15 at b2 b5
    cxx_step wp_storePtr b5 with m16 _ s16
    cxx_keep s16 at b2
    exact fin (keep_low h15 (low_less low) s16 fun d j hd => .inl (ne_of_rank (by omega))) (low_less low) (.inr ⟨l1, b, l2, rfl, rfl⟩) b2

end Drop
