import AppsecReviewProof.MapEnd
import AppsecReviewProof.MapKey
import Model.src_t_cpp.value_f71fccfd

/-! `value` in `test_map_lemmas_lean.py` looks a key up and returns its value. -/
namespace Value
open CxxModel CxxProof CxxMaps Model.src_t_cpp Shared

variable {m : Mem} {E : Ends} {c r : BlockId} {i : Int} {ns : List Nat} {x : Ptr} {b fuel : Nat} {A A' n n' : Nat} {K K' : Kind}

theorem right {Q : Ptr → Mem → Prop} (hn : Blk m (.dyn b) .new 16 48) (hx : CxxObjects.pointer m (.loc (.dyn b) 24) = some x) (q : Q x m) :
    wp (S_right_a6c38b54.run (start b)) Q E m := by
  unfold S_right_a6c38b54.run
  cxx_step wp_ptrIndex
  cxx_step wp_child hn hx
  exact q

theorem left {Q : Ptr → Mem → Prop} (hn : Blk m (.dyn b) .new 16 48) (hx : CxxObjects.pointer m (.loc (.dyn b) 16) = some x) (q : Q x m) :
    wp (S_left_2321243f.run (start b)) Q E m := by
  unfold S_left_2321243f.run
  cxx_step wp_ptrIndex
  cxx_step wp_child hn hx
  exact q

/-- `it->` -/
theorem arrow {Q : Ptr → Mem → Prop} (hn : Blk m (.dyn b) .new 16 48) (hb : Blk m r .stack 8 8) (v : Has m r 0 (ptrBytes (start b)))
    (q : Q (.loc (.dyn b) 32) m) : wp (operator_ec18d4ab.run (.loc r 0)) Q E m := by
  unfold operator_ec18d4ab.run
  cxx_step wp_loadPtr hb v
  cxx_step wp_checkRef
  cxx_step valptr hn
  exact q

theorem root_ok (h : nodes m 16 (.loc c i) = some ns) : wp (M_begin_1979966d.run (.loc c i))
    (fun x m' => Sub m 16 x ns ∧ m' = m) E m := by
  obtain ⟨_, _, _, _, _, e, hc, h0, h1, _⟩ := map_block h
  cases e
  unfold M_begin_1979966d.run
  cxx_step wp_ptrIndex
  cxx_step wp_ptrField
  cxx_step wp_root h with x hx
  exact ⟨hx, rfl⟩

theorem header_ok (h : nodes m 16 (.loc c i) = some ns) : wp (M_end_2221a353.run (.loc c i))
    (fun x m' => x = .loc c (i + 8) ∧ m' = m) E m := by
  obtain ⟨_, _, _, _, _, e, hc, h0, h1, _⟩ := map_block h
  cases e
  unfold M_end_2221a353.run
  cxx_step wp_ptrAdd hc
  exact ⟨rfl, rfl⟩

/-- The search ends at a node or at the header. -/
theorem search_ok {t : Ptr} (vals : ∀ b ∈ ns, Nums m (.dyn b) 32 16) (hx : Sub m 16 x ns) (hr : Blk m r .stack 8 8)
    (key : Nums m r 0 8) (hf : ns.length < fuel) : wp (M_lower_bound_d905e6fc.run fuel t x (.loc c i) (.loc r 0))
      (fun y m' => (∃ o, y = startOr (.loc c i) o ∧ ∀ b, o = some b → b ∈ ns) ∧ Quiet m m') E m := by
  unfold M_lower_bound_d905e6fc.run
  rw [wp_withFrame]
  have hlt := hr.rank
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  refine wp_loop (fun k (s : Ptr × Ptr) m' => ∃ xs o, k = xs.length ∧ Sub m 16 s.1 xs ∧ (∀ b ∈ xs, b ∈ ns) ∧
    s.2 = startOr (.loc c i) o ∧ (∀ b, o = some b → b ∈ ns) ∧ Quiet m m' ∧ Blk m' r1 .stack 8 8)
    ?_ _ ns.length _ _ ?_ hf
  · rintro _ next ⟨x, y⟩ m' ⟨xs, o, rfl, hx, hs, ey, ho, q, b1⟩ ih
    unfold M_lower_bound_d905e6fc.loop_while_cond
    dsimp only at hx ey ⊢
    subst ey
    rcases hx.cases with ⟨rfl, rfl⟩ | ⟨b, l, r', ls, rs, rfl, rfl, hn, hl, hr', sl, sr⟩
    · refine wp_if (fun e => nomatch e) fun _ => ?_
      cxx_step wp_imp (Shared.make b1) with - m2 ⟨v, s2⟩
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
      · cxx_step right (hn.same q) (pointer_quiet hr' q)
        exact ih _ _ _ (by simp; omega) ⟨rs, o, rfl, sr, fun a ha => hs a (by simp [ha]), rfl, ho, q, b1⟩
      · cxx_step left (hn.same q) (pointer_quiet hl q)
        exact ih _ _ _ (by simp <;> omega)
          ⟨ls, some b, rfl, sl, fun a ha => hs a (by simp [ha]), rfl, fun a ha => by cases ha; exact hm, q, b1⟩
  · exact ⟨ns, none, rfl, hx, fun _ h => h, rfl, nofun, s1, b1⟩

/-- `it == end` -/
theorem same_end {r' : BlockId} {o : Option Nat} (h : nodes m 16 (.loc c i) = some ns) (ho : ∀ b, o = some b → b ∈ ns)
    (hb : Blk m r .stack 8 8) (hb' : Blk m r' .stack 8 8) (v : Has m r 0 (ptrBytes (startOr (.loc c (i + 8)) o)))
    (v' : Has m r' 0 (ptrBytes (.loc c (i + 8)))) :
    wp (operator_e36af8d6.run (.loc r 0) (.loc r' 0)) (fun x m' => x = o.isNone ∧ m' = m) E m := by
  unfold operator_e36af8d6.run
  cxx_step wp_loadPtr hb v
  cxx_step wp_loadPtr hb' v'
  cases o with
  | none =>
    cxx_step CxxProof.wp_ptrEq
    exact ⟨by simp, rfl⟩
  | some b =>
    cxx_step wp_node_end h (ho b rfl)
    exact ⟨rfl, rfl⟩

/-- `find`: an entry or `end()`. -/
theorem find_in (h : nodes m 16 (.loc c i) = some ns) (vals : ∀ b ∈ ns, Nums m (.dyn b) 32 16) (hr : Blk m r .stack 8 8)
    (key : Nums m r 0 8) (hf : ns.length < fuel) : wp (find_90c0a840.run fuel (.loc c i) (.loc r 0))
      (fun y m' => (∃ o, y = startOr (.loc c (i + 8)) o ∧ ∀ b, o = some b → b ∈ ns) ∧ Quiet m m') E m := by
  unfold find_90c0a840.run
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
  cxx_step wp_imp (root_ok (nodes_quiet h q)) with x _ ⟨hx, rfl⟩
  cxx_step wp_imp (header_ok (nodes_quiet h q)) with y _ ⟨rfl, rfl⟩
  cxx_step wp_imp (search_ok (fun b hb => (vals b hb).same q) hx (hr.same q) (key.same q) hf) with y m5 ⟨⟨o, rfl, ho⟩, s5⟩
  cxx_keep s5 at b1 b2 b3
  cxx_step wp_storePtr b2 with m6 v2 s6
  cxx_keep s6 at b1 b2 b3
  cxx_step wp_lifetimeStart b3.local with m7 b3 s7
  cxx_keep s7 at b1 b2 v2
  have q : Quiet m m7 := quiet_then (quiet_then (quiet_then q s5) s6) s7
  cxx_step wp_imp (Shared.end_in (nodes_quiet h q)) with y m8 ⟨rfl, s8⟩
  cxx_keep s8 at b1 b2 b3 v2
  cxx_step wp_storePtr b3 with m9 v3 s9
  cxx_keep s9 at b1 b2 b3 v2
  have q : Quiet m m9 := quiet_then (quiet_then q s8) s9
  have done : ∀ {m'} {o : Option Nat}, Quiet m m' → Blk m' r1 .stack 8 8 → Blk m' r2 .stack 8 8 → Blk m' r3 .stack 8 8 →
      Has m' r1 0 (ptrBytes (startOr (.loc c (i + 8)) o)) → (∀ b, o = some b → b ∈ ns) →
      wp (find_90c0a840.at_cond_end (.loc r3 0) (.loc r2 0) (.loc r1 0)) (fun a m' =>
        (∃ o, a = startOr (.loc c (i + 8)) o ∧ ∀ b, o = some b → b ∈ ns) ∧ Quiet m (m'.popFrame m.dyn.size)) (E.pop m.dyn.size) m' := by
    intro m' o q b1 b2 b3 v1 ho
    unfold find_90c0a840.at_cond_end
    cxx_step wp_lifetimeEnd b3.local with m2 _ s2
    cxx_keep s2 at b1 b2 v1
    cxx_step wp_lifetimeEnd b2.local with m3 _ s3
    cxx_keep s3 at b1 v1
    cxx_step wp_loadPtr b1 v1
    have q : Quiet m m3 := quiet_then (quiet_then q s2) s3
    exact ⟨⟨o, rfl, ho⟩, q.pop⟩
  have miss : ∀ {m'}, Quiet m m' → Blk m' r1 .stack 8 8 → Blk m' r2 .stack 8 8 → Blk m' r3 .stack 8 8 →
      wp (find_90c0a840.at_cond_true (.loc c i) (.loc r1 0) (.loc r3 0) (.loc r2 0)) (fun a m' =>
        (∃ o, a = startOr (.loc c (i + 8)) o ∧ ∀ b, o = some b → b ∈ ns) ∧ Quiet m (m'.popFrame m.dyn.size)) (E.pop m.dyn.size) m' := by
    intro m' q b1 b2 b3
    unfold find_90c0a840.at_cond_true
    cxx_step wp_imp (Shared.end_in (nodes_quiet h q)) with y m2 ⟨rfl, s2⟩
    cxx_keep s2 at b1 b2 b3
    cxx_step wp_storePtr b1 with m3 v1 s3
    cxx_keep s3 at b1 b2 b3
    exact done (o := none) (quiet_then (quiet_then q s2) s3) b1 b2 b3 v1 nofun
  cxx_step wp_imp (same_end (nodes_quiet h q) ho b2 b3 v2 v3) with t _ ⟨rfl, rfl⟩
  refine wp_if (fun _ => miss q b1 b2 b3) fun e => ?_
  cases o with
  | none => exact absurd rfl e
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
    (key : Nums m r 0 8) (hf : ns.length < fuel) : wp (find_f12c709e.run fuel (.loc c i) (.loc r 0))
      (fun y m' => (∃ o, y = startOr (.loc c (i + 8)) o ∧ ∀ b, o = some b → b ∈ ns) ∧ Quiet m m') E m := by
  unfold find_f12c709e.run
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

theorem value_ok {k : BitVec 64} (h : nodes m 16 (.loc c i) = some ns) (vals : ∀ b ∈ ns, Nums m (.dyn b) 32 16) :
    wp (value_f71fccfd.run (ns.length + 1) (.loc c i) k) (fun _ m' => Quiet m m') {} m := by
  unfold value_f71fccfd.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_step wp_alloca with r2 m2 e2 b2 s2
  cxx_keep s2 at b1
  cxx_step wp_alloca with r3 m3 e3 b3 s3
  cxx_keep s3 at b1 b2
  cxx_step wp_storeInt b1 with m4 v1 s4
  cxx_keep s4 at b1 b2 b3
  cxx_step wp_lifetimeStart b2.local with m5 b2 s5
  cxx_keep s5 at b1 b3 v1
  have q : Quiet m m5 := quiet_then (quiet_then (quiet_then (quiet_then s1 s2) s3) s4) s5
  cxx_step wp_imp (find_ok (nodes_quiet h q) (fun b hb => (vals b hb).same q) b1 v1.nums (by omega)) with y m6 ⟨⟨o, rfl, ho⟩, s6⟩
  cxx_keep s6 at b2 b3
  cxx_step wp_storePtr b2 with m7 v2 s7
  cxx_keep s7 at b2 b3
  cxx_step wp_lifetimeStart b3.local with m8 b3 s8
  cxx_keep s8 at b2 v2
  have q : Quiet m m8 := quiet_then (quiet_then (quiet_then q s6) s7) s8
  cxx_step wp_imp (Shared.end_ok (nodes_quiet h q)) with y m9 ⟨rfl, s9⟩
  cxx_keep s9 at b2 b3 v2
  cxx_step wp_storePtr b3 with m10 v3 s10
  cxx_keep s10 at b2 b3 v2
  have q : Quiet m m10 := quiet_then (quiet_then q s9) s10
  have done : ∀ w, wp (value_f71fccfd.at_cond_end (.loc r3 0) (.loc r2 0) w) (fun _ m' => Quiet m (m'.popFrame m.dyn.size))
      (Ends.pop {} m.dyn.size) m10 := by
    intro w
    unfold value_f71fccfd.at_cond_end
    cxx_step wp_lifetimeEnd b3.local with m11 _ s11
    cxx_keep s11 at b2
    cxx_step wp_lifetimeEnd b2.local with m12 _ s12
    have q : Quiet m m12 := quiet_then (quiet_then q s11) s12
    exact q.pop
  cxx_step wp_imp (same_end (nodes_quiet h q) ho b2 b3 v2 v3) with t _ ⟨rfl, rfl⟩
  refine wp_if (fun _ => done _) fun e => ?_
  cases o with
  | none => exact absurd rfl e
  | some b =>
    have hm := ho b rfl
    have hn := node_block (nodes_quiet h q) hm
    replace hn : Blk _ (.dyn b) .new 16 48 := hn
    cxx_step arrow hn b2 v2
    cxx_step wp_ptrIndex
    cxx_step wp_loadNum hn ((vals b hm).same q) with w _
    exact done _

end Value
