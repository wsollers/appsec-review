import AppsecReviewProof.MapNode

/-! `put` in `test_map_lemmas_lean.py` sets the value of a key, which may be new. -/
namespace Put
open CxxModel CxxProof CxxMaps Model.src_t_cpp Shared

variable {m m' : Mem} {E : Ends} {c r ra rz : BlockId} {i : Int} {ns l1 l2 : List Nat} {x y z hdr : Ptr} {b fuel : Nat} {A A' n n' : Nat} {K K' : Kind}
  {key : Nat → BitVec 64} {k v : BitVec 64} {o : Option Nat}

theorem ne_kind {a d : BlockId} {A' n' : Nat} (h : Blk m a .new A n) (h' : Blk m d .stack A' n') : a ≠ d := by
  rintro rfl
  obtain ⟨bl, h1, _, h3, _⟩ := h
  obtain ⟨bl', h1', _, h3', _⟩ := h'
  rw [h1] at h1'
  cases h1'
  rw [h3] at h3'
  cases h3'

/-! ### `_M_emplace_hint_unique` -/

set_option maxHeartbeats 1600000 in
theorem emplace_ok {base : Nat} (t : ∀ p m', E.threw p m') (h : nodes m 16 (.loc c i) = some ns)
    (keys : ∀ b ∈ ns, Has m (.dyn b) 32 (leBytes 8 (key b))) (low : rank c < base ∧ ∀ a ∈ ns, a < base) (hbase : base ≤ m.dyn.size)
    (ha : Blk m ra .stack 8 8) (va : Has m ra 0 (ptrBytes (.loc r 0))) (hr : Blk m r .stack 8 8) (hk : Has m r 0 (leBytes 8 k))
    (ho : ∀ b, o = some b → b ∈ ns) (hf : ns.length < fuel) :
    wp (M_emplace_hint_unique_const_std_piecewise_construct_t_std_tuple_const_unsigned_long_std_tuple_7c6f4a52.run
        fuel (.loc c i) (startOr (.loc c (i + 8)) o) x (.loc ra 0) y)
      (fun z m' => ∃ b, z = start b ∧ Blk m' (.dyn b) .new 16 48 ∧ Same (fun d _ => (base : Int) ≤ rank d) m m') E m := by
  unfold M_emplace_hint_unique_const_std_piecewise_construct_t_std_tuple_const_unsigned_long_std_tuple_7c6f4a52.run
    M_emplace_hint_unique_const_std_piecewise_construct_t_std_tuple_const_unsigned_long_std_tuple_7c6f4a52.runWithin
  rw [wp_withFrame]
  have t : ∀ p m', (E.pop m.dyn.size).threw p m' := fun p _ => t p _
  have hl := ha.rank
  have hl' := hr.rank
  cxx_step wp_alloca with rv m1 e1 bv s1
  cxx_step wp_alloca with rp m2 e2 bp s2
  cxx_keep s2 at bv
  cxx_step wp_alloca with rz m3 e3 bz s3
  cxx_keep s3 at bv bp
  cxx_step wp_alloca with rs m4 e4 bs s4
  cxx_keep s4 at bv bp bz
  cxx_step wp_alloca with rg m5 e5 bg s5
  cxx_keep s5 at bv bp bz bs
  cxx_step wp_alloca with ru m6 e6 bu s6
  cxx_keep s6 at bv bp bz bs bg
  cxx_step wp_storePtr bp with m7 vp s7
  cxx_keep s7 at bv bp bz bs bg bu
  cxx_step wp_lifetimeStart bz.local with m8 bz s8
  cxx_keep s8 at bv bp bs bg bu vp
  have q : Quiet m m8 := quiet_then (quiet_then (quiet_then (quiet_then (quiet_then (quiet_then (quiet_then s1 s2) s3) s4) s5) s6) s7) s8
  cxx_step wp_imp (auto_ok t bz (ha.same q) (va.same q) (hr.same q) (hk.same q) (ne_of_rank (by omega))
    (ne_of_rank (by omega))) with - m9 ⟨b, hb, hn, kb, bz, z0, z8, s9⟩
  cxx_keep s9 at bv bp bs bg bu vp
  have q : Quiet m m9 := quiet_then q s9
  cxx_step wp_lifetimeStart bs.local with m10 bs s10
  cxx_keep s10 at bv bp bz bg bu vp z0 z8 hn kb
  cxx_step wp_memcpy bg bp with m11 c11 s11
  have vg := c11.has vp (by rw [length_ptrBytes]; decide)
  cxx_keep s11 at bv bz bs bg bu z0 z8 hn kb
  have q : Quiet m m11 := quiet_then (quiet_then q s10) s11
  rw [wp_invoke]
  cxx_step wp_imp (node_key bz z8 hn) with w m12 ⟨rfl, s12⟩
  cxx_keep s12 at bv bz bs bg bu vg z0 z8 hn kb
  have qp : Quiet m m12 := quiet_then q s12
  cxx_step wp_loadPtr bg vg
  cxx_step wp_checkRef
  rw [wp_invoke]
  cxx_step wp_imp (hint_ok (nodes_quiet h qp) (fun b hb => (keys b hb).same qp) hn (by decide) kb ho hf) with w m13 ⟨pl, s13⟩
  cxx_keep s13 at bv bz bs bu z0 z8 hn kb
  have q : Quiet m m13 := quiet_then qp s13
  cxx_step wp_storePtr bs with m14 v0 s14
  cxx_keep s14 at bv bz bs bu z0 z8 hn kb
  cxx_step wp_ptrIndex
  cxx_step wp_storePtr bs with m15 v1 s15
  cxx_keep s15 at bv bz bs bu z0 z8 hn kb v0
  cxx_step wp_ptrIndex
  have q : Quiet m m15 := quiet_then (quiet_then q s14) s15
  have fin : ∀ {m' : Mem} {a : Nat}, Same (fun d _ => (base : Int) ≤ rank d) m m' → Blk m' rv .stack 8 8 →
      Has m' rv 0 (ptrBytes (start a)) → Blk m' rs .stack 8 16 → Blk m' rz .stack 8 16 → BlockId.dyn a ≠ rz →
      (∀ m2, Same (fun d _ => d ≠ rs) m' m2 → wp (Auto_node_5a7a4328.run (.loc rz 0))
        (fun _ m3 => Blk m3 (.dyn a) .new 16 48 ∧ Same (fun d _ => d ≠ .dyn b) m2 m3) (E.pop m.dyn.size) m2) →
      wp (M_emplace_hint_unique_const_std_piecewise_construct_t_std_tuple_const_unsigned_long_std_tuple_7c6f4a52.at_cleanup
          (.loc rs 0) (.loc rz 0) (.loc rv 0))
        (fun z m' => ∃ b, z = start b ∧ Blk (m'.popFrame m.dyn.size) (.dyn b) .new 16 48 ∧
          Same (fun d _ => (base : Int) ≤ rank d) m (m'.popFrame m.dyn.size)) (E.pop m.dyn.size) m' := by
    intro m' a s bv vv bs bz ne drop
    unfold M_emplace_hint_unique_const_std_piecewise_construct_t_std_tuple_const_unsigned_long_std_tuple_7c6f4a52.at_cleanup
    cxx_step wp_lifetimeEnd bs.local with n2 _ s2
    cxx_keep s2 at bv vv bz
    cxx_step wp_imp (drop n2 s2) with - n3 ⟨hd, s3⟩
    cxx_keep s3 at bv vv bz
    cxx_step wp_lifetimeEnd bz.local with n4 _ s4
    cxx_keep s4 at bv vv hd
    cxx_step wp_loadPtr bv vv
    have s : Same (fun d _ => (base : Int) ≤ rank d) m n2 := s.trans s2 (fun _ _ _ h => h) fun _ _ h _ => ne_of_rank (by omega)
    have s : Same (fun d _ => (base : Int) ≤ rank d) m n3 := s.trans s3 (fun _ _ _ h => h) fun _ _ h _ => ne_of_rank (by omega)
    have s : Same (fun d _ => (base : Int) ≤ rank d) m n4 := s.trans s4 (fun _ _ _ h => h) fun _ _ h _ => ne_of_rank (by omega)
    exact ⟨a, rfl, hd.pop, s.pop⟩
  rcases place_back h qp pl with ⟨a, hm, ew⟩ | ⟨x', o', l1, l2, ew, hs, ho', slot⟩
  · have v0' : Has m15 rs 0 (ptrBytes (start a)) := by rw [ew] at v0; exact v0
    have v1' : Has m15 rs 8 (ptrBytes .null) := by rw [ew] at v1; exact v1
    cxx_step wp_loadPtr bs v1'
    refine wp_if (fun e => nomatch e) fun _ => ?_
    cxx_step wp_loadPtr bs v0'
    cxx_step wp_imp (make' bv) with - m16 ⟨vv, s16⟩
    cxx_keep s16 at bv bz bs z0 z8 hn
    have q : Quiet m m16 := quiet_then q s16
    have hd : Blk m (.dyn a) .new 16 48 := node_block h hm
    have hda := hd.rank
    refine fin (a := a) (q.mono fun _ _ _ _ => trivial) bv vv bs bz (ne_of_rank (by omega)) fun m2 s2 => ?_
    refine wp_imp (drop_some (bz.same s2) (z0.same s2) (z8.same s2) (hn.same s2)) fun _ m3 s3 => ⟨?_, s3⟩
    exact ((hd.same q).same s2 (ne_of_rank (by omega))).same s3 (ne_of_rank (by omega))
  · have v0' : Has m15 rs 0 (ptrBytes x') := by rw [ew] at v0; exact v0
    have v1' : Has m15 rs 8 (ptrBytes (startOr (.loc c (i + 8)) o')) := by rw [ew] at v1; exact v1
    have nn : (!(Ptr.isNull (startOr (.loc c (i + 8)) o'))) = true := by cases o' <;> rfl
    cxx_step wp_loadPtr bs v1'
    refine wp_if (fun _ => ?_) (fun e => absurd nn e)
    cxx_step wp_memcpy bu bs with m16 c16 s16
    have u0 := c16.has v0' (by rw [length_ptrBytes]; decide)
    have u1 := c16.has v1' (by rw [length_ptrBytes]; decide)
    cxx_keep s16 at bv bz bs bu z0 z8 hn kb
    cxx_step wp_loadPtr bu u0
    cxx_step wp_ptrIndex
    cxx_step wp_loadPtr bu u1
    have q : Quiet m m16 := quiet_then q s16
    have ne : rz ≠ .dyn b := ne_of_rank (by omega)
    rw [wp_invoke]
    cxx_step wp_imp (insert_ok (base := base) (nodes_quiet h q) (fun a ha => (keys a ha).same q) hn kb low (by omega) hs ho'
      (slot_quiet slot q) bz z0 z8 (by omega) ne) with w m17 ⟨rfl, hn, z8, s17⟩
    replace bv := bv.same s17 ⟨by omega, ne_of_rank (by omega), .inl (ne_of_rank (by omega))⟩
    replace bs := bs.same s17 ⟨by omega, ne_of_rank (by omega), .inl (ne_of_rank (by omega))⟩
    replace bz := bz.same s17 ⟨by omega, ne, .inr (.inl (by decide))⟩
    have := s17.size
    cxx_step wp_storePtr bv with m18 vv s18
    cxx_keep s18 at bv bz bs hn z8
    have s : Same (fun d _ => (base : Int) ≤ rank d) m m17 := q.trans s17 (fun _ _ _ _ => trivial)
      fun _ _ _ h => ⟨h, ne_of_rank (by omega), .inl (ne_of_rank (by omega))⟩
    have s : Same (fun d _ => (base : Int) ≤ rank d) m m18 := s.trans s18 (fun _ _ _ h => h) fun _ _ _ _ => .inl (ne_of_rank (by omega))
    refine fin (a := b) s bv vv bs bz ne.symm fun m2 s2 => ?_
    refine wp_imp (drop_none (bz.same s2) (z8.same s2)) fun _ m3 e => ?_
    subst e
    exact ⟨hn.same s2 (ne_of_rank (by omega)), Same.refl _ _⟩

/-! ### `operator[]` -/

theorem arrow' {Q : Ptr → Mem → Prop} (hn : Blk m (.dyn b) .new 16 48) (hb : Blk m r .stack 8 8) (v : Has m r 0 (ptrBytes (start b)))
    (q : Q (.loc (.dyn b) 32) m) : wp (operator_5e240f13.run (.loc r 0)) Q E m := by
  unfold operator_5e240f13.run
  cxx_step wp_loadPtr hb v
  cxx_step wp_checkRef
  rw [wp_invoke]
  cxx_step valptr' hn
  cxx_step wp_checkRef
  exact q

theorem comp_ok : wp (key_comp_e9f9958c.run x) (fun _ m' => Quiet m m') E m := by
  unfold key_comp_e9f9958c.run key_comp_0671ec44.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  exact s1.pop

theorem take_head (hb : Blk m r .stack 8 8) : wp (Head_base_0e530eb0.run (.loc r 0) x)
    (fun _ m' => Has m' r 0 (ptrBytes x) ∧ Same (outside r 0 8) m m') E m := by
  unfold Head_base_0e530eb0.run
  cxx_step wp_storePtr hb with m1 v1 s1
  exact ⟨v1, s1⟩

theorem take_impl (hb : Blk m r .stack 8 8) : wp (Tuple_impl_0bc025d1.run (.loc r 0) x)
    (fun _ m' => Has m' r 0 (ptrBytes x) ∧ Same (outside r 0 8) m m') E m := by
  unfold Tuple_impl_0bc025d1.run
  cxx_step wp_imp (take_head hb) with - m1 h
  exact h

theorem take_tuple (hb : Blk m r .stack 8 8) : wp (tuple_true_true_81965229.run (.loc r 0) x)
    (fun _ m' => Has m' r 0 (ptrBytes x) ∧ Same (outside r 0 8) m m') E m := by
  unfold tuple_true_true_81965229.run
  rw [wp_invoke]
  exact wp_imp (take_impl hb) fun _ _ h => h

theorem keys_of (vals : ∀ b ∈ ns, Nums m (.dyn b) 32 16) :
    ∃ key : Nat → BitVec 64, ∀ b ∈ ns, Has m (.dyn b) 32 (leBytes 8 (key b)) := by
  have all : ∀ b, ∃ v : BitVec 64, b ∈ ns → Has m (.dyn b) 32 (leBytes 8 v) := fun b => by
    by_cases hb : b ∈ ns
    · have w : Nums m (.dyn b) 32 8 := (vals b hb).sub
      obtain ⟨v, hv⟩ := w.value
      exact ⟨v, fun _ => hv⟩
    · exact ⟨0, fun h => absurd h hb⟩
  exact Classical.skolem.mp all

set_option maxHeartbeats 1600000 in
theorem index_ok (t : ∀ p m', E.threw p m') (h : nodes m 16 (.loc c i) = some ns) (vals : ∀ b ∈ ns, Nums m (.dyn b) 32 16)
    (hr : Blk m r .stack 8 8) (hk : Has m r 0 (leBytes 8 k)) (hf : ns.length < fuel) :
    wp (operator_2eadb923.run fuel (.loc c i) (.loc r 0))
      (fun y m' => ∃ b, y = .loc (.dyn b) 40 ∧ Blk m' (.dyn b) .new 16 48) E m := by
  obtain ⟨key, keys⟩ := keys_of vals
  have low : rank c < (m.dyn.size : Int) ∧ ∀ a ∈ ns, a < m.dyn.size := by
    obtain ⟨_, _, _, _, _, e, hc, _⟩ := map_block h
    cases e
    refine ⟨hc.rank, fun a ha => ?_⟩
    have ra := (node_block h ha).rank
    have ra : (a : Int) < m.dyn.size := ra
    omega
  unfold operator_2eadb923.run
  rw [wp_withFrame]
  have t : ∀ p m', (E.pop m.dyn.size).threw p m' := fun p _ => t p _
  have hl := hr.rank
  cxx_step wp_alloca with ri m1 e1 bi s1
  cxx_step wp_alloca with rt m2 e2 bt s2
  cxx_keep s2 at bi
  cxx_step wp_alloca with r5 m3 e3 b5 s3
  cxx_keep s3 at bi bt
  cxx_step wp_alloca with ru m4 e4 bu s4
  cxx_keep s4 at bi bt b5
  cxx_step wp_alloca with r8 m5 e5 b8 s5
  cxx_keep s5 at bi bt b5
  cxx_step wp_alloca with rg m6 e6 bg s6
  cxx_keep s6 at bi bt b5 b8
  cxx_step wp_alloca with r9 m7 e7 b9 s7
  cxx_keep s7 at bi bt b5 b8 bg
  cxx_step wp_alloca with r10 m8 e8 b10 s8
  cxx_keep s8 at bi bt b5 b8 bg b9
  cxx_step wp_lifetimeStart bi.local with m9 bi s9
  cxx_keep s9 at bt b5 b8 bg b9 b10
  have q : Quiet m m9 := quiet_then (quiet_then (quiet_then (quiet_then (quiet_then (quiet_then (quiet_then (quiet_then s1 s2) s3) s4) s5)
    s6) s7) s8) s9
  cxx_step wp_imp (lower_ok (nodes_quiet h q) (fun b hb => (vals b hb).same q) (hr.same q) (hk.same q).nums hf)
    with y m10 ⟨⟨o, rfl, ho⟩, s10⟩
  cxx_keep s10 at bi bt b5 b8 bg b9 b10
  cxx_step wp_storePtr bi with m11 vi s11
  cxx_keep s11 at bi bt b5 b8 bg b9 b10
  cxx_step wp_lifetimeStart bt.local with m12 bt s12
  cxx_keep s12 at bi b5 b8 bg b9 b10 vi
  have q : Quiet m m12 := quiet_then (quiet_then (quiet_then q s10) s11) s12
  cxx_step wp_imp (end' (nodes_quiet h q)) with y m13 ⟨rfl, s13⟩
  cxx_keep s13 at bi bt b5 b8 bg b9 b10 vi
  cxx_step wp_storePtr bt with m14 vt s14
  cxx_keep s14 at bi bt b5 b8 bg b9 b10 vi
  have q : Quiet m m14 := quiet_then (quiet_then q s13) s14
  have fin : ∀ {m' : Mem} {b : Nat}, Blk m' ri .stack 8 8 → Has m' ri 0 (ptrBytes (start b)) → Blk m' (.dyn b) .new 16 48 →
      wp (operator_2eadb923.at_if_end (.loc ri 0))
        (fun y m' => ∃ b, y = .loc (.dyn b) 40 ∧ Blk (m'.popFrame m.dyn.size) (.dyn b) .new 16 48) (E.pop m.dyn.size) m' := by
    intro m' b bi vi hn
    have ne := ne_kind hn bi
    unfold operator_2eadb923.at_if_end
    cxx_step arrow' hn bi vi
    cxx_step wp_ptrAdd hn
    cxx_step wp_lifetimeEnd bi.local with n2 _ s2
    cxx_step wp_checkRef
    exact ⟨b, rfl, (hn.same s2 ne).pop⟩
  have insert : ∀ {m' : Mem}, Quiet m m' → Blk m' ri .stack 8 8 → Has m' ri 0 (ptrBytes (startOr (.loc c (i + 8)) o)) →
      Blk m' rt .stack 8 8 → Blk m' r8 .stack 8 8 → Blk m' rg .stack 8 8 → Blk m' r9 .stack 8 8 → Blk m' r10 .stack 1 1 →
      wp (operator_2eadb923.at_cleanup_done fuel (.loc rt 0) true (.loc r8 0) (.loc rg 0) (.loc ri 0) (.loc r9 0) (.loc r 0) (.loc r10 0)
          (.loc c i))
        (fun y m' => ∃ b, y = .loc (.dyn b) 40 ∧ Blk (m'.popFrame m.dyn.size) (.dyn b) .new 16 48) (E.pop m.dyn.size) m' := by
    intro m' q bi vi bt b8 bg b9 b10
    unfold operator_2eadb923.at_cleanup_done
    cxx_step wp_lifetimeEnd bt.local with n1 _ s1
    cxx_keep s1 at bi vi b8 bg b9 b10
    refine wp_if (fun _ => ?_) (fun e => absurd rfl e)
    cxx_step wp_lifetimeStart b8.local with n2 b8 s2
    cxx_keep s2 at bi vi bg b9 b10
    cxx_step wp_imp (const_ok bg bi vi) with - n3 ⟨vg, s3⟩
    cxx_keep s3 at bi bg b8 b9 b10
    cxx_step wp_lifetimeStart b9.local with n4 b9 s4
    cxx_keep s4 at bi bg b8 b10 vg
    cxx_step wp_imp (take_tuple b9) with - n5 ⟨v9, s5⟩
    cxx_keep s5 at bi bg b8 b9 b10 vg
    cxx_step wp_lifetimeStart b10.local with n6 b10 s6
    cxx_keep s6 at bi bg b8 b9 vg v9
    cxx_step wp_loadPtr bg vg
    have q : Quiet m n6 := quiet_then (quiet_then (quiet_then (quiet_then (quiet_then (quiet_then q s1) s2) s3) s4) s5) s6
    cxx_step wp_imp (emplace_ok (base := m.dyn.size) t (nodes_quiet h q) (fun b hb => (keys b hb).same q) low q.size
      b9 v9 (hr.same q) (hk.same q) ho hf) with w n7 ⟨b, rfl, hn, s7⟩
    cxx_keep s7 at bi b8 b9 b10
    have d8 := ne_kind hn b8
    have di := ne_kind hn bi
    have d9 := ne_kind hn b9
    have d10 := ne_kind hn b10
    cxx_step wp_storePtr b8 with n8 v8 s8
    cxx_keep s8 at bi b8 b9 b10 hn
    cxx_step wp_memcpy bi b8 with n9 c9 s9
    have vi := c9.has v8 (by rw [length_ptrBytes]; decide)
    cxx_keep s9 at bi b8 b9 b10 hn
    cxx_step wp_lifetimeEnd b10.local with n10 _ s10
    cxx_keep s10 at bi vi b8 b9 hn
    cxx_step wp_lifetimeEnd b9.local with n11 _ s11
    cxx_keep s11 at bi vi b8 hn
    cxx_step wp_lifetimeEnd b8.local with n12 _ s12
    cxx_keep s12 at bi vi hn
    exact fin bi vi hn
  cxx_step wp_imp (same_ok (o' := none) (nodes_quiet h q) ho nofun bi bt vi vt) with w _ ⟨rfl, rfl⟩
  refine wp_if (fun _ => ?_) fun e => ?_
  · unfold operator_2eadb923.at_lor_end
    refine wp_if (fun e => nomatch e) fun _ => ?_
    exact insert q bi vi bt b8 bg b9 b10
  · cases o with
    | none => exact absurd (by simp) e
    | some b =>
      have hm := ho b rfl
      cxx_step wp_lifetimeStart b5.local with m15 b5 s15
      cxx_keep s15 at bi bt b8 bg b9 b10 vi
      cxx_step wp_imp comp_ok with - m16 s16
      cxx_keep s16 at bi bt b5 b8 bg b9 b10 vi
      have q : Quiet m m16 := quiet_then (quiet_then q s15) s16
      have hn : Blk m16 (.dyn b) .new 16 48 := node_block (nodes_quiet h q) hm
      cxx_step arrow' hn bi vi
      cxx_step wp_ptrField
      cxx_step wp_imp (less_ok (hr.same q) hn (hk.same q).nums (((vals b hm).same q).sub (by cxx_side) (by cxx_side))
        (by decide) (by decide)) with w _ rfl
      unfold operator_2eadb923.at_lor_end
      refine wp_if (fun _ => ?_) (fun e => absurd rfl e)
      have d5 := ne_kind hn b5
      have dt := ne_kind hn bt
      cxx_step wp_lifetimeEnd b5.local with m17 _ s17
      cxx_keep s17 at bi bt b8 bg b9 b10 vi hn
      cases w with
      | false =>
        unfold operator_2eadb923.at_cleanup_done
        cxx_step wp_lifetimeEnd bt.local with m18 _ s18
        cxx_keep s18 at bi vi hn
        refine wp_if (fun e => nomatch e) fun _ => ?_
        exact fin bi vi hn
      | true => exact insert (quiet_then q s17) bi vi bt b8 bg b9 b10

/-! ### The function -/

set_option maxHeartbeats 1600000 in
theorem put_ok (t : ∀ p m', E.threw p m') (h : nodes m 16 (.loc c i) = some ns) (vals : ∀ b ∈ ns, Nums m (.dyn b) 32 16) :
    wp (put_924d9c42.run (ns.length + 1) (.loc c i) k v) (fun _ _ => True) E m := by
  unfold put_924d9c42.run
  rw [wp_withFrame]
  have t : ∀ p m', (E.pop m.dyn.size).threw p m' := fun p _ => t p _
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_step wp_storeInt b1 with m2 v1 s2
  cxx_keep s2 at b1
  have q : Quiet m m2 := quiet_then s1 s2
  cxx_step wp_imp (index_ok t (nodes_quiet h q) (fun b hb => (vals b hb).same q) b1 v1 (Nat.lt_succ_self _))
    with y m3 ⟨b, rfl, hn⟩
  cxx_step wp_storeInt hn with m4 v2 s4
  exact trivial

end Put
