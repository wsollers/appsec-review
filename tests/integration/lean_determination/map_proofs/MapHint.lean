import AppsecReviewProof.MapPlace

/-! Where a key belongs if a place next to it is known, for `MapInsert`. -/
namespace Put
open CxxModel CxxProof CxxMaps Model.src_t_cpp Shared

variable {m m' : Mem} {E : Ends} {c r ra rz : BlockId} {i : Int} {ns l1 l2 : List Nat} {x y z hdr : Ptr} {b fuel : Nat} {A A' n n' : Nat} {K K' : Kind}
  {key : Nat → BitVec 64} {k v : BitVec 64} {o : Option Nat}

theorem ult_asymm {a a' : BitVec 64} (h : BitVec.ult a a' = true) : BitVec.ult a' a = false := by
  simp only [BitVec.ult, decide_eq_true_eq, decide_eq_false_iff_not] at *
  omega

theorem null_of (h : x.isNull = true) : x = .null := by
  cases x <;> first | rfl | cases h

/-- A place that is free now was free before, if nothing changed. -/
theorem place_back {y : Ptr × Ptr} (h : nodes m 16 (.loc c i) = some ns) (q : Quiet m m') (p : Place m' hdr ns key k y) :
    Place m hdr ns key k y := by
  rcases p with p | ⟨x, o, l1, l2, rfl, hs, ho, sl⟩
  · exact .inl p
  · refine .inr ⟨x, o, l1, l2, rfl, hs, ho, ?_⟩
    rcases sl with ⟨e, pre, a, e1, e2, p⟩ | ⟨e, a, post, e1, e2, p⟩ | sl
    · obtain ⟨l, r, hl, hr⟩ := node_kids (b := a) h (by simp [hs, e1])
      rw [e2] at p
      have e3 : some r = some Ptr.null := (pointer_quiet hr q).symm.trans p
      cases e3
      refine .inl ⟨e, pre, a, e1, e2, ?_⟩
      rw [e2]
      exact hr
    · obtain ⟨l, r, hl, hr⟩ := node_kids (b := a) h (by simp [hs, e1])
      rw [e2] at p
      have e3 : some l = some Ptr.null := (pointer_quiet hl q).symm.trans p
      cases e3
      refine .inr (.inl ⟨e, a, post, e1, e2, ?_⟩)
      rw [e2]
      exact hl
    · exact .inr (.inr sl)

theorem unique_in {j : Int} (h : nodes m 16 (.loc c i) = some ns) (keys : ∀ b ∈ ns, Has m (.dyn b) 32 (leBytes 8 (key b)))
    (hr : Blk m r K A n) (hj : A % 8 = 0 ∧ j % 8 = 0) (hk : Has m r j (leBytes 8 k)) (hf : ns.length < fuel) (q : Quiet m m') :
    wp (M_get_insert_unique_pos_e5848548.run fuel (.loc c i) (.loc r j))
      (fun y m'' => Place m (.loc c (i + 8)) ns key k y ∧ Quiet m' m'') E m' :=
  wp_imp (unique_ok (nodes_quiet h q) (fun b hb => (keys b hb).same q) (hr.same q) hj (hk.same q) hf)
    fun _ _ hy => ⟨place_back h q hy.1, hy.2⟩

/-- Before the node `b`, which has no left child. -/
theorem twice_place (hs : ns = l1 ++ b :: l2) (free : CxxObjects.pointer m (.loc (.dyn b) 16) = some .null) :
    Place m hdr ns key k (start b, start b) :=
  .inr ⟨start b, some b, l1, b :: l2, rfl, hs, fun a e => (by cases e; simp [hs]), slot_left free⟩

/-- After the node `b`, which has no right child. -/
theorem right_place (hs : ns = l1 ++ b :: l2) (free : CxxObjects.pointer m (.loc (.dyn b) 24) = some .null)
    (lt : BitVec.ult (key b) k = true) : Place m hdr ns key k (.null, start b) :=
  edge_place (hdr := hdr) (o := some b) (left := false) (l1 := l1 ++ [b]) (l2 := l2)
    (.inr (.inr ⟨rfl, l1, b, rfl, rfl, free, ult_asymm lt⟩)) (by simp [hs])

set_option maxHeartbeats 1600000 in
theorem hint_ok {j : Int} (h : nodes m 16 (.loc c i) = some ns) (keys : ∀ b ∈ ns, Has m (.dyn b) 32 (leBytes 8 (key b)))
    (hr : Blk m r K A n) (hj : A % 8 = 0 ∧ j % 8 = 0) (hk : Has m r j (leBytes 8 k)) (ho : ∀ b, o = some b → b ∈ ns)
    (hf : ns.length < fuel) :
    wp (M_get_insert_hint_unique_pos_d66c79f8.run fuel (.loc c i) (startOr (.loc c (i + 8)) o) (.loc r j))
      (fun y m' => Place m (.loc c (i + 8)) ns key k y ∧ Quiet m m') E m := by
  unfold M_get_insert_hint_unique_pos_d66c79f8.run
  rw [wp_withFrame]
  have hlt := hr.rank
  cxx_step wp_alloca with rv m1 e1 bv s1
  cxx_step wp_alloca with rq m2 e2 bq s2
  cxx_keep s2 at bv
  cxx_step wp_alloca with rp m3 e3 bp s3
  cxx_keep s3 at bv bq
  cxx_step wp_alloca with t1 m4 e4 b1 s4
  cxx_keep s4 at bv bq bp
  cxx_step wp_alloca with rb m5 e5 bb s5
  cxx_keep s5 at bv bq bp b1
  cxx_step wp_alloca with t2 m6 e6 b2 s6
  cxx_keep s6 at bv bq bp b1 bb
  cxx_step wp_alloca with ra m7 e7 ba s7
  cxx_keep s7 at bv bq bp b1 bb b2
  cxx_step wp_alloca with t3 m8 e8 b3 s8
  cxx_keep s8 at bv bq bp b1 bb b2 ba
  cxx_step wp_alloca with t4 m9 e9 b4 s9
  cxx_keep s9 at bv bq bp b1 bb b2 ba b3
  cxx_step wp_alloca with t5 m10 e10 b5 s10
  cxx_keep s10 at bv bq bp b1 bb b2 ba b3 b4
  have q : Quiet m m10 := quiet_then (quiet_then (quiet_then (quiet_then (quiet_then (quiet_then (quiet_then (quiet_then (quiet_then s1 s2)
    s3) s4) s5) s6) s7) s8) s9) s10
  cxx_step wp_storePtr bq with m11 vq s11
  cxx_keep s11 at bv bq bp b1 bb b2 ba b3 b4 b5
  cxx_step wp_lifetimeStart bp.local with m12 bp s12
  cxx_keep s12 at bv bq b1 bb b2 ba b3 b4 b5 vq
  cxx_step wp_imp (cast_ok bq vq) with y m13 ⟨rfl, s13⟩
  cxx_keep s13 at bv bp b1 bb b2 ba b3 b4 b5
  cxx_step wp_storePtr bp with m14 vp s14
  cxx_keep s14 at bv bp b1 bb b2 ba b3 b4 b5
  have q : Quiet m m14 := quiet_then (quiet_then (quiet_then (quiet_then q s11) s12) s13) s14
  clear s1 s2 s3 s4 s5 s6 s7 s8 s9 s10 s11 s12 s13 s14 bq vq
  have fin : ∀ {m'} {a : Ptr × Ptr}, Place m (.loc c (i + 8)) ns key k a → Quiet m m' → Blk m' rv .stack 8 16 →
      Blk m' rp .stack 8 8 → Has m' rv 0 (ptrBytes a.1) → Has m' rv 8 (ptrBytes a.2) →
      wp (M_get_insert_hint_unique_pos_d66c79f8.at_cleanup80 (.loc rp 0) (.loc rv 0))
        (fun y m' => Place m (.loc c (i + 8)) ns key k y ∧ Quiet m (m'.popFrame m.dyn.size)) (E.pop m.dyn.size) m' := by
    intro m' a ha q bv bp v1 v2
    unfold M_get_insert_hint_unique_pos_d66c79f8.at_cleanup80
    cxx_step wp_lifetimeEnd bp.local with m2 _ s2
    cxx_keep s2 at bv v1 v2
    cxx_step wp_loadPtr bv v1
    cxx_step wp_ptrIndex
    cxx_step wp_loadPtr bv v2
    have q : Quiet m m2 := quiet_then q s2
    exact ⟨ha, q.pop⟩
  have finb : ∀ {m'} {a : Ptr × Ptr}, Place m (.loc c (i + 8)) ns key k a → Quiet m m' → Blk m' rv .stack 8 16 →
      Blk m' rp .stack 8 8 → Blk m' rb .stack 8 8 → Has m' rv 0 (ptrBytes a.1) → Has m' rv 8 (ptrBytes a.2) →
      wp (M_get_insert_hint_unique_pos_d66c79f8.at_cleanup (.loc rb 0) (.loc rp 0) (.loc rv 0))
        (fun y m' => Place m (.loc c (i + 8)) ns key k y ∧ Quiet m (m'.popFrame m.dyn.size)) (E.pop m.dyn.size) m' := by
    intro m' a ha q bv bp bb v1 v2
    unfold M_get_insert_hint_unique_pos_d66c79f8.at_cleanup
    cxx_step wp_lifetimeEnd bb.local with m2 _ s2
    cxx_keep s2 at bv bp v1 v2
    exact fin ha (quiet_then q s2) bv bp v1 v2
  have fina : ∀ {m'} {a : Ptr × Ptr}, Place m (.loc c (i + 8)) ns key k a → Quiet m m' → Blk m' rv .stack 8 16 →
      Blk m' rp .stack 8 8 → Blk m' ra .stack 8 8 → Has m' rv 0 (ptrBytes a.1) → Has m' rv 8 (ptrBytes a.2) →
      wp (M_get_insert_hint_unique_pos_d66c79f8.at_cleanup76 (.loc ra 0) (.loc rp 0) (.loc rv 0))
        (fun y m' => Place m (.loc c (i + 8)) ns key k y ∧ Quiet m (m'.popFrame m.dyn.size)) (E.pop m.dyn.size) m' := by
    intro m' a ha q bv bp ba v1 v2
    unfold M_get_insert_hint_unique_pos_d66c79f8.at_cleanup76
    cxx_step wp_lifetimeEnd ba.local with m2 _ s2
    cxx_keep s2 at bv bp v1 v2
    exact fin ha (quiet_then q s2) bv bp v1 v2
  have uni : ∀ {m'}, Quiet m m' → Blk m' rv .stack 8 16 → Blk m' rp .stack 8 8 →
      wp (M_get_insert_hint_unique_pos_d66c79f8.at_if_else fuel (.loc c i) (.loc r j) (.loc rv 0) (.loc rp 0))
        (fun y m' => Place m (.loc c (i + 8)) ns key k y ∧ Quiet m (m'.popFrame m.dyn.size)) (E.pop m.dyn.size) m' := by
    intro m' q bv bp
    unfold M_get_insert_hint_unique_pos_d66c79f8.at_if_else
    cxx_step wp_imp (unique_in h keys hr hj hk hf q) with a m1 ⟨pl, s1⟩
    cxx_keep s1 at bv bp
    cxx_step wp_storePtr bv with m2 v1 s2
    cxx_keep s2 at bv bp
    cxx_step wp_ptrIndex
    cxx_step wp_storePtr bv with m3 v2 s3
    cxx_keep s3 at bv bp v1
    exact fin pl (quiet_then (quiet_then (quiet_then q s1) s2) s3) bv bp v1 v2
  cxx_step wp_loadPtr bp vp
  cxx_step wp_imp (header' (nodes_quiet h q)) with y _ ⟨rfl, rfl⟩
  cases o with
  | none =>
    cxx_step CxxProof.wp_ptrEq
    refine wp_if (fun _ => ?_) (fun e => absurd (by simp) e)
    cxx_step wp_imp (size_ok (nodes_quiet h q)) with y _ ⟨rfl, rfl⟩
    refine wp_if (fun e => ?_) fun _ => uni q bv bp
    rcases List.eq_nil_or_concat ns with rfl | ⟨l, b, hs⟩
    · exact absurd e (by decide)
    rw [List.concat_eq_append] at hs
    have hb : b ∈ ns := by simp [hs]
    have hl : ns.getLast? = some b := by simp [hs]
    cxx_step wp_imp (rightmost (nodes_quiet h q)) with y _ ⟨rfl, rfl⟩
    cxx_step wp_last (nodes_quiet h q)
    rw [hl]
    cxx_step wp_imp (key_ok (node_block (nodes_quiet h q) hb)) with w m1 ⟨rfl, s1⟩
    cxx_keep s1 at bv bp b1
    have q : Quiet m m1 := quiet_then q s1
    have hn : Blk m1 (.dyn b) .new 16 48 := node_block (nodes_quiet h q) hb
    cxx_step wp_checkRef
    cxx_step wp_imp (less_known hn (hr.same q) ((keys b hb).same q) (hk.same q) (by decide) hj) with t _ ⟨rfl, rfl⟩
    refine wp_if (fun lt => ?_) fun _ => uni q bv bp
    cxx_step wp_lifetimeStart b1.local with m2 b1 s2
    cxx_keep s2 at bv bp
    cxx_step wp_storePtr b1 with m3 vt s3
    cxx_keep s3 at bv bp b1
    have q : Quiet m m3 := quiet_then (quiet_then q s2) s3
    cxx_step wp_imp (rightmost (nodes_quiet h q)) with y _ ⟨rfl, rfl⟩
    cxx_step wp_checkRef
    cxx_step wp_imp (pair_1 bv (reads_local b1 vt) (reads_last h q (by omega))) with - m4 ⟨v1, v2, s4⟩
    cxx_keep s4 at bv bp b1
    cxx_step wp_lifetimeEnd b1.local with m5 _ s5
    cxx_keep s5 at bv bp v1 v2
    rw [hl] at v2
    exact fin (right_place hs (last_free h hs) lt) (quiet_then (quiet_then q s4) s5) bv bp v1 v2
  | some b =>
    have hb := ho b rfl
    obtain ⟨pre, post, hs⟩ := List.append_of_mem hb
    cxx_step wp_node_end (nodes_quiet h q) hb
    refine wp_if (fun e => nomatch e) fun _ => ?_
    cxx_step wp_loadPtr bp vp
    cxx_step wp_imp (key_ok (node_block (nodes_quiet h q) hb)) with w m1 ⟨rfl, s1⟩
    cxx_keep s1 at bv bp bb b2 ba b3 b4 b5 vp
    have q : Quiet m m1 := quiet_then q s1
    have hn : Blk m1 (.dyn b) .new 16 48 := node_block (nodes_quiet h q) hb
    cxx_step wp_checkRef
    cxx_step wp_imp (less_known (hr.same q) hn (hk.same q) ((keys b hb).same q) hj (by decide)) with t _ ⟨rfl, rfl⟩
    refine wp_if (fun lt => ?_) fun _ => ?_
    · cxx_step wp_lifetimeStart bb.local with m2 bb s2
      cxx_keep s2 at bv bp b2 vp
      cxx_step wp_memcpy bb bp with m3 cb s3
      have vb : Has m3 rb 0 (ptrBytes (start b)) := cb.has vp (by rw [length_ptrBytes]; decide)
      cxx_keep s3 at bv bp bb b2 vp
      have q : Quiet m m3 := quiet_then (quiet_then q s2) s3
      cxx_step wp_loadPtr bp vp
      cxx_step wp_imp (leftmost (nodes_quiet h q)) with y _ ⟨rfl, rfl⟩
      cxx_step wp_first (nodes_quiet h q)
      obtain ⟨f, rest, hs2⟩ := List.exists_cons_of_ne_nil (List.ne_nil_of_mem hb)
      have hf' : ns.head? = some f := by simp [hs2]
      rw [hf']
      cxx_step wp_node_node (nodes_quiet h q) hb (by simp [hs2])
      refine wp_if (fun e => ?_) fun e => ?_
      · obtain rfl : b = f := by simpa using e
        cxx_step wp_imp (leftmost (nodes_quiet h q)) with y _ ⟨rfl, rfl⟩
        cxx_step wp_imp (leftmost (nodes_quiet h q)) with y _ ⟨rfl, rfl⟩
        cxx_step wp_checkRef
        cxx_step wp_checkRef
        cxx_step wp_imp (pair_2 bv (reads_first h q (by omega)) (reads_first h q (by omega))) with - m4 ⟨v1, v2, s4⟩
        cxx_keep s4 at bv bp bb
        rw [hf'] at v1 v2
        exact finb (twice_place (l1 := []) hs2 (first_free h hs2)) (quiet_then q s4) bv bp bb v1 v2
      · rcases List.eq_nil_or_concat pre with rfl | ⟨pre, a, rfl⟩
        · rw [hs2] at hs
          exact absurd (by cases hs; simp) e
        have hs' : ns = pre ++ a :: b :: post := by simp [hs]
        have ha : a ∈ ns := by simp [hs']
        cxx_step wp_imp (back_ok (j := pre.length) (a := a) (nodes_quiet h q) (by simp [hs']) (by simp [hs']) bb vb)
          with x m4 ⟨rfl, vb, s4⟩
        cxx_keep s4 at bv bp bb b2 vp
        have q : Quiet m m4 := quiet_then q s4
        cxx_step wp_loadPtr bb vb
        cxx_step wp_imp (key_ok (node_block (nodes_quiet h q) ha)) with w m5 ⟨rfl, s5⟩
        cxx_keep s5 at bv bp bb b2 vp vb
        have q : Quiet m m5 := quiet_then q s5
        have hn : Blk m5 (.dyn a) .new 16 48 := node_block (nodes_quiet h q) ha
        cxx_step wp_checkRef
        cxx_step wp_imp (less_known hn (hr.same q) ((keys a ha).same q) (hk.same q) (by decide) hj) with t _ ⟨rfl, rfl⟩
        refine wp_if (fun lt' => ?_) fun _ => ?_
        · obtain ⟨_, u, _, hu⟩ := node_kids h ha
          have gap := gap_free h hs'
          cxx_step wp_loadPtr bb vb
          cxx_step right' hn (pointer_quiet hu q)
          refine wp_if (fun e => ?_) fun e => ?_
          · cases null_of e
            cxx_step wp_lifetimeStart b2.local with m6 b2 s6
            cxx_keep s6 at bv bp bb vb
            cxx_step wp_storePtr b2 with m7 vt s7
            cxx_keep s7 at bv bp bb b2 vb
            cxx_step wp_imp (pair_1 bv (reads_local b2 vt) (reads_local bb vb)) with - m8 ⟨v1, v2, s8⟩
            cxx_keep s8 at bv bp bb b2
            cxx_step wp_lifetimeEnd b2.local with m9 _ s9
            cxx_keep s9 at bv bp bb v1 v2
            exact finb (right_place hs' hu lt') (quiet_then (quiet_then (quiet_then (quiet_then q s6) s7) s8) s9) bv bp bb v1 v2
          · cxx_step wp_imp (pair_2 bv (reads_local bp vp) (reads_local bp vp)) with - m6 ⟨v1, v2, s6⟩
            cxx_keep s6 at bv bp bb
            have free := gap.resolve_left fun e' => e (by cases hu.symm.trans e'; rfl)
            exact finb (twice_place (l1 := pre ++ [a]) (l2 := post) (by simp [hs']) free) (quiet_then q s6) bv bp bb v1 v2
        · cxx_step wp_imp (unique_in h keys hr hj hk hf q) with y m6 ⟨pl, s6⟩
          cxx_keep s6 at bv bp bb
          cxx_step wp_storePtr bv with m7 v1 s7
          cxx_keep s7 at bv bp bb
          cxx_step wp_ptrIndex
          cxx_step wp_storePtr bv with m8 v2 s8
          cxx_keep s8 at bv bp bb v1
          exact finb pl (quiet_then (quiet_then (quiet_then q s6) s7) s8) bv bp bb v1 v2
    · cxx_step wp_loadPtr bp vp
      cxx_step wp_imp (key_ok hn) with w m2 ⟨rfl, s2⟩
      cxx_keep s2 at bv bp ba b3 b4 b5 vp
      have q : Quiet m m2 := quiet_then q s2
      have hn : Blk m2 (.dyn b) .new 16 48 := node_block (nodes_quiet h q) hb
      cxx_step wp_checkRef
      cxx_step wp_imp (less_known hn (hr.same q) ((keys b hb).same q) (hk.same q) (by decide) hj) with t _ ⟨rfl, rfl⟩
      refine wp_if (fun lt => ?_) fun _ => ?_
      · cxx_step wp_lifetimeStart ba.local with m3 ba s3
        cxx_keep s3 at bv bp b3 b4 vp
        cxx_step wp_memcpy ba bp with m4 ca s4
        have va : Has m4 ra 0 (ptrBytes (start b)) := ca.has vp (by rw [length_ptrBytes]; decide)
        cxx_keep s4 at bv bp ba b3 b4 vp
        have q : Quiet m m4 := quiet_then (quiet_then q s3) s4
        cxx_step wp_loadPtr bp vp
        cxx_step wp_imp (rightmost (nodes_quiet h q)) with y _ ⟨rfl, rfl⟩
        cxx_step wp_last (nodes_quiet h q)
        obtain ⟨l, d, hs2⟩ : ∃ l d, ns = l ++ [d] := by
          rcases List.eq_nil_or_concat ns with e | ⟨l, d, e⟩
          · rw [e] at hb; cases hb
          · exact ⟨l, d, by rw [e, List.concat_eq_append]⟩
        have hl : ns.getLast? = some d := by simp [hs2]
        rw [hl]
        cxx_step wp_node_node (nodes_quiet h q) hb (by simp [hs2])
        refine wp_if (fun e => ?_) fun e => ?_
        · obtain rfl : b = d := by simpa using e
          cxx_step wp_lifetimeStart b3.local with m5 b3 s5
          cxx_keep s5 at bv bp ba
          cxx_step wp_storePtr b3 with m6 vt s6
          cxx_keep s6 at bv bp ba b3
          have q : Quiet m m6 := quiet_then (quiet_then q s5) s6
          cxx_step wp_imp (rightmost (nodes_quiet h q)) with y _ ⟨rfl, rfl⟩
          cxx_step wp_checkRef
          cxx_step wp_imp (pair_1 bv (reads_local b3 vt) (reads_last h q (by omega))) with - m7 ⟨v1, v2, s7⟩
          cxx_keep s7 at bv bp ba b3
          cxx_step wp_lifetimeEnd b3.local with m8 _ s8
          cxx_keep s8 at bv bp ba v1 v2
          rw [hl] at v2
          exact fina (right_place hs2 (last_free h hs2) lt) (quiet_then (quiet_then q s7) s8) bv bp ba v1 v2
        · rcases post with _ | ⟨f, post⟩
          · rw [hs2] at hs
            exact absurd (by have := (List.append_inj' hs rfl).2; cases this; simp) e
          have hd : f ∈ ns := by simp [hs]
          have e1 : ns[pre.length + 1]? = some f := by simp [hs]
          cxx_step wp_imp (next' (j := pre.length) (b := b) (nodes_quiet h q) (by simp [hs]) ba va) with x m5 ⟨rfl, va, s5⟩
          cxx_keep s5 at bv bp ba b4 vp
          rw [e1] at va
          have q : Quiet m m5 := quiet_then q s5
          cxx_step wp_loadPtr ba va
          cxx_step wp_imp (key_ok (node_block (nodes_quiet h q) hd)) with w m6 ⟨rfl, s6⟩
          cxx_keep s6 at bv bp ba b4 vp va
          have q : Quiet m m6 := quiet_then q s6
          have hn : Blk m6 (.dyn b) .new 16 48 := node_block (nodes_quiet h q) hb
          have hn' : Blk m6 (.dyn f) .new 16 48 := node_block (nodes_quiet h q) hd
          cxx_step wp_checkRef
          cxx_step wp_imp (less_known (hr.same q) hn' (hk.same q) ((keys f hd).same q) hj (by decide)) with t _ ⟨rfl, rfl⟩
          refine wp_if (fun _ => ?_) fun _ => ?_
          · obtain ⟨_, u, _, hu⟩ := node_kids h hb
            have gap := gap_free h hs
            cxx_step wp_loadPtr bp vp
            cxx_step right' hn (pointer_quiet hu q)
            refine wp_if (fun e => ?_) fun e => ?_
            · cases null_of e
              cxx_step wp_lifetimeStart b4.local with m7 b4 s7
              cxx_keep s7 at bv bp ba vp
              cxx_step wp_storePtr b4 with m8 vt s8
              cxx_keep s8 at bv bp ba b4 vp
              cxx_step wp_imp (pair_1 bv (reads_local b4 vt) (reads_local bp vp)) with - m9 ⟨v1, v2, s9⟩
              cxx_keep s9 at bv bp ba b4
              cxx_step wp_lifetimeEnd b4.local with m10 _ s10
              cxx_keep s10 at bv bp ba v1 v2
              exact fina (right_place hs hu lt) (quiet_then (quiet_then (quiet_then (quiet_then q s7) s8) s9) s10) bv bp ba v1 v2
            · cxx_step wp_imp (pair_2 bv (reads_local ba va) (reads_local ba va)) with - m7 ⟨v1, v2, s7⟩
              cxx_keep s7 at bv bp ba
              have free := gap.resolve_left fun e' => e (by cases hu.symm.trans e'; rfl)
              exact fina (twice_place (l1 := pre ++ [b]) (l2 := post) (by simp [hs]) free) (quiet_then q s7) bv bp ba v1 v2
          · cxx_step wp_imp (unique_in h keys hr hj hk hf q) with y m7 ⟨pl, s7⟩
            cxx_keep s7 at bv bp ba
            cxx_step wp_storePtr bv with m8 v1 s8
            cxx_keep s8 at bv bp ba
            cxx_step wp_ptrIndex
            cxx_step wp_storePtr bv with m9 v2 s9
            cxx_keep s9 at bv bp ba v1
            exact fina pl (quiet_then (quiet_then (quiet_then q s7) s8) s9) bv bp ba v1 v2
      · cxx_step wp_lifetimeStart b5.local with m3 b5 s3
        cxx_keep s3 at bv bp vp
        cxx_step wp_storePtr b5 with m4 vt s4
        cxx_keep s4 at bv bp b5 vp
        cxx_step wp_imp (pair_1 bv (reads_local bp vp) (reads_local b5 vt)) with - m5 ⟨v1, v2, s5⟩
        cxx_keep s5 at bv bp b5
        cxx_step wp_lifetimeEnd b5.local with m6 _ s6
        cxx_keep s6 at bv bp v1 v2
        exact fin (.inl ⟨b, hb, rfl⟩) (quiet_then (quiet_then (quiet_then (quiet_then q s3) s4) s5) s6) bv bp v1 v2

end Put
