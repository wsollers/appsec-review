import AppsecReviewProof.MapHint

/-! A new node, for `MapInsert`. -/
namespace Put
open CxxModel CxxProof CxxMaps Model.src_t_cpp Shared

variable {m m' : Mem} {E : Ends} {c r ra rz : BlockId} {i : Int} {ns l1 l2 : List Nat} {x y z hdr : Ptr} {b fuel : Nat} {A A' n n' : Nat} {K K' : Kind}
  {key : Nat → BitVec 64} {k v : BitVec 64} {o : Option Nat}

/-! ### A new node -/

theorem dyn_of {a : BlockId} {n : Nat} (h : rank a = (n : Int)) : ∃ b, a = .dyn b := by
  cases a with
  | dyn b => exact ⟨b, rfl⟩
  | _ => simp only [rank] at h; omega

theorem allocate_ok (t : ∀ p m', E.threw p m') : wp (allocate_1b9058cd.run x 1#64 y)
    (fun z m' => ∃ b, z = start b ∧ (m.dyn.size : Int) ≤ rank (.dyn b) ∧ Blk m' (.dyn b) .new 16 48 ∧ Quiet m m') E m := by
  unfold allocate_1b9058cd.run M_max_size_4589a694.run
  refine wp_then ?_
  rw [wp_pure]
  refine wp_if (fun e => absurd e (by decide)) fun _ => ?_
  refine wp_opNew ?_ (fun _ _ _ _ => t _ _)
  intro a m1 e1 b1 s1
  obtain ⟨b, rfl⟩ := dyn_of e1.1
  exact ⟨b, rfl, Int.le_of_eq e1.1.symm, b1, s1⟩

theorem allocate_in (t : ∀ p m', E.threw p m') : wp (allocate_62f917e2.run x 1#64)
    (fun z m' => ∃ b, z = start b ∧ (m.dyn.size : Int) ≤ rank (.dyn b) ∧ Blk m' (.dyn b) .new 16 48 ∧ Quiet m m') E m := by
  unfold allocate_62f917e2.run
  cxx_step wp_imp (allocate_ok t) with z m1 h
  exact h

theorem node_ok (t : ∀ p m', E.threw p m') : wp (M_get_node_35f63f8e.run (.loc c i))
    (fun z m' => ∃ b, z = start b ∧ (m.dyn.size : Int) ≤ rank (.dyn b) ∧ Blk m' (.dyn b) .new 16 48 ∧ Quiet m m') E m := by
  unfold M_get_node_35f63f8e.run
  cxx_step allocator
  cxx_step wp_checkRef
  cxx_step wp_imp (allocate_in t) with z m1 h
  exact h

/-! ### The key, through the tuple that carries its address -/

theorem head_in {Q : Ptr → Mem → Prop} (ha : Blk m ra .stack 8 8) (va : Has m ra 0 (ptrBytes (.loc r 0))) (q : Q (.loc r 0) m) :
    wp (M_head_a92a5c78.run (.loc ra 0)) Q E m := by
  unfold M_head_a92a5c78.run
  cxx_step wp_loadPtr ha va
  cxx_step wp_checkRef
  exact q

theorem head_ok {Q : Ptr → Mem → Prop} (ha : Blk m ra .stack 8 8) (va : Has m ra 0 (ptrBytes (.loc r 0))) (q : Q (.loc r 0) m) :
    wp (M_head_1381343f.run (.loc ra 0)) Q E m := by
  unfold M_head_1381343f.run
  cxx_step head_in ha va
  cxx_step wp_checkRef
  exact q

theorem head_get {Q : Ptr → Mem → Prop} (ha : Blk m ra .stack 8 8) (va : Has m ra 0 (ptrBytes (.loc r 0))) (q : Q (.loc r 0) m) :
    wp (get_helper_0UL_const_unsigned_long_86428b97.run (.loc ra 0)) Q E m := by
  unfold get_helper_0UL_const_unsigned_long_86428b97.run
  cxx_step head_ok ha va
  cxx_step wp_checkRef
  exact q

theorem get_ok {Q : Ptr → Mem → Prop} (ha : Blk m ra .stack 8 8) (va : Has m ra 0 (ptrBytes (.loc r 0))) (q : Q (.loc r 0) m) :
    wp (get_0UL_const_unsigned_long_e52ef63b.run (.loc ra 0)) Q E m := by
  unfold get_0UL_const_unsigned_long_e52ef63b.run
  cxx_step head_get ha va
  cxx_step wp_checkRef
  exact q

theorem pair_in (hn : Blk m (.dyn b) .new 16 48) (ha : Blk m ra .stack 8 8) (va : Has m ra 0 (ptrBytes (.loc r 0)))
    (hr : Blk m r .stack 8 8) (hk : Has m r 0 (leBytes 8 k)) :
    wp (pair_const_unsigned_long_0UL_58668ee9.run (.loc (.dyn b) 32) (.loc ra 0) y)
      (fun _ m' => Has m' (.dyn b) 32 (leBytes 8 k) ∧ Same (outside (.dyn b) 32 16) m m') E m := by
  unfold pair_const_unsigned_long_0UL_58668ee9.run
  rw [wp_withFrame]
  have hl := hn.rank
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_step wp_alloca with r2 m2 e2 b2 s2
  have q : Quiet m m2 := quiet_then s1 s2
  cxx_keep q at hn ha va hr hk
  cxx_step get_ok ha va
  cxx_step wp_loadInt hr hk
  cxx_step wp_storeInt hn with m3 v s3
  cxx_keep s3 at hn
  cxx_step wp_ptrIndex
  cxx_step wp_storeInt hn with m4 _ s4
  cxx_keep s4 at v
  have s : Same (outside (.dyn b) 32 16) m m3 := q.trans s3
  have s : Same (outside (.dyn b) 32 16) m m4 := s.trans s4
  exact ⟨v.pop, s.pop⟩

theorem pair_ok (hn : Blk m (.dyn b) .new 16 48) (ha : Blk m ra .stack 8 8) (va : Has m ra 0 (ptrBytes (.loc r 0)))
    (hr : Blk m r .stack 8 8) (hk : Has m r 0 (leBytes 8 k)) :
    wp (pair_const_unsigned_long_47f567a5.run (.loc (.dyn b) 32) (.loc ra 0))
      (fun _ m' => Has m' (.dyn b) 32 (leBytes 8 k) ∧ Same (outside (.dyn b) 32 16) m m') E m := by
  unfold pair_const_unsigned_long_47f567a5.run
  rw [wp_withFrame]
  have hl := hn.rank
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_step wp_alloca with r2 m2 e2 b2 s2
  cxx_step wp_alloca with r3 m3 e3 b3 s3
  cxx_step wp_alloca with r4 m4 e4 b4 s4
  have q : Quiet m m4 := quiet_then (quiet_then (quiet_then s1 s2) s3) s4
  cxx_keep q at hn ha va hr hk
  cxx_step wp_checkRef
  cxx_step wp_imp (pair_in hn ha va hr hk) with - m5 ⟨v, s5⟩
  have s : Same (outside (.dyn b) 32 16) m m5 := q.trans s5
  exact ⟨v.pop, s.pop⟩

theorem tuple_in (hr : Blk m r .stack 8 8) (ha : Blk m ra .stack 8 8) (va : Has m ra 0 (ptrBytes x)) (ne : r ≠ ra) :
    wp (Tuple_impl_8d81310d.runWithin (.loc r 0) (.loc ra 0) none none)
      (fun _ m' => Has m' r 0 (ptrBytes x) ∧ Same (outside r 0 8) m m') E m := by
  unfold Tuple_impl_8d81310d.runWithin
  cxx_step wp_memcpy hr ha with m1 c1 s1
  exact ⟨c1.has va (by rw [length_ptrBytes]; decide), s1⟩

theorem tuple_ok (hr : Blk m r .stack 8 8) (ha : Blk m ra .stack 8 8) (va : Has m ra 0 (ptrBytes x)) (ne : r ≠ ra) :
    wp (tuple_ada0bdbe.runWithin (.loc r 0) (.loc ra 0) none none)
      (fun _ m' => Has m' r 0 (ptrBytes x) ∧ Same (outside r 0 8) m m') E m := by
  unfold tuple_ada0bdbe.runWithin
  cxx_step wp_imp (tuple_in hr ha va ne) with - m1 h
  exact h

theorem construct_in (hn : Blk m (.dyn b) .new 16 48) (ha : Blk m ra .stack 8 8) (va : Has m ra 0 (ptrBytes (.loc r 0)))
    (hr : Blk m r .stack 8 8) (hk : Has m r 0 (leBytes 8 k)) :
    wp (construct_std_pair_const_unsigned_long_unsigned_long_const_std_piecewise_construct_t_std_tuple_c_62d37419.runWithin
        x (.loc (.dyn b) 32) y (.loc ra 0) z none)
      (fun _ m' => Has m' (.dyn b) 32 (leBytes 8 k) ∧ Same (outside (.dyn b) 32 16) m m') E m := by
  unfold construct_std_pair_const_unsigned_long_unsigned_long_const_std_piecewise_construct_t_std_tuple_c_62d37419.runWithin
  rw [wp_withFrame]
  have hl := hn.rank
  have hl' := ha.rank
  have hl'' := hr.rank
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_step wp_alloca with r2 m2 e2 b2 s2
  cxx_step wp_alloca with r3 m3 e3 b3 s3
  cxx_keep s3 at b2
  have q : Quiet m m3 := quiet_then (quiet_then s1 s2) s3
  cxx_keep q at hn ha va hr hk
  cxx_step wp_imp (tuple_ok b2 ha va (ne_of_rank (by omega))) with - m4 ⟨v2, s4⟩
  cxx_keep s4 at hn b2 hr hk
  cxx_step wp_checkRef
  cxx_step wp_imp (pair_ok hn b2 v2 hr hk) with - m5 ⟨v, s5⟩
  have q : Quiet m m4 := quiet_then q s4
  have s : Same (outside (.dyn b) 32 16) m m5 := q.trans s5
  exact ⟨v.pop, s.pop⟩

theorem construct_ok (hn : Blk m (.dyn b) .new 16 48) (ha : Blk m ra .stack 8 8) (va : Has m ra 0 (ptrBytes (.loc r 0)))
    (hr : Blk m r .stack 8 8) (hk : Has m r 0 (leBytes 8 k)) :
    wp (construct_std_pair_const_unsigned_long_unsigned_long_const_std_piecewise_construct_t_std_tuple_c_aa3e42ac.runWithin
        x (.loc (.dyn b) 32) y (.loc ra 0) z none)
      (fun _ m' => Has m' (.dyn b) 32 (leBytes 8 k) ∧ Same (outside (.dyn b) 32 16) m m') E m := by
  unfold construct_std_pair_const_unsigned_long_unsigned_long_const_std_piecewise_construct_t_std_tuple_c_aa3e42ac.runWithin
  cxx_step wp_imp (construct_in hn ha va hr hk) with - m1 h
  exact h

theorem construct_node (hn : Blk m (.dyn b) .new 16 48) (ha : Blk m ra .stack 8 8) (va : Has m ra 0 (ptrBytes (.loc r 0)))
    (hr : Blk m r .stack 8 8) (hk : Has m r 0 (leBytes 8 k)) :
    wp (M_construct_node_const_std_piecewise_construct_t_std_tuple_const_unsigned_long_std_tuple_191a9eb2.runWithin
        (.loc c i) (start b) x (.loc ra 0) y none)
      (fun _ m' => Has m' (.dyn b) 32 (leBytes 8 k) ∧ Same (outside (.dyn b) 32 16) m m') E m := by
  unfold M_construct_node_const_std_piecewise_construct_t_std_tuple_const_unsigned_long_std_tuple_191a9eb2.runWithin
  cxx_step allocator
  cxx_step wp_checkRef
  cxx_step valptr' hn
  cxx_step wp_checkRef
  rw [wp_invoke]
  exact wp_imp (construct_ok hn ha va hr hk) fun _ _ h => h

theorem create_ok (t : ∀ p m', E.threw p m') (ha : Blk m ra .stack 8 8) (va : Has m ra 0 (ptrBytes (.loc r 0)))
    (hr : Blk m r .stack 8 8) (hk : Has m r 0 (leBytes 8 k)) :
    wp (M_create_node_const_std_piecewise_construct_t_std_tuple_const_unsigned_long_std_tuple_72c31763.runWithin
        (.loc c i) x (.loc ra 0) y none)
      (fun z m' => ∃ b, z = start b ∧ (m.dyn.size : Int) ≤ rank (.dyn b) ∧ Blk m' (.dyn b) .new 16 48 ∧
        Has m' (.dyn b) 32 (leBytes 8 k) ∧ Quiet m m') E m := by
  unfold M_create_node_const_std_piecewise_construct_t_std_tuple_const_unsigned_long_std_tuple_72c31763.runWithin
  have hl := ha.rank
  have hl' := hr.rank
  cxx_step wp_imp (node_ok t) with z m1 ⟨b, rfl, hb, hn, s1⟩
  cxx_keep s1 at ha va hr hk
  cxx_step wp_imp (construct_node hn ha va hr hk) with - m2 ⟨v, s2⟩
  cxx_keep s2 at hn
  exact ⟨b, rfl, hb, hn, v, quiet_then s1 s2⟩

/-! ### Linking it -/

theorem number_at {o o' : Int} {v : Nat} {s : Site} {Q : BitVec 64 → Mem → Prop} (h : CxxObjects.number m (.loc c o) 8 = some v)
    (ha : CxxObjects.aligned m (.loc c o) 8 = true) (e : o' = o) (q : Q (BitVec.ofNat 64 v) m) :
    wp (loadInt 8 (.loc c o') 8 s) Q E m := by
  subst e
  exact wp_number h ha q

theorem insert_here {base : Nat} {rv : BlockId} {left : Bool} {q' : Ptr} (h : nodes m 16 (.loc c i) = some (l1 ++ l2))
    (plot : Blk m (.dyn b) .new 16 48) (slot : Slot m (.loc c (i + 8)) left l1 l2 q') (hv : Blk m rv .stack 8 8)
    (low : rank c < base ∧ ∀ a ∈ l1 ++ l2, a < base) (hb : (base : Int) ≤ rank (.dyn b))
    (ne : rv ≠ .dyn b) :
    wp (M_insert_node_745a3c38.at_lor_end (.loc c i) (start b) q' (.loc rv 0) left)
      (fun y m' => y = start b ∧ Blk m' (.dyn b) .new 16 48 ∧ Same (fun d _ => (base : Int) ≤ rank d ∧ d ≠ .dyn b ∧ d ≠ rv) m m') E m := by
  obtain ⟨low1, low2⟩ := low
  unfold M_insert_node_745a3c38.at_lor_end
  dsimp only
  rw [show BitVec.getLsbD (b2i 8 left) 0 = left by cases left <;> rfl]
  refine wp_if (fun _ => ?_) (fun e => absurd (by cases left <;> decide) e)
  obtain ⟨_, _, K, A, n, e, hc, h0, h1, ha, hi, hw, own⟩ := map_block h
  cases e
  have own' : c ≠ .dyn b := ne_of_rank (by omega)
  have rb : rank (.dyn b) = (b : Int) := rfl
  have new : b ∉ l1 ++ l2 := fun hm => by have := low2 b hm; omega
  cxx_step wp_ptrAdd hc
  cxx_step wp_insert h plot slot with m1 t1 n1 s1
  have ha' : CxxObjects.aligned m1 (.loc c (i + 40)) 8 = true := by
    have h := t1.space
    simp only [CxxObjects.room, Bool.and_eq_true] at h
    exact aligned_moved h.2 (by decide : (40 : Int) % 8 = 0)
  have lowok : ∀ d, around (.loc c (i + 8) :: (l1 ++ b :: l2).map start) d (-1) := fun d =>
    around_of (p := .loc c i) (fun i' e => by cases e; omega) (fun _ _ _ => .inl (by decide))
  cxx_step wp_ptrIndex
  cxx_step wp_ptrField
  cxx_step number_at n1 ha' (by omega)
  have hc := hc.same s1 (lowok _)
  replace hv := hv.same s1 (lowok _)
  replace plot := plot.same s1 (lowok _)
  cxx_step wp_storeInt hc with m2 _ s2
  cxx_keep s2 at hv plot
  cxx_step wp_imp (make' hv) with - m3 ⟨v3, s3⟩
  cxx_keep s3 at hv plot
  cxx_step wp_loadPtr hv v3
  have s : Same (fun d _ => (base : Int) ≤ rank d ∧ d ≠ .dyn b ∧ d ≠ rv) m m1 := s1.mono fun d j _ hd =>
    around_of (p := .loc c i) (fun i' e => by cases e; have := hd.1; omega) (fun a hm e => by
      subst e
      have ra : rank (.dyn a) = (a : Int) := rfl
      have := hd.1
      rcases List.mem_append.1 hm with hm | hm
      · have := low2 a (List.mem_append.2 (.inl hm)); omega
      · rcases List.mem_cons.1 hm with rfl | hm
        · exact absurd rfl hd.2.1
        · have := low2 a (List.mem_append.2 (.inr hm)); omega)
  have s : Same (fun d _ => (base : Int) ≤ rank d ∧ d ≠ .dyn b ∧ d ≠ rv) m m2 :=
    s.trans s2 (fun _ _ _ h => h) fun d _ _ h => .inl (ne_of_rank (by have := h.1; omega))
  have s : Same (fun d _ => (base : Int) ≤ rank d ∧ d ≠ .dyn b ∧ d ≠ rv) m m3 :=
    s.trans s3 (fun _ _ _ h => h) fun d _ _ h => .inl h.2.2
  exact ⟨rfl, plot, s⟩

theorem insert_node {base : Nat} (h : nodes m 16 (.loc c i) = some ns) (keys : ∀ b ∈ ns, Has m (.dyn b) 32 (leBytes 8 (key b)))
    (plot : Blk m (.dyn b) .new 16 48) (hk : Has m (.dyn b) 32 (leBytes 8 k)) (low : rank c < base ∧ ∀ a ∈ ns, a < base)
    (hb : (base : Int) ≤ rank (.dyn b)) (hs : ns = l1 ++ l2) (ho : ∀ b, o = some b → b ∈ ns)
    (slot : Slot m (.loc c (i + 8)) (!x.isNull || o.isNone || o.any fun a => BitVec.ult k (key a)) l1 l2 (startOr (.loc c (i + 8)) o)) :
    wp (M_insert_node_745a3c38.run (.loc c i) x (startOr (.loc c (i + 8)) o) (start b))
      (fun y m' => y = start b ∧ Blk m' (.dyn b) .new 16 48 ∧ Same (fun d _ => (base : Int) ≤ rank d ∧ d ≠ .dyn b) m m') E m := by
  subst hs
  unfold M_insert_node_745a3c38.run
  rw [wp_withFrame]
  have hl := plot.rank
  cxx_step wp_alloca with rv m1 e1 bv s1
  have fin : ∀ {m' : Mem} {left : Bool}, Slot m (.loc c (i + 8)) left l1 l2 (startOr (.loc c (i + 8)) o) → Quiet m m' →
      Blk m' rv .stack 8 8 →
      wp (M_insert_node_745a3c38.at_lor_end (.loc c i) (start b) (startOr (.loc c (i + 8)) o) (.loc rv 0) left)
        (fun y m' => y = start b ∧ Blk (m'.popFrame m.dyn.size) (.dyn b) .new 16 48 ∧
          Same (fun d _ => (base : Int) ≤ rank d ∧ d ≠ .dyn b) m (m'.popFrame m.dyn.size)) (E.pop m.dyn.size) m' := by
    intro m' left sl q bv
    refine wp_imp (insert_here (nodes_quiet h q) (plot.same q) (slot_quiet sl q) bv low hb (ne_of_rank (by omega))) ?_
    rintro y m2 ⟨rfl, hn, s2⟩
    have s : Same (fun d _ => (base : Int) ≤ rank d ∧ d ≠ .dyn b) m m2 :=
      q.trans s2 (fun _ _ _ _ => trivial) fun d _ hd h => ⟨h.1, h.2, ne_of_rank (by omega)⟩
    exact ⟨rfl, hn.pop, s.pop⟩
  refine wp_if (fun e => ?_) (fun e => ?_)
  · rw [e, Bool.true_or, Bool.true_or] at slot
    exact fin slot s1 bv
  · rw [Bool.eq_false_iff.2 e, Bool.false_or] at slot
    cxx_step wp_imp (header' (nodes_quiet h s1)) with y _ ⟨rfl, rfl⟩
    cases o with
    | none =>
      cxx_step CxxProof.wp_ptrEq
      refine wp_if (fun _ => ?_) (fun e => absurd (by simp) e)
      exact fin (left := true) slot s1 bv
    | some a =>
      have ha : Blk m (.dyn a) .new 16 48 := node_block h (ho a rfl)
      cxx_step wp_node_end (nodes_quiet h s1) (ho a rfl)
      refine wp_if (fun e => nomatch e) fun _ => ?_
      cxx_step wp_imp (key_in (plot.same s1)) with w m2 ⟨rfl, s2⟩
      cxx_keep s2 at bv
      have q : Quiet m m2 := quiet_then s1 s2
      cxx_step wp_imp (key_ok (ha.same q)) with w m3 ⟨rfl, s3⟩
      cxx_keep s3 at bv
      have q : Quiet m m3 := quiet_then q s3
      cxx_step wp_checkRef
      cxx_step wp_checkRef
      cxx_step wp_imp (less_known (plot.same q) (ha.same q) (hk.same q) ((keys a (ho a rfl)).same q) (by decide) (by decide)) with
        t _ ⟨rfl, rfl⟩
      exact fin slot q bv

theorem insert_ok {base : Nat} (h : nodes m 16 (.loc c i) = some ns) (keys : ∀ b ∈ ns, Has m (.dyn b) 32 (leBytes 8 (key b)))
    (plot : Blk m (.dyn b) .new 16 48) (hk : Has m (.dyn b) 32 (leBytes 8 k)) (low : rank c < base ∧ ∀ a ∈ ns, a < base)
    (hb : (base : Int) ≤ rank (.dyn b)) (hs : ns = l1 ++ l2) (ho : ∀ b, o = some b → b ∈ ns)
    (slot : Slot m (.loc c (i + 8)) (!x.isNull || o.isNone || o.any fun a => BitVec.ult k (key a)) l1 l2 (startOr (.loc c (i + 8)) o))
    (hz : Blk m rz .stack 8 16) (v0 : Has m rz 0 (ptrBytes (.loc c i))) (v8 : Has m rz 8 (ptrBytes (start b)))
    (hzb : (base : Int) ≤ rank rz) (ne : rz ≠ .dyn b) :
    wp (M_insert_621deb57.run (.loc rz 0) x (startOr (.loc c (i + 8)) o))
      (fun y m' => y = start b ∧ Blk m' (.dyn b) .new 16 48 ∧ Has m' rz 8 (ptrBytes .null) ∧
        Same (fun d j => (base : Int) ≤ rank d ∧ d ≠ .dyn b ∧ outside rz 8 8 d j) m m') E m := by
  unfold M_insert_621deb57.run
  rw [wp_withFrame]
  have hl := plot.rank
  have hl' := hz.rank
  cxx_step wp_alloca with rv m1 e1 bv s1
  cxx_step wp_alloca with rp m2 e2 bp s2
  cxx_keep s2 at bv
  cxx_step wp_storePtr bp with m3 v3 s3
  cxx_keep s3 at bv bp
  cxx_step wp_ptrIndex
  cxx_step wp_storePtr bp with m4 v4 s4
  cxx_keep s4 at bv bp v3
  have q : Quiet m m4 := quiet_then (quiet_then (quiet_then s1 s2) s3) s4
  replace hz := hz.same q
  cxx_step wp_loadPtr hz (v0.same q)
  cxx_step wp_loadPtr bp v3
  cxx_step wp_ptrIndex
  cxx_step wp_loadPtr bp v4
  cxx_step wp_ptrIndex
  cxx_step wp_loadPtr hz (v8.same q)
  cxx_step wp_checkRef
  cxx_step wp_imp (insert_node (nodes_quiet h q) (fun a ha => (keys a ha).same q) (plot.same q) (hk.same q) low hb hs ho
    (slot_quiet slot q)) with y m5 ⟨rfl, hn, s5⟩
  replace bv := bv.same s5 ⟨by omega, ne_of_rank (by omega)⟩
  replace hz := hz.same s5 ⟨hzb, ne⟩
  cxx_step wp_storePtr bv with m6 v6 s6
  cxx_keep s6 at bv hn hz
  cxx_step wp_ptrIndex
  cxx_step wp_storePtr hz with m7 v7 s7
  cxx_keep s7 at bv v6 hn
  cxx_step wp_loadPtr bv v6
  have s : Same (fun d j => (base : Int) ≤ rank d ∧ d ≠ .dyn b ∧ outside rz 8 8 d j) m m5 :=
    q.trans s5 (fun _ _ _ _ => trivial) fun _ _ _ h => ⟨h.1, h.2.1⟩
  have s : Same (fun d j => (base : Int) ≤ rank d ∧ d ≠ .dyn b ∧ outside rz 8 8 d j) m m6 :=
    s.trans s6 (fun _ _ _ h => h) fun d _ hd _ => .inl (ne_of_rank (by omega))
  have s : Same (fun d j => (base : Int) ≤ rank d ∧ d ≠ .dyn b ∧ outside rz 8 8 d j) m m7 :=
    s.trans s7 (fun _ _ _ h => h) fun _ _ _ h => h.2.2
  exact ⟨rfl, hn.pop, v7.pop, s.pop⟩

/-! ### The guard of the new node (`_Auto_node`) -/

theorem drop_none (hz : Blk m rz .stack 8 16) (v : Has m rz 8 (ptrBytes .null)) :
    wp (Auto_node_5a7a4328.run (.loc rz 0)) (fun _ m' => m' = m) E m := by
  unfold Auto_node_5a7a4328.run
  cxx_step wp_ptrIndex
  cxx_step wp_loadPtr hz v
  refine wp_if (fun e => nomatch e) fun _ => ?_
  exact rfl

theorem drop_some (hz : Blk m rz .stack 8 16) (v0 : Has m rz 0 (ptrBytes (.loc c i))) (v8 : Has m rz 8 (ptrBytes (start b)))
    (hn : Blk m (.dyn b) .new 16 48) : wp (Auto_node_5a7a4328.run (.loc rz 0)) (fun _ m' => Same (fun d _ => d ≠ .dyn b) m m') E m := by
  unfold Auto_node_5a7a4328.run
  cxx_step wp_ptrIndex
  cxx_step wp_loadPtr hz v8
  refine wp_if (fun _ => ?_) (fun e => absurd rfl e)
  cxx_step wp_loadPtr hz v0
  cxx_step wp_ptrIndex
  cxx_step wp_loadPtr hz v8
  cxx_step wp_checkRef
  cxx_step wp_imp (drop_node hn) with - m1 s1
  exact s1

theorem node_key (hz : Blk m rz .stack 8 16) (v8 : Has m rz 8 (ptrBytes (start b))) (hn : Blk m (.dyn b) .new 16 48) :
    wp (M_key_8705dc7b.run (.loc rz 0)) (fun x m' => x = .loc (.dyn b) 32 ∧ Quiet m m') E m := by
  unfold M_key_8705dc7b.run
  cxx_step wp_ptrIndex
  cxx_step wp_loadPtr hz v8
  cxx_step wp_imp (key_in hn) with w m1 ⟨rfl, s1⟩
  cxx_step wp_checkRef
  exact ⟨rfl, s1⟩

theorem auto_ok (t : ∀ p m', E.threw p m') (hz : Blk m rz .stack 8 16) (ha : Blk m ra .stack 8 8)
    (va : Has m ra 0 (ptrBytes (.loc r 0))) (hr : Blk m r .stack 8 8) (hk : Has m r 0 (leBytes 8 k)) (ne : ra ≠ rz) (ne' : r ≠ rz) :
    wp (Auto_node_const_std_piecewise_construct_t_std_tuple_const_unsigned_long_std_tuple_befd05c1.runWithin
        (.loc rz 0) (.loc c i) x (.loc ra 0) y none)
      (fun _ m' => ∃ b, (m.dyn.size : Int) ≤ rank (.dyn b) ∧ Blk m' (.dyn b) .new 16 48 ∧ Has m' (.dyn b) 32 (leBytes 8 k) ∧
        Blk m' rz .stack 8 16 ∧ Has m' rz 0 (ptrBytes (.loc c i)) ∧ Has m' rz 8 (ptrBytes (start b)) ∧ Same (fun d _ => d ≠ rz) m m') E m := by
  unfold Auto_node_const_std_piecewise_construct_t_std_tuple_const_unsigned_long_std_tuple_befd05c1.runWithin
  have hl := hz.rank
  cxx_step wp_storePtr hz with m1 v0 s1
  cxx_keep s1 at hz ha va hr hk
  cxx_step wp_ptrAdd hz
  cxx_step wp_imp (create_ok t ha va hr hk) with z m2 ⟨b, rfl, hb, hn, v, s2⟩
  cxx_keep s2 at hz v0
  cxx_step wp_storePtr hz with m3 v8 s3
  cxx_keep s3 at hz hn v v0
  have s : Same (fun d _ => d ≠ rz) m m1 := s1.mono fun _ _ _ h => .inl h
  have s : Same (fun d _ => d ≠ rz) m m2 := s.trans s2 (fun _ _ _ h => h) fun _ _ _ _ => trivial
  have s : Same (fun d _ => d ≠ rz) m m3 := s.trans s3 (fun _ _ _ h => h) fun _ _ _ h => .inl h
  exact ⟨b, by omega, hn, v, hz, v0, v8, s⟩

end Put
