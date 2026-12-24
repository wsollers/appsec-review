import AppsecReviewProof.MapChange
import Model.src_t_cpp.put_924d9c42

/-! Where a key belongs in a map, for `MapInsert`. -/
namespace Put
open CxxModel CxxProof CxxMaps Model.src_t_cpp Shared

variable {m m' : Mem} {E : Ends} {c r ra rz : BlockId} {i : Int} {ns l1 l2 : List Nat} {x y z hdr : Ptr} {b fuel : Nat} {A A' n n' : Nat} {K K' : Kind}
  {key : Nat → BitVec 64} {k v : BitVec 64} {o : Option Nat}

/-! ### Small functions -/

theorem leftmost (h : nodes m 16 (.loc c i) = some ns) : wp (M_leftmost_455beb04.run (.loc c i))
    (fun x m' => x = .loc c (i + 24) ∧ m' = m) E m := by
  obtain ⟨_, _, _, _, _, e, hc, h0, h1, _⟩ := map_block h
  cases e
  unfold M_leftmost_455beb04.run
  cxx_step wp_ptrAdd hc
  cxx_step wp_ptrAdd hc
  exact ⟨by rw [Int.add_assoc]; rfl, rfl⟩

theorem rightmost (h : nodes m 16 (.loc c i) = some ns) : wp (M_rightmost_6b827af9.run (.loc c i))
    (fun x m' => x = .loc c (i + 32) ∧ m' = m) E m := by
  obtain ⟨_, _, _, _, _, e, hc, h0, h1, _⟩ := map_block h
  cases e
  unfold M_rightmost_6b827af9.run
  cxx_step wp_ptrAdd hc
  cxx_step wp_ptrAdd hc
  exact ⟨by rw [Int.add_assoc]; rfl, rfl⟩

theorem size_ok (h : nodes m 16 (.loc c i) = some ns) : wp (size_07bfac17.run (.loc c i))
    (fun x m' => x = BitVec.ofNat 64 ns.length ∧ m' = m) E m := by
  obtain ⟨_, _, _, _, _, e, hc, h0, h1, _⟩ := map_block h
  cases e
  unfold size_07bfac17.run
  cxx_step wp_ptrIndex
  cxx_step wp_ptrField
  cxx_step wp_count h
  exact ⟨rfl, rfl⟩

theorem begin' (h : nodes m 16 (.loc c i) = some ns) : wp (begin_645eba23.run (.loc c i))
    (fun x m' => x = startOr (.loc c (i + 8)) ns.head? ∧ Quiet m m') E m := by
  obtain ⟨_, _, _, _, _, e, hc, h0, h1, _⟩ := map_block h
  cases e
  unfold begin_645eba23.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r m1 hr hb s1
  cxx_step wp_ptrIndex
  cxx_step wp_ptrField
  cxx_step wp_first (nodes_quiet h s1)
  cxx_step wp_imp (make' hb) with - m2 ⟨v, s2⟩
  cxx_keep s2 at hb
  cxx_step wp_loadPtr hb v
  have q : Quiet m m2 := quiet_then s1 s2
  exact ⟨rfl, q.pop⟩

theorem cast_ok (hb : Blk m r .stack 8 8) (v : Has m r 0 (ptrBytes x)) : wp (M_const_cast_bdae76c9.run (.loc r 0))
    (fun y m' => y = x ∧ Quiet m m') E m := by
  unfold M_const_cast_bdae76c9.run
  rw [wp_withFrame]
  have hlt := hb.rank
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_step wp_loadPtr (hb.same s1) (v.same s1)
  cxx_step wp_imp (make' b1) with - m2 ⟨v, s2⟩
  cxx_keep s2 at b1
  cxx_step wp_loadPtr b1 v
  have q : Quiet m m2 := quiet_then s1 s2
  exact ⟨rfl, q.pop⟩

/-- `--it` -/
theorem back_ok {a b j : Nat} (h : nodes m 16 (.loc c i) = some ns) (ha : ns[j]? = some a) (hb : ns[j + 1]? = some b)
    (hr : Blk m r .stack 8 8) (v : Has m r 0 (ptrBytes (start b))) : wp (operator_246bc81d.run (.loc r 0))
      (fun x m' => x = .loc r 0 ∧ Has m' r 0 (ptrBytes (start a)) ∧ Same (outside r 0 8) m m') E m := by
  unfold operator_246bc81d.run
  cxx_step wp_loadPtr hr v
  cxx_step wp_checkPrevious h ha hb
  cxx_step wp_decrement h ha hb
  cxx_step wp_storePtr hr with m1 v1 s1
  exact ⟨rfl, v1, s1⟩

/-! ### `lower_bound` -/

theorem lower_in (h : nodes m 16 (.loc c i) = some ns) (vals : ∀ b ∈ ns, Nums m (.dyn b) 32 16) (hr : Blk m r .stack 8 8)
    (key : Nums m r 0 8) (hf : ns.length < fuel) : wp (lower_bound_12808be5.run fuel (.loc c i) (.loc r 0))
      (fun y m' => (∃ o, y = startOr (.loc c (i + 8)) o ∧ ∀ b, o = some b → b ∈ ns) ∧ Quiet m m') E m := by
  unfold lower_bound_12808be5.run
  rw [wp_withFrame]
  have hlt := hr.rank
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  obtain ⟨x0, hp, hx⟩ := root_sub (nodes_quiet h s1)
  cxx_step wp_imp (root' (nodes_quiet h s1) hp) with y _ ⟨rfl, rfl⟩
  cxx_step wp_imp (header' (nodes_quiet h s1)) with y _ ⟨rfl, rfl⟩
  cxx_step wp_imp (lower_search (fun b hb => (vals b hb).same s1) hx (hr.same s1) (key.same s1) hf) with y m2 ⟨hy, s2⟩
  cxx_keep s2 at b1
  cxx_step wp_storePtr b1 with m3 v1 s3
  cxx_keep s3 at b1
  cxx_step wp_loadPtr b1 v1
  have q : Quiet m m3 := quiet_then (quiet_then s1 s2) s3
  exact ⟨hy, q.pop⟩

theorem lower_ok (h : nodes m 16 (.loc c i) = some ns) (vals : ∀ b ∈ ns, Nums m (.dyn b) 32 16) (hr : Blk m r .stack 8 8)
    (key : Nums m r 0 8) (hf : ns.length < fuel) : wp (lower_bound_9ba7302c.run fuel (.loc c i) (.loc r 0))
      (fun y m' => (∃ o, y = startOr (.loc c (i + 8)) o ∧ ∀ b, o = some b → b ∈ ns) ∧ Quiet m m') E m := by
  unfold lower_bound_9ba7302c.run
  rw [wp_withFrame]
  have hlt := hr.rank
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_step wp_imp (lower_in (nodes_quiet h s1) (fun b hb => (vals b hb).same s1) (hr.same s1) (key.same s1) hf) with y m2 ⟨hy, s2⟩
  cxx_keep s2 at b1
  cxx_step wp_storePtr b1 with m3 v1 s3
  cxx_keep s3 at b1
  cxx_step wp_loadPtr b1 v1
  have q : Quiet m m3 := quiet_then (quiet_then s1 s2) s3
  exact ⟨hy, q.pop⟩

/-! ### Pairs of pointers -/

/-- `p` holds `u`, also after the first half of the pair `r` is written. -/
def Reads (m : Mem) (r : BlockId) (p u : Ptr) : Prop :=
  ∀ m', Same (outside r 0 8) m m' → ∀ {s : Site} {Q : Ptr → Mem → Prop} {E : Ends}, Q u m' → wp (loadPtr p 8 s) Q E m'

theorem reads_local {d : BlockId} {j : Int} {u : Ptr} (hd : Blk m d K A n) (v : Has m d j (ptrBytes u)) (ne : d ≠ r := by cxx_side)
    (ha : A % 8 = 0 ∧ j % 8 = 0 := by cxx_side) : Reads m r (.loc d j) u := fun _ s _ _ _ q =>
  wp_loadPtr (hd.same s (.inl ne)) (v.same s fun _ _ _ => .inl ne) q rfl (.inr ha)

theorem reads_last {m0 : Mem} (h : nodes m0 16 (.loc c i) = some ns) (q : Quiet m0 m) (hr : m0.dyn.size ≤ rank r) :
    Reads m r (.loc c (i + 32)) (startOr (.loc c (i + 8)) ns.getLast?) := fun m' s _ _ _ q' =>
  wp_last (nodes_quiet h (m' := m') (quiet_then q s)) q'

theorem reads_first {m0 : Mem} (h : nodes m0 16 (.loc c i) = some ns) (q : Quiet m0 m) (hr : m0.dyn.size ≤ rank r) :
    Reads m r (.loc c (i + 24)) (startOr (.loc c (i + 8)) ns.head?) := fun m' s _ _ _ q' =>
  wp_first (nodes_quiet h (m' := m') (quiet_then q s)) q'

section
variable {p p' u w : Ptr}

theorem pair_1 (hr : Blk m r .stack 8 16) (h1 : Reads m r p u) (h2 : Reads m r p' w) :
    wp (pair_std__Rb_tree_node_base_std__Rb_tree_node_base_true_0ff5dafa.run (.loc r 0) p p')
      (fun _ m' => Has m' r 0 (ptrBytes u) ∧ Has m' r 8 (ptrBytes w) ∧ Same (outside r 0 16) m m') E m := by
  unfold pair_std__Rb_tree_node_base_std__Rb_tree_node_base_true_0ff5dafa.run
  cxx_step h1 m (Same.refl _ _)
  cxx_step wp_storePtr hr with m1 v1 s1
  cxx_keep s1 at hr
  cxx_step wp_ptrIndex
  cxx_step h2 m1 s1
  cxx_step wp_storePtr hr with m2 v2 s2
  cxx_keep s2 at v1
  exact ⟨v1, v2, s1.trans s2⟩

theorem pair_2 (hr : Blk m r .stack 8 16) (h1 : Reads m r p u) (h2 : Reads m r p' w) :
    wp (pair_std__Rb_tree_node_base_std__Rb_tree_node_base_true_001ec763.run (.loc r 0) p p')
      (fun _ m' => Has m' r 0 (ptrBytes u) ∧ Has m' r 8 (ptrBytes w) ∧ Same (outside r 0 16) m m') E m := by
  unfold pair_std__Rb_tree_node_base_std__Rb_tree_node_base_true_001ec763.run
  cxx_step h1 m (Same.refl _ _)
  cxx_step wp_storePtr hr with m1 v1 s1
  cxx_keep s1 at hr
  cxx_step wp_ptrIndex
  cxx_step h2 m1 s1
  cxx_step wp_storePtr hr with m2 v2 s2
  cxx_keep s2 at v1
  exact ⟨v1, v2, s1.trans s2⟩

theorem pair_3 (hr : Blk m r .stack 8 16) (h1 : Reads m r p u) (h2 : Reads m r p' w) :
    wp (pair_std__Rb_tree_node_std_pair_const_unsigned_long_unsigned_long_std__Rb_tree_node_base_true_e5d0b240.run (.loc r 0) p p')
      (fun _ m' => Has m' r 0 (ptrBytes u) ∧ Has m' r 8 (ptrBytes w) ∧ Same (outside r 0 16) m m') E m := by
  unfold pair_std__Rb_tree_node_std_pair_const_unsigned_long_unsigned_long_std__Rb_tree_node_base_true_e5d0b240.run
  cxx_step h1 m (Same.refl _ _)
  cxx_step wp_storePtr hr with m1 v1 s1
  cxx_keep s1 at hr
  cxx_step wp_ptrIndex
  cxx_step h2 m1 s1
  cxx_step wp_storePtr hr with m2 v2 s2
  cxx_keep s2 at v1
  exact ⟨v1, v2, s1.trans s2⟩

end

/-! ### The place for a new key -/

/-- Where the search has come to: the free side of a node, or an empty container. -/
def Edge (m : Mem) (key : Nat → BitVec 64) (k : BitVec 64) (x : Ptr) (left : Bool) (l1 l2 : List Nat) (o : Option Nat) : Prop :=
  (left = true ∧ o = none ∧ l1 = [] ∧ l2 = []) ∨
  (left = true ∧ ∃ b l, o = some b ∧ l2 = b :: l ∧ CxxObjects.pointer m (.loc (.dyn b) 16) = some x ∧ BitVec.ult k (key b) = true) ∨
  (left = false ∧ ∃ l b, o = some b ∧ l1 = l ++ [b] ∧ CxxObjects.pointer m (.loc (.dyn b) 24) = some x ∧ BitVec.ult k (key b) = false)

/-- What both functions for a position return: an entry that has the key, or a free place and the side `_M_insert_node` computes for it. -/
def Place (m : Mem) (hdr : Ptr) (ns : List Nat) (key : Nat → BitVec 64) (k : BitVec 64) (y : Ptr × Ptr) : Prop :=
  (∃ b ∈ ns, y = (start b, .null)) ∨
  ∃ x o l1 l2, y = (x, startOr hdr o) ∧ ns = l1 ++ l2 ∧ (∀ b, o = some b → b ∈ ns) ∧
    Slot m hdr (!x.isNull || o.isNone || o.any fun b => BitVec.ult k (key b)) l1 l2 (startOr hdr o)

variable {hdr q : Ptr} {left : Bool} {l1 l2 xs : List Nat} {o : Option Nat}

theorem slot_quiet {m' : Mem} (h : Slot m hdr left l1 l2 q) (s : Quiet m m') : Slot m' hdr left l1 l2 q := by
  rcases h with ⟨e, pre, a, e1, rfl, p⟩ | ⟨e, a, post, e1, rfl, p⟩ | h
  · exact .inl ⟨e, pre, a, e1, rfl, pointer_quiet p s⟩
  · exact .inr (.inl ⟨e, a, post, e1, rfl, pointer_quiet p s⟩)
  · exact .inr (.inr h)

theorem edge_mem (e : Edge m key k x left l1 l2 o) (hs : ns = l1 ++ xs ++ l2) : ∀ b, o = some b → b ∈ ns := by
  rintro b rfl
  rcases e with ⟨_, e, _⟩ | ⟨_, _, _, e, rfl, _⟩ | ⟨_, _, _, e, rfl, _⟩ <;> cases e <;> simp [hs]

theorem edge_place (e : Edge m key k .null left l1 l2 o) (hs : ns = l1 ++ l2) : Place m hdr ns key k (.null, startOr hdr o) := by
  refine .inr ⟨.null, o, l1, l2, rfl, hs, edge_mem (xs := []) e (by simp [hs]), ?_⟩
  rcases e with ⟨_, rfl, rfl, rfl⟩ | ⟨_, b, l, rfl, rfl, free, lt⟩ | ⟨_, l, b, rfl, rfl, free, lt⟩
  · exact slot_empty
  · have e : (!Ptr.isNull .null || (some b).isNone || (some b).any fun b => BitVec.ult k (key b)) = true := by simp [lt, Ptr.isNull]
    rw [e]
    exact slot_left free
  · have e : (!Ptr.isNull .null || (some b).isNone || (some b).any fun b => BitVec.ult k (key b)) = false := by simp [lt, Ptr.isNull]
    rw [e]
    exact slot_right free

set_option maxHeartbeats 1600000 in
theorem unique_ok {j : Int} (h : nodes m 16 (.loc c i) = some ns) (keys : ∀ b ∈ ns, Has m (.dyn b) 32 (leBytes 8 (key b)))
    (hr : Blk m r K A n) (hj : A % 8 = 0 ∧ j % 8 = 0) (hk : Has m r j (leBytes 8 k)) (hf : ns.length < fuel) :
    wp (M_get_insert_unique_pos_e5848548.run fuel (.loc c i) (.loc r j))
      (fun y m' => Place m (.loc c (i + 8)) ns key k y ∧ Quiet m m') E m := by
  unfold M_get_insert_unique_pos_e5848548.run
  rw [wp_withFrame]
  have hlt := hr.rank
  cxx_step wp_alloca with rv m1 ev bv s1
  cxx_step wp_alloca with rx m2 ex bx s2
  cxx_keep s2 at bv
  cxx_step wp_alloca with ry m3 ey bz s3
  cxx_keep s3 at bv bx
  cxx_step wp_alloca with rj m4 ej bj s4
  cxx_keep s4 at bv bx bz
  cxx_step wp_alloca with r1 m5 e1 b1 s5
  cxx_keep s5 at bv bx bz bj
  cxx_step wp_alloca with r2 m6 e2 b2 s6
  cxx_keep s6 at bv bx bz bj b1
  cxx_step wp_lifetimeStart bx.local with m7 bx s7
  cxx_keep s7 at bv bz bj b1 b2
  have q : Quiet m m7 := quiet_then (quiet_then (quiet_then (quiet_then (quiet_then (quiet_then s1 s2) s3) s4) s5) s6) s7
  obtain ⟨x0, hp, hx⟩ := root_sub h
  cxx_step wp_imp (root' (nodes_quiet h q) (pointer_quiet hp q)) with y _ ⟨rfl, rfl⟩
  cxx_step wp_storePtr bx with m8 vx s8
  cxx_keep s8 at bv bx bz bj b1 b2
  cxx_step wp_lifetimeStart bz.local with m9 bz s9
  cxx_keep s9 at bv bx bj b1 b2 vx
  have q : Quiet m m9 := quiet_then (quiet_then q s8) s9
  cxx_step wp_imp (header' (nodes_quiet h q)) with y _ ⟨rfl, rfl⟩
  cxx_step wp_storePtr bz with m10 vy s10
  cxx_keep s10 at bv bx bz bj b1 b2 vx
  have q : Quiet m m10 := quiet_then q s10
  have out : ∀ {m'} {a : Ptr × Ptr}, Place m (.loc c (i + 8)) ns key k a → Quiet m m' → Blk m' rv .stack 8 16 →
      Blk m' rx .stack 8 8 → Blk m' ry .stack 8 8 → Blk m' rj .stack 8 8 → Has m' rv 0 (ptrBytes a.1) → Has m' rv 8 (ptrBytes a.2) →
      wp (M_get_insert_unique_pos_e5848548.at_cleanup (.loc rj 0) (.loc ry 0) (.loc rx 0) (.loc rv 0))
        (fun y m' => Place m (.loc c (i + 8)) ns key k y ∧ Quiet m (m'.popFrame m.dyn.size)) (E.pop m.dyn.size) m' := by
    intro m' a ha q bv bx bz bj v1 v2
    unfold M_get_insert_unique_pos_e5848548.at_cleanup
    cxx_step wp_lifetimeEnd bj.local with m2 _ s2
    cxx_keep s2 at bv bx bz v1 v2
    cxx_step wp_lifetimeEnd bz.local with m3 _ s3
    cxx_keep s3 at bv bx v1 v2
    cxx_step wp_lifetimeEnd bx.local with m4 _ s4
    cxx_keep s4 at bv v1 v2
    cxx_step wp_loadPtr bv v1
    cxx_step wp_ptrIndex
    cxx_step wp_loadPtr bv v2
    have q : Quiet m m4 := quiet_then (quiet_then (quiet_then q s2) s3) s4
    exact ⟨ha, q.pop⟩
  have last : ∀ {m'} {a : Nat} {left : Bool} {l1 l2 : List Nat} {o : Option Nat}, a ∈ ns → Edge m key k .null left l1 l2 o →
      ns = l1 ++ l2 → Quiet m m' → Blk m' rv .stack 8 16 → Blk m' rx .stack 8 8 → Blk m' ry .stack 8 8 → Blk m' rj .stack 8 8 →
      Blk m' r2 .stack 8 8 → Has m' rx 0 (ptrBytes .null) → Has m' ry 0 (ptrBytes (startOr (.loc c (i + 8)) o)) →
      Has m' rj 0 (ptrBytes (start a)) →
      wp (M_get_insert_unique_pos_e5848548.at_if_end14 (.loc rj 0) (.loc c i) (.loc r j) (.loc rv 0) (.loc rx 0) (.loc ry 0) (.loc r2 0))
        (fun y m' => Place m (.loc c (i + 8)) ns key k y ∧ Quiet m (m'.popFrame m.dyn.size)) (E.pop m.dyn.size) m' := by
    intro m' a left l1 l2 o ha edge hs q bv bx bz bj b2 vx vy vj
    unfold M_get_insert_unique_pos_e5848548.at_if_end14
    cxx_step wp_loadPtr bj vj
    cxx_step wp_imp (key_ok (node_block (nodes_quiet h q) ha)) with w m1 ⟨rfl, s1⟩
    cxx_keep s1 at bv bx bz bj b2 vx vy vj
    have q : Quiet m m1 := quiet_then q s1
    have hn : Blk m1 (.dyn a) .new 16 48 := node_block (nodes_quiet h q) ha
    cxx_step wp_checkRef
    cxx_step wp_imp (less_known hn (hr.same q) ((keys a ha).same q) (hk.same q) (by decide) hj) with t _ ⟨rfl, rfl⟩
    refine wp_if (fun _ => ?_) fun _ => ?_
    · cxx_step wp_imp (pair_3 bv (reads_local bx vx) (reads_local bz vy)) with - m2 ⟨v1, v2, s2⟩
      cxx_keep s2 at bv bx bz bj
      exact out (edge_place edge hs) (quiet_then q s2) bv bx bz bj v1 v2
    · cxx_step wp_lifetimeStart b2.local with m2 b2 s2
      cxx_keep s2 at bv bx bz bj vj
      cxx_step wp_storePtr b2 with m3 v2 s3
      cxx_keep s3 at bv bx bz bj b2 vj
      cxx_step wp_imp (pair_1 bv (reads_local bj vj) (reads_local b2 v2)) with - m4 ⟨v1, v2, s4⟩
      cxx_keep s4 at bv bx bz bj b2
      cxx_step wp_lifetimeEnd b2.local with m5 _ s5
      cxx_keep s5 at bv bx bz bj v1 v2
      have q : Quiet m m5 := quiet_then (quiet_then (quiet_then (quiet_then q s2) s3) s4) s5
      exact out (.inl ⟨a, ha, rfl⟩) q bv bx bz bj v1 v2
  refine wp_loop (fun t (comp : BitVec 8) m' => ∃ x left l1 xs l2 o, t = xs.length ∧ comp = b2i 8 left ∧ ns = l1 ++ xs ++ l2 ∧
    Sub m 16 x xs ∧ Edge m key k x left l1 l2 o ∧ Quiet m m' ∧ Blk m' rv .stack 8 16 ∧ Blk m' rx .stack 8 8 ∧ Blk m' ry .stack 8 8 ∧
    Blk m' rj .stack 8 8 ∧ Blk m' r1 .stack 8 8 ∧ Blk m' r2 .stack 8 8 ∧ Has m' rx 0 (ptrBytes x) ∧
    Has m' ry 0 (ptrBytes (startOr (.loc c (i + 8)) o)))
    ?_ _ ns.length _ _ ?_ hf
  · rintro _ next comp m' ⟨x, left, l1, xs, l2, o, rfl, rfl, hs, hx, edge, q, bv, bx, bz, bj, b1, b2, vx, vy⟩ ih
    have ho := edge_mem edge hs
    unfold M_get_insert_unique_pos_e5848548.loop_while_cond
    dsimp only
    cxx_step wp_loadPtr bx vx
    rcases hx.cases with ⟨rfl, rfl⟩ | ⟨b, l, r', ls, rs, rfl, rfl, hn, hl, hr', sl, sr⟩
    · refine wp_if (fun e => nomatch e) fun _ => ?_
      rw [List.append_nil] at hs
      cxx_step wp_lifetimeStart bj.local with m1 bj s1
      cxx_keep s1 at bv bx bz b1 b2 vx vy
      cxx_step wp_loadPtr bz vy
      cxx_step wp_imp (make' bj) with - m2 ⟨vj, s2⟩
      cxx_keep s2 at bv bx bz bj b1 b2 vx vy
      have q : Quiet m m2 := quiet_then (quiet_then q s1) s2
      cases left with
      | false =>
        refine wp_if (fun _ => ?_) (fun e => absurd (by decide) e)
        refine wp_if (fun e => absurd e (by decide)) fun _ => ?_
        rcases edge with ⟨e, _⟩ | ⟨e, _⟩ | ⟨_, l, b, rfl, rfl, free, lt⟩
        · cases e
        · cases e
        · exact last (ho b rfl) (.inr (.inr ⟨rfl, l, b, rfl, rfl, free, lt⟩)) hs q bv bx bz bj b2 vx vy vj
      | true =>
        refine wp_if (fun _ => ?_) (fun e => absurd (by decide) e)
        refine wp_if (fun _ => ?_) (fun e => absurd (by decide) e)
        cxx_step wp_lifetimeStart b1.local with m3 b1 s3
        cxx_keep s3 at bv bx bz bj b2 vx vy vj
        have q : Quiet m m3 := quiet_then q s3
        cxx_step wp_imp (begin' (nodes_quiet h q)) with y m4 ⟨rfl, s4⟩
        cxx_keep s4 at bv bx bz bj b1 b2 vx vy vj
        cxx_step wp_storePtr b1 with m5 v1 s5
        cxx_keep s5 at bv bx bz bj b1 b2 vx vy vj
        have q : Quiet m m5 := quiet_then (quiet_then q s4) s5
        cxx_step wp_imp (same_ok (nodes_quiet h q) ho (fun b => List.mem_of_mem_head?) bj b1 vj v1) with t _ ⟨rfl, rfl⟩
        cxx_step wp_lifetimeEnd b1.local with m6 _ s6
        cxx_keep s6 at bv bx bz bj b2 vx vy vj
        have q : Quiet m m6 := quiet_then q s6
        refine wp_if (fun _ => ?_) fun e => ?_
        · cxx_step wp_imp (pair_3 bv (reads_local bx vx) (reads_local bz vy)) with - m7 ⟨v1, v2, s7⟩
          cxx_keep s7 at bv bx bz bj
          exact out (edge_place edge hs) (quiet_then q s7) bv bx bz bj v1 v2
        · rcases edge with ⟨_, rfl, rfl, rfl⟩ | ⟨_, b, l, rfl, rfl, free, lt⟩ | ⟨e, _⟩
          · exact absurd (by simp [hs]) e
          · rcases List.eq_nil_or_concat l1 with rfl | ⟨pre, a, rfl⟩
            · exact absurd (by simp [hs]) e
            · have hs' : ns = pre ++ a :: b :: l := by simp [hs]
              cxx_step wp_imp (back_ok (j := pre.length) (a := a) (nodes_quiet h q) (by simp [hs']) (by simp [hs']) bj vj)
                with x m7 ⟨rfl, vj, s7⟩
              cxx_keep s7 at bv bx bz bj b2 vx vy
              exact last (by simp [hs']) (.inr (.inl ⟨rfl, b, l, rfl, rfl, free, lt⟩)) hs (quiet_then q s7) bv bx bz bj b2 vx vy vj
          · cases e
    · have hn : Blk m (.dyn b) .new 16 48 := hn
      have hm : b ∈ ns := by simp [hs]
      refine wp_if (fun _ => ?_) (fun e => absurd rfl e)
      cxx_step wp_loadPtr bx vx
      cxx_step wp_storePtr bz with m1 vy s1
      cxx_keep s1 at bv bx bz bj b1 b2 vx
      cxx_step wp_loadPtr bx vx
      have q : Quiet m m1 := quiet_then q s1
      cxx_step wp_imp (key_in (hn.same q)) with w m2 ⟨rfl, s2⟩
      cxx_keep s2 at bv bx bz bj b1 b2 vx vy
      have q : Quiet m m2 := quiet_then q s2
      cxx_step wp_checkRef
      cxx_step wp_imp (less_known (hr.same q) (hn.same q) (hk.same q) ((keys b hm).same q) hj (by decide)) with t _ ⟨rfl, rfl⟩
      try dsimp only
      cases ht : BitVec.ult k (key b) with
      | true =>
        refine wp_if (fun _ => ?_) (fun e => absurd (by decide) e)
        refine wp_if (fun _ => ?_) (fun e => absurd (by decide) e)
        cxx_step wp_loadPtr bx vx
        cxx_step left' (hn.same q) (pointer_quiet hl q)
        unfold M_get_insert_unique_pos_e5848548.at_cond_end
        cxx_step wp_storePtr bx with m3 vx s3
        cxx_keep s3 at bv bx bz bj b1 b2 vy
        exact ih _ _ _ (by simp <;> omega) ⟨l, true, l1, ls, b :: (rs ++ l2), some b, rfl, rfl, by simp [hs], sl,
          .inr (.inl ⟨rfl, b, _, rfl, rfl, hl, ht⟩), quiet_then q s3, bv, bx, bz, bj, b1, b2, vx, vy⟩
      | false =>
        refine wp_if (fun _ => ?_) (fun e => absurd (by decide) e)
        refine wp_if (fun e => absurd e (by decide)) fun _ => ?_
        cxx_step wp_loadPtr bx vx
        cxx_step right' (hn.same q) (pointer_quiet hr' q)
        unfold M_get_insert_unique_pos_e5848548.at_cond_end
        cxx_step wp_storePtr bx with m3 vx s3
        cxx_keep s3 at bv bx bz bj b1 b2 vy
        exact ih _ _ _ (by simp <;> omega) ⟨r', false, l1 ++ ls ++ [b], rs, l2, some b, rfl, rfl, by simp [hs], sr,
          .inr (.inr ⟨rfl, l1 ++ ls, b, rfl, rfl, hr', ht⟩), quiet_then q s3, bv, bx, bz, bj, b1, b2, vx, vy⟩
  · exact ⟨_, true, [], ns, [], none, rfl, rfl, by simp, hx, .inl ⟨rfl, rfl, rfl, rfl⟩, q, bv, bx, bz, bj, b1, b2, vx, vy⟩

end Put
