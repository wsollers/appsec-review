import CxxProof.Memory

/-!
Operations on whole ranges: `memcpy`, `memmove`, `memset` and the copy of a struct that is passed by
value. What a range holds after a copy is given as `Moved`.
-/

namespace CxxProof
open CxxModel

variable {m m' : Mem} {b c : BlockId} {o p : Int} {K K' : Kind} {A A' n n' k al : Nat} {xs : List Byte} {E : Ends}

/-- The `k` bytes from offset `o` of `b` on in `m'` are those from offset `p` of `c` on in `m`. -/
structure Moved (m : Mem) (c : BlockId) (p : Int) (m' : Mem) (b : BlockId) (o : Int) (k : Nat) : Prop where
  old : 0 < k → Old m' b
  byte : ∀ i : Nat, i < k → byteAt m' b (o + i) = byteAt m c (p + i)

/-- The copy is initialized where the original is, and holds the same bytes. -/
theorem Moved.nums {p' : Int} {k' : Nat} (h : Moved m c p m' b o k) (hx : Nums m c p' k')
    (e : p ≤ p' ∧ p' + k' ≤ p + k := by cxx_side) : Nums m' b (o + (p' - p)) k' :=
  ⟨fun hl => h.old (by omega), fun i hi => by
    have := h.byte (p' - p + i).toNat (by omega)
    rw [show o + ((p' - p + i).toNat : Int) = o + (p' - p) + i by omega,
      show p + ((p' - p + i).toNat : Int) = p' + i by omega] at this
    rw [this]; exact hx.byte i hi⟩

@[inherit_doc Moved.nums]
theorem Moved.has {p' : Int} (h : Moved m c p m' b o k) (hx : Has m c p' xs)
    (e : p ≤ p' ∧ p' + xs.length ≤ p + k := by cxx_side) : Has m' b (o + (p' - p)) xs :=
  ⟨fun hl => h.old (by omega), fun i hi => by
    have := h.byte (p' - p + i).toNat (by omega)
    rw [show o + ((p' - p + i).toNat : Int) = o + (p' - p) + i by omega,
      show p + ((p' - p + i).toNat : Int) = p' + i by omega] at this
    rw [this]; exact hx.byte i hi⟩

/-! ## Parts of known bytes -/

theorem has_self (h : Old m b) : Has m b o ((List.range k).map fun i : Nat => byteAt m b (o + i)) :=
  ⟨fun _ => h, fun i hi => by
    have hi : i < k := by simpa only [List.length_map, List.length_range] using hi
    rw [List.getD_eq_getElem?_getD, List.getElem?_map, List.getElem?_range hi]; rfl⟩

theorem moved_of (h : Has m' b o ((List.range k).map fun i : Nat => byteAt m c (p + i))) : Moved m c p m' b o k :=
  ⟨fun hk => h.old (by simpa only [List.length_map, List.length_range] using hk), fun i hi => by
    rw [h.byte i (by simpa only [List.length_map, List.length_range] using hi), List.getD_eq_getElem?_getD,
      List.getElem?_map, List.getElem?_range hi]; rfl⟩

/-- A part of known bytes. -/
theorem Has.part (h : Has m b o xs) (i k : Nat) : Has m b (o + i) ((xs.drop i).take k) := by
  refine ⟨fun hl => h.old ?_, fun j hj => ?_⟩
  · simp only [List.length_take, List.length_drop] at hl; omega
  · simp only [List.length_take, List.length_drop] at hj
    rw [show o + (i : Int) + j = o + ((i + j : Nat) : Int) by omega, h.byte _ (by omega)]
    simp only [List.getD_eq_getElem?_getD]
    rw [List.getElem?_take, ite_eq_left (by omega), List.getElem?_drop]

/-- The bytes that `memset` wrote are initialized. -/
theorem Has.nums_fill {u : BitVec 8} (h : Has m b o (List.replicate k (.val u))) : Nums m b o k := by
  have := h.nums_of fun x hx => ⟨u, List.eq_of_mem_replicate hx⟩
  rwa [List.length_replicate] at this

/-- Zeroed bytes hold the number 0. -/
theorem Has.zero {o' : Int} {k' w : Nat} (h : Has m b o (List.replicate k (.val 0#8)))
    (e : o ≤ o' ∧ o' + k' ≤ o + k := by cxx_side) : Has m b o' (leBytes k' (0#w)) := by
  have h' := h.part (o' - o).toNat k'
  rw [List.drop_replicate, List.take_replicate, Nat.min_eq_left (by omega)] at h'
  have hz : List.replicate k' (Byte.val 0#8) = leBytes k' (0#w) := by
    refine List.ext_getElem (by simp [leBytes]) fun i h1 h2 => ?_
    simp [leBytes]
  rw [hz] at h'
  exact h'.at (by omega)

@[inherit_doc Has.zero]
theorem Has.null {o' : Int} (h : Has m b o (List.replicate k (.val 0#8)))
    (e : o ≤ o' ∧ o' + 8 ≤ o + k := by cxx_side) : Has m b o' (ptrBytes .null) := by
  have h' := h.part (o' - o).toNat 8
  rw [List.drop_replicate, List.take_replicate, Nat.min_eq_left (by omega)] at h'
  exact h'.at (by omega)

/-! ## Operations -/

theorem region_ok {lim : Option Nat} (hb : Blk m b K A n) (h : 0 ≤ o ∧ o + k ≤ n)
    (hl : ∀ l, lim = some l → k ≤ l) (hw : w = true → K.writable = true) :
    Libc.region (.loc b o) k lim w s m = .ok () m := by
  have h1 := access_ok (al := 1) hb h (.inl (Nat.le_refl _)) hw
  simp only [Libc.region, Ptr.isNull, h1, Bool.false_eq_true, ite_false]
  split
  · rfl
  · cases lim with
    | none => rfl
    | some l =>
      have := hl l rfl
      have e : (m.strict && decide (k > l)) = false := by cases m.strict <;> simp; omega
      simp only [e, Bool.false_eq_true, ite_false]

theorem wp_transfer {Q} (hd : Blk m b K A n) (hs : Blk m c K' A' n')
    (q : ∀ m', Moved m c p m' b o k → Same (outside b o k) m m' → Q () m')
    (hr : 0 ≤ o ∧ o + k ≤ n) (hr' : 0 ≤ p ∧ p + k ≤ n') (hw : K.writable = true) :
    wp (readBytes (.loc c p) k 1 s >>= fun bs => writeBytes (.loc b o) 1 bs s) Q E m := by
  have hl : ((List.range k).map fun i : Nat => byteAt m c (p + i)).length = k := by simp
  rw [wp_bind]
  refine wp_readBytes hs (has_self hs.old) ?_ ⟨rfl, hl⟩ hr' (.inl (Nat.le_refl _))
  refine wp_writeBytes_ok hd (fun m' h1 h2 => q m' (moved_of h1) (by rwa [hl] at h2)) (by rwa [hl])
    (.inl (Nat.le_refl _)) hw

theorem moved_none (hd : Old m b) (hk : k = 0) : Moved m c p m b o k := ⟨fun _ => hd, fun i hi => by omega⟩

/-- `memcpy` and `memmove`. Only `memcpy` needs `hn`: the ranges do not overlap. -/
theorem wp_memcpy {N : BitVec 64} {dl sl : Option Nat} {Q} (hd : Blk m b K A n) (hs : Blk m c K' A' n')
    (q : ∀ m', Moved m c p m' b o N.toNat → Same (outside b o N.toNat) m m' → Q () m')
    (hr : 0 ≤ o ∧ o + N.toNat ≤ n := by cxx_side) (hr' : 0 ≤ p ∧ p + N.toNat ≤ n' := by cxx_side)
    (hn : b ≠ c ∨ o + N.toNat ≤ p ∨ p + N.toNat ≤ o := by cxx_side)
    (hl : ∀ l, dl = some l → N.toNat ≤ l := by cxx_side) (hl' : ∀ l, sl = some l → N.toNat ≤ l := by cxx_side)
    (hw : K.writable = true := by first | rfl | assumption) :
    wp (Libc.memcpy (.loc b o) (.loc c p) N dl sl s) Q E m := by
  unfold Libc.memcpy
  rw [wp_bind]; refine wp_of_ok rfl ?_
  rw [wp_bind]; refine wp_of_ok rfl ?_
  rw [wp_bind]; refine wp_of_ok (region_ok hs hr' hl' nofun) ?_
  rw [wp_bind]; refine wp_of_ok (region_ok hd hr hl fun _ => hw) ?_
  refine wp_if (fun h => ?_) fun h => ?_
  · have h0 : N.toNat = 0 := by rw [beq_iff_eq.mp h]; rfl
    exact q m (moved_none hd.old h0) (.refl _ m)
  · have hv : (Ptr.loc b o != Ptr.loc c p && Libc.overlaps (.loc b o) (.loc c p) N.toNat N.toNat) = false := by
      rcases hn with hn | hn
      · simp [Libc.overlaps, hn]
      · simp only [Libc.overlaps, Bool.and_eq_false_iff, decide_eq_false_iff_not]; omega
    rw [hv]
    exact wp_transfer hd hs q hr hr' hw

@[inherit_doc wp_memcpy]
theorem wp_memmove {N : BitVec 64} {dl sl : Option Nat} {Q} (hd : Blk m b K A n) (hs : Blk m c K' A' n')
    (q : ∀ m', Moved m c p m' b o N.toNat → Same (outside b o N.toNat) m m' → Q () m')
    (hr : 0 ≤ o ∧ o + N.toNat ≤ n := by cxx_side) (hr' : 0 ≤ p ∧ p + N.toNat ≤ n' := by cxx_side)
    (hl : ∀ l, dl = some l → N.toNat ≤ l := by cxx_side) (hl' : ∀ l, sl = some l → N.toNat ≤ l := by cxx_side)
    (hw : K.writable = true := by first | rfl | assumption) :
    wp (Libc.memmove (.loc b o) (.loc c p) N dl sl s) Q E m := by
  unfold Libc.memmove
  rw [wp_bind]; refine wp_of_ok rfl ?_
  rw [wp_bind]; refine wp_of_ok rfl ?_
  rw [wp_bind]; refine wp_of_ok (region_ok hs hr' hl' nofun) ?_
  rw [wp_bind]; refine wp_of_ok (region_ok hd hr hl fun _ => hw) ?_
  refine wp_if (fun h => ?_) fun h => wp_transfer hd hs q hr hr' hw
  have h0 : N.toNat = 0 := by rw [beq_iff_eq.mp h]; rfl
  exact q m (moved_none hd.old h0) (.refl _ m)

/-- `memset`. -/
theorem wp_memset {N : BitVec 64} {u : BitVec 8} {dl : Option Nat} {Q} (hd : Blk m b K A n)
    (q : ∀ m', Has m' b o (List.replicate N.toNat (.val u)) → Same (outside b o N.toNat) m m' → Q () m')
    (hr : 0 ≤ o ∧ o + N.toNat ≤ n := by cxx_side) (hl : ∀ l, dl = some l → N.toNat ≤ l := by cxx_side)
    (hw : K.writable = true := by first | rfl | assumption) :
    wp (Libc.memset (.loc b o) u N dl s) Q E m := by
  unfold Libc.memset
  rw [wp_bind]; refine wp_of_ok (region_ok hd hr hl fun _ => hw) ?_
  refine wp_if (fun h => ?_) fun h => ?_
  · have h0 : N.toNat = 0 := by rw [beq_iff_eq.mp h]; rfl
    refine q m ?_ (.refl _ m)
    rw [h0]; exact ⟨fun _ => hd.old, fun i hi => by simp at hi⟩
  · have hz : (List.replicate N.toNat (Byte.val u)).length = N.toNat := List.length_replicate
    exact wp_writeBytes_ok hd (fun m' h1 h2 => q m' h1 (by rwa [hz] at h2)) (by rwa [hz]) (.inl (Nat.le_refl _)) hw

/-- The callee's own copy of a struct that is passed by value. -/
theorem wp_copyParam {Q} (hs : Blk m c K A n)
    (q : ∀ b m', (rank b = m.dyn.size ∧ m.dyn.size < m'.dyn.size) → Blk m' b .stack al k →
      Moved m c p m' b 0 k → Quiet m m' → Q (.loc b 0) m')
    (hr : 0 ≤ p ∧ p + k ≤ n := by cxx_side) : wp (copyParam (.loc c p) k al s) Q E m := by
  have hl : ((List.range k).map fun i : Nat => byteAt m c (p + i)).length = k := by simp
  unfold copyParam
  rw [wp_bind]
  refine wp_readBytes hs (has_self hs.old) ?_ ⟨rfl, hl⟩ hr (.inl (Nat.le_refl _))
  rw [wp_bind]
  refine wp_alloca fun b m1 e1 h1 s1 => ?_
  rw [wp_bind]
  refine wp_writeBytes_ok h1 (fun m2 g2 s2 => ?_) (by rw [hl]; omega) (.inl (Nat.le_refl _)) rfl
  rw [hl] at s2
  exact q b m2 ⟨e1.1, Nat.lt_of_lt_of_le e1.2 s2.size⟩ (h1.same s2) (moved_of g2) (s1.trans s2)

end CxxProof
