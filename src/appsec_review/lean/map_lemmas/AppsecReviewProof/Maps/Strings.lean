import AppsecReviewProof.Maps.Use
import CxxProof.Statements
/-!
The conditions `string(p)` and `string(p, n)` of a statement.

`string_at` gives `StringAt`, and with it the rules for `std::string` in `CxxProof`. `StringAt.keep` carries it over a change
elsewhere, and `StringAt.valid` gives the condition back.
-/

namespace CxxMaps
open CxxModel CxxObjects
open CxxProof (wp Ends Blk Has Nums Str)
open scoped CxxProof

/-- A valid `std::string` is at offset `o` of the block `b`. Its `N` characters are at `q`, in the object or in an
allocation, and a zero follows them. `own` is what it owns: nothing, or that allocation. -/
structure StringAt (m : Mem) (b : BlockId) (o : Int) (q : Ptr) (N : BitVec 64) (own : List Nat) : Prop where
  block : ∃ K A n, Blk m b K A n ∧ K.writable = true ∧ (0 ≤ o ∧ o + 32 ≤ n) ∧ A % 8 = 0 ∧ o % 8 = 0
  str : Str m b o q N
  place : (q = .loc b (o + 16) ∧ N.toNat ≤ 15 ∧ own = []) ∨ ∃ (c A : Nat) (C : BitVec 64), q = .loc (.dyn c) 0 ∧ own = [c] ∧
    Blk m (.dyn c) .new A (C.toNat + 1) ∧ Has m b (o + 16) (leBytes 8 (C : BitVec (8 * 8))) ∧ N.toNat ≤ C.toNat ∧ b ≠ .dyn c
  chars : ∃ c i, q = .loc c i ∧ Nums m c i N.toNat ∧ Has m c (i + N.toNat) [.val 0#8]

theorem plain_iff : ∀ {xs : List Byte}, (plain xs).isSome = true ↔ ∀ x ∈ xs, ∃ v, x = .val v
  | [] => by simp [plain]
  | .val v :: rest => by simp [plain, plain_iff (xs := rest)]
  | .undef :: _ => by simp [plain]
  | .frag _ _ :: _ => by simp [plain]
  | .nan _ _ :: _ => by simp [plain]

theorem plain_nums_iff {m : Mem} {b : BlockId} {o : Int} {K : Kind} {A n k : Nat} (hb : Blk m b K A n) :
    (readable m (.loc b o) k = true ∧ (plain (bytes m (.loc b o) k)).isSome = true) ↔ (0 ≤ o ∧ o + k ≤ n) ∧ Nums m b o k := by
  have r : readable m (.loc b o) k = true ↔ 0 ≤ (k : Int) ∧ 0 ≤ o ∧ o + k ≤ n := CxxProof.readable_iff hb
  rw [r, plain_iff]
  constructor
  · rintro ⟨⟨_, h0, h1⟩, h⟩
    have e : bytes m (.loc b o) k = (List.range (k : Int).toNat).map fun i : Nat => CxxProof.byteAt m b (o + i) :=
      CxxProof.bytes_eq hb h0
    rw [e, Int.toNat_natCast] at h
    exact ⟨⟨h0, h1⟩, fun _ => hb.old, fun i hi => h _ (List.mem_map.2 ⟨i, List.mem_range.2 hi, rfl⟩)⟩
  · rintro ⟨⟨h0, h1⟩, h⟩
    have e : bytes m (.loc b o) k = (List.range (k : Int).toNat).map fun i : Nat => CxxProof.byteAt m b (o + i) :=
      CxxProof.bytes_eq hb h0
    rw [e, Int.toNat_natCast]
    refine ⟨⟨by omega, h0, h1⟩, fun x hx => ?_⟩
    obtain ⟨i, hi, rfl⟩ := List.mem_map.1 hx
    exact h.byte i (List.mem_range.1 hi)

theorem string_parts {m : Mem} {p : Ptr} {w : Owns} (h : string m p = some w) :
    ∃ b o q N own, p = .loc b o ∧ StringAt m b o q N own ∧ w = ⟨own, []⟩ := by
  unfold string at h
  split at h
  · cases h
  rename_i q n hp
  split at h
  case isFalse => cases h
  rename_i hc
  obtain ⟨hr, ht, hz⟩ := hc
  simp only [room, writable, Bool.and_eq_true] at hr
  obtain ⟨⟨hr, hw⟩, ha⟩ := hr
  obtain ⟨b, o, y, rfl, hy, hl, _, ho, hs⟩ := readable_block hr
  simp only [object, hy, hl, ite_true] at hw
  simp only [aligned, object, hy, hl, ite_true, Bool.and_eq_true, beq_iff_eq] at ha
  have hb := Blk.of hy hl
  unfold stringParts at hp
  split at hp
  case h_2 => cases hp
  rename_i q' n' hq hn
  cases hp
  obtain ⟨q', h1, e1⟩ := CxxProof.of_pointer hb (o := o) (by show (pointer m (.loc b o)).isSome = true; rw [hq]; rfl)
  obtain rfl : q' = q := by
    have : pointer m (.loc b o) = some q' := e1
    rw [hq] at this; exact (Option.some.inj this).symm
  obtain ⟨N, h2, e2⟩ := CxxProof.of_number (l := 8) hb (o := o + 8)
    (by show (number m (moved (.loc b o) 8) 8).isSome = true; rw [hn]; rfl)
  obtain rfl : N.toNat = n := by
    have : number m (moved (.loc b o) 8) 8 = some N.toNat := e2
    rw [hn] at this; exact (Option.some.inj this).symm
  have hroom : ∃ K A n, Blk m b K A n ∧ K.writable = true ∧ (0 ≤ o ∧ o + 32 ≤ n) ∧ A % 8 = 0 ∧ o % 8 = 0 :=
    ⟨_, _, _, hb, hw, by omega, by omega, by omega⟩
  have hchars : ∃ c i, q' = .loc c i ∧ Nums m c i N.toNat ∧ Has m c (i + N.toNat) [.val 0#8] := by
    simp only [stringText, stringParts, hq, hn] at ht
    split at ht
    case isFalse => cases ht
    rename_i hr'
    obtain ⟨c, i, z, rfl, hz', hl', _⟩ := readable_block hr'
    have hc := Blk.of hz' hl'
    refine ⟨c, i, rfl, ((plain_nums_iff hc).1 ⟨hr', ht⟩).2, ?_⟩
    obtain ⟨v, hv, e⟩ := CxxProof.of_number (l := 1) hc (o := i + N.toNat)
      (by show (number m (moved (.loc c i) N.toNat) 1).isSome = true; rw [hz]; rfl)
    have : number m (moved (.loc c i) N.toNat) 1 = some v.toNat := e
    rw [hz] at this
    have : v = 0#8 := BitVec.eq_of_toNat_eq (by simpa using (Option.some.inj this).symm)
    subst this
    exact hv
  split at h
  · rename_i e
    split at h
    · cases h
      exact ⟨b, o, q', N, [], rfl, ⟨hroom, ⟨h1, h2⟩, .inl ⟨e, by assumption, rfl⟩, hchars⟩, rfl⟩
    · cases h
  · split at h
    case h_2 => cases h
    rename_i c C hC _
    split at h
    case h_2 => cases h
    rename_i x hx
    split at h
    case isFalse => cases h
    rename_i hk
    obtain ⟨k1, k2, k3, k4, k5⟩ := hk
    cases h
    obtain ⟨V, h3, e3⟩ := CxxProof.of_number (l := 8) hb (o := o + 16)
      (by show (number m (moved (.loc b o) 16) 8).isSome = true; rw [hC]; rfl)
    obtain rfl : V.toNat = C := by
      have : number m (moved (.loc b o) 16) 8 = some V.toNat := e3
      rw [hC] at this; exact (Option.some.inj this).symm
    refine ⟨b, o, _, N, [c], rfl, ⟨hroom, ⟨h1, h2⟩, .inr ⟨c, x.align, V, rfl, rfl, ⟨x, hx, k1, k2, rfl, k3⟩, h3, k4, ?_⟩, hchars⟩, rfl⟩
    rintro rfl
    simp [Owns.has] at k5

/-- A precondition `string(p)`. `string_loc` gives the block. -/
theorem string_at {m : Mem} {b : BlockId} {o : Int} (h : (string m (.loc b o)).isSome = true) :
    ∃ q N own, StringAt m b o q N own ∧ string m (.loc b o) = some ⟨own, []⟩ := by
  obtain ⟨w, hw⟩ := Option.isSome_iff_exists.1 h
  obtain ⟨b', o', q, N, own, e, t, rfl⟩ := string_parts hw
  cases e
  exact ⟨q, N, own, t, hw⟩

/-- The block of a precondition `string(p)`. -/
theorem string_loc {m : Mem} {p : Ptr} (h : (string m p).isSome = true) : ∃ b o, p = .loc b o := by
  obtain ⟨w, hw⟩ := Option.isSome_iff_exists.1 h
  obtain ⟨b, o, _, _, _, e, _⟩ := string_parts hw
  exact ⟨b, o, e⟩

/-- String number `i` of a precondition `string(p, n)`. -/
theorem string_row {p : Ptr} {n : Int} {f : Ptr → Option Owns} {i : Nat} (h : valid p n 32 f = true) (hi : i < n) :
    (f (moved p (i * 32))).isSome = true := by
  simp only [valid, Bool.and_eq_true, List.all_eq_true, List.mem_range] at h
  exact h.2 i (by omega)

section
variable {m m' : Mem} {b : BlockId} {o : Int} {q : Ptr} {N : BitVec 64} {own : List Nat} {s : Site} {E : Ends}

/-- The condition itself, for a function that is called. -/
theorem StringAt.valid (h : StringAt m b o q N own) : string m (.loc b o) = some ⟨own, []⟩ := by
  obtain ⟨⟨K, A, n, hb, hw, ⟨h0, h1⟩, ha, ho⟩, ⟨d1, d2⟩, hp, ⟨c, i, rfl, hc, hz⟩⟩ := h
  have e1 : pointer m (.loc b o) = some (.loc c i) := CxxProof.pointer_eq d1 hb
  have e2 : number m (moved (.loc b o) 8) 8 = some N.toNat := by
    have : number m (moved (.loc b o) 8) 8 = some (N.toNat % 2 ^ (8 * 8)) := CxxProof.number_eq (v := N) d2 hb
    rw [this, Nat.mod_eq_of_lt N.isLt]
  have r : room m (.loc b o) 32 8 = true := by
    obtain ⟨y, hy, hl, rfl, rfl, rfl⟩ := hb
    simp only [room, writable, readable, aligned, object, hy, hl, ite_true, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq]
    exact ⟨⟨⟨⟨by omega, h0⟩, h1⟩, hw⟩, by omega, by omega⟩
  obtain ⟨K', A', n', hc', hin⟩ : ∃ K' A' n', Blk m c K' A' n' ∧ 0 ≤ i ∧ i + N.toNat + 1 ≤ n' := by
    rcases hp with ⟨e, hN, _⟩ | ⟨d, A', C, e, _, hd, _, hN, _⟩
    · cases e; exact ⟨_, _, _, hb, by omega⟩
    · cases e; exact ⟨_, _, _, hd, by omega⟩
  have t : (stringText m (.loc b o)).isSome = true := by
    have := (plain_nums_iff hc').2 ⟨⟨hin.1, by omega⟩, hc⟩
    simp only [stringText, stringParts, e1, e2, this.1, ite_true, this.2]
  have z : number m (moved (.loc c i) N.toNat) 1 = some 0 := by
    have : number m (moved (.loc c i) N.toNat) 1 = some ((0#8).toNat % 2 ^ (8 * 1)) :=
      CxxProof.number_eq (l := 1) (v := 0#8) hz hc'
    rw [this]; rfl
  unfold string
  simp only [stringParts, e1, e2, r, t, z, and_self, ite_true]
  rcases hp with ⟨e, hN, rfl⟩ | ⟨d, A', C, e, rfl, hd, hC, hN, ne⟩
  · cases e
    simp [moved, hN]
  · cases e
    have ne' : ¬ Ptr.loc (.dyn d) 0 = moved (.loc b o) 16 := fun e => ne (by simp only [moved, Ptr.loc.injEq] at e; exact e.1.symm)
    have e3 : number m (moved (.loc b o) 16) 8 = some C.toNat := by
      have : number m (moved (.loc b o) 16) 8 = some (C.toNat % 2 ^ (8 * 8)) := CxxProof.number_eq (v := C) hC hb
      rw [this, Nat.mod_eq_of_lt C.isLt]
    obtain ⟨x, hx, k1, k2, _, k3⟩ := hd
    have hx : m.dyn[d]? = some x := hx
    have k5 : Owns.has ⟨[d], []⟩ (.loc b o) = false := by
      cases b with
      | dyn k => simp only [Owns.has, List.contains_eq_mem, List.mem_singleton, decide_eq_false_iff_not]; rintro rfl; exact ne rfl
      | _ => rfl
    simp only [ne', ite_false, e3, hx, k1, k2, k3, hN, k5, and_self, ite_true]

/-- A change elsewhere leaves a string as it is. -/
theorem StringAt.keep {P : BlockId → Int → Prop} (h : StringAt m b o q N own) (s : CxxProof.Same P m m')
    (hp : ∀ j, o ≤ j → j < o + 32 → P b j := by cxx_side) (ho : ∀ c ∈ own, ∀ j, P (.dyn c) j := by cxx_side) :
    StringAt m' b o q N own := by
  obtain ⟨⟨K, A, n, hb, hw, h0, ha, ho'⟩, hs, hpl, ⟨c, i, rfl, hc, hz⟩⟩ := h
  refine ⟨⟨K, A, n, hb.same_at s (hp o (by omega) (by omega)), hw, h0, ha, ho'⟩,
    hs.same s fun j h1 h2 => hp j h1 (by omega), ?_, c, i, rfl, ?_⟩
  · rcases hpl with h | ⟨d, A', C, e, rfl, hd, hC, hN, ne⟩
    · exact .inl h
    · exact .inr ⟨d, A', C, e, rfl, hd.same s (ho d (.head _) _),
        hC.same s fun j h1 h2 => hp j (by omega) (by rw [CxxProof.length_leBytes] at h2; omega), hN, ne⟩
  · have all : ∀ j, i ≤ j → j < i + N.toNat + 1 → P c j := by
      rcases hpl with ⟨e, hN, _⟩ | ⟨d, A', C, e, rfl, _⟩
      · cases e; exact fun j h1 h2 => hp j (by omega) (by omega)
      · cases e; exact fun j _ _ => ho d (.head _) j
    exact ⟨hc.same s fun j h1 h2 => all j h1 (by omega),
      hz.same s fun j h1 h2 => all j (by omega) (by simp at h2; omega)⟩

/-- What a string owns is not where the string is. -/
theorem StringAt.outside (h : StringAt m b o q N own) : ∀ c ∈ own, b ≠ .dyn c := by
  rcases h.place with ⟨_, _, rfl⟩ | ⟨d, _, _, _, rfl, _, _, _, ne⟩
  · nofun
  · intro c hc; cases List.mem_singleton.1 hc; exact ne

/-- The destructor. Afterwards the allocation of the characters is gone, if there was one. -/
theorem wp_text_dtor {Q : Unit → Mem → Prop} (h : StringAt m b o q N own)
    (k : ∀ m', CxxProof.Same (fun b' _ => ∀ c ∈ own, b' ≠ .dyn c) m m' → Q () m') : wp (StdString.dtor (.loc b o) s) Q E m := by
  obtain ⟨⟨K, A, n, hb, hw, h0, ha, ho⟩, hs, hpl, _⟩ := h
  rcases hpl with ⟨rfl, hN, rfl⟩ | ⟨d, A', C, rfl, rfl, hd, hC, hN, ne⟩
  · exact CxxProof.wp_string_dtor_local hb hs (k m (.refl _ m)) hN ⟨ha, ho⟩
  · refine CxxProof.wp_string_dtor_heap hb hs hC hd (fun m' s' => k m' (s'.mono fun b' _ _ hb' => hb' d (.head _))) (Ne.symm ne) rfl rfl
      ⟨ha, ho⟩

end

end CxxMaps