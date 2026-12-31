import AppsecReviewProof.Maps.Use
/-!
The condition `disjoint(X₁, …)` of a statement, which is `CxxObjects.distinct (List.flatten [L₁, …]) = true`.

`disjoint_parts` gives two of the parts, `disjoint_part` one of them. `clear_left`, `clear_right`, `members` and `member`
go from a family `each(i, N, X)` to its members, and `apart_iff` says what is known of two memories in the end.
-/

namespace CxxMaps
open CxxModel CxxObjects

/-- Two memories share nothing: neither their own bytes, nor an allocation that one of them owns. -/
theorem apart_iff {p q : Ptr} {n k : Int} {a b : Owns} : apart p n a q k b = true ↔
    separate p n q k = true ∧ a.has q = false ∧ b.has p = false ∧ ∀ c ∈ a.blocks, c ∉ b.blocks := by
  simp [apart, and_assoc]

/-- For memory in known blocks. -/
theorem separate_iff {b c : BlockId} {i j n k : Int} : separate (.loc b i) n (.loc c j) k = true ↔
    b ≠ c ∨ n ≤ 0 ∨ k ≤ 0 ∨ i + n ≤ j ∨ j + k ≤ i := by
  simp only [separate, Bool.or_eq_true, bne_iff_ne, decide_eq_true_eq, or_assoc]

theorem has_iff {o : Owns} {b : BlockId} {i : Int} : o.has (.loc b i) = false ↔ ∀ c ∈ o.blocks, b ≠ .dyn c := by
  cases b with
  | dyn n =>
    simp only [Owns.has, List.contains_eq_mem, decide_eq_false_iff_not, ne_eq, BlockId.dyn.injEq]
    exact ⟨fun h c hc e => h (e ▸ hc), fun h hn => h n hn rfl⟩
  | _ => simp [Owns.has]

theorem apart_comm {p q : Ptr} {n k : Int} {a b : Owns} (h : apart p n a q k b = true) : apart q k b p n a = true := by
  rw [apart_iff] at h ⊢
  obtain ⟨h1, h2, h3, h4⟩ := h
  refine ⟨?_, h3, h2, fun c hb ha => h4 c ha hb⟩
  cases p with
  | null => cases q <;> rfl
  | loc =>
    cases q with
    | null => rfl
    | loc =>
      rw [separate_iff] at h1 ⊢
      rcases h1 with h | h | h | h | h
      · exact .inl (Ne.symm h)
      all_goals omega

theorem clear_iff {l r : List Thing} : clear l r = true ↔
    ∀ x ∈ l, ∀ y ∈ r, apart x.1 x.2.1 x.2.2 y.1 y.2.1 y.2.2 = true := by simp [clear]

theorem clear_comm {l r : List Thing} (h : clear l r = true) : clear r l = true :=
  clear_iff.2 fun x hx y hy => apart_comm (clear_iff.1 h y hy x hx)

/-- Two single memories. Continue with `apart_iff`. -/
theorem apart_of {p q : Ptr} {n k : Int} {a b : Owns} (h : clear [(p, n, a)] [(q, k, b)] = true) : apart p n a q k b = true :=
  clear_iff.1 h _ (.head _) _ (.head _)

theorem distinct_append {l r : List Thing} : distinct (l ++ r) = true ↔ distinct l = true ∧ distinct r = true ∧ clear l r = true := by
  induction l with
  | nil => simp [distinct, clear]
  | cons x l ih =>
    simp only [List.cons_append, distinct, Bool.and_eq_true, ih, clear_iff, List.mem_append, List.mem_cons, List.not_mem_nil,
      or_false, forall_eq]
    constructor
    · rintro ⟨h1, h2, h3, h4⟩
      refine ⟨⟨fun y hy => h1 y (.inl hy), h2⟩, h3, ?_⟩
      rintro z (rfl | hz) y hy
      · exact h1 y (.inr hy)
      · exact h4 z hz y hy
    · rintro ⟨⟨h1, h2⟩, h3, h4⟩
      refine ⟨fun y hy => ?_, h2, h3, fun z hz => h4 z (.inr hz)⟩
      rcases hy with hy | hy
      · exact h1 y hy
      · exact h4 x (.inl rfl) y hy

/-- Part number `i` of `disjoint(X₁, …)`, counted from 0: its own members share nothing. `h` is the condition and `hi` is
`rfl`. -/
theorem disjoint_part {ls : List (List Thing)} (h : distinct ls.flatten = true) (i : Nat) {l : List Thing}
    (hi : ls[i]? = some l) : distinct l = true := by
  induction ls generalizing i with
  | nil => simp at hi
  | cons x ls ih =>
    rw [List.flatten_cons, distinct_append] at h
    cases i with
    | zero => cases hi; exact h.1
    | succ i => exact ih h.2.1 i hi

/-- Parts number `i` and `j` of `disjoint(X₁, …)`, counted from 0: `disjoint_parts h 0 4 rfl rfl`. -/
theorem disjoint_parts {ls : List (List Thing)} (h : distinct ls.flatten = true) (i j : Nat) {l r : List Thing}
    (hi : ls[i]? = some l) (hj : ls[j]? = some r) (ne : i ≠ j := by decide) : clear l r = true := by
  induction ls generalizing i j with
  | nil => simp at hi
  | cons x ls ih =>
    rw [List.flatten_cons, distinct_append] at h
    have out : ∀ (k : Nat) {t : List Thing}, ls[k]? = some t → clear x t = true := fun k t hk =>
      clear_iff.2 fun y hy z hz => clear_iff.1 h.2.2 y hy z (List.mem_flatten.2 ⟨t, List.mem_of_getElem? hk, hz⟩)
    cases i with
    | zero =>
      cases hi
      cases j with
      | zero => exact absurd rfl ne
      | succ j => exact out j hj
    | succ i =>
      cases j with
      | zero => cases hj; exact clear_comm (out i hi)
      | succ j => exact ih h.2.1 i j hi hj (fun e => ne (by rw [e]))

/-- Member `i` of a family on the left. -/
theorem clear_left {n i : Nat} {f : Nat → List Thing} {r : List Thing} (h : clear ((List.range n).flatMap f) r = true)
    (hi : i < n) : clear (f i) r = true :=
  clear_iff.2 fun x hx => clear_iff.1 h x (List.mem_flatMap.2 ⟨i, List.mem_range.2 hi, hx⟩)

/-- Member `i` of a family on the right. -/
theorem clear_right {n i : Nat} {f : Nat → List Thing} {l : List Thing} (h : clear l ((List.range n).flatMap f) = true)
    (hi : i < n) : clear l (f i) = true := clear_comm (clear_left (clear_comm h) hi)

/-- One member of a family. -/
theorem member {n i : Nat} {f : Nat → List Thing} (h : distinct ((List.range n).flatMap f) = true) (hi : i < n) :
    distinct (f i) = true := by
  rw [List.flatMap_def] at h
  exact disjoint_part h i (by simp [hi])

/-- Two members of a family. -/
theorem members {n i j : Nat} {f : Nat → List Thing} (h : distinct ((List.range n).flatMap f) = true) (hi : i < n) (hj : j < n)
    (ne : i ≠ j) : clear (f i) (f j) = true := by
  rw [List.flatMap_def] at h
  exact disjoint_parts h i j (by simp [hi]) (by simp [hj]) ne

/-- The number of a node's entry in `each(i, u64(p + 40), …)`. -/
theorem entry_number {m : Mem} {size b : Nat} {p : Ptr} {ns : List Nat} (h : nodes m size p = some ns) (hb : b ∈ ns) :
    ∃ i : Nat, i < Int.toNat (((number m (moved p 40) 8).getD 0 : Nat) : Int) ∧ entry m size p i = .loc (.dyn b) 32 := by
  obtain ⟨i, hi, e⟩ := number_of hb
  exact ⟨i, by rw [count_of h]; simpa using hi, (entry_of h e).2⟩

end CxxMaps