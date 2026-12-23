import CxxProof.Calls
import CxxProof.Copy

/-!
Text with a zero at its end, and `std::string` objects that already hold a text.

* `Text m b o r`: the text `r` begins at offset `o` of `b`, a zero follows it, and `r` has no zero.
* `Str m b o p N`: the `std::string` at offset `o` of `b` has `N` characters at `p`.
-/

namespace CxxProof
open CxxModel

variable {m : Mem} {b c : BlockId} {K : Kind} {A n al : Nat} {o i : Int} {E : Ends}

/-! ## Text -/

/-- The text `r` begins at offset `o` of the block `b`, and a zero follows it. -/
structure Text (m : Mem) (b : BlockId) (o : Int) (r : List (BitVec 8)) : Prop where
  has : Has m b o (r.map Byte.val ++ [Byte.val 0#8])
  nonzero : ∀ x ∈ r, x ≠ 0#8

theorem length_text {r : List (BitVec 8)} : (r.map Byte.val ++ [Byte.val 0#8]).length = r.length + 1 := by simp

/-- A text is unchanged if its bytes are. -/
theorem Text.same {P r} (h : Text m b o r) (s : Same P m m')
    (hp : ∀ i, o ≤ i → i < o + (r.length + 1 : Nat) → P b i := by cxx_side) : Text m' b o r :=
  ⟨h.has.same s (by rwa [length_text]), h.nonzero⟩

theorem Text.bound {r} (h : Text m b o r) (hb : Blk m b K A n) : 0 ≤ o ∧ o + (r.length + 1 : Nat) ≤ n := by
  have := h.has.bound hb (by
    intro x hx
    rcases List.mem_append.mp hx with hx | hx
    · obtain ⟨_, _, rfl⟩ := List.mem_map.mp hx; nofun
    · cases List.mem_singleton.mp hx; nofun) (by simp)
  rwa [length_text] at this

/-- Text that was read byte by byte: `L` numbers other than zero, then a zero. -/
theorem Text.of {L : Nat} (h : Nums m b o L) (h0 : ∀ i : Nat, i < L → byteAt m b (o + i) ≠ .val 0#8)
    (he : Has m b (o + L) [.val 0#8]) : ∃ r, r.length = L ∧ Text m b o r := by
  refine ⟨(List.range L).map fun i : Nat => match byteAt m b (o + i) with | .val v => v | _ => 0#8, by simp, ?_, ?_⟩
  · refine ⟨fun _ => he.old (by simp), fun i hi => ?_⟩
    rw [length_text, List.length_map, List.length_range] at hi
    by_cases hL : i < L
    · obtain ⟨v, hv⟩ := h.byte i hL
      simp [List.getD_eq_getElem?_getD, List.getElem?_append, hL, hv]
    · obtain rfl : i = L := by omega
      simpa [List.getD_eq_getElem?_getD, List.getElem?_append] using he.byte 0 (by simp)
  · intro x hx
    obtain ⟨i, hi, rfl⟩ := List.mem_map.mp hx
    have hi := List.mem_range.mp hi
    obtain ⟨v, hv⟩ := h.byte i hi
    have := h0 i hi
    rw [hv] at this
    simp only [hv]
    exact fun e => this (by rw [e])

/-- Reads one character of a text, or the zero after it. -/
theorem wp_loadChar {r} {Q : BitVec 8 → Mem → Prop} (hb : Blk m b K A n) (h : Text m b o r)
    (q : ∀ v, v = r.getD (i - o).toNat 0#8 → (v = 0#8 ↔ i = o + r.length) → Q v m)
    (e : o ≤ i ∧ i ≤ o + r.length := by cxx_side) : wp (loadInt 1 (.loc b i) 1 s) Q E m := by
  have hi : (i - o).toNat ≤ r.length := by omega
  have ho : o + ((i - o).toNat : Int) = i := by omega
  have hx := h.has.byte (i - o).toNat (by rw [length_text]; omega)
  rw [ho] at hx
  have hv : byteAt m b i = .val (r.getD (i - o).toNat 0#8) := by
    rw [hx]
    by_cases hl : (i - o).toNat < r.length
    · simp [List.getD_eq_getElem?_getD, List.getElem?_append, hl]
    · simp [show (i - o).toNat = r.length by omega]
  have hh : Has m b i (leBytes 1 (r.getD (i - o).toNat 0#8 : BitVec (8 * 1))) := by
    refine ⟨fun _ => h.has.old (by simp), fun j hj => ?_⟩
    rw [length_leBytes] at hj
    obtain rfl : j = 0 := by omega
    rw [Int.natCast_zero, Int.add_zero, hv]
    simp [leBytes, List.range, List.range.loop]
  refine wp_loadInt (k := 1) hb hh (q _ rfl ⟨fun e => ?_, fun e => ?_⟩) rfl (.inl (Nat.le_refl _))
  · by_cases hl : (i - o).toNat < r.length
    · rw [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hl] at e
      exact absurd e (h.nonzero _ (List.getElem_mem hl))
    · omega
  · rw [show (i - o).toNat = r.length by omega]; simp

theorem untilNul_of : ∀ (r : List (BitVec 8)) (ys : List Byte), (∀ x ∈ r, x ≠ 0#8) →
    Libc.untilNul (r.map Byte.val ++ .val 0#8 :: ys) = .ok r
  | [], ys, _ => rfl
  | x :: r, ys, h => by
    have hx : (x == 0#8) = false := by simpa using h x (by simp)
    simp only [List.map_cons, List.cons_append, Libc.untilNul, hx, Bool.false_eq_true, ite_false,
      untilNul_of r ys fun y hy => h y (by simp [hy])]

theorem wp_cstring {r} {sl : Option Nat} {Q} (hb : Blk m b K A n) (h : Text m b o r) (q : Q r m)
    (hl : ∀ l, sl = some l → r.length + 1 ≤ l) : wp (Libc.cstring (.loc b o) sl s) Q E m := by
  have hr := h.bound hb
  have ha := access_ok (k := 0) (al := 1) (w := false) hb (o := o) (by omega) (.inl (Nat.le_refl _)) nofun
  have hg := region_ok (w := false) (s := s) hb hr hl nofun
  obtain ⟨bl, h1, _, _, _, rfl⟩ := hb
  have hu : Libc.untilNul (m.bytes b o.toNat (bl.data.size - o.toNat)) = .ok r := by
    have e := h.has.bytes h1 hr.1
    have : m.bytes b o.toNat (bl.data.size - o.toNat) =
        (r.map Byte.val ++ [Byte.val 0#8]) ++ (m.bytes b o.toNat (bl.data.size - o.toNat)).drop (r.length + 1) := by
      rw [← List.take_append_drop (r.length + 1) (m.bytes b o.toNat (bl.data.size - o.toNat))]
      congr 1
      · rw [← e, length_text]
        simp only [Mem.bytes, h1, ← List.map_take, List.take_range]
        congr 2; omega
      · simp
    rw [this, List.append_assoc]
    exact untilNul_of _ _ h.nonzero
  have ht : Libc.tail (.loc b o) s m = .ok (m.bytes b o.toNat (bl.data.size - o.toNat)) m := by
    simp only [Libc.tail, ha, h1]
  refine wp_if (fun e => by cases e) fun _ => ?_
  rw [wp_bind]
  refine wp_of_ok ht ?_
  rw [wp_bind, hu]
  show wp (Libc.region (.loc b o) (r.length + 1) sl false s >>= fun _ => pure r) Q E m
  rw [wp_bind]
  exact wp_of_ok hg q

/-- `strlen`. The text has to fit in the member that holds it, if the model knows that member. -/
theorem wp_strlen {r} {sl : Option Nat} {Q : BitVec 64 → Mem → Prop} (hb : Blk m b K A n) (h : Text m b o r)
    (q : ∀ v : BitVec 64, (r.length < 2 ^ 64 → v.toNat = r.length) → Q v m)
    (hl : ∀ l, sl = some l → r.length + 1 ≤ l := by first | exact nofun | (rintro _ ⟨⟩; cxx_side)) :
    wp (Libc.strlen (.loc b o) sl s) Q E m := by
  rw [Libc.strlen, wp_bind]
  exact wp_cstring hb h (q _ fun h => by rw [BitVec.toNat_ofNat]; exact Nat.mod_eq_of_lt h) hl

/-! ## `std::string` -/

/-- The `std::string` at offset `o` of the block `b` has `N` characters at `p`. -/
structure Str (m : Mem) (b : BlockId) (o : Int) (p : Ptr) (N : BitVec 64) : Prop where
  data : Has m b o (ptrBytes p)
  size : Has m b (o + 8) (leBytes 8 (N : BitVec (8 * 8)))

/-- A string object is unchanged if its first 16 bytes are. Its characters may still have changed. -/
theorem Str.same {P p N} (h : Str m b o p N) (s : Same P m m')
    (hp : ∀ i, o ≤ i → i < o + 16 → P b i := by cxx_side) : Str m' b o p N :=
  ⟨h.data.same s (by rw [length_ptrBytes]; intros; apply hp <;> omega),
   h.size.same s (by rw [length_leBytes]; intros; apply hp <;> omega)⟩

theorem Str.bound {p N} (h : Str m b o p N) (hb : Blk m b K A n) : 0 ≤ o ∧ o + 16 ≤ n := by
  have h1 := h.data.bound hb ptrBytes_ne (by rw [length_ptrBytes]; omega)
  have h2 := h.size.bound hb (fun x hx => by obtain ⟨u, rfl⟩ := leBytes_val x hx; nofun) (by rw [length_leBytes]; omega)
  rw [length_ptrBytes] at h1
  rw [length_leBytes] at h2
  omega

variable {p : Ptr} {N : BitVec 64}

/-- `size()` of a `std::string`. -/
theorem wp_string_size {Q : BitVec 64 → Mem → Prop} (hb : Blk m b K A n) (h : Str m b o p N) (q : Q N m)
    (ha : A % 8 = 0 ∧ o % 8 = 0 := by cxx_side) : wp (StdString.size (.loc b o) s) Q E m := by
  have hr := h.bound hb
  rw [StdString.size, wp_bind]
  refine wp_ptrAdd hb ?_ (by omega)
  exact wp_loadInt (k := 8) hb h.size q rfl (.inr (by omega))

/-- `empty()` of a `std::string`. -/
theorem wp_string_empty {Q : Bool → Mem → Prop} (hb : Blk m b K A n) (h : Str m b o p N) (q : Q (N == 0#64) m)
    (ha : A % 8 = 0 ∧ o % 8 = 0 := by cxx_side) : wp (StdString.empty (.loc b o) s) Q E m := by
  rw [StdString.empty, wp_bind]
  exact wp_string_size hb h q ha

/-- `data()` and `c_str()` of a `std::string`. -/
theorem wp_string_data {Q : Ptr → Mem → Prop} (hb : Blk m b K A n) (h : Str m b o p N) (q : Q p m)
    (ha : A % 8 = 0 ∧ o % 8 = 0 := by cxx_side) : wp (StdString.data (.loc b o) s) Q E m := by
  rw [StdString.data, wp_bind]
  exact wp_checkRef (wp_loadPtr hb h.data q rfl (.inr ha))

/-- `begin()` of a `std::string`. -/
theorem wp_string_begin {Q : Ptr → Mem → Prop} (hb : Blk m b K A n) (h : Str m b o p N) (q : Q p m)
    (ha : A % 8 = 0 ∧ o % 8 = 0 := by cxx_side) : wp (StdString.begin_ (.loc b o) s) Q E m :=
  wp_string_data hb h q ha

/-- `end()` of a `std::string` whose characters are in the block `c`. -/
theorem wp_string_end {Q : Ptr → Mem → Prop} (hb : Blk m b K A n) (h : Str m b o (.loc c i) N)
    (hc : Blk m c K' A' n') (q : Q (.loc c (i + N.toNat)) m)
    (hi : 0 ≤ i ∧ i + N.toNat ≤ n' := by cxx_side) (ha : A % 8 = 0 ∧ o % 8 = 0 := by cxx_side) :
    wp (StdString.end_ (.loc b o) s) Q E m := by
  rw [StdString.end_, wp_bind]
  refine wp_string_size hb h ?_ ha
  rw [wp_bind]
  exact wp_string_data hb h (wp_ptrAdd hc q (by omega)) ha

/-- `operator[]` of a `std::string`. The position may be the size, which names the zero at the end. -/
theorem wp_string_index {x : BitVec 64} {Q : Ptr → Mem → Prop} (hb : Blk m b K A n) (h : Str m b o (.loc c i) N)
    (hc : Blk m c K' A' n') (q : Q (.loc c (i + x.toNat)) m) (hx : x.toNat ≤ N.toNat := by cxx_side)
    (hi : 0 ≤ i ∧ i + N.toNat ≤ n' ∧ N.toNat < 2 ^ 63 := by cxx_side) (ha : A % 8 = 0 ∧ o % 8 = 0 := by cxx_side) :
    wp (StdString.index (.loc b o) x s) Q E m := by
  have e : x.toInt = x.toNat := BitVec.toInt_eq_toNat_of_lt (by omega)
  rw [StdString.index, wp_bind]
  refine wp_string_size hb h ?_ ha
  rw [wp_bind]
  refine wp_string_data hb h ?_ ha
  have : (m.strict && decide (N.toNat < x.toNat)) = false := by cases m.strict <;> simp; omega
  rw [wp_bind]
  refine wp_getMem ?_
  simp only [this, Bool.false_eq_true, ite_false, e]
  exact wp_ptrAdd hc q (by omega)

/-- Whether the characters are inside the `std::string` object. Such a text has at most 15 of them. -/
theorem wp_string_isLocal {Q : Bool → Mem → Prop} (hb : Blk m b K A n) (h : Str m b o p N)
    (y : p = .loc b (o + 16) → Q true m) (f : p ≠ .loc b (o + 16) → Q false m)
    (hN : p = .loc b (o + 16) → N.toNat ≤ 15 := by cxx_side) (ha : A % 8 = 0 ∧ o % 8 = 0 := by cxx_side) :
    wp (StdString.isLocal (.loc b o) p s) Q E m := by
  cases p with
  | null => exact f nofun
  | loc c j =>
    unfold StdString.isLocal
    by_cases e : b = c ∧ j = o + 16
    · obtain ⟨rfl, rfl⟩ := e
      simp only [beq_self_eq_true, Bool.and_self, ite_true, wp_bind]
      refine wp_string_size hb h ?_ ha
      have : (m.strict && decide (15 < N.toNat)) = false := by
        have := hN rfl
        cases m.strict <;> simp; omega
      refine wp_getMem ?_
      simp only [this, Bool.false_eq_true, ite_false]
      exact y rfl
    · have : (b == c && j == o + 16) = false := by simpa using fun h => (fun h' => e ⟨h, h'⟩)
      simp only [this, Bool.false_eq_true, ite_false]
      exact f fun h => by cases h; exact e ⟨rfl, rfl⟩

/-- The destructor of a `std::string` whose characters are inside the object. -/
theorem wp_string_dtor_local {Q : Unit → Mem → Prop} (hb : Blk m b K A n) (h : Str m b o (.loc b (o + 16)) N)
    (q : Q () m) (hN : N.toNat ≤ 15 := by cxx_side) (ha : A % 8 = 0 ∧ o % 8 = 0 := by cxx_side) :
    wp (StdString.dtor (.loc b o) s) Q E m := by
  rw [StdString.dtor, wp_bind]
  refine wp_string_data hb h ?_ ha
  rw [wp_bind]
  exact wp_string_isLocal hb h (fun _ => q) (fun e => absurd rfl e) (fun _ => hN) ha

/-- The destructor of a `std::string` whose characters are on the heap. The capacity `C` is at offset 16. -/
theorem wp_string_dtor_heap {C : BitVec 64} {Q : Unit → Mem → Prop} (hb : Blk m b K A n) (h : Str m b o (.loc c i) N)
    (hC : Has m b (o + 16) (leBytes 8 (C : BitVec (8 * 8)))) (hc : Blk m c .new A' n')
    (q : ∀ m', Same (fun b' _ => b' ≠ c) m m' → Q () m') (ne : c ≠ b := by cxx_side) (hi : i = 0 := by cxx_side)
    (hn : C.toNat + 1 = n' := by cxx_side) (ha : A % 8 = 0 ∧ o % 8 = 0 := by cxx_side) :
    wp (StdString.dtor (.loc b o) s) Q E m := by
  have hr := hC.bound hb (fun x hx => by obtain ⟨u, rfl⟩ := leBytes_val x hx; nofun) (by rw [length_leBytes]; omega)
  rw [length_leBytes] at hr
  have no : Ptr.loc c i = .loc b (o + 16) → False := fun e => by cases e; exact ne rfl
  subst hi
  rw [StdString.dtor, wp_bind]
  refine wp_string_data hb h ?_ ha
  rw [wp_bind]
  refine wp_string_isLocal hb h (fun e => absurd e no) (fun _ => ?_) (fun e => absurd e no) ha
  simp only [Bool.false_eq_true, ite_false, StdString.capacity, wp_bind]
  refine wp_string_data hb h ?_ ha
  refine wp_string_isLocal hb h (fun e => absurd e no) (fun _ => ?_) (fun e => absurd e no) ha
  simp only [Bool.false_eq_true, ite_false, wp_bind]
  refine wp_ptrAdd hb ?_ (by omega)
  refine wp_loadInt (k := 8) hb hC ?_ rfl (.inr (by omega))
  exact wp_release hc (.inr (.inl rfl)) (fun j e => by cases e; exact hn) q

end CxxProof
