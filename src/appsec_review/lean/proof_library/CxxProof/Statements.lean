import CxxProof.Helpers
import CxxProof.Calls
import CxxProof.Constants
import CxxProof.Strings

/-!
From the words of a statement to those of this library, and back. A statement says what the caller guarantees with
`readable'`, `number'` and so on, all computed from the memory. Here is what each means for `Blk`, `Has`, `Nums` and
`Text`.
-/

namespace CxxProof
open CxxModel Determination

variable {m m' : Mem} {b c : BlockId} {K : Kind} {A n al : Nat} {o i j l : Int} {p q : Ptr}

/-! ## How the run ends -/

/-- From `wp` to what a statement claims. -/
theorem returned_of {x : M α} {Q : α → Mem → Prop} (h : wp x Q {} m) : returned' (x m) Q := by
  obtain ⟨a, m', e, q⟩ := wp_returns h; rw [e]; exact q

@[inherit_doc returned_of]
theorem returnedOrThrew_of {x : M α} {Q : α → Mem → Prop} {T : Mem → Prop}
    (h : wp x Q { threw := fun _ m' => T m' } m) : returnedOrThrew' (x m) Q T := by
  rcases wp_cases h with ⟨a, m', e, q⟩ | ⟨a, m', e, q⟩ | ⟨a, m', e, q⟩
  · rw [e]; exact q
  · rw [e]; exact q
  · exact q.elim

@[inherit_doc returned_of]
theorem returnedOrStopped_of {x : M α} {Q : α → Mem → Prop} {S : String → Mem → Prop}
    (h : wp x Q { aborted := S } m) : returnedOrStopped' (x m) Q S := by
  rcases wp_cases h with ⟨a, m', e, q⟩ | ⟨a, m', e, q⟩ | ⟨a, m', e, q⟩
  · rw [e]; exact q
  · exact q.elim
  · rw [e]; exact q

@[inherit_doc returned_of]
theorem ended_of {x : M α} {Q : α → Mem → Prop} {T : Mem → Prop} {S : String → Mem → Prop}
    (h : wp x Q { threw := fun _ m' => T m', aborted := S } m) : ended' (x m) Q T S := by
  rcases wp_cases h with ⟨a, m', e, q⟩ | ⟨a, m', e, q⟩ | ⟨a, m', e, q⟩ <;> rw [e] <;> exact q

/-! ## Objects -/

theorem object_of {bl : Block} (h : m.block? b = some bl) (hl : bl.live = true) :
    object' m (.loc b o) = some (bl, o) := by simp only [object', h, hl, ite_true]

theorem of_object {bl : Block} (h : object' m p = some (bl, i)) :
    ∃ b, p = .loc b i ∧ m.block? b = some bl ∧ bl.live = true := by
  cases p with
  | null => cases h
  | loc b o =>
    simp only [object'] at h
    split at h
    · next hb =>
      split at h
      · next hl => cases h; exact ⟨b, rfl, hb, hl⟩
      · cases h
    · cases h

/-- `l` readable bytes at `p`: names the block and the offset. `of_writable` also gives `K.writable = true`. -/
theorem of_readable (h : readable' m p l = true) :
    ∃ b o K A n, p = .loc b o ∧ Blk m b K A n ∧ 0 ≤ l ∧ 0 ≤ o ∧ o + l ≤ n := by
  unfold readable' at h
  split at h
  · next bl i ho =>
    obtain ⟨b, rfl, hb, hl⟩ := of_object ho
    simp only [Bool.and_eq_true, decide_eq_true_eq] at h
    exact ⟨b, i, _, _, _, rfl, .of hb hl, h.1.1, h.1.2, h.2⟩
  · cases h

/-- For `of_readable`, from another condition on `p`. -/
theorem readable_of_length (h : (length' m p).isSome = true) : readable' m p 1 = true := by
  unfold length' at h
  split at h
  · next bl o ho =>
    split at h
    · next h0 =>
      have : o.toNat < bl.data.toList.length := by
        refine Nat.lt_of_not_le fun hl => ?_
        rw [List.drop_eq_nil_of_le hl] at h; cases h
      simp only [readable', ho, Bool.and_eq_true, decide_eq_true_eq]
      simp only [Array.length_toList] at this
      omega
    · cases h
  · cases h

@[inherit_doc readable_of_length]
theorem readable_of_plain (h : plain' m p l = true) : readable' m p l = true := by
  rw [plain', Bool.and_eq_true] at h; exact h.1

@[inherit_doc readable_of_length]
theorem readable_of_initialized (h : initialized' m p l = true) : readable' m p l = true := by
  rw [initialized', Bool.and_eq_true] at h; exact h.1

@[inherit_doc readable_of_length]
theorem readable_of_number {l : Nat} (h : (number' m p l).isSome = true) : readable' m p l = true := by
  unfold number' at h
  split at h
  · assumption
  · cases h

@[inherit_doc readable_of_length]
theorem readable_of_pointer (h : (pointer' m p).isSome = true) : readable' m p 8 = true := by
  unfold pointer' at h
  split at h
  · assumption
  · cases h

@[inherit_doc of_readable]
theorem of_writable (h : writable' m p l = true) :
    ∃ b o K A n, p = .loc b o ∧ Blk m b K A n ∧ K.writable = true ∧ 0 ≤ l ∧ 0 ≤ o ∧ o + l ≤ n := by
  simp only [writable', Bool.and_eq_true] at h
  obtain ⟨h, hw⟩ := h
  split at hw
  · next bl i ho =>
    obtain ⟨b, rfl, hb, hl⟩ := of_object ho
    simp only [readable', ho, Bool.and_eq_true, decide_eq_true_eq] at h
    exact ⟨b, i, _, _, _, rfl, .of hb hl, hw, h.1.1, h.1.2, h.2⟩
  · cases hw

/-- `p` is the start of a live object of the kind `K`. -/
theorem of_owned (h : owned' K m p = true) : ∃ b A n, p = .loc b 0 ∧ Blk m b K A n := by
  unfold owned' at h
  split at h
  · next bl i ho =>
    obtain ⟨b, rfl, hb, hl⟩ := of_object ho
    simp only [Bool.and_eq_true, beq_iff_eq] at h
    obtain ⟨rfl, rfl⟩ := h
    exact ⟨b, _, _, rfl, .of hb hl⟩
  · cases h

@[inherit_doc of_owned]
theorem of_heap (h : heap' m p = true) : ∃ b K A n, p = .loc b 0 ∧ Blk m b K A n ∧
    (K = .malloc ∨ K = .new ∨ K = .newArray) := by
  simp only [heap', Bool.or_eq_true] at h
  rcases h with (h | h) | h <;> obtain ⟨b, A, n, rfl, hb⟩ := of_owned h
  · exact ⟨b, _, _, _, rfl, hb, .inl rfl⟩
  · exact ⟨b, _, _, _, rfl, hb, .inr (.inl rfl)⟩
  · exact ⟨b, _, _, _, rfl, hb, .inr (.inr rfl)⟩

/-- An object that is new in `m'`. -/
theorem of_created (h : created' m m' p = true) :
    ∃ b K A n, p = .loc b 0 ∧ Blk m' b K A n ∧ m.dyn.size ≤ rank b := by
  unfold created' at h
  split at h
  · next hq =>
    obtain ⟨b, e, hb, hl⟩ := of_object hq
    cases e
    simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at h
    exact ⟨_, _, _, _, by rw [h.2], .of hb hl, by simp only [rank]; omega⟩
  · cases h

theorem moved_loc : moved' (.loc b o) l = .loc b (o + l) := rfl
theorem moved_zero : moved' p 0 = p := by cases p <;> simp [moved']

/-- What a statement says about a pointer into a known block, as facts for `omega`. -/
theorem readable_iff (hb : Blk m b K A n) : readable' m (.loc b o) l = true ↔ 0 ≤ l ∧ 0 ≤ o ∧ o + l ≤ n := by
  obtain ⟨bl, hb, hl, _, _, rfl⟩ := hb
  simp only [readable', object_of hb hl, Bool.and_eq_true, decide_eq_true_eq, and_assoc]

@[inherit_doc readable_iff]
theorem writable_iff (hb : Blk m b K A n) :
    writable' m (.loc b o) l = true ↔ (0 ≤ l ∧ 0 ≤ o ∧ o + l ≤ n) ∧ K.writable = true := by
  rw [writable', Bool.and_eq_true, readable_iff hb]
  obtain ⟨bl, hb, hl, rfl, _, rfl⟩ := hb
  simp only [object_of hb hl]

@[inherit_doc readable_iff]
theorem aligned_iff (hb : Blk m b K A n) : aligned' m (.loc b o) l = true ↔ (A : Int) % l = 0 ∧ o % l = 0 := by
  obtain ⟨bl, hb, hl, _, rfl, _⟩ := hb
  simp only [aligned', object_of hb hl, Bool.and_eq_true, beq_iff_eq]

@[inherit_doc readable_iff]
theorem owned_iff {K'} (hb : Blk m b K A n) : owned' K' m (.loc b o) = true ↔ K = K' ∧ o = 0 := by
  obtain ⟨bl, hb, hl, rfl, _⟩ := hb
  simp only [owned', object_of hb hl, Bool.and_eq_true, beq_iff_eq]

@[inherit_doc readable_iff]
theorem separate_iff {l' : Int} : separate' (.loc b i) l (.loc c j) l' = true ↔
    b ≠ c ∨ l ≤ 0 ∨ l' ≤ 0 ∨ i + l ≤ j ∨ j + l' ≤ i := by
  simp only [separate', Bool.or_eq_true, bne_iff_ne, decide_eq_true_eq, or_assoc]

/-- Both pointers lead into one object. -/
theorem of_distance (h : (distance' m p q).isSome = true) : ∃ b i j K A n, p = .loc b i ∧ q = .loc b j ∧
    Blk m b K A n ∧ (0 ≤ i ∧ i ≤ n ∧ 0 ≤ j ∧ j ≤ n) ∧ distance' m p q = some (j - i) := by
  unfold distance' at h ⊢
  split at h
  · next b i c j bl _ ho =>
    obtain ⟨_, e, hb, hl⟩ := of_object ho
    cases e
    split at h
    · next hc =>
      obtain ⟨rfl, hc⟩ := hc
      refine ⟨b, i, j, _, _, _, rfl, rfl, .of hb hl, hc, ?_⟩
      simp only; rw [ite_eq_left ⟨trivial, hc⟩]
    · cases h
  · cases h

theorem distance_eq (hb : Blk m b K A n) (h : 0 ≤ i ∧ i ≤ n ∧ 0 ≤ j ∧ j ≤ n := by cxx_side) :
    distance' m (.loc b i) (.loc b j) = some (j - i) := by
  obtain ⟨bl, hb, hl, _, _, rfl⟩ := hb
  simp only [distance', object_of hb hl]; rw [ite_eq_left ⟨trivial, h⟩]

/-! ## Contents -/

theorem bytes_eq (hb : Blk m b K A n) (ho : 0 ≤ o) :
    bytes' m (.loc b o) l = (List.range l.toNat).map fun i : Nat => byteAt m b (o + i) := by
  obtain ⟨bl, hb, hl, _⟩ := hb
  simp only [bytes', object_of hb hl]
  apply List.map_congr_left
  intro i _
  rw [byteAt_of hb (by omega), show (o + (i : Int)).toNat = o.toNat + i by omega]

theorem Has.bytes_eq {xs : List Byte} (h : Has m b o xs) (hb : Blk m b K A n) (ho : 0 ≤ o) (hn : l.toNat = xs.length) :
    bytes' m (.loc b o) l = xs := by
  rw [CxxProof.bytes_eq hb ho, hn]
  apply List.ext_getElem (by simp)
  intro i h1 h2
  rw [List.getElem_map, List.getElem_range, h.byte i h2, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem h2]; rfl

theorem has_bytes {xs : List Byte} (hb : Blk m b K A n) (ho : 0 ≤ o) (h : bytes' m (.loc b o) l = xs) :
    Has m b o xs := by
  subst h
  rw [CxxProof.bytes_eq hb ho]
  refine ⟨fun _ => hb.old, fun i hi => ?_⟩
  simp only [List.length_map, List.length_range] at hi
  simp [List.getD_eq_getElem?_getD, hi]

/-- The bytes are numbers. -/
theorem plain_iff (hb : Blk m b K A n) :
    plain' m (.loc b o) l = true ↔ (0 ≤ l ∧ 0 ≤ o ∧ o + l ≤ n) ∧ Nums m b o l.toNat := by
  rw [plain', Bool.and_eq_true, readable_iff hb]
  refine and_congr_right fun ho => ?_
  rw [bytes_eq hb ho.2.1]
  simp only [List.all_eq_true, List.mem_map, List.mem_range, forall_exists_index, and_imp, forall_apply_eq_imp_iff₂]
  constructor
  · intro h
    refine ⟨fun _ => hb.old, fun i hi => ?_⟩
    have := h i hi
    revert this
    cases byteAt m b (o + (i : Int)) <;> simp
  · intro h i hi
    obtain ⟨v, hv⟩ := h.byte i hi
    rw [hv]

/-- The bytes are numbers or parts of a pointer. -/
theorem initialized_iff (hb : Blk m b K A n) : initialized' m (.loc b o) l = true ↔
    (0 ≤ l ∧ 0 ≤ o ∧ o + l ≤ n) ∧ ∀ i, o ≤ i → i < o + l → byteAt m b i ≠ .undef := by
  rw [initialized', Bool.and_eq_true, readable_iff hb]
  refine and_congr_right fun ho => ?_
  rw [bytes_eq hb ho.2.1]
  simp only [List.all_eq_true, List.mem_map, List.mem_range, forall_exists_index, and_imp, forall_apply_eq_imp_iff₂]
  constructor
  · intro h i h0 h1
    have := h (i - o).toNat (by omega)
    rw [show o + ((i - o).toNat : Int) = i by omega] at this
    intro e; rw [e] at this; cases this
  · intro h i hi
    have := h (o + i) (by omega) (by omega)
    revert this
    cases byteAt m b (o + (i : Int)) <;> simp

/-- Names the number in `l` bytes. The second part is for `simp only`, where the statement uses it. -/
theorem of_number {l : Nat} (hb : Blk m b K A n) (h : (number' m (.loc b o) l).isSome = true) :
    ∃ v : BitVec (8 * l), Has m b o (leBytes l v) ∧ number' m (.loc b o) l = some v.toNat := by
  unfold number' at h ⊢
  split at h
  · next hr =>
    rw [ite_eq_left hr]
    have ho := ((readable_iff hb).mp hr).2.1
    have hv : ∀ xs : List Byte, (leNat xs).toOption.isSome = true → ∀ x ∈ xs, ∃ v, x = .val v := by
      intro xs
      induction xs with
      | nil => intro _ x hx; cases hx
      | cons y ys ih =>
        intro h
        cases y with
        | val v =>
          simp only [leNat] at h
          have : (leNat ys).toOption.isSome = true := by
            revert h; cases leNat ys <;> simp [Except.toOption]
          intro x hx
          rcases List.mem_cons.mp hx with rfl | hx
          · exact ⟨_, rfl⟩
          · exact ih this x hx
        | _ => simp [leNat, Except.toOption] at h
    have hv := hv _ h
    rw [bytes_eq hb ho] at hv ⊢
    simp only [Int.toNat_natCast] at hv ⊢
    obtain ⟨v, e⟩ := leBytes_of_bytes (fun i : Nat => byteAt m b (o + i)) l fun i hi => hv _ (by
      simp only [List.mem_map, List.mem_range]; exact ⟨i, hi, rfl⟩)
    refine ⟨v, has_bytes (l := l) hb ho (by rw [bytes_eq hb ho]; exact e), ?_⟩
    rw [e, leNat_leBytes, Nat.mod_eq_of_lt v.isLt]; rfl
  · cases h

/-- The other way, for a claim or for the conditions of an outside function. -/
theorem number_eq {l w : Nat} {v : BitVec w} (h : Has m b o (leBytes l v)) (hb : Blk m b K A n)
    (hn : 0 < l := by omega) :
    number' m (.loc b o) l = some (v.toNat % 2 ^ (8 * l)) := by
  have hr := h.nums.bound hb hn
  rw [number', ite_eq_left ((readable_iff hb).mpr ⟨by omega, hr⟩), h.bytes_eq hb hr.1 (by rw [length_leBytes]; rfl),
    leNat_leBytes]; rfl

theorem decode_ok {xs : List Byte} (h : (decodePtr xs).toOption = some q) : xs = ptrBytes q := by
  unfold decodePtr at h
  split at h
  · cases h
  · split at h
    · next e => cases h; exact eq_of_beq e
    · split at h
      · split at h
        · next e => cases h; exact eq_of_beq e
        · cases h
      · cases h

/-- Names the stored pointer. -/
theorem of_pointer (hb : Blk m b K A n) (h : (pointer' m (.loc b o)).isSome = true) :
    ∃ q, Has m b o (ptrBytes q) ∧ pointer' m (.loc b o) = some q := by
  obtain ⟨q, hq⟩ := Option.isSome_iff_exists.mp h
  refine ⟨q, ?_, hq⟩
  unfold pointer' at hq
  split at hq
  · next hr => exact has_bytes hb ((readable_iff hb).mp hr).2.1 (decode_ok hq)
  · cases hq

@[inherit_doc number_eq]
theorem pointer_eq (h : Has m b o (ptrBytes q)) (hb : Blk m b K A n) : pointer' m (.loc b o) = some q := by
  have hr := h.bound hb ptrBytes_ne (by rw [length_ptrBytes]; omega)
  rw [length_ptrBytes] at hr
  have hr : 0 ≤ o ∧ o + 8 ≤ (n : Int) := by omega
  rw [pointer', ite_eq_left ((readable_iff hb).mpr ⟨by omega, hr⟩),
    h.bytes_eq hb hr.1 (by rw [length_ptrBytes]; rfl), decode_ptrBytes]; rfl

/-! ## Texts -/

theorem of_untilZero : ∀ (xs : List Byte) (a l : Nat), untilZero' a xs = some l →
    ∃ (r : List (BitVec 8)) (ys : List Byte),
      xs = r.map Byte.val ++ .val 0#8 :: ys ∧ l = a + r.length ∧ ∀ x ∈ r, x ≠ 0#8
  | [], _, _, h => by cases h
  | .val v :: xs, a, l, h => by
    simp only [untilZero'] at h
    split at h
    · next hv => cases h; exact ⟨[], xs, by rw [hv]; rfl, rfl, nofun⟩
    · next hv =>
      obtain ⟨r, ys, rfl, rfl, h0⟩ := of_untilZero xs (a + 1) l h
      refine ⟨v :: r, ys, rfl, by simp only [List.length_cons]; omega, ?_⟩
      intro x hx
      rcases List.mem_cons.mp hx with rfl | hx
      · exact hv
      · exact h0 x hx
  | .undef :: _, _, _, h => by cases h
  | .frag _ _ :: _, _, _, h => by cases h
  | .nan _ _ :: _, _, _, h => by cases h

theorem untilZero_eq : ∀ (r : List (BitVec 8)) (ys : List Byte) (a : Nat), (∀ x ∈ r, x ≠ 0#8) →
    untilZero' a (r.map Byte.val ++ .val 0#8 :: ys) = some (a + r.length)
  | [], _, _, _ => rfl
  | x :: r, ys, a, h => by
    rw [List.map_cons, List.cons_append, untilZero', ite_eq_right (h x (by simp)),
      untilZero_eq r ys (a + 1) fun y hy => h y (by simp [hy]), List.length_cons]
    congr 1; omega

theorem drop_get {bl : Block} (h : m.block? b = some bl) (ho : 0 ≤ o) (i : Nat) :
    (bl.data.toList.drop o.toNat).getD i .undef = byteAt m b (o + i) := by
  rw [byteAt_of h (by omega), show (o + (i : Int)).toNat = o.toNat + i by omega]
  simp [List.getD_eq_getElem?_getD, Array.getD_eq_getD_getElem?]

/-- Names the text. -/
theorem of_length (hb : Blk m b K A n) (h : (length' m (.loc b o)).isSome = true) :
    ∃ r, Text m b o r ∧ (0 ≤ o ∧ o + (r.length + 1 : Nat) ≤ n) ∧ length' m (.loc b o) = some r.length := by
  obtain ⟨l, hn⟩ := Option.isSome_iff_exists.mp h
  have hb' := hb
  obtain ⟨bl, h1, hl, _⟩ := hb'
  have hn' := hn
  simp only [length', object_of h1 hl] at hn'
  split at hn'
  · next ho =>
    obtain ⟨r, ys, e, rfl, h0⟩ := of_untilZero _ _ _ hn'
    have t : Text m b o r := by
      refine ⟨⟨fun _ => hb.old, fun i hi => ?_⟩, h0⟩
      rw [← drop_get h1 ho, e]
      rw [length_text] at hi
      simp only [List.getD_eq_getElem?_getD]
      rw [show r.map Byte.val ++ Byte.val 0#8 :: ys = (r.map Byte.val ++ [Byte.val 0#8]) ++ ys by simp,
        List.getElem?_append_left (by rw [length_text]; exact hi)]
    exact ⟨r, t, t.bound hb, by rw [hn, Nat.zero_add]⟩
  · cases hn'

@[inherit_doc number_eq]
theorem length_eq {r : List (BitVec 8)} (h : Text m b o r) (hb : Blk m b K A n) :
    length' m (.loc b o) = some r.length := by
  have hr := h.bound hb
  obtain ⟨bl, h1, hl, _, _, rfl⟩ := hb
  simp only [length', object_of h1 hl]
  rw [ite_eq_left hr.1]
  have e : bl.data.toList.drop o.toNat =
      (r.map Byte.val ++ .val 0#8 :: (bl.data.toList.drop o.toNat).drop (r.length + 1)) := by
    apply List.ext_getElem?
    intro i
    by_cases hi : i < r.length + 1
    · have a := h.has.byte i (by rw [length_text]; exact hi)
      rw [← drop_get h1 hr.1] at a
      have hd : i < (bl.data.toList.drop o.toNat).length := by simp; omega
      rw [show r.map Byte.val ++ Byte.val 0#8 :: (bl.data.toList.drop o.toNat).drop (r.length + 1) =
        (r.map Byte.val ++ [Byte.val 0#8]) ++ (bl.data.toList.drop o.toNat).drop (r.length + 1) by simp,
        List.getElem?_append_left (by rw [length_text]; exact hi)]
      rw [List.getD_eq_getElem?_getD, List.getD_eq_getElem?_getD, List.getElem?_eq_getElem hd,
        List.getElem?_eq_getElem (by rw [length_text]; exact hi)] at a
      rw [List.getElem?_eq_getElem hd, List.getElem?_eq_getElem (by rw [length_text]; exact hi)]
      exact congrArg some a
    · rw [show r.map Byte.val ++ Byte.val 0#8 :: (bl.data.toList.drop o.toNat).drop (r.length + 1) =
        (r.map Byte.val ++ [Byte.val 0#8]) ++ (bl.data.toList.drop o.toNat).drop (r.length + 1) by simp,
        List.getElem?_append_right (by rw [length_text]; omega), length_text]
      simp only [List.getElem?_drop]; congr 1; omega
  rw [e, untilZero_eq r _ 0 h.nonzero, Nat.zero_add]

/-- The text has no character `c`. -/
theorem lacks_iff {c : Int} {r : List (BitVec 8)} (h : Text m b o r) (hb : Blk m b K A n) :
    lacks' m (.loc b o) c = true ↔ ∀ x ∈ r, (x.toNat : Int) ≠ c := by
  have hr := h.bound hb
  have e : bytes' m (.loc b o) r.length = r.map Byte.val :=
    (h.has.part 0 r.length).at.bytes_eq hb hr.1 (by simp) |>.trans (by simp)
  simp only [lacks', length_eq h hb, e, List.all_map, List.all_eq_true, Function.comp, bne_iff_ne]

/-! ## Constants -/

/-- Entry `i` of the constants, from the assumption about them. Then `blk_ofNats` and the like. -/
theorem constant_at {l : List (String × Block)} {x : String × Block}
    (h : (l.all fun (name, block) => m.glob.lookup name == some block) = true) (i : Nat)
    (hx : l[i]? = some x := by rfl) :
    m.block? (.glob x.1) = some x.2 := by
  have := List.all_eq_true.mp h x (List.mem_of_getElem? hx)
  exact eq_of_beq this

/-! ## What outside functions leave -/

theorem length_bytes : (bytes' m p l).length ≤ l.toNat := by
  unfold bytes'; split <;> simp

/-- What an outside function leaves unchanged, for each operation in its answer. -/
theorem same_taken (ho : 0 ≤ o := by omega) (hk : l.toNat = n := by first | rfl | omega) :
    Same (outside b o n) m (taken' m m' (.loc b o) l) := by
  subst hk
  refine (same_write m b o.toNat _).mono fun b' i _ h => ?_
  have := length_bytes (m := m') (p := .loc b o) (l := l)
  rcases h with h | h | h
  · exact .inl h
  · exact .inr (.inl (by omega))
  · exact .inr (.inr (by omega))

@[inherit_doc same_taken]
theorem same_takenIf {may : Bool} (ho : 0 ≤ o := by omega) (hk : l.toNat = n := by first | rfl | omega) :
    Same (outside b o n) m (takenIf' m m' may (.loc b o) l) := by
  rw [takenIf']; split
  · exact same_taken ho hk
  · exact .refl _ _
theorem takenIf_null {may : Bool} : takenIf' m m' may .null l = m := by simp [takenIf', taken']
@[inherit_doc same_taken]
theorem same_errno : Same (outside (.glob "(errno)") 0 4) m (errnoFrom' m m') := by
  rw [errnoFrom']; split
  · exact same_taken
  · exact .refl _ _

@[inherit_doc same_taken]
theorem same_grown : Quiet m (grown' m m') := by
  have h : ∀ b, Old m b → (grown' m m').block? b = m.block? b := by
    intro b hb
    cases b with
    | dyn l =>
      have := hb.rank; simp only [rank] at this
      simp only [grown', Mem.block?]
      rw [Array.getElem?_append_left (by omega)]
    | _ => rfl
  refine ⟨fun b _ bl _ hb => ⟨bl, by rw [h b (old_of hb), hb], rfl, rfl⟩,
    fun b _ _ hb => byteAt_congr (h b hb), ?_, rfl, rfl⟩
  simp [grown']

@[inherit_doc same_taken]
theorem same_released : Same (fun b' _ => b' ≠ b) m (released' m (.loc b o)) := same_modify ..

theorem same_calls {a : Nat} : Quiet m { m with calls := a } := same_of_blocks (fun _ => rfl) rfl rfl rfl

/-- The same for the whole call: `e` comes from the answer that `wp_ext_int` and the like give, and `s` from
`same_taken` and so on. -/
theorem same_answer {P} {x : Mem} {a a' : Nat} (e : m' = { x with calls := a }) (s : Same P m x) :
    Same P m { m' with calls := a' } := by
  subst e; exact (s.trans same_calls (fun _ _ _ h => h) (fun _ _ _ _ => trivial))

/-- To show that an outside function can answer, take `a := m.write b o.toNat xs`. -/
theorem taken_eq {a : Mem} {xs : List Byte} (h : Has a b o xs) (hb : Blk a b K A n) (ho : 0 ≤ o := by omega)
    (hn : l.toNat = xs.length := by first | rfl | omega) : taken' m a (.loc b o) l = m.write b o.toNat xs := by
  rw [taken', h.bytes_eq hb ho hn]

/-- What that memory holds. -/
theorem written (hb : Blk m b K A n) (xs : List Byte) (h : 0 ≤ o ∧ o + xs.length ≤ n := by cxx_side) :
    Has (m.write b o.toNat xs) b o xs ∧ Same (outside b o xs.length) m (m.write b o.toNat xs) := by
  have e : ((o.toNat : Nat) : Int) = o := by omega
  have h1 := has_write (o := o.toNat) (xs := xs) hb (by omega)
  have h2 := same_write m b o.toNat xs
  rw [e] at h1 h2; exact ⟨h1, h2⟩

theorem grown_self : grown' m m = m := by simp [grown']
theorem grown_push {bl : Block} : grown' m (m.push bl).2 = (m.push bl).2 := by
  simp only [grown', Mem.push]
  congr 1
  apply Array.ext_getElem?
  intro i
  simp only [Array.getElem?_append, Array.getElem?_push, Array.getElem?_extract, Array.size_push]
  grind

/-! ## Chains of entries -/

section
variable {low : Int} {size size' : Nat → Int} {each each' : Nat → Bool}

theorem walk_done : ∀ {f : Nat} {n : Nat} {other}, walk' n low size each other f n = true
  | 0, n, _ => by simp [walk']
  | f + 1, n, _ => by simp [walk']

theorem walk_step {n f i : Nat} (h : walk' n low size each false f i = true) (hi : i ≠ n) :
    ∃ f', f = f' + 1 ∧ i + low ≤ n ∧ each i = true ∧ low ≤ size i ∧ i + size i ≤ n ∧
      walk' n low size each false f' (i + (size i).toNat) = true := by
  cases f with
  | zero => simp only [walk', beq_iff_eq] at h; exact absurd h hi
  | succ f =>
    rw [walk', ite_eq_right hi] at h
    split at h
    · cases h
    · split at h
      · split at h
        · next h1 h2 h3 => exact ⟨f, rfl, by omega, h2, h3.1, h3.2, h⟩
        · cases h
      · cases h

theorem walk_push {n s : Nat} (h0 : 0 < low) (hs : size n = s) (hl : low ≤ s) (he : each n = true) :
    ∀ {f f' i : Nat}, f < f' → walk' n low size each false f i = true →
      walk' (n + s) low size each false f' i = true := by
  intro f
  induction f with
  | zero =>
    intro f' i hf h
    simp only [walk', beq_iff_eq] at h
    subst h
    obtain ⟨f', rfl⟩ : ∃ g, f' = g + 1 := ⟨f' - 1, by omega⟩
    rw [walk', ite_eq_right (by omega), ite_eq_right (by omega), ite_eq_left he, ite_eq_left (by omega), hs,
      Int.toNat_natCast]
    exact walk_done
  | succ f ih =>
    intro f' i hf h
    obtain ⟨f', rfl⟩ : ∃ g, f' = g + 1 := ⟨f' - 1, by omega⟩
    by_cases hi : i = n
    · subst hi
      rw [walk', ite_eq_right (by omega), ite_eq_right (by omega), ite_eq_left he, ite_eq_left (by omega), hs,
        Int.toNat_natCast]
      exact walk_done
    · obtain ⟨g, e, h1, h2, h3, h4, h5⟩ := walk_step h hi
      cases e
      rw [walk', ite_eq_right (by omega), ite_eq_right (by omega), ite_eq_left h2, ite_eq_left (by omega)]
      exact ih (by omega) h5

theorem walk_congr {n : Nat} (hc : ∀ i : Nat, i + low ≤ n → size' i = size i ∧ each' i = each i) :
    ∀ {f i : Nat}, walk' n low size each false f i = true → walk' n low size' each' false f i = true := by
  intro f
  induction f with
  | zero => intro i h; exact h
  | succ f ih =>
    intro i h
    by_cases hi : i = n
    · subst hi; exact walk_done
    · obtain ⟨g, e, h1, h2, h3, h4, h5⟩ := walk_step h hi
      cases e
      obtain ⟨e1, e2⟩ := hc i h1
      rw [walk', ite_eq_right hi, ite_eq_right (by omega), e1, e2, ite_eq_left h2, ite_eq_left ⟨h3, h4⟩]
      exact ih h5

/-- From the entry at `i` on, whole entries fill the first `n` bytes. `low` is the smallest size of an entry. -/
def Chain (n : Nat) (low : Int) (size : Nat → Int) (each : Nat → Bool) (i : Nat) : Prop :=
  ∃ f, walk' n low size each false f i = true

/-- What holds before the first round over the entries. -/
theorem Chain.of {n : Int} (h : chained' n low size each = true) : Chain n.toNat low size each 0 := by
  simp only [chained', Bool.and_eq_true, decide_eq_true_eq] at h
  exact ⟨_, h.2⟩

/-- One round: the entry at `i` fits, and the rest is a chain again. -/
theorem Chain.step {n i : Nat} (h : Chain n low size each i) (hi : i ≠ n) :
    (i + low ≤ n ∧ each i = true ∧ low ≤ size i ∧ i + size i ≤ n) ∧ Chain n low size each (i + (size i).toNat) := by
  obtain ⟨f, h⟩ := h
  obtain ⟨g, _, h1, h2, h3, h4, h5⟩ := walk_step h hi
  exact ⟨⟨h1, h2, h3, h4⟩, g, h5⟩

theorem chained_nil : chained' 0 low size each = true := by simp [chained', walk']

/-- Appends an entry of `s` bytes. -/
theorem chained_push {n s : Int} (h : chained' n low size each = true) (hs : size n.toNat = s)
    (he : each n.toNat = true)
    (h0 : 0 < low := by omega) (hl : low ≤ s := by omega) : chained' (n + s) low size each = true := by
  simp only [chained', Bool.and_eq_true, decide_eq_true_eq] at h ⊢
  refine ⟨by omega, ?_⟩
  rw [show (n + s).toNat = n.toNat + s.toNat by omega]
  exact walk_push h0 (by omega) (by omega) he (by omega) h.2

/-- Carries a chain over the step that wrote the new entry. -/
theorem chained_congr {n : Int} (h : chained' n low size each = true)
    (hc : ∀ i : Nat, i + low ≤ n → size' i = size i ∧ each' i = each i) : chained' n low size' each' = true := by
  simp only [chained', Bool.and_eq_true, decide_eq_true_eq] at h ⊢
  exact ⟨h.1, walk_congr (fun i hi => hc i (by omega)) h.2⟩

end

/-! ## Claims about what changed -/

theorem bytes_same {P} (hb : Blk m b K A n) (hb' : Blk m' b K A n) (s : Same P m m') (ho : 0 ≤ o)
    (hp : ∀ i, o ≤ i → i < o + l → P b i) : bytes' m (.loc b o) l = bytes' m' (.loc b o) l := by
  rw [bytes_eq hb ho, bytes_eq hb' ho]
  apply List.map_congr_left
  intro i hi
  rw [s.byte b _ (hp _ (by omega) (by have := List.mem_range.mp hi; omega)) hb.old]

/-- Bytes that a step leaves alone, for a claim. -/
theorem unchanged_of {P} (hb : Blk m b K A n) (hb' : Blk m' b K A n) (s : Same P m m')
    (hr : 0 ≤ l ∧ 0 ≤ o ∧ o + l ≤ n := by cxx_side) (hp : ∀ i, o ≤ i → i < o + l → P b i := by cxx_side) :
    unchanged' m m' (.loc b o) l = true := by
  simp only [unchanged', Bool.and_eq_true, readable_iff hb, readable_iff hb', beq_iff_eq]
  exact ⟨⟨hr, hr⟩, bytes_same hb hb' s hr.2.1 hp⟩

@[inherit_doc unchanged_of]
theorem compared_of {P} (hb : Blk m b K A n) (hb' : Blk m' b K A n) (s : Same P m m') (ho : 0 ≤ o := by cxx_side)
    (hp : ∀ i, o ≤ i → i < o + l → P b i := by cxx_side) : compared' m m' (.loc b o) l = true := by
  rw [compared', Bool.or_eq_true, beq_iff_eq]
  exact .inl (bytes_same hb hb' s ho hp)

end CxxProof
