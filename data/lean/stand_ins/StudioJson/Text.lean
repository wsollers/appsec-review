import AppsecReviewProof.StudioJson.Entries
/-! The strings of the stand-in: what a valid `std::string` is, how one is made, and the calls that use them. -/
set_option autoImplicit false
set_option linter.unusedVariables false

namespace JsonStandIn
open CxxModel CxxObjects CxxObjects.Store Determination
open STATEMENT LIBRARY

/-! ### Bytes -/

theorem leBytes_succ {w : Nat} (n : Nat) (v : BitVec w) :
    leBytes (n + 1) v = .val (v.setWidth 8) :: leBytes n (v >>> 8) := by
  simp only [leBytes, List.range_succ_eq_map, List.map_cons, List.map_map]
  congr 1
  apply List.map_congr_left
  intro i _
  simp only [Function.comp, ← BitVec.shiftRight_add]
  rw [show 8 * i.succ = 8 + 8 * i by omega]

theorem leNat_leBytes : ∀ (n : Nat) {w : Nat} (v : BitVec w), leNat (leBytes n v) = .ok (v.toNat % 2 ^ (8 * n)) := by
  intro n
  induction n with
  | zero => intro w v; simp [leBytes, leNat, Nat.mod_one]
  | succ n ih =>
    intro w v
    rw [leBytes_succ, leNat, ih]
    simp only [BitVec.toNat_setWidth, BitVec.toNat_ushiftRight, Nat.shiftRight_eq_div_pow]
    rw [show 8 * (n + 1) = 8 + 8 * n by omega, Nat.pow_add, Nat.mod_mul]

theorem decode_ptrBytes (p : Ptr) : decodePtr (ptrBytes p) = .ok p := by
  cases p with
  | null => rfl
  | loc b o => simp [decodePtr, ptrBytes, List.range, List.range.loop]

theorem moved_zero (p : Ptr) : CxxObjects.moved p 0 = p := by cases p <;> simp [CxxObjects.moved]

theorem bytes_part {m : Mem} {p : Ptr} {N i l : Nat} (hr : CxxObjects.readable m p N = true) (h : i + l ≤ N) :
    CxxObjects.readable m (CxxObjects.moved p i) l = true ∧
      CxxObjects.bytes m (CxxObjects.moved p i) l = ((CxxObjects.bytes m p N).drop i).take l := by
  cases p with
  | null => simp [CxxObjects.readable, CxxObjects.object] at hr
  | loc b j =>
    cases hb : m.block? b with
    | none => simp [CxxObjects.readable, CxxObjects.object, hb] at hr
    | some x =>
      cases hl : x.live with
      | false => simp [CxxObjects.readable, CxxObjects.object, hb, hl] at hr
      | true =>
        have ho := object_live (i := j) hb hl
        have ho' := object_live (i := j + i) hb hl
        simp only [CxxObjects.readable, ho, Bool.and_eq_true, decide_eq_true_eq] at hr
        constructor
        · simp only [CxxObjects.moved, CxxObjects.readable, ho', Bool.and_eq_true, decide_eq_true_eq]; omega
        · simp only [CxxObjects.moved]
          rw [bytes_eq _ _ _ _ hb hl, bytes_eq _ _ _ _ hb hl]
          simp only [Int.toNat_natCast]
          apply List.ext_getElem
          · simp; omega
          · intro k h1 h2
            simp only [List.getElem_map, List.getElem_range, List.getElem_take, List.getElem_drop]
            congr 1
            omega

theorem heap_bytes {a : Mem} {s : Nat} {x : Block} {ys : List Byte} {i l : Nat} (h : a.dyn[s]? = some x)
    (hl : x.live = true) (hx : x.data = ys.toArray) (hi : i + l ≤ ys.length) :
    CxxObjects.readable a (.loc (.dyn s) i) l = true ∧
      CxxObjects.bytes a (.loc (.dyn s) i) l = (ys.drop i).take l := by
  have hb : a.block? (.dyn s) = some x := h
  constructor
  · simp only [CxxObjects.readable, object_live (i := (i : Int)) hb hl, hx, Bool.and_eq_true, decide_eq_true_eq,
      List.size_toArray]
    omega
  · rw [bytes_eq _ _ _ _ hb hl]
    simp only [Int.toNat_natCast, hx]
    apply List.ext_getElem
    · simp; omega
    · intro k h1 h2
      simp only [List.length_map, List.length_range] at h1
      simp only [List.getElem_map, List.getElem_range, List.getElem_take, List.getElem_drop,
        Array.getD_eq_getD_getElem?, List.getElem?_toArray]
      rw [List.getElem?_eq_getElem (by omega)]; rfl

/-! ### What a valid string is -/

theorem string_iff {m : Mem} {p : Ptr} {o : Owns} : CxxObjects.string m p = some o ↔ ∃ q n,
    stringParts m p = some (q, n) ∧ room m p 32 8 = true ∧ (stringText m p).isSome = true ∧
    CxxObjects.number m (CxxObjects.moved q n) 1 = some 0 ∧
    ((q = CxxObjects.moved p 16 ∧ n ≤ 15 ∧ o = {}) ∨ (q ≠ CxxObjects.moved p 16 ∧ ∃ b c x, q = .loc (.dyn b) 0 ∧
      CxxObjects.number m (CxxObjects.moved p 16) 8 = some c ∧ m.dyn[b]? = some x ∧ x.live = true ∧ x.kind = .new ∧
      x.data.size = c + 1 ∧ n ≤ c ∧ Owns.has ⟨[b], []⟩ p = false ∧ o = ⟨[b], []⟩)) := by
  constructor
  · intro h
    unfold CxxObjects.string at h
    split at h
    · cases h
    · rename_i q n hp
      split at h
      · rename_i hc
        split at h
        · rename_i hq
          split at h
          · rename_i hn
            cases h
            exact ⟨q, n, hp, hc.1, hc.2.1, hc.2.2, .inl ⟨hq, hn, rfl⟩⟩
          · cases h
        · rename_i hq
          split at h
          · rename_i b c hcap
            split at h
            · rename_i x hx
              split at h
              · rename_i hh
                cases h
                exact ⟨_, n, hp, hc.1, hc.2.1, hc.2.2,
                  .inr ⟨hq, b, c, x, rfl, hcap, hx, hh.1, hh.2.1, hh.2.2.1, hh.2.2.2.1, hh.2.2.2.2, rfl⟩⟩
              · cases h
            · cases h
          · cases h
      · cases h
  · intro h
    obtain ⟨q, n, hp, hr, ht, hz, h⟩ := h
    unfold CxxObjects.string
    rw [hp]
    rcases h with ⟨hq, hn, rfl⟩ | ⟨hne, b, c, x, rfl, hc, hx, h⟩
    · simp only []
      rw [ite_eq_left ⟨hr, ht, hz⟩, ite_eq_left hq, ite_eq_left hn]
    · obtain ⟨h1, h2, h3, h4, h5, rfl⟩ := h
      simp only []
      rw [ite_eq_left ⟨hr, ht, hz⟩, ite_eq_right hne, hc]
      simp only []
      rw [hx]
      simp only []
      rw [ite_eq_left ⟨h1, h2, h3, h4, h5⟩]

theorem string_solid {m : Mem} {p : Ptr} {o : Owns} (h : CxxObjects.string m p = some o) :
    Solid m p 32 8 o ∧ o.lent = [] := by
  obtain ⟨q, n, _, hr, _, _, h⟩ := string_iff.mp h
  rcases h with ⟨_, _, rfl⟩ | ⟨_, b, c, x, _, _, hx, h1, h2, _, _, h5, rfl⟩
  · exact ⟨⟨hr, has_nil p, fun _ hb => by cases hb⟩, rfl⟩
  · refine ⟨⟨hr, h5, fun b' hb => ?_⟩, rfl⟩
    cases List.mem_singleton.mp hb
    exact ⟨x, hx, h1, .inl h2⟩

theorem string_same {m a : Mem} {p : Ptr} {o : Owns} (h : CxxObjects.string m p = some o) (s : Same m a p 32 8 o) :
    CxxObjects.string a p = some o := by
  obtain ⟨q, n, hp, hr, ht, hz, h⟩ := string_iff.mp h
  obtain ⟨sr, sb, sh⟩ := s
  have rm : CxxObjects.readable m p (32 : Nat) = true := room_readable hr
  have ra : CxxObjects.readable a p (32 : Nat) = true := room_readable sr
  have sb' : CxxObjects.bytes a p (32 : Nat) = CxxObjects.bytes m p (32 : Nat) := sb
  have part : ∀ i l : Nat, i + l ≤ 32 →
      CxxObjects.readable a (CxxObjects.moved p i) l = CxxObjects.readable m (CxxObjects.moved p i) l ∧
      CxxObjects.bytes a (CxxObjects.moved p i) l = CxxObjects.bytes m (CxxObjects.moved p i) l := fun i l hl => by
    have h1 := bytes_part rm hl
    have h2 := bytes_part ra hl
    exact ⟨h2.1.trans h1.1.symm, by rw [h2.2, h1.2, sb']⟩
  have num : ∀ i l : Nat, i + l ≤ 32 →
      CxxObjects.number a (CxxObjects.moved p i) l = CxxObjects.number m (CxxObjects.moved p i) l := fun i l hl => by
    unfold CxxObjects.number
    rw [(part i l hl).1, (part i l hl).2]
  have e0 : CxxObjects.pointer a p = CxxObjects.pointer m p := by
    have h0 := part 0 8 (by omega)
    have hm : CxxObjects.moved p ((0 : Nat) : Int) = p := moved_zero p
    rw [hm] at h0
    have h1 : CxxObjects.readable a p 8 = CxxObjects.readable m p 8 := h0.1
    have h2 : CxxObjects.bytes a p 8 = CxxObjects.bytes m p 8 := h0.2
    unfold CxxObjects.pointer
    rw [h1, h2]
  have e8 : CxxObjects.number a (CxxObjects.moved p 8) 8 = CxxObjects.number m (CxxObjects.moved p 8) 8 :=
    num 8 8 (by omega)
  have e16 : CxxObjects.number a (CxxObjects.moved p 16) 8 = CxxObjects.number m (CxxObjects.moved p 16) 8 :=
    num 16 8 (by omega)
  have hp' : stringParts a p = some (q, n) := by rw [← hp]; unfold stringParts; rw [e0, e8]
  have text : stringText a p = stringText m p ∧
      CxxObjects.number a (CxxObjects.moved q n) 1 = CxxObjects.number m (CxxObjects.moved q n) 1 := by
    rcases h with ⟨hq, hn, _⟩ | ⟨_, b, c, x, hq, _, _, _, _, _, _, _, rfl⟩
    · subst hq
      have t := part 16 n (by omega)
      have t1 : CxxObjects.readable a (CxxObjects.moved p 16) n = CxxObjects.readable m (CxxObjects.moved p 16) n := t.1
      have t2 : CxxObjects.bytes a (CxxObjects.moved p 16) n = CxxObjects.bytes m (CxxObjects.moved p 16) n := t.2
      constructor
      · unfold stringText
        rw [hp, hp']
        simp only []
        rw [t1, t2]
      · have hm : CxxObjects.moved (CxxObjects.moved p 16) n = CxxObjects.moved p ((16 + n : Nat) : Int) := by
          cases p with
          | null => rfl
          | loc b i => simp only [CxxObjects.moved, Ptr.loc.injEq, true_and]; omega
        rw [hm]
        exact num (16 + n) 1 (by omega)
    · subst hq
      have hs : a.dyn[b]? = m.dyn[b]? := held_same sh b List.mem_cons_self
      have oj := fun j => object_same (m := m) (a := a) hs j
      have rj : ∀ j l : Int, CxxObjects.readable a (.loc (.dyn b) j) l = CxxObjects.readable m (.loc (.dyn b) j) l :=
        fun j l => by unfold CxxObjects.readable; rw [oj]
      have bj : ∀ j l : Int, CxxObjects.bytes a (.loc (.dyn b) j) l = CxxObjects.bytes m (.loc (.dyn b) j) l :=
        fun j l => by unfold CxxObjects.bytes; rw [oj]
      constructor
      · unfold stringText
        rw [hp, hp']
        simp only []
        rw [rj, bj]
      · simp only [CxxObjects.moved]
        unfold CxxObjects.number
        rw [rj, bj]
  refine string_iff.mpr ⟨q, n, hp', sr, by rw [text.1]; exact ht, by rw [text.2]; exact hz, ?_⟩
  rcases h with h | ⟨hne, b, c, x, hq, hc, hx, h1, h2, h3, h4, h5, rfl⟩
  · exact .inl h
  · have hs : a.dyn[b]? = m.dyn[b]? := held_same sh b List.mem_cons_self
    exact .inr ⟨hne, b, c, x, hq, by rw [e16]; exact hc, by rw [hs]; exact hx, h1, h2, h3, h4, h5, rfl⟩

/-! ### A new string -/

/-- A text of `n` letters and the zero byte after it. -/
def text (n : Nat) : List Byte := List.replicate n (.val 97#8) ++ [.val 0#8]

def textBlock (n : Nat) : Block := { kind := .new, data := (text n).toArray }

/-- The 32 bytes of a string with a text of `n` bytes in allocation `b`. -/
def words (n b : Nat) : List Byte :=
  ptrBytes (.loc (.dyn b) 0) ++ (leBytes 8 (BitVec.ofNat 64 n) ++ (leBytes 8 (BitVec.ofNat 64 n) ++ List.replicate 8 (.val 0#8)))

def newString (m : Mem) (p : Ptr) (n : Nat) : Mem := change m p (words n m.dyn.size) [] #[textBlock n]

theorem text_length (n : Nat) : (text n).length = n + 1 := by simp [text]
theorem words_length (n b : Nat) : (words n b).length = 32 := by simp [words, ptrBytes_length, leBytes]
theorem words_ptr (n b : Nat) : ((words n b).drop 0).take 8 = ptrBytes (.loc (.dyn b) 0) := by rfl
theorem words_count (n b : Nat) : ((words n b).drop 8).take 8 = leBytes 8 (BitVec.ofNat 64 n) := by rfl
theorem words_room (n b : Nat) : ((words n b).drop 16).take 8 = leBytes 8 (BitVec.ofNat 64 n) := by rfl

theorem plain_text (n : Nat) : plain (List.replicate n (.val 97#8)) = some (List.replicate n 97#8) := by
  induction n with
  | zero => rfl
  | succ n ih => rw [List.replicate_succ, plain, ih]; rfl

theorem until_text (n : Nat) : ∀ c, untilZero' c (text n) = some (c + n) := by
  unfold text
  induction n with
  | zero => intro c; simp [untilZero']
  | succ n ih =>
    intro c
    rw [List.replicate_succ, List.cons_append, untilZero', ite_eq_right (by decide), ih]
    congr 1; omega

theorem number_at {a : Mem} {p : Ptr} {i v : Nat} (R : CxxObjects.readable a p (32 : Nat) = true) (hi : i + 8 ≤ 32)
    (h : ((CxxObjects.bytes a p (32 : Nat)).drop i).take 8 = leBytes 8 (BitVec.ofNat 64 v)) (hv : v < 2 ^ 64) :
    CxxObjects.number a (CxxObjects.moved p i) 8 = some v := by
  have hp := bytes_part (l := 8) R hi
  unfold CxxObjects.number
  rw [ite_eq_left hp.1, hp.2, h, leNat_leBytes]
  show some ((BitVec.ofNat 64 v).toNat % 2 ^ (8 * 8)) = some v
  rw [BitVec.toNat_ofNat, show 2 ^ (8 * 8) = 2 ^ 64 from rfl, Nat.mod_mod, Nat.mod_eq_of_lt hv]

theorem fresh_has {m : Mem} {p : Ptr} {n k : Int} (hr : room m p n k = true) :
    Owns.has ⟨[m.dyn.size], []⟩ p = false := by
  obtain ⟨b, i, x, rfl, hx, _⟩ := room_iff.mp hr
  cases b with
  | dyn j =>
    have hj : m.dyn[j]? = some x := hx
    obtain ⟨hlt, _⟩ := Array.getElem?_eq_some_iff.mp hj
    simp [Owns.has]; omega
  | _ => rfl

theorem newString_ok {m a : Mem} {p : Ptr} {n : Nat} (e : a = newString m p n) (hn : n < 2 ^ 64)
    (hr : room m p 32 8 = true) :
    a = { CxxObjects.grown (CxxObjects.taken m a p 32) a with calls := a.calls } ∧
    CxxObjects.string a p = some ⟨[m.dyn.size], []⟩ ∧
    CxxObjects.number a (CxxObjects.moved p 8) 8 = some n ∧
    CxxObjects.pointer a p = some (.loc (.dyn m.dyn.size) 0) ∧
    length' a (.loc (.dyn m.dyn.size) 0) = some n := by
  have hr' : room m p ((words n m.dyn.size).length : Nat) (8 : Nat) = true := by rw [words_length]; exact hr
  have hp0 : p ≠ .null := by
    intro h; subst h; simp [room, CxxObjects.writable, CxxObjects.readable, CxxObjects.object] at hr
  have hf := change_frame (n := 32) (k := 8) (q := .null) (l := 0) (o := {}) (r := {})
    (show a = refresh (change m p (words n m.dyn.size) [] #[textBlock n]) .null 0 from e)
    (words_length _ _) hr (has_nil p) rfl rfl (fun _ h => by cases h)
  rw [privately_none, privately_none] at hf
  have hb : CxxObjects.bytes a p ((words n m.dyn.size).length : Nat) = words n m.dyn.size ∧
      room a p ((words n m.dyn.size).length : Nat) (8 : Nat) = true := by
    rw [e]; exact change_bytes m p _ [] #[textBlock n] (8 : Nat) hr' (has_nil p)
  rw [words_length] at hb
  have hd : a.dyn[m.dyn.size]? = some (textBlock n) := by
    rw [e]; exact change_new m p (words n m.dyn.size) [] #[textBlock n] hp0 0
  have R : CxxObjects.readable a p (32 : Nat) = true := room_readable hb.2
  have h8 : CxxObjects.number a (CxxObjects.moved p 8) 8 = some n :=
    number_at (i := 8) R (by omega) (by rw [hb.1, words_count]) hn
  have h16 : CxxObjects.number a (CxxObjects.moved p 16) 8 = some n :=
    number_at (i := 16) R (by omega) (by rw [hb.1, words_room]) hn
  have h0 : CxxObjects.pointer a p = some (.loc (.dyn m.dyn.size) 0) := by
    have h := bytes_part (i := 0) (l := 8) R (by omega)
    have hm : CxxObjects.moved p ((0 : Nat) : Int) = p := moved_zero p
    rw [hm, hb.1, words_ptr] at h
    have h1 : CxxObjects.readable a p 8 = true := h.1
    have h2 : CxxObjects.bytes a p 8 = ptrBytes (.loc (.dyn m.dyn.size) 0) := h.2
    unfold CxxObjects.pointer
    rw [ite_eq_left h1, h2, decode_ptrBytes]; rfl
  have hparts : stringParts a p = some (.loc (.dyn m.dyn.size) 0, n) := by unfold stringParts; rw [h0, h8]
  have hall := heap_bytes (i := 0) (l := n) (ys := text n) hd rfl rfl (by rw [text_length]; omega)
  have htext : stringText a p = some (List.replicate n 97#8) := by
    have h1 : CxxObjects.readable a (.loc (.dyn m.dyn.size) 0) n = true := hall.1
    have h2 : CxxObjects.bytes a (.loc (.dyn m.dyn.size) 0) n = List.replicate n (.val 97#8) := by
      refine hall.2.trans ?_
      simp [text]
    unfold stringText
    rw [hparts]
    simp only []
    rw [ite_eq_left h1, h2, plain_text]
  have hz : CxxObjects.number a (CxxObjects.moved (.loc (.dyn m.dyn.size) 0) n) 1 = some 0 := by
    have h := heap_bytes (i := n) (l := 1) (ys := text n) hd rfl rfl (by rw [text_length]; omega)
    have h2 : ((text n).drop n).take 1 = [.val 0#8] := by simp [text]
    rw [h2] at h
    have hm : CxxObjects.moved (.loc (.dyn m.dyn.size) 0) n = .loc (.dyn m.dyn.size) (n : Nat) := by
      simp [CxxObjects.moved]
    rw [hm]
    unfold CxxObjects.number
    rw [ite_eq_left h.1, h.2]; rfl
  have hne : (.loc (.dyn m.dyn.size) 0 : Ptr) ≠ CxxObjects.moved p 16 := by
    intro h
    have hh := fresh_has hr
    cases p with
    | null => exact hp0 rfl
    | loc b i =>
      simp only [CxxObjects.moved, Ptr.loc.injEq] at h
      rw [← h.1] at hh
      simp [Owns.has] at hh
  refine ⟨hf, string_iff.mpr ⟨_, n, hparts, hb.2, by rw [htext]; rfl, hz, .inr ⟨hne, m.dyn.size, n, textBlock n, rfl,
    h16, hd, rfl, rfl, ?_, Nat.le_refl _, fresh_has hr, rfl⟩⟩, h8, h0, ?_⟩
  · show (text n).toArray.size = n + 1
    rw [List.size_toArray, text_length]
  · have ho : object' a (.loc (.dyn m.dyn.size) 0) = some (textBlock n, 0) :=
      object_live (i := 0) (show a.block? (.dyn m.dyn.size) = some (textBlock n) from hd) rfl
    unfold length'
    rw [ho]
    simp only []
    rw [ite_eq_left (by decide)]
    show untilZero' 0 (text n) = some n
    rw [until_text, Nat.zero_add]

/-! ### The calls -/

section
variable {m : Mem} {p q : Ptr}

/-- How many bytes the string has that is made from the JSON value at `q`. -/
def made (m : Mem) (q : Ptr) : Nat := if meaning.bytes' m q < 2 ^ 64 then meaning.bytes' m q else 0

theorem made_lt : made m q < 2 ^ 64 := by unfold made; split <;> omega

theorem ok38 (h : Covered38 meaning m p q) (hk : meaning.kind' m q = .string') :
    Answer38 meaning m p q (.ok .unit (newString m p (made m q))) := by
  obtain ⟨⟨⟨hv, hw⟩, ha⟩, ap⟩ := h
  have hr : room m p 32 8 = true := room_of hw ha
  generalize e : newString m p (made m q) = a
  obtain ⟨h1, h2, h3, h4, h5⟩ := newString_ok e.symm made_lt hr
  obtain ⟨o, ho⟩ := Option.isSome_iff_exists.mp hv
  have ho' : stored 136 8 m q = some o := ho
  rw [ho] at ap
  have st : Step m a [(p, 32)] [] := Step.of_making (room_readable hr) h1
  have same := st.same_apart (r := {}) (valid_solid ho') (apart_symm ap)
  have hv' : (meaning.json' a q).isSome = true := by rw [lawful.json_same' _ _ _ _ ho same]; rfl
  have hb : meaning.bytes' a q = meaning.bytes' m q := lawful.bytes_same' _ _ _ _ ho same
  have hnum : number' a (moved' p 8) 8 = some (made m q) := h3
  have hptr : pointer' a p = some (.loc (.dyn m.dyn.size) 0) := h4
  have hlen : length' a ((pointer' a p).getD .null) = some (made m q) := by rw [hptr]; exact h5
  have hn : ((meaning.bytes' a q : Nat) : Int) < 18446744073709551616 → made m q = meaning.bytes' a q := fun hl => by
    rw [hb] at hl ⊢
    exact ite_eq_left (by omega)
  have hg : gained (CxxObjects.string a p) m [] = true := by
    rw [h2]; exact new_within (fun b hb => by cases List.mem_singleton.mp hb; exact Nat.le_refl _) _
  exact ⟨h1, fun _ => ⟨hv, fun _ => ⟨⟨hv', fun _ => by rw [hnum]; rfl⟩,
      fun _ => ⟨hv', fun _ _ => ⟨by rw [hptr]; rfl, by rw [hlen]; rfl⟩⟩⟩⟩,
    ⟨⟨hg, hk⟩, fun hl => by rw [hnum]; exact congrArg Nat.cast (hn hl)⟩,
    fun hl _ => by rw [hlen]; exact congrArg Nat.cast (hn hl)⟩

theorem bad38 (h : Covered38 meaning m p q) : Answer38 meaning m p q (.threw .null (refresh m p 32)) := made_bad rfl

theorem ok43 (h : Covered43 meaning m p q) : Answer43 meaning m p q (.ok .unit (newString m p 2)) := by
  obtain ⟨⟨⟨_, hw⟩, ha⟩, _⟩ := h
  obtain ⟨h1, h2, _⟩ := newString_ok (n := 2) rfl (by decide) (room_of hw ha)
  refine ⟨h1, ?_⟩
  show gained (CxxObjects.string _ p) m [] = true
  rw [h2]; exact new_within (fun b hb => by cases List.mem_singleton.mp hb; exact Nat.le_refl _) _

theorem bad43 (h : Covered43 meaning m p q) : Answer43 meaning m p q (.threw .null (refresh m p 32)) := made_bad rfl

theorem kept_string {a : Mem} {o : Owns} (h : CxxObjects.string m q = some o) (h' : CxxObjects.string a q = some o) :
    gained (CxxObjects.string a q) m (blocks [(q, 32, owns (CxxObjects.string m q))]) = true := by
  rw [h, h']
  exact within_of_mem fun b hb => by simpa [blocks, owns] using hb

theorem ok44 (h : Covered44 meaning m p q) :
    Answer44 meaning m p q (.ok .unit (refresh (newRef m p .null) q 32)) := by
  obtain ⟨⟨⟨hs, hw⟩, ha⟩, ap⟩ := h
  obtain ⟨o, ho⟩ := Option.isSome_iff_exists.mp hs
  have hr : room m p (144 : Nat) (8 : Nat) = true := room_of hw ha
  generalize e : refresh (newRef m p .null) q 32 = a
  have e' : a = refresh (put 144 m p [] 0 0 [.frag .null 0]) q 32 := e.symm
  obtain ⟨st, ⟨bs, hv, hnew⟩, _, _, tb⟩ := remade (n := 144) (k := 8) (by decide) (by decide) (by decide) e' hr (has_nil p)
  obtain ⟨sol, hl⟩ := string_solid ho
  have hown : owns (CxxObjects.string m q) = o := by rw [ho]; rfl
  have ap' : apart p 144 {} q 32 o = true := by rw [← hown]; exact ap
  have hs' := string_same ho (st.same_apart (r := {}) sol (apart_symm ap'))
  have hf := remade_frame (n := 144) (k := 8) (o := {}) (r := o) (by decide) e' hr (has_nil p) rfl hl (fun _ h => by cases h)
  rw [privately_none, ← hown] at hf
  have hv' : meaning.ref' a p = some ⟨bs, []⟩ := hv
  refine ⟨hf, ⟨⟨?_, kept_string ho hs'⟩, ?_⟩, refers_of tb⟩
  · rw [hv']; exact new_within hnew _
  · rw [hv', hs']
    exact apart_within (o := {}) (o' := ⟨bs, []⟩) ap' (new_within hnew _) sol.old

theorem bad44 (h : Covered44 meaning m p q) : Answer44 meaning m p q (.threw .null (again m p 144 q 32)) := by
  obtain ⟨⟨⟨hs, _⟩, _⟩, _⟩ := h
  obtain ⟨o, ho⟩ := Option.isSome_iff_exists.mp hs
  obtain ⟨sol, hl⟩ := string_solid ho
  have hown : owns (CxxObjects.string m q) = o := by rw [ho]; rfl
  have hf := again_frame (p := p) (n := 144) (o := {}) (r := o) (rfl : again m p 144 q 32 = _) rfl hl
  rw [privately_none, ← hown] at hf
  exact ⟨hf, kept_string ho (string_same ho (still (again_step m p 144 q 32) sol))⟩
end

end JsonStandIn
