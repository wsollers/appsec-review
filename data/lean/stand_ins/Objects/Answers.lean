import AppsecReviewProof.Objects.Calls
import AppsecReviewProof.Objects.Apart
/-! Answers of stand-ins that also read or rewrite storage next to the object they change. -/
set_option autoImplicit false
set_option linter.unusedVariables false

namespace CxxObjects.Store
open CxxModel CxxObjects
variable {n k : Nat}

theorem writeAt_self (d : Array Byte) (off : Nat) (xs : List Byte)
    (h : ∀ j (hj : j < xs.length), off + j < d.size → d[off + j]? = some xs[j]) : Mem.writeAt d off xs = d := by
  induction xs generalizing off with
  | nil => rfl
  | cons x xs ih =>
    have hd : d.setIfInBounds off x = d := by
      apply Array.ext_getElem?
      intro j
      rw [Array.getElem?_setIfInBounds]
      split
      · next e =>
        subst e
        split
        · next hs =>
          have := h 0 (by simp) (by simpa using hs)
          simpa using this.symm
        · next hs => exact (Array.getElem?_eq_none (by omega)).symm
      · rfl
    rw [Mem.writeAt, hd]
    refine ih (off + 1) fun j hj hs => ?_
    have := h (j + 1) (by simpa using hj) (by omega)
    rw [show off + 1 + j = off + (j + 1) by omega]
    simpa using this

/-- The memory after writing back the `n` bytes at `q`. Every object is as before. -/
def refresh (m : Mem) (q : Ptr) (n : Int) : Mem := taken m m q n

theorem refresh_block (m : Mem) (q : Ptr) (n : Int) (c : BlockId) : (refresh m q n).block? c = m.block? c := by
  cases q with
  | null => rfl
  | loc b i =>
    show (m.modifyBlock b fun x => { x with data := Mem.writeAt x.data i.toNat (bytes m (.loc b i) n) }).block? c = _
    rw [block_modify]
    cases hx : m.block? c with
    | none => rfl
    | some x =>
      simp only [Option.map_some]
      split
      · next e =>
        subst e
        have hd : Mem.writeAt x.data i.toNat (bytes m (.loc b i) n) = x.data := by
          by_cases hl : x.live = true
          · rw [bytes_eq m b i x hx hl n]
            refine writeAt_self _ _ _ fun j hj hs => ?_
            simp [hs]
          · have : bytes m (.loc b i) n = [] := by simp [bytes, object, hx, hl]
            rw [this]; rfl
        exact congrArg (fun d => some { x with data := d }) hd
      · rfl

theorem refresh_dyn (m : Mem) (q : Ptr) (n : Int) : (refresh m q n).dyn = m.dyn :=
  Array.ext_getElem? fun j => refresh_block m q n (.dyn j)

theorem refresh_step (m : Mem) (q : Ptr) (n : Int) : Step m (refresh m q n) [] [] where
  grows := by rw [refresh_dyn]; exact Nat.le_refl _
  strict := by
    cases q with
    | null => rfl
    | loc b i => cases b <;> rfl
  block b x h _ := ⟨x, by rw [refresh_block]; exact h, rfl, rfl, rfl, rfl, fun _ => rfl, fun _ _ => rfl⟩

theorem refresh_bytes (m : Mem) (q : Ptr) (n : Int) (p : Ptr) (l : Int) : bytes (refresh m q n) p l = bytes m p l := by
  have : object (refresh m q n) p = object m p := by
    cases p with
    | null => rfl
    | loc b i => simp only [object, refresh_block]
  simp only [bytes, this]

theorem still {m a : Mem} {p : Ptr} {l al : Int} {o : Owns} (h : Step m a [] []) (s : Solid m p l al o) :
    Same m a p l al o :=
  h.same s (fun _ h => by cases h) (fun _ h => by cases h) (fun _ _ _ h => by cases h) (fun _ _ h => by cases h)

theorem stored_refresh {m : Mem} {p : Ptr} {o : Owns} (h : stored n k m p = some o) (q : Ptr) (l : Int) :
    stored n k (refresh m q l) p = some o ∧ data (n := n) (refresh m q l) p = data (n := n) m p :=
  valid_same h (still (refresh_step m q l) (valid_solid h))

theorem stored_lent (m : Mem) (p : Ptr) : (owns (stored n k m p)).lent = [] := by
  cases h : stored n k m p with
  | none => rfl
  | some o =>
    obtain ⟨_, _, _, _, rfl⟩ := valid_iff.mp h
    rfl

theorem taken_size (m a : Mem) (p : Ptr) (n : Int) : (taken m a p n).dyn.size = m.dyn.size := by
  cases p with
  | null => rfl
  | loc b i => exact write_dyn_size m b _ _

/-- What a call wrote, gave back and added, told as a description tells it. -/
theorem frame {w a : Mem} {o r : Owns} (ho : o.lent = []) (hr : r.lent = [])
    (rest : a = { w with dyn := a.dyn, calls := a.calls }) (size : w.dyn.size ≤ a.dyn.size)
    (same : ∀ j, j < w.dyn.size → j ∉ o.blocks → j ∉ r.blocks → a.dyn[j]? = w.dyn[j]?) :
    a = { grown (privately (privately w a o) a r) a with calls := a.calls } := by
  have hs : (privately (privately w a o) a r).dyn.size = w.dyn.size := by simp [privately]
  have hd : (grown (privately (privately w a o) a r) a).dyn = a.dyn := by
    apply Array.ext_getElem?
    intro j
    show ((privately (privately w a o) a r).dyn ++ a.dyn.extract (privately (privately w a o) a r).dyn.size a.dyn.size)[j]? = _
    rw [hs]
    by_cases hj : j < w.dyn.size
    · have ha : j < a.dyn.size := by omega
      have hw := Array.getElem?_eq_getElem hj
      have hx := Array.getElem?_eq_getElem ha
      have e1 : ∀ y, r.keep j y (a.dyn.getD j y) = a.dyn[j] := fun y => by
        simp [Owns.keep, hr, Array.getD_eq_getD_getElem?, hx]
      have e2 : ∀ y, o.keep j y (a.dyn.getD j y) = a.dyn[j] := fun y => by
        simp [Owns.keep, ho, Array.getD_eq_getD_getElem?, hx]
      have hsame := same j hj
      rw [hx, hw] at hsame
      rw [Array.getElem?_append_left (by rw [hs]; exact hj)]
      simp only [privately, Array.getElem?_mapIdx, hw, Option.map_some, e1, e2, hx]
      by_cases h1 : j ∈ r.blocks
      · simp [h1]
      · by_cases h2 : j ∈ o.blocks
        · simp [h1, h2]
        · simp only [h1, h2, ite_false]
          exact (hsame h2 h1).symm
    · rw [Array.getElem?_append_right (by rw [hs]; omega), Array.getElem?_extract, hs]
      split
      · congr 1; omega
      · exact (Array.getElem?_eq_none (by omega)).symm
  have : ({ grown (privately (privately w a o) a r) a with calls := a.calls } : Mem) =
      { w with dyn := a.dyn, calls := a.calls } := by
    show ({ w with dyn := (grown (privately (privately w a o) a r) a).dyn, calls := a.calls } : Mem) = _
    rw [hd]
  exact rest.trans this.symm

theorem change_frame {m a : Mem} {p q : Ptr} {l : Int} {xs : List Byte} {bs : List Nat} {new : Array Block}
    {o r : Owns} (ha : a = refresh (change m p xs bs new) q l) (hl : xs.length = n) (hp : room m p n k = true)
    (hf : (⟨bs, []⟩ : Owns).has p = false) (ho : o.lent = []) (hr : r.lent = [])
    (hb : ∀ b ∈ bs, b ∈ o.blocks ∨ b ∈ r.blocks) :
    a = { grown (privately (privately (taken (taken m a p n) a q l) a o) a r) a with calls := a.calls } := by
  subst hl
  have hbytes : bytes a p xs.length = xs := by
    rw [ha, refresh_bytes]
    exact (change_bytes m p xs bs new k hp hf).1
  cases p with
  | null =>
    obtain ⟨_, _, _, e, _⟩ := room_iff.mp hp
    cases e
  | loc b i =>
    have e1 : taken m a (.loc b i) xs.length = m.write b i.toNat xs := by
      show m.write b i.toNat (bytes a (.loc b i) xs.length) = _
      rw [hbytes]
    have e2 : taken (m.write b i.toNat xs) a q l = taken (m.write b i.toNat xs) (change m (.loc b i) xs bs new) q l := by
      cases q with
      | null => rfl
      | loc c j =>
        show Mem.write _ c j.toNat (bytes a (.loc c j) l) = Mem.write _ c j.toNat (bytes (change m (.loc b i) xs bs new) (.loc c j) l)
        rw [ha, refresh_bytes]
    rw [e1, e2]
    have hsize : (m.write b i.toNat xs).dyn.size ≤ (change m (.loc b i) xs bs new).dyn.size := by
      simp [change]
    refine frame ho hr ?_ ?_ fun j hj h1 h2 => ?_
    · rw [ha]
      cases q with
      | null => rfl
      | loc c j => cases c <;> rfl
    · rw [taken_size, ha, refresh_dyn]
      exact hsize
    · rw [taken_size] at hj
      have hc : (change m (.loc b i) xs bs new).dyn[j]? = (m.write b i.toNat xs).dyn[j]? := by
        have hn : j ∉ bs := fun h => (hb j h).elim h1 h2
        simp [change, Array.getElem?_append, hj, hn]
      rw [ha]
      cases q with
      | null => exact hc
      | loc c j' =>
        show (Mem.modifyBlock _ c _).block? (.dyn j) = (Mem.modifyBlock _ c _).block? (.dyn j)
        rw [block_modify, block_modify]
        exact congrArg _ hc

/-- The memory after a call that failed and left everything as it was. -/
def again (m : Mem) (p : Ptr) (n : Int) (q : Ptr) (l : Int) : Mem := refresh (refresh m p n) q l

theorem again_step (m : Mem) (p : Ptr) (n : Int) (q : Ptr) (l : Int) : Step m (again m p n q l) [] [] := by
  show Step m (refresh (refresh m p n) q l) [] []
  simpa using (refresh_step m p n).trans (refresh_step _ q l)

theorem again_frame {m a : Mem} {p q : Ptr} {n l : Int} {o r : Owns} (ha : a = again m p n q l) (ho : o.lent = [])
    (hr : r.lent = []) :
    a = { grown (privately (privately (taken (taken m a p n) a q l) a o) a r) a with calls := a.calls } := by
  have e1 : taken m a p n = refresh m p n := by
    cases p with
    | null => rfl
    | loc b i =>
      show m.write b i.toNat (bytes a (.loc b i) n) = m.write b i.toNat (bytes m (.loc b i) n)
      rw [ha, again, refresh_bytes, refresh_bytes]
  have e2 : taken (refresh m p n) a q l = a := by
    cases q with
    | null => exact ha.symm
    | loc b i =>
      show (refresh m p n).write b i.toNat (bytes a (.loc b i) l) = a
      have : bytes a (.loc b i) l = bytes (refresh m p n) (.loc b i) l := by rw [ha, again, refresh_bytes]
      rw [this]
      exact ha.symm
  rw [e1, e2]
  exact frame ho hr rfl (Nat.le_refl _) fun _ _ _ _ => rfl

/-- An object that was made or remade, next to storage that was written back. -/
theorem remade {m a : Mem} {p q : Ptr} {l : Int} {free : List Nat} {kind c : Nat} {t : List Byte}
    (hn : 3 ≤ n) (hk : 16 % k = 0) (hnk : n % k = 0) (ha : a = refresh (put n m p free kind c t) q l)
    (hr : room m p n k = true) (hf : (⟨free, []⟩ : Owns).has p = false) :
    Step m a [(p, (n : Int))] free ∧ (∃ bs, stored n k a p = some ⟨bs, []⟩ ∧ ∀ b ∈ bs, m.dyn.size ≤ b) ∧
      (data (n := n) a p).1.count = c ∧ (data (n := n) a p).1.kind = kind ∧ table n a p = t := by
  obtain ⟨bs, hv, hnew, hd⟩ := put_valid (n := n) (k := k) m p free kind c t hn hk hnk hr hf
  have ht := put_table (k := k) m p free kind c t hn hd
  have hs := Step.of_call (o := ⟨free, []⟩) (room_readable hr) (put_kept (n := n) (k := k) m p free kind c t hn hr hf)
  obtain ⟨h1, h2⟩ := stored_refresh hv q l
  subst ha
  refine ⟨by simpa using hs.trans (refresh_step _ q l), ⟨bs, h1, hnew⟩, ?_, ?_, ?_⟩
  · rw [h2, hd]
  · rw [h2, hd]
  · rw [table, h2]; exact ht

theorem remade_frame {m a : Mem} {p q : Ptr} {l : Int} {free : List Nat} {kind c : Nat} {t : List Byte} {o r : Owns}
    (hn : 3 ≤ n) (ha : a = refresh (put n m p free kind c t) q l) (hp : room m p n k = true)
    (hf : (⟨free, []⟩ : Owns).has p = false) (ho : o.lent = []) (hr : r.lent = [])
    (hb : ∀ b ∈ free, b ∈ o.blocks ∨ b ∈ r.blocks) :
    a = { grown (privately (privately (taken (taken m a p n) a q l) a o) a r) a with calls := a.calls } :=
  change_frame (k := k) ha (length_bytes _ n hn) hp hf ho hr hb

theorem new_within {m : Mem} {bs : List Nat} (h : ∀ b ∈ bs, m.dyn.size ≤ b) (old : List Nat) :
    within m ⟨bs, []⟩ old = true := by
  simp only [within, List.all_eq_true, Bool.or_eq_true, decide_eq_true_eq]
  exact fun b hb => .inr (h b hb)

theorem within_of_mem {m : Mem} {o : Owns} {old : List Nat} (h : ∀ b ∈ o.blocks, b ∈ old) : within m o old = true := by
  simp only [within, List.all_eq_true, Bool.or_eq_true, List.contains_iff_mem]
  exact fun b hb => .inl (h b hb)

/-! ### One object -/

theorem made_ok {m a : Mem} {p : Ptr} {kind c : Nat} {t : List Byte} (hn : 3 ≤ n) (hk : 16 % k = 0) (hnk : n % k = 0)
    (ha : a = put n m p [] kind c t) (hr : room m p n k = true) :
    a = { grown (taken m a p n) a with calls := a.calls } ∧ gained (stored n k a p) m [] = true ∧
      (data (n := n) a p).1.count = c ∧ (data (n := n) a p).1.kind = kind ∧ table n a p = t := by
  have ha' : a = refresh (put n m p [] kind c t) .null 0 := ha
  obtain ⟨_, ⟨bs, hv, hnew⟩, h⟩ := remade hn hk hnk ha' hr (has_nil p)
  have hf := remade_frame (k := k) (o := {}) (r := {}) hn ha' hr (has_nil p) rfl rfl (fun _ h => by cases h)
  rw [privately_none, privately_none] at hf
  exact ⟨hf, by rw [hv]; exact new_within hnew [], h⟩

theorem made_bad {m a : Mem} {p : Ptr} {l : Int} (ha : a = refresh m p l) :
    a = { grown (taken m a p l) a with calls := a.calls } := by
  have hf := again_frame (q := .null) (l := 0) (o := {}) (r := {}) (show a = again m p l .null 0 from ha) rfl rfl
  rw [privately_none, privately_none] at hf
  exact hf

/-- The memory after the destructor of the object at `p`. -/
def ended (n k : Nat) (m : Mem) (p : Ptr) : Mem :=
  change m p (List.replicate n .undef) (owns (stored n k m p)).blocks #[]

theorem ended_ok {m : Mem} {p : Ptr} (h : (stored n k m p).isSome = true) :
    ended n k m p = { privately (taken m (ended n k m p) p n) (ended n k m p) (owns (stored n k m p)) with
      calls := (ended n k m p).calls } := by
  obtain ⟨o, ho⟩ := Option.isSome_iff_exists.mp h
  obtain ⟨_, bs, _, _, rfl⟩ := valid_iff.mp ho
  obtain ⟨hr, hp, _⟩ := valid_solid ho
  have e : ended n k m p = change m p (List.replicate n .undef) bs #[] := by rw [ended, ho]; rfl
  rw [e, ho]
  exact ended_kept (n := n) (k := k) m p _ bs (List.length_replicate ..) hr hp

/-! ### Two objects that share nothing. The first one changes. -/

theorem pair_ok {m a : Mem} {p q : Ptr} {kind c : Nat} {t : List Byte} (hn : 3 ≤ n) (hk : 16 % k = 0) (hnk : n % k = 0)
    (ha : a = refresh (put n m p (owns (stored n k m p)).blocks kind c t) q n)
    (h1 : (stored n k m p).isSome = true) (h2 : (stored n k m q).isSome = true)
    (ap : apart p n (owns (stored n k m p)) q n (owns (stored n k m q)) = true) :
    a = { grown (privately (privately (taken (taken m a p n) a q n) a (owns (stored n k m p))) a
      (owns (stored n k m q))) a with calls := a.calls } ∧
    gained (stored n k a p) m (blocks [(p, (n : Int), owns (stored n k m p))] ++
      blocks [(q, (n : Int), owns (stored n k m q))]) = true ∧
    gained (stored n k a q) m (blocks [(p, (n : Int), owns (stored n k m p))] ++
      blocks [(q, (n : Int), owns (stored n k m q))]) = true ∧
    apart p n (owns (stored n k a p)) q n (owns (stored n k a q)) = true ∧
    (data (n := n) a p).1.count = c ∧ (data (n := n) a p).1.kind = kind ∧ table n a p = t := by
  have lo := stored_lent (n := n) (k := k) m p
  have lr := stored_lent (n := n) (k := k) m q
  obtain ⟨o, ho⟩ := Option.isSome_iff_exists.mp h1
  obtain ⟨r, hr⟩ := Option.isSome_iff_exists.mp h2
  rw [ho] at lo ha
  rw [hr] at lr
  rw [ho, hr] at ap
  change a = refresh (put n m p o.blocks kind c t) q n at ha
  change apart p n o q n r = true at ap
  have so := valid_solid ho
  have sr := valid_solid hr
  have hf : (⟨o.blocks, []⟩ : Owns).has p = false := so.2.1
  obtain ⟨st, ⟨bs, hv, hnew⟩, h⟩ := remade hn hk hnk ha so.1 hf
  have hq : stored n k a q = some r := (valid_same hr (st.same_apart sr (apart_symm ap))).1
  rw [ho, hr, hv, hq]
  refine ⟨remade_frame (k := k) (o := o) (r := r) hn ha so.1 hf lo lr (fun _ h => .inl h), new_within hnew _, ?_, ?_, h⟩
  · exact within_of_mem fun b hb => List.mem_append_right _ (by simpa [blocks, owns] using hb)
  · exact apart_within ap (new_within hnew _) sr.old

theorem pair_bad {m a : Mem} {p q : Ptr} (ha : a = again m p n q n)
    (h1 : (stored n k m p).isSome = true) (h2 : (stored n k m q).isSome = true)
    (ap : apart p n (owns (stored n k m p)) q n (owns (stored n k m q)) = true) :
    a = { grown (privately (privately (taken (taken m a p n) a q n) a (owns (stored n k m p))) a
      (owns (stored n k m q))) a with calls := a.calls } ∧
    gained (stored n k a p) m (blocks [(p, (n : Int), owns (stored n k m p))] ++
      blocks [(q, (n : Int), owns (stored n k m q))]) = true ∧
    gained (stored n k a q) m (blocks [(p, (n : Int), owns (stored n k m p))] ++
      blocks [(q, (n : Int), owns (stored n k m q))]) = true ∧
    apart p n (owns (stored n k a p)) q n (owns (stored n k a q)) = true := by
  have hf := again_frame (o := owns (stored n k m p)) (r := owns (stored n k m q)) ha (stored_lent m p) (stored_lent m q)
  obtain ⟨o, ho⟩ := Option.isSome_iff_exists.mp h1
  obtain ⟨r, hr⟩ := Option.isSome_iff_exists.mp h2
  have st : Step m a [] [] := by rw [ha]; exact again_step ..
  have hp : stored n k a p = some o := (valid_same ho (still st (valid_solid ho))).1
  have hq : stored n k a q = some r := (valid_same hr (still st (valid_solid hr))).1
  rw [hp, hq]
  rw [ho, hr] at hf ap ⊢
  refine ⟨hf, ?_, ?_, ap⟩
  · exact within_of_mem fun b hb => List.mem_append_left _ (by simpa [blocks, owns] using hb)
  · exact within_of_mem fun b hb => List.mem_append_right _ (by simpa [blocks, owns] using hb)

/-! ### An object made from a row of others -/

theorem mem_row {p : Ptr} {c size : Int} {f : Ptr → Option Owns} {y : Thing} : y ∈ row p c size f ↔
    ∃ i : Nat, i < c.toNat ∧ y = (moved p (i * size), size, owns (f (moved p (i * size)))) := by
  simp only [row, List.mem_map, List.mem_range]
  constructor <;> rintro ⟨i, hi, e⟩ <;> exact ⟨i, hi, e.symm⟩

theorem row_same {p : Ptr} {c size : Int} {f g : Ptr → Option Owns}
    (h : ∀ i : Nat, i < c.toNat → g (moved p (i * size)) = f (moved p (i * size))) : row p c size g = row p c size f := by
  unfold row
  refine List.map_congr_left fun i hi => ?_
  rw [h i (List.mem_range.mp hi)]

theorem row_valid {p : Ptr} {c size : Int} {f : Ptr → Option Owns} : valid p c size f = true ↔
    0 ≤ c ∧ ∀ i : Nat, i < c.toNat → (f (moved p (i * size))).isSome = true := by
  simp only [valid, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true, List.mem_range]

theorem row_gained {m : Mem} {p : Ptr} {c size : Int} {f g : Ptr → Option Owns} (hv : valid p c size f = true)
    (h : ∀ i : Nat, i < c.toNat → g (moved p (i * size)) = f (moved p (i * size))) :
    gainedAll p c size g m (blocks (row p c size f)) = true := by
  obtain ⟨h0, hv⟩ := row_valid.mp hv
  simp only [gainedAll, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true, List.mem_range]
  refine ⟨h0, fun i hi => ?_⟩
  obtain ⟨o, ho⟩ := Option.isSome_iff_exists.mp (hv i hi)
  rw [h i hi, ho]
  refine within_of_mem fun b hb => List.mem_flatMap.mpr ⟨_, mem_row.mpr ⟨i, hi, rfl⟩, ?_⟩
  show b ∈ (owns (f (moved p (i * size)))).blocks
  rw [ho]
  exact hb

theorem row_apart {p q : Ptr} {l c size : Int} {o : Owns} {f : Ptr → Option Owns} : clear [(p, l, o)] (row q c size f) = true ↔
    ∀ i : Nat, i < c.toNat → apart p l o (moved q (i * size)) size (owns (f (moved q (i * size)))) = true := by
  simp only [clear, List.all_eq_true, List.mem_singleton, forall_eq]
  constructor
  · exact fun h i hi => h _ (mem_row.mpr ⟨i, hi, rfl⟩)
  · intro h y hy
    obtain ⟨i, hi, rfl⟩ := mem_row.mp hy
    exact h i hi

theorem row_lent (m : Mem) (q : Ptr) (c size : Int) : (together (row q c size (stored n k m))).lent = [] := by
  show List.flatMap _ _ = []
  rw [List.flatMap_eq_nil_iff]
  intro y hy
  obtain ⟨i, _, rfl⟩ := mem_row.mp hy
  exact stored_lent m _

/-- Each object of the row stays as it was. -/
theorem row_stays {m a : Mem} {p q : Ptr} {l c : Int} (st : Step m a [(p, l)] [])
    (hv : valid q c n (stored n k m) = true) (hc : clear [(p, l, {})] (row q c n (stored n k m)) = true) :
    ∀ i : Nat, i < c.toNat → stored n k a (moved q (i * n)) = stored n k m (moved q (i * n)) := by
  intro i hi
  obtain ⟨o, ho⟩ := Option.isSome_iff_exists.mp ((row_valid.mp hv).2 i hi)
  have ap := row_apart.mp hc i hi
  rw [ho] at ap ⊢
  exact (valid_same ho (Step.same_apart (r := {}) st (valid_solid ho) (apart_symm ap))).1

/-- `n`: size of the new object. `e`: size of one object of the row. -/
theorem listed_ok {e : Nat} {m a : Mem} {p q : Ptr} {c : Int} {kind d : Nat} {t : List Byte}
    (hn : 3 ≤ n) (hk : 16 % k = 0) (hnk : n % k = 0) (ha : a = refresh (put n m p [] kind d t) q (c * e))
    (hr : room m p n k = true) (hv : valid q c e (stored e k m) = true)
    (hd : distinct (row q c e (stored e k m)) = true)
    (hc : clear [(p, (n : Int), {})] (row q c e (stored e k m)) = true) :
    a = { grown (privately (taken (taken m a p n) a q (c * e)) a (together (row q c e (stored e k m)))) a with
      calls := a.calls } ∧
    gained (stored n k a p) m (blocks (row q c e (stored e k m))) = true ∧
    gainedAll q c e (stored e k a) m (blocks (row q c e (stored e k m))) = true ∧
    distinct (row q c e (stored e k a)) = true ∧
    clear [(p, (n : Int), owns (stored n k a p))] (row q c e (stored e k a)) = true ∧
    (data (n := n) a p).1.count = d ∧ (data (n := n) a p).1.kind = kind ∧ table n a p = t := by
  obtain ⟨st, ⟨bs, hb, hnew⟩, h⟩ := remade hn hk hnk ha hr (has_nil p)
  have hs := row_stays st hv hc
  have hf := remade_frame (k := k) (o := {}) (r := together (row q c e (stored e k m))) hn ha hr (has_nil p) rfl
    (row_lent m q c e) (fun _ h => by cases h)
  rw [privately_none] at hf
  refine ⟨hf, by rw [hb]; exact new_within hnew _, row_gained hv hs, by rw [row_same hs]; exact hd, ?_, h⟩
  rw [row_same hs, hb]
  refine row_apart.mpr fun i hi => ?_
  obtain ⟨o, ho⟩ := Option.isSome_iff_exists.mp ((row_valid.mp hv).2 i hi)
  have ap := row_apart.mp hc i hi
  rw [ho] at ap ⊢
  exact apart_within (o := {}) ap (new_within hnew _) (valid_solid ho).old

theorem listed_bad {e : Nat} {m a : Mem} {p q : Ptr} {l c : Int} (ha : a = again m p l q (c * e))
    (hv : valid q c e (stored e k m) = true) (hd : distinct (row q c e (stored e k m)) = true)
    (hc : clear [(p, l, {})] (row q c e (stored e k m)) = true) :
    a = { grown (privately (taken (taken m a p l) a q (c * e)) a (together (row q c e (stored e k m)))) a with
      calls := a.calls } ∧
    gainedAll q c e (stored e k a) m (blocks (row q c e (stored e k m))) = true ∧
    distinct (row q c e (stored e k a)) = true := by
  have st : Step m a [] [] := by rw [ha]; exact again_step ..
  have hs := row_stays (st.weaken (v := [(p, l)]) (cs := []) (fun _ h => by cases h) (fun _ h => by cases h)) hv hc
  have hf := again_frame (o := {}) (r := together (row q c e (stored e k m))) ha rfl (row_lent m q c e)
  rw [privately_none] at hf
  exact ⟨hf, row_gained hv hs, by rw [row_same hs]; exact hd⟩

/-! ### Keys that are texts -/

/-- A number for each text. -/
def code : List (BitVec 8) → Nat
  | [] => 0
  | b :: t => b.toNat + 1 + 257 * code t

theorem code_inj : ∀ {s t : List (BitVec 8)}, code s = code t → s = t
  | [], [], _ => rfl
  | [], b :: t, h => by simp only [code] at h; omega
  | b :: s, [], h => by simp only [code] at h; omega
  | b :: s, c :: t, h => by
    simp only [code] at h
    have hb := b.isLt
    have hc := c.isLt
    have h1 : b.toNat = c.toNat := by omega
    have h2 : code s = code t := by omega
    rw [BitVec.eq_of_toNat_eq h1, code_inj h2]

theorem search_lookup (c : Nat) (ks : List (List (BitVec 8) × Nat)) (t : List (BitVec 8)) (v : Nat)
    (h : ks.lookup t = some v) : search c (code t) (ks.map fun r => entry (code r.1, r.2)) = v := by
  induction ks with
  | nil => cases h
  | cons r rest ih =>
    obtain ⟨s, u⟩ := r
    simp only [List.map_cons, entry, search]
    by_cases e : t = s
    · subst e
      simp only [List.lookup_cons, BEq.rfl] at h
      cases h
      simp
    · have hb : (t == s) = false := beq_eq_false_iff_ne.mpr e
      simp only [List.lookup_cons, hb] at h
      rw [ite_eq_right fun hs => e (code_inj hs).symm]
      exact ih h

/-- A position as a value of two parts. -/
theorem spot_pair (h : Head) (i : Nat) (ys : List Byte) :
    spot h (ptrBytes (.loc (.dyn h.block) (i : Nat)) ++ ys) = i := by
  have : first (ptrBytes (.loc (.dyn h.block) (i : Nat)) ++ ys) = some (h.block, (i : Int)) := rfl
  simp [spot, this]

end CxxObjects.Store
