import AppsecReviewProof.StudioJson.Base
/-! What the stand-in answers to each call whose text does not matter, and that the description of the call allows it. -/
set_option autoImplicit false
set_option linter.unusedVariables false

namespace JsonStandIn
open CxxModel CxxObjects CxxObjects.Store Determination
open STATEMENT LIBRARY

variable {m : Mem} {p q r : Ptr} {c : BitVec 64}

/-! ### Values and lists of values -/

theorem ok0 (h : Covered0 meaning m p) : Answer0 meaning m p (.ok .unit (ended 136 8 m p)) :=
  ⟨ended_ok (n := 136) (k := 8) h, trivial⟩

theorem ok1 (h : Covered1 meaning m p q c) : Answer1 meaning m p q c
    (.ok .unit (refresh (newJson m p [] .array' c.toNat) q ((c.toNat : Int) * 144))) := by
  obtain ⟨-, ⟨⟨⟨⟨⟨⟨⟨hv, _⟩, hw⟩, ha⟩, hd⟩, hc⟩, _⟩, _⟩⟩ := h
  obtain ⟨h1, h2, h3, h4, h5, h6, h7, h8⟩ := listed_ok (n := 136) (k := 8) (e := 144)
    (by decide) (by decide) (by decide) rfl (room_of hw ha) hv hd hc
  exact ⟨h1, ⟨⟨⟨h2, h3⟩, h4⟩, h5⟩, .inl (.inl (kind_of h7))⟩

theorem bad1 (h : Covered1 meaning m p q c) : Answer1 meaning m p q c
    (.threw .null (again m p 136 q ((c.toNat : Int) * 144))) := by
  obtain ⟨-, ⟨⟨⟨⟨⟨⟨⟨hv, _⟩, hw⟩, ha⟩, hd⟩, hc⟩, _⟩, _⟩⟩ := h
  exact listed_bad (e := 144) rfl hv hd hc

theorem ok2 (h : Covered2 meaning m p q c) : Answer2 meaning m p q c
    (.ok .unit (refresh (newJson m p [] .array' c.toNat) q ((c.toNat : Int) * 144))) := by
  obtain ⟨-, ⟨⟨⟨⟨⟨⟨⟨hv, _⟩, hw⟩, ha⟩, hd⟩, hc⟩, _⟩, _⟩⟩ := h
  obtain ⟨h1, h2, h3, h4, h5, h6, h7, h8⟩ := listed_ok (n := 136) (k := 8) (e := 144)
    (by decide) (by decide) (by decide) rfl (room_of hw ha) hv hd hc
  exact ⟨h1, ⟨⟨⟨⟨h2, h3⟩, h4⟩, h5⟩, kind_of h7⟩, congrArg (Nat.cast : Nat → Int) h6⟩

theorem bad2 (h : Covered2 meaning m p q c) : Answer2 meaning m p q c
    (.threw .null (again m p 136 q ((c.toNat : Int) * 144))) := by
  obtain ⟨-, ⟨⟨⟨⟨⟨⟨⟨hv, _⟩, hw⟩, ha⟩, hd⟩, hc⟩, _⟩, _⟩⟩ := h
  exact listed_bad (e := 144) rfl hv hd hc

theorem ok3 (h : Covered3 meaning m p q c) : Answer3 meaning m p q c
    (.ok .unit (refresh (newJson m p [] .object' c.toNat) q ((c.toNat : Int) * 144))) := by
  obtain ⟨-, ⟨⟨⟨⟨⟨⟨⟨hv, _⟩, hw⟩, ha⟩, hd⟩, hc⟩, _⟩, _⟩⟩ := h
  obtain ⟨h1, h2, h3, h4, h5, h6, h7, h8⟩ := listed_ok (n := 136) (k := 8) (e := 144)
    (by decide) (by decide) (by decide) rfl (room_of hw ha) hv hd hc
  exact ⟨h1, ⟨⟨⟨⟨h2, h3⟩, h4⟩, h5⟩, kind_of h7⟩, Int.ofNat_le.mpr (Nat.le_of_eq h6)⟩

theorem bad3 (h : Covered3 meaning m p q c) : Answer3 meaning m p q c
    (.threw .null (again m p 136 q ((c.toNat : Int) * 144))) := by
  obtain ⟨-, ⟨⟨⟨⟨⟨⟨⟨hv, _⟩, hw⟩, ha⟩, hd⟩, hc⟩, _⟩, _⟩⟩ := h
  exact listed_bad (e := 144) rfl hv hd hc

theorem ok4 {b : Bool} (h : Covered4 meaning m p q r b) : Answer4 meaning m p q r b
    (.ok .unit (newJson m p [] .null' 0)) := by
  obtain ⟨⟨⟨_, hw⟩, ha⟩, _⟩ := h
  obtain ⟨h1, h2, h3, _⟩ := made_json rfl hw ha
  exact ⟨h1, h2, fun _ => by rw [h3]; decide⟩

theorem bad4 {b : Bool} (h : Covered4 meaning m p q r b) : Answer4 meaning m p q r b
    (.threw .null (refresh m p 136)) := made_bad rfl

/-- How many elements an array has after one more, if it was null or an array. -/
def pushed (m : Mem) (p : Ptr) : Nat := if meaning.kind' m p = .null' then 1 else meaning.count' m p + 1

theorem ok5 (h : Covered5 meaning m p q) (hk : meaning.kind' m p = .null' ∨ meaning.kind' m p = .array') :
    Answer5 meaning m p q
      (.ok .unit (refresh (newJson m p (owns (meaning.json' m p)).blocks .array' (pushed m p)) q 136)) := by
  obtain ⟨⟨h1, h2⟩, ap⟩ := h
  obtain ⟨f, gp, gq, ap', hc, hk', _⟩ := pair_ok (n := 136) (k := 8) (by decide) (by decide) (by decide) rfl h1 h2 ap
  have hc' : meaning.count' (refresh (newJson m p (owns (meaning.json' m p)).blocks .array' (pushed m p)) q 136) p
      = pushed m p := hc
  exact ⟨f, fun _ _ _ => ⟨h1, fun _ _ => ⟨h1, fun _ => h1⟩⟩, ⟨⟨⟨⟨⟨⟨gp, gq⟩, ap'⟩, hk⟩, kind_of hk'⟩,
    fun e => by rw [hc']; simp [pushed, e]⟩, fun e => by rw [hc']; simp [pushed, e]⟩⟩

theorem bad5 (h : Covered5 meaning m p q) : Answer5 meaning m p q (.threw .null (again m p 136 q 136)) := by
  obtain ⟨⟨h1, h2⟩, ap⟩ := h
  obtain ⟨f, gp, gq, ap'⟩ := pair_bad (n := 136) (k := 8) rfl h1 h2 ap
  exact ⟨f, ⟨h1, fun _ _ => h1⟩, ⟨fun _ => gp, gq⟩, fun _ => ap'⟩

theorem ok6 (h : Covered6 meaning m p q) : Answer6 meaning m p q
    (.ok (.ptr p) (refresh (put 136 m p (owns (meaning.json' m p)).blocks (codeOf (meaning.kind' m q))
      (meaning.count' m q) (table 136 m q)) q 136)) := by
  obtain ⟨⟨h1, h2⟩, ap⟩ := h
  obtain ⟨f, gp, gq, ap', hc, hk', _⟩ := pair_ok (n := 136) (k := 8) (by decide) (by decide) (by decide) rfl h1 h2 ap
  exact ⟨f, _, rfl, fun _ _ _ _ => h2, ⟨⟨⟨⟨gp, gq⟩, ap'⟩, rfl⟩, kind_of hk'⟩, congrArg (Nat.cast : Nat → Int) hc⟩

/-! ### Questions about the kind -/

/-- The answer to a question that is true exactly for these kinds. -/
def isKind (m : Mem) (P : Prop) [Decidable P] : Outcome Val := .ok (.int 1 (b2i 1 (decide P))) m

theorem ok7 (h : Covered7 meaning m p) : Answer7 meaning m p (isKind m (meaning.kind' m p = .null')) :=
  ⟨rfl, _, rfl, truth_iff h decide_eq_true_iff⟩
theorem ok8 (h : Covered8 meaning m p) : Answer8 meaning m p (isKind m (meaning.kind' m p = .boolean')) :=
  ⟨rfl, _, rfl, truth_iff h decide_eq_true_iff⟩
theorem ok9 (h : Covered9 meaning m p) : Answer9 meaning m p (isKind m
    ((meaning.kind' m p = .number_integer' ∨ meaning.kind' m p = .number_unsigned') ∨ meaning.kind' m p = .number_float')) :=
  ⟨rfl, _, rfl, truth_iff h decide_eq_true_iff⟩
theorem ok10 (h : Covered10 meaning m p) : Answer10 meaning m p (isKind m
    (meaning.kind' m p = .number_integer' ∨ meaning.kind' m p = .number_unsigned')) :=
  ⟨rfl, _, rfl, truth_iff h decide_eq_true_iff⟩
theorem ok11 (h : Covered11 meaning m p) : Answer11 meaning m p (isKind m (meaning.kind' m p = .number_float')) :=
  ⟨rfl, _, rfl, truth_iff h decide_eq_true_iff⟩
theorem ok12 (h : Covered12 meaning m p) : Answer12 meaning m p (isKind m (meaning.kind' m p = .object')) :=
  ⟨rfl, _, rfl, truth_iff h decide_eq_true_iff⟩
theorem ok13 (h : Covered13 meaning m p) : Answer13 meaning m p (isKind m (meaning.kind' m p = .array')) :=
  ⟨rfl, _, rfl, truth_iff h decide_eq_true_iff⟩
theorem ok14 (h : Covered14 meaning m p) : Answer14 meaning m p (isKind m (meaning.kind' m p = .string')) :=
  ⟨rfl, _, rfl, truth_iff h decide_eq_true_iff⟩
theorem ok15 (h : Covered15 meaning m p) : Answer15 meaning m p (isKind m (meaning.kind' m p = .discarded')) :=
  ⟨rfl, _, rfl, truth_iff h decide_eq_true_iff⟩

/-! ### Contents -/

def sized (m : Mem) (p : Ptr) : BitVec 64 :=
  if meaning.kind' m p = .array' ∨ meaning.kind' m p = .object' then BitVec.ofNat 64 (meaning.count' m p)
  else if meaning.kind' m p = .null' then 0 else 1

theorem ok16 (h : Covered16 meaning m p) : Answer16 meaning m p (.ok (.int 64 (sized m p)) m) := by
  refine ⟨rfl, _, rfl, ⟨⟨⟨h, fun _ => h⟩, fun _ => h⟩, fun _ => ⟨h, fun _ => h⟩⟩, ⟨?_, ?_⟩, ?_⟩
  · rintro ⟨hk, hlt⟩
    rw [sized, ite_eq_left hk, BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by omega)]
  · intro e
    simp [sized, e]
  · rintro ⟨⟨e1, e2⟩, e3⟩
    simp [sized, e1, e2, e3]

theorem ok17 (h : Covered17 meaning m p) (hk : meaning.kind' m p = .boolean') : Answer17 meaning m p
    (.ok (.int 1 (b2i 1 (meaning.truth' m p))) m) :=
  ⟨rfl, _, rfl, h, ⟨hk, id⟩, id⟩

theorem bad17 (h : Covered17 meaning m p) (hk : meaning.kind' m p ≠ .boolean') : Answer17 meaning m p (.threw .null m) :=
  ⟨grown_self m, h, hk⟩

def integer (m : Mem) (p : Ptr) : BitVec 64 :=
  if meaning.kind' m p = .number_float' then BitVec.ofInt 64 ((meaning.real' m p).trunc.getD 0) else meaning.whole' m p

theorem ok18 (h : Covered18 meaning m p)
    (hk : (meaning.kind' m p = .number_integer' ∨ meaning.kind' m p = .number_unsigned') ∨ meaning.kind' m p = .number_float') :
    Answer18 meaning m p (.ok (.int 64 (integer m p)) m) := by
  obtain ⟨hd, hv, hf⟩ := h
  refine ⟨rfl, _, rfl, ⟨hv, fun _ => ⟨hv, fun _ => ⟨hv, fun e => (hd hv e).1⟩⟩⟩, ⟨hk, fun e => ?_⟩, fun e => ?_⟩
  · rw [integer, ite_eq_right e]
  · obtain ⟨lo, hi⟩ := hf e
    rw [integer, ite_eq_left e, BitVec.toInt_ofInt]
    exact Int.bmod_eq_of_le (by omega) (by omega)

theorem bad18 (h : Covered18 meaning m p)
    (hk : (meaning.kind' m p ≠ .number_integer' ∧ meaning.kind' m p ≠ .number_unsigned') ∧ meaning.kind' m p ≠ .number_float') :
    Answer18 meaning m p (.threw .null m) :=
  ⟨grown_self m, h.2.1, hk⟩

/-- The object at `p` has a member with the name at `q`. -/
def Member (m : Mem) (p q : Ptr) : Prop := meaning.kind' m p = .object' ∧
  ((meaning.key' m p ((stringText m q).getD []) : Nat) : Int) < ((meaning.count' m p : Nat) : Int)

instance : Decidable (Member m p q) := inferInstanceAs (Decidable (_ ∧ _))

theorem ok19 (h : Covered19 meaning m p q) : Answer19 meaning m p q (.ok (.int 1 (b2i 1 (decide (Member m p q)))) m) :=
  ⟨rfl, _, rfl, truth_iff ⟨h.1, fun _ => h.2⟩ decide_eq_true_iff⟩

/-- The position of member or element `i`. -/
def placed (m : Mem) (p : Ptr) (i : Nat) : Ptr × BitVec 8 := (.loc (.dyn (data (n := 136) m p).1.block) (i : Nat), 0#8)

def pairOf (x : Ptr × BitVec 8) : Val := .pair (.ptr x.1) (.int 8 x.2)

def found (m : Mem) (p q : Ptr) : Nat :=
  if Member m p q then meaning.key' m p ((stringText m q).getD []) else meaning.count' m p

theorem ok20 (h : Covered20 meaning m p q) : Answer20 meaning m p q (.ok (pairOf (placed m p (found m p q))) m) := by
  obtain ⟨h1, ht⟩ := h
  have hs := congrArg (Nat.cast : Nat → Int) (spot_pair (data (n := 136) m p).1 (found m p q) [.val 0#8])
  refine ⟨rfl, _, rfl, ⟨⟨⟨h1, fun _ => ht⟩, fun _ => ⟨h1, ht⟩⟩, fun _ => ⟨⟨h1, fun _ => ht⟩, fun _ => h1⟩⟩,
    fun e => hs.trans ?_, fun e => hs.trans ?_⟩
  · rw [found, ite_eq_left (show Member m p q from e)]
  · rw [found, ite_eq_right (show ¬ Member m p q from fun e' => e.elim (fun k => k e'.1) (fun k => Int.not_lt.mpr k e'.2))]

theorem ok21 (h : Covered21 meaning m p) : Answer21 meaning m p (.ok (pairOf (placed m p (meaning.count' m p))) m) :=
  ⟨rfl, _, rfl, h, congrArg (Nat.cast : Nat → Int) (spot_pair (data (n := 136) m p).1 (meaning.count' m p) [.val 0#8])⟩

def compared (same : Bool) (m : Mem) (p q : Ptr) : Outcome Val :=
  match first (CxxObjects.bytes m p 9), first (CxxObjects.bytes m q 9) with
  | some a, some b => .ok (.int 1 (b2i 1 (if same then decide (a = b) else decide (a ≠ b)))) m
  | _, _ => bad

theorem ok22 {o : Ptr} (h : Covered22 meaning m p q o) : Answer22 meaning m p q o (compared true m p q) := by
  obtain ⟨hd, ⟨ho, hp⟩, hq⟩ := h
  have ep := spot_first (h := (data (n := 136) m o).1) (bs := CxxObjects.bytes m p 9) (Int.ofNat_le.mp hp)
  have eq := spot_first (h := (data (n := 136) m o).1) (bs := CxxObjects.bytes m q 9) (Int.ofNat_le.mp hq)
  unfold compared
  rw [ep, eq]
  exact ⟨rfl, _, rfl, truth_iff ⟨⟨(hd ho).1, ho⟩, (hd ho).2 hp⟩
    (decide_eq_true_iff.trans ⟨fun h => (Prod.mk.inj h).2, fun h => Prod.ext rfl h⟩)⟩

theorem ok23 {o : Ptr} (h : Covered23 meaning m p q o) : Answer23 meaning m p q o (compared false m p q) := by
  obtain ⟨hd, ⟨ho, hp⟩, hq⟩ := h
  have ep := spot_first (h := (data (n := 136) m o).1) (bs := CxxObjects.bytes m p 9) (Int.ofNat_le.mp hp)
  have eq := spot_first (h := (data (n := 136) m o).1) (bs := CxxObjects.bytes m q 9) (Int.ofNat_le.mp hq)
  unfold compared
  rw [ep, eq]
  exact ⟨rfl, _, rfl, truth_iff ⟨⟨(hd ho).1, ho⟩, (hd ho).2 hp⟩
    (decide_eq_true_iff.trans (not_congr ⟨fun h => (Prod.mk.inj h).2, fun h => Prod.ext rfl h⟩))⟩

def valueAt (m : Mem) (p : Ptr) : Outcome Val :=
  match first (CxxObjects.bytes m p 9) with
  | some (b, i) => .ok (.ptr (elem 136 b i.toNat)) m
  | none => bad

theorem ok24 {o : Ptr} (h : Covered24 meaning m p o) : Answer24 meaning m p o (valueAt m p) := by
  obtain ⟨hd, ⟨ho, hk⟩, hp⟩ := h
  have ep := spot_first (h := (data (n := 136) m o).1) (bs := CxxObjects.bytes m p 9) (Nat.le_of_lt (Int.ofNat_lt.mp hp))
  unfold valueAt
  rw [ep]
  exact ⟨rfl, _, rfl, ⟨hd ho hk, ho⟩, rfl, item_inside ho (Int.ofNat_lt.mp hp)⟩

theorem ok25 (h : Covered25 meaning m p q) : Answer25 meaning m p q
    (.ok (.ptr (meaning.item' m p (meaning.key' m p ((cText m q).getD []) : Nat))) m) := by
  obtain ⟨⟨h1, hd⟩, hk, hlt⟩ := h
  exact ⟨rfl, _, rfl, ⟨hd hk, h1⟩, rfl, item_inside h1 (Int.ofNat_lt.mp hlt)⟩

theorem ok26 {i : BitVec 32} (h : Covered26 meaning m p i) : Answer26 meaning m p i
    (.ok (.ptr (meaning.item' m p i.toInt)) m) := by
  obtain ⟨h1, ⟨hk, h0⟩, hlt⟩ := h
  have hlt' : i.toInt < ((data (n := 136) m p).1.count : Int) := hlt
  exact ⟨rfl, _, rfl, h1, rfl, item_inside h1 (by omega)⟩

/-! ### References in lists -/

theorem ok27 (h : Covered27 meaning m p) : Answer27 meaning m p (.ok .unit (ended 144 8 m p)) :=
  ⟨ended_ok (n := 144) (k := 8) h, trivial⟩

theorem ok28 (h : Covered28 meaning m p q c) : Answer28 meaning m p q c
    (.ok .unit (refresh (newRef m p .null) q ((c.toNat : Int) * 144))) := by
  obtain ⟨-, ⟨⟨⟨⟨⟨⟨⟨hv, _⟩, hw⟩, ha⟩, hd⟩, hc⟩, _⟩, _⟩⟩ := h
  obtain ⟨h1, h2, h3, h4, h5, h6, h7, h8⟩ := listed_ok (n := 144) (k := 8) (e := 144)
    (by decide) (by decide) (by decide) rfl (room_of hw ha) hv hd hc
  exact ⟨h1, ⟨⟨⟨h2, h3⟩, h4⟩, h5⟩, refers_of h8⟩

theorem bad28 (h : Covered28 meaning m p q c) : Answer28 meaning m p q c
    (.threw .null (again m p 144 q ((c.toNat : Int) * 144))) := by
  obtain ⟨-, ⟨⟨⟨⟨⟨⟨⟨hv, _⟩, hw⟩, ha⟩, hd⟩, hc⟩, _⟩, _⟩⟩ := h
  exact listed_bad (e := 144) rfl hv hd hc

theorem ok29 (h : Covered29 meaning m p q) : Answer29 meaning m p q (.ok .unit (newRef m p q)) := by
  obtain ⟨⟨⟨_, hw⟩, ha⟩, _⟩ := h
  exact made_ref rfl hw ha
theorem ok30 (h : Covered30 meaning m p q) : Answer30 meaning m p q (.ok .unit (newRef m p .null)) := by
  obtain ⟨⟨⟨_, hw⟩, ha⟩, _⟩ := h
  exact made_ref rfl hw ha
theorem bad30 (h : Covered30 meaning m p q) : Answer30 meaning m p q (.threw .null (refresh m p 144)) := made_bad rfl
theorem ok31 (h : Covered31 meaning m p q) : Answer31 meaning m p q (.ok .unit (newRef m p .null)) := by
  obtain ⟨⟨⟨_, hw⟩, ha⟩, _⟩ := h
  exact made_ref rfl hw ha
theorem bad31 (h : Covered31 meaning m p q) : Answer31 meaning m p q (.threw .null (refresh m p 144)) := made_bad rfl
theorem ok32 (h : Covered32 meaning m p q) : Answer32 meaning m p q (.ok .unit (newRef m p .null)) := by
  obtain ⟨_, ⟨⟨⟨_, hw⟩, ha⟩, _⟩, _⟩ := h
  exact made_ref rfl hw ha
theorem bad32 (h : Covered32 meaning m p q) : Answer32 meaning m p q (.threw .null (refresh m p 144)) := made_bad rfl
theorem ok33 (h : Covered33 meaning m p q) : Answer33 meaning m p q (.ok .unit (newRef m p .null)) := by
  obtain ⟨_, ⟨⟨_, hw⟩, ha⟩, _⟩ := h
  exact made_ref rfl hw ha
theorem ok34 (h : Covered34 meaning m p q) : Answer34 meaning m p q (.ok .unit (newRef m p .null)) := by
  obtain ⟨⟨⟨_, hw⟩, ha⟩, _⟩ := h
  exact made_ref rfl hw ha
theorem ok35 (h : Covered35 meaning m p q) : Answer35 meaning m p q (.ok .unit (newRef m p .null)) := by
  obtain ⟨⟨⟨_, hw⟩, ha⟩, _⟩ := h
  exact made_ref rfl hw ha
theorem ok36 (h : Covered36 meaning m p q) : Answer36 meaning m p q (.ok .unit (newRef m p .null)) := by
  obtain ⟨⟨⟨_, hw⟩, ha⟩, _⟩ := h
  exact made_ref rfl hw ha
theorem bad36 (h : Covered36 meaning m p q) : Answer36 meaning m p q (.threw .null (refresh m p 144)) := made_bad rfl

theorem ok39 (h : Covered39 meaning m p c) : Answer39 meaning m p c
    (.ok (.ptr (meaning.item' m p (c.toNat : Int))) m) := by
  obtain ⟨h1, hk, hlt⟩ := h
  exact ⟨rfl, _, rfl, h1, rfl, item_inside h1 (Int.ofNat_lt.mp hlt)⟩

theorem ok40 (h : Covered40 meaning m p c) : Answer40 meaning m p c
    (.ok .unit (newJson m p [] .number_unsigned' 0 { whole := c })) := by
  obtain ⟨hw, ha⟩ := h
  obtain ⟨h1, h2, h3, _, h5⟩ := made_json rfl hw ha
  exact ⟨h1, ⟨h2, h3⟩, by rw [whole_of h5]⟩

/-- How many bytes the string at `q` says it has. -/
def told (m : Mem) (q : Ptr) : Nat := (number' m (moved' q 8) 8).getD 0

theorem text_parts {q : Ptr} (h : (stringText m q).isSome = true) : ∃ r n, stringParts m q = some (r, n) ∧
    CxxObjects.pointer m q = some r ∧ CxxObjects.number m (CxxObjects.moved q 8) 8 = some n := by
  unfold stringText at h
  cases hp : stringParts m q with
  | none => rw [hp] at h; cases h
  | some x =>
    obtain ⟨r, n⟩ := x
    refine ⟨r, n, rfl, ?_⟩
    unfold stringParts at hp
    split at hp
    · rename_i h1 h2; cases hp; exact ⟨h1, h2⟩
    · cases hp

theorem ok41 (h : Covered41 meaning m p q) : Answer41 meaning m p q
    (.ok .unit (newJson m p [] .string' 0 { bytes := told m q })) := by
  obtain ⟨⟨⟨ht, hw⟩, ha⟩, _⟩ := h
  obtain ⟨h1, h2, h3, _, h5⟩ := made_json (f := { bytes := told m q }) (r := []) rfl hw ha
  obtain ⟨_, _, _, e1, e2⟩ := text_parts ht
  have hp : (pointer' m q).isSome = true := by show (CxxObjects.pointer m q).isSome = true; rw [e1]; rfl
  have hn : (number' m (moved' q 8) 8).isSome = true := by
    show (CxxObjects.number m (CxxObjects.moved q 8) 8).isSome = true; rw [e2]; rfl
  exact ⟨h1, fun _ _ => ⟨hn, fun _ => ⟨hp, fun hl => ⟨⟨hp, hl⟩, hn⟩⟩⟩, ⟨⟨⟨h2, h3⟩, by rw [bytes_of h5]; rfl⟩,
    fun _ _ => zero_of h5⟩⟩

theorem bad41 (h : Covered41 meaning m p q) : Answer41 meaning m p q (.threw .null (refresh m p 136)) := made_bad rfl

/-- How many members there are before a name is looked up. -/
def before (m : Mem) (p : Ptr) : Nat := if meaning.kind' m p = .null' then 0 else meaning.count' m p

def named (m : Mem) (p q : Ptr) : Mem :=
  newJson m p (owns (meaning.json' m p)).blocks .object' (before m p + 1) {}
    (entry (code ((cText m q).getD []), before m p) :: (table 136 m p).drop 5)

theorem ok42 (h : Covered42 meaning m p q) (hk : meaning.kind' m p = .null' ∨ meaning.kind' m p = .object') :
    Answer42 meaning m p q (.ok (.ptr (meaning.item' (named m p q) p
      (meaning.key' (named m p q) p ((cText m q).getD []) : Nat))) (named m p q)) := by
  obtain ⟨⟨h1, ht⟩, _⟩ := h
  obtain ⟨f, g, k, hc, tb⟩ := remade_json (a := named m p q) rfl h1
  have hl : meaning.key' (named m p q) p ((cText m q).getD []) < meaning.count' (named m p q) p := by
    rw [key_of tb, hc]; exact Nat.lt_succ_self _
  exact ⟨f, _, rfl, fun _ => ⟨h1, fun _ _ => ht⟩, ⟨⟨⟨⟨g, hk⟩, k⟩, Int.ofNat_lt.mpr hl⟩, rfl⟩,
    item_inside (gained_some g) hl⟩

theorem bad42 (h : Covered42 meaning m p q) : Answer42 meaning m p q (.threw .null
    (newJson m p (owns (meaning.json' m p)).blocks (meaning.kind' m p) (meaning.count' m p))) := by
  obtain ⟨⟨h1, ht⟩, _⟩ := h
  obtain ⟨f, g, _⟩ := remade_json rfl h1
  exact ⟨f, h1, fun _ => g⟩

/-- The number that a JSON number is as a `double`. The stand-in stores no other for an integer than 0. -/
def asDouble (m : Mem) (p : Ptr) : Fp 64 := if meaning.kind' m p = .number_float' then meaning.real' m p else .bits 0

theorem trunc_zero : (Fp.bits 0 : Fp 64).trunc = some 0 := by decide +kernel

theorem ok37 (h : Covered37 meaning m p)
    (hk : (meaning.kind' m p = .number_integer' ∨ meaning.kind' m p = .number_unsigned') ∨ meaning.kind' m p = .number_float') :
    Answer37 meaning m p (.ok (.fp 64 (asDouble m p)) m) := by
  have hv : (meaning.json' m p).isSome = true := h
  have ei : meaning.kind' m p = .number_integer' → (asDouble m p).trunc = some 0 := fun e => by
    rw [asDouble, ite_eq_right (by rw [e]; decide), trunc_zero]
  have eu : meaning.kind' m p = .number_unsigned' → (asDouble m p).trunc = some 0 := fun e => by
    rw [asDouble, ite_eq_right (by rw [e]; decide), trunc_zero]
  refine ⟨rfl, _, rfl, ⟨hv, fun _ => ⟨hv, fun _ => ⟨⟨hv, fun e => ?_⟩, fun _ => ⟨hv, fun e => ?_⟩⟩⟩⟩,
    ⟨⟨hk, fun e => ?_⟩, fun e => ?_⟩, fun e => ?_⟩
  · rw [ei e]; exact ⟨rfl, fun _ => rfl⟩
  · rw [eu e]; exact ⟨rfl, fun _ => rfl⟩
  · rw [asDouble, ite_eq_left e]
  · rw [ei e]; decide
  · rw [eu e]; decide

theorem bad37 (h : Covered37 meaning m p)
    (hk : (meaning.kind' m p ≠ .number_integer' ∧ meaning.kind' m p ≠ .number_unsigned') ∧ meaning.kind' m p ≠ .number_float') :
    Answer37 meaning m p (.threw .null m) :=
  ⟨grown_self m, h, hk⟩

end JsonStandIn
