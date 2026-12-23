import AppsecReviewProof.Objects.Answers
import AppsecReviewProof.StudioJson.Codes
import STATEMENT
/-! What a JSON value of the stand-in holds, and that it can hold everything the descriptions tell apart. -/
set_option autoImplicit false
set_option linter.unusedVariables false

namespace JsonStandIn
open CxxModel CxxObjects CxxObjects.Store Determination
open STATEMENT LIBRARY

theorem room_of {m : Mem} {p : Ptr} {n : Int} (hw : writable' m p n = true) (ha : aligned' m p 8 = true) :
    room m p n 8 = true := by
  have hw' : CxxObjects.writable m p n = true := hw
  have ha' : CxxObjects.aligned m p 8 = true := ha
  simp only [room, hw', ha', Bool.and_self]

def kindOf : Nat → kind_answer'
  | 0 => .null' | 1 => .object' | 2 => .array' | 3 => .string' | 4 => .boolean'
  | 5 => .number_integer' | 6 => .number_unsigned' | 7 => .number_float' | _ => .discarded'

def codeOf : kind_answer' → Nat
  | .null' => 0 | .object' => 1 | .array' => 2 | .string' => 3 | .boolean' => 4
  | .number_integer' => 5 | .number_unsigned' => 6 | .number_float' => 7 | .discarded' => 8

theorem kind_code (k : kind_answer') : kindOf (codeOf k) = k := by cases k <;> rfl

/-- What a value holds besides its kind, its count and its names. -/
structure Facts where
  truth : Bool := false
  whole : BitVec 64 := 0
  real : Fp 64 := .bits 0
  bytes : Nat := 0
  zero_free : Bool := true

def realCode : Fp 64 → Nat
  | .nan => 0
  | .bits b => b.toNat + 1

def realOf : Nat → Fp 64
  | 0 => .nan
  | n + 1 => .bits (BitVec.ofNat 64 n)

def Facts.table (f : Facts) : List Byte :=
  [.frag .null f.truth.toNat, .frag .null f.whole.toNat, .frag .null (realCode f.real), .frag .null f.bytes,
    .frag .null f.zero_free.toNat]

def slot (t : List Byte) (i : Nat) : Nat :=
  match t[i]? with
  | some (.frag _ k) => k
  | _ => 0

def meaning : Meaning where
  json' := stored 136 8
  ref' := stored 144 8
  kind' m p := kindOf (data (n := 136) m p).1.kind
  count' m p := (data (n := 136) m p).1.count
  key' m p t := search (data (n := 136) m p).1.count (code t) ((table 136 m p).drop 5)
  item' m p i := elem 136 (data (n := 136) m p).1.block i.toNat
  position' m p bs := spot (data (n := 136) m p).1 bs
  refers' m p := match table 144 m p with
    | .frag q _ :: _ => q
    | _ => .null
  truth' m p := slot (table 136 m p) 0 == 1
  whole' m p := BitVec.ofNat 64 (slot (table 136 m p) 1)
  real' m p := realOf (slot (table 136 m p) 2)
  bytes' m p := slot (table 136 m p) 3
  zero_free' m p := slot (table 136 m p) 4 == 1

def newJson (m : Mem) (p : Ptr) (free : List Nat) (k : kind_answer') (c : Nat) (f : Facts := {}) (r : List Byte := []) : Mem :=
  put 136 m p free (codeOf k) c (f.table ++ r)

def newRef (m : Mem) (p : Ptr) (q : Ptr) : Mem := put 144 m p [] 0 0 [.frag q 0]

theorem gained_some {o : Option Owns} {m : Mem} {old : List Nat} (h : gained o m old = true) : o.isSome = true := by
  cases o <;> simp_all [gained]

section
variable {a : Mem} {p : Ptr} {f : Facts} {r : List Byte}

theorem kind_of {k : kind_answer'} (h : (data (n := 136) a p).1.kind = codeOf k) : meaning.kind' a p = k := by
  show kindOf _ = k
  rw [h, kind_code]

theorem refers_of {q : Ptr} {i : Nat} (h : table 144 a p = [.frag q i]) : meaning.refers' a p = q := by
  show (match table 144 a p with | .frag q _ :: _ => q | _ => Ptr.null) = q
  rw [h]

theorem slot_truth : slot (f.table ++ r) 0 = f.truth.toNat := rfl
theorem slot_whole : slot (f.table ++ r) 1 = f.whole.toNat := rfl
theorem slot_real : slot (f.table ++ r) 2 = realCode f.real := rfl
theorem slot_bytes : slot (f.table ++ r) 3 = f.bytes := rfl
theorem slot_zero : slot (f.table ++ r) 4 = f.zero_free.toNat := rfl

theorem truth_of (h : table 136 a p = f.table ++ r) : meaning.truth' a p = f.truth := by
  show (slot (table 136 a p) 0 == 1) = f.truth
  rw [h, slot_truth]
  cases f.truth <;> rfl

theorem whole_of (h : table 136 a p = f.table ++ r) : meaning.whole' a p = f.whole := by
  show BitVec.ofNat 64 (slot (table 136 a p) 1) = f.whole
  rw [h, slot_whole]
  simp

theorem real_of (h : table 136 a p = f.table ++ r) : meaning.real' a p = f.real := by
  show realOf (slot (table 136 a p) 2) = f.real
  rw [h, slot_real]
  cases f.real with
  | nan => rfl
  | bits b => simp [realCode, realOf]

theorem bytes_of (h : table 136 a p = f.table ++ r) : meaning.bytes' a p = f.bytes := by
  show slot (table 136 a p) 3 = f.bytes
  rw [h, slot_bytes]

theorem zero_of (h : table 136 a p = f.table ++ r) : meaning.zero_free' a p = f.zero_free := by
  show (slot (table 136 a p) 4 == 1) = f.zero_free
  rw [h, slot_zero]
  cases f.zero_free <;> rfl

theorem key_of {t : List (BitVec 8)} {i : Nat} (h : table 136 a p = f.table ++ entry (code t, i) :: r) :
    meaning.key' a p t = i := by
  show search _ (code t) ((table 136 a p).drop 5) = i
  rw [h]
  show search _ (code t) (entry (code t, i) :: r) = i
  simp [search, entry]
end

theorem made_json {m a : Mem} {p : Ptr} {k : kind_answer'} {c : Nat} {f : Facts} {r : List Byte}
    (e : a = newJson m p [] k c f r) (hw : writable' m p 136 = true) (ha : aligned' m p 8 = true) :
    a = { grown' (taken' m a p 136) a with calls := a.calls } ∧ gained (meaning.json' a p) m [] = true ∧
      meaning.kind' a p = k ∧ meaning.count' a p = c ∧ table 136 a p = f.table ++ r := by
  obtain ⟨h1, h2, h3, h4, h5⟩ := made_ok (n := 136) (k := 8) (by decide) (by decide) (by decide) e (room_of hw ha)
  exact ⟨h1, h2, kind_of h4, h3, h5⟩

theorem made_ref {m a : Mem} {p q : Ptr} (e : a = newRef m p q) (hw : writable' m p 144 = true)
    (ha : aligned' m p 8 = true) :
    a = { grown' (taken' m a p 144) a with calls := a.calls } ∧ gained (meaning.ref' a p) m [] = true ∧
      meaning.refers' a p = q := by
  obtain ⟨h1, h2, _, _, h5⟩ := made_ok (n := 144) (k := 8) (by decide) (by decide) (by decide) e (room_of hw ha)
  exact ⟨h1, h2, refers_of h5⟩

theorem remade_json {m a : Mem} {p : Ptr} {k : kind_answer'} {c : Nat} {f : Facts} {r : List Byte}
    (e : a = newJson m p (owns (meaning.json' m p)).blocks k c f r) (h : (meaning.json' m p).isSome = true) :
    a = { grown' (privately (taken' m a p 136) a (owns (meaning.json' m p))) a with calls := a.calls } ∧
      gained (meaning.json' a p) m (blocks [(p, 136, owns (meaning.json' m p))]) = true ∧
      meaning.kind' a p = k ∧ meaning.count' a p = c ∧ table 136 a p = f.table ++ r := by
  obtain ⟨o, ho⟩ := Option.isSome_iff_exists.mp h
  have ho' : stored 136 8 m p = some o := ho
  obtain ⟨_, bs, _, _, rfl⟩ := valid_iff.mp ho'
  obtain ⟨hr, hf, _⟩ := valid_solid ho'
  have hb : owns (meaning.json' m p) = ⟨bs, []⟩ := by rw [ho]; rfl
  rw [hb] at e ⊢
  have e' : a = put 136 m p bs (codeOf k) c (f.table ++ r) := e
  obtain ⟨cs, hv, hn, hd⟩ := put_valid (n := 136) (k := 8) m p bs (codeOf k) c (f.table ++ r)
    (by decide) (by decide) (by decide) hr hf
  have ht := put_table (k := 8) m p bs (codeOf k) c (f.table ++ r) (by decide) hd
  have hk := put_kept (n := 136) (k := 8) m p bs (codeOf k) c (f.table ++ r) (by decide) hr hf
  rw [← e'] at hv hd ht hk
  have hv' : meaning.json' a p = some ⟨cs, []⟩ := hv
  refine ⟨hk, ?_, kind_of (by rw [hd]), by show (data (n := 136) a p).1.count = c; rw [hd], ht⟩
  rw [hv']
  exact new_within hn _

theorem lawful : Lawful meaning where
  json_solid' _ _ _ h := valid_solid h
  json_same' _ _ _ _ h s := (valid_same h s).1
  ref_solid' _ _ _ h := valid_solid h
  ref_same' _ _ _ _ h s := (valid_same h s).1
  kind_same' _ _ _ _ h s := by simp only [meaning, (valid_same (n := 136) (k := 8) h s).2]
  count_same' _ _ _ _ h s := by simp only [meaning, (valid_same (n := 136) (k := 8) h s).2]
  key_same' _ _ _ _ _ h s := by simp only [meaning, table, (valid_same (n := 136) (k := 8) h s).2]
  item_same' _ _ _ _ _ h s := by simp only [meaning, (valid_same (n := 136) (k := 8) h s).2]
  position_same' _ _ _ _ _ h s := by simp only [meaning, (valid_same (n := 136) (k := 8) h s).2]
  refers_same' _ _ _ _ h s := by simp only [meaning, table, (valid_same (n := 144) (k := 8) h s).2]
  truth_same' _ _ _ _ h s := by simp only [meaning, table, (valid_same (n := 136) (k := 8) h s).2]
  whole_same' _ _ _ _ h s := by simp only [meaning, table, (valid_same (n := 136) (k := 8) h s).2]
  real_same' _ _ _ _ h s := by simp only [meaning, table, (valid_same (n := 136) (k := 8) h s).2]
  bytes_same' _ _ _ _ h s := by simp only [meaning, table, (valid_same (n := 136) (k := 8) h s).2]
  zero_free_same' _ _ _ _ h s := by simp only [meaning, table, (valid_same (n := 136) (k := 8) h s).2]

theorem rich : Rich meaning := by
  refine ⟨fun kind count key truth whole real bytes zero_free m p hr => ?_, fun m p hr => ?_⟩
  · obtain ⟨h1, h2, h3, h4, h5⟩ := made_ok (n := 136) (k := 8)
      (a := put 136 m p [] (codeOf kind) count
        ((⟨truth, whole, real, bytes, zero_free⟩ : Facts).table ++ key.map fun r => entry (code r.1, r.2)))
      (by decide) (by decide) (by decide) rfl hr
    refine ⟨_, Step.of_making (room_readable hr) h1, gained_some h2, kind_of h4, h3, fun r _ hl => ?_,
      truth_of h5, whole_of h5, real_of h5, bytes_of h5, zero_of h5⟩
    show search _ (code r.1) ((table 136 _ p).drop 5) = r.2
    rw [h5]
    exact search_lookup _ key _ _ hl
  · obtain ⟨h1, h2, _⟩ := made_ok (n := 144) (k := 8) (a := put 144 m p [] 0 0 [.frag .null 0])
      (by decide) (by decide) (by decide) rfl hr
    exact ⟨_, Step.of_making (room_readable hr) h1, gained_some h2⟩

def bad : Outcome Val := .ub .libPrecondition default

/-- `t` says which calls throw, by their number, where the description allows it. -/
def throwing (t : Nat → Bool) (m : Mem) (a b : Outcome Val) : Outcome Val := if t m.calls = true then a else b

theorem throwing_if {P : Outcome Val → Prop} {t : Nat → Bool} {m : Mem} {a b : Outcome Val} (h1 : P a) (h2 : P b) :
    P (throwing t m a b) := by
  unfold throwing
  split <;> assumption

theorem truth_iff {v P : Prop} {r : Bool} (hv : v) (h : r = true ↔ P) :
    ((r = true → v) ∧ ((r = true → P) → v)) ∧ ((r = true → P) ∧ (P → r = true)) :=
  ⟨⟨fun _ => hv, fun _ => hv⟩, h.1, h.2⟩

theorem grown_self (m : Mem) : m = { grown' m m with calls := m.calls } := by
  show m = { CxxObjects.grown m m with calls := m.calls }
  rw [grown_none (Nat.le_refl _)]

theorem item_inside {m : Mem} {o : Ptr} {i : Nat} (ho : (meaning.json' m o).isSome = true)
    (hi : i < (data (n := 136) m o).1.count) :
    inside (meaning.json' m o) (meaning.json' m (elem 136 (data (n := 136) m o).1.block i))
      (elem 136 (data (n := 136) m o).1.block i) = true := by
  obtain ⟨own, hown⟩ := Option.isSome_iff_exists.mp ho
  obtain ⟨r, hr, hin, hsub⟩ := valid_elem (n := 136) (k := 8) hown hi
  have hr' : meaning.json' m (elem 136 (data (n := 136) m o).1.block i) = some r := hr
  rw [hown, hr']
  simp only [inside, Bool.and_eq_true, List.all_eq_true, List.contains_iff_mem]
  exact ⟨hin, hsub⟩

end JsonStandIn
