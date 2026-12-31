import AppsecReviewProof.StudioJson.Text
/-! The JSON stand-in: one answer per described call, and the proof that it meets all descriptions at once. -/

set_option autoImplicit false
set_option linter.unusedVariables false
set_option maxRecDepth 10000

namespace JsonStandIn
open CxxModel CxxObjects CxxObjects.Store Determination

open STATEMENT LIBRARY

/-! ### One answer per call. `t i` says whether call number `i` fails if it may. -/

def act0 : List Val → Mem → Outcome Val
  | [.ptr p], m => .ok .unit (ended 136 8 m p)
  | _, _ => bad

def act1 (t : Nat → Bool) : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q, .int _ c], m =>
      throwing t m (.threw .null (again m p 136 q ((c.toNat : Int) * 144)))
        (.ok .unit (refresh (newJson m p [] .array' c.toNat) q ((c.toNat : Int) * 144)))
  | _, _ => bad

def act2 (t : Nat → Bool) : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q, .int _ c], m =>
      throwing t m (.threw .null (again m p 136 q ((c.toNat : Int) * 144)))
        (.ok .unit (refresh (newJson m p [] .array' c.toNat) q ((c.toNat : Int) * 144)))
  | _, _ => bad

def act3 (t : Nat → Bool) : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q, .int _ c], m =>
      throwing t m (.threw .null (again m p 136 q ((c.toNat : Int) * 144)))
        (.ok .unit (refresh (newJson m p [] .object' c.toNat) q ((c.toNat : Int) * 144)))
  | _, _ => bad

def act4 (t : Nat → Bool) : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q, .ptr r, .int _ _], m =>
      throwing t m (.threw .null (refresh m p 136))
        (.ok .unit (newJson m p [] .null' 0))
  | _, _ => bad

def act5 (t : Nat → Bool) : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q], m =>
      if (meaning.kind' m p = .null' ∨ meaning.kind' m p = .array') then
        throwing t m (.threw .null (again m p 136 q 136))
        (.ok .unit (refresh (newJson m p (owns (meaning.json' m p)).blocks .array' (pushed m p)) q 136))
      else .threw .null (again m p 136 q 136)
  | _, _ => bad

def act6 : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q], m =>
      .ok (.ptr p) (refresh (put 136 m p (owns (meaning.json' m p)).blocks (codeOf (meaning.kind' m q)) (meaning.count' m q) (table 136 m q)) q 136)
  | _, _ => bad

def act7 : List Val → Mem → Outcome Val
  | [.ptr p], m => isKind m (meaning.kind' m p = .null')
  | _, _ => bad

def act8 : List Val → Mem → Outcome Val
  | [.ptr p], m => isKind m (meaning.kind' m p = .boolean')
  | _, _ => bad

def act9 : List Val → Mem → Outcome Val
  | [.ptr p], m =>
      isKind m ((meaning.kind' m p = .number_integer' ∨ meaning.kind' m p = .number_unsigned') ∨ meaning.kind' m p = .number_float')
  | _, _ => bad

def act10 : List Val → Mem → Outcome Val
  | [.ptr p], m => isKind m (meaning.kind' m p = .number_integer' ∨ meaning.kind' m p = .number_unsigned')
  | _, _ => bad

def act11 : List Val → Mem → Outcome Val
  | [.ptr p], m => isKind m (meaning.kind' m p = .number_float')
  | _, _ => bad

def act12 : List Val → Mem → Outcome Val
  | [.ptr p], m => isKind m (meaning.kind' m p = .object')
  | _, _ => bad

def act13 : List Val → Mem → Outcome Val
  | [.ptr p], m => isKind m (meaning.kind' m p = .array')
  | _, _ => bad

def act14 : List Val → Mem → Outcome Val
  | [.ptr p], m => isKind m (meaning.kind' m p = .string')
  | _, _ => bad

def act15 : List Val → Mem → Outcome Val
  | [.ptr p], m => isKind m (meaning.kind' m p = .discarded')
  | _, _ => bad

def act16 : List Val → Mem → Outcome Val
  | [.ptr p], m => .ok (.int 64 (sized m p)) m
  | _, _ => bad

def act17 : List Val → Mem → Outcome Val
  | [.ptr p], m =>
      if (meaning.kind' m p = .boolean') then
        .ok (.int 1 (b2i 1 (meaning.truth' m p))) m
      else .threw .null m
  | _, _ => bad

def act18 : List Val → Mem → Outcome Val
  | [.ptr p], m =>
      if ((meaning.kind' m p = .number_integer' ∨ meaning.kind' m p = .number_unsigned') ∨ meaning.kind' m p = .number_float') then
        .ok (.int 64 (integer m p)) m
      else .threw .null m
  | _, _ => bad

def act19 : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q], m => .ok (.int 1 (b2i 1 (decide (Member m p q)))) m
  | _, _ => bad

def act20 : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q], m => .ok (pairOf (placed m p (found m p q))) m
  | _, _ => bad

def act21 : List Val → Mem → Outcome Val
  | [.ptr p], m => .ok (pairOf (placed m p (meaning.count' m p))) m
  | _, _ => bad

def act22 : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q], m => compared true m p q
  | _, _ => bad

def act23 : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q], m => compared false m p q
  | _, _ => bad

def act24 : List Val → Mem → Outcome Val
  | [.ptr p], m => valueAt m p
  | _, _ => bad

def act25 : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q], m => .ok (.ptr (meaning.item' m p (meaning.key' m p ((cText m q).getD []) : Nat))) m
  | _, _ => bad

def act26 : List Val → Mem → Outcome Val
  | [.ptr p, .int _ i], m => .ok (.ptr (meaning.item' m p i.toInt)) m
  | _, _ => bad

def act27 : List Val → Mem → Outcome Val
  | [.ptr p], m => .ok .unit (ended 144 8 m p)
  | _, _ => bad

def act28 (t : Nat → Bool) : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q, .int _ c], m =>
      throwing t m (.threw .null (again m p 144 q ((c.toNat : Int) * 144)))
        (.ok .unit (refresh (newRef m p .null) q ((c.toNat : Int) * 144)))
  | _, _ => bad

def act29 : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q], m => .ok .unit (newRef m p q)
  | _, _ => bad

def act30 (t : Nat → Bool) : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q], m => throwing t m (.threw .null (refresh m p 144)) (.ok .unit (newRef m p .null))
  | _, _ => bad

def act31 (t : Nat → Bool) : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q], m => throwing t m (.threw .null (refresh m p 144)) (.ok .unit (newRef m p .null))
  | _, _ => bad

def act32 (t : Nat → Bool) : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q], m => throwing t m (.threw .null (refresh m p 144)) (.ok .unit (newRef m p .null))
  | _, _ => bad

def act33 : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q], m => .ok .unit (newRef m p .null)
  | _, _ => bad

def act34 : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q], m => .ok .unit (newRef m p .null)
  | _, _ => bad

def act35 : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q], m => .ok .unit (newRef m p .null)
  | _, _ => bad

def act36 (t : Nat → Bool) : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q], m => throwing t m (.threw .null (refresh m p 144)) (.ok .unit (newRef m p .null))
  | _, _ => bad

def act37 : List Val → Mem → Outcome Val
  | [.ptr p], m =>
      if ((meaning.kind' m p = .number_integer' ∨ meaning.kind' m p = .number_unsigned') ∨ meaning.kind' m p = .number_float') then
        .ok (.fp 64 (asDouble m p)) m
      else .threw .null m
  | _, _ => bad

def act38 (t : Nat → Bool) : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q], m =>
      if (meaning.kind' m q = .string') then
        throwing t m (.threw .null (refresh m p 32))
        (.ok .unit (newString m p (made m q)))
      else .threw .null (refresh m p 32)
  | _, _ => bad

def act39 : List Val → Mem → Outcome Val
  | [.ptr p, .int _ c], m => .ok (.ptr (meaning.item' m p (c.toNat : Int))) m
  | _, _ => bad

def act40 : List Val → Mem → Outcome Val
  | [.ptr p, .int 64 c], m => .ok .unit (newJson m p [] .number_unsigned' 0 { whole := c })
  | _, _ => bad

def act41 (t : Nat → Bool) : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q], m =>
      throwing t m (.threw .null (refresh m p 136))
        (.ok .unit (newJson m p [] .string' 0 { bytes := told m q }))
  | _, _ => bad

def act42 (t : Nat → Bool) : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q], m =>
      if (meaning.kind' m p = .null' ∨ meaning.kind' m p = .object') then
        throwing t m (.threw .null (newJson m p (owns (meaning.json' m p)).blocks (meaning.kind' m p) (meaning.count' m p)))
        (.ok (.ptr (meaning.item' (named m p q) p (meaning.key' (named m p q) p ((cText m q).getD []) : Nat))) (named m p q))
      else .threw .null (newJson m p (owns (meaning.json' m p)).blocks (meaning.kind' m p) (meaning.count' m p))
  | _, _ => bad

def act43 (t : Nat → Bool) : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q], m => throwing t m (.threw .null (refresh m p 32)) (.ok .unit (newString m p 2))
  | _, _ => bad

def act44 (t : Nat → Bool) : List Val → Mem → Outcome Val
  | [.ptr p, .ptr q], m =>
      throwing t m (.threw .null (again m p 144 q 32))
        (.ok .unit (refresh (newRef m p .null) q 32))
  | _, _ => bad

def act (t : Nat → Bool) : Nat → List Val → Mem → Outcome Val
  | 0 => act0
  | 1 => act1 t
  | 2 => act2 t
  | 3 => act3 t
  | 4 => act4 t
  | 5 => act5 t
  | 6 => act6
  | 7 => act7
  | 8 => act8
  | 9 => act9
  | 10 => act10
  | 11 => act11
  | 12 => act12
  | 13 => act13
  | 14 => act14
  | 15 => act15
  | 16 => act16
  | 17 => act17
  | 18 => act18
  | 19 => act19
  | 20 => act20
  | 21 => act21
  | 22 => act22
  | 23 => act23
  | 24 => act24
  | 25 => act25
  | 26 => act26
  | 27 => act27
  | 28 => act28 t
  | 29 => act29
  | 30 => act30 t
  | 31 => act31 t
  | 32 => act32 t
  | 33 => act33
  | 34 => act34
  | 35 => act35
  | 36 => act36 t
  | 37 => act37
  | 38 => act38 t
  | 39 => act39
  | 40 => act40
  | 41 => act41 t
  | 42 => act42 t
  | 43 => act43 t
  | 44 => act44 t
  | _ => fun _ _ => bad

def library (t : Nat → Bool) : Ext := fun s args m => act t (numberOf s) args m

theorem run {P : Outcome Val → Prop} {t : Nat → Bool} {s : String} {N : Nat} {args : List Val} {m : Mem} (hn : numberOf s = N)
    (h : P (act t N args m)) : P (library t s args m) := by unfold library; rw [hn]; exact h

/-! ### Each call keeps its description. -/

theorem outside0 (t : Nat → Bool) : Outside0 meaning (library t) := by
  intro m p h
  refine run (P := Answer0 meaning m p) (N := 0) (by decide +kernel) ?_
  exact ok0 h

theorem outside1 (t : Nat → Bool) : Outside1 meaning (library t) := by
  intro m p q c h
  refine run (P := Answer1 meaning m p q c) (N := 1) (by decide +kernel) ?_
  exact throwing_if (P := Answer1 meaning m p q c) (bad1 h) (ok1 h)

theorem outside2 (t : Nat → Bool) : Outside2 meaning (library t) := by
  intro m p q c h
  refine run (P := Answer2 meaning m p q c) (N := 2) (by decide +kernel) ?_
  exact throwing_if (P := Answer2 meaning m p q c) (bad2 h) (ok2 h)

theorem outside3 (t : Nat → Bool) : Outside3 meaning (library t) := by
  intro m p q c h
  refine run (P := Answer3 meaning m p q c) (N := 3) (by decide +kernel) ?_
  exact throwing_if (P := Answer3 meaning m p q c) (bad3 h) (ok3 h)

theorem outside4 (t : Nat → Bool) : Outside4 meaning (library t) := by
  intro m p q r b h
  refine run (P := Answer4 meaning m p q r b) (N := 4) (by decide +kernel) ?_
  exact throwing_if (P := Answer4 meaning m p q r b) (bad4 h) (ok4 h)

theorem outside5 (t : Nat → Bool) : Outside5 meaning (library t) := by
  intro m p q h
  refine run (P := Answer5 meaning m p q) (N := 5) (by decide +kernel) ?_
  by_cases hk : (meaning.kind' m p = .null' ∨ meaning.kind' m p = .array')
  · show Answer5 meaning m p q (if (meaning.kind' m p = .null' ∨ meaning.kind' m p = .array') then _ else _)
    rw [ite_eq_left hk]
    exact throwing_if (P := Answer5 meaning m p q) (bad5 h) (ok5 h hk)
  · show Answer5 meaning m p q (if (meaning.kind' m p = .null' ∨ meaning.kind' m p = .array') then _ else _)
    rw [ite_eq_right hk]
    exact bad5 h

theorem outside6 (t : Nat → Bool) : Outside6 meaning (library t) := by
  intro m p q h
  refine run (P := Answer6 meaning m p q) (N := 6) (by decide +kernel) ?_
  exact ok6 h

theorem outside7 (t : Nat → Bool) : Outside7 meaning (library t) := by
  intro m p h
  refine run (P := Answer7 meaning m p) (N := 7) (by decide +kernel) ?_
  exact ok7 h

theorem outside8 (t : Nat → Bool) : Outside8 meaning (library t) := by
  intro m p h
  refine run (P := Answer8 meaning m p) (N := 8) (by decide +kernel) ?_
  exact ok8 h

theorem outside9 (t : Nat → Bool) : Outside9 meaning (library t) := by
  intro m p h
  refine run (P := Answer9 meaning m p) (N := 9) (by decide +kernel) ?_
  exact ok9 h

theorem outside10 (t : Nat → Bool) : Outside10 meaning (library t) := by
  intro m p h
  refine run (P := Answer10 meaning m p) (N := 10) (by decide +kernel) ?_
  exact ok10 h

theorem outside11 (t : Nat → Bool) : Outside11 meaning (library t) := by
  intro m p h
  refine run (P := Answer11 meaning m p) (N := 11) (by decide +kernel) ?_
  exact ok11 h

theorem outside12 (t : Nat → Bool) : Outside12 meaning (library t) := by
  intro m p h
  refine run (P := Answer12 meaning m p) (N := 12) (by decide +kernel) ?_
  exact ok12 h

theorem outside13 (t : Nat → Bool) : Outside13 meaning (library t) := by
  intro m p h
  refine run (P := Answer13 meaning m p) (N := 13) (by decide +kernel) ?_
  exact ok13 h

theorem outside14 (t : Nat → Bool) : Outside14 meaning (library t) := by
  intro m p h
  refine run (P := Answer14 meaning m p) (N := 14) (by decide +kernel) ?_
  exact ok14 h

theorem outside15 (t : Nat → Bool) : Outside15 meaning (library t) := by
  intro m p h
  refine run (P := Answer15 meaning m p) (N := 15) (by decide +kernel) ?_
  exact ok15 h

theorem outside16 (t : Nat → Bool) : Outside16 meaning (library t) := by
  intro m p h
  refine run (P := Answer16 meaning m p) (N := 16) (by decide +kernel) ?_
  exact ok16 h

theorem outside17 (t : Nat → Bool) : Outside17 meaning (library t) := by
  intro m p h
  refine run (P := Answer17 meaning m p) (N := 17) (by decide +kernel) ?_
  by_cases hk : (meaning.kind' m p = .boolean')
  · show Answer17 meaning m p (if (meaning.kind' m p = .boolean') then _ else _)
    rw [ite_eq_left hk]
    exact ok17 h hk
  · show Answer17 meaning m p (if (meaning.kind' m p = .boolean') then _ else _)
    rw [ite_eq_right hk]
    exact bad17 h hk

theorem outside18 (t : Nat → Bool) : Outside18 meaning (library t) := by
  intro m p h
  refine run (P := Answer18 meaning m p) (N := 18) (by decide +kernel) ?_
  by_cases hk : ((meaning.kind' m p = .number_integer' ∨ meaning.kind' m p = .number_unsigned') ∨ meaning.kind' m p = .number_float')
  · show Answer18 meaning m p (if ((meaning.kind' m p = .number_integer' ∨ meaning.kind' m p = .number_unsigned') ∨ meaning.kind' m p = .number_float') then _ else _)
    rw [ite_eq_left hk]
    exact ok18 h hk
  · show Answer18 meaning m p (if ((meaning.kind' m p = .number_integer' ∨ meaning.kind' m p = .number_unsigned') ∨ meaning.kind' m p = .number_float') then _ else _)
    rw [ite_eq_right hk]
    exact bad18 h (⟨⟨fun h => hk (.inl (.inl h)), fun h => hk (.inl (.inr h))⟩, fun h => hk (.inr h)⟩)

theorem outside19 (t : Nat → Bool) : Outside19 meaning (library t) := by
  intro m p q h
  refine run (P := Answer19 meaning m p q) (N := 19) (by decide +kernel) ?_
  exact ok19 h

theorem outside20 (t : Nat → Bool) : Outside20 meaning (library t) := by
  intro m p q h
  refine run (P := Answer20 meaning m p q) (N := 20) (by decide +kernel) ?_
  exact ok20 h

theorem outside21 (t : Nat → Bool) : Outside21 meaning (library t) := by
  intro m p h
  refine run (P := Answer21 meaning m p) (N := 21) (by decide +kernel) ?_
  exact ok21 h

theorem outside22 (t : Nat → Bool) : Outside22 meaning (library t) := by
  intro m p q o h
  refine run (P := Answer22 meaning m p q o) (N := 22) (by decide +kernel) ?_
  exact ok22 h

theorem outside23 (t : Nat → Bool) : Outside23 meaning (library t) := by
  intro m p q o h
  refine run (P := Answer23 meaning m p q o) (N := 23) (by decide +kernel) ?_
  exact ok23 h

theorem outside24 (t : Nat → Bool) : Outside24 meaning (library t) := by
  intro s hs m p o h
  refine run (P := Answer24 meaning m p o) (N := 24) (by clear h; revert s; decide +kernel) ?_
  exact ok24 h

theorem outside25 (t : Nat → Bool) : Outside25 meaning (library t) := by
  intro m p q h
  refine run (P := Answer25 meaning m p q) (N := 25) (by decide +kernel) ?_
  exact ok25 h

theorem outside26 (t : Nat → Bool) : Outside26 meaning (library t) := by
  intro m p i h
  refine run (P := Answer26 meaning m p i) (N := 26) (by decide +kernel) ?_
  exact ok26 h

theorem outside27 (t : Nat → Bool) : Outside27 meaning (library t) := by
  intro m p h
  refine run (P := Answer27 meaning m p) (N := 27) (by decide +kernel) ?_
  exact ok27 h

theorem outside28 (t : Nat → Bool) : Outside28 meaning (library t) := by
  intro m p q c h
  refine run (P := Answer28 meaning m p q c) (N := 28) (by decide +kernel) ?_
  exact throwing_if (P := Answer28 meaning m p q c) (bad28 h) (ok28 h)

theorem outside29 (t : Nat → Bool) : Outside29 meaning (library t) := by
  intro m p q h
  refine run (P := Answer29 meaning m p q) (N := 29) (by decide +kernel) ?_
  exact ok29 h

theorem outside30 (t : Nat → Bool) : Outside30 meaning (library t) := by
  intro s hs m p q h
  refine run (P := Answer30 meaning m p q) (N := 30) (by clear h; revert s; decide +kernel) ?_
  exact throwing_if (P := Answer30 meaning m p q) (bad30 h) (ok30 h)

theorem outside31 (t : Nat → Bool) : Outside31 meaning (library t) := by
  intro s hs m p q h
  refine run (P := Answer31 meaning m p q) (N := 31) (by clear h; revert s; decide +kernel) ?_
  exact throwing_if (P := Answer31 meaning m p q) (bad31 h) (ok31 h)

theorem outside32 (t : Nat → Bool) : Outside32 meaning (library t) := by
  intro s hs m p q h
  refine run (P := Answer32 meaning m p q) (N := 32) (by clear h; revert s; decide +kernel) ?_
  exact throwing_if (P := Answer32 meaning m p q) (bad32 h) (ok32 h)

theorem outside33 (t : Nat → Bool) : Outside33 meaning (library t) := by
  intro s hs m p q h
  refine run (P := Answer33 meaning m p q) (N := 33) (by clear h; revert s; decide +kernel) ?_
  exact ok33 h

theorem outside34 (t : Nat → Bool) : Outside34 meaning (library t) := by
  intro s hs m p q h
  refine run (P := Answer34 meaning m p q) (N := 34) (by clear h; revert s; decide +kernel) ?_
  exact ok34 h

theorem outside35 (t : Nat → Bool) : Outside35 meaning (library t) := by
  intro s hs m p q h
  refine run (P := Answer35 meaning m p q) (N := 35) (by clear h; revert s; decide +kernel) ?_
  exact ok35 h

theorem outside36 (t : Nat → Bool) : Outside36 meaning (library t) := by
  intro s hs m p q h
  refine run (P := Answer36 meaning m p q) (N := 36) (by clear h; revert s; decide +kernel) ?_
  exact throwing_if (P := Answer36 meaning m p q) (bad36 h) (ok36 h)

theorem outside37 (t : Nat → Bool) : Outside37 meaning (library t) := by
  intro m p h
  refine run (P := Answer37 meaning m p) (N := 37) (by decide +kernel) ?_
  by_cases hk : ((meaning.kind' m p = .number_integer' ∨ meaning.kind' m p = .number_unsigned') ∨ meaning.kind' m p = .number_float')
  · show Answer37 meaning m p (if ((meaning.kind' m p = .number_integer' ∨ meaning.kind' m p = .number_unsigned') ∨ meaning.kind' m p = .number_float') then _ else _)
    rw [ite_eq_left hk]
    exact ok37 h hk
  · show Answer37 meaning m p (if ((meaning.kind' m p = .number_integer' ∨ meaning.kind' m p = .number_unsigned') ∨ meaning.kind' m p = .number_float') then _ else _)
    rw [ite_eq_right hk]
    exact bad37 h (⟨⟨fun h => hk (.inl (.inl h)), fun h => hk (.inl (.inr h))⟩, fun h => hk (.inr h)⟩)

theorem outside38 (t : Nat → Bool) : Outside38 meaning (library t) := by
  intro m p q h
  refine run (P := Answer38 meaning m p q) (N := 38) (by decide +kernel) ?_
  by_cases hk : (meaning.kind' m q = .string')
  · show Answer38 meaning m p q (if (meaning.kind' m q = .string') then _ else _)
    rw [ite_eq_left hk]
    exact throwing_if (P := Answer38 meaning m p q) (bad38 h) (ok38 h hk)
  · show Answer38 meaning m p q (if (meaning.kind' m q = .string') then _ else _)
    rw [ite_eq_right hk]
    exact bad38 h

theorem outside39 (t : Nat → Bool) : Outside39 meaning (library t) := by
  intro m p c h
  refine run (P := Answer39 meaning m p c) (N := 39) (by decide +kernel) ?_
  exact ok39 h

theorem outside40 (t : Nat → Bool) : Outside40 meaning (library t) := by
  intro m p c h
  refine run (P := Answer40 meaning m p c) (N := 40) (by decide +kernel) ?_
  exact ok40 h

theorem outside41 (t : Nat → Bool) : Outside41 meaning (library t) := by
  intro m p q h
  refine run (P := Answer41 meaning m p q) (N := 41) (by decide +kernel) ?_
  exact throwing_if (P := Answer41 meaning m p q) (bad41 h) (ok41 h)

theorem outside42 (t : Nat → Bool) : Outside42 meaning (library t) := by
  intro m p q h
  refine run (P := Answer42 meaning m p q) (N := 42) (by decide +kernel) ?_
  by_cases hk : (meaning.kind' m p = .null' ∨ meaning.kind' m p = .object')
  · show Answer42 meaning m p q (if (meaning.kind' m p = .null' ∨ meaning.kind' m p = .object') then _ else _)
    rw [ite_eq_left hk]
    exact throwing_if (P := Answer42 meaning m p q) (bad42 h) (ok42 h hk)
  · show Answer42 meaning m p q (if (meaning.kind' m p = .null' ∨ meaning.kind' m p = .object') then _ else _)
    rw [ite_eq_right hk]
    exact bad42 h

theorem outside43 (t : Nat → Bool) : Outside43 meaning (library t) := by
  intro m p q h
  refine run (P := Answer43 meaning m p q) (N := 43) (by decide +kernel) ?_
  exact throwing_if (P := Answer43 meaning m p q) (bad43 h) (ok43 h)

theorem outside44 (t : Nat → Bool) : Outside44 meaning (library t) := by
  intro m p q h
  refine run (P := Answer44 meaning m p q) (N := 44) (by decide +kernel) ?_
  exact throwing_if (P := Answer44 meaning m p q) (bad44 h) (ok44 h)

/-! ### Each outcome that a description names is possible. -/

def spot (i : Nat) : Ptr := .loc (.dyn i) 0

/-- A value of kind `k`, a null value, and 32 zero bytes: room for a string, and an empty text. -/
def scene (k : kind_answer') : Mem :=
  newJson (newJson { dyn := #[{ kind := .stack, data := Array.replicate 136 .undef }, { kind := .stack, data := Array.replicate 136 .undef },
    { kind := .stack, data := Array.replicate 32 (.val 0) }] } (spot 0) [] k 0) (spot 1) [] .null' 0

theorem returns1 : Returns1 meaning := fun m p q c => ⟨_, fun h => ok1 h⟩

theorem throws1 : Throws1 meaning := fun m p q c => ⟨.null, _, fun h => bad1 h⟩

theorem returns2 : Returns2 meaning := fun m p q c => ⟨_, fun h => ok2 h⟩

theorem throws2 : Throws2 meaning := fun m p q c => ⟨.null, _, fun h => bad2 h⟩

theorem returns3 : Returns3 meaning := fun m p q c => ⟨_, fun h => ok3 h⟩

theorem throws3 : Throws3 meaning := fun m p q c => ⟨.null, _, fun h => bad3 h⟩

theorem returns4 : Returns4 meaning := fun m p q r b => ⟨_, fun h => ok4 h⟩

theorem someReturns5 : SomeReturns5 meaning := ⟨scene .array', spot 0, spot 1, by decide +kernel⟩

theorem returns5 : Returns5 meaning := fun m p q => ⟨_, fun h hk => ok5 h hk.2⟩

theorem throws5 : Throws5 meaning := fun m p q => ⟨.null, _, fun h => bad5 h⟩

theorem someReturns17 : SomeReturns17 meaning := ⟨scene .boolean', spot 0, by decide +kernel⟩

theorem returns17 : Returns17 meaning := fun m p => ⟨_, _, fun h hk => ok17 h hk.2⟩

theorem someThrows17 : SomeThrows17 meaning := ⟨scene .null', spot 0, by decide +kernel⟩

theorem throws17 : Throws17 meaning := fun m p => ⟨.null, _, fun h hk => bad17 h hk.2⟩

theorem someReturns18 : SomeReturns18 meaning := ⟨scene .number_integer', spot 0, by decide +kernel⟩

theorem returns18 : Returns18 meaning := fun m p => ⟨_, _, fun h hk => ok18 h hk.2⟩

theorem someThrows18 : SomeThrows18 meaning := ⟨scene .null', spot 0, by decide +kernel⟩

theorem throws18 : Throws18 meaning := fun m p => ⟨.null, _, fun h hk => bad18 h hk.2⟩

theorem returns25 : Returns25 meaning := fun m p q => ⟨_, _, fun h => ok25 h⟩

theorem returns28 : Returns28 meaning := fun m p q c => ⟨_, fun h => ok28 h⟩

theorem throws28 : Throws28 meaning := fun m p q c => ⟨.null, _, fun h => bad28 h⟩

theorem returns29 : Returns29 meaning := fun m p q => ⟨_, fun h => ok29 h⟩

theorem returns30 : Returns30 meaning := fun m p q => ⟨_, fun h => ok30 h⟩

theorem returns31 : Returns31 meaning := fun m p q => ⟨_, fun h => ok31 h⟩

theorem returns32 : Returns32 meaning := fun m p q => ⟨_, fun h => ok32 h⟩

theorem returns33 : Returns33 meaning := fun m p q => ⟨_, fun h => ok33 h⟩

theorem returns34 : Returns34 meaning := fun m p q => ⟨_, fun h => ok34 h⟩

theorem returns35 : Returns35 meaning := fun m p q => ⟨_, fun h => ok35 h⟩

theorem returns36 : Returns36 meaning := fun m p q => ⟨_, fun h => ok36 h⟩

theorem someReturns37 : SomeReturns37 meaning := ⟨scene .number_float', spot 0, by decide +kernel⟩

theorem returns37 : Returns37 meaning := fun m p => ⟨_, _, fun h hk => ok37 h hk.2⟩

theorem someThrows37 : SomeThrows37 meaning := ⟨scene .null', spot 0, by decide +kernel⟩

theorem throws37 : Throws37 meaning := fun m p => ⟨.null, _, fun h hk => bad37 h hk.2⟩

theorem someReturns38 : SomeReturns38 meaning := ⟨scene .string', spot 2, spot 0, by decide +kernel⟩

theorem returns38 : Returns38 meaning := fun m p q => ⟨_, fun h hk => ok38 h hk.2⟩

theorem returns41 : Returns41 meaning := fun m p q => ⟨_, fun h => ok41 h⟩

theorem someReturns42 : SomeReturns42 meaning := ⟨scene .object', spot 0, spot 2, by decide +kernel⟩

theorem returns42 : Returns42 meaning := fun m p q => ⟨_, _, fun h hk => ok42 h hk.2⟩

theorem throws42 : Throws42 meaning := fun m p q => ⟨.null, _, fun h => bad42 h⟩

theorem returns43 : Returns43 meaning := fun m p q => ⟨_, fun h => ok43 h⟩

theorem returns44 : Returns44 meaning := fun m p q => ⟨_, fun h => ok44 h⟩

theorem throws44 : Throws44 meaning := fun m p q => ⟨.null, _, fun h => bad44 h⟩

theorem possible : statement :=
  ⟨meaning, library fun _ => false, lawful, rich,
    outside0 _, outside1 _, outside2 _, outside3 _, outside4 _, outside5 _, outside6 _, outside7 _, outside8 _, outside9 _, outside10 _, outside11 _, outside12 _, outside13 _, outside14 _, outside15 _, outside16 _, outside17 _, outside18 _, outside19 _, outside20 _, outside21 _, outside22 _, outside23 _, outside24 _, outside25 _, outside26 _, outside27 _, outside28 _, outside29 _, outside30 _, outside31 _, outside32 _, outside33 _, outside34 _, outside35 _, outside36 _, outside37 _, outside38 _, outside39 _, outside40 _, outside41 _, outside42 _, outside43 _, outside44 _,
    returns1, throws1, returns2, throws2, returns3, throws3, returns4, someReturns5, returns5, throws5, someReturns17, returns17, someThrows17, throws17, someReturns18, returns18, someThrows18, throws18, returns25, returns28, throws28, returns29, returns30, returns31, returns32, returns33, returns34, returns35, returns36, someReturns37, returns37, someThrows37, throws37, someReturns38, returns38, returns41, someReturns42, returns42, throws42, returns43, returns44, throws44⟩

end JsonStandIn
