import AppsecReviewProof.Objects.Rules
/-! Objects that share nothing, and what a call leaves of them. -/
set_option autoImplicit false
set_option linter.unusedVariables false

namespace CxxObjects
open CxxModel

/-- The memory after a described call that changes nothing. -/
def tick (m : Mem) : Mem := { m with calls := m.calls + 1 }

theorem Step.tick (m : Mem) : Step m (tick m) [] [] := Step.calls m _

theorem tick_of {m a : Mem} (h : a = { m with calls := a.calls }) : { a with calls := m.calls + 1 } = tick m := by
  rw [h]; rfl

theorem apart_iff {p q : Ptr} {n k : Int} {o r : Owns} : apart p n o q k r = true ↔
    separate p n q k = true ∧ o.has q = false ∧ r.has p = false ∧ ∀ b ∈ o.blocks, b ∉ r.blocks := by
  simp [apart, and_assoc]

theorem separate_symm {p q : Ptr} {n k : Int} (h : separate p n q k = true) : separate q k p n = true := by
  cases p <;> cases q <;> simp_all [separate]
  rcases h with (((h | h) | h) | h) | h
  · exact .inl (.inl (.inl (.inl fun e => h e.symm)))
  · exact .inl (.inl (.inr h))
  · exact .inl (.inl (.inl (.inr h)))
  · exact .inr h
  · exact .inl (.inr h)

theorem apart_symm {p q : Ptr} {n k : Int} {o r : Owns} (h : apart p n o q k r = true) : apart q k r p n o = true := by
  obtain ⟨h1, h2, h3, h4⟩ := apart_iff.mp h
  exact apart_iff.mpr ⟨separate_symm h1, h3, h2, fun b hb ho => h4 b ho hb⟩

/-- Two different local variables. -/
theorem apart_locals {b c : Nat} {i j n k : Int} (h : b ≠ c) :
    apart (.loc (.dyn b) i) n {} (.loc (.dyn c) j) k {} = true := by
  simp [apart, separate, Owns.has, h]

/-- An object that gets new storage stays apart from everything that was there. -/
theorem apart_within {m : Mem} {p q : Ptr} {n k : Int} {o o' r : Owns} (h : apart p n o q k r = true)
    (w : within m o' o.blocks = true) (old : Old m.dyn.size q r) : apart p n o' q k r = true := by
  obtain ⟨h1, h2, h3, h4⟩ := apart_iff.mp h
  have w' : ∀ b ∈ o'.blocks, b ∈ o.blocks ∨ m.dyn.size ≤ b := by simpa [within] using w
  refine apart_iff.mpr ⟨h1, ?_, h3, fun b hb hr => ?_⟩
  · cases q with
    | null => rfl
    | loc c j =>
      cases c with
      | dyn c =>
        simp only [Owns.has, List.contains_eq_mem, decide_eq_false_iff_not] at h2 ⊢
        intro hm
        rcases w' c hm with e | e
        · exact h2 e
        · have := old.1 c j rfl; omega
      | glob g => rfl
      | code f => rfl
  · rcases w' b hb with e | e
    · exact h4 b e hr
    · have := old.2 b hr; omega

/-- What happens to one object leaves an object apart from it as it was. -/
theorem Step.same_apart {m a : Mem} {p q : Ptr} {n k al : Int} {o r : Owns} (h : Step m a [(q, k)] r.blocks)
    (solid : Solid m p n al o) (ap : apart p n o q k r = true) : Same m a p n al o := by
  obtain ⟨h1, h2, h3, h4⟩ := apart_iff.mp ap
  refine h.same solid (fun s hs => ?_) (fun s hs => ?_) (fun b i e => ?_) h4
  · cases List.mem_singleton.mp hs; exact h1
  · cases List.mem_singleton.mp hs; exact h2
  · subst e; simpa [Owns.has] using h3

/-- Storage of the program keeps its room and its bytes while only newer storage changes. -/
theorem Step.plain {m a : Mem} {w : List (Ptr × Int)} {p : Ptr} {n k : Int} (h : Step m a w []) (hr : room m p n k = true)
    (new : ∀ r ∈ w, ∃ j i, r.1 = .loc (.dyn j) i ∧ m.dyn.size ≤ j) : room a p n k = true ∧ bytes a p n = bytes m p n := by
  have := h.same_old (solid_plain hr) (solid_plain hr).old new
  exact ⟨this.1, this.2.1⟩

end CxxObjects
