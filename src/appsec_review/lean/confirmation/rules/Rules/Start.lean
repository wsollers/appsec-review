import Rules.Walk
/-!
# Rules.Start

What a prepared statement needs at its start: a memory with all variables, and the step from `Safe` to "never fails".
-/

namespace CxxModel

/-- The variables have different names, also from the constants. -/
def Storage.separate (gs : List (String × Block)) : List Storage → Bool
  | [] => true
  | s :: ss => gs.all (fun g => g.1 != s.name) && ss.all (fun t => t.name != s.name) && Storage.separate gs ss

theorem Storage.lookup_zeroed {gs : List (String × Block)} {st : List Storage} (h : Storage.separate gs st = true) {s : Storage}
    (hs : s ∈ st) : (gs ++ st.map Storage.zeroed).lookup s.name = some (s.zeroed.2) := by
  have skip : ∀ (l r : List (String × Block)), (∀ g ∈ l, g.1 ≠ s.name) → (l ++ r).lookup s.name = r.lookup s.name := by
    intro l r
    induction l with
    | nil => intro _; rfl
    | cons a l ih =>
      intro h
      have ha : (s.name == a.1) = false := by simpa [beq_eq_false_iff_ne] using fun e => h a (by simp) e.symm
      obtain ⟨n, b⟩ := a
      simp only [List.cons_append, List.lookup]
      simp only at ha
      rw [ha]
      exact ih fun g hg => h g (by simp [hg])
  induction st with
  | nil => cases hs
  | cons t ts ih =>
    simp only [Storage.separate, Bool.and_eq_true, List.all_eq_true, bne_iff_ne, ne_eq] at h
    obtain ⟨⟨hg, ht⟩, hr⟩ := h
    rcases List.mem_cons.1 hs with rfl | hm
    · rw [skip gs _ fun g m e => hg g m e]
      simp [Storage.zeroed, Storage.block]
    · have := ih hr hm
      rw [skip gs] at this ⊢
      · have hn : (s.name == t.name) = false := by simpa [beq_eq_false_iff_ne] using ht s hm
        simp only [List.map_cons, Storage.zeroed, Storage.block, List.lookup] at this ⊢
        rw [hn]; exact this
      all_goals exact names hr hm
where
  names {gs : List (String × Block)} {st : List Storage} (h : Storage.separate gs st = true) {s : Storage} (hs : s ∈ st)
      (g : String × Block) (m : g ∈ gs) (e : g.1 = s.name) : False := by
    induction st with
    | nil => cases hs
    | cons t ts ih =>
      simp only [Storage.separate, Bool.and_eq_true, List.all_eq_true, bne_iff_ne, ne_eq] at h
      rcases List.mem_cons.1 hs with rfl | hm
      · exact h.1.1 g m e
      · exact ih h.2 hm

/-- Zeroed variables are present, however large they are. -/
theorem Mem.hasState_zeroed {dyn : Array Block} {gs : List (String × Block)} {st : List Storage}
    (h : Storage.separate gs st = true) : Mem.hasState { dyn, glob := gs ++ st.map Storage.zeroed } st = true := by
  refine List.all_eq_true.2 fun s hs => Storage.present_iff.2 ⟨_, Storage.lookup_zeroed h hs, ?_⟩
  simp [Storage.zeroed, Storage.block]

/-- A run that is `Safe` doesn't fail at the listed places in the listed ways. -/
theorem Safe.never {bad : Bad} {I : Mem → Prop} {x : M α} {Q : α → Mem → Prop} {m : Mem} (h : Safe bad I x Q m) :
    ¬ ∃ k ∈ bad.kinds, ∃ s ∈ bad.places, x m = .ub k s := by
  rintro ⟨k, hk, s, hs, hr⟩
  unfold Safe at h
  rw [hr] at h
  exact h ⟨hk, hs⟩

end CxxModel