import CxxModel

/-!
Running a model one step at a time. `wp x Q E m` says how the computation `x` may end when it starts
in the memory `m`. The rules turn it into the same question about the next step.
-/

namespace CxxProof
open CxxModel

/-- How a run may end other than by returning: `threw p m` or `aborted w m`. What is left out is excluded:
`{}` allows only a normal return. -/
structure Ends where
  threw : Ptr → Mem → Prop := fun _ _ => False
  aborted : String → Mem → Prop := fun _ _ => False

/- `E` for the body of a function whose stack frame is popped when it is left. -/
def Ends.pop (E : Ends) (base : Nat) : Ends where
  threw p m := E.threw p (m.popFrame base)
  aborted w m := E.aborted w (m.popFrame base)

/-- `x` started in `m` returns with `Q`, or ends otherwise as `E` accepts. Undefined behavior is never
accepted. -/
def wp (x : M α) (Q : α → Mem → Prop) (E : Ends) (m : Mem) : Prop :=
  match x m with
  | .ok a m' => Q a m'
  | .threw p m' => E.threw p m'
  | .aborted w m' => E.aborted w m'
  | _ => False

/-! ## Tactics -/

/-- One step: `cxx_step rule args with x ⟨y, z⟩` applies the rule to the first operation and names, as
`rintro` does, what it tells about the result. The goal is then the rest of the function. -/
scoped syntax "cxx_step " term (" with" (ppSpace colGt rintroPat)+)? : tactic
/-- Takes `let x := v` at the start of the rest of a function: `cxx_let x hx` gives `hx : x = v`. -/
scoped syntax "cxx_let " ident ppSpace ident : tactic

/-! ## From `wp` to the outcome in a statement -/

/-- From `wp` to a statement that accepts only a normal return. -/
theorem wp_returns {x : M α} {Q : α → Mem → Prop} {m : Mem} (h : wp x Q {} m) :
    ∃ a m', x m = .ok a m' ∧ Q a m' := by
  unfold wp at h
  cases hx : x m <;> simp only [hx] at h
  exact ⟨_, _, rfl, h⟩

/-- The same for a statement that also accepts an exception or a stop. -/
theorem wp_cases {x : M α} {Q : α → Mem → Prop} {E : Ends} {m : Mem} (h : wp x Q E m) :
    (∃ a m', x m = .ok a m' ∧ Q a m') ∨ (∃ p m', x m = .threw p m' ∧ E.threw p m') ∨
      ∃ w m', x m = .aborted w m' ∧ E.aborted w m' := by
  unfold wp at h
  cases hx : x m <;> simp only [hx] at h
  · exact .inl ⟨_, _, rfl, h⟩
  · exact .inr (.inl ⟨_, _, rfl, h⟩)
  · exact .inr (.inr ⟨_, _, rfl, h⟩)

/-- Weakens what a lemma about a function gives. -/
theorem wp_mono {x : M α} {Q Q' : α → Mem → Prop} {E E' : Ends} {m : Mem} (h : wp x Q E m)
    (hq : ∀ a m', Q a m' → Q' a m') (ht : ∀ p m', E.threw p m' → E'.threw p m')
    (ha : ∀ w m', E.aborted w m' → E'.aborted w m') : wp x Q' E' m := by
  unfold wp at *
  cases hx : x m <;> simp only [hx] at h ⊢
  · exact hq _ _ h
  · exact ht _ _ h
  · exact ha _ _ h

/-- A call of a function that has a lemma `h`: `cxx_step wp_imp h with r m' ⟨h1, h2⟩`. -/
theorem wp_imp {x : M α} {Q Q' : α → Mem → Prop} {E : Ends} {m : Mem} (h : wp x Q E m)
    (hq : ∀ a m', Q a m' → Q' a m') : wp x Q' E m := wp_mono h hq (fun _ _ => id) fun _ _ => id

/-! ## Steps -/

/-- The end of a function: its result. -/
theorem wp_pure (a : α) : wp (pure a : M α) Q E m = Q a m := rfl

/- One step and then the rest. -/
theorem wp_bind (x : M α) (f : α → M β) :
    wp (x >>= f) Q E m = wp x (fun a m' => wp (f a) Q E m') E m := by
  unfold wp; rw [M.bind_apply]; cases x m <;> rfl

theorem wp_then {x : M α} {f : α → M β} (h : wp x (fun a m' => wp (f a) Q E m') E m) : wp (x >>= f) Q E m := by
  rwa [wp_bind]

macro_rules
  | `(tactic| cxx_step $t) => `(tactic| ((try with_reducible refine wp_then ?_); refine $t ?_))
  | `(tactic| cxx_step $t with $xs*) => `(tactic| (cxx_step $t; rintro $xs*))
  | `(tactic| cxx_let $x $h) => `(tactic| (extract_lets +onlyGivenNames $x:ident; clear_value ($h:ident : $x = _)))

/-- A call in a `try`, or one with a cleanup. `un` runs if it throws. -/
theorem wp_invoke (x : M α) (ok : α → M β) (un : Ptr → M β) :
    wp (M.invoke x ok un) Q E m =
      wp x (fun a m' => wp (ok a) Q E m') { E with threw := fun p m' => wp (un p) Q E m' } m := by
  unfold wp M.invoke; cases x m <;> rfl

/-- An exception that goes on to the caller. -/
theorem wp_throwPtr (p : Ptr) : wp (M.throwPtr p : M α) Q E m = E.threw p m := rfl

/-- The body of a function with a stack frame. -/
theorem wp_withFrame (x : M α) : wp (withFrame x) Q E m =
    wp x (fun a m' => Q a (m'.popFrame m.dyn.size)) (E.pop m.dyn.size) m := by
  unfold wp withFrame; cases x m <;> rfl

theorem pop_threw : (Ends.pop E n).threw p m = E.threw p (m.popFrame n) := rfl
theorem pop_aborted : (Ends.pop E n).aborted w m = E.aborted w (m.popFrame n) := rfl

/- A branch, as an equation for `simp only`. The goal then holds both branches: for a long function
use `wp_if`. -/
theorem wp_ite {c : Prop} [Decidable c] (x y : M α) :
    wp (if c then x else y) Q E m = if c then wp x Q E m else wp y Q E m := by split <;> rfl

/-- A branch, as two goals. -/
theorem wp_if {c : Prop} [Decidable c] {x y : M α} (h1 : c → wp x Q E m) (h2 : ¬c → wp y Q E m) :
    wp (if c then x else y) Q E m := by
  rw [wp_ite]; by_cases h : c
  · rw [ite_eq_left h]; exact h1 h
  · rw [ite_eq_right h]; exact h2 h

/- A step whose outcome is known, as an equation. -/
theorem wp_ok {x : M α} (h : x m = .ok a m') : wp x Q E m = Q a m' := by simp only [wp, h]

/-- A step whose outcome is known. -/
theorem wp_of_ok {x : M α} (h : x m = .ok a m') (q : Q a m') : wp x Q E m := by rw [wp_ok h]; exact q

theorem wp_getMem {Q : Mem → Mem → Prop} (q : Q m m) : wp M.getMem Q E m := q

/- A check for undefined behavior that passes. -/
theorem wp_guardUB {c : Bool} (hc : c = false) (q : Q () m) : wp (guardUB c k s) Q E m := by
  subst hc; exact q

/- A library call that requires `pre`: show that `pre` holds, and then the call itself. -/
theorem wp_requiring {pre : M Unit} {x : M α} {Q : α → Mem → Prop}
    (h : wp pre (fun _ _ => True) {} m) (q : wp x Q E m) :
    wp (Libc.requiring pre x s) Q E m := by
  unfold wp at h
  cases e : pre m <;> simp only [e] at h
  unfold wp; rw [Libc.requiring_of_ok e]; exact q

/-! ## Loops -/

/-- A loop. `I k s m` holds before a round with the loop variables `s`, and `k` gets smaller with each round.
The fuel has to be larger than `k` at the start. -/
theorem wp_loop {step : (σ → M ρ) → σ → M ρ} {Q : ρ → Mem → Prop} {E : Ends}
    (I : Nat → σ → Mem → Prop)
    (h : ∀ k next s m, I k s m → (∀ k' s' m', k' < k → I k' s' m' → wp (next s') Q E m') → wp (step next s) Q E m) :
    ∀ fuel k s m, I k s m → k < fuel → wp (M.loop step fuel s) Q E m := by
  intro fuel
  induction fuel with
  | zero => intro k s m _ hk; omega
  | succ f ih =>
    intro k s m hi hk
    exact h k _ s m hi fun k' s' m' hk' hi' => ih k' s' m' hi' (by omega)

end CxxProof
