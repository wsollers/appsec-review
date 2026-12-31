import Rules.Safe
/-!
# Rules.Extern

Rules for functions outside the models, for allocation, and for operations that end a run.

What an outside function does to memory is an assumption: `ext.Leaves I` says that it leaves `I` as it was.
-/

namespace CxxModel

/-- An outside function has no place of its own, so whatever it reports happens at the call. -/
def Ext.outside (e : Ext) : Ext := fun f args => CxxModel.outside (e f args)

/-- ASSUMPTION for a reviewer to state: no outside function breaks `I`. -/
def Ext.Leaves (e : Ext) (I : Mem → Prop) : Prop := ∀ f args m, I m →
  match e f args m with
  | .ok _ m' => I m'
  | .threw _ m' => I m'
  | _ => True

/-- What the rules use: `Leaves`, and nothing is reported at a place in a model. -/
def Ext.Fine (e : Ext) (I : Mem → Prop) : Prop := ∀ f args m, I m →
  match e f args m with
  | .ok _ m' => I m'
  | .threw _ m' => I m'
  | .ub _ t => t.fn = ""
  | _ => True

theorem Ext.outside_fine {e : Ext} (h : e.Leaves I) : e.outside.Fine I := by
  intro f args m hI
  have := h f args m hI
  unfold Ext.outside CxxModel.outside
  cases hx : e f args m <;> simp only [hx] at this ⊢ <;> first | exact this | rfl

theorem Ext.leaves_true {e : Ext} : e.Leaves fun _ => True := by
  intro f args m _; split <;> trivial

theorem Stable.calls {I : Mem → Prop} [Stable I] {m : Mem} (h : I m) (n : Nat) : I { m with calls := n } :=
  Stable.keep (m := m) (Mem.keeps_of_eq rfl rfl rfl) h

section
variable {bad : Bad} {I : Mem → Prop} {Q : β → Mem → Prop} {m : Mem}

theorem Safe.ub_bind {f : α → M β} (free : bad.free s [k] = true) : Safe bad I (M.ub k s >>= f) Q m := Bad.not_at free (by simp)
theorem Safe.stuck_bind {f : α → M β} : Safe bad I (M.stuck w s >>= f) Q m := trivial
theorem Safe.aborted_bind {f : α → M β} : Safe bad I (M.aborted w >>= f) Q m := trivial
theorem Safe.outOfFuel_bind {f : α → M β} : Safe bad I (M.outOfFuel >>= f) Q m := trivial
theorem Safe.throwPtr_bind {f : α → M β} (hI : I m) : Safe bad I (M.throwPtr p >>= f) Q m := hI
theorem Safe.guardUB {c : Bool} {f : Unit → M β} (free : bad.free s [u] = true) (k : ¬ c = true → Safe bad I (f ()) Q m) :
    Safe bad I (CxxModel.guardUB c u s >>= f) Q m := by
  unfold CxxModel.guardUB; exact Safe.ite_bind (fun _ => Bad.not_at free (by simp)) k

theorem Safe.throwStd [Stable I] (hI : I m) : Safe bad I (Libc.throwStd ty s : M β) Q m :=
  Stable.keep (I := I) (Mem.keeps_push m _ (by simp)) hI
theorem Safe.throwStd_bind [Stable I] {f : α → M β} (hI : I m) : Safe bad I (Libc.throwStd ty s >>= f) Q m :=
  Stable.keep (I := I) (Mem.keeps_push m _ (by simp)) hI

/-! ## Functions outside the models -/

theorem Safe.extCall [Stable I] {e : Ext} {f : Val → M β} (hf : e.Fine I) (hI : I m) (clear : bad.clear s = true)
    (k : ∀ v m', I m' → Safe bad I (f v) Q m') : Safe bad I (e.call name args s >>= f) Q m := by
  unfold Safe; rw [M.bind_apply]
  have h := hf name args m hI
  unfold Ext.call
  cases hx : e name args m <;> simp only [hx] at h ⊢
  · exact k _ _ (Stable.calls h _)
  · exact Stable.calls h _
  · exact Bad.not_at_of_clear clear

theorem Safe.extInt [Stable I] {e : Ext} {f : BitVec w → M β} (hf : e.Fine I) (hI : I m) (clear : bad.clear s = true)
    (k : ∀ v m', I m' → Safe bad I (f v) Q m') : Safe bad I (e.int w name args s >>= f) Q m := by
  refine .assoc (.extCall hf hI clear fun v m' h => ?_)
  cases v <;> first | trivial | skip
  rename_i w' v
  by_cases hw : w' = w
  · subst hw; simpa using k v m' h
  · simp only [hw]; trivial

theorem Safe.extFp [Stable I] {e : Ext} {f : Fp w → M β} (hf : e.Fine I) (hI : I m) (clear : bad.clear s = true)
    (k : ∀ v m', I m' → Safe bad I (f v) Q m') : Safe bad I (e.fp w name args s >>= f) Q m := by
  refine .assoc (.extCall hf hI clear fun v m' h => ?_)
  cases v <;> first | trivial | skip
  rename_i w' v
  by_cases hw : w' = w
  · subst hw; simpa using k v m' h
  · simp only [hw]; trivial

theorem Safe.extBool [Stable I] {e : Ext} {f : Bool → M β} (hf : e.Fine I) (hI : I m) (clear : bad.clear s = true)
    (k : ∀ v m', I m' → Safe bad I (f v) Q m') : Safe bad I (e.bool name args s >>= f) Q m :=
  .assoc (.extInt hf hI clear fun _ m' h => k _ m' h)

theorem Safe.extPtr [Stable I] {e : Ext} {f : Ptr → M β} (hf : e.Fine I) (hI : I m) (clear : bad.clear s = true)
    (k : ∀ v m', I m' → Safe bad I (f v) Q m') : Safe bad I (e.ptr name args s >>= f) Q m := by
  refine .assoc (.extCall hf hI clear fun v m' h => ?_)
  cases v <;> first | trivial | exact k _ m' h

theorem Safe.extUnit [Stable I] {e : Ext} {f : Unit → M β} (hf : e.Fine I) (hI : I m) (clear : bad.clear s = true)
    (k : ∀ m', I m' → Safe bad I (f ()) Q m') : Safe bad I (e.unit name args s >>= f) Q m :=
  .assoc (.extCall hf hI clear fun _ m' h => k m' h)

theorem Safe.extPair [Stable I] {α' β' : Type} {e : Ext} {a : Val → Option α'} {b : Val → Option β'} {f : α' × β' → M β}
    (hf : e.Fine I) (hI : I m) (clear : bad.clear s = true)
    (k : ∀ v m', I m' → Safe bad I (f v) Q m') : Safe bad I (e.pair a b name args s >>= f) Q m := by
  refine .assoc (.extCall hf hI clear fun v m' h => ?_)
  cases v <;> first | trivial | skip
  rename_i x y
  cases hx : a x <;> cases hy : b y <;> simp only [hx, hy] <;> first | trivial | exact k _ m' h

theorem Safe.through [Stable I] [Word α] {e : Ext} {f : α → M β} (hf : e.Fine I) (hI : I m) (clear : bad.clear s = true)
    (k : ∀ v m', I m' → Safe bad I (f v) Q m') : Safe bad I (e.through α p args s >>= f) Q m := by
  have hc : ∀ k, ¬ bad.At k s := fun _ => Bad.not_at_of_clear clear
  unfold Ext.through
  split
  · exact hc _
  · rename_i name
    refine .assoc ?_
    unfold Safe; rw [M.bind_apply]
    have h := hf name args m hI
    unfold atCall
    cases hx : e name args m <;> simp only [hx] at h ⊢
    · rename_i v m'
      have h' := Stable.calls h (max m'.calls (m.calls + 1))
      cases hd : (Word.dec v : Option α) with
      | none => trivial
      | some a => exact k a _ h'
    · exact Stable.calls h _
    · simp only [h]; exact hc _
  · trivial

/-! ## Allocation -/

theorem Safe.alloc [Stable I] {f : Option Ptr → M β} (hs : m.dyn.size = N) (hI : I m)
    (none : ∀ m', m.Keeps m' → I m' → Safe bad I (f none) Q m')
    (some : ∀ m', m.Keeps m' → m'.dyn.size = N + 1 → Room m' (.loc (.dyn N) 0) n → I m' →
      Safe bad I (f (some (.loc (.dyn N) 0))) Q m') : Safe bad I (Libc.alloc k n >>= f) Q m := by
  subst hs
  unfold Safe; rw [M.bind_apply]; unfold Libc.alloc
  have h0 : m.Keeps { m with allocs := m.allocs + 1 } := Mem.keeps_of_eq rfl rfl rfl
  by_cases ho : m.oom m.allocs n = true
  · simp only [ho]; exact none _ h0 (Stable.keep h0 hI)
  · simp only [ho]
    have h := h0.trans (Mem.keeps_push { m with allocs := m.allocs + 1 } { kind := k, data := Array.replicate n .undef } (getD_replicate_undef n))
    have hr : Room (({ m with allocs := m.allocs + 1 } : Mem).push { kind := k, data := Array.replicate n .undef }).2 (.loc (.dyn m.dyn.size) 0) n :=
      ⟨_, _, { kind := k, data := Array.replicate n .undef }, rfl, by simp [Mem.push, Mem.block?], by omega, by simp⟩
    exact some _ h (by simp [Mem.push]) hr (Stable.keep h hI)

theorem Safe.malloc [Stable I] {n : BitVec 64} {f : Ptr → M β} (hs : m.dyn.size = N) (hI : I m)
    (none : ∀ m', m.Keeps m' → I m' → Safe bad I (f .null) Q m')
    (some : ∀ m', m.Keeps m' → m'.dyn.size = N + 1 → Room m' (.loc (.dyn N) 0) n.toNat → I m' →
      Safe bad I (f (.loc (.dyn N) 0)) Q m') : Safe bad I (Libc.malloc n s >>= f) Q m :=
  .assoc (.alloc hs hI none some)

theorem Safe.opNew [Stable I] {n : BitVec 64} {f : Ptr → M β} (hs : m.dyn.size = N) (hI : I m)
    (k : ∀ m', m.Keeps m' → m'.dyn.size = N + 1 → Room m' (.loc (.dyn N) 0) n.toNat → I m' →
      Safe bad I (f (.loc (.dyn N) 0)) Q m') : Safe bad I (Libc.opNew kind n s >>= f) Q m :=
  .assoc (.alloc hs hI (fun _ _ h => .throwStd_bind h) k)

theorem Safe.release [Stable I] {f : Unit → M β} (free : bad.free s [.badFree, .doubleFree, .freeMismatch] = true) (hI : I m)
    (k : ∀ m', m.Keeps m' → m'.dyn.size = m.dyn.size → I m' → Safe bad I (f ()) Q m') :
    Safe bad I (Libc.release kind p size s >>= f) Q m := by
  refine Safe.step (P := fun _ m' => m.Keeps m' ∧ m'.dyn.size = m.dyn.size)
    (B := (· ∈ [UB.badFree, .doubleFree, .freeMismatch])) (s := s) ?_ (fun _ h => Bad.not_at free h)
    fun _ m' h => k m' h.1 h.2 (Stable.keep h.1 hI)
  have hr := Mem.Keeps.refl m
  cases p with
  | null => exact ⟨hr, rfl⟩
  | loc b i =>
    have hm : m.Keeps (m.modifyBlock b fun bl => { bl with live := false }) ∧
        (m.modifyBlock b fun bl => { bl with live := false }).dyn.size = m.dyn.size :=
      ⟨Mem.keeps_modify m b (fun bl => { bl with live := false }) (fun bl => .inl rfl) (by simp), Mem.size_modifyBlock ..⟩
    unfold Does Libc.release
    cases hb : m.block? b with
    | none => simp only [hb]
    | some bl =>
      simp only [hb]
      by_cases h1 : (i != 0) = true
      · simp only [h1]; exact ⟨rfl, by simp⟩
      · simp only [h1]
        cases bl.kind <;> first | exact ⟨rfl, by simp⟩ | skip
        all_goals
          by_cases h2 : (!bl.live) = true
          · simp only [h2]; exact ⟨rfl, by simp⟩
          · simp only [h2]
            generalize (_ != kind) = c
            generalize Option.any _ size = d
            cases c <;> cases d <;> first | exact hm | exact ⟨rfl, by simp⟩

end

end CxxModel
