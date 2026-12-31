import AppsecReviewProof.Objects.Steps
import AppsecReviewProof.Objects.Store
/-! How the parts of a model end, for proofs about code that calls described libraries. -/
set_option autoImplicit false
set_option linter.unusedVariables false

namespace CxxObjects
open CxxModel
variable {α β : Type}

/-- The execution returned and `Q` holds, or it threw and `R` holds. -/
def Ends (x : Outcome α) (Q : α → Mem → Prop) (R : Ptr → Mem → Prop) : Prop :=
  match x with
  | .ok a m => Q a m
  | .threw p m => R p m
  | _ => False

section
variable {m : Mem} {Q : α → Mem → Prop} {R : Ptr → Mem → Prop} {S : β → Mem → Prop}

theorem Ends.bind {x : M α} {f : α → M β} (h : Ends (x m) (fun a m' => Ends (f a m') S R) R) :
    Ends ((x >>= f) m) S R := by
  rw [M.bind_apply]
  cases hx : x m <;> (rw [hx] at h; exact h)

theorem Ends.invoke {x : M α} {f : α → M β} {g : Ptr → M β}
    (h : Ends (x m) (fun a m' => Ends (f a m') S R) (fun p m' => Ends (g p m') S R)) :
    Ends (M.invoke x f g m) S R := by
  unfold M.invoke
  cases hx : x m <;> (rw [hx] at h; exact h)

theorem Ends.frame {x : M α} (h : Ends (x m) (fun a m' => Q a (m'.popFrame m.dyn.size))
    (fun p m' => R p (m'.popFrame m.dyn.size))) : Ends (withFrame x m) Q R := by
  unfold withFrame
  cases hx : x m <;> (rw [hx] at h; exact h)

theorem Ends.pure {a : α} (h : Q a m) : Ends ((Pure.pure a : M α) m) Q R := h

theorem Ends.throwPtr {p : Ptr} (h : R p m) : Ends ((M.throwPtr p : M α) m) Q R := h
end

section
variable {m : Mem} {R : Ptr → Mem → Prop} {e : Ext} {f : String} {args : List Val} {s : Site}

theorem Ends.call {Q : Val → Mem → Prop} (h : Ends (e f args m) (fun v a => Q v { a with calls := m.calls + 1 })
    (fun p a => R p { a with calls := m.calls + 1 })) : Ends (e.call f args s m) Q R := by
  unfold Ext.call
  cases hx : e f args m <;> (rw [hx] at h; exact h)

theorem Ends.unit {Q : Unit → Mem → Prop} (h : Ends (e f args m) (fun _ a => Q () { a with calls := m.calls + 1 })
    (fun p a => R p { a with calls := m.calls + 1 })) : Ends (e.unit f args s m) Q R := by
  unfold Ext.unit
  exact Ends.bind (Ends.call h)

theorem Ends.ptr {Q : Ptr → Mem → Prop} (h : Ends (e f args m)
    (fun v a => ∃ r, v = .ptr r ∧ Q r { a with calls := m.calls + 1 })
    (fun p a => R p { a with calls := m.calls + 1 })) : Ends (e.ptr f args s m) Q R := by
  unfold Ext.ptr
  refine Ends.bind (Ends.call ?_)
  cases hx : e f args m <;> rw [hx] at h
  case ok v a => obtain ⟨r, rfl, h⟩ := h; exact h
  all_goals exact h

theorem Ends.bool {Q : Bool → Mem → Prop} (h : Ends (e f args m)
    (fun v a => ∃ r : BitVec 1, v = .int 1 r ∧ Q (r == 1#1) { a with calls := m.calls + 1 })
    (fun p a => R p { a with calls := m.calls + 1 })) : Ends (e.bool f args s m) Q R := by
  unfold Ext.bool Ext.int
  refine Ends.bind (Ends.bind (Ends.call ?_))
  cases hx : e f args m <;> rw [hx] at h
  case ok v a => obtain ⟨r, rfl, h⟩ := h; exact h
  all_goals exact h
end

/-! ### Storage of the program itself -/

theorem has_nil (p : Ptr) : ({ blocks := [], lent := [] } : Owns).has p = false := by
  cases p with
  | null => rfl
  | loc b i => cases b <;> rfl

/-- Storage that owns nothing, such as a local variable. -/
theorem solid_plain {m : Mem} {p : Ptr} {n k : Int} (h : room m p n k = true) : Solid m p n k {} :=
  ⟨h, has_nil p, fun b hb => by cases hb⟩

theorem Ends.alloca {m : Mem} {n al : Nat} {Q : Ptr → Mem → Prop} {R : Ptr → Mem → Prop}
    (h : ∀ a, Step m a [] [] → a.dyn.size = m.dyn.size + 1 → room a (.loc (.dyn m.dyn.size) 0) n al = true →
      Q (.loc (.dyn m.dyn.size) 0) a) : Ends (CxxModel.alloca n al m) Q R := by
  refine h _ (Step.push m { kind := .stack, align := al, data := Array.replicate n .undef }) (by simp) ?_
  refine room_iff.mpr ⟨.dyn m.dyn.size, 0, { kind := .stack, align := al, data := Array.replicate n .undef }, rfl,
    by simp [Mem.block?], rfl, rfl, by omega, by omega, by simp, by simp, by simp⟩

theorem ptrBytes_length (r : Ptr) : (ptrBytes r).length = 8 := by cases r <;> rfl

theorem Ends.storePtr {m : Mem} {p r : Ptr} {s : Site} {Q : Unit → Mem → Prop} {R : Ptr → Mem → Prop}
    (hr : room m p 8 8 = true) (h : ∀ a, Step m a [(p, 8)] [] → a.dyn.size = m.dyn.size → bytes a p 8 = ptrBytes r →
      room a p 8 8 = true → Q () a) : Ends (CxxModel.storePtr p r 8 s m) Q R := by
  obtain ⟨b, i, x, rfl, hx, hl, hw, _, h2, h3, h4, h5⟩ := room_iff.mp hr
  have hlen := ptrBytes_length r
  have hacc : m.access (.loc b i) (ptrBytes r).length 8 true = .ok (b, i.toNat) := by
    have h4' : x.align % 8 = 0 := by omega
    have c1 : ¬ i < 0 := by omega
    have c2 : ¬ (x.data.size : Int) < i + 8 := by omega
    simp [Mem.access, hx, hl, hw, hlen, h4', h5, c1, c2]
  have hblock : (m.write b i.toNat (ptrBytes r)).block? b = some { x with data := Mem.writeAt x.data i.toNat (ptrBytes r) } := by
    rw [Mem.write, block_modify, hx]; simp
  have : CxxModel.storePtr (.loc b i) r 8 s m = .ok () (m.write b i.toNat (ptrBytes r)) := by
    unfold CxxModel.storePtr writeBytes
    rw [hacc]
  rw [this]
  refine h _ (Step.write m b i h2 _ 8 (by omega)) (write_dyn_size m b _ _) ?_ ?_
  · rw [bytes_eq _ _ _ _ hblock hl]
    have := read_back x i.toNat (ptrBytes r) (by omega)
    rw [hlen] at this
    exact this
  · exact room_iff.mpr ⟨b, i, _, rfl, hblock, hl, hw, by omega, h2, by simp only [writeAt_size]; exact h3, h4, h5⟩

/-! ### What a call leaves alone -/

/-- What the memory equation of a described call says about everything else. -/
theorem Step.of_call {m a : Mem} {p : Ptr} {n : Int} {o : Owns} (hr : readable m p n = true)
    (h : a = { CxxObjects.grown (CxxObjects.privately (CxxObjects.taken m a p n) a o) a with calls := a.calls }) :
    Step m a [(p, n)] o.blocks := by
  have := (((Step.taken m a p n hr).trans (Step.privately _ a o)).trans (Step.grown _ a)).trans (Step.calls _ a.calls)
  rw [← h] at this
  simpa using this

theorem privately_none (m a : Mem) : privately m a {} = m := by
  have : m.dyn.mapIdx (fun b x => if b ∈ ({} : Owns).blocks then ({} : Owns).keep b x (a.dyn.getD b x) else x) = m.dyn := by
    apply Array.ext_getElem?
    intro j
    simp [Array.getElem?_mapIdx]
  show { m with dyn := _ } = m
  rw [this]

theorem grown_none {m a : Mem} (h : a.dyn.size ≤ m.dyn.size) : grown m a = m := by
  have : m.dyn ++ a.dyn.extract m.dyn.size a.dyn.size = m.dyn := by
    apply Array.ext_getElem?
    intro j
    by_cases hj : j < m.dyn.size
    · simp [Array.getElem?_append, hj]
    · simp [Array.getElem?_append, hj]; omega
  show { m with dyn := _ } = m
  rw [this]

theorem Step.of_making {m a : Mem} {p : Ptr} {n : Int} (hr : readable m p n = true)
    (h : a = { CxxObjects.grown (CxxObjects.taken m a p n) a with calls := a.calls }) : Step m a [(p, n)] [] :=
  Step.of_call (o := {}) hr (by rw [privately_none]; exact h)

theorem Step.of_ending {m a : Mem} {p : Ptr} {n : Int} {o : Owns} (hr : readable m p n = true)
    (h : a = { CxxObjects.privately (CxxObjects.taken m a p n) a o with calls := a.calls }) :
    Step m a [(p, n)] o.blocks := by
  have := ((Step.taken m a p n hr).trans (Step.privately _ a o)).trans (Step.calls _ a.calls)
  rw [← h] at this
  simpa using this

theorem Step.of_reading {m a : Mem} (h : a = { m with calls := a.calls }) : Step m a [] [] := by
  rw [h]; exact Step.calls m _

theorem Step.counted {m a : Mem} {w : List (Ptr × Int)} {bs : List Nat} (h : Step m a w bs) (c : Nat) :
    Step m { a with calls := c } w bs := by simpa using h.trans (Step.calls a c)

theorem room_readable {m : Mem} {p : Ptr} {n k : Int} (h : room m p n k = true) : readable m p n = true := by
  simp only [room, writable, Bool.and_eq_true] at h
  exact h.1.1

/-- An object that was there when there were `N` allocations, with all that it owns. -/
def Old (N : Nat) (p : Ptr) (o : Owns) : Prop := (∀ b i, p = .loc (.dyn b) i → b < N) ∧ ∀ b ∈ o.blocks, b < N

theorem Solid.old {m : Mem} {p : Ptr} {n k : Int} {o : Owns} (h : Solid m p n k o) : Old m.dyn.size p o := by
  obtain ⟨hr, _, ho⟩ := h
  refine ⟨fun b i e => ?_, fun b hb => ?_⟩
  · obtain ⟨_, _, x, e', hx, _⟩ := room_iff.mp hr
    rw [e] at e'
    cases e'
    exact (Array.getElem?_eq_some_iff.mp hx).1
  · obtain ⟨x, hx, _⟩ := ho b hb
    exact (Array.getElem?_eq_some_iff.mp hx).1

/-- Changes to storage that is newer than an object leave the object as it was. -/
theorem Step.same_old {m a : Mem} {w : List (Ptr × Int)} {p : Ptr} {n k : Int} {o : Owns} {N : Nat} (h : Step m a w [])
    (solid : Solid m p n k o) (old : Old N p o) (new : ∀ r ∈ w, ∃ j i, r.1 = .loc (.dyn j) i ∧ N ≤ j) :
    Same m a p n k o := by
  refine h.same solid (fun r hr => ?_) (fun r hr => ?_) (fun _ _ _ h => by cases h) (fun _ _ h => by cases h)
  · obtain ⟨j, i, e, hj⟩ := new r hr
    obtain ⟨q, c⟩ := r
    simp only at e
    subst e
    cases p with
    | null => rfl
    | loc b i' =>
      cases b with
      | dyn b =>
        have := old.1 b i' rfl
        have : b ≠ j := by omega
        simp [separate, this]
      | glob g => simp [separate]
      | code f => simp [separate]
  · obtain ⟨j, i, e, hj⟩ := new r hr
    rw [e]
    simp only [Owns.has, List.contains_eq_mem, decide_eq_false_iff_not]
    exact fun hm => absurd (old.2 j hm) (by omega)

end CxxObjects
