import CxxProof.Memory

/-!
Memory from the heap, exceptions of the standard library, ends of the program, and calls to functions
that are not in the model.
-/

namespace CxxProof
open CxxModel

variable {m : Mem} {b : BlockId} {K : Kind} {A n : Nat} {E : Ends}

/-! ## The heap -/

theorem quiet_allocs (m : Mem) (k : Nat) : Quiet m { m with allocs := k } :=
  same_of_blocks (fun b => by cases b <;> rfl) rfl rfl rfl

theorem wp_alloc {Q : Option Ptr → Mem → Prop}
    (q : ∀ b m', (rank b = m.dyn.size ∧ m.dyn.size < m'.dyn.size) → Blk m' b K 16 n →
      Quiet m m' → Q (some (.loc b 0)) m')
    (f : ∀ m', m.oom ≠ (fun _ _ => false) → Quiet m m' → Q none m') : wp (Libc.alloc K n) Q E m := by
  have s := quiet_allocs m (m.allocs + 1)
  unfold wp Libc.alloc
  cases h : m.oom m.allocs n with
  | true => simp only [h, ite_true]; exact f _ (fun e => by rw [e] at h; exact Bool.noConfusion h) s
  | false =>
    have hb := blk_push { m with allocs := m.allocs + 1 }
      (bl := { kind := K, data := Array.replicate n .undef }) rfl
    rw [show (Array.replicate n Byte.undef).size = n from Array.size_replicate] at hb
    simp only [h, Bool.false_eq_true, ite_false]
    exact q _ _ ⟨rfl, size_push ..⟩ hb (s.trans (same_push ..))

/-- `operator new` and `operator new[]`: a new heap object, or `std::bad_alloc`. The second case is
impossible (`absurd rfl`) if the statement assumes that every allocation succeeds. -/
theorem wp_opNew {N : BitVec 64} {Q : Ptr → Mem → Prop}
    (q : ∀ b m', (rank b = m.dyn.size ∧ m.dyn.size < m'.dyn.size) → Blk m' b K 16 N.toNat →
      Quiet m m' → Q (.loc b 0) m')
    (t : m.oom ≠ (fun _ _ => false) → ∀ p m', Quiet m m' → E.threw p m') :
    wp (Libc.opNew K N s) Q E m := by
  rw [Libc.opNew, wp_bind]
  refine wp_alloc q fun m' h s => ?_
  exact t h _ _ (s.trans (same_push ..))

/-- `malloc`: a new heap object, or null. The second case is impossible (`absurd rfl`) if the statement
assumes that every allocation succeeds. -/
theorem wp_malloc {N : BitVec 64} {Q : Ptr → Mem → Prop}
    (q : ∀ b m', (rank b = m.dyn.size ∧ m.dyn.size < m'.dyn.size) → Blk m' b .malloc 16 N.toNat →
      Quiet m m' → Q (.loc b 0) m')
    (f : m.oom ≠ (fun _ _ => false) → ∀ m', Quiet m m' → Q .null m') :
    wp (Libc.malloc N s) Q E m := by
  rw [Libc.malloc, wp_bind]
  exact wp_alloc q fun m' h s => f h m' s

theorem wp_release {k : Kind} {z : Option Nat} {Q : Unit → Mem → Prop} (hb : Blk m b k A n)
    (hk : k = .malloc ∨ k = .new ∨ k = .newArray) (hz : ∀ i, z = some i → i = n)
    (q : ∀ m', Same (fun b' _ => b' ≠ b) m m' → Q () m') : wp (Libc.release k (.loc b 0) z s) Q E m := by
  obtain ⟨bl, h1, h2, rfl, _, rfl⟩ := hb
  refine wp_of_ok ?_ (q _ (same_modify m b fun bl => { bl with live := false }))
  have h3 : z.any (· != bl.data.size) = false := by
    cases z with
    | none => rfl
    | some i => simp [hz i rfl]
  rcases hk with hk | hk | hk <;>
    simp only [Libc.release, h1, hk, h2, h3, bne_self_eq_false, Bool.not_true, Bool.false_eq_true, ite_false]

/-- `operator delete` and `operator delete[]`. Only facts about other blocks remain. -/
theorem wp_opDelete {Q : Unit → Mem → Prop} (hb : Blk m b K A n)
    (q : ∀ m', Same (fun b' _ => b' ≠ b) m m' → Q () m') (e : o = 0 := by cxx_side)
    (hk : K = .malloc ∨ K = .new ∨ K = .newArray := by simp) :
    wp (Libc.opDelete K (.loc b o) s) Q E m := by subst e; exact wp_release hb hk nofun q

/-- `operator delete` that is told the size. -/
theorem wp_opDeleteSized {N : BitVec 64} {Q : Unit → Mem → Prop} (hb : Blk m b K A n)
    (q : ∀ m', Same (fun b' _ => b' ≠ b) m m' → Q () m') (e : o = 0 := by cxx_side)
    (hn : N.toNat = n := by cxx_side) (hk : K = .malloc ∨ K = .new ∨ K = .newArray := by simp) :
    wp (Libc.opDeleteSized K (.loc b o) N s) Q E m := by
  subst e; exact wp_release hb hk (fun i h => by cases h; exact hn) q

/-- `free`. -/
theorem wp_free {Q : Unit → Mem → Prop} (hb : Blk m b .malloc A n)
    (q : ∀ m', Same (fun b' _ => b' ≠ b) m m' → Q () m') (e : o = 0 := by cxx_side) :
    wp (Libc.free (.loc b o) s) Q E m := by subst e; exact wp_release hb (.inl rfl) nofun q

/-- Releasing null does nothing. -/
theorem wp_opDelete_null {Q : Unit → Mem → Prop} (q : Q () m) : wp (Libc.opDelete K .null s) Q E m := q

@[inherit_doc wp_opDelete_null]
theorem wp_opDeleteSized_null {Q : Unit → Mem → Prop} (q : Q () m) :
    wp (Libc.opDeleteSized K .null N s) Q E m := q

@[inherit_doc wp_opDelete_null]
theorem wp_free_null {Q : Unit → Mem → Prop} (q : Q () m) : wp (Libc.free .null s) Q E m := q

/-! ## Other ends -/

/-- The standard library throws an exception of type `ty`. -/
theorem wp_throwStd {Q : α → Mem → Prop} (t : ∀ b m', (rank b = m.dyn.size ∧ m.dyn.size < m'.dyn.size) →
      Blk m' b (.exn ty) 16 0 → Quiet m m' → E.threw (.loc b 0) m') :
    wp (Libc.throwStd ty s : M α) Q E m :=
  t _ _ ⟨rfl, size_push ..⟩ (blk_push m (bl := { kind := .exn ty, data := #[] }) rfl) (same_push ..)

/-- The program ends here. Also for `Libc.abort`, `Libc.terminate` and `Libc.noreturn`. -/
theorem wp_aborted {Q : α → Mem → Prop} (a : E.aborted w m) : wp (M.aborted w : M α) Q E m := a

/-! ## Functions that are not in the model -/

theorem quiet_calls (m : Mem) (k : Nat) : Quiet m { m with calls := k } :=
  same_of_blocks (fun b => by cases b <;> rfl) rfl rfl rfl

theorem wp_ext {e : Ext} {R : Outcome Val → Prop} {Q : Val → Mem → Prop} (h : R (e f args m))
    (q : ∀ v m', R (.ok v m') → Q v { m' with calls := m.calls + 1 })
    (t : ∀ p m', R (.threw p m') → E.threw p { m' with calls := m.calls + 1 })
    (a : ∀ w m', R (.aborted w m') → E.aborted w { m' with calls := m.calls + 1 })
    (u : ∀ k s, ¬R (.ub k s)) (k : ∀ w s, ¬R (.stuck w s)) (o : ¬R .outOfFuel) :
    wp (e.call f args s) Q E m := by
  unfold wp Ext.call
  cases hr : e f args m <;> rw [hr] at h
  · exact q _ _ h
  · exact t _ _ h
  · exact u _ _ h
  · exact a _ _ h
  · exact k _ _ h
  · exact o h

/-- A call to an outside function that returns a number. `h` is what the statement assumes about the
call: `hext m … covered`. `R` then says how the call may end, and `q`, `t` and `a` get it for each end. -/
theorem wp_ext_int {e : Ext} {R : Outcome Val → Prop} {Q : BitVec w → Mem → Prop} (h : R (e f args m))
    (q : ∀ v m', R (.ok (.int w v) m') → Q v { m' with calls := m.calls + 1 })
    (t : ∀ p m', R (.threw p m') → E.threw p { m' with calls := m.calls + 1 } := by exact fun _ _ h => False.elim h)
    (a : ∀ w m', R (.aborted w m') → E.aborted w { m' with calls := m.calls + 1 } := by exact fun _ _ h => False.elim h)
    (i : ∀ v m', R (.ok v m') → ∃ x, v = .int w x := by rintro _ _ ⟨_, _, rfl, _⟩; exact ⟨_, rfl⟩)
    (u : ∀ k s, ¬R (.ub k s) := by exact fun _ _ h => h) (k : ∀ w s, ¬R (.stuck w s) := by exact fun _ _ h => h)
    (o : ¬R .outOfFuel := by exact fun h => h) : wp (e.int w f args s) Q E m := by
  rw [Ext.int, wp_bind]
  refine wp_ext h (fun v m' hv => ?_) t a u k o
  obtain ⟨x, rfl⟩ := i v m' hv
  simp only [dite_true]
  exact q x m' hv

/-- A call to an outside function that returns a pointer. See `wp_ext_int`. -/
theorem wp_ext_ptr {e : Ext} {R : Outcome Val → Prop} {Q : Ptr → Mem → Prop} (h : R (e f args m))
    (q : ∀ p m', R (.ok (.ptr p) m') → Q p { m' with calls := m.calls + 1 })
    (t : ∀ p m', R (.threw p m') → E.threw p { m' with calls := m.calls + 1 } := by exact fun _ _ h => False.elim h)
    (a : ∀ w m', R (.aborted w m') → E.aborted w { m' with calls := m.calls + 1 } := by exact fun _ _ h => False.elim h)
    (i : ∀ v m', R (.ok v m') → ∃ x, v = .ptr x := by rintro _ _ ⟨_, _, rfl, _⟩; exact ⟨_, rfl⟩)
    (u : ∀ k s, ¬R (.ub k s) := by exact fun _ _ h => h) (k : ∀ w s, ¬R (.stuck w s) := by exact fun _ _ h => h)
    (o : ¬R .outOfFuel := by exact fun h => h) : wp (e.ptr f args s) Q E m := by
  rw [Ext.ptr, wp_bind]
  refine wp_ext h (fun v m' hv => ?_) t a u k o
  obtain ⟨x, rfl⟩ := i v m' hv
  exact q x m' hv

/-- A call to an outside function that returns a `bool`. See `wp_ext_int`. -/
theorem wp_ext_bool {e : Ext} {R : Outcome Val → Prop} {Q : Bool → Mem → Prop} (h : R (e f args m))
    (q : ∀ v m', R (.ok (.int 1 v) m') → Q (v == 1#1) { m' with calls := m.calls + 1 })
    (t : ∀ p m', R (.threw p m') → E.threw p { m' with calls := m.calls + 1 } := by exact fun _ _ h => False.elim h)
    (a : ∀ w m', R (.aborted w m') → E.aborted w { m' with calls := m.calls + 1 } := by exact fun _ _ h => False.elim h)
    (i : ∀ v m', R (.ok v m') → ∃ x, v = .int 1 x := by rintro _ _ ⟨_, _, rfl, _⟩; exact ⟨_, rfl⟩)
    (u : ∀ k s, ¬R (.ub k s) := by exact fun _ _ h => h) (k : ∀ w s, ¬R (.stuck w s) := by exact fun _ _ h => h)
    (o : ¬R .outOfFuel := by exact fun h => h) : wp (e.bool f args s) Q E m := by
  rw [Ext.bool, wp_bind]
  exact wp_ext_int h q t a i u k o

/-- A call to an outside function that returns nothing. See `wp_ext_int`. -/
theorem wp_ext_unit {e : Ext} {R : Outcome Val → Prop} {Q : Unit → Mem → Prop} (h : R (e f args m))
    (q : ∀ v m', R (.ok v m') → Q () { m' with calls := m.calls + 1 })
    (t : ∀ p m', R (.threw p m') → E.threw p { m' with calls := m.calls + 1 } := by exact fun _ _ h => False.elim h)
    (a : ∀ w m', R (.aborted w m') → E.aborted w { m' with calls := m.calls + 1 } := by exact fun _ _ h => False.elim h)
    (u : ∀ k s, ¬R (.ub k s) := by exact fun _ _ h => h) (k : ∀ w s, ¬R (.stuck w s) := by exact fun _ _ h => h)
    (o : ¬R .outOfFuel := by exact fun h => h) : wp (e.unit f args s) Q E m := by
  rw [Ext.unit, wp_bind]
  exact wp_ext h q t a u k o

end CxxProof
