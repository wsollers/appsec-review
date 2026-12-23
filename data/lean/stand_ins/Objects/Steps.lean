import CxxObjects
/-! What a described call leaves unchanged, for proofs about code that makes such calls. -/
set_option autoImplicit false
set_option linter.unusedVariables false

namespace CxxObjects
open CxxModel

theorem Step.refl (m : Mem) : Step m m [] [] :=
  ⟨Nat.le_refl _, rfl, fun b x h _ => ⟨x, h, rfl, rfl, rfl, rfl, fun _ => rfl, fun _ _ => rfl⟩⟩

theorem Step.trans {m a c : Mem} {w v : List (Ptr × Int)} {bs cs : List Nat} (h : Step m a w bs)
    (g : Step a c v cs) : Step m c (w ++ v) (bs ++ cs) := by
  refine ⟨Nat.le_trans h.grows g.grows, g.strict.trans h.strict, fun b x hx hb => ?_⟩
  obtain ⟨y, hy, h1, h2, h3, h4, h5, h6⟩ := h.block b x hx fun n e hn => hb n e (List.mem_append_left _ hn)
  obtain ⟨z, hz, g1, g2, g3, g4, g5, g6⟩ := g.block b y hy fun n e hn => hb n e (List.mem_append_right _ hn)
  refine ⟨z, hz, g1.trans h1, g2.trans h2, g3.trans h3, g4.trans h4, fun hr => ?_, fun k hk => ?_⟩
  · rw [g5 fun r hr' => hr r (List.mem_append_right _ hr'), h5 fun r hr' => hr r (List.mem_append_left _ hr')]
  · rw [g6 k fun r hr' => hk r (List.mem_append_right _ hr'), h6 k fun r hr' => hk r (List.mem_append_left _ hr')]

theorem Step.weaken {m a : Mem} {w v : List (Ptr × Int)} {bs cs : List Nat} (h : Step m a w bs)
    (hw : ∀ r ∈ w, r ∈ v) (hb : ∀ b ∈ bs, b ∈ cs) : Step m a v cs := by
  refine ⟨h.grows, h.strict, fun b x hx hn => ?_⟩
  obtain ⟨y, hy, h1, h2, h3, h4, h5, h6⟩ := h.block b x hx fun n e hm => hn n e (hb n hm)
  exact ⟨y, hy, h1, h2, h3, h4, fun hr => h5 fun r hr' => hr r (hw r hr'), fun k hk => h6 k fun r hr' => hk r (hw r hr')⟩

theorem Step.calls (m : Mem) (n : Nat) : Step m { m with calls := n } [] [] :=
  ⟨Nat.le_refl _, rfl, fun b x h _ => ⟨x, by cases b <;> exact h, rfl, rfl, rfl, rfl, fun _ => rfl, fun _ _ => rfl⟩⟩

theorem writeAt_size (d : Array Byte) (off : Nat) (xs : List Byte) : (Mem.writeAt d off xs).size = d.size := by
  induction xs generalizing d off with
  | nil => rfl
  | cons x xs ih => simp [Mem.writeAt, ih]

theorem writeAt_get (d : Array Byte) (off : Nat) (xs : List Byte) (k : Nat) (h : k < off ∨ off + xs.length ≤ k) :
    (Mem.writeAt d off xs)[k]? = d[k]? := by
  induction xs generalizing d off with
  | nil => rfl
  | cons x xs ih =>
    simp only [List.length_cons] at h
    rw [Mem.writeAt, ih _ _ (by omega), Array.getElem?_setIfInBounds]
    split <;> first | omega | rfl

theorem lookup_map (l : List (String × Block)) (g h : String) (f : Block → Block) :
    (l.map fun (k, bl) => if k == g then (k, f bl) else (k, bl)).lookup h =
      (l.lookup h).map fun x => if h = g then f x else x := by
  induction l with
  | nil => rfl
  | cons r rest ih =>
    obtain ⟨k, x⟩ := r
    by_cases e : k = g <;> by_cases e' : h = k <;> simp_all [List.lookup_cons]
    all_goals (try split) <;> simp_all

theorem block_modify (m : Mem) (b c : BlockId) (f : Block → Block) :
    (m.modifyBlock b f).block? c = (m.block? c).map fun x => if b = c then f x else x := by
  cases b <;> cases c <;> simp only [Mem.modifyBlock, Mem.block?, Array.getElem?_modify, lookup_map, reduceCtorEq,
    BlockId.dyn.injEq, BlockId.glob.injEq, ite_false, Option.map_id', Option.map_none]
  · split <;> simp_all
  · congr 1; funext x; simp only [eq_comm]

theorem Step.write (m : Mem) (b : BlockId) (i : Int) (hi : 0 ≤ i) (xs : List Byte) (n : Int) (hn : (xs.length : Int) ≤ n) :
    Step m (m.write b i.toNat xs) [(.loc b i, n)] [] := by
  refine ⟨?_, by cases b <;> rfl, fun c x hx _ => ?_⟩
  · cases b <;> simp [Mem.write, Mem.modifyBlock]
  · refine ⟨_, by rw [Mem.write, block_modify, hx]; rfl, ?_⟩
    by_cases e : b = c
    · subst e
      simp only [ite_true, writeAt_size, true_and]
      refine ⟨fun h => absurd rfl (h _ (List.mem_singleton_self _) i), fun k hk => writeAt_get _ _ _ _ ?_⟩
      have := hk _ (List.mem_singleton_self _) i rfl
      simp only at this
      omega
    · simp [ite_eq_right e]

theorem bytes_length (m : Mem) (p : Ptr) (n : Int) : (bytes m p n).length ≤ n.toNat := by
  unfold bytes; split <;> simp

theorem Step.taken (m a : Mem) (p : Ptr) (n : Int) (h : readable m p n = true) :
    Step m (taken m a p n) [(p, n)] [] := by
  cases p with
  | null => simp [readable, object] at h
  | loc b i =>
    have : 0 ≤ i ∧ 0 ≤ n := by
      unfold readable object at h
      cases hb : m.block? b with
      | none => simp [hb] at h
      | some x => cases hl : x.live <;> simp [hb, hl] at h; omega
    refine Step.write m b i this.1 _ n ?_
    have := bytes_length a (.loc b i) n
    omega

theorem Step.privately (m a : Mem) (o : Owns) : Step m (privately m a o) [] o.blocks := by
  refine ⟨by simp [CxxObjects.privately], rfl, fun b x hx hb => ⟨x, ?_, rfl, rfl, rfl, rfl, fun _ => rfl, fun _ _ => rfl⟩⟩
  cases b with
  | dyn n =>
    simp only [Mem.block?] at hx ⊢
    simp [CxxObjects.privately, Array.getElem?_mapIdx, hx, hb n rfl]
  | glob g => exact hx
  | code f => exact hx

theorem Step.grown (m a : Mem) : Step m (grown m a) [] [] := by
  refine ⟨by simp [CxxObjects.grown], rfl, fun b x hx _ => ⟨x, ?_, rfl, rfl, rfl, rfl, fun _ => rfl, fun _ _ => rfl⟩⟩
  cases b with
  | dyn n =>
    simp only [Mem.block?] at hx ⊢
    obtain ⟨this, e⟩ := Array.getElem?_eq_some_iff.mp hx
    simp [CxxObjects.grown, Array.getElem?_append, this, e]
  | glob g => exact hx
  | code f => exact hx

theorem Step.push (m : Mem) (x : Block) : Step m (m.push x).2 [] [] := by
  refine ⟨by simp [Mem.push], rfl, fun b y hy _ => ⟨y, ?_, rfl, rfl, rfl, rfl, fun _ => rfl, fun _ _ => rfl⟩⟩
  cases b with
  | dyn n =>
    simp only [Mem.block?] at hy ⊢
    have : n < m.dyn.size := (Array.getElem?_eq_some_iff.mp hy).1
    simp [Mem.push, Array.getElem?_push, Nat.ne_of_lt this, hy]
  | glob g => exact hy
  | code f => exact hy

/-- An object that a step does not touch is the same afterwards. -/
theorem Step.same {m a : Mem} {w : List (Ptr × Int)} {bs : List Nat} (h : Step m a w bs) {p : Ptr} {n k : Int}
    {o : Owns} (solid : Solid m p n k o) (bytes_free : ∀ r ∈ w, separate p n r.1 r.2 = true)
    (owns_free : ∀ r ∈ w, o.has r.1 = false) (not_in : ∀ b i, p = .loc (.dyn b) i → b ∉ bs)
    (blocks_free : ∀ b ∈ o.blocks, b ∉ bs) : Same m a p n k o := by
  obtain ⟨hr, _, ho⟩ := solid
  cases p with
  | null => simp [room, writable, readable, object] at hr
  | loc b i =>
    cases hx : m.block? b with
    | none => simp [room, writable, readable, object, hx] at hr
    | some x =>
      obtain ⟨y, hy, h1, h2, h3, h4, _, h6⟩ := h.block b x hx fun n e => not_in n i (by rw [e])
      cases hl : x.live with
      | false => simp [room, writable, readable, object, hx, hl] at hr
      | true =>
        have hly : y.live = true := h3.trans hl
        simp only [room, writable, readable, aligned, object, hx, hl, ite_true] at hr
        refine ⟨by simp only [room, writable, readable, aligned, object, hy, hly, ite_true, h1, h2, h4]; exact hr, ?_, ?_⟩
        · simp only [bytes, object, hx, hy, hl, hly, ite_true]
          apply List.map_congr_left
          intro j hj
          have hj : j < n.toNat := List.mem_range.mp hj
          have hi : 0 ≤ i := by simp at hr; omega
          simp only [Array.getD_eq_getD_getElem?]
          rw [h6 (i.toNat + j) fun r hr' i' e => ?_]
          have := bytes_free r hr'
          obtain ⟨q, c⟩ := r
          simp only at e
          subst e
          simp [separate] at this
          simp only
          omega
        · refine List.map_congr_left fun b hb => ?_
          obtain ⟨z, hz, _⟩ := ho b hb
          obtain ⟨z', hz', _, _, _, _, he, _⟩ := h.block (.dyn b) z hz fun n e => by
            cases e; exact blocks_free b hb
          have := he fun r hr' i e => by
            have := owns_free r hr'
            rw [e] at this
            simp [Owns.has] at this
            exact this hb
          subst this
          simp only [Mem.block?] at hz'
          rw [hz, hz']

end CxxObjects
