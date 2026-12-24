import CxxMaps
import CxxModel.StdTree
/-! `StdTree.increment` and `StdTree.decrement` on a valid map: they go through its nodes in order. -/

namespace CxxMaps
open CxxModel CxxObjects
open StdTree (Side)

/-! ### Reading links -/

theorem readable_block {m : Mem} {p : Ptr} {n : Int} (h : readable m p n = true) :
    ∃ b i x, p = .loc b i ∧ m.block? b = some x ∧ x.live = true ∧ 0 ≤ n ∧ 0 ≤ i ∧ i + n ≤ x.data.size := by
  cases p with
  | null => simp [readable, object] at h
  | loc b i =>
    cases hx : m.block? b with
    | none => simp [readable, object, hx] at h
    | some x =>
      cases hl : x.live with
      | false => simp [readable, object, hx, hl] at h
      | true =>
        simp only [readable, object, hx, hl, ite_true, Bool.and_eq_true, decide_eq_true_eq] at h
        exact ⟨b, i, x, rfl, hx, hl, h.1.1, h.1.2, h.2⟩

theorem ite_run {α : Type} {c : Prop} [Decidable c] (f g : M α) (m : Mem) : (if c then f else g) m = if c then f m else g m := by
  split <;> rfl

theorem null_is : Ptr.isNull .null = true := by decide

theorem reads {m : Mem} {p : Ptr} {n al : Nat} (hr : readable m p n = true) (ha : aligned m p 8 = true)
    (hal : al = 4 ∨ al = 8) (s : Site) : readBytes p n al s m = .ok (bytes m p n) m := by
  obtain ⟨b, i, x, rfl, hx, hl, _, h0, h1⟩ := readable_block hr
  simp only [aligned, object, hx, hl, ite_true, Bool.and_eq_true, beq_iff_eq] at ha
  have e1 : (decide (al > 1) && !(x.align % al == 0 && i % (al : Int) == 0)) = false := by
    rcases hal with rfl | rfl <;> simp <;> omega
  have e2 : (decide (i < 0) || decide (i + (n : Int) > x.data.size)) = false := by simp; omega
  simp only [readBytes, Mem.access, hx, e1, e2, hl, Bool.false_and, Bool.not_true, Bool.false_eq_true, ite_false]
  simp [Mem.bytes, bytes, object, hx, hl]

theorem aligned_moved {m : Mem} {x : Ptr} {o : Int} (h : aligned m x 8 = true) (ho : o % 8 = 0) :
    aligned m (moved x o) 8 = true := by
  cases x with
  | null => simp [aligned, object] at h
  | loc b i =>
    cases hx : m.block? b with
    | none => simp [aligned, object, hx] at h
    | some y =>
      cases hl : y.live with
      | false => simp [aligned, object, hx, hl] at h
      | true =>
        simp only [aligned, object, moved, hx, hl, ite_true, Bool.and_eq_true, beq_iff_eq] at h ⊢
        omega

theorem moved_moved (p : Ptr) (a b : Int) : moved (moved p a) b = moved p (a + b) := by
  cases p <;> simp [moved, Int.add_assoc]

theorem field_ok {m : Mem} {x : Ptr} {o n : Int} (h : readable m (moved x o) n = true) (s : Site) :
    StdTree.field x o s m = .ok (moved x o) m := by
  obtain ⟨b, i, y, e, hy, _, h0, h1, h2⟩ := readable_block h
  cases x with
  | null => cases e
  | loc c j =>
    simp only [moved, Ptr.loc.injEq] at e
    obtain ⟨rfl, rfl⟩ := e
    have e : (m.strict && (decide (j + o < 0) || decide (j + o > y.data.size))) = false := by
      have : (decide (j + o < 0) || decide (j + o > y.data.size)) = false := by simp; omega
      simp [this]
    show ptrAdd (.loc c j) o s m = _
    simp only [ptrAdd, hy, e, moved, Bool.false_eq_true, ite_false]

theorem pointer_loads {m : Mem} {p v : Ptr} (h : pointer m p = some v) :
    readable m p 8 = true ∧ (aligned m p 8 = true → ∀ s, loadPtr p 8 s m = .ok v m) := by
  unfold pointer at h
  split at h
  · rename_i hr
    refine ⟨hr, fun ha s => ?_⟩
    cases hd : decodePtr (bytes m p 8) with
    | error e => rw [hd] at h; cases h
    | ok w =>
      rw [hd] at h
      simp only [Except.toOption, Option.some.injEq] at h
      subst h
      have hb : readBytes p 8 8 s m = .ok (bytes m p 8) m := reads (n := 8) hr ha (.inr rfl) s
      rw [loadPtr, M.bind_apply, hb]
      simp only [hd, liftFault, M.pure_apply]
  · cases h

theorem number_loads {m : Mem} {p : Ptr} {v : Nat} (h : number m p 4 = some v) :
    readable m p 4 = true ∧ (aligned m p 8 = true → ∀ s, loadInt 4 p 4 s m = .ok (BitVec.ofNat (8 * 4) v) m) := by
  unfold number at h
  split at h
  · rename_i hr
    refine ⟨hr, fun ha s => ?_⟩
    cases hd : leNat (bytes m p (4 : Nat)) with
    | error e => rw [hd] at h; cases h
    | ok w =>
      rw [hd] at h
      simp only [Except.toOption, Option.some.injEq] at h
      subst h
      have hb : readBytes p 4 4 s m = .ok (bytes m p (4 : Nat)) m := reads (n := 4) hr ha (.inl rfl) s
      rw [loadInt, M.bind_apply, hb]
      simp only [M.bind_apply, hd, liftFault, M.pure_apply]
  · cases h

/-- What the library reads at the node or the header `x`: its colour, its parent and its children. -/
structure Links (m : Mem) (x : Ptr) (c : Nat) (up : Ptr) (kid : Side → Ptr) : Prop where
  color : ∀ s, StdTree.color x s m = .ok (BitVec.ofNat 32 c) m
  parent : ∀ s, StdTree.parent x s m = .ok up m
  child : ∀ d s, StdTree.child d x s m = .ok (kid d) m

def kids (l r : Ptr) : Side → Ptr
  | .left => l
  | .right => r

theorem links_of {m : Mem} {x u l r : Ptr} {c : Nat} (ha : aligned m x 8 = true) (h0 : number m (moved x 0) 4 = some c)
    (h1 : pointer m (moved x 8) = some u) (h2 : pointer m (moved x 16) = some l) (h3 : pointer m (moved x 24) = some r) :
    Links m x c u (kids l r) := by
  have load : ∀ {o : Int} {v : Ptr}, o % 8 = 0 → pointer m (moved x o) = some v → ∀ s,
      (StdTree.field x o s >>= fun q => loadPtr q 8 s) m = .ok v m := by
    intro o v ho h s
    rw [M.bind_apply, field_ok (pointer_loads h).1 s]
    exact (pointer_loads h).2 (aligned_moved ha ho) s
  refine ⟨fun s => ?_, load (by decide) h1, fun d => ?_⟩
  · show (StdTree.field x 0 s >>= fun q => loadInt 4 q 4 s) m = _
    rw [M.bind_apply, field_ok (number_loads h0).1 s]
    exact (number_loads h0).2 (aligned_moved ha (by decide)) s
  · cases d
    · exact load (by decide) h2
    · exact load (by decide) h3

/-! ### Comparing pointers -/

/-- Null, or a byte of a live object that is no constant. -/
def Place (m : Mem) (x : Ptr) : Prop :=
  x = .null ∨ ∃ b i y, x = .loc b i ∧ m.block? b = some y ∧ y.live = true ∧ y.kind ≠ .const ∧ 0 ≤ i ∧ i < y.data.size

theorem extent_ok {m : Mem} {b : BlockId} {y : Block} (h : m.block? b = some y) (hs : 0 < y.data.size) :
    m.extent? b = some y.data.size := by
  cases b with
  | code f => cases h
  | dyn n => simp only [Mem.extent?, h, Option.map_some]; split <;> simp only [Option.some.injEq] <;> omega
  | glob g => simp only [Mem.extent?, h, Option.map_some]; split <;> simp only [Option.some.injEq] <;> omega

/-- Such pointers are equal only if they are the same. -/
theorem compares {m : Mem} {x y : Ptr} (hx : Place m x) (hy : Place m y) (s : Site) :
    ptrEq x y s m = .ok (decide (x = y)) m := by
  rcases hx with rfl | ⟨b, i, v, rfl, hb, lb, kb, i0, i1⟩ <;> rcases hy with rfl | ⟨c, j, w, rfl, hc, lc, kc, j0, j1⟩
  · simp [CxxModel.ptrEq]
  · simp [CxxModel.ptrEq]
  · simp [CxxModel.ptrEq]
  · by_cases e : b = c
    · subst e
      simp only [CxxModel.ptrEq, beq_self_eq_true, ite_true, Ptr.loc.injEq, true_and]
      congr 1
    · have e' : (b == c) = false := by simpa using e
      have far : m.mayMeet b i v.data.size c j w.data.size = false := by
        simp [Mem.mayMeet, hb, hc, lb, lc, kb, kc]
        omega
      simp [CxxModel.ptrEq, e', e, extent_ok hb (by omega), extent_ok hc (by omega), far]

/-! ### Enough steps -/

theorem sum_set : ∀ (l : List Nat) (b n : Nat), l[b]? = some n → (l.set b 0).sum + n = l.sum
  | [], _, _, h => by simp at h
  | a :: l, 0, n, h => by
    simp only [List.getElem?_cons_zero, Option.some.injEq] at h
    simp only [List.set_cons_zero, List.sum_cons]
    omega
  | a :: l, b + 1, n, h => by
    have := sum_set l b n (by simpa using h)
    simp only [List.set_cons_succ, List.sum_cons]
    omega

theorem sum_least {k : Nat} : ∀ (ns l : List Nat), ns.Nodup → (∀ b ∈ ns, ∃ n, l[b]? = some n ∧ k ≤ n) → k * ns.length ≤ l.sum
  | [], _, _, _ => by simp
  | b :: ns, l, hd, h => by
    obtain ⟨n, hn, hk⟩ := h b (by simp)
    have hd' := List.nodup_cons.mp hd
    have rest := sum_least ns (l.set b 0) hd'.2 fun c hc => by
      obtain ⟨n', h1, h2⟩ := h c (by simp [hc])
      refine ⟨n', ?_, h2⟩
      rw [List.getElem?_set_ne (fun e : b = c => hd'.1 (by rw [e]; exact hc))]
      exact h1
    have := sum_set l b n hn
    simp only [List.length_cons, Nat.mul_add, Nat.mul_one]
    omega

theorem foldl_sum (l : List Block) (n : Nat) :
    l.foldl (fun n b => n + b.data.size) n = n + (l.map fun b => b.data.size).sum := by
  induction l generalizing n with
  | nil => simp
  | cons b l ih => simp only [List.foldl_cons, ih, List.map_cons, List.sum_cons]; omega

/-- The library's walks may take more steps than there are nodes. -/
theorem steps {m : Mem} {ns : List Nat} (hd : ns.Nodup) (hs : ∀ b ∈ ns, ∃ x, m.dyn[b]? = some x ∧ 32 ≤ x.data.size) :
    ∃ n, StdTree.nodes m = .ok n m ∧ 4 * ns.length < n := by
  refine ⟨_, rfl, ?_⟩
  show 4 * ns.length < m.dyn.foldl (fun n b => n + b.data.size) (m.glob.foldl (fun n b => n + b.2.data.size) 0) / 8 + 1
  rw [← Array.foldl_toList, foldl_sum]
  have := sum_least (k := 32) ns (m.dyn.toList.map fun b => b.data.size) hd fun b hb => by
    obtain ⟨x, hx, h⟩ := hs b hb
    exact ⟨x.data.size, by simp [hx], h⟩
  omega

/-! ### The two loops -/

theorem isNull_of {x : Ptr} (h : x ≠ .null) : x.isNull = false := by
  cases x with
  | null => exact absurd rfl h
  | loc => rfl

def going (d : Side) (s : Site) (next : Ptr → M Ptr) (x : Ptr) : M Ptr := do
  let c ← StdTree.child d x s
  if c.isNull then pure x else next c

theorem furthest_eq {m : Mem} {n : Nat} (hn : StdTree.nodes m = .ok n m) (d : Side) (x : Ptr) (s : Site) :
    StdTree.furthest d x s m = M.loop (going d s) n x m := by
  rw [StdTree.furthest, M.bind_apply, hn]; rfl

def climbing (d : Side) (s : Site) (next : Ptr → M (Ptr × Ptr)) (x : Ptr) : M (Ptr × Ptr) := do
  let y ← StdTree.parent x s
  if (← ptrEq x (← StdTree.child d y s) s) then next y else pure (x, y)

theorem climb_eq {m : Mem} {n : Nat} (hn : StdTree.nodes m = .ok n m) (d : Side) (x : Ptr) (s : Site) :
    StdTree.climb d x s m = M.loop (climbing d s) n x m := by
  rw [StdTree.climb, M.bind_apply, hn]; rfl

/-- The way up from `x` ends with `r` after at most `k` steps. -/
def Ups (m : Mem) (d : Side) (k : Nat) (x : Ptr) (r : Ptr × Ptr) : Prop :=
  ∀ n s, k ≤ n → M.loop (climbing d s) n x m = .ok r m

theorem Ups.mono {m : Mem} {d : Side} {k j : Nat} {x : Ptr} {r : Ptr × Ptr} (h : Ups m d k x r) (hk : k ≤ j) : Ups m d j x r :=
  fun n s hn => h n s (Nat.le_trans hk hn)

theorem Ups.stop {m : Mem} {d : Side} {x y c : Ptr} (hp : ∀ s, StdTree.parent x s m = .ok y m)
    (hc : ∀ s, StdTree.child d y s m = .ok c m) (px : Place m x) (pc : Place m c) (ne : x ≠ c) : Ups m d 1 x (x, y) := by
  intro n s hn
  obtain ⟨n, rfl⟩ : ∃ j, n = j + 1 := ⟨n - 1, by omega⟩
  show climbing d s _ x m = _
  simp only [climbing, M.bind_apply, hp, hc, compares px pc, ne, decide_false, Bool.false_eq_true, ite_run, ite_false, M.pure_apply]

theorem Ups.up {m : Mem} {d : Side} {k : Nat} {x y : Ptr} {r : Ptr × Ptr} (hp : ∀ s, StdTree.parent x s m = .ok y m)
    (hc : ∀ s, StdTree.child d y s m = .ok x m) (px : Place m x) (h : Ups m d k y r) : Ups m d (k + 1) x r := by
  intro n s hn
  obtain ⟨n, rfl⟩ : ∃ j, n = j + 1 := ⟨n - 1, by omega⟩
  show climbing d s (M.loop (climbing d s) n) x m = _
  simp only [climbing, M.bind_apply, hp, hc, compares px px, decide_true, ite_true]
  exact h n s (by omega)

/-! ### The tree, seen from side `d` -/

/-- The tree at `x`, whose nodes are `ns` in the order in which one goes through them towards side `d`. -/
inductive Shape (m : Mem) (d : Side) : Ptr → Ptr → List Nat → Prop
  | nil {up : Ptr} : Shape m d up .null []
  | node {up : Ptr} {b c : Nat} {k : Side → Ptr} {ls rs : List Nat} (h : Links m (start b) c up k) (hp : Place m (start b))
      (hl : Shape m d (start b) (k d.other) ls) (hr : Shape m d (start b) (k d) rs) : Shape m d up (start b) (ls ++ b :: rs)

section
variable {m : Mem} {d : Side} {up x : Ptr} {ns : List Nat}

theorem Shape.root (h : Shape m d up x ns) : (x = .null ∧ ns = []) ∨ ∃ b ∈ ns, x = start b := by
  cases h with
  | nil => exact .inl ⟨rfl, rfl⟩
  | node => exact .inr ⟨_, by simp, rfl⟩

theorem Shape.empty (h : Shape m d up x ns) : x = .null ↔ ns = [] := by
  rcases h.root with ⟨rfl, rfl⟩ | ⟨b, hb, rfl⟩
  · simp
  · exact ⟨fun e => (nomatch e), fun e => by simp [e] at hb⟩

theorem Shape.place (h : Shape m d up x ns) : Place m x := by
  cases h with
  | nil => exact .inl rfl
  | node _ hp => exact hp

theorem Shape.links (h : Shape m d up x ns) (hx : x ≠ .null) :
    ∃ c k rs, Links m x c up k ∧ Shape m d x (k d) rs ∧ ∀ b ∈ rs, b ∈ ns := by
  cases h with
  | nil => exact absurd rfl hx
  | node h _ _ hr => exact ⟨_, _, _, h, hr, fun b hb => by simp [hb]⟩

theorem Shape.member (h : Shape m d up x ns) : ∀ b ∈ ns, Place m (start b) ∧ ∃ c u k, Links m (start b) c u k := by
  induction h with
  | nil => intro b hb; cases hb
  | node h hp _ _ ihl ihr =>
    intro b hb
    rcases List.mem_append.mp hb with hb | hb
    · exact ihl b hb
    · rcases List.mem_cons.mp hb with rfl | hb
      · exact ⟨hp, _, _, _, h⟩
      · exact ihr b hb

theorem start_inj {b c : Nat} (h : start b = start c) : b = c := by
  simpa [start] using h

/-- The first node is found by going to the other side. -/
theorem Shape.first (h : Shape m d up x ns) (hx : x ≠ .null) :
    ∀ n s, ns.length ≤ n → ∃ a, ns[0]? = some a ∧ M.loop (going d.other s) n x m = .ok (start a) m := by
  induction h with
  | nil => exact absurd rfl hx
  | @node up b c k ls rs h hp hl hr ihl ihr =>
    intro n s hn
    simp only [List.length_append, List.length_cons] at hn
    obtain ⟨n, rfl⟩ : ∃ j, n = j + 1 := ⟨n - 1, by omega⟩
    by_cases e : k d.other = .null
    · have : ls = [] := hl.empty.mp e
      subst this
      refine ⟨b, rfl, ?_⟩
      show going d.other s _ (start b) m = _
      simp only [going, M.bind_apply, h.child, e, null_is, ite_run, ite_true, M.pure_apply]
    · obtain ⟨a, ha, hw⟩ := ihl e n s (by omega)
      have : 0 < ls.length := by
        rcases ls with _ | ⟨_, _⟩
        · simp at ha
        · simp
      refine ⟨a, by rw [List.getElem?_append_left this]; exact ha, ?_⟩
      show going d.other s (M.loop (going d.other s) n) (start b) m = _
      simp only [going, M.bind_apply, h.child, isNull_of e, Bool.false_eq_true, ite_run, ite_false]
      exact hw

/-- How the library gets from `a` to `b`: down on side `d` and then to the other side as far as possible, or up. -/
def After (m : Mem) (d : Side) (a b : Ptr) : Prop := ∀ s,
  (∃ c, StdTree.child d a s m = .ok c m ∧ c.isNull = false ∧ StdTree.furthest d.other c s m = .ok b m) ∨
  (StdTree.child d a s m = .ok .null m ∧ ∃ x c, StdTree.climb d a s m = .ok (x, b) m ∧
    StdTree.child d x s m = .ok c m ∧ Place m c ∧ c ≠ b ∧ ∃ u, x = start u)

/-- From each node of a tree to the next, and from the last one up to where the tree hangs. -/
theorem Shape.after {n : Nat} (hn : StdTree.nodes m = .ok n m) (h : Shape m d up x ns) (hd : ns.Nodup) (enough : ns.length + 2 ≤ n) :
    (∀ i a b, ns[i]? = some a → ns[i + 1]? = some b → After m d (start a) (start b)) ∧
    ∀ a, ns.getLast? = some a → (∀ s, StdTree.child d (start a) s m = .ok .null m) ∧
      ∀ k r, Ups m d k x r → Ups m d (k + ns.length) (start a) r := by
  induction h with
  | nil => exact ⟨fun i a b h => by simp at h, fun a h => by simp at h⟩
  | @node up b c k ls rs h hp hl hr ihl ihr =>
    simp only [List.length_append, List.length_cons] at enough
    obtain ⟨dl, dbr, far⟩ := List.nodup_append.mp hd
    obtain ⟨db, dr⟩ := List.nodup_cons.mp dbr
    have bl : b ∉ ls := fun h => far b h b (by simp) rfl
    obtain ⟨il, ll⟩ := ihl dl (by omega)
    obtain ⟨ir, lr⟩ := ihr dr (by omega)
    constructor
    · intro i a e ha he
      by_cases h1 : i + 1 < ls.length
      · rw [List.getElem?_append_left (by omega)] at ha he
        exact il i a e ha he
      by_cases h2 : i + 1 = ls.length
      · rw [List.getElem?_append_left (by omega)] at ha
        rw [List.getElem?_append_right (by omega), show i + 1 - ls.length = 0 by omega] at he
        obtain rfl : b = e := by simpa using he
        have hx : k d.other ≠ .null := fun e => by rw [hl.empty.mp e] at h2; simp at h2
        obtain ⟨c', k', rs', hk, hs, sub⟩ := hl.links hx
        have node : ∃ u, k d.other = start u := hl.root.elim (fun e => absurd e.1 hx) fun ⟨u, _, e⟩ => ⟨u, e⟩
        have ne : k d.other ≠ k d := by
          rcases hl.root with ⟨e, _⟩ | ⟨u, hu, e⟩
          · exact absurd e hx
          · rcases hr.root with ⟨e', _⟩ | ⟨v, hv, e'⟩
            · rw [e, e']; exact fun e => (nomatch e)
            · rw [e, e']; exact fun e => far u hu v (by simp [hv]) (start_inj e)
        obtain ⟨null, ups⟩ := ll a (by rw [List.getLast?_eq_getElem?, ← h2]; exact ha)
        intro s
        refine .inr ⟨null s, k d.other, k' d, ?_, hk.child d s, hs.place, ?_, node⟩
        · rw [climb_eq hn]
          exact ups 1 _ (Ups.stop hk.parent (h.child d) hl.place hr.place ne) n s (by omega)
        · rcases hs.root with ⟨e, _⟩ | ⟨u, hu, e⟩
          · rw [e]; exact fun e => (nomatch e)
          · rw [e]; exact fun e => bl (start_inj e ▸ sub u hu)
      by_cases h3 : i = ls.length
      · subst h3
        rw [List.getElem?_append_right (Nat.le_refl _), Nat.sub_self] at ha
        rw [List.getElem?_append_right (by omega), show ls.length + 1 - ls.length = 0 + 1 by omega, List.getElem?_cons_succ] at he
        obtain rfl : b = a := by simpa using ha
        have hx : k d ≠ .null := fun e => by simp [hr.empty.mp e] at he
        intro s
        obtain ⟨a', ha', hw⟩ := hr.first hx n s (by omega)
        obtain rfl : a' = e := Option.some.inj (ha'.symm.trans he)
        exact .inl ⟨k d, h.child d s, isNull_of hx, by rw [furthest_eq hn]; exact hw⟩
      · obtain ⟨j, rfl⟩ : ∃ j, i = ls.length + 1 + j := ⟨i - ls.length - 1, by omega⟩
        rw [List.getElem?_append_right (by omega), show ls.length + 1 + j - ls.length = j + 1 by omega, List.getElem?_cons_succ] at ha
        rw [List.getElem?_append_right (by omega), show ls.length + 1 + j + 1 - ls.length = j + 1 + 1 by omega, List.getElem?_cons_succ] at he
        exact ir j a e ha he
    · intro a ha
      by_cases e : rs = []
      · subst e
        obtain rfl : b = a := by simpa using ha
        have hx : k d = .null := hr.empty.mpr rfl
        exact ⟨fun s => hx ▸ h.child d s, fun k r hu => hu.mono (by omega)⟩
      · have ha' : rs.getLast? = some a := by
          rw [List.getLast?_append, List.getLast?_cons] at ha
          cases hr : rs.getLast? with
          | none => simp [List.getLast?_eq_none_iff] at hr; exact absurd hr e
          | some v => simpa [hr] using ha
        have hx : k d ≠ .null := fun e' => e (hr.empty.mp e')
        obtain ⟨c', k', rs', hk, _, _⟩ := hr.links hx
        obtain ⟨null, ups⟩ := lr a ha'
        refine ⟨null, fun j r hu => (ups _ _ (Ups.up hk.parent (h.child d) hr.place hu)).mono ?_⟩
        simp only [List.length_append, List.length_cons]
        omega

/-- The parent of a node's parent is another node. -/
theorem Shape.grand (h : Shape m d up x ns) (hd : ns.Nodup) (pu : Place m up) (out : ∀ b ∈ ns, up ≠ start b) :
    ∀ b ∈ ns, x = start b ∨ ∃ y z, (∀ s, StdTree.parent (start b) s m = .ok y m) ∧ (∀ s, StdTree.parent y s m = .ok z m) ∧
      Place m z ∧ z ≠ start b := by
  induction h with
  | nil => intro b hb; cases hb
  | @node up a c k ls rs h hp hl hr ihl ihr =>
    obtain ⟨dl, dbr, far⟩ := List.nodup_append.mp hd
    obtain ⟨db, dr⟩ := List.nodup_cons.mp dbr
    intro b hb
    rcases List.mem_append.mp hb with hb | hb
    · right
      rcases ihl dl hp (fun b hb e => far b hb a (by simp) (start_inj e).symm) b hb with e | h'
      · obtain ⟨_, _, _, hk, _⟩ := hl.links (by rw [e]; exact fun e => (nomatch e))
        exact ⟨start a, up, e ▸ hk.parent, h.parent, pu, out b (by simp [hb])⟩
      · exact h'
    · rcases List.mem_cons.mp hb with rfl | hb
      · exact .inl rfl
      · right
        rcases ihr dr hp (fun b hb e => db (start_inj e ▸ hb)) b hb with e | h'
        · obtain ⟨_, _, _, hk, _⟩ := hr.links (by rw [e]; exact fun e => (nomatch e))
          exact ⟨start a, up, e ▸ hk.parent, h.parent, pu, out b (by simp [hb])⟩
        · exact h'

end

/-! ### A valid map -/

theorem node_links {m : Mem} {size b c : Nat} {u l r : Ptr} (h : node m size b = some (c, u, l, r)) :
    Links m (start b) c u (kids l r) ∧ Place m (start b) := by
  obtain ⟨x, hx, hl, hk, ha, _⟩ := node_live h
  unfold node at h
  split at h
  · rename_i x' c' u' l' r' hx' h0 h1 h2 h3
    split at h
    · simp only [Option.some.injEq, Prod.mk.injEq] at h
      obtain ⟨rfl, rfl, rfl, rfl⟩ := h
      refine ⟨links_of ?_ h0 h1 h2 h3, .inr ⟨.dyn b, 0, x, rfl, hx, hl, by rw [hk]; exact fun e => (nomatch e), Int.le_refl _, ?_⟩⟩
      · simp [aligned, object, start, Mem.block?, hx, hl, ha]
      · obtain ⟨_, _, y, e, hy, _, _, _, hs⟩ := readable_block (number_loads h0).1
        cases e
        simp only [Mem.block?, hx, Option.some.injEq] at hy
        subst hy
        omega
    · cases h
  · cases h

theorem shapes {m : Mem} {size : Nat} : ∀ {f : Nat} {up x : Ptr} {ns : List Nat} {k c : Nat},
    below m size f up x = some (ns, k, c) → Shape m .right up x ns ∧ Shape m .left up x ns.reverse := by
  intro f
  induction f with
  | zero =>
    intro up x ns k c h
    rcases below_cases h with ⟨rfl, rfl, _⟩ | ⟨_, _, _, _, _, _, _, _, _, hg, _⟩
    · exact ⟨.nil, .nil⟩
    · cases hg
  | succ f ih =>
    intro up x ns k c h
    rcases below_cases h with ⟨rfl, rfl, _⟩ | ⟨g, b, l, r, ls, rs, kl, lc, rc, hg, rfl, hn, hl, hr, rfl, _, _⟩
    · exact ⟨.nil, .nil⟩
    · cases hg
      obtain ⟨l1, l2⟩ := ih hl
      obtain ⟨r1, r2⟩ := ih hr
      obtain ⟨hk, hp⟩ := node_links hn
      have t := Shape.node (d := .left) hk hp r2 l2
      exact ⟨Shape.node (d := .right) hk hp l1 r1, by simpa using t⟩

/-- What the library reads in a valid map, and how many steps it may take. -/
theorem nodes_links {m : Mem} {p : Ptr} {size : Nat} {ns : List Nat} (h : nodes m size p = some ns) :
    ∃ root n, Links m (moved p 8) 0 root (kids (startOr (moved p 8) ns.head?) (startOr (moved p 8) ns.getLast?)) ∧
      Place m (moved p 8) ∧ (∀ b, moved p 8 ≠ start b) ∧ Shape m .right (moved p 8) root ns ∧ Shape m .left (moved p 8) root ns.reverse ∧
      ns.Nodup ∧ (∀ s b, root = start b → StdTree.color root s m = .ok 1#32 m) ∧ StdTree.nodes m = .ok n m ∧ 4 * ns.length < n := by
  obtain ⟨root, k, h0, h1, h2, h3, _, hb, hr, hd, _⟩ := nodes_parts h
  obtain ⟨n, hn, enough⟩ := steps (m := m) hd fun b hb => by
    obtain ⟨x, hx, _, _, _, hs⟩ := nodes_live h b hb
    exact ⟨x, hx, by rw [hs]; unfold nodeSize; omega⟩
  simp only [room, writable, Bool.and_eq_true] at hr
  obtain ⟨⟨hread, hw⟩, ha⟩ := hr
  obtain ⟨b, i, x, rfl, hx, hl, _, i0, i1⟩ := readable_block hread
  simp only [object, hx, hl, ite_true] at hw
  refine ⟨root, n, links_of (aligned_moved ha (by decide)) ?_ ?_ ?_ ?_, .inr ⟨b, i + 8, x, rfl, hx, hl, ?_, by omega, by omega⟩,
    fun c e => ?_, (shapes hb).1, (shapes hb).2, hd, ?_, hn, enough⟩
  · rw [moved_moved]; exact h0
  · rw [moved_moved]; exact h1
  · rw [moved_moved]; exact h2
  · rw [moved_moved]; exact h3
  · intro e; rw [e] at hw; cases hw
  · simp only [moved, start, Ptr.loc.injEq] at e; omega
  · intro s c e
    rcases below_cases hb with ⟨rfl, _⟩ | ⟨_, a, _, _, _, _, _, _, _, _, rfl, ha, _⟩
    · cases e
    · exact (node_links ha).1.color s

/-- `++it` in a valid map: the next node, or the end after the last one. -/
theorem increment_ok {m : Mem} {p : Ptr} {size i a : Nat} {ns : List Nat} (h : nodes m size p = some ns) (ha : ns[i]? = some a)
    (s : Site) : StdTree.increment (start a) s m = .ok (startOr (moved p 8) ns[i + 1]?) m := by
  obtain ⟨root, n, hh, ph, other, sh, _, hd, _, hn, enough⟩ := nodes_links h
  have hi : i < ns.length := (List.getElem?_eq_some_iff.mp ha).1
  obtain ⟨inner, last⟩ := sh.after hn hd (by omega)
  cases hb : ns[i + 1]? with
  | some b =>
    have pb := (sh.member b (List.mem_of_getElem? hb)).1
    simp only [startOr]
    rcases inner i a b ha hb s with ⟨c, h1, h2, h3⟩ | ⟨h1, x, c, h2, h3, pc, ne, _⟩
    · simp only [StdTree.increment, M.bind_apply, h1, h2, Bool.not_false, ite_run, ite_true]
      exact h3
    · simp only [StdTree.increment, M.bind_apply, h1, null_is, Bool.not_true, Bool.false_eq_true, ite_run, ite_false, h2, h3,
        compares pc pb, ne, decide_false, M.pure_apply]
  | none =>
    have hlast : ns.getLast? = some a := by
      have := List.getElem?_eq_none_iff.mp hb
      rw [List.getLast?_eq_getElem?, show ns.length - 1 = i by omega]
      exact ha
    obtain ⟨null, ups⟩ := last a hlast
    have hx : root ≠ .null := fun e => by rw [sh.empty.mp e] at hi; simp at hi
    obtain ⟨c, k, rs, hr, hk, _⟩ := sh.links hx
    have pa := (sh.member a (List.mem_of_getElem? ha)).1
    have right : ∀ s, StdTree.child .right (moved p 8) s m = .ok (start a) m := fun s => by
      have := hh.child .right s
      simpa only [kids, hlast, startOr] using this
    simp only [startOr]
    by_cases e : root = start a
    · subst e
      have none : k .right = .null := by
        have := (hr.child .right s).symm.trans (null s)
        simpa using this
      have up : Ups m .right 2 (start a) (moved p 8, start a) :=
        Ups.up hr.parent right pa (Ups.stop hh.parent (fun s => none ▸ hr.child .right s) ph (.inl rfl) (fun e => by
          rcases ph with e' | ⟨_, _, _, e', _⟩
          · rw [e'] at hh
            have := hh.parent s
            simp [StdTree.parent, StdTree.field, Ptr.isNull, M.bind_apply] at this
          · rw [e'] at e; cases e))
      have climb : StdTree.climb .right (start a) s m = .ok (moved p 8, start a) m := by
        rw [climb_eq hn]; exact up n s (by omega)
      simp only [StdTree.increment, M.bind_apply, null, null_is, Bool.not_true, Bool.false_eq_true, ite_run, ite_false, climb, right,
        compares pa pa, decide_true, ite_true, M.pure_apply]
    · have climb : StdTree.climb .right (start a) s m = .ok (root, moved p 8) m := by
        rw [climb_eq hn]
        exact ups 1 _ (Ups.stop hr.parent right sh.place pa e) n s (by omega)
      have ne : k .right ≠ moved p 8 := by
        rcases hk.root with ⟨e, _⟩ | ⟨b, _, e⟩
        · rw [e]
          rcases ph with e' | ⟨_, _, _, e', _⟩
          · rw [e'] at hh
            have := hh.parent s
            simp [StdTree.parent, StdTree.field, Ptr.isNull, M.bind_apply] at this
          · rw [e']; exact fun e => (nomatch e)
        · rw [e]; exact fun e => other b e.symm
      simp only [StdTree.increment, M.bind_apply, null, null_is, Bool.not_true, Bool.false_eq_true, ite_run, ite_false, climb, hr.child,
        compares hk.place ph, ne, decide_false, M.pure_apply]

/-- `--it` in a valid map, from any entry but the first: the node before it. -/
theorem decrement_ok {m : Mem} {p : Ptr} {size i a b : Nat} {ns : List Nat} (h : nodes m size p = some ns) (ha : ns[i]? = some a)
    (hb : ns[i + 1]? = some b) (s : Site) : StdTree.decrement (start b) s m = .ok (start a) m := by
  obtain ⟨root, n, hh, ph, other, sh, sl, hd, black, hn, enough⟩ := nodes_links h
  have hi : i + 1 < ns.length := (List.getElem?_eq_some_iff.mp hb).1
  have hd' : ns.reverse.Nodup := by simpa [List.Nodup, List.pairwise_reverse, eq_comm] using hd
  obtain ⟨inner, _⟩ := sl.after hn hd' (by rw [List.length_reverse]; omega)
  have mb := List.mem_of_getElem? hb
  obtain ⟨pb, c, u, k, hk⟩ := sh.member b mb
  have step := inner (ns.length - 1 - (i + 1)) b a
    (by rw [List.getElem?_reverse (by omega), show ns.length - 1 - (ns.length - 1 - (i + 1)) = i + 1 by omega]; exact hb)
    (by rw [List.getElem?_reverse (by omega), show ns.length - 1 - (ns.length - 1 - (i + 1) + 1) = i by omega]; exact ha) s
  have rest : (do
      let l ← StdTree.child .left (start b) s
      if !l.isNull then StdTree.furthest .right l s
      else
        let (_, y) ← StdTree.climb .left (start b) s
        pure y : M Ptr) m = .ok (start a) m := by
    rcases step with ⟨c, h1, h2, h3⟩ | ⟨h1, x, c, h2, _⟩
    · simp only [M.bind_apply, h1, h2, Bool.not_false, ite_run, ite_true]
      exact h3
    · simp only [M.bind_apply, h1, null_is, Bool.not_true, Bool.false_eq_true, ite_run, ite_false, h2, M.pure_apply]
  rcases sh.grand hd ph (fun b _ => other b) b mb with e | ⟨y, z, h1, h2, pz, ne⟩
  · have := black s b e
    rw [e] at this
    simpa only [StdTree.decrement, M.bind_apply, this, show ((1#32 : BitVec 32) == StdTree.red) = false from rfl, Bool.false_eq_true,
      ite_run, ite_false, M.pure_apply] using rest
  · cases hc : BitVec.ofNat 32 c == StdTree.red with
    | false =>
      simpa only [StdTree.decrement, M.bind_apply, hk.color, hc, Bool.false_eq_true, ite_run, ite_false, M.pure_apply] using rest
    | true =>
      simpa only [StdTree.decrement, M.bind_apply, hk.color, hc, ite_true, h1, h2, compares pz pb, ne, decide_false,
        Bool.false_eq_true, ite_run, ite_false, M.pure_apply] using rest

/-- `--end()` in a map that has entries: the last node. -/
theorem decrement_end {m : Mem} {p : Ptr} {size a : Nat} {ns : List Nat} (h : nodes m size p = some ns) (ha : ns.getLast? = some a)
    (s : Site) : StdTree.decrement (moved p 8) s m = .ok (start a) m := by
  obtain ⟨root, n, hh, ph, _, sh, _⟩ := nodes_links h
  have hx : root ≠ .null := fun e => by rw [sh.empty.mp e] at ha; simp at ha
  obtain ⟨_, _, _, hr, _⟩ := sh.links hx
  have right := hh.child .right s
  simp only [kids, ha, startOr] at right
  simp only [StdTree.decrement, M.bind_apply, hh.color, show (BitVec.ofNat 32 0 == StdTree.red) = true from rfl, ite_true, hh.parent,
    hr.parent, compares ph ph, decide_true, right]

/-! ### The checks before a node is used or left

A node starts its block, and a header does not. So only a step back needs to know the tree. -/

theorem no_header (b : Nat) (s : Site) (m : Mem) : StdTree.isHeader (start b) s m = false := rfl

/-- Only the first node has the end before it. -/
theorem not_first {m : Mem} {p : Ptr} {size i a b : Nat} {ns : List Nat} (h : nodes m size p = some ns) (ha : ns[i]? = some a)
    (hb : ns[i + 1]? = some b) (s : Site) : StdTree.isFirst (start b) s m = false := by
  obtain ⟨root, n, _, _, _, _, sl, hd, _, hn, enough⟩ := nodes_links h
  have hi : i + 1 < ns.length := (List.getElem?_eq_some_iff.mp hb).1
  have hd' : ns.reverse.Nodup := by simpa [List.Nodup, List.pairwise_reverse, eq_comm] using hd
  obtain ⟨inner, _⟩ := sl.after hn hd' (by rw [List.length_reverse]; omega)
  have step := inner (ns.length - 1 - (i + 1)) b a
    (by rw [List.getElem?_reverse (by omega), show ns.length - 1 - (ns.length - 1 - (i + 1)) = i + 1 by omega]; exact hb)
    (by rw [List.getElem?_reverse (by omega), show ns.length - 1 - (ns.length - 1 - (i + 1) + 1) = i by omega]; exact ha) s
  rcases step with ⟨c, h1, h2, _⟩ | ⟨h1, _, c, h2, _, _, _, u, rfl⟩
  · simp only [StdTree.isFirst, StdTree.answer, M.bind_apply, h1, h2, Bool.not_false, ite_run, ite_true, M.pure_apply, Bool.and_false]
  · simp only [StdTree.isFirst, StdTree.answer, M.bind_apply, h1, null_is, Bool.not_true, Bool.false_eq_true, ite_run, ite_false,
      no_header]
    first
      | (rw [M.bind_of_ok h2]; rfl)
      | (erw [M.bind_of_ok h2]; rfl)
      | (simp only [M.bind_of_ok h2]; rfl)
      | (simp [M.bind_of_ok h2, no_header]; done)

/-- The end is not the first node. -/
theorem end_not_first {m : Mem} {p : Ptr} {size : Nat} {ns : List Nat} (h : nodes m size p = some ns) (hx : ns ≠ []) (s : Site) :
    StdTree.isFirst (moved p 8) s m = false := by
  obtain ⟨root, _, hh, ph, _, sh, _⟩ := nodes_links h
  have hx : root ≠ .null := fun e => hx (sh.empty.mp e)
  obtain ⟨_, _, _, hr, _⟩ := sh.links hx
  obtain ⟨_, _, _, _, _, _, _, _, hr', _⟩ := nodes_parts h
  have inside : StdTree.atStart (moved p 8) = false := by
    simp only [room, writable, Bool.and_eq_true] at hr'
    obtain ⟨b, i, _, rfl, _, _, _, i0, _⟩ := readable_block hr'.1.1
    simp only [moved, StdTree.atStart, beq_eq_false_iff_ne]
    omega
  have header : StdTree.isHeader (moved p 8) s m = true := by
    simp only [StdTree.isHeader, inside, StdTree.answer, StdTree.looksLikeHeader, M.bind_apply, hh.color,
      show (BitVec.ofNat 32 0 != StdTree.red) = false from rfl, Bool.false_eq_true, ite_run, ite_false, hh.parent, isNull_of hx, hr.parent,
      compares ph ph, decide_true, Bool.not_false, Bool.and_self]
  simp only [StdTree.isFirst, header, Bool.not_true, Bool.false_and]

end CxxMaps
