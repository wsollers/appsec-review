import AppsecReviewProof.Maps.ShapeFind
import AppsecReviewProof.Maps.Erase
/-
The functions of libstdc++ behind `erase(iterator)` in a `std::map`, each written once for every type of key and value. See
`ShapeFind.lean` for how `shapes.py` uses this file.
-/

namespace CxxMaps
open CxxModel CxxProof

section
variable {m m' m1 m2 : Mem} {E : Ends} {b e size : Nat} {c d : BlockId} {i j k : Int} {ns : List Nat} {own : List BlockId}
  {D : Ptr → M Unit} {P : BlockId → Int → Prop} {q : Ptr} {N : BitVec 64}

/-- What `erase` leaves alone when it takes the entry in node `b` out of the map at `c`, `i` with the nodes `ns`. The header of the map
and the links of its nodes change. The node `b` and the blocks `own` of its entry are gone. The other entries stay as they are.
`ends` has the characters of a string in `own` as `text.map BlockId.dyn`; `List.forall_mem_map` and `List.mem_map` lead from there to
`text`. For facts about local variables use `kept_newer`. -/
@[reducible] def Kept (c : BlockId) (i : Int) (ns : List Nat) (b : Nat) (own : List BlockId) (d : BlockId) (j : Int) :
    Prop := (d = c → j < i ∨ i + 48 ≤ j) ∧ (∀ a ∈ ns, d = .dyn a → 32 ≤ j) ∧ d ≠ .dyn b ∧ d ∉ own

/-- Everything that is newer than the memory `m` stays the same when an entry is erased, so the local variables of the caller do. -/
theorem kept_newer (h : nodes m size (.loc c i) = some ns) (hb : b ∈ ns) (ho : ∀ e ∈ own, rank e < m.dyn.size)
    (s : Same (Kept c i ns b own) m1 m2) : Same (fun d _ => (m.dyn.size : Int) ≤ rank d) m1 m2 := by
  obtain ⟨_, _, _, _, _, e, hc, _⟩ := map_block h
  cases e
  have hc := hc.rank
  have hn : ∀ a ∈ ns, (a : Int) < m.dyn.size := fun a ha => (node_block h ha).rank
  refine s.mono fun d j _ hd => ⟨fun e => ?_, fun a ha e => ?_, fun e => ?_, fun he => ?_⟩
  · subst e; omega
  · subst e
    have := hn a ha
    have : (m.dyn.size : Int) ≤ (a : Int) := hd
    omega
  · subst e
    have := hn b hb
    have : (m.dyn.size : Int) ≤ (b : Int) := hd
    omega
  · have := ho d he
    omega

/-- `D` destroys what is in node `b` from offset `k` on, and `own` are the blocks that belong to it. The entry is at 32. In every
memory that holds these bytes and blocks as `m` does, `D` changes nothing but them and doesn't throw. -/
structure EndsAt (D : Ptr → M Unit) (m : Mem) (b : Nat) (k : Int) (own : List BlockId) : Prop where
  run : ∀ {m1 : Mem} {F : Ends}, Same (fun d j => d = .dyn b ∧ k ≤ j ∨ d ∈ own) m m1 →
    wp (D (.loc (.dyn b) k)) (fun _ m2 => Same (fun d j => (d = .dyn b → j < k) ∧ d ∉ own) m1 m2) F m1

/-- After a step that left these bytes and blocks alone. -/
theorem EndsAt.keep (h : EndsAt D m b k own) (s : Same P m m') (hb : ∀ j, k ≤ j → P (.dyn b) j)
    (ho : ∀ e ∈ own, ∀ j, P e j) : EndsAt D m' b k own := ⟨fun s' => by
  have at_entry : ∀ d j, (d = .dyn b ∧ k ≤ j ∨ d ∈ own) → P d j := by
    rintro d j (⟨rfl, hj⟩ | he)
    · exact hb j hj
    · exact ho d he j
  exact h.run (s.trans s' (fun d j _ hd => at_entry d j hd) fun _ _ _ hd => hd)⟩
end

namespace Shape

section
variable {m m' : Mem} {E : Ends} {b n size : Nat} {c d r r' : BlockId} {i j : Int} {ns l1 l2 : List Nat} {own : List BlockId}
  {x y : Ptr} {D : Ptr → M Unit}

/- `++it` -/
def Next (f : Ptr → M Ptr) : Prop := ∀ ⦃m E size c i ns r j a⦄, nodes m size (.loc c i) = some ns → ns[j]? = some a →
  Blk m r .stack 8 8 → Has m r 0 (ptrBytes (start a)) → wp (f (.loc r 0)) (fun x m' => x = .loc r 0 ∧
    Has m' r 0 (ptrBytes (startOr (.loc c (i + 8)) ns[j + 1]?)) ∧ Same (outside r 0 8) m m') E m

/- Copies an iterator. -/
def Copy (f : Ptr → Ptr → M Unit) : Prop := ∀ ⦃m E r r' x⦄, Blk m r .stack 8 8 → Blk m r' .stack 8 8 → Has m r' 0 (ptrBytes x) →
  wp (f (.loc r 0) (.loc r' 0)) (fun _ m' => Has m' r 0 (ptrBytes x) ∧ Same (outside r 0 8) m m') E m

/- Calls the destructor `D` of an entry, and only that. -/
def Calls (D : Ptr → M Unit) (f : Ptr → Ptr → M Unit) : Prop := ∀ ⦃m E a b⦄ ⦃Q : Unit → Mem → Prop⦄,
  wp (D (.loc (.dyn b) 32)) Q E m → wp (f a (.loc (.dyn b) 32)) Q E m

/- The same, from the map and the node. -/
def CallsAt (D : Ptr → M Unit) (f : Ptr → Ptr → M Unit) : Prop := ∀ ⦃m E c i b n⦄ ⦃Q : Unit → Mem → Prop⦄, Blk m (.dyn b) .new 16 n → 32 ≤ n →
  (∀ m' F, Quiet m m' → wp (D (.loc (.dyn b) 32)) Q F m') → wp (f (.loc c i) (start b)) Q E m

/- Releases the memory of a node. -/
def Release (f : Ptr → Ptr → BitVec 64 → M Unit) : Prop := ∀ ⦃m E a b n N⦄, Blk m (.dyn b) .new 16 n →
  wp (f a (start b) N) (fun _ m' => Same (fun d _ => d ≠ .dyn b) m m') E m

/- The same, from the map. -/
def Put (f : Ptr → Ptr → M Unit) : Prop := ∀ ⦃m E c i b n⦄, Blk m (.dyn b) .new 16 n →
  wp (f (.loc c i) (start b)) (fun _ m' => Same (fun d _ => d ≠ .dyn b) m m') E m

/- Destroys an entry and releases its node. -/
def Drop (D : Ptr → M Unit) (f : Ptr → Ptr → M Unit) : Prop := ∀ ⦃m E c i b n own⦄, Blk m (.dyn b) .new 16 n → 32 ≤ n → .dyn b ∉ own →
  EndsAt D m b 32 own → wp (f (.loc c i) (start b)) (fun _ m' => Same (fun d _ => d ≠ .dyn b ∧ d ∉ own) m m') E m

/- Takes the entry in node `b` out of the map. -/
def TakeOut (D : Ptr → M Unit) (f : Ptr → Ptr → M Unit) : Prop := ∀ ⦃m E size c i l1 b l2 own⦄,
  nodes m size (.loc c i) = some (l1 ++ b :: l2) → (∀ e ∈ own, rank e < m.dyn.size ∧ c ≠ e ∧ ∀ a ∈ l1 ++ b :: l2, e ≠ .dyn a) →
  EndsAt D m b 32 own → wp (f (.loc c i) (start b)) (fun _ m' => nodes m' size (.loc c i) = some (l1 ++ l2) ∧
    Same (Kept c i (l1 ++ b :: l2) b own) m m') E m

/- `erase(it)` -/
def Erase (D : Ptr → M Unit) (f : Ptr → Ptr → M Ptr) : Prop := ∀ ⦃m E size c i l1 b l2 own⦄,
  nodes m size (.loc c i) = some (l1 ++ b :: l2) → (∀ e ∈ own, rank e < m.dyn.size ∧ c ≠ e ∧ ∀ a ∈ l1 ++ b :: l2, e ≠ .dyn a) →
  EndsAt D m b 32 own → wp (f (.loc c i) (start b)) (fun x m' => x = startOr (.loc c (i + 8)) l2.head? ∧ nodes m' size (.loc c i) = some (l1 ++ l2) ∧
    Same (Kept c i (l1 ++ b :: l2) b own) m m') E m

def next.run (site : Nat → Site) (this_ : Ptr) : M Ptr := do
  let x0 : Ptr ← loadPtr this_ 8 (site 0)
  StdTree.checkElement x0 (site 1)
  let call : Ptr ← StdTree.increment x0 (site 2)
  storePtr this_ call 8 (site 3)
  pure this_

theorem next.ok (site : Nat → Site) : Next (next.run site) := by
  intro m E size c i ns r j a h ha hb v
  unfold next.run
  cxx_step wp_loadPtr hb v
  cxx_step wp_checkElement
  cxx_step wp_increment h ha
  cxx_step wp_storePtr hb with m1 v1 s1
  exact ⟨rfl, v1, s1⟩

def copy.run (site : Nat → Site) (this_ : Ptr) (it : Ptr) : M Unit := do
  let x1 : Ptr ← loadPtr it 8 (site 0)
  storePtr this_ x1 8 (site 1)
  pure ()

theorem copy.ok (site : Nat → Site) : Copy (copy.run site) := by
  intro m E r r' x hb hb' v
  unfold copy.run
  cxx_step wp_loadPtr hb' v
  cxx_step wp_storePtr hb with m1 v1 s1
  exact ⟨v1, s1⟩

/- ## Destroying the entry -/

def destroy_at.run (site : Nat → Site) (dtor : Ptr → M Unit) (_this : Ptr) (p : Ptr) : M Unit := do
  checkRef p (site 0)
  dtor p
  pure ()

theorem destroy_at.ok (site : Nat → Site) (dtor : Ptr → M Unit) : Calls dtor (destroy_at.run site dtor) := by
  intro m E a b Q h
  unfold destroy_at.run
  cxx_step wp_checkRef
  exact wp_then (wp_imp h fun _ _ h => h)

def destroy.run (_site : Nat → Site) (destroy_at : Ptr → Ptr → M Unit) (a : Ptr) (p : Ptr) : M Unit := do
  destroy_at a p
  pure ()

theorem destroy.ok (site : Nat → Site) {destroy_at} (h1 : Calls D destroy_at) : Calls D (destroy.run site destroy_at) := by
  intro m E a b Q h
  unfold destroy.run
  exact wp_then (h1 (wp_imp h fun _ _ h => h))

def destroy_node.run (site : Nat → Site) (alloc : Ptr → M Ptr) (valptr : Ptr → M Ptr) (destroy : Ptr → Ptr → M Unit) (this_ : Ptr)
    (p : Ptr) : M Unit := do
  let call : Ptr ← alloc this_
  checkRef p (site 0)
  let call2 : Ptr ← valptr p
  checkRef call (site 1)
  destroy call call2
  pure ()

theorem destroy_node.ok (site : Nat → Site) {alloc valptr destroy} (h1 : Itself alloc) (h2 : Entry valptr) (h3 : Calls D destroy) :
    CallsAt D (destroy_node.run site alloc valptr destroy) := by
  intro m E c i b n Q hn hs h
  unfold destroy_node.run
  cxx_step wp_imp (@h1 _ _ _) with a _ ⟨rfl, rfl⟩
  cxx_step wp_checkRef
  cxx_step wp_imp (h2 hn hs) with x m1 ⟨rfl, q⟩
  cxx_step wp_checkRef
  exact wp_then (h3 (wp_imp (h m1 _ q) fun _ _ h => h))

def destroy_node_noexcept.run (site : Nat → Site) (alloc : Ptr → M Ptr) (valptr : Ptr → M Ptr) (destroy : Ptr → Ptr → M Unit)
    (this_ : Ptr) (p : Ptr) : M Unit := do
  let call : Ptr ← alloc this_
  checkRef p (site 0)
  M.invoke (valptr p : M Ptr)
    (fun call2 => do
      checkRef call (site 1)
      destroy call call2
      pure ())
    (fun _exn => do
      Libc.terminate (site 2))

theorem destroy_node_noexcept.ok (site : Nat → Site) {alloc valptr destroy} (h1 : Itself alloc) (h2 : Entry valptr) (h3 : Calls D destroy) :
    CallsAt D (destroy_node_noexcept.run site alloc valptr destroy) := by
  intro m E c i b n Q hn hs h
  unfold destroy_node_noexcept.run
  cxx_step wp_imp (@h1 _ _ _) with a _ ⟨rfl, rfl⟩
  cxx_step wp_checkRef
  rw [wp_invoke]
  refine wp_imp (h2 hn hs) ?_
  rintro x m1 ⟨rfl, q⟩
  cxx_step wp_checkRef
  exact wp_then (h3 (wp_imp (h m1 _ q) fun _ _ h => h))

/- ## Releasing the node -/

def deallocate_at.run (site : Nat → Site) (_this : Ptr) (p : Ptr) (_n : BitVec 64) : M Unit := do
  Libc.opDelete .new p (site 0)
  pure ()

theorem deallocate_at.ok (site : Nat → Site) : Release (deallocate_at.run site) := by
  intro m E a b n N hn
  unfold deallocate_at.run
  cxx_step wp_opDelete hn with m' s
  exact s

def deallocate.run (_site : Nat → Site) (deallocate_at : Ptr → Ptr → BitVec 64 → M Unit) (a : Ptr) (p : Ptr) (n : BitVec 64) : M Unit := do
  deallocate_at a p n
  pure ()

theorem deallocate.ok (site : Nat → Site) {deallocate_at} (h1 : Release deallocate_at) : Release (deallocate.run site deallocate_at) := by
  intro m E a b n N hn
  unfold deallocate.run
  exact wp_then (wp_imp (h1 hn) fun _ _ s => s)

def put_node.run (site : Nat → Site) (alloc : Ptr → M Ptr) (deallocate : Ptr → Ptr → BitVec 64 → M Unit) (this_ : Ptr) (p : Ptr) : M Unit := do
  let call : Ptr ← alloc this_
  checkRef call (site 0)
  M.invoke (deallocate call p 1#64 : M Unit)
    (fun _ => do
      pure ())
    (fun _exn => do
      Libc.terminate (site 1))

theorem put_node.ok (site : Nat → Site) {alloc deallocate} (h1 : Itself alloc) (h2 : Release deallocate) :
    Put (put_node.run site alloc deallocate) := by
  intro m E c i b n hn
  unfold put_node.run
  cxx_step wp_imp (@h1 _ _ _) with a _ ⟨rfl, rfl⟩
  cxx_step wp_checkRef
  rw [wp_invoke]
  exact wp_imp (h2 hn) fun _ _ s => s

def drop_node.run (_site : Nat → Site) (destroy_node : Ptr → Ptr → M Unit) (put_node : Ptr → Ptr → M Unit) (this_ : Ptr) (p : Ptr) :
    M Unit := do
  destroy_node this_ p
  put_node this_ p
  pure ()

theorem drop_node.ok (site : Nat → Site) {destroy_node put_node} (h1 : CallsAt D destroy_node) (h2 : Put put_node) :
    Drop D (drop_node.run site destroy_node put_node) := by
  intro m E c i b n own hn hs hb h
  unfold drop_node.run
  refine wp_then (h1 hn hs fun m1 F q => ?_)
  refine wp_imp (h.run (q.mono fun _ _ _ _ => trivial)) fun _ m2 s2 => ?_
  have hn := (hn.same q).same_at (i := 0) s2 ⟨fun _ => by decide, hb⟩
  refine wp_then (wp_imp (h2 hn) fun _ m3 s3 => ?_)
  have s := q.trans s2 (P := fun d _ => d ≠ .dyn b ∧ d ∉ own) (fun _ _ _ _ => trivial) fun _ _ _ h => ⟨fun e => absurd e h.1, h.2⟩
  exact s.trans s3 (fun _ _ _ h => h) fun _ _ _ h => h.1

/- ## `erase` -/

def erase_aux.run (site : Nat → Site) (drop_node : Ptr → Ptr → M Unit) (this_ : Ptr) (position : Ptr) : M Unit :=
  withFrame do
    let position_2 : Ptr ← alloca 8 8
    storePtr position_2 position 8 (site 0)
    let x0 : Ptr ← loadPtr position_2 8 (site 1)
    let add_ptr : Ptr ← ptrAdd this_ 8 (site 2)
    StdTree.checkElement x0 (site 3)
    let call : Ptr ← StdTree.rebalanceForErase x0 add_ptr (site 4)
    drop_node this_ call
    let add_ptr3 : Ptr ← ptrIndex this_ 8 (site 5)
    let M_node_count : Ptr ← ptrField add_ptr3 32 (site 6)
    let x2 : BitVec 64 ← loadInt 8 M_node_count 8 (site 7)
    storeInt 8 M_node_count (x2 + 0xffffffffffffffff#64) 8 (site 8)
    pure ()

set_option maxHeartbeats 1600000 in
theorem erase_aux.ok (site : Nat → Site) {drop_node} (h1 : Drop D drop_node) : TakeOut D (erase_aux.run site drop_node) := by
  intro m E size c i l1 b l2 own h far ends
  obtain ⟨_, _, _, _, _, e, hc, h0, h2, _, _, _, nc⟩ := map_block h
  cases e
  have lc := hc.rank
  have hb : b ∈ l1 ++ b :: l2 := by simp
  have old : ∀ a ∈ l1 ++ l2, a ∈ l1 ++ b :: l2 := fun a ha =>
    (List.mem_append.1 ha).elim (List.mem_append_left _) fun h => List.mem_append_right _ (List.mem_cons_of_mem _ h)
  unfold erase_aux.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_keep s1 at hc
  cxx_step wp_storePtr b1 with m2 v1 s2
  cxx_keep s2 at b1 hc
  cxx_step wp_loadPtr b1 v1
  cxx_step wp_ptrAdd hc
  have k : Quiet m m2 := quiet_then s1 s2
  cxx_step wp_checkElement
  cxx_step wp_erase (nodes_quiet h k) with m3 g hn s3
  replace ends := (ends.keep k (fun _ _ => trivial) fun _ _ _ => trivial).keep s3
    (fun j hj => around_of (p := .loc c i) (fun i' e => absurd (by cases e; rfl) (nc b hb)) fun _ _ _ => .inr hj)
    fun e he j => around_of (p := .loc c i) (fun i' h => absurd (Ptr.loc.inj h).1 (far e he).2.1) fun a ha h =>
      absurd h ((far e he).2.2 a ha)
  have s : Same (Kept c i (l1 ++ b :: l2) b own) m m3 := k.trans s3 (fun _ _ _ _ => trivial) fun d j _ hd =>
    around_of (p := .loc c i) (fun i' e => by cases e; have := hd.1 rfl; omega) fun a ha e => .inr (hd.2.1 a ha e)
  refine wp_then (wp_imp (h1 hn (node_wide size) (fun he => (far _ he).2.2 b hb rfl) ends) fun _ m4 s4 => ?_)
  have g := g.keep s4 (fun _ _ _ => ⟨g.own, fun he => (far _ he).2.1 rfl⟩) fun a ha _ _ _ =>
    ⟨fun e => g.gone (by cases e; exact ha), fun he => (far _ he).2.2 a (old a ha) rfl⟩
  have s : Same (Kept c i (l1 ++ b :: l2) b own) m m4 := s.trans s4 (fun _ _ _ h => h) fun _ _ _ h => h.2.2
  cxx_step wp_ptrIndex
  cxx_step wp_ptrField
  cxx_step wp_erased_count g
  refine wp_then (wp_set_count g.tree (fun m5 h5 s5 => ?_) g.lowered)
  have s : Same (Kept c i (l1 ++ b :: l2) b own) m m5 := s.trans s5 (fun _ _ _ h => h) fun d j _ h => by
    by_cases e : d = c
    · have := h.1 e
      exact .inr (by omega)
    · exact .inl e
  exact ⟨nodes_pop h5, s.pop⟩

theorem after_entry (l1 : List Nat) (b : Nat) (l2 : List Nat) : (l1 ++ b :: l2)[l1.length + 1]? = l2.head? := by
  induction l1 with
  | nil => cases l2 <;> rfl
  | cons _ _ ih => simpa using ih

def tree_erase.run (site : Nat → Site) (next : Ptr → M Ptr) (copy : Ptr → Ptr → M Unit) (erase_aux : Ptr → Ptr → M Unit)
    (this_ : Ptr) (position : Ptr) : M Ptr :=
  withFrame do
    let retval : Ptr ← alloca 8 8
    let position_2 : Ptr ← alloca 8 8
    let agg_tmp : Ptr ← alloca 8 8
    storePtr position_2 position 8 (site 0)
    Libc.memcpy retval position_2 8#64 none none (site 1)
    let call : Ptr ← next retval
    copy agg_tmp position_2
    let x0 : Ptr ← loadPtr agg_tmp 8 (site 2)
    erase_aux this_ x0
    let x1 : Ptr ← loadPtr retval 8 (site 3)
    pure x1

theorem tree_erase.ok (site : Nat → Site) {next copy erase_aux} (h1 : Next next) (h2 : Copy copy) (h3 : TakeOut D erase_aux) :
    Erase D (tree_erase.run site next copy erase_aux) := by
  intro m E size c i l1 b l2 own h far ends
  have hb : b ∈ l1 ++ b :: l2 := by simp
  have lc : rank c < (m.dyn.size : Int) := by
    obtain ⟨_, _, _, _, _, e, hc, _⟩ := map_block h
    cases e
    exact hc.rank
  unfold tree_erase.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_step wp_alloca with r2 m2 e2 b2 s2
  cxx_keep s2 at b1
  cxx_step wp_alloca with r3 m3 e3 b3 s3
  cxx_keep s3 at b1 b2
  cxx_step wp_storePtr b2 with m4 v2 s4
  cxx_keep s4 at b1 b2 b3
  cxx_step wp_memcpy b1 b2 with m5 c5 s5
  have v1 := c5.has v2 (by rw [length_ptrBytes]; decide)
  cxx_keep s5 at b1 b2 b3 v2
  have k : Quiet m m5 := quiet_then (quiet_then (quiet_then (quiet_then s1 s2) s3) s4) s5
  cxx_step wp_imp (h1 (j := l1.length) (nodes_quiet h k) (by simp) b1 v1) with w m6 ⟨rfl, v1, s6⟩
  cxx_keep s6 at b1 b2 b3 v2
  cxx_step wp_imp (h2 b3 b2 v2) with - m7 ⟨v3, s7⟩
  cxx_keep s7 at b1 b2 b3 v1
  cxx_step wp_loadPtr b3 v3
  have k : Quiet m m7 := quiet_then (quiet_then k s6) s7
  cxx_step wp_imp (h3 (nodes_quiet h k) (fun e he => ⟨by have := (far e he).1; have := k.size; omega, (far e he).2⟩)
    (ends.keep k (fun _ _ => trivial) fun _ _ _ => trivial)) with - m8 ⟨h8, s8⟩
  have n8 := kept_newer h hb (fun e he => (far e he).1) s8
  cxx_keep n8 at b1 v1
  cxx_step wp_loadPtr b1 v1
  have s : Same (Kept c i (l1 ++ b :: l2) b own) m m8 := k.trans s8 (fun _ _ _ _ => trivial) fun _ _ _ h => h
  refine ⟨?_, nodes_pop h8, s.pop⟩
  rw [after_entry]

def map_erase.run (site : Nat → Site) (tree_erase : Ptr → Ptr → M Ptr) (this_ : Ptr) (position : Ptr) : M Ptr :=
  withFrame do
    let retval : Ptr ← alloca 8 8
    let position_2 : Ptr ← alloca 8 8
    let agg_tmp : Ptr ← alloca 8 8
    storePtr position_2 position 8 (site 0)
    Libc.memcpy agg_tmp position_2 8#64 none none (site 1)
    let x0 : Ptr ← loadPtr agg_tmp 8 (site 2)
    let call : Ptr ← tree_erase this_ x0
    storePtr retval call 8 (site 3)
    let x1 : Ptr ← loadPtr retval 8 (site 4)
    pure x1

theorem map_erase.ok (site : Nat → Site) {tree_erase} (h1 : Erase D tree_erase) : Erase D (map_erase.run site tree_erase) := by
  intro m E size c i l1 b l2 own h far ends
  have hb : b ∈ l1 ++ b :: l2 := by simp
  have lc : rank c < (m.dyn.size : Int) := by
    obtain ⟨_, _, _, _, _, e, hc, _⟩ := map_block h
    cases e
    exact hc.rank
  have ln : ∀ a ∈ l1 ++ b :: l2, (a : Int) < m.dyn.size := fun a ha => (node_block h ha).rank
  have old : ∀ a ∈ l1 ++ l2, a ∈ l1 ++ b :: l2 := fun a ha =>
    (List.mem_append.1 ha).elim (List.mem_append_left _) fun h => List.mem_append_right _ (List.mem_cons_of_mem _ h)
  unfold map_erase.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_step wp_alloca with r2 m2 e2 b2 s2
  cxx_keep s2 at b1
  cxx_step wp_alloca with r3 m3 e3 b3 s3
  cxx_keep s3 at b1 b2
  cxx_step wp_storePtr b2 with m4 v2 s4
  cxx_keep s4 at b1 b2 b3
  cxx_step wp_memcpy b3 b2 with m5 c5 s5
  have v3 := c5.has v2 (by rw [length_ptrBytes]; decide)
  cxx_keep s5 at b1 b2 b3
  cxx_step wp_loadPtr b3 v3
  have k : Quiet m m5 := quiet_then (quiet_then (quiet_then (quiet_then s1 s2) s3) s4) s5
  cxx_step wp_imp (h1 (nodes_quiet h k) (fun e he => ⟨by have := (far e he).1; have := k.size; omega, (far e he).2⟩)
    (ends.keep k (fun _ _ => trivial) fun _ _ _ => trivial)) with w m6 ⟨rfl, h6, s6⟩
  have n6 := kept_newer h hb (fun e he => (far e he).1) s6
  cxx_keep n6 at b1
  cxx_step wp_storePtr b1 with m7 v1 s7
  cxx_keep s7 at b1
  cxx_step wp_loadPtr b1 v1
  have h7 := nodes_keep h6 s7 (fun d j e _ _ _ => by cases e; exact .inl (ne_of_rank (by omega))) fun a ha _ _ _ => .inl (ne_of_rank (by
    have := ln a (old a ha)
    show (a : Int) ≠ rank r1
    omega))
  have s : Same (Kept c i (l1 ++ b :: l2) b own) m m6 := k.trans s6 (fun _ _ _ _ => trivial) fun _ _ _ h => h
  have s : Same (Kept c i (l1 ++ b :: l2) b own) m m7 := s.trans s7 (fun _ _ _ h => h) fun _ _ h _ => .inl (ne_of_rank (by omega))
  exact ⟨rfl, nodes_pop h7, s.pop⟩

end

end Shape

end CxxMaps
