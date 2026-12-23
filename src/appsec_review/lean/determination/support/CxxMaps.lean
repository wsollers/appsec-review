import CxxObjects
/-! `std::map` and `std::set` as libstdc++ lays them out: what a valid one is, and what follows for code that walks it.

A map has 48 bytes. The header of its tree is at 8, with the root as its parent and the first and the last node as its
children, and the number of entries is at 40. A node has its colour at 0, its parent at 8, its children at 16 and 24, and
its entry at 32. The order of the keys is not looked at: the accesses to memory do not depend on it. -/
set_option autoImplicit false

namespace CxxMaps
open CxxModel CxxObjects

/-- The allocation `b`, as a pointer to its start. -/
def start (b : Nat) : Ptr := .loc (.dyn b) 0

/-- The colour (1 is black), the parent and the children of the node in allocation `b`, which has `size` bytes. -/
def node (m : Mem) (size b : Nat) : Option (Nat × Ptr × Ptr × Ptr) :=
  match m.dyn[b]?, number m (start b) 4, pointer m (.loc (.dyn b) 8), pointer m (.loc (.dyn b) 16), pointer m (.loc (.dyn b) 24) with
  | some x, some c, some up, some l, some r =>
    if x.live = true ∧ x.kind = .new ∧ x.align = 16 ∧ x.data.size = size ∧ c ≤ 1 then some (c, up, l, r) else none
  | _, _, _, _, _ => none

/-- The nodes at and below `x`, in order, with the number of black ones on each way down and the colour of `x`.
There are none unless the links agree, each way down has as many black nodes and no red node has a red child. -/
def below (m : Mem) (size : Nat) : Nat → Ptr → Ptr → Option (List Nat × Nat × Nat)
  | _, _, .null => some ([], 0, 1)
  | f + 1, up, .loc (.dyn b) 0 =>
    match node m size b with
    | some (c, u, l, r) =>
      match below m size f (start b) l, below m size f (start b) r with
      | some (ls, lh, lc), some (rs, rh, rc) =>
        if u = up ∧ lh = rh ∧ (c = 1 ∨ lc = 1 ∧ rc = 1) then some (ls ++ b :: rs, lh + c, c) else none
      | _, _ => none
    | none => none
  | _, _, _ => none

def startOr (p : Ptr) : Option Nat → Ptr
  | some b => start b
  | none => p

/-- The bytes of a node: its links, and then an entry of `size` bytes. -/
def nodeSize (size : Nat) : Nat := 32 + (size + 7) / 8 * 8

/-- The allocations in which a valid `std::map` or `std::set` at `p` keeps its entries of `size` bytes, in order. -/
def nodes (m : Mem) (size : Nat) (p : Ptr) : Option (List Nat) :=
  match number m (moved p 8) 4, pointer m (moved p 16), pointer m (moved p 24), pointer m (moved p 32), number m (moved p 40) 8 with
  | some 0, some root, some first, some last, some n =>
    match below m (nodeSize size) m.dyn.size (moved p 8) root with
    | some (ns, _, 1) =>
      if room m p 48 8 = true ∧ ns.Nodup ∧ n = ns.length ∧ first = startOr (moved p 8) ns.head? ∧
          last = startOr (moved p 8) ns.getLast? ∧ Owns.has ⟨ns, []⟩ p = false then some ns
      else none
    | _ => none
  | _, _, _, _, _ => none

def map (m : Mem) (size : Nat) (p : Ptr) : Option Owns := (nodes m size p).map fun ns => ⟨ns, []⟩

/-- Where the entries are: after the links of each node. -/
def entries (m : Mem) (size : Nat) (p : Ptr) : List Ptr := ((nodes m size p).getD []).map fun b => .loc (.dyn b) 32

/-! ### Walking -/

/-- `x` is a node of `ns`, or `none` stands for it. -/
def Link (ns : List Nat) (none x : Ptr) : Prop := x = none ∨ ∃ b ∈ ns, x = start b

theorem Link.mono {ns ms : List Nat} {o x : Ptr} (h : Link ns o x) (sub : ∀ b ∈ ns, b ∈ ms) : Link ms o x :=
  h.imp id fun ⟨b, hb, e⟩ => ⟨b, sub b hb, e⟩

theorem below_cases {m : Mem} {size f : Nat} {up x : Ptr} {ns : List Nat} {k c : Nat} (h : below m size f up x = some (ns, k, c)) :
    (x = .null ∧ ns = [] ∧ k = 0 ∧ c = 1) ∨
    ∃ g b l r ls rs kl lc rc, f = g + 1 ∧ x = start b ∧ node m size b = some (c, up, l, r) ∧
      below m size g (start b) l = some (ls, kl, lc) ∧ below m size g (start b) r = some (rs, kl, rc) ∧
      ns = ls ++ b :: rs ∧ k = kl + c ∧ (c = 1 ∨ lc = 1 ∧ rc = 1) := by
  unfold below at h
  split at h
  · simp_all
  · rename_i g b
    right
    split at h
    · rename_i c' u l r hn
      split at h
      · rename_i ls lh lc rs rh rc hl hr
        split at h
        · rename_i hc
          obtain ⟨rfl, rfl, hc⟩ := hc
          simp only [Option.some.injEq, Prod.mk.injEq] at h
          obtain ⟨rfl, rfl, rfl⟩ := h
          exact ⟨g, b, l, r, ls, rs, lh, lc, rc, rfl, rfl, hn, hl, hr, rfl, rfl, hc⟩
        · cases h
      · cases h
    · cases h
  · cases h

theorem below_root {m : Mem} {size f : Nat} {up x : Ptr} {ns : List Nat} {k c : Nat} (h : below m size f up x = some (ns, k, c)) :
    Link ns .null x := by
  rcases below_cases h with ⟨rfl, _⟩ | ⟨_, b, _, _, ls, rs, _, _, _, _, rfl, _, _, _, rfl, _⟩
  · exact .inl rfl
  · exact .inr ⟨b, by simp, rfl⟩

/-- Every node of a tree is one, and its links lead to nodes of the tree or end. -/
theorem below_links {m : Mem} {size : Nat} : ∀ {f : Nat} {up x : Ptr} {ns : List Nat} {k c : Nat},
    below m size f up x = some (ns, k, c) → ∀ b ∈ ns, ∃ c u l r, node m size b = some (c, u, l, r) ∧
      Link ns up u ∧ Link ns .null l ∧ Link ns .null r := by
  intro f
  induction f with
  | zero =>
    intro up x ns k c h b hb
    rcases below_cases h with ⟨_, rfl, _⟩ | ⟨g, _, _, _, _, _, _, _, _, hg, _⟩
    · cases hb
    · cases hg
  | succ f ih =>
    intro up x ns k c h b hb
    rcases below_cases h with ⟨_, rfl, _⟩ | ⟨g, a, l, r, ls, rs, kl, lc, rc, hg, rfl, hn, hl, hr, rfl, _, _⟩
    · cases hb
    · cases hg
      have inl : ∀ b ∈ ls, b ∈ ls ++ a :: rs := by simp +contextual
      have inr : ∀ b ∈ rs, b ∈ ls ++ a :: rs := by simp +contextual
      have mid : a ∈ ls ++ a :: rs := by simp
      have up' : ∀ {ms : List Nat} {u : Ptr}, (∀ b ∈ ms, b ∈ ls ++ a :: rs) → Link ms (start a) u → Link (ls ++ a :: rs) up u :=
        fun sub h => h.elim (fun e => .inr ⟨a, mid, e⟩) fun ⟨b, hb, e⟩ => .inr ⟨b, sub b hb, e⟩
      rcases List.mem_append.mp hb with hb | hb
      · obtain ⟨c, u, l, r, h, hu, hl, hr⟩ := ih hl b hb
        exact ⟨c, u, l, r, h, up' inl hu, hl.mono inl, hr.mono inl⟩
      · rcases List.mem_cons.mp hb with rfl | hb
        · exact ⟨c, up, l, r, hn, .inl rfl, (below_root hl).mono inl, (below_root hr).mono inr⟩
        · obtain ⟨c, u, l, r, h, hu, hl, hr⟩ := ih hr b hb
          exact ⟨c, u, l, r, h, up' inr hu, hl.mono inr, hr.mono inr⟩

/-- Only the nodes of a tree matter for it. -/
theorem below_same {m a : Mem} {size : Nat} : ∀ {f : Nat} {up x : Ptr} {ns : List Nat} {k c : Nat},
    below m size f up x = some (ns, k, c) → (∀ b ∈ ns, node a size b = node m size b) → below a size f up x = some (ns, k, c) := by
  intro f
  induction f with
  | zero =>
    intro up x ns k c h _
    rcases below_cases h with ⟨rfl, rfl, rfl, rfl⟩ | ⟨g, _, _, _, _, _, _, _, _, hg, _⟩
    · rfl
    · cases hg
  | succ f ih =>
    intro up x ns k c h same
    rcases below_cases h with ⟨rfl, rfl, rfl, rfl⟩ | ⟨g, b, l, r, ls, rs, kl, lc, rc, hg, rfl, hn, hl, hr, rfl, rfl, hc⟩
    · rfl
    · cases hg
      have hl' := ih hl fun b hb => same b (by simp [hb])
      have hr' := ih hr fun b hb => same b (by simp [hb])
      have hn' := (same b (by simp)).trans hn
      simp only [start] at hl' hr'
      simp [below, start, hn', hl', hr', hc]

/-- With more steps allowed, the same tree is found. -/
theorem below_more {m : Mem} {size : Nat} : ∀ {f : Nat} {up x : Ptr} {t : List Nat × Nat × Nat} {g : Nat},
    below m size f up x = some t → f ≤ g → below m size g up x = some t := by
  intro f
  induction f with
  | zero =>
    intro up x ⟨ns, k, c⟩ g h _
    rcases below_cases h with ⟨rfl, rfl, rfl, rfl⟩ | ⟨_, _, _, _, _, _, _, _, _, hg, _⟩
    · cases g <;> rfl
    · cases hg
  | succ f ih =>
    intro up x ⟨ns, k, c⟩ g h hle
    rcases below_cases h with ⟨rfl, rfl, rfl, rfl⟩ | ⟨_, b, l, r, ls, rs, kl, lc, rc, hg, rfl, hn, hl, hr, rfl, rfl, hc⟩
    · cases g <;> rfl
    · cases hg
      obtain ⟨g, rfl⟩ : ∃ g', g = g' + 1 := ⟨g - 1, by omega⟩
      have hl' := ih hl (by omega : f ≤ g)
      have hr' := ih hr (by omega : f ≤ g)
      simp only [start] at hl' hr'
      simp [below, start, hn, hl', hr', hc]

/-- What a valid map says about the bytes of its header. -/
theorem nodes_parts {m : Mem} {p : Ptr} {size : Nat} {ns : List Nat} (h : nodes m size p = some ns) :
    ∃ root k, number m (moved p 8) 4 = some 0 ∧ pointer m (moved p 16) = some root ∧
      pointer m (moved p 24) = some (startOr (moved p 8) ns.head?) ∧ pointer m (moved p 32) = some (startOr (moved p 8) ns.getLast?) ∧
      number m (moved p 40) 8 = some ns.length ∧ below m (nodeSize size) m.dyn.size (moved p 8) root = some (ns, k, 1) ∧
      room m p 48 8 = true ∧ ns.Nodup ∧ Owns.has ⟨ns, []⟩ p = false := by
  unfold nodes at h
  split at h
  · rename_i root first last n h0 h1 h2 h3 h4
    split at h
    · rename_i ns' k hb
      split at h
      · rename_i hc
        obtain ⟨hr, hd, hn, hf, hl, ho⟩ := hc
        cases h
        exact ⟨root, k, h0, h1, hf ▸ h2, hl ▸ h3, hn ▸ h4, hb, hr, hd, ho⟩
      · cases h
    · cases h
  · cases h

theorem node_live {m : Mem} {size b : Nat} {t : Nat × Ptr × Ptr × Ptr} (h : node m size b = some t) :
    ∃ x, m.dyn[b]? = some x ∧ x.live = true ∧ x.kind = .new ∧ x.align = 16 ∧ x.data.size = size := by
  unfold node at h
  split at h
  · rename_i x _ _ _ _ hx _ _ _ _
    split at h
    · rename_i hc
      exact ⟨x, hx, hc.1, hc.2.1, hc.2.2.1, hc.2.2.2.1⟩
    · cases h
  · cases h

theorem nodes_live {m : Mem} {p : Ptr} {size : Nat} {ns : List Nat} (h : nodes m size p = some ns) :
    ∀ b ∈ ns, ∃ x, m.dyn[b]? = some x ∧ x.live = true ∧ x.kind = .new ∧ x.align = 16 ∧ x.data.size = nodeSize size := by
  obtain ⟨_, _, _, _, _, _, _, hb, _⟩ := nodes_parts h
  intro b hm
  obtain ⟨_, _, _, _, hn, _⟩ := below_links hb b hm
  exact node_live hn

/-- A valid map is a valid object as every other. -/
theorem map_solid {m : Mem} {p : Ptr} {size : Nat} {o : Owns} (h : map m size p = some o) : Solid m p 48 8 o := by
  unfold map at h
  cases hn : nodes m size p with
  | none => simp [hn] at h
  | some ns =>
    simp only [hn, Option.map_some, Option.some.injEq] at h
    subst h
    obtain ⟨_, _, _, _, _, _, _, _, hr, _, ho⟩ := nodes_parts hn
    exact ⟨hr, ho, fun b hb => let ⟨x, hx, hl, hk, _⟩ := nodes_live hn b hb; ⟨x, hx, hl, .inl hk⟩⟩

theorem mem_entries {m : Mem} {p e : Ptr} {size : Nat} :
    e ∈ entries m size p ↔ ∃ ns, nodes m size p = some ns ∧ ∃ b ∈ ns, e = .loc (.dyn b) 32 := by
  unfold entries
  cases hn : nodes m size p with
  | none => simp
  | some ns => simp [eq_comm]

/-- Every entry of a valid map is there. -/
theorem entry_readable {m : Mem} {p e : Ptr} {size : Nat} (h : e ∈ entries m size p) : readable m e size = true := by
  obtain ⟨ns, hn, b, hb, rfl⟩ := mem_entries.mp h
  obtain ⟨x, hx, hl, _, _, hs⟩ := nodes_live hn b hb
  have : 32 + (size : Int) ≤ x.data.size := by rw [hs]; unfold nodeSize; omega
  simp [readable, object, Mem.block?, hx, hl, this]

/-- A map stays as it is while its own bytes and its nodes do. -/
theorem nodes_same {m a : Mem} {p : Ptr} {size : Nat} {ns : List Nat} (h : nodes m size p = some ns)
    (hr : room a p 48 8 = true) (more : m.dyn.size ≤ a.dyn.size) (h0 : number a (moved p 8) 4 = number m (moved p 8) 4)
    (h1 : pointer a (moved p 16) = pointer m (moved p 16)) (h2 : pointer a (moved p 24) = pointer m (moved p 24))
    (h3 : pointer a (moved p 32) = pointer m (moved p 32)) (h4 : number a (moved p 40) 8 = number m (moved p 40) 8)
    (same : ∀ b ∈ ns, node a (nodeSize size) b = node m (nodeSize size) b) : nodes a size p = some ns := by
  obtain ⟨root, k, e0, e1, e2, e3, e4, hb, _, hd, ho⟩ := nodes_parts h
  have hb' := below_more (below_same hb same) more
  unfold nodes
  rw [h0, h1, h2, h3, h4, e0, e1, e2, e3, e4]
  simp [hb', hr, hd, ho]

/-- Entry number `i`, counted from 0 in the order of the map. It is null if there is none. -/
def entry (m : Mem) (size : Nat) (p : Ptr) (i : Int) : Ptr := (entries m size p).getD i.toNat .null

def hasEntry (m : Mem) (size : Nat) (p : Ptr) (i : Int) : Bool := decide (0 ≤ i ∧ i < (entries m size p).length)

/-- The map counts its entries. -/
theorem entries_count {m : Mem} {p : Ptr} {size : Nat} (h : (map m size p).isSome = true) :
    number m (moved p 40) 8 = some (entries m size p).length := by
  unfold map at h
  cases hn : nodes m size p with
  | none => simp [hn] at h
  | some ns =>
    obtain ⟨_, _, _, _, _, _, h4, _⟩ := nodes_parts hn
    simp [entries, hn, h4]

/-- What holds for each number holds for each entry, and the other way round. -/
theorem each_entry {m : Mem} {p : Ptr} {size : Nat} {C : Ptr → Prop} :
    (∀ i : Nat, i < (entries m size p).length → C (entry m size p i)) ↔ ∀ e ∈ entries m size p, C e := by
  constructor
  · intro h e he
    obtain ⟨i, hi, rfl⟩ := List.mem_iff_getElem.mp he
    have := h i hi
    simpa [entry, List.getD_eq_getElem?_getD, hi] using this
  · intro h i hi
    have : entry m size p i = (entries m size p)[i] := by simp [entry, List.getD_eq_getElem?_getD, hi]
    exact this ▸ h _ (List.getElem_mem hi)

/-- The same for a condition about each number below the count that is stored in the map. -/
theorem every_entry {m : Mem} {p : Ptr} {size n : Nat} {C : Ptr → Prop} (h : (map m size p).isSome = true)
    (count : number m (moved p 40) 8 = some n) :
    (∀ i : Nat, i < n → C (entry m size p i)) ↔ ∀ e ∈ entries m size p, C e := by
  have : n = (entries m size p).length := Option.some.inj (count.symm.trans (entries_count h))
  exact this ▸ each_entry

end CxxMaps
