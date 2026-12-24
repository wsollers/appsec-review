import AppsecReviewProof.Maps.Insert
import CxxProof.Memory
/-!
What a proof about code that uses `std::map` or `std::set` needs.

`nodes m size p = some ns` says that a valid container is at `p`, with the allocations `ns` in order. `listed` gets it from
a precondition `(CxxMaps.map m size p).isSome = true`. The rules `wp_...` follow the members of the container and its nodes,
and the functions of the library that walk and insert. `nodes_keep` carries it over a change elsewhere.
-/

namespace CxxMaps
open CxxModel CxxObjects
open CxxProof (wp wp_of_ok Ends Blk)
open scoped CxxProof
open StdTree (Side)

/-- A precondition `(CxxMaps.map m size p).isSome = true` gives the nodes. -/
theorem listed {m : Mem} {size : Nat} {p : Ptr} (h : (map m size p).isSome = true) : ∃ ns, nodes m size p = some ns := by
  unfold map at h
  cases hn : nodes m size p with
  | none => simp [hn] at h
  | some ns => exact ⟨ns, rfl⟩

theorem map_of {m : Mem} {size : Nat} {p : Ptr} {ns : List Nat} (h : nodes m size p = some ns) : map m size p = some ⟨ns, []⟩ := by
  simp [map, h]

theorem entries_of {m : Mem} {size : Nat} {p : Ptr} {ns : List Nat} (h : nodes m size p = some ns) :
    entries m size p = ns.map fun b => .loc (.dyn b) 32 := by simp [entries, h]

/-- Entry number `i` is in the node number `i`. -/
theorem entry_of {m : Mem} {size i b : Nat} {p : Ptr} {ns : List Nat} (h : nodes m size p = some ns) (hb : ns[i]? = some b) :
    hasEntry m size p i = true ∧ entry m size p i = .loc (.dyn b) 32 := by
  have hi : i < ns.length := (List.getElem?_eq_some_iff.mp hb).1
  refine ⟨by simp [hasEntry, entries_of h, hi], ?_⟩
  simp [entry, entries_of h, List.getD_eq_getElem?_getD, hb]

/-- The number of an entry's node. -/
theorem number_of {ns : List Nat} {b : Nat} (h : b ∈ ns) : ∃ i : Nat, i < ns.length ∧ ns[i]? = some b := by
  obtain ⟨i, hi, e⟩ := List.mem_iff_getElem.mp h
  exact ⟨i, hi, by rw [List.getElem?_eq_getElem hi, e]⟩

/-- What the container says its size is. -/
theorem count_of {m : Mem} {size : Nat} {p : Ptr} {ns : List Nat} (h : nodes m size p = some ns) :
    number m (moved p 40) 8 = some ns.length := (nodes_iff.mp h).2

theorem leNat_lt : ∀ (xs : List Byte) {v : Nat}, leNat xs = .ok v → v < 2 ^ (8 * xs.length)
  | [], v, h => by cases h; simp
  | .val w :: rest, v, h => by
    simp only [leNat] at h
    cases e : leNat rest with
    | error => rw [e] at h; cases h
    | ok r =>
      rw [e] at h
      cases h
      have := leNat_lt rest e
      have := w.isLt
      rw [List.length_cons, Nat.mul_add, Nat.pow_add]
      omega
  | .undef :: _, _, h => by cases h
  | .frag _ _ :: _, _, h => by cases h
  | .nan _ _ :: _, _, h => by cases h

/-- A number of eight bytes. -/
theorem number_few {m : Mem} {p : Ptr} {v : Nat} (h : number m p 8 = some v) : v < 2 ^ 64 := by
  unfold number at h
  split at h
  · cases e : leNat (bytes m p (8 : Nat)) with
    | error => rw [e] at h; cases h
    | ok w =>
      rw [e] at h
      cases h
      have l : (bytes m p (8 : Nat)).length ≤ 8 := by unfold bytes; split <;> (try split) <;> simp
      exact Nat.lt_of_lt_of_le (leNat_lt _ e) (Nat.pow_le_pow_right (by decide) (by omega))
  · cases h

/-- A valid container has fewer than `2 ^ 64` entries. -/
theorem few {m : Mem} {size : Nat} {p : Ptr} {ns : List Nat} (h : nodes m size p = some ns) : ns.length < 2 ^ 64 :=
  number_few (count_of h)

/-- A precondition `each(i, u64(p + 40), C)` about `entry(p, size, i)`, for the entry in the node `b`. Give `C` by name. -/
theorem in_node {m : Mem} {size b : Nat} {p : Ptr} {ns : List Nat} {C : Ptr → Prop} (h : nodes m size p = some ns)
    (all : ∀ i : Nat, i < Int.toNat (((number m (moved p 40) 8).getD 0 : Nat) : Int) → C (entry m size p i)) (hb : b ∈ ns) :
    C (.loc (.dyn b) 32) := by
  obtain ⟨i, hi, e⟩ := number_of hb
  have := all i (by rw [count_of h]; simpa using hi)
  rwa [(entry_of h e).2] at this

/-! ### Members -/

/-- `x` leads down to the nodes `ns`. This is what holds in a search, and while a container is destroyed or copied. -/
def Sub (m : Mem) (size : Nat) (x : Ptr) (ns : List Nat) : Prop := ∃ f up k c, below m (nodeSize size) f up x = some (ns, k, c)


/-- A pointer that is known. -/
theorem wp_pointer {m : Mem} {p v : Ptr} {s : Site} {Q : Ptr → Mem → Prop} {E : Ends} (h : pointer m p = some v)
    (ha : aligned m p 8 = true) (q : Q v m) : wp (loadPtr p 8 s) Q E m := wp_of_ok ((pointer_loads h).2 ha s) q

theorem wp_number {m : Mem} {p : Ptr} {v : Nat} {s : Site} {Q : BitVec (8 * 8) → Mem → Prop} {E : Ends}
    (h : number m p 8 = some v) (ha : aligned m p 8 = true) (q : Q (BitVec.ofNat 64 v) m) : wp (loadInt 8 p 8 s) Q E m := by
  unfold number at h
  split at h
  · rename_i hr
    cases hd : leNat (bytes m p (8 : Nat)) with
    | error e => rw [hd] at h; cases h
    | ok n =>
      rw [hd] at h
      cases h
      refine wp_of_ok (a := BitVec.ofNat 64 v) (m' := m) ?_ q
      unfold loadInt
      rw [M.bind_apply, reads hr ha (.inr rfl) s]
      simp only [hd]
      rfl
  · cases h

section
variable {m : Mem} {size : Nat} {p : Ptr} {ns : List Nat} {s : Site} {E : Ends}

theorem header_aligned (h : nodes m size p = some ns) {o : Int} (ho : o % 8 = 0) : aligned m (moved p o) 8 = true := by
  obtain ⟨_, _, _, _, _, _, _, _, hr, _⟩ := nodes_parts h
  simp only [room, Bool.and_eq_true] at hr
  exact aligned_moved hr.2 ho

/-- The memory of the container is not that of a node. Use this first: the rules below are about a container at `.loc c i`. -/
theorem map_block (h : nodes m size p = some ns) : ∃ c i K A n, p = .loc c i ∧ Blk m c K A n ∧ 0 ≤ i ∧ i + 48 ≤ n ∧
    A % 8 = 0 ∧ i % 8 = 0 ∧ K.writable = true ∧ ∀ b ∈ ns, c ≠ .dyn b := by
  obtain ⟨_, _, _, _, _, _, _, _, hr, _, ho⟩ := nodes_parts h
  simp only [room, writable, Bool.and_eq_true] at hr
  obtain ⟨⟨hr, hw⟩, ha⟩ := hr
  obtain ⟨c, i, y, rfl, hy, hl, _, hi, hz⟩ := readable_block hr
  simp only [object, hy, hl, ite_true] at hw
  simp only [aligned, object, hy, hl, ite_true, Bool.and_eq_true, beq_iff_eq] at ha
  refine ⟨c, i, y.kind, y.align, y.data.size, rfl, Blk.of hy hl, hi, by omega, by omega, by omega, hw, ?_⟩
  rintro b hb rfl
  simp [Owns.has, hb] at ho

/-- The memory of a node. If `size` is a number, so is `nodeSize size`: `have : Blk m (.dyn b) .new 16 48 := node_block h hb`. -/
theorem node_block (h : nodes m size p = some ns) {b : Nat} (hb : b ∈ ns) : Blk m (.dyn b) .new 16 (nodeSize size) :=
  nodes_live h b hb

end

section
variable {m : Mem} {size : Nat} {ns : List Nat} {s : Site} {E : Ends} {c : BlockId} {i o : Int}

/-- `begin()`. -/
theorem wp_first {Q : Ptr → Mem → Prop} (h : nodes m size (.loc c i) = some ns) (q : Q (startOr (.loc c (i + 8)) ns.head?) m)
    (e : o = i + 24 := by cxx_side) : wp (loadPtr (.loc c o) 8 s) Q E m := by
  subst e
  obtain ⟨_, _, _, _, h2, _⟩ := nodes_parts h
  exact wp_pointer h2 (header_aligned h (by decide)) q

/-- The last node (`--end()` without a call), or the header if there is none. -/
theorem wp_last {Q : Ptr → Mem → Prop} (h : nodes m size (.loc c i) = some ns) (q : Q (startOr (.loc c (i + 8)) ns.getLast?) m)
    (e : o = i + 32 := by cxx_side) : wp (loadPtr (.loc c o) 8 s) Q E m := by
  subst e
  obtain ⟨_, _, _, _, _, h3, _⟩ := nodes_parts h
  exact wp_pointer h3 (header_aligned h (by decide)) q

/-- The root. Go down from it with `Sub.cases` and `wp_child`. -/
theorem wp_root {Q : Ptr → Mem → Prop} (h : nodes m size (.loc c i) = some ns) (q : ∀ x, Sub m size x ns → Q x m)
    (e : o = i + 16 := by cxx_side) : wp (loadPtr (.loc c o) 8 s) Q E m := by
  subst e
  obtain ⟨root, k, _, h1, _, _, _, hb, _⟩ := nodes_parts h
  exact wp_pointer h1 (header_aligned h (by decide)) (q root ⟨_, _, _, _, hb⟩)

/-- `size()`. -/
theorem wp_count {Q : BitVec (8 * 8) → Mem → Prop} (h : nodes m size (.loc c i) = some ns) (q : Q (BitVec.ofNat 64 ns.length) m)
    (e : o = i + 40 := by cxx_side) : wp (loadInt 8 (.loc c o) 8 s) Q E m := by
  subst e
  obtain ⟨_, _, _, _, _, _, h4, _⟩ := nodes_parts h
  exact wp_number h4 (header_aligned h (by decide)) q

end

/-! ### Going down the tree -/

/-- Nothing, or a node with a part on each side. -/
theorem Sub.cases {m : Mem} {size : Nat} {x : Ptr} {ns : List Nat} (h : Sub m size x ns) : x = .null ∧ ns = [] ∨
    ∃ b l r ls rs, x = start b ∧ ns = ls ++ b :: rs ∧ Blk m (.dyn b) .new 16 (nodeSize size) ∧
      pointer m (.loc (.dyn b) 16) = some l ∧ pointer m (.loc (.dyn b) 24) = some r ∧ Sub m size l ls ∧ Sub m size r rs := by
  obtain ⟨f, up, k, c, h⟩ := h
  rcases below_cases h with ⟨e, e', _⟩ | ⟨g, b, l, r, ls, rs, kl, lc, rc, _, e, hn, hl, hr, e', _⟩
  · exact .inl ⟨e, e'⟩
  · obtain ⟨_, _, _, kid⟩ := (node_holds (by unfold nodeSize; omega) hn).1
    have k1 := kid .left
    have k2 := kid .right
    exact .inr ⟨b, l, r, ls, rs, e, e', node_live hn, by simpa [start, moved, Side.offset, kids] using k1,
      by simpa [start, moved, Side.offset, kids] using k2, ⟨_, _, _, _, hl⟩, ⟨_, _, _, _, hr⟩⟩

/-- Reads a child that is known from `Sub.cases`. -/
theorem wp_child {m : Mem} {s : Site} {E : Ends} {Q : Ptr → Mem → Prop} {b n : Nat} {o : Int} {x : Ptr}
    (hb : Blk m (.dyn b) .new 16 n) (hx : pointer m (.loc (.dyn b) o) = some x) (q : Q x m) (ho : o % 8 = 0 := by decide) :
    wp (loadPtr (.loc (.dyn b) o) 8 s) Q E m := by
  obtain ⟨y, hy, hl, _, ha, _⟩ := hb
  exact wp_pointer hx (by simp [aligned, object, hy, hl, ha, ho]) q

/-- The root, for code that reads it more than once. -/
theorem root_sub {m : Mem} {size : Nat} {ns : List Nat} {c : BlockId} {i : Int} (h : nodes m size (.loc c i) = some ns) :
    ∃ x, pointer m (.loc c (i + 16)) = some x ∧ Sub m size x ns := by
  obtain ⟨root, k, _, e1, _, _, _, hb, _⟩ := nodes_parts h
  exact ⟨root, e1, _, _, _, _, hb⟩

/- By size, because `Sub.cases` gives the two parts. -/
theorem kids_of {m : Mem} {size b : Nat} : ∀ (t : Nat) {x : Ptr} {xs : List Nat}, xs.length ≤ t → Sub m size x xs → b ∈ xs →
    ∃ l r, pointer m (.loc (.dyn b) 16) = some l ∧ pointer m (.loc (.dyn b) 24) = some r := by
  intro t
  induction t with
  | zero =>
    intro x xs hl _ hb
    cases xs with
    | nil => cases hb
    | cons => simp at hl
  | succ t ih =>
    intro x xs hl hx hb
    rcases hx.cases with ⟨rfl, rfl⟩ | ⟨a, l, r, ls, rs, rfl, rfl, hn, hl', hr, sl, sr⟩
    · cases hb
    · simp only [List.length_append, List.length_cons] at hl
      rcases List.mem_append.1 hb with hb | hb
      · exact ih (by omega) sl hb
      · rcases List.mem_cons.1 hb with rfl | hb
        · exact ⟨l, r, hl', hr⟩
        · exact ih (by omega) sr hb

/-- A node that is reached by an iterator and not from the root has a left and a right link too. For `wp_child`. -/
theorem node_kids {m : Mem} {size b : Nat} {ns : List Nat} {c : BlockId} {i : Int} (h : nodes m size (.loc c i) = some ns)
    (hb : b ∈ ns) : ∃ l r, pointer m (.loc (.dyn b) 16) = some l ∧ pointer m (.loc (.dyn b) 24) = some r := by
  obtain ⟨x, _, hx⟩ := root_sub h
  exact kids_of _ (Nat.le_refl _) hx hb

/-! ### Comparing iterators -/

/-- Pointers into two live objects, neither to the end of one, are different. -/
theorem wp_ptrEq_ne {m : Mem} {b c : BlockId} {K K' : Kind} {A A' n n' : Nat} {i j : Int} {s : Site} {E : Ends} {Q : Bool → Mem → Prop}
    (hb : Blk m b K A n) (hc : Blk m c K' A' n') (q : Q false m) (ne : b ≠ c := by cxx_side) (hi : 0 ≤ i ∧ i < n := by cxx_side)
    (hj : 0 ≤ j ∧ j < n' := by cxx_side) (kind : K.writable = true ∨ K'.writable = true := by first | exact .inl rfl | exact .inr rfl | simp [*]) :
    wp (ptrEq (.loc b i) (.loc c j) s) Q E m := by
  obtain ⟨x, hx, lx, rfl, _, rfl⟩ := hb
  obtain ⟨y, hy, ly, rfl, _, rfl⟩ := hc
  have ext : ∀ {b : BlockId} {x : Block}, m.block? b = some x → ∃ k : Nat, m.extent? b = some k ∧ x.data.size ≤ k := by
    intro b x hx
    have go : ∃ k : Nat, (match x.kind with | .malloc | .new | .newArray => max 1 x.data.size | _ => x.data.size) = k ∧ x.data.size ≤ k :=
      ⟨_, rfl, by split <;> omega⟩
    obtain ⟨k, e, hk⟩ := go
    refine ⟨k, ?_, hk⟩
    cases b with
    | code _ => simp [Mem.block?] at hx
    | _ => rw [← e]; simp only [Mem.extent?, hx, Option.map_some]; cases x.kind <;> rfl
  obtain ⟨k, ek, hk⟩ := ext hx
  obtain ⟨k', ek', hk'⟩ := ext hy
  have open' : m.mayMeet b i k c j k' = false := by
    have const : (x.kind == .const && y.kind == .const) = false := by
      rcases kind with kind | kind
      · cases h : x.kind <;> simp_all [Kind.writable]
      · cases h : y.kind <;> simp_all [Kind.writable]
    have h1 : (i == (k : Int)) = false := by simp; omega
    have h2 : (j == (k' : Int)) = false := by simp; omega
    have h3 : decide (i < 0 ∨ (k : Int) < i ∨ j < 0 ∨ (k' : Int) < j) = false := by simp; omega
    simp only [Mem.mayMeet, hx, hy, Option.any_some, lx, ly, const, h1, h2, h3]
    rfl
  refine wp_of_ok (a := false) ?_ q
  simp only [CxxModel.ptrEq, beq_false_of_ne ne, ek, ek', open']
  rfl

section
variable {m : Mem} {size : Nat} {ns : List Nat} {s : Site} {E : Ends} {c : BlockId} {i o : Int} {Q : Bool → Mem → Prop} {a b : Nat}

/-- No node is `end()`. -/
theorem wp_node_end (h : nodes m size (.loc c i) = some ns) (ha : a ∈ ns) (q : Q false m) (e : o = i + 8 := by cxx_side) :
    wp (ptrEq (start a) (.loc c o) s) Q E m := by
  subst e
  obtain ⟨_, _, _, _, _, e, hB, h0, h1, _, _, _, ne⟩ := map_block h
  cases e
  exact wp_ptrEq_ne (node_block h ha) hB q (ne a ha).symm (by unfold nodeSize; omega) (by omega) (.inl rfl)

@[inherit_doc wp_node_end]
theorem wp_end_node (h : nodes m size (.loc c i) = some ns) (ha : a ∈ ns) (q : Q false m) (e : o = i + 8 := by cxx_side) :
    wp (ptrEq (.loc c o) (start a) s) Q E m := by
  subst e
  obtain ⟨_, _, _, _, _, e, hB, h0, h1, _, _, _, ne⟩ := map_block h
  cases e
  exact wp_ptrEq_ne hB (node_block h ha) q (ne a ha) (by omega) (by unfold nodeSize; omega) (.inr rfl)

/-- Two iterators to entries. -/
theorem wp_node_node {p : Ptr} (h : nodes m size p = some ns) (ha : a ∈ ns) (hb : b ∈ ns) (q : Q (a == b) m) :
    wp (ptrEq (start a) (start b) s) Q E m := by
  by_cases e : a = b
  · subst e
    exact CxxProof.wp_ptrEq (by simpa using q)
  · rw [beq_false_of_ne e] at q
    exact wp_ptrEq_ne (node_block h ha) (node_block h hb) q (by simpa using e) (by unfold nodeSize; omega) (by unfold nodeSize; omega) (.inl rfl)

end

/-! ### Bytes a precondition is about -/

/-- From `plain(q, n)`: the bytes at `q` are numbers. -/
theorem plain_nums {m : Mem} {b : BlockId} {i n : Int}
    (h : (readable m (.loc b i) n && (bytes m (.loc b i) n).all fun | .val _ => true | _ => false) = true) :
    CxxProof.Nums m b i n.toNat := by
  simp only [Bool.and_eq_true, List.all_eq_true] at h
  obtain ⟨hr, hv⟩ := h
  obtain ⟨b', i', y, e, hy, hl, hn, hi, hz⟩ := readable_block hr
  cases e
  refine ⟨fun _ => CxxProof.old_of hy, fun j hj => ?_⟩
  have hb : bytes m (.loc b i) n = (List.range n.toNat).map fun k => y.data.getD (i.toNat + k) .undef := by
    simp [bytes, object, hy, hl]
  have hv := hv (y.data.getD (i.toNat + j) .undef) (by rw [hb]; exact List.mem_map.mpr ⟨j, List.mem_range.mpr hj, rfl⟩)
  rw [CxxProof.byteAt_of hy (by omega), show (i + (j : Int)).toNat = i.toNat + j by omega]
  revert hv
  cases y.data.getD (i.toNat + j) .undef with
  | val v => exact fun _ => ⟨v, rfl⟩
  | _ => intro hv; cases hv

/-! ### Changes elsewhere -/

/-- A node stays as it is while its links do. -/
theorem node_keep {P : BlockId → Int → Prop} {m m' : Mem} {size b : Nat} {t : Nat × Ptr × Ptr × Ptr} (s : CxxProof.Same P m m')
    (hn : node m (nodeSize size) b = some t) (links : ∀ j : Int, 0 ≤ j → j < 32 → P (.dyn b) j) :
    node m' (nodeSize size) b = node m (nodeSize size) b := by
  obtain ⟨c, u, l, r⟩ := t
  obtain ⟨hh, _⟩ := node_holds (by unfold nodeSize; omega) hn
  have hh' := hh.keep s fun c i e j h0 h1 => by
    cases e
    exact links j h0 (by omega)
  have plot : Plot m' (nodeSize size) b := (show Plot m _ b from node_live hn).same s (links 0 (by decide) (by decide))
  rw [holds_node hh' plot, holds_node hh (node_live hn)]

/-- The container stays as it is while its own bytes and the links of its nodes do. The entries may change. -/
theorem nodes_keep {P : BlockId → Int → Prop} {m m' : Mem} {size : Nat} {p : Ptr} {ns : List Nat} (h : nodes m size p = some ns)
    (s : CxxProof.Same P m m') (own : ∀ b i, p = .loc b i → ∀ j, i ≤ j → j < i + 48 → P b j)
    (links : ∀ b ∈ ns, ∀ j : Int, 0 ≤ j → j < 32 → P (.dyn b) j) : nodes m' size p = some ns := by
  obtain ⟨root, k, e0, e1, e2, e3, e4, hb, hr, _, _⟩ := nodes_parts h
  have part : ∀ {o n : Int}, 0 ≤ o → o + n ≤ 48 → ∀ b i, moved p o = .loc b i → ∀ j, i ≤ j → j < i + n → P b j :=
    fun h0 h1 b i e j h2 h3 => own b _ (of_moved e) j (by omega) (by omega)
  refine nodes_same h (room_keep s own (by decide) hr) s.size ?_ ?_ ?_ ?_ ?_ fun b hm => ?_
  · rw [e0, number_keep s (part (by decide) (by decide)) (by decide) e0]
  · rw [e1, pointer_keep s (part (by decide) (by decide)) e1]
  · rw [e2, pointer_keep s (part (by decide) (by decide)) e2]
  · rw [e3, pointer_keep s (part (by decide) (by decide)) e3]
  · rw [e4, number_keep s (part (by decide) (by decide)) (by decide) e4]
  · obtain ⟨_, _, _, _, hn, _⟩ := below_links hb b hm
    exact node_keep s hn (links b hm)

/-- For a call that changes nothing that was there. -/
theorem nodes_quiet {m m' : Mem} {size : Nat} {p : Ptr} {ns : List Nat} (h : nodes m size p = some ns) (s : CxxProof.Quiet m m') :
    nodes m' size p = some ns := nodes_keep h s (fun _ _ _ _ _ _ => trivial) fun _ _ _ _ _ => trivial

/-- A pointer that a call did not change, for `wp_child`. -/
theorem pointer_quiet {m m' : Mem} {b : BlockId} {o : Int} {x : Ptr} (h : pointer m (.loc b o) = some x) (s : CxxProof.Quiet m m') :
    pointer m' (.loc b o) = some x := pointer_keep s (fun _ _ _ _ _ _ => trivial) h

/-- One more step, `s`, that leaves alone what was there at the start. Use it after each step on a local variable, to get the
`Quiet m m'` that `nodes_quiet` and `Same.pop` want. -/
theorem quiet_then {m m1 m2 : Mem} {P : BlockId → Int → Prop} (q : CxxProof.Quiet m m1) (s : CxxProof.Same P m1 m2)
    (h : ∀ b i, CxxProof.rank b < m.dyn.size → P b i := by cxx_side) : CxxProof.Quiet m m2 :=
  CxxProof.Same.trans (P := fun _ _ => True) q s (fun _ _ _ _ => trivial) fun b i hr _ => h b i hr

/-- A container that a function changed is still valid after the function has returned. `Blk.rank` of the container's block at
the start of the function gives `hk`; a container that the function created itself is not a local variable. -/
theorem nodes_pop {m : Mem} {size base : Nat} {ns : List Nat} {c : BlockId} {i : Int} (h : nodes m size (.loc c i) = some ns)
    (hk : CxxProof.rank c < base ∨ ∃ K A n, Blk m c K A n ∧ K ≠ .stack := by
      first | (apply Or.inl; omega) | exact .inr ⟨_, _, _, by assumption, by nofun⟩) :
    nodes (m.popFrame base) size (.loc c i) = some ns := by
  have s : CxxProof.Same (fun b _ => CxxProof.rank b < base ∨ ∃ bl, m.block? b = some bl ∧ bl.kind ≠ .stack) m (m.popFrame base) :=
    ⟨fun b _ bl hb e => ⟨bl, (CxxProof.pop_block hb).trans e, rfl, rfl⟩, fun _ _ _ _ => CxxProof.pop_byte ..,
      by rw [CxxProof.pop_size]; exact Nat.le_refl _, rfl, rfl⟩
  have kind : ∀ {b : BlockId} {K : Kind} {A n : Nat}, Blk m b K A n → K ≠ .stack → ∃ bl, m.block? b = some bl ∧ bl.kind ≠ .stack :=
    fun hb hK => by
      obtain ⟨bl, h1, _, h3, _⟩ := hb
      exact ⟨bl, h1, by rw [h3]; exact hK⟩
  refine nodes_keep h s (fun b j e _ _ _ => ?_) fun b hb _ _ _ => .inr (kind (node_block h hb) (by nofun))
  injection e with e
  subst e
  exact hk.imp id fun ⟨_, _, _, hb, hK⟩ => kind hb hK

/- One write of whole words. -/
theorem store_ok {m : Mem} {x : Ptr} {xs : List Byte} (hx : room m x xs.length 8 = true) (s : Site) : ∃ m' b i,
    x = .loc b i ∧ writeBytes x 8 xs s m = .ok () m' ∧ readable m' x xs.length = true ∧ bytes m' x xs.length = xs ∧
      CxxProof.Same (CxxProof.outside b i xs.length) m m' := by
  simp only [room, writable, Bool.and_eq_true] at hx
  obtain ⟨⟨hr, hw⟩, ha⟩ := hx
  obtain ⟨b, i, y, rfl, hy, hl, _, hi, hz⟩ := readable_block hr
  simp only [object, hy, hl, ite_true] at hw
  simp only [aligned, object, hy, hl, ite_true, Bool.and_eq_true, beq_iff_eq] at ha
  have hB := CxxProof.Blk.of hy hl
  have hacc : m.access (.loc b i) xs.length 8 true = .ok (b, i.toNat) :=
    CxxProof.access_ok hB (by omega) (.inr (by omega)) (fun _ => hw)
  have e : ((i.toNat : Nat) : Int) = i := by omega
  have hh := CxxProof.has_write (o := i.toNat) (xs := xs) hB (by omega)
  have hsm := CxxProof.same_write m b i.toNat xs
  rw [e] at hh hsm
  obtain ⟨y', hy', ye, yz⟩ := hsm.block b (i - 1) y (.inr (.inl (by omega))) hy
  have el : y'.live = y.live := (congrArg Block.live ye :)
  rw [hl] at el
  refine ⟨m.write b i.toNat xs, b, i, rfl, ?_, ?_, ?_, hsm⟩
  · simp only [writeBytes, hacc]
  · simp only [readable, object, hy', el, ite_true, Bool.and_eq_true, decide_eq_true_eq]
    omega
  · have hb := hh.bytes hy' (by omega)
    simpa [Mem.bytes, bytes, object, hy', el] using hb

/- `nodes_keep` without the count. -/
theorem Tree.keep {P : BlockId → Int → Prop} {m m' : Mem} {size : Nat} {p : Ptr} {ns : List Nat} (t : Tree m size p ns)
    (s : CxxProof.Same P m m') (own : ∀ b i, p = .loc b i → ∀ j, i ≤ j → j < i + 40 → P b j)
    (links : ∀ b ∈ ns, ∀ j : Int, 0 ≤ j → j < 32 → P (.dyn b) j) : Tree m' size p ns := by
  obtain ⟨red, ⟨root, k, e1, hb⟩, first, last, space, once, apart⟩ := t
  have part : ∀ {o n : Int}, 0 ≤ o → o + n ≤ 40 → ∀ b i, moved p o = .loc b i → ∀ j, i ≤ j → j < i + n → P b j :=
    fun h0 h1 b i e j h2 h3 => own b _ (of_moved e) j (by omega) (by omega)
  refine ⟨number_keep s (part (by decide) (by decide)) (by decide) red, ⟨root, k, pointer_keep s (part (by decide) (by decide)) e1,
    below_more (below_same hb fun b hm => ?_) s.size⟩, pointer_keep s (part (by decide) (by decide)) first,
    pointer_keep s (part (by decide) (by decide)) last, room_shape s (fun b i e => ⟨i, own b i e i (by omega) (by omega)⟩) space, once, apart⟩
  obtain ⟨_, _, _, _, hn, _⟩ := below_links hb b hm
  exact node_keep s hn (links b hm)

/-- A place away from the header's links and from those of the nodes. -/
theorem around_of {p : Ptr} {ns : List Nat} {c : BlockId} {j : Int} (h1 : ∀ i, p = .loc c i → j < i + 8 ∨ i + 40 ≤ j)
    (h2 : ∀ b ∈ ns, c = .dyn b → j < 0 ∨ 32 ≤ j) : around (moved p 8 :: ns.map start) c j := by
  intro x hx i e
  rcases List.mem_cons.mp hx with rfl | hx
  · have := h1 _ (of_moved e)
    omega
  · obtain ⟨b, hb, rfl⟩ := List.mem_map.mp hx
    unfold start at e
    injection e with e1 e2
    have := h2 b hb e1.symm
    omega

/- The write of the new count. -/
theorem set_count {m : Mem} {size : Nat} {p : Ptr} {ns : List Nat} {s : Site} {E : Ends} {Q : Unit → Mem → Prop}
    {v : BitVec (8 * 8)} (t : Tree m size p ns) (hv : v.toNat = ns.length)
    (q : ∀ m', nodes m' size p = some ns → (∀ b i, p = .loc b i → CxxProof.Same (CxxProof.outside b (i + 40) 8) m m') → Q () m') :
    wp (storeInt 8 (moved p 40) v 8 s) Q E m := by
  have hl : (leBytes 8 v).length = 8 := CxxProof.length_leBytes
  have hr : room m (moved p 40) (leBytes 8 v).length 8 = true := by
    have h := t.space
    rw [hl]
    simp only [room, Bool.and_eq_true] at h ⊢
    refine ⟨?_, aligned_moved h.2 (by decide)⟩
    have h := h.1
    cases p with
    | null => simp [writable, readable, object] at h
    | loc b i =>
      cases hx : m.block? b with
      | none => simp [writable, readable, object, hx] at h
      | some x =>
        cases hv : x.live with
        | false => simp [writable, readable, object, hx, hv] at h
        | true =>
          simp only [writable, readable, object, moved, hx, hv, ite_true, Bool.and_eq_true, decide_eq_true_eq] at h ⊢
          exact ⟨⟨⟨by omega, by omega⟩, by omega⟩, h.2⟩
  obtain ⟨m', b, i, e, run, hr', hb, same⟩ := store_ok hr s
  rw [hl] at hr' hb same
  have count : number m' (moved p 40) 8 = some ns.length := by
    have hr'' : readable m' (moved p 40) (8 : Nat) = true := hr'
    have hb'' : bytes m' (moved p 40) (8 : Nat) = leBytes 8 v := hb
    have hc : v.toNat % 2 ^ (8 * 8) = v.toNat := Nat.mod_eq_of_lt v.isLt
    simp only [number, hr'', hb'', CxxProof.leNat_leBytes, ite_true, Except.toOption, hc]
    rw [hv]
  have place : p = .loc b (i - 40) := of_moved e
  have t' : Tree m' size p ns := by
    refine t.keep same (fun c k e' j h1 h2 => ?_) fun n hn j h1 h2 => .inl fun e' => ?_
    · rw [place] at e'
      injection e' with _ e'
      exact .inr (.inl (by omega))
    · exact apart_block t.own hn place e'.symm
  refine wp_of_ok run (q m' (nodes_iff.mpr ⟨t', count⟩) fun c k e' => ?_)
  rw [place] at e'
  injection e' with e1 e2
  subst e1
  have : k + 40 = i := by omega
  rwa [this]

/-- The write of the new count, after which the container is valid again. `few` says that the count is
below `2 ^ 64`. One more could be too many: `hv` after an insertion needs a bound on the count from the precondition. Code that
does not use the container afterwards does not need this rule, `wp_storeInt` is enough. -/
theorem wp_set_count {m : Mem} {size : Nat} {c : BlockId} {i o : Int} {ns : List Nat} {s : Site} {E : Ends} {Q : Unit → Mem → Prop}
    {v : BitVec (8 * 8)} (t : Tree m size (.loc c i) ns)
    (q : ∀ m', nodes m' size (.loc c i) = some ns → CxxProof.Same (CxxProof.outside c (i + 40) 8) m m' → Q () m')
    (hv : v.toNat = ns.length := by cxx_num) (e : o = i + 40 := by cxx_side) : wp (storeInt 8 (.loc c o) v 8 s) Q E m := by
  subst e
  exact set_count t hv fun m' h s => q m' h (s c i rfl)

/-! ### Functions of the library -/

section
variable {m : Mem} {size : Nat} {p : Ptr} {ns : List Nat} {s : Site} {E : Ends}

/-- The check before `*it`, `it->`, `++it` and `erase(it)`: `it` is at a node and not at the end. -/
theorem wp_checkElement {Q : Unit → Mem → Prop} {b : Nat} (q : Q () m) : wp (StdTree.checkElement (start b) s) Q E m :=
  wp_of_ok rfl q

/-- The check before `--it`, for any node but the first. -/
theorem wp_checkPrevious {Q : Unit → Mem → Prop} {i a b : Nat} (h : nodes m size p = some ns) (ha : ns[i]? = some a)
    (hb : ns[i + 1]? = some b) (q : Q () m) : wp (StdTree.checkPrevious (start b) s) Q E m :=
  wp_of_ok (by simp only [StdTree.checkPrevious, not_first h ha hb s, Bool.false_eq_true, ite_false]) q

/-- The check before `--end()`, in a container that is not empty. -/
theorem wp_checkPrevious_end {Q : Unit → Mem → Prop} (h : nodes m size p = some ns) (hx : ns ≠ []) (q : Q () m) :
    wp (StdTree.checkPrevious (moved p 8) s) Q E m :=
  wp_of_ok (by simp only [StdTree.checkPrevious, end_not_first h hx s, Bool.false_eq_true, ite_false]) q

/-- `++it`. -/
theorem wp_increment {Q : Ptr → Mem → Prop} {i a : Nat} (h : nodes m size p = some ns) (ha : ns[i]? = some a)
    (q : Q (startOr (moved p 8) ns[i + 1]?) m) : wp (StdTree.increment (start a) s) Q E m := wp_of_ok (increment_ok h ha s) q

/-- `--it`, but not at `begin()`. -/
theorem wp_decrement {Q : Ptr → Mem → Prop} {i a b : Nat} (h : nodes m size p = some ns) (ha : ns[i]? = some a)
    (hb : ns[i + 1]? = some b) (q : Q (start a) m) : wp (StdTree.decrement (start b) s) Q E m := wp_of_ok (decrement_ok h ha hb s) q

/-- `--end()`, in a container that is not empty. -/
theorem wp_decrement_end {Q : Ptr → Mem → Prop} {a : Nat} (h : nodes m size p = some ns) (ha : ns.getLast? = some a)
    (q : Q (start a) m) : wp (StdTree.decrement (moved p 8) s) Q E m := wp_of_ok (decrement_end h ha s) q

/-- Links a new node between `l1` and `l2`. The caller raises the count next (`wp_set_count`). -/
theorem wp_insert {Q : Unit → Mem → Prop} {q' : Ptr} {left : Bool} {l1 l2 : List Nat} {b : Nat} {c : BlockId} {i o : Int}
    (h : nodes m size (.loc c i) = some (l1 ++ l2)) (plot : Blk m (.dyn b) .new 16 (nodeSize size))
    (slot : Slot m (.loc c (i + 8)) left l1 l2 q')
    (q : ∀ m', Tree m' size (.loc c i) (l1 ++ b :: l2) → number m' (.loc c (i + 40)) 8 = some (l1 ++ l2).length →
      CxxProof.Same (around (.loc c (i + 8) :: (l1 ++ b :: l2).map start)) m m' → Q () m')
    (new : b ∉ l1 ++ l2 := by assumption) (own : c ≠ .dyn b := by cxx_side) (e : o = i + 8 := by cxx_side) :
    wp (StdTree.insertAndRebalance left (start b) q' (.loc c o) s) Q E m := by
  subst e
  obtain ⟨t, count⟩ := nodes_iff.mp h
  have own : Owns.has ⟨[b], []⟩ (.loc c i) = false := by
    cases c with
    | dyn n => simpa [Owns.has, eq_comm] using own
    | _ => rfl
  obtain ⟨m', e, t', keep, same⟩ := insert_ok t plot new own slot s
  exact wp_of_ok e (q m' t' (keep _ count) same)

end

/-! ### Where a new node can go -/

/- The node `b` has no child on side `d`. -/
def Free (m : Mem) (size b : Nat) (d : Side) : Prop := ∃ c u l r, node m size b = some (c, u, l, r) ∧ kids l r d = .null

theorem below_nil {m : Mem} {size f : Nat} {up x : Ptr} {k c : Nat} (h : below m size f up x = some ([], k, c)) : x = .null := by
  rcases below_cases h with ⟨e, _⟩ | ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, e, _⟩
  · exact e
  · simp at e

/- The first node has no left child, and the last one no right child. -/
theorem below_ends {m : Mem} {size : Nat} : ∀ {f : Nat} {up x : Ptr} {ns : List Nat} {k c : Nat},
    below m size f up x = some (ns, k, c) → (∀ b post, ns = b :: post → Free m size b .left) ∧
      (∀ pre b, ns = pre ++ [b] → Free m size b .right) := by
  intro f
  induction f with
  | zero =>
    intro up x ns k c h
    rcases below_cases h with ⟨_, rfl, _⟩ | ⟨g, _, _, _, _, _, _, _, _, hg, _⟩
    · exact ⟨fun b post e => (by cases e), fun pre b e => (by simp at e)⟩
    · cases hg
  | succ f ih =>
    intro up x ns k c h
    rcases below_cases h with ⟨_, rfl, _⟩ | ⟨g, t, l, r, ls, rs, kl, lc, rc, hg, rfl, hn, hl, hr, rfl, _, _⟩
    · exact ⟨fun b post e => (by cases e), fun pre b e => (by simp at e)⟩
    · cases hg
      refine ⟨fun b post e => ?_, fun pre b e => ?_⟩
      · cases ls with
        | nil =>
          cases e
          exact ⟨_, _, _, _, hn, below_nil hl⟩
        | cons a ls =>
          cases e
          exact (ih hl).1 _ _ rfl
      · rcases List.eq_nil_or_concat rs with rfl | ⟨rs', a, rfl⟩
        · obtain ⟨_, e⟩ := List.append_inj' e rfl
          cases e
          exact ⟨_, _, _, _, hn, below_nil hr⟩
        · rw [List.concat_eq_append, ← List.cons_append, ← List.append_assoc] at e
          obtain ⟨_, e⟩ := List.append_inj' e rfl
          cases e
          exact (ih hr).2 rs' _ (List.concat_eq_append ..)

/- Between two neighbours there is room for a node: below the first on the right or below the second on the left. -/
theorem below_gap {m : Mem} {size : Nat} : ∀ {f : Nat} {up x : Ptr} {ns : List Nat} {k c : Nat} {pre post : List Nat} {a b : Nat},
    below m size f up x = some (ns, k, c) → ns = pre ++ a :: b :: post → Free m size a .right ∨ Free m size b .left := by
  intro f
  induction f with
  | zero =>
    intro up x ns k c pre post a b h e
    rcases below_cases h with ⟨_, rfl, _⟩ | ⟨g, _, _, _, _, _, _, _, _, hg, _⟩
    · simp at e
    · cases hg
  | succ f ih =>
    intro up x ns k c pre post a b h e
    rcases below_cases h with ⟨_, rfl, _⟩ | ⟨g, t, l, r, ls, rs, kl, lc, rc, hg, rfl, hn, hl, hr, rfl, _, _⟩
    · simp at e
    · cases hg
      rcases List.append_eq_append_iff.mp e with ⟨as, _, e⟩ | ⟨bs, e', e⟩
      · cases as with
        | nil =>
          cases e
          exact .inr ((below_ends hr).1 _ _ rfl)
        | cons y as =>
          cases e
          exact ih hr rfl
      · match bs, e', e with
        | [], _, e =>
          cases e
          exact .inr ((below_ends hr).1 _ _ rfl)
        | [y], e', e =>
          cases e
          exact .inl ((below_ends hl).2 _ _ e')
        | y :: z :: bs, e', e =>
          cases e
          exact ih hl e'

section
variable {m : Mem} {size : Nat} {p : Ptr} {ns : List Nat}

theorem free_iff (h : nodes m size p = some ns) {b : Nat} (hb : b ∈ ns) (d : Side) :
    Free m (nodeSize size) b d ↔ pointer m (.loc (.dyn b) d.offset) = some .null := by
  obtain ⟨_, _, _, _, _, _, _, below, _⟩ := nodes_parts h
  obtain ⟨c, u, l, r, hn, _⟩ := below_links below b hb
  obtain ⟨_, _, up, kid⟩ := (node_holds (by unfold nodeSize; omega) hn).1
  have k : pointer m (.loc (.dyn b) d.offset) = some (kids l r d) := by
    have := kid d
    simpa [start, moved] using this
  rw [k]
  constructor
  · rintro ⟨_, _, _, _, hn', e⟩
    rw [hn] at hn'
    cases hn'
    rw [e]
  · exact fun e => ⟨_, _, _, _, hn, Option.some.inj e⟩

/-- A node without a child on one side is a place for a new one there: before it (left) or after it (right). -/
theorem slot_left {h : Ptr} {b : Nat} {l1 l2 : List Nat}
    (free : pointer m (.loc (.dyn b) 16) = some .null) : Slot m h true l1 (b :: l2) (start b) :=
  .inr (.inl ⟨rfl, b, l2, rfl, rfl, by simpa [start, moved] using free⟩)

@[inherit_doc slot_left]
theorem slot_right {h : Ptr} {b : Nat} {l1 l2 : List Nat}
    (free : pointer m (.loc (.dyn b) 24) = some .null) : Slot m h false (l1 ++ [b]) l2 (start b) :=
  .inl ⟨rfl, l1, b, rfl, rfl, by simpa [start, moved] using free⟩

/-- An empty container takes the new node below its header. -/
theorem slot_empty {h : Ptr} : Slot m h true [] [] h := .inr (.inr ⟨rfl, rfl, rfl, rfl⟩)

/-- `begin()` has no left child, and the last node no right one. -/
theorem first_free (h : nodes m size p = some ns) {b : Nat} {l2 : List Nat} (e : ns = b :: l2) :
    pointer m (.loc (.dyn b) 16) = some .null := by
  obtain ⟨_, _, _, _, _, _, _, below, _⟩ := nodes_parts h
  exact (free_iff h (by simp [e]) .left).mp ((below_ends below).1 _ _ e)

@[inherit_doc first_free]
theorem last_free (h : nodes m size p = some ns) {b : Nat} {l1 : List Nat} (e : ns = l1 ++ [b]) :
    pointer m (.loc (.dyn b) 24) = some .null := by
  obtain ⟨_, _, _, _, _, _, _, below, _⟩ := nodes_parts h
  exact (free_iff h (by simp [e]) .right).mp ((below_ends below).2 _ _ e)

/-- For an insertion with a hint: one of two neighbours has a free side towards the other. -/
theorem gap_free (h : nodes m size p = some ns) {a b : Nat} {l1 l2 : List Nat} (e : ns = l1 ++ a :: b :: l2) :
    pointer m (.loc (.dyn a) 24) = some .null ∨ pointer m (.loc (.dyn b) 16) = some .null := by
  obtain ⟨_, _, _, _, _, _, _, below, _⟩ := nodes_parts h
  exact (below_gap below e).imp (free_iff h (by simp [e]) .right).mp (free_iff h (by simp [e]) .left).mp

end

/-! ### Part of the tree -/

/-- Freeing one part leaves the other as it is. -/
theorem Sub.keep {P : BlockId → Int → Prop} {m m' : Mem} {size : Nat} {x : Ptr} {ns : List Nat} (h : Sub m size x ns)
    (s : CxxProof.Same P m m') (links : ∀ b ∈ ns, ∀ j : Int, 0 ≤ j → j < 32 → P (.dyn b) j) : Sub m' size x ns := by
  obtain ⟨f, up, k, c, h⟩ := h
  refine ⟨f, up, k, c, below_same h fun b hm => ?_⟩
  obtain ⟨_, _, _, _, hn, _⟩ := below_links h b hm
  exact node_keep s hn (links b hm)

end CxxMaps
