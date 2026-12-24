import AppsecReviewProof.Maps.TakeOut
import AppsecReviewProof.Maps.Use
import CxxProof.Calls
/-!
Taking an entry out of a `std::map`, for the function `_M_erase_aux`: `wp_erase` for `_Rb_tree_rebalance_for_erase`, then the
destructor of the value, `wp_erased_delete` for the node's memory, `wp_erased_count` for reading the old count and `wp_set_count`
with `Erased.tree` for writing the new one.
-/

namespace CxxMaps
open CxxModel CxxObjects
open CxxProof (wp wp_of_ok Ends Blk)
open scoped CxxProof
open StdTree (Side)

/- `_Rb_tree_rebalance_for_erase` takes the node in block `a` out of a valid map. The count is still to be lowered, which is what
the caller does. -/
theorem erase_ok {m : Mem} {size : Nat} {p : Ptr} {l1 l2 : List Nat} {a : Nat} (t : Tree m size p (l1 ++ a :: l2)) (s : Site) :
    ∃ m', StdTree.rebalanceForErase (start a) (moved p 8) s m = .ok (start a) m' ∧ Tree m' size p (l1 ++ l2) ∧
      (∀ n, number m (moved p 40) 8 = some n → number m' (moved p 40) 8 = some n) ∧
      CxxProof.Same (around (moved p 8 :: (l1 ++ a :: l2).map start)) m m' := by
  have hs : 32 ≤ nodeSize size := by unfold nodeSize; omega
  have hr : readable m p 48 = true := by
    have h := t.space
    simp only [room, writable, Bool.and_eq_true] at h
    exact h.1.1
  obtain ⟨b0, i0, x0, hp, _, _, _, hi0, _⟩ := readable_block hr
  have hh : moved p 8 = .loc b0 (i0 + 8) := by rw [hp]; rfl
  have perm : List.Perm (l1 ++ a :: l2) (a :: (l1 ++ l2)) := List.perm_middle
  have olds : ∀ z ∈ l1 ++ l2, z ∈ l1 ++ a :: l2 := fun z hz => perm.mem_iff.2 (List.mem_cons_of_mem _ hz)
  have once := (List.nodup_cons.1 (perm.nodup_iff.1 t.once)).2
  have off : ∀ z ∈ l1 ++ a :: l2, b0 ≠ .dyn z := fun z hz => apart_block t.own hz hp
  have E : Env (moved p 8) (moved p 8 :: (l1 ++ a :: l2).map start) (l1 ++ a :: l2) := by
    refine ⟨t.once, ?_, fun z e => ?_, List.mem_cons_self .., fun z hz => List.mem_cons_of_mem _ (List.mem_map_of_mem hz)⟩
    · rw [hh]
      exact fun e => nomatch e
    · rw [hh] at e
      injection e with _ e
      omega
  generalize hcs : moved p 8 :: (l1 ++ a :: l2).map start = cs at E ⊢
  have ofcs : ∀ x ∈ cs, x = moved p 8 ∨ ∃ z ∈ l1 ++ a :: l2, x = start z := fun x hx => by
    rw [← hcs] at hx
    rcases List.mem_cons.1 hx with e | h
    · exact .inl e
    · obtain ⟨z, hz, e⟩ := List.mem_map.1 h
      exact .inr ⟨z, hz, e.symm⟩
  have far : ∀ x ∈ cs, ∀ y ∈ cs, x ≠ y → ∀ c i j, x = .loc c i → y ≠ .loc c j := by
    intro x hx y hy ne c i j ex ey
    rcases ofcs x hx with e1 | ⟨z1, h1, e1⟩ <;> rcases ofcs y hy with e2 | ⟨z2, h2, e2⟩
    · exact ne (e1.trans e2.symm)
    · have a := (hh.symm.trans e1.symm).trans ex
      have b' := e2.symm.trans ey
      injection a with a _
      injection b' with b' _
      exact off z2 h2 (a.trans b'.symm)
    · have a := (hh.symm.trans e2.symm).trans ey
      have b' := e1.symm.trans ex
      injection a with a _
      injection b' with b' _
      exact off z1 h1 (a.trans b'.symm)
    · have a := e1.symm.trans ex
      have b' := e2.symm.trans ey
      injection a with a _
      injection b' with b' _
      have e := a.trans b'.symm
      injection e with e
      exact ne (by rw [e1, e2, e])
  obtain ⟨root, k, head, tree⟩ := t.cells
  have vh := head.look
  have nodes_at : ∀ z ∈ l1 ++ a :: l2, ∃ c u l r, node m (nodeSize size) z = some (c, u, l, r) := fun z hz => by
    obtain ⟨_, _, _, h⟩ := t.root
    obtain ⟨c, u, l, r, hn, _⟩ := below_links h z hz
    exact ⟨c, u, l, r, hn⟩
  have sees : Sees m cs (look m) := by
    refine ⟨fun x hx => ?_, far⟩
    rcases ofcs x hx with e1 | ⟨z, hz, e1⟩
    · rw [e1, vh]
      exact head
    · obtain ⟨_, _, _, _, hn⟩ := nodes_at z hz
      have h := (node_holds hs hn).1
      rw [e1, h.look]
      exact h
  have shape : Rooted (look m) (moved p 8) (l1 ++ a :: l2) := by
    refine ⟨⟨k, ?_⟩, by rw [vh]; rfl, by rw [vh]; rfl, by rw [vh]⟩
    rw [vh]
    exact tree
  obtain ⟨_, m2, W, e2, sees2, same, rfl, done⟩ := Runs.erase E shape s m sees
  have before_all : ∀ c, around cs c (-1) := by
    intro c x hx i e
    left
    rcases ofcs x hx with e1 | ⟨z, _, e1⟩
    · have e := (hh.symm.trans e1.symm).trans e
      injection e with _ e
      omega
    · have e := e1.symm.trans e
      injection e with _ e
      omega
  have plots : ∀ z ∈ l1 ++ l2, Plot m2 (nodeSize size) z := fun z hz => by
    obtain ⟨_, _, _, _, hn⟩ := nodes_at z (olds z hz)
    exact Plot.same (node_live hn) same (before_all _)
  have top := sees2.holds _ E.header
  obtain ⟨k', full⟩ := done.tree
  refine ⟨m2, e2, ⟨?_, ⟨(W (moved p 8)).up, k', ?_, ?_⟩, ?_, ?_, ?_, once, ?_⟩, ?_, same⟩
  · have h := top.dark
    rw [moved_moved, done.dark] at h
    exact h
  · have h := top.up
    rw [moved_moved] at h
    exact h
  · refine tree_below full (fun z hz => holds_node (sees2.holds _ (E.node z (olds z hz))) (plots z hz)) _
      (short _ _ once fun z hz => ?_)
    obtain ⟨_, h, _⟩ := plots z hz
    exact (Array.getElem?_eq_some_iff.1 h).1
  · have h := top.kid .left
    rw [moved_moved, done.first] at h
    exact h
  · have h := top.kid .right
    rw [moved_moved, done.last] at h
    exact h
  · exact room_shape same (fun c _ _ => ⟨_, before_all c⟩) t.space
  · rw [hp]
    cases b0 with
    | dyn n =>
      have h : n ∉ l1 ++ l2 := fun h => off n (olds n h) rfl
      simpa [Owns.has] using h
    | _ => rfl
  · refine fun n h => number_keep same (fun c i e j h1 h2 x hx i' e' => ?_) (by decide) h
    have e3 : (.loc b0 (i0 + 40) : Ptr) = .loc c i := by
      rw [hp] at e
      exact e
    injection e3 with e3 e4
    rcases ofcs x hx with e1 | ⟨z, hz, e1⟩
    · have e' := (hh.symm.trans e1.symm).trans e'
      injection e' with _ e'
      omega
    · have e' := e1.symm.trans e'
      injection e' with e' _
      exact absurd (e3.trans e'.symm) (off z hz)

/-- A container that the node `a` was taken out of. Only its count still includes the node. -/
structure Erased (m : Mem) (size : Nat) (c : BlockId) (i : Int) (a : Nat) (ns : List Nat) : Prop where
  tree : Tree m size (.loc c i) ns
  count : number m (.loc c (i + 40)) 8 = some (ns.length + 1)
  gone : a ∉ ns
  own : c ≠ .dyn a

section
variable {m m' : Mem} {size a : Nat} {c : BlockId} {i o : Int} {ns l1 l2 : List Nat} {s : Site} {E : Ends}

/-- `_Rb_tree_rebalance_for_erase` takes the entry in node `a` out. The node's memory and the bytes of the entry stay. -/
theorem wp_erase {Q : Ptr → Mem → Prop} (h : nodes m size (.loc c i) = some (l1 ++ a :: l2))
    (q : ∀ m', Erased m' size c i a (l1 ++ l2) → Blk m' (.dyn a) .new 16 (nodeSize size) →
      CxxProof.Same (around (.loc c (i + 8) :: (l1 ++ a :: l2).map start)) m m' → Q (start a) m')
    (e : o = i + 8 := by cxx_side) : wp (StdTree.rebalanceForErase (start a) (.loc c o) s) Q E m := by
  subst e
  obtain ⟨t, count⟩ := nodes_iff.mp h
  have ha : a ∈ l1 ++ a :: l2 := by simp
  have perm : List.Perm (l1 ++ a :: l2) (a :: (l1 ++ l2)) := List.perm_middle
  have len : (l1 ++ a :: l2).length = (l1 ++ l2).length + 1 := by simp only [List.length_append, List.length_cons]; omega
  obtain ⟨m', e, t', keep, same⟩ := erase_ok t s
  refine wp_of_ok e (q m' ⟨t', ?_, (List.nodup_cons.1 (perm.nodup_iff.1 t.once)).1, apart_block t.own ha rfl⟩ ?_ same)
  · rw [← len]
    exact keep _ count
  · refine (node_block h ha).same_at same (i := -1) fun x hx j e => .inl ?_
    rcases List.mem_cons.1 hx with rfl | hx
    · injection e with e
      exact absurd e (apart_block t.own ha rfl)
    · obtain ⟨b, _, rfl⟩ := List.mem_map.1 hx
      injection e with _ e
      omega

/-- What a later step has to leave alone: the header with the count and the links of the remaining nodes. -/
theorem Erased.keep {P : BlockId → Int → Prop} (h : Erased m size c i a ns) (s : CxxProof.Same P m m')
    (own : ∀ j, i ≤ j → j < i + 48 → P c j) (links : ∀ b ∈ ns, ∀ j : Int, 0 ≤ j → j < 32 → P (.dyn b) j) :
    Erased m' size c i a ns := by
  refine ⟨h.tree.keep s (fun b k e j h1 h2 => ?_) links, number_keep s (fun b k e j h1 h2 => ?_) (by decide) h.count, h.gone, h.own⟩
  · injection e with e1 e2
    subst e1 e2
    exact own j h1 (by omega)
  · injection e with e1 e2
    subst e1 e2
    exact own j (by omega) (by omega)

/-- After a step that changed nothing that was there. -/
theorem Erased.quiet (h : Erased m size c i a ns) (s : CxxProof.Quiet m m') : Erased m' size c i a ns :=
  h.keep s (fun _ _ _ => trivial) fun _ _ _ _ _ => trivial

theorem Erased.few (h : Erased m size c i a ns) : ns.length + 1 < 2 ^ 64 := number_few h.count

/-- `hv` of `wp_set_count h.tree`, for the count of `wp_erased_count` lowered by one. -/
theorem Erased.lowered (h : Erased m size c i a ns) :
    (BitVec.ofNat 64 (ns.length + 1) + 0xffffffffffffffff#64).toNat = ns.length := by
  have few := h.few
  rw [BitVec.toNat_add, BitVec.toNat_ofNat, BitVec.toNat_ofNat, Nat.mod_eq_of_lt few]
  omega

/-- Releases the memory of the node. -/
theorem wp_erased_delete {n : Nat} {Q : Unit → Mem → Prop} (h : Erased m size c i a ns) (hb : Blk m (.dyn a) .new 16 n)
    (q : ∀ m', Erased m' size c i a ns → CxxProof.Same (fun b _ => b ≠ .dyn a) m m' → Q () m') (e : o = 0 := by cxx_side) :
    wp (Libc.opDelete .new (.loc (.dyn a) o) s) Q E m :=
  CxxProof.wp_opDelete hb (fun m' s => q m' (h.keep s (fun _ _ _ => h.own) fun b hb _ _ _ e => by
    injection e with e
    exact h.gone (e ▸ hb)) s) e (.inr (.inl rfl))

@[inherit_doc wp_erased_delete]
theorem wp_erased_deleteSized {n : Nat} {N : BitVec 64} {Q : Unit → Mem → Prop} (h : Erased m size c i a ns)
    (hb : Blk m (.dyn a) .new 16 n)
    (q : ∀ m', Erased m' size c i a ns → CxxProof.Same (fun b _ => b ≠ .dyn a) m m' → Q () m') (e : o = 0 := by cxx_side)
    (hn : N.toNat = n := by cxx_side) : wp (Libc.opDeleteSized .new (.loc (.dyn a) o) N s) Q E m :=
  CxxProof.wp_opDeleteSized hb (fun m' s => q m' (h.keep s (fun _ _ _ => h.own) fun b hb _ _ _ e => by
    injection e with e
    exact h.gone (e ▸ hb)) s) e hn (.inr (.inl rfl))

/-- The count before it is lowered. Write the new one with `wp_set_count h.tree _ h.lowered`. -/
theorem wp_erased_count {Q : BitVec (8 * 8) → Mem → Prop} (h : Erased m size c i a ns) (q : Q (BitVec.ofNat 64 (ns.length + 1)) m)
    (e : o = i + 40 := by cxx_side) : wp (loadInt 8 (.loc c o) 8 s) Q E m := by
  subst e
  refine wp_number h.count ?_ q
  have h := h.tree.space
  simp only [room, Bool.and_eq_true] at h
  exact aligned_moved h.2 (by decide : (40 : Int) % 8 = 0)

end

end CxxMaps
