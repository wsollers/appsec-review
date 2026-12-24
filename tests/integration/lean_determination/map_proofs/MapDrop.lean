import CxxProof
import AppsecReviewProof.Maps
import AppsecReviewProof.end_2c812838_1
import AppsecReviewProof.erase_176c9331_1
import AppsecReviewProof.find_7deba2c8_1
import AppsecReviewProof.operator_edb7ed7b_1
import Model.src_t_cpp.drop_9d029622

/-!
`drop` in `test_map_lemmas_lean.py` erases the entry that `find` returned. The map is valid afterwards.

Everything about `find`, `end`, `!=` and `erase` comes from lemmas that `map_lemmas/shapes.py` writes for the model.
-/
namespace Drop
open CxxModel CxxProof CxxMaps Model.src_t_cpp

variable {m : Mem} {c : BlockId} {i : Int} {ns : List Nat} {k : BitVec 64}

theorem drop_ok (h : nodes m 16 (.loc c i) = some ns) (vals : ∀ b ∈ ns, Nums m (.dyn b) 32 16) :
    wp (drop_9d029622.run (ns.length + 1) (.loc c i) k) (fun _ m' => ∃ ns', nodes m' 16 (.loc c i) = some ns' ∧
      (ns' = ns ∨ ∃ l1 b l2, ns = l1 ++ b :: l2 ∧ ns' = l1 ++ l2)) {} m := by
  obtain ⟨_, _, _, _, _, e, hc, _⟩ := map_block h
  cases e
  have lc := hc.rank
  have keys : ∀ b ∈ ns, Number 8 m (.dyn b) 32 := fun b hb =>
    ⟨_, _, _, node_block h hb, by decide, by decide, (vals b hb).sub (by cxx_side) (by cxx_side)⟩
  unfold drop_9d029622.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_step wp_alloca with r2 m2 e2 b2 s2
  cxx_keep s2 at b1
  cxx_step wp_alloca with r3 m3 e3 b3 s3
  cxx_keep s3 at b1 b2
  cxx_step wp_alloca with r4 m4 e4 b4 s4
  cxx_keep s4 at b1 b2 b3
  cxx_step wp_alloca with r5 m5 e5 b5 s5
  cxx_keep s5 at b1 b2 b3 b4
  cxx_step wp_storeInt b1 with m6 v1 s6
  cxx_keep s6 at b1 b2 b3 b4 b5
  cxx_step wp_lifetimeStart b2.local with m7 b2 s7
  cxx_keep s7 at b1 b3 b4 b5 v1
  have q : Quiet m m7 := quiet_then (quiet_then (quiet_then (quiet_then (quiet_then (quiet_then s1 s2) s3) s4) s5) s6) s7
  cxx_step Lemmas.find_7deba2c8_1.find (nodes_quiet h q) (fun b hb => (keys b hb).quiet q)
    ⟨_, _, _, b1, by decide, by decide, v1.nums⟩ (Nat.lt_succ_self _) with o m8 ho s8
  cxx_keep s8 at b2 b3 b4 b5
  cxx_step wp_storePtr b2 with m9 v2 s9
  cxx_keep s9 at b2 b3 b4 b5
  cxx_step wp_lifetimeStart b3.local with m10 b3 s10
  cxx_keep s10 at b2 b4 b5 v2
  have q : Quiet m m10 := quiet_then (quiet_then (quiet_then q s8) s9) s10
  cxx_step Lemmas.end_2c812838_1.map_end (nodes_quiet h q) with m11 s11
  cxx_keep s11 at b2 b3 b4 b5 v2
  cxx_step wp_storePtr b3 with m12 v3 s12
  cxx_keep s12 at b2 b3 b4 b5 v2
  have q : Quiet m m12 := quiet_then (quiet_then q s11) s12
  cxx_step Lemmas.operator_edb7ed7b_1.differ (o' := none) (nodes_quiet h q) ho nofun b2 b3 v2 v3
  cxx_step wp_lifetimeEnd b3.local with m13 _ s13
  cxx_keep s13 at b2 b4 b5 v2
  have q : Quiet m m13 := quiet_then q s13
  have old : ∀ a ∈ ns, a < m.dyn.size := fun a ha => by have := (node_block h ha).rank; simp only [rank] at this; omega
  have fin : ∀ {m' : Mem} {ns' : List Nat}, nodes m' 16 (.loc c i) = some ns' → (∀ a ∈ ns', a ∈ ns) →
      (ns' = ns ∨ ∃ l1 b l2, ns = l1 ++ b :: l2 ∧ ns' = l1 ++ l2) → Blk m' r2 .stack 8 8 →
      wp (drop_9d029622.at_if_end (.loc r2 0)) (fun _ m' => ∃ ns', nodes (m'.popFrame m.dyn.size) 16 (.loc c i) = some ns' ∧
        (ns' = ns ∨ ∃ l1 b l2, ns = l1 ++ b :: l2 ∧ ns' = l1 ++ l2)) (Ends.pop {} m.dyn.size) m' := by
    intro m' ns' h' few e b2
    unfold drop_9d029622.at_if_end
    cxx_step wp_lifetimeEnd b2.local with n1 _ s1
    exact ⟨ns', nodes_pop (nodes_keep h' s1 (fun d j hd _ _ _ => by cases hd; exact ne_of_rank (by omega))
      fun a ha _ _ _ => ne_of_rank (by have := old a (few a ha); have : rank (.dyn a) = a := rfl; omega)), e⟩
  refine wp_if (fun e => ?_) fun _ => fin (nodes_quiet h q) (fun _ ha => ha) (.inl rfl) b2
  cases o with
  | none => cases e
  | some b =>
    cxx_step wp_memcpy b4 b2 with m14 c14 s14
    have v4 := c14.has v2 (by rw [length_ptrBytes]; decide)
    cxx_keep s14 at b2 b4 b5
    cxx_step wp_loadPtr b4 v4
    have q : Quiet m m14 := quiet_then q s14
    obtain ⟨l1, l2, rfl⟩ := List.append_of_mem (ho b rfl)
    cxx_step Lemmas.erase_176c9331_1.erase (own := []) (nodes_quiet h q) Lemmas.erase_176c9331_1.ends nofun with m15 h15 s15
    have s15 := kept_newer (own := []) h (List.mem_append_right _ (.head _)) nofun s15
    cxx_keep s15 at b2 b5
    cxx_step wp_storePtr b5 with m16 _ s16
    cxx_keep s16 at b2
    have few : ∀ a ∈ l1 ++ l2, a ∈ l1 ++ b :: l2 := fun a ha => by grind
    exact fin (nodes_keep h15 s16 (fun d j hd _ _ _ => by cases hd; exact .inl (ne_of_rank (by omega)))
      fun a ha _ _ _ => .inl (ne_of_rank (by have := old a (few a ha); have : rank (.dyn a) = a := rfl; omega))) few (.inr ⟨l1, b, l2, rfl, rfl⟩) b2

end Drop