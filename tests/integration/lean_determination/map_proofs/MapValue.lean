import CxxProof
import AppsecReviewProof.Maps
import AppsecReviewProof.end_cdb270a1_1
import AppsecReviewProof.find_f12c709e_1
import AppsecReviewProof.operator_e36af8d6_1
import AppsecReviewProof.operator_ec18d4ab_1
import Model.src_t_cpp.value_f71fccfd

/-!
`value` in `test_map_lemmas_lean.py` finds a key, compares the result with `end()` and reads the value next to the key.

Everything about `find`, `end`, `==` and `->` comes from lemmas that `map_lemmas/shapes.py` writes for the model.
-/
namespace Value
open CxxModel CxxProof CxxMaps Model.src_t_cpp

variable {m : Mem} {c : BlockId} {i : Int} {ns : List Nat}

theorem value_ok {k : BitVec 64} (h : nodes m 16 (.loc c i) = some ns) (vals : ∀ b ∈ ns, Nums m (.dyn b) 32 16) :
    wp (value_f71fccfd.run (ns.length + 1) (.loc c i) k) (fun _ m' => Quiet m m') {} m := by
  have keys : ∀ b ∈ ns, Number 8 m (.dyn b) 32 := fun b hb =>
    ⟨_, _, _, node_block h hb, by decide, by decide, (vals b hb).sub (by cxx_side) (by cxx_side)⟩
  unfold value_f71fccfd.run
  rw [wp_withFrame]
  cxx_step wp_alloca with r1 m1 e1 b1 s1
  cxx_step wp_alloca with r2 m2 e2 b2 s2
  cxx_keep s2 at b1
  cxx_step wp_alloca with r3 m3 e3 b3 s3
  cxx_keep s3 at b1 b2
  cxx_step wp_storeInt b1 with m4 v1 s4
  cxx_keep s4 at b1 b2 b3
  cxx_step wp_lifetimeStart b2.local with m5 b2 s5
  cxx_keep s5 at b1 b3 v1
  have q : Quiet m m5 := quiet_then (quiet_then (quiet_then (quiet_then s1 s2) s3) s4) s5
  cxx_step Lemmas.find_f12c709e_1.find (nodes_quiet h q) (fun b hb => (keys b hb).quiet q)
    ⟨_, _, _, b1, by decide, by decide, v1.nums⟩ (Nat.lt_succ_self _) with o m6 ho s6
  cxx_keep s6 at b2 b3
  cxx_step wp_storePtr b2 with m7 v2 s7
  cxx_keep s7 at b2 b3
  cxx_step wp_lifetimeStart b3.local with m8 b3 s8
  cxx_keep s8 at b2 v2
  have q : Quiet m m8 := quiet_then (quiet_then (quiet_then q s6) s7) s8
  cxx_step Lemmas.end_cdb270a1_1.map_end (nodes_quiet h q) with m9 s9
  cxx_keep s9 at b2 b3 v2
  cxx_step wp_storePtr b3 with m10 v3 s10
  cxx_keep s10 at b2 b3 v2
  have q : Quiet m m10 := quiet_then (quiet_then q s9) s10
  have done : ∀ {m' w}, Quiet m m' → Blk m' r2 .stack 8 8 → Blk m' r3 .stack 8 8 → wp (value_f71fccfd.at_cond_end (.loc r3 0) (.loc r2 0) w)
      (fun _ m' => Quiet m (m'.popFrame m.dyn.size)) (Ends.pop {} m.dyn.size) m' := by
    intro m' w q b2 b3
    unfold value_f71fccfd.at_cond_end
    cxx_step wp_lifetimeEnd b3.local with m11 _ s11
    cxx_keep s11 at b2
    cxx_step wp_lifetimeEnd b2.local with m12 _ s12
    have q : Quiet m m12 := quiet_then (quiet_then q s11) s12
    exact q.pop
  cxx_step Lemmas.operator_e36af8d6_1.equal (o' := none) (nodes_quiet h q) ho nofun b2 b3 v2 v3
  refine wp_if (fun _ => done q b2 b3) fun e => ?_
  cases o with
  | none => exact absurd rfl e
  | some b =>
    cxx_step Lemmas.operator_ec18d4ab_1.entry (nodes_quiet h q) (ho b rfl) b2 v2 with m11 s11
    cxx_keep s11 at b2 b3
    have q : Quiet m m11 := quiet_then q s11
    have hn : Blk m11 (.dyn b) .new 16 48 := node_block (nodes_quiet h q) (ho b rfl)
    cxx_step wp_ptrIndex
    cxx_step wp_loadNum hn ((vals b (ho b rfl)).same q) with w _
    exact done q b2 b3

end Value