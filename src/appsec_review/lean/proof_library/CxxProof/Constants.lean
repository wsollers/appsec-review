import CxxProof.Memory

/-!
Storage that exists before the function runs: constants with known contents, and variables.
-/

namespace CxxProof
open CxxModel

variable {m : Mem} {b : BlockId} {A n : Nat}

/-- A constant that the model lists, as numbers or, with addresses in it, as parts. `h` comes from the
assumption about the constants. -/
theorem blk_ofNats {l : List Nat} (h : m.block? b = some (Block.ofNats A l))
    (hn : l.length = n := by decide +kernel) : Blk m b .const A n :=
  ⟨_, h, rfl, rfl, rfl, by simpa [Block.ofNats] using hn⟩

/-- Its bytes. `Has.part` takes an address out of `has_ofParts`. -/
theorem has_ofNats {l : List Nat} (h : m.block? b = some (Block.ofNats A l)) :
    Has m b 0 (l.map fun v => if v < 256 then .val (BitVec.ofNat 8 v) else .undef) := by
  refine ⟨fun _ => old_of h, fun i hi => ?_⟩
  rw [byteAt_of h (by omega), Int.zero_add, Int.toNat_natCast]
  simp [Block.ofNats, Array.getD_eq_getD_getElem?]

/-- It has only numbers, to read one at an unknown index. -/
theorem nums_ofNats {l : List Nat} (h : m.block? b = some (Block.ofNats A l))
    (hl : l.all (· < 256) = true := by decide +kernel) (hn : l.length = n := by decide +kernel) :
    Nums m b 0 n := by
  have := (has_ofNats h).nums_of fun x hx => by
    obtain ⟨v, hv, rfl⟩ := List.mem_map.mp hx
    have := List.all_eq_true.mp hl v hv
    exact ⟨_, ite_eq_left (by simpa using this)⟩
  exact this.at rfl (by simp [hn])

@[inherit_doc blk_ofNats]
theorem blk_ofParts {ps : List Part} (h : m.block? b = some (Block.ofParts A ps))
    (hn : (ps.flatMap Part.data).length = n := by decide +kernel) : Blk m b .const A n :=
  ⟨_, h, rfl, rfl, rfl, by simpa [Block.ofParts] using hn⟩

@[inherit_doc has_ofNats]
theorem has_ofParts {ps : List Part} (h : m.block? b = some (Block.ofParts A ps)) :
    Has m b 0 (ps.flatMap Part.data) := by
  refine ⟨fun _ => old_of h, fun i hi => ?_⟩
  rw [byteAt_of h (by omega), Int.zero_add, Int.toNat_natCast]
  simp [Block.ofParts, Array.getD_eq_getD_getElem?]

/-- A variable that exists for the whole run, from `m.hasState state = true`. Fits `Blk m (.glob name) .global
align size`. -/
theorem blk_state {st : List Storage} {x : Storage} (h : m.hasState st = true)
    (hx : x ∈ st := by simp) : Blk m (.glob x.name) x.kind x.align x.size := by
  obtain ⟨bl, h1, h2, h3, h4, h5⟩ := Storage.present_iff.mp (List.all_eq_true.mp h x hx)
  exact ⟨bl, h1, h2, h3, h4, h5⟩

end CxxProof
