import CxxProof.Memory

/-!
Storage that exists before the function runs: constants with known contents, and variables.
-/

namespace CxxProof
open CxxModel

variable {m : Mem} {b : BlockId} {A n : Nat}

/-- A constant whose contents the model lists. `h` comes from the assumption about the constants. -/
theorem blk_ofNats {l : List Nat} (h : m.block? b = some (Block.ofNats A l))
    (hn : l.length = n := by decide +kernel) : Blk m b .const A n :=
  ⟨_, h, rfl, rfl, rfl, by simpa [Block.ofNats] using hn⟩

/-- The bytes of such a constant, to read a certain one. -/
theorem has_ofNats {l : List Nat} (h : m.block? b = some (Block.ofNats A l)) :
    Has m b 0 (l.map fun v => if v < 256 then .val (BitVec.ofNat 8 v) else .undef) := by
  refine ⟨fun _ => old_of h, fun i hi => ?_⟩
  rw [byteAt_of h (by omega), Int.zero_add, Int.toNat_natCast]
  simp [Block.ofNats, Array.getD_eq_getD_getElem?]

/-- Such a constant has only numbers, to read one at an index that is not known. -/
theorem nums_ofNats {l : List Nat} (h : m.block? b = some (Block.ofNats A l))
    (hl : l.all (· < 256) = true := by decide +kernel) (hn : l.length = n := by decide +kernel) :
    Nums m b 0 n := by
  have := (has_ofNats h).nums_of fun x hx => by
    obtain ⟨v, hv, rfl⟩ := List.mem_map.mp hx
    have := List.all_eq_true.mp hl v hv
    exact ⟨_, ite_eq_left (by simpa using this)⟩
  exact this.at rfl (by simp [hn])

/-- A constant that holds addresses, such as a table of virtual functions. -/
theorem blk_ofParts {ps : List Part} (h : m.block? b = some (Block.ofParts A ps))
    (hn : (ps.flatMap Part.data).length = n := by decide +kernel) : Blk m b .const A n :=
  ⟨_, h, rfl, rfl, rfl, by simpa [Block.ofParts] using hn⟩

/-- The bytes of such a constant. `Has.part` takes one address out of it. -/
theorem has_ofParts {ps : List Part} (h : m.block? b = some (Block.ofParts A ps)) :
    Has m b 0 (ps.flatMap Part.data) := by
  refine ⟨fun _ => old_of h, fun i hi => ?_⟩
  rw [byteAt_of h (by omega), Int.zero_add, Int.toNat_natCast]
  simp [Block.ofParts, Array.getD_eq_getD_getElem?]

/-- A variable that exists for the whole run. `h` is `m.hasState state = true`, and the result fits
`Blk m (.glob name) .global align size`. -/
theorem blk_state {st : List Storage} {x : Storage} (h : m.hasState st = true)
    (hx : x ∈ st := by simp) : Blk m (.glob x.name) x.kind x.align x.size := by
  obtain ⟨bl, h1, h2, h3, h4, h5⟩ := Storage.present_iff.mp (List.all_eq_true.mp h x hx)
  exact ⟨bl, h1, h2, h3, h4, h5⟩

end CxxProof
