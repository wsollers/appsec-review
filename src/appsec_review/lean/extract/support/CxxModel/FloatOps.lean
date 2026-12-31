import CxxModel.Core
/-!
# CxxModel.FloatOps

Floating-point operations that touch memory or that LLVM leaves undefined for some values.
-/

namespace CxxModel

/-- The stored bytes of a NaN whose bits are open. Only a load of the same type gives it back. -/
def nanBytes (n : Nat) : List Byte := (List.range n).map (.nan n)

def fpBytes (n : Nat) : Fp (8 * n) → List Byte
  | .bits b => leBytes n b
  | .nan => nanBytes n

def decodeFp (n : Nat) (bs : List Byte) : Except Mem.Fault (Fp (8 * n)) :=
  if bs == nanBytes n then .ok .nan
  else match leNat bs with
    | .ok v => .ok (.bits (BitVec.ofNat (8 * n) v))
    | .error e => .error e

/-- Load an `n`-byte floating-point value. -/
def loadFp (n : Nat) (p : Ptr) (al : Nat) (s : Site) : M (Fp (8 * n)) := do
  let bs ← readBytes p n al s
  liftFault (decodeFp n bs) s

def storeFp (n : Nat) (p : Ptr) (v : Fp (8 * n)) (al : Nat) (s : Site) : M Unit :=
  writeBytes p al (fpBytes n v) s

/-- `bitcast` to an integer. -/
def fpBits (x : Fp w) (s : Site) : M (BitVec w) :=
  match x with
  | .bits b => pure b
  | .nan => M.stuck "bits of a NaN that an operation produced" s

/-- `fptosi`: a NaN, an infinity or a value that does not fit has no result. -/
def fpToSigned (n : Nat) (x : Fp w) (s : Site) : M (BitVec n) :=
  match x.trunc with
  | some i =>
    if -(2 ^ (n - 1) : Int) ≤ i ∧ i < 2 ^ (n - 1) then pure (BitVec.ofInt n i) else M.ub .floatCast s
  | none => M.ub .floatCast s

/-- `fptoui`. A value between -1 and 0 converts to 0. -/
def fpToUnsigned (n : Nat) (x : Fp w) (s : Site) : M (BitVec n) :=
  match x.trunc with
  | some i => if 0 ≤ i ∧ i < 2 ^ n then pure (BitVec.ofInt n i) else M.ub .floatCast s
  | none => M.ub .floatCast s

/-- `llvm.fmuladd`: the compiler may round the product or not. Only a result that does not depend on
its choice is inside the model. -/
def fpMulAdd (x y z : Fp w) (s : Site) : M (Fp w) :=
  let r := Fp.fma x y z
  if r = (x.mul y).add z then pure r else M.stuck "multiply-add whose result depends on fusing" s

/-! ## Facts used by proofs -/

/-- A conversion succeeds between two values whose integer parts fit. -/
theorem fpToSigned_eq {lo x hi : Fp w} (h1 : lo.le x) (h2 : x.le hi) (hlo : lo.trunc = some i) (hhi : hi.trunc = some j)
    (hi' : -(2 ^ (n - 1) : Int) ≤ i) (hj : j < (2 ^ (n - 1) : Int)) (s : Site) :
    ∃ k, x.trunc = some k ∧ i ≤ k ∧ k ≤ j ∧ fpToSigned n x s = pure (BitVec.ofInt n k) := by
  obtain ⟨k, hk, h3, h4⟩ := Fp.trunc_between h1 h2 hlo hhi
  exact ⟨k, hk, h3, h4, by simp only [fpToSigned, hk]; rw [ite_eq_left ⟨by omega, by omega⟩]⟩

theorem fpToUnsigned_eq {lo x hi : Fp w} (h1 : lo.le x) (h2 : x.le hi) (hlo : lo.trunc = some i) (hhi : hi.trunc = some j)
    (hi' : 0 ≤ i) (hj : j < (2 ^ n : Int)) (s : Site) :
    ∃ k, x.trunc = some k ∧ i ≤ k ∧ k ≤ j ∧ fpToUnsigned n x s = pure (BitVec.ofInt n k) := by
  obtain ⟨k, hk, h3, h4⟩ := Fp.trunc_between h1 h2 hlo hhi
  exact ⟨k, hk, h3, h4, by simp only [fpToUnsigned, hk]; rw [ite_eq_left ⟨by omega, by omega⟩]⟩

end CxxModel
