import CxxModel.Core
/-!
# CxxModel.Held

Small structures that travel in a register although some of their bytes belong to no member. C++
does not promise that a copy keeps those bytes, so they count as never set once the structure is in
a register. A member that was never set stays that way too, and reading it later is still an error.
-/

namespace CxxModel

/-- The `n` bytes of a register, copied without looking at them. -/
structure Held (n : Nat) where
  bytes : Vector Byte n
deriving DecidableEq, Repr

namespace Held

instance : Inhabited (Held n) := ⟨⟨Vector.replicate n .undef⟩⟩

/-- Keep the bytes that members use, given as offsets and sizes. -/
def ofBytes (n : Nat) (used : List (Nat × Nat)) (xs : List Byte) : Held n :=
  ⟨Vector.ofFn fun i =>
    if used.any fun r => r.1 ≤ i.val && i.val < r.1 + r.2 then xs.getD i.val .undef else .undef⟩

def byte (h : Held n) (i : Nat) : Byte := (h.bytes[i]?).getD .undef

/-- Whether every byte of a member was set. A claim that a function returns no member without a value
needs this for each member, because returning the structure is no error by itself. -/
def isSet (h : Held n) (off size : Nat) : Bool :=
  0 < size && off + size ≤ n && (List.range size).all fun i => h.byte (off + i) != .undef

/-- The number that `size` bytes hold, if they hold one. -/
def number : List Byte → Option Nat
  | [] => some 0
  | .val v :: rest => (number rest).map (v.toNat + 256 * ·)
  | _ => none

/-- An integer member, or `none` if it was never set or the register does not contain it. -/
def int (h : Held n) (off size : Nat) : Option (BitVec (8 * size)) :=
  if h.isSet off size then
    (number ((List.range size).map fun i => h.byte (off + i))).map (BitVec.ofNat (8 * size))
  else none

end Held

/-- Put a structure into a register. Bytes without a value are no error here, only where they are used. -/
def loadHeld (n : Nat) (used : List (Nat × Nat)) (p : Ptr) (al : Nat) (s : Site) : M (Held n) := do
  pure (Held.ofBytes n used (← readBytes p n al s))

def storeHeld (n : Nat) (p : Ptr) (h : Held n) (al : Nat) (s : Site) : M Unit :=
  writeBytes p al h.bytes.toList s

end CxxModel
