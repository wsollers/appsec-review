import CxxModel.Libc
/-! # CxxModel.Zlib: contract for the zlib checksum the targets call. -/

namespace CxxModel.Zlib
open CxxModel

def crcBit (c : BitVec 32) : BitVec 32 :=
  if c.getLsbD 0 then (c >>> 1) ^^^ 0xEDB88320#32 else c >>> 1

def crcByte (c : BitVec 32) (b : BitVec 8) : BitVec 32 :=
  crcBit (crcBit (crcBit (crcBit (crcBit (crcBit (crcBit (crcBit (c ^^^ b.setWidth 32))))))))

def crcBytes : BitVec 32 → List Byte → Except Mem.Fault (BitVec 32)
  | c, [] => .ok c
  | c, .val b :: rest => crcBytes (crcByte c b) rest
  | _, .undef :: _ => .error (.ub .uninitRead)
  | _, .frag _ _ :: _ => .error (.stuck "checksum of a pointer representation")
  | _, .nan _ _ :: _ => .error (.stuck "checksum of the bits of a NaN")

/-- A null buffer yields the initial value. -/
def crc32 (crc : BitVec 64) (p : Ptr) (n : BitVec 32) (lim : Option Nat) (s : Site) : M (BitVec 64) := do
  if p.isNull then pure 0#64
  else if n == 0#32 then pure ((crc.setWidth 32).setWidth 64)
  else
    Libc.region p n.toNat lim false s
    let bs ← readBytes p n.toNat 1 s
    let c ← liftFault (crcBytes (~~~ (crc.setWidth 32)) bs) s
    pure ((~~~ c).setWidth 64)

end CxxModel.Zlib
