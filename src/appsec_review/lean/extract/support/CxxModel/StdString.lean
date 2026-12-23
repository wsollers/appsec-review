import CxxModel.Libc
/-!
# CxxModel.StdString

Contracts for the `std::string` members that libstdc++ keeps out of line. They act on the
libstdc++ C++11 ABI layout: data pointer at 0, size at 8, and at 16 either 16 bytes of inline
storage or the heap capacity. Growth follows libstdc++ 13 (`max(requested, 2 * capacity)`).
-/

namespace CxxModel.StdString
open CxxModel Libc

def maxSize : Nat := 4611686018427387903

def data (t : Ptr) (s : Site) : M Ptr := do checkRef t s; loadPtr t 8 s

def size (t : Ptr) (s : Site) : M (BitVec 64) := do loadInt 8 (← ptrAdd t 8 s) 8 s

def empty (t : Ptr) (s : Site) : M Bool := do pure ((← size t s) == 0#64)

def begin_ (t : Ptr) (s : Site) : M Ptr := data t s

def end_ (t : Ptr) (s : Site) : M Ptr := do
  let n ← size t s
  let p ← data t s
  ptrAdd p n.toNat s

/-- `operator[]`: the position may equal the size, which names the terminator. -/
def index (t : Ptr) (pos : BitVec 64) (s : Site) : M Ptr := do
  let n ← size t s
  let p ← data t s
  let m ← M.getMem
  if m.strict && n.toNat < pos.toNat then M.ub .libPrecondition s
  else ptrAdd p pos.toInt s

def isLocal (t p : Ptr) : Bool :=
  match t, p with
  | .loc b i, .loc c j => b == c && j == i + 16
  | _, _ => false

def capacity (t : Ptr) (s : Site) : M Nat := do
  let p ← data t s
  if isLocal t p then pure 15
  else pure (← loadInt 8 (← ptrAdd t 16 s) 8 s).toNat

def setSize (t : Ptr) (n : Nat) (s : Site) : M Unit := do
  storeInt 8 (← ptrAdd t 8 s) (BitVec.ofNat 64 n) 8 s
  let p ← data t s
  storeInt 1 (← ptrAdd p n s) 0#8 1 s

/-- Bind the object to its empty inline storage. -/
def init (t : Ptr) (s : Site) : M Unit := do
  checkRef t s
  let buf ← ptrAdd t 16 s
  storePtr t buf 8 s
  setSize t 0 s

def dtor (t : Ptr) (s : Site) : M Unit := do
  let p ← data t s
  if isLocal t p then pure ()
  else
    let cap ← capacity t s
    release .new p (some (cap + 1)) s

def create (want old : Nat) (s : Site) : M (Nat × Ptr) := do
  if want > maxSize then throwStd "std::length_error" s
  else
    let cap := if want > old && want < 2 * old then min (2 * old) maxSize else want
    let p ← opNew .new (BitVec.ofNat 64 (cap + 1)) s
    pure (cap, p)

/-- Move the contents to storage for at least `want` bytes, keeping `keep` bytes. -/
def grow (t : Ptr) (want keep : Nat) (s : Site) : M Unit := do
  let old ← capacity t s
  let p ← data t s
  let (cap, q) ← create want old s
  let bs ← readBytes p keep 1 s
  writeBytes q 1 bs s
  dtor t s
  storePtr t q 8 s
  storeInt 8 (← ptrAdd t 16 s) (BitVec.ofNat 64 cap) 8 s

def reserve (t : Ptr) (n : BitVec 64) (s : Site) : M Unit := do
  let cap ← capacity t s
  if n.toNat ≤ cap then pure ()
  else
    let sz ← size t s
    grow t n.toNat (sz.toNat + 1) s

def clear (t : Ptr) (s : Site) : M Unit := setSize t 0 s

/-- Append raw bytes that were already read from their source. -/
def appendBytes (t : Ptr) (bs : List Byte) (s : Site) : M Unit := do
  let sz := (← size t s).toNat
  let cap ← capacity t s
  if bs.length > maxSize - sz then throwStd "std::length_error" s
  else
    if sz + bs.length > cap then grow t (sz + bs.length) sz s
    let p ← data t s
    writeBytes (← ptrAdd p sz s) 1 bs s
    setSize t (sz + bs.length) s

def pushBack (t : Ptr) (c : BitVec 8) (s : Site) : M Unit := appendBytes t [.val c] s
def appendChar (t : Ptr) (c : BitVec 8) (s : Site) : M Ptr := do pushBack t c s; pure t

/-- `append(const char*, size_type)`. -/
def appendN (t src : Ptr) (n : BitVec 64) (s : Site) : M Ptr := do
  let bs ← if n == 0#64 then pure [] else readBytes src n.toNat 1 s
  appendBytes t bs s
  pure t

def contents (o : Ptr) (s : Site) : M (List Byte) := do
  let n ← size o s
  let p ← data o s
  readBytes p n.toNat 1 s

def appendStr (t o : Ptr) (s : Site) : M Ptr := do
  let bs ← contents o s
  appendBytes t bs s
  pure t

def appendCstr (t src : Ptr) (s : Site) : M Ptr := do
  let r ← cstring src none s
  appendBytes t (r.map .val) s
  pure t

/-- Construct from raw bytes: capacity is exactly the length when it does not fit inline. -/
def construct (t : Ptr) (bs : List Byte) (s : Site) : M Unit := do
  checkRef t s
  if bs.length > 15 then
    let (cap, q) ← create bs.length 0 s
    storePtr t q 8 s
    storeInt 8 (← ptrAdd t 16 s) (BitVec.ofNat 64 cap) 8 s
    writeBytes q 1 bs s
    setSize t bs.length s
  else
    storePtr t (← ptrAdd t 16 s) 8 s
    writeBytes (← ptrAdd t 16 s) 1 bs s
    setSize t bs.length s

/-- `__gnu_cxx::__to_xstring`, behind `std::to_string` of a number with a fraction: the text goes
through a buffer of `n` bytes on the stack. The library passes a size that is always enough. -/
def toText (t : Ptr) (n : BitVec 64) (fs : List Fmt) (s : Site) : M Unit := do
  let (out, _) ← renderAll s fs
  if n.toNat ≤ out.length then M.stuck "text longer than the buffer of __to_xstring" s
  else construct t (out.map .val) s

def ctorCopy (t o : Ptr) (s : Site) : M Unit := do construct t (← contents o s) s

def ctorCstr (t src : Ptr) (s : Site) : M Unit := do
  if src.isNull then throwStd "std::logic_error" s
  else construct t ((← cstring src none s).map .val) s

def ctorCstrN (t src : Ptr) (n : BitVec 64) (s : Site) : M Unit := do
  if src.isNull && n != 0#64 then throwStd "std::logic_error" s
  else construct t (← if n == 0#64 then pure [] else readBytes src n.toNat 1 s) s

def ctorFill (t : Ptr) (n : BitVec 64) (c : BitVec 8) (s : Site) : M Unit :=
  construct t (List.replicate n.toNat (.val c)) s

/-- Move construction leaves the source empty. -/
def ctorMove (t o : Ptr) (s : Site) : M Unit := do
  let p ← data o s
  let n ← size o s
  if isLocal o p then
    let bs ← readBytes p (n.toNat + 1) 1 s
    let buf ← ptrAdd t 16 s
    storePtr t buf 8 s
    writeBytes buf 1 bs s
  else
    storePtr t p 8 s
    storeInt 8 (← ptrAdd t 16 s) (← loadInt 8 (← ptrAdd o 16 s) 8 s) 8 s
  storeInt 8 (← ptrAdd t 8 s) n 8 s
  init o s

/-- Replace the contents, reusing the current storage when it is large enough. -/
def assignBytes (t : Ptr) (bs : List Byte) (s : Site) : M Unit := do
  let cap ← capacity t s
  if bs.length > cap then grow t bs.length 0 s
  let p ← data t s
  writeBytes p 1 bs s
  setSize t bs.length s

def assign (t o : Ptr) (s : Site) : M Ptr := do
  if t == o then pure t
  else assignBytes t (← contents o s) s; pure t

def assignCstr (t src : Ptr) (s : Site) : M Ptr := do
  assignBytes t ((← cstring src none s).map .val) s; pure t

/-- Move assignment. The source is assumed to be left empty. -/
def assignMove (t o : Ptr) (s : Site) : M Ptr := do
  if t == o then pure t
  else
    let q ← data o s
    if isLocal o q then
      assignBytes t (← contents o s) s
      setSize o 0 s
      pure t
    else
      let n ← size o s
      let oc ← loadInt 8 (← ptrAdd o 16 s) 8 s
      let p ← data t s
      let tc ← capacity t s
      let wasLocal := isLocal t p
      storePtr t q 8 s
      storeInt 8 (← ptrAdd t 8 s) n 8 s
      storeInt 8 (← ptrAdd t 16 s) oc 8 s
      if wasLocal then init o s
      else
        storePtr o p 8 s
        storeInt 8 (← ptrAdd o 16 s) (BitVec.ofNat 64 tc) 8 s
        setSize o 0 s
      pure t

/-- `substr(pos, n)` into the return slot `r`. -/
def substr (r t : Ptr) (pos n : BitVec 64) (s : Site) : M Unit := do
  let bs ← contents t s
  if pos.toNat > bs.length then throwStd "std::out_of_range" s
  else construct r ((bs.drop pos.toNat).take n.toNat) s

def findFrom (c : BitVec 8) : Nat → List Byte → Except Mem.Fault (Option Nat)
  | _, [] => .ok none
  | i, .val v :: bs => if v == c then .ok (some i) else findFrom c (i + 1) bs
  | _, .undef :: _ => .error (.ub .uninitRead)
  | _, .frag _ _ :: _ => .error (.stuck "pointer representation read as text")
  | _, .nan _ _ :: _ => .error (.stuck "bits of a NaN read as text")

def findChar (t : Ptr) (c : BitVec 8) (pos : BitVec 64) (s : Site) : M (BitVec 64) := do
  let bs ← contents t s
  match ← liftFault (findFrom c pos.toNat (bs.drop pos.toNat)) s with
  | some i => pure (BitVec.ofNat 64 i)
  | none => pure (BitVec.allOnes 64)

end CxxModel.StdString
