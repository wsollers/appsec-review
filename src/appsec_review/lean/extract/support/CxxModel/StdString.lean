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

/-- `n` copies of `c`, listed only when they are used, because `n` can be huge. -/
def filled (n : Nat) (c : BitVec 8) : M (List Byte) := fun m => .ok (List.replicate n (.val c)) m

/-- Put the `n` bytes that `src` reads in place of the `len` bytes at `pos`. The library checks the new
length and gets storage before it reads the source. -/
def replaceWith (t : Ptr) (pos len n : Nat) (src : M (List Byte)) (s : Site) : M Unit := do
  let sz := (← size t s).toNat
  if n > maxSize - (sz - len) then throwStd "std::length_error" s
  else
    let cap ← capacity t s
    let p ← data t s
    let new := sz - len + n
    let last := sz - pos - len
    if new ≤ cap then
      let bs ← if n == 0 then pure [] else src
      let rest ← if last == 0 then pure [] else readBytes (← ptrAdd p (pos + len) s) last 1 s
      writeBytes (← ptrAdd p pos s) 1 (bs ++ rest) s
    else
      let (cap', q) ← create new cap s
      let first ← if pos == 0 then pure [] else readBytes p pos 1 s
      let bs ← if n == 0 then pure [] else src
      let rest ← if last == 0 then pure [] else readBytes (← ptrAdd p (pos + len) s) last 1 s
      writeBytes q 1 (first ++ bs ++ rest) s
      dtor t s
      storePtr t q 8 s
      storeInt 8 (← ptrAdd t 16 s) (BitVec.ofNat 64 cap') 8 s
    setSize t new s

/-- `append(const char*, size_type)`. -/
def appendN (t src : Ptr) (n : BitVec 64) (s : Site) : M Ptr := do
  replaceWith t (← size t s).toNat 0 n.toNat (readBytes src n.toNat 1 s) s
  pure t

def appendFill (t : Ptr) (n : BitVec 64) (c : BitVec 8) (s : Site) : M Ptr := do
  replaceWith t (← size t s).toNat 0 n.toNat (filled n.toNat c) s
  pure t

def assignN (t src : Ptr) (n : BitVec 64) (s : Site) : M Ptr := do
  replaceWith t 0 (← size t s).toNat n.toNat (readBytes src n.toNat 1 s) s
  pure t

def assignFill (t : Ptr) (n : BitVec 64) (c : BitVec 8) (s : Site) : M Ptr := do
  replaceWith t 0 (← size t s).toNat n.toNat (filled n.toNat c) s
  pure t

def insertWith (t : Ptr) (pos : BitVec 64) (n : Nat) (src : M (List Byte)) (s : Site) : M Ptr := do
  if pos.toNat > (← size t s).toNat then throwStd "std::out_of_range" s
  else
    replaceWith t pos.toNat 0 n src s
    pure t

def insertCstr (t : Ptr) (pos : BitVec 64) (src : Ptr) (s : Site) : M Ptr := do
  let bs := (← cstring src none s).map .val
  insertWith t pos bs.length (pure bs) s

def insertN (t : Ptr) (pos : BitVec 64) (src : Ptr) (n : BitVec 64) (s : Site) : M Ptr :=
  insertWith t pos n.toNat (readBytes src n.toNat 1 s) s

def insertStr (t : Ptr) (pos : BitVec 64) (o : Ptr) (s : Site) : M Ptr := do
  insertWith t pos (← size o s).toNat (contents o s) s

/-- `resize(n, c)`: cut the text off, or add `c` until it has `n` characters. -/
def resizeFill (t : Ptr) (n : BitVec 64) (c : BitVec 8) (s : Site) : M Unit := do
  let sz := (← size t s).toNat
  if n.toNat > sz then replaceWith t sz 0 (n.toNat - sz) (filled (n.toNat - sz) c) s
  else if n.toNat < sz then setSize t n.toNat s

def resize (t : Ptr) (n : BitVec 64) (s : Site) : M Unit := resizeFill t n 0#8 s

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

/-- Construct from the `n` bytes that `src` reads once the storage exists. -/
def constructWith (t : Ptr) (n : Nat) (src : M (List Byte)) (s : Site) : M Unit := do
  checkRef t s
  if n > 15 then
    let (cap, q) ← create n 0 s
    storePtr t q 8 s
    storeInt 8 (← ptrAdd t 16 s) (BitVec.ofNat 64 cap) 8 s
  else storePtr t (← ptrAdd t 16 s) 8 s
  writeBytes (← data t s) 1 (← if n == 0 then pure [] else src) s
  setSize t n s

def ctorCopy (t o : Ptr) (s : Site) : M Unit := do construct t (← contents o s) s

def ctorCstr (t src : Ptr) (s : Site) : M Unit := do
  if src.isNull then throwStd "std::logic_error" s
  else construct t ((← cstring src none s).map .val) s

def ctorCstrN (t src : Ptr) (n : BitVec 64) (s : Site) : M Unit := do
  if src.isNull && n != 0#64 then throwStd "std::logic_error" s
  else constructWith t n.toNat (readBytes src n.toNat 1 s) s

def ctorFill (t : Ptr) (n : BitVec 64) (c : BitVec 8) (s : Site) : M Unit :=
  constructWith t n.toNat (filled n.toNat c) s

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

/-- Whether `x` begins with `y`, looking no further than the first difference. -/
def startsWith : List Byte → List Byte → Except Mem.Fault Bool
  | _, [] => .ok true
  | [], _ => .ok false
  | a :: as, b :: bs =>
    match cmpBytes [a] [b] with
    | .ok r => if r == 0#32 then startsWith as bs else .ok false
    | .error e => .error e

/-- The first of `k` positions, counted from `i`, at which `x` continues with `y`. -/
def findFrom (y : List Byte) : Nat → Nat → List Byte → Except Mem.Fault (Option Nat)
  | 0, _, _ => .ok none
  | k + 1, i, x =>
    match startsWith x y with
    | .ok true => .ok (some i)
    | .ok false => findFrom y k (i + 1) x.tail
    | .error e => .error e

/-- The last position up to `k` at which `x` continues with `y`. -/
def findBack (x y : List Byte) : Nat → Except Mem.Fault (Option Nat)
  | 0 => match startsWith x y with
    | .ok r => .ok (if r then some 0 else none)
    | .error e => .error e
  | k + 1 =>
    match startsWith (x.drop (k + 1)) y with
    | .ok true => .ok (some (k + 1))
    | .ok false => findBack x y k
    | .error e => .error e

/-- A position, or `npos`. -/
def position (r : Except Mem.Fault (Option Nat)) (s : Site) : M (BitVec 64) := do
  match ← liftFault r s with
  | some i => pure (BitVec.ofNat 64 i)
  | none => pure (BitVec.allOnes 64)

def findChar (t : Ptr) (c : BitVec 8) (pos : BitVec 64) (s : Site) : M (BitVec 64) := do
  let x ← contents t s
  position (findFrom [.val c] (x.length - pos.toNat) pos.toNat (x.drop pos.toNat)) s

def findCstr (t src : Ptr) (pos : BitVec 64) (s : Site) : M (BitVec 64) := do
  let y := (← cstring src none s).map Byte.val
  let x ← contents t s
  if pos.toNat > x.length then position (.ok none) s
  else position (findFrom y (x.length - pos.toNat + 1 - y.length) pos.toNat (x.drop pos.toNat)) s

def rfindCstr (t src : Ptr) (pos : BitVec 64) (s : Site) : M (BitVec 64) := do
  let y := (← cstring src none s).map Byte.val
  let x ← contents t s
  if y.length > x.length then position (.ok none) s
  else position (findBack x y (min (x.length - y.length) pos.toNat)) s

/-- The sign of `compare`. The text decides first, then the length. -/
def compareBytes (x y : List Byte) (s : Site) : M (BitVec 32) := do
  let r ← liftFault (cmpBytes x y) s
  if r != 0#32 then pure r
  else pure (if x.length < y.length then -1#32 else if x.length > y.length then 1#32 else 0#32)

def compareStr (t o : Ptr) (s : Site) : M (BitVec 32) := do
  let x ← contents t s
  compareBytes x (← contents o s) s

def compareCstr (t src : Ptr) (s : Site) : M (BitVec 32) := do
  let y ← cstring src none s
  compareBytes (← contents t s) (y.map .val) s

/-- `compare(pos, n, …)`: only the part of the text from `pos`, at most `n` long, is compared. -/
def comparePart (t : Ptr) (pos n : BitVec 64) (y : M (List Byte)) (s : Site) : M (BitVec 32) := do
  let x ← contents t s
  if pos.toNat > x.length then throwStd "std::out_of_range" s
  else compareBytes ((x.drop pos.toNat).take n.toNat) (← y) s

def comparePartStr (t : Ptr) (pos n : BitVec 64) (o : Ptr) (s : Site) : M (BitVec 32) :=
  comparePart t pos n (contents o s) s

def comparePartCstr (t : Ptr) (pos n : BitVec 64) (src : Ptr) (s : Site) : M (BitVec 32) :=
  comparePart t pos n (do pure ((← cstring src none s).map .val)) s

/-- `back()`: the text may not be empty. -/
def back (t : Ptr) (s : Site) : M Ptr := do
  let n ← size t s
  let p ← data t s
  let m ← M.getMem
  if m.strict && n == 0#64 then M.ub .libPrecondition s
  else ptrAdd p ((n.toNat : Int) - 1) s

/-! ## Parts that the library's own templates call -/

def capacityOf (t : Ptr) (s : Site) : M (BitVec 64) := do pure (BitVec.ofNat 64 (← capacity t s))
def getAllocator (t : Ptr) (s : Site) : M Unit := checkRef t s
def localData (t : Ptr) (s : Site) : M Ptr := do checkRef t s; ptrAdd t 16 s
def setData (t p : Ptr) (s : Site) : M Unit := do checkRef t s; storePtr t p 8 s
def setCapacity (t : Ptr) (n : BitVec 64) (s : Site) : M Unit := do storeInt 8 (← ptrAdd t 16 s) n 8 s
def setLength (t : Ptr) (n : BitVec 64) (s : Site) : M Unit := setSize t n.toNat s

/-- `_M_create`: storage for `*cap` characters. Growth can raise `*cap`. -/
def createAt (cap : Ptr) (old : BitVec 64) (s : Site) : M Ptr := do
  let want := (← loadInt 8 cap 8 s).toNat
  if want > maxSize then throwStd "std::length_error" s
  else
    let twice := (old + old).toNat
    let n := if want > old.toNat && want < twice then min twice maxSize else want
    storeInt 8 cap (BitVec.ofNat 64 n) 8 s
    opNew .new (BitVec.ofNat 64 (n + 1)) s

/-- `_S_copy_chars`: copy the characters from `b` up to `e`. -/
def copyChars (d b e : Ptr) (s : Site) : M Unit := do
  let n ← ptrDiff e b s
  if n == 0#64 then pure () else memcpy d b n none none s

end CxxModel.StdString
