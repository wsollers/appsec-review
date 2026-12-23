import CxxModel.Libc
/-!
# CxxModel.StdString

Contracts for the `std::string` members that libstdc++ keeps out of line. They act on the
libstdc++ C++11 ABI layout: data pointer at 0, size at 8, and at 16 either 16 bytes of inline
storage or the heap capacity. Growth follows libstdc++ 13 (`max(requested, 2 * capacity)`).

`lim` is as in `CxxModel.Libc`. Not reported: using a pointer into the text after a call that changed the
text where it is, and reading past the text or writing its terminator inside its own storage.
-/

namespace CxxModel.StdString
open CxxModel Libc

def maxSize : Nat := 4611686018427387903

def data (t : Ptr) (s : Site) : M Ptr := do checkRef t s; loadPtr t 8 s

def size (t : Ptr) (s : Site) : M (BitVec 64) := do loadInt 8 (← ptrAdd t 8 s) 8 s

def empty (t : Ptr) (s : Site) : M Bool := do pure ((← size t s) == 0#64)

/-- `operator std::string_view()`: the length, then the start of the text. -/
def view (t : Ptr) (s : Site) : M (BitVec 64 × Ptr) := do
  let p ← data t s
  pure (← size t s, p)

def begin_ (t : Ptr) (s : Site) : M Ptr := data t s

def end_ (t : Ptr) (s : Site) : M Ptr := do
  let n ← size t s
  let p ← data t s
  ptrAdd p n.toNat s

/-- `operator[]`: the position may equal the size, which names the terminator. The library does not
look at the size. -/
def index (t : Ptr) (pos : BitVec 64) (s : Site) : M Ptr :=
  requiring (do if (← size t s).toNat < pos.toNat then M.ub .libPrecondition s)
    (do ptrAdd (← data t s) pos.toInt s) s

/-- Whether the text at `p` is kept inside the object. libstdc++ relies on its length fitting there. -/
def isLocal (t p : Ptr) (s : Site) : M Bool :=
  match t, p with
  | .loc b i, .loc c j =>
    if b == c && j == i + 16 then do
      let n ← size t s
      if (← M.getMem).strict && 15 < n.toNat then M.ub .libPrecondition s else pure true
    else pure false
  | _, _ => pure false

def capacity (t : Ptr) (s : Site) : M Nat := do
  let p ← data t s
  if ← isLocal t p s then pure 15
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
  if ← isLocal t p s then pure ()
  else
    let cap ← capacity t s
    release .new p (some (cap + 1)) s

def create (want old : Nat) (s : Site) : M (Nat × Ptr) := do
  if want > maxSize then throwStd "std::length_error" s
  else
    let cap := if want > old && want < 2 * old then min (2 * old) maxSize else want
    let p ← opNew .new (BitVec.ofNat 64 (cap + 1)) s
    pure (cap, p)

/-- Characters that the library copies from one place to another. The standard assigns them one by one, so
each must have been set. The library itself loads a single character, but copies more of them as bytes,
which no check sees. -/
def copied (bs : List Byte) (s : Site) : M (List Byte) := do
  if bs.any (· matches .undef) then
    if bs.length == 1 then M.ub .uninitRead s
    else if (← M.getMem).strict then M.ub .libPrecondition s
  pure bs

/-- Move the contents to storage for at least `want` bytes, keeping `keep` bytes. -/
def grow (t : Ptr) (want keep : Nat) (s : Site) : M Unit := do
  let old ← capacity t s
  let p ← data t s
  let (cap, q) ← create want old s
  let bs ← copied (← readBytes p keep 1 s) s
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

def appendCstr (t src : Ptr) (lim : Option Nat) (s : Site) : M Ptr := do
  let r ← cstring src lim s
  appendBytes t (r.map .val) s
  pure t

/-- `n` copies of `c`, listed only when they are used, because `n` can be huge. -/
def filled (n : Nat) (c : BitVec 8) : M (List Byte) := fun m => .ok (List.replicate n (.val c)) m

/-- The `n` characters at `src`. When the text `moves` to new storage, the library copies nothing from a
null pointer and leaves the new characters undefined. -/
def given (src : Ptr) (n : Nat) (s : Site) (moves : Bool) : M (List Byte) := do
  if moves && src.isNull then
    if (← M.getMem).strict then M.ub .libPrecondition s else pure (List.replicate n .undef)
  else copied (← readBytes src n 1 s) s

/-- Put the `n` bytes that `src` reads in place of the `len` bytes at `pos`. The library checks the new
length and gets storage before it reads the source, which learns whether the text moves. -/
def replaceWith (t : Ptr) (pos len n : Nat) (src : Bool → M (List Byte)) (s : Site) : M Unit := do
  let sz := (← size t s).toNat
  if n > maxSize - (sz - len) then throwStd "std::length_error" s
  else
    let cap ← capacity t s
    let p ← data t s
    let new := sz - len + n
    let last := sz - pos - len
    if new ≤ cap then
      let bs ← if n == 0 then pure [] else src false
      let rest ← if last == 0 || len == n then pure []
        else copied (← readBytes (← ptrAdd p (pos + len) s) last 1 s) s
      writeBytes (← ptrAdd p pos s) 1 (bs ++ rest) s
    else
      let (cap', q) ← create new cap s
      let first ← if pos == 0 then pure [] else copied (← readBytes p pos 1 s) s
      let bs ← if n == 0 then pure [] else src true
      let rest ← if last == 0 then pure [] else copied (← readBytes (← ptrAdd p (pos + len) s) last 1 s) s
      writeBytes q 1 (first ++ bs ++ rest) s
      dtor t s
      storePtr t q 8 s
      storeInt 8 (← ptrAdd t 16 s) (BitVec.ofNat 64 cap') 8 s
    setSize t new s

/-- `append(const char*, size_type)`. -/
def appendN (t src : Ptr) (n : BitVec 64) (lim : Option Nat) (s : Site) : M Ptr :=
  requiring (readable src n.toNat lim s) (do
    replaceWith t (← size t s).toNat 0 n.toNat (given src n.toNat s) s
    pure t) s

def appendStr (t o : Ptr) (s : Site) : M Ptr := do
  let n ← size o s
  let p ← data o s
  replaceWith t (← size t s).toNat 0 n.toNat (given p n.toNat s) s
  pure t

def appendFill (t : Ptr) (n : BitVec 64) (c : BitVec 8) (s : Site) : M Ptr := do
  replaceWith t (← size t s).toNat 0 n.toNat (fun _ => filled n.toNat c) s
  pure t

def assignN (t src : Ptr) (n : BitVec 64) (lim : Option Nat) (s : Site) : M Ptr :=
  requiring (readable src n.toNat lim s) (do
    replaceWith t 0 (← size t s).toNat n.toNat (given src n.toNat s) s
    pure t) s

def assignFill (t : Ptr) (n : BitVec 64) (c : BitVec 8) (s : Site) : M Ptr := do
  replaceWith t 0 (← size t s).toNat n.toNat (fun _ => filled n.toNat c) s
  pure t

def insertWith (t : Ptr) (pos : BitVec 64) (n : Nat) (src : Bool → M (List Byte)) (s : Site) : M Ptr := do
  if pos.toNat > (← size t s).toNat then throwStd "std::out_of_range" s
  else
    replaceWith t pos.toNat 0 n src s
    pure t

def insertCstr (t : Ptr) (pos : BitVec 64) (src : Ptr) (lim : Option Nat) (s : Site) : M Ptr := do
  let bs := (← cstring src lim s).map .val
  insertWith t pos bs.length (fun _ => pure bs) s

def insertN (t : Ptr) (pos : BitVec 64) (src : Ptr) (n : BitVec 64) (lim : Option Nat) (s : Site) : M Ptr :=
  requiring (readable src n.toNat lim s) (insertWith t pos n.toNat (given src n.toNat s) s) s

def insertStr (t : Ptr) (pos : BitVec 64) (o : Ptr) (s : Site) : M Ptr :=
  requiring (discard (contents o s)) (do
    insertWith t pos (← size o s).toNat (fun _ => do copied (← contents o s) s) s) s

/-- `resize(n, c)`: cut the text off, or add `c` until it has `n` characters. -/
def resizeFill (t : Ptr) (n : BitVec 64) (c : BitVec 8) (s : Site) : M Unit := do
  let sz := (← size t s).toNat
  if n.toNat > sz then replaceWith t sz 0 (n.toNat - sz) (fun _ => filled (n.toNat - sz) c) s
  else if n.toNat < sz then setSize t n.toNat s

def resize (t : Ptr) (n : BitVec 64) (s : Site) : M Unit := resizeFill t n 0#8 s

/-- Every constructor first points the object at its inline storage, so that is what a constructor that
throws leaves behind. -/
def bindInline (t : Ptr) (s : Site) : M Unit := do
  checkRef t s
  storePtr t (← ptrAdd t 16 s) 8 s

/-- `_M_construct`: fill a bound object with the `n` bytes that `src` reads once the storage exists.
The capacity is exactly the length when it does not fit inline. -/
def constructWith (t : Ptr) (n : Nat) (src : M (List Byte)) (s : Site) : M Unit := do
  if n > 15 then
    let (cap, q) ← create n 0 s
    storePtr t q 8 s
    storeInt 8 (← ptrAdd t 16 s) (BitVec.ofNat 64 cap) 8 s
  writeBytes (← data t s) 1 (← if n == 0 then pure [] else src) s
  setSize t n s

def constructFill (t : Ptr) (n : BitVec 64) (c : BitVec 8) (s : Site) : M Unit :=
  constructWith t n.toNat (filled n.toNat c) s

def construct (t : Ptr) (bs : List Byte) (s : Site) : M Unit := constructWith t bs.length (pure bs) s

/-- `__gnu_cxx::__to_xstring`, behind `std::to_string` of a number with a fraction: the text goes
through a buffer of `n` bytes on the stack. The library passes a size that is always enough. -/
def toText (t : Ptr) (n : BitVec 64) (fs : List Fmt) (s : Site) : M Unit := do
  let (out, _) ← renderAll s fs
  if n.toNat ≤ out.length then M.stuck "text longer than the buffer of __to_xstring" s
  else
    bindInline t s
    construct t (out.map .val) s

def ctorCopy (t o : Ptr) (s : Site) : M Unit := do
  bindInline t s
  let p ← data o s
  let n ← size o s
  constructWith t n.toNat (do copied (← readBytes p n.toNat 1 s) s) s

/-- For a null pointer libstdc++ throws; the standard does not allow one. -/
def ctorCstr (t src : Ptr) (lim : Option Nat) (s : Site) : M Unit := do
  bindInline t s
  unlessNull src (throwStd "std::logic_error" s)
    (do construct t ((← cstring src lim s).map .val) s) s

def ctorCstrN (t src : Ptr) (n : BitVec 64) (lim : Option Nat) (s : Site) : M Unit :=
  requiring (readable src n.toNat lim s) (do
    bindInline t s
    if src.isNull && n != 0#64 then throwStd "std::logic_error" s
    else constructWith t n.toNat (do copied (← readBytes src n.toNat 1 s) s) s) s

def ctorFill (t : Ptr) (n : BitVec 64) (c : BitVec 8) (s : Site) : M Unit := do
  bindInline t s
  constructFill t n c s

/-- Move construction leaves the source empty. A short text is copied together with the zero after it. That is
always more than the text, so the library never loads a single character of it, and no check sees one that
was never set. The zero is no part of the text and needn't be set. -/
def ctorMove (t o : Ptr) (s : Site) : M Unit := do
  let p ← data o s
  let n ← size o s
  if ← isLocal o p s then
    let bs ← readBytes p (n.toNat + 1) 1 s
    if (← M.getMem).strict && (bs.take n.toNat).any (· matches .undef) then M.ub .libPrecondition s
    let buf ← ptrAdd t 16 s
    storePtr t buf 8 s
    writeBytes buf 1 bs s
  else
    storePtr t p 8 s
    storeInt 8 (← ptrAdd t 16 s) (← loadInt 8 (← ptrAdd o 16 s) 8 s) 8 s
  storeInt 8 (← ptrAdd t 8 s) n 8 s
  init o s

/-- Replace the contents with the `n` bytes that `src` reads once there is room for them. The current
storage is kept when it is large enough. -/
def assignWith (t : Ptr) (n : Nat) (src : M (List Byte)) (s : Site) : M Unit := do
  let cap ← capacity t s
  if n > cap then grow t n 0 s
  let p ← data t s
  writeBytes p 1 (← if n == 0 then pure [] else src) s
  setSize t n s

def assignBytes (t : Ptr) (bs : List Byte) (s : Site) : M Unit := assignWith t bs.length (pure bs) s

def assign (t o : Ptr) (s : Site) : M Ptr := do
  if t == o then pure t
  else
    let n := (← size o s).toNat
    assignWith t n (do copied (← readBytes (← data o s) n 1 s) s) s
    pure t

def assignCstr (t src : Ptr) (lim : Option Nat) (s : Site) : M Ptr := do
  assignBytes t ((← cstring src lim s).map .val) s; pure t

/-- Move assignment, step by step as in the library. A short text always fits, so it is copied without
a look at the capacity of `t`. Otherwise the two objects exchange their storage. Either way the source
ends up empty, also when it is `t` itself. -/
def assignMove (t o : Ptr) (s : Site) : M Ptr := do
  let p ← data t s
  let wasLocal ← isLocal t p s
  let q ← data o s
  if ← isLocal o q s then
    if t != o then
      let bs ← copied (← contents o s) s
      if !bs.isEmpty then writeBytes p 1 bs s
      setSize t bs.length s
  else
    let cap ← if wasLocal then pure 0#64 else loadInt 8 (← ptrAdd t 16 s) 8 s
    storePtr t q 8 s
    storeInt 8 (← ptrAdd t 8 s) (← size o s) 8 s
    storeInt 8 (← ptrAdd t 16 s) (← loadInt 8 (← ptrAdd o 16 s) 8 s) 8 s
    if wasLocal || p.isNull then storePtr o (← ptrAdd o 16 s) 8 s
    else
      storePtr o p 8 s
      storeInt 8 (← ptrAdd o 16 s) cap 8 s
  setSize o 0 s
  pure t

/-- `substr(pos, n)` into the return slot `r`, which a wrong position leaves alone. -/
def substr (r t : Ptr) (pos n : BitVec 64) (s : Site) : M Unit := do
  let bs ← contents t s
  if pos.toNat > bs.length then throwStd "std::out_of_range" s
  else
    bindInline r s
    construct r (← copied ((bs.drop pos.toNat).take n.toNat) s) s

/-- Characters that are searched. The standard does not say in which order they are looked at, or that
the search stops early, so each of them must be initialized. -/
def searched : List Byte → Except Mem.Fault (List (BitVec 8))
  | [] => .ok []
  | .val v :: rest => match searched rest with
    | .ok r => .ok (v :: r)
    | .error e => .error e
  | .undef :: _ => .error (.ub .uninitRead)
  | .frag _ _ :: _ => .error (.stuck "pointer representation read as text")
  | .nan _ _ :: _ => .error (.stuck "bits of a NaN read as text")

/-- The first and the last of the positions 0 to `k` at which `x` continues with `y`. -/
def firstAt (x y : List (BitVec 8)) (k : Nat) : Option Nat :=
  (List.range (k + 1)).find? fun i => y.isPrefixOf (x.drop i)
def lastAt (x y : List (BitVec 8)) (k : Nat) : Option Nat :=
  (List.range (k + 1)).reverse.find? fun i => y.isPrefixOf (x.drop i)

/-- A position, or `npos`. -/
def position : Option Nat → BitVec 64
  | some i => BitVec.ofNat 64 i
  | none => BitVec.allOnes 64

/-- The first place from `pos` on where the text `x` continues with `y`. -/
def find (x : List Byte) (y : List (BitVec 8)) (pos : Nat) (s : Site) : M (BitVec 64) := do
  if x.length < pos + y.length then pure (position none)
  else if y.isEmpty then pure (position (some pos))
  else
    let z ← liftFault (searched (x.drop pos)) s
    pure (position ((firstAt z y (z.length - y.length)).map (pos + ·)))

/-- The last place up to `pos` where the text `x` continues with `y`. -/
def rfind (x : List Byte) (y : List (BitVec 8)) (pos : Nat) (s : Site) : M (BitVec 64) := do
  if x.length < y.length then pure (position none)
  else
    let k := min (x.length - y.length) pos
    let z ← liftFault (searched (if y.isEmpty then [] else x.take (k + y.length))) s
    pure (position (lastAt z y k))

def findChar (t : Ptr) (c : BitVec 8) (pos : BitVec 64) (s : Site) : M (BitVec 64) := do
  find (← contents t s) [c] pos.toNat s

def findCstr (t src : Ptr) (pos : BitVec 64) (lim : Option Nat) (s : Site) : M (BitVec 64) := do
  let y ← cstring src lim s
  find (← contents t s) y pos.toNat s

def rfindCstr (t src : Ptr) (pos : BitVec 64) (lim : Option Nat) (s : Site) : M (BitVec 64) := do
  let y ← cstring src lim s
  rfind (← contents t s) y pos.toNat s

/-- `compare`. The text decides first, then the length. -/
def compareBytes (x y : List Byte) (s : Site) : M (BitVec 32) := do
  signed ((← liftFault (cmpBytes x y) s).then (compare x.length y.length))

def compareStr (t o : Ptr) (s : Site) : M (BitVec 32) := do
  let x ← contents t s
  compareBytes x (← contents o s) s

def compareCstr (t src : Ptr) (lim : Option Nat) (s : Site) : M (BitVec 32) := do
  let y ← cstring src lim s
  compareBytes (← contents t s) (y.map .val) s

/-- `compare(pos, n, …)`: only the part of the text from `pos`, at most `n` long, is compared. -/
def comparePart (t : Ptr) (pos n : BitVec 64) (y : M (List Byte)) (s : Site) : M (BitVec 32) :=
  requiring (discard y) (do
    let x ← contents t s
    if pos.toNat > x.length then throwStd "std::out_of_range" s
    else compareBytes ((x.drop pos.toNat).take n.toNat) (← y) s) s

def comparePartStr (t : Ptr) (pos n : BitVec 64) (o : Ptr) (s : Site) : M (BitVec 32) :=
  comparePart t pos n (contents o s) s

def comparePartCstr (t : Ptr) (pos n : BitVec 64) (src : Ptr) (lim : Option Nat) (s : Site) : M (BitVec 32) :=
  comparePart t pos n (do pure ((← cstring src lim s).map .val)) s

/-- `back()`: the text may not be empty. -/
def back (t : Ptr) (s : Site) : M Ptr := do
  let n ← size t s
  let p ← data t s
  let m ← M.getMem
  if m.strict && n == 0#64 then M.ub .libPrecondition s
  else ptrAdd p ((n.toNat : Int) - 1) s

/-! ## Parts that the library's own templates call -/

def capacityOf (t : Ptr) (s : Site) : M (BitVec 64) := do pure (BitVec.ofNat 64 (← capacity t s))
def getAllocator (t : Ptr) (s : Site) : M Unit := requiring (discard (size t s)) (checkRef t s) s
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
  if n == 0#64 then pure ()
  else if n == 1#64 then writeBytes d 1 (← copied (← readBytes b 1 1 s) s) s
  else
    memcpy d b n none none s
    discard (copied (← readBytes d n.toNat 1 s) s)

end CxxModel.StdString
