import CxxModel
/-!
# CxxModel.Wrong

Deliberately wrong versions of support-library operations. The comparison prints a model with one
of these in place of the right rule and checks that native code disagrees. Nothing else uses them.
-/

namespace CxxModel.Wrong

/-- Signed operations that wrap instead of reporting overflow. -/
def addWraps (x y : BitVec w) (_ : Site) : M (BitVec w) := pure (x + y)
def subWraps (x y : BitVec w) (_ : Site) : M (BitVec w) := pure (x - y)
def mulWraps (x y : BitVec w) (_ : Site) : M (BitVec w) := pure (x * y)

def addOffByOne (x y : BitVec w) (_ : Site) : M (BitVec w) := pure (x + y + 1)
def subOffByOne (x y : BitVec w) (_ : Site) : M (BitVec w) := pure (x - y - 1)

/-- Loads that return a neighbouring value. -/
def loadIntPlusOne (n : Nat) (p : Ptr) (al : Nat) (s : Site) : M (BitVec (8 * n)) := do
  pure ((← loadInt n p al s) + 1)

/-- Stores that write a neighbouring value. -/
def storeIntPlusOne (n : Nat) (p : Ptr) (v : BitVec (8 * n)) (al : Nat) (s : Site) : M Unit :=
  storeInt n p (v + 1) al s

/-- Stores that do nothing. -/
def storeIntDropped (n : Nat) (p : Ptr) (_ : BitVec (8 * n)) (al : Nat) (s : Site) : M Unit := do
  let _ ← readBytes p n al s
  pure ()

def storePtrDropped (p _v : Ptr) (al : Nat) (s : Site) : M Unit := do
  let _ ← readBytes p 8 al s
  pure ()

/-- Loads of a pointer that return the next address. -/
def loadPtrPlusOne (p : Ptr) (al : Nat) (s : Site) : M Ptr := do
  match ← loadPtr p al s with
  | .loc b i => pure (.loc b (i + 1))
  | .null => pure .null

/-- Exceptions with less text than they were given. -/
def outOfRangeEmpty (this _what : Ptr) (_ : Option Nat) (s : Site) : M Unit := Exn.outOfRangeWith this (pure []) s
def outOfRangeShort (this what : Ptr) (s : Site) : M Unit :=
  Exn.outOfRangeWith this (do pure (← StdString.contents what s).tail) s

/-- Releases that do nothing. -/
def kept (_ : Ptr) (_ : Site) : M Unit := pure ()
def deleteKept (_ : Kind) (_ : Ptr) (_ : Site) : M Unit := pure ()
def deleteSizedKept (_ : Kind) (_ : Ptr) (_ : BitVec 64) (_ : Site) : M Unit := pure ()

/-- Pointer steps that move one byte too far. -/
def ptrIndexPlusOne (p : Ptr) (d : Int) (s : Site) : M Ptr := ptrIndex p (d + 1) s
def ptrAddPlusOne (p : Ptr) (d : Int) (s : Site) : M Ptr := ptrAdd p (d + 1) s

def copyLess (d src : Ptr) (n : BitVec 64) (dlim slim : Option Nat) (s : Site) : M Unit :=
  Libc.memcpy d src (n - 1) dlim slim s

def fillLess (d : Ptr) (c : BitVec 8) (n : BitVec 64) (dlim : Option Nat) (s : Site) : M Unit :=
  Libc.memset d c (n - 1) dlim s

/-- Calls through pointers that ignore a null pointer, never happen, or pass neighbouring arguments. -/
def throughNull (e : Ext) (α : Type) [Word α] [Inhabited α] (p : Ptr) (args : List Val) (s : Site) : M α :=
  if p.isNull then pure default else e.through α p args s

def throughNothing (_ : Ext) (α : Type) [Word α] [Inhabited α] (_ : Ptr) (_ : List Val) (_ : Site) : M α :=
  pure default

def throughShifted (e : Ext) (α : Type) [Word α] (p : Ptr) (args : List Val) (s : Site) : M α :=
  e.through α p (args.map fun
    | .int w v => .int w (v + 1)
    | .ptr (.loc b off) => .ptr (.loc b (off + 1))
    | v => v) s

def ptrEqNegated (p q : Ptr) (s : Site) : M Bool := do pure (!(← ptrEq p q s))

def strlenPlusOne (p : Ptr) (lim : Option Nat) (s : Site) : M (BitVec 64) := do
  pure ((← Libc.strlen p lim s) + 1)

def strncatPlusOne (d src : Ptr) (n : BitVec 64) (dlim slim : Option Nat) (s : Site) : M Ptr :=
  Libc.strncat d src (n + 1) dlim slim s

def strncmpWhole (a b : Ptr) (_ : BitVec 64) (alim blim : Option Nat) (s : Site) : M (BitVec 32) :=
  Libc.strcmp a b alim blim s

def isalnumLetters (c : BitVec 32) (s : Site) : M (BitVec 32) := do
  if (← Libc.isdigit c s) == 0#32 then Libc.isalnum c s else pure 0#32

def tolowerNot (c : BitVec 32) (s : Site) : M (BitVec 32) := do Libc.character c s; pure c

def atoiPositive (p : Ptr) (lim : Option Nat) (s : Site) : M (BitVec 32) := do
  let r ← Libc.atoi p lim s
  pure (if r.slt 0#32 then -r else r)

/-- Handlers that do not catch, do not end, or throw another exception. -/
def passedOver (p : Ptr) (_ : Site) : M Ptr := M.throwPtr p
def neverEnds (_ : Site) (_ : Exn.Release := fun _ => none) : M Unit := pure ()
def rethrowOther (s : Site) : M α := Libc.throwStd "std::exception" s

def raiseOther (p : Ptr) (_ : String) (release : Ptr) (s : Site) : M α :=
  Exn.raise p "std::exception" release s

/-- Handlers that take no exception, any exception, or only one of exactly their type. -/
def takesNone (p : Ptr) (_ : List (Option String × Nat)) (cleanup : Bool) (own : Exn.Classes) (s : Site) :
    M (BitVec 32) := Exn.select p [] cleanup own s
def takesAny (p : Ptr) (handlers : List (Option String × Nat)) (cleanup : Bool) (own : Exn.Classes) (s : Site) :
    M (BitVec 32) := Exn.select p (handlers.map fun h => (none, h.2)) cleanup own s
def takesExact (p : Ptr) (handlers : List (Option String × Nat)) (cleanup : Bool) (own : Exn.Classes) (s : Site) :
    M (BitVec 32) := do
  let m ← M.getMem
  let ty := match p with
    | .loc b _ => match m.block? b with
      | some { kind := .exn ty, .. } => ty
      | _ => ""
    | .null => ""
  Exn.select p (handlers.filter fun h => h.1 == some ty || h.1 == none) cleanup own s

/-- The neighbour of a number that is nearer to zero, which a rounding mistake would give. -/
def towardZero : Fp w → Fp w
  | .bits b => if Fp.mag b = 0 ∨ Fp.infMag w ≤ Fp.mag b then .bits b else .bits (b - 1)
  | .nan => .nan

def fpMulSub (x y z : Fp w) (s : Site) : M (Fp w) := fpMulAdd x y z.neg s

def fpToSignedPlusOne (n : Nat) (x : Fp w) (s : Site) : M (BitVec n) := do pure ((← fpToSigned n x s) + 1)
def fpToUnsignedPlusOne (n : Nat) (x : Fp w) (s : Site) : M (BitVec n) := do pure ((← fpToUnsigned n x s) + 1)

def fpToSignedWraps (n : Nat) (x : Fp w) (_ : Site) : M (BitVec n) := pure (BitVec.ofInt n (x.trunc.getD 0))
def fpToUnsignedWraps (n : Nat) (x : Fp w) (_ : Site) : M (BitVec n) := pure (BitVec.ofInt n (x.trunc.getD 0))

def storeFpNegated (n : Nat) (p : Ptr) (v : Fp (8 * n)) (al : Nat) (s : Site) : M Unit := storeFp n p v.neg al s
def loadFpNegated (n : Nat) (p : Ptr) (al : Nat) (s : Site) : M (Fp (8 * n)) := do pure (← loadFp n p al s).neg

def printLess (d : Ptr) (n : BitVec 64) (fs : List Libc.Fmt) (dlim : Option Nat) (s : Site) : M (BitVec 32) :=
  Libc.snprintf d (n - 1) fs dlim s

def printMore (d : Ptr) (fs : List Libc.Fmt) (dlim : Option Nat) (s : Site) : M (BitVec 32) :=
  Libc.sprintf d (fs ++ [.lit [32#8]]) dlim s

def viewMore (t : Ptr) (s : Site) : M (BitVec 64 × Ptr) := do
  let (n, p) ← StdString.view t s
  pure (n + 1#64, p)

def toTextSpaced (t : Ptr) (n : BitVec 64) (fs : List Libc.Fmt) (s : Site) : M Unit :=
  StdString.toText t n (.lit [32#8] :: fs) s

/-- Structures whose bytes change on the way into a register. `used` starts with a member. -/
def heldWith (f : Nat → Byte → Byte) (n : Nat) (used : List (Nat × Nat)) (p : Ptr) (al : Nat) (s : Site) : M (Held n) := do
  let h ← loadHeld n used p al s
  pure ⟨Vector.ofFn fun i => f i.val (h.byte i.val)⟩

def loadHeldPlusOne (n : Nat) (used : List (Nat × Nat)) : Ptr → Nat → Site → M (Held n) :=
  heldWith (fun i b => match b with
    | .val v => if some i = used.head?.map (·.1) then .val (v + 1) else b
    | _ => b) n used

def isUsed (used : List (Nat × Nat)) (i : Nat) : Bool := used.any fun r => r.1 ≤ i && i < r.1 + r.2

def loadHeldFilled (n : Nat) (used : List (Nat × Nat)) : Ptr → Nat → Site → M (Held n) :=
  heldWith (fun i b => if isUsed used i then b else .val 0) n used

def loadHeldSet (n : Nat) (used : List (Nat × Nat)) : Ptr → Nat → Site → M (Held n) :=
  heldWith (fun i b => if isUsed used i && b == .undef then .val 0 else b) n used

/-- Steps through a tree that go up by one node only. -/
def incrementOnce (x : Ptr) (s : Site) : M Ptr := do
  if (← StdTree.child .right x s).isNull then StdTree.parent x s else StdTree.increment x s

def decrementOnce (x : Ptr) (s : Site) : M Ptr := do
  if (← StdTree.child .left x s).isNull then StdTree.parent x s else StdTree.decrement x s

def insertRed (left : Bool) (x p header : Ptr) (s : Site) : M Unit := do
  StdTree.insertAndRebalance left x p header s
  StdTree.setColor (← StdTree.parent header s) StdTree.red s

def eraseLast (z header : Ptr) (s : Site) : M Ptr := do
  let r ← StdTree.rebalanceForErase z header s
  StdTree.setChild .right header (← StdTree.child .left header s) s
  pure r

def ctlzPlusOne (x : BitVec w) (s : Site) : M (BitVec w) := do pure ((← ctlzC x s) + 1)
def cttzPlusOne (x : BitVec w) (s : Site) : M (BitVec w) := do pure ((← cttzC x s) + 1)
def absNothing (x : BitVec w) (_ : Site) : M (BitVec w) := pure x
def copyParamNot (p : Ptr) (_ _ : Nat) (_ : Site) : M Ptr := pure p

/-- Guards of local statics that skip the first use, or forget it. -/
def guardAcquireNever (_ : Ptr) (_ : Site) : M (BitVec 32) := pure 0
def guardTestDone (_ : Ptr) (_ : Site) : M (BitVec 8) := pure 1
def guardReleaseDropped (_ : Ptr) (_ : Site) : M Unit := pure ()

/-- A neighbouring value. -/
def next : Val → Val
  | .int w v => .int w (v + 1)
  | .ptr (.loc b i) => .ptr (.loc b (i + 1))
  | v => v

/-- Outside code whose answer, writes or first argument the model gets wrong. -/
def answerPlusOne (e : Ext) : Ext := fun f args => do pure (next (← e f args))
def answerWithoutWrites (e : Ext) : Ext := fun f args m =>
  match e f args m with
  | .ok v _ => .ok v m
  | other => other
def argumentPlusOne (e : Ext) : Ext := fun f args =>
  match args with
  | v :: rest => e f (next v :: rest)
  | [] => e f []

/-- Something close to the right result. -/
class Near (α : Type) where
  near : α → α

def nearByte : Byte → Byte
  | .val v => .val (v + 1)
  | .frag (.loc b i) k => .frag (.loc b (i + 1)) k
  | _ => .val 0

instance : Near Bool := ⟨(!·)⟩
instance : Near (BitVec w) := ⟨(· + 1)⟩
instance : Near (Fp w) := ⟨fun | .bits b => .bits (b ^^^ 1) | .nan => .bits 0⟩
instance : Near Ptr := ⟨fun | .loc b i => .loc b (i + 1) | .null => .null⟩
instance : Near (Held n) := ⟨fun h => ⟨h.bytes.map nearByte⟩⟩
instance [Near α] [Near β] : Near (α × β) := ⟨fun x => (Near.near x.1, Near.near x.2)⟩

/-- A function that does the right thing and returns something else. -/
def otherResult [Near α] (run : M α) : M α := do pure (Near.near (← run))

/-- A function that does the right thing and also changes a byte behind one of its arguments: the
first that still leads to storage it may write to. -/
def otherObject (args : List Ptr) (run : M α) : M α := do
  let r ← run
  fun m =>
    match args.findSome? fun p => (m.access p 1 1 true).toOption with
    | some (b, i) => .ok r (m.modifyBlock b fun x => { x with data := x.data.modify i nearByte })
    | none => .ok r m

end CxxModel.Wrong
