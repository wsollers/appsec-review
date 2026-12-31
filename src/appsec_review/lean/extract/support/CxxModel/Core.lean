import CxxModel.Float
/-!
# CxxModel.Core

Outcomes, memory and the execution monad used by models generated from LLVM IR.

A model is an ordinary Lean function into `M α`. Undefined behaviour is an explicit outcome
(`Outcome.ub`), never a default value. `Outcome.stuck` means the execution left the part of
C/C++ this library describes; it is not evidence that the execution is safe.
-/

namespace CxxModel

/-- Kinds of undefined behaviour a model can report. -/
inductive UB where
  | signedOverflow | unsignedWrapAssumed | divByZero | divOverflow | inexactDiv
  | shiftAmount | shiftBase
  | nullDeref | nullArith | oobRead | oobWrite | indexOob | subobjectOob
  /-- An iterator without an element is used as if it had one, or moved beyond the end it is at. -/
  | noElement
  | ptrArith | ptrCompare | misaligned | writeConst
  | uninitRead | useAfterFree | useAfterScope
  | badFree | doubleFree | freeMismatch | overlap | nonnullArg
  | badBool | badEnum | floatCast | missingReturn | unreachable
  | libPrecondition | trap
deriving DecidableEq, Repr, Inhabited

/-- Source site of an operation: function tag plus index into the site table of its manifest. -/
structure Site where
  fn : String
  id : Nat
deriving DecidableEq, Repr, Inhabited

/-- An allocation, a constant, or a function. A function has an address, but a program that reads
or writes its code is outside this library. -/
inductive BlockId where
  | dyn (n : Nat)
  | glob (g : String)
  | code (f : String)
deriving DecidableEq, Repr, Inhabited

/-- A pointer is null or an offset into one allocation. Addresses are not modelled. -/
inductive Ptr where
  | null
  | loc (b : BlockId) (off : Int)
deriving DecidableEq, Repr, Inhabited

/-- One byte of storage: indeterminate, a value, byte `i` of a stored pointer, or byte `i` of a stored
`n`-byte NaN whose bits are open. -/
inductive Byte where
  | undef
  | val (v : BitVec 8)
  | frag (p : Ptr) (i : Nat)
  | nan (n i : Nat)
deriving DecidableEq, Repr, Inhabited

inductive Kind where
  | stack | malloc | new | newArray | global | const
  | exn (ty : String)
deriving DecidableEq, Repr, Inhabited

structure Block where
  kind : Kind
  align : Nat := 16
  live : Bool := true
  data : Array Byte
  /-- Of a thrown object: the destructor that `__cxa_throw` was given. -/
  release : Ptr := .null
  /-- A constant known to have an address of its own among constants with a name, unlike a string literal. -/
  named : Bool := false
deriving Repr, Inhabited

/-- An exception that a handler has caught, as the C++ runtime counts it. -/
structure Caught where
  p : Ptr
  handlers : Nat := 1
  rethrown : Bool := false
deriving DecidableEq, Repr, Inhabited

/-- `strict := false` disables only the checks that sanitizers cannot observe, so the comparison
can continue past them. Every claim is made with the default, `true`.
`oom i n` decides whether the `i`-th heap request, of `n` bytes, fails.
`calls` counts calls to external functions, so that two equal calls can have different answers.
`pick i` settles the `i`-th question that C or C++ leaves open, such as the value of a `memcmp` that is
not zero, and `picks` counts them. Nothing is known about `pick`, so a claim has to hold for each one.
`caught` lists the exceptions being handled, innermost first. -/
structure Mem where
  dyn : Array Block := #[]
  glob : List (String × Block) := []
  strict : Bool := true
  allocs : Nat := 0
  oom : Nat → Nat → Bool := fun _ _ => false
  calls : Nat := 0
  pick : Nat → Nat := fun _ => 0
  picks : Nat := 0
  caught : List Caught := []
deriving Inhabited

inductive Outcome (α : Type) where
  | ok (a : α) (m : Mem)
  | threw (p : Ptr) (m : Mem)
  | ub (k : UB) (s : Site)
  /-- The program ended itself. The memory is what it left, for claims about what happened before. -/
  | aborted (why : String) (m : Mem)
  | stuck (why : String) (s : Site)
  | outOfFuel
deriving Inhabited

namespace Outcome

/-- The execution hit undefined behaviour. -/
def isUB : Outcome α → Bool
  | .ub _ _ => true
  | _ => false

/-- The execution finished inside the modelled language without undefined behaviour. -/
def isDefined : Outcome α → Bool
  | .ok _ _ | .threw _ _ | .aborted _ _ => true
  | _ => false

end Outcome

def M (α : Type) := Mem → Outcome α

namespace M

@[inline] protected def pure (a : α) : M α := fun m => .ok a m

@[inline] protected def bind (x : M α) (f : α → M β) : M β := fun m =>
  match x m with
  | .ok a m' => f a m'
  | .threw p m' => .threw p m'
  | .ub k s => .ub k s
  | .aborted w m' => .aborted w m'
  | .stuck w s => .stuck w s
  | .outOfFuel => .outOfFuel

instance : Monad M where
  pure := M.pure
  bind := M.bind

@[simp] theorem pure_apply (a : α) (m : Mem) : (pure a : M α) m = .ok a m := rfl

theorem bind_apply (x : M α) (f : α → M β) (m : Mem) :
    (x >>= f) m = match x m with
      | .ok a m' => f a m'
      | .threw p m' => .threw p m'
      | .ub k s => .ub k s
      | .aborted w m' => .aborted w m'
      | .stuck w s => .stuck w s
      | .outOfFuel => .outOfFuel := rfl

@[simp] theorem bind_of_ok {x : M α} {f : α → M β} {m m' : Mem} {a : α} (h : x m = .ok a m') :
    (x >>= f) m = f a m' := by simp [bind_apply, h]

@[simp] theorem pure_bind' (a : α) (f : α → M β) : (pure a >>= f) = f a := rfl

instance : LawfulMonad M := LawfulMonad.mk'
  (id_map := by intro _ x; funext m; show M.bind x _ m = _; unfold M.bind; cases x m <;> rfl)
  (pure_bind := by intros; rfl)
  (bind_assoc := by
    intro _ _ _ x f g; funext m
    show M.bind (M.bind x f) g m = M.bind x (fun a => M.bind (f a) g) m
    unfold M.bind; cases x m <;> rfl)

@[inline] def ub (k : UB) (s : Site) : M α := fun _ => .ub k s
@[inline] def stuck (w : String) (s : Site) : M α := fun _ => .stuck w s
@[inline] def aborted (w : String) : M α := fun m => .aborted w m
@[inline] def outOfFuel : M α := fun _ => .outOfFuel
@[inline] def throwPtr (p : Ptr) : M α := fun m => .threw p m
@[inline] def getMem : M Mem := fun m => .ok m m

@[simp] theorem ub_apply (k : UB) (s : Site) (m : Mem) : (ub k s : M α) m = .ub k s := rfl
@[simp] theorem stuck_apply (w : String) (s : Site) (m : Mem) : (stuck w s : M α) m = .stuck w s := rfl
@[simp] theorem aborted_apply (w : String) (m : Mem) : (aborted w : M α) m = .aborted w m := rfl
@[simp] theorem outOfFuel_apply (m : Mem) : (outOfFuel : M α) m = .outOfFuel := rfl

/-- LLVM `invoke`: `ok` runs after a normal return, `unwind` after a throw by `x` only. -/
@[inline] def invoke (x : M α) (ok : α → M β) (unwind : Ptr → M β) : M β := fun m =>
  match x m with
  | .ok a m' => ok a m'
  | .threw p m' => unwind p m'
  | .ub k s => .ub k s
  | .aborted w m' => .aborted w m'
  | .stuck w s => .stuck w s
  | .outOfFuel => .outOfFuel

end M

/-- Fail with `k` when `bad` holds. -/
@[inline] def guardUB (bad : Bool) (k : UB) (s : Site) : M Unit :=
  if bad then M.ub k s else pure ()

/-! ## Integer operations -/

@[inline] def b2i (w : Nat) (b : Bool) : BitVec w := if b then 1#w else 0#w

@[inline] def addS (x y : BitVec w) (s : Site) : M (BitVec w) :=
  if x.saddOverflow y then M.ub .signedOverflow s else pure (x + y)
@[inline] def subS (x y : BitVec w) (s : Site) : M (BitVec w) :=
  if x.ssubOverflow y then M.ub .signedOverflow s else pure (x - y)
@[inline] def mulS (x y : BitVec w) (s : Site) : M (BitVec w) :=
  if x.smulOverflow y then M.ub .signedOverflow s else pure (x * y)
@[inline] def addU (x y : BitVec w) (s : Site) : M (BitVec w) :=
  if x.uaddOverflow y then M.ub .unsignedWrapAssumed s else pure (x + y)
@[inline] def subU (x y : BitVec w) (s : Site) : M (BitVec w) :=
  if x.usubOverflow y then M.ub .unsignedWrapAssumed s else pure (x - y)
@[inline] def mulU (x y : BitVec w) (s : Site) : M (BitVec w) :=
  if x.umulOverflow y then M.ub .unsignedWrapAssumed s else pure (x * y)

@[inline] def udivC (x y : BitVec w) (s : Site) : M (BitVec w) :=
  if y == 0#w then M.ub .divByZero s else pure (x / y)
@[inline] def uremC (x y : BitVec w) (s : Site) : M (BitVec w) :=
  if y == 0#w then M.ub .divByZero s else pure (x % y)
@[inline] def sdivC (x y : BitVec w) (s : Site) : M (BitVec w) :=
  if y == 0#w then M.ub .divByZero s
  else if x == BitVec.intMin w && y == BitVec.allOnes w then M.ub .divOverflow s
  else pure (x.sdiv y)
@[inline] def sremC (x y : BitVec w) (s : Site) : M (BitVec w) :=
  if y == 0#w then M.ub .divByZero s
  else if x == BitVec.intMin w && y == BitVec.allOnes w then M.ub .divOverflow s
  else pure (x.srem y)
/-- `sdiv exact`, emitted for pointer subtraction. -/
@[inline] def sdivExact (x y : BitVec w) (s : Site) : M (BitVec w) :=
  if y == 0#w then M.ub .divByZero s
  else if x.srem y != 0#w then M.ub .inexactDiv s
  else pure (x.sdiv y)

@[inline] def shlC (x y : BitVec w) (s : Site) : M (BitVec w) :=
  if y.toNat < w then pure (x <<< y.toNat) else M.ub .shiftAmount s
@[inline] def lshrC (x y : BitVec w) (s : Site) : M (BitVec w) :=
  if y.toNat < w then pure (x >>> y.toNat) else M.ub .shiftAmount s
@[inline] def ashrC (x y : BitVec w) (s : Site) : M (BitVec w) :=
  if y.toNat < w then pure (x.sshiftRight y.toNat) else M.ub .shiftAmount s

/-! ## Memory -/

namespace Kind
def writable : Kind → Bool
  | .const => false
  | _ => true
end Kind

namespace Mem

def block? (m : Mem) : BlockId → Option Block
  | .dyn n => m.dyn[n]?
  | .glob g => m.glob.lookup g
  | .code _ => none

def setGlob (g : String) (bl : Block) : List (String × Block) → List (String × Block)
  | [] => []
  | (k, b) :: rest => if k == g then (k, bl) :: rest else (k, b) :: setGlob g bl rest

def setBlock (m : Mem) (b : BlockId) (bl : Block) : Mem :=
  match b with
  | .dyn n => { m with dyn := m.dyn.setIfInBounds n bl }
  | .glob g => { m with glob := setGlob g bl m.glob }
  | .code _ => m

/-- Apply `f` to one block in place. -/
def modifyBlock (m : Mem) (b : BlockId) (f : Block → Block) : Mem :=
  match b with
  | .dyn n => { m with dyn := m.dyn.modify n f }
  | .glob g => { m with glob := m.glob.map fun (k, bl) => if k == g then (k, f bl) else (k, bl) }
  | .code _ => m

/-- The size of what `b` names, if this library or the memory describes it. A function counts as one
object that is not empty, so two functions have different addresses. So does a heap block of no bytes,
because the allocators return a different address for each. -/
def extent? (m : Mem) : BlockId → Option Nat
  | .code _ => some 1
  | b => (m.block? b).map fun bl => match bl.kind with
    | .malloc | .new | .newArray => max 1 bl.data.size
    | _ => bl.data.size

/-- Whether pointers to offset `i` of `b` and to offset `j` of `c` may be equal although the blocks differ.
Storage whose lifetime is over can be used again, a constant without a name may share its storage with
another constant, and an address outside a block or just past it may be that of another. -/
def mayMeet (m : Mem) (b : BlockId) (i : Int) (n : Nat) (c : BlockId) (j : Int) (k : Nat) : Bool :=
  let ended (x : BlockId) := (m.block? x).any (!·.live)
  let const (x : BlockId) := (m.block? x).any (·.kind == .const)
  let named (x : BlockId) := (m.block? x).any (·.named)
  ended b || ended c || (const b && const c && !(named b && named c)) || (i == n && j == 0) || (j == k && i == 0)
    || decide (i < 0 ∨ n < i ∨ j < 0 ∨ k < j)

/-- Append a block and return its pointer. -/
def push (m : Mem) (bl : Block) : Ptr × Mem :=
  (.loc (.dyn m.dyn.size) 0, { m with dyn := m.dyn.push bl })

inductive Fault where
  | ub (k : UB)
  | stuck (w : String)
deriving Repr, DecidableEq

/-- Validate an access of `n` bytes at `p`, in the order the sanitizers check it. -/
def access (m : Mem) (p : Ptr) (n al : Nat) (write : Bool) : Except Fault (BlockId × Nat) :=
  match p with
  | .null => .error (.ub .nullDeref)
  | .loc b off =>
    match m.block? b with
    | none => .error (.stuck "pointer to storage the initial memory does not describe")
    | some bl =>
      if al > 1 && !(bl.align % al == 0 && off % al == 0) then .error (.ub .misaligned)
      else if !bl.live then
        .error (.ub (if bl.kind == .stack then .useAfterScope else .useAfterFree))
      else if off < 0 || off + n > bl.data.size then
        .error (.ub (if write then .oobWrite else .oobRead))
      else if write && !bl.kind.writable then .error (.ub .writeConst)
      else .ok (b, off.toNat)

def bytes (m : Mem) (b : BlockId) (off n : Nat) : List Byte :=
  match m.block? b with
  | none => []
  | some bl => (List.range n).map fun i => bl.data.getD (off + i) .undef

def writeAt (d : Array Byte) (off : Nat) : List Byte → Array Byte
  | [] => d
  | x :: xs => writeAt (d.setIfInBounds off x) (off + 1) xs

def write (m : Mem) (b : BlockId) (off : Nat) (xs : List Byte) : Mem :=
  m.modifyBlock b fun bl => { bl with data := writeAt bl.data off xs }

/-- End the lifetime of every stack block created at index `base` or later. -/
def popFrame (m : Mem) (base : Nat) : Mem :=
  { m with dyn := (List.range (m.dyn.size - base)).foldl (fun d i =>
      d.modify (base + i) fun b => if b.kind == .stack then { b with live := false } else b) m.dyn }

end Mem

/-- An answer that C or C++ leaves open. -/
def choose : M Nat := fun m => .ok (m.pick m.picks) { m with picks := m.picks + 1 }

@[simp] theorem choose_apply (m : Mem) :
    choose m = .ok (m.pick m.picks) { m with picks := m.picks + 1 } := rfl

/-- A yes or no that is left open. The first answer of a run is no. -/
def openAnswer : M Bool := do pure ((← choose) % 2 == 1)

@[inline] def liftFault (e : Except Mem.Fault α) (s : Site) : M α :=
  match e with
  | .ok a => pure a
  | .error (.ub k) => M.ub k s
  | .error (.stuck w) => M.stuck w s

/-- Read `n` raw bytes. Indeterminate bytes are returned, not reported. -/
def readBytes (p : Ptr) (n al : Nat) (s : Site) : M (List Byte) := fun m =>
  match m.access p n al false with
  | .ok (b, off) => .ok (m.bytes b off n) m
  | .error (.ub k) => .ub k s
  | .error (.stuck w) => .stuck w s

def writeBytes (p : Ptr) (al : Nat) (xs : List Byte) (s : Site) : M Unit := fun m =>
  match m.access p xs.length al true with
  | .ok (b, off) => .ok () (m.write b off xs)
  | .error (.ub k) => .ub k s
  | .error (.stuck w) => .stuck w s

/-- Little-endian value of stored bytes. -/
def leNat : List Byte → Except Mem.Fault Nat
  | [] => .ok 0
  | .val v :: rest =>
    match leNat rest with
    | .ok r => .ok (v.toNat + 256 * r)
    | .error e => .error e
  | .undef :: _ => .error (.ub .uninitRead)
  | .frag _ _ :: _ => .error (.stuck "pointer representation read as an integer")
  | .nan _ _ :: _ => .error (.stuck "bits of a NaN that an operation produced")

def leBytes (n : Nat) (v : BitVec w) : List Byte :=
  (List.range n).map fun i => .val ((v >>> (8 * i)).setWidth 8)

/-- Load an `n`-byte integer. Reading any indeterminate byte is undefined behaviour. -/
def loadInt (n : Nat) (p : Ptr) (al : Nat) (s : Site) : M (BitVec (8 * n)) := do
  let bs ← readBytes p n al s
  let v ← liftFault (leNat bs) s
  pure (BitVec.ofNat (8 * n) v)

def storeInt (n : Nat) (p : Ptr) (v : BitVec (8 * n)) (al : Nat) (s : Site) : M Unit :=
  writeBytes p al (leBytes n v) s

def ptrBytes : Ptr → List Byte
  | .null => List.replicate 8 (.val 0#8)
  | p => (List.range 8).map fun i => .frag p i

def decodePtr (bs : List Byte) : Except Mem.Fault Ptr :=
  if bs.any (· == .undef) then .error (.ub .uninitRead)
  else if bs == ptrBytes .null then .ok .null
  else match bs with
    | .frag p 0 :: _ =>
      if bs == ptrBytes p then .ok p else .error (.stuck "partial pointer representation")
    | _ => .error (.stuck "integer representation read as a pointer")

def loadPtr (p : Ptr) (al : Nat) (s : Site) : M Ptr := do
  let bs ← readBytes p 8 al s
  liftFault (decodePtr bs) s

def storePtr (p v : Ptr) (al : Nat) (s : Site) : M Unit := writeBytes p al (ptrBytes v) s

/-! ## Pointers -/

@[inline] def Ptr.isNull : Ptr → Bool
  | .null => true
  | _ => false

/-- In-bounds pointer arithmetic: the result must stay within its allocation or one past it. -/
def ptrAdd (p : Ptr) (d : Int) (s : Site) : M Ptr := fun m =>
  match p with
  | .null => if d == 0 then .ok .null m else .ub .nullArith s
  | .loc b off =>
    match m.block? b with
    | none => .stuck "pointer to storage the initial memory does not describe" s
    | some bl =>
      if m.strict && (off + d < 0 || off + d > bl.data.size) then .ub .ptrArith s
      else .ok (.loc b (off + d)) m

/-- Address of an access that follows immediately and checks its own bounds. -/
def ptrIndex (p : Ptr) (d : Int) (s : Site) : M Ptr :=
  match p with
  | .null => if d == 0 then pure .null else M.ub .nullArith s
  | .loc b off => pure (.loc b (off + d))

/-- A member at offset `d` of an element whose address `ptrIndex` formed. Naming a member of a null
pointer is undefined even at offset zero. An access follows and
checks the upper bound; an element before the start of the allocation is reported here. -/
def ptrField (p : Ptr) (d : Nat) (s : Site) : M Ptr :=
  match p with
  | .null => M.ub .nullDeref s
  | .loc b off => if off < 0 then M.ub .ptrArith s else pure (.loc b (off + d))

/-- Pointer arithmetic without the in-bounds promise. -/
def ptrAddRaw (p : Ptr) (d : Int) (s : Site) : M Ptr :=
  match p with
  | .null => if d == 0 then pure .null else M.stuck "integer-valued pointer" s
  | .loc b off => pure (.loc b (off + d))

/-- Index into an array object of `n` elements. `past` permits the one-past-the-end index. -/
def checkIndex (i : Int) (n : Nat) (past : Bool) (s : Site) : M Unit := fun m =>
  if m.strict && (i < 0 || (if past then i > n else i ≥ n)) then .ub .indexOob s else .ok () m

/-- A reference argument may not be null. -/
def checkRef (p : Ptr) (s : Site) : M Unit := if p.isNull then M.ub .nullDeref s else pure ()

def ptrDiff (p q : Ptr) (s : Site) : M (BitVec 64) :=
  match p, q with
  | .null, .null => pure 0#64
  | .loc b i, .loc c j => if b == c then pure (BitVec.ofInt 64 (i - j)) else M.ub .ptrCompare s
  | _, _ => M.ub .ptrCompare s

/-- Relational comparison is defined only within one allocation. -/
def ptrRel (r : Int → Int → Bool) (p q : Ptr) (s : Site) : M Bool :=
  match p, q with
  | .null, .null => pure (r 0 0)
  | .loc b i, .loc c j => if b == c then pure (r i j) else M.ub .ptrCompare s
  | _, _ => M.ub .ptrCompare s

/-- Pointers into one block are equal when their offsets are. Pointers into two blocks differ, except
where the language leaves the answer open. -/
def ptrEq (p q : Ptr) (s : Site) : M Bool := fun m =>
  match p, q with
  | .null, .null => .ok true m
  | .loc b i, .loc c j =>
    if b == c then .ok (i == j) m
    else match m.extent? b, m.extent? c with
      | some n, some k =>
        if m.mayMeet b i n c j k then openAnswer m
        else .ok false m
      | _, _ => .stuck "comparison with storage the initial memory does not describe" s
  | _, _ => .ok false m

/-- A stored truth value is the byte 0 or 1. -/
def checkBool (v : BitVec 8) (s : Site) : M Unit := guardUB (decide (2 ≤ v.toNat)) .badBool s

/-! ## Loops -/

/-- Run `step`, whose first argument continues with the next iteration. Running out of fuel is an
outcome of its own, so it can never be mistaken for termination. -/
def M.loop (step : (σ → M ρ) → σ → M ρ) : Nat → σ → M ρ
  | 0, _ => M.outOfFuel
  | n + 1, x => step (M.loop step n) x

/-! ## Storage duration -/

def alloca (n al : Nat) : M Ptr := fun m =>
  let (p, m') := m.push { kind := .stack, align := al, data := Array.replicate n .undef }
  .ok p m'

def lifetimeStart (p : Ptr) (s : Site) : M Unit := fun m =>
  match p with
  | .loc b _ => .ok () (m.modifyBlock b fun bl =>
      { bl with live := true, data := Array.replicate bl.data.size .undef })
  | .null => .stuck "lifetime of null" s

def lifetimeEnd (p : Ptr) (s : Site) : M Unit := fun m =>
  match p with
  | .loc b _ => .ok () (m.modifyBlock b fun bl => { bl with live := false })
  | .null => .stuck "lifetime of null" s

/-- Run a function body and end the lifetime of its stack storage on every exit. -/
def withFrame (x : M α) : M α := fun m =>
  let base := m.dyn.size
  match x m with
  | .ok a m' => .ok a (m'.popFrame base)
  | .threw p m' => .threw p (m'.popFrame base)
  | .ub k s => .ub k s
  | .aborted w m' => .aborted w (m'.popFrame base)
  | .stuck w s => .stuck w s
  | .outOfFuel => .outOfFuel

/-- The callee's private copy of an aggregate passed by value. -/
def copyParam (p : Ptr) (n al : Nat) (s : Site) : M Ptr := do
  let bs ← readBytes p n 1 s
  let q ← alloca n al
  writeBytes q 1 bs s
  pure q

/-! ## External functions without a contract -/

/-- Constant storage holding the given byte values; 256 marks an indeterminate byte. -/
def Block.ofNats (align : Nat) (vs : List Nat) : Block :=
  { kind := .const, align,
    data := (vs.map fun v => if v < 256 then Byte.val (BitVec.ofNat 8 v) else .undef).toArray }

/-- Part of a constant: byte values as in `Block.ofNats`, or a stored address. -/
inductive Part where
  | bytes (vs : List Nat)
  | ptr (p : Ptr)
deriving Repr, Inhabited

def Part.data : Part → List Byte
  | .bytes vs => vs.map fun v => if v < 256 then Byte.val (BitVec.ofNat 8 v) else .undef
  | .ptr p => ptrBytes p

/-- Constant storage that holds addresses, such as a table of virtual functions. -/
def Block.ofParts (align : Nat) (ps : List Part) : Block :=
  { kind := .const, align, data := (ps.flatMap Part.data).toArray }

/-! ## Variables that exist for the whole run -/

/-- Storage that a model uses without knowing what it holds: a variable, which earlier code may have
changed, or a constant that another file defines. -/
structure Storage where
  name : String
  align : Nat
  size : Nat
  const : Bool := false
deriving DecidableEq, Repr, Inhabited

namespace Storage

def kind (s : Storage) : Kind := if s.const then .const else .global

/-- `s` in memory, holding `data`. -/
def block (s : Storage) (data : Array Byte) : String × Block :=
  (s.name, { kind := s.kind, align := s.align, data })

/-- `s` in memory, holding zeros. -/
def zeroed (s : Storage) : String × Block := s.block (Array.replicate s.size (.val 0#8))

/-- `m` has this storage, with any contents. -/
def present (m : Mem) (s : Storage) : Bool :=
  match m.glob.lookup s.name with
  | some b => b.live && b.kind == s.kind && b.align == s.align && b.data.size == s.size
  | none => false

theorem present_iff {m : Mem} {s : Storage} : s.present m = true ↔
    ∃ b, m.glob.lookup s.name = some b ∧
      b.live = true ∧ b.kind = s.kind ∧ b.align = s.align ∧ b.data.size = s.size := by
  unfold present
  cases m.glob.lookup s.name <;> simp [and_assoc]

end Storage

/-- `m` has every variable that a model lists as its `state`. A model that uses one that is missing
ends in `Outcome.stuck`, so a claim about a model has to start from a memory that has them all. -/
def Mem.hasState (m : Mem) (state : List Storage) : Bool := state.all (Storage.present m)

inductive Val where
  | int (w : Nat) (v : BitVec w)
  | fp (w : Nat) (x : Fp w)
  | ptr (p : Ptr)
  | unit
  /-- The two parts of a small structure that comes back in two registers. -/
  | pair (a b : Val)
  /-- The bytes of a small structure in a register, when members do not use all of them. -/
  | held (bytes : List Byte)
deriving Repr, Inhabited

def Val.int? (w : Nat) : Val → Option (BitVec w)
  | .int w' v => if h : w' = w then some (h ▸ v) else none
  | _ => none

def Val.fp? (w : Nat) : Val → Option (Fp w)
  | .fp w' x => if h : w' = w then some (h ▸ x) else none
  | _ => none

def Val.bool? (v : Val) : Option Bool := (v.int? 1).map (· == 1#1)

def Val.ptr? : Val → Option Ptr
  | .ptr p => some p
  | _ => none

/-- Interpretation of external functions that have no built-in contract. A theorem that depends
on one must state its assumption about this function explicitly.

The memory it receives holds the number of earlier external calls, so `recv`, `time` or a random
source can answer differently each time even when they change nothing else. -/
def Ext := String → List Val → M Val

/-- The interpretation that knows nothing: every external call is outside the model. -/
def Ext.none : Ext := fun f _ => M.stuck ("external function without an assumption: " ++ f) default

/-- One external call. The count goes up by one whatever the interpretation does to it, so an
assumption can say that a function leaves memory as it was without making its answers repeat.
An error in the interpretation is reported at the call, which is the only place it can name. -/
def Ext.call (e : Ext) (f : String) (args : List Val) (s : Site) : M Val := fun m =>
  match e f args m with
  | .ok v m' => .ok v { m' with calls := m.calls + 1 }
  | .threw p m' => .threw p { m' with calls := m.calls + 1 }
  | .aborted w m' => .aborted w { m' with calls := m.calls + 1 }
  | .ub k _ => .ub k s
  | .stuck w _ => .stuck w s
  | .outOfFuel => .outOfFuel

def Ext.int (e : Ext) (w : Nat) (f : String) (args : List Val) (s : Site) : M (BitVec w) := do
  match ← e.call f args s with
  | .int w' v => if h : w' = w then pure (h ▸ v) else M.stuck ("result width of " ++ f) s
  | _ => M.stuck ("result type of " ++ f) s

def Ext.fp (e : Ext) (w : Nat) (f : String) (args : List Val) (s : Site) : M (Fp w) := do
  match ← e.call f args s with
  | .fp w' x => if h : w' = w then pure (h ▸ x) else M.stuck ("result width of " ++ f) s
  | _ => M.stuck ("result type of " ++ f) s

def Ext.bool (e : Ext) (f : String) (args : List Val) (s : Site) : M Bool := do
  pure ((← e.int 1 f args s) == 1#1)

def Ext.ptr (e : Ext) (f : String) (args : List Val) (s : Site) : M Ptr := do
  match ← e.call f args s with
  | .ptr p => pure p
  | _ => M.stuck ("result type of " ++ f) s

/-- A call that returns a structure in two registers. `a` and `b` say which types the parts have. -/
def Ext.pair {α β : Type} (e : Ext) (a : Val → Option α) (b : Val → Option β) (f : String)
    (args : List Val) (s : Site) : M (α × β) := do
  match ← e.call f args s with
  | .pair x y =>
    match a x, b y with
    | some x, some y => pure (x, y)
    | _, _ => M.stuck ("result type of " ++ f) s
  | _ => M.stuck ("result type of " ++ f) s

def Ext.unit (e : Ext) (f : String) (args : List Val) (s : Site) : M Unit := do
  let _ ← e.call f args s
  pure ()

end CxxModel
