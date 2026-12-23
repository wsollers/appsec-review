import CxxModel.Libc
/-!
# CxxModel.Exceptions

Rules for catching and rethrowing C++ exceptions, after the C++ runtime (libsupc++), and for the
library exception classes that carry a message.

`Mem.caught` is the runtime's list of exceptions that are being handled, innermost first. A run in
which the runtime would be used in a way that compiled C++ never does is `stuck`, not guessed.
-/

namespace CxxModel.Exn
open CxxModel Libc

/-- Whether `p` is an exception that was thrown and not yet destroyed. -/
def isThrown (m : Mem) : Ptr → Bool
  | .loc b _ => match m.block? b with
    | some { kind := .exn ty, live := true, .. } => ty != ""
    | _ => false
  | .null => false

/-! ## The text of an exception

An exception with a message holds a pointer to shared text on the heap. Its length, capacity and
number of extra owners are in the 24 bytes before it. -/

/-- The empty text, which is one constant of the library. -/
def noText : Ptr := .loc (.glob "_ZNSs4_Rep20_S_empty_rep_storageE") 24

/-- libstdc++ rounds a request of more than a page up to whole pages, counting 32 bytes for `malloc`. -/
def textCapacity (n : Nat) : Nat :=
  if n + 57 > 4096 then n + (4096 - (n + 57) % 4096) else n

def newText (bs : List Byte) (s : Site) : M Ptr := do
  if bs.isEmpty then pure noText
  else
    let cap := textCapacity bs.length
    let p ← opNew .new (BitVec.ofNat 64 (cap + 25)) s
    storeInt 8 p (BitVec.ofNat 64 bs.length) 8 s
    storeInt 8 (← ptrAdd p 8 s) (BitVec.ofNat 64 cap) 8 s
    storeInt 4 (← ptrAdd p 16 s) 0#32 4 s
    let t ← ptrAdd p 24 s
    writeBytes t 1 (bs ++ [.val 0]) s
    pure t

def dropText (t : Ptr) (s : Site) : M Unit := do
  if t == noText then pure ()
  else
    let owners ← ptrAdd t (-8) s
    let n ← loadInt 4 owners 4 s
    storeInt 4 owners (n - 1) 4 s
    if n.toInt ≤ 0 then opDelete .new (← ptrAdd t (-24) s) s

/-- `std::runtime_error(const char*)`. As in `throwMsg`, no text at all throws `std::logic_error`. -/
def runtimeError (this what : Ptr) (s : Site) : M Unit := do
  if what.isNull then throwStd "std::logic_error" s
  else
    let n ← strlen what s
    let t ← newText (← readBytes what n.toNat 1 s) s
    storePtr this (.loc (.glob "_ZTVSt13runtime_error") 16) 8 s
    storePtr (← ptrAdd this 8 s) t 8 s

/-- The destructor of `std::runtime_error`. -/
def dropRuntimeError (this : Ptr) (s : Site) : M Unit := do
  storePtr this (.loc (.glob "_ZTVSt13runtime_error") 16) 8 s
  dropText (← loadPtr (← ptrAdd this 8 s) 8 s) s

/-! ## Throwing and handling -/

/-- `__cxa_throw`. `release` is the destructor of the object, or null. -/
def raise (p : Ptr) (ty : String) (release : Ptr) (s : Site) : M α := fun m =>
  match p with
  | .loc b _ => .threw p (m.modifyBlock b fun bl => { bl with kind := .exn ty, release })
  | .null => .stuck "throwing a null exception" s

/-- End the life of an exception that nothing handles any more. -/
def destroy (p : Ptr) (s : Site) : M Unit := do
  let m ← M.getMem
  match p with
  | .null => M.stuck "destroying a null exception" s
  | .loc b _ =>
    match m.block? b with
    | none => M.stuck "destroying an unknown exception" s
    | some bl => match bl.release with
      | Ptr.null => pure ()
      | Ptr.loc (.code "_ZNSt13runtime_errorD1Ev") 0 => dropRuntimeError p s
      | _ => M.stuck "destroying an exception whose destructor has no rule" s
    fun m => .ok () (m.modifyBlock b fun bl => { bl with live := false })

/-- `__cxa_begin_catch`: `p` becomes the exception that is being handled. -/
def beginCatch (p : Ptr) (s : Site) : M Ptr := fun m =>
  if !isThrown m p then .stuck "handling something that is not a thrown exception" s
  else match m.caught with
    | c :: rest =>
      if c.p == p then .ok p { m with caught := { p, handlers := c.handlers + 1 } :: rest }
      else if rest.any (·.p == p) then .stuck "handling an outer exception again" s
      else .ok p { m with caught := { p } :: m.caught }
    | [] => .ok p { m with caught := [{ p }] }

/-- `__cxa_end_catch`. The last handler to end destroys the exception, unless it was rethrown. -/
def endCatch (s : Site) : M Unit := do
  match (← M.getMem).caught with
  | [] => M.stuck "a handler ended, but none was active" s
  | c :: rest =>
    if c.handlers > 1 then
      fun m => .ok () { m with caught := { c with handlers := c.handlers - 1 } :: rest }
    else do
      fun m => .ok () { m with caught := rest }
      if c.rethrown then pure () else destroy c.p s

/-- `__cxa_rethrow`: throw the exception that is being handled again. -/
def rethrow (s : Site) : M α := fun m =>
  match m.caught with
  | [] => .aborted "std::terminate" m
  | c :: rest =>
    if c.rethrown then .stuck "rethrowing an exception that is already leaving its handler" s
    else .threw c.p { m with caught := { c with rethrown := true } :: rest }

end CxxModel.Exn
