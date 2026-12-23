import CxxModel.StdString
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

/-- `std::runtime_error(const char*)`. As in `throwMsg`, a null text throws `std::logic_error`. -/
def runtimeError (this what : Ptr) (lim : Option Nat) (s : Site) : M Unit := do
  storePtr this (.loc (.glob "_ZTVSt13runtime_error") 16) 8 s
  unlessNull what (throwStd "std::logic_error" s) (do
    let t ← newText ((← cstring what lim s).map .val) s
    storePtr (← ptrAdd this 8 s) t 8 s) s

/-- The destructor of `std::runtime_error`. -/
def dropRuntimeError (this : Ptr) (s : Site) : M Unit := do
  storePtr this (.loc (.glob "_ZTVSt13runtime_error") 16) 8 s
  dropText (← loadPtr (← ptrAdd this 8 s) 8 s) s

/-- The longest text that an exception can hold (`max_size` of the older `std::string`). -/
def longestText : Nat := 4611686018427387897

/-- A constructor of `std::out_of_range`. Its base class `std::logic_error` is made first, with the text. -/
def outOfRangeWith (this : Ptr) (text : M (List Byte)) (s : Site) : M Unit := do
  storePtr this (.loc (.glob "_ZTVSt11logic_error") 16) 8 s
  let t ← newText (← text) s
  storePtr (← ptrAdd this 8 s) t 8 s
  storePtr this (.loc (.glob "_ZTVSt12out_of_range") 16) 8 s

/-- `std::out_of_range(const char*)`. As in `throwMsg`, a null text throws `std::logic_error`. -/
def outOfRange (this what : Ptr) (lim : Option Nat) (s : Site) : M Unit :=
  outOfRangeWith this
    (unlessNull what (throwStd "std::logic_error" s) (do pure ((← cstring what lim s).map .val)) s) s

/-- `std::out_of_range(const std::string&)`. It copies as many characters as the string says it has. -/
def outOfRangeStr (this what : Ptr) (s : Site) : M Unit :=
  outOfRangeWith this (do
    if (← StdString.size what s).toNat > longestText then throwStd "std::length_error" s
    else StdString.copied (← StdString.contents what s) s) s

/-- The destructor of `std::out_of_range`, which ends as the one of its base class. -/
def dropOutOfRange (this : Ptr) (s : Site) : M Unit := do
  storePtr this (.loc (.glob "_ZTVSt11logic_error") 16) 8 s
  dropText (← loadPtr (← ptrAdd this 8 s) 8 s) s

/-! ## Throwing and handling -/

/-- `__cxa_throw`. `release` is the destructor of the object, or null. -/
def raise (p : Ptr) (ty : String) (release : Ptr) (s : Site) : M α := fun m =>
  match p with
  | .loc b _ => .threw p (m.modifyBlock b fun bl => { bl with kind := .exn ty, release })
  | .null => .stuck "throwing a null exception" s

/-- The models of the destructors of the program's own exception classes, by the destructor's name. -/
abbrev Release := String → Option (Ptr → M Unit)

/-- End the life of an exception that nothing handles any more. -/
def destroy (p : Ptr) (s : Site) (own : Release := fun _ => none) : M Unit := do
  let m ← M.getMem
  match p with
  | .null => M.stuck "destroying a null exception" s
  | .loc b _ =>
    match m.block? b with
    | none => M.stuck "destroying an unknown exception" s
    | some bl => match bl.release with
      | Ptr.null => pure ()
      | Ptr.loc (.code "_ZNSt13runtime_errorD1Ev") 0 => dropRuntimeError p s
      | Ptr.loc (.code "_ZNSt12out_of_rangeD1Ev") 0 => dropOutOfRange p s
      | Ptr.loc (.code name) 0 => ((own name).getD
          (fun _ => M.stuck "destroying an exception whose destructor has no rule" s)) p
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
def endCatch (s : Site) (own : Release := fun _ => none) : M Unit := do
  match (← M.getMem).caught with
  | [] => M.stuck "a handler ended, but none was active" s
  | c :: rest =>
    if c.handlers > 1 then
      fun m => .ok () { m with caught := { c with handlers := c.handlers - 1 } :: rest }
    else do
      fun m => .ok () { m with caught := rest }
      if c.rethrown then pure () else destroy c.p s own

/-- `__cxa_rethrow`: throw the exception that is being handled again. Without one the program would end, but
a caller that the model does not cover may be handling one. -/
def rethrow (s : Site) : M α := fun m =>
  match m.caught with
  | [] => .stuck "`throw;` while the model knows of no exception that is being handled" s
  | c :: rest =>
    if c.rethrown then .stuck "rethrowing an exception that is already leaving its handler" s
    else .threw c.p { m with caught := { c with rethrown := true } :: rest }

/-! ## Choosing a handler

A handler takes an exception of its own type or of a class derived from it. A library class has its
C++ name. Any other type has the name of its type information, as the runtime compares names too. -/

/-- Types of the program that can be thrown, each with the classes it is derived from, nearest first. -/
abbrev Classes := List (String × List String)

/-- What a class of the library is derived from. -/
def libraryBases : String → Option (List String)
  | "std::exception" => some []
  | "std::bad_alloc" | "std::bad_cast" | "std::bad_exception" | "std::bad_function_call"
  | "std::bad_optional_access" | "std::bad_typeid" | "std::bad_variant_access" | "std::bad_weak_ptr"
  | "std::logic_error" | "std::runtime_error" => some ["std::exception"]
  | "std::bad_array_new_length" => some ["std::bad_alloc", "std::exception"]
  | "std::domain_error" | "std::invalid_argument" | "std::length_error" | "std::out_of_range" =>
    some ["std::logic_error", "std::exception"]
  | "std::overflow_error" | "std::range_error" | "std::underflow_error" =>
    some ["std::runtime_error", "std::exception"]
  | _ => none

inductive Choice where
  | takes (handler : Nat)
  | passes
  /-- The class is thrown somewhere that the model does not cover, so its bases are not known. -/
  | unknown
deriving DecidableEq, Repr

/-- The first handler for the type `ty`. A handler without a type is `catch (...)`. -/
def choose (own : Classes) (ty : String) : List (Option String × Nat) → Choice
  | [] => .passes
  | (none, id) :: _ => .takes id
  | (some h, id) :: rest =>
    if h == ty then .takes id
    else match (libraryBases ty).orElse fun _ => own.lookup ty with
      | none => .unknown
      | some bases => if bases.contains h then .takes id else choose own ty rest

/-- The bytes of a library exception. The rules that throw one leave them out, because only a handler
with a type can read them. What the message pointer leads to is not described, so reading it is `stuck`. -/
def libraryObject (ty : String) : Array Byte :=
  let bytes (p : Ptr) := (Array.range 8).map (Byte.frag p)
  let name := (ty.drop 5).toString
  let table := bytes (.loc (.glob s!"_ZTVSt{name.length}{name}") 16)
  let withMessage := ty == "std::logic_error" || ty == "std::runtime_error"
    || (libraryBases ty).any fun bs => bs.contains "std::logic_error" || bs.contains "std::runtime_error"
  if withMessage then table ++ bytes (.loc (.glob "the message of an exception") 0) else table

/-- What a landing pad does with an exception: choose a handler, else clean up (0) or let it pass. -/
def select (p : Ptr) (handlers : List (Option String × Nat)) (cleanup : Bool) (own : Classes) (s : Site) :
    M (BitVec 32) := fun m =>
  match p with
  | .null => .stuck "a landing pad without an exception" s
  | .loc b _ => match m.block? b with
    | some { kind := .exn ty, live := true, data, .. } => (match choose own ty handlers with
      | .takes id =>
        let m := if data.isEmpty && (libraryBases ty).isSome then
          m.modifyBlock b fun bl => { bl with data := libraryObject ty } else m
        .ok (BitVec.ofNat 32 id) m
      | .passes => if cleanup then .ok 0#32 m else .threw p m
      | .unknown => .stuck "an exception of a class whose bases are not known" s)
    | _ => .stuck "a landing pad without an exception" s

end CxxModel.Exn
