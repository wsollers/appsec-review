import CxxModel.Core
/-!
# CxxModel.Calls

Calls through pointers. The model of the calling function hands the pointer to `Ext.through`, which
finds the function whose address it is. Which functions have a model is not known there: the closed
form of a model supplies a table of them (`Ext.table`), and every other function stays outside.
-/

namespace CxxModel

/-- Types whose values a call passes in one register, or that stand for no result. -/
class Word (α : Type) where
  enc : α → Val
  dec : Val → Option α

instance : Word (BitVec w) where
  enc v := .int w v
  dec
    | .int w' v => if h : w' = w then some (h ▸ v) else none
    | _ => none

instance : Word (Fp w) where
  enc x := .fp w x
  dec v := v.fp? w

instance : Word Bool where
  enc b := .int 1 (b2i 1 b)
  dec
    | .int 1 v => some (v == 1#1)
    | _ => none

instance : Word Ptr where
  enc p := .ptr p
  dec
    | .ptr p => some p
    | _ => none

instance : Word Unit where
  enc _ := .unit
  dec
    | .unit => some ()
    | _ => none

/-- The caller and the function disagree about the arguments. C++ leaves such a call undefined, but
it can work on a given machine, so it is reported as outside the model. -/
def otherType : M α := M.stuck "a function called through a pointer of another type" default

/-- Models that can be called with a list of values. -/
class Callable (α : Type) where
  apply : α → List Val → M Val

instance [Word α] : Callable (M α) where
  apply x
    | [] => do pure (Word.enc (← x))
    | _ => otherType

instance [Word α] [Callable β] : Callable (α → β) where
  apply f
    | v :: vs =>
      match Word.dec v with
      | some a => Callable.apply (f a) vs
      | none => otherType
    | [] => otherType

/-- One call through a pointer. Library rules and outside functions have no site of their own, so what
they report happens at the call. A function of the model names its own line.

The number of outside calls grows by at least one, and by as many as the function itself makes, so no
two outside calls see the same number. -/
def atCall (s : Site) (x : M α) : M α := fun m =>
  match x m with
  | .ok v m' => .ok v { m' with calls := max m'.calls (m.calls + 1) }
  | .threw p m' => .threw p { m' with calls := max m'.calls (m.calls + 1) }
  | .aborted w m' => .aborted w { m' with calls := max m'.calls (m.calls + 1) }
  | .ub k t => .ub k (if t.fn = "" then s else t)
  | .stuck w t => .stuck w (if t.fn = "" then s else t)
  | .outOfFuel => .outOfFuel

/-- What an outside function does. A site that it names is dropped, because no reader could look it up. -/
def outside (x : M α) : M α := fun m =>
  match x m with
  | .ub k _ => .ub k default
  | .stuck w _ => .stuck w default
  | other => other

/-- A call through `p` of a function that returns an `α`. A pointer to anything but the start of a
function is outside the model: what then runs is not C++. -/
def Ext.through (e : Ext) (α : Type) [Word α] (p : Ptr) (args : List Val) (s : Site) : M α :=
  match p with
  | .null => M.ub .nullDeref s
  | .loc (.code f) 0 => do
    match Word.dec (← atCall s (e f args)) with
    | .some a => pure a
    | .none => M.stuck ("result type of " ++ f) s
  | _ => M.stuck "call through a pointer that is not the address of a function" s

/-- `ext` extended with the functions that a pointer may lead to and that have a model.

Such a function can make calls through pointers itself, so a chain of calls can go on forever. Each
call through the table uses up one unit of the last argument. A chain that is longer runs out of
fuel, as a loop does: it counts as unfinished and never as safe. -/
def Ext.table (fs : Ext → List (String × (List Val → M Val))) (ext : Ext) : Nat → Ext
  | 0 => fun _ _ => M.outOfFuel
  | depth + 1 => fun f args =>
    match (fs (Ext.table fs ext depth)).lookup f with
    | .some g => g args
    | .none => outside (ext f args)

/-! ## Pointers to member functions

The compiler stores one as two words, as the Itanium C++ ABI says. The second is added to the address
of the object. The first is the address of the function, or one more than an offset into the table of
virtual functions. That ABI keeps the addresses of functions even, so the lowest bit tells which it is.

The model reads the first word as a pointer. Memory that holds a number there is outside the model. -/

/-- The lowest bit of the first word. -/
def memberBit (p : Ptr) (s : Site) : M (BitVec 64) :=
  match p with
  | .null | .loc (.code _) 0 => pure 0#64
  | _ => M.stuck "pointer to a member function that is not the address of a function" s

/-- The offset into the table of virtual functions. An address has none, so this is never reached
after `memberBit`. -/
def memberSlot (_ : Ptr) (s : Site) : M (BitVec 64) := M.stuck "pointer to a virtual member function" s

/-! ## Equations for proofs -/

@[simp] theorem memberBit_code (f : String) (s : Site) : memberBit (.loc (.code f) 0) s = pure 0#64 := rfl

@[simp] theorem Ext.through_null (e : Ext) (α : Type) [Word α] (args : List Val) (s : Site) :
    e.through α .null args s = M.ub .nullDeref s := rfl

theorem Ext.through_code (e : Ext) (α : Type) [Word α] (f : String) (args : List Val) (s : Site) :
    e.through α (.loc (.code f) 0) args s = (do
      match Word.dec (← atCall s (e f args)) with
      | .some a => pure a
      | .none => M.stuck ("result type of " ++ f) s) := rfl

@[simp] theorem Ext.table_zero (fs : Ext → List (String × (List Val → M Val))) (ext : Ext) (f : String)
    (args : List Val) : Ext.table fs ext 0 f args = M.outOfFuel := rfl

theorem Ext.table_succ (fs : Ext → List (String × (List Val → M Val))) (ext : Ext) (depth : Nat) (f : String)
    (args : List Val) : Ext.table fs ext (depth + 1) f args =
      match (fs (Ext.table fs ext depth)).lookup f with
      | .some g => g args
      | .none => outside (ext f args) := rfl

@[simp] theorem dec_enc_int (v : BitVec w) : (Word.dec (Word.enc v) : Option (BitVec w)) = some v := by
  simp [Word.enc, Word.dec]

@[simp] theorem dec_enc_fp (x : Fp w) : (Word.dec (Word.enc x) : Option (Fp w)) = some x := by
  simp [Word.enc, Word.dec, Val.fp?]

@[simp] theorem dec_enc_bool (b : Bool) : (Word.dec (Word.enc b) : Option Bool) = some b := by
  cases b <;> rfl

@[simp] theorem dec_enc_ptr (p : Ptr) : (Word.dec (Word.enc p) : Option Ptr) = some p := rfl

@[simp] theorem dec_enc_unit (u : Unit) : (Word.dec (Word.enc u) : Option Unit) = some u := rfl

end CxxModel
