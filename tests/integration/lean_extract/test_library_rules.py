"""What the library rules report, in the Lean container.

A rule must report every undefined operation that the standard allows for a call, also behind the point
where the installed library stops. And it must leave open what the standard leaves open.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.extract.library import LeanBuild
from appsec_review.lean.runner import LeanContainerRunner

ROOT = Path(__file__).resolve().parents[3]

SETUP = """
import CxxModel
import CxxModel.Harness
open CxxModel Libc StdString

def at' : Site := ⟨"test", 0⟩
def text (l : List Nat) : List Byte := l.map fun b => .val (BitVec.ofNat 8 b)
def bad : List Byte := [.undef]
def P (i : Nat) (o : Int := 0) : Ptr := .loc (.dyn i) o
def mem (bs : List (List Byte)) (kind : Kind := .malloc) : Mem :=
  { dyn := (bs.map fun b => { kind, data := b.toArray : Block }).toArray }

/-- How a call ends. -/
def ends (r : Outcome α) : String :=
  match r with
  | .ok .. => "ok"
  | .threw p m => Harness.exnType m p
  | .ub k _ => toString (repr k)
  | .aborted .. => "aborted"
  | .stuck .. => "stuck"
  | .outOfFuel => "fuel"
def answer (r : Outcome α) : Option α := match r with | .ok a _ => some a | _ => none
def says (what : String) (r : Outcome α) : Bool := (ends r).endsWith what

def node (color : Nat) (parent left right : Ptr) : List Byte :=
  text [color, 0, 0, 0] ++ List.replicate 4 .undef ++ ptrBytes parent ++ ptrBytes left ++ ptrBytes right

/-- A string object in block 0 with the bytes `l` as its text, next to the blocks `more`. -/
def withString (l : List Byte) (more : List (List Byte)) (size : Nat := l.length) : Mem :=
  let m := mem (List.replicate 32 .undef :: more)
  let init : M Unit := do
    storePtr (P 0) (P 0 16) 8 at'
    storeInt 8 (P 0 8) (BitVec.ofNat 64 size) 8 at'
    writeBytes (P 0 16) 1 (l ++ text [0]) at'
  match init m with | .ok _ m' => m' | _ => m

/-- The string object in block 0 without a length. -/
def noLength (m : Mem) : Mem :=
  let cleared (l : Array Byte) := l.extract 0 8 ++ Array.replicate 8 .undef ++ l.extract 16 32
  { m with dyn := m.dyn.modify 0 fun b => { b with data := cleared b.data } }
"""

#: Each case has its bad byte after the point where the installed library can stop.
STRICT = {
    "memcmp reads on after a difference": 'says "uninitRead" (memcmp (P 0) (P 1) 2 none none at\' '
    "(mem [text [1] ++ bad, text [2, 0]]))",
    "memcmp needs both blocks whole": 'says "oobRead" (memcmp (P 0) (P 1) 3 none none at\' '
    "(mem [text [1, 1, 1], text [2, 0]]))",
    "bcmp reads on after a difference": 'says "uninitRead" (bcmp (P 0) (P 1) 2 none none at\' '
    "(mem [text [1, 0], text [2] ++ bad]))",
    "memcmp stays inside a member": 'says "subobjectOob" (memcmp (P 0) (P 1) 2 (some 1) none at\' '
    "(mem [text [1, 0], text [2, 0]]))",
    "strcmp needs both terminators": 'says "oobRead" (strcmp (P 0) (P 1) none none at\' '
    "(mem [text [65, 66], text [67, 0]]))",
    "strncmp needs a terminator or n characters": 'says "oobRead" (strncmp (P 0) (P 1) 3 none none at\' '
    "(mem [text [65, 66], text [67, 0]]))",
    "strncmp reads on after a difference": 'says "uninitRead" (strncmp (P 0) (P 1) 2 none none at\' '
    "(mem [text [65] ++ bad, text [66, 0]]))",
    "strncat adds inside a member": 'says "subobjectOob" (strncat (P 0) (P 1) 2 (some 2) none at\' '
    "(mem [text [65, 0, 0, 0], text [66, 67]]))",
    "strncat needs room for its terminator": 'says "oobWrite" (strncat (P 0) (P 1) 1 none none at\' '
    "(mem [text [65, 0], text [66, 67]]))",
    "strncat needs a terminator or n characters": 'says "oobRead" (strncat (P 0) (P 1) 3 none none at\' '
    "(mem [text [0, 0, 0, 0], text [66, 67]]))",
    "strncat reads nothing that it writes": 'says "overlap" (strncat (P 0) (P 0 1) 1 none none at\' '
    "(mem [text [0, 65, 0, 0]]))",
    "strncat reads no NUL that it writes": 'says "libPrecondition" (strncat (P 0) (P 0) 1 none none at\' '
    "(mem [text [0, 65]]))",
    "atoi needs the terminator": 'says "oobRead" (atoi (P 0) none at\' (mem [text [49, 32]]))',
    "atoi needs a number that fits": 'says "libPrecondition" (atoi (P 0) none at\' '
    "(mem [text [50, 49, 52, 55, 52, 56, 51, 54, 52, 56, 0]]))",
    "tolower takes no negative char": 'says "libPrecondition" (tolower (-2) at\' (mem []))',
    "isalnum takes no negative char": 'says "libPrecondition" (isalnum (-2) at\' (mem []))',
    "a tree node without links": 'says "uninitRead" (StdTree.increment (P 0) at\' (mem [List.replicate 32 .undef]))',
    "a tree node of no tree": 'says "nullDeref" (StdTree.increment (P 0) at\' (mem [node 0 .null .null .null]))',
    "a tree node that is too short": 'says "oobRead" (StdTree.increment (P 0) at\' (mem [(node 0 .null .null .null).take 24]))',
    "links that never end": 'ends (StdTree.increment (P 0) at\' '
    '(mem [node 0 .null .null (P 1), node 0 .null (P 1) .null])) == "fuel"',
    "strlen stays inside a member": 'says "subobjectOob" (strlen (P 0) (some 2) at\' (mem [text [65, 66, 67, 0]]))',
    "strchr needs the terminator": 'says "oobRead" (strchr (P 0) 65 none at\' (mem [text [65, 66]]))',
    "crc32 stays inside a member": 'says "subobjectOob" (Zlib.crc32 0 (P 0) 2 (some 1) at\' (mem [text [1, 2]]))',
    "%s does not print null": 'says "libPrecondition" (snprintf (P 0) 8 [.str .null none] none at\' (mem [text [1, 2]]))',
    "%.3s does not print null": 'says "libPrecondition" (snprintf (P 0) 8 [.strPrec 3 .null none] none at\' '
    "(mem [text [1, 2]]))",
    "a message is copied to its end": 'says "oobRead" (throwMsg (α := Unit) "std::length_error" (P 0) none at\' '
    "(mem [text [65]]))",
    "compare reads on after a difference": 'says "uninitRead" (compareStr (P 0) (P 0) at\' '
    "(withString (text [65] ++ bad) []))",
    "find reads on after a match": 'says "uninitRead" (findChar (P 0) 65 0 at\' (withString (text [65] ++ bad) []))',
    "find reads on after a text match": 'says "uninitRead" (findCstr (P 0) (P 1) 0 none at\' '
    "(withString (text [65] ++ bad) [text [65, 0]]))",
    "rfind reads on after a match": 'says "uninitRead" (rfindCstr (P 0) (P 1) 9 none at\' '
    "(withString (bad ++ text [65]) [text [65, 0]]))",
    "compare reads its text before the position": 'says "oobRead" (comparePartCstr (P 0) 9 1 (P 1) none at\' '
    "(withString (text [65]) [text [65]])) || "
    'says "libPrecondition" (comparePartCstr (P 0) 9 1 (P 1) none at\' (withString (text [65]) [text [65]]))',
    "insert needs its text at a bad position": 'says "libPrecondition" (insertN (P 0) 9 (P 1) 3 none at\' '
    "(withString (text [65]) [text [1, 2]]))",
    "append needs its text at a bad length": 'says "libPrecondition" (appendN (P 0) (P 1) (BitVec.allOnes 64) none at\' '
    "(withString (text [65]) [text [1, 2]]))",
    "a string from null": 'says "libPrecondition" (ctorCstr (P 0) .null none at\' (withString [] []))',
    "a string from null with a length": 'says "libPrecondition" (ctorCstrN (P 0) .null 3 none at\' (withString [] []))',
    "a position is at most the length": 'says "libPrecondition" (index (P 0) 2 at\' (withString (text [65]) []))',
    "a position is compared with a length that was set": 'says "libPrecondition" (index (P 0) 0 at\' '
    "(noLength (withString (text [65]) [])))",
    "text inside the object has at most 15 characters": 'says "libPrecondition" (dtor (P 0) at\' '
    "(withString (text [65]) [] 16))",
    "one character that was never set, appended": 'says "uninitRead" (appendN (P 0) (P 1) 1 none at\' '
    "(withString (text [65]) [bad]))",
    "one character that was never set, in a new string": 'says "uninitRead" (ctorCstrN (P 0) (P 1) 1 none at\' '
    "(withString [] [bad]))",
    "one character that was never set, in a copied string": 'says "uninitRead" (ctorCopy (P 1) (P 0) at\' '
    "(withString bad [List.replicate 32 .undef]))",
    "one character that was never set, moved to larger storage": 'says "uninitRead" (appendFill (P 0) 20 66 at\' '
    "(withString bad []))",
    "one character that was never set, in a string that is moved": 'says "libPrecondition" (ctorMove (P 1) (P 0) at\' '
    "(withString bad [List.replicate 32 .undef]))",
    "one character that was never set, moved along": 'says "uninitRead" (insertN (P 0) 0 (P 1) 1 none at\' '
    "(withString bad [text [65]]))",
    "one character that was never set, copied by a template": 'says "uninitRead" (copyChars (P 0) (P 1) (P 1 1) at\' '
    "(mem [bad, bad]))",
    "characters that were never set": 'says "libPrecondition" (appendN (P 0) (P 1) 2 none at\' '
    "(withString (text [65]) [text [66] ++ bad]))",
    "characters that were never set, copied by a template": 'says "libPrecondition" (copyChars (P 0) (P 1) (P 1 2) at\' '
    "(mem [bad ++ bad, text [66] ++ bad]))",
}
#: Without the checks that no sanitizer has, the rules do what the installed library does.
RELAXED = {
    "a string from null": 'says "std::logic_error" (ctorCstr (P 0) .null none at\' '
    "{ withString [] [] with strict := false })",
    "a position is not compared with the length": 'says "ok" (index (P 0) 2 at\' '
    "{ noLength (withString (text [65]) []) with strict := false })",
    "one character that was never set": 'says "uninitRead" (appendN (P 0) (P 1) 1 none at\' '
    "{ withString (text [65]) [bad] with strict := false })",
    "one character that was never set, in a string that is moved": 'says "ok" (ctorMove (P 1) (P 0) at\' '
    "{ withString bad [List.replicate 32 .undef] with strict := false })",
    "characters that were never set": 'says "ok" (appendN (P 0) (P 1) 2 none at\' '
    "{ withString (text [65]) [text [66] ++ bad] with strict := false })",
    "a text that stays where it is": 'says "ok" (assignN (P 0) (P 1) 0 none at\' '
    "{ withString bad [text [66]] with strict := false })",
    "adding an empty text to itself": "answer (strncat (P 0) (P 0) 1 none none at' "
    "{ mem [text [0, 65]] with strict := false }) == some (P 0)",
    "a number too long for an int": "answer (atoi (P 0) none at' "
    "{ mem [text [52, 50, 57, 52, 57, 54, 55, 50, 57, 55, 0]] with strict := false }) == some 1#32",
    "a negative char in lower case": "answer (tolower (-2) at' { mem [] with strict := false }) == some 254#32",
    "insert at a bad position": 'says "std::out_of_range" (insertN (P 0) 9 (P 1) 3 none at\' '
    "{ withString (text [65]) [text [1, 2]] with strict := false })",
}
#: What the standard leaves open has more than one answer.
OPEN = """
def differ : Mem := mem [text [1], text [2]]
#guard answer (memcmp (P 0) (P 1) 1 none none at' differ) == some (-1)
#guard answer (memcmp (P 0) (P 1) 1 none none at' { differ with pick := fun _ => 6 }) == some (-7)
#guard answer (memcmp (P 1) (P 0) 1 none none at' { differ with pick := fun _ => 6 }) == some 7
#guard answer (bcmp (P 0) (P 1) 1 none none at' { differ with pick := fun _ => 255 }) == some 256
#guard answer (isdigit 48 at' { differ with pick := fun _ => 2047 }) == some 2048

#guard answer (isalnum 122 at' { differ with pick := fun _ => 2047 }) == some 2048 && answer (isalnum 95 at' differ) == some 0

#guard answer (strncmp (P 0) (P 1) 1 none none at' (mem [text [65, 66], text [65, 67]])) == some 0
#guard answer (strncmp (P 0) (P 1) 9 none none at' (mem [text [65, 0], text [65, 67, 0]])) == some (-1)
-- No character is read, so the text may be gone.
def gone : Mem := { mem [[], text [65]] with dyn := (mem [[], text [65]]).dyn.modify 0 fun b => { b with live := false } }
#guard answer (strncmp (P 0) (P 1) 0 none none at' gone) == some 0
#guard says "useAfterFree" (strncmp (P 0) (P 1) 1 none none at' gone)
#guard [65, 90, 91, 97, 200, -1].map (fun c => answer (tolower c at' {})) == [97, 122, 91, 97, 200, -1].map some
def parsed (l : List Nat) : Option (BitVec 32) := answer (atoi (P 0) none at' (mem [text l]))
#guard parsed [9, 32, 45, 49, 50, 120, 51, 0] == some (-12) && parsed [43, 48, 55, 0] == some 7
#guard parsed [45, 32, 49, 0] == some 0 && parsed [0] == some 0
#guard parsed [45, 50, 49, 52, 55, 52, 56, 51, 54, 52, 56, 0] == some (BitVec.intMin 32)

def extended (l : List Nat) (n : BitVec 64) (i : Int) : Option (BitVec 8) :=
  answer ((do discard <| strncat (P 0) (P 1) n none none at'; loadInt 1 (P 0 i) 1 at') (mem [text l, text [66, 67, 0]]))
#guard extended [65, 0, 9, 9] 1 1 == some 66#8 && extended [65, 0, 9, 9] 1 2 == some 0#8 && extended [65, 0, 9, 9] 1 3 == some 9#8
#guard extended [65, 0, 9, 9] 9 2 == some 67#8 && extended [65, 0, 9, 9] 9 3 == some 0#8
-- The text that it extends must not change, but the source may be a part of it. The model does not say what happens.
#guard ends (strncat (P 0) (P 0) 1 none none at' (mem [text [65, 66, 0, 0, 0]])) == "stuck"

-- Block 0 is the head of a tree. The nodes 1, 2 and 3 are added in this order, each behind the last.
def three (k : M Ptr) : Option Ptr :=
  let m := mem (node 0 .null (P 0) (P 0) :: List.replicate 3 (List.replicate 32 .undef))
  answer ((do
    StdTree.insertAndRebalance true (P 1) (P 0) (P 0) at'
    StdTree.insertAndRebalance false (P 2) (P 1) (P 0) at'
    StdTree.insertAndRebalance false (P 3) (P 2) (P 0) at'
    k) m)
#guard three (StdTree.parent (P 0) at') == some (P 2)
#guard [1, 2, 3].map (fun i => three (StdTree.increment (P i) at')) == [some (P 2), some (P 3), some (P 0)]
#guard [0, 3, 2].map (fun i => three (StdTree.decrement (P i) at')) == [some (P 3), some (P 2), some (P 1)]
#guard three (StdTree.rebalanceForErase (P 2) (P 0) at') == some (P 2)
#guard three (do discard <| StdTree.rebalanceForErase (P 2) (P 0) at'; StdTree.increment (P 1) at') == some (P 3)
#guard three (do discard <| StdTree.rebalanceForErase (P 3) (P 0) at'; StdTree.increment (P 2) at') == some (P 0)

-- Node 1 is its own parent. The change of the parent's link gives it a right child, which the library then sees.
#guard answer ((do discard <| StdTree.rebalanceForErase (P 1) (P 0) at'; StdTree.child .left (P 0) at')
  (mem [node 0 .null (P 1) (P 2), node 0 (P 1) (P 2) .null, node 0 (P 1) .null .null])) == some (P 2)

/-- "A smaller block gives -1" is what the C library does today and cannot be proven. -/
theorem not_minus_one : ¬ ∀ m : Mem, m.dyn = differ.dyn → m.strict = true →
    answer (memcmp (P 0) (P 1) 1 none none at' m) = some (-1) := by
  intro h
  exact absurd (h { differ with pick := fun _ => 6 } rfl rfl) (by decide)

/-- The sign can. -/
theorem negative (m : Mem) : ∃ r m', signed .lt m = .ok r m' ∧ r.slt 0#32 = true := by
  obtain ⟨r, m', run, h, _⟩ := signed_apply .lt m
  exact ⟨r, m', run, h rfl⟩

-- Storage that was freed can come back at the same address, and a constant without a name can be the same
-- object as another constant.
def freed : Mem := { mem [text [1], text [2]] with dyn := #[{ kind := .malloc, live := false, data := #[] }, { kind := .malloc, data := #[] }] }
#guard answer (ptrEq (P 0) (P 1) at' freed) == some false
#guard answer (ptrEq (P 0) (P 1) at' { freed with pick := fun _ => 1 }) == some true
def constants (a b : Bool) : Mem :=
  { pick := fun _ => 1, dyn := #[{ Block.ofNats 1 [1] with named := a }, { Block.ofNats 1 [1] with named := b }] }
#guard answer (ptrEq (P 0) (P 1) at' (constants false false)) == some true
#guard answer (ptrEq (P 0) (P 1) at' (constants true false)) == some true
#guard answer (ptrEq (P 0) (P 1) at' (constants true true)) == some false
-- The end of one block can be the start of another. Two live blocks, even empty ones, start apart.
#guard answer (ptrEq (P 0 1) (P 1) at' { differ with pick := fun _ => 1 }) == some true
#guard answer (ptrEq (P 0) (P 1) at' { differ with pick := fun _ => 1 }) == some false
#guard answer (ptrEq (P 0) (P 1) at' { mem [[], []] with pick := fun _ => 1 }) == some false

-- An error in what stands for an outside function is reported at the call.
def refuses : Ext := fun _ _ => M.ub .libPrecondition default
#guard match refuses.unit "f" [] at' {} with | .ub .libPrecondition s => s == at' | _ => false
#guard match Ext.none.unit "f" [] at' {} with | .stuck _ s => s == at' | _ => false

-- A structure in two registers. A part of another type is no answer.
def finds (v : Val) : Ext := fun _ _ => pure v
def found (v : Val) : Option (Ptr × BitVec 8) :=
  match (finds v).pair Val.ptr? (Val.int? 8) "f" [] at' {} with
  | .ok r _ => some r
  | _ => none
#guard found (.pair (.ptr (P 0 3)) (.int 8 7)) == some (P 0 3, 7)
#guard found (.pair (.ptr (P 0 3)) (.int 32 7)) == none
#guard found (.pair (.int 8 7) (.ptr (P 0 3))) == none
#guard found (.ptr (P 0 3)) == none
#guard ((.fp 64 .nan : Val).fp? 64).isSome && ((.fp 64 .nan : Val).fp? 32).isNone && ((.int 64 0 : Val).fp? 64).isNone

-- `struct { bool ok; int n; }` in a register: bytes 1 to 3 belong to no member.
def answerAt (p : Ptr) : M (Held 8) := loadHeld 8 [(0, 1), (4, 4)] p 4 at'
def relayed (from' : List Byte) (k : M α) : Outcome α :=
  (do let h ← answerAt (P 0); storeHeld 8 (P 1) h 4 at'; k) (mem [from', List.replicate 8 (.val 0)])
def whole : List Byte := text [1, 9, 9, 9, 5, 0, 0, 0]
def noNumber : List Byte := text [1, 9, 9, 9, 5] ++ List.replicate 3 .undef
-- Members keep their values. Unused bytes lose theirs, even in storage that was cleared before.
#guard answer (relayed whole (loadInt 4 (P 1 4) 4 at')) == some 5#32
#guard answer (relayed whole (loadInt 1 (P 1) 1 at')) == some 1#8
#guard says "uninitRead" (relayed whole (loadInt 1 (P 1 1) 1 at'))
-- A member without a value is no error in the register, only where it is used.
#guard ends (relayed noNumber (pure ())) == "ok"
#guard answer (relayed noNumber (loadInt 1 (P 1) 1 at')) == some 1#8
#guard says "uninitRead" (relayed noNumber (loadInt 4 (P 1 4) 4 at'))
def held (bs : List Byte) : Option (Held 8) := answer (answerAt (P 0) (mem [bs]))
#guard (held whole).map (·.isSet 4 4) == some true && (held whole).map (·.int 4 4) == some (some 5#32)
#guard (held noNumber).map (·.isSet 4 4) == some false && (held noNumber).map (·.int 4 4) == some none
#guard (held whole).map (·.isSet 0 2) == some false && (held whole).map (·.isSet 4 5) == some false
#guard (held whole).map (·.isSet 4 0) == some false
-- The structure itself must still be readable and aligned.
#guard says "oobRead" (answerAt (P 0 4) (mem [whole]))
#guard says "misaligned" (answerAt (P 0 2) (mem [whole ++ whole]))

-- Bit counts and absolute values have one input without a result.
#guard answer (ctlzC 1#32 at' {}) == some 31#32 && answer (ctlzC (BitVec.allOnes 64) at' {}) == some 0#64
#guard answer (cttzC 8#16 at' {}) == some 3#16 && answer (cttzC (BitVec.intMin 64) at' {}) == some 63#64
#guard answer (absC (-5#8) at' {}) == some 5#8 && answer (absC 127#8 at' {}) == some 127#8
#guard says "libPrecondition" (ctlzC 0#32 at' {}) && says "libPrecondition" (cttzC 0#64 at' {})
#guard says "signedOverflow" (absC (BitVec.intMin 32) at' {})

-- An outside function cannot change a structure that it gets by value, and its copy ends with the call.
def fills : Ext := fun _ args => match args with
  | [.ptr p] => do storeInt 4 p 7#32 4 at'; pure (.ptr p)
  | _ => pure .unit
def handed (k : Ptr → M α) : Outcome α :=
  (do let c ← copyParam (P 0) 4 4 at'; let r ← fills.ptr "f" [.ptr c] at'; lifetimeEnd c at'; k r) (mem [text [1, 0, 0, 0]])
#guard answer (handed fun _ => loadInt 4 (P 0) 4 at') == some 1#32
#guard says "useAfterScope" (handed fun r => loadInt 4 r 4 at')
"""

#: Throwing, handling and rethrowing, as the C++ runtime does it. The exception is block 1, its text block 2.
STRINGS = """
def letters (n : Nat) : List Byte := List.replicate n (.val 65#8)
/-- A text of `n` letters in block 0, and room for another string in block 1. -/
def two (n : Nat) (size : Nat := n) : Mem := withString (letters n) [List.replicate 32 .undef] size
def textOf (k : M Ptr) (m : Mem) : Option (List Byte) := answer ((do contents (← k) at') m)

-- A text can be appended to itself, also when it moves to new storage.
#guard textOf (appendStr (P 0) (P 0) at') (two 4) == some (letters 8)
#guard textOf (appendStr (P 0) (P 0) at') (two 12) == some (letters 24)
-- A longer text needs new storage in the string it is assigned to.
#guard textOf (do ctorFill (P 1) 20 66#8 at'; assign (P 0) (P 1) at') (two 4) == some (List.replicate 20 (.val 66#8))
#guard textOf (do ctorCopy (P 1) (P 0) at'; pure (P 1)) (two 15) == some (letters 15)
-- An impossible length is refused before anything is read.
#guard says "std::length_error" (ctorCopy (P 1) (P 0) at' (two 4 (2 ^ 63)))
#guard says "std::length_error" ((do ctorFill (P 1) 1 66#8 at'; assign (P 1) (P 0) at' : M Ptr) (two 4 (2 ^ 63)))
#guard says "std::length_error" ((do ctorFill (P 1) 1 66#8 at'; appendStr (P 1) (P 0) at' : M Ptr) (two 4 (2 ^ 63)))
-- A string built from itself loses its first bytes to the new capacity, which is stored where they were.
#guard textOf (do ctorCopy (P 0) (P 0) at'; pure (P 0)) (two 15 16) ==
  some ((BitVec.ofNat 8 16 :: List.replicate 7 0#8 ++ List.replicate 7 65#8 ++ [0#8]).map .val)
"""

EXCEPTIONS = """
def raisingOf (what : Ptr) (dtor : String) : M Unit := do
  let p ← cxaAllocate 16 at'
  Exn.runtimeError p what none at'
  Exn.raise p "std::runtime_error" (.loc (.code dtor) 0) at'
def raising : M Unit := raisingOf (P 0) "_ZNSt13runtime_errorD1Ev"
def handle (body : M Unit) (f : Ptr → M Unit) : M Unit :=
  M.invoke body (fun _ => pure ()) fun p => do f (← Exn.beginCatch p at')
def again (body : M Unit) : M Unit :=
  handle body fun _ => M.invoke (Exn.rethrow (α := Unit) at') (fun _ => pure ()) fun p => do Exn.endCatch at'; M.throwPtr p
def swallow (body : M Unit) : M Unit := handle body fun _ => Exn.endCatch at'
def after (r : Outcome Unit) : List Bool × Nat := match r with
  | .ok _ m | .threw _ m => (m.dyn.toList.map (·.live), m.caught.length)
  | _ => ([], 99)
def hi : Mem := mem [text [104, 105, 0]]

#guard says "std::runtime_error" (raising hi) && after (raising hi) == ([true, true, true], 0)
-- The last handler destroys the exception and its text. A rethrown one lives on, and no handler is active.
#guard says "ok" (swallow raising hi) && after (swallow raising hi) == ([true, false, false], 0)
#guard says "std::runtime_error" (again raising hi) && after (again raising hi) == ([true, true, true], 0)
#guard after (swallow (again (again raising)) hi) == ([true, false, false], 0)
-- A handler inside a handler ends first.
#guard after (handle raising (fun _ => do swallow raising; Exn.endCatch at') hi) == ([true, false, false, false, false], 0)
#guard after (handle raising (fun _ => swallow raising) hi) == ([true, true, true, false, false], 1)
-- Without a handler in the model, a caller may have one.
#guard says "stuck" (Exn.rethrow (α := Unit) at' hi) && says "stuck" (Exn.endCatch at' (fun _ => none) hi)
#guard says "stuck" (Exn.beginCatch (P 0) at' hi)
-- A destructor without a rule is not skipped. A text is read to its end.
#guard says "stuck" (swallow (raisingOf (P 0) "_ZN1AD1Ev") hi)
#guard says "oobRead" (raisingOf (P 0) "" (mem [text [65]]))
#guard says "libPrecondition" (raisingOf .null "" hi) && says "std::logic_error" (raisingOf .null "" { hi with strict := false })
-- A range error owns its text in the same way, whether it was made from a text or from a string.
def rangeError (make : Ptr → M Unit) : M Unit := do
  let p ← cxaAllocate 16 at'
  make p
  Exn.raise p "std::out_of_range" (.loc (.code "_ZNSt12out_of_rangeD1Ev") 0) at'
def ofText (what : Ptr) : M Unit := rangeError (Exn.outOfRange · what none at')
def ofString (what : Ptr) : M Unit := rangeError (Exn.outOfRangeStr · what at')
#guard says "std::out_of_range" (ofText (P 0) hi) && after (ofText (P 0) hi) == ([true, true, true], 0)
#guard says "ok" (swallow (ofText (P 0)) hi) && after (swallow (ofText (P 0)) hi) == ([true, false, false], 0)
#guard says "oobRead" (ofText (P 0) (mem [text [65]]))
#guard says "libPrecondition" (ofText .null hi) && says "std::logic_error" (ofText .null { hi with strict := false })
-- It copies as many characters as the string has, also when one of them is zero.
def named (cs : List (BitVec 8)) (size : Nat := cs.length) : Mem := withString (cs.map .val) [] size
def lastText (r : Outcome Unit) : List Byte := match r with
  | .threw _ m => ((m.dyn.back?.map (·.data.toList)).getD []).drop 24
  | _ => []
#guard says "std::out_of_range" (ofString (P 0) (named [65#8, 0#8, 66#8]))
#guard lastText (ofString (P 0) (named [65#8, 0#8, 66#8])) == [65#8, 0#8, 66#8, 0#8].map .val
#guard says "std::length_error" (ofString (P 0) (named [65#8] (2 ^ 62)))
#guard says "oobRead" (ofString (P 0) (named [65#8] 40))
#guard says "uninitRead" (ofString (P 0) (withString [.undef] []))
#guard says "libPrecondition" (ofString (P 0) (withString [.val 65, .undef] []))
-- What is left behind is the base class, whose table a later virtual call would use.
#guard match (do Exn.outOfRange (P 1) (P 0) none at'; Exn.dropOutOfRange (P 1) at'; loadPtr (P 1) 8 at')
    (mem [text [104, 105, 0], List.replicate 16 .undef]) with
  | .ok p _ => p == .loc (.glob "_ZTVSt11logic_error") 16
  | _ => false

-- Unless the function knows a model of it, which then runs before the exception is gone.
def own : Exn.Release
  | "_ZN1AD1Ev" => some fun p => storeInt 8 p 7#64 8 at'
  | _ => none
#guard match handle (raisingOf (P 0) "_ZN1AD1Ev") (fun _ => Exn.endCatch at' own) hi with
  | .ok _ m => (m.dyn[1]?.map fun b => (b.live, b.data[0]?)) == some (false, some (.val 7))
  | _ => false

-- The first handler that fits takes the exception: one for its own class, for a base, or for everything.
def known : Exn.Classes := [("_ZTI4Last", ["_ZTI4Next", "std::exception"]), ("_ZTIi", [])]
def choice (ty : String) (cleanup := false) : Outcome (BitVec 32) :=
  let handlers := [(some "_ZTI4Next", 1), (some "std::logic_error", 2), (some "std::exception", 3)]
  (do Exn.select (← cxaAllocateAs ty) handlers cleanup known at') {}
where cxaAllocateAs (ty : String) : M Ptr := do
  let p ← cxaAllocate 8 at'
  fun m => match Exn.raise (α := Unit) p ty .null at' m with
    | .threw p m => .ok p m
    | _ => .outOfFuel
def takes (n : BitVec 32) : Outcome (BitVec 32) → Bool
  | .ok k _ => k == n
  | _ => false
#guard takes 1 (choice "_ZTI4Last") && takes 1 (choice "_ZTI4Next") && takes 3 (choice "std::bad_alloc")
#guard takes 2 (choice "std::out_of_range") && takes 2 (choice "std::logic_error") && takes 3 (choice "std::exception")
-- With no such handler the frame is cleaned up or left. An unknown class is neither.
#guard takes 0 (choice "_ZTIi" true) && says "_ZTIi" (choice "_ZTIi")
#guard says "stuck" (choice "_ZTI5Other") && says "stuck" (choice "_ZTI5Other" true)
-- The object of a library exception appears when a handler can read it. Its message is not described.
def looked (at_ : Int) (n : Nat) : Outcome Unit :=
  M.invoke (throwStd "std::length_error" at' : M Unit) (fun _ => pure ()) (fun p => do
    let _ ← Exn.select p [(some "std::exception", 1)] false [] at'
    let _ ← loadPtr (← ptrAdd p at_ at') n at') {}
#guard says "ok" (looked 0 8) && says "ok" (looked 8 8) && says "oobRead" (looked 16 8)
"""


@pytest.mark.time_budget(900, reason="compiles the Lean support library")
def test_rules_report_every_check_and_leave_the_rest_open(tmp_path: Path) -> None:
    docker = shutil.which("docker")
    if docker is None:
        pytest.skip("docker is not on this machine")
    if not subprocess.run([docker, "image", "ls", "-q", LEAN_IMAGE_TAG_DEFAULT], capture_output=True, check=False).stdout:
        pytest.skip(f"the image {LEAN_IMAGE_TAG_DEFAULT} is not on this machine")
    if not (ROOT / "deploy/dagster/host-pins.toml").is_file():
        pytest.skip("this checkout has no deploy/dagster/host-pins.toml, which pins the images")
    checks = [f"-- {name}\n#guard {test}\n" for table in (STRICT, RELAXED) for name, test in table.items()]
    build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=tmp_path), tmp_path / "lean")
    build.add({"Rules": SETUP + "".join(checks) + OPEN + STRINGS + EXCEPTIONS})
    assert build.compile(["Rules"]) == {}
