"""Rendered statements in the Lean container: every template compiles, and its verdict on an input is right.

The models are small hand-written ones in the form the model generator writes. ``LeanBuild`` takes
the lock that limits the Lean containers of the machine.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
import re
import shutil
import subprocess

import pytest

from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.determination.component import FactWording, Precondition
from appsec_review.lean.determination.proposition import LeanStatement, Property
from appsec_review.lean.determination.render import Form, fact_question, render_statement
from appsec_review.lean.extract.library import LeanBuild
from appsec_review.lean.proof_library import proof_library_modules
from appsec_review.lean.runner import LeanContainerRunner
from tests.unit.lean_determination.examples import FACT, ROOT
from tests.unit.lean_determination.scenes import COPY, NO_UB, SCALE, Scene, T, ensures

NEEDS = ("plain(p, n.toNat)", "writable(out, cap.toNat)", "separate(p, n.toNat, out, cap.toNat)")
HEAD = """\
import CxxModel
set_option linter.unusedVariables false
open CxxModel
def Model.t.NAME.site (i : Nat) : Site := ⟨"t", i⟩
def Model.t.NAME.globals : List (String × Block) := GLOBALS
"""
MODELS = {
    # Copies as many bytes as a 16-bit length in front of them says, after checking it.
    "checked": ("""
def Model.t.checked.run (p : Ptr) (n : BitVec 64) (out : Ptr) (cap : BitVec 64) : M (BitVec 32) := do
  if BitVec.ult n 2#64 then pure 0xffffffff#32 else do
    let l ← loadInt 2 p 1 (site 0)
    let l64 := BitVec.setWidth 64 l
    if BitVec.ult (n - 2#64) l64 then pure 0xffffffff#32
    else if BitVec.ult cap l64 then pure 0xffffffff#32
    else do
      let src ← ptrAdd p 2 (site 1)
      Libc.memcpy out src l64 none none (site 2)
      pure (BitVec.setWidth 32 l)
""", '[("tab", Block.ofNats 1 [1, 2, 3])]'),
    "unchecked": ("""
def Model.t.unchecked.run (p : Ptr) (n : BitVec 64) (out : Ptr) (cap : BitVec 64) : M (BitVec 32) := do
  Libc.memcpy out p n none none (site 2)
  pure 0#32
""", "[]"),
    "scale": ("""
def Model.t.scale.run (fuel : Nat) (count each : BitVec 32) : M (BitVec 32) := do
  pure (count * each)
""", "[]"),
    "granted": ("""
def Model.t.granted.run (token want : Ptr) : M Bool := do
  let a ← loadInt 4 token 1 (site 0)
  let b ← loadInt 4 want 1 (site 1)
  pure (a == b)
""", "[]"),
    # Checks that one number fits into an int, and returns the other.
    "narrow": ("""
def Model.t.narrow.run (x y : Fp 64) : M (Fp 64) := do
  let _ ← fpToSigned 32 x (site 0)
  pure y
""", "[]"),
    # The parameter has the name of a definition in the rendered file.
    "grab": ("""
def Model.t.grab.run (Allowed : BitVec 64) : M (Ptr × Bool) := do
  if BitVec.ult 100#64 Allowed then pure (Ptr.null, false) else do
    let p ← Libc.malloc Allowed (site 0)
    pure (p, true)
""", "[]"),
    # Turns bad input away with exceptions. Too many bytes are only noticed after they were copied.
    "rejects": ("""
def Model.t.rejects.run (fuel : Nat) (p : Ptr) (n : BitVec 64) (out : Ptr) (cap : BitVec 64) : M (BitVec 32) := do
  if fuel = 0 then (fun _ => .outOfFuel)
  else if n == 0#64 then Libc.throwStd "std::length_error" (site 4)
  else if n == 9#64 then (fun m => .aborted "abort" m)
  else if n == 8#64 then do let _ ← loadInt 1 Ptr.null 1 (site 0); Libc.throwStd "std::length_error" (site 4)
  else do
    let l ← loadInt 1 p 1 (site 1)
    if l == 7#8 then do storeInt 1 out l 1 (site 2); Libc.throwStd "std::length_error" (site 4)
    else do
      let _ ← Libc.opNew .new (BitVec.setWidth 64 l) (site 3)
      if BitVec.ult 100#8 l then Libc.throwStd "std::length_error" (site 4)
      else do storeInt 1 out l 1 (site 2); pure 0#32
""", "[]"),
    # Reads one byte at the first pointer in `r` and moves it on. The second one marks the end.
    "next": ("""
def Model.t.next.run (r : Ptr) : M Unit := do
  let cur ← loadPtr r 8 (site 0)
  let _ ← loadInt 1 cur 1 (site 1)
  let rest ← ptrAdd cur 1 (site 2)
  storePtr r rest 8 (site 3)
""", "[]"),
    "never": ("""
def Model.t.never.run (p : Ptr) (n : BitVec 64) (out : Ptr) (cap : BitVec 64) : M (BitVec 32) :=
  Libc.throwStd "std::length_error" (site 0)
""", "[]"),
    # Ends the program on a failed assertion. Eight bytes read through null first, nine end it elsewhere.
    "asserts": ("""
def Model.t.asserts.run (p : Ptr) (n : BitVec 64) (out : Ptr) (cap : BitVec 64) : M (BitVec 32) := do
  if n == 0#64 then Libc.noreturn "assert_failed" (site 4)
  else if n == 9#64 then Libc.abort (site 4)
  else if n == 8#64 then do let _ ← loadInt 1 Ptr.null 1 (site 0); Libc.noreturn "assert_failed" (site 4)
  else if n == 7#64 then Libc.throwStd "std::length_error" (site 4)
  else do
    let l ← loadInt 1 p 1 (site 1)
    storeInt 1 out l 1 (site 2)
    pure (BitVec.setWidth 32 l)
""", "[]"),
    # Allocates and writes what it was told to before the assertion fails.
    "marks": ("""
def Model.t.marks.run (p : Ptr) (n : BitVec 64) (out : Ptr) (cap : BitVec 64) : M (BitVec 32) := do
  let l ← loadInt 1 p 1 (site 0)
  let _ ← Libc.opNew .new (BitVec.setWidth 64 l) (site 1)
  storeInt 1 out l 1 (site 2)
  if n == 1#64 then Libc.noreturn "assert_failed" (site 3)
  else if n == 9#64 then Libc.abort (site 4)
  else pure 0#32
""", "[]"),
    # Sends a struct of which only the first half was ever written.
    "hollow": ("""
def Model.t.hollow.run (p : Ptr) (n : BitVec 64) (out : Ptr) (cap : BitVec 64) : M (BitVec 32) := do
  let reply ← alloca 8 4
  storeInt 4 reply 7#32 4 (site 0)
  Libc.memcpy out reply 8#64 none none (site 1)
  pure 0#32
""", "[]"),
    # Gives an object a larger buffer.
    "regrown": ("""
def Model.t.regrown.run (r : Ptr) : M Unit := do
  let old ← loadPtr r 1 (site 0)
  let new ← Libc.realloc old 32#64 (site 1)
  storePtr r new 1 (site 2)
""", "[]"),
    # Moves an object to the end of a new buffer of its own.
    "nested": ("""
def Model.t.nested.run (r : Ptr) : M Ptr := do
  let new ← Libc.malloc 24#64 (site 0)
  let moved ← ptrAdd new 16 (site 1)
  storePtr moved new 1 (site 2)
  pure moved
""", "[]"),
    # Writes one byte through the pointer in an object.
    "marked": ("""
def Model.t.marked.run (r : Ptr) : M Unit := do
  let p ← loadPtr r 1 (site 0)
  storeInt 1 p 1#8 1 (site 1)
""", "[]"),
    # Releases the buffer of an object and keeps the pointer.
    "emptied": ("""
def Model.t.emptied.run (r : Ptr) : M Unit := do
  let p ← loadPtr r 1 (site 0)
  Libc.free p (site 1)
""", "[]"),
    "ends": ("""
def Model.t.ends.run (p : Ptr) (n : BitVec 64) (out : Ptr) (cap : BitVec 64) : M (BitVec 32) :=
  Libc.noreturn "assert_failed" (site 0)
""", "[]"),
}
# An object of eight bytes that holds a pointer to the buffer it owns.
BUFFER = ("writable(r, 8)", "from_malloc(ptr(r))", "writable(ptr(r), 16)", "separate(r, 8, ptr(r), 16)")
APART = (*BUFFER, "different_objects(r, ptr(r))")
MAYBE_GONE = "ptr(r) = null ∨ dangling(ptr(r)) ∨ writable(ptr(r), 1)"
EVERY_FACT = " ∧ ".join((
    "readable(p, 1)", "writable(p, 1)", "initialized(p, 1)", "plain(p, 1)", "aligned(p, 4)", "terminated(p)",
    "strlen(p) < 9", *(f"{kind}{size}(p) > 0" for kind in "ui" for size in (8, 16, 32, 64)), "ptr(p) ≠ null",
    "same(p, out, 4)", "separate(p, 1, out, 1)", "different_objects(ptr(p), p)", "dangling(ptr(p))",
    "distance(ptr(p), out) = 0", "from_malloc(p)", "from_new(p)", "lacks(p, 0x25)", "from_heap(p)",
    "from_new_array(out + 4 - n.toInt)", "not_in_variable(ptr(p) + 4)"))
TWO = (("token", "const void *", "Ptr"), ("want", "const void *", "Ptr"))
FUELED = (("fuel", "", "Nat"), *COPY)
THROWS = Property(T.NO_UNDEFINED_BEHAVIOR, may_throw=True)
REJECTS = Scene.of("n.toNat > 0 → plain(p, n.toNat)", "writable(out, 1)", parameters=FUELED, model="Model.t.rejects")
STOPS = Property(T.NO_UNDEFINED_BEHAVIOR, may_abort=True)
ASSERTS = Scene.of("n.toNat > 0 → plain(p, n.toNat)", "writable(out, 1)", model="Model.t.asserts").ending("assert_failed")
MARKS = Scene.of("n.toNat > 0", "plain(p, n.toNat)", "writable(out, 1)", model="Model.t.marks").ending("assert_failed")
NESTS = Scene.of("readable(r, 1)", "allocations_succeed", parameters=(("r", "reader *", "Ptr"),), result="Ptr",
                 model="Model.t.nested")
HOLLOW = Scene.of("writable(out, 8)", model="Model.t.hollow")
LEFT = "distance(ptr(r), ptr(r + 8))"


SIZE = "u8(r + 2 + i)"


def reader(*needs: str, model: str = "Model.t.next") -> Scene:
    return Scene.of(*needs, parameters=(("r", "reader *", "Ptr"),), result="Unit", model=model)


def stored(fact: str, model: str) -> LeanStatement:
    """A function that gets the object keeps a fact about the pointer in it."""
    scene = reader(f"writable(r, 8) ∧ ({fact})", model=model)
    function = scene.manifest.function("parse")
    assert function is not None and FACT.keepers is not None
    keepers = replace(FACT.keepers, established_by=(), kept_by=("parse",), wordings=())
    return render_statement(fact_question(
        replace(FACT, lean_expr=f"writable(r, 8) ∧ ({fact})", keepers=keepers), function, scene.contract, scene.manifest))


def unseen(apart: str) -> LeanStatement:
    """``asserts`` keeps a fact about an object that it does not receive."""
    assert FACT.keepers is not None
    keepers = replace(FACT.keepers, established_by=(), kept_by=("parse",),
                      wordings=(FactWording("parse", "u32(object) ≤ 4", "object", "apart"),))
    function = ASSERTS.manifest.function("parse")
    assert function is not None
    given = tuple(Precondition(name, name, text, (name,)) for name, text in (
        ("fact", "u32(object) ≤ 4"), ("apart", apart)))
    return render_statement(fact_question(
        replace(FACT, keepers=keepers), function, ASSERTS.contract, ASSERTS.manifest, given))


def long(start: int) -> str:
    """A condition about as long as one may be."""
    return " ∧ ".join(f"i32(p + {4 * number}) ≤ {number}" for number in range(start, start + 27))


def listed() -> Scene:
    """An object with a pointer to a table of numbers, each condition of which reads that pointer again."""
    return reader("writable(r, 8)", *(" ∧ ".join(
        f"(ptr(r) = null ∨ u32(ptr(r) + {4 * number}) ≤ 99)" for number in range(start, start + 12)) for start in (0, 12)),
        "ptr(r) = null ∨ writable(ptr(r), 96)", "ptr(r) ≠ null", model="Model.t.marked")


def rows() -> Scene:
    """Up to 9 objects like that one, in a row."""
    parts = " ∧ ".join(f"u32(ptr(r + 8 * i) + {4 * number}) ≤ 99" for number in range(12))
    return reader("readable(r, 72)", f"every(i, 9, ptr(r + 8 * i) = null ∨ ({parts}))",
                  "disjoint(every(i, 9, every(k, 2, (ptr(r + 8 * i) + 24 * k, 24) if ptr(r + 8 * i) ≠ null)))")


def again() -> Scene:
    """The first of them, in a program that is compiled twice. The second version needs one condition more."""
    scene = listed()
    needs = tuple(str(row.lean_expr) for row in scene.contract.function("parse").preconditions)
    return scene.compiled_twice(needs=("u32(ptr(r) + 96) = 7", *needs), model_symbol="Model.t.emptied.run")


def row(start: int, more: int) -> str:
    """A long condition on row i of a table of bytes with 20 in a row."""
    return " ∧ ".join(f"u8(r + 20 * i + {column}) ≤ {column * more} + i" for column in range(start, start + 10))


NARROW = Scene.of(parameters=(("x", "double", "Fp 64"), ("y", "double", "Fp 64")), result="Fp 64", model="Model.t.narrow")
STATEMENTS = {
    "SAFE": Scene.of(*NEEDS, model="Model.t.checked").statement(NO_UB),
    "FAULTY": Scene.of(parameters=COPY, model="Model.t.unchecked").statement(NO_UB),
    "COPIED": Scene.of(*NEEDS, model="Model.t.checked").statement(ensures(
        "result.toInt ≥ 0 → result.toNat = old(u16(p)) ∧ same(out, p + 2, result.toNat) ∧ unchanged(p, n.toNat)")),
    "EXACT": Scene.of(parameters=SCALE, model="Model.t.scale").statement(ensures(
        "result.toNat = count.toNat * each.toNat")),
    "GUARDED": Scene.of("plain(token, 4)", "plain(want, 4)", parameters=TWO, result="Bool",
                        model="Model.t.granted").statement(
        Property(T.GUARDED_EFFECT, effect="result", guard="same(token, want, 4)")),
    "BOUNDED": Scene.of("allocations_succeed", parameters=(("Allowed", "size_t", "BitVec 64"),), result="(Ptr × Bool)",
                        model="Model.t.grab").statement(
        Property(T.BOUNDED_OUTPUT, measure="allocated()", bound="100")),
    "FACTS": Scene.of(EVERY_FACT, model="Model.t.checked").statement(
        ensures(f"({EVERY_FACT}) ∨ allocated() = n.toNat")),
    "LONG": Scene.of(*map(long, range(7)), model="Model.t.checked").statement(
        Property(T.GUARDED_EFFECT, effect=long(0), guard=long(3))),
    "STRICT": REJECTS.statement(NO_UB),
    "THROWS": REJECTS.statement(THROWS),
    "STORED": REJECTS.statement(replace(ensures("u8(out) = old(u8(p))"), may_throw=True)),
    "MARKED": REJECTS.statement(Property(
        T.GUARDED_EFFECT, effect="result.toInt = 0 ∨ u8(out) = 7", guard="n.toNat = 2", may_throw=True)),
    "SIZED": REJECTS.statement(Property(T.BOUNDED_OUTPUT, measure="allocated()", bound="100", may_throw=True)),
    "NEVER": Scene.of(parameters=COPY, model="Model.t.never").statement(THROWS),
    "MOVED": reader("writable(r, 16)", "aligned(r, 8)", f"plain(ptr(r), {LEFT})", f"{LEFT} > 0").statement(
        ensures(f"distance(old(ptr(r)), ptr(r)) = 1 ∧ {LEFT} = old({LEFT}) - 1")),
    "NOTNEG": reader(f"¬({LEFT} < 0)").statement(NO_UB),
    "NARROW": NARROW.statement(NO_UB),
    "FINITE": NARROW.statement(ensures("finite(result)")),
    "NEW": Scene.of(parameters=(("Allowed", "size_t", "BitVec 64"),), result="(Ptr × Bool)", model="Model.t.grab").statement(
        ensures("result.1 = null ∨ created(result.1)")),
    "LACKS": reader("lacks(r, 0x25)").statement(NO_UB),
    "HAS": reader("¬lacks(r, 0x25)").statement(NO_UB),
    "LACKSHIGH": reader("lacks(r, 255)").statement(NO_UB),
    "SAME": Scene.of("same(p, out, 8)", model="Model.t.unchecked").statement(NO_UB),
    "DIFFER": Scene.of("¬same(p, out, 8)", model="Model.t.unchecked").statement(NO_UB),
    "KEPT": reader().statement(ensures("unchanged(r, 8)")),
    "OWNED": Scene.of("from_heap(p)", model="Model.t.checked").statement(NO_UB),
    "BACK": reader(f"{LEFT} = -2").statement(NO_UB),
    "TABLE": reader("every(i, 3, i < u8(r) → u8(r + 1 + 2 * i) < 9)").statement(NO_UB),
    "EACH": Scene.of(*NEEDS, model="Model.t.checked").statement(
        ensures("every(i, 2, result.toInt > i → u8(out + i) = old(u8(p + 2 + i)))")),
    "ANY": Scene.of(*NEEDS, model="Model.t.checked").statement(ensures("¬every(i, 3, u8(out + i) = 0)")),
    "WIDE": reader(f"every(i, 4, {row(0, 1)})", f"every(i, 4, u8(r) = 0 → {row(10, 1)})",
                   f"¬every(i, 4, {row(5, 0)})").statement(NO_UB),
    "GRID": reader("every(i, 3, every(j, 2, u8(r + 2 * i + j) = i + j))").statement(NO_UB),
    "HUGE": reader("every(i, 128, every(j, 16, u8(r + 16 * i + j) = 1))").statement(NO_UB),
    "SUMIF": reader("total(i, 3, u8(r + 1 + 2 * i) if i < u8(r)) ≤ 300").statement(NO_UB),
    "SUMSUM": reader("every(i, 2, total(j, 3, i8(r + 3 * i + j)) = i - 1)",
                     "total(i, 2, total(j, 3, u8(r + 3 * i + j) if i ≤ j)) < 600").statement(NO_UB),
    "SUMMANY": reader("total(i, 256, u8(r + i)) ≤ 256").statement(NO_UB),
    "SUMLONG": reader(f"every(i, 4, {row(0, 1)})", f"every(i, 4, {row(10, 1)})", f"every(i, 4, {row(5, 0)})",
                      "total(i, 4, u8(r + 20 * i) if u8(r + 20 * i + 1) = 0 ∧ i > 0) = 1").statement(NO_UB),
    "SUMMED": Scene.of(*NEEDS, model="Model.t.checked").statement(
        ensures("result.toInt ≥ 0 → total(i, 2, u8(out + i) if i < result.toNat) = old(total(i, 2, u8(p + 2 + i)))")),
    "ROW": reader(f"chained(i, u8(r), 2, {SIZE})").statement(NO_UB),
    "NOROW": reader(f"¬chained(i, u8(r), 2, {SIZE})").statement(NO_UB),
    "NINES": reader(f"chained(i, u8(r), 2, {SIZE}, u8(r + 1 + i) = 9)").statement(NO_UB),
    "OTHERS": reader(f"¬chained(i, u8(r), 2, {SIZE}, u8(r + 1 + i) = 9)").statement(NO_UB),
    "SIGNED": reader("chained(i, i8(r), 1, i8(r + 1 + i))").statement(NO_UB),
    "ENTRIES": Scene.of(*NEEDS, model="Model.t.checked").statement(
        ensures("result.toInt ≥ 0 → chained(i, result.toNat, 1, u8(out + i), u8(out + i) = 1 → result.toNat = 3)")),
    "RING": reader("chained(i, distance(ptr(r), ptr(r + 8)), 24, i32(ptr(r) + i + 20), aligned(ptr(r) + i, 8) ∧ "
                   "ptr(ptr(r) + i + 8) = ptr(r) + i + i32(ptr(r) + i + 20) ∧ "
                   "(i32(ptr(r) + i + 16) = 0 → plain(ptr(r) + i + 24, 1)))").statement(NO_UB),
    "TALL": reader(*("chained(i, u8(r), 20, u8(r + i), " + " ∧ ".join(
        f"u8(r + i + {number}) {sign}" for number in range(1, 20)) + ")" for sign in ("< 99", "> 7"))).statement(NO_UB),
    "ENDSNOT": ASSERTS.statement(NO_UB),
    "ENDS": ASSERTS.statement(STOPS),
    "ENDSTOO": ASSERTS.statement(replace(STOPS, may_throw=True)),
    "ENDSPOST": ASSERTS.statement(replace(ensures("result.toNat = old(u8(p))"), may_throw=True, may_abort=True)),
    "ENDSGUARD": ASSERTS.statement(Property(
        T.GUARDED_EFFECT, effect="result.toNat = 5", guard="n.toNat = 2", may_abort=True)),
    "ENDSWROTE": MARKS.statement(Property(
        T.GUARDED_EFFECT, effect="result.toInt = 5 ∨ u8(out) = 7", guard="n.toNat = 2", may_abort=True)),
    "ENDSMADE": MARKS.statement(Property(T.BOUNDED_OUTPUT, measure="allocated()", bound="100", may_abort=True)),
    "ENDSONLY": Scene.of(parameters=COPY, model="Model.t.ends").ending("assert_failed").statement(STOPS),
    "QUIET": HOLLOW.statement(NO_UB),
    "FILLED": HOLLOW.statement(ensures("result.toInt = 0 → initialized(out, 8)")),
    "PARTLY": HOLLOW.statement(ensures("result.toInt = 0 → initialized(out, 4)")),
    "BOTH": Scene.of(*NEEDS, model="Model.t.checked").compiled_twice(
        needs=(), model_symbol="Model.t.unchecked.run").statement(NO_UB),
    "UNSEEN": unseen("separate(object, 4, out, 1)"),
    "TOUCHED": unseen("object ≠ out"),
    "OPEN": stored(MAYBE_GONE, "Model.t.marked"),
    "CLOSED": reader(f"writable(r, 8) ∧ ({MAYBE_GONE})", model="Model.t.marked").statement(NO_UB),
    "LIVE": stored("writable(ptr(r), 1)", "Model.t.emptied"),
    "GONE": stored(MAYBE_GONE, "Model.t.emptied"),
    "REGROWN": reader(*APART, "allocations_succeed", model="Model.t.regrown").statement(ensures(" ∧ ".join(APART))),
    "OVERLOOKED": reader(*BUFFER, "allocations_succeed", model="Model.t.regrown").statement(ensures(" ∧ ".join(BUFFER))),
    "NESTED": NESTS.statement(ensures(" ∧ ".join(APART).replace("(r", "(result"))),
    "NESTEDTOO": NESTS.statement(ensures(" ∧ ".join(BUFFER).replace("(r", "(result"))),
    "LISTED": listed().statement(NO_UB),
    "NAMED": listed().in_form(Form.NAMED),
    "JOINED": listed().in_form(Form.JOINED),
    "ROWS": rows().statement(NO_UB),
    "SHORTEST": rows().in_form(Form.NAMED_BY_INDEX),
    "JOINEDROWS": rows().in_form(Form.JOINED),
    "TWICE": again().statement(NO_UB),
    "TWICENAMED": again().in_form(Form.NAMED),
    "TWICEJOINED": again().in_form(Form.JOINED),
    "MIXED": ASSERTS.compiled_twice(needs=NEEDS, model_symbol="Model.t.checked.run", assumption_ids=()).statement(STOPS),
}
VERDICTS = """
set_option maxRecDepth 10000
open CxxModel Determination
def bytes (l : List Nat) (k : Kind := .malloc) : Block :=
  { kind := k, data := (l.map fun b => Byte.val (BitVec.ofNat 8 b)).toArray }
def mem (bs : List Block) (g : List (String × Block) := []) : Mem := { dyn := bs.toArray, glob := g }
def P (i : Nat) (o : Int := 0) : Ptr := .loc (.dyn i) o
def tab : List (String × Block) := [("tab", Block.ofNats 1 [1, 2, 3])]
def real : Mem := mem [bytes [2, 0, 7, 8], bytes [0, 0, 0]] tab

-- A real message is allowed and handled.
example : SAFE.satisfiable := ⟨real, P 0, 4#64, P 1, 3#64, by decide⟩
example : SAFE.Holds 0 real (P 0) 4#64 (P 1) 3#64 := by decide
example : COPIED.Holds 0 real (P 0) 4#64 (P 1) 3#64 := by decide
example : COPIED.Occurs 0 0 real (P 0) 4#64 (P 1) 3#64 := by decide

-- The constants, the strict mode and each precondition all restrict what is allowed.
example : ¬ SAFE.Allowed { real with glob := [] } (P 0) 4#64 (P 1) 3#64 := by decide
example : ¬ SAFE.Allowed { real with strict := false } (P 0) 4#64 (P 1) 3#64 := by decide
example : ¬ SAFE.Allowed real (P 0) 5#64 (P 1) 3#64 := by decide
example : ¬ SAFE.Allowed (mem [bytes [2, 0, 7, 8], bytes [0, 0, 0] .const] tab) (P 0) 4#64 (P 1) 3#64 := by decide
example : ¬ SAFE.Allowed (mem [bytes [2, 0, 7, 8, 9]] tab) (P 0) 4#64 (P 0 3) 2#64 := by decide

-- All conditions of a long statement count.
example : LONG.Allowed (mem [bytes (List.replicate 132 0)] tab) (P 0) 4#64 (P 0) 3#64 := by decide
example : ¬ LONG.Allowed (mem [bytes (List.replicate 128 0 ++ [33, 0, 0, 0])] tab) (P 0) 4#64 (P 0) 3#64 := by decide
example : ¬ LONG.Allowed (mem [bytes (List.replicate 128 0)] tab) (P 0) 4#64 (P 0) 3#64 := by decide

-- Names for repeated reads change how a condition is written, not what it says, and a proof takes it apart as before.
example : @NAMED.Allowed = @LISTED.Allowed := rfl
example : @NAMED.statement = @LISTED.statement := rfl
def table (x : Nat) : Mem :=
  mem [{ kind := .new, data := (ptrBytes (P 1)).toArray }, bytes ((List.range 24).flatMap fun i => [if i = 23 then x else i, 0, 0, 0])]
example : NAMED.Allowed (table 99) (P 0) := by decide
example : ¬ NAMED.Allowed (table 100) (P 0) := by decide
example (m : Mem) (r : Ptr) (h : NAMED.Allowed m r) : (pointer' m r).isSome = true := by
  obtain ⟨_, _, _, ⟨⟨h, _⟩, _⟩, _⟩ := h
  exact h.1
example (m : Mem) (r : Ptr) (h : NAMED.Allowed1 m r) : (pointer' m r).isSome = true := by
  simp only [NAMED.Allowed1] at h
  exact h.1.1.1

-- Joined conditions decide the same, and what a proof takes apart comes in another order.
example : JOINED.Allowed (table 99) (P 0) := by decide
example : ¬ JOINED.Allowed (table 100) (P 0) := by decide
example : ¬ JOINED.Allowed (mem [bytes (List.replicate 8 0)]) (P 0) := by decide

-- A version that says something by the name it has in an earlier one says the same.
example : @TWICENAMED.Version1.Allowed = @TWICE.Version1.Allowed := rfl
example : @TWICENAMED.statement = @TWICE.statement := rfl
example : TWICEJOINED.Version0.Allowed (table 99) (P 0) := by decide
example : ¬ TWICEJOINED.Version0.Allowed (table 100) (P 0) := by decide
def longer (x y : Nat) : Mem :=
  mem [{ kind := .malloc, data := (ptrBytes (P 1)).toArray }, bytes ((List.range 25).flatMap fun i => [if i = 23 then x else if i = 24 then y else i, 0, 0, 0])]
example : TWICE.Version1.Allowed (longer 99 7) (P 0) := by decide
example : TWICEJOINED.Version1.Allowed (longer 99 7) (P 0) := by decide
example : ¬ TWICEJOINED.Version1.Allowed (longer 100 7) (P 0) := by decide
example : ¬ TWICEJOINED.Version1.Allowed (longer 99 8) (P 0) := by decide

-- The same for names inside a repeated condition.
example : @SHORTEST.Allowed = @ROWS.Allowed := rfl
example : @SHORTEST.statement = @ROWS.statement := rfl
def two (second : Ptr) (x : Nat) : Mem := mem [
  { kind := .new, data := (ptrBytes (P 1) ++ ptrBytes second ++ (List.replicate 7 (ptrBytes .null)).flatten).toArray },
  bytes (List.replicate 72 0), bytes (x :: List.replicate 47 0)]
example : SHORTEST.Allowed (two (P 2) 99) (P 0) := by decide +kernel
example : ¬ SHORTEST.Allowed (two (P 2) 100) (P 0) := by decide +kernel
example : ¬ SHORTEST.Allowed (two (P 1 24) 99) (P 0) := by decide +kernel
example : JOINEDROWS.Allowed (two (P 2) 99) (P 0) := by decide +kernel
example : ¬ JOINEDROWS.Allowed (two (P 2) 100) (P 0) := by decide +kernel
example : ¬ JOINEDROWS.Allowed (two (P 1 24) 99) (P 0) := by decide +kernel
example (m : Mem) (r : Ptr) (h : SHORTEST.Allowed1 m r) (i : Nat) (small : i < 9) : (pointer' m (moved' r (8 * i))).isSome = true :=
  (h.1 i small).1

-- A copy that is both out of bounds and overlapping is reported as out of bounds. One only overlaps.
example : ¬ FAULTY.Holds 0 (mem [bytes [1, 2, 3, 4]]) (P 0) 4#64 (P 0 1) 4#64 := by decide
example : ¬ FAULTY.Holds 0 (mem [bytes [1, 2, 3, 4, 5]]) (P 0) 4#64 (P 0 1) 4#64 := by decide
example : FAULTY.Holds 0 (mem [bytes [1, 2, 3, 4], bytes [0, 0, 0, 0]]) (P 0) 4#64 (P 1) 4#64 := by decide
example : ¬ FAULTY.statement := by
  intro h
  obtain ⟨f, h⟩ := h (mem [bytes [1, 2, 3, 4]]) (P 0) 4#64 (P 0 1) 4#64 (by decide)
  exact absurd h (by simp only [FAULTY.Holds, FAULTY.outcome]; decide)

-- A product that wraps around is not the exact product.
example : EXACT.Holds 0 (mem []) 3#32 5#32 := by decide
example : ¬ EXACT.Holds 0 (mem []) 0x10000#32 0x10000#32 := by decide

-- Both situations of a guarded effect occur: the effect, and a failing guard.
example : GUARDED.Holds 0 (mem [bytes [1, 2, 3, 4], bytes [1, 2, 3, 4]]) (P 0) (P 1) := by decide
example : GUARDED.Occurs 0 0 (mem [bytes [1, 2, 3, 4], bytes [1, 2, 3, 4]]) (P 0) (P 1) := by decide
example : GUARDED.Occurs 1 0 (mem [bytes [1, 2, 3, 4], bytes [1, 2, 3, 5]]) (P 0) (P 1) := by decide

-- `allocations_succeed` overrides a memory in which every request fails.
example : BOUNDED.Holds 0 { mem [] with oom := fun _ _ => true } 100#64 := by decide
example : BOUNDED.Occurs 0 0 { mem [] with oom := fun _ _ => true } 100#64 := by decide

-- An exception meets a statement only where that was chosen. Every other bad end still breaks it.
def sent (l : List Nat) : Mem := mem [bytes l, bytes [0]]
example : THROWS.Allowed (sent []) (P 0) 0#64 (P 1) 1#64 := by decide
example : ¬ STRICT.Holds 1 (sent []) (P 0) 0#64 (P 1) 1#64 := by decide
example : THROWS.Holds 1 (sent []) (P 0) 0#64 (P 1) 1#64 := by decide
example : THROWS.Holds 1 (sent [5]) (P 0) 1#64 (P 1) 1#64 := by decide
example : ¬ THROWS.Holds 0 (sent [5]) (P 0) 1#64 (P 1) 1#64 := by decide
example : ¬ THROWS.Holds 1 (sent [1, 1, 1, 1, 1, 1, 1, 1]) (P 0) 8#64 (P 1) 1#64 := by decide
example : ¬ THROWS.Holds 1 (sent [1, 1, 1, 1, 1, 1, 1, 1, 1]) (P 0) 9#64 (P 1) 1#64 := by decide
example : THROWS.Holds 1 { sent [5] with oom := fun _ _ => true } (P 0) 1#64 (P 1) 1#64 := by decide

-- A postcondition says nothing after an exception.
example : STORED.Holds 1 (sent [5]) (P 0) 1#64 (P 1) 1#64 := by decide
example : STORED.Holds 1 (sent [101]) (P 0) 1#64 (P 1) 1#64 := by decide

-- An effect in memory, or too much memory, breaks the statement even if an exception follows.
example : ¬ MARKED.Holds 1 (sent [7]) (P 0) 1#64 (P 1) 1#64 := by decide
example : MARKED.Holds 1 (sent [7, 0]) (P 0) 2#64 (P 1) 1#64 := by decide
example : MARKED.Holds 1 (sent []) (P 0) 0#64 (P 1) 1#64 := by decide
example : ¬ SIZED.Holds 1 (sent [101]) (P 0) 1#64 (P 1) 1#64 := by decide
example : SIZED.Holds 1 (sent [100]) (P 0) 1#64 (P 1) 1#64 := by decide

-- An exception can show that the guard fails. It cannot show the effect or a normal return.
example : MARKED.situations = 3 := rfl
example : MARKED.Occurs 1 1 (sent []) (P 0) 0#64 (P 1) 1#64 := by decide
example : ¬ MARKED.Occurs 0 1 (sent [7, 0]) (P 0) 2#64 (P 1) 1#64 := by decide
example : ¬ MARKED.Occurs 2 1 (sent []) (P 0) 0#64 (P 1) 1#64 := by decide
example : MARKED.Occurs 2 1 (sent [5, 0]) (P 0) 2#64 (P 1) 1#64 := by decide

-- A distance counts up to just past the end, has a sign, and exists only inside one live object.
def ends (p q : Ptr) (live : Bool := true) : Mem :=
  mem [{ kind := .malloc, align := 8, data := (ptrBytes p ++ ptrBytes q).toArray },
       { bytes [1, 2, 3] with live := live }, bytes [1, 2, 3]]
example : MOVED.Holds 0 (ends (P 1 1) (P 1 3)) (P 0) := by decide
example : MOVED.Allowed (ends (P 1 1) (P 1 3)) (P 0) := by decide
example : ¬ MOVED.Allowed (ends (P 1 3) (P 1 3)) (P 0) := by decide
example : NOTNEG.Allowed (ends (P 1 3) (P 1 3)) (P 0) := by decide
example : ¬ NOTNEG.Holds 0 (ends (P 1 3) (P 1 3)) (P 0) := by decide
example : BACK.Allowed (ends (P 1 3) (P 1 1)) (P 0) := by decide
example : ¬ NOTNEG.Allowed (ends (P 1 3) (P 1 1)) (P 0) := by decide
example : ¬ NOTNEG.Allowed (ends (P 1 1) (P 2 1)) (P 0) := by decide
example : ¬ NOTNEG.Allowed (ends (P 1 1) (P 1 3) false) (P 0) := by decide
example : ¬ NOTNEG.Allowed (ends (P 1 1) (P 1 4)) (P 0) := by decide
example : ¬ NOTNEG.Allowed (ends (P 1 (-1)) (P 1 1)) (P 0) := by decide
example : ¬ NOTNEG.Allowed (ends .null (P 1 1)) (P 0) := by decide
example : ¬ NOTNEG.Allowed (ends .null .null) (P 0) := by decide

-- An object can lie behind the part of its buffer that it uses. Then a larger buffer releases the object too.
def within : Mem := mem [{ kind := .malloc, data := (List.replicate 16 Byte.undef ++ ptrBytes (P 0)).toArray }]
def nextTo : Mem := mem [bytes (List.replicate 16 7), { kind := .new, data := (ptrBytes (P 0)).toArray }]
example : ¬ OVERLOOKED.statement := by
  intro h
  obtain ⟨f, h⟩ := h within (P 0 16) (by decide)
  exact absurd h (by simp only [OVERLOOKED.Holds, OVERLOOKED.outcome]; decide)
example : ¬ REGROWN.Allowed within (P 0 16) := by decide
example : REGROWN.Allowed nextTo (P 1) := by decide
example : REGROWN.Holds 0 nextTo (P 1) := by decide

-- A function that puts an object into its own buffer keeps the ranges apart, but not the objects.
example : NESTED.Allowed nextTo (P 1) := by decide
example : NESTEDTOO.Holds 0 nextTo (P 1) := by decide
example : ¬ NESTED.Holds 0 nextTo (P 1) := by decide

-- A contract can say that a stored pointer may be dangling. A use of it is an error, but does not break the fact.
def released (l : Bool) (n : Nat) : Mem :=
  mem [{ kind := .malloc, live := l, data := (List.replicate n .undef).toArray }, { kind := .new, data := (ptrBytes (P 0)).toArray }]
example : OPEN.Allowed (released false 1) (P 1) ∧ OPEN.Holds 0 (released false 1) (P 1) := by decide
example : CLOSED.Allowed (released false 1) (P 1) ∧ ¬ CLOSED.Holds 0 (released false 1) (P 1) := by decide
example : OPEN.Holds 0 (released true 1) (P 1) ∧ CLOSED.Holds 0 (released true 1) (P 1) := by decide

-- Null and the end of the buffer are other errors, and they do count against it.
def zero : Mem := mem [bytes [0, 0, 0, 0, 0, 0, 0, 0]]
example : OPEN.Allowed zero (P 0) ∧ ¬ OPEN.Holds 0 zero (P 0) := by decide
example : ¬ OPEN.Allowed (released true 0) (P 1) ∧ ¬ OPEN.Holds 0 (released true 0) (P 1) := by decide

-- A function that leaves the pointer dangling breaks the fact that there is a buffer. Only the longer list is kept.
example : LIVE.Allowed (released true 1) (P 1) ∧ ¬ LIVE.Holds 0 (released true 1) (P 1) := by decide
example : GONE.Holds 0 (released true 1) (P 1) := by decide
example : ¬ GONE.Holds 0 (released false 1) (P 1) := by decide
example : dangling' zero .null = false ∧ dangling' zero (P 3) = false ∧ dangling' (released false 1) (P 0 9) = true := by
  decide

-- A null pointer points into no object. A released one keeps the object it came from.
example : differentObjects' .null (P 0) = true ∧ differentObjects' (P 0) .null = true := by decide
example : differentObjects' (P 0) (P 0 8) = false ∧ differentObjects' (P 0) (P 1) = true := by decide

-- A string lacks a byte only if it ends, and what follows its end does not count.
example : LACKS.Allowed (mem [bytes [36, 38, 0, 37]]) (P 0) := by decide
example : LACKS.Allowed (mem [bytes [37, 0]]) (P 0 1) := by decide
example : ¬ LACKS.Allowed (mem [bytes [36, 37, 0]]) (P 0) := by decide
example : ¬ LACKS.Allowed (mem [bytes [37, 0]]) (P 0) := by decide
example : HAS.Allowed (mem [bytes [36, 37, 0]]) (P 0) := by decide
example : ¬ HAS.Allowed (mem [bytes [36, 0, 37]]) (P 0) := by decide
example : ∀ m ∈ [mem [bytes [37, 36]], mem [{ kind := .malloc, data := #[.undef, .val 0] }],
    mem [{ bytes [36, 0] with live := false }], mem []], ¬ LACKS.Allowed m (P 0) ∧ ¬ HAS.Allowed m (P 0) := by decide
example : ¬ LACKS.Allowed (mem [bytes [0]]) .null := by decide
example : LACKSHIGH.Allowed (mem [bytes [127, 0]]) (P 0) := by decide
example : ¬ LACKSHIGH.Allowed (mem [bytes [255, 0]]) (P 0) := by decide

-- The bits of a NaN that the program computed are open, so it neither equals other bytes nor differs from them.
def open8 : Block := { kind := .malloc, data := ((List.range 8).map (Byte.nan 8 ·)).toArray }
def zeros : Block := bytes (List.replicate 8 0)
example : ∀ m ∈ [mem [open8, open8], mem [open8, zeros], mem [zeros, open8]],
    ¬ SAME.Allowed m (P 0) 0#64 (P 1) 0#64 ∧ ¬ DIFFER.Allowed m (P 0) 0#64 (P 1) 0#64 := by decide
example : SAME.Allowed (mem [zeros, zeros]) (P 0) 0#64 (P 1) 0#64 := by decide
example : DIFFER.Allowed (mem [zeros, bytes [0, 0, 0, 0, 0, 0, 0, 1]]) (P 0) 0#64 (P 1) 0#64 := by decide
def KEPT.verdict (a b : Block) : Bool × Bool := (compared' (mem [a]) (mem [b]) (P 0) 8, unchanged' (mem [a]) (mem [b]) (P 0) 8)
example : KEPT.verdict open8 open8 = (true, true) := by decide
example : KEPT.verdict zeros zeros = (true, true) := by decide
example : KEPT.verdict zeros (bytes [1, 0, 0, 0, 0, 0, 0, 0]) = (true, false) := by decide
example : (KEPT.verdict open8 zeros).1 = false ∧ (KEPT.verdict zeros open8).1 = false := by decide

-- An object is new if the memory before the call does not have it.
example : created' (mem [bytes [1]]) (mem [bytes [1], bytes [2] .malloc]) (P 1) = true := by decide
example : created' (mem [bytes [1]]) (mem [bytes [1], bytes [2] .malloc]) (P 1 1) = false := by decide
example : created' (mem [bytes [1]]) (mem [bytes [1], { bytes [2] .malloc with live := false }]) (P 1) = false := by decide
example : ∀ p ∈ [P 0, P 2, .null, .loc (.glob "c") 0], created' (mem [bytes [1]]) (mem [bytes [1], bytes [2]]) p = false := by
  decide

-- Any live object from the heap counts, but only its first byte does.
def kept (k : Kind) (live : Bool := true) : Mem := mem [{ bytes [1, 2] k with live := live }] tab
example : ∀ k ∈ [Kind.malloc, .new, .newArray], OWNED.Allowed (kept k) (P 0) 0#64 (P 0) 0#64 := by decide
example : ∀ k ∈ [Kind.stack, .const, .global, .exn "int"], ¬ OWNED.Allowed (kept k) (P 0) 0#64 (P 0) 0#64 := by decide
example : ¬ OWNED.Allowed (kept .malloc) (P 0 1) 0#64 (P 0) 0#64 := by decide
example : ¬ OWNED.Allowed (kept .malloc false) (P 0) 0#64 (P 0) 0#64 := by decide
example : ¬ OWNED.Allowed (kept .malloc) .null 0#64 (P 0) 0#64 := by decide

-- What `every` says holds for each index, and what it reads has to be there for each of them.
example : TABLE.Allowed (mem [bytes [2, 8, 0, 8, 0]]) (P 0) := by decide
example : TABLE.Allowed (mem [bytes [3, 8, 0, 8, 0, 8]]) (P 0) := by decide
example : ¬ TABLE.Allowed (mem [bytes [3, 8, 0, 8, 0]]) (P 0) := by decide
example : ¬ TABLE.Allowed (mem [bytes [3, 8, 0, 8, 0, 9]]) (P 0) := by decide
example : ¬ TABLE.Allowed (mem [bytes [3, 9, 0, 8, 0, 8]]) (P 0) := by decide
example (m : Mem) (r : Ptr) (h : TABLE.Allowed m r) (two : (number' m r 1).getD 0 = 2) :
    ((number' m (moved' (moved' r 1) 2) 1).getD 0 : Int) < 9 := h.2.2.2 1 (by decide) (by omega)
example : EACH.Holds 0 real (P 0) 4#64 (P 1) 3#64 := by decide
example : EACH.Occurs 0 0 real (P 0) 4#64 (P 1) 3#64 := by decide
example : ¬ EACH.Occurs 0 0 (mem [bytes [0, 0], bytes [0]] tab) (P 0) 2#64 (P 1) 1#64 := by decide
example : WIDE.Allowed (mem [bytes (List.replicate 65 0 ++ [8] ++ List.replicate 14 0)]) (P 0) := by decide
example : ¬ WIDE.Allowed (mem [bytes (List.replicate 80 0)]) (P 0) := by decide
example : ¬ WIDE.Allowed (mem [bytes (List.replicate 65 0 ++ [8] ++ List.replicate 13 0)]) (P 0) := by decide
example : ¬ WIDE.Allowed (mem [bytes (List.replicate 65 0 ++ [9] ++ List.replicate 14 0)]) (P 0) := by decide
example : GRID.Allowed (mem [bytes [0, 1, 1, 2, 2, 3]]) (P 0) := by decide
example : ¬ GRID.Allowed (mem [bytes [0, 1, 1, 2, 2, 4]]) (P 0) := by decide
example : ¬ GRID.Allowed (mem [bytes [0, 1, 1, 2, 2]]) (P 0) := by decide
example (m : Mem) (r : Ptr) (h : HUGE.Allowed m r) :
    ((number' m (moved' (moved' r (16 * (127 : Nat))) (15 : Nat)) 1).getD 0 : Int) = 1 :=
  h.2.2.2 127 (by decide) 15 (by decide)

-- A sum is exact, counts only what its condition selects, and needs only those numbers.
example : SUMIF.Allowed (mem [bytes [2, 150, 0, 150, 0]]) (P 0) := by decide
example : ¬ SUMIF.Allowed (mem [bytes [2, 150, 0, 151, 0]]) (P 0) := by decide
example : ¬ SUMIF.Allowed (mem [bytes [3, 1, 0, 1, 0]]) (P 0) := by decide
example : SUMIF.Allowed (mem [bytes [3, 100, 9, 100, 9, 100]]) (P 0) := by decide
example : ¬ SUMIF.Allowed (mem [bytes [3, 255, 0, 255, 0, 255]]) (P 0) := by decide
example : SUMIF.Allowed (mem [bytes [0]]) (P 0) := by decide
example : ¬ SUMIF.Allowed (mem [bytes []]) (P 0) := by decide
example : SUMSUM.Allowed (mem [bytes [255, 0, 0, 127, 128, 1]]) (P 0) := by decide
example : ¬ SUMSUM.Allowed (mem [bytes [255, 0, 0, 127, 128, 2]]) (P 0) := by decide
example : ¬ SUMSUM.Allowed (mem [bytes [255, 0, 0, 127, 128]]) (P 0) := by decide
example : ¬ SUMSUM.Allowed (mem [bytes [200, 200, 111, 2, 255, 255]]) (P 0) := by decide
example : SUMLONG.Allowed (mem [bytes (List.replicate 60 0 ++ [1] ++ List.replicate 19 0)]) (P 0) := by decide
example : ¬ SUMLONG.Allowed (mem [bytes (List.replicate 60 0 ++ [1, 1] ++ List.replicate 18 0)]) (P 0) := by decide
example : SUMMED.Holds 0 real (P 0) 4#64 (P 1) 3#64 := by decide
example (m : Mem) (r : Ptr) (h : SUMIF.Allowed m r) (one : (number' m r 1).getD 0 = 1) :
    ((number' m (moved' (moved' r 1) 0) 1).getD 0 : Int) ≤ 300 := by
  simpa [total', one] using h.2.2.2
example (m : Mem) (r : Ptr) (h : SUMMANY.Allowed m r) :
    total' 256 (fun i => ((number' m (moved' r i) 1).getD 0 : Int)) ≤ 256 := h.2.2.2

-- Entries fill the range exactly. Each has at least its fixed part, and what is read of each has to be there.
example : ROW.Allowed (mem [bytes [0]]) (P 0) ∧ ROW.Allowed (mem [bytes [5, 9, 2, 9, 3, 0]]) (P 0) := by decide
example : ∀ l ∈ [[2, 9, 0], [3, 9, 1, 2, 0], [4, 9, 2, 9, 3, 0], [6, 9, 2, 9, 3, 0, 0], [4, 9, 2], []],
    ¬ ROW.Allowed (mem [bytes l]) (P 0) := by decide
example : ∀ l ∈ [[2, 9, 0], [3, 9, 1, 2, 0], [4, 9, 2, 9, 3, 0], [6, 9, 2, 9, 3, 0, 0]],
    NOROW.Allowed (mem [bytes l]) (P 0) := by decide
example : ∀ l ∈ [[0], [5, 9, 2, 9, 3, 0], [4, 9, 2], []], ¬ NOROW.Allowed (mem [bytes l]) (P 0) := by decide
example : ∀ l ∈ [[255], [254, 1, 1], [3, 1, 255, 1], [128, 1]], ¬ SIGNED.Allowed (mem [bytes l]) (P 0) := by decide
example : SIGNED.Allowed (mem [bytes [3, 1, 2, 0]]) (P 0) := by decide

-- The condition holds for every entry. Only entries that are reached have to be there.
example : NINES.Allowed (mem [bytes [0]]) (P 0) ∧ NINES.Allowed (mem [bytes [5, 9, 2, 9, 3, 0]]) (P 0) := by decide
example : ∀ l ∈ [[5, 8, 2, 9, 3, 0], [5, 9, 2, 8, 3, 0], [4, 9, 2, 9, 3, 0]], ¬ NINES.Allowed (mem [bytes l]) (P 0) := by decide
example : ∀ l ∈ [[5, 8, 2, 9, 3, 0], [5, 9, 2, 8, 3, 0], [4, 9, 2, 9, 3, 0]], OTHERS.Allowed (mem [bytes l]) (P 0) := by decide
example : ∀ l ∈ [[0], [5, 9, 2, 9, 3, 0], [4, 9, 2]], ¬ OTHERS.Allowed (mem [bytes l]) (P 0) := by decide

-- It can be said of what a function wrote, and each part of it has to occur.
def filled (l : List Nat) : Mem := mem [bytes (l.length :: 0 :: l), bytes [0, 0, 0]] tab
example : ENTRIES.Holds 0 (filled [1, 2, 0]) (P 0) 5#64 (P 1) 3#64 := by decide
example : ¬ ENTRIES.Holds 0 (filled [1, 1, 2]) (P 0) 5#64 (P 1) 3#64 := by decide
example : ¬ ENTRIES.Holds 0 (filled [1, 1]) (P 0) 4#64 (P 1) 3#64 := by decide
example : ENTRIES.situations = 3 := rfl
example : (List.range 3).map (fun i => decide (ENTRIES.Occurs i 0 (filled [1, 2, 0]) (P 0) 5#64 (P 1) 3#64)) = [true, true, true] := by
  decide
example : ¬ ENTRIES.Occurs 1 0 (filled []) (P 0) 2#64 (P 1) 3#64 ∧ ¬ ENTRIES.Occurs 2 0 (filled [2, 0]) (P 0) 4#64 (P 1) 3#64 := by
  decide

-- Entries with pointers and a header, as in a ring buffer.
def entry (next : Ptr) (free size : Nat) : List Byte :=
  List.replicate 8 .undef ++ ptrBytes next ++ (bytes [free, 0, 0, 0, size, 0, 0, 0]).data.toList ++ List.replicate (size - 24) (.val 5)
def ring (l : List Byte) (last : Int := l.length) : Mem :=
  mem [{ kind := .new, data := (ptrBytes (P 1) ++ ptrBytes (P 1 last)).toArray }, { kind := .malloc, data := l.toArray }]
example : RING.Allowed (ring (entry (P 1 32) 0 32 ++ entry (P 1 56) 1 24)) (P 0) := by decide
example : RING.Allowed (ring (entry (P 1 32) 0 32 ++ entry (P 1 56) 1 24) 32) (P 0) := by decide
example : ¬ RING.Allowed (ring (entry (P 1 32) 0 32 ++ entry (P 1 56) 1 24) 40) (P 0) := by decide
example : ¬ RING.Allowed (ring (entry (P 1 32) 0 32 ++ entry (P 1 48) 1 24)) (P 0) := by decide
example : ¬ RING.Allowed (ring (entry (P 1 32) 0 32 ++ entry (P 1 56) 0 24)) (P 0) := by decide

-- A long condition and many entries can still be run.
example : TALL.Allowed (mem [bytes (20 :: List.replicate 19 8)]) (P 0) := by decide
example : ¬ TALL.Allowed (mem [bytes (20 :: List.replicate 18 8 ++ [99])]) (P 0) := by decide
example : ¬ TALL.Allowed (mem [bytes (20 :: List.replicate 18 8 ++ [7])]) (P 0) := by decide
def many : Mem := mem [{ kind := .malloc, data := (Array.range 1048560).map fun i => .val (if i % 24 = 20 then 24 else 0) }]
def steps (n low : Int) : Bool :=
  let size (i : Nat) : Int := (number' many (moved' (P 0) (i + 20)) 4).getD 0
  chained' n low size (fun _ => true) && chainThere' n low size (fun i => (number' many (moved' (P 0) (i + 20)) 4).isSome)
#guard steps 1048560 24
#guard !steps 1048559 24
#guard !steps 1048560 25

-- Its negation needs one index, and each of them can be the one that matters.
example : ANY.Holds 0 (mem [bytes [1, 0, 7], bytes [0, 0, 0]] tab) (P 0) 3#64 (P 1) 3#64 := by decide
example : ANY.Holds 0 (mem [bytes [0, 0, 7], bytes [0, 0, 4]] tab) (P 0) 3#64 (P 1) 3#64 := by decide
example : ¬ ANY.Holds 0 (mem [bytes [1, 0, 0], bytes [0, 0, 0]] tab) (P 0) 3#64 (P 1) 3#64 := by decide
example : ¬ ANY.Holds 0 (mem [bytes [1, 0, 7], bytes [0, 0]] tab) (P 0) 3#64 (P 1) 2#64 := by decide
example : ANY.situations = 3 := rfl
example : ANY.Occurs 2 0 (mem [bytes [1, 0, 7], bytes [0, 0, 0]] tab) (P 0) 3#64 (P 1) 3#64 := by decide
example : ¬ ANY.Occurs 0 0 (mem [bytes [1, 0, 7], bytes [0, 0, 0]] tab) (P 0) 3#64 (P 1) 3#64 := by decide

-- A function that always throws meets the statement, so the check for a normal return has to fail.
example : NEVER.statement := fun _ _ _ _ _ _ => ⟨0, trivial⟩
example : ¬ NEVER.exercised := by
  intro h
  obtain ⟨_, _, _, _, _, _, _, h⟩ := h 0 (by decide)
  exact h.elim

-- A stop at a named place meets a statement only where that was chosen.
example : ¬ ENDSNOT.Holds 0 (sent []) (P 0) 0#64 (P 1) 1#64 := by decide
example : ENDS.Holds 0 (sent []) (P 0) 0#64 (P 1) 1#64 := by decide
example : ENDS.Holds 0 (sent [5]) (P 0) 1#64 (P 1) 1#64 := by decide

-- Undefined behavior before the stop, a stop anywhere else and an exception still break it.
example : ENDS.Allowed (sent [1, 1, 1, 1, 1, 1, 1, 1]) (P 0) 8#64 (P 1) 1#64 := by decide
example : ¬ ENDS.Holds 0 (sent [1, 1, 1, 1, 1, 1, 1, 1]) (P 0) 8#64 (P 1) 1#64 := by decide
example : ¬ ENDS.Holds 0 (sent [1, 1, 1, 1, 1, 1, 1, 1, 1]) (P 0) 9#64 (P 1) 1#64 := by decide
example : ¬ ENDS.Holds 0 (sent [1, 1, 1, 1, 1, 1, 1]) (P 0) 7#64 (P 1) 1#64 := by decide
example : ENDSTOO.Holds 0 (sent [1, 1, 1, 1, 1, 1, 1]) (P 0) 7#64 (P 1) 1#64 := by decide
example : ENDSTOO.Holds 0 (sent []) (P 0) 0#64 (P 1) 1#64 := by decide
example : ¬ ENDSTOO.Holds 0 (sent [1, 1, 1, 1, 1, 1, 1, 1]) (P 0) 8#64 (P 1) 1#64 := by decide
example : ¬ ENDSTOO.Holds 0 (sent [1, 1, 1, 1, 1, 1, 1, 1, 1]) (P 0) 9#64 (P 1) 1#64 := by decide
example : ENDSPOST.Holds 0 (sent []) (P 0) 0#64 (P 1) 1#64 := by decide

-- A stop can show that the guard fails. It cannot show the effect or a normal return.
example : ENDSGUARD.situations = 3 := rfl
example : ¬ ENDSGUARD.Holds 0 (sent [5]) (P 0) 1#64 (P 1) 1#64 := by decide
example : ENDSGUARD.Holds 0 (sent []) (P 0) 0#64 (P 1) 1#64 := by decide
example : ENDSGUARD.Occurs 1 0 (sent []) (P 0) 0#64 (P 1) 1#64 := by decide
example : ¬ ENDSGUARD.Occurs 0 0 (sent []) (P 0) 0#64 (P 1) 1#64 := by decide
example : ¬ ENDSGUARD.Occurs 2 0 (sent []) (P 0) 0#64 (P 1) 1#64 := by decide
example : ¬ ENDSGUARD.Occurs 1 0 (sent [1, 1, 1, 1, 1, 1, 1, 1, 1]) (P 0) 9#64 (P 1) 1#64 := by decide
example : ENDSGUARD.Occurs 0 0 (sent [5, 0]) (P 0) 2#64 (P 1) 1#64 := by decide
example : ENDSGUARD.Occurs 2 0 (sent [5, 0]) (P 0) 2#64 (P 1) 1#64 := by decide

-- What was in memory before the stop counts, and so does the place.
example : ENDSWROTE.Allowed (sent [7]) (P 0) 1#64 (P 1) 1#64 := by decide
example : ¬ ENDSWROTE.Holds 0 (sent [7]) (P 0) 1#64 (P 1) 1#64 := by decide
example : ENDSWROTE.Holds 0 (sent [5]) (P 0) 1#64 (P 1) 1#64 := by decide
example : ENDSWROTE.Holds 0 (sent [7, 0]) (P 0) 2#64 (P 1) 1#64 := by decide
example : ¬ ENDSWROTE.Holds 0 (sent [5, 0, 0, 0, 0, 0, 0, 0, 0]) (P 0) 9#64 (P 1) 1#64 := by decide
example : ENDSWROTE.Occurs 1 0 (sent [5]) (P 0) 1#64 (P 1) 1#64 := by decide
example : ¬ ENDSWROTE.Occurs 0 0 (sent [7]) (P 0) 1#64 (P 1) 1#64 := by decide
example : ENDSMADE.Holds 0 (sent [100]) (P 0) 1#64 (P 1) 1#64 := by decide
example : ¬ ENDSMADE.Holds 0 (sent [101]) (P 0) 1#64 (P 1) 1#64 := by decide

-- A function that always stops meets the statement too, and fails the same check.
example : ENDSONLY.statement := fun _ _ _ _ _ _ => ⟨0, rfl, trivial⟩
example : ¬ ENDSONLY.exercised := by
  intro h
  obtain ⟨_, _, _, _, _, _, _, h⟩ := h 0 (by decide)
  exact h.2.elim

-- Copying data that was never set is no error. Only a statement about the copy finds it.
def reply : Mem := mem [bytes [], bytes [0, 0, 0, 0, 0, 0, 0, 0]]
example : FILLED.Allowed reply (P 0) 0#64 (P 1) 8#64 := by decide
example : QUIET.Holds 0 reply (P 0) 0#64 (P 1) 8#64 := by decide
example : PARTLY.Holds 0 reply (P 0) 0#64 (P 1) 8#64 := by decide
example : ¬ FILLED.Holds 0 reply (P 0) 0#64 (P 1) 8#64 := by decide

-- Each compiled version has its own inputs and outcome. A failure in one of them breaks the statement.
example : BOTH.Version0.Holds 0 real (P 0) 4#64 (P 1) 3#64 := by decide
example : ¬ BOTH.Version0.Allowed (mem [bytes [1, 2, 3, 4]] tab) (P 0) 4#64 (P 0 1) 4#64 := by decide
example : BOTH.statement = (BOTH.Version0.statement ∧ BOTH.Version1.statement) := rfl
example : ¬ BOTH.statement := by
  intro ⟨_, h⟩
  obtain ⟨f, h⟩ := h (mem [bytes [1, 2, 3, 4]]) (P 0) 4#64 (P 0 1) 4#64 (by decide)
  exact absurd h (by simp only [BOTH.Version1.Holds, BOTH.Version1.outcome]; decide)

-- A number that the function receives can be anything, also a NaN of either kind and an infinity.
def one : Fp 64 := .bits 0x3FF0000000000000#64
def infinite : Fp 64 := .bits 0x7FF0000000000000#64
example (x y : Fp 64) : NARROW.Allowed (mem []) x y := by simp only [NARROW.Allowed]; decide
example : NARROW.Holds 0 (mem []) one infinite := by decide +kernel
example : ¬ NARROW.Holds 0 (mem []) infinite one := by decide +kernel
example : ¬ NARROW.Holds 0 (mem []) (.bits 0x7FF8000000000001#64) one := by decide +kernel
example : ¬ NARROW.statement := by
  intro h
  obtain ⟨f, h⟩ := h (mem []) .nan one (by decide)
  exact absurd h (by simp only [NARROW.Holds, NARROW.outcome]; decide)
example : FINITE.Holds 0 (mem []) one one := by decide +kernel
example : ¬ FINITE.Holds 0 (mem []) one infinite := by decide +kernel

-- Only the version with a place to stop accepts a stop.
example : MIXED.Version0.Holds 0 (sent []) (P 0) 0#64 (P 1) 1#64 := by decide
example : MIXED.Version0.situations = 1 ∧ MIXED.Version1.situations = 0 := ⟨rfl, rfl⟩
example : MIXED.Version1.Holds 0 real (P 0) 4#64 (P 1) 3#64 := by decide

-- A fact about an object that no argument leads to. It is asked about every pointer for which it held before.
def beside : Mem := mem [bytes [7, 7, 7, 7, 7, 7, 7], bytes [1, 0, 0, 0, 0]]
example : UNSEEN.Allowed beside (P 0) 1#64 (P 1 4) 1#64 (P 1) := by decide
example : UNSEEN.Holds 0 beside (P 0) 1#64 (P 1 4) 1#64 (P 1) := by decide
example : UNSEEN.Holds 0 beside (P 0) 0#64 (P 1 4) 1#64 (P 1) := by decide
example : UNSEEN.Holds 0 beside (P 0) 7#64 (P 1 4) 1#64 (P 1) := by decide
example : ¬ UNSEEN.Allowed beside (P 0) 1#64 (P 1 4) 1#64 (P 0) := by decide
example : ¬ UNSEEN.Allowed beside (P 0) 1#64 (P 1 4) 1#64 (P 2) := by decide
example : ¬ UNSEEN.Allowed beside (P 0) 1#64 (P 1 1) 1#64 (P 1) := by decide

-- A condition that lets the function write into the object leaves the fact false.
example : ¬ TOUCHED.statement := by
  intro h
  obtain ⟨f, h⟩ := h beside (P 0) 1#64 (P 1 1) 1#64 (P 1) (by decide)
  exact absurd h (by simp only [TOUCHED.Holds, TOUCHED.outcome]; decide)
"""


def compiled(tmp_path: Path, models: Mapping[str, tuple[str, str]], statements: Mapping[str, LeanStatement],
             verdicts: str, **more: str) -> dict[str, str]:
    """What Lean has against the models, the statements about them, or the verdicts.

    ``more`` are further verdicts, each in a module with a time limit of its own. They can use what is
    in ``Verdicts``, and import each other by name.
    """
    docker = shutil.which("docker")
    if docker is None or subprocess.run([docker, "image", "inspect", LEAN_IMAGE_TAG_DEFAULT], capture_output=True,
                                        check=False).returncode:
        pytest.skip(f"the Lean image {LEAN_IMAGE_TAG_DEFAULT} is not on this machine")
    if not (ROOT / "deploy/dagster/host-pins.toml").is_file():
        pytest.skip("this checkout has no deploy/dagster/host-pins.toml, which pins the Lean image")
    build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=tmp_path), tmp_path / "lean")
    build.add({f"Model.t.{name}": HEAD.replace("NAME", name).replace("GLOBALS", constants)
               + body.replace("(site ", f"(Model.t.{name}.site ") for name, (body, constants) in models.items()})
    build.add({name: source for row in statements.values() for name, source in row.sources.items()})
    parts = {"Verdicts": "".join(f"import {row.module}\n" for row in statements.values()) + verdicts,
             **{name: f"import Verdicts\n{text}" for name, text in more.items()}}
    for name, row in statements.items():
        parts = {part: re.sub(rf"\b{name}\.", f"{row.module}.", text) for part, text in parts.items()}
    if any("import CxxProof" in text for text in parts.values()):
        build.add(proof_library_modules())
    build.add(parts)
    return build.compile([*(row.module for row in statements.values()), *parts])


def test_every_template_compiles_and_decides(tmp_path: Path) -> None:
    assert compiled(tmp_path, MODELS, STATEMENTS, VERDICTS) == {}


@pytest.mark.time_budget(600, reason="compiles the proof library and a proof for every input")
def test_a_buffer_can_grow_and_stay_another_object(tmp_path: Path) -> None:
    proof = (Path(__file__).parent / "regrown_proof.lean").read_text(encoding="utf-8")
    assert compiled(tmp_path, {"regrown": MODELS["regrown"]}, {"REGROWN": STATEMENTS["REGROWN"]}, proof) == {}
