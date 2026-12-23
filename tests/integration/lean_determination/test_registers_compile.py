"""Statements about a small structure in a register (``Held n``), checked in the Lean container."""
from __future__ import annotations

from pathlib import Path

from appsec_review.lean.determination.model import RegisterLayout, RegisterMember
from tests.unit.lean_determination.scenes import NO_UB, Scene, ensures

from .test_statements_compile import compiled

# A value that is only there if the flag behind it is 1, like a ``std::optional<int>``.
MEMBERS = (RegisterMember("value", "int", 0, 4, True), RegisterMember("ok", "bool", 4, 1, False))
PLACE = RegisterMember("at", "unsigned int", 0, 4, False)
RIGHT = "is_set(result) ∧ (result.ok.toNat = 1 → is_set(result.value))"
MODELS = {
    # Has a value for numbers below 4.
    "flags": ("""
def Model.t.flags.run (n : BitVec 32) : M (Held 8) := do
  let r ← alloca 8 4
  let f ← ptrAdd r 4 (site 0)
  if BitVec.ult n 4#32 then do
    storeInt 4 r n 4 (site 1)
    storeInt 1 f 1#8 1 (site 2)
  else storeInt 1 f 0#8 1 (site 3)
  loadHeld 8 [(0, 4), (4, 1)] r 4 (site 4)
""", "[]"),
    # Says that there is a value for 4 too, and returns before the flag is set for 9.
    "forgot": ("""
def Model.t.forgot.run (n : BitVec 32) : M (Held 8) := do
  let r ← alloca 8 4
  let f ← ptrAdd r 4 (site 0)
  if n == 9#32 then loadHeld 8 [(0, 4), (4, 1)] r 4 (site 5) else do
    if BitVec.ult n 4#32 then storeInt 4 r n 4 (site 1) else pure ()
    storeInt 1 f (if BitVec.ult 4#32 n then 0#8 else 1#8) 1 (site 2)
    loadHeld 8 [(0, 4), (4, 1)] r 4 (site 4)
""", "[]"),
    "passes": ("""
def Model.t.passes.run (x : Held 8) : M (Held 8) := pure x
""", "[]"),
    # Uses a member as an index.
    "takes": ("""
def Model.t.takes.run (p : Ptr) (x : Held 8) : M (BitVec 8) := do
  let a ← alloca 8 4
  storeHeld 8 a x 4 (site 0)
  let i ← loadInt 4 a 4 (site 1)
  let q ← ptrAdd p i.toNat (site 2)
  loadInt 1 q 1 (site 3)
""", "[]"),
}


def returning(model: str) -> Scene:
    return Scene.of(parameters=(("n", "int", "BitVec 32"),), result="Held 8", model=f"Model.t.{model}",
                    registers=(RegisterLayout(None, 8, MEMBERS),))


def passing(*needs: str) -> Scene:
    return Scene.of(*needs, parameters=(("x", "Reply", "Held 8"),), result="Held 8", model="Model.t.passes",
                    registers=(RegisterLayout("x", 8, MEMBERS), RegisterLayout(None, 8, MEMBERS)))


def taking(*needs: str) -> Scene:
    return Scene.of(*needs, parameters=(("p", "char *", "Ptr"), ("x", "Place", "Held 8")), result="BitVec 8",
                    model="Model.t.takes", registers=(RegisterLayout("x", 8, (PLACE,)),))


STATEMENTS = {
    "RIGHT": returning("flags").statement(ensures(RIGHT)),
    "EQUAL": returning("flags").statement(ensures("result.ok.toNat = 1 → result.value.toNat = n.toNat")),
    "ALWAYS": returning("flags").statement(ensures("result.value.toNat = n.toNat")),
    "FORGOT": returning("forgot").statement(ensures(RIGHT)),
    "QUIET": returning("forgot").statement(NO_UB),
    "KEPT": passing("is_set(x) ∧ (x.ok.toNat = 1 → is_set(x.value))").statement(ensures(RIGHT)),
    "BOLD": passing().statement(ensures(RIGHT)),
    "INDEX": taking("readable(p, 4)", "x.at.toNat < 4").statement(NO_UB),
    "FILLED": taking("readable(p, 4)", "is_set(x)").statement(NO_UB),
}
VERDICTS = """
set_option maxRecDepth 10000
open CxxModel Determination
def held (l : List Byte) : Held 8 := ⟨Vector.ofFn fun i => l.getD i .undef⟩
def num (n : Nat) : List Byte := (leBytes 4 (BitVec.ofNat 32 n))
def four : Mem := { dyn := #[{ kind := .malloc, data := #[.val 5, .val 6, .val 7, .val 8] }] }
def P : Ptr := .loc (.dyn 0) 0

-- A part of a union has to be there only where the flag says so.
example : RIGHT.Holds 0 {} 3#32 := by decide
example : RIGHT.Holds 0 {} 9#32 := by decide
example : RIGHT.Occurs 0 0 {} 3#32 := by decide
example : ¬ RIGHT.Occurs 0 0 {} 9#32 := by decide
example : EQUAL.Holds 0 {} 3#32 := by decide
example : EQUAL.Holds 0 {} 9#32 := by decide

-- A condition that reads a member without a value is false, whatever it compares.
example : ALWAYS.Holds 0 {} 3#32 := by decide
example : ¬ ALWAYS.Holds 0 {} 9#32 := by decide
example : ¬ ALWAYS.Holds 0 {} 0xffffffff#32 := by decide

-- Returning a member without a value is no undefined behaviour, so only a claim about it finds that.
example : QUIET.Holds 0 {} 4#32 := by decide
example : QUIET.Holds 0 {} 9#32 := by decide
example : FORGOT.Holds 0 {} 3#32 := by decide
example : FORGOT.Holds 0 {} 5#32 := by decide
example : ¬ FORGOT.Holds 0 {} 9#32 := by decide
example : ¬ FORGOT.statement := by
  intro h
  obtain ⟨f, h⟩ := h {} 4#32 (by decide)
  exact absurd h (by simp only [FORGOT.Holds, FORGOT.outcome]; decide)

-- What holds of a parameter can be used for the result.
example : KEPT.statement := by
  intro m x h
  refine ⟨0, ?_⟩
  simp only [KEPT.Allowed] at h
  simp only [KEPT.Holds, KEPT.outcome, Model.t.passes.run]
  simp_all
example : KEPT.satisfiable := ⟨{}, held (num 7 ++ [.val 1]), by decide⟩
example : KEPT.Allowed {} (held (num 7 ++ [.val 0])) := by decide
example : KEPT.Allowed {} (held [.undef, .undef, .undef, .undef, .val 0]) := by decide
example : ¬ KEPT.Allowed {} (held [.undef, .undef, .undef, .undef, .val 1]) := by decide
example : ¬ KEPT.Allowed {} (held (num 7)) := by decide
example : ¬ BOLD.Holds 0 {} (held (num 7)) := by decide

-- An index has to be a number below 4. Part of an address is set, but it is no number.
example : INDEX.satisfiable := ⟨four, P, held (num 3), by decide⟩
example : INDEX.Holds 0 four P (held (num 0)) := by decide
example : INDEX.Holds 0 four P (held (num 3)) := by decide
example : ¬ INDEX.Allowed four P (held (num 4)) := by decide
example : ¬ INDEX.Allowed four P (held []) := by decide
example : ¬ INDEX.Allowed four P (held [.val 1, .val 0, .val 0]) := by decide
def part : Held 8 := held [.frag P 0, .frag P 1, .frag P 2, .frag P 3]
example : ¬ INDEX.Allowed four P part := by decide
example : FILLED.Allowed four P part := by decide
example : ¬ FILLED.Holds 0 four P part := by decide
example : ¬ FILLED.Holds 0 four P (held (num 4)) := by decide
"""


def test_a_member_is_read_only_if_it_has_a_value(tmp_path: Path) -> None:
    assert compiled(tmp_path, MODELS, STATEMENTS, VERDICTS) == {}
