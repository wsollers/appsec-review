"""Rendered statements in the Lean container: every template compiles, and its verdict on an input is right.

The models are small hand-written ones in the form the model generator writes. ``LeanBuild`` takes
the lock that keeps the machine to one Lean container.
"""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess

import pytest

from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.determination.proposition import Property
from appsec_review.lean.extract.library import LeanBuild
from appsec_review.lean.runner import LeanContainerRunner
from tests.unit.lean_determination.examples import ROOT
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
    # The parameter has the name of a definition in the rendered file.
    "grab": ("""
def Model.t.grab.run (Allowed : BitVec 64) : M (Ptr × Bool) := do
  if BitVec.ult 100#64 Allowed then pure (Ptr.null, false) else do
    let p ← Libc.malloc Allowed (site 0)
    pure (p, true)
""", "[]"),
}
EVERY_FACT = " ∧ ".join((
    "readable(p, 1)", "writable(p, 1)", "initialized(p, 1)", "plain(p, 1)", "aligned(p, 4)", "terminated(p)",
    "strlen(p) < 9", *(f"{kind}{size}(p) > 0" for kind in "ui" for size in (8, 16, 32, 64)), "ptr(p) ≠ null",
    "same(p, out, 4)", "separate(p, 1, out, 1)", "from_malloc(p)", "from_new(p)", "from_new_array(out + 4 - n.toInt)"))
TWO = (("token", "const void *", "Ptr"), ("want", "const void *", "Ptr"))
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
}
VERDICTS = """
open CxxModel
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
"""


def test_every_template_compiles_and_decides(tmp_path: Path) -> None:
    docker = shutil.which("docker")
    if docker is None or subprocess.run([docker, "image", "inspect", LEAN_IMAGE_TAG_DEFAULT], capture_output=True,
                                        check=False).returncode:
        pytest.skip(f"the Lean image {LEAN_IMAGE_TAG_DEFAULT} is not on this machine")
    if not (ROOT / "deploy/dagster/host-pins.toml").is_file():
        pytest.skip("this checkout has no deploy/dagster/host-pins.toml, which pins the Lean image")
    build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=tmp_path), tmp_path / "lean")
    build.add({f"Model.t.{name}": HEAD.replace("NAME", name).replace("GLOBALS", constants)
               + body.replace("(site ", f"(Model.t.{name}.site ") for name, (body, constants) in MODELS.items()})
    build.add({row.module: row.source for row in STATEMENTS.values()})
    verdicts = VERDICTS
    for name, row in STATEMENTS.items():
        verdicts = verdicts.replace(f"{name}.", f"{row.module}.")
    build.add({"Verdicts": "".join(f"import {row.module}\n" for row in STATEMENTS.values()) + verdicts})
    assert build.compile([*(row.module for row in STATEMENTS.values()), "Verdicts"]) == {}
