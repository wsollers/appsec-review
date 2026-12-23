"""What a list of functions for a pointer decides, with generated models in the Lean container.

Nothing in the made-up program below says which function its callback is, so without a list the statement
about each caller is false. With one, it has to be provable if every function on the list is safe, and it
needs a counterexample if one of them is not.
"""
from __future__ import annotations

from collections.abc import Collection
from pathlib import Path
import shutil
import subprocess
from typing import Any

import pytest

from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.facts import fact_statement
from appsec_review.lean.determination.proposition import LeanStatement
from appsec_review.lean.determination.render import read_versions, render_statement
from appsec_review.lean.extract.library import LeanBuild
from appsec_review.lean.runner import LeanContainerRunner
from tests.unit.job_lean_model_generation.test_boundary import Code
from tests.unit.lean_determination.examples import ROOT
from tests.unit.lean_determination.scenes import NO_UB

HOOK, DATA = "ptr(variable(hook))", "ptr(variable(data))"
CONDITIONS = {
    "SAFE": f'is_function({HOOK}, "low")',
    "BOTH": f'is_function({HOOK}, "low", "share")',
    "MISSING": f'is_function({HOOK}, "low", "wait")',
    "MAYBE": f'{HOOK} = null ∨ is_function({HOOK}, "low")',
    "OPEN": f"{HOOK} ≠ null",
    "PAIR": f'is_function({HOOK}, "low") ∨ (is_function({HOOK}, "useful") ∧ plain({DATA}, 4) ∧ aligned({DATA}, 4))',
    "LOOSE": f'is_function({HOOK}, "low", "useful")',
}
FILES = {"a.c": "\n".join((
    "hook top global ptr null",
    "data top global ptr null",
    "low and 1",
    "share ir %r = udiv i32 7, %x ; ret i32 %r",
    "useful ir %p = load ptr, ptr @data ; %r = load i32, ptr %p ; ret i32 %r",
    "wait asm",
    "run ir %p = load ptr, ptr @hook ; %r = call i32 %p(i32 %x) ; ret i32 %r",
    *(f"{name.lower()} call run" for name in CONDITIONS),
    *(f"set{name} ir store ptr @{name}, ptr @hook ; ret i32 0" for name in ("low", "share")), ""))}

VERDICTS = r"""
open CxxModel

abbrev at' (g : String) : Ptr := .loc (.glob g) 0
abbrev fn (f : String) : Ptr := .loc (.code f) 0
def variable' (g : String) (p : Ptr) : String × Block :=
  Storage.block { name := g, align := 1, size := 8 } (ptrBytes p).toArray
/-- A memory in which the callback is `f` and its data pointer is `d`. -/
def holding (f : Ptr) (d : Ptr := .null) (bs : List Block := []) : Mem :=
  { glob := [variable' "hook" f, variable' "data" d], dyn := bs.toArray }

theorem read_whole {m : Mem} {b : BlockId} {o : Block} {n : Nat} (hb : m.block? b = some o) (hl : o.live = true)
    (hn : n ≤ o.data.size) (s : Site) : readBytes (.loc b 0) n 1 s m = .ok (SAFE.bytes' m (.loc b 0) n) m := by
  have : ¬ ((0 : Int) < 0 ∨ (0 : Int) + n > o.data.size) := by omega
  simp only [readBytes, Mem.access, hb, hl]
  simp [this, SAFE.bytes', SAFE.object', Mem.bytes, hb, hl]

/-- What a condition says about the stored pointer is what the code loads. -/
theorem loaded {m : Mem} {g : String} {p : Ptr} (h1 : (SAFE.pointer' m (at' g)).isSome = true)
    (h2 : (SAFE.pointer' m (at' g)).getD .null = p) (s : Site) : loadPtr (at' g) 1 s m = .ok p m := by
  unfold SAFE.pointer' at h1 h2
  split at h1
  · next hr =>
    rw [if_pos hr] at h2
    simp only [SAFE.readable', SAFE.object'] at hr
    cases hb : m.block? (.glob g) with
    | none => simp [hb] at hr
    | some o =>
      cases hl : o.live with
      | false => simp [hb, hl] at hr
      | true =>
        have hn : 8 ≤ o.data.size := by simp [hb, hl] at hr; omega
        simp only [loadPtr, M.bind_apply, read_whole hb hl hn]
        revert h1 h2
        cases decodePtr (SAFE.bytes' m (at' g) 8) with
        | error _ => intro h; cases h
        | ok q => intro _ h; cases h; rfl
  · cases h1

/-- A call of the function in `hook`, with whatever table a caller of `run` supplies. -/
theorem called {m : Mem} {p : Ptr} (h1 : (SAFE.pointer' m (at' "hook")).isSome = true)
    (h2 : (SAFE.pointer' m (at' "hook")).getD .null = p) (e : Ext) (x : BitVec 32) :
    Model.a_c.run.run e x m = Ext.through e (BitVec 32) p [.int 32 x] (Model.a_c.run.site 1) m := by
  simp only [Model.a_c.run.run, M.bind_apply, loaded h1 h2]
  cases Ext.through e (BitVec 32) p [.int 32 x] (Model.a_c.run.site 1) m <;> rfl

-- Every function on the list is safe.
theorem safe : SAFE.statement := by
  intro m x ⟨_, _, _, h1, h2⟩
  refine ⟨1, ?_⟩
  simp only [SAFE.Holds, SAFE.outcome, Model.a_c.safe.Closed.run, Model.a_c.safe.run, M.bind_apply, called h1 h2]
  trivial
example : SAFE.Allowed (holding (fn "low")) 3#32 := by decide
-- The condition is about the start of that function, and about nothing else that a pointer can hold.
example : ¬ SAFE.Allowed (holding .null) 3#32 := by decide
example : ¬ SAFE.Allowed (holding (fn "share")) 3#32 := by decide
example : ¬ SAFE.Allowed (holding (.loc (.code "low") 1)) 3#32 := by decide
example : ¬ SAFE.Allowed (holding (at' "hook")) 3#32 := by decide

-- One of them divides by its argument. The counterexample is an error in the program, in that function.
example : BOTH.outcome 1 (holding (fn "share")) 0#32 = .ub .divByZero (Model.a_c.share.site 0) := rfl
example : ¬ BOTH.statement := fun h =>
  have ⟨f, h⟩ := h (holding (fn "share")) 0#32 (by decide)
  match f, h with
  | 0, h => h
  | _ + 1, h => h

-- One of them has no model. The statement cannot be proved, and what happens is not an error in the program.
example : ∃ why, MISSING.outcome 1 (holding (fn "wait")) 0#32 = .stuck why (Model.a_c.run.site 1) := ⟨_, rfl⟩
example : ¬ MISSING.statement := fun h =>
  have ⟨f, h⟩ := h (holding (fn "wait")) 0#32 (by decide)
  match f, h with
  | 0, h => h
  | _ + 1, h => h

-- Without a list, a function that the program does have is as unknown as any other.
example : ∃ why, OPEN.outcome 1 (holding (fn "low")) 0#32 = .stuck why (Model.a_c.run.site 1) := ⟨_, rfl⟩
example : ¬ OPEN.statement := fun h =>
  have ⟨f, h⟩ := h (holding (fn "low")) 0#32 (by decide)
  match f, h with
  | 0, h => h
  | _ + 1, h => h

-- A pointer that may be null has to say so, and then the call is an error.
example : MAYBE.outcome 1 (holding .null) 0#32 = .ub .nullDeref (Model.a_c.run.site 1) := rfl
example : ¬ MAYBE.statement := fun h =>
  have ⟨f, h⟩ := h (holding .null) 0#32 (by decide)
  match f, h with
  | 0, h => h
  | _ + 1, h => h

-- What a function needs from its data pointer belongs to the same condition.
theorem number_loaded {m : Mem} {p : Ptr} (h : PAIR.plain' m p 4 = true) (ha : PAIR.aligned' m p 4 = true) (s : Site) :
    ∃ v, loadInt 4 p 4 s m = .ok v m := by
  sorry
theorem pair : PAIR.statement := by
  intro m x ⟨_, _, _, h⟩
  refine ⟨1, ?_⟩
  sorry
example : LOOSE.outcome 1 (holding (fn "useful")) 0#32 = .ub .nullDeref (Model.a_c.useful.site 1) := rfl
example : ¬ LOOSE.statement := fun h =>
  have ⟨f, h⟩ := h (holding (fn "useful")) 0#32 (by decide)
  match f, h with
  | 0, h => h
  | _ + 1, h => h

-- The list itself is proved for each function that sets the pointer. One that is not on it shows.
example : ONE_low.statement := by
  sorry
example : ¬ ONE_share.statement := fun h =>
  have ⟨_, h⟩ := h (holding (fn "low")) 0#32 (by decide)
  absurd h (show ¬ ONE_share.Holds _ (holding (fn "low")) 0#32 by decide)
example : TWO_low.statement := by
  sorry
example : TWO_share.statement := by
  sorry
"""


def stated(code: Code) -> dict[str, LeanStatement]:
    """The statement about each caller, and about each function that sets the pointer."""
    ids = {row["function_id"].split(":")[0]: row["function_id"] for row in code.draft["functions"]}
    setters = [ids["setlow"], ids["setshare"]]

    def fact(name: str, text: str, kept: Collection[str] = ()) -> dict[str, Any]:
        row = {"assumption_id": name, "kind": "caller_obligation", "statement": f"{name} is true.", "guarantor": "caller",
               "guarantor_detail": "whoever calls", "formal_role": "hypothesis", "lean_expr": text, "origin": "model",
               "source_refs": ["a.c: hook"], "describes": []}
        return row if not kept else row | {
            "kind": "data_invariant", "guarantor": "component_owner",
            "keepers": {"classes": [], "established_by": [], "kept_by": list(kept), "ended_by": [], "wordings": []}}

    facts = [fact(name, text) for name, text in CONDITIONS.items()]
    facts += [fact("ONE", CONDITIONS["SAFE"], setters), fact("TWO", CONDITIONS["BOTH"], setters)]
    needs = {ids[name.lower()]: [{"precondition_id": name, "statement": f"{name} is true.", "lean_expr": text,
                                  "assumption_ids": [name]}] for name, text in CONDITIONS.items()}
    contract = ComponentContract.from_mapping({
        **code.draft, "assumptions": [*code.draft["assumptions"], *facts],
        "functions": [{**row, "preconditions": needs.get(row["function_id"], [])} for row in code.draft["functions"]]})
    manifest = code.manifest(contract)
    asked = {name: manifest.function(ids[name.lower()]) for name in CONDITIONS}
    found = {name: render_statement(*read_versions(NO_UB, row, contract, manifest).questions)
             for name, row in asked.items() if row is not None}
    for name in ("ONE", "TWO"):
        kept = contract.assumption(name)
        assert kept is not None
        for setter in ("low", "share"):
            found[f"{name}_{setter}"] = fact_statement(kept, ids[f"set{setter}"], contract, manifest, code.graph).statement
    return found


def test_a_list_decides_what_every_function_on_it_allows(tmp_path: Path) -> None:
    docker = shutil.which("docker")
    if docker is None or subprocess.run([docker, "image", "inspect", LEAN_IMAGE_TAG_DEFAULT], capture_output=True,
                                        check=False).returncode:
        pytest.skip(f"the Lean image {LEAN_IMAGE_TAG_DEFAULT} is not on this machine")
    if not (ROOT / "deploy/dagster/host-pins.toml").is_file():
        pytest.skip("this checkout has no deploy/dagster/host-pins.toml, which pins the Lean image")
    code = Code(tmp_path / "code", FILES, (*map(str.lower, CONDITIONS), "setlow", "setshare"))
    statements = stated(code)
    verdicts = "".join(f"import {row.module}\n" for row in statements.values()) + VERDICTS
    for name, row in statements.items():
        verdicts = verdicts.replace(f"{name}.", f"{row.module}.")
    build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=tmp_path), tmp_path / "lean")
    build.add(code.package.modules)
    build.add({row.module: row.source for row in statements.values()})
    build.add({"Verdicts": verdicts})
    assert build.compile([*(row.module for row in statements.values()), "Verdicts"]) == {}
