"""What Lean can prove about a function that calls itself, in the pinned Lean image.

Skips, naming the gap, when Docker or the Lean image is missing.

``LeanBuild`` takes the lock that keeps Lean to one container per host. Do not hold it around this file.
"""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess

import pytest

from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.extract.library import LeanBuild, Library
from appsec_review.lean.runner import LeanContainerRunner
from tests.unit.lean_extract.programs import project
from tests.unit.lean_extract.test_recursion import COUNT

ROOT = Path(__file__).resolve().parents[3]


def _lean_ready() -> bool:
    return shutil.which("docker") is not None and subprocess.run(
        ["docker", "image", "inspect", LEAN_IMAGE_TAG_DEFAULT], capture_output=True).returncode == 0


pytestmark = pytest.mark.skipif(not _lean_ready(), reason=f"{LEAN_IMAGE_TAG_DEFAULT} is not built")

PROOFS = """import MODEL
open CxxModel

/-- Counting down returns the number it was given, for every number, once the limit is large enough. -/
theorem within_returns (fuel : Nat) (m : Mem) : ∀ (k : Nat) (n : BitVec 32) (depth : Nat), n.toNat = k → k < depth →
    MODEL.within fuel depth n m = .ok n m := by
  intro k
  induction k with
  | zero =>
    intro n depth hn hd
    obtain ⟨d, rfl⟩ := Nat.exists_eq_succ_of_ne_zero (Nat.ne_of_gt hd)
    have h : n = 0#32 := BitVec.eq_of_toNat_eq (by simpa using hn)
    subst h
    rw [MODEL.within]; rfl
  | succ k ih =>
    intro n depth hn hd
    obtain ⟨d, rfl⟩ := Nat.exists_eq_succ_of_ne_zero (Nat.ne_of_gt (Nat.lt_of_le_of_lt (Nat.zero_le _) hd))
    have hz : (n == 0#32) = false := by
      apply beq_false_of_ne; intro h; subst h; simp at hn
    have hp : (n + 0xffffffff#32).toNat = k := by
      have := n.isLt
      rw [BitVec.toNat_add]; simp; omega
    have he : n + 0xffffffff#32 + 1#32 = n := by
      rw [BitVec.add_assoc, show 0xffffffff#32 + 1#32 = 0#32 by decide, BitVec.add_zero]
    rw [MODEL.within]
    unfold MODEL.body
    simp only [hz, Bool.false_eq_true, ite_false]
    rw [M.bind_apply, ih _ d hp (Nat.lt_of_succ_lt_succ hd)]
    simp only [he]; rfl

theorem returns (n : BitVec 32) (m : Mem) : ∃ fuel, MODEL.run fuel n m = .ok n m :=
  ⟨n.toNat + 1, within_returns _ m _ n _ rfl (Nat.lt_succ_self _)⟩

/-- A limit that is too small is reported as such. -/
theorem limited (m : Mem) : MODEL.run 3 3#32 m = .outOfFuel := rfl
"""


def test_a_recursive_function_returns_for_every_input_and_a_low_limit_is_no_result(tmp_path: Path) -> None:
    lib, key = Library(project(COUNT)), ("0.cpp", "count")
    module = lib.module(key)
    build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=tmp_path), tmp_path / "lean")
    build.add({module.name: module.text, "Proofs": PROOFS.replace("MODEL", module.name)})

    assert build.compile(["Proofs"]) == {}
