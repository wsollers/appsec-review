"""Something meets all descriptions of a library at once, and nothing meets descriptions that contradict each other.

Skips, naming the gap, when Docker or the Lean image is missing.
"""
from __future__ import annotations

from pathlib import Path
import shutil
import subprocess

import pytest

from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.determination.checker import ProofChecker
from appsec_review.lean.determination.library_module import stand_in_statement
from appsec_review.lean.determination.stand_in import module_name, stand_in_proof
from appsec_review.lean.extract.library import LeanBuild, support_digest
from appsec_review.lean.proof_library import proof_library_digest
from appsec_review.lean.runner import LeanContainerRunner
from tests.unit.lean_determination.boxes import _function, box
from tests.unit.lean_determination.examples import ROOT
from tests.unit.lean_determination.test_library_files import LIBRARIES, USES

pytestmark = pytest.mark.skipif(
    shutil.which("docker") is None or subprocess.run(
        ["docker", "image", "inspect", LEAN_IMAGE_TAG_DEFAULT], capture_output=True).returncode != 0,
    reason=f"{LEAN_IMAGE_TAG_DEFAULT} is not built")

OBJECTS = "data/lean/stand_ins/Objects"
THREE = "ensures (count(arg1) = 3 → result) ∧ (count(arg1) = 3 → ¬ result)"
# A box that holds three others contradicts the description, and Rich says that such a box can exist.
NO_RESULT = """  rintro ⟨l, e, law, rich, ROW⟩
  obtain ⟨a, _, hb, hc, _⟩ := rich 3 .paper' [] oneRoom (.loc (.dyn 0) 0) (by decide)
  obtain ⟨o, ho⟩ := Option.isSome_iff_exists.mp hb
  have no : ∀ value after, ¬ S.Answer0 l a (.loc (.dyn 0) 0) (.ok value after) := by
    rintro value after ⟨he, _, -, h⟩
    have hs : Same a after (.loc (.dyn 0) 0) 16 8 o :=
      (Step.of_reading he).same_old (law.box_solid' _ _ _ ho) (law.box_solid' _ _ _ ho).old (fun _ h => by cases h)
    have count := (law.count_same' _ _ _ _ ho hs).trans hc
    simp [S.Returned0, count] at h
"""
# The description of the library's only function, and a proof that nothing behaves like that.
CONTRADICTIONS = {
    "always_returns": ("empty", f"returns; requires box(arg1); {THREE}", NO_RESULT.replace("ROW", "outside") + """
  have h := outside a _ hb
  revert h
  generalize e "empty" [.ptr (.loc (.dyn 0) 0)] a = x
  cases x with
  | ok value after => exact no value after
  | _ => exact id
"""),
    "may_throw_instead": ("empty", f"returns or throws; requires box(arg1); {THREE}", NO_RESULT.replace("ROW", "_, returns") + """
  obtain ⟨value, after, h⟩ := returns a (.loc (.dyn 0) 0)
  exact no value after (h hb)
"""),
    "never_returns": ("empty", "returns or throws; requires box(arg1); ensures count(arg1) = count(arg1) + 1", """
  rintro ⟨l, e, law, rich, _, ⟨m, p, _, _, h⟩, _⟩
  omega
"""),
    "never_throws": ("drop", "returns or throws; alters box(arg1); thrown count(arg1) = 3 ∧ count(arg1) = 4", """
  rintro ⟨l, e, law, rich, _, _, throws⟩
  obtain ⟨a, _, hb, _⟩ := rich 3 .paper' [] oneRoom (.loc (.dyn 0) 0) (by decide)
  obtain ⟨_, after, h⟩ := throws a (.loc (.dyn 0) 0)
  obtain ⟨_, _, three, four⟩ := h hb
  omega
"""),
}
HEAD = """set_option autoImplicit false
open CxxModel CxxObjects CxxObjects.Store

/-- Memory with room for one box. -/
def oneRoom : Mem := { dyn := #[{ kind := .stack, data := Array.replicate 16 .undef }] }
"""


@pytest.mark.parametrize("name", sorted(name for name, library in LIBRARIES.items() if library.terms.stand_in is not None))
def test_stand_in_meets_every_description_of_its_library(name: str, tmp_path: Path) -> None:
    library, use = LIBRARIES[name], USES[name]
    checker = ProofChecker(ROOT, tmp_path / "run")
    statement = stand_in_statement(library, use)
    proof = stand_in_proof(library, use, ROOT)
    done = checker.check(checker.prepare_alone(statement), library.terms.stand_in.theorem, proof)
    assert done.evidence is not None, done.detail
    assert done.evidence.problems(statement.sha256_with(support_digest()), checker.tool, proof_library_digest()) == ()
    # A file that the proof doesn't use would never be checked.
    assert {row.module for row in done.evidence.modules} == {row.name for row in proof}


def test_nothing_meets_descriptions_that_contradict_each_other(tmp_path: Path) -> None:
    build = LeanBuild(LeanContainerRunner(repository_root=ROOT, run_root=tmp_path), tmp_path / "lean")
    build.add({module_name(str(path.relative_to(ROOT))): path.read_text("utf-8") for path in sorted((ROOT / OBJECTS).glob("*.lean"))})
    imports, proofs = [f"import {module_name(f'{OBJECTS}/Answers.lean')}\n"], []
    for name, (function, text, proof) in CONTRADICTIONS.items():
        statement = stand_in_statement(*box(lambda raw: raw.update(functions=[_function(function, text)])))
        build.add(statement.sources)
        imports.append(f"import {statement.module}\n")
        proofs.append(f"\ntheorem {name} : ¬ {statement.constant} := by" + ("\n" if proof[0] != "\n" else "")
                      + proof.replace("S.", f"{statement.module}."))
    build.add({"Contradictions": "".join(imports) + HEAD + "".join(proofs)})
    assert build.compile(["Contradictions"]) == {}
