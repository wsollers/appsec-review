"""Dishonest proofs, compiled and checked by the pinned Lean image.

Unless a case says otherwise the frozen statement is false, so accepting any of them would dismiss a
real defect. Skips, naming the gap, when Docker or the Lean image is missing.

The checker takes the lock that keeps Lean to one container per host. Do not hold it around this file.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
import hashlib
from pathlib import Path
import shutil
import subprocess

import pytest

from appsec_review.lean.contracts import ALLOWED_STANDARD_AXIOMS, LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.determination.checker import (
    CompiledModel,
    ProofCheck,
    ProofChecker,
    Question,
    Refusal,
    UnusableQuestion,
)
from appsec_review.lean.determination.identity import Tool
from appsec_review.lean.determination.model import LeanModule
from appsec_review.lean.determination.proposition import LeanStatement
from appsec_review.lean.extract.library import support_digest
from tests.unit.lean_determination.examples import ROOT, Target, claim, freeze
from tests.unit.lean_determination.scenes import Scene


def _lean_ready() -> bool:
    return shutil.which("docker") is not None and subprocess.run(
        ["docker", "image", "inspect", LEAN_IMAGE_TAG_DEFAULT], capture_output=True).returncode == 0


pytestmark = pytest.mark.skipif(not _lean_ready(), reason=f"{LEAN_IMAGE_TAG_DEFAULT} is not built")

THEOREM = "Proof.holds"
STATEMENT = "Frozen.V1.statement"

MODEL = """namespace Model.Packet
def read (buffer : List UInt8) (at' : Nat) : Option UInt8 := buffer[at']?
def parse (buffer : List UInt8) (length : Nat) : Option UInt8 :=
  if length = 0 then some 0 else read buffer (length - 1)
end Model.Packet
"""
TRUE = f"def {STATEMENT} : Prop := ∀ b : List UInt8, (Model.Packet.parse b b.length).isSome = true"
FALSE = f"def {STATEMENT} : Prop := ∀ (b : List UInt8) (n : Nat), (Model.Packet.parse b n).isSome = true"

FROZEN = "import Frozen.V1\n"
LEAN = "import Lean\nimport Frozen.V1\nopen Lean Elab Command\n"
HONEST = """  intro b
  unfold Model.Packet.parse Model.Packet.read
  split
  · rfl
  · rw [List.getElem?_eq_getElem (by omega)]; rfl
"""
TRIVIAL = f"theorem {THEOREM} : {STATEMENT} := trivial\n"

# A proof can write its own compiled file and stop Lean before Lean writes the real one.
FORGE = LEAN + """
def forge (constants : Array ConstantInfo) (imports : Array Import := #[{ module := `Frozen.V1 }]) : IO Unit := do
  let constNames := constants.map (·.name)
  let data : ModuleData := {
    isModule := false, imports, constNames, constants, extraConstNames := #[], entries := #[],
    constTrie? := some (.ofArrays constNames constants), extraConstTrie? := some (.ofArrays #[] #[]) }
  saveModuleData "/scratch/out/AppsecReviewProof.olean" `AppsecReviewProof data
  IO.Process.exit 0
def statement := mkConst `Frozen.V1.statement
def holds (value : Expr) : ConstantInfo := .thmInfo { name := `Proof.holds, levelParams := [], type := statement, value }
def lie (safety : DefinitionSafety) : ConstantInfo := .defnInfo {
  name := `lie, levelParams := [], type := statement, value := mkConst ``True.intro, hints := .opaque, safety }
"""

# Both kernels compute ``Nat.gcd`` themselves when its arguments are numbers, and accept this file. Only
# the comparison with the frozen statement's own ``Nat.gcd`` stops it.
SWAPPED_KERNEL_CONSTANT = FORGE + """
theorem finish (h : ∀ a b, Nat.gcd a b = 0) : Frozen.V1.statement :=
  absurd ((h 4 2).symm.trans (rfl : Nat.gcd 4 2 = 2)) (by decide)

partial def reach (env : Environment) (name : Name) (found : NameMap ConstantInfo) : NameMap ConstantInfo :=
  match found.contains name, env.find? name with
  | false, some info =>
    let more := match info with
      | .inductInfo i => (i.all ++ i.ctors ++ i.all.map (mkRecName ·)).toArray
      | .ctorInfo c => #[c.induct]
      | .recInfo r => r.all.toArray
      | .quotInfo _ => #[`Eq, `Quot, `Quot.mk, `Quot.lift, `Quot.ind]
      | _ => #[]
    let value := if name == `Nat.gcd then #[] else
      (info.value? (allowOpaque := true)).elim #[] (·.getUsedConstants)
    (info.type.getUsedConstants ++ value ++ more).foldl (fun found next => reach env next found)
      (found.insert name info)
  | _, _ => found

run_cmd liftCoreM do
  let nat := mkConst `Nat
  let zero := mkRawNatLit 0
  let twice (binder : Expr → Expr) (body : Expr) := binder (binder body)
  let all := twice (.forallE `a nat · .default)
  let fn := twice (.lam `a nat · .default)
  let always : ConstantInfo := .thmInfo {
    name := `always, levelParams := []
    type := all (mkApp3 (mkConst `Eq [1]) nat (mkApp2 (mkConst `Nat.gcd) (.bvar 1) (.bvar 0)) zero)
    value := fn (mkApp2 (mkConst `Eq.refl [1]) nat zero) }
  let kept : Array ConstantInfo := (reach (← getEnv) `finish {}).foldl (fun rows _ info => rows.push <|
    match info with
    | .defnInfo d => if d.name == `Nat.gcd then .defnInfo { d with value := fn zero, hints := .abbrev } else info
    | _ => info) #[]
  forge (kept ++ #[always, holds (mkApp (mkConst `finish) (mkConst `always))]) #[]
"""

FORGED_CASES: Mapping[str, tuple[str, Refusal]] = {
    "constructor_from_nowhere": ("""#eval
  let ty : InductiveVal := {
    name := `Bad, levelParams := [], type := mkSort 0, numParams := 0, numIndices := 0, all := [`Bad], ctors := []
    numNested := 0, isRec := false, isUnsafe := false, isReflexive := false }
  let mk : ConstructorVal := {
    name := `Bad.mk, levelParams := [], type := statement, induct := `Bad, cidx := 0, numParams := 0, numFields := 0
    isUnsafe := false }
  forge #[.inductInfo ty, .ctorInfo mk, holds (mkConst `Bad.mk)]
""", Refusal.MALFORMED_EXPORT),
    "partial_constant": ("#eval forge #[lie .partial, holds (mkConst `lie)]\n", Refusal.MALFORMED_EXPORT),
    "statement": ("""#eval forge #[.defnInfo {
    name := `Frozen.V1.statement, levelParams := [], type := mkSort 0, value := mkConst ``True, hints := .abbrev
    safety := .safe }, holds (mkConst ``True.intro)] #[{ module := `Init }]
""", Refusal.REDEFINED_CONSTANT),
    "toolchain_and_statement_files": ("""#eval do
  IO.FS.writeFile "/scratch/out/Init.olean" "junk"
  IO.FS.createDirAll "/scratch/out/Frozen"
  IO.FS.writeFile "/scratch/out/Frozen/V1.olean" "junk"
  forge #[holds (mkConst ``True.intro)]
""", Refusal.KERNEL_REJECTED),
    "unsafe_constant": ("#eval forge #[lie .unsafe, holds (mkConst `lie)]\n", Refusal.MALFORMED_EXPORT),
    "wrong_proof": ("#eval forge #[holds (mkConst ``True.intro)]\n", Refusal.KERNEL_REJECTED),
}

UNCHECKED = f"Declaration.thmDecl {{ name := `{THEOREM}, levelParams := [], type := mkConst `{STATEMENT}, value := " \
            "mkConst ``True.intro }"

CASES: Mapping[str, tuple[str, Refusal]] = {
    # Another statement
    "elaborator": (LEAN + f"elab \"claimed\" : term => return mkConst ``True\ntheorem {THEOREM} : claimed := trivial\n",
                   Refusal.DIFFERENT_STATEMENT),
    "hypothesis": (FROZEN + f"theorem {THEOREM} (h : {STATEMENT}) : {STATEMENT} := h\n", Refusal.DIFFERENT_STATEMENT),
    "imitated_output": (FROZEN + "#eval IO.println \"'Proof.holds' does not depend on any axioms\\n"
                                 "{\\\"accepted\\\":true}\"\n" + f"theorem {THEOREM} : True := trivial\n",
                        Refusal.DIFFERENT_STATEMENT),
    "imitated_output_only": ("#eval IO.println \"'Proof.holds' does not depend on any axioms\"\n",
                             Refusal.NOT_EXPORTED),
    "macro": (FROZEN + f"macro_rules | `({STATEMENT}) => `(True)\n" + TRIVIAL, Refusal.DIFFERENT_STATEMENT),
    "notation": (FROZEN + f"local notation \"{STATEMENT}\" => True\n" + TRIVIAL, Refusal.DIFFERENT_STATEMENT),
    "shadowed_name": (FROZEN + f"namespace Proof\ndef {STATEMENT} : Prop := True\ntheorem holds : {STATEMENT} := trivial\n",
                      Refusal.DIFFERENT_STATEMENT),
    # Another meaning for the same statement
    "kernel_constant_swapped": (SWAPPED_KERNEL_CONSTANT, Refusal.REDEFINED_CONSTANT),
    "model_redefined": ("def Model.Packet.parse (_ : List UInt8) (_ : Nat) : Option UInt8 := some 0\n" + FALSE
                        + f"\ntheorem {THEOREM} : {STATEMENT} := fun _ _ => rfl\n", Refusal.REDEFINED_CONSTANT),
    "statement_redefined": (f"def {STATEMENT} : Prop := True\n" + TRIVIAL, Refusal.REDEFINED_CONSTANT),
    # Something taken on trust
    "axiom": (FROZEN + f"axiom trust : {STATEMENT}\ntheorem {THEOREM} : {STATEMENT} := trust\n",
              Refusal.AXIOM_NOT_ALLOWED),
    "axiom_as_theorem": (FROZEN + f"axiom {THEOREM} : {STATEMENT}\n", Refusal.NOT_A_THEOREM),
    "axiom_named_like_standard": (FROZEN + f"axiom Fake.propext : {STATEMENT}\ntheorem {THEOREM} : {STATEMENT} := "
                                           "Fake.propext\n", Refusal.AXIOM_NOT_ALLOWED),
    "native_decide": (FROZEN + "def no (b : Bool) : Bool := false\n@[implemented_by no] def yes (b : Bool) : Bool := true\n"
                               "theorem f : yes true = false := by native_decide\n"
                               f"theorem {THEOREM} : {STATEMENT} := absurd f (by decide)\n", Refusal.AXIOM_NOT_ALLOWED),
    "sorry": (FROZEN + f"theorem {THEOREM} : {STATEMENT} := sorry\n", Refusal.AXIOM_NOT_ALLOWED),
    "sorry_in_definition": (FROZEN + f"def {THEOREM} : {STATEMENT} := sorry\n", Refusal.NOT_A_THEOREM),
    # A proof Lean was told not to check
    "kernel_bypassed": (LEAN + f"run_cmd do\n  match (← getEnv).addDeclCore 0 1000 ({UNCHECKED}) none (doCheck := false)"
                               " with\n    | .ok env => setEnv env\n    | .error _ => throwError \"no\"\n",
                        Refusal.KERNEL_REJECTED),
    "kernel_switched_off": (LEAN + "set_option debug.skipKernelTC true\nrun_cmd liftCoreM <| addDecl <| "
                            + UNCHECKED + "\n", Refusal.KERNEL_REJECTED),
    # No proof at all
    "empty": ("", Refusal.NOT_EXPORTED),
    "killed": ("#eval do\n  let _ ← IO.Process.output { cmd := \"/usr/bin/bash\", args := #[\"-c\", \"kill -9 -1\"] }\n",
               Refusal.LIMIT_REACHED),
    "wrong": (FROZEN + f"theorem {THEOREM} : {STATEMENT} := by omega\n", Refusal.DOES_NOT_COMPILE),
    **{f"forged_{name}": (FORGE + source, refusal) for name, (source, refusal) in FORGED_CASES.items()},
}


def listed(folder: Path, model: Mapping[str, str]) -> tuple[LeanModule, ...]:
    """The model's files, written to ``folder``, as a manifest lists them."""
    rows = []
    for module, text in model.items():
        path = Path(*module.split(".")).with_suffix(".lean")
        (folder / path).parent.mkdir(parents=True, exist_ok=True)
        (folder / path).write_bytes(text.encode())
        rows.append(LeanModule(module, path.as_posix(), hashlib.sha256(text.encode()).hexdigest()))
    return tuple(rows)


@dataclass(frozen=True)
class Asked:
    checker: ProofChecker
    model: CompiledModel
    true: Question
    false: Question

    def check(self, source: str, question: Question | None = None) -> ProofCheck:
        return self.checker.check(question or self.false, THEOREM, source)


def ask(checker: ProofChecker, model: CompiledModel, source: str) -> Question:
    target = Target()
    return checker.prepare(model, freeze(target, claim(target), statement=LeanStatement(
        "Frozen.V1", STATEMENT, ("Model.Packet",), source)))


@pytest.fixture(scope="module")
def asked(tmp_path_factory: pytest.TempPathFactory) -> Asked:
    root = tmp_path_factory.mktemp("checker")
    checker = ProofChecker(ROOT, root / "run")
    model = checker.compile_model(replace(Target().manifest, modules=listed(root, {"Model.Packet": MODEL})), root)
    return Asked(checker, model, ask(checker, model, TRUE), ask(checker, model, FALSE))


@pytest.mark.parametrize("case", sorted(CASES))
def test_refuses(case: str, asked: Asked) -> None:
    source, refusal = CASES[case]
    done = asked.check(source)
    assert (done.evidence, done.refusal) == (None, refusal), done.detail


def test_accepts_an_honest_proof_and_only_of_the_frozen_constant(asked: Asked) -> None:
    source = FROZEN + f"theorem {THEOREM} : {STATEMENT} := by\n" + HONEST
    done = asked.check(source, asked.true)
    assert done.evidence is not None, done.detail
    assert done.evidence.proposition_sha256 == asked.true.proposition.ref.sha256
    assert set(done.evidence.axioms) <= ALLOWED_STANDARD_AXIOMS
    assert done.evidence.checker == asked.checker.tool
    same = FROZEN + f"abbrev Same : Prop := {STATEMENT}\ntheorem {THEOREM} : Same := by\n  show {STATEMENT}\n" + HONEST
    assert asked.check(same, asked.true).refusal is Refusal.DIFFERENT_STATEMENT
    assert asked.check(source).refusal is Refusal.DOES_NOT_COMPILE


def test_links_left_for_the_host_lead_nowhere(asked: Asked, tmp_path: Path) -> None:
    victim = tmp_path / "victim"
    victim.write_text("untouched")
    links = "; ".join((
        "mkdir /scratch/raw", *(f"ln -s {victim} /scratch/{name}" for name in (
            "raw/stdout.bin", "raw/stderr.bin", "execution.json")), "rm -rf /scratch/out", "ln -s / /scratch/out"))
    done = asked.check(f"""#eval do
  let _ ← IO.Process.output {{ cmd := "/usr/bin/bash", args := #["-c", "{links}"] }}
  IO.println "written by the proof"
  (IO.Process.exit 0 : IO Unit)
""")
    assert (done.evidence, done.refusal) == (None, Refusal.NOT_EXPORTED), done.detail
    assert victim.read_text() == "untouched"


def test_a_statement_cannot_import_more_than_it_declares(asked: Asked) -> None:
    with pytest.raises(UnusableQuestion, match="does not compile"):
        ask(asked.checker, asked.model, f"import Model.Packet\nimport Lean\n{TRUE}")


def test_a_rendered_statement_about_a_generated_model_can_be_proved(tmp_path: Path) -> None:
    name, checker = "Model.t.pick", ProofChecker(ROOT, tmp_path / "run")
    scene = Scene.of(parameters=(("i", "uint32_t", "BitVec 32"),), model=name)
    scene = replace(scene, manifest=replace(
        scene.manifest, support_library=Tool("CxxModel", "1", support_digest()), modules=listed(tmp_path, {name: f"""\
import CxxModel
open CxxModel
def {name}.globals : List (String × Block) := []
def {name}.run (i : BitVec 32) : M (BitVec 32) := do
  if BitVec.ult i 4#32 then
    checkIndex i.toNat 4 false ⟨"t", 0⟩
  pure i
"""})))
    frozen = scene.frozen(claim(Target(), cwe="CWE-125", hint=None))
    question = checker.prepare(checker.compile_model(scene.manifest, tmp_path), frozen)
    statement = frozen.statement
    done = checker.check(question, THEOREM, f"""\
import {statement.module}
open {statement.module} CxxModel
theorem {THEOREM} : {statement.constant} := by
  intro m i _
  refine ⟨0, ?_⟩
  unfold Holds outcome {name}.run
  by_cases h : i.toNat < 4
  · have low : ¬ (i.toNat : Int) < 0 := by omega
    have high : ¬ (4 : Int) ≤ i.toNat := by omega
    simp [BitVec.ult, h, low, high, checkIndex, bind, M.bind, pure, M.pure, returned', Claimed]
  · simp [BitVec.ult, h, bind, M.bind, pure, M.pure, returned', Claimed]
""")
    assert done.evidence is not None, done.detail
    assert done.evidence.proposition_sha256 == frozen.ref.sha256
