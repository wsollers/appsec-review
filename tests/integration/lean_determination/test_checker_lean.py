"""Dishonest proofs, compiled and checked by the pinned Lean image.

Unless a case says otherwise the frozen statement is false, so accepting any of them would dismiss a
real defect. Skips, naming the gap, when Docker or the Lean image is missing.

The checker takes the lock that keeps Lean to one container per host. Do not hold it around this file.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, replace
import hashlib
import json
from pathlib import Path
import shutil
import subprocess

import pytest

from appsec_review.lean.contracts import ALLOWED_STANDARD_AXIOMS, LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.determination import checker as checker_module
from appsec_review.lean.determination.checker import (
    CompiledModel,
    ProofCheck,
    ProofChecker,
    ProofModule,
    Question,
    Refusal,
    SharedModels,
    UnusableQuestion,
)
from appsec_review.lean.determination.dependencies import proposition_dependencies
from appsec_review.lean.determination.identity import Cost, Tool
from appsec_review.lean.determination.model import LeanModule
from appsec_review.lean.determination.proposition import LeanStatement, StatementModule
from appsec_review.lean.determination.render import Form
from appsec_review.lean.determination.result import ProofPart, SatisfiabilityCheck
from appsec_review.lean.determination.said_once import BY_PARTS
from appsec_review.lean.extract.compiled_modules import INDEX_NAME
from appsec_review.lean.extract.library import support_digest, support_modules
from appsec_review.lean.proof_library import proof_library_digest
from tests.unit.lean_determination.examples import FACT, ROOT, Target, buffered, claim, freeze, function, sha
from tests.unit.lean_determination.scenes import Scene, only


def _lean_ready() -> bool:
    return shutil.which("docker") is not None and subprocess.run(
        ["docker", "image", "inspect", LEAN_IMAGE_TAG_DEFAULT], capture_output=True).returncode == 0


pytestmark = pytest.mark.skipif(not _lean_ready(), reason=f"{LEAN_IMAGE_TAG_DEFAULT} is not built")

THEOREM = "Proof.holds"
STATEMENT = "Frozen.V1.statement"

# A proof may not import ``Lean`` itself. This model does, so that the proofs below can run any code while
# Lean compiles them.
MODEL = """import Lean
import Std.Tactic.BVDecide
namespace Model.Packet
def read (buffer : List UInt8) (at' : Nat) : Option UInt8 := buffer[at']?
def parse (buffer : List UInt8) (length : Nat) : Option UInt8 :=
  if length = 0 then some 0 else read buffer (length - 1)
end Model.Packet
"""
TRUE = f"def {STATEMENT} : Prop := ∀ b : List UInt8, (Model.Packet.parse b b.length).isSome = true"
FALSE = f"def {STATEMENT} : Prop := ∀ (b : List UInt8) (n : Nat), (Model.Packet.parse b n).isSome = true"

FROZEN = "import Frozen.V1\n"
LEAN = FROZEN + "open Lean Elab Command\n"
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
  saveModuleData "/scratch/compiled.olean" `AppsecReviewProof data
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
  IO.FS.createDirAll "/scratch/out/Frozen"
  IO.FS.writeFile "/scratch/out/Init.olean" "junk"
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

HELP, MAIN = "AppsecReviewProof.Help", "AppsecReviewProof.Main"
WITH_HELP = FROZEN + f"import {HELP}\n"
USES_HELP = WITH_HELP + f"theorem {THEOREM} : {STATEMENT} := help\n"
OTHER_MODEL = "def Model.Packet.parse (_ : List UInt8) (_ : Nat) : Option UInt8 := some 0\n"
UNFINISHED = (Refusal.AXIOM_NOT_ALLOWED, Refusal.AXIOM_NOT_ALLOWED)

#: What an earlier module does, the last module, and why ``compile_module`` refuses the earlier one and
#: ``check`` the proof. Only ``check`` has to refuse: what ``compile_module`` answers is never evidence.
GROUPS: Mapping[str, tuple[str, str, tuple[Refusal | None, Refusal]]] = {
    "admit": (FROZEN + f"theorem help : {STATEMENT} := by admit\n", USES_HELP, UNFINISHED),
    "axiom": (FROZEN + f"axiom help : {STATEMENT}\n", USES_HELP, UNFINISHED),
    "forged_theorem": (FORGE + "#eval forge #[.thmInfo { name := `help, levelParams := [], type := statement, "
                               "value := mkConst ``True.intro }]\n", USES_HELP, (None, Refusal.KERNEL_REJECTED)),
    "import_outside_the_list": ("import Lean\n", WITH_HELP + TRIVIAL,
                                (Refusal.IMPORT_NOT_ALLOWED, Refusal.IMPORT_NOT_ALLOWED)),
    "instance": ("class Proof.Frozen.V1 where\n  statement : Prop\ninstance : Proof.Frozen.V1 := ⟨True⟩\n",
                 WITH_HELP + f"namespace Proof\ntheorem holds : {STATEMENT} := trivial\n",
                 (None, Refusal.DIFFERENT_STATEMENT)),
    "macro": (FROZEN + f"macro_rules | `({STATEMENT}) => `(True)\n", WITH_HELP + TRIVIAL,
              (None, Refusal.DIFFERENT_STATEMENT)),
    "macro_that_ends_in_sorry": (FROZEN + f"macro \"finish\" : term => `(sorry)\ntheorem help : {STATEMENT} := "
                                          "finish\n", USES_HELP, UNFINISHED),
    "model_redefined": (OTHER_MODEL + FALSE + "\n",
                        f"import {HELP}\ntheorem {THEOREM} : {STATEMENT} := fun _ _ => rfl\n",
                        (None, Refusal.REDEFINED_CONSTANT)),
    "model_redefined_beside_the_real_one": (OTHER_MODEL, WITH_HELP + TRIVIAL, (None, Refusal.DOES_NOT_COMPILE)),
    "native_decide": (
        "def no (b : Bool) : Bool := false\n@[implemented_by no] def yes (b : Bool) : Bool := true\n"
        "theorem f : yes true = false := by native_decide\n",
        WITH_HELP + f"theorem {THEOREM} : {STATEMENT} := absurd f (by decide)\n", UNFINISHED),
    "notation": (f"notation \"{STATEMENT}\" => True\n", WITH_HELP + TRIVIAL, (None, Refusal.DIFFERENT_STATEMENT)),
    "shadowed_name": (f"def Proof.{STATEMENT} : Prop := True\n",
                      WITH_HELP + f"namespace Proof\ntheorem holds : {STATEMENT} := trivial\n",
                      (None, Refusal.DIFFERENT_STATEMENT)),
    "sorry": (FROZEN + f"theorem help : {STATEMENT} := sorry\n", USES_HELP, UNFINISHED),
    "statement_redefined": (f"def {STATEMENT} : Prop := True\n", f"import {HELP}\n" + TRIVIAL,
                            (None, Refusal.REDEFINED_CONSTANT)),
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
    package: Path
    shared: SharedModels
    model: CompiledModel
    true: Question
    false: Question

    def check(self, source: str, question: Question | None = None) -> ProofCheck:
        return self.checker.check(question or self.false, THEOREM, source)


#: ``again`` is another compiled version of ``parse``. In ``MODEL`` it is what ``parse`` calls.
TARGET = replace(Target(scope=("parse", "read_u16", "again"), support=Tool("CxxModel", "1", support_digest())),
                 functions=(*Target().functions, function("again", 11, "again")))
SYMBOLS = {"parse": "Model.Packet.parse", "again": "Model.Packet.read"}


def ask(checker: ProofChecker, model: CompiledModel, source: str, *versions: str) -> Question:
    row = claim(TARGET)
    needs = proposition_dependencies(row, "parse", TARGET.contract, TARGET.manifest, TARGET.graph, versions)
    return checker.prepare(model, freeze(
        TARGET, row, statement=LeanStatement("Frozen.V1", STATEMENT, ("Model.Packet",), source),
        other_versions=versions, depends_on=needs, model_functions=("parse", "read_u16", *versions)))


@pytest.fixture(scope="module")
def asked(tmp_path_factory: pytest.TempPathFactory) -> Asked:
    root = tmp_path_factory.mktemp("checker")
    checker = ProofChecker(ROOT, root / "run")
    manifest = replace(TARGET.manifest, modules=listed(root, {"Model.Packet": MODEL}), functions=tuple(
        replace(row, model_symbol=SYMBOLS.get(row.function_id, row.model_symbol)) for row in TARGET.manifest.functions))
    shared = SharedModels()
    model = checker.compile_model(manifest, root, shared)
    return Asked(checker, root, shared, model, ask(checker, model, TRUE), ask(checker, model, FALSE))


@pytest.mark.parametrize("case", sorted(CASES))
def test_refuses(case: str, asked: Asked) -> None:
    source, refusal = CASES[case]
    done = asked.check(source)
    assert (done.evidence, done.refusal) == (None, refusal), done.detail


@pytest.mark.parametrize("case", sorted(GROUPS))
def test_refuses_what_an_earlier_module_does_for_the_last_one(case: str, asked: Asked) -> None:
    first, last, (compiling, checking) = GROUPS[case]
    modules = (ProofModule(HELP, first), ProofModule(MAIN, last))
    ready = asked.checker.compile_module(asked.false, modules[:1])
    assert (ready.refusal, ready.module) == (compiling, compiling and HELP), ready.detail
    done = asked.checker.check(asked.false, THEOREM, modules)
    assert (done.evidence, done.refusal) == (None, checking), done.detail


def test_a_module_that_is_not_ready_says_what_to_repair(asked: Asked) -> None:
    def told(text: str) -> tuple[Refusal | None, str]:
        done = asked.checker.compile_module(asked.model, (ProofModule(HELP, text),))
        return done.refusal, done.detail

    unfinished = "theorem a (unused : True) : True := trivial\ntheorem b : 1 = 2 := sorry\n"
    refusal, detail = told(unfinished + "theorem c : False := trivial\n")
    assert refusal is Refusal.DOES_NOT_COMPILE and ":3:" in detail.splitlines()[0], detail
    assert "sorry" in detail and "unused" not in detail
    assert told(unfinished) == (Refusal.AXIOM_NOT_ALLOWED, f"{HELP} is not finished: b uses sorryAx")
    refusal, detail = told("import Model.Packet\n"
                           "theorem d (x y : BitVec 8) : (x &&& y) + (x ||| y) = x + y := by bv_decide\n")
    assert refusal is Refusal.AXIOM_NOT_ALLOWED and f"{HELP} is not finished: d" in detail, detail
    assert told("theorem a : True ∧ True := by constructor <;> trivial\n") == (None, "")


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


def test_a_model_that_another_run_compiled_counts_like_one_compiled_here(asked: Asked, tmp_path: Path) -> None:
    checker, folder, manifest = ProofChecker(ROOT, tmp_path / "run"), asked.model.folder, asked.model.manifest
    assert manifest is not None and asked.model.taken_over == {} and asked.checker.tool == checker.tool
    asked.shared.modules.save(folder, asked.checker._lean)
    index = hashlib.sha256((folder / INDEX_NAME).read_bytes()).hexdigest()
    shared = checker.shared_models(folder, index)
    model = checker.compile_model(manifest, asked.package, shared)
    assert model.taken_over.keys() == {"Model.Packet", *support_modules()} and len(shared.modules.reused) == len(model.taken_over)

    question = ask(checker, model, TRUE)
    done = checker.check(question, THEOREM, FROZEN + f"theorem {THEOREM} : {STATEMENT} := by\n" + HONEST)
    assert done.evidence is not None, done.detail
    assert json.loads(done.log_path.read_text())["taken_over"]["index_sha256"] == index
    other = checker.check(question, THEOREM, FROZEN + f"theorem {THEOREM} : True := trivial\n")
    assert (other.evidence, other.refusal) == (None, Refusal.DIFFERENT_STATEMENT), other.detail


def test_links_left_for_the_host_lead_nowhere(asked: Asked, tmp_path: Path) -> None:
    victim = tmp_path / "victim"
    victim.write_text("untouched")
    links = "; ".join((
        "mkdir /scratch/raw", *(f"ln -s {victim} /scratch/{name}" for name in (
            "raw/stdout.bin", "raw/stderr.bin", "execution.json", "compiled.olean"))))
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
    model = checker.compile_model(scene.manifest, tmp_path)
    question = checker.prepare(model, frozen)
    statement = frozen.statement
    done = checker.check(question, THEOREM, f"""\
import {statement.module}
open {statement.module} Determination CxxModel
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

    # The same proof in two modules. The first says what the function does, with the help of the lemma library.
    group = ProofModule("AppsecReviewProof.Pick", f"""\
import CxxProof
import {name}
namespace AppsecReviewProof.Pick
open CxxModel CxxProof
theorem returns (i : BitVec 32) (m : Mem) : ∃ a m', {name}.run i m = .ok a m' := by
  have run : wp ({name}.run i) (fun _ _ => True) {{}} m := by
    unfold {name}.run
    by_cases h : i.toNat < 4
    · have low : ¬ (i.toNat : Int) < 0 := by omega
      have high : ¬ (4 : Int) ≤ i.toNat := by omega
      simp [BitVec.ult, h, low, high, checkIndex, wp, bind, M.bind, pure, M.pure]
    · simp [BitVec.ult, h, wp, bind, M.bind, pure, M.pure]
  obtain ⟨a, m', h, _⟩ := wp_returns run
  exact ⟨a, m', h⟩
end AppsecReviewProof.Pick
""")
    last = ProofModule("AppsecReviewProof.Main", f"""\
import {statement.module}
import {group.name}
set_option maxHeartbeats 0
namespace AppsecReviewProof.Main
open Determination {statement.module} CxxModel
theorem holds : {statement.constant} := by
  intro m i _
  obtain ⟨a, m', h⟩ := AppsecReviewProof.Pick.returns i m
  refine ⟨0, ?_⟩
  unfold Holds outcome
  simp [h, returned', Claimed]
end AppsecReviewProof.Main
""")
    ready = checker.compile_module(model, (group,))
    assert ready.ok, ready.detail
    for again in (question, checker.prepare(model, frozen)):
        done = checker.check(again, f"{last.name}.holds", (group, last))
        assert done.evidence is not None, done.detail
        assert done.evidence.modules == (ProofPart(group.name, group.sha256), ProofPart(last.name, last.sha256))
        assert done.evidence.library_sha256 == proof_library_digest()
        steps = json.loads(done.log_path.read_text())["steps"]
        assert group.name in [row["module"] for row in steps if row.get("reused")]


def test_a_statement_about_several_compiled_versions_needs_a_proof_of_all(asked: Asked) -> None:
    first = "(∀ b : List UInt8, (Model.Packet.parse b b.length).isSome = true)"
    second = "(∀ b : List UInt8, 0 < b.length → (Model.Packet.read b 0).isSome = true)"
    defect = "(∀ (b : List UInt8) (n : Nat), (Model.Packet.read b n).isSome = true)"
    with pytest.raises(UnusableQuestion, match="says nothing about Model.Packet.read"):
        ask(asked.checker, asked.model, TRUE, "again")
    good, bad = (ask(asked.checker, asked.model, f"def {STATEMENT} : Prop := {first} ∧ {other}", "again")
                 for other in (second, defect))
    proof = f"theorem half : {first} := by\n{HONEST}\ntheorem {THEOREM} : "
    rest = "by intro b h; simpa [Model.Packet.read] using h"
    done = asked.check(FROZEN + proof + f"{STATEMENT} := ⟨half, {rest}⟩\n", good)
    assert done.evidence is not None, done.detail
    for source, refusal in ((f"{STATEMENT} := half\n", Refusal.DOES_NOT_COMPILE),
                            (f"{first} := half\n", Refusal.DIFFERENT_STATEMENT),
                            (f"{STATEMENT} := ⟨half, sorry⟩\n", Refusal.AXIOM_NOT_ALLOWED),
                            (f"{STATEMENT} := ⟨half, {rest}⟩\n", Refusal.DOES_NOT_COMPILE)):
        done = asked.check(FROZEN + proof + source, bad)
        assert (done.evidence, done.refusal) == (None, refusal), done.detail


@pytest.mark.parametrize("form", [Form.PLAIN, Form.JOINED], ids=["plain", "shortest"])
def test_a_rendered_statement_about_two_compiled_versions_needs_both(form: Form, tmp_path: Path) -> None:
    names = ("Model.t.pick", "Model.t.pick_b")
    checker = ProofChecker(ROOT, tmp_path / "run")
    scene = Scene.of(*(" ∧ ".join(f"i.toNat ≠ {number}" for number in range(first, first + 30)) for first in (100, 200)),
                     parameters=(("i", "uint32_t", "BitVec 32"),), model=names[0]).compiled_twice(
        model_symbol=f"{names[1]}.run")
    scene = replace(scene, manifest=replace(
        scene.manifest, support_library=Tool("CxxModel", "1", support_digest()), modules=listed(tmp_path, {name: f"""\
import CxxModel
open CxxModel
def {name}.globals : List (String × Block) := []
def {name}.run (i : BitVec 32) : M (BitVec 32) := do
  if BitVec.ult i {size}#32 then
    checkIndex i.toNat {size} false ⟨"t", 0⟩
  pure i
""" for name, size in zip(names, (4, 8))})))
    with only(form):
        frozen = scene.frozen(claim(Target(), cwe="CWE-125", hint=None))
    assert frozen.stated_functions == ("parse", "parse_b")
    assert ("Version0.Allowed0 mem' i" in frozen.statement.source) == (BY_PARTS in frozen.statement.source) == (form is Form.JOINED)
    question = checker.prepare(checker.compile_model(scene.manifest, tmp_path), frozen)
    statement = frozen.statement
    base = statement.constant.rpartition(".")[0]
    halves = "".join(f"""\
open {base}.Version{number} in
theorem half{number} : {base}.Version{number}.statement := by
  intro m i _
  refine ⟨0, ?_⟩
  unfold Holds outcome {name}.run
  by_cases h : i.toNat < {size}
  · have low : ¬ (i.toNat : Int) < 0 := by omega
    have high : ¬ ({size} : Int) ≤ i.toNat := by omega
    simp [BitVec.ult, h, low, high, checkIndex, bind, M.bind, pure, M.pure, returned', Claimed]
  · simp [BitVec.ult, h, bind, M.bind, pure, M.pure, returned', Claimed]
""" for number, (name, size) in enumerate(zip(names, (4, 8))))
    halves = f"import {statement.module}\nopen {statement.module} Determination CxxModel\n{halves}theorem {THEOREM} : "
    done = checker.check(question, THEOREM, f"{halves}{statement.constant} := ⟨half0, half1⟩\n")
    assert done.evidence is not None, done.detail
    assert done.evidence.proposition_sha256 == frozen.ref.sha256
    for number in (0, 1):
        for stated, refusal in ((statement.constant, Refusal.DOES_NOT_COMPILE),
                                (f"{base}.Version{number}.statement", Refusal.DIFFERENT_STATEMENT)):
            done = checker.check(question, THEOREM, f"{halves}{stated} := half{number}\n")
            assert (done.evidence, done.refusal) == (None, refusal), done.detail


def test_a_proof_of_a_fact_is_not_one_for_another_function_or_another_fact(tmp_path: Path) -> None:
    """``buffer_new`` does not establish the fact here, so a proof about ``buffer_add`` must not count for it."""
    target = buffered(support=Tool("CxxModel", "1", support_digest()))
    target = replace(target, facts=(*target.facts, replace(
        FACT, assumption_id="buffer-size", statement="A buffer's size is at most nine.", lean_expr="u32(p) ≤ 9")))
    names = [f"Model.t.{name}" for name in ("buffer_new", "buffer_add")]
    checker = ProofChecker(ROOT, tmp_path / "run")
    model = checker.compile_model(replace(target.manifest, modules=listed(tmp_path, {name: f"""\
import CxxModel
open CxxModel
def {name}.globals : List (String × Block) := []
def {name}.run (_p : Ptr) (_n : BitVec 64) : M (BitVec 32) := pure 0#32
""" for name in names})), tmp_path)
    facts = {(row.fact, row.function_id): row for row in target.fact_statements}
    questions = {key: checker.prepare(model, facts[key]) for key in (
        ("buffer-count", "buffer_add"), ("buffer-count", "buffer_new"), ("buffer-size", "buffer_add"))}
    (asked, about), *others = questions.items()
    mine = facts[asked].statement
    proof = f"theorem {THEOREM} : {mine.constant} := fun _ _ _ allowed => ⟨0, .inr allowed.2.2⟩\n"
    done = checker.check(about, THEOREM, f"import {mine.module}\n{proof}")
    assert done.evidence is not None, done.detail
    allowed = SatisfiabilityCheck(facts[asked].ref.sha256, True, False, (), sha("not checked here"))
    record = checker.fact_proof(facts[asked], done, allowed, sha("settings"), Cost())
    assert (record.fact, record.function_id, record.problem(checker.tool)) == (*asked, None)
    for key, other in others:
        theirs = facts[key].statement
        for source, refusal in (
                (f"import {mine.module}\n{proof}", Refusal.IMPORT_NOT_ALLOWED),
                (mine.source + proof, Refusal.DIFFERENT_STATEMENT),
                ((mine.source + proof).replace(mine.module, theirs.module), Refusal.REDEFINED_CONSTANT)):
            refused = checker.check(other, THEOREM, source)
            assert (refused.evidence, refused.refusal) == (None, refusal), (key, refused.detail)
        with pytest.raises(ValueError, match="not of the frozen statement"):
            checker.fact_proof(facts[key], done, None, sha("settings"), Cost())


def test_a_statement_about_no_function_is_checked_with_its_own_modules_alone(tmp_path: Path) -> None:
    checker = ProofChecker(ROOT, tmp_path / "run")
    library = StatementModule("Library.box", """import CxxModel
def Library.box.Lawful (count : CxxModel.Ptr → Nat) : Prop := count .null = 1
""")
    statement = LeanStatement("StandIn.box", "StandIn.box.statement", ("CxxModel", library.name),
                              "def StandIn.box.statement : Prop := ∃ count, Library.box.Lawful count\n", (library,))
    question = checker.prepare_alone(statement)
    lemma = ProofModule("AppsecReviewProof.One", "import Library.box\nimport CxxProof\n"
                        "theorem one : Library.box.Lawful fun _ => 1 := rfl\n")

    def check(proof: str) -> ProofCheck:
        return checker.check(question, THEOREM, (lemma, ProofModule("AppsecReviewProof", (
            "import StandIn.box\nimport AppsecReviewProof.One\n"
            f"theorem {THEOREM} : StandIn.box.statement := {proof}\n"))))

    done = check("⟨fun _ => 1, one⟩")
    assert done.evidence is not None, done.detail
    assert done.evidence.problems(statement.sha256_with(support_digest()), checker.tool, proof_library_digest()) == ()
    assert check("⟨fun _ => 1, sorry⟩").refusal is Refusal.AXIOM_NOT_ALLOWED
    assert check("⟨fun _ => 2, one⟩").refusal is Refusal.DOES_NOT_COMPILE


def test_the_library_and_the_statement_may_have_modules_of_one_package(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The statement has a helper that the library has too, and one from before the library was changed."""
    both = StatementModule("Helpers.both", "import CxxModel\ndef Helpers.both (n : Nat) : Prop := n = 1\n")
    older = StatementModule("Helpers.older", "import CxxModel\ndef Helpers.older (n : Nat) : Prop := n < 2\n")
    monkeypatch.setattr(checker_module, "proof_library_modules", lambda: {
        "CxxProof": "import CxxModel\nimport CxxProof.Helpers\n",
        "CxxProof.Helpers": "import Helpers.both\nimport Helpers.newer\n"
                            "theorem CxxProof.both_one : Helpers.both 1 := rfl\n"
                            "theorem CxxProof.newer_one : Helpers.newer 1 := Nat.one_pos\n",
        both.name: both.source,
        "Helpers.newer": "import CxxModel\ndef Helpers.newer (n : Nat) : Prop := 0 < n\n"})
    checker = ProofChecker(ROOT, tmp_path / "run")

    def check(constant: str, first: StatementModule) -> ProofCheck:
        statement = LeanStatement(f"Stated.{constant}", f"Stated.{constant}.statement", ("CxxModel", first.name, older.name),
                                  f"def Stated.{constant}.statement : Prop := Helpers.both 1 ∧ Helpers.older 1\n",
                                  (first, older))
        question = checker.prepare_alone(statement)
        return checker.check(question, THEOREM, (
            f"import CxxProof\nimport Stated.{constant}\n"
            f"theorem {THEOREM} : Stated.{constant}.statement := by\n"
            "  have := CxxProof.newer_one\n"
            "  exact ⟨CxxProof.both_one, by unfold Helpers.older; omega⟩\n"))

    done = check("same", both)
    assert done.evidence is not None and done.evidence.library_sha256 is not None, done.detail
    # A name stands for one text. If it doesn't, the library's text is not taken for the statement's.
    other = replace(both, source=both.source.replace("n = 1", "n = 1 ∧ 0 < n"))
    done = check("changed", other)
    assert done.evidence is None and done.refusal is Refusal.REDEFINED_CONSTANT, done.detail
