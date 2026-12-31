"""Proofs in several modules, and what the host decides about them. No test here starts Lean.

``tests/integration/lean_determination/test_checker_lean.py`` runs the same checker on real proofs.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from pathlib import Path
import time

import pytest

from appsec_review.container_runtime.executor import Mount
from appsec_review.lean.determination import checker as C
from appsec_review.lean.determination.checker import ProofModule, Refusal
from appsec_review.lean.determination.identity import Tool
from appsec_review.lean.determination.result import ProofPart
from appsec_review.lean.extract.library import support_digest
from appsec_review.lean.proof_library import proof_library_digest, proof_library_modules
from appsec_review.lean.runner import LeanCommandOutcome

from .examples import Target, sha
from .fake_lean import FROZEN, SOURCE, FakeLean, fake_checker, question
from .tiny_environment import THEOREM, proved

HELP = ProofModule("AppsecReviewProof.Help", "import Model.t.parse\ntheorem help : True := trivial\n")
UNUSED = ProofModule("AppsecReviewProof.Unused", "import Model.t.parse\n")
MAIN = ProofModule("AppsecReviewProof.Main", f"import AppsecReviewProof.Help\nimport Frozen.V1\n{SOURCE}")
WITH_LIBRARY = Target(support=Tool("CxxModel", "1", support_digest()))


@pytest.fixture
def lean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[FakeLean, C.ProofChecker]:
    fake, checker = fake_checker(tmp_path, monkeypatch)
    fake.exports[MAIN.name] = proved().export(THEOREM)
    return fake, checker


def compiled(fake: FakeLean) -> list[str]:
    return [step.partition(" ")[2] for step, _ in fake.steps if step.startswith("compile ")]


def test_the_evidence_lists_every_module_of_the_proof_in_order(lean: tuple[FakeLean, C.ProofChecker],
                                                               tmp_path: Path) -> None:
    fake, checker = lean
    done = checker.check(question(tmp_path), THEOREM, (HELP, UNUSED, MAIN))
    parts = (ProofPart(HELP.name, sha(HELP.text)), ProofPart(MAIN.name, sha(MAIN.text)))
    assert done.evidence is not None and (done.evidence.modules, done.evidence.library_sha256) == (parts, None)
    assert compiled(fake) == [HELP.name, MAIN.name]
    read = dict(fake.steps)
    assert read[f"compile {HELP.name}"].keys() == {"/model"}
    assert (read[f"compile {MAIN.name}"]["/proof"], read["export"]["/proof"]) == (["Help"], ["Help", "Main"])
    log = json.loads(done.log_path.read_text())
    assert log["proof_modules"] == [{"module": row.module, "sha256": row.sha256} for row in parts]


def test_a_compiled_module_serves_other_proofs_and_statements_until_its_text_changes(
        lean: tuple[FakeLean, C.ProofChecker], tmp_path: Path) -> None:
    fake, checker = lean
    one = question(tmp_path)
    two = question(tmp_path, replace(FROZEN, source="def statement : Prop := True -- two"))
    assert checker.compile_module(one.model, (HELP,)).ok
    for asked in (one, two, one):
        done = checker.check(asked, THEOREM, (HELP, MAIN))
        assert done.evidence is not None and done.evidence.proposition_sha256 == asked.proposition.ref.sha256
    # ``Main`` imports the statement, so each statement needs its own.
    assert compiled(fake) == [HELP.name, MAIN.name, MAIN.name]
    assert [row.get("reused", False) for row in json.loads(done.log_path.read_text())["steps"]][:2] == [True, True]

    fake.compiled.clear()
    changed = replace(HELP, text=f"{HELP.text}-- changed\n")
    done = checker.check(one, THEOREM, (changed, MAIN))
    assert done.evidence is not None and fake.compiled == [changed.text, MAIN.text]
    assert done.evidence.modules[0].sha256 == changed.sha256 != HELP.sha256


def test_a_module_that_two_threads_need_is_compiled_once(lean: tuple[FakeLean, C.ProofChecker],
                                                         tmp_path: Path) -> None:
    fake, checker = lean
    asked, tool = question(tmp_path), checker.tool
    fake.compiling = lambda: time.sleep(0.05)
    with ThreadPoolExecutor(4) as pool:
        done = list(pool.map(lambda _: checker.check(asked, THEOREM, (HELP, MAIN)), range(4)))
    assert all(row.evidence is not None and row.evidence.checker == tool for row in done)
    assert compiled(fake) == [HELP.name, MAIN.name]


def test_an_error_names_the_module_it_is_in_and_is_not_remembered(lean: tuple[FakeLean, C.ProofChecker],
                                                                  tmp_path: Path) -> None:
    fake, checker = lean
    asked = question(tmp_path)
    fake.status, fake.printed = {f"compile {HELP.name}": "nonzero_exit"}, {f"compile {HELP.name}": "unknown name"}
    for done in (checker.compile_module(asked, (HELP, MAIN)), checker.check(asked, THEOREM, (HELP, MAIN))):
        assert (done.refusal, done.module, done.detail) == (Refusal.DOES_NOT_COMPILE, HELP.name, "unknown name")
    assert compiled(fake) == [HELP.name, HELP.name]
    fake.status = {}
    done = checker.compile_module(asked, (HELP, MAIN))
    assert (done.ok, done.module, done.detail) == (True, None, "")


def test_a_module_that_leaves_something_open_is_not_ready_for_others(lean: tuple[FakeLean, C.ProofChecker],
                                                                     tmp_path: Path) -> None:
    fake, checker = lean
    asked = question(tmp_path)
    fake.printed["axioms"] = json.dumps([MAIN.name, "Proof.holds", "sorryAx"])
    for _ in range(2):
        done = checker.compile_module(asked, (HELP, MAIN))
        assert (done.refusal, done.module) == (Refusal.AXIOM_NOT_ALLOWED, MAIN.name)
        assert "Proof.holds uses sorryAx" in done.detail
    fake.status["axioms"] = "nonzero_exit"
    assert checker.compile_module(asked, (HELP, MAIN)).refusal is Refusal.NOT_EXPORTED
    fake.status.clear()
    fake.printed["axioms"] = "text that a proof printed\n[1, 2, 3]\n[]"
    assert checker.compile_module(asked, (HELP, MAIN)).ok
    asked_before = [step for step, _ in fake.steps].count("axioms")
    assert checker.compile_module(asked, (HELP, MAIN)).ok
    assert [step for step, _ in fake.steps].count("axioms") == asked_before == 4


REFUSED_IMPORTS: Mapping[str, str] = {
    "after_comments": "/- /- a -/ import Model.t.parse -/ -- b\nimport Other\n",
    "all": "import all Model.t.parse\n",
    "itself": "import AppsecReviewProof.Main\n",
    "later_module": "import AppsecReviewProof.Later\n",
    "library_for_another_model": "import CxxProof\n",
    "lean": "import Lean\n",
    "module_keyword": "module\nimport Model.t.parse\n",
    "not_listed": "import AppsecReviewProof.Missing\n",
    "one_line": "import Model.t.parse import Other\n",
    "private": "private import Model.t.parse\n",
    "public": "public import Model.t.parse\n",
    "quoted": "import ?Model?.t.parse\n",
    "statement_of_another_question": "import Frozen.V2\n",
    "std": "import Std\n",
    "tab": "import\tOther\n",
}


@pytest.mark.parametrize("case", sorted(REFUSED_IMPORTS))
def test_a_module_may_import_only_what_is_listed_or_earlier(case: str, lean: tuple[FakeLean, C.ProofChecker],
                                                            tmp_path: Path) -> None:
    fake, checker = lean
    asked, first = question(tmp_path), ProofModule("AppsecReviewProof.Main", REFUSED_IMPORTS[case])
    # It is refused even if the module with the theorem doesn't use it.
    for modules in ((first,), (first, ProofModule("AppsecReviewProof.Later", "import Frozen.V1\n"))):
        done = checker.check(asked, THEOREM, modules)
        assert (done.evidence, done.refusal, done.module) == (None, Refusal.IMPORT_NOT_ALLOWED, first.name)
    assert compiled(fake) == []


@pytest.mark.parametrize("head", [
    "import Model.t.parse", "/- /- a -/ import Other -/\n-- import Other\nimport Frozen.V1",
    "import\n  Model.t.parse\ndef x := 0\n-- then\nimport Other", "/-- import Other -/"])
def test_a_plain_head_is_read_as_lean_reads_it(head: str, lean: tuple[FakeLean, C.ProofChecker],
                                               tmp_path: Path) -> None:
    fake, checker = lean
    main = replace(MAIN, text=f"{head}\n")
    assert checker.check(question(tmp_path), THEOREM, (main,)).evidence is not None
    assert fake.compiled == [main.text]


def test_a_module_for_every_statement_may_not_import_one(lean: tuple[FakeLean, C.ProofChecker],
                                                         tmp_path: Path) -> None:
    asked = question(tmp_path)
    done = lean[1].compile_module(asked.model, (HELP, MAIN))
    assert (done.refusal, done.module) == (Refusal.IMPORT_NOT_ALLOWED, MAIN.name)
    assert lean[1].compile_module(asked, (HELP, MAIN)).ok


@pytest.mark.parametrize("names", [(), ("Proof",), ("AppsecReviewProofs",), ("AppsecReviewProof.",),
                                   ("AppsecReviewProof.a/b",), ("AppsecReviewProof.?a?",), ("AppsecReviewProof.A\n",),
                                   ("AppsecReviewProof.A", "AppsecReviewProof.A")])
def test_proof_modules_need_different_names_under_their_own_root(names: tuple[str, ...],
                                                                 lean: tuple[FakeLean, C.ProofChecker],
                                                                 tmp_path: Path) -> None:
    modules = [ProofModule(name, "") for name in names]
    with pytest.raises(ValueError, match="different names"):
        lean[1].check(question(tmp_path), THEOREM, modules)
    with pytest.raises(ValueError, match="different names"):
        lean[1].compile_module(question(tmp_path), modules)


class FakeBuild:
    failed: Mapping[str, str] = {}
    compiled = 0

    def __init__(self, _: object, folder: Path) -> None:
        self.folder = folder

    def add(self, modules: Mapping[str, str]) -> None:
        assert modules == proof_library_modules()

    def compile(self, _: object) -> Mapping[str, str]:
        FakeBuild.compiled += 1
        return FakeBuild.failed


@pytest.fixture
def build(monkeypatch: pytest.MonkeyPatch) -> type[FakeBuild]:
    monkeypatch.setattr(C, "LeanBuild", FakeBuild)
    monkeypatch.setattr(FakeBuild, "failed", {})
    monkeypatch.setattr(FakeBuild, "compiled", 0)
    return FakeBuild


def test_the_lemma_library_is_part_of_a_proof_that_uses_it(lean: tuple[FakeLean, C.ProofChecker], tmp_path: Path,
                                                           build: type[FakeBuild]) -> None:
    fake, checker = lean
    asked = question(tmp_path, target=WITH_LIBRARY)
    done = checker.check(asked, THEOREM, (HELP, MAIN))
    assert done.evidence is not None and done.evidence.library_sha256 is None and build.compiled == 0
    assert all("/library" not in read for _, read in fake.steps)
    for _ in range(2):
        done = checker.check(asked, THEOREM, (replace(HELP, text="import CxxProof\n"), MAIN))
        assert done.evidence is not None and done.evidence.library_sha256 == proof_library_digest()
        assert "/library" in fake.steps[-3][1] and fake.steps[-3][0] == "export"
    assert build.compiled == 1
    problems = {digest: done.evidence.problems(asked.proposition.ref.sha256, checker.tool, digest)
                for digest in (None, proof_library_digest(), sha("newer"))}
    stale = ("the proof uses a lemma library that is not the current one",)
    assert problems == {None: stale, proof_library_digest(): (), sha("newer"): stale}


def test_a_lemma_library_that_does_not_compile_says_nothing_about_the_proof(
        lean: tuple[FakeLean, C.ProofChecker], tmp_path: Path, build: type[FakeBuild]) -> None:
    build.failed = {"CxxProof": "unknown name"}
    with pytest.raises(C.CheckerUnavailable, match="CxxProof of the lemma library does not compile: unknown name"):
        lean[1].check(question(tmp_path, target=WITH_LIBRARY), THEOREM, (replace(MAIN, text="import CxxProof\n"),))


def test_a_package_of_the_library_and_of_the_statement_is_read_from_one_folder(
        lean: tuple[FakeLean, C.ProofChecker], tmp_path: Path, build: type[FakeBuild],
        monkeypatch: pytest.MonkeyPatch) -> None:
    fake, checker = lean
    package = ("CxxModel", "CxxProof", "CxxProof.Helpers", "Helpers.both", "Helpers.newer")

    def add(self: FakeBuild, _: object) -> None:
        put(self.folder, *package)

    def put(folder: Path, *modules: str) -> None:
        for name in modules:
            path = folder.joinpath("out", *name.split(".")).with_suffix(".olean")
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"{name} in {folder.name}")

    monkeypatch.setattr(build, "add", add)
    asked = question(tmp_path, target=WITH_LIBRARY)
    model = replace(asked.model, folder=tmp_path / "model")
    asked, proof = replace(asked, model=model), replace(MAIN, text="import CxxProof\nimport Frozen.V1\n")
    put(model.folder, "CxxModel", "Model.t.parse", "Helpers.both")
    read: list[tuple[list[str], dict[str, str]]] = []

    def compiling(mounts: Sequence[Mount]) -> None:
        library = next(mount.source for mount in mounts if mount.target == "/library")
        read.append(([mount.target for mount in mounts],
                     {path.stem: path.read_text() for path in library.rglob("*.olean")}))

    fake.compiling_with = compiling
    assert checker.check(asked, THEOREM, (proof,)).evidence is not None
    # The library has everything the two share, so it is read as it was compiled.
    assert [order for order, _ in read] == [["/library", "/model", "/statement"]]
    assert read[0][1].keys() == {"CxxModel", "CxxProof", "Helpers", "both", "newer"}
    put(model.folder, "Helpers.older")
    assert checker.check(asked, THEOREM, (replace(proof, text=f"{proof.text}-- again\n"),)).evidence is not None
    assert read[1][0] == read[0][0] and read[1][1] == {**read[0][1], "older": "Helpers.older in model"}


def test_a_proof_imports_helpers_only_through_the_library_or_with_the_statement(
        lean: tuple[FakeLean, C.ProofChecker], tmp_path: Path, build: type[FakeBuild],
        monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(C, "proof_library_modules", lambda: {"CxxProof": "import Helpers.newer\n", "Helpers.newer": ""})
    monkeypatch.setattr(build, "add", lambda *_: None)
    asked = question(tmp_path, target=WITH_LIBRARY)
    for name, refusal in (("CxxProof", None), ("Helpers.newer", Refusal.IMPORT_NOT_ALLOWED)):
        done = lean[1].check(asked, THEOREM, (replace(MAIN, text=f"import {name}\n"),))
        assert done.refusal is refusal, name


def said(severity: str, data: str, line: int = 1, **more: str) -> str:
    return json.dumps({"severity": severity, "data": data, "fileName": "P.lean", "pos": {"line": line, "column": 2},
                       "caption": "", **more})


def test_what_repairs_a_proof_comes_first() -> None:
    lines = [said("warning", "unused variable"), said("information", "x : Nat"),
             said("warning", "declaration uses `sorry`", 3, kind="hasSorry"), "printed by the proof",
             said("error", "unsolved goals\n? False", 4), said("error", "unknown name", 5)]

    def told(*lines: str, stderr: str = "") -> str:
        return C._messages(LeanCommandOutcome(False, "nonzero_exit", 1, "\n".join(lines), stderr, None, None))

    sorry = "P.lean:3:2: warning: declaration uses `sorry`"
    assert told(*lines, stderr="excessive memory consumption\n") == "\n".join((
        "P.lean:4:2: error: unsolved goals\n? False", "P.lean:5:2: error: unknown name", sorry,
        "printed by the proof", "excessive memory consumption", "P.lean:1:2: information: x : Nat"))
    assert told(*lines[:4]).splitlines() == [
        sorry, "printed by the proof", "P.lean:1:2: information: x : Nat", "P.lean:1:2: warning: unused variable"]
    odd = ["[" * 100_000, "{}", '{"severity": 1, "data": []}']
    assert told(*odd) == "\n".join(odd)
