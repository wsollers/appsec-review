"""What the host decides about a proof. No test here starts Lean.

``tests/integration/lean_determination/test_checker_lean.py`` runs the same checker on real proofs.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from contextlib import nullcontext
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import subprocess
from typing import Any

import pytest

from appsec_review.container_runtime.catalog import load_catalog
from appsec_review.container_runtime.executor import CommandOutcome
from appsec_review.container_runtime.output_files import write_output
from appsec_review.lean.contracts import ALLOWED_STANDARD_AXIOMS
from appsec_review.lean.determination import checker as C
from appsec_review.lean.determination.dependencies import proposition_dependencies
from appsec_review.lean.determination.environment_export import Terms, name_of, read_export
from appsec_review.lean.determination.facts import FactStatement
from appsec_review.lean.determination.identity import Cost
from appsec_review.lean.determination.model import LeanModule, ModelManifest
from appsec_review.lean.determination.proposition import FrozenProposition, LeanStatement, StatementModule
from appsec_review.lean.determination.result import ProofPart, SatisfiabilityCheck
from appsec_review.lean.extract.library import LeanBuildError, support_digest
from appsec_review.lean.proof_library import proof_library_digest

from .examples import FACT, ROOT, Target, buffered, claim, freeze, function, sha
from .fake_lean import FROZEN, SOURCE, FakeLean, fake_checker, question
from .tiny_environment import MODEL, STATEMENT, THEOREM, Tiny, proved, reference, world


def examined(tiny: Tiny, *roots: str) -> tuple[bytes, tuple[str, ...]]:
    return C.examine(reference(), tiny.export(*(roots or (THEOREM,))), name_of(STATEMENT), name_of(THEOREM))


# The comparison with the frozen statement


def test_an_honest_proof_passes_with_its_axioms_listed() -> None:
    tiny = proved(None, "propext", "Quot.sound")
    rewritten, axioms = examined(tiny)
    assert axioms == ("Quot.sound", "propext")
    assert rewritten == tiny.export(THEOREM)


def test_the_kernels_get_only_what_was_compared() -> None:
    tiny = proved()
    tiny.add("axiom", "Unused", tiny.const("False"))
    rewritten, axioms = examined(tiny, THEOREM, "Unused")
    assert axioms == () and read_export(rewritten, Terms()).find(("Unused",)) is None


def _theorem(type_: Callable[[Tiny], int], **changes: Any) -> Tiny:
    tiny = world()
    tiny.add("def", "Same", tiny.prop, tiny.const(STATEMENT))
    tiny.add("thm", THEOREM, type_(tiny), tiny.const("True"), **changes)
    return tiny


def _other_kind(kind: str) -> Tiny:
    tiny = world()
    tiny.add(kind, THEOREM, tiny.const(STATEMENT), tiny.const("True"))
    return tiny


def _with_axiom(name: str) -> Tiny:
    tiny = world()
    tiny.add("axiom", "Extra", tiny.const(STATEMENT), name=tuple(name.split("/")))
    value = tiny.term("const", tuple(name.split("/")), ())
    tiny.add("thm", THEOREM, tiny.const(STATEMENT), value)
    return tiny


REFUSED: dict[str, tuple[Callable[[], Tiny], C.Refusal]] = {
    "axiom_as_theorem": (lambda: _other_kind("axiom"), C.Refusal.NOT_A_THEOREM),
    "axiom_named_like_standard": (lambda: _with_axiom("Classical.choice"), C.Refusal.AXIOM_NOT_ALLOWED),
    "definition_as_theorem": (lambda: _other_kind("def"), C.Refusal.NOT_A_THEOREM),
    "different_statement": (lambda: _theorem(lambda t: t.const("True")), C.Refusal.DIFFERENT_STATEMENT),
    "equal_by_definition": (lambda: _theorem(lambda t: t.const("Same")), C.Refusal.DIFFERENT_STATEMENT),
    "extra_axiom": (lambda: _with_axiom("Trust/me"), C.Refusal.AXIOM_NOT_ALLOWED),
    "extra_hypothesis": (lambda: _theorem(lambda t: t.term("forallE", t.const(STATEMENT), t.const(STATEMENT))),
                         C.Refusal.DIFFERENT_STATEMENT),
    "kernel_constant_swapped": (lambda: proved(world({"Nat.gcd": "False"}), "Nat.gcd"), C.Refusal.REDEFINED_CONSTANT),
    "model_redefined": (lambda: proved(world({MODEL: "False"})), C.Refusal.REDEFINED_CONSTANT),
    "native_axiom": (lambda: _with_axiom("Proof/holds/_native/ax"), C.Refusal.AXIOM_NOT_ALLOWED),
    "sorry": (lambda: _with_axiom("sorryAx"), C.Refusal.AXIOM_NOT_ALLOWED),
    "standard_axiom_restated": (lambda: proved(world({"propext": "False"}), "propext"), C.Refusal.REDEFINED_CONSTANT),
    "statement_redefined": (lambda: proved(world({STATEMENT: "True"})), C.Refusal.REDEFINED_CONSTANT),
    "statement_unfolded": (lambda: _theorem(lambda t: t.const(MODEL)), C.Refusal.DIFFERENT_STATEMENT),
    "universe_parameter": (lambda: _theorem(lambda t: t.const(STATEMENT), levelParams=(("u",),)),
                           C.Refusal.DIFFERENT_STATEMENT),
}


@pytest.mark.parametrize("case", sorted(REFUSED))
def test_examine_refuses(case: str) -> None:
    build, refusal = REFUSED[case]
    with pytest.raises(C.Refused) as caught:
        examined(build())
    assert caught.value.refusal is refusal


def test_examine_refuses_an_export_without_the_theorem_or_that_it_cannot_read() -> None:
    for exported, refusal in ((world().export(STATEMENT), C.Refusal.NOT_EXPORTED),
                              (b'{"accepted":true}\n', C.Refusal.MALFORMED_EXPORT)):
        with pytest.raises(C.Refused) as caught:
            C.examine(reference(), exported, name_of(STATEMENT), name_of(THEOREM))
        assert caught.value.refusal is refusal


@pytest.mark.parametrize("name", sorted(map(C.show, C.KERNEL_CONSTANTS)))
def test_the_statement_must_come_with_every_kernel_constant(name: str) -> None:
    """Otherwise a proof could bring its own version and nothing would notice."""
    others = [STATEMENT, *sorted(ALLOWED_STANDARD_AXIOMS), *(set(map(C.show, C.KERNEL_CONSTANTS)) - {name})]
    with pytest.raises(C.UnusableQuestion, match="used but not declared"):
        C.controls(world().export(*others), name_of(STATEMENT))


def test_controls_differ_by_one_false_theorem_of_the_statement() -> None:
    accepted, rejected = C.controls(reference(), name_of(STATEMENT))
    terms = Terms()
    honest, false = read_export(accepted, terms), read_export(rejected, terms)
    (extra,) = [row for row in false.declarations if row not in honest.declarations]
    assert len(false.declarations) == len(honest.declarations) + 1
    assert extra[0] == "thm" and terms.nodes[extra[1]["type"]] == ("const", name_of(STATEMENT), ())
    assert terms.nodes[extra[1]["value"]] == ("sort", 0)


@pytest.mark.parametrize("case", ["axiom", "not_a_proposition", "rests_on_axiom", "theorem", "universe_parameter"])
def test_a_statement_that_is_not_a_plain_proposition_is_unusable(case: str) -> None:
    tiny, name = world(), "Frozen.V2.statement"
    kind = {"axiom": "axiom", "theorem": "thm"}.get(case, "def")
    type_ = tiny.const("True") if case == "not_a_proposition" else tiny.prop
    if case == "rests_on_axiom":
        tiny.add("axiom", "Extra", tiny.prop)
    value = tiny.const("Extra" if case == "rests_on_axiom" else "True")
    tiny.add(kind, name, type_, value, levelParams=(("u",),) if case == "universe_parameter" else ())
    with pytest.raises(C.UnusableQuestion):
        C.controls(tiny.export(name, *ALLOWED_STANDARD_AXIOMS, *map(C.show, C.KERNEL_CONSTANTS)), name_of(name))


# Running the tools


@pytest.fixture
def lean(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[FakeLean, C.ProofChecker]:
    return fake_checker(tmp_path, monkeypatch)


def test_an_accepted_proof_gives_evidence_that_matches_its_log(lean: tuple[FakeLean, C.ProofChecker],
                                                               tmp_path: Path) -> None:
    fake, checker = lean
    tiny = proved(None, "propext")
    tiny.add("axiom", "Unused", tiny.prop)
    fake.exports[C.PROOF_MODULE] = tiny.export(THEOREM, "Unused")
    asked = question(tmp_path)
    done = checker.check(asked, THEOREM, SOURCE)
    evidence = done.evidence
    assert evidence is not None and done.refusal is None
    assert evidence.proposition_sha256 == asked.proposition.ref.sha256
    assert (evidence.theorem, evidence.modules, evidence.library_sha256) == (
        THEOREM, (ProofPart(C.PROOF_MODULE, sha(SOURCE)),), None)
    assert (evidence.axioms, evidence.checker) == (("propext",), checker.tool)
    assert done.log_sha256 == evidence.log_sha256 == hashlib.sha256(done.log_path.read_bytes()).hexdigest()
    log = json.loads(done.log_path.read_text())
    assert log["accepted"] is True and [step["step"] for step in log["steps"]] == [
        "compile", "export", "replay lean", "replay nanoda"]
    assert set(fake.replayed) == {tiny.export(THEOREM)}
    assert not list((tmp_path / "lean-proof-checks").glob("work-*"))


FAILURES = {
    "compile_error": ({"compile": "nonzero_exit"}, C.Refusal.DOES_NOT_COMPILE),
    "compile_memory": ({"compile": "oom"}, C.Refusal.LIMIT_REACHED),
    "compile_time": ({"compile": "timeout"}, C.Refusal.LIMIT_REACHED),
    "export_error": ({"export": "nonzero_exit"}, C.Refusal.NOT_EXPORTED),
    "export_time": ({"export": "timeout"}, C.Refusal.LIMIT_REACHED),
    "lean_kernel_time": ({"lean": "timeout"}, C.Refusal.LIMIT_REACHED),
    "only_lean_rejects": ({"lean": "nonzero_exit"}, C.Refusal.KERNELS_DISAGREE),
    "only_nanoda_rejects": ({"nanoda": "nonzero_exit"}, C.Refusal.KERNELS_DISAGREE),
    "both_kernels_reject": ({"lean": "nonzero_exit", "nanoda": "nonzero_exit"}, C.Refusal.KERNEL_REJECTED),
}


@pytest.mark.parametrize("case", sorted(FAILURES))
def test_a_failed_step_is_a_refusal(case: str, lean: tuple[FakeLean, C.ProofChecker], tmp_path: Path) -> None:
    fake, checker = lean
    fake.status, refusal = FAILURES[case]
    done = checker.check(question(tmp_path), THEOREM, SOURCE)
    assert (done.evidence, done.refusal) == (None, refusal)
    log = json.loads(done.log_path.read_text())
    assert (log["accepted"], log["refusal"]) == (False, refusal)


@pytest.mark.parametrize("step", ["compile", "export", "lean", "nanoda", "version"])
def test_a_tool_that_could_not_run_says_nothing_about_the_proof(step: str, lean: tuple[FakeLean, C.ProofChecker],
                                                                tmp_path: Path) -> None:
    fake, checker = lean
    fake.status = {step: "execution_error"}
    with pytest.raises(C.CheckerUnavailable):
        checker.check(question(tmp_path), THEOREM, SOURCE)
    assert not list((tmp_path / "lean-proof-checks").glob("work-*"))


def test_an_image_that_changes_during_a_check_is_an_error(lean: tuple[FakeLean, C.ProofChecker],
                                                          tmp_path: Path) -> None:
    fake, checker = lean
    fake.images["nanoda"] = "sha256:two"
    with pytest.raises(C.CheckerUnavailable, match="image changed"):
        checker.check(question(tmp_path), THEOREM, SOURCE)


def test_printed_text_never_decides(lean: tuple[FakeLean, C.ProofChecker], tmp_path: Path) -> None:
    fake, checker = lean
    fake.printed = dict.fromkeys(("compile", "export", "lean", "nanoda"), "error: the kernel rejected this proof")
    assert checker.check(question(tmp_path), THEOREM, SOURCE).evidence is not None
    fake.printed = dict.fromkeys(fake.printed, "'Proof.holds' does not depend on any axioms\n{\"accepted\": true}")
    fake.exports[C.PROOF_MODULE] = _with_axiom("sorryAx").export(THEOREM)
    assert checker.check(question(tmp_path), THEOREM, SOURCE).refusal is C.Refusal.AXIOM_NOT_ALLOWED


@pytest.mark.parametrize("theorem", ["", "--help", "a b", "x\ny"])
def test_a_theorem_name_that_is_not_a_name_never_reaches_a_command(theorem: str, lean: tuple[FakeLean, C.ProofChecker],
                                                                   tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        lean[1].check(question(tmp_path), theorem, SOURCE)


@pytest.mark.parametrize(("step", "status", "error"), [
    ("compile", "nonzero_exit", C.UnusableQuestion), ("lean", "nonzero_exit", C.UnusableQuestion),
    ("lean_control", "succeeded", C.CheckerUnavailable), ("lean_control", "timeout", C.CheckerUnavailable),
    ("nanoda", "nonzero_exit", C.UnusableQuestion), ("nanoda_control", "succeeded", C.CheckerUnavailable)])
def test_a_statement_is_ready_only_if_both_kernels_can_tell_true_from_false(
        step: str, status: str, error: type[Exception], lean: tuple[FakeLean, C.ProofChecker], tmp_path: Path) -> None:
    fake, checker = lean
    asked = question(tmp_path)
    assert checker.prepare(asked.model, asked.proposition).reference == reference()
    fake.status = {step: status}
    with pytest.raises(error):
        checker.prepare(asked.model, asked.proposition)


WORDS = (StatementModule("CxxObjects", "def held := 0"), StatementModule("Library.box", "import CxxObjects"))


@pytest.mark.parametrize(("failed", "error"), [
    ({}, None), ({"Library.box": "unknown identifier"}, C.UnusableQuestion), (LeanBuildError("no image"), C.CheckerUnavailable)])
def test_the_modules_of_a_statement_are_compiled_before_it_and_kept_with_the_model(
        failed: dict[str, str] | LeanBuildError, error: type[Exception] | None, lean: tuple[FakeLean, C.ProofChecker],
        monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fake, checker = lean
    asked, added = question(tmp_path), []

    class Build:
        def __init__(self, _: Any, folder: Path) -> None:
            assert (folder, fake.compiled) == (asked.model.folder, [])

        def add(self, modules: Mapping[str, str]) -> None:
            added.append(dict(modules))

        def compile(self, names: Sequence[str]) -> dict[str, str]:
            assert set(names) == {row.name for row in WORDS}
            if isinstance(failed, LeanBuildError):
                raise failed
            return failed

    monkeypatch.setattr(C, "LeanBuild", Build)
    proposition = replace(asked.proposition, statement=replace(asked.proposition.statement, modules=WORDS))
    with pytest.raises(error) if error else nullcontext():
        checker.prepare(asked.model, proposition)
    assert added == [{row.name: row.source for row in WORDS}] and bool(fake.compiled) == (error is None)


def test_a_statement_cannot_replace_a_module_that_an_earlier_one_was_compiled_with(
        lean: tuple[FakeLean, C.ProofChecker], monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    _, checker = lean
    asked, built = question(tmp_path), []

    class Build:
        def __init__(self, _: Any, folder: Path) -> None:
            built.append(folder)

        def add(self, _: Mapping[str, str]) -> None: ...

        def compile(self, _: Sequence[str]) -> dict[str, str]:
            return {}

    def prepare(folder: Path, *words: StatementModule) -> None:
        statement = replace(asked.proposition.statement, modules=words)
        checker.prepare(replace(asked.model, folder=folder), replace(asked.proposition, statement=statement))

    monkeypatch.setattr(C, "LeanBuild", Build)
    other = replace(WORDS[1], source="import CxxObjects\ndef more := 1")
    prepare(asked.model.folder, *WORDS)
    prepare(asked.model.folder, WORDS[0])
    with pytest.raises(C.UnusableQuestion, match="Library.box of the statement was compiled with another text"):
        prepare(asked.model.folder, WORDS[0], other)
    (tmp_path / "again").mkdir()
    prepare(tmp_path / "again", WORDS[0], other)
    assert built == [asked.model.folder, asked.model.folder, tmp_path / "again"]


def test_a_statement_about_no_function_needs_only_the_support_library(
        lean: tuple[FakeLean, C.ProofChecker], monkeypatch: pytest.MonkeyPatch) -> None:
    fake, checker = lean
    built: list[set[str]] = []

    class Build:
        def __init__(self, _: Any, folder: Path) -> None:
            self.add = dict

        def compile(self, names: Sequence[str]) -> dict[str, str]:
            built.append(set(names))
            return {}

    monkeypatch.setattr(C, "LeanBuild", Build)
    statement = replace(FROZEN, modules=WORDS)
    asked = checker.prepare_alone(statement)
    assert built == [{*C.support_modules(), "CxxObjects", "Library.box"}] and asked.reference == reference()
    done = checker.check(asked, THEOREM, SOURCE)

    def problems(stated: LeanStatement, support: str) -> tuple[str, ...]:
        assert done.evidence is not None, done.detail
        return done.evidence.problems(stated.sha256_with(support), checker.tool, proof_library_digest())

    assert problems(statement, support_digest()) == ()
    for changed in (problems(replace(statement, modules=()), support_digest()), problems(statement, sha("another"))):
        assert changed == ("the proof is not of the frozen statement",)
    fake.exports[C.PROOF_MODULE] = _with_axiom("sorryAx").export(THEOREM)
    assert checker.check(asked, THEOREM, SOURCE).refusal is C.Refusal.AXIOM_NOT_ALLOWED


def test_a_statement_about_a_function_is_never_checked_without_its_model(
        lean: tuple[FakeLean, C.ProofChecker], tmp_path: Path) -> None:
    fake, checker = lean
    with pytest.raises(C.UnusableQuestion, match="no model of them"):
        checker.prepare(C.CompiledModel(None, tmp_path), question(tmp_path).proposition)
    with pytest.raises(C.UnusableQuestion, match="under CxxModel, where Lean"):
        checker.prepare_alone(replace(FROZEN, module="CxxModel.V1"))
    assert not fake.compiled


@pytest.mark.parametrize("name", ["CxxModel.Other", "CxxProof.Other", "Frozen.Other", "Model.t.other", C.PROOF_MODULE])
def test_the_modules_of_a_statement_have_folders_of_their_own(name: str, tmp_path: Path) -> None:
    asked = question(tmp_path)
    statement = replace(asked.proposition.statement, modules=(StatementModule(name, "def x := 0"),))
    with pytest.raises(C.UnusableQuestion, match=f"under {name.split('.')[0]}, where Lean"):
        C._check_model(asked.model.manifest, replace(asked.proposition, statement=statement))


@pytest.mark.parametrize("repeats", ["", "import Model.t.parse\n"])
def test_only_the_declared_imports_come_before_the_first_command(
        repeats: str, lean: tuple[FakeLean, C.ProofChecker], tmp_path: Path) -> None:
    fake, checker = lean
    target = Target()
    checker.prepare(C.CompiledModel(target.manifest, tmp_path), freeze(target, claim(target), statement=LeanStatement(
        "Frozen.V1", "Frozen.V1.statement", ("Model.t.parse",), f"{repeats}import Other\ndef x := 0")))
    imports, _, rest = fake.compiled[0].partition("set_option")
    assert imports.split("\n") == ["import Model.t.parse", "", ""]
    assert "import Model.t.parse" not in rest and "import Other\ndef x := 0" in rest


# The model and the statement must belong together


def test_a_proposition_frozen_against_another_model_is_unusable() -> None:
    target = Target()
    C._check_model(target.manifest, freeze(target, claim(target)))
    changed = target.changed("two", function("read_u16", 1, "another body"))
    for manifest in (changed.manifest, replace(target, not_modeled=frozenset({"parse", "read_u16"})).manifest):
        with pytest.raises(C.UnusableQuestion, match="different models"):
            C._check_model(manifest, freeze(target, claim(target)))


@pytest.mark.parametrize("module", ["AppsecReviewProof.V1", "CxxModel.Frozen", "CxxProof.Frozen", "Model.Frozen"])
def test_a_statement_module_that_hides_another_package_is_unusable(module: str) -> None:
    target = Target()
    asked = freeze(target, claim(target), statement=LeanStatement(
        module, f"{module}.statement", ("Model.t.parse",), "def statement : Prop := True"))
    with pytest.raises(C.UnusableQuestion, match="another package"):
        C._check_model(target.manifest, asked)


def both_versions(target: Target) -> FrozenProposition:
    """A statement about ``parse`` and ``again``, which calls ``helper``."""
    row, versions = claim(target), ("again",)
    return freeze(target, row, other_versions=versions, statement=FROZEN,
                  model_functions=("again", "helper", "parse", "read_u16"),
                  depends_on=proposition_dependencies(row, "parse", target.contract, target.manifest, target.graph,
                                                      versions))


def test_the_models_of_every_compiled_version_must_be_the_ones_it_was_frozen_with() -> None:
    target = replace(Target(scope=("parse", "read_u16", "again", "helper")), functions=(
        *Target().functions, function("again", 11, "again", ("helper",)), function("helper", 1, "helper")))
    asked = both_versions(target)
    assert [row.function_id for row in C._check_model(target.manifest, asked)] == ["parse", "again"]
    for other in (target.changed("two", function("helper", 1, "another body")),
                  target.changed("two", removed=("again",), scope=("parse", "read_u16", "helper")),
                  replace(target, not_modeled=frozenset({"again", "helper"}))):
        with pytest.raises(C.UnusableQuestion):
            C._check_model(other.manifest, asked)
    unlisted = replace(asked, model_functions=("again", "parse", "read_u16"))
    alone = replace(asked, other_versions=(), model_functions=("parse", "read_u16"))
    for wrong in (unlisted, alone):
        with pytest.raises(C.UnusableQuestion, match="different models"):
            C._check_model(target.manifest, wrong)


def test_a_statement_must_rest_on_the_model_of_every_function_it_is_about(
        lean: tuple[FakeLean, C.ProofChecker], tmp_path: Path) -> None:
    fake, checker = lean
    target = replace(Target(scope=("parse", "read_u16", "again", "helper")), functions=(
        *Target().functions, function("again", 11, "again", ("helper",)), function("helper", 1, "helper")))
    model = C.CompiledModel(target.manifest, tmp_path)
    again, roots = "Model.t.again.run", (STATEMENT, *sorted(ALLOWED_STANDARD_AXIOMS), *map(C.show, C.KERNEL_CONSTANTS))
    called = world({MODEL: again}, first=(again,))  # ``parse`` calls it, and the statement leaves it out.
    for export in (reference(), called.export(*roots)):
        fake.exports["Frozen.V1"] = export
        with pytest.raises(C.UnusableQuestion, match=f"says nothing about {again}"):
            checker.prepare(model, both_versions(target))
    fake.exports["Frozen.V1"] = world({MODEL: again}, first=(again,), uses=(again,)).export(*roots)
    assert checker.prepare(model, both_versions(target)).reference == fake.exports["Frozen.V1"]


# Facts about objects


def fact(target: Target, function_id: str = "parse", name: str = "buffer-count") -> FactStatement:
    (row,) = [row for row in target.fact_statements if (row.fact, row.function_id) == (name, function_id)]
    return replace(row, statement=FROZEN)


def allowed(statement: FactStatement) -> SatisfiabilityCheck:
    return SatisfiabilityCheck(statement.ref.sha256, True, False, (), sha("satisfiable"))


def test_a_proof_of_a_fact_gives_a_record_that_counts_for_that_statement_only(
        lean: tuple[FakeLean, C.ProofChecker], tmp_path: Path) -> None:
    checker = lean[1]
    size = replace(FACT, assumption_id="buffer-size", statement="A buffer holds at most four packets.")
    target = buffered()
    target = replace(target, facts=(*target.facts, size))
    asked = fact(target)
    done = checker.check(checker.prepare(C.CompiledModel(target.manifest, tmp_path), asked), THEOREM, SOURCE)
    assert done.evidence is not None and done.evidence.proposition_sha256 == asked.ref.sha256
    record = checker.fact_proof(asked, done, allowed(asked), sha("settings"), Cost(wall_ms=1))
    assert (record.statement, record.fact, record.function_id) == (asked.ref, "buffer-count", "parse")
    assert (record.proof, record.problem(checker.tool)) == (done.evidence, None)
    # All of these have the same Lean statement, so nothing but the frozen document tells them apart.
    for other in (fact(target, "buffer_add"), fact(target, name="buffer-size"), replace(asked, reading=("Other.",))):
        with pytest.raises(ValueError, match="not of the frozen statement"):
            checker.fact_proof(other, done, allowed(other), sha("settings"), Cost())
        with pytest.raises(ValueError, match="another statement"):
            checker.fact_proof(asked, done, allowed(other), sha("settings"), Cost())
    checker._tool = replace(checker.tool, sha256=sha("another checker"))
    with pytest.raises(ValueError, match="different checker"):
        checker.fact_proof(asked, done, allowed(asked), sha("settings"), Cost())


def test_a_refused_proof_of_a_fact_is_recorded_as_no_proof(lean: tuple[FakeLean, C.ProofChecker],
                                                           tmp_path: Path) -> None:
    fake, checker = lean
    target, asked = buffered(), fact(buffered())
    fake.status, fake.printed = {"compile": "nonzero_exit"}, {"compile": "\x1b[31merror\x1b[0m: \u202ewrong\x00"}
    done = checker.check(C.Question(asked, C.CompiledModel(target.manifest, tmp_path), tmp_path, reference()),
                         THEOREM, SOURCE)
    record = checker.fact_proof(asked, done, None, sha("settings"), Cost())
    assert record.proof is None and record.detail == "does_not_compile: ?[31merror?[0m: ?wrong?"
    assert record.problem(checker.tool) == f"no proof was found: {record.detail}"


def test_a_fact_stated_about_another_function_or_model_is_unusable(lean: tuple[FakeLean, C.ProofChecker],
                                                                   tmp_path: Path) -> None:
    checker, target = lean[1], buffered()
    with pytest.raises(C.UnusableQuestion, match="says nothing about Model.t.buffer_add.run"):
        checker.prepare(C.CompiledModel(target.manifest, tmp_path), fact(target, "buffer_add"))
    changed = target.changed("two", function("read_u16", 1, "another body"))
    renamed = replace(fact(target), function_id="read_u16")
    for manifest, asked in ((changed.manifest, fact(target)), (target.manifest, renamed)):
        with pytest.raises(C.UnusableQuestion, match="different models"):
            checker.prepare(C.CompiledModel(manifest, tmp_path), asked)


def _manifest(text: str, digest: str | None = None) -> ModelManifest:
    return replace(Target().manifest, modules=(
        LeanModule("Model.Packet", "Model/Packet.lean", digest or sha(text)),))


@pytest.mark.parametrize(("case", "message"), [
    ("another_file", "does not match the manifest"), ("missing_file", "cannot be read"),
    ("other_support_library", "imports CxxModel.Core, which the manifest does not list or name")])
def test_only_the_listed_model_files_are_compiled(case: str, message: str, lean: tuple[FakeLean, C.ProofChecker],
                                                  tmp_path: Path) -> None:
    text = "import CxxModel.Core\n" if case == "other_support_library" else "def Model.x := 0\n"
    (tmp_path / "Model").mkdir()
    if case != "missing_file":
        (tmp_path / "Model" / "Packet.lean").write_text(text)
    with pytest.raises(C.UnusableQuestion, match=message):
        lean[1].compile_model(_manifest(text, sha("other") if case == "another_file" else None), tmp_path)


# What a hostile container leaves behind


@pytest.mark.parametrize("case", ["directory", "link", "missing", "pipe", "too_large"])
def test_an_export_that_is_not_a_plain_file_is_refused(case: str, tmp_path: Path,
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    path, real = tmp_path / "environment.nd", tmp_path / "real"
    real.write_bytes(b"12345")
    monkeypatch.setattr(C, "EXPORT_LIMIT_BYTES", 5)
    assert C._read_output(real) == b"12345"
    {"directory": path.mkdir, "link": lambda: path.symlink_to(real), "missing": lambda: None,
     "pipe": lambda: os.mkfifo(path), "too_large": lambda: path.write_bytes(b"123456")}[case]()
    with pytest.raises(C.ExportError):
        C._read_output(path)


def _executor(root: Path, monkeypatch: pytest.MonkeyPatch,
              container: Callable[[], CommandOutcome]) -> tuple[C._GuardedExecutor, list[Sequence[str]]]:
    calls: list[Sequence[str]] = []

    def run(argv: Sequence[str], timeout: int, **_: Any) -> CommandOutcome:
        calls.append(argv)
        return container() if argv[1] == "run" else CommandOutcome(0, b"", b"")

    monkeypatch.setattr(C, "_default_runner", run)
    executor = C._GuardedExecutor(load_catalog(ROOT), root)
    executor._scratch = root / "scratch"
    executor._scratch.mkdir()
    return executor, calls


ARGV = ("docker", "run", "--name", "lean-1", "image")


@pytest.mark.parametrize("raw", ["link", "no_permissions"])
def test_the_host_can_write_whatever_a_container_did_to_its_folder(raw: str, tmp_path: Path,
                                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    victim, scratch = tmp_path / "victim", tmp_path / "scratch"
    victim.mkdir()

    def container() -> CommandOutcome:
        if raw == "link":
            (scratch / "raw").symlink_to(victim)
        else:
            (scratch / "raw").mkdir(mode=0)
        scratch.chmod(0)
        return CommandOutcome(0, b"", b"")

    executor, calls = _executor(tmp_path, monkeypatch, container)
    executor._run(ARGV, 60)
    assert calls == [ARGV]
    write_output(scratch, "raw/stdout.bin", b"captured")
    assert (scratch / "raw" / "stdout.bin").read_bytes() == b"captured" and not list(victim.iterdir())
    for left in scratch.glob("left-*"):
        if not left.is_symlink():
            left.chmod(0o700)  # or the next run could not delete this folder


@pytest.mark.parametrize("case", ["error", "timeout"])
def test_a_container_that_did_not_finish_is_killed_before_its_folder_is_read(
        case: str, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def container() -> CommandOutcome:
        if case == "error":
            raise subprocess.TimeoutExpired("docker", 60)
        return CommandOutcome(None, b"", b"", timed_out=True)

    executor, calls = _executor(tmp_path, monkeypatch, container)
    try:
        executor._run(ARGV, 60)
    except subprocess.TimeoutExpired:
        assert case == "error"
    assert calls == [ARGV, ("docker", "kill", "lean-1")]
