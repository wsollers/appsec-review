"""Decide whether a Lean proof establishes a frozen statement: a claim's, or that of a fact about an object.

Compiling a proof runs whatever code its author put in it, so nothing that happens then counts as
evidence: not an exit code, not printed text, not the compiled file. Evidence comes from three later
steps, none of which runs the proof's code.

1. The compiled environment is exported. The host reads the export, requires the theorem's type to be
   the frozen constant itself, and requires every constant the frozen statement also rests on to be
   identical to the one compiled before the proof existed.
2. The host lists the axioms the theorem rests on.
3. The host writes out what it read, and two independent kernels check that file from nothing.

What this establishes is narrow: the frozen constant is provable from the model and the standard
axioms. Whether the statement says what the claim says, and whether the model matches the native
code, are other checks. No step waits for or asks a person.
"""
from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, replace
from enum import StrEnum
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import threading
from typing import Any
import uuid

from appsec_review.container_runtime.catalog import ContainerCatalog
from appsec_review.container_runtime.executor import (
    CommandOutcome,
    ContainerExecutor,
    ExecutionRequest,
    ExecutionResult,
    Mount,
    _default_runner,
    _docker_run_name,
)
from appsec_review.storage.atomic import atomic_bytes, canonical_json, canonical_json_sha256

from .. import runner as lean_runner
from ..contracts import ALLOWED_STANDARD_AXIOMS, LEAN_TOOL_ID
from ..extract import library as lean_library
from ..extract.library import COMMAND_SECONDS, LeanBuild, LeanBuildError, lean_lock, support_digest, support_modules
from ..left_files import UnusableFile, read_left_file
from ..runner import LeanCommandOutcome, LeanContainerRunner
from . import environment_export
from ._fields import Fields, plain
from .environment_export import Declaration, ExportError, Name, Terms, declared, name_of, read_export, show
from .facts import FactProof, FactStatement
from .identity import Cost, Tool
from .model import ModelFunction, ModelManifest
from .proposition import FrozenProposition, LeanStatement
from .result import ProofEvidence, SatisfiabilityCheck
from .vocabulary import DependencyKind

#: The proof is compiled under this name, whatever its author calls it.
PROOF_MODULE = "AppsecReviewProof"
#: Largest export the host reads, and largest file a container may write.
EXPORT_LIMIT_BYTES = 64 * 2**20
FILE_LIMIT_BYTES = 256 * 2**20
DETAIL_CHARACTERS = 4000

#: First on the search path, so no other folder can stand in for a toolchain module.
TOOLCHAIN = "/opt/lean/lib/lean"
EXPORT_FILE = "environment.nd"
KERNELS: Mapping[str, tuple[str, ...]] = {
    "lean": ("/opt/lean/bin/leanchecker.real", "--from-export", f"/target/{EXPORT_FILE}"),
    "nanoda": ("/opt/lean/bin/nanoda_bin", "/target/nanoda.json"),
}
NANODA_SETTINGS = {
    "export_file_path": f"/target/{EXPORT_FILE}", "use_stdin": False, "num_threads": 2,
    "permitted_axioms": sorted(ALLOWED_STANDARD_AXIOMS), "unpermitted_axiom_hard_error": True,
    "nat_extension": True, "string_extension": True,
}

#: Constants a kernel computes with by name instead of by definition, from the 4.37.1 kernel sources. A
#: proof that carried its own version of one would be checked against the kernel's idea of it, so the
#: originals are pinned.
KERNEL_CONSTANTS = tuple(sorted(name_of(name) for name in (
    *(f"Nat.{name}" for name in ("zero", "succ", "add", "sub", "mul", "pow", "mod", "div", "beq", "ble", "gcd",
                                 "land", "lor", "xor", "shiftLeft", "shiftRight", "log2")),
    "Nat", "Bool", "Bool.true", "Bool.false", "Char", "Char.ofNat", "String", "String.ofList", "List", "List.nil",
    "List.cons", "Eq", "Eq.refl", "Quot", "Quot.mk", "Quot.lift", "Quot.ind", "eagerReduce",
)))


class CheckerUnavailable(RuntimeError):
    """The checker could not run. This says nothing about any proof."""


class UnusableQuestion(ValueError):
    """The model or the statement cannot be used, so no proof of it could count."""


class Refusal(StrEnum):
    DOES_NOT_COMPILE = "does_not_compile"
    LIMIT_REACHED = "limit_reached"
    NOT_EXPORTED = "not_exported"
    MALFORMED_EXPORT = "malformed_export"
    NOT_A_THEOREM = "not_a_theorem"
    DIFFERENT_STATEMENT = "different_statement"
    REDEFINED_CONSTANT = "redefined_constant"
    AXIOM_NOT_ALLOWED = "axiom_not_allowed"
    KERNEL_REJECTED = "kernel_rejected"
    KERNELS_DISAGREE = "kernels_disagree"


class Refused(Exception):
    def __init__(self, refusal: Refusal, detail: str) -> None:
        super().__init__(f"{refusal}: {detail}")
        # A proof can print anything, and a record holds only plain text.
        self.refusal, self.detail = refusal, "".join(
            char if char.isprintable() or char in "\n\t" else "?" for char in detail[:DETAIL_CHARACTERS])


@dataclass(frozen=True, slots=True)
class CompiledModel:
    """``folder/out`` holds the compiled modules."""

    manifest: ModelManifest
    folder: Path


@dataclass(frozen=True, slots=True)
class Question:
    """A frozen statement compiled on its own, before any proof of it was looked at."""

    proposition: FrozenProposition | FactStatement
    model: CompiledModel
    folder: Path
    reference: bytes


@dataclass(frozen=True, slots=True)
class _Work:
    """The folders and the record of one check. The folders are removed when it ends."""

    root: Path
    steps: list[dict[str, Any]]

    def folder(self, name: str) -> Path:
        return _new_folder(self.root, name)


@dataclass(frozen=True, slots=True)
class ProofCheck:
    """``evidence`` is present exactly when the proof was accepted.

    ``detail`` may quote what the proof printed. It is there to help repair a proof and decides
    nothing.
    """

    evidence: ProofEvidence | None
    refusal: Refusal | None
    detail: str
    log_path: Path
    log_sha256: str


class _GuardedExecutor(ContainerExecutor):
    """Runs containers whose code may be hostile.

    The executor saves a container's output in ``raw`` inside its scratch folder. A proof that takes
    the permissions away from either folder would stop the host from writing, and would be reported as
    a broken checker instead of being refused. So once the container has stopped, the scratch folder is
    made writable again and whatever is called ``raw`` is moved aside.
    """

    def __init__(self, catalog: ContainerCatalog, run_root: Path) -> None:
        super().__init__(catalog, run_root, runner=self._run)
        self._scratch: Path | None = None

    def execute(self, request: ExecutionRequest) -> ExecutionResult:
        self._scratch = request.scratch_root.resolve()
        return super().execute(replace(request, file_size_limit_bytes=FILE_LIMIT_BYTES))

    def _run(self, argv: Sequence[str], timeout: int) -> CommandOutcome:
        container = _docker_run_name(argv)
        if container is None:
            return _default_runner(argv, timeout)
        stopped = False
        try:
            outcome = _default_runner(argv, timeout, output_bytes=self.catalog.tool(LEAN_TOOL_ID).output_bytes,
                                      cgroup_root=self.cgroup_root, docker_socket=self.docker_socket)
            stopped = not outcome.timed_out
        finally:
            if not stopped:
                _default_runner(("docker", "kill", container), 60)
            assert self._scratch is not None
            self._scratch.chmod(0o700)
            if os.path.lexists(self._scratch / "raw"):
                os.rename(self._scratch / "raw", self._scratch / f"left-{uuid.uuid4().hex}")
        return outcome


def examine(reference: bytes, exported: bytes, statement: Name, theorem: Name) -> tuple[bytes, tuple[str, ...]]:
    """The environment for the kernels to check, and its axioms. Raises ``Refused``.

    ``reference`` was exported before the proof existed. ``exported`` is untrusted. A returned
    environment says what a refutation needs, but is not yet known to be correct.
    """
    terms = Terms()
    trusted = read_export(reference, terms)
    try:
        environment = read_export(exported, terms)
        found = environment.find(theorem)
        if found is None:
            raise Refused(Refusal.NOT_EXPORTED, f"the compiled proof has no constant {show(theorem)}")
        kind, body = found
        if kind != "thm":
            raise Refused(Refusal.NOT_A_THEOREM, f"{show(theorem)} is not a theorem but: {kind}")
        if body["levelParams"] or terms.nodes[body["type"]] != ("const", statement, ()):
            raise Refused(Refusal.DIFFERENT_STATEMENT, f"the type of {show(theorem)} is not {show(statement)}")
        declarations, _ = environment.closure([theorem])
        rewritten = environment.write([theorem])
    except ExportError as error:
        raise Refused(Refusal.MALFORMED_EXPORT, str(error)) from error
    for declaration in declarations:
        for name in declared(declaration):
            if trusted.find(name) not in (None, declaration):
                raise Refused(Refusal.REDEFINED_CONSTANT,
                              f"{show(name)} is not the constant the statement was frozen with")
    return rewritten, _axioms(declarations)


def _axioms(declarations: Sequence[Declaration]) -> tuple[str, ...]:
    """The axioms among these declarations. Raises ``Refused`` unless all are standard."""
    axioms = tuple(sorted(show(name) for row in declarations if row[0] == "axiom" for name in declared(row)))
    extra = sorted(set(axioms) - ALLOWED_STANDARD_AXIOMS)
    if extra:
        raise Refused(Refusal.AXIOM_NOT_ALLOWED, f"rests on {', '.join(extra)}")
    return axioms


def controls(reference: bytes, statement: Name, about: Sequence[Name] = ()) -> tuple[bytes, bytes]:
    """The reference environment, which kernels must accept, and one with a false proof, which they must not.

    Raises ``UnusableQuestion`` unless the reference holds the frozen statement as a plain
    proposition that rests on nothing but the standard axioms, and that uses every constant in
    ``about`` itself, not only through another one of them.
    """
    terms = Terms()
    roots = [statement, *(name_of(name) for name in sorted(ALLOWED_STANDARD_AXIOMS)), *KERNEL_CONSTANTS]
    try:
        environment = read_export(reference, terms)
        _axioms(environment.closure(roots)[0])
        accepted = environment.write(roots)
        used = {name for row in environment.closure([statement], about)[0] for name in declared(row)}
    except (ExportError, Refused) as error:
        raise UnusableQuestion(f"the compiled statement cannot be used: {error}") from error
    kind, body = environment.find(statement) or ("", {})
    if kind != "def" or body["levelParams"] or terms.nodes[body["type"]] != ("sort", 0):
        raise UnusableQuestion(f"{show(statement)} is not a definition of type Prop")
    absent = [show(name) for name in about if name not in used]
    if absent:
        raise UnusableQuestion(f"the statement says nothing about {', '.join(absent)}")
    # ``Prop`` is never a proof of a proposition, so this theorem is wrong whatever the statement is.
    false = (f"{PROOF_MODULE}Control",)
    environment.declare(("thm", {"name": false, "levelParams": (), "type": terms.number(("const", statement, ())),
                                 "value": terms.number(("sort", 0)), "all": (false,)}))
    return accepted, environment.write([*roots, false])


class ProofChecker:
    """Checks proofs in the pinned Lean image, one container at a time.

    Compile a model once, prepare each frozen proposition once, then check any number of proofs.
    """

    def __init__(self, repository_root: Path, run_root: Path,
                 resolved_config: Mapping[str, Any] | None = None) -> None:
        self._runner = LeanContainerRunner(repository_root=repository_root, run_root=run_root,
                                           resolved_config=resolved_config, executor_factory=_GuardedExecutor)
        self._work = self._runner.run_root / "lean-proof-checks"
        self._image: str | None = None
        self._tool: Tool | None = None
        self._adding = threading.Lock()

    @property
    def tool(self) -> Tool:
        """This checker: its code, its settings and the exact image it runs."""
        if self._tool is None:
            with self._begin() as work:
                outcome = self._run(work, "version", ("/opt/lean/bin/lean", "--version"), work.folder("version"))
            if not outcome.ok:
                raise CheckerUnavailable(f"Lean did not report its version: {outcome.error_detail}")
            modules = (__file__, environment_export.__file__, lean_runner.__file__, lean_library.__file__)
            self._tool = Tool("lean-proof-checker", outcome.stdout.strip()[:200], canonical_json_sha256({
                "code": {Path(path).name: _sha256(Path(path).read_bytes()) for path in modules},
                "image": self._image, "flags": self._limits, "seconds": COMMAND_SECONDS,
                "memory": [self._runner.memory, self._runner.memory_swap], "kernels": plain(KERNELS),
                "axioms": sorted(ALLOWED_STANDARD_AXIOMS),
            }))
        return self._tool

    def compile_model(self, manifest: ModelManifest, package: Path) -> CompiledModel:
        """Compile the modules the manifest lists, from files that match its digests, and the support library
        when it is the one the manifest names."""
        support = _support(manifest)
        texts = {}
        for row in manifest.modules:
            try:
                data = (package / row.path).read_bytes()
                texts[row.module] = data.decode()
            except (OSError, UnicodeDecodeError) as error:
                raise UnusableQuestion(f"model module {row.module} cannot be read: {error}") from error
            if _sha256(data) != row.sha256:
                raise UnusableQuestion(f"model module {row.module} does not match the manifest")
        build = LeanBuild(self._runner, _new_folder(self._work, "model"))
        build.add(texts)
        for module in texts:
            unknown = sorted(set(build.imports(module)) - texts.keys() - support)
            if unknown:
                raise UnusableQuestion(f"model module {module} imports {unknown[0]}, which the manifest does not list "
                                       "or name as its support library")
        try:
            failed = build.compile({*texts, *support})
        except LeanBuildError as error:
            raise CheckerUnavailable(str(error)) from error
        if failed:
            module, message = sorted(failed.items())[0]
            raise UnusableQuestion(f"model module {module} does not compile: {message[:DETAIL_CHARACTERS]}")
        return CompiledModel(manifest, build.folder)

    def prepare(self, model: CompiledModel, proposition: FrozenProposition | FactStatement) -> Question:
        """Compile the frozen statement and confirm that both kernels can tell a proof of it from a fake."""
        about = [name_of(str(row.model_symbol)) for row in _check_model(model.manifest, proposition)]
        statement = proposition.statement
        self._compile_own_modules(model, statement)
        question = Question(proposition, model, _new_folder(self._work, "statement"), b"")
        # A rendered source repeats its imports. A command after them ends them, so it cannot add others.
        header = "".join(f"import {module}\n" for module in statement.imports)
        text = f"{header}\nset_option autoImplicit false\n\n{statement.source.removeprefix(header)}\n"
        names = [statement.constant, *sorted(ALLOWED_STANDARD_AXIOMS), *map(show, KERNEL_CONSTANTS)]
        with self._begin() as work:
            outcome = self._compile(work, question.folder, statement.module, text, _mounts(question)[:1])
            if not outcome.ok:
                raise UnusableQuestion(f"the statement does not compile ({outcome.status}): {_printed(outcome)}")
            try:
                reference = self._export(work, statement.module, names, _mounts(question))
            except (Refused, ExportError) as error:
                raise UnusableQuestion(f"the statement cannot be exported: {error}") from error
            accepted, rejected = controls(reference, name_of(statement.constant), about)
            good, bad = self._replay(work, accepted), self._replay(work, rejected)
        if set(good.values()) != {"succeeded"}:
            raise UnusableQuestion(f"the kernels do not accept the statement itself: {good}")
        if set(bad.values()) != {"nonzero_exit"}:
            raise CheckerUnavailable(f"a kernel did not reject a false proof: {bad}")
        atomic_bytes(_new_folder(self._work, "record") / "prepare.json", canonical_json({
            "proposition": plain(proposition.ref), "model": plain(model.manifest.ref),
            "reference_sha256": _sha256(reference), "steps": work.steps}))
        return replace(question, reference=reference)

    def _compile_own_modules(self, model: CompiledModel, statement: LeanStatement) -> None:
        """They stay with the model for the next statement that needs them. Proofs can only read that folder."""
        if not statement.modules:
            return
        try:
            with self._adding:
                build = LeanBuild(self._runner, model.folder)
                build.add({row.name: row.source for row in statement.modules})
                failed = build.compile(row.name for row in statement.modules)
        except LeanBuildError as error:
            raise CheckerUnavailable(str(error)) from error
        if failed:
            module, message = sorted(failed.items())[0]
            raise UnusableQuestion(f"module {module} of the statement does not compile: {message[:DETAIL_CHARACTERS]}")

    def check(self, question: Question, theorem: str, proof_source: str) -> ProofCheck:
        """Whether ``theorem`` in ``proof_source`` proves the question's frozen statement."""
        Fields({"theorem": theorem}, "proof").lean_name("theorem")
        source_sha256, tool = _sha256(proof_source.encode()), self.tool
        log: dict[str, Any] = {
            "proposition": plain(question.proposition.ref), "model": plain(question.model.manifest.ref),
            "modules": plain(question.model.manifest.modules), "theorem": theorem,
            "proof_source_sha256": source_sha256, "checker": plain(tool), "image": self._image,
            "reference_sha256": _sha256(question.reference),
        }
        axioms, refused = (), None
        with self._begin() as work:
            folder = work.folder("proof")
            try:
                outcome = self._compile(work, folder, PROOF_MODULE, proof_source, _mounts(question))
                if not outcome.ok:
                    raise Refused(_limit(outcome) or Refusal.DOES_NOT_COMPILE, _printed(outcome))
                exported = self._export(work, PROOF_MODULE, [theorem],
                                        [*_mounts(question), Mount(folder, "/proof")])
                log["export_sha256"] = _sha256(exported)
                rewritten, axioms = examine(question.reference, exported,
                                            name_of(question.proposition.statement.constant), name_of(theorem))
                log |= {"environment_sha256": _sha256(rewritten), "axioms": axioms}
                _judge(self._replay(work, rewritten))
            except Refused as error:
                refused = error
            except ExportError as error:
                refused = Refused(Refusal.MALFORMED_EXPORT, str(error))
        log |= {"steps": work.steps, "accepted": refused is None, "refusal": refused and refused.refusal,
                "detail": refused and refused.detail}
        data, path = canonical_json(plain(log)), _new_folder(self._work, "record") / "check.json"
        atomic_bytes(path, data)
        if refused is not None:
            return ProofCheck(None, refused.refusal, refused.detail, path, _sha256(data))
        evidence = ProofEvidence(question.proposition.ref.sha256, theorem, source_sha256, True, True, axioms, tool,
                                 _sha256(data))
        return ProofCheck(evidence, None, "", path, _sha256(data))

    def fact_proof(self, statement: FactStatement, done: ProofCheck, satisfiability: SatisfiabilityCheck | None,
                   settings_sha256: str, cost: Cost) -> FactProof:
        """The record of a finished attempt on ``statement``, whether ``done`` accepted a proof or refused one.

        Raises ``ValueError`` when the evidence is about another function, another fact or another
        version of the statement, or comes from another checker. Whether some input is allowed is not
        a question for this checker, so ``satisfiability`` is only passed on.
        """
        problems = done.evidence.problems(statement.ref.sha256, self.tool) if done.evidence is not None else ()
        if problems:
            raise ValueError(f"no proof of {statement.statement_id}: {'; '.join(problems)}")
        detail = "Proved." if done.evidence is not None else f"{done.refusal}: {done.detail}"
        record = FactProof(statement.ref, statement.fact, statement.function_id, satisfiability, done.evidence, detail,
                           False, settings_sha256, cost)
        return FactProof.from_mapping(record.to_dict())

    @property
    def _limits(self) -> tuple[str, ...]:
        # Warnings are not errors here: only the environment decides, and a linter's opinion is not a reason
        # to lose a proof.
        return ("-M", str(self._runner.lean_memory_mb), "-T", str(self._runner.lean_max_heartbeats))

    @contextmanager
    def _begin(self) -> Iterator[_Work]:
        root = _new_folder(self._work, "work")
        try:
            yield _Work(root, [])
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def _run(self, work: _Work, step: str, argv: Sequence[str], scratch: Path, *, target: Path | None = None,
             mounts: Sequence[Mount] = ()) -> LeanCommandOutcome:
        # Folders are mounted whole: a compiled ``out`` could itself be a link to somewhere else.
        path = ":".join((TOOLCHAIN, *(f"{mount.target}/out" for mount in mounts)))
        with lean_lock():
            outcome = self._runner.execute(
                ("/usr/bin/timeout", "-k", "5", str(COMMAND_SECONDS), *argv),
                target_mount_dir=target or work.folder("empty"), scratch_dir=scratch, extra_mounts=mounts,
                environment={"LEAN_PATH": path, "LEAN_ABORT_ON_PANIC": "1", "LEAN_BACKTRACE": "0"})
        if outcome.status in ("image_unavailable", "execution_error") or outcome.receipt_path is None:
            raise CheckerUnavailable(f"{step}: {outcome.status}: {outcome.error_detail}")
        image = json.loads(outcome.receipt_path.read_bytes())["image_id"]
        if self._image not in (None, image):
            raise CheckerUnavailable("the Lean image changed while the checker was in use")
        self._image = image
        work.steps.append({"step": step, "argv": list(argv), "status": outcome.status,
                           "exit_code": outcome.exit_code, "printed": _printed(outcome)})
        return outcome

    def _compile(self, work: _Work, folder: Path, module: str, text: str,
                 mounts: Sequence[Mount]) -> LeanCommandOutcome:
        path = module.replace(".", "/")
        for name in (folder / path, folder / "out" / path):
            name.parent.mkdir(parents=True, exist_ok=True)
        (folder / f"{path}.lean").write_bytes(text.encode())
        return self._run(work, "compile", (
            "/opt/lean/bin/lean", *self._limits, "-R", "/scratch", "-o", f"/scratch/out/{path}.olean",
            f"/scratch/{path}.lean"), folder, mounts=mounts)

    def _export(self, work: _Work, module: str, names: Sequence[str], mounts: Sequence[Mount]) -> bytes:
        folder = work.folder("export")
        script = f'exec /opt/lean/bin/leanexport "$1" -- "${{@:2}}" > /scratch/{EXPORT_FILE}'
        outcome = self._run(work, "export", ("/usr/bin/bash", "-c", script, "leanexport", module, *names), folder,
                            mounts=mounts)
        if not outcome.ok:
            raise Refused(_limit(outcome) or Refusal.NOT_EXPORTED,
                          f"{names[0]} cannot be exported: {_printed(outcome)}")
        return _read_output(folder / EXPORT_FILE)

    def _replay(self, work: _Work, environment: bytes) -> dict[str, str]:
        """How each kernel finished on this environment and nothing else."""
        folder = work.folder("replay")
        (folder / EXPORT_FILE).write_bytes(environment)
        (folder / "nanoda.json").write_bytes(canonical_json(NANODA_SETTINGS))
        return {kernel: self._run(work, f"replay {kernel}", argv, work.folder("scratch"), target=folder).status
                for kernel, argv in KERNELS.items()}


def _new_folder(parent: Path, name: str) -> Path:
    parent.mkdir(parents=True, exist_ok=True)
    folder = Path(tempfile.mkdtemp(prefix=f"{name}-", dir=parent))
    folder.chmod(0o755)
    return folder


def _support(manifest: ModelManifest) -> frozenset[str]:
    """The support library's modules, or none when this is not the library the model was made with."""
    return frozenset(support_modules() if manifest.support_library.sha256 == support_digest() else ())


def _check_model(manifest: ModelManifest, proposition: FrozenProposition | FactStatement) -> tuple[ModelFunction, ...]:
    """The functions the statement is about. It may name an older manifest, but they and all they call must be the same."""
    stated = [proposition.function_id] if isinstance(proposition, FactStatement) else proposition.stated_functions
    about = tuple(row for item in stated if (row := manifest.function(item)) is not None)
    if len(about) != len(stated):
        raise UnusableQuestion("the manifest has no model of a function that the statement is about")
    recorded = {row.subject: row.sha256 for row in proposition.depends_on if row.kind is DependencyKind.MODEL}
    current = {row.function_id: row.model_sha256 for item in stated for row in manifest.closure(item)}
    if recorded != current or None in current.values() or set(proposition.model_functions) != current.keys():
        raise UnusableQuestion("the statement was frozen against different models")
    statement = proposition.statement
    taken = {PROOF_MODULE, *(name.split(".")[0] for name in (*(row.module for row in manifest.modules), *support_modules()))}
    own = {row.name.split(".")[0] for row in statement.modules}
    root = statement.module.split(".")[0]
    if clash := sorted(own & taken | {root} & (taken | own)):
        raise UnusableQuestion(f"a module of the statement is under {clash[0]}, where Lean would look for another package")
    return about


def _judge(finished: Mapping[str, str]) -> None:
    statuses = set(finished.values())
    if statuses == {"succeeded"}:
        return
    if statuses & {"timeout", "oom"}:
        refusal = Refusal.LIMIT_REACHED
    else:
        refusal = Refusal.KERNELS_DISAGREE if "succeeded" in statuses else Refusal.KERNEL_REJECTED
    raise Refused(refusal, ", ".join(f"{kernel}: {status}" for kernel, status in sorted(finished.items())))


def _mounts(question: Question) -> list[Mount]:
    return [Mount(question.model.folder, "/model"), Mount(question.folder, "/statement")]


def _limit(outcome: LeanCommandOutcome) -> Refusal | None:
    return Refusal.LIMIT_REACHED if outcome.status in ("timeout", "oom") else None


def _printed(outcome: LeanCommandOutcome) -> str:
    return "\n".join(filter(None, (outcome.stdout.strip(), outcome.stderr.strip())))[:DETAIL_CHARACTERS]


def _read_output(path: Path) -> bytes:
    try:
        return read_left_file(path, EXPORT_LIMIT_BYTES)
    except UnusableFile as error:
        raise ExportError(f"no usable export: {error}") from error


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
