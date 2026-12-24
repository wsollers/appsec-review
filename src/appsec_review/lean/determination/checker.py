"""Decide whether a Lean proof establishes a frozen statement: a claim's, that of a fact about an object, or
that the descriptions of a library can all be true together.

Compiling a proof runs whatever code its author put in it, so nothing that happens then counts as
evidence: not an exit code, not printed text, not the compiled file. Evidence comes from three later
steps, none of which runs the proof's code.

1. The compiled environment is exported. The host reads the export, requires the theorem's type to be
   the frozen constant itself, and requires every constant the frozen statement also rests on to be
   identical to the one compiled before the proof existed.
2. The host lists the axioms the theorem rests on.
3. The host writes out what it read, and two independent kernels check that file from nothing.

A proof may consist of several modules. Each is compiled in a container of its own, and only the compiled
file leaves it. Such files are kept, so that a module that works isn't compiled again, and that is all
they are good for: the three steps above always run on everything the theorem uses.

What this establishes is narrow: the frozen constant is provable from the model and the standard
axioms. Whether the statement says what the claim says, and whether the model matches the native
code, are other checks. No step waits for or asks a person.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field, replace
from enum import StrEnum
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import threading
from typing import Any
import uuid
import weakref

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
from ..extract import compiled_modules, library as lean_library
from ..extract.compiled_modules import CompiledModules, load_compiled
from ..extract.library import COMMAND_SECONDS, LeanBuild, LeanBuildError, lean_lock, support_digest, support_modules
from ..left_files import UnusableFile, is_regular, read_left_file
from ..proof_library import PROOF_LIBRARY_ROOT, proof_library_digest, proof_library_modules
from ..runner import LeanCommandOutcome, LeanContainerRunner
from . import environment_export
from ._fields import Fields, plain
from .environment_export import Declaration, ExportError, Name, Terms, declared, name_of, read_export, show
from .facts import FactProof, FactStatement
from .identity import Cost, Tool
from .model import ModelFunction, ModelManifest
from .proposition import FrozenProposition, LeanStatement
from .result import ProofEvidence, ProofPart, SatisfiabilityCheck
from .vocabulary import DependencyKind

#: The modules of a proof have this name or one below it, so none can stand in for a module of anything else.
PROOF_MODULE = "AppsecReviewProof"
_PROOF_MODULE_NAME = re.compile(rf"{PROOF_MODULE}(?:\.[A-Za-z][A-Za-z0-9_]{{0,99}}){{0,8}}")
#: Largest export the host reads, and largest file a container may write.
EXPORT_LIMIT_BYTES = 64 * 2**20
FILE_LIMIT_BYTES = 256 * 2**20
DETAIL_CHARACTERS = 4000
#: How much of what one step printed goes into the log.
LOG_CHARACTERS = 2**20

#: First on the search path, so no other folder can stand in for a toolchain module.
TOOLCHAIN = "/opt/lean/lib/lean"
EXPORT_FILE = "environment.nd"
#: Directly in the folder the container was given. The proof's code can replace any folder inside that one.
COMPILED_FILE = "compiled.olean"
MODULE_AXIOMS = Path(__file__).resolve().with_name("ModuleAxioms.lean")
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
    IMPORT_NOT_ALLOWED = "import_not_allowed"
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
    """``module`` is the module of the proof that is to blame, when it is a single one."""

    def __init__(self, refusal: Refusal, detail: str, module: str | None = None) -> None:
        super().__init__(f"{refusal}: {detail}")
        self.module = module
        # A proof can print anything, and a record holds only plain text.
        self.refusal, self.detail = refusal, "".join(
            char if char.isprintable() or char in "\n\t" else "?" for char in detail[:DETAIL_CHARACTERS])


@dataclass(frozen=True, slots=True)
class SharedModels:
    """Compiled models for several components: what this checker compiled so far, and what the model job did.

    The kernels check a proof against the compiled model. They can't see whether it says what its source says.
    For a module of the model job, that rests on the job's list alone: it ties the digest of the compiled file
    to the text, the imports, the options and the Lean that made it. ``index_sha256`` is the digest of that
    list, or None if there is none. Not for use by several threads at once.
    """

    modules: CompiledModules = field(default_factory=CompiledModules)
    index_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class CompiledModel:
    """``folder/out`` holds the compiled modules. Without a manifest they are the support library alone.

    ``taken_over`` names the modules that the model job compiled, each with the SHA-256 of its compiled file,
    and ``index_sha256`` is the list they were checked against. This checker compiled all others.
    """

    manifest: ModelManifest | None
    folder: Path
    taken_over: Mapping[str, str] = field(default_factory=dict)
    index_sha256: str | None = None


@dataclass(frozen=True, slots=True)
class Question:
    """A frozen statement compiled on its own, before any proof of it was looked at.

    A statement that is about no function is asked as it is.
    """

    proposition: FrozenProposition | FactStatement | LeanStatement
    model: CompiledModel
    folder: Path
    reference: bytes

    @property
    def statement(self) -> LeanStatement:
        return self.proposition if isinstance(self.proposition, LeanStatement) else self.proposition.statement

    @property
    def sha256(self) -> str:
        """What a proof is recorded for."""
        if isinstance(self.proposition, LeanStatement):
            return self.proposition.sha256_with(support_digest())
        return self.proposition.ref.sha256


@dataclass(frozen=True, slots=True)
class ProofModule:
    """One module of a proof: ``AppsecReviewProof`` or a name below it, and its text with its imports."""

    name: str
    text: str

    @property
    def sha256(self) -> str:
        return _sha256(self.text.encode())


@dataclass(frozen=True, slots=True)
class Compiled:
    """Whether a module compiles and leaves nothing open. It says nothing about any statement.

    ``module`` is the one that was refused. It may be an earlier one than the module asked for.
    """

    refusal: Refusal | None
    module: str | None
    detail: str
    log_path: Path
    log_sha256: str

    @property
    def ok(self) -> bool:
        return self.refusal is None


@dataclass(frozen=True, slots=True)
class _Kept:
    """A compiled module of a proof. ``step`` is the record of the run that compiled it."""

    module: str
    sha256: str
    key: str
    folder: Path
    step: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class _Proof:
    """The modules the last one needs, in order, compiled. ``reach`` is all it imports, also through others."""

    parts: tuple[_Kept, ...]
    reach: frozenset[str]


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
    nothing. ``module`` is the module that was refused, or null when the proof as a whole was.
    """

    evidence: ProofEvidence | None
    refusal: Refusal | None
    detail: str
    log_path: Path
    log_sha256: str
    module: str | None = None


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

    Compile a model once, prepare each frozen proposition once, then check any number of proofs. Several
    threads may do so at the same time.
    """

    def __init__(self, repository_root: Path, run_root: Path,
                 resolved_config: Mapping[str, Any] | None = None) -> None:
        self._runner = LeanContainerRunner(repository_root=repository_root, run_root=run_root,
                                           resolved_config=resolved_config, executor_factory=_GuardedExecutor)
        self._work = self._runner.run_root / "lean-proof-checks"
        self._image: str | None = None
        self._tool: Tool | None = None
        self._lean: Tool | None = None
        self._lock = threading.Lock()
        self._library: tuple[Path, str] | None = None
        self._modules: Path | None = None
        self._kept: dict[str, _Kept] = {}
        self._finished: set[str] = set()
        self._turns: defaultdict[str, threading.Lock] = defaultdict(threading.Lock)
        self._adding = threading.Lock()
        self._added: dict[tuple[Path, str], str] = {}

    @property
    def tool(self) -> Tool:
        """This checker: its code, its settings and the exact image it runs."""
        if self._tool is None:
            with self._begin() as work:
                outcome = self._run(work, "version", ("/opt/lean/bin/lean", "--version"), work.folder("version"))
            if not outcome.ok:
                raise CheckerUnavailable(f"Lean did not report its version: {outcome.error_detail}")
            assert self._image is not None
            self._lean = Tool("lean", outcome.stdout.strip().splitlines()[0][:200], self._image.removeprefix("sha256:"))
            modules = (__file__, compiled_modules.__file__, environment_export.__file__, lean_runner.__file__,
                       lean_library.__file__)
            self._tool = Tool("lean-proof-checker", outcome.stdout.strip()[:200], canonical_json_sha256({
                "code": {Path(path).name: _sha256(Path(path).read_bytes()) for path in modules},
                "image": self._image, "flags": self._limits, "seconds": COMMAND_SECONDS,
                "memory": [self._runner.memory, self._runner.memory_swap], "kernels": plain(KERNELS),
                "axioms": sorted(ALLOWED_STANDARD_AXIOMS),
            }))
        return self._tool

    def shared_models(self, folder: Path, index_sha256: str) -> SharedModels:
        """The models that the model job compiled in ``folder``, for ``compile_model``.

        ``index_sha256`` has to come from the accepted result of that job, not from the list that lies there.
        Raises ValueError or OSError if the list is another one, or if another Lean image made the models.
        """
        assert self.tool and self._lean
        return SharedModels(CompiledModules(load_compiled(folder, index_sha256, self._lean)), index_sha256)

    def compile_model(self, manifest: ModelManifest, package: Path, shared: SharedModels | None = None) -> CompiledModel:
        """Compile the modules the manifest lists, from files that match its digests, and the support library
        when it is the one the manifest names.

        A module of ``shared`` is taken instead if it was compiled from the same text and imports with the same
        options, and if its compiled file is the listed one. If anything differs, Lean compiles it.
        """
        shared = shared or SharedModels()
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
        names = sorted({*texts, *support})
        try:
            failed = shared.modules.compile(build, names)
        except LeanBuildError as error:
            raise CheckerUnavailable(str(error)) from error
        if failed:
            module, message = sorted(failed.items())[0]
            raise UnusableQuestion(f"model module {module} does not compile: {message[:DETAIL_CHARACTERS]}")
        modules = shared.modules
        taken = {name: modules.earlier[stamp].sha256 for name in names if (stamp := build.stamp(name)) in modules.reused}
        return CompiledModel(manifest, build.folder, taken, shared.index_sha256)

    def prepare(self, model: CompiledModel, proposition: FrozenProposition | FactStatement) -> Question:
        """Compile the frozen statement and confirm that both kernels can tell a proof of it from a fake."""
        if model.manifest is None:
            raise UnusableQuestion("the statement is about functions, and there is no model of them")
        about = [name_of(str(row.model_symbol)) for row in _check_model(model.manifest, proposition)]
        self._compile_own_modules(model, proposition.statement)
        return self._prepare(Question(proposition, model, _new_folder(self._work, "statement"), b""), about)

    def prepare_alone(self, statement: LeanStatement) -> Question:
        """The same for a statement that needs no model, only the support library and its own modules."""
        _check_names(statement, support_modules())
        model = CompiledModel(None, _new_folder(self._work, "support"))
        self._compile_own_modules(model, statement)
        return self._prepare(Question(statement, model, _new_folder(self._work, "statement"), b""), ())

    def _prepare(self, question: Question, about: Sequence[Name]) -> Question:
        model, statement = question.model, question.statement
        # A rendered source repeats its imports. A command after them ends them, so it cannot add others.
        header = "".join(f"import {module}\n" for module in statement.imports)
        text = f"{header}\nset_option autoImplicit false\n\n{statement.source.removeprefix(header)}\n"
        names = [statement.constant, *sorted(ALLOWED_STANDARD_AXIOMS), *map(show, KERNEL_CONSTANTS)]
        with self._begin() as work:
            try:
                self._compile(work, question.folder, statement.module, text, [_model_mount(model)])
            except Refused as error:
                raise UnusableQuestion(f"the statement does not compile: {error}") from error
            try:
                reference = self._export(work, statement.module, names,
                                         [_model_mount(model), _statement_mount(question)])
            except (Refused, ExportError) as error:
                raise UnusableQuestion(f"the statement cannot be exported: {error}") from error
            accepted, rejected = controls(reference, name_of(statement.constant), about)
            good, bad = self._replay(work, accepted), self._replay(work, rejected)
        if set(good.values()) != {"succeeded"}:
            raise UnusableQuestion(f"the kernels do not accept the statement itself: {good}")
        if set(bad.values()) != {"nonzero_exit"}:
            raise CheckerUnavailable(f"a kernel did not reject a false proof: {bad}")
        atomic_bytes(_new_folder(self._work, "record") / "prepare.json", canonical_json({
            **_asked(model, question), "reference_sha256": _sha256(reference), "steps": work.steps}))
        return replace(question, reference=reference)

    def _compile_own_modules(self, model: CompiledModel, statement: LeanStatement) -> None:
        """They stay with the model for the next statement that needs them. Proofs can only read that folder."""
        wanted = {*(row.name for row in statement.modules), *(() if model.manifest else support_modules())}
        if not wanted:
            return
        with self._adding:
            for row in statement.modules:
                if self._added.get((model.folder, row.name), row.source) != row.source:
                    raise UnusableQuestion(f"module {row.name} of the statement was compiled with another text for this "
                                           "model. Compile the model again for this statement")
            build = LeanBuild(self._runner, model.folder)
            build.add({row.name: row.source for row in statement.modules})
            try:
                failed = build.compile(wanted)
            except LeanBuildError as error:
                raise CheckerUnavailable(str(error)) from error
            if failed:
                module, message = sorted(failed.items())[0]
                raise UnusableQuestion(f"module {module} of the statement does not compile: "
                                       f"{message[:DETAIL_CHARACTERS]}")
            self._added |= {(model.folder, row.name): row.source for row in statement.modules}

    def compile_module(self, about: CompiledModel | Question, modules: Sequence[ProofModule]) -> Compiled:
        """Compile the last of these modules, and those before it that it imports. This is never evidence.

        A compiled module is kept while this checker exists, and ``check`` uses it. Given a model, no
        module may import a statement, so each can serve proofs of any statement about that model. A
        module that uses ``sorry`` or adds an axiom is refused here, so that nothing is built on it.
        """
        question = about if isinstance(about, Question) else None
        model = about.model if isinstance(about, Question) else about
        listed = _listed(modules)
        log: dict[str, Any] = {
            **_asked(model, question),
            "proof_modules": [{"module": row.name, "sha256": row.sha256} for row in listed]}
        refused = None
        with self._begin() as work:
            try:
                self._require_finished(work, model, question, self._proof(work, model, question, listed))
            except Refused as error:
                refused = error
        path, digest = self._record("compile", log, work, refused)
        if refused is not None:
            return Compiled(refused.refusal, refused.module, refused.detail, path, digest)
        return Compiled(None, None, "", path, digest)

    def check(self, question: Question, theorem: str, proof: str | Sequence[ProofModule]) -> ProofCheck:
        """Whether ``theorem`` in ``proof`` proves the question's frozen statement.

        The last module has the theorem. Those that it doesn't import, also through others, are no part of
        the proof: they aren't compiled, and the evidence doesn't list them.
        """
        Fields({"theorem": theorem}, "proof").lean_name("theorem")
        listed = _listed([ProofModule(PROOF_MODULE, proof)] if isinstance(proof, str) else proof)
        tool = self.tool
        log: dict[str, Any] = {
            **_asked(question.model, question), "theorem": theorem,
            "modules": plain(question.model.manifest.modules if question.model.manifest else ()),
            "proof_modules": [{"module": row.name, "sha256": row.sha256} for row in listed],
            "checker": plain(tool), "reference_sha256": _sha256(question.reference),
        }
        parts: tuple[ProofPart, ...] = ()
        library, axioms, refused = None, (), None
        with self._begin() as work:
            try:
                compiled = self._proof(work, question.model, question, listed)
                parts = tuple(ProofPart(row.module, row.sha256) for row in compiled.parts)
                library = self._proof_library()[1] if _uses_library(compiled.reach) else None
                log |= {"proof_modules": plain(parts), "library_sha256": library}
                exported = self._export(work, parts[-1].module, [theorem],
                                        self._mounts(work, question.model, question, compiled))
                log["export_sha256"] = _sha256(exported)
                rewritten, axioms = examine(question.reference, exported,
                                            name_of(question.statement.constant), name_of(theorem))
                log |= {"environment_sha256": _sha256(rewritten), "axioms": axioms}
                _judge(self._replay(work, rewritten))
            except Refused as error:
                refused = error
            except ExportError as error:
                refused = Refused(Refusal.MALFORMED_EXPORT, str(error))
        path, digest = self._record("check", log, work, refused)
        if refused is not None:
            return ProofCheck(None, refused.refusal, refused.detail, path, digest, refused.module)
        evidence = ProofEvidence(question.sha256, theorem, parts, library, True, True, axioms, tool, digest)
        return ProofCheck(evidence, None, "", path, digest)

    def fact_proof(self, statement: FactStatement, done: ProofCheck, satisfiability: SatisfiabilityCheck | None,
                   settings_sha256: str, cost: Cost) -> FactProof:
        """The record of a finished attempt on ``statement``, whether ``done`` accepted a proof or refused one.

        Raises ``ValueError`` when the evidence is about another function, another fact or another
        version of the statement, or comes from another checker. Whether some input is allowed is not
        a question for this checker, so ``satisfiability`` is only passed on.
        """
        problems = () if done.evidence is None else done.evidence.problems(
            statement.ref.sha256, self.tool, proof_library_digest())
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

    def _record(self, name: str, log: Mapping[str, Any], work: _Work, refused: Refused | None) -> tuple[Path, str]:
        data = canonical_json(plain({
            **log, "image": self._image, "steps": work.steps, "accepted": refused is None,
            "refusal": refused and refused.refusal, "refused_module": refused and refused.module,
            "detail": refused and refused.detail}))
        path = _new_folder(self._work, "record") / f"{name}.json"
        atomic_bytes(path, data)
        return path, _sha256(data)

    @contextmanager
    def _begin(self) -> Iterator[_Work]:
        root = _new_folder(self._work, "work")
        try:
            yield _Work(root, [])
        finally:
            shutil.rmtree(root, ignore_errors=True)

    def _require_finished(self, work: _Work, model: CompiledModel, question: Question | None, proof: _Proof) -> None:
        """Refuse a module that uses an axiom no proof may use. A guess: the proof's code wrote what is read here."""
        asked = [row for row in proof.parts if row.key not in self._finished]
        if not asked:
            return
        folder = work.folder("axioms")
        shutil.copyfile(MODULE_AXIOMS, folder / MODULE_AXIOMS.name)
        outcome = self._run(work, "axioms", (
            "/opt/lean/bin/lean", *self._limits, "--run", f"/target/{MODULE_AXIOMS.name}",
            *sorted(ALLOWED_STANDARD_AXIOMS), "--", *(row.module for row in asked)), work.folder("scratch"),
            target=folder, mounts=self._mounts(work, model, question, proof))
        if not outcome.ok:
            raise Refused(_limit(outcome) or Refusal.NOT_EXPORTED,
                          f"the compiled module cannot be read: {_printed(outcome)}", asked[-1].module)
        for row in asked:
            uses = [found for line in outcome.stdout.splitlines() if isinstance(found := _json(line), list)
                    and len(found) == 3 and all(isinstance(name, str) for name in found) and found[0] == row.module]
            if uses:
                told = "; ".join(f"{name} uses {axiom}" if name != axiom else f"{axiom} is an axiom"
                                 for _, name, axiom in uses[:20])
                raise Refused(Refusal.AXIOM_NOT_ALLOWED, f"{row.module} is not finished: {told}", row.module)
            self._finished.add(row.key)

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
                           "exit_code": outcome.exit_code, "printed": _printed(outcome)[:LOG_CHARACTERS]})
        return outcome

    def _compile(self, work: _Work, folder: Path, module: str, text: str, mounts: Sequence[Mount]) -> None:
        """Compile one module and move what Lean wrote to ``folder``. Nothing else of the run is used."""
        path, scratch = module.replace(".", "/"), work.folder("compile")
        source, compiled = scratch / f"{path}.lean", folder / "out" / f"{path}.olean"
        for name in (source, compiled):
            name.parent.mkdir(parents=True, exist_ok=True)
        source.write_bytes(text.encode())
        outcome = self._run(work, "compile", (
            "/opt/lean/bin/lean", *self._limits, "--json", "-R", "/scratch", "-o", f"/scratch/{COMPILED_FILE}",
            f"/scratch/{path}.lean"), scratch, mounts=mounts)
        work.steps[-1]["module"] = module
        if not outcome.ok:
            raise Refused(_limit(outcome) or Refusal.DOES_NOT_COMPILE, _messages(outcome), module)
        if not is_regular(scratch / COMPILED_FILE):
            raise Refused(Refusal.NOT_EXPORTED, "compiling it left no compiled file", module)
        (scratch / COMPILED_FILE).rename(compiled)
        compiled.chmod(0o444)

    def _proof(self, work: _Work, model: CompiledModel, question: Question | None,
               modules: Sequence[ProofModule]) -> _Proof:
        """Compile the last module and the earlier ones it needs, except those that are kept."""
        allowed, own = _importable(model, question), [row.name for row in modules]
        reach: dict[str, frozenset[str]] = {}
        for number, row in enumerate(modules):
            names = _imports(row)
            wrong = [name for name in names if name not in allowed and name not in own[:number]]
            if wrong:
                raise Refused(Refusal.IMPORT_NOT_ALLOWED, f"{row.name} imports {wrong[0]}. {_IMPORT_RULE}", row.name)
            reach[row.name] = frozenset(names).union(*(reach.get(name, ()) for name in names))
        kept: dict[str, _Kept] = {}
        last = own[-1]
        for row in modules:
            if row.name == last or row.name in reach[last]:
                before = _Proof(tuple(kept[name] for name in kept if name in reach[row.name]), reach[row.name])
                kept[row.name] = self._module(work, model, question, row, before)
        return _Proof(tuple(kept.values()), reach[last] | {last})

    def _module(self, work: _Work, model: CompiledModel, question: Question | None, module: ProofModule,
                before: _Proof) -> _Kept:
        statement = question.folder if question and _uses_statement(question, before.reach) else None
        key = canonical_json_sha256([str(model.folder), statement and str(statement), module.name, module.sha256,
                                     [row.key for row in before.parts]])
        with self._lock:
            turn = self._turns[key]
            if self._modules is None:
                self._modules = _new_folder(self._work, "compiled")
                weakref.finalize(self, shutil.rmtree, self._modules, ignore_errors=True)
        with turn:
            if (known := self._kept.get(key)) is not None:
                work.steps.append({**known.step, "reused": True})
                return known
            folder = _new_folder(self._modules, "module")
            self._compile(work, folder, module.name, module.text, self._mounts(work, model, question, before))
            self._kept[key] = _Kept(module.name, module.sha256, key, folder, work.steps[-1])
            return self._kept[key]

    def _mounts(self, work: _Work, model: CompiledModel, question: Question | None, proof: _Proof) -> list[Mount]:
        """What ``proof`` may import. Lean takes a package from the first folder that has it, so its modules share one."""
        mounts = [_model_mount(model)]
        if _uses_library(proof.reach):
            mounts.insert(0, Mount(self._library_for(work, model), "/library"))
        if question is not None and _uses_statement(question, proof.reach):
            mounts.append(_statement_mount(question))
        if proof.parts:
            folder = work.folder("modules")
            for row in proof.parts:
                _link(row.folder, folder, [Path("out", *row.module.split(".")).with_suffix(".olean")])
            mounts.append(Mount(folder, "/proof"))
        return mounts

    def _library_for(self, work: _Work, model: CompiledModel) -> Path:
        """The compiled lemma library. If the model's folder has more modules of a package that both have, such as
        a statement's helpers from an earlier version, the result is a folder with those as well.

        A module that both have is the library's. If its text were another one than the statement's, the
        comparison with the statement's own environment would refuse the proof.
        """
        library = self._proof_library()[0]
        ours = _compiled_files(library)
        packages = {_package(path) for path in ours}
        others = [path for path in _compiled_files(model.folder) - ours if _package(path) in packages]
        if not others:
            return library
        folder = work.folder("library")
        _link(library, folder, ours)
        _link(model.folder, folder, others)
        return folder

    def _proof_library(self) -> tuple[Path, str]:
        """The compiled lemma library and the digest of its text. Compiled when a proof first imports it."""
        with self._lock:
            if self._library is None:
                modules = proof_library_modules()
                build = LeanBuild(self._runner, _new_folder(self._work, "library"))
                build.add(modules)
                try:
                    failed = build.compile(modules)
                except LeanBuildError as error:
                    raise CheckerUnavailable(str(error)) from error
                if failed:
                    module, message = sorted(failed.items())[0]
                    raise CheckerUnavailable(f"{module} of the lemma library does not compile: "
                                             f"{message[:DETAIL_CHARACTERS]}")
                self._library = build.folder, proof_library_digest(modules)
            return self._library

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


def _compiled_files(folder: Path) -> frozenset[Path]:
    return frozenset(path.relative_to(folder) for path in (folder / "out").rglob("*.olean"))


def _package(compiled: Path) -> str:
    return compiled.parts[1].removesuffix(".olean")


def _link(source: Path, folder: Path, files: Iterable[Path]) -> None:
    for path in files:
        (folder / path).parent.mkdir(parents=True, exist_ok=True)
        os.link(source / path, folder / path)


def _support(manifest: ModelManifest | None) -> frozenset[str]:
    """The support library's modules, or none when this is not the library the model was made with."""
    same = manifest is None or manifest.support_library.sha256 == support_digest()
    return frozenset(support_modules() if same else ())


def _asked(model: CompiledModel, question: Question | None) -> dict[str, Any]:
    """What a log says about the model and the statement.

    A model can have thousands of modules, so it gives the number and the digest of those that were taken over.
    """
    asked: object = None
    if question is not None:
        alone = isinstance(question.proposition, LeanStatement)
        asked = question.sha256 if alone else question.proposition.ref
    taken = {"index_sha256": model.index_sha256, "modules": len(model.taken_over),
             "modules_sha256": canonical_json_sha256(model.taken_over)} if model.taken_over else None
    return {"model": plain(model.manifest and model.manifest.ref), "taken_over": taken, "proposition": plain(asked)}


def _check_model(manifest: ModelManifest, proposition: FrozenProposition | FactStatement) -> tuple[ModelFunction, ...]:
    """The functions the statement is about. It may name an older manifest.

    They and all they call must still be the same.
    """
    stated = [proposition.function_id] if isinstance(proposition, FactStatement) else proposition.stated_functions
    about = tuple(row for item in stated if (row := manifest.function(item)) is not None)
    if len(about) != len(stated):
        raise UnusableQuestion("the manifest has no model of a function that the statement is about")
    recorded = {row.subject: row.sha256 for row in proposition.depends_on if row.kind is DependencyKind.MODEL}
    current = {row.function_id: row.model_sha256 for item in stated for row in manifest.closure(item)}
    if recorded != current or None in current.values() or set(proposition.model_functions) != current.keys():
        raise UnusableQuestion("the statement was frozen against different models")
    _check_names(proposition.statement, (*(row.module for row in manifest.modules), *support_modules()))
    return about


def _check_names(statement: LeanStatement, others: Iterable[str]) -> None:
    """Lean looks for a module in the first folder that has a package of its name."""
    taken = {PROOF_MODULE, PROOF_LIBRARY_ROOT, *(name.split(".")[0] for name in others)}
    own = {row.name.split(".")[0] for row in statement.modules}
    root = statement.module.split(".")[0]
    # The library may have newer versions of the statement's own modules, but not of the statement.
    library = {name.split(".")[0] for name in proof_library_modules()}
    if clash := sorted(own & taken | {root} & (taken | own | library)):
        raise UnusableQuestion(f"a module of the statement is under {clash[0]}, where Lean would look for another package")


def _judge(finished: Mapping[str, str]) -> None:
    statuses = set(finished.values())
    if statuses == {"succeeded"}:
        return
    if statuses & {"timeout", "oom"}:
        refusal = Refusal.LIMIT_REACHED
    else:
        refusal = Refusal.KERNELS_DISAGREE if "succeeded" in statuses else Refusal.KERNEL_REJECTED
    raise Refused(refusal, ", ".join(f"{kernel}: {status}" for kernel, status in sorted(finished.items())))


def _listed(modules: Sequence[ProofModule]) -> tuple[ProofModule, ...]:
    names = [row.name for row in modules]
    wrong = [name for name in names if not _PROOF_MODULE_NAME.fullmatch(name) or names.count(name) > 1]
    if wrong or not names:
        raise ValueError(f"a proof needs modules with different names from {PROOF_MODULE} down, not {wrong[:3]}")
    return tuple(modules)


_IMPORT_RULE = ("A module of a proof may import only modules of the model, the statement and what it imports, "
                f"{PROOF_LIBRARY_ROOT}, and earlier modules of the same proof.")


def _importable(model: CompiledModel, question: Question | None) -> frozenset[str]:
    """What a module of a proof may import, apart from earlier modules of that proof."""
    support = _support(model.manifest)
    statement = question.statement if question is not None else None
    return frozenset((*(row.module for row in (model.manifest.modules if model.manifest else ())), *support,
                      *(name for name in (proof_library_modules() if support else ()) if _uses_library((name,))),
                      *((*statement.sources, *statement.imports) if statement is not None else ())))


# Lean skips the first two between imports. A documentation comment ends them, so an import after one is an
# error for Lean. Skipping it here as well can only find more imports than Lean does.
_SKIPPED = re.compile(r"[\s\ufeff]+|--[^\n]*|(/-)")
_COMMENT_EDGE = re.compile(r"/-|-/")
_PLAIN_IMPORT = re.compile(r"import[ \n]+([A-Za-z_][A-Za-z0-9_']*(?:\.[A-Za-z_][A-Za-z0-9_']*)*)(?=\s|--|/-|\Z)")
_HEADER_WORD = re.compile(r"(?:import|public|private\s+import|meta|module|prelude)\b")


def _imports(module: ProofModule) -> tuple[str, ...]:
    """The modules this one imports. Raises ``Refused`` unless its head is nothing but plain imports."""
    text, at, found = module.text, 0, []
    while True:
        if skipped := _SKIPPED.match(text, at):
            at, depth = skipped.end(), 1 if skipped[1] else 0
            while depth and (edge := _COMMENT_EDGE.search(text, at)):
                at, depth = edge.end(), depth + (1 if edge[0] == "/-" else -1)
            if depth:
                return tuple(found)  # Lean rejects a comment that does not end.
        elif row := _PLAIN_IMPORT.match(text, at):
            at = row.end()
            found.append(row[1])
        elif word := _HEADER_WORD.match(text, at):
            raise Refused(Refusal.IMPORT_NOT_ALLOWED, f"{module.name} starts with {word[0]!r} in a form that is not "
                          f"a plain import. {_IMPORT_RULE}", module.name)
        else:
            return tuple(found)


def _uses_statement(question: Question, reach: Collection[str]) -> bool:
    return question.statement.module in reach


def _uses_library(reach: Collection[str]) -> bool:
    return any(name.split(".")[0] == PROOF_LIBRARY_ROOT for name in reach)


def _model_mount(model: CompiledModel) -> Mount:
    return Mount(model.folder, "/model")


def _statement_mount(question: Question) -> Mount:
    return Mount(question.folder, "/statement")


def _limit(outcome: LeanCommandOutcome) -> Refusal | None:
    return Refusal.LIMIT_REACHED if outcome.status in ("timeout", "oom") else None


def _printed(outcome: LeanCommandOutcome) -> str:
    return "\n".join(filter(None, (outcome.stdout.strip(), outcome.stderr.strip())))


def _json(line: str) -> object:
    try:
        return json.loads(line)
    except (ValueError, RecursionError):
        return None


def _messages(outcome: LeanCommandOutcome) -> str:
    """What Lean said about a module, the most useful first, because the end may be cut off.

    Errors come first, then where ``sorry`` is used, then what is no message of Lean's, then the rest.
    Other warnings are left out when there is an error.
    """
    found: list[tuple[int, str]] = []
    for line in _printed(outcome).splitlines():
        row = _json(line)
        severity, said = (row.get("severity"), row.get("data")) if isinstance(row, dict) else (None, None)
        if not isinstance(row, dict) or not isinstance(severity, str) or not isinstance(said, str):
            found.append((2, line))
            continue
        place = row["pos"] if isinstance(row.get("pos"), dict) else {}
        where = f"{row.get('fileName')}:{place.get('line')}:{place.get('column')}"
        rank = 1 if row.get("kind") == "hasSorry" else {"error": 0, "warning": 4}.get(severity, 3)
        found.append((rank, f"{where}: {severity}: {said.strip()}"))
    failed = any(rank == 0 for rank, _ in found)
    return "\n".join(text for rank, text in sorted(found, key=lambda item: item[0]) if not failed or rank != 4)


def _read_output(path: Path) -> bytes:
    try:
        return read_left_file(path, EXPORT_LIMIT_BYTES)
    except UnusableFile as error:
        raise ExportError(f"no usable export: {error}") from error


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
