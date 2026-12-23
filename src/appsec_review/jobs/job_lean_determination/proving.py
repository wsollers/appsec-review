"""Look for a proof of one statement: earlier proofs first, then a model that reads the checker's errors.

The writer sees the statement, the model and its own earlier attempts. It is not told which finding the
statement answers, who reported it, or what anyone thinks of it.
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
import hashlib
from pathlib import Path
import re
import threading
import time
from typing import Any, Protocol

from appsec_review.inference import Infer
from appsec_review.lean import validate_lean_document
from appsec_review.lean.asking import ModelAgent, Reply, printable
from appsec_review.lean.determination.checker import ProofCheck, Question, Refusal
from appsec_review.lean.determination.facts import FactStatement
from appsec_review.lean.determination.identity import Cost
from appsec_review.lean.determination.proposition import FrozenProposition, LeanStatement
from appsec_review.lean.determination.result import ProofEvidence
from appsec_review.lean.determination.rounds import total_cost
from appsec_review.lean.extract.library import IMPORT, support_modules

from .inputs import Ground
from .measure import Meter
from .records import LeanUse, ProofTry, Step, StepKind, StepResult, TryResult
from .settings import DeterminationSettings

WORKER_ID = "lean_proof_writer"
ANSWER_FILE = "lean-proof-answer.schema.json"
AGENT_NAME = "proof-writer"
#: The name the checker looks for in a new proof.
THEOREM = "statement_holds"
#: Earlier attempts that are shown with their full text. Of older ones only the error is shown.
_FULL_ATTEMPTS = 2
_OUT_OF_MEMORY = "excessive memory consumption"
_SPLIT_ADVICE = ("Lean ran out of memory or time, which says nothing about whether the statement holds. Move the "
                 "arithmetic out of the large proof into small separate lemmas about plain variables, with only the "
                 "hypotheses they need, and prove one lemma for each called function.")
_NOTHING = Cost(cost_microusd=0)

Provable = FrozenProposition | FactStatement


@dataclass(frozen=True, slots=True)
class KnownProof:
    """A proof that was accepted before. ``statement_sha256`` is what it proved, if that is still known."""

    theorem: str
    source: bytes
    statement_sha256: str | None

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.source).hexdigest()


def single_source(proof: ProofEvidence, sources: Mapping[str, bytes]) -> bytes | None:
    """The kept text of a proof of one module. A proof of several modules isn't offered again."""
    return sources.get(proof.source_sha256s[0]) if len(proof.modules) == 1 else None


@dataclass(frozen=True, slots=True)
class Answer:
    """``proof`` is null when the writer sees no way to a proof, and ``missing`` then says what it lacks."""

    proof: str | None
    missing: str | None
    rationale: str


@dataclass(frozen=True, slots=True)
class Attempt:
    """What became of looking for a proof. ``checked`` is the last answer of the checker, if it gave any.

    The last step says why there is no evidence.
    """

    checked: ProofCheck | None
    steps: tuple[Step, ...]

    @property
    def evidence(self) -> ProofEvidence | None:
        return self.checked.evidence if self.checked is not None else None


class Checks(Protocol):
    def prepare(self, statement: Provable) -> Question: ...
    def check(self, question: Question, theorem: str, proof: str) -> ProofCheck: ...


class Store(Protocol):
    """Keeps the files behind a step."""

    def text(self, name: str, text: str) -> None: ...
    def document(self, name: str, document: Mapping[str, Any]) -> str: ...


def header(statement: LeanStatement) -> str:
    return f"import {statement.module}\n\n"


def describe_task(statement: Provable, modules: Mapping[str, str], known: KnownProof | None) -> dict[str, Any]:
    """Everything the writer is told, apart from its own attempts."""
    frozen, support = statement.statement, support_modules()
    support |= {row.name: row.source for row in frozen.modules}
    texts, reached, waiting = {**modules, **support}, [], list(frozen.imports)
    while waiting:
        name = waiting.pop()
        if name in texts and name not in reached:
            reached.append(name)
            waiting.extend(IMPORT.findall(texts[name]))
    return {
        "theorem": THEOREM, "header": header(frozen),
        "statement": {"constant": frozen.constant, "lean": frozen.source, "meaning": list(statement.reading)},
        "model": {name: texts[name] for name in sorted(reached) if name not in support},
        "library": {name: texts[name] for name in sorted(reached) if name in support},
        **({"earlier_proof": {"theorem": known.theorem, "lean": known.source.decode()}} if known else {}),
    }


def read_answer(raw: Any, repository_root: Path) -> tuple[Answer | None, tuple[str, ...]]:
    """The answer, or what is wrong with its form. Whether the proof holds is for the checker to say."""
    if not isinstance(raw, Mapping):
        return None, ("the answer is not a JSON object",)
    if errors := validate_lean_document(ANSWER_FILE, raw, repository_root):
        return None, tuple(errors)
    if raw["answer"] == "gave_up":
        return Answer(None, raw["missing"], raw["rationale"]), ()
    if not re.search(rf"^theorem\s+{THEOREM}\b", raw["proof"], re.M):
        return None, (f"proof must contain the theorem {THEOREM} at the start of a line",)
    if re.search(r"^\s*(?:module|(?:public\s+|meta\s+)*import)\b", raw["proof"], re.M):
        return None, ("proof must not contain an import, because the supplied header is put before it",)
    return Answer(raw["proof"], None, raw["rationale"]), ()


class ProofWriter(ModelAgent[Answer]):
    """The model that writes proofs. It never shares a session with the checker of the statement."""

    def __init__(self, repository_root: Path, run_root: Path, settings: DeterminationSettings, infer: Infer) -> None:
        super().__init__(repository_root, run_root, WORKER_ID, AGENT_NAME, profile=settings.model,
                         retry=settings.retry, infer=infer,
                         read=lambda raw, asked: read_answer(raw, repository_root))


@dataclass
class _Work:
    """One statement being proved. ``cost`` and ``lean`` are what the next step still has to account for."""

    ground: Ground
    statement: Provable
    folder: str
    deadline: float
    question: Question | None = None
    checked: ProofCheck | None = None
    cost: Cost = _NOTHING
    lean: LeanUse = LeanUse()
    attempts: list[dict[str, Any]] = field(default_factory=list)
    tries: list[ProofTry] = field(default_factory=list)

    def step(self, kind: StepKind, result: StepResult, detail: str) -> Step:
        cost = total_cost([_Costed(self.cost), *self.tries])
        lean = sum((row.lean for row in self.tries), self.lean)
        done = Step(kind, result, printable(detail, 20_000), cost, lean, self.folder, tuple(self.tries))
        self.cost, self.lean, self.tries = _NOTHING, LeanUse(), []
        return done


@dataclass(frozen=True, slots=True)
class _Costed:
    cost: Cost


@dataclass(frozen=True, slots=True)
class _Checked:
    """``problem`` means that the checker did not finish, which says nothing about the proof."""

    done: ProofCheck | None
    problem: str | None
    cost: Cost
    lean: LeanUse


class ProofSearch:
    """``checks`` has the checker of each component. Several threads may search at the same time.

    ``sources`` holds the text of every accepted proof by its digest. When two claims ask for the same
    statement, they take turns, and the proof of the first is tried for the second before anyone is asked.
    """

    def __init__(self, checks: Mapping[str, Checks], writer: ProofWriter, store: Store, meter: Meter,
                 max_tries: int) -> None:
        self.checks, self.writer, self.store, self.meter = checks, writer, store, meter
        self.max_tries = max_tries
        self.sources: dict[str, bytes] = {}
        self._proved: dict[str, KnownProof] = {}
        self._turns: dict[str, threading.Lock] = {}

    def __call__(self, ground: Ground, statement: Provable, known: Sequence[KnownProof], folder: str,
                 deadline: float) -> Attempt:
        work = _Work(ground, statement, folder, deadline)
        with self._turns.setdefault(statement.statement_sha256, threading.Lock()):
            steps = self._steps(work, known)
        return Attempt(work.checked, tuple(steps))

    def _steps(self, work: _Work, known: Sequence[KnownProof]) -> list[Step]:
        if time.monotonic() > work.deadline:
            return [_out_of_time("before a proof was looked for")]
        problem = None
        with self.meter.measure() as use:
            try:
                work.question = self.checks[work.ground.contract_id].prepare(work.statement)
            except Exception as error:  # noqa: BLE001 - it affects this statement only
                problem = f"{type(error).__name__}: {error}"
        work.cost, work.lean = use.cost, use.lean_use
        if problem is not None:
            return [work.step(StepKind.PROOF, StepResult.FAILED,
                              f"The checker cannot take a proof of this statement: {problem}")]
        same = self._proved.get(work.statement.statement_sha256)
        known = [*([same] if same is not None else []), *known]
        if not known:
            return self._search(work, None)
        step = self._rerun(work, known)
        if step.result is not StepResult.NOT_FOUND:
            return [step]
        # A proof of another statement may still fit, but only one of this statement is shown to the agent.
        shown = next((row for row in known if row.statement_sha256 == work.statement.statement_sha256), None)
        return [step, *self._search(work, shown)]

    def _check(self, work: _Work, theorem: str, source: bytes, folder: str) -> _Checked:
        self.store.text(f"{folder}/proof.lean", source.decode())
        done = problem = None
        with self.meter.measure() as use:
            try:
                done = self.checks[work.ground.contract_id].check(work.question, theorem, source.decode())
            except Exception as error:  # noqa: BLE001 - it affects this statement only
                problem = f"{type(error).__name__}: {error}"
        work.checked = done
        if done is not None:
            self.store.text(f"{folder}/check.json", done.log_path.read_text("utf-8"))
            if done.evidence is not None:
                self.sources |= dict.fromkeys(done.evidence.source_sha256s, source)
                self._proved[work.statement.statement_sha256] = KnownProof(
                    theorem, source, work.statement.statement_sha256)
        return _Checked(done, problem, use.cost, use.lean_use)

    def _rerun(self, work: _Work, known: Sequence[KnownProof]) -> Step:
        """Check earlier proofs against the statement as it is now."""
        refusals = []
        for number, proof in enumerate(known, 1):
            checked = self._check(work, proof.theorem, proof.source, f"{work.folder}/earlier/{number:02d}")
            work.cost, work.lean = total_cost([_Costed(work.cost), checked]), work.lean + checked.lean
            if checked.done is None:
                return work.step(StepKind.RERUN, StepResult.FAILED,
                                 f"An earlier proof could not be checked: {checked.problem}")
            if checked.done.evidence is not None:
                return work.step(StepKind.RERUN, StepResult.FOUND,
                                 "An earlier proof was checked again and holds for this statement.")
            refusals.append(f"{checked.done.refusal}: {checked.done.detail}")
        return work.step(StepKind.RERUN, StepResult.NOT_FOUND,
                         "The earlier proof was not accepted again. " + "\n".join(refusals))

    def _search(self, work: _Work, known: KnownProof | None) -> list[Step]:
        """Ask for a proof, check it and show the errors, until one is accepted or the budget is spent."""
        base = describe_task(work.statement, work.ground.component.modules, known)
        examined = unusable = 0
        last = ""

        def ended(result: StepResult, detail: str) -> list[Step]:
            return [work.step(StepKind.PROOF, result, detail)]

        while examined < self.max_tries:
            if time.monotonic() > work.deadline:
                text = f"after {examined} proofs were tried. {last}"
                before = ended(StepResult.SPENT, f"The time for this job ended {text}") if (
                    work.tries or work.cost.ran) else []
                return [*before, _out_of_time(text)]
            asked = {**base, "tries_left": self.max_tries - examined, "attempts": _shown(work.attempts)}
            try:
                replies = self.writer.answer(asked, (), work.folder, self.writer.retry.max_attempts - unusable)
            except Exception as error:  # noqa: BLE001 - the other claims are still wanted
                return ended(StepResult.FAILED, f"The model could not be asked: {type(error).__name__}: {error}")
            for reply in replies:
                folder = self._keep(work, reply)
                if reply.answer is None:
                    unusable += 1
                    self._note(work, reply, folder, TryResult(reply.fault or TryResult.MODEL_FAILED),
                               reply.explanation)
            reply = replies[-1]
            answer = reply.answer
            if answer is None:
                return ended(StepResult.FAILED, f"The model gave no usable answer: {reply.explanation}")
            if answer.proof is None:
                self._note(work, reply, folder, TryResult.GAVE_UP, f"{answer.missing}\n{answer.rationale}")
                return ended(StepResult.NOT_FOUND,
                             f"The proof writer sees no way to a proof. What is missing: {answer.missing}")
            examined += 1
            source = (header(work.statement.statement) + answer.proof.strip() + "\n").encode()
            checked = self._check(work, THEOREM, source, folder)
            if checked.done is None:
                self._note(work, reply, folder, TryResult.TOOL_FAILED, checked.problem or "", checked, source)
                return ended(StepResult.FAILED, f"A proof could not be checked: {checked.problem}")
            if checked.done.evidence is not None:
                self._note(work, reply, folder, TryResult.ACCEPTED, answer.rationale, checked, source)
                return ended(StepResult.FOUND, f"Accepted after {examined} tries.")
            self._note(work, reply, folder, TryResult.REFUSED, checked.done.detail, checked, source)
            last = f"The last one was refused: {checked.done.refusal}: {checked.done.detail}"
            work.attempts.append({"lean": source.decode(), "refused_because": checked.done.refusal,
                                  "message": printable(checked.done.detail), **_advice(checked.done)})
        return ended(StepResult.SPENT, f"None of the {examined} proofs that were tried holds. {last}")

    def _keep(self, work: _Work, reply: Reply[Answer]) -> str:
        """Save what was asked and answered, and return the folder of this try."""
        folder = f"{work.folder}/tries/{len(work.tries) + 1:02d}"
        self.store.document(f"{folder}/asked.json", dict(reply.asked))
        self.store.document(f"{folder}/answered.json", {"answered": reply.answered})
        return folder

    @staticmethod
    def _note(work: _Work, reply: Reply[Answer], folder: str, result: TryResult, explanation: str,
              checked: _Checked | None = None, source: bytes | None = None) -> None:
        refusal = checked.done.refusal if checked is not None and checked.done is not None else None
        work.tries.append(ProofTry(
            len(work.tries) + 1, result, refusal, printable(explanation, 20_000),
            hashlib.sha256(source).hexdigest() if source is not None else None,
            total_cost([reply, checked]) if checked is not None else reply.cost,
            checked.lean if checked is not None else LeanUse(), reply.usage_reported, reply.agent.provider,
            reply.agent.model, folder))


def _advice(refused: ProofCheck) -> dict[str, str]:
    spent = refused.refusal is Refusal.LIMIT_REACHED or _OUT_OF_MEMORY in refused.detail
    return {"advice": _SPLIT_ADVICE} if spent else {}


def _out_of_time(when: str) -> Step:
    return Step(StepKind.PROOF, StepResult.NOT_RUN, printable(f"The time for this job ended {when}", 20_000),
                _NOTHING, LeanUse())


def _shown(attempts: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The attempts for the next question. The proofs of older ones are left out to save space."""
    first = len(attempts) - _FULL_ATTEMPTS
    return [{key: value for key, value in row.items() if index >= first or key != "lean"}
            for index, row in enumerate(attempts)]
