"""Look for a proof of one statement: earlier proofs first, then a model that writes it in small pieces.

The writer is asked about one function at a time, starting with the one the statement is about. It answers
with lemmas, or says which lemmas about a called function it needs first. Those are then asked for in the
same way, so they are proved before anything that rests on them. A piece that compiles is kept. Only the
finished proof is exported and checked by the kernels, and only that check is evidence.

The writer is not told which finding the statement answers, who reported it, or what anyone thinks of it.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
import re
import threading
import time
from typing import Any, Protocol

from appsec_review.guidance.compose import text_sha256
from appsec_review.inference import Infer, ModelOutputError, ModelRequest, ModelResult, parse_model_payload
from appsec_review.lean import validate_lean_document
from appsec_review.lean.asking import ModelAgent, Reply, printable
from appsec_review.lean.determination.checker import Compiled, ProofCheck, ProofModule, Question, Refusal
from appsec_review.lean.determination.facts import FactStatement
from appsec_review.lean.determination.identity import Cost
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.result import ProofEvidence
from appsec_review.lean.determination.rounds import total_cost
from appsec_review.lean.extract.library import IMPORT, support_modules
from appsec_review.lean.determination.library_module import MAPS
from appsec_review.lean.map_lemmas import map_lemma_statements, map_lemmas, with_map_lemmas
from appsec_review.lean.map_lemmas.shapes import OPENED, map_functions

from .inputs import Ground
from .measure import Meter
from .pieces import CONTENTS, THEOREM, Draft, Lemma, Piece, Shelf, assemble, read_draft
from .records import LeanUse, ProofTry, Step, StepKind, StepResult, TryResult
from .settings import DeterminationSettings

WORKER_ID = "lean_proof_writer"
ANSWER_FILE = "lean-proof-answer.schema.json"
AGENT_NAME = "proof-writer"
#: The rules, the skill, ``CxxModel`` and the list of general lemmas, which are the same for every question.
FIXED_TEXT = "lean-proof-writer"
#: Earlier attempts that are shown with their full text. Of older ones only the error is shown.
_FULL_ATTEMPTS = 2
#: Room for the bodies of called functions. Of the others only the parameters are shown.
_CALLED_CHARACTERS = 40_000
#: A function that a lemma speaks about.
_NAMED = re.compile(r"(Model\.[\w.]+)\.run\b")
_EARLIER_CHARACTERS = 60_000
_OUT_OF_MEMORY = "excessive memory consumption"
_SPLIT_ADVICE = ("Lean ran out of memory or time, which says nothing about whether the lemma holds. Move the "
                 "arithmetic out of the large proof into small separate lemmas about plain variables, with only the "
                 "hypotheses they need, and prove one lemma for each called function.")
_NOTHING = Cost(cost_microusd=0)

Provable = FrozenProposition | FactStatement


@dataclass(frozen=True, slots=True)
class KnownProof:
    """A proof that was accepted before. ``statement_sha256`` is what it proved, if that is still known."""

    theorem: str
    modules: tuple[ProofModule, ...]
    statement_sha256: str | None

    @classmethod
    def of(cls, proof: ProofEvidence, sources: Mapping[str, bytes], statement_sha256: str | None) -> KnownProof | None:
        """The proof with the kept text of its modules, or null if one of them is gone."""
        if any(row.sha256 not in sources for row in proof.modules):
            return None
        return cls(proof.theorem, tuple(ProofModule(row.module, sources[row.sha256].decode()) for row in proof.modules),
                   statement_sha256)


@dataclass(frozen=True, slots=True)
class Need:
    """A lemma that a proof needs about a function its own function calls."""

    function: str
    lemma: str


@dataclass(frozen=True, slots=True)
class Answer:
    """One of three things: lemmas, a request for lemmas about called functions, or what is ``missing``."""

    draft: Draft | None
    needs: tuple[Need, ...]
    missing: str | None
    rationale: str


@dataclass(frozen=True, slots=True)
class Attempt:
    """What became of looking for a proof. ``checked`` is the last answer of the kernels, if there was any.

    The last step says why there is no evidence.
    """

    checked: ProofCheck | None
    steps: tuple[Step, ...]

    @property
    def evidence(self) -> ProofEvidence | None:
        return self.checked.evidence if self.checked is not None else None


class Checks(Protocol):
    def prepare(self, statement: Provable) -> Question: ...
    def check(self, question: Question, theorem: str, proof: Sequence[ProofModule]) -> ProofCheck: ...
    def compile_module(self, question: Question | None, modules: Sequence[ProofModule]) -> Compiled: ...


class Store(Protocol):
    """Keeps the files behind a step."""

    def text(self, name: str, text: str) -> None: ...
    def document(self, name: str, document: Mapping[str, Any]) -> str: ...


@dataclass(frozen=True, slots=True)
class Limits:
    """``tries`` is for each function that needs lemmas, and ``seconds`` for each statement."""

    tries: int
    seconds: int


def read_answer(raw: Any, asked: Mapping[str, Any], repository_root: Path) -> tuple[Answer | None, tuple[str, ...]]:
    """The answer, or what is wrong with its form. Whether a proof holds is for the checker to say."""
    if not isinstance(raw, Mapping):
        return None, ("the answer is not a JSON object",)
    if errors := validate_lean_document(ANSWER_FILE, raw, repository_root):
        return None, tuple(errors)
    if raw["answer"] == "gave_up":
        return Answer(None, (), raw["missing"], raw["rationale"]), ()
    if raw["answer"] == "needs":
        known = {row["module"] for row in asked["called"]}
        if unknown := sorted({row["function"] for row in raw["needs"]} - known):
            return None, (f"needs: {unknown[0]} is not one of the modules in called",)
        return Answer(None, tuple(Need(**row) for row in raw["needs"]), None, raw["rationale"]), ()
    if problems := tuple(_form_problems(raw, asked)):
        return None, problems
    return Answer(read_draft(raw, last="theorem" not in asked), (), None, raw["rationale"]), ()


def _form_problems(raw: Mapping[str, Any], asked: Mapping[str, Any]) -> Iterable[str]:
    names = [row["name"] for row in raw["lemmas"]]
    if len(set(names)) != len(names):
        yield "lemmas: two of them have the same name"
    for row in raw["lemmas"]:
        if (row["statement"] is None) != (row["name"] == THEOREM):
            yield f"lemmas: statement must be null for {THEOREM} and only there, but not so for {row['name']}"
    if THEOREM in names:
        if "theorem" not in asked:
            yield f"lemmas: {THEOREM} was not asked for, only lemmas about the function"
        elif names[-1] != THEOREM or raw["more"]:
            yield f"lemmas: {THEOREM} must be the last one, and more must then be false"
    texts = [raw["definitions"] or "", *(row["proof"] for row in raw["lemmas"])]
    if any(re.search(r"^\s*(?:module\s*$|(?:public\s+|meta\s+)*import\b)", text, re.M) for text in texts):
        yield "the answer must not contain an import, because the needed ones are added to it"


def joined(infer: Infer) -> Infer:
    """Also take lemmas whose text was put together from two parts because the model reached its output limit.

    The transport refuses such an answer when the first part ended inside a string, because a character may be
    missing or repeated there. Lean reads every character of a lemma, so a wrong joint cannot go unnoticed here.
    """
    def call(request: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        try:
            return infer(request, timeout_seconds=timeout_seconds)
        except ModelOutputError as error:
            if error.failure_class != "truncated_output" or error.raw_response_truncated:
                raise
            try:
                answer = parse_model_payload(error.raw_response or "", request.schema)
            except ModelOutputError:
                raise error from None
            if answer.get("answer") != "lemmas":
                raise
            usage = error.usage or {}
            return ModelResult(answer, usage.get("input_tokens"), usage.get("output_tokens"),
                               usage.get("cache_tokens"), raw_response=error.raw_response,
                               cache_write_tokens=usage.get("cache_write_tokens"))
    return call


class ProofWriter(ModelAgent[Answer]):
    """The model that writes proofs. It never shares a session with the checker of the statement."""

    def __init__(self, repository_root: Path, run_root: Path, settings: DeterminationSettings, infer: Infer,
                 job_id: str | None = None) -> None:
        super().__init__(repository_root, run_root, WORKER_ID, AGENT_NAME, profile=settings.model,
                         retry=settings.retry, infer=joined(infer),
                         read=lambda raw, asked: read_answer(raw, asked, repository_root), job_id=job_id,
                         fixed_text_name=FIXED_TEXT)


class _Stop(Exception):
    """Ends the search for one statement."""

    def __init__(self, result: StepResult, detail: str) -> None:
        super().__init__(detail)
        self.result, self.detail = result, detail


class _Spent(_Stop):
    """A group used all its tries. For lemmas about a called function that does not end the search."""

    def __init__(self, detail: str) -> None:
        super().__init__(StepResult.SPENT, detail)


def known_texts(statement: Provable, model: Mapping[str, str]) -> dict[str, str]:
    """The modules that a proof of the statement can rest on: those of the model, its library and its statement."""
    return {**model, **support_modules(), **{row.name: row.source for row in statement.statement.modules}}


def reached(texts: Mapping[str, str], start: Iterable[str]) -> list[str]:
    """The modules of ``texts`` that these modules use, themselves included."""
    found, waiting = [], list(start)
    while waiting:
        name = waiting.pop()
        if name in texts and name not in found:
            found.append(name)
            waiting.extend(IMPORT.findall(texts[name]))
    return sorted(found)


@dataclass
class _Work:
    """One statement being proved. ``cost`` and ``lean`` are what the next step still has to account for.

    ``pieces`` are the kept ones that mention the statement, so nothing else can use them. ``blocked``
    has the called functions about which nothing could be proved. ``notes`` are for whoever reads the result.
    """

    ground: Ground
    statement: Provable
    folder: str
    shelf: Shelf
    deadline: float
    limited: str
    texts: dict[str, str]
    question: Question | None = None
    checked: ProofCheck | None = None
    cost: Cost = _NOTHING
    lean: LeanUse = LeanUse()
    tries: list[ProofTry] = field(default_factory=list)
    pieces: list[Piece] = field(default_factory=list)
    blocked: dict[str, str] = field(default_factory=dict)
    notes: list[str] = field(default_factory=list)

    def step(self, kind: StepKind, result: StepResult, detail: str) -> Step:
        cost = total_cost([_Costed(self.cost), *self.tries])
        lean = sum((row.lean for row in self.tries), self.lean)
        done = Step(kind, result, printable(detail, 20_000), cost, lean, self.folder, tuple(self.tries))
        self.cost, self.lean, self.tries = _NOTHING, LeanUse(), []
        return done

    @property
    def model(self) -> Mapping[str, str]:
        return self.ground.component.modules

    @property
    def contents(self) -> list[str]:
        """Those of ``CONTENTS`` that the statement brings."""
        return [name for name in CONTENTS if name in self.texts]

    @property
    def shared(self) -> tuple[Piece, ...]:
        """The kept pieces that a lemma about a called function can use."""
        return tuple(row for row in self.shelf.pieces if set(row.contents) <= set(self.contents))

    @property
    def kept(self) -> tuple[Piece, ...]:
        """Each piece comes after those it uses, because a shared one never uses one about the statement."""
        return *self.shared, *self.pieces

    def offered(self, function: str) -> int:
        return sum(row.function == function and row.offers for row in self.shared)


@dataclass
class _Group:
    """Lemmas being proved about one function, or the proof of the statement if nothing is ``wanted``.

    ``functions`` are modules of the model, the one it is about first. A statement about several compiled
    versions has several. ``offered`` counts the pieces about each called function when the writer was asked.
    """

    functions: tuple[str, ...]
    wanted: tuple[str, ...] = ()
    known: KnownProof | None = None
    refused: int = 0
    asked: int = 0
    last: str = ""
    made: list[str] = field(default_factory=list)
    answers: list[dict[str, Any]] = field(default_factory=list)
    attempts: list[dict[str, Any]] = field(default_factory=list)
    offered: dict[str, int] = field(default_factory=dict)

    @property
    def whole(self) -> bool:
        return not self.wanted

    @property
    def name(self) -> str:
        return self.functions[0]


@dataclass(frozen=True, slots=True)
class _Costed:
    cost: Cost


@dataclass(frozen=True, slots=True)
class _Checked:
    """``problem`` means that the checker did not finish, which says nothing about the proof."""

    done: ProofCheck | Compiled | None
    problem: str | None
    cost: Cost
    lean: LeanUse

    @property
    def refusal(self) -> Refusal | None:
        return self.done.refusal if self.done is not None else None


class ProofSearch:
    """``checks`` has the checker of each component. Several threads may search at the same time.

    ``sources`` holds the text of every module of an accepted proof by its digest. When two claims ask for
    the same statement, they take turns, and the proof of the first is tried for the second before anyone
    is asked. Lemmas that do not mention a statement are shared by all searches in the same component.

    The first question is answered before any other is asked. It puts the fixed text into the provider's
    cache, and questions that start together could each pay for that.
    """

    def __init__(self, checks: Mapping[str, Checks], writer: ProofWriter, store: Store, meter: Meter,
                 limits: Limits) -> None:
        self.checks, self.writer, self.store, self.meter, self.limits = checks, writer, store, meter, limits
        self.sources: dict[str, bytes] = {}
        self._given = {row["sha256"] for row in writer.fixed_text.files}
        self._first, self._cached = threading.Lock(), False
        self._shelves: dict[str, Shelf] = {}
        self._proved: dict[str, KnownProof] = {}
        self._turns: dict[str, threading.Lock] = {}

    def shelf(self, contract_id: str) -> Shelf:
        """The lemmas about one component's model that every search in it can use."""
        return self._shelves.setdefault(contract_id, Shelf())

    def __call__(self, ground: Ground, statement: Provable, known: Sequence[KnownProof], folder: str,
                 deadline: float) -> Attempt:
        with self._turns.setdefault(statement.statement_sha256, threading.Lock()):
            own = time.monotonic() + self.limits.seconds
            work = _Work(ground, statement, folder, self.shelf(ground.contract_id),
                         min(own, deadline), "statement" if own < deadline else "job",
                         known_texts(statement, ground.component.modules))
            steps = self._steps(work, known)
        return Attempt(work.checked, tuple(steps))

    def _steps(self, work: _Work, known: Sequence[KnownProof]) -> list[Step]:
        if time.monotonic() > work.deadline:
            return [_out_of_time("The time for this job ended before a proof was looked for")]
        problem = None
        with self.meter.measure() as use:
            try:
                work.question = self._checks(work).prepare(work.statement)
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

    def _checks(self, work: _Work) -> Checks:
        return self.checks[work.ground.contract_id]

    # -- the checker

    def _run(self, work: _Work, proof: Sequence[ProofModule], file: str, theorem: str | None,
             needs_statement: bool = True) -> _Checked:
        """Check a proof of ``theorem``, or only compile the last module when there is none yet."""
        modules = with_map_lemmas(proof)
        self.store.text(f"{file}.lean", modules[-1].text)
        done = problem = None
        with self.meter.measure() as use:
            try:
                if theorem is not None:
                    done = self._checks(work).check(work.question, theorem, modules)
                else:
                    done = self._checks(work).compile_module(work.question if needs_statement else None, modules)
            except Exception as error:  # noqa: BLE001 - it affects this statement only
                problem = f"{type(error).__name__}: {error}"
        if done is not None:
            self.store.text(f"{file}.json", done.log_path.read_text("utf-8"))
        if isinstance(done, ProofCheck):
            work.checked = done
            if done.evidence is not None:
                self._accept(work, done.evidence, modules)
        return _Checked(done, problem, use.cost, use.lean_use)

    def _accept(self, work: _Work, evidence: ProofEvidence, modules: Sequence[ProofModule]) -> None:
        texts = {row.sha256: row.text.encode() for row in modules}
        self.sources |= {name: texts[name] for name in evidence.source_sha256s}
        self._proved[work.statement.statement_sha256] = KnownProof.of(
            evidence, texts, work.statement.statement_sha256)

    def _rerun(self, work: _Work, known: Sequence[KnownProof]) -> Step:
        """Check earlier proofs against the statement as it is now."""
        refusals = []
        for number, proof in enumerate(known, 1):
            checked = self._run(work, proof.modules, f"{work.folder}/earlier/{number:02d}/proof", proof.theorem)
            work.cost, work.lean = total_cost([_Costed(work.cost), checked]), work.lean + checked.lean
            if checked.done is None:
                return work.step(StepKind.RERUN, StepResult.FAILED,
                                 f"An earlier proof could not be checked: {checked.problem}")
            if checked.refusal is None:
                return work.step(StepKind.RERUN, StepResult.FOUND,
                                 "An earlier proof was checked again and holds for this statement.")
            refusals.append(f"{checked.refusal}: {checked.done.detail}")
        return work.step(StepKind.RERUN, StepResult.NOT_FOUND,
                         "The earlier proof was not accepted again. " + "\n".join(refusals))

    # -- the search

    def _search(self, work: _Work, known: KnownProof | None) -> list[Step]:
        """Prove the statement, or say why that ended."""
        roots = tuple(name for name in work.statement.statement.imports if name in work.model)
        if MAPS in work.contents:
            self._about_maps(work, roots)
        try:
            missing = self._prove(work, _Group(roots, known=known))
        except _Stop as stop:
            return self._ended(work, stop.result, stop.detail)
        if missing is not None:
            return self._ended(work, StepResult.NOT_FOUND,
                               f"The proof writer sees no way to a proof. What is missing: {missing}")
        return self._ended(work, StepResult.FOUND, f"Accepted after {len(work.tries)} answers.")

    @staticmethod
    def _ended(work: _Work, result: StepResult, detail: str) -> list[Step]:
        if result is not StepResult.FOUND:
            detail += "".join(f"\nNothing could be proved about {name}: {why}" for name, why in work.blocked.items())
        detail += "".join(f"\n{row}" for row in work.notes)
        if result is not StepResult.NOT_RUN:
            return [work.step(StepKind.PROOF, result, detail)]
        ran = work.tries or work.cost.ran
        return [*([work.step(StepKind.PROOF, StepResult.SPENT, detail)] if ran else []), _out_of_time(detail)]

    def _about_maps(self, work: _Work, roots: Sequence[str]) -> None:
        """Put lemmas about the model's own ``std::map`` functions on the shelf. Code writes them and Lean checks them.

        They only save questions. Without one the search goes on, and its result says why there is none.
        """
        made = map_functions(work.model, roots)
        without = {f"{row.function} ({row.cpp_name})": row.reason for row in made.unknown}
        written = 0
        turn = work.shelf.turn(MAPS)
        if not turn.acquire(timeout=min(max(work.deadline - time.monotonic(), 0), threading.TIMEOUT_MAX)):
            return
        try:
            for row in made.found:
                draft = Draft(OPENED, tuple(Lemma(one.name, one.statement, one.proof, one.offered) for one in row.lemmas))
                known = any(piece.function == row.function and piece.draft == draft for piece in work.shared)
                if not known and row.function not in work.shelf.refused:
                    if time.monotonic() > work.deadline:
                        break
                    piece = assemble(draft, work.shelf.new_name(row.function), (row.function,), (), None)
                    checked = self._run(work, [piece.module], f"{work.folder}/maps/{piece.name}", None)
                    work.cost, work.lean = total_cost([_Costed(work.cost), checked]), work.lean + checked.lean
                    if checked.done is None:
                        without[row.function] = f"The checker failed: {checked.problem}"
                        break
                    if checked.refusal is None:
                        work.shelf.keep(piece)
                        known = True
                    else:
                        work.shelf.refused[row.function] = f"{checked.refusal}: {piece.located(checked.done.detail)}"
                written += known
                if not known:
                    without[row.function] = work.shelf.refused[row.function]
        finally:
            turn.release()
        if written:
            work.notes.append(f"Functions of std::map with lemmas written by code: {written}.")
        work.notes += [f"No lemmas written by code about {name}: {why}" for name, why in without.items()]

    def _prove(self, work: _Work, group: _Group) -> str | None:
        """Ask until the group is proved. The result is what is missing when the writer gives up."""
        while True:
            self._check_limits(work, group)
            reply, folder = self._ask(work, group)
            answer = reply.answer
            if answer.missing is not None:
                self._note(work, group, reply, folder, TryResult.GAVE_UP, f"{answer.missing}\n{answer.rationale}")
                return answer.missing
            if answer.draft is None:
                self._note(work, group, reply, folder, TryResult.ASKED_FOR_LEMMAS, "\n".join(
                    f"{row.function}: {row.lemma}" for row in answer.needs))
                group.refused += group.asked > 0
                group.asked += 1
                group.answers = self._provide(work, group, answer.needs)
            elif self._try(work, group, reply, answer.draft, folder):
                return None

    def _check_limits(self, work: _Work, group: _Group) -> None:
        about = "the statement" if group.whole else f"the lemmas about {group.name}"
        if time.monotonic() > work.deadline:
            raise _Stop(StepResult.NOT_RUN, f"The time for this {work.limited} ended after {len(work.tries)} answers, "
                                            f"during the proof of {about}. {group.last}")
        if max(group.refused, len(group.made)) >= self.limits.tries:
            raise _Spent(f"The {self.limits.tries} tries for the proof of {about} are used up. {group.last}")

    def _ask(self, work: _Work, group: _Group) -> tuple[Reply[Answer], str]:
        """A usable answer and the folder it is kept in. Answers without the right form count as tries."""
        asked = self._request(work, group)
        try:
            with self._after_the_first(work):
                replies = self.writer.answer(asked, (), work.folder, self.writer.retry.max_attempts)
        except _Stop:
            raise
        except Exception as error:  # noqa: BLE001 - the other claims are still wanted
            raise _Stop(StepResult.FAILED, f"The model could not be asked: {type(error).__name__}: {error}") from error
        folder = ""
        for reply in replies:
            folder = f"{work.folder}/tries/{len(work.tries) + 1:02d}"
            self.store.document(f"{folder}/asked.json", dict(reply.asked))
            self.store.document(f"{folder}/answered.json", {"answered": reply.answered})
            if reply.answer is None:
                group.refused += 1
                self._note(work, group, reply, folder, TryResult(reply.fault or TryResult.MODEL_FAILED),
                           reply.explanation)
        if replies[-1].answer is None:
            raise _Stop(StepResult.FAILED, f"The model gave no usable answer: {replies[-1].explanation}")
        return replies[-1], folder

    @contextmanager
    def _after_the_first(self, work: _Work) -> Iterator[None]:
        if self._cached:
            yield
            return
        if not self._first.acquire(timeout=min(max(work.deadline - time.monotonic(), 0), threading.TIMEOUT_MAX)):
            raise _Stop(StepResult.NOT_RUN, f"The time for this {work.limited} ended while the first question of "
                                            "this job was being answered")
        if self._cached:
            self._first.release()
            yield
            return
        try:
            yield
        finally:
            self._cached = True
            self._first.release()

    def _request(self, work: _Work, group: _Group) -> dict[str, Any]:
        """What the writer sees besides its fixed text: this function, the lemmas it can use, its last attempts."""
        frozen, support = work.statement.statement, set(work.texts) - set(work.model)
        start = (*group.functions, *(frozen.imports if group.whole else work.contents))
        called = _callees(work, group.functions)
        group.offered = {name: work.offered(name) for name in called}
        lemmas = [row.shown(row.name in group.made) for row in work.kept
                  if row.name in group.made or row.offers and row.function in {*group.functions, *called}]
        if group.whole:
            goal = {"theorem": THEOREM, "statement": {"constant": frozen.constant, "lean": frozen.source,
                                                      "meaning": list(work.statement.reading)}}
        else:
            goal = {"wanted": list(group.wanted)}
        return {
            **goal, "model": {name: work.model[name] for name in group.functions},
            "called": _called({name: work.model[name] for name in called}),
            "library": {name: work.texts[name] for name in reached(work.texts, start)
                        if name in support and text_sha256(work.texts[name]) not in self._given},
            **({"map_lemmas": map_lemma_statements()} if MAPS in work.contents else {}),
            "lemmas": lemmas, "answers": group.answers,
            "attempts": _shown(group.attempts), "tries_left": self.limits.tries - group.refused,
            **({"earlier_proof": _earlier(group.known)} if group.known is not None else {}),
        }

    def _provide(self, work: _Work, group: _Group, needs: Sequence[Need]) -> list[dict[str, Any]]:
        """Have the lemmas proved that this group asked for, and say what came of it."""
        wanted: dict[str, list[str]] = {}
        for need in needs:
            wanted.setdefault(need.function, []).append(need.lemma)
        return [{"function": name, "wanted": rows, "answer": self._lemmas(work, name, tuple(rows), group.offered[name])}
                for name, rows in wanted.items()]

    def _lemmas(self, work: _Work, function: str, wanted: tuple[str, ...], offered: int) -> str:
        """Prove lemmas about a called function, unless another search did so since this one last asked."""
        turn = work.shelf.turn(function)
        if not turn.acquire(timeout=min(max(work.deadline - time.monotonic(), 0), threading.TIMEOUT_MAX)):
            raise _Stop(StepResult.NOT_RUN, f"The time for this {work.limited} ended while another proof was working "
                                            f"on lemmas about {function}")
        try:
            if function not in work.shelf.closed:
                if work.offered(function) > offered:
                    return "Other lemmas about this function were proved in the meantime. They are listed in lemmas."
                part = _Group((function,), wanted)
                try:
                    missing = self._prove(work, part)
                except _Spent as spent:
                    if part.made:
                        return f"Only part of it could be proved. {spent.detail}"
                    work.shelf.closed[function] = spent.detail
                else:
                    if missing is None:
                        return "Lemmas about this function were proved. They are listed in lemmas."
                    return f"The wanted lemmas could not be proved. What is missing: {missing}"
            work.blocked[function] = work.shelf.closed[function]
            return f"No further lemmas about this function will be tried. {work.shelf.closed[function]}"
        finally:
            turn.release()

    def _try(self, work: _Work, group: _Group, reply: Reply[Answer], draft: Draft, folder: str) -> bool:
        """Compile the lemmas, or check the whole proof when it is there. True when the group is done."""
        piece, checked = self._compile(work, group, draft, f"{folder}/proof")
        if checked.done is None:
            self._note(work, group, reply, folder, TryResult.TOOL_FAILED, checked.problem or "", checked, piece)
            raise _Stop(StepResult.FAILED, f"A proof could not be checked: {checked.problem}")
        if checked.refusal is None:
            result = TryResult.ACCEPTED if draft.proves_statement else TryResult.KEPT
            self._note(work, group, reply, folder, result, reply.answer.rationale, checked, piece, len(draft.lemmas))
            if not draft.proves_statement:
                self._keep(work, group, piece)
                group.attempts, group.last = [], ""
            return draft.proves_statement or not (group.whole or draft.more)
        message = printable(piece.located(checked.done.detail))
        sound, checked = self._salvage(work, group, piece, checked, f"{folder}/kept")
        self._note(work, group, reply, folder, TryResult.REFUSED, message, checked, piece, len(sound))
        group.refused += 1
        group.last = f"The last answer was refused: {checked.refusal}: {message}"
        group.attempts.append({
            "refused_because": checked.refusal, "message": message, **_advice(checked.refusal, message),
            "kept": sorted(sound), "definitions": draft.definitions,
            "lemmas": [{"name": row.name, "statement": row.statement, "proof": row.proof} for row in draft.lemmas
                       if row.name not in sound]})
        return False

    def _compile(self, work: _Work, group: _Group, draft: Draft, file: str) -> tuple[Piece, _Checked]:
        kept = work.kept if group.whole else work.shared
        piece = assemble(draft, work.shelf.new_name(group.name), group.functions, kept,
                         work.statement.statement if group.whole else None)
        theorem = f"{piece.namespace}.{THEOREM}" if draft.proves_statement else None
        needs_statement = piece.about_statement or bool(piece.contents)
        before = [row.module for row in kept if piece.about_statement or
                  not row.about_statement and (needs_statement or not row.contents)]
        return piece, self._run(work, [*before, piece.module], file, theorem, needs_statement)

    def _salvage(self, work: _Work, group: _Group, piece: Piece, refused: _Checked,
                 file: str) -> tuple[set[str], _Checked]:
        """Keep the lemmas of a refused piece that compile without the others. The check returned has both costs."""
        rest = piece.without_errors(refused.done.detail)
        if rest is None:
            return set(), refused
        smaller, checked = self._compile(work, group, rest, file)
        both = _Checked(refused.done, None, total_cost([refused, checked]), refused.lean + checked.lean)
        if checked.done is None or checked.refusal is not None:
            return set(), both
        self._keep(work, group, smaller)
        return {row.name for row in rest.lemmas}, both

    @staticmethod
    def _keep(work: _Work, group: _Group, piece: Piece) -> None:
        group.made.append(piece.name)
        if piece.about_statement:
            work.pieces.append(piece)
        else:
            work.shelf.keep(piece)

    @staticmethod
    def _note(work: _Work, group: _Group, reply: Reply[Answer], folder: str, result: TryResult, explanation: str,
              checked: _Checked | None = None, piece: Piece | None = None, kept: int = 0) -> None:
        work.tries.append(ProofTry(
            len(work.tries) + 1, group.name, result, checked.refusal if checked is not None else None,
            printable(explanation, 20_000), piece.module.sha256 if piece is not None else None, kept,
            total_cost([reply, checked]) if checked is not None else reply.cost,
            checked.lean if checked is not None else LeanUse(), reply.usage_reported, reply.agent.provider,
            reply.agent.model, folder, reply.cache_tokens, reply.cache_write_tokens, reply.refused_by))


def _callees(work: _Work, functions: Sequence[str]) -> list[str]:
    """What these functions call, then what is behind that: the nearest first, and only what still has room.

    Where there are lemmas about a function, its code is not needed: only what those lemmas name is followed.
    """
    found = list(dict.fromkeys(name for row in functions for name in IMPORT.findall(work.model[row])
                               if name in work.model and name not in functions))
    room = _CALLED_CHARACTERS - sum(len(work.model[name]) for name in found)
    for name in found:
        about = [text for row in work.kept if row.function == name and row.offers for text in row.shown(False)["lemmas"]]
        for other in _NAMED.findall("\n".join(about)) if about else IMPORT.findall(work.model[name]):
            if other in work.model and other not in (*functions, *found) and len(work.model[other]) <= room:
                room -= len(work.model[other])
                found.append(other)
    return found


def _called(texts: Mapping[str, str]) -> list[dict[str, str]]:
    """The called functions, with their code as far as there is room, shortest first."""
    room, shown = _CALLED_CHARACTERS, {}
    for name, text in sorted(texts.items(), key=lambda row: (len(row[1]), row[0])):
        room -= len(text)
        head = re.search(r"^def run\b.*?(?=:=)", text, re.M | re.S)
        shown[name] = {"lean": text} if room >= 0 else {"signature": head[0].strip() if head else ""}
    return [{"module": name, **shown[name]} for name in texts]


def _earlier(known: KnownProof) -> dict[str, Any]:
    """An earlier proof, from its theorem backwards as far as there is room. The lemmas about maps are listed anyway."""
    room, shown = _EARLIER_CHARACTERS, []
    general = {row.name for row in map_lemmas()}
    for row in reversed([row for row in known.modules if row.name not in general]):
        room -= len(row.text)
        if room >= 0:
            shown.append({"module": row.name, "lean": row.text})
    return {"theorem": known.theorem, "modules": shown[::-1]}


def _advice(refusal: Refusal | None, message: str) -> dict[str, str]:
    spent = refusal is Refusal.LIMIT_REACHED or _OUT_OF_MEMORY in message
    return {"advice": _SPLIT_ADVICE} if spent else {}


def _out_of_time(detail: str) -> Step:
    return Step(StepKind.PROOF, StepResult.NOT_RUN, printable(detail, 20_000), _NOTHING, LeanUse())


def _shown(attempts: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """The attempts for the next question. The proofs of older ones are left out to save space."""
    first = len(attempts) - _FULL_ATTEMPTS
    return [{key: value for key, value in row.items() if index >= first or key not in ("definitions", "lemmas")}
            for index, row in enumerate(attempts)]
