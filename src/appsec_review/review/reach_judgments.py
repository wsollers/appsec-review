"""Ask a small model about reachability answers that stayed ``unknown``, one call level at a time.

``judge_reachability`` takes the items in scope, asks the reachability core about them, and looks at the paths of the
unknown ones. Each such path has a first step that nobody proved: a function that is assumed to hand untrusted input on
(``hand_back``), or a call that may not happen (``call``). Many items share these steps, so the model judges a step once.
Its answers go back into the core as judgments (``reachability.Judgments``), the core sweeps again, and the next open
steps are asked about, until no item depends on a step without an answer. There is no limit on rounds or questions. Then
come the places where a caller may be missing (``gap``), if they are fewer than the items that only they keep in. Items that
are still unknown after that get one question about their function (``item``). Only these go on without a question: an item
about which the export really knows too little, one whose weakness does harm without any input (``without_input``), one whose
line isn't confirmed as a line of the function in the store (``line_owners``), and one in no function of a C++ build, about
which ``reach_outside_code`` asks.

An item neither goes on nor is ruled out (decision ``held``) if tree-sitter has no usable output for its file, so that nothing
confirms its line: ``file_not_parsed``. Only a proven path lets it go on. One in a C or C++ file that every analysed build
records as not compiled is ``file_not_built``, unless ``allow_files_not_built`` is set. A build that only knows no function of
the file holds nothing: a compiled header without a function looks the same. Unless ``not_reachable_is_proof`` is set, two more
kinds are held. One to which nothing leads is ``no_route_found``. One whose functions all lack a named fact
(``reachability.unknowns``) is ``missing_fact``, its reasons are the facts. No question is asked for a held item. A line that the
output contradicts lets it go on. So does a weakness that does harm without any input, but only if nothing but a named fact is
missing: the item then has the reason ``missing_fact_kept_for_type``.

A yes keeps an item in scope with the basis ``model_judged``. A no counts only when the evidence was shown whole, a second
request that doesn't mention the first answer says no as well, and both cite lines that were shown. Everything else, also
an outage, a spent budget or an invalid answer, leaves the item ``unknown`` and in scope. See
docs/architecture/reachability-core.md.

Requests, workers, waiting, retries, the outage model and stored answers are those of the first check of leads.

Every waiting question is only an id, hashes and a token count. Its source text is read when a model slot is free, and
dropped with the answer, which goes to a file. So the texts in memory depend on the number of slots, not of items.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
from itertools import chain, pairwise
import json
import logging
import os
from pathlib import Path, PurePosixPath
import tempfile
import threading
import time
from types import SimpleNamespace
from typing import Any, NamedTuple, Protocol

from appsec_review.inference.errors import ExecutionLimit
from appsec_review.reachability.cuts import Cuts, Found
from appsec_review.reachability.query import (BASES, NOT_HERE, OUTSIDE_FUNCTIONS, View, answer_items, locate, not_here,
                                              open_programs, view_of)
from appsec_review.reachability.store import GAPS, OWN, Meter, Program, Progress, publish, short_name
from appsec_review.reachability.sweep import (CERTAIN, CLOSED, HANDED_BACK, HOLDS, NOTHING, OUTSIDE, POINTED, POSSIBLE,
                                              PROGRAM, UNCOVERED, Graph, Judgments, VerifiedGraphs, run, sweep)
from appsec_review.reachability.sweep import GAP as BEHIND_GAP
from appsec_review.review.budget import JobBudget
from appsec_review.review.identity import sha256_hex
from appsec_review.review.issue_stream import NO_FUNCTION_THERE, NO_TRACE
from appsec_review.review.lead_first_check import _Check, _Entry, read_items
from appsec_review.review.lead_first_check_sources import Look, SourceBlock
from appsec_review.review.lead_triage import (ROLE, UNTRUSTED_NOTICE, TriageGuidance, _TriageCallAccounting,
                                              estimated_tokens, load_triage_guidance, run_queue)
from appsec_review.review.line_owners import C_FAMILY, FILE_NOT_PARSED, Function, ParsedFile
from appsec_review.review.reach_judgment_settings import ReachJudgmentSettings
from appsec_review.review.reach_missing_facts import GOES_ON, MissingFacts
from appsec_review.review.without_input import MISSING_FACT_KEPT, reason_without_input
from appsec_review.runtime.capacity import Slots, model_slots
from appsec_review.storage.shared import SharedArtifacts

DECISION = "appsec-review/reachability-decision/1"
SUMMARY = "appsec-review/reachability-decision-summary/1"
ESTIMATE = "appsec-review/reachability-decision-estimate/1"
JUDGMENT = "appsec-review/reachability-judgment/1"
RESULT_SCHEMA = "appsec-review/reach-judgment-result/1"
RESULT_SCHEMA_NAME = "reach-judgment-result"
GUIDANCE_ROLE = "reach_judge"               # its calls are made, counted and priced as ``lead_triager`` calls
TASK = "judge_reachability_step"
YES, NO, CANNOT_TELL = ANSWERS = ("yes", "no", "cannot_tell")
HAND_BACK, CALL, GAP, ITEM = "hand_back", "call", "gap", "item"
ONLY_WHOLE = (GAP, ITEM)                    # only a no helps here, so they aren't asked if a no couldn't count
NO_ROUTE_FOUND, MISSING_FACT, UNPARSED, UNBUILT = HELD = ("no_route_found", "missing_fact", "file_not_parsed", "file_not_built")
STATES = ("reachable", "model_judged", "unknown", "set_aside_by_model", "not_reachable", *HELD)
DECISIONS = {"set_aside_by_model": "set_aside", "not_reachable": "set_aside", **dict.fromkeys(HELD, "held")}
NOT_COMPILED = frozenset(("source_file_not_compiled",))     # all that a build says about a file that it proves to be no part of it
NO_ROUTE_MEANING = "No route from untrusted input was found in the analysed builds. This doesn't rule one out."
UNPROVED = "ruled_out_without_proof"         # a fault: the answers that count as noes aren't all known, so the item goes on
ASKED_REASON_CHARS = 240

# What one question shows. A no about evidence with something left out doesn't count.
READERS, SIGNATURE_LINES, PLACES, PLACES_LOOKED_AT = 8, 8, 6, 200
PATH_SOURCES, PATH_SOURCE_LINES, PATH_STEPS = 6, 80, 40
GAP_CONTEXT = 20                            # lines before and after a place where a caller may be missing
CALL_CONTEXT = 2                            # the same for a call through a pointer or a place that takes an address

RELATION = {
    "virtual_call": "a virtual call that may run this override",
    "call_by_name": "a call of a function with this name; the analysis doesn't know of which class",
    "pointer_call": "a call through a pointer that may hold this function",
    "callback": "the target is passed on as a callback here",
    "address_taken": "the target's address is taken here",
    "thread_start_possible": "a thread is started here that may run the target",
    "data_table": "a table that holds the target is used here",
    "binary_call": "the compiled program has a call or a reference here that may run the target",
}
OPEN_ORDERS = (POSSIBLE, HANDED_BACK)
TOKENS = ("input_tokens", "output_tokens")
Subject = tuple[int, str, tuple[str, ...]]      # number of the build, kind of question, keys of the functions
Read = Callable[[], SourceBlock | None]
_LOG = logging.getLogger(__name__)


class FunctionSources(Protocol):
    """Source lines by path, as ``reach_judgment_sources.AcceptedFunctionSources`` gives them. Called from several threads."""

    def block(self, path: str, first: int, last: int, *, name: str, limit: int, around: int | None = None
              ) -> SourceBlock | None: ...

    def lines(self, path: str, line: int, context: int) -> SourceBlock | None: ...

    def parsed(self, path: str, *, name: str) -> ParsedFile | None: ...


def load_reach_judgment_guidance(repository_root: Path) -> TriageGuidance:
    return load_triage_guidance(repository_root, role=GUIDANCE_ROLE, task_id=TASK)


class _Place(NamedTuple):
    """Where the export says that a caller may be missing."""

    path: str
    line: int
    reason: str
    detail: str


class _Looked(NamedTuple):
    """What came of one request about a question. The answer itself is in the file of answers."""

    answer: str | None
    place: int | None = None
    reused: bool = False
    uncited: bool = False               # it cited a line that isn't there
    cause: str | None = None            # why there is no answer
    detail: str | None = None


@dataclass(slots=True)
class _Question:
    """A question without its text, which ``_Step.shown`` makes again from the first of ``subjects``."""

    id: str
    kind: str
    evidence: tuple[str, str]           # hashes of what the first and the second look show
    tokens: int
    whole: bool                         # everything that a no depends on is shown
    status: str | None = None           # why the answer has no effect
    effect: str | None = None
    level: int | None = None
    items: int = 0
    subjects: list[Subject] = field(default_factory=list)
    looks: list[_Looked] = field(default_factory=list)


@dataclass(slots=True)
class _Evidence:
    """What a question shows, before the source is read. A no counts only if all of ``needed`` is there and whole."""

    content: dict[str, Any]
    main: Read | None
    needed: list[Read] = field(default_factory=list)
    signatures: list[Read] = field(default_factory=list)    # needed as well, but the first lines are enough
    extra: list[Read] = field(default_factory=list)
    whole: bool = True


@dataclass(slots=True)
class _Build:
    program: Program
    graph: Graph
    judgments: Judgments
    view: View
    marks: bytes                        # those of the first sweep, before any answer
    gap_rows: dict[int | str, set[_Place]] = field(default_factory=dict)


class _Answers:
    """Answers in an unnamed file next to the output, so that they don't pile up in memory."""

    def __init__(self, folder: Path):
        self.file = tempfile.TemporaryFile(dir=folder)
        self.lock = threading.Lock()

    def __enter__(self) -> _Answers:
        return self

    def __exit__(self, *_: object) -> None:
        self.file.close()

    def add(self, answer: Mapping[str, Any]) -> int:
        with self.lock:
            place = self.file.seek(0, os.SEEK_END)
            self.file.write(json.dumps(answer).encode() + b"\n")
            return place

    def at(self, place: int) -> dict[str, Any]:
        with self.lock:
            self.file.seek(place)
            return json.loads(self.file.readline())


class _Waiting(_Entry):
    """An entry whose text is there only while it is asked about, and whose answer is kept in the file."""

    __slots__ = ("answers", "place")

    def __init__(self, answers: _Answers, question: _Question, evidence: str, fingerprint: str):
        self.answers = answers
        super().__init__(SimpleNamespace(observation_id=question.id), Look(), {}, {}, evidence,  # type: ignore[arg-type]
                         fingerprint, question.tokens)

    @property
    def answer(self) -> dict[str, Any] | None:
        return None if self.place is None else self.answers.at(self.place)

    @answer.setter
    def answer(self, answer: Mapping[str, Any] | None) -> None:
        self.place: int | None = None if answer is None else self.answers.add(answer)


class _Judge(_Check):
    """The first check's way of asking, with other questions."""

    rule = "appsec-review/reach-judgment/1"
    result_schema = RESULT_SCHEMA
    object_schema = "appsec-review/reach-judgment-object/1"
    namespace = "reach-judgment"
    task = TASK

    def __init__(self, **fields: Any):
        super().__init__(**fields)
        self.shown: Callable[[str], tuple[dict[str, Any], tuple[SourceBlock, ...]] | None] = lambda _question: None
        self.tokens: Counter[str] = Counter()

    def _batch(self, batch_id: str, group: list[_Entry], stage: str) -> tuple[list[dict[str, Any]], int]:
        """Runs when a slot is free: only now the questions of the batch get their text."""
        ready = []
        try:
            for entry in group:
                if not self._over():
                    shown = self.shown(entry.lead.observation_id)
                    if shown is None:
                        entry.cause, entry.detail = "source_unreadable", "the source changed after the question was planned"
                        continue
                    entry.finding, entry.look = shown[0], Look(blocks=shown[1])
                ready.append(entry)
            records, calls = super()._batch(batch_id, ready, stage) if ready else ([], 0)
        finally:
            for entry in group:
                entry.finding, entry.look = {}, Look()
        with self._lock:
            for record in records:
                for attempt in record["attempts"]:
                    self.tokens.update({name: (attempt.get("usage") or {}).get(name) or 0 for name in TOKENS})
        return [], calls

    def usable(self, answer: Mapping[str, Any], entry: _Entry) -> bool:
        return True

    def batch_prefix(self, stage: str) -> str:
        return stage

    def request(self, entries: Sequence[_Entry], stage: str, batch_id: str, *, repair_errors: Sequence[str] = (),
                prior: str | None = None, rejected_output: str | None = None, remediation_attempt: int = 0) -> Any:
        """The same questions make the same request, wherever ``batch_id`` counts them: a restart can then reuse the answer."""
        from appsec_review.inference import ReviewModelRequest
        labels = _labels(entries)
        task_input = {
            "task": self.task, "untrusted": UNTRUSTED_NOTICE,
            "findings": [{"lead_id": entry.lead.observation_id, **entry.finding,
                          "sources": [labels[block] for block in entry.look.blocks]} for entry in entries],
            "sources": {label: block.content() for block, label in labels.items()},
            "answer": {"schema": RESULT_SCHEMA, "one_item_per_lead": True,
                       "lead_ids": [entry.lead.observation_id for entry in entries], "answers": list(ANSWERS),
                       "evidence": "source label and line number, from that finding's own sources",
                       "max_reason_chars": ASKED_REASON_CHARS}}
        profile = self.profile
        return ReviewModelRequest(
            schema=RESULT_SCHEMA, role=ROLE, persona="generalist", stack_profile="generic",
            guidance_bundle_sha256=self.guidance.bundle_sha256, guidance_text=self.guidance.text, task_input=task_input,
            transcript=({"from": "worker", "content": prior[:8000]},) if prior is not None else (),
            provider=profile.provider, model=profile.model, reasoning=profile.reasoning,
            max_input_tokens=profile.max_input_tokens, max_output_tokens=profile.max_output_tokens,
            repair_errors=tuple(repair_errors), cell_id=f"{self.task}-" + sha256_hex(
                {"task": self.task, "evidence": [entry.evidence_sha256 for entry in entries]})[:32],
            rejected_output=rejected_output if rejected_output is not None else prior,
            remediation_attempt=remediation_attempt)

    def read(self, proposal: Any, entries: Sequence[_Entry], problems: dict[str, str]
             ) -> tuple[list[dict[str, Any] | None] | None, list[str]]:
        labels = _labels(entries)
        wanted = {entry.lead.observation_id: {labels[block]: block for block in entry.look.blocks} for entry in entries}

        def accept(lead_id: str, item: Mapping[str, Any]) -> tuple[dict[str, Any] | None, str]:
            """A yes or no that cites something that isn't there is no answer to rely on, so it counts as cannot_tell."""
            cited = [_line(wanted[lead_id].get(place["source"]), place["line"]) for place in item["evidence"]]
            sound = bool(cited) and None not in cited
            given = item["answer"]
            return {"answer": given if sound else CANNOT_TELL, "through": item.get("through"),
                    "evidence": [place for place in cited if place is not None],
                    **({"given": given} if not sound and given != CANNOT_TELL else {})}, ""

        return read_items(proposal, list(wanted), accept, schemas=self.schemas, schema=RESULT_SCHEMA,
                          schema_name=RESULT_SCHEMA_NAME, problems=problems)


def _labels(entries: Sequence[_Entry]) -> dict[SourceBlock, str]:
    labels: dict[SourceBlock, str] = {}
    for entry in entries:
        for block in entry.look.blocks:
            labels.setdefault(block, f"S{len(labels) + 1}")
    return labels


def _line(block: SourceBlock | None, line: int) -> dict[str, Any] | None:
    """A cited line, if it is shown and says something."""
    if block is None or not block.first_line <= line <= block.last_line:
        return None
    text = block.lines[line - block.first_line].partition("|")[2]
    return {"path": block.path, "line": line} if any(map(str.isalnum, text)) else None


def _hash(content: Mapping[str, Any], blocks: Sequence[SourceBlock]) -> str:
    return sha256_hex({**content, "sources": [block.content() for block in blocks]})


def _name(content: Mapping[str, Any], blocks: Sequence[SourceBlock]) -> str:
    return f"q-{_hash(content, blocks)[:16]}"


def _tokens(content: Mapping[str, Any], blocks: Sequence[SourceBlock]) -> int:
    shown = {**content, "sources": [block.content() for block in blocks]}
    return len(json.dumps(shown, ensure_ascii=False)) // 4 + 40


def _publish(path: Path, lines: Iterable[Mapping[str, Any]], *, indent: int | None = None) -> None:
    """Write the file so that it appears only when it is complete."""
    partial = path.with_name(f".{path.name}.{os.getpid()}.partial")
    try:
        with partial.open("w", encoding="utf-8", newline="\n") as stream:
            stream.writelines(json.dumps(line, indent=indent) + "\n" for line in lines)
        publish(partial, path)
    finally:
        partial.unlink(missing_ok=True)


def proved(row: dict[str, Any]) -> dict[str, Any]:
    """The row. If a model's answers set it aside and the two cited noes aren't in it, it goes on instead.

    It doesn't raise: the stored answers would stop the review again after every restart.
    """
    if row["state"] != "set_aside_by_model":
        return row
    answers = [found["answers"] for found in row.get("ruled_out_by") or ()]
    if answers and all([answer["answer"] for answer in pair if answer["evidence"]] == [NO, NO] for pair in answers):
        return row
    return {**{name: value for name, value in row.items() if name != "ruled_out_by"},
            "decision": "goes_on", "state": "unknown", "reasons": [UNPROVED]}


def states_of(not_reachable_is_proof: bool) -> tuple[str, ...]:
    """The states that an item can have."""
    never = (NO_ROUTE_FOUND, MISSING_FACT) if not_reachable_is_proof else ("not_reachable",)
    return tuple(state for state in STATES if state not in never)


def _worded(answer: Mapping[str, Any]) -> dict[str, Any]:
    """The core's answer in words that don't say more than is certain while its ``not_reachable`` is no proof."""
    def named(result: str) -> str:
        return NO_ROUTE_FOUND if result == "not_reachable" else result

    builds = [{**build, "result": named(build["result"]),
               "matched": {named(result): count for result, count in build["matched"].items()}} for build in answer["builds"]]
    meaning = NO_ROUTE_MEANING if answer["result"] == "not_reachable" else answer["meaning"]
    return {**answer, "result": named(answer["result"]), "meaning": meaning, "builds": builds}


class _UntilStopped:
    """Lets a conversation send its next request only while ``stop`` doesn't say so. It counts nothing."""

    def __init__(self, stop: Callable[[], bool]) -> None:
        self.exhausted = stop

    def reserve(self, _request: Any) -> str:
        if self.exhausted():
            raise ExecutionLimit("stopped")
        return ""

    def settle(self, _reservation: str, **_used: Any) -> None:
        return None

    def close(self, *, failed: bool = False) -> None:
        return None


def judge_for(
        judge: type[_Judge], *, settings: ReachJudgmentSettings, profile: Any, infer: Callable[..., Any], guidance: TriageGuidance,
        schemas: Any, sources: FunctionSources, shared: SharedArtifacts | None, budget: JobBudget | None, slots: Slots,
        stop: Callable[[], bool] | None = None, **turn: Any) -> _Judge:
    """The way to ask, with the outage model of the settings. ``turn`` says when a request is repeated."""
    profiles = [profile]
    if settings.outage_fallback_model not in {"", profile.model}:
        profiles.append(replace(profile, model=settings.outage_fallback_model))
    return judge(
        settings=settings, profiles=profiles, infer=infer, sources=sources,  # type: ignore[arg-type]
        reference=None, guidance=guidance, schemas=schemas, shared=shared, slots=slots,
        turn={**turn, "run_root": shared.run_root if shared is not None else None},
        stop=stop, accounting=(_TriageCallAccounting(budget) if budget is not None else
                               _UntilStopped(stop) if stop is not None else None))


def judge_reachability(stores: Sequence[Path | str], items: Iterable[Mapping[str, Any]], output: Path | str, *,
                       settings: ReachJudgmentSettings, profile: Any, infer: Callable[..., Any] | None,
                       guidance: TriageGuidance, schemas: Any, sources: FunctionSources,
                       shared: SharedArtifacts | None = None, budget: JobBudget | None = None,
                       slots: Slots = model_slots, max_attempts: int = 2, retry_on_timeout: bool = False,
                       retry_on_provider_error: bool = False, backoff_seconds: Sequence[int] = (),
                       response_remediation_attempts: int | None = None, cache: Path | str | None = None,
                       progress: Progress | None = None, log: Callable[[str], None] | None = None,
                       estimate_only: bool = False, graphs: VerifiedGraphs | None = None,
                       not_reachable_is_proof: bool = False, allow_files_not_built: bool = False,
                       facts: MissingFacts | None = None, stop: Callable[[], bool] | None = None) -> dict[str, Any]:
    """Decide for each item whether it goes on, is held or is set aside, and write one line per item to ``output``.

    ``stores`` and ``items`` are those of ``reachability.query``. An item can also have ``weaknesses``, its CWE names. The
    estimate, the questions and the returned summary are written beside ``output``. When the model can't be reached, the
    items that wait for it go on as ``unknown`` and the summary says so in ``stopped`` and ``unanswered``; the answers so far
    are stored and a rerun doesn't pay for them. Once ``stop`` says so, no new request begins, and it is the same for the
    items that wait for one.

    ``estimate_only`` writes the core's answers, the estimate and the first questions, also when the step is switched off,
    and stops. It makes no call, so ``infer`` can be ``None``. Give it an ``output`` of its own.

    With the same ``graphs``, several calls verify each store and build its graph only once. With the same ``facts``, they
    look for the missing facts of a store only once. ``not_reachable_is_proof`` and ``allow_files_not_built`` are those of
    ``[vetting]``.
    """
    if estimate_only:
        infer, budget = _no_call, None
    elif infer is None:
        raise ValueError("infer is needed unless estimate_only is set")
    started = time.monotonic()
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    items = list(items)
    check = judge_for(
        _Judge, settings=settings, profile=profile, infer=infer, guidance=guidance, schemas=schemas, sources=sources,
        shared=shared, budget=budget, slots=slots, max_attempts=max_attempts, retry_on_timeout=retry_on_timeout,
        retry_on_provider_error=retry_on_provider_error, backoff_seconds=backoff_seconds,
        response_remediation_attempts=response_remediation_attempts, stop=stop)
    failed = True
    try:
        with ExitStack() as stack:
            kept = graphs or VerifiedGraphs()
            loaded = [kept.graph(program, Meter(progress)) for program in open_programs(stores, stack)]
            answers = stack.enter_context(_Answers(output.parent))
            step = _Step(check, sources, items, loaded, output, log or _LOG.info, answers)
            views = []
            facts = None if not_reachable_is_proof else facts or MissingFacts()
            for graph in loaded:
                found = sweep(graph.program, cache, progress, graph=graph)
                views.append(view_of(graph.program, found))
                if facts is not None:
                    facts.add(graph.program, found)
            asks = settings.enabled or estimate_only
            step.place(answer_items(views, items), asks, facts, allow_files_not_built)
            if estimate_only or asks and "unknown" in step.results:
                views.clear()
                step.judge(Meter(progress), estimate_only)
                views = [build.view for build in step.builds]
            summary = step.write(views, started)
        failed = False
    finally:
        if check.accounting is not None:
            check.accounting.close(failed=failed)
    return summary


class _Held(NamedTuple):
    """Why an item waits without a question."""

    state: str
    reasons: tuple[str, ...]


def _without_function(item: Mapping[str, Any], programs: Sequence[Program], found: Sequence[tuple[Any, Sequence[str]]]) -> str:
    """What the builds know about a C or C++ place for which none of them has a function, by what ``locate`` found.

    ``file_not_built`` if each records the file as not compiled, ``NO_FUNCTION_THERE`` if one has the file. ``NO_TRACE`` if one
    has neither a function nor a gap for the path, and none says more: the path is spelled in another way, or the store lacks the
    list of its build's files and the file has no function. Empty for other languages, which these builds never have, and for a
    place about which a gap says something else.
    """
    path = item.get("path") or ""
    if any(functions for functions, _ in found) or PurePosixPath(path).suffix.casefold() not in C_FAMILY:
        return ""
    said = [set(reasons) for _, reasons in found]
    if said and all(reasons == NOT_COMPILED for reasons in said):
        return UNBUILT
    silent = [program for program, reasons in zip(programs, said, strict=True) if "file_not_in_program" in reasons]
    if any(OUTSIDE_FUNCTIONS & reasons for reasons in said) or any(program.files(path) for program in silent):
        return NO_FUNCTION_THERE
    return NO_TRACE if silent else ""


class _Step:
    def __init__(self, check: _Judge, sources: FunctionSources, items: list[Mapping[str, Any]],
                 graphs: list[Graph], output: Path, log: Callable[[str], None], answers: _Answers):
        self.check, self.sources, self.items, self.graphs, self.answers = check, sources, items, graphs, answers
        self.programs = [graph.program for graph in graphs]
        check.shown = self.shown
        self.lock = threading.Lock()                        # held to use the programs and graphs, not to read source
        self.settings: Any = check.settings
        self.output, self.log = output, log
        self.results: list[str] = []                        # per item: the core's answer before any question
        self.estimate: dict[str, Any] | None = None
        self.builds: list[_Build] = []
        self.places: list[list[tuple[int, int]]] = []       # per item: its functions, as (build, number)
        self.nowhere: list[bool] = []                       # per item: no build has a function for it
        self.where: list[str] = []                          # per item: what the builds know instead (``_without_function``)
        self.missing: list[set[str]] = []   # per item: why no function was found there, if that hides something
        self.own: list[set[str]] = []       # per item: why a no about its function says nothing about the item
        self.proof = False                                  # whether the core's ``not_reachable`` rules an item out
        self.held: list[_Held | None] = [None for _ in items]
        self.gap_room = 0                                   # how many more questions about gaps may be asked
        self.raised: list[set[Subject]] = [set() for _ in items]
        self.gap_steps: set[Subject] = set()                # not asked about: only items that a gap keeps in wait for them
        self.questions: dict[str, _Question] = {}
        self.by_subject: dict[Subject, _Question] = {}
        self.gap_keys: dict[int, dict[frozenset[_Place], tuple[str, ...]]] = {}     # per build: functions with the same gap
        self.cuts: dict[int, Cuts] = {}                     # per build, when the answers are complete
        self.subject_of: dict[tuple[int, int | tuple[int, ...]], Subject] = {}    # what a step or a gap was asked as
        self.proofs: dict[str, dict[str, Any]] = {}
        self.unproved: Counter[str] = Counter()
        self.rounds = 0
        self.base = 0                                       # tokens of a request without questions

    def place(self, answers: Iterable[Mapping[str, Any]], asks: bool, facts: MissingFacts | None = None,
              allow_files_not_built: bool = False) -> None:
        """Take the core's answers, and check what a no may be about: the core's own, and a model's if one is asked.
        ``facts``: those missing in each program, unless the core's answers are proof."""
        self.proof = facts is None
        for number, (item, answer) in enumerate(zip(self.items, answers, strict=True)):
            found = [locate(program, item) for program in self.programs]
            self.where.append(_without_function(item, self.programs, found))
            if self.where[number] == UNBUILT and not allow_files_not_built:
                self.held[number] = _Held(UNBUILT, tuple(answer["reasons"]))
            self.results.append(answer["result"])
            self.nowhere.append(answer["in_no_build"])
            self.places.append([(at, number) for at, (functions, _) in enumerate(found) for number, _ in functions])
            self.missing.append({
                *(set(answer["reasons"]) - NOT_HERE if all(not_here(build["reasons"]) for build in answer["builds"]) else ()),
                *(reason for functions, reasons in found if not functions and not not_here(reasons) for reason in reasons)})
        checked = ("unknown", "not_reachable") if asks else ("not_reachable",)
        for number, result in enumerate(self.results):
            names = self._named_facts(number, facts) if facts is not None else ()
            doubts = self._line_doubts(number) if result in ("unknown", "not_reachable") else set()
            unparsed = FILE_NOT_PARSED in doubts
            own = self._own_reasons(number, doubts) if not unparsed and (result in checked or names) else set()
            self.own.append(own)
            if unparsed:
                self.held[number] = _Held(UNPARSED, tuple(sorted(doubts)))
            elif names and not own:
                self.held[number] = _Held(MISSING_FACT, names)
            elif names and not doubts:
                own.add(MISSING_FACT_KEPT)

    def _named_facts(self, number: int, facts: MissingFacts) -> tuple[str, ...]:
        """The missing facts of an unknown item. None if a path without one leads to a function of it, or if a build
        should have its code and doesn't."""
        if self.results[number] != "unknown" or self.missing[number]:
            return ()
        said = {facts.of(self.programs[at], function) for at, function in self.places[number]} - {None}
        return () if GOES_ON in said else tuple(sorted(filter(None, said)))

    # -- the rounds -------------------------------------------------------------------------------------
    def judge(self, meter: Meter, estimate_only: bool = False) -> None:
        self.base = estimated_tokens(self.check.request((), "reach", "size"))
        for graph in self.graphs:
            judgments = Judgments()
            view = view_of(graph.program, run(graph, meter, judgments), judgments)
            self.builds.append(_Build(graph.program, graph, judgments, view, view.marks))
        fresh = self._questions(self._open_steps())
        self._estimate(fresh)
        if estimate_only:
            for question in fresh:
                question.status = question.status or "not_asked"
            return
        while True:
            if fresh:
                self.rounds += 1
                self._ask(fresh, f"reach-{self.rounds}")
            wanted = (self._open_steps() if self._apply(meter) else {}) or self._gap_steps()
            if not wanted:
                break
            fresh = self._questions(wanted)
        rest: dict[Subject, tuple[int, set[int]]] = {}
        for number in range(len(self.items)):
            if not self._reached(number) and not self._gaps(number) and not self.held[number]:
                for subject in self._rest(number):
                    self.raised[number].add(subject)
                    rest.setdefault(subject, (0, set()))[1].add(number)
        self._ask(self._questions(rest), "reach-item")

    def _apply(self, meter: Meter) -> bool:
        """Sweep the builds again whose judgments changed. False: none did, so no new step can come up."""
        changed = False
        for at, build in enumerate(self.builds):
            returns: dict[str, bool] = {}
            calls: dict[tuple[str, str], bool] = {}
            gaps: dict[str, bool] = {}
            for (of, kind, keys), question in self.by_subject.items():
                if of == at and question.effect is not None:
                    if kind == CALL:
                        calls[keys[0], keys[1]] = question.effect == YES
                    elif kind == GAP:
                        gaps.update(dict.fromkeys(keys, question.effect == YES))
                    elif kind == HAND_BACK:
                        returns[keys[0]] = question.effect == YES
            judgments = Judgments(returns, calls, gaps)
            if judgments.sha256 != build.judgments.sha256:
                build.judgments, changed = judgments, True
                build.view = view_of(build.program, run(build.graph, meter, judgments), judgments)
        return changed

    def _open_steps(self) -> dict[Subject, tuple[int, set[int]]]:
        """The steps nobody asked about yet that settle something: level and the items without a gap that wait for it."""
        wanted: dict[Subject, tuple[int, set[int]]] = {}
        steps: dict[tuple[int, int], tuple[Subject, int] | None] = {}
        for number, places in enumerate(self.places):
            if self._reached(number) or self.held[number]:
                continue
            kept_in = self._gaps(number)                    # whatever the answer, this item goes on
            for place in places:
                if place not in steps:
                    steps[place] = self._open_step(*place)
                if (found := steps[place]) is not None:
                    subject, level = found
                    self.raised[number].add(subject)
                    if kept_in:
                        self.gap_steps.add(subject)
                    elif subject not in self.by_subject:
                        before, waiting = wanted.get(subject, (level, set()))
                        waiting.add(number)
                        wanted[subject] = min(before, level), waiting
        self.gap_steps -= {*wanted, *self.by_subject}
        return wanted

    def _open_step(self, at: int, function: int) -> tuple[Subject, int] | None:
        """The first step on the function's best path that has no proof and no yes, and its level."""
        view = self.builds[at].view
        if view.order[function] not in OPEN_ORDERS:
            return None
        level = 1
        for source, target in pairwise(view.chain(function)):
            step = view.step(source, target)
            if step["certain"]:
                continue
            if step["judged"]:
                level += 1
                continue
            a, b = view.function(source)["key"], view.function(target)["key"]
            if not step["edge"].startswith("input_returned"):
                return (at, CALL, (a, b)), level
            if self.builds[at].judgments.returns.get(a) is not True:
                return (at, HAND_BACK, (a,)), level
            return (at, CALL, (b, a)), level + 1        # it hands input back, but it may not be what this caller calls
        return None

    # -- the gaps ---------------------------------------------------------------------------------------
    def _gap_steps(self) -> dict[Subject, tuple[int, set[int]]]:
        """The places where a caller may be missing, if judging them can settle more items than it has questions."""
        waiting = self._only_behind_gaps((UNCOVERED, CLOSED))
        groups = self._gap_groups(waiting)
        wanted: dict[Subject, tuple[int, set[int]]] = {subject: (0, set()) for subject in set(groups.values())}
        if not 0 < len(wanted) <= min(len(waiting), self.gap_room):
            return {}
        self.gap_room -= len(wanted)
        for (at, function), numbers in waiting.items():     # counted for the gap on the item's best path only
            nearest = groups.get((at, self.builds[at].view.chain(function)[0]))
            if nearest is not None:
                wanted[nearest][1].update(numbers)
                for number in numbers:
                    self.raised[number].add(nearest)
        return wanted

    def _only_behind_gaps(self, orders: Sequence[int]) -> dict[tuple[int, int], set[int]]:
        """The functions, with their items, that nothing but gaps keeps in."""
        found: dict[tuple[int, int], set[int]] = {}
        for number, places in enumerate(self.places):
            if self._reached(number) or self._gaps(number) or self.held[number]:
                continue
            for at, function in places:
                view = self.builds[at].view
                if (view.order[function] in orders and view.marks[function] & (BEHIND_GAP | OUTSIDE) == BEHIND_GAP
                        and (view.order[function] not in (UNCOVERED, CLOSED) or not view.marks[function] & POINTED)
                        and view.kept_open(function) == {"caller_not_covered"} and function not in self.builds[at].graph.bodyless):
                    found.setdefault((at, function), set()).add(number)
        return found

    def _gap_groups(self, places: Iterable[tuple[int, int]]) -> dict[tuple[int, int], Subject]:
        """The functions with an open gap that lead to these places. Those with the same gap make one question."""
        behind: dict[int, list[int]] = defaultdict(list)
        for at, function in places:
            behind[at].append(function)
        found: dict[tuple[int, int], Subject] = {}
        for at, functions in behind.items():
            graph = self.builds[at].graph
            above = graph.above(functions, self.builds[at].view.marks, BEHIND_GAP)
            for number in sorted((above & graph.own) - graph.bodyless):
                subject = at, GAP, self._same_gap(at, number)
                if subject not in self.by_subject:
                    found[at, number] = subject
        return found

    def _gap_places(self, at: int, number: int) -> frozenset[_Place]:
        """Where callers of the function may be missing."""
        build = self.builds[at]
        rows = build.gap_rows
        if not rows:
            for kind, function, name, path, line, detail in build.program.store.execute(
                    "SELECT g.kind,g.function,g.name,p.path,g.line,g.detail FROM gaps g JOIN files p ON p.id=g.file"):
                if kind != "source_file_not_compiled" and (name or GAPS[kind] == OWN):
                    key = f"name {short_name(name)}" if name else function if function >= 0 else f"file {path}"
                    rows.setdefault(key, set()).add(_Place(path, line, kind, detail))
        function = build.view.function(number)
        return frozenset().union(*(rows.get(key, ()) for key in (
            number, f"name {short_name(function['name'])}", f"file {function['path']}")))

    def _same_gap(self, at: int, number: int) -> tuple[str, ...]:
        """The keys of the functions with exactly the same places as this one, itself included."""
        build = self.builds[at]
        if at not in self.gap_keys:
            members: dict[frozenset[_Place], list[str]] = defaultdict(list)
            for other in sorted(build.graph.own - build.graph.bodyless):
                members[self._gap_places(at, other)].append(build.view.function(other)["key"])
            self.gap_keys[at] = {places: tuple(sorted(keys)) for places, keys in members.items()}
        return self.gap_keys[at][self._gap_places(at, number)]

    # -- the items --------------------------------------------------------------------------------------
    def _reached(self, number: int) -> bool:
        return any(self.builds[at].view.order[function] in BASES for at, function in self.places[number])

    def _gaps(self, number: int) -> bool:
        """Whether the item goes on whatever a model says: no build has its code, the export knows too little about it, or
        no answer would be about the item."""
        return self.nowhere[number] or bool(self.own[number] or self._incomplete(number))

    def _in_no_build(self, number: int) -> bool:
        """Whether no build has the item's code. The core also says so of a place that it only knows nothing about."""
        return self.nowhere[number] and self.where[number] not in (NO_FUNCTION_THERE, NO_TRACE)

    def _places(self) -> dict[str, int]:
        return dict(sorted(Counter(filter(None, self.where)).items()))

    def _line_doubts(self, number: int) -> set[str]:
        """Why the item's line isn't confirmed as a line of its functions."""
        item, found = self.items[number], set()
        functions: dict[int, list[int]] = defaultdict(list)
        for at, function in self.places[number]:
            functions[at].append(function)
        for at, numbers in functions.items():
            program = self.programs[at]
            rows = [program.function(function) for function in numbers]
            parsed = self.sources.parsed(rows[0]["path"], name=rows[0]["name"])
            found.add(FILE_NOT_PARSED if parsed is None else parsed.doubt(
                item.get("line") or rows[0]["start_line"],
                [Function(row["name"], row["start_line"], row["end_line"]) for row in rows],
                lambda first, last, program=program, numbers=numbers: any(
                    first <= line <= last for function in numbers for line in program.call_lines(function))))
        return found - {None}

    def _own_reasons(self, number: int, doubts: set[str]) -> set[str]:
        """Why a no about the item's functions says nothing about the item. Found before any question, so no stored answer
        gets past it. The type of weakness says nothing against the core's own no: code that nothing calls does no known
        harm of any type."""
        if not self.places[number] or self.results[number] != "unknown":
            return doubts
        return (doubts | {reason_without_input(self.items[number].get("weaknesses") or ())}) - {None}

    def _incomplete(self, number: int) -> set[str]:
        return self.missing[number].union(
            *(self.builds[at].view.incomplete(function) for at, function in self.places[number]))

    def _rest(self, number: int) -> list[Subject]:
        """The item's functions that untrusted input may still get to."""
        return [(at, ITEM, (self.builds[at].view.function(function)["key"],)) for at, function in self.places[number]
                if not self._settled(at, function)]

    def _settled(self, at: int, function: int) -> bool:
        """Whether every way to the function is ruled out, or this build doesn't have its code."""
        view = self.builds[at].view
        if view.order[function] == NOTHING:
            reasons = view.reasons(function, NOTHING, None)
            return not reasons or not_here(reasons)
        return view.order[function] == CLOSED and not view.kept_open(function)

    # -- the evidence -----------------------------------------------------------------------------------
    def _questions(self, wanted: Mapping[Subject, tuple[int, set[int]]]) -> list[_Question]:
        """The new questions behind the subjects, those that most items wait for first. Their text isn't kept."""
        subjects = list(wanted)
        fresh: dict[str, _Question] = {}
        waiting: dict[str, set[int]] = defaultdict(set)
        planned = run_queue(self._plan, subjects, slots=self.check.slots, name="reach-judgment-source")
        for subject, question in zip(subjects, planned, strict=True):
            name = question.id
            if name in self.questions:              # builds with the same source share it
                question = self.questions[name]
            else:
                self.questions[name] = fresh[name] = question
            self.by_subject[subject] = question
            question.subjects.append(subject)
            level, numbers = wanted[subject]
            waiting[name] |= numbers
            if level:
                question.level = min(level, question.level or level)
        for name, numbers in waiting.items():
            self.questions[name].items += len(numbers)
        return sorted(fresh.values(), key=lambda question: (-question.items, question.id))

    def _plan(self, subject: Subject) -> _Question:
        content, blocks, whole = self._show(subject)
        looks = _hash({"look": 1, **content}, blocks), _hash({"look": 2, **content}, blocks)
        question = _Question(_name(content, blocks), subject[1], looks, _tokens(content, blocks), whole)
        if not blocks:
            question.status = "source_unavailable"
        elif subject[1] in ONLY_WHOLE and not whole:
            question.status = "evidence_shortened"          # a no couldn't count: not asked
        return question

    def shown(self, name: str) -> tuple[dict[str, Any], tuple[SourceBlock, ...]] | None:
        """The question's text, made again. None if it isn't the text that was planned. Called from several threads."""
        content, blocks, _whole = self._show(self.questions[name].subjects[0])
        return (content, blocks) if _name(content, blocks) == name else None

    def _show(self, subject: Subject) -> tuple[dict[str, Any], tuple[SourceBlock, ...], bool]:
        at, kind, keys = subject
        with self.lock:
            shown = {HAND_BACK: self._hand_back, CALL: self._call, GAP: self._gap, ITEM: self._item}[kind](at, *keys)
        return shown.content, *self._read(shown)

    def _read(self, shown: _Evidence) -> tuple[tuple[SourceBlock, ...], bool]:
        main = shown.main() if shown.main is not None else None
        if main is None:
            return (), False
        signatures = [read() for read in shown.signatures]
        found = list(dict.fromkeys(block for block in (main, *signatures) if block is not None))
        whole = shown.whole and None not in signatures and not main.partial
        room = self._room() - _tokens(shown.content, found)
        for read in shown.needed:
            if not whole and shown.content["question"] in ONLY_WHOLE:
                return tuple(found), False                  # it won't be asked
            block = read()
            whole = whole and block is not None and not block.partial
            if block is not None and block not in found:
                if (size := _tokens({}, [block])) > room:
                    whole = False
                else:
                    found.append(block)
                    room -= size
        for read in shown.extra:
            block = read()
            if block is not None and block not in found and (size := _tokens({}, [block])) < room:
                found.append(block)
                room -= size
        return tuple(found), whole

    def _room(self) -> int:
        """The tokens that one request has for questions."""
        return self.check.profile.max_input_tokens - self.base

    def _function(self, at: int, number: int, around: int | None = None, limit: int | None = None) -> Read | None:
        """Reads the function's source, if the build has its body."""
        build = self.builds[at]
        function = build.view.function(number)
        has_body, = build.program.store.execute("SELECT has_body FROM functions WHERE id=?", (number,)).fetchone()
        if not has_body or not function["path"] or not function["start_line"]:
            return None
        return lambda: self.sources.block(
            function["path"], function["start_line"], function["end_line"] or 0, name=function["name"],
            limit=limit or self.settings.max_function_lines, around=around)

    def _signature(self, at: int, number: int) -> Read:
        return self._function(at, number, limit=SIGNATURE_LINES) or _no_source

    def _named(self, at: int, number: int, **more: Any) -> dict[str, Any]:
        function = self.builds[at].view.function(number)
        return {"name": function["name"], "path": function["path"], "line": function["start_line"],
                **{key: value for key, value in more.items() if value is not None}}

    def _id(self, at: int, key: str) -> int:
        number = self.builds[at].program.by_key(key)
        assert number is not None
        return number

    def _input_from(self, at: int, number: int) -> tuple[list[dict[str, Any]], list[int], int | None]:
        """Where the function gets untrusted input: by itself, from its caller, or from what it calls. And where in it."""
        view, graph = self.builds[at].view, self.builds[at].graph
        found: list[dict[str, Any]] = []
        others: list[int] = []
        lines: list[int | None] = []
        root = view.root(number, CERTAIN)
        if root["kind"] == "untrusted_input":
            found.append({"how": "it reads input itself", "source": root["source"], "detail": root["detail"],
                          "call_line": root["line"]})
            lines.append(root["line"])
        before = view.parent[number]
        if view.order[number] and before != number:
            step = view.step(before, number)
            back = step["edge"].startswith("input_returned")
            others.append(before)
            found.append(self._named(at, before, call_line=step["call_line"], how=(
                "it gets input back from this function" if back else
                "this function has input and calls it" if view.marks[before] & HOLDS else "this function calls it")))
            lines.append(step["call_line"] if back else None)
        for target in graph.called(number):
            if view.marks[target] & HOLDS and target not in (before, number):
                others.append(target)
                if len(others) <= READERS:
                    edge = view.edge(number, target, True) or {}
                    lines.append(edge.get("call_line"))
                    found.append(self._named(at, target, how="it calls this function, which has input", call_line=lines[-1]))
        if len(others) > READERS:
            found.append({"how": f"{len(others) - READERS} more functions that it calls have input"})
        return found, others[:READERS], next(filter(None, lines), None)

    def _hand_back(self, at: int, key: str) -> _Evidence:
        number = self._id(at, key)
        sources, others, line = self._input_from(at, number)
        view, graph = self.builds[at].view, self.builds[at].graph
        start = graph.middle[number]
        receivers = graph.targets[start:start + min(PLACES_LOOKED_AT, graph.returned_possible.get(number, 0))]
        via = sorted({edge["via"] for receiver in receivers
                      if (edge := view.program.edge(number, receiver)) is not None and edge["via"]})
        content = {"question": HAND_BACK, "function": self._named(at, number), "input_from": sources,
                   **({"suspected_through": via[:PLACES]} if via else {})}
        return _Evidence(content, self._function(at, number, line), extra=[self._signature(at, other) for other in others])

    def _between(self, at: int, caller: int, target: int) -> tuple[dict[str, Any], str | None, bool]:
        """The step between two functions, what it is in words, and whether the caller's source shows all of it.

        A no is about every call between the two. So a call that only a binary has is named beside a possible one."""
        view = self.builds[at].view
        edge = view.edge(caller, target, True) or {"edge": "", "certain": False, "call_line": None}
        step = RELATION.get(edge["edge"])
        found = [] if edge["certain"] else view.program.binary_edges(caller, target)
        own = view.function(caller)["path"]
        lines = [call["call_line"] if call["call_path"] in (None, own) else None for call in found]
        if found and edge["edge"] != "binary_call":
            places = ", ".join(f"line {line}" for line in sorted(set(filter(None, lines)))[:PLACES])
            step = f"{step}; the compiled program also has a call or a reference that may run the target, at {places or 'an unknown place'}"
        return edge, step, None not in lines

    def _call(self, at: int, caller: str, target: str) -> _Evidence:
        a, b = self._id(at, caller), self._id(at, target)
        edge, step, in_source = self._between(at, a, b)
        content = {"question": CALL, "caller": self._named(at, a), "target": self._named(at, b),
                   "step": step or edge["edge"], "line": edge["call_line"]}
        shown = _Evidence(content, self._function(at, a, edge["call_line"]), signatures=[self._signature(at, b)], whole=in_source)
        if edge["edge"] in ("virtual_call", "call_by_name"):
            return shown
        places, more = self._address_taken(at, b)
        own = self.builds[at].view.function(a)
        places = [(path, line) for path, line in places
                  if path != own["path"] or not own["start_line"] <= line <= (own["end_line"] or 0)]
        content["address_taken_at"] = [{"path": path, "line": line} for path, line in places[:PLACES]]
        shown.needed = [lambda path=path, line=line: self.sources.lines(path, line, CALL_CONTEXT)  # type: ignore[misc]
                        for path, line in places[:PLACES]]
        if more or len(places) > PLACES:
            content["address_taken_at"].append("there are more places")
            shown.whole = False
        return shown

    def _address_taken(self, at: int, number: int) -> tuple[list[tuple[str, int]], bool]:
        program = self.builds[at].program
        found = [(path, line) for path, line in program.store.execute(
            "SELECT p.path,r.line FROM roots r JOIN files p ON p.id=r.file "
            "WHERE r.function=? AND r.kind='address_in_global_data' ORDER BY p.path,r.line", (number,)) if path and line]
        callers = self._callers(at, number)
        for caller in callers[:PLACES_LOOKED_AT]:
            edge = program.edge(caller, number, True)
            if edge is not None and edge["edge"] in ("address_taken", "data_table", "callback") and edge["call_line"]:
                found.append((edge["call_path"] or program.function(caller)["path"], edge["call_line"]))
        return list(dict.fromkeys(found)), len(callers) > PLACES_LOOKED_AT

    def _callers(self, at: int, number: int) -> list[int]:
        return sorted(set(self.builds[at].graph.callers_of(number)) - {number})

    def _gap(self, at: int, *keys: str) -> _Evidence:
        numbers = [self._id(at, key) for key in keys]
        listed, reads, whole = self._unrecorded(self._gap_places(at, numbers[0]))
        content = {"question": GAP, "functions": [self._named(at, number) for number in numbers], "places": listed}
        return _Evidence(content, reads[0] if reads else None, needed=reads[1:], whole=whole,
                         extra=[self._signature(at, number) for number in numbers[:READERS]])

    def _unrecorded(self, places: Iterable[_Place]) -> tuple[list[dict[str, Any]], list[Read], bool]:
        """Places where a caller may be missing: what is said about them, their source, and whether all can be shown."""
        ordered = sorted(places)
        shown = dict.fromkeys((place.path, place.line) for place in ordered if place.path and place.line)
        reads: list[Read] = [lambda path=path, line=line: self.sources.lines(path, line, GAP_CONTEXT)  # type: ignore[misc]
                             for path, line in shown]
        return ([{name: value for name, value in place._asdict().items() if value} for place in ordered], reads,
                all(place.path and place.line for place in ordered))

    def _item(self, at: int, key: str) -> _Evidence:
        number = self._id(at, key)
        view, graph = self.builds[at].view, self.builds[at].graph
        sources, others, _line_in_it = self._input_from(at, number)
        content: dict[str, Any] = {"question": ITEM, "function": self._named(at, number), "input_from": sources}
        root = view.root(number, PROGRAM)
        if root["kind"] not in ("coverage_gap", "untrusted_input"):
            content["starts_as"] = {name: root[name] for name in ("kind", "source", "detail", "path", "line") if root[name]}
        callers = self._callers(at, number)
        shown = _Evidence(content, self._function(at, number))
        if number in graph.virtual or number in graph.callbacks:
            content["library_may_call_it"] = True
        if number in graph.own and self.builds[at].judgments.gaps.get(key) is not False:
            content["callers_may_be_missing_at"], shown.needed, shown.whole = self._unrecorded(self._gap_places(at, number))
        ways = {"pointer_calls": self._pointer_calls(at, number), "callers": self._told_callers(at, number, callers)}
        room = self._room() - _tokens(content, ())
        for name, found in ways.items():                    # all of them, or a no couldn't count
            listed: list[Any] = []
            for told, read in found:
                room -= len(json.dumps(told, ensure_ascii=False)) // 4 + 1
                if room < 0:
                    content[name] = [*listed, "there are more"]
                    shown.whole = False
                    return shown
                listed.append(told)
                shown.needed.append(read)
            if listed or name == "callers":
                content[name] = listed
        if view.order[number] == NOTHING:
            return shown
        chain = view.chain(number)
        path = [self._named(at, chain[0])]
        for before, after in pairwise(chain[-PATH_STEPS:]):
            step = view.step(before, after)
            path.append(self._named(at, after, step=step["edge"], call_line=step["call_line"], proved=bool(step["certain"])))
        if len(chain) > PATH_STEPS:
            path.insert(1, {"name": f"{len(chain) - PATH_STEPS} steps left out"})
        content["path"] = path
        nearby = dict.fromkeys([*others, *chain[-2:-2 - PATH_SOURCES:-1]])
        shown.extra = [read for other in nearby if other not in callers
                       and (read := self._function(at, other, limit=PATH_SOURCE_LINES)) is not None][:PATH_SOURCES]
        return shown

    def _told_callers(self, at: int, number: int, callers: Iterable[int]) -> Iterator[tuple[dict[str, Any], Read]]:
        for caller in callers:
            edge, step, in_source = self._between(at, caller, number)
            yield (self._named(at, caller, call_line=edge["call_line"], step=step),
                   in_source and self._function(at, caller, edge["call_line"]) or _no_source)

    def _pointer_calls(self, at: int, number: int) -> Iterator[tuple[dict[str, Any], Read]]:
        build = self.builds[at]
        for caller, path, line in build.graph.pointer_calls(number, build.view.order):
            told = self._named(at, caller, call_line=line or None)
            path = path or told["path"]
            yield told, ((lambda path=path, line=line: self.sources.lines(path, line, CALL_CONTEXT))  # type: ignore[misc]
                         if path and line else _no_source)

    # -- asking -----------------------------------------------------------------------------------------
    def _ask(self, questions: Sequence[_Question], stage: str) -> None:
        asked = [question for question in questions if question.status is None]
        self._look(asked, f"{stage}-1", 1)
        noes = []
        for question in asked:
            answer = question.looks[0].answer
            if answer == YES:
                question.effect = YES
            elif answer != NO:
                question.status = CANNOT_TELL if answer else "unanswered"
            elif not question.whole:
                question.status = "evidence_shortened"
            else:
                noes.append(question)
        self._look(noes[::-1], f"{stage}-2", 2)
        for question in noes:
            answer = question.looks[1].answer
            if answer == NO:
                question.effect = NO
            else:
                question.status = "disagreement" if answer else "unanswered"

    def _look(self, questions: Sequence[_Question], stage: str, number: int) -> None:
        """Every question gets an answer or a cause. The second look has its own fingerprint, so it is a call of its own."""
        entries = []
        for question in questions:
            evidence = question.evidence[number - 1]
            entry = _Waiting(self.answers, question, evidence, self.check._fingerprint(evidence, self.check.profile))
            if entry.tokens > self._room():
                entry.cause = "request_too_large"
            entries.append(entry)
        if entries:
            self.check.ask(entries, stage, size=self.settings.batch_size)
        for question, entry in zip(questions, entries, strict=True):
            if (answer := entry.answer) is None:
                question.looks.append(_Looked(None, cause=entry.cause, detail=entry.detail))
            else:
                question.looks.append(_Looked(answer["answer"], entry.place, entry.origin == "cache", "given" in answer))

    # -- the files --------------------------------------------------------------------------------------
    def _beside(self, name: str) -> Path:
        return self.output.with_name(f"{self.output.stem}.{name}")

    def _calls(self, tokens: Iterable[int]) -> int:
        """How many requests questions of these sizes take."""
        room = self._room()
        calls = size = used = 0
        for count in tokens:
            if not size or size >= self.settings.batch_size or used + count > room:
                calls, size, used = calls + 1, 0, 0
            size, used = size + 1, used + count
        return calls

    def _estimate(self, questions: Sequence[_Question]) -> None:
        asked = [question for question in questions if question.status is None]
        tokens = [question.tokens for question in asked]
        calls = self._calls(tokens)
        held = sum(map(bool, self.held))
        states = Counter(one.state if one else NO_ROUTE_FOUND if result == "not_reachable" and not self.proof else result
                         for result, one in zip(self.results, self.held, strict=True))
        waiting = [number for number, result in enumerate(self.results)
                   if result == "unknown" and not self._reached(number) and not self.held[number]]
        judgeable = [number for number in waiting if not self._gaps(number)]
        nowhere = sum(self.nowhere[number] for number in waiting)
        own = sum(bool(self.own[number]) and not self.nowhere[number] and not self._incomplete(number) for number in waiting)
        gaps = len(waiting) - len(judgeable) - nowhere - own
        own += sum(result == "not_reachable" and bool(why) for result, why in zip(self.results, self.own, strict=True))
        behind = self._only_behind_gaps((*OPEN_ORDERS, UNCOVERED, CLOSED))
        self.gap_room = min(len(behind), len(set(self._gap_groups(behind).values())))
        at_most = len({subject for number in judgeable for subject in self._rest(number)})
        self.estimate = {
            "schema": ESTIMATE, "items": len(self.items),
            "states": {state: states[state] for state in states_of(self.proof)
                       if state not in ("model_judged", "set_aside_by_model")},     # what only an answer gives
            "items_not_reached": sum(not self._reached(number) for number in range(len(self.items))),
            "items_in_no_build": sum(map(self._in_no_build, range(len(self.items)))),
            "places_without_a_function": self._places(), "items_kept_in_by_gaps": gaps, "items_kept_in_by_type_or_line": own,
            "kept_in_by_reason": self._kept_in(), "steps_only_for_items_with_gaps": len(self.gap_steps),
            "level_1_questions": {kind: sum(question.kind == kind for question in questions) for kind in (HAND_BACK, CALL)},
            "level_1_without_source": len(questions) - len(asked),
            "level_1_calls": calls, "level_1_calls_with_all_second_looks": 2 * calls,
            "level_1_input_tokens": sum(tokens) + calls * self.base,
            "gap_questions_at_most": self.gap_room, "item_questions_at_most": at_most, "model": self.check.profile.model,
            "note": "Level 1 is a lower bound: later levels depend on the answers and are not included. Answers that are "
                    "stored cost nothing."}
        _publish(self._beside("estimate.json"), [self.estimate], indent=2)
        self.log(f"reachability questions: {len(self.items)} items, {states['unknown']} unknown, {nowhere} of them without a "
                 f"function in any build and {gaps + own} kept in whatever a model says, which wait for "
                 f"{len(self.gap_steps)} more steps that aren't asked about; {held} are held without a question; level 1 has {len(asked)} questions in about "
                 f"{calls} calls, at most {2 * calls} with second looks; later levels depend on the answers; then at most "
                 f"{self.gap_room} questions about missing callers and {at_most} about single items")

    def _kept_in(self) -> dict[str, int]:
        """Why items go on without a question about them. An item can have several reasons."""
        if not self.builds:
            return dict(sorted(Counter(chain.from_iterable(self.own)).items()))
        return dict(sorted(Counter(reason for number in range(len(self.places))
                                   if not self._reached(number) and not self.held[number]
                                   for reason in self._incomplete(number) | self.own[number]).items()))

    def write(self, views: Sequence[View], started: float) -> dict[str, Any]:
        states: Counter[str] = Counter()
        nowhere: Counter[str] = Counter()
        facts: Counter[str] = Counter()

        def decisions() -> Iterable[dict[str, Any]]:
            for number, answer in enumerate(answer_items(views, self.items)):
                decision = self._proved(self._decision(number, answer))
                states[decision["state"]] += 1
                facts.update(decision["reasons"] if decision["state"] == MISSING_FACT else ())
                if decision["in_no_build"]:
                    nowhere.update(answer["reasons"])
                    nowhere["items"] += 1
                yield decision

        questions = sorted(self.questions.values(), key=lambda question: (question.kind, question.level or 0, question.id))
        _publish(self._beside("judgments.jsonl"), map(self._record, questions))
        self._write_rows(decisions())
        summary = {**self._summary(states, nowhere, started), "missing_facts": dict(sorted(facts.items()))}
        _publish(self._beside("summary.json"), [summary], indent=2)
        return summary

    def _proved(self, row: dict[str, Any]) -> dict[str, Any]:
        checked = proved(row)
        self.unproved.update([UNPROVED] if checked is not row else ())
        return checked

    def _write_rows(self, rows: Iterable[Mapping[str, Any]]) -> None:
        _publish(self.output, rows)
        if self.unproved:
            _LOG.error("%s items count as ruled out by a model, but the answers that say so aren't all known. They go on "
                       "with the reason %s: %s", self.unproved[UNPROVED], UNPROVED, self.output)

    def _decision(self, number: int, answer: dict[str, Any]) -> dict[str, Any]:
        state, basis, reasons = answer["result"], answer["basis"], answer["reasons"]
        subjects, known = set(self.raised[number]), True
        if basis == "model_judged":
            state = basis
        elif (held := self.held[number]) is not None:
            state, reasons = held.state, list(held.reasons)
        elif state == "not_reachable" and self.own[number]:
            state, reasons = "unknown", sorted(self.own[number])
        elif state == "not_reachable" and not self.proof:
            state = NO_ROUTE_FOUND
        elif state == "unknown" and self.builds:
            # Another item may have asked the question, so what decided isn't always among the questions of this one.
            effects = {subject: self.by_subject[subject].effect if subject in self.by_subject else None
                       for subject in self._rest(number)}
            if YES in effects.values():
                state, basis, reasons = "model_judged", "model_judged", []
                subjects.update(subject for subject, effect in effects.items() if effect == YES)
            elif all(effect == NO for effect in effects.values()) and not self._reached(number) and not self._gaps(number):
                state, reasons = "set_aside_by_model", ["ruled_out_by_model"]
                noes = [self._noes(*place) for place in self.places[number]]
                known = None not in noes
                subjects.update(*filter(None, noes))
            elif self.own[number]:
                reasons = sorted(self.own[number]) + [reason for reason in reasons if reason != "ruled_out_by_model"]
        elif state == "unknown" and self.own[number]:       # no question is asked about any item
            reasons = [*sorted(self.own[number]), *reasons]
        for at, build in enumerate(answer["builds"]):
            for before, after in pairwise(build["path"] or ()):
                if after.get("judged") is not None:
                    a, b = before["key"], after["key"]
                    subjects |= {(at, HAND_BACK, (a,)), (at, CALL, (a, b)), (at, CALL, (b, a))}
        questions = {question.id: question for subject in subjects if (question := self.by_subject.get(subject)) is not None}
        return {"schema": DECISION, "item": answer["item"],
                "decision": DECISIONS.get(state, "goes_on"),
                "state": state, "basis": basis, "reasons": reasons, "in_no_build": self._in_no_build(number),
                **({"place": self.where[number]} if self.where[number] else {}),
                "judgments": sorted(name for name, question in questions.items() if question.effect),
                "open": [{"question": name, "status": question.status} for name, question in sorted(questions.items())
                         if question.status],
                **(self._proof(questions.values()) if state == "set_aside_by_model" and known else {}),
                "answer": answer if self.proof else _worded(answer)}

    def _noes(self, at: int, function: int) -> set[Subject] | None:
        """The questions whose noes keep input away from the function, or None if one of them isn't known."""
        build, settled = self.builds[at], self._settled(at, function)
        if at not in self.cuts:
            self.cuts[at] = Cuts(build.graph, build.judgments, Found(build.graph.unjudged[0], build.marks),
                                 Found(build.view.order, build.view.marks))
        steps, gaps = self.cuts[at].of(function, settled)
        found = {self._asked_as(at, one) for one in chain(steps, gaps)}
        if not settled:
            found.add((at, ITEM, (build.view.function(function)["key"],)))
        said = found and all(subject in self.by_subject and self.by_subject[subject].effect == NO for subject in found)
        return found if said or (not found and build.view.order[function] == NOTHING) else None

    def _asked_as(self, at: int, one: int | tuple[int, ...]) -> Subject:
        """The question about a return, a call or the gap of a function."""
        if (at, one) not in self.subject_of:
            self.subject_of[at, one] = (at, GAP, self._same_gap(at, one)) if isinstance(one, int) else (
                at, HAND_BACK if len(one) == 1 else CALL,
                tuple(self.builds[at].view.function(number)["key"] for number in one))
        return self.subject_of[at, one]

    def _proof(self, questions: Iterable[_Question]) -> dict[str, Any]:
        """Both answers to each question that rules the item out, with their citations."""
        for question in questions:
            if question.effect == NO and question.id not in self.proofs:
                told = [self._told(look) for look in question.looks]
                self.proofs[question.id] = {"question": question.id, "kind": question.kind, "answers": [
                    {name: answer.get(name) for name in ("answer", "evidence", "model")} for answer in told]}
        return {"ruled_out_by": [self.proofs[name] for name in sorted(
            question.id for question in questions if question.effect == NO)]}

    def _record(self, question: _Question) -> dict[str, Any]:
        return {"schema": JUDGMENT, "id": question.id, "kind": question.kind, "level": question.level,
                "items": question.items, "effect": question.effect or "none", "status": question.status,
                "functions": [{"build": self.programs[at].build, "keys": list(keys)} for at, _kind, keys in question.subjects],
                "looks": [self._told(look) for look in question.looks]}

    def _told(self, look: _Looked) -> dict[str, Any]:
        if look.place is None:
            return {"cause": look.cause, "detail": look.detail}
        answer = self.answers.at(look.place)
        kept = ("answer", "given", "through", "reason", "evidence")
        return {**{name: answer[name] for name in kept if answer.get(name) is not None},
                "model": answer.get("answered_by"), "reused": look.reused}

    def _answered(self) -> dict[str, Any]:
        """What came of the questions, for the summary."""
        questions = self.questions.values()
        looks = [look for question in questions for look in question.looks]
        return {
            "effects": dict(sorted(Counter(question.effect or question.status or "" for question in questions).items())),
            "answers": {answer: sum(look.answer == answer for look in looks) for answer in ANSWERS},
            "citations_not_found": sum(look.uncited for look in looks),
            "second_looks": sum(len(question.looks) > 1 for question in questions),
            "second_look_disagreements": sum(question.status == "disagreement" for question in questions),
            "reused_answers": sum(look.reused for look in looks), "calls": self.check.calls,
            "tokens": {name: self.check.tokens[name] for name in TOKENS},
            "stopped": self.check.stopped, "model_switch": self.check.switch,
            "unanswered": dict(sorted(Counter(look.cause or "" for look in looks if look.answer is None).items()))}

    def _summary(self, states: Counter[str], nowhere: Counter[str], started: float) -> dict[str, Any]:
        questions = self.questions.values()
        kinds: dict[str, Counter[str]] = {kind: Counter() for kind in (HAND_BACK, CALL, GAP, ITEM)}
        for question in questions:
            kinds[question.kind][str(question.level or "all")] += 1
        settled = states["model_judged"] + states["set_aside_by_model"]
        calls = self.check.calls
        return {
            "schema": SUMMARY, "enabled": self.settings.enabled, "items": len(self.items), "estimate": self.estimate,
            "states": {state: states[state] for state in states_of(self.proof)}, "items_in_no_build": nowhere.pop("items", 0),
            "in_no_build_by_reason": dict(sorted(nowhere.items())), "places_without_a_function": self._places(),
            "kept_in_by_reason": {**self._kept_in(), **self.unproved},
            "questions": {kind: dict(sorted(levels.items())) for kind, levels in kinds.items()}, "rounds": self.rounds,
            "steps_only_for_items_with_gaps": len(self.gap_steps),
            **self._answered(),
            "items_settled": settled, "items_settled_per_call": round(settled / calls, 2) if calls else None,
            "builds": {program.build: {"program_sha256": program.sha256, "judgments_sha256": (
                self.builds[at].judgments.sha256 if self.builds else None)} for at, program in enumerate(self.programs)},
            "seconds": round(time.monotonic() - started, 1)}


def _no_source() -> None:
    return None


def _no_call(*_args: Any, **_options: Any) -> Any:
    raise AssertionError("an estimate makes no model call")


__all__ = ["DECISION", "FunctionSources", "judge_reachability", "load_reach_judgment_guidance"]
