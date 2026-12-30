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

A question shows everything it depends on, however long that is. If no request can hold it, it is asked in parts
(``reach_judgment_text``), and the answer is a no only if it is for all of them. A question about a step also shows what
decides it, as far as the program and the source say where that is: the functions that hand the input on, what the call
goes through and the variables of the file. If an answer can't tell and names something else, that is looked up and the
question asked again with it, as long as there is something new to show. What can't be found or shown is recorded.

A yes keeps an item in scope with the basis ``model_judged``. A no counts only when the evidence was shown whole, a second
request that doesn't mention the first answer says no as well, and both cite lines that were shown. Everything else, also
an outage, a spent budget or an invalid answer, leaves the item ``unknown`` and in scope. See
docs/architecture/reachability-core.md.

Requests, workers, waiting, retries, the outage model and stored answers are those of the first check of leads.

Every waiting question is only an id, hashes and a token count. Its source text is read when a model slot is free, and
dropped with the answer, which goes to a file. So the texts in memory depend on the number of slots, not of items.
"""
from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import ExitStack
from dataclasses import dataclass, field, replace
from functools import lru_cache
from itertools import chain, pairwise
import json
import logging
import os
import re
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
                                              PROGRAM, UNCOVERED, Facts, Graph, Judgments, Pass, VerifiedGraphs, run, sweep)
from appsec_review.reachability.sweep import GAP as BEHIND_GAP
from appsec_review.review.budget import JobBudget
from appsec_review.review.identity import sha256_hex
from appsec_review.review.issue_stream import NO_FUNCTION_THERE, NO_TRACE
from appsec_review.review.lead_first_check import _Check, _Entry, read_items
from appsec_review.review.lead_first_check_sources import Look, SourceBlock
from appsec_review.review.lead_triage import (ROLE, UNTRUSTED_NOTICE, TriageGuidance, _TriageCallAccounting,
                                              estimated_tokens, load_triage_guidance, run_queue)
from appsec_review.review.line_owners import C_FAMILY, FILE_NOT_PARSED, Function, ParsedFile
from appsec_review.review.reach_judgment_code import (OTHER_WORDS, Code, Tokens, Type, Use, declared, declares_function, declares_type,
                                                        is_name, names_of_macro, static_types, used_names)
from appsec_review.review.reach_judgment_code import tokens as tokens_of
from appsec_review.review.reach_judgment_evidence import (COMPILED, CONSTANT, KEYWORDS, LINE_TOKENS, MACRO, SCRIPTS, Place, Places, code_of,
                                                          is_local, may_be_code, suffix, whole_word, words)
from appsec_review.review.reach_judgment_settings import ReachJudgmentSettings
from appsec_review.review.reach_judgment_text import (MOST_REQUESTS, SIGNATURE_LINES, WHOLE, Evidence, More, Piece, Read, Text, Way,
                                                      hash_of, is_shortened, split, text_of, told_tokens, tokens)
from appsec_review.review.reach_judgment_types import is_plain
from appsec_review.review.reach_judgment_writes import WELL_KNOWN, HandedOn, constant, handed_on, only_reads, statement_lines, types_of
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
# Why a yes or no counts as cannot_tell: it cites a line that isn't shown, or the no is about who supplies the input.
UNCITED, OFF_THE_PATH = "citation_not_found", "not_about_the_path"
HAND_BACK, CALL, GAP, ITEM = "hand_back", "call", "gap", "item"
NO_ROUTE_FOUND, MISSING_FACT, UNPARSED, UNBUILT = HELD = ("no_route_found", "missing_fact", "file_not_parsed", "file_not_built")
STATES = ("reachable", "model_judged", "unknown", "set_aside_by_model", "not_reachable", *HELD)
DECISIONS = {"set_aside_by_model": "set_aside", "not_reachable": "set_aside", **dict.fromkeys(HELD, "held")}
NOT_COMPILED = frozenset(("source_file_not_compiled",))     # all that a build says about a file that it proves to be no part of it
NO_ROUTE_MEANING = "No route from untrusted input was found in the analysed builds. This doesn't rule one out."
UNPROVED = "ruled_out_without_proof"         # a fault: the answers that count as noes aren't all known, so the item goes on
ASKED_REASON_CHARS = 240

# What one question names besides its evidence.
NAMES_SHARE = 2                             # the names of what has input may take one part in so many of a request
PATH_SOURCES, PATH_SOURCE_LINES, PATH_STEPS = 6, 80, 40
GAP_CONTEXT = 20                            # lines before and after a place where a caller may be missing
CALL_CONTEXT = 2                            # the same for a call through a pointer or a place that takes an address
MORE_TOKENS = 200                           # what the names of looked up source take besides it

# What a question says about source that was looked up for it, and why other names have none.
WHAT_FUNCTIONS = "the source of every function of the program with this name"
WHAT_HELPERS = "the source of every function of the program with this name, and of the functions of its file that it uses"
WHAT_CALLERS = "its callers, as far as the analysis knows them"
WHAT_DEFINITION = "every definition of it in the project's code"
WHAT_LINES = ("every line of the project's code that names it. Code can also change it without the name: through a pointer, a "
              "reference, a copy of the object or a macro")
WHAT_CHANGES = "code that isn't shown here gets it at these places and may change it"
NOT_NAMED = "no line of the reviewed source names it"
NO_BODY = "the program calls it, but the reviewed source doesn't have it"
NOT_ALL = "not all of its places could be read"
TOO_LONG = "its source doesn't fit into the request"
OTHER_CLASS = "the program only has functions with this name in other classes"
NOT_EVERY = "the reviewed source doesn't have every function with this name"
NO_FUNCTION = "it is called, but the analysed program has no function with this name"
MAY_CHANGE = "code that isn't shown may change it"
MORE_CALLERS = "not all of its callers are known"
NOT_DECLARED = ("no clear declaration of it as a variable outside of a class: it can be a member, or come from a macro or a header that "
                "isn't here")
MEMBER = "it is a member: code can also change it with the whole object"
PASTED = "this macro makes names from others"
MADE = "the code makes an object of this type: functions of it can run without their name, and aren't all shown"
HIDDEN = frozenset((NOT_ALL, TOO_LONG, MAY_CHANGE, NOT_DECLARED, MEMBER, PASTED, MADE))      # it is there, but isn't shown
NOT_SHOWN_NOTE = "The shown code uses these too, and their source isn't shown. If the answer depends on one, answer cannot_tell and name it."
OUTSIDE_NOTE = ("lines with this function's name that no analysed build compiled: in other source files, or left out by the preprocessor. The "
                "analysis doesn't know whether they call it")
STEP_NOTE = ("nobody could decide whether input gets past a step on the way to this function, because code that decides it couldn't be shown. "
             "Don't take that as a sign that no input gets here. If the answer depends on it, answer cannot_tell")

# What the evidence can't hold, so that a no can still miss it.
LIMITS = ("Configuration and documentation files aren't searched for the names of functions and variables: a call that only they name is missed.",
          "A name that a macro joins from parts (##) isn't found where the macro is used.",
          "What a called function uses itself, such as a global variable, is only looked up if a model asks for it.",
          "A constructor, destructor, operator or conversion that runs without its name in the source is only listed for a type that is "
          "called by name.")

# Constants that every program can have without a declaration in its source.
STANDARD = frozenset(("EOF", "SIZE_MAX", "SSIZE_MAX", "PTRDIFF_MAX", "CHAR_BIT", "PATH_MAX", "RAND_MAX", "BUFSIZ", "FLT_MAX", "FLT_MIN",
                      "FLT_EPSILON", "DBL_MAX", "DBL_MIN", "DBL_EPSILON", "INFINITY", "NAN", "M_PI", "SEEK_SET", "SEEK_CUR", "SEEK_END", "TRUE",
                      "FALSE", *(f"{kind}_{end}" for end in ("MAX", "MIN") for kind in (
                          "CHAR", "SCHAR", "UCHAR", "SHRT", "USHRT", "INT", "UINT", "LONG", "ULONG", "LLONG", "ULLONG", "INTMAX", "UINTMAX",
                          *(f"{sign}INT{bits}" for sign in ("", "U") for bits in (8, 16, 32, 64))))))
OTHER_LANGUAGES = SCRIPTS | COMPILED - C_FAMILY
BUILD_FILES = frozenset((".cmake", ".mk", ".mak", ".gradle", ".bzl"))
PURE = re.compile(r"\)[^{;]*=\s*0\s*;")
NEVER_NAMED = frozenset(("", "main", "wmain", "WinMain", "wWinMain", "operator", "lambda"))      # no call has the function's name
OPERATOR = re.compile(r"(?:^|::)operator\b")
HEAD_LINES = 200                            # a longer declaration isn't read
DEFINES = r"\s*(?:[\w@]+\s+)*(?:def|fn|func|function|sub)\s+(?:\([^)]*\)\s*)?"        # what other languages have before a new function's name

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
_LOG = logging.getLogger(__name__)


class FunctionSources(Protocol):
    """Source lines by path, as ``reach_judgment_sources.AcceptedFunctionSources`` gives them. Called from several threads."""

    def block(self, path: str, first: int, last: int, *, name: str, limit: int, around: int | None = None
              ) -> SourceBlock | None: ...

    def lines(self, path: str, line: int, context: int) -> SourceBlock | None: ...

    def parsed(self, path: str, *, name: str) -> ParsedFile | None: ...

    def text(self, path: str) -> tuple[str, ...] | None: ...

    def function_at(self, path: str, line: int) -> tuple[str, int, int] | None: ...

    def naming(self, word: str) -> tuple[tuple[str, ...], bool]:
        """The files that have the word, maybe in a longer one, and whether these are all."""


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
    number: int                         # 1, or 2 for the second look at a no
    place: int | None = None
    reused: bool = False
    refused: str | None = None          # why its yes or no counts as cannot_tell
    cause: str | None = None            # why there is no answer
    detail: str | None = None


class _Found(NamedTuple):
    """Source that was looked up for a question."""

    name: str
    told: dict[str, Any]
    reads: tuple[Read, ...]
    lacks: str = ""                     # what it still doesn't show. A no then doesn't count


class _Lines(NamedTuple):
    """The lines with a name, or why there are none to show."""

    found: _Found | str
    declared: frozenset[str] = frozenset()  # the files that declare a variable of this name outside of classes
    member: bool = False                # something else that isn't a function has the name too, like a member


@dataclass(slots=True)
class _Question:
    """A question without its text, which ``_Step.shown`` makes again from the first of ``subjects``. Or a part of one."""

    id: str
    kind: str
    subjects: list[Subject]
    evidence: tuple[str, str] = ("", "")    # hashes of what the first and the second look show
    tokens: int = 0
    whole: bool = True                  # everything that a no depends on is shown
    status: str | None = None           # why the answer has no effect
    effect: str | None = None
    level: int | None = None
    items: int = 0
    looks: list[_Looked] = field(default_factory=list)
    piece: Piece | None = None          # what a part shows
    parts: list[_Question] = field(default_factory=list)    # asked instead, because no request can hold it all
    found: tuple[_Found, ...] = ()      # what was looked up for it, while it is asked
    names: dict[str, str | None] = field(default_factory=dict)  # what was looked up, and why it isn't shown
    unfound: tuple[str, ...] = ()       # what decides it or an answer missed, and isn't shown. A no then doesn't count
    local: list[str] = field(default_factory=list)      # what an answer named and the shown source itself declares
    left_out: int = 0                   # callers and places that it can't show, not even in parts
    only_named: set[str] = field(default_factory=set)   # names whose lines are there, but weren't shown
    untold: set[str] = field(default_factory=set)       # names in ``unfound`` for which the text has no room
    behind: bool = False                # a step to the item stayed open because evidence was missing. A no then doesn't count

    @property
    def units(self) -> list[_Question]:
        """What is asked."""
        return self.parts or [self]

    @property
    def lacked(self) -> bool:
        """Whether it stayed open and didn't show all that decides it."""
        return self.effect is None and (self.status in ("evidence_shortened", "source_unavailable") or any(
            not unit.whole or unit.unfound or unit.left_out for unit in (self, *self.parts)))

    @property
    def lacks(self) -> list[str]:
        """What wasn't shown, in words for a model."""
        names = dict.fromkeys(name for unit in (self, *self.parts) for name in unit.unfound if name not in unit.untold)
        return list(names) or ["part of the code"]

    @property
    def more(self) -> More | None:
        partly = {one.name for one in self.found if one.lacks}
        without = [name for name in self.unfound if name not in partly and name not in self.untold]
        hidden = [name for name in without if self.names.get(name) in HIDDEN]
        missing = [name for name in without if self.names.get(name) not in HIDDEN]
        if not self.found and not without:
            return None
        return More(tuple(chain.from_iterable(one.reads for one in self.found)), {
            **({"also_shown": [one.told for one in self.found]} if self.found else {}),
            **({"used_but_not_shown": hidden, "about_used_but_not_shown": NOT_SHOWN_NOTE} if hidden else {}),
            **({"not_found_in_source": missing} if missing else {})})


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
    grounds: tuple[str, ...] = ()       # the words of which a no has to give one in ``through``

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
                       **({"through_of_a_no": list(self.grounds)} if self.grounds else {}),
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


def _name(text: Text) -> str:
    return f"q-{hash_of(text.content, text.blocks)[:16]}"


def _fields(content: Any) -> Iterator[str]:
    """The names of a question's own fields, which an answer may mention."""
    if isinstance(content, Mapping):
        yield from content
    for value in content.values() if isinstance(content, Mapping) else content if isinstance(content, list) else ():
        yield from _fields(value)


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


def _builds(program: Program, path: str) -> bool:
    """Whether the program has what this file calls. A gap about a file also puts it in the store's list of files, for example
    the gap that says that it's no part of the build."""
    return bool(program.in_build(path) or (files := program.files(path)) and not any(program.file_gaps.get(file) for file in files))


class _Step:
    only_whole: tuple[str, ...] = (GAP, ITEM)   # only a no helps here, so they aren't asked if a no couldn't count

    def __init__(self, check: _Judge, sources: FunctionSources, items: list[Mapping[str, Any]],
                 graphs: list[Graph], output: Path, log: Callable[[str], None], answers: _Answers):
        self.check, self.sources, self.items, self.graphs, self.answers = check, sources, items, graphs, answers
        self.programs = [graph.program for graph in graphs]
        check.shown = self.shown
        self.lock = threading.RLock()                       # held to use the programs and graphs, not to read source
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
        self.texts: dict[str, _Question] = {}               # what is asked: the questions, or the parts of one
        self.named = Places(sources, self._around, check.profile.max_input_tokens)
        self.variable = lru_cache(maxsize=4_096)(self._variable)
        self.own_name = lru_cache(maxsize=1_024)(self._own_name)
        self.type_lines = lru_cache(maxsize=1_024)(self._type_lines)
        self.calls_of = lru_cache(maxsize=4_096)(self._calls_of)
        self.outside: dict[str, tuple[tuple[tuple[Place, tuple[int, ...]], ...], bool]] = {}    # by short name: ``_outside_build``
        self.lacking: list[bytearray] = []                  # per build: the functions behind a step that lacked evidence
        self.by_subject: dict[Subject, _Question] = {}
        self.gap_keys: dict[int, dict[frozenset[_Place], tuple[str, ...]]] = {}     # per build: functions with the same gap
        self.cuts: dict[int, Cuts] = {}                     # per build, when the answers are complete
        self.subject_of: dict[tuple[int, int | tuple[int, ...]], Subject] = {}    # what a step or a gap was asked as
        self.proofs: dict[str, list[dict[str, Any]]] = {}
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
        self.lacking = [self._behind_lacking(at) for at in range(len(self.builds))]
        rest: dict[Subject, tuple[int, set[int]]] = {}
        for number in range(len(self.items)):
            if not self._reached(number) and not self._gaps(number) and not self.held[number]:
                for subject in self._rest(number):
                    self.raised[number].add(subject)
                    rest.setdefault(subject, (0, set()))[1].add(number)
        self._ask(self._questions(rest), "reach-item")

    def _behind_lacking(self, at: int) -> bytearray:
        """Marks the functions that input may get to by a step that is open because evidence about it was missing. Two noes to
        such a function itself can't make up for that.

        It follows all that the analysis assumes: calls, returns that the store has, input that a function gives back to its
        callers, calls through an unknown pointer, and a library that calls what was handed to it or an override.
        """
        build = self.builds[at]
        graph, facts = build.graph, Facts(build.graph, build.judgments)
        found = Pass(graph)
        found.no_returns, found.no_calls = facts.no_returns, facts.no_calls
        first: set[int] = set()
        for (of, kind, keys), question in self.by_subject.items():
            if of != at or kind == ITEM or not question.lacked:
                continue
            numbers = [self._id(at, key) for key in keys]
            if kind == HAND_BACK:
                first.update(graph.returned_to(numbers[0]), graph.callers_of(numbers[0]))
            else:
                first.update(numbers[1:] if kind == CALL else numbers)
        if not first:
            return found.order
        fresh = found.start(first, 1)
        found.hand_back({*first, *found.receivers(found.spread(fresh, 1))}, graph.reverse)
        arguments: set[int] = set()
        while True:
            behind = {number for number, order in enumerate(found.order) if order}
            passed = set().union({-1} if graph.open_calls else (), *(graph.pointers[number] for number in behind & graph.pointers.keys()))
            more = set(graph.pointed_at(passed - arguments))
            arguments |= passed
            if not behind.isdisjoint(graph.bodyless):
                more |= graph.virtual | graph.callbacks
            fresh = found.start(more, 1)
            if not fresh:
                break
            found.spread(fresh, 1)
        return found.order

    def _lacks(self, number: int) -> bool:
        return any(self._is_behind(at, function) for at, function in self.places[number])

    def _is_behind(self, at: int, function: int) -> bool:
        return bool(self.lacking and self.lacking[at][function])

    def _lacking_step(self, at: int, before: str, after: str) -> list[str] | None:
        """What was missing to decide the step between two functions, if that kept it open."""
        for subject in ((at, HAND_BACK, (before,)), (at, CALL, (before, after)), (at, CALL, (after, before))):
            if (question := self.by_subject.get(subject)) is not None and question.lacked:
                return question.lacks
        return None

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
            if name in self.questions and self.questions[name].whole != question.whole:
                # The same text, but only one of the builds shows with it all that a no depends on. So a no counts only there.
                name = question.id = f"{name}-{'whole' if question.whole else 'cut'}"
            if name in self.questions:              # builds with the same source share it
                question = self.questions[name]
            else:
                self.questions[name] = fresh[name] = question
                question.parts = [self.texts.setdefault(part.id, part) for part in question.parts]
                if not question.parts:
                    self.texts[name] = question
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
        shown = self._evidence(subject)
        question = _Question("", subject[1], [], behind="about_open_steps" in shown.content)
        only_whole = question.kind in self.only_whole
        text = text_of(shown, self._room(), only_whole=only_whole)
        if text.too_large and not text.missing:
            question.parts = self._parts(shown, question)
            if question.parts:
                question.id = f"q-{sha256_hex({'parts': [part.id for part in question.parts]})[:16]}"
                question.tokens = sum(part.tokens for part in question.parts)
                return question
        question.left_out = max(shown.left_out, text.left_out)
        if text.blocks and (shown.helpers or shown.places or shown.variables_of):
            self._known(question, shown, text)
            text = text_of(shown, self._room(), more=question.more)
        question.id = _name(text)
        self._word(question, text)
        if not text.blocks:
            question.status = "evidence_shortened" if text.too_large else "source_unavailable"
        elif only_whole and not text.whole:
            question.status = "evidence_shortened"          # a no couldn't count: not asked
        return question

    def _parts(self, shown: Evidence, question: _Question) -> list[_Question]:
        """The parts of a question that no request can hold. None if they can't show everything either."""
        parts = []
        for piece in split(shown, self._room()):
            text = text_of(shown, self._room(), piece=piece, only_whole=True)
            if not text.whole or text.tokens > self._room():
                return []
            part = _Question("", question.kind, question.subjects, piece=piece, behind=question.behind)
            if shown.helpers or shown.places or shown.variables_of:
                self._known(part, shown, text)
                text = text_of(shown, self._room(), piece=piece, more=part.more, only_whole=question.kind in self.only_whole)
            part.id = _name(text)
            self._word(part, text)
            parts.append(part)
        return parts

    @staticmethod
    def _word(question: _Question, text: Text) -> None:
        question.evidence = (hash_of({"look": 1, **text.content}, text.blocks), hash_of({"look": 2, **text.content}, text.blocks))
        question.tokens = text.tokens
        question.whole = text.whole and not question.unfound

    def shown(self, name: str) -> tuple[dict[str, Any], tuple[SourceBlock, ...]] | None:
        """The question's text, made again. None if it isn't the text that was planned. Called from several threads."""
        question = self.texts[name]
        text = self._text(question)
        same = hash_of({"look": 1, **text.content}, text.blocks) == question.evidence[0]
        return (text.content, text.blocks) if same else None

    def _text(self, question: _Question) -> Text:
        return text_of(self._evidence(question.subjects[0]), self._room(), piece=question.piece, more=question.more,
                       only_whole=question.kind in self.only_whole)

    def _evidence(self, subject: Subject) -> Evidence:
        at, kind, keys = subject
        if kind == ITEM:
            with self.lock:
                name = self._named(at, self._id(at, *keys))["name"]
            self._outside_build(name)                       # reads source
        with self.lock:
            return {HAND_BACK: self._hand_back, CALL: self._call, GAP: self._gap, ITEM: self._item}[kind](at, *keys)

    def _room(self) -> int:
        """The tokens that one request has for questions."""
        return self.check.profile.max_input_tokens - self.base

    def _function(self, at: int, number: int, around: int | None = None, limit: int | None = None) -> Read | None:
        """Reads the function's source, if the build has its body. All of it, unless there is a ``limit`` on the lines."""
        build = self.builds[at]
        function = build.view.function(number)
        has_body, = build.program.store.execute("SELECT has_body FROM functions WHERE id=?", (number,)).fetchone()
        if not has_body or not function["path"] or not function["start_line"]:
            return None
        return lambda: self.sources.block(
            function["path"], function["start_line"], function["end_line"] or 0, name=function["name"],
            limit=limit or WHOLE, around=around)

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

    def _input_from(self, at: int, number: int) -> tuple[list[dict[str, Any]], list[int], int | None, bool]:
        """Where the function gets untrusted input: by itself, from its caller, or from what it calls. The other functions of
        these, where in this one that is, and whether a request has room for the names of all of them."""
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
        left = self._room() // NAMES_SHARE
        more = 0
        for target in graph.called(number):
            if view.marks[target] & HOLDS and target not in (before, number):
                if left < 0:
                    more += 1
                    continue
                others.append(target)
                edge = view.edge(number, target, True) or {}
                lines.append(edge.get("call_line"))
                found.append(self._named(at, target, how="it calls this function, which has input", call_line=lines[-1]))
                left -= told_tokens(found[-1])
        if more:
            found.append({"how": f"{more} more functions that it calls have input"})
        return found, others, next(filter(None, lines), None), not more

    def _hand_back(self, at: int, key: str) -> Evidence:
        number = self._id(at, key)
        sources, others, line, whole = self._input_from(at, number)
        view, graph = self.builds[at].view, self.builds[at].graph
        start = graph.middle[number]
        ways = sorted(view.program.vias(number, graph.targets[start:start + graph.returned_possible.get(number, 0)]))
        via = list(_that_fit(ways, self._room() // (2 * NAMES_SHARE)))
        if len(via) < len(ways):
            whole = False
            via.append(f"{len(ways) - len(via)} more ways")
        content = {"question": HAND_BACK, "function": self._named(at, number), "input_from": sources,
                   **({"suspected_through": via} if via else {})}
        function = view.function(number)
        uses = (function["path"], function["start_line"], function["end_line"] or function["start_line"])
        return Evidence(
            content, self._function(at, number) or _no_source, whole=whole, window=self._window(at, number, line),
            extra=[(view.function(other)["name"], read) for other in others if (read := self._signature(at, other)) is not _no_source],
            variables_of=uses if all(uses) else None,
            helpers=[(view.function(other)["name"], read) for other in others if (read := self._function(at, other)) is not None])

    def _window(self, at: int, number: int, line: int | None) -> Callable[[int], SourceBlock | None]:
        """So many lines around this one, for a function that no request can hold."""
        def read(limit: int) -> SourceBlock | None:
            with self.lock:
                window = self._function(at, number, line, limit)
            return window() if window is not None else None
        return read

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
            places = ", ".join(f"line {line}" for line in sorted(set(filter(None, lines))))
            step = f"{step}; the compiled program also has a call or a reference that may run the target, at {places or 'an unknown place'}"
        return edge, step, None not in lines

    def _call(self, at: int, caller: str, target: str) -> Evidence:
        a, b = self._id(at, caller), self._id(at, target)
        edge, step, in_source = self._between(at, a, b)
        content: dict[str, Any] = {"question": CALL, "caller": self._named(at, a), "target": self._named(at, b),
                                   "step": step or edge["edge"], "line": edge["call_line"]}
        # Each part would have to show the call and what it depends on, so a caller that is too long is cut instead.
        shown = Evidence(content, self._function(at, a) or _no_source, signatures=[self._signature(at, b)], whole=in_source,
                         splits=False, window=self._window(at, a, edge["call_line"]))
        own = self.builds[at].view.function(a)
        if edge["call_line"]:
            shown.places.append((edge["call_path"] or own["path"], edge["call_line"]))
        if edge["edge"] in ("virtual_call", "call_by_name"):
            return shown
        content["address_taken_at"] = []
        shown.ways, shown.left_out = self._listed(content, (
            Way("address_taken_at", {"path": path, "line": line},
                lambda path=path, line=line: self.sources.lines(path, line, CALL_CONTEXT))   # type: ignore[misc]
            for path, line in self._address_taken(at, b)
            if path != own["path"] or not own["start_line"] <= line <= (own["end_line"] or 0)))
        shown.places.extend((way.told["path"], way.told["line"]) for way in shown.ways if way.read is not _no_source)
        return shown

    def _address_taken(self, at: int, number: int) -> Iterator[tuple[str, int]]:
        program = self.builds[at].program
        found = dict.fromkeys((path, line) for path, line in program.store.execute(
            "SELECT p.path,r.line FROM roots r JOIN files p ON p.id=r.file "
            "WHERE r.function=? AND r.kind='address_in_global_data' ORDER BY p.path,r.line", (number,)) if path and line)
        yield from list(found)
        for caller in self._callers(at, number):
            edge = program.edge(caller, number, True)
            if edge is not None and edge["edge"] in ("address_taken", "data_table", "callback") and edge["call_line"]:
                place = edge["call_path"] or program.function(caller)["path"], edge["call_line"]
                if place not in found:
                    found[place] = None
                    yield place

    def _listed(self, content: Mapping[str, Any], ways: Iterable[Way]) -> tuple[list[Way], int]:
        """All of them. If not even all parts of a question can hold their names, as many as they can, that there are more, and
        how many."""
        left = MOST_REQUESTS * self._room() - tokens(content, ())
        listed: list[Way] = []
        ways = iter(ways)
        for way in ways:
            left -= told_tokens(way.told)
            if left < 0:
                return [*listed, Way(way.group, "there are more", _no_source)], 1 + sum(1 for _ in ways)
            listed.append(way)
        return listed, 0

    def _callers(self, at: int, number: int) -> list[int]:
        return sorted(set(self.builds[at].graph.callers_of(number)) - {number})

    def _gap(self, at: int, *keys: str) -> Evidence:
        numbers = [self._id(at, key) for key in keys]
        content = {"question": GAP, "functions": [self._named(at, number) for number in numbers], "places": []}
        ways, left_out = self._listed(content, self._unrecorded("places", self._gap_places(at, numbers[0])))
        return Evidence(content, None, ways, last_signatures=[self._signature(at, number) for number in numbers], left_out=left_out)

    def _unrecorded(self, group: str, places: Iterable[_Place]) -> Iterator[Way]:
        """Places where a caller may be missing."""
        for place in sorted(places):
            yield Way(group, {name: value for name, value in place._asdict().items() if value}, (
                (lambda path=place.path, line=place.line: self.sources.lines(path, line, GAP_CONTEXT))   # type: ignore[misc]
                if place.path and place.line else _no_source))

    def _item(self, at: int, key: str) -> Evidence:
        number = self._id(at, key)
        view, graph = self.builds[at].view, self.builds[at].graph
        sources, others, _line_in_it, whole = self._input_from(at, number)
        content: dict[str, Any] = {"question": ITEM, "function": self._named(at, number), "input_from": sources}
        root = view.root(number, PROGRAM)
        if root["kind"] not in ("coverage_gap", "untrusted_input"):
            content["starts_as"] = {name: root[name] for name in ("kind", "source", "detail", "path", "line") if root[name]}
        callers = self._callers(at, number)
        if number in graph.virtual or number in graph.callbacks:
            content["library_may_call_it"] = True
        ways: list[Iterable[Way]] = []
        if number in graph.own and self.builds[at].judgments.gaps.get(key) is not False:
            content["callers_may_be_missing_at"] = []
            ways.append(self._unrecorded("callers_may_be_missing_at", self._gap_places(at, number)))
        through = self._pointer_calls(at, number)
        if (one := next(through, None)) is not None:
            content["pointer_calls"] = []
            ways += [one], through
        content["callers"] = []
        ways.append(self._told_callers(at, number, callers))
        outside, searched = self._outside_build(content["function"]["name"])
        if outside:
            content["named_outside_the_build"] = []
            content["about_named_outside_the_build"] = OUTSIDE_NOTE
            ways.append(Way("named_outside_the_build", {"path": place.path, "lines": list(lines)}, self._at(place))
                        for place, lines in outside)
        listed, left_out = self._listed(content, chain.from_iterable(ways))
        shown = Evidence(content, self._function(at, number) or _no_source, listed, whole=whole and searched, left_out=left_out)
        if self._is_behind(at, number):
            content["about_open_steps"] = STEP_NOTE
        if view.order[number] == NOTHING:
            return shown
        steps = view.chain(number)
        path = [self._named(at, steps[0])]
        for before, after in pairwise(steps[-PATH_STEPS:]):
            step = view.step(before, after)
            path.append(self._named(at, after, step=step["edge"], call_line=step["call_line"], proved=bool(step["certain"]),
                                    undecided_because_not_shown=None if step["certain"] or step["judged"] else self._lacking_step(
                                        at, view.function(before)["key"], view.function(after)["key"])))
        if len(steps) > PATH_STEPS:
            path.insert(1, {"name": f"{len(steps) - PATH_STEPS} steps left out"})
        content["path"] = path
        nearby = dict.fromkeys([*others, *steps[-2:-PATH_STEPS - 1:-1]])
        reads = [(view.function(other)["name"], read) for other in nearby if other not in callers
                 and (read := self._function(at, other, limit=PATH_SOURCE_LINES)) is not None]
        shown.extra = [(name, read if place < PATH_SOURCES else None) for place, (name, read) in enumerate(reads)]
        return shown

    def _told_callers(self, at: int, number: int, callers: Iterable[int]) -> Iterator[Way]:
        for caller in callers:
            edge, step, in_source = self._between(at, caller, number)
            yield Way("callers", self._named(at, caller, call_line=edge["call_line"], step=step),
                      in_source and self._function(at, caller) or _no_source)

    def _pointer_calls(self, at: int, number: int) -> Iterator[Way]:
        build = self.builds[at]
        for caller, path, line in build.graph.pointer_calls(number, build.view.order):
            told = self._named(at, caller, call_line=line or None)
            path = path or told["path"]
            yield Way("pointer_calls", told, (
                (lambda path=path, line=line: self.sources.lines(path, line, CALL_CONTEXT))  # type: ignore[misc]
                if path and line else _no_source))

    def _outside_build(self, function: str) -> tuple[tuple[tuple[Place, tuple[int, ...]], ...], bool]:
        """Where lines that no analysed build compiled name a function, other than to declare it. There can be a caller that the program
        doesn't know. And whether the index of the source could tell of all of them."""
        of = short_name(function)
        name = of.removeprefix("~")                       # what makes an object also runs its destructor
        if name in NEVER_NAMED or name in KEYWORDS - {"new", "delete"} and OPERATOR.search(function):   # ``operator bool``
            return (), True
        if (known := self.outside.get(of)) is not None:
            return known
        files, searched = self.sources.naming(name)
        found: dict[Place, list[int]] = {}
        for path in filter(may_be_code, files):
            if (text := self.sources.text(path)) is None:
                searched = False
                continue
            with self.lock:
                built = any(_builds(program, path) for program in self.programs)
            for number in self._left_out(path, name) if built else self._may_call(path, text, name):
                found.setdefault(self.named.place(path, number), []).append(number)
        self.outside[of] = tuple((place, tuple(lines)) for place, lines in sorted(found.items())), searched
        return self.outside[of]

    def _may_call(self, path: str, text: Sequence[str], name: str) -> Iterator[int]:
        """The lines of a file that name a function and don't clearly only declare it or are a comment."""
        named, defines = whole_word(name), re.compile(rf"{DEFINES}{re.escape(name)}\b")
        file = PurePosixPath(path)
        if suffix(path) in SCRIPTS | BUILD_FILES or file.name == "CMakeLists.txt" or file.name.casefold().startswith("makefile"):
            yield from (number for number, line in enumerate(text, start=1) if name in line and named.search(line)
                        and not line.lstrip().startswith(("#", "//")) and not defines.match(line))
            return
        code, with_texts = self.named.code(path), Code(text, texts=True)
        assert code is not None
        for number, line in enumerate(with_texts.lines, start=1):
            if name not in line or not (mentions := len(named.findall(line))) or code.directives[number - 1] == "include":
                continue
            if (code.directives[number - 1] or mentions > len(named.findall(code.lines[number - 1]))      # also in a string
                    or not (suffix(path) in OTHER_LANGUAGES and defines.match(line)) and not _only_declares(code, number, name)):
                yield number

    def _left_out(self, path: str, name: str) -> Iterator[int]:
        """The same lines of a file of a build, as far as the preprocessor may have left them out."""
        code = self.named.code(path)
        if code is None or suffix(path) in OTHER_LANGUAGES:
            return
        named = whole_word(name)
        inside = _conditional(code)
        for number, line in enumerate(code.lines, start=1):
            if inside[number - 1] and name in line and named.search(line) and not code.directives[number - 1] and (
                    not _only_declares(code, number, name) and not self._compiled_call(path, number)):
                yield number

    def _compiled_call(self, path: str, line: int) -> bool:
        """Whether a build has a call at this line."""
        with self.lock:
            return any(line in self.programs[at].call_lines(function) for at, function in self._enclosing(path, line))

    def _enclosing(self, path: str, line: int) -> list[tuple[int, int]]:
        """Build and number of the functions around a line."""
        with self.lock:
            return [(at, number) for at, program in enumerate(self.programs) for file in program.files(path)
                    for number, _short in program.at_line(file, line)]

    def _at(self, place: Place) -> Read:
        return lambda: self.sources.block(place.path, place.first, place.last, name="", limit=WHOLE)

    # -- what is looked up for a question ---------------------------------------------------------------
    def _known(self, question: _Question, shown: Evidence, text: Text) -> None:
        """Look up what decides a step and is known before the first answer. What can't be shown is recorded."""
        blocks = list(text.blocks)
        left = self._room() - text.tokens - MORE_TOKENS
        found: list[_Found] = []
        for name, one in chain(((name, _Found(name, {"name": name, "what": WHAT_FUNCTIONS}, (read,))) for name, read in shown.helpers),
                               self._variables(shown.variables_of, question.piece, left) if shown.variables_of else (),
                               self._on_lines(shown, left)):
            new = one if isinstance(one, str) else self._new(one, blocks, left)
            if isinstance(new, str) or isinstance(one, _Found) and not one.reads:
                question.names[name] = new if isinstance(new, str) else one.lacks       # type: ignore[union-attr]
                left -= told_tokens(name) + 1
                if left < 0:
                    question.untold.add(name)
                if not isinstance(one, str):
                    question.only_named.add(name)
                continue
            assert isinstance(one, _Found)
            # That these are all lines with a variable helps also if other source already shows them.
            if new or one.told["what"] == WHAT_LINES or one.lacks:
                question.names[name] = question.names.get(name)     # one of several with the name may not fit
                blocks += new
                found.append(one)
                left -= told_tokens(one.told) + sum(tokens({}, [block]) for block in new)
        self._take(question, found)

    def _take(self, question: _Question, found: Iterable[_Found]) -> None:
        """Set what the question shows and what it lacks."""
        question.found = tuple(found)
        for one in question.found:
            question.names[one.name] = question.names.get(one.name) or one.lacks or None
        question.unfound = tuple(name for name, why in question.names.items() if why is not None)

    def _variables(self, main: tuple[str, int, int], piece: Piece | None, room: int) -> Iterator[tuple[str, _Found | str]]:
        """What the main source uses and doesn't declare itself, or what the shown part of it does. Then the functions that it calls,
        which can be in other files."""
        path, first, last = main
        shown = (piece.first, piece.last) if piece is not None else (first, last)
        called: list[str] = []
        yield from self._used(path, (first, last), shown, {}, called=called)
        for name in called:
            if (source := self._functions(name, room)) is not None:
                yield name, source

    def _on_lines(self, shown: Evidence, left: int) -> Iterator[tuple[str, _Found | str]]:
        """What a call goes through: the functions that get the pointer, and the variables and members it is in."""
        seen = {short_name(shown.content[name]["name"]): Use(True, True, True) for name in ("caller", "target") if name in shown.content}
        for path, line in dict.fromkeys(shown.places):
            code = self.named.code(path)
            if code is None or not 1 <= line <= len(code):
                yield f"{path}:{line}", NOT_ALL
                continue
            around = self._around(path, line)
            whole = statement_lines(code, line) if around is not None else (line, line)
            if whole is None:
                yield f"{path}:{line}", NOT_ALL
            yield from self._used(path, around or (line, line), whole or (line, line), seen, left)

    def _used(self, path: str, around: tuple[int, int], lines: tuple[int, int], seen: dict[str, Use], left: int | None = None,
              called: list[str] | None = None) -> Iterator[tuple[str, _Found | str]]:
        """What code of a function uses that the function doesn't declare, and what the macros in it use: the lines that name it, or
        why they don't show all that sets it. ``left``: also the source of functions that it uses, if so many tokens can hold it.
        ``called``: takes the names of these functions instead."""
        code = self.named.code(path)
        if code is None or suffix(path) in OTHER_LANGUAGES:
            yield path, NOT_ALL
            return
        for name in self._lasting(code, around, lines):
            yield name, _Found(name, {}, (), MAY_CHANGE)
        waiting = deque(used_names(code, *around, lines=lines).items())
        while waiting:
            name, use = waiting.popleft()
            before = seen.get(name, Use())
            if name in seen and (before.value or not use.value) and (before.member or not use.member):
                continue
            seen[name] = Use(before.called or use.called, before.value or use.value, before.member or use.member)
            lines_of = self.variable(name)
            places = self.named.of(name)
            if use.called and places.complete and places.definition and places.kinds.isdisjoint((MACRO, CONSTANT)) and not self._is_plain(
                    Type((name,))):
                assert isinstance(lines_of.found, _Found)
                yield name, _lacking(lines_of.found, MADE)
            if self._named_functions(name):
                if left is not None:
                    source = self._functions(name, left, helpers=True)
                    assert source is not None
                    yield name, source
                elif called is not None and (use.member or name not in WELL_KNOWN or not self._of_library(name)):
                    called.append(name)
                # What has the name of a function can also be a variable or a member that holds one.
                if not (use.value and (use.member or lines_of.declared) or use.member and lines_of.member):
                    continue
            if MACRO in places.kinds:
                yield name, lines_of.found
                for given in self._macros(name, places.places):
                    if given is None:
                        yield name, _Found(name, {}, (), PASTED)
                    else:
                        waiting.extend(given.items())
                continue
            if places.complete and places.definition:           # a type or a constant
                if left is not None and use.called and CONSTANT not in places.kinds:
                    yield name, lines_of.found
                continue
            if name in STANDARD and not places.kinds and not lines_of.declared:
                continue
            found = lines_of.found
            if left is None and use.called and not use.value and not lines_of.declared and not lines_of.member:
                yield name, NO_FUNCTION
                continue
            if isinstance(found, _Found):
                if use.member and not found.lacks:
                    found = _lacking(found, MEMBER)
                if left is None and found.lacks and path not in lines_of.declared:
                    found = _Found(name, {}, (), found.lacks)
            yield name, found

    def _lasting(self, code: Code, around: tuple[int, int], lines: tuple[int, int]) -> list[str]:
        """The ``static`` variables of a function that are used in these lines and that other code can change without their name."""
        found = static_types(code, *around)
        used = {token for number in range(lines[0], min(lines[1], len(code)) + 1) for token in tokens_of(code.lines[number - 1])} if found else ()
        return [name for name, types in found.items() if name in used and not all(one is not None and self._is_plain(one) for one in types)]

    def _is_plain(self, one: Type) -> bool:
        return "constexpr" in one.words or is_plain(one, self.type_lines)

    def _type_lines(self, name: str) -> tuple[tuple[Code, int], ...] | None:
        """The lines of the project's C and C++ code that name a type. None if they aren't all known."""
        files, complete = self.sources.naming(name)
        found: list[tuple[Code, int]] = []
        for path in files if complete else ():
            if may_be_code(path) and suffix(path) not in OTHER_LANGUAGES:
                if (code := self.named.code(path)) is None:
                    return None
                found += [(code, number) for number, line in enumerate(code.lines, start=1) if name in line]
        return tuple(found) if complete else None

    def _macros(self, name: str, places: Iterable[Place]) -> Iterator[dict[str, Use] | None]:
        """What each definition of the macro uses. None: it makes names from others."""
        for path, first, last in places:
            code = self.named.code(path)
            for number in range(first, min(last, len(code)) + 1) if code is not None else ():
                if code.directives[number - 1] == "define" and tokens_of(code.lines[number - 1])[2:3] == [name]:
                    end = number
                    while end < len(code) and code.lines[end - 1].rstrip().endswith("\\"):
                        end += 1
                    yield names_of_macro(code, number, end)

    def _around(self, path: str, line: int) -> tuple[int, int] | None:
        """First and last line of the function around the line."""
        with self.lock:
            for program in self.programs:
                for file in program.files(path):
                    for number, _short in program.at_line(file, line):
                        first, last, has_body = program.store.execute(
                            "SELECT start_line,end_line,has_body FROM functions WHERE id=?", (number,)).fetchone()
                        if has_body and first and last:
                            return first, last
        function = self.sources.function_at(path, line)
        return function[1:] if function is not None else None

    def _variable(self, name: str) -> _Lines:
        """Every line of the source that names something, or its definition. Or why there is none to show."""
        places = self.named.of(name)
        if not places.complete or not places.places:
            return _Lines(NOT_NAMED if places.complete else NOT_ALL)
        reads = tuple(map(self._at, places.places))
        if places.definition:
            return _Lines(_Found(name, {"name": name, "what": WHAT_DEFINITION}, reads))
        named = whole_word(name)
        lines: dict[str, list[tuple[int, tuple[int, int] | None]]] = defaultdict(list)
        for path, first, last in places.places:
            text = self.sources.text(path) or ()
            # A store of another version of the file can end a function after the last line. ``_at`` doesn't show such a place.
            lines[path].extend((number, self._around(path, number)) for number in range(first, min(last, len(text)) + 1)
                               if named.search(text[number - 1]))
        types: list[Type] = []
        declared_at: list[tuple[str, int]] = []
        files: set[str] = set()
        defined = member = False
        for path, numbers in lines.items():
            if suffix(path) not in OTHER_LANGUAGES and (code := self.named.code(path)) is not None:
                said = types_of(name, code, (number for number, around in numbers if around is None))
                types += said.types
                declared_at += [(path, number) for number in said.lines]
                defined, member = defined or said.defined, member or said.otherwise
                files |= {path} if said.types else set()
        changes = list(self._changes(name, lines, types, declared_at))
        one = _Found(name, {"name": name, "what": WHAT_LINES}, reads)
        if changes:
            one = _Found(name, {**one.told, "may_also_change_it": changes, "about_may_also_change_it": WHAT_CHANGES}, reads, MAY_CHANGE)
        elif not defined or member:
            one = _lacking(one, NOT_DECLARED)
        return _Lines(one, frozenset(files), member)

    def _changes(self, name: str, lines: Mapping[str, Iterable[tuple[int, tuple[int, int] | None]]], types: Sequence[Type],
                 declared_at: Sequence[tuple[str, int]]) -> Iterator[dict[str, Any]]:
        """Where the lines with a variable give it to code that may change it, once for each function that gets it. An object of a class
        can give itself away where it is declared, also a constant one."""
        told = set()
        for one, (path, number) in zip(types, declared_at, strict=True):
            if not self._is_plain(one):
                told.add("")
                yield {"path": path, "line": number}
                break
        if constant(types):
            return
        for path, numbers in lines.items():
            code = self.named.code(path) if suffix(path) not in OTHER_LANGUAGES else None
            for number, around in numbers:
                for one in handed_on(name, code, number, types, around) if code is not None else (HandedOn(number),):
                    if one.receiver not in told and not self._leaves_it(path, one, types):
                        told.add(one.receiver)
                        yield {**({"function": one.receiver} if one.receiver else {}), "path": path, "line": number}

    def _leaves_it(self, path: str, handed: HandedOn, types: Sequence[Type]) -> bool:
        """Whether every function that can be meant by the receiver's name can't change what it gets."""
        name = handed.receiver
        if not name:
            return False
        if handed.library:
            return self._of_library(name)
        functions = self._with_name(name)
        called: dict[int, bool] = defaultdict(bool)
        for at, number in self._enclosing(path, handed.line):
            called[at] = called[at] or name in self.calls_of(at, number)
        # A name that is called in a build has a function there, so there is at least one to look at.
        return bool(called) and all(called.values()) and all(only_reads(
            self._head(one["path"], one["start_line"] or 0), name, handed.argument, types if handed.itself else ()) for one in functions)

    def _with_name(self, name: str) -> list[dict[str, Any]]:
        with self.lock:
            return [program.function(number) for program in self.programs for number, in program.store.execute(
                "SELECT id FROM functions WHERE short=? ORDER BY id", (name,)).fetchall()]

    def _of_library(self, name: str) -> bool:
        """Whether a name of the C library can't mean code of the project."""
        return not self.own_name(name) and not any(
            one["path"] and self.sources.text(one["path"]) is not None for one in self._with_name(name))

    def _calls_of(self, at: int, number: int) -> frozenset[str]:
        """The short names of the functions that a function may call."""
        with self.lock:
            return frozenset(short_name(self.programs[at].function(target)["name"]) for target in self.graphs[at].called(number))

    def _own_name(self, name: str) -> bool:
        """Whether the reviewed source may have a function or a macro of its own with the name of one of the C library."""
        files, complete = self.sources.naming(name)
        named = whole_word(name)
        for path in filter(may_be_code, files):
            if (text := self.sources.text(path)) is None:
                return True
            code = self.named.code(path) or Code(text)
            if any(name in line and named.search(line) and _may_define(code, number, name) for number, line in enumerate(code.lines, start=1)):
                return True
        return not complete

    def _head(self, path: str, line: int) -> str:
        """The text of a function up to its body, or its declaration. Empty if that isn't clear."""
        code = self.named.code(path) if path and line else None
        lines: list[str] = []
        for number in range(line, min(len(code), line + HEAD_LINES - 1) + 1) if code is not None else ():
            if code.directives[number - 1]:
                return ""
            lines.append(code.lines[number - 1])
            if end := re.search("[{;]", lines[-1]):
                lines[-1] = lines[-1][:end.end()]
                return "\n".join(lines)
        return ""

    def _named_functions(self, name: str) -> list[tuple[int, int, str, int, int]] | str:
        """Build, id, name, has_body and is_virtual of the functions that a name in an answer or on a line can mean. Or why the
        ones with this name can't be meant."""
        short, of = short_name(name), name.rpartition("::")[0]
        with self.lock:
            found = [(at, *row) for at, program in enumerate(self.programs) for row in program.store.execute(
                "SELECT id,name,has_body,is_virtual FROM functions WHERE short=? ORDER BY id", (short,))]
        if of and found:
            of_class = whole_word(short_name(of))
            own = [one for one in found if of_class.search(one[2].rpartition(short)[0])]
            if not own:
                return OTHER_CLASS
            if not any(is_virtual for *_, is_virtual in own):           # an override has the name of another class
                found = own
        return found

    def _functions(self, name: str, left: int, *, helpers: bool = False) -> _Found | str | None:
        """The source of the functions with a name in all builds. Or why there is none to show; None: no function has it."""
        found = self._named_functions(name)
        if isinstance(found, str) or not found:
            return found or None
        with_body = {of for _at, _number, of, has_body, _virtual in found if has_body}
        if not with_body:
            return NO_BODY
        if len(found) > max(1, left // LINE_TOKENS):
            return TOO_LONG
        without = {of for at, number, of, _body, _virtual in found if of not in with_body and not self._pure(at, number)}
        reads: dict[tuple[str, int], Read] = {}
        with self.lock:
            for at, number, _of, has_body, _virtual in found:
                if not has_body:
                    continue
                program = self.programs[at]
                own = program.function(number)["path"]
                for other in (number, *(self.builds[at].graph.called(number) if helpers else ())):
                    function = program.function(other)
                    if function["path"] == own and (read := self._function(at, other)) is not None:
                        reads.setdefault((own, function["start_line"]), read)
        told: dict[str, Any] = {"name": name, "what": WHAT_HELPERS if helpers else WHAT_FUNCTIONS}
        if without:
            told["without_source"] = sorted(without)
        return _Found(name, told, tuple(reads.values()), NOT_EVERY if without else "")

    def _pure(self, at: int, number: int) -> bool:
        """Whether the class only declares the function (``= 0``), so that there is no source of it to show."""
        with self.lock:
            function = self.programs[at].function(number)
        return PURE.search(self._head(function["path"], function["start_line"] or 0)) is not None

    def _callers_of(self, name: str) -> _Found | str | None:
        """What a question about a single function would say about who runs the functions with this name. Only for a name of
        which ``_functions`` can show the source: so there aren't too many."""
        told: list[dict[str, Any]] = []
        reads: list[Read] = []
        functions = self._named_functions(name)
        if isinstance(functions, str) or not functions:
            return functions or None
        self._outside_build(name)                           # its search needn't hold the lock
        whole = True
        with self.lock:
            for at, number, *_ in functions:
                shown = self._item(at, self.programs[at].function(number)["key"])
                whole = whole and shown.whole
                lists: dict[str, list[Any]] = defaultdict(list)
                for way in shown.ways:
                    lists[way.group].append(way.told)
                    reads.append(way.read)
                said = {**{key: value for key, value in shown.content.items() if key not in ("question", "path")}, **lists}
                if said not in told:
                    told.append(said)
        return _Found(name, {"name": name, "what": WHAT_CALLERS, "functions": told}, tuple(reads), "" if whole else MORE_CALLERS)

    def _new(self, one: _Found, blocks: Sequence[SourceBlock], left: int) -> list[SourceBlock] | str:
        """What it shows that isn't in ``blocks``. Or why it can't be shown: a part of it wouldn't do."""
        left -= told_tokens(one.told)
        new: list[SourceBlock] = []
        for read in one.reads:
            block = read()
            if block is None or is_shortened(block):
                return NOT_ALL
            if not any(other.covers(block) for other in chain(blocks, new)):
                left -= tokens({}, [block])
                if left < 0:
                    return TOO_LONG
                new.append(block)
        return new

    def _add(self, question: _Question) -> bool:
        """Look up what the last answer names as missing. Whether that gives something new to show."""
        place = question.looks[-1].place
        assert place is not None
        said = [name for name in words(self.answers.at(place).get("reason") or "")
                if (name not in question.names or name in question.only_named) and name not in question.local]
        if not said:
            return False
        text = self._text(question)
        blocks = list(text.blocks)
        left = self._room() - text.tokens - MORE_TOKENS
        own = {*_fields(text.content), *ANSWERS}
        shown = [[line.partition("|")[2] for line in block.lines] for block in blocks]
        found: list[_Found] = []
        for name in said:
            if name in own:
                continue
            uses = [lines for lines in shown if any(whole_word(name).search(code_of(line)) for line in lines)]
            if name == short_name(name) and uses and all(is_local(name, lines) for lines in uses):
                question.local.append(name)                 # what there is to know of it is shown
                continue
            question.names[name] = None
            question.only_named.discard(name)
            for one in self._meant(question, text.content, name, left):
                new = one if isinstance(one, str) else self._new(one, blocks, left)
                if isinstance(new, str):
                    question.names[name] = new
                    break
                assert isinstance(one, _Found)
                question.names[name] = question.names[name] or one.lacks or None
                if new:
                    found.append(one)
                    blocks += new
                    left -= told_tokens(one.told) + sum(tokens({}, [block]) for block in new)
                    break                                   # otherwise all of it is shown already
        if not found:
            return False                                    # the answer would be the same
        before = question.found, question.unfound
        self._take(question, (*question.found, *found))
        if question.unfound and question.kind in self.only_whole:
            question.found, question.unfound = before
            return False                                    # a no couldn't count
        text = self._text(question)
        if not text.whole and question.kind in self.only_whole or text.tokens > self._room():
            question.found, question.unfound = before
            return False
        self._word(question, text)
        return True

    def _meant(self, question: _Question, content: Mapping[str, Any], name: str, left: int) -> Iterator[_Found | str]:
        """What a name in an answer can stand for, the most likely first."""
        functions = self._functions(name, left, helpers=question.kind == CALL)
        if functions is None:
            yield self.variable(short_name(name)).found
            return
        yield functions
        # The function is shown, so what the answer lacks is who runs it.
        if question.kind == ITEM and short_name(content["function"]["name"]) != short_name(name):
            if (callers := self._callers_of(name)) is not None:
                yield callers

    # -- asking -----------------------------------------------------------------------------------------
    def _ask(self, questions: Sequence[_Question], stage: str) -> None:
        """Ask the questions. Of one in parts, twice as many as before each time, as long as they can still settle it."""
        waiting = [question for question in questions if question.status is None]
        done, width = 0, 1
        while waiting:
            units = {unit.id: unit for question in waiting for unit in question.units[done:done + width] if not unit.looks}
            self._settle(list(units.values()), f"{stage}-part-{done + 1}" if done else stage)
            done, width = done + width, 2 * width
            for question in waiting:
                self._conclude(question, done)
            waiting = [question for question in waiting if question.effect is None and question.status is None]

    def _conclude(self, question: _Question, done: int) -> None:
        """The answer to a question in parts: a yes to one of them is one to all, a no needs a no to each."""
        if not question.parts:
            return
        asked = question.parts[:done]
        without = [part.status for part in asked if part.status is not None]
        if any(part.effect == YES for part in asked):
            question.effect = YES
        elif "unanswered" in without:
            question.status = "unanswered"
        elif without and (question.kind in self.only_whole and not question.behind or done >= len(question.parts)):
            question.status = without[0]
        elif done >= len(question.parts):
            question.effect = NO

    def _settle(self, questions: Sequence[_Question], stage: str) -> None:
        """Get an answer to each. One that can't tell is asked again as long as it names something that can be added."""
        self._look(questions, f"{stage}-1", 1)
        asked, again = questions, 1
        while asked := [question for question in asked
                        if question.looks[-1].answer == CANNOT_TELL and question.looks[-1].refused is None]:
            added = run_queue(self._add, asked, slots=self.check.slots, name="reach-judgment-more")
            asked = [question for question, new in zip(asked, added, strict=True) if new]
            again += 1
            self._look(asked, f"{stage}-1-again-{again}", 1)
        noes = []
        for question in questions:
            answer = question.looks[-1].answer
            if answer == YES:
                question.effect = YES
            elif answer != NO:
                question.status = CANNOT_TELL if answer else "unanswered"
            elif not question.whole or question.behind:
                question.status = "evidence_shortened"
            else:
                noes.append(question)
        self._look(noes[::-1], f"{stage}-2", 2)
        for question in noes:
            answer = question.looks[-1].answer
            if answer == NO:
                question.effect = NO
            else:
                question.status = "disagreement" if answer else "unanswered"
        for question in questions:
            question.found = ()                             # its text isn't needed any more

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
                question.looks.append(_Looked(None, number, cause=entry.cause, detail=entry.detail))
            else:
                question.looks.append(_Looked(answer["answer"], number, entry.place, entry.origin == "cache",
                                              answer.get("refused", UNCITED if "given" in answer else None)))

    # -- the files --------------------------------------------------------------------------------------
    def _beside(self, name: str) -> Path:
        return self.output.with_name(f"{self.output.stem}.{name}")

    def _calls(self, sizes: Iterable[int]) -> int:
        """How many requests questions of these sizes take."""
        room = self._room()
        calls = size = used = 0
        for count in sizes:
            if not size or size >= self.settings.batch_size or used + count > room:
                calls, size, used = calls + 1, 0, 0
            size, used = size + 1, used + count
        return calls

    def _estimate(self, questions: Sequence[_Question]) -> None:
        asked = [question for question in questions if question.status is None]
        sizes = [unit.tokens for question in asked for unit in question.units]
        calls = self._calls(sizes)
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
            "level_1_questions_in_parts": sum(bool(question.parts) for question in asked), "level_1_requests": len(sizes),
            "level_1_calls": calls, "level_1_calls_with_all_second_looks": 2 * calls,
            "level_1_input_tokens": sum(sizes) + calls * self.base,
            "gap_questions_at_most": self.gap_room, "item_questions_at_most": at_most, "model": self.check.profile.model,
            "note": "Level 1 is a lower bound: later levels depend on the answers and are not included, nor is a question that "
                    "is asked again with source that an answer names. The parts of a question are only asked until one "
                    "settles it. Answers that are stored cost nothing."}
        _publish(self._beside("estimate.json"), [self.estimate], indent=2)
        self.log(f"reachability questions: {len(self.items)} items, {states['unknown']} unknown, {nowhere} of them without a "
                 f"function in any build and {gaps + own} kept in whatever a model says, which wait for "
                 f"{len(self.gap_steps)} more steps that aren't asked about; {held} are held without a question; level 1 has "
                 f"{len(asked)} questions in about "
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
            elif effects and self._lacks(number) and not self._reached(number) and not self._gaps(number):
                reasons = ["evidence_shortened", *(reason for reason in reasons if reason != "ruled_out_by_model")]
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
                self.proofs[question.id] = [{
                    "question": question.id, **({"part": unit.id} if question.parts else {}), "kind": question.kind, "answers": [
                        {name: answer.get(name) for name in ("answer", "evidence", "model")}
                        for answer in map(self._told, unit.looks[-2:])]} for unit in question.units]
        return {"ruled_out_by": list(chain.from_iterable(self.proofs[name] for name in sorted(
            question.id for question in questions if question.effect == NO)))}

    def _record(self, question: _Question) -> dict[str, Any]:
        return {"schema": JUDGMENT, "id": question.id, "kind": question.kind, "level": question.level,
                "items": question.items, "effect": question.effect or "none", "status": question.status,
                "functions": [{"build": self.programs[at].build, "keys": list(keys)} for at, _kind, keys in question.subjects],
                **self._asked(question)}

    def _asked(self, question: _Question) -> dict[str, Any]:
        """The answers, and what was looked up for them, or the same for each part."""
        if question.parts:
            return {"looks": [], "parts": [{
                "id": part.id, "effect": part.effect or "none", "status": part.status or (None if part.effect else "not_asked"),
                "shows": part.piece._asdict() if part.piece is not None else None, **self._asked(part)} for part in question.parts]}
        added = [name for name, why in question.names.items() if why is None]
        missing = {name: why for name, why in question.names.items() if why is not None}
        return {**({"looked_up": added} if added else {}), **({"not_shown": missing} if missing else {}),
                **({"local": question.local} if question.local else {}),
                **({"left_out": question.left_out} if question.left_out else {}),
                "looks": [self._told(look) for look in question.looks]}

    def _told(self, look: _Looked) -> dict[str, Any]:
        if look.place is None:
            return {"cause": look.cause, "detail": look.detail}
        answer = self.answers.at(look.place)
        kept = ("answer", "given", "refused", "through", "reason", "evidence")
        return {**{name: answer[name] for name in kept if answer.get(name) is not None},
                "model": answer.get("answered_by"), "reused": look.reused}

    def _answered(self) -> dict[str, Any]:
        """What came of the questions, for the summary."""
        questions = self.questions.values()
        units = {unit.id: unit for question in questions for unit in question.units}.values()
        looks = [look for unit in units for look in unit.looks]
        second = sum(look.number == 2 for look in looks)
        return {
            "effects": dict(sorted(Counter(question.effect or question.status or "" for question in questions).items())),
            "answers": {answer: sum(look.answer == answer for look in looks) for answer in ANSWERS},
            "citations_not_found": sum(look.refused == UNCITED for look in looks),
            "noes_not_about_the_path": sum(look.refused == OFF_THE_PATH for look in looks),
            "questions_in_parts": sum(bool(question.parts) for question in questions),
            "asked_again_with_more": len(looks) - second - sum(bool(unit.looks) for unit in units),
            "second_looks": second, "second_look_disagreements": sum(unit.status == "disagreement" for unit in units),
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
            "limits": list(LIMITS),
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


def _lacking(found: _Found, why: str) -> _Found:
    return found._replace(told={**found.told, "but": why}, lacks=why)


def _only_declares(code: Code, number: int, name: str) -> bool:
    """Whether each mention of a function on this line is one in a declaration."""
    lines = statement_lines(code, number)
    if lines is None:
        return False
    before = tokens_of("\n".join(code.lines[lines[0] - 1:number - 1]))
    own = tokens_of(code.lines[number - 1])
    text = Tokens([*before, *own, *tokens_of("\n".join(code.lines[number:lines[1]]))])
    statement = frozenset((";", "{", "}"))
    return all((declared(text, at) is not None or declares_function(text, at) or declares_type(text, at))
               and OTHER_WORDS.isdisjoint(text.all[text.begin(at, statement):at])
               for at in range(len(before), len(before) + len(own)) if text[at] == name)


def _may_define(code: Code, number: int, name: str) -> bool:
    """Whether a line may declare or define a function or a macro with this name, and doesn't clearly only use it."""
    if code.directives[number - 1]:
        return code.directives[number - 1] == "define" and tokens_of(code.lines[number - 1])[2:3] == [name]
    lines = statement_lines(code, number)
    if lines is None:
        return True
    before = tokens_of("\n".join(code.lines[lines[0] - 1:number - 1]))
    own = tokens_of(code.lines[number - 1])
    text = Tokens([*before, *own, *tokens_of("\n".join(code.lines[number:lines[1]]))])
    for at in range(len(before), len(before) + len(own)):
        if text[at] != name:
            continue
        first = at - 2 if text[at - 1] == "::" and text[at - 2] == "std" else at
        ahead, closed = text[first - 1], text.partner.get(at + 1)
        if ahead in ("*", "&", "&&", ">", "::") or is_name(ahead) or text[at + 1] == "(" and (closed is None or text[closed + 1] == "{"):
            return True
    return False


def _conditional(code: Code) -> list[bool]:
    """For each line, whether the preprocessor can leave it out. What keeps a header from being read twice doesn't."""
    found, depth = [], 0
    first = [number for number, word in enumerate(code.directives) if word][:2]
    guard = (len(first) == 2 and code.directives[first[0]] in ("ifndef", "if") and code.directives[first[1]] == "define"
             and tokens_of(code.lines[first[1]])[-1] in tokens_of(code.lines[first[0]]))
    for number, word in enumerate(code.directives):
        goes_on = number > 0 and word and code.lines[number - 1].rstrip().endswith("\\") and code.directives[number - 1]
        if not goes_on:
            depth += word in ("if", "ifdef", "ifndef")
            depth -= word == "endif"
        found.append(depth > guard)
    return found


def _that_fit(names: Iterable[str], left: int) -> Iterator[str]:
    """As many of the names as so many tokens can hold."""
    for name in names:
        left -= told_tokens(name) + 1
        if left < 0:
            return
        yield name


def _no_source() -> None:
    return None


def _no_call(*_args: Any, **_options: Any) -> Any:
    raise AssertionError("an estimate makes no model call")


__all__ = ["DECISION", "FunctionSources", "judge_reachability", "load_reach_judgment_guidance"]
