"""Ask the items of one place in one question, and give every item exactly one outcome."""
from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from appsec_review.guidance.fragments import estimate_tokens

from .library import Library, require
from .selection import Due, Selection

ANSWERS_SCHEMA = "appsec-review/check-answers/1"
OUTCOMES = ("no_problem_found", "problem_found", "could_not_tell", "does_not_apply", "not_checked")
CITED = frozenset({"no_problem_found", "problem_found", "does_not_apply"})
# How the model call ended -> why an item without an answer was not checked.
CALL_STATES = {"complete": "no_answer", "truncated": "truncated", "refused": "refusal", "failed": "failure",
               "budget": "budget", "limit": "limit", "off": "turned_off"}
# Left out by a setting or because no card speaks the language. Every other reason is an unfinished checklist.
BY_CHOICE = frozenset({"below_minimum_size", "not_in_sample", "language_unsupported", "turned_off"})
NOT_CHECKED_REASONS = frozenset({
    *CALL_STATES.values(), *BY_CHOICE, "answered_more_than_once", "invalid_answer", "tool_result_missing"})
# Output of one answered item: its id, the outcome, a citation and a short reason.
OUTPUT_TOKENS_PER_ITEM = 75

RULES = f"""\
You have already recorded what you found by reading freely. That record stands and is not changed by this list.
Now answer every item below for this place. The list is a minimum: it does not limit what you may report.
Reply with one JSON object: {{"schema": "{ANSWERS_SCHEMA}", "items": [...], "anything_else": [...]}}.
One entry per item: {{"item": id, "outcome": ..., "citations": [{{"path": ..., "lines": [first, last]}}], "reason": ...}}.
outcome is one of:
- problem_found: cite the lines that show it.
- no_problem_found: cite the lines that rule it out. Not having seen a problem is could_not_tell.
- does_not_apply: cite the lines and give the reason.
- could_not_tell: add "missing_fact": what you would need to see.
Cite only lines you were shown. Never skip an item.
anything_else: every other concern at this place that no item covers, each with "summary" and "citations"; [] if none.
"""


@dataclass(frozen=True, slots=True)
class FirstReading:
    """What a reviewer recorded for a place before any card was shown. It may hold no finding."""
    location: str
    reviewer: str
    findings: tuple[str, ...]

    @property
    def sha256(self) -> str:
        return hashlib.sha256(json.dumps([self.location, self.reviewer, self.findings]).encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class Citation:
    path: str
    lines: tuple[int, int]


@dataclass(frozen=True, slots=True)
class Answer:
    release: str
    subject: str
    item: str
    outcome: str
    source: str  # inference | tool | reused
    reason: str = ""  # a code for not_checked and could_not_tell
    detail: str = ""
    citations: tuple[Citation, ...] = ()
    evidence: tuple[str, ...] = ()  # rows of a tool
    claimed: str = ""  # what the reviewer said when the claim could not be kept

    def __post_init__(self) -> None:
        require(self.outcome in OUTCOMES, f"{self.item}: unknown outcome {self.outcome!r}")
        require(self.source in ("inference", "tool", "reused"), f"{self.item}: unknown source {self.source!r}")
        require(self.outcome not in CITED or self.citations or self.evidence, f"{self.item}: {self.outcome} cites nothing")
        require(self.outcome != "not_checked" or self.reason in NOT_CHECKED_REASONS,
                f"{self.item}: not_checked needs a known reason, not {self.reason!r}")
        require(self.outcome != "could_not_tell" or self.reason, f"{self.item}: could_not_tell needs a reason")


@dataclass(frozen=True, slots=True)
class Question:
    release: str
    location: str
    reading_sha256: str
    items: tuple[str, ...]
    shown: Mapping[str, tuple[tuple[int, int], ...]]
    text: str

    @property
    def input_tokens(self) -> int:
        return estimate_tokens(self.text)

    @property
    def output_tokens(self) -> int:
        return OUTPUT_TOKENS_PER_ITEM * len(self.items)


@dataclass(frozen=True, slots=True)
class Settled:
    answers: tuple[Answer, ...]
    anything_else: tuple[Mapping[str, Any], ...]
    anything_else_answered: bool
    unmatched: tuple[Any, ...]  # answers to items that were not asked; kept, never counted


def checklist(library: Library, items: Sequence[str], language: str = "") -> str:
    """The question text for the items, in their order. The same items always give the same text."""
    known, lines, last = library.items, [RULES], ""
    for item_id in items:
        item, card = known[item_id], library.card(item_id.split(".")[0])
        if card.id != last:
            last, note = card.id, card.note(language)
            lines.append(f"## {card.title}\n{card.intent}" + (f"\n{language}: {note}" if note else ""))
        lines.append(f"[{item.id}] {item.question}\n"
                     f"  look up: {', '.join(item.facts)}\n  problem: {item.problem}\n  ruled out: {item.ruled_out}"
                     + (f"\n  attacker: {item.attacker}" if item.attacker else ""))
    return "\n".join(lines)


def build_question(library: Library, selection: Selection, reading: FirstReading,
                   shown: Mapping[str, Iterable[tuple[int, int]]], *,
                   answered: Collection[str] = ()) -> Question | None:
    """The one question of a place, or ``None`` when nothing is left to ask.

    It cannot be built without the first reading of that place, nor for a reviewer who must not see cards. ``answered`` names items that already have an
    answer from elsewhere; ``shown`` holds the source ranges the reviewer has seen, which it may cite.
    """
    require(isinstance(reading, FirstReading), "the checklist needs the recorded first reading of the place")
    require(library.sha256 == selection.library_sha256, "the selection was made with another card release")
    require(reading.reviewer not in selection.settings.reviewers_without_cards,
            f"{reading.reviewer} reads without cards")
    location = next((entry for entry in selection.locations if entry.id == reading.location), None)
    require(location is not None, f"the first reading is of an unknown place {reading.location!r}")
    items = tuple(item for item in selection.asked(reading.location) if item not in answered)
    if not items:
        return None
    ranges = {path: tuple(sorted((int(first), int(last)) for first, last in spans)) for path, spans in shown.items()}
    return Question(library.sha256, location.id, reading.sha256, items, ranges,
                    checklist(library, items, location.language))


def _citations(entry: Mapping[str, Any], shown: Mapping[str, tuple[tuple[int, int], ...]]) -> tuple[Citation, ...]:
    """The cited ranges that lie within what was shown. The others count for nothing."""
    out, rows = [], entry.get("citations")
    for row in rows if isinstance(rows, list) else ():
        path, lines = (row.get("path"), row.get("lines")) if isinstance(row, Mapping) else (None, None)
        if (isinstance(path, str) and isinstance(lines, list) and len(lines) == 2
                and all(type(line) is int for line in lines) and lines[0] <= lines[1]
                and any(first <= lines[0] and lines[1] <= last for first, last in shown.get(path, ()))):
            out.append(Citation(path, (lines[0], lines[1])))
    return tuple(out)


def _one(question: Question, item: str, entry: Mapping[str, Any]) -> Answer:
    def answer(outcome: str, **rest: Any) -> Answer:
        return Answer(question.release, question.location, item, outcome, "inference", **rest)

    claimed = entry.get("outcome")
    said = entry.get("reason") if isinstance(entry.get("reason"), str) else ""
    if claimed == "could_not_tell":
        missing = entry.get("missing_fact")
        named = isinstance(missing, str) and missing.strip()
        return answer("could_not_tell", reason="missing_fact" if named else "missing_fact_not_named",
                      detail=missing.strip() if named else said)
    if not isinstance(claimed, str) or claimed not in CITED:
        return answer("not_checked", reason="invalid_answer", detail=said)
    cited = _citations(entry, question.shown)
    if not cited:
        return answer("could_not_tell", reason="no_valid_citation", detail=said, claimed=claimed)
    if claimed == "does_not_apply" and not said.strip():
        return answer("could_not_tell", reason="no_reason_given", citations=cited, claimed=claimed)
    return answer(claimed, detail=said, citations=cited)


def settle(question: Question, response: Any, state: str = "complete") -> Settled:
    """One outcome for every item of the question, whatever came back."""
    require(state in CALL_STATES, f"unknown call state {state!r}")
    body = response if isinstance(response, Mapping) and response.get("schema") == ANSWERS_SCHEMA else {}
    absent = "invalid_answer" if state == "complete" and not body else CALL_STATES[state]
    entries: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    unmatched = []
    rows = body.get("items")
    for entry in rows if isinstance(rows, list) else ():
        if isinstance(entry, Mapping) and entry.get("item") in question.items:
            entries[entry["item"]].append(entry)
        else:
            unmatched.append(entry)
    answers = []
    for item in question.items:
        found = [_one(question, item, entry) for entry in entries[item]]
        if len(found) > 1:
            # A cited problem must not disappear because the same item was also answered otherwise.
            problem = next((answer for answer in found if answer.outcome == "problem_found"), None)
            found = [problem or Answer(question.release, question.location, item, "not_checked", "inference",
                                       "answered_more_than_once", ", ".join(answer.claimed or answer.outcome for answer in found))]
        answers.append(found[0] if found else Answer(
            question.release, question.location, item, "not_checked", "inference", absent))
    extra = body.get("anything_else")
    return Settled(tuple(answers), tuple(row for row in extra if isinstance(row, Mapping)) if isinstance(extra, list) else (),
                   isinstance(extra, list), tuple(unmatched))


def settle_tools(library: Library, selection: Selection,
                 rows: Mapping[str, Iterable[Mapping[str, Any]]]) -> tuple[Answer, ...]:
    """Answer the tool items from the check rows of each component's built files (``check_id``, ``status``, ...)."""
    known, out = library.items, []
    for due in (row for row in selection.due if row.owner == "tool"):
        checks = known[due.item].tool_checks
        found = [row for row in rows.get(due.component, ()) if row["check_id"] in checks]
        out.append(_tool(selection.library_sha256, due, checks, found))
    return tuple(out)


def _tool(release: str, due: Due, checks: Sequence[str], rows: Sequence[Mapping[str, Any]]) -> Answer:
    def answer(outcome: str, reason: str = "", detail: str = "") -> Answer:
        return Answer(release, due.subject, due.item, outcome, "tool", reason, detail, evidence=evidence)

    evidence = tuple(sorted(f"{row['check_id']} {row['status']} {row.get('scope', '')}".rstrip() for row in rows))
    states = {row["status"] for row in rows}
    require(states <= {"PASS", "FAIL", "UNKNOWN", "NOT_APPLICABLE"}, f"{due.item}: unknown tool status {sorted(states)}")
    if not rows:
        return answer("not_checked", "tool_result_missing", ", ".join(checks))
    if "FAIL" in states:
        return answer("problem_found")
    if "UNKNOWN" in states:
        return answer("could_not_tell", "tool_could_not_read", ", ".join(
            sorted({row["check_id"] for row in rows if row["status"] == "UNKNOWN"})))
    return answer("no_problem_found" if "PASS" in states else "does_not_apply")


def estimate(library: Library, selection: Selection,
             answered: Mapping[str, Collection[str]] | None = None) -> dict[str, int]:
    """What the checklist of a selection adds, before the source that the reviewer already has.

    ``answered`` names, per location, the items that already have an answer from elsewhere.
    """
    languages = {entry.id: entry.language for entry in selection.locations}
    sizes: dict[tuple, int] = {}
    done = answered or {}
    left = {subject: tuple(item for item in items if item not in done.get(subject, ()))
            for subject, items in selection.questions.items()}
    questions = {subject: items for subject, items in left.items() if items}
    tokens = 0
    for subject, items in questions.items():
        key = (items, languages[subject])
        if key not in sizes:
            sizes[key] = estimate_tokens(checklist(library, *key))
        tokens += sizes[key]
    asked = sum(map(len, questions.values()))
    return {"questions": len(questions), "items": asked, "input_tokens": tokens,
            "output_tokens": asked * OUTPUT_TOKENS_PER_ITEM}
