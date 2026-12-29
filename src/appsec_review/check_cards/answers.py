"""Ask the items of some places in one question, and give every item of every place exactly one outcome."""
from __future__ import annotations

import hashlib
import json
from collections import Counter, defaultdict
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from appsec_review.guidance.fragments import estimate_tokens

from .library import Library, require
from .selection import BuiltFile, Due, Location, Selection, Settings, same_path

ANSWERS_SCHEMA = "appsec-review/check-answers/2"
OUTCOMES = ("no_problem_found", "problem_found", "could_not_tell", "does_not_apply", "not_checked")
CITED = frozenset({"no_problem_found", "problem_found", "does_not_apply"})
# How the model call ended -> why an item without an answer was not checked.
CALL_STATES = {"complete": "no_answer", "truncated": "truncated", "refused": "refusal", "failed": "failure",
               "budget": "budget", "limit": "limit", "off": "turned_off"}
# Left out by a setting, by the workbench's first pass (``set_aside``) or because the card does not speak the
# language. Every other reason is an unfinished checklist.
# ``answered_for_another_control`` occurs only where answers are counted by control.
BY_CHOICE = frozenset({"below_minimum_size", "not_in_sample", "language_unsupported", "turned_off", "set_aside",
                       "answered_for_another_control"})
REJECTED = frozenset({"invalid_answer", "citation_rejected", "no_reason_given", "answered_more_than_once"})
NOT_CHECKED_REASONS = frozenset({*CALL_STATES.values(), *BY_CHOICE, *REJECTED, "tool_result_missing"})
# Output of one row: the item, its place, the outcome, a citation and a short reason. The same is allowed for the
# "anything else" row of each place.
OUTPUT_TOKENS_PER_ROW = 89

RULES = f"""\
You have already recorded what you found by reading freely. That record stands and is not changed by this list.
Now answer the items below for each place at the end. The list is a minimum: it does not limit what you may report.
Reply with one JSON object: {{"schema": "{ANSWERS_SCHEMA}", "items": [...], "anything_else": [...]}}.
"items" has one row for every item of every place, place by place:
{{"place": "P1", "item": id, "outcome": ..., "citations": [{{"path": ..., "lines": [first, last]}}], "reason": ...}}.
outcome is one of:
- problem_found: cite the lines that show it.
- no_problem_found: cite the lines that rule it out. Not having seen a problem is could_not_tell.
- does_not_apply: cite the lines that show why.
- could_not_tell: add "missing_fact": what you would need to see.
Every row needs a reason. Cite the few lines that decide it, at the place or in a named function you were shown;
one wrong citation voids the row, and so does citing most of what you were shown. Never skip an item.
"anything_else" has one row for every place: {{"place": "P1", "concerns": [...]}}, with every other concern there that
no item covers, each with "summary" and "citations"; [] if none.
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
class Shown:
    """One piece of source that was seen for a place: a row of the sealed receipt of the call that showed it.

    ``function`` names it when it is a related function.
    """
    path: str
    lines: tuple[int, int]
    function: str = ""


@dataclass(frozen=True, slots=True)
class PlaceEvidence:
    reading: FirstReading
    shown: tuple[Shown, ...]
    source_tokens: int = 0  # source that is read again with the checklist


@dataclass(frozen=True, slots=True)
class BatchLimits:
    """What one question may hold. ``output_margin`` is the share of the output limit that stays free."""
    max_output_tokens: int = 6000
    output_margin: float = 0.25
    max_input_tokens: int = 24000
    max_places: int = 12

    def __post_init__(self) -> None:
        require(0 <= self.output_margin < 1 and self.max_places >= 1 and self.max_input_tokens >= 1,
                "the batch limits are out of range")
        require(self.rows >= 2, "the output limit has no room for one item and the open question")

    @property
    def rows(self) -> int:
        return int(self.max_output_tokens * (1 - self.output_margin) / OUTPUT_TOKENS_PER_ROW)


@dataclass(frozen=True, slots=True)
class Citation:
    path: str
    lines: tuple[int, int]
    function: str = ""  # the related function, when the lines are not at the place


def _holding(citation: Citation, shown: Iterable[Shown]) -> list[Shown]:
    first, last = citation.lines
    return [piece for piece in shown if same_path(piece.path) == same_path(citation.path)
            and piece.lines[0] <= first <= last <= piece.lines[1]]


def resolves(citation: Citation, location: Location, shown: Iterable[Shown]) -> bool:
    """Whether the cited lines were shown, and lie at the place or in the shown function the citation names."""
    pieces = _holding(citation, shown)
    if citation.function:
        return any(piece.function == citation.function for piece in pieces)
    return bool(pieces) and location.touches(citation.path, citation.lines)


def cites_too_much(citations: Iterable[Citation], shown: Sequence[Shown], settings: Settings) -> bool:
    """Whether citations that resolve point at nothing in particular.

    Together they may not hold a whole piece of shown source, nor more than ``max_cited_share`` of a piece longer
    than ``cited_share_above`` lines. A citation counts for the longest piece it lies in.
    """
    cited: dict[tuple[str, tuple[int, int]], set[int]] = defaultdict(set)
    for citation in citations:
        piece = max(_holding(citation, shown), key=lambda entry: (entry.lines[1] - entry.lines[0], entry.lines))
        cited[same_path(piece.path), piece.lines].update(range(citation.lines[0], citation.lines[1] + 1))
    for (_, (first, last)), lines in cited.items():
        size = last - first + 1
        if len(lines) == size > 1 or (size > settings.cited_share_above and len(lines) > settings.max_cited_share * size):
            return True
    return False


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
    source_sha256: str = ""  # of what was read, as in ``Selection.sources``
    control: str = ""  # reused: the one control that was judged

    def __post_init__(self) -> None:
        require(self.outcome in OUTCOMES, f"{self.item}: unknown outcome {self.outcome!r}")
        require(self.source in ("inference", "tool", "reused"), f"{self.item}: unknown source {self.source!r}")
        require(self.outcome not in CITED or self.citations or self.evidence, f"{self.item}: {self.outcome} cites nothing")
        require(self.outcome != "not_checked" or self.reason in NOT_CHECKED_REASONS,
                f"{self.item}: not_checked needs a known reason, not {self.reason!r}")
        require(self.outcome != "could_not_tell" or self.reason, f"{self.item}: could_not_tell needs a reason")


@dataclass(frozen=True, slots=True)
class Part:
    """One place in a question."""
    location: Location
    items: tuple[str, ...]
    evidence: PlaceEvidence


@dataclass(frozen=True, slots=True)
class Question:
    release: str
    parts: Mapping[str, Part]  # by the name the place has in the question
    text: str
    settings: Settings = Settings()

    @property
    def input_tokens(self) -> int:
        return estimate_tokens(self.text) + sum(part.evidence.source_tokens for part in self.parts.values())

    @property
    def output_tokens(self) -> int:
        return OUTPUT_TOKENS_PER_ROW * sum(len(part.items) + 1 for part in self.parts.values())


@dataclass(frozen=True, slots=True)
class Settled:
    answers: tuple[Answer, ...]
    anything_else: Mapping[str, tuple[Mapping[str, Any], ...]]  # by location
    anything_else_missing: tuple[str, ...]  # locations
    unmatched: tuple[Any, ...]  # rows that fit no item of the question; kept, never counted


def checklist(library: Library, places: Sequence[tuple[str, Sequence[str]]], language: str = "") -> str:
    """The question text: each item once, then every place with its items. The same input gives the same text."""
    known, lines, last = library.items, [RULES], ""
    due = {item for _, items in places for item in items}
    for item in (item for item in known.values() if item.id in due):
        card = library.card(item.id.split(".")[0])
        if card.id != last:
            last, note = card.id, card.note(language)
            lines.append(f"## {card.title}\n{card.intent}" + (f"\n{language}: {note}" if note else ""))
        lines.append(f"[{item.id}] {item.question}\n"
                     f"  look up: {', '.join(item.facts)}\n  problem: {item.problem}\n  ruled out: {item.ruled_out}"
                     + (f"\n  attacker: {item.attacker}" if item.attacker else ""))
    lines.append("## Places")
    lines += [f"P{number}: {where}: {', '.join(items)}" for number, (where, items) in enumerate(places, 1)]
    return "\n".join(lines)


def _where(location: Location) -> str:
    return f"{location.path} lines {location.lines[0]}-{location.lines[1]}"


def _split(library: Library, places: Iterable[tuple[Location, tuple[str, ...], int]], limits: BatchLimits,
           ) -> Iterator[tuple[list[tuple[Location, tuple[str, ...]]], int, str]]:
    """Batches that fit the limits, as (places with items, input tokens, text). All places speak one language.

    A place goes whole into one batch when it fits, else into several. Items that fit no batch of their own come
    as a batch without text.
    """
    batch: list[tuple[Location, tuple[str, ...]]] = []
    source, done = 0, (0, "")

    def size(more: tuple[Location, tuple[str, ...]], extra: int) -> tuple[int, str]:
        text = checklist(library, [(_where(place), items) for place, items in (*batch, more)], more[0].language)
        return estimate_tokens(text) + source + extra, text

    for location, items, extra in places:
        while items:
            room = limits.rows - sum(len(taken) + 1 for _, taken in batch) - 1
            take, fits = min(len(items), room if len(batch) < limits.max_places else 0), (0, "")
            while take > 0 and (fits := size((location, items[:take]), extra))[0] > limits.max_input_tokens:
                take -= 1
            if batch and take < len(items):
                yield batch, *done
                batch, source = [], 0
            elif take < 1:
                yield [(location, items)], 0, ""
                break
            else:
                batch, source, done = [*batch, (location, items[:take])], source + extra, fits
                items = items[take:]
    if batch:
        yield batch, *done


def build_questions(library: Library, selection: Selection, evidence: Mapping[str, PlaceEvidence],
                    limits: BatchLimits = BatchLimits(), *, answered: Mapping[str, Collection[str]] | None = None,
                    ) -> tuple[tuple[Question, ...], tuple[Answer, ...]]:
    """The questions for the places in ``evidence``, and an outcome for every item that fits into none.

    A place without a recorded first reading cannot be asked, nor can a reviewer who must not see cards. A question
    holds places of one reviewer and one language. ``answered`` names, per location, the items that already have an
    answer from elsewhere.
    """
    require(library.sha256 == selection.library_sha256, "the selection was made with another card release")
    known = {entry.id: entry for entry in selection.locations}
    alike: dict[tuple[str, str], list[tuple[Location, tuple[str, ...], int]]] = defaultdict(list)
    for name, given in evidence.items():
        require(isinstance(given.reading, FirstReading), "the checklist needs the recorded first reading of the place")
        reviewer = given.reading.reviewer
        require(name in known and given.reading.location == name, f"no first reading of the place {name!r}")
        require(reviewer in library.reference.roles, f"unknown reviewer role {reviewer!r}")
        require(reviewer not in selection.settings.reviewers_without_cards, f"{reviewer} reads without cards")
        items = tuple(item for item in selection.asked(name) if item not in (answered or {}).get(name, ()))
        if items:
            alike[reviewer, known[name].language].append((known[name], items, given.source_tokens))
    questions, not_asked = [], []
    for key in sorted(alike):
        for batch, _, text in _split(library, sorted(alike[key], key=lambda row: (row[1], row[0].id)), limits):
            if text:
                questions.append(Question(library.sha256, {
                    f"P{number}": Part(place, items, evidence[place.id])
                    for number, (place, items) in enumerate(batch, 1)}, text, selection.settings))
            else:
                not_asked += [Answer(library.sha256, place.id, item, "not_checked", "inference", "limit",
                                     f"max_input_tokens={limits.max_input_tokens}", source_sha256=place.source_sha256)
                              for place, items in batch for item in items]
    return tuple(questions), tuple(not_asked)


def _citation(part: Part, row: Any) -> Citation | None:
    """The citation, if it names a few shown lines at the place or in a named related function."""
    path, lines = (row.get("path"), row.get("lines")) if isinstance(row, Mapping) else (None, None)
    if not (isinstance(path, str) and isinstance(lines, list) and len(lines) == 2
            and all(type(line) is int for line in lines) and lines[0] <= lines[1]):
        return None
    names = ("", *(piece.function for piece in part.evidence.shown if piece.function))
    return next((cited for name in names
                 if resolves(cited := Citation(path, (lines[0], lines[1]), name), part.location, part.evidence.shown)), None)


def _one(question: Question, part: Part, item: str, entry: Mapping[str, Any]) -> Answer:
    def answer(outcome: str, reason: str = "", detail: str = "", **rest: Any) -> Answer:
        return Answer(question.release, part.location.id, item, outcome, "inference", reason, detail,
                      source_sha256=part.location.source_sha256, **rest)

    def text(key: str) -> str:
        return entry[key].strip() if isinstance(entry.get(key), str) else ""

    claimed, said, missing = entry.get("outcome"), text("reason"), text("missing_fact")
    if not isinstance(claimed, str) or claimed not in {*CITED, "could_not_tell"}:
        return answer("not_checked", "invalid_answer", said)
    if not said and not (claimed == "could_not_tell" and missing):
        return answer("not_checked", "no_reason_given", claimed=claimed)
    if claimed == "could_not_tell":
        return answer(claimed, "missing_fact" if missing else "missing_fact_not_named", missing or said)
    rows = entry.get("citations")
    cited = [_citation(part, row) for row in rows] if isinstance(rows, list) else []
    if not cited or None in cited or cites_too_much(cited, part.evidence.shown, question.settings):
        return answer("not_checked", "citation_rejected", said, claimed=claimed)
    return answer(claimed, detail=said, citations=tuple(cited))


def settle(question: Question, response: Any, state: str = "complete") -> Settled:
    """One outcome for every item of every place in the question, whatever came back.

    Only a complete or cut-off call can answer. Of a cut-off one the rows that arrived count and the rest is open.
    """
    require(state in CALL_STATES, f"unknown call state {state!r}")
    body = response if isinstance(response, Mapping) and response.get("schema") == ANSWERS_SCHEMA else {}
    absent = "invalid_answer" if state == "complete" and not body else CALL_STATES[state]
    entries: dict[tuple[str, str], list[Mapping[str, Any]]] = defaultdict(list)
    concerns: dict[str, list[Mapping[str, Any]]] = {}
    unmatched: list[Any] = []
    counts = state in ("complete", "truncated")

    def rows(name: str) -> Iterator[tuple[Any, str | None]]:
        found = body.get(name)
        for row in found if isinstance(found, list) else ():
            place = row.get("place") if isinstance(row, Mapping) and counts else None
            yield row, place if isinstance(place, str) and place in question.parts else None

    for row, place in rows("items"):
        if place and row.get("item") in question.parts[place].items:
            entries[place, row["item"]].append(row)
        else:
            unmatched.append(row)
    for row, place in rows("anything_else"):
        said = row.get("concerns") if place else None
        if isinstance(said, list) and all(isinstance(concern, Mapping) for concern in said):
            concerns.setdefault(question.parts[place].location.id, []).extend(said)
        else:
            unmatched.append(row)
    answers = []
    for name, part in question.parts.items():
        for item in part.items:
            found = [_one(question, part, item, row) for row in entries[name, item]]
            if len(found) > 1:
                # A cited problem must not disappear because the same item was also answered otherwise.
                said = [answer.claimed or answer.outcome for answer in found]
                problem = next((answer for answer in found if answer.outcome == "problem_found"), None)
                found = [problem or Answer(
                    question.release, part.location.id, item, "not_checked", "inference", "answered_more_than_once",
                    ", ".join(said), claimed="problem_found" if "problem_found" in said else said[0],
                    source_sha256=part.location.source_sha256)]
            answers.append(found[0] if found else Answer(
                question.release, part.location.id, item, "not_checked", "inference", absent,
                source_sha256=part.location.source_sha256))
    return Settled(tuple(answers), {name: tuple(found) for name, found in concerns.items()},
                   tuple(part.location.id for part in question.parts.values() if part.location.id not in concerns),
                   tuple(unmatched))


def _used_checks(library: Library) -> set[str]:
    return {check for item in library.items.values() for check in item.tool_checks}


def unused_tool_rows(library: Library, rows: Mapping[str, Iterable[Mapping[str, Any]]]) -> dict[str, int]:
    """Check -> how many rows were ignored because no item uses it."""
    used = _used_checks(library)
    return dict(sorted(Counter(row["check_id"] for found in rows.values() for row in found
                               if row["check_id"] not in used).items()))


def settle_tools(library: Library, selection: Selection,
                 rows: Mapping[str, Iterable[Mapping[str, Any]]]) -> tuple[Answer, ...]:
    """Answer the tool items from the check rows (``check_id``, ``status``, ``scope``) of each component.

    Every built file needs a row for each check of its format. One missing row leaves the item open. Rows of checks
    that no item uses are ignored; ``unused_tool_rows`` counts them.
    """
    used = _used_checks(library)
    by_component = {name: [row for row in found if row["check_id"] in used] for name, found in rows.items()}
    known = {(file.component, file.name) for file in selection.built}
    for component, found in by_component.items():
        for row in found:
            require((component, row["scope"]) in known, f"{component}: a tool result of an unknown file {row['scope']!r}")
            require(row["status"] in ("PASS", "FAIL", "UNKNOWN", "NOT_APPLICABLE"),
                    f"{component}: unknown tool status {row['status']!r}")
    return tuple(_tool(selection, due, library.items[due.item].tool_checks,
                       [file for file in selection.built if file.component == due.component],
                       by_component.get(due.component, ()))
                 for due in selection.due if due.owner == "tool")


def _tool(selection: Selection, due: Due, checks: Sequence[str], files: Sequence[BuiltFile],
          rows: Sequence[Mapping[str, Any]]) -> Answer:
    def answer(outcome: str, reason: str = "", detail: str = "") -> Answer:
        return Answer(selection.library_sha256, due.subject, due.item, outcome, "tool", reason, detail,
                      evidence=evidence, source_sha256=selection.sources[due.subject])

    rows = [row for row in rows if row["check_id"] in checks]
    evidence = tuple(sorted(f"{row['check_id']} {row['status']} {row['scope']}" for row in rows))
    states = {row["status"] for row in rows}
    present = {(row["check_id"], row["scope"]) for row in rows}
    missing = sorted(f"{check} {file.name}" for file in files for check in checks
                     if check.startswith(f"{file.format}.") and (check, file.name) not in present)
    if "FAIL" in states:
        return answer("problem_found", detail=f"no result for {', '.join(missing)}" if missing else "")
    if missing or not files:
        return answer("not_checked", "tool_result_missing", ", ".join(missing) or "no built file is known")
    if "UNKNOWN" in states:
        return answer("could_not_tell", "tool_could_not_read", ", ".join(
            sorted(f"{row['check_id']} {row['scope']}" for row in rows if row["status"] == "UNKNOWN")))
    if not rows:
        evidence = tuple(f"{file.name} is {file.format}, which no check of the item reads" for file in files)
    return answer("no_problem_found" if "PASS" in states else "does_not_apply")


def estimate(library: Library, selection: Selection, limits: BatchLimits = BatchLimits(), *, source_tokens: int,
             answered: Mapping[str, Collection[str]] | None = None, reviewers: int = 1,
             reasoning_tokens: int | None = None) -> dict[str, int | None]:
    """What the checklists of a selection cost.

    ``source_tokens`` is the source of one place that is read again with its checklist. Reasoning tokens (per
    question) and a second reviewer are only included when given; without them ``reasoning_tokens`` is ``None``.
    ``answered`` names, per location, the items that already have an answer from elsewhere.
    """
    done, alike = answered or {}, defaultdict(list)
    for entry in selection.locations:
        items = tuple(item for item in selection.asked(entry.id) if item not in done.get(entry.id, ()))
        if items:
            alike[entry.language].append((entry, items, source_tokens))
    questions = places = asked = text = left_out = 0
    for language in sorted(alike):
        for batch, size, _ in _split(library, sorted(alike[language], key=lambda row: (row[1], row[0].id)), limits):
            count = sum(len(items) for _, items in batch)
            if not size:
                left_out += count
                continue
            questions, places, asked = questions + 1, places + len(batch), asked + count
            text += size - source_tokens * len(batch)
    return {"questions": questions * reviewers, "items": asked * reviewers, "items_over_the_limit": left_out,
            "input_tokens": text * reviewers, "reread_tokens": places * source_tokens * reviewers,
            "output_tokens": (asked + places) * OUTPUT_TOKENS_PER_ROW * reviewers, "reviewers": reviewers,
            "reasoning_tokens": None if reasoning_tokens is None else reasoning_tokens * questions * reviewers}
