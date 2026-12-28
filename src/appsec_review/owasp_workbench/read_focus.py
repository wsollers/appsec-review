"""Choose which lines of a long source file answer a read, when the whole file cannot be given.

The model asks for files. What it needs from one is the code its questions are about: the asked
function, what that function calls, who calls it, and the declarations of those names. The start of
the file is the last resort, not the first.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import re
from typing import Any

from .c_subjects import blank
from .subject_selection import C_CPP, SourceSubject

ASKED, CALLED, CALLER, TYPE, DECLARED, NAMED_LATER, START = range(7)
MAX_PIECES = 12
MAX_DECLARED_PIECES = 6
# Also the size up to which a file is always given whole.
MAX_FALLBACK_LINES = 120
MAX_TYPE_LINES = 200
# How many times the line limit of one read the chosen lines of one long file may add up to.
READS_PER_FILE = 2
MENTION_CONTEXT = 3
MAX_OUTLINE_CHARS = 1_200
MAX_TURN_OUTLINE_CHARS = 8_000
HOW_TO_READ = ("To read more of a file, request it again with the same source_identity, or the ID of one of its "
               'records here, and "locator": {"lines": [first, last]}.')

_WORDS_THAT_CALL_NOTHING = frozenset(
    "if for while switch return sizeof catch and or not in is assert elif with print defined alignof decltype "
    "static_cast const_cast dynamic_cast reinterpret_cast throw new delete super self this len str int".split())
_CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_FIELD = re.compile(r"(?:\.|->)\s*([A-Za-z_]\w*)\b(?!\s*\()")
_CONSTANT = re.compile(r"\b[A-Z][A-Z0-9]*_[A-Z0-9_]+\b")
_WORD = re.compile(r"[A-Za-z_]\w*")

Span = tuple[int, int]


@dataclass(frozen=True, slots=True)
class SourceText:
    """One accepted source file, opened and checked by the resolver."""

    path: str
    sha256: str
    lines: Sequence[str]
    subjects: Sequence[SourceSubject]
    language: str | None
    custody: object = None

    def locator(self, first: int, last: int) -> dict[str, Any]:
        return {"kind": "source", "path": self.path, "file_sha256": self.sha256, "lines": [first, last],
                "source_custody": self.custody}


@dataclass(frozen=True, slots=True)
class Piece:
    first: int
    last: int
    rank: int


@dataclass(slots=True)
class FocusedReads:
    """A turn's reads with the long files replaced by chosen lines; `owners` names each entry's own request."""

    requests: list[dict[str, Any]] = field(default_factory=list)
    answers: list[dict[str, Any]] = field(default_factory=list)
    owners: list[int] = field(default_factory=list)
    ranks: list[int] = field(default_factory=list)
    # Request number -> the file's name, identity and the lines the model has not been given before.
    files: dict[int, tuple[str, str, list[Span]]] = field(default_factory=dict)

    def add(self, owner: int, request: Mapping[str, Any], answer: Mapping[str, Any], rank: int) -> None:
        self.requests.append(dict(request))
        self.answers.append(dict(answer))
        self.owners.append(owner)
        self.ranks.append(rank)


def simple_name(name: str) -> str:
    return re.split(r"::|\.", name)[-1].strip()


def _code(text: str, language: str | None) -> str:
    return blank(text) if language == C_CPP else text


def _within(span: Span, rank: int, calls: Iterable[int], max_lines: int) -> Span:
    """The part of a long definition one read can give: around the call for a caller, else its beginning."""
    first, last = span
    if last - first < max_lines:
        return span
    if rank == CALLER:
        call = min(number for number in calls if first < number <= last)
        first = max(first, min(call - max_lines // 2, last - max_lines + 1))
    return first, first + max_lines - 1


def _calls(code: str) -> set[str]:
    return set(_CALL.findall(code)) - _WORDS_THAT_CALL_NOTHING


def subtract(span: Span, given: Iterable[Span]) -> list[Span]:
    left = [span]
    for first, last in given:
        left = [part for start, end in left
                for part in ((start, min(end, first - 1)), (max(start, last + 1), end)) if part[0] <= part[1]]
    return left


def spans_text(spans: Iterable[Span]) -> str:
    return ", ".join(f"{first}-{last}" for first, last in sorted(spans))


def _whole_lines(record: Mapping[str, Any]) -> tuple[str, str, Span] | None:
    """The file and lines of a record whose excerpt holds every line it names."""
    locator = (record.get("reference") or {}).get("locator") or {}
    lines = locator.get("lines")
    if (not lines or not locator.get("path") or not record.get("excerpt")
            or str(record["excerpt"]).count("\n") + 1 != lines[1] - lines[0] + 1):
        return None
    return locator["path"], locator.get("file_sha256"), (lines[0], lines[1])


@dataclass(slots=True)
class ReadFocus:
    """What the questions of one request are about, and the lines the model already has."""

    asked: dict[tuple[str, str], list[Span]] = field(default_factory=dict)
    asked_names: set[str] = field(default_factory=set)
    called: set[str] = field(default_factory=set)
    mentioned: set[str] = field(default_factory=set)
    words: set[str] = field(default_factory=set)
    later: set[str] = field(default_factory=set)
    given: dict[tuple[str, str], list[Span]] = field(default_factory=dict)

    @classmethod
    def of(cls, packages: Sequence[Mapping[str, Any]], transcript: Sequence[Mapping[str, Any]]) -> ReadFocus:
        focus = cls()
        for package in packages:
            records = {record["evidence_id"]: record for record in package.get("evidence_references", ())}
            for item in package.get("proof_obligations", ()):
                if not item.get("supported"):
                    continue
                subject = item.get("subject") or {}
                locator = subject.get("locator") or {}
                if locator.get("path") and locator.get("lines"):
                    focus.asked.setdefault((locator["path"], locator.get("file_sha256")), []).append(
                        tuple(locator["lines"]))
                focus._name(subject)
                for identity in item.get("evidence_ids", ()):
                    record = records.get(identity)
                    if record is None:
                        continue
                    source = record.get("source_subject") or {}
                    focus._name(source)
                    code = _code(str(record.get("excerpt") or ""), source.get("language") or subject.get("language"))
                    focus.called.update(_calls(code))
                    focus.mentioned.update(_FIELD.findall(code), _CONSTANT.findall(code))
                    focus.words.update(_WORD.findall(code))
                    # Only a cited excerpt is sure to stay in the next request.
                    focus._have(record)
        for entry in transcript:
            for record in entry.get("evidence", ()):
                focus._have(record)
                focus.later.update(_calls(str(record.get("excerpt") or "")))
        focus.called -= focus.asked_names
        focus.later -= focus.called | focus.asked_names
        return focus

    def _name(self, subject: Mapping[str, Any]) -> None:
        if subject.get("name") and subject.get("kind") != "module":
            self.asked_names.add(simple_name(subject["name"]))
            self.words.update(_WORD.findall(subject["name"]))

    def _have(self, record: Mapping[str, Any]) -> None:
        found = _whole_lines(record)
        if found is not None:
            self.given.setdefault(found[:2], []).append(found[2])

    def pieces(self, source: SourceText, *, max_lines: int) -> list[Piece]:
        """The lines of this file to give, most relevant first; empty when the model already has them."""
        key = source.path, source.sha256
        named = [(item, simple_name(item.name)) for item in source.subjects if item.kind != "module"]
        found: list[tuple[Span, int]] = [(span, ASKED) for span in self.asked.get(key, ())]
        found += [((item.first, item.last), CALLED) for item, name in named
                  if item.kind == "function" and name in self.called]
        code = _code("\n".join(source.lines), source.language).split("\n")
        calls = {number for number, line in enumerate(code, 1) if self.asked_names.intersection(_CALL.findall(line))}
        found += [((item.first, item.last), CALLER) for item, _ in named
                  if item.kind == "function" and calls.intersection(range(item.first + 1, item.last + 1))]
        found += [((item.first, item.last), TYPE) for item, name in named
                  if item.kind == "type" and name in self.words and item.last - item.first < MAX_TYPE_LINES]
        found += [(span, DECLARED) for span in self._declared(source, code)]
        found += [((item.first, item.last), NAMED_LATER) for item, name in named if name in self.later]
        if not found:
            found = [((1, min(len(source.lines), MAX_FALLBACK_LINES)), START)]
        chosen: list[Piece] = []
        room = max_lines * READS_PER_FILE
        taken = list(self.given.get(key, ()))
        for span, rank in found:
            for first, last in subtract(_within(span, rank, calls, max_lines), taken):
                if len(chosen) == MAX_PIECES or last - first + 1 > room:
                    continue
                chosen.append(Piece(first, last, rank))
                taken.append((first, last))
                room -= last - first + 1
        return chosen

    def _declared(self, source: SourceText, code: Sequence[str]) -> list[Span]:
        """Lines outside functions that declare or define a name the asked code uses."""
        inside = {number for item in source.subjects if item.kind == "function"
                  for number in range(item.first, item.last + 1)}
        names = self.asked_names | self.called | self.mentioned
        spans: list[Span] = []
        for number, line in enumerate(code, 1):
            # Blanked C has no preprocessor text left; a macro's definition is a declaration like any other.
            text = source.lines[number - 1] if source.lines[number - 1].lstrip().startswith("#define") else line
            if number in inside or not names.intersection(_WORD.findall(text)):
                continue
            first, last = max(1, number - MENTION_CONTEXT), min(len(code), number + MENTION_CONTEXT)
            if spans and first <= spans[-1][1] + 1:
                spans[-1] = spans[-1][0], last
            elif len(spans) < MAX_DECLARED_PIECES:
                spans.append((first, last))
        return spans

    def apply(self, requests: Sequence[Mapping[str, Any]], answers: Sequence[Mapping[str, Any]], *,
              cut_only: bool, can_read_again: bool, max_lines: int,
              open_source: Callable[[str], SourceText],
              read: Callable[[str, list[dict[str, Any]]], Sequence[Mapping[str, Any]]]) -> FocusedReads | None:
        """Replace each whole-file read of a long file (with `cut_only`, only one that came back cut).

        None when no read of this turn is concerned; the turn then stays exactly as it is.
        """
        result = FocusedReads()
        outline_left = MAX_TURN_OUTLINE_CHARS if can_read_again else 0
        for number, (request, answer) in enumerate(zip(requests, answers, strict=True)):
            reference = answer.get("reference") or {}
            source = None
            if (request["locator"] is None and reference.get("entity_kind") == "source_file"
                    and (answer.get("truncated") or not cut_only)):
                source = open_source(request["source_identity"])
            if source is None or len(source.lines) <= MAX_FALLBACK_LINES:
                result.add(number, request, answer, ASKED)
                continue
            identity, key = request["source_identity"], (source.path, source.sha256)
            chosen = self.pieces(source, max_lines=max_lines)
            result.files[number] = source.path, identity, subtract((1, len(source.lines)), self.given.get(key, ()))
            spans = [(piece.first, piece.last) for piece in chosen]
            notice = {"gap": f"{source.path} has {len(source.lines)} lines and is not given whole. " + (
                f"Chosen for these questions: lines {spans_text(spans)}." if spans else
                f"What these questions name in it was already given: lines {spans_text(self.given.get(key, ()))}.")}
            if outline_left > 0:
                outline = self._outline(source, spans, min(outline_left, MAX_OUTLINE_CHARS))
                if outline:
                    notice["other_definitions"] = outline
                    outline_left -= len(outline)
            if can_read_again and len(result.files) == 1:
                notice["how_to_read_more"] = HOW_TO_READ
            result.add(number, request, notice, -1)
            locators = [source.locator(*span) for span in spans]
            for piece, locator, excerpt in zip(chosen, locators, read(identity, locators), strict=True):
                result.add(number, {"source_identity": identity, "locator": locator}, excerpt, piece.rank)
        return result if result.files else None

    @staticmethod
    def _outline(source: SourceText, spans: Sequence[Span], max_chars: int) -> str:
        """Other definitions of the file with their lines, those nearest to the chosen lines first."""
        others = [item for item in source.subjects if item.kind != "module" and not any(
            first <= item.first and item.last <= last for first, last in spans)]
        others.sort(key=lambda item: (min((abs(item.first - first) for first, _ in spans), default=0), item.first))
        kept, size = [], 0
        for item in others:
            text = f"{item.name} {item.first}-{item.last}"
            if size + len(text) + 2 > max_chars - 24:
                break
            kept.append((item.first, text))
            size += len(text) + 2
        more = len(others) - len(kept)
        return "; ".join(text for _, text in sorted(kept)) + (f"; and {more} more" if more and kept else "")
