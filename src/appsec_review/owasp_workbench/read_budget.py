"""Keep the evidence one turn reads inside the request that carries it to the model.

Without this a turn's answers can be several times the input limit: the conversation then ends without
an answer, and the source the model asked for is lost. Reads that do not fit are shortened to whole
lines or left out, and the model is told which ones and what it can still do.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import json
from typing import Any

from .batching import trim
from .read_focus import spans_text, subtract


COMPLETE, SHORTENED, NOT_RETURNED = "complete", "shortened", "not_returned"
# Of the free room, the part one turn may use while later turns can still read.
SHARE_WITH_LATER_TURNS = 0.75
MIN_EXCERPT_LINES = 20
MIN_EXCERPT_BYTES = 2_000
MAX_NAMED_READS = 8
MAX_NAMED_RANGES = 4
_NOTICE_BYTES = 1_200
_CONFIRM_ROUNDS = 4

Answer = Mapping[str, Any]


def tokens_of(size: int) -> int:
    """The same bytes-to-tokens rate as `batching.estimate_tokens`, for one added piece."""
    return (size * 115 + 279) // 280


def _bytes_of(tokens: int) -> int:
    return max(0, tokens) * 280 // 115


def entry_bytes(answer: Answer, *, wire: bool) -> int:
    """What one answer adds to the next request, as that request is sent."""
    if wire and isinstance(answer.get("reference"), Mapping):
        from appsec_review.inference.wire_codec import _compact_owasp_evidence_entry
        answer = {"id": "E9999", **_compact_owasp_evidence_entry(answer)}
    return len(json.dumps(answer).encode("utf-8")) + 2


def _span(answer: Answer) -> tuple[int, int] | None:
    lines = answer["reference"]["locator"].get("lines")
    return (lines[0], lines[1]) if lines else None


def _name(answer: Answer) -> str:
    locator = answer["reference"]["locator"]
    return str(locator.get("path") or f"record {answer['reference']['source_identity']}")


def _label(answer: Answer) -> str:
    span = _span(answer)
    return _name(answer) + (f" lines {span[0]}-{span[1]}" if span else "")


@dataclass(frozen=True, slots=True)
class TurnReads:
    """The answers of one turn in the order asked, what happened to each, and the notice for the model."""

    answers: list[dict[str, Any]]
    states: list[str]
    notice: dict[str, Any] | None = None

    @property
    def evidence(self) -> list[dict[str, Any]]:
        return [*self.answers, *([self.notice] if self.notice else [])]


def _shorten(answer: Answer, room: int, *, size: int, wire: bool,
             narrow: Callable[[Answer, int], dict[str, Any]]) -> dict[str, Any] | None:
    span = _span(answer)
    if span is None:
        return None
    excerpt = str(answer.get("excerpt", ""))
    left = room - (size - len(json.dumps(excerpt))) - 300
    count = 0
    for line in excerpt.split("\n"):
        left -= len(json.dumps(line))
        if left < 0:
            break
        count += 1
    count = min(count, span[1] - span[0])
    while count >= MIN_EXCERPT_LINES:
        last = span[0] + count - 1
        shorter = narrow(answer, last)
        shorter["truncated"] = True
        shorter["limitations"] = [*shorter.get("limitations", ()),
                                  f"the request is full: lines {span[0]}-{last} of the requested "
                                  f"lines {span[0]}-{span[1]} are given"]
        if entry_bytes(shorter, wire=wire) <= room:
            return shorter
        count = count * 4 // 5
    return None


def _fit(answers: Sequence[Answer], sizes: Sequence[int], room: int, *, wire: bool, ranks: Sequence[int] | None,
         narrow: Callable[[Answer, int], dict[str, Any]]) -> tuple[list[dict[str, Any]], list[str]]:
    fitted: dict[int, tuple[dict[str, Any], str]] = {}
    order = sorted(range(len(answers)), key=lambda index: ranks[index]) if ranks else range(len(answers))
    for index, answer in enumerate(answers):
        if "reference" not in answer:
            fitted[index] = dict(answer), COMPLETE
            room -= sizes[index]
    # Only a whole subject can settle an obligation, so those stay whole while they fit.
    # Ranked reads are already the chosen lines of longer files, so the first ones simply go first.
    for index in order:
        if index not in fitted and (ranks or not answers[index].get("truncated")) and sizes[index] <= room:
            fitted[index] = dict(answers[index]), COMPLETE
            room -= sizes[index]
    rest = [index for index in order if index not in fitted]
    # The others share what is left. When a share gets too small to be useful, the last ones go.
    while rest and room // len(rest) < MIN_EXCERPT_BYTES:
        rest.pop()
    for index in sorted(rest, key=lambda item: sizes[item]):
        share = room // (len(rest) - sum(other in fitted for other in rest))
        answer = answers[index]
        shorter = (dict(answer) if sizes[index] <= share else
                   _shorten(answer, share, size=sizes[index], wire=wire, narrow=narrow))
        if shorter is None:
            fitted[index] = {}, NOT_RETURNED
            continue
        fitted[index] = shorter, COMPLETE if sizes[index] <= share else SHORTENED
        room -= entry_bytes(shorter, wire=wire)
    result, states = [], []
    for index, answer in enumerate(answers):
        found, state = fitted.get(index, ({}, NOT_RETURNED))
        if state == NOT_RETURNED:
            found = {"gap": f"not returned, the request is full: {_label(answer)}"}
        result.append(found)
        states.append(state)
    return result, states


def _notice(answers: Sequence[Answer], fitted: Sequence[Answer], states: Sequence[str],
            advice: str) -> dict[str, Any] | None:
    missing = [_label(answer) for answer, state in zip(answers, states, strict=True) if state == NOT_RETURNED]
    short = [f"{_label(given)} of the requested {_label(answer)}"
             for answer, given, state in zip(answers, fitted, states, strict=True) if state == SHORTENED]
    if not missing and not short:
        return None
    return {"read_notice": f"This request is full. Of {len(answers)} reads, {len(missing)} were not returned and "
                           f"{len(short)} were shortened. {advice}",
            **({"reads_not_returned": missing} if missing else {}),
            **({"reads_shortened": short} if short else {})}


ASK_AGAIN = ("You can ask for them again next turn; ask for the most important ones first or for a narrower "
             "line range. Reads that were not returned do not count against remaining_queries.")
NO_MORE_ROOM = ("The room for source is used up, so they cannot be read any more. Where the missing source "
                "matters, answer cannot_verify and name it.")
NO_MORE_READS = ("No further read is possible in this review. Where the missing source matters, answer "
                 "cannot_verify and name it.")


def fit_turn(answers: Sequence[Answer], *, view: Mapping[str, Any], limit: int, can_read_again: bool, wire: bool,
             measure: Callable[[Mapping[str, Any], Sequence[Answer], Sequence[Answer]], int],
             narrow: Callable[[Answer, int], dict[str, Any]], ranks: Sequence[int] | None = None) -> TurnReads:
    """Fit a turn's answers into the next request, whose real size `measure(view, answers, evidence)` gives.

    `ranks` says which answers matter most (lowest first); without it, those asked first do.

    The next turn may trim everything of the view but its source excerpts to make room for the answers.
    """
    whole = TurnReads([dict(answer) for answer in answers], [COMPLETE] * len(answers))
    sizes = [entry_bytes(answer, wire=wire) for answer in answers]
    share = SHARE_WITH_LATER_TURNS if can_read_again else 1.0
    needed = int(tokens_of(sum(sizes)) / share) + 1
    base = measure(view, answers, ())
    if base + needed <= limit:
        return whole
    slack = limit // 100 + 256
    view, _, base = trim(view, estimate=lambda candidate: measure(candidate, answers, ()),
                         budget=max(1, limit - slack - needed), before=base)
    if base + needed + slack <= limit and measure(view, answers, answers) <= limit:
        return whole
    target = base + int(max(0, limit - slack - base) * share)
    later = _bytes_of(int((limit - slack - target) * SHARE_WITH_LATER_TURNS))
    advice = (NO_MORE_READS if not can_read_again else ASK_AGAIN if later > 2 * MIN_EXCERPT_BYTES else NO_MORE_ROOM)
    room = _bytes_of(target - base) - _NOTICE_BYTES - sum(
        150 + 2 * len(_label(answer)) for answer in answers if "reference" in answer)
    reads = whole
    for attempt in range(_CONFIRM_ROUNDS):
        fitted, states = _fit(answers, sizes, room if attempt + 1 < _CONFIRM_ROUNDS else 0, wire=wire, ranks=ranks,
                              narrow=narrow)
        reads = TurnReads(fitted, states, _notice(answers, fitted, states, advice))
        over = measure(view, fitted, reads.evidence) - target
        if over <= 0:
            break
        room -= _bytes_of(over + over // 10) + 512
    return reads


def _ranges(ranges: Sequence[tuple[int, int]]) -> str:
    known = sorted(span for span in ranges if span[1])
    if not known:
        return ""
    more = f" and {len(known) - MAX_NAMED_RANGES} more ranges" if len(known) > MAX_NAMED_RANGES else ""
    return f" lines {spans_text(known[:MAX_NAMED_RANGES])}{more}"


def _listed(names: set[str]) -> str:
    more = f" and {len(names) - MAX_NAMED_READS} more" if len(names) > MAX_NAMED_READS else ""
    return ", ".join(sorted(names)[:MAX_NAMED_READS]) + more


class UnreadSource:
    """Source the model asked for and did not get, less what a later turn delivered."""

    def __init__(self) -> None:
        self._missing: dict[str, tuple[str, list[tuple[int, int]]]] = {}
        self._chosen: dict[str, tuple[str, list[tuple[int, int]]]] = {}

    def __len__(self) -> int:
        return len(self._missing)

    def __bool__(self) -> bool:
        return bool(self._missing or self._chosen)

    def chosen(self, name: str, identity: str, rest: Sequence[tuple[int, int]]) -> None:
        """A long file of which only chosen lines were given, for its length and not for lack of room."""
        self._chosen.setdefault(identity, (name, list(rest)))

    def expect(self, name: str, identity: str, spans: Sequence[tuple[int, int]]) -> None:
        _, ranges = self._missing.setdefault(identity, (name, []))
        for span in spans:
            ranges.extend(subtract(span, ranges))
        if not ranges:
            del self._missing[identity]

    def note(self, asked: Sequence[Answer], reads: TurnReads) -> None:
        for answer, state in zip(asked, reads.states, strict=True):
            if state != COMPLETE:
                self.expect(_name(answer), answer["reference"]["source_identity"], [_span(answer) or (0, 0)])
        for answer in reads.answers:
            if "reference" in answer:
                self._delivered(answer)

    def _delivered(self, answer: Answer) -> None:
        identity = answer["reference"]["source_identity"]
        for unread in (self._missing, self._chosen):
            if identity not in unread:
                continue
            name, ranges = unread[identity]
            left = [part for span in ranges for part in subtract(span, [_span(answer) or (0, 0)])]
            if left:
                unread[identity] = name, left
            else:
                del unread[identity]

    def limitation(self, identities: set[str], max_chars: int) -> str | None:
        """The missing source among these identities as one bounded sentence."""
        missing = {name + _ranges(ranges) for identity, (name, ranges) in self._missing.items()
                   if identity in identities}
        chosen = {name for identity, (name, _) in self._chosen.items()
                  if identity in identities and identity not in self._missing}
        said = [text + _listed(names) for text, names in (
            ("source the model asked for was not given in full, for lack of room: ", missing),
            ("of these long files only the lines chosen for the questions were given: ", chosen)) if names]
        return "; ".join(said)[:max_chars] or None


def add_limitations(proposal: Mapping[str, Any], packages: Sequence[Mapping[str, Any]], unread: UnreadSource, *,
                    max_items: int, max_chars: int) -> dict[str, Any]:
    """Name the source that stayed unread on every obligation of the rows that could have used it."""
    known = {package["row_id"]: {
        *(record["reference"]["source_identity"] for record in package.get("evidence_references", ())),
        *package.get("expansion_identities", ())} for package in packages}
    results = []
    for row in proposal["results"]:
        text = unread.limitation(known.get(row["row_id"], set()), max_chars)
        if text is None:
            results.append(row)
            continue
        obligations = []
        for item in row["obligations"]:
            kept = list(item["limitations"])
            if len(kept) < max_items:
                kept.append(text)
            else:
                kept[-1] = f"{text}; {kept[-1]}"[:max_chars]
            obligations.append({**item, "limitations": kept})
        results.append({**row, "obligations": obligations})
    return {**proposal, "results": results}
