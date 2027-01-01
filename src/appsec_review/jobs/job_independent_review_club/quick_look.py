"""A quick look by a small model at the areas that ``max_areas_per_run`` leaves out, to choose the ones that the club reads too.

Each area gets one short question without tools: the source of the area, or of the functions that outside input is known to get
closest to when it doesn't fit, where that input comes from, and the programs the area is built into. No scanner result is shown,
because the club works without them. The answer is a score and up to three concerns with their lines. A concern counts only if its
lines and its function are in the source that was shown. The areas with the highest scores are promoted, as many as configured.
An area without a concern that counts is never promoted, and never clean either: it was only looked at quickly.

The teams don't see the answers, so that they read a promoted area as unprejudiced as any other.

Requests, workers, retries and stored answers are those of the first check of leads (``review.lead_first_check``).
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from contextlib import nullcontext
from dataclasses import dataclass, field
from functools import lru_cache
import json
from pathlib import Path
import sqlite3
import time
from types import SimpleNamespace
from typing import Any, NamedTuple

from appsec_review.config.independent_club import QUICK_LOOK_PROFILE
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.reachability.input_routes import FAR, Routes
from appsec_review.reachability.store import short_name
from appsec_review.retrieval.input_routes import reading
from appsec_review.review.identity import sha256_hex
from appsec_review.review.independent_club import ComponentBoardItem
from appsec_review.review.lead_first_check import _Entry, read_items
from appsec_review.review.lead_first_check_sources import Look, SourceBlock
from appsec_review.review.lead_triage import ROLE, UNTRUSTED_NOTICE, TriageGuidance, estimated_tokens, load_triage_guidance
from appsec_review.review.reach_judgment_settings import ReachJudgmentSettings
from appsec_review.review.reach_judgments import _Judge, _labels, judge_for
from appsec_review.review.source_windows import never_shown, shown_line

DOCUMENT_SCHEMA = "appsec-review/club-quick-look/1"
RESULT_SCHEMA_NAME = "club-quick-look-result"
RESULT_SCHEMA = f"appsec-review/{RESULT_SCHEMA_NAME}/1"
GUIDANCE_ROLE, TASK = "club_area_scout", "quick_look_area"
_REASON_CHARS = 240
_NAMED_FUNCTIONS = 40                       # of those that outside input is known to reach
_MIN_LINES = 8                              # a part that has room for fewer lines is not started
_SPARE_TOKENS = 200                         # for the labels and the repeated ids of a request
_CHARS_PER_TOKEN = 2.5                      # of numbered source lines, for the model that counts the most


def load_quick_look_guidance(repository_root: Path) -> TriageGuidance:
    return load_triage_guidance(repository_root, role=GUIDANCE_ROLE, task_id=TASK)


@dataclass(frozen=True, slots=True)
class LeftOut:
    """The areas that the limit leaves out, in their work order, and what is needed to show them."""

    run_root: Path
    items: tuple[ComponentBoardItem, ...]
    source_of: Callable[[str], Sequence[str] | None]
    function_spans: Mapping[str, set[tuple[int, int]]] = field(default_factory=dict)
    input_routes: Sequence[Routes] | None = None        # None: those of the run
    # The accepted input that the areas come from.
    manifest_path: Path | None = None
    manifest_sha256: str = ""
    index_selection: Any = None


class _Function(NamedTuple):
    path: str
    start: int
    end: int
    name: str | None
    remote: int = FAR           # calls from where input of a network, another process or an unknown source comes in
    local: int = FAR            # and from a file, the command line or the environment
    any: int = FAR

    @property
    def rank(self) -> tuple[Any, ...]:
        kind, steps = next(((at, steps) for at, steps in enumerate((self.remote, self.local, self.any)) if steps != FAR), (3, 0))
        return kind, steps, self.start - self.end, self.path, self.start

    def reached(self) -> dict[str, Any] | None:
        steps = {name: found for name, found in (("calls_from_network_or_unknown_input", self.remote),
                                                 ("calls_from_file_or_command_line_input", self.local)) if found != FAR}
        if not steps and self.any != FAR:
            steps = {"calls_from_passed_on_data": self.any}
        return {"function": self.name, "path": self.path, "lines": f"{self.start}-{self.end}", **steps} if steps else None


class _Cut(NamedTuple):
    """Lines of a file that are shown together."""

    path: str
    first: int
    last: int
    kind: str = "part"
    name: str | None = None
    partial: str | None = None
    chars: tuple[int, int] | None = None                # only this part of a very long line


class _Shown(NamedTuple):
    finding: dict[str, Any]
    cuts: tuple[_Cut, ...]


def functions_of(item: ComponentBoardItem, builds: Sequence[Routes], spans: Mapping[str, set[tuple[int, int]]]
                 ) -> tuple[list[_Function], list[str]]:
    """The functions of an area, those that outside input gets closest to first, and the builds that have code of it."""
    found: dict[tuple[str, int, int], _Function] = {}
    programs = []
    for path in item.source_paths:
        parts = [(part.start_line, part.end_line) for part in item.ranges_for(path)]
        for lo, hi in spans.get(path, ()):
            if not parts or any(lo <= last and hi >= first for first, last in parts):
                found[path, lo, hi] = _Function(path, lo, hi, None)
        for build in builds:
            numbers = build.inside(path, parts)
            if numbers and build.build not in programs:
                programs.append(build.build)
            for number in numbers:
                name, lo, hi = build.program.store.execute(
                    "SELECT name,start_line,end_line FROM functions WHERE id=?", (number,)).fetchone()
                key = path, lo, max(lo, hi)
                steps = build.remote_distance[number], build.local_distance[number], build.distance[number]
                known = found.get(key)
                if known is not None:
                    steps = tuple(map(min, steps, known[4:]))
                found[key] = _Function(*key, name, *steps)
    return sorted(found.values(), key=lambda function: function.rank), programs


class _Areas:
    """Decides what an area shows, and reads it."""

    def __init__(self, left: LeftOut, builds: Sequence[Routes], room: float) -> None:
        self._left, self._builds, self._room = left, builds, room
        self._lines = lru_cache(maxsize=16)(left.source_of)

    def plan(self, item: ComponentBoardItem) -> _Shown | None:
        """None if nothing of the area can be read."""
        parts = []
        for path in item.source_paths:
            lines = None if never_shown(path) else self._lines(path)
            if not lines:
                continue
            for part in item.ranges_for(path) or (None,):
                if part is None:
                    parts.append(_Cut(path, 1, len(lines), "file"))
                elif part.start_line <= len(lines):
                    parts.append(_Cut(path, part.start_line, min(part.end_line, len(lines)),
                                      chars=(part.start_char, part.end_char) if part.end_char else None))
        functions, programs = functions_of(item, self._builds, self._left.function_spans)
        finding: dict[str, Any] = {"kind": "area", "name": item.name, "programs": programs,
                                   "outside_input": list(item.outside_input)}
        room = self._room - _size(finding)
        cuts = parts if sum(map(self._cost, parts)) <= room * 0.9 else self._fitting(parts, functions, room * 0.9)
        if not cuts:
            return None
        cuts = sorted(cuts, key=lambda cut: (cut.path, cut.first))
        reached = [row for function in functions if (row := function.reached()) is not None and any(
            cut.path == function.path and cut.first <= function.end and cut.last >= function.start for cut in cuts)]
        if reached:
            finding["input_gets_to"] = reached[:_NAMED_FUNCTIONS]
            while _size(finding["input_gets_to"]) > room * 0.1 and len(finding["input_gets_to"]) > 1:
                finding["input_gets_to"].pop()
        if missing := sum(cut.last - cut.first + 1 for cut in parts) - sum(cut.last - cut.first + 1 for cut in cuts):
            finding["lines_not_shown"] = missing
        return _Shown(finding, tuple(cuts))

    def read(self, shown: _Shown) -> tuple[SourceBlock, ...] | None:
        blocks = []
        for cut in shown.cuts:
            lines = self._lines(cut.path)
            if lines is None or len(lines) < cut.last:
                return None
            blocks.append(SourceBlock(cut.kind, cut.path, cut.first, self._texts(cut, lines), cut.name, cut.partial))
        return tuple(blocks)

    def _texts(self, cut: _Cut, lines: Sequence[str]) -> tuple[str, ...]:
        if cut.chars is not None:
            return (shown_line(cut.first, lines[cut.first - 1][slice(*cut.chars)]),)
        return tuple(shown_line(number, lines[number - 1]) for number in range(cut.first, cut.last + 1))

    def _cost(self, cut: _Cut) -> int:
        return 200 + sum(map(_size, self._texts(cut, self._lines(cut.path) or ())))

    def _fitting(self, parts: Sequence[_Cut], functions: Sequence[_Function], room: float) -> list[_Cut]:
        """The functions by their rank, then the start of each file that has none, as far as they fit."""
        cuts: list[_Cut] = []

        def add(part: _Cut, first: int, last: int, kind: str, name: str | None) -> None:
            nonlocal room
            shown = [cut for cut in cuts if cut.path == part.path]
            first, last = max(first, part.first), min(last, part.last)
            while inside := next((cut for cut in shown if cut.first <= first <= cut.last), None):
                first = inside.last + 1
            last = min([last, *(cut.first - 1 for cut in shown if cut.first > first)])
            if first > last:
                return
            costs = [_size(text) for text in self._texts(_Cut(part.path, first, last), self._lines(part.path) or ())]
            left, count = room - 300, 0
            while count < len(costs) and costs[count] <= left:
                left -= costs[count]
                count += 1
            if count < len(costs) and count < _MIN_LINES:
                return
            room = left
            cuts.append(_Cut(part.path, first, first + count - 1, kind, name,
                             f"cut after line {first + count - 1}: it goes on to line {last}" if count < len(costs) else None))

        for function in functions:
            for part in parts:
                if part.path == function.path and part.chars is None and function.start <= part.last and function.end >= part.first:
                    add(part, function.start, function.end, "function", function.name)
        named = {function.path for function in functions}
        for part in parts:
            if part.path not in named and part.chars is None:
                add(part, part.first, part.last, part.kind, None)
        return cuts


def _size(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False)) + 2


class _Scout(_Judge):
    """Asks about areas in the way in which the first check of leads asks about leads."""

    rule = "appsec-review/club-quick-look/1"
    result_schema = RESULT_SCHEMA
    object_schema = "appsec-review/club-quick-look-object/1"
    namespace = "club-quick-look"
    task = TASK

    def request(self, entries: Sequence[_Entry], stage: str, batch_id: str, *, repair_errors: Sequence[str] = (),
                prior: str | None = None, rejected_output: str | None = None, remediation_attempt: int = 0) -> Any:
        from appsec_review.inference import ReviewModelRequest

        labels = _labels(entries)
        names = [entry.lead.observation_id for entry in entries]
        profile = self.profile
        return ReviewModelRequest(
            schema=RESULT_SCHEMA, role=ROLE, persona="generalist", stack_profile="generic",
            guidance_bundle_sha256=self.guidance.bundle_sha256, guidance_text=self.guidance.text,
            task_input={
                "task": TASK, "untrusted": UNTRUSTED_NOTICE,
                "findings": [{"lead_id": name, **entry.finding, "sources": [labels[block] for block in entry.look.blocks]}
                             for name, entry in zip(names, entries, strict=True)],
                "sources": {label: block.content() for block, label in labels.items()},
                "answer": {"schema": RESULT_SCHEMA, "one_item_per_lead": True, "lead_ids": names, "max_concerns": 3,
                           "max_reason_chars": _REASON_CHARS}},
            transcript=({"from": "worker", "content": prior[:8000]},) if prior is not None else (),
            provider=profile.provider, model=profile.model, reasoning=profile.reasoning,
            max_input_tokens=profile.max_input_tokens, max_output_tokens=profile.max_output_tokens,
            repair_errors=tuple(repair_errors), cell_id=f"{TASK}-" + sha256_hex(
                {"task": TASK, "evidence": [entry.evidence_sha256 for entry in entries]})[:32],
            rejected_output=rejected_output if rejected_output is not None else prior, remediation_attempt=remediation_attempt)

    def read(self, proposal: Any, entries: Sequence[_Entry], problems: dict[str, str]
             ) -> tuple[list[dict[str, Any] | None] | None, list[str]]:
        labels = _labels(entries)
        wanted = {entry.lead.observation_id: {labels[block]: block for block in entry.look.blocks} for entry in entries}

        def accept(name: str, item: Mapping[str, Any]) -> tuple[dict[str, Any], str]:
            concerns = [_checked(concern, wanted[name]) for concern in item["concerns"]]
            kept = [concern for concern in concerns if concern is not None]
            return {"score": item["score"], "concerns": kept, "concerns_not_found": len(concerns) - len(kept)}, ""

        return read_items(proposal, list(wanted), accept, schemas=self.schemas, schema=RESULT_SCHEMA,
                          schema_name=RESULT_SCHEMA_NAME, problems=problems)


def _checked(concern: Mapping[str, Any], blocks: Mapping[str, SourceBlock]) -> dict[str, Any] | None:
    """The concern with its place in the target, or None if the lines or the function are not in the shown source."""
    block, first, last = blocks.get(concern["source"]), concern["first_line"], concern["last_line"]
    if block is None or not block.first_line <= first <= last <= block.last_line:
        return None
    cited = (line.partition("|")[2] for line in block.lines[first - block.first_line:last - block.first_line + 1])
    if not any(any(map(str.isalnum, text)) for text in cited):
        return None
    name = concern["function"]
    if name and not any(short_name(name) in line for other in blocks.values() if other.path == block.path for line in other.lines):
        return None
    return {"function": name or None, "path": block.path, "first_line": first, "last_line": last,
            "what": " ".join(concern["what"].split()), "ruled_out_by": " ".join(concern["ruled_out_by"].split())}


def quick_look(
    left: LeftOut, *, promote: int, profile: Any, infer: Callable[..., Any], guidance: TriageGuidance, schemas: Any, shared: Any,
    budget: Any, slots: Any, **turn: Any,
) -> dict[str, Any]:
    """Asks about every area of ``left`` and returns the document for the artifact: a row per area, and which are promoted."""
    started = time.monotonic()
    scout = judge_for(
        _Scout, settings=ReachJudgmentSettings(enabled=True, batch_size=1, model_profile=QUICK_LOOK_PROFILE, outage_fallback_model=""),
        profile=profile, infer=infer, guidance=guidance, schemas=schemas, sources=None, shared=shared,  # type: ignore[arg-type]
        budget=budget, slots=slots, **turn)
    room = _CHARS_PER_TOKEN * (profile.max_input_tokens - estimated_tokens(scout.request((), TASK, "size")) - _SPARE_TOKENS)
    planned: dict[str, _Shown] = {}
    entries: list[_Entry] = []
    gaps: list[str] = []
    try:
        with reading(left.run_root) if left.input_routes is None else nullcontext((left.input_routes, ())) as (builds, missing):
            gaps.extend(missing)
            areas = _Areas(left, builds, room)
            for item in left.items:
                shown = areas.plan(item)
                blocks = None if shown is None else areas.read(shown)
                if shown is None or blocks is None:
                    continue
                planned[item.area_id] = shown
                content = {"area": item.area_id, "finding": shown.finding, "sources": [block.content() for block in blocks]}
                evidence = sha256_hex(content)
                entries.append(_Entry(SimpleNamespace(observation_id=item.area_id), Look(), {}, {}, evidence,  # type: ignore[arg-type]
                                      scout._fingerprint(evidence, profile), _size(content) // 4))
    except (OSError, ValueError, sqlite3.Error) as exc:
        raise_machine_fault(exc)
        raise

    def read(name: str) -> tuple[dict[str, Any], tuple[SourceBlock, ...]] | None:
        blocks = areas.read(planned[name])
        return None if blocks is None else (planned[name].finding, blocks)

    scout.shown = read
    failed = True
    try:
        if entries:
            scout.ask(entries, TASK, size=1)
        failed = False
    finally:
        if scout.accounting is not None:
            scout.accounting.close(failed=failed)

    asked = {entry.lead.observation_id: entry for entry in entries}
    rows = [_row(item, asked.get(item.area_id)) for item in left.items]
    return {
        "schema": DOCUMENT_SCHEMA, "provider": profile.provider, "model": profile.model, "reasoning": profile.reasoning,
        "guidance_bundle_sha256": guidance.bundle_sha256, "asked_to_promote": promote, "promoted": promoted(rows, promote),
        "counts": {"areas": len(rows), "looked_at": sum("score" in row for row in rows),
                   "with_a_concern": sum(bool(row.get("concerns")) for row in rows),
                   "not_looked_at": dict(Counter(row["cause"] for row in rows if "cause" in row)),
                   "concerns_not_found": sum(row.get("concerns_not_found", 0) for row in rows)},
        "calls": scout.calls, "tokens": dict(scout.tokens), "seconds": round(time.monotonic() - started, 1), "gaps": gaps,
        "meaning": "A score only says what to read next. An area without a concern was looked at quickly, it is not clean.",
        "areas": rows,
    }


def _row(item: ComponentBoardItem, entry: _Entry | None) -> dict[str, Any]:
    row: dict[str, Any] = {"area_id": item.area_id, "name": item.name}
    if entry is None:
        return {**row, "cause": "source_unreadable", "detail": "no line of the area could be read"}
    if (answer := entry.answer) is None:
        return {**row, "cause": entry.cause, "detail": entry.detail}
    return {**row, **{name: answer[name] for name in ("score", "reason", "concerns", "concerns_not_found", "answered_by")}}


def promoted(rows: Sequence[Mapping[str, Any]], count: int) -> list[str]:
    """The areas to read next: the highest scores that have a concern, in the work order where they are equal."""
    wanted = [(-row["score"], at, row["area_id"]) for at, row in enumerate(rows) if row.get("concerns")]
    return [name for _score, _at, name in sorted(wanted)[:count]]
