"""Decide whether input can reach an issue that isn't in a C++ function, whoever supplies it.

``review.reach_judgments`` answers from the calls of the program, so a workflow, a Dockerfile, a lock file, a script or a
declaration comes out of it as ``unknown`` for lack of a function. ``judge_outside_code`` takes its rows and answers those:

- A line that names a GitHub action, a reusable workflow or a container image by a tag or branch is ``reachable`` with the
  basis ``movable_reference``: the owner can point the name at other code. No model is asked.
- About the others the model gets one question, with the file and every place that names the subject as evidence
  (``review.reach_outside_evidence``). As in ``reach_judgments``, a no counts only if all of the evidence was shown, a second
  request says no as well, and both cite lines that were shown. A no also has to say what it rests on, and who supplies the
  input isn't enough. Everything else leaves the issue ``unknown`` and in scope.

All other rows are copied as they are. Set aside means that the question was answered with no, never that the issue is
false or the code safe. See docs/architecture/reachability-core.md.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from contextlib import ExitStack
import json
import logging
from pathlib import Path, PurePosixPath
import re
import time
from typing import Any, NamedTuple

from appsec_review.reachability.query import NOT_HERE, OUTSIDE_FUNCTIONS
from appsec_review.review.budget import JobBudget
from appsec_review.review.lead_first_check_sources import SourceBlock
from appsec_review.review.lead_triage import TriageGuidance, estimated_tokens, load_triage_guidance
from appsec_review.review.line_owners import C_FAMILY
from appsec_review.review.reach_judgment_settings import ReachJudgmentSettings
from appsec_review.review.reach_judgment_text import Evidence
from appsec_review.review.reach_judgments import (CANNOT_TELL, GUIDANCE_ROLE, JUDGMENT, NO, OFF_THE_PATH, UNCITED, YES, FunctionSources,
                                                  Subject, _Answers, _Judge, _no_call, _publish, _Question, _Step, judge_for,
                                                  states_of)
from appsec_review.review.reach_outside_evidence import KINDS, NO_LOCATION, Outside, Reference
from appsec_review.review.without_input import REASONS as WITHOUT_INPUT_REASONS
from appsec_review.runtime.capacity import Slots, model_slots
from appsec_review.storage.shared import SharedArtifacts

SUMMARY = "appsec-review/reachability-outside-summary/1"
ESTIMATE = "appsec-review/reachability-outside-estimate/1"
TASK = "judge_outside_code"
MOVABLE = "movable_reference"
PATH_GROUNDS = ("fixed_values", "not_used", "not_passed_on")
SUPPLIER = "supplier"           # the no rests on who supplies the input, so it says nothing about the path
NO_FUNCTION = NOT_HERE | OUTSIDE_FUNCTIONS | {NO_LOCATION}
LIBRARY_FIELDS = ("id", "cve_id", "library", "version", "binary", "status")
_LOG = logging.getLogger(__name__)


def load_outside_code_guidance(repository_root: Path) -> TriageGuidance:
    return load_triage_guidance(repository_root, role=GUIDANCE_ROLE, task_id=TASK)


class _OutsideJudge(_Judge):
    rule = "appsec-review/reach-outside-judgment/2"
    task = TASK
    grounds = (*PATH_GROUNDS, SUPPLIER)

    def read(self, proposal: Any, entries: Sequence[Any], problems: dict[str, str]
             ) -> tuple[list[dict[str, Any] | None] | None, list[str]]:
        """A no counts only on a ground in the shown code, not in a comment. Who supplies the input, or how likely that is, is none."""
        answers, errors = super().read(proposal, entries, problems)
        for entry, answer in zip(entries, answers or ()):
            if answer is None or answer["answer"] != NO:
                continue
            if answer["through"] not in PATH_GROUNDS:
                answer.update(answer=CANNOT_TELL, given=NO, refused=OFF_THE_PATH)
            elif not any(place["line"] in _lines_of_code(block) for place in answer["evidence"] for block in entry.look.blocks
                         if block.path == place["path"]):
                answer.update(answer=CANNOT_TELL, given=NO, refused=UNCITED)
        return answers, errors


# Where a line that begins with ``#`` or ``--`` is a comment. The others are comments in nearly every language that has them.
_NO_HASH = C_FAMILY | {".cs", ".css", ".scss", ".less", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".rs"}
_DASHES = frozenset((".sql", ".lua", ".hs", ".ada", ".adb", ".ads", ".vhd", ".vhdl"))
_COMMENT = re.compile(r"//|;|\*(?:\s|/|$)|(?:rem|dnl)\b|::", re.IGNORECASE)
_TEXTS = {"/*": "*/", "<!--": "-->", '"""': '"""', "'''": "'''"}
_ONLY_ENDS = re.compile(r"[\W_]*(?:(?:else|end|endif|fi|done|esac|begin|then|do|pass|try|finally)[\W_]*)*", re.IGNORECASE)


def _lines_of_code(block: SourceBlock) -> set[int]:
    """The numbers of the block's lines that do something: no comments, and not only brackets or the end of a statement."""
    kind = PurePosixPath(block.path).suffix.casefold()
    found: set[int] = set()
    ends, is_comment = "", False                        # of a comment or a text over several lines
    for number, line in enumerate(block.lines, start=block.first_line):
        text = line.partition("|")[2].strip()
        if ends:
            before, closed, after = text.partition(ends)
            if not is_comment or closed and _ONLY_ENDS.fullmatch(after) is None:
                found.add(number)
            ends = "" if closed else ends
            continue
        begins = next((mark for mark in _TEXTS if text.startswith(mark)), "")
        if begins:
            _, closed, after = text[len(begins):].partition(_TEXTS[begins])
            if closed and _ONLY_ENDS.fullmatch(after) is None:
                found.add(number)
            ends, is_comment = "" if closed else _TEXTS[begins], True
            continue
        if not (_ONLY_ENDS.fullmatch(text) or _COMMENT.match(text) or text.startswith("#") and kind not in _NO_HASH
                or text.startswith("--") and kind in _DASHES):
            found.add(number)
        opened = [mark for mark in _TEXTS if text.count(mark) % 2 and (mark not in ("/*", "<!--") or _TEXTS[mark] not in text.rpartition(mark)[2])]
        if opened and (kind in (".py", ".toml") or opened[0] in ("/*", "<!--")):
            ends, is_comment = _TEXTS[opened[0]], opened[0] in ("/*", "<!--")
    return found


class _Case(NamedTuple):
    """An issue that this step decides."""

    kind: str
    moved: Reference | None


def judge_outside_code(decisions: Path | str, items: Iterable[Mapping[str, Any]], output: Path | str, *,
                       settings: ReachJudgmentSettings, profile: Any, infer: Callable[..., Any] | None,
                       guidance: TriageGuidance, schemas: Any, sources: FunctionSources,
                       library: Iterable[Mapping[str, Any]] = (), shared: SharedArtifacts | None = None,
                       budget: JobBudget | None = None, slots: Slots = model_slots, max_attempts: int = 2,
                       retry_on_timeout: bool = False, retry_on_provider_error: bool = False,
                       backoff_seconds: Sequence[int] = (), response_remediation_attempts: int | None = None,
                       log: Callable[[str], None] | None = None, estimate_only: bool = False,
                       not_reachable_is_proof: bool = False, stop: Callable[[], bool] | None = None) -> dict[str, Any]:
    """Write the rows of ``decisions`` to ``output``, with an answer for the issues that aren't in a C++ function.

    ``decisions`` is the output of ``judge_reachability`` and ``items`` are the ones it got, in the same order. An item is
    asked about only if it also has a ``statement``, a ``rule`` or an ``advisory``. ``family`` and ``weaknesses`` (CWE names)
    are used as well, and for a dependency ``package``; ``AcceptedFunctionSources.facts`` gives a lead's facts except its
    weaknesses, and in ``no_place`` why one has no path. The estimate, the questions and the returned summary are written
    beside ``output``. When the model can't be reached, the issues that wait for it go on as ``unknown``, and the summary says
    so in ``stopped`` and ``unanswered``, as that of ``judge_reachability``. ``stop`` is the same as there.

    ``library`` takes the rows of the library check's ``vulnerabilities.jsonl``. They are noted on the issue with the same
    CVE and change no decision, whatever their status is.

    If the step is switched off, only the references that can be moved are decided. ``estimate_only`` writes the estimate
    and the questions also then, and makes no call, so ``infer`` can be ``None``.
    """
    if estimate_only:
        infer, budget = _no_call, None
    elif infer is None:
        raise ValueError("infer is needed unless estimate_only is set")
    started = time.monotonic()
    decisions, output = Path(decisions), Path(output)
    if output.resolve() == decisions.resolve():
        raise ValueError("the output would replace the decisions it is made from")
    output.parent.mkdir(parents=True, exist_ok=True)
    check = judge_for(
        _OutsideJudge, settings=settings, profile=profile, infer=infer, guidance=guidance, schemas=schemas, sources=sources,
        shared=shared, budget=budget, slots=slots, max_attempts=max_attempts, retry_on_timeout=retry_on_timeout,
        retry_on_provider_error=retry_on_provider_error, backoff_seconds=backoff_seconds,
        response_remediation_attempts=response_remediation_attempts, stop=stop)
    failed = True
    try:
        with ExitStack() as stack:
            answers = stack.enter_context(_Answers(output.parent))
            step = _OutsideStep(check, sources, list(items), [], output, log or _LOG.info, answers)
            step.states = states_of(not_reachable_is_proof)
            step.select(_rows(decisions))
            if settings.enabled or estimate_only:
                step.ask(estimate_only)
            summary = step.write_rows(_rows(decisions), _by_cve(library), started)
        failed = False
    finally:
        if check.accounting is not None:
            check.accounting.close(failed=failed)
    return summary


class _OutsideStep(_Step):
    """The questions, looks and answers of ``_Step``, for issues instead of the steps of a path."""

    only_whole = frozenset(KINDS)       # a no couldn't count otherwise, and a yes would change nothing
    states: tuple[str, ...]

    def __init__(self, *arguments: Any):
        super().__init__(*arguments)
        self.outside = Outside(self.sources, max_input_tokens=self.check.profile.max_input_tokens)
        self.cases: dict[int, _Case] = {}                   # by the number of the issue
        self.unasked: dict[Subject, str] = {}
        self.kinds: dict[str, dict[str, Any]] = {}

    def select(self, rows: Iterable[Mapping[str, Any]]) -> None:
        for number, (item, row) in enumerate(zip(self.items, rows, strict=True)):
            if row["item"] != item["item"]:
                raise ValueError(f"the decisions are not those of these items: {row['item']} is not {item['item']}")
            if _has_no_function(row, str(item.get("path") or "")):
                kind = self.outside.kind(item)
                self.cases[number] = _Case(kind, self.outside.moved_by_others(item, kind))

    # -- questions --------------------------------------------------------------------------------------
    def ask(self, estimate_only: bool) -> None:
        self.base = estimated_tokens(self.check.request((), "outside", "size"))
        fresh = self._questions({_subject(number, case): (0, {number}) for number, case in self.cases.items()
                                 if case.moved is None})
        fresh.sort(key=self._place)                         # those about one file share its source in a request
        self._estimate(fresh)
        if not estimate_only:
            self._ask(fresh, "outside")
        for question in fresh:
            question.status = question.status or (None if question.effect else "not_asked")

    def _place(self, question: _Question) -> tuple[str, str, int, str]:
        item = self.items[question.subjects[0][0]]
        return question.kind, str(item.get("path") or ""), item.get("line") or 0, question.id

    def _evidence(self, subject: Subject) -> Evidence:
        evidence, reason = self.outside.evidence(self.items[subject[0]], subject[1])
        if reason is not None:
            self.unasked[subject] = reason
        return evidence

    def _plan(self, subject: Subject) -> _Question:
        question = super()._plan(subject)
        question.status = self.unasked.get(subject, question.status)
        return question

    # -- the files --------------------------------------------------------------------------------------
    def _estimate(self, questions: Sequence[_Question]) -> None:
        asked = [question for question in questions if question.status is None]
        sizes = [unit.tokens for question in asked for unit in question.units]
        calls = self._calls(sizes)
        not_asked: dict[str, Counter[str]] = defaultdict(Counter)
        for question in questions:
            if question.status is not None:
                not_asked[question.kind][question.status] += question.items
        for kind in KINDS:
            cases = [case for case in self.cases.values() if case.kind == kind]
            tokens = [question.tokens for question in asked if question.kind == kind]
            self.kinds[kind] = {
                "items": len(cases), "movable_references": sum(case.moved is not None for case in cases),
                "questions": len(tokens), "question_tokens": sum(tokens), "items_not_asked": dict(sorted(not_asked[kind].items()))}
        self.estimate = {
            "schema": ESTIMATE, "items": len(self.items), "items_without_a_function": len(self.cases),
            "movable_references": sum(case.moved is not None for case in self.cases.values()), "questions": len(asked),
            "questions_in_parts": sum(bool(question.parts) for question in asked), "calls": calls,
            "calls_with_all_second_looks": 2 * calls,
            "input_tokens": sum(sizes) + calls * self.base,
            "kinds": self.kinds, "model": self.check.profile.model,
            "note": "The tokens are those of the first looks: questions in one request share source, and the parts of a question "
                    "are only asked until one settles it. A question that is answered with no is asked a second time, and one "
                    "that lacks something that is found is asked again with it. Answers that are stored cost nothing."}
        _publish(self._beside("estimate.json"), [self.estimate], indent=2)
        self.log(f"reachability outside functions: {len(self.cases)} of {len(self.items)} items; "
                 f"{self.estimate['movable_references']} name something that its owner can move; {len(asked)} questions in "
                 f"about {calls} calls, at most {2 * calls} with second looks")

    def write_rows(self, rows: Iterable[Mapping[str, Any]], library: Mapping[str, Sequence[Mapping[str, Any]]],
                   started: float) -> dict[str, Any]:
        states: dict[str, Counter[str]] = defaultdict(Counter)
        kept: Counter[str] = Counter()
        for kind in self.kinds.values():
            kept.update({reason: count for reason, count in kind["items_not_asked"].items() if reason in WITHOUT_INPUT_REASONS})

        def decided() -> Iterator[Mapping[str, Any]]:
            for number, row in enumerate(rows):
                if (case := self.cases.get(number)) is not None:
                    row = self._proved(self._decided(number, case, row, library))
                    states[case.kind][row["state"]] += 1
                states[""][row["state"]] += 1
                yield row

        questions = sorted(self.questions.values(), key=self._place)
        _publish(self._beside("judgments.jsonl"), map(self._record, questions))
        self._write_rows(decided())
        summary = {
            "schema": SUMMARY, "enabled": self.settings.enabled, "items": len(self.items),
            "items_without_a_function": len(self.cases), "estimate": self.estimate,
            "states": {state: states[""][state] for state in self.states},
            "kept_in_by_reason": dict(sorted((kept + self.unproved).items())),
            "no_place": dict(sorted(Counter(found["no_place"]["reason"] for found in map(self._no_place, self.cases)
                                            if found).items())),
            "kinds": {kind: {**self.kinds.get(kind, {}), "states": dict(sorted(states[kind].items()))} for kind in KINDS},
            **self._answered(), "seconds": round(time.monotonic() - started, 1)}
        _publish(self._beside("summary.json"), [summary], indent=2)
        return summary

    def _decided(self, number: int, case: _Case, row: Mapping[str, Any],
                 library: Mapping[str, Sequence[Mapping[str, Any]]]) -> dict[str, Any]:
        question = self.by_subject.get(_subject(number, case))
        effect = question.effect if question is not None else None
        outside: dict[str, Any] = {"kind": case.kind}
        state, basis, reasons = row["state"], row["basis"], row["reasons"]
        if case.moved is not None:
            state, basis, reasons = "reachable", MOVABLE, []
            outside["reference"] = {"path": self.items[number]["path"], **case.moved._asdict()}
        elif effect == YES:
            state, basis, reasons = "model_judged", "model_judged", []
        elif effect == NO:
            state, basis, reasons = "set_aside_by_model", None, ["ruled_out_by_model"]
        elif question is not None and question.status in WITHOUT_INPUT_REASONS:
            reasons = [question.status, *reasons]
        # The library check's result would be used here. Its first run had false calls and wrong versions, so it is only noted.
        if noted := [found for cve in sorted(_cves(self.items[number])) for found in library.get(cve, ())]:
            outside["library_check"] = noted
        return {**row, "decision": "set_aside" if state == "set_aside_by_model" else "goes_on",
                "state": state, "basis": basis, "reasons": reasons,
                "judgments": [question.id] if question is not None and effect else row["judgments"],
                "open": [{"question": question.id, "status": question.status, **self._no_place(number)}]
                if question is not None and question.status else row["open"],
                **(self._proof([question]) if question is not None and effect == NO else {}), "outside": outside}

    def _no_place(self, number: int) -> dict[str, Any]:
        found = self.items[number].get("no_place")
        return {"no_place": found} if found and not self.items[number].get("path") else {}

    def _record(self, question: _Question) -> dict[str, Any]:
        return {"schema": JUDGMENT, "id": question.id, "kind": question.kind, "level": question.level,
                "items": question.items, "effect": question.effect or "none", "status": question.status, "functions": [],
                "asked_about": sorted({str(self.items[subject[0]]["item"]) for subject in question.subjects}),
                **self._asked(question)}


def _subject(number: int, case: _Case) -> Subject:
    return number, case.kind, ()


def _rows(decisions: Path) -> Iterator[dict[str, Any]]:
    with decisions.open(encoding="utf-8") as stream:
        yield from map(json.loads, stream)


def _has_no_function(row: Mapping[str, Any], path: str) -> bool:
    """Whether the program's calls can't say anything about the issue, because its place isn't in a function they know.

    What the export of a C or C++ file left out is not for this step: the file has functions, and their calls are missing.
    For another language that is no failure, but all there will ever be.
    """
    builds = row["answer"]["builds"]
    if row["state"] != "unknown" or not builds or any(build["function"] for build in builds):
        return False
    reasons = {reason for build in builds for reason in build["reasons"]}
    if path and PurePosixPath(path).suffix.casefold() not in C_FAMILY:
        reasons.discard("callers_not_recorded")
    return reasons <= NO_FUNCTION


def _cves(item: Mapping[str, Any]) -> set[str]:
    """The names of the vulnerability an issue is about."""
    advisories = (item.get("advisory") or {}).get("advisories") or ()
    names = {item.get("rule"), *(advisory.get("advisory_id") for advisory in advisories),
             *(cve for advisory in advisories for cve in advisory.get("cve_ids") or ())}
    return {str(name).upper() for name in names if name}


def _by_cve(library: Iterable[Mapping[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    found: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in library:
        if row.get("cve_id"):
            found[str(row["cve_id"]).upper()].append({name: row.get(name) for name in LIBRARY_FIELDS})
    return found


__all__ = ["judge_outside_code", "load_outside_code_guidance"]
