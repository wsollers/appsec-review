"""The page that shows each supplied finding with its Lean decision and everything the decision rests on.

It is written for someone who looks at a run afterwards and wants to know how good its decisions were.
``decision_page`` fails unless every finding has exactly one entry.
"""
from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from functools import partial

from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.identity import Cost, DocumentRef, SourceLocation
from appsec_review.lean.determination.inventory import CodeLines
from appsec_review.lean.determination.result import NamedValue, NativeReproduction, RecordedCalls
from appsec_review.lean.determination.reuse import UNFINISHED
from appsec_review.lean.determination.run_record import JobState
from appsec_review.lean.determination.source_lists import rules_out_yes
from appsec_review.lean.determination.statement_check import StatementCheck, map_problem, start_problem
from appsec_review.lean.determination.vocabulary import (
    AssumptionKind,
    AssumptionSupport,
    CheckAnswer,
    CheckSubject,
    CorrespondenceLevel,
    DecisionBasis,
    ModelErrorKind,
    Outcome,
    ReproductionLevel,
    RunEnding,
    StandingAssumption,
    UndecidedReason,
)

from ..linked_page import (
    Anchor,
    Block,
    Bullets,
    Code,
    Details,
    Heading,
    Line,
    Link,
    Listing,
    Notice,
    Para,
    Span,
    Strong,
    Table,
)
from ._common import fmt_dur, fmt_int, fmt_ms
from .lean_determination import (
    CheckAnswerRow,
    FindingDecision,
    Ground,
    LeanDecisions,
    LeanReportError,
    LibraryCopy,
    Reliance,
    outcome_word,
    reason_text,
    words,
)
from .lean_determination_times import JobTime
from .library_advisories import LibraryAdvisories, LookupAnswer, LookupState

TITLE = "Lean decisions about the supplied findings"
# A longer list of findings starts folded.
_OPEN_ROWS = 12
_RANGES = 10
_LONG_TEXT = 800
_NAMED_PROGRAMS = 3
BUILD_FILES = "build-files"
JOB_TIMES = "job-times"


@dataclass(frozen=True, slots=True)
class Places:
    """Where the records lie, as paths from the page's folder.

    Records outside the run folder have no path here, and the page then names them without a link.
    """

    run: str | None
    rounds: Mapping[str, str]

    def document(self, contract_id: str | None, ref: DocumentRef, text: str) -> Span:
        return self._link(contract_id, f"documents/{ref.sha256}.json", text)

    def source(self, contract_id: str | None, sha256: str, text: str) -> Span:
        return self._link(contract_id, f"sources/{sha256}", text)

    def _link(self, contract_id: str | None, name: str, text: str) -> Span:
        folder = self.run if contract_id is None else self.rounds.get(contract_id)
        return text if folder is None else Link(text, f"{folder}/{name}")


Answers = Mapping[LibraryCopy, LookupAnswer]


def decision_page(decisions: LeanDecisions, places: Places, advisories: LibraryAdvisories | None = None,
                  times: Mapping[str, JobTime] | None = None) -> tuple[Block, ...]:
    """The whole page. Raises ``LeanReportError`` unless each finding has exactly one entry on it.

    ``advisories`` only add what is known about the libraries that the decisions rely on. ``times`` has the
    jobs in the order in which the page lists them.
    """
    lookup = advisories or LibraryAdvisories(None, None)
    answers = {copy: lookup.about(copy) for copy in decisions.libraries}
    sections: tuple[Callable[[LeanDecisions, Places], Iterable[Block]], ...] = (
        _head, _meaning, partial(_summary, times=times), _breakdown, _reasons, partial(_refuted, answers=answers), _confirmed, _undecided,
        _removed, partial(_libraries, answers=answers), _left_out, _ending)
    page = tuple(block for section in sections for block in section(decisions, places))
    shown = Counter(name for name in _anchors(page) if name.startswith("f-"))
    if wrong := sorted(row.claim.claim_id for row in decisions.findings if shown[row.anchor] != 1):
        raise LeanReportError(f"{len(wrong)} findings do not have exactly one entry, the first is {wrong[0]}")
    if shown.total() != len(decisions.findings):
        raise LeanReportError(f"the page has {shown.total()} entries for {len(decisions.findings)} findings")
    return page


def _anchors(blocks: Iterable[Block]) -> Iterator[str]:
    for block in blocks:
        if isinstance(block, Heading):
            yield from (block.anchor,) if block.anchor else ()
            yield from _line_anchors(block.line)
        elif isinstance(block, Para):
            yield from _line_anchors(block.line)
        elif isinstance(block, Bullets | Notice):
            yield from (name for line in block.lines for name in _line_anchors(line))
        elif isinstance(block, Table):
            yield from (name for row in block.rows for cell in row for name in _line_anchors(cell))
        elif isinstance(block, Details):
            yield from _anchors(block.blocks)


def _line_anchors(line: Line) -> Iterator[str]:
    if isinstance(line, Anchor):
        yield line.name
    elif isinstance(line, Sequence) and not isinstance(line, str):
        yield from (span.name for span in line if isinstance(span, Anchor))


# --- Words ----------------------------------------------------------------------------------------

def many(count: int, one: str, more: str | None = None) -> str:
    return f"{fmt_int(count)} {one if count == 1 else more or one + 's'}"


def codes(names: Iterable[str]) -> list[Span]:
    out: list[Span] = []
    for name in names:
        out.extend((", ", Code(name)) if out else (Code(name),))
    return out or ["none"]


def duration(milliseconds: int) -> str:
    return fmt_ms(milliseconds) if milliseconds < 60_000 else fmt_dur(milliseconds / 1000)


def _price(cost: Cost) -> str:
    return "unknown" if cost.cost_microusd is None else f"${cost.cost_microusd / 1_000_000:,.2f}"


_COST_HEAD = ("Work time", "Container time", "Model calls", "Tokens in", "Tokens out", "Model price")


def _cost_cells(cost: Cost) -> tuple[Line, ...]:
    return (duration(cost.wall_ms), duration(cost.container_ms), fmt_int(cost.model_calls), fmt_int(cost.input_tokens),
            fmt_int(cost.output_tokens), _price(cost))


def place(places: Sequence[SourceLocation]) -> list[Span]:
    if not places:
        return ["no place in the code"]
    first = places[0]
    lines = "" if first.start_line is None else f":{first.start_line}" + (
        f"-{first.end_line}" if first.end_line not in (None, first.start_line) else "")
    out: list[Span] = [Code(f"{first.path}{lines}")]
    if first.function:
        out += [" in ", Code(first.function)]
    if more := len(places) - 1:
        out.append(f" and {many(more, 'more place')}")
    return out


def _facts_of(claim: Claim) -> list[Span]:
    """Where a finding comes from and what it is about, in one line."""
    out: list[Span] = [Code(claim.claim_id), " from ", Code(claim.source_id)]
    if claim.source_finding_id != claim.claim_id:
        out += [" as ", Code(claim.source_finding_id)]
    if claim.cwe:
        out.append(f", {claim.cwe}")
    return [*out, ", ", *place(claim.locations)]


def _values(rows: Iterable[NamedValue]) -> list[Span]:
    out: list[Span] = []
    for row in rows:
        out += [*([", "] if out else []), Code(f"{row.name} = {row.value}")]
    return out or ["none"]


# --- Top of the page ------------------------------------------------------------------------------

def _head(decisions: LeanDecisions, places: Places) -> Iterator[Block]:
    record = decisions.record
    yield Heading(1, TITLE)
    yield Para(("Target ", Code(record.target), ", snapshot ", Code(record.snapshot.snapshot_id), ", run ",
                Code(record.run_id), "."))
    if not record.complete:
        yield Notice("This run is incomplete", tuple(_why_incomplete(decisions)))


def _no_ending(job: JobState) -> str:
    """For a job that left no status. Gaps show that it ran. Without them it may as well be switched off."""
    return "did not finish" if job.gaps else "did not run or did not finish"


def _why_incomplete(decisions: LeanDecisions) -> Iterator[Line]:
    record = decisions.record
    yield from decisions.missing_files
    for job in record.jobs:
        if job.finished:
            continue
        gaps = many(sum(row.count for row in job.gaps), "gap")
        if job.status is None:
            yield (Code(job.job_id), f" {_no_ending(job)}" + (f" and left {gaps}." if job.gaps else "."))
        else:
            yield (Code(job.job_id), f" ended as {words(job.status)}" + (f" with {gaps}." if job.gaps else "."))
    for row in record.without_round:
        yield ("No saved round for contract ", Code(row.contract.id), f": {row.explanation}")
    counts = Counter(row.result.undecided_reason for row in decisions.findings)
    for reason in UNFINISHED:
        if counts[reason]:
            yield (many(counts[reason], "finding"), " undecided for the reason ",
                   Link(reason_text(reason).label, f"#{_reason_anchor(reason)}"), ".")
    yield "What is missing here says nothing about whether a finding is real."


def _meaning(decisions: LeanDecisions, places: Places) -> Iterator[Block]:
    yield Heading(2, "What the results mean")
    yield Bullets((
        (Strong("Confirmed"), ": the failure was reproduced by running the compiled code from an entry of the "
         "component or as the whole program."),
        (Strong("Refuted"), ": Lean checked a proof that the claimed failure cannot happen. The proof is about a "
         "model generated from the compiled code, and it holds only under the assumptions listed with it."),
        (Strong("Undecided"), ": neither was shown. That does not make the finding less likely to be real."),
        (Strong("Code removed"), ": the code that the finding names is gone. It does not say that the finding was "
         "wrong."),
    ))
    yield Para("All of this was decided automatically, and no person checked it. Where the page says that something "
               "was judged, an agent read the source and gave an answer, and nothing proved it.")
    yield Para("Results of the bounded model checkers CBMC and ESBMC are in the detailed finding report. They are "
               "context for a reader and were not used for any decision here.")


def _summary(decisions: LeanDecisions, places: Places, times: Mapping[str, JobTime] | None) -> Iterator[Block]:
    counts, refuted = decisions.outcomes, decisions.refutations
    left_out = len(decisions.claims.excluded)
    input_left_out = sum(bool(row.result.ruled_out_inputs) for row in decisions.findings)
    yield Heading(2, "Summary")
    rows: list[tuple[Line, ...]] = [
        ("Records read from the sources", fmt_int(len(decisions.findings) + left_out)),
        (Link("Left out because they are not a finding to decide", "#left-out") if left_out
         else "Left out because they are not a finding to decide", fmt_int(left_out)),
        (Strong("Findings"), fmt_int(len(decisions.findings))),
        ("Of these, from a scan that may have been made of another version of the source",
         fmt_int(sum(row.source_unconfirmed for row in decisions.findings))),
        (Link("Confirmed", "#confirmed"), fmt_int(counts[Outcome.CONFIRMED])),
        (Link("Refuted", "#refuted"), fmt_int(refuted.refuted)),
        ("Of these, resting on no assumption that was only judged", fmt_int(refuted.refuted - refuted.judged)),
        ("Of these, resting on at least one that was only judged", fmt_int(refuted.judged)),
        ("Of these, only because the reported input never arrives, as an agent judged", fmt_int(input_left_out)),
        ("Of these, for the analysed build only and not for the deployed program", fmt_int(refuted.not_carried_over)),
        ("Of these, where the code may still stop the program or throw", fmt_int(refuted.remaining_effects)),
        ("Of these, taking for granted that no memory error happened earlier", fmt_int(refuted.standing_assumptions)),
        (Link("Undecided", "#undecided"), fmt_int(counts[Outcome.UNDECIDED])),
        (Link("Code removed", "#code-removed"), fmt_int(counts[Outcome.CODE_REMOVED])),
    ]
    yield Table(("", "Count"), tuple(rows))
    if input_left_out or refuted.not_carried_over or refuted.remaining_effects or refuted.standing_assumptions:
        yield Para("A refuted finding can be in several of the lines that begin with \"Of these\".")
    yield from _build_files(decisions, places)
    yield from _job_times(decisions, times)
    yield Heading(3, "Cost of the run")
    yield Table(_COST_HEAD, (_cost_cells(decisions.record.cost),))
    yield Para(("Work time counts only questions, proofs and container runs, and adds up those that ran at the same "
                "time. The ", Link("time from start to end", f"#{JOB_TIMES}"), " also has everything else that the jobs "
                "did or waited for. An unknown price is not zero."))


def _job_times(decisions: LeanDecisions, times: Mapping[str, JobTime] | None) -> Iterator[Block]:
    yield Heading(3, "Time from start to end", JOB_TIMES)
    if times is None:
        yield Para("Unknown, because this run has no log that can be read.")
        return
    skipped = {job.job_id for job in decisions.record.jobs
               if job.status is None and not job.gaps and not times[job.job_id].attempts}
    total = sum(times.values(), JobTime())
    incomplete = total.without_end or any(not row.attempts for name, row in times.items() if name not in skipped)
    yield Table(("Job", "Attempts", "Time from start to end"), (
        *((Code(name), *(("none", "did not start in this run") if name in skipped else _start_to_end(row)))
          for name, row in times.items()),
        (Strong("Sum"), fmt_int(total.attempts), _at_least(total) if incomplete else duration(total.milliseconds))))
    yield Para("The time of a job is that of all its attempts together. Jobs can run at the same time, and there can be "
               "pauses between them, so the sum is not how long the run took.")


def _start_to_end(time: JobTime) -> tuple[str, str]:
    if not time.attempts:
        return "unknown", ("unknown: this run's log does not show the job starting, so its result may come from an "
                           "earlier run")
    if time.without_end:
        return fmt_int(time.attempts), (f"{_at_least(time)}: the log does not show the end of "
                                        f"{many(time.without_end, 'attempt')}")
    return fmt_int(time.attempts), duration(time.milliseconds)


def _at_least(time: JobTime) -> str:
    return f"at least {duration(time.milliseconds)}" if time.milliseconds else "unknown"


def _breakdown(decisions: LeanDecisions, places: Places) -> Iterator[Block]:
    head = ("Findings", *map(outcome_word, Outcome))

    def cells(rows: Iterable[FindingDecision]) -> tuple[Line, ...]:
        counts = Counter(row.result.outcome for row in rows)
        return (fmt_int(counts.total()), *(fmt_int(counts[outcome]) for outcome in Outcome))

    by_source: dict[str, list[FindingDecision]] = {row.source_id: [] for row in decisions.claims.sources}
    by_contract: dict[str | None, list[FindingDecision]] = {row.contract.id: [] for row in decisions.record.rounds}
    by_contract[None] = []
    for finding in decisions.findings:
        by_source.setdefault(finding.claim.source_id, []).append(finding)
        by_contract[finding.contract_id].append(finding)
    yield Heading(3, "By source")
    yield Table(("Source", *head), tuple((Code(name), *cells(rows)) for name, rows in by_source.items()))
    yield Heading(3, "By component")
    costs = {row.contract.id: row.cost for row in decisions.record.rounds}
    yield Table(("Component", *head, "Work time", "Model price"), tuple(
        ((Code(name), f" {decisions.titles.get(name, '')}") if name is not None else "None, or no round was saved",
         *cells(rows), duration(cost.wall_ms), _price(cost))
        for name, rows in by_contract.items()
        for cost in (costs[name] if name is not None else decisions.uncovered_cost,)))


def _build_files(decisions: LeanDecisions, places: Places) -> Iterator[Block]:
    """How much of each build could be read. Older records don't have the numbers, and then nothing is said."""
    builds = decisions.record.builds
    if not builds:
        return
    yield Heading(3, "Files that could be read", BUILD_FILES)
    yield Table(("Build profile", "Files", "Did not compile"), tuple(
        (Code(row.build_profile), fmt_int(row.files),
         places.document(None, decisions.inventories[row.build_profile], fmt_int(row.unread_files))
         if row.unread_files else "0") for row in builds))
    if any(row.unread_files for row in builds):
        yield Para(("No finding of a build can be refuted while one of its files is missing. The code in that file could "
                    "call the same functions or change the same memory. The linked record names the files and the "
                    "errors under ", Code("incomplete_units"), "."))


def _reason_anchor(reason: UndecidedReason) -> str:
    return f"why-{reason.value}"


def _reasons(decisions: LeanDecisions, places: Places) -> Iterator[Block]:
    if not decisions.reasons:
        return
    yield Heading(2, "Why findings are undecided")
    yield Table(("Reason", "Findings", "What it means"), tuple(
        ((Link(text.label, f"#{_reason_anchor(reason)}"), " (", Code(reason.value), ")"), fmt_int(count), text.meaning)
        for reason, count in decisions.reasons for text in (reason_text(reason),)))
    if missing := sum(row.unread_files for row in decisions.record.builds):
        yield Para((Link(many(missing, "file"), f"#{BUILD_FILES}"), " did not compile. No finding of the same build can "
                    "be refuted, whatever reason is given here."))


# --- One finding ----------------------------------------------------------------------------------

def _source_lines(row: FindingDecision) -> Iterator[Line]:
    if row.source_unconfirmed:
        yield (Strong("Source version not confirmed: "), "the scan does not say which version of the source it was made "
               "of, and nothing in it showed that it was this one. In another version, its line may have been other code.")


def _entry(row: FindingDecision) -> Iterator[Block]:
    yield Heading(3, row.claim.title, row.anchor)
    yield Para(_facts_of(row.claim))
    says = row.claim.statement or (row.claim.history.signal if row.claim.history else None)
    if says and len(says) > _LONG_TEXT:
        yield Details("What the finding says", (Listing(says),))
    elif says:
        yield Para((Strong("Finding: "), says))
    yield Para((Strong("Decision: "), row.result.explanation))
    yield from map(Para, _source_lines(row))


def _reading(row: FindingDecision, title: str) -> Iterator[Block]:
    """The fixed statement in words. Its first part says what it claims, and is always shown."""
    if row.proposition is None:
        return
    parts: list[tuple[str, list[Line]]] = []
    for line in row.proposition.reading:
        if line.startswith("- ") and parts:
            parts[-1][1].append(line[2:])
        else:
            parts.append((line if parts else title, []))
    blocks = [(Para(Strong(name)), *((Bullets(tuple(lines)),) if lines else ())) for name, lines in parts]
    yield from blocks[0] if blocks else ()
    if len(blocks) > 1:
        yield Details("The rest of the statement in words", tuple(block for part in blocks[1:] for block in part))


def _refuted(decisions: LeanDecisions, places: Places, *, answers: Answers) -> Iterator[Block]:
    rows = decisions.with_outcome(Outcome.REFUTED)
    yield Heading(2, f"Refuted ({fmt_int(len(rows))})", "refuted")
    if not rows:
        yield Para("No finding was refuted.")
    for row in rows:
        yield from _entry(row)
        if row.limits:
            yield Notice("Limits", row.limits)
        yield from _reading(row, "What was proved:")
        yield from _left_out_input(row, places)
        yield Para(Strong("What it rests on"))
        yield Bullets((*_rests_on(row, answers), *_taken_for_granted(row, decisions)))
        yield from _assumptions(row, places)
        yield from _checks(row, places)
        yield from _facts(row, places)
        yield from _evidence(row, places)


def _left_out_input(row: FindingDecision, places: Places) -> Iterator[Block]:
    if not (found := row.result.ruled_out_inputs):
        return
    texts = {item.use.assumption_id: item.text for item in row.reliances if item.contract_id is None}
    yield Para((Strong("The reported input: "), "the code may well fail on it. The finding is refuted because an agent "
                "judged that this input never arrives. What leaves it out:"))
    yield Bullets(tuple(
        (Code(item.assumption_id), f": {text.statement if text else 'its text is not in the records of this run.'} "
         "Is this true? ", places.document(row.contract_id, item.assumption_check, "Yes"),
         ". Does the source show that the input never arrives? ",
         places.document(row.contract_id, item.input_check, "Yes"), ".")
        for item in found for text in (texts.get(item.assumption_id),)))


def _rests_on(row: FindingDecision, answers: Answers) -> Iterator[Line | Bullets]:
    """What a refutation takes for granted, the strongest support first."""
    proved = sum(fact.proof is not None for _, fact in row.facts)
    yield (Strong("Proved: "), "the statement itself" + (
        f", and {many(proved, 'proof')} that the target's own objects are as it needs them." if proved else "."))
    if row.unchanging:
        yield (Strong("Read from the compiled code by following every pointer, not proved: "),
               f"{many(len({member.key for _, member in row.unchanging}), 'function')} of the objects' classes that the "
               "contract does not mention cannot change what is proved about the objects. They are listed under the "
               "facts about objects. ", *_LIBRARY_RULES)
    if searched := row.resting_on(Ground.SEARCHED):
        yield (Strong("Confirmed by a search of every program and of what it links: "),
               f"{many(len(searched), 'assumption')}.")
        yield Bullets(tuple(map(_reliance_line, searched)))
    judged = [item for item in row.reliances if item.judged]
    yield (Strong("Judged by an agent and not proved: "), f"{many(len(judged), 'assumption')} about the target.")
    if judged:
        yield Bullets(tuple(map(_reliance_line, judged)))
    if described := [item for item in row.resting_on(Ground.DESCRIBED) if not item.judged]:
        yield (Strong("Functions of the target that are described and not modeled: "),
               f"{many(len(described), 'assumption')}.")
        yield Bullets(tuple(map(_reliance_line, described)))
    if library := row.resting_on(Ground.LIBRARY):
        yield (Strong("Libraries and third-party code, assumed to work as documented: "),
               f"{many(len(library), 'assumption')}. Known vulnerabilities in them would not change this decision.")
        counts = Counter(copy for item in library for copy in item.copies)
        yield Bullets(tuple(
            (Link(copy.title, f"#{_library_anchor(copy)}"), f": {many(count, 'assumption')}, known vulnerabilities: "
             f"{answers[copy].short}.") for copy, count in counts.most_common()))
    if other := row.resting_on(Ground.OTHER):
        yield (Strong("Other things outside the target's code, assumed: "),
               f"{many(len(other), 'assumption')} about the model, the compiler, the environment or callers that the "
               "build does not contain.")


def _taken_for_granted(row: FindingDecision, decisions: LeanDecisions) -> Iterator[Line | Bullets]:
    """What nobody checks, with the confirmed findings that a reader has to know about because of it."""
    if not (standing := row.result.standing_assumptions):
        return
    yield (Strong("Taken for granted by every decision that relies on a proof about an object, and checked by "
                  "nobody: "), " ".join(item.text for item in standing))
    if StandingAssumption.NO_EARLIER_MEMORY_ERROR not in standing:
        return
    lines: list[Line] = []
    same, unknown = decisions.memory_errors_beside(row)
    if same:
        programs = sorted(row.programs.intersection(name for other in same for name in other.programs))
        more = len(programs) - _NAMED_PROGRAMS
        lines.append((f"Confirmed memory {_errors(same)} in the same program (", *codes(programs[:_NAMED_PROGRAMS]),
                      f" and {fmt_int(more)} more" if more > 0 else "", "): ", *_by_kind(same),
                      ". Whether that can happen before the code of this finding runs was not examined. It does "
                      "not change the decision."))
    if unknown:
        lines.append((f"Confirmed memory {_errors(unknown)} where the records do not say whether it is the same "
                      "program: ", *_by_kind(unknown), "."))
    if lines:
        yield Bullets(tuple(lines))


def _errors(rows: Sequence[FindingDecision]) -> str:
    return "error" if len(rows) == 1 else "errors"


def _by_kind(rows: Iterable[FindingDecision]) -> list[Span]:
    """Links to findings, grouped by the memory error that each one confirmed."""
    kinds: dict[ModelErrorKind, list[FindingDecision]] = {}
    for row in rows:
        if row.memory_error:
            kinds.setdefault(row.memory_error, []).append(row)
    out: list[Span] = []
    for kind, found in kinds.items():
        out.append("; " if out else "")
        for row in found:
            out += [Link(row.claim.claim_id, f"#{row.anchor}"), ", "]
        out[-1] = f" ({words(kind)})"
    return out


def _reliance_line(item: Reliance) -> Line:
    out: list[Span] = [Code(item.use.assumption_id), ": "]
    out.append(item.text.statement if item.text else "its text is not in the records of this run.")
    if item.text and item.text.kind is AssumptionKind.CALLER_OBLIGATION and item.ground is Ground.OTHER:
        out.append(" The analysed build has no such caller.")
    if item.text and item.text.ends_by_exception:
        out.append(" Calls that throw are left out, because an exception that nothing catches ends the program.")
    if item.ground is Ground.SEARCHED and item.use.support is not AssumptionSupport.SEARCHED:
        out.append(" The search of the programs did not confirm this.")
    if item.use.third_party:
        out.append(" Only third-party code does this, and it is assumed to work as documented: "
                   if item.use.support is AssumptionSupport.SEARCHED else " Third-party code does this too: ")
        for row in item.use.third_party:
            out += [f"{row.title} (", *codes(row.names), "), "]
        out[-1] = ")."
    if item.use.calls is not None:
        out.append(" " + _calls_line(item.use.calls))
        if item.use.calls.unchecked:
            out += [" None of these calls could contradict ", *codes(item.use.calls.unchecked), "."]
        elif item.use.calls.checked and item.use.calls.unchecked is None:
            out.append(" Not recorded: which of its clauses these calls could not contradict.")
    if item.use.untried:
        out.append(f" Not seen in the comparisons: {'; '.join(item.use.untried)}.")
    if item.callers:
        out += [" Asked about these callers: ", *codes(item.callers), "."]
    if item.contract_id:
        out += [" From contract ", Code(item.contract_id), "."]
    return out


def _calls_line(calls: RecordedCalls) -> str:
    """What real calls said about a description of an outside function."""
    if calls.contradictions:
        return f"A real call contradicts it: {calls.contradictions[0]}."
    if calls.unsettled:
        return f"Not settled: {'; '.join(calls.unsettled)}."
    if calls.missing:
        return f"The records of real calls are missing for {many(calls.missing, 'compared function')}."
    if calls.checked:
        more = f", and {calls.undecided} could not be decided" if calls.undecided else ""
        return f"{many(calls.checked, 'recorded real call')} agreed with it{more}."
    return "No real call was checked against it" + (f": {calls.not_run[0]}." if calls.not_run else ".")


_GROUND_WORDS = {
    Ground.PROVED: "Proved", Ground.SEARCHED: "Searched for in the programs", Ground.JUDGED: "Judged by an agent", Ground.DESCRIBED: "Described function of the target",
    Ground.LIBRARY: "Library, assumed", Ground.OTHER: "Assumed, outside the target's code",
}


def _assumptions(row: FindingDecision, places: Places) -> Iterator[Block]:
    if not row.reliances:
        return
    table = []
    for item in sorted(row.reliances, key=lambda item: tuple(Ground).index(item.ground)):
        ground = _GROUND_WORDS[item.ground]
        if item.judged and item.ground is not Ground.JUDGED:
            ground += ", judged by an agent"
        if item.copies and item.ground is Ground.LIBRARY:
            ground += f": {', '.join(copy.title for copy in item.copies)}"
        if item.documented:
            ground += f". Described from the documentation of {item.documented}."
        who: Line = ""
        if item.text:
            who = words(item.text.guarantor) + (f": {item.text.guarantor_detail}" if item.text.guarantor_detail else "")
        table.append((ground, _reliance_line(item), who))
    yield Details(f"All {many(len(table), 'assumption')}", (
        Table(("Basis", "Assumption", "Who answers for it"), tuple(table)),))


_SUBJECTS: Mapping[CheckSubject, str] = {
    CheckSubject.LEAN_STATEMENT: "The Lean statement answers the finding",
    CheckSubject.ASSUMPTION: "The source supports the assumption",
    CheckSubject.ASSUMPTION_KIND: "The assumption is of the kind it says",
    CheckSubject.REPORTED_INPUT: "The source shows that the reported input never arrives because of",
    CheckSubject.HARNESS: "The test code answers the finding",
    CheckSubject.HARNESS_CONDITION: "The condition in the test code is justified",
    CheckSubject.INPUT_LIMITS: "The listed input limits are complete",
    CheckSubject.HARNESS_LIMITS: "The listed limits of the test code are complete",
    CheckSubject.HARNESS_SETUP: "The setup of the test code can happen",
    CheckSubject.OUTSIDE_ANSWER: "The outside function can give this answer",
    CheckSubject.FAILURE_CLASS: "A second agent reads failures in the words of the",
}


def _answer(answer: CheckAnswer | None) -> str:
    return "not asked" if answer is None else words(answer)


def _why_not_counted(record: StatementCheck) -> str:
    if rules_out_yes(record.lists):
        return "source that decides this was not shown to it"
    return ("it also said that a direct caller hands on something this depends on"
            if record.passes_on is CheckAnswer.YES else
            "it did not rule out that a direct caller hands on something this depends on")


def _reason(item: CheckAnswerRow) -> str:
    """Why the checking agent answered this, and which source it did not get to see."""
    if item.record is None:
        return "" if item.use.record is None else "Its record is not in this run."
    said = "" if item.record.said is None else (
        f"It said {words(item.record.said)}, which does not count, because {_why_not_counted(item.record)}.")
    missing = "; ".join(row.words for row in item.use.missing)
    return " ".join(filter(None, (item.record.reason, said, missing and f"Not shown to it: {missing}.")))


def _checks(row: FindingDecision, places: Places, *, only_open: bool = False) -> Iterator[Block]:
    """What the checking agent answered. ``only_open`` leaves out what it agreed with."""
    checks = [item for item in row.checks if not only_open or item.use.answer is not CheckAnswer.YES]
    if not checks:
        return
    table: list[tuple[Line, ...]] = []
    for item in checks:
        subject: list[Span] = [_SUBJECTS.get(item.use.subject) or words(item.use.subject), ": ", Code(item.use.subject_id)]
        if item.record is None:
            table.append((subject, _answer(item.use.answer), _reason(item), ""))
            continue
        author, checker = item.record.author, item.record.checker
        agents = f"written by {author.model or author.name}, checked by {checker.model or checker.name}"
        if item.record.same_model:
            agents += " (the same model)"
        where = item.contract_id or row.contract_id
        table.append((subject, places.document(where, item.record.ref, _answer(item.use.answer)), _reason(item), agents))
    title = "Answers of the checking agent" + (" other than yes" if only_open else "")
    yield Details(f"{title} ({len(table)})", (Table(("Question", "Answer", "Its reason", "Agents"), tuple(table)),))


_LIBRARY_RULES: Line = (Strong("Assumed: "), "functions outside the build change only what a hand-written rule for "
                        "each of them says. A function without a rule counts as able to change everything it can reach.")


def _facts(row: FindingDecision, places: Places) -> Iterator[Block]:
    if not row.facts:
        return
    table: list[tuple[Line, ...]] = []
    for contract_id, fact in row.facts:
        function = row.function_name(fact.function_id) if fact.function_id else "the fact as a whole"
        proof: Line = (places.document(contract_id or row.contract_id, fact.proof, "proved") if fact.proof
                       else fact.problem or "not proved")
        table.append((Code(fact.fact), Code(function), proof, Code(contract_id) if contract_id else "this one"))
    left_out = tuple((Code(member.fact), Code(member.name), "the hand-written library rules",
                      Code(contract_id) if contract_id else "this one") for contract_id, member in row.unchanging)
    yield Details(f"Facts about objects ({len(table)})", (
        Table(("Fact", "Kept by", "Result", "Contract"), tuple(table)),
        *((Para((Strong("Not mentioned in the contract, and no proof needed: "), "in the contract's programs these "
                 "functions cannot change the object. ", *_LIBRARY_RULES)),
           Table(("Fact", "Function", "Assumed for this", "Contract"), left_out)) if left_out else ())))


_BASIS = {
    DecisionBasis.FRESH: "decided for the first time in this run",
    DecisionBasis.RECHECKED: "decided before, and the same proof was checked again on this code",
    DecisionBasis.REDONE: "decided before, and worked out again on this code",
    DecisionBasis.CARRIED_OVER: "taken over from an earlier run, because nothing it rests on changed",
    DecisionBasis.WITHDRAWN: "an earlier decision was withdrawn",
}
_LEVELS = {
    ReproductionLevel.FUNCTION_HARNESS: "by calling a function directly",
    ReproductionLevel.COMPONENT_ENTRY: "from an entry function of the component",
    ReproductionLevel.PROGRAM: "in the target's own program",
}
_ENDINGS = {
    RunEnding.NEVER_ENDS: "the call does not end",
    RunEnding.ABORTS: "it stops the program",
    RunEnding.THROWS: "an exception leaves the function",
}


def _evidence(row: FindingDecision, places: Places) -> Iterator[Block]:
    result, lines = row.result, list[Line]()
    if result.proof:
        parts = result.proof.modules
        sources = (places.source(row.contract_id, part.sha256, "proof source" if len(parts) == 1
                                 else f"proof module {part.module}") for part in parts)
        lines.append(("Theorem ", Code(result.proof.theorem), *(span for source in sources for span in (", ", source)),
                      ", axioms: ", *codes(result.proof.axioms), "."))
    if result.correspondence:
        weakest = min(result.correspondence, key=lambda item: item.level.rank)
        lines.append(f"The model was compared with the compiled code for {many(len(result.correspondence), 'function')}. "
                     f"Weakest level: {words(weakest.level)}.")
    if result.claimed_lines:
        if result.claimed_lines.partly_reached:
            lines.append(("Test inputs ran only a part of the claimed code at ",
                          *_line_ranges(result.claimed_lines.partly_reached), "."))
        if result.claimed_lines.no_code:
            lines.append(("The comparison recorded no code at ", *_line_ranges(result.claimed_lines.no_code),
                          ". There is none, or it only runs while an exception passes through."))
    if result.satisfiability:
        lines.append(("Input that meets all assumptions" + (" and reaches the claimed situation" if
                      result.satisfiability.exercised else ""), ": ", *_values(result.satisfiability.inputs), "."))
    if result.sensitivity:
        shown = result.sensitivity
        lines.append(f"The same statement {'fails' if shown.statement_fails else 'does not fail'} on a variant with the "
                     f"claimed failure ({words(shown.variant)}): {shown.description}")
    if result.other_versions:
        lines.append(("Also covers these compiled versions: ",
                      *codes(row.function_name(item.function_id) for item in result.other_versions), "."))
    if result.build:
        project = result.build.project
        lines.append(("Build ", Code(result.build.build_profile), *(
            (" of the project in ", Code(project) if project != "." else "the top folder") if project else ()), "."))
        lines.extend(("The deployed program differs", " in a way that matters here" if item.difference_id in
                      result.build.rests_on else "", f": {item.deployed} (analysed: {item.analysed})")
                     for item in result.build.differences)
    lines.append(f"How it was reached: {_BASIS.get(result.basis) or words(result.basis)}"
                 + (f". {result.basis_reason}" if result.basis_reason else "."))
    lines.append((places.document(row.contract_id, result.ref, "Decision record"),
                  *((", ", places.document(row.contract_id, result.proposition, "fixed statement"))
                    if result.proposition else ()), "."))
    yield Details("Evidence and records", (Bullets(tuple(lines)),))
    if result.outcome is Outcome.REFUTED and (left := tuple(_not_run(row))):
        yield Details("Code that the comparison did not run", (
            Para("A mistake in the model of this code would not have been noticed. Every claimed line with code ran at least in part."), Bullets(left)))
    if row.proposition:
        yield Details("The statement in Lean", (Listing(row.proposition.statement.source),))


def _line_ranges(rows: Sequence[CodeLines]) -> list[Span]:
    shown = codes(f"{row.source_path}:{row.start_line}" + (f"-{row.end_line}" if row.end_line > row.start_line else "")
                  for row in rows[:_RANGES])
    return [*shown, f" and {many(len(rows) - _RANGES, 'more place')}"] if len(rows) > _RANGES else shown


def _not_run(row: FindingDecision) -> Iterator[Line]:
    """For each function that a decision rests on, the code that no agreed input of its comparison ran."""
    unknown = []
    for item in row.result.correspondence:
        if item.level is CorrespondenceLevel.PROVEN:
            continue
        if item.lines is None:
            unknown.append(row.function_name(item.function_id))
            continue
        parts = [part for part in (
            ["never run: ", *_line_ranges(item.lines.not_reached)] if item.lines.not_reached else [],
            ["only partly run: ", *_line_ranges(item.lines.partly_reached)] if item.lines.partly_reached else [],
            ["recorded in an earlier version, now on unknown lines of ", *codes(item.lines.unplaced)]
            if item.lines.unplaced else [],
            ["it never returned"] if item.lines.returned == 0 else []) if part]
        if parts:
            yield (Code(row.function_name(item.function_id)), ": ",
                   *(span for at, part in enumerate(parts) for span in (("; ", *part) if at else part)), ".")
    if unknown:
        yield ("Nobody recorded which code ran: ", *codes(unknown), ".")


def _native_lines(row: FindingDecision) -> Iterator[Line]:
    """The failing input of a finding and what the compiled code did with it."""
    found = row.result.counterexample
    if found is None:
        return
    yield (Strong("Failing input: "), *_values(found.inputs))
    if found.model_error:
        yield f"In the model it leads to: {words(found.model_error)}."
    if found.ending:
        yield f"In the model {_ENDINGS.get(found.ending) or words(found.ending)}."
    native: NativeReproduction | None = found.native
    if native is None:
        yield "The compiled code was not run with it."
        return
    where = _LEVELS.get(native.level) or words(native.level)
    yield (("Reproduced " if native.reproduced else "Not reproduced ") + where + ", started at ",
           Code(native.started_at), f": {native.observation}")
    if native.setup:
        yield ("The test set these assumptions up itself: ", *codes(native.setup), ".")
    for answer in native.scripted:
        yield ("A stand-in answered for ", Code(answer.symbol), f": {answer.result}")
    if found.satisfies_limits is False:
        yield "The input breaks a limit that the callers are said to keep."
    for problem in (start_problem(native, row.contract), map_problem(native, row.contract)) if row.contract else ():
        if problem is not None:
            yield f"Not enough to confirm the finding: {problem}."


def _confirmed(decisions: LeanDecisions, places: Places) -> Iterator[Block]:
    rows = decisions.with_outcome(Outcome.CONFIRMED)
    yield Heading(2, f"Confirmed ({fmt_int(len(rows))})", "confirmed")
    if not rows:
        yield Para("No finding was confirmed.")
    for row in rows:
        yield from _entry(row)
        yield Bullets(tuple(_native_lines(row)))
        yield from _reading(row, "The statement that the failing input breaks:")
        yield from _assumptions(row, places)
        yield from _checks(row, places)
        yield from _evidence(row, places)


# --- Findings without an answer -------------------------------------------------------------------

def _undecided(decisions: LeanDecisions, places: Places) -> Iterator[Block]:
    rows = decisions.with_outcome(Outcome.UNDECIDED)
    yield Heading(2, f"Undecided ({fmt_int(len(rows))})", "undecided")
    if not rows:
        yield Para("No finding is undecided.")
    for reason, count in decisions.reasons:
        text = reason_text(reason)
        yield Heading(3, f"{text.label} ({fmt_int(count)})", _reason_anchor(reason))
        yield Para(text.meaning)
        groups: dict[str, list[FindingDecision]] = {}
        for row in rows:
            if row.result.undecided_reason is reason:
                groups.setdefault(row.result.explanation, []).append(row)
        # The same words for many findings are said once, the largest group first.
        for explanation, group in sorted(groups.items(), key=lambda item: -len(item[1])):
            yield Para(explanation)
            blocks = tuple(block for row in group for block in _open_entry(row, places))
            yield from (Details(many(len(group), "finding"), blocks),) if len(group) > _OPEN_ROWS else blocks


def _open_entry(row: FindingDecision, places: Places) -> Iterator[Block]:
    extra = [*_native_lines(row), *_source_lines(row)]
    if row.withdrawn:
        extra.append((Strong("Withdrawn: "), f"an earlier run had decided {outcome_word(row.withdrawn.outcome).lower()}. "
                      f"{row.result.basis_reason or ''}"))
    link = places.document(row.contract_id, row.result.ref, "record")
    yield Bullets(((Anchor(row.anchor), Strong(row.claim.title), ": ", *_facts_of(row.claim), " (", link, ")"), *extra))
    yield from _checks(row, places, only_open=True)
    if any(fact.proof is None for _, fact in row.facts):
        yield from _facts(row, places)


def _removed(decisions: LeanDecisions, places: Places) -> Iterator[Block]:
    rows = decisions.with_outcome(Outcome.CODE_REMOVED)
    yield Heading(2, f"Code removed ({fmt_int(len(rows))})", "code-removed")
    yield Para("The code these findings name is no longer in the target. That does not make them false positives: they "
               "may have been real, and the behaviour may live on in the callers or in the functions they call now."
               if rows else "No finding is about code that was removed.")
    for row in rows:
        yield from _entry(row)
        if gone := row.result.removal:
            yield Bullets((
                ("Removed: ", *codes(map(row.function_name, gone.functions))),
                ("Called before by: ", *codes(map(row.function_name, gone.former_callers))),
                ("New functions that those callers call: ", *codes(map(row.function_name, gone.successors))),
                (places.document(row.contract_id, row.result.ref, "Decision record"),)))


# --- Libraries ------------------------------------------------------------------------------------

def _library_anchor(copy: LibraryCopy) -> str:
    return "lib-" + hashlib.sha256(repr(copy).encode()).hexdigest()[:16]


_LOOKUP_ORDER = (LookupState.KNOWN, LookupState.UNKNOWN, LookupState.NONE_FOUND)


def _libraries(decisions: LeanDecisions, places: Places, *, answers: Answers) -> Iterator[Block]:
    counts = decisions.libraries
    if not counts:
        return
    yield Heading(2, f"Libraries and third-party code ({fmt_int(len(counts))})", "libraries")
    yield Para("The refutations assume that this code works as documented. The last column is what this run's dependency "
               "analysis knows about it. It compares a name and version with public advisories, so a match is a lead "
               "and not a proven fault. It changed no decision on this page.")
    rows = sorted(counts, key=lambda copy: (_LOOKUP_ORDER.index(answers[copy].state), -counts[copy], copy.title))
    yield Table(("Library", "Where it is", "Refuted findings that rest on it", "Known vulnerabilities"), tuple(
        ((Anchor(_library_anchor(copy)), Strong(copy.title)), _library_place(copy), fmt_int(counts[copy]),
         answers[copy].detail) for copy in rows))
    if any(copy.bundled for copy in counts) and any(copy.file for copy in counts):
        yield Para("The same library can be here twice: as the copy in the target's repository and as the file of the "
                   "build image that the analysed build links. The records do not say which rows are the same library.")


def _library_place(copy: LibraryCopy) -> Line:
    if copy.bundled:
        return ("Copy in the target's repository, ", Code(copy.bundled.path))
    if copy.file:
        return ("Build image, linked by the analysed build, ", Code(copy.file))
    return "Build image, compiled from headers" if copy.headers else "Not in the records"


# --- End of the page ------------------------------------------------------------------------------

def _left_out(decisions: LeanDecisions, places: Places) -> Iterator[Block]:
    rows = decisions.claims.excluded
    if rows:
        yield Heading(2, f"Left out when the findings were read ({fmt_int(len(rows))})", "left-out")
        yield Para("These records are not in the numbers of findings above.")
        table = Table(("Source", "Record", "Reason", "Detail"), tuple(
            (Code(row.source_id), Code(row.source_finding_id), words(row.reason), row.detail or "") for row in rows))
        yield Details(many(len(rows), "record"), (table,)) if len(rows) > _OPEN_ROWS else table
    if decisions.ended:
        yield Heading(2, f"No longer followed ({fmt_int(len(decisions.ended))})", "ended")
        yield Para("These findings of the run before have no decision in this one.")
        yield Table(("Finding", "Why", "Detail"), tuple(
            (Code(row.subject), words(row.ended) if row.ended else "", row.reason) for row in decisions.ended))


def _ending(decisions: LeanDecisions, places: Places) -> Iterator[Block]:
    yield Heading(2, "How the run ended", "run")
    rows: list[tuple[Line, ...]] = []
    for job in decisions.record.jobs:
        gaps = ", ".join(f"{words(row.code)} ({fmt_int(row.count)})" for row in job.gaps) or "none"
        rows.append((Code(job.job_id), words(job.status) if job.status else _no_ending(job), gaps,
                     duration(job.shared_cost.wall_ms), _price(job.shared_cost)))
    yield Table(("Job", "Ended as", "Gaps", "Shared work time", "Shared model price"), tuple(rows))
    yield Para("Shared work belongs to no single component. The price of the components above does not include it.")
    if decisions.record.previous_run:
        yield Para(("This run continues run ", Code(decisions.record.previous_run.id), "."))
    if places.run is not None:
        yield Para((Link("Run record", f"{places.run}/run.json"), "."))
