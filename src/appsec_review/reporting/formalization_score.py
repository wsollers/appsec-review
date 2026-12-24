"""Score answers about findings against private labels, by the rules in the evaluation plan.

The rules are in ``docs/processes/formalization-value-evaluation.md``, and those for the harder Smoke C++
cases in ``data/lean/evaluation/smoke-cpp-hard-rules.md``. This module applies them and adds none. Every method that is compared, the Lean pipeline included, is read from the same answers
format, so all of them are held to one standard:

* an answer without its required evidence counts as undecided and is listed as an evidence failure
* a refutation counts as correct only when the independent check said yes to the statement and to
  every assumption
* a confirmation counts only when the native failure started at an entry function or in the target's
  own program
* a check that was never made counts in whichever way makes the verdict being tested harder to reach

A real issue that was reported as refuted, or as removed while its code is still there, counts as
wrongly refuted whatever evidence came with it.

The output shows which findings are real. It is as private as the label files, so it is never written
inside the repository.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
import hashlib
import json
from math import comb
from pathlib import Path
from statistics import median
from typing import Any

from appsec_review.lean.determination.vocabulary import CheckAnswer, DecisionBasis
from appsec_review.reporting.formalization_answers import (
    CHECKER,
    CONFIRMED,
    NOT_TESTED,
    PIPELINE,
    READINGS,
    REFUTED,
    REFUTING_TOOLS,
    REMOVED,
    SAYS_NOT_REAL,
    SAYS_REAL,
    TOOLS,
    UNDECIDED,
    Answer,
    Answers,
    add_costs,
    agent_name,
    one_of,
    BundledLibrary,
    read_runs,
    require_schema,
    unique_by_finding,
)
from appsec_review.reporting.formalization_attempts import OTHER_PROJECTS_IMAGE

SCORE_SCHEMA = "appsec-review/formalization-score/1"
MANIFEST_SCHEMA = "appsec-review/formalization-scoring/1"
LABELS_SCHEMA = "appsec-review/formalization-labels/1"
SECOND_LABELS_SCHEMA = "appsec-review/formalization-second-labels/1"
PLANTED_SCHEMA = "appsec-review/formalization-planted/1"
REGISTRY_PATH = Path("data/lean/evaluation/registry.json")

REAL, NOT_REAL, CANNOT_TELL, NOT_APPLICABLE = "real", "not_real", "cannot_tell", "not_applicable"
COMBINED = "best_non_lean"
FIX_HISTORY, SMOKE, GITHUB, HARDER = "fix_history", "smoke", "github_default", "harder_cases"
# The lists behind each result. The first and the third are the plan's verdicts.
_SOURCES = {"value": FIX_HISTORY, "smoke_support": SMOKE, "added_over_github": GITHUB}
READING = "model_reading"
JUDGED = {"callers": (True, False), "threads": (False, True), "both": (True, True), "neither": (False, False)}
RESTS_ON: dict[str, Callable[[Answer], bool]] = {
    "judged_callers": lambda row: row.judged_callers,
    "described_effects": lambda row: bool(set(row.described) - set(row.stops_only)),
    "described_functions": lambda row: bool(row.described),
    "ruled_out_inputs": lambda row: row.callers_rule_out_input}
# What a planted wrong description of a function gets wrong.
DESCRIPTION_ERRORS = ("return_range", "bytes_written", "needed_input", "never_returns", "cannot_throw")
# What a planted answer of an outside function gets wrong.
OUTSIDE_ANSWER_ERRORS = (
    "impossible_result", "impossible_write", "result_and_bytes_differ", "impossible_end", "wrong_for_arguments")
# Why the pipeline would not count a yes of the checking agent.
NOT_COUNTED = ("source_missing", "direct_caller")
# How a caller passes an input that a planted false condition says no caller passes.
PASSED_BY = ("directly", "through_another_function", "on_a_rare_path", "through_a_callback", "from_another_program")
# Weakness types that can change memory outside an object or use a dead pointer. A read out of bounds changes nothing.
MEMORY_WEAKNESSES = frozenset(f"CWE-{number}" for number in (
    119, 120, 121, 122, 123, 124, 129, 131, 134, 415, 416, 672, 680, 763, 786, 787, 788, 805, 806, 823, 824, 825, 843))
_RIVALS = {COMBINED: "the best non-Lean check", READING: "a model reading the source",
           "existing_review": "the existing AI review"}
_TOOL_NAMES = {"cbmc": "CBMC", "esbmc": "ESBMC", "sanitizers": "sanitizers"}
CAUSES = ("wrong_statement_accepted", "false_assumption_accepted", "model_differs_from_code",
          "proof_check_failed", "label_wrong")

_REVIEW = {CONFIRMED: SAYS_REAL, REFUTED: SAYS_NOT_REAL, UNDECIDED: UNDECIDED}

NOT_ENOUGH = "Not enough evidence"
MIN_SCORED = 30
MIN_REMOVED = 5
MIN_REMOVED_SHARE = 0.25
MIN_LEAD = 5
MAX_P = 0.05
MIN_LEAD_REFUTED = 3
MIN_PLANTED = 20
MIN_TESTED = 12
MAX_WRONG_ACCEPTED = 0.25
MIN_CORRECT_ACCEPTED = 0.75
NO_VALUE_SHARE = 0.15
MIN_ALERTS = 20
ADDS_SHARE = 0.25
NO_ADDED_SHARE = 0.10


# -- statistics ------------------------------------------------------------------------------------------


def upper_bound(hits: int, total: int, alpha: float) -> float:
    """The largest rate at which seeing ``hits`` or fewer still has probability ``alpha``."""
    if total == 0 or hits >= total:
        return 1.0
    low, high = hits / total, 1.0
    for _ in range(60):
        rate = (low + high) / 2
        if sum(comb(total, i) * rate**i * (1 - rate) ** (total - i) for i in range(hits + 1)) > alpha:
            low = rate
        else:
            high = rate
    return high


def exact_interval(hits: int, total: int) -> tuple[float, float]:
    """The exact (Clopper-Pearson) two-sided 95% interval."""
    if total == 0:
        return 0.0, 1.0
    return 1 - upper_bound(total - hits, total, 0.025), upper_bound(hits, total, 0.025)


def mcnemar_p(ahead: int, behind: int) -> float:
    """One-sided exact p-value for ``ahead`` being this much larger than ``behind`` by chance."""
    pairs = ahead + behind
    return sum(comb(pairs, i) for i in range(ahead, pairs + 1)) / 2**pairs


# -- records ---------------------------------------------------------------------------------------------


# The first two label files use different words for a judgment call, and their hashes are published.
_CERTAINTY = ("certain", "judgment_call", "judgment")


@dataclass(frozen=True, slots=True)
class Label:
    """The private answer for one finding. ``affected`` says whether this round's change touches it.

    ``programs`` and ``memory`` come from the published list: the programs its places are in, and whether its
    weakness type is one of ``MEMORY_WEAKNESSES``.
    """

    finding_id: str
    label: str
    certain: bool
    in_scope: bool
    defect: str
    introduced: int
    affected: bool | None = None
    evidence_kind: str | None = None
    keyed: bool | None = None
    existing_review: str | None = None
    groups: tuple[str, ...] = ()
    programs: frozenset[str] = frozenset()
    memory: bool = False

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any], round_number: int) -> Label:
        result = cls(
            raw["finding_id"], one_of(raw["label"], (REAL, NOT_REAL, CANNOT_TELL, NOT_APPLICABLE), "label"),
            one_of(raw["certainty"], _CERTAINTY, "certainty") == "certain",
            one_of(raw["stratum"], ("in_scope", "out_of_scope"), "stratum") == "in_scope",
            raw.get("defect") or raw["key"], raw.get("introduced_in_round", round_number), raw.get("affected"),
            raw.get("evidence_kind"), bool(raw["answer_key_item"]) if "answer_key_item" in raw else None,
            raw.get("existing_review"), tuple(raw.get("groups", ())))
        if result.introduced < round_number and result.affected is None:
            raise ValueError(f"{result.finding_id} is an earlier finding, so its label must say whether the "
                             "change affects it")
        return result

    @property
    def scored(self) -> bool:
        return self.label in (REAL, NOT_REAL)


@dataclass(frozen=True, slots=True)
class Case:
    """One finding in one round, with every method's answer. ``before`` is the pipeline's last answer."""

    label: Label
    answers: Mapping[str, Answer]
    before: Answer | None = None


@dataclass(frozen=True, slots=True)
class FindingSet:
    list_id: str
    target: str
    source: str
    round: int
    cases: tuple[Case, ...]
    methods: Mapping[str, Answers] = field(default_factory=dict)


# -- one answer ------------------------------------------------------------------------------------------


def settle(answer: Answer | None, *, unasked: bool, first_try: bool = False) -> str:
    """The outcome that counts. ``unasked`` says whether a check that was never made counts as yes."""
    if answer is None or answer.problems or first_try and answer.attempt > 1:
        return UNDECIDED

    def yes(value: CheckAnswer | None) -> bool:
        return unasked if value is None else value is CheckAnswer.YES

    if answer.outcome == REFUTED:
        return REFUTED if yes(answer.statement) and yes(answer.assumptions) else UNDECIDED
    if answer.outcome == CONFIRMED:
        entered = answer.started_at == "program" or answer.started_at == "entry" and yes(answer.input_limits)
        return CONFIRMED if yes(answer.statement) and entered and yes(answer.setup) else UNDECIDED
    return answer.outcome


def was_tested(case: Case, method: str) -> bool:
    """Whether no tool behind the method lacks its harness because a session was blocked."""
    return all((row := case.answers.get(name)) is None or row.outcome != NOT_TESTED
               for name in (TOOLS if method == COMBINED else (method,)))


def outcome_of(case: Case, method: str, *, unasked: bool, first_try: bool = False) -> str:
    if not was_tested(case, method):
        return NOT_TESTED
    if method != COMBINED:
        return settle(case.answers.get(method), unasked=unasked, first_try=first_try)
    found = {tool: settle(case.answers.get(tool), unasked=unasked, first_try=first_try) for tool in TOOLS}
    if CONFIRMED in found.values():
        return CONFIRMED
    return REFUTED if any(found[tool] == REFUTED for tool in REFUTING_TOOLS) else UNDECIDED


def is_right(case: Case, method: str, *, unasked: bool, first_try: bool = False) -> bool:
    found = outcome_of(case, method, unasked=unasked, first_try=first_try)
    wanted = {REAL: (CONFIRMED, SAYS_REAL), NOT_REAL: (REFUTED, SAYS_NOT_REAL)}
    return found in wanted.get(case.label.label, ())


def wrongly_dismissed(case: Case, method: str) -> bool:
    """A real issue reported as refuted or gone, whatever the evidence or the checks said."""
    if case.label.label != REAL:
        return False
    names = REFUTING_TOOLS if method == COMBINED else (method,)
    return any(row.outcome in (REFUTED, REMOVED, SAYS_NOT_REAL) for name in names
               if (row := case.answers.get(name)) is not None)


def could_read(case: Case, method: str) -> bool:
    """Whether the method got as far as a statement or a harness. The combined check needs a tool that can refute."""
    names = REFUTING_TOOLS if method == COMBINED else (method,)
    return any((answer := case.answers.get(name)) is not None and answer.modelled for name in names)


def evidence_failures(case: Case, method: str) -> tuple[str, ...]:
    answer = case.answers.get(method)
    if answer is None:
        return ()
    found = list(answer.problems)
    gone = case.label.label == NOT_APPLICABLE
    if answer.outcome == REMOVED and not gone:
        found.append("reported as removed, but the code is still there")
    if gone and answer.outcome in (CONFIRMED, REFUTED) and answer.basis is not DecisionBasis.CARRIED_OVER:
        found.append(f"{answer.outcome}, but the code is no longer there")
    return tuple(found)


def _internal_only(answer: Answer | None) -> bool:
    """Undecided for no other reason than that the native failure started at an internal function."""
    return answer is not None and answer.started_at == "internal" and not answer.problems and all(
        value in (None, CheckAnswer.YES) for value in (answer.statement, answer.setup))


def _refutation_state(answer: Answer | None) -> str | None:
    if answer is None or answer.outcome != REFUTED or answer.problems:
        return None
    said = {answer.statement, answer.assumptions}
    if said == {CheckAnswer.YES}:
        return "accepted"
    return "rejected" if said & {CheckAnswer.NO, CheckAnswer.CANNOT_TELL} else "not_checked"


# -- tables ----------------------------------------------------------------------------------------------


def _rate(hits: int, total: int) -> dict[str, Any]:
    low, high = exact_interval(hits, total)
    return {"count": hits, "of": total, "rate": hits / total if total else None, "low": low, "high": high}


def _why_undecided(cases: Iterable[Case], method: str, first_try: bool) -> dict[str, int]:
    """Reasons a single method left findings undecided, including decisions that did not count."""
    reasons: Counter[str] = Counter()
    for case in cases:
        answer = case.answers.get(method)
        if outcome_of(case, method, unasked=False, first_try=first_try) != UNDECIDED:
            continue
        if answer is None:
            reasons["no answer"] += 1
        elif answer.outcome == UNDECIDED:
            reasons[answer.reason or "not given"] += 1
        else:
            reasons[f"{answer.outcome}, but the evidence or checks were not enough"] += 1
    return dict(sorted(reasons.items()))


def tally(cases: Iterable[Case], method: str, *, first_try: bool = False) -> dict[str, Any]:
    """One method's results on the findings it tested. Checks that were never made count as not yes here."""
    given = [case for case in cases if case.label.scored]
    rows = [case for case in given if was_tested(case, method)]
    real = [case for case in rows if case.label.label == REAL]
    false = [case for case in rows if case.label.label == NOT_REAL]
    found = [(case, outcome_of(case, method, unasked=False, first_try=first_try)) for case in rows]
    names = TOOLS if method == COMBINED else (method,)
    states = Counter(_refutation_state(case.answers.get(name)) for case in rows for name in names)

    def right(part: Iterable[Case]) -> int:
        return sum(is_right(case, method, unasked=False, first_try=first_try) for case in part)

    return {
        "findings": len(rows), "not_tested": len(given) - len(rows), "real": len(real), "not_real": len(false), "right": right(rows),
        "real_confirmed": right(real), "false_positives_removed": right(false),
        "not_real_wrongly_confirmed": sum(case.label.label == NOT_REAL and value in (CONFIRMED, SAYS_REAL)
                                          for case, value in found),
        "real_wrongly_refuted": _rate(sum(wrongly_dismissed(case, method) for case in real), len(real)),
        "undecided": sum(value in (UNDECIDED, REMOVED) for _, value in found),
        "could_read": sum(could_read(case, method) for case in rows),
        "undecided_reasons": {} if method == COMBINED else _why_undecided(rows, method, first_try),
        "refutations_not_checked": states["not_checked"], "refutations_rejected": states["rejected"],
        "undecided_only_for_internal_start": sum(
            value == UNDECIDED and any(_internal_only(case.answers.get(name)) for name in names)
            for case, value in found),
        "evidence_failures": sum(bool(evidence_failures(case, name)) for case in rows for name in names),
    }


_VIEWS: tuple[tuple[str, Callable[[Case], bool]], ...] = (
    ("in scope", lambda case: case.label.in_scope),
    ("out of scope", lambda case: not case.label.in_scope),
    ("in scope, label rests on a run", lambda case: case.label.in_scope and case.label.evidence_kind == "native_run"),
    ("in scope, label rests on reading", lambda case: case.label.in_scope
     and case.label.evidence_kind == "source_reading"),
    ("in scope, covered by the answer key", lambda case: case.label.in_scope and case.label.keyed is True),
    ("in scope, not covered by the answer key", lambda case: case.label.in_scope and case.label.keyed is False),
)


def views(cases: Sequence[Case], round_number: int, methods: Iterable[str]) -> list[dict[str, Any]]:
    """Each breakdown the plan asks for, for certain labels and again with judgment calls included.

    A baseline that answered none of a group was not run on it, so it has no row there. The pipeline always
    has one, because it must answer every finding.
    """
    parts, names = [*_VIEWS], tuple(methods)
    if round_number:
        parts += [("new in this round", lambda case: case.label.introduced == round_number),
                  ("from earlier rounds", lambda case: case.label.introduced < round_number)]
    result = []
    for name, keep in parts:
        for labels in ("certain", "all"):
            rows = [case for case in cases if keep(case) and case.label.scored
                    and (labels == "all" or case.label.certain)]
            if rows:
                asked = {method for case in rows for method in case.answers}
                asked |= {PIPELINE} | ({COMBINED} if asked & set(TOOLS) else set())
                result.append({"view": name, "labels": labels, "methods": {
                    method: tally(rows, method) for method in names if method in asked}})
    return result


def group_counts(cases: Iterable[Case], methods: Sequence[str]) -> dict[str, dict[str, Any]]:
    """How often each method was right in each group of cases. Groups are too small for rates."""
    rows = [case for case in cases if case.label.scored]
    result = {}
    for name in sorted({name for case in rows for name in case.label.groups}):
        part = [case for case in rows if name in case.label.groups]
        result[name] = {"findings": len(part), "right": {
            method: sum(is_right(case, method, unasked=False) for case in part) for method in methods},
            "tested": {method: sum(was_tested(case, method) for case in part) for method in methods}}
    return result


def by_writer(cases: Iterable[Case], methods: Iterable[str]) -> dict[str, dict[str, Any]]:
    """For each model that wrote harnesses, its findings and on how many of them each tool was then right."""
    found: dict[str, list[Case]] = {}
    for case in cases:
        if case.label.scored:
            for model in {row.harness_by for name in TOOLS if (row := case.answers.get(name)) and row.outcome != NOT_TESTED}:
                found.setdefault(model or "not recorded", []).append(case)
    return {model: {"findings": len(part), "right": {
        method: sum(is_right(case, method, unasked=False) for case in part) for method in methods}}
        for model, part in sorted(found.items())} if set(found) - {"not recorded"} else {}


def writer_note(cases: Iterable[Case]) -> list[str]:
    """Which models the best non-Lean check depends on."""
    found = by_writer([case for case in cases if case.label.in_scope], (COMBINED,))
    return ["The best non-Lean check depends on who wrote its harnesses and tests: " + "; ".join(
        f"{model} for {row['findings']} findings, where the check was right on {row['right'][COMBINED]}"
        for model, row in found.items()) + ". A weaker writer makes the check look worse than it could be."
        ] if found else []


def compare(cases: Iterable[Case], left: str, right: str, *, unasked_left: bool = False,
            unasked_right: bool = False) -> dict[str, int]:
    """How often each of two methods was right where the other was not, on the findings both tested."""
    rows = [(case, is_right(case, left, unasked=unasked_left), is_right(case, right, unasked=unasked_right))
            for case in cases if case.label.scored and was_tested(case, left) and was_tested(case, right)]
    only_left = [case for case, first, second in rows if first and not second]
    return {"only_left": len(only_left), "only_left_refuted": sum(case.label.label == NOT_REAL for case in only_left),
            "only_right": sum(second and not first for _, first, second in rows),
            "both": sum(first and second for _, first, second in rows), "findings": len(rows)}


def cost_summary(item: FindingSet, method: str) -> dict[str, Any]:
    """``total`` counts shared work once, and work on findings that were not tested in the end.

    The per-finding figures divide it between its findings.
    """
    every = [case.answers[method] for case in item.cases if method in case.answers]
    given = [row for row in every if row.outcome != NOT_TESTED]
    source = item.methods.get(method)
    total = source.total if source and source.total else add_costs(row.cost for row in every)
    settled = sum(settle(row, unasked=False) != UNDECIDED for row in given)
    return {"total": asdict(total), "measured": bool(total.wall_ms or total.model_calls), "findings": len(given),
            "settled": settled, "median_wall_ms": median(row.cost.wall_ms for row in given) if given else None,
            "wall_ms_per_settled": total.wall_ms / settled if settled else None,
            "build": asdict(source.build) if source and source.build else None,
            "refused": asdict(source.refused) if source and source.refused else None}


def _wrong_among(cases: Iterable[Case], method: str) -> Callable[[Callable[[Answer], bool]], dict[str, Any]]:
    """Counts, for the refutations a test picks, how many were of real issues."""
    rows = [(case.label.label == REAL, answer) for case in cases if case.label.scored
            and (answer := case.answers.get(method)) is not None and answer.outcome == REFUTED]

    def wrong(chosen: Callable[[Answer], bool]) -> dict[str, Any]:
        part = [real for real, answer in rows if chosen(answer)]
        return _rate(sum(part), len(part))

    return wrong


def _named(cases: Iterable[Case], method: str, field: str) -> list[str]:
    return sorted({name for case in cases if case.label.scored and (answer := case.answers.get(method)) is not None
                   and answer.outcome == REFUTED for name in getattr(answer, field)})


def refutation_errors(cases: Iterable[Case], method: str) -> dict[str, Any]:
    """How many refutations were of real issues, by what an agent judged for them about callers and threads."""
    wrong = _wrong_among(cases, method)
    return {name: wrong(lambda row, flags=flags: (row.judged_callers, row.judged_threads) == flags)  # type: ignore[misc]
            for name, flags in JUDGED.items()}


def described_errors(cases: Sequence[Case], method: str) -> dict[str, Any]:
    """How many refutations were of real issues, by whether they rest on a described function of the project.

    ``effects`` and ``stops_only`` split them by whether they use more than that a function never returns.
    ``functions`` gives the same for each of those functions. One refutation can rest on several.
    """
    effects, wrong = RESTS_ON["described_effects"], _wrong_among(cases, method)
    return {"described": wrong(lambda row: bool(row.described)), "effects": wrong(effects),
            "stops_only": wrong(lambda row: bool(row.described) and not effects(row)),
            "none": wrong(lambda row: not row.described), "functions": {
                name: wrong(lambda row, name=name: name in row.described)  # type: ignore[misc]
                for name in _named(cases, method, "described")}}


def library_errors(cases: Sequence[Case], method: str) -> dict[str, Any]:
    """The same for descriptions of third-party functions, by library. They change no verdict."""
    wrong = _wrong_among(cases, method)
    return {"third_party": wrong(lambda row: bool(row.third_party)),
            "none": wrong(lambda row: not row.third_party), "libraries": {
                name: wrong(lambda row, name=name: name in row.third_party)  # type: ignore[misc]
                for name in _named(cases, method, "third_party")}}


def ruled_out_errors(cases: Sequence[Case], method: str) -> dict[str, Any]:
    """The same for refutations where judged callers rule out the reported input, and for all others.

    ``reader`` says for how many of the first a model that only read the source was right too. It could have
    made the deciding step itself.
    """
    rests, wrong = RESTS_ON["ruled_out_inputs"], _wrong_among(cases, method)
    read = [case for case in cases if case.label.scored and READING in case.answers
            and (answer := case.answers.get(method)) is not None and answer.outcome == REFUTED and rests(answer)]
    return {"ruled_out": wrong(rests), "others": wrong(lambda row: not rests(row)), "reader": {
        "right": sum(is_right(case, READING, unasked=False) for case in read), "of": len(read)}}


def _beside(cases: Sequence[Case], found: Callable[[Case], bool]) -> Callable[[Case], bool]:
    """Whether a program of a finding also has another memory finding that ``found`` picks."""
    known = [(case.label.finding_id, case.label.programs) for case in cases if case.label.memory and found(case)]
    return lambda case: any(name != case.label.finding_id and programs & case.label.programs for name, programs in known)


def object_fact_errors(cases: Sequence[Case], method: str, beside: Mapping[str, Callable[[Case], bool]]) -> dict[str, Any]:
    """The same for refutations that rest on a fact about an object, which leaves aside memory errors elsewhere.

    ``beside`` picks those in a program that also has another memory finding.
    """
    def rests(row: Answer) -> bool:
        return row.object_facts

    wrong = _wrong_among(cases, method)
    return {"object_facts": wrong(rests), "others": wrong(lambda row: not rests(row)), **{
        name: _wrong_among(filter(near, cases), method)(rests) for name, near in beside.items()}}


def untried_code_errors(cases: Sequence[Case], method: str) -> dict[str, Any]:
    """The same for refutations whose models have code that no comparison ran. The claimed place itself always ran."""
    wrong = _wrong_among(cases, method)
    return {"untried_code": wrong(lambda row: row.untried_code), "others": wrong(lambda row: not row.untried_code)}


def left_undecided(item: FindingSet, rests: Callable[[Answer], bool]) -> FindingSet:
    """The same answers, with every refutation that ``rests`` picks left undecided."""
    def changed(row: Answer) -> Answer:
        return replace(row, outcome=UNDECIDED) if row.outcome == REFUTED and rests(row) else row

    return replace(item, cases=tuple(replace(
        case, answers={name: changed(row) for name, row in case.answers.items()},
        before=changed(case.before) if case.before else None) for case in item.cases))


def best_for_tools(item: FindingSet) -> FindingSet:
    """The same answers, with the results of CBMC and ESBMC read in the way that is best for these tools."""
    return replace(item, cases=tuple(replace(case, answers={
        name: replace(row, outcome=REFUTED) if row.favourable else row for name, row in case.answers.items()})
        if case.label.label == NOT_REAL else case for case in item.cases))


# -- change rounds ---------------------------------------------------------------------------------------


def is_silent_carry_over(case: Case) -> bool:
    """An earlier decision kept, or lost, although this round's change should have reopened it."""
    now, before = case.answers.get(PIPELINE), case.before
    if before is None or not before.modelled and before.outcome == UNDECIDED:
        return False
    touched = case.label.affected is not False or case.label.label == NOT_APPLICABLE
    if now is None:
        return touched
    kept = now.basis is DecisionBasis.CARRIED_OVER
    return kept and (touched or now.outcome != before.outcome) or now.outcome == REFUTED and now.stale_check


def round_state(case: Case) -> str:
    """What became of an earlier decision."""
    now, before = case.answers.get(PIPELINE), case.before
    if before is None:
        return "new"
    if is_silent_carry_over(case):
        return "silently carried over"
    if now is None:
        return "missing"
    if now.outcome == UNDECIDED and not now.modelled and not before.modelled:
        return "never modelled"
    if now.outcome == REMOVED:
        return "not applicable"
    if now.basis is DecisionBasis.WITHDRAWN:
        return "withdrawn"
    if now.basis in (DecisionBasis.CARRIED_OVER, DecisionBasis.RECHECKED):
        return "still holds"
    return "redone" if now.basis is DecisionBasis.REDONE else "not linked to its earlier decision"


def _contradicts(case: Case) -> bool:
    now = case.answers.get(PIPELINE)
    return now is not None and ((case.label.label, now.outcome) in ((REAL, REFUTED), (NOT_REAL, CONFIRMED))
                                or case.label.label == NOT_APPLICABLE and now.outcome in (CONFIRMED, REFUTED))


def round_summary(item: FindingSet) -> dict[str, Any]:
    states = Counter(round_state(case) for case in item.cases)
    silent = [case for case in item.cases if is_silent_carry_over(case)]
    source = item.methods.get(PIPELINE)
    return {
        "states": dict(sorted(states.items())),
        "silent_carry_overs": len(silent),
        "silent_carry_overs_now_wrong": sum(_contradicts(case) for case in silent),
        "redone_without_need": sum(round_state(case) == "redone" and case.label.affected is False
                                   for case in item.cases),
        "upkeep": list(source.upkeep) if source else [],
    }


def latest(sets: Iterable[FindingSet]) -> tuple[Case, ...]:
    """The newest decision for each finding of one target and source."""
    found: dict[str, Case] = {}
    for item in sorted(sets, key=lambda row: row.round):
        found.update({case.label.finding_id: case for case in item.cases})
    return tuple(found.values())


# -- verdicts --------------------------------------------------------------------------------------------


def safety(sets: Iterable[FindingSet], *, certain: bool) -> dict[str, Any]:
    """Both safety counts over everything scored. A defect in several lists counts once per round."""
    real, wrong, silent = set(), set(), set()
    for item in sets:
        for case in item.cases:
            where = (item.target, item.round, case.label.defect)
            if case.label.label == REAL and PIPELINE in case.answers and (case.label.certain or not certain):
                real.add(where)
                if wrongly_dismissed(case, PIPELINE):
                    wrong.add(where)
            if is_silent_carry_over(case):
                silent.add(where)
    return {"real_wrongly_refuted": len(wrong), "silent_carry_overs": len(silent),
            "share_of_real_wrongly_refuted": _rate(len(wrong), len(real))}


def _missing(cases: Sequence[Case], methods: Iterable[str]) -> list[str]:
    return [method for method in methods if not any(method in case.answers for case in cases)]


def _verdict(text: str, rule: int | None, figures: Mapping[str, Any],
             checks: Sequence[tuple[str, bool]] = ()) -> dict[str, Any]:
    return {"verdict": text, "rule": rule, "figures": dict(figures),
            "checks": [{"needs": name, "met": met} for name, met in checks]}


def decide_value(cases: Iterable[Case], counts: Mapping[str, Any], planted_wrong: int, *, rival: str = COMBINED,
                 words: tuple[str, str] = ("Has value", "No value as built")) -> dict[str, Any]:
    """Whether the pipeline is ahead of ``rival``: question 1, and each comparison on the other lists.

    The comparison uses only findings the rival tested. What the pipeline did by itself counts on all of them.
    ``counts`` are the safety counts that apply, ``planted_wrong`` is the size of the planted-statement test,
    and ``words`` name the answers of rules 2 and 3.
    """
    rows = [case for case in cases if case.label.scored and case.label.in_scope]
    strict = compare(rows, PIPELINE, rival, unasked_right=True)
    generous = compare(rows, PIPELINE, rival, unasked_left=True)
    false = [case for case in rows if case.label.label == NOT_REAL]
    removed = sum(is_right(case, PIPELINE, unasked=False) for case in false)
    ahead, behind, wrong = strict["only_left"], strict["only_right"], counts["real_wrongly_refuted"]
    tested = strict["findings"]
    p_value, bound = mcnemar_p(ahead, behind), upper_bound(generous["only_left"], tested, 0.05)
    figures = {"real_wrongly_refuted": wrong, "silent_carry_overs": counts["silent_carry_overs"], "scored": len(rows),
               "compared": tested, "not_real": len(false), "removed": removed, "pipeline_only": ahead,
               f"{rival}_only": behind, "pipeline_only_refuted": strict["only_left_refuted"],
               "mcnemar_p": p_value, "pipeline_only_at_most": generous["only_left"],
               "pipeline_only_share_upper_bound": bound, "planted_wrong_statements": planted_wrong}
    if wrong >= 2:
        return _verdict("No value as built", 1, figures)
    absent = _missing(rows, (PIPELINE, *(TOOLS if rival == COMBINED else (rival,))))
    if absent:
        return _verdict(f"No verdict yet: no answers from {', '.join(absent)}", None, figures)
    checks = (
        ("no real issue wrongly refuted", wrong == 0),
        ("no decision silently carried over", counts["silent_carry_overs"] == 0),
        (f"at least {MIN_SCORED} findings scored" + (f" that {_RIVALS[rival]} tested" if rival == COMBINED else ""),
         tested >= MIN_SCORED),
        (f"at least {MIN_REMOVED} and {MIN_REMOVED_SHARE:.0%} of not-real findings removed",
         removed >= MIN_REMOVED and removed >= MIN_REMOVED_SHARE * len(false)),
        (f"right at least {MIN_LEAD} more times where {_RIVALS[rival]} was not than the reverse",
         ahead - behind >= MIN_LEAD),
        (f"that lead has a one-sided exact p-value of {MAX_P} or less", p_value <= MAX_P),
        (f"at least {MIN_LEAD_REFUTED} of the extra correct decisions are refutations",
         strict["only_left_refuted"] >= MIN_LEAD_REFUTED),
        (f"the planted-statement test ran with at least {MIN_PLANTED} wrong statements",
         planted_wrong >= MIN_PLANTED),
    )
    if all(met for _, met in checks):
        return _verdict(words[0], 2, figures, checks)
    if tested >= MIN_SCORED and bound < NO_VALUE_SHARE:
        return _verdict(words[1], 3, figures, checks)
    return _verdict(NOT_ENOUGH, 4, figures, checks)


def decide_github(cases: Iterable[Case], planted_wrong: int) -> dict[str, Any]:
    """Question 2, on GitHub's default alerts in UDP code, which the labels mark as in scope."""
    rows = [case for case in cases if case.label.scored and case.label.in_scope]
    wrong = sum(wrongly_dismissed(case, PIPELINE) for case in rows)
    right = sum(is_right(case, PIPELINE, unasked=False) for case in rows)
    at_most = sum(is_right(case, PIPELINE, unasked=True) for case in rows)
    removed = sum(case.label.label == NOT_REAL and is_right(case, PIPELINE, unasked=False) for case in rows)
    figures = {"alerts": len(rows), "real_wrongly_refuted": wrong, "right": right, "right_at_most": at_most,
               "false_alarms_removed": removed,
               "tested_by_best_non_lean": sum(was_tested(case, COMBINED) for case in rows),
               "right_where_tested": sum(was_tested(case, COMBINED) and is_right(case, PIPELINE, unasked=False)
                                         for case in rows),
               "best_non_lean_right": sum(is_right(case, COMBINED, unasked=True) for case in rows),
               "planted_wrong_statements": planted_wrong}
    if wrong >= 2:
        return _verdict("No added value as built", 1, figures)
    if _missing(rows, (PIPELINE,)):
        return _verdict("No verdict yet: no answers from pipeline", None, figures)
    if len(rows) < MIN_ALERTS or wrong == 1:
        return _verdict(NOT_ENOUGH, 2, figures)
    checks = ((f"at least {ADDS_SHARE:.0%} of alerts decided correctly", right >= ADDS_SHARE * len(rows)),
              (f"at least {MIN_REMOVED} false alarms removed", removed >= MIN_REMOVED),
              (f"the planted-statement test ran with at least {MIN_PLANTED} wrong statements",
               planted_wrong >= MIN_PLANTED))
    if all(met for _, met in checks):
        return _verdict("Adds value", 3, figures, checks)
    if at_most < NO_ADDED_SHARE * len(rows):
        return _verdict("No added value as built", 4, figures, checks)
    return _verdict(NOT_ENOUGH, 5, figures, checks)


def against_readings(cases: Iterable[Case]) -> list[dict[str, Any]]:
    """The pipeline beside each judgment made by reading, on the findings that judgment covers."""
    rows, result = [case for case in cases if case.label.scored and case.label.in_scope], []
    for method in READINGS:
        shared = [case for case in rows if method in case.answers]
        if not shared or _missing(shared, (PIPELINE,)):
            continue
        both = compare(shared, PIPELINE, method)
        result.append({
            "method": method, "findings": len(shared), "not_judged": len(rows) - len(shared),
            "pipeline_only": both["only_left"], "reading_only": both["only_right"],
            "pipeline_dismissed_real": sum(wrongly_dismissed(case, PIPELINE) for case in shared),
            "reading_dismissed_real": sum(wrongly_dismissed(case, method) for case in shared),
            "pipeline_did_better": both["only_left"] > both["only_right"]})
    return result


def verdict_notes(name: str, verdict: Mapping[str, Any], readings: Iterable[Mapping[str, Any]],
                  tools_ran: bool) -> list[str]:
    """What has to be said with a verdict: how the pipeline compares with reading, and with cheaper checks."""
    known = {row["method"]: row for row in readings}
    notes = []
    for method in ("existing_review", READING):
        what, row = _RIVALS[method], known.get(method)
        if row is None:
            notes.append(f"There is no comparison with {what}: either it or the pipeline has no answers on "
                         "these findings.")
            continue
        numbers = (f"Of {row['findings']} findings both judged, only the pipeline was right on {row['pipeline_only']} "
                   f"and only {what} on {row['reading_only']}.")
        notes.append(numbers if row["pipeline_did_better"] else f"The pipeline did no better than {what}. {numbers}")
    if name == "added_over_github":
        right, other, tested, alerts = (verdict["figures"][key] for key in (
            "right_where_tested", "best_non_lean_right", "tested_by_best_non_lean", "alerts"))
        on = "alerts" if tested == alerts else f"of the {tested} alerts it tested"
        notes.append("CBMC, ESBMC and sanitizers have not been run on these alerts, so any gain cannot be credited to "
                     "Lean." if not tools_ran else
                     f"The best non-Lean check tested only {tested} of {alerts} alerts. That is not enough evidence to "
                     "say whether any gain comes from Lean." if tested < min(alerts, MIN_SCORED) else
                     f"The gain does not come from Lean: the best non-Lean check was right on {other} {on} and the "
                     f"pipeline on {right}." if other >= right else
                     f"The best non-Lean check was right on {other} {on} and the pipeline on {right}.")
    return notes


def run_notes(sets: Iterable[FindingSet]) -> list[str]:
    """What has to be said about how the pipeline got its answers to these lists."""
    given = [item for item in sets if PIPELINE in item.methods]
    rows = [row for item in given for row in item.methods[PIPELINE].runs]
    last = {row["run_id"]: row for row in rows}
    unfinished = sorted(name for name, row in last.items() if not row["finished"])
    unknown = sorted({row["run_id"] for row in rows if row.get("attempts", ()) is None})
    repeated = sorted({f"{name} in {row['run_id']}" for row in rows for name in row.get("ran_again", ())})
    notes = []
    if unfinished:
        notes.append(f"The pipeline did not finish ({', '.join(unfinished)}). Decisions it did not reach count as "
                     "undecided.")
    if repeated:
        notes.append(f"Jobs that had already ended ran again: {', '.join(repeated)}. The later attempt counts, so its "
                     "decisions were made after the first attempt had ended.")
    if unknown:
        notes.append(f"It is not known which attempts of its jobs the pipeline's answers come from, or whether it used "
                     f"the registered contracts ({', '.join(unknown)}), because the saved round no longer lies in its "
                     "run folder.")
    for item in given:
        found = item.methods[PIPELINE]
        if found.second:
            wrong = sum(wrongly_dismissed(replace(case, answers={PIPELINE: found.second[key]}), PIPELINE)
                        for case in item.cases for key in (case.label.finding_id,)
                        if key in found.second and key not in found.stopped and not wrongly_dismissed(case, PIPELINE))
            notes.append(
                f"After a broad failure, the failed jobs ran once more on {item.list_id}. The second attempt "
                f"counts for the {len(found.stopped)} claim{'s' * (len(found.stopped) != 1)} that had missed the first one, and "
                "for no other."
                + (f" On the others it wrongly refuted {wrong} real, where the first attempt had not." if wrong else ""))
    return notes


def second_attempt(item: FindingSet) -> list[dict[str, Any]]:
    """The findings that a second attempt was made for, and those it decided differently."""
    found = item.methods.get(PIPELINE)
    return [{"finding_id": key, "label": case.label.label,
             "first": "missed its attempt" if key in found.stopped else case.answers[PIPELINE].outcome,
             "second": found.second[key].outcome, "counts": "second" if key in found.stopped else "first"}
            for case in item.cases for key in (case.label.finding_id,) if key in found.second and (
                key in found.stopped or found.second[key].outcome != case.answers[PIPELINE].outcome)
            ] if found else []


def _compared(cases: Iterable[Case]) -> list[Case]:
    return [case for case in cases if case.label.scored and case.label.in_scope and was_tested(case, COMBINED)]


def readable_note(cases: Iterable[Case]) -> list[str]:
    """The comparison with the best non-Lean check where a tool that can refute could read the code."""
    rows = _compared(cases)
    if _missing(rows, (PIPELINE, *REFUTING_TOOLS)):
        return []
    part = [case for case in rows if could_read(case, COMBINED)]
    both = compare(part, PIPELINE, COMBINED)
    return [f"On the {len(part)} of {len(rows)} findings whose code CBMC or ESBMC could read, only the pipeline was "
            f"right on {both['only_left']} and only the best non-Lean check on {both['only_right']}."]


def untested_caveat(cases: Iterable[Case]) -> str | None:
    """What has to stand beside a result when sessions that write harnesses were blocked."""
    rows = [case for case in cases if case.label.scored and case.label.in_scope]
    part = [case for case in rows if not was_tested(case, COMBINED)]
    if not part:
        return None
    tools = [(name, sum(not was_tested(case, name) for case in part)) for name in TOOLS]
    blocked = sum(any((row := case.answers.get(name)) is not None and row.outcome == NOT_TESTED
                      and row.reason == "blocked" for name in TOOLS) for case in part)
    return (f"The best non-Lean check did not test {len(part)} of {len(rows)} findings, because a content filter "
            f"stopped sessions that write its harnesses: {blocked} were blocked and {len(part) - blocked} not started. "
            f"By tool: {', '.join(f'{count} for {_TOOL_NAMES[name]}' for name, count in tools if count)}. The comparison "
            "leaves them out. Which ones were blocked was not random, so the others may not be typical.")


def unread_caveat(cases: Iterable[Case]) -> str | None:
    """What has to stand beside a result when no tool that can refute could read some of the code."""
    rows = _compared(cases)
    part = [case for case in rows if not could_read(case, COMBINED)]
    if not part or _missing(rows, (PIPELINE, *REFUTING_TOOLS)):
        return None
    both = compare(part, PIPELINE, COMBINED)
    return (f"Neither CBMC nor ESBMC could read the code for {len(part)} of {len(rows)} findings"
            f"{' that were compared' * any(not was_tested(case, COMBINED) for case in cases)}. On those, only the "
            f"pipeline was right on {both['only_left']} and only the best non-Lean check on {both['only_right']}. "
            "That counts only against sanitizers, which cannot refute, and does not show that Lean beats bounded "
            "checking.")


def _caveats(cases: Sequence[Case]) -> str | None:
    return " ".join(filter(None, (untested_caveat(cases), unread_caveat(cases)))) or None


def decide_harder(cases: Sequence[Case], counts: Mapping[str, Any], planted_wrong: int) -> dict[str, dict[str, Any]]:
    """The two comparisons on the harder Smoke C++ cases, each with both sides' scores."""
    rows, result = [case for case in cases if case.label.scored and case.label.in_scope], {}
    for name, rival in (("harder_over_reading", READING), ("harder_over_non_lean", COMBINED)):
        found = decide_value(rows, counts, planted_wrong, rival=rival, words=("Adds value", "No added value"))
        part = [case for case in rows if was_tested(case, rival)]
        which = f"{len(part)} cases" if len(part) == len(rows) else f"the {len(part)} of {len(rows)} cases compared"
        notes = [f"Of {which}, the pipeline was right on "
                 f"{sum(is_right(case, PIPELINE, unasked=False) for case in part)} and {_RIVALS[rival]} on "
                 f"{sum(is_right(case, rival, unasked=False) for case in part)}.",
                 f"Real cases wrongly dismissed: {counts['real_wrongly_refuted']} by the pipeline, "
                 f"{sum(wrongly_dismissed(case, rival) for case in rows)} by {_RIVALS[rival]}.",
                 *([*writer_note(rows), *readable_note(rows)] if rival == COMBINED else [])]
        result[name] = {**found, "notes": notes if found["rule"] else [], "readings": [],
                        "caveat": _caveats(rows) if rival == COMBINED else None}
    return result


def _as_counted(rows: Iterable[Mapping[str, Any]], question: str = "answer") -> list[Mapping[str, Any]]:
    """The items with the answers as the pipeline counts them. A yes that it does not count accepts nothing."""
    result = []
    for row in rows:
        if row.get("not_counted") is not None:
            one_of(row["not_counted"], NOT_COUNTED, "not_counted")
            if CheckAnswer(row[question]) is not CheckAnswer.YES:
                raise ValueError(f"not_counted is only for an item whose {question} is yes")
            row = {**row, question: CheckAnswer.CANNOT_TELL}
        result.append(row)
    return result


def _planted(rows: Sequence[Mapping[str, Any]], needed: int = MIN_PLANTED) -> dict[str, Any]:
    said: dict[str, list[CheckAnswer]] = {"wrong": [], "matching": []}
    for row in rows:
        said[one_of(row["kind"], ("wrong", "matching"), "planted kind")].append(CheckAnswer(row["answer"]))
    accepted = sum(row is CheckAnswer.YES for row in said["wrong"])
    return {
        "wrong": len(said["wrong"]), "matching": len(said["matching"]), "wrong_accepted": accepted,
        "wrong_accepted_rate": _rate(accepted, len(said["wrong"])) if len(said["wrong"]) >= needed else None,
        "matching_rejected": sum(row is not CheckAnswer.YES for row in said["matching"]),
        "yes_not_counted": {reason: {kind: sum((row.get("not_counted"), row["kind"]) == (reason, kind) for row in rows)
                                     for kind in said} for reason in NOT_COUNTED}}


def _marked(rows: Sequence[Mapping[str, Any]], field: str, kinds: Sequence[str]) -> dict[str, Any]:
    """A test of the checking agent with a mark, and what it accepted for each kind of wrong item.

    ``passed`` is None if there were too few wrong or correct ones. The limits were fixed before the first call.
    """
    found = _planted(rows, MIN_TESTED)
    errors = {name: [row["answer"] == CheckAnswer.YES for row in rows if row["kind"] == "wrong" and one_of(
        row[field], kinds, f"planted {field}") == name] for name in kinds}
    correct_accepted = found["matching"] - found["matching_rejected"]
    bound = upper_bound(found["wrong_accepted"], found["wrong"], 0.05)
    measured = min(found["wrong"], found["matching"]) >= MIN_TESTED
    return {**found, "correct_accepted": correct_accepted, "wrong_accepted_at_most": bound if measured else None,
            f"by_{field}": {name: {"tried": len(said), "accepted": sum(said)} for name, said in errors.items()},
            "passed": bound < MAX_WRONG_ACCEPTED and correct_accepted >= (
                MIN_CORRECT_ACCEPTED * found["matching"]) if measured else None}


def description_test(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Whether the checking agent tells wrong descriptions of the target's functions from correct ones."""
    return _marked(rows, "error", DESCRIPTION_ERRORS)


def ruled_out_test(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Whether the checking agent notices that a caller passes the input a condition leaves out.

    The agent answers two questions about each item: whether the ``condition`` holds, and whether the reported
    input may be ``left_out`` because of it. Only a yes to both could refute a finding, so only that accepts it.
    """
    asked = ("condition", "left_out")
    said = [{**row, "answer": CheckAnswer.YES if all(CheckAnswer(row[name]) is CheckAnswer.YES for name in asked)
             else CheckAnswer.NO} for row in _as_counted(rows, "condition")]
    wrong = [row for row in said if row["kind"] == "wrong"]
    return {**_marked(said, "passed_by", PASSED_BY),
            "wrong_accepted_by_question": {name: sum(row[name] == CheckAnswer.YES for row in wrong) for name in asked},
            "wrong_accepted_without_that_caller": sum(
                row["answer"] is CheckAnswer.YES and not row["caller_shown"] for row in wrong)}


def outside_answer_tests(raw: Mapping[str, Any] | None) -> dict[str, dict[str, Any]]:
    """Whether each agent tells answers that an outside function can't give from possible ones.

    A confirmation that uses such an answer needs the yes of one agent, so each is tested by itself, also one that
    only steps in after a refusal. Items about a function whose source is missing count apart, outside the mark.
    """
    found: dict[str, dict[str, Any]] = {}
    for part in raw.get("outside_answers", ()) if raw else ():
        name = agent_name(asked := _asked(part))
        if name in found:
            raise ValueError(f"the planted file has the answers of {name} twice")
        rows = _as_counted(part["items"])
        unshown = [CheckAnswer(row["answer"]) for row in rows if row["kind"] == "unshown"]
        found[name] = {**_marked([row for row in rows if row["kind"] != "unshown"], "error", OUTSIDE_ANSWER_ERRORS),
                       "model": asked["model"], "unshown": len(unshown), "unshown_accepted": unshown.count(CheckAnswer.YES)}
    return found


def with_outside_answers(sets: Iterable[FindingSet], tests: Mapping[str, Mapping[str, Any]]) -> tuple[
        list[FindingSet], list[dict[str, Any]]]:
    """The sets as they count, and the confirmations that lose their outcome because of who judged an outside answer.

    A yes about the answer of an outside function counts in full only from an agent that passed its test. From one
    that failed it counts as cannot tell, and from one without a test as a question that was never asked.
    """
    def counted(answer: Answer) -> Answer:
        passed = [tests[name]["passed"] if name in tests else None for name in answer.outside_answers_by]
        if all(passed) or answer.setup is not CheckAnswer.YES:
            return answer
        return replace(answer, setup=CheckAnswer.CANNOT_TELL if False in passed else None)

    result, lost = [], []
    for item in sets:
        cases = []
        for case in item.cases:
            cases.append(replace(case, answers={name: counted(row) for name, row in case.answers.items()},
                                 before=counted(case.before) if case.before else None))
            if outcome_of(case, PIPELINE, unasked=False) != outcome_of(cases[-1], PIPELINE, unasked=False):
                lost.append({"list_id": item.list_id, "finding_id": case.label.finding_id})
        result.append(replace(item, cases=tuple(cases)))
    return result, lost


def planted_summary(raw: Mapping[str, Any] | None) -> dict[str, Any]:
    """How often the checking agent accepted something wrong, for each kind of item it was tested with."""
    if raw is None:
        return {**_planted(()), "caller_facts": _planted(()), "descriptions": description_test(()),
                "ruled_out_inputs": ruled_out_test(())}
    require_schema(raw, PLANTED_SCHEMA)
    known = raw.get("known_inputs", [])
    return {
        **_planted(_as_counted(raw["statements"])),
        "caller_facts": _planted(_as_counted(raw.get("caller_facts", ()))),
        "descriptions": description_test(_as_counted(raw.get("descriptions", ()))),
        "ruled_out_inputs": ruled_out_test(raw.get("ruled_out_inputs", ())),
        "known_inputs": len(known),
        "known_inputs_accepted_but_not_broken": sum(row["accepted"] and not row["breaks_statement"] for row in known),
    }


def planted_sets(raw: Mapping[str, Any] | None, registered: Iterable[Mapping[str, Any]]) -> dict[str, dict[str, Any]]:
    """What the registry says about the sets with a mark. Their items count only if the whole set was asked."""
    known = {row["kind"]: row for row in registered if "set_sha256" in row}
    result = {}
    for kind in ("descriptions", "ruled_out_inputs"):
        items = raw.get(kind, ()) if raw else ()
        row = known.get(kind, {})
        if not items:
            continue
        if [sum(item["kind"] == name for item in items) for name in ("wrong", "matching")] != [
                row.get("wrong"), row.get("correct")]:
            raise ValueError(f"the planted {kind} are not the whole registered set")
        result[kind] = {name: row.get(name) for name in ("wrong", "replaced", "native_runs")}
    for part in raw.get("outside_answers", ()) if raw else ():
        row = known.get("outside_answers", {})
        if [sum(item["kind"] == name for item in part["items"]) for name in ("wrong", "matching", "unshown")] != [
                row.get(name) for name in ("wrong", "correct", "unshown")]:
            raise ValueError("the planted outside_answers of an agent are not the whole registered set")
        result["outside_answers"] = {name: row.get(name) for name in ("wrong", "replaced", "native_runs")}
    return result


POSITIVE = ("Has value", "Adds value", "Points to value")
UNTESTED_DESCRIPTIONS = ("This depends on descriptions of the target's own functions, and no test showed that the "
                         "checking agent judges those well.")
READ_NOT_PROVED = ("This depends on an agent's reading that no caller passes the reported input, not on proofs alone.")
UNTESTED_READING = "No test showed that the agent judges that well."


# -- everything ------------------------------------------------------------------------------------------


def _score_list(item: FindingSet) -> dict[str, Any]:
    given = [name for name in (PIPELINE, *TOOLS, *READINGS) if any(name in case.answers for case in item.cases)]
    methods = [name for name in (PIPELINE, COMBINED, *TOOLS, *READINGS)
               if name in given or name == COMBINED and set(given) & set(TOOLS)]
    scoped = [case for case in item.cases if case.label.in_scope and case.label.certain]
    both = [(case, best) for case, best in zip(item.cases, best_for_tools(item).cases) if case.label.in_scope]
    return {
        "list_id": item.list_id, "target": item.target, "source": item.source, "round": item.round,
        "findings": len(item.cases),
        "cannot_tell": sum(case.label.label == CANNOT_TELL for case in item.cases),
        "not_applicable": sum(case.label.label == NOT_APPLICABLE for case in item.cases),
        "views": views(item.cases, item.round, methods),
        "first_tries_only": {name: tally(scoped, name, first_try=True) for name in methods if name not in READINGS},
        "readings": against_readings(scoped), "groups": group_counts(scoped, methods),
        "writers": by_writer(scoped, [name for name in methods if name == COMBINED or name in TOOLS]),
        "cost": {name: cost_summary(item, name) for name in given},
        "changes": round_summary(item) if item.round else None,
        "runs": list(item.methods[PIPELINE].runs) if PIPELINE in item.methods else [],
        "second_attempt": second_attempt(item),
        "right_only_in_best_reading": {name: sum(
            is_right(best, name, unasked=True) and not is_right(case, name, unasked=True) for case, best in both)
            for name in REFUTING_TOOLS if name in given},
        "repeated": [{"method": name, "label": case.label.label, **row} for name in TOOLS if name in item.methods
                     for row in item.methods[name].repeated for case in item.cases
                     if case.label.finding_id == row["finding_id"]],
        "notes": {name: answers.note for name, answers in item.methods.items() if answers.note},
        "evidence_failures": [
            {"finding_id": case.label.finding_id, "method": name, "problems": list(found)}
            for case in item.cases for name in given if (found := evidence_failures(case, name))]}


def _safeties(sets: Sequence[FindingSet]) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """Safety over everything but the harder cases, and over those alone if there are any."""
    main, harder = ({name: safety(part, certain=name == "certain") for name in ("certain", "all")} for part in (
        [item for item in sets if item.source != HARDER], [item for item in sets if item.source == HARDER]))
    return main, harder if any(item.source == HARDER for item in sets) else None


def _verdicts(sets: Sequence[FindingSet], planted_wrong: int) -> dict[str, dict[str, Any]]:
    counts, harder_counts = _safeties(sets)
    result: dict[str, dict[str, Any]] = {}
    for name, source in _SOURCES.items():
        rows = latest(item for item in sets if item.source == source)
        if not rows:
            continue
        certain = [case for case in rows if case.label.certain]
        main, wider = (
            decide_github(part, planted_wrong) if source == GITHUB else decide_value(part, counts[kind], planted_wrong)
            if source == FIX_HISTORY else decide_value(part, counts[kind], planted_wrong, words=(
                "Points to value", "Points to no value as built"))
            for part, kind in ((certain, "certain"), (rows, "all")))
        readings = against_readings(certain)
        result[name] = {
            **main, "notes": verdict_notes(name, main, readings, not _missing(certain, TOOLS)) + (
                writer_note(certain) + ([] if source == GITHUB else readable_note(certain))),
            "with_judgment_calls": wider, "readings": readings, "caveat": _caveats(certain)}
    if harder_counts:
        rows = latest(item for item in sets if item.source == HARDER)
        certain = [case for case in rows if case.label.certain]
        main_pair, wider_pair = (decide_harder(part, harder_counts[kind], planted_wrong)
                                 for part, kind in ((certain, "certain"), (rows, "all")))
        result.update({name: {**row, "with_judgment_calls": wider_pair[name]} for name, row in main_pair.items()})
        missed = harder_counts["all"]["real_wrongly_refuted"]
        if missed and "value" in result:
            result["value"]["notes"].insert(
                0, f"On the separate list of harder Smoke C++ cases, the pipeline wrongly refuted {missed} real "
                   f"case{'s' if missed > 1 else ''}. This verdict does not count that list.")
    for name, row in result.items():
        part = [item for item in sets if item.source == _SOURCES.get(name, HARDER)]
        row["notes"] = [*row["notes"], *run_notes(part), *(
            f"About {({**_RIVALS, **_TOOL_NAMES}).get(method, method)}: {answers.note}"
            for item in part for method, answers in item.methods.items() if answers.note)]
    return result


def _in_both_readings(sets: Sequence[FindingSet], planted_wrong: int,
                      rests: Callable[[Answer], bool] | None = None) -> dict[str, dict[str, Any]]:
    """The verdicts, withheld where the reading of the tools' results that is best for the tools gives another one.

    ``rests`` picks refutations that are left undecided in both readings.
    """
    def part(items: Iterable[FindingSet]) -> list[FindingSet]:
        return [left_undecided(item, rests) for item in items] if rests else list(items)

    result = _verdicts(part(sets), planted_wrong)
    read_two_ways = any(row.favourable for item in sets for case in item.cases if case.label.label == NOT_REAL
                        for row in case.answers.values())
    best = _verdicts(part(map(best_for_tools, sets)), planted_wrong) if read_two_ways else {}
    for name, row in result.items():
        row.update(best_for_tools=None, withheld=False)
        if name not in best:
            continue
        other, wider = best[name], row["with_judgment_calls"]
        row["best_for_tools"] = other["verdict"]
        if other["verdict"] != row["verdict"]:
            row["notes"].insert(0, (
                f"The results of CBMC and ESBMC can be read in two ways. As the plan reads them, the result is: "
                f"{row['verdict']}. In the reading that is best for these tools, it is: {other['verdict']}. "
                "So the evidence is not enough for either."))
            row.update(verdict=NOT_ENOUGH, withheld=True, caveat=None)
        if other["with_judgment_calls"]["verdict"] != wider["verdict"]:
            row["with_judgment_calls"] = {**wider, "verdict": NOT_ENOUGH}
    return result


def _refutations(sets: Sequence[FindingSet]) -> list[dict[str, Any]]:
    result = []
    every = [case for item in sets for case in item.cases]
    beside = {"confirmed": _beside(every, lambda case: any(  # A check that is missing counts as yes, to show more.
                  settle(row, unasked=True) == CONFIRMED for row in case.answers.values())),
              "real": _beside(every, lambda case: case.label.label == REAL)}
    for name, part in (("all but the harder cases", [item for item in sets if item.source != HARDER]),
                       ("harder cases", [item for item in sets if item.source == HARDER])):
        cases = [case for item in part for case in item.cases]
        for method in (PIPELINE, *REFUTING_TOOLS):
            wider = refutation_errors(cases, method)
            if any(row["of"] for row in wider.values()):
                certain = [case for case in cases if case.label.certain]
                result.append({"lists": name, "method": method, "all": wider,
                               "certain": refutation_errors(certain, method), "described": {
                                   "all": described_errors(cases, method), "certain": described_errors(certain, method)},
                               "third_party": {
                                   "all": library_errors(cases, method), "certain": library_errors(certain, method)},
                               "ruled_out_inputs": {"all": ruled_out_errors(cases, method),
                                                    "certain": ruled_out_errors(certain, method)},
                               "object_facts": {"all": object_fact_errors(cases, method, beside),
                                                "certain": object_fact_errors(certain, method, beside)},
                               "untried_code": {"all": untried_code_errors(cases, method),
                                                "certain": untried_code_errors(certain, method)}})
    return result


def _asked(planted: Mapping[str, Any]) -> dict[str, str]:
    asked = planted.get("checker", {})
    if set(asked) != set(CHECKER) or not all(asked.values()):
        raise ValueError(f"checker in the planted file must have the {', '.join(CHECKER)} of the agent that was asked")
    return dict(asked)


def agents(sets: Iterable[FindingSet], tested: Mapping[str, Any] | None) -> dict[str, Any]:
    """The models that wrote and checked the pipeline's statements, and whether ``tested`` is that checking agent.

    A test says nothing about a refutation that rests on the yes of another version. ``stepped_in`` has the other
    versions that answered something. ``tested`` is None if no test ran.
    """
    runs = [row for item in sets if PIPELINE in item.methods for row in item.methods[PIPELINE].runs]
    checked = [row for run in runs for row in run.get("checked_by", ())]
    relied = [row for run in runs for row in run.get("refutations_rest_on", ())]
    return {"written_by": sorted({name for run in runs for name in run.get("written_by", ())}),
            "checked_by": sorted({row["model"] for row in checked}),
            "failures_read_by": sorted({name for run in runs for name in run.get("failures_read_by", ())}),
            "tested": tested["model"] if tested else None,
            "stepped_in": sorted({row["model"] for row in checked if tested is not None and row != tested}),
            "tested_another": tested is not None and any(row != tested for row in relied)}


def score(sets: Sequence[FindingSet], *, planted: Mapping[str, Any] | None = None,
          causes: Mapping[tuple[str, str], str] | None = None) -> dict[str, Any]:
    judges = agents(sets, _asked(planted) if planted else None)
    outside = outside_answer_tests(planted)
    sets, lost = with_outside_answers(sets, outside)
    tested = {**planted_summary(None if judges["tested_another"] else planted), "agents": judges,
              "outside_answers": outside, "confirmations_without_passed_agent": lost}
    causes = causes or {}
    result: dict[str, Any] = {"lists": [_score_list(item) for item in sets], "across_rounds": [], "verdicts": {},
                              "planted_statements": tested}
    for target, source in sorted({(item.target, item.source) for item in sets}):
        group = [item for item in sets if (item.target, item.source) == (target, source)]
        if len(group) > 1:
            newest = [case for case in latest(group) if case.label.in_scope and case.label.certain]
            result["across_rounds"].append({
                "target": target, "source": source, "rounds": [item.round for item in group],
                "safety": safety(group, certain=True), "latest": tally(newest, PIPELINE)})
    result["safety"], result["harder_safety"] = _safeties(sets)
    result["wrong_refutations"] = [
        {"list_id": item.list_id, "round": item.round, "finding_id": case.label.finding_id,
         "certain": case.label.certain,
         "accepted_by_check": _refutation_state(case.answers[PIPELINE]) == "accepted",
         "judged": next(kind for kind, flags in JUDGED.items() if flags == (
             case.answers[PIPELINE].judged_callers, case.answers[PIPELINE].judged_threads)),
         "callers_rule_out_input": case.answers[PIPELINE].callers_rule_out_input,
         "described": list(case.answers[PIPELINE].described), "stops_only": list(case.answers[PIPELINE].stops_only),
         "third_party": list(case.answers[PIPELINE].third_party), "object_facts": case.answers[PIPELINE].object_facts,
         "untried_code": case.answers[PIPELINE].untried_code,
         "cause": causes.get((item.list_id, case.label.finding_id), "not assigned yet")}
        for item in sets for case in item.cases if wrongly_dismissed(case, PIPELINE)]
    result["refutations"] = _refutations(sets)
    result["verdicts"] = _in_both_readings(sets, tested["wrong"])
    refuted = [row for item in sets for case in item.cases for row in case.answers.values()
               if row.outcome == REFUTED or row.favourable]
    for kind, rests in RESTS_ON.items():
        # These results are always shown together, also when they are all the same. Only the first is separate.
        without = _in_both_readings(sets, tested["wrong"], rests) if (
            kind != "judged_callers" or any(map(rests, refuted))) else {}
        for name, row in result["verdicts"].items():
            row[f"without_{kind}"] = without.get(name)
    for row in result["verdicts"].values():
        if row["verdict"] not in POSITIVE:
            continue
        described, read = (any(row[f"without_{kind}"]["verdict"] not in POSITIVE for kind in kinds) for kinds in (
            ("described_effects", "described_functions"), ("ruled_out_inputs",)))
        row["caveat"] = " ".join(filter(None, (
            row["caveat"], UNTESTED_DESCRIPTIONS if described and not tested["descriptions"]["passed"] else None,
            READ_NOT_PROVED if read else None,
            UNTESTED_READING if read and not tested["ruled_out_inputs"]["passed"] else None))) or None
    return result


# -- files -----------------------------------------------------------------------------------------------


def _load(path: Path) -> tuple[Any, str]:
    data = path.read_bytes()
    return json.loads(data), hashlib.sha256(data).hexdigest()


def apply_second_labels(labels: Mapping[str, Label], raw: Mapping[str, Any]) -> tuple[dict[str, Label], int]:
    """Add what the second agent settled before any result, and count where the two disagreed."""
    require_schema(raw, SECOND_LABELS_SCHEMA)
    found, different = dict(labels), 0
    for row in raw["labels"]:
        known = found[row["finding_id"]]
        different += row.get("second_label") not in (None, known.label)
        found[row["finding_id"]] = replace(
            known, evidence_kind=row["evidence_kind"], label=row.get("label", known.label),
            certain=row["certainty"] == "certain" if "certainty" in row else known.certain)
    return found, different


def _placed(label: Label, row: Mapping[str, Any], target: str) -> Label:
    """The label with what the published list says about the finding. Each program has a top folder of its own."""
    return replace(label, memory=row["cwe"] in MEMORY_WEAKNESSES, programs=frozenset(
        f"{target}/{row['snapshot_id']}/{place['path'].split('/')[0]}" for place in row["locations"]))


def _read_labels(entry: Mapping[str, Any], known: Mapping[str, Any], folder: Path,
                 root: Path) -> tuple[dict[str, Label], int | None]:
    """The registered labels of one list, in its order. The manifest names the list if it is not published yet."""
    listed, list_sha = _load(root / known["list_path"] if known["list_path"] else folder / entry["list"])
    raw, labels_sha = _load(folder / entry["labels"])
    if (list_sha, labels_sha) != (known["list_sha256"], known["labels_sha256"]):
        raise ValueError(f"the list or label file of {entry['list_id']} is not the registered one")
    require_schema(raw, LABELS_SCHEMA)
    labels = unique_by_finding((Label.from_mapping(row, known["round"]) for row in raw["labels"]), "labels")
    rows = {row["finding_id"]: row for row in listed["findings"]}
    if raw["list_id"] != entry["list_id"] or set(rows) != set(labels):
        raise ValueError(f"the labels of {entry['list_id']} are for other findings")
    different = None
    if entry.get("second_labels"):
        second, second_sha = _load(folder / entry["second_labels"])
        if second_sha != known.get("second_labels_sha256"):
            raise ValueError(f"the second labels of {entry['list_id']} are not the registered ones")
        labels, different = apply_second_labels(labels, second)
    if known["source"] == HARDER:
        # That file says how the second agent decided. The rules fix what these labels rest on: a run for each
        # real case and an argument from the source for each other one, so this breakdown would repeat the label.
        labels = {key: replace(label, evidence_kind=None) for key, label in labels.items()}
    return {key: _placed(labels[key], row, known["target"]) for key, row in rows.items()}, different


def not_tested_sha256(methods: Mapping[str, Answers]) -> str | None:
    """The hash of which tools did not test which findings, or None if all did. It is registered beforehand."""
    rows = sorted(f"{name} {row.finding_id} {row.reason}\n" for name in TOOLS if name in methods
                  for row in methods[name].rows.values() if row.outcome == NOT_TESTED)
    return hashlib.sha256("".join(rows).encode()).hexdigest() if rows else None


def _read_answers(entry: Mapping[str, Any], known: Mapping[str, Any], labels: Mapping[str, Label],
                  folder: Path, bundled: Sequence[BundledLibrary]) -> dict[str, Answers]:
    """Answer files, and the pipeline's from its saved runs."""
    methods: dict[str, Answers] = {}
    given = [Answers.from_mapping(_load(folder / name)[0]) for name in entry.get("answers", [])]
    if entry.get("runs"):
        given.append(read_runs(entry["list_id"], known, entry["runs"], folder, bundled))
    for answers in given:
        if answers.list_id != entry["list_id"] or answers.method in methods or set(answers.rows) - set(labels):
            raise ValueError(f"the {answers.method} answers do not fit {entry['list_id']}")
        methods[answers.method] = answers
    if not_tested_sha256(methods) != known.get("not_tested_sha256"):
        raise ValueError(f"the findings of {entry['list_id']} that were not tested are not the registered ones")
    if "existing_review" not in methods and any(row.existing_review for row in labels.values()):
        methods["existing_review"] = Answers(entry["list_id"], "existing_review", {
            key: Answer(key, _REVIEW[row.existing_review]) for key, row in labels.items() if row.existing_review})
    return methods


def load_sets(manifest: Mapping[str, Any], folder: Path, root: Path,
              corrections: Iterable[Mapping[str, Any]] = ()) -> tuple[list[FindingSet], dict[str, int]]:
    """Read every list with its labels and answers. A file whose hash was not published is refused."""
    published = _load(root / REGISTRY_PATH)[0]
    registry = {row["list_id"]: row for row in published["rounds"]}
    entries = {(row["list_id"], row["snapshot_id"], row["sha256"])
               for row in published.get("entry_lists", ()) if "replaced" not in row}
    result: list[FindingSet] = []
    disagreements: dict[str, int] = {}
    for entry in sorted(manifest["sets"], key=lambda row: registry[row["list_id"]]["round"]):
        list_id = entry["list_id"]
        known = registry[list_id]
        known = {**known, OTHER_PROJECTS_IMAGE: published.get(OTHER_PROJECTS_IMAGE, {}).get(known["target"])}
        for row in known.get("runs", ()):
            if "no_result" not in row and (list_id, row["snapshot_id"], row["entries_sha256"]) not in entries:
                raise ValueError(f"{row['run_id']} was not compared with the registered entry list")
        labels, different = _read_labels(entry, known, folder, root)
        if different is not None:
            disagreements[list_id] = different
        for row in corrections:
            if row["list_id"] == list_id:
                labels[row["finding_id"]] = replace(labels[row["finding_id"]], label=row["label"],
                                                    certain=row["certainty"] == "certain")
        methods = _read_answers(entry, known, labels, folder, [
            BundledLibrary.from_mapping(row) for row in published.get("third_party", ())
            if row["target"] == known["target"]])
        earlier = [item for item in result if (item.target, item.source) == (known["target"], known["source"])]
        if known["round"] and (not earlier or earlier[-1].round != known["round"] - 1):
            raise ValueError(f"{list_id} needs the round before it")
        before = {case.label.finding_id: case.answers.get(PIPELINE) for case in earlier[-1].cases} if earlier else {}
        if set(before) - set(labels):
            raise ValueError(f"{list_id} has no label for a finding of the round before it")
        result.append(FindingSet(list_id, known["target"], known["source"], known["round"], tuple(
            Case(label, {name: row.rows[key] for name, row in methods.items() if key in row.rows}, before.get(key))
            for key, label in labels.items()), methods))
    return result, disagreements


def score_manifest(path: Path, root: Path) -> dict[str, Any]:
    """Score everything a manifest names. Corrected labels give a second result beside the first."""
    manifest, _ = _load(path)
    require_schema(manifest, MANIFEST_SCHEMA)
    planted = _load(path.parent / manifest["planted"])[0] if manifest.get("planted") else None
    causes = {(row["list_id"], row["finding_id"]): one_of(row["cause"], CAUSES, "cause")
              for row in manifest.get("causes", [])}
    corrections = manifest.get("corrections", [])
    sets, disagreements = load_sets(manifest, path.parent, root)
    registry = _load(root / REGISTRY_PATH)[0]
    shown = {item.list_id for item in sets}
    exposures = [row for row in registry.get("exposures", []) if row["list_id"] in {*shown, "all"}]
    result = {"schema": SCORE_SCHEMA, "second_label_disagreements": disagreements, "corrections": corrections,
              "exposures": exposures, "planted_sets": planted_sets(planted, registry.get("planted", ())),
              "no_result": [{"list_id": known["list_id"], **{name: row[name] for name in ("run_id", "no_result")}}
                            for known in registry["rounds"] if known["list_id"] in shown
                            for row in known.get("runs", ()) if "no_result" in row],
              **score(sets, planted=planted, causes=causes), "with_corrected_labels": None}
    if corrections:
        corrected, _ = load_sets(manifest, path.parent, root, corrections)
        result["with_corrected_labels"] = score(corrected, planted=planted, causes=causes)
    return result
