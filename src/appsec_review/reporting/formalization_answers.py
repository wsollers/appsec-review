"""What each compared method said about each finding, in one format.

The Lean pipeline's answers are read from its round bundles. Every other method supplies a file in the
same format, so the scorer holds all of them to one standard. The rules are in
``docs/processes/formalization-value-evaluation.md``.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any

from appsec_review.lean.determination.acceptance import check_determination, check_uses
from appsec_review.lean.determination.bundle import RoundBundle, load_bundle
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.facts import index_facts
from appsec_review.lean.determination.identity import Cost, Tool
from appsec_review.lean.determination.inventory import CallGraph, FunctionFingerprint
from appsec_review.lean.determination.model import assumption_index
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.result import DeterminationResult
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.statement_check import index_checks
from appsec_review.lean.determination.vocabulary import (
    AssumptionKind,
    AssumptionSupport,
    CheckAnswer,
    CheckSubject,
    CorrespondenceLevel,
    DecisionBasis,
    DependencyKind,
    ItemKind,
    Outcome,
    ReproductionLevel,
)

ANSWERS_SCHEMA = "appsec-review/formalization-answers/1"

PIPELINE = "pipeline"
TOOLS = ("cbmc", "esbmc", "sanitizers")
REFUTING_TOOLS = ("cbmc", "esbmc")
READINGS = ("model_reading", "existing_review")
SAYS_REAL, SAYS_NOT_REAL = "says_real", "says_not_real"
CONFIRMED, REFUTED = Outcome.CONFIRMED.value, Outcome.REFUTED.value
UNDECIDED, REMOVED = Outcome.UNDECIDED.value, Outcome.CODE_REMOVED.value
_STARTS = ("entry", "program", "internal")


def one_of(value: Any, allowed: Sequence[str], name: str) -> str:
    if value not in allowed:
        raise ValueError(f"{name} must be one of {', '.join(allowed)}, not {value!r}")
    return str(value)


def require_schema(raw: Mapping[str, Any], expected: str) -> None:
    if raw.get("schema") != expected:
        raise ValueError(f"expected {expected}, found {raw.get('schema')!r}")


def unique_by_finding(rows: Iterable[Any], name: str) -> dict[str, Any]:
    found: dict[str, Any] = {}
    for row in rows:
        if row.finding_id in found:
            raise ValueError(f"{name} has {row.finding_id} twice")
        found[row.finding_id] = row
    return found


def add_costs(rows: Iterable[Cost]) -> Cost:
    """The sum. An unknown price stays unknown when model calls were made."""
    found = tuple(rows)
    known = not any(row.cost_microusd is None and row.model_calls for row in found)
    return Cost(*(sum(getattr(row, name) for row in found) for name in (
        "wall_ms", "container_ms", "model_calls", "input_tokens", "output_tokens")),
        sum(row.cost_microusd or 0 for row in found) if known else None)


@dataclass(frozen=True, slots=True)
class Answer:
    """What one method said about one finding. A check that is ``None`` was never made.

    ``assumptions`` is the worst answer about any assumption: whether it holds, and whether it is filed as
    what it is. ``started_at`` says where the native failure began. ``input_limits`` is about the limits
    listed for that place, and ``setup`` is the worst answer about what the run put in place itself, the
    answers it scripted for outside functions included, or yes if that was nothing. ``problems`` lists
    required evidence that is missing, checks left aside. ``judged_callers`` says that a refutation rests
    on facts about the target's own callers that an agent judged and nothing proved, and ``judged_threads``
    the same about other threads. ``described`` names the functions of the target whose behavior a
    refutation takes from a description instead of their code. ``stops_only`` names those of them where it
    only uses that the function never returns, and a check of the compiled code says the same. ``modelled``
    says that the finding got a Lean statement, or that a tool could compile the code its harness needs.
    """

    finding_id: str
    outcome: str
    reason: str | None = None
    problems: tuple[str, ...] = ()
    statement: CheckAnswer | None = None
    assumptions: CheckAnswer | None = None
    started_at: str | None = None
    input_limits: CheckAnswer | None = None
    setup: CheckAnswer | None = None
    attempt: int = 1
    modelled: bool = True
    basis: DecisionBasis | None = None
    stale_check: bool = False
    judged_callers: bool = False
    judged_threads: bool = False
    described: tuple[str, ...] = ()
    stops_only: tuple[str, ...] = ()
    cost: Cost = Cost()

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any], method: str) -> Answer:
        unknown = sorted(set(raw) - set(cls.__dataclass_fields__))
        if unknown:
            raise ValueError(f"answer has unknown field {unknown[0]}")
        allowed = ((SAYS_REAL, SAYS_NOT_REAL, UNDECIDED) if method in READINGS
                   else (CONFIRMED, REFUTED, UNDECIDED, REMOVED) if method == PIPELINE
                   else (CONFIRMED, REFUTED, UNDECIDED))
        asked = {name: CheckAnswer(raw[name]) if raw.get(name) is not None else None
                 for name in ("statement", "assumptions", "input_limits", "setup")}
        started = raw.get("started_at")
        result = cls(
            raw["finding_id"], one_of(raw["outcome"], allowed, f"{method} outcome"), raw.get("reason"),
            tuple(raw.get("problems", ())), started_at=None if started is None else one_of(
                started, _STARTS, "started_at"),
            attempt=raw.get("attempt", 1), modelled=raw.get("modelled", True),
            basis=DecisionBasis(raw["basis"]) if raw.get("basis") else None,
            stale_check=raw.get("stale_check", False), judged_callers=raw.get("judged_callers", False),
            judged_threads=raw.get("judged_threads", False), described=tuple(raw.get("described", ())),
            stops_only=tuple(raw.get("stops_only", ())),
            cost=Cost.from_mapping(raw["cost"], "answer.cost") if "cost" in raw else Cost(), **asked)
        if extra := sorted(set(result.stops_only) - set(result.described)):
            raise ValueError(f"stops_only names {extra[0]}, which is not in described")
        if method == "sanitizers" and result.outcome == REFUTED:
            return replace(result, problems=(*result.problems, "sanitizers cannot show that a failure is impossible"))
        return result


@dataclass(frozen=True, slots=True)
class Answers:
    """All answers of one method for one list.

    ``total`` counts work shared by several findings once, and ``build`` is what the models cost before
    any finding was judged. ``upkeep`` says what the pipeline reused or made again in a round.
    """

    list_id: str
    method: str
    rows: Mapping[str, Answer]
    upkeep: tuple[Mapping[str, Any], ...] = ()
    total: Cost | None = None
    build: Cost | None = None

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> Answers:
        require_schema(raw, ANSWERS_SCHEMA)
        method = one_of(raw["method"], (PIPELINE, *TOOLS, *READINGS), "method")
        rows = unique_by_finding((Answer.from_mapping(row, method) for row in raw["answers"]), "answers")
        total, build = (Cost.from_mapping(raw[name], f"answers.{name}") if raw.get(name) is not None else None
                        for name in ("total_cost", "build_cost"))
        return cls(raw["list_id"], method, rows, tuple(raw.get("upkeep", ())), total, build)


# -- pipeline bundles ------------------------------------------------------------------------------------


_STARTED_AT = {ReproductionLevel.FUNCTION_HARNESS: "internal", ReproductionLevel.COMPONENT_ENTRY: "entry",
               ReproductionLevel.PROGRAM: "program"}
_WORST_FIRST = (CheckAnswer.NO, CheckAnswer.CANNOT_TELL, None, CheckAnswer.YES)
_BUILD = (ItemKind.MODEL, ItemKind.CORRESPONDENCE)
_NOT_YES = "the independent check of "
_NOT_SUPPORTED = "which the independent check did not support"


def _worst(answers: Iterable[CheckAnswer | None], otherwise: CheckAnswer | None) -> CheckAnswer | None:
    return min(answers, key=_WORST_FIRST.index, default=otherwise)


def _state(bundle: RoundBundle, result: DeterminationResult) -> DecisionState:
    """The round's own records, with the settings and environment that the result says it used.

    A bundle does not store those two. The checks therefore show that the result agrees with itself on
    them, not that they were the right ones.
    """
    tested = {row.record for row in result.correspondence if row.level is not CorrespondenceLevel.NONE}
    digests = {row.kind: row.sha256 or "" for rows in (
        result.depends_on, *(row.depends_on for row in bundle.correspondences if row.ref in tested))
        for row in rows if row.kind in (DependencyKind.CHECKER, DependencyKind.SETTINGS, DependencyKind.ENVIRONMENT)}
    named = {use.record for row in bundle.results for use in row.checks if use.record}
    agents = {row.checker for row in bundle.statement_checks if row.ref in named}
    if len(agents) > 1:
        raise ValueError(f"{bundle.record.round_id} mixes the answers of {len(agents)} checking agents")
    proved = {use.proof for use in result.facts if use.proof and use.problem is None}
    checker = result.proof.checker if result.proof else next(
        (row.proof.checker for row in bundle.fact_proofs if row.ref in proved and row.proof), Tool(
            next((row.subject for row in result.depends_on if row.kind is DependencyKind.CHECKER), "none"), "",
            digests.get(DependencyKind.CHECKER, "")))
    return DecisionState(
        bundle.contract, bundle.manifest, CallGraph(bundle.inventory),
        {row.function_id: row for row in bundle.correspondences}, checker,
        digests.get(DependencyKind.SETTINGS, ""), digests.get(DependencyKind.ENVIRONMENT, ""),
        index_checks(bundle.statement_checks, next(iter(agents), None)), index_facts(bundle.fact_proofs, checker))


def _shares(bundle: RoundBundle) -> tuple[dict[str, Cost], Cost, Cost]:
    """Cost per finding with shared work divided, the cost no finding can be charged with, and the build cost."""
    names: dict[str, set[object]] = {
        row.claim.id: {row.claim.id, row.ref, row.proposition, row.proposition.id if row.proposition else None,
                       *(use.record for use in row.checks), *(use.assumption_id for use in row.assumptions),
                       *(use.proof for use in row.facts)} - {None}
        for row in bundle.results}
    shares: dict[str, list[Cost]] = {key: [] for key in names}
    shared, build = [], []
    for item in bundle.record.items:
        if item.kind in _BUILD:
            build.append(item.cost)
            continue
        users = [key for key, known in names.items() if item.subject in known or item.current in known]
        if not users:
            shared.append(item.cost)
        for key in users:
            shares[key].append(_part(item.cost, len(users)))
    return {key: add_costs(rows) for key, rows in shares.items()}, add_costs(shared), add_costs(build)


def _part(cost: Cost, among: int) -> Cost:
    return Cost(**{name: value if value is None else value // among for name, value in asdict(cost).items()})


def _rests_on(bundle: RoundBundle, result: DeterminationResult) -> dict[str, Any]:
    """What a refutation takes from the target's own code without a proof, as the labels of an ``Answer``.

    A function whose compiled body the models leave out counts as described even if the contract calls its
    assumption a library fact. One without a known body counts too, so that doubt cannot help the pipeline.
    Bodies that come from outside the target, such as a system header, do not.
    """
    if result.outcome is not Outcome.REFUTED:
        return {}
    known, functions = assumption_index(bundle.contract, bundle.manifest), CallGraph(bundle.inventory).rows
    left_out = {row.key: row for row in bundle.manifest.boundary_functions}
    callers, threads, described = False, False, set[str]()
    for use in result.assumptions:
        item = known.get(use.assumption_id)
        if item is None or item.internal:
            continue
        subjects = {row.subject for row in item.describes}
        for name in subjects & left_out.keys():
            bodies = ([functions[name]] if name in functions else []) if left_out[name].unit else [
                row for row in functions.values() if row.linkage_name == name]
            described |= {_place(row) for row in bodies if row.in_target} if bodies else {f"{name} (source not known)"}
        if use.support is not AssumptionSupport.JUDGED:
            continue
        if item.kind is AssumptionKind.CONCURRENCY:
            threads = True
        elif item.differs_by_program:
            callers = True
        else:
            described |= {_place(functions[key]) for key in subjects & functions.keys() if functions[key].in_target}
    return {"judged_callers": callers, "judged_threads": threads, "described": tuple(sorted(described))}


def _place(row: FunctionFingerprint) -> str:
    return f"{row.qualified_name} ({row.source_path or 'source not known'})"


def _answer(bundle: RoundBundle, result: DeterminationResult, proposition: FrozenProposition | None,
            cost: Cost) -> Answer:
    claim = next(row for row in bundle.claims.claims if row.claim_id == result.claim.id)
    problems: tuple[str, ...] = ()
    stale = False
    if result.outcome is not Outcome.CODE_REMOVED:  # The bundle check covers removals.
        state = _state(bundle, result) if proposition else None
        problems = tuple(row for row in check_determination(result, claim, proposition, state)
                         if not row.startswith(_NOT_YES) and not row.endswith(_NOT_SUPPORTED))
        stale = proposition is not None and state is not None and (
            result.checks != check_uses(proposition, state, result.run_use))
    said = {subject: {row.subject_id: row.answer for row in result.checks if row.subject is subject}
            for subject in CheckSubject}
    tries = [row.attempt for row in bundle.statement_checks for use in result.checks
             if use.subject is CheckSubject.LEAN_STATEMENT and use.record == row.ref]
    native = result.counterexample.native if result.counterexample else None
    return Answer(
        result.claim.id, result.outcome.value,
        result.undecided_reason.value if result.undecided_reason else None, problems,
        statement=_worst(said[CheckSubject.LEAN_STATEMENT].values(), None),
        assumptions=_worst((*said[CheckSubject.ASSUMPTION].values(), *(
            said[CheckSubject.ASSUMPTION_KIND].values() if result.outcome is Outcome.REFUTED else ())), CheckAnswer.YES),
        started_at=_STARTED_AT[native.level] if native else None,
        input_limits=_worst(said[CheckSubject.INPUT_LIMITS].values(), None),
        setup=_worst((*(said[CheckSubject.ASSUMPTION].get(name) for name in native.setup),
                      *said[CheckSubject.OUTSIDE_ANSWER].values()), CheckAnswer.YES)
        if native else None, attempt=max(tries, default=1),
        modelled=proposition is not None, basis=result.basis, stale_check=stale,
        cost=cost, **_rests_on(bundle, result))


def _joined(first: Answer, second: Answer) -> Answer:
    """One answer from two components. The more decided one counts, and a contradiction counts as neither."""
    decided = [row for row in (first, second) if row.outcome != UNDECIDED]
    cost = add_costs((first.cost, second.cost))
    if len({row.outcome for row in decided}) > 1:  # Kept as a dismissal, so that it still counts for safety.
        found = min(decided, key=lambda row: (REFUTED, REMOVED, CONFIRMED).index(row.outcome))
        return replace(found, cost=cost, problems=(*found.problems, "another component decided it differently"))
    return replace(decided[0] if decided else first if first.modelled else second, cost=cost)


def _upkeep(items: Iterable[RoundItem], never_modelled: set[str]) -> tuple[Mapping[str, Any], ...]:
    rows: dict[tuple[str, str], list[Cost]] = {}
    for item in items:
        if item.kind is not ItemKind.DECISION or item.subject not in never_modelled:
            rows.setdefault((item.kind.value, item.disposition.value), []).append(item.cost)
    return tuple({"kind": kind, "disposition": disposition, "items": len(costs), "cost": asdict(add_costs(costs))}
                 for (kind, disposition), costs in sorted(rows.items()))


def answers_from_bundles(list_id: str, bundles: Sequence[RoundBundle], lists: Mapping[str, str]) -> Answers:
    """The pipeline's answers to the findings of some published lists, given as list ID and digest.

    There is one bundle per component contract and snapshot.
    """
    rows: dict[str, Answer] = {}
    unshared, build, items = [], [], []
    for bundle in bundles:
        sources = {row.source_id: row.sha256 for row in bundle.claims.sources}
        wrong = sorted(key for key in sources.keys() & lists.keys() if sources[key] != lists[key])
        if wrong:
            raise ValueError(f"{bundle.record.round_id} read a different version of {wrong[0]}")
        asked = {row.claim_id for row in bundle.claims.claims if row.source_id in lists}
        propositions = {row.ref: row for row in bundle.propositions}
        costs, spare, built = _shares(bundle)
        unshared.append(spare)
        build.append(built)
        items.extend(bundle.record.items)
        for result in bundle.results:
            key = result.claim.id
            if key not in asked:
                continue
            found = _answer(bundle, result, propositions[result.proposition] if result.proposition else None,
                            costs[key])
            rows[key] = _joined(rows[key], found) if key in rows else found
    never = {key for key, row in rows.items() if not row.modelled and row.outcome == UNDECIDED}
    return Answers(list_id, PIPELINE, rows, _upkeep(items, never),
                   add_costs((*(row.cost for row in rows.values()), *unshared)), add_costs(build))


def read_bundles(list_id: str, list_sha256: str, rows: Iterable[Mapping[str, str]], folder: Path) -> Answers:
    return answers_from_bundles(
        list_id, [load_bundle(folder / row["path"], row["sha256"]) for row in rows], {list_id: list_sha256})
