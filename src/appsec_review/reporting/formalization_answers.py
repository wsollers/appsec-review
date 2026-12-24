"""What each compared method said about each finding, in one format.

The Lean pipeline's answers are read from its saved runs. Every other method supplies a file in the
same format, so the scorer holds all of them to one standard. The rules are in
``docs/processes/formalization-value-evaluation.md``.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Collection, Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass, field, replace
import json
from pathlib import Path
import re
from typing import Any

from appsec_review.lean.determination.acceptance import check_determination, check_uses
from appsec_review.lean.determination.bundle import (
    Opened,
    RoundBundle,
    SavedPart,
    load_bundle,
    recorded_disagreements,
    recorded_tests,
)
from appsec_review.lean.determination.claims import Claim, ClaimSet
from appsec_review.lean.determination.component import ExternalAssumption
from appsec_review.lean.determination.dependencies import DecisionState
from appsec_review.lean.determination.description_tests import DescriptionRecord
from appsec_review.lean.determination.disagreements import KnownDisagreements, ModeledPart
from appsec_review.lean.determination.facts import NOT_ATTEMPTED, index_facts
from appsec_review.lean.determination.identity import Agent, Cost, SnapshotRef, Tool
from appsec_review.lean.determination.inventory import CallGraph, FunctionFingerprint
from appsec_review.lean.determination.model import assumption_index
from appsec_review.lean.determination.proposition import FrozenProposition
from appsec_review.lean.determination.result import AssumptionUse, DeterminationResult, SharedPart
from appsec_review.lean.determination.rounds import RoundItem
from appsec_review.lean.determination.run_record import (
    JobState,
    RunRecord,
    items_of,
    load_run,
    previous_parts,
)
from appsec_review.lean.determination.shared import shared_problems
from appsec_review.lean.determination.statement_check import StatementCheck, index_checks, index_failures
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
    StandingAssumption,
    UndecidedReason,
)
from appsec_review.reporting.formalization_attempts import (
    ENDED,
    OTHER_PROJECTS_IMAGE,
    ROUND_JOB,
    attempt_folder,
    attempts_without_round,
    builds_without_round,
    check_builds,
    check_contracts,
    check_other_projects,
    ran_again,
    read_attempts,
    saved_round,
)
from appsec_review.runtime.artifacts import sanitize_instance_slug

ANSWERS_SCHEMA = "appsec-review/formalization-answers/1"
RUN_FOLDER, ROUNDS_FOLDER = "lean_run_record", "lean_round_bundle"
INTAKE_JOB, CLAIM_FILE = "job_lean_claim_intake", Path("lean_claim_set", "lean-claim-set.json")
INTAKE_FILE = Path("lean_claim_intake", "lean-claim-intake.json")
NO_SAVED_ROUND = "no_saved_round"
CHECKER = ("provider", "model", "prompt_sha256")  # The last is the hash of its instructions and settings.

PIPELINE = "pipeline"
TOOLS = ("cbmc", "esbmc", "sanitizers")
REFUTING_TOOLS = ("cbmc", "esbmc")
READINGS = ("model_reading", "existing_review")
SAYS_REAL, SAYS_NOT_REAL = "says_real", "says_not_real"
CONFIRMED, REFUTED = Outcome.CONFIRMED.value, Outcome.REFUTED.value
UNDECIDED, REMOVED = Outcome.UNDECIDED.value, Outcome.CODE_REMOVED.value
# A tool that never got a harness, because a content filter stopped the session writing it or those before it.
NOT_TESTED, NOT_TESTED_REASONS = "not_tested", ("blocked", "not_started")
_STARTS = ("entry", "program", "internal")


def agent_name(row: Mapping[str, str]) -> str:
    """One version of a checking agent. Another prompt or setting makes it another agent."""
    return " ".join(row[name] for name in CHECKER)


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
    the same about other threads. ``callers_rule_out_input`` says that one of those facts about callers leaves
    out the very input the finding describes. ``described`` names the functions the project wrote whose behavior a
    refutation takes from a description instead of their code. ``stops_only`` names those of them where it
    only uses that the function never returns, and a check of the compiled code says the same.
    ``third_party`` names the libraries it takes the behavior of a function from. ``object_facts`` says that it
    rests on a fact about an object, which leaves aside writes from memory errors elsewhere. ``untried_code`` says
    that it rests on a model with code that no input of its comparison ran, or with no record of what they ran.
    ``outside_answers_by`` names the agents on whose yes a confirmation needs an answer that the search chose for an
    outside function, each as ``agent_name`` writes it. ``modelled`` says that the finding got a Lean statement, or
    that a tool could compile the code its harness needs. The outcome
    ``not_tested`` is for a tool whose harness nobody could write, because the writing session was blocked or never
    started. It says nothing about the tool, unlike ``undecided``. ``harness_by`` is the model that wrote the harness or
    native test, or that gave a reason for leaving it out. ``favourable`` marks an undecided answer of CBMC or ESBMC
    that is a refutation in the reading of its result that is best for the tool, if the finding is not real.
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
    callers_rule_out_input: bool = False
    described: tuple[str, ...] = ()
    stops_only: tuple[str, ...] = ()
    third_party: tuple[str, ...] = ()
    object_facts: bool = False
    untried_code: bool = False
    outside_answers_by: tuple[str, ...] = ()
    harness_by: str | None = None
    favourable: bool = False
    cost: Cost = Cost()

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any], method: str) -> Answer:
        unknown = sorted(set(raw) - set(cls.__dataclass_fields__))
        if unknown:
            raise ValueError(f"answer has unknown field {unknown[0]}")
        allowed = ((SAYS_REAL, SAYS_NOT_REAL, UNDECIDED) if method in READINGS
                   else (CONFIRMED, REFUTED, UNDECIDED, REMOVED) if method == PIPELINE
                   else (CONFIRMED, REFUTED, UNDECIDED, NOT_TESTED))
        if raw["outcome"] == NOT_TESTED:
            one_of(raw.get("reason"), NOT_TESTED_REASONS, "reason of a finding that was not tested")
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
            judged_threads=raw.get("judged_threads", False),
            callers_rule_out_input=raw.get("callers_rule_out_input", False), described=tuple(raw.get("described", ())),
            stops_only=tuple(raw.get("stops_only", ())), third_party=tuple(raw.get("third_party", ())),
            object_facts=raw.get("object_facts", False),
            outside_answers_by=tuple(raw.get("outside_answers_by", ())), harness_by=raw.get("harness_by"),
            favourable=raw.get("favourable", False),
            cost=Cost.from_mapping(raw["cost"], "answer.cost") if "cost" in raw else Cost(), **asked)
        if extra := sorted(set(result.stops_only) - set(result.described)):
            raise ValueError(f"stops_only names {extra[0]}, which is not in described")
        if result.callers_rule_out_input and not result.judged_callers:
            raise ValueError("callers_rule_out_input is set without judged_callers")
        if result.outside_answers_by and (method, result.outcome) != (PIPELINE, CONFIRMED):
            raise ValueError("outside_answers_by is only for a finding that the pipeline confirmed")
        if result.harness_by and (method not in TOOLS or result.outcome == NOT_TESTED):
            raise ValueError("harness_by is only for a tool that tested the finding")
        if result.favourable and (method not in REFUTING_TOOLS or result.outcome != UNDECIDED):
            raise ValueError("favourable is only for a finding that CBMC or ESBMC left undecided")
        if method == "sanitizers" and result.outcome == REFUTED:
            return replace(result, problems=(*result.problems, "sanitizers cannot show that a failure is impossible"))
        return result


def _repeated(raw: Iterable[Mapping[str, Any]], method: str, rows: Mapping[str, Answer]) -> tuple[Mapping[str, Any], ...]:
    """The harnesses or tests of a tool that were corrected once, with the results of both runs."""
    found = tuple(raw)
    if found and method not in TOOLS:
        raise ValueError("repeated is only for a tool that runs a harness or test")
    for row in found:
        if row["finding_id"] not in rows or not row["corrected"]:
            raise ValueError(f"repeated needs an answer about {row['finding_id']} and what was corrected")
        for name in ("first", "second"):
            one_of(row[name]["outcome"], ("holds", "fails", UNDECIDED), f"outcome of the {name} run")
    if len({row["finding_id"] for row in found}) < len(found):
        raise ValueError("a harness or test may be corrected only once")
    return found


@dataclass(frozen=True, slots=True)
class Answers:
    """All answers of one method for one list.

    ``total`` counts work shared by several findings once, and ``build`` is what the models cost before
    any finding was judged. ``refused`` is what models used up in sessions that they refused to finish, which
    ``total`` leaves out. ``upkeep`` says what the pipeline reused or made again in a round, and ``runs``
    whether each run it was read from finished, with the attempts of its jobs. ``second`` has the answers of a
    second attempt after a broad failure. They count only for the findings in ``stopped``. ``repeated`` has both
    results of each harness or test that was corrected once, and ``note`` is what a reader has to know about how
    these answers came about.
    """

    list_id: str
    method: str
    rows: Mapping[str, Answer]
    upkeep: tuple[Mapping[str, Any], ...] = ()
    total: Cost | None = None
    build: Cost | None = None
    refused: Cost | None = None
    runs: tuple[Mapping[str, Any], ...] = ()
    second: Mapping[str, Answer] = field(default_factory=dict)
    stopped: frozenset[str] = frozenset()
    repeated: tuple[Mapping[str, Any], ...] = ()
    note: str | None = None

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> Answers:
        require_schema(raw, ANSWERS_SCHEMA)
        method = one_of(raw["method"], (PIPELINE, *TOOLS, *READINGS), "method")
        rows = unique_by_finding((Answer.from_mapping(row, method) for row in raw["answers"]), "answers")
        total, build, refused = (Cost.from_mapping(raw[name], f"answers.{name}") if raw.get(name) is not None else None
                                 for name in ("total_cost", "build_cost", "refused_cost"))
        return cls(raw["list_id"], method, rows, tuple(raw.get("upkeep", ())), total, build, refused,
                   repeated=_repeated(raw.get("repeated", ()), method, rows), note=raw.get("note"))


# -- pipeline runs ---------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class BundledLibrary:
    """A library whose copy the target carries. The project wrote the functions that it ``changed``."""

    folder: str
    library: str
    changed: tuple[str, ...] = ()

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> BundledLibrary:
        if not raw["folder"].endswith("/"):
            raise ValueError(f"the folder of {raw['library']} must end with a slash")
        return cls(raw["folder"], raw["library"], tuple(raw["changed"]))

    def has(self, row: FunctionFingerprint) -> bool:
        return (row.source_path or "").startswith(self.folder) and row.qualified_name not in self.changed


_STARTED_AT = {ReproductionLevel.FUNCTION_HARNESS: "internal", ReproductionLevel.COMPONENT_ENTRY: "entry",
               ReproductionLevel.PROGRAM: "program"}
_WORST_FIRST = (CheckAnswer.NO, CheckAnswer.CANNOT_TELL, None, CheckAnswer.YES)
_BUILD = (ItemKind.MODEL, ItemKind.CORRESPONDENCE)
_BUILD_JOBS = ("job_lean_model_generation", "job_lean_correspondence")
_TOOL_FAILED = (UndecidedReason.TOOL_FAILURE, UndecidedReason.WAITING_FOR_RECHECK)
# Why the work on a claim ended early. A claim that used up a limit had its attempt, the others did not.
FAILED_TOOL, NEVER_TRIED, USED_UP_LIMIT = "failed_tool", "never_tried", "used_up_limit"
# The share of the covered claims that must have missed their attempt before the failed jobs may run once more.
BROAD_FAILURE = 0.10
_NOT_YES = "the independent check of "
_NOT_SUPPORTED = "which the independent check did not support"
_STANDARD = {"C++ standard library": ("C++ library", "C++ standard library"),
             "C standard library": ("C library", "C standard library")}


def _worst(answers: Iterable[CheckAnswer | None], otherwise: CheckAnswer | None) -> CheckAnswer | None:
    return min(answers, key=_WORST_FIRST.index, default=otherwise)


def _cut_off(result: DeterminationResult) -> str | None:
    """A claim is also never tried if it needs a fact about an object that nobody tried to prove."""
    reason = result.undecided_reason
    if reason in _TOOL_FAILED:
        return FAILED_TOOL
    if reason is UndecidedReason.NOT_REACHED or (reason is UndecidedReason.INTERNAL_FACT_NOT_PROVED and any(
            use.problem == NOT_ATTEMPTED for part in (result, *result.shared) for use in part.facts)):
        return NEVER_TRIED
    return USED_UP_LIMIT if reason is UndecidedReason.RESOURCE_LIMIT else None


@dataclass(frozen=True, slots=True)
class _Run:
    """The parts of one saved run. A decision about one contract can rest on proofs and checks of another."""

    parts: tuple[SavedPart, ...]
    bundles: Mapping[str, RoundBundle]
    graphs: Mapping[str, CallGraph]
    checks: Mapping[str, Mapping[str, StatementCheck]]
    failures: Mapping[str, Mapping[str, tuple[StatementCheck, ...]]]
    tested: Mapping[str, DescriptionRecord]
    disagreements: KnownDisagreements
    problems: tuple[str, ...]

    @classmethod
    def of(cls, parts: Sequence[SavedPart]) -> _Run:
        bundles = {part.contract.contract_id: part for part in parts if isinstance(part, RoundBundle)}
        named = {use.record for part in bundles.values() for row in part.results
                 for rows in (row, *row.shared) for use in rows.checks if use.record}
        agents: dict[bool, set[Agent]] = {False: set(), True: set()}
        for row in (row for part in bundles.values() for row in part.statement_checks if row.ref in named):
            agents[row.subject is CheckSubject.FAILURE_CLASS].add(row.checker)
        for found in agents.values():
            if len(found) > 1:
                raise ValueError(f"{parts[0].round_id} and its run mix the answers of {len(found)} checking agents")
        checkers = {subject: agent for subject in CheckSubject for agent in agents[
            subject is CheckSubject.FAILURE_CLASS]} or None
        graphs = {name: CallGraph(part.inventory) for name, part in bundles.items()}
        return cls(tuple(parts), bundles, graphs,
                   {name: index_checks(part.statement_checks, checkers) for name, part in bundles.items()},
                   {name: index_failures(part.statement_checks, checkers) for name, part in bundles.items()},
                   recorded_tests(bundles.values()), KnownDisagreements.of(
                       recorded_disagreements(bundles.values()), (ModeledPart(
                           part.manifest, graphs[name], part.correspondences) for name, part in bundles.items()),
                       (row for part in bundles.values() for row in part.kept_clearances)),
                   shared_problems(bundles.values()))

    def state(self, contract_id: str, result: DeterminationResult) -> DecisionState:
        """The run's own records, with the settings and environment that the result says it used.

        A bundle does not store those two. The checks therefore show that the result agrees with itself on
        them, not that they were the right ones.
        """
        everything, bundles = (result, *result.shared), self.bundles.values()
        tested = {row.record for part in everything for row in part.correspondence
                  if row.level is not CorrespondenceLevel.NONE}
        digests = {row.kind: row.sha256 or "" for rows in (result.depends_on, *(
            row.depends_on for part in bundles for row in part.correspondences if row.ref in tested))
            for row in rows if row.kind in (DependencyKind.CHECKER, DependencyKind.SETTINGS, DependencyKind.ENVIRONMENT)}
        proved = {use.proof for part in everything for use in part.facts if use.proof and use.problem is None}
        proofs = [*([result.proof] if result.proof else ()),
                  *(row.proof for part in bundles for row in part.fact_proofs if row.ref in proved and row.proof)]
        checker = next((row.checker for row in proofs), Tool(
            next((row.subject for row in result.depends_on if row.kind is DependencyKind.CHECKER), "none"), "",
            digests.get(DependencyKind.CHECKER, "")))
        library = next((row.library_sha256 for row in proofs if row.library_sha256), None)
        states = {name: DecisionState(
            part.contract, part.manifest, self.graphs[name], {row.function_id: row for row in part.correspondences},
            checker, digests.get(DependencyKind.SETTINGS, ""), digests.get(DependencyKind.ENVIRONMENT, ""),
            self.checks[name], index_facts(part.fact_proofs, checker, library), proof_library_sha256=library,
            failures=self.failures[name], description_tests=self.tested, disagreements=self.disagreements)
            for name, part in self.bundles.items()}
        return replace(states.pop(contract_id), others=states)

    def assumed(self, contract_id: str, result: DeterminationResult) -> Iterable[
            tuple[RoundBundle, CallGraph, Sequence[AssumptionUse]]]:
        """The assumptions a result rests on, with the contract that states them."""
        for name, uses in ((contract_id, result.assumptions),
                           *((part.contract.id, part.assumptions) for part in result.shared)):
            if name in self.bundles:  # Without its bundle the result has a problem and decides nothing.
                yield self.bundles[name], self.graphs[name], uses


def _named(row: DeterminationResult | SharedPart) -> set[object]:
    return {*(use.record for use in row.checks), *(use.assumption_id for use in row.assumptions),
            *(use.proof for use in row.facts)} - {None}


def _shares(run: _Run, counted: Collection[RoundItem] = ()) -> tuple[list[dict[str, Cost]], Cost, Cost]:
    """Cost per finding of each part with shared work divided, the cost of no finding, and the build cost.

    A proof or check that decisions about several contracts use is divided among all of them. Work that was
    ``counted`` before is left out.
    """
    users: list[dict[tuple[int, str], set[object]]] = [{} for _ in run.parts]
    where = {part.contract.contract_id: at for at, part in enumerate(run.parts) if isinstance(part, RoundBundle)}
    for at, part in enumerate(run.parts):
        for row in part.results:
            key = at, row.claim.id
            users[at][key] = {row.claim.id, row.ref, *_named(row), *(
                (row.proposition, row.proposition.id) if row.proposition else ())}
            for other in row.shared:
                if other.contract.id in where:
                    users[where[other.contract.id]][key] = _named(other)
    shares: list[dict[str, list[Cost]]] = [{row.claim.id: [] for row in part.results} for part in run.parts]
    spare, build = [], []
    for part, known in zip(run.parts, users, strict=True):
        for item in items_of(part):
            if item in counted:
                continue
            if item.kind in _BUILD:
                build.append(item.cost)
                continue
            using = [key for key, names in known.items() if item.subject in names or item.current in names]
            if not using:
                spare.append(item.cost)
            for at, claim_id in using:
                shares[at][claim_id].append(_part(item.cost, len(using)))
    return [{key: add_costs(rows) for key, rows in found.items()} for found in shares], add_costs(spare), add_costs(build)


def _part(cost: Cost, among: int) -> Cost:
    return Cost(**{name: value if value is None else value // among for name, value in asdict(cost).items()})


def _rests_on(run: _Run, part: SavedPart, result: DeterminationResult,
              bundled: Sequence[BundledLibrary]) -> dict[str, Any]:
    """What a refutation takes from code without a proof, as the labels of an ``Answer``.

    A function whose compiled body the models leave out counts as described even if the contract calls its
    assumption a library fact. A function of a library, linked or bundled, is third-party code instead. If the
    models leave out a body that is not known, the function counts as described, so doubt cannot help the pipeline.
    A library that a limit of the models trusts is third-party code too.
    A described function only stops the program if its compiled code confirms that it never returns and the
    assumption states nothing else for the proof. The result lists the conditions that leave out the reported
    input; of these, only a judged one about callers makes them rule out the input. The result also says that it
    relies on a fact about an object, here or in another contract, and one that hides this cannot be read.
    """
    if result.outcome is not Outcome.REFUTED or not isinstance(part, RoundBundle):
        return {}
    callers, threads, described, effects, libraries = False, False, set[str](), set[str](), set[str]()
    left_out_input = {row.assumption_id for row in result.ruled_out_inputs or ()}
    never_arrives = False

    def sort(row: FunctionFingerprint, item: ExternalAssumption, only_stops: bool) -> None:
        library = next((copy.library for copy in bundled if copy.has(row)), None)
        if row.in_target and library is None:
            name = f"{row.qualified_name} ({row.source_path or 'source not known'})"
            described.add(name)
            if not only_stops:
                effects.add(name)
        else:
            libraries.add(library or _library_name(item))

    for bundle, graph, uses in run.assumed(part.contract.contract_id, result):
        known, functions = assumption_index(bundle.contract, bundle.manifest), graph.rows
        # An assumption names an exported function by its symbol, or by the inventory key of each version.
        names = [(row, {row.key, *(body.key for body in row.bodies if body.key)})
                 for row in bundle.manifest.boundary_functions]
        left_out = {name for _, all_names in names for name in all_names}
        stops = {(said, name) for row, all_names in names if row.never_returns for name in all_names
                 for said in row.said_to_end if known[said].lean_expr is None}
        for use in uses:
            libraries.update(row.name for row in use.third_party)
            item = known.get(use.assumption_id)
            if item is None or item.internal:
                continue
            subjects = {row.subject for row in item.describes}
            called = {row.subject for row in item.describes if row.kind is DependencyKind.LIBRARY}
            for symbol in subjects & left_out | called:
                bodies = [functions[symbol]] if symbol in functions else [
                    row for row in functions.values() if row.linkage_name == symbol]
                for row in bodies:
                    sort(row, item, (item.assumption_id, symbol) in stops)
                if not bodies and symbol in left_out:
                    described.add(f"{symbol} (source not known)")
                    effects.add(f"{symbol} (source not known)")
                elif not bodies:
                    libraries.add(_library_name(item))
            if use.support is not AssumptionSupport.JUDGED:
                continue
            if item.kind is AssumptionKind.CONCURRENCY:
                threads = True
            elif item.differs_by_program:
                callers = True
                never_arrives |= bundle is part and item.assumption_id in left_out_input
            else:
                for key in subjects & functions.keys():
                    if functions[key].in_target:
                        sort(functions[key], item, (item.assumption_id, key) in stops)
    return {"judged_callers": callers, "judged_threads": threads, "callers_rule_out_input": never_arrives,
            "described": tuple(sorted(described)),
            "stops_only": tuple(sorted(described - effects)), "third_party": tuple(sorted(libraries)),
            "object_facts": StandingAssumption.NO_EARLIER_MEMORY_ERROR in result.standing_assumptions,
            "untried_code": any(
                row.level is not CorrespondenceLevel.PROVEN
                and (row.lines is None or bool(row.lines.not_reached or row.lines.unplaced))
                for rows in (result, *result.shared) for row in rows.correspondence)}


def _library_name(item: ExternalAssumption) -> str:
    """The library as the contract names it. Contracts word the two standard libraries in many ways."""
    said = item.guarantor_detail
    return next((name for name, words in _STANDARD.items() if any(word in said for word in words)),
                re.split(r"[,;(]|\.\s|\s\d", said)[0].strip())


def _answer(run: _Run, part: SavedPart, result: DeterminationResult, proposition: FrozenProposition | None, cost: Cost,
            bundled: Sequence[BundledLibrary]) -> Answer:
    claim = next(row for row in part.claims.claims if row.claim_id == result.claim.id)
    problems: tuple[str, ...] = ()
    stale = False
    if result.outcome is not Outcome.CODE_REMOVED:  # Reading the run covers removals.
        state = run.state(part.contract.contract_id, result) if proposition and isinstance(part, RoundBundle) else None
        problems = tuple(row for row in check_determination(result, claim, proposition, state)
                         if not row.startswith(_NOT_YES) and f": {_NOT_YES}" not in row and not row.endswith(_NOT_SUPPORTED))
        if isinstance(part, RoundBundle):
            problems += tuple(row for row in run.problems if row.startswith(
                f"{part.contract.contract_id}: result {result.result_id} "))
        stale = proposition is not None and state is not None and (
            result.checks != check_uses(claim, proposition, state, result.run_use))
    said = {subject: {row.subject_id: row.answer for row in result.checks if row.subject is subject}
            for subject in CheckSubject}
    relied = (CheckSubject.ASSUMPTION, *((CheckSubject.ASSUMPTION_KIND, CheckSubject.REPORTED_INPUT)
                                         if result.outcome is Outcome.REFUTED else ()))
    tries = [row.attempt for row in part.statement_checks for use in result.checks
             if use.subject is CheckSubject.LEAN_STATEMENT and use.record == row.ref]
    native = result.counterexample.native if result.counterexample else None
    scripted = {use.record for use in result.checks if use.subject is CheckSubject.OUTSIDE_ANSWER} if (
        result.outcome is Outcome.CONFIRMED) else set()
    return Answer(
        result.claim.id, result.outcome.value,
        result.undecided_reason.value if result.undecided_reason else None, problems,
        statement=_worst((*said[CheckSubject.LEAN_STATEMENT].values(), *said[CheckSubject.FAILURE_CLASS].values()), None),
        assumptions=_worst((row.answer for rows in (result, *result.shared) for row in rows.checks
                            if row.subject in relied), CheckAnswer.YES),
        started_at=_STARTED_AT[native.level] if native else None,
        input_limits=_worst(said[CheckSubject.INPUT_LIMITS].values(), None),
        setup=_worst((*(said[CheckSubject.ASSUMPTION].get(name) for name in native.setup),
                      *said[CheckSubject.OUTSIDE_ANSWER].values()), CheckAnswer.YES)
        if native else None, attempt=max(tries, default=1),
        outside_answers_by=tuple(map(agent_name, _versions(
            row for saved in run.parts for row in saved.statement_checks if row.ref in scripted))),
        modelled=proposition is not None, basis=result.basis, stale_check=stale,
        cost=cost, **_rests_on(run, part, result, bundled))


def _joined(first: Answer, second: Answer) -> Answer:
    """One answer from two components. The more decided one counts, and a contradiction counts as neither."""
    decided = [row for row in (first, second) if row.outcome != UNDECIDED]
    cost = add_costs((first.cost, second.cost))
    if len({row.outcome for row in decided}) > 1:  # Kept as a dismissal, so that it still counts for safety.
        found = min(decided, key=lambda row: (REFUTED, REMOVED, CONFIRMED).index(row.outcome))
        return replace(found, cost=cost, problems=(*found.problems, "another component decided it differently"))
    # A run on one version of the code says of every finding about another version only that it does not fit.
    # Of two refutations, the one that stands without callers ruling out the reported input says more.
    return replace(max((*decided, first, second), key=lambda row: (
        row.outcome != UNDECIDED, not row.problems, not row.callers_rule_out_input, row.modelled, row.reason != UndecidedReason.SNAPSHOT_MISMATCH)), cost=cost)


def _upkeep(items: Iterable[RoundItem], never_modelled: set[str]) -> tuple[Mapping[str, Any], ...]:
    rows: dict[tuple[str, str], list[Cost]] = {}
    for item in items:
        if item.kind is not ItemKind.DECISION or item.subject not in never_modelled:
            rows.setdefault((item.kind.value, item.disposition.value), []).append(item.cost)
    return tuple({"kind": kind, "disposition": disposition, "items": len(costs), "cost": asdict(add_costs(costs))}
                 for (kind, disposition), costs in sorted(rows.items()))


def answers_from_parts(list_id: str, runs: Iterable[Sequence[SavedPart]], lists: Mapping[str, str],
                       bundled: Sequence[BundledLibrary] = (), jobs: Iterable[JobState] = (),
                       counted: Collection[RoundItem] = ()) -> Answers:
    """The pipeline's answers to the findings of some published lists, given as list ID and digest.

    Each run has one part per component contract, and one for the claims that no saved round has. ``bundled`` are
    the libraries whose copies the target carries. ``jobs`` did work that belongs to no single record. The cost
    leaves out work that was ``counted`` before.
    """
    rows: dict[str, Answer] = {}
    unshared, build, items = [], [], []
    for run in map(_Run.of, runs):
        costs, spare, built = _shares(run, counted)
        unshared.append(spare)
        build.append(built)
        items.extend(item for part in run.parts for item in items_of(part))
        for part, shares in zip(run.parts, costs, strict=True):
            sources = {row.source_id: row.sha256 for row in part.claims.sources}
            wrong = sorted(key for key in sources.keys() & lists.keys() if sources[key] != lists[key])
            if wrong:
                raise ValueError(f"{part.round_id} read a different version of {wrong[0]}")
            asked = {row.claim_id for row in part.claims.claims if row.source_id in lists}
            propositions = {row.ref: row for row in part.propositions}
            for result in part.results:
                key = result.claim.id
                if key not in asked:
                    continue
                found = _answer(run, part, result, propositions[result.proposition] if result.proposition else None,
                                shares[key], bundled)
                rows[key] = _joined(rows[key], found) if key in rows else found
    for job in jobs:
        (build if job.job_id in _BUILD_JOBS else unshared).append(job.shared_cost)
    never = {key for key, row in rows.items() if not row.modelled and row.outcome == UNDECIDED}
    return Answers(list_id, PIPELINE, rows, _upkeep(items, never),
                   add_costs((*(row.cost for row in rows.values()), *unshared)), add_costs(build))


def _versions(checks: Iterable[StatementCheck]) -> list[dict[str, str]]:
    return [dict(zip(CHECKER, row, strict=True)) for row in sorted({
        (row.checker.provider or "", row.checker.model or "", row.checker.prompt_sha256 or "")
        for row in checks if row.subject is not CheckSubject.FAILURE_CLASS})]


def who_answered(checks: Iterable[StatementCheck], results: Iterable[DeterminationResult] = ()) -> dict[str, Any]:
    """Who wrote the statements, who checked them, and on whose yes the refutations among ``results`` rest.

    The agent that names the failures in a finding has instructions of its own, so it is not the checking agent.
    """
    rows = tuple(checks)
    readers = {row.checker for row in rows if row.subject is CheckSubject.FAILURE_CLASS}
    relied = {use.record for result in results if result.outcome is Outcome.REFUTED
              for part in (result, *result.shared) for use in part.checks if use.answer is CheckAnswer.YES}
    return {
        "written_by": sorted({row.author.model for row in rows
                              if row.subject is CheckSubject.LEAN_STATEMENT and row.author.model}),
        "checked_by": _versions(rows), "refutations_rest_on": _versions(row for row in rows if row.ref in relied),
        "failures_read_by": sorted({row.model or "" for row in readers})}


@dataclass(frozen=True, slots=True)
class _Saved:
    """One saved round of a run, with the attempt that wrote it if it still lies in its run folder."""

    record: RunRecord
    parts: Sequence[SavedPart]
    attempt: Path | None

    @classmethod
    def load(cls, output: Path, sha256: str) -> _Saved:
        opened: Opened = {}
        run = load_run(output / RUN_FOLDER, sha256, opened)
        return cls(run.record, previous_parts(run, [load_bundle(
            output / ROUNDS_FOLDER / sanitize_instance_slug(item.contract.id), item.sha256, opened)
            for item in run.record.rounds]), attempt_folder(output))

    @property
    def state(self) -> dict[str, Any]:
        """How the run went. It finished if every job ended, also if a job reported gaps or claims were cut off."""
        unfinished = [row.job_id for row in self.record.jobs if row.status not in ENDED]
        return {
            **who_answered((row for part in self.parts for row in part.statement_checks),
                           (row for part in self.parts for row in part.results)),
            "run_id": self.record.run_id, "attempt": self.attempt.name if self.attempt else None,
            "follows": self.record.previous_run.id if self.record.previous_run else None,
            "finished": not unfinished, "unfinished_jobs": unfinished,
            "contracts_without_round": [row.contract.id for row in self.record.without_round],
            "mostly_unread": [row.build_profile for row in self.record.builds if row.mostly_unread],
            "claims_cut_off": dict(Counter(
                kind for part in self.parts for row in part.results if (kind := _cut_off(row)) is not None)),
            "gaps": {row.job_id: {gap.code.value: gap.count for gap in row.gaps} for row in self.record.jobs if row.gaps}}


def _history(tries: Sequence[_Saved]) -> dict[str, Any]:
    """The attempts of the jobs of one run. ``attempts`` is None if they cannot be known."""
    folders = [row.attempt for row in tries if row.attempt]
    if len(folders) < len(tries):
        if len(tries) > 1:
            raise ValueError(f"the two saved rounds of {tries[0].record.run_id} must be given in their run folder")
        return {"attempts": None, "ran_again": []}
    found = read_attempts(folders, [job.job_id for row in tries for job in row.record.jobs])
    return {"attempts": [asdict(row) for row in found], "ran_again": list(ran_again(found))}


def _without_round(list_id: str, list_sha256: str, output: Path) -> tuple[dict[str, Any], tuple[str, ...]]:
    """How a run went that saved no round, and the claims it had read from the list.

    ``output`` is that of the attempt of ``job_lean_claim_intake``, still in its run folder.
    """
    folder = output.resolve()
    if folder.name != "out" or folder.parents[2].name != INTAKE_JOB:
        raise ValueError(f"{output} is not the output of an attempt of {INTAKE_JOB}")
    run = folder.parents[4]
    claims = ClaimSet.from_mapping(json.loads((folder / CLAIM_FILE).read_bytes()))
    read = {row.source_id: row.sha256 for row in claims.sources}
    if read.get(list_id) != list_sha256:
        raise ValueError(f"{run.name} did not read the published version of {list_id}")
    _check_source(run.name, list_id, SnapshotRef.from_mapping(json.loads((folder / INTAKE_FILE).read_bytes())["snapshot"]),
                  claims.claims)
    attempts = attempts_without_round(run)
    last = {(row.job_id, row.instance): row for row in attempts}
    unfinished = {job_id for (job_id, _), row in last.items() if not row.ended}
    if ROUND_JOB not in {job_id for job_id, _ in last}:
        unfinished.add(ROUND_JOB)
    tries = [run / "jobs" / row.job_id / row.instance / row.attempt_id for row in attempts if row.job_id == ROUND_JOB]
    said = [folder / "gaps.jsonl" for folder in tries if not saved_round(folder)][-1:]
    unusable = ["a round saved later does not count, because jobs before it ran again"] if any(map(saved_round, tries)) else []
    return {
        "run_id": run.name, "attempt": None, "follows": None, "finished": not unfinished,
        "unfinished_jobs": sorted(unfinished), "contracts_without_round": [], "claims_cut_off": {}, "gaps": {},
        "attempts": [asdict(row) for row in attempts], "ran_again": [],
        "nothing_saved": [*(json.loads(line)["reason"] for path in said if path.is_file()
                            for line in path.read_text(encoding="utf-8").splitlines()), *unusable],
    }, tuple(row.claim_id for row in claims.claims if row.source_id == list_id)


def _check_source(run_id: str, list_id: str, reviewed: SnapshotRef, claims: Iterable[Claim]) -> None:
    """Refuse a run that reviewed other source than the list is about. It leaves every claim undecided for that reason."""
    if not any(row.snapshot is not None and row.snapshot.same_source(reviewed)
               for row in claims if row.source_id == list_id):
        raise ValueError(f"{run_id} is no result: no finding on {list_id} is about the source that it reviewed")


def _check_start(output: Path, registered: Mapping[str, Any], known: Mapping[str, Any]) -> None:
    """Refuse a run that was started without what was registered for it."""
    run = output.resolve().parents[4]
    check_contracts(run, registered["target"], registered["contracts_dir"], registered["contracts_sha256"])
    if known.get(OTHER_PROJECTS_IMAGE):
        check_other_projects(run, known[OTHER_PROJECTS_IMAGE])


def _check_earlier(record: RunRecord, continues: str | None) -> None:
    """Refuse a run that continues an earlier one without being named that way: it may lack fixes that only it needs."""
    earlier = record.previous_run.id if record.previous_run else None
    if (earlier or record.follows) and (continues is None or earlier not in (None, continues)):
        raise ValueError(f"{record.run_id} continues {earlier or 'an earlier round'}, and was not named as such")


def read_runs(list_id: str, known: Mapping[str, Any], rows: Iterable[Mapping[str, str]], folder: Path,
              bundled: Sequence[BundledLibrary] = ()) -> Answers:
    """The pipeline's answers from its runs, each given as the output of ``job_lean_round_record`` and a digest.

    The digest is that of the run record, which names the digest of every bundle. A run is refused if a bundle
    is missing or differs, if a claim is in no part of it, if it did not read the list, if it reviewed other source
    than the list is about, if it did not use the contracts or the image that were registered for it, or if it is the
    first one that could not read most files of a build. A run given twice has a second attempt, which is only accepted
    after a broad failure. A run that saved no round is given as the output of ``job_lean_claim_intake`` instead, and
    leaves all its claims undecided.
    """
    runs: dict[str, list[_Saved]] = {}
    lost: dict[str, tuple[dict[str, Any], tuple[str, ...]]] = {}
    named = {row["run_id"]: row for row in known.get("runs", []) if "no_result" not in row}
    commits = {key: [row["pipeline_commit"], *row.get("repaired_commits", ())] for key, row in named.items()}
    for row in rows:
        if "claims" in row:
            state, claims = _without_round(list_id, known["list_sha256"], folder / row["claims"])
            if state["run_id"] not in named:
                raise ValueError(f"{state['run_id']} is not a run that was named for {list_id}")
            _check_start(folder / row["claims"], named[state["run_id"]], known)
            check_builds(state["run_id"], builds_without_round((folder / row["claims"]).resolve().parents[4]),
                         named[state["run_id"]], known["runs"])
            lost[state["run_id"]] = {**state, "commits": commits[state["run_id"]]}, claims
            continue
        saved = _Saved.load(folder / row["path"], row["sha256"])
        run_id = saved.record.run_id
        if list_id not in {source.source_id for part in saved.parts for source in part.claims.sources}:
            raise ValueError(f"{run_id} did not read {list_id}")
        if run_id not in named:
            raise ValueError(f"{run_id} is not a run that was named for {list_id}")
        _check_earlier(saved.record, named[run_id].get("continues"))
        _check_source(run_id, list_id, saved.record.snapshot, (row for part in saved.parts for row in part.claims.claims))
        if saved.attempt:
            _check_start(folder / row["path"], named[run_id], known)
        check_builds(run_id, saved.record.builds, named[run_id], known["runs"])
        runs.setdefault(run_id, []).append(saved)
        if len(runs[run_id]) > 2:
            raise ValueError(f"{run_id} may have one second attempt and no third")
    lists = {list_id: known["list_sha256"]}
    first = replace(
        answers_from_parts(list_id, [tries[0].parts for tries in runs.values()], lists, bundled,
                           [job for tries in runs.values() for job in tries[0].record.jobs]),
        runs=tuple({**row.state, "commits": commits[run_id], **(history if row is tries[0] else {})}
                   for run_id, tries in runs.items() for history in (_history(tries),) for row in tries))
    again = [tries for tries in runs.values() if len(tries) == 2]
    missed = {(row.claim.id, row.undecided_reason) for tries in runs.values() for part in tries[0].parts
              for row in part.results if _cut_off(row) in (FAILED_TOOL, NEVER_TRIED)}
    found = _with_second_attempt(first, again, missed, lists, bundled) if again else first
    if not runs:
        found = replace(found, total=None, build=None)
    # Another run may have read the same claim only to say that it is about another version of the code.
    missing = {key for _, claims in lost.values() for key in claims
               if key not in found.rows or found.rows[key].reason == UndecidedReason.SNAPSHOT_MISMATCH}
    return replace(found, runs=(*found.runs, *(state for state, _ in lost.values())), rows={
        **found.rows, **{key: Answer(key, UNDECIDED, NO_SAVED_ROUND, modelled=False) for key in sorted(missing)}})


def _with_second_attempt(first: Answers, again: Sequence[Sequence[_Saved]], missed: Collection[tuple[str, object]],
                         lists: Mapping[str, str], bundled: Sequence[BundledLibrary]) -> Answers:
    """Take the second attempt's answers to the claims that missed their attempt. Every other answer stays.

    ``missed`` has them with the reason given. A claim that another component decided or tried is not one.
    """
    stopped = {key for key, row in first.rows.items() if (key, row.reason) in missed}
    covered = sum(row.reason != UndecidedReason.NO_COMPONENT_CONTRACT for row in first.rows.values())
    if not stopped or len(stopped) < BROAD_FAILURE * covered:
        raise ValueError(f"{len(stopped)} of {covered} covered claims of {first.list_id} missed their attempt. "
                         "That is too few for a second attempt")
    later = answers_from_parts(
        first.list_id, [tries[1].parts for tries in again], lists, bundled,
        [job for tries in again for job in tries[1].record.jobs if job not in tries[0].record.jobs],
        {item for tries in again for part in tries[0].parts for item in items_of(part)})
    second = {key: row for key, row in later.rows.items() if row.reason != UndecidedReason.SNAPSHOT_MISMATCH}
    used = stopped & second.keys()
    return replace(
        first, rows={**first.rows, **{key: replace(second[key], cost=add_costs((first.rows[key].cost, second[key].cost)))
                                      for key in sorted(used)}},
        total=_sum(first.total, later.total), build=_sum(first.build, later.build),
        second=second, stopped=frozenset(used))


def _sum(*costs: Cost | None) -> Cost:
    return add_costs(cost for cost in costs if cost is not None)
