"""Turn comparison results into correspondence records, and keep the records that still hold.

A record says how strong the evidence is that one model function behaves like the native function.
The strongest level reached here is ``tested``: both sides agreed on every generated input that the
comparison can judge, and it noticed every deliberately wrong model that behaves differently.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from appsec_review.lean.determination.dependencies import (
    DecisionState,
    compare_dependencies,
    correspondence_dependencies,
)
from appsec_review.lean.determination.identity import Cost, OutsideSource, Tool
from appsec_review.lean.determination.model import (
    AgreedErrors,
    Coverage,
    FunctionCorrespondence,
    InconclusiveCases,
    ModelFunction,
    NativeBuild,
    ReplacedCalls,
    TestedEvidence,
)
from appsec_review.lean.determination.vocabulary import CorrespondenceLevel, ModelErrorKind, ModelLimitKind
from appsec_review.lean.extract.inventory import Program, digest, printable, tool
from appsec_review.lean.extract.manifest import model_digest
from appsec_review.lean.extract.outcomes import ERROR_KINDS

from .run import Comparer, Comparison

GENERATOR = "boundary-and-random/1"
#: Reason list items kept in a record. The transcript holds all of them.
SHOWN = 5


@dataclass(frozen=True)
class Harness:
    """What the native side is built and run with, and how many inputs and wrong models are used."""

    compiler: Tool
    image: OutsideSource
    cases: int = 500
    seed: int = 1
    controls: int = 12

    @property
    def sha256(self) -> str:
        """The native environment. A record is redone when it changes."""
        here = Path(__file__).resolve().parent
        files = [p for p in here.iterdir() if p.suffix in (".py", ".cpp", ".h") and p.name not in ("__init__.py", "record.py")]
        files.append(here.parent / "extract" / "harness" / "native_driver.py")
        code = tool("lean-compare", GENERATOR, files)
        settings = (self.cases, self.seed, self.controls)
        return digest(code.sha256, self.compiler.sha256, self.image.sha256, *map(str, settings))


@dataclass
class Correspondences:
    """The records of one component by function ID, and the transcripts of the new ones by digest."""

    records: dict[str, FunctionCorrespondence] = field(default_factory=dict)
    kept: tuple[str, ...] = ()
    transcripts: dict[str, str] = field(default_factory=dict)
    results: dict[str, Comparison] = field(default_factory=dict)


def still_valid(
    state: DecisionState, previous: Mapping[str, FunctionCorrespondence]
) -> tuple[dict[str, FunctionCorrespondence], tuple[ModelFunction, ...]]:
    """Earlier records nothing has changed under, unmodified, and the functions that need a new one."""
    kept: dict[str, FunctionCorrespondence] = {}
    redo = []
    for row in state.manifest.functions:
        if not row.modeled:
            continue
        old = previous.get(row.function_id)
        if old is None or old.unfinished or compare_dependencies(
                old.depends_on, correspondence_dependencies(row.function_id, state)):
            redo.append(row)
        else:
            kept[row.function_id] = old
    return kept, tuple(redo)


#: How the judge begins the reason of a case that ended at a limit of the model.
LIMITS = {
    "the model does not describe this step": ModelLimitKind.UNSUPPORTED_OPERATION,
    "neither side finished": ModelLimitKind.STEP_LIMIT,
}


def _inconclusive(result: Comparison) -> tuple[InconclusiveCases, ...]:
    """The rows of a record. A case with neither a fault nor a limit of the model has no kind."""
    rows: Counter[tuple] = Counter()
    for (kind, reason), cases in result.undecided.items():
        kinds = sorted(ERROR_KINDS.get(kind, ()))
        if not kinds:
            limit = next((v for k, v in LIMITS.items() if reason.startswith(k)), None)
            rows[limit, printable(reason, 2000)] += cases
            continue
        also = f" (also possible: {', '.join(kinds[1:])})" if len(kinds) > 1 else ""
        rows[kinds[0], printable(f"{kind}: {reason}{also}", 2000)] += cases
    ordered = sorted(rows.items(), key=lambda item: (item[0][0] or "", item[0][1]))
    return tuple(InconclusiveCases(kind, n, reason) for (kind, reason), n in ordered)


def _agreed_errors(result: Comparison) -> tuple[AgreedErrors, ...]:
    """An agreed abort is not undefined behaviour and has no kind."""
    rows: Counter[ModelErrorKind] = Counter()
    for (kind, _), cases in result.kinds.items():
        if kind:
            rows[min(ERROR_KINDS[kind])] += cases
    return tuple(AgreedErrors(kind, n) for kind, n in sorted(rows.items()))


def _replaced(result: Comparison) -> tuple[ReplacedCalls, ...]:
    """The functions outside the model that it can call, with the number of answers that stood in for each and the
    assumptions about it."""
    about: dict[str, list[str]] = {}
    for name, checks in sorted(result.described.items()):
        about.setdefault(checks.symbol, []).append(name)
    rows = []
    for symbol in sorted({*result.recorded, *result.chosen}):
        names = about.get(symbol, [])
        one, more = (names[0], ()) if len(names) == 1 else (None, tuple(names))
        left = sorted({printable(x, 2000) for name in names for x in result.untried.get(name, ())}) if result.chosen[symbol] else ()
        rows.append(ReplacedCalls(symbol, one, result.recorded[symbol], result.chosen[symbol], more, tuple(left)))
    return tuple(rows)


def tested_evidence(result: Comparison) -> TestedEvidence:
    """The evidence of a comparison that ran."""
    wrong = result.wrong_models
    missed = result.regions - result.covered
    return TestedEvidence(
        generator=GENERATOR,
        seed=result.seed,
        compared=result.compared,
        agreed=result.agreed,
        disagreed=result.mismatch_count,
        failed=sum(result.failed.values()),
        agreed_errors=_agreed_errors(result),
        inconclusive=_inconclusive(result),
        coverage=Coverage(
            "basic-blocks", result.covered, max(1, result.regions), tuple(f"line {n}" for n in result.lines_missed[:missed])
        ),
        negative_controls=len(wrong),
        negative_controls_detected=sum(c.detected for c in wrong),
        undetected_controls=tuple(c.name for c in wrong if not c.detected),
        unexercised_controls=tuple(result.unexercised),
        unjudged_controls=tuple(result.unjudged),
        transcript_sha256=result.transcript_sha256,
        replaced=_replaced(result),
    )


def shortfall(result: Comparison, evidence: TestedEvidence) -> str:
    """Why passing evidence is missing. Empty when the function is tested."""
    if evidence.passed:
        return ""
    some = Counter(result.failed)
    missed = [c.name for c in result.wrong_models if not c.detected]
    open_cases = sum(row.cases for row in evidence.inconclusive)
    if evidence.disagreed:
        why = f"{evidence.disagreed} of {evidence.compared} inputs disagree, for example: {result.mismatches[0][1]}"
    elif evidence.failed:
        listed = "; ".join(f"{w} ({n})" for w, n in some.most_common(SHOWN))
        why = f"{evidence.failed} of {result.cases} inputs have no verdict: {listed}"
    elif not evidence.compared:
        why = f"none of the {result.cases} inputs could be compared"
    elif evidence.compared <= open_cases:
        why = f"only {evidence.compared} of the {result.cases} inputs could be judged, and {open_cases} could not"
    elif not evidence.coverage.covered:
        why = "the agreed inputs ran none of the function's blocks"
    elif not result.controls:
        why = "no deliberately wrong model is available for this function"
    elif not evidence.negative_controls:
        kind = "input that could be judged" if result.unjudged else "input"
        why = f"no {kind} told any of {len(result.controls)} deliberately wrong models from the real one"
    else:
        why = f"the comparison missed {len(missed)} deliberately wrong models: {'; '.join(missed[:SHOWN])}"
    return printable(why, 2000)


def correspondence(
    state: DecisionState,
    function_id: str,
    result: Comparison | None,
    harness: Harness,
    reason: str = "",
    unfinished: bool = False,
) -> FunctionCorrespondence:
    """The record for one modeled function. ``reason`` explains a missing ``result``.

    ``unfinished`` says that the comparison did not run to its end, so the next round tries again.
    """
    row = state.manifest.function(function_id)
    if row is None or not row.modeled:
        raise ValueError(f"{function_id} is not modeled")
    evidence = build = None
    if result is not None and not result.reason:
        evidence = tested_evidence(result)
        reason = shortfall(result, evidence)
        build = NativeBuild(harness.compiler, result.arguments, harness.image.name, result.binaries["address"])
    elif result is not None:
        reason = result.reason
    elif not reason:
        raise ValueError("a function that was not compared needs a reason")
    milliseconds = round(result.seconds * 1000) if result is not None else 0
    depends_on = correspondence_dependencies(function_id, state)
    ident = digest(*(f"{d.kind.value}\0{d.subject}\0{d.sha256}" for d in depends_on))[:12]
    return FunctionCorrespondence(
        correspondence_id=f"correspondence:{function_id}:{ident}",
        snapshot=state.manifest.snapshot,
        model=state.manifest.ref,
        function_id=function_id,
        model_sha256=row.model_sha256,
        level=CorrespondenceLevel.NONE if reason else CorrespondenceLevel.TESTED,
        reason=printable(reason, 2000) if reason else None,
        unfinished=unfinished,
        native_build=build,
        tested=evidence,
        bounded=None,
        proven=None,
        depends_on=depends_on,
        cost=Cost(wall_ms=milliseconds, container_ms=milliseconds),
    )


def correspondences(
    comparer: Comparer,
    program: Program,
    state: DecisionState,
    harness: Harness,
    previous: Mapping[str, FunctionCorrespondence] | None = None,
    only: Iterable[str] | None = None,
) -> Correspondences:
    """Records for every modeled function of the manifest. Unchanged ones are kept as they are.

    ``only`` restricts new comparisons to some function IDs. The others get a record that says so.
    """
    if state.native_environment_sha256 != harness.sha256:
        raise ValueError("the decision state names a different native environment")
    kept, redo = still_valid(state, previous or {})
    out = Correspondences(records=dict(kept), kept=tuple(sorted(kept)))
    chosen = None if only is None else set(only)
    batches: dict[str, dict[str, str]] = {}
    for row in redo:
        if chosen is not None and row.function_id not in chosen:
            out.records[row.function_id] = correspondence(
                state, row.function_id, None, harness, "not compared yet", unfinished=True
            )
            continue
        key = unit, symbol = program.by_key[row.key]
        if model_digest(comparer.library, key, state.manifest.support_library.sha256) != row.model_sha256:
            raise ValueError(f"the comparison would test another model of {row.function_id} than the manifest names")
        batches.setdefault(unit, {})[symbol] = row.function_id
    for unit, wanted in sorted(batches.items()):
        for result in comparer.compare(unit, sorted(wanted), harness.cases, harness.seed, harness.controls):
            name = wanted[result.key[1]]
            out.results[name] = result
            out.records[name] = correspondence(state, name, result, harness)
            if result.transcript:
                out.transcripts[result.transcript_sha256] = result.transcript
    return out
