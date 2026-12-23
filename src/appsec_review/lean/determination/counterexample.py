"""Inputs that break a frozen statement, and code variants on which it has to fail.

``search`` runs a statement on generated inputs and replays them in the native sanitizer build. It
answers two questions:

- Does an input that the contract allows break the statement, and does the native code then fail in
  the claimed way at the claimed place? Without that a finding is never confirmed. The result also
  says whether the native call started at an entry function of the component, because an internal
  function can fail on an input that no caller sends.
- Can the assumptions hold at all, and does every situation the statement is about happen?

``sensitivity`` edits the code so that the claimed issue is real and checks that the same statement
fails there. Without such a variant, a proof of the statement does not show that it is about the
claimed issue.

Finding nothing is never evidence. An empty search says neither that the code is safe nor that the
assumptions contradict each other, and a variant that does not fail leaves the finding undecided.
"""
from __future__ import annotations

import json
import random
import re
import shutil
from collections import Counter
from collections.abc import Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import StrEnum
from hashlib import sha256
from itertools import islice, zip_longest
from pathlib import Path
from typing import Any, NamedTuple

from appsec_review.lean.compare.inputs import Buffer, parameters
from appsec_review.lean.compare.inputs import Case as Input
from appsec_review.lean.compare.judge import Case, Run, judge, parse
from appsec_review.lean.compare.run import ALLOCATION_LIMIT_MB, Comparer, Comparison, step_limit
from appsec_review.lean.compare.variables import places
from appsec_review.lean.extract.capture import Capture, CaptureError, CompileUnit, capture
from appsec_review.lean.extract.debuginfo import pointee, sizeof, strip
from appsec_review.lean.extract.library import Key, LeanBuild, LeanBuildError, Library, support_digest
from appsec_review.lean.extract.llir import Function, IRSyntaxError, Module
from appsec_review.lean.extract.translate import Project, Refused, Translated
from appsec_review.lean.left_files import is_regular, left_file_sha256

from . import stated
from .acceptance import counterexample_matches
from .claims import Claim
from .component import ComponentContract
from .expressions import ERRNO, ERRNO_STORAGE
from .facts import FactStatement
from .identity import NamedValue, SourceLocation, lines_sha256
from .library_module import OBJECTS
from .model import ModelFunction
from .proposition import FrozenProposition, LeanStatement
from .repair import Types, repaired
from .result import Counterexample, NativeReproduction, SatisfiabilityCheck, SensitivityCheck, VersionEvidence
from .vocabulary import (
    AssumptionKind,
    FunctionRole,
    ModelErrorKind,
    PropertyTemplate,
    ReproductionLevel,
    VariantKind,
)

SUPPORT = Path(__file__).resolve().parent / "Counterexample.lean"
TARGET = "/target/"
#: Results that say what the code does on an input. The model gave no answer on any other.
ANSWERED = ("ok", "ub", "threw", "aborted")
#: Every statement has to be tried on an input that returns normally.
NORMAL_RETURN = "normal return"
#: Native runs for one variant. The model has already picked the inputs that look right.
VARIANT_RUNS = 60
#: The largest array, in bytes, that a number in a statement makes an input have.
LARGEST = 70_000
#: Deliberately wrong models are for judging a comparison. None is used here; the planner needs one.
CONTROLS = 1

K = ModelErrorKind
ACCESS = frozenset({K.OUT_OF_BOUNDS_READ, K.OUT_OF_BOUNDS_WRITE})


# -- kinds of failure

#: The model's names for undefined behaviour. An element address says nothing about how it is used.
MODEL_KINDS: dict[str, frozenset[ModelErrorKind]] = {
    name: kinds
    for names, kinds in (
        ("oobRead", {K.OUT_OF_BOUNDS_READ}),
        ("oobWrite writeConst", {K.OUT_OF_BOUNDS_WRITE}),
        ("indexOob subobjectOob", ACCESS),
        ("nullDeref", {K.NULL_DEREFERENCE}),
        ("useAfterFree useAfterScope", {K.DANGLING_POINTER}),
        ("badFree doubleFree freeMismatch", {K.INVALID_FREE}),
        ("uninitRead", {K.UNINITIALIZED_READ}),
        ("misaligned", {K.MISALIGNED_ACCESS}),
        ("signedOverflow divOverflow", {K.SIGNED_OVERFLOW}),
        ("divByZero", {K.DIVISION_BY_ZERO}),
        ("shiftAmount shiftBase", {K.INVALID_SHIFT}),
        ("badBool badEnum floatCast", {K.INVALID_CONVERSION}),
        ("nullArith ptrArith ptrCompare inexactDiv unsignedWrapAssumed", {K.INVALID_POINTER_ARITHMETIC}),
        ("missingReturn unreachable trap", {K.UNREACHABLE_EXECUTED}),
        ("overlap nonnullArg libPrecondition", {K.CALLEE_PRECONDITION}),
    )
    for kinds in (frozenset(kinds),)
    for name in names.split()
}
#: What a sanitizer message can mean, first match wins. Messages about offsets and about arguments
#: also mention null pointers, so they come first.
NATIVE_KINDS: tuple[tuple[str, frozenset[ModelErrorKind]], ...] = tuple(
    (pattern, frozenset(kinds))
    for pattern, kinds in (
        (r"^applying .*offset|pointer index expression|unsigned offset", {K.INVALID_POINTER_ARITHMETIC}),
        (r"null pointer (passed as argument|returned)|param-overlap", {K.CALLEE_PRECONDITION}),
        (r"null pointer", {K.NULL_DEREFERENCE}),
        (r"use-after-(free|scope|return)", {K.DANGLING_POINTER}),
        (r"attempting (double-)?free|-mismatch", {K.INVALID_FREE}),
        (r"misaligned address", {K.MISALIGNED_ACCESS}),
        (r"\bsigned integer overflow|^negation of|^division of", {K.SIGNED_OVERFLOW}),
        (r"division by zero", {K.DIVISION_BY_ZERO}),
        (r"shift exponent|^left shift of", {K.INVALID_SHIFT}),
        (r"not a valid value for type|outside the range of representable", {K.INVALID_CONVERSION}),
        (r"^execution reached", {K.UNREACHABLE_EXECUTED}),
        (r"-(over|under)flow|use-after-poison|negative-size|unknown-crash|insufficient space|out of bounds", ACCESS),
        (r"^SEGV", {K.NULL_DEREFERENCE, *ACCESS}),
    )
)


def native_kinds(report: Mapping, model: Iterable[str]) -> frozenset[ModelErrorKind]:
    """Everything a sanitizer report can mean.

    ``model`` names what the model says about the same place. It only settles what the report
    leaves open, such as whether an access was a read. It never replaces what the report says.
    """
    if report.get("tool") == "memory":
        return frozenset({K.UNINITIALIZED_READ})
    text = report.get("message", "")
    kinds = next((kinds for pattern, kinds in NATIVE_KINDS if re.search(pattern, text)), frozenset())
    way = report.get("access") or {"load": "read", "stor": "write"}.get(text[:4])
    if way:
        kinds -= {K.OUT_OF_BOUNDS_WRITE if way == "read" else K.OUT_OF_BOUNDS_READ}
    for name in model:
        kinds = kinds & MODEL_KINDS[name] or kinds
    return kinds


def one_kind(kinds: Collection[ModelErrorKind], claimed: Collection[ModelErrorKind]) -> ModelErrorKind | None:
    """The kind to record. A report that may mean something other than the claim does not match it."""
    if len(kinds) == 1 or kinds and set(kinds) <= set(claimed):
        return min(kinds)
    return None


def element_use(function: Function, debug: int | None) -> frozenset[ModelErrorKind]:
    """Whether the element addresses computed at a debug location are only read or only written."""
    instructions = [i for block in function.blocks for i in block.instrs]
    names = {i.name for i in instructions if i.op == "getelementptr" and debug is not None and i.dbg == debug}
    found = set()
    for i in instructions:
        used = [n for n, a in enumerate(i.args or ()) if getattr(a, "kind", "") == "local" and a.data in names]
        if not used:
            continue
        if i.op == "getelementptr":
            names.add(i.name)
        elif i.op == "load":
            found.add(K.OUT_OF_BOUNDS_READ)
        elif i.op == "store" and used == [1]:
            found.add(K.OUT_OF_BOUNDS_WRITE)
        else:
            return ACCESS
    return frozenset(found) or ACCESS


# -- one failing input

Place = tuple[str, int]


@dataclass(frozen=True)
class Failure:
    """How the statement failed on one input.

    ``kind`` and ``place`` come from the native report when the native run failed where the model
    did, and otherwise from the model. ``kind`` is null when only the property failed.
    """

    kind: ModelErrorKind | None
    place: Place | None
    reproduced: bool
    observation: str
    memory_build: bool = False


def in_target(file: str, line: int) -> Place | None:
    return (file.removeprefix(TARGET), line) if file.startswith(TARGET) else None


def target_place(report: Mapping) -> Place | None:
    """The innermost target line of a report. Frames in system headers belong to their caller."""
    if report.get("file"):
        return in_target(report["file"], int(report["line"]))
    places = (in_target(file, line) for _, file, line in report.get("frames", ()))
    return next((p for p in places if p), None)


#: Addresses that differ from run to run. Small ones say something, such as an offset from null.
ADDRESSES = re.compile(r"( on| to)? address 0x0*[1-9a-f][0-9a-f]{8,}| (at |\()pc 0x.*| \[0x[^)]*\)( and)?")


def said(native: Run | None) -> str:
    """The native result in words, for people and logs."""
    if native is None:
        return "the native build was not run"
    if native.status != "report":
        return f"the native run ended with {native.status}"
    place = target_place(native.report)
    where = f" at {place[0]}:{place[1]}" if place else ""
    text = "".join(c if c.isprintable() else " " for c in native.report.get("message", ""))
    text = ADDRESSES.sub("", text)[:300]
    return f"{native.report.get('tool')} reported {text!r}{where}"


def null_crash(native: Run | None) -> Place | None:
    """The target line where a run crashed on a null pointer."""
    report = native.report if native is not None and native.status == "report" else {}
    m = re.match(r"SEGV on unknown address 0x([0-9a-f]+)", report.get("message", ""))
    return target_place(report) if m is not None and int(m[1], 16) < 4096 else None


def used_null(native: Run, place: Place | None) -> bool:
    """Whether the native code used a null pointer at a place.

    A null pointer passed to a library function breaks its contract even when the length is zero
    and nothing is read. For the functions it knows, the address build stops at the call. The memory
    build does not check arguments, so it only fails when the pointer is used.
    """
    return place is not None and place in (null_crash(native), null_crash(native.memory))


def examine(run: Run, relaxed: Run | None, native: Run, case: Case, claimed: Collection[ModelErrorKind],
            use=lambda site: ACCESS) -> Failure:
    """Combine what the model and the native build did on an input that breaks the statement.

    The kind is the native one. The model checks bounds before overlap and AddressSanitizer the
    other way round, so for a call that breaks both rules the model's kind could name a failure
    that the native run never showed. ``use`` says how an element address at a site is used.
    """
    verdict = judge(native, run, relaxed, case)
    if run.status != "ub":
        if run.status == "threw" and "bad_alloc" in run.detail:
            return Failure(None, None, False, f"Memory ran out under the {ALLOCATION_LIMIT_MB} MB limit of the test, "
                           "which says nothing about a real run.")
        if verdict.result in ("value", "error"):
            how = {"threw": "threw the same exception", "aborted": "also stopped"}.get(run.status, "gave the same result")
            return Failure(None, None, True, f"The native run {how}, which breaks the property.")
        return Failure(None, None, False, f"Not reproduced: {verdict.why or verdict.result}; {said(native)}.")
    # With "<kind> after <kind>", the model went on past a rule that no sanitizer checks.
    last = relaxed if relaxed is not None and " after " in verdict.why else run
    assert run.site is not None and last.site is not None
    here = case.locate(last.site)
    if K.NULL_DEREFERENCE in claimed and last.kind == "nonnullArg":
        place = target_place(native.report) if verdict.result == "error" else here and in_target(*here)
        if used_null(native, place):
            also = f"; memory build: {said(native.memory)}" if native.memory is not None else ""
            return Failure(K.NULL_DEREFERENCE, place, True, f"Native: {said(native)}{also}.")
    if verdict.result == "error":
        loaded = last.kind == "uninitRead" and native.memory is not None
        blamed = native.memory if loaded and native.memory is not None else native
        kinds = native_kinds(blamed.report, (last.kind, run.kind))
        if kinds == ACCESS:
            kinds = kinds & use(last.site) or kinds
        place = target_place(blamed.report)
        kind = one_kind(kinds, claimed)
        if kind is not None and place is not None:
            return Failure(kind, place, True, f"Native: {said(blamed)}.", loaded)
        why = "it is not in target code" if place is None else "it does not say which kind of failure it is"
        return Failure(kind or min(kinds or MODEL_KINDS[last.kind]), place, False,
                       f"The native report cannot be matched because {why}: {said(blamed)}.", loaded)
    kinds, here = MODEL_KINDS[run.kind], case.locate(run.site)
    if last.kind == "uninitRead" and native.memory is None:
        return Failure(min(kinds), here and in_target(*here), False,
                       f"Not reproduced: only the memory build can show this, and it gave no result; {said(native)}.")
    return Failure(min(kinds & use(run.site) if kinds == ACCESS else kinds), here and in_target(*here), False,
                   f"Not reproduced: {verdict.why or verdict.result}; {said(native)}.")


# -- running a statement

@dataclass(frozen=True)
class Answer:
    """What a statement says about one input. ``relaxed`` is the run without the model's own checks.

    ``within`` says whether the input keeps the limits that the contract sets only for a confirmation.
    It is empty for a function without any. ``unset`` says that the statement is false only because it
    reads bytes that the input leaves unset: it holds, or does not apply, once they have a value.
    """

    allowed: bool
    holds: bool
    occurs: tuple[bool, ...]
    run: Run
    relaxed: Run | None = None
    within: bool | None = None
    unset: bool = False

    @property
    def false(self) -> bool:
        """The statement itself decides this, for exceptions too. A run without an answer breaks nothing."""
        return not self.holds and self.run.status in ANSWERED

    @property
    def broken(self) -> bool:
        """Whether the code does something that the statement rules out. An unset byte is not its doing."""
        return self.false and not self.unset


def unreceived(statement: LeanStatement, space: str, translated: Translated) -> tuple[str, ...]:
    """What a fact's statement calls the objects it is about that the function does not receive.

    Each is one more pointer, after the function's own parameters.
    """
    return tuple(stated.read(statement, space).parameters)[len(translated.program.params):]


def driver(statement: LeanStatement, space: str, translated: Translated, imports: Mapping[str, str], fuel: int,
           limited: bool = False) -> str:
    """A Lean program that evaluates the definitions in a statement's namespace on the cases of a file.

    ``imports`` are the model's modules by name. A variable they use holds what the case says, and
    zeros if the case does not have it. ``errno`` starts as zero.
    ``limited`` says that the statement's file also defines ``Limits``.
    """
    names, args = [], []
    for i, (_, ty) in enumerate(translated.program.params):
        names.append(f".ptr x{i}" if ty == "p" else f".int _ x{i}")
        args.append(f"x{i}" if ty == "p" else f"(BitVec.getLsbD x{i} 0)" if ty == "b"
                    else f"(BitVec.setWidth {ty[1:]} x{i})")
    for i, _ in enumerate(unreceived(statement, space, translated), len(args)):
        names.append(f".ptr x{i}")
        args.append(f"x{i}")
    ret = translated.program.ret
    parts = ret if isinstance(ret, tuple) else () if ret == "u" else (ret,)
    shown = []
    for k, ty in enumerate(parts):
        v = "r" if len(parts) == 1 else f"r.{k + 1}"
        shown.append(f".ptr {v}" if ty == "p" else f".int 1 (b2i 1 {v})" if ty == "b" else f".int {ty[1:]} {v}")
    modules = sorted(set(imports))
    zeroed = [f"{m}.state.map Storage.zeroed" for m in modules if "\ndef state : " in imports[m]]
    if f'"{ERRNO}"' in statement.source:
        zeroed.append(f"({ERRNO_STORAGE} : List Storage).map Storage.zeroed")
    on = " ".join(["mem", *args])
    return "\n".join([
        "import Counterexample", *(f"import {m}" for m in sorted({*modules, statement.module})), "",
        "open CxxModel", "",
        "def ask (mem : Mem) : List Val → Option Counterexample.Answer",
        f"  | [{', '.join(names)}] => some {{",
        f"      allowed := decide ({space}.Allowed {on})",
        *([f"      within := some (decide ({space}.Limits {on}))"] if limited else []),
        f"      holds := decide ({space}.Holds {fuel} {on})",
        f"      occurs := (List.range {space}.situations).map fun k => decide ({space}.Occurs k {fuel} {on})",
        f"      outcome := Counterexample.showResult (fun {'r' if parts else '_'} => [{', '.join(shown)}])",
        f"        ({space}.outcome {fuel} {on}) }}",
        "  | _ => none", "",
        "def constants : List (String × Block) :=",
        "  " + (" ++ ".join([*(f"{m}.globals" for m in modules), *zeroed]) or "[]"), "",
        "def main (args : List String) : IO UInt32 :=",
        f"  Counterexample.main ask constants {ALLOCATION_LIMIT_MB << 20} args", "",
    ])


def read_answers(lines: Iterable[str]) -> dict[str, Answer]:
    out: dict[str, Answer] = {}
    again: dict[str, Run] = {}
    unset = set()
    for line in lines:
        cid, allowed, holds, occurs, outcome = line.split(" ", 4)
        run = parse(f"{cid} {outcome}")[1]
        if cid.endswith("~"):
            again[cid[:-1]] = run
        elif cid.endswith("="):
            if allowed[0] == "0" or holds == "1":
                unset.add(cid[:-1])
        else:
            out[cid] = Answer(allowed[0] == "1", holds == "1", tuple(c == "1" for c in occurs[:-1]), run,
                              within=allowed[1] == "1" if len(allowed) > 1 else None)
    return {cid: replace(a, relaxed=again.get(cid), unset=cid in unset) for cid, a in out.items()}


def input_of(cid: str) -> str:
    """The case that a run belongs to. Runs that differ in open results have a ``?`` after its name."""
    return cid.partition("?")[0]


def inputs_of(ids: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(input_of(cid) for cid in ids))


class NotRun(Exception):
    """The statement could not be evaluated. ``stage`` says which step failed."""

    def __init__(self, stage: str, detail: str) -> None:
        super().__init__(f"{stage}: {detail}")
        self.stage, self.detail = stage, detail


def models(library: Library, keys: Iterable[Key]) -> dict[str, str]:
    """The Lean modules of some functions and of all they call. A function without a model adds none."""
    modeled = [key for key in keys if isinstance(library.translated(key), Translated)]
    return {m.name: m.text for key in modeled for m in (library.module(k) for k in library.closure(key))}


def evaluate(comparer: Comparer, start: Entry, cases: Mapping[str, Input],
             others: Mapping[str, str] | None = None, limited: bool = False) -> dict[str, Answer]:
    """Run a statement on cases. ``others`` are modules it imports that the function itself does not use."""
    library, build, statement = comparer.library, comparer.build, start.statement
    if any(row.name == OBJECTS for row in statement.modules):
        raise NotRun("not runnable", "the statement is about all possible contents of a library's objects")
    closure = models(library, [start.key])
    build.add({**(others or {}), **closure, "Counterexample": SUPPORT.read_text(),
               statement.module: statement.source})
    rejected = build.compile([*sorted(closure), "Counterexample", statement.module])
    if rejected:
        name, why = min(rejected.items(), key=lambda row: (row[1].startswith("imports "), row[0]))
        raise NotRun("rejected by Lean", f"{name}: {why[:1500]}")
    translated = library.translated(start.key)
    assert isinstance(translated, Translated)
    fuel = step_limit(library, start.key)
    (build.folder / "CounterexampleDriver.lean").write_text(
        driver(statement, start.space, translated, closure, fuel, limited))
    rows = [case.line(cid, 0) for cid, case in cases.items()]
    half = (len(rows) + 1) // 2
    commands, files = [], []
    for part, text in enumerate((rows[:half], rows[half:])):
        if text:
            (build.folder / f"statement{part}.in").write_text("\n".join(text) + "\n")
            files.append(build.folder / f"statement{part}.out")
            files[-1].unlink(missing_ok=True)
            commands.append(f"/opt/lean/bin/lean $LEAN_FLAGS --run CounterexampleDriver.lean "
                            f"statement{part}.in statement{part}.out")
    done = build.run(["/bin/bash", "-c", f"{' & '.join(commands)} ; wait"])
    lines = [line for file in files if file.is_file() for line in file.read_text().splitlines()]
    answers = read_answers(lines)
    if not answers:
        raise NotRun("no answer from Lean", (done.stdout + done.stderr)[-1500:])
    if stated.read(statement, start.space).about_unset_bytes:
        return {cid: replace(a, unset=False) for cid, a in answers.items()}
    return answers


def contradictory(build: LeanBuild, start: Entry, inputs: int) -> bool:
    """Whether Lean proves that no input is allowed. A failed attempt says nothing."""
    space = start.space
    build.add({"CounterexampleAssumptions": "\n".join([
        f"import {start.statement.module}", "",
        f"theorem contradictory : ¬ {space}.satisfiable := by",
        f"  rintro ⟨{'_, ' * (inputs + 1)}h⟩",
        f"  unfold {space}.Allowed at h",
        "  first | grind | (simp at h; done) | omega | (simp at h; omega)", "",
    ])})
    try:
        return not build.compile(["CounterexampleAssumptions"])
    except LeanBuildError:
        return False


# -- the search

@dataclass(frozen=True)
class Budget:
    """Rounds stop early once a claimed failure that can confirm and every situation have been seen."""

    rounds: int = 3
    cases: int = 300
    seed: int = 1
    edits: int = 12


@dataclass(frozen=True)
class Entry:
    """A function that calls the one in question, with a statement of when it may be called.

    Only ``Allowed``, ``Limits`` and ``outcome`` of the statement are used. ``namespace`` is where the
    statement's file defines them, if that is not where it defines the statement.
    """

    function_id: str
    key: Key
    statement: LeanStatement
    namespace: str = ""

    @property
    def space(self) -> str:
        return self.namespace or self.statement.constant.rpartition(".")[0]


def version_space(statement: LeanStatement, number: int) -> str:
    """The Lean namespace for one compiled version, in the order of ``FrozenProposition.stated_functions``."""
    return f"{statement.constant.rpartition('.')[0]}.Version{number}"


@dataclass(frozen=True)
class Question:
    """One frozen statement about one function, with the claim it was written for.

    ``functions`` are the manifest's rows for the functions the statement covers. ``entries`` are
    the component's entry functions to replay a failure through when the function is internal.
    ``version`` is set only in the questions that ``versions`` makes.
    """

    comparer: Comparer
    key: Key
    claim: Claim
    proposition: FrozenProposition
    functions: tuple[ModelFunction, ...]
    contract: ComponentContract
    entries: tuple[Entry, ...] = ()
    version: str | None = None

    @property
    def start(self) -> Entry:
        """The function itself, called directly."""
        frozen, name = self.proposition, self.version or self.proposition.function_id
        stated = frozen.stated_functions
        space = version_space(frozen.statement, stated.index(name)) if len(stated) > 1 else ""
        return Entry(name, self.key, frozen.statement, space)

    @property
    def versions(self) -> tuple[Question, ...]:
        """One question for each compiled version the statement covers, its own function first."""
        frozen, keys = self.proposition, {row.function_id: (row.unit, row.linkage_name) for row in self.functions}
        out = []
        for name in frozen.stated_functions:
            unit, symbol = self.key if name == (self.version or frozen.function_id) else keys[name]
            assert unit is not None
            key = (unit, symbol)
            out.append(replace(self, key=key, version=None if name == frozen.function_id else name))
        return tuple(out)

    def level(self, start: Entry) -> ReproductionLevel:
        """How much a native call that starts at a function shows about the component."""
        row = self.contract.function(start.function_id)
        unit, symbol = start.key
        entered = (row is not None and row.role is FunctionRole.ENTRY and row.linkage_name in (None, symbol)
                   and row.unit in (None, unit))
        return ReproductionLevel.COMPONENT_ENTRY if entered else ReproductionLevel.FUNCTION_HARNESS

    def limited(self, start: Entry) -> bool:
        """Whether the contract limits which inputs of a function may confirm a finding."""
        row = self.contract.function(start.function_id)
        return row is not None and bool(row.limits)

    def setup(self, start: Entry) -> tuple[str, ...]:
        """The assumptions about configuration and stored state that every input for a function meets."""
        row = self.contract.function(start.function_id)
        needed = {name for need in row.preconditions for name in need.assumption_ids} if row is not None else set()
        kinds = (AssumptionKind.ENVIRONMENT, AssumptionKind.DATA_INVARIANT)
        return tuple(sorted(item.assumption_id for item in self.contract.assumptions
                            if item.assumption_id in needed and item.kind in kinds))

    @property
    def claimed(self) -> frozenset[ModelErrorKind]:
        """The kinds the claim is about, which are all kinds when it is about any undefined behaviour."""
        kinds = frozenset(self.proposition.claimed_error_kinds)
        anything = self.proposition.property.template is PropertyTemplate.NO_UNDEFINED_BEHAVIOR and not kinds
        return frozenset(ModelErrorKind) if anything else kinds

    @property
    def folder(self) -> Path:
        """Where the runs of the statement and their logs go."""
        return self.comparer.work / "counterexample" / self.proposition.ref.sha256[:16]


class Assumptions(StrEnum):
    """What is known about whether the statement says anything. Only the first allows a refutation."""

    SATISFIED = "satisfied"
    SITUATION_NOT_REACHED = "situation_not_reached"
    NOT_FOUND = "not_found"
    CONTRADICTORY = "contradictory"


@dataclass(frozen=True)
class SearchResult:
    """What a search found. ``reason`` is set when the model or the native build could not be run.

    ``as_claimed`` says that the counterexample is an allowed input on which the native code failed
    in the claimed way at the claimed place. If its ``satisfies_limits`` is false, the only such inputs
    break a limit that the contract sets for a confirmation. ``exercised`` has an allowed input for a
    normal return and for each situation of the statement that was seen. ``entry_notes`` says why a
    failure of an internal function was not replayed from an entry function. ``disagreements`` lists
    allowed inputs on which the native build did something else than the model. Any of them casts doubt
    on a proof about the model. ``unmatched`` lists the allowed inputs whose result depends on a value
    that the language leaves open and on which the native build did something else than every tried run.
    The model may be wrong there, or the native code settled the value in a way that was not tried.
    ``unset`` describes an allowed input on which the statement is false only because it reads bytes that
    the input leaves unset. That is no failure of the code, but the statement cannot be proved.
    ``files`` are the logs and binaries whose digests the result records.

    When the statement covers several compiled versions, ``versions`` has a result for each other one
    that was tried. ``satisfiability`` and ``exercised`` are then about the statement's own function,
    ``counterexample`` is the most useful one of any version, ``assumptions`` is the weakest answer, and
    the rest is about all of them together. ``reason`` is empty if any version failed as claimed.
    """

    counterexample: Counterexample | None = None
    as_claimed: bool = False
    satisfiability: SatisfiabilityCheck | None = None
    exercised: Mapping[str, tuple[NamedValue, ...]] = field(default_factory=dict)
    assumptions: Assumptions = Assumptions.NOT_FOUND
    cases: int = 0
    allowed: int = 0
    failing: int = 0
    unanswered: Mapping[str, int] = field(default_factory=dict)
    disagreements: tuple[str, ...] = ()
    unmatched: tuple[str, ...] = ()
    unset: str = ""
    entry_notes: tuple[str, ...] = ()
    reason: str = ""
    files: tuple[Path, ...] = ()
    versions: Mapping[str, SearchResult] = field(default_factory=dict)


def numbers(start: Entry) -> tuple[tuple[int, ...], ...]:
    """For each parameter, the numbers that a statement mentions together with it."""
    text = stated.text_of(start.statement, start.space)
    binders = re.search(r"^def Allowed \(\S+ : \S+\)(.*) : Prop :=$", text, re.M)
    near: dict[str, set[int]] = {name: set() for name in re.findall(r"\((\S+) : ", binders[1] if binders else "")}
    for part in re.split("[???\n]", text):
        found = set(map(int, re.findall(r"\((-?\d+) : Int\)", part)))
        for name in near.keys() & set(re.findall(r"[^\s()]+", part)):
            near[name] |= found
    return tuple(tuple(sorted(found)) for found in near.values())


def _any_value(module: Module, ref: int | None) -> bool:
    """Whether every number of the right size is a value of this type."""
    _, d = strip(module, ref)
    return d is not None and d["tag_"] == "DIBasicType" and d.get("encoding") not in ("DW_ATE_boolean", "DW_ATE_float")


def fitted(case: Input, near: Sequence[Sequence[int]], module: Module, rows: Sequence[Any],
           rng: random.Random) -> Input:
    """A case with numbers of the statement as arguments, and as contents and sizes of the arrays they point to.

    A number is taken as it is, or one more or less, or something between it and the next one.
    Nothing inside a structure changes. A contract does not always say how its fields belong together,
    and the generator only makes structures that a program could have.
    """
    buffers = [replace(b, data=list(b.data), links=dict(b.links)) for b in case.buffers]
    args, variables = list(case.args), places(case)

    def one(values: Sequence[int]) -> int:
        n = rng.randrange(len(values))
        if rng.random() < 0.7:
            return values[n] + rng.choice((-1, 0, 0, 0, 1))
        return rng.randint(values[n], values[min(n + 1, len(values) - 1)])

    for n, (row, values) in enumerate(zip(rows, near, strict=False)):
        kind, x, y = args[n]
        if row.role != "value" or not values or rng.random() < 0.1:
            continue
        if kind == "i" and _any_value(module, row.type):
            args[n] = ("i", one(values) % (1 << 8 * sizeof(module, row.type)), 0)
        if kind != "p" or buffers[x].links:
            continue
        inside = pointee(module, row.type)
        if inside is not None and not _any_value(module, inside):
            continue
        data, unit = buffers[x].data, sizeof(module, inside) or 1
        used = max([off for k, to, off in args if k == "p" and to == x]
                   + [off for b in buffers for to, off in b.links.values() if to == x])
        size = one(values) if rng.random() < 0.3 else max(len(data), y + unit)
        if x not in variables.values() and used <= size <= LARGEST:
            data += rng.randbytes(size) if rng.random() < 0.5 else bytes(size)
            del data[size:]
        room = (len(data) - y) // unit
        if room > 0 and rng.random() < 0.7:
            at = y + unit * (rng.randrange(room) if rng.random() < 0.3 else 0)
            data[at:at + unit] = (one(values) % (1 << 8 * unit)).to_bytes(unit, "little")
    return Input(buffers, args)


def with_object(case: Input, rng: random.Random) -> Input:
    """The case with one more argument, which leads to an object that the function does not receive.

    Most are new objects. Some are part of what the function does receive, because a statement
    about every object has to say itself which ones it leaves out.
    """
    shared = [n for n, b in enumerate(case.buffers) if b.data and not b.private]
    if shared and rng.random() < 0.25:
        to = rng.choice(shared)
        return replace(case, args=[*case.args, ("p", to, rng.randrange(len(case.buffers[to].data)) & ~7)])
    at = min(places(case).values(), default=len(case.buffers))  # Variables stay behind all other buffers.

    def moved(b: int) -> int:
        return b + (b >= at)

    size = 8 * rng.randint(1, 32)
    buffers = [replace(b, links={k: (moved(to), off) for k, (to, off) in b.links.items()}) for b in case.buffers]
    buffers.insert(at, Buffer("m", 16, list(rng.randbytes(size) if rng.random() < 0.5 else bytes(size))))
    return replace(case, buffers=buffers, args=[
        *((kind, moved(x), y) if kind == "p" else (kind, x, y) for kind, x, y in case.args), ("p", at, 0)])


def planned(comparer: Comparer, start: Entry, count: int, seed: int) -> Any:
    """Generated cases for a function. Every other one is changed to meet the conditions of its statement."""
    plan = comparer.plan(start.key, count, seed, CONTROLS)
    if isinstance(plan, Comparison):
        return plan
    near, said = numbers(start), stated.read(start.statement, start.space)
    objects = unreceived(start.statement, start.space, plan.translated)
    unit = comparer.library.project.units[plan.translated.unit]
    rows, types = parameters(unit.module, unit.layout, plan.translated.function), Types(unit.module)

    def aimed(case: Input, n: int) -> Input:
        rng = random.Random(f"{seed}:{n}")
        if n % 2:
            case = fitted(case, near, unit.module, rows, rng)
        for _ in objects:
            case = with_object(case, rng)
        return repaired(case, said, types, [*rows, *(None for _ in objects)], rng) if n % 2 else case

    return replace(plan, cases=[aimed(case, n) for n, case in enumerate(plan.cases)])


def _contents(buffer: Buffer) -> str:
    """What a variable holds before the call. The whole case has the contents of a large one."""
    if len(buffer.data) > 32:
        return f"{len(buffer.data)} bytes"
    held = "bytes " + " ".join("??" if x is None else f"{x:02x}" for x in buffer.data)
    return held + "".join(f", from byte {at} the address of byte {off} of buffer {to}"
                          for at, (to, off) in sorted(buffer.links.items()))


@dataclass
class _Asked:
    """Cases of one function, with what a statement says about them in the model.

    A case has more than one answer when the language leaves a result open, such as the value of a
    ``memcmp`` that is not zero, and the run depends on it. The statement is about each of them.
    """

    comparer: Comparer
    start: Entry
    cases: dict[str, Input] = field(default_factory=dict)
    answers: dict[str, Answer] = field(default_factory=dict)
    plan: Any = None

    def generate(self, prefix: str, count: int, seed: int) -> dict[str, Input]:
        plan = planned(self.comparer, self.start, count, seed)
        if isinstance(plan, Comparison):
            raise NotRun("not modeled", plan.reason)
        self.plan = plan
        return {f"{prefix}.{i}": case for i, case in enumerate(plan.cases)}

    def ask(self, cases: Mapping[str, Input], others: Mapping[str, str] | None = None) -> None:
        self.cases |= cases
        self.answers |= evaluate(self.comparer, self.start, cases, others)

    @property
    def allowed(self) -> dict[str, Answer]:
        return {cid: a for cid, a in self.answers.items() if a.allowed}

    def case(self, cid: str) -> Input:
        return self.cases[input_of(cid)]

    def size(self, cid: str) -> int:
        return len(self.case(cid).line("", 0))

    def seen(self) -> dict[str, str | None]:
        """The first allowed input for a normal return and for each situation of the statement."""
        count = max((len(a.occurs) for a in self.answers.values()), default=0)
        found: dict[str, str | None] = dict.fromkeys((NORMAL_RETURN, *(f"situation {k}" for k in range(count))))
        for cid, a in self.allowed.items():
            for name, happened in zip(found, (a.run.status == "ok", *a.occurs), strict=False):
                if happened and found[name] is None:
                    found[name] = cid
        return found

    def locate(self, site: tuple[str, int]) -> tuple[str, int] | None:
        return self.comparer.locate([self.plan])(site)

    def values(self, cid: str, prefix: str = "") -> tuple[NamedValue, ...]:
        """The arguments by name, and the whole case in the form the drivers read."""
        case, project = self.case(cid), self.comparer.library.project
        translated = self.comparer.library.translated(self.start.key)
        assert isinstance(translated, Translated)
        unit = project.units[translated.unit]
        names = [f"{row.name or f'argument {n}'}{f' from byte {row.offset}' if row.offset else ''}"
                 for n, row in enumerate(parameters(unit.module, unit.layout, translated.function))]
        names += unreceived(self.start.statement, self.start.space, translated)
        variables = {number: kind[2:] for kind, number in places(case).items()}
        out = []
        for name, (kind, x, y) in zip(names, case.args, strict=True):
            block = f"variable {variables[x]}" if x in variables else f"buffer {x}"
            value = "null" if kind == "n" else f"{x:#x}" if kind == "i" else (
                f"byte {y} of {block}, which has {len(case.buffers[x].data)} bytes")
            out.append(NamedValue(f"{prefix}{name}"[:200], value))
        if variables:
            held = "; ".join(f"{name} = {_contents(case.buffers[n])}" for n, name in sorted(variables.items()))
            out.append(NamedValue(f"{prefix}variables", held if len(held) <= 4000 else f"{held[:4000]} ..."))
        if pick := cid.partition("?")[2]:
            each = "the number of earlier picks" if pick == "n" else pick
            out.append(NamedValue(f"{prefix}open results", f"Mem.pick returns {each}, and 0 gives another run"))
        line = case.line("case", 0)
        return (*out, NamedValue(f"{prefix}case", line)) if len(line) <= 65536 else tuple(out)

    def row(self, cid: str) -> dict[str, object]:
        a = self.answers[cid]
        return {"case": self.case(cid).line(cid, 0), "allowed": a.allowed, "within_limits": a.within,
                "holds": a.holds, "unset": a.unset, "occurs": list(a.occurs), "model": _plain(a.run),
                "relaxed": a.relaxed and _plain(a.relaxed)}

    def write(self, path: Path, proposition_sha256: str, **about: object) -> None:
        """Everything the result rests on, one JSON object per line."""
        first = {"function": self.start.function_id, "unit": self.start.key[0], "symbol": self.start.key[1],
                 "proposition": proposition_sha256,
                 "statement": sha256(self.start.statement.source.encode()).hexdigest(),
                 "model": model_digest(self.comparer.library, self.start.key), **about}
        rows = [first, *(self.row(cid) for cid in self.answers)]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows))


@dataclass
class _Runs(_Asked):
    """The cases of a question, with what the native build says about them too."""

    question: Question = field(kw_only=True)
    root: Path = field(kw_only=True)
    native: dict[str, Run] = field(default_factory=dict)
    #: The number of each replayed case in the native build's own output.
    numbers: dict[str, str] = field(default_factory=dict)
    folder: Path | None = None

    def ask(self, cases: Mapping[str, Input], others: Mapping[str, str] | None = None) -> None:
        self.cases |= cases
        covered = models(self.comparer.library, (one.key for one in self.question.versions))
        self.answers |= evaluate(self.comparer, self.start, cases, {**(others or {}), **covered},
                                 self.question.limited(self.start))

    def row(self, cid: str) -> dict[str, object]:
        native = self.native.get(cid)
        return {**super().row(cid), "native_case": self.numbers.get(cid), "native": native and _plain(native),
                "native_memory": native and native.memory and _plain(native.memory)}

    def replay(self, ids: Iterable[str], folder: Path, most: int | None = None) -> None:
        """Run the inputs of some runs natively, only the first ``most`` if given.

        The build has to answer every case of the plan it is given. It settles open results as its
        library does, so all runs of an input are compared with the same native run.
        """
        ids = list(ids)
        numbers = {cid: f"0.{i}" for i, cid in enumerate(inputs_of(ids)[:most])}
        self.numbers = {cid: numbers[input_of(cid)] for cid in ids if input_of(cid) in numbers}
        if not numbers:
            return
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(parents=True)
        self.folder = folder
        plan = replace(self.plan, cases=[self.cases[cid] for cid in numbers])
        lines = [self.cases[cid].line(number, 0) for cid, number in numbers.items()]
        try:
            runs = self.comparer.native(self.start.key[0], [plan], folder, lines)[0]
        except RuntimeError as e:
            raise NotRun("no answer from the native build", str(e)[:1500]) from e
        self.native = {cid: runs[number] for cid, number in self.numbers.items()}

    def context(self, cid: str) -> Case:
        case = self.case(cid)
        private = frozenset(n for n, b in enumerate(case.buffers) if b.private)
        variables, plans = places(case), [self.plan]
        return Case(len(case.buffers) - len(variables), private, self.comparer.library.replaced(self.start.key),
                    self.locate, variables, self.comparer.unwatched(plans), self.comparer.prints(plans))

    def use(self, site: tuple[str, int]) -> frozenset[ModelErrorKind]:
        """How the code uses an element address that the model blames."""
        library = self.comparer.library
        for k in library.closure(self.start.key):
            module, translated = library.module(k), library.translated(k)
            if module.name == f"Model.{site[0]}" and isinstance(translated, Translated):
                return element_use(translated.function, module.sites[site[1]])
        return ACCESS

    def failure(self, cid: str) -> Failure:
        answer = self.answers[cid]
        return examine(answer.run, answer.relaxed, self.native.get(cid, Run("harness", "no result line")),
                       self.context(cid), self.question.claimed, self.use)

    def differences(self) -> tuple[list[str], list[str]]:
        """The inputs on which the native run differs from the only run of the model, and from each of several.

        An input is in neither list if one of its runs has no answer or could not be compared.
        """
        disagreements, unmatched = [], []
        runs: dict[str, list[str]] = {}
        for cid in self.answers:
            runs.setdefault(input_of(cid), []).append(cid)
        for given, tried in runs.items():
            whys = {cid: judge(self.native[cid], self.answers[cid].run, self.answers[cid].relaxed, self.context(cid))
                    for cid in tried if cid in self.native}
            if len(whys) < len(tried) or any(v.result not in ("mismatch", "failed") for v in whys.values()):
                continue
            if len(tried) == 1:
                disagreements.append(f"case {given}: {whys[given].why}")
            else:
                each = "; ".join(f"{cid}: {v.why}" for cid, v in whys.items())
                unmatched.append(f"case {given}: native matches none of {len(tried)} tried runs ({each})")
        return disagreements, unmatched

    def looks_claimed(self, answer: Answer) -> bool:
        """The model alone suggests the claimed failure. This picks inputs and decides nothing."""
        if not answer.broken:
            return False
        if answer.run.status != "ub":
            template = self.question.proposition.property.template
            return self.start == self.question.start and template is not PropertyTemplate.NO_UNDEFINED_BEHAVIOR
        runs = [r for r in (answer.run, answer.relaxed) if r is not None and r.status == "ub"]
        lines = {(p.path, n) for p in self.question.claim.locations if p.start_line
                 for n in range(p.start_line, (p.end_line or p.start_line) + 1)}
        for r in runs:
            here = r.site and self.locate(r.site)
            place = here and in_target(*here)
            # Only the native run tells whether a library function used the null pointer.
            kinds = MODEL_KINDS[r.kind] | ({K.NULL_DEREFERENCE} if r.kind == "nonnullArg" else set())
            if self.question.claimed & kinds and (not lines or place is None or place in lines):
                return True
        return False

    def site(self, place: Place | None) -> SourceLocation | None:
        if place is None:
            return None
        path, line = place
        rows = [f for f in self.question.functions if f.source_path == path and f.start_line is not None
                and f.end_line is not None and f.start_line <= line <= f.end_line]
        name = max(rows, key=lambda f: (f.start_line or 0, f.function_id == self.start.function_id)
                   ).qualified_name if rows else None
        file = self.root / path
        digest = lines_sha256(file.read_bytes(), line, line) if file.is_file() else None
        return SourceLocation(path, line, line, function=name if name and len(name) <= 1000 else None,
                              line_sha256=digest)

    def reproduction(self, failure: Failure) -> NativeReproduction:
        assert self.folder is not None
        name = "memory" if failure.memory_build else "address"
        level = self.question.level(self.start)
        direct = " The function was called directly, not from an entry function of the component."
        how = direct if level is ReproductionLevel.FUNCTION_HARNESS else ""
        return NativeReproduction(level, self.start.function_id, self.question.setup(self.start),
                                  failure.reproduced, failure.observation[:1900] + how,
                                  _digest(self.folder / name), _digest(self.folder / f"{name}.out"))

    @property
    def files(self) -> tuple[Path, ...]:
        """The native binaries and what they printed."""
        return native_files(self.folder) if self.folder else ()


def _plain(run: Run) -> dict:
    fields = {"status": run.status, "detail": run.detail, "kind": run.kind, "site": run.site, "report": run.report,
              "values": run.values}
    return {name: value for name, value in fields.items() if value}


def native_files(folder: Path) -> tuple[Path, ...]:
    return tuple(f for name in ("address", "memory") for f in (folder / name, folder / f"{name}.out") if is_regular(f))


def _digest(file: Path) -> str:
    return left_file_sha256(file)


def model_digest(library: Library, key: Key) -> str:
    """A digest of a function's model, everything it calls and the support library."""
    modules = [library.module(k) for k in library.closure(key)]
    h = sha256(support_digest().encode())
    for m in sorted(modules, key=lambda m: m.name):
        h.update(f"\0{m.name}\0{m.text}".encode())
    return h.hexdigest()


def search(question: Question, budget: Budget = Budget()) -> SearchResult:  # noqa: B008
    """Look for an allowed input that breaks the statement, and for one that satisfies the assumptions.

    Each compiled version that the statement covers is searched in turn, until one gives a
    counterexample that can confirm the finding.
    """
    versions = question.versions
    if len(versions) == 1:
        return _search(question, budget, question.folder)
    tried: dict[str, SearchResult] = {}
    for n, one in enumerate(versions):
        found = _search(one, budget, question.folder / f"version{n}")
        tried[one.start.function_id] = found
        if found.as_claimed and not any(_shortfall(found)):
            break
    own = tried[question.proposition.function_id]
    best = min((r for r in tried.values() if r.counterexample is not None), key=_shortfall, default=own)
    return SearchResult(
        best.counterexample, best.as_claimed, own.satisfiability, own.exercised,
        max((r.assumptions for r in tried.values()), key=list(Assumptions).index),
        sum(r.cases for r in tried.values()), sum(r.allowed for r in tried.values()),
        sum(r.failing for r in tried.values()),
        dict(sum((Counter(r.unanswered) for r in tried.values()), Counter())),
        tuple(f"{name}: {row}" for name, r in tried.items() for row in r.disagreements),
        tuple(f"{name}: {row}" for name, r in tried.items() for row in r.unmatched),
        next((f"{name}: {r.unset}" for name, r in tried.items() if r.unset), ""), best.entry_notes,
        "" if best.as_claimed else "; ".join(f"{name}: {r.reason}" for name, r in tried.items() if r.reason),
        tuple(file for r in tried.values() for file in r.files),
        {name: r for name, r in tried.items() if r is not own})


@dataclass(frozen=True)
class FactInputs:
    """Whether a fact's statement says anything, and an input on which it is false in the model.

    ``satisfiability`` is empty when the statement could not be evaluated, and ``reason`` says why.
    ``failing`` describes an allowed input that breaks the statement, so no proof of it exists. The
    native build is not run, because this says nothing about a finding. ``files`` has the log.
    """

    satisfiability: SatisfiabilityCheck | None = None
    failing: str | None = None
    reason: str | None = None
    files: tuple[Path, ...] = ()


def allowed_input(comparer: Comparer, key: Key, statement: FactStatement,
                  budget: Budget = Budget()) -> FactInputs:  # noqa: B008
    """Look for an input that a fact's statement allows. ``key`` is the function it is about."""
    asked, frozen = _Asked(comparer, Entry(statement.function_id, key, statement.statement)), statement.ref.sha256
    try:
        for n in range(budget.rounds):
            asked.ask(asked.generate(str(n), budget.cases, budget.seed + n))
            if asked.allowed:
                break
    except NotRun as e:
        return FactInputs(reason=str(e))
    log = comparer.work / "counterexample" / frozen[:16] / "allowed.jsonl"
    asked.write(log, frozen, seed=budget.seed, rounds=n + 1, cases_per_round=budget.cases)
    allowed, seen = asked.allowed, asked.seen()
    chosen = next((cid for cid in (*seen.values(), *allowed) if cid), None)
    broken = min((cid for cid, a in allowed.items() if a.false), key=asked.size, default=None)
    return FactInputs(
        SatisfiabilityCheck(frozen, bool(allowed), bool(allowed) and None not in seen.values(),
                            asked.values(chosen) if chosen else (), _digest(log)),
        _breaks(asked, broken) if broken else None, files=(log,))


def _breaks(asked: _Asked, cid: str) -> str:
    """How an input breaks a statement in the model, in words."""
    run = asked.answers[cid].run
    place = run.site and asked.locate(run.site)
    where = f" at {place[0].removeprefix(TARGET)}:{place[1]}" if place else ""
    ended = {"ub": f"has undefined behaviour ({run.kind}){where}", "threw": f"throws ({run.detail})",
             "aborted": f"stops the program ({run.detail})"}.get(run.status, "returns")
    given = "; ".join(f"{v.name} = {v.value}" for v in asked.values(cid) if v.name != "case")
    why = " only because it reads bytes that the input leaves unset" if asked.answers[cid].unset else ""
    return (f"The model {ended} on an allowed input, and the statement is false there{why}. "
            f"Input: {given or 'no arguments'}.")[:4000]


def _shortfall(result: SearchResult) -> tuple[bool, ...]:
    """What keeps a version's counterexample from confirming the finding, most important first."""
    example = result.counterexample
    assert example is not None
    native = example.native
    return (not result.as_claimed, example.satisfies_limits is False, native is None or not native.reproduced,
            native is None or native.level is ReproductionLevel.FUNCTION_HARNESS, not example.satisfies_preconditions)


def _search(question: Question, budget: Budget, work: Path) -> SearchResult:
    """The search for one function."""
    comparer, frozen = question.comparer, question.proposition.ref.sha256
    runs = _Runs(comparer, question.start, question=question, root=comparer.capture.source_root)
    try:
        for n in range(budget.rounds):
            runs.ask(runs.generate(str(n), budget.cases, budget.seed + n))
            allowed, seen = runs.allowed, runs.seen()
            if None not in seen.values() and any(
                    a.within is not False and runs.looks_claimed(a) for a in allowed.values()):
                break
        answered = [cid for cid, a in allowed.items() if a.run.status in ANSWERED]
        runs.replay(answered, work / "native")
    except NotRun as e:
        return SearchResult(reason=str(e))
    log = work / "search.jsonl"
    runs.write(log, frozen, seed=budget.seed, rounds=n + 1, cases_per_round=budget.cases)
    log_sha256 = _digest(log)

    if not allowed:
        inputs = len(runs.plan.translated.program.params)
        proved = contradictory(comparer.build, question.start, inputs)
        assumptions = Assumptions.CONTRADICTORY if proved else Assumptions.NOT_FOUND
    else:
        assumptions = Assumptions.SATISFIED if None not in seen.values() else Assumptions.SITUATION_NOT_REACHED
    chosen = list(dict.fromkeys(cid for cid in seen.values() if cid)) or list(islice(allowed, 1))
    rows = [runs.values(cid, f"input {n}: " if len(chosen) > 1 else "") for n, cid in enumerate(chosen, 1)]
    witnesses = tuple(v for row in rows for v in row)[:256]

    failures = {cid: runs.failure(cid) for cid in answered if runs.answers[cid].broken}
    example, as_claimed = _best(runs, failures, log_sha256)
    notes: tuple[str, ...] = ()
    more: tuple[Path, ...] = ()
    if example is None:
        example = _outside(runs, log_sha256)
    elif as_claimed and question.level(question.start) is ReproductionLevel.FUNCTION_HARNESS:
        example, notes, more = _from_entry(question, budget, example, work / "entry")
    disagreements, unmatched = runs.differences()
    unset = min((cid for cid, a in allowed.items() if a.false and a.unset), key=runs.size, default=None)
    return SearchResult(
        example, as_claimed, SatisfiabilityCheck(frozen, bool(allowed), assumptions is Assumptions.SATISFIED, witnesses, log_sha256),
        {name: runs.values(cid) for name, cid in seen.items() if cid}, assumptions,
        len(inputs_of(runs.answers)), len(inputs_of(allowed)), len(inputs_of(failures)),
        dict(Counter(status for _, status in {(input_of(cid), a.run.status) for cid, a in allowed.items()}
                     if status not in ANSWERED)),
        tuple(disagreements), tuple(unmatched), _breaks(runs, unset) if unset else "", notes, "",
        (log, *runs.files, *more))


def _best(runs: _Runs, failures: Mapping[str, Failure], log_sha256: str) -> tuple[Counterexample | None, bool]:
    """The most useful failing input: the claimed failure, then another native failure, then the rest.

    Among equals, an input within the contract's limits comes first, because only that one can confirm.
    """
    question = runs.question
    rows = []
    for cid, failure in failures.items():
        example = Counterexample(question.proposition.ref.sha256, runs.values(cid), True, failure.kind,
                                 runs.site(failure.place), log_sha256, runs.reproduction(failure),
                                 version=question.version, satisfies_limits=runs.answers[cid].within)
        matches = counterexample_matches(question.claim, question.proposition, example)
        rows.append(((not (failure.reproduced and matches), not failure.reproduced, not matches,
                      runs.answers[cid].within is False, runs.size(cid), cid), example))
    if not rows:
        return None, False
    rank, example = min(rows, key=lambda row: row[0])
    return example, not rank[0]


def _from_entry(question: Question, budget: Budget, example: Counterexample,
                work: Path) -> tuple[Counterexample, tuple[str, ...], tuple[Path, ...]]:
    """Make the failure of an internal function happen again from an entry function.

    Returns the example with the native run that starts at the entry and the files of that run, or
    the unchanged example with the reasons. A run that breaks the limits of its entry is used only when
    no other was found, and the reasons then say so.
    """
    library, notes = question.comparer.library, []
    beyond: tuple[Counterexample, tuple[Path, ...]] | None = None
    for n, entry in enumerate(question.entries):
        runs = _Runs(question.comparer, entry, question=question, root=question.comparer.capture.source_root)
        if question.level(entry) is not ReproductionLevel.COMPONENT_ENTRY:
            notes.append(f"{entry.function_id} is not an entry function in the contract")
            continue
        if question.key not in library.closure(entry.key):
            notes.append(f"{entry.function_id} does not call the function")
            continue
        likely: list[str] = []
        try:
            for k in range(budget.rounds):
                runs.ask(runs.generate(str(k), budget.cases, budget.seed + k))
                likely = [cid for cid, a in runs.answers.items() if a.allowed and runs.looks_claimed(a)]
                if any(runs.answers[cid].within is not False for cid in likely):
                    break
            likely.sort(key=lambda cid: (runs.answers[cid].within is False, runs.size(cid), cid))
            runs.replay(likely, work / str(n), VARIANT_RUNS)
        except NotRun as e:
            notes.append(f"{entry.function_id}: {e}"[:2000])
            continue
        log = work / f"{n}.jsonl"
        runs.write(log, question.proposition.ref.sha256, seed=budget.seed, entry=entry.function_id, search_log_sha256=example.log_sha256)
        broke_limits = False
        for cid in runs.native:
            failure, within = runs.failure(cid), runs.answers[cid].within
            if failure.reproduced and (failure.kind, runs.site(failure.place)) == (example.model_error, example.site):
                native = runs.reproduction(failure)
                inputs = ", ".join(f"{v.name} = {v.value}" for v in runs.values(cid) if v.name != "case")
                said = f"{native.observation} Called from {entry.function_id} with {inputs}; case {cid} in the log."
                native = replace(native, observation=said[:2000])
                found = replace(example, native=native, log_sha256=_digest(log), satisfies_limits=within)
                if within is not False:
                    return found, (), (log, *runs.files)
                beyond, broke_limits = beyond or (found, (log, *runs.files)), True
        tried = len(inputs_of(runs.allowed))
        notes.append(f"{entry.function_id}: only inputs that break the contract's limits led to the same failure"
                     if broke_limits else
                     f"{entry.function_id}: none of {tried} allowed inputs led to the same failure")
    if beyond is not None:
        return beyond[0], tuple(notes), beyond[1]
    return example, tuple(notes) or ("no entry function was given",), ()


def _outside(runs: _Runs, log_sha256: str) -> Counterexample | None:
    """An input the contract rules out that fails as claimed. It shows what the assumptions carry."""
    question = runs.question
    for cid, a in sorted(runs.answers.items(), key=lambda row: (runs.size(row[0]), row[0])):
        if a.allowed or not a.broken or a.run.site is None:
            continue
        kinds, here = MODEL_KINDS[a.run.kind], runs.locate(a.run.site)
        kind = one_kind(kinds & runs.use(a.run.site) if kinds == ACCESS else kinds, question.claimed)
        site = runs.site(here and in_target(*here))
        example = Counterexample(question.proposition.ref.sha256, runs.values(cid), False, kind, site, log_sha256, None,
                                 version=question.version)
        if kind is not None and counterexample_matches(question.claim, question.proposition, example):
            return example
    return None


# -- edits that make an issue real

@dataclass(frozen=True)
class Edit:
    """A change to one file that keeps every line where it is."""

    kind: VariantKind
    path: str
    line: int
    what: str
    changes: tuple[tuple[int, int, str], ...]

    def apply(self, text: str) -> str:
        for start, end, new in sorted(self.changes, reverse=True):
            text = text[:start] + new + "\n" * text.count("\n", start, end) + text[end:]
        return text


class Token(NamedTuple):
    text: str
    start: int
    end: int
    line: int
    kind: str


TOKEN = re.compile(
    r"""(?P<skip>\s+|//[^\n]*|/\*.*?\*/|^[ \t]*\#(?:\\.|[^\n\\])*)
      |(?P<text>R"(?P<mark>[^(\s]*)\(.*?\)(?P=mark)"|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')
      |(?P<word>[A-Za-z_]\w*)
      |(?P<number>\.?\d(?:[eEpP][+-]|[\w.]|'\w)*)
      |(?P<sign>->|\+\+|--|<<=|>>=|<<|>>|[<>=!]=|&&|\|\||[-+*/%&|^]=|::|\.\.\.|.)""",
    re.X | re.S | re.M,
)
EXITS = ("return", "break", "continue", "throw", "goto")
KEYWORDS = frozenset((*EXITS, *"""if else for while do switch case default sizeof alignof new delete const constexpr
    static struct class enum union void bool char short int long float double signed unsigned auto this nullptr true
    false static_cast reinterpret_cast const_cast dynamic_cast catch try operator typename template""".split()))
ASSIGN = frozenset("= += -= *= /= %= &= |= ^= <<= >>=".split())
CLAMPS = re.compile(r"(?i)(min|max|clamp|minimum|maximum|limit)")
CHECKS = re.compile(r"(?i)(?!static_)\w*assert\w*|D?CHECK\w*|ENSURE\w*|VERIFY\w*|REQUIRE\w*")

#: How to make each kind of failure happen on a line: which part of the line to replace, and by what.
_BEYOND = (("index", "({0}) + 1024"), ("pointer", "({0}) + 1"), ("argument", "({0}) + 1024"),
           ("argument", "(char *)({0}) + 1024"), ("pointer", "({0}) + 1024"), ("member", "(this + 1)->{0}"))
_FREED = (("pointer", "__builtin_free((void *)({0})), ({0})"), ("argument", "__builtin_free((void *)({0})), ({0})"),
          ("deleted", "__builtin_free((void *)({0})), ({0})"))
#: A null pointer in a variable. The compiler would turn a plain one into a constant address.
_NULL = "__extension__ ({{ __typeof__(&*({0})) none = 0; none; }})"
FAULTS: dict[ModelErrorKind, tuple[tuple[str, str], ...]] = {
    K.OUT_OF_BOUNDS_READ: _BEYOND,
    K.OUT_OF_BOUNDS_WRITE: _BEYOND,
    K.NULL_DEREFERENCE: (("pointer", _NULL), ("argument", "0")),
    K.DANGLING_POINTER: _FREED,
    K.INVALID_FREE: (*_FREED[1:], ("pointer", "__builtin_free((char *)({0}) + 1), ({0})")),
    K.UNINITIALIZED_READ: (("initial value", ""),),
    K.MISALIGNED_ACCESS: (("pointer", "(__typeof__(&*({0})))((char *)({0}) + 1)"),),
    K.SIGNED_OVERFLOW: (("sum", "{0} 2147483647 {0}"), ("sum", "{0} 9223372036854775807 {0}")),
    K.DIVISION_BY_ZERO: (("quotient", "{0} 0 *"),),
    K.INVALID_SHIFT: (("shift", "{0} 64 +"),),
    K.INVALID_POINTER_ARITHMETIC: (("pointer", _NULL + " + 1"),),
    K.UNREACHABLE_EXECUTED: (("argument", "__builtin_unreachable(), ({0})"), ("value", "__builtin_unreachable(), ({0})")),
    K.CALLEE_PRECONDITION: (("argument", "0"), ("second argument", "(char *)({1}) + 1")),
}
WRONG_VALUES = (("value", "({0}) + 1"), ("value", "!({0})"), ("value", "0"))


class _Code:
    """The tokens of one file, without comments and preprocessor lines."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.tokens: list[Token] = []
        self.pair: dict[int, int] = {}
        line, at, opened = 1, 0, []
        for m in TOKEN.finditer(text):
            line, at = line + text.count("\n", at, m.start()), m.start()
            if m.lastgroup == "skip":
                continue
            if m[0] in ("(", "[", "{"):
                opened.append(len(self.tokens))
            elif m[0] in (")", "]", "}") and opened:
                self.pair[opened[-1]] = len(self.tokens)
                self.pair[len(self.tokens)] = opened.pop()
            self.tokens.append(Token(m[0], m.start(), m.end(), line, m.lastgroup or ""))

    def at(self, i: int) -> str:
        return self.tokens[i].text if 0 <= i < len(self.tokens) else ""

    def said(self, lo: int, hi: int) -> str:
        return self.text[self.tokens[lo].start:self.tokens[hi - 1].end] if lo < hi else ""

    def change(self, lo: int, hi: int, new: str) -> tuple[int, int, str]:
        return self.tokens[lo].start, self.tokens[hi - 1].end, new

    def names(self, lo: int, hi: int) -> set[str]:
        """Variables and members named in a range, not functions, types in casts or keywords."""
        return {t.text for i, t in enumerate(self.tokens[lo:hi], lo)
                if t.kind == "word" and t.text not in KEYWORDS and self.at(i + 1) not in ("(", "::")}

    def split(self, lo: int, hi: int, mark: str) -> list[tuple[int, int]]:
        """The parts of a range between marks that are not inside brackets."""
        out, i, start = [], lo, lo
        while i < hi:
            if self.at(i) == mark:
                out.append((start, i))
                start = i + 1
            i = self.pair.get(i, i) + 1 if self.at(i) in ("(", "[", "{") else i + 1
        return [*out, (start, hi)]

    def until(self, i: int, marks: Collection[str]) -> int:
        """The first of some marks from ``i`` on, or the end of the enclosing bracket."""
        while i < len(self.tokens) and self.at(i) not in marks and self.at(i) not in (")", "]", "}"):
            i = self.pair.get(i, i) + 1 if self.at(i) in ("(", "[", "{") else i + 1
        return i

    def back(self, i: int, marks: Collection[str]) -> int:
        """Where the expression that ends before ``i`` starts, going back to one of some marks."""
        while i > 0 and self.at(i - 1) not in marks and self.at(i - 1) not in ("(", "[", "{", "}"):
            i = self.pair.get(i - 1, i - 1) if self.at(i - 1) in (")", "]") else i - 1
        return i

    def statement(self, i: int) -> int:
        """The end of the statement that starts at ``i``."""
        word = self.at(i)
        if word == "{":
            return self.pair.get(i, i) + 1
        if word in ("if", "for", "while", "switch"):
            j = i + 2 if self.at(i + 1) == "constexpr" else i + 1
            end = self.statement(self.pair.get(j, j) + 1)
            return self.statement(end + 1) if word == "if" and self.at(end) == "else" else end
        if word in ("do", "try", "else"):
            i = self.statement(i + 1)
        return self.until(i, (";",)) + 1

    def primary(self, i: int) -> int:
        """Where the expression with members, calls and elements that ends at ``i`` starts."""
        while True:
            if self.at(i) in (")", "]"):
                i = self.pair.get(i, i)
                if self.at(i) == "[" or self.tokens[i - 1].kind == "word" and self.at(i - 1) not in KEYWORDS:
                    i -= 1
                    continue
                return i
            if self.at(i - 1) not in ("->", ".", "::"):
                return i
            i -= 2


def _forced(code: _Code, lo: int, hi: int, new: str) -> tuple[int, int, str]:
    """A condition with a fixed value. What it does besides comparing still happens."""
    acts = any(code.at(i) in ASSIGN | {"++", "--"} or code.at(i + 1) == "(" and code.tokens[i].kind == "word"
               and code.at(i) not in KEYWORDS for i in range(lo, hi))
    text = code.said(lo, hi)
    return code.change(lo, hi, new if not acts else f"(({text}) {'||' if new == '1' else '&&'} {new})")


class _Guard(NamedTuple):
    """A check and the ways to remove it: each part of its condition, then all of it."""

    line: int
    names: set[str]
    ways: tuple[tuple[int, int, str], ...]
    whole: tuple[int, int, str] | None


def _guards(code: _Code, lo: int, hi: int, lines: Collection[int]) -> Iterator[_Guard]:
    for i in range(lo, hi):
        word, line = code.at(i), code.tokens[i].line
        if word in ("if", "while", "for"):
            j = i + 2 if code.at(i + 1) == "constexpr" else i + 1
            end = code.pair.get(j, j)
            parts = code.split(j + 1, end, ";")
            if code.at(j) != "(" or word == "for" and len(parts) != 3:
                continue
            a, b = parts[1] if word == "for" else parts[-1]
            if a >= b:
                continue
            inside = any(t.line in lines for t in code.tokens[end + 1:code.statement(end + 1)])
            itself = any(t.line in lines for t in code.tokens[i:end])
            # The claimed line is reached through the body, or by not entering it.
            values = ("1", "0") if itself else ("1",) if inside else ("0",)
            ways = []
            for value in values:
                clauses = code.split(a, b, "&&" if value == "1" else "||")
                ways += [_forced(code, *c, value) for c in clauses if len(clauses) > 1]
            whole = [_forced(code, a, b, value) for value in values] if inside or not itself else []
            yield _Guard(line, code.names(a, b), (*ways, *whole), whole[0] if whole else None)
        elif word == "?":
            a, b = code.back(i, (";", ",", ":", "return", *ASSIGN)), code.until(i + 1, (";", ","))
            colon = code.until(i + 1, (":",))
            if code.at(colon) == ":":
                arms = [code.change(a, b, f"({code.said(*arm)})") for arm in ((i + 1, colon), (colon + 1, b))]
                yield _Guard(line, code.names(a, b), tuple(arms), None)
        elif code.tokens[i].kind == "word" and code.at(i + 1) in ("(", "<"):
            j = i + 1
            if code.at(j) == "<":
                j = next((k + 1 for k in range(j, min(j + 8, hi)) if code.at(k) == ">"), j)
            if code.at(j) != "(" or j not in code.pair:
                continue
            args, first = code.split(j + 1, code.pair[j], ","), code.primary(i)
            if CLAMPS.fullmatch(word) and len(args) > 1:
                ways = [code.change(first, code.pair[j] + 1, f"({code.said(*a)})") for a in args]
                yield _Guard(line, code.names(j, code.pair[j]), tuple(ways), None)
            elif CHECKS.fullmatch(word) and code.at(first - 1) in (";", "{", "}", ")", ":", "else"):
                gone = code.change(first, code.pair[j] + 1, "((void)0)")
                yield _Guard(line, code.names(j, code.pair[j]), (gone,), gone)
        elif word in ("&", "%") and _operand(code, i - 1) and code.tokens[i + 1].kind in ("word", "number"):
            end = i + 2
            while code.at(end) in ("->", ".", "::"):
                end += 2
            yield _Guard(line, code.names(code.primary(i - 1), end), (code.change(i, end, ""),), None)


def _operand(code: _Code, i: int) -> bool:
    """Whether an operand ends here, so that a sign after it takes two operands."""
    return code.at(i) in (")", "]") or code.tokens[i].kind != "sign" and code.at(i) not in KEYWORDS - {"this"}


def _parts(code: _Code, lo: int, hi: int, lines: Collection[int]) -> dict[str, list[tuple[int, int, str]]]:
    """The parts of the claimed lines that a fault can replace. The text is what ``{1}`` stands for."""
    out: dict[str, list[tuple[int, int, str]]] = {}

    def add(role: str, a: int, b: int, other: str = "") -> None:
        if a < b and (a, b, other) not in out.setdefault(role, []):
            out[role].append((a, b, other))

    for i in (i for i in range(lo, hi) if code.tokens[i].line in lines):
        word, before = code.at(i), _operand(code, i - 1)
        if word == "(" and before and code.tokens[i - 1].kind == "word" and i in code.pair:
            args = code.split(i + 1, code.pair[i], ",")
            for a in args:
                add("argument", *a)
            if len(args) > 1:
                add("second argument", *args[1], code.said(*args[0]))
        elif word == "->":
            add("pointer", code.primary(i - 1), i)
        elif word == "[" and before and i in code.pair:
            add("pointer", code.primary(i - 1), i)
            add("index", i + 1, code.pair[i])
        elif word == "*" and not before and (code.tokens[i + 1].kind == "word" or code.at(i + 1) == "("):
            end = code.pair.get(i + 1, i + 1) + 1
            while code.at(end) in ("->", ".", "[", "("):
                end = code.pair.get(end, end + 1) + 1
            add("pointer", i + 1, end)
        elif word in ("+", "-", "*", "<<", "/", "%", ">>") and before:
            add("sum" if word in "+-*" else "quotient" if word in "/%" else "shift", i, i + 1)
        elif word in ("return", "delete") or word in ASSIGN:
            start = i + 3 if code.at(i + 1) == "[" else i + 1
            add("deleted" if word == "delete" else "value", start, code.until(start, (";", ",")))
            if word in ASSIGN and code.back(i, (";",)) == i - 1:
                add("member", i - 1, i)
    used = {name for i in range(lo, hi) if code.tokens[i].line in lines for name in code.names(i, i + 1)}
    for i in (i for i in range(lo, hi) if code.tokens[i].line not in lines):
        if code.at(i) == "=":
            start, end = code.back(i, (";",)), code.until(i, (";",))
            if code.names(start, i) & used:
                add("initial value", i if code.tokens[start + 1].kind == "word" or code.at(start + 1) == "*"
                    else start, end)
        elif code.at(i) == "memset" and i + 1 in code.pair and code.names(i + 1, code.pair[i + 1]) & used:
            add("initial value", i, code.pair[i + 1] + 1)
    return out


def _faults(code: _Code, lo: int, hi: int, lines: Collection[int],
            kinds: Collection[ModelErrorKind]) -> Iterator[tuple[str, tuple[int, int, str]]]:
    parts = _parts(code, lo, hi, lines)
    for row in zip_longest(*([FAULTS.get(k, ()) for k in sorted(kinds)] or [WRONG_VALUES])):
        for role, template in filter(None, row):
            found = parts.get(role, [])
            if role == "argument" and K.OUT_OF_BOUNDS_WRITE not in kinds:
                found = [*found[1:], *found[:1]]
            for a, b, other in found:
                new = template.format(code.said(a, b), other)
                yield code.said(a, b), code.change(a, b, new if code.tokens[a].kind == "sign" and b == a + 1 or not new
                                                   else f"({new})")


def _hops(code: _Code, lo: int, hi: int, lines: Collection[int]) -> dict[str, int]:
    """Names on the claimed lines, and names whose values reach them through that many assignments."""
    hops = {name: 0 for i in range(lo, hi) if code.tokens[i].line in lines for name in code.names(i, i + 1)}
    flows = [(code.names(code.back(i, (";", ",")), i), code.names(i, code.until(i, (";",))))
             for i in range(lo, hi) if code.at(i) in ASSIGN]
    for n in range(1, 5):
        for target, source in flows:
            if any(hops.get(name, n) < n for name in target):
                for name in source:
                    hops.setdefault(name, n)
    return hops


def candidate_edits(files: Mapping[str, str], functions: Sequence[ModelFunction], locations: Sequence[SourceLocation],
                    kinds: Collection[ModelErrorKind]) -> Iterator[Edit]:
    """Edits that could make the claimed failure happen: missing checks first, then faults put in.

    Checks on the values used at the claimed place come before other checks, nearest first.
    """
    near: list[Edit] = []
    together: list[Edit] = []
    faults: list[Edit] = []
    rest: list[Edit] = []
    codes = {path: _Code(text) for path, text in files.items()}
    for f in functions:
        if f.source_path not in codes or f.start_line is None or f.end_line is None:
            continue
        path, code = f.source_path, codes[f.source_path]
        inside = [i for i, t in enumerate(code.tokens) if f.start_line <= t.line <= f.end_line]
        if not inside:
            continue
        lo, hi = inside[0], inside[-1] + 1
        lines = {n for p in locations if p.path == path and p.start_line
                 for n in range(p.start_line, (p.end_line or p.start_line) + 1) if f.start_line <= n <= f.end_line}
        if not lines and any(p.path == path and not p.start_line and p.function == f.qualified_name for p in locations):
            lines = set(range(f.start_line, f.end_line + 1))

        def removed(guard: _Guard, change: tuple[int, int, str], path: str = path, code: _Code = code) -> Edit:
            old = " ".join(code.text[change[0]:change[1]].split())[:300]
            what = f"`{old}` replaced by `{' '.join(change[2].split())[:300]}`" if change[2] else f"`{old}` removed"
            return Edit(VariantKind.GUARD_REMOVED, path, guard.line, what, (change,))

        hops = _hops(code, lo, hi, lines)
        guards = sorted(_guards(code, lo, hi, lines), key=lambda g: (
            g.line > max(lines, default=0), min((hops.get(n, 9) for n in g.names), default=9), -g.line))
        relevant = [g for g in guards if lines and g.line <= max(lines) and any(n in hops for n in g.names)]
        near += [removed(g, way) for g in relevant for way in g.ways]
        rest += [removed(g, way) for g in guards if g not in relevant for way in g.ways]
        whole = tuple(g.whole for g in relevant if g.whole)
        if len(whole) > 1:
            together.append(Edit(VariantKind.GUARD_REMOVED, path, min(lines), "all checks on the values used here removed",
                                 whole))
        faults += [Edit(VariantKind.SEEDED_FAULT, path, code.text.count("\n", 0, change[0]) + 1,
                        f"`{' '.join(old.split())[:300]}` replaced by `{' '.join(change[2].split())[:300]}`"
                        if change[2] else f"`{' '.join(old.split())[:300]}` removed", (change,))
                   for old, change in _faults(code, lo, hi, lines, kinds)] if lines else []
    # Versions of a function share their lines, so each edit is found once for each of them.
    near, faults = list(dict.fromkeys(near)), list(dict.fromkeys(faults))
    seen = set()
    for edit in (*near[:6], *together, *faults[:6], *near[6:], *faults[6:], *rest):
        if (edit.path, edit.changes) not in seen:
            seen.add((edit.path, edit.changes))
            yield edit


# -- variants

@dataclass(frozen=True)
class Attempt:
    """One edited copy of the code and what happened. ``result`` is ``fails as claimed`` or a reason.

    ``version`` names the compiled version that was run, if it is not the statement's own function.
    """

    edit: Edit
    result: str
    detail: str = ""
    version: str | None = None


@dataclass(frozen=True)
class SensitivityResult:
    """``check`` is set only when the statement failed as claimed, also natively, on some variant.

    ``versions`` has the same for each other compiled version that the statement covers.
    """

    check: SensitivityCheck | None
    attempts: tuple[Attempt, ...]
    files: tuple[Path, ...] = ()
    versions: Mapping[str, SensitivityCheck | None] = field(default_factory=dict)


def version_evidence(found: SearchResult, varied: SensitivityResult) -> tuple[VersionEvidence, ...]:
    """What was shown for each other compiled version, in the form a determination records."""
    return tuple(VersionEvidence(name, found.versions[name].satisfiability if name in found.versions else None, check)
                 for name, check in varied.versions.items())


def edited(question: Question, edit: Edit, folder: Path) -> Comparer:
    """The comparer for a copy of the code with one edit. Only units that contain the file change."""
    comparer = question.comparer
    old, library = comparer.capture, comparer.library
    file = folder / "edited" / edit.path
    file.parent.mkdir(parents=True, exist_ok=True)
    original = (old.source_root / edit.path).read_text("utf-8", "surrogateescape")
    file.write_text(edit.apply(original), "utf-8", "surrogateescape")
    reached = {k[0] for one in question.versions for k in (one.key, *library.closure(one.key))}
    name = Path(edit.path).name
    changed = [old.units[u] for u in sorted(reached) if u == edit.path or name in old.units[u].text()]
    # The edited file is mounted over the original, so paths, names and lines stay the same.
    mounts = {**{Path(h): t for h, t in old.mounts.items()}, file: TARGET + edit.path}
    try:
        new = capture(comparer.executor, old.source_root, [CompileUnit(u.path, u.cwd, u.argv) for u in changed],
                      folder / "capture", {TARGET.rstrip("/"): TARGET.rstrip("/")}, mounts)
        # What the contract keeps outside the model stays outside, so only the edit makes a difference.
        project = Project(library.project.boundary, dict(library.project.units))
        project.know(library.project.ambiguous, library.project.local)
        for u in changed:
            project.add_unit(u.path, new.units[u.path].text())
    except (CaptureError, IRSyntaxError) as e:
        raise NotRun("did not compile", str(e)[:1500]) from e
    build = LeanBuild(comparer.build.runner, comparer.build.folder.with_name(comparer.build.folder.name + "-variants"))
    return Comparer(Library(project, library.canonical),
                    Capture(old.source_root, new.compilers, {**old.units, **new.units}, new.mounts),
                    comparer.executor, build, folder)


def attempt(question: Question, edit: Edit, comparer: Comparer, original: Iterable[Input], folder: Path,
            budget: Budget) -> tuple[Attempt, SensitivityCheck | None]:
    """Run the unchanged statement on one function of a variant.

    The edit may remove the constant that leads to the interesting inputs, so the original's are run too.
    """
    library, key, version = question.comparer.library, question.key, question.version
    try:
        translated = comparer.library.translated(key)
        if isinstance(translated, Refused):
            raise NotRun("not modeled", translated.reasons[0].construct)
        digest = model_digest(comparer.library, key)
        if digest == model_digest(library, key):
            return Attempt(edit, "same model", version=version), None
        runs = _Runs(comparer, question.start, question=question, root=comparer.work / "edited")
        cases = runs.generate("variant", budget.cases, budget.seed)
        before = models(library, (one.key for one in question.versions))
        runs.ask(cases | {f"original.{i}": case for i, case in enumerate(original)}, before)
    except NotRun as e:
        return Attempt(edit, e.stage, e.detail, version), None
    broken = [cid for cid, a in runs.answers.items() if a.allowed and a.broken]
    likely = sorted((cid for cid in broken if runs.looks_claimed(runs.answers[cid])),
                    key=lambda cid: (runs.size(cid), cid))
    if not likely:
        kinds = Counter(runs.answers[cid].run.kind or "property" for cid in broken)
        ended = any(a.allowed and a.run.status in ANSWERED for a in runs.answers.values())
        result = "fails elsewhere" if broken else "statement holds" if ended else "no answer from Lean"
        return Attempt(edit, result, ", ".join(sorted(kinds)), version), None
    try:
        runs.replay(likely, folder / "native", VARIANT_RUNS)
    except NotRun as e:
        return Attempt(edit, e.stage, e.detail, version), None
    log = folder / "variant.jsonl"
    runs.write(log, question.proposition.ref.sha256, seed=budget.seed, edit=edit.what)
    log_sha256 = _digest(log)
    example, as_claimed = _best(runs, {cid: runs.failure(cid) for cid in runs.native}, log_sha256)
    assert example is not None and example.native is not None
    if not as_claimed:
        return Attempt(edit, "not reproduced as claimed", example.native.observation, version), None
    return Attempt(edit, "fails as claimed", example.native.observation, version), SensitivityCheck(
        question.proposition.statement_sha256, edit.kind, None, f"{edit.path}:{edit.line}: {edit.what}"[:2000],
        digest, True, example.model_error, example.native, log_sha256)


def edits(question: Question, budget: Budget) -> Iterator[Edit]:
    """Edits worth trying for the question's claim, best first."""
    root = question.comparer.capture.source_root
    paths = {f.source_path for f in question.functions if f.source_path is not None and f.outside is None}
    files = {path: (root / path).read_text("utf-8", "surrogateescape") for path in sorted(paths)}
    yield from islice(candidate_edits(files, question.functions, question.claim.locations,
                                      question.proposition.claimed_error_kinds), budget.edits)


def sensitivity(question: Question, budget: Budget = Budget()) -> SensitivityResult:  # noqa: B008
    """Look for a variant on which the statement and the native code fail as claimed.

    Each compiled version that the statement covers needs one. They may be different variants.
    """
    versions, work = question.versions, question.folder / "variant"
    checks: dict[str, SensitivityCheck | None] = {one.start.function_id: None for one in versions}
    others = question.proposition.other_versions
    originals: dict[str, list[Input]] = {}
    for one in versions:
        plan = planned(one.comparer, one.start, budget.cases, budget.seed)
        if isinstance(plan, Comparison):
            tried = tuple(Attempt(edit, "not modeled", plan.reason, one.version) for edit in edits(question, budget))
            return SensitivityResult(None, tried, versions=dict.fromkeys(others))
        originals[one.start.function_id] = plan.cases
    attempts: list[Attempt] = []
    files: list[Path] = []
    shutil.rmtree(work, ignore_errors=True)
    for n, edit in enumerate(edits(question, budget)):
        copy, kept = work / str(n), len(files)
        try:
            comparer = edited(question, edit, copy)
        except NotRun as e:
            attempts.append(Attempt(edit, e.stage, e.detail))
        else:
            for k, one in enumerate(versions):
                name, folder = one.start.function_id, copy / f"version{k}"
                if checks[name] is None:
                    done, checks[name] = attempt(one, edit, comparer, originals[name], folder, budget)
                    attempts.append(done)
                    if checks[name] is not None:
                        files += [folder / "variant.jsonl", *native_files(folder / "native")]
        if len(files) == kept:
            shutil.rmtree(copy, ignore_errors=True)
        if None not in checks.values():
            break
    return SensitivityResult(checks[question.proposition.function_id], tuple(attempts), tuple(files),
                             {name: checks[name] for name in others})
