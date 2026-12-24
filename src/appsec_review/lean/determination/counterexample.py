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
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field, replace
from enum import StrEnum
from functools import cached_property
from hashlib import sha256
from itertools import islice, takewhile
from pathlib import Path
from typing import Any

from appsec_review.lean.compare.descriptions import check_calls, lean_module, module_name, without_place
from appsec_review.lean.compare.inputs import Buffer, parameters
from appsec_review.lean.compare.inputs import Case as Input
from appsec_review.lean.compare.judge import (
    NULL_BASE,
    Case,
    NotLinked,
    Run,
    Unclear,
    Verdict,
    call_difference,
    ended_itself,
    forbids_null,
    judge,
    parse,
)
from appsec_review.lean.compare.run import ALLOCATION_LIMIT_MB, SANITIZE, Comparer, Comparison, recorded, step_limit
from appsec_review.lean.compare.variables import PREFIX, SIZE_LIMIT, Variable, places, variables
from appsec_review.lean.extract.capture import Capture, CaptureError, CompileUnit, capture
from appsec_review.lean.extract.debuginfo import pointee, sizeof, strip
from appsec_review.lean.extract.held import Registers
from appsec_review.lean.extract.leanprint import storage_text
from appsec_review.lean.extract.library import Key, LeanBuild, LeanBuildError, Library, support_digest
from appsec_review.lean.extract.llir import Function, IRSyntaxError, Module
from appsec_review.lean.extract.manifest import model_digest
from appsec_review.lean.extract.pointed_variables import storage
from appsec_review.lean.extract.statics import Storage
from appsec_review.lean.extract.translate import Project, Refused, Translated
from appsec_review.lean.left_files import is_regular, left_file_sha256

from . import stated
from .acceptance import counterexample_matches
from .claims import Claim
from .code_edits import Edit, candidate_edits
from .component import ComponentContract
from .expressions import ERRNO, ERRNO_STORAGE, Term, required
from .facts import FactStatement
from .failures import confirmed_by_result
from .helper_module import shared_modules
from .identity import NamedValue, SourceLocation, lines_sha256, source_of_unit
from .layout import Held, Types
from .library_module import about_contents
from .map_keys import ascending
from .model import ModelFunction
from .outside import Outside
from .proposition import FrozenProposition, LeanStatement
from .render import LEAVES_ERRNO
from .repair import Attempt as Changing
from .repair import parts, repaired
from .result import Counterexample, NativeReproduction, SatisfiabilityCheck, SensitivityCheck, VersionEvidence
from .scripted import scripted_answers
from .set_up import unproven
from .statement_check import keys_problem, map_problem, state_problem
from .vocabulary import (
    AssumptionKind,
    DisagreementKind,
    FailureClass,
    FunctionRole,
    ModelErrorKind,
    PropertyTemplate,
    ReproductionLevel,
    RunEnding,
)

SUPPORT = Path(__file__).resolve().parent / "Counterexample.lean"
TARGET = "/target/"
#: Results that say what the code does on an input. The model gave no answer on any other.
ANSWERED = ("ok", "ub", "threw", "aborted")
#: Every statement has to be tried on an input that returns normally.
NORMAL_RETURN = "normal return"
#: Native runs for one variant. The model has already picked the inputs that look right.
VARIANT_RUNS = 60
#: The same for a claim that a call never ends, where each of them uses up its time.
ENDLESS_RUNS = 5
#: How often a variant for such a claim may go round a loop. An endless one stops only at this limit.
ENDLESS_ROUNDS = 500
#: The code of a native run that used up its 5 seconds of processor time. The other limits also stop a
#: run when the host is busy or short of memory.
TIME_USED = 1024
#: The largest array, in bytes, that a number in a statement makes an input have.
LARGEST = 70_000
#: Deliberately wrong models are for judging a comparison. None is used here; the planner needs one.
CONTROLS = 1
#: Differences of each kind that are kept with their input. The log has all of them.
KEPT_DIFFERENCES = 5

K = ModelErrorKind
ACCESS = frozenset({K.OUT_OF_BOUNDS_READ, K.OUT_OF_BOUNDS_WRITE})
#: Findings about a format that does not fit its arguments. Another broken condition of the call is another finding.
WRONG_FORMAT = frozenset({"CWE-134", "CWE-685", "CWE-686", "CWE-688"})
MISFIT = "Its format does not fit its arguments."
OTHER_CONDITION = "The call broke another condition than its format, so this is not the claimed failure."
#: What a call can do natively when its format does not fit its arguments.
MEMORY_ERRORS = ACCESS | {K.NULL_DEREFERENCE, K.DANGLING_POINTER, K.UNINITIALIZED_READ}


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
        ("nullArith noElement ptrArith ptrCompare inexactDiv unsignedWrapAssumed", {K.INVALID_POINTER_ARITHMETIC}),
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
        (r"^applying .*offset|pointer index expression|unsigned offset|no element at this end of a tree",
         {K.INVALID_POINTER_ARITHMETIC}),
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
    did, and otherwise from the model. ``kind`` is null when only the property failed. ``ending`` says
    how the call ended if it neither returned nor had undefined behaviour.
    """

    kind: ModelErrorKind | None
    place: Place | None
    reproduced: bool
    observation: str
    memory_build: bool = False
    ending: RunEnding | None = None


def in_target(file: str, line: int) -> Place | None:
    return (file.removeprefix(TARGET), line) if file.startswith(TARGET) else None


def target_place(report: Mapping) -> Place | None:
    """The innermost target line of a report. Frames in system headers belong to their caller."""
    lines = [(report["file"], int(report["line"]))] if report.get("file") else []
    lines += [(file, line) for _, file, line in report.get("frames", ())]
    return next((place for file, line in lines if (place := in_target(file, line))), None)


def stop_place(report: Mapping, noreturn: Callable[[str], bool]) -> Place | None:
    """The target line that made the program stop itself.

    A failed check often calls a function of the target that prints a message and never returns. The
    line that called it is the one that decided to stop.
    """
    rows = [(name, place) for name, file, line in report.get("frames", ()) if (place := in_target(file, line))]
    place = next((place for name, place in rows if not noreturn(name)), rows[0][1] if rows else None)
    return place if place is not None and place[1] else None


def aborted(native: Run) -> bool:
    """Whether the native program stopped itself in a way that is no regular exit."""
    return native.status == "report" and native.report.get("tool") != "exit" and ended_itself(native.report)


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


def never_set(run: Run, used: Collection[int]) -> list[int]:
    """The bytes of members in a returned structure that the model never set. ``used`` are those of all members."""
    texts = [str(value) for kind, value in run.values if kind == "h"]
    return [k for text in texts for k in range(len(text) // 2) if k in used and text[2 * k:2 * k + 2] == "??"]


def _ended(run: Run, native: Run, verdict: Verdict, refused: bool, used: Collection[int],
           noreturn: Callable[[str], bool]) -> Failure:
    """An input on which the model has no undefined behaviour and the statement is false.

    The address build prints some value for a member that was never set. Only the memory build shows
    that it has none, so without its result nothing is reproduced.
    """
    ending = {"threw": RunEnding.THROWS, "aborted": RunEnding.ABORTS}.get(run.status)
    if refused:
        return Failure(None, None, False, f"Memory ran out under the {ALLOCATION_LIMIT_MB} MB limit of the test, "
                       "which says nothing about a real run.", ending=ending)
    if verdict.result not in ("value", "error"):
        return Failure(None, None, False, f"Not reproduced: {verdict.why or verdict.result}; {said(native)}.", ending=ending)
    if ending is not RunEnding.ABORTS:
        how = "threw the same exception" if ending else "gave the same result"
        text = f"The native run {how}, which breaks the property."
        if unset := never_set(run, used):
            which = f"that the bytes {', '.join(map(str, unset))} of the result were never set"
            if native.memory is None:
                return Failure(None, None, False, f"Not reproduced: only the memory build can show {which}, "
                               f"and it gave no result; {said(native)}.")
            return Failure(None, None, True, f"{text} The memory build shows {which}.", True)
        return Failure(None, None, True, text, ending=ending)
    if not aborted(native):
        return Failure(None, None, False, "The program ended itself with a regular exit. The property rules that out, "
                       "but it is neither an abort nor a wrong result.")
    place = stop_place(native.report, noreturn)
    if place is None:
        return Failure(None, None, False, f"The native run also stopped, but it does not say where: {said(native)}.", ending=ending)
    return Failure(None, place, True, f"The native run also stopped, which breaks the property: {said(native)}.", ending=ending)


def examine(run: Run, relaxed: Run | None, native: Run, case: Case, claimed: Collection[ModelErrorKind],
            use=lambda site: ACCESS, *, endings: Collection[RunEnding] = (), refused: bool = False,
            noreturn: Callable[[str], bool] = lambda name: False) -> Failure:
    """Combine what the model and the native build did on an input that breaks the statement.

    The kind is the native one. The model checks bounds before overlap and AddressSanitizer the
    other way round, so for a call that breaks both rules the model's kind could name a failure
    that the native run never showed. ``use`` says how an element address at a site is used.
    ``endings`` are the claimed ones, ``refused`` says that memory ran out in the model, and
    ``noreturn`` tells which functions never return.
    """
    verdict = judge(native, run, relaxed, case)
    if run.status != "ub":
        return _ended(run, native, verdict, refused, case.used, noreturn)
    # With "<kind> after <kind>", the model went on past a rule that no sanitizer checks.
    last = relaxed if relaxed is not None and " after " in verdict.why else run
    assert run.site is not None and last.site is not None
    here = case.locate(last.site)
    if RunEnding.ABORTS in endings and last.kind == "trap" and aborted(native) and not refused:
        # Checks often stop with a trap instruction, which the model takes for undefined behaviour.
        place = stop_place(native.report, noreturn)
        if place is not None and here and target_place(native.report) == in_target(*here):
            return Failure(None, place, True, f"The native run also stopped, which breaks the property: {said(native)}.",
                           ending=RunEnding.ABORTS)
    if K.NULL_DEREFERENCE in claimed and last.kind == "nonnullArg":
        place = target_place(native.report) if verdict.result == "error" else here and in_target(*here)
        if used_null(native, place):
            also = f"; memory build: {said(native.memory)}" if native.memory is not None else ""
            return Failure(K.NULL_DEREFERENCE, place, True, f"Native: {said(native)}{also}.")
    if K.NULL_DEREFERENCE in claimed and last.kind == "nullArith" and (
            verdict.result == "error" or verdict.why == NULL_BASE) and (place := null_crash(native)) is not None:
        # The model stops at an address made from the null pointer, and the native code where it uses that address.
        return Failure(K.NULL_DEREFERENCE, place, True, f"Native: {said(native)}.")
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


def stopped_in(n: int, native: Run, answer: Answer, case: Case) -> Run | None:
    """The native run that found an error in call number ``n`` of the model's run, or null.

    That is the memory build's own run if only that build found one.
    """
    calls = answer.calls
    try:
        if n > len(native.calls) or n < len(native.calls) and call_difference(n, native, answer.longest, case):
            return None
    except (NotLinked, Unclear):
        return None
    if native.status == "report" and (
            native.calls[n].answer is None if n < len(native.calls) else forbids_null(native.report, calls[n])):
        return native
    name, memory = calls[n].detail.split()[0], native.memory
    same = {k for k, call in enumerate(calls) if call.detail.split()[0] == name}
    if memory is not None and memory.status == "report" and same <= set(answer.uncovered) and any(
            row[0] == name for row in memory.report.get("frames", ())):
        return memory
    return None


# -- running a statement

@dataclass(frozen=True)
class Answer:
    """What a statement says about one input. ``relaxed`` is the run without the model's own checks.

    ``within`` says whether the input keeps the limits that the contract sets only for a confirmation.
    It is empty for a function without any. ``unset`` says that the statement is false only because it
    reads bytes that the input leaves unset: it holds, or does not apply, once they have a value.
    ``refused`` says that a heap request in the run failed because of the limit that the test sets.

    ``uncovered`` are the numbers of the calls to functions outside the model that no description of the
    function covers. Such a call may do anything, so the statement is false whatever the real function
    did. ``misformatted`` are those of them with a readable format that does not fit the arguments.
    """

    allowed: bool
    holds: bool
    occurs: tuple[bool, ...]
    run: Run
    relaxed: Run | None = None
    within: bool | None = None
    unset: bool = False
    refused: bool = False
    uncovered: tuple[int, ...] = ()
    misformatted: tuple[int, ...] = ()

    @property
    def longest(self) -> Run:
        """The run that goes on past what no sanitizer checks, as the native build does."""
        return self.relaxed or self.run

    @property
    def calls(self) -> list[Run]:
        """All calls to functions outside the model. The run with the model's own checks may stop before some."""
        return self.longest.calls

    @property
    def answered(self) -> bool:
        """Whether the model says if the statement is true on this input."""
        return self.run.status in ANSWERED or bool(self.uncovered)

    @property
    def fails(self) -> bool:
        """The statement itself decides this, for exceptions too. A run without an answer breaks nothing."""
        return not self.holds and self.run.status in ANSWERED

    @property
    def false(self) -> bool:
        return self.fails or bool(self.uncovered)

    @property
    def broken(self) -> bool:
        """Whether the code does something that the statement rules out. An unset byte is not its doing."""
        return self.false and not self.unset


def unreceived(statement: LeanStatement, space: str, translated: Translated) -> tuple[str, ...]:
    """What a fact's statement calls the objects it is about that the function does not receive.

    Each is one more pointer, after the function's own parameters.
    """
    return tuple(stated.read(statement, space).parameters)[len(translated.program.params):]


def beside(comparer: Comparer, start: Entry) -> dict[str, Storage]:
    """The variables that a statement is about although the function's model does not use them, by name.

    A condition can say what such a variable holds, because a function outside the model may use it. A case
    that leaves one out never meets the condition. A variable is not here if a condition only allows a pointer
    to lead into it, or if the case would get larger than the generator allows.
    """
    said, own = stated.read(start.statement, start.space), comparer.state(comparer.library, start.key)
    names = said.places | {node.value for node in parts((*said.allowed, *said.limits)) if node.op == "inVariable"}
    found, size = {}, sum(s.size for s in own.values())
    for name in sorted(names - {*own, ERRNO}):
        row = storage(comparer.library.project.statics, name)
        if isinstance(row, Storage) and size + row.size <= SIZE_LIMIT:
            found[name] = row
            size += row.size
    return found


def driver(statement: LeanStatement, space: str, translated: Translated, imports: Mapping[str, str], fuel: int,
           limited: bool = False, registers: Registers = Registers(), outside: bool = False,  # noqa: B008
           described: Sequence[int] = (), others: Iterable[Storage] = ()) -> str:
    """A Lean program that evaluates the definitions in a statement's namespace on the cases of a file.

    ``imports`` are the model's modules by name. A variable they use holds what the case says, and
    zeros if the case does not have it. ``errno`` starts as zero.
    ``limited`` says that the statement's file also defines ``Limits``. ``outside`` says that the model
    takes the behaviour of functions outside it, which is what the answers in a case say. A run that
    needs one more has no result. ``described`` are the numbers of the descriptions to check the calls with.
    ``others`` are variables that a case has besides those of the models.
    """
    names, args = [], []
    for i, (_, ty) in enumerate(translated.program.params):
        held = registers.params[i] if ty[0] == "h" else None
        names.append(f".ptr x{i}" if ty == "p" else f".fp {ty[1:]} x{i}" if ty[0] == "f"
                     else f".held x{i}" if held else f".int _ x{i}")
        args.append(f"x{i}" if ty[0] in "pf" else f"(BitVec.getLsbD x{i} 0)" if ty == "b"
                    else f"(Held.ofBytes {held.size} [{', '.join(map(str, held.ranges))}] x{i})" if held
                    else f"(BitVec.setWidth {ty[1:]} x{i})")
    for i, _ in enumerate(unreceived(statement, space, translated), len(args)):
        names.append(f".ptr x{i}")
        args.append(f"x{i}")
    ret = translated.program.ret
    parts = ret if isinstance(ret, tuple) else () if ret == "u" else (ret,)
    shown = []
    for k, ty in enumerate(parts):
        v = "r" if len(parts) == 1 else f"r.{k + 1}"
        shown.append(f".ptr {v}" if ty == "p" else f".int 1 (b2i 1 {v})" if ty == "b"
                     else f".fp {ty[1:]} {v}" if ty[0] == "f" else f".held {v}.bytes.toList" if ty[0] == "h"
                     else f".int {ty[1:]} {v}")
    modules = sorted(set(imports))
    zeroed = [f"{m}.state.map Storage.zeroed" for m in modules if "\ndef state : " in imports[m]]
    if f'"{ERRNO}"' in statement.source:
        zeroed.append(f"({ERRNO_STORAGE} : List Storage).map Storage.zeroed")
    zeroed += [f"([{storage_text(s)}] : List Storage).map Storage.zeroed" for s in others]
    on, ext, ran = " ".join(["mem", *args]), "ext" if outside else "_", f"{'ext ' if outside else ''}{fuel}"
    checks = [module_name(n) for n in described]
    return "\n".join([
        "import Counterexample", *(f"import {m}" for m in sorted({*modules, *checks, statement.module})), "",
        "open CxxModel", "",
        "def ask (mem : Mem) : List Val → Option Counterexample.Answer",
        f"  | [{', '.join(names)}] => some {{",
        f"      allowed := decide ({space}.Allowed {on})",
        *([f"      within := some (decide ({space}.Limits {on}))"] if limited else []),
        f"      holds := fun {ext} => decide ({space}.Holds {ran} {on})",
        f"      occurs := fun {ext} => (List.range {space}.situations).map fun k => decide ({space}.Occurs k {ran} {on})",
        f"      outcome := fun {ext} => Counterexample.showResult (fun {'r' if parts else '_'} => [{', '.join(shown)}])",
        f"        ({space}.outcome {ran} {on}) }}",
        "  | _ => none", "",
        "def constants : List (String × Block) :=",
        "  " + (" ++ ".join([*(f"{m}.globals" for m in modules), *zeroed]) or "[]"), "",
        "def described : List Answers.Description :=",
        f"  [{', '.join(f'{name}.description' for name in checks)}]", "",
        "def main (args : List String) : IO UInt32 :=",
        f"  Counterexample.main ask constants {ALLOCATION_LIMIT_MB << 20} {str(outside).lower()} described args", "",
    ])


def read_answers(lines: Iterable[str]) -> dict[str, Answer]:
    out: dict[str, Answer] = {}
    again: dict[str, Run] = {}
    calls: dict[str, list[Run]] = {}
    unset = set()
    for line in lines:
        name, _, text = line.partition(" ")
        of, call, _ = name.partition("@")
        if call and name.endswith("!"):
            calls[of][-1].checks.append(text)
            continue
        if call:
            calls.setdefault(of, []).append(parse(line)[1])
            continue
        cid, allowed, holds, occurs, outcome = line.split(" ", 4)
        run = parse(f"{cid} {outcome}")[1]
        if cid.endswith("~"):
            again[cid[:-1]] = run
        elif cid.endswith("="):
            if allowed[0] == "0" or holds == "1":
                unset.add(cid[:-1])
        else:
            out[cid] = Answer(allowed[0] == "1", holds == "1", tuple(c == "1" for c in occurs[:-1]), run,
                              within=allowed[1] == "1" if len(allowed) > 1 else None, refused=occurs[-1] == "!")
    for cid, found in calls.items():
        for run in (out[cid].run, again.get(cid)) if cid in out else ():
            if run is not None:
                run.calls = found[:run.made]
    return {cid: replace(a, relaxed=again.get(cid), unset=cid in unset) for cid, a in out.items()}


def call_checks(comparer: Comparer, key: Key, others: Mapping[str, Storage]) -> dict[int, Outside]:
    """The descriptions to check the calls of a function with, by number. ``others`` are the variables that
    its cases have besides those of its model.

    One with a format is there twice more, with only one condition each: that the format fits, and that
    it is a text at all. So a wrong format can be told from a bad pointer.
    """
    library = comparer.library
    if not library.entry(key).needs_ext:
        return {}
    known, count = comparer.state(library, key, others), len(comparer.descriptions)
    found = {n: comparer.descriptions[n] for n in comparer.applying(key)
             if not without_place(comparer.descriptions[n], known)}
    for n, d in list(found.items()):
        for term in required(d.covered) if d.covered is not None else ():
            if term.op == "fact" and term.name == "format":
                found[count + 2 * n] = replace(d, covered=term)
                found[count + 2 * n + 1] = replace(d, covered=Term("fact", term.sort, term.args[:1], name="terminated"))
    return found


def with_calls(answer: Answer, count: int) -> Answer:
    """The answer with what the descriptions say about the calls. ``count`` is how many the contract has."""
    uncovered, misformatted = [], []
    for n, call in enumerate(answer.calls):
        said = {int(number): result for number, result, *_ in (text.split(" ", 2) for text in call.checks)}
        if {result for number, result in said.items() if number < count} != {"uncovered"}:
            continue
        uncovered.append(n)
        if any(said.get(k) == "uncovered" and said.get(k + 1, "uncovered") not in ("uncovered", "undecided")
               for k in range(count, 3 * count, 2)):
            misformatted.append(n)
    return replace(answer, uncovered=tuple(uncovered), misformatted=tuple(misformatted))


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
    return {name: text for key in modeled for name, text in library.texts(key).items()}


def evaluate(comparer: Comparer, start: Entry, cases: Mapping[str, Input],
             others: Mapping[str, str] | None = None, limited: bool = False,
             rounds: int | None = None) -> dict[str, Answer]:
    """Run a statement on cases. ``others`` are modules it imports that the function itself does not use.

    ``rounds`` is how often the model may go round a loop, if not as often as the comparison allows.
    Functions outside the model answer as the cases say.
    """
    library, build, statement = comparer.library, comparer.build, start.statement
    if about_contents(statement):
        raise NotRun("not runnable", "the statement is about all possible contents of a library's objects")
    closure = models(library, [start.key])
    named = beside(comparer, start)
    described = call_checks(comparer, start.key, named)
    checks = {module_name(n): lean_module(n, d) for n, d in described.items()}
    # A description that Lean rejects checks nothing, and the statement can be evaluated without it.
    extra = {**checks, **(dict(shared_modules(*checks.values())) if checks else {})}
    build.add({**extra, **(others or {}), **closure, "Counterexample": SUPPORT.read_text(), **statement.sources})
    rejected = build.compile([*sorted(closure), "Counterexample", statement.module, *checks])
    needed = {name: why for name, why in rejected.items() if name not in extra or name in statement.sources}
    if needed:
        name, why = min(needed.items(), key=lambda row: (row[1].startswith("imports "), row[0]))
        raise NotRun("rejected by Lean", f"{name}: {why[:1500]}")
    translated = library.translated(start.key)
    assert isinstance(translated, Translated)
    fuel = rounds or step_limit(library, start.key)
    (build.folder / "CounterexampleDriver.lean").write_text(
        driver(statement, start.space, translated, closure, fuel, limited, library.project.registers(*start.key),
               library.entry(start.key).needs_ext,
               [n for n in described if module_name(n) not in rejected], named.values()))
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
    # Lean may have been stopped while it wrote a line, or between the calls of a run and its result.
    lines = [line for file in files if file.is_file() for line in file.read_text().rpartition("\n")[0].splitlines()]
    answers = read_answers(lines)
    if not answers:
        raise NotRun("no answer from Lean", (done.stdout + done.stderr)[-1500:])
    answers = {cid: with_calls(a, len(comparer.descriptions)) for cid, a in answers.items()}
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
    ``version`` is set only in the questions that ``versions`` makes. ``shared`` are the kinds of failure
    that both agents read in the finding, where no rule says what it reports.
    """

    comparer: Comparer
    key: Key
    claim: Claim
    proposition: FrozenProposition
    functions: tuple[ModelFunction, ...]
    contract: ComponentContract
    entries: tuple[Entry, ...] = ()
    version: str | None = None
    shared: frozenset[FailureClass] = frozenset()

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
        frozen, homes = self.proposition, self.comparer.library.project.homes
        keys = {row.function_id: homes.get(row.key, (row.unit, row.linkage_name)) for row in self.functions}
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
        shared = self.comparer.library.project.written_in.get(start.key)
        entered = (row is not None and row.role is FunctionRole.ENTRY and row.linkage_name in (None, symbol)
                   and row.unit in (None, unit, shared))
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
    def endless(self) -> bool:
        """Whether the claim is that a call never ends. Its statement also says that every allowed call does."""
        return not self.claimed and self.endings == {RunEnding.NEVER_ENDS}

    @property
    def claimed(self) -> frozenset[ModelErrorKind]:
        return frozenset(self.proposition.claimed_error_kinds)

    @property
    def endings(self) -> frozenset[RunEnding]:
        """How the claim says a call ends, if not by a return or undefined behaviour."""
        return frozenset(self.proposition.claimed_endings)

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
class Difference:
    """An allowed input on which the native build did what no tried run of the model did.

    ``line`` is the input as the native test program reads it. ``seen`` says what differed.
    """

    kind: DisagreementKind
    function_id: str
    line: str
    seen: str
    log_sha256: str


@dataclass(frozen=True)
class BrokenDescription:
    """A call of a real function on an allowed input that did what its description rules out.

    ``function_id`` is the function that was run, and ``line`` its input as the native test program reads it.
    ``clause`` names the part of the description, and ``seen`` says what happened. ``arguments`` and
    ``binary_sha256`` are those of the native build. The model of the function can still be right.
    """

    assumption_id: str
    function_id: str
    line: str
    call: int
    clause: str
    seen: str
    arguments: tuple[str, ...]
    binary_sha256: str
    seed: int
    log_sha256: str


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
    ``differences`` has the smallest inputs of both kinds, so that another comparison can run them again.
    ``contradictions`` has what real functions outside the model did that their descriptions rule out, once for
    each part of a description. That says nothing against the model itself.
    ``compared`` counts the inputs for which the native build and the model could be compared, and
    ``not_compared`` has the reasons for the others that were run natively. An input for which the model
    had no answer is in ``unanswered`` instead. ``compared`` is 0 if one version had none, and null if the
    search did not get that far.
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
    compared: int | None = None
    not_compared: Mapping[str, int] = field(default_factory=dict)
    differences: tuple[Difference, ...] = ()
    contradictions: tuple[BrokenDescription, ...] = ()


def numbers(start: Entry) -> tuple[tuple[int, ...], ...]:
    """For each parameter, the numbers that a statement mentions together with it."""
    text = stated.text_of(start.statement, start.space)
    binders = re.search(r"^def Allowed \(\S+ : \S+\)(.*) : Prop :=$", text, re.M)
    near: dict[str, set[int]] = {name: set() for name in re.findall(r"\((\S+) : ", binders[1] if binders else "")}
    for part in re.split("[\u2227\u2228\u2192\n]", text):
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
        if kind != "p" or isinstance(x, str) or buffers[x].links:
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

    def moved(b: int | str) -> int | str:
        return b if isinstance(b, str) else b + (b >= at)

    size = 8 * rng.randint(1, 32)
    buffers = [replace(b, links={k: (moved(to), off) for k, (to, off) in b.links.items()}) for b in case.buffers]
    buffers.insert(at, Buffer("m", 16, list(rng.randbytes(size) if rng.random() < 0.5 else bytes(size))))
    return replace(case, buffers=buffers, args=[
        *((kind, moved(x), y) if kind == "p" else (kind, x, y) for kind, x, y in case.args), ("p", at, 0)])


@dataclass(frozen=True)
class Typed:
    """The types of what a function receives, for reading and changing its cases.

    ``rows`` are the parameters, with ``None`` for each object that the function does not receive. ``held`` has
    the type of each variable whose contents a type describes. ``files`` are the types of each file that the model
    has code from, the function's own file first, and ``found`` are all variables of the model.
    """

    types: Types
    rows: tuple[Any, ...]
    held: Mapping[str, Held]
    files: tuple[Types, ...]
    found: tuple[Variable, ...]

    @classmethod
    def of(cls, comparer: Comparer, start: Entry, translated: Translated) -> Typed:
        units = comparer.library.project.units
        unit = units[translated.unit]
        types = Types(unit.module)
        state = {**comparer.library.state(start.key), **beside(comparer, start)}
        files, held = {id(unit.module): types}, dict[str, Held]()
        for where, _ in comparer.library.closure(start.key):
            if id(module := units[where].module) not in files:
                files[id(module)] = Types(module)
        found = tuple(variables(comparer.library.project.statics, state))
        for v in found:
            if id(v.module) not in files:
                files[id(v.module)] = Types(v.module)
            own = files[id(v.module)]
            if v.type is not None and own.size(v.type) == v.storage.size:
                held[v.kind] = v.type if own is types else (own, v.type)
        return cls(types, (*parameters(unit.module, unit.layout, translated.function),
                           *(None for _ in unreceived(start.statement, start.space, translated))), held,
                   tuple(files.values()), found)


def planned(comparer: Comparer, start: Entry, count: int, seed: int) -> Any:
    """Generated cases for a function. Every other one is changed to meet the conditions of its statement.

    In all of them a map has its keys in order. No program can start with another one.
    """
    plan = comparer.plan(start.key, count, seed, CONTROLS, answers=True, beside=beside(comparer, start))
    if isinstance(plan, Comparison):
        return plan
    near, said = numbers(start), stated.read(start.statement, start.space)
    typed = Typed.of(comparer, start, plan.translated)
    given = [row for row in typed.rows if row is not None]

    def aimed(case: Input, n: int) -> Input:
        rng = random.Random(f"{seed}:{n}")
        if n % 2:
            case = fitted(case, near, typed.types.module, given, rng)
        for _ in typed.rows[len(given):]:
            case = with_object(case, rng)
        case = Changing(typed.types, typed.rows, said, case, (), rng, typed.held).arranged().case
        return repaired(case, said, typed.types, typed.rows, rng, typed.held) if n % 2 else case

    return replace(plan, cases=[aimed(case, n) for n, case in enumerate(plan.cases)])


def _bytes(raw: Iterable[int | None]) -> str:
    return "bytes " + " ".join("??" if x is None else f"{x:02x}" for x in raw)


def _named(target: str) -> str:
    """What a pointer that leads to no buffer of the case points to, in words."""
    kind, _, name = target.partition(":")
    return f"{'function' if kind == 'f' else 'constant'} {name}"


def _contents(buffer: Buffer) -> str:
    """What a variable holds before the call. The whole case has the contents of a large one."""
    if len(buffer.data) > 32:
        return f"{len(buffer.data)} bytes"
    return _bytes(buffer.data) + "".join(
        f", from byte {at} the address of byte {off} of {_named(to) if isinstance(to, str) else f'buffer {to}'}"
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

    def value(self, case: Input, variables: Mapping[int, str], kind: str, x: int | str, y: int) -> str:
        if kind == "p":
            if isinstance(x, str):
                return f"byte {y} of {_named(x)}" if y else _named(x)
            block = f"variable {variables[x]}" if x in variables else f"buffer {x}"
            return f"byte {y} of {block}, which has {len(case.buffers[x].data)} bytes"
        if isinstance(x, str):  # a structure in a register
            return _bytes(None if x[k] == "?" else int(x[k:k + 2], 16) for k in range(0, len(x), 2))
        return "null" if kind == "n" else f"{x:#x}, the bits of a {y}-bit floating-point number" if kind == "f" else f"{x:#x}"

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
            out.append(NamedValue(f"{prefix}{name}"[:200], self.value(case, variables, kind, x, y)))
        if variables:
            held = "; ".join(f"{name} = {_contents(case.buffers[n])}" for n, name in sorted(variables.items()))
            out.append(NamedValue(f"{prefix}variables", held if len(held) <= 4000 else f"{held[:4000]} ..."))
        if pick := cid.partition("?")[2]:
            each = "the number of earlier picks" if pick == "n" else pick
            out.append(NamedValue(f"{prefix}open results", f"Mem.pick returns {each}, and 0 gives another run"))
        if case.answers and cid in self.answers:
            names = dict.fromkeys(call.detail.split()[0] for call in self.answers[cid].calls)
            how = "which gave the answers in the case, chosen from those that the contract allows" if (
                self.plan.chosen) else "which did what they do natively"
            out.append(NamedValue(f"{prefix}calls outside the model", f"{', '.join(names)[:3900]}, {how}"))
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
                 "model": model_digest(self.comparer.library, self.start.key, support_digest()), **about}
        rows = [first, *(self.row(cid) for cid in self.answers)]
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in rows))


@dataclass
class _Runs(_Asked):
    """The cases of a question, with what the native build says about them too."""

    question: Question = field(kw_only=True)
    root: Path = field(kw_only=True)
    #: Where the native build goes. With calls outside the model, each round has a folder in it.
    work: Path = field(kw_only=True)
    rounds: int | None = None
    native: dict[str, Run] = field(default_factory=dict)
    #: The number of each input in the native build's own output, and the folder with that output.
    numbers: dict[str, str] = field(default_factory=dict)
    folders: dict[str, Path] = field(default_factory=dict)
    #: Why Lean chose no answer for the last call of an input that brings its answers along.
    unanswered: dict[str, str] = field(default_factory=dict)
    #: Whether the maps of each input that was asked about have their keys in order.
    ordered: dict[str, bool | None] = field(default_factory=dict)
    #: The variables of each such input that may hold a library object as no program has it.
    states: dict[str, tuple[str, ...]] = field(default_factory=dict)

    @property
    def calls_outside(self) -> bool:
        return self.comparer.library.entry(self.start.key).needs_ext

    def ask(self, cases: Mapping[str, Input], others: Mapping[str, str] | None = None) -> None:
        """Evaluate the statement on cases.

        If the function calls code outside the model, the native build runs first. The model then gets
        the answers that the real functions gave. A second native run could get others, for example from
        ``time``, so the results of this one are kept for every run of the model. If no run may call
        them, both sides get answers that Lean chose from those that the contract allows.
        """
        cases = {cid: replace(case, answers="") for cid, case in cases.items()}
        native = {}
        if self.calls_outside:
            if self.plan.chosen:
                cases = self.choose(cases)
            native = self.run(cases, self.work / str(len(set(self.folders.values()))))
            if not self.plan.chosen:
                cases = {cid: replace(case, answers=recorded(native[cid])) for cid, case in cases.items()}
        self.cases |= cases
        covered = models(self.comparer.library, (one.key for one in self.question.versions))
        answers = evaluate(self.comparer, self.start, cases, {**(others or {}), **covered},
                           self.question.limited(self.start), self.rounds)
        self.answers |= answers
        self.native |= {cid: native[input_of(cid)] for cid in answers if native}

    def row(self, cid: str) -> dict[str, object]:
        native, answer, given = self.native.get(cid), self.answers[cid], input_of(cid)
        calls = {"uncovered_calls": list(answer.uncovered), "misformatted_calls": list(answer.misformatted),
                 "calls": [[call.detail, *call.checks] for call in answer.calls],
                 "native_folder": self.folders[given].name if native else None} if self.calls_outside else {}
        return {**super().row(cid), "native_case": self.numbers.get(given) if native else None,
                "native": native and _plain(native), "native_memory": native and native.memory and _plain(native.memory), **calls}

    def choose(self, cases: Mapping[str, Input]) -> dict[str, Input]:
        """The cases with answers for their calls to functions that no run may call."""
        plan = replace(self.plan, cases=list(cases.values()), unanswered={})
        try:
            self.comparer.choose([plan])
        except LeanBuildError:
            raise
        except RuntimeError as e:
            raise NotRun("no chosen answers from Lean", str(e)[:1500]) from e
        ids = list(cases)
        self.unanswered |= {ids[n]: why for n, why in plan.unanswered.items()}
        return dict(zip(ids, plan.cases, strict=True))

    def run(self, cases: Mapping[str, Input], folder: Path) -> dict[str, Run]:
        """Run cases natively. The build has to answer every case of the plan it is given."""
        numbers = {cid: f"0.{i}" for i, cid in enumerate(cases)}
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(parents=True)
        plan = replace(self.plan, cases=list(cases.values()))
        lines = [case.line(numbers[cid], 0) for cid, case in cases.items()]
        try:
            runs = self.comparer.native(self.start.key[0], [plan], folder, lines)[0]
        except RuntimeError as e:
            raise NotRun("no answer from the native build", str(e)[:1500]) from e
        self.numbers |= numbers
        self.folders |= dict.fromkeys(cases, folder)
        return {cid: runs[number] for cid, number in numbers.items()}

    def replay(self, ids: Iterable[str], most: int | None = None) -> None:
        """Have the native results of some runs and of no others, only for the first ``most`` inputs if given.

        The build settles open results as its library does, so all runs of an input are compared with the
        same native run.
        """
        ids = list(ids)
        if self.calls_outside:
            self.native = {cid: self.native[cid] for cid in ids}
            return
        inputs = inputs_of(ids)[:most]
        if inputs:
            native = self.run({cid: self.cases[cid] for cid in inputs}, self.work)
            self.native = {cid: native[input_of(cid)] for cid in ids if input_of(cid) in native}

    def context(self, cid: str) -> Case:
        case = self.case(cid)
        private = frozenset(n for n, b in enumerate(case.buffers) if b.private)
        variables, plans, library = places(case), [self.plan], self.comparer.library
        if not library.contracts(self.start.key) <= LEAVES_ERRNO:
            # No rule for a library function changes errno, but the real function may.
            private |= {n for name, n in variables.items() if name == PREFIX + ERRNO}
        result = library.project.registers(*self.start.key).result
        used = frozenset(k for at, size in (result.ranges if result else ()) for k in range(at, at + size))
        return Case(len(case.buffers) - len(variables), private, library.replaced(self.start.key), self.locate,
                    variables, self.comparer.unwatched(plans), self.comparer.prints(plans), used,
                    frozenset(call.symbol for call in self.plan.outside), self.unanswered.get(input_of(cid), ""))

    def use(self, site: tuple[str, int]) -> frozenset[ModelErrorKind]:
        """How the code uses an element address that the model blames."""
        library = self.comparer.library
        for k in library.closure(self.start.key):
            module, translated = library.module(k), library.translated(k)
            if module.name == f"Model.{site[0]}" and isinstance(translated, Translated):
                return element_use(translated.function, module.sites[site[1]])
        return ACCESS

    def failure(self, cid: str) -> Failure:
        answer, native = self.answers[cid], self.native.get(cid, Run("harness", "no result line"))
        if answer.uncovered and (failed := self.in_call(cid)) is not None:
            return failed
        failed = self.examined(cid, answer, native)
        if not failed.reproduced and K.CALLEE_PRECONDITION in self.question.claimed and (
                misfit := self.misfit(cid, answer.run, native)) is not None:
            return misfit
        if failed.reproduced and failed.kind is K.CALLEE_PRECONDITION and self.question.claim.cwe in WRONG_FORMAT:
            return replace(failed, reproduced=False, observation=f"{failed.observation} {OTHER_CONDITION}")
        return failed

    def examined(self, cid: str, answer: Answer, native: Run) -> Failure:
        if answer.run.status == "fuel":
            went_on = f"The model was still running after {self.rounds} rounds of a loop"
            if native.status == "report" and native.report.get("code") == TIME_USED:
                return Failure(None, None, True, f"{went_on}, and the native run used up its 5 seconds of processor time.",
                               ending=RunEnding.NEVER_ENDS)
            return Failure(None, None, False, f"Not reproduced: {went_on[0].lower()}{went_on[1:]}; {said(native)}.",
                           ending=RunEnding.NEVER_ENDS)
        return examine(answer.run, answer.relaxed, native, self.context(cid), self.question.claimed, self.use,
                       endings=self.question.endings, refused=answer.refused, noreturn=self.noreturn)

    def misfit(self, cid: str, run: Run, native: Run) -> Failure | None:
        """The failure of a call of the model's own ``printf`` family whose format does not fit its arguments.

        No sanitizer says that, so a memory error inside the same call has to show it. The model reads
        the format at a site of its own, where the only library rule is that the arguments fit.
        """
        case = self.context(cid)
        if run.kind != "libPrecondition" or run.site is None or not case.prints(run.site):
            return None
        here, memory = case.locate(run.site), native.status != "report"
        blamed = native.memory if memory else native
        if blamed is None or blamed.status != "report" or not here:
            return None
        inside = takewhile(lambda row: in_target(row[1], row[2]) is None, blamed.report.get("frames", ()))
        kinds, place = native_kinds(blamed.report, ()), target_place(blamed.report)
        if not kinds or not kinds <= MEMORY_ERRORS or place is None or place != in_target(*here) or not any(
                "printf" in name for name, *_ in inside):
            return None
        return Failure(K.CALLEE_PRECONDITION, place, True, f"Native: {said(blamed)}. {MISFIT}", memory)

    def in_call(self, cid: str) -> Failure | None:
        """How a call that its description does not cover ended natively.

        None if the real function came back and the run went on to break the statement in another way.
        The kind is the native one, with one exception: no sanitizer says that a format does not fit its
        arguments, so a memory error in such a call is recorded as a broken precondition.
        """
        answer, native, case, claimed = self.answers[cid], self.native[cid], self.context(cid), self.question.claimed
        names = [call.detail.split()[0] for call in answer.calls]
        for n in answer.uncovered:
            blamed = stopped_in(n, native, answer, case)
            if blamed is None:
                continue
            kinds, place = native_kinds(blamed.report, ()), target_place(blamed.report)
            if K.NULL_DEREFERENCE in claimed and K.CALLEE_PRECONDITION in kinds and used_null(native, place):
                kinds = frozenset({K.NULL_DEREFERENCE})
            if K.CALLEE_PRECONDITION in claimed and n in answer.misformatted and kinds and kinds <= MEMORY_ERRORS:
                kinds = frozenset({K.CALLEE_PRECONDITION})
            kind, memory = one_kind(kinds, claimed), blamed is not native
            if (kind is K.CALLEE_PRECONDITION and self.question.claim.cwe in WRONG_FORMAT
                    and n not in answer.misformatted):
                return Failure(kind, place, False, f"Native, in {names[n]}: {said(blamed)}. {OTHER_CONDITION}", memory)
            if kind is not None and place is not None:
                how = MISFIT if n in answer.misformatted else (
                    "The call is outside what its description covers.")
                return Failure(kind, place, True, f"Native, in {names[n]}: {said(blamed)}. {how}", memory)
            why = "it is not in target code" if place is None else "it does not say which kind of failure it is"
            return Failure(kind or min(kinds or {K.CALLEE_PRECONDITION}), place, False,
                           f"The native report in {names[n]} cannot be matched because {why}: {said(blamed)}.", memory)
        if answer.fails or answer.run.status == "fuel":
            return None
        name = names[answer.uncovered[0]]
        why = f"no run may call the real {name}" if self.plan.chosen else (
            f"no native error was found in it; {said(native)}")
        return Failure(K.CALLEE_PRECONDITION, None, False, f"Not reproduced: a call of {name} is outside what its "
                       f"description covers, and {why}.")

    def noreturn(self, name: str) -> bool:
        """Whether every file that knows a function says that it never returns."""
        known = [m for m in (unit.module for unit in self.comparer.library.project.units.values())
                 if (found := m.resolve(name)) in m.defines or found in m.declares]
        return bool(known) and all("noreturn" in m.function_attributes(name) for m in known)

    def differences(self) -> _Compared:
        """The inputs on which the native run differs from the only run of the model, or from each of several.

        If one run of an input has no answer, another one may be what the native build did. An input that the native
        build could not set up, for example because it lacks a variable, says nothing about the model.
        """
        found = _Compared()
        runs: dict[str, list[str]] = {}
        for cid in self.answers:
            runs.setdefault(input_of(cid), []).append(cid)
        for given, tried in runs.items():
            if stopped := next((n for cid in tried if (n := self.native.get(cid)) and n.status == "harness"), None):
                found.not_compared[stopped.detail] += 1
                continue
            whys = {cid: judge(self.native[cid], self.answers[cid].run, self.answers[cid].relaxed, self.context(cid))
                    for cid in tried if cid in self.native}
            if any(v.result in ("value", "error") for v in whys.values()):
                found.compared += 1
            elif len(whys) < len(tried):
                continue
            elif unclear := next((v.why for v in whys.values() if v.result == "inconclusive"), None):
                found.not_compared[unclear] += 1
            elif len(tried) == 1:
                found.compared += 1
                found.disagreements[given] = f"case {given}: {whys[given].why}"
            else:
                found.compared += 1
                each = "; ".join(f"{cid}: {v.why}" for cid, v in whys.items())
                found.unmatched[given] = f"case {given}: native matches none of {len(tried)} tried runs ({each})"
        return found

    def smallest(self, found: _Compared, log_sha256: str) -> tuple[Difference, ...]:
        """The differences that are worth keeping, the smallest inputs first."""
        return tuple(Difference(kind, self.start.function_id, self.cases[given].line("case", 0), rows[given], log_sha256)
                     for kind, rows in ((DisagreementKind.DIFFERS, found.disagreements),
                                        (DisagreementKind.NO_MATCHING_RUN, found.unmatched))
                     for given in sorted(rows, key=self.size)[:KEPT_DIFFERENCES])

    def contradictions(self, seed: int, log_sha256: str) -> tuple[BrokenDescription, ...]:
        """What the real functions did that their descriptions rule out, once for each clause, with the smallest input."""
        found: dict[tuple[str, str], BrokenDescription] = {}
        arguments = (*self.comparer.capture.units[self.start.key[0]].argv, *SANITIZE["address"])
        for cid in sorted(self.native, key=self.size):
            for number, n, result, clause, why in check_calls(self.native[cid], self.answers[cid].longest,
                                                              self.context(cid)):
                if result != "contradicted" or number >= len(self.comparer.descriptions):
                    continue
                d = self.comparer.descriptions[number]
                if why.startswith("throws ") and d.assumption_id in self.comparer.leaving_out_throws:
                    continue  # The assumption says nothing about such a call.
                if (d.assumption_id, clause) not in found:
                    given = input_of(cid)
                    found[d.assumption_id, clause] = BrokenDescription(
                        d.assumption_id, self.start.function_id, replace(self.cases[given], answers="").line("case", 0),
                        n, clause, why, arguments, _digest(self.folders[given] / "address"), seed, log_sha256)
        return tuple(found.values())

    def looks_claimed(self, cid: str) -> bool:
        """The model suggests the claimed failure. This picks inputs and decides nothing.

        Only the native run tells what a call did that its description does not cover.
        """
        answer = self.answers[cid]
        if self.question.endless:
            return answer.run.status == "fuel" and not answer.unset
        if not answer.broken:
            return False
        lines = {(p.path, n) for p in self.question.claim.locations if p.start_line
                 for n in range(p.start_line, (p.end_line or p.start_line) + 1)}
        if answer.uncovered and (failed := self.in_call(cid)) is not None:
            return failed.reproduced and failed.kind in self.question.claimed and (not lines or failed.place in lines)
        endings, status = self.question.endings, answer.run.status
        if RunEnding.ABORTS in endings and (status == "aborted" or answer.run.kind == "trap"):
            return not answer.refused
        if status != "ub":
            # Nothing says where an exception or a wrong result came from, so only this function's own count.
            plain = (self.question.proposition.property.template is not PropertyTemplate.NO_UNDEFINED_BEHAVIOR
                     and confirmed_by_result(self.question.claim, self.question.shared))
            counts = {"ok": plain, "threw": RunEnding.THROWS in endings}.get(status, False)
            return counts and not answer.refused and self.start == self.question.start
        runs = [r for r in (answer.run, answer.relaxed) if r is not None and r.status == "ub"]
        for r in runs:
            if r.kind == "nullArith" and K.NULL_DEREFERENCE in self.question.claimed:
                return True  # The native code can use the null pointer on a later line.
            here = r.site and self.locate(r.site)
            place = here and in_target(*here)
            # Only the native run tells whether a library function used the null pointer.
            kinds = MODEL_KINDS[r.kind] | ({K.NULL_DEREFERENCE} if r.kind == "nonnullArg" else set())
            if self.question.claimed & kinds and (not lines or place is None or place in lines):
                return True
        return False

    def site(self, failure: Failure) -> SourceLocation | None:
        """Where it failed. Of an exception only the function that let it out is known."""
        if failure.ending is RunEnding.THROWS:
            row = next(f for f in self.question.functions if f.function_id == self.start.function_id)
            return SourceLocation(row.source_path, row.start_line, row.end_line,
                                  function=row.qualified_name) if row.source_path else None
        return self.location(failure.place)

    def location(self, place: Place | None) -> SourceLocation | None:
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

    @cached_property
    def typed(self) -> Typed:
        return Typed.of(self.comparer, self.start, self.plan.translated)

    @cached_property
    def said(self) -> stated.Stated:
        return stated.read(self.start.statement, self.start.space)

    def keys_ascending(self, cid: str) -> bool | None:
        """Whether each ``std::map`` of an input has its keys in order. The native run starts from the same bytes."""
        given, typed = input_of(cid), self.typed
        if given not in self.ordered:
            self.ordered[given] = ascending(Changing(typed.types, typed.rows, self.said, self.cases[given], (),
                                                     random.Random(0), typed.held))
        return self.ordered[given]

    def unproven(self, cid: str) -> tuple[str, ...]:
        """The variables of an input that may hold a library object as no program has it."""
        given, typed = input_of(cid), self.typed
        if given not in self.states:
            self.states[given] = unproven(self.cases[given], typed.files, typed.held, typed.found)
        return self.states[given]

    def ruled_out(self, cid: str) -> bool:
        """Whether no failure of a run can confirm: its input breaks the contract's limits, or has a map or another
        library object that no program is known to have."""
        return self.answers[cid].within is False or keys_problem(
            self.keys_ascending(cid), self.start.function_id, self.question.contract) is not None or bool(
            self.unproven(cid))

    def reproduction(self, cid: str, failure: Failure) -> NativeReproduction:
        folder = self.folders[input_of(cid)]
        name = "memory" if failure.memory_build else "address"
        level = self.question.level(self.start)
        direct = " The function was called directly, not from an entry function of the component."
        how = direct if level is ReproductionLevel.FUNCTION_HARNESS else ""
        scripted = scripted_answers(self.answers[cid].calls, self.case(cid)) if self.plan.chosen else ()
        return NativeReproduction(level, self.start.function_id, self.question.setup(self.start),
                                  failure.reproduced, failure.observation[:1900] + how,
                                  _digest(folder / name), _digest(folder / f"{name}.out"), scripted,
                                  self.keys_ascending(cid), self.unproven(cid))

    @property
    def files(self) -> tuple[Path, ...]:
        """The native binaries and what they printed."""
        return tuple(f for folder in dict.fromkeys(self.folders.values()) for f in native_files(folder))


@dataclass
class _Compared:
    """What comparing the replayed inputs said, by input."""

    compared: int = 0
    not_compared: Counter[str] = field(default_factory=Counter)
    disagreements: dict[str, str] = field(default_factory=dict)
    unmatched: dict[str, str] = field(default_factory=dict)


def _plain(run: Run) -> dict:
    fields = {"status": run.status, "detail": run.detail, "kind": run.kind, "site": run.site, "report": run.report,
              "values": run.values}
    return {name: value for name, value in fields.items() if value}


def native_files(folder: Path) -> tuple[Path, ...]:
    return tuple(f for name in ("address", "memory") for f in (folder / name, folder / f"{name}.out") if is_regular(f))


def _digest(file: Path) -> str:
    return left_file_sha256(file)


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
        if found.as_claimed and not any(_shortfall(found, question.contract)):
            break
    own = tried[question.proposition.function_id]
    best = min((r for r in tried.values() if r.counterexample is not None),
               key=lambda found: _shortfall(found, question.contract), default=own)
    compared = [r.compared for r in tried.values() if r.compared is not None]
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
        {name: r for name, r in tried.items() if r is not own},
        None if not compared else sum(compared) if all(compared) else 0,
        dict(sum((Counter(r.not_compared) for r in tried.values()), Counter())),
        tuple(row for r in tried.values() for row in r.differences),
        tuple(row for r in tried.values() for row in r.contradictions))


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
    if (calls := asked.answers[cid].uncovered) and calls[0] < len(run.calls):
        ended = f"calls {run.calls[calls[0]].detail.split()[0]} in a way that its description does not cover"
    given = "; ".join(f"{v.name} = {v.value}" for v in asked.values(cid) if v.name != "case")
    why = " only because it reads bytes that the input leaves unset" if asked.answers[cid].unset else ""
    return (f"The model {ended} on an allowed input, and the statement is false there{why}. "
            f"Input: {given or 'no arguments'}.")[:4000]


def _shortfall(result: SearchResult, contract: ComponentContract) -> tuple[bool, ...]:
    """What keeps a version's counterexample from confirming the finding, most important first."""
    example = result.counterexample
    assert example is not None
    native = example.native
    return (not result.as_claimed,
            example.satisfies_limits is False or native is not None and (
                map_problem(native, contract) or state_problem(native)) is not None,
            native is None or not native.reproduced,
            native is None or native.level is ReproductionLevel.FUNCTION_HARNESS, not example.satisfies_preconditions)


def _search(question: Question, budget: Budget, work: Path) -> SearchResult:
    """The search for one function."""
    comparer, frozen = question.comparer, question.proposition.ref.sha256
    runs = _Runs(comparer, question.start, question=question, root=comparer.capture.source_root, work=work / "native")
    try:
        for n in range(budget.rounds):
            runs.ask(runs.generate(str(n), budget.cases, budget.seed + n))
            allowed, seen = runs.allowed, runs.seen()
            if None not in seen.values() and any(
                    runs.looks_claimed(cid) and not runs.ruled_out(cid) for cid in allowed):
                break
        answered = [cid for cid, a in allowed.items() if a.answered]
        runs.replay(answered)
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
    differences = runs.differences()
    unset = min((cid for cid, a in allowed.items() if a.false and a.unset), key=runs.size, default=None)
    return SearchResult(
        example, as_claimed, SatisfiabilityCheck(frozen, bool(allowed), assumptions is Assumptions.SATISFIED, witnesses, log_sha256),
        {name: runs.values(cid) for name, cid in seen.items() if cid}, assumptions,
        len(inputs_of(runs.answers)), len(inputs_of(allowed)), len(inputs_of(failures)),
        dict(Counter(status for _, status in {(input_of(cid), a.run.status) for cid, a in allowed.items()
                                              if not a.answered})),
        tuple(differences.disagreements.values()), tuple(differences.unmatched.values()),
        _breaks(runs, unset) if unset else "", notes, "", (log, *runs.files, *more), {},
        differences.compared, dict(differences.not_compared), runs.smallest(differences, log_sha256),
        runs.contradictions(budget.seed, log_sha256))


def _best(runs: _Runs, failures: Mapping[str, Failure], log_sha256: str) -> tuple[Counterexample | None, bool]:
    """The most useful failing input: the claimed failure, then another native failure, then the rest.

    Among equals, an input that can confirm comes first: one within the contract's limits, with library objects
    that a program can have. Then comes the one with the fewest answers that the independent check has to judge.
    """
    question = runs.question
    rows = []
    for cid, failure in failures.items():
        example = Counterexample(question.proposition.ref.sha256, runs.values(cid), True, failure.kind,
                                 runs.site(failure), log_sha256, runs.reproduction(cid, failure), version=question.version,
                                 satisfies_limits=runs.answers[cid].within, ending=failure.ending)
        matches = counterexample_matches(question.claim, question.proposition, example, question.shared)
        rows.append(((not (failure.reproduced and matches), not failure.reproduced, not matches,
                      runs.ruled_out(cid), len(example.native.scripted) if example.native else 0, runs.size(cid), cid),
                     example))
    if not rows:
        return None, False
    rank, example = min(rows, key=lambda row: row[0])
    return example, not rank[0]


def _from_entry(question: Question, budget: Budget, example: Counterexample,
                work: Path) -> tuple[Counterexample, tuple[str, ...], tuple[Path, ...]]:
    """Make the failure of an internal function happen again from an entry function.

    Returns the example with the native run that starts at the entry and the files of that run, or
    the unchanged example with the reasons. A run that breaks the limits of its entry, or has a map or
    another library object that no program is known to have, is used only when no other was found, and the reasons
    then say so.
    """
    if example.ending is RunEnding.THROWS:
        return example, ("a native run does not say where an exception was thrown, so none was followed from an entry",), ()
    library, notes = question.comparer.library, []
    beyond: tuple[Counterexample, tuple[Path, ...]] | None = None
    for n, entry in enumerate(question.entries):
        runs = _Runs(question.comparer, entry, question=question, root=question.comparer.capture.source_root,
                     work=work / str(n))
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
                likely = [cid for cid, a in runs.answers.items() if a.allowed and runs.looks_claimed(cid)]
                if not all(runs.ruled_out(cid) for cid in likely):
                    break
            likely.sort(key=lambda cid: (runs.ruled_out(cid), runs.size(cid), cid))
            runs.replay(likely, VARIANT_RUNS)
        except NotRun as e:
            notes.append(f"{entry.function_id}: {e}"[:2000])
            continue
        log = work / f"{n}.jsonl"
        runs.write(log, question.proposition.ref.sha256, seed=budget.seed, entry=entry.function_id, search_log_sha256=example.log_sha256)
        ruled_out = False
        for cid in runs.native:
            failure = runs.failure(cid)
            if failure.reproduced and (failure.kind, failure.ending, runs.site(failure)) == (
                    example.model_error, example.ending, example.site):
                native = runs.reproduction(cid, failure)
                inputs = ", ".join(f"{v.name} = {v.value}" for v in runs.values(cid) if v.name != "case")
                said = f"{native.observation} Called from {entry.function_id} with {inputs}; case {cid} in the log."
                native = replace(native, observation=said[:2000])
                found = replace(example, native=native, log_sha256=_digest(log),
                                satisfies_limits=runs.answers[cid].within)
                if not runs.ruled_out(cid):
                    return found, (), (log, *runs.files)
                beyond, ruled_out = beyond or (found, (log, *runs.files)), True
        tried = len(inputs_of(runs.allowed))
        notes.append(f"{entry.function_id}: only inputs that break the contract's limits, or have library objects that "
                     "no program is known to have, led to the same failure" if ruled_out else
                     f"{entry.function_id}: none of {tried} allowed inputs led to the same failure")
    if beyond is not None:
        return beyond[0], tuple(notes), beyond[1]
    return example, tuple(notes) or ("no entry function was given",), ()


def _outside(runs: _Runs, log_sha256: str) -> Counterexample | None:
    """An input the contract rules out that fails as claimed. It shows what the assumptions carry."""
    question = runs.question
    for cid, a in sorted(runs.answers.items(), key=lambda row: (runs.size(row[0]), row[0])):
        if a.allowed or not a.broken or a.run.status != "ub" or a.run.site is None:
            continue
        kinds, here = MODEL_KINDS[a.run.kind], runs.locate(a.run.site)
        kind = one_kind(kinds & runs.use(a.run.site) if kinds == ACCESS else kinds, question.claimed)
        site = runs.location(here and in_target(*here))
        example = Counterexample(question.proposition.ref.sha256, runs.values(cid), False, kind, site, log_sha256, None,
                                 version=question.version)
        if kind is not None and counterexample_matches(question.claim, question.proposition, example, question.shared):
            return example
    return None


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
    changed = [old.units[u] for u in sorted(reached) if source_of_unit(u) == edit.path or name in old.units[u].text()]
    # The edited file is mounted over the original, so paths, names and lines stay the same.
    mounts = {**{Path(h): t for h, t in old.mounts.items()}, file: TARGET + edit.path}
    try:
        new = capture(comparer.executor, old.source_root, [CompileUnit(u.path, u.cwd, u.argv) for u in changed],
                      folder / "capture", {TARGET.rstrip("/"): TARGET.rstrip("/")}, mounts)
        # What the contract keeps outside the model stays outside, so only the edit makes a difference.
        project = Project(library.project.boundary, dict(library.project.units))
        project.know_as(library.project)
        for u in changed:
            project.add_unit(u.path, new.units[u.path].text())
    except (CaptureError, IRSyntaxError) as e:
        raise NotRun("did not compile", str(e)[:1500]) from e
    build = LeanBuild(comparer.build.runner, comparer.build.folder.with_name(comparer.build.folder.name + "-variants"))
    return Comparer(Library(project, library.canonical, given=library.given),
                    Capture(old.source_root, new.compilers, {**old.units, **new.units}, new.mounts),
                    comparer.executor, build, folder, comparer.descriptions, comparer.leaving_out_throws)


def _ending(question: Question, runs: _Runs, ids: Sequence[str]) -> list[str]:
    """Those runs of a variant on whose input the unchanged code ends within the same number of rounds.

    Any other loop may just be a long one, whatever the edit does.
    """
    covered = models(question.comparer.library, (one.key for one in question.versions))
    plain = evaluate(question.comparer, question.start, {input_of(cid): runs.case(cid) for cid in ids}, covered,
                     rounds=runs.rounds)
    long = {input_of(cid) for cid, a in plain.items() if a.run.status not in ANSWERED}
    ended = {input_of(cid) for cid in plain} - long
    return [cid for cid in ids if input_of(cid) in ended]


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
        digest = model_digest(comparer.library, key, support_digest())
        if digest == model_digest(library, key, support_digest()):
            return Attempt(edit, "same model", version=version), None
        runs = _Runs(comparer, question.start, question=question, root=comparer.work / "edited", work=folder / "native",
                     rounds=ENDLESS_ROUNDS if question.endless else None)
        cases = runs.generate("variant", budget.cases, budget.seed)
        before = models(library, (one.key for one in question.versions))
        runs.ask(cases | {f"original.{i}": case for i, case in enumerate(original)}, before)
        likely = sorted((cid for cid in runs.allowed if runs.looks_claimed(cid)),
                        key=lambda cid: (runs.size(cid), cid))
        if question.endless and likely:
            likely = _ending(question, runs, likely)
            if not likely:
                return Attempt(edit, "original does not end either", version=version), None
    except NotRun as e:
        return Attempt(edit, e.stage, e.detail, version), None
    if not likely:
        broken = [cid for cid, a in runs.allowed.items() if a.broken]
        kinds = Counter(runs.answers[cid].run.kind or ("call" if runs.answers[cid].uncovered else "property") for cid in broken)
        ended = any(a.answered for a in runs.allowed.values())
        result = "fails elsewhere" if broken else "statement holds" if ended else "no answer from Lean"
        return Attempt(edit, result, ", ".join(sorted(kinds)), version), None
    try:
        runs.replay(likely, ENDLESS_RUNS if question.endless else VARIANT_RUNS)
    except NotRun as e:
        return Attempt(edit, e.stage, e.detail, version), None
    log = folder / "variant.jsonl"
    runs.write(log, question.proposition.ref.sha256, seed=budget.seed, edit=edit.what)
    log_sha256 = _digest(log)
    example, as_claimed = _best(runs, {cid: runs.failure(cid) for cid in runs.native}, log_sha256)
    assert example is not None and example.native is not None
    # A limit is no proof that a call never ends, so this confirms no claim. It does show that the statement fails.
    if not (as_claimed or question.endless and example.native.reproduced):
        return Attempt(edit, "not reproduced as claimed", example.native.observation, version), None
    return Attempt(edit, "fails as claimed", example.native.observation, version), SensitivityCheck(
        question.proposition.statement_sha256, edit.kind, None, f"{edit.path}:{edit.line}: {edit.what}"[:2000],
        digest, True, example.model_error, example.native, log_sha256, ending=example.ending)


def edits(question: Question, budget: Budget) -> Iterator[Edit]:
    """Edits worth trying for the question's claim, best first."""
    root = question.comparer.capture.source_root
    paths = {f.source_path for f in question.functions if f.source_path is not None and f.outside is None}
    files = {path: (root / path).read_text("utf-8", "surrogateescape") for path in sorted(paths)}
    yield from islice(candidate_edits(files, question.functions, question.claim.locations,
                                      question.proposition.claimed_error_kinds, question.endings), budget.edits)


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
