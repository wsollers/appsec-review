"""The rules for confirming a failure and for accepting a variant, on a small C source.

The models, the cases and the edits are real. Only the Lean and native container runs are replaced.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path
import re
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.lean.compare.judge import Case, Run, Unclear, parse
from appsec_review.lean.compare.run import Comparer, Comparison
from appsec_review.lean.determination import counterexample as C
from appsec_review.lean.determination.code_edits import Edit, candidate_edits
from appsec_review.lean.determination.component import ContractFunction, FactWording, Precondition
from appsec_review.lean.determination.counterexample import (
    Assumptions,
    Budget,
    Entry,
    Failure,
    Question,
    SearchResult,
    allowed_input,
    examine,
    search,
    sensitivity,
    version_evidence,
)
from appsec_review.lean.determination.facts import FactStatement
from appsec_review.lean.determination.identity import SourceLocation
from appsec_review.lean.determination.model import ModelFunction, ModelVariable
from appsec_review.lean.determination.outside import Outside, Signature
from appsec_review.lean.determination.proposition import LeanStatement, Property
from appsec_review.lean.determination.render import fact_question, render_statement
from appsec_review.lean.determination.vocabulary import (
    AssumptionKind,
    DisagreementKind,
    FactPart,
    FailureClass,
    FunctionRole,
    ModelErrorKind,
    PropertyTemplate,
    ReproductionLevel,
    RunEnding,
    VariantKind,
)
from appsec_review.lean.compare.inputs import Buffer, Case as Input, read_case
from appsec_review.lean.extract.capture import Capture, CapturedUnit
from appsec_review.lean.extract.library import Library
from appsec_review.lean.extract.translate import Project
from tests.unit.lean_determination.examples import FACT as COUNTED
from tests.unit.lean_determination.examples import Target, claim, freeze
from tests.unit.lean_determination.scenes import NO_UB, Scene

K = ModelErrorKind
E = RunEnding
UNIT = "src/row.c"
#: Another file that compiles the same lines, as if they were in a header.
SECOND = "src/other.c"
SOURCE = """char item(const char *row, unsigned n) {
  return row[n];
}

char last_item(const char *row, unsigned n) {
  if (n == 0) return 0;
  return item(row, n);
}
"""
IR = """
source_filename = "/target/src/row.c"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

define dso_local signext i8 @item(ptr noundef %row, i32 noundef %n) !dbg !10 {
entry:
  %idxprom = zext i32 %n to i64, !dbg !20
  %arrayidx = getelementptr inbounds i8, ptr %row, i64 %idxprom, !dbg !20
  %0 = load i8, ptr %arrayidx, align 1, !dbg !20
  ret i8 %0, !dbg !20
}

define dso_local signext i8 @last_item(ptr noundef %row, i32 noundef %n) !dbg !11 {
entry:
  %cmp = icmp eq i32 %n, 0, !dbg !21
  br i1 %cmp, label %none, label %some, !dbg !21

none:                                             ; preds = %entry
  ret i8 0, !dbg !21

some:                                             ; preds = %entry
  %call = call signext i8 @item(ptr noundef %row, i32 noundef %n), !dbg !22
  ret i8 %call, !dbg !22
}

!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2, !3}

!0 = distinct !DICompileUnit(language: DW_LANG_C11, file: !1, producer: "clang", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug)
!1 = !DIFile(filename: "/target/src/row.c", directory: "/scratch")
!2 = !{i32 7, !"Dwarf Version", i32 5}
!3 = !{i32 2, !"Debug Info Version", i32 3}
!10 = distinct !DISubprogram(name: "item", scope: !1, file: !1, line: 1, type: !12, scopeLine: 1, spFlags: DISPFlagDefinition, unit: !0)
!11 = distinct !DISubprogram(name: "last_item", scope: !1, file: !1, line: 5, type: !12, scopeLine: 5, spFlags: DISPFlagDefinition, unit: !0)
!12 = !DISubroutineType(types: !13)
!13 = !{!14, !15, !17}
!14 = !DIBasicType(name: "char", size: 8, encoding: DW_ATE_signed_char)
!15 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !16, size: 64)
!16 = !DIDerivedType(tag: DW_TAG_const_type, baseType: !14)
!17 = !DIBasicType(name: "unsigned int", size: 32, encoding: DW_ATE_unsigned)
!20 = !DILocation(line: 2, column: 10, scope: !10)
!21 = !DILocation(line: 6, column: 7, scope: !11)
!22 = !DILocation(line: 7, column: 10, scope: !11)
"""
#: The model of the source with ``n + 1024`` as the index.
FAR = IR.replace("  %idxprom = zext i32 %n to i64", "  %far = add i32 %n, 1024, !dbg !20\n  %idxprom = zext i32 %far to i64", 1)
#: The model of the source with ``n + skip`` as the index, for a variable ``skip``.
SKIP = IR.replace("  %idxprom = zext i32 %n to i64", "  %s = load i32, ptr @skip, align 4, !dbg !20\n"
                  "  %m = add i32 %n, %s, !dbg !20\n  %idxprom = zext i32 %m to i64", 1).replace(
                      "define", "@skip = dso_local global i32 0, align 4\n\ndefine", 1)
#: The model of the source with ``peer(row, n)`` as the index. No unit defines ``peer``.
PEER = IR.replace("  %idxprom = zext i32 %n to i64", "  %m = call i32 @peer(ptr noundef %row, i32 noundef %n), !dbg !20\n"
                  "  %idxprom = zext i32 %m to i64", 1).replace("!llvm.dbg.cu", "declare i32 @peer(ptr, i32)\n\n!llvm.dbg.cu", 1)
#: ``item(row, n, then, scale, mark)``, which first calls ``then``, or ``outer`` if ``n`` is 77.
#: No unit defines ``outer``. A ``mark`` is ``bool on; int at;`` in a register.
CARRIES = IR.replace("i32 noundef %n) !dbg !10 {\nentry:\n", "i32 noundef %n, ptr noundef %then, double noundef %scale, "
                     "i64 %mark.coerce) !dbg !10 {\nentry:\n  %mark = alloca { i8, i32 }, align 4\n"
                     "  store i64 %mark.coerce, ptr %mark, align 4, !dbg !20\n"
                     "  call void @llvm.dbg.declare(metadata ptr %mark, metadata !43, metadata !DIExpression()), !dbg !20\n"
                     "  %other = icmp eq i32 %n, 77, !dbg !20\n  %which = select i1 %other, ptr @outer, ptr %then, !dbg !20\n"
                     "  call void %which(), !dbg !20\n", 1).replace(
    "call signext i8 @item(ptr noundef %row, i32 noundef %n)", "add i8 0, 0").replace("line: 1, type: !12", "line: 1, type: !30").replace(
    "define", "declare void @outer()\n"
    "declare void @llvm.dbg.declare(metadata, metadata, metadata)\n"
    "define dso_local void @hook() !dbg !41 {\n  ret void, !dbg !42\n}\n\ndefine", 1) + """
!30 = !DISubroutineType(types: !31)
!31 = !{!14, !15, !17, !32, !39, !35}
!32 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !33, size: 64)
!33 = !DISubroutineType(types: !34)
!34 = !{null}
!35 = !DICompositeType(tag: DW_TAG_structure_type, name: "mark", file: !1, line: 1, size: 64, elements: !36)
!36 = !{!37, !38}
!37 = !DIDerivedType(tag: DW_TAG_member, name: "on", scope: !35, file: !1, line: 1, baseType: !40, size: 8)
!38 = !DIDerivedType(tag: DW_TAG_member, name: "at", scope: !35, file: !1, line: 1, baseType: !17, size: 32, offset: 32)
!39 = !DIBasicType(name: "double", size: 64, encoding: DW_ATE_float)
!40 = !DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)
!41 = distinct !DISubprogram(name: "hook", scope: !1, file: !1, line: 9, type: !33, scopeLine: 9, spFlags: DISPFlagDefinition, unit: !0)
!42 = !DILocation(line: 9, column: 1, scope: !41)
!43 = !DILocalVariable(name: "mark", arg: 5, scope: !10, file: !1, line: 1, type: !35)
"""
#: ``item(row, n)`` returns such a ``mark``.
MARKED = IR.replace("signext i8 @item", "i64 @item", 1).replace(
    "  ret i8 %0", "  %mark = alloca { i8, i32 }, align 4\n  store i8 %0, ptr %mark, align 4, !dbg !20\n"
    "  %held = load i64, ptr %mark, align 4, !dbg !20\n  ret i64 %held", 1).replace(
    "%call = call signext i8 @item(ptr noundef %row, i32 noundef %n)", "%call = add i8 0, 0").replace(
        "line: 1, type: !12", "line: 1, type: !30") + "\n".join(
            ["!30 = !DISubroutineType(types: !31)", "!31 = !{!35, !15, !17}", *re.findall(r"^!3[5-8].*|^!40.*", CARRIES, re.M)]) + "\n"
#: What another unit defines as ``peer``. A project that leaves it outside the model can still run it.
PEER_ITSELF = IR.partition("define")[0] + "define i32 @peer(ptr %row, i32 %n) {\nentry:\n  ret i32 %n\n}\n"
#: One call of ``peer`` as both sides print it, and what it answered.
CALL, ANSWER = "call peer pi>i p 0 0 i 1", "peer pi>i r 1 i 1 0 0 0 0"
STATEMENT = LeanStatement("Determination.T", "Determination.T.statement", ("CxxModel", "Model.row"), "-- the statement")

Words = tuple[int, int]  # bytes in the buffer after the pointer, and n
Lean = Callable[[bool, int, int], tuple[bool, bool, str]]
Native = Callable[[str, int, int], Run]


def read(line: str) -> tuple[str, int, int]:
    """The case id, how many bytes follow ``row`` (-1 for null) and ``n``."""
    cid, _, count, *words = line.split(" ")
    sizes = []
    for _ in range(int(count)):
        sizes.append(int(words[2]))
        words = words[5 + 3 * int(words[4]):]
    row, rest = (-1, words[2:]) if words[1] == "n" else (sizes[int(words[2])] - int(words[3]), words[4:])
    return cid, row, int(rest[1], 16)


def report(message: str, line: int = 2, *, file: str = "/target/src/row.c", tool: str = "asan", access: str = "",
           above: tuple[tuple[str, str, int], ...] = ()) -> Run:
    row: dict[str, Any] = {"tool": tool, "message": message, "frames": [*above, ("item", file, line)]}
    return Run("report", report=row | ({"access": access} if access else {}))


OVERFLOW = "heap-buffer-overflow on address 0x602000000011 at pc 0x55d0c8"
OVERREAD = report(OVERFLOW, access="read")


def lean(far: bool, room: int, n: int, *, slack: int = 0) -> tuple[bool, bool, str]:
    """``item`` is allowed when ``row`` has ``n + slack`` bytes. Without slack that is one too few."""
    index = n + 1024 if far else n
    return room >= n + slack >= 0 <= room, index < room, "ok i 0" if index < room else "ub oobRead {tag} {site}"


def careful(far: bool, room: int, n: int) -> tuple[bool, bool, str]:
    return lean(far, room, n, slack=1)


def native(symbol: str, room: int, n: int) -> Run:
    if symbol == "last_item" and n == 0:
        return Run("ok", values=[("i", 0)])
    return OVERREAD if n >= room else Run("ok", values=[("i", 0)])


@dataclass
class Build:
    """Takes the place of the Lean container: accepts every module and answers with a function."""

    folder: Path
    runner: Any
    rejected: Mapping[str, str]
    texts: dict[str, str]

    def add(self, modules: Mapping[str, str]) -> None:
        self.texts |= modules

    def compile(self, names: Any) -> dict[str, str]:
        return {n: self.rejected[n] for n in names if n in self.rejected}

    def run(self, argv: Any) -> Any:
        for file in sorted(self.folder.glob("statement*.in")):
            file.with_suffix(".out").write_text("".join(self.answer(line) for line in file.read_text().splitlines()))
            file.unlink()
        return SimpleNamespace(stdout="", stderr="")

    def answer(self, line: str) -> str:
        cid, room, n = read(line)
        self.runner.asked.append(line)
        driver = (self.folder / "CounterexampleDriver.lean").read_text()
        used = [name for name in re.findall(r"^import (Model\S+)", driver, re.M)]
        entered = any("last" in name for name in used)
        module = next(name for name in used if "last" not in name and name in self.runner.sites)
        far = "1024" in self.texts[module]
        allowed, holds, outcome = self.runner.lean(far, room, n)
        within = f"{self.runner.within(n):d}" if ".Limits " in driver else ""
        if entered and n == 0:
            allowed, holds, outcome = True, True, "ok i 0"
        tag, site = self.runner.sites[module]
        occurs = self.runner.occurs if outcome.startswith("ok") else "0" * len(self.runner.occurs)
        mark, outcome = ("!", outcome[2:]) if outcome.startswith("! ") else ("-", outcome)
        checks = [f"! {check}" for check in self.runner.checks(room, n)] if self.runner.checks else ()
        text = "".join(f"{cid}@0{x}\n" for x in (f" {CALL}", *checks)) if checks else ""
        text += f"{cid} {allowed:d}{within} {holds:d} {occurs}{mark} {outcome.format(tag=tag, site=site, made=' 0')}\n"
        text += f"{cid}~ 0 0 - {outcome.format(tag=tag, site=site, made='')}\n" if outcome.startswith("ub") else ""
        if self.runner.filled is not None and outcome.startswith("ok") and not holds:
            allowed, holds, outcome = self.runner.filled(far, room, n)
            text += f"{cid}= {allowed:d}{within} {holds:d} {occurs}- {outcome.format(tag=tag, site=site)}\n"
        if self.runner.other is not None and not entered:
            allowed, holds, outcome = self.runner.other(far, room, n)
            text += f"{cid}?255 {allowed:d}{within} {holds:d} {occurs}- {outcome.format(tag=tag, site=site)}\n"
        return text


class Runs(Comparer):
    """The real planner with a native build that answers from a function, and with one chosen answer."""

    def choose(self, plans: Any) -> None:
        for plan in plans:
            if plan.chosen:
                if self.build.runner.no_choice:  # type: ignore[attr-defined]
                    raise RuntimeError("Lean stopped")
                plan.cases = [replace(c, answers=f"1 {ANSWER}") for c in plan.cases]

    def native(self, unit: str, plans: Any, folder: Path, lines: Any) -> Any:  # type: ignore[override]
        rows = {}
        self.build.runner.ran.append(list(lines))  # type: ignore[attr-defined]
        for line in lines:
            cid, room, n = read(line)
            asked = plans[0].translated.symbol if unit == UNIT else "other"
            rows[cid] = self.build.runner.native(asked, room, n)  # type: ignore[attr-defined]
        # The real build raises unless its output has every case of the plan under these numbers.
        if list(rows) != [f"0.{i}" for i in range(len(plans[0].cases))]:
            raise RuntimeError("the native address build stopped early")
        built = ("address", "memory") if any(run.memory for run in rows.values()) else ("address",)
        for name in (file for build in built for file in (build, f"{build}.out")):
            (folder / name).write_text(f"{name} {plans[0].translated.symbol}")
        return rows, None


def comparer(tmp: Path, *, lean: Lean = lean, native: Native = native, occurs: str = "1",
             rejected: Mapping[str, str] | None = None, within: Callable[[int], bool] = bool,
             other: str = "", another_pick: Lean | None = None, filled: Lean | None = None,
             ir: str = IR, peer: tuple[Outside, ...] | None = None,
             checks: Callable[[int, int], tuple[str, ...]] | None = None, stand_in: bool = False,
             no_choice: bool = False) -> Comparer:
    """``ir`` is what the source compiles to, and ``other`` is the same for the second file.

    The native function sees the ``item`` of the second file as ``other``.

    An outcome of ``lean`` that starts with ``!`` is one in which a heap request failed. With ``{made}``
    at its end, only the run without the model's own checks gets to the call of ``peer``.
    ``another_pick`` answers for the runs in which open results are something else, and ``filled`` for
    those in which every byte of the input has a value.
    ``peer`` are the descriptions of that function, which is then outside the model but in the native
    build. ``checks`` is what Lean says about the one call of it, a line for each description.
    With ``stand_in`` no run may call it, so its answers are chosen, unless ``no_choice`` stops that.
    """
    (tmp / "source/src").mkdir(parents=True)
    (tmp / "source" / UNIT).write_text(SOURCE)
    (tmp / "lean").mkdir()
    project, units = Project(), {}
    for n, (unit, text) in enumerate(((UNIT, ir), (SECOND, other))):
        if text:
            (tmp / f"{n}.ll").write_text(text)
            project.add_unit(unit, text)
            units[unit] = CapturedUnit(unit, ("cc", "-c", unit), "/target", "0" * 64, tmp / f"{n}.ll")
    if peer is not None and not stand_in:
        project.add_unit("src/peer.c", PEER_ITSELF)
        project.boundary = frozenset({"peer"})
    runner = SimpleNamespace(lean=lean, native=native, occurs=occurs, within=within, sites={},
                             other=another_pick, filled=filled, checks=checks, asked=[], ran=[], no_choice=no_choice)
    build = Build(tmp / "lean", runner, rejected or {}, {})
    result = Runs(Library(project), Capture(tmp / "source", {}, units), None, build, tmp / "work",  # type: ignore[arg-type]
                  peer or ())
    for unit in units:
        plan = result.plan((unit, "item"), 1, 1, 1, answers=True)
        if isinstance(plan, Comparison):
            continue
        module, locate = result.library.module((unit, "item")), result.locate([plan])
        tag = module.name.removeprefix("Model.")
        runner.sites[module.name] = next(
            (tag, k) for k in range(len(module.sites)) if locate((tag, k)) == ("/target/src/row.c", 2))
    return result


def question(tmp: Path, *, role: FunctionRole = FunctionRole.INTERNAL, kind: K | E = K.OUT_OF_BOUNDS_READ, line: int = 2,
             entry: bool = False, limited: str = "", other: str = "", other_role: FunctionRole = FunctionRole.INTERNAL,
             **settings: Any) -> Question:
    """``limited`` names a function for which the contract has a limit that only a confirmation has to keep.

    With ``other``, the statement also covers the ``item`` that the second file compiles to.
    """
    target = Target()
    row = claim(target, locations=(SourceLocation(UNIT, line),))
    frozen = replace(freeze(target, row), function_id="item", model_functions=("item",), claimed_error_kinds=(kind,) if isinstance(kind, K) else (),
                     claimed_endings=(kind,) if isinstance(kind, E) else (), statement=STATEMENT)
    base: ModelFunction = target.manifest.functions[0]
    functions = tuple(replace(base, function_id=name, linkage_name="item", qualified_name="item", unit=unit,
                              source_path=UNIT, start_line=1, end_line=3)
                      for name, unit in (("item", UNIT), *([("other_item", SECOND)] if other else [])))
    if other:
        frozen = replace(frozen, other_versions=("other_item",), model_functions=("item", "other_item"))
    limit = (Precondition("order", "It was opened first.", "1 < n", ("length",), confirms_only=True),)
    contract = replace(target.contract, functions=tuple(
        ContractFunction(name, kind_of, symbol, symbol, None, UNIT, start, end, limit if name == limited else ())
        for name, symbol, kind_of, start, end in (
            ("item", "item", role, 1, 3), ("last_item", "last_item", FunctionRole.ENTRY, 5, 8),
            ("other_item", "item", other_role, 1, 3))))
    entries = (Entry("last_item", (UNIT, "last_item"), replace(STATEMENT, module="Determination.L",
                                                               constant="Determination.L.statement")),) if entry else ()
    return Question(comparer(tmp, other=other, **settings), (UNIT, "item"), row, frozen, functions, contract, entries)


FEW = Budget(rounds=1, cases=120)

# -- one failing input


def examined(model: str, native: Run, *claimed: K, at: tuple[str, int] = ("/target/src/row.c", 2),
             relaxed: str = "") -> Failure:
    """The model stops with ``model``. Without its own checks it goes on to ``relaxed``."""
    run, again = (Run("ub", kind=kind, site=("row.item", 0)) for kind in (model, relaxed or model))
    return examine(run, again, native, Case(0, frozenset(), frozenset(), lambda site: at), claimed)


def test_native_report_decides_the_kind_when_a_call_breaks_two_rules() -> None:
    copy = report("memcpy-param-overlap: memory ranges [0x5150,0x5152) and [0x5151, 0x5153) overlap",
                  above=(("__asan_memcpy", "/build/compiler-rt/lib/asan/asan_interceptors.cpp", 87),))
    failure = examined("oobWrite", copy, K.OUT_OF_BOUNDS_WRITE)
    assert (failure.kind, failure.reproduced) == (K.CALLEE_PRECONDITION, True)
    assert failure.observation == "Native: asan reported 'memcpy-param-overlap: memory ranges overlap' at src/row.c:2."


def test_a_fault_in_a_system_header_is_placed_at_the_target_line_that_called_it() -> None:
    inner = (("copy", "/usr/include/c++/13/bits/stl_algobase.h", 431), ("fill", "/usr/include/c++/13/vector", 90))
    failure = examined("oobRead", report(OVERFLOW, access="read", above=inner), K.OUT_OF_BOUNDS_READ, at=inner[0][1:])
    assert (failure.place, failure.reproduced) == (("src/row.c", 2), True)
    outside = Run("report", report={"tool": "asan", "message": OVERFLOW, "frames": inner[:1]})
    assert not examined("oobRead", outside, K.OUT_OF_BOUNDS_READ, at=inner[0][1:]).reproduced


def test_an_access_of_unknown_direction_matches_only_a_claim_that_covers_both() -> None:
    vague = report("index 9 out of bounds for type 'char[4]'", tool="ubsan")
    assert not examined("indexOob", vague, K.OUT_OF_BOUNDS_READ).reproduced
    assert examined("indexOob", vague, K.OUT_OF_BOUNDS_READ, K.OUT_OF_BOUNDS_WRITE).reproduced
    write = examined("indexOob", report(OVERFLOW, access="write"), K.OUT_OF_BOUNDS_READ, relaxed="oobWrite")
    assert (write.kind, write.reproduced) == (K.OUT_OF_BOUNDS_WRITE, True)


def test_a_null_argument_is_a_null_dereference_only_when_the_native_code_used_it() -> None:
    stopped = report("null pointer passed as argument 2, which is declared to never be null", tool="ubsan")
    crash = report("SEGV on unknown address 0x000000000000", access="read")
    used = examined("nonnullArg", replace(stopped, memory=crash), K.NULL_DEREFERENCE)
    assert (used.kind, used.reproduced) == (K.NULL_DEREFERENCE, True)
    for memory in (None, Run("ok"), report("SEGV on unknown address 0x7f0000001000"), report(crash.report["message"], 9)):
        failure = examined("nonnullArg", replace(stopped, memory=memory), K.NULL_DEREFERENCE)
        assert failure.kind is K.CALLEE_PRECONDITION
    # The address build does not know every library function. Then it crashes in the call instead.
    unknown = examined("nonnullArg", crash, K.NULL_DEREFERENCE)
    assert (unknown.kind, unknown.reproduced) == (K.NULL_DEREFERENCE, True)


def test_an_address_made_from_null_is_a_null_dereference_where_the_native_code_uses_it() -> None:
    """The model stops at the address itself. No sanitizer does, so the crash can be on a later line."""
    for line in (2, 9):
        crash = report("SEGV on unknown address 0x00000000000c", line, access="read")
        found = examined("nullArith", crash, K.NULL_DEREFERENCE)
        assert (found.kind, found.place, found.reproduced) == (K.NULL_DEREFERENCE, ("src/row.c", line), True)
        assert not examined("nullArith", crash, K.INVALID_POINTER_ARITHMETIC).reproduced
    for other in (Run("ok"), report("SEGV on unknown address 0x7f0000001000", 9)):
        assert not examined("nullArith", other, K.NULL_DEREFERENCE).reproduced


def test_an_uninitialized_read_needs_the_memory_build() -> None:
    quiet = Run("ok")
    missing = examined("uninitRead", quiet, K.UNINITIALIZED_READ)
    assert not missing.reproduced and "only the memory build can show this" in missing.observation
    seen = replace(quiet, memory=report("load of an indeterminate value", tool="memory"))
    found = examined("uninitRead", seen, K.UNINITIALIZED_READ)
    assert (found.kind, found.reproduced, found.memory_build) == (K.UNINITIALIZED_READ, True, True)


def stopped_itself(line: int = 2, above: tuple[tuple[str, str, int], ...] = (), *, tool: str = "asan") -> Run:
    """A native run that ended the program at a line, or in what the line called."""
    run = report("ABRT on unknown address 0x03e800000001", line, tool=tool, above=above)
    return replace(run, report=run.report | {"state": ""})


def ended(run: Run, native: Run, *, refused: bool = False, noreturn: str = "die") -> Failure:
    """How a claimed abort looks. The function ``noreturn`` never returns."""
    case = Case(0, frozenset(), frozenset(), lambda site: ("/target/src/row.c", 2))
    return examine(run, None, native, case, (), endings=(E.ABORTS,), refused=refused, noreturn=lambda name: name == noreturn)


ABORTED = Run("aborted", "abort")
#: A function of the target that prints a message and stops the program.
DIE = (("abort", "/lib/x86_64-linux-gnu/libc.so.6", 0), ("die", "/target/src/die.c", 4))


def test_an_abort_belongs_to_the_line_that_decided_to_stop() -> None:
    failure = ended(ABORTED, stopped_itself(above=DIE))
    assert (failure.kind, failure.ending, failure.place, failure.reproduced) == (None, E.ABORTS, ("src/row.c", 2), True)
    # If ``die`` may return, it made the decision itself.
    assert ended(ABORTED, stopped_itself(above=DIE), noreturn="").place == ("src/die.c", 4)


def test_an_abort_without_a_line_is_no_reproduction() -> None:
    # A caller of that function has a line, but it is not known whether it is the one.
    unknown = ended(ABORTED, stopped_itself(9, above=(("item", "/target/src/row.c", 0),)))
    assert (unknown.place, unknown.reproduced, unknown.ending) == (None, False, E.ABORTS)
    assert "does not say where" in unknown.observation


def test_a_regular_exit_is_no_abort() -> None:
    failure = ended(Run("aborted", "exit"), stopped_itself(tool="exit"))
    assert (failure.ending, failure.reproduced) == (None, False)
    assert "regular exit" in failure.observation


def test_a_trap_is_an_abort_only_where_the_model_has_it() -> None:
    trap = Run("ub", kind="trap", site=("row.item", 0))
    failure = ended(trap, stopped_itself())
    assert (failure.kind, failure.ending, failure.place, failure.reproduced) == (None, E.ABORTS, ("src/row.c", 2), True)
    for other in (stopped_itself(3), stopped_itself(tool="exit"), Run("ok")):
        assert not ended(trap, other).reproduced


def test_running_out_of_memory_under_the_test_limit_is_not_a_reproduction() -> None:
    thrown, wrong = Run("threw", "St9bad_alloc"), Run("ok", values=[("i", 0)])
    for run, native in ((thrown, thrown), (wrong, wrong), (ABORTED, stopped_itself())):
        assert ended(run, native).reproduced
        failure = ended(run, native, refused=True)
        assert not failure.reproduced and "Memory ran out" in failure.observation
    # A missing check of the result is a fault of the code, whatever the limit was.
    crash = report("SEGV on unknown address 0x000000000000", access="read")
    null = Run("ub", kind="nullDeref", site=("row.item", 0))
    missed = examine(null, null, crash, Case(0, frozenset(), frozenset(), lambda site: ("/target/src/row.c", 2)),
                     (K.NULL_DEREFERENCE,), refused=True)
    assert (missed.kind, missed.reproduced) == (K.NULL_DEREFERENCE, True)


# -- the search


def test_an_allowed_input_that_fails_as_claimed_is_reported_with_its_evidence(tmp_path: Path) -> None:
    result = search(question(tmp_path), FEW)
    example = result.counterexample
    assert result.as_claimed and example is not None and example.native is not None and example.site is not None
    assert (example.satisfies_preconditions, example.model_error) == (True, K.OUT_OF_BOUNDS_READ)
    assert (example.site.path, example.site.start_line, example.site.function) == (UNIT, 2, "item")
    digests = {C._digest(file) for file in result.files}
    assert {example.log_sha256, example.native.binary_sha256, example.native.log_sha256} <= digests


def test_a_failure_the_native_code_does_not_show_is_not_as_claimed(tmp_path: Path) -> None:
    result = search(question(tmp_path, native=lambda *_: Run("ok", values=[("i", 0)])), FEW)
    assert result.counterexample is not None and result.counterexample.native is not None
    assert (result.as_claimed, result.counterexample.native.reproduced) == (False, False)
    assert result.disagreements


@pytest.mark.parametrize(("shared", "shown"), (
    ((), False), ((FailureClass.OUT_OF_BOUNDS,), False), ((FailureClass.OUT_OF_BOUNDS, FailureClass.WRONG_VALUE), True)),
    ids=("no answer", "only a fault", "a wrong result"))
def test_a_wrong_result_is_as_claimed_only_if_both_agents_read_one(
        tmp_path: Path, shared: tuple[FailureClass, ...], shown: bool) -> None:
    asked = question(tmp_path, lean=lambda *_: (True, False, "ok i 0"), native=lambda *_: Run("ok", values=[("i", 0)]))
    result = search(replace(
        asked, claim=replace(asked.claim, cwe="CWE-20", hint=None), shared=frozenset(shared), proposition=replace(
            asked.proposition, property=Property(PropertyTemplate.POSTCONDITION, ensures="result.toInt > 0"))), FEW)
    assert result.counterexample is not None and result.counterexample.native is not None
    assert (result.counterexample.native.reproduced, result.as_claimed) == (True, shown)


def test_a_read_no_build_can_check_is_not_counted_as_a_disagreement(tmp_path: Path) -> None:
    def undefined(far: bool, room: int, n: int) -> tuple[bool, bool, str]:
        allowed, holds, outcome = careful(far, room, n)
        return allowed, holds and n > 0, outcome if n else "ub uninitRead {tag} {site}"

    seen = []
    for name, memory in (("checked", Run("ok")), ("unchecked", Run("harness", "the build failed"))):

        def quiet(symbol: str, room: int, n: int, memory: Run = memory) -> Run:
            return replace(native(symbol, room, n), memory=memory)

        result = search(question(tmp_path / name, lean=undefined, native=quiet), FEW)
        assert result.failing and not result.as_claimed
        seen.append(bool(result.disagreements))
    assert seen == [True, False]


def stopped(*_: object) -> Run:
    raise RuntimeError("the native address build answered 3 of 60 cases.")


def test_a_native_build_that_stops_early_gives_only_a_reason(tmp_path: Path) -> None:
    result = search(question(tmp_path, native=stopped), FEW)
    assert "answered 3 of 60" in result.reason
    assert (result.counterexample, result.as_claimed, result.satisfiability) == (None, False, None)


@pytest.mark.parametrize("change", ({"kind": K.OUT_OF_BOUNDS_WRITE}, {"line": 7}), ids=("kind", "place"))
def test_another_real_failure_is_recorded_but_not_as_claimed(tmp_path: Path, change: dict[str, Any]) -> None:
    result = search(question(tmp_path, **change), FEW)
    example = result.counterexample
    assert example is not None and example.native is not None and example.native.reproduced
    assert (result.as_claimed, example.model_error) == (False, K.OUT_OF_BOUNDS_READ)


def test_a_failure_that_needs_another_open_result_is_found_and_native_code_decides(tmp_path: Path) -> None:
    def fine(far: bool, room: int, n: int) -> tuple[bool, bool, str]:
        return lean(far, room, n)[0], True, "ok i 0"

    for name, code, reproduced in (("shown", native, True), ("not shown", lambda *_: Run("ok", values=[("i", 0)]), False)):
        result = search(question(tmp_path / name, lean=fine, another_pick=lean, native=code), FEW)
        example = result.counterexample
        assert example is not None and example.native is not None
        assert (result.as_claimed, example.native.reproduced) == (reproduced, reproduced)
        assert "Mem.pick returns 255" in next(v.value for v in example.inputs if v.name == "open results")
        # Each input counts once. What the native code does with it is one of the possible results.
        assert result.cases <= FEW.cases and not result.disagreements and not result.unmatched


def test_the_inputs_say_what_the_variables_held(tmp_path: Path) -> None:
    example = search(question(tmp_path, ir=SKIP), FEW).counterexample
    assert example is not None
    given = {v.name: v.value for v in example.inputs}
    held = re.search(r" g:skip 4 4 (\w{8}) ", given["case"])
    assert held is not None and given["variables"] == f"skip = bytes {bytes.fromhex(held[1]).hex(' ')}"


#: Variables that ``item`` does not use. ``limit`` belongs to its file, and ``large`` is too large for a case.
AROUND = """@limit = internal global i32 0, align 4, !dbg !80
@large = dso_local global [9000 x i8] zeroinitializer, align 16

define"""
DESCRIBED = """
!80 = !DIGlobalVariableExpression(var: !81, expr: !DIExpression())
!81 = distinct !DIGlobalVariable(name: "%s", scope: !0, file: !1, line: 3, type: !%d, isLocal: %s, isDefinition: true)
"""
#: A second file with variables that the first one never mentions: ``char text[8];``, about which it says no more,
#: and ``state``, which is ``unsigned count; bool on; mode kind; state *next;``.
AWAY = IR.partition("define")[0] + """@text = dso_local global [8 x i8] zeroinitializer, align 1
@state = dso_local global { i32, i8, i32, ptr } zeroinitializer, align 8, !dbg !80

!llvm.dbg.cu""" + IR.partition("!llvm.dbg.cu")[2] + DESCRIBED % ("state", 60, "false") + """
!60 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "state", file: !1, line: 9, size: 192, elements: !61)
!61 = !{!62, !63, !64, !65}
!62 = !DIDerivedType(tag: DW_TAG_member, name: "count", scope: !60, file: !1, line: 9, baseType: !17, size: 32)
!63 = !DIDerivedType(tag: DW_TAG_member, name: "on", scope: !60, file: !1, line: 9, baseType: !66, size: 8, offset: 32)
!64 = !DIDerivedType(tag: DW_TAG_member, name: "kind", scope: !60, file: !1, line: 9, baseType: !67, size: 32, offset: 64)
!65 = !DIDerivedType(tag: DW_TAG_member, name: "next", scope: !60, file: !1, line: 9, baseType: !71, size: 64, offset: 128)
!66 = !DIBasicType(name: "bool", size: 8, encoding: DW_ATE_boolean)
!67 = distinct !DICompositeType(tag: DW_TAG_enumeration_type, name: "mode", file: !1, line: 8, baseType: !17, size: 32, elements: !68)
!68 = !{!69, !70}
!69 = !DIEnumerator(name: "plain", value: 3)
!70 = !DIEnumerator(name: "packed", value: 9)
!71 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !60, size: 64)
"""
STATE = ModelVariable("state", "state", "struct state", 24, False)
LIMIT = ModelVariable(f"limit@{UNIT}", "limit", "unsigned int", 4, False)
TEXT = ModelVariable("text", "text", "char[8]", 8, False)
LARGE = ModelVariable("large", "large", "char[9000]", 9000, False)


def naming(tmp_path: Path, *needs: str, ir: str = IR, confirms: str = "", away: str = AWAY, **settings: Any) -> Question:
    """``item(row, n)`` with a statement that can name variables which its model does not use.

    ``confirms`` is a condition that only a confirmation has to keep."""
    scene = Scene.of(*needs, *filter(None, (confirms,)), parameters=(("row", "row", "Ptr"), ("n", "n", "BitVec 32")),
                     result="BitVec 8")
    row = scene.contract.functions[0]
    contract = replace(scene.contract, functions=(replace(row, preconditions=tuple(
        replace(p, confirms_only=p.lean_expr == confirms) for p in row.preconditions)), *scene.contract.functions[1:]))
    scene = replace(scene, contract=contract, manifest=replace(
        scene.manifest, named_variables=(LIMIT, LARGE, STATE, TEXT), contract=contract.ref))
    asked = question(tmp_path, ir=ir.replace("define", AROUND, 1) + DESCRIBED % ("limit", 17, "true"), **settings)
    asked.comparer.library.project.add_unit("src/text.c", away)
    return replace(asked, proposition=replace(asked.proposition, statement=scene.statement(NO_UB)))


def test_a_variable_that_only_the_statement_names_is_in_every_input(tmp_path: Path) -> None:
    asked = naming(tmp_path, f"u32(variable({LIMIT.name})) = 4242", "in_variable(row, variable(text)) /\\ readable(row, n.toNat)")
    rows = C.beside(asked.comparer, asked.start)
    assert {name: (row.unit, row.symbol) for name, row in rows.items()} == {
        LIMIT.name: (UNIT, "limit"), "text": ("src/text.c", "text")}
    plan = C.planned(asked.comparer, asked.start, 200, 1)
    held = [{b.kind: b.data for b in case.buffers if b.kind.startswith("g:")} for case in plan.cases]
    assert all({name: len(data) for name, data in row.items()} == {f"g:{LIMIT.name}": 4, "g:text": 8} for row in held)

    def meets(case: Input, row: dict[str, list[int | None]]) -> bool:
        (kind, to, at), (_, n, _) = case.args
        return row[f"g:{LIMIT.name}"] == [0x92, 0x10, 0, 0] and kind == "p" and case.buffers[to].kind == "g:text" and at + n <= 8
    assert sum(map(meets, plan.cases, held)) > 60

    # The native build gets both from the files that define them, and Lean starts with the same contents.
    assert asked.comparer.variables([plan]) == rows and asked.comparer.linked_units(UNIT, [plan]) == ["src/text.c"]
    result = search(asked, FEW)
    assert result.counterexample is not None
    assert {"limit", "text"} <= set(re.findall(r"(\w+)(?:@\S+)? = bytes", next(
        v.value for v in result.counterexample.inputs if v.name == "variables")))
    driver = (asked.comparer.build.folder / "CounterexampleDriver.lean").read_text()
    assert all(f'"{name}"' in line for name, line in zip(
        sorted(rows), re.findall(r".*: List Storage\)\.map Storage\.zeroed", driver), strict=False))


def test_the_types_of_another_file_say_what_its_variable_can_hold(tmp_path: Path) -> None:
    def held(name: str, *needs: str) -> list[tuple[int, int, int, bool]]:
        """The number, the truth value and the mode in each changed input, and whether it has a pointer."""
        asked = naming(tmp_path / name, *needs)
        states = [next(b for b in case.buffers if b.kind == "g:state")
                  for case in C.planned(asked.comparer, asked.start, 200, 1).cases[1::2]]
        return [(int.from_bytes(bytes(b.data[:4]), "little"), b.data[4], b.data[8], 16 in b.links) for b in states]

    met = held("met", "u32(variable(state)) = 4242", "u8(variable(state) + 4) = 1", "u32(variable(state) + 8) = 9",
               "ptr(variable(state) + 16) = null")
    assert met.count((4242, 1, 9, False)) > 60
    # No program has such a truth value or mode. Where the pointer leads is not known here.
    never = held("never", "u8(variable(state) + 4) = 77 \\/ u32(variable(state) + 8) = 5 \\/ ptr(variable(state) + 16) = row")
    assert len(never) == 100 and not any(on == 77 or kind == 5 for _, on, kind, _ in never)


def test_a_variable_that_only_a_confirmation_needs_is_in_every_input(tmp_path: Path) -> None:
    asked = naming(tmp_path, "readable(row, 1)", confirms="in_variable(row, variable(text))")
    assert set(C.beside(asked.comparer, asked.start)) == {"text"}


#: The type of ``text``, for either file.
CHARS = DESCRIBED.replace("!80", "!90").replace("!81", "!91") % ("text", 92, "false") + """
!92 = !DICompositeType(tag: DW_TAG_array_type, baseType: !93, size: 64, elements: !94)
!93 = !DIBasicType(name: "char", size: 8, encoding: DW_ATE_signed_char)
!94 = !{!95}
!95 = !DISubrange(count: 8)
"""


@pytest.mark.parametrize("own", (True, False), ids=("own file", "other file"))
def test_what_a_pointer_into_an_array_variable_finds_there_can_change(tmp_path: Path, own: bool) -> None:
    line = "@text = dso_local global [8 x i8] zeroinitializer, align 1"
    typed = f"{line}, !dbg !90"
    here = {"ir": IR.replace("define", f"{typed}\n\ndefine", 1) + CHARS, "away": AWAY.replace(line, "")}
    there = {"away": AWAY.replace(line, typed) + CHARS}
    asked = naming(tmp_path, "in_variable(row, variable(text)) /\\ readable(row, n.toNat)", "u8(row) = 77",
                   **(here if own else there))

    def meets(case: Input) -> bool:
        (kind, to, at), (_, n, _) = case.args
        return kind == "p" and case.buffers[to].kind == "g:text" and at + n <= 8 and case.buffers[to].data[at:at + 1] == [77]
    assert sum(map(meets, C.planned(asked.comparer, asked.start, 200, 1).cases)) > 40


@pytest.mark.parametrize("need", ("readable(row, 4)", "not_in_variable(row) \\/ in_variable(row, variable(text))",
                                  "readable(variable(large), 9000)"), ids=("none", "only allowed", "too large"))
def test_other_variables_are_not_in_the_inputs(tmp_path: Path, need: str) -> None:
    asked = naming(tmp_path, need)
    assert C.beside(asked.comparer, asked.start) == {}
    assert not any(b.kind.startswith("g:") for case in C.planned(asked.comparer, asked.start, 40, 1).cases
                   for b in case.buffers)


def test_a_description_that_names_such_a_variable_is_checked(tmp_path: Path) -> None:
    named = Outside.read("external:peer", Signature.of("peer", "i32 (ptr, i32)"), (),
                         f"returns; requires u32(variable({LIMIT.name})) = 4242", (LIMIT,))
    asked = naming(tmp_path, f"u32(variable({LIMIT.name})) = 4242", ir=PEER, peer=(named,))
    comparer, rows = asked.comparer, C.beside(asked.comparer, asked.start)
    assert (set(C.call_checks(comparer, asked.key, rows)), set(C.call_checks(comparer, asked.key, {}))) == ({0}, set())
    unnamed = comparer.plan(asked.key, 20, 1, 1, answers=True)
    checked = [plan.result.described["external:peer"].not_run for plan in (C.planned(comparer, asked.start, 20, 1), unnamed)]
    assert checked == ["", f"it names {LIMIT.name}, which the model of the function does not use"]


@pytest.mark.parametrize("model", ("returns", "fails"))
def test_an_input_without_the_variable_in_the_native_build_says_nothing(tmp_path: Path, model: str) -> None:
    """An answer from the native code would then come from other contents than the model had."""
    lacks = "a variable of the case has no address in the native build"
    asked = naming(tmp_path, f"readable(variable({LIMIT.name}), 4)", native=lambda *_: Run("harness", lacks),
                   lean=(lambda *_: (True, True, "ok i 0")) if model == "returns" else lean)
    found = search(asked, FEW)
    assert found.allowed and (found.compared, set(found.not_compared)) == (0, {lacks})
    assert not found.disagreements and not found.unmatched and not found.differences and not found.as_claimed
    assert found.counterexample is None or not found.counterexample.native or not found.counterexample.native.reproduced
    assert (found.failing > 0) == (model == "fails")


def test_a_call_through_a_pointer_runs_the_form_of_the_model_that_knows_where_it_leads(tmp_path: Path) -> None:
    asked = question(tmp_path, ir=CARRIES)
    example = search(asked, FEW).counterexample
    assert example is not None
    library, build = asked.comparer.library, asked.comparer.build
    entry, driver = library.entry(asked.key), (build.folder / "CounterexampleDriver.lean").read_text()
    assert entry.needs_ext and entry.name != library.module(asked.key).name
    assert f"\nimport {entry.name}\n" in driver and entry.name in build.texts
    # Functions outside the model answer as the case says.
    assert re.search(r"\.Holds ext \d+ mem x0", driver) and re.search(r"\.outcome ext \d+ mem x0", driver)
    assert re.search(r"Counterexample\.main ask constants \d+ true described args", driver)
    assert re.search(r"\.Allowed mem x0", driver)

    assert "| [.ptr x0, .int _ x1, .ptr x2, .fp 64 x3, .held x4] =>" in driver
    assert "x2 x3 (Held.ofBytes 8 [(0, 1), (4, 4)] x4))" in driver
    given = {row.name: row.value for row in example.inputs}
    assert given["then"] in ("function hook", "null")
    assert re.fullmatch(r"bytes (?:0[01]|\?\?) \?\? \?\? \?\?(?: (?:\w\w|\?\?)){4}", given["mark"])
    assert re.fullmatch(r"0x[0-9a-f]+, the bits of a 64-bit floating-point number", given["scale"])


@pytest.mark.parametrize(("native_bytes", "same"), (("01be00be05000000", True), ("0100000006000000", False)),
                         ids=("unused", "used"))
def test_only_the_used_bytes_of_a_returned_structure_count(tmp_path: Path, native_bytes: str, same: bool) -> None:
    result = search(question(tmp_path, ir=MARKED, lean=lambda *_: (True, True, "ok h 01??????05000000"),
                             native=lambda *_: Run("ok", values=[("h", native_bytes)])), FEW)
    assert not result.reason
    assert bool(result.disagreements) != same
    assert ".held r.bytes.toList" in (tmp_path / "lean/CounterexampleDriver.lean").read_text()


@pytest.mark.parametrize(("memory", "shown", "why"), (
    (Run("ok", values=[("h", "01??????????????")]), True, "The memory build shows that the bytes 4, 5, 6, 7 of the result were never set."),
    (Run("ok", values=[("h", "01??????00000000")]), False, "result byte 4 was never set in the model, but it was in native"),
    (Run("harness", "no result line"), False, "Not reproduced"),
    (None, False, "only the memory build can show that the bytes 4, 5, 6, 7 of the result were never set")),
    ids=("never set", "set", "failed", "not run"))
def test_only_the_memory_build_shows_that_a_returned_member_was_never_set(
        tmp_path: Path, memory: Run | None, shown: bool, why: str) -> None:
    """The other build prints whatever is there, which here is even what the input was filled with."""
    asked = question(tmp_path, kind=K.UNINITIALIZED_READ, ir=MARKED, lean=lambda *_: (True, False, "ok h 01??????????????"),
                     native=lambda *_: Run("ok", values=[("h", "01be00be00000000")], memory=memory))
    said = Property(PropertyTemplate.POSTCONDITION, ensures="is_set(result)")
    result = search(replace(asked, proposition=replace(asked.proposition, property=said)), FEW)
    example = result.counterexample
    assert example is not None and example.native is not None and example.model_error is None
    assert (result.as_claimed, example.native.reproduced) == (shown, shown) and why in example.native.observation
    evidence = tmp_path.rglob("memory.out" if shown else "address.out")
    assert example.native.log_sha256 in {C._digest(file) for file in evidence}


def test_pointers_out_of_the_case_are_named_and_never_moved() -> None:
    table = Buffer("m", 8, [0] * 8, {0: ("g:_ZTV5shape", 16)})
    assert C._contents(table).endswith(", from byte 0 the address of byte 16 of constant _ZTV5shape")
    case = Input([table], [("p", "f:hook", 0), ("p", 0, 0), ("h", "01??", 0)])
    for n in range(20):
        new = C.with_object(case, C.random.Random(n))
        assert new.args[:3] == case.args and new.buffers[0].links == table.links
        kept = C.fitted(case, [[3, 9]], None, (), C.random.Random(n))  # type: ignore[arg-type]
        assert (kept.args[0], kept.args[2]) == (case.args[0], case.args[2])


def test_a_wrong_model_shows_when_native_code_matches_none_of_the_tried_open_results(tmp_path: Path) -> None:
    def returns(value: int) -> Lean:
        return lambda far, room, n: (lean(far, room, n)[0], True, f"ok i {value}")

    def without_answer(far: bool, room: int, n: int) -> tuple[bool, bool, str]:
        return lean(far, room, n)[0], False, "stuck {tag} {site} no model"

    found = {}
    for name, other in (("wrong", returns(2)), ("right", returns(0)), ("unanswered", without_answer)):
        found[name] = search(question(tmp_path / name, lean=returns(1), another_pick=other,
                                      native=lambda *_: Run("ok", values=[("i", 0)])), FEW)
        assert not found[name].failing and not found[name].disagreements
    assert len(found["wrong"].unmatched) == found["wrong"].allowed
    assert "native matches none of 2 tried runs" in found["wrong"].unmatched[0]
    assert not found["right"].unmatched and not found["unanswered"].unmatched
    assert [row.kind for row in found["wrong"].differences][:1] == [DisagreementKind.NO_MATCHING_RUN]
    assert not found["right"].differences and found["right"].compared == found["right"].allowed
    assert not found["unanswered"].compared
    assert not found["unanswered"].not_compared, "these inputs are already counted as unanswered"


def test_inputs_that_could_not_be_compared_are_counted_with_their_cause(tmp_path: Path) -> None:
    found = search(question(tmp_path, lean=lambda *_: (True, True, "ok i 0"), native=lambda *_: Run(
        "report", report={"tool": "broken", "kind": "", "summary": "", "frames": []})), FEW)
    assert found.compared == 0 and sum(found.not_compared.values()) == found.allowed
    assert not found.differences and not found.disagreements


def test_a_wrong_answer_of_the_model_is_kept_with_its_input(tmp_path: Path) -> None:
    found = search(question(tmp_path, lean=lambda *_: (True, True, "ok i 0"),
                            native=lambda *_: Run("ok", values=[("i", 7)])), FEW)
    assert len(found.disagreements) == found.compared == found.allowed
    assert 0 < len(found.differences) <= C.KEPT_DIFFERENCES
    for row in found.differences:
        assert (row.kind, row.function_id) == (DisagreementKind.DIFFERS, "item") and row.line and row.log_sha256


@pytest.mark.parametrize("allowed, holds, counts", ((True, True, False), (False, False, False), (True, False, True)),
                         ids=("then true", "then not allowed", "still false"))
def test_a_statement_that_only_lacks_the_value_of_an_unset_byte_shows_no_failure(
        tmp_path: Path, allowed: bool, holds: bool, counts: bool) -> None:
    result = search(question(tmp_path, lean=lambda *_: (True, False, "ok i 0"), filled=lambda *_: (allowed, holds, "ok i 0"),
                             native=lambda *_: Run("ok", values=[("i", 0)])), FEW)
    assert bool(result.failing) is (result.counterexample is not None) is counts
    # The statement is false all the same, so whoever asks learns that no proof exists.
    assert ("bytes that the input leaves unset. Input: row = " in result.unset) is not counts


def test_an_input_outside_the_assumptions_is_never_a_confirmation(tmp_path: Path) -> None:
    result = search(question(tmp_path, lean=careful), FEW)
    example = result.counterexample
    assert example is not None and not result.as_claimed
    assert (example.satisfies_preconditions, example.native, result.failing) == (False, None, 0)


@pytest.mark.parametrize("limited, least, kept", (("", 9, None), ("item", 3, True), ("item", 10**10, False)),
                         ids=("no limits", "kept", "broken"))
def test_an_input_within_the_limits_is_preferred(tmp_path: Path, limited: str, least: int, kept: bool | None) -> None:
    result = search(question(tmp_path, limited=limited, within=lambda n: n >= least), FEW)
    example = result.counterexample
    assert result.as_claimed and example is not None and example.satisfies_limits is kept
    assert kept is not True or int(next(v.value for v in example.inputs if v.name == "n"), 16) >= least


@pytest.mark.parametrize("started, notes", ((False, 0), (True, 1)), ids=("the function", "an entry"))
@pytest.mark.parametrize("least, ordered", ((3, True), (10**10, False)), ids=("some", "none"))
def test_an_input_with_a_map_that_a_program_can_build_is_preferred(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, started: bool, notes: int, least: int, ordered: bool) -> None:
    monkeypatch.setattr(C, "ascending", lambda input_: input_.case.args[1][1] >= least)
    result = search(question(tmp_path, entry=started), FEW)
    example = result.counterexample
    assert result.as_claimed and example is not None and example.native is not None
    assert example.native.map_keys_ascending is ordered
    assert sum("no program is known to have" in note for note in result.entry_notes) == (0 if ordered else notes)
    assert not ordered or int(next(v.value for v in example.inputs if v.name == "n"), 16) >= least


@pytest.mark.parametrize("started, notes", ((False, 0), (True, 1)), ids=("the function", "an entry"))
@pytest.mark.parametrize("least, known", ((3, True), (10**10, False)), ids=("some", "none"))
def test_an_input_with_library_objects_that_a_program_can_have_is_preferred(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, started: bool, notes: int, least: int, known: bool) -> None:
    wrong = ("rows: std::list<int>",)
    monkeypatch.setattr(C, "unproven", lambda case, *_: () if case.args[1][1] >= least else wrong)
    result = search(question(tmp_path, entry=started), FEW)
    example = result.counterexample
    assert result.as_claimed and example is not None and example.native is not None
    assert example.native.unproven_state == (() if known else wrong)
    assert sum("no program is known to have" in note for note in result.entry_notes) == (0 if known else notes)
    assert not known or int(next(v.value for v in example.inputs if v.name == "n"), 16) >= least


def test_finding_nothing_gives_no_evidence(tmp_path: Path) -> None:
    result = search(question(tmp_path, lean=lambda *_: (True, True, "ok i 0"), native=lambda *_: Run("ok")), FEW)
    assert (result.counterexample, result.as_claimed, result.failing) == (None, False, 0)
    assert result.assumptions is Assumptions.SATISFIED


def test_the_statement_decides_whether_an_exception_breaks_it(tmp_path: Path) -> None:
    def ended(name: str, holds: bool) -> SearchResult:
        return search(question(tmp_path / name, lean=lambda *_: (True, holds, "threw St13runtime_error")), FEW)

    broken = ended("broken", False)
    assert broken.failing and broken.counterexample is not None
    assert (broken.counterexample.model_error, broken.as_claimed) == (None, False)
    assert ended("accepted", True).failing == 0


def ending(kind: K | E, how: str, native: Run, tmp: Path, *, least: int = 0, **settings: Any) -> SearchResult:
    """A search when ``item`` ends like this from ``n = least`` on."""
    def ends(far: bool, room: int, n: int) -> tuple[bool, bool, str]:
        return (True, False, how) if n >= least else (True, True, "ok i 0")

    return search(question(tmp, kind=kind, lean=ends, native=lambda *_: native, **settings), FEW)


def test_a_claimed_abort_is_confirmed_at_its_line(tmp_path: Path) -> None:
    ir = IR.replace("!llvm.dbg.cu", "declare void @die() #0\n\nattributes #0 = { noreturn }\n\n!llvm.dbg.cu", 1)
    result = ending(E.ABORTS, "aborted abort", stopped_itself(above=DIE), tmp_path, ir=ir)
    example = result.counterexample
    assert result.as_claimed and example is not None and example.site is not None and example.native is not None
    assert (example.model_error, example.ending, example.site.start_line, example.site.function) == (None, E.ABORTS, 2, "item")
    assert example.native.reproduced and "also stopped" in example.native.observation


@pytest.mark.parametrize(("kind", "how", "native", "line"), (
    (E.ABORTS, "aborted abort", stopped_itself(), 6),
    (E.ABORTS, "aborted exit", stopped_itself(tool="exit"), 2),
    (E.ABORTS, "! aborted abort", stopped_itself(), 2),
    (E.ABORTS, "threw St13runtime_error", Run("threw", "St13runtime_error"), 2),
    (E.THROWS, "aborted abort", stopped_itself(), 2),
    (K.OUT_OF_BOUNDS_READ, "aborted abort", stopped_itself(), 2),
), ids=("line", "exit", "memory", "exception", "abort", "fault"))
def test_another_ending_than_the_claimed_one_confirms_nothing(tmp_path: Path, kind: K | E, how: str, native: Run,
                                                              line: int) -> None:
    result = ending(kind, how, native, tmp_path, line=line)
    assert result.failing and not result.as_claimed
    assert not result.disagreements


def test_an_exception_is_known_by_the_function_that_let_it_out(tmp_path: Path) -> None:
    def thrown(role: FunctionRole) -> SearchResult:
        return ending(E.THROWS, "threw St13runtime_error", Run("threw", "St13runtime_error"), tmp_path / role, role=role,
                      entry=role is FunctionRole.INTERNAL)

    direct, inner = thrown(FunctionRole.ENTRY), thrown(FunctionRole.INTERNAL)
    for result, level in ((direct, ReproductionLevel.COMPONENT_ENTRY), (inner, ReproductionLevel.FUNCTION_HARNESS)):
        example = result.counterexample
        assert result.as_claimed and example is not None and example.site is not None and example.native is not None
        assert (example.ending, example.native.level) == (E.THROWS, level)
        assert (example.site.start_line, example.site.end_line, example.site.function) == (1, 3, "item")
    assert not direct.entry_notes and "does not say where an exception was thrown" in inner.entry_notes[0]


@pytest.mark.parametrize("outcome", ("fuel", "stuck - 0 unknown call"), ids=("fuel", "stuck"))
def test_a_run_without_an_answer_breaks_nothing(tmp_path: Path, outcome: str) -> None:
    result = search(question(tmp_path, lean=lambda *_: (True, False, outcome)), FEW)
    assert (result.counterexample, result.failing) == (None, 0)
    assert result.assumptions is Assumptions.SITUATION_NOT_REACHED


def test_assumptions_are_contradictory_only_when_lean_proves_it(tmp_path: Path) -> None:
    def never(*_: object) -> tuple[bool, bool, str]:
        return False, True, "ok i 0"

    proved = search(question(tmp_path / "a", lean=never), FEW)
    unknown = search(question(tmp_path / "b", lean=never, rejected={"CounterexampleAssumptions": "error"}), FEW)
    assert (proved.assumptions, unknown.assumptions) == (Assumptions.CONTRADICTORY, Assumptions.NOT_FOUND)
    for result in (proved, unknown):
        assert result.satisfiability is not None and not result.satisfiability.satisfiable


def test_assumptions_count_as_satisfied_only_when_every_situation_happens(tmp_path: Path) -> None:
    missed = search(question(tmp_path / "a", occurs="10"), FEW)
    assert missed.assumptions is Assumptions.SITUATION_NOT_REACHED
    assert missed.satisfiability is not None
    assert (missed.satisfiability.satisfiable, missed.satisfiability.exercised) == (True, False)
    assert set(missed.exercised) == {"normal return", "situation 0"}
    reached = search(question(tmp_path / "b", occurs="11"), FEW)
    assert reached.satisfiability is not None and reached.satisfiability.exercised
    assert set(reached.exercised) == {"normal return", "situation 0", "situation 1"}
    assert all([v.name for v in values] == ["row", "n", "case"] for values in reached.exercised.values())


def test_the_statement_file_reaches_lean_unchanged(tmp_path: Path) -> None:
    asked = question(tmp_path)
    search(asked, FEW)
    assert asked.comparer.build.texts["Determination.T"] == STATEMENT.source


def test_the_modules_that_a_statement_imports_reach_lean_too(tmp_path: Path) -> None:
    asked = question(tmp_path)
    rendered = Scene.of("readable(p, 4)").statement(NO_UB)
    assert rendered.modules
    start = SimpleNamespace(key=(UNIT, "item"), space="Determination.T", statement=rendered)
    with pytest.raises(C.NotRun, match="no answer"):
        C.evaluate(asked.comparer, start, {})
    texts = asked.comparer.build.texts
    assert {row.name: texts[row.name] for row in rendered.modules} == {row.name: row.source for row in rendered.modules}


def test_a_statement_that_lean_rejects_gives_only_a_reason(tmp_path: Path) -> None:
    result = search(question(tmp_path, rejected={"Determination.T": "unknown identifier"}), FEW)
    assert result.reason == "rejected by Lean: Determination.T: unknown identifier"
    assert (result.counterexample, result.satisfiability) == (None, None)


# -- where the native call starts


def level(question: Question) -> tuple[ReproductionLevel, tuple[str, ...]]:
    result = search(question, FEW)
    assert result.as_claimed and result.counterexample is not None and result.counterexample.native is not None
    return result.counterexample.native.level, result.entry_notes


def test_a_direct_call_is_at_entry_level_only_for_an_entry_function(tmp_path: Path) -> None:
    assert level(question(tmp_path / "a", role=FunctionRole.ENTRY)) == (ReproductionLevel.COMPONENT_ENTRY, ())
    assert level(question(tmp_path / "b")) == (ReproductionLevel.FUNCTION_HARNESS, ("no entry function was given",))


def test_a_call_to_another_compiled_version_is_not_at_entry_level(tmp_path: Path) -> None:
    asked = question(tmp_path, role=FunctionRole.ENTRY)

    def picking(unit: str) -> Question:
        first, *rest = asked.contract.functions
        return replace(asked, contract=replace(asked.contract, functions=(replace(first, unit=unit), *rest)))

    assert picking(UNIT).level(asked.start) is ReproductionLevel.COMPONENT_ENTRY
    assert picking("src/other.c").level(asked.start) is ReproductionLevel.FUNCTION_HARNESS


def test_the_state_the_run_puts_in_place_is_recorded(tmp_path: Path) -> None:
    asked = question(tmp_path, role=FunctionRole.ENTRY)
    base = Target().assumption
    kinds = {"state": AssumptionKind.DATA_INVARIANT, "config": AssumptionKind.ENVIRONMENT,
             "length": AssumptionKind.CALLER_OBLIGATION, "elsewhere": AssumptionKind.ENVIRONMENT}
    first, *rest = asked.contract.functions
    needs = (Precondition("inputs", "The inputs are valid.", None, ("config", "length", "state")),)
    contract = replace(asked.contract, functions=(replace(first, preconditions=needs), *rest),
                       assumptions=tuple(replace(base, assumption_id=name, kind=kind) for name, kind in kinds.items()))
    result = search(replace(asked, contract=contract), FEW)
    assert result.counterexample is not None and result.counterexample.native is not None
    assert result.counterexample.native.setup == ("config", "state")


def test_a_failure_of_an_internal_function_is_replayed_from_an_entry(tmp_path: Path) -> None:
    result = search(question(tmp_path, entry=True), FEW)
    example = result.counterexample
    assert example is not None and example.native is not None
    assert (example.native.level, example.native.started_at, example.native.reproduced) == (
        ReproductionLevel.COMPONENT_ENTRY, "last_item", True)
    assert "Called from last_item with row = " in example.native.observation
    assert {example.log_sha256, example.native.log_sha256} <= {C._digest(file) for file in result.files}


def test_an_entry_that_does_not_fail_leaves_the_function_level_result(tmp_path: Path) -> None:
    def shielded(symbol: str, room: int, n: int) -> Run:
        return Run("ok") if symbol == "last_item" else native(symbol, room, n)

    found, notes = level(question(tmp_path, entry=True, native=shielded))
    assert found is ReproductionLevel.FUNCTION_HARNESS
    assert len(notes) == 1 and notes[0].startswith("last_item: none of ")


@pytest.mark.parametrize("limited, least, kept", (("item", 10**10, None), ("last_item", 3, True), ("last_item", 10**10, False)),
                         ids=("only the function", "kept", "broken"))
def test_the_limits_are_those_of_the_function_the_run_started_in(tmp_path: Path, limited: str, least: int,
                                                                kept: bool | None) -> None:
    result = search(question(tmp_path, entry=True, limited=limited, within=lambda n: n >= least), FEW)
    example = result.counterexample
    assert example is not None and example.native is not None and example.native.started_at == "last_item"
    assert example.satisfies_limits is kept
    assert [note.partition(" break ")[0] for note in result.entry_notes] == (
        ["last_item: only inputs that"] if kept is False else [])


# -- a statement about several compiled versions


def second_fails(symbol: str, room: int, n: int) -> Run:
    return OVERREAD if symbol == "other" else Run("ok", values=[("i", 0)])


def test_a_failure_in_another_compiled_version_names_that_version(tmp_path: Path) -> None:
    result = search(question(tmp_path, lean=careful, native=second_fails, other=FAR), FEW)
    example = result.counterexample
    assert result.as_claimed and example is not None and example.native is not None
    assert (example.version, example.native.started_at, example.satisfies_preconditions) == ("other_item", "other_item", True)
    assert result.versions["other_item"].counterexample == example
    assert result.satisfiability is not None and result.satisfiability.exercised
    assert {example.log_sha256, example.native.log_sha256} <= {C._digest(file) for file in result.files}


def test_each_compiled_version_is_run_with_its_own_definitions_and_model(tmp_path: Path) -> None:
    asked = question(tmp_path, lean=careful, other=IR)
    drivers = []
    for one in asked.versions:
        search(replace(asked, comparer=one.comparer), FEW)
        C.evaluate(one.comparer, one.start, {"0": one.comparer.plan(one.key, 1, 1, 1).cases[0]})
        drivers.append((one.comparer.build.folder / "CounterexampleDriver.lean").read_text())
    texts, names = asked.comparer.build.texts, [one.comparer.library.module(one.key).name for one in asked.versions]
    assert len(set(names)) == 2 and set(names) <= set(texts)
    for n, (text, name) in enumerate(zip(drivers, names, strict=True)):
        assert set(re.findall(r"Determination\.T\.(\w+)\.", text)) == {f"Version{n}"}
        assert re.findall(r"^import (Model\S+)", text, re.M) == [name]


def test_the_version_that_can_confirm_the_finding_is_preferred(tmp_path: Path) -> None:
    second = search(question(tmp_path / "a", other=IR, other_role=FunctionRole.ENTRY), FEW).counterexample
    assert second is not None and second.native is not None
    assert (second.version, second.native.level) == ("other_item", ReproductionLevel.COMPONENT_ENTRY)
    first = search(question(tmp_path / "b", role=FunctionRole.ENTRY, other=IR), FEW)
    assert first.counterexample is not None and (first.counterexample.version, first.versions) == (None, {})


@pytest.mark.parametrize("sound", (True, False), ids=("nothing fails", "the first one fails"))
def test_a_version_that_cannot_be_run_is_named_unless_the_failure_was_found(tmp_path: Path, sound: bool) -> None:
    result = search(question(tmp_path, lean=careful if sound else lean, other=PEER), FEW)
    assert result.as_claimed is not sound
    assert result.reason.startswith("other_item: ") is sound and bool(result.reason) is sound
    assert "calls peer" in result.versions["other_item"].reason
    assert result.assumptions is Assumptions.NOT_FOUND


# -- variants


# -- facts about objects

FACT = FactStatement("fact:sized:item", "sized", FactPart.ESTABLISHED, "item", ("item",), (), STATEMENT,
                     ("item makes the size right.",), ())


def model_only(*_: Any) -> Run:
    raise AssertionError("a fact is only asked of the model")


def test_an_allowed_input_shows_that_a_fact_says_something(tmp_path: Path) -> None:
    result = allowed_input(comparer(tmp_path, lean=careful, native=model_only), (UNIT, "item"), FACT, FEW)
    check = result.satisfiability
    assert check is not None and (check.satisfiable, check.proposition_sha256) == (True, FACT.ref.sha256)
    assert {"row", "n"} <= {value.name for value in check.inputs}
    assert (result.failing, result.reason) == (None, None)
    assert [C.left_file_sha256(file) for file in result.files] == [check.log_sha256]


def test_an_allowed_input_that_breaks_a_fact_is_described(tmp_path: Path) -> None:
    result = allowed_input(comparer(tmp_path, native=model_only), (UNIT, "item"), FACT, FEW)
    assert result.satisfiability is not None and result.satisfiability.satisfiable
    assert result.failing is not None
    assert "undefined behaviour (oobRead) at src/row.c:2" in result.failing and "n = 0x" in result.failing
    unset = allowed_input(comparer(tmp_path / "unset", lean=lambda *_: (True, False, "ok i 0"), native=model_only,
                                   filled=lambda *_: (True, True, "ok i 0")), (UNIT, "item"), FACT, FEW)
    assert "false there only because it reads bytes that the input leaves unset" in (unset.failing or "")


def test_a_fact_without_an_allowed_input_is_told_from_one_that_cannot_run(tmp_path: Path) -> None:
    broken = comparer(tmp_path / "a", lean=lambda *_: (False, False, "ub oobRead {tag} {site}"), native=model_only)
    none = allowed_input(broken, (UNIT, "item"), FACT, FEW)
    assert none.satisfiability is not None and not none.satisfiability.satisfiable
    assert (none.failing, none.reason) == (None, None)
    unmodeled = allowed_input(comparer(tmp_path / "b", other=PEER), (SECOND, "item"), FACT, FEW)
    assert unmodeled.satisfiability is None and (unmodeled.reason or "").startswith("not modeled")


AREA = """
source_filename = "/target/src/row.c"
target datalayout = "e-m:e-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-pc-linux-gnu"

define dso_local void @item(i32 noundef %cols, i32 noundef %rows, i32 noundef %stride, ptr noundef %out, ptr noundef %last) !dbg !10 {
entry:
  %area = mul i32 %cols, %rows, !dbg !20
  %wide = zext i32 %area to i64, !dbg !20
  store i64 %wide, ptr %out, align 8, !dbg !20
  ret void, !dbg !20
}

!llvm.dbg.cu = !{!0}
!llvm.module.flags = !{!2, !3}

!0 = distinct !DICompileUnit(language: DW_LANG_C11, file: !1, producer: "clang", isOptimized: false, runtimeVersion: 0, emissionKind: FullDebug)
!1 = !DIFile(filename: "/target/src/row.c", directory: "/scratch")
!2 = !{i32 7, !"Dwarf Version", i32 5}
!3 = !{i32 2, !"Debug Info Version", i32 3}
!10 = distinct !DISubprogram(name: "item", scope: !1, file: !1, line: 1, type: !12, scopeLine: 1, spFlags: DISPFlagDefinition, unit: !0)
!12 = !DISubroutineType(types: !13)
!13 = !{null, !17, !17, !17, !15, !21}
!14 = !DIBasicType(name: "size_t", size: 64, encoding: DW_ATE_unsigned)
!15 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !14, size: 64)
!17 = !DIBasicType(name: "unsigned int", size: 32, encoding: DW_ATE_unsigned)
!20 = !DILocation(line: 2, column: 10, scope: !10)
!21 = !DIDerivedType(tag: DW_TAG_pointer_type, baseType: !22, size: 64)
!22 = distinct !DICompositeType(tag: DW_TAG_structure_type, name: "last", file: !1, line: 9, size: 64, elements: !23)
!23 = !{!24}
!24 = !DIDerivedType(tag: DW_TAG_member, name: "cols", scope: !22, file: !1, line: 9, baseType: !17, size: 32)
"""


def cases_for(tmp_path: Path, *needs: str) -> list[Input]:
    """What the search tries for ``item(cols, rows, stride, out, last)`` when it needs these conditions."""
    kinds = {name: (name, name, "BitVec 32") for name in ("cols", "rows", "stride")}
    scene = Scene.of(*needs, parameters=(*kinds.values(), ("out", "out", "Ptr"), ("last", "last", "Ptr")), result="Unit")
    entry = Entry("item", (UNIT, "item"), scene.statement(NO_UB))
    return C.planned(comparer(tmp_path, ir=AREA), entry, 900, 1).cases


def held(case: Input, n: int) -> int | None:
    """The number of 8 bytes that an argument points to, if they are all there and aligned."""
    kind, to, at = case.args[n]
    raw = case.buffers[to].data[at:at + 8] if kind == "p" and at % 8 == 0 else []
    return int.from_bytes(raw, "little") if len(raw) == 8 and None not in raw else None


def test_inputs_use_the_numbers_that_the_statement_has_for_each_parameter(tmp_path: Path) -> None:
    ranges = [f"257 <= {name}.toNat /\\ {name}.toNat <= 65535" for name in ("cols", "rows", "stride")]
    zero = "writable(out, 8) /\\ aligned(out, 8) /\\ u64(out) = 0"

    def allowed(cases: list[Input]) -> int:
        return sum(all(257 <= case.args[n][1] <= 65535 for n in range(3)) and held(case, 3) == 0 for case in cases)

    cases = cases_for(tmp_path / "a", zero, *ranges)
    assert allowed(cases) >= 300
    assert {257, 65535} <= {case.args[1][1] for case in cases}
    assert allowed(cases_for(tmp_path / "b", "writable(out, 8)")) == 0


def test_a_statement_changes_what_is_inside_a_structure_but_not_its_size(tmp_path: Path) -> None:
    def structures(cases: list[Input]) -> list[list[int | None]]:
        return [case.buffers[case.args[4][1]].data for case in cases if case.args[4][0] == "p"]

    asked = structures(cases_for(tmp_path / "a", "u32(last) = 4242 /\\ readable(last, 512)"))
    other = structures(cases_for(tmp_path / "b", "readable(last, 4)"))
    assert {len(data) for data in asked} <= {len(data) for data in other}
    assert sum(data[:4] == [0x92, 0x10, 0, 0] for data in asked) >= 300
    assert not any(data[:4] == [0x92, 0x10, 0, 0] for data in other)


def about_an_object(said: str, apart: str, *needs: str, model: str = "Model.t.parse") -> FactStatement:
    """``item(row, n)`` keeps what is ``said`` about ``object``, which it does not receive."""
    scene = Scene.of(*needs, parameters=(("row", "row", "Ptr"), ("n", "n", "BitVec 32")), result="BitVec 8", model=model)
    function, keepers = scene.manifest.function("parse"), COUNTED.keepers
    assert function is not None and keepers is not None
    fact = replace(COUNTED, keepers=replace(keepers, wordings=(FactWording("parse", said, "object", "apart"),)))
    return replace(FACT, statement=render_statement(fact_question(fact, function, scene.contract, scene.manifest, tuple(
        Precondition(name, name, text, (fact.assumption_id,)) for name, text in (("said", said), ("apart", apart))))))


def test_a_fact_about_an_object_that_the_function_does_not_receive_gets_one(tmp_path: Path) -> None:
    fact = about_an_object("u32(object + 8) = 4242", "separate(object, 12, row, 8)")
    asked = comparer(tmp_path, lean=careful, native=model_only)
    result = allowed_input(asked, (UNIT, "item"), fact, FEW)
    assert result.reason is None and result.satisfiability is not None
    assert [row.name for row in result.satisfiability.inputs][:3] == ["row", "n", "object"]
    text = (asked.build.folder / "CounterexampleDriver.lean").read_text()
    assert "| [.ptr x0, .int _ x1, .ptr x2] =>" in text
    assert [line.endswith(" x2)") for line in text.splitlines() if ".Allowed mem" in line] == [True]

    cases = C.planned(asked, Entry("item", (UNIT, "item"), fact.statement), 200, 1).cases
    assert {(len(case.args), case.args[2][0]) for case in cases} == {(3, "p")}

    def meets(case: Input) -> bool:
        _, to, at = case.args[2]
        apart = case.args[0][:2] != ("p", to) or not -8 < case.args[0][2] - at < 12
        return case.buffers[to].data[at + 8:at + 12] == [0x92, 0x10, 0, 0] and apart
    assert sum(map(meets, cases[1::2])) > 60 and not any(map(meets, cases[::2]))
    assert any(case.args[2][:2] == case.args[0][:2] for case in cases), "none shares a buffer with an argument"


def test_an_object_that_the_function_does_not_receive_comes_before_the_variables() -> None:
    case = Input([Buffer("m", 8, [0] * 8, {0: (1, 4)}), Buffer("g:total", 8, [1] * 8, {0: (0, 0)})],
                 [("p", 1, 2), ("i", 1, 0), ("p", 0, 0)])
    added = [C.with_object(case, C.random.Random(n)) for n in range(40)]
    new = [row for row in added if len(row.buffers) == 3]
    assert new and len(new) < len(added)
    for row in new:
        assert [b.kind for b in row.buffers] == ["m", "m", "g:total"]
        assert (row.buffers[0].links, row.buffers[2].links) == ({0: (2, 4)}, {0: (0, 0)})
        assert row.args == [("p", 2, 2), ("i", 1, 0), ("p", 0, 0), ("p", 1, 0)]
    assert all(row.args[:3] == case.args and row.args[3][1] in (0, 1) for row in added if len(row.buffers) == 2)
    assert case.args == [("p", 1, 2), ("i", 1, 0), ("p", 0, 0)] and case.buffers[0].links == {0: (1, 4)}


def test_a_number_belongs_to_the_parameters_of_its_own_part_of_a_condition() -> None:
    statement = Scene.of("n.toNat = 300 /\\ (cap.toNat = 700 -> readable(out, 5000))").statement(NO_UB)
    _, n, out, cap = map(set, C.numbers(Entry("parse", (UNIT, "parse"), statement)))
    assert [{300, 700, 5000} & found for found in (n, cap, out)] == [{300}, {700}, {5000}]


def test_a_version_uses_the_numbers_of_its_own_conditions() -> None:
    statement = Scene.of("n.toNat = 300").compiled_twice(needs=("n.toNat = 900",)).statement(NO_UB)
    row = Entry("parse", (UNIT, "parse"), statement)
    first, second = (C.numbers(replace(row, namespace=C.version_space(statement, k))) for k in (0, 1))
    assert (300 in first[1], 900 in first[1]) == (True, False)
    assert (300 in second[1], 900 in second[1]) == (False, True)


@pytest.fixture
def compiled(monkeypatch: pytest.MonkeyPatch) -> Callable[..., list[Build]]:
    """Makes the edited copies compile to the given IR, in turn, and collects the Lean builds of the variants."""
    def use(*copies: str | Mapping[str, str]) -> list[Build]:
        builds: list[Build] = []
        captures: list[Path] = []

        def capture(_: Any, root: Path, units: Any, folder: Path, __: Any, mounts: Mapping[Path, str]) -> Capture:
            assert mounts[next(iter(mounts))] == f"/target/{UNIT}"
            folder.mkdir(parents=True)
            copy = copies[min(len(captures), len(copies) - 1)]
            captures.append(folder)
            made = {}
            for u in units:
                file = folder / f"{Path(u.path).stem}.ll"
                file.write_text(copy if isinstance(copy, str) else copy[u.path])
                made[u.path] = CapturedUnit(u.path, u.argv, u.directory, "1" * 64, file)
            return Capture(root, {}, made)

        def build(runner: Any, folder: Path) -> Build:
            folder.mkdir(exist_ok=True)
            builds.append(Build(folder, runner, {}, {}))
            return builds[-1]

        monkeypatch.setattr(C, "capture", capture)
        monkeypatch.setattr(C, "LeanBuild", build)
        monkeypatch.setattr(C, "Comparer", Runs)
        return builds
    return use


def test_a_variant_that_fails_natively_runs_the_same_statement(tmp_path: Path, compiled: Any) -> None:
    builds = compiled(FAR)
    asked = question(tmp_path, lean=careful, native=lambda *_: OVERREAD)
    assert not search(asked, FEW).as_claimed
    result = sensitivity(asked, FEW)
    check = result.check
    assert check is not None and check.native is not None
    assert (check.statement_fails, check.model_error, check.native.reproduced) == (True, K.OUT_OF_BOUNDS_READ, True)
    before = asked.comparer.build.texts
    assert builds[-1].texts["Determination.T"] == before["Determination.T"]
    assert set(builds[-1].texts) == set(before)
    assert check.variant_model_sha256 != C.model_digest(asked.comparer.library, asked.key, C.support_digest())


def test_the_pointers_of_a_variant_lead_to_the_same_functions(tmp_path: Path, compiled: Any) -> None:
    far = FAR[FAR.index("  %far"):FAR.index("  %arrayidx")]
    near = IR[IR.index("  %idxprom"):IR.index("  %arrayidx")]
    builds = compiled(CARRIES.replace(near, far, 1))
    asked = question(tmp_path, ir=CARRIES, lean=careful, native=lambda *_: OVERREAD)
    asked.comparer.library = replace(asked.comparer.library, given=lambda _: ["hook"], tables={}, closed={})
    closed = asked.comparer.library.entry(asked.key)
    assert '("hook", ' in closed.text
    assert sensitivity(asked, FEW).check is not None
    assert builds[-1].texts[closed.name] == closed.text


@pytest.mark.parametrize(("ir", "settings", "why"), (
    (IR, {}, "same model"),
    (FAR, {"lean": lambda *_: (True, True, "ok i 0")}, "statement holds"),
    (FAR, {"lean": lambda *_: (True, False, "fuel")}, "no answer from Lean"),
    (FAR, {"native": lambda *_: Run("ok", values=[("i", 0)])}, "not reproduced as claimed"),
    (FAR, {"native": stopped}, "no answer from the native build"),
    (FAR, {"kind": K.OUT_OF_BOUNDS_WRITE}, "fails elsewhere"),
), ids=("same", "holds", "no-answer", "model-only", "native-stopped", "other-kind"))
def test_a_variant_without_the_claimed_failure_gives_no_check(tmp_path: Path, compiled: Any, ir: str,
                                                              settings: dict[str, Any], why: str) -> None:
    compiled(ir)
    result = sensitivity(question(tmp_path, **{"lean": careful, **settings}), replace(FEW, edits=2))
    assert result.check is None
    assert {a.result for a in result.attempts} == {why}


def out_of_time(code: int = 1024) -> Run:
    """A native run that a limit stopped, by default the one for processor time."""
    return Run("report", report={"tool": "signal", "message": "", "code": code, "frames": []})


def looping(tmp: Path, *, lean: Lean | None = None, native: Native = lambda *_: out_of_time()) -> Question:
    """A claim that ``item`` never ends. The model of its variant goes on and on."""
    asked = question(tmp, kind=E.NEVER_ENDS, native=native, lean=lean or (
        lambda far, room, n: (room > n, not far, "fuel" if far else "ok i 0")))
    (tmp / "source" / UNIT).write_text(SOURCE.replace("  return row[n];", "  while (n > 99) n--; return row[n];"))
    return asked


def test_a_variant_that_never_ends_makes_the_statement_fail(tmp_path: Path, compiled: Any) -> None:
    builds, ran = compiled(FAR), []
    asked = looping(tmp_path, native=lambda *given: ran.append(given) or out_of_time())
    result = sensitivity(asked, FEW)
    check = result.check
    assert check is not None and check.native is not None
    assert (check.statement_fails, check.model_error, check.ending, check.native.reproduced) == (True, None, E.NEVER_ENDS, True)
    assert check.description.startswith(f"{UNIT}:2: ") and check.description.endswith(", `--` removed")
    assert "after 500 rounds of a loop, and the native run used up its 5 seconds" in check.native.observation
    assert len(ran) == C.ENDLESS_RUNS
    for build in (builds[-1], asked.comparer.build):
        assert " 500 " in (build.folder / "CounterexampleDriver.lean").read_text()


@pytest.mark.parametrize(("settings", "why"), (
    ({"native": lambda *_: Run("ok", values=[("i", 0)])}, "not reproduced as claimed"),
    ({"native": lambda *_: out_of_time(1014)}, "not reproduced as claimed"),
    ({"lean": lambda far, room, n: (room > n, False, "fuel")}, "original does not end either"),
    ({"lean": lean}, "fails elsewhere"),
), ids=("ends", "busy-host", "long-before", "other-failure"))
def test_a_variant_that_may_end_gives_no_check(tmp_path: Path, compiled: Any, settings: dict[str, Any], why: str) -> None:
    compiled(FAR)
    result = sensitivity(looping(tmp_path, **settings), replace(FEW, edits=2))
    assert result.check is None
    assert {a.result for a in result.attempts} == {why}


@pytest.mark.parametrize(("kind", "how", "native", "put_in"), (
    (E.ABORTS, "aborted abort", stopped_itself(), "__builtin_abort();"),
    (E.THROWS, "threw i", Run("threw", "i"), "throw 0;"),
), ids=("abort", "exception"))
def test_a_variant_that_stops_the_program_makes_the_statement_fail(tmp_path: Path, compiled: Any, kind: E, how: str,
                                                                   native: Run, put_in: str) -> None:
    compiled(FAR)
    asked = question(tmp_path, kind=kind, native=lambda *_: native,
                     lean=lambda far, room, n: (True, not far, how if far else "ok i 0"))
    check = sensitivity(asked, FEW).check
    assert check is not None and check.native is not None
    assert (check.model_error, check.ending, check.native.reproduced) == (None, kind, True)
    assert check.description == f"{UNIT}:2: `{put_in}` put in"


def test_a_call_that_takes_too_long_is_no_counterexample(tmp_path: Path) -> None:
    found = search(looping(tmp_path, lean=lambda far, room, n: (room > n, False, "fuel")), FEW)
    assert (found.counterexample, found.as_claimed) == (None, False)
    assert found.satisfiability is not None and found.satisfiability.satisfiable


def test_a_function_that_calls_code_outside_the_model_gives_only_reasons(tmp_path: Path, compiled: Any) -> None:
    compiled(FAR)  # the edit removes the outside call, so the variant itself could be run
    asked = question(tmp_path)
    project = Project()
    project.add_unit(UNIT, PEER)
    asked.comparer.library = Library(project)
    found, varied = search(asked, FEW), sensitivity(asked, FEW)
    assert "calls peer" in found.reason
    assert (found.counterexample, found.as_claimed, found.satisfiability, varied.check) == (None, False, None, None)
    assert varied.attempts and all("calls peer" in a.detail for a in varied.attempts)


@pytest.mark.parametrize("rule", ("boundary", "local", "ambiguous"))
def test_a_variant_leaves_the_same_calls_outside_the_model(tmp_path: Path, compiled: Any, rule: str) -> None:
    builds = compiled(PEER)
    asked = question(tmp_path, lean=careful, native=lambda *_: OVERREAD)
    project = asked.comparer.library.project
    project.add_unit("src/peer.c", PEER_ITSELF)
    if rule == "boundary":
        project.boundary = frozenset({"peer"})
    elif rule == "local":
        project.boundary = frozenset({"peer@src/peer.c"})
        project.know(project.ambiguous, {("src/peer.c", "peer"): "peer@src/peer.c"}, {}, {})
    else:
        project.ambiguous = lambda _, symbol: symbol == "peer"
    result = sensitivity(asked, replace(FEW, edits=1))
    if rule == "boundary":  # The native build has this one, so the variant can run with its answers.
        assert [a.result for a in result.attempts] == ["statement holds"], result.attempts[0].detail
        assert any("ext" in text for name, text in builds[0].texts.items() if name.startswith("Model."))
    else:
        assert [a.result for a in result.attempts] == ["not modeled"], result.attempts[0].detail


# -- calls to functions outside the model

WRITES = Outside.read("external:peer", Signature.read("peer, compiled as i32 (ptr, i32), is not modeled."), (),
                      "returns; requires terminated(arg1)")
PRINTS = Outside.read("external:peer", Signature.read("peer, compiled as i32 (ptr, i32), is not modeled."), (),
                      "returns; requires terminated(arg1); format arg1")
IN_PEER = (("peer", "/lib/x86_64-linux-gnu/libpeer.so", 0),)
CRASH = report("SEGV on unknown address 0x7f0000001000", access="read", above=IN_PEER)
PAST_END = report(OVERFLOW, access="read", above=IN_PEER)


def calling(run: Run, *, back: bool = True) -> Run:
    """A native run with one call of ``peer``, which came back or not."""
    call = parse(f"0 {CALL}")[1]
    call.answer = parse(f"0 answer {ANSWER}")[1] if back else None
    return replace(run, calls=[call])


def outside(tmp_path: Path, run: Run, *checks: str, by: Outside = WRITES, outcome: str = "ok i 0", holds: bool = True,
            cwe: str | None = None, **settings: Any) -> Question:
    """The native run is ``run`` for every input, and Lean says ``checks`` about the call in it."""
    asked = question(tmp_path, ir=PEER, peer=(by,), native=lambda *_: run, checks=lambda *_: checks,
                     lean=lambda far, room, n: (room > 0, holds, outcome), **settings)
    return replace(asked, claim=replace(asked.claim, cwe=cwe))


def test_the_model_gets_the_answers_of_one_native_run(tmp_path: Path) -> None:
    asked = outside(tmp_path, calling(Run("ok", values=[("i", 0)])), "0 kept")
    result = search(asked, FEW)
    assert (result.counterexample, result.disagreements) == (None, ()) and result.satisfiability is not None
    runner = asked.comparer.build.runner
    assert runner.asked and all(line.endswith(f" 1 {ANSWER}") for line in runner.asked)
    assert len(runner.ran) == 1 and not any("peer" in line for line in runner.ran[0])


@pytest.mark.parametrize("more", [0, 1, 5], ids=["in a call", "after a call", "in a result"])
def test_an_input_that_lean_did_not_finish_is_left_out(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, more: int) -> None:
    whole, cases = Build.run, 0

    def stopped(self: Build, argv: Any) -> Any:
        nonlocal cases
        done = whole(self, argv)
        for file in self.folder.glob("statement*.out"):
            text = file.read_text()
            cases += len(re.findall(r"^\S+@0 ", text, re.M)) - 1
            file.write_text(text[:text.index("\n", text.rindex("@0 ")) + more])
        return done

    monkeypatch.setattr(Build, "run", stopped)
    result = search(outside(tmp_path, calling(Run("ok", values=[("i", 0)])), "0 kept"), FEW)
    assert (result.reason, result.cases) == ("", cases) and result.satisfiability is not None


def test_answers_that_no_run_can_record_are_chosen_and_named(tmp_path: Path) -> None:
    fails = {"outcome": "ub oobRead {tag} {site}", "holds": False}
    asked = outside(tmp_path, calling(OVERREAD), "0 kept", stand_in=True, **fails)
    result = search(asked, FEW)
    runner = asked.comparer.build.runner
    assert all(line.endswith(f" 1 {ANSWER}") for line in (*runner.asked, *runner.ran[0]))
    assert result.as_claimed and result.counterexample is not None and result.counterexample.native is not None
    (answer,) = result.counterexample.native.scripted
    assert (answer.symbol, answer.result, answer.arguments[1]) == ("peer", "1", "1")
    assert any("chosen from those that the contract allows" in row.value for row in result.counterexample.inputs)
    recorded = search(outside(tmp_path / "real", calling(OVERREAD), "0 kept", **fails), FEW).counterexample
    assert recorded is not None and recorded.native is not None and recorded.native.scripted == ()


def test_a_call_outside_its_description_is_not_reproduced_with_a_stand_in(tmp_path: Path) -> None:
    result = search(outside(tmp_path, calling(Run("ok", values=[("i", 0)])), "0 uncovered", stand_in=True), FEW)
    assert not result.as_claimed and result.counterexample is not None and result.counterexample.native is not None
    assert "no run may call the real peer" in result.counterexample.native.observation


def test_a_search_without_chosen_answers_says_why(tmp_path: Path) -> None:
    result = search(outside(tmp_path, calling(OVERREAD), "0 kept", stand_in=True, no_choice=True), FEW)
    assert result.counterexample is None and result.reason == "no chosen answers from Lean: Lean stopped"


@pytest.mark.parametrize(("run", "check", "confirmed", "why"), (
    (calling(PAST_END, back=False), "0 uncovered", True, "Native, in peer: asan reported"),
    (calling(Run("ok", values=[("i", 0)])), "0 uncovered", False, "no native error was found in it"),
    (calling(PAST_END), "0 uncovered", False, "no native error was found in it"),  # it crashed after the call
    (calling(PAST_END, back=False), "0 undecided memory of the library", False, ""),
), ids=("crash", "no crash", "later crash", "undecided"))
def test_a_call_outside_its_description_confirms_only_with_a_native_error_in_it(
        tmp_path: Path, run: Run, check: str, confirmed: bool, why: str) -> None:
    result = search(outside(tmp_path, run, check, outcome="stuck row.item 0 no answer of peer is known"), FEW)
    assert result.as_claimed is confirmed
    example = result.counterexample
    assert (example is not None) is bool(why)
    if example is not None:
        assert example.native is not None and why in example.native.observation
        assert example.native.reproduced is confirmed
        assert not confirmed or (example.model_error, example.site.start_line) == (K.OUT_OF_BOUNDS_READ, 2)


def test_a_call_after_the_point_where_the_model_stops_can_be_the_failure(tmp_path: Path) -> None:
    early, late = (outside(tmp_path / name, calling(PAST_END, back=False), "0 uncovered", holds=False,
                           outcome=f"ub libPrecondition {{tag}} {{site}}{made}")
                   for name, made in (("early", "{made}"), ("late", "")))
    result = search(early, FEW)
    assert result.as_claimed and result.counterexample is not None and result.counterexample.native is not None
    assert "Native, in peer: asan reported" in result.counterexample.native.observation
    said = [str(allowed_input(asked.comparer, asked.key, FACT, FEW).failing) for asked in (early, late)]
    assert "has undefined behaviour (libPrecondition)" in said[0] and "calls peer in a way" in said[1]


def test_a_call_whose_memory_cannot_be_compared_is_not_blamed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def unclear(*_: Any) -> None:
        raise Unclear("nothing tells whether byte 3 agrees")

    monkeypatch.setattr(C, "call_difference", unclear)
    asked = outside(tmp_path, calling(PAST_END, back=False), "0 uncovered", outcome="stuck row.item 0 no answer of peer is known")
    result = search(asked, FEW)
    assert not result.as_claimed and result.counterexample is not None and result.counterexample.native is not None
    assert not result.counterexample.native.reproduced


IN_PRINTF = (("__strlen_avx2", "/lib/libc.so.6", 0), ("vsnprintf", "/lib/libc.so.6", 0))
BAD_TEXT = report("SEGV on unknown address 0x000000000006", access="read", above=IN_PRINTF)


@pytest.mark.parametrize(("run", "reads_format", "claimed", "confirmed"), (
    (BAD_TEXT, True, K.CALLEE_PRECONDITION, True),
    (replace(Run("ok", values=[("i", 0)]), memory=BAD_TEXT), True, K.CALLEE_PRECONDITION, True),
    (BAD_TEXT, False, K.CALLEE_PRECONDITION, False),
    (report("SEGV on unknown address 0x000000000006", 3, access="read", above=IN_PRINTF), True, K.CALLEE_PRECONDITION, False),
    (report("SEGV on unknown address 0x000000000006", access="read", above=IN_PRINTF[:1]), True, K.CALLEE_PRECONDITION, False),
    (Run("ok", values=[("i", 0)]), True, K.CALLEE_PRECONDITION, False),
    (BAD_TEXT, True, K.UNINITIALIZED_READ, False),
), ids=("in the call", "only in the memory build", "another rule", "another line", "another call", "no error", "another claim"))
def test_a_format_that_the_model_reads_itself_needs_a_memory_error_in_that_call(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, run: Run, reads_format: bool, claimed: K, confirmed: bool) -> None:
    monkeypatch.setattr(Runs, "prints", lambda *_: lambda site: reads_format)
    asked = question(tmp_path, kind=claimed, native=lambda *_: run,
                     lean=lambda far, room, n: (room > 0, False, "ub libPrecondition {tag} {site}"))
    result = search(replace(asked, claim=replace(asked.claim, cwe="CWE-134")), FEW)
    assert result.as_claimed is confirmed and result.counterexample is not None
    seen = result.counterexample.native
    assert seen is not None and (C.MISFIT in seen.observation) is confirmed
    assert not confirmed or (result.counterexample.model_error, seen.reproduced) == (K.CALLEE_PRECONDITION, True)


@pytest.mark.parametrize(("run", "wrong", "text", "cwe", "confirmed"), (
    (CRASH, "uncovered", "kept", "CWE-134", True),
    (CRASH, "kept", "kept", "CWE-134", False),
    (CRASH, "uncovered", "uncovered", "CWE-134", False),
    (Run("ok", values=[("i", 0)]), "uncovered", "kept", "CWE-685", False),
    (report("null pointer passed as argument 1, which is declared to never be null", tool="ubsan"), "kept", "kept", None, True),
    (report("null pointer passed as argument 1, which is declared to never be null", tool="ubsan"), "kept", "kept",
     "CWE-685", False),
), ids=("wrong format", "wrong pointer", "no text", "prints a number", "null", "null for a format claim"))
def test_only_a_broken_format_confirms_a_finding_about_one(tmp_path: Path, run: Run, wrong: str, text: str,
                                                           cwe: str | None, confirmed: bool) -> None:
    asked = outside(tmp_path, calling(run, back=run.status == "ok"), "0 uncovered", f"1 {wrong}", f"2 {text}", by=PRINTS,
                    outcome="stuck row.item 0 no answer of peer is known", kind=K.CALLEE_PRECONDITION, cwe=cwe)
    result = search(asked, FEW)
    assert result.as_claimed is confirmed
    example = result.counterexample
    assert example is not None and example.native is not None and example.native.reproduced is confirmed


def test_a_format_is_checked_apart_from_the_rest(tmp_path: Path) -> None:
    asked = outside(tmp_path, calling(Run("ok", values=[("i", 0)])), "0 kept", by=PRINTS)
    checks = C.call_checks(asked.comparer, asked.key, {})
    said = {n: [term.name for term in d.terms if term.op == "fact"] for n, d in checks.items()}
    assert set(said) == {0, 1, 2} and set(said[1]) == {"format"} and set(said[2]) == {"terminated"}


def test_a_description_that_lean_rejects_only_loses_its_checks(tmp_path: Path) -> None:
    asked = outside(tmp_path, calling(Run("ok", values=[("i", 0)])), rejected={"Described0": "error"})
    result = search(asked, FEW)
    assert result.reason == "" and result.satisfiability is not None and result.satisfiability.satisfiable
    assert "described0" not in (asked.comparer.build.folder / "CounterexampleDriver.lean").read_text().lower()


@pytest.mark.parametrize("model, differs", [("ok i 0", False), ("ok i 1", True)], ids=["same result", "another result"])
def test_a_function_that_breaks_its_description_is_kept_apart_from_a_wrong_model(
        tmp_path: Path, model: str, differs: bool) -> None:
    asked = outside(tmp_path, calling(Run("ok", values=[("i", 0)])), "0 contradicted changes 0 at 2", outcome=model)
    result = search(asked, FEW)
    found, = result.contradictions
    assert (found.assumption_id, found.function_id, found.call, found.clause, found.seen) == (
        "external:peer", asked.start.function_id, 0, "changes", "0 at 2")
    assert (bool(result.disagreements), bool(result.differences)) == (differs, differs)
    assert ANSWER not in found.line and read_case(found.line).line("case", 0) == found.line


def test_a_throw_that_the_description_leaves_out_does_not_break_it(tmp_path: Path) -> None:
    thrown = outside(tmp_path, calling(Run("ok", values=[("i", 0)])), "0 contradicted returns throws St9bad_alloc")
    assert search(thrown, FEW).contradictions
    thrown.comparer.leaving_out_throws = {"external:peer"}
    assert not search(thrown, FEW).contradictions


def test_the_memory_build_shows_that_a_call_read_unset_memory(tmp_path: Path) -> None:
    quiet = calling(Run("ok", values=[("i", 0)]))
    unset = report("use of uninitialized value", tool="memory", above=IN_PEER)
    result = search(outside(tmp_path, replace(quiet, memory=unset), "0 uncovered", kind=K.UNINITIALIZED_READ), FEW)
    assert result.as_claimed and result.counterexample is not None
    elsewhere = replace(quiet, memory=report("use of uninitialized value", tool="memory"))
    assert not search(outside(tmp_path / "other", elsewhere, "0 uncovered", kind=K.UNINITIALIZED_READ), FEW).as_claimed


def test_a_variant_with_a_wrong_format_shows_that_the_statement_can_fail(tmp_path: Path, compiled: Any) -> None:
    far = PEER.replace("zext i32 %m", "zext i32 %odd").replace("  %idxprom", "  %odd = add i32 %m, 1, !dbg !20\n  %idxprom", 1)
    compiled({UNIT: far, "src/peer.c": PEER_ITSELF})
    asked = outside(tmp_path, calling(CRASH, back=False), "0 uncovered", "1 uncovered", "2 kept", by=PRINTS,
                    kind=K.CALLEE_PRECONDITION, cwe="CWE-134", outcome="stuck row.item 0 no answer of peer is known")
    (tmp_path / "source" / UNIT).write_text(SOURCE.replace("row[n]", 'row[peer("%d", n)]', 1))
    check = sensitivity(asked, FEW).check
    assert check is not None and check.model_error is K.CALLEE_PRECONDITION
    assert "`\"%d\"` replaced by" in check.description


def test_each_compiled_version_needs_a_variant_that_fails(tmp_path: Path, compiled: Any) -> None:
    builds = compiled({UNIT: FAR, SECOND: IR}, FAR)  # the first edit changes only one of them
    asked = question(tmp_path, lean=careful, native=lambda *_: OVERREAD, other=IR)
    found, varied = search(asked, FEW), sensitivity(asked, FEW)
    assert [(a.version, a.result) for a in varied.attempts] == [
        (None, "fails as claimed"), ("other_item", "same model"), ("other_item", "fails as claimed")]
    (row,) = version_evidence(found, varied)
    assert row.function_id == "other_item" and row.satisfiability is not None and row.satisfiability.exercised
    logs = {C._digest(file) for file in varied.files}
    for check, one in zip((varied.check, row.sensitivity), asked.versions, strict=True):
        assert check is not None and check.native is not None and check.statement_fails
        assert {check.log_sha256, check.native.binary_sha256, check.native.log_sha256} <= logs
        assert check.variant_model_sha256 != C.model_digest(asked.comparer.library, one.key, C.support_digest())
    assert {build.texts["Determination.T"] for build in builds} == {STATEMENT.source}


def test_a_version_without_a_failing_variant_has_no_check(tmp_path: Path, compiled: Any) -> None:
    compiled({UNIT: FAR, SECOND: IR})
    asked = question(tmp_path, lean=careful, native=lambda *_: OVERREAD, other=IR)
    varied = sensitivity(asked, replace(FEW, edits=3))
    assert varied.check is not None and varied.versions == {"other_item": None}
    assert len([a for a in varied.attempts if a.version is None]) == 1
    assert [row.sensitivity for row in version_evidence(search(asked, FEW), varied)] == [None]


# -- edits


GUARDED = """int checked_sum(unsigned n, const int *p) {
  int out[4];
  CHECK_LT(n, 4);
  if (n < 4 &&
      p != 0) {
    out[n] = p[n];
  }
  return out[0];
}
"""


def proposed(line: int, *kinds: K | E, text: str = GUARDED) -> list[Edit]:
    base = Target().manifest.functions[0]
    row = replace(base, function_id="f", source_path=UNIT, start_line=1, end_line=text.count("\n"))
    return list(candidate_edits({UNIT: text}, [row], [SourceLocation(UNIT, line)], [k for k in kinds if isinstance(k, K)],
                                [k for k in kinds if isinstance(k, E)]))


@pytest.mark.parametrize(("call", "old"), (
    ('printf(s, n);', "s"),
    ('snprintf(b, sizeof(b), "%d" X, n);', '"%d" X'),
    ('log_line(3, "%d", n);', '"%d"'),
))
def test_a_format_is_replaced_by_one_that_asks_for_more(call: str, old: str) -> None:
    first = proposed(2, K.CALLEE_PRECONDITION, text=f"void f(const char *s, int n) {{\n  {call}\n}}\n")[0]
    assert first.what.startswith(f"`{old}` replaced by") and "%s%s%s" in first.what


def test_checks_on_the_claimed_values_are_removed_before_faults_are_put_in() -> None:
    edits = proposed(6, K.OUT_OF_BOUNDS_WRITE)
    kinds = [edit.kind for edit in edits]
    first = kinds.index(VariantKind.SEEDED_FAULT)
    assert first and set(kinds[:first]) == {VariantKind.GUARD_REMOVED}
    assert edits[0].what == "`n < 4` replaced by `1`"
    assert "checked_sum" not in "".join(edit.what for edit in edits)
    assert any(edit.what.startswith("`CHECK_LT(n, 4)`") for edit in edits)
    assert len({edit.changes for edit in edits}) == len(edits)


def test_an_edit_keeps_every_other_line_where_it_was() -> None:
    before = GUARDED.splitlines()
    for edit in proposed(6, K.OUT_OF_BOUNDS_WRITE, K.NULL_DEREFERENCE):
        after = edit.apply(GUARDED).splitlines()
        assert len(after) == len(before)
        assert after != before
        assert (after[0], after[1], after[7]) == (before[0], before[1], before[7])


def test_repeated_code_that_spans_lines_moves_no_other_line() -> None:
    text = "int f(int *p) {\n  if (check(p, // both\n            1))\n    return *p;\n  return 0;\n}\n"
    edits = proposed(4, K.NULL_DEREFERENCE, text=text)
    assert edits[0].what == "`check(p, 1)` replaced by `((check(p, 1)) || 1)`"
    assert all(edit.apply(text).splitlines()[4:] == text.splitlines()[4:] for edit in edits)


def test_a_check_that_should_stop_the_program_is_made_to_fail() -> None:
    text = "int f(int n) {\n  assert(n > 4 && n);\n  if (n < 9)\n    abort();\n  return n;\n}\n"
    assert [e.what for e in proposed(2, E.ABORTS, text=text)][:2] == ["`n > 4 && n` replaced by `(0)`", "`__builtin_abort();` put in"]
    assert "`n < 9` replaced by `1`" in [e.what for e in proposed(4, E.ABORTS, text=text)]
    # Without the claimed check nothing stops, and with 0 as its first number this one still holds.
    whats = [e.what for e in proposed(3, E.ABORTS)]
    assert whats[0] == "`__builtin_abort();` put in" and not any("((void)0)" in what for what in whats)


@pytest.mark.parametrize(("line", "at"), (
    ("for (int i = 0; i < n; i++) p[i] = 0;", ("", "for (int i = 0; i < n; i++) ")),
    ("int v[] = {n, 1}; use(v);", ("", "int v[] = {n, 1}; ")),
    ("if (n) { go(p); } else stop(p);", ("", "if (n) { ", "if (n) { go(p); } else ")),
    ("if (n) stop(p);", ("", "if (n) ")),
    ("each(p, [&] { go(p); });", ("", "each(p, [&] { ")),
), ids=("for", "braces", "else", "if", "lambda"))
def test_a_statement_is_put_in_only_where_one_can_start(line: str, at: tuple[str, ...]) -> None:
    text = f"void f(char *p, int n) {{\n{line}\n}}\n"
    made = [e.apply(text).splitlines()[1] for e in proposed(2, E.ABORTS, text=text) if e.what == "`__builtin_abort();` put in"]
    assert made == [f"{before}__builtin_abort(); {line.removeprefix(before)}" for before in at]


def loop_edits(body: str, line: int = 2) -> list[str]:
    """What a file with a function of these lines becomes with each edit that could make a loop endless.

    Each edit also puts something in the loop's test that keeps an optimizer from deleting the loop.
    """
    text = f"void f(char *p, int n) {{\n{body}\n}}\n"
    edits = proposed(line, E.NEVER_ENDS, text=text)
    assert all(e.kind is VariantKind.SEEDED_FAULT for e in edits)
    on = "__extension__ ({ volatile char on = 1; on; })"
    assert all(e.apply(text).count(on) == 1 and e.apply(text).count("\n") == text.count("\n") for e in edits)
    return ["\n".join(e.apply(text).replace(f"(void){on}, ", "").replace(on, "").splitlines()[1:-1]) for e in edits]


@pytest.mark.parametrize(("body", "first"), (
    ("for (int i = 0; i < n; i++) p[i] = 0;", "for (int i = 0; i < n; ) p[i] = 0;"),
    ("while (n-- > 0) *p++ = 0;", "while (n > 0) *p++ = 0;"),
    ("do { p[n] = 0; --n; } while (n > 0);", "do { p[n] = 0; n; } while (n > 0);"),
    ("while (*p) { if (n) ++p; }", "while (*p) { if (n) p; }"),
    ("while (n) { p[n] = 1; n -= step(p); }", "while (n) { p[n] = 1; n = ((void)(step(p)), n); }"),
    ("while (q) { use(q); q = q->next; }", "while (q) { use(q); q = ((void)(q->next), q); }"),
    ("while (n) { int k = n / 2; n = k; }", "while (n) { int k = n / 2; n = ((void)(k), n); }"),
), ids=("for", "test", "do", "prefix", "amount", "list", "through-another"))
def test_a_loop_first_loses_the_step_that_leads_to_its_end(body: str, first: str) -> None:
    tried = loop_edits(body)
    assert first in tried[:2]
    assert len(set(tried)) == len(tried)


def test_an_endless_loop_needs_every_way_out_closed() -> None:
    body = "for (;;) { if (!*p) break; switch (n) { case 1: break; }\n  while (n) { return; }\n  p++; }"
    tried = loop_edits(body)
    assert tried[:2] == [body.replace("p++", "p"), body.replace("p++", "p").replace("break;", "continue;", 1)]
    # A ``break`` in a switch and a ``return`` in another loop do not go on with this one.
    assert all("case 1: break;" in text and "return;" in text for text in tried)
    tried = loop_edits("while (more(p)) { if (n < 0) return; go(p); }")
    assert tried[-1] == "while (((more(p)) || 1)) { if (n < 0) continue; go(p); }"


def test_the_loops_around_the_claimed_line_are_the_only_ones_changed() -> None:
    body = "for (int i = 0; i < n; i++)\n  for (int k = 0; k < n; k++)\n    p[k] = 0;\nwhile (n) n--;"
    inner, outer = loop_edits(body, 4)[:2]
    assert (inner, outer) == (body.replace("k++", ""), body.replace("i++", ""))
    assert all(text.endswith("while (n) n--;") for text in loop_edits(body, 4))
    assert loop_edits(body, 5)[0].endswith("while (n) n;")
    assert loop_edits("n = 1;\n" + body)[0].count("++") == 1  # the claimed line is in no loop
