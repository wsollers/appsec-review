"""Run functions of one unit natively and as Lean models on the same inputs, and compare.

The native side is the target's own code, built with its own flags plus address and
undefined-behaviour sanitizers. Agreement on these inputs is test evidence for the model. It is not
a proof that the model equals the C++.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import math
import os
import re
import shutil
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Collection, Container, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import cached_property
from pathlib import Path
from types import MappingProxyType
from typing import Any, TypeVar

from appsec_review.container_runtime.executor import ContainerExecutor, Mount
from appsec_review.lean.determination.expressions import ERRNO
from appsec_review.lean.determination.render import LEAVES_ERRNO
from appsec_review.lean.extract.capture import Capture, native_request
from appsec_review.lean.extract.exceptions import RULE_CONSTANTS
from appsec_review.lean.extract.indirect import Table, print_closed
from appsec_review.lean.extract.leanprint import LeanModule
from appsec_review.lean.extract.library import Key, LeanBuild, Library
from appsec_review.lean.extract.llir import IRSyntaxError, Layout, Type
from appsec_review.lean.extract.pointed_variables import storage
from appsec_review.lean.extract.statics import Storage, is_internal
from appsec_review.lean.extract.translate import Refused, Translated
from appsec_review.lean.left_files import UnusableFile, is_regular, left_file_sha256, read_left_file

from . import answers as answer_texts
from . import variables
from .calls import Entry, lean_driver, native_shims, native_symbols
from .controls import choose, counting_printer, wrong_outcomes
from .descriptions import (
    CallChecks,
    Description,
    Used,
    applying,
    argument_letters,
    check_calls,
    lean_modules,
    module_name,
    result_letters,
    untried,
    unwatched,
    without_place,
)
from .inputs import Case as Input
from .inputs import Generator, NoGenerator, Unfit, read_case
from .judge import (
    ATOMIC,
    PRINTING,
    Case,
    Run,
    Verdict,
    judge,
    native_kind,
    out_of_time,
    parse,
    same_outcome,
    visible,
)
from .outside_calls import (
    NotRecorded,
    Outside,
    chosen_calls,
    native_outside,
    outside_calls,
    refused,
    unanswered,
    wrappers,
)
from .places import Lines, Places, stop_line
from .places import Path as Way
from .pointees import Pointees

#: A constant or function in the text of a model. Names of other shapes are not compared by address.
NAMED = re.compile(r'\.(glob|code) "([\w.$@%/+-]+)"')
#: No variables besides those of the model.
NONE: Mapping[str, Storage] = MappingProxyType({})
RUNTIME = ("native_runtime.cpp", "native_outside.h", "native_case.h", "native_tree.h")
CALLS = "native_calls.cpp"
#: Functions of which C++ only fixes the sign of the result, or only whether it is zero. ``native_runtime.cpp``
#: replaces ``std::string::compare`` in another way.
SIGNS = ["memcmp", "bcmp", "strcmp", "strncmp", "isdigit", "isalnum"]
#: Functions that walk and change the tree under ``std::map``. The library has no instrumented code of them.
TREES = [
    *(f"_ZSt18_Rb_tree_{step}rementP{const}St18_Rb_tree_node_base" for step in ("inc", "dec") for const in ("", "K")),
    "_ZSt29_Rb_tree_insert_and_rebalancebPSt18_Rb_tree_node_baseS0_RS_",
    "_ZSt28_Rb_tree_rebalance_for_erasePSt18_Rb_tree_node_baseRS_",
]
#: Functions that read text without a check for bytes that were never set.
UNSEEN = ["strcpy", "strncat", "atoi"]
#: Functions that end the program at once, without the handlers that would save its memory.
ENDS = ["_exit", "_Exit", "quick_exit"]
#: Functions that each build calls through the runtime, which corrects what the sanitizer does with them.
WRAPPED = {
    "address": [
        *("malloc", "calloc", "realloc", *SIGNS, *TREES, *ENDS, "__asan_memcpy", "__asan_memmove", "__asan_memset"),
        *("__cxa_allocate_exception", "__asan_set_shadow_f8", "__asan_alloca_poison"),
        *(f"__asan_stack_malloc_{size}" for size in range(11)),
    ],
    "memory": ["_Znwm", "_Znam", *SIGNS, *TREES, *ENDS, *UNSEEN, "__msan_memcpy", "__msan_memmove", "__msan_memset"],
}
#: The standard library asks for some functions to be compiled into their callers only. Without that
#: request they get code of their own, from the same source, and can be called. ``native_runtime.cpp``
#: supplies the two that belong to precompiled classes, which get none. The program can ask in the same way.
OWN_CODE = ("-D__always_inline__=__unused__", "-Dalways_inline=__unused__")
#: A header of the standard library, replaced in both builds. The result compiles std::string into the unit,
#: where its accesses are checked. The library defines this macro itself, so a flag cannot set it.
STRINGS = "strings/bits/c++config.h"
STRINGS_TEXT = """#include_next <bits/c++config.h>
#undef _GLIBCXX_EXTERN_TEMPLATE
#define _GLIBCXX_EXTERN_TEMPLATE -1
"""
#: The header of the trees under std::map and std::set, in which each use of a node's element first checks that
#: the node has one (``native_tree.h``). It keeps the lines of the library, because only a macro is put before it.
#: The headers it includes come first, because they use the same name for something else. Before C++11 the
#: library gets the element in another way, so nothing is checked there.
TREE_HEADER = "strings/bits/stl_tree.h"
TREE_HEADER_TEXT = """#include <bits/stl_algobase.h>
#include <bits/allocator.h>
#include <bits/stl_function.h>
#include <ext/alloc_traits.h>
#if __cplusplus >= 201103L
#include <ext/aligned_buffer.h>
extern "C" __PTRDIFF_TYPE__ lx_tree_element(const void *) noexcept;
#endif
#if __cplusplus > 201402L
#include <bits/node_handle.h>
#endif
#define _M_ptr() _M_ptr() + lx_tree_element(this)
#include_next <bits/stl_tree.h>
#undef _M_ptr
"""
#: Flags of the two native builds. The first two of each are also used to link.
SANITIZE = {
    "address": [
        *("-fsanitize=address,undefined,float-cast-overflow", "-fsanitize-coverage=trace-pc-guard,pc-table,no-prune"),
        *("-fno-sanitize-recover=all", "-fsanitize-address-use-after-scope", "-fno-omit-frame-pointer"),
        # The runtime then learns of each local variable whose lifetime ends, and fills it.
        *("-mllvm", "-asan-max-inline-poisoning-size=0"),
        *("-isystem/scratch/strings", "-g", "-w", *OWN_CODE),
    ],
    "memory": [
        *("-fsanitize=memory", "-fsanitize-coverage=trace-pc-guard,trace-loads"),
        *("-isystem/scratch/strings", "-fno-omit-frame-pointer", "-g", "-w", *OWN_CODE),
    ],
}
LIBRARIES = ("-lz", "-lcrypto", "-lpthread", "-ldl")
ALLOCATION_LIMIT_MB = 1
#: Steps a model may take: loop iterations, and how deep calls nest in a recursive model. Lean keeps stack
#: frames for each of them, and a full stack ends its process. That can happen from about 140,000 iterations on.
FUEL = 100_000
NESTED_FUEL = 5_000
#: Steps for an input on which the native program reached its own limit. Then the model only has to show
#: whether it ends early.
UNFINISHED_FUEL = 5_000
#: What Lean says when a run needs more stack or memory than it may have. This ends its process.
FULL = re.compile(r"(?:deep recursion was|excessive memory consumption) detected|Stack overflow detected")
#: After as many inputs of one model for which it says so, the others of that model are not run.
MOST_FULL = 3
CASES_PER_COMMAND = 40_000
#: Choosing an answer takes many tries.
CHOICES_PER_COMMAND = 4_000
#: A command that ran out of time must leave no more than this part of its rows, or the comparison fails.
LEAST_PROGRESS = 0.9
#: New differences kept with their input for each comparison.
DIFFERENCES = 5
T = TypeVar("T")
_UPDATE = re.compile(r"= (?:atomicrmw|cmpxchg) .*!dbg !(\d+)")
DEALLOCATORS = {"_ZdlPv": "n", "_ZdlPvm": "n", "_ZdaPv": "a", "_ZdaPvm": "a", "free": "m", "realloc": "m"}


def _load_size(layout: Layout, ty: Type | None) -> int | None:
    try:
        return layout.size(ty) if ty else None
    except IRSyntaxError:
        return None


def step_limit(library: Library, key: Key) -> int:
    return NESTED_FUEL if library.recursive(key) else FUEL


@dataclass
class ControlResult:
    """A deliberately wrong model. ``differs`` is false when no case told it from the real model,
    which says that the inputs never exercised the rule, or that the change makes no difference.
    ``unseen`` marks one that did behave differently, but only where the native run cannot tell."""

    name: str
    detected: bool
    differs: bool
    example: str = ""
    unseen: bool = False


#: How a saved input came out when it ran again.
AGREED, DIFFERS, OPEN = "agreed", "differs", "open"


@dataclass(frozen=True)
class Tried:
    """An input in the form of ``Case.line``, and what came of it.

    ``why`` is the difference, or the reason why there is no answer. ``sure`` are the modeled functions that
    ran for the input. ``possible`` adds those without code of their own in the native build that one of them
    calls. Both are None if the run did not show it."""

    case: str
    result: str
    why: str = ""
    sure: frozenset[Key] | None = None
    possible: frozenset[Key] | None = None


def read_runs(file: Path) -> dict[str, Run]:
    """Result lines of one run. A last line without its line end was cut short and is no answer."""
    runs: dict[str, Run] = {}
    calls: dict[str, list[Run]] = {}
    for line in read_left_file(file).decode().split("\n")[:-1]:
        name, _, text = line.partition(" ")
        if name.endswith("!"):
            calls[name.partition("@")[0]][-1].checks.append(text)
            continue
        name, run = parse(line)
        case, call, number = name.partition("@")
        if not call:
            runs[name] = run
        elif number.endswith("="):
            calls[case][-1].answer = run
        else:
            calls.setdefault(case, []).append(run)
    for case, found in calls.items():
        # The model lists the calls of the run without the checks that sanitizers cannot make, ``<case>~``.
        for name in (case, case + "~"):
            if name in runs:
                runs[name].calls = found[: runs[name].made]
    return runs


def binary_digests(folder: Path) -> dict[str, str]:
    """The digest of each native binary. A build that failed may have left none."""
    return {name: left_file_sha256(folder / name) for name in SANITIZE if os.path.lexists(folder / name)}


def all_answered(who: str, wanted: Sequence[str], got: Mapping[str, Run], detail: str = "") -> None:
    """A run that stops early says nothing about the cases it did not reach, so its results are not used."""
    missing = [w for w in wanted if w not in got]
    if missing:
        raise RuntimeError(f"{who} answered {len(wanted) - len(missing)} of {len(wanted)} cases. {detail[-1500:]}".strip())


def read_answers(file: Path) -> dict[str, tuple[str, str]]:
    """What ``CxxModel.Choose`` wrote: the answers of each case in the form for a case line, and why the last
    call has none."""
    found: dict[str, tuple[str, str]] = {}
    for line in read_left_file(file).decode().split("\n")[:-1]:
        name, _, text = line.partition(" ")
        if name.endswith("!"):
            found[name[:-1]] = (found[name[:-1]][0], text)
        else:
            found[name] = ("" if text == "0" else text, "")
    return found


def both_reasons(first: str, second: str) -> str:
    """Why neither a real function nor a description can answer a call."""
    subject, _, rest = second.partition(", ")
    if first == second:
        return first
    return f"{first}, {rest}" if rest and first.startswith(f"{subject}, ") else f"{first}. It also {second}"


def recorded(run: Run) -> str:
    """The answers of a native run up to the first that is missing, in the form for a case line."""
    found = []
    for call in run.calls:
        if call.answer is None or call.answer.status != "answer":
            break
        found.append(call.answer.detail)
    return " ".join([str(len(found)), *found]) if found else ""


@dataclass
class Comparison:
    """What happened for one function. ``reason`` is set when nothing was compared."""

    key: Key
    reason: str = ""
    seed: int = 0
    cases: int = 0
    values: int = 0
    errors: Counter[str] = field(default_factory=Counter)
    inconclusive: Counter[str] = field(default_factory=Counter)
    failed: Counter[str] = field(default_factory=Counter)
    mismatches: list[tuple[str, str]] = field(default_factory=list)
    mismatch_count: int = 0
    #: How often each function outside the model answered in the cases that agree. One that the model can
    #: call has a zero if it never did.
    recorded: Counter[str] = field(default_factory=Counter)
    #: The same for answers that the model chose from what an assumption allows. The function itself never ran.
    chosen: Counter[str] = field(default_factory=Counter)
    #: How the calls of such functions fit what assumptions say about them, by assumption ID.
    described: dict[str, CallChecks] = field(default_factory=dict)
    #: What the assumptions behind chosen answers allow and no answer may have done, by assumption ID.
    untried: dict[str, tuple[str, ...]] = field(default_factory=dict)
    #: The functions outside the compared model with the types of the calls. None if nobody asked for them.
    externals: Mapping[str, Sequence[str]] | None = None
    #: Whether the inputs, or the lack of some, depend on which functions behind a pointer have a model.
    #: The published model does not show that.
    looked_up: bool = True
    controls: list[ControlResult] = field(default_factory=list)
    covered: int = 0
    regions: int = 0
    lines_missed: list[int] = field(default_factory=list)
    #: The lines that the agreed cases reached and did not reach. None if the blocks have no known lines.
    places: Lines | None = None
    #: Agreed cases on which the function returned.
    returned: int = 0
    transcript_sha256: str = ""
    #: Agreed errors by (model kind, native kind). They can name different broken rules of one call.
    kinds: Counter[tuple[str, str]] = field(default_factory=Counter)
    #: Inconclusive cases by (model kind, reason). The kind is empty when the model reported no error.
    undecided: Counter[tuple[str, str]] = field(default_factory=Counter)
    #: Everything the result rests on, as JSON lines. ``transcript_sha256`` is its digest.
    transcript: str = field(default="", repr=False)
    #: This function's share of the time its batch took.
    seconds: float = 0.0
    #: Command line of the native build that decides agreement, and the digest of each native binary.
    arguments: tuple[str, ...] = ()
    binaries: dict[str, str] = field(default_factory=dict)
    #: Functions and constants that the inputs refer to and that the published model does not list
    #: behind its pointers. The compared model lists them too and is otherwise the same.
    given: tuple[str, ...] = ()
    #: By their text, the saved inputs that this comparison had to run again.
    repeated: dict[str, Tried] = field(default_factory=dict)
    #: New inputs on which the model and the native run differ, each the smallest that took its way through the
    #: code. A model can be wrong in more than one place, and the next version may correct only some of them.
    differences: list[Tried] = field(default_factory=list)

    @property
    def agreed(self) -> int:
        return self.values + sum(self.errors.values())

    @property
    def compared(self) -> int:
        return self.agreed + self.mismatch_count

    @property
    def tested(self) -> bool:
        return (
            not self.reason
            and self.compared > 0
            and not self.mismatch_count
            and not self.failed
            and self.covered > 0
            and bool(self.wrong_models)
            and all(c.detected for c in self.wrong_models)
        )

    @property
    def wrong_models(self) -> list[ControlResult]:
        """Controls that behaved differently from the model on some case. All must be detected."""
        return [c for c in self.controls if c.differs]

    @property
    def unexercised(self) -> list[str]:
        """Rules whose change went unseen because no case depended on it."""
        return [c.name for c in self.controls if not c.differs and not c.unseen]

    @property
    def unjudged(self) -> list[str]:
        """Wrong models that behaved differently, but only where the native run could not tell."""
        return [c.name for c in self.controls if c.unseen]


@dataclass(frozen=True)
class Coverage:
    """Basic blocks of the compared functions and which of them each native case ran.

    A block has its function, file and line, and its number in the function. A path has its blocks in the order in
    which a case entered them first."""

    blocks: list[tuple[str, str, int, int]]
    paths: list[list[int]]
    taken: Mapping[str, int]
    #: Symbols of functions that the compiler put into a caller. They can run there without a block of their own.
    inlined: frozenset[str] = frozenset()
    #: For each path the blocks that were entered more than once.
    again: Sequence[Sequence[int]] = ()
    #: By symbol, the lines that each block of a function runs. ``extract/harness/blocks.py`` describes the rows.
    tables: Mapping[str, Sequence[Mapping[str, Any]]] = field(default_factory=dict)

    def of(self, symbol: str, cases: Iterable[str]) -> tuple[int, int, list[int]]:
        """Blocks run by the given cases, all blocks, and the lines of blocks never run."""
        mine = {i for i, b in enumerate(self.blocks) if b[0] == symbol}
        hit = {i for p in {self.taken[c] for c in cases if c in self.taken} for i in self.paths[p]} & mine
        return len(hit), len(mine), sorted({int(self.blocks[i][2]) for i in mine - hit})

    def path(self, symbol: str, case: str) -> Way | None:
        """The way of a case through one function that has a table, or None if nobody recorded it."""
        if symbol not in self.tables or case not in self.taken:
            return None
        way, again = (tuple(self.blocks[i][3] for i in rows[self.taken[case]] if self.blocks[i][0] == symbol)
                      for rows in (self.paths, self.again))
        return Way(way, frozenset(again))

    def functions(self, case: str) -> set[str] | None:
        """The symbols that ran in a case, or None if nobody recorded it."""
        return {self.blocks[i][0] for i in self.paths[self.taken[case]]} if case in self.taken else None


@dataclass
class _Plan:
    result: Comparison
    translated: Translated
    module: LeanModule
    cases: list[Input]
    variants: list[tuple[str, LeanModule]]
    #: The library with the functions that these inputs refer to.
    library: Library
    #: The function's own module in each variant. ``variants`` holds the closed form of it, if it has one.
    raws: list[LeanModule] = field(default_factory=list)
    #: The functions that the model leaves outside. The native run records what they answer, or the model
    #: chooses it for all of them.
    outside: tuple[Outside, ...] = ()
    #: The functions behind pointers that end a native run, because none may call them.
    refused: frozenset[str] = frozenset()
    #: The other functions behind pointers whose calls get no answer. They end a run only where the model
    #: would make the call.
    unrecorded: frozenset[str] = frozenset()
    #: By the number of a case, why the model chose no answer for its last call.
    unanswered: dict[int, str] = field(default_factory=dict)
    #: By the number of a case, the saved input it repeats, and the answers that were saved with it if a
    #: real function answers again.
    saved: dict[int, str] = field(default_factory=dict)
    answered_before: dict[int, str] = field(default_factory=dict)
    #: The numbers that the code compares with or computes with, and their neighbours.
    words: tuple[int, ...] = ()
    #: The variables that the cases set although the model does not use them.
    beside: Mapping[str, Storage] = NONE

    @property
    def chosen(self) -> bool:
        return any(c.chosen for c in self.outside)


class _Running:
    """Tells which modeled functions a native case ran."""

    def __init__(self, plan: _Plan, coverage: Coverage) -> None:
        self.plan, self.library, self.coverage = plan, plan.library, coverage

    @cached_property
    def closure(self) -> list[Key]:
        return self.library.closure(self.plan.result.key)

    @cached_property
    def alike(self) -> set[Key]:
        """Those whose symbol names more than one function."""
        names = Counter(k[1] for k in self.closure)
        modules = [u.module for u in self.library.project.units.values()]
        own = {s: sum(s in m.defines and is_internal(m.defines[s][0]) for m in modules) for s in names}
        return {k for k in self.closure if names[k[1]] > 1 or own[k[1]] > 1}

    @cached_property
    def unknown(self) -> set[Key]:
        """Those that can run without being seen: also without code of their own, or with code in a caller."""
        blocks = {b[0] for b in self.coverage.blocks} - self.coverage.inlined
        return self.alike | {k for k in self.closure if k[1] not in blocks}

    def calls(self, key: Key) -> set[Key]:
        """The modeled functions that it can call, also through a pointer."""
        t = self.library.translated(key)
        behind = [k for ty in t.through for k in self.library.behind(self.plan.result.key, ty)]
        return {*self.library.callees(key), *map(self.library.canonical, behind)}

    def of(self, case: str) -> tuple[frozenset[Key] | None, frozenset[Key] | None]:
        hit = self.coverage.functions(case)
        if hit is None:
            return None, None
        sure = {k for k in self.closure if k[1] in hit} - self.alike
        sure.add(self.library.canonical(self.plan.result.key))
        possible, left = set(sure), list(sure)
        while left:
            more = (self.calls(left.pop()) & self.unknown) - possible
            possible |= more
            left += more
        return frozenset(sure), frozenset(possible)


class Comparer:
    """Compares functions of captured units. ``build`` holds the compiled Lean modules."""

    def __init__(
        self, library: Library, capture: Capture, executor: ContainerExecutor, build: LeanBuild, work: Path,
        descriptions: Sequence[Description] = (), leaving_out_throws: Container[str] = (),
    ) -> None:
        self.library, self.capture, self.executor = library, capture, executor
        self.build, self.work = build, work
        #: What assumptions say about functions outside the models.
        self.descriptions = tuple(descriptions)
        #: The assumption IDs of those that say nothing about calls that throw.
        self.leaving_out_throws = leaving_out_throws
        #: Problems that made the evidence weaker without preventing a comparison.
        self.notes: list[str] = []

    # -- preparation

    @cached_property
    def pointees(self) -> Pointees:
        return Pointees(self.library)

    def heap(self, key: Key) -> str:
        """The allocation kind of input buffers: the one the code under test releases memory as."""
        kinds = Counter(DEALLOCATORS[c] for c in self.library.contracts(key) if c in DEALLOCATORS)
        return kinds.most_common(1)[0][0] if kinds else "m"

    def applying(self, key: Key) -> list[int]:
        """The descriptions of calls that the model of a function makes."""
        return applying(self.descriptions, self.library.externals(key))

    def outside(
        self, library: Library, result: Comparison, beside: Mapping[str, Storage] = NONE,
    ) -> tuple[Outside, ...] | None:
        """The calls of a function that get an answer, and in ``result`` what assumptions say about them. None
        if one that it needs has no answer.

        Real functions answer them if every one that it needs may run. Otherwise the model chooses all answers
        from what the assumptions allow, which says nothing about whether an assumption is right."""
        result.externals = library.externals(result.key)
        rows = [self.descriptions[n] for n in applying(self.descriptions, result.externals)]
        state = self.state(library, result.key, beside)
        result.described = {d.assumption_id: CallChecks(d.symbol, not_run=without_place(d, state), unchecked=unwatched(d, state))
                            for d in rows}
        try:
            return outside_calls(library, result.key)
        except NotRecorded as e:
            why = str(e)
        # A description that only allows an exception does not say which one.
        described = {
            (d.symbol, argument_letters(d), result_letters(d))
            for d in rows
            if d.returns and not result.described[d.assumption_id].not_run
        }
        for checks in result.described.values():
            checks.not_run = why
        try:
            found = chosen_calls(library, result.key, described)
        except NotRecorded as e:
            result.reason = both_reasons(why, str(e))
            return None
        return found

    def plan(
        self, key: Key, count: int, seed: int, controls: int, *, answers: bool = False, again: Sequence[str] = (),
        beside: Mapping[str, Storage] = NONE,
    ) -> _Plan | Comparison:
        """The inputs and wrong models for a function, or why it can't be compared.

        ``answers`` says that the caller passes on what functions outside the model answered. ``again`` are
        saved inputs to run besides the generated ones. ``beside`` has variables that each input sets although
        the model does not use them, because the caller asks about them."""
        result = Comparison(key, seed=seed)
        t = self.library.translated(key)
        if isinstance(t, Refused):
            result.reason = f"not modeled: {t.reasons[0].construct}"
            return result
        # Those behind a pointer do not count: a case that calls one stays inconclusive.
        externals = {s for k in self.library.direct(key) for s in self._translated(k).externals}
        if externals and not answers:
            result.reason = f"calls {', '.join(sorted(externals)[:3])}, which only an assumption describes"
            return result
        outside = self.outside(self.library, result, beside)
        if outside is None:
            return result
        project = self.library.project
        unit = project.units[t.unit]
        registers = project.registers(t.unit, t.symbol)
        related = []
        for k in self.library.closure(key):
            other = self.library.translated(k)
            if isinstance(other, Translated) and k[0] == t.unit:
                related.append(other.function)
        try:
            used = variables.variables(project.statics, self.state(self.library, key, beside))
            pointees = self.pointees.naming(self.library.given(key))
            generator = Generator(
                unit.module, unit.layout, t.function, related, self.heap(key), seed, used, pointees, t.unit, registers
            )
            cases = generator.generate(count)
            native_shims([(t.function, unit.layout, registers)])
        except NoGenerator as e:
            result.reason = f"no input generator: {e}"
            return result
        saved, before = {}, {}
        others = self.set_besides(key, again)
        for text, case in self.repeated(generator, key, cases, again, result, others.values()):
            saved[len(cases)] = text
            if case.answers and not any(c.chosen for c in outside):
                before[len(cases)], case.answers = case.answers, ""
            cases.append(case)
        names = {x[2:] for c in cases for x in c.names}
        result.looked_up = pointees.asked or bool(names)
        library, module, table = self.with_given(key, names)
        if library is not self.library:
            result.given = tuple(sorted(names - set(self.library.given(key))))
            outside = self.outside(library, result, beside)
            if outside is None:
                return result
        counted = counting_printer()
        self.library.variant(key, "", counted)
        variants, raws = [], []
        other = swapped(library, table, names) if table and controls > 0 else None
        if table and other:
            variants.append(("a pointer leads to another function", print_closed(library, key, other, suffix="Swapped")))
        for n, (name, printer) in enumerate(choose(counted, controls - len(variants))):
            m = self.library.variant(key, f"_control{n}", printer)
            text = m.text.replace("import CxxModel\n", "import CxxModel\nimport CxxModel.Wrong\n", 1)
            raws.append(replace(m, text=text))
            variants.append((name, print_closed(library, key, table, raws[-1]) if table else raws[-1]))
        if not variants:
            variants = wrong_outcomes(t, module)[:controls]
        return _Plan(result, t, module, cases, variants, library, raws, outside, refused(library, key),
                     unanswered(library, key, outside), saved=saved, answered_before=before,
                     words=tuple(generator.words), beside={**beside, **others})

    def set_besides(self, key: Key, again: Sequence[str]) -> dict[str, Storage]:
        """The variables that saved inputs set although the function's model does not use them.

        A search sets those that its statement names. Only the saved inputs set them again. An input with
        a variable that the build no longer has is not read here, and ``Generator.saved`` refuses it."""
        found: dict[str, Storage] = {}
        own = self.state(self.library, key)
        for text in again:
            with contextlib.suppress(Unfit):
                named = {b.kind[len(variables.PREFIX):] for b in read_case(text).buffers if b.kind.startswith(variables.PREFIX)}
                for name in sorted(named - {*own, *found, ERRNO}):
                    if isinstance(row := storage(self.library.project.statics, name), Storage):
                        found[name] = row
        return found

    def repeated(
        self, generator: Generator, key: Key, cases: Sequence[Input], again: Sequence[str], result: Comparison,
        beside: Collection[Storage] = (),
    ) -> Iterable[tuple[str, Input]]:
        """The saved inputs that the function can still take. ``result`` gets the reason for each of the others."""
        statics = self.library.project.statics
        known = {*self.library.given(key), *(x[2:] for c in cases for x in c.names)}
        for text in dict.fromkeys(again):
            try:
                case = generator.saved(text, beside)
                if gone := sorted(x[2:] for x in case.names if x[2:] not in known and not statics.home(x[2:])[0]):
                    raise Unfit(f"it points to {gone[0]}, which no unit defines now")
            except Unfit as e:
                result.repeated[text] = Tried(text, OPEN, f"the saved input does not fit the function: {e}")
                continue
            yield text, case

    def _translated(self, key: Key) -> Translated:
        t = self.library.translated(key)
        assert isinstance(t, Translated)
        return t

    def with_given(self, key: Key, names: Iterable[str]) -> tuple[Library, LeanModule, Table | None]:
        """The library, the model of ``key`` and its table once its pointers can also lead to ``names``.

        A model with a longer table than the published one also gets another name, because both can be
        in use at the same time."""
        known = set(self.library.given(key))
        if set(names) <= known or self.library.table(key) is None:
            return self.library, self.library.entry(key), self.library.table(key)
        wider = sorted(known | set(names))
        library = replace(self.library, given=lambda _: wider, tables={}, closed={})
        table = library.table(key)
        assert table is not None
        library.closed[library.canonical(key)] = print_closed(library, key, table, suffix="Compared")
        return library, library.entry(key), table

    # -- the two runs

    def native(
        self, unit: str, plans: Sequence[_Plan], folder: Path, lines: Iterable[str], *, signs: bool = False
    ) -> tuple[dict[str, Run], Coverage]:
        """Run the cases in both native builds.

        ``signs`` makes functions such as ``memcmp``, whose result C++ leaves open, return what the
        model picks. Only a comparison may ask for that."""
        project = self.library.project
        captured = self.capture.units[unit]
        extra = self.linked_units(unit, plans)
        symbols = self.symbols(unit, extra, plans)
        state = self.variables(plans)
        hidden = variables.shared_names(project.statics, state, [unit, *extra])
        local = [s for s in state.values() if variables.file_local(s) and s.name not in hidden]
        module = project.units[unit].module
        internal = sorted(
            {p.translated.symbol for p in plans if "internal" in p.translated.function.linkage}
            | {s for name, s in symbols.items() if name[2:] != s}
        )
        rows: list[dict[str, Any]] = []
        for n, name in enumerate([unit, *extra]):
            u = self.capture.units[name]
            rows.append(
                {
                    "name": name,
                    "argv": list(u.argv),
                    "cwd": u.cwd,
                    "output": f"unit{n}.o",
                    "globalize": sorted({*(internal if name == unit else []), *(s.symbol for s in local if s.unit == name)}),
                }
            )
        assert captured.ir_path is not None
        layout = project.units[unit].layout
        shims = native_shims([(t.function, layout, project.registers(unit, t.symbol)) for t in (p.translated for p in plans)])
        calls = [p.outside for p in plans]
        stopped = frozenset().union(*(p.refused for p in plans))
        # A function that only its own file knows cannot get a wrapper, because the compiler links its calls.
        ends = [{name for name in p.unrecorded if project.statics.home(name)[1] == name} for p in plans]
        scopes = [sorted({k[1] for k in p.library.closure(p.result.key)}) if p.outside or last else []
                  for p, last in zip(plans, ends, strict=True)]
        numbers = wrappers(calls, stopped, ends)
        covered = sorted({s for scope in scopes for s in scope})
        (folder / CALLS).write_text(
            f"{shims}{native_outside(calls, scopes, stopped, ends)}{native_symbols(symbols, numbers)}"
            f"{variables.native_variables(state, hidden)}"
            f"const bool lx_signs = {'true' if signs else 'false'};\n")
        for file in RUNTIME:
            shutil.copyfile(Path(__file__).resolve().parent / file, folder / file)
        (folder / STRINGS).parent.mkdir(parents=True, exist_ok=True)
        (folder / STRINGS).write_text(STRINGS_TEXT)
        (folder / TREE_HEADER).write_text(TREE_HEADER_TEXT)
        (folder / "cases.txt").write_text("\n".join(lines) + "\n")
        result = native_request(
            self.executor,
            self.capture.source_root,
            folder,
            {
                "operation": "compare",
                "units": rows,
                "sanitize": SANITIZE,
                "runtime": [RUNTIME[0], CALLS],
                "wrapped": WRAPPED,
                "outside": {"address": numbers, "memory": numbers},
                "code": {"address": covered, "memory": covered},
                "libraries": list(LIBRARIES),
                "cases": "cases.txt",
                "allocation_limit_mb": ALLOCATION_LIMIT_MB,
                "timeout": 540,
                # The compared functions come first: at an address with several names, the first in the list counts.
                "coverage_functions": list(dict.fromkeys([
                    *(p.translated.symbol for p in plans),
                    *sorted({k[1] for p in plans for k in p.library.closure(p.result.key)}),
                ])),
                "places": sorted({p.translated.symbol for p in plans}),
                "copies": self.copies(plans),
            },
            [Mount(Path(h), t, True) for h, t in self.capture.mounts.items()],
            "4g",
        )
        if "error" in result:
            raise RuntimeError(f"{result['error']}: {result['detail'][-1500:]}")
        wanted = [f"{n}.{i}" for n, p in enumerate(plans) for i in range(len(p.cases))]
        runs = read_runs(folder / "address.out")
        all_answered("the native address build", wanted, runs)
        runs = {cid: replace(r, symbols=runs["symbols"].symbols) for cid, r in runs.items()}
        if e := result["memory_error"]:
            self.notes.append(f"{unit}: {e['error']}: {e['detail'][-600:]}")
            nothing = Run("harness", e["error"])
            runs = {cid: replace(r, memory=nothing) for cid, r in runs.items()}
        else:
            memory = read_runs(folder / "memory.out")
            all_answered("the native memory build", wanted, memory)
            runs = {cid: replace(r, memory=memory.get(cid)) for cid, r in runs.items()}
        for name in ("address",) if result["memory_error"] else SANITIZE:
            if not is_regular(folder / name):
                raise UnusableFile(f"the native {name} binary is missing or not a regular file")
        return runs, Coverage(result["blocks"], result["paths"], result["taken"], frozenset(result["inlined"]),
                              result["again"], result["tables"])

    def copies(self, plans: Sequence[_Plan]) -> list[tuple[str, str, int, int, int, int]]:
        """The loads of structures with bytes that need no value: function, file, line, column, size, and a
        number with a bit for each byte that does.

        A place where the model also has another load of this size is left out, because the native build
        does not tell the two apart. Its check then stays as it is."""
        found = set()
        for key in {k for p in plans for k in p.library.closure(p.result.key)}:
            t = self.library.translated(key)
            if not isinstance(t, Translated) or not t.copies:
                continue
            unit = self.library.project.units[t.unit]
            loads = Counter((unit.module.location(i.dbg), _load_size(unit.layout, i.ty))
                            for b in t.function.blocks for i in b.instrs if i.op == "load")
            needed: dict[tuple[Any, int], list[int]] = {}
            for dbg, size, parts in t.copies:
                bits = sum(1 << at for off, n in parts for at in range(off, off + n))
                needed.setdefault((unit.module.location(dbg), size), []).append(bits)
            for (place, size), every in needed.items():
                if place and len(set(every)) == 1 and loads[place, size] == len(every) and not loads[place, None]:
                    found.add((t.symbol, *place, size, every[0]))
        return sorted(found)

    def named(self, plans: Sequence[_Plan]) -> dict[str, tuple[str, str]]:
        """The constants and functions that the models name, with the unit and symbol of each."""
        statics = self.library.project.statics
        texts = [p.library.module(k).text for p in plans for k in p.library.closure(p.result.key)]
        found = {("f:" if kind == "code" else "g:") + name
                 for text in (*texts, *(p.module.text for p in plans)) for kind, name in NAMED.findall(text)}
        found |= {name for p in plans for c in p.cases for name in c.names}
        found |= {"g:" + name for rule, names in RULE_CONSTANTS.items() if any(rule in text for text in texts) for name in names}
        return {name: statics.home(name[2:]) for name in sorted(found, key=lambda n: (n[0] != "f", n[2:]))}

    def variables(self, plans: Sequence[_Plan]) -> dict[str, Storage]:
        out: dict[str, Storage] = {}
        for p in plans:
            out |= self.state(p.library, p.result.key, p.beside)
        return out

    @staticmethod
    def state(library: Library, key: Key, beside: Mapping[str, Storage] = NONE) -> Mapping[str, Storage]:
        """The variables that a case of the function sets: those of its model, and those ``beside`` it."""
        return {**variables.with_errno(library.state(key), key[0], library.externals(key)), **beside}

    def symbols(self, unit: str, extra: Sequence[str], plans: Sequence[_Plan]) -> dict[str, str]:
        """The linker symbols to look up, by the name in the model.

        A file-local symbol has to be made global for that, so it needs a name no other unit uses."""
        units = self.library.project.units
        state = self.variables(plans)
        out = {}
        for name, (home, symbol) in self.named(plans).items():
            if name[2:] in state:
                continue  # The table of variables has these.
            if name[2:] == symbol:
                out[name] = symbol
            elif home == unit and symbol:
                if not any(units[u].module.defines_global(symbol) or symbol in units[u].module.defines for u in extra):
                    out[name] = symbol
        return out

    def linked_units(self, unit: str, plans: Sequence[_Plan]) -> list[str]:
        """Other units whose code the functions reach, including code a contract stands in for."""
        out = {home for home, _ in self.named(plans).values() if home}
        replaced: list[Key] = []
        for p in plans:
            out |= {s.unit for s in p.beside.values()}
            for k in p.library.closure(p.result.key):
                t = self._translated(k)
                out.add(k[0])
                replaced += [(k[0], symbol) for symbol in (*t.contracts, *t.endings, *t.externals)]
            table = p.library.table(p.result.key)
            replaced += table.contracts if table else ()
            recorded = {c.name for c in p.outside if not c.chosen}
            replaced += [(unit, name) for name, (unit, _) in table.outside.items() if name in recorded] if table else ()
        return sorted((out | self.library.project.reached(replaced)) - {unit})

    def model(self, plans: Sequence[_Plan], late: Container[str] = ()) -> tuple[dict[str, Run], dict[str, str]]:
        """Run the models. The second result holds modules that Lean rejected.

        ``late`` are the cases that native code did not finish. They cannot tell a wrong model from the right
        one, so only the right one runs, with few steps."""
        entries: list[Entry] = []
        modules: dict[str, str] = {}
        deps: list[str] = []
        lines: list[str] = []
        for n, p in enumerate(plans):
            closure = [p.library.module(k) for k in p.library.closure(p.result.key)]
            fuel = step_limit(p.library, p.result.key)
            registers = self.library.project.registers(p.translated.unit, p.translated.symbol)
            modules |= {m.name: m.text for m in (*closure, *p.raws)}
            deps += [m.name for m in closure]
            for k, m in enumerate([p.module, *(m for _, m in p.variants)]):
                modules[m.name] = m.text
                fn = len(entries)
                entries.append(Entry(p.translated, m, fuel, p.module if k else None, registers))
                lines += [c.line(f"{n}.{i}.{k}", fn) for i, c in enumerate(p.cases) if f"{n}.{i}" not in late]
            if rows := [c.line(f"{n}.{i}.0", len(entries)) for i, c in enumerate(p.cases) if f"{n}.{i}" in late]:
                entries.append(Entry(p.translated, p.module, min(fuel, UNFINISHED_FUEL), None, registers))
                lines += rows
        checked = {name for p in plans for name, checks in p.result.described.items() if not checks.not_run}
        used = [n for n, d in enumerate(self.descriptions) if d.assumption_id in checked]
        modules |= lean_modules(used, self.descriptions, self.leaving_out_throws)
        self.build.add(modules)
        rejected = self.build.compile([*sorted(modules), "CxxModel.Answers"])
        good = [e if e.module.name not in rejected else None for e in entries]
        kept = [e for e in good if e]
        index = {fn: sum(1 for g in good[:fn] if g) for fn, g in enumerate(good) if g}
        if not kept:
            return {}, rejected
        deps = [d for d in deps if d not in rejected]
        driver = self.build.folder / "Driver.lean"
        known = [module_name(n) for n in used if module_name(n) not in rejected]
        driver.write_text(lean_driver(kept, [*deps, *(e.module.name for e in kept)], ALLOCATION_LIMIT_MB << 20, known))
        rows = []
        for ln in lines:
            cid, fn, rest = ln.split(" ", 2)
            if int(fn) in index:
                rows.append(f"{cid} {index[int(fn)]} {rest}")
        full = Run("harness", "Lean ran out of stack or memory on other inputs of this model")
        return self.driven(rows, read_runs, (Run("fuel"), full)), rejected

    def choose(self, plans: Sequence[_Plan]) -> None:
        """Let the model choose the answers of the functions that no run may call, and add them to the cases.

        Only the right model chooses. The native builds and the wrong models get the same answers."""
        found = [(n, p) for n, p in enumerate(plans) if p.chosen]
        if not found:
            return
        modules, deps, entries, rows = {}, [], [], []
        for fn, (n, p) in enumerate(found):
            closure = [p.library.module(k) for k in p.library.closure(p.result.key)]
            modules |= {m.name: m.text for m in (*closure, p.module)}
            deps += [m.name for m in closure]
            registers = self.library.project.registers(p.translated.unit, p.translated.symbol)
            entries.append(Entry(p.translated, p.module, step_limit(p.library, p.result.key), None, registers))
            rows += [replace(c, answers="").line(f"{n}.{i}.{p.result.seed}", fn) for i, c in enumerate(p.cases)]
        used = sorted({d for _, p in found for d in applying(self.descriptions, p.library.externals(p.result.key))
                       if self.descriptions[d].scan is None})
        modules |= lean_modules(used, self.descriptions, self.leaving_out_throws)
        self.build.add(modules)
        rejected = self.build.compile([*sorted(modules), "CxxModel.Choose"])
        good = [str(fn) for fn, e in enumerate(entries) if e.module.name not in rejected]
        rows = [f"{cid} {good.index(fn)} {rest}" for cid, fn, rest in (r.split(" ", 2) for r in rows) if fn in good]
        if not rows:
            return
        entries = [entries[int(fn)] for fn in good]
        words = [found[int(fn)][1].words for fn in good]
        rules = [module_name(n) for n in used if module_name(n) not in rejected]
        imports = [*(d for d in deps if d not in rejected), *(e.module.name for e in entries)]
        text = lean_driver(entries, imports, ALLOCATION_LIMIT_MB << 20, rules, words)
        (self.build.folder / "Driver.lean").write_text(text)
        full = "Lean ran out of stack or memory before it chose an answer"
        answers = self.driven(rows, read_answers, (("", full), ("", f"{full} for other inputs")), CHOICES_PER_COMMAND)
        for n, p in found:
            given = [answers.get(f"{n}.{i}.{p.result.seed}", ("", "")) for i in range(len(p.cases))]
            # A saved input keeps the answers that were saved with it.
            p.unanswered = {i: why for i, (_, why) in enumerate(given) if why and not p.cases[i].answers}
            p.cases = [replace(c, answers=c.answers or text) for c, (text, _) in zip(p.cases, given)]

    def driven(
        self, rows: Sequence[str], read: Callable[[Path], Mapping[str, T]], full: tuple[T, T], most: int = CASES_PER_COMMAND
    ) -> dict[str, T]:
        """What Driver.lean writes for the rows, in two processes with at most ``most`` rows per command.

        With large objects a command can run out of time. The next one then goes on with the rows that are left.
        It does so too if a process ran out of stack or memory. ``full`` has the result of the row where that
        happened, and the one of rows that do not run because it happened to too many others of their model."""
        out: dict[str, T] = {}
        left = list(rows)
        spent: Counter[str] = Counter()
        while left:
            chunk = left[:most]
            half = math.ceil(len(chunk) / 2)
            for part, text in enumerate((chunk[:half], chunk[half:])):
                (self.build.folder / f"cases{part}.txt").write_text("\n".join(text) + "\n" if text else "")
                for name in (f"model{part}.txt", f"said{part}.txt"):
                    (self.build.folder / name).unlink(missing_ok=True)
            # A full stack comes with a long list of the calls on it.
            script = " & ".join(
                f"/opt/lean/bin/lean $LEAN_FLAGS --run Driver.lean cases{k}.txt model{k}.txt 2>&1"
                f" | {{ head -c 2000; tail -c 1000; }} > said{k}.txt" for k in (0, 1)
            )
            done = self.build.run(["/bin/bash", "-c", f"{script} ; wait"])
            said, went_on = "", False
            for part, asked in enumerate((chunk[:half], chunk[half:])):
                file, text = self.build.folder / f"model{part}.txt", self.build.folder / f"said{part}.txt"
                got = dict(read(file)) if os.path.lexists(file) else {}
                words = read_left_file(text).decode("utf-8", "replace") if os.path.lexists(text) else ""
                stopped = FULL.search(words) is not None
                last = next(reversed(got), "").removesuffix("~")
                # More lines of this case may have been about to follow.
                if got and (getattr(got[last], "status", "") == "ub" and f"{last}~" not in got if stopped else done.status == "timeout"):
                    got = {name: x for name, x in got.items() if name.removesuffix("~") != last}
                out |= got
                if stopped and (at := next((r for r in asked if r.split(" ", 1)[0] not in got), None)):
                    name, model, _ = at.split(" ", 2)
                    out[name], went_on = full[0], True
                    spent[model] += 1
                said += words
            missing = [r for r in chunk if r.split(" ", 1)[0] not in out]
            if not went_on and (done.status != "timeout" or len(missing) > LEAST_PROGRESS * len(chunk)):
                all_answered("the Lean driver", [r.split(" ", 1)[0] for r in chunk], out, f"{done.status}: {said}{done.stdout}{done.stderr}")
            left = missing + left[most:]
            if went_on:
                over = {r.split(" ", 1)[0]: full[1] for r in left if spent[r.split(" ", 2)[1]] >= MOST_FULL}
                out |= over
                left = [r for r in left if r.split(" ", 1)[0] not in over]
        return out

    # -- comparison

    def printed(self, plans: Sequence[_Plan]) -> dict[str, tuple[str, LeanModule]]:
        """Every module that can blame a site, by the name it uses, with its unit."""
        table: dict[str, tuple[str, LeanModule]] = {}
        for p in plans:
            for k in p.library.closure(p.result.key):
                m = p.library.module(k)
                table[m.name.removeprefix("Model.")] = (p.library.canonical(k)[0], m)
            for m in p.raws:
                table[m.name.removeprefix("Model.")] = (p.translated.unit, m)
        return table

    def unwatched(self, plans: Sequence[_Plan]):
        """Tells why the memory build misses an indeterminate value at a site. It does not look at what
        ``printf`` reads, and takes what an atomic update reads as initialized."""
        table = self.printed(plans)
        updates: set[tuple[str, int]] = set()
        for p in plans:
            for k in map(p.library.canonical, p.library.closure(p.result.key)):
                t = p.library.translated(k)
                assert isinstance(t, Translated)
                updates |= {(k[0], int(m[1])) for m in map(_UPDATE.search, t.function.lines) if m}

        def why(site: tuple[str, int]) -> str:
            if site[0] not in table:
                return ""
            unit, m = table[site[0]]
            if site[1] in m.prints:
                return PRINTING
            return ATOMIC if (unit, m.sites[site[1]]) in updates else ""

        return why

    def prints(self, plans: Sequence[_Plan]):
        table = self.printed(plans)
        return lambda site: site[0] in table and site[1] in table[site[0]][1].prints

    def locate(self, plans: Sequence[_Plan]):
        project = self.library.project
        table = self.printed(plans)

        def locate(site: tuple[str, int]) -> tuple[str, int] | None:
            if site[0] not in table:
                return None
            unit, m = table[site[0]]
            found = project.units[unit].module.location(m.sites[site[1]])
            return (found[0], found[1]) if found else None

        return locate

    def compare(
        self, unit: str, symbols: Sequence[str], count: int, seed: int, controls: int = 12,
        again: Mapping[str, Sequence[str]] = MappingProxyType({}),
    ) -> list[Comparison]:
        """Compare functions of one unit. Functions that cannot be compared come back with a reason.

        ``again`` has the saved inputs that must run besides the generated ones, by symbol."""
        planned = [self.plan((unit, s), count, seed, controls, answers=True, again=again.get(s, ())) for s in symbols]
        plans = [p for p in planned if isinstance(p, _Plan)]
        out = [p for p in planned if isinstance(p, Comparison)]
        if not plans:
            return out
        folder = self.work / hashlib.sha256(unit.encode()).hexdigest()[:12]
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(parents=True)
        start = time.monotonic()
        with self.build.one_turn():
            self.choose(plans)
        lines = [c.line(f"{n}.{i}", n) for n, p in enumerate(plans) for i, c in enumerate(p.cases)]
        native, coverage = self.native(unit, plans, folder, lines, signs=True)
        for n, p in enumerate(plans):
            if p.chosen:
                continue
            p.cases = [replace(c, answers=recorded(native[f"{n}.{i}"])) for i, c in enumerate(p.cases)]
        with self.build.one_turn():
            model, rejected = self.model(plans, {cid for cid, run in native.items() if out_of_time(run)})
        seconds = (time.monotonic() - start) / len(plans)
        binaries = binary_digests(folder)
        locate, blind = self.locate(plans), (self.unwatched(plans), self.prints(plans))
        for n, p in enumerate(plans):
            p.result.seconds, p.result.binaries = seconds, binaries
            p.result.arguments = (*self.capture.units[unit].argv, *SANITIZE["address"])
            if p.module.name in rejected:
                p.result.reason = f"Lean rejected the model: {rejected[p.module.name][:600]}"
            else:
                self.score(n, p, native, model, locate, blind, rejected, coverage)
            for k, d in enumerate(self.descriptions):
                checks = p.result.described.get(d.assumption_id)
                if checks and (why := p.result.reason or rejected.get(module_name(k))):
                    checks.not_run = why if p.result.reason else f"Lean rejected the description: {why[:600]}"
            out.append(p.result)
        return out

    def score(
        self,
        n: int,
        p: _Plan,
        native: Mapping[str, Run],
        model: Mapping[str, Run],
        locate,
        blind,
        rejected: Mapping[str, str],
        coverage: Coverage,
    ) -> None:
        r = p.result
        missing = Run("harness", "no result line")
        transcript = [{"function": list(r.key), "seed": r.seed, "native": r.binaries}]
        if r.given:
            transcript[0]["given"] = list(r.given)
        contracts = p.library.replaced(r.key)
        result = self.library.project.registers(p.translated.unit, p.translated.symbol).result
        used = frozenset(i for at, size in (result.ranges if result else ()) for i in range(at, at + size))
        outside = frozenset(c.symbol for c in p.outside)
        #: No rule for a library function changes errno, but the real function may, so its last value says nothing.
        sets_errno = not p.library.contracts(r.key) <= LEAVES_ERRNO
        differs: set[int] = set()
        unseen: set[int] = set()
        detected: dict[int, str] = {}
        counted: list[str] = []
        answered = r.chosen if p.chosen else r.recorded
        answered.update(dict.fromkeys([*(c.name for c in p.outside), *p.unrecorded], 0))
        running = _Running(p, coverage)
        answers: defaultdict[tuple[str, str, str], Used] = defaultdict(Used)
        different: dict[frozenset[int] | None, Tried] = {}
        symbol, own = p.translated.symbol, p.library.module(r.key).name.removeprefix("Model.")
        places = Places(coverage.tables.get(symbol), catches(p))
        transcript += [{"again": _digest(x.case), "result": x.result, "why": x.why} for x in r.repeated.values()]
        for i, case in enumerate(p.cases):
            there = native.get(f"{n}.{i}", missing)
            private = frozenset(b for b, x in enumerate(case.buffers) if x.private)
            at = variables.places(case)
            if sets_errno:
                private |= {b for name, b in at.items() if name == variables.PREFIX + ERRNO}
            unanswered = p.unanswered.get(i, "")
            context = Case(
                len(case.buffers) - len(at), private, contracts, locate, at, *blind, used, outside, unanswered
            )

            def verdict(k: int, there: Run = there, i: int = i, context: Case = context) -> Verdict:
                mine = model.get(f"{n}.{i}.{k}", missing)
                return judge(there, mine, model.get(f"{n}.{i}.{k}~"), context)

            v = verdict(0)
            r.cases += 1
            here = model.get(f"{n}.{i}.0", missing)
            kinds = (here.kind, native_kind(there))
            row = {"case": case.line(str(i), 0), "result": v.result, "why": v.why, "kinds": list(kinds)}
            fits = [(self.descriptions[d].assumption_id, *rest) for d, *rest in check_calls(there, here, context)]
            # Lean reports on the descriptions of every function in the group.
            fits = [x for x in fits if x[0] in r.described and not r.described[x[0]].not_run]
            # The real function answers again when a later comparison repeats the input.
            text = replace(case, answers="").line("case", 0) if any(x[2] == "contradicted" for x in fits) else ""
            for assumption, call, result, clause, seen in fits:
                r.described[assumption].add(text, call, result, clause, seen)
            row["calls"] = [list(x) for x in fits]
            if (text := p.saved.get(i)) is not None:
                row["again"] = _digest(text)
                same = case.answers == p.answered_before.get(i, case.answers)
                sure, possible = running.of(f"{n}.{i}")
                r.repeated[text] = replace(tried(text, v, same), sure=sure, possible=possible)
            transcript.append({k: x for k, x in row.items() if x and x != ["", ""]})
            if v.result == "value":
                r.values += 1
            elif v.result == "error":
                r.errors[v.why] += 1
                r.kinds[kinds] += 1
            elif v.result == "inconclusive":
                r.inconclusive[v.why] += 1
                r.undecided[here.kind, v.why] += 1
            elif v.result == "failed":
                r.failed[v.why] += 1
            else:
                r.mismatch_count += 1
                if len(r.mismatches) < 20:
                    r.mismatches.append((case.line(str(i), 0), v.why))
                text = case.line("case", 0)
                taken = coverage.taken.get(f"{n}.{i}")
                way = None if taken is None else frozenset(coverage.paths[taken])
                if text not in r.repeated and (way not in different or len(text) < len(different[way].case)):
                    different[way] = Tried(text, DIFFERS, v.why, *running.of(f"{n}.{i}"))
            # Only agreement is evidence, so no other case adds to the coverage.
            if v.result in ("value", "error"):
                counted.append(f"{n}.{i}")
                places.add(coverage.path(symbol, f"{n}.{i}"), here.status,
                           stop_line(here, there, own, symbol, locate, contracts))
                answered.update(c.detail.split()[0] for c in there.calls if c.answer)
                if p.chosen:
                    names = {b: name[len(variables.PREFIX):] for name, b in at.items()}
                    before = 0
                    for a in answer_texts.read_answers(case.answers)[:len(here.calls)] if case.answers else ():
                        answers[a.symbol, a.arguments, a.results].add(a, before, names)
                        before += len(a.new)
            for k in [k for k in range(1, len(p.variants) + 1) if k not in detected and not out_of_time(there)]:
                shown = [visible(model.get(cid, missing), model.get(cid + "~"), context.buffers)
                         for cid in (f"{n}.{i}.0", f"{n}.{i}.{k}")]
                # Two models can stop at bad pointers on one line and still differ in what follows.
                apparent = not same_outcome(*shown, locate)
                other = apparent or not same_outcome(here, model.get(f"{n}.{i}.{k}", missing), locate)
                if v.result == "failed":
                    other = False  # The native side did not run, so nothing could tell them apart.
                w = verdict(k).result if v.result in ("value", "error") else v.result
                # A model that never ends fails its comparison, so that catches the fault as well.
                endless = w == "failed" and shown[1].status == "fuel"
                if v.result in ("value", "error") and (w == "mismatch" or endless):
                    detected[k] = verdict(k).why
                elif other:
                    (differs if apparent and w != "inconclusive" else unseen).add(k)
        for k, (name, m) in enumerate(p.variants, 1):
            if m.name in rejected:
                r.controls.append(ControlResult(name, False, True, "Lean rejected the wrong model"))
            else:
                seen = k in detected or k in differs
                r.controls.append(ControlResult(name, k in detected, seen, detected.get(k, ""), k in unseen and not seen))
        r.covered, r.regions, r.lines_missed = coverage.of(symbol, counted)
        r.places, r.returned = places.lines(), places.returned
        r.differences = _telling(different.values())
        if p.chosen:
            pointers = variables.with_pointers(self.library.project.statics, self.state(p.library, r.key, p.beside))
            for d in self.descriptions:
                shape = (d.symbol, argument_letters(d), result_letters(d))
                if d.assumption_id in r.described and (left := untried(d, pointers, answers[shape])):
                    r.untried[d.assumption_id] = left
        summary = describe(r)
        transcript.append({"summary": {k: x for k, x in summary.items() if k not in ("unit", "symbol", "examples")}})
        r.transcript = "".join(json.dumps(x, sort_keys=True, separators=(",", ":")) + "\n" for x in transcript)
        r.transcript_sha256 = hashlib.sha256(r.transcript.encode()).hexdigest()


def _telling(found: Iterable[Tried]) -> list[Tried]:
    """The smallest differences, and for each kind of difference the smallest one before any second one."""
    kinds: Counter[str] = Counter()
    rows = []
    for one in sorted(found, key=lambda x: (len(x.case), x.case)):
        kind = re.sub(r"\d+", "", one.why)
        rows.append((kinds[kind], one))
        kinds[kind] += 1
    return [x for _, x in sorted(rows, key=lambda row: row[0])[:DIFFERENCES]]


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def tried(text: str, verdict: Verdict, same_answers: bool) -> Tried:
    """What the verdict on a repeated input says about the difference that was saved with it."""
    if verdict.result == "mismatch":
        return Tried(text, DIFFERS, verdict.why)
    if verdict.result not in ("value", "error"):
        return Tried(text, OPEN, verdict.why)
    if not same_answers:
        return Tried(text, OPEN, "functions outside the model answered differently than when the input was saved")
    return Tried(text, AGREED)


def swapped(library: Library, table: Table, names: Iterable[str]) -> Table | None:
    """The table with two functions of the same type exchanged, or None if no two can be.

    Functions that the inputs name directly come first, because the cases call them."""
    direct = set(names)
    rows = [e for e in table.entries if e.key]
    rows.sort(key=lambda e: (e.name not in direct, e.name))
    for n, a in enumerate(rows):
        for b in rows[n + 1 :]:
            if a.key != b.key and library.targets[a.name].signature == library.targets[b.name].signature:
                other = {a.name: b.key, b.name: a.key}
                return replace(table, entries=tuple(replace(e, key=other.get(e.name, e.key)) for e in table.entries))
    return None


def catches(p: _Plan) -> bool:
    """Whether the function, or anything it calls, can catch an exception."""
    found = map(p.library.translated, p.library.closure(p.result.key))
    return any(i.op == "landingpad" for t in found if isinstance(t, Translated) for b in t.function.blocks for i in b.instrs)


def describe(r: Comparison) -> dict:
    """A JSON form of a comparison for logs and coverage tables."""
    return {
        "unit": r.key[0],
        "symbol": r.key[1],
        "tested": r.tested,
        "reason": r.reason,
        **({"given": list(r.given)} if r.given else {}),
        "cases": r.cases,
        "values": r.values,
        "errors": dict(sorted(r.errors.items())),
        "kinds": [[*k, n] for k, n in sorted(r.kinds.items())],
        "inconclusive": dict(sorted(r.inconclusive.items())),
        "failed": dict(sorted(r.failed.items())),
        "mismatches": r.mismatch_count,
        "examples": [w for _, w in r.mismatches[:5]],
        "controls": [len(r.wrong_models), sum(c.detected for c in r.wrong_models)],
        "missed": [c.name for c in r.wrong_models if not c.detected],
        "unexercised": r.unexercised,
        "unseen": r.unjudged,
        "coverage": [r.covered, r.regions],
        **({"repeated": dict(sorted(Counter(x.result for x in r.repeated.values()).items()))} if r.repeated else {}),
        **({"recorded": dict(sorted(r.recorded.items()))} if r.recorded else {}),
        **({"chosen": dict(sorted(r.chosen.items()))} if r.chosen else {}),
        **({"described": {k: _checks(x) for k, x in sorted(r.described.items())}} if r.described else {}),
        "lines_missed": r.lines_missed,
        "places": r.places,
        "returned": r.returned,
    }


def _checks(x: CallChecks) -> dict:
    shown = {"not_run": x.not_run, "undecided": dict(sorted(x.undecided.items())), "contradicted": x.contradicted}
    return {"checked": x.checked, "not_covered": x.not_covered, **{k: v for k, v in shown.items() if v}}


def dumps(results: Iterable[Comparison]) -> str:
    return json.dumps([describe(r) for r in results], indent=1)
