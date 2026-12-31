"""Decide whether a native run and a model run of the same case agree.

Both sides print one line per case. The two memories are walked together from the input buffers and
the result, so blocks are matched by how they are reached and never by address.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable, Iterator, Mapping, Set
from dataclasses import dataclass, field, replace
from posixpath import normpath
from types import MappingProxyType

from appsec_review.lean.extract.exceptions import thrown_type

from . import floats
from .repeats import whole

#: Reports of an access outside every live block. A far-off address can hit anything.
WILD = (
    *("-buffer-overflow", "negative-size-param", "insufficient space", "SEGV"),
    *("use-after-poison", "unknown-crash"),
)
#: Reports of an address that wraps around.
WRAPS = ("pointer index expression", "addition of unsigned offset", "subtraction of unsigned offset")
#: What each kind of undefined behaviour looks like in a sanitizer report.
REPORTS: dict[str, tuple[str, ...]] = {
    "signedOverflow": ("signed integer overflow", "negation of"),
    "divByZero": ("division by zero",),
    "divOverflow": ("division of", "signed integer overflow"),
    "shiftAmount": ("shift exponent",),
    "shiftBase": ("left shift of",),
    "nullDeref": ("null pointer", "SEGV"),
    "nullArith": ("to null pointer", "null pointer"),
    "oobRead": WILD,
    "oobWrite": WILD,
    "indexOob": ("out of bounds", *WRAPS),
    "subobjectOob": ("out of bounds", "-buffer-overflow"),
    "noElement": ("no element at this end of a tree",),
    "ptrArith": WRAPS,
    "misaligned": ("misaligned address",),
    "useAfterFree": ("heap-use-after-free",),
    "useAfterScope": ("stack-use-after-scope", "stack-use-after-return"),
    "badFree": ("attempting free on address which was not malloc",),
    "doubleFree": ("attempting double-free",),
    "freeMismatch": ("alloc-dealloc-mismatch", "new-delete-type-mismatch"),
    "overlap": ("param-overlap",),
    # A call of a member function or a constructor passes the object as an argument.
    "nonnullArg": ("null pointer passed as argument", "null pointer returned", "call on null pointer", "SEGV"),
    "badBool": ("is not a valid value for type",),
    "badEnum": ("is not a valid value for type",),
    "floatCast": ("outside the range of representable values",),
    "missingReturn": ("execution reached the end of a value-returning function",),
    "unreachable": ("execution reached an unreachable program point",),
    "writeConst": ("SEGV",),
    # ``__builtin_trap``. AddressSanitizer names the signal it raises.
    "trap": ("ILL ", "TRAP "),
    # libstdc++ marks what cannot happen in a valid std::string this way.
    "libPrecondition": ("execution reached an unreachable program point", "which is not a valid argument"),
}
#: Kinds that no address or undefined-behaviour check reports, with why.
UNOBSERVED = {
    "uninitRead": "reads an indeterminate value",
    "unsignedWrapAssumed": "breaks a no-wrap promise made by the compiler",
    "inexactDiv": "subtracts pointers that are not a whole number of elements apart",
    "ptrArith": "forms a pointer outside its allocation without using it",
    "ptrCompare": "compares pointers into different allocations",
    "subobjectOob": "leaves an array member but stays inside the allocation",
    "indexOob": "forms an out-of-bounds element address without using it",
    "writeConst": "writes to constant storage",
    "libPrecondition": "breaks a library precondition",
}


ATOMIC = "reads an indeterminate value in an atomic update, which the memory build takes as initialized"

PRINTING = "reads an indeterminate value while printing, which the memory build does not check"
PRINTED = "prints text that lies in its own output, which no check reports"
ELSEWHERE = "the check for indeterminate values reports code that is not part of the program"

UNFINISHED = "the run that looks for indeterminate values ended before the function did"

OTHER_PATH = "the run that looks for indeterminate values ended or answered differently"

OUTSIDE_READ = "the check for indeterminate values reports a function outside the model"

UNREADABLE = "the program ended in a way that left no memory to read"
LEFT_UNKNOWN = "nothing shows whether storage was freed that nothing leads to any more"

ANOTHER_ERROR = "the address check stopped at another error, which may come before the read of an indeterminate value"

NO_PLACE = "neither side says where in the source the error is"

NULL_BASE = "computes an address from a null pointer, which no check reports before native uses the address"

#: Source files of the comparison itself. No report blames them.
HARNESS = ("native_runtime.cpp", "native_outside.h", "native_tree.h", "native_calls.cpp")

#: Exit codes of a native run that was stopped from outside: the KILL, ALRM and XCPU signals.
LIMITS = (1009, 1014, 1024)

#: Fill byte of native storage that nothing was written to: blocks of the heap and local variables.
FILL = "be"
#: A pointer in such storage.
NEVER_SET = int.from_bytes(bytes.fromhex(FILL * 8), "little")

#: Functions that end the program, as the model names them: those that call ``abort``, and those that exit.
ABORTS = frozenset({
    "abort", "std::terminate", "__assert_fail", "__assert_perror_fail", "__assert", "__cxa_pure_virtual",
    "__cxa_deleted_virtual", "__stack_chk_fail", "__chk_fail", "__fortify_fail", "_ZSt21__glibcxx_assert_failPKciS0_S0_",
})
EXITS = frozenset({"exit", "_exit", "_Exit", "quick_exit"})


@dataclass
class Region:
    size: int
    live: bool
    #: In the short form of ``repeats.py``. ``bytes`` has all of them.
    data: str
    #: Storage of a constant, as the model prints it.
    constant: bool = False
    links: dict[int, tuple[str, int]] = field(default_factory=dict)
    stack: bool = False
    #: Storage of an exception object.
    exception: bool = False
    #: Natively, the bytes of pointers to memory of a library that the program cannot name.
    library: set[int] = field(default_factory=set)

    def bytes(self) -> str:
        return whole(self.data)


@dataclass
class Run:
    """One parsed result line. ``values`` holds ``("i", value)``, ``("p", (region, offset))``...
    A register that holds a structure is ``("h", bytes)``, where ``??`` stands for a byte without a value.

    A program that ended itself has a ``report`` natively. Its ``regions`` are what it left in memory,
    and the report has a ``state`` only if that could be read."""

    status: str
    detail: str = ""
    values: list[tuple[str, int | str | tuple[str, int] | None]] = field(default_factory=list)
    regions: dict[str, Region] = field(default_factory=dict)
    kind: str = ""
    site: tuple[str, int] | None = None
    report: dict = field(default_factory=dict)
    #: The same case in the native build that stops at the first load of an indeterminate value.
    memory: Run | None = None
    #: Natively, where each constant and function that the model names is; 0 if the build lacks it.
    symbols: Mapping[str, int] = field(default_factory=dict)
    #: Natively, the address in each returned pointer that is not null, by its position in ``values``.
    held: dict[int, int] = field(default_factory=dict)
    #: The calls of functions outside the model, in order. Each is a run that stopped at the call.
    calls: list[Run] = field(default_factory=list)
    #: How many of them the model makes before it stops at undefined behaviour. The run without the checks
    #: that sanitizers cannot make can go on and make more. None if the result line does not say.
    made: int | None = None
    #: Of such a call natively: a run with status ``answer`` or ``lost``. None if it never came back.
    answer: Run | None = None
    #: Of such a call in the model: how it fits each description of the function, as ``Answers.lean`` prints it.
    checks: list[str] = field(default_factory=list)
    #: The size and region of each live block from ``operator new``. None if that is not known, as after
    #: a call to a function outside the model.
    left: tuple[tuple[int, str], ...] | None = None
    #: Whether an exception still counts as being handled.
    handling: bool = False
    #: The message of the exception that left the function, as hexadecimal bytes. None if it is not known,
    #: as for a class that is derived from neither ``std::runtime_error`` nor ``std::logic_error``.
    message: str | None = None


@dataclass(frozen=True)
class Case:
    """What is needed to judge one case besides the two runs. ``private`` buffers are not compared.

    ``variables`` holds the native number of each variable that the case sets, by its name in the
    model. Their numbers follow those of the ``buffers`` other buffers. ``unwatched`` tells why the
    memory build does not check a site; empty if it does. ``prints`` tells whether a site is a call
    of the ``printf`` family. ``used`` are the bytes that members use, for a function that returns a
    structure with other bytes in a register."""

    buffers: int
    private: frozenset[int]
    contracts: Set[str]
    locate: Callable[[tuple[str, int]], tuple[str, int] | None]
    variables: Mapping[str, int] = field(default_factory=dict)
    unwatched: Callable[[tuple[str, int]], str] = lambda site: ""
    prints: Callable[[tuple[str, int]], bool] = lambda site: False
    used: frozenset[int] = frozenset()
    #: Functions outside the model whose calls the native build records.
    outside: Set[str] = frozenset()
    #: Why the model chose no answer for its last call, if the case brings its answers along.
    unanswered: str = ""


@dataclass(frozen=True)
class Verdict:
    """``result`` is ``value``, ``error``, ``mismatch``, ``inconclusive`` or ``failed``."""

    result: str
    why: str = ""


def _regions(words: list[str]) -> dict[str, Region]:
    """Read ``R <region> <kind> <size> <live> <bytes> {<offset> <region> <offset>}* ]`` repeated.

    ``<offset> ** <count>`` among the pointers says that so many bytes from there on belong to a library."""
    found = {}
    at = 0
    while at < len(words):
        _, name, kind, size, live, data = words[at : at + 6]
        at += 6
        region = found[name] = Region(
            int(size), live == "1", "" if data == "-" else data, kind == "c", stack=kind == "s", exception=kind == "e"
        )
        while words[at] != "]":
            start, to, n = int(words[at]), words[at + 1], int(words[at + 2])
            if to == "**":
                region.library.update(range(start, start + n))
            else:
                region.links[start] = (to, n)
            at += 3
        at += 1
    return found


def _left(run: Run, words: list[str]) -> None:
    """Read ``<handling> {<size> <region>}*``. A region that nothing reached natively is ``-1``."""
    if words:
        run.handling = words[0] == "1"
        run.left = tuple((int(n), r) for n, r in zip(words[1::2], words[2::2], strict=True))


def parse(line: str) -> tuple[str, Run]:
    cid, status, *rest = line.split(" ", 2)
    text = rest[0] if rest else ""
    if status == "report":
        report = json.loads(text)
        return cid, Run("report", report=report, regions=_regions(report.get("state", "").split()))
    if status == "ub":
        kind, fn, site, *made = text.split(" ")
        return cid, Run("ub", kind=kind, site=(fn, int(site)), made=int(made[0]) if made else None)
    if status == "stuck":
        fn, site, why = text.split(" ", 2)
        return cid, Run("stuck", why, site=(fn, int(site)))
    if status == "aborted":
        why, found, memory = text.partition(" R ")
        return cid, Run("aborted", why, regions=_regions(["R", *memory.split()] if found else []))
    if status == "addresses":
        rows = [x.rpartition("=") for x in text.split()]
        return cid, Run(status, symbols={name: int(at, 16) for name, _, at in rows})
    if status == "answer":
        symbol, shape, end, *more = text.split(" ", 3)
        if end.startswith("t:"):
            text = " ".join((symbol, shape, f"t:{thrown_type(end[2:])}", *more))
    if status not in ("ok", "threw", "call"):
        return cid, Run(status, text)
    text, _, left = text.partition(" L ")
    words = text.split()
    run = Run(status)
    _left(run, left.split())
    at = 0
    if status == "threw":
        run.detail, at = thrown_type(words[0]), 1
    if status == "call":
        run.detail, at = f"{words[0]} {words[1]}", 2
    while at < len(words) and words[at] != "R":
        k = words[at]
        if k == "i":
            run.values.append(("i", int(words[at + 1], 16)))
            at += 2
        elif k == "f":
            bits = None if words[at + 2] == "nan" else int(words[at + 2], 16)
            run.values.append((k + words[at + 1], bits))
            at += 3
        elif k == "p":
            run.values.append(("p", (words[at + 1], int(words[at + 2]))))
            at += 3
        elif k == "h":
            run.values.append(("h", words[at + 1]))
            at += 2
        elif k == "w":
            run.message = "" if words[at + 1] == "-" else words[at + 1]
            at += 2
        elif k[0] == "@":
            run.held[len(run.values) - 1] = int(k[1:], 16)
            at += 1
        else:
            if k != "u":
                run.values.append((k, None))
            at += 1
    run.regions = _regions(words[at:])
    return cid, run


class NotLinked(Exception):
    """The model names a function or constant that is not part of the native build."""


class Unclear(Exception):
    """The two memories show no difference, but at one place nothing tells whether they agree."""


def same_register(native: str, memory: str | None, model: str, used: Set[int], doubts: list[str]) -> str | None:
    """The first difference between two returned structures, or None. ``used`` are the bytes of members.

    ``memory`` is the same register in the native build that knows which bytes were never set. The model
    must agree on that for every byte of a member. The other bytes have no value in the model, whatever
    the compiled code leaves there. ``doubts`` gets the bytes for which nothing tells whether they agree."""
    if len(native) != len(model):
        return "result of a different size"
    skip = 0
    for k in range(len(model) // 2):
        m, n = model[2 * k : 2 * k + 2], native[2 * k : 2 * k + 2]
        unset = None if memory is None else memory[2 * k : 2 * k + 2] == "??"
        where = f"result byte {k}"
        if k not in used:
            if m not in ("??", "**"):
                return f"{where} belongs to no member, but is {m} in the model"
        elif m == "**":
            if n != FILL:
                doubts.append(f"{where} belongs to a library in the model")
        elif m == "??":
            if unset is False:
                return f"{where} was never set in the model, but it was in native"
        elif unset:
            return f"{where} is {m} in the model, but was never set in native"
        elif size := floats.nan_bytes(model, k):
            if not floats.is_nan(int.from_bytes(bytes.fromhex(native[2 * k : 2 * (k + size)]), "little"), 8 * size):
                return f"{where} starts a NaN in the model, but not in native"
            skip = k + size
        elif k >= skip and m != n:
            return f"{where} is {m} in the model, {n} in native"
    return None


def _whole_pointer(region: Region, data: str, at: int) -> bool:
    """Whether all bytes of the pointer that starts at ``at`` are there. A copy of a buffer can end within one,
    and the rest says nothing that a native run could confirm."""
    return data[2 * at : 2 * at + 16] == "pp" * 8 and not any(k in region.links for k in range(at + 1, at + 8))


def _unlike(model: str, native: str) -> Iterator[int]:
    """The bytes of a block, without long parts in which both sides have the same plain values or nothing was
    ever set."""
    part = 128
    for at in range(0, len(model), part):
        if model[at : at + part].replace("??", FILL) != native[at : at + part]:
            yield from range(at // 2, min(at + part, len(model)) // 2)


def same_memory(
    native: Run, model: Run, buffers: int, private: Set[int],
    variables: Mapping[str, int] = MappingProxyType({}), used: Set[int] = frozenset(),
) -> str | None:
    """The first difference between the two results, or None. ``private`` buffers are skipped.

    A private buffer is an argument that is passed by value. Native code works on a copy of its own, so the
    two are only compared where a pointer leads to that copy.

    A constant or function whose native address is known must be that very one. File-local ones of
    other units and unnamed constants have no known address, and are matched like other blocks, by
    their contents."""
    pair = {str(i): str(i) for i in range(buffers)} | {name: str(i) for name, i in variables.items()}
    back = {n: m for m, n in pair.items()}
    own = {str(i) for i in private if i < buffers}
    for name in own:
        del pair[name]
    queue = list(pair)
    doubts: list[str] = []

    def match(m: tuple[str, int], n: tuple[str, int] | None, held: int | None, where: str) -> str | None:
        name, off = m
        if name[:2] in ("g:", "f:"):
            start = native.symbols.get(name)
            if start:
                if held != start + off:
                    return f"{where}: {name[2:]} + {off} in the model, another address in native"
                if name in variables or name not in model.regions or model.regions[name].constant:
                    return None
            elif start == 0 or name[0] == "f":
                raise NotLinked(name[2:])
        elif name not in model.regions:
            # Only at a call does the model print stack and exception blocks. Natively, a stack address is
            # otherwise in no block.
            there = native.regions.get(n[0]) if n else None
            if there is not None and there.live and not there.stack and not there.exception:
                return f"{where}: native has a block for this pointer, the model does not"
            if n is None and held in (0, NEVER_SET):
                return f"{where}: model has a pointer, native has {'null' if held == 0 else 'never set it'}"
            return None
        if n is None and name in own and held not in (0, NEVER_SET):
            doubts.append(f"{where}: this may lead to native's own copy of an argument, which is not shown")
            return None
        if n is None:
            return f"{where}: model has a pointer, native does not"
        found = model.regions.get(name)
        if found is not None and found.exception and found.live and (
            not native.regions[n[0]].exception or set(found.bytes()) <= {"*"}
        ):
            doubts.append(f"{where}: the model does not know what the exception object of a library holds")
            return None
        if off != n[1]:
            return f"{where}: pointer offset {off} in the model, {n[1]} in native"
        if name in own and n[0] == name:
            return None  # An input that points to the original of the argument, which native never changes.
        if pair.setdefault(name, n[0]) != n[0] or back.setdefault(n[0], name) != name:
            return f"{where}: pointer to a different block"
        if name not in queue:
            queue.append(name)
        return None

    if len(native.values) != len(model.values):
        return "different number of results"
    memory = native.memory
    if memory is None or memory.status != "ok" or not same_path(native, memory):
        memory = None  # Another path says nothing about this one, and judge_quiet names the problem.
    for i, ((nk, nv), (mk, mv)) in enumerate(zip(native.values, model.values, strict=True)):
        if mk == nk == "h":
            why = same_register(str(nv), str(memory.values[i][1]) if memory else None, str(mv), used, doubts)
            if why:
                return why
        elif mk == nk and mk in ("f32", "f64") and mv is None:
            if not floats.is_nan(nv, int(mk[1:])):
                return f"result is a NaN in the model, {nv:#x} in native"
        elif mk[0] == "f" and (nk, nv) != (mk, mv):
            return f"result {mk} {mv!r} in the model, {nk} {nv!r} in native"
        elif mk == "i" or nk == "i":
            if (nk, nv) != (mk, mv):
                return f"result {mv!r} in the model, {nv!r} in native"
        elif mk == "p":
            assert isinstance(mv, tuple)
            held = 0 if nk == "n" else native.held.get(i)
            why = match(mv, nv if isinstance(nv, tuple) else None, held, "result")
            if why:
                return why
        elif nk != mk:
            return f"result {mk} in the model, {nk} in native"
    at = 0
    while at < len(queue):
        name = queue[at]
        at += 1
        if name in variables and int(pair[name]) in private:
            continue
        m, n = model.regions.get(name), native.regions.get(pair[name])
        if m is None and name in variables:
            return f"variable {name[2:]} is missing in the model"
        if m is None and name.isdigit():
            continue  # A buffer. If the run ended in a way that shows memory, all of them are there.
        if m is None:
            doubts.append(f"the model does not show what the constant {name[2:]} holds")
            continue
        if n is None:
            return f"block {name} is missing in native"
        if m.live != n.live:
            return f"block {name} is {'live' if m.live else 'freed'} in the model only"
        if not m.live:
            continue
        if m.size != n.size:
            return f"block {name} has {m.size} bytes in the model, {n.size} in native"
        model_bytes, native_bytes = m.bytes(), n.bytes()
        skip = 0
        for k in _unlike(model_bytes, native_bytes):
            b = model_bytes[2 * k : 2 * k + 2]
            if k in m.links and _whole_pointer(m, model_bytes, k):
                held = int.from_bytes(bytes.fromhex(native_bytes[2 * k : 2 * k + 16]), "little")
                why = match(m.links[k], n.links.get(k), held, f"block {name} byte {k}")
                if why:
                    return why
                skip = k + 8
            if n_nan := floats.nan_bytes(model_bytes, k):
                raw = bytes.fromhex(native_bytes[2 * k : 2 * (k + n_nan)])
                if not floats.is_nan(int.from_bytes(raw, "little"), 8 * n_nan):
                    return f"block {name} byte {k} starts a NaN in the model, but not in native"
                skip = k + n_nan
            if k < skip or b in ("pp", "nn", "n4", "n8"):
                continue
            held_byte = native_bytes[2 * k : 2 * k + 2]
            if b == "**":
                # Belongs to a library: a pointer that the program cannot name, or a byte that was not set yet.
                if held_byte == FILL or k in n.library:
                    continue
                if n.stack and held_byte == "00":
                    doubts.append(f"block {name} byte {k} is 0 in native and belongs to a library in the model")
                    continue
                return f"block {name} byte {k} belongs to a library in the model, but is {held_byte} in native"
            if b == "??" and m.constant:
                continue  # Padding, which the compiler fills as it likes.
            if b == "??" and n.stack and held_byte == "00":
                # A constant that was copied has zeros as its padding. A lost store of 0 looks the same.
                doubts.append(f"block {name} byte {k} is 0 in native and was never set in the model")
                continue
            if b == "??":
                b = FILL  # The native side fills indeterminate storage, so a missed write shows.
            if b != held_byte:
                return f"block {name} byte {k} is {b} in the model, {held_byte} in native"
    if model.left is None or native.left is None:
        if model.status in ("ok", "threw") and any(x.isdigit() and x not in pair and x not in own for x in model.regions):
            doubts.append(LEFT_UNKNOWN)
        if doubts:
            raise Unclear(doubts[0])
        return None
    if model.handling != native.handling:
        return f"an exception is still being handled in {'the model' if model.handling else 'native'} only"
    mine = sorted(size for size, name in model.left if name not in pair and name not in own)
    theirs = sorted(size for size, name in native.left if name not in back)
    if mine != theirs:
        return f"heap blocks that nothing leads to any more: sizes {mine} in the model, {theirs} in native"
    if doubts:
        raise Unclear(doubts[0])
    return None


def same_outcome(a: Run, b: Run, locate: Callable[[tuple[str, int]], tuple[str, int] | None]) -> bool:
    """Whether two model runs ended the same way. A native report names a line, so sites on one line are equal."""
    ends = [
        (r.status, r.detail, r.message, r.values, r.regions, r.handling, r.kind, r.site and locate(r.site))
        for r in (a, b)
    ]
    return ends[0] == ends[1] and [*map(_asked, a.calls)] == [*map(_asked, b.calls)]


def _asked(call: Run) -> tuple:
    """What a call to a function outside the model passed, and the memory it saw."""
    return call.detail, call.values, call.regions


def visible(model: Run, relaxed: Run | None, buffers: int) -> Run:
    """The part of a model run that a native run can show. ``buffers`` is the number of buffers of the case.

    The model stops where a bad pointer is formed. No sanitizer checks that, so natively only what
    follows counts. The memory build does check reads of indeterminate values.

    A program that ended itself does not say natively which heap blocks are left, so those that nothing
    leads to any more are left out."""
    hidden = model.status == "ub" and model.kind in UNOBSERVED and model.kind != "uninitRead"
    run = relaxed if hidden and relaxed is not None else model
    if run.status != "aborted":
        return run
    seen = [name for name in run.regions if not name.isdigit() or int(name) < buffers]
    for name in seen:
        seen += dict.fromkeys(x for x, _ in run.regions[name].links.values() if x in run.regions and x not in seen)
    return replace(run, regions={name: run.regions[name] for name in seen})


_ADDRESS = re.compile(r"0x[0-9a-f]+")
#: AddressSanitizer names the signal of a program that stopped itself: ``abort`` or a trap instruction.
_STOPPED = re.compile(r"(?:ABRT|ILL|TRAP) ")
#: A jump to address 0. The comparison build links only the units it needs, and a missing one is 0.
_UNLINKED = re.compile(r"^SEGV .*\(pc 0x0+ ")
#: The address of a crash.
_CRASHED_AT = re.compile(r"^SEGV on unknown address (0x[0-9a-f]+)")
#: No object lies below this address.
LOWEST = 1 << 16
_NOT_NULL = re.compile(r"null pointer passed as argument (\d+), which is declared to never be null")
NOT_BUILT = "native called a function that is not part of the comparison build"
_KIND_END = re.compile(r" on (?:unknown )?address\b|: | \(")


def _said(report: dict) -> str:
    """The start of a report without addresses, which change from run to run."""
    return _ADDRESS.sub("0x?", report.get("message", ""))[:200]


def ended_itself(report: dict) -> bool:
    """Whether the native program stopped on purpose, by a failed assertion or a call to ``exit``."""
    tool = report.get("tool")
    if tool == "signal":
        return report.get("code", 0) - 1000 in (4, 5, 6)
    return tool == "exit" or (tool == "asan" and bool(_STOPPED.match(report.get("message", ""))))


def how_ended(report: dict) -> str:
    """How a program that ended itself did so: ``abort``, ``exit``, or ``trap`` for an instruction that stops it."""
    if report.get("tool") == "exit":
        return "exit"
    aborted = report.get("code") == 1006 if report.get("tool") == "signal" else report.get("message", "").startswith("ABRT")
    return "abort" if aborted else "trap"


def native_kind(run: Run) -> str:
    """What the native run reported, such as ``heap-buffer-overflow (write)``; empty without a report.

    Use this, not the model's kind, to say which fault an input shows. A call can break two rules at
    once, and the model and the sanitizer do not check them in the same order.
    """
    from_run = run if run.status == "report" else run.memory
    if from_run is None or from_run.status != "report":
        return ""
    report = from_run.report
    if report.get("tool") in ("signal", "exit", "broken"):
        return str(report["tool"])
    kind = re.sub(r"\d+", "N", _KIND_END.split(_said(report))[0]).strip()[:120]
    return f"{kind} ({report['access']})" if "access" in report else kind


def near_null(report: dict) -> bool:
    """Whether the program crashed at an address that is a null pointer plus a small offset."""
    at = _CRASHED_AT.match(report.get("message", ""))
    return at is not None and int(at[1], 16) < LOWEST


def report_location(report: dict, contracts: Set[str]) -> tuple[str, int] | None:
    """The source line a report blames. Frames of code that a contract stands in for are skipped.

    The harness has a ``main`` of its own below every frame of the target, which may also have one.
    UndefinedBehaviorSanitizer spells a file as the compile command or the ``#include`` does, for example
    ``../src/a.c``. The frames have its full name."""
    frames = [f for f in report.get("frames", []) if not f[1].endswith(HARNESS)]
    inner = max((i + 1 for i, f in enumerate(frames) if f[0] in contracts), default=0)
    if report.get("file") and not inner:
        name = "".join(f"/{part}" for part in normpath(report["file"]).split("/") if part not in ("", ".", ".."))
        return next((f[1] for f in frames if f[1].endswith(name)), report["file"]), int(report["line"])
    for _, file, line in frames[inner:]:
        if file and line and "compiler-rt" not in file and file != "??":
            return file, line
    return None


def out_of_time(native: Run) -> bool:
    """Whether the native run was stopped at its limit, so that nobody knows how it would have ended."""
    return native.status == "report" and native.report.get("code") in LIMITS


def judge(native: Run, model: Run, relaxed: Run | None, case: Case) -> Verdict:
    """Compare one case. ``relaxed`` is the model run without the checks sanitizers cannot make."""
    try:
        return _judge(native, model, relaxed, case)
    except NotLinked as e:
        return Verdict("inconclusive", f"the native build has no {e}")
    except Unclear as e:
        return Verdict("inconclusive", str(e))


def _judge(native: Run, model: Run, relaxed: Run | None, case: Case) -> Verdict:
    if native.status == "harness" or model.status == "harness":
        return Verdict("failed", native.detail or model.detail)
    if native.status == "report" and native.report.get("tool") == "broken":
        return Verdict("inconclusive", "the sanitizer failed one of its own checks")
    timed_out = out_of_time(native)
    if timed_out and model.status != "fuel" and native.calls and native.calls[-1].answer is None:
        # The program waits in a function outside the model. That is no difference if the model calls it too.
        found = judge_calls(native, model, case)
        if found:
            return found
    if model.status == "fuel" or timed_out:
        if model.status == "fuel" and timed_out:
            return Verdict("inconclusive", "neither side finished within its limit")
        if native.status == "report" and "stack-overflow" in native.report.get("message", ""):
            # The model has no stack. Its limit says nothing about how much of it the program needs.
            return Verdict("inconclusive", "the model ran out of steps, native ran out of stack")
        why = "the model ran out of steps" if model.status == "fuel" else "native reached its time or memory limit"
        return Verdict("failed", why)
    if native.calls or model.calls:
        found = judge_calls(native, model, case)
        if found:
            return found
    if model.status == "stuck":
        return Verdict("inconclusive", f"the model does not describe this step: {model.detail[:200]}")
    if model.status == "ub":
        return judge_error(native, model, relaxed, case)
    if native.status == "refused":
        return Verdict("mismatch", f"native calls {native.detail}, the model does not")
    if native.status == "report":
        if model.status == "aborted" and ended_itself(native.report):
            return judge_stop(native, model, case)
        if _UNLINKED.search(native.report.get("message", "")):
            return Verdict("failed", NOT_BUILT)
        return Verdict("mismatch", f"native reports {_said(native.report)!r}, model does not")
    if model.status != native.status:
        return Verdict("mismatch", f"model {model.status}, native {native.status}")
    if model.status == "threw" and model.detail != native.detail:
        return Verdict("mismatch", f"model throws {model.detail}, native {native.detail}")
    if None not in (model.message, native.message) and model.message != native.message:
        texts = [bytes.fromhex(str(x.message)).decode("latin-1") for x in (model, native)]
        return Verdict("mismatch", f"the exception says {texts[0]!r} in the model, {texts[1]!r} in native")
    why = same_memory(native, model, case.buffers, case.private, case.variables, case.used)
    if why:
        return Verdict("mismatch", why)
    return judge_quiet(native, case) or Verdict("value")


def judge_calls(native: Run, model: Run, case: Case) -> Verdict | None:
    """Compare the calls that leave the model: the function, its arguments, and memory at that point.

    None if they agree and every answer is known, so that the rest of the two runs can be compared. A call
    through a pointer can lead to a function that is not recorded, so nothing after it can be compared.

    Where the model stops at an error, native may have made more calls. ``judge_error`` decides whether it
    could, because that depends on what the check for this kind of error sees."""
    for n, there in enumerate(native.calls):
        if unknown := unrecorded(model, n, case):
            return unknown
        name = there.detail.split()[0]
        if n >= len(model.calls):
            if model.status in ("ub", "stuck"):
                return None
            return Verdict("mismatch", f"native calls {name} (call {n}), the model does not")
        why = call_difference(n, native, model, case)
        if why:
            return Verdict("mismatch", why)
        if there.answer is None:
            return Verdict("inconclusive", case.unanswered or f"{name} did not come back from the call")
        if there.answer.status == "lost":
            return Verdict("inconclusive", f"no answer can hold what {name} did: {there.answer.detail}")
    if unknown := unrecorded(model, len(native.calls), case):
        return unknown
    if len(model.calls) > len(native.calls):
        extra = model.calls[len(native.calls)]
        name = extra.detail.split()[0]
        if forbids_null(native.report, extra):
            return Verdict("inconclusive", f"{name} must not get this null pointer, which only the assumption about it can say")
        return Verdict("mismatch", f"the model calls {name} (call {len(native.calls)}), native does not")
    return None


def unrecorded(model: Run, n: int, case: Case) -> Verdict | None:
    """The verdict if the model's call number ``n`` leads to a function whose calls are not recorded."""
    name = model.calls[n].detail.split()[0] if n < len(model.calls) else ""
    if not name or name in case.outside:
        return None
    return Verdict("inconclusive", f"the answer of {name} is not recorded")


def call_difference(n: int, native: Run, model: Run, case: Case) -> str | None:
    """How call number ``n`` differs on the two sides that both make it, or None."""
    there, mine = native.calls[n], model.calls[n]
    if mine.detail != there.detail:
        return f"call {n} is {mine.detail} in the model, {there.detail} in native"
    at = f"at the call of {there.detail.split()[0]} (call {n}), "
    try:
        why = same_memory(replace(there, symbols=native.symbols), mine, case.buffers, case.private, case.variables)
    except Unclear as e:
        raise Unclear(f"{at}{e}") from None
    return f"{at}{why}" if why else None


def forbids_null(report: dict, call: Run) -> bool:
    """Whether the native program stopped at this call because the function is declared to take no null there.

    The check runs before the call. The model leaves the function outside, so it does not make it."""
    found = _NOT_NULL.match(report.get("message", ""))
    at = int(found[1]) - 1 if found else -1
    return 0 <= at < len(call.values) and call.values[at][0] == "n"


def same_path(native: Run, memory: Run) -> bool:
    """Whether the memory build seems to have done the same as the other build, so that it ran the same code.

    It reuses freed storage, so where C++ leaves the comparison of two pointers open it can get another
    answer. Only the end and the results are compared, because storage differs for the same reason. Of a
    result it only matters whether it is 0 or null: ``std::string::compare`` is free in the rest. A
    structure in a register must be the same, apart from the bytes that were never set."""
    def seen(run: Run) -> list[bool]:
        return [kind == "n" or value == 0 for kind, value in run.values]

    def alike(a: str, b: str) -> bool:
        return len(a) == len(b) and all("??" in (x, y) or x == y for x, y in zip(re.findall("..", a), re.findall("..", b)))

    structures = [str(v) for k, v in native.values if k == "h"], [str(v) for k, v in memory.values if k == "h"]
    return (native.status, native.detail, seen(native)) == (memory.status, memory.detail, seen(memory)) and (
        len(structures[0]) == len(structures[1]) and all(map(alike, *structures))
    )


def judge_quiet(native: Run, case: Case, stops: bool = False) -> Verdict | None:
    """The model reads no indeterminate value. None if the memory build found none either.

    ``stops`` says that the program ends itself, so the memory build ends the same way."""
    memory = native.memory
    if memory is None:
        return None
    if memory.status in ("ok", "threw"):
        return None if same_path(native, memory) else Verdict("inconclusive", OTHER_PATH)
    if memory.report.get("tool") != "memory":
        return None if stops and ended_itself(memory.report) else Verdict("inconclusive", UNFINISHED)
    if any(f[0] in case.outside for f in memory.report.get("frames", [])):
        return Verdict("inconclusive", OUTSIDE_READ)
    there = report_location(memory.report, case.contracts)
    if there is None:
        return Verdict("inconclusive", ELSEWHERE)
    return Verdict("mismatch", f"native reads an indeterminate value at {there}, model does not")


def judge_stop(native: Run, model: Run, case: Case) -> Verdict:
    """Both programs ended themselves. How they did it and what they did until then must agree too.

    The status that a program exits with is not compared. For a function whose way to end is not known,
    nothing is either."""
    ends = "" if model.detail in case.outside else "abort" if model.detail in ABORTS else "exit" if model.detail in EXITS else ""
    if ends and ends != how_ended(native.report):
        return Verdict("mismatch", f"the program ends by {ends} in the model, by {how_ended(native.report)} in native")
    if "state" not in native.report:
        return Verdict("inconclusive", UNREADABLE)
    why = same_memory(native, model, case.buffers, case.private, case.variables, case.used)
    if why:
        return Verdict("mismatch", f"when the program stops, {why}")
    memory = native.memory
    # The function that ends the program is not modeled, so what it reads is an assumption.
    if memory is not None and any(f[0] == model.detail for f in memory.report.get("frames", [])):
        return Verdict("error")
    return judge_quiet(native, case, stops=True) or Verdict("error")


def judge_load(native: Run, model: Run, case: Case) -> Verdict:
    """The model stopped at a load of an indeterminate value. Only the memory build can confirm it.

    The address build goes on after the load, so only the memory build can say which calls came before it."""
    assert model.site is not None
    memory, here = native.memory, case.locate(model.site)
    if memory is None or memory.status in ("harness", "refused"):
        return Verdict("inconclusive", UNOBSERVED[model.kind])
    unwatched = case.unwatched(model.site)
    if memory.report.get("tool") == "memory":
        there = report_location(memory.report, case.contracts)
        if there is None:
            return Verdict("inconclusive", ELSEWHERE)
        if there != here:
            if unwatched:
                return Verdict("inconclusive", unwatched)
            if any(f[0] in case.outside for f in memory.report.get("frames", [])):
                return Verdict("inconclusive", OUTSIDE_READ)
            return Verdict("mismatch", f"indeterminate value read at {here} in the model, at {there} in native")
        if found := other_calls(memory, model, unwatched):
            return found
        if len(native.calls) > len(model.calls):
            return Verdict("error", model.kind)  # The address build got past the load, and ended after it.
        if native.status == "refused":
            return Verdict("inconclusive", f"native calls {native.detail}, maybe before it reads the indeterminate value")
        if stopped_elsewhere(native, here, case):
            return Verdict("inconclusive", ANOTHER_ERROR)
        return Verdict("error", model.kind)
    if unwatched:
        return Verdict("inconclusive", unwatched)
    # The memory build went past the load, so all calls of the model are behind it.
    if len(memory.calls) > len(model.calls) and (found := other_calls(memory, model)):
        return found
    if memory.status in ("ok", "threw"):
        return Verdict("mismatch", f"model reads an indeterminate value at {here}, native does not")
    return Verdict("inconclusive", UNOBSERVED[model.kind])


def other_calls(memory: Run, model: Run, unwatched: str = "") -> Verdict | None:
    """How the calls that the memory build made differ from those of the model, or None.

    ``judge_calls`` has compared the model's calls with the address build, so a memory build that made others
    took another path: it reuses freed storage, and real functions can answer differently.

    ``unwatched`` tells why the memory build does not check the load at which the model stopped. It then found
    another one on the same line, and the model can be right that its own comes first."""
    theirs, mine = [c.detail for c in memory.calls], [c.detail for c in model.calls]
    if theirs[: len(mine)] != mine:
        return Verdict("inconclusive", OTHER_PATH)
    if len(theirs) == len(mine):
        return None
    if unwatched:
        return Verdict("inconclusive", unwatched)
    name = theirs[len(mine)].split()[0]
    return Verdict("mismatch", f"native calls {name} (call {len(mine)}) before it reads the indeterminate value, the model does not")


def stopped_elsewhere(native: Run, here: tuple[str, int] | None, case: Case) -> bool:
    """Whether the address build reports an error at another place than ``here``.

    The memory build does not check for it and may have passed it, so the model would have to report it first.
    A program that ends itself does so in both builds. When the memory build got to its report, it had not."""
    if native.status != "report" or ended_itself(native.report):
        return False
    return report_location(native.report, case.contracts) != here


def _leaves_blocks(model: Run) -> bool:
    """Whether the model's result holds an address outside the block it was formed from."""
    found = [v for _, v in model.values if isinstance(v, tuple)]
    found += [link for r in model.regions.values() for link in r.links.values()]
    return any(b in model.regions and not 0 <= at <= model.regions[b].size for b, at in found)


def judge_error(native: Run, model: Run, relaxed: Run | None, case: Case) -> Verdict:
    kind = model.kind
    assert model.site is not None
    if kind == "uninitRead":
        return judge_load(native, model, case)
    there, here = report_location(native.report, case.contracts), case.locate(model.site)
    more = len(native.calls) - len(model.calls)
    if native.status == "report":
        text = native.report.get("message", "")
        if any(x in text for x in REPORTS.get(kind, ())):
            if there is None and _UNLINKED.search(text):
                return Verdict("failed", NOT_BUILT)
            if there == here is None:
                return Verdict("inconclusive", NO_PLACE)
            if there == here and not more:
                return Verdict("error", kind)
            if there == here and kind not in UNOBSERVED:
                name = native.calls[len(model.calls)].detail.split()[0]
                return Verdict("mismatch", f"{kind} at {here}, before which native calls {name} (call {len(model.calls)}) "
                                           "and the model does not")
            if kind not in UNOBSERVED:
                return Verdict("mismatch", f"{kind} at {here} in the model, {there} in native")
    if kind in UNOBSERVED:
        if native.status == "report" and any(x in native.report.get("message", "") for x in WRAPS):
            # The sanitizer only sees an address that wraps around, so it passed the model's stop and
            # reports a later one. The relaxed run ignores both.
            return Verdict("inconclusive", UNOBSERVED[kind])
        if relaxed is not None and relaxed.status == "ub" and relaxed.kind in UNOBSERVED:
            if relaxed.kind != "uninitRead":
                return Verdict("inconclusive", UNOBSERVED[kind])
        if relaxed is not None:
            after = judge(native, relaxed, None, case)
            if after.result == "mismatch" and _leaves_blocks(relaxed):
                # Natively such an address is only a number, and it can fall into another block.
                return Verdict("inconclusive", UNOBSERVED[kind])
            if after.result in ("mismatch", "failed"):
                return Verdict(after.result, f"after {kind}: {after.why}")
            if after.result == "error":
                # The model stops at the bad address, the sanitizer at its first use.
                return Verdict("error", f"{relaxed.kind} after {kind}")
        return Verdict("inconclusive", UNOBSERVED[kind])
    if native.status == "report" and kind in ("oobRead", "oobWrite") and "param-overlap" in native.report["message"]:
        # The model checks bounds first and the sanitizer checks overlap first; the call breaks both.
        if there == here and here and not more:
            return Verdict("error", f"{kind}, reported as overlap")
    if native.status == "report" and kind == "nonnullArg" and any(x in native.report["message"] for x in WILD):
        # The model checks for null first and the sanitizer checks bounds first; one argument is null and
        # another range is too short.
        if there == here and here and not more:
            return Verdict("error", f"{kind}, reported as out of bounds")
    if native.status == "report" and kind == "nullArith" and near_null(native.report):
        # No sanitizer checks a null pointer that is converted to a base class further into the object,
        # as in ``map.find(key)->second``. The program goes on until it uses the address.
        if _UNLINKED.search(native.report["message"]):
            return Verdict("failed", NOT_BUILT)
        if there == here and here and not more:
            return Verdict("error", f"{kind}, reported at its use")
        # Nothing says that the crash came after the model's stop, so this is no agreement either.
        return Verdict("inconclusive", NULL_BASE)
    if kind == "overlap" and case.prints(model.site):
        return Verdict("inconclusive", PRINTED)
    said = _said(native.report) if native.status == "report" else "no error"
    return Verdict("mismatch", f"model reports {kind} at {here}, native reports {said!r}")
