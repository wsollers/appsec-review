"""Whether the compiled code of a function can return, for functions that a contract says end the program.

A model stops at the call of such a function, so everything after the call counts as never reached.
That is only right if the code really ends the program there. The compiler does not check it. At the end
of a function declared ``noreturn`` it writes ``ret`` or ``unreachable``, whether or not the function gets
there, and it also writes ``ret`` directly after ``llvm.trap``. So neither instruction shows anything alone.

A function ends the program if every way through it stops at a call that ends the program: a function
in ``ENDS``, or a compiled function that passes the same test. What the compiler writes after such a call
does not count. Loops without a way out, and recursion, do not pass. An exception that leaves the function is reported separately and never ruled out: an
empty list only says that none of the calls was found to let one through.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
import posixpath
import re

from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.determination.model import BoundaryBody, BoundaryFunction, ExceptionExit, ReturnReason
from appsec_review.lean.determination.vocabulary import ReturnKind

from .contracts import UBSAN_TRAPS
from .inventory import Key, Origins, Program
from .llir import Function, Instr
from .outcomes import short_name
from .ssa import callee_name, successors
from .translate import JUMPS

#: These end the program at once if the target does not define them itself. ``exit`` is not here: it
#: first runs functions that the program has registered.
ENDS = {"llvm.trap", "abort", "_exit", "_Exit", "_ZSt9terminatev"}
THROWS = {"__cxa_throw", "__cxa_rethrow"}
#: The trap that clang adds where a function runs off its end, and the name it has here.
MISSING_RETURN = next(code for code, name in UBSAN_TRAPS.items() if name == "missingReturn")
_RUNS_OFF = "llvm.ubsantrap.missing-return"
_TERMINATORS = {"ret", "br", "switch", "invoke", "unreachable", "resume"}
_UNREAD = "Its compiled code has a part that cannot be read here."

Place = tuple[str | None, int | None]


@dataclass(frozen=True)
class _Call:
    """``bodies`` are empty for code outside the build. ``symbol`` is None for a function pointer."""

    symbol: str | None
    bodies: tuple[Key, ...]
    noreturn: bool
    nounwind: bool
    dbg: int | None
    lands: str | None = None
    asm: bool = False


@dataclass(frozen=True)
class _Block:
    """``end`` is the last instruction, and ``last`` the call directly before it."""

    calls: tuple[_Call, ...]
    end: str
    next: tuple[str, ...]
    last: _Call | None
    dbg: int | None


@dataclass(frozen=True)
class _Way:
    """One reachable block: the call where it stops for good, or None if it gets to its end.

    ``normal`` are those of the ``next`` blocks that need no exception.
    """

    name: str
    block: _Block
    calls: tuple[_Call, ...]
    stop: _Call | None
    next: tuple[str, ...]
    normal: tuple[str, ...]


class Returning:
    """Answers for one build. Functions are read when they are first asked about."""

    def __init__(self, program: Program, graph: CallGraph, origins: Origins) -> None:
        self.program, self.graph, self.origins = program, graph, origins
        self.code: dict[Key, Mapping[str, _Block] | None] = {}
        self.returns: set[Key] = set()
        self.throws: set[Key] = set()
        self.ends: set[Key] = set()

    def bodies(self, bodies: Iterable[Key]) -> tuple[BoundaryBody, ...]:
        """Where ``bodies`` come from and how they end. Copies of one inline function count once."""
        keys = sorted({self.program.keys[body] for body in bodies})
        found = {key: self.program.by_key[key] for key in keys}
        self._add(found.values())
        out = []
        for key, body in found.items():
            row = self.graph.rows[key]
            reasons = self._reasons(body)
            out.append(BoundaryBody(key, row.source_path, row.outside, not reasons, reasons, self._exits(body)))
        return tuple(out)

    def declared(self, bodies: Iterable[Key]) -> bool:
        """Whether the code says that the function never returns, as ``[[noreturn]]`` does."""
        return any("noreturn" in self.program.digests[unit].m.function_attributes(name) for unit, name in bodies)

    # -- reading

    def _add(self, wanted: Iterable[Key]) -> None:
        """Read ``wanted`` and everything it calls, then work out how each of them can be left."""
        pending, new = list(wanted), list[Key]()
        while pending:
            key = pending.pop()
            if key not in self.code:
                code = self.code[key] = self._read(key)
                new.append(key)
                pending += [body for b in (code or {}).values() for call in b.calls for body in call.bodies]
        # Callees come later in the list. Both sets only grow, and more ways out of a callee only open more code.
        new.reverse()
        before = -1
        while before != (before := len(self.returns) + len(self.throws)):
            for key in new:
                code = self.code[key]
                if code is None:
                    self.throws.add(key)
                    continue
                if key not in self.returns and any(self._returned(way) for way in self._ways(code)):
                    self.returns.add(key)
                if key not in self.throws and any(True for _ in self._leaving(code)):
                    self.throws.add(key)
        while found := [key for key in new if key not in self.ends and not any(True for _ in self._causes(key))]:
            self.ends.update(found)

    def _read(self, key: Key) -> Mapping[str, _Block] | None:
        """The blocks in order, the first one first, or None if some part cannot be read."""
        try:
            fn = self.program.digests[key[0]].m.function(key[1])
            blocks = {b.name: self._block(key[0], b.instrs) for b in fn.blocks} if fn else {}
            for name in _complete_switches(fn) if fn else ():
                blocks[name] = replace(blocks[name], next=blocks[name].next[:-1])
        except (KeyError, ValueError):
            return None
        checks = {name for name, b in blocks.items() if b.calls and self._check(b.calls[0])}
        rows = {name: _Block(b.calls, b.end, tuple(n for n in b.next if n not in checks), b.last, b.dbg)
                for name, b in blocks.items()}
        return rows if rows and all(n in rows for b in rows.values() for n in b.next) else None

    def _check(self, call: _Call) -> bool:
        """A trap that only the capture adds, where the real program goes on. It never leaves the function."""
        return call.symbol is not None and call.symbol.startswith("llvm.ubsantrap") and call.symbol != _RUNS_OFF

    def _block(self, unit: str, instrs: list[Instr]) -> _Block:
        end = instrs[-1]
        if end.op not in _TERMINATORS or end.args is None and end.op in ("br", "switch", "invoke"):
            raise ValueError(f"unreadable {end.op}")
        calls = [self._call(unit, ins) for ins in instrs
                 if ins.op in ("call", "invoke") and not callee_name(ins).startswith("llvm.dbg.")]
        rest = [ins for ins in instrs[:-1] if not callee_name(ins).startswith("llvm.dbg.")]
        last = calls[-1] if rest and rest[-1].op == "call" and end.op != "invoke" else None
        return _Block(tuple(calls), end.op, tuple(successors(end)), last,
                      next((ins.dbg for ins in reversed(instrs) if ins.dbg is not None), None))

    def _call(self, unit: str, ins: Instr) -> _Call:
        if ins.args is None:
            if ins.info.get("syntax") != "inline assembly":
                raise ValueError(f"unreadable {ins.op}")
            return _Call(None, (), False, True, ins.dbg, asm=True)
        module = self.program.digests[unit].m
        words, symbol = module.attribute_words(ins.info["words"]), callee_name(ins) or None
        bodies: tuple[Key, ...] = ()
        if symbol is not None:
            words |= module.function_attributes(symbol)
            if symbol.startswith("llvm.ubsantrap") and ins.args[0].data == MISSING_RETURN:
                symbol = _RUNS_OFF
            elif not symbol.startswith("llvm."):
                bodies = tuple(sorted({self.program.stands_for[b] for b in self.program.resolve(unit, symbol)}))
        return _Call(symbol, bodies, "noreturn" in words, "nounwind" in words, ins.dbg, ins.info.get("unwind"))

    # -- following

    def _comes_back(self, call: _Call) -> bool:
        if call.bodies:
            return not self.returns.isdisjoint(call.bodies)
        return not (call.noreturn or call.symbol in ENDS or call.symbol in THROWS or call.symbol in JUMPS)

    def _may_throw(self, call: _Call) -> bool:
        if call.bodies:
            return not self.throws.isdisjoint(call.bodies)
        if call.symbol in THROWS:
            return True
        return not (call.nounwind or call.symbol in ENDS or (call.symbol or "").startswith("llvm."))

    def _way(self, name: str, block: _Block) -> _Way:
        for number, call in enumerate(block.calls, 1):
            back = self._comes_back(call)
            if call.lands is not None:
                normal = tuple(n for n in block.next if n != call.lands) if back else ()
                away = (call.lands,) if self._may_throw(call) else ()
                return _Way(name, block, block.calls[:number], None if back else call, normal + away, normal)
            if not back:
                return _Way(name, block, block.calls[:number], call, (), ())
        return _Way(name, block, block.calls, None, block.next, block.next)

    def _ways(self, code: Mapping[str, _Block], start: str | None = None) -> Iterator[_Way]:
        """The blocks that can be reached from the start of the function, or from ``start`` with no new exception."""
        pending = [next(iter(code)) if start is None else start]
        seen = set(pending)
        while pending:
            name = pending.pop()
            yield (way := self._way(name, code[name]))
            new = [n for n in dict.fromkeys(way.next if start is None else way.normal) if n not in seen]
            seen.update(new)
            pending += reversed(new)

    @staticmethod
    def _returned(way: _Way) -> bool:
        """Whether the function comes back to its caller here, or the compiler only assumes that it does not."""
        if way.stop is not None:
            return way.stop.symbol == _RUNS_OFF
        return way.block.end == "ret" or way.block.end == "unreachable" and not (way.block.last and way.block.last.asm)

    def _leaving(self, code: Mapping[str, _Block]) -> Iterator[_Call]:
        """The calls through which an exception can leave the function."""
        for way in self._ways(code):
            for call in way.calls:
                if self._may_throw(call) and (call.lands is None or self._resumes(code, call.lands)):
                    yield call

    def _resumes(self, code: Mapping[str, _Block], start: str) -> bool:
        return any(way.stop is None and way.block.end == "resume" for way in self._ways(code, start))

    # -- answering

    def _causes(self, key: Key) -> Iterator[tuple[ReturnKind, int | None, _Call | None]]:
        """Everything that keeps ``key`` from the set of functions that end the program."""
        code = self.code[key]
        if code is None:
            yield ReturnKind.UNKNOWN, None, None
            return
        for way in self._ways(code):
            call = way.stop
            if call is None:
                end, last = way.block.end, way.block.last
                if end == "ret":
                    yield ReturnKind.RETURNS, way.block.dbg, None
                elif end == "unreachable" and last is not None and last.asm:
                    yield ReturnKind.UNKNOWN, last.dbg, last
                elif end == "unreachable":
                    yield ReturnKind.RUNS_OFF_END, way.block.dbg, last if last and last.noreturn else None
            elif call.symbol == _RUNS_OFF:
                yield ReturnKind.RUNS_OFF_END, call.dbg, call
            elif call.bodies:
                if not self.ends.issuperset(call.bodies):
                    yield self._kind(call, {key}), call.dbg, call
            elif call.symbol not in ENDS:
                kind = (ReturnKind.THROWS if call.symbol in THROWS else
                        ReturnKind.JUMPS if call.symbol in JUMPS else ReturnKind.UNKNOWN)
                yield kind, call.dbg, call
        if (loop := self._loop(code)) is not None:
            yield ReturnKind.ENDLESS_LOOP, loop.dbg, None

    def _kind(self, call: _Call, seen: set[Key]) -> ReturnKind:
        """Why a compiled function that never comes back does not end the program either."""
        for body in call.bodies:
            if body in self.ends or body in seen:
                continue
            code = self.code[body]
            if code is None:
                return ReturnKind.UNKNOWN
            for way in self._ways(code):
                if (inner := way.stop) is not None and not inner.bodies and inner.symbol not in ENDS:
                    return (ReturnKind.THROWS if inner.symbol in THROWS else
                            ReturnKind.JUMPS if inner.symbol in JUMPS else ReturnKind.UNKNOWN)
                if inner is None and way.block.end == "unreachable":
                    return ReturnKind.UNKNOWN
                if inner is not None and inner.bodies:
                    kind = self._kind(inner, seen | {body})
                    if kind is not ReturnKind.ENDLESS_LOOP:
                        return kind
        return ReturnKind.ENDLESS_LOOP

    def _loop(self, code: Mapping[str, _Block]) -> _Block | None:
        """A reachable loop that nothing but an exception leaves."""
        ways = {way.name: way for way in self._ways(code)}
        out = {name for name, way in ways.items() if way.stop is not None or way.block.end in ("ret", "unreachable")}
        while new := {name for name, way in ways.items() if name not in out and not out.isdisjoint(way.normal)}:
            out |= new
        for name, way in ways.items():
            if name in out:
                continue
            seen, pending = set(), list(way.normal)
            while pending:
                if (n := pending.pop()) not in seen:
                    seen.add(n)
                    pending += ways[n].normal
            if name in seen:
                return way.block
        return None

    def _reasons(self, key: Key) -> tuple[ReturnReason, ...]:
        """One row for each different reason, with the first place where it holds."""
        found: dict[tuple[ReturnKind, str], int | None] = {}
        for kind, dbg, call in self._causes(key):
            found.setdefault((kind, self._detail(kind, call, key)), dbg)
        return tuple(ReturnReason(*what, *self._place(key, dbg)) for what, dbg in found.items())

    def _detail(self, kind: ReturnKind, call: _Call | None, key: Key) -> str:
        if call is None:
            return {ReturnKind.RETURNS: "It returns to its caller.",
                    ReturnKind.RUNS_OFF_END: "It gets to a point that the compiler only assumes is never reached.",
                    ReturnKind.ENDLESS_LOOP: "It has a loop with no way out."}.get(kind, _UNREAD)
        name = self._name(call)
        if call.symbol == _RUNS_OFF:
            return "It runs off its end."
        if kind is ReturnKind.RUNS_OFF_END:
            return f"It goes on after the call of {name}, which can return."
        if call.asm:
            return "Nothing shows what its inline assembly does."
        if key in call.bodies:
            return "It calls itself, and nothing shows that this ends."
        if kind is ReturnKind.JUMPS:
            return f"The program goes on elsewhere after the call of {name}."
        if kind is ReturnKind.THROWS:
            return "It throws an exception." if call.symbol in THROWS else f"It calls {name}, which throws an exception."
        if kind is ReturnKind.ENDLESS_LOOP:
            return f"It calls {name}, which never returns but does not end the program."
        return f"It calls {name}, and nothing shows that this ends the program."

    def _exits(self, key: Key) -> tuple[ExceptionExit, ...]:
        """One row for each called function, with the first place."""
        code, found = self.code[key], dict[str, int | None]()
        if code is None:
            return (ExceptionExit("code that cannot be read here", *self._place(key, None)),)
        for call in self._leaving(code):
            found.setdefault(self._name(call), call.dbg)
        return tuple(ExceptionExit(name, *self._place(key, dbg)) for name, dbg in found.items())

    def _name(self, call: _Call) -> str:
        if call.bodies:
            return brief_name(self.graph.rows[self.program.keys[call.bodies[0]]].qualified_name)
        return brief_name(call.symbol) if call.symbol else "inline assembly" if call.asm else "a function pointer"

    def _place(self, key: Key, dbg: int | None) -> Place:
        return place_of(self.program, self.graph, self.origins, key, dbg)


def place_of(program: Program, graph: CallGraph, origins: Origins, key: Key, dbg: int | None) -> Place:
    """The file and line of an instruction, or where its function starts."""
    found = program.digests[key[0]].m.location(dbg)
    if found and found[0] and found[1]:
        return origins.locate(posixpath.normpath(found[0]))[0], found[1]
    row = graph.rows[program.keys[key]]
    return row.source_path, row.start_line


def doubt(row: BoundaryFunction) -> str | None:
    """What speaks against the assumptions that say this function never returns, or None."""
    if not row.said_to_end or row.never_returns:
        return None
    said = f"{', '.join(row.said_to_end)} {'says' if len(row.said_to_end) == 1 else 'say'}"
    start = (f"Contradiction: {said} that {row.key} never returns, but its compiled code can return."
             if row.contradicted else f"Nothing confirms that {row.key} ends the program, as {said}.")
    found = [(reason, body.source_path) for body in row.bodies for reason in body.reasons
             if reason.can_return or not row.contradicted]
    places = [f"{reason.source_path or path}:{reason.line}" if reason.line else reason.source_path or path
              for reason, path in found]
    text = [reason.detail + (f" ({place})" if place else "") for (reason, _), place in zip(found, places, strict=True)]
    more = [f"And {len(text) - 5} more reasons."] * (len(text) > 5)
    return " ".join([start, *text[:5], *more])


def _complete_switches(fn: Function) -> Iterator[str]:
    """The blocks that end in a ``switch`` whose default is never taken.

    clang writes one where a scope can be left in several ways: it stores the number of the way in a slot
    of its own, and the default is ``unreachable``. One slot serves the whole function, so what counts is
    which numbers can be in it at this ``switch``.
    """
    named = {ins.name: ins for b in fn.blocks for ins in b.instrs if ins.name}
    slots = dict[str, dict[str, set[int | None]]]()
    for block in fn.blocks:
        end = block.instrs[-1]
        load = named.get(end.args[0].data) if end.op == "switch" and end.args and end.args[0].kind == "local" else None
        if load is None or load.op != "load" or not load.args or load.args[0].kind != "local":
            continue
        slot = load.args[0].data
        if slot in named and named[slot].op == "alloca" and re.fullmatch(r"[-\w$.]+", slot):
            if slot not in slots:
                slots[slot] = _stored(fn, slot)
            if slots[slot].get(block.name, {None}) <= {n for n, _ in end.info["cases"]}:
                yield block.name


def _stored(fn: Function, slot: str) -> dict[str, set[int | None]]:
    """The numbers that ``slot`` can hold in each block that ends in a ``switch`` over it.

    None is anything else, or nothing yet. Empty if something other than a load or a store uses the slot.
    """
    use = re.compile(rf"%{re.escape(slot)}(?![-\w$.])")
    last, picks = dict[str, int | None](), set[str]()
    for block in fn.blocks:
        loaded: str | None = None
        for ins in block.instrs:
            if not use.search(ins.text):
                continue
            if ins.op == "load":
                loaded = ins.name
            elif ins.op == "store" and ins.args and ins.args[1].kind == "local" and ins.args[1].data == slot:
                last[block.name] = ins.args[0].data if ins.args[0].kind == "int" else None
                loaded = None
            else:
                return {}
        end = block.instrs[-1]
        if loaded is not None and end.op == "switch" and end.args and end.args[0].data == loaded:
            picks.add(block.name)
    ends = {block.name: block.instrs[-1] for block in fn.blocks}
    held: dict[str, set[int | None]] = {fn.blocks[0].name: {None}}
    pending = [fn.blocks[0].name]
    while pending:
        name = pending.pop()
        end = ends[name]
        now = {last[name]} if name in last else held[name]
        ways = [(target, now) for target in successors(end)]
        if name in picks:
            cases = dict(end.info["cases"])
            ways = [*((target, now & {n}) for n, target in cases.items()), (end.info["default"], now - cases.keys())]
        for target, numbers in ways:
            if numbers and not numbers <= held.get(target, set()):
                held[target] = held.get(target, set()) | numbers
                pending.append(target)
    return {name: {last[name]} if name in last else held[name] for name in picks & held.keys()}


def brief_name(name: str) -> str:
    name = short_name(name)
    return name if len(name) <= 200 else name[:197] + "..."
