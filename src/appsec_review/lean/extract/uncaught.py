"""Whether an exception that leaves a function ends the program at once.

When an exception is thrown, the C++ runtime first looks for a handler all the way up the stack. If there is
none it ends the program there and then, without running a destructor. Only in that case may a contract say
``returns or ends`` of a call that can throw. A handler anywhere above changes that, even one in the C++
library that throws the exception again, because the destructors below it run first.

What can be on the stack above a function depends on the program, so every program of a contract gets its own
answers. Its code is everything that ``main`` and the start-up functions reach through calls and addresses.
The answer is yes only if no call on any way up has a handler, and every way ends at ``main``, at a start-up
function or where a thread starts. A function whose address is used may be called from anywhere, so
the answer is no for everything below it. That includes every virtual function.

Code of a library that calls a function of the target by its name is only known for the allocation functions.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from functools import cached_property
from itertools import islice
import re

from appsec_review.lean.determination.component import ComponentContract
from appsec_review.lean.determination.dependencies import callers_unseen
from appsec_review.lean.determination.component import Program as ContractProgram
from appsec_review.lean.determination.inventory import CallGraph
from appsec_review.lean.determination.model import ModelManifest, ProgramExceptions, UncaughtException, UncaughtReason
from appsec_review.lean.determination.vocabulary import UncaughtKind

from .inventory import TOKEN, Key, Origins, Program
from .llir import Instr, unquote
from .returning import brief_name, place_of
from .ssa import callee_name

#: How many reasons an answer has. The nearest ones come first.
NEAREST = 5
#: libstdc++ calls this at the start of a ``std::thread``, with nothing above it that handles exceptions.
THREAD_RUN = re.compile(r"_ZNSt6thread11_State_implI[\w$.]+E6_M_runEv")
#: The C and C++ libraries call these by name, so a definition in the target has callers nobody sees.
REPLACEABLE = re.compile(
    r"_Zn[wa]m(?:St11align_val_t)?(?:RKSt9nothrow_t)?|_Zd[la]Pvm?(?:St11align_val_t)?(?:RKSt9nothrow_t)?"
    r"|malloc|calloc|realloc|free|memalign|aligned_alloc|posix_memalign"
)
#: Assembly outside functions that only names a symbol. ``<iostream>`` has one such line.
_NAMES_ONLY = re.compile(r"\s*\.(?:globl|global|weak|hidden|symver)\s[^;\\]*")
ASSEMBLY = re.compile(r'\basm [^"]*"([^"]*)"')
SET_TERMINATE = "_ZSt13set_terminatePFvvE"


@dataclass(frozen=True)
class _Site:
    """One call. ``stops`` says how the caller keeps an exception from going further up, if it does.

    ``bodies`` are empty for code outside the build, and ``silent`` says that such code is declared to throw nothing.
    """

    caller: Key
    symbol: str | None
    bodies: tuple[Key, ...]
    silent: bool
    stops: UncaughtKind | None
    marked: bool
    dbg: int | None


@dataclass(frozen=True)
class _Code:
    """``used`` are the functions whose address the code takes, and ``threads`` those it starts a thread with."""

    sites: tuple[_Site, ...]
    used: tuple[tuple[Key, int | None], ...]
    threads: tuple[Key, ...]


@dataclass(frozen=True)
class _Use:
    """Where an address is used. Without ``user`` the function runs at the end of the program."""

    user: Key | None
    dbg: int | None


class _Stack:
    """The code of one program, and who calls what in it. ``general`` speaks against every answer for it."""

    general: tuple[UncaughtReason, ...] = ()

    def __init__(self, code: Exceptions, mains: Iterable[Key]) -> None:
        program = code.program
        starts, self.sites = list(mains), dict[Key, tuple[_Site, ...]]()
        self.callers, self.uses = dict[Key, list[_Site]](), dict[Key, _Use]()
        here = {unit for unit, _ in starts}
        for unit, digests in program.digests.items():
            if unit in here or "main" not in digests.m.defines:
                starts += code.held(unit, "llvm.global_ctors")
                for body in code.held(unit, "llvm.global_dtors"):
                    self.uses[body] = _Use(None, None)
                    starts.append(body)
        pending = deque(starts)
        while pending:
            if (body := pending.popleft()) in self.sites:
                continue
            read = code.read(body)
            self.sites[body] = read.sites
            for site in read.sites:
                for callee in site.bodies:
                    self.callers.setdefault(callee, []).append(site)
                pending += site.bodies
            for callee, dbg in read.used:
                self.uses.setdefault(callee, _Use(body, dbg))
                pending.append(callee)
            pending += read.threads


class Exceptions:
    """Answers for one build. The code is read when a program is first asked about."""

    def __init__(self, program: Program, graph: CallGraph, origins: Origins) -> None:
        self.program, self.graph, self.origins = program, graph, origins
        self._code: dict[Key, _Code] = {}
        self._held: dict[Key, tuple[Key, ...]] = {}
        self._stacks: dict[str, _Stack] = {}

    def programs(
        self, contract: ComponentContract, functions: Mapping[str, str], about: Callable[[str, str], tuple[str, ...]]
    ) -> tuple[ProgramExceptions, ...]:
        """One row for each program of the contract.

        ``functions`` gives the inventory key of each function in the manifest by its ID. ``about`` returns the
        assumptions that stand in for a symbol called in a unit, or nothing if the models have its code.
        """
        return tuple(ProgramExceptions(p.program_id, p.main_path, tuple(self._answers(p, functions, about)))
                     for p in contract.programs)

    # -- reading

    def held(self, unit: str, name: str) -> tuple[Key, ...]:
        """The functions whose address ``name`` gives: its own, or those in the variable and all it refers to."""
        if (unit, name) not in self._held:
            out, seen, pending = set[Key](), set[Key](), [(unit, name)]
            while pending:
                if (here := pending.pop()) in seen:
                    continue
                seen.add(here)
                m = self.program.digests[here[0]].m
                if here[1] not in m.globals_text:
                    out.update(self.program.stands_for[body] for body in self.program.resolve(*here))
                elif m.defines_global(here[1]):
                    pending += [(here[0], unquote(t[0])) for t in TOKEN.finditer(m.globals_text[here[1]]) if t[0][0] == "@"]
                else:
                    pending += [(other, here[1]) for other in self.variables.get(here[1], ())]
            self._held[unit, name] = tuple(sorted(out))
        return self._held[unit, name]

    @cached_property
    def variables(self) -> dict[str, list[str]]:
        """The units that define each variable other units can use."""
        out: dict[str, list[str]] = {}
        for unit, digests in self.program.digests.items():
            for name, text in digests.m.globals_text.items():
                if not re.match(r"(?:internal|private) ", text.removeprefix("dso_local ")) and digests.m.defines_global(name):
                    out.setdefault(name, []).append(unit)
        return out

    def read(self, key: Key) -> _Code:
        if key not in self._code:
            try:
                self._code[key] = self._read(key)
            except (KeyError, ValueError):
                found = self.program.bodies[key].definition
                sites = [_Site(key, symbol, self.bodies(key[0], symbol), False, UncaughtKind.UNREAD, False, None)
                         for symbol in sorted(found.calls)]
                used = [(body, None) for name in sorted(found.addresses) for body in self.held(key[0], name)]
                self._code[key] = _Code(tuple(sites), tuple(used), ())
        return self._code[key]

    def bodies(self, unit: str, symbol: str) -> tuple[Key, ...]:
        return tuple(sorted({self.program.stands_for[body] for body in self.program.resolve(unit, symbol)}))

    def _read(self, key: Key) -> _Code:
        unit, name = key
        fn = self.program.digests[unit].m.function(name, keep=False)
        if fn is None:
            raise ValueError(f"no code for {name}")
        pads = {block.name: _pad(block.instrs) for block in fn.blocks}
        cxx = " personality " in self.program.digests[unit].m.defines[name][0]
        sites, used, threads = list[_Site](), dict[Key, int | None](), set[Key]()
        for ins in (ins for block in fn.blocks for ins in block.instrs):
            symbol = callee_name(ins)
            if symbol.startswith("llvm.dbg."):
                continue
            if ins.op == "callbr":
                raise ValueError("unreadable callbr")
            if ins.op in ("call", "invoke") and not symbol.startswith("llvm."):
                if ins.args is not None:
                    sites.append(self._site(key, ins, symbol or None, pads, cxx))
                elif ins.info.get("syntax") != "inline assembly" or (code := ASSEMBLY.search(ins.text)) is None:
                    raise ValueError(f"unreadable {ins.op}")
                else:
                    for word in re.findall(r"[\w$.]+", re.sub(r"\\[0-9A-F]{2}", " ", code[1])):
                        used.update({body: ins.dbg for body in self.bodies(unit, word) if body not in used})
            start = None
            if symbol == "pthread_create" and ins.args and len(ins.args) == 4 and not self.bodies(unit, symbol):
                start = ins.args[2].data if ins.args[2].kind == "global" else None
            for t in TOKEN.finditer(ins.text):
                if t[0][0] != "@" or ins.text[t.end():t.end() + 1] == "(":
                    continue
                bodies = self.held(unit, unquote(t[0]))
                if unquote(t[0]) == start:
                    threads.update(bodies)
                    start = None
                    continue
                for body in bodies:
                    if THREAD_RUN.fullmatch(body[1]):
                        threads.add(body)
                    else:
                        used.setdefault(body, ins.dbg)
        return _Code(tuple(sites), tuple(used.items()), tuple(sorted(threads)))

    def _site(self, key: Key, ins: Instr, symbol: str | None, pads: Mapping[str, UncaughtKind | None], cxx: bool) -> _Site:
        module = self.program.digests[key[0]].m
        words = module.attribute_words(ins.info["words"])
        bodies: tuple[Key, ...] = ()
        if symbol is not None:
            words |= module.function_attributes(symbol)
            bodies = self.bodies(key[0], symbol)
        silent = "nounwind" in words
        stops = pads[ins.info["unwind"]] if ins.op == "invoke" else UncaughtKind.ENDS_LATE if silent and cxx else None
        return _Site(key, symbol, bodies, silent and not bodies, stops, ins.op == "call" and stops is not None, ins.dbg)

    # -- answering

    def _answers(
        self, item: ContractProgram, functions: Mapping[str, str], about: Callable[[str, str], tuple[str, ...]]
    ) -> Iterator[UncaughtException]:
        stack, general = None, list[UncaughtReason]()
        if why := callers_unseen(item, self.graph):
            general.append(UncaughtReason(UncaughtKind.CALLERS_NOT_CHECKED, f"For this program, {why}.", item.main_path, None))
        else:
            stack = self._stack(item.main_path)
            general += stack.general
        bodies = {name: self.program.by_key[key] for name, key in functions.items()}
        outside: dict[tuple[str, ...], list[_Site]] = {}
        for body in sorted(set(bodies.values())):
            for site in self.read(body).sites:
                if site.symbol is not None and (ids := about(body[0], site.symbol)):
                    outside.setdefault(ids, []).append(site)

        def answer(name: str | None, ids: tuple[str, ...], reasons: Iterable[UncaughtReason]) -> UncaughtException:
            found: dict[tuple[UncaughtKind, str], UncaughtReason] = {}
            for row in (*general, *islice(reasons, 20 * NEAREST)):
                found.setdefault((row.kind, row.detail), row)
            rows = tuple(found.values())[:NEAREST]
            return UncaughtException(name, ids, not rows, rows)

        for name, body in sorted(bodies.items()):
            yield answer(name, (), self._above(stack, body) if stack else ())
        for ids, sites in sorted(outside.items()):
            yield answer(None, ids, self._from(stack, sites) if stack else ())

    def _stack(self, main_path: str) -> _Stack:
        if main_path not in self._stacks:
            mains = [self.program.by_key[row.key] for row in self.graph.inventory.functions
                     if row.linkage_name == "main" and row.in_target and row.source_path == main_path]
            stack = self._stacks[main_path] = _Stack(self, mains)
            stack.general = tuple(self._of_program(stack))
        return self._stacks[main_path]

    def reached(self, main_path: str) -> tuple[Key, ...]:
        """Every function that a program can run, as far as its code shows."""
        return tuple(self._stack(main_path).sites)

    def _of_program(self, stack: _Stack) -> Iterator[UncaughtReason]:
        """What makes every answer for a program a no."""
        for unit in sorted(self.program.incomplete):
            yield UncaughtReason(UncaughtKind.UNREAD, f"{unit} did not compile, so the calls in it are not known.", unit, None)
        for unit in sorted({unit for unit, _ in stack.sites}):
            if self.program.digests[unit].m.module_asm and self.has_assembly(unit):
                yield UncaughtReason(UncaughtKind.UNREAD, f"{unit} has assembly outside its functions, which could call any "
                                     "function.", unit, None)
        for body, sites in stack.sites.items():
            for site in sites:
                if site.symbol == SET_TERMINATE:
                    yield self._reason(UncaughtKind.TERMINATE_HANDLER, f"{self.name(body)} sets a function that runs "
                                       "before an uncaught exception ends the program.", body, site.dbg)

    def has_assembly(self, unit: str) -> bool:
        lines = re.findall(r'^module asm "(.*)"', self.program.capture.units[unit].text(), re.MULTILINE)
        return not lines or any(not _NAMES_ONLY.fullmatch(line) for line in lines)

    def _above(self, stack: _Stack, body: Key) -> Iterator[UncaughtReason]:
        if body not in stack.sites:
            yield self._reason(UncaughtKind.NOT_CALLED, "Nothing in this program calls it.", body, None)
            return
        yield from self._called_unseen(stack, body)
        yield from self._climb(stack, stack.callers.get(body, ()), {body})

    def _from(self, stack: _Stack, sites: Iterable[_Site]) -> Iterator[UncaughtReason]:
        """For the calls of a function that has no model, in the functions that have one."""
        here = [site for site in sites if site.caller in stack.sites]
        if not here:
            yield UncaughtReason(UncaughtKind.NOT_CALLED, "No function here that this program uses calls it.", None, None)
        yield from self._climb(stack, (site for site in here if not site.silent), set())

    def _climb(self, stack: _Stack, sites: Iterable[_Site], seen: set[Key]) -> Iterator[UncaughtReason]:
        pending = deque(sites)
        while pending:
            site = pending.popleft()
            if site.stops is not None:
                yield self._stopped(site)
            elif site.caller not in seen:
                seen.add(site.caller)
                yield from self._called_unseen(stack, site.caller)
                pending += stack.callers.get(site.caller, ())

    def _stopped(self, site: _Site) -> UncaughtReason:
        assert site.stops is not None
        caller = self.name(site.caller)
        callee = self.name(site.bodies[0]) if site.bodies else brief_name(site.symbol or "a function pointer")
        if site.stops is UncaughtKind.HANDLER:
            text = f"{caller} has a handler for exceptions from its call of {callee}."
        elif site.stops is UncaughtKind.UNREAD:
            text = f"The code of {caller} has a part that cannot be read here."
        else:
            how = (f"calls {callee}, which is marked as throwing nothing" if site.marked
                   else f"lets no exception out of its call of {callee}")
            text = f"{caller} {how}, so the program ends there, but destructors run first."
        return self._reason(site.stops, text, site.caller, site.dbg)

    def _called_unseen(self, stack: _Stack, body: Key) -> Iterator[UncaughtReason]:
        name, use = self.name(body), stack.uses.get(body)
        if use is not None and use.user is None:
            yield self._reason(UncaughtKind.UNKNOWN_CALLER, f"{name} runs at the end of the program, wherever that is.", body, None)
        elif use is not None and use.user is not None:
            yield self._reason(UncaughtKind.UNKNOWN_CALLER, f"{self.name(use.user)} uses the address of {name}, so "
                               "nothing shows who calls it.", use.user, use.dbg)
        if REPLACEABLE.fullmatch(body[1]):
            yield self._reason(UncaughtKind.UNKNOWN_CALLER, f"Library code can call {name} too.", body, None)

    def _reason(self, kind: UncaughtKind, detail: str, body: Key, dbg: int | None) -> UncaughtReason:
        return UncaughtReason(kind, detail, *place_of(self.program, self.graph, self.origins, body, dbg))

    def name(self, body: Key) -> str:
        return brief_name(self.graph.rows[self.program.keys[body]].qualified_name)


def _pad(instrs: list[Instr]) -> UncaughtKind | None:
    """What a block does with an exception that lands there. Destructors alone do not hold it up."""
    first = next((ins for ins in instrs if ins.op != "phi"), None)
    if first is None or first.op != "landingpad" or first.args is None:
        return UncaughtKind.UNREAD
    if all(word == "cleanup" for word, _ in first.info["clauses"]):
        return None
    return (UncaughtKind.ENDS_LATE if any(callee_name(ins) == "__clang_call_terminate" for ins in instrs)
            else UncaughtKind.HANDLER)


def caught(contract: ComponentContract, manifest: ModelManifest) -> Iterator[str]:
    """Where a description leaves out exceptions as the end of the program, and one of them may not be."""
    for item in contract.assumptions:
        if not item.ends_by_exception:
            continue
        for program in manifest.uncaught_exceptions:
            row = program.of(item.assumption_id)
            reasons = [reason for reason in row.reasons if reason.kind is not UncaughtKind.NOT_CALLED] if row else []
            if reasons:
                text = [reason.detail + (f" ({reason.source_path}:{reason.line})" if reason.line else "") for reason in reasons]
                yield (f"{item.assumption_id} leaves out exceptions because they end the program. In {program.program_id} "
                       f"one may not end it at once: {' '.join(text)}")
