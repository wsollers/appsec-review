"""Which memory operations each function performs, and on which of its own parameters.

Starting from the standard library, every function that passes its parameters on to a known operation
becomes a known operation itself, until nothing changes. Matching is by linkage symbol, so overloads and
template instances stay apart.
"""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from typing import Protocol

from . import vocabulary as v
from .facts import LIBRARY, Call, FunctionFacts
from .program import Program, Storage, alternatives, storage
from .source_scan import base

_MAX_CHAIN = 12


@dataclass(frozen=True, slots=True)
class Binding:
    """Where a role comes from, in terms of the function's own parameters.

    ``param``: exactly parameter ``index``; ``derived``: computed from it alone; ``pointee``: the value it
    points to; ``member``: a member of the object it points to; ``combined``: computed from several
    parameters; ``const``: the constant ``value``; ``unknown``: anything else.
    """

    kind: str
    index: int = -1
    value: int | None = None
    place: Storage | None = None


UNKNOWN = Binding("unknown")


@dataclass(frozen=True, slots=True)
class Effect:
    operation: str
    underlying: str  # standard function, or the id of a discovered allocator
    roles: tuple[tuple[str, Binding], ...]
    result: str = ""  # "return" or "argument": how new memory leaves the function
    chain: tuple[str, ...] = ()  # functions from this one's callee down to the underlying operation
    fresh: bool = True  # False when the function may also return memory that already existed
    allocator: str = ""
    generated: bool = False  # the compiler added the underlying call, for example for ``a = b`` on structures
    targets: int = 1  # the most functions any one call along the chain can reach; above 1 this is only one possibility

    def role(self, name: str) -> Binding | None:
        return next((binding for role, binding in self.roles if role == name), None)

    def identity(self) -> tuple[object, ...]:
        needed = v.REQUIRED[self.operation]
        return (self.operation, self.allocator, self.result, self.generated,
                tuple((binding.kind, binding.index) for role, binding in self.roles if role in needed))


@dataclass(slots=True)
class CallTarget:
    """What a call can reach. ``how`` is "" for a direct call."""

    symbols: tuple[str, ...]
    how: str = ""


def _plain(program: Program, symbol: str) -> str:
    bodies = program.bodies(symbol)
    return base(bodies[0].name if bodies else v.plain_name(symbol))


class Written(Protocol):
    """What the source text says at a position, where compiled code alone leaves a question open."""

    def generated(self, place: tuple[str, int, int], operation: str) -> bool:
        """Whether nobody wrote this operation there, so the compiler added it."""

    def spelled(self, place: tuple[str, int, int]) -> str:
        """The name of the function called there, or "" when the source does not show one."""


@dataclass(slots=True)
class Effects:
    program: Program
    seeds: dict[str, list[Effect]] = field(default_factory=dict)  # operations of discovered allocators
    written: Written | None = None
    summaries: dict[str, dict[tuple[object, ...], Effect]] = field(default_factory=lambda: defaultdict(dict))
    passes: dict[str, int] = field(default_factory=dict)  # function -> parameter it returns unchanged
    targets: dict[tuple[str, str, int], CallTarget] = field(default_factory=dict)
    unresolved: list[tuple[FunctionFacts, int, str]] = field(default_factory=list)
    truncated: set[str] = field(default_factory=set)
    _callers: dict[str, set[int]] = field(default_factory=lambda: defaultdict(set))
    _writes: dict[tuple[str, int], bool] = field(default_factory=dict)
    _depth: int = 0
    _functions: list[FunctionFacts] = field(default_factory=list)

    def __post_init__(self) -> None:
        self._functions = list(self.program)
        waiting = [(function, position) for function in self._functions for position, call in enumerate(function.calls) if not call.callee]
        while waiting:  # the class of one call's result can decide what the next call reaches
            self.unresolved = []
            for function, position in waiting:
                self._resolve(function, position)
            left = [(function, position) for function, position, _ in self.unresolved]
            waiting = left if len(left) < len(waiting) else []
        for number, function in enumerate(self._functions):
            for position, call in enumerate(function.calls):
                for symbol in self.called(function, position).symbols:
                    self._callers[symbol].add(number)
        self._find_passes()

    # Calls -------------------------------------------------------------------------------------------

    def called(self, function: FunctionFacts, position: int) -> CallTarget:
        call = function.calls[position]
        if call.callee:
            return CallTarget((call.callee,))
        return self.targets.get((function.key, function.body, position), CallTarget(()))

    def _resolve(self, function: FunctionFacts, position: int) -> None:
        """Find what an indirect call can reach: a stored function pointer or the overrides of a virtual function."""
        target = function.calls[position].target
        if target is None:
            return
        key = (function.key, function.body, position)
        row = function.nodes[target]
        if row[0] != "load":
            self.unresolved.append((function, position, "call through a function pointer passed in or worked out"))
            return
        stored = self.program.hooked(function, row[1])
        if stored:
            self.targets[key] = CallTarget(tuple(sorted(stored)), "stored function pointer")
            return
        slot = self._virtual_slot(function, row[1])
        if slot is None:
            self.unresolved.append((function, position, "call through a stored function pointer that nothing here sets"))
            return
        subject, number = slot
        record = self.record_of(function, subject)
        if not record:
            self.unresolved.append((function, position, "virtual call on an object of unknown class"))
            return
        entries: set[str] = set()
        for name in self.program.descendants(record):
            entries.update(table[number] for table in self.program.tables.get(name, ()) if number < len(table) and table[number])
        entries = self._fitting(entries, function.calls[position])
        found = {symbol for symbol in entries if not self._never_runs(symbol)} or set(sorted(entries)[:1])
        deleting = {symbol for symbol in found if symbol in self.program.deleting
                    or any(body.role == "deleting_destructor" for body in self.program.bodies(symbol))}
        if deleting:
            self.targets[key] = CallTarget(tuple(sorted(deleting)), "virtual destructor")
        elif found:
            self.targets[key] = CallTarget(tuple(sorted(found)), "virtual call")
        else:
            self.unresolved.append((function, position, "virtual call with no implementation in this evidence"))

    def _fitting(self, entries: set[str], call: Call) -> set[str]:
        """Leave out what this call cannot mean.

        A class with several bases has several tables, and two programs can each have a class of one name, so one
        slot number can hold unrelated functions. The number of arguments and the written name tell them apart.
        """
        entries = {symbol for symbol in entries if not (bodies := self.program.bodies(symbol))
                   or any(len(body.params) == len(call.args) for body in bodies)} or entries
        name = self.written.spelled((call.path, call.line, call.column)) if self.written else ""
        named = {symbol for symbol in entries if name and _plain(self.program, symbol) == name}
        return named or entries

    def releases_unseen(self, symbol: str) -> bool:
        """A destructor that releases its object, although this evidence has no body that shows it."""
        return self._never_runs(symbol) or (symbol in self.program.deleting and not self.program.bodies(symbol))

    def _never_runs(self, symbol: str) -> bool:
        """An abstract class has a deleting destructor that only stops the program."""
        bodies = self.program.bodies(symbol)
        return bool(bodies) and all(body.role == "deleting_destructor" and [call.callee for call in body.calls] == ["llvm.trap"]
                                    for body in bodies)

    def _virtual_slot(self, function: FunctionFacts, address: int) -> tuple[int, int] | None:
        """(object, slot number) when ``address`` is a constant offset into a table read from an object."""
        row = function.nodes[address]
        offset = 0
        if row[0] == "bin" and row[1] == "add" and function.nodes[row[3]][0] == "const":
            offset = function.nodes[row[3]][1]
            row = function.nodes[row[2]]
        elif row[0] == "index" and function.nodes[row[3]][0] == "const":
            offset = function.nodes[row[3]][1] * row[2]
            row = function.nodes[row[1]]
        if row[0] != "load" or offset % 8:
            return None
        return row[1], offset // 8

    def record_of(self, function: FunctionFacts, node: int) -> str:
        """Static class of the object a pointer refers to, from declared types only."""
        return self._record_of(function, node) or function.declared.get(node, "")

    def _record_of(self, function: FunctionFacts, node: int, depth: int = 0) -> str:
        row = function.nodes[node]
        kind = row[0]
        if kind == "param":
            return function.params[row[1]].record
        if kind == "local":
            return function.locals[row[1]].record
        if kind == "call":
            return next((body.return_record for symbol in self.called(function, row[1]).symbols
                         for body in self.program.bodies(symbol) if body.return_record), "")
        if kind == "load":
            place = storage(function, row[1])
            if place[0] == "member":
                record = self.program.records.get(place[1])
                declared = record.members.get(place[2], ("", ""))[1] if record else ""
                return declared.replace("const ", "").rstrip("*& ").removeprefix("class ").removeprefix("struct ")
            if place[0] == "global" and place[1] in self.program.globals:
                return self.program.globals[place[1]].record
            if place[0] == "local":
                return function.locals[place[1]].record
            if place[0] == "element" and place[1][0] == "global" and place[1][1] in self.program.globals:
                return self.program.globals[place[1][1]].record
        if kind == "field":
            record = self.program.records.get(row[2])
            declared = record.members.get(row[3], ("", ""))[1].split("[", 1)[0] if record else ""
            return declared if declared in self.program.records else ""
        if kind == "index" and depth < 3:
            return self._record_of(function, row[1], depth + 1)
        if kind == "choice" and depth < 3:
            for item in alternatives(function, node):
                if function.nodes[item][0] not in {"null", "const", "choice"}:
                    found = self._record_of(function, item, depth + 1) or function.declared.get(item, "")
                    if found:
                        return found
        return ""

    def _find_passes(self) -> None:
        for function in self._functions:
            values = {value for value, _ in function.returns}
            if len(values) == 1:
                row = function.nodes[next(iter(values))]
                if row[0] == "param":
                    self.passes[function.key] = row[1]

    def returned_argument(self, symbol: str) -> int | None:
        known = v.standard(symbol)
        return known.returns if known is not None else self.passes.get(symbol)

    # Values ------------------------------------------------------------------------------------------

    def held(self, function: FunctionFacts, node: int) -> int | None:
        """The one value a loaded local variable can have, although its address is passed on, as in ``list.push_back(p)``."""
        row = function.nodes[node]
        if row[0] != "load" or function.nodes[row[1]][0] != "local":
            return None
        address = row[1]
        stored = {store.value for store in function.stores if store.address == address and function.nodes[store.value][0] != "null"}
        if len(stored) != 1 or any(store.value == address for store in function.stores):
            return None
        for position, call in enumerate(function.calls):
            for index, argument in enumerate(call.args):
                symbols = self.called(function, position).symbols if argument == address else ()
                if argument == address and (not symbols or any(self._writes_to(symbol, index) for symbol in symbols)):
                    return None
        return stored.pop()

    def _writes_to(self, symbol: str, index: int) -> bool:
        """Whether a function may change the variable whose address is its argument ``index``."""
        known = v.standard(symbol)
        if known is not None:
            return any(position == index and role in {v.DESTINATION, v.RESULT, v.STATE} for position, role in known.roles)
        if (symbol, index) not in self._writes:
            self._writes[symbol, index] = True  # stays so for recursion and for very deep calls
            bodies = self.program.bodies(symbol)
            if bodies and self._depth < _MAX_CHAIN:
                self._depth += 1
                self._writes[symbol, index] = any(self._body_writes_to(body, index) for body in bodies)
                self._depth -= 1
        return self._writes[symbol, index]

    def _body_writes_to(self, function: FunctionFacts, index: int) -> bool:
        def is_it(node: int) -> bool:
            return self.bind(function, node) == Binding("param", index)

        if any(is_it(store.address) or is_it(store.value) for store in function.stores):
            return True
        for position, call in enumerate(function.calls):
            passed = [number for number, argument in enumerate(call.args) if is_it(argument)]
            symbols = self.called(function, position).symbols
            if passed and (not symbols or any(self._writes_to(symbol, number) for symbol in symbols for number in passed)):
                return True
        return False

    def flow(self, function: FunctionFacts, node: int) -> set[int]:
        """Nodes a value is made from, also looking through calls that return one of their arguments."""
        seen: set[int] = set()
        pending = [node]
        while pending:
            item = pending.pop()
            if item in seen:
                continue
            seen.add(item)
            row = function.nodes[item]
            kind = row[0]
            if kind in {"field", "part"}:
                pending.append(row[1])
            elif kind == "index":
                pending += (row[1], row[3])
            elif kind in {"bin", "cmp"}:
                pending += (row[2], row[3])
            elif kind == "choice":
                pending += (value for value, _ in function.choices[row[1]])
            elif kind == "load":
                value = self.held(function, item)
                if value is not None:
                    pending.append(value)
            elif kind == "call":
                call = function.calls[row[1]]
                position = self.returned_argument(call.callee)
                if position is not None and position < len(call.args):
                    pending.append(call.args[position])
        return seen

    def bind(self, function: FunctionFacts, node: int) -> Binding:
        for _ in range(4):
            row = function.nodes[node]
            value = self.held(function, node)
            if value is not None:
                node = value
                continue
            if row[0] != "call":
                break
            call = function.calls[row[1]]
            position = self.returned_argument(call.callee)
            if position is None or position >= len(call.args):
                break
            node = call.args[position]
        kind = row[0]
        if kind == "param":
            return Binding("param", row[1])
        if kind == "const":
            return Binding("const", value=row[1])
        if kind == "null":
            return Binding("const", value=0)
        if kind == "load" and function.nodes[row[1]][0] == "param":
            return Binding("pointee", function.nodes[row[1]][1])
        found: set[int] = set()
        members: set[tuple[int, Storage]] = set()
        for item in self.flow(function, node):
            row = function.nodes[item]
            if row[0] == "param":
                found.add(row[1])
            elif row[0] == "load" and self.held(function, item) is None:
                owner = self._parameter(function, row[1])
                if owner is None:
                    return UNKNOWN
                members.add((owner, storage(function, row[1])))
            elif row[0] == "global":
                variable = self.program.globals.get(row[1])
                if variable is None or variable.type != "string literal":
                    return UNKNOWN
            elif row[0] in {"local", "function", "opaque"}:
                return UNKNOWN
            elif row[0] == "call" and self.returned_argument(function.calls[row[1]].callee) is None:
                return UNKNOWN
        if len(found) == 1 and not members:
            return Binding("derived", found.pop())
        if len(members) == 1 and not found - {next(iter(members))[0]}:
            owner, place = members.pop()
            return Binding("member", owner, place=place)
        if len(found) > 1 and not members:
            return Binding("combined")
        return UNKNOWN

    @staticmethod
    def _parameter(function: FunctionFacts, address: int) -> int | None:
        """The parameter whose object ``address`` lies in, when no other pointer is followed on the way."""
        while True:
            row = function.nodes[address]
            if row[0] == "param":
                return row[1]
            if row[0] not in {"field", "index"}:
                return None
            address = row[1]

    # Propagation -------------------------------------------------------------------------------------

    def of(self, symbol: str) -> Iterable[Effect]:
        """Operations a called symbol performs on its arguments."""
        known = v.standard(symbol)
        if known is not None:
            result = "return" if known.operation in {v.ALLOCATE, v.RESIZE} else ""
            if v.RESULT in known.role_map():
                result = "argument"
            return (Effect(known.operation, known.name,
                           tuple((role, Binding("param", position)) for position, role in known.roles), result),)
        if self.releases_unseen(symbol):
            return (Effect(v.RELEASE, "operator delete", ((v.RELEASED, Binding("param", 0)),), ""),)
        if symbol in self.seeds:
            derived = [effect for effect in self.summaries.get(symbol, {}).values() if effect.operation not in
                       {seed.operation for seed in self.seeds[symbol]}]
            return (*self.seeds[symbol], *derived)
        return tuple(self.summaries.get(symbol, {}).values())

    def node(self, function: FunctionFacts, position: int, binding: Binding) -> int | None:
        """The caller's node for a callee's binding."""
        args = function.calls[position].args
        return args[binding.index] if 0 <= binding.index < len(args) else None

    def _lift(self, function: FunctionFacts, position: int, effect: Effect, callee: str) -> Effect | None:
        call = function.calls[position]
        if effect.operation == v.RESET and function.role == "constructor":
            return None  # a new object holds no memory that this could end
        roles: list[tuple[str, Binding]] = []
        for role, binding in effect.roles:
            node = self.node(function, position, binding)
            if node is None:
                roles.append((role, binding if binding.kind == "const" else UNKNOWN))
                continue
            here = self.bind(function, node)
            if binding.kind == "derived" and here.kind == "param":
                here = Binding("derived", here.index)
            elif binding.kind == "pointee":
                address = function.nodes[node]
                if here.kind == "param":
                    here = Binding("pointee", here.index)
                elif address[0] == "local" and role == v.RELEASED:
                    # &parameter handed to a function that releases what it points to
                    here = UNKNOWN
                else:
                    here = Binding("member", here.index, place=storage(function, node)) if here.kind == "derived" else UNKNOWN
            elif binding.kind == "member":
                here = Binding("member", here.index, place=binding.place) if here.kind in {"param", "derived"} else UNKNOWN
            roles.append((role, here))
        table = dict(roles)
        for needed in v.REQUIRED[effect.operation]:
            if table.get(needed, UNKNOWN).kind not in {"param", "derived", "pointee"}:
                return None
            index = table[needed].index
            if function.owner and index == 0 and function.params and function.params[0].name == "this" and \
                    table[needed].kind == "derived":
                return None  # a fixed part of the object itself, not something the caller passed
            if index < len(function.params) and function.params[index].returned:
                return None  # the function's own return value, which the compiler passes by address
        result, fresh = "", True
        if effect.operation in {v.ALLOCATE, v.RESIZE}:
            result, fresh, target = self._leaves(function, position, effect)
            if not result:
                return None
            table.pop(v.RESULT, None)
            if target is not None:
                table[v.RESULT] = target
        chain = (callee, *effect.chain)
        if len(chain) > _MAX_CHAIN:
            self.truncated.add(function.key)
            return None
        if call.callee == function.key:
            return None
        generated = effect.generated or call.lowered and self._added(function, position, effect)
        return Effect(effect.operation, effect.underlying, tuple(table.items()), result, chain,
                      fresh and effect.fresh, effect.allocator, generated,
                      max(effect.targets, len(self.called(function, position).symbols)))

    def _added(self, function: FunctionFacts, position: int, effect: Effect) -> bool:
        """Compilers turn both ``memcpy(...)`` and ``a = b`` into the same operation; only the source tells them apart."""
        if self.written is None:
            return False
        for role, binding in effect.roles:
            node = self.node(function, position, binding)
            if role in {v.SIZE, v.COUNT} and (node is None or function.nodes[node][0] != "const"):
                return False
        call = function.calls[position]
        return self.written.generated((call.path, call.line, call.column), effect.operation)

    def _leaves(self, function: FunctionFacts, position: int, effect: Effect) -> tuple[str, bool, Binding | None]:
        """How memory from a call leaves the function: returned, written through a parameter, or not at all."""
        if effect.result == "argument":
            binding = effect.role(v.RESULT)
            node = self.node(function, position, binding) if binding else None
            if node is None:
                return "", True, None
            here = self.bind(function, node)
            if here.kind == "param":
                return "argument", True, here
            produced = {number for number, row in enumerate(function.nodes) if row == ("load", node)}
        else:
            produced = {number for number, row in enumerate(function.nodes) if row == ("call", position)}
        if not produced:
            return "", True, None
        if function.returns_pointer:
            leaves = [item for value, _ in function.returns for item in alternatives(function, value)]
            mine = [item for item in leaves if produced & self.flow(function, item)]
            if mine:
                rest = [item for item in leaves if item not in mine and function.nodes[item][0] != "null"
                        and not self._allocated(function, item)]
                return "return", not rest, None
        for store in function.stores:
            if function.nodes[store.address][0] == "param" and produced & self.flow(function, store.value):
                variable = function.params[function.nodes[store.address][1]]
                if variable.name != "this" and ("*" in variable.type or "&" in variable.type or not variable.type):
                    return "argument", True, Binding("param", function.nodes[store.address][1])
        return "", True, None

    def _allocated(self, function: FunctionFacts, node: int) -> bool:
        for item in self.flow(function, node):
            row = function.nodes[item]
            if row[0] == "call" and any(effect.operation in {v.ALLOCATE, v.RESIZE} and effect.fresh
                                        for symbol in self.called(function, row[1]).symbols for effect in self.of(symbol)):
                return True
        return False

    def run(self) -> None:
        """Propagate to a fixed point, starting from the functions that call something already known."""
        self.summaries.clear()
        pending: deque[int] = deque()
        queued: set[int] = set()

        def push(symbol: str) -> None:
            for number in self._callers.get(symbol, ()):
                if number not in queued:
                    queued.add(number)
                    pending.append(number)

        for symbol in sorted(self._callers):
            if v.standard(symbol) is not None or symbol in self.seeds or self.releases_unseen(symbol):
                push(symbol)
        while pending:
            number = pending.popleft()
            queued.discard(number)
            function = self._functions[number]
            if v.standard(function.key) is not None:
                continue
            known = self.summaries[function.key]
            changed = False
            for position in range(len(function.calls)):
                target = self.called(function, position)
                for symbol in target.symbols:
                    for effect in self.of(symbol):
                        lifted = self._lift(function, position, effect, symbol)
                        if lifted is None:
                            continue
                        identity = lifted.identity()
                        current = known.get(identity)
                        if current is None or (lifted.targets, len(lifted.chain)) < (current.targets, len(current.chain)):
                            known[identity] = replace(lifted, fresh=lifted.fresh and (current is None or current.fresh))
                            changed = True
                        elif current.fresh and not lifted.fresh:
                            known[identity] = replace(current, fresh=False)
                            changed = True
            if changed:
                push(function.key)

    def thin(self, function: FunctionFacts) -> bool:
        """Whether a function does little besides the operation it passes on."""
        callees = {call.callee for call in function.calls if not call.lowered and call.callee}
        others = [symbol for symbol in callees if v.standard(symbol) is None
                  and any(body.origin != LIBRARY for body in self.program.bodies(symbol))]
        persistent = sum(function.nodes[store.address][0] not in {"local", "param", "index", "field"}
                         or (function.nodes[store.address][0] == "field" and bool(function.owner))
                         for store in function.stores)
        return len(others) <= 2 and len(callees) <= 5 and persistent <= 1 and len(function.successors) <= 16
