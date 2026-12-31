"""One program's facts, merged from every evidence unit, with the look-ups the classifiers share."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from appsec_review.jobs.job_cpp_compiled_analysis.reader_process import ReaderStopped, read_within_limit
from appsec_review.storage.shared import PublicationThreadPoolExecutor

from .clang_ir import Module, PathMap, read_functions
from .facts import Branch, Call, FunctionFacts, NodeTable, RecordType, Store, UnitFacts, Variable

Storage = tuple[Any, ...]

# A callee is read through as if written in place when it is no larger than this.
_INLINE_NODES, _INLINE_CALLS, _INLINE_STORES, _INLINE_BLOCKS, _INLINE_DEPTH = 70, 6, 8, 14, 3
_EXPANDED_NODES = 6_000
_MEMORY_BYTES = 4 << 30  # one reading process
_CPU_SECONDS = 120


@dataclass(frozen=True, slots=True)
class Unit:
    """One file of compiled evidence and the source file it was compiled from."""

    path: Path
    unit: str
    source: str
    route: str = "published"


@dataclass(slots=True)
class Program:
    functions: dict[str, list[FunctionFacts]] = field(default_factory=lambda: defaultdict(list))
    declared: dict[str, bool] = field(default_factory=dict)
    deleting: set[str] = field(default_factory=set)
    globals: dict[str, Variable] = field(default_factory=dict)
    initializers: dict[str, list[tuple[str, int, str]]] = field(default_factory=lambda: defaultdict(list))
    records: dict[str, RecordType] = field(default_factory=dict)
    aliases: dict[str, str] = field(default_factory=dict)
    unsupported: dict[str, int] = field(default_factory=lambda: defaultdict(int))
    failures: list[tuple[str, str, str]] = field(default_factory=list)  # (unit, symbol or "", reason)
    units: list[Unit] = field(default_factory=list)
    repeats: dict[tuple[str, str], int] = field(default_factory=dict)  # (key, body) -> units that contain it
    derived: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    tables: dict[str, set[tuple[str, ...]]] = field(default_factory=lambda: defaultdict(set))  # class -> its virtual tables
    layouts: dict[str, set[tuple[Any, ...]]] = field(default_factory=lambda: defaultdict(set))
    writers: dict[Storage, list[tuple[FunctionFacts, Store]]] = field(default_factory=lambda: defaultdict(list))
    hooks: dict[tuple[Storage, str], set[str]] = field(default_factory=lambda: defaultdict(set))  # (place, template instance)
    instances: dict[str, list[str]] = field(default_factory=lambda: defaultdict(list))  # template -> its instances

    def __iter__(self) -> Iterator[FunctionFacts]:
        for variants in self.functions.values():
            yield from variants

    def add(self, facts: UnitFacts) -> None:
        for function in facts.functions:
            self.functions[function.key].append(function)
        for name, pointer in facts.declared.items():
            self.declared[name] = self.declared.get(name, False) or pointer
        self.deleting |= facts.deleting
        for name, variable in facts.globals.items():
            known = self.globals.get(name)
            if known is None or (known.size is None and variable.size is not None):
                self.globals[name] = variable
        for name, rows in facts.initializers.items():
            self.initializers[name] = sorted(set(self.initializers[name]) | set(rows))
        for name, record in facts.records.items():
            known = self.records.get(name)
            if known is None or not known.members and record.members:
                self.records[name] = record
            if record.virtual_table:
                self.tables[name].add(record.virtual_table)
            if record.members:
                self.layouts[name].add((record.size, *sorted((offset, member) for offset, (member, _) in record.members.items())))
            for base in record.bases:
                self.derived[base].add(name)
        self.aliases.update(facts.aliases)
        for name, number in facts.unsupported.items():
            self.unsupported[name] += number

    def finish(self) -> None:
        """Build the program-wide indexes once every unit is in."""
        for record in self.records.values():
            if record.name.endswith(">"):
                self.instances[_template(record.name)].append(record.name)
        for variants in self.functions.values():
            variants.sort(key=lambda f: (f.unit, f.body))
        for function in self:
            for store in function.stores:
                place = storage(function, store.address)
                if place[0] in {"param", "local", "unknown"}:
                    continue
                self.writers[place].append((function, store))
                values = [function.nodes[item] for item in alternatives(function, store.value)]
                named = {value[1] for value in values if value[0] == "function"}
                if named:
                    self.hooks[place, instance(function, store.address)] |= named
        for name, rows in self.initializers.items():
            for record, offset, function_name in rows:
                self.hooks[("member", record, offset) if record else ("global", name), ""].add(function_name)

    def hooked(self, function: FunctionFacts, address: int) -> set[str]:
        """Functions stored where ``address`` points, in objects that can be the one used here."""
        place, known = storage(function, address), instance(function, address)
        if not known:
            return {symbol for (stored, _), symbols in self.hooks.items() if stored == place for symbol in symbols}
        return self.hooks.get((place, known), set()) | self.hooks.get((place, ""), set())

    def bodies(self, symbol: str) -> list[FunctionFacts]:
        return self.functions.get(symbol) or self.functions.get(self.aliases.get(symbol, ""), [])

    def shared_names(self) -> list[str]:
        """Names of several different classes, which programs built together can each have."""
        return sorted(name for name in self.layouts.keys() | self.tables.keys()
                      if max(len(self.layouts.get(name, ())), len(self.tables.get(name, ()))) > 1 and name not in self.instances and "(anonymous" not in name
                      and not name.startswith(("std::", "__gnu_cxx::")))

    def descendants(self, record: str) -> set[str]:
        found, pending = {record}, [record]
        while pending:
            for name in self.derived.get(pending.pop(), ()):
                if name not in found:
                    found.add(name)
                    pending.append(name)
        return found

    def label(self, place: Storage) -> str:
        """Readable name of a storage place."""
        kind = place[0]
        if kind == "member":
            name = next((self.records[record].members[place[2]][0]
                         for record in (place[1], *self.instances.get(place[1], ()))
                         if record in self.records and place[2] in self.records[record].members), "")
            return f"{place[1]}::{name}" if name else f"{place[1]}+{place[2]}"
        if kind == "global":
            variable = self.globals.get(place[1])
            return variable.name if variable and variable.name else place[1].split("@")[0]
        if kind == "element":
            return f"{self.label(place[1])}[]"
        if kind == "pointee":
            return f"*{self.label(place[1])}"
        return " ".join(str(item) for item in place)


def _template(name: str) -> str:
    """A template instance's name without its last argument list."""
    depth = 0
    for position in range(len(name) - 1, -1, -1):
        depth += {">": 1, "<": -1}.get(name[position], 0)
        if depth == 0:
            return name[:position]
    return name


def strip(facts: FunctionFacts, node: int) -> int:
    """The object an address lies in, without constant member offsets."""
    while facts.nodes[node][0] == "field":
        node = facts.nodes[node][1]
    return node


def storage(facts: FunctionFacts, address: int, depth: int = 0) -> Storage:
    """A name for the place an address denotes that is the same in every function."""
    row = facts.nodes[address]
    kind = row[0]
    if kind == "global":
        return ("global", row[1])
    if kind == "field":
        return ("member", row[2], row[3]) if row[2] else ("unknown",)
    if depth > 4:
        return ("unknown",)
    if kind == "index":
        inner = storage(facts, row[1], depth + 1)
        return inner if inner[0] in {"unknown", "element"} else ("element", inner)
    if kind == "load":
        inner = storage(facts, row[1], depth + 1)
        return inner if inner[0] == "unknown" else ("pointee", inner)
    if kind in {"param", "local"}:
        return (kind, row[1])
    return ("unknown",)


def instance(facts: FunctionFacts, address: int) -> str:
    """The template instance whose member ``address`` is, such as ``std::function<void (int)>``, when the code shows it."""
    row = facts.nodes[address]
    if row[0] != "field":
        return ""
    owner = facts.nodes[row[1]]
    variables = {"param": facts.params, "local": facts.locals}.get(owner[0])
    record = variables[owner[1]].record if variables is not None else ""
    return record if record.startswith(f"{row[2]}<") else ""


def root(facts: FunctionFacts, address: int) -> tuple[Any, ...]:
    """The node an address is ultimately reached from: a parameter, global, local, call or unknown value."""
    for _ in range(64):
        row = facts.nodes[address]
        if row[0] in {"field", "index", "load", "part"}:
            address = row[1]
        elif row[0] == "bin":
            address = row[2]
        elif row[0] == "choice" and facts.choices[row[1]]:
            leaves = [node for node, _ in facts.choices[row[1]] if facts.nodes[node][0] not in {"null", "const"}]
            following = next((node for node in leaves if node < address), None)
            if following is None:
                return row
            address = following
        else:
            return row
    return ("opaque", "deep")


def direct(facts: FunctionFacts, node: int) -> set[int]:
    """Nodes a value is computed from by arithmetic and control flow alone, stopping at loads and calls."""
    seen: set[int] = set()
    pending = [node]
    while pending:
        item = pending.pop()
        if item in seen:
            continue
        seen.add(item)
        row = facts.nodes[item]
        kind = row[0]
        if kind == "field" or kind == "part":
            pending.append(row[1])
        elif kind == "index":
            pending += (row[1], row[3])
        elif kind in {"bin", "cmp"}:
            pending += (row[2], row[3])
        elif kind == "choice":
            pending += (value for value, _ in facts.choices[row[1]])
    return seen


def always_after(facts: FunctionFacts, first: int, last: int) -> bool:
    """Whether every path to block ``last`` passes through block ``first``."""
    if first == last or first == 0:
        return True
    seen, pending = {0}, [0]
    while pending:
        block = pending.pop()
        if block == last:
            return False
        for following in facts.successors[block] if block < len(facts.successors) else ():
            if following != first and following not in seen:
                seen.add(following)
                pending.append(following)
    return True


def alternatives(facts: FunctionFacts, node: int) -> list[int]:
    """The values a node may take, with control-flow choices flattened."""
    found: list[int] = []
    seen: set[int] = set()
    pending = [node]
    while pending:
        item = pending.pop()
        if item in seen:
            continue
        seen.add(item)
        row = facts.nodes[item]
        if row[0] == "choice":
            pending += reversed([value for value, _ in facts.choices[row[1]]])
        else:
            found.append(item)
    return found


class Expander:
    """Copies of functions with their small callees read in place.

    Accessors, ``std::max``, ``operator[]`` and "is this slot free" helpers otherwise hide exactly the
    stores and tests that tell a pool from a look-up.
    """

    def __init__(self, program: Program, opaque: Callable[[str], bool]):
        self._program = program
        self._opaque = opaque  # callees that must stay visible as calls
        self._small: dict[str, FunctionFacts | None] = {}

    def _callee(self, symbol: str) -> FunctionFacts | None:
        if symbol in self._small:
            return self._small[symbol]
        bodies = self._program.bodies(symbol)
        found = bodies[0] if len(bodies) == 1 else None
        if found is not None and (len(found.nodes) > _INLINE_NODES or len(found.calls) > _INLINE_CALLS
                                  or len(found.stores) > _INLINE_STORES or len(found.successors) > _INLINE_BLOCKS
                                  or self._opaque(symbol)):
            found = None
        self._small[symbol] = found
        return found

    def expand(self, function: FunctionFacts) -> FunctionFacts:
        if not any(self._callee(call.callee) for call in function.calls if call.callee):
            return function
        result = replace(function, nodes=[], choices=[], locals=[], calls=[], stores=[], branches=[], returns=[], declared={})
        table = NodeTable(result.nodes)
        deferred: list[Callable[[], None]] = []
        self._copy(function, None, None, result, table, deferred, (function.key,))
        while deferred:
            deferred.pop()()
        return result

    def _copy(self, body: FunctionFacts, args: tuple[int, ...] | None, site: Call | None, into: FunctionFacts,
              table: NodeTable, deferred: list[Callable[[], None]], stack: tuple[str, ...]) -> int:
        """Append ``body`` to ``into`` and return the node of its result."""
        done: dict[int, int] = {}
        calls: dict[int, int] = {}
        first_local = len(into.locals)
        optional = {store.block for store in body.stores if site is not None and not all(
            always_after(body, store.block, block) for block, row in enumerate(body.successors) if not row)}
        into.locals.extend(body.locals)

        def block(number: int) -> int:
            return site.block if site is not None else number

        def call(number: int) -> int:
            if number in calls:
                return calls[number]
            old = body.calls[number]
            callee = None
            if old.callee and len(stack) <= _INLINE_DEPTH and old.callee not in stack and len(table.nodes) < _EXPANDED_NODES:
                callee = self._callee(old.callee)
            if callee is not None and len(old.args) >= len(callee.params):
                calls[number] = table.add("opaque", "recursive value")
                here = replace(old, block=block(old.block))
                calls[number] = self._copy(callee, tuple(node(item) for item in old.args), here, into, table, deferred,
                                           (*stack, callee.key))
                return calls[number]
            position = len(into.calls)
            new = replace(old, block=block(old.block), args=())
            if site is not None:
                new.path, new.line, new.column = site.path, site.line, site.column
            into.calls.append(new)
            calls[number] = table.add("call", position)
            new.args = tuple(node(item) for item in old.args)
            new.target = node(old.target) if old.target is not None else None
            return calls[number]

        def node(number: int) -> int:
            found = done.get(number)
            if found is not None:
                return found
            row = body.nodes[number]
            kind = row[0]
            if kind == "param" and args is not None:
                new = args[row[1]] if row[1] < len(args) else table.add("opaque", "missing argument")
            elif kind == "local":
                new = table.add("local", first_local + row[1])
            elif kind == "call":
                new = call(row[1])
            elif kind == "choice":
                position = len(into.choices)
                into.choices.append([])
                new = table.add("choice", position)
                deferred.append(lambda: into.choices.__setitem__(
                    position, [(node(value), block(origin)) for value, origin in body.choices[row[1]]]))
            elif kind == "load":
                new = table.add("load", node(row[1]))
            elif kind == "field":
                new = table.add("field", node(row[1]), row[2], row[3])
            elif kind == "index":
                new = table.add("index", node(row[1]), row[2], node(row[3]), row[4])
            elif kind in {"bin", "cmp"}:
                new = table.add(kind, row[1], node(row[2]), node(row[3]))
            elif kind == "part":
                new = table.add("part", node(row[1]), row[2])
            else:
                new = table.add(*row)
            done[number] = new
            return new

        for number in range(len(body.calls)):
            call(number)
        for store in body.stores:
            into.stores.append(Store(node(store.address), node(store.value), block(store.block),
                                     site.line if site is not None else store.line,
                                     store.conditional or store.block in optional))
        for branch in body.branches:
            if site is None:
                into.branches.append(replace(branch, condition=node(branch.condition)))
            else:
                into.branches.append(Branch(node(branch.condition), site.block, -1, -1))
        returned = [(node(value), origin) for value, origin in body.returns]
        if site is None:
            into.returns = returned
            return -1
        if not returned:
            return table.add("opaque", "no value")
        if len({value for value, _ in returned}) == 1:
            return returned[0][0]
        into.choices.append([(value, site.block) for value, _ in returned])
        return table.add("choice", len(into.choices) - 1)


def _limit_memory() -> None:
    import resource
    hard = resource.getrlimit(resource.RLIMIT_AS)[1]
    resource.setrlimit(resource.RLIMIT_AS, (_MEMORY_BYTES if hard == resource.RLIM_INFINITY else min(_MEMORY_BYTES, hard), hard))


def _definitions(unit: Unit, paths: PathMap) -> list[tuple[str, str, str]]:
    _limit_memory()
    module = Module.read(unit.path, unit.unit, unit.source, paths)
    return [(item.key, item.symbol, item.body) for item in module.definitions()]


def _functions(unit: Unit, paths: PathMap, wanted: list[tuple[str, str]]) -> tuple[UnitFacts, list[tuple[str, str]]]:
    _limit_memory()
    failures: list[tuple[str, str]] = []
    module = Module.read(unit.path, unit.unit, unit.source, paths)
    facts = read_functions(module, wanted, lambda symbol, exc: failures.append((symbol, f"{type(exc).__name__}: {exc}"[:300])))
    return facts, failures


def _bounded(reader: Callable[..., Any], *args: Any) -> tuple[Any, str]:
    """(result, "") or (None, why there is none). One file that cannot be read never affects the others."""
    try:
        return read_within_limit(reader, *args, cpu_seconds=_CPU_SECONDS), ""
    except (ReaderStopped, OSError, ValueError, KeyError, IndexError, RecursionError, MemoryError) as exc:
        return None, f"{type(exc).__name__}: {exc}"[:300]


def load_program(units: Iterable[Unit], paths: PathMap, workers: int) -> Program:
    """Read every distinct function body once, however many units repeat it."""
    program = Program(units=sorted(units, key=lambda item: item.unit))
    with PublicationThreadPoolExecutor(max_workers=max(1, workers)) as pool:
        wanted: list[tuple[Unit, list[tuple[str, str]]]] = []
        listed = pool.map(lambda unit: _bounded(_definitions, unit, paths), program.units)
        for unit, (definitions, error) in zip(program.units, listed, strict=True):
            if definitions is None:
                program.failures.append((unit.unit, "", error))
                continue
            mine = []
            for key, symbol, body in definitions:
                seen = program.repeats.get((key, body), 0)
                program.repeats[(key, body)] = seen + 1
                if not seen:
                    mine.append((symbol, body))
            wanted.append((unit, mine))
        read = pool.map(lambda job: _bounded(_functions, job[0], paths, job[1]), wanted)
        for (unit, _), (answer, error) in zip(wanted, read, strict=True):
            if answer is None:
                program.failures.append((unit.unit, "", error))
                continue
            facts, failures = answer
            program.add(facts)
            program.failures += [(unit.unit, symbol, reason) for symbol, reason in failures]
    program.finish()
    return program
