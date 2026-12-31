"""Recognise allocators by what they do with memory and state, never by name.

Each rule looks at one function with its small helpers read in place: where the pointer it hands out comes
from, and which stored state the function changes so the next call hands out something else. Releases,
resets and backing storage are then found through the same state.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field, replace

from . import vocabulary as v
from .effects import Binding, Effect, Effects
from .facts import LIBRARY, FunctionFacts, Store
from .program import Expander, Program, Storage, alternatives, always_after, direct, root, storage, strip

CONFIRMED, CANDIDATE = "confirmed", "candidate"
POINTER, HANDLE = "pointer", "handle"
_TRANSPARENT = ("std::array<", "std::atomic<", "std::__atomic")  # library types that only wrap the project's own data


@dataclass(slots=True)
class Detection:
    kind: str
    function: FunctionFacts
    state: dict[str, Storage]
    reasons: list[str]
    doubts: list[str] = field(default_factory=list)
    hands_out: str = POINTER
    claims: set[int] = field(default_factory=set)  # values that mean "in use"
    leaf: int = -1
    view: FunctionFacts | None = None
    holders: set[Storage] = field(default_factory=set)
    line: int = 0
    sizes: set[int] = field(default_factory=set)  # parameters the requested size is computed from
    moves: bool = True


@dataclass(slots=True)
class Allocator:
    id: str
    kind: str
    owner: str
    state: dict[str, Storage]
    status: str
    hands_out: str
    allocate: list[str]
    release: dict[str, str] = field(default_factory=dict)  # function -> how it was recognised
    release_all: dict[str, str] = field(default_factory=dict)
    rewind: dict[str, str] = field(default_factory=dict)
    initialise: dict[str, str] = field(default_factory=dict)
    reclaim: dict[str, str] = field(default_factory=dict)  # releases a block the allocator chooses
    standard_release: tuple[str, ...] = ()  # standard functions that release its memory
    backing: list[tuple[str, str]] = field(default_factory=list)  # (where from, detail)
    reasons: list[str] = field(default_factory=list)
    doubts: list[str] = field(default_factory=list)
    lines: dict[str, int] = field(default_factory=dict)
    sizes: dict[str, int] = field(default_factory=dict)  # allocating function -> its size parameter
    through: dict[str, str] = field(default_factory=dict)  # function that only calls a release-all -> that function
    moves: bool = True  # whether growth can move what a container already holds

    def ends(self) -> tuple[str, ...]:
        """What ends the lifetime of memory it handed out, as far as this program shows."""
        found = [end for end in v.KINDS[self.kind].ends if self.moves or end != v.GROWTH]
        if self.release and v.INDIVIDUAL not in found:
            found.insert(0, v.INDIVIDUAL)
        if self.release_all and v.RELEASE_ALL not in found:
            found.append(v.RELEASE_ALL)
        if self.rewind and v.REWIND not in found:
            found.append(v.REWIND)
        if self.reclaim:
            found.append(v.OLDEST)
        return tuple(found)


def _reach(facts: FunctionFacts, node: int) -> set[int]:
    """Everything a value depends on, following loads to their addresses."""
    seen: set[int] = set()
    pending = [node]
    while pending:
        item = pending.pop()
        if item in seen:
            continue
        seen.add(item)
        row = facts.nodes[item]
        kind = row[0]
        if kind in {"field", "part", "load"}:
            pending.append(row[1])
        elif kind == "index":
            pending += (row[1], row[3])
        elif kind in {"bin", "cmp"}:
            pending += (row[2], row[3])
        elif kind == "choice":
            pending += (value for value, _ in facts.choices[row[1]])
    return seen


def _given(facts: FunctionFacts, node: int) -> bool:
    """Whether a value comes from the caller's arguments alone."""
    kinds = {facts.nodes[item][0] for item in _reach(facts, node)}
    return "param" in kinds and not kinds & {"load", "call"}


def _inside_library(place: Storage) -> bool:
    """Whether a place is a standard container's own bookkeeping, which every object of that type shares here."""
    while place[0] in {"element", "pointee"}:
        place = place[1]
    return place[0] == "member" and place[1].startswith("std::") and not place[1].startswith(_TRANSPARENT)


def _settled(view: FunctionFacts) -> FunctionFacts:
    """Read a local whose address was taken as the values this function stores in it.

    ``int Index = m_First; ... m_Free.push_back(Index)`` otherwise hides that the result is ``m_First``.
    """
    stored: dict[int, list[tuple[int, int]]] = defaultdict(list)
    for store in view.stores:
        if view.nodes[store.address][0] == "local":
            stored[store.address].append((store.value, store.block))
    reads = [(number, row[1]) for number, row in enumerate(view.nodes) if row[0] == "load" and row[1] in stored]
    if not reads:
        return view
    view = replace(view, nodes=list(view.nodes), choices=list(view.choices))
    for number, address in reads:
        view.nodes[number] = ("choice", len(view.choices))
        view.choices.append(stored[address])
    return view


def _loops(facts: FunctionFacts, node: int) -> bool:
    """Whether a control-flow choice feeds itself, that is, walks along something in a loop."""
    row = facts.nodes[node]
    return row[0] == "choice" and any(node in _reach(facts, value) for value, _ in facts.choices[row[1]] if value != node)


def _exits(facts: FunctionFacts, returns: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    """Each value that can leave the function, with the block that decides it."""
    found: list[tuple[int, int]] = []
    pending, seen = list(returns), set()
    while pending:
        value, block = pending.pop()
        if (value, block) in seen:
            continue
        seen.add((value, block))
        row = facts.nodes[value]
        if row[0] == "choice" and not _loops(facts, value):
            pending += facts.choices[row[1]]
        elif row[0] not in {"null", "opaque"}:
            found.append((value, block))
    return found


def _constant(facts: FunctionFacts, node: int) -> int | None:
    row = facts.nodes[node]
    return row[1] if row[0] == "const" else 0 if row[0] == "null" else None


def _wrapping(facts: FunctionFacts, node: int) -> bool:
    """Whether a value is reduced into a range: a remainder, or a mask that keeps the low bits."""
    row = facts.nodes[node]
    if row[0] != "bin":
        return False
    if row[1] in {"urem", "srem", "rem"}:
        return True
    if row[1] == "and":
        for side in (row[2], row[3]):
            value = _constant(facts, side)
            if value is not None:
                return value > 0
            inner = facts.nodes[side]
            if inner[0] == "bin" and (inner[1] == "xor" or inner[1] == "sub" and _constant(facts, inner[2]) == 0):
                return False
        return True
    return False


def _lowers(facts: FunctionFacts, node: int) -> bool:
    row = facts.nodes[node]
    if row[0] == "index":
        step = _constant(facts, row[3])
        return step is not None and step < 0
    if row[0] != "bin":
        return False
    step = _constant(facts, row[3])
    return row[1] == "sub" and (step is None or step > 0) or row[1] == "add" and step is not None and step < 0


class Classifier:
    def __init__(self, program: Program, effects: Effects):
        self.program = program
        self.effects = effects
        self.detections: list[Detection] = []
        self.rejected: dict[str, tuple[str, str]] = {}  # function -> (kind it resembles, why it is not one)
        self.allocators: list[Allocator] = []
        self._names = {function.key: function.name for function in program}
        self._allocating = self._transitive_allocation()
        self._freed: dict[Storage, list[tuple[FunctionFacts, int]]] = defaultdict(list)
        self._filled: dict[Storage, list[FunctionFacts]] = defaultdict(list)
        self._contained: dict[Storage, list[tuple[FunctionFacts, str, int]]] = defaultdict(list)
        self._callers: dict[str, list[tuple[FunctionFacts, int]]] = defaultdict(list)
        self._views: dict[tuple[str, str], FunctionFacts] = {}
        self._index()

    # Indexes -----------------------------------------------------------------------------------------

    def _transitive_allocation(self) -> set[str]:
        callers: dict[str, set[str]] = defaultdict(set)
        found: set[str] = set()
        for function in self.program:
            for call in function.calls:
                known = v.standard(call.callee)
                if known is not None and known.operation == v.ALLOCATE:
                    found.add(function.key)
                elif call.callee:
                    callers[call.callee].add(function.key)
        pending = list(found)
        while pending:
            for name in callers[pending.pop()]:
                if name not in found:
                    found.add(name)
                    pending.append(name)
        return found

    def _index(self) -> None:
        for function in self.program:
            if function.origin == LIBRARY:
                continue
            for position, call in enumerate(function.calls):
                for symbol in self.effects.called(function, position).symbols:
                    self._callers[symbol].append((function, position))
                    for effect in self.effects.of(symbol):
                        if effect.operation in {v.RELEASE, v.FILL}:
                            self._note(function, position, effect)
                member = v.container_member(self._names.get(symbol, "")) if call.callee and (symbol := call.callee) else None
                if member and call.args:
                    place = storage(function, call.args[0])
                    if place[0] not in {"unknown", "local"}:
                        self._contained[place].append((function, member[1], position))

    def _note(self, function: FunctionFacts, position: int, effect: Effect) -> None:
        binding = effect.role(v.RELEASED if effect.operation == v.RELEASE else v.DESTINATION)
        node = self.effects.node(function, position, binding) if binding else None
        if node is None or binding is None:
            return
        if effect.operation == v.FILL:
            place = storage(function, strip(function, node) if function.nodes[node][0] == "index" else node)
            self._filled[place].append(function)
            return
        if binding.kind == "pointee":
            self._freed[storage(function, node)].append((function, position))
            return
        for item in self.effects.flow(function, node):
            row = function.nodes[item]
            if row[0] == "load":
                place = storage(function, row[1])
                if place[0] not in {"local", "unknown", "param"}:
                    self._freed[place].append((function, position))

    # Detection ---------------------------------------------------------------------------------------

    def view(self, function: FunctionFacts, expander: Expander) -> FunctionFacts:
        return expander.expand(function)

    def run(self) -> None:
        candidates = [function for function in self.program if function.origin != LIBRARY and self._hands_out(function)]
        first = self._detect_all(candidates, frozenset())
        # A caller of a detected allocator looks like one too once it is read in place; keep those calls
        # visible and only count functions that still show the behaviour themselves.
        known = {detection.function.key for detection in first}
        self.rejected.clear()
        self.detections = self._detect_all(candidates, known)
        found = {detection.function.key for detection in self.detections}
        self.detections += [d for d in first if d.function.key not in found and not self._calls_any(d.function, known)]
        self._group()

    def _calls_any(self, function: FunctionFacts, names: set[str]) -> bool:
        return any(call.callee in names and call.callee != function.key for call in function.calls)

    def _hands_out(self, function: FunctionFacts) -> bool:
        if function.returns_pointer or function.role.startswith("operator_new"):
            return True
        if any("**" in p.type or "*&" in p.type for p in function.params):
            return True
        return bool(function.returns) and any(word in function.return_type for word in ("int", "short", "long", "size_t"))

    def _detect_all(self, functions: list[FunctionFacts], opaque: Iterable[str]) -> list[Detection]:
        names = frozenset(opaque)

        def closed(symbol: str) -> bool:
            return symbol in names or symbol in self.effects.seeds or v.standard(symbol) is not None

        def member(symbol: str) -> tuple[str, str]:
            return v.container_member(self._names.get(symbol, "")) or ("", "")

        expander = Expander(self.program, lambda symbol: closed(symbol) or bool(member(symbol)[0]))
        # Slot numbers often link through a vector, which has to be read as the array it is.
        by_number = Expander(self.program, lambda symbol: closed(symbol) or member(symbol)[0] not in {"", "vector"}
                             or member(symbol)[0] == "vector" and member(symbol)[1] != "operator[]")
        found = []
        for function in functions:
            views = [_settled(expander.expand(function))]
            if any(call.callee and member(call.callee) == ("vector", "operator[]") for call in function.calls):
                views.append(_settled(by_number.expand(function)))
            detection = next((d for view in views if (d := self._detect(function, view)) is not None), None)
            if detection is not None:
                found.append(detection)
        return found

    def _leaves(self, view: FunctionFacts) -> Iterator[tuple[int, int, str]]:
        if view.returns_pointer or view.role.startswith("operator_new"):
            for node, block in _exits(view, view.returns):
                if view.nodes[node][0] not in {"const", "param"}:
                    yield node, block, POINTER
        elif view.returns and view.return_type not in {"void", "bool"}:
            for node, block in _exits(view, view.returns):
                if view.nodes[node][0] not in {"const", "param"}:
                    yield node, block, HANDLE
        for store in view.stores:
            row = view.nodes[store.address]
            if row[0] == "param" and ("**" in view.params[row[1]].type or "*&" in view.params[row[1]].type):
                for node, _ in _exits(view, [(store.value, store.block)]):
                    if view.nodes[node][0] not in {"const", "param"}:
                        yield node, store.block, POINTER

    def _detect(self, function: FunctionFacts, view: FunctionFacts) -> Detection | None:
        best: Detection | None = None
        for leaf, block, hands_out in self._leaves(view):
            for rule in (self._cursor, self._element, self._stack_of_free, self._container, self._static):
                found = rule(view, leaf, block, hands_out)
                if found is None:
                    continue
                found.function, found.view, found.leaf, found.hands_out = function, view, leaf, hands_out
                if best is None or len(found.doubts) < len(best.doubts):
                    best = found
                break
        if best is None:
            return None
        if "const " in function.return_type and best.hands_out == POINTER and function.returns_pointer and \
                best.kind not in {v.RING, v.ROTATING_BUFFER, v.STATIC_BUFFER}:
            self._reject(function, best.kind, "returns read-only memory, so it reads what is already there")
            return None
        return best

    def _reject(self, function: FunctionFacts, kind: str, why: str) -> None:
        self.rejected.setdefault(function.key, (kind, why))

    def _persistent(self, view: FunctionFacts, address: int) -> bool:
        if _inside_library(storage(view, address)):
            return False
        row = root(view, address)
        if row[0] in {"param", "global"}:
            return True
        return row[0] == "call" and not self._fresh_call(view, row[1])

    def _fresh_call(self, view: FunctionFacts, position: int) -> bool:
        return any(effect.operation in {v.ALLOCATE, v.RESIZE} for symbol in self.effects.called(view, position).symbols
                   for effect in self.effects.of(symbol))

    def _fresh(self, view: FunctionFacts, node: int) -> bool:
        return any(view.nodes[item][0] == "call" and self._fresh_call(view, view.nodes[item][1])
                   for item in direct(view, node))

    def _grows(self, view: FunctionFacts) -> bool:
        """Whether the function can bring in more backing memory."""
        return any(call.callee in self._allocating or (standard := v.standard(call.callee)) is not None
                   and standard.operation == v.ALLOCATE for call in view.calls)

    def _cursor(self, view: FunctionFacts, leaf: int, block: int, hands_out: str) -> Detection | None:
        """Arena, slot counter, ring and free list: the result comes from stored state that then moves on."""
        near = direct(view, leaf)
        updates: dict[int, list[Store]] = defaultdict(list)
        for store in view.stores:
            updates[store.address].append(store)
        for item in sorted(near):
            row = view.nodes[item]
            if row[0] != "load" or row[1] not in updates or not self._persistent(view, row[1]):
                continue
            address = row[1]
            moves, links, restarts, lowered, line = [], [], [], False, 0
            for store in updates[address]:
                for value in alternatives(view, store.value):
                    if value == item:
                        continue
                    parts = direct(view, value)
                    line = line or store.line
                    if item in parts:
                        moves.append(value)
                        lowered |= _lowers(view, value)
                    elif any(view.nodes[part][0] == "load" and item in _reach(view, view.nodes[part][1]) for part in parts):
                        links.append(value)
                    elif not self._fresh(view, value) and root(view, value)[0] in {"const", "null", "global", "param"}:
                        restarts.append(value)
            place = storage(view, address)
            if place[0] == "unknown" or not (moves or links):
                continue
            if place[0] in {"param", "pointee"} and moves and all(self._fixed_step(view, value, item) for value in moves):
                self._reject(view, v.SLOT_COUNTER, "steps the caller's own pointer over data the caller already has")
                continue
            holders = {storage(view, view.nodes[n][1]) for n in _reach(view, address) if view.nodes[n][0] == "load"}
            sizes = {view.nodes[n][1] for value in moves for n in direct(view, value) if view.nodes[n][0] == "param"
                     and view.params[view.nodes[n][1]].name != "this"}
            detection = Detection("", view, {"cursor": place}, [], holders=holders - {("unknown",)}, line=line, sizes=sizes)
            wraps = any(_wrapping(view, value) for value in moves) or any(
                _wrapping(view, n) and item in direct(view, n) for n in self._index_values(view, near))
            grows = self._grows(view)
            if links:
                found = self._linked(view, detection, item, address, restarts, grows, hands_out)
                if found is not None and found.kind == v.RING:
                    self._block_mark(view, leaf, found)
                return found
            if hands_out == HANDLE:
                return None
            if wraps or (restarts and not grows and not lowered):
                static = any(view.nodes[n][0] == "global" for n in near)
                detection.kind = v.ROTATING_BUFFER if static else v.RING
                detection.reasons.append("the stored cursor is reduced into range" if wraps
                                         else "the stored cursor starts again at the front")
                if self._filled_from_outside(view, item):
                    detection.doubts.append("the limit is the number of items an external call just delivered, so it reads out a batch")
                self._block_mark(view, leaf, detection)
                return detection
            if lowered:
                self._reject(view, v.ARENA, "the stored cursor moves back, so it takes something off rather than handing out new memory")
                return None
            fixed = all(self._fixed_step(view, value, item) for value in moves)
            detection.kind = v.SLOT_COUNTER if fixed else v.ARENA
            detection.reasons.append("the returned address comes from a stored cursor that then moves by "
                                     + ("a fixed step" if fixed else "the requested size"))
            if fixed and not any(view.nodes[n][0] == "index" for n in near):
                detection.doubts.append("a pointer that moves one element at a time can also be a reader")
            limited = any({item, *moves} & direct(view, branch.condition) for branch in view.branches)
            if limited:
                detection.reasons.append("the new position is checked against a limit")
            if place[0] == "param":
                detection.doubts.append("the cursor belongs to the caller, which is also how parsers step through input")
            return detection
        return None

    def _filled_from_outside(self, view: FunctionFacts, cursor: int) -> bool:
        """Whether the cursor is compared with a stored count that this function sets from a call's result."""
        counts = {view.nodes[store.address] for store in view.stores
                  if any(view.nodes[n][0] == "call" for value in alternatives(view, store.value) for n in direct(view, value))}
        for branch in view.branches:
            parts = direct(view, branch.condition)
            if cursor in parts and any(view.nodes[n][0] == "load" and view.nodes[view.nodes[n][1]] in counts for n in parts):
                return True
        return False

    def _block_mark(self, view: FunctionFacts, leaf: int, detection: Detection) -> None:
        """The in-use mark in a block's own header, when the function sets one on the block it returns."""
        blocks = {n for n in direct(view, leaf)}
        for store in view.stores:
            claims = {_constant(view, value) for value in alternatives(view, store.value)}
            if view.nodes[store.address][0] != "field" or None in claims or strip(view, store.address) not in blocks:
                continue
            place = storage(view, store.address)
            if place[0] == "member" and place != detection.state.get("cursor"):
                detection.state["mark"], detection.claims = place, claims
                return

    @staticmethod
    def _index_values(view: FunctionFacts, near: set[int]) -> list[int]:
        return [view.nodes[n][3] for n in near if view.nodes[n][0] == "index"]

    @staticmethod
    def _fixed_step(view: FunctionFacts, value: int, cursor: int) -> bool:
        return all(view.nodes[n][0] in {"const", "bin", "index", "field", "null"} or n == cursor for n in direct(view, value))

    def _linked(self, view: FunctionFacts, detection: Detection, item: int, address: int, restarts: list[int],
                grows: bool, hands_out: str) -> Detection | None:
        again = [value for value in restarts if view.nodes[value][0] == "load"]
        if again and not grows:
            detection.kind = v.RING
            detection.reasons.append("the stored cursor follows a chain of blocks and starts again at the first one")
            return detection
        detection.kind = v.FREE_LIST
        detection.state = {"head": detection.state["cursor"]}
        detection.reasons.append("the stored head is handed out and replaced by the block it links to")
        pushes = self._pushes(detection.state["head"])
        if not pushes:
            self._reject(view, v.FREE_LIST, "nothing puts a block back at the head, so it walks or empties a list")
            return None
        detection.reasons.append("another function links a block it is given back in at the head")
        return detection

    def _pushes(self, head: Storage) -> dict[str, str]:
        """Functions that store a caller's block as the new head and link it to the old one."""
        found = {}
        for function, store in self.program.writers.get(head, ()):
            old = {number for number, row in enumerate(function.nodes) if row == ("load", store.address)}
            values = alternatives(function, store.value)
            given = [value for value in values if root(function, value)[0] in {"param", "global", "call"}
                     and not old & _reach(function, value)]
            if not given or not old:
                continue
            if any(other.value in old or old & set(alternatives(function, other.value)) for other in function.stores
                   if other.address != store.address):
                found[function.key] = "links the block in at the head of the free list"
        return found

    def _element(self, view: FunctionFacts, leaf: int, block: int, hands_out: str) -> Detection | None:
        """Pool and block heap: one of many elements, tested and marked before it is handed out."""
        near = direct(view, leaf)
        chosen: dict[int, int] = {}  # element address -> what selects it
        for node in near:
            row = view.nodes[node]
            if row[0] == "index" and _constant(view, row[3]) is None and self._persistent(view, row[1]):
                chosen[node] = row[3]
            elif row[0] == "load" and self._varies(view, node) and self._persistent(view, row[1]):
                chosen[node] = node
            elif row[0] == "choice" and _loops(view, node):
                chosen[node] = node
        new = {store.address for store in view.stores if self._fresh(view, store.value)}
        if hands_out == HANDLE or any(view.nodes[node][0] == "load" and view.nodes[node][1] in new for node in near):
            chosen = {}  # the element is a pointer to memory this function just obtained elsewhere
        selectors = set(chosen.values()) | ({leaf} if hands_out == HANDLE else set())
        if not selectors:
            return None
        tested = [(branch, direct(view, branch.condition)) for branch in view.branches]
        weak: Detection | None = None
        for store in view.stores:
            base = strip(view, store.address)
            row = view.nodes[base]
            same = base in chosen or (row[0] == "index" and (row[3] in selectors or selectors & direct(view, row[3]) and
                                                             _constant(view, row[3]) is None))
            if hands_out == HANDLE and base == leaf:
                same = False
            if not same or not self._persistent(view, store.address):
                continue
            reads = {number for number, item in enumerate(view.nodes) if item == ("load", store.address)}
            branches = [branch for branch, parts in tested if parts & reads]
            mark = storage(view, store.address)
            if mark[0] == "unknown":
                continue
            claims = {value for item in alternatives(view, store.value) if (value := _constant(view, item)) is not None}
            state = {"mark": mark}
            if row[0] == "index" and base not in chosen and hands_out == POINTER:
                state["elements"] = next((storage(view, node) for node in chosen), ("unknown",))
            elif base in chosen:
                state["elements"] = storage(view, base)
            detection = Detection(v.POOL, view, state, [], claims=claims, line=store.line)
            if not branches:
                if view.role.startswith("operator_new"):
                    detection.reasons.append("class operator new hands out an array element and marks it in use")
                    return detection
                continue
            if not always_after(view, store.block, block):
                self._reject(view, v.POOL, "also returns elements it did not mark, so it looks up an element")
                continue
            asked = [value for value in alternatives(view, store.value) if reads & direct(view, value) and any(
                view.nodes[n][0] == "param" and view.params[view.nodes[n][1]].name != "this" for n in direct(view, value))]
            if asked and hands_out == POINTER:
                sizes = {view.nodes[n][1] for value in asked for n in direct(view, value) if view.nodes[n][0] == "param"}
                return Detection(v.ARENA, view, {"cursor": mark, **({"elements": state["elements"]} if "elements" in state else {})},
                                 ["each of several blocks hands out its own space in order: its cursor moves by the requested size",
                                  "the new position is checked against a limit"], line=store.line, sizes=sizes)
            keyed = any(self._against_parameter(view, branch.condition, reads) for branch in branches)
            detection.reasons.append("an element's mark is tested and set before the element is handed out")
            if self._sized(view, base, reads, tested):
                detection.kind = v.BLOCK_HEAP
                detection.reasons.append("the block's size is compared with the requested size")
            if keyed:
                detection.doubts.append("the mark is compared with a value from the caller, as in a keyed look-up")
            if not claims and not keyed:
                detection.doubts.append("the mark is not set to a fixed value")
            if not detection.doubts:
                return detection
            if hands_out == HANDLE and not claims:
                self._reject(view, v.POOL, "adds a missing entry to a table and returns its number, so it looks up an entry")
                continue
            weak = weak or detection
        return weak

    def _varies(self, view: FunctionFacts, node: int) -> bool:
        return any(view.nodes[n][0] == "index" and _constant(view, view.nodes[n][3]) is None or _loops(view, n)
                   for n in _reach(view, node))

    @staticmethod
    def _against_parameter(view: FunctionFacts, condition: int, reads: set[int]) -> bool:
        for node in direct(view, condition):
            row = view.nodes[node]
            if row[0] == "cmp" and row[1] in {"eq", "ne"}:
                for one, other in ((row[2], row[3]), (row[3], row[2])):
                    if reads & direct(view, one) and any(view.nodes[n][0] == "param" for n in direct(view, other)):
                        return True
        return False

    @staticmethod
    def _sized(view: FunctionFacts, base: int, reads: set[int], tested: list[tuple[object, set[int]]]) -> bool:
        """Whether some other member of the same element is ordered against a parameter."""
        for _, parts in tested:
            for node in parts:
                row = view.nodes[node]
                if row[0] != "cmp" or row[1] in {"eq", "ne"}:
                    continue
                for one, other in ((row[2], row[3]), (row[3], row[2])):
                    member = any(view.nodes[n][0] == "load" and n not in reads and strip(view, view.nodes[n][1]) == base
                                 for n in direct(view, one))
                    if member and any(view.nodes[n][0] == "param" and view.params[view.nodes[n][1]].name != "this"
                                      for n in direct(view, other)):
                        return True
        return False

    def _stack_of_free(self, view: FunctionFacts, leaf: int, block: int, hands_out: str) -> Detection | None:
        """Free stack: the last entry of an array of free blocks, with a stored count that goes down."""
        for node in direct(view, leaf):
            row = view.nodes[node]
            if row[0] != "load":
                continue
            entry = strip(view, row[1])
            if view.nodes[entry][0] != "index" or not self._persistent(view, entry):
                continue
            position = direct(view, view.nodes[entry][3])
            for store in view.stores:
                old = view.nodes.index(("load", store.address)) if ("load", store.address) in view.nodes else -1
                if old not in position or not any(_lowers(view, value) for value in alternatives(view, store.value)):
                    continue
                entries, count = storage(view, row[1]), storage(view, store.address)
                pushes = self._stack_pushes(entries, count)
                if not pushes:
                    self._reject(view, v.FREE_STACK, "nothing puts an entry back, so it only empties the array")
                    continue
                return Detection(v.FREE_STACK, view, {"entries": entries, "count": count},
                                 ["the last entry of an array is handed out and the count lowered",
                                  "another function stores an entry it is given and raises the count"], line=store.line)
        return None

    def _stack_pushes(self, entries: Storage, count: Storage) -> dict[str, str]:
        found = {}
        for function, store in self.program.writers.get(entries, ()):
            if root(function, store.value)[0] != "param":
                continue
            raised = any(storage(function, other.address) == count and not any(
                _lowers(function, value) for value in alternatives(function, other.value)) for other in function.stores)
            if raised:
                found[function.key] = "stores the block in the array of free blocks"
        return found

    def _members(self, view: FunctionFacts) -> Iterator[tuple[int, str, str, int]]:
        for position, call in enumerate(view.calls):
            member = v.container_member(self._names.get(call.callee, "")) if call.callee else None
            if member and call.args:
                yield position, member[0], member[1], call.args[0]

    def _container(self, view: FunctionFacts, leaf: int, block: int, hands_out: str) -> Detection | None:
        """Recycler and growable array: the element comes out of a standard container."""
        if hands_out == HANDLE:
            return None
        calls = list(self._members(view))
        if not calls:
            return None
        near = self.effects.flow(view, leaf)
        stored = {number for node in near if view.nodes[node][0] == "load" for number in self._calls_in(view, view.nodes[node][1])}
        address = self._calls_in(view, leaf) - stored
        for position, container, member, subject in calls:
            if member not in v.CONTAINER_PEEK or container == "basic_string":
                continue
            place = storage(view, subject)
            if place[0] in {"local", "unknown"} or not self._persistent(view, subject):
                continue
            if position in address and member in {"operator[]", "at"} and len(view.calls[position].args) > 1 and \
                    _given(view, view.calls[position].args[1]):
                continue  # the caller's number picks the element, so this looks one up
            others = {name for _, _, name, other in calls if storage(view, other) == place}
            if position in stored and others & v.CONTAINER_TAKE:
                puts = [entry for entry in self._contained.get(place, ()) if entry[1] in v.CONTAINER_PUT
                        and entry[0].key != view.key]
                if not puts:
                    self._reject(view, v.RECYCLER, "nothing puts a block back, so it only empties the container")
                    continue
                detection = Detection(v.RECYCLER, view, {"container": place},
                                      ["a block is taken out of a container that other functions put blocks into"],
                                      line=view.calls[position].line)
                if any(self._fresh(view, node) for node, _ in _exits(view, view.returns)):
                    detection.reasons.append("a new block is allocated when the container is empty")
                else:
                    detection.doubts.append("there is no fallback allocation, so this can be a queue of messages")
                return detection
            if position in address and container in {"vector", "deque", "list"} and \
                    (others & v.CONTAINER_GROW or member == "emplace_back"):
                sized = any(name in {"resize", "insert"} and any(
                    view.nodes[n][0] == "param" and view.params[view.nodes[n][1]].name != "this"
                    for argument in view.calls[p].args[1:] for n in _reach(view, argument))
                    for p, _, name, other in calls if storage(view, other) == place)
                return Detection(v.GROWABLE_ARENA if sized else v.GROWABLE_SLOT, view, {"container": place},
                                 [f"a std::{container} grows and the address of the new element is handed out"],
                                 line=view.calls[position].line, moves=container in v.MOVES_ON_GROWTH)
        return None

    def _calls_in(self, view: FunctionFacts, node: int) -> set[int]:
        return {view.nodes[item][1] for item in self.effects.flow(view, node) if view.nodes[item][0] == "call"}

    def _static(self, view: FunctionFacts, leaf: int, block: int, hands_out: str) -> Detection | None:
        """One static character buffer that every call writes again."""
        if hands_out == HANDLE:
            return None
        for node in direct(view, leaf):
            row = view.nodes[node]
            variable = self.program.globals.get(row[1]) if row[0] == "global" else None
            if variable is None or "char" not in variable.type or "const" in variable.type or "[" not in variable.type:
                continue
            written = any(root(view, store.address) == row for store in view.stores)
            for position, call in enumerate(view.calls):
                for symbol in self.effects.called(view, position).symbols:
                    for effect in self.effects.of(symbol):
                        binding = effect.role(v.DESTINATION)
                        target = self.effects.node(view, position, binding) if binding else None
                        if target is not None and root(view, target) == row:
                            written = True
                if any(root(view, argument) == row for argument in call.args):
                    written = True
            if written:
                return Detection(v.STATIC_BUFFER, view, {"elements": ("global", row[1])},
                                 ["every call writes the same static buffer and returns it"], line=view.line)
        return None

    # Grouping ----------------------------------------------------------------------------------------

    def _group(self) -> None:
        """Functions that work on the same stored state are one allocator."""
        groups: list[list[Detection]] = []
        where: dict[tuple[str, Storage], int] = {}
        for detection in sorted(self.detections, key=lambda d: (len(d.doubts), d.function.path, d.function.line, d.function.key)):
            keys = [(role, place) for role, place in detection.state.items()
                    if place[0] not in {"unknown", "param"} and place[-1] != ("unknown",) and place != ("unknown",)]
            number = next((where[key] for key in keys if key in where), None)
            if number is None:
                number = len(groups)
                groups.append([])
            groups[number].append(detection)
            for key in keys:
                where.setdefault(key, number)
        for group in groups:
            self.allocators.append(self._describe(group))
        self._heap()
        self.allocators.sort(key=lambda a: a.id)

    def _identifier(self, kind: str, owner: str, state: str) -> str:
        text = f"{kind}:{owner}" if not state or state == owner else f"{kind}:{state}"
        taken = {allocator.id for allocator in self.allocators}
        number, name = 1, text
        while name in taken:
            number += 1
            name = f"{text}#{number}"
        return name

    def _describe(self, group: list[Detection]) -> Allocator:
        lead = group[0]
        functions = list(dict.fromkeys(d.function.key for d in group))
        key = lead.state.get("cursor") or lead.state.get("head") or lead.state.get("mark") or \
            lead.state.get("container") or lead.state.get("entries") or lead.state.get("elements") or ("unknown",)
        label = lead.function.name if key[0] in {"param", "unknown"} else self.program.label(key)
        owner = key[1] if key[0] == "member" else lead.function.owner or lead.function.path
        allocator = Allocator("", lead.kind, owner, dict(lead.state), CANDIDATE if lead.doubts else CONFIRMED,
                              lead.hands_out, functions, reasons=list(dict.fromkeys(r for d in group[:1] for r in d.reasons)),
                              doubts=list(lead.doubts), lines={d.function.key: d.line for d in group}, moves=lead.moves)
        for detection in group:
            size = self._size_parameter(detection)
            if size is not None:
                allocator.sizes[detection.function.key] = size
        for detection in group:
            for role, place in detection.state.items():
                allocator.state.setdefault(role, place)
        claims = set().union(*(d.claims for d in group))
        holders = set().union(*(d.holders for d in group))
        if lead.kind in {v.ARENA, v.STACK, v.SLOT_COUNTER, v.RING, v.ROTATING_BUFFER}:
            self._cursor_writers(allocator, holders)
        if "mark" in allocator.state:
            self._mark_writers(allocator, claims)
        if allocator.kind == v.RING:
            for name, how in [item for item in allocator.release.items() if not self._names_block(item[0])]:
                del allocator.release[name]
                allocator.reclaim[name] = "marks the block at a stored position as free" if "mark" in how else how
        for name in allocator.initialise:
            allocator.release_all.pop(name, None)
        for name in allocator.release_all:
            allocator.release.pop(name, None)
            allocator.reclaim.pop(name, None)
        if lead.kind == v.FREE_LIST:
            allocator.release.update(self._pushes(allocator.state["head"]))
        if lead.kind == v.FREE_STACK:
            allocator.release.update(self._stack_pushes(allocator.state["entries"], allocator.state["count"]))
        if "container" in allocator.state:
            self._container_writers(allocator)
        if any(d.function.role.startswith("operator_new") for d in group):
            self._class_deletes(allocator, lead.function.owner)
        for name in functions:
            allocator.release.pop(name, None)
            allocator.release_all.pop(name, None)
            allocator.rewind.pop(name, None)
        self._same_object(allocator)
        if allocator.kind == v.ARENA and allocator.rewind:
            allocator.kind = v.STACK
            allocator.reasons.append("another function moves the cursor back")
        allocator.id = self._identifier(allocator.kind, owner, label)
        allocator.backing, places = self._backing(group)
        # A list whose blocks were seen coming only from itself says nothing about where they first came from.
        allocator.backing = [item for item in allocator.backing if item != ("allocator", allocator.id)] or [("unknown", "")]
        self._backing_releases(allocator, places)
        self._judge(allocator)
        return allocator

    def _backing_releases(self, allocator: Allocator, places: set[Storage]) -> None:
        """Freeing the memory an allocator carves up ends every block in it, often in the destructor."""
        states = {place[:2] for place in allocator.state.values()}
        for place in sorted(places, key=str):
            if place[0] != "member" or place[:2] not in states:
                continue
            for function, _ in self._freed.get(place, ()):
                if function.key not in allocator.allocate and function.key not in allocator.initialise:
                    allocator.release.pop(function.key, None)
                    allocator.release_all.setdefault(function.key, "frees the memory the blocks lie in")

    def _names_block(self, name: str) -> bool:
        """Whether a function is told by its caller which block to work on."""
        function = self.program.functions[name][0]
        return any(p.name != "this" and ("*" in p.type or "&" in p.type) for p in function.params)

    def _judge(self, allocator: Allocator) -> None:
        """Lower the status when nothing shows how the memory is obtained or taken back."""
        sources = {source for source, _ in allocator.backing}
        if allocator.kind in {v.ARENA, v.STACK, v.SLOT_COUNTER, v.RING} and not sources & {"heap", "static", "inline", "allocator", "pages"}:
            allocator.doubts.append("the backing storage comes from the caller or was not found, so it may read existing data")
        if allocator.kind in {v.ARENA, v.SLOT_COUNTER} and not (allocator.release_all or allocator.release or allocator.rewind):
            allocator.doubts.append("no function that resets it was found")
        if allocator.kind == v.POOL and not (allocator.release or allocator.release_all):
            allocator.doubts.append("no function that clears the mark was found")
        allocator.doubts = list(dict.fromkeys(allocator.doubts))
        allocator.status = CANDIDATE if allocator.doubts else CONFIRMED

    def _initialises(self, function: FunctionFacts, store: Store) -> bool:
        """Whether a write happens while the object is being made."""
        if function.role == "constructor":
            return True
        row = root(function, store.address)
        return row[0] in {"local", "call"} and (row[0] == "local" or self._fresh_call(function, row[1]))

    def _cursor_writers(self, allocator: Allocator, holders: set[Storage]) -> None:
        cursor = allocator.state["cursor"]
        for function, store in self.program.writers.get(cursor, ()):
            if function.key in allocator.allocate:
                continue
            if self._initialises(function, store):
                allocator.initialise[function.key] = "sets the cursor of a new object"
                continue
            old = {number for number, row in enumerate(function.nodes) if row == ("load", store.address)}
            if self._sets_backing(function, store, cursor):
                allocator.initialise[function.key] = "gives the allocator its memory"
                continue
            for value in alternatives(function, store.value):
                parts = direct(function, value)
                if self._link_of_given(function, value):
                    continue  # keeps the cursor valid while a block given by the caller is taken out of the chain
                if self._fresh(function, value):
                    allocator.initialise[function.key] = "points the cursor at new memory"
                elif old & parts:
                    if _lowers(function, value):
                        allocator.rewind[function.key] = "moves the cursor back"
                elif old & _reach(function, value):
                    allocator.release[function.key] = "moves the cursor on to the next block"
                elif self._given(function, value):
                    given = [other for other in function.stores if other is not store and self._given(function, other.value)
                             and storage(function, other.address)[:2] == cursor[:2]]
                    if given:
                        allocator.initialise[function.key] = "points the cursor at memory from the caller"
                    else:
                        allocator.rewind[function.key] = "sets the cursor to a position from the caller"
                else:
                    allocator.release_all[function.key] = "moves the cursor back to the start"
        for holder in holders:
            for function, position in self._freed.get(holder, ()):
                if function.key not in allocator.allocate:
                    allocator.release_all[function.key] = "frees the blocks the cursor moves through"

    def _sets_backing(self, function: FunctionFacts, store: Store, cursor: Storage) -> bool:
        """Whether a function that resets the cursor also stores a buffer it was given in the same object."""
        return cursor[0] == "member" and any(
            other is not store and storage(function, other.address)[:2] == cursor[:2]
            and "*" in self._member_type(storage(function, other.address))
            and any(self._given(function, value) for value in alternatives(function, other.value)) for other in function.stores)

    def _member_type(self, place: Storage) -> str:
        record = self.program.records.get(str(place[1])) if place[0] == "member" else None
        return record.members.get(place[2], ("", ""))[1] if record else ""

    def _link_of_given(self, function: FunctionFacts, value: int) -> bool:
        for node in direct(function, value):
            row = function.nodes[node]
            if row[0] == "load" and function.nodes[row[1]][0] in {"field", "param"}:
                base = root(function, row[1])
                if base[0] == "param" and function.params[base[1]].name != "this":
                    return True
        return False

    def _given(self, function: FunctionFacts, value: int) -> bool:
        """Whether a value is itself a parameter other than the object, possibly with arithmetic."""
        rows = [function.nodes[n] for n in direct(function, value)]
        return any(row[0] == "param" and function.params[row[1]].name != "this" for row in rows) and \
            not any(row[0] == "load" for row in rows)

    def _mark_writers(self, allocator: Allocator, claims: set[int]) -> None:
        mark = allocator.state["mark"]
        for function, store in self.program.writers.get(mark, ()):
            if function.key in allocator.allocate:
                continue
            values = {_constant(function, value) for value in alternatives(function, store.value)}
            if self._initialises(function, store):
                allocator.initialise[function.key] = "sets the mark of a new object"
                continue
            if values <= claims:
                continue
            reach = _reach(function, store.address)
            if any(_loops(function, node) for node in reach):
                allocator.release_all[function.key] = "clears the mark of every element"
            elif any(function.nodes[n][0] == "param" for n in reach):
                allocator.release[function.key] = "clears the element's mark"
            else:
                allocator.release_all[function.key] = "clears the mark"
        outer = {mark, mark[1] if mark[0] == "element" else mark, allocator.state.get("elements", mark)}
        elements = allocator.state.get("elements", ("unknown",))
        if elements[0] == "element":
            outer.add(elements[1])
        for place in outer:
            if place == ("unknown",) or not isinstance(place, tuple):
                continue
            for function in self._filled.get(place, ()):
                if function.key in allocator.allocate or function.role == "constructor":
                    continue
                if place[0] != "element" and place not in {mark}:
                    allocator.release_all[function.key] = "overwrites the whole array of elements"

    def _container_writers(self, allocator: Allocator) -> None:
        for function, member, _ in self._contained.get(allocator.state["container"], ()):
            if function.key in allocator.allocate or function.role in {"constructor", "destructor"}:
                continue
            if allocator.kind == v.RECYCLER and member in v.CONTAINER_PUT:
                allocator.release[function.key] = f"puts the block back with {member}"
            elif member in v.CONTAINER_CLEAR and member != "resize":
                allocator.release_all[function.key] = f"empties the container with {member}"
            elif allocator.kind != v.RECYCLER and member in v.CONTAINER_TAKE:
                allocator.release[function.key] = f"removes elements with {member}"

    def _class_deletes(self, allocator: Allocator, owner: str) -> None:
        for function in self.program:
            if function.role.startswith("operator_delete") and function.owner == owner and owner:
                allocator.release[function.key] = "is the class's operator delete"

    def _same_object(self, allocator: Allocator) -> None:
        """Functions that call a reset on their own object reset it as well."""
        pending = list(allocator.release_all)
        while pending:
            name = pending.pop()
            for function, position in self._callers.get(name, ()):
                args = function.calls[position].args
                if function.key in allocator.release_all or function.key in allocator.allocate or not args:
                    continue
                if function.owner and function.nodes[args[0]] == ("param", 0) and function.params and \
                        function.params[0].name == "this":
                    if function.role == "constructor" or any(self._sets_backing(function, store, place) for store in
                                                             function.stores for place in allocator.state.values()
                                                             if storage(function, store.address) != place):
                        allocator.initialise.setdefault(function.key, "resets the object while making it")
                        continue
                    allocator.release_all[function.key] = f"calls {self._names.get(name, name)} on the same object"
                    allocator.through[function.key] = name
                    pending.append(function.key)

    # Backing storage ---------------------------------------------------------------------------------

    def _backing(self, group: list[Detection]) -> tuple[list[tuple[str, str]], set[Storage]]:
        """Where the memory comes from, and the stored addresses passed on the way there."""
        found: dict[tuple[str, str], None] = {}
        places: set[Storage] = set()
        for detection in group:
            view = detection.view
            if view is None:
                continue
            if "container" in detection.state:
                found[("container", self.program.label(detection.state["container"]))] = None
                continue
            if detection.hands_out == HANDLE:
                place = detection.state.get("mark") or detection.state.get("head") or detection.state.get("entries")
                if place:
                    found[("handle", self.program.label(place))] = None
                continue
            for item in self._sources(view, detection.leaf, places, 0):
                found[item] = None
        ranked = sorted(found, key=lambda item: ("inline static heap pages allocator container caller handle unknown".split().index(item[0]), item[1]))
        known = [item for item in ranked if item[0] != "unknown"]
        real = [item for item in known if item[0] != "caller"]
        return real or known or ranked, places

    def _sources(self, view: FunctionFacts, node: int, seen: set[Storage], depth: int) -> Iterator[tuple[str, str]]:
        """Follow an address back to the storage it points into."""
        visited: set[int] = set()
        pending = [(node, "")]
        while pending:
            item, member = pending.pop()
            if item in visited:
                continue
            visited.add(item)
            row = view.nodes[item]
            kind = row[0]
            if kind == "field":
                pending.append((row[1], self.program.label(("member", row[2], row[3])) if row[2] else member))
            elif kind == "index":
                pending.append((row[1], member))
            elif kind == "bin":
                left = _constant(view, row[2]) is None
                pending.append((row[2] if left else row[3], member))
            elif kind == "choice":
                pending += [(value, member) for value, _ in view.choices[row[1]]]
            elif kind == "global":
                yield "static", self.program.label(("global", row[1]))
            elif kind == "param":
                if member:
                    yield "inline", member
                    continue
                callers = [] if depth >= 8 or (view.key, row[1]) in seen else self._callers.get(view.key, ())
                seen.add((view.key, row[1]))
                followed = False
                for caller, position in callers:
                    args = caller.calls[position].args
                    if row[1] < len(args) and _constant(caller, args[row[1]]) is None:
                        followed = True
                        yield from self._sources(caller, args[row[1]], seen, depth + 1)
                if not followed:
                    yield "caller", view.params[row[1]].name
            elif kind == "call":
                yield from self._call_source(view, row[1])
            elif kind == "load":
                place = storage(view, row[1])
                if place in seen:
                    continue
                seen.add(place)
                writers = self.program.writers.get(place, ()) if place[0] not in {"unknown", "param", "local"} else ()
                if depth >= 8 or not writers:
                    yield "unknown", "" if place[0] == "unknown" else self.program.label(place)
                    continue
                for function, store in writers:
                    for value in alternatives(function, store.value):
                        if _constant(function, value) is None:
                            yield from self._sources(function, value, seen, depth + 1)

    def _call_source(self, view: FunctionFacts, position: int) -> Iterator[tuple[str, str]]:
        symbols = self.effects.called(view, position).symbols
        for symbol in symbols:
            for effect in self.effects.of(symbol):
                if effect.operation in {v.ALLOCATE, v.RESIZE}:
                    if effect.allocator:
                        yield "allocator", effect.allocator
                    else:
                        known = v.standard(symbol)
                        family = known.family if known else ""
                        yield "pages" if "pages" in family else "heap", effect.underlying
                    return
        name = self._names.get(symbols[0], symbols[0]) if symbols else ""
        yield "unknown", name

    # Heap wrappers -----------------------------------------------------------------------------------

    def _heap(self) -> None:
        """Wrappers of standard allocation whose size comes from the caller, and class operator new."""
        taken = {name for allocator in self.allocators for name in allocator.allocate}
        for function in sorted(self.program, key=lambda f: (f.path, f.line, f.key)):
            if function.origin == LIBRARY or function.key in taken:
                continue
            for effect in self.effects.summaries.get(function.key, {}).values():
                size = effect.role(v.SIZE)
                if effect.operation != v.ALLOCATE or effect.allocator or not effect.result:
                    continue
                class_level = function.role.startswith("operator_new") and bool(function.owner)
                if not class_level and (size is None or not self._caller_sized(function, effect, size.kind)):
                    continue
                known = v.STANDARD.get(effect.underlying)
                family = known.family if known else ""
                kind = v.CLASS_HEAP if class_level else v.HEAP_WRAPPER
                allocator = Allocator("", kind, function.owner or function.path, {}, CONFIRMED, POINTER, [function.key],
                                      standard_release=v.RELEASED_BY.get(family, ()), backing=[("heap", effect.underlying)],
                                      reasons=[f"returns memory from {effect.underlying}, sized by the caller"],
                                      lines={function.key: function.line})
                if not effect.fresh:
                    allocator.doubts.append("can also return memory that already existed")
                    allocator.status = CANDIDATE
                if class_level:
                    self._class_deletes(allocator, function.owner)
                else:
                    allocator.release.update(self._family_releases(function, family))
                allocator.id = self._identifier(kind, function.owner if class_level else function.name, "")
                self.allocators.append(allocator)
                taken.add(function.key)
                break

    def _caller_sized(self, function: FunctionFacts, effect: Effect, kind: str) -> bool:
        """Whether the caller names the size. A size worked out from three or more parameters describes
        something the function builds, such as an image, so that function is a factory and no allocator."""
        if kind != "combined":
            return kind in {"param", "derived"}
        first = effect.chain[0] if effect.chain else effect.underlying
        for position in range(len(function.calls)):
            for symbol in self.effects.called(function, position).symbols:
                known = v.standard(symbol)
                if symbol != first and (known is None or known.name != first):
                    continue
                for inner in self.effects.of(symbol):
                    binding = inner.role(v.SIZE)
                    node = self.effects.node(function, position, binding) if binding else None
                    if node is not None:
                        return sum(function.nodes[item][0] == "param" for item in _reach(function, node)) <= 2
        return False

    def _family_releases(self, function: FunctionFacts, family: str) -> dict[str, str]:
        """Project functions in the same file or class that only release memory of the same family.

        A class's own operator delete is left out: it belongs to that class's operator new."""
        found = {}
        for name, effects in self.effects.summaries.items():
            for effect in effects.values():
                other = self.program.functions.get(name, [None])[0]
                if other is None or other.origin == LIBRARY or other.role.startswith("operator_delete") or \
                        effect.operation != v.RELEASE or effect.allocator or effect.targets > 1 or \
                        (other.path != function.path and (not other.owner or other.owner != function.owner)):
                    continue
                known, released = v.STANDARD.get(effect.underlying), effect.role(v.RELEASED)
                if known is not None and known.family == family and released is not None and released.kind == "param" and \
                        self.effects.thin(other):
                    found[name] = f"passes the block to {effect.underlying}"
        return found

    # Seeds for the next round ------------------------------------------------------------------------

    def seeds(self) -> dict[str, list[Effect]]:
        """The allocators found, as operations their callers perform."""
        found: dict[str, list[Effect]] = defaultdict(list)
        bodies = {function.key: function for function in self.program}
        for allocator in self.allocators:
            if allocator.kind in {v.HEAP_WRAPPER, v.CLASS_HEAP} or allocator.hands_out == HANDLE:
                continue
            for name in allocator.allocate:
                function = bodies[name]
                size = allocator.sizes.get(name)
                roles = () if size is None else ((v.SIZE, Binding("param", size)),)
                if not function.returns_pointer and not function.role.startswith("operator_new"):
                    position = next((i for i, p in enumerate(function.params) if "**" in p.type or "*&" in p.type), None)
                    if position is None:
                        continue
                    found[name].append(Effect(v.ALLOCATE, allocator.id, (*roles, (v.RESULT, Binding("param", position))),
                                              "argument", allocator=allocator.id))
                    continue
                found[name].append(Effect(v.ALLOCATE, allocator.id, roles, "return", allocator=allocator.id))
            for name in allocator.release:
                function = bodies[name]
                position = self._released_parameter(function, allocator.kind)
                if position is not None:
                    found[name].append(Effect(v.RELEASE, allocator.id, ((v.RELEASED, Binding("param", position)),),
                                              allocator=allocator.id))
            for name in allocator.release_all:
                function = bodies[name]
                if function.role != "destructor":
                    roles = ((v.STATE, Binding("param", 0)),) if function.owner and function.params else ()
                    found[name].append(Effect(v.RESET, allocator.id, roles, allocator=allocator.id))
        return dict(found)

    @staticmethod
    def _size_parameter(detection: Detection) -> int | None:
        """The parameter that says how much memory is wanted, or None when that is not clear."""
        if len(detection.sizes) == 1:
            return next(iter(detection.sizes))
        function = detection.function
        if detection.kind in {v.POOL, v.SLOT_COUNTER, v.STATIC_BUFFER} and not function.role.startswith("operator_new"):
            return None
        whole = [i for i, p in enumerate(function.params) if p.name != "this" and not p.record and "*" not in p.type
                 and any(word in p.type for word in ("int", "long", "size", "unsigned"))]
        return whole[0] if len(whole) == 1 or whole and function.role.startswith("operator_new") else None

    @staticmethod
    def _released_parameter(function: FunctionFacts, kind: str) -> int | None:
        """The parameter that says which block to release: its address, or its slot number."""
        pointers = [i for i, p in enumerate(function.params) if p.name != "this" and ("*" in p.type or "&" in p.type)]
        if pointers:
            return pointers[0]
        numbers = [i for i, p in enumerate(function.params) if p.name != "this" and not p.record]
        if len(numbers) == 1 and kind in {v.POOL, v.FREE_LIST, v.FREE_STACK}:
            return numbers[0]
        return 0 if function.params and function.params[0].name == "this" and len(function.params) == 1 else None
