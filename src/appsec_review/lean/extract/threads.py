"""Which memory of a function other threads and signal handlers can write.

``Threads`` takes a program whose addresses were followed by ``Objects`` with ``reads=True``. It finds
where threads start and handlers are installed, what each of them can run, and which objects can be
known to more than one thread. ``about`` then compares what a function and everything it calls uses
with what other threads can write to the same bytes.

An object can only be shared if its address can be found from a variable of the program, from what a
new thread is given, or from memory of a library. Every other object belongs to the thread that made
it, also when several threads run the function that makes it.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace

from .objects import CODE, Access, Changed, Group, Instance, Objects, Thing
from .pointers import ELSEWHERE, INLINE, STRING, ZERO, Address, Effect, Shift

#: A copy of a function: the function that uses it, and the function itself.
Node = tuple[str, str]
#: What a copy of a function does in one line.
User = tuple[Node, int | None]
Rows = dict[Access, set[User]]
#: Stands for all code outside the build, which calls every function that it knows. No function has this name.
OUTSIDE: Node = ("", "")

ENDS_THE_PROGRAM = {"exit", "quick_exit"}


@dataclass(eq=False)
class Start:
    """Something that runs next to the rest of the program, or the program's own first thread."""

    kind: str  # main, thread or signal
    #: The first functions of the target that it runs, or a library function if it runs none.
    first: tuple[str, ...]
    #: The functions that start it, and the target's functions that only pass the call on.
    starters: set[str] = field(default_factory=set)
    through: set[str] = field(default_factory=set)
    entries: set[Node] = field(default_factory=set)
    reach: set[Node] = field(default_factory=set)


@dataclass(eq=False)
class Used:
    """An object that a function uses, with what it does to it and what others can do meanwhile."""

    thing: Thing
    #: Only filled if another writes some of it.
    uses: Rows = field(default_factory=dict)
    #: Why no other thread writes it: ``own`` (one thread has it), ``constant``, ``thread`` (``thread_local``) or
    #: ``quiet`` (nobody writes these bytes). Empty if ``writes`` has something.
    why: str = ""
    writes: Rows = field(default_factory=dict)


@dataclass
class Found:
    #: On which starts the function can run, and which others can run meanwhile.
    on: list[Start]
    others: list[Start]
    #: The copies of the function, and these with everything they call.
    nodes: set[Node]
    own: set[Node]
    used: list[Used]
    #: Functions that it runs and that could not be followed completely, with the reasons.
    unfollowed: dict[str, list[str]] = field(default_factory=dict)
    #: Functions that others run, which write or call something of which nothing is known.
    anywhere: list[str] = field(default_factory=list)
    #: Functions that others run, which call code outside the build that knows the address of some of this memory.
    outside: list[str] = field(default_factory=list)


class _Touched(Changed):
    """What is read or written, where every place in a string's text that is not in its inline part means the whole text."""

    def part(self, a: Access, start: Shift) -> Access | None:
        if a.op != "free" and (a.at.every or a.size is None or a.at.at + a.size > STRING - INLINE):
            a = replace(a, inner=True)
        return super().part(a, start)


class Threads:
    def __init__(self, objects: Objects) -> None:
        assert objects.reads is not None
        self.objects = objects
        self.calls: dict[Node, set[Node]] = defaultdict(set)
        special: dict[int, set[Node]] = {}
        self.given = objects.known_outside()
        given = {(key, key) for key in self.given}
        for site, i in enumerate(objects.calling):
            what = objects.calls[site][1].what
            to = {self._node(site, i, key) for key in objects.targets.get(site, ()) if key != "library"}
            if what in ELSEWHERE:
                special[site] = to | given if site in objects.open else to
            else:
                self.calls[i.owner, i.key] |= to
        self.nodes = dict.fromkeys((i.owner, i.key) for i in (*objects.instances.values(), *objects.calling))
        #: Copies of functions that call code outside the build, which can call back.
        self.leaves = {node for node in self.nodes if node[0] in objects.lost}
        for node in self.leaves:
            self.calls[node].add(OUTSIDE)
        self.calls[OUTSIDE] = given
        self.starts = self._starts(special)
        self.shared = self._shared(special)
        self.writes = _Touched()
        self.uses: dict[Node, list[tuple[Effect, str, int]]] = defaultdict(list)
        for i, (_, e, n) in zip(objects.changing, objects.accesses, strict=True):
            self._note(self.writes, (i.owner, i.key), e, e.op, n)
            self.uses[i.owner, i.key].append((e, e.op, n))
        #: Functions that read, write or call something of which nothing is known.
        self.blind = objects.blind()
        for i, e, n in objects.reads:
            self.uses[i.owner, i.key].append((e, "read", n))
        self._paths: dict[int, dict[Node | None, Node | None]] = {}
        self._written: dict[tuple[int, ...], tuple[set[Node], Changed]] = {}

    def _node(self, site: int, i: Instance, key: str) -> Node:
        if key not in self.objects.homes:  # a library function that is called through a pointer
            return i.owner, f"{key}@{site}"
        return (key, key) if self.objects.in_target(key) or not i.owner else (i.owner, key)

    def _note(self, to: Changed, node: Node, e: Effect, op: str, n: int) -> None:
        user = node, e.line
        for p in self.objects.leads(n):
            thing, at = self.objects.places[p]
            if thing.kind not in ("constant", *CODE):
                size = 8 if e.what == "bucket" and at != ZERO else e.size
                to.direct[thing][Access(op, at, size, e.what == "text")].add(user)

    # -- threads ------------------------------------------------------------------------------

    def _starts(self, special: Mapping[int, set[Node]]) -> list[Start]:
        o = self.objects
        main = Start("main", ())
        for unit, d in o.units.items():
            if "main" in d.m.defines:
                main.entries |= {(key, key) for key in o.bodies(unit, "main")[:1]}
            if "llvm.global_ctors" in d.m.globals_text:
                g = d.m.global_var("llvm.global_ctors")
                for _, a, _ in o.addresses(unit, g.init, g.ty):
                    main.entries |= {(key, key) for key in o.bodies(unit, a.name.split("\0")[1])}
        main.entries &= self.nodes.keys()
        #: Functions that take the place of a library function can be called by the library on any thread.
        always = {(key, key) for (_, key) in o.instances for name in ("_Znwm", "_ZdlPv", "malloc", "free")
                  if key.split("@")[0] == name}
        at_exit = set().union(*(to for site, to in special.items() if o.calls[site][1].what == "exit"))
        out: dict[tuple[str, tuple[str, ...]], Start] = {}
        #: Functions that start something of which not everything was found, and what it is.
        self.unfound: set[tuple[str, str]] = set()
        ends: dict[tuple[Node, int], set[Node]] = defaultdict(set)
        for site, to in special.items():
            _, e, _ = o.calls[site]
            if e.what == "threadend":
                i = o.calling[site]
                ends[(i.owner, i.key), id(e.ins)] |= to
        for site, to in special.items():
            _, e, n = o.calls[site]
            if e.what not in ("thread", "signal"):
                continue
            i = o.calling[site]
            node = i.owner, i.key
            if "library" in o.targets.get(site, ()) or not to and o.leads(n) != o.leads(o.nothing):
                self.unfound.add((i.owner, e.what))
            for root in sorted(to):
                if root[1].startswith("__cxa_pure_virtual@"):  # it ends the program
                    continue
                firsts, between, through = self._first(root)
                behind = self._closed(ends[node, id(e.ins)]) | between
                # A function that only passes the call on starts a thread of its own for each function it is given.
                for group in [{first} for first in sorted(firsts)] if through else [firsts or {root}]:
                    name = tuple(sorted({key for _, key in group}))
                    start = out.setdefault((e.what, name), Start(e.what, name))
                    start.starters.add(i.owner)
                    start.through |= through
                    start.entries |= {root}
                    start.reach |= behind | group
        starts = [main, *(out[k] for k in sorted(out))]
        for start in starts:
            start.entries |= always
            if start is main:
                start.reach = self._closed(main.entries | at_exit)
                continue
            start.reach |= self._closed({(key, key) for key in start.first} & start.reach or start.entries) | self._closed(always)
            if any(self._ends_program(node) for node in start.reach):
                start.reach |= self._closed(at_exit)
        return starts

    def _first(self, root: Node) -> tuple[set[Node], set[Node], set[str]]:
        """The target's functions that a thread runs first, what comes before them, and which only pass the call on."""
        firsts, between, through, open_, seen = set(), set(), set(), [root], set()
        while open_:
            node = open_.pop()
            if node in seen:
                continue
            seen.add(node)
            called = self.calls.get(node, set())
            if not self._mine(node):
                between.add(node)
                open_ += called
            elif self._passes_on(node):
                between.add(node)
                through.add(node[1])
                open_ += called
            else:
                firsts.add(node)
        return firsts, between, through

    def _passes_on(self, node: Node) -> bool:
        """Whether the target's code that a function calls is only known when the program runs."""
        o, pointers = self.objects, False
        for site in self._sites()[node]:
            named = isinstance(o.calls[site][1].callee, Address)
            mine = {key for key in (*o.targets.get(site, ()), *(self.given if site in o.open else ()))
                    if key in o.homes and o.in_target(key)}
            if mine and named:
                return False
            pointers |= bool(mine)
        return pointers

    def _sites(self) -> dict[Node, list[int]]:
        if not hasattr(self, "_by_node"):
            self._by_node: dict[Node, list[int]] = defaultdict(list)
            for site, i in enumerate(self.objects.calling):
                self._by_node[i.owner, i.key].append(site)
        return self._by_node

    def _mine(self, node: Node) -> bool:
        return node[1] in self.objects.homes and self.objects.in_target(node[1])

    def _ends_program(self, node: Node) -> bool:
        if node[1] not in self.objects.homes:
            return False
        return any(e.op == "call" and isinstance(e.callee, Address) and e.callee.name.split("\0")[1] in ENDS_THE_PROGRAM
                   for e in self.objects.body(node[1]).steps)

    def _closed(self, nodes: Iterable[Node]) -> set[Node]:
        """These and everything they call."""
        out: set[Node] = set()
        open_ = list(nodes)
        while open_:
            node = open_.pop()
            if node not in out:
                out.add(node)
                open_ += self.calls.get(node, ())
        return out

    # -- objects that several threads can know -----------------------------------------------------

    def _shared(self, special: Mapping[int, set[Node]]) -> set[Thing]:
        o = self.objects
        registers = [o.unknown]
        for site in special:
            if o.calls[site][1].what == "thread":
                registers += [n for n in o.ends[site][1] if n is not None]
        open_ = [t for t in o.things.values() if t.kind == "variable" and not self.per_thread(t)]
        seen, out = set(open_), set()

        def found(things: Iterable[Thing]) -> None:
            new = set(things) - seen
            seen.update(new)
            open_.extend(new)

        for n in registers:
            found(o.places[p][0] for p in o.leads(n))
        while open_:
            thing = open_.pop()
            if isinstance(thing, Group):  # its members, wherever the address points in them
                found(thing.members)
                continue
            if thing.kind in ("constant", *CODE):
                continue
            out.add(thing)
            if thing.parent is not None:
                found((thing.parent,))
            found(thing.texts.values())
            for n in {o.find(n) for n in thing.cells.values()}:
                found(o.places[p][0] for p in o.leads(n))
        return out

    def _global(self, thing: Thing) -> object | None:
        o = self.objects
        for unit in o.where.get(thing.name) or o.units:
            m = o.units[unit].m if unit in o.units else None
            if m is not None and thing.name in m.globals_text:
                if o.things.get((unit, thing.name)) is thing or o.things.get(("", thing.name)) is thing or (
                        o.things.get(("outside", thing.name)) is thing):
                    return m.global_var(thing.name)
        return None

    def per_thread(self, thing: Thing) -> bool:
        """Whether every thread has a variable of this name for itself."""
        if thing is self.objects.own:
            return True
        g = self._global(thing) if thing.kind in ("variable", "library") else None
        return g is not None and bool(g.thread_local)

    def constant(self, thing: Thing) -> bool:
        g = self._global(thing) if thing.kind == "variable" else None
        return g is not None and bool(g.constant)

    # -- answers ----------------------------------------------------------------------------------

    def about(self, key: str) -> Found:
        o = self.objects
        nodes = {node for node in self.nodes if node[1] == key}
        own = self._closed(nodes)
        on = [s for s in self.starts if nodes & s.reach]
        # The function meets everything that others do, unless both can only be the first thread.
        alone = all(s.kind == "main" for s in on)
        found = Found(on, [s for s in self.starts if not (alone and s.kind == "main")], nodes, own, [])
        uses, lost_reads = _Touched(), set()
        for node in own:
            for e, op, n in self.uses.get(node, ()):
                self._note(uses, node, e, op, n)
                if op == "read" and not o.leads(n):
                    lost_reads.add(node[0])
        things: dict[Thing, None] = {}
        for thing in uses.direct:
            for t in thing.whole() if isinstance(thing, Group) else (thing,):
                if t.kind not in ("constant", *CODE):
                    things[t if t.parent is None else t.parent] = None
        meanwhile, writes = self._meanwhile(found.others)
        reached = {}
        #: What is used and written of the objects that are used and written through the same things.
        same: dict[object, tuple[Rows, Rows]] = {}
        for thing in things:
            row = Used(thing)
            found.used.append(row)
            if self.constant(thing):
                row.why = "constant"
            elif thing not in self.shared:
                row.why = "thread" if thing.kind == "variable" or thing is o.own else "own"
            else:
                behind = tuple((start, t) for start, part in ((None, thing), *thing.texts.items()) for t in (part, *part.groups)
                               if t in uses.direct or t in writes.direct)
                o.spend(1 + len(behind))
                if any(t in writes.direct for _, t in behind):
                    key_ = thing.kind == "heap", behind
                    if key_ not in same:
                        met, written = uses[thing], writes[thing]
                        o.spend(len(met) * len(written))
                        hit = {a: users for a, users in written.items() if any(_meet(thing, use, a) for use in met)}
                        same[key_] = met if hit else {}, hit
                    row.uses, row.writes = same[key_]
                row.why = "" if row.writes else "quiet"
                reached[thing] = thing.escaped or any(t.escaped for t in thing.texts.values())
        inside = {owner for owner, _ in own}
        for owner in sorted(inside & (o.lost.keys() | self.blind.keys() | lost_reads)):
            found.unfollowed[owner] = [*o.lost.get(owner, ()), *self.blind.get(owner, ())] or ["it reads through an unknown address"]
        elsewhere = {owner for owner, _ in meanwhile}
        if reached:
            found.anywhere += sorted(elsewhere & self.blind.keys())
        if any(reached.values()):
            found.outside += sorted(elsewhere & o.lost.keys())
        return found

    def _meanwhile(self, starts: Collection[Start]) -> tuple[set[Node], Changed]:
        """Everything that these starts can run, and what it writes."""
        key = tuple(map(id, starts))
        if key not in self._written:
            nodes, out = set().union(*(s.reach for s in starts)), _Touched()
            for thing, rows in self.writes.direct.items():
                for a, users in rows.items():
                    if there := {u for u in users if u[0] in nodes}:
                        out.direct[thing][a] = there
            self._written[key] = nodes, out
        return self._written[key]

    def runs(self, users: Iterable[User], among: Iterable[Start]) -> list[Start]:
        """On which of these starts one of the users can run."""
        nodes = {node for node, _ in users}
        return [s for s in among if nodes & s.reach]

    def through(self, start: Start, nodes: Collection[Node]) -> list[str]:
        """The target's functions that every call path from a start to any of these copies goes through, in order."""
        above, chains = self._above(start), []
        for node in nodes:
            if node not in above:
                continue
            chain: list[Node] = []
            up: Node | None = node
            while up is not None:
                chain.append(up)
                up = above[up]
            chains.append(chain[::-1])
        same = []
        for row in zip(*chains):
            if len(set(row)) > 1:
                break
            same.append(row[0])
        ends = {key for _, key in nodes}
        return [node[1] for node in same if self._mine(node) and node[1] not in (*start.first, *ends)]

    def _above(self, start: Start) -> dict[Node | None, Node | None]:
        """For each copy that a start can run, the nearest one that every call path to it goes through.

        This is the usual search for dominators, by Cooper, Harvey and Kennedy. ``None`` stands for the start."""
        if id(start) in self._paths:
            return self._paths[id(start)]
        first = sorted({(key, key) for key in start.first} & start.reach or start.entries)
        order: list[Node] = []
        seen: set[Node] = set()
        open_: list[tuple[Node | None, Iterator[Node]]] = [(None, iter(first))]
        while open_:
            node, rest = open_[-1]
            for to in rest:
                if to not in seen:
                    seen.add(to)
                    open_.append((to, iter(sorted(self.calls.get(to, ())))))
                    break
            else:
                open_.pop()
                if node is not None:
                    order.append(node)
        number: dict[Node | None, int] = {node: k for k, node in enumerate(order)}
        number[None] = len(order)
        from_: dict[Node, list[Node | None]] = defaultdict(list)
        for node in first:
            from_[node].append(None)
        for node in order:
            for to in self.calls.get(node, ()):
                from_[to].append(node)
        above: dict[Node | None, Node | None] = {None: None}
        changed = True
        while changed:
            changed = False
            for node in reversed(order):
                known = [n for n in from_[node] if n in above]
                best = known[0]
                for other in known[1:]:
                    while best != other:
                        if number[best] < number[other]:
                            best = above[best]
                        else:
                            other = above[other]
                if node not in above or above[node] != best:
                    above[node], changed = best, True
        self._paths[id(start)] = above
        return above


def _meet(thing: Thing, use: Access, write: Access) -> bool:
    if write.op == "free":
        return thing.kind == "heap" and write.at.meets(1, ZERO, 1)
    return use.at.meets(use.size, write.at, write.size)


__all__ = ["Found", "Start", "Threads", "Used"]
