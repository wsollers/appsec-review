"""Which functions can change what a fact about an object says.

A fact such as ``ptr(this_) = null ∨ from_malloc(ptr(this_))`` speaks of memory that is reached from
the parameters of the functions which keep it. ``Changes`` looks up which objects those parameters
can lead to in the whole program, follows the expression to the bytes it reads, and names every
function that can write those bytes, release them or create such an object.

It answers for all objects that can reach one of the listed functions. An object that never gets
there is not one the fact is used for.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Collection, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from math import gcd

from ..determination.expressions import ERRNO, IS_SET, Scope, Term, condition, function_names
from .leanprint import lean_type
from .llir import Function, Module, Type
from .objects import WORD, Access, Group, Objects, Thing
from .pointers import ANYWHERE, INLINE, STRING, ZERO, Shift, shift
from .translate import RESERVED, ident, scalar

#: Facts about what the bytes hold.
CONTENTS = {"initialized", "plain", "terminated", "strlen", "lacks", "same", "ptr"}
#: Facts about the allocation, which only a release changes, and those about a value that is already read.
ALLOCATION = {"readable", "writable", "aligned", "distance", "separate", "different_objects", "dangling", "allocated", "created",
              "from_malloc", "from_new", "from_new_array", "from_heap", "is_function", "finite", "nan", "trunc", "not_in_variable",
              "in_variable", "a member", IS_SET}
#: Objects that are never released. One of a library can be, by another function of the library.
UNRELEASED = {"variable", "local", "constant", "text", "function", "versions"}
#: More bytes than this are treated as everything up to the end of the object.
FAR = 1 << 40
#: Stands for all code outside the build where callers are looked up. No function has this name.
OUTSIDE = ""

Places = set[tuple[Thing, Shift]]


@dataclass(frozen=True)
class Listed:
    """A function that keeps a fact, and the fact in the words of its parameters."""

    key: str
    text: str


@dataclass(frozen=True)
class Region:
    """Bytes a fact speaks of, in an object or in each one of a group. ``contents`` is false if only their being there
    matters."""

    thing: Thing
    at: Shift
    size: int | None
    contents: bool

    def meets(self, a: Access) -> bool:
        if a.op == "free":
            return self.thing.kind not in UNRELEASED and a.at.meets(1, ZERO, 1)
        return self.contents and a.at.meets(a.size, self.at, self.size)


@dataclass
class Found:
    things: set[Thing] = field(default_factory=set)
    #: What each function can do to them: ``write``, ``release``, ``create``.
    changes: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    #: Functions that could not be followed, with the reasons.
    unclear: dict[str, set[str]] = field(default_factory=lambda: defaultdict(set))
    #: Listed functions that no object reaches.
    unreached: list[str] = field(default_factory=list)


def parameters(fn: Function) -> tuple[tuple[str, str], ...]:
    """Names and types as the model gives them, one for each parameter of the compiled function."""
    used: set[str] = set()
    out = []
    for p in fn.params:
        base = ident((p.name or "arg").removesuffix(".coerce"))
        if base in RESERVED:
            base += "_"
        name, k = base, 1
        while name in used:
            k += 1
            name = f"{base}_{k}"
        used.add(name)
        out.append((name, lean_type(scalar(p.ty))))
    return tuple(out)


def result_type(module: Module, ty: Type) -> str:
    """The type of a returned value as the model gives it. A small object comes back as two values."""
    whole = module.expand(ty)
    if whole[0] == "struct":
        return lean_type(tuple(scalar(part) for part in whole[2]))
    if whole[0] == "array":
        return lean_type((scalar(whole[2]),) * whole[1])
    return lean_type(scalar(ty))


class Changes:
    def __init__(self, objects: Objects) -> None:
        self.objects = objects
        self.accesses = objects.index()
        self.blind = objects.blind()
        #: The calls that lead to each function, and who calls whom. A call that library code makes counts
        #: for the function using it. ``given`` has the functions that code outside the build knows: every call
        #: in ``objects.open`` leads to them, and ``OUTSIDE`` stands for everybody who can call them that way.
        self.sites: dict[str, list[int]] = defaultdict(list)
        self.callers: dict[str, set[str]] = defaultdict(set)
        self.callees: dict[str, set[str]] = defaultdict(set)
        for site, keys in objects.targets.items():
            for key in keys:
                self.sites[key].append(site)
                self.callers[key].add(objects.calls[site][0])
        self.direct = {key: frozenset(callers) for key, callers in self.callers.items()}
        self.given = objects.known_outside()
        self.through = {objects.calls[site][0] for site in objects.open}
        # Whoever calls code outside the build can run every function that such code can call.
        self.callers[OUTSIDE] |= objects.lost.keys()
        for key in self.given:
            self.callers[key].add(OUTSIDE)
        for key, callers in self.callers.items():
            objects.spend(len(callers))
            for caller in callers:
                self.callees[caller].add(key)
        self.above: dict[frozenset[str], set[str]] = {}
        #: The functions behind each write or release.
        self.users: dict[tuple[Thing, Access], frozenset[str]] = {}

    def about(self, listed: Iterable[Listed]) -> Found:
        out, regions = Found(), set()
        for row in listed:
            look = _Look(self.objects, row)
            look.at(look.term)
            if not look.reached:
                out.unreached.append(row.key)
            regions |= look.regions
        # The objects of a group share its writes, so each of these is compared once with the same bytes.
        seen: set[tuple[Thing, Shift | None, Shift, int | None, bool, bool]] = set()
        for r in (part for region in regions for part in self._parts(region)):
            out.things.add(r.thing)
            released = r.thing.kind not in UNRELEASED
            for start, thing in ((None, r.thing), *r.thing.texts.items()):
                self.objects.spend(1 + len(thing.groups))
                for holder in (thing, *thing.groups):
                    key = holder, start, r.at, r.size, r.contents, released
                    if key not in seen:
                        seen.add(key)
                        self._compare(r, holder, start, out.changes)
        for thing in out.things:
            if thing.owner:
                out.changes[thing.owner].add("create")
        for function, reasons in self.blind.items():
            out.unclear[function] |= reasons
        if any(t.escaped or t.kind == "library" for t in out.things):
            for function, reasons in self.objects.lost.items():
                out.unclear[function] |= reasons
        return out

    def _compare(self, r: Region, holder: Thing, start: Shift | None, changes: dict[str, set[str]]) -> None:
        """Note who writes or releases these bytes through ``holder``: the object, the text of a string in it that starts
        at ``start``, or a group with one of them."""
        rows = self.accesses.direct.get(holder, {})
        self.objects.spend(len(rows))
        for access, users in rows.items():
            a = access if start is None else self.accesses.part(access, start)
            if a is None or not r.meets(a):
                continue
            functions = self.users.get((holder, access))
            if functions is None:
                functions = self.users[holder, access] = frozenset(function for function, _ in users)
            self.objects.spend(len(functions))
            for function in functions:
                changes[function].add("release" if a.op == "free" else "write")

    def _parts(self, r: Region) -> Iterator[Region]:
        """The same bytes in the objects themselves, for a region in a group or in the text of a string."""
        things = tuple(r.thing.whole()) if isinstance(r.thing, Group) else (r.thing,)
        self.objects.spend(len(things))
        for thing in things:
            if thing.kind in ("constant", "function", "versions"):
                continue
            if thing.parent is None:
                yield replace(r, thing=thing)
            else:  # The text of a string in the string itself: it ends where its buffer ends.
                yield Region(thing.parent, r.at.plus(thing.start), min(r.size or STRING, STRING - INLINE), r.contents)

    def order(self, listed: Collection[str], turning: Collection[str], things: Collection[Thing]) -> set[str]:
        """The functions in which it matters when ``listed`` ones run on these objects.

        They call one of them, or can reach one while an object exists for which the condition may not hold:
        after it was made, or after one of ``turning``, which make the condition true or end it. Whoever is
        running then is the function that made the object or that called the turning one, or a caller of those,
        for as long as the object outlives the functions in between. A variable exists from the start.
        """
        objects, above = self.objects, self._above(listed)
        # An object is gone when ``ends`` of it returns: the function with a local variable, or nobody.
        ends = {t: t.owner if t.kind == "local" and t.owner and not self._calls_itself(t.owner) else "" for t in things}
        starts: dict[str, set[str]] = defaultdict(set)
        for thing in things:
            if thing.owner:
                starts[thing.owner].add(ends[thing])
            elif turning:
                for key in above:
                    starts[key].add("")
        known: dict[int, set[str]] = {}
        for site in {site for key in turning for site in (*self.sites[key], *(objects.open if key in self.given else ()))}:
            found = set().union(*(self._ends(objects.find(n), ends, known) for n in objects.ends[site][1] if n is not None))
            if found or ends:
                starts[objects.calls[site][0]] |= found or set(ends.values())
        existing = {key for key, found in starts.items() if "" in found}
        existing |= self._closed(existing, self.callers)
        # Where one exists that is never gone, nothing else matters.
        open_ = [(key, found) for key, found in starts.items() if key not in existing]
        some: dict[str, set[str]] = defaultdict(set)
        while open_:
            key, found = open_.pop()
            if key in existing:
                continue
            new = found - some[key]
            some[key] |= new
            new.discard(key)
            callers = self.callers.get(key, ()) if new else ()
            objects.spend(1 + len(new) * len(callers))
            open_ += [(caller, new) for caller in callers]
        existing |= some.keys()
        between = self._closed(existing, self.callees) | existing
        direct = [self.direct.get(key, ()) for key in listed]
        if not self.given.isdisjoint(listed):
            direct.append(self.through)
        return set().union(*direct, between & above) - {OUTSIDE}

    def _ends(self, n: int, ends: Mapping[Thing, str], known: dict[int, set[str]]) -> set[str]:
        """The ``ends`` of those that a register can lead to."""
        if n not in known:
            out = known[n] = set()
            for thing in {self.objects.places[p][0] for p in self.objects.leads(n)}:
                found = thing.members.keys() & ends.keys() if isinstance(thing, Group) else {thing} & ends.keys()
                self.objects.spend(1 + len(found))
                out |= {ends[t] for t in found}
        return known[n]

    def _calls_itself(self, key: str) -> bool:
        return key in self._above((key,))

    def _above(self, keys: Iterable[str]) -> set[str]:
        keys = frozenset(keys)
        if keys not in self.above:
            self.above[keys] = self._closed(keys, self.callers)
        return self.above[keys]

    def _closed(self, keys: Iterable[str], following: Mapping[str, Collection[str]]) -> set[str]:
        """Everything that follows from these in one step or more."""
        out: set[str] = set()
        open_ = list(keys)
        while open_:
            found = following.get(open_.pop(), ())
            self.objects.spend(1 + len(found))
            new = set(found) - out
            out |= new
            open_ += new
        return out


class _Look:
    """The bytes that one listed function's words speak of."""

    def __init__(self, objects: Objects, listed: Listed) -> None:
        self.o, self.key = objects, listed.key
        unit, name = objects.program.by_key[listed.key]
        module = objects.program.digests[unit].m
        fn = module.function(name)
        types = parameters(fn)
        self.index: Mapping[str, int] = {n: k for k, (n, _) in enumerate(types)}
        returned = result_type(module, fn.ret) if "result" in listed.text else None
        self.term = condition(listed.text, Scope(
            types, returned, variables=None, functions=function_names(listed.text), named=None))
        self.regions: set[Region] = set()
        self.reached = False
        #: Where the entries of each linked list can start.
        self.entries: dict[str, Places] = {}
        #: What the pointers in the words can lead to, as long as ``entries`` stays the same.
        self.found: dict[Term, Places] = {}

    def at(self, t: Term) -> None:
        """Note what a condition or number reads."""
        if t.op == "fact":
            self.fact(t)
        elif t.op == "linked":
            found = set(self.places(t.args[0]))
            self.start(t.name, found)
            while not (more := self.places(t.args[1])) <= found:
                found |= more
                self.start(t.name, found)
        for x in t.args:
            self.at(x)

    def start(self, index: str, entries: Places) -> None:
        self.entries[index] = entries
        self.found.clear()

    def fact(self, t: Term) -> None:
        contents = t.name in CONTENTS or t.name[:1] in "ui" and t.name[1:].isdigit()
        if t.name == "ptr":
            self.region(t.args[0], WORD, True)
        elif contents and t.name[1:].isdigit():
            self.region(t.args[0], int(t.name[1:]) // 8, True)
        elif t.name in ("terminated", "strlen", "lacks"):
            self.region(t.args[0], None, True)
        elif t.name == "same":
            for p in t.args[:2]:
                self.region(p, _most(t.args[2]), True)
        elif t.name == "separate":
            for p, n in ((t.args[0], t.args[1]), (t.args[2], t.args[3])):
                self.region(p, _most(n), False)
        elif t.name in ("initialized", "plain", "readable", "writable"):
            self.region(t.args[0], _most(t.args[1]), contents)
        elif t.name not in ALLOCATION:
            raise ValueError(f"cannot follow the word {t.name}")
        else:
            for p in t.args:
                if p.sort.name == "POINTER":
                    self.region(p, 1, False)

    def region(self, p: Term, size: int | None, contents: bool) -> None:
        self.regions |= {Region(thing, at, size, contents) for thing, at in self.places(p)}

    def places(self, p: Term) -> Places:
        """What a pointer can lead to. A group stands for its members."""
        found = self.found.get(p)
        if found is None:
            found = self.found[p] = self._places(p)
        return found

    def _places(self, p: Term) -> Places:
        if p.op == "parameter":
            found = self.o.argument(self.key, self.index[p.name])
        elif p.op == "result":
            found = self.o.returned(self.key)
        elif p.op == "null":
            return set()
        elif p.op == "index":
            return set(self.entries[p.name])
        elif p.op == "variable" and p.name != ERRNO:
            self.reached = True
            return {(self.o.variable(p.name), ZERO)}
        elif p.op in ("move+", "move-"):
            by = _shift(p.args[1])
            if p.op == "move-":
                by = shift(-by.at, by.every)
            return {(thing, at.plus(by)) for thing, at in self.places(p.args[0])}
        elif p.op == "fact" and p.name == "ptr":
            found = set()
            for thing, at in self.places(p.args[0]):
                found |= self.o.held(thing, at)
        else:
            raise ValueError(f"cannot follow the pointer {p.op}")
        out = {self.o.places[k] for k in found}
        self.reached |= bool(out)
        return out


def _shift(n: Term) -> Shift:
    """All values a number can have, as distances."""
    if n.op == "number":
        return Shift(n.value)
    if n.op == "index":
        return ZERO if n.high == 0 else ANYWHERE  # how many there are can be open
    if n.op in ("+", "-"):
        a, b = (_shift(x) for x in n.args)
        return a.plus(b if n.op == "+" else shift(-b.at, b.every))
    if n.op == "*":
        a, b = (_shift(x) for x in n.args)
        return shift(a.at * b.at, gcd(a.at * b.every, b.at * a.every, a.every * b.every))
    return ANYWHERE


def _most(n: Term) -> int | None:
    """The largest size a number can have, or None if that says nothing."""
    return None if n.high is None or n.high > FAR else max(n.high, 1)
