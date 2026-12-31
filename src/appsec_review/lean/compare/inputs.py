"""Generate inputs for a compiled function from its debug types.

Every case is a set of heap buffers plus arguments that point into them. Types without a generator
raise `NoGenerator`; the function then stays untested, with that reason recorded.
"""

from __future__ import annotations

import random
import re
from collections import Counter
from collections.abc import Callable, Collection, Sequence
from dataclasses import dataclass, field
from typing import Any, TypeVar

from appsec_review.lean.extract.debuginfo import NoTypeInfo, Parameter, parameters, pointee, sizeof, strip
from appsec_review.lean.extract.held import Held, Registers
from appsec_review.lean.extract.llir import Function, Layout, Module
from appsec_review.lean.extract.statics import Storage

from . import floats, variables
from .pointees import Handler, Pointees, is_polymorphic, template_types
from .repeats import LONG, Packed, shortened, whole

SIZES = (0, 1, 2, 3, 4, 5, 7, 8, 9, 12, 15, 16, 17, 20, 24, 31, 32, 33, 40, 48, 63, 64, 65, 80, 100)
COUNT_WORDS = {"len", "length", "size", "n", "num", "count", "cnt", "cap", "capacity", "bytes", "max", "limit", "sz"}
INDEX_WORDS = {"idx", "index", "pos", "offset", "off", "i", "j", "slot", "at", "start", "end"}
#: Words in the name of the pointer inside an iterator, such as ``_M_current``. It can stand anywhere in its sequence.
PLACE_WORDS = {"current", "cur", "cursor", "it", "iter", "iterator"}
#: Words in the name of a pointer that ends what the pointer before it starts, such as ``_M_finish``.
END_WORDS = {"finish", "last", "end"}
MAX_BUFFERS = 48
#: Of objects above this size most arrays have one, and none more than two. Inputs of megabytes take too long.
LARGE = 1 << 16
#: Bytes in front of the value of a std::map or std::set node: color, parent and two children.
NODE_LINKS = 32
UNSUPPORTED = ("function<", "unordered_map<", "unordered_set<", "deque<", "list<", "thread", "basic_ostream", "basic_istream",
               "basic_ofstream", "basic_ifstream", "basic_stringstream", "basic_regex", "shared_ptr<", "condition_variable")

#: No input generator exists for a type this function takes.
NoGenerator = NoTypeInfo

#: What a pointer points into: the number of a buffer, or the name of a function (``f:``) or constant (``g:``).
Target = int | str


class TooManyBuffers(NoGenerator):
    pass


@dataclass
class Buffer:
    kind: str
    align: int
    data: list[int | None] | Packed
    links: dict[int, tuple[Target, int]] = field(default_factory=dict)
    #: Storage the callee owns by convention, so its final contents mean nothing to the caller.
    private: bool = False


@dataclass
class Case:
    buffers: list[Buffer] = field(default_factory=list)
    args: list[tuple[str, Target, int]] = field(default_factory=list)
    #: What functions outside the model answer, in the form of ``answers.py``. Only a model reads them.
    answers: str = ""

    @property
    def names(self) -> set[str]:
        """The functions and constants that the input refers to, by the name models use."""
        found = [to for b in self.buffers for to, _ in b.links.values()] + [to for kind, to, _ in self.args if kind == "p"]
        return {to for to in found if isinstance(to, str)}

    def line(self, cid: str, fn: int) -> str:
        out = [cid, str(fn), str(len(self.buffers))]
        for b in self.buffers:
            text = shortened(b.data) or "-"
            out += [b.kind, str(b.align), str(len(b.data)), text, str(len(b.links))]
            for at, (to, off) in sorted(b.links.items()):
                out += [str(at), shown(to), str(off)]
        out.append(str(len(self.args)))
        for kind, x, y in self.args:
            if kind == "f":
                out += ["f", str(y), f"{x:x}"]
            elif kind == "h":
                out += ["h", str(x)]
            else:
                out += ["n"] if kind == "n" else ["i", f"{x:x}"] if kind == "i" else ["p", shown(x), str(y)]
        if self.answers:
            out.append(self.answers)
        return " ".join(out)


def shown(to: Target) -> str:
    return f"@{to}" if isinstance(to, str) else str(to)


class Unfit(ValueError):
    """A saved input that the present code cannot take."""


def read_case(text: str) -> Case:
    """The case that ``Case.line`` wrote. The text does not say which buffers are private."""
    left, case = iter(text.split(" ")), Case()

    def target() -> Target:
        name = next(left)
        return name[1:] if name.startswith("@") else int(name)

    try:
        for _ in range(2):  # its ID and the number of the function
            next(left)
        for _ in range(int(next(left))):
            kind, align, size, data = next(left), int(next(left)), int(next(left)), next(left).removeprefix("-")
            data = whole(data)
            raw = [None if data[i : i + 2] == "??" else int(data[i : i + 2], 16) for i in range(0, len(data), 2)]
            links = {int(next(left)): (target(), int(next(left))) for _ in range(int(next(left)))}
            if len(raw) != size or any(not 0 <= at <= size - 8 for at in links):
                raise ValueError("a buffer has another size than its contents")
            case.buffers.append(Buffer(kind, align, raw, links))
        for _ in range(int(next(left))):
            match kind := next(left):
                case "f":
                    width = int(next(left))
                    case.args.append((kind, int(next(left), 16), width))
                case "h":
                    case.args.append((kind, next(left), 0))
                case "i":
                    case.args.append((kind, int(next(left), 16), 0))
                case "n":
                    case.args.append((kind, 0, 0))
                case "p":
                    case.args.append((kind, target(), int(next(left))))
                case _:
                    raise ValueError("an argument has an unknown kind")
    except (StopIteration, ValueError) as e:
        raise Unfit("the saved text is not an input") from e
    into = [to for b in case.buffers for to, _ in b.links.values()] + [to for kind, to, _ in case.args if kind == "p"]
    if any(not isinstance(to, str) and not 0 <= to < len(case.buffers) for to in into):
        raise Unfit("the saved text is not an input")
    case.answers = " ".join(left)
    return case


def words(name: str) -> set[str]:
    parts = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower().split("_")
    out = {p for p in parts if p}
    for p in list(out):
        for w in ("len", "size", "cap", "count"):
            if p.endswith(w) and p != w:
                out |= {w, p[: -len(w)]}
    return out


def constants(fn: Function) -> set[int]:
    """Integer constants the code compares with or computes with."""
    out: set[int] = set()
    for line in fn.lines:
        text = line.split(", !dbg")[0]
        if re.search(r"= (icmp|add|sub|mul|and|or|xor|shl|lshr|ashr|udiv|urem|sdiv|srem|select|phi)|switch |^\s*i\d+ |store i", text):
            out.update(int(x) for x in re.findall(r"(?<![\w.%@!#])-?\d+\b", text.split("!")[0]))
    return out


def string_constants(module: Module, fn: Function) -> list[bytes]:
    out = []
    for name in sorted({m for line in fn.lines for m in re.findall(r"@(\.str[.\d]*)", line)}):
        g = module.global_var(name)
        if g is not None and g.init is not None and g.init.kind == "bytes":
            out.append(bytes(g.init.data).rstrip(b"\0"))
    return out


Setter = Callable[[int], None]
T, R = TypeVar("T"), TypeVar("R")


@dataclass
class _Scope:
    """Values that sit side by side, so that a length can describe a neighbouring buffer."""

    sizes: list[tuple[set[str], int]] = field(default_factory=list)
    integers: list[tuple[str, dict[str, Any], int, Setter]] = field(default_factory=list)
    pointers: dict[int | None, tuple[int, int, int]] = field(default_factory=dict)


@dataclass
class _Sequence:
    """The elements of a vector or string, or what an iterator goes through."""

    buffer: int
    start: int
    end: int
    #: Where the last iterator into it stands.
    at: int


class Generator:
    """Cases for one function. The same seed and code always give the same cases."""

    def __init__(
        self, module: Module, layout: Layout, fn: Function, related: Sequence[Function], heap: str, seed: int,
        used: Sequence[variables.Variable] = (), pointees: Pointees | None = None, unit: str = "",
        registers: Registers = Registers(),
    ) -> None:
        self.m, self.fn, self.heap, self.seed = module, fn, heap, seed
        self.held = registers.params or (None,) * len(fn.params)
        #: Without these, pointers to functions and objects with virtual functions have no generator.
        #: ``home`` is the unit that the debug types in ``self.m`` come from.
        self.pointees, self.unit, self.home = pointees, unit, unit
        self.variables = used
        self.params = parameters(module, layout, fn)
        found = constants(fn)
        for f in related:
            found |= constants(f)
        self.words = sorted(found | {c + d for c in found for d in (-1, 1)})
        self.small = [w for w in self.words if 0 <= w <= 300]
        self.strings = sorted({s for f in (fn, *related) for s in string_constants(module, f)})
        self.numbers = floats.constants((fn, *related))
        self.scalars = [p for p in self.params if p.role == "value" and self.is_integer(p.type)]
        self._members: dict[tuple[Module, int | None], list[dict[str, Any]]] = {}
        self.case = Case()
        #: The sequences of a case by the type of their elements, and the words in the name of the parameter being made.
        self.sequences: dict[int | None, list[_Sequence]] = {}
        self.parameter: set[str] = set()
        self.rng = random.Random(0)
        self.friendly = True
        #: From this many buffers on, a case follows no more pointers inside its objects. A linked structure
        #: fits that way. The function's own arguments still get storage.
        self.enough = MAX_BUFFERS

    def is_integer(self, ref: int | None) -> bool:
        _, d = strip(self.m, ref)
        return bool(d) and d["tag_"] == "DIBasicType" and d.get("encoding") != "DW_ATE_float"

    def generate(self, count: int) -> list[Case]:
        out = []
        for i in range(count):
            self.rng = random.Random(f"{self.seed}:{self.fn.name}:{i}")
            self.friendly = i % 3 != 2
            out.append(self.one())
            for b in out[-1].buffers:
                if len(b.data) > LONG:
                    b.data = Packed(b.data)
        return out

    def saved(self, text: str, beside: Collection[Storage] = ()) -> Case:
        """The input that ``Case.line`` wrote, if the function can still take it. ``Unfit`` says why not.

        ``beside`` are variables that the function's model does not use. The input may set them as well.
        A structure whose members moved but whose size is the same goes unnoticed."""
        case, wanted = read_case(text), len(self.params)
        # A search for a counterexample adds pointers to objects that no parameter receives.
        if len(case.args) < wanted or any(kind != "p" or isinstance(to, str) for kind, to, _ in case.args[wanted:]):
            raise Unfit(f"it has {len(case.args)} arguments, and the function takes {wanted}")
        case.args = case.args[:wanted]
        for i, (p, held) in enumerate(zip(self.params, self.held, strict=True)):
            kind, to, off = case.args[i]
            if held:
                fits = kind == "h" and len(str(to)) == 2 * held.size
            elif p.llvm.ty in floats.TYPES:
                fits = kind == "f" and off == floats.TYPES[p.llvm.ty][1]
            elif p.llvm.ty[0] == "ptr":
                fits = kind == "p" or kind == "n" and p.role not in ("object", "result")
            else:
                fits = kind == "i"
            if not fits:
                raise Unfit(f"argument {i + 1} has another type now")
            if kind != "p" or isinstance(to, str):
                continue
            # Both sides would stop at an object that is too small, and that would count as agreement.
            left = len(case.buffers[to].data) - off
            if 0 <= left < (needed := self.needed(p)) and (left or p.role in ("object", "result")):
                raise Unfit(f"argument {i + 1} points to {left} bytes, and its type has {needed} now")
            if p.role == "object" and p.private:
                case.buffers[to].private = True
        here = Counter((b.kind, b.align, len(b.data)) for b in case.buffers if b.kind.startswith(variables.PREFIX))
        own = Counter((v.kind, v.storage.align, v.storage.size) for v in self.variables)
        if own - here or here - own - Counter((variables.PREFIX + s.name, s.align, s.size) for s in beside):
            raise Unfit("the function uses other variables now")
        return case

    def needed(self, p: Parameter) -> int:
        """How many bytes there are behind a pointer to one object of a parameter's type, 0 if nobody knows."""
        if p.role == "result":
            return p.size
        if p.role == "part":
            return 0
        ref, d = strip(self.m, p.type if p.role == "object" else pointee(self.m, p.type))
        known = d is not None and "size" in d and d["tag_"] == "DICompositeType"
        return sizeof(self.m, ref) if known else 0

    def one(self) -> Case:
        state = self.rng.getstate()
        for self.enough in (MAX_BUFFERS, MAX_BUFFERS // 2, MAX_BUFFERS // 4, 2):
            self.rng.setstate(state)
            try:
                return self.attempt()
            except TooManyBuffers:
                pass
        self.enough = 0
        self.rng.setstate(state)
        return self.attempt()

    def full(self) -> bool:
        return len(self.case.buffers) >= self.enough

    def attempt(self) -> Case:
        self.case, self.sequences, self.parameter = Case(), {}, set()
        scope = _Scope()
        variables.add(self, self.variables, scope)
        slots: list[tuple[str, Target, int] | None] = [None] * len(self.params)
        whole: dict[str, int] = {}
        for i, p in enumerate(self.params):
            self.parameter = words(p.name)
            if p.role == "result":
                slots[i] = ("p", self.buffer(self.heap, [None] * p.size), 0)
            elif p.role == "object":
                b = self.object(p.type, 0)
                self.case.buffers[b].private = p.private
                slots[i] = ("p", b, 0)
            elif p.role == "part":
                if p.name not in whole:
                    whole[p.name] = self.object(p.type, 0)
                slots[i] = self.piece(whole[p.name], p, self.held[i])
            else:
                self.value(p.type, p.name, scope, lambda v, i=i: slots.__setitem__(i, v), 0)
        self.settle(scope)
        self.case.args = [s if s is not None else ("i", 0, 0) for s in slots]
        for i, p in enumerate(self.params):
            if p.llvm.ty in floats.TYPES:
                self.case.args[i] = ("f", self.case.args[i][1], floats.TYPES[p.llvm.ty][1])
        if self.rng.random() < 0.04:
            self.scramble()
        variables.put_last(self.case)
        return self.case

    def piece(self, buffer: int, p: Parameter, held: Held | None = None) -> tuple[str, Target, int]:
        b = self.case.buffers[buffer]
        b.private = True
        if held:
            # Bytes that no member uses have no value, and now and then a member has none either.
            left = [self.rng.choice(held.members)] if self.rng.random() < 0.2 else []
            unset = {i for m in left for i in range(m.offset, m.offset + m.size)}
            used = {i for at, size in held.ranges for i in range(at, at + size)} - unset
            raw = [b.data[p.offset + i] if i in used else None for i in range(held.size)]
            return "h", "".join("??" if x is None else f"{x:02x}" for x in raw), 0
        if p.llvm.ty[0] == "ptr":
            to = b.links.get(p.offset)
            return ("p", *to) if to else ("n", 0, 0)
        width = floats.TYPES[p.llvm.ty][1] if p.llvm.ty in floats.TYPES else p.llvm.ty[1]
        raw = b.data[p.offset : p.offset + (width + 7) // 8]
        return "i", int.from_bytes(bytes(x or 0 for x in raw), "little"), 0

    def scramble(self) -> None:
        """Leave a few bytes indeterminate."""
        full = [b for b in self.case.buffers if b.data and not variables.always_set(b)]
        for b in self.rng.sample(full, min(len(full), 1)):
            for _ in range(self.rng.randint(1, 4)):
                k = self.rng.randrange(len(b.data))
                if not any(at <= k < at + 8 for at in b.links):
                    b.data[k] = None

    # -- storage

    def buffer(self, kind: str, data: list[int | None], align: int = 16) -> int:
        if len(self.case.buffers) >= MAX_BUFFERS:
            raise TooManyBuffers("input needs too many buffers")
        self.case.buffers.append(Buffer(kind, align, data))
        return len(self.case.buffers) - 1

    def object(self, ref: int | None, depth: int, kind: str | None = None) -> int:
        if self.pointees and is_polymorphic(self.m, strip(self.m, ref)[1]):
            classes = self.pointees.concrete(self.m, ref)
            if not classes:
                raise NoGenerator(f"polymorphic object {(strip(self.m, ref)[1] or {}).get('name')}")
            # Such an object is usually released through its virtual destructor, with operator delete.
            return self.one_of(classes, lambda c: self.plain(c, depth, kind or "n"))
        return self.plain(ref, depth, kind)

    def plain(self, ref: int | None, depth: int, kind: str | None) -> int:
        b = self.buffer(kind or self.heap, [None] * sizeof(self.m, ref))
        self.fill(ref, "", b, 0, None, depth)
        return b

    def one_of(self, options: Sequence[T], make: Callable[[T], R]) -> R:
        """What ``make`` returns for one of the options. Those that hold a type without a generator are passed over."""
        for left, x in reversed(list(enumerate(self.rng.sample(options, len(options))))):
            saved = [(b, list(b.data), dict(b.links)) for b in self.case.buffers]
            try:
                return make(x)
            except NoGenerator:
                del self.case.buffers[len(saved) :]
                for known in self.sequences.values():
                    known[:] = [q for q in known if q.buffer < len(saved)]
                for b, data, links in saved:
                    b.data, b.links = data, links
                if not left:
                    raise
        raise NoGenerator("nothing to choose from")

    def write(self, b: int, off: int, value: int, size: int) -> None:
        raw = (value % (1 << (8 * size))).to_bytes(size, "little")
        self.case.buffers[b].data[off : off + size] = raw

    def point(self, b: int, off: int, to: Target | None, to_off: int = 0) -> None:
        buf = self.case.buffers[b]
        buf.data[off : off + 8] = [0] * 8
        if to is not None:
            buf.links[off] = (to, to_off)

    # -- values

    def value(self, ref: int | None, name: str, scope: _Scope, put: Callable[[tuple[str, Target, int]], None], depth: int) -> None:
        _, d = strip(self.m, ref)
        if d is None:
            raise NoGenerator(f"{name or 'value'} has no type")
        if d.get("tag") == "DW_TAG_unspecified_type":
            put(("n", 0, 0))  # nullptr_t
        elif d["tag_"] == "DIBasicType" or d.get("tag") == "DW_TAG_enumeration_type":
            width = int(d["size"])
            scope.integers.append((name, d, width, lambda v: put(("i", v % (1 << width), 0))))
        elif d.get("tag") in ("DW_TAG_pointer_type", "DW_TAG_reference_type", "DW_TAG_rvalue_reference_type"):
            to = self.pointer(d, name, scope, depth)
            put(("p", *to) if to else ("n", 0, 0))
        elif d.get("tag") == "DW_TAG_ptr_to_member_type":
            raise NoGenerator("pointer to member")
        else:
            # A small object passed in one register under its own name.
            b = self.object(ref, depth)
            self.case.buffers[b].private = True
            raw = self.case.buffers[b]
            put(("p", *raw.links[0]) if 0 in raw.links else ("i", int.from_bytes(bytes(x or 0 for x in raw.data[:8]), "little"), 0))

    def pointer(self, d: dict[str, Any], name: str, scope: _Scope, depth: int) -> tuple[Target, int] | None:
        rng = self.rng
        base, t = strip(self.m, d.get("baseType"))
        is_reference = d.get("tag") != "DW_TAG_pointer_type"
        if not is_reference and name != "this" and rng.random() < (0.02 if self.friendly else 0.12):
            return None
        if t is not None and t["tag_"] == "DISubroutineType":
            found = self.pointees.functions(self.unit, self.home, base) if self.pointees else ()
            if self.pointees is None or (is_reference and not found):
                raise NoGenerator("function pointer")
            return (f"f:{rng.choice(found)}", 0) if found else None
        if not is_reference and name != "this" and depth and self.full():
            return None
        place = not is_reference and bool(words(name) & PLACE_WORDS)
        unit = max(1, sizeof(self.m, base)) if t else 1
        seen = scope.pointers.get(base)
        if seen and not is_reference and rng.random() < (0.9 if words(name) & END_WORDS else 0.6):
            b, lo, hi = seen
            return b, lo + unit * rng.randint(0, max(0, (hi - lo) // unit))
        if place and (known := self.sequence(base)):
            return known.buffer, self.step(known, unit)
        if t is None or (t["tag_"] == "DIBasicType" and int(t.get("size", 8)) == 8 and t.get("encoding") != "DW_ATE_boolean"):
            text = t is not None and str(t.get("name")) == "char"
            if is_reference:
                b, n = self.buffer(self.heap, [self.byte()]), 1
            else:
                raw = self.string() if text and rng.random() < 0.8 else self.blob()
                b, n = self.buffer(self.heap, raw), len(raw)
            scope.sizes.append((words(name), n))
            scope.pointers[base] = (b, 0, n)
            return b, self.step(self.elements(base, b, 0, n), unit) if place else 0
        single = is_reference or name == "this" or t["tag_"] == "DICompositeType"
        if depth > 2 and not is_reference:
            return None
        if single and (is_reference or name == "this" or is_polymorphic(self.m, t) or rng.random() < (0.3 if place else 0.7)):
            b = self.object(base, depth + 1)
            scope.sizes.append((words(name), 1))
            scope.pointers[base] = (b, 0, len(self.case.buffers[b].data))
            return b, 0
        size = sizeof(self.m, base)
        n = rng.choice((0, 1, 2, 3, 4, 8) if size <= LARGE else (0, 1, 1, 1, 1, 2))
        if t["tag_"] == "DIBasicType" and rng.random() < 0.3:
            n = rng.choice(SIZES)
        b = self.buffer(self.heap, [None] * (size * n))
        for i in range(n):
            self.fill(base, "", b, i * size, None, depth + 1)
        scope.sizes.append((words(name), n))
        scope.pointers[base] = (b, 0, size * n)
        return b, self.step(self.elements(base, b, 0, size * n), unit) if place else 0

    def elements(self, base: int | None, b: int, start: int, n: int) -> _Sequence:
        """Let the iterators of this case point into ``n`` bytes of a buffer."""
        out = _Sequence(b, start, start + n, start)
        self.sequences.setdefault(base, []).append(out)
        return out

    def sequence(self, base: int | None) -> _Sequence | None:
        """A sequence that the next iterator shares with another object, or None for one of its own.

        Two iterators can only be compared or subtracted in the same sequence. A range that is copied into a vector
        comes from somewhere else, so its first iterator starts a sequence more often and its last one stays there."""
        known = self.sequences.get(base)
        if not known or self.rng.random() >= (0.3 if "first" in self.parameter else 0.8):
            return None
        return known[-1] if "last" in self.parameter else self.rng.choice(known)

    def step(self, s: _Sequence, unit: int) -> int:
        """Where an iterator stands: at the start, at the end or between, and the end of a range mostly not before its start."""
        rng = self.rng
        low = s.at if "last" in self.parameter and rng.random() < 0.8 else s.start
        n = max(0, (s.end - low) // unit)
        s.at = low + unit * rng.choice((0, n, rng.randint(0, n), rng.randint(0, n)))
        return s.at

    def settle(self, scope: _Scope) -> None:
        """Choose the integers of a scope, now that the sizes of its buffers are known."""
        for name, d, width, put in scope.integers:
            put(self.integer(name, d, width, scope.sizes))

    def integer(self, name: str, d: dict[str, Any], width: int, sizes: list[tuple[set[str], int]]) -> int:
        rng = self.rng
        if d.get("tag") == "DW_TAG_enumeration_type":
            values = [int((self.m.di(e) or {}).get("value", 0)) for e in self.m.di_list(d.get("elements"))]
            if values and (self.friendly or rng.random() < 0.7):
                return rng.choice(values)
            return rng.choice([*(values or [0]), max(values or [0]) + 1, 255, 0])
        encoding = str(d.get("encoding"))
        if encoding == "DW_ATE_boolean":
            return rng.randint(0, 1) if self.friendly or rng.random() < 0.9 else rng.choice((2, 255))
        if encoding == "DW_ATE_float":
            if width not in floats.FORMAT:
                raise NoGenerator("long double input")
            return floats.value(rng, width, self.friendly, self.numbers)
        ws = words(name)
        if sizes and ws & (COUNT_WORDS | INDEX_WORDS) and rng.random() < (0.85 if self.friendly else 0.4):
            near = [n for w, n in sizes if (w & ws) - COUNT_WORDS - INDEX_WORDS] or [n for _, n in sizes]
            n = rng.choice(near)
            if self.friendly and rng.random() < 0.8:
                return rng.choice((n, n, max(0, n - 1), n // 2, rng.randint(0, n)))
            return n + rng.choice((-1, 1, 2, 8, -8))
        r = rng.random()
        top = 1 << width
        if r < 0.35 and self.words:
            return rng.choice(self.words)
        if r < 0.6:
            return rng.choice((0, 1, 2, 3, 4, 5, 8, 10, 16, 32, 64, 100, 255, 256, 1000))
        if r < 0.8:
            return rng.choice((top - 1, top // 2, top // 2 - 1, top - 2, top // 2 + 1, top // 4, -1))
        return rng.randrange(top) >> rng.randrange(width)

    def byte(self) -> int:
        return self.rng.choice((0, 1, 0x7F, 0x80, 0xFF, self.rng.randrange(256)))

    def blob(self) -> list[int | None]:
        rng = self.rng
        n = rng.choice(self.small) if self.small and rng.random() < 0.3 else rng.choice(SIZES)
        style = rng.random()
        if style < 0.15:
            raw = [rng.choice((0, 0xFF, 0x80))] * n
        elif style < 0.5:
            raw = [rng.choice((0, 0, 0, 1, 2, rng.randrange(256))) for _ in range(n)]
        else:
            raw = [rng.randrange(256) for _ in range(n)]
        for _ in range(rng.choice((0, 1, 2, 4))):
            size = rng.choice((1, 2, 4, 4, 8))
            if n >= size:
                at = rng.choice((0, 0, rng.randrange(n - size + 1), rng.randrange(n - size + 1) // size * size))
                word = rng.choice((*self.words[:200], n, n - at, max(0, n - at - size), rng.randrange(80)))
                raw[at : at + size] = (word % (1 << (8 * size))).to_bytes(size, rng.choice(("little", "big")))
        return list(raw)

    def string(self) -> list[int | None]:
        return [*self.text(), 0]

    def text(self) -> list[int]:
        rng = self.rng
        r = rng.random()
        if self.strings and r < 0.4:
            base = list(rng.choice(self.strings))
            if rng.random() < 0.3 and base:
                base[rng.randrange(len(base))] = rng.randrange(1, 128)
            return base + [rng.randrange(33, 127) for _ in range(rng.choice((0, 0, 1, 7)))]
        n = rng.choice(self.small) if self.small and r < 0.5 else rng.choice(SIZES)
        if r < 0.7:
            return [rng.choice(b"0123456789abcdefABCDEF") for _ in range(n)]
        if r < 0.9:
            return [rng.choice(b" /.:-_%=&\\\"'<>azAZ09\n\t") for _ in range(n)]
        return [rng.randrange(1, 256) for _ in range(n)]

    # -- objects

    def fill(
        self, ref: int | None, name: str, b: int, off: int, scope: _Scope | None, depth: int, whole: dict[str, Any] | None = None
    ) -> None:
        """Write a value of type ``ref`` at ``off``. Integers of a shared scope are settled later.

        ``whole`` is the class of an object that starts with this value as its base class."""
        _, d = strip(self.m, ref)
        if d is None:
            raise NoGenerator(f"{name or 'member'} has no type")
        if d["tag_"] == "DICompositeType" and d.get("tag") != "DW_TAG_enumeration_type":
            self.composite(d, b, off, depth, whole or d)
            return
        own = scope or _Scope()

        def put(v: tuple[str, Target, int]) -> None:
            if isinstance(v[1], int) and v[0] == "i":
                self.write(b, off, v[1], int(d["size"]) // 8)
            else:
                self.point(b, off, None if v[0] == "n" else v[1], v[2])

        self.value(ref, name, own, put, depth)
        if scope is None:
            self.settle(own)

    def composite(self, d: dict[str, Any], b: int, off: int, depth: int, whole: dict[str, Any]) -> None:
        name = str(d.get("name", ""))
        tag = d.get("tag")
        if tag == "DW_TAG_array_type":
            base = d.get("baseType")
            size = sizeof(self.m, base)
            _, t = strip(self.m, base)
            n = sizeof_array(self.m, d) // size if size else 0
            if size == 1 and t and t["tag_"] == "DIBasicType" and t.get("encoding") != "DW_ATE_boolean":
                raw = (self.string() if t.get("name") == "char" else self.blob())[:n]
                self.case.buffers[b].data[off : off + n] = raw + [0] * (n - len(raw))
                return
            for i in range(n):
                self.fill(base, "", b, off + i * size, None, depth)
            return
        if tag == "DW_TAG_union_type":
            size = int(d.get("size", 0)) // 8
            first = [e for e in self.members(d) if e.get("tag") == "DW_TAG_member" and e.get("name") != "_M_empty"]
            if first:
                self.fill(first[0].get("baseType"), str(first[0].get("name", "")), b, off, None, depth)
            for i in range(off, off + size):
                if self.case.buffers[b].data[i] is None:
                    self.case.buffers[b].data[i] = 0
            return
        if name.startswith("basic_string<char"):
            self.std_string(d, b, off)
            return
        base_only = name.startswith("_Vector_base<") and self.rng.random() < 0.85
        if (name.startswith("vector<") and not name.startswith("vector<bool")) or base_only:
            self.std_vector(d, b, off, depth)
            return
        if name.startswith("_Rb_tree<"):
            self.tree(d, b, off, depth)
            return
        if name.startswith("_Rb_tree_node<"):
            self.loose_node(self.type_parameter(d, 0), b, off, None, 0)
            return
        if self.pointees and name.startswith(("function<", "_Function_base")):
            self.std_function(self.pointees, d, b, off, depth)
            return
        if name.startswith(UNSUPPORTED):
            raise NoGenerator(f"std::{name.split('<')[0]}")
        if "size" not in d or (not self.m.di_list(d.get("elements")) and int(d["size"]) > 8):
            raise NoGenerator(f"type {name or '?'} is incomplete")
        scope = _Scope()
        for e in self.members(d):
            flags = str(e.get("flags", ""))
            if "DIFlagStaticMember" in flags:
                continue
            at = int(e.get("offset", 0))
            if str(e.get("name", "")).startswith("_vptr"):
                table = self.pointees.vtable(whole) if self.pointees else None
                if table is None:
                    raise NoGenerator(f"polymorphic object {name}")
                self.point(b, off, f"g:{table}", 16)  # After the offset to the top and the type information.
                continue
            if "DIFlagVirtual" in flags:
                raise NoGenerator(f"virtual base of {name}")
            if "DIFlagBitField" in flags:
                self.bits(b, off, at, int(e["size"]))
                continue
            _, t = strip(self.m, e.get("baseType"))
            base = e.get("tag") == "DW_TAG_inheritance"
            if base and at and is_polymorphic(self.m, t):
                raise NoGenerator(f"second virtual table of {name}")
            if sizeof(self.m, e.get("baseType")) and not (t and self.is_empty(t)):
                self.fill(e.get("baseType"), str(e.get("name", "")), b, off + at // 8, scope, depth, whole if base and not at else None)
        self.settle(scope)

    def members(self, d: dict[str, Any]) -> list[dict[str, Any]]:
        """The data members and base classes. A class of the standard library also has hundreds of functions."""
        at = self.m, d.get("elements")
        if at not in self._members:
            nodes = (self.m.di(e) or {} for e in self.m.di_list(at[1]))
            self._members[at] = [e for e in nodes if e.get("tag") in ("DW_TAG_member", "DW_TAG_inheritance")]
        return self._members[at]

    def is_empty(self, d: dict[str, Any]) -> bool:
        if d.get("tag") not in ("DW_TAG_structure_type", "DW_TAG_class_type"):
            return False
        if "DIFlagFwdDecl" in str(d.get("flags", "")):
            return False  # The unit only declares it, so its members are missing here.
        for x in self.members(d):
            if x.get("tag") == "DW_TAG_member" and "DIFlagStaticMember" not in str(x.get("flags", "")):
                return False
            if x.get("tag") == "DW_TAG_inheritance" and not self.is_empty(strip(self.m, x.get("baseType"))[1] or {}):
                return False
        return True

    def bits(self, b: int, off: int, at: int, size: int) -> None:
        data = self.case.buffers[b].data
        for k in range(at, at + size):
            i = off + k // 8
            data[i] = (data[i] or 0) | self.rng.randint(0, 1) << (k % 8)

    def std_function(self, pointees: Pointees, d: dict[str, Any], b: int, off: int, depth: int) -> None:
        """A std::function of libstdc++: 16 bytes for the callable, then its manager and its caller."""
        full = str(d.get("name")) != "_Function_base"
        signature = next((x.get("type") for x in template_types(self.m, d) if x.get("name") == "_Signature"), None)
        if full and signature is None:
            raise NoGenerator("std::function without a call type")
        for k in (16, 24)[: 1 + full]:
            self.point(b, off + k, None)
        if self.rng.random() < 0.5:
            self.write(b, off, 0, 16)
        choices = pointees.stored(self.unit, self.home, signature)
        if not choices or self.rng.random() < 0.3:
            return

        def store(h: Handler) -> None:
            here = self.m, self.home
            self.m, self.home = pointees.project.units[h.unit].module, h.unit
            try:
                if h.on_heap:
                    self.point(b, off, self.object(h.functor, depth + 1, "n"))
                elif not self.is_empty(strip(self.m, h.functor)[1] or {}):
                    self.fill(h.functor, "", b, off, None, depth + 1)
            finally:
                self.m, self.home = here
            self.point(b, off + 16, f"f:{h.manager}")
            if full:
                self.point(b, off + 24, f"f:{h.invoker}")

        try:
            self.one_of(choices, store)
        except NoGenerator:
            pass  # Every callable holds a type without a generator, so the object stays empty.

    def std_string(self, d: dict[str, Any], b: int, off: int) -> None:
        raw = self.text()
        n = len(raw)
        self.write(b, off + 8, n, 8)
        element = strip(self.m, self.type_parameter(d, 0))[0] if d.get("templateParams") is not None else None
        if n < 16:
            self.point(b, off, b, off + 16)
            self.case.buffers[b].data[off + 16 : off + 17 + n] = [*raw, 0]
            self.elements(element, b, off + 16, n)
            return
        cap = n + self.rng.choice((0, 0, 1, 14))
        to = self.buffer("n", [*raw, 0, *[None] * (cap - n)])
        self.elements(element, to, 0, n)
        self.point(b, off, to)
        self.write(b, off + 16, cap, 8)

    def std_vector(self, d: dict[str, Any], b: int, off: int, depth: int) -> None:
        ref = self.type_parameter(d, 0)
        size = sizeof(self.m, ref)
        if size == 1:
            raw = self.blob()
        else:
            n = 0 if depth > 2 or self.full() else self.rng.choice((0, 0, 1, 2, 3, 5))
            raw = [None] * (n * size)
        spare = self.rng.choice((0, 0, 1, 4)) * size
        if not raw and not spare:
            for k in (0, 8, 16):
                self.point(b, off + k, None)
            return
        to = self.buffer("n", raw + [None] * spare)
        self.elements(strip(self.m, ref)[0], to, 0, len(raw))
        if size != 1:
            for i in range(len(raw) // size):
                self.fill(ref, "", to, i * size, None, depth + 1)
        self.point(b, off, to)
        self.point(b, off + 8, to, len(raw))
        self.point(b, off + 16, to, len(raw) + spare)

    def type_parameter(self, d: dict[str, Any], at: int) -> int | None:
        every = [self.m.di(x) or {} for x in self.m.di_list(d.get("templateParams"))]
        types = [x.get("type") for x in every if x.get("tag_") == "DITemplateTypeParameter"]
        if at >= len(types):
            raise NoGenerator(f"element type of {str(d.get('name')).split('<')[0]} is unknown")
        return types[at]

    def tree(self, d: dict[str, Any], b: int, off: int, depth: int) -> None:
        """The contents of a std::map or std::set. Its links are correct, but its keys are not in order."""
        item, head = self.type_parameter(d, 1), (b, off + 8)
        size = 0 if depth > 3 or self.full() else self.rng.choice((0, 0, 1, 2, 3, 5))
        nodes: list[int] = []

        def grow(n: int, parent: tuple[int, int]) -> int | None:
            if not n or self.full():
                return None
            to, left = self.tree_node(item, None, 0, parent, depth + 1), self.rng.randrange(n)
            self.point(to, 16, grow(left, (to, 0)))
            nodes.append(to)
            self.point(to, 24, grow(n - 1 - left, (to, 0)))
            return to

        root = grow(size, head)
        if root is not None:
            self.write(root, 0, 1, 4)  # The root is black in every tree of the library. Its red header is known by that.
        self.write(b, off + 8, 0, 8)
        self.point(b, off + 16, root)
        self.point(b, off + 24, *((nodes[0],) if nodes else head))
        self.point(b, off + 32, *((nodes[-1],) if nodes else head))
        self.write(b, off + 40, len(nodes), 8)

    def tree_node(self, item: int | None, b: int | None, off: int, parent: tuple[int, int] | None, depth: int) -> int:
        """A node with a color, a parent and a value. Without ``b`` it gets its own buffer."""
        if b is None:
            b = self.buffer("n", [None] * (NODE_LINKS + (sizeof(self.m, item) + 7) // 8 * 8))
        self.write(b, off, self.rng.randint(0, 1), 4)
        self.write(b, off + 4, 0, 4)
        self.point(b, off + 8, *(parent or (None,)))
        self.fill(item, "", b, off + NODE_LINKS, None, depth)
        return b

    def loose_node(self, item: int | None, b: int | None, off: int, parent: tuple[int, int] | None, depth: int) -> int:
        """A node outside any map. Its links can lead back to a node or to another buffer of the case."""
        rng = self.rng
        b = self.tree_node(item, b, off, parent, 2)
        for at in (16, 24):
            r = rng.random()
            if depth > 12 or self.full() or r < (0.3 if depth else 0.1):
                self.point(b, off + at, None)
            elif r > (0.99 if self.friendly else 0.9):
                self.point(b, off + at, rng.randrange(len(self.case.buffers)))
            else:
                self.point(b, off + at, self.loose_node(item, None, 0, (b, off), depth + 1))
        return b


def sizeof_array(module: Module, d: dict[str, Any]) -> int:
    n = sizeof(module, d.get("baseType"))
    for x in module.di_list(d.get("elements")):
        n *= max(0, int((module.di(x) or {}).get("count", 0)))
    return n
