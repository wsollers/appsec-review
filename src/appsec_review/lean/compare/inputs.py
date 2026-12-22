"""Generate inputs for a compiled function from its debug types.

Every case is a set of heap buffers plus arguments that point into them. Types without a generator
raise `NoGenerator`; the function then stays untested, with that reason recorded.
"""

from __future__ import annotations

import random
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from typing import Any

from appsec_review.lean.extract.llir import Function, Layout, Module, Param

SIZES = (0, 1, 2, 3, 4, 5, 7, 8, 9, 12, 15, 16, 17, 20, 24, 31, 32, 33, 40, 48, 63, 64, 65, 80, 100)
COUNT_WORDS = {"len", "length", "size", "n", "num", "count", "cnt", "cap", "capacity", "bytes", "max", "limit", "sz"}
INDEX_WORDS = {"idx", "index", "pos", "offset", "off", "i", "j", "slot", "at", "start", "end"}
MAX_BUFFERS = 48
DECLARE = re.compile(r"@llvm\.dbg\.declare\(metadata ptr %(\"[^\"]*\"|[-\w.$]+), metadata !(\d+), metadata (!DIExpression\([^)]*\))")
WRAPPERS = {"DW_TAG_typedef", "DW_TAG_const_type", "DW_TAG_volatile_type", "DW_TAG_restrict_type", "DW_TAG_atomic_type"}
UNSUPPORTED = ("function<", "unordered_map<", "unordered_set<", "deque<", "list<", "thread", "basic_ostream", "basic_istream",
               "basic_ofstream", "basic_ifstream", "basic_stringstream", "basic_regex", "shared_ptr<", "condition_variable")


class NoGenerator(Exception):
    """No input generator exists for a type this function takes."""


@dataclass
class Buffer:
    kind: str
    align: int
    data: list[int | None]
    links: dict[int, tuple[int, int]] = field(default_factory=dict)
    #: Storage the callee owns by convention, so its final contents mean nothing to the caller.
    private: bool = False


@dataclass
class Case:
    buffers: list[Buffer] = field(default_factory=list)
    args: list[tuple[str, int, int]] = field(default_factory=list)

    def line(self, cid: str, fn: int) -> str:
        out = [cid, str(fn), str(len(self.buffers))]
        for b in self.buffers:
            text = "".join("??" if x is None else f"{x:02x}" for x in b.data) or "-"
            out += [b.kind, str(b.align), str(len(b.data)), text, str(len(b.links))]
            for at, (to, off) in sorted(b.links.items()):
                out += [str(at), str(to), str(off)]
        out.append(str(len(self.args)))
        for kind, x, y in self.args:
            out += ["n"] if kind == "n" else ["i", f"{x:x}"] if kind == "i" else ["p", str(x), str(y)]
        return " ".join(out)


@dataclass(frozen=True)
class Parameter:
    """An LLVM parameter with the source type it carries.

    ``role`` is ``value``, ``object`` (address of an object of ``type``), ``result`` (space for a
    returned object) or ``part`` (register-sized piece of an object, at byte ``offset``).
    """

    llvm: Param
    role: str
    name: str
    type: int | None
    size: int = 0
    offset: int = 0
    private: bool = False


def words(name: str) -> set[str]:
    parts = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower().split("_")
    out = {p for p in parts if p}
    for p in list(out):
        for w in ("len", "size", "cap", "count"):
            if p.endswith(w) and p != w:
                out |= {w, p[: -len(w)]}
    return out


def parameters(module: Module, layout: Layout, fn: Function) -> list[Parameter]:
    declared: dict[str, tuple[dict[str, Any], str]] = {}
    for line in fn.lines:
        m = DECLARE.search(line)
        if m:
            var = module.di(int(m.group(2))) or {}
            if var.get("arg"):
                declared.setdefault(m.group(1).strip('"'), (var, m.group(3)))
    sub = module.di(fn.dbg) or {}
    types = module.di_list((module.di(sub.get("type")) or {}).get("types"))[1:]
    is_constructor = bool(sub.get("name")) and sub.get("name") == class_name(module, sub)
    out: list[Parameter] = []
    for i, p in enumerate(fn.params):
        name = p.name or ""
        if "sret" in p.attrs:
            out.append(Parameter(p, "result", "result", None, layout.size(p.attrs["sret"])))
            continue
        base, _, part = name.partition(".coerce")
        if part or name.endswith(".coerce"):
            if base not in declared:
                raise NoGenerator(f"parameter {name} has no debug type")
            index = int(part or 0)
            offset = 0
            if index:
                prev = out[-1]
                offset = max(8, prev.offset + layout.size(prev.llvm.ty))
            out.append(Parameter(p, "part", base, declared[base][0].get("type"), offset=offset))
            continue
        for key, role in ((name + ".addr", "value"), (name, "object"), (name + ".indirect_addr", "object")):
            if key in declared:
                var = declared[key][0]
                ty = var.get("type")
                if role == "value" and name == "this" and is_constructor:
                    size = sizeof(module, pointee(module, ty))
                    out.append(Parameter(p, "result", "this", None, size))
                else:
                    out.append(Parameter(p, role, name, ty, private="byval" in p.attrs))
                break
        else:
            shift = len(fn.params) - len(types)
            if not 0 <= i - shift < len(types) or any(x.role == "part" for x in out):
                raise NoGenerator(f"parameter {i} has no debug type")
            out.append(Parameter(p, "value", name, types[i - shift]))
    return out


def class_name(module: Module, sub: dict[str, Any]) -> str | None:
    spec = module.di(sub.get("specification")) or sub
    scope = module.di(spec.get("scope")) or {}
    name = scope.get("name")
    return str(name).split("<")[0] if scope.get("tag_") == "DICompositeType" and name else None


def strip(module: Module, ref: int | None) -> tuple[int | None, dict[str, Any] | None]:
    for _ in range(64):
        d = module.di(ref)
        if d is None or d["tag_"] != "DIDerivedType" or d.get("tag") not in WRAPPERS:
            return ref, d
        ref = d.get("baseType")
    raise NoGenerator("type nesting is too deep")


def pointee(module: Module, ref: int | None) -> int | None:
    _, d = strip(module, ref)
    return (d or {}).get("baseType")


def sizeof(module: Module, ref: int | None) -> int:
    _, d = strip(module, ref)
    if d is None:
        return 0
    if d.get("tag") == "DW_TAG_array_type":
        n = 1
        for x in module.di_list(d.get("elements")):
            n *= max(0, int((module.di(x) or {}).get("count", 0)))
        return n * sizeof(module, d.get("baseType"))
    if "size" not in d:
        raise NoGenerator(f"type {d.get('name', '?')} is incomplete")
    return (int(d["size"]) + 7) // 8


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


@dataclass
class _Scope:
    """Values that sit side by side, so that a length can describe a neighbouring buffer."""

    sizes: list[tuple[set[str], int]] = field(default_factory=list)
    integers: list[tuple[str, dict[str, Any], int, Setter]] = field(default_factory=list)
    pointers: dict[int | None, tuple[int, int, int]] = field(default_factory=dict)


class Generator:
    """Cases for one function. The same seed and code always give the same cases."""

    def __init__(self, module: Module, layout: Layout, fn: Function, related: Sequence[Function], heap: str, seed: int) -> None:
        self.m, self.fn, self.heap, self.seed = module, fn, heap, seed
        self.params = parameters(module, layout, fn)
        found = constants(fn)
        for f in related:
            found |= constants(f)
        self.words = sorted(found | {c + d for c in found for d in (-1, 1)})
        self.small = [w for w in self.words if 0 <= w <= 300]
        self.strings = sorted({s for f in (fn, *related) for s in string_constants(module, f)})
        self.scalars = [p for p in self.params if p.role == "value" and self.is_integer(p.type)]
        self.case = Case()
        self.rng = random.Random(0)
        self.friendly = True

    def is_integer(self, ref: int | None) -> bool:
        _, d = strip(self.m, ref)
        return bool(d) and d["tag_"] == "DIBasicType"

    def generate(self, count: int) -> list[Case]:
        out = []
        for i in range(count):
            self.rng = random.Random(f"{self.seed}:{self.fn.name}:{i}")
            self.friendly = i % 3 != 2
            out.append(self.one())
        return out

    def one(self) -> Case:
        self.case = Case()
        scope = _Scope()
        slots: list[tuple[str, int, int] | None] = [None] * len(self.params)
        whole: dict[str, int] = {}
        for i, p in enumerate(self.params):
            if p.role == "result":
                slots[i] = ("p", self.buffer(self.heap, [None] * p.size), 0)
            elif p.role == "object":
                b = self.object(p.type, 0)
                self.case.buffers[b].private = p.private
                slots[i] = ("p", b, 0)
            elif p.role == "part":
                if p.name not in whole:
                    whole[p.name] = self.object(p.type, 0)
                slots[i] = self.piece(whole[p.name], p)
            else:
                self.value(p.type, p.name, scope, lambda v, i=i: slots.__setitem__(i, v), 0)
        self.settle(scope)
        self.case.args = [s if s is not None else ("i", 0, 0) for s in slots]
        if self.rng.random() < 0.04:
            self.scramble()
        return self.case

    def piece(self, buffer: int, p: Parameter) -> tuple[str, int, int]:
        b = self.case.buffers[buffer]
        b.private = True
        if p.llvm.ty[0] == "ptr":
            to = b.links.get(p.offset)
            return ("p", *to) if to else ("n", 0, 0)
        raw = b.data[p.offset : p.offset + (p.llvm.ty[1] + 7) // 8]
        return "i", int.from_bytes(bytes(x or 0 for x in raw), "little"), 0

    def scramble(self) -> None:
        """Leave a few bytes indeterminate."""
        full = [b for b in self.case.buffers if b.data]
        for b in self.rng.sample(full, min(len(full), 1)):
            for _ in range(self.rng.randint(1, 4)):
                k = self.rng.randrange(len(b.data))
                if not any(at <= k < at + 8 for at in b.links):
                    b.data[k] = None

    # -- storage

    def buffer(self, kind: str, data: list[int | None], align: int = 16) -> int:
        if len(self.case.buffers) >= MAX_BUFFERS:
            raise NoGenerator("input needs too many buffers")
        self.case.buffers.append(Buffer(kind, align, data))
        return len(self.case.buffers) - 1

    def object(self, ref: int | None, depth: int, kind: str | None = None) -> int:
        b = self.buffer(kind or self.heap, [None] * sizeof(self.m, ref))
        self.fill(ref, "", b, 0, None, depth)
        return b

    def write(self, b: int, off: int, value: int, size: int) -> None:
        raw = (value % (1 << (8 * size))).to_bytes(size, "little")
        self.case.buffers[b].data[off : off + size] = raw

    def point(self, b: int, off: int, to: int | None, to_off: int = 0) -> None:
        buf = self.case.buffers[b]
        buf.data[off : off + 8] = [0] * 8
        if to is not None:
            buf.links[off] = (to, to_off)

    # -- values

    def value(self, ref: int | None, name: str, scope: _Scope, put: Callable[[tuple[str, int, int]], None], depth: int) -> None:
        _, d = strip(self.m, ref)
        if d is None:
            raise NoGenerator(f"{name or 'value'} has no type")
        if d["tag_"] == "DIBasicType" or d.get("tag") == "DW_TAG_enumeration_type":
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

    def pointer(self, d: dict[str, Any], name: str, scope: _Scope, depth: int) -> tuple[int, int] | None:
        rng = self.rng
        base, t = strip(self.m, d.get("baseType"))
        is_reference = d.get("tag") != "DW_TAG_pointer_type"
        if not is_reference and name != "this" and rng.random() < (0.02 if self.friendly else 0.12):
            return None
        if t is not None and t["tag_"] == "DISubroutineType":
            raise NoGenerator("function pointer")
        seen = scope.pointers.get(base)
        if seen and not is_reference and rng.random() < 0.6:
            b, lo, hi = seen
            unit = max(1, sizeof(self.m, base)) if t else 1
            return b, lo + unit * rng.randint(0, max(0, (hi - lo) // unit))
        if t is None or (t["tag_"] == "DIBasicType" and int(t.get("size", 8)) == 8 and t.get("encoding") != "DW_ATE_boolean"):
            text = t is not None and str(t.get("name")) == "char"
            if is_reference:
                b, n = self.buffer(self.heap, [self.byte()]), 1
            else:
                raw = self.string() if text and rng.random() < 0.8 else self.blob()
                b, n = self.buffer(self.heap, raw), len(raw)
            scope.sizes.append((words(name), n))
            scope.pointers[base] = (b, 0, n)
            return b, 0
        single = is_reference or name == "this" or t["tag_"] == "DICompositeType"
        if depth > 2 and not is_reference:
            return None
        if single and (is_reference or name == "this" or rng.random() < 0.7):
            b = self.object(base, depth + 1)
            scope.sizes.append((words(name), 1))
            scope.pointers[base] = (b, 0, len(self.case.buffers[b].data))
            return b, 0
        size, n = sizeof(self.m, base), rng.choice((0, 1, 2, 3, 4, 8))
        if t["tag_"] == "DIBasicType" and rng.random() < 0.3:
            n = rng.choice(SIZES)
        b = self.buffer(self.heap, [None] * (size * n))
        for i in range(n):
            self.fill(base, "", b, i * size, None, depth + 1)
        scope.sizes.append((words(name), n))
        scope.pointers[base] = (b, 0, size * n)
        return b, 0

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
            raise NoGenerator("floating-point input")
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

    def fill(self, ref: int | None, name: str, b: int, off: int, scope: _Scope | None, depth: int) -> None:
        """Write a value of type ``ref`` at ``off``. Integers of a shared scope are settled later."""
        _, d = strip(self.m, ref)
        if d is None:
            raise NoGenerator(f"{name or 'member'} has no type")
        if d["tag_"] == "DICompositeType" and d.get("tag") != "DW_TAG_enumeration_type":
            self.composite(d, b, off, depth)
            return
        own = scope or _Scope()

        def put(v: tuple[str, int, int]) -> None:
            if v[0] == "i":
                self.write(b, off, v[1], int(d["size"]) // 8)
            else:
                self.point(b, off, None if v[0] == "n" else v[1], v[2])

        self.value(ref, name, own, put, depth)
        if scope is None:
            self.settle(own)

    def composite(self, d: dict[str, Any], b: int, off: int, depth: int) -> None:
        name = str(d.get("name", ""))
        tag = d.get("tag")
        elements = [self.m.di(e) or {} for e in self.m.di_list(d.get("elements"))]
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
            first = [e for e in elements if e.get("tag") == "DW_TAG_member" and e.get("name") != "_M_empty"]
            if first:
                self.fill(first[0].get("baseType"), str(first[0].get("name", "")), b, off, None, depth)
            for i in range(off, off + size):
                if self.case.buffers[b].data[i] is None:
                    self.case.buffers[b].data[i] = 0
            return
        if name.startswith("basic_string<char"):
            self.std_string(b, off)
            return
        if name.startswith("vector<") and not name.startswith("vector<bool"):
            self.std_vector(d, b, off, depth)
            return
        if name.startswith("_Rb_tree<"):
            self.empty_tree(b, off)
            return
        if name.startswith(UNSUPPORTED):
            raise NoGenerator(f"std::{name.split('<')[0]}")
        if "size" not in d or (not elements and int(d["size"]) > 8):
            raise NoGenerator(f"type {name or '?'} is incomplete")
        scope = _Scope()
        for e in elements:
            flags = str(e.get("flags", ""))
            if e.get("tag") not in ("DW_TAG_member", "DW_TAG_inheritance") or "DIFlagStaticMember" in flags:
                continue
            at = int(e.get("offset", 0))
            if str(e.get("name", "")).startswith("_vptr"):
                raise NoGenerator(f"polymorphic object {name}")
            if "DIFlagVirtual" in flags:
                raise NoGenerator(f"virtual base of {name}")
            if "DIFlagBitField" in flags:
                self.bits(b, off, at, int(e["size"]))
                continue
            _, t = strip(self.m, e.get("baseType"))
            if sizeof(self.m, e.get("baseType")) and not (t and self.is_empty(t)):
                self.fill(e.get("baseType"), str(e.get("name", "")), b, off + at // 8, scope, depth)
        self.settle(scope)

    def is_empty(self, d: dict[str, Any]) -> bool:
        if d.get("tag") not in ("DW_TAG_structure_type", "DW_TAG_class_type"):
            return False
        for e in self.m.di_list(d.get("elements")):
            x = self.m.di(e) or {}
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

    def std_string(self, b: int, off: int) -> None:
        raw = self.text()
        n = len(raw)
        self.write(b, off + 8, n, 8)
        if n < 16:
            self.point(b, off, b, off + 16)
            self.case.buffers[b].data[off + 16 : off + 17 + n] = [*raw, 0]
            return
        cap = n + self.rng.choice((0, 0, 1, 14))
        to = self.buffer("n", [*raw, 0, *[None] * (cap - n)])
        self.point(b, off, to)
        self.write(b, off + 16, cap, 8)

    def std_vector(self, d: dict[str, Any], b: int, off: int, depth: int) -> None:
        parameters = [self.m.di(x) or {} for x in self.m.di_list(d.get("templateParams"))]
        item = next((x for x in parameters if x.get("tag_") == "DITemplateTypeParameter"), None)
        if item is None:
            raise NoGenerator("vector element type is unknown")
        ref = item.get("type")
        size = sizeof(self.m, ref)
        if size == 1:
            raw = self.blob()
        else:
            n = 0 if depth > 2 else self.rng.choice((0, 0, 1, 2, 3, 5))
            raw = [None] * (n * size)
        spare = self.rng.choice((0, 0, 1, 4)) * size
        if not raw and not spare:
            for k in (0, 8, 16):
                self.point(b, off + k, None)
            return
        to = self.buffer("n", raw + [None] * spare)
        if size != 1:
            for i in range(len(raw) // size):
                self.fill(ref, "", to, i * size, None, depth + 1)
        self.point(b, off, to)
        self.point(b, off + 8, to, len(raw))
        self.point(b, off + 16, to, len(raw) + spare)

    def empty_tree(self, b: int, off: int) -> None:
        """An empty std::map or std::set. Non-empty trees are not generated."""
        self.write(b, off + 8, 0, 8)
        self.point(b, off + 16, None)
        self.point(b, off + 24, b, off + 8)
        self.point(b, off + 32, b, off + 8)
        self.write(b, off + 40, 0, 8)


def sizeof_array(module: Module, d: dict[str, Any]) -> int:
    n = sizeof(module, d.get("baseType"))
    for x in module.di_list(d.get("elements")):
        n *= max(0, int((module.di(x) or {}).get("count", 0)))
    return n
