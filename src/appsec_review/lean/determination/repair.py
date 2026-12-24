"""Change a generated input until it meets what a statement asks of it.

Few random inputs meet several exact conditions at once. This works on one input at a time: it picks
conditions that are not met, changes an argument, some bytes, a size or a pointer, and keeps the change
if no more is wrong than before. Lean still decides which inputs are allowed, so a mistake in here
only makes the search weaker.

A contract does not always say how the parts of a library object belong together, and an input that no
program could have would make a failure look real. So the types decide what may change:

* A number can take any value, a ``bool`` only 0 and 1, and an enumeration only its enumerators. A ``float`` or
  ``double`` in memory changes byte by byte, as the statement reads it.
* A pointer can only lead to an object of its own type that the input already has. One to a function
  can only become null. Pointers to virtual tables stay as generated, and so do ``std::function``
  objects.
* A structure that arrives in a register changes member by member. Only its numbers do.
* Only plain arrays of numbers grow. The characters of a ``std::string`` and the numbers in a
  ``std::vector`` can change, and their count changes together with everything that records it.
* A ``std::map`` can lose entries, and get copies of those that it has with other keys. Its nodes are linked again
  each time, with the keys in order. The other links and counts of library objects stay as generated.
* A variable of the program can change like an object of its type, but not its size. A pointer
  is led to it only where a condition names it. One without a debug type stays as generated.
"""

from __future__ import annotations

import random
from collections.abc import Mapping, Sequence
from dataclasses import replace
from functools import cached_property
from math import log2
from typing import Any

from ..compare.inputs import MAX_BUFFERS, NODE_LINKS, Buffer, Case
from ..compare.variables import PREFIX, places
from ..extract.debuginfo import NoTypeInfo, Parameter, strip
from .layout import (
    Cell,
    FIXED,
    Held,
    Layout,
    NULL,
    NUMBER,
    PADDING,
    Pointer,
    Tree,
    Types,
    Walk,
    alike,
    number_at,
    passed,
    pointer,
    trees,
)
from .map_keys import arrange, key_of, link_up, nodes, text_at, valid
from .stated import CHAINS, Node, Stated

#: The size up to which an array of an input can grow.
LARGEST = 1 << 16
#: How often a case is changed at most, and how many terms are evaluated for that.
STEPS, WORK = 60, 20_000
#: The most entries of a chain or a map, or indexes below a count, that are looked at.
ENTRIES = 64
#: The most buffers that a case can have for a map to get more entries.
MOST_BUFFERS = 4 * MAX_BUFFERS

MIRRORED = {"=": "=", "≠": "≠", "<": ">", ">": "<", "≤": "≥", "≥": "≤"}
OPPOSITE = {"=": "≠", "≠": "=", "<": "≥", "≥": "<", "≤": ">", ">": "≤"}


class Attempt:
    """One case while it changes. Buffers are copied when they are first written to."""

    def __init__(self, types: Types, rows: Sequence[Parameter | None], said: Stated, case: Case,
                 known: Sequence[int], rng: random.Random, variables: Mapping[str, Held] | None = None) -> None:
        self.types, self.rows, self.said, self.known, self.rng = types, rows, said, known, rng
        self.variables, self.stored = variables or {}, places(case)
        self.case, self.own = Case(list(case.buffers), list(case.args)), set[int]()
        self.index = {name: n for n, name in enumerate(said.parameters)}
        self.maps: dict[tuple[Pointer, int], list[int] | None] = {}

    def again(self) -> Attempt:
        other = Attempt(self.types, self.rows, self.said, self.case, self.known, self.rng, self.variables)
        if "layout" in self.__dict__:
            other.layout = self.layout
        return other

    @cached_property
    def layout(self) -> Layout:
        return Walk(self.types, self.case, self.rows, self.variables).out

    def reshaped(self) -> None:
        self.__dict__.pop("layout", None)

    def buffer(self, b: int) -> Buffer:
        """The buffer, to be changed."""
        self.maps.clear()
        if b not in self.own:
            old = self.case.buffers[b]
            self.case.buffers[b] = replace(old, data=list(old.data), links=dict(old.links))
            self.own.add(b)
        return self.case.buffers[b]

    def trees(self) -> list[Tree]:
        return trees(self.types, self.case, self.rows, self.variables)

    def arranged(self) -> Attempt:
        """The case with the keys of each map in order, as every program keeps them.

        The file has only zeros where a variable has a map or a ``std::string``. The program makes an empty one
        of them before it calls anything, so no call finds them like that."""
        changed = False
        for kind, held in self.variables.items():
            b, (types, ref) = self.stored.get(kind), held if isinstance(held, tuple) else (self.types, held)
            for c in types.cells(ref) if b is not None else ():
                buffer = self.case.buffers[b]
                if c.kind not in ("string", "tree") or any(buffer.data[c.at:c.at + c.size]) or any(
                        c.at <= at < c.at + c.size for at in buffer.links):
                    continue
                changed = True
                self.buffer(b).data[c.at:c.at + c.size] = bytes(c.size)
                if c.kind == "tree":
                    link_up((b, c.at), [], self.buffer)
                else:
                    self.buffer(b).links[c.at] = (b, c.at + 16)
        if changed:
            self.reshaped()
        if found := self.trees():
            arrange(self.case, found, self.rng, self.buffer)
            self.reshaped()
        return self

    # -- what a term means

    def size_of(self, p: Pointer) -> int:
        return len(self.case.buffers[p[0]].data) if p[0] >= 0 else -1

    def raw(self, p: Pointer, n: int) -> list[Any]:
        """The bytes at ``p``. A byte of a pointer is where the pointer leads and which byte of it this is."""
        if min(*p, n) < 0:
            return []
        b = self.case.buffers[p[0]]
        found: list[Any] = b.data[p[1]:p[1] + n]
        for at, to in b.links.items():
            for k in range(max(at, p[1]), min(at + 8, p[1] + len(found))):
                found[k - p[1]] = (to, k - at)
        return found

    def readable(self, p: Pointer, n: int) -> bool:
        return p[0] >= 0 and n >= 0 and 0 <= p[1] and p[1] + n <= self.size_of(p)

    def length(self, p: Pointer) -> int | None:
        if p[0] < 0 or p[1] < 0:
            return None
        for n, x in enumerate(self.raw(p, self.size_of(p) - p[1])):
            if not isinstance(x, int):
                return None
            if x == 0:
                return n
        return None

    def value(self, t: Node) -> Any:
        """The number, pointer or truth value of a term. ``None`` stands for a value that is not there."""
        op = t.op
        if op == "number":
            return t.value
        if op == "name":
            kind, x, y = self.case.args[self.index[t.value]]
            return pointer(x, y) if kind == "p" else NULL if kind == "n" else x
        if op == "null":
            return NULL
        if op in ("member", "isSet"):
            raw = self.member(t)
            return raw is not None if op == "isSet" else None if raw is None else int.from_bytes(raw, "little")
        if op == "variable":
            return pointer(self.stored.get(kind := PREFIX + t.value, kind), 0)
        if op == "function":
            return pointer(f"f:{t.value}", 0)
        if op in ("∧", "∨"):
            return (all if op == "∧" else any)(self.value(a) for a in t.args)
        if op == "→":
            return not self.value(t.args[0]) or self.value(t.args[1])
        if op == "choice":
            return self.value(t.args[1]) if self.value(t.args[0]) else 0
        if op == "owned":
            p = self.value(t.args[1])
            return p[0] >= 0 and p[1] == 0 and self.case.buffers[p[0]].kind == t.args[0].value
        if op in CHAINS:
            return self.walk(t)[1]
        if op == "each":
            n = self.value(t.args[0])
            return n <= ENTRIES and all(self.value(t.value.at(i)[0]) for i in range(n))
        args = [self.value(a) for a in t.args]
        if op == "inVariable":
            return args[0][0] == self.stored.get(PREFIX + t.value, NULL[0] - 1)
        if op == "¬":
            return not args[0]
        if op == "true":
            return args[0] % 2 == 1
        if op == "some":
            return args[0] is not None
        if op == "get":
            return args[0] if args[0] is not None else {"pointer": NULL, "text": b""}.get(t.args[0].op, 0)
        if op == "signed":
            low = args[0] % (1 << t.value)
            return low - (1 << t.value) if low >> (t.value - 1) else low
        if op == "total":
            return sum(args)
        if op in OPPOSITE:
            a, b = args
            return {"=": a == b, "≠": a != b}[op] if op in "=≠" else {
                "<": a < b, "≤": a <= b, ">": a > b, "≥": a >= b}[op]
        if op in ("+", "-", "*"):
            a, b = args
            return a + b if op == "+" else a - b if op == "-" else a * b
        if op == "map":
            return self.nodes(args[0], t.value)
        if op in ("entry", "hasEntry"):
            found = self.nodes(args[0], t.value) or []
            if op == "hasEntry":
                return 0 <= args[1] < len(found)
            return (found[n], NODE_LINKS) if (n := max(args[1], 0)) < len(found) else NULL
        return self.fact(op, args)

    def nodes(self, p: Pointer, size: int) -> list[int] | None:
        """The nodes of a map in the order of its entries, or none if there is no valid map."""
        if (p, size) not in self.maps:
            self.maps[p, size] = valid(self.case, p, size)
        return self.maps[p, size]

    def member(self, t: Node) -> bytes | None:
        """The bytes of a member of a structure in a register, or none if one of them has no value."""
        name, at, size = t.value
        kind, text, _ = self.case.args[self.index[name]]
        part = str(text)[2 * at:2 * (at + size)] if kind == "h" else ""
        return bytes.fromhex(part) if len(part) == 2 * size and "?" not in part else None

    def fact(self, op: str, args: list[Any]) -> Any:
        p, *rest = args
        if op == "moved":
            return (p[0], p[1] + rest[0]) if p != NULL else NULL
        if op in ("readable", "writable"):
            return self.readable(p, rest[0])
        if op == "initialized":
            return self.readable(p, rest[0]) and None not in self.raw(p, rest[0])
        if op == "plain":
            return self.readable(p, rest[0]) and all(isinstance(x, int) for x in self.raw(p, rest[0]))
        if op == "aligned":
            return p[0] >= 0 and rest[0] != 0 and self.case.buffers[p[0]].align % rest[0] == 0 == p[1] % rest[0]
        if op == "stored":
            return number_at(self.case.buffers[p[0]], p[1], rest[0]) if p[0] >= 0 else None
        if op == "pointer":
            if p[0] < 0:
                return None
            b = self.case.buffers[p[0]]
            return pointer(*b.links[p[1]]) if p[1] in b.links else NULL if number_at(b, p[1], 8) == 0 else None
        if op == "length":
            return self.length(p)
        if op == "text":
            return text_at(self.case, p)
        if op == "lacks":
            n = self.length(p)
            return n is not None and rest[0] not in self.raw(p, n)
        if op == "same":
            return self.raw(p, rest[1]) == self.raw(rest[0], rest[1])
        if op == "separate":
            n, q, k = rest
            return p[0] < 0 or q[0] < 0 or p[0] != q[0] or n <= 0 or k <= 0 or p[1] + n <= q[1] or q[1] + k <= p[1]
        if op == "distance":
            q, top = rest[0], self.size_of(p)
            return q[1] - p[1] if p[0] == q[0] >= 0 and 0 <= p[1] <= top and 0 <= q[1] <= top else None
        if op == "heap":
            return p[0] >= 0 and p[1] == 0 and self.case.buffers[p[0]].kind in ("m", "n", "a")
        if op == "differentObjects":
            return NULL in (p, rest[0]) or p[0] != rest[0][0]
        if op == "dangling":
            return False  # a case has no object that is gone before the call
        if op == "notInVariable":
            return all(p[0] not in (at, pointer(kind, 0)[0]) for kind, at in self.stored.items())
        raise ValueError(f"no meaning for {op}")

    def walk(self, t: Node) -> tuple[int, bool]:
        """Where the entries of a chain stop fitting, and whether the condition holds, as ``walk'`` decides it."""
        end, low = self.value(t.args[0]), self.value(t.args[1])
        start, other = 0, t.op == "chainThere"
        if end < 0:
            return start, other
        for _ in range(ENTRIES):
            if start == end:
                return start, True
            if start + low > end:
                break
            size, each = t.value.at(start)
            if not self.value(each):
                return start, False
            step = self.value(size)
            if not low <= step <= end - start:
                break
            start += step
        return start, other

    def cost(self, t: Node, want: bool = True) -> float:
        """How much is wrong: 0 if the term is as wanted, and more for each part that is not."""
        op = t.op
        if op == "¬":
            return self.cost(t.args[0], not want)
        if op == "→":
            each = (self.cost(t.args[0], not want), self.cost(t.args[1], want))
            return min(each) if want else sum(each)
        if op in ("∧", "∨"):
            parts = (self.cost(a, want) for a in t.args)
            return sum(parts) if (op == "∧") is want else min(parts, default=1)
        if op == "each":
            n = self.value(t.args[0])
            parts = (self.cost(t.value.at(i)[0], want) for i in range(min(n, ENTRIES)))
            return sum(parts) + (n > ENTRIES) if want else min(parts, default=1)
        if bool(self.value(t)) is want:
            return 0
        gap = 0
        if op in OPPOSITE:
            a, b = map(self.value, t.args)
            gap = abs(a - b) if isinstance(a, int) and isinstance(b, int) else 0
        elif op in ("readable", "writable"):
            p, n = map(self.value, t.args)
            gap = max(p[1] + n - self.size_of(p), 0)
        elif op in CHAINS:
            gap = abs(self.value(t.args[0]) - self.walk(t)[0])
        return 2 - 1 / (1 + log2(1 + gap))

    # -- single changes. Each says whether it was possible.

    def write(self, p: Pointer, raw: Sequence[int]) -> bool:
        """Bytes that belong to numbers, or to nothing."""
        codes = self.layout.bytes.get(p[0])
        if codes is None or p[1] < 0 or p[1] + len(raw) > len(codes) or FIXED in codes[p[1]:p[1] + len(raw)]:
            return False
        if any(p[1] - 8 < at < p[1] + len(raw) for at in self.case.buffers[p[0]].links):
            return False
        self.buffer(p[0]).data[p[1]:p[1] + len(raw)] = raw
        return True

    def write_number(self, p: Pointer, size: int, n: int) -> bool:
        if not 0 <= n < 1 << 8 * size:
            return False
        cell = self.layout.cells.get(p)
        if cell is not None and cell.kind == "count" and size == 8:
            return self.recount(p, n)
        if cell is not None and cell.kind == "entries" and size == 8:
            return self.populate(p, n)
        if cell is not None and n in cell.values and size == cell.size:
            self.buffer(p[0]).data[p[1]:p[1] + size] = n.to_bytes(size, "little")
            return True
        return self.write(p, n.to_bytes(size, "little"))

    def recount(self, p: Pointer, n: int) -> bool:
        """Gives a ``std::string`` this many characters. ``p`` is where its count is."""
        b = self.buffer(p[0])
        to, start = b.links[p[1] - 8]
        inside = to == p[0]
        if n > (15 if inside else LARGEST):
            return False
        old = self.case.buffers[to].data[start:start + (number_at(b, p[1], 8) or 0)]
        text = [*old[:n], *(self.rng.randrange(33, 127) for _ in range(n - len(old)))]
        b.data[p[1]:p[1] + 8] = n.to_bytes(8, "little")
        if inside:
            b.data[start:start + n + 1] = [*text, 0]
        else:
            room = max(n, len(self.case.buffers[to].data) - 1)
            b.data[p[1] + 8:p[1] + 16] = room.to_bytes(8, "little")
            self.buffer(to).data[:] = [*text, 0, *[None] * (room - n)]
        self.layout = self.layout.recounted(to, start, n, 16 if inside else room + 1)
        return True

    def retext(self, p: Pointer, text: bytes) -> bool:
        """Gives the ``std::string`` at ``p`` these characters."""
        cell = self.layout.cells.get((p[0], p[1] + 8))
        if cell is None or cell.kind != "count" or not self.recount((p[0], p[1] + 8), len(text)):
            return False
        return self.write(pointer(*self.case.buffers[p[0]].links[p[1]]), text)

    def populate(self, p: Pointer, n: int) -> bool:
        """Gives a map this many entries. ``p`` is where its count is."""
        cell, at, rng = self.layout.cells[p], (p[0], p[1] - 40), self.rng
        found = nodes(self.case, at, self.types.size(cell.type))
        if not found or n > ENTRIES:
            return False
        if n < len(found):
            link_up(at, sorted(rng.sample(found, n), key=found.index), self.buffer)
            self.reshaped()
            return True
        _, tree = strip(self.types.module, cell.of)
        key = key_of(self.types, tree) if tree is not None else None
        if tree is None or key is None:
            return False
        new = [self.copied(rng.choice(found)) for _ in range(n - len(found))]
        link_up(at, [*found, *(b for b in new if b is not None)], self.buffer)
        self.reshaped()
        known, size = {key(self.case, (b, NODE_LINKS)) for b in found}, self.types.size(self.types.held(tree, 0))
        for b in new:
            for _ in range(8 if b is not None else 0):
                if (b, NODE_LINKS + 8) in self.layout.cells:
                    self.retext((b, NODE_LINKS), bytes(rng.randrange(97, 123) for _ in range(rng.randint(1, 12))))
                else:
                    self.write((b, NODE_LINKS), rng.randbytes(size))
                if key(self.case, (b, NODE_LINKS)) not in known:
                    break
            known.add(key(self.case, (b, NODE_LINKS)) if b is not None else None)
        arrange(self.case, [(at, self.types, cell.of)], rng, self.buffer)
        self.reshaped()
        return number_at(self.case.buffers[p[0]], p[1], 8) == n

    def copied(self, node: int) -> int | None:
        """A copy of a node and of everything that its entry owns, or none if that is too much."""
        first, buffers, library = len(self.case.buffers), self.case.buffers, self.layout.library
        new = {node: first}
        for b in (todo := [node]):
            for at, (to, _) in buffers[b].links.items():
                if to in library and to not in new and (b != node or at >= NODE_LINKS):
                    new[to] = first + len(new)  # type: ignore[index]
                    todo.append(to)  # type: ignore[arg-type]
        if first + len(new) > MOST_BUFFERS:
            return None
        buffers += [replace(buffers[b], data=list(buffers[b].data), links={
            at: (new.get(to, to), off) for at, (to, off) in buffers[b].links.items()}) for b in todo]  # type: ignore[call-overload]
        self.own.update(new.values())
        return first

    def write_pointer(self, p: Pointer, to: Pointer) -> bool:
        if to[0] < NULL[0]:
            return False
        cell = self.layout.cells.get(p)
        if cell is not None and cell.kind == "end":
            return self.resize(p, to, self.types.size(cell.type))
        if cell is None and (p[0] not in self.layout.arrays or not -1 <= to[1] <= max(self.size_of(to), 0)
                             or not self.write(p, bytes(8))):
            return False
        if cell is not None and (cell.kind not in ("pointer", "away") or not self.fits(cell, to)):
            return False
        b = self.buffer(p[0])
        b.data[p[1]:p[1] + 8] = bytes(8)
        b.links.pop(p[1], None)
        if to[0] >= 0:
            b.links[p[1]] = to
        self.reshaped()
        return True

    def resize(self, p: Pointer, to: Pointer, each: int) -> bool:
        """Moves the end of a ``std::vector`` of numbers. ``p`` is where its end is stored."""
        b = self.buffer(p[0])
        start, end, room = b.links[p[1] - 8], b.links[p[1]], b.links[p[1] + 8]
        if to[0] != start[0] or to[1] % each or not 0 <= to[1] <= LARGEST:
            return False
        old = self.case.buffers[to[0]].data[:end[1]]
        items = [*old[:to[1]], *self.rng.randbytes(max(to[1] - len(old), 0))]
        self.buffer(to[0]).data[:] = [*items, *[None] * (room[1] - to[1])]
        b.links[p[1]], b.links[p[1] + 8] = to, (to[0], max(to[1], room[1]))
        self.reshaped()
        return True

    def fits(self, cell: Cell, to: Pointer) -> bool:
        """Whether a pointer of this type may lead there."""
        if to[0] < 0:
            return cell.nullable and to == NULL
        if cell.kind == "away":
            return False
        if self.types.numbers(cell.type):
            unit = self.types.size(cell.type) or 1
            # A variable never grows, so it is no array here, but a condition can name it.
            known = to[0] in self.layout.arrays or to[0] in self.stored.values()
            return known and 0 <= to[1] <= self.size_of(to) and to[1] % unit == 0
        if to in self.layout.homes.get(cell.type, ()):
            return True
        held = self.variables.get(self.case.buffers[to[0]].kind)
        return to[1] == 0 and held is not None and alike(
            self.types, cell.type, *(held if isinstance(held, tuple) else (self.types, held)))

    def grow(self, b: int, size: int) -> bool:
        more = size - len(self.case.buffers[b].data)
        if b not in self.layout.arrays or size > LARGEST or more <= 0:
            return False
        self.buffer(b).data += self.rng.randbytes(more) if self.rng.random() < 0.5 else bytes(more)
        self.reshaped()
        return True

    def fill(self, p: Pointer, n: int) -> None:
        """Gives a value to each byte that has none."""
        for k in range(p[1], p[1] + n):
            if self.case.buffers[p[0]].data[k] is None:
                cell = next((c for (b, at), c in self.layout.cells.items()
                             if b == p[0] and at <= k < at + c.size), None)
                if cell is None:
                    self.write((p[0], k), [self.rng.choice((0, self.rng.randrange(256)))])
                elif cell.kind in ("pointer", "away") and p[0] not in self.layout.library:
                    self.write_pointer((p[0], cell.at), NULL)
                elif cell.values:
                    self.write_number((p[0], cell.at), cell.size, self.rng.choice(cell.values))

    def end_at(self, p: Pointer, n: int) -> bool:
        """Makes the bytes at ``p`` a text of this length."""
        if p[0] < 0 or not 0 <= n < LARGEST or not self.readable(p, n + 1) and not self.grow(p[0], p[1] + n + 1):
            return False
        for k, x in enumerate(self.raw(p, n)):
            if (x is None or x == 0) and not self.write((p[0], p[1] + k), [self.rng.randrange(33, 127)]):
                return False
        return self.raw((p[0], p[1] + n), 1) == [0] or self.write((p[0], p[1] + n), [0])

    # -- giving a term a value

    def put(self, t: Node, to: Any) -> bool:
        """Changes the input so that the term has this value."""
        op, args, rng = t.op, t.args, self.rng
        if self.value(t) == to:
            return True
        if op == "name":
            return self.pass_(self.index[t.value], to)
        if op == "signed":
            half = 1 << (t.value - 1)
            return -half <= to < half and self.put(args[0], to % (2 * half))
        if op == "get":
            return self.store(args[0], to)
        if op == "moved":
            p, n = map(self.value, args)
            if to[0] >= 0 and to[0] == p[0] and rng.random() < 0.3 and self.put(args[1], to[1] - p[1]):
                return True
            return self.put(args[0], (to[0], to[1] - n) if to[0] >= 0 else NULL)
        if op == "total":
            for part in rng.sample(args, len(args)):
                step = to - self.value(t)
                while step and not self.put(part, self.value(part) + step):
                    step = int(step / 2)
            return self.value(t) == to
        if op == "choice":
            return (self.value(args[0]) or self.make(args[0], True)) and self.put(args[1], to)
        if op not in ("+", "-", "*"):
            return False
        for n in rng.sample((0, 1), 2):
            other = self.value(args[1 - n])
            if op == "*":
                if other == 0 and not self.put(args[1 - n], 1):
                    continue
                want = to // (other or 1)
            else:
                want = to - other if op == "+" else to + other if n == 0 else other - to
            if self.put(args[n], want):
                return True
        return False

    def pass_(self, n: int, to: Any) -> bool:
        """Changes an argument."""
        cell = passed(self.types, self.rows[n]) if n < len(self.rows) else None
        if cell is None or self.case.args[n][0] != "i" and isinstance(to, int):
            return False
        row = self.rows[n]
        if isinstance(to, int):
            known = to in cell.values if cell.kind in ("bool", "enum") else cell.kind == "number"
            if known and 0 <= to < 1 << 8 * cell.size:
                self.case.args[n] = ("i", to, 0)
                return True
            return False
        if cell.kind != "pointer" or row is not None and (row.name == "this" or not self.fits(cell, to)):
            return False
        self.case.args[n] = ("p", *to) if to[0] >= 0 else ("n", 0, 0)
        self.reshaped()
        return True

    def replaced(self, t: Node, to: int | None) -> bool:
        """Gives a member of a structure in a register this number, or any that its type allows."""
        name, at, size = t.value
        n = self.index[name]
        row, (kind, text, _) = self.rows[n], self.case.args[n]
        if row is None or kind != "h":
            return False
        start, allowed = row.offset + at, None
        for c in self.types.cells(row.type):
            if c.kind == "number" and c.at <= start and start + size <= c.at + c.size:
                allowed = range(1 << 8 * size)
            elif c.kind in ("bool", "enum") and (c.at, c.size) == (start, size):
                allowed = c.values
        if not allowed or to is not None and to not in allowed:
            return False
        raw = (self.rng.choice(allowed) if to is None else to).to_bytes(size, "little").hex()
        self.case.args[n] = "h", f"{str(text)[:2 * at]}{raw}{str(text)[2 * (at + size):]}", 0
        return True

    def store(self, t: Node, to: Any) -> bool:
        """Changes what is read: a member, or from memory a number, a pointer, a text length or a distance."""
        if t.op == "member":
            return self.replaced(t, to)
        first = self.value(t.args[0])
        if t.op == "text":
            return self.retext(first, to)
        if t.op == "stored":
            size = self.value(t.args[1])
            return self.reach(t.args[0], size) and self.write_number(self.value(t.args[0]), size, to)
        if t.op == "pointer":
            return self.reach(t.args[0], 8) and self.write_pointer(self.value(t.args[0]), to)
        if t.op == "length":
            return (first[0] >= 0 or self.aim(t.args[0])) and self.end_at(self.value(t.args[0]), to)
        second = self.value(t.args[1])
        if first[0] >= 0 and self.rng.random() < 0.7 or second[0] < 0:
            return self.put(t.args[1], (first[0], first[1] + to))
        return self.put(t.args[0], (second[0], second[1] - to))

    def aim(self, t: Node) -> bool:
        """Lets a pointer lead to some object of its type."""
        if t.op == "moved":
            return self.aim(t.args[0])
        if t.op == "name":
            n = self.index[t.value]
            cell = passed(self.types, self.rows[n]) if n < len(self.rows) else None
        elif t.op == "get" and t.args[0].op == "pointer":
            cell = self.layout.cells.get(self.value(t.args[0].args[0]))
        else:
            return False
        if cell is None or cell.kind != "pointer":
            return False
        homes = self.layout.homes.get(cell.type, [])
        if self.types.numbers(cell.type):
            unit = self.types.size(cell.type) or 1
            room = [len(self.case.buffers[b].data) // unit for b in self.layout.arrays]
            homes = [(b, unit * self.rng.randint(0, n) if self.rng.random() < 0.3 else 0)
                     for b, n in zip(self.layout.arrays, room, strict=True)]
        return bool(homes) and self.put(t, self.rng.choice(homes))

    def reach(self, t: Node, n: int, count: Node | None = None) -> bool:
        """Makes ``n`` bytes readable at a pointer. ``count`` is the term that says how many are needed."""
        p = self.value(t)
        if p[0] < 0:
            if not self.aim(t):
                return False
            p = self.value(t)
        if n < 0 and (count is None or not self.put(count, 0)):
            return False
        n = max(n, 0)
        if self.readable(p, n):
            return True
        size = self.size_of(p)
        less = count is not None and size >= p[1] >= 0 and self.rng.random() < 0.3 and self.put(count, size - p[1])
        if less or p[1] >= 0 and self.grow(p[0], p[1] + n):
            return True
        if n <= size:
            return self.put(t, (p[0], (size - n) // 16 * 16))
        return self.aim(t) and self.readable(self.value(t), n)

    # -- meeting a condition

    def make(self, t: Node, want: bool) -> bool:
        """Changes the input so that a condition has this truth value, or part of it does."""
        op, args, rng = t.op, t.args, self.rng
        if bool(self.value(t)) is want:
            return True
        if op == "¬":
            return self.make(args[0], not want)
        if op in ("∧", "∨"):
            if (op == "∧") is want:
                return all([self.make(a, want) for a in args])
            return bool(args) and self.make(rng.choice(args), want)
        if op == "→":
            if not want:
                return self.make(args[0], True) and self.make(args[1], False)
            return self.make(args[1], True) if rng.random() < 0.8 else self.make(args[0], False)
        if op == "true":
            return self.put(args[0], int(want))
        if op in OPPOSITE:
            return self.compare(op if want else OPPOSITE[op], args)
        if op == "some":
            return want and self.present(args[0])
        if op == "isSet":
            return want and self.replaced(t, None)
        if op in CHAINS:
            return self.chain(t) if want else self.put(args[0], self.value(args[0]) + rng.choice((-1, 1)))
        if op == "each":
            if (n := self.value(args[0])) > ENTRIES and not self.put(args[0], n := rng.randrange(ENTRIES)):
                return False
            if want:
                return all([self.make(t.value.at(i)[0], True) for i in range(n)])
            return n > 0 and self.make(t.value.at(rng.randrange(n))[0], False)
        if op == "hasEntry":
            return False  # what says how many entries there are changes that
        if op == "notInVariable" and not want:
            return False  # no pointer is led to a variable
        if op == "inVariable" and want:
            at = self.stored.get(PREFIX + t.value)
            return at is not None and self.put(args[0], (at, 0))
        if not want:
            at = 1 if op == "owned" else 0
            return self.put(args[at], NULL)
        return self.meet(op, args)

    def chain(self, t: Node) -> bool:
        """Goes from entry to entry and gives each what the condition asks of it and a size that fits, until they
        fill the range exactly."""
        end, low, start, rng = t.args[0], self.value(t.args[1]), 0, self.rng
        for _ in range(ENTRIES):
            left = self.value(end) - start
            if left < low and left != 0 and t.op == "chained":
                if not any(self.put(end, start + k) for k in rng.sample((0, low), 2)):
                    return False
                left = self.value(end) - start
            if left < low:
                return True
            size, each = t.value.at(start)
            if not self.make(each, True):
                return False
            if not low <= self.value(size) <= left:
                if t.op == "chainThere":
                    return True
                some = [left, low, rng.randint(low, left)]
                if not (any(self.put(size, k) for k in rng.sample(some, 3))
                        or self.value(size) >= low and self.put(end, start + self.value(size))):
                    return False
            start += self.value(size)
        return False

    def compare(self, op: str, args: Sequence[Node]) -> bool:
        for n in self.rng.sample((0, 1), 2):
            other = self.value(args[1 - n])
            if isinstance(other, int):
                if self.put(args[n], self.beside(op if n == 0 else MIRRORED[op], other)):
                    return True
            elif isinstance(other, bytes) and op == "≠":
                return self.put(args[n], other + b"x")
            elif self.put(args[n], other) if op == "=" else self.aim(args[n]):
                return True
        return False

    def beside(self, op: str, n: int) -> int:
        """A number that is ``op`` compared with ``n``: the nearest, one of the statement, or any."""
        rng = self.rng
        if op == "=":
            return n
        if op == "≠":
            return n + rng.choice((-1, 1)) if n else 1
        n += {"<": -1, ">": 1}.get(op, 0)
        less, r = op in ("<", "≤"), rng.random()
        near = [k for k in self.known if (k <= n if less else k >= n)]
        if r < 0.4 or r < 0.7 and not near:
            return n
        if r < 0.7:
            return rng.choice(near)
        return rng.randint(min(0, n), n) if less else n + rng.choice((1, 2, rng.randrange(256)))

    def present(self, t: Node) -> bool:
        """Makes sure that a value can be read."""
        if t.op == "member":
            return self.replaced(t, None)
        if t.op == "stored":
            return self.meet("plain", t.args)
        if t.op == "pointer":
            read = Node("get", (t,))
            return self.reach(t.args[0], 8) and (self.aim(read) or self.write_pointer(self.value(t.args[0]), NULL))
        p = self.value(t.args[0])
        if t.op in ("map", "text"):  # what the types lead to is one already
            return p[0] < 0 and self.aim(t.args[0])
        if t.op == "length":
            if p[0] < 0 and not self.aim(t.args[0]):
                return False
            p = self.value(t.args[0])
            return self.end_at(p, self.rng.randrange(max(self.size_of(p) - p[1], 1)))
        q = self.value(t.args[1])
        return self.put(t.args[1], p) if p[0] >= 0 else self.put(t.args[0], q)

    def meet(self, op: str, args: Sequence[Node]) -> bool:
        """Makes a fact about memory true."""
        rng = self.rng
        if op == "owned":
            p = self.value(args[1])
            if (p[0] not in self.layout.bytes or p[0] in self.layout.library or p[0] in self.stored.values()
                    or not self.put(args[1], (p[0], 0))):
                return False
            self.buffer(p[0]).kind = args[0].value
            return True
        p = self.value(args[0])
        if op in ("readable", "writable"):
            return self.reach(args[0], self.value(args[1]), args[1])
        if op in ("initialized", "plain"):
            if not self.reach(args[0], self.value(args[1]), args[1]):
                return False
            self.fill(self.value(args[0]), self.value(args[1]))
            return True
        if op == "aligned":
            step = abs(self.value(args[1]))
            return p[0] >= 0 and step > 0 and self.put(args[0], (p[0], p[1] - p[1] % step)) or self.aim(args[0])
        if op == "heap":
            return self.put(args[0], (p[0], 0)) if p[0] >= 0 else self.aim(args[0])
        if op == "notInVariable":
            return self.aim(args[0]) or self.put(args[0], NULL)
        if op == "differentObjects":
            return any(self.aim(args[n]) for n in rng.sample((0, 1), 2))
        if op == "lacks":
            if self.length(p) is None and not self.present(Node("length", (args[0],))):
                return False
            p, without = self.value(args[0]), self.value(args[1])
            other = next(c for c in rng.sample(range(97, 123), 2) if c != without)
            return all([self.write((p[0], p[1] + k), [other])
                        for k, x in enumerate(self.raw(p, self.length(p) or 0)) if x == without])
        if op == "same":
            q, n = map(self.value, args[1:])
            if rng.random() < 0.5:
                p, q = q, p
            raw = self.raw(p, n)
            return len(raw) == n and all([self.write((q[0], q[1] + k), [x]) for k, x in enumerate(raw)
                                          if isinstance(x, int) and self.raw((q[0], q[1] + k), 1) != [x]])
        if op == "separate":
            n, q, k = map(self.value, args[1:])
            if rng.random() < 0.7 and self.aim(args[rng.choice((0, 2))]):
                return True
            return self.put(args[2], (p[0], p[1] + n)) or self.put(args[0], (q[0], q[1] + k))
        return False


def parts(conditions: Sequence[Node]) -> list[Node]:
    """The conditions, with every one that joins several taken apart."""
    return [p for t in conditions for p in (parts(t.args) if t.op == "∧" else [t])]


def mentioned(t: Node) -> set[int]:
    return {t.value} if t.op == "number" else {n for a in t.args for n in mentioned(a)}


def repaired(case: Case, said: Stated, types: Types, rows: Sequence[Parameter | None], rng: random.Random,
             variables: Mapping[str, Held] | None = None) -> Case:
    """The case after changes that make it meet the conditions of a statement, as far as that worked.

    Half of the cases also aim for the limits that a confirmation has to keep. ``variables`` has the debug
    type of each variable that may change, by the kind of its buffer.
    """
    goals = [parts(said.allowed), parts(said.limits) if rng.random() < 0.5 else []]
    size = sum(t.size for part in goals for t in part)
    if not size:
        return case
    known = sorted({n for part in goals for t in part for n in mentioned(t)})
    best = Attempt(types, rows, said, case, known, rng, variables)

    def wrong(state: Attempt) -> tuple[float, float]:
        first, second = (sum(state.cost(t) for t in part) for part in goals)
        return first, second

    try:
        cost = wrong(best)
        for _ in range(min(STEPS, max(WORK // size, 5))):
            if not any(cost):
                break
            left = [t for t in goals[0 if cost[0] else 1] if best.cost(t)]
            trial = best.again()
            for t in left if rng.random() < 0.5 else [left[0] if rng.random() < 0.5 else rng.choice(left)]:
                trial.make(t, True)
            now = wrong(trial)
            if now <= cost:
                best, cost = trial, now
    except NoTypeInfo:
        return case
    return best.arranged().case

