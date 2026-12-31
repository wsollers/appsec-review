"""Accesses that start in one element of an array and may go past the end of that element.

A model checks an access against the allocation, so ``memset(&rows[i], 0, n)`` that runs into ``rows[i + 1]``
is no error there. ``limits.py`` lists accesses that leave a member or a base class and does not look at
elements. This module lists those that leave an element, if the elements are objects or arrays. Together the
two lists are complete: an address formed from a part inside the element, such as ``rows[i].name``, leaves the
element only by leaving that part, which the model reports or ``limits.py`` lists. So this analysis stops
following a pointer where the code names a part of the element.

A pointer that is declared to point to a ``Row`` can always be to one of many rows. Moving it by whole rows is no
overrun, whatever the distance. Its row ends the access where the code uses it for bytes: with a library function,
or converted to a pointer to something else. Pointers without such a type, such as ``char *`` and ``void *``,
carry the end of the row along, through variables, memory and calls. A conversion from a base class to a class
derived from it is taken at its word, as in every node of a list or tree of the C++ library.

An object that is certainly the only one in its allocation has no neighbours, and the model checks its end. A
library access that starts at the first element and has exactly the size of the array means the array.

A call out of the model that no description covers may do anything at all in the model. No proof goes past it, so
it is listed if it gets a pointer to an element, and what it leaves in memory makes no difference.

An access through a pointer whose type nobody knows, or that ``limits.py`` cannot follow, is on the other list.
"""

from __future__ import annotations

from dataclasses import replace
from math import inf

from .limits import INLINE_TEXT, NO_NAMED_PARTS, NODE, NOTHING, OUTSIDE, UNKNOWN, Limits, Operand, Path, Reach, _Reader
from .library import Key, Library
from .llir import Instr, Type, Value
from .outside_uses import Uses
from .pointees import HINT, Declared, Types


class _ElementReader(_Reader):
    """Turns one function into its effects on pointers to elements."""

    def __init__(self, library: Library, key: Key, types: Types) -> None:
        super().__init__(library, key, types)
        # A pointer that a loop moves by whole elements is at the start of one in every round.
        self.runs = {name: run for name, run in self.runs.items() if not self.by_elements(name, run.start)}

    def by_elements(self, phi: str, start: Value) -> bool:
        """Whether an address computation over objects or arrays leads from one round of a loop to the next."""
        for v in self.declared.phis[phi]:
            while v != start and v.kind == "local" and (i := self.declared.defs.get(v.data)) is not None:
                if i.op not in (HINT, "getelementptr") or not i.args:
                    break
                if i.op == "getelementptr" and self.whole_size(i.info["source"]):
                    return True
                v = i.args[0]
        return False

    # -- types

    def whole_size(self, ty: Type) -> float:
        """The size of a compiled type that has parts, 0 for any other."""
        return self.lay.size(ty) if self.lay.m.expand(ty)[0] in ("struct", "array") else 0

    def object(self, t: Declared | None) -> Declared | None:
        """The declared type ``t`` if it is a known object or array."""
        t = self.types.full(t)
        if t is None or not (t.is_object and t.complete or t.plain.tag == "DW_TAG_array_type"):
            return None
        return t if self.types.size(t) and t.name not in NO_NAMED_PARTS else None

    def element(self, v: Value) -> Declared | None:
        """The object or array that ``v`` is declared to point to."""
        return self.object(self.declared.of(v)) if v.kind in ("local", "global", "gep") else None

    def begins_with(self, t: Declared, part: Declared) -> bool:
        """Whether a base class or member of a union at the start of ``t`` is a ``part``."""
        return any(inner.identity == part.identity for _, inner in self.types.hidden(t))

    # -- conversions

    def standing(self, v: Value, target: Declared | None) -> tuple[float, float] | None:
        own, goal = self.element(v), self.object(target)
        if own is None:
            return None
        if goal is not None and (
            goal.identity == own.identity or self.begins_with(own, goal) or self.begins_with(goal, own)
        ):
            return None
        size = self.types.size(own)
        return size if target is None else -inf, size

    def seen_as(self, v: Value, x: Operand, target: Declared | None, n: float = inf) -> Operand:
        own, goal = self.element(v), self.object(target)
        if self.standing(v, target) is not None or goal is None:
            return super().seen_as(v, x, target, n)
        # From here on the declared type says where the element ends, except in a class derived from it.
        if own is not None and own.identity != goal.identity and self.begins_with(goal, own):
            return x
        return self.along(x, ("another", self.types.size(own or goal), 0))

    def part(self, x: Operand, size: float) -> Operand:
        return self.along(x, ("element", size, 0))

    def used(self, v: Value, n: float) -> Operand:
        return self.seen_as(v, self.operand(v), None, n)

    def node(self, v: Value) -> Operand:
        return self.along(self.operand(v), ("another", NODE, 0))

    def inline_text(self) -> tuple[str, float, float]:
        return "inner", INLINE_TEXT, 0

    # -- addresses

    def path(self, source: Type, index: list[Value], past: bool, checked: bool = True) -> Path:
        out: list[tuple[str, float, float]] = []
        ty = source
        for k, v in enumerate(index):
            low, high = self.span(v)
            if k:
                ty = self.lay.m.expand(ty)
                if ty[0] == "struct":
                    offset, ty = self.lay.fields(ty)[int(low)], ty[2][int(low)]
                    out += [("move", offset, offset), ("inner", self.lay.size(ty), 0)]
                    continue
                count, ty = ty[1], ty[2]
                out.append(("inner", count * self.lay.size(ty) if count else inf, 0))
                if count > 1 and checked:
                    top = count - 1 + int(past and k == len(index) - 1)
                    low, high = min(max(low, 0), top), max(min(high, top), 0)
            elif low == high == 0:
                continue
            size, whole = self.lay.size(ty), self.whole_size(ty)
            if whole and not k:
                out.append(("another", whole, 0))
            if size and (low or high):
                out.append(("move", low * size, high * size))
            if whole:
                out.append(("element", whole, 0))
        return tuple(out)

    def moved(self, v: Value, source: Type, first: Value) -> tuple[Operand, Path]:
        x, own = self.operand(v), self.element(v)
        stays = first.kind == "int" and first.data == 0
        if own is None:
            return x, ()
        step, size = self.whole_size(source), self.types.size(own)
        if not step:
            if stays or self.declared.is_virtual_offset(first):
                return x, ()
            base = self.types.base_at(own, first.data) if source == ("int", 8) and first.kind == "int" else None
            return (x, (("inner", base[0], 0),)) if base else (self.part(x, size), ())
        if step == size or (step < size and stays):
            return x, ()
        if step < size:
            # A step over base classes leaves the first one, which is a part of the element.
            return (x if any(t.size == step for _, t in self.types.hidden(own)) else self.part(x, size)), ()
        derived = self.types.compiled(self.lay, source) if stays else None
        return (x if derived is not None and self.begins_with(derived, own) else self.part(x, size)), ()

    # -- calls

    def call(self, ins: Instr) -> None:
        super().call(ins)
        last = self.steps[-1] if self.steps else None
        if last is not None and last.op == "outside" and last.dst is not None and last.dst == ins.name:
            if self.element(Value("local", ("ptr",), ins.name)) is not None:
                self.steps[-1] = replace(last, dst=None)
                self.add("give", OUTSIDE, dst=ins.name)

    def library_access(self, v: Value, length: Value | float, dbg: int | None, checked: bool = True) -> None:
        n = self.length(length) if isinstance(length, Value) else length
        if (at := self.whole_array(v, n)) is not None:
            self.add("touch", at, size=n, kind="library_call", dbg=dbg)
        else:
            super().library_access(v, length, dbg, checked)

    def whole_array(self, v: Value, n: float) -> Operand | None:
        """The address of the array of ``n`` bytes whose first element ``v`` names, if it does that."""
        v = self.plain(v)
        i = self.declared.defs.get(v.data) if v.kind == "local" else None
        if v.kind == "gep":
            source, _, args = v.data
        elif i is not None and i.op == "getelementptr" and i.args:
            source, args = i.info["source"], i.args
        else:
            return None
        ty = source
        for index in args[2:]:
            ty, array = self.lay.m.expand(ty), ty
            ty = ty[2][index.data] if ty[0] == "struct" else ty[2]
        last = args[-1]
        if len(args) < 3 or self.lay.m.expand(array)[0] != "array" or last.kind != "int" or last.data or self.lay.size(array) != n:
            return None
        x, _ = self.moved(args[0], source, args[1])
        return self.along(x, *self.path(source, args[1:-1], False))


class ElementLimits(Limits):
    """The accesses of each function of a library, and of everything it calls, that may leave an element."""

    READER = _ElementReader
    ANY_TEXT = OUTSIDE

    @staticmethod
    def exposed(use: Uses | None, given: list[Reach], memory: Reach) -> bool:
        return Limits.exposed(use, given, memory if use is not None else NOTHING)

    @staticmethod
    def kept(use: Uses | None, leaves: bool) -> Reach:
        return UNKNOWN if use is not None and use.stores else NOTHING
