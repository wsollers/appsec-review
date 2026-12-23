"""Storage that exists for the whole run: constants, global variables and addresses of functions.

A constant that the build defines has known contents. A variable never does: any code may have
changed it before the function under study runs, so its initial value is never used.

Each piece of storage has one name in every model of a build. An external symbol keeps its own
name, a file-local one carries its unit, and an unnamed constant is named after its contents.
"""

from __future__ import annotations

import hashlib
import math
import re
import struct
from collections.abc import Mapping
from dataclasses import dataclass, replace

from .llir import GlobalVar, IRSyntaxError, Layout, Module, Type, Value, type_text
from .mir import signed
from .ssa import Refuse

GLOBAL_LIMIT = 4096
UNDEFINED = 256


@dataclass
class Unit:
    name: str
    module: Module
    layout: Layout


@dataclass(frozen=True)
class Address:
    """A place inside a piece of storage, or the start of a function."""

    name: str
    offset: int = 0
    code: bool = False


#: One byte: a value, ``UNDEFINED``, or a byte of a stored address with its position.
Item = int | tuple[Address, int]


@dataclass(frozen=True)
class GlobalData:
    """Storage with known contents that never change."""

    name: str
    align: int
    data: tuple[Item, ...]


@dataclass(frozen=True)
class Storage:
    """Storage whose contents a model does not know: a variable, or a constant without a final definition.

    ``unit`` is the unit that describes it: one that defines it or, if ``defined`` is false, one
    that only declares it."""

    name: str
    align: int
    size: int
    constant: bool
    unit: str
    symbol: str
    thread_local: bool = False
    defined: bool = True

    def refusal(self) -> Refuse | None:
        """Why a model cannot use this storage, or None if it can."""
        return Refuse("thread-local variable", detail=self.symbol) if self.thread_local else None


UNNAMED = re.compile(r"const_[0-9a-f]{12}")
#: Runtime type data: typeinfo objects and tables of virtual functions.
TYPE_DATA = ("_ZTI", "_ZTV")


def file_local(symbol: str, unit: str) -> str:
    """The name of a file-local symbol. A name never contains a space."""
    return f"{symbol}@{unit.replace('%', '%25').replace(' ', '%20')}"


def is_internal(header: str) -> bool:
    """Whether the first line of a function definition makes it file-local."""
    return " internal " in header[:40]


class Statics:
    """What the units of one build say about each global symbol."""

    def __init__(self, units: Mapping[str, Unit]) -> None:
        self.units = units
        self.known: dict[str, GlobalData | Storage] = {}
        #: Storage or code that has a name but no description, with the reason.
        self.problems: dict[str, Refuse] = {}
        self._places: dict[tuple[str, str], Address] = {}
        self._open: set[object] = set()
        self._reach: dict[str, tuple[GlobalData | Storage, ...] | Refuse] = {}

    def place(self, unit: str, symbol: str) -> Address:
        """The storage or function that ``symbol`` means inside ``unit``."""
        module = self.units[unit].module
        name = module.resolve(symbol)
        key = (unit, name)
        if key not in self._places:
            if name in module.defines or name in module.declares:
                self._places[key] = self._function(unit, name)
            else:
                gv = module.global_var(name)
                if gv is None:
                    raise Refuse("external global variable", detail=name)
                if gv.constant and (gv.linkage == "private" or name.startswith(".str")):
                    self._places[key] = self._unnamed(unit, gv)
                else:
                    self._places[key] = Address(self._named(unit, gv))
        return self._places[key]

    def reach(self, name: str) -> tuple[GlobalData | Storage, ...]:
        """The described storage that ``name`` leads to through constant contents, itself included.

        Runtime type data without a description only has an address: a model can store it and pass
        it on, and a read through it is outside the model. Everything else must have a description."""
        if name not in self._reach:
            self._reach[name] = self._follow(name)
        found = self._reach[name]
        if isinstance(found, Refuse):
            raise Refuse(found.construct, detail=found.detail)
        return found

    def _follow(self, name: str) -> tuple[GlobalData | Storage, ...] | Refuse:
        seen, todo = {name}, [name]
        while todo:
            found = self.known.get(todo.pop())
            for x in found.data if isinstance(found, GlobalData) else ():
                if isinstance(x, tuple) and x[0].name not in seen:
                    seen.add(x[0].name)
                    todo.append(x[0].name)
        for n in sorted(seen):
            if n in self.problems and not n.startswith(TYPE_DATA):
                return self.problems[n]
        return tuple(self.known[n] for n in sorted(seen) if n in self.known)

    def home(self, name: str) -> tuple[str, str]:
        """The unit that defines the storage or function a model calls ``name``, and its symbol there.

        The unit is empty if no unit defines it, and both are empty for an unnamed constant."""
        for unit in self.units:
            if name.endswith(own := file_local("", unit)):
                return unit, name.removesuffix(own)
        if UNNAMED.fullmatch(name):
            return "", ""
        for unit in sorted(self.units):
            m = self.units[unit].module
            if name in m.defines and not is_internal(m.defines[name][0]):
                return unit, name
        return next(iter(self._definers(name)), ""), name

    # -- symbols

    def _function(self, unit: str, name: str) -> Address:
        module = self.units[unit].module
        if name in module.defines:
            return Address(file_local(name, unit) if is_internal(module.defines[name][0]) else name, code=True)
        for other in sorted(self.units):
            m = self.units[other].module
            real = m.resolve(name)
            if real in m.defines and not is_internal(m.defines[real][0]):
                return Address(real, code=True)
        if "extern_weak" in module.declares[name].split("@")[0].split():
            self.problems.setdefault(name, Refuse("symbol that may be absent", detail=name))
        return Address(name, code=True)

    def _unnamed(self, unit: str, gv: GlobalVar) -> Address:
        own = file_local(gv.name, unit)
        if (unit, gv.name) in self._open:
            self.problems.setdefault(own, Refuse("constant that refers to itself", detail=gv.name))
            return Address(own)
        self._open.add((unit, gv.name))
        try:
            data = self._contents(unit, gv)
        except (Refuse, IRSyntaxError) as e:
            self.problems[own] = as_refusal(e)
            return Address(own)
        finally:
            self._open.discard((unit, gv.name))
        name = "const_" + hashlib.sha256(repr((gv.align, data)).encode()).hexdigest()[:12]
        self.known.setdefault(name, GlobalData(name, max(gv.align, 1), data))
        return Address(name)

    def _named(self, unit: str, gv: GlobalVar) -> str:
        local = gv.linkage in ("private", "internal")
        name = file_local(gv.name, unit) if local else gv.name
        if name in self.known or name in self.problems or name in self._open:
            return name
        self._open.add(name)
        try:
            definers = [unit] if local else self._definers(gv.name)
            self.known[name] = self._describe(name, definers, gv.name) if definers else self._declared(name)
        except (Refuse, IRSyntaxError) as e:
            self.problems[name] = as_refusal(e)
        finally:
            self._open.discard(name)
        return name

    def _definers(self, symbol: str) -> list[str]:
        out = []
        for unit in sorted(self.units):
            m = self.units[unit].module
            gv = m.global_var(symbol) if m.defines_global(symbol) else None
            if gv is not None and gv.linkage not in ("private", "internal"):
                out.append(unit)
        return out

    def _describe(self, name: str, definers: list[str], symbol: str) -> GlobalData | Storage:
        found = [self._definition(name, u, symbol) for u in definers]
        if not _agree(found):
            raise Refuse("global variable with several different definitions", detail=symbol)
        return found[0]

    def _declared(self, symbol: str) -> Storage:
        """Storage that no unit of the build defines. Every unit has to declare it in the same way."""
        found = []
        for unit in sorted(self.units):
            u = self.units[unit]
            if symbol in u.module.aliases:
                # Another name for storage that is known under its own name.
                raise Refuse("external global variable", detail=symbol)
            gv = u.module.global_var(symbol)
            if gv is None or gv.linkage in ("private", "internal"):
                continue
            if gv.linkage == "extern_weak":
                raise Refuse("symbol that may be absent", detail=symbol)
            size = declared_size(u, gv.ty)
            if size:
                align = max(gv.align, 1)
                found.append(Storage(symbol, align, size, gv.constant, unit, symbol, gv.thread_local, False))
        # Clang declares every external typeinfo object as one pointer, whatever its real size is.
        if not found or symbol.startswith(TYPE_DATA):
            raise Refuse("external global variable", detail=symbol)
        if not _agree(found):
            raise Refuse("global variable with several different declarations", detail=symbol)
        return found[0]

    def _definition(self, name: str, unit: str, symbol: str) -> GlobalData | Storage:
        gv = self.units[unit].module.global_var(symbol)
        assert gv is not None
        align = max(gv.align, 1)
        if gv.constant and gv.linkage not in ("weak", "common"):
            return GlobalData(name, align, self._contents(unit, gv))
        return Storage(name, align, self.units[unit].layout.size(gv.ty), gv.constant, unit, symbol, gv.thread_local)

    # -- contents

    def _contents(self, unit: str, gv: GlobalVar) -> tuple[Item, ...]:
        size = self.units[unit].layout.size(gv.ty)
        if size > GLOBAL_LIMIT:
            raise Refuse("large constant table", detail=f"{gv.name} has {size} bytes")
        assert gv.init is not None
        return tuple(self._items(unit, gv.init, gv.ty))

    def _items(self, unit: str, v: Value, ty: Type) -> list[Item]:
        lay = self.units[unit].layout
        ty = lay.m.expand(ty)
        n = lay.size(ty)
        if v.kind in ("zero", "null"):
            return [0] * n
        if v.kind in ("undef", "poison"):
            return [UNDEFINED] * n
        if v.kind == "int":
            return list((v.data % (1 << (8 * n))).to_bytes(n, "little"))
        if v.kind == "bytes":
            return list(v.data)
        if v.kind == "float" and ty in (("float", "float"), ("float", "double")):
            return list(_float_bytes(v.data, ty[1]))
        if v.kind in ("global", "gep"):
            at = self.address(unit, v)
            return [(at, i) for i in range(n)]
        if v.kind == "agg":
            out: list[Item] = [UNDEFINED] * n
            if ty[0] == "array":
                offs = [i * lay.size(ty[2]) for i in range(ty[1])]
                tys = [ty[2]] * ty[1]
            elif ty[0] == "struct":
                offs, tys = lay.fields(ty), list(ty[2])
            else:
                raise Refuse(f"value of type {type_text(ty)}")
            for off, t, x in zip(offs, tys, v.data, strict=True):
                b = self._items(unit, x, t)
                out[off : off + len(b)] = b
            return out
        if v.kind == "float":
            raise Refuse("floating point", detail=type_text(ty))
        raise Refuse("constant that contains an address", detail=type_text(ty))

    def address(self, unit: str, v: Value) -> Address:
        """The place that a constant pointer inside a constant refers to."""
        if v.kind == "global":
            return self.place(unit, v.data)
        if v.kind != "gep":
            raise Refuse("constant address expression")
        src, _, args = v.data
        at = self.address(unit, args[0])
        off = constant_offset(self.units[unit].layout, src, args[1:])
        if at.code and off:
            raise Refuse("constant address expression")
        return replace(at, offset=at.offset + off)


def _agree(found: list[GlobalData | Storage] | list[Storage]) -> bool:
    return len({replace(x, unit="") if isinstance(x, Storage) else x for x in found}) == 1


def declared_size(unit: Unit, ty: Type) -> int:
    """The size of a declared type, or 0 if this unit does not know it, as for ``extern T x[]``."""
    ty = unit.module.expand(ty)
    return 0 if ty[0] == "opaque" else unit.layout.size(ty)


def constant_offset(lay: Layout, src: Type, index: list[Value]) -> int:
    total = 0
    ty: Type | None = None
    for v in index:
        if v.kind == "zero":
            k = 0
        elif v.kind == "int":
            k = signed(v.data % (1 << v.ty[1]), v.ty[1])
        else:
            raise Refuse("constant address expression")
        if ty is None:
            total, ty = k * lay.size(src), src
            continue
        ty = lay.m.expand(ty)
        if ty[0] == "struct":
            total += lay.fields(ty)[k]
            ty = ty[2][k]
        elif ty[0] == "array":
            total += k * lay.size(ty[2])
            ty = ty[2]
        else:
            raise Refuse(f"index into {type_text(ty)}")
    return total


def as_refusal(e: Refuse | IRSyntaxError) -> Refuse:
    """The reason without a source location, because the storage has none in the function that uses it."""
    if isinstance(e, Refuse):
        return Refuse(e.construct, detail=e.detail)
    return Refuse("compiled form that could not be read", detail=str(e))


def _float_bytes(text: str, kind: str) -> bytes:
    """LLVM writes a float as a decimal number or as the bits of the double with the same value."""
    if text.startswith("0x"):
        if not text[2:3].isdigit() and text[2:3] not in "ABCDEF":
            raise Refuse("floating point", detail=kind)
        value = struct.unpack("<d", int(text, 16).to_bytes(8, "little"))[0]
    else:
        value = float(text)
    if math.isnan(value):
        raise Refuse("floating point", detail=kind)
    return struct.pack("<f" if kind == "float" else "<d", value)
