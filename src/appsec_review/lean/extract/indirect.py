"""Decide which functions a call through a pointer can lead to, and print the closed form of a model.

The model of a function hands the pointer of such a call to ``Ext.through``. The closed form wraps
the model and supplies the functions behind the pointers. A function is only listed if its address is
taken in code that the model covers, or if the caller says that the memory it hands over can refer to
it, and only if some call has its exact type. Nothing chooses between candidates: the pointer decides
which one runs, and a pointer to any other function is outside the model.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from . import contracts
from .leanprint import LeanModule, argument_type, block_text, lean_string, lean_type, storage_text
from .llir import Function, IRSyntaxError, type_text
from .ssa import Refuse
from .statics import GlobalData, Storage, functions_in, is_internal
from .translate import JUMPS, Refused, Translated, scalar

if TYPE_CHECKING:
    from .library import Library

Key = tuple[str, str]

#: What the compiler puts into a table of virtual functions where a class has no body to call.
NO_BODY = {"__cxa_pure_virtual", "__cxa_deleted_virtual"}


@dataclass(frozen=True)
class Entry:
    """One function that a pointer can lead to: a modeled one, a library rule, or neither with the reason."""

    name: str
    key: Key | None = None
    #: The unit that names the library function, and its linker symbol.
    contract: Key | None = None
    why: str = ""


@dataclass(frozen=True)
class Table:
    """The functions behind the pointers that one function and everything it reaches can call."""

    entries: tuple[Entry, ...] = ()
    #: Functions outside the model, by name: a unit that knows each, and its type.
    outside: dict[str, tuple[str, str]] = field(default_factory=dict)
    #: Constants and variables that only the listed functions or the given memory reach.
    constants: dict[str, GlobalData] = field(default_factory=dict)
    state: dict[str, Storage] = field(default_factory=dict)

    @property
    def functions(self) -> list[Key]:
        return [e.key for e in self.entries if e.key]

    @property
    def contracts(self) -> list[Key]:
        return [e.contract for e in self.entries if e.contract]


@dataclass(frozen=True)
class _Target:
    """A function by the name models use for its address."""

    unit: str
    symbol: str
    function: Function | None
    definitions: tuple[Key, ...]

    @property
    def signature(self) -> str:
        """The type of a call that fits, in the form of ``Translated.through``. Empty if none does."""
        f = self.function
        if f is None or f.vararg:
            return ""
        return f"{type_text(f.ret)} ({', '.join(type_text(p.ty) for p in f.params)})"


class Targets:
    """Looks functions up by the name that models use for their address."""

    def __init__(self, library: Library) -> None:
        self.library = library
        self._known: dict[str, _Target] = {}

    def __getitem__(self, name: str) -> _Target:
        if name not in self._known:
            self._known[name] = self._find(name)
        return self._known[name]

    def _find(self, name: str) -> _Target:
        project = self.library.project
        unit, symbol = project.statics.home(name)
        if unit and symbol != name:
            return _Target(unit, symbol, project.units[unit].module.function(symbol), ((unit, symbol),))
        bodies = {u: project.units[u].module.defines.get(symbol) for u in sorted(project.units)}
        found = [u for u, lines in bodies.items() if lines and not is_internal(lines[0])]
        if found:
            fn = project.units[found[0]].module.function(symbol)
            return _Target(found[0], symbol, fn, tuple((u, symbol) for u in found))
        users = [u for u in sorted(project.units) if symbol in project.units[u].module.declares]
        shapes = {}
        for u in users:
            m = project.units[u].module
            try:
                fn = m._parse_function(symbol, [m.declares[symbol].replace("declare", "define", 1)])
            except (IRSyntaxError, Refuse):
                return _Target(u, symbol, None, ())
            shapes.setdefault(_Target(u, symbol, fn, ()).signature, (u, fn))
        if len(shapes) != 1:
            return _Target(users[0] if users else "", symbol, None, ())
        u, fn = next(iter(shapes.values()))
        return _Target(u, symbol, fn, ())


def build_table(library: Library, targets: Targets, key: Key) -> Table | None:
    """The table for ``key``, or None if nothing it reaches calls through a pointer."""
    seen: set[Key] = set()
    types: set[str] = set()
    names: set[str] = set()
    constants: dict[str, GlobalData] = {}
    state: dict[str, Storage] = {}
    entries: dict[str, Entry] = {}
    outside: dict[str, tuple[str, str]] = {}

    def cover(start: Key) -> None:
        for k in library.direct(start):
            if k in seen:
                continue
            seen.add(k)
            t = library.translated(k)
            assert isinstance(t, Translated)
            types.update(t.through)
            names.update(t.code)
            hold([*t.globals.values(), *t.state.values()])

    def hold(items: Iterable[GlobalData | Storage]) -> None:
        for g in items:
            if isinstance(g, Storage):
                if g.name not in state:
                    state[g.name] = g
                    names.update(statics.starts_with(g))
            elif g.name not in constants:
                constants[g.name] = g
                names.update(functions_in(g.data))

    statics = library.project.statics
    cover(key)
    if not types:
        return None
    own = _translated(library, key)
    for name in sorted(library.given(key)):
        names.add(name)
        try:
            unit, symbol = statics.home(name)
            if unit:
                statics.place(unit, symbol)
            hold(statics.reach(name))
        except Refuse:
            continue  # A read through its address is outside the model.
    todo = True
    while todo:
        todo = False
        for name in sorted(names - entries.keys() - outside.keys()):
            if name in constants or name in state:
                continue
            target = targets[name]
            if name in NO_BODY:
                entries[name] = Entry(name, why="which stands for a virtual function without a body")
                continue
            if not target.signature or target.signature not in types:
                continue
            todo = True
            entry = leads_to(library, name, target)
            if entry is None:
                outside[name] = (target.unit, target.signature)
                continue
            entries[name] = entry
            if entry.key:
                cover(entry.key)
    rows = tuple(entries[name] for name in sorted(entries))
    return Table(
        rows,
        dict(sorted(outside.items())),
        {name: constants[name] for name in sorted(constants) if name not in own.globals},
        {name: state[name] for name in sorted(state) if name not in own.state},
    )


def _translated(library: Library, key: Key) -> Translated:
    t = library.translated(key)
    assert isinstance(t, Translated)
    return t


def leads_to(library: Library, name: str, target: _Target) -> Entry | None:
    """What a pointer to ``target`` leads to, or None if it leads out of the model."""
    f, module = target.function, library.project.units[target.unit].module
    assert f is not None
    words = module.function_attributes(target.symbol)
    if target.symbol in JUMPS or "returns_twice" in words:
        return Entry(name, why="which can leave in a way that the model does not cover")
    if any("byval" in p.attrs for p in f.params):
        return Entry(name, why="which receives a struct on the stack")
    if library.project.rule(target.unit, target.symbol) is not None:
        text = contract_text(target.symbol, f)
        return Entry(name, contract=(target.unit, target.symbol)) if text else Entry(name, why="whose library rule needs a direct call")
    found = library.project.find(target.unit, target.symbol)
    if found is None:
        if "noreturn" in words and not target.definitions:
            return Entry(name, why="which does not return and is not modeled")
        described = library.project.outside_name(target.unit, target.symbol)
        return None if described == name else Entry(name, why=f"which is described as {described}")
    if len({library.canonical(k) for k in target.definitions}) > 1:
        return Entry(name, why="which the build defines in several different ways")
    t = library.translated(found)
    if isinstance(t, Refused):
        return Entry(name, why=f"which is not modeled ({t.reasons[0].construct.strip()})")
    registers = library.project.registers(*found)
    if registers.result or any(registers.params):
        return Entry(name, why="which receives or returns a struct with unused bytes in a register")
    if registers.pointers:
        return Entry(name, why="which receives a pointer as an integer")
    return Entry(name, key=library.canonical(found))


def contract_text(symbol: str, f: Function) -> str:
    """A library rule as a function of the arguments that a call through a pointer passes, or nothing."""
    c = contracts.lookup(symbol)
    assert c is not None
    if "f" in c.args or "v" in c.args or len(c.args) > len(f.params) or not c.op.startswith(("Libc.", "Zlib.")):
        return ""
    try:
        types = [scalar(p.ty) for p in f.params]
        ret = scalar(f.ret)
    except Refuse:
        return ""
    if c.ret != "never" and c.ret != ret:
        return ""
    names = [f"a{i}" for i in range(len(types))]
    used = [n for n, code in zip(names, c.args, strict=False) if code != "-"]
    limits = ["none"] * c.args.count("d")
    call = " ".join([c.op, *c.pre, *used, *limits, "default"])
    binders = " ".join(f"({n} : {lean_type(t)})" for n, t in zip(names, types, strict=True))
    term = f"({call} : M {argument_type(ret)})"
    return f"fun {binders} => {term}" if binders else term


def print_closed(library: Library, key: Key, table: Table, module: LeanModule | None = None, suffix: str = "Closed") -> LeanModule:
    """The model of ``key`` together with the functions its pointers can lead to.

    ``module`` stands in for the function's own module where a variant of it is compared."""
    module, t = module or library.module(key), _translated(library, key)
    name = f"{module.name}.{suffix}"
    open_calls = bool(table.outside or library.direct_externals(key))
    rows, imports = [], {module.name}
    for e in table.entries:
        if e.key:
            m = library.module(e.key)
            imports.add(m.name)
            extra = " ext" * m.needs_ext + " fuel" * m.needs_fuel
            term = f"Callable.apply ({m.name}.run{extra})" if extra else f"Callable.apply {m.name}.run"
        elif e.contract:
            target = library.targets[e.name].function
            assert target is not None
            term = f"Callable.apply ({contract_text(e.contract[1], target)})"
        else:
            term = f"fun _ => M.stuck {lean_string(f'call through a pointer to {e.name}, {e.why}')} default"
        rows.append(f"  ({lean_string(e.name)}, {term})")
    params = t.program.params
    binders = "".join(f" ({n} : {lean_type(ty)})" for n, ty in params)
    passed = " ".join([f"(Ext.table (functions' fuel) {'ext' if open_calls else 'Ext.none'} fuel)", *["fuel"] * module.needs_fuel])
    lines = [f"import {i}" for i in ("CxxModel", *sorted(imports))]
    lines += [f"/-! Generated from `{t.symbol}` and the functions its pointers can lead to. Do not edit. -/", ""]
    lines += ["set_option linter.unusedVariables false", "set_option maxRecDepth 4096", ""]
    lines += [f"namespace {name}", "open CxxModel", ""]
    lines.append("def functions' (fuel : Nat) (ext : Ext) : List (String × (List Val → M Val)) := [")
    lines += [",\n".join(rows) + "]" if rows else "]", ""]
    lines.append(f"def run{' (ext : Ext)' * open_calls} (fuel : Nat){binders} : M {argument_type(t.program.ret)} :=")
    lines += [f"  {' '.join([f'{module.name}.run', passed, *(n for n, _ in params)])}", ""]
    lines.append(f"def globals : List (String × Block) := {module.name}.globals ++ [")
    extra_rows = [f"  ({lean_string(g.name)}, {block_text(g)})" for g in table.constants.values()]
    lines += [",\n".join(extra_rows) + "]" if extra_rows else "]", ""]
    if t.state or table.state:
        rows = ",\n".join(f"  {storage_text(s)}" for s in table.state.values())
        parts = [f"{module.name}.state"] * bool(t.state) + [f"[\n{rows}]"] * bool(rows)
        lines += [f"def state : List Storage := {' ++ '.join(parts)}", ""]
    lines += [f"end {name}", ""]
    return LeanModule(name, "\n".join(lines), [], True, open_calls)
