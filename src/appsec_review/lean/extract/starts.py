"""What the variables of the models hold when a program starts, and which functions can write them before ``main``.

A model never knows what a variable holds, because any code may have changed it before the function runs. A fact that is
kept for the whole run needs a beginning, though: it has to hold for what the compiler puts into the variable. So each
variable gets a small Lean module with that block. No model imports it.

The start is the moment before any code of the program runs. Constructors of global objects and everything else that
the program loader starts come after it. The code that can run before ``main`` is found by following each function that
such code names, called or not, and each table it names. So a function can be listed that never runs then, but none is
missing.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass
from functools import cached_property
import hashlib
import re

from appsec_review.lean.determination.model import LeanModule, StartWriter, VariableStart

from .inventory import Key, printable
from .leanprint import NAME_LIMIT, block_text, header
from .library_writes import rule
from .llir import IRSyntaxError
from .ssa import Refuse
from .statics import GLOBAL_LIMIT, Address, GlobalData, Item, Statics, Storage, as_refusal, file_local
from .translate import ident
from .uncaught import Exceptions
from .writing import Unclear, Writing

ROOT = "ModelStart"
#: The linker can take another definition instead of one of these.
_REPLACEABLE = {"weak", "common", "linkonce", "extern_weak", "available_externally"}
#: Lists of functions that the program loader starts, besides ``llvm.global_ctors``.
_LOADED = re.compile(r', section "\.(?:preinit_array|init_array|ctors)')
_ASSEMBLY = re.compile(r'\basm [^"]*"([^"]*)"')


class Unknown(Exception):
    """What a variable holds at the start is not known. The text says why."""


@dataclass(frozen=True)
class Start:
    """The contents of one variable. ``data`` is None if all bytes are zero."""

    storage: Storage
    data: tuple[Item, ...] | None

    @property
    def module(self) -> str:
        name = self.storage.name
        short = ident(name.split("@")[0])[:NAME_LIMIT]
        return f"{ROOT}.{short if short == name else f'{short}_{hashlib.sha256(name.encode()).hexdigest()[:8]}'}"

    @property
    def text(self) -> str:
        s = self.storage
        block = f"{{ kind := .global, align := {s.align}, data := Array.replicate {s.size} (.val 0#8) }}"
        if self.data is not None:
            block = f"{{ {block_text(GlobalData(s.name, s.align, self.data))} with kind := .global }}"
        lines = [*header([s.name], ()), f"namespace {self.module}", "open CxxModel", ""]
        lines += ["/-- The variable before any code of the program runs. -/", f"def block : Block := {block}", ""]
        return "\n".join([*lines, f"end {self.module}", ""])

    @property
    def leads_to(self) -> Iterator[Address]:
        return (item[0] for item in self.data or () if isinstance(item, tuple))


def start(statics: Statics, name: str) -> Start:
    """What the compiler puts into a variable. Raises ``Unknown``."""
    if problem := statics.problems.get(name):
        raise Unknown(f"nothing here describes it: {_text(problem)}")
    s = statics.known[name]
    assert isinstance(s, Storage) and not s.constant
    if not s.defined:
        raise Unknown("no file of the build defines it")
    if s.thread_local:
        raise Unknown("each thread has its own copy of it")
    found: set[tuple[Item, ...] | None] = set()
    for unit in [s.unit] if name == file_local(s.symbol, s.unit) else statics._definers(s.symbol):
        gv = statics.units[unit].module.global_var(s.symbol)
        assert gv is not None and gv.init is not None
        if gv.linkage in _REPLACEABLE:
            raise Unknown("another definition can take its place when the program is linked")
        if gv.init.kind == "zero":
            found.add(None)
            continue
        if s.size > GLOBAL_LIMIT:
            raise Unknown(f"it has {s.size} bytes that are not all zero, and the limit is {GLOBAL_LIMIT}")
        try:
            data = statics.contents(unit, gv)
        except (Refuse, IRSyntaxError) as why:
            raise Unknown(f"its contents cannot be described: {_text(as_refusal(why))}") from why
        found.add(data if any(data) else None)
    if len(found) != 1:
        raise Unknown("files of the build give it different contents")
    return Start(s, found.pop())


def _text(why: Refuse) -> str:
    return f"{why.construct}: {why.detail}" if why.detail else why.construct


def all_starts(statics: Statics, names: Iterable[str]) -> dict[str, Start | str]:
    """The start of each variable and of those its contents lead to, or the reason why it is not known."""
    out: dict[str, Start | str] = {}
    pending = list(names)
    while pending:
        if (name := pending.pop()) in out:
            continue
        try:
            out[name] = found = start(statics, name)
        except Unknown as why:
            out[name] = str(why)
        else:
            pending += (at.name for at in found.leads_to if not at.code and _can_change(statics, at.name))
    return dict(sorted(out.items()))


def _can_change(statics: Statics, name: str) -> bool:
    if (known := statics.known.get(name)) is not None:
        return isinstance(known, Storage) and not known.constant
    unit, symbol = statics.home(name)
    units = [statics.units[unit]] if unit else statics.units.values()
    return any(gv is not None and not gv.constant for gv in (u.module.global_var(symbol) for u in units))


class Before:
    """The code that can run before ``main``, and what it writes. ``writing`` is about the variables in question."""

    def __init__(self, code: Exceptions, writing: Writing) -> None:
        self.code, self.program, self.writing = code, code.program, writing

    def writers(self, name: str) -> tuple[StartWriter, ...]:
        """The functions that write to this variable by its name, themselves or by passing its address to a library
        function. Raises ``Unclear`` if other code can write to it as well."""
        writing = self.writing
        if writing.doubt:
            raise Unclear(writing.doubt)
        if name in writing.shared:
            raise Unclear("an installed library can write it, and a library can have code that runs before main")
        if name.split("@")[0] in self._assembly:
            raise Unclear("inline assembly names it")
        rows = {key: writing.direct(key) for key in self._naming.get(name, ())}
        away = next((f"{writing.called(key)} gives its address away" for key, row in rows.items() if name in row.escaped), "")
        if name in writing.stored:
            away = "another variable or a table holds its address"
        if away and self._wild is not None:
            raise Unclear(f"{away}, and {writing.called(self._wild)} can write to such a place before main")
        return tuple(self._writer(key) for key in sorted(rows) if name in rows[key].direct)

    def _writer(self, key: Key) -> StartWriter:
        own = self.program.keys[key]
        callers = {self.program.keys[k] for k in self.reached if own in self.program.callees(k)}
        return StartWriter(own, key in self._loaded, tuple(sorted(callers)))

    @cached_property
    def _loaded(self) -> tuple[Key, ...]:
        """What the program loader starts."""
        out: dict[Key, None] = {}
        for unit, digests in self.program.digests.items():
            lists = [name for name, text in digests.m.globals_text.items() if _LOADED.search(text)]
            for name in ("llvm.global_ctors", *lists):
                out |= dict.fromkeys(self.code.held(unit, name))
        return tuple(out)

    @cached_property
    def reached(self) -> tuple[Key, ...]:
        found = dict.fromkeys(self._loaded)
        pending = list(found)
        for key in pending:
            read = self.code.read(key)
            for body in (*(x for site in read.sites for x in site.bodies), *(x for x, _ in read.used), *read.threads):
                if body not in found:
                    found[body] = None
                    pending.append(body)
        return tuple(found)

    def _lines(self, key: Key) -> list[str]:
        return self.program.digests[key[0]].m.defines[key[1]]

    @cached_property
    def _naming(self) -> Mapping[str, list[Key]]:
        out: dict[str, list[Key]] = {}
        for key in self.reached:
            for name in set(self.writing.mentioned(key[0], self._lines(key))):
                out.setdefault(name, []).append(key)
        return out

    @cached_property
    def _assembly(self) -> frozenset[str]:
        """All words in the inline assembly of these functions."""
        texts = (found[1] for key in self.reached for line in self._lines(key) for found in _ASSEMBLY.finditer(line))
        return frozenset(word for text in texts for word in re.findall(r"[\w$.]+", re.sub(r"\\[0-9A-F]{2}", " ", text)))

    @cached_property
    def _wild(self) -> Key | None:
        """A function that can write through an address it did not get by name, or whose effects are not known."""
        for key in self.reached:
            body = self.program.bodies[key]
            if body.definition.indirect or any(not name.startswith("llvm.") and rule(name) is None for name in body.external):
                return key
            try:
                if self.writing.direct(key).elsewhere:
                    return key
            except Unclear:
                return key
        return None


def variable_starts(
    code: Exceptions, statics: Statics, names: Iterable[str], shared: Callable[[Storage], bool], called: Callable[[Key], str]
) -> tuple[tuple[VariableStart, ...], dict[str, str]]:
    """A row for each of these variables and those they lead to, and the texts of the modules by their name.

    ``shared`` says which variables an installed library can write as well.
    """
    found = all_starts(statics, names)
    known = (row for name in found if isinstance(row := statics.known.get(name), Storage))
    before = Before(code, Writing(code.program, found, [row.name for row in known if shared(row)], called))
    rows, modules = [], dict[str, str]()
    for name, row in found.items():
        writers, unclear = None, None
        try:
            if name in statics.problems:
                raise Unclear(str(row))
            writers = before.writers(name)
        except Unclear as why:
            unclear = printable(str(why), 5000)
        if isinstance(row, str):
            rows.append(VariableStart(name, None, None, printable(row, 5000), (), writers, unclear))
            continue
        text = modules[row.module] = row.text
        module = LeanModule(row.module, f"{row.module.replace('.', '/')}.lean", hashlib.sha256(text.encode()).hexdigest())
        leads = {at.name for at in row.leads_to} & found.keys()
        rows.append(VariableStart(name, module, f"{row.module}.block", None, tuple(sorted(leads)), writers, unclear))
    return tuple(rows), dict(sorted(modules.items()))
