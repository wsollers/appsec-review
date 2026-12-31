"""Formalized pieces on disk: translate functions to Lean once per run and use them again for later findings.

What is modeled together with a function depends only on the function, never on the finding. So the Lean text of a
piece is always the same, and a compiled piece can be used again.
"""

from __future__ import annotations

import json
import re
import sys
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from appsec_review.lean.extract import contracts
from appsec_review.lean.extract.library import LeanBuild, Library
from appsec_review.lean.extract.llir import Module
from appsec_review.lean.extract.translate import Project, Refused
from appsec_review.lean.runner import LeanContainerRunner

from .index import Fn, Key, Program

RULES = Path(__file__).parent / "rules"
#: A function is modeled along with its callers up to this size, counted with everything it brings along.
MOST_INSTRUCTIONS, MOST_FUNCTIONS = 400, 40


class PreparationError(RuntimeError):
    """The models or the statement of a finding could not be made. That says nothing about the finding."""


@dataclass
class Piece:
    """What became of one function. ``module`` is its Lean module, if it has one."""

    fn: Fn
    module: str = ""
    problem: str = ""
    helpers: int = 0
    #: Functions the model only knows by name, with the reason. Their effect is an assumption.
    assumed: dict[str, str] | None = None


def rule_modules() -> dict[str, str]:
    """The helper theorems for proofs about any model, by module name."""
    return {".".join(p.relative_to(RULES).with_suffix("").parts): p.read_text(encoding="utf-8")
            for p in sorted(RULES.rglob("*.lean"))}


class Store:
    """The models of one program's functions, in one folder.

    ``modules`` holds the parsed files, so that they are not read twice. It can be shared with a ``Gatherer``.
    """

    def __init__(self, program: Program, folder: Path, runner: LeanContainerRunner,
                 modules: dict[str, Module]) -> None:
        self.p, self.modules = program, modules
        self.build = LeanBuild(runner, folder)  # Keeps the compiled modules, and skips those that are up to date.
        self.build_folder = folder
        self._table: dict[str, dict[str, str]] | None = None
        # Rules for proofs about any model. They are the same for every finding and every program.
        self.build.add(rule_modules())
        self.rejects = folder / "rejected.json"
        self.rejected: dict[str, str] = json.loads(self.rejects.read_text(encoding="utf-8")) if self.rejects.exists() else {}
        self.circles = self._circles()
        self._limits()

    def _named(self, f: Fn) -> str:
        """The name that models use for a function outside them. All versions of an inline function share it."""
        return f"{f.symbol}@{f.unit}" if f.internal else f.symbol

    def _calls(self, f: Fn) -> list[Fn]:
        """The functions with a body that it calls, without those that a library rule stands for."""
        return [g for c in f.calls if (g := self.p.fn(f.unit, c)) and not (
            contracts.lookup(c) and (c in contracts.OWN_COPY or c.startswith("_ZN") or c == "__clang_call_terminate"))]

    def _circles(self) -> set[str]:
        """Functions that call each other in a circle. They are never helpers, so that the order does not matter."""
        self.versions: dict[str, list[Fn]] = {}
        for fs in self.p.index.bodies.values():
            for f in fs:
                self.versions.setdefault(self._named(f), []).append(f)
        found, index, low, stack = set(), {}, {}, []
        fns = self.versions
        calls = {n: list(dict.fromkeys(self._named(g) for f in fs for g in self._calls(f))) for n, fs in fns.items()}
        for root in fns:  # Tarjan's algorithm, with its own stack.
            work = [(root, 0)] if root not in index else []
            while work:
                k, n = work.pop()
                if k not in index:
                    index[k] = low[k] = len(index)
                    stack.append(k)
                for i in range(n, len(calls[k])):
                    c = calls[k][i]
                    if c not in index:
                        work += [(k, i), (c, 0)]
                        break
                    if c in low:
                        low[k] = min(low[k], low[c])
                else:
                    if low[k] == index[k]:
                        at = stack.index(k)
                        if len(stack) - at > 1:
                            found |= set(stack[at:])
                        for c in stack[at:]:
                            del low[c]
                        del stack[at:]
        return found

    def _limits(self) -> None:
        """Decide for the whole program which functions callers only get an assumption about.

        This uses nothing but the program's calls, before anything is translated. So it can't depend on the
        finding, and neither can the text of a model.
        """
        self.too_big: dict[str, str] = {}
        self.along: dict[Key, frozenset[Key]] = {}
        decided: set[str] = set()

        def along(f: Fn) -> frozenset[Key]:
            if f.key not in self.along:
                self.along[f.key] = frozenset((f.key,))  # A function that calls itself brings nothing more.
                self.along[f.key] = frozenset((f.key,)).union(
                    *(along(g) for g in self._calls(f) if self._named(g) != self._named(f) and not left_out(g)))
            return self.along[f.key]

        def left_out(f: Fn) -> bool:
            name = self._named(f)
            if name not in decided:
                decided.add(name)
                if name in self.circles:
                    self.too_big[name] = "calls itself through other functions"
                    return True
                for g in self.versions[name]:
                    size = sum(self.p.fn(*k).instructions for k in along(g))
                    if size > MOST_INSTRUCTIONS or len(along(g)) > MOST_FUNCTIONS:
                        self.too_big[name] = f"too big to include: {len(along(g))} functions, {size} instructions"
                        break
            return name in self.too_big

        for fs in self.versions.values():
            for f in fs:
                along(f)
                left_out(f)

    # -- translation

    def start(self) -> None:
        self.project = Project()
        self.library = Library(self.project, canonical=lambda k: self.p.fn(*k).key)
        self.why: dict[str, str] = {}  # The functions left out so far, by the name that models use.
        self.asked: dict[Key, bool] = {}
        self.leave_out({n: self.too_big[n] for n in self.too_big} | {
            self._named(f): why for at, why in self.rejected.items()
            if (f := self.p.fn(*at.rsplit(":", 1)))})

    def load(self, unit: str) -> None:
        if unit not in self.project.units:
            if unit not in self.modules:
                self.modules[unit] = Module(self.p.paths[unit].read_text(encoding="utf-8"))
            self.project.add_module(unit, self.modules[unit])

    def _loaded(self, work):
        """Do something that can need a source file nobody has loaded yet."""
        while True:
            try:
                return work()
            except KeyError as e:
                unit = e.args[0]
                if unit not in self.p.paths or unit in self.project.units:
                    raise
                self.load(unit)

    def lines_of(self, module: str) -> dict[int, str]:
        """Where a model can fail: the number of the place, and file:line."""
        if self._table is None:
            self._table = json.loads((self.build_folder / "lines.json").read_text(encoding="utf-8"))
        return {int(n): at for n, at in self._table.get(module, {}).items()}

    def leave_out(self, why: dict[str, str]) -> None:
        local = {self.versions[n][0].key: n for n in why if self.versions[n][0].internal}
        if local:
            self.project.know(self.project.ambiguous, {**self.project.local, **local}, self.project.written_in, self.project.programs)
        self.project.boundary |= set(why)
        self.why |= why

    def helper(self, f: Fn) -> None:
        """Model a function that others call, or leave it out if the translator can't."""
        if f.key not in self.asked and self._named(f) not in self.why:
            self.asked[f.key] = True
            self._helpers(f)
            if why := self._translate(f):
                self.leave_out({self._named(f): why})

    def _helpers(self, f: Fn) -> None:
        self.load(f.unit)
        for g in self._calls(f):
            self.helper(g)

    def _translate(self, f: Fn) -> str:
        """Why a function has no model, or nothing."""
        self.load(f.unit)
        try:
            t = self._loaded(lambda: self.project.translate(*f.key))
            if isinstance(t, Refused):
                r = t.reasons[0]
                more = f" and {len(t.reasons) - 1} more" if len(t.reasons) > 1 else ""
                return f"the translator has no rule: {r.text}{more}"
            self._loaded(lambda: self.library.module(f.key))
        except (KeyError, ValueError, AssertionError, IndexError, NotImplementedError) as e:
            return f"the translator failed: {type(e).__name__} {e}"
        return ""

    def start_of(self, finding: str) -> str:
        """The module that imports every model of a finding: where a statement about it would start."""
        return "Finding.F" + re.sub(r"\W", "_", finding)

    def formalize(self, fns: Iterable[Fn], finding: str) -> tuple[list[Piece], dict[str, str]]:
        """Translate and compile. Returns the pieces and for each Lean module whether it is new or used again."""
        fns = list(fns)
        state: dict[str, str] = {}
        while True:
            self.start()
            pieces = [self._piece(f) for f in fns]
            texts: dict[str, str] = {}
            owner: dict[str, Fn] = {}
            lines: dict[str, dict[str, str]] = {}
            for piece in pieces:
                if piece.module:
                    for k in self._loaded(lambda: list(self.library.direct(piece.fn.key))):
                        m = self.library.module(k)
                        texts[m.name], owner[m.name] = m.text, self.p.fn(*k)
                        lines[m.name] = self._lines(k[0], m.sites)
            self.build.add(texts)
            for n in texts:
                state.setdefault(n, "used again" if self.build.ready(n) else "new")
            errors = {n: e for n, e in self.build.compile(texts).items() if not e.startswith("imports ")}
            if not errors:
                start = self.start_of(finding)
                self.build.add({start: "".join(f"import {x.module}\n" for x in pieces if x.module)})
                if wrong := self.build.compile([start]):
                    raise PreparationError(f"the models cannot be used together: {wrong}")
                table = self.build_folder / "lines.json"
                known = json.loads(table.read_text(encoding="utf-8")) if table.exists() else {}
                table.write_text(json.dumps(known | lines, indent=1, sort_keys=True), encoding="utf-8")
                self.owner = owner
                self._table = None
                return pieces, {n: state[n] for n in texts}
            for n, e in errors.items():
                f = owner[n]
                self.rejected[f"{f.unit}:{f.symbol}"] = "Lean rejects its model: " + e.strip().split("\n")[0][:300]
            self.rejects.write_text(json.dumps(self.rejected, indent=1, sort_keys=True), encoding="utf-8")

    def _lines(self, unit: str, sites: list[int | None]) -> dict[str, str]:
        """The source line behind each numbered place of a model."""
        found = {str(n): self.modules[unit].location(dbg) for n, dbg in enumerate(sites)}
        return {n: f"{self.p.relative(at[0])}:{at[1]}" for n, at in found.items() if at}

    def _piece(self, f: Fn) -> Piece:
        self._helpers(f)
        problem = self.rejected.get(f"{f.unit}:{f.symbol}", "") or self._translate(f)
        if problem:
            return Piece(f, problem=problem)
        outside = {n: self.why.get(n) or "no source in this program" for n in self._loaded(lambda: self.library.direct_externals(f.key))}
        return Piece(f, self.library.module(f.key).name, helpers=len(self.along[f.key]) - 1, assumed=dict(sorted(outside.items())))


sys.setrecursionlimit(20000)
