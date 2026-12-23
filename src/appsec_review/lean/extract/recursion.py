"""Functions that call themselves, directly or through each other.

Such functions form a call cycle, and Lean has to see a cycle as a whole. One module therefore holds
all its functions, and the modules of the others only import it. Each function has three definitions:

- ``body`` is the function as compiled, with a parameter for each function of the cycle it calls.
- ``within`` ties the bodies together. Its ``depth`` limits how deep the calls of the cycle can nest,
  and reaching the limit is ``outOfFuel``, never a result.
- ``run`` is what callers use. It takes ``fuel`` as the depth too.

A proof about every input goes by induction on ``depth``. The limit only makes the definition end:
it says nothing about the stack that the compiled program has.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field, replace
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .leanprint import LeanModule, Printer
    from .translate import Reason, Refused, Translated

Key = tuple[str, str]


def find_cycles(
    start: Key, callees: Callable[[Key], Iterable[Key]], known: dict[Key, tuple[Key, ...]]
) -> None:
    """Add the call cycle of everything ``start`` reaches to ``known``, or () for a function outside any cycle."""
    low: dict[Key, int] = {}
    stack: list[Key] = []

    def visit(key: Key) -> int:
        at = low[key] = len(stack)
        stack.append(key)
        itself = False
        for c in callees(key):
            itself |= c == key
            if c not in known:
                low[key] = min(low[key], low[c] if c in low else visit(c))
        if low[key] == at:
            members = tuple(sorted(stack[at:]))
            del stack[at:]
            known.update(dict.fromkeys(members, members if itself or len(members) > 1 else ()))
        return low[key]

    visit(start)


@dataclass
class _Open:
    """A function whose call cycle has not been translated completely."""

    low: int
    #: Calls to functions that were open at the time, as the reason a refused callee would give.
    calls: list[Reason] = field(default_factory=list)
    result: Translated | Refused | None = None


class Cycles:
    """Translates functions depth first and finishes the functions of a call cycle together.

    ``done`` receives the final results. A function of a cycle has a model only if all of them do.
    """

    def __init__(self, done: dict[Key, Translated | Refused]) -> None:
        self.done = done
        self.open: dict[Key, _Open] = {}
        self.active: list[Key] = []

    def translate(
        self, key: Key, run: Callable[[], Translated | Refused], call: Reason | None = None
    ) -> Translated | Refused | None:
        """The result for ``key``, or None while its cycle is open. ``call`` is what the caller would record."""
        if key in self.done:
            return self.done[key]
        if key not in self.open:
            self._run(key, run)
        if key in self.done:
            return self.done[key]
        caller = self.open[self.active[-1]]
        caller.low = min(caller.low, self.open[key].low)
        if call is not None:
            caller.calls.append(call)
        return None

    def _run(self, key: Key, run: Callable[[], Translated | Refused]) -> None:
        at = len(self.open)
        item = self.open[key] = _Open(at)
        self.active.append(key)
        try:
            item.result = run()
        except BaseException:
            self._take(at)
            raise
        finally:
            self.active.pop()
        if item.low == at:
            self._close(self._take(at))

    def _take(self, at: int) -> dict[Key, _Open]:
        """Remove the functions that were opened from position ``at`` on."""
        return {key: self.open.pop(key) for key in list(self.open)[at:]}

    def _close(self, members: dict[Key, _Open]) -> None:
        from .exceptions import settle
        from .translate import Refused, Translated

        refused = {key: item.result for key, item in members.items() if isinstance(item.result, Refused)}
        if refused:
            for key, item in members.items():
                own = refused[key].reasons if key in refused else []
                self.done[key] = Refused(*key, [*own, *self._reasons(key, item, members, refused)])
            return
        results = {key: item.result for key, item in members.items() if isinstance(item.result, Translated)}
        together = {name: data for t in results.values() for name, data in t.globals.items()}
        state = {name: storage for t in results.values() for name, storage in t.state.items()}
        for t in results.values():
            for name, data in together.items():
                t.globals.setdefault(name, data)
            t.state.update(state)
        settle(results.values(), self.done)
        self.done.update(results)

    @staticmethod
    def _reasons(
        key: Key, item: _Open, members: Mapping[Key, _Open], refused: Mapping[Key, Refused]
    ) -> list[Reason]:
        """The calls that lead ``key`` to another function of the cycle that is refused for itself."""
        out: list[Reason] = []
        for call in item.calls:
            assert call.callee is not None
            todo, seen = [call.callee], {key, call.callee}
            for k in todo:
                if k in refused and k != key:
                    call = replace(call, detail=f"{call.callee[1]} ({refused[k].reasons[0].text})")
                    if call not in out:
                        out.append(call)
                    break
                ahead = [c.callee for c in members[k].calls if k != key and c.callee is not None]
                fresh = [c for c in dict.fromkeys(ahead) if c not in seen]
                seen.update(fresh)
                todo += fresh
        return out


def print_cycle(
    members: Mapping[Key, tuple[Translated, str]],
    canonical: Callable[[Key], Key],
    name_of: Callable[[Key], LeanModule],
    changed: tuple[Key, str, Printer] | None = None,
) -> dict[Key, LeanModule]:
    """The modules of a call cycle, given each function's translation and module name.

    ``changed`` prints one function with other rules, under its name with a suffix. The rest of the
    cycle is printed again inside that name, because its calls have to reach the changed function.
    """
    from .leanprint import FunctionPrinter, Printer, argument_type, binders, constants, header, lean_type, variables

    first, suffix, other = changed or (min(members), "", Printer())
    names = {key: name for key, (_, name) in members.items()}
    tags = {key: name.removeprefix("Model.") for key, name in names.items()}
    if suffix:
        tags[first] += suffix
        names = {key: f"Model.{tags[first]}" + (f".{tag}" if key != first else "") for key, tag in tags.items()}
    peers: dict[Key, tuple[str, str]] = {}
    for key, (t, _) in sorted(members.items()):
        name = f"{tags[key].rsplit('.', 1)[1]}'"
        while name in {n for n, _ in peers.values()}:
            name += "'"
        types = [argument_type(ty) for _, ty in t.program.params]
        peers[key] = name, " → ".join([*types, f"M {argument_type(t.program.ret)}"])
    owner = {name: key for key, (name, _) in peers.items()}
    printers = {
        key: FunctionPrinter(
            t, names[key], name_of, other if key == first else Printer(), tags[key], lambda c: peers.get(canonical(c))
        )
        for key, (t, _) in members.items()
    }
    parts = {key: p.definitions("body") for key, p in printers.items()}
    limit = other.ops.get("nested", "fuel")  # A number only in a deliberately wrong model.
    end = "M.outOfFuel" if limit == "fuel" else "pure default"
    ext = any(part.ext for part in parts.values())

    imports = {name_of(c).name for t, _ in members.values() for c in t.callees if canonical(c) not in members}
    lines = header([t.symbol for t, _ in members.values()], imports)
    state = {n: storage for t, _ in members.values() for n, storage in t.state.items()}
    for key, part in parts.items():
        lines += part.lines
        if key == min(members):
            lines += constants({n: data for t, _ in members.values() for n, data in t.globals.items()}.values())
            lines += ["", *variables(state.values())]
        else:
            lines += [f"def globals : List (String × Block) := {names[min(members)]}.globals", ""]
            if state:
                lines += [f"def state : List Storage := {names[min(members)]}.state", ""]
        lines += [f"end {names[key]}", ""]
    given, passed = " (ext : Ext)" * ext + " (fuel : Nat)", " ext" * ext + " fuel"
    lines += ["/-! `depth` limits how deep the calls between these functions can nest. -/", "", "open CxxModel", "mutual", ""]
    for key, part in parts.items():
        count = len(members[key][0].program.params)
        ignored = f"fun{' _' * count} => " if count else ""
        own = " ext" * part.ext + " fuel" * part.fuel
        calls = "".join(f" ({names[owner[n]]}.within{passed} depth)" for n, _ in part.peers)
        lines += [
            f"def {names[key]}.within{given} : Nat → {peers[key][1]}",
            f"  | 0 => {ignored}{end}",
            f"  | depth + 1 => {names[key]}.body{own}{calls}",
            "termination_by structural depth => depth",
            "",
        ]
    lines += ["end", ""]
    for key, (t, _) in members.items():
        params = t.program.params
        lines.append(f"def {names[key]}.run{given}{binders((n, lean_type(ty)) for n, ty in params)} : M {argument_type(t.program.ret)} :=")
        lines += [f"  {names[key]}.within{passed} {limit}{''.join(f' {n}' for n, _ in params)}", ""]
    out = {first: printers[first].result("\n".join(lines), True, ext)}
    if changed is None:
        for key in members.keys() - out:
            note = f"/-! `{members[key][0].symbol}` is part of the call cycle that this import defines. -/"
            out[key] = printers[key].result(f"import {names[first]}\n{note}\n", True, ext)
    return out
