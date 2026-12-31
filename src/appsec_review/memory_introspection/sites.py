"""Turn the compiled analysis into plain rows: one per memory operation at a call, one per wrapper.

Rows hold names, source positions and argument numbers only, so the join in ``records.py`` and every reader
after it work the same for evidence from any compiler.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterator, Sequence
from typing import Any

from . import vocabulary as v
from .analysis import Analysis
from .effects import Binding, Effect
from .facts import GENERATED, LIBRARY, PROJECT, UNKNOWN, VENDORED, FunctionFacts
from .program import Storage, storage
from .source_scan import base

OWN = frozenset({PROJECT, VENDORED, GENERATED})
_SHOWN = 160  # characters of a value's description
_SIGNS = {"add": "+", "sub": "-", "mul": "*", "shl": "<<", "and": "&", "or": "|", "xor": "^", "sdiv": "/", "udiv": "/",
          "srem": "%", "urem": "%", "lshr": ">>", "ashr": ">>", "eq": "==", "ne": "!=", "slt": "<", "ult": "<",
          "sle": "<=", "ule": "<=", "sgt": ">", "ugt": ">", "sge": ">=", "uge": ">="}

# How the compiled code at a source position relates to what it calls there.
FOLLOWED, NO_BODY, UNRESOLVED = "followed", "no body", "unresolved"
UNSEEN = ", whose body is not in this evidence"
REACHED, NOT_CALLED, MEMBER, UNTRACED = "reached", "not called", "member", "untraced"


class CompiledSites:
    """Memory operations the compiled evidence shows, in terms the source can be compared with."""

    def __init__(self, analysis: Analysis):
        self.analysis = analysis
        self.program, self.effects = analysis.program, analysis.effects
        self.names = {function.key: function.name for function in self.program}
        self.owners: dict[str, str] = {}  # allocate or release function -> allocator id
        for allocator in analysis.classifier.allocators:
            for key in (*allocator.allocate, *allocator.release, *allocator.release_all):
                self.owners.setdefault(key, allocator.id)
        self.calls: dict[tuple[str, int, int], str] = {}  # every position the compiled code calls something from
        self._called: dict[tuple[str, int, int], list[tuple[FunctionFacts, int]]] = defaultdict(list)
        self.library_managed: Counter[str] = Counter()  # operations a library object performs on its own memory
        self.unknown_origin = 0

    def name(self, symbol: str) -> str:
        known = v.standard(symbol)
        if known is not None:
            return known.name
        bodies = self.program.bodies(symbol)
        return bodies[0].name if bodies else self.names.get(symbol, symbol.split("@")[0])

    def rows(self) -> list[dict[str, Any]]:
        """Operations grouped by source position; template instances and repeated units become ``variants``."""
        grouped: dict[tuple[Any, ...], dict[str, Any]] = {}
        for function in self.program:
            if function.origin not in OWN:
                self.unknown_origin += function.origin == UNKNOWN
                continue
            for position, call in enumerate(function.calls):
                self._note_call((call.path, call.line, call.column), function, position)
                for symbol, how, count in self._targets(function, position):
                    for effect in self._operations(symbol):
                        row = self._row(function, position, symbol, effect, how, count)
                        key = (row["path"], row["line"], row["column"], row["operation"], row["underlying"], row["allocator"])
                        variant = {"function": function.name, "callee": row.pop("callee"), "chain": row.pop("chain"),
                                   "roles": row.pop("roles"), "fresh": row.pop("fresh"), "generated": effect.generated,
                                   "reached": row.pop("reached"), "possible_targets": row.pop("possible_targets"),
                                   "units": self._units(function), "unit": function.unit}
                        self._add_variant(grouped.setdefault(key, row), variant)
        for row in grouped.values():
            row["variants"].sort(key=lambda variant: (variant["generated"], variant["possible_targets"]))  # written and certain ones first
            row.update({name: row["variants"][0][name] for name in ("reached", "possible_targets")})
        return [grouped[key] for key in sorted(grouped, key=lambda item: tuple(str(part).zfill(8) for part in item))]

    def _note_call(self, place: tuple[str, int, int], function: FunctionFacts, position: int) -> None:
        symbols = self.effects.called(function, position).symbols
        state = UNRESOLVED if not symbols else FOLLOWED if any(
            v.standard(symbol) or self.program.bodies(symbol) for symbol in symbols) else NO_BODY
        if self.calls.get(place) != FOLLOWED:
            self.calls[place] = state
        self._called[place].append((function, position))

    def follow(self, place: tuple[str, int, int], operation: str, names: Sequence[str]) -> tuple[str, str]:
        """How far the compiled code goes along the chain of calls another route found: (outcome, function).

        ``names`` starts with the function called at ``place`` and ends with the standard function."""
        here = self._called.get(place, [])
        for depth, name in enumerate(names):
            passed = self._not_an_argument(here, operation)
            if passed:
                return passed, names[depth - 1] if depth else ""
            symbols = {symbol for function, position in here for symbol in self.effects.called(function, position).symbols
                       if self._is(symbol, name)}
            if any(v.standard(symbol) or self.effects.releases_unseen(symbol) for symbol in symbols):
                return REACHED, name
            bodies = [body for symbol in symbols for body in self.program.bodies(symbol)]
            if not symbols:
                return NOT_CALLED, name
            if not bodies:
                return NO_BODY, name
            following = names[depth + 1] if depth + 1 < len(names) else ""
            here = [(body, position) for body in bodies for position in range(len(body.calls))
                    if any(self._is(symbol, following) for symbol in self.effects.called(body, position).symbols)]
        return REACHED, names[-1] if names else ""

    def _is(self, symbol: str, name: str) -> bool:
        known = v.standard(symbol)
        if name in {"delete", "delete[]"}:
            return known.operation == v.RELEASE if known else any(
                effect.operation == v.RELEASE for effect in self.effects.of(symbol))
        plain = known.name if known else self.name(symbol) if self.program.bodies(symbol) else v.plain_name(symbol)
        return base(plain) == base(name)

    def in_function(self, place: tuple[str, int, int], name: str) -> bool:
        """Whether compiled code places this call in a function of that name, not in a lambda inside it."""
        return any(base(function.name) == base(name) for function, _ in self._called.get(place, ()))

    def _not_an_argument(self, calls: Sequence[tuple[FunctionFacts, int]], operation: str) -> str:
        """Why the memory these calls work on is not an argument of their function, when they do the operation."""
        found = ""
        for function, position in calls:
            for symbol in self.effects.called(function, position).symbols:
                for effect in self.effects.of(symbol):
                    if effect.operation != operation:
                        continue
                    for role in v.REQUIRED[operation]:
                        binding = effect.role(role)
                        node = self.effects.node(function, position, binding) if binding else None
                        kind = self.effects.bind(function, node).kind if node is not None else "unknown"
                        if kind == "member":
                            return MEMBER
                        if kind == "unknown":
                            found = UNTRACED
        return found

    def undecided(self, path: str, line: int) -> list[str]:
        """Functions without a body that the function compiled from this line calls, when it calls any."""
        found: set[str] = set()
        for function in self.program:
            if function.path == path and function.line == line:
                for position in range(len(function.calls)):
                    symbols = self.effects.called(function, position).symbols
                    if not symbols and function.calls[position].target is not None:
                        found.add("a function pointer")
                    found |= {v.plain_name(symbol) for symbol in symbols
                              if v.standard(symbol) is None and not self.program.bodies(symbol) and not symbol.startswith("llvm.")}
        return sorted(found)

    @staticmethod
    def _add_variant(row: dict[str, Any], variant: dict[str, Any]) -> None:
        variants = row.setdefault("variants", [])
        for known in variants:
            if all(known[name] == variant[name] for name in ("callee", "chain", "roles", "fresh", "generated")):
                known["units"] += variant["units"]
                if variant["function"] not in known["functions"]:
                    known["functions"].append(variant["function"])
                return
        variant["functions"] = [variant.pop("function")]
        variants.append(variant)

    def _units(self, function: FunctionFacts) -> int:
        return self.program.repeats.get((function.key, function.body), 1)

    def _targets(self, function: FunctionFacts, position: int) -> Iterator[tuple[str, str, int]]:
        target = self.effects.called(function, position)
        for symbol in target.symbols:
            yield symbol, target.how, len(target.symbols)

    def _operations(self, symbol: str) -> Iterator[Effect]:
        bodies = self.program.bodies(symbol)
        body = bodies[0] if bodies else None
        if body is not None and body.origin == LIBRARY and v.standard(symbol) is None:
            managed = v.MANAGED_ALLOCATION.match(body.name)
            if managed:
                yield Effect(v.ALLOCATE, "operator new", (), "return", (symbol,), allocator="")
                return
            for effect in self.effects.of(symbol):
                own = body.params and body.params[0].name == "this" and any(
                    binding.index == 0 for role, binding in effect.roles if role in v.REQUIRED[effect.operation])
                if own or not v.REQUIRED[effect.operation]:
                    self.library_managed[effect.operation] += 1
                else:
                    yield effect
            return
        yield from self.effects.of(symbol)

    def _allocator(self, effect: Effect, chain: Sequence[str]) -> str:
        """The allocator whose memory begins or ends here. What else its functions do, such as a copy, has none."""
        if effect.operation not in {v.ALLOCATE, v.RESIZE, v.RELEASE, v.RESET}:
            return ""
        return effect.allocator or next((self.owners[item] for item in chain if item in self.owners), "")

    def _row(self, function: FunctionFacts, position: int, symbol: str, effect: Effect, how: str, count: int) -> dict[str, Any]:
        call = function.calls[position]
        known = v.standard(symbol)
        chain = [symbol, *(item for item in effect.chain if item != symbol)]
        allocator = self._allocator(effect, chain)
        names = [self.name(item) for item in chain]
        if names[-1] != effect.underlying and not effect.allocator:
            names.append(effect.underlying)
        underlying = v.unchecked(effect.underlying)
        standard = v.STANDARD.get(underlying)
        return {
            "path": call.path or function.path, "line": call.line or function.line, "column": call.column,
            "origin": function.origin, "operation": effect.operation, "underlying": underlying, "allocator": allocator,
            "family": standard.family if standard else "", "callee": self.name(symbol), "chain": names,
            "standard_name": known.name if known else "", "lowered": call.lowered,
            "in_deleting_destructor": function.role == "deleting_destructor",
            "reached": (how or "direct call") + (UNSEEN if self.effects.releases_unseen(symbol) else ""), "possible_targets": max(count, effect.targets),
            "library_owned": bool(v.MANAGED_ALLOCATION.match(self.name(symbol))),
            "fresh": effect.fresh, "roles": self._roles(function, position, symbol, effect),
        }

    # Arguments ---------------------------------------------------------------------------------------

    def _roles(self, function: FunctionFacts, position: int, symbol: str, effect: Effect) -> list[dict[str, Any]]:
        bodies = self.program.bodies(symbol)
        found = []
        for role, binding in effect.roles:
            if _no_limit(effect, role, binding):
                continue
            row: dict[str, Any] = {"role": role, "argument": self._argument(bodies[0] if bodies else None, symbol, binding)}
            node = self.effects.node(function, position, binding)
            if binding.kind not in {"param", "unknown"}:
                row["through"] = self._through(binding)
            if node is None:
                if binding.kind == "const":
                    row["constant"] = binding.value
                elif role not in {v.SIZE, v.COUNT, v.CAPACITY}:
                    row["object"] = {"kind": "unknown"}
            elif role in {v.SIZE, v.COUNT, v.CAPACITY}:
                value = function.nodes[node]
                if value[0] == "const" and binding.kind == "param":
                    row["constant"] = value[1]
                else:
                    row["value"] = self.text(function, node)[:_SHOWN]
            else:
                row["object"] = self.object(function, node)
                row["value"] = self.text(function, node)[:_SHOWN]
            found.append(row)
        return found

    @staticmethod
    def _argument(body: FunctionFacts | None, symbol: str, binding: Binding) -> int | str | None:
        """The argument's number in the source, ``"this"`` for the object a member is called on."""
        if binding.index < 0:
            return None
        if body is None or v.standard(symbol) is not None or binding.index >= len(body.params):
            return binding.index
        parameter = body.params[binding.index]
        if parameter.position is None:
            return "this" if parameter.name == "this" else None
        return parameter.position

    def _through(self, binding: Binding) -> str:
        if binding.kind == "member" and binding.place:
            return f"member {self.program.label(binding.place)}"
        return {"derived": "computed from the argument", "pointee": "what the argument points to",
                "member": "a member of the argument", "combined": "computed from several arguments"}.get(binding.kind, binding.kind)

    def object(self, function: FunctionFacts, node: int) -> dict[str, Any]:
        """The storage a pointer refers to, as far as this function shows it."""
        offset, indexed, member = 0, False, None
        while True:
            row = function.nodes[node]
            if row[0] == "field":
                if member is None and row[2]:
                    member = self._member(row[2], row[3])
                offset += row[3]
                node = row[1]
            elif row[0] == "index":
                indexed = True
                node = row[1]
            elif row[0] == "bin" and row[1] in {"add", "sub"}:
                indexed = True
                node = row[2]
            else:
                break
        found: dict[str, Any] = {}
        kind = row[0]
        if kind == "local":
            variable = function.locals[row[1]]
            found = {"kind": "local", "name": variable.name, "type": variable.type, "size": variable.size}
        elif kind == "global":
            variable = self.program.globals.get(row[1])
            literal = variable is not None and variable.type == "string literal" or row[1].startswith(".str")
            found = {"kind": "string_literal" if literal else "static",
                     "name": "" if literal else self.program.label(("global", row[1])),
                     "type": variable.type if variable else "", "size": variable.size if variable else None}
        elif kind == "param":
            variable = function.params[row[1]]
            found = {"kind": "parameter", "name": variable.name, "type": variable.type}
        elif kind == "call":
            found = self._result(function, row[1])
        elif kind == "load":
            place = storage(function, row[1])
            found = {"kind": "stored_pointer", "name": self._place(function, place)}
        elif kind == "choice":
            kinds = sorted({function.nodes[value][0] for value, _ in function.choices[row[1]]})
            found = {"kind": "one_of_several", "name": ", ".join(kinds)}
        else:
            found = {"kind": {"null": "null", "const": "constant", "function": "function"}.get(kind, "unknown")}
        if member:
            found["member"] = member
        if offset:
            found["offset"] = offset
        if indexed:
            found["indexed"] = True
        return {key: value for key, value in found.items() if value not in ("", None)}

    def _place(self, function: FunctionFacts, place: Storage) -> str:
        if place[0] == "unknown":
            return ""
        if place[0] == "local":
            return function.locals[place[1]].name
        if place[0] == "param":
            return function.params[place[1]].name
        if place[0] in {"element", "pointee"}:
            inner = self._place(function, place[1])
            return inner and (f"{inner}[]" if place[0] == "element" else f"*{inner}")
        return self.program.label(place)

    def text(self, function: FunctionFacts, node: int, depth: int = 5) -> str:
        """A value close to how the source spells it; ``?`` where the evidence does not say."""
        if depth <= 0:
            return "..."
        row = function.nodes[node]
        kind = row[0]
        if kind == "param":
            return function.params[row[1]].name or f"argument {row[1]}"
        if kind == "const":
            return str(row[1])
        if kind == "null":
            return "null"
        if kind == "local":
            return "&" + (function.locals[row[1]].name or "temporary")
        if kind == "global":
            return "&" + self.program.label(("global", row[1]))
        if kind == "function":
            return self.name(row[1])
        if kind in {"load", "field"}:
            address = node if kind == "field" else row[1]
            inner = function.nodes[address]
            if inner[0] == "field":
                member = self._member(inner[2], inner[3])["name"] or f"offset {inner[3]}"
                start = self.text(function, inner[1], depth - 1)
                spelled = f"{start[1:]}.{member}" if start.startswith("&") else f"{start}->{member}"
                return spelled if kind == "load" else f"&{spelled}"
            spelled = self.text(function, address, depth - 1)
            return spelled[1:] if spelled.startswith("&") else f"*{spelled}"
        if kind == "index":
            start = self.text(function, row[1], depth - 1)
            return f"&{start.removeprefix('&')}[{self.text(function, row[3], depth - 1)}]"
        if kind in {"bin", "cmp"}:
            sign = _SIGNS.get(row[1], row[1])
            return f"({self.text(function, row[2], depth - 1)} {sign} {self.text(function, row[3], depth - 1)})"
        if kind == "call":
            symbols = self.effects.called(function, row[1]).symbols
            return f"{self.name(symbols[0]) if symbols else 'indirect call'}()"
        if kind == "choice":
            shown = [self.text(function, value, depth - 2) for value, _ in function.choices[row[1]]]
            return " or ".join(dict.fromkeys(shown))
        return "?"

    def _member(self, record: str, offset: int) -> dict[str, Any]:
        known = self.program.records.get(record)
        name, type_name = known.members.get(offset, ("", "")) if known else ("", "")
        return {"record": record, "name": name, "type": type_name}

    def _result(self, function: FunctionFacts, position: int) -> dict[str, Any]:
        for symbol in self.effects.called(function, position).symbols:
            for effect in self.effects.of(symbol):
                if effect.operation in {v.ALLOCATE, v.RESIZE}:
                    return {"kind": "new_memory", "name": self.name(symbol),
                            "allocator": effect.allocator or self.owners.get(symbol, "")}
            return {"kind": "call_result", "name": self.name(symbol)}
        return {"kind": "call_result", "name": "indirect call"}

    # Wrappers ----------------------------------------------------------------------------------------

    def wrappers(self) -> list[dict[str, Any]]:
        """Every project function that passes a memory operation on, or returns memory it just obtained."""
        found = []
        for key, effects in self.effects.summaries.items():
            bodies = self.program.functions.get(key)
            if not bodies or bodies[0].origin not in OWN:
                continue
            function = bodies[0]
            for effect in effects.values():
                roles = [{"role": role, "argument": self._argument(function, "", binding), "through": self._through(binding)
                          if binding.kind != "param" else "the argument itself",
                          **({"constant": binding.value} if binding.kind == "const" else {})}
                         for role, binding in effect.roles
                         if binding.kind != "unknown" and not _no_limit(effect, role, binding)]
                underlying = v.unchecked(effect.underlying)
                standard = v.STANDARD.get(underlying)
                found.append({
                    "function": function.name, "symbol": key, "path": function.path, "line": function.line,
                    "origin": function.origin, "operation": effect.operation, "underlying": underlying,
                    "family": standard.family if standard else "", "allocator": self._allocator(effect, [key]),
                    "chain": [function.name, *(self.name(item) for item in effect.chain)], "roles": roles,
                    "passes_through": self.effects.thin(function),
                    "size_from_caller": any(role == v.SIZE and binding.kind in {"param", "derived", "combined"}
                                            for role, binding in effect.roles),
                    "returns_memory": {"return": "return value", "argument": "through an argument"}.get(effect.result, ""),
                    "always_new": effect.fresh, "possible_targets": effect.targets, "bodies": len(bodies), "compiler_made": effect.generated,
                    "chain_cut_short": key in self.effects.truncated, "unit": function.unit,
                    "also_defined_at": [{"path": path, "line": line} for path, line in sorted(
                        {(body.path, body.line) for body in bodies} - {(function.path, function.line)})],
                })
        return sorted(found, key=lambda row: (row["path"], row["line"], row["function"], row["operation"], row["underlying"]))

    # Allocators --------------------------------------------------------------------------------------

    def allocators(self) -> list[dict[str, Any]]:
        found = []
        for allocator in self.analysis.classifier.allocators:
            functions: dict[str, list[dict[str, Any]]] = {
                "allocate": [row for key in allocator.allocate for row in self._places(key, "", allocator.sizes.get(key))]}
            for part in ("release", "release_all", "rewind", "reclaim", "initialise"):
                functions[part] = [row for key, how in sorted(getattr(allocator, part).items())
                                   if part != "release_all" or key not in allocator.through for row in self._places(key, how)]
            functions["calls_release_all"] = [
                {**row, "calls": self.name(through)} for key, through in sorted(allocator.through.items())
                if key in allocator.release_all for row in self._places(key)]
            found.append({
                "id": allocator.id, "kind": allocator.kind, "meaning": v.KINDS[allocator.kind].meaning,
                "status": allocator.status, "owner": allocator.owner, "hands_out": allocator.hands_out,
                "functions": functions, "lifetime_ends": list(allocator.ends()),
                "released_by_standard": list(allocator.standard_release),
                "state": {part: self.program.label(place) for part, place in allocator.state.items() if place},
                "backing": [{"from": source, "name": detail} for source, detail in allocator.backing],
                "reasons": list(dict.fromkeys(allocator.reasons)), "doubts": list(dict.fromkeys(allocator.doubts)),
            })
        return sorted(found, key=lambda row: row["id"])

    def _places(self, key: str, how: str = "", size: int | None = None) -> list[dict[str, Any]]:
        """Every place that defines the function: classes of one name in two programs share their symbols."""
        found: dict[tuple[str, int], dict[str, Any]] = {}
        for body in self.program.bodies(key):
            row: dict[str, Any] = {"function": body.name, "symbol": key, "path": body.path, "line": body.line,
                                   "origin": body.origin, "unit": body.unit}
            if how:
                row["how"] = how
            if size is not None and size < len(body.params):
                row["size_argument"] = body.params[size].position
            found.setdefault((body.path, body.line), row)
        return [found[place] for place in sorted(found)]

    def rejected(self) -> list[dict[str, Any]]:
        """Functions that resemble an allocator, with the reason they are not one."""
        found = []
        for key, (kind, why) in self.analysis.classifier.rejected.items():
            found += [{**row, "resembles": kind, "why_not": why} for row in self._places(key) if row["origin"] in OWN]
        return sorted(found, key=lambda row: (row["path"], row["line"], row["function"]))

    def unresolved(self) -> list[dict[str, Any]]:
        """Calls through a pointer or virtual table whose target this evidence does not show."""
        found: dict[tuple[str, int, int], dict[str, Any]] = {}
        for function, position, reason in self.effects.unresolved:
            if function.origin in OWN:
                call = function.calls[position]
                place = (call.path or function.path, call.line or function.line, call.column)
                found.setdefault(place, {"path": place[0], "line": place[1], "column": place[2],
                                         "function": function.name, "reason": reason})
        return [found[key] for key in sorted(found)]

    def functions(self) -> dict[str, dict[int, list[str]]]:
        """path -> line -> names of the functions compiled from there."""
        found: dict[str, dict[int, list[str]]] = defaultdict(lambda: defaultdict(list))
        for function in self.program:
            if function.origin in OWN and function.name not in found[function.path][function.line]:
                found[function.path][function.line].append(function.name)
        return found


def _no_limit(effect: Effect, role: str, binding: Binding) -> bool:
    """A fortified call whose destination size the compiler did not know carries -1 and checks nothing."""
    return role == v.CAPACITY and binding.kind == "const" and binding.value == -1 and "_chk" in effect.underlying
