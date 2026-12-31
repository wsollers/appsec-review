"""Lemmas about the ``std::map`` functions of one model, made from proofs that were written once.

The C++ library has one ``find`` and one ``erase``, but a model has them once for each type of key and value, with
names of its own. The files ``Maps/Shape*.lean`` have the text of each such function once, with the functions it
calls as parameters, and a proof about it. This module looks for functions of a model with exactly that text and
writes the theorems that put the parts together. Names are not used to recognize anything. They only tell which
functions should have been recognized, so that a missing lemma is reported and not silently absent.

Nothing here has to be trusted: Lean checks that a function has the shape and that the theorem follows.
"""
from __future__ import annotations

import hashlib
import re
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

_HERE = Path(__file__).resolve().parent
_SHAPES = tuple(sorted((_HERE / "AppsecReviewProof" / "Maps").glob("Shape*.lean")))

_DEFINITION = re.compile(r"^(?:@\[[^\]]*\] )?def (?P<name>[\w.']+)(?P<head>.*?):=(?P<body>.*?)(?=^\S|\Z)", re.M | re.S)
_THEOREM = re.compile(r"^theorem (?P<name>\w+)\.ok(?P<head>.*?):=", re.M | re.S)
_TOKEN = re.compile(r"\"[^\"]*\"|Model\.[\w.]+|[A-Za-z_][\w']*|\d[\w#]*|=>|\S")
_LOCAL = re.compile(r"[a-z_][\w']*")
_CALLED = re.compile(r"(Model\.[\w.]+)\.run")
_CPP_NAME = re.compile(r"^/-! Generated from `(?P<name>[^`]+)`", re.M)
#: A member of ``std::map`` or ``std::set`` or of the tree behind them, by its name in the compiled program.
_OF_MAP = re.compile(r"_ZNK?St(?:3map|3set|8_Rb_tree)I")
#: Anything in the C++ library. A getter of another class can have the same text as `end`.
_OF_LIBRARY = re.compile(r"_ZN?K?St")
_FUEL = "fuel"
#: What the rules leave open and matching finds: how keys are read, and the destructors of an entry and of its value.
_OPEN = ("K", "D", "V")
_KEEP = {"Readable": "readable_stays", "Number": "number_stays"}
#: The destructor of an entry that needs none.
_NOTHING = "(fun _ => pure ())"
#: Which functions a proof may ask about, and what they are called in a report.
_ROOTS = {"Find K": "find", "End": "end", "Equal": "==", "Differ": "!=", "Arrow": "->", "Erase D": "erase"}
_WANTED = {"find": "Find K", "erase": "Erase D"}
_DESTRUCTORS = ("EndsText", "EndsTexts", "EndsTextAnd V", "EndsNumberAnd V")


@dataclass(frozen=True, slots=True)
class MapLemma:
    """``statement`` is what stands between the name and ``:=``."""

    name: str
    statement: str
    proof: str
    offered: bool


@dataclass(frozen=True, slots=True)
class FunctionLemmas:
    """The lemmas about one function, in order. Those for a proof about its callers are offered."""

    function: str
    lemmas: tuple[MapLemma, ...]


@dataclass(frozen=True, slots=True)
class Unknown:
    """A function that should have a lemma but has none, and why."""

    function: str
    cpp_name: str
    reason: str


@dataclass(frozen=True, slots=True)
class MapFunctions:
    found: tuple[FunctionLemmas, ...]
    unknown: tuple[Unknown, ...]


#: What opens the names that the statements use.
OPENED = "open CxxProof CxxMaps"


@dataclass(frozen=True, slots=True)
class _Definition:
    """A ``def`` as tokens. ``parameters`` are pairs of a name and a type."""

    parameters: tuple[tuple[str, tuple[str, ...]], ...]
    result: tuple[str, ...]
    body: tuple[str, ...]

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(name for name, _ in self.parameters)


@dataclass(frozen=True, slots=True)
class _Shape:
    """``holes`` are the functions it calls. ``needs`` has the rule for those that need one. ``rule`` is what is proved.

    ``arguments`` are the explicit arguments of the proof in order.
    """

    name: str
    parts: Mapping[str, _Definition]
    holes: tuple[str, ...]
    needs: Mapping[str, tuple[str, str]]
    rule: str
    arguments: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Match:
    """A function of a model with its shape, and the same for what it calls. ``open`` has the values of ``_OPEN``."""

    function: str
    fuel: bool
    shape: _Shape
    calls: Mapping[str, tuple[str, bool]]
    below: Mapping[str, _Match]
    open: Mapping[str, str]

    @property
    def lemma(self) -> str:
        return f"{self.function.rsplit('.', 1)[-1]}_ok"

    def all(self) -> Iterator[_Match]:
        """Each function once, after those it calls."""
        seen = set()

        def walk(row: _Match) -> Iterator[_Match]:
            for other in row.below.values():
                yield from walk(other)
            if row.function not in seen:
                seen.add(row.function)
                yield row

        yield from walk(self)


class _Different(Exception):
    """The function doesn't have the shape. ``depth`` says how far the comparison came."""

    def __init__(self, reason: str, depth: int = 0) -> None:
        super().__init__(reason)
        self.reason, self.depth = reason, depth


def _binders(tokens: Sequence[str]) -> tuple[list[tuple[str, str, tuple[str, ...]]], int]:
    """The parameters at the start as bracket, name and type, and where they end."""
    rows: list[tuple[str, str, tuple[str, ...]]] = []
    at = 0
    while at < len(tokens) and tokens[at] in "({[":
        depth, end = 0, at
        while True:
            depth += (tokens[end] in "({[") - (tokens[end] in ")}]")
            if not depth:
                break
            end += 1
        inside = tokens[at + 1:end]
        colon = inside.index(":") if ":" in inside else len(inside)
        rows += [(tokens[at], name, tuple(inside[colon + 1:])) for name in inside[:colon]]
        at = end + 1
    return rows, at


def _definitions(text: str) -> dict[str, _Definition]:
    found = {}
    for row in _DEFINITION.finditer(text):
        head = _TOKEN.findall(re.sub(r"/-.*?-/", "", row["head"], flags=re.S))
        binders, at = _binders(head)
        found[row["name"]] = _Definition(tuple((name, kind) for _, name, kind in binders), tuple(head[at + 1:]),
                                         tuple(_TOKEN.findall(row["body"])))
    return found


@lru_cache(maxsize=1)
def _shapes() -> Mapping[str, tuple[_Shape, ...]]:
    """The shapes by the rule they prove, without its arguments."""
    found: dict[str, list[_Shape]] = {}
    for path in _SHAPES:
        text = path.read_text(encoding="utf-8")
        definitions = _definitions(text)
        for row in _THEOREM.finditer(text):
            name = row["name"]
            parts = {key.split(".", 1)[1]: value for key, value in definitions.items() if key.startswith(f"{name}.")}
            if "run" not in parts:
                continue
            tokens = _TOKEN.findall(row["head"])
            binders, at = _binders(tokens)
            # `Rule arguments (name.run site …)`
            rule = _joined(tokens[at + 1:_last_group(tokens)])
            needs = {kind[-1]: (label, _joined(kind[:-1])) for bracket, label, kind in binders
                     if bracket == "(" and re.fullmatch(r"h\d+", label)}
            holes = tuple(key for key, kind in parts["run"].parameters if "→" in kind and "M" in kind)
            shape = _Shape(name, parts, holes, needs, rule, tuple(label for bracket, label, _ in binders if bracket == "("))
            found.setdefault(rule.split()[0], []).append(shape)
    return {rule: tuple(rows) for rule, rows in found.items()}


def _joined(tokens: Sequence[str]) -> str:
    return " ".join(tokens).replace("( ", "(").replace(" )", ")")


def _last_group(tokens: Sequence[str]) -> int:
    """Where the last pair of parentheses opens."""
    depth = 0
    for at in range(len(tokens) - 1, -1, -1):
        depth += (tokens[at] == ")") - (tokens[at] == "(")
        if not depth:
            return at
    raise ValueError("a shape's theorem has to end with the function in parentheses")


@dataclass(slots=True)
class _Comparison:
    """Compares the text of a function with a shape. ``calls`` has what stands for each hole."""

    shape: _Shape
    model: Mapping[str, _Definition]
    calls: dict[str, tuple[str, bool]] = field(default_factory=dict)
    passed: int = 0

    def run(self) -> bool:
        """Whether the function has a ``fuel`` that the shape lacks. It only hands it on."""
        extra: dict[str, bool] = {}
        for part, wanted in self.shape.parts.items():
            if part not in self.model:
                raise _Different(f"it has no part `{part}`", self.passed)
            extra[part] = _FUEL in self.model[part].names and _FUEL not in wanted.names
        if missing := sorted(self.model.keys() - self.shape.parts.keys() - {"site", "globals"}):
            raise _Different(f"it has a part `{missing[0]}` more", self.passed)
        for part in self.shape.parts:
            self._part(part, extra)
        return extra["run"]

    def _part(self, part: str, extra: Mapping[str, bool]) -> None:
        wanted, given = self.shape.parts[part], self.model[part]
        skipped = {"site", "_site", *self.shape.holes}
        left = [row for row in wanted.parameters if row[0] not in skipped]
        right = [row for row in given.parameters if not (extra[part] and row[0] == _FUEL)]
        if [kind for _, kind in left] != [kind for _, kind in right] or wanted.result != given.result:
            raise _Different(f"`{part}` has other parameters or another result", self.passed)
        names = dict(zip((name for name, _ in left), (name for name, _ in right), strict=True))
        mine = _bound(wanted.body) | names.keys()
        theirs = _bound(given.body) | set(names.values())
        used = set(names.values())
        a, b, i, j = wanted.body, given.body, 0, 0
        while i < len(a) and j < len(b):
            word, other = a[i], b[j]
            i, j = i + 1, j + 1
            if word in self.shape.holes and word not in names:
                called = _CALLED.fullmatch(other)
                if called is None:
                    raise self._differs(b, j - 1, "a call of another function")
                fuel = j < len(b) and b[j] == _FUEL and not (i < len(a) and a[i] == _FUEL)
                j += fuel
                if self.calls.setdefault(word, (called[1], fuel)) != (called[1], fuel):
                    raise self._differs(b, j - 1, f"`{self.calls[word][0]}`")
            elif word == self.shape.name and i + 1 < len(a) and a[i] == "." and a[i + 1] in self.shape.parts:
                name = a[i + 1]
                if other != name:
                    raise self._differs(b, j - 1, f"`{name}`")
                i += 2
                for own in self.shape.parts[name].names:
                    if own in skipped:
                        if a[i] not in (own, own.lstrip("_"), f"_{own}"):
                            raise ValueError(f"{self.shape.name}.{part} has to pass on {own} to {name}")
                        i += 1
                if extra[name]:
                    if j >= len(b) or b[j] != _FUEL:
                        raise self._differs(b, j - 1, "`fuel`")
                    j += 1
            elif word in mine and other in theirs and _LOCAL.fullmatch(word) and _LOCAL.fullmatch(other):
                if word not in names and other not in used:
                    names[word] = other
                    used.add(other)
                if names.get(word) != other:
                    raise self._differs(b, j - 1, f"`{names.get(word, word)}`")
            elif word != other:
                raise self._differs(b, j - 1, f"`{word}`")
            self.passed += 1
        if i < len(a) or j < len(b):
            raise _Different(f"`{part}` {'ends too early' if i < len(a) else 'goes on after the expected end'}", self.passed)

    def _differs(self, body: Sequence[str], at: int, wanted: str) -> _Different:
        near = " ".join(body[max(0, at - 6):at + 5])
        return _Different(f"`{body[at]}` instead of {wanted} in `… {near} …`", self.passed)


def _bound(body: Sequence[str]) -> set[str]:
    """The names that ``let`` and ``fun`` introduce."""
    names: set[str] = set()
    for at, word in enumerate(body):
        if word in ("let", "fun"):
            for other in body[at + 1:]:
                if other in (":", "=", "←"):
                    break
                if _LOCAL.fullmatch(other):
                    names.add(other)
    return names


class _Model:
    """The functions of one model. ``texts`` are its Lean modules by name."""

    def __init__(self, texts: Mapping[str, str]) -> None:
        self.texts = texts
        self._read: dict[str, dict[str, _Definition]] = {}
        self._known: dict[tuple[str, str], _Match | _Different] = {}

    def match(self, function: str, rule: str) -> _Match:
        """``rule`` may contain names of ``_OPEN``. Raises ``_Different`` with the nearest shape's reason."""
        key = (function, rule)
        if key not in self._known:
            try:
                self._known[key] = self._match(function, rule)
            except _Different as error:
                self._known[key] = error
        found = self._known[key]
        if isinstance(found, _Different):
            raise found
        return found

    def _match(self, function: str, rule: str) -> _Match:
        if function not in self.texts:
            raise _Different("the model has no text for it")
        definitions = self._read.setdefault(function, _definitions(self.texts[function]))
        nearest = _Different("no function of this kind is known", -1)
        for shape in _shapes().get(rule.split()[0], ()):
            try:
                return self._as(shape, function, definitions, rule)
            except _Different as error:
                nearest = max(nearest, error, key=lambda row: row.depth)
        raise nearest

    def _as(self, shape: _Shape, function: str, definitions: Mapping[str, _Definition], rule: str) -> _Match:
        comparison = _Comparison(shape, definitions)
        fuel = comparison.run()
        found: dict[str, str] = {}
        below = {}
        for hole, (_, wanted) in shape.needs.items():
            called = comparison.calls[hole][0]
            try:
                row = self.match(called, wanted)
            except _Different as error:
                raise _Different(f"{called.rsplit('.', 1)[-1]}: {error.reason}", comparison.passed + error.depth) from None
            below[hole] = row
            for name, value in row.open.items():
                if found.setdefault(name, value) != value:
                    raise _Different(f"it uses both `{found[name]}` and `{value}`", comparison.passed)
        found |= self._opened(shape, comparison.calls, rule, comparison.passed)
        return _Match(function, fuel, shape, comparison.calls, below, found)

    @staticmethod
    def _opened(shape: _Shape, calls: Mapping[str, tuple[str, bool]], rule: str, depth: int) -> dict[str, str]:
        """What the shape's own rule says about the names of ``_OPEN`` in ``rule``."""
        wanted, proved = rule.split(" ", 1), shape.rule.split(" ", 1)
        if wanted == proved:
            return {}
        if wanted[1:] and wanted[1] in _OPEN:
            value = proved[1]
            return {wanted[1]: _call(*calls[value]) if value in calls else value}
        raise _Different(f"it is `{shape.rule}` and not `{rule}`", depth)


def _call(function: str, fuel: bool) -> str:
    return f"({function}.run {_FUEL})" if fuel else f"{function}.run"


def _filled(rule: str, values: Mapping[str, str]) -> str:
    return " ".join(values.get(word, word) for word in rule.split())


def _lemma(row: _Match, values: Mapping[str, str]) -> MapLemma:
    """The rule about one function, put together from its shape's proof and the rules about what it calls."""
    proof = [f"Shape.{row.shape.name}.ok"]
    by_label = {label: hole for hole, (label, _) in row.shape.needs.items()}
    for name in row.shape.arguments:
        if name == "site":
            proof.append(f"{row.function}.site")
        elif name == "keep":
            proof.append(f"Shape.{_KEEP[values['K'].strip('( ').split()[0]]}")
        elif name in by_label:
            other = row.below[by_label[name]]
            proof.append(f"({other.lemma} {_FUEL})" if other.fuel else other.lemma)
        else:
            proof.append(_call(*row.calls[name]))
    rule = _filled(row.shape.rule, values)
    if row.shape.rule.split()[-1] in row.calls:
        rule = f"{row.shape.rule.split()[0]} {_call(*row.calls[row.shape.rule.split()[-1]])}"
    return MapLemma(row.lemma, f"{'(fuel : Nat) ' if row.fuel else ''}: Shape.{rule} {_call(row.function, row.fuel)}",
                    f"  {' '.join(proof)}", False)


def _function_lemmas(model: _Model, row: _Match) -> FunctionLemmas:
    lemmas = [_lemma(other, {**row.open, **other.open}) for other in row.all()]
    if ends := row.open.get("D"):
        if ends == _NOTHING:
            lemmas.append(_ends("EndsNothing", ends, "Shape.nothing_ends"))
        for rule in _DESTRUCTORS if ends != _NOTHING else ():
            try:
                entry = model.match(_CALLED.findall(ends)[0], rule)
            except _Different:
                continue
            lemmas += [_lemma(other, other.open) for other in entry.all()]
            lemmas.append(_ends(rule, ends, f"{entry.lemma} {_FUEL}" if entry.fuel else entry.lemma, entry.open.get("V", "")))
            break
    return FunctionLemmas(row.function, (*lemmas, _offered(row)))


def _ends(rule: str, ends: str, proof: str, value: str = "") -> MapLemma:
    """What it takes that ``ends`` destroys an entry. Whoever uses ``erase`` has to know that."""
    fuel = "{fuel : Nat} " if _FUEL in _TOKEN.findall(ends) else ""
    head = f"{fuel}{{m : Mem}} {{b : Nat}}"
    text = "(t : StringAt m (.dyn b) 32 q N text)"
    statement, given = {
        "EndsNothing": (f"{head} : EndsAt {ends} m b 32 []", ""),
        "EndsText": (f"{head} {{q : Ptr}} {{N : BitVec 64}} {{text : List Nat}} {text} :\n    EndsAt {ends} m b 32 (text.map .dyn)", " t"),
        "EndsTexts": (f"""\
{head} {{q q' : Ptr}} {{N N' : BitVec 64}} {{text text' : List Nat}}
    {text} (v : StringAt m (.dyn b) 64 q' N' text') (far : ∀ e ∈ text', e ∉ text) :
    EndsAt {ends} m b 32 ((text ++ text').map .dyn)""", " t v far"),
        "EndsTextAnd V": (f"""\
{head} {{q : Ptr}} {{N : BitVec 64}} {{text : List Nat}} {{own : List BlockId}}
    {text} (v : EndsAt {value} m b 64 own)
    (far : ∀ e ∈ own, (∀ a ∈ text, e ≠ .dyn a) ∧ e ≠ .dyn b) : EndsAt {ends} m b 32 (text.map .dyn ++ own)""", " t v far"),
        "EndsNumberAnd V": (f"""\
{head} {{n : Nat}} {{own : List BlockId}} (hb : Blk m (.dyn b) .new 16 n) (hn : 40 ≤ n)
    (v : EndsAt {value} m b 40 own) : EndsAt {ends} m b 32 own""", " hb hn v"),
    }[rule]
    return MapLemma("ends", statement, f"  {proof}{given}", True)


def _offered(row: _Match) -> MapLemma:
    """The rule about the function itself, written out for whoever uses it."""
    kind = row.shape.rule.split()[0]
    rule = f"({row.lemma} {_FUEL})" if row.fuel else row.lemma
    call = f"{row.function}.run{f' {_FUEL}' if row.fuel else ''}"
    fuel = f"{_FUEL} " if row.fuel or kind == "Find" else ""
    tree = "(h : nodes m size (.loc c i) = some ns)"
    head = f"{{m : Mem}} {{E : Ends}} {{{fuel}size : Nat}} {{c : BlockId}} {{i : Int}}"
    if kind == "Find":
        key = row.open["K"].strip("()")
        return MapLemma("find", f"""\
{head} {{d : BlockId}} {{j : Int}} {{ns : List Nat}} {{Q : Ptr → Mem → Prop}}
    {tree} (keys : ∀ b ∈ ns, {key} m (.dyn b) 32)
    (key : {key} m d j) (hf : ns.length < fuel)
    (q : ∀ o m', (∀ b, o = some b → b ∈ ns) → Quiet m m' → Q (startOr (.loc c (i + 8)) o) m') :
    wp ({call} fuel (.loc c i) (.loc d j)) Q E m""", f"""\
  wp_imp ({rule} h keys key hf) fun _ m' ⟨⟨o, e, ho⟩, s⟩ => by subst e; exact q o m' ho s""", True)
    if kind == "End":
        return MapLemma("map_end", f"""\
{head} {{ns : List Nat}} {{Q : Ptr → Mem → Prop}}
    {tree} (q : ∀ m', Quiet m m' → Q (.loc c (i + 8)) m') :
    wp ({call} (.loc c i)) Q E m""", f"""\
  wp_imp ({rule} h) fun _ m' ⟨e, s⟩ => by subst e; exact q m' s""", True)
    if kind in ("Equal", "Differ"):
        value = "decide (o = o')" if kind == "Equal" else "!decide (o = o')"
        return MapLemma("equal" if kind == "Equal" else "differ", f"""\
{head} {{r r' : BlockId}} {{ns : List Nat}} {{o o' : Option Nat}} {{Q : Bool → Mem → Prop}}
    {tree} (ho : ∀ b, o = some b → b ∈ ns) (ho' : ∀ b, o' = some b → b ∈ ns)
    (hr : Blk m r .stack 8 8) (hr' : Blk m r' .stack 8 8) (v : Has m r 0 (ptrBytes (startOr (.loc c (i + 8)) o)))
    (v' : Has m r' 0 (ptrBytes (startOr (.loc c (i + 8)) o'))) (q : Q ({value}) m) :
    wp ({call} (.loc r 0) (.loc r' 0)) Q E m""", f"""\
  wp_imp ({rule} h ho ho' hr hr' v v') fun _ _ ⟨e, e'⟩ => by subst e; subst e'; exact q""", True)
    if kind == "Arrow":
        return MapLemma("entry", f"""\
{head} {{r : BlockId}} {{b : Nat}} {{ns : List Nat}} {{Q : Ptr → Mem → Prop}}
    {tree} (hb : b ∈ ns) (hr : Blk m r .stack 8 8) (v : Has m r 0 (ptrBytes (start b)))
    (q : ∀ m', Quiet m m' → Q (.loc (.dyn b) 32) m') :
    wp ({call} (.loc r 0)) Q E m""", f"""\
  wp_imp ({rule} hr v (node_block h hb) (Shape.node_wide size)) fun _ m' ⟨e, s⟩ => by subst e; exact q m' s""", True)
    return MapLemma("erase", f"""\
{head} {{b : Nat}} {{l1 l2 : List Nat}} {{own : List BlockId}} {{Q : Ptr → Mem → Prop}}
    (h : nodes m size (.loc c i) = some (l1 ++ b :: l2)) (ends : EndsAt {row.open["D"]} m b 32 own)
    (ho : ∀ e ∈ own, rank e < m.dyn.size ∧ c ≠ e ∧ ∀ a ∈ l1 ++ b :: l2, e ≠ .dyn a)
    (q : ∀ m', nodes m' size (.loc c i) = some (l1 ++ l2) → Same (Kept c i (l1 ++ b :: l2) b own) m m' →
      Q (startOr (.loc c (i + 8)) l2.head?) m') :
    wp ({call} (.loc c i) (start b)) Q E m""", f"""\
  wp_imp ({rule} h ho ends) fun _ m' ⟨e, t, s⟩ => by subst e; exact q m' t s""", True)


def map_functions(texts: Mapping[str, str], start: Iterable[str] | None = None) -> MapFunctions:
    """The lemmas for a model. ``texts`` are its modules by name, ``start`` the ones that a proof is about.

    A function only used by others that have a lemma gets none of its own.
    """
    model = _Model(texts)
    calls = {name: tuple(dict.fromkeys(_CALLED.findall(text))) for name, text in texts.items()}
    order: list[str] = []
    pending = list(calls if start is None else start)[::-1]
    seen: set[str] = set()
    while pending:
        name = pending.pop()
        if name not in seen and name in calls:
            seen.add(name)
            order.append(name)
            pending += reversed(calls[name])
    matches: dict[str, _Match] = {}
    for name in order:
        if (cpp := _CPP_NAME.search(texts[name])) and not _OF_LIBRARY.match(cpp["name"]):
            continue
        for rule in _ROOTS:
            try:
                matches[name] = model.match(name, rule)
                break
            except _Different:
                continue
    covered = {other.function for row in matches.values() for other in row.all()}
    inside = {other for name in covered for other in calls[name]}
    used = {other for name in order if name not in covered for other in calls[name]} | (set(order) - inside)
    found = tuple(_function_lemmas(model, matches[name]) for name in order if name in used and name in matches)
    wanted = {}
    for name in order:
        if name in used - matches.keys() and (cpp := _CPP_NAME.search(texts[name])) and _OF_MAP.match(cpp["name"]):
            if rule := _WANTED.get(name.rsplit(".", 1)[-1].rsplit("_", 1)[0]):
                wanted[name] = Unknown(name, cpp["name"], _reason(model, name, rule))
    parts = {other for name in wanted for other in calls[name]}
    return MapFunctions(found, tuple(row for name, row in wanted.items() if name not in parts))

def _reason(model: _Model, function: str, rule: str) -> str:
    try:
        model.match(function, rule)
    except _Different as error:
        return error.reason
    return "it was recognized as something else"


def shapes_digest() -> str:
    """Changes with this program. The files with the shapes are part of ``map_lemmas_digest``."""
    return hashlib.sha256(Path(__file__).read_bytes()).hexdigest()


__all__ = ["OPENED", "FunctionLemmas", "MapFunctions", "MapLemma", "Unknown", "map_functions", "shapes_digest"]
