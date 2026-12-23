"""Read, compare and rewrite the constants of a compiled Lean environment.

``leanexport`` writes a compiled environment as one JSON record per line. A file made while proof
code could run is only a claim about that environment, so nothing here trusts one: it is read into
plain values, compared with a trusted export by equality, and written out again from those values.
The kernels see only the rewritten file. What the host compared is therefore what they check,
however the original was spelled.

Binder names, binder styles and the ``nondep`` mark of ``let`` are dropped on reading. They carry no
meaning, and the exporter's choice of them depends on the order it visits terms.
"""
from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Iterator, Mapping
import json
import re
from typing import Any

FORMAT_VERSION = "3.1.0"
#: Longest name accepted, in parts. Keeps a chain of names from growing quadratically.
MAX_NAME_PARTS = 64

#: Parts of a Lean name. ``_private.M.0.x`` has the number 0 as a part.
Name = tuple[str | int, ...]
#: A term or universe level: its kind, then its parts. A nested term is its number in the table.
Node = tuple[Any, ...]
Declaration = tuple[str, Mapping[str, Any]]


class ExportError(ValueError):
    """The file is not an environment this reader understands."""


def name_of(text: str) -> Name:
    """A plain dotted name, as the determination contracts allow them."""
    return tuple(text.split("."))


def show(name: Name) -> str:
    """The name for messages, with unusual parts quoted so that they cannot pass for ordinary ones."""
    return ".".join(part if isinstance(part, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_']*", part)
                    else str(part) if isinstance(part, int) else ascii(part) for part in name) or "(anonymous)"


# Every field of every record, and how its value is read. A record with other fields is refused.
_TERMS = {
    "bvar": "count", "sort": "level", "const": {"name": "name", "us": "levels"},
    "app": {"fn": "term", "arg": "term"},
    "lam": {"name": "ignored", "type": "term", "body": "term", "binderInfo": "ignored"},
    "forallE": {"name": "ignored", "type": "term", "body": "term", "binderInfo": "ignored"},
    "letE": {"name": "ignored", "type": "term", "value": "term", "body": "term", "nondep": "ignored"},
    "proj": {"typeName": "name", "idx": "count", "struct": "term"}, "natVal": "digits", "strVal": "text",
}
_LEVELS = {"succ": "level", "max": "two levels", "imax": "two levels", "param": "name"}
_NAMES = {"str": {"pre": "name", "str": "text"}, "num": {"pre": "name", "i": "count"}}
_IGNORED = {"lam": {"name": 0, "binderInfo": "default"}, "forallE": {"name": 0, "binderInfo": "default"},
            "letE": {"name": 0, "nondep": False}}

_CONSTANT = {"name": "name", "levelParams": "names", "type": "term"}
_SAFE = {"isUnsafe": "false"}
_DECLARATIONS = {
    "axiom": _CONSTANT | _SAFE,
    "def": _CONSTANT | {"value": "term", "hints": "hints", "safety": "safe", "all": "names"},
    "opaque": _CONSTANT | _SAFE | {"value": "term", "all": "names"},
    "thm": _CONSTANT | {"value": "term", "all": "names"},
    "quot": _CONSTANT | {"kind": "text"},
}
_INDUCTIVE = {
    "types": _CONSTANT | _SAFE | {"numParams": "count", "numIndices": "count", "all": "names",
                                  "ctors": "names", "numNested": "count", "isRec": "flag", "isReflexive": "flag"},
    "ctors": _CONSTANT | _SAFE | {"induct": "name", "cidx": "count", "numParams": "count", "numFields": "count"},
    "recs": _CONSTANT | _SAFE | {"all": "names", "numParams": "count", "numIndices": "count", "numMotives": "count",
                                 "numMinors": "count", "rules": "rules", "k": "flag"},
}
_RULE = {"ctor": "name", "nfields": "count", "rhs": "term"}

_QUOT: dict[str, Name] = {"type": ("Quot",), "ctor": ("Quot", "mk"), "lift": ("Quot", "lift"),
                          "ind": ("Quot", "ind")}
#: Constants the kernel reaches for when it meets a literal, though no term mentions them.
_LITERALS: dict[str, tuple[Name, ...]] = {
    "natVal": (("Nat",),), "strVal": (("String", "ofList"), ("Char", "ofNat"))}


class Terms:
    """Terms and levels numbered by structure, so two are equal exactly when their numbers are.

    A term is numbered after its parts, and 0 is universe level zero. Exports to be compared must
    share one table.
    """

    def __init__(self) -> None:
        self.nodes: list[Node] = [("zero",)]
        self._numbers: dict[Node, int] = {("zero",): 0}

    def number(self, node: Node) -> int:
        found = self._numbers.get(node)
        if found is None:
            found = self._numbers[node] = len(self.nodes)
            self.nodes.append(node)
        return found


class Environment:
    """The declarations of one export, in file order."""

    def __init__(self, terms: Terms) -> None:
        self.terms = terms
        self.declarations: list[Declaration] = []
        self._owner: dict[Name, int] = {}

    def find(self, name: Name) -> Declaration | None:
        at = self._owner.get(name)
        return None if at is None else self.declarations[at]

    def declare(self, declaration: Declaration) -> None:
        kind, body = declaration
        if kind == "quot" and _QUOT.get(body["kind"]) != body["name"]:
            raise ExportError(f"{show(body['name'])} is not the quotient constant it claims to be")
        if kind == "inductive":
            _check_block(body)
        for name in declared(declaration):
            if name in self._owner:
                raise ExportError(f"{show(name)} is declared twice")
            self._owner[name] = len(self.declarations)
        self.declarations.append(declaration)

    def closure(self, roots: Iterable[Name], opaque: Collection[Name] = ()) -> tuple[list[Declaration], list[int]]:
        """Everything the roots rest on: declarations in file order, and the terms they use.

        What a constant in ``opaque`` rests on is left out, unless something else rests on it too.
        """
        wanted, pending, seen = set[int](), list(roots), set[int]()
        while pending:
            name = pending.pop()
            at = self._owner.get(name)
            if at is None:
                raise ExportError(f"{show(name)} is used but not declared")
            if at in wanted:
                continue
            wanted.add(at)
            if name in opaque:
                continue
            kind, body = self.declarations[at]
            if kind == "quot":
                pending += [("Eq",), *_QUOT.values()]
            stack = [term for row in _rows(kind, body) for term in _terms(row)]
            while stack:
                number = stack.pop()
                if number in seen:
                    continue
                seen.add(number)
                node = self.terms.nodes[number]
                stack += _parts(node)
                pending += [node[1]] if node[0] in ("const", "proj") else _LITERALS.get(node[0], ())
        return [self.declarations[at] for at in sorted(wanted)], sorted(seen)

    def write(self, roots: Iterable[Name]) -> bytes:
        """An export holding exactly the closure of the roots."""
        declarations, terms = self.closure(roots)
        writer = _Writer()
        for number in terms:
            if number:
                writer.node(number, self.terms.nodes[number])
        for kind, body in declarations:
            writer.lines.append({kind: {part: [writer.fields(form, row) for row in body[part]]
                                        for part, form in _INDUCTIVE.items()} if kind == "inductive"
                                 else writer.fields(_DECLARATIONS[kind], body)})
        return b"".join(json.dumps(line, ensure_ascii=False, separators=(",", ":")).encode() + b"\n"
                        for line in writer.lines)


def declared(declaration: Declaration) -> list[Name]:
    kind, body = declaration
    return [row["name"] for row in _rows(kind, body)]


def _rows(kind: str, body: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return [row for part in _INDUCTIVE for row in body[part]] if kind == "inductive" else [body]


def _terms(row: Mapping[str, Any]) -> Iterator[int]:
    yield row["type"]
    if "value" in row:
        yield row["value"]
    for rule in row.get("rules", ()):
        yield rule["rhs"]


def _parts(node: Node) -> tuple[int, ...]:
    """The numbers of the terms and levels directly inside a node."""
    kind, *parts = node
    if kind in ("param", "bvar", "natVal", "strVal", "zero"):
        return ()
    if kind == "const":
        return parts[1]
    return (parts[2],) if kind == "proj" else tuple(parts)


def _check_block(body: Mapping[str, Any]) -> None:
    """A replay skips a type its block does not list, so every row must agree on the whole block."""
    names = tuple(row["name"] for row in body["types"])
    if not names or any(row["all"] != names for row in (*body["types"], *body["recs"])):
        raise ExportError("an inductive block does not list its own types")
    built = [(row["name"], ctor) for row in body["types"] for ctor in row["ctors"]]
    if built != [(row["induct"], row["name"]) for row in body["ctors"]]:
        raise ExportError(f"the constructors of {show(names[0])} do not match their types")


class _Reader:
    def __init__(self, terms: Terms) -> None:
        self.names: list[Name] = [()]
        self.table = terms
        self.levels: list[int] = [0]
        self.terms: list[int] = []

    def fields(self, form: Mapping[str, str], raw: Any) -> dict[str, Any]:
        if not isinstance(raw, dict) or raw.keys() != form.keys():
            raise ExportError(f"expected exactly the fields {sorted(form)}")
        return {key: self.value(how, raw[key]) for key, how in form.items() if how != "ignored"}

    def value(self, how: str, raw: Any) -> Any:
        read: Callable[[Any], Any] = getattr(self, "_" + how.replace(" ", "_"))
        return read(raw)

    def node(self, forms: Mapping[str, Any], kind: str, raw: Any) -> Node:
        form = forms[kind]
        if isinstance(form, str):
            value = self.value(form, raw)
            return (kind, *value) if form == "two levels" else (kind, value)
        return (kind, *self.fields(form, raw).values())

    @staticmethod
    def _at(table: list[Any], raw: Any) -> Any:
        if type(raw) is not int or not 0 <= raw < len(table):
            raise ExportError("a record refers to one that does not precede it")
        return table[raw]

    def _name(self, raw: Any) -> Name:
        return self._at(self.names, raw)

    def _level(self, raw: Any) -> int:
        return self._at(self.levels, raw)

    def _term(self, raw: Any) -> int:
        return self._at(self.terms, raw)

    def _list(self, read: Callable[[Any], Any], raw: Any) -> tuple[Any, ...]:
        if not isinstance(raw, list):
            raise ExportError("expected a list")
        return tuple(read(item) for item in raw)

    def _names(self, raw: Any) -> tuple[Name, ...]:
        return self._list(self._name, raw)

    def _levels(self, raw: Any) -> tuple[int, ...]:
        return self._list(self._level, raw)

    def _rules(self, raw: Any) -> tuple[dict[str, Any], ...]:
        return self._list(lambda row: self.fields(_RULE, row), raw)

    def _two_levels(self, raw: Any) -> tuple[int, ...]:
        levels = self._levels(raw)
        if len(levels) != 2:
            raise ExportError("expected two levels")
        return levels

    @staticmethod
    def _count(raw: Any) -> int:
        if type(raw) is not int or raw < 0:
            raise ExportError("expected a natural number")
        return raw

    @staticmethod
    def _digits(raw: Any) -> str:
        if not isinstance(raw, str) or not re.fullmatch(r"0|[1-9][0-9]*", raw, re.ASCII):
            raise ExportError("expected decimal digits")
        return raw

    @staticmethod
    def _text(raw: Any) -> str:
        if not isinstance(raw, str):
            raise ExportError("expected text")
        raw.encode()  # A lone surrogate is not text; UnicodeEncodeError is a ValueError.
        return raw

    @staticmethod
    def _flag(raw: Any) -> bool:
        if type(raw) is not bool:
            raise ExportError("expected true or false")
        return raw

    @staticmethod
    def _false(raw: Any) -> bool:
        if raw is not False:
            raise ExportError("the environment has an unsafe constant, which a replay would skip")
        return raw

    @staticmethod
    def _safe(raw: Any) -> str:
        if raw != "safe":
            raise ExportError("the environment has an unsafe or partial constant, which a replay would skip")
        return raw

    def _hints(self, raw: Any) -> str | int:
        if raw in ("opaque", "abbrev"):
            return raw
        if not isinstance(raw, dict) or raw.keys() != {"regular"}:
            raise ExportError("unknown reducibility hint")
        return self._count(raw["regular"])

    def line(self, record: Any, environment: Environment) -> None:
        if not isinstance(record, dict):
            raise ExportError("expected a record")
        for key, forms, table in (("in", _NAMES, self.names), ("il", _LEVELS, self.levels),
                                  ("ie", _TERMS, self.terms)):
            if key not in record:
                continue
            kinds = record.keys() - {key}
            if len(kinds) != 1 or not kinds <= forms.keys():
                raise ExportError(f"unknown record {sorted(map(ascii, record))}")
            if type(record[key]) is not int or record[key] != len(table):
                raise ExportError("records are not numbered in order")
            kind = kinds.pop()
            node = self.node(forms, kind, record[kind])
            if key != "in":
                table.append(self.table.number(node))
            elif len(node[1]) >= MAX_NAME_PARTS:
                raise ExportError("a name has too many parts")
            else:
                table.append((*node[1], node[2]))
            return
        if len(record) != 1:
            raise ExportError(f"unknown record {sorted(map(ascii, record))}")
        (kind, raw), = record.items()
        if kind == "inductive":
            if not isinstance(raw, dict) or raw.keys() != _INDUCTIVE.keys():
                raise ExportError("expected an inductive block")
            environment.declare((kind, {part: self._list(lambda row, form=form: self.fields(form, row), raw[part])
                                        for part, form in _INDUCTIVE.items()}))
        elif kind in _DECLARATIONS:
            environment.declare((kind, self.fields(_DECLARATIONS[kind], raw)))
        else:
            raise ExportError(f"unknown record {ascii(kind)}")


class _Writer:
    """Numbers names, levels and terms in the order the format wants them."""

    def __init__(self) -> None:
        self.lines: list[Any] = [{"meta": {
            "exporter": {"name": "appsec-review", "version": "1"}, "format": {"version": FORMAT_VERSION},
            "lean": {"githash": "", "version": ""}}}]
        self.names: dict[Name, int] = {(): 0}
        self.levels: dict[int, int] = {0: 0}
        self.terms: dict[int, int] = {}

    def name(self, name: Name) -> int:
        for size in range(1, len(name) + 1):
            part = name[:size]
            if part not in self.names:
                last = part[-1]
                self.names[part] = len(self.names)
                pre = self.names[part[:-1]]
                body = {"str": {"pre": pre, "str": last}} if isinstance(last, str) else {
                    "num": {"pre": pre, "i": last}}
                self.lines.append({"in": self.names[part], **body})
        return self.names[name]

    def value(self, how: str, value: Any) -> Any:
        if how == "name":
            return self.name(value)
        if how == "names":
            return [self.name(item) for item in value]
        if how == "level":
            return self.levels[value]
        if how in ("levels", "two levels"):
            return [self.levels[item] for item in value]
        if how == "term":
            return self.terms[value]
        if how == "rules":
            return [self.fields(_RULE, row) for row in value]
        if how == "hints" and isinstance(value, int):
            return {"regular": value}
        return value

    def fields(self, form: Mapping[str, str], row: Mapping[str, Any]) -> dict[str, Any]:
        return {key: self.value(how, row[key]) for key, how in form.items()}

    def node(self, number: int, node: Node) -> None:
        kind, *parts = node
        key, forms, table = (("il", _LEVELS, self.levels) if kind in _LEVELS else ("ie", _TERMS, self.terms))
        form = forms[kind]
        if form == "two levels":
            body = self.value(form, parts)
        elif isinstance(form, str):
            body = self.value(form, parts[0])
        else:
            kept = [(name, how) for name, how in form.items() if how != "ignored"]
            body = {name: self.value(how, part) for (name, how), part in zip(kept, parts, strict=True)}
            body |= _IGNORED.get(kind, {})
        table[number] = len(table)
        self.lines.append({key: table[number], kind: body})


def read_export(data: bytes, terms: Terms) -> Environment:
    """Read a whole export. Anything unexpected raises ``ExportError``."""
    environment, reader = Environment(terms), _Reader(terms)
    lines = data.split(b"\n")
    if lines.pop() != b"":
        raise ExportError("the export stops in the middle of a line")
    try:
        meta = json.loads(lines[0]) if lines else None
        if not isinstance(meta, dict) or meta.keys() != {"meta"} or \
                meta["meta"]["format"]["version"] != FORMAT_VERSION:
            raise ExportError(f"the export is not in format {FORMAT_VERSION}")
        for at, line in enumerate(lines[1:], 2):
            try:
                reader.line(json.loads(line), environment)
            except (ValueError, RecursionError) as error:
                raise ExportError(f"line {at}: {error}") from error
    except (ValueError, TypeError, KeyError, RecursionError) as error:
        raise error if isinstance(error, ExportError) else ExportError(str(error)) from error
    return environment
