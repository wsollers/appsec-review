"""The words with which a contract speaks about the objects of a described library.

The descriptions of a library name its types and the questions that can be asked of its objects
(``libraries.py``). The expressions of ``expressions.py`` can then also say this, for an object type
``json``, a value type ``place`` and the questions ``count(json)`` and ``position(json, place)``:

``json(p)``               a valid object of that type is at p
``json(p, n)``            n of them are there in a row
``count(p)``              the answer to a question. It has none if the object in it is not valid.
``position(p, at(q))``    the value of a value type is the one stored at q, or ``result``, or an argument
``inside(json(p), json(q))``   the second object is valid and lies in private memory of the first, together
                          with everything it owns
``apart(json(p), json(q))``    neither has a byte or private memory in common with the other. One side can
                          also be a range ``q, n``, ``text(q)`` or ``c_text(q)``.
``apart(owned(json(p)), X)``   what the object at p owns is apart from X. The object itself need not be, so this
                          can be said of an object that lies in X.
``distinct(json(p, n))``  so do any two of the n objects
``disjoint(X, Y, …)``     no two of these have a byte or private memory in common. Each is what a side of ``apart`` can be,
                          but a range is in brackets: ``(q, n)``. ``each(i, n, X)``, ``each(i, n, X if C)`` and the same with
                          ``every(i, 64, …)`` stand for one X for each i, and can be in each other. This takes the place
                          of an ``apart`` for each two of them.
``text(p)``, ``c_text(p)``  the text in the ``std::string``, or the C string, at p. ``has_text(p)`` and
                          ``has_c_text(p)`` say that there is one.
``string(p)``             a valid ``std::string`` is at p, with its text. It can stand wherever ``json(p)`` can, so a
                          function of the library can make, change or end one.
``map(p, 64)``            a valid ``std::map`` or ``std::set`` is at p, and each entry has 64 bytes. It owns the
                          blocks its entries are in, but not what the entries own. It can stand wherever
                          ``json(p)`` can. The number is no count: there is no word for several maps in a row.
``entry(p, 64, i)``       the address of entry i of that map, counted from 0 in the order of the map. The number of
                          entries is ``u64(p + 40)``, so ``each(i, u64(p + 40), C)`` is about every entry.
``size(json)``            how many bytes an object of the type has in the analysed build
``each(i, count(p), C)``  C holds for each whole number i from 0 to one less than the count

``text``, ``c_text``, ``string``, ``map``, ``entry``, ``apart``, ``owned``, ``distinct``, ``disjoint``, ``size`` and
``each`` also work in a contract that uses no library. Lean can compute all of them.

What is in a library's private memory, and what makes an object valid, stays unknown. In Lean both are a
value of the type ``Meaning`` in the library's own module (``library_module.py``), and a statement is about
each such value. All that is known about it is ``Lawful``, and what the descriptions of the functions say.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
import re

from .expressions import BEFORE, FACTS, IS_SET, KEYWORDS, ExpressionError, Fact, Parser, Scope, Sort, Term, implies, lean, negated, say, show, value_types
from .libraries import LibraryQuestion, LibraryTerms, LibraryType, LibraryUse, TypeSize
from .vocabulary import AnswerKind, TypeForm

C, N, P, M = Sort.CONDITION, Sort.NUMBER, Sort.POINTER, Sort.MEMORY
_OBJECTS, _MAPS = "CxxObjects", "CxxMaps"
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_TAKEN = frozenset({*FACTS, *KEYWORDS, IS_SET, "every", "total", "chained", "linked", "if", "format", "scan"})
_OWN = ("at", "inside", "apart", "owned", "distinct", "disjoint", "text", "c_text", "has_text", "has_c_text", "string", "map",
        "entry", "size", "each")
# The types of objects that every library has. The compiled code of the target lays them out in this way.
_STRING, _MAP = TypeSize("string", 32, 8), TypeSize("map", 48, 8)
_SHARED = {row.type: row for row in (_STRING, _MAP)}
# The bytes a value has when the compiled code passes it in registers.
_REGISTER = {"Ptr": (8, "CxxModel.ptrBytes {0}"),
             **{f"BitVec {8 * size}": (size, f"CxxModel.leBytes {size} {{0}}") for size in (1, 2, 4, 8)}}
_MEANS = {
    "inside": "the second object is valid and lies in private memory of the first, which must be valid too. What the "
              "second one owns belongs to the first as well.",
    "apart": "no byte is in both, and neither touches or shares private memory of the other.",
    "owned": "Of an object in owned(...), only its private memory counts, and not the bytes of the object itself.",
    "distinct": "no two of the objects have a byte or private memory in common.",
    "disjoint": "no two of the pieces of memory in it have a byte or private memory in common. each(i, n, X) and every(i, n, X) "
                "stand for one piece for each whole number i from 0 to n - 1, or only for those for which C holds in 'X if C', "
                "and string(p, n) for n pieces. A piece at null is empty, whatever its size is and also if its size has no "
                "value. If something else that says where a piece is is not there, the whole condition is false; C is read "
                "first, and the piece only if C holds. Whether the objects are valid is not part of it: one that is not "
                "valid owns nothing here.",
    "text": "p points to a std::string. The text is the number of characters it counts, from where it says they are. It "
            "has no value if one of them is missing or was never set.",
    "c_text": "p points to a zero-terminated string. The text is what comes before the first zero byte.",
    "has_text": "text(p) has a value.",
    "string": "a std::string as libstdc++ lays it out in 32 bytes. Its text is inside the object if it has at most 15 "
              "characters, or in a block of its own from operator new with exactly capacity + 1 bytes, which the string "
              "owns. All characters are set, and a zero byte follows them.",
    "has_c_text": "c_text(p) has a value.",
    "map": "a std::map or std::set as libstdc++ lays it out in 48 bytes. Each entry is in a live block of its own from "
           "operator new with exactly 32 bytes for the links and then the entry, rounded up to 8. The links of all nodes and "
           "of the header fit together as a red-black tree, and the map counts as many entries as there are. It owns "
           "these blocks. What the entries hold, and whether the keys are in order, is not part of it.",
    "entry": "the address of entry i of the map at p, counted from 0 in the order of the map. It has no value if the map is "
             "not valid or has no such entry.",
    "each": "C holds for each whole number i from 0 to n - 1. If C reads something that is not there for one of them, the "
            "whole condition is false. It holds if n is 0.",
    "at": "the bytes that a value of the library's type has at p. It has no value unless all of them are set.",
}


@dataclass(frozen=True, slots=True)
class Thing:
    """Memory that a call uses: one or several objects of the library, a text, or a range of bytes."""

    kind: str
    args: tuple[Term, ...]
    entry: int = 0  # the bytes of an entry, for a map
    private: bool = False  # only what the objects own, without their own bytes

    @classmethod
    def of(cls, fact: Term) -> Thing:
        """What a fact such as ``json(p)`` is about."""
        return cls(fact.name, fact.args, fact.value)

    @property
    def several(self) -> bool:
        return self.kind not in ("", "text", "c_text") and len(self.args) == 2


@dataclass(frozen=True, slots=True)
class LibraryWords:
    """The words of one library, with the sizes its types have in the analysed build.

    ``variable`` is the Lean name of the unknown meaning, and ``module`` the Lean module that defines its type.
    ``beside`` has other libraries whose words can be used along with these.
    """

    library_id: str
    terms: LibraryTerms
    sizes: Mapping[str, TypeSize]
    variable: str
    module: str
    beside: tuple[LibraryWords, ...] = ()

    @classmethod
    def of(cls, use: LibraryUse, variable: str, module: str) -> LibraryWords:
        """Raises ``ExpressionError`` if a word is unclear or a size is missing."""
        if use.terms is None:
            raise ExpressionError(f"the contract has no copy of the words of library {use.library_id}")
        names = [*(row.name for row in use.terms.types), *(row.name for row in use.terms.questions)]
        for name in (*names, *(value for row in use.terms.questions for value in row.values or ())):
            if _NAME.fullmatch(name) is None:
                raise ExpressionError(f"library {use.library_id}: {name} cannot be written in an expression")
        if taken := sorted({*_TAKEN, *_OWN} & set(names)):
            raise ExpressionError(f"library {use.library_id}: {', '.join(taken)} already has a meaning")
        sizes = {row.type: row for row in use.sizes}
        if missing := sorted({row.name for row in use.terms.types} - sizes.keys()):
            raise ExpressionError(f"library {use.library_id}: the contract does not give the size of {', '.join(missing)}")
        for row in use.terms.questions:
            objects = {item.name for item in use.terms.types if item.form is TypeForm.OBJECT}
            if not any(item.type in objects for item in row.parameters):
                raise ExpressionError(f"library {use.library_id}: {row.name} asks nothing of an object")
        return cls(use.library_id, use.terms, sizes, variable, module)

    @classmethod
    def shared(cls) -> LibraryWords:
        """The words that need no library, for a contract that uses none."""
        return cls("", LibraryTerms("", "", (), (), None), {}, "", "")

    def along_with(self, others: Iterable[LibraryWords]) -> LibraryWords:
        """The same words with those of the others. Raises ``ExpressionError`` if two libraries share a word."""
        found: dict[str, str] = {}
        for row in (self, *(others := tuple(others))):
            for name in (item.name for item in (*row.terms.types, *row.terms.questions)):
                if name in found:
                    raise ExpressionError(f"{name} is a word of library {found[name]} and of library {row.library_id}")
                found[name] = row.library_id
        return replace(self, beside=others)

    @property
    def objects(self) -> tuple[LibraryType, ...]:
        """The types of objects of this library alone."""
        return tuple(row for row in self.terms.types if row.form is TypeForm.OBJECT)

    def _home(self, kind: str) -> LibraryWords | None:
        return next((row for row in (self, *self.beside) if any(item.name == kind for item in row.objects)), None)

    def is_object(self, name: str) -> bool:
        return name in _SHARED or self._home(name) is not None

    def layout(self, name: str) -> TypeSize:
        """Size and alignment of a type of objects, or of one of this library's types of values."""
        return _SHARED.get(name) or (self._home(name) or self).sizes[name]

    def size(self, name: str) -> int:
        return self.layout(name).bytes

    @property
    def readers(self) -> Mapping[str, Callable[[Parser], Term]]:
        """For ``Scope.words``."""
        rows: dict[str, Callable[[Parser], Term]] = {}
        for other in self.beside:
            rows.update(other.readers)
        for row in self.terms.types:
            rows[row.name] = (lambda parser, name=row.name: self._object(parser, name)) if self.is_object(row.name) else (
                lambda parser, name=row.name: _refuse(f"{name} is a type of values; write at(p) where a question asks for one"))
        for asked in self.terms.questions:
            rows[asked.name] = lambda parser, asked=asked: self._question(parser, asked)
        rows["string"] = lambda parser: self._object(parser, "string")
        rows["map"], rows["entry"] = self._map, _entry
        rows["apart"], rows["distinct"], rows["disjoint"] = self._apart, self._distinct, self._disjoint
        rows["owned"] = lambda parser: _refuse("owned(...) is a side of apart(...) or a part of disjoint(...), as in "
                                               "apart(owned(string(p)), map(q, 64))")
        for name in ("text", "c_text", "has_text", "has_c_text"):
            rows[name] = lambda parser, name=name: _text(parser, name)
        rows["size"], rows["each"] = self._size, _each
        if self.terms.types:
            rows["inside"] = self._inside
            rows["at"] = lambda parser: _refuse("at(p) is a value of a library's type, so it can stand only where a "
                                                "question asks for one")
        return rows

    def scope(self, parameters: tuple[tuple[str, str], ...], result: str | None = None,
              variables: tuple[str, ...] = (), functions: tuple[str, ...] = ()) -> Scope:
        return Scope(parameters, result, self.readers, variables, functions)

    # Reading

    def _object(self, parser: Parser, name: str) -> Term:
        args = [parser.want(parser.implication(), P)]
        if parser.take(","):
            args.append(parser.want(parser.implication(), N))
        parser.need(")")
        return self.valid(Thing(name, tuple(args)), parser.before)

    def _map(self, parser: Parser) -> Term:
        start = parser.want(parser.implication(), P)
        size = _entry_size(parser, "map(p, SIZE)")
        parser.need(")")
        return self.valid(Thing("map", (start,), size), parser.before)

    def _side(self, parser: Parser, what: str = "apart(...)") -> Thing:
        """An argument of ``apart``: an object, what an object owns, a text or a range."""
        if parser.rows[parser.at] != ("name", "owned"):
            return self._thing(parser, what)
        parser.at += 1
        parser.need("(")
        row = self._named_object(parser, "owned(...)")
        parser.need(")")
        return replace(row, private=True)

    def _thing(self, parser: Parser, what: str) -> Thing:
        """An object, a text or a range."""
        term = parser.implication()
        if term.op == "fact" and (self.is_object(term.name) or term.name in ("text", "c_text")):
            if term.before is not parser.before:
                raise ExpressionError(f"{what}: write old(...) around the whole fact")
            return Thing.of(term)
        start = parser.want(term, P)
        parser.need(",")
        return Thing("", (start, parser.want(parser.implication(), N)))

    def _named_object(self, parser: Parser, what: str) -> Thing:
        found = self._thing(parser, what)
        if not self.is_object(found.kind):
            example = self.objects[0].name if self.objects else _STRING.type
            raise ExpressionError(f"{what} is about objects, such as {example}(p)")
        return found

    def _inside(self, parser: Parser) -> Term:
        outer = self._named_object(parser, "inside(...)")
        parser.need(",")
        inner = self._named_object(parser, "inside(...)")
        parser.need(")")
        if outer.several or inner.several:
            raise ExpressionError("inside(...) is about two single objects")
        return self.inside(outer, inner, parser.before)

    def _apart(self, parser: Parser) -> Term:
        left = self._side(parser)
        parser.need(",")
        right = self._side(parser)
        parser.need(")")
        if not self.is_object(left.kind) and not self.is_object(right.kind):
            raise ExpressionError("apart(...) is about at least one object; for two ranges use separate(p, n, q, k)")
        return self.apart(left, right, parser.before)

    def _distinct(self, parser: Parser) -> Term:
        row = self._named_object(parser, "distinct(...)")
        parser.need(")")
        if row.kind == _MAP.type:
            raise ExpressionError("distinct(...) is about several objects in a row, and map(p, SIZE) is one; say of each two "
                                  "maps that they are apart(...)")
        if not row.several:
            raise ExpressionError(f"distinct(...) is about several objects, as in distinct({row.kind}(p, n))")
        return self.distinct(row, parser.before)

    def _disjoint(self, parser: Parser) -> Term:
        rows: list[Term] = []
        # A list has as many parts as there are members of a class. The limit is for each of them.
        used = parser.count
        while not rows or parser.take(","):
            parser.count = 0
            rows.append(self._piece(parser))
        parser.count = used
        parser.need(")")
        if len(rows) == 1 and rows[0].op != "family":
            raise ExpressionError("disjoint(...) is about at least two pieces of memory, or one for each index, as in "
                                  "disjoint(string(p), (q, 8)) or disjoint(each(i, u64(p + 40), string(entry(p, 64, i))))")
        for row in rows:
            if rows.count(row) > 1:
                raise ExpressionError(f"disjoint(...) names {show(row, parser.before)} twice")
        return self.disjoint(tuple(rows), parser.before)

    def _piece(self, parser: Parser) -> Term:
        """A part of ``disjoint``: a piece of memory, or one for each index."""
        kind, name = parser.rows[parser.at]
        if kind == "name" and name in ("each", "every"):
            parser.at += 1
            parser.need("(")
            return self._family(parser, name)
        if parser.take("("):
            start = parser.want(parser.implication(), P)
            parser.need(",")
            thing = Thing("", (start, parser.want(parser.implication(), N)))
            parser.need(")")
        elif not (thing := self._side(parser, "disjoint(...)")).kind:
            start, size = (show(row, parser.before) for row in thing.args)
            raise ExpressionError(f"disjoint(...) takes a range in brackets: ({start}, {size})")
        return self.piece(thing, parser.before)

    def _family(self, parser: Parser, what: str) -> Term:
        """``i, n, X)`` or ``i, n, X if C)``."""
        index, count = parser.index("every", "X if {} < n.toNat") if what == "every" else _open_index(parser, "X")
        times = count if isinstance(count, int) else 0
        body = self._piece(parser)
        when = ()
        if parser.rows[parser.at] == ("name", "if"):
            parser.at += 1
            when = parser.counted(parser.want(parser.implication(), C), index, times, "disjoint"),
        parser.need(")")
        del parser.indices[index.name]
        if index not in body.walk():
            raise ExpressionError(f"{show(body, parser.before)} does not use {index.name}, so disjoint(...) would have the same "
                                  "memory in it each time")
        return parser.make("family", M, (number(times) if times else count, body, *when), name=index.name, value=times)

    def _size(self, parser: Parser) -> Term:
        kind, name = parser.rows[parser.at]
        parser.at += 1
        if kind != "name" or not self.is_object(name):
            raise ExpressionError(f"size(...) is about a type of objects, not {name!r}")
        parser.need(")")
        return number(self.size(name))

    def _value(self, parser: Parser, name: str) -> Term:
        """A value of a value type: stored somewhere, or in the registers of the call."""
        kind, word = parser.rows[parser.at]
        of, size = f"{self.variable}.{name}", self.size(name)
        if (kind, word) == ("name", "at") and parser.rows[parser.at + 1] == ("sign", "("):
            parser.at += 2
            start = parser.want(parser.implication(), P)
            parser.need(")")
            return Term("fact", Sort.LIBRARY, (start,), name="at", before=parser.before, meaning=Fact(
                (P,), Sort.LIBRARY, f"({_OBJECTS}.bytes {{m}} {{0}} {size})", f"the {name} stored at {{0}}", _MEANS["at"],
                f"({_OBJECTS}.initialized {{m}} {{0}} {size} = true)", kind=of))
        types = {**parser.types, **({"result": parser.scope.result} if parser.scope.result else {})}
        if kind != "name" or word not in types:
            raise ExpressionError(f"a {name} is needed here: at(p) for the one stored at p, or a value that the call "
                                  f"passes, not {word!r}")
        parser.at += 1
        parts = [_REGISTER.get(row) for row in value_types(types[word])]
        if not parts or None in parts or sum(row[0] for row in parts if row) != size:
            raise ExpressionError(f"{word} is no {name}: its compiled type does not have {size} bytes")
        fields = ["{0}"] if len(parts) == 1 else [f"{{0}}.{number}" for number in range(1, len(parts) + 1)]
        text = " ++ ".join(row[1].replace("{0}", field) for row, field in zip(parts, fields) if row)
        given = Term("result" if word == "result" else "parameter", Sort.PAIR if len(parts) > 1 else P if
                     types[word] == "Ptr" else Sort.BITS, name="" if word == "result" else word)
        return Term("fact", Sort.LIBRARY, (given,), name="value", meaning=Fact(
            (given.sort,), Sort.LIBRARY, f"({text})", "{0}", "", memory=False, shown="{0}", kind=of))

    def _question(self, parser: Parser, asked: LibraryQuestion) -> Term:
        args: list[Term] = []
        for at, row in enumerate(asked.parameters):
            if at:
                parser.need(",")
            args.append(
                parser.want(parser.implication(), P) if row.type == "pointer" or self.is_object(row.type) else
                parser.want(parser.implication(), N) if row.type == "number" else
                parser.want(parser.implication(), Sort.TEXT) if row.type == "text" else self._value(parser, row.type))
        parser.need(")")
        term = self.question(asked, tuple(args), parser.before)
        return parser.read(term, "BitVec 64") if term.sort is Sort.BITS else term

    # Building

    def _own(self, thing: Thing, at: str = "{m}") -> str:
        if thing.kind == _STRING.type:
            return f"{_OBJECTS}.string {at}"
        if thing.kind == _MAP.type:
            return f"{_MAPS}.map {at} {thing.entry}"
        return f"{(self._home(thing.kind) or self).variable}.{thing.kind}' {at}"

    def _list(self, thing: Thing, first: int, at: str = "{m}") -> str:
        """The things in Lean, with their arguments from number ``first``."""
        start = f"{{{first}}}"
        if thing.kind in ("text", "c_text"):
            return f"({_OBJECTS}.{'stringAt' if thing.kind == 'text' else 'cStringAt'} {at} {start})"
        if not thing.kind:
            return f"[({start}, {{{first + 1}}}, {{{{}}}})]"
        if thing.several:
            row = f"({_OBJECTS}.row {start} {{{first + 1}}} {self.size(thing.kind)} ({self._own(thing, at)}))"
            return f"({row}.map fun x' => (CxxModel.Ptr.null, 0, x'.2.2))" if thing.private else row
        place = "CxxModel.Ptr.null, 0" if thing.private else f"{start}, {self.size(thing.kind)}"
        return f"[({place}, {_OBJECTS}.owns ({self._own(thing, at)} {start}))]"

    @staticmethod
    def _shown(thing: Thing, first: int) -> str:
        inner = ", ".join(f"{{{number}}}" for number in range(first, first + len(thing.args)))
        text = f"{thing.kind}({inner}{f', {thing.entry}' if thing.entry else ''})" if thing.kind else inner
        return f"owned({text})" if thing.private else text

    @staticmethod
    def _said(thing: Thing, first: int) -> str:
        text = (f"the {{{first + 1}}} bytes at {{{first}}}" if not thing.kind else
                f"the string at {{{first}}}" if thing.kind in ("text", "c_text") else
                f"the {{{first + 1}}} {thing.kind} objects at {{{first}}}" if thing.several else
                f"the {thing.kind} at {{{first}}}")
        return f"the private memory of {text}" if thing.private else text

    def valid(self, thing: Thing, before: bool = True) -> Term:
        home = self._home(thing.kind)
        means = _MEANS[thing.kind] if home is None else next(row.meaning for row in home.objects if row.name == thing.kind)
        if thing.several:
            text = f"({_OBJECTS}.valid {{0}} {{1}} {self.size(thing.kind)} ({self._own(thing)}) = true)"
            words = f"{{0}} points to {{1}} valid {thing.kind} objects in a row"
        else:
            text, words = f"(({self._own(thing)} {{0}}).isSome = true)", f"{{0}} points to a valid {thing.kind}"
            words += f" with entries of {thing.entry} bytes" if thing.entry else ""
        return Term("fact", C, thing.args, name=thing.kind, value=thing.entry, before=before, meaning=Fact(
            (P, N)[:len(thing.args)], C, text, words, means, shown=self._shown(thing, 0) if thing.entry else ""))

    def inside(self, outer: Thing, inner: Thing, before: bool = True) -> Term:
        return Term("fact", C, (*outer.args, *inner.args), name="inside", before=before, meaning=Fact(
            (P, P), C, f"({_OBJECTS}.inside ({self._own(outer)} {{0}}) ({self._own(inner)} {{1}}) {{1}} = true)",
            f"{self._said(inner, 1)} is valid and lies in the private memory of {self._said(outer, 0)}", _MEANS["inside"],
            shown=f"inside({self._shown(outer, 0)}, {self._shown(inner, 1)})",
            implies=(f"(({self._own(outer)} {{0}}).isSome = true)", f"(({self._own(inner)} {{1}}).isSome = true)")))

    def apart(self, left: Thing, right: Thing, before: bool = True) -> Term:
        second = len(left.args)
        one, two = self._list(left, 0), self._list(right, second)
        if one.startswith("[(") and two.startswith("[("):
            text = f"({_OBJECTS}.apart {_loose(one)} {_loose(two)} = true)"
        else:
            text = f"({_OBJECTS}.clear {one} {two} = true)"
        args = (*left.args, *right.args)
        return Term("fact", C, args, name="apart", before=before, meaning=Fact(
            tuple(row.sort for row in args), C, text,
            f"{self._said(left, 0)} and {self._said(right, second)} have no byte and no private memory in common",
            _MEANS["apart"], shown=f"apart({self._shown(left, 0)}, {self._shown(right, second)})"))

    def clear(self, left: Thing, right: Thing, before: bool = True) -> Term:
        """``apart``, or the fact about two plain ranges if neither is an object or a text."""
        if left.kind or right.kind:
            return self.apart(left, right, before)
        return Term("fact", C, (*left.args, *right.args), name="separate")

    def extent(self, thing: Thing) -> str:
        """How many bytes the objects take, in Lean."""
        size = self.size(thing.kind)
        return f"({lean(thing.args[1])} * {size})" if thing.several else str(size)

    def owned(self, thing: Thing) -> str:
        """What the objects own before the call, in Lean."""
        args = [lean(row) for row in thing.args]
        text = self._list(thing, 0) if thing.several else f"{_OBJECTS}.owns ({self._own(thing)} {{0}})"
        return f"({f'{_OBJECTS}.together ' if thing.several else ''}{text.format(*args, m=BEFORE)})"

    def said(self, thing: Thing) -> str:
        return self._said(thing, 0).format(*map(say, thing.args))

    def distinct(self, thing: Thing, before: bool = True) -> Term:
        return Term("fact", C, thing.args, name="distinct", before=before, meaning=Fact(
            (P, N), C, f"({_OBJECTS}.distinct {self._list(thing, 0)} = true)",
            f"no two of {self._said(thing, 0)} have a byte or private memory in common", _MEANS["distinct"],
            shown=f"distinct({self._shown(thing, 0)})"))

    def piece(self, thing: Thing, before: bool = True) -> Term:
        """The memory of a thing, as a part of ``disjoint``."""
        shown = self._shown(thing, 0)
        return Term("fact", M, thing.args, name=thing.kind, value=thing.entry, before=before or not thing.kind, meaning=Fact(
            tuple(row.sort for row in thing.args), M, self._list(thing, 0), self._said(thing, 0), "", memory=bool(thing.kind),
            shown=shown if thing.kind else f"({shown})"))

    def disjoint(self, rows: tuple[Term, ...], before: bool = True) -> Term:
        """That the pieces and families of memory in ``rows`` have nothing in common, and no family has it twice."""
        places = [f"{{{at}}}" for at in range(len(rows))]
        memory = any(row.sort is M and row.op == "fact" and row.name for term in rows for row in term.walk())
        return Term("fact", C, rows, name="disjoint", before=before or not memory, meaning=Fact(
            tuple(row.sort for row in rows), C, f"({_OBJECTS}.distinct (List.flatten [{', '.join(places)}]) = true)",
            f"no two of these have a byte or private memory in common: {', '.join(f'({at}) {row}' for at, row in enumerate(places, 1))}",
            _MEANS["disjoint"], memory=memory, shown=f"disjoint({', '.join(places)})"))

    def gained(self, thing: Thing, old: Iterable[Thing]) -> Term:
        """That a call leaves a valid object, and that nothing it owns was foreign to the call."""
        old = tuple(old)
        args, lists = list(thing.args), []
        for row in old:
            lists.append(f"{_OBJECTS}.blocks {self._list(row, len(args), '{before}')}")
            args.extend(row.args)
        owned = f"({' ++ '.join(lists)})" if lists else "[]"
        text = (f"({_OBJECTS}.gainedAll {{0}} {{1}} {self.size(thing.kind)} ({self._own(thing)}) {{before}} {owned} = true)"
                if thing.several else f"({_OBJECTS}.gained ({self._own(thing)} {{0}}) {{before}} {owned} = true)")
        first, names = len(thing.args), []
        for row in old:
            names.append(self._said(row, first))
            first += len(row.args)
        words = (f"{self._said(thing, 0)} {'are' if thing.several else 'is'} valid and "
                 f"{'own' if thing.several else 'owns'} only memory that is new"
                 + (f" or that {' or '.join(names)} owned before the call" if names else ""))
        return Term("fact", C, tuple(args), name="gained", before=False, meaning=Fact(
            tuple(row.sort for row in args), C, text, words, "", after_only=True, shown=self._shown(thing, 0),
            implies=() if thing.several else (f"(({self._own(thing)} {{0}}).isSome = true)",)))

    def question(self, asked: LibraryQuestion, args: tuple[Term, ...], before: bool = True) -> Term:
        objects = [(number, row.type) for number, row in enumerate(asked.parameters) if self.is_object(row.type)]
        value = " ".join((f"{self.variable}.{asked.name}'", "{m}", *(f"{{{number}}}" for number in range(len(args)))))
        there = [f"(({self.variable}.{kind}' {{m}} {{{number}}}).isSome = true)" for number, kind in objects]
        gives, text, low, kind = C, f"({value} = true)", None, ""
        if asked.values is not None:
            gives, text, kind = Sort.CHOICE, f"({value})", f"{self.module}.{asked.name}_answer'"
        elif asked.result is AnswerKind.NUMBER:
            gives, text, low = N, f"(({value} : Nat) : Int)", 0
        elif asked.result is not AnswerKind.TRUTH:
            gives = {AnswerKind.POINTER: P, AnswerKind.BITS: Sort.BITS, AnswerKind.DOUBLE: Sort.REAL}[asked.result]
            text = f"({value})"
        shown = ", ".join(f"{{{number}}}" for number in range(len(args)))
        return Term("fact", gives, args, name=asked.name, before=before, low=low, meaning=Fact(
            tuple(row.sort for row in args), gives, text, f"{asked.name}({shown})", asked.meaning,
            there[0] if len(there) == 1 else f"({' ∧ '.join(there)})", low=low, kind=kind, names=asked.values or ()))

    # Examining

    def uses(self, term: Term, given: tuple[Term, ...] = ()) -> Iterator[tuple[Thing, tuple[Term, ...]]]:
        """The memory a condition reads, and when it does. Reading ``A ∨ B`` stops at A if that holds."""
        if term.op in ("chained", "linked"):
            raise ExpressionError(f"{show(term, False)} cannot be used about a call into a described library: how far the "
                                  "entries reach is not worked out there")
        if term.op in ("→", "∨"):
            left, right = term.args
            yield from self.uses(left, given)
            yield from self.uses(right, (*given, left if term.op == "→" else negated(left)))
            return
        if term.op in ("every", "each"):
            for row in term.args[:-1]:
                yield from self.uses(row, given)
            yield from self.uses(term.args[-1], (*given, replace(term, args=term.args[:-1])))
            return
        if term.op == "total":
            given = (*given, replace(term, op="every", sort=C, args=()))
            for row in reversed(term.args):
                yield from self.uses(row, given)
                given = (*given, row)
            return
        if term.op == "family":
            count, piece, *when = term.args
            yield from self.uses(count, given)
            given = (*given, replace(term, op="every", sort=C, args=()) if term.value else
                     replace(term, op="each", sort=C, args=(count,)))
            for row in when:
                yield from self.uses(row, given)
            yield from self.uses(piece, (*given, *when))
            return
        for row in term.args:
            yield from self.uses(row, given)
        if term.op != "fact" or term.sort is M:
            return
        name, args = term.name, term.args
        asked = next((row for row in self.terms.questions if row.name == name), None)
        if asked is not None and term.meaning is not None:
            for argument, row in zip(args, asked.parameters):
                if self.is_object(row.type):
                    yield self._whole(row.type, argument, given)
        elif term.meaning is not None and name in ("map", "entry"):
            yield Thing(_MAP.type, args[:1], term.value), given
        elif term.meaning is not None and self.is_object(name):
            yield self._whole(name, args[0], given) if len(args) == 1 else (Thing(name, args), given)
        elif term.meaning is not None and name in ("text", "c_text", "has_text", "has_c_text"):
            yield Thing(name.removeprefix("has_"), args), given
        elif name == "at" and term.meaning is not None and term.meaning.kind:
            yield Thing("", (args[0], number(self.size(term.meaning.kind.rpartition(".")[2])))), given
        elif name in ("readable", "writable", "initialized", "plain", "unchanged"):
            yield Thing("", args), given
        elif name == "same":
            yield Thing("", (args[0], args[2])), given
            yield Thing("", (args[1], args[2])), given
        elif name == "ptr" or name[:1] in "iu" and name[1:].isdigit():
            yield Thing("", (args[0], number(8 if name == "ptr" else int(name[1:]) // 8))), given
        elif name in ("terminated", "strlen", "lacks"):
            yield Thing("c_text", args[:1]), given

    def _whole(self, kind: str, start: Term, given: tuple[Term, ...]) -> tuple[Thing, tuple[Term, ...]]:
        """The object at ``start``, or all n of them if that is number i of a row in ``each(i, n, ...)``.

        A function that changes the row could not be apart from each object in it.
        """
        for at, row in enumerate(given):
            if row.op in ("every", "each") and start.op == "move+" and any(
                    step.args and step.op == "*" and number(self.size(kind)) in step.args and any(
                        item.op == "index" and item.name == row.name for item in step.args) for step in start.args[1:]):
                return Thing(kind, (start.args[0], row.args[0] if row.op == "each" else number(row.value))), given[:at]
        return Thing(kind, (start,)), given

    def named_in(self, term: Term) -> bool:
        """Whether the condition depends on which objects of this library are valid, or on what they hold."""
        return any(f"{self.variable}." in text for row in meanings(term) for text in (row.lean, row.defined, *row.implies))

    def glossary(self, terms: Iterable[Term]) -> tuple[str, ...]:
        """What each type and question of the library in the terms means."""
        terms = tuple(terms)
        rows, used = [row for term in terms for row in meanings(term)], {
            row.name for term in terms for row in term.walk() if row.meaning is not None}
        lines = []
        for known in self.terms.types:
            word = f"{self.variable}.{known.name}"
            if any(row.kind == word or f"{word}' " in text for row in rows for text in (row.lean, row.defined, *row.implies)):
                size = self.sizes[known.name]
                lines.append(f"{known.name}: a {known.cxx}, {size.bytes} bytes aligned to {size.align}. {known.meaning}")
        for asked in self.terms.questions:
            if asked.name in used:
                answer = f" It is one of {', '.join(asked.values)}." if asked.values else ""
                lines.append(f"{asked.name}({', '.join(f'{row.name}: {row.type}' for row in asked.parameters)}): "
                             f"{asked.meaning}{answer}")
        return tuple(lines)


def meanings(term: Term) -> Iterator[Fact]:
    """What each word of a library in the condition stands for, the words that every library has included."""
    return (row.meaning for row in term.walk() if row.meaning is not None)


def needs_objects(terms: Iterable[Term]) -> bool:
    """Whether the Lean text of a condition uses the definitions that every library shares."""
    return any(f"{module}." in text for term in terms for row in meanings(term) for text in (row.lean, row.defined)
               for module in (_OBJECTS, _MAPS))


def shared_glossary(terms: Iterable[Term]) -> tuple[str, ...]:
    """The same for the words that every library has."""
    terms = tuple(terms)
    used = {row.op if row.op == "each" else row.name for term in terms for row in term.walk()
            if row.meaning is not None or row.op == "each"}
    used |= {name.removeprefix("has_") for name in used}
    used |= {"owned" for term in terms for row in meanings(term) if "owned(" in row.shown}
    return tuple(f"{'each(i, n, C)' if name == 'each' else name}: {_MEANS[name]}" for name in _MEANS if name in used)


def under(given: tuple[Term, ...], term: Term) -> Term:
    """The condition, asked for only where all of ``given`` hold. An ``every`` or ``each`` in it has no condition yet."""
    for row in reversed(given):
        repeats = row.op == "every" and not row.args or row.op == "each" and len(row.args) == 1
        term = replace(row, args=(*row.args, term)) if repeats else implies(row, term)
    return term


def renamed(term: Term, before: bool) -> Term:
    """The same condition about the other memory."""
    args = tuple(renamed(row, before) for row in term.args)
    return replace(term, args=args, before=before if term.op == "fact" and (term.meaning or FACTS[term.name]).memory
                   else term.before)


def number(value: int) -> Term:
    return Term("number", N, value=value, low=value, high=value)


def _loose(single: str) -> str:
    """``[(p, n, o)]`` as three arguments."""
    start, size, own = single[2:-2].split(", ", 2)
    return f"{start} {size} {own if own.startswith('{{') else f'({own})'}"


def _text(parser: Parser, name: str) -> Term:
    start = parser.want(parser.implication(), P)
    parser.need(")")
    of = name.removeprefix("has_")
    what = "std::string" if of == "text" else "C string"
    read = f"({_OBJECTS}.{'stringText' if of == 'text' else 'cText'} {{m}} {{0}})"
    there = f"({read}.isSome = true)"
    return Term("fact", C if of != name else Sort.TEXT, (start,), name=name, before=parser.before, meaning=Fact(
        (P,), C, there, f"{{0}} points to a {what} with a text", _MEANS[name]) if of != name else Fact(
        (P,), Sort.TEXT, f"({read}.getD [])", f"the text of the {what} at {{0}}", _MEANS[name], there))


def _entry_size(parser: Parser, what: str) -> int:
    parser.need(",")
    size = parser.want(parser.implication(), N)
    if size.op != "number" or size.value < 1:
        raise ExpressionError(f"{what}: the size of an entry has to be written as a number, and at least 1; "
                              f"{show(size, parser.before)} is not")
    return size.value


def _entry(parser: Parser) -> Term:
    start = parser.want(parser.implication(), P)
    size = _entry_size(parser, "entry(p, SIZE, i)")
    parser.need(",")
    index = parser.want(parser.implication(), N)
    parser.need(")")
    return Term("fact", P, (start, index), name="entry", value=size, before=parser.before, meaning=Fact(
        (P, N), P, f"({_MAPS}.entry {{m}} {size} {{0}} {{1}})", "the address of entry {1} of the map at {0}", _MEANS["entry"],
        f"({_MAPS}.hasEntry {{m}} {size} {{0}} {{1}} = true)", shown=f"entry({{0}}, {size}, {{1}})"))


def _open_index(parser: Parser, what: str) -> tuple[Term, Term]:
    """``i, n,`` where n is a number that is known only when the call happens. The index can be used until it is taken out
    of ``indices``."""
    kind, name = parser.rows[parser.at]
    parser.at += 1
    if kind != "name" or not name[0].isalpha() or name in parser.types or name in parser.indices or name in _TAKEN or (
            name in parser.scope.words):
        raise ExpressionError(f"each(i, n, {what}) starts with a new name for the index, not {name!r}")
    parser.need(",")
    count = parser.want(parser.implication(), N)
    if count.op == "number":
        raise ExpressionError(f"each({name}, {count.value}, ...) repeats a known number of times; write every(...)")
    parser.need(",")
    parser.indices[name] = Term("index", N, name=name, low=0)
    return parser.indices[name], count


def _each(parser: Parser) -> Term:
    """``i, n, C)``"""
    index, count = _open_index(parser, "C")
    body = parser.want(parser.implication(), C)
    parser.need(")")
    del parser.indices[index.name]
    if index not in body.walk():
        raise ExpressionError(f"{show(body, parser.before)} does not use {index.name}, so it is the same condition each time")
    return parser.make("each", C, (count, body), name=index.name)


def _refuse(why: str) -> Term:
    raise ExpressionError(why)
