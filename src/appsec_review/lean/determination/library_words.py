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
``distinct(json(p, n))``  so do any two of the n objects
``text(p)``, ``c_text(p)``  the text in the ``std::string``, or the C string, at p

What is in a library's private memory, and what makes an object valid, stays unknown. In Lean both are a
value of the type ``Meaning`` in the library's own module (``library_module.py``), and a statement is about
each such value. All that is known about it is ``Lawful``, and what the descriptions of the functions say.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
import re

from .expressions import BEFORE, FACTS, ExpressionError, Fact, Parser, Scope, Sort, Term, implies, lean, negated, say, show, value_types
from .libraries import LibraryQuestion, LibraryTerms, LibraryType, LibraryUse, TypeSize
from .vocabulary import AnswerKind, TypeForm

C, N, P = Sort.CONDITION, Sort.NUMBER, Sort.POINTER
_OBJECTS = "CxxObjects"
_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_OWN = ("at", "inside", "apart", "distinct", "text", "c_text")
# The bytes a value has when the compiled code passes it in registers.
_REGISTER = {"Ptr": (8, "CxxModel.ptrBytes {0}"),
             **{f"BitVec {8 * size}": (size, f"CxxModel.leBytes {size} {{0}}") for size in (1, 2, 4, 8)}}
_MEANS = {
    "inside": "the second object is valid and lies in private memory of the first, which must be valid too. What the "
              "second one owns belongs to the first as well.",
    "apart": "no byte is in both, and neither touches or shares private memory of the other.",
    "distinct": "no two of the objects have a byte or private memory in common.",
    "text": "p points to a std::string. The text is the number of characters it counts, from where it says they are. It "
            "has no value if one of them is missing or was never set.",
    "c_text": "p points to a zero-terminated string. The text is what comes before the first zero byte.",
    "at": "the bytes that a value of the library's type has at p. It has no value unless all of them are set.",
}


@dataclass(frozen=True, slots=True)
class Thing:
    """Memory that a call uses: one or several objects of the library, a text, or a range of bytes."""

    kind: str
    args: tuple[Term, ...]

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
        if taken := sorted({*FACTS, *_OWN, "every", "old", "result", "null"} & set(names)):
            raise ExpressionError(f"library {use.library_id}: {', '.join(taken)} already has a meaning")
        sizes = {row.type: row for row in use.sizes}
        if missing := sorted({row.name for row in use.terms.types} - sizes.keys()):
            raise ExpressionError(f"library {use.library_id}: the contract does not give the size of {', '.join(missing)}")
        for row in use.terms.questions:
            objects = {item.name for item in use.terms.types if item.form is TypeForm.OBJECT}
            if not any(item.type in objects for item in row.parameters):
                raise ExpressionError(f"library {use.library_id}: {row.name} asks nothing of an object")
        return cls(use.library_id, use.terms, sizes, variable, module)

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
        return self._home(name) is not None

    def size(self, name: str) -> int:
        """How many bytes an object of the type has, or a value of one of this library's types."""
        return (self._home(name) or self).sizes[name].bytes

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
        rows["inside"], rows["apart"], rows["distinct"] = self._inside, self._apart, self._distinct
        rows["text"] = lambda parser: _text(parser, "text")
        rows["c_text"] = lambda parser: _text(parser, "c_text")
        rows["at"] = lambda parser: _refuse("at(p) is a value of a library's type, so it can stand only where a question "
                                            "asks for one")
        return rows

    def scope(self, parameters: tuple[tuple[str, str], ...], result: str | None = None) -> Scope:
        return Scope(parameters, result, self.readers)

    # Reading

    def _object(self, parser: Parser, name: str) -> Term:
        args = [parser.want(parser.implication(), P)]
        if parser.take(","):
            args.append(parser.want(parser.implication(), N))
        parser.need(")")
        return self.valid(Thing(name, tuple(args)), parser.before)

    def _thing(self, parser: Parser, what: str) -> Thing:
        """An object, a text or a range, as an argument of ``apart``."""
        term = parser.implication()
        if term.op == "fact" and (self.is_object(term.name) or term.name in ("text", "c_text")):
            if term.before is not parser.before:
                raise ExpressionError(f"{what}: write old(...) around the whole fact")
            return Thing(term.name, term.args)
        start = parser.want(term, P)
        parser.need(",")
        return Thing("", (start, parser.want(parser.implication(), N)))

    def _named_object(self, parser: Parser, what: str) -> Thing:
        found = self._thing(parser, what)
        if not self.is_object(found.kind):
            raise ExpressionError(f"{what} is about objects of the library, such as {self.objects[0].name}(p)")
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
        left = self._thing(parser, "apart(...)")
        parser.need(",")
        right = self._thing(parser, "apart(...)")
        parser.need(")")
        if not self.is_object(left.kind) and not self.is_object(right.kind):
            raise ExpressionError("apart(...) is about at least one object of the library; for two ranges use separate(p, n, q, k)")
        return self.apart(left, right, parser.before)

    def _distinct(self, parser: Parser) -> Term:
        row = self._named_object(parser, "distinct(...)")
        parser.need(")")
        if not row.several:
            raise ExpressionError(f"distinct(...) is about several objects, as in distinct({row.kind}(p, n))")
        return self.distinct(row, parser.before)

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
        return self.question(asked, tuple(args), parser.before)

    # Building

    def _own(self, thing: Thing, at: str = "{m}") -> str:
        return f"{(self._home(thing.kind) or self).variable}.{thing.kind}' {at}"

    def _list(self, thing: Thing, first: int, at: str = "{m}") -> str:
        """The things in Lean, with their arguments from number ``first``."""
        start = f"{{{first}}}"
        if thing.kind in ("text", "c_text"):
            return f"({_OBJECTS}.{'stringAt' if thing.kind == 'text' else 'cStringAt'} {at} {start})"
        if not thing.kind:
            return f"[({start}, {{{first + 1}}}, {{{{}}}})]"
        if thing.several:
            return f"({_OBJECTS}.row {start} {{{first + 1}}} {self.size(thing.kind)} ({self._own(thing, at)}))"
        return f"[({start}, {self.size(thing.kind)}, {_OBJECTS}.owns ({self._own(thing, at)} {start}))]"

    @staticmethod
    def _shown(thing: Thing, first: int) -> str:
        inner = ", ".join(f"{{{number}}}" for number in range(first, first + len(thing.args)))
        return f"{thing.kind}({inner})" if thing.kind else inner

    @staticmethod
    def _said(thing: Thing, first: int) -> str:
        return (f"the {{{first + 1}}} bytes at {{{first}}}" if not thing.kind else
                f"the string at {{{first}}}" if thing.kind in ("text", "c_text") else
                f"the {{{first + 1}}} {thing.kind} objects at {{{first}}}" if thing.several else
                f"the {thing.kind} at {{{first}}}")

    def valid(self, thing: Thing, before: bool = True) -> Term:
        known = next(row for row in (self._home(thing.kind) or self).objects if row.name == thing.kind)
        if thing.several:
            text = f"({_OBJECTS}.valid {{0}} {{1}} {self.size(thing.kind)} ({self._own(thing)}) = true)"
            words = f"{{0}} points to {{1}} valid {thing.kind} objects in a row"
        else:
            text, words = f"(({self._own(thing)} {{0}}).isSome = true)", f"{{0}} points to a valid {thing.kind}"
        return Term("fact", C, thing.args, name=thing.kind, before=before, meaning=Fact(
            (P, N)[:len(thing.args)], C, text, words, known.meaning))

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
        elif asked.result is AnswerKind.POINTER:
            gives, text = P, f"({value})"
        shown = ", ".join(f"{{{number}}}" for number in range(len(args)))
        return Term("fact", gives, args, name=asked.name, before=before, low=low, meaning=Fact(
            tuple(row.sort for row in args), gives, text, f"{asked.name}({shown})", asked.meaning,
            there[0] if len(there) == 1 else f"({' ∧ '.join(there)})", low=low, kind=kind, names=asked.values or ()))

    # Examining

    def uses(self, term: Term, given: tuple[Term, ...] = ()) -> Iterator[tuple[Thing, tuple[Term, ...]]]:
        """The memory a condition reads, and when it does. Reading ``A ∨ B`` stops at A if that holds."""
        if term.op in ("→", "∨"):
            left, right = term.args
            yield from self.uses(left, given)
            yield from self.uses(right, (*given, left if term.op == "→" else negated(left)))
            return
        if term.op == "every" and any(row.op == "fact" for row in term.walk()):
            raise ExpressionError(f"{show(term)} reads memory in every(...), which a function that changes an object cannot "
                                  "require; use json(p, n) for several objects")
        for row in term.args:
            yield from self.uses(row, given)
        if term.op != "fact":
            return
        name, args = term.name, term.args
        asked = next((row for row in self.terms.questions if row.name == name), None)
        if asked is not None and term.meaning is not None:
            for argument, row in zip(args, asked.parameters):
                if self.is_object(row.type):
                    yield Thing(row.type, (argument,)), given
        elif term.meaning is not None and (self.is_object(name) or name in ("text", "c_text")):
            yield Thing(name, args), given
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


def shared_glossary(terms: Iterable[Term]) -> tuple[str, ...]:
    """The same for the words that every library has."""
    used = {row.name for term in terms for row in term.walk() if row.meaning is not None}
    return tuple(f"{name}: {_MEANS[name]}" for name in _MEANS if name in used)


def under(given: tuple[Term, ...], term: Term) -> Term:
    """The condition, asked for only where all of ``given`` hold."""
    for row in reversed(given):
        term = implies(row, term)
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
    read = f"({_OBJECTS}.{'stringText' if name == 'text' else 'cText'} {{m}} {{0}})"
    return Term("fact", Sort.TEXT, (start,), name=name, before=parser.before, meaning=Fact(
        (P,), Sort.TEXT, f"({read}.getD [])", f"the text of the {'std::string' if name == 'text' else 'C string'} at {{0}}",
        _MEANS[name], f"({read}.isSome = true)"))


def _refuse(why: str) -> Term:
    raise ExpressionError(why)
