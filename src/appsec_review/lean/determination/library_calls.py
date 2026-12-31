"""How a contract describes a function of a library whose objects have unknown contents.

It is written like the description of any other function outside the model (``outside.py``), with more clauses::

    for some json o; returns; requires position(o, at(arg1)) < count(o); ensures inside(json(o), json(result))
    returns or throws; makes json(arg1); requires text(arg2) = text(arg2); ensures kind(arg1) = string
    returns or throws; alters json(arg1); requires json(arg2); ensures count(arg1) = old(count(arg1)) + 1; thrown json(arg1)
    returns; ends json(arg1)

``for some T o``   the call belongs to a valid object that is not among its arguments, such as the one an iterator
                   points into. The call is covered if there is one that meets the conditions, and what the
                   description ensures then holds for each such object.
``makes T(p)``     there is a new valid object at p once the call has returned
``alters T(p)``    the object at p must be valid. It still is once the call has returned, but nothing else is known
                   to be as it was. ``alters T(p, n)`` is about n objects in a row.
``ends T(p)``      the object at p must be valid. Afterwards nothing is known about its bytes.
``thrown C``       what is true once the call has thrown an exception. Without it, nothing is known about the
                   objects it makes, alters or ends.

Such a call changes the bytes of these objects and their private memory, and may allocate. It can also change ``errno``
and variables, like every call (``frame.py``). Everything else stays as it was. ``changes P, N``, ``changes variables``,
``keeps variables`` and ``creates`` keep their meaning; ``releases`` cannot be combined with this.

These conditions are added to what the description requires, because no library promises anything without them:
memory to build an object in, no object given twice, and no memory in common between what the call changes and what
else it uses. What is added to what it ensures: an object owns only memory that is new or that belonged to an object
the call altered or ended, and no two objects own the same.

Other functions outside the model may do anything when no return could answer as assumed. Here a call is always
answered as described, because the stand-in of the library shows that this is possible (``library_module.py``). It
knows no variables and leaves them alone, which is always one of the answers.

A function whose library has no words of its own can be described in this way too, with the words that need no library
(``LibraryWords.shared``), as in::

    returns or throws; changes arg1, 280; alters string(arg2); requires initialized(arg1, 280); ensures result = arg1

``alters string(p)`` leaves open whether the string keeps its block of memory, releases it or gets a new one. Such a
function has no stand-in. So it may do anything, like every other function outside the model, when it could not return as
``ensures`` says or could not throw as ``thrown`` says. That the objects are valid afterwards needs no such condition: a
new string can be empty, and one that is altered can stay as it is.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, replace
import re
from typing import TYPE_CHECKING

from .expressions import (
    AFTER,
    BEFORE,
    FACTS,
    MEM,
    RESULT,
    ExpressionError,
    Scope,
    Sort,
    Term,
    both,
    condition,
    has_output,
    lean,
    lean_condition,
    parameters_of,
    pins_output,
    reads_memory_after,
    region,
    required,
    say,
    show,
    truth,
    variables_of,
    writable,
)
from .frame import Code, Frame
from .library_words import LibraryWords, Thing, number, renamed, under
from .outside import (
    BROKEN,
    EVERY_VARIABLE,
    EXT,
    KEEPS_ALL,
    READS_SET,
    Outside,
    Signature,
    clause,
    decidable,
    encoded,
    kind_words,
    lean_type,
    only_data,
    only_written,
)
from .vocabulary import ModelErrorKind

if TYPE_CHECKING:
    from .model import ModelVariable

_FIRST = ("returns", "returns or throws", "returns or ends")
_MANY, _ONCE = ("changes", "makes", "alters", "ends"), ("requires", "ensures", "thrown", "creates")
_SOME = re.compile(r"for some ([A-Za-z_][A-Za-z0-9_]*) ([a-z][0-9]*)")
_CALLED = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_K = ModelErrorKind
_NO_OBJECT = frozenset({_K.NULL_DEREFERENCE, _K.DANGLING_POINTER, _K.OUT_OF_BOUNDS_READ, _K.UNINITIALIZED_READ})


@dataclass(frozen=True, slots=True)
class LibraryCall:
    """One function of a described library. Has what ``Outside`` has, where the rest of the package uses it."""

    assumption_id: str
    signature: Signature
    callers: tuple[str, ...]
    throws: bool
    ends: bool
    words: LibraryWords
    some: tuple[tuple[str, str], ...]
    covered: Term | None
    changes: tuple[tuple[Term, Term, Term | None], ...]
    made: tuple[Thing, ...]
    altered: tuple[Thing, ...]
    ended: tuple[Thing, ...]
    creates: bool
    ensures: Term | None
    thrown: Term | None
    frame: Frame = Frame()
    # The clauses that say more than which objects are valid, so that it is not certain that a call can end that way.
    says: tuple[str, ...] = ()

    releases = None
    unstated = Outside.unstated

    @classmethod
    def read(cls, assumption_id: str, signature: Signature, callers: tuple[str, ...], text: str,
             words: LibraryWords, variables: Iterable[ModelVariable] = (), code: Code | None = Code()) -> LibraryCall:
        """Raises ``ExpressionError`` if the text has no exact meaning. The rest is as for ``Outside``."""
        if signature.copies:
            raise ExpressionError(f"{' and '.join(signature.copies)} is a structure passed by value in memory, which cannot be "
                                  "described yet for a function of a library with objects")
        variables = tuple(variables)
        rows = [" ".join(row.split()) for row in text.split(";")]
        some: list[tuple[str, str]] = []
        while found := _SOME.fullmatch(rows[0]):
            kind, name = found.groups()
            if not words.is_object(kind):
                raise ExpressionError(f"{rows[0]!r}: {kind} is not a type of objects"
                                      + (f" in library {words.library_id}" if words.library_id else ""))
            if name in dict(some) or name in dict(signature.parameters) or name in words.readers:
                raise ExpressionError(f"{rows[0]!r}: {name} already has a meaning")
            some.append((name, kind))
            rows.pop(0)
            if not rows:
                break
        first = rows.pop(0) if rows else ""
        if first not in _FIRST:
            raise ExpressionError(f"after 'for some T o' it has to continue with {' or '.join(map(repr, _FIRST))}, not {first!r}")
        parameters = (*signature.parameters, *((name, "Ptr") for name, _ in some))
        known = tuple(row.name for row in variables)
        before, after, failed = (words.scope(parameters, kind, known) for kind in (None, signature.result, "Unit"))
        calls_back, keeps_all = "changes variables" in rows, KEEPS_ALL in rows
        many: dict[str, list[str]] = {word: [] for word in _MANY}
        once: dict[str, str] = {}
        for row in rows:
            if row in ("changes variables", KEEPS_ALL):
                continue
            word, _, rest = row.partition(" ")
            if word == "releases":
                raise ExpressionError("releases: a description with objects says which of them the call ends or alters")
            if word not in (*_MANY, *_ONCE) or bool(rest) == (word == "creates"):
                raise ExpressionError(f"{row!r} is not a clause; the clauses are {', '.join((*_MANY, *_ONCE))} and {KEEPS_ALL}")
            if word in once:
                raise ExpressionError(f"{word} is given twice; join the conditions with ∧")
            if word in many:
                many[word].append(rest)
            else:
                once[word] = rest
        made, altered, ended = (tuple(_thing(word, rest, before, words) for rest in many[word])
                                for word in ("makes", "alters", "ends"))
        for word, things in (("makes", made), ("ends", ended)):
            if any(row.several for row in things):
                raise ExpressionError(f"{word}: one object at a time")
        if len({row.args[0] for row in (*made, *altered, *ended)}) < len((*made, *altered, *ended)):
            raise ExpressionError("the same object is in two of the clauses makes, alters and ends")
        changes = tuple(_change(rest, before, words) for rest in many["changes"])
        if keeps_all and (calls_back or any(variables_of(start) for start, _, _ in changes)):
            raise ExpressionError(EVERY_VARIABLE)
        asked = required(clause("requires", condition, once["requires"], before)) if "requires" in once else []
        owner = [Thing(kind, (Term("parameter", Sort.POINTER, name=name),)) for name, kind in some]
        needed = [*map(words.valid, (*owner, *altered, *ended)), *asked,
                  *(item for row in made for item in (writable(row.args[0], number(words.size(row.kind))), _aligned(words, row))),
                  *(under(_when(when), writable(start, size)) for start, size, when in changes),
                  *(words.distinct(row) for row in altered if row.several),
                  *_apart(words, made, (*altered, *ended), changes, [
                      *((row, ()) for row in owner), *(use for row in asked for use in words.uses(row))])]
        covered = both(*dict.fromkeys(needed)) if needed else None
        if covered is not None and truth(covered) == {False}:
            raise ExpressionError(f"no call can meet {show(covered)}")
        ensures = clause("ensures", condition, once["ensures"], after) if "ensures" in once else None
        thrown = clause("thrown", condition, once["thrown"], failed) if "thrown" in once else None
        if thrown is not None and first != "returns or throws":
            raise ExpressionError("thrown: only a function that 'returns or throws' throws an exception")
        creates = "creates" in once or bool(made or altered)
        for word, term in (("ensures", ensures), ("thrown", thrown)):
            if term is None:
                continue
            if not has_output(term):
                raise ExpressionError(f"{word}: {show(term, False)} mentions neither the result nor memory after the call")
            if word == "ensures" and not creates and any(row.name == "created" for row in term.walk()):
                raise ExpressionError("ensures: created(...) needs the clause 'creates'; without it the call creates nothing")
            if True not in truth(term, () if covered is None else (covered,)):
                raise ExpressionError(f"{word}: nothing can meet {show(term, False)}")
        always = dict.fromkeys((*made, *altered), ())
        valid = {words.valid(row, False) for row in always}
        says = tuple(word for word, term in (("ensures", ensures), ("thrown", thrown))
                     if term is not None and any(row not in valid for _, row in _told(term)))
        kept = _kept(words, always, (*altered, *ended))
        if thrown is not None:
            if any(words.valid(row, False) in thrown.walk() for row in made):
                raise ExpressionError("thrown: an object whose construction failed does not exist")
            said = tuple(_told(thrown))
            there = {row: next(given for given, term in said if term == words.valid(row, False))
                     for row in altered if any(term == words.valid(row, False) for _, term in said)}
            thrown = _joined(words, there, _kept(words, there, (*altered, *ended)), said)
        if kept:
            ensures = _joined(words, always, kept, () if ensures is None else tuple(_told(ensures)))
        return cls(assumption_id, signature, callers, first == "returns or throws", first == "returns or ends", words,
                   tuple(some), covered, changes, made, altered, ended, creates, ensures, thrown,
                   Frame.of(signature.parameters, variables, code, calls_back=calls_back, keeps_all=keeps_all,
                            data=only_data(signature, needed, words.is_object)), says)

    def with_errno(self) -> LibraryCall:
        """The same for a statement that needs to know what may happen to ``errno``."""
        return replace(self, frame=replace(self.frame, errno=True))

    @property
    def symbol(self) -> str:
        return self.signature.symbol

    @property
    def meaning(self) -> str:
        """The Lean name of the library's unknown meaning, as an argument. Empty if the description needs none."""
        return f" {self.words.variable}" if self.words.module else ""

    @property
    def terms(self) -> tuple[Term, ...]:
        rows = (self.covered, *(term for row in self.changes for term in row),
                *(term for row in (*self.made, *self.altered, *self.ended) for term in row.args), self.ensures, self.thrown)
        return tuple(row for row in rows if row is not None)

    @property
    def unclear(self) -> tuple[str, ...]:
        """The pointers for which nothing tells whether the memory they lead to has to be set."""
        needed = required(self.covered) if self.covered is not None else []
        said = [*(row for need in needed for row in need.walk() if row.op == "fact" and (
                    row.name in READS_SET or row.meaning is not None and row.meaning.memory and row.sort is not Sort.MEMORY
                    and row.name not in ("apart", "distinct", "disjoint"))),
                *(row for row in needed if row.op == "=" and any(side.op == "null" for side in row.args)),
                *(start for start, _, _ in self.changes), *(row.args[0] for row in self.made)]
        named = {name for row in said for name in parameters_of(row)}
        return tuple(name for name, kind in self.signature.parameters if kind == "Ptr" and name not in named)

    @property
    def detects(self) -> frozenset[ModelErrorKind]:
        """The failures that show as a call this description does not cover."""
        if self.covered is None:
            return frozenset()
        return frozenset({_K.CALLEE_PRECONDITION}).union(*(
            _NO_OBJECT if row.meaning is not None else BROKEN.get(row.name, ())
            for row in self.covered.walk() if row.op == "fact"))

    def definitions(self, number: int, long: bool = False, write: Callable[[Term], str] = lean_condition,
                    symbols: tuple[str, ...] = ()) -> tuple[str, ...]:
        """The Lean definitions, of which ``Outside<number>`` is the assumption. ``write`` puts a condition in Lean.

        With ``symbols`` it is about all of these functions, which must be compiled alike and not end the program.
        """
        words, parameters = self.words, (*self.signature.parameters, *((name, "Ptr") for name, _ in self.some))
        library = f" ({words.variable} : {words.module}.Meaning)" if words.module else ""
        inputs = f" ({BEFORE} : {MEM})" + "".join(f" ({name} : {lean_type(kind)})" for name, kind in parameters)
        binders = library + inputs
        on = f"{self.meaning} {BEFORE}" + "".join(f" {name}" for name, _ in parameters)
        values = ", ".join(encoded(kind, name) for name, kind in self.signature.parameters)
        returns = self.signature.result != "Unit"
        left = f"{f' ({RESULT} : {lean_type(self.signature.result)})' if returns else ''} ({AFTER} : {MEM})"
        kept = f"{AFTER} = {{ {self._memory(self.creates)} with calls := {AFTER}.calls }}"
        failed = f"{AFTER} = {{ {self._memory(True)} with calls := {AFTER}.calls }}"
        ends = f"{kept} ∧ " + (f"∃ {RESULT} : {lean_type(self.signature.result)}, value' = "
                               f"{encoded(self.signature.result, RESULT)} ∧ Returned{number}{on} {RESULT} {AFTER}"
                               if returns else f"Returned{number}{on} {AFTER}")
        value = "value'" if returns else ".unit"
        about = f"`{self.symbol}`" + (f" and {len(symbols) - 1} more" if len(symbols) > 1 else "")
        named = f"\"{self.symbol}\""
        each = ""
        if len(symbols) > 1:
            each, named = f" ∀ symbol' ∈ [{', '.join(f'{chr(34)}{row}{chr(34)}' for row in symbols)}],\n ", "symbol'"
        possible = "" if words.module else "".join(f"(∃ {free}{AFTER}, Answer{number}{on} ({end} {AFTER})) →\n    " for word, free, end in (
            ("ensures", f"{value} " if returns else "", f".ok {value}"), ("thrown", "place' ", ".threw place'")) if word in self.says)
        open_ways = _and(f"no {way} could answer as described" for word, way in (("ensures", "return"), ("thrown", "exception"))
                         if word in self.says) if possible else ""
        thrown = () if self.thrown is None else (
            f"/-- What is true once such a call has thrown an exception. -/\n"
            f"def Raised{number}{binders} ({AFTER} : {MEM}) : Prop :=\n  {write(self.thrown)}",
            decidable(f"Raised{number}", f"{binders} ({AFTER} : {MEM})", f"{on} {AFTER}", long, self.terms))
        return (
            f"/-- The calls to {about} that the description covers. -/\n"
            f"def Covered{number}{binders} : Prop :=\n  "
            + (write(self.covered) if self.covered is not None else "True"),
            decidable(f"Covered{number}", binders, on, long, self.terms),
            f"/-- What is true once such a call has returned. -/\ndef Returned{number}{binders}{left} : Prop :=\n  "
            + (write(self.ensures) if self.ensures is not None else "True"),
            decidable(f"Returned{number}", binders + left, f"{on}{f' {RESULT}' if returns else ''} {AFTER}", long, self.terms),
            *thrown,
            f"/-- How such a call may end, and what it leaves in memory. -/\n"
            f"def Answer{number}{binders} (answer' : CxxModel.Outcome CxxModel.Val) : Prop :=\n  match answer' with\n"
            f"  | .ok {value} {AFTER} => {ends}\n"
            + (f"  | .threw _ {AFTER} => {failed}{f' ∧ Raised{number}{on} {AFTER}' if thrown else ''}\n" if self.throws else "")
            + (f"  | .aborted place' {AFTER} => place' = \"{self.symbol}\" ∧ {failed}\n" if self.ends else "")
            + "  | _ => False",
            f"/-- The description of {about}. A call that is not covered may do anything"
            f"{f', and so may one that {open_ways}' if possible else ''}. -/\n"
            f"def Outside{number}{library} (ext' : {EXT}) : Prop :=\n {each} ∀{inputs}, Covered{number}{on} →\n"
            f"    {possible}Answer{number}{on} (ext' {named} [{values}] {BEFORE})",
        )

    def possible(self, number: int) -> tuple[tuple[str, str], ...]:
        """Name and Lean text of what a stand-in has to show besides ``Outside<number>``, after ``definitions``.

        A function that returns or throws meets a description that contradicts itself about the return, by never
        returning. A statement would then hold for code that is wrong after the return. So every covered call must be
        able to end either way, unless a condition on the call itself rules that out, such as ``old(kind(arg1)) = array``.
        Such a condition must be true of some covered call, or it would rule out every one.
        """
        if not (self.throws or self.ends):
            return ()
        words = self.words
        taken = "".join(f" ({name} : {lean_type(kind)})" for name, kind in self.signature.parameters)
        pointer = lean_type("Ptr")
        some = f" ∀{''.join(f' ({name} : {pointer})' for name, _ in self.some)}," if self.some else ""
        on = f" {words.variable} {BEFORE}" + "".join(f" {name}" for name, _ in (*self.signature.parameters, *self.some))
        value, free = ("value'", "(value' : CxxModel.Val) ") if self.signature.result != "Unit" else (".unit", "")
        rows = []
        for name, term, way, left, answer in (
                ("Returns", self.ensures, "return", f"{free}({AFTER} : {MEM})", f".ok {value} {AFTER}"),
                ("Throws", self.thrown, "throw", f"(place' : {pointer}) ({AFTER} : {MEM})", f".threw place' {AFTER}")):
            if term is None:
                continue
            known = self._about_the_call(term)
            if known:
                found = "".join(f" ({name} : {lean_type(kind)})" for name, kind in (
                    *self.signature.parameters, *((name, "Ptr") for name, _ in self.some)))
                rows.append((f"Some{name}{number}", (
                    f"/-- Some covered call meets what the description says about the calls that {way}. -/\n"
                    f"def Some{name}{number} ({words.variable} : {words.module}.Meaning) : Prop :=\n"
                    f"  ∃ ({BEFORE} : {MEM}){found},\n    Covered{number}{on} ∧ {lean_condition(both(*known))}")))
            rows.append((f"{name}{number}", (
                f"/-- Each covered call can {way}{', if what the description says about the call itself is true' if known else ''}. -/\n"
                f"def {name}{number} ({words.variable} : {words.module}.Meaning) : Prop :=\n"
                f"  ∀ ({BEFORE} : {MEM}){taken}, ∃ {left},{some}\n    Covered{number}{on} →"
                + (f" {lean_condition(both(*known))} →" if known else "") + f"\n    Answer{number}{on} ({answer})")))
        return tuple(rows)

    def _about_the_call(self, term: Term) -> tuple[Term, ...]:
        """The parts of a condition that the call cannot influence, as conditions on the memory before it."""
        keeps = not (self.changes or self.made or self.altered or self.ended)
        return tuple(under(tuple(renamed(item, True) for item in given), renamed(row, True)) for given, row in _told(term)
                     if not any(_needs_the_call(item) or reads_memory_after(item) and not keeps for item in (*given, row)))

    def _memory(self, creates: bool) -> str:
        """The memory before the call, with everything the call may change taken from the memory after it."""
        memory = BEFORE
        for start, size, when in self.changes:
            what = f"taken' {memory} {AFTER}" if when is None else f"takenIf' {memory} {AFTER} (decide ({lean_condition(when)}))"
            memory = f"({what} {lean(start)} {lean(size)})"
        for row in (*self.made, *self.altered, *self.ended):
            memory = f"(taken' {memory} {AFTER} {lean(row.args[0])} {self.words.extent(row)})"
        for row in (*self.altered, *self.ended):
            memory = f"(CxxObjects.privately {memory} {AFTER} {self.words.owned(row)})"
        memory = self.frame.around(memory)
        return f"(grown' {memory} {AFTER})" if creates else memory

    # What it says

    def reading(self) -> Iterator[str]:
        name, library = self.symbol, self.words.terms
        taken = [f"{row} ({kind_words(kind)})" for row, kind in self.signature.parameters]
        yield (f"{name} {f'belongs to {library.name} {library.version}, which is described and not modeled' if self.meaning else 'is outside the model'}. "
               f"It is called by {', '.join(self.callers)}, compiled as {self.signature.compiled}"
               f"{', with arguments ' + ', '.join(taken) if taken else ''}. A compiled type does not tell which integers are signed.")
        if self.some:
            yield (f"A call to {name} is covered if there is {' and '.join(f'a {kind} {row}' for row, kind in self.some)} for which "
                   "the following is true. What is said about it then holds for each one for which it is.")
        yield (f"The description covers every call to {name}." if self.covered is None else
               f"The description covers a call to {name} only if this is true when it is made: {say(self.covered)}. "
               f"In the exact notation: {show(self.covered)}")
        ranges = [f"the {say(size)} bytes at {say(start)}" + (f" (only if {say(when)} when it is called)" if when is not None else "")
                  for start, size, when in self.changes]
        ranges += [f"the memory for a new {row.kind} at {say(row.args[0])}" for row in self.made]
        ranges += [f"{self.words.said(row)} with {'their' if row.several else 'its'} private memory"
                   for row in (*self.altered, *self.ended)]
        listed = bool(ranges)
        ranges += filter(None, (self.frame.words,))
        changed = f"may change {', '.join(ranges)}, to anything, and nothing else" if ranges else "changes no memory"
        way = " or throws an exception" if self.throws else " or ends the program there" if self.ends else ""
        yield (f"A covered call to {name} returns{way}, without undefined behaviour. It "
               f"{changed}. "
               f"It {'may create' if self.creates else 'creates no'} new objects"
               + (" and releases nothing outside that private memory. How much it allocates is not known"
                  if self.creates else "") + ".")
        if (spared := self.frame.spared(name, listed)) is not None:
            yield spared
        for row in self.ended:
            yield f"Once {name} has returned there is no {row.kind} at {say(row.args[0])} any more. Any use of it is not covered."
        if self.ends:
            yield (f"If {name} ends the program, no code after the call runs. A statement accepts that only if it says that the "
                   "program may stop. Otherwise such an end makes it false.")
        yield (f"Nothing is assumed about what {name} returns{' or writes' if ranges else ''}." if self.ensures is None else
               f"Once {name} has returned, this is true: {say(self.ensures, False)}. In the exact notation: "
               f"{show(self.ensures, False)}")
        if self.throws:
            yield (f"Once {name} has thrown an exception, "
                   + (f"this is true: {say(self.thrown, False)}. In the exact notation: {show(self.thrown, False)}"
                      if self.thrown is not None else "nothing is known about what it may change."))
        yield (f"{name} may do anything these limits allow, and equal calls may get different answers wherever they leave "
               "room. A call that is not covered, or that is compiled with types not listed here, may do anything at all, so "
               "the statement is false if one can be reached.")
        if self.says and not self.meaning:
            ways = {"ensures": "return", "thrown": "throw an exception"}
            yield (f"The same goes for a covered call to {name} that could not "
                   f"{' or could not '.join(ways[word] for word in self.says)} as described.")

    def warnings(self, unset: bool = False) -> Iterator[str]:
        """What a reader has to check. ``unset``: whether the claim is about data that was never set."""
        name, named = self.symbol, parameters_of(self.covered) if self.covered is not None else frozenset()
        loose = [row for row, kind in self.signature.parameters if kind == "Ptr" and row not in named]
        if loose:
            yield (f"Nothing is required of {' and '.join(loose)} of {name}. A call that passes a null, released or "
                   "wrong pointer, or too little memory, there is assumed to be harmless.")
        if unset and self.unstated:
            yield only_written(name, self.unstated)
        if self.ensures is not None and self.signature.result != "Unit" and (
                row := pins_output(both(*required(self.ensures)))) is not None and row.op != "→":
            yield (f"The description of {name} ties its answer to exact values: {show(row, False)}. Where that leaves one value, "
                   "the same call with the same memory always gets the same answer. Check that it really does.")


def read_outside(assumption_id: str, signature: Signature, callers: tuple[str, ...], text: str,
                 variables: Iterable[ModelVariable] = (), code: Code = Code(),
                 functions: tuple[str, ...] = ()) -> Outside | LibraryCall:
    """The description of a function whose library has no words of its own. Raises ``ExpressionError``."""
    words = LibraryWords.shared()
    first, *rows = (row.split() for row in text.split(";"))
    if first[:2] == ["for", "some"] or any(row[:1] in (["makes"], ["alters"], ["ends"], ["thrown"]) for row in rows) or any(
            name in words.readers for name in _CALLED.findall(text)):
        return LibraryCall.read(assumption_id, signature, callers, text, words, variables, code)
    return Outside.read(assumption_id, signature, callers, text, variables, code, functions)


def _and(rows: Iterable[str]) -> str:
    return " or that ".join(rows)


def _thing(word: str, text: str, scope: Scope, words: LibraryWords) -> Thing:
    term = clause(word, condition, text, scope)
    if term.op != "fact" or term.meaning is None or not words.is_object(term.name) or not term.before:
        raise ExpressionError(f"{word}: {text} is no object; write it as "
                              f"{words.objects[0].name if words.objects else 'string'}(p)")
    return Thing.of(term)


def _change(text: str, scope: Scope, words: LibraryWords) -> tuple[Term, Term, Term | None]:
    span, _, only = text.partition(" if ")
    start, size = clause("changes", region, span, scope)
    when = clause("changes", condition, only, scope) if only else None
    if when is not None and len(truth(when)) == 1:
        raise ExpressionError(f"changes: {show(when)} is {'always' if True in truth(when) else 'never'} true, so it is no condition")
    if when is not None and any(row.op == "fact" and (row.name in (*BROKEN, "inside", "apart", "distinct", "disjoint")
                                                      or words.is_object(row.name)) for row in when.walk()):
        raise ExpressionError(f"changes: {show(when)} says which memory is there. As a condition it would make a call with a "
                              "wrong pointer harmless, so it belongs in 'requires'")
    return start, size, when


def _when(when: Term | None) -> tuple[Term, ...]:
    return () if when is None else (when,)


def _aligned(words: LibraryWords, thing: Thing) -> Term:
    return Term("fact", Sort.CONDITION, (thing.args[0], number(words.layout(thing.kind).align)), name="aligned")


def _apart(words: LibraryWords, made: tuple[Thing, ...], altered: tuple[Thing, ...],
           changes: tuple[tuple[Term, Term, Term | None], ...], used: list[tuple[Thing, tuple[Term, ...]]]) -> Iterator[Term]:
    """That what a call changes has no memory in common with anything else it uses.

    Two plain ranges may overlap, as for every other function. A use that starts where a change does is about the
    same object.
    """
    changed = [*((Thing("", (row.args[0], number(words.size(row.kind)))), (), True) for row in made),
               *((row, (), True) for row in altered),
               *((Thing("", (start, size)), _when(when), False) for start, size, when in changes)]
    for at, (thing, given, whole) in enumerate(changed):
        for other, when, also in changed[at + 1:]:
            if whole or also:
                yield under((*given, *when), words.clear(thing, other))
        for other, when in used:
            if (whole or words.is_object(other.kind)) and other.args[0] != thing.args[0]:
                yield under((*given, *when), words.clear(thing, other))


def _told(term: Term, given: tuple[Term, ...] = ()) -> Iterator[tuple[tuple[Term, ...], Term]]:
    """What the condition says, one by one, and under which conditions."""
    for row in required(term):
        if row.op == "→":
            yield from _told(row.args[1], (*given, *required(row.args[0])))
        else:
            yield given, row


def _needs_the_call(term: Term) -> bool:
    """Whether it is about the result, or compares memory before and after the call."""
    return any(row.op == "result" or row.op == "fact" and (row.meaning or FACTS[row.name]).after_only for row in term.walk())


def _joined(words: LibraryWords, there: Mapping[Thing, tuple[Term, ...]], kept: tuple[Term, ...],
            said: Iterable[tuple[tuple[Term, ...], Term]]) -> Term:
    """What is added about the objects, and what the author says beyond their being valid."""
    known = {(given, words.valid(row, False)) for row, given in there.items()}
    return both(*dict.fromkeys((*kept, *(under(given, term) for given, term in said if (given, term) not in known
                                         and ((), term) not in known))))


def _kept(words: LibraryWords, there: Mapping[Thing, tuple[Term, ...]], old: tuple[Thing, ...]) -> tuple[Term, ...]:
    """The objects are valid after the call, own nothing that was foreign to it, and share nothing."""
    rows = tuple(there.items())
    return (*(under(given, words.gained(row, old)) for row, given in rows),
            *(under(given, words.distinct(row, False)) for row, given in rows if row.several),
            *(under(tuple(dict.fromkeys((*given, *also))), words.clear(row, other, False))
              for at, (row, given) in enumerate(rows) for other, also in rows[at + 1:]))
