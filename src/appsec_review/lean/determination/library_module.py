"""The Lean module of a described library, and the statement that its descriptions can all be true.

The module has the type ``Meaning``. A value of it says where valid objects of the library are, what they own and
what the answers to the questions are. ``Lawful`` is what holds for each value a statement is about: valid objects
have their bytes, own live heap memory of their own, and stay as they are while nothing changes these. ``Rich`` says
that objects can have every combination of answers.

The statement about the stand-in then is: some meaning and some behaviour of the library's functions are lawful, meet
every description in the file, and are rich. Descriptions that contradict each other, even if only for some contents,
make it false. For a function that returns or throws, each of the two has to be possible, so that it cannot meet a
contradiction about one by always doing the other. The stand-in's functions change no variable of the program, which is
more than any statement assumes about the real ones. A decision may rest on the descriptions only if the statement is
proved, for exactly this text.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, replace
from functools import lru_cache
import hashlib
from pathlib import Path
import re

from .expressions import DOUBLE, ExpressionError, Scope, is_long
from .helper_module import NAMESPACE, shared_modules
from .libraries import LibraryDescriptions, LibraryQuestion, LibraryUse
from .library_calls import LibraryCall
from .library_words import LibraryWords
from .model import RegisterLayout
from .outside import EXT, Signature
from .proposition import StatementModule, LeanStatement
from .vocabulary import AnswerKind

SUPPORT = Path(__file__).resolve().parent / "support"
OBJECTS, MAPS = "CxxObjects", "CxxMaps"
_ROOT = "Library"
_MEMORY, _POINTER, _OWNS = "CxxModel.Mem", "CxxModel.Ptr", "CxxObjects.Owns"
_PLAIN = {"text": "List (BitVec 8)", "number": "Int", "pointer": _POINTER}


@dataclass(frozen=True, slots=True)
class LibraryModule:
    """The words of a library, and the Lean text that defines them."""

    words: LibraryWords
    source: str

    @property
    def name(self) -> str:
        return self.words.module

    def reading(self) -> str:
        """``Lawful`` in words."""
        kinds = " and ".join(f"{row.name} ({row.cxx})" for row in self.words.objects)
        return (f"Objects of {self.words.terms.title}, of type {kinds}, are not modeled. Which of them are valid, which "
                "memory belongs to one, and what it holds is not known. A valid object has all of its bytes and owns "
                "only live heap memory, which it is not in itself. As long as neither its bytes nor that memory changes, it "
                "stays valid and holds the same. The statement is about everything that fits this and the conditions "
                "listed here.")


def described_libraries(uses: Iterable[LibraryUse]) -> tuple[LibraryModule, ...]:
    """The libraries with words of their own. The functions of any other are described by what they do to memory."""
    return tuple(library_module(use) for use in uses if use.terms is not None and (use.terms.types or use.terms.questions))


def libraries_behind(statement: LeanStatement, uses: Iterable[LibraryUse]) -> tuple[str, ...]:
    """The IDs of the libraries whose descriptions the statement assumes. Each has to be shown possible."""
    needed = {row.name for row in statement.modules}
    return tuple(row.words.library_id for row in described_libraries(uses) if row.name in needed)


def about_contents(statement: LeanStatement) -> bool:
    """Whether the statement is about every possible content of some library's objects, so that no input decides it."""
    return any(row.name.startswith(f"{_ROOT}.") for row in statement.modules)


def shared_imports(shared: bool, *texts: str) -> tuple[str, ...]:
    """Which of ``OBJECTS`` and ``MAPS`` such Lean text has to import itself. A module of a library brings ``OBJECTS``."""
    return (*((OBJECTS,) if shared else ()), *((MAPS,) if any(f"{MAPS}." in text for text in texts) else ()))


def lean_modules(libraries: Iterable[LibraryModule], *, shared: bool = False, maps: bool = False) -> tuple[StatementModule, ...]:
    """What a statement about these libraries has to be compiled with.

    With ``shared`` it uses ``OBJECTS`` in any case, and with ``maps`` also ``MAPS``."""
    rows = (*((StatementModule(MAPS, _text(MAPS)),) if maps else ()), *(StatementModule(row.name, row.source) for row in libraries))
    return (StatementModule(OBJECTS, _objects()), *rows) if rows or shared else ()


def scope_with(libraries: tuple[LibraryModule, ...], parameters: tuple[tuple[str, str], ...],
               result: str | None = None, *, variables: tuple[str, ...] = (), functions: tuple[str, ...] = (),
               registers: tuple[RegisterLayout, ...] = (), named: tuple[tuple[str, int], ...] = ()) -> Scope:
    """What a condition can name: no parameter that is a ``double``. Raises ``ExpressionError`` if two libraries share a word."""
    doubles = tuple(name for name, kind in parameters if kind == DOUBLE)
    first, *others = (row.words for row in libraries) if libraries else (LibraryWords.shared(),)
    return replace(first.along_with(others).scope(tuple(row for row in parameters if row[1] != DOUBLE), result, variables,
                                                  functions), registers=registers, unnamed=doubles, named=named)


@lru_cache(maxsize=64)
def library_module(use: LibraryUse) -> LibraryModule:
    """The module's name contains a digest of its text and of the definitions it uses, so equal names mean equal text."""
    identifier = re.sub(r"\W+", "_", use.library_id)
    draft = _source(LibraryWords.of(use, f"library_{identifier}'", f"{_ROOT}.@"))
    digest = hashlib.sha256("\0".join((support_sha256(), draft)).encode()).hexdigest()
    words = LibraryWords.of(use, f"library_{identifier}'", f"{_ROOT}.of_{identifier}_{digest[:12]}")
    return LibraryModule(words, _source(words))


def _text(module: str) -> str:
    return (SUPPORT / f"{module}.lean").read_text(encoding="utf-8")


def _objects() -> str:
    return _text(OBJECTS)


def support_sha256() -> str:
    return hashlib.sha256(_objects().encode()).hexdigest()


def stand_in_statement(library: LibraryDescriptions, use: LibraryUse) -> LeanStatement:
    """Raises ``ExpressionError`` if a description has no exact meaning for the types its functions are compiled with."""
    if use.sha256 != library.identity_sha256 or use.terms != library.terms.pinned:
        raise ExpressionError(f"the contract does not use this version of library {library.library_id}")
    module = library_module(use)
    # There is no other library here, and a short name keeps the statement of a large library within its limit.
    words = replace(module.words, variable="library'")
    calls: list[tuple[LibraryCall, tuple[str, ...]]] = []
    for row in library.functions:
        kinds: dict[str, list[str]] = {}
        for item in row.symbols:
            kinds.setdefault(item.compiled, []).append(item.symbol)
        for kind, symbols in kinds.items():
            try:
                call = LibraryCall.read(row.entry_id, Signature.of(symbols[0], kind), (), row.lean_expr, words, code=None)
            except ExpressionError as error:
                raise ExpressionError(f"{row.entry_id}: {error}") from error
            calls.extend([(call, tuple(symbols))] if not call.ends else [
                (LibraryCall.read(row.entry_id, Signature.of(symbol, kind), (), row.lean_expr, words, code=None), (symbol,))
                for symbol in symbols])
    parts = [f"open {NAMESPACE}"]
    met = [f"Outside{number} {words.variable} ext'" for number in range(len(calls))]
    for number, (call, symbols) in enumerate(calls):
        parts.extend(call.definitions(number, is_long(call.terms), symbols=symbols))
        for name, text in call.possible(number):
            parts.append(text)
            met.append(f"{name} {words.variable}")
    parts.append(f"/-- Something meets all of these descriptions together, whatever the objects hold. -/\n"
                 f"def statement : Prop :=\n  ∃ ({words.variable} : {module.name}.Meaning) (ext' : {EXT}),\n"
                 f"    {module.name}.Lawful {words.variable} ∧ {module.name}.Rich {words.variable} ∧\n    " + " ∧\n    ".join(met))
    body = "\n\n".join(parts)
    shared = shared_modules(body)
    own = shared_imports(False, body)
    imports = ("CxxModel", *(row for row, _ in shared), *own, module.name)
    head = "".join(f"import {row}\n" for row in imports)
    name = f"StandIn.{module.name.partition('.')[2]}_{hashlib.sha256((head + body).encode()).hexdigest()[:16]}"
    return LeanStatement(name, f"{name}.statement", imports,
                         f"{head}\nset_option autoImplicit false\nset_option linter.unusedVariables false\n"
                         "set_option maxRecDepth 10000\nset_option synthInstance.maxSize 10000\n"
                         f"set_option synthInstance.maxHeartbeats 200000\n\nnamespace {name}\n\n{body}\n\nend {name}\n",
                         (*(StatementModule(*row) for row in shared), *lean_modules((module,), maps=MAPS in own)))


def _source(words: LibraryWords) -> str:
    terms = words.terms
    answers = [f"inductive {row.name}_answer' where\n  | {' | '.join(f'{name}{chr(39)}' for name in row.values)}\n"
               "deriving DecidableEq, Repr" for row in terms.questions if row.values is not None]
    fields = [*((f"/-- What the {row.name} at a pointer owns, if a valid one is there. -/",
                 f"{row.name}' : {_MEMORY} → {_POINTER} → Option {_OWNS}") for row in words.objects),
              *((f"/-- {_comment(row.meaning)} -/",
                 f"{row.name}' : {' → '.join((_MEMORY, *(_type(words, item.type) for item in row.parameters), _answer(row)))}")
                for row in terms.questions)]
    laws = [law for row in words.objects for law in (
        f"{row.name}_solid' : ∀ m p o, l.{row.name}' m p = some o → {OBJECTS}.Solid m p {_place(words, row.name)} o",
        f"{row.name}_same' : ∀ m a p o, l.{row.name}' m p = some o → {OBJECTS}.Same m a p {_place(words, row.name)} o →\n"
        f"    l.{row.name}' a p = some o")]
    laws += [_stays(words, row) for row in terms.questions]
    rich = [_rich(words, row.name) for row in words.objects]
    left = [row.name for row in terms.questions if not _free(words, row)]
    note = (f" It says nothing about {', '.join(left)}, whose answers are pointers or depend on more than one object or value."
            if left else "")
    return "\n\n".join((
        f"import {OBJECTS}\n/-! Objects of {_comment(terms.title)}. What is in them and how they are stored is not known. -/",
        "set_option autoImplicit false\nset_option linter.unusedVariables false",
        f"namespace {words.module}", *answers,
        "/-- Which objects are valid, what they own, and what is known about their contents. -/\nstructure Meaning where\n  "
        + "\n  ".join(line for field in fields for line in field),
        "/-- A valid object has its bytes and owns live heap memory that it is not in itself. As long as both stay as they\n"
        "are, it is valid, owns the same, and gives the same answers. -/\nstructure Lawful (l : Meaning) : Prop where\n  "
        + "\n  ".join(laws),
        "/-- Wherever there is room for an object, there can be one with any answers to the questions about its contents."
        f"{note} -/\ndef Rich (l : Meaning) : Prop :=\n  " + " ∧\n  ".join(rich),
        f"end {words.module}\n"))


def _place(words: LibraryWords, name: str) -> str:
    return f"{words.sizes[name].bytes} {words.sizes[name].align}"


def _type(words: LibraryWords, kind: str) -> str:
    return _PLAIN.get(kind) or (_POINTER if words.is_object(kind) else "List CxxModel.Byte")


def _answer(asked: LibraryQuestion) -> str:
    if asked.values is not None:
        return f"{asked.name}_answer'"
    return {AnswerKind.TRUTH: "Bool", AnswerKind.NUMBER: "Nat", AnswerKind.POINTER: _POINTER,
            AnswerKind.BITS: "BitVec 64", AnswerKind.DOUBLE: f"CxxModel.{DOUBLE}"}[asked.result]


def _stays(words: LibraryWords, asked: LibraryQuestion) -> str:
    """An answer stays the same as long as the objects it is about do."""
    names = [f"x{number}" for number in range(len(asked.parameters))]
    objects = [(number, row.type) for number, row in enumerate(asked.parameters) if words.is_object(row.type)]
    owned = "".join(f" o{number}" for number, _ in objects)
    given = " ".join(f"l.{kind}' m x{number} = some o{number} → {OBJECTS}.Same m a x{number} {_place(words, kind)} o{number} →"
                     for number, kind in objects)
    return (f"{asked.name}_same' : ∀ m a {' '.join(names)}{owned}, {given}\n"
            f"    l.{asked.name}' a {' '.join(names)} = l.{asked.name}' m {' '.join(names)}")


def _free(words: LibraryWords, asked: LibraryQuestion) -> bool:
    """Whether objects can be asked to give any answer: the question is about the contents of one object."""
    kinds = [row.type for row in asked.parameters]
    return asked.result is not AnswerKind.POINTER and sum(map(words.is_object, kinds)) == 1 and all(
        words.is_object(kind) or kind in ("text", "number") for kind in kinds)


def _rich(words: LibraryWords, name: str) -> str:
    given, met = [], []
    for asked in words.terms.questions:
        kinds = [row.type for row in asked.parameters]
        if name not in kinds or not _free(words, asked):
            continue
        others = [number for number, kind in enumerate(kinds) if kind != name]
        if not others:
            given.append(f"({asked.name} : {_answer(asked)})")
            met.append(f"l.{asked.name}' a p = {asked.name}")
            continue
        # A table with the answers for some texts or numbers. The first row for one of them counts.
        key = " × ".join(_type(words, kinds[number]) for number in others)
        at = ["r.1"] if len(others) == 1 else [
            "r.1" + ".2" * place + (".1" if place < len(others) - 1 else "") for place in range(len(others))]
        args = " ".join("p" if kind == name else at[others.index(number)] for number, kind in enumerate(kinds))
        given.append(f"({asked.name} : List (({key}) × {_answer(asked)}))")
        met.append(f"(∀ r ∈ {asked.name}, {asked.name}.lookup r.1 = some r.2 → l.{asked.name}' a {args} = r.2)")
    held = "".join(f" ∧\n      {row}" for row in met)
    return (f"(∀ {' '.join((*given, f'(m : {_MEMORY})', f'(p : {_POINTER})'))}, {OBJECTS}.room m p {_place(words, name)} = true →\n"
            f"    ∃ a, {OBJECTS}.Step m a [(p, {words.size(name)})] [] ∧ (l.{name}' a p).isSome = true{held})")


def _comment(text: str) -> str:
    return " ".join(text.replace("-/", "- /").replace("/-", "/ -").split())
