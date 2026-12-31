"""What one version of a library documents, stated once for every contract whose code calls it.

A project does not prove what third-party code does. It assumes that the code works as documented, and
a fault in it is handled by an upgrade or a workaround. These records hold that assumption in one place
for each library and version, so that it is judged once and an upgrade reopens what rests on it.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, replace
import hashlib
import re
from typing import Any, ClassVar

from appsec_review.storage.atomic import canonical_json_sha256

from ._fields import Document, Fields, optional_field, plain, unique_by
from .identity import DocumentRef, FileRef
from .library_names import only_library_names
from .vocabulary import AnswerKind, AuthorKind, ThirdPartyKind, TypeForm

LIBRARY_DESCRIPTIONS_SCHEMA = "appsec-review/lean-library-descriptions/1"

# What a question can be asked about besides the library's own types.
PLAIN_PARAMETERS = frozenset({"text", "number", "pointer"})
LIMIT_PREFIX = "limit:"
# The folder of the stand-ins' Lean files.
STAND_INS = "data/lean/stand_ins"
_STAND_IN_FILE = re.compile(rf"{STAND_INS}/(?:[A-Za-z][A-Za-z0-9_]{{0,99}}/){{0,6}}[A-Za-z][A-Za-z0-9_]{{0,99}}\.lean")
_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_'!?]*")
_COMPILED = re.compile(r"[^()\s][^()]* \([^()]*\)")


def outside_id(prefix: str, symbol: str) -> str:
    """The ID of the assumption that stands for the function with this linkage name."""
    if len(symbol) > 150 or re.search(r"[^A-Za-z0-9._:@/+-]", symbol):
        symbol = f"{re.sub(r'[^A-Za-z0-9_]+', '-', symbol)[:120]}-{hashlib.sha256(symbol.encode()).hexdigest()[:10]}"
    return f"{prefix}:{symbol}"


def limit_assumption_id(library_id: str, limit_id: str) -> str:
    """The ID of the assumption that stands for a limit of a library's descriptions."""
    return f"{LIMIT_PREFIX}{library_id}/{limit_id}"


def without_type(assumption_id: str) -> str:
    """The ID without the ending that tells two compiled types of one symbol apart."""
    return re.sub(r"/[0-9a-f]{10}$", "", assumption_id)


def may_end(lean_expr: str | None) -> bool:
    """Whether the description of a call says that the program may end there instead of a return."""
    return (lean_expr or "").partition(";")[0].split() == ["returns", "or", "ends"]


def changes_elsewhere(lean_expr: str | None) -> bool:
    """Whether the description of a call says that it changes memory to which none of its arguments leads."""
    return any(part.split() == ["changes", "elsewhere"] for part in (lean_expr or "").split(";"))


def keeps_variables(lean_expr: str | None) -> bool:
    """Whether the description of a call says that it leaves every variable of the program as it is."""
    return any(part.split() == ["keeps", "variables"] for part in (lean_expr or "").split(";"))


def _word(read: Fields, name: str) -> str:
    value = read.lean_name(name)
    if "." in value or len(value) > 100:
        raise read.fail(name, "must be one name of at most 100 characters")
    return value


@dataclass(frozen=True, slots=True)
class LibraryType:
    """A type of the library. An ``object`` is made and destroyed. A ``value`` is only its bytes."""

    name: str
    cxx: str
    form: TypeForm
    meaning: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> LibraryType:
        read = Fields(raw, where)
        result = cls(_word(read, "name"), read.text("cxx", 1000), read.enum("form", TypeForm), read.text("meaning"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class QuestionParameter:
    name: str
    type: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> QuestionParameter:
        read = Fields(raw, where)
        result = cls(_word(read, "name"), _word(read, "type"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class LibraryQuestion:
    """Something that can be asked of an object without knowing how it is stored, such as ``has(json, text)``.

    The answer is one of the names in ``values``, or otherwise what ``result`` says.
    """

    name: str
    parameters: tuple[QuestionParameter, ...]
    result: AnswerKind | None
    values: tuple[str, ...] | None
    meaning: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> LibraryQuestion:
        read = Fields(raw, where)
        result = cls(
            _word(read, "name"), read.items("parameters", QuestionParameter.from_mapping, limit=16, minimum=1),
            read.optional("result", lambda name: read.enum(name, AnswerKind)),
            read.optional("values", lambda name: read.scalars(name, "lean_name", limit=256, minimum=2)),
            read.text("meaning"))
        read.done()
        unique_by(result.parameters, lambda row: row.name, f"{where}.parameters")
        if (result.result is None) != (result.values is not None):
            raise ValueError(f"{where} requires either result or values")
        return result


@dataclass(frozen=True, slots=True)
class LibrarySymbol:
    """A compiled function and the type it is called with, as in ``i64 (ptr)``.

    The type is what a generated assumption says after "compiled as". A function with variable arguments
    has ``...`` in place of those, as in ``i32 (ptr, ...)``.
    """

    symbol: str
    compiled: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> LibrarySymbol:
        read = Fields(raw, where)
        result = cls(read.symbol("symbol"), _compiled(read))
        read.done()
        return result


def _compiled(read: Fields) -> str:
    text = read.text("compiled", 500)
    if not _COMPILED.fullmatch(text):
        raise read.fail("compiled", "must be a result and its parameters, as in 'i64 (ptr)'")
    return text


@dataclass(frozen=True, slots=True)
class InspectedUse:
    """One build of a library that uses a name although nothing may, and why that use changes nothing.

    Only ``sha256`` decides which file is meant. ``library`` is its name for whoever reads this.
    """

    library: str
    sha256: str
    why: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> InspectedUse:
        read = Fields(raw, where)
        result = cls(read.text("library", 200), read.sha256("sha256"), read.text("why"))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class UnusedName:
    """A function or variable that a program may not use, by its linkage name.

    Calling the function, taking its address and naming the variable are all uses. They count in the
    program's own code and in every library it links, apart from the builds in ``except``.
    """

    name: str
    inspected: tuple[InspectedUse, ...] = optional_field((), "except")

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> UnusedName:
        read = Fields(raw, where)
        result = cls(read.symbol("name"), read.optional(
            "except", lambda name: read.items(name, InspectedUse.from_mapping, limit=64)) or ())
        read.done()
        unique_by(result.inspected, lambda row: row.sha256, f"{where}.except")
        return result


def read_unused(read: Fields, name: str) -> tuple[UnusedName, ...]:
    rows = read.items(name, UnusedName.from_mapping, limit=256)
    unique_by(rows, lambda row: row.name, f"{read.where}.{name}")
    return rows


def read_undefined(read: Fields, name: str) -> tuple[str, ...]:
    return read.scalars(name, "symbol", limit=256)


@dataclass(frozen=True, slots=True)
class LibraryLimit:
    """Something that descriptions take for granted and no expression about one call can state.

    With names it is about the whole program, and code finds out whether it holds: nothing in the program may
    use a name in ``not_used``, and nothing that a program adds to the libraries of every program may define a
    name in ``not_defined``. Calling such a function is fine. Without names it is about the installation, and
    the independent check is asked about it.
    """

    limit_id: str
    statement: str
    documentation: str
    not_used: tuple[UnusedName, ...]
    not_defined: tuple[str, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> LibraryLimit:
        read = Fields(raw, where)
        result = cls(read.identifier("limit_id"), read.text("statement"), read.text("documentation"),
                     read_unused(read, "not_used"), read.optional("not_defined", lambda name: read_undefined(read, name)) or ())
        read.done()
        return result

    @property
    def searched(self) -> bool:
        """Whether code finds out if this holds."""
        return bool(self.not_used or self.not_defined)


@dataclass(frozen=True, slots=True)
class LibraryFunction:
    """What the documentation says about one function, or about several that differ only in a type argument.

    ``limits`` names the limits of the file that the description takes for granted. Its own words do not
    have to repeat them.
    """

    entry_id: str
    symbols: tuple[LibrarySymbol, ...]
    statement: str
    lean_expr: str
    documentation: str
    ends_by_exception: bool = optional_field(False)
    limits: tuple[str, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> LibraryFunction:
        read = Fields(raw, where)
        result = cls(
            read.identifier("entry_id"), read.items("symbols", LibrarySymbol.from_mapping, minimum=1), read.text("statement"),
            read.text("lean_expr"), read.text("documentation"),
            read.optional("ends_by_exception", read.boolean) or False,
            read.optional("limits", lambda name: read.scalars(name, "identifier", limit=64)) or ())
        read.done()
        if result.ends_by_exception and not may_end(result.lean_expr):
            raise read.fail("ends_by_exception", "needs an expression that starts with returns or ends")
        if changes_elsewhere(result.lean_expr):
            raise read.fail("lean_expr", "can't say 'changes elsewhere': which memory that is differs by contract")
        if keeps_variables(result.lean_expr):
            if not result.limits:
                raise read.fail("lean_expr", "says 'keeps variables', so limits must name what keeps the program's own code "
                                "out of such a call")
            if wrong := next((row.symbol for row in result.symbols if not only_library_names(row.symbol)), None):
                raise read.fail("symbols", f"says 'keeps variables' about {wrong}, which has a type of the program in it or "
                                "one that cannot be told apart from it. The library would run that type's code")
        return result


@dataclass(frozen=True, slots=True)
class StandIn:
    """Lean files that show that something satisfies all of the descriptions together.

    Each file may import those before it, and the last one has the theorem.
    """

    files: tuple[str, ...]
    theorem: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> StandIn:
        read = Fields(raw, where)
        result = cls(read.scalars("files", "path", minimum=1), read.lean_name("theorem"))
        read.done()
        if wrong := [name for name in result.files if not _STAND_IN_FILE.fullmatch(name)]:
            raise ValueError(f"{where}.files must be Lean files below {STAND_INS}, not {wrong[0]}")
        return result


@dataclass(frozen=True, slots=True)
class LibraryTerms:
    """The words that the descriptions of one library use. A contract that is in use carries a copy without ``stand_in``."""

    name: str
    version: str
    types: tuple[LibraryType, ...]
    questions: tuple[LibraryQuestion, ...]
    stand_in: StandIn | None

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> LibraryTerms:
        read = Fields(raw, where)
        result = cls(
            read.text("name", 200), read.text("version", 100), read.items("types", LibraryType.from_mapping, limit=256),
            read.items("questions", LibraryQuestion.from_mapping),
            read.optional("stand_in", lambda name: StandIn.from_mapping(read.take(name), f"{where}.{name}")))
        read.done()
        words = [*(row.name for row in result.types), *(row.name for row in result.questions)]
        if len(set(words)) != len(words) or not PLAIN_PARAMETERS.isdisjoint(words):
            raise ValueError(f"{where} gives a type or question the name of another one")
        known = {*PLAIN_PARAMETERS, *(row.name for row in result.types)}
        for row in result.questions:
            if unknown := sorted({item.type for item in row.parameters} - known):
                raise ValueError(f"{where} question {row.name} is about unknown types {unknown}")
        return result

    @property
    def title(self) -> str:
        return f"{self.name} {self.version}"

    @property
    def pinned(self) -> LibraryTerms:
        """What a contract pins and copies: everything but the stand-in, which changes no description."""
        return replace(self, stand_in=None)

    def used_in(self, expression: str) -> tuple[LibraryType | LibraryQuestion, ...]:
        """The types and questions that an expression names, and those which explaining them needs."""
        rows = {row.name: row for row in (*self.types, *self.questions)}
        found: set[str] = set()
        more = rows.keys() & set(_WORD.findall(expression))
        while more:
            found |= more
            more = {word for name in more for word in _WORD.findall(
                " ".join((rows[name].meaning, *(item.type for item in getattr(rows[name], "parameters", ())))))
                    if word in rows} - found
        return tuple(rows[name] for name in rows if name in found)

    def entry_sha256(self, entry_id: str, statement: str, lean_expr: str, documentation: str,
                     ends_by_exception: bool, limits: Iterable[LibraryLimit] = ()) -> str:
        """What a judgement about one entry is for, together with the limits that the entry names.

        The functions it stands for and their compiled types are not part of it, and neither is anything
        that it does not use.
        """
        entry = {
            "library": self.name, "version": self.version, "entry_id": entry_id, "statement": statement,
            "lean_expr": lean_expr, "documentation": documentation, "ends_by_exception": ends_by_exception,
            "terms": [plain(row) for row in self.used_in(f"{statement} {lean_expr}")]}
        if named := sorted(limits, key=lambda row: row.limit_id):
            entry["limits"] = [plain(row) for row in named]
        return canonical_json_sha256(entry)


@dataclass(frozen=True, slots=True)
class LibraryDescriptions(Document):
    """What the documentation of one library version says about the functions that analysed code calls.

    ``headers`` are the files that the descriptions were written from. Questions relate one call to
    another, so descriptions that use them could contradict each other, which would prove anything. No
    statement may rest on such a file without ``stand_in``. Descriptions without questions are about one
    call each, and one that no result can meet assumes nothing.

    The stand-in changes nothing about what the descriptions say, so it isn't part of the identity. A new
    one makes no contract outdated.

    ``limits`` has what some of the descriptions take for granted. Each becomes an assumption of its own
    in every contract that uses such a description.
    """

    SCHEMA: ClassVar[str] = LIBRARY_DESCRIPTIONS_SCHEMA

    library_id: str
    documentation: str
    origin: AuthorKind
    headers: tuple[FileRef, ...]
    terms: LibraryTerms
    functions: tuple[LibraryFunction, ...]
    limits: tuple[LibraryLimit, ...] = optional_field(())

    @classmethod
    def from_mapping(cls, raw: Mapping[str, Any]) -> LibraryDescriptions:
        read = Fields(raw, "library")
        read.schema(cls.SCHEMA)
        result = cls(
            read.identifier("library_id"), read.text("documentation"), read.enum("origin", AuthorKind),
            read.items("headers", FileRef.from_mapping), LibraryTerms.from_mapping(read.take("terms"), "library.terms"),
            read.items("functions", LibraryFunction.from_mapping, minimum=1),
            read.optional("limits", lambda name: read.items(name, LibraryLimit.from_mapping, limit=256)) or ())
        read.done()
        unique_by(result.headers, lambda row: row.path, "library.headers")
        unique_by(result.functions, lambda row: row.entry_id, "library.functions")
        limits = unique_by(result.limits, lambda row: row.limit_id, "library.limits").keys()
        named = {item for row in result.functions for item in row.limits}
        if named != limits:
            raise ValueError(f"library has {sorted(named ^ limits)} only in its limits or only in the entries that "
                             "name them")
        if long := [item for item in limits if len(limit_assumption_id(result.library_id, item)) > 200]:
            raise ValueError(f"library limits {sorted(long)} have an ID that is too long")
        symbols = [item.symbol for row in result.functions for item in row.symbols]
        if repeated := sorted({item for item in symbols if symbols.count(item) > 1}):
            raise ValueError(f"library describes {repeated[:5]} more than once")
        return result

    @property
    def identity_sha256(self) -> str:
        return canonical_json_sha256({**self.to_dict(), "terms": plain(self.terms.pinned)})

    @property
    def ref(self) -> DocumentRef:
        return DocumentRef.of(self.library_id, self)

    def entry_sha256(self, entry: LibraryFunction) -> str:
        return self.terms.entry_sha256(
            entry.entry_id, entry.statement, entry.lean_expr, entry.documentation, entry.ends_by_exception,
            (row for row in self.limits if row.limit_id in entry.limits))


@dataclass(frozen=True, slots=True)
class TypeSize:
    """How many bytes of a type carry meaning in the analysed build, and where such a value may start.

    For a type of the form ``value``, ``bytes`` ends with its last member, without the padding after it:
    a pointer and one byte are 9, not 16. Such a type with a gap between members cannot be described,
    because the bytes in the gap have no value to compare.
    """

    type: str
    bytes: int
    align: int

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> TypeSize:
        read = Fields(raw, where)
        result = cls(_word(read, "type"), read.integer("bytes", 1, 2**32), read.integer("align", 1, 4096))
        read.done()
        if result.align & (result.align - 1):
            raise ValueError(f"{where}.align must be a power of two")
        return result


@dataclass(frozen=True, slots=True)
class LibraryUse:
    """The descriptions a contract relies on, by ID and ``identity_sha256``.

    ``terms`` is null in the file an author writes. The contract that belongs to a model has them, so
    nothing that reads it needs the library's own file.
    """

    library_id: str
    sha256: str
    sizes: tuple[TypeSize, ...]
    terms: LibraryTerms | None = optional_field(None)

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> LibraryUse:
        read = Fields(raw, where)
        result = cls(
            read.identifier("library_id"), read.sha256("sha256"), read.items("sizes", TypeSize.from_mapping, limit=256),
            read.optional("terms", lambda name: LibraryTerms.from_mapping(read.take(name), f"{where}.{name}")))
        read.done()
        unique_by(result.sizes, lambda row: row.type, f"{where}.sizes")
        if result.terms is not None:
            result.check_sizes(result.terms)
        return result

    def check_sizes(self, terms: LibraryTerms) -> None:
        if unknown := sorted({row.type for row in self.sizes} - {row.name for row in terms.types}):
            raise ValueError(f"library {self.library_id} has no types {unknown}, whose sizes the contract gives")

    @property
    def stand_in_sha256(self) -> str:
        """What a proof about the stand-in is for. The proved statement contains the sizes of this build."""
        return canonical_json_sha256({"library": self.library_id, "sha256": self.sha256, "sizes": plain(
            tuple(sorted(self.sizes, key=lambda row: row.type)))})


@dataclass(frozen=True, slots=True)
class LibrarySource:
    """The entry of a library's descriptions that an assumption was copied from.

    ``compiled`` is the type that the entry gives for this function.
    """

    library_id: str
    entry_id: str
    sha256: str
    compiled: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> LibrarySource:
        read = Fields(raw, where)
        result = cls(read.identifier("library_id"), read.identifier("entry_id"), read.sha256("sha256"),
                     _compiled(read))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class BundledLibrary:
    """A copy of a library in the target's own repository that was compared with its releases.

    ``compared_with`` names those releases. ``changed`` lists the qualified names of the functions
    that differ from all of them, and these are the project's own code. So is a copy that nobody
    compared, and a folder's name alone says nothing: neither belongs in this list.
    """

    name: str
    version: str
    path: str
    compared_with: tuple[str, ...]
    changed: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> BundledLibrary:
        read = Fields(raw, where)
        result = cls(read.text("name", 200), read.text("version", 100), read.path("path"),
                     read.scalars("compared_with", "text", limit=64, minimum=1), read.scalars("changed", "text"))
        read.done()
        return result

    @property
    def title(self) -> str:
        return f"{self.name} {self.version}"

    def has_file(self, path: str) -> bool:
        return path.startswith(f"{self.path}/")

    def owns(self, path: str | None, qualified_name: str) -> bool:
        """Whether this function is the library's code, not the project's."""
        return path is not None and self.has_file(path) and qualified_name not in self.changed


def bundled_library(path: str | None, qualified_name: str, bundled: Iterable[BundledLibrary]) -> BundledLibrary | None:
    """The library that a function in the target's repository belongs to, if it is not the project's own."""
    return next((row for row in bundled if row.owns(path, qualified_name)), None)


@dataclass(frozen=True, slots=True)
class Package:
    name: str
    version: str
    purl: str

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> Package:
        read = Fields(raw, where)
        result = cls(read.text("name", 200), read.text("version", 200), read.text("purl", 1000))
        read.done()
        return result


@dataclass(frozen=True, slots=True)
class ThirdPartyCode:
    """A library that a decision trusts to work as documented, and the names that make this matter.

    ``name`` and ``version`` are those of the package that owns a linked file, or of the release that a
    bundled copy was compared with. ``path`` is that file in the build image, or the folder of the copy.
    """

    kind: ThirdPartyKind
    name: str
    version: str
    path: str
    purl: str | None
    names: tuple[str, ...]

    @classmethod
    def from_mapping(cls, raw: object, where: str) -> ThirdPartyCode:
        read = Fields(raw, where)
        result = cls(read.enum("kind", ThirdPartyKind), read.text("name", 200), read.text("version", 200),
                     read.text("path", 5000), read.optional("purl", lambda name: read.text(name, 1000)),
                     read.scalars("names", "symbol", minimum=1))
        read.done()
        if (result.purl is not None) is not (result.kind is ThirdPartyKind.LINKED):
            raise ValueError(f"{where} needs purl exactly for a linked library")
        return result

    @property
    def title(self) -> str:
        return f"{self.name} {self.version}"
