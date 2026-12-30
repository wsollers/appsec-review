"""Finds what a question about reachability lacks: every place in the source that has a name.

An answer that can't tell says what is missing, mostly a member, a global, a macro or a function. ``words`` takes the names
from it, and ``Places`` finds their lines in the reviewed source. Functions are found in the program store by ``reach_judgments``.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Sequence
from functools import lru_cache
from pathlib import PurePosixPath
import re
from typing import Any, NamedTuple

from appsec_review.review.line_owners import C_FAMILY
from appsec_review.review.reach_judgment_code import Code, Tokens, declared, is_enumerator, tokens as tokens_of

NAMED_FUNCTION_LINES = 40           # a function up to this long is shown whole around a line with the name
NAMED_CONTEXT = 4                   # lines before and after the line in a longer one
LINE_TOKENS = 8                     # a shown line takes at least about this much of a request
MACRO, TYPE, CONSTANT = "macro", "type", "constant"         # what a definition of a name can be

COMPILED = C_FAMILY | {".rs", ".java", ".kt", ".go", ".swift", ".cs", ".scala"}
SCRIPTS = frozenset((".py", ".sh", ".bash", ".bat", ".cmd", ".ps1", ".pl", ".rb", ".js", ".mjs", ".cjs", ".ts", ".lua", ".php"))
DOCUMENTS = frozenset((                              # text that no program runs or includes
    ".md", ".markdown", ".mdx", ".rst", ".adoc", ".asciidoc", ".txt", ".rtf", ".tex", ".log", ".csv", ".tsv", ".json", ".jsonl",
    ".json5", ".xml", ".xsd", ".yaml", ".yml", ".toml", ".lock", ".ini", ".css", ".scss", ".less", ".po", ".pot", ".pdf", ".license"))
DOCUMENT_NAMES = frozenset(("license", "licence", "copying", "readme", "changelog", "changes", "authors", "contributors", "notice"))
KEYWORDS = frozenset((
    "public", "private", "protected", "default", "else", "return", "new", "delete", "throw", "case", "goto", "if", "for", "while",
    "switch", "do", "const", "constexpr", "static", "inline", "virtual", "override", "final", "operator", "using", "template",
    "typename", "sizeof", "let", "mut", "pub", "fn", "extern", "typedef", "void", "int", "char", "bool", "float", "double",
    "true", "false", "nullptr", "break", "continue", "co_return", "await", "yield", "import", "package", "use"))
CODE_WORD = re.compile(                             # not an English word: a_b, aB, CName, name(, name::, `name`
    r"\w*(?:_|[a-z0-9][A-Z]|[A-Z]{2}[a-z])\w*|\w+(?=\(|::)|(?<=::)\w+|(?<=`)\w+")
_COMMENT_OR_TEXT = re.compile(r"""'(?:\\.|[^'\\])'|"(?:\\.|[^"\\])*"|//.*|/\*.*?(?:\*/|$)|^\s*\*(?=[\s/*]|$).*""")
_COMMENT = re.compile(r"""('(?:\\.|[^'\\])'|"(?:\\.|[^"\\])*")|//.*|/\*.*?(?:\*/|$)|^\s*\*(?=[\s/*]|$).*""")
_DEFINE = re.compile(r"^\s*#\s*define\s+(\w+)")
_TYPE_NAME = re.compile(r"\b(?:class|struct|enum|union|interface|trait|namespace|mod|type|const|static)\s+(?:class\s+|mut\s+)?"
                        r"(?:[A-Z][A-Z0-9_]+(?:\([^)]*\))?\s+)*(\w+)\s*(?=[{;=(]|:(?!:)|$|final\b|for\b)")
_FUNCTION_NAME = re.compile(r"^\s*(?:[\w:\[\]]+[\s*&]+)+?(?:\w+::)*(~?[A-Za-z_]\w*)\s*\(")
_VALUE_OR_TYPE = re.compile(r"=|(?<!:):(?!:)")      # comes after the declared name
_VARIABLE_NAME = re.compile(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*(?:[;{,]|$)")
_QUALIFIED = re.compile(r"~?[A-Za-z_]\w*(?:(?:::|->|\.)~?[A-Za-z_]\w*)*")
_NEW_TYPE = re.compile(r"\b(?:class|struct|union|enum|interface|trait)\s+(?=\w[^()]*$|\w+\([^)]*\)\s*\w[^()]*$)")
_BEFORE_VARIABLE = re.compile(r"(\w+|[>}])[\s*&]*$")
_AFTER_VARIABLE = re.compile(r"\s*(?:\[|[;,{(:]|=(?!=)|$)")
_USED_AS_VARIABLE = re.compile(r"\s*(?:\[[^\]]*\]\s*)*(?:=(?!=)|[-+*/%&|^]=|<<=|>>=|\+\+|--|->|\.(?!\.)|\[)")
_NOT_A_TYPE = frozenset((       # a name after one of these is no variable that the line declares
    "class", "struct", "enum", "union", "typename", "typedef", "using", "const", "volatile", "public", "private", "protected", "virtual",
    "new", "return", "static", "else", "case", "goto", "delete", "throw", "sizeof", "extern", "friend", "inline", "namespace", "final"))
_LEADS_ON = frozenset(("return", "else", "case", "goto", "delete", "throw", "new", "co_return"))    # what follows is no declaration


def suffix(path: str) -> str:
    return PurePosixPath(path).suffix.casefold()


def may_be_code(path: str) -> bool:
    """Whether the file isn't known to be only documentation or data. Code has many suffixes: ``.inc``, ``.def``, ``.y``, ``.hlsl``."""
    file = PurePosixPath(path)
    return file.name == "CMakeLists.txt" or not (file.suffix.casefold() in DOCUMENTS or file.name.casefold() in DOCUMENT_NAMES)


def code_of(text: str) -> str:
    """A line without its comments and the content of its strings."""
    return _COMMENT_OR_TEXT.sub(lambda match: '""' if match[0][0] in "\"'" else " ", text)


def without_comment(text: str) -> str:
    return _COMMENT.sub(lambda match: match[1] or " ", text)


def whole_word(name: str, part: str = r"\w") -> re.Pattern[str]:
    """The name as a whole word. ``part`` is what a longer name can go on with."""
    return re.compile(rf"(?<!{part}){re.escape(name)}(?!{part})")


def declared_names(text: str) -> list[str]:
    """What a line outside any function declares. Empty if the line doesn't show that."""
    if match := _DEFINE.match(text):
        return [match[1]]
    text = _COMMENT_OR_TEXT.sub(" ", text)
    if text.lstrip().startswith("#"):
        return []
    before = None
    while before != text:                               # template arguments
        before, text = text, re.sub(r"<[^<>]*>", " ", text)
    if match := _TYPE_NAME.search(text):
        names = [match[1]]
    elif (match := _FUNCTION_NAME.match(text)) and not {"return", "else", "new", "throw"} & set(text.split()):
        names = [match[1]]
    else:
        text = _VALUE_OR_TYPE.split(text)[0].rstrip()
        names = [] if "(" in text else _VARIABLE_NAME.findall(text)
    return [name for name in dict.fromkeys(names) if name not in KEYWORDS]


def words(reason: str) -> list[str]:
    """The names in a sentence that are code, in its order: ``Class::name`` as it stands, of ``object->name`` the last part."""
    found = []
    for match in _QUALIFIED.finditer(reason):
        name, code = re.split(r"->|\.", match[0])[-1], {word.start() for word in CODE_WORD.finditer(reason)}
        if any(at in code for at in range(match.start(), match.end())) and name.rpartition("::")[2] not in KEYWORDS:
            found.append(name)
    return list(dict.fromkeys(found))


def is_local(name: str, lines: Sequence[str]) -> bool:
    """Whether the function with these lines declares the name, as a parameter or as a variable."""
    head = True
    parameter = re.compile(rf"[(,][^(),=]*[\w>\]&*][\s*&]+{re.escape(name)}\s*(?:\[[^\]]*\]\s*)?(?:[,)=]|$)|"
                           rf"^\s*[\w:<>\s]*[\w>][\s*&]+{re.escape(name)}\s*(?:=[^,;=]*)?[,)]")
    variable = re.compile(rf"^\s*(?:for\s*\(\s*)?(\w[\w:]*)(?:<[^;=]*>)?(?:\s+[\w:]+(?:<[^;=]*>)?)*(?:\s*[*&]+\s*|\s+){re.escape(name)}\s*"
                          r"(?:\[[^\]]*\]\s*)*(?:[=;,{(:]|$)")
    for line in lines:
        if head and parameter.search(line.partition("{")[0]):
            return True
        head = head and "{" not in line
        if not head and (match := variable.match(line.rpartition("{")[2])) and match[1] not in _LEADS_ON:
            return True
    return False


class Place(NamedTuple):
    path: str
    first: int
    last: int


class NamedPlaces(NamedTuple):
    """The places with a name. ``definition``: only those that define a type, a macro or a constant of an ``enum`` with this name, and no
    variable has it too."""

    places: tuple[Place, ...]
    definition: bool
    complete: bool                      # nothing with the name is left out
    kinds: frozenset[str] = frozenset() # what the definitions of it define


class Places:
    """Every place in the source that has a name. ``around`` gives the first and last line of the function around a line."""

    def __init__(self, sources: Any, around: Callable[[str, int], tuple[int, int] | None], tokens: int):
        """``tokens``: what a request can hold. More places than that aren't listed."""
        self.sources, self.around, self.most = sources, around, tokens // LINE_TOKENS
        self.of = lru_cache(maxsize=4_096)(self._of)
        self.code = lru_cache(maxsize=64)(self._code)

    def _code(self, path: str) -> Code | None:
        """The file without comments and the content of strings, read as C or C++. None if it can't be read."""
        text = self.sources.text(path)
        return Code(text) if text is not None else None

    def _of(self, name: str) -> NamedPlaces:
        named = whole_word(name)
        files, complete = self.sources.naming(name)
        lines: list[tuple[str, int, bool]] = []
        defined: list[Place] = []
        kinds: set[str] = set()
        variable = False
        constant = re.compile(rf"{named.pattern}\s*(?:[,}}]|=(?!=)|$)")
        for path in filter(may_be_code, files):
            if (text := self.sources.text(path)) is None:
                complete = False
                continue
            for number, line in enumerate(text, start=1):
                if name in line and named.search(line):
                    found = list(_definition(name, path, number, text))
                    if not found and suffix(path) in C_FAMILY and constant.search(line) and (code := self.code(path)) is not None and (
                            is_enumerator(name, code, number)):
                        found = [(CONSTANT, self.place(path, number))]
                    if not found and not variable:
                        variable = _is_variable(name, named, line, any(
                            place.path == path and place.first <= number <= place.last and _TYPEDEF.search(" ".join(
                                text[place.first - 1:place.first + 1])) for place in defined))
                    kinds.update(kind for kind, _ in found)
                    defined.extend(place for _, place in found)
                    if len(lines) <= self.most:
                        lines.append((path, number, _is_set(named, line) or name in declared_names(line)))
        if defined and not variable:
            return NamedPlaces(tuple(_merged(defined)), True, complete, frozenset(kinds))
        if len(lines) > self.most:
            return NamedPlaces((), False, False, frozenset(kinds))
        first = [self.place(path, number) for path, number, says in lines if says]       # what sets it comes first
        rest = [self.place(path, number) for path, number, says in lines if not says]
        merged = list(_merged([*first, *rest, *defined]))
        merged.sort(key=lambda place: not any(place.path == one.path and place.first <= one.first <= place.last for one in first))
        return NamedPlaces(tuple(merged), False, complete, frozenset(kinds))

    def place(self, path: str, number: int) -> Place:
        """The lines to show around one: a short function whole, otherwise some on each side."""
        function = self.around(path, number)
        if function is not None and (function[1] - function[0] < NAMED_FUNCTION_LINES or number - function[0] < NAMED_CONTEXT):
            return Place(path, *function)
        last = len(self.sources.text(path) or ())
        return Place(path, max(1, number - NAMED_CONTEXT), min(last, number + NAMED_CONTEXT))


_TYPEDEF = re.compile(r"\btypedef\b")


def _is_set(named: re.Pattern[str], line: str) -> bool:
    """Whether the name is in what stands before an ``=`` of the line."""
    parts = re.split("([=;]+)", line)
    return any(sign == "=" and not before.endswith(("!", "<", ">")) and named.search(before) for before, sign in zip(parts[::2], parts[1::2]))


def _is_variable(name: str, named: re.Pattern[str], line: str, of_type: bool) -> bool:
    """Whether the line sets, declares or looks into a variable of this name. ``of_type``: ``} name;`` names a type here."""
    line = code_of(line)
    for match in named.finditer(line):
        before = line[max(0, match.start() - 100):match.start()]
        if (_USED_AS_VARIABLE.match(line, match.end()) and not re.search(r"\b(?:new|define|using)\s+$", before)
                or before.rstrip().endswith(("++", "--"))):
            return True
        word = _BEFORE_VARIABLE.search(before)
        if word is None or word[1] in _NOT_A_TYPE or not _AFTER_VARIABLE.match(line, match.end()):
            continue
        if word[1] == "}":
            if not of_type:
                return True
            continue
        text = Tokens(tokens_of(before + line[match.start():match.end() + 60]))
        found = declared(text, len(tokens_of(before)))
        if found is not None and not found[1]:
            return True
    return False


def _definition(name: str, path: str, number: int, lines: Sequence[str]) -> Iterator[tuple[str, Place]]:
    """All of a macro or type of this name that the line begins to define. Of a type that is made from it, the first lines."""
    line = lines[number - 1]
    if (match := _DEFINE.match(line)) and match[1] == name:
        last = number
        while last < len(lines) and lines[last - 1].endswith("\\"):
            last += 1
        yield MACRO, Place(path, number, last)
    elif re.search(rf"^\s*(?:using\s+{re.escape(name)}\s*=|typedef\b.*\b{re.escape(name)}\s*;)", line):
        yield TYPE, Place(path, number, number)
    elif not line.rstrip().endswith(";") and (match := _NEW_TYPE.search(line)) and whole_word(name).search(line[match.end():]):
        own = whole_word(name).search(re.split(r"(?<!:):(?!:)", line[match.end():])[0])
        yield TYPE, Place(path, max(1, number - 1), _closed(lines, number) if own else min(len(lines), number + NAMED_CONTEXT))


def _closed(lines: Sequence[str], number: int) -> int:
    """The line that closes the braces which this one or one soon after it opens."""
    depth, opened = 0, False
    for at in range(number, len(lines) + 1):
        text = _COMMENT_OR_TEXT.sub(" ", lines[at - 1])
        depth += text.count("{") - text.count("}")
        opened = opened or "{" in text
        if opened and depth <= 0:
            return at
        if not opened and (";" in text or at > number + NAMED_CONTEXT):
            break
    return min(len(lines), number + NAMED_CONTEXT)


def _merged(places: Iterable[Place]) -> Iterator[Place]:
    """The same lines in as few runs as possible, by path."""
    before: Place | None = None
    for place in sorted(places):
        if before is not None and before.path == place.path and place.first <= before.last + 1:
            before = Place(place.path, before.first, max(before.last, place.last))
            continue
        if before is not None:
            yield before
        before = place
    if before is not None:
        yield before


__all__ = ["CODE_WORD", "COMPILED", "KEYWORDS", "CONSTANT", "LINE_TOKENS", "MACRO", "SCRIPTS", "TYPE", "NamedPlaces", "Place", "Places", "declared_names",
           "code_of", "is_local", "may_be_code", "suffix", "whole_word", "without_comment", "words"]
