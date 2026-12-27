"""What a question about an issue outside C++ functions shows, found in the run's source by path and by name.

The store of calls has nothing about a workflow, a Dockerfile, a lock file, a script or a declaration. So a question about
one shows its file, or the part around the line if the file is long, and every place in the source that names what the
issue is about: the function, the script, the declaration or the package. ``Outside.evidence`` says so when it can't show
all of that. Then nothing is asked, because a no about a part of the evidence would mean nothing.
"""
from __future__ import annotations

from collections import deque
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from functools import lru_cache
from pathlib import PurePosixPath
import re
from typing import Any, NamedTuple, Protocol

from appsec_review.review.reach_judgments import FunctionSources, Read, _Evidence
from appsec_review.review.secret_redaction import redact_message
from appsec_review.review.without_input import reason_without_input

WORKFLOW, IMAGE, DEPENDENCY, DECLARATION, PROGRAM, CONFIG, NO_PLACE = KINDS = (
    "workflow", "container_image", "dependency", "declaration", "program", "config", "no_place")

WHOLE_FILE_LINES = 600              # a longer file is shown as the function, or the part around a declaration
DECLARATION_CONTEXT = 20            # lines before and after a declaration in a longer file
PLACE_CONTEXT = 8                   # the same for a place that names the subject
PLACE_LINES = 1_200                 # lines of such places in one question
NAMING_FILES = 200                  # files looked through for one name
STATEMENT_CHARS = 1_000

# Why nothing is asked about an issue.
NO_LOCATION = "item_has_no_location"
NO_TEXT = "issue_text_missing"
NO_SOURCE = "source_unavailable"
NOT_INPUT = "not_about_input"
NOT_FOLLOWED = "uses_not_followed"
SHORTENED = "evidence_shortened"

C_FAMILY = frozenset((".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inl", ".ipp", ".m", ".mm"))
COMPILED = C_FAMILY | {".rs", ".java", ".kt", ".go", ".swift", ".cs", ".scala"}
SCRIPTS = frozenset((".py", ".sh", ".bash", ".bat", ".cmd", ".ps1", ".pl", ".rb", ".js", ".mjs", ".cjs", ".ts", ".lua", ".php"))
_WORKFLOW_FILE = re.compile(
    r"(?:^|/)(?:\.github/workflows/[^/]+\.ya?ml|action\.ya?ml|\.gitlab-ci\.ya?ml|\.gitlab/.+\.ya?ml|azure-pipelines[^/]*\.ya?ml|"
    r"\.circleci/config\.ya?ml|\.travis\.ya?ml|bitbucket-pipelines\.ya?ml|jenkinsfile[^/]*)$", re.IGNORECASE)
_COMPOSE_FILE = re.compile(r"(?:^|/)[^/]*compose[^/]*\.ya?ml$", re.IGNORECASE)
_IMAGE_FILE = re.compile(r"(?:^|/)[^/]*(?:docker|container)file[^/]*$|" + _COMPOSE_FILE.pattern, re.IGNORECASE)
_LOCK_OR_MANIFEST = re.compile(r"(?:^|/)(?:[^/]+\.lock|[^/]*lock\.(?:json|ya?ml)|go\.(?:mod|sum)|cargo\.toml|package\.json|"
                               r"requirements[^/]*\.txt|pom\.xml|conanfile\.(?:txt|py)|vcpkg\.json)$", re.IGNORECASE)

_USES = re.compile(r"""^\s*(?:-\s+)?["']?uses["']?\s*:\s*["']?([^\s"'#]+)""")
_IMAGE_KEY = re.compile(r"""^\s*(?:-\s+)?["']?(?:image|container)["']?\s*:\s*["']?([^\s"'#{\[|>&*]+)""")
_BUILD_KEY = re.compile(r"^\s*build\s*:")
_FROM = re.compile(r"^\s*FROM\s+(?:--\S+\s+)*(\S+)(?:\s+AS\s+(\S+))?", re.IGNORECASE)
_COMMIT = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?", re.IGNORECASE)
_DIGEST = re.compile(r"@sha(?:256:[0-9a-f]{64}|512:[0-9a-f]{128})$", re.IGNORECASE)

_KEYWORDS = frozenset((
    "public", "private", "protected", "default", "else", "return", "new", "delete", "throw", "case", "goto", "if", "for", "while",
    "switch", "do", "const", "constexpr", "static", "inline", "virtual", "override", "final", "operator", "using", "template",
    "typename", "sizeof", "let", "mut", "pub", "fn", "extern", "typedef", "void", "int", "char", "bool", "float", "double",
    "true", "false", "nullptr", "break", "continue", "co_return", "await", "yield", "import", "package", "use"))
_COMMENT_OR_TEXT = re.compile(r'"(?:\\.|[^"\\])*"|//.*|/\*.*?(?:\*/|$)|^\s*\*.*')
_DEFINE = re.compile(r"^\s*#\s*define\s+(\w+)")
_TYPE_NAME = re.compile(r"\b(?:class|struct|enum|union|interface|trait|namespace|mod|type|const|static)\s+(?:class\s+|mut\s+)?"
                        r"(?:[A-Z][A-Z0-9_]+(?:\([^)]*\))?\s+)*(\w+)\s*(?=[{;=(]|:(?!:)|$|final\b|for\b)")
_FUNCTION_NAME = re.compile(r"^\s*(?:[\w:\[\]]+[\s*&]+)+?(?:\w+::)*(~?[A-Za-z_]\w*)\s*\(")
_VALUE_OR_TYPE = re.compile(r"=|(?<!:):(?!:)")      # comes after the declared name
_VARIABLE_NAME = re.compile(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\]\s*)*(?:[;{,]|$)")
_MACRO_CALL = re.compile(r"^\s*([A-Z][A-Z0-9_]{2,})\s*\(")
_PASTED = re.compile(r"(\w+)\s*##\s*(\w+)")
_CODE_WORD = re.compile(                            # not an English word: a_b, aB, CName, name(, name::, `name`
    r"\w*(?:_|[a-z0-9][A-Z]|[A-Z]{2}[a-z])\w*|\w+(?=\(|::)|(?<=::)\w+|(?<=`)\w+")


class OutsideSources(FunctionSources, Protocol):
    """``FunctionSources``, and what finds the places that name something. Called from several threads."""

    def text(self, path: str) -> tuple[str, ...] | None: ...

    def function_at(self, path: str, line: int) -> tuple[str, int, int] | None: ...

    def naming(self, word: str) -> tuple[tuple[str, ...], bool]:
        """The files that have the word, maybe in a longer one, and whether these are all."""


class Reference(NamedTuple):
    """An action, reusable workflow or container image from outside the project that is named by a tag or branch."""

    line: int
    reference: str


class _Name(NamedTuple):
    """What a place has to say to count as naming the subject."""

    said: str
    pattern: re.Pattern[str]            # the places are the lines that match
    among: Callable[[str], bool]        # in these files
    word: str                           # if they have this word


class _Unasked(Exception):
    """Why nothing is asked about an issue."""


# -- references that someone else can move -----------------------------------------------------------------
def movable_references(path: str, lines: Sequence[str]) -> list[Reference]:
    """The references in a workflow, Dockerfile or compose file that their owner can point at other content.

    A full commit hash or digest can't be moved. A local action, an earlier build stage and an image that the file builds
    itself have no outside owner. A name with a variable in it says nothing, so it isn't listed either.
    """
    workflow, compose = _WORKFLOW_FILE.search(path), _COMPOSE_FILE.search(path)
    if compose and any(map(_BUILD_KEY.match, lines)):
        return []
    found = []
    stages = {"scratch"}
    for number, text in enumerate(lines, start=1):
        name = image = None
        if workflow and (match := _USES.match(text)):
            if match[1].startswith("docker://"):
                image = match[1]
            elif not match[1].startswith(".") and "@" in match[1] and not _COMMIT.fullmatch(match[1].rpartition("@")[2]):
                name = match[1]
        elif (workflow or compose) and (match := _IMAGE_KEY.match(text)):
            image = match[1]
        elif not workflow and not compose and (match := _FROM.match(text)):
            image = match[1] if match[1].casefold() not in stages else None
            stages.add((match[2] or "scratch").casefold())
        if image is not None and not _DIGEST.search(image):
            name = image
        if name is not None and "$" not in name:
            found.append(Reference(number, name))
    return found


# -- names -------------------------------------------------------------------------------------------------
def _suffix(path: str) -> str:
    return PurePosixPath(path).suffix.casefold()


def _is_code(path: str) -> bool:
    return _suffix(path) in COMPILED or _suffix(path) in SCRIPTS


def _anywhere(_path: str) -> bool:
    return True


def _named(name: str, among: Callable[[str], bool], *, word: str | None = None, part: str = r"\w") -> _Name:
    """The places with the name as a whole word. ``part`` is what a longer name can go on with."""
    return _Name(name, re.compile(rf"(?<!{part}){re.escape(name)}(?!{part})"), among, word or name)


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
    return [name for name in dict.fromkeys(names) if name not in _KEYWORDS]


def _file_names(path: str) -> list[_Name]:
    """What names a file: its name, and for an action its folder, which is how a workflow names it."""
    place = PurePosixPath(path)
    names = [_named(place.name, _anywhere)]
    if place.stem.casefold() == "action" and place.parent.name:
        names.append(_named(place.parent.name, lambda other: bool(_WORKFLOW_FILE.search(other))))
    return names


def _script_names(path: str, function: str | None) -> list[_Name]:
    """A script is started by its file name or imported by its module name. Only who names it can call its functions."""
    place = PurePosixPath(path)
    module = place.parent.name if place.stem in ("__init__", "__main__") and place.parent.name else place.stem

    def imports(other: str) -> bool:
        return _suffix(other) == place.suffix.casefold()

    names = [_named(place.name, _anywhere), _named(module, imports)]
    return [*names, _named(_short(function), imports, word=module)] if function else names


# -- Cargo.lock --------------------------------------------------------------------------------------------
class _Package(NamedTuple):
    name: str
    local: bool                         # part of the project and not downloaded
    needs: tuple[str, ...]
    first: int
    last: int


def _packages(lines: Sequence[str]) -> list[_Package]:
    """The entries of a Cargo.lock."""
    starts = [number for number, text in enumerate(lines, start=1) if text.strip() == "[[package]]"]
    found = []
    for first, following in zip(starts, [*starts[1:], len(lines) + 1], strict=True):
        last = next((number for number in range(first + 1, following) if lines[number - 1].startswith("[")), following) - 1
        while last > first and not lines[last - 1].strip():
            last -= 1
        entry = "\n".join(lines[first - 1:last])
        if name := re.search(r'^name = "([^"]+)"', entry, re.MULTILINE):
            needs = re.search(r"^dependencies = \[(.*?)\]", entry, re.MULTILINE | re.DOTALL)
            found.append(_Package(name[1], not re.search(r"^source = ", entry, re.MULTILINE),
                                  tuple(re.findall(r'"([^" ]+)', needs[1])) if needs else (), first, last))
    return found


def _needed_by(packages: Sequence[_Package], name: str) -> dict[str, list[str]]:
    """For the package and everything that leads to it: which packages need it."""
    users: dict[str, set[str]] = {}
    for package in packages:
        for needed in package.needs:
            users.setdefault(needed, set()).add(package.name)
    found: dict[str, list[str]] = {}
    waiting = deque([name])
    while waiting:
        if (needed := waiting.popleft()) not in found:
            found[needed] = sorted(users.get(needed, ()))
            waiting.extend(found[needed])
    return dict(sorted((needed, by) for needed, by in found.items() if by))


# -- evidence ----------------------------------------------------------------------------------------------
class Outside:
    """Finds the evidence. It keeps no text: every read goes through ``sources``."""

    def __init__(self, sources: OutsideSources, *, max_function_lines: int):
        self.sources = sources
        self.max_function_lines = max_function_lines
        self.naming = lru_cache(maxsize=4_096)(sources.naming)
        self.has_lock = lru_cache(maxsize=4_096)(lambda folder: sources.text(f"{folder}/Cargo.lock") is not None)

    def kind(self, item: Mapping[str, Any]) -> str:
        path = str(item.get("path") or "")
        if not path:
            return NO_PLACE
        if item.get("package") or _LOCK_OR_MANIFEST.search(path):
            return DEPENDENCY
        if _WORKFLOW_FILE.search(path):
            return WORKFLOW
        if _IMAGE_FILE.search(path):
            return IMAGE
        if _suffix(path) in COMPILED:
            return PROGRAM if self.sources.function_at(path, _line(item)) else DECLARATION
        return PROGRAM if _suffix(path) in SCRIPTS else CONFIG

    def moved_by_others(self, item: Mapping[str, Any], kind: str) -> Reference | None:
        """The reference on the issue's own line, if its owner can move it."""
        if kind not in (WORKFLOW, IMAGE):
            return None
        found = movable_references(item["path"], self.sources.text(item["path"]) or ())
        return next((reference for reference in found if reference.line == item.get("line")), None)

    def evidence(self, item: Mapping[str, Any], kind: str) -> tuple[_Evidence, str | None]:
        """What the question shows, and why it isn't asked, if it isn't."""
        path, line = str(item.get("path") or ""), _line(item)
        issue = {"path": path, "line": item.get("line"), "rule": item.get("rule"),
                 "statement": redact_message(item.get("statement"), bound=STATEMENT_CHARS)}
        content: dict[str, Any] = {"question": kind, "issue": {name: value for name, value in issue.items() if value}}
        try:
            if not path:
                raise _Unasked(NO_LOCATION)
            if item.get("family") == "secret":
                raise _Unasked(NOT_INPUT)           # a secret in the source does harm without any input
            if kind != DEPENDENCY and (reason := reason_without_input(item.get("weaknesses") or ())) is not None:
                raise _Unasked(reason)              # a dependency isn't asked about input, but whether it is used
            if not any(map(item.get, ("statement", "rule", "advisory"))):
                raise _Unasked(NO_TEXT)
            lines = self.sources.text(path)
            if lines is None or line > len(lines):
                raise _Unasked(NO_SOURCE)
            if kind == DEPENDENCY:
                return self._dependency(item, content, path, lines), None
            return self._place(item, content, kind, path, lines), None
        except _Unasked as reason:
            return _Evidence({**content, "not_asked": str(reason)}, None), str(reason)   # so that no other reason shares it

    def _place(self, item: Mapping[str, Any], content: dict[str, Any], kind: str, path: str, lines: Sequence[str]) -> _Evidence:
        line = _line(item)
        function = self.sources.function_at(path, line) if kind == PROGRAM else None
        first, last = 1, len(lines)
        if len(lines) > WHOLE_FILE_LINES:
            if function is not None and function[2] - function[1] < self.max_function_lines:
                _name, first, last = function
            elif kind == DECLARATION and line > 1:
                first, last = max(1, line - DECLARATION_CONTEXT), min(len(lines), line + DECLARATION_CONTEXT)
            else:
                raise _Unasked(SHORTENED)
        if kind == DECLARATION:
            names = self._declaration(str(item.get("statement") or ""), line, lines)
        elif _suffix(path) in SCRIPTS:
            names = _script_names(path, function[0] if function else None)
        elif function is not None and _short(function[0]) not in ("main", "wmain", "WinMain", "wWinMain"):
            names = [_named(_short(function[0]), _is_code)]
        else:
            names = _file_names(path)
        if function is not None:
            content["function"] = function[0]
        if kind in (WORKFLOW, IMAGE) and (movable := movable_references(path, lines)):
            content["movable_references"] = [found._asdict() for found in movable]
        content["all_places_shown_that_name"] = sorted({found.said for found in names})
        own = {number for number, text in enumerate(lines, start=1)
               if not first <= number <= last and any(found.pattern.search(text) for found in names)}
        return _Evidence(content, self._block(path, first, last), needed=self._reads(names, path, own))

    def _reads(self, names: Iterable[_Name], path: str, own: Iterable[int] = ()) -> list[Read]:
        """Reads of all the places that name one of these outside the file ``path``, and of its lines ``own``."""
        found: dict[str, set[int]] = {path: set(own)}
        for name in names:
            files, complete = self.naming(name.word)
            files = tuple(other for other in files if other != path and name.among(other))
            if not complete:
                raise _Unasked(NOT_FOLLOWED)
            if len(files) > NAMING_FILES:
                raise _Unasked(SHORTENED)
            for other in files:
                if (lines := self.sources.text(other)) is None:
                    raise _Unasked(NOT_FOLLOWED)
                found.setdefault(other, set()).update(
                    number for number, text in enumerate(lines, start=1) if name.pattern.search(text))
        reads: list[Read] = []
        shown = 0
        for other, numbers in sorted(found.items()):
            for first, last in _spans(numbers, len(self.sources.text(other) or ())):
                shown += last - first + 1
                reads.append(self._block(other, first, last))
        if shown > PLACE_LINES:
            raise _Unasked(SHORTENED)
        return reads

    def _block(self, path: str, first: int, last: int) -> Read:
        return lambda: self.sources.block(path, first, last, name="", limit=last - first + 1)

    # -- declarations -------------------------------------------------------------------------------------
    def _declaration(self, statement: str, line: int, lines: Sequence[str]) -> list[_Name]:
        """What the line declares. If that is unclear, or the issue is about the file, what its text names of the file."""
        text = lines[line - 1]
        if match := _MACRO_CALL.match(text):
            return self._macro(match[1], " ".join(lines[line - 1:line + 3])[match.end():])
        names = declared_names(text) if line > 1 else []
        if not names:
            declared = {name for own in lines for name in declared_names(own)}
            names = [name for name in dict.fromkeys(_CODE_WORD.findall(statement)) if name in declared]
        if not names:
            raise _Unasked(NOT_FOLLOWED)
        return [_named(name, _is_code) for name in names]

    def _macro(self, macro: str, given: str) -> list[_Name]:
        """A macro call declares names that are made of its arguments, as the definitions of the macro say."""
        arguments = [part.strip() for part in re.split(r"[,()]", given)[:2]]
        names = {name for name in arguments if re.fullmatch(r"[A-Za-z_]\w*", name)}
        for path in filter(_is_code, self.naming(macro)[0]):
            for parameters, body in _definitions(macro, self.sources.text(path) or ()):
                values = dict(zip(parameters, arguments, strict=False))
                names.update(before + values[after] for before, after in _PASTED.findall(body)
                             if after in values and before not in values)
        definitions = _Name(f"#define {macro}", re.compile(rf"^\s*#\s*define\s+{macro}\b"), _is_code, macro)
        return [definitions, *(_named(name, _is_code) for name in sorted(names))]

    # -- dependencies -------------------------------------------------------------------------------------
    def _dependency(self, item: Mapping[str, Any], content: dict[str, Any], path: str, lines: Sequence[str]) -> _Evidence:
        """The package's entry, what needs it, and where the project names it or the dependency that brings it along."""
        packages = _packages(lines) if PurePosixPath(path).name.casefold() == "cargo.lock" else []
        named = item.get("package") or next(
            (package.name for package in packages if package.first <= _line(item) <= package.last), None)
        own = [package for package in packages if package.name == named]
        if named is None or not own:
            raise _Unasked(NOT_FOLLOWED)
        needed_by = _needed_by(packages, named)
        local = [package for package in packages if package.local]
        direct = sorted({name for package in local for name in package.needs if name in needed_by})
        folder = PurePosixPath(path).parent

        def in_project(other: str) -> bool:
            """Below the lock file, and not in a folder that has a lock file of its own."""
            place = PurePosixPath(other)
            return (place.is_relative_to(folder) and (place.suffix == ".rs" or place.name == "Cargo.toml")
                    and not any(self.has_lock(str(parent)) for parent in place.parents
                                if parent != folder and parent.is_relative_to(folder)))

        content.update({
            "package": named, "needed_by": needed_by, "project_packages": sorted(package.name for package in local),
            "all_places_shown_that_name": direct, **({"advisory": item["advisory"]} if item.get("advisory") else {})})
        entry, *entries = [self._block(path, package.first, package.last) for package in (*own, *local)]
        names = [_named(spelling, in_project, part=r"[\w-]") for name in direct
                 for spelling in dict.fromkeys((name, name.replace("-", "_")))]
        return _Evidence(content, entry, needed=[*entries, *self._reads(names, path)])


def _line(item: Mapping[str, Any]) -> int:
    return max(1, item.get("line") or 1)


def _short(name: str) -> str:
    return name.rpartition("::")[2].rpartition(".")[2]


def _spans(numbers: Iterable[int], length: int) -> Iterator[tuple[int, int]]:
    """The lines around the places, as few runs of lines as possible."""
    first = last = 0
    for number in sorted(numbers):
        if first and number - PLACE_CONTEXT > last + 1:
            yield first, last
            first = 0
        first, last = first or max(1, number - PLACE_CONTEXT), min(length, number + PLACE_CONTEXT)
    if first:
        yield first, last


def _definitions(macro: str, lines: Sequence[str]) -> Iterator[tuple[list[str], str]]:
    """The parameters and the text of each definition of a macro."""
    start = re.compile(rf"^\s*#\s*define\s+{macro}\(([^)]*)\)(.*)")
    for number, text in enumerate(lines):
        if match := start.match(text):
            body = [match[2]]
            while body[-1].endswith("\\") and number + len(body) < len(lines):
                body.append(lines[number + len(body)])
            yield [name.strip() for name in match[1].split(",")], "\n".join(body)


__all__ = ["KINDS", "Outside", "OutsideSources", "Reference", "declared_names", "movable_references"]
