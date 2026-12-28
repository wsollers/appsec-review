"""What a database can't show: the files that the build should have, and the functions that other code of the program calls.

A mistake here may only keep a function that nobody calls. It must never hide a caller.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Collection, Iterable, Mapping
import json
from pathlib import Path, PurePosixPath
import re
from typing import NamedTuple
import zipfile

from .store import clean_path

# Files that a C or C++ compiler gets by name. Other files in a compile list are another tool's work.
COMPILED = frozenset(".c .cc .cpp .cxx .c++ .cp .m .mm .cu .ino .ixx .cppm".split())
HEADERS = frozenset(".h .hh .hpp .hxx .h++ .inl .ipp .tpp .txx".split())
# Another compiler builds these and the linker adds them. They know C names, or C++ names in the linker's form.
LINKED = frozenset(".s .asm .rs .go .swift .d".split())
# These reach the program only through its exports, and those are roots.
MANAGED = frozenset((".java", ".kt", ".cs"))
CODE = COMPILED | HEADERS | LINKED | MANAGED
# Programs that a build system compiles to find out what the compiler can do. They aren't part of the product.
PROBE = re.compile(r"(^|/)CMakeFiles/(CMakeScratch|CMakeTmp|[^/]+/CompilerId[A-Z]+)/|/Modules/CMake\w*CompilerABI\.|"
                   r"(^|/)(meson-private|\.?conftest[^/]*)/|(^|/)conftest\.\w+$", re.IGNORECASE)
_PRECOMPILED_HEADER = re.compile(r"(^|/)cmake_pch\.\w+\.\w+$")
WORD = re.compile(rb"[A-Za-z_]\w*")
# Literals and comments; group 2 is a comment. Literals come first, because // and /* mean nothing in them.
CODE_TOKENS = re.compile(rb'R"([^()\\\s]{0,16})\(.*?\)\1"|"(?:\\.|[^"\\\n])*"|' + rb"'(?:\\[^\n]|[^'\\\n])'|(//[^\n]*|/\*.*?\*/)",
                         re.DOTALL)
_LINKER_NAME = re.compile(rb"\?[?\w]\w*@|_Z\w+")
_LENGTH = re.compile(r"\d+")
_SECTION = re.compile(r"(NAME|LIBRARY|EXPORTS|IMPORTS|SECTIONS|SEGMENTS|STUB|HEAPSIZE|STACKSIZE|VERSION|DESCRIPTION|CODE|DATA)\b(.*)")
_PRAGMA = re.compile(r"[/-]export:([^\s\")]+)", re.IGNORECASE)


class CompileList(NamedTuple):
    """``missing``: listed files that the database doesn't have. ``unlisted``: compiled files that no list has."""

    files: int
    missing: tuple[str, ...]
    unlisted: tuple[str, ...]


def read_compile_list(path: Path) -> list[str]:
    """The files of a ``compile_commands.json``, or of a text file with one path per line."""
    data = path.read_bytes()
    text = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")
    if not text.lstrip().startswith("["):
        return [line.strip() for line in text.splitlines() if line.strip()]
    files = []
    for entry in json.loads(text):
        absolute = re.match(r"[A-Za-z]:|[\\/]", entry["file"])
        files.append(entry["file"] if absolute else f"{entry['directory']}/{entry['file']}")
    return files


def match_compile_lists(lists: Mapping[str, Iterable[str]], database: Collection[str], compiled: Iterable[str],
                        same: Callable[[str], str]) -> CompileList:
    """Compare the build's own lists with the database.

    ``database`` has all its paths as ``same`` writes them, ``compiled`` the files of the source that it compiled. A list may
    use another folder for the source, such as the one in the build container: the one that fits the most files is taken.
    """
    listed: set[str] = set()
    missing: dict[str, str] = {}
    for label, names in lists.items():
        files = sorted({path for path in map(clean_path, names) if is_compiled(path)})
        roots: Counter[str] = Counter()
        for path in files:
            starts = [0, *(at + 1 for at, letter in enumerate(path) if letter == "/")]
            if (start := next((at for at in starts if same(path[at:]) in database), None)) is not None:
                roots[path[:start]] += 1
        if not roots:
            raise ValueError(f"the database has no file of the compile list {label}")
        root = min(roots, key=lambda text: (-roots[text], len(text), text))
        for path in files:
            if same(path) not in database and same(path).startswith(same(root)):
                path = path[len(root):]
            listed.add(same(path))
            if same(path) not in database:
                missing[same(path)] = path
    return CompileList(len(listed), tuple(sorted(missing.values())),
                       tuple(sorted(path for path in compiled if is_compiled(path) and same(path) not in listed)))


def is_compiled(path: str) -> bool:
    return PurePosixPath(path).suffix.lower() in COMPILED and not PROBE.search(path) and not _PRECOMPILED_HEADER.search(path)


class SourceArchive:
    """The source files that the database keeps itself, in its ``src.zip``. Their names are absolute paths of the build."""

    def __init__(self, path: Path) -> None:
        try:
            self._archive = zipfile.ZipFile(path)
        except zipfile.BadZipFile as exc:
            raise ValueError(f"the source archive can't be read: {path}: {exc}") from exc
        self._names: dict[str, list[str]] = {}
        for name in self._archive.namelist():
            self._names.setdefault(PurePosixPath(name).name, []).append(name)

    def __enter__(self) -> SourceArchive:
        return self

    def __exit__(self, *_: object) -> None:
        self._archive.close()

    def texts(self, path: str) -> list[bytes]:
        """The text of every file whose path ends like this."""
        wanted = PurePosixPath(re.sub(r"^([A-Za-z]):/", r"\1_/", clean_path(path)).lstrip("/"))
        return [self._archive.read(name) for name in self._names.get(wanted.name, ())
                if PurePosixPath(name).parts[-len(wanted.parts):] == wanted.parts]

    def read(self, path: str) -> bytes:
        """All of ``texts``: one too many only keeps a function. Empty: there is none."""
        return b"\n".join(self.texts(path))


def mentions(path: Path, text: bytes | None = None) -> tuple[dict[str, int], dict[str, int]]:
    """The words of a source file, and the names in its linker names, each with the first line.

    Comments of C and C++ don't count. ``text``: the content of the file, if it is already read.
    """
    if text is None:
        try:
            text = path.read_bytes()
        except OSError as exc:
            raise ValueError(f"a reviewed source file can't be read: {path}: {exc.strerror}") from exc
    linked = path.suffix.lower() in LINKED
    if not linked:
        text = CODE_TOKENS.sub(lambda found: b" " + b"\n" * found[0].count(b"\n") if found[2] else found[0], text)
    words: dict[str, int] = {}
    linker_names: dict[str, int] = {}
    for number, line in enumerate(text.split(b"\n"), 1):
        for word in WORD.findall(line):
            words.setdefault(word.decode(), number)
        if linked:
            for name in _LINKER_NAME.findall(line):
                for part in _identifiers(name.decode()):
                    linker_names.setdefault(part, number)
    if linked:      # some platforms put an underscore before every C name
        for word, number in list(words.items()):
            words.setdefault(word.removeprefix("_"), number)
    return words, linker_names


def _identifiers(name: str) -> list[str]:
    """``?Run@`` gives ``Run``, ``??1Server@`` gives ``~Server``, ``_ZN6Server3RunEv`` gives ``Server``, ``~Server``, ``Run``, ``~Run``."""
    if name.startswith("??"):
        return [f"{'~' * (name[2] == '1')}{name[3:].rstrip('@')}"]
    if name.startswith("?"):
        return [name[1:].rstrip("@")]
    parts: list[str] = []
    at = 2
    while found := _LENGTH.search(name, at):
        at = found.end() + int(found[0])
        parts += (name[found.end():at], f"~{name[found.end():at]}")
    return parts


class Export(NamedTuple):
    """A function that the linker offers to other programs.

    ``names`` are the possible short names. ``scope`` is None if the name doesn't tell the class or namespace.
    """

    names: tuple[str, ...]
    scope: tuple[str, ...] | None
    path: str
    line: int


def definition_file(path: Path) -> list[tuple[str, int]]:
    """The entries in the ``EXPORTS`` part of a ``.def`` file, each with its line."""
    entries = []
    exports = False
    for number, line in enumerate(path.read_text(encoding="utf-8-sig", errors="replace").splitlines(), 1):
        text = line.partition(";")[0].strip()
        if section := _SECTION.fullmatch(text):
            exports, text = section[1] == "EXPORTS", section[2].strip()
        if exports and text:
            entries.append((re.sub(r"\s*(=+)\s*", r"\1", text), number))
    return entries


def pragma_exports(text: str) -> list[str]:
    """The entries in the text of a ``#pragma comment(linker, "/EXPORT:...")``."""
    return [entry.replace(",", " ") for entry in _PRAGMA.findall(text)]


def export(entry: str, path: str, line: int) -> Export | None:
    """Read ``name[=internal] [@ordinal] [NONAME] [PRIVATE] [DATA]``. None: it is data, another library's, or an operator."""
    name, *rest = entry.replace('"', "").split() or [""]
    public, _, internal = name.partition("=")
    name = public if not internal or internal.startswith("=") else internal
    if not name or "DATA" in rest or "." in name:
        return None
    if name.startswith("?"):
        found = re.match(r"\?(\?[01])?([A-Za-z_]\w*)@((?:\w+@)*)(@)?", name)
        if found is None:
            return None
        special, last, outer, whole = found.groups()
        scope = tuple(reversed(outer.split("@")[:-1])) if whole else None
        if special and scope is not None:
            scope = (*scope, last)
        return Export((f"{'~' * (special == '?1')}{last}",), scope, path, line)
    if name.startswith("_Z"):
        return Export(tuple(_identifiers(name)[-2:]), None, path, line) if _identifiers(name) else None
    plain = re.sub(r"@\d+$", "", name)      # the calling conventions stdcall, cdecl and fastcall
    return Export(tuple(dict.fromkeys((plain, plain.removeprefix("_"), plain.removeprefix("@")))), None, path, line)


__all__ = ["CODE", "CODE_TOKENS", "WORD", "COMPILED", "HEADERS", "LINKED", "MANAGED", "PROBE", "CompileList", "Export", "SourceArchive", "definition_file",
           "export", "is_compiled", "match_compile_lists", "mentions", "pragma_exports", "read_compile_list"]
