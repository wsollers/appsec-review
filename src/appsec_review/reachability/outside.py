"""What a database can't show: the files that the build should have, and the functions that other code of the program calls.

A mistake here may only keep a function that nobody calls. It must never hide a caller.
"""
from __future__ import annotations

import codecs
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
ASSEMBLY = frozenset((".s", ".asm"))
LINKED = frozenset(".s .asm .rs .go .swift .d".split())
# These reach the program only through its exports, and those are roots.
MANAGED = frozenset((".java", ".kt", ".cs"))
CODE = COMPILED | HEADERS | LINKED | MANAGED
# Programs that a build system compiles to find out what the compiler can do. They aren't part of the product.
PROBE = re.compile(r"(^|/)CMakeFiles/(CMakeScratch|CMakeTmp|[^/]+/CompilerId[A-Z]+)/|/Modules/CMake\w*CompilerABI\.|"
                   r"(^|/)(meson-private|\.?conftest[^/]*)/|(^|/)conftest\.\w+$", re.IGNORECASE)
_PRECOMPILED_HEADER = re.compile(r"(^|/)cmake_pch\.\w+\.\w+$")
# Letters of other scripts are there as UTF-8, see `source_text`.
WORD = re.compile(rb"[A-Za-z_$\x80-\xff][\w$\x80-\xff]*")
# Group 2 is a comment, group 3 a number like `1'000`, which has no literal, and group 4 the start of a literal or comment
# without an end. The rest is literals. They come first, because // and /* mean nothing in them.
_CODE_TOKENS = re.compile(
    rb'(?<![\w$\x80-\xff])(?:u8|[LuU])?R"([^()\\\s]{0,16})\(.*?\)\1"|"(?:\\.|[^"\\\n])*"|' + rb"'(?:\\.|[^'\\\n])+'|"
    rb"(//(?:\\\n|[^\n])*|/\*.*?\*/)|((?<![\w$\x80-\xff])\.?\d[\w.$\x80-\xff]*(?:'[\w.$\x80-\xff]+)+)|([\"'][^\n]*|/\*)", re.DOTALL)
_WORD_LETTER = re.compile(rb"[\w$\x80-\xff]")
_MARKS = ((codecs.BOM_UTF32_LE, "utf-32"), (codecs.BOM_UTF32_BE, "utf-32"), (codecs.BOM_UTF16_LE, "utf-16"),
          (codecs.BOM_UTF16_BE, "utf-16"))
_FIRST_TOKEN = re.compile(rb"[^\s\\]+")
_ESCAPED_LETTER = re.compile(rb"(?<!\\)\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|u\{([0-9a-fA-F]+)\})")
# In a code page of East Asia, a backslash can be the second half of a letter.
_HALF_A_LETTER = re.compile(rb"[\x80-\xff]\\[\n\"'\\]")
# GCC ignores the spaces after the backslash, so the comment goes on in the next line. MSVC doesn't.
_ENDLESS_COMMENT = re.compile(rb"//[^\n]*\\[ \t]+\n[^\n]*(?:/\*|\")")
_MESSAGE = re.compile(rb"[ \t]*(?:#|%:)[ \t]*(?:error|warning|pragma|include\w*|import|line)\b")
_DIGRAPH = re.compile(rb"<::(?![:>])|<[:%]|[:%]>")       # in `a<::b>`, `<` and `::` are two tokens
_DIGRAPHS = {b"<:": b"[ ", b":>": b"] ", b"<%": b"{ ", b"%>": b"} "}
_LINKER_NAME = re.compile(rb"\?[?\w]\w*@|_Z\w+")
_ASSEMBLY_CONDITION = re.compile(rb"^[ \t]*(?:[#%.]?[ \t]*(?:if|comment\b|macro\b|rept\b)|[\w$]+[ \t]+macro\b)", re.MULTILINE | re.IGNORECASE)
_ASSEMBLY_PROCEDURE = re.compile(rb"^[ \t]*([A-Za-z_$][\w$]*)[ \t]+proc\b(?![^\n;]*\bprivate\b)", re.MULTILINE | re.IGNORECASE)
_ASSEMBLY_LABEL = re.compile(rb"^[ \t]*([A-Za-z_$][\w$]*):", re.MULTILINE)
_ASSEMBLY_SHARED = re.compile(rb"^[ \t]*(?:\.globa?l|global)[ \t]+([\w$, \t]+)", re.MULTILINE | re.IGNORECASE)
_ASSEMBLY_WEAK = re.compile(rb"^[^\n]*\bweak[^\n]*", re.MULTILINE | re.IGNORECASE)    # another file can have the one that counts
_ASSEMBLY_END = re.compile(rb"^[ \t]*\.?end\b(?![ \t]*:)", re.MULTILINE | re.IGNORECASE)     # what follows isn't assembled
_LENGTH = re.compile(r"\d+")
_SECTION = re.compile(r"(NAME|LIBRARY|EXPORTS|IMPORTS|SECTIONS|SEGMENTS|STUB|HEAPSIZE|STACKSIZE|VERSION|DESCRIPTION|CODE|DATA)\b(.*)")
_PRAGMA = re.compile(r"[/-]export:([^\s\")]+)", re.IGNORECASE)


class CompileList(NamedTuple):
    """``missing``: listed files that the database doesn't have. ``unlisted``: compiled files that no list has. ``assembly``: listed ones."""

    files: int
    missing: tuple[str, ...]
    unlisted: tuple[str, ...]
    assembly: tuple[str, ...] = ()


def read_compile_list(path: Path) -> list[str]:
    """The files of a ``compile_commands.json``, of a JSON list of paths, or of a text file with one path per line."""
    data = path.read_bytes()
    text = data.decode("utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig")
    if not text.lstrip().startswith("["):
        return [path for line in text.split("\n") if (path := line.strip(" \t\r"))]
    files = []
    for entry in json.loads(text):
        if isinstance(entry, str):
            files.append(entry)
            continue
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
    assembly: set[str] = set()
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
        for path in map(clean_path, names):
            if PurePosixPath(path).suffix.lower() in ASSEMBLY:
                assembly.add(path[len(root):] if same(path).startswith(same(root)) else path)
    return CompileList(len(listed), tuple(sorted(missing.values())),
                       tuple(sorted(path for path in compiled if is_compiled(path) and same(path) not in listed)), tuple(sorted(assembly)))


def assembly_names(data: bytes) -> set[str]:
    """The functions that an assembly file defines for others. None of a file with conditions or macros: they may leave some of them out."""
    if (text := source_text(data, linked=True)) is None:
        return set()
    text = re.sub(rb"/\*.*?(\*/|\Z)", b" ", text, flags=re.DOTALL)
    if _ASSEMBLY_CONDITION.search(text):
        return set()
    if end := _ASSEMBLY_END.search(text):
        text = text[:end.start()]
    weak = {name for found in _ASSEMBLY_WEAK.finditer(text) for name in re.findall(rb"[\w$]+", found[0])}
    shared = {name for found in _ASSEMBLY_SHARED.finditer(text) for name in re.split(rb"[\s,]+", found[1])}
    names = {found[1] for found in _ASSEMBLY_PROCEDURE.finditer(text)} | {found[1] for found in _ASSEMBLY_LABEL.finditer(text)} & shared
    return {name.decode() for name in names - weak}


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


def source_text(data: bytes, *, linked: bool = False) -> bytes | None:
    """A source file in UTF-8, with ``\\n`` at the end of each line. A name that goes on in the next line is in one piece.

    None: nobody can tell all names in it, because it isn't text, or has letters of an unknown code page outside comments and
    literals. For a file of another compiler (``linked``), only the first is checked: its comments look different.
    """
    if (text := as_utf8(data)) is None:
        return None
    text = re.sub(rb"\r+\n", b"\n", text)
    if not linked and not is_utf8(text) and (_HALF_A_LETTER.search(text) or not without_comments(text)[1].isascii()):
        return None
    text = with_letters(text)
    if b"\\\n" not in text:
        return text
    lines = text.split(b"\n")
    after = len(lines) - 1          # the next line that has more than a backslash
    for at in range(len(lines) - 2, -1, -1):
        if re.search(rb"[^\s\\]\\$", lines[at]) and (rest := _FIRST_TOKEN.match(lines[after])):
            lines[at] = lines[at][:-1] + rest[0] + b" \\"
            lines[after] = lines[after][rest.end():]
        if lines[at] != b"\\":
            after = at
    return b"\n".join(lines)


def as_utf8(data: bytes) -> bytes | None:
    """The file without a byte order mark, in UTF-8 if it has one. None: it isn't text."""
    encoding = next((name for mark, name in _MARKS if data.startswith(mark)), "")
    try:
        data = data.decode(encoding).encode() if encoding else data.removeprefix(codecs.BOM_UTF8)
    except UnicodeError:
        return None
    return None if b"\0" in data else data


def is_utf8(text: bytes) -> bool:
    try:
        text.decode()
    except UnicodeError:
        return False
    return True


def with_letters(text: bytes) -> bytes:
    """`\\u00fc` is another way to write a letter in a name."""
    return _ESCAPED_LETTER.sub(_letter, text)


def _letter(found: re.Match[bytes]) -> bytes:
    number = int(found[1] or found[2] or found[3], 16)
    return chr(number).encode() if 0x80 <= number <= 0x10ffff and not 0xd800 <= number < 0xe000 else found[0]


def without_comments(text: bytes, *, one_line: bool = False) -> tuple[bytes, bytes]:
    """The text without comments, and also without literals: `""` is there for one with a suffix.

    The lines stay, unless ``one_line`` is set: then a comment or literal doesn't end a line, as for the compiler.

    Both are the whole text if compilers can disagree about it, see ``is_clear``.
    """
    return _parts(text, one_line) or (_without_digraphs(text),) * 2


def is_clear(text: bytes) -> bool:
    """Whether every compiler finds the same comments and literals in it."""
    return _parts(text) is not None


def _parts(text: bytes, one_line: bool = False) -> tuple[bytes, bytes] | None:
    if b"\r" in text or _ENDLESS_COMMENT.search(text):
        return None
    code, structure, at = [], [], 0
    for found in _CODE_TOKENS.finditer(text):
        token, before = found[0], _without_digraphs(text[at:found.start()])
        at = found.end()
        if one_line:
            token = token.replace(b"\n", b" ")
        blank = b" " + b"\n" * token.count(b"\n")
        if found[2]:
            in_code = in_structure = blank
        elif found[3]:
            in_code, in_structure = token, token.replace(b"'", b"")
        elif found[4]:      # only the text of a message can have a single quote
            if b"/*" in token or not _MESSAGE.match(text, text.rfind(b"\n", 0, found.start()) + 1):
                return None
            in_code = in_structure = token
        else:
            in_code, in_structure = token, blank + (b'""' if _WORD_LETTER.match(text, at) else b"")
        code += before, in_code
        structure += before, in_structure
    rest = _without_digraphs(text[at:])
    return b"".join([*code, rest]), b"".join([*structure, rest])


def _without_digraphs(text: bytes) -> bytes:
    """`<:` is another way to write `[`. The text keeps its length."""
    return _DIGRAPH.sub(lambda found: _DIGRAPHS.get(found[0], found[0]), text)


def mentions(path: Path, text: bytes | None = None) -> tuple[dict[str, int], dict[str, int]] | None:
    """The words of a source file, and the names in its linker names, each with the first line. None: nobody can tell them.

    Comments of C and C++ don't count. ``text``: the content of the file, if it is already read.
    """
    if text is None:
        try:
            text = path.read_bytes()
        except OSError as exc:
            raise ValueError(f"a reviewed source file can't be read: {path}: {exc.strerror}") from exc
    linked = path.suffix.lower() in LINKED
    if (text := source_text(text, linked=linked)) is None:
        return None
    if not linked:
        text = without_comments(text)[0]
    words: dict[str, int] = {}
    linker_names: dict[str, int] = {}
    for number, line in enumerate(text.split(b"\n"), 1):
        for word in WORD.findall(line):
            words.setdefault(word.decode("utf-8", "replace"), number)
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
    data = path.read_bytes()
    encoding = next((name for mark, name in _MARKS if data.startswith(mark)), "utf-8-sig")
    for number, line in enumerate(data.decode(encoding, errors="replace").splitlines(), 1):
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


__all__ = ["CODE", "WORD", "COMPILED", "HEADERS", "LINKED", "MANAGED", "PROBE", "CompileList", "Export", "SourceArchive", "definition_file",
           "as_utf8", "export", "is_clear", "is_compiled", "is_utf8", "match_compile_lists", "mentions", "pragma_exports", "read_compile_list", "source_text",
           "with_letters", "without_comments"]
