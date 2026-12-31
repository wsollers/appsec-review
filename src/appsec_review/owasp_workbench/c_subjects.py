"""Deterministic C and C++ subject recognition over accepted source bytes (T-5013).

A subject is one complete function definition (or one named type definition for the session family)
with the entry and sink lines the reviewed recogniser families found inside it. Recognition is a
review question, never a verdict: it names where a worker must look and what it must establish.

The scanner needs no compiler or tree-sitter at inference time. Comments, string and character
literal contents and preprocessor lines are blanked (lengths and newlines preserved), brace blocks
are matched on the blanked text, and a block whose head ends in a parameter list is a function.
Accepted tree-sitter ``function_definition`` spans prioritise the same subjects in
``evidence.component_evidence``; the scanner is what makes a subject re-derivable from the excerpt
bytes alone, which citation re-resolution requires.

Known limits, recorded as limitations rather than hidden: macro bodies are not scanned, a function
produced by a macro has no name, K&R definitions and unbalanced braces end the scan of that file
with a named gap, and recognition is lexical (a call is a name followed by a parenthesis).
"""
from __future__ import annotations

from bisect import bisect_left
from dataclasses import dataclass, field
from functools import lru_cache
import re
from typing import Any, Mapping, Sequence

from appsec_review.process_launch import PROCESS_LAUNCHES
from appsec_review.sql_execution import SQL_CALL_NAMES, SQL_TEXT, is_sql_execution, query_position

from . import c_heads, crypto_code, login_code, request_code, session_code


LANGUAGE = "c-cpp"
RECOGNISER_VERSION = "c-cpp-source-subjects/1"
SUFFIXES = frozenset({".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp", ".hxx", ".ipp", ".inl"})
LANGUAGE_NAMES = frozenset({"c", "c++", "cpp", "cxx", "c/c++", "objective-c"})
_KEYWORDS = frozenset({
    "if", "else", "for", "while", "do", "switch", "return", "sizeof", "case", "default", "try", "catch",
    "alignof", "decltype", "typeid", "static_assert", "_Static_assert", "__attribute__", "throw", "new", "delete",
})
_QUALIFIERS = ("const", "volatile", "override", "final", "noexcept", "constexpr", "mutable", "&&", "&")
_IDENT = r"[A-Za-z_][A-Za-z0-9_]*"
_NAME = re.compile(r"((?:" + _IDENT + r"\s*::\s*)*(?:operator\s*[^\s(]*|~?" + _IDENT + r")(?:\s*<[^<>(){};]*>)?)\s*$")
_CONTAINER = re.compile(r"^(?:inline\s+)?namespace(?:\s+[\w:]+)?(?:\s*=\s*[\w:]+)?$|^extern\s*\"[^\"]*\"$")
_TYPE = re.compile(
    r"^(?:(?:typedef|template\s*<[^{]*>)\s+)?(?:struct|class|union)\s+(?:alignas\s*\([^)]*\)\s+)?"
    r"(?P<name>" + _IDENT + r")(?:\s+final)?(?:\s*:\s*[^{]*)?$")
_ANONYMOUS_TYPE = re.compile(r"^(?:typedef\s+)?(?:struct|class|union)\s*$")

# Recogniser families: the reviewed procedures in ``obligations.py`` name these ids.
INPUT_ENTRY = "c_input_entry/1"
COMMAND_SINK = "c_command_sink/1"
FORMAT_SINK = "c_format_sink/1"
COPY_SINK = "c_copy_sink/1"
ALLOCATION_SIZE = "c_allocation_size/1"
MEMORY_RELEASE = "c_memory_release/1"
FILE_PATH = "c_file_path/1"
SESSION_STATE = "c_session_state/1"
LOG_SINK = "c_log_sink/1"
ERROR_PATH = "c_error_path/1"
SQL_SINK = "c_sql_execution/1"
SIGN_IN = "c_sign_in/1"
REMOTE_REQUEST = "c_remote_request/1"
LOGIN_CHECK = "c_login_check/1"
CRYPTOGRAPHY = "c_cryptography/1"
FAMILIES = (INPUT_ENTRY, COMMAND_SINK, FORMAT_SINK, COPY_SINK, ALLOCATION_SIZE, MEMORY_RELEASE, FILE_PATH,
            SESSION_STATE, LOG_SINK, ERROR_PATH, SQL_SINK, SIGN_IN, REMOTE_REQUEST, LOGIN_CHECK, CRYPTOGRAPHY)
# Families with places of their own beside the evidence cap: they never select a function for another family, and
# their records serve only the controls that ask about them. Each module names the phase a control asks about.
APART = {REMOTE_REQUEST: request_code, LOGIN_CHECK: login_code, CRYPTOGRAPHY: crypto_code}
FAMILY_LABELS = {
    INPUT_ENTRY: "input entry", COMMAND_SINK: "command sink", FORMAT_SINK: "format sink",
    COPY_SINK: "copy sink", ALLOCATION_SIZE: "allocation size", MEMORY_RELEASE: "memory release",
    FILE_PATH: "file path", SESSION_STATE: "session state", LOG_SINK: "log sink", ERROR_PATH: "error path",
    SQL_SINK: "SQL execution", SIGN_IN: "sign-in", REMOTE_REQUEST: "remote request",
    LOGIN_CHECK: "login check", CRYPTOGRAPHY: "cryptography",
}

_ENTRY_CALLS = frozenset({
    "recv", "recvfrom", "recvmsg", "read", "pread", "readv", "fgets", "gets", "fread", "getline", "getdelim",
    "scanf", "fscanf", "sscanf", "getchar", "fgetc", "getc", "getenv", "secure_getenv", "accept", "accept4",
    "SSL_read", "zmq_recv",
})
_COMMAND_CALLS = frozenset(PROCESS_LAUNCHES)
# Format-string argument position of each printf-family function.
_FORMAT_POSITION = {
    "printf": 0, "vprintf": 0, "wprintf": 0, "fprintf": 1, "vfprintf": 1, "fwprintf": 1, "dprintf": 1,
    "vdprintf": 1, "sprintf": 1, "vsprintf": 1, "snprintf": 2, "vsnprintf": 2, "swprintf": 2, "syslog": 1,
    "vsyslog": 1, "asprintf": 1, "vasprintf": 1, "err": 1, "errx": 1, "warn": 0, "warnx": 0,
    "printf_s": 0, "sprintf_s": 2, "snprintf_s": 2,
}
_COPY_CALLS = frozenset({
    "strcpy", "strcat", "stpcpy", "strncpy", "strncat", "sprintf", "vsprintf", "gets", "memcpy", "memmove",
    "bcopy", "wcscpy", "wcscat", "wmemcpy", "strcpy_s", "memcpy_s",
})
# Size argument position of each allocator.
_ALLOCATION_POSITION = {"malloc": 0, "calloc": 1, "realloc": 1, "reallocarray": 1, "alloca": 0,
                        "aligned_alloc": 1, "valloc": 0, "pvalloc": 0}
_RELEASE_CALLS = frozenset({"free", "cfree", "munmap", "fclose", "close", "pclose", "closedir"})
# Path argument position of each path-taking call.
_PATH_POSITION = {
    "fopen": 0, "freopen": 0, "open": 0, "open64": 0, "creat": 0, "realpath": 0, "stat": 0, "lstat": 0,
    "stat64": 0, "access": 0, "unlink": 0, "remove": 0, "rename": 0, "mkdir": 0, "rmdir": 0, "opendir": 0,
    "chmod": 0, "chown": 0, "readlink": 0, "link": 0, "symlink": 0, "truncate": 0, "chdir": 0, "mkfifo": 0,
    "mknod": 0, "utime": 0, "openat": 1, "fstatat": 1, "unlinkat": 1, "faccessat": 1, "mkdirat": 1,
    "renameat": 1, "readlinkat": 1, "ifstream": 0, "ofstream": 0, "fstream": 0, "wifstream": 0, "wofstream": 0,
    # The underscore, wide and checked forms of the same calls in the Microsoft C library.
    "_wfopen": 0, "_fsopen": 0, "_wfsopen": 0, "fopen_s": 1, "_wfopen_s": 1, "_wfreopen": 0, "freopen_s": 1,
    "_wfreopen_s": 1, "_open": 0, "_wopen": 0, "_sopen": 0, "_wsopen": 0, "_sopen_s": 1, "_wsopen_s": 1,
    "_creat": 0, "_wcreat": 0, "_fullpath": 1, "_wfullpath": 1, "_stat": 0, "_stat32": 0, "_stat64": 0,
    "_wstat": 0, "_wstat32": 0, "_wstat64": 0, "_access": 0, "_waccess": 0, "_access_s": 0, "_waccess_s": 0,
    "_unlink": 0, "_wunlink": 0, "_wremove": 0, "_wrename": 0, "_mkdir": 0, "_wmkdir": 0, "_rmdir": 0,
    "_wrmdir": 0, "_chmod": 0, "_wchmod": 0, "_chdir": 0, "_wchdir": 0, "_utime": 0, "_wutime": 0,
}
# Path-taking calls whose name is also an everyday word, with the fewest and most arguments they take, including the
# ``std::filesystem`` overloads. ``open`` is variadic, and takes one inside a class derived from a file stream.
_EVERYDAY_PATH_CALLS = {"open": (1, 1 << 30), "stat": (2, 2), "access": (2, 2), "unlink": (1, 1), "remove": (1, 2),
                        "rename": (2, 3), "link": (2, 2), "truncate": (2, 2), "_open": (2, 3), "_stat": (2, 2),
                        "_access": (2, 2), "_unlink": (1, 1)}
# Scopes of the library's own file functions, and words of a scope that is about files.
_FILE_SCOPE = re.compile(r"(?i)^(?:std|(?:std|boost|b|g)?fs|.*(?:file|path|director(?:y|ies)|folder|disk).*)$")
# Words that can stand before a call where a declaration has its type.
_EXPRESSION_WORDS = _KEYWORDS | {"goto", "co_return", "co_await", "co_yield", "not", "and", "or", "xor", "compl"}
_TYPE_KEYS = frozenset({"struct", "class", "union", "enum", "typename"})
_TEMPLATE_LIST = re.compile(r"(?<=\w)\s*<[\w\s:,*&\[\]()]*>")
_C_STRING = re.compile(r"\b(?:char|wchar_t|T?CHAR|WCHAR)\b[\s\w]*\*|\bLPC?[TW]?STR\b")
_DECLARED_TYPE = re.compile(_IDENT + r"(?:\s*::\s*" + _IDENT + r"|[\s*&]+" + _IDENT + r")*[\s*&]*")
_LOG_CALLS = frozenset({"syslog", "vsyslog", "openlog", "perror", "err", "errx", "warn", "warnx"})
_STDOUT_CALLS = frozenset({"printf", "vprintf", "puts", "fputs", "fprintf", "vfprintf", "putchar", "fwrite",
                           "fputc", "putc", "dprintf"})
_LOG_NAME = re.compile(r"(?i)(?:^|_)(?:log|audit|trace|debug|warn|err)[a-z0-9]*(?:_|$)")
# Words that begin like a logging name but are about signing in, logic or the logarithm.
_NOT_LOGGING = frozenset({"login", "logins", "logout", "logon", "logoff", "logged", "logic", "logical", "logically",
                          "logistic", "logo", "logos"})
_LOGARITHM = re.compile(r"log(?:2|10|1p|b)[fl]?")
_SESSION_NAME = re.compile(r"(?i)session|token|cookie")
_ERROR_RETURN = re.compile(r"\breturn\s+(?:-\s*1|-\s*[A-Z][A-Z0-9_]+|NULL|nullptr|false|EXIT_FAILURE)\s*;")
_ERROR_CALLS = frozenset({"exit", "_exit", "_Exit", "abort", "quick_exit", "perror", "strerror", "strerror_r"})
_CALL = re.compile(r"(?<![\w.>])(" + _IDENT + r"(?:\s*::\s*" + _IDENT + r")*)\s*\(")
_NEW_ARRAY = re.compile(r"\bnew\s+(?:\([^)]*\)\s*)?[\w:<>]+\s*\[([^\]]*)\]")
_DELETE = re.compile(r"\bdelete\b")
_STREAM_OPEN = re.compile(r"\b(?:std\s*::\s*)?w?[io]?fstream\s+" + _IDENT + r"\s*\(")
_STREAM_STDERR = re.compile(r"\b(?:std\s*::\s*)?(?:cerr|clog)\b")
_SQL_CALL = re.compile(r"\b(" + "|".join(sorted(SQL_CALL_NAMES)) + r")\s*(?:<[^<>(){};]*>\s*)?\(",
                       re.IGNORECASE)
_WHOLE_LITERAL = re.compile(r"\s*(?:(?:L|u8|u|U)?R?\"[^\"]*\"\s*)+")
_BUILD_CALLS = (r"(?:v?s[nw]*printf(?:_s)?|(?:str|wcs)n?(?:cat|cpy)(?:_s)?|strl(?:cat|cpy)|format_to(?:_n)?"
                r"|mem(?:cpy|move))")


@dataclass(frozen=True, slots=True)
class CFunction:
    """One complete definition: ``kind`` is ``function`` or ``type``; lines are 1-based, inclusive."""
    kind: str
    name: str
    first: int
    last: int
    start: int
    end: int
    families: Mapping[str, tuple[int, ...]] = field(default_factory=dict)
    entries: tuple[int, ...] = ()
    # SQL execution only: the lines that declare, assign or extend a variable the query argument names.
    query_lines: tuple[int, ...] = ()
    # Lines whose names only resemble a family. They describe the subject in its record and select nothing.
    mentions: Mapping[str, tuple[int, ...]] = field(default_factory=dict)
    # Session state only: whether the code creates, keeps or ends the session (``session_code.PHASES``).
    session_phases: frozenset[str] = frozenset()
    # Sign-in only: whether the code signs somebody in, checks a credential or sends one.
    sign_in_phases: frozenset[str] = frozenset()
    # Families of ``APART`` only: what the code does, in the phases of the family's module.
    apart_phases: Mapping[str, frozenset[str]] = field(default_factory=dict)

    @property
    def recognized(self) -> bool:
        return bool(self.families)


@dataclass(frozen=True, slots=True)
class CScan:
    functions: tuple[CFunction, ...]
    gaps: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class LateScan:
    """What only the second reading of the block heads (``c_heads``) finds.

    It stands apart, so that what the first reading gives, and every question asked from it, stays the same.
    """
    functions: tuple[CFunction, ...] = ()
    # First and last line of each block with statements that neither reading understands.
    unread: tuple[tuple[int, int], ...] = ()


def is_c_source(path: str, language: str | None) -> bool:
    suffix = path[path.rfind("."):].lower() if "." in path.rsplit("/", 1)[-1] else ""
    return suffix in SUFFIXES and (not language or language.lower() in LANGUAGE_NAMES)


# Not the end of a longer name: FOLDER"x" is a macro before an ordinary literal.
_RAW_PREFIX = re.compile(r"(?<!\w)(?:u8|[uUL])?R\Z")
_ANY_R = re.compile(r"R\Z")
_MACRO_BEFORE_LITERAL = re.compile(r'\wR"')


def blank(text: str, raw_prefix: re.Pattern[str] = _RAW_PREFIX) -> str:
    """Replace comment, literal and preprocessor contents with spaces; keep every newline and offset."""
    out = list(text)
    i, n = 0, len(text)
    line_start = True
    while i < n:
        ch = text[i]
        if ch == "\n":
            line_start = True
            i += 1
            continue
        if line_start and ch == "#" and text[:i].rsplit("\n", 1)[-1].strip() == "":
            while i < n and text[i] != "\n":
                if text[i] == "\\" and i + 1 < n and text[i + 1] == "\n":
                    out[i] = " "
                    i += 2
                    continue
                out[i] = " "
                i += 1
            continue
        if not ch.isspace():
            line_start = False
        if text.startswith("//", i):
            while i < n and text[i] != "\n":
                out[i] = " "
                i += 1
            continue
        if text.startswith("/*", i):
            close = text.find("*/", i + 2)
            close = n if close < 0 else close + 2
            for j in range(i, close):
                if text[j] != "\n":
                    out[j] = " "
            i = close
            continue
        if ch in "\"'" and not (ch == "'" and _digit_separator(text, i)):
            quote = ch
            raw = ch == '"' and raw_prefix.search(text, max(0, i - 4), i) is not None
            if raw:
                close_delim = text.find("(", i)
                delim = text[i + 1:close_delim] if 0 < close_delim - i < 20 else None
                if delim is not None:
                    terminator = ")" + delim + "\""
                    close = text.find(terminator, close_delim)
                    close = n if close < 0 else close + len(terminator)
                    for j in range(i + 1, close - 1):
                        if text[j] != "\n":
                            out[j] = " "
                    i = close
                    continue
            j = i + 1
            while j < n and text[j] != quote and text[j] != "\n":
                if text[j] == "\\":
                    j += 1
                j += 1
            for k in range(i + 1, min(j, n)):
                if text[k] != "\n":
                    out[k] = " "
            i = min(j + 1, n)
            continue
        i += 1
    return "".join(out)


@lru_cache(maxsize=1)
def _blanked(text: str) -> str:
    """The latest file's blanked text: every definition in one file is normalised from the same copy.

    It takes every ``R"`` for a raw literal, also the end of a macro before an ordinary one, and so can hide the rest
    of a file. The first reading keeps that; ``_blanked_exactly`` is what the second reading works on.
    """
    return blank(text, _ANY_R)


@lru_cache(maxsize=1)
def _blanked_exactly(text: str) -> str:
    return blank(text) if _MACRO_BEFORE_LITERAL.search(text) else _blanked(text)


def _digit_separator(text: str, i: int) -> bool:
    return i > 0 and text[i - 1].isdigit() and i + 1 < len(text) and text[i + 1].isalnum()


def _match_brace(blanked: str, start: int, end: int) -> int:
    depth = 0
    for i in range(start, end):
        if blanked[i] == "{":
            depth += 1
        elif blanked[i] == "}":
            depth -= 1
            if depth == 0:
                return i
    return -1


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _function_name(head: str) -> str | None:
    """The declarator name of a head that ends in a parameter list plus qualifiers, or None."""
    stripped = head.rstrip()
    while True:
        changed = False
        for qualifier in _QUALIFIERS:
            if stripped.endswith(qualifier) and re.search(r"(?:^|[\s)>])" + re.escape(qualifier) + r"$", stripped):
                stripped = stripped[:-len(qualifier)].rstrip()
                changed = True
        arrow = re.search(r"->\s*[\w:<>*&\s]+$", stripped)
        if arrow is not None and ")" in stripped[:arrow.start()]:
            stripped = stripped[:arrow.start()].rstrip()
            changed = True
        if stripped.endswith(")"):
            open_index = _match_backwards(stripped, len(stripped) - 1)
            if open_index < 0:
                return None
            word = re.search(r"(\w+)\s*$", stripped[:open_index])
            if word is not None and word.group(1) in {"noexcept", "throw", "__attribute__", "alignas", "decltype",
                                                      "__declspec", "requires"}:
                stripped = stripped[:word.start(1)].rstrip()
                continue
            break
        if not changed:
            return None
    # A constructor initializer list ``Name(args) : base(x), member(y)`` follows the parameter list.
    colon = _initializer_colon(stripped)
    if colon >= 0 and stripped[:colon].rstrip().endswith(")"):
        stripped = stripped[:colon].rstrip()
    open_index = _match_backwards(stripped, len(stripped) - 1)
    if open_index < 0:
        return None
    before_params = stripped[:open_index]
    match = _NAME.search(before_params)
    if match is None:
        return None
    name = re.sub(r"\s+", "", match.group(1))
    bare = name.rsplit("::", 1)[-1].lstrip("~")
    if not bare or bare in _KEYWORDS or bare[0].isdigit():
        return None
    prefix = before_params[:match.start(1)].rstrip()
    if prefix.endswith(("=", "return", ",", "(", "&&", "||", "!", "?")) or (
            prefix.endswith(":") and not prefix.endswith("::")):
        return None
    return name


def _initializer_colon(text: str) -> int:
    depth = 0
    for i in range(len(text) - 1, -1, -1):
        ch = text[i]
        if ch == ")":
            depth += 1
        elif ch == "(":
            depth -= 1
        elif ch == ":" and depth == 0 and not (i > 0 and text[i - 1] == ":") and not text[i + 1:i + 2] == ":":
            return i
    return -1


def _match_backwards(text: str, close: int, opener: str = "(", closer: str = ")") -> int:
    depth = 0
    for i in range(close, -1, -1):
        if text[i] == closer:
            depth += 1
        elif text[i] == opener:
            depth -= 1
            if depth == 0:
                return i
    return -1


@lru_cache(maxsize=1)
def scan(text: str) -> CScan:
    """Every complete function and named type definition of a C/C++ translation unit, in line order.

    The latest result is kept: the subjects and the gaps of one file are asked for one after the other.
    """
    blanked = _blanked(text)
    functions: list[CFunction] = []
    gaps: list[str] = []
    _scan_region(text, blanked, 0, len(blanked), functions, gaps, {}, nested=False)
    own = _own_functions(blanked, functions)
    if own:
        functions, gaps = [], []
        _scan_region(text, blanked, 0, len(blanked), functions, gaps, own, nested=False)
    functions.sort(key=lambda item: (item.first, item.last, item.kind, item.name))
    return CScan(tuple(functions), tuple(dict.fromkeys(gaps)))


_LONG_DIRECTIVE = re.compile(r"^[ \t]*#(?:[^\r\n]*\\\r\n)+[^\r\n]*", re.MULTILINE)


def _without_macro_bodies(text: str, blanked: str) -> str:
    """``blanked`` without the later lines of a directive in a file whose lines end in a carriage return.

    ``blank`` leaves them, and the subjects of the first reading depend on that.
    """
    parts, at = [], 0
    for match in _LONG_DIRECTIVE.finditer(text) if "\\\r\n" in text else ():
        parts += (blanked[at:match.start()], re.sub(r"[^\r\n]", " ", match.group()))
        at = match.end()
    return "".join((*parts, blanked[at:])) if parts else blanked


@lru_cache(maxsize=1)
def scan_late(text: str) -> LateScan:
    """The second reading of a file, for those who ask for it."""
    functions = scan(text).functions
    blanked = _without_macro_bodies(text, _blanked_exactly(text))
    blocks, unread = c_heads.read_blocks(text, blanked, {item.end: item.kind for item in functions})
    if not blocks and not unread:
        return LateScan()
    lines = _LineNumbers(text)
    found = [CFunction(item.kind, item.name, lines.at(item.start), lines.at(item.end - 1), item.start, item.end)
             for item in blocks]
    own = _own_functions(blanked, [*functions, *found]) if found else {}
    late = [_type(text, blanked, item.name, item.first, item.last, item.start, item.end)
            if item.kind == "type" else
            _function(text, blanked, item.name, item.first, item.last, item.start, item.end, block.written, own)
            for item, block in zip(found, blocks)]
    return LateScan(tuple(sorted(late, key=lambda item: (item.first, item.last, item.kind, item.name))),
                    tuple((lines.at(start), lines.at(end - 1)) for start, end in unread))


class _LineNumbers:
    """Offsets to line numbers for many places of one text."""

    def __init__(self, text: str) -> None:
        self._ends = [match.start() for match in re.finditer("\n", text)]

    def at(self, offset: int) -> int:
        return bisect_left(self._ends, offset) + 1


@lru_cache(maxsize=1024)
def blank_excerpt(text: str) -> str:
    """``blank`` for a bounded excerpt, which is compared with every other excerpt of its rows."""
    return blank(text)


@lru_cache(maxsize=1024)
def scan_excerpt(text: str) -> CScan:
    """``scan`` for a bounded excerpt: every control row of a component reads the same excerpts."""
    return scan(text)


@lru_cache(maxsize=1024)
def scan_late_excerpt(text: str) -> tuple[CFunction, ...]:
    """The functions that only ``scan_late`` finds in a bounded excerpt."""
    return scan_late(text).functions


def _scan_region(text: str, blanked: str, start: int, end: int, out: list[CFunction], gaps: list[str],
                 own: Mapping[tuple[str, str], Sequence[tuple[int, int]]], *, nested: bool, owner: str = "") -> None:
    head_start = start
    i = start
    while i < end:
        ch = blanked[i]
        if ch == ";":
            head_start = i + 1
        elif ch == "}":
            head_start = i + 1
        elif ch == "{":
            close = _match_brace(blanked, i, end)
            if close < 0:
                gaps.append(f"unbalanced braces after line {_line_of(text, i)}; later definitions unscanned")
                return
            head = blanked[head_start:i]
            compact = re.sub(r"\s+", " ", head).strip()
            first_offset = head_start + (len(head) - len(head.lstrip()))
            first_line = _line_of(text, first_offset) if head.strip() else _line_of(text, i)
            last_line = _line_of(text, close)
            if _CONTAINER.match(compact):
                _scan_region(text, blanked, i + 1, close, out, gaps, own, nested=True)
            elif (type_match := _TYPE.match(compact)) is not None or _ANONYMOUS_TYPE.match(compact):
                name = type_match.group("name") if type_match else "<anonymous>"
                out.append(_type(text, blanked, name, first_line, last_line, first_offset, close + 1))
                _scan_region(text, blanked, i + 1, close, out, gaps, own, nested=True,
                             owner=f"{owner}{name}::" if name != "<anonymous>" else owner)
            else:
                name = _function_name(head)
                if name is not None:
                    written = name
                    if owner and "::" not in name:
                        name = owner + name
                    out.append(_function(text, blanked, name, first_line, last_line, first_offset, close + 1,
                                         written, own))
                elif compact and not nested and "=" not in compact and "enum" not in compact.split():
                    gaps.append(f"line {first_line}: unrecognised block head; 1 block omitted")
            i = close + 1
            head_start = i
            continue
        i += 1


def _arguments(blanked: str, open_index: int) -> list[str] | None:
    """Top-level comma-separated argument texts of the call whose ``(`` is at ``open_index``."""
    depth, current, values = 0, [], []
    for i in range(open_index, len(blanked)):
        ch = blanked[i]
        if ch in "([{":
            depth += 1
            if depth > 1:
                current.append(ch)
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                values.append("".join(current))
                return values
            current.append(ch)
        elif ch == "," and depth == 1:
            values.append("".join(current))
            current = []
        else:
            current.append(ch)
    return None


def _literal(argument: str) -> bool:
    value = argument.strip()
    return value.startswith(("\"", "L\"", "u8\"", "u\"", "U\"", "R\""))


def _constant_size(argument: str) -> bool:
    value = re.sub(r"\s+", "", argument)
    return bool(re.fullmatch(r"\(?(?:\([\w:*]+\))?\d+[uUlL]*\)?", value)
                or re.fullmatch(r"sizeof\(.*\)", value) or re.fullmatch(r"sizeof\s*\w+", value)
                or re.fullmatch(r"\d+[uUlL]*\*sizeof\(.*\)", value) or re.fullmatch(r"sizeof\(.*\)\*\d+[uUlL]*", value)
                or value in {"PATH_MAX", "BUFSIZ", "FILENAME_MAX", "NAME_MAX"})


def uses_parameter(text: str, lines: Sequence[int]) -> bool:
    """If the statements on these lines (1 is the first of ``text``) name a parameter of the function ``text`` defines."""
    blanked = blank(text)
    opened = blanked.find("(")
    listed = _arguments(blanked, opened) if 0 <= opened else None
    names = {found[-1] for value in listed or ()
             if len(found := re.findall(_IDENT, re.split(r"[=\[]", value, maxsplit=1)[0])) > 1}
    if not names:
        return False
    rows = blanked.split("\n")
    for line in lines:
        statement = ""
        for row in rows[line - 1:line + 5]:
            statement += row + "\n"
            if ";" in row:
                break
        if names.intersection(re.findall(_IDENT, statement)):
            return True
    return False


def _callee(body: str, start: int) -> str:
    """The callee that ends in the name at ``start``: its objects and scopes, without their arguments."""
    parts: list[str] = [_word_at(body, start)]
    i = start
    while True:
        i = _skip_space_back(body, i)
        operator = next((item for item in ("->", "::", ".") if body.endswith(item, 0, i)), None)
        if operator is None:
            return "".join(reversed(parts))
        parts.append(operator)
        i = _skip_space_back(body, i - len(operator))
        while i and body[i - 1] in ")]":
            opener = _match_backwards(body, i - 1, *("()" if body[i - 1] == ")" else "[]"))
            if opener < 0:
                return "".join(reversed(parts))
            i = _skip_space_back(body, opener)
        word = re.search(_IDENT + r"$", body[max(0, i - 200):i])
        if word is None:
            return "".join(reversed(parts))
        parts.append(word.group())
        i -= len(word.group())


def _word_at(body: str, start: int) -> str:
    match = re.compile(_IDENT).match(body, start)
    return match.group() if match else ""


def _skip_space_back(body: str, end: int) -> int:
    while end and body[end - 1].isspace():
        end -= 1
    return end


def _constant_variable(body: str, name: str, call: int) -> bool:
    """A ``const`` in scope at the call with one literal as its value, whose name is otherwise only read."""
    declarations = list(re.finditer(
        r"\b(?:const|constexpr)\s+(?:const\s+)?(?:char|wchar_t|auto|(?:std\s*::\s*)?w?string(?:_view)?)\b"
        r"(?:\s|\*|\bconst\b)*\b(" + re.escape(name) + r")\s*(?:\[\s*\]\s*)?=(?P<value>[^;]*);", body))
    if len(declarations) != 1 or not _WHOLE_LITERAL.fullmatch(declarations[0].group("value")):
        return False
    depth = 0
    for char in body[declarations[0].end():call]:
        depth += (char == "{") - (char == "}")
        if depth < 0:
            return False
    for use in re.finditer(r"\b" + re.escape(name) + r"\b", body):
        if use.start() == declarations[0].start(1):
            continue
        before, after = body[:use.start()].rstrip()[-1:], body[use.end():].lstrip()[:1]
        if use.start() < declarations[0].start() or before not in {"(", ","} or after not in {",", ")", "."}:
            return False
    return True


def _constant_query(raw: str, body: str, callee: str, arguments: Sequence[tuple[int, int]],
                    call: int) -> bool:
    """The query is a fixed text. For a helper that needs an SQL text in its last argument."""
    position = query_position(callee)
    if position == 0 and len(arguments) > 1:
        position = None
    if position is None:
        start, end = arguments[-1]
        return bool(_WHOLE_LITERAL.fullmatch(body[start:end]) and SQL_TEXT.match(raw[start:end].lstrip()))
    if len(arguments) <= position:
        return False
    start, end = arguments[position]
    value = body[start:end].strip()
    variable = re.fullmatch("(" + _IDENT + r")(?:\s*\.\s*(?:c_str|data)\s*\(\s*\))?", value)
    return bool(_WHOLE_LITERAL.fullmatch(value)
                or variable and _constant_variable(body, variable.group(1), call))


def _build_offsets(body: str, expression: str) -> list[int]:
    """Where the variables of a query argument are declared, assigned, extended or written by a format call."""
    offsets = []
    for name in sorted(set(re.findall(r"(?<![\w.>:])" + _IDENT + r"\b(?!\s*(?:\(|::))", expression)) - _KEYWORDS):
        word = re.escape(name)
        for pattern in (
                r"(?<![\w.>])" + word + r"\s*(?:\[[^\]]*\]\s*)?(?:=(?!=)|\+=|<<)",
                r"(?<![\w.>])" + word + r"\s*(?:\.|->)\s*(?:append|assign|insert|replace|push_back|format|printf|str)\w*\s*\(",
                r"\b" + _BUILD_CALLS + r"\s*\(\s*&?\s*" + word + r"\b",
                r"(?:string|stream|char|wchar_t|auto)\b[\s*&]*\b" + word + r"\s*[({;\[]"):
            offsets.extend(match.start() + len(match.group()) - len(match.group().lstrip())
                           for match in re.finditer(pattern, body, re.IGNORECASE))
    return offsets


def _sql_calls(raw: str, body: str) -> tuple[list[int], list[int]]:
    """The SQL calls that need a review of how their text is built, and the places that build it.

    A call with a fixed text needs none, nor does the execution of a prepared statement: its text was given to the call
    that prepared it. A helper without arguments shows neither, so it stays a question.
    """
    calls: list[int] = []
    builds: list[int] = []
    for match in _SQL_CALL.finditer(body, body.find("{") + 1):
        callee = _callee(body, match.start(1))
        if not is_sql_execution(callee):
            continue
        arguments = _argument_spans(body, match.end() - 1)
        if arguments is None or not arguments and query_position(callee) is not None:
            continue
        if arguments and _constant_query(raw, body, callee, arguments, match.start(1)):
            continue
        calls.append(match.start(1))
        position = query_position(callee)
        chosen = arguments if position is None else arguments[position:position + 1]
        for start, end in chosen:
            builds.extend(_build_offsets(body, body[start:end]))
    return calls, builds


def _argument_spans(body: str, open_index: int) -> list[tuple[int, int]] | None:
    values = _arguments(body, open_index)
    if values is None:
        return None
    if not "".join(values).strip():
        return []
    spans, start = [], open_index + 1
    for value in values:
        spans.append((start, start + len(value)))
        start += len(value) + 1
    return spans


def _without_templates(text: str) -> str:
    """The text without template argument lists, whose commas and brackets are not those of a call."""
    previous = None
    while text != previous:
        previous, text = text, _TEMPLATE_LIST.sub("", text)
    return text


def _statement_before(body: str, offset: int) -> str:
    """The text of the statement in front of ``offset``, without template arguments."""
    start = offset
    while start and body[start - 1] not in ";{}":
        if body[start - 1] == ":":
            if body[start - 2:start - 1] != ":":
                break
            start -= 1
        start -= 1
    return _without_templates(body[start:offset])


def _declares(body: str, offset: int) -> bool:
    """The name at ``offset`` is declared there: only a type stands before it in its statement.

    One word in capitals can be a macro in front of a call, so it does not settle the question.
    """
    before = _statement_before(body, offset)
    if "&&" in before or not before[-1:].isspace() and before[-1:] not in {"*", "&"}:
        return False
    words = re.findall(_IDENT, before)
    return (bool(_DECLARED_TYPE.fullmatch(before.strip())) and not _EXPRESSION_WORDS.intersection(words)
            and not (len(words) == 1 and words[0].isupper() and before[-1:].isspace()))


def _is_variable(body: str, name: str, call: int) -> bool:
    """A parameter or variable of this name is in scope at the call."""
    brace = body.find("{")
    for match in re.finditer(
            r"(\b" + _IDENT + r"|>)(?:\s*[*&]+\s*|\s+)" + name + r"\s*(?:=(?!=)|[;,)\[{])", body[:call]):
        if match.group(1) in _EXPRESSION_WORDS | _TYPE_KEYS:
            continue
        if match.start() > brace and body.count("(", brace, match.start()) != body.count(")", brace, match.start()):
            continue  # A parameter of a lambda, or part of an expression.
        depth = 0
        for char in body[match.end() - 1:call]:
            depth += (char == "{") - (char == "}")
            if depth < 0:
                break
        else:
            return True
    return False


def _parameter_counts(arguments: Sequence[str]) -> tuple[int, int]:
    """The fewest and most arguments a function with these parameters takes."""
    present = [item.strip() for item in arguments if item.strip() not in {"", "void"}]
    if any("..." in item for item in present):
        return 0, 1 << 30
    return sum("=" not in item for item in present), len(present)


def _own_functions(blanked: str, functions: Sequence[CFunction]) -> dict[tuple[str, str], list[tuple[int, int]]]:
    """The functions with an everyday name that the file defines itself, by class and name.

    A free function that takes a plain C string is left out: it stands in for the library function on some platform.
    """
    found: dict[tuple[str, str], list[tuple[int, int]]] = {}
    for item in functions:
        owner, _, short = item.name.rpartition("::")
        if short in _EVERYDAY_PATH_CALLS and item.kind == "function":
            head = re.compile(r"\b" + short + r"\s*\(").search(blanked, item.start, item.end)
            parameters = _arguments(blanked, head.end() - 1) if head else None
            if parameters is not None and (owner or not _C_STRING.search(parameters[0])):
                found.setdefault((owner, short), []).append(_parameter_counts(parameters))
    return found


def _path_call(body: str, offset: int, callee: str, arguments: Sequence[str], owner: str, bare: str,
               own: Mapping[tuple[str, str], Sequence[tuple[int, int]]]) -> bool:
    """Whether a call with the name of a path-taking function can be that function.

    A declaration never is. ``remove``, ``access`` and other everyday words are also algorithms, members, variables
    and functions of the project, so their scope and number of arguments must fit too. What the text cannot settle
    stays a file operation.
    """
    if not arguments[0].strip():
        return False
    if offset < body.find("{") and body.count("(", 0, offset) == body.count(")", 0, offset):
        return False  # The function's own name, or a member in the initialiser list of a constructor.
    if _declares(body, offset):
        return False
    short = callee.rsplit("::", 1)[-1]
    if short not in _EVERYDAY_PATH_CALLS:
        return True
    fewest, most = _EVERYDAY_PATH_CALLS[short]
    count = len(_arguments(f"({_without_templates(','.join(arguments))})", 0) or ())
    if not fewest <= count <= most:
        return False
    before = body[:_skip_space_back(body, offset)]
    if before.endswith("->") or before.endswith(".") and not before.endswith("..."):
        return False
    scopes = [item for item in callee.split("::")[:-1] if item not in _EXPRESSION_WORDS]
    if scopes:
        return bool(_FILE_SCOPE.match(scopes[-1]))
    if before.endswith("::") or "::" in callee:
        scope = before.removesuffix("::").rstrip()
        return not scope.endswith(">") or _without_templates(scope).endswith(">")  # ``List<T>::remove``
    if _is_variable(body, short, offset):
        return False
    if owner and (owner, short) in own:
        return False
    # Inside a function of that name the call can also be the library function it wraps.
    return bare == short or not any(low <= count <= high for low, high in own.get(("", short), ()))


def logging_name(name: str) -> bool:
    for part in name.split("_"):
        if _LOG_NAME.search(part) and _LOGARITHM.fullmatch(part) is None:
            words = session_code.words(part)
            if words[0] not in _NOT_LOGGING or words[0] == "logon" and len(words) > 1:  # ``LogOnError`` logs.
                return True
    return False


def _function(text: str, blanked: str, name: str, first: int, last: int, start: int, end: int,
              written_name: str, own: Mapping[tuple[str, str], Sequence[tuple[int, int]]]) -> CFunction:
    body = blanked[start:end]
    lines_offset = _line_of(text, start)
    families: dict[str, list[int]] = {}
    mentions: dict[str, list[int]] = {}
    entries: list[int] = []
    owner, _, bare = name.rpartition("::")

    def mark(family: str, offset: int, found: dict[str, list[int]] = families) -> None:
        line = lines_offset + body.count("\n", 0, offset)
        values = found.setdefault(family, [])
        if line not in values:
            values.append(line)

    logging_function = bool(_LOG_NAME.search(bare))
    session_function = bool(_SESSION_NAME.search(bare))
    for match in _CALL.finditer(body):
        callee = re.sub(r"\s+", "", match.group(1))
        short = callee.rsplit("::", 1)[-1]
        if short in _KEYWORDS and short not in {"new", "delete"}:
            continue
        arguments = _arguments(body, match.end() - 1)
        if arguments is None:
            continue
        offset = match.start(1)
        if short in _ENTRY_CALLS:
            mark(INPUT_ENTRY, offset)
            entries.append(lines_offset + body.count("\n", 0, offset))
        if short in _COMMAND_CALLS:
            mark(COMMAND_SINK, offset)
        position = _FORMAT_POSITION.get(short)
        if position is not None and len(arguments) > position and not _literal(arguments[position]):
            mark(FORMAT_SINK, offset)
        if short in _COPY_CALLS:
            mark(COPY_SINK, offset)
        position = _ALLOCATION_POSITION.get(short)
        if position is not None and len(arguments) > position and not _constant_size(arguments[position]):
            mark(ALLOCATION_SIZE, offset)
        if short in _RELEASE_CALLS and short in {"free", "cfree"}:
            mark(MEMORY_RELEASE, offset)
        position = _PATH_POSITION.get(short)
        if (position is not None and len(arguments) > position and not _literal(arguments[position])
                and _path_call(body, offset, callee, arguments, owner, bare, own)):
            mark(FILE_PATH, offset)
        if short in _LOG_CALLS or (short in {"fprintf", "vfprintf", "fputs", "fputc", "fwrite", "putc"}
                                   and any("stderr" in argument for argument in arguments)):
            mark(LOG_SINK, offset)
        elif short in _STDOUT_CALLS and logging_function:
            mark(LOG_SINK, offset, families if logging_name(bare) else mentions)
        elif short not in _STDOUT_CALLS and _LOG_NAME.search(short) and short != bare:
            mark(LOG_SINK, offset, families if logging_name(short) else mentions)
        if _SESSION_NAME.search(short) and short != bare:
            mark(SESSION_STATE, offset, mentions)
        if short in _ERROR_CALLS:
            mark(ERROR_PATH, offset)
    for match in _STREAM_OPEN.finditer(body):
        arguments = _arguments(body, match.end() - 1)
        if arguments and not _literal(arguments[0]):
            mark(FILE_PATH, match.start())
    for match in _NEW_ARRAY.finditer(body):
        if not _constant_size(match.group(1)):
            mark(ALLOCATION_SIZE, match.start())
    for match in _DELETE.finditer(body):
        mark(MEMORY_RELEASE, match.start())
    for match in re.finditer(r"\bargv\s*\[", body):
        mark(INPUT_ENTRY, match.start())
        entries.append(lines_offset + body.count("\n", 0, match.start()))
    for match in _STREAM_STDERR.finditer(body):
        mark(LOG_SINK, match.start())
    for match in _ERROR_RETURN.finditer(body):
        mark(ERROR_PATH, match.start())
    for match in re.finditer(r"\bthrow\b|\berrno\b", body):
        mark(ERROR_PATH, match.start())
    sql_calls, query_builds = _sql_calls(text[start:end], body)
    for offset in sql_calls:
        mark(SQL_SINK, offset)
    session_sites = session_code.function_sites(text[start:end], body, written_name, callee=_callee,
                                                keywords=_KEYWORDS)
    for offset in session_sites:
        mark(SESSION_STATE, offset)
    sign_in_sites = session_code.sign_in_sites(text[start:end], body, written_name)
    for offset in sign_in_sites:
        mark(SIGN_IN, offset)
    apart = {REMOTE_REQUEST: request_code.request_sites(body, written_name),
             LOGIN_CHECK: login_code.login_sites(text[start:end], body, written_name),
             CRYPTOGRAPHY: crypto_code.crypto_sites(text[start:end], body, written_name)}
    for family, sites in apart.items():
        for offset in sites:
            mark(family, offset)
    if session_function:
        mark(SESSION_STATE, 0, mentions)
    else:
        # A parameter or local of a session/token/cookie type mentions that state.
        for match in re.finditer(r"\b(" + _IDENT + r")(?:\s*\*)?(?:\s*&)?\s*" + _IDENT + r"\s*[,;=)]", body):
            if _SESSION_NAME.search(match.group(1)) and match.group(1) not in {"return", "sizeof"}:
                mark(SESSION_STATE, match.start(), mentions)
                break
    return CFunction("function", name, first, last, start, end,
                     {family: tuple(sorted(lines)) for family, lines in sorted(families.items())},
                     tuple(sorted(set(entries))),
                     tuple(sorted({lines_offset + body.count("\n", 0, offset) for offset in query_builds})),
                     {family: tuple(sorted(lines)) for family, lines in sorted(mentions.items())},
                     frozenset().union(*session_sites.values()), frozenset().union(*sign_in_sites.values()),
                     {family: frozenset().union(*sites.values()) for family, sites in apart.items() if sites})


def _type(text: str, blanked: str, name: str, first: int, last: int, start: int, end: int) -> CFunction:
    phases = session_code.type_phases(name, blanked[start:end])
    return CFunction("type", name, first, last, start, end, {SESSION_STATE: (first,)} if phases else {}, (),
                     session_phases=phases)


def only_apart(record: Mapping[str, Any]) -> bool:
    """Whether a function is in the evidence only for families of ``APART``.

    Such a record has a place of its own beside the evidence cap and serves only the controls that ask about it.
    """
    recognised = set((record.get("source_subject") or {}).get("recognisers") or ())
    return bool(recognised) and recognised <= set(APART)


def of_family(record: Mapping[str, Any], family: str) -> dict[str, Any] | None:
    """An ``only_apart`` record as the controls of one family see it, or None if it is not about that family."""
    subject = record["source_subject"]
    lines = subject["recognisers"].get(family)
    return {**record, "source_subject": {**subject, "recognisers": {family: lines}}} if lines else None


def normalized(text: str, item: CFunction, *, late: bool = False) -> str:
    """Whitespace- and comment-insensitive text of one definition, for a position-independent identity."""
    return re.sub(r"\s+", " ", (_blanked_exactly if late else _blanked)(text)[item.start:item.end]).strip()


def families_of(functions: Sequence[CFunction]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for item in functions:
        for family in item.families:
            counts[family] = counts.get(family, 0) + 1
    return dict(sorted(counts.items()))
