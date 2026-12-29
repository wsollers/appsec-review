"""Read-only Perforce queries through a closed list of ``p4`` command shapes.

Each allowed query is one typed method that builds a fixed argument list. No method accepts a
command name or a flag. ``_start`` is the only function that starts a process; it checks the whole
argument vector against ``_EXPORT_SHAPES`` (or ``_ACQUISITION_SHAPES``) first and raises
``P4CommandRefused`` when anything differs. There is no shell.

The module uses only the standard library (Python 3.10+) and imports nothing else from this
repository, because it also ships to Windows hosts inside a standalone exporter.

Results are lazy iterators. An error can arrive after some records, so a caller must run an iterator
to its end before it trusts the records. Every query is bounded in output bytes, records and wall
time (including the time the caller spends between records); the process is killed at a bound.

Output formats. ``marshal`` (``p4 -G``) is preferred: values are length-prefixed and unambiguous.
``tagged`` (``p4 -ztag``) is a fallback for a client whose ``-G`` output is unusable. Tagged text
prints values raw, so a multi-line value (a changelist description) can imitate structure:

* a description line that starts with ``... word`` reads as a field. It is rejected when the
  field already exists in the record and is otherwise undetectable;
* a blank line followed by the first field name of the stream (for example ``... change 5``)
  reads as a new record;
* line counts (``describe -ds``) print untagged text and are refused in this format.

Bytes that are not UTF-8 are kept as surrogate escapes, so a path from a record can be passed back
unchanged.
"""

from __future__ import annotations

from collections.abc import Callable, Generator, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import signal
import struct
import subprocess
import threading
import time
from typing import IO


PROGRAM_NAME = "appsec-review-export"
PROGRAM_VERSION = "1"
# Command aliases, and the option that disables them, arrived in client 2016.1.
MINIMUM_CLIENT = (2016, 1)
# Arguments written to one process, and arguments per server command inside that process.
BATCH_ARGUMENTS = 1000
SERVER_BATCH_ARGUMENTS = 128
MAX_CHANGELIST = 2 ** 31 - 1
MAX_COUNT = 1_000_000_000
MAX_PATH_BYTES = 4096
MAX_VALUE_BYTES = 16 * 1024 * 1024
MAX_FSTAT_FIELDS = 64

LOGIN_EXPIRED = "perforce_login_expired"
PERMISSION_DENIED = "perforce_permission_denied"
SERVER_LIMIT = "perforce_server_limit"
CONNECTION_FAILED = "perforce_connection_failed"
CLIENT_MISSING = "perforce_client_missing"
CLIENT_UNSUPPORTED = "perforce_client_unsupported"
COMMAND_TIMEOUT = "perforce_command_timeout"
OUTPUT_LIMIT = "perforce_output_limit"
PROTOCOL_ERROR = "perforce_protocol_error"
QUERY_FAILED = "perforce_query_failed"
COMMAND_REFUSED = "perforce_command_refused"
INVALID_ARGUMENT = "perforce_invalid_argument"

_SENTENCES = {
    LOGIN_EXPIRED: "the saved Perforce login has expired or is not accepted; log in to Perforce yourself, then retry",
    PERMISSION_DENIED: "the Perforce account is not permitted to read this",
    SERVER_LIMIT: "the Perforce server refused the query because it exceeds a server limit",
    CONNECTION_FAILED: "the Perforce server could not be reached",
    CLIENT_MISSING: "the p4 command-line client was not found",
    CLIENT_UNSUPPORTED: "the installed p4 client does not support a required feature",
    COMMAND_TIMEOUT: "the query exceeded its time limit and was stopped",
    OUTPUT_LIMIT: "the query exceeded an output limit and was stopped",
    PROTOCOL_ERROR: "the p4 client returned output that is not in the expected format",
    QUERY_FAILED: "the Perforce query failed",
    COMMAND_REFUSED: "the command is not on the read-only list and was not started",
    INVALID_ARGUMENT: "an argument is not valid and the query was not started",
}


class P4Error(RuntimeError):
    """A query failure with a stable ``reason``.

    The text holds only the reason, the query kind and fixed words. ``detail`` is a fixed word such
    as ``MaxScanRows``, ``wall_time``, ``output_bytes``, ``records``, ``value_bytes`` or
    ``json_output``. It never holds server, user, workspace, ticket or path values.
    """

    def __init__(self, reason: str, query: str, *, detail: str = "", exit_code: int | None = None) -> None:
        self.reason = reason
        self.query = query
        self.detail = detail
        self.exit_code = exit_code
        suffix = f" ({detail})" if detail else ""
        super().__init__(f"{reason}: {query}: {_SENTENCES[reason]}{suffix}")


class P4CommandRefused(P4Error):
    """The argument vector is not an allowed command shape. No process was started."""

    def __init__(self, detail: str) -> None:
        super().__init__(COMMAND_REFUSED, "command", detail=detail)


class P4InvalidArgument(P4Error, ValueError):
    """A caller's value failed validation. No process was started."""

    def __init__(self, query: str, detail: str) -> None:
        super().__init__(INVALID_ARGUMENT, query, detail=detail)


class _Failure(Exception):
    """Internal: carries server text as far as the class that decides whether it may be shown."""

    def __init__(self, reason: str, *, detail: str = "", exit_code: int | None = None, text: str = "") -> None:
        super().__init__(reason)
        self.reason = reason
        self.detail = detail
        self.exit_code = exit_code
        self.text = text


@dataclass(frozen=True, slots=True)
class P4Limits:
    """Bounds for one query, across all of its batches."""

    timeout_seconds: float = 300.0
    max_output_bytes: int = 256 * 1024 * 1024
    max_records: int = 1_000_000

    def __post_init__(self) -> None:
        if not (0 < self.timeout_seconds <= threading.TIMEOUT_MAX and self.max_output_bytes > 0
                and self.max_records > 0):
            raise P4InvalidArgument("limits", "limits")


@dataclass(frozen=True, slots=True)
class P4Record:
    """One result. ``kind`` is ``stat`` (see ``fields``), or ``info``/``text`` (see ``text``)."""

    kind: str
    fields: Mapping[str, str] = field(default_factory=dict)
    text: str = ""


@dataclass(frozen=True, slots=True)
class P4ClientVersion:
    release: str
    platform: str
    build: str
    text: str


@dataclass(frozen=True, slots=True)
class P4LoginStatus:
    """The login is accepted. ``seconds_remaining`` is None when the server reports no expiry."""

    seconds_remaining: int | None


@dataclass(frozen=True, slots=True)
class P4Observation:
    """What one query did. ``outcome`` is ``ok``, ``cancelled`` or an error reason."""

    kind: str
    duration_seconds: float
    records: int
    bytes: int
    outcome: str


# ---------------------------------------------------------------------------- names and validation


_ESCAPES = (("%", "%25"), ("@", "%40"), ("#", "%23"), ("*", "%2A"))
_UNESCAPE = (("%40", "@"), ("%23", "#"), ("%2A", "*"), ("%2a", "*"), ("%25", "%"))
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_BAD_PERCENT = re.compile(r"%(?!25|40|23|2[Aa])")
_WORKSPACE = re.compile(r"[^\s\x00-\x1f\x7f@#*%/\\\-][^\s\x00-\x1f\x7f@#*%/\\]{0,255}")
_SETTING = re.compile(r"[^\s\x00-\x1f\x7f\-][^\x00-\x1f\x7f]{0,1023}")
_FIELD = re.compile(r"[A-Za-z][A-Za-z0-9]{0,63}")
_FINGERPRINT = re.compile(r"(?:[0-9A-F]{2}:){19,31}[0-9A-F]{2}")
_DECIMAL = re.compile(r"[1-9][0-9]{0,9}")


def escape_depot(path: str) -> str:
    """Escape the characters Perforce reads as revision markers or wildcards in a file name."""
    for plain, escaped in _ESCAPES:
        path = path.replace(plain, escaped)
    return path


def unescape_depot(path: str) -> str:
    for escaped, plain in _UNESCAPE:
        path = path.replace(escaped, plain)
    return path


def _is_literal_path(path: str) -> bool:
    """``//depot/dir/file`` in escaped form: no wildcard, revision marker or relative component."""
    if not path.startswith("//") or _CONTROL.search(path) or "..." in path:
        return False
    if any(mark in path for mark in "@#*") or _BAD_PERCENT.search(path):
        return False
    try:
        if len(path.encode("utf-8", "surrogateescape")) > MAX_PATH_BYTES:
            return False
    except UnicodeEncodeError:
        return False
    parts = path[2:].split("/")
    return len(parts) >= 2 and not any(part in {"", ".", ".."} for part in parts)


def _is_tree_path(path: str) -> bool:
    """A literal directory followed by ``/...``."""
    return path.endswith("/...") and _is_literal_path(path[:-3] + "x")


def _is_number(text: str, maximum: int = MAX_COUNT) -> bool:
    return bool(_DECIMAL.fullmatch(text)) and int(text) <= maximum


def _is_changelist(text: str) -> bool:
    return _is_number(text, MAX_CHANGELIST)


def _is_file_operand(text: str) -> bool:
    for mark, valid in (("#", _is_number), ("@", _is_changelist)):
        path, found, revision = text.partition(mark)
        if found:
            return _is_literal_path(path) and valid(revision)
    return _is_literal_path(text)


def _is_revision_operand(text: str) -> bool:
    return _is_file_operand(text) and ("#" in text or "@" in text)


def _is_range_operand(text: str) -> bool:
    path, found, revisions = text.partition("@")
    first, separator, last = revisions.partition(",@")
    return (bool(found and separator) and (_is_literal_path(path) or _is_tree_path(path))
            and _is_changelist(first) and _is_changelist(last) and int(first) <= int(last))


def _is_tree_at_operand(text: str) -> bool:
    path, found, changelist = text.partition("@")
    return bool(found) and _is_tree_path(path) and _is_changelist(changelist)


def _is_print_operand(text: str) -> bool:
    return "#" in text and _is_file_operand(text)


def _is_workspace(text: str) -> bool:
    return bool(_WORKSPACE.fullmatch(text)) and "..." not in text


def _is_field_list(text: str) -> bool:
    names = text.split(",")
    return len(names) <= MAX_FSTAT_FIELDS and all(_FIELD.fullmatch(name) for name in names)


def _is_destination(text: str) -> bool:
    return os.path.isabs(text) and not _CONTROL.search(text)


def _changelist(query: str, value: int) -> str:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_CHANGELIST:
        raise P4InvalidArgument(query, "changelist")
    return str(value)


def _count(query: str, value: int, name: str = "count") -> str:
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= MAX_COUNT:
        raise P4InvalidArgument(query, name)
    return str(value)


@dataclass(frozen=True, slots=True)
class FileSpec:
    """One literal file in depot or workspace syntax, optionally at a revision or a changelist.

    ``path`` starts with ``//`` and is in escaped form, as Perforce returns it. Use ``escape_depot``
    on a plain file name first.
    """

    path: str
    revision: int | None = None
    changelist: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.path, str) or not _is_literal_path(self.path):
            raise P4InvalidArgument("file", "path")
        if self.revision is not None and self.changelist is not None:
            raise P4InvalidArgument("file", "revision")
        if self.revision is not None:
            _count("file", self.revision, "revision")
        if self.changelist is not None:
            _changelist("file", self.changelist)

    @property
    def text(self) -> str:
        if self.revision is not None:
            return f"{self.path}#{self.revision}"
        return self.path if self.changelist is None else f"{self.path}@{self.changelist}"


def _files(files: Iterable[str | FileSpec]) -> tuple[str, ...]:
    if isinstance(files, (str, FileSpec)):
        files = (files,)
    operands = tuple((item if isinstance(item, FileSpec) else FileSpec(item)).text for item in files)
    if not operands:
        raise P4InvalidArgument("file", "no_files")
    return operands


def _range(query: str, path: str, first: int, last: int) -> str:
    if not isinstance(path, str) or not (_is_literal_path(path) or _is_tree_path(path)):
        raise P4InvalidArgument(query, "path")
    low, high = _changelist(query, first), _changelist(query, last)
    if first > last:
        raise P4InvalidArgument(query, "range")
    return f"{path}@{low},@{high}"


def _tree_at(query: str, tree: str, changelist: int) -> str:
    if not isinstance(tree, str) or not _is_tree_path(tree):
        raise P4InvalidArgument(query, "path")
    return f"{tree}@{_changelist(query, changelist)}"


def _field_list(fields: Sequence[str]) -> str:
    if isinstance(fields, str) or not all(isinstance(name, str) and _FIELD.fullmatch(name) for name in fields):
        raise P4InvalidArgument("fstat", "fields")
    names = dict.fromkeys(("depotFile", *fields))
    if len(names) > MAX_FSTAT_FIELDS:
        raise P4InvalidArgument("fstat", "fields")
    return ",".join(names)


def _setting(name: str, value: str) -> str:
    if not isinstance(value, str) or not _SETTING.fullmatch(value):
        raise P4InvalidArgument("settings", name)
    return value


# -------------------------------------------------------------------------- the closed command list


_Validator = Callable[[str], bool]


@dataclass(frozen=True, slots=True)
class _Shape:
    """``flags`` maps a flag to its value check (None: no value). Exactly one of each ``required``
    group must be present. ``raw`` commands print no records and take no file list on stdin."""

    flags: Mapping[str, _Validator | None]
    required: tuple[tuple[str, ...], ...] = ()
    operand: _Validator | None = None
    operands: tuple[int, int] = (0, 0)
    raw: bool = False


_MANY = BATCH_ARGUMENTS
_GLOBAL_OPTIONS = (f"-zprog={PROGRAM_NAME}", f"-zversion={PROGRAM_VERSION}", "--aliases=no")
_VERSION_ARGUMENTS = ("-V",)
_LIST_OPTIONS = ("-b", str(SERVER_BATCH_ARGUMENTS), "-x", "-")
_FORMAT_OPTIONS = {"marshal": ("-G",), "tagged": ("-ztag",), "json": ("-ztag", "-Mj")}

_EXPORT_SHAPES: Mapping[str, _Shape] = {
    "info": _Shape({"-s": None}, (("-s",),)),
    "login": _Shape({"-s": None}, (("-s",),)),
    "client": _Shape({"-o": None}, (("-o",),), _is_workspace, (0, 1)),
    "have": _Shape({}, (), _is_file_operand, (1, _MANY)),
    "files": _Shape({}, (), _is_file_operand, (1, _MANY)),
    "fstat": _Shape({"-Ol": None, "-Rc": None, "-Rh": None, "-T": _is_field_list}, (("-Ol",),),
                    _is_file_operand, (1, _MANY)),
    "opened": _Shape({}),
    "changes": _Shape({"-l": None, "-s": lambda text: text == "submitted", "-m": _is_number},
                      (("-s",), ("-m",)), _is_range_operand, (1, 1)),
    "describe": _Shape({"-s": None, "-ds": None, "-m": _is_number}, (("-s", "-ds"), ("-m",)),
                       _is_changelist, (1, _MANY)),
    "filelog": _Shape({"-i": None, "-l": None, "-s": None, "-m": _is_number}, (("-m",),),
                      _is_file_operand, (1, _MANY)),
    "integrated": _Shape({}, (), _is_file_operand, (1, _MANY)),
    "annotate": _Shape({"-c": None, "-I": None, "-q": None, "-dw": None, "-dl": None}, (),
                       _is_revision_operand, (1, 1)),
    "fixes": _Shape({"-m": _is_number}, (("-m",),), _is_range_operand, (1, 1)),
}

_ACQUISITION_SHAPES: Mapping[str, _Shape] = {
    "info": _EXPORT_SHAPES["info"],
    "describe": _EXPORT_SHAPES["describe"],
    "changes": _Shape({"-s": lambda text: text == "submitted", "-m": lambda text: text == "1"},
                      (("-s",), ("-m",)), _is_tree_at_operand, (1, 1)),
    "fstat": _Shape({"-Ol": None, "-T": _is_field_list}, (("-Ol",), ("-T",)), _is_tree_at_operand, (1, 1)),
    "print": _Shape({"-q": None, "-o": _is_destination}, (("-q",), ("-o",)), _is_print_operand, (1, 1), raw=True),
    "trust": _Shape({"-i": lambda text: bool(_FINGERPRINT.fullmatch(text))}, (("-i",),), raw=True),
}


def _check_command(arguments: Sequence[str], lines: Sequence[str], shapes: Mapping[str, _Shape],
                   formats: Iterable[str]) -> None:
    """Raise ``P4CommandRefused`` unless the arguments and stdin lines are exactly an allowed query."""
    arguments, lines = tuple(arguments), tuple(lines)
    if not all(isinstance(item, str) and "\x00" not in item for item in (*arguments, *lines)):
        raise P4CommandRefused("argument")
    if arguments == _VERSION_ARGUMENTS and not lines:
        return
    count = len(_GLOBAL_OPTIONS)
    if arguments[:count] != _GLOBAL_OPTIONS:
        raise P4CommandRefused("global_options")
    rest = arguments[count:]
    formatted = False
    for options in (_FORMAT_OPTIONS[name] for name in formats):
        if rest[:len(options)] == options:
            rest, formatted = rest[len(options):], True
            break
    if lines:
        if rest[:len(_LIST_OPTIONS)] != _LIST_OPTIONS:
            raise P4CommandRefused("argument_list")
        rest = rest[len(_LIST_OPTIONS):]
    shape = shapes.get(rest[0]) if rest else None
    if shape is None:
        raise P4CommandRefused("command")
    if shape.raw == formatted or (shape.raw and lines):
        raise P4CommandRefused("format")
    seen: set[str] = set()
    index = 1
    while index < len(rest) and rest[index] in shape.flags:
        flag = rest[index]
        if flag in seen:
            raise P4CommandRefused("flag")
        seen.add(flag)
        index += 1
        validator = shape.flags[flag]
        if validator is not None:
            if index >= len(rest) or not validator(rest[index]):
                raise P4CommandRefused("flag_value")
            index += 1
    if any(len(seen.intersection(group)) != 1 for group in shape.required):
        raise P4CommandRefused("required_flag")
    operands = (*rest[index:], *lines)
    if any(item.startswith("-") or shape.operand is None or not shape.operand(item) for item in operands):
        raise P4CommandRefused("operand")
    if not shape.operands[0] <= len(operands) <= shape.operands[1]:
        raise P4CommandRefused("operands")


# --------------------------------------------------------------------------------- the one process


_MAX_ERROR_BYTES = 64 * 1024


def _find_executable(name: str, environment: Mapping[str, str]) -> str:
    """Resolve ``name`` on ``PATH``, never in the current directory as Windows would by default."""
    windows = os.name == "nt"
    if os.sep in name or (os.altsep and os.altsep in name):
        candidates = [os.path.abspath(name)]
    else:
        search = next((value for key, value in environment.items() if key.upper() == "PATH"), os.defpath)
        candidates = [os.path.join(entry, name) for entry in search.split(os.pathsep) if os.path.isabs(entry)]
    for candidate in candidates:
        if windows and not candidate.lower().endswith(".exe"):
            candidate += ".exe"
        if os.path.isfile(candidate) and (windows or os.access(candidate, os.X_OK)):
            return candidate
    raise _Failure(CLIENT_MISSING)


class _Process:
    """One started command with a kill timer. Stderr is drained and only its start is kept."""

    def __init__(self, argv: Sequence[str], *, stdin: bytes | None, env: Mapping[str, str],
                 cwd: str | None, deadline: float) -> None:
        self._popen = subprocess.Popen(
            list(argv), env=dict(env), cwd=cwd, shell=False,
            stdin=subprocess.DEVNULL if stdin is None else subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0,
            start_new_session=os.name != "nt")
        self.expired = False
        self._errors = bytearray()
        self._threads = [threading.Thread(target=self._drain, args=(self._popen.stderr,), daemon=True)]
        if stdin is not None:
            self._threads.append(threading.Thread(target=self._feed, args=(self._popen.stdin, stdin), daemon=True))
        self._timer = threading.Timer(max(0.0, deadline - time.monotonic()), self._expire)
        self._timer.daemon = True
        for thread in (*self._threads, self._timer):
            thread.start()

    def _drain(self, stream: IO[bytes]) -> None:
        try:
            while data := stream.read(65536):
                self._errors += data[:max(0, _MAX_ERROR_BYTES - len(self._errors))]
        except (OSError, ValueError):
            return

    @staticmethod
    def _feed(stream: IO[bytes], data: bytes) -> None:
        try:
            stream.write(data)
            stream.close()
        except (OSError, ValueError):
            return

    def _expire(self) -> None:
        self.expired = True
        self.kill()

    def kill(self) -> None:
        if self._popen.returncode is not None:
            return
        try:
            if os.name == "nt":
                self._popen.kill()
            else:
                os.killpg(self._popen.pid, signal.SIGKILL)
        except OSError:
            return

    def chunks(self) -> Iterator[bytes]:
        stream = self._popen.stdout
        assert stream is not None
        while data := stream.read1(65536):  # type: ignore[attr-defined]
            yield data

    def finish(self) -> tuple[int, str]:
        code = self._popen.wait()
        self._threads[0].join(timeout=5)
        return code, bytes(self._errors).decode("utf-8", "replace")

    def close(self) -> None:
        self._timer.cancel()
        self.kill()
        self._popen.wait()
        for thread in self._threads:
            thread.join(timeout=5)
        for stream in (self._popen.stdin, self._popen.stdout, self._popen.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass


# ---------------------------------------------------------------------------------- output formats


_Decoded = tuple[str, dict[str, str]]
_CODES = frozenset({"stat", "error", "info", "text"})


def _text(data: bytes) -> str:
    return data.decode("utf-8", "surrogateescape")


class _Reader:
    """Exact-length reads and line reads over a stream of chunks."""

    def __init__(self, chunks: Iterable[bytes]) -> None:
        self._chunks = iter(chunks)
        self._buffer = b""
        self._at = 0

    def at_end(self) -> bool:
        while self._at >= len(self._buffer):
            chunk = next(self._chunks, None)
            if chunk is None:
                return True
            self._buffer, self._at = chunk, 0
        return False

    def take(self, count: int) -> bytes:
        available = len(self._buffer) - self._at
        if available < count:
            parts = [self._buffer[self._at:]]
            while available < count:
                chunk = next(self._chunks, None)
                if chunk is None:
                    raise _Failure(PROTOCOL_ERROR, detail="truncated")
                parts.append(chunk)
                available += len(chunk)
            self._buffer, self._at = b"".join(parts), 0
        data = self._buffer[self._at:self._at + count]
        self._at += count
        return data

    def lines(self) -> Iterator[bytes]:
        """Lines without their newline. A carriage return is dropped when the first line has one."""
        returns: bool | None = None
        while not self.at_end():
            parts: list[bytes] = []
            size = 0
            while not self.at_end():
                end = self._buffer.find(b"\n", self._at)
                stop = len(self._buffer) if end < 0 else end
                parts.append(self._buffer[self._at:stop])
                size += stop - self._at
                self._at = stop if end < 0 else end + 1
                if size > MAX_VALUE_BYTES:
                    raise _Failure(OUTPUT_LIMIT, detail="value_bytes")
                if end >= 0:
                    break
            line = b"".join(parts)
            if returns is None:
                returns = line.endswith(b"\r")
            yield line[:-1] if returns and line.endswith(b"\r") else line


def _decode_marshal(chunks: Iterable[bytes]) -> Iterator[_Decoded]:
    """Strict reader for ``p4 -G``: dictionaries of strings and 32-bit integers, nothing else.

    ``marshal.loads`` is never used: it is not safe on data from a server.
    """
    reader = _Reader(chunks)

    def string(kind: bytes) -> str:
        if kind not in (b"s", b"u"):
            raise _Failure(PROTOCOL_ERROR, detail="not_marshal")
        size = struct.unpack("<i", reader.take(4))[0]
        if size < 0:
            raise _Failure(PROTOCOL_ERROR, detail="not_marshal")
        if size > MAX_VALUE_BYTES:
            raise _Failure(OUTPUT_LIMIT, detail="value_bytes")
        return _text(reader.take(size))

    while not reader.at_end():
        if reader.take(1) != b"{":
            raise _Failure(PROTOCOL_ERROR, detail="not_marshal")
        fields: dict[str, str] = {}
        while (kind := reader.take(1)) != b"0":
            name = string(kind)
            if name in fields:
                raise _Failure(PROTOCOL_ERROR, detail="duplicate_field")
            kind = reader.take(1)
            fields[name] = str(struct.unpack("<i", reader.take(4))[0]) if kind == b"i" else string(kind)
        code = fields.pop("code", "")
        if code not in _CODES:
            raise _Failure(PROTOCOL_ERROR, detail="record_code")
        yield code, fields


_TAG = re.compile(rb"\.\.\. (?:\.\.\. )?([^\s]{1,256})(?: (.*))?", re.DOTALL)


def _decode_tagged(chunks: Iterable[bytes], *, allow_text: bool, split_repeats: bool) -> Iterator[_Decoded]:
    """Strict reader for ``p4 -ztag`` text. See the module docstring for its ambiguities.

    A record ends with a blank line, but a value that ends with a newline also leaves one. A blank
    line therefore starts a new record only before the first field name of the stream, or, with
    ``split_repeats`` (annotate, whose first record is a header), before a field that repeats or
    after the header.
    """
    fields: dict[str, str] = {}
    first = name = ""
    value: list[bytes] = []
    blanks = 0

    def store(extra: int) -> None:
        fields[name] = _text(b"\n".join(value) + b"\n" * extra)

    for line in _Reader(chunks).lines():
        match = _TAG.fullmatch(line)
        if match is None:
            if name:
                if line:
                    value.extend([b""] * blanks + [line])
                    blanks = 0
                else:
                    blanks += 1
            elif line:
                if not allow_text:
                    raise _Failure(PROTOCOL_ERROR, detail="not_tagged")
                yield "info", {"data": _text(line)}
            continue
        following = _text(match[1])
        if not name:
            first = following
        else:
            repeats = following == name or following in fields
            header = name == "depotFile" or "depotFile" in fields
            if blanks and (following == first or (split_repeats and (repeats or header))):
                store(blanks - 1)
                yield "stat", fields
                fields = {}
            elif repeats:
                raise _Failure(PROTOCOL_ERROR, detail="duplicate_field")
            else:
                store(blanks)
        name, value, blanks = following, [match[2] or b""], 0
    if name:
        if not blanks:
            raise _Failure(PROTOCOL_ERROR, detail="truncated")
        store(blanks - 1)
        yield "stat", fields


def _decode_json(chunks: Iterable[bytes]) -> Iterator[_Decoded]:
    """Reader for ``p4 -ztag -Mj``: one JSON object per line.

    Older clients ignore ``-Mj`` without an error and print tagged text, so the format is checked
    here rather than inferred from the exit code or the client version.
    """
    started = False
    for line in _Reader(chunks).lines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except (ValueError, RecursionError):
            record = None
        if not isinstance(record, dict):
            if started or line.lstrip().startswith(b"{"):
                raise _Failure(PROTOCOL_ERROR, detail="malformed_record")
            raise _Failure(CLIENT_UNSUPPORTED, detail="json_output")
        started = True
        fields = {key: value if isinstance(value, str) else json.dumps(value) for key, value in record.items()}
        code = fields.pop("code", "")
        if not code:
            if "data" in fields and ("severity" in fields or "generic" in fields):
                code = "error"
            else:
                code = "info" if set(fields) == {"data", "level"} else "stat"
        if code not in _CODES:
            raise _Failure(PROTOCOL_ERROR, detail="record_code")
        yield code, fields


def _decode_raw(chunks: Iterable[bytes]) -> Iterator[_Decoded]:
    data = bytearray()
    for chunk in chunks:
        data += chunk
        if len(data) > _MAX_ERROR_BYTES:
            raise _Failure(OUTPUT_LIMIT, detail="value_bytes")
    if data:
        yield "text", {"data": bytes(data).decode("utf-8", "replace")}


# --------------------------------------------------------------------------- error classification


_PATTERNS = tuple((reason, detail, re.compile(pattern, re.IGNORECASE)) for reason, detail, pattern in (
    (LOGIN_EXPIRED, "", r"password \(P4PASSWD\) invalid or unset|session (?:has expired|was logged out)"
                        r"|password not allowed at this server security level|password must be set"
                        r"|multi factor authentication"),
    (SERVER_LIMIT, "MaxResults", r"maxresults|^request too large \(over"),
    (SERVER_LIMIT, "MaxScanRows", r"maxscanrows|^too many rows scanned"),
    (SERVER_LIMIT, "MaxLockTime", r"maxlocktime|^operation took too long"),
    (SERVER_LIMIT, "MaxOpenFiles", r"maxopenfiles|^opening too many files"),
    (SERVER_LIMIT, "MaxMemory", r"maxmemory|too large for server memory"),
    (SERVER_LIMIT, "", r"maximum of \d+ simultaneous commands"),
    (PERMISSION_DENIED, "", r"don't have permission|no permission for|access denied|has not been enabled by"
                            r"|can only be used (?:by owner|from host)"),
    (CONNECTION_FAILED, "", r"connect to server failed|^(?:tcp|ssl) (?:connect|receive|send)\b"
                            r"|connection (?:refused|reset|timed out)|ssl protocol prefix|partner exited unexpectedly"
                            r"|^the authenticity of|identification has changed"),
    (CLIENT_UNSUPPORTED, "option", r"^(?:invalid|unknown) option"),
))
_GENERIC_REASONS = {0x06: PERMISSION_DENIED, 0x25: CLIENT_UNSUPPORTED, 0x26: CONNECTION_FAILED, 0x27: SERVER_LIMIT}
_GENERIC_EMPTY = 0x11
_SEVERITY_WARNING = 2
_EMPTY = re.compile(r"(?:no such (?:file\(s\)|changelist|revision)|file\(s\) not (?:on client|opened|in client view)"
                    r"|no (?:file|revision)\(s\) (?:at|as of|above|after|below|before|integrated|with)"
                    r"|no (?:file|revision)\(s\)\.)", re.IGNORECASE)


def _classify(text: str, severity: int | None = None, generic: int | None = None) -> _Failure | None:
    """Turn a server message into a failure, or None for a message that only means "no results"."""
    # A path precedes " - " in these messages; matching only what follows keeps names out of it.
    messages = [line.strip().rsplit(" - ", 1)[-1] for line in text[:_MAX_ERROR_BYTES].splitlines() if line.strip()]
    for reason, detail, pattern in _PATTERNS:
        if any(pattern.search(message) for message in messages):
            return _Failure(reason, detail=detail, text=text)
    if generic in _GENERIC_REASONS:
        return _Failure(_GENERIC_REASONS[generic], text=text)
    if severity is None or severity <= _SEVERITY_WARNING:
        if generic == _GENERIC_EMPTY or (messages and all(_EMPTY.match(message) for message in messages)):
            return None
    return _Failure(QUERY_FAILED, text=text)


def _number(fields: Mapping[str, str], name: str) -> int | None:
    value = fields.get(name, "")
    return int(value) if re.fullmatch(r"[0-9]{1,9}", value) else None


# ------------------------------------------------------------------------------------ the runners


@dataclass(frozen=True, slots=True)
class _Query:
    """One allowed query, built only by the typed methods. ``command`` is the word and its flags."""

    kind: str
    command: tuple[str, ...]
    operands: tuple[str, ...] = ()
    raw: bool = False
    allow_text: bool = False
    split_repeats: bool = False


@dataclass(slots=True)
class _Tally:
    records: int = 0
    bytes: int = 0


_VERSION_TEXT = re.compile(r"Rev\. P4/([^/\s]{1,64})/((\d{4})\.(\d{1,2})[^/\s]{0,64})/([^/\s]{1,32})(?=\s|$)")
_EXPIRES_IN = re.compile(r"ticket expires in (\d{1,9}) hours?(?: (\d{1,2}) minutes?)?", re.IGNORECASE)
_NO_EXPIRY = re.compile(r"login'? not necessary|authenticated by password not ticket", re.IGNORECASE)


class P4ReadOnly:
    """Read-only queries with the caller's own Perforce settings and saved login.

    The environment is inherited and the login is never read. ``port``, ``user``, ``client`` and
    ``charset`` are passed through environment variables, never on the command line. A ``P4CONFIG``
    file outranks those variables inside ``p4``: compare ``info()`` with the intended settings, or
    set ``ignore_p4config``.
    """

    _shapes: Mapping[str, _Shape] = _EXPORT_SHAPES
    _formats: tuple[str, ...] = ("marshal", "tagged")

    def __init__(self, executable: str = "p4", *, port: str | None = None, user: str | None = None,
                 client: str | None = None, charset: str | None = None, working_directory: Path | None = None,
                 ignore_p4config: bool = False, output_format: str = "marshal", limits: P4Limits | None = None,
                 observer: Callable[[P4Observation], None] | None = None) -> None:
        environment = dict(os.environ)
        for name, value in (("P4PORT", port), ("P4USER", user), ("P4CLIENT", client), ("P4CHARSET", charset)):
            if value is not None:
                environment[name] = _setting(name, value)
        if ignore_p4config:
            environment["P4CONFIG"] = ""
        if working_directory is not None:
            if not working_directory.is_dir():
                raise P4InvalidArgument("settings", "working_directory")
            environment["PWD"] = str(working_directory.absolute())
        self._configure(executable, environment, working_directory, output_format, limits, observer)

    def _configure(self, executable: str, environment: Mapping[str, str], working_directory: Path | None,
                   output_format: str, limits: P4Limits | None,
                   observer: Callable[[P4Observation], None] | None) -> None:
        if not isinstance(executable, str) or not executable or executable.startswith("-") or "\x00" in executable:
            raise P4InvalidArgument("settings", "executable")
        if output_format not in self._formats:
            raise P4InvalidArgument("settings", "output_format")
        self._executable = executable
        # No allowed command opens an editor, a diff tool or a pager; these make sure of it.
        harmless = "cmd /c exit 1" if os.name == "nt" else "false"
        # P4LANGUAGE would translate the messages that _classify recognises.
        self._environment = {**environment, "P4EDITOR": harmless, "P4DIFF": harmless, "P4MERGE": harmless,
                             "P4PAGER": harmless, "P4LOGINSSO": "", "P4LANGUAGE": ""}
        self._working_directory = None if working_directory is None else str(working_directory.absolute())
        self._format = output_format
        self._limits = limits or P4Limits()
        self._observer = observer
        self._version: P4ClientVersion | None = None

    @property
    def output_format(self) -> str:
        return self._format

    # -- typed queries

    def client_version(self) -> P4ClientVersion:
        """``p4 -V``, which contacts no server. Refuses a client that cannot disable aliases."""
        if self._version is None:
            text = "".join(record.text for record in self._stream(_Query("client_version", (), raw=True)))
            match = _VERSION_TEXT.search(text)
            if match is None or (int(match[3]), int(match[4])) < MINIMUM_CLIENT:
                raise self._failure("client_version", _Failure(CLIENT_UNSUPPORTED, detail="disable_aliases"))
            line = next(line.strip() for line in text.splitlines() if match[0] in line)
            self._version = P4ClientVersion(release=match[2], platform=match[1], build=match[5], text=line)
        return self._version

    def info(self) -> P4Record:
        return self._first(_Query("info", ("info", "-s")))

    def select_format(self) -> str:
        """Run ``info`` once; fall back to tagged text when ``-G`` output is not marshal data."""
        try:
            self.info()
        except P4Error as error:
            if self._format != "marshal" or error.reason != PROTOCOL_ERROR:
                raise
            self._format = "tagged"
            self.info()
        return self._format

    def login_status(self) -> P4LoginStatus:
        """``login -s``. Raises ``perforce_login_expired`` when the saved login is not accepted."""
        for record in list(self._stream(_Query("login_status", ("login", "-s"), allow_text=True))):
            if record.kind == "stat":
                return P4LoginStatus(_number(record.fields, "TicketExpiration"))
            if match := _EXPIRES_IN.search(record.text):
                return P4LoginStatus(int(match[1]) * 3600 + int(match[2] or 0) * 60)
            if _NO_EXPIRY.search(record.text):
                return P4LoginStatus(None)
            if (failure := _classify(record.text)) is not None and failure.reason == LOGIN_EXPIRED:
                raise self._failure("login_status", failure)
        raise self._failure("login_status", _Failure(PROTOCOL_ERROR, detail="no_record"))

    def client_spec(self, name: str | None = None) -> P4Record:
        """``client -o``. Perforce returns a template, not an error, for a name that does not exist."""
        if name is not None and (not isinstance(name, str) or not _is_workspace(name)):
            raise P4InvalidArgument("client_spec", "workspace")
        return self._first(_Query("client_spec", ("client", "-o"), () if name is None else (name,)))

    def have(self, files: Iterable[str | FileSpec]) -> Iterator[P4Record]:
        return self._stream(_Query("have", ("have",), _files(files)))

    def files(self, files: Iterable[str | FileSpec]) -> Iterator[P4Record]:
        return self._stream(_Query("files", ("files",), _files(files)))

    def fstat(self, files: Iterable[str | FileSpec], fields: Sequence[str] = (), *, mapped_only: bool = False,
              synced_only: bool = False) -> Iterator[P4Record]:
        """``fstat -Ol``, optionally ``-Rc`` (``mapped_only``) and ``-Rh`` (``synced_only``).

        ``fields`` limits the result and always includes ``depotFile``.
        """
        command = ("fstat", "-Ol", *(("-Rc",) if mapped_only else ()), *(("-Rh",) if synced_only else ()),
                   *(("-T", _field_list(fields)) if fields else ()))
        return self._stream(_Query("fstat", command, _files(files)))

    def opened(self) -> Iterator[P4Record]:
        """Files opened in the current workspace only."""
        return self._stream(_Query("opened", ("opened",)))

    def changes(self, path: str, first: int, last: int, max_count: int, *,
                long_descriptions: bool = False) -> Iterator[P4Record]:
        """Submitted changelists from ``first`` to ``last`` that touch a file or a ``//.../...`` tree."""
        operand = _range("changes", path, first, last)
        command = ("changes", *(("-l",) if long_descriptions else ()), "-s", "submitted",
                   "-m", _count("changes", max_count))
        return self._stream(_Query("changes", command, (operand,)))

    def describe(self, changelists: Iterable[int], max_files: int, *,
                 line_counts: bool = False) -> Iterator[P4Record]:
        """Changelists without diff text. A changelist that does not exist yields no record.

        ``line_counts`` adds ``text``/``info`` records with per-file line counts and needs ``-G``.
        """
        operands = tuple(_changelist("describe", item) for item in changelists)
        if not operands or len(set(operands)) != len(operands):
            raise P4InvalidArgument("describe", "changelist")
        if line_counts and self._format == "tagged":
            raise self._failure("describe", _Failure(CLIENT_UNSUPPORTED, detail="line_counts"))
        query = _Query("describe", ("describe", "-ds" if line_counts else "-s", "-m",
                                    _count("describe", max_files)), operands)
        return self._described(query)

    def _described(self, query: _Query) -> Iterator[P4Record]:
        expected = set(query.operands)
        records = self._stream(query)
        try:
            for record in records:
                if record.kind == "stat":
                    change = record.fields.get("change", "")
                    if change not in expected:
                        raise self._failure("describe", _Failure(PROTOCOL_ERROR, detail="unrequested_record"))
                    expected.discard(change)
                yield record
        finally:
            records.close()

    def filelog(self, files: Iterable[str | FileSpec], max_revisions: int, *, follow_integrations: bool = False,
                contributory_only: bool = False, long_descriptions: bool = False) -> Iterator[P4Record]:
        """Revision history, at most ``max_revisions`` per file.

        ``follow_integrations`` is ``-i``, ``contributory_only`` is ``-s``.
        """
        command = ("filelog", *(("-i",) if follow_integrations else ()), *(("-s",) if contributory_only else ()),
                   *(("-l",) if long_descriptions else ()), "-m", _count("filelog", max_revisions))
        return self._stream(_Query("filelog", command, _files(files)))

    def integrated(self, files: Iterable[str | FileSpec]) -> Iterator[P4Record]:
        return self._stream(_Query("integrated", ("integrated",), _files(files)))

    def annotate(self, file: FileSpec, *, changelists: bool = True, follow_integrations: bool = False,
                 quiet: bool = True, whitespace: str = "exact") -> Iterator[P4Record]:
        """Line origins of one file at a stated revision or changelist.

        ``whitespace`` is ``exact``, ``ignore_line_endings`` (``-dl``) or ``ignore_all`` (``-dw``).
        """
        if not isinstance(file, FileSpec) or (file.revision is None and file.changelist is None):
            raise P4InvalidArgument("annotate", "revision")
        modes: dict[str, tuple[str, ...]] = {"exact": (), "ignore_line_endings": ("-dl",), "ignore_all": ("-dw",)}
        if whitespace not in modes:
            raise P4InvalidArgument("annotate", "whitespace")
        command = ("annotate", *(("-c",) if changelists else ()), *(("-I",) if follow_integrations else ()),
                   *(("-q",) if quiet else ()), *modes[whitespace])
        return self._stream(_Query("annotate", command, (file.text,), split_repeats=True))

    def fixes(self, path: str, first: int, last: int, max_count: int) -> Iterator[P4Record]:
        operand = _range("fixes", path, first, last)
        return self._stream(_Query("fixes", ("fixes", "-m", _count("fixes", max_count)), (operand,)))

    # -- execution

    def _first(self, query: _Query) -> P4Record:
        records = [record for record in self._stream(query) if record.kind == "stat"]
        if not records:
            raise self._failure(query.kind, _Failure(PROTOCOL_ERROR, detail="no_record"))
        return records[0]

    def _failure(self, kind: str, failure: _Failure) -> Exception:
        """The exception a caller sees. The server's own text is dropped here."""
        return P4Error(failure.reason, kind, detail=failure.detail, exit_code=failure.exit_code)

    def _stream(self, query: _Query) -> Generator[P4Record, None, None]:
        if query.command:
            self.client_version()
        started = time.monotonic()
        deadline = started + self._limits.timeout_seconds
        tally = _Tally()
        outcome = "cancelled"
        failure: _Failure | None = None
        try:
            for arguments, lines in self._invocations(query):
                yield from self._run(query, arguments, lines, deadline, tally)
            outcome = "ok"
        except _Failure as caught:
            failure, outcome = caught, caught.reason
        except P4Error as refused:
            outcome = refused.reason
            raise
        finally:
            if self._observer is not None:
                self._observer(P4Observation(query.kind, time.monotonic() - started, tally.records, tally.bytes,
                                             outcome))
        # Raised outside the handler so that no chained exception carries the server's text.
        if failure is not None:
            raise self._failure(query.kind, failure)

    def _invocations(self, query: _Query) -> Iterator[tuple[tuple[str, ...], tuple[str, ...]]]:
        if not query.command:
            yield _VERSION_ARGUMENTS, ()
            return
        options = _GLOBAL_OPTIONS + (() if query.raw else _FORMAT_OPTIONS[self._format])
        # Windows would re-encode a non-ASCII argument, so such names also go through stdin.
        if query.raw or (len(query.operands) <= 1 and all(item.isascii() for item in query.operands)):
            yield (*options, *query.command, *query.operands), ()
            return
        for start in range(0, len(query.operands), BATCH_ARGUMENTS):
            yield (*options, *_LIST_OPTIONS, *query.command), query.operands[start:start + BATCH_ARGUMENTS]

    def _start(self, arguments: Sequence[str], lines: Sequence[str], deadline: float) -> _Process:
        """The only place a process starts. The check comes first."""
        _check_command(arguments, lines, self._shapes, self._formats)
        executable = _find_executable(self._executable, self._environment)
        stdin = "".join(f"{line}\n" for line in lines).encode("utf-8", "surrogateescape") if lines else None
        try:
            return _Process((executable, *arguments), stdin=stdin, env=self._environment,
                            cwd=self._working_directory, deadline=deadline)
        except OSError:
            raise _Failure(CLIENT_MISSING) from None

    def _run(self, query: _Query, arguments: Sequence[str], lines: Sequence[str], deadline: float,
             tally: _Tally) -> Iterator[P4Record]:
        process = self._start(arguments, lines, deadline)
        before = tally.bytes
        warned = False
        try:
            try:
                for code, fields in self._decode(query, self._bounded(process, tally)):
                    if code == "error":
                        failure = _classify(fields.get("data", ""), _number(fields, "severity"),
                                            _number(fields, "generic"))
                        if failure is not None:
                            raise failure
                        warned = True
                        continue
                    tally.records += 1
                    if tally.records > self._limits.max_records:
                        raise _Failure(OUTPUT_LIMIT, detail="records")
                    yield P4Record("stat", fields) if code == "stat" else P4Record(code, text=fields.get("data", ""))
            except _Failure as failure:
                if process.expired:
                    raise _Failure(COMMAND_TIMEOUT, detail="wall_time") from None
                if failure.detail == "truncated":
                    # The exit status explains a cut-off stream better than the cut itself.
                    self._check_exit(query, process, silent=False, warned=warned)
                raise
            self._check_exit(query, process, silent=before == tally.bytes, warned=warned)
        finally:
            process.close()

    def _bounded(self, process: _Process, tally: _Tally) -> Iterator[bytes]:
        for chunk in process.chunks():
            tally.bytes += len(chunk)
            if tally.bytes > self._limits.max_output_bytes:
                raise _Failure(OUTPUT_LIMIT, detail="output_bytes")
            yield chunk

    def _check_exit(self, query: _Query, process: _Process, *, silent: bool, warned: bool) -> None:
        code, errors = process.finish()
        if process.expired:
            raise _Failure(COMMAND_TIMEOUT, detail="wall_time")
        marshal = self._format == "marshal" and not query.raw
        found = _classify(errors) if errors.strip() else None
        if marshal and silent and errors.strip() and (
                found is None or (code == 0 and found.reason == QUERY_FAILED)):
            # -G reports messages as records, so plain text alone means the client ignored it.
            found = _Failure(PROTOCOL_ERROR, detail="not_marshal")
        if code == 0:
            # Tagged text reports every message on stderr, also with exit code 0.
            if query.raw or self._format == "json" or (marshal and found and found.reason == QUERY_FAILED):
                return
        elif found is None and not (code == 1 and (warned or errors.strip())):
            found = _Failure(QUERY_FAILED)
        if found is not None:
            raise _Failure(found.reason, detail=found.detail, exit_code=code, text=errors)

    def _decode(self, query: _Query, chunks: Iterable[bytes]) -> Iterator[_Decoded]:
        if query.raw:
            return _decode_raw(chunks)
        if self._format == "marshal":
            return _decode_marshal(chunks)
        if self._format == "json":
            return _decode_json(chunks)
        return _decode_tagged(chunks, allow_text=query.allow_text, split_repeats=query.split_repeats)


class P4Acquisition(P4ReadOnly):
    """The queries target acquisition needs, in an isolated environment. Not for the exporter.

    Its command list is its own: apart from ``client_version``, ``info`` and ``describe``, the
    inherited queries are refused. ``environment`` is the whole base environment, including any
    ticket. ``explain`` turns an error and the server's text into the caller's own exception; that
    caller must remove secrets.
    """

    _shapes = _ACQUISITION_SHAPES
    _formats = ("json",)

    def __init__(self, executable: str, *, environment: Mapping[str, str], scratch: Path, port: str, user: str,
                 limits: P4Limits | None = None, explain: Callable[[P4Error, str], Exception] | None = None,
                 observer: Callable[[P4Observation], None] | None = None) -> None:
        scratch = scratch.absolute()
        scratch.mkdir(parents=True, exist_ok=True)
        settings = scratch / "p4enviro"
        settings.write_text("", encoding="utf-8")
        self._explain = explain
        self._configure(executable, {
            **environment, "P4PORT": _setting("P4PORT", port), "P4USER": _setting("P4USER", user),
            "P4CLIENT": "appsec-review-no-client", "P4CONFIG": "", "P4ENVIRO": str(settings),
            "P4TRUST": str(scratch / "p4trust"), "P4TICKETS": str(scratch / "p4tickets"),
        }, None, "json", limits, observer)

    def _failure(self, kind: str, failure: _Failure) -> Exception:
        error = P4Error(failure.reason, kind, detail=failure.detail, exit_code=failure.exit_code)
        return error if self._explain is None else self._explain(error, failure.text)

    def use_utf8(self) -> None:
        """Read a Unicode-mode server's text as UTF-8."""
        self._environment["P4CHARSET"] = "utf8"

    def trust_install(self, fingerprint: str) -> None:
        """Record a pinned server fingerprint in the scratch ``P4TRUST`` file."""
        if not isinstance(fingerprint, str) or not _FINGERPRINT.fullmatch(fingerprint):
            raise P4InvalidArgument("trust", "fingerprint")
        self._complete(_Query("trust", ("trust", "-i", fingerprint), raw=True))

    def latest_change(self, tree: str, changelist: int) -> P4Record | None:
        """The newest submitted changelist at or before ``changelist`` that touches ``tree``."""
        query = _Query("changes", ("changes", "-m", "1", "-s", "submitted"), (_tree_at("changes", tree, changelist),))
        return next((record for record in list(self._stream(query)) if record.kind == "stat"), None)

    def tree_files(self, tree: str, changelist: int, fields: Sequence[str]) -> Iterator[P4Record]:
        """``fstat`` of every file under ``tree`` as of ``changelist``."""
        return self._stream(_Query("fstat", ("fstat", "-Ol", "-T", _field_list(fields)),
                                   (_tree_at("fstat", tree, changelist),)))

    def print_file(self, depot_file: str, revision: int, destination: Path) -> None:
        """Write one revision's content to ``destination``."""
        target = str(destination.absolute())
        if not _is_destination(target):
            raise P4InvalidArgument("print", "destination")
        spec = FileSpec(depot_file, revision=revision).text
        self._complete(_Query("print", ("print", "-q", "-o", target), (spec,), raw=True))

    def _complete(self, query: _Query) -> None:
        for _record in self._stream(query):
            pass
