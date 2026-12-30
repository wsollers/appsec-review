"""Compiler flags per source file, taken from the records accepted builds already published.

Three kinds of record are read: a unit's native compile database, its protected compile commands, and the
extractor logs of a CodeQL database captured during the build. Every record becomes a :class:`CompileCommand`.
Files compiled with the same flags share one ``compile_flags`` fact, so tens of thousands of files need only
as many token lists as there are distinct flag sets. Tokens pass through the same redaction as build commands.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from functools import lru_cache
import hashlib
import json
import ntpath
from pathlib import Path
import posixpath
import re
import shlex
from typing import Any, TypeVar

from appsec_review.container_runtime import codeql_extractor_logs as extractor_logs
from appsec_review.indexing.build_facts import _SECRETISH, _safe_define, _token, classify_command
from appsec_review.storage import file_sha256
from appsec_review.storage.shared import safe_path

COMPILE_RULE_VERSION = "appsec-review/compile-flag-facts/1"
FLAG_RULE = "appsec-review/safe-compile-flags/1"
FACT_TYPE = "compile_flags"
C_FAMILY_SOURCES = frozenset({".c", ".cc", ".cp", ".cpp", ".cxx", ".c++", ".cppm", ".ixx", ".m", ".mm"})
BUILD_FACT_TYPES = frozenset({"build_action", FACT_TYPE})
NOT_RECORDED = "not recorded; compile-time hardening is unknown, not absent"

# The index keeps at most 500 items of a list, so longer lists are split (sources) or cut and counted (tokens).
_SOURCES_PER_FACT = 400
_TOKENS_PER_FACT = 480
_LOG_HEAD_BYTES = 256 * 1024
_DATABASE_BYTES = 1024 * 1024 * 1024

_DIRECTORY = re.compile(r"^\[[^\]]*\] Current directory: (.+)$", re.M)
_COMMAND = re.compile(r"^\[[^\]]*\] Command: (.+)$", re.M)
_PROCESSED = re.compile(r"^\[[^\]]*\] Processed command line: (.+)$", re.M)
_MOUNTED_DRIVE = re.compile(r"^[A-Za-z]:\\mounts\\drive_([A-Za-z])\\")

# Options of the extractor's own front end that say nothing about how the program was compiled.
_EXTRACTOR_VALUES = frozenset({"--trapfolder", "--src_archive", "--object_filename", "--import_dir", "--error_limit",
                               "--use_pch", "--create_pch", "--microsoft_pch_filename"})
_EXTRACTOR_SWITCHES = frozenset({"--no_warnings_and_discretionary_errors", "--disable_system_macros",
                                 "--variadic_macros", "--incognito", "--microsoft_pch_semantics"})
_EXTRACTOR_JOINED = frozenset({"--microsoft_version", "--target", "--gnu_version", "--clang_version"})
_EXTRACTOR_STANDARD = re.compile(r"--(?:ms_)?c(?:\+\+)?\d\w*")

_MSVC_OUTPUT = re.compile(r"F[aAdeimopRr].*|Y[cuX-].*|(?:doc|sourceDependencies|ifcOutput)\b.*")
_MSVC_NOISE = re.compile(r"nologo|c|FS|FC|showIncludes|MP\d*|errorReport:\w+")
_MSVC_KINDS = (
    ("security_flag", re.compile(r"GS-?|sdl-?|guard:[\w-]+|RTC[1csu]+|Qspectre[\w-]*|fsanitize=[\w,-]+")),
    ("optimization", re.compile(r"O[0-9a-z]+-?")),
    ("debug", re.compile(r"Z[7iI]")),
    ("language_standard", re.compile(r"std:[\w+]+")),
    ("warning", re.compile(r"W[0-4X]|WX-|Wall|w|w[deo1-4]\d+|external:W\d")),
)
_MSVC_FLAG = re.compile(r"[A-Za-z?][\w:+.-]{0,62}")
_GNU_DROPPED = frozenset({"output_flag", "output", "dependency_flag", "dependency_file", "mode",
                          "source_input"})
_GNU_NOISE = frozenset({"-MD", "-MMD", "-MP", "-MG"})
_NAMES_OUTPUT = frozenset({"-o", "-MF", "-MT", "-MQ", "--object_filename", "--trapfolder", "--src_archive"})
_COMPILER_KINDS = frozenset({"compiler", "compiler-driver", "linker-driver"})
_PREPROCESS_ONLY = frozenset({"-E", "-M", "-MM", "-cc1", "-cc1as"})

T = TypeVar("T")
Locate = Callable[[str], tuple[str, bool]]


@dataclass(frozen=True, slots=True)
class CompileCommand:
    """One recorded compiler run.

    ``dialect`` says how to read ``argv``: ``gnu``, ``msvc``, or ``extractor`` for the CodeQL extractor's
    translation of a compiler's arguments. ``tool`` is the compiler as the build named it, ``<unknown>`` when the
    build passed even its name through standard input.
    """

    sources: tuple[str, ...]
    directory: str
    argv: tuple[str, ...]
    dialect: str
    evidence: str
    tool: str


@dataclass(frozen=True, slots=True)
class PathMap:
    """Maps paths as a build wrote them to paths relative to the target root."""

    roots: tuple[str, ...]
    windows: bool

    def relative(self, value: str, directory: str) -> str | None:
        if self.windows:
            path = _MOUNTED_DRIVE.sub(lambda match: f"{match[1]}:\\", ntpath.normpath(ntpath.join(directory, value)))
            for root in self.roots:
                prefix = ntpath.normpath(root).rstrip("\\") + "\\"
                if path[:len(prefix)].casefold() == prefix.casefold():
                    return path[len(prefix):].replace("\\", "/") or None
            return None
        path = posixpath.normpath(posixpath.join(directory, value))
        for root in self.roots:
            if path.startswith(root.rstrip("/") + "/"):
                return path[len(root.rstrip("/")) + 1:] or None
        return None

    def locator(self, directory: str) -> Locate:
        def locate(value: str) -> tuple[str, bool]:
            relative = self.relative(value, directory)
            return ("target:" + relative, False) if relative else ("<external-path>", True)
        return lru_cache(maxsize=4096)(locate)


_CONTAINER_PATHS = PathMap(("/workspace", "/target/source", "/target"), False)


def split_windows(text: str) -> list[str]:
    """Split a command line by the Windows argument rules, where a backslash only escapes a quote."""
    arguments: list[str] = []
    current: list[str] = []
    quoted = started = False
    index, end = 0, len(text)
    while index < end:
        char = text[index]
        if char == "\\":
            stop = index
            while stop < end and text[stop] == "\\":
                stop += 1
            count = stop - index
            started = True
            if stop < end and text[stop] == '"':
                current.append("\\" * (count // 2))
                if count % 2:
                    current.append('"')
                    stop += 1
            else:
                current.append("\\" * count)
            index = stop
            continue
        if char == '"':
            quoted, started = not quoted, True
        elif char.isspace() and not quoted:
            if started:
                arguments.append("".join(current))
                current, started = [], False
        else:
            current.append(char)
            started = True
        index += 1
    if started:
        arguments.append("".join(current))
    return arguments


def _dialect(tool: str) -> str:
    name = tool.replace("\\", "/").rsplit("/", 1)[-1].lower().removesuffix(".exe")
    return "msvc" if name in {"cl", "clang-cl"} else "gnu"


def _is_source(value: str) -> bool:
    return posixpath.splitext(value.replace("\\", "/"))[1].lower() in C_FAMILY_SOURCES


def _sources(argv: Sequence[str], dialect: str) -> tuple[str, ...]:
    if dialect == "extractor":
        return tuple(argv[len(argv) - argv[::-1].index("--"):]) if "--" in argv else ()
    found, skip = [], False
    for value in argv[1:]:
        if skip:
            skip = False
        elif dialect == "gnu" and value in {"-o", "-MF", "-MT", "-MQ", "-include", "-I", "-isystem", "-iquote", "-x"}:
            skip = True
        elif dialect == "msvc" and re.match(r"[-/]T[cp].", value):
            found.append(value[3:])
        elif dialect == "msvc" and value[1:] == "link" and value[0] in "-/":
            break
        elif _is_source(value) and not value.startswith("-") and (dialect == "gnu" or not value.startswith("/")):
            found.append(value)
    return tuple(found)


def _split_like_build(text: str, windows: bool) -> list[str]:
    return split_windows(text) if windows else shlex.split(text)


def extractor_command(text: str, windows: bool) -> CompileCommand | None:
    """The compiler run one extractor log describes, or None when the log does not hold a usable one.

    That is also so if it has several translated command lines, or if it ends within one of the two command lines.

    The compiler's own command line is used when the log has it in full. Build tools often pass their arguments
    through standard input or a response file; the extractor's translated command line is used for those.
    """
    directory = _DIRECTORY.search(text)
    processed, command = _PROCESSED.search(text), _COMMAND.search(text)
    if directory is None or len(_PROCESSED.findall(text)) > 1 or any(match and match.end() == len(text) for match in (processed, command)):
        return None
    where = directory[1].strip()
    lines = "\n".join(match[0] for match in (directory, command, processed) if match)
    evidence = hashlib.sha256(lines.encode("utf-8", "replace")).hexdigest()
    compiler = "<unknown>"
    if command is not None:
        try:
            argv = _split_like_build(command[1], windows)
        except ValueError:
            argv = []
        if len(argv) > 3 and argv[1] == "--mimic" and not argv[2].startswith("@"):
            compiler, dialect = argv[2], _dialect(argv[2])
            complete = not any(value.startswith("@") for value in argv[3:])
            if complete and (sources := _sources(argv[2:], dialect)):
                return CompileCommand(sources, where, tuple(argv[2:]), dialect, evidence, compiler)
    if processed is None:
        return None
    try:
        argv = _split_like_build(processed[1], windows)
    except ValueError:
        return None
    sources = _sources(argv, "extractor")
    return CompileCommand(sources, where, tuple(argv), "extractor", evidence, compiler) if sources else None


def _log_text(path: Path, whole: bool) -> str:
    """The start of one log; all of it if that is asked for, or if the first read ends before the command line does."""
    data = b"" if whole else extractor_logs.read_log(path, _LOG_HEAD_BYTES)
    marker = data.find(b"] Processed command line: ")
    if whole or len(data) == _LOG_HEAD_BYTES and (marker < 0 or data.find(b"\n", marker) < 0):
        data = extractor_logs.read_log(path)
        if whole and len(data) > extractor_logs._MAX_LOG_BYTES:
            raise OSError("extractor log is too large to read all of it")
    return data.decode("utf-8", "replace").replace("\r\n", "\n")


def _extractor_commands(database: Path, windows: bool, problems: Counter[str], *, whole: bool = False) -> Iterator[CompileCommand]:
    root = database / "log" / "extractor"
    seen = 0
    unlisted: Counter[str] = Counter()
    for path in extractor_logs.log_files(root, unlisted):
        seen += 1
        try:
            command = extractor_command(_log_text(path, whole), windows)
        except OSError:
            command = None
        if command is None:
            problems["logs without a readable compiler command"] += 1
        else:
            yield command
    problems.update({reason: count or 1 for reason, count in unlisted.items()})
    if not seen:
        problems["captured databases without any log"] += 1


def extracted_sources(database: Path, windows: bool) -> list[str] | None:
    """The files that the compiler runs behind a CodeQL database compiled, as absolute paths of the build.

    None unless every log of the extractor names its files: a list that lacks one would be taken for the whole build.
    """
    problems: Counter[str] = Counter()
    rules = ntpath if windows else posixpath
    found = {rules.normpath(rules.join(command.directory, source))
             for command in _extractor_commands(database, windows, problems, whole=True) for source in command.sources}
    return sorted(found) if found and not problems else None


def _bound_document(run_root: Path, reference: Mapping[str, Any]) -> Mapping[str, Any]:
    path = safe_path(run_root, str(reference.get("path", "")))
    if not path.is_file() or path.stat().st_size > _DATABASE_BYTES:
        raise ValueError("compile database is missing or too large")
    if file_sha256(path) != reference.get("sha256"):
        raise ValueError(f"accepted compile database changed after acceptance: {path.name}")
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, Mapping):
        raise ValueError("compile database is not an object")
    return document


def _database_commands(run_root: Path, receipt: Mapping[str, Any]) -> Iterator[CompileCommand]:
    """Compiler runs of a unit's compile databases. A source in the first database is not repeated from the second."""
    known: set[str | None] = set()
    for key, rows_key, argv_key in (("native_compile_database", "entries", "arguments"),
                                    ("protected_compile_commands", "rows", "argv")):
        reference = receipt.get(key)
        if not isinstance(reference, Mapping):
            continue
        added: set[str | None] = set()
        for row in _bound_document(run_root, reference).get(rows_key) or ():
            argv = row.get(argv_key) if isinstance(row, Mapping) else None
            if (not isinstance(argv, list) or not argv or str(row.get("tool_kind", "compiler")) not in _COMPILER_KINDS
                    or not _PREPROCESS_ONLY.isdisjoint(map(str, argv))):
                continue
            argv = [str(value) for value in argv]
            directory = str(row.get("directory") or "/workspace")
            mapped = ["/workspace/" + str(item["workspace_path"]) for item in row.get("inputs") or ()
                      if isinstance(item, Mapping) and _is_source(str(item.get("workspace_path", "")))]
            named = row.get("file")
            sources = mapped or ([str(named)] if named and _is_source(str(named)) else _sources(argv, _dialect(argv[0])))
            fresh = tuple(source for source in sources if _CONTAINER_PATHS.relative(source, directory) not in known)
            if fresh:
                added.update(_CONTAINER_PATHS.relative(source, directory) for source in fresh)
                yield CompileCommand(fresh, directory, tuple(argv), _dialect(argv[0]),
                                     str(reference["sha256"]), argv[0])
        known |= added


def _define(ordinal: int, prefix: str, body: str) -> dict[str, Any]:
    rendered, redacted = _safe_define(body.replace("#", "=", 1) if "=" not in body else body)
    return _token(ordinal, "define", prefix + rendered if rendered is not None else None, redacted)


def _msvc_tokens(argv: Sequence[str], locate: Locate) -> Iterator[dict[str, Any]]:
    pending = ""
    for raw in argv:
        if pending:
            kind, pending = pending, ""
            if kind == "D":
                yield _define(0, "/D", raw)
            elif kind == "I":
                logical, redacted = locate(raw)
                yield _token(0, "include_path", logical, redacted)
            continue
        if raw.startswith("@"):
            yield _token(0, "response_file", None, True)
            continue
        if raw[:1] not in {"/", "-"} or len(raw) < 2:
            if not _is_source(raw):
                yield _token(0, "positional", None, True)
            continue
        body = raw[1:]
        if body == "link":
            return
        if body in {"D", "I", "U", "FI", "external:I", "Tc", "Tp"}:
            pending = {"D": "D", "I": "I", "FI": "I", "external:I": "I"}.get(body, "other")
        elif body[0] == "D":
            yield _define(0, "/D", body[1:])
        elif match := re.fullmatch(r"(?:external:I|FI|I)(.+)", body):
            logical, redacted = locate(match[1])
            yield _token(0, "include_path", logical, redacted)
        elif body[0] == "U" and re.fullmatch(r"\w{1,64}", body[1:]):
            yield _token(0, "undefine", "/U" + body[1:], False)
        elif re.match(r"T[cp].", body) or _MSVC_OUTPUT.fullmatch(body) or _MSVC_NOISE.fullmatch(body):
            continue
        else:
            kind = next((name for name, pattern in _MSVC_KINDS if pattern.fullmatch(body)), None)
            if kind is None and _MSVC_FLAG.fullmatch(body) and not _SECRETISH.search(body):
                kind = "flag"
            yield _token(0, kind or "flag", "/" + body if kind else None, kind is None)


def _extractor_tokens(argv: Sequence[str], locate: Locate) -> Iterator[dict[str, Any]]:
    end = len(argv) - argv[::-1].index("--") - 1 if "--" in argv else len(argv)
    index = 0
    while index < end:
        raw = argv[index]
        index += 1
        if raw in _EXTRACTOR_VALUES:
            index += 1
        elif raw in _EXTRACTOR_JOINED and index < end:
            value, index = argv[index], index + 1
            safe = re.fullmatch(r"[\w.-]{1,32}", value) is not None
            yield _token(0, "flag", f"{raw}={value if safe else '<redacted>'}", not safe)
        elif raw.startswith("--"):
            if raw not in _EXTRACTOR_SWITCHES:
                kind = "language_standard" if _EXTRACTOR_STANDARD.fullmatch(raw) else "flag"
                safe = re.fullmatch(r"--[\w+-]{1,60}", raw) is not None and not _SECRETISH.search(raw)
                yield _token(0, kind, raw if safe else None, not safe)
        elif raw.startswith("-D") and len(raw) > 2:
            yield _define(0, "-D", raw[2:])
        elif raw.startswith("-I") and len(raw) > 2:
            logical, redacted = locate(raw[2:])
            yield _token(0, "include_path", logical, redacted)
        else:
            yield _token(0, "positional", None, True)


def flag_tokens(command: CompileCommand, locate: Locate) -> list[dict[str, Any]]:
    """The command's redacted flags in their original order, without its sources, outputs and noise."""
    if command.dialect == "gnu":
        joined: list[str] = []
        for value in command.argv:
            if joined and joined[-1] in {"-D", "-U"}:
                joined[-1] += value
            else:
                joined.append(value)
        rows: Iterable[dict[str, Any]] = (
            item for item in classify_command(joined, locate=locate)[1:]
            if item["kind"] not in _GNU_DROPPED and item.get("safe_value") not in _GNU_NOISE)
    elif command.dialect == "msvc":
        rows = _msvc_tokens(command.argv[1:], locate)
    else:
        rows = _extractor_tokens(command.argv[1:], locate)
    return [{**item, "ordinal": ordinal} for ordinal, item in enumerate(rows, 1)]


def _without_file_names(command: CompileCommand) -> tuple[str, ...]:
    """The arguments that can differ in flags: files compiled alike get equal tuples and are classified once."""
    own, kept, skip = set(command.sources), [], False
    for value in command.argv:
        if not skip and value not in own and not (command.dialect == "msvc" and value[:3] in {"/Fo", "-Fo"}):
            kept.append(value)
        skip = value in _NAMES_OUTPUT
    return tuple(kept)


def bounded_tokens(tokens: list[dict[str, Any]], limit: int) -> tuple[list[dict[str, Any]], int]:
    """Keep at most ``limit`` tokens, giving up search paths before any other flag."""
    excess = len(tokens) - limit
    if excess <= 0:
        return tokens, 0
    paths = [index for index, item in enumerate(tokens) if item["kind"] in {"include_path", "library_path"}]
    dropped = set(paths[-excess:])
    return [item for index, item in enumerate(tokens) if index not in dropped][:limit], excess


def _tool_name(command: CompileCommand) -> str:
    return command.tool.replace("\\", "/").rsplit("/", 1)[-1][:64] or "<unknown>"


class _Catalog:
    """Finds the one catalogued file a build's path names; Windows builds may use another letter case."""

    def __init__(self, paths: Iterable[str]):
        self.paths = frozenset(paths)
        self.folded: dict[str, str | None] = {}
        for path in self.paths:
            key = path.casefold()
            self.folded[key] = None if key in self.folded else path

    def find(self, path: str | None, windows: bool) -> str | None:
        if path in self.paths:
            return path
        return self.folded.get(path.casefold()) if windows and path else None


def _accepted_commands(run_root: Path, receipts: Iterable[Mapping[str, Any]],
                       problems: Counter[str]) -> Iterator[tuple[CompileCommand, PathMap]]:
    for receipt in receipts:
        for command in _database_commands(run_root, receipt):
            yield command, _CONTAINER_PATHS
        captured = receipt.get("captured_codeql_database")
        if (not isinstance(captured, Mapping) or captured.get("language") != "cpp"
                or not captured.get("run_database_path") or not captured.get("source_prefix")):
            continue
        prefix = str(captured["source_prefix"])
        paths = PathMap((prefix,), not prefix.startswith("/"))
        database = safe_path(run_root, str(captured["run_database_path"]))
        for command in _extractor_commands(database, paths.windows, problems):
            yield command, paths


def build_receipts(run_root: Path) -> list[Mapping[str, Any]]:
    """Receipts of the accepted language builds that ran to an end."""
    from appsec_review.jobs.artifacts import LANGUAGE_BUILD_RECEIPTS
    from appsec_review.runtime.artifacts import resolve_artifact_inputs
    from dataclasses import replace

    found = resolve_artifact_inputs(run_root, replace(LANGUAGE_BUILD_RECEIPTS, optional=True))
    entry = next((item for item in found if item.path.name == "accepted-language-builds.json"), None)
    if entry is None:
        return []
    document = json.loads(entry.path.read_text(encoding="utf-8"))
    return [item for item in document.get("receipts") or () if isinstance(item, Mapping)
            and item.get("terminal_status") in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}]


def input_identity(run_root: Path, receipts: Sequence[Mapping[str, Any]]) -> list[Any]:
    """What identifies the records read here: database hashes, and the names and sizes of extractor logs."""
    identity: list[Any] = [COMPILE_RULE_VERSION]
    for receipt in receipts:
        for key in ("native_compile_database", "protected_compile_commands"):
            if isinstance(receipt.get(key), Mapping):
                identity.append([key, str(receipt[key].get("sha256"))])
        captured = receipt.get("captured_codeql_database")
        if isinstance(captured, Mapping) and captured.get("language") == "cpp" and captured.get("run_database_path"):
            root = safe_path(run_root, str(captured["run_database_path"])) / "log" / "extractor"
            seen = hashlib.sha256()
            for path in extractor_logs.log_files(root, Counter()):
                seen.update(f"{path.relative_to(root).as_posix()}\0{path.lstat().st_size}\n".encode())
            identity.append(["extractor_logs", str(captured.get("source_prefix")), seen.hexdigest()])
    return identity


def build_compile_facts(shards: Any, run_root: Path, receipts: Sequence[Mapping[str, Any]]) -> Any:
    """One ``compile_flags`` fact per distinct flag set, naming every catalogued source compiled with it."""
    from appsec_review.indexing.products_base import Fact, Product

    product = Product("build_provenance", COMPILE_RULE_VERSION)
    source_shards = shards.select("source", job="job_target_catalog")
    product.use(source_shards)
    catalog = _Catalog(row.location["path"] for row in shards.entities(source_shards, ("source_file",)) if row.location)
    units = {path for path in catalog.paths if _is_source(path)}
    if not units:
        return product
    problems: Counter[str] = Counter()
    groups: dict[str, dict[str, Any]] = {}
    classified: dict[Any, tuple[str, list[dict[str, Any]]]] = {}
    locators: dict[tuple[PathMap, str], Locate] = {}
    unmatched: set[str] = set()
    covered: set[str] = set()
    shortened = 0
    native: set[str] = set()
    for command, paths in _accepted_commands(run_root, receipts, problems):
        sources = set()
        for source in command.sources:
            relative = paths.relative(source, command.directory)
            if match := catalog.find(relative, paths.windows):
                sources.add(match)
            else:
                unmatched.add(relative or source)
        if not sources:
            continue
        covered |= sources
        if command.dialect != "extractor":
            native |= sources
        shape = (paths, command.directory, command.tool, command.dialect, _without_file_names(command))
        if shape not in classified:
            locate = locators.setdefault((paths, command.directory), paths.locator(command.directory))
            tokens = [_token(0, "tool", _tool_name(command), False), *flag_tokens(command, locate)]
            key = hashlib.sha256(json.dumps([command.dialect, tokens], sort_keys=True).encode()).hexdigest()
            classified[shape] = key, tokens
        key, tokens = classified[shape]
        group = groups.setdefault(key, {"dialect": command.dialect, "tokens": tokens, "sources": set(),
                                        "evidence": set(), "commands": 0})
        group["sources"] |= sources
        group["evidence"].add(command.evidence)
        group["commands"] += 1
    for key, group in sorted(groups.items()):
        recorded = group["dialect"] != "extractor"
        if not recorded:
            # The compiler's own command line says more than the extractor's translation of the same file.
            group["sources"] -= native
        tokens, omitted = bounded_tokens(group["tokens"], _TOKENS_PER_FACT)
        sources, evidence = sorted(group["sources"]), sorted(group["evidence"])
        shortened += bool(omitted and sources)
        exact = evidence[0] if len(evidence) == 1 else hashlib.sha256("\n".join(evidence).encode()).hexdigest()
        security = sorted({item["safe_value"] for item in tokens if item["kind"] == "security_flag"})
        chunks = [sources[start:start + _SOURCES_PER_FACT] for start in range(0, len(sources), _SOURCES_PER_FACT)]
        for part, chunk in enumerate(chunks, 1):
            product.facts.append(Fact(
                FACT_TYPE, f"{key}:{part}",
                {"command_facts": [{"tool_id": tokens[0]["safe_value"], "ordered_tokens": tokens,
                                    "exact_artifact_sha256": exact, "normalization_rule": FLAG_RULE,
                                    **({"omitted_tokens": omitted} if omitted else {})}],
                 "tool": tokens[0]["safe_value"], "command_form": group["dialect"],
                 "native_options_recorded": recorded, "recorded_commands": group["commands"],
                 "security_flags": security, "source_inputs": ["target:" + path for path in chunk],
                 "source_count": len(sources), "part": part, "parts": len(chunks),
                 "normalization_rule": FLAG_RULE,
                 "protection": "exact command lines remain protected run-owned artifacts"},
                "flags recorded by an accepted build for these source files", None, None, (exact,),
                "partial" if omitted else "complete",
                text=f"compile flags {tokens[0]['safe_value']} {' '.join(security)} for {len(sources)} source file(s)"))
    missing, translated = units - covered, covered - native
    if shortened:
        product.partial(f"{shortened} flag set(s) are longer than {_TOKENS_PER_FACT} tokens and were shortened, "
                        "search paths first")
    if missing:
        product.partial(f"{len(missing)} of {len(units)} C/C++ source files have no recorded compiler command; "
                        "compiler, defines and flags are unknown for them")
    if translated:
        product.partial(f"native compiler options such as /GS, /guard:cf, /sdl and /WX were not recorded for "
                        f"{len(translated)} compiled source files: the build passed them outside the logged command "
                        "line, so only defines, include paths and the language standard are known")
    if unmatched:
        product.partial(f"{len(unmatched)} compiled source file(s) are not in the source catalog: they were generated "
                        "by the build, are excluded from it, or lie outside the target")
    for reason, count in sorted(problems.items()):
        product.partial(f"CodeQL extractor logs: {reason} ({count})")
    product.counts = {"compile_flag_facts": len(product.facts), "compile_flag_sets": len(groups),
                      "compiled_source_files": len(covered), "compiled_source_files_native_options": len(native),
                      "c_family_source_files": len(units), "compiled_files_outside_catalog": len(unmatched)}
    return product


def package_command(command: Mapping[str, Any], action_id: str) -> dict[str, Any]:
    """The short copy of a flag set a review package keeps; the referenced fact holds the omitted tokens."""
    tokens = [item for item in command["ordered_tokens"]
              if item["kind"] not in {"include_path", "library_path", "define", "undefine"}]
    omitted = command.get("omitted_tokens", 0) + len(command["ordered_tokens"]) - len(tokens)
    return {**command, "build_action_id": action_id, "ordered_tokens": tokens, "omitted_tokens": omitted}


def sources_of(result: Mapping[str, Any]) -> Iterator[str]:
    """Target-relative paths a build fact's ``source_inputs`` name."""
    for value in result.get("source_inputs") or ():
        for prefix in ("relative:", "target:"):
            if isinstance(value, str) and value.startswith(prefix):
                yield value[len(prefix):]


def flag_facts(facts: Sequence[T], fact_type: Callable[[T], str]) -> list[T]:
    """Of the facts naming one file, those that say how it was compiled: its flag sets, or else its actions."""
    return [item for item in facts if fact_type(item) == FACT_TYPE] or list(facts)


def commands_for(fact_type: str, result: Mapping[str, Any], paths: Iterable[str]) -> list[Mapping[str, Any]]:
    """The fact's commands that compile one of ``paths``. A flag set applies to every file its fact names."""
    commands = [item for item in result.get("command_facts") or () if isinstance(item, Mapping)]
    if fact_type == FACT_TYPE:
        return commands
    wanted = {prefix + path for path in paths for prefix in ("relative:", "target:")}
    return [command for command in commands
            if any(item.get("kind") == "source_input" and item.get("safe_value") in wanted
                   for item in command.get("ordered_tokens") or ())]


__all__ = ["BUILD_FACT_TYPES", "C_FAMILY_SOURCES", "COMPILE_RULE_VERSION", "FACT_TYPE", "NOT_RECORDED",
           "CompileCommand", "PathMap", "bounded_tokens", "build_compile_facts", "build_receipts",
           "commands_for", "extractor_command", "flag_facts", "flag_tokens", "input_identity",
           "package_command", "sources_of", "split_windows"]
