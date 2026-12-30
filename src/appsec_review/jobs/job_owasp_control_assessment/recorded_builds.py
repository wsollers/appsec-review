"""Read what each recorded C and C++ build was compiled with, to find the code its preprocessor switched off."""
from __future__ import annotations

from array import array
import codecs
from collections import Counter
from collections.abc import Iterator, Mapping, Sequence
from pathlib import Path
import re
import shlex
from typing import Any

from appsec_review.container_runtime import codeql_extractor_logs as extractor_logs
from appsec_review.indexing.compile_facts import PathMap, split_windows
from appsec_review.jobs.job_codeql_analysis.source_coverage import archived_members, database_source_location_prefix
from appsec_review.owasp_workbench.preprocessor import (
    UNKNOWN_VALUE, Build, Compilation, ReadFile, pack, replacements,
)

_HEAD_BYTES = 64 * 1024
_DIRECTORY = re.compile(r"^\[[^\]]*\] Current directory: (.+)$", re.M)
_PROCESSED = re.compile(r"^\[[^\]]*\] Processed command line: (.+)$", re.M)
_FILE_NAME = re.compile(r"[\w+-][\w+.-]*")
_WITH_VALUE = frozenset({"--trapfolder", "--src_archive", "--object_filename", "--import_dir", "--error_limit",
                         "--use_pch", "--create_pch", "--microsoft_pch_filename", "--microsoft_version", "--target",
                         "--gnu_version", "--clang_version", "--default_calling_convention", "--preinclude",
                         "--preinclude_macros", "--sys_include", "-I", "-isystem", "-iquote", "-idirafter"})


class NotRecorded(ValueError):
    """Why a build's records cannot say what its preprocessor switched off."""


def recorded_build(database: Path, *, source_prefix: str | None, extraction: Mapping[str, Any] | None) -> Build:
    """What the CodeQL database of one build recorded about its compiler command lines and the files they read.

    ``extraction`` is the accepted check of the same logs. A build whose extractor gave up on a file may have read
    headers the database does not hold, so it proves nothing here.
    """
    extraction = extraction or {}
    root, windows = _source_folder(database, source_prefix)
    paths = PathMap((root,) if windows else (root, "/workspace", "/scratch/workspace"), windows)
    numbers: dict[Any, int] = {}
    compilations: list[Compilation] = []
    compiled: dict[str, list[int]] = {}
    first: set[str] = set()
    for directory, options, sources, system in _commands(database, windows, extraction):
        compilation = _compilation(options, system)
        first |= {re.split(r"[\\/]", value)[-1] for option, value in zip(options, options[1:])
                  if option in {"--preinclude", "--preinclude_macros"}}
        shape = (tuple(compilation.defines.items()), compilation.removed, system, compilation.compiler_version,
                 compilation.clang)
        if shape not in numbers:
            numbers[shape] = len(compilations)
            compilations.append(compilation)
        for source in sources:
            relative = paths.relative(source, directory)
            if relative is not None:
                known = compiled.setdefault(relative.casefold() if windows else relative, [])
                if numbers[shape] not in known:
                    known.append(numbers[shape])
    files: list[ReadFile] = []
    sites: dict[str, array[int]] = {}
    # A compiled file that another one includes, or that a command line includes first, is not read by its own command
    # lines only. It can have any name: a header can be compiled by itself as well.
    alone = {_folded(item.rsplit("/", 1)[-1], windows) for item in compiled}
    included = alone & {_folded(name, windows) for name in first}
    computed: set[str] = set()
    archived: set[str] = set()
    outside: set[str] = set()
    for name, member, data in archived_members(database, source_prefix=source_prefix):
        archived.add(member.rsplit("/", 1)[-1])
        if name is None:
            outside.add(member.rsplit("/", 1)[-1])
        packed, names, includes, by_macro = pack(_text(data))
        for macro in names:
            sites.setdefault(macro, array("L")).append(len(files))
        included |= alone & {_folded(item, windows) for item in includes}
        computed |= by_macro
        files.append(ReadFile(name, packed))
    for text in replacements(computed, compilations, files, sites):
        included |= alone & {_folded(item, windows) for item in _FILE_NAME.findall(text)}
    return Build(compilations, compiled, files, sites, included, folds_case=windows, names=archived,
                 outside=outside, complete=extraction.get("logs_with_failures") == 0)


def command_macros(database: Path, *, source_prefix: str | None, extraction: Mapping[str, Any] | None) -> bytes:
    """The macros that the command lines of a build define, with their values, as the lines of a source file."""
    _, windows = _source_folder(database, source_prefix)
    lines = set()
    for _, options, _, system in _commands(database, windows, extraction or {}):
        for name, value in _compilation(options, system).defines.items():
            if value == UNKNOWN_VALUE:
                raise NotRecorded("a command line has a macro with parameters")
            lines.add(f"#define {name} {value}\n")
    return "".join(sorted(lines)).encode()


def _source_folder(database: Path, source_prefix: str | None) -> tuple[str, bool]:
    """The folder of the source when the build ran, and if that was on Windows."""
    root = source_prefix or database_source_location_prefix(database)
    if not root or root.lower().startswith("file:"):
        raise NotRecorded("its CodeQL database does not name its source folder")
    return root, not root.startswith("/")


def _commands(database: Path, windows: bool, extraction: Mapping[str, Any]) -> Iterator[tuple[str, list[str], list[str], str]]:
    """The folder, the options, the source files and the target system of every compiler run.

    Raises ``NotRecorded`` at the end too, so nothing counts before all of them are read.
    """
    if (extraction.get("status") != "complete" or extraction.get("stopped_early")
            or extraction.get("failures_without_source_file") or extraction.get("not_checked_reasons")):
        raise NotRecorded("its extractor logs are not accepted as complete")
    problems: Counter[str] = Counter()
    logs = 0
    for path in extractor_logs.log_files(database / "log" / "extractor", problems):
        logs += 1
        directory, argv, system = _command(path, windows)
        end = len(argv) - 1 - argv[::-1].index("--") if "--" in argv else len(argv)
        yield directory, argv[1:end], argv[end + 1:], system
    if problems or not logs or logs != extraction.get("logs_read"):
        raise NotRecorded("its extractor logs are not the ones that were accepted")


def _folded(name: str, windows: bool) -> str:
    return name.casefold() if windows else name


def _text(data: bytes) -> str:
    wide = data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))
    return data.decode("utf-16" if wide else "utf-8", "replace")


def _command(path: Path, windows: bool) -> tuple[str, list[str], str]:
    """The folder, the arguments and the target system of the compiler run one log describes."""
    try:
        text = extractor_logs.read_log(path, _HEAD_BYTES).decode("utf-8", "replace").replace("\r\n", "\n")
        found = _PROCESSED.search(text)
        if found is None or found.end() == len(text):
            text = extractor_logs.read_log(path).decode("utf-8", "replace").replace("\r\n", "\n")
            found = _PROCESSED.search(text)
        directory = _DIRECTORY.search(text)
        if found is None or directory is None:
            raise NotRecorded("an extractor log has no compiler command line")
        argv = split_windows(found[1]) if windows else shlex.split(found[1])
    except OSError as exc:
        raise NotRecorded("an extractor log could not be read") from exc
    if windows:
        return directory[1].strip(), argv, "windows" if "--microsoft" in argv else ""
    named = text[:found.end()].lower()
    foreign = any(word in named for word in ("mingw", "--microsoft", "android", "emscripten"))
    return directory[1].strip(), argv, "" if foreign else "linux"


def _compilation(options: Sequence[str], system: str) -> Compilation:
    defines: dict[str, str] = {}
    removed: set[str] = set()
    version = None
    values = iter(options)
    for option in values:
        if option in _WITH_VALUE:
            value = next(values, "")
            version = value if option == "--microsoft_version" and value.isdecimal() else version
        elif option[:2] in {"-D", "-U"}:
            left, given, value = (option[2:] or next(values, "")).partition("=")
            name, takes_arguments, _ = left.partition("(")
            defines.pop(name, None)
            removed.discard(name)
            if option[1] == "U":
                removed.add(name)
            else:
                defines[name] = UNKNOWN_VALUE if takes_arguments else value if given else "1"
    return Compilation(defines, frozenset(removed), system, version, any("clang" in option for option in options))
