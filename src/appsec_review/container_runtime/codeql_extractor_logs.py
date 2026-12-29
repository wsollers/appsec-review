"""Source files the CodeQL C/C++ extractor stopped reading partway, found in the extractor's own logs.

A build can succeed while the extractor gives up on a file, usually because it could not open a header
the compiler could. The file is still in the database's source archive, so only the extractor's log for
that file shows that the rest of it was not extracted. The logs come from an untrusted build: they are
read within fixed limits, links are not followed, and anything left unread is reported as unchecked.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterator, Mapping
import ntpath
import os
from pathlib import Path
import posixpath
import re
import shlex
import stat
from types import ModuleType
from typing import Any

SCHEMA = "appsec-review/codeql-extractor-failures/1"
REPORT_NAME = "codeql-extractor-failures.json"
MISSING_HEADER = "cannot open source file"
#: Windows APIs without long-path support reject a path of this many characters or more.
WINDOWS_PATH_LIMIT = 260

_MAX_ENTRIES = 400_000
_MAX_LOG_BYTES = 16 * 1024 * 1024
_MAX_TOTAL_BYTES = 8 * 1024 * 1024 * 1024
_MAX_FAILURES = 100_000
_MAX_FAILURES_PER_LOG = 100
_RECORDED_FILES, _NAMED_FILES = 20, 5

_MARKER = "catastrophic error"
_DIRECTORY = re.compile(r"^\[[^\]]*\] Current directory: (.+)$")
_COMMAND = re.compile(r"^\[[^\]]*\] Processed command line: (.+)$")
# The severity must directly follow the location, so a message that only quotes the phrase does not match.
_FAILURE = re.compile(
    r'^\[[^\]]*\] [^"]*(?:"(?P<file>[^"]*)", line \d+[^:"]*: )?'
    + _MARKER + r'[^:"]{0,40}: (?P<message>.*)$')
_HEADER = re.compile(MISSING_HEADER + r' "([^"]*)"')
_QUOTED = re.compile(r'"[^"]*"')
_ARGUMENT = re.compile(r'(?:"[^"]*"|[^\s"])+')
_MOUNTED_DRIVE = re.compile(r"^[A-Za-z]:\\mounts\\drive_([A-Za-z])\\")
_SOURCE_SUFFIXES = frozenset({".c", ".cc", ".cp", ".cpp", ".cxx", ".c++", ".cppm", ".ixx"})


def _printable(text: str, limit: int) -> str:
    return "".join(char if char.isprintable() else "?" for char in text[:limit])


def _path_rules(source_root: str) -> ModuleType:
    """The path rules of the system the database was built on; an absolute POSIX root means Linux."""
    return posixpath if source_root.startswith("/") else ntpath


def _display_path(path: str, source_root: str) -> str:
    """``path`` relative to the source root when it is under it, with forward slashes."""
    if _path_rules(source_root) is posixpath:
        root = posixpath.normpath(source_root).rstrip("/") + "/"
        return _printable(posixpath.normpath(path).removeprefix(root), 1024)
    path = _MOUNTED_DRIVE.sub(lambda match: f"{match[1].upper()}:\\", ntpath.normpath(path))
    root = ntpath.normpath(source_root).rstrip("\\") + "\\"
    if path[:len(root)].lower() == root.lower():
        path = path[len(root):]
    return _printable(path.replace("\\", "/"), 1024)


def _compiled_file(command_line: str, rules: ModuleType) -> str | None:
    arguments = [argument.replace('"', "") for argument in _ARGUMENT.findall(command_line)]
    if rules is posixpath:
        try:
            arguments = shlex.split(command_line)
        except ValueError:
            pass  # An unbalanced quote: keep the plain split.
    sources = [argument for argument in arguments if not argument.startswith("-")
               and rules.splitext(argument)[1].lower() in _SOURCE_SUFFIXES]
    return sources[-1] if sources else None


def parse_extractor_log(text: str, source_root: str) -> list[dict[str, Any]]:
    """Every error in one extractor log that ended the extraction of the file being compiled."""
    rules = _path_rules(source_root)
    directory = ""
    source: str | None = None
    failures: list[dict[str, Any]] = []
    lines = text.split("\n")
    for index, line in enumerate(lines):
        if len(failures) >= _MAX_FAILURES_PER_LOG:
            break
        if match := _DIRECTORY.match(line):
            directory = match[1].strip()
        elif match := _COMMAND.match(line):
            source = _compiled_file(match[1], rules)
        elif match := _FAILURE.match(line):
            message = match["message"].strip()
            missing = message.startswith(MISSING_HEADER)
            including = rules.join(directory, match["file"]) if match["file"] else None
            header = found[1] if (found := _HEADER.match(message)) else None
            # A quoted include is first looked up beside the including file; an angle include never is.
            echoed = lines[index + 1].split() if index + 1 < len(lines) else []
            beside = not any(word.startswith(("<", "#include<")) for word in echoed[:3])
            characters = None
            if header is not None and beside:
                base = rules.dirname(including) if including else directory
                characters = len(rules.join(base, header))
            failures.append({
                "source_file": _display_path(rules.join(directory, source), source_root) if source else None,
                "error": MISSING_HEADER if missing else _printable(_QUOTED.sub('"..."', message), 160),
                "including_file": _display_path(including, source_root) if including else None,
                "header": _printable(header, 1024) if header is not None else None,
                "header_path_characters": characters,
                "at_windows_path_limit": (rules is ntpath and characters is not None
                                          and characters >= WINDOWS_PATH_LIMIT),
            })
    return failures


def log_files(root: Path, problems: Counter[str]) -> Iterator[Path]:
    """The ``.log`` files under ``root`` in a stable order. Links are yielded, never followed."""
    if os.path.islink(root) or os.path.islink(root.parent) or not os.path.isdir(root):
        return
    pending, entries = [root], 0
    while pending:
        try:
            with os.scandir(pending.pop()) as found:
                children = sorted((entry.path, entry.is_dir(follow_symlinks=False), entry.is_symlink())
                                  for entry in found)
        except OSError:
            problems["log directories that could not be listed"] += 1
            continue
        for path, is_directory, is_link in children:
            entries += 1
            if entries > _MAX_ENTRIES:
                problems["the limit on log directory entries was reached"] = 0
                return
            if is_directory:
                pending.append(Path(path))
            elif is_link or path.lower().endswith(".log"):
                yield Path(path)


def read_log(path: Path, limit: int = _MAX_LOG_BYTES + 1) -> bytes:
    flags = os.O_RDONLY
    for name in ("O_NOFOLLOW", "O_NONBLOCK", "O_BINARY"):
        flags |= getattr(os, name, 0)
    if path.is_symlink():
        raise OSError("extractor log is a link")
    with os.fdopen(os.open(path, flags), "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise OSError("extractor log is not a regular file")
        return stream.read(limit)


def scan_extractor_logs(database_dir: Path, source_root: str) -> dict[str, Any]:
    """Read a C/C++ database's extractor logs and report the files whose extraction ended early."""
    root = Path(database_dir) / "log" / "extractor"
    problems: Counter[str] = Counter()  # A reason with nothing to count is recorded with a count of zero.
    failures: list[dict[str, Any]] = []
    logs_read = bytes_read = logs_with_failures = 0
    for path in log_files(root, problems):
        if bytes_read >= _MAX_TOTAL_BYTES or len(failures) >= _MAX_FAILURES:
            problems["the limit on total log size or failures was reached"] = 0
            break
        try:
            data = read_log(path)
        except OSError:
            problems["logs that are links or could not be read"] += 1
            continue
        logs_read += 1
        bytes_read += len(data)
        if len(data) > _MAX_LOG_BYTES:
            problems["logs read only up to the size limit"] += 1
        if _MARKER.encode() not in data:
            continue
        found = parse_extractor_log(data[:_MAX_LOG_BYTES].decode("utf-8", "replace"), source_root)
        if not found:
            problems["logs with a catastrophic error in a form that was not recognized"] += 1
            continue
        if len(found) >= _MAX_FAILURES_PER_LOG:
            problems["logs that reached the limit on failures per log"] += 1
        logs_with_failures += 1
        log = _printable(path.relative_to(root).as_posix(), 1024)
        failures.extend({"log": log, **failure} for failure in found)
    if not logs_read:
        problems["no extractor log was read"] = 0

    # Windows paths ignore case, so two spellings of one file are one affected file.
    fold = str.casefold if _path_rules(source_root) is ntpath else str
    affected = {fold(name): name for failure in failures if (name := failure["source_file"])}
    other = Counter(failure["error"] for failure in failures if failure["error"] != MISSING_HEADER)
    return {
        "schema": SCHEMA,
        "fully_checked": not problems,
        "not_checked_reasons": [
            f"{reason}: {count}" if count else reason for reason, count in sorted(problems.items())],
        "logs_read": logs_read,
        "log_bytes_read": bytes_read,
        "logs_with_failures": logs_with_failures,
        "failure_count": len(failures),
        "cannot_open_source_file_count": len(failures) - other.total(),
        "at_windows_path_limit_count": sum(failure["at_windows_path_limit"] for failure in failures),
        "other_error_count": other.total(),
        "other_errors": dict(sorted(other.items())),
        "failures_without_source_file": sum(failure["source_file"] is None for failure in failures),
        "affected_file_count": len(affected),
        "affected_files": sorted(affected.values()),
        "failures": failures,
    }


def extraction_summary(report: Mapping[str, Any]) -> dict[str, Any]:
    """The report's counts and first affected files, small enough for a build receipt."""
    summary = {key: value for key, value in report.items()
               if key not in {"schema", "other_errors", "failures"}}
    return {**summary, "affected_files": report["affected_files"][:_RECORDED_FILES]}


def extraction_gaps(report: Mapping[str, Any]) -> list[str]:
    """The named gaps a scan raises. The counts come first because some report views cut long text."""
    gaps = []
    if report["failure_count"]:
        files, count = report["affected_files"], report["affected_file_count"]
        more = f" and {count - _NAMED_FILES} more" if count > _NAMED_FILES else ""
        text = (f"codeql_extraction_incomplete: the CodeQL extractor stopped partway, so code is missing from "
                f"the database. Source files affected: {count} ({report['logs_with_failures']} of "
                f"{report['logs_read']} extractor logs). "
                f"Cannot open source file: {report['cannot_open_source_file_count']}.")
        if report["at_windows_path_limit_count"]:
            text += (f" Of those, header path of {WINDOWS_PATH_LIMIT} or more characters, where the Windows "
                     f"path limit is the likely cause: {report['at_windows_path_limit_count']}.")
        if report["other_error_count"]:
            text += f" Other errors that stop extraction: {report['other_error_count']}."
        if report["failures_without_source_file"]:
            text += f" Failures with no source file identified: {report['failures_without_source_file']}."
        if files:
            text += f" Files: {', '.join(files[:_NAMED_FILES])}{more}."
        gaps.append(f"{text} Full list: {REPORT_NAME}, beside the database.")
    if not report["fully_checked"]:
        gaps.append("codeql_extraction_not_fully_checked: files the CodeQL extractor stopped reading partway may "
                    f"be missing from this report: {'; '.join(report['not_checked_reasons'])}. "
                    f"Extractor logs read: {report['logs_read']}")
    return gaps
