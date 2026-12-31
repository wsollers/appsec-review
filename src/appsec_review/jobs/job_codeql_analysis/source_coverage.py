"""Which of the source files a scope expects are in the CodeQL database built for it.

A build can finish while the extractor saw only part of it, and a query over that database then
returns few or no results without an error. The files a scope expects come from the accepted build's
capture, or from the accepted source files when no build runs. They are compared with the database's
source archive, and the archive with the files the query results list as extracted. This does not
detect a build that writes plausible contents for a file.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct
from typing import Any, BinaryIO
from urllib.parse import unquote, urlparse
import zipfile
import zlib

from appsec_review.container_runtime import codeql_extractor_logs as extractor_logs
from appsec_review.jobs.build_discovery import C_FAMILY_HEADER_SUFFIXES

from .planning import CodeQLScope, replay_commands

COMPLETE, PARTIAL, MISSING, NOT_CHECKED = "complete", "partial", "missing", "not_checked"
COMPILE_COMMANDS = "captured compile commands"
COMPILER_INPUTS = "captured compiler inputs"
SOURCE_FILES = "accepted source files"

ARCHIVE_NAME = "src.zip"
_DATABASE_YML_NAME = "codeql-database.yml"
_DATABASE_YML_MAX_BYTES = 64 * 1024
_ARCHIVE_WORKSPACE = "scratch/workspace/"
_WINDOWS_ARCHIVE_WORKSPACE = "C_/scratch/workspace/"
_ARCHIVE_INDEX_BYTES = 32 * 1024 * 1024
_TEXT_FILES, _TEXT_FILE_BYTES, _TEXT_BYTES = 4000, 4 * 1024 * 1024, 128 * 1024 * 1024
_CONTENT_FILE_BYTES, _CONTENT_BYTES = 64 * 1024 * 1024, 4 * 1024 * 1024 * 1024
_UNREADABLE_ARCHIVE = (OSError, ValueError, OverflowError, NotImplementedError, RuntimeError, struct.error, zlib.error,
                       EOFError, zipfile.BadZipFile)
_BUILD_WORKSPACE = "/workspace/"
_EXTRACTED_FILES_QUERY = "/diagnostics/successfully-extracted-files"
# These options stop the compiler before it compiles, and CodeQL extracts nothing from such a command.
_PREPROCESS_ONLY = frozenset({"-E", "-M", "-MM", "-###"})
_RECORDED_PATHS, _NAMED_PATHS = 20, 5
_WINDOWS_DRIVE_RE = re.compile(r"^([A-Za-z]):[\\/]*(.*)$")
_SOURCE_LOCATION_PREFIX_RE = re.compile(r"^sourceLocationPrefix\s*:\s*(.+?)\s*$")


@dataclass(frozen=True, slots=True)
class ExpectedFiles:
    """The scope's files its database should hold. ``basis`` is ``None`` when no list names any."""

    basis: str | None
    paths: frozenset[str]
    list_complete: bool
    left_out_by_design: int = 0


def expected_files(scope: CodeQLScope, receipt: Mapping[str, Any] | None,
                   read_document: Callable[[Mapping[str, Any]], Mapping[str, Any]]) -> ExpectedFiles:
    files = _scope_files(scope)
    if scope.mode == "none":
        candidates = [(SOURCE_FILES, files)]
        complete = True
    elif scope.mode == "imported":
        complete = False
        candidates = [(
            SOURCE_FILES,
            frozenset(p for p in files if PurePosixPath(p).suffix.lower() not in C_FAMILY_HEADER_SUFFIXES),
        )]
    else:
        receipt = receipt or {}
        capture = receipt.get("capture_provenance")
        complete = isinstance(capture, Mapping) and capture.get("complete") is True
        candidates = [(COMPILE_COMMANDS, files & set(_compile_commands(scope, receipt, read_document))),
                      (COMPILER_INPUTS, files & set(_compiler_inputs(receipt)))]
    basis, named = next(((basis, named) for basis, named in candidates if named), (None, frozenset()))
    left_out = {path for path in named if _left_out_by_design(scope.language, path, files)}
    paths = frozenset(named - left_out)
    return ExpectedFiles(basis if paths else None, paths, complete, len(left_out))


def database_source_location_prefix(database: Path) -> str | None:
    """Read ``sourceLocationPrefix`` from ``codeql-database.yml`` when regular, non-symlink, and <64 KiB."""
    if database.is_symlink() or not database.is_dir():
        return None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    try:
        descriptor = os.open(database / _DATABASE_YML_NAME, flags)
    except OSError:
        return None
    try:
        with os.fdopen(descriptor, "rb") as stream:
            st = os.fstat(stream.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_size >= _DATABASE_YML_MAX_BYTES:
                return None
            payload = stream.read(_DATABASE_YML_MAX_BYTES)
            if len(payload) >= _DATABASE_YML_MAX_BYTES:
                return None
        text = payload.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return None
    for raw_line in text.splitlines():
        match = _SOURCE_LOCATION_PREFIX_RE.match(raw_line)
        if not match:
            continue
        raw_value = match.group(1).strip()
        if len(raw_value) >= 2 and raw_value[0] == "'" and raw_value[-1] == "'":
            unquoted = raw_value[1:-1].replace("''", "'")
        elif len(raw_value) >= 2 and raw_value[0] == '"' and raw_value[-1] == '"':
            unquoted = raw_value[1:-1].replace("\\\\", "\\").replace('\\"', '"')
        else:
            unquoted = re.sub(r"\s+#.*$", "", raw_value).strip()
        if unquoted and not any(ch in unquoted for ch in ("\0", "\r", "\n")):
            return unquoted
    return None


def _archive_prefixes(*raw_prefixes: str | None) -> tuple[str, ...]:
    prefixes: list[str] = [_ARCHIVE_WORKSPACE, _WINDOWS_ARCHIVE_WORKSPACE]
    for raw in raw_prefixes:
        if not raw or not isinstance(raw, str):
            continue
        cleaned = raw.strip()
        if cleaned.lower().startswith("file://"):
            try:
                cleaned = unquote(urlparse(cleaned).path)
            except ValueError:
                continue
            if re.match(r"^/[A-Za-z]:(?:[\\/]|$)", cleaned):
                cleaned = cleaned[1:]
        win_match = _WINDOWS_DRIVE_RE.match(cleaned)
        if win_match:
            drive, rest = win_match.group(1), win_match.group(2).replace("\\", "/").strip("/")
            suffix = f"{rest}/" if rest else ""
            for letter in (drive, drive.upper(), drive.lower()):
                candidate = f"{letter}_/{suffix}"
                if candidate not in prefixes:
                    prefixes.append(candidate)
            continue
        posix_clean = cleaned.replace("\\", "/")
        if posix_clean.startswith("/"):
            stripped = posix_clean.strip("/")
            if stripped:
                candidate = f"{stripped}/"
                if candidate not in prefixes:
                    prefixes.append(candidate)
    return tuple(prefixes)


def _archive_stream(database: Path) -> BinaryIO:
    descriptor = os.open(database / ARCHIVE_NAME, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    return os.fdopen(descriptor, "rb")


def _target_path(name: str, prefixes: Sequence[str]) -> str | None:
    """The target-relative path of an archive member, or ``None`` when it lies outside the target."""
    normalized = name.replace("\\", "/")
    if normalized.endswith("/"):
        return None
    for prefix in prefixes:
        if normalized.casefold().startswith(prefix.casefold()):
            rel = normalized[len(prefix):]
            logical = PurePosixPath(rel)
            return logical.as_posix() if rel and not logical.is_absolute() and ".." not in logical.parts else None
    return None


def archived_files(database: Path, *, source_prefix: str | None = None) -> frozenset[str] | None:
    """Target-relative files in the database's source archive, or ``None`` when it is too large to list.

    The build can write the archive, so a link, another kind of file or a damaged archive holds nothing.
    """
    if database.is_symlink():
        return frozenset()
    try:
        with _archive_stream(database) as stream, zipfile.ZipFile(_BoundedReads(stream)) as archive:
            names = archive.namelist()
    except _TooLarge:
        return None
    except _UNREADABLE_ARCHIVE:
        return frozenset()
    prefixes = _archive_prefixes(source_prefix, database_source_location_prefix(database))
    return frozenset(path for name in names if (path := _target_path(name, prefixes)) is not None)


def archived_texts(database: Path, digests: Mapping[str, str], *, source_prefix: str | None = None) -> dict[str, str]:
    """The text of the files of ``digests`` whose archived bytes have the SHA-256 given there.

    Reads at most ``_TEXT_FILES`` files, ``_TEXT_FILE_BYTES`` each and ``_TEXT_BYTES`` together. Any
    other file, and every file of an archive that cannot be read, is left out.
    """
    if not digests or database.is_symlink():
        return {}
    wanted: dict[str, list[str]] = {}
    for path in sorted(digests):
        wanted.setdefault(path.casefold(), []).append(path)
    prefixes = _archive_prefixes(source_prefix, database_source_location_prefix(database))
    texts: dict[str, str] = {}
    files = room = 0
    try:
        with _archive_stream(database) as stream, zipfile.ZipFile(_BoundedReads(stream)) as archive:
            room = _TEXT_BYTES
            for member in archive.infolist():
                name = _target_path(member.filename, prefixes)
                same = wanted.get(name.casefold(), ()) if name is not None else ()
                path = name if name in digests else same[0] if len(same) == 1 else None
                if path is None or path in texts or member.file_size > min(_TEXT_FILE_BYTES, room):
                    continue
                if files == _TEXT_FILES:
                    break
                files += 1
                with archive.open(member) as content:
                    data = content.read(_TEXT_FILE_BYTES + 1)
                room -= len(data)
                if hashlib.sha256(data).hexdigest() == digests[path]:
                    texts[path] = data.decode("utf-8", errors="replace")
    except (_TooLarge, *_UNREADABLE_ARCHIVE):
        pass
    return texts


def archived_contents(database: Path, *, source_prefix: str | None = None) -> Iterator[tuple[str | None, bytes]]:
    """Every file in the database's source archive: its target-relative path, or ``None`` outside the target."""
    return ((path, data) for path, _, data in archived_members(database, source_prefix=source_prefix))


def archived_members(database: Path, *, source_prefix: str | None = None) -> Iterator[tuple[str | None, str, bytes]]:
    """Every file in the source archive with its path as in ``archived_contents`` and its name in the archive.

    Raises ``ValueError`` when the archive cannot be read as a whole within fixed limits.
    """
    if database.is_symlink():
        raise ValueError("the CodeQL database is a link")
    prefixes = _archive_prefixes(source_prefix, database_source_location_prefix(database))
    room = _CONTENT_BYTES
    try:
        with _archive_stream(database) as stream, zipfile.ZipFile(_BoundedReads(stream)) as archive:
            for member in archive.infolist():
                if member.is_dir():
                    continue
                with archive.open(member) as content:
                    data = content.read(min(_CONTENT_FILE_BYTES, room) + 1)
                room -= len(data)
                if len(data) > _CONTENT_FILE_BYTES or room < 0:
                    raise ValueError("the source archive of the CodeQL database is too large to read")
                yield _target_path(member.filename, prefixes), member.filename, data
    except (_TooLarge, *_UNREADABLE_ARCHIVE) as exc:
        raise ValueError("the source archive of the CodeQL database could not be read") from exc


def target_files_in_database(database: Path, files: Iterable[str], *, source_prefix: str | None,
                             recorded: Iterable[Mapping[str, Any]]) -> tuple[frozenset[str], str | None]:
    """Those of ``files`` the database archived, or none and why its list cannot be used.

    A published database has no digest, so its list counts only while it still holds exactly the
    number of files the accepted summary ``recorded`` for the scope.
    """
    counts = {(row.get("scope_files_in_database"), row.get("outside_target_files_in_database"))
              for row in recorded}
    if len(counts) != 1 or type((expected := next(iter(counts)))[0]) is not int:
        return frozenset(), "the accepted CodeQL summary does not say how many of its files the database holds"
    archived = archived_files(database, source_prefix=source_prefix)
    if archived is None:
        return frozenset(), "the source archive of its CodeQL database is too large to list"
    # Windows may archive another letter case; a name only one scope file has still identifies it.
    known = frozenset(files)
    by_folded: dict[str, list[str]] = {}
    for path in known:
        by_folded.setdefault(path.casefold(), []).append(path)
    named = {path if path in known or len(same := by_folded.get(path.casefold(), ())) != 1 else same[0]
             for path in archived}
    held, outside = known & named, named - known
    if len(held) != expected[0] or expected[1] not in {None, len(outside)}:
        return frozenset(), (f"its CodeQL database lists {len(held)} target files and {len(outside)} others, not the "
                             f"{expected[0]} and {expected[1]} the accepted summary recorded")
    return held, None


def database_record(scope: CodeQLScope, expected: ExpectedFiles, archived: frozenset[str] | None,
                    first_party: Callable[[str], bool]) -> dict[str, Any]:
    files = _scope_files(scope)
    record: dict[str, Any] = {
        "status": NOT_CHECKED, "basis": expected.basis, "expected_list_complete": expected.list_complete,
        "scope_files": len(files), "left_out_by_design": expected.left_out_by_design}
    if archived is None:
        return {**record, "reason": "its source archive is too large to list"}
    cf_buckets: dict[str, list[str]] = {}
    for fp in files:
        cf_buckets.setdefault(fp.casefold(), []).append(fp)
    unique_cf = {cf: paths[0] for cf, paths in cf_buckets.items() if len(paths) == 1}
    canonical_archived = frozenset(
        p if p in files else unique_cf.get(p.casefold(), p) for p in archived
    )
    record["scope_files_in_database"] = len(files & canonical_archived)
    if scope.mode == "imported":
        record["outside_target_files_in_database"] = len(canonical_archived - files)
    if expected.basis is None:
        if scope.mode == "imported" and files and not (files & canonical_archived):
            return {**record, "status": MISSING, "basis": SOURCE_FILES,
                    "expected": len(files), "missing": len(files),
                    "missing_paths": sorted(files)[:_RECORDED_PATHS],
                    "not_compiled": 0, "not_compiled_paths": []}
        return {**record, "reason": "no list names the source files it should hold"}
    missing = sorted(expected.paths - canonical_archived)
    not_compiled = [] if scope.mode in {"none", "imported"} else sorted(
        path for path in files - expected.paths - canonical_archived
        if PurePosixPath(path).suffix.lower() not in C_FAMILY_HEADER_SUFFIXES and first_party(path)
        and not _left_out_by_design(scope.language, path, files))
    return {**record,
            "status": COMPLETE if not missing else MISSING if len(missing) == len(expected.paths) else PARTIAL,
            "expected": len(expected.paths), "missing": len(missing), "missing_paths": missing[:_RECORDED_PATHS],
            "not_compiled": len(not_compiled), "not_compiled_paths": not_compiled[:_RECORDED_PATHS]}


def database_gaps(scope: CodeQLScope, record: Mapping[str, Any]) -> list[str]:
    where = f"{scope.root}/{scope.language}"
    if record["status"] == NOT_CHECKED:
        held = record.get("scope_files_in_database")
        counted = "" if held is None else (
            f"; {held} of the scope's {record['scope_files']} source files are in it")
        return [f"{where}: the CodeQL database was not checked for missing source files: {record['reason']}{counted}"]
    gaps = []
    if record["status"] == MISSING:
        gaps.append(f"{where}: the CodeQL database holds none of the {record['expected']} source files "
                    f"expected from the {record['basis']}")
    elif record["missing"]:
        gaps.append(f"{where}: the CodeQL database lacks {record['missing']} of the {record['expected']} source files "
                    f"expected from the {record['basis']}: {_named(record['missing_paths'], record['missing'])}")
    if record["not_compiled"]:
        gaps.append(f"{where}: {record['not_compiled']} first-party source files were not seen compiling in the "
                    "accepted build and are not in the CodeQL database, so there are no results for them: "
                    f"{_named(record['not_compiled_paths'], record['not_compiled'])}")
    return gaps


def extraction_record(scope: CodeQLScope, database: Path) -> dict[str, Any]:
    """The scope's files whose extraction ended early, from the C/C++ extractor's own logs.

    Files outside the scope are only counted: configure probes and system headers fail legitimately.
    A database without extractor logs, such as an imported one, is recorded as not checked.
    """
    prefix = scope.external_source_prefix or ""
    source_root = (prefix if prefix and not prefix.lower().startswith("file:")
                   else database_source_location_prefix(database))
    if not source_root:
        return {"status": NOT_CHECKED, "reason": "the database does not name its source folder"}
    report = extractor_logs.scan_extractor_logs(database, source_root)
    if not report["logs_read"]:
        return {"status": NOT_CHECKED, "reason": "; ".join(report["not_checked_reasons"])}
    windows = not source_root.startswith("/")
    by_name = {path.casefold() if windows else path: path for path in _scope_files(scope)}
    names = (name.removeprefix(_BUILD_WORKSPACE) for name in report["affected_files"])
    stopped = sorted({by_name[key] for name in names
                      if (key := name.casefold() if windows else name) in by_name})
    return {"status": PARTIAL if stopped or not report["fully_checked"] else COMPLETE,
            "logs_read": report["logs_read"], "logs_with_failures": report["logs_with_failures"],
            "stopped_early": len(stopped), "stopped_early_paths": stopped[:_RECORDED_PATHS],
            "stopped_early_outside_scope": report["affected_file_count"] - len(stopped),
            "failures_without_source_file": report["failures_without_source_file"],
            "not_checked_reasons": report["not_checked_reasons"]}


def extraction_gaps(scope: CodeQLScope, record: Mapping[str, Any]) -> list[str]:
    where = f"{scope.root}/{scope.language}"
    gaps = []
    if count := record.get("stopped_early"):
        gaps.append(f"{where}: codeql_extraction_incomplete: the CodeQL extractor stopped partway through {count} "
                    "source files, so part of their code is missing from the database: "
                    f"{_named(record['stopped_early_paths'], count)}")
    if reasons := record["status"] != NOT_CHECKED and record["not_checked_reasons"]:
        gaps.append(f"{where}: codeql_extraction_not_fully_checked: more files may be affected than the CodeQL "
                    f"extractor logs show: {'; '.join(reasons)}")
    return gaps


def results_record(scope: CodeQLScope, archived: frozenset[str] | None,
                   sarif: Mapping[str, Any], *,
                   source_prefixes: Sequence[str] = ()) -> dict[str, Any]:
    """Compare the source archive with the files the query results list as extracted."""
    listed = _listed_files(sarif, scope.root, source_prefixes=source_prefixes)
    held = _scope_files(scope) & (archived or frozenset())
    if listed is None or not held:
        return {"status": NOT_CHECKED, "reason": (
            "this query profile does not list extracted files" if listed is None else
            "the database's source archive is too large to list" if archived is None else
            "the database's source archive holds none of the scope's files")}
    missing = sorted(held - listed)
    return {"status": COMPLETE if not missing else MISSING if len(missing) == len(held) else PARTIAL,
            "expected": len(held), "missing": len(missing), "missing_paths": missing[:_RECORDED_PATHS]}


def results_gaps(scope: CodeQLScope, record: Mapping[str, Any]) -> list[str]:
    if not record.get("missing"):
        return []
    return [f"{scope.root}/{scope.language}: the CodeQL results cover {record['expected'] - record['missing']} of the "
            f"{record['expected']} source files in the database's archive, without "
            f"{_named(record['missing_paths'], record['missing'])}"]


class _TooLarge(Exception):
    pass


class _BoundedReads:
    """Bounds the memory that reading an archive's index can take."""

    def __init__(self, stream: BinaryIO) -> None:
        self._stream = stream
        self.seek, self.tell = stream.seek, stream.tell

    def seekable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if size > _ARCHIVE_INDEX_BYTES:
            raise _TooLarge
        return self._stream.read(size if size >= 0 else _ARCHIVE_INDEX_BYTES)


def _scope_files(scope: CodeQLScope) -> frozenset[str]:
    return frozenset(str(item["path"]) for item in scope.files)


def _named(paths: Sequence[str], count: int) -> str:
    named = ", ".join(paths[:_NAMED_PATHS])
    return named if count <= _NAMED_PATHS else f"{named} and {count - _NAMED_PATHS} more"


def _mappings(value: Any, *keys: str) -> Iterator[Mapping[str, Any]]:
    """The mappings in the list at ``value[keys...]``; anything else there holds none."""
    for key in keys:
        value = value.get(key) if isinstance(value, Mapping) else None
    return (item for item in value if isinstance(item, Mapping)) if isinstance(value, list) else iter(())


def _compile_commands(scope: CodeQLScope, receipt: Mapping[str, Any],
                      read_document: Callable[[Mapping[str, Any]], Mapping[str, Any]]) -> Iterator[str]:
    identity = receipt.get("native_compile_database")
    if scope.language != "cpp" or not isinstance(identity, Mapping):
        return
    for entry in _mappings(read_document(identity), "entries"):
        file = str(entry.get("file", ""))
        if file.startswith(_BUILD_WORKSPACE) and _PREPROCESS_ONLY.isdisjoint(map(str, entry.get("arguments", ()))):
            yield file[len(_BUILD_WORKSPACE):]


def _compiler_inputs(receipt: Mapping[str, Any]) -> Iterator[str]:
    """Inputs of the compilers that the replayed commands ran, observed or declared by the build tool."""
    replayed = {str(command.get("command_id")) for command, _role in replay_commands(receipt) or ()}
    declared = (row for row in _mappings(receipt, "declared_compilations") if row.get("did_work") is True)
    for rows in (_mappings(receipt, "tool_invocations"), declared):
        for row in rows:
            if str(row.get("parent_command_id")) in replayed:
                yield from (str(item.get("workspace_path")) for item in _mappings(row, "inputs"))


def _left_out_by_design(language: str, path: str, files: Iterable[str]) -> bool:
    """Source files that CodeQL's extractors skip by default, so their absence says nothing about a build."""
    logical = PurePosixPath(path)
    folders, name = logical.parts[:-1], logical.name.lower()
    if language == "javascript":
        return name.endswith((".min.js", "-min.js")) or not {"node_modules", "bower_components"}.isdisjoint(folders)
    if language == "python":
        return logical.suffix.lower() == ".pyi" or "site-packages" in folders or any(
            folders[index:index + 2] == ("build", "lib")
            and PurePosixPath(*folders[:index], "setup.py").as_posix() in files for index in range(len(folders)))
    if language == "go":
        return "vendor" in folders
    return language == "java" and name == "package-info.java"


def _strip_listed_uri_prefixes(uri: str, source_prefixes: Sequence[str]) -> str | None:
    if uri.lower().startswith("file://"):
        try:
            decoded = unquote(urlparse(uri).path).replace("\\", "/")
        except ValueError:
            return None
    else:
        decoded = unquote(uri).replace("\\", "/")
    if ".." in PurePosixPath(decoded).parts:
        return None
    if not PurePosixPath(decoded).is_absolute() and not _WINDOWS_DRIVE_RE.match(decoded):
        return decoded
    candidates: list[str] = [
        "/scratch/workspace/", "/workspace/", "/C:/scratch/workspace/", "C:/scratch/workspace/"]
    for raw in source_prefixes:
        if not raw:
            continue
        clean = raw.strip()
        if clean.lower().startswith("file://"):
            try:
                clean = unquote(urlparse(clean).path)
            except ValueError:
                continue
        clean = clean.replace("\\", "/").rstrip("/")
        if re.match(r"^/?[A-Za-z]:(?:/|$)", clean):
            body = clean.lstrip("/")
            drive, rest = body[0], body[2:].strip("/")
            suffix = f"/{rest}/" if rest else "/"
            for letter in (drive, drive.upper(), drive.lower()):
                candidates.extend((f"/{letter}:{suffix}", f"{letter}:{suffix}"))
        elif clean.startswith("/") and clean.strip("/"):
            candidates.append(f"/{clean.strip('/')}/")
    for prefix in candidates:
        if decoded.startswith(prefix):
            rel = decoded[len(prefix):]
            if rel and not PurePosixPath(rel).is_absolute():
                return rel
    return None


def _listed_files(sarif: Mapping[str, Any], root: str, *,
                  source_prefixes: Sequence[str] = ()) -> frozenset[str] | None:
    """Files the results list as extracted, or ``None`` when no query of the profile lists them."""
    listed: set[str] = set()
    ran = False
    for run in _mappings(sarif, "runs"):
        ran = ran or any(str(rule.get("id", "")).endswith(_EXTRACTED_FILES_QUERY)
                         for rule in _mappings(run, "tool", "driver", "notifications"))
        run_prefixes = list(source_prefixes)
        bases = run.get("originalUriBaseIds")
        if isinstance(bases, Mapping):
            for key in ("%SRCROOT%", "SRCROOT"):
                base_entry = bases.get(key)
                if isinstance(base_entry, Mapping) and isinstance(base_entry.get("uri"), str):
                    run_prefixes.append(base_entry["uri"])
        for invocation in _mappings(run, "invocations"):
            for notification in _mappings(invocation, "toolExecutionNotifications"):
                descriptor = notification.get("descriptor")
                if not isinstance(descriptor, Mapping) or not str(
                        descriptor.get("id", "")).endswith(_EXTRACTED_FILES_QUERY):
                    continue
                for location in _mappings(notification, "locations"):
                    physical = location.get("physicalLocation")
                    artifact = physical.get("artifactLocation") if isinstance(physical, Mapping) else None
                    uri = artifact.get("uri") if isinstance(artifact, Mapping) else None
                    if isinstance(uri, str):
                        rel = _strip_listed_uri_prefixes(uri, run_prefixes)
                        if rel is not None:
                            listed.add(PurePosixPath(root, rel).as_posix())
    return frozenset(listed) if ran else None
