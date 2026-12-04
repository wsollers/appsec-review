"""Captured C/C++ compiles of a non-native unit's ``native_components``.

node-gyp, phpize/make, setuptools and clang --target=wasm32 compile C/C++ inside the unit's own
family build. The single execution capture of that build is the authority for those compiles:
each successful, image-owned compiler exec becomes one compile-database entry carrying its
kernel-observed argv and working directory, tagged with the unit's real family. The native
analysis jobs consume this database exactly like a CMake ``compile_commands.json``.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
import hashlib
from pathlib import Path, PurePosixPath
import posixpath
import re
from typing import Any

from appsec_review.container_runtime import VerifiedCapture
from appsec_review.container_runtime.capture_files import process_directories
from appsec_review.jobs.build_bookkeeping import BookkeepingExclusions, BookkeepingReason, bookkeeping_reason
from appsec_review.storage import atomic_json, canonical_json, file_sha256

from . import native
from .capture import image_owned


SCHEMA = "appsec-review/native-component-compile-database/2"
_SOURCE_SUFFIXES = frozenset({".c", ".cc", ".cpp", ".cxx", ".c++"})
_ENTRY_LIMIT = 4096
_EXECUTOR_SCRATCH_DIR = re.compile(r"^\.appsec-review-build-scratch\.[A-Za-z0-9]+$")


def _source_argument(argv: Sequence[str]) -> str | None:
    values = [str(value) for value in argv[1:]]
    skip = {"-o", "-MF", "-MT", "-MQ", "-include", "-imacros", "-x"}
    for index, value in enumerate(values):
        if index and values[index - 1] in skip:
            continue
        if not value.startswith("-") and PurePosixPath(value).suffix.lower() in _SOURCE_SUFFIXES:
            return value
    return None


def _output_argument(argv: Sequence[str]) -> str | None:
    values = [str(value) for value in argv]
    for index, value in enumerate(values[:-1]):
        if value == "-o":
            return values[index + 1]
    return None


def _bookkeeping_compile(directory: str, file: str, output: str | None) -> BookkeepingReason | None:
    """CMake/Meson/Autotools configure-time probe compiles are not code."""
    def relative(value: str) -> str:
        return value[len("/workspace/"):] if value.startswith("/workspace/") else value.lstrip("/")

    produced = (posixpath.normpath(output if output.startswith("/") else posixpath.join(directory, output))
                if output else posixpath.join(directory, "output"))
    for candidate in (file, produced):
        reason = bookkeeping_reason(relative(candidate))
        if reason is not None:
            return reason
    # Build drivers run with TMPDIR=/workspace/.appsec-review-build-scratch.<rand> (removed by
    # BuildContainerExecutor right after the command finishes); Meson compiler-detection probes
    # that compile temporary sources strictly inside that scratch tree are configure probes.
    file_parts = PurePosixPath(relative(file)).parts
    out_parts = PurePosixPath(relative(produced)).parts
    if (any(_EXECUTOR_SCRATCH_DIR.fullmatch(part) for part in file_parts[:-1])
            and any(_EXECUTOR_SCRATCH_DIR.fullmatch(part) for part in out_parts[:-1])):
        return BookkeepingReason.MESON_CONFIGURE_PROBE
    return None


def compile_entries(captures: Sequence[tuple[int, VerifiedCapture]], *, initial_directory: str,
                    exclusions: BookkeepingExclusions | None = None,
                    ) -> tuple[list[dict[str, Any]], list[str]]:
    """Return compile-database rows for every captured C/C++ translation unit.

    CMake probe compiles are left out and counted in ``exclusions`` by typed reason.
    """
    exclusions = exclusions if exclusions is not None else BookkeepingExclusions()
    entries: list[dict[str, Any]] = []
    gaps: list[str] = []
    seen: set[str] = set()
    for ordinal, capture in captures:
        events = list(capture.events())
        directories = process_directories(events, initial_directory)
        for event in events:
            if not isinstance(event, Mapping) or event.get("kind") != "process_exec":
                continue
            argv, executable = event.get("argv"), event.get("executable")
            if (not isinstance(argv, list) or not argv or not isinstance(executable, str) or
                    event.get("result") != 0 or not image_owned(executable)):
                continue
            argv = [str(value) for value in argv]
            if native.tool_kind(PurePosixPath(executable).name, argv) not in {"compiler", "linker-driver"}:
                continue
            if "-cc1" in argv or "-cc1as" in argv:
                continue  # clang's internal frontend re-exec, not a user-visible compile.
            if event.get("argv_truncated"):
                gaps.append(f"native component compile in command {ordinal} had truncated argv")
                continue
            source = _source_argument(argv)
            if source is None:
                continue  # A link-only driver invocation compiles no translation unit.
            directory = directories.get((int(event.get("pid", 0)), int(event.get("ordinal", 0))),
                                        initial_directory)
            file = posixpath.normpath(source if source.startswith("/") else posixpath.join(directory, source))
            reason = _bookkeeping_compile(directory, file, _output_argument(argv))
            if reason is not None:
                exclusions.record(reason, file)
                continue
            entry = {"directory": directory, "arguments": argv, "file": file,
                     "output": _output_argument(argv), "capture_command": ordinal,
                     "capture_record_sha256": str(capture.identity.get("sha256", "")),
                     "executable": executable}
            key = hashlib.sha256(canonical_json([directory, argv])).hexdigest()
            if key in seen:
                continue
            seen.add(key)
            entries.append(entry)
            if len(entries) >= _ENTRY_LIMIT:
                gaps.append("native component compile database truncated at its entry bound")
                return entries, gaps
    return entries, gaps


def invocation_rows(captures: Sequence[tuple[int, VerifiedCapture]], *, family: str,
                    source_dir: str) -> list[dict[str, Any]]:
    """Protected tool-invocation rows for the captured native compiles of a family build."""
    entries, _gaps = compile_entries(
        captures, initial_directory=posixpath.normpath(f"/workspace/{source_dir}"))
    return [{"ordinal": index, "tool": PurePosixPath(str(entry["executable"])).name,
             "tool_kind": "compiler-driver", "directory": entry["directory"],
             "argv": list(entry["arguments"]), "inputs": [], "outputs": [],
             "native_component": True, "family": family,
             "origin": f"execution-capture:command-{int(entry['capture_command']):03d}",
             "mapping": "syscall-process-exec", "mapping_confidence": 1.0}
            for index, entry in enumerate(entries, 1)]


def publish(root: Path, run_root: Path, *, dispatch: Mapping[str, Any], workspace: Path,
            captures: Sequence[tuple[int, VerifiedCapture]]) -> tuple[dict[str, Any] | None, list[str]]:
    """Write the unit's run-owned native compile database and return its identity and gaps."""
    components = [dict(item) for item in dispatch.get("native_components", ())
                  if isinstance(item, Mapping)]
    if not components and dispatch.get("family") != "native":
        return None, []
    source_dir = str(dispatch.get("recipe", {}).get("source_dir", dispatch.get("root", ".")))
    initial = posixpath.normpath(f"/workspace/{source_dir}")
    exclusions = BookkeepingExclusions()
    entries, gaps = compile_entries(captures, initial_directory=initial, exclusions=exclusions)
    declared_database = None
    if dispatch.get("family") == "native" and dispatch.get("build_system") in {"cmake", "meson"}:
        from appsec_review.jobs.job_language_build.job import _compile_rows
        declared, declaration_gaps = _compile_rows(
            workspace, source_dir, str(dispatch["recipe"]["build_dir"]))
        gaps.extend(declaration_gaps)
        path = workspace / str(dispatch["recipe"]["build_dir"]) / "compile_commands.json"
        if not (path.is_file() and not path.is_symlink()):
            alt = workspace / source_dir / "compile_commands.json"
            if alt.is_file() and not alt.is_symlink():
                path = alt
        if path.is_file() and not path.is_symlink():
            declared_database = {"path": path.relative_to(run_root).as_posix(), "sha256": file_sha256(path)}
        captured_by_key: dict[tuple[tuple[str, tuple[str, ...]], str], dict[str, Any]] = {}
        if declared:
            for entry in entries:
                captured_by_key.setdefault(
                    (_command_key(entry["directory"], entry["arguments"]), entry["file"]),
                    entry,
                )
        correlated = []
        for row in declared:
            source = posixpath.normpath(row["input"] if row["input"].startswith("/") else
                                       posixpath.join(row["directory"], row["input"]))
            match = captured_by_key.get((_command_key(row["directory"], row["argv"]), source))
            if match is None:
                gaps.append(f"compile database declaration lacks captured invocation: {row['input']}")
                continue
            correlated.append({**match, "arguments": [match["executable"], *row["argv"][1:]]})
        declared_sources = {entry["file"] for entry in correlated}
        for entry in entries:
            if entry["file"] not in declared_sources:
                gaps.append(f"captured compile lacks a compile database declaration: {entry['file']}")
        entries = correlated
    workspace_root = workspace.resolve()
    compiled = set()
    for entry in entries:
        file = str(entry["file"])
        if file.startswith("/workspace/"):
            compiled.add(file[len("/workspace/"):])
    missing = sorted(str(item["path"]) for item in components
                     if PurePosixPath(str(item["path"])).suffix.lower() in _SOURCE_SUFFIXES and
                     str(item["path"]) not in compiled)
    if not captures:
        gaps.append("native component compiles were not captured; no execution capture exists")
    elif missing:
        gaps.append("native component sources were not observed in a captured compile: " +
                    ", ".join(missing[:20]))
    for entry in entries:
        relative = str(entry["file"])[len("/workspace/"):] if str(entry["file"]).startswith("/workspace/") else None
        path = workspace_root / relative if relative else None
        if path is not None and path.is_file() and not path.is_symlink():
            entry["source_sha256"] = file_sha256(path)
    path = root / "native-compile-commands.json"
    document = {"schema": SCHEMA, "build_unit_id": dispatch["build_unit_id"],
                "family": dispatch["family"], "root": dispatch["root"],
                "native_components": components, "entries": entries,
                "declared_compile_database": declared_database,
                "excluded_bookkeeping": exclusions.document()}
    atomic_json(path, document)
    return ({"path": path.relative_to(run_root).as_posix(), "sha256": file_sha256(path),
             "entry_count": len(entries), "family": dispatch["family"],
             "declared_compile_database": declared_database,
             "native_components": components}, gaps)


_IGNORED_DEP_SWITCHES = frozenset({"-MD", "-MMD", "-MP"})
_OPERAND_DEP_SWITCHES = frozenset({"-MF", "-MT", "-MQ"})


def _command_key(directory: str, argv: Sequence[str]) -> tuple[str, tuple[str, ...]]:
    """Compare CMake declarations with exec argv without Ninja's dependency-file switches."""
    values, index = [], 1
    while index < len(argv):
        value = argv[index]
        if value in _OPERAND_DEP_SWITCHES:
            index += 2
            continue
        if value not in _IGNORED_DEP_SWITCHES:
            if not value.startswith("-") and ("/" in value or PurePosixPath(value).suffix):
                value = posixpath.normpath(value if value.startswith("/") else posixpath.join(directory, value))
            values.append(value)
        index += 1
    return posixpath.normpath(directory), tuple(values)


def compile_commands(document: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Project a published database to the compile_commands.json rows native jobs read."""
    if document.get("schema") != SCHEMA or not isinstance(document.get("entries"), list):
        raise ValueError("native component compile database is invalid")
    return [{"directory": str(item["directory"]), "arguments": list(item["arguments"]),
             "file": str(item["file"]), **({"output": item["output"]} if item.get("output") else {})}
            for item in document["entries"]]
