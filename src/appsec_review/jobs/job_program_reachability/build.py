"""Turns the results of the pack into a store. Runs as a process of its own, because it needs gigabytes for a large program."""

from __future__ import annotations

import json
import ntpath
import shutil
import sqlite3
import sys
from collections.abc import Callable, Iterable, Mapping
from pathlib import Path, PurePosixPath
from typing import Any

from appsec_review.config.declared_entry_points import DeclaredEntryPoint
from appsec_review.debug_symbols.pdb_sources import source_names
from appsec_review.debug_symbols.readers import pairing_identity
from appsec_review.machine_faults import MachineFault, shows_machine_fault
from appsec_review.reachability.export import load_export
from appsec_review.reachability.outside import HEADERS
from appsec_review.reachability.tables import build_export
from appsec_review.storage import file_sha256

FAULT = 4       # exit code: the machine is to blame, not the content
OTHER_BUILD = "the database has no file of the compile list"
# The build's own PDBs, which can be larger than those that the debug-symbol job extracts. They are mapped, not read.
_PDB_LIMITS = {"max_input_bytes": 1 << 40}
_NOT_COMPILED = ("source_file_not_compiled", "neither the build's compile list nor the database has this file")


def _below(prefix: str, names: Iterable[str]) -> set[str]:
    """The files below the build's source folder, relative to it and in lower case."""
    root = ntpath.normpath(prefix).lower().rstrip("\\") + "\\"
    found = (ntpath.normpath(name).lower() for name in names)
    return {name[len(root):].replace("\\", "/") for name in found if name.startswith(root)}


def _debug_symbols(rows: list[Mapping[str, str]]) -> tuple[set[str], str]:
    """The source files that the build's PDBs name, and why the PDBs can't tell all of them. A linker can write a second PDB of the
    same link without private symbols, which names no source files. It hides nothing if the full one was read."""
    names: set[str] = set()
    read: set[tuple[bytes, int] | None] = set()
    unread: list[tuple[Path, ValueError]] = []
    problem = "" if rows else "the run has no PDB of this build"
    for row in rows:
        path = Path(row["path"])
        try:
            if file_sha256(path) != row["sha256"]:
                raise ValueError("it isn't the file that the build made")
            try:
                names |= source_names(path)
                read.add(pairing_identity(path, _PDB_LIMITS, debug=True))
            except ValueError as exc:
                unread.append((path, exc))
        except (OSError, ValueError) as exc:
            problem = f"the PDB {path.name} can't be read: {exc}"
    for path, error in unread:
        link = pairing_identity(path, _PDB_LIMITS, debug=True)
        if link is None or link not in read:
            problem = f"the PDB {path.name} can't be read: {error}"
    return names, problem


def _some(files: list[str]) -> str:
    return f"{', '.join(files[:5])}{', ...' if len(files) > 5 else ''}"


class _BuildCheck:
    """Whether the logs of an imported database name every file of the build. They lack a file that the build took from an
    earlier one, or that a compiler built which CodeQL doesn't follow. Such a file must not count as left out of the build."""

    def __init__(self, request: Mapping[str, Any], compiled: list[str]) -> None:
        check, self.identity = request["build_check"], request["database_identity"]
        names, self.problem = _debug_symbols(check["debug_symbols"])
        self.named, listed = _below(check["source_prefix"], names), _below(check["source_prefix"], compiled)
        self.compiled, self.declared = len(compiled), check["declared"]
        if not self.problem and 2 * len(listed & self.named) < max(1, len(listed)):
            self.problem = f"the PDBs name only {len(listed & self.named)} of these files"

    @property
    def basis(self) -> str:
        return "debug symbols" if not self.problem else "operator" if self.declared else "not shown"

    def left_out(self, export: Path) -> list[str]:
        """The files that the PDBs name and that would count as not built."""
        with (export / "gaps.jsonl").open(encoding="utf-8") as stream:
            rows = map(json.loads, stream)
            return sorted({row[1] for row in rows if (row[0], row[2]) == _NOT_COMPILED and row[1].lower() in self.named})

    def used(self, headers: list[str]) -> str:
        return (f"the list of the build's {self.compiled} compiled files comes from the extractor's logs in the imported database. "
                + (f"The build's debug symbols name no other {'source file' if headers else 'file of the source'}" if not self.problem else
                   f"That it is complete was only declared (clean_full_builds): {self.problem}")
                + (f". The debug symbols name headers that the database doesn't have ({len(headers)}), so no header counts as not built: "
                   f"{_some(headers)}" if headers else ""))

    def unused(self) -> str:
        return (f"the extractor's list of {self.compiled} compiled files isn't used, because nothing shows that it has all files of the "
                f"build: {self.problem}. If the database is from a clean full build, add \"{self.identity}\" to clean_full_builds "
                "under [jobs.job_program_reachability.settings] in the host's data/local-exclusions.toml")

    def contradicted(self, files: list[str]) -> str:
        return (f"the extractor's list of {self.compiled} compiled files isn't used: the build's debug symbols name {len(files)} more "
                "source files, so the build took them from an earlier one or another compiler built them: "
                f"{_some(files)}"
                + (". clean_full_builds says that it was a clean full build" if self.declared else ""))


def build(request: dict[str, Any]) -> dict[str, Any]:
    folder = Path(request["folder"])
    source_files = json.loads(Path(request["source_files"]).read_text(encoding="utf-8"))
    archive = request["source_archive"]
    gaps: list[str] = []

    def export(lists: tuple[Path, ...], *, headers_known: bool = True) -> dict[str, Any]:
        return build_export(request["results"], folder / "export", database_sha256=request["database_identity"],
                            source_root=request["source_root"], source_files=source_files, compile_lists=lists,
                            source_archive=archive, windows_paths=request["windows_paths"],
                            accepted_empty=request["accepted_empty"], headers_known=headers_known)

    compile_list, check = request["compile_list"], None
    if compile_list and request["build_check"]:
        check = _BuildCheck(request, json.loads(Path(compile_list).read_text(encoding="utf-8")))
        if check.basis == "not shown":
            gaps.append(check.unused())
            compile_list = None
    try:
        manifest = export((Path(compile_list),) if compile_list else ())
    except ValueError as exc:
        if not compile_list or OTHER_BUILD not in str(exc):
            raise
        gaps.append(f"the build's list of compiled files isn't used: {exc}")
        manifest, compile_list = export(()), None
    if check and compile_list:
        files = check.left_out(folder / "export")
        if files:
            shutil.rmtree(folder / "export")
        # CodeQL loses a header if it fails in every file that includes it. That says nothing about the source files.
        if all(PurePosixPath(path).suffix.lower() in HEADERS for path in files):
            gaps.append(check.used(files))
            if files:
                manifest = export((Path(compile_list),), headers_known=False)
        else:
            gaps.append(check.contradicted(files))
            manifest, compile_list = export(()), None
    loaded = load_export(folder / "export", folder / "program.sqlite", build=request["build"],
                         windows_paths=request["windows_paths"], declared=[DeclaredEntryPoint(**row) for row in request["declared"]],
                         evidence=[Path(path) for path in request["evidence"]], binaries=request["binaries"])
    return {"complete": manifest["complete"], "missing": sorted(manifest["unusable"]),
            "accepted_empty": manifest["accepted_empty"], "rows": manifest["rows"],
            "whole_build": (check.basis if compile_list else "not shown") if check else None,
            "warnings": [*manifest["warnings"], *loaded["warnings"], *gaps],
            "store_warnings": loaded["warnings"], "declared_problems": loaded["declared_problems"]}


def main(work: Callable[[dict[str, Any]], dict[str, Any]] = build, result_name: str = "result.json") -> int:
    path = Path(sys.argv[1])
    request = json.loads(path.read_text(encoding="utf-8"))
    try:
        import resource
    except ImportError:
        pass
    else:
        limit = request["memory_mb"] * 1024 * 1024
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))
    try:
        result = work(request)
    except MemoryError:
        print(f"error: it needs more than its {request['memory_mb']} MB (build_memory_mb)", file=sys.stderr)
        return 1
    except (ValueError, OSError, sqlite3.Error, MachineFault) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return FAULT if shows_machine_fault(exc) else 1
    path.with_name(result_name).write_text(json.dumps(result), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
