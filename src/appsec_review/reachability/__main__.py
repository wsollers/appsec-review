"""Command line. ``export`` turns CodeQL result tables into an export, ``load`` turns an export into a store and
``publish`` makes a database's stores available to the runs that use it. The job ``job_program_reachability`` does all three;
``import`` takes over the store that it built elsewhere. ``binary-evidence`` writes what a linked binary says about a store's calls. ``summary``, ``query`` and ``pairs`` only read stores."""
from __future__ import annotations

import argparse
from collections.abc import Iterator
import json
from pathlib import Path
import sys
import tomllib
from typing import TYPE_CHECKING, Any

from appsec_review.storage import run_folder

from .binary_index import convert
from .export import load_export
from .published import database_lock, publish_stores
from .query import query, query_pairs
from .store import Program
from .sweep import sweep
from .tables import build_export
from .totals import unknown_by_reason
from .unknowns import unknowns

if TYPE_CHECKING:
    from appsec_review.config.declared_entry_points import DeclaredEntryPoint


def _lines(path: Path) -> Iterator[dict[str, Any]]:
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            if line.strip():
                yield json.loads(line)


def _declared(path: Path) -> tuple[DeclaredEntryPoint, ...]:
    """The entries of a TOML file with the table [declared_entry_points], such as the host's private list."""
    from appsec_review.config.declared_entry_points import TABLE, parse_declared_entry_points   # the rest works without it

    try:
        table = tomllib.loads(path.read_text(encoding="utf-8"))[TABLE]
    except KeyError as exc:
        raise ValueError(f"{path} has no table [{TABLE}]") from exc
    return tuple(parse_declared_entry_points(table).entries)


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m appsec_review.reachability", description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for name, text in (("summary", "counts of the stores and of the pass"), ("query", "answer a file of items"),
                       ("pairs", "answer a file of function pairs")):
        command = commands.add_parser(name, help=text)
        command.add_argument("--store", type=Path, action="append", required=True, help="one per build")
        if name != "pairs":
            command.add_argument("--cache", type=Path, help="folder that keeps finished passes")
        if name != "summary":
            command.add_argument("--items", type=Path, required=True, help="JSON lines")
            command.add_argument("--output", type=Path, required=True, help="JSON lines")
    command = commands.add_parser("export", help="write the export of a CodeQL database's result tables")
    command.add_argument("--results", type=Path, required=True, help="folder with QUERY.RESULTSET.csv and QUERY.json")
    command.add_argument("--source-root", type=Path, required=True, help="the reviewed source")
    command.add_argument("--source-files", type=Path, help="text file with one reviewed file per line; default: all files")
    command.add_argument("--compile-list", type=Path, action="append", default=[],
                         help="what the build compiles: compile_commands.json or a text file with one path per line; may be repeated")
    command.add_argument("--source-archive", type=Path, help="src.zip of the database: the text of files with compile errors "
                         "that aren't in the reviewed source")
    command.add_argument("--database-sha256", required=True,
                         help="identity of the database: database_identity in the CodeQL job's summary.json")
    command.add_argument("--windows-paths", action="store_true", help="upper and lower case mean the same file")
    command.add_argument("--output", type=Path, required=True, help="new folder")
    command = commands.add_parser("load", help="write the store of an export")
    command.add_argument("--export", type=Path, required=True)
    command.add_argument("--build", required=True, help="name of the build")
    command.add_argument("--declared", type=Path, help="TOML file whose [declared_entry_points] name functions that get outside data")
    command.add_argument("--evidence", type=Path, action="append", default=[], metavar="FILE",
                         help="JSON lines with facts from one linked binary of the build; may be repeated")
    command.add_argument("--binary-of-build", action="append", default=[], metavar="SHA256",
                         help="one binary of the build; repeat it for each. Without the whole list evidence only adds possible calls")
    command.add_argument("--windows-paths", action="store_true", help="upper and lower case mean the same file")
    command.add_argument("--output", type=Path, required=True, help="new file")
    command = commands.add_parser("publish", help="make all stores of one database available to the runs that use it")
    command.add_argument("--store", type=Path, action="append", required=True, help="one per build")
    command.add_argument("--database-identity", required=True, help="database_identity in the CodeQL job's summary.json")
    command.add_argument("--metadata-root", type=Path, required=True, help="the metadata folder beside the runs")
    command = commands.add_parser("import", help="take over the published store of another host or metadata folder, if a run "
                                  "would build the same one")
    command.add_argument("--from", dest="source", type=Path, required=True, help="its folder program-stores/DATABASE-IDENTITY")
    command.add_argument("--run", type=run_folder, required=True, help="folder of a run whose CodeQL job has finished")
    command.add_argument("--metadata-root", type=Path, required=True, help="the metadata folder beside the runs")
    command = commands.add_parser("binary-evidence", help="write what a peelf-index export of a linked binary says about calls")
    command.add_argument("--index", type=Path, required=True, help="folder of a peelf-index export in mode audit")
    command.add_argument("--store", type=Path, required=True, help="store of the build that the binary belongs to")
    command.add_argument("--export", type=Path, help="export that the store was made from, for linkage names and columns")
    command.add_argument("--windows-paths", action="store_true", help="upper and lower case mean the same file")
    command.add_argument("--output", type=Path, required=True, help="new file, JSON lines")
    options = parser.parse_args(arguments)

    def progress(phase: str, done: int) -> None:
        print(f"{phase} {done}", file=sys.stderr)

    metrics: Any
    try:
        if options.command == "summary":
            metrics = []
            for path in options.store:
                with Program(path) as program:
                    found = sweep(program, options.cache, progress)
                    metrics.append({**program.meta, **found.metrics, "functions_by_reason": unknown_by_reason(program, found),
                                    "unknown": unknowns(program, found).summary()})
        elif options.command == "export":
            text = options.source_files.read_bytes().decode() if options.source_files else ""
            files = [path for line in text.split("\n") if (path := line.removesuffix("\r"))]
            metrics = build_export(options.results, options.output, database_sha256=options.database_sha256,
                                   source_root=options.source_root, source_files=files or None, compile_lists=options.compile_list,
                                   source_archive=options.source_archive, windows_paths=options.windows_paths, progress=progress)
        elif options.command == "load":
            metrics = load_export(options.export, options.output, build=options.build,
                                  declared=_declared(options.declared) if options.declared else (),
                                  evidence=options.evidence, binaries=options.binary_of_build,
                                  windows_paths=options.windows_paths, progress=progress)
        elif options.command == "publish":
            with database_lock(options.metadata_root, options.database_identity):
                metrics = publish_stores(options.store, database_identity=options.database_identity, metadata_root=options.metadata_root)
        elif options.command == "import":
            from appsec_review.jobs.job_program_reachability.importing import import_stores     # the rest works without it

            metrics = import_stores(options.source, run_root=options.run, metadata_root=options.metadata_root,
                                    repository_root=Path(__file__).resolve().parents[3])
        elif options.command == "binary-evidence":
            metrics = convert(options.index, options.store, options.output, export=options.export, windows_paths=options.windows_paths)
        elif options.command == "query":
            metrics = query(options.store, _lines(options.items), options.output, cache=options.cache, progress=progress)
        else:
            metrics = query_pairs(options.store, _lines(options.items), options.output, progress=progress)
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(metrics, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
