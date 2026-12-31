"""Command line: ``python -m appsec_review.library_reachability --run <dir> --output-dir <dir>``.

Runs the library analysis over a finished run without writing to it. Exit status: 0 success, 2 usage or input error.
"""
from __future__ import annotations

import argparse
from collections.abc import Sequence
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import tomllib

from appsec_review.storage import run_folder

from .harvest import snapshots
from .inputs import add_shipped, read_run, sealed
from .pipeline import MIB, Options, run
from .report import render
from .score import checked_environment

ROOT = Path(__file__).resolve().parents[3]


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m appsec_review.library_reachability", description=__doc__.split("\n\n")[1])
    parser.add_argument("--run", required=True, type=run_folder, help="directory of a finished run; it is only read")
    parser.add_argument("--output-dir", required=True, type=Path, help="new or empty directory outside the run")
    parser.add_argument("--feeds-root", type=Path, default=ROOT / "data/feeds", help="synced vulnerability feeds (default: data/feeds)")
    parser.add_argument("--cache-dir", type=Path, default=ROOT / "data/caches/library-reachability", help="reusable intermediate files")
    parser.add_argument("--shipped", type=Path, help="folder with the files that ship, and their PDB files if there are any")
    parser.add_argument("--signatures", type=Path, help="JSON file with more libraries (format of signatures.json)")
    parser.add_argument("--releases", type=Path, default=ROOT / "data/library-releases", help="official sources as <library>/<version>/")
    parser.add_argument("--fix-commits", type=Path, help="other result of the fix commit refresh than the one in the repository")
    parser.add_argument("--declared-entry-points", type=Path, metavar="TOML",
                        help="file with [[declared_entry_points.entries]]: functions that receive input from outside")
    parser.add_argument("--program-store", type=Path, action="append", default=[], metavar="SQLITE",
                        help="whole-program call store of the reachability core; it can only add reachable results (repeatable)")
    parser.add_argument("--environment", action="append", default=[], metavar="METRIC:VALUE",
                        help="CVSS 3 environmental metric of this product, e.g. CR:H (repeatable)")
    parser.add_argument("--processes", type=int, default=0, help="worker processes at most (default: what the host allows, up to 8)")
    parser.add_argument("--memory-gb", type=float, default=4.0, help="memory of all workers together (default: 4)")
    return parser


def _declared(path: Path | None) -> tuple:
    if path is None:
        return ()
    from appsec_review.config.declared_entry_points import parse_declared_entry_points

    table = tomllib.loads(path.read_text(encoding="utf-8")).get("declared_entry_points")
    if not table:
        raise ValueError(f"{path} has no [[declared_entry_points.entries]]")
    return parse_declared_entry_points(table).entries


def main(argv: Sequence[str] | None = None) -> int:
    """Run the analysis; progress goes to stderr and ``events.jsonl``."""
    args = _parser().parse_args(argv)
    try:
        run_root, out = args.run.resolve(strict=True), args.output_dir.resolve()
        cache = args.cache_dir.resolve()
        if not (run_root / "jobs").is_dir():
            raise ValueError(f"{args.run} is not a finished run: it has no jobs folder")
        if any(path == run_root or run_root in path.parents for path in (out, cache)):
            raise ValueError("the output and cache directories must be outside the run")
        if out.exists() and any(out.iterdir()):
            raise ValueError(f"{args.output_dir} is not empty")
        if args.shipped and not args.shipped.is_dir():
            raise ValueError(f"{args.shipped} is not a directory")
        if args.processes < 0 or args.memory_gb < 1:
            raise ValueError("--processes can't be negative and --memory-gb must be at least 1")
        if missing := [str(path) for path in (args.fix_commits, *args.program_store) if path and not path.is_file()]:
            raise ValueError(f"{missing[0]} is not a file")
        environment, declared = checked_environment(args.environment), _declared(args.declared_entry_points)
        out.mkdir(parents=True, exist_ok=True)
        with (out / "events.jsonl").open("w", encoding="utf-8") as events:
            def log(event: str, **fields: object) -> None:
                events.write(json.dumps({"time": datetime.now(timezone.utc).isoformat(timespec="milliseconds"), "event": event, **fields}) + "\n")
                events.flush()
                if event == "LIBRARY_STEP_FINISHED":
                    print(f"{fields['step']}: {fields['items_in']} in, {fields['items_out']} out, {fields['reused']} reused, "
                          f"{int(str(fields['milliseconds'])) / 1000:.1f} s", file=sys.stderr)

            facts = read_run(run_root, sealed(run_root))
            if args.shipped:
                add_shipped(facts, args.shipped.resolve())
            summary = run(facts, Options(
                snapshots(args.feeds_root), cache, memory_bytes=int(args.memory_gb * 1024 * MIB),
                processes=args.processes or min(8, os.cpu_count() or 1), environment=environment, signatures=args.signatures,
                releases=args.releases if args.releases.is_dir() else None, fix_commits=args.fix_commits, declared=declared,
                program_stores=tuple(args.program_store)), out, log)
        with (out / "vulnerabilities.jsonl").open(encoding="utf-8") as stream:
            rows = [json.loads(line) for line in stream]
        (out / "library-reachability.md").write_text(render(summary, rows), encoding="utf-8")
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    counts = {name: count for name, count in summary["metrics"]["statuses"].items() if count}
    print(json.dumps({"output": str(out), "cves": summary["metrics"]["cves"]["distinct"], "statuses": counts, "gaps": len(summary["gaps"])}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
