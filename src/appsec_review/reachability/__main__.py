"""Command line: ``summary``, ``query`` and ``pairs``. The stores are only read."""
from __future__ import annotations

import argparse
from collections.abc import Iterator
import json
from pathlib import Path
import sys
from typing import Any

from .query import query, query_pairs
from .store import Program
from .sweep import sweep


def _lines(path: Path) -> Iterator[dict[str, Any]]:
    with path.open(encoding="utf-8") as stream:
        for line in stream:
            if line.strip():
                yield json.loads(line)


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
    options = parser.parse_args(arguments)

    def progress(phase: str, done: int) -> None:
        print(f"{phase} {done}", file=sys.stderr)

    metrics: Any
    try:
        if options.command == "summary":
            metrics = []
            for path in options.store:
                with Program(path) as program:
                    metrics.append({**program.meta, **sweep(program, options.cache, progress).metrics})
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
