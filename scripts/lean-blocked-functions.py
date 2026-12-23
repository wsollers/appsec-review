"""Count which C++ features stop a target's own functions from getting a Lean model.

    PYTHONPATH=src python scripts/lean-blocked-functions.py CAPTURE \
        --list data/lean/ddnet/udp-functions-20.2.1.json --outside data/lean/ddnet/udp-components.toml
    PYTHONPATH=src python scripts/lean-blocked-functions.py CAPTURE --under /target/ --not-under /target/third_party/

``CAPTURE`` is a folder written by ``saved_capture.save_capture``, or a pickled ``Capture``. Only open a pickle
you made yourself. A function that calls another function without a model is counted under what stops the
callee. ``--json`` writes every blocked function with its features, the function that contains each one and
the first call on the way there. Nothing is compiled or run.
"""
from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Iterator
from dataclasses import asdict, dataclass
import json
from pathlib import Path
import pickle
import subprocess
import sys
import tomllib

from appsec_review.lean.extract.capture import Capture
from appsec_review.lean.extract.translate import Project, Refuse, Refused, Translated
from appsec_review.lean.saved_capture import load_capture

Key = tuple[str, str]

#: The first feature whose text occurs in the refused construct. Anything else is its own feature.
FEATURES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("calls through pointers", ("indirect call", "function pointer value", "constant that contains an address")),
    ("exceptions", ("exception handler", "exception specification", "llvm.eh.")),
    ("recursion", ("recursion",)),
    ("thread-local variables", ("thread-local", "llvm.threadlocal")),
    ("global variables", ("mutable global", "external global", "dynamic initialization")),
    ("floating point", ("floating point", "llvm.fmuladd", "llvm.fabs", "llvm.floor", "llvm.ceil", "llvm.round")),
    ("atomics", ("atomic",)),
    ("variadic definitions", ("variadic", "llvm.va_")),
    ("structs as values", ("aggregate",)),
    ("integers as pointers", ("integer converted to a pointer",)),
    ("compiler intrinsics", ("compiler intrinsic",)),
)


@dataclass(frozen=True, order=True)
class Blocker:
    feature: str
    construct: str
    detail: str
    #: The function that contains it, and the first call that leads there (empty: the function itself).
    function: str
    through: str
    file: str
    line: int


def feature(construct: str, detail: str) -> str:
    text = f"{construct} {detail}" if construct == "compiler intrinsic" else construct
    return next((name for name, parts in FEATURES if any(part in text for part in parts)), construct)


def result(project: Project, key: Key) -> Translated | Refused:
    try:
        return project.translate(*key)
    except Refuse:
        return project.refuse_recursion(*key)


def blockers(project: Project, key: Key) -> set[Blocker]:
    seen, todo, out = {key}, [(key, "")], set()
    while todo:
        current, through = todo.pop()
        found = result(project, current)
        if not isinstance(found, Refused):
            continue
        for reason in found.reasons:
            if reason.callee is None:
                out.add(Blocker(feature(reason.construct, reason.detail), reason.construct, reason.detail,
                                current[1], through, reason.file, reason.line))
            elif reason.callee not in seen:
                seen.add(reason.callee)
                todo.append((reason.callee, through or reason.callee[1]))
    return out


def listed(project: Project, path: Path) -> Iterator[Key]:
    for row in json.loads(path.read_text())["functions"]:
        symbol = row["linkage_name"]
        units = [row["unit"]] if row["unit"] else sorted(project.units)
        held = [unit for unit in units if unit in project.units and symbol in project.units[unit].module.defines]
        if held:
            yield held[0], symbol
        else:
            print(f"not in the capture: {symbol}", file=sys.stderr)


def located(project: Project, under: str, not_under: list[str]) -> Iterator[Key]:
    seen: set[str] = set()
    for name, unit in project.units.items():
        for symbol in unit.module.defines:
            function = unit.module.function(symbol)
            place = unit.module.location(function.dbg)
            if not place or not place[0].startswith(under) or place[0].startswith(tuple(not_under)):
                continue
            if symbol not in seen or "internal" in function.linkage:
                seen.add(symbol)
                yield name, symbol


def read_capture(path: Path) -> Capture:
    if path.is_dir():
        return load_capture(path, path.parent).capture
    return pickle.loads(path.read_bytes())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("capture", type=Path)
    which = parser.add_mutually_exclusive_group(required=True)
    which.add_argument("--list", type=Path, help="JSON file with the functions to count")
    which.add_argument("--under", help="count every function whose source file starts with this path")
    parser.add_argument("--not-under", action="append", default=[], help="leave out source files under this path")
    parser.add_argument("--outside", type=Path, help="TOML file whose [[outside]] functions stay outside the model")
    parser.add_argument("--json", type=Path, help="write every blocked function here")
    parser.add_argument("--without", action="append", default=[],
                        help="also count the functions blocked only by these features, together")
    options = parser.parse_args()
    sys.setrecursionlimit(60000)

    outside = tomllib.loads(options.outside.read_text())["outside"] if options.outside else []
    project = Project([row["symbol"] for row in outside if not row.get("library")])
    for unit in read_capture(options.capture).units.values():
        if unit.ir_path and not unit.error:
            project.add_unit(unit.path, unit.text())
    keys = list(listed(project, options.list) if options.list
                else located(project, options.under, options.not_under))
    refused = {key: sorted(blockers(project, key)) for key in keys if isinstance(result(project, key), Refused)}

    print(f"{len(keys)} functions, {len(keys) - len(refused)} with a model, {len(refused)} without")
    kinds = {key: frozenset(item.feature for item in found) for key, found in refused.items()}
    blocked = Counter(name for names in kinds.values() for name in names)
    alone = Counter(next(iter(names)) for names in kinds.values() if len(names) == 1)
    print(f"{'feature':44}{'blocked':>8}{'only this':>10}")
    for name, count in sorted(blocked.items(), key=lambda row: (-row[1], row[0])):
        print(f"{name:44}{count:8}{alone[name]:10}")
    if options.without:
        print(f"blocked only by {', '.join(options.without)}: "
              f"{sum(names <= set(options.without) for names in kinds.values())}")
    if options.json:
        symbols = sorted({name for key, found in refused.items()
                          for name in (key[1], *(n for item in found for n in (item.function, item.through)))})
        shown = dict(zip(symbols, subprocess.run(
            ["c++filt"], input="\n".join(symbols), capture_output=True, text=True, check=True).stdout.split("\n")))
        rows = [{"unit": key[0], "symbol": key[1], "name": shown[key[1]],
                 "features": sorted(kinds[key]),
                 "blockers": [{**asdict(item), "function_name": shown[item.function],
                               "through_name": shown[item.through]} for item in found]}
                for key, found in sorted(refused.items())]
        options.json.write_text(json.dumps(rows, indent=1) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
