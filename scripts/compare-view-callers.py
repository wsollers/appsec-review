#!/usr/bin/env python3
"""Build the view that lead reviewers get of a stored package twice: without and with the callers of its function.

No model is asked. The package and the accepted index of its run are only read. For each package the output folder gets
``<package id>.without.json`` and ``<package id>.with.json``, the two views to put to a reviewer, and ``summary.json``
has the bytes that callers add, an estimate of the tokens, and what is shown and left out. A view is only part of a
request: the reviewer's role, task and answer format are added for each cell and don't depend on this.

The limits come from ``[jobs.job_inference_security_review.settings.packages]`` of ``--config``. Callers use the sizes
there; while they are switched off, ``--caller-bytes`` says how much room they get here (default 12288).
"""
from __future__ import annotations

import argparse
from collections.abc import Mapping, Sequence
from dataclasses import replace
import json
from pathlib import Path
import sys
import tomllib
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:
    sys.path.insert(0, str(ROOT / "src"))

from appsec_review.reachability.callers import ProgramCallers  # noqa: E402
from appsec_review.reachability.published import published_stores  # noqa: E402
from appsec_review.retrieval.core import RetrievalCore  # noqa: E402
from appsec_review.review.package_view import PackageView, ViewLimits, build_view  # noqa: E402
from appsec_review.review.packages import resolve_package_document  # noqa: E402
from appsec_review.review.setup_functions import setup_functions  # noqa: E402
from appsec_review.review.source_reads import source_reads  # noqa: E402
from appsec_review.review.verifier_context import KnownCallers  # noqa: E402
from appsec_review.review.view_callers import view_callers  # noqa: E402
from appsec_review.storage import atomic_json, refuse_archived  # noqa: E402

DEFAULT_CALLER_BYTES = 12_288


class _NoLog:
    """The index would otherwise note each question in the log of the run."""

    def write(self, *_args: Any, **_fields: Any) -> None:
        return None


def configured_limits(config: Path, *, caller_bytes: int | None = None, caller_lines: int | None = None,
                      callers: int | None = None) -> ViewLimits:
    with config.open("rb") as stream:
        packages = tomllib.load(stream)["jobs"]["job_inference_security_review"]["settings"]["packages"]
    base = ViewLimits(packages["max_view_bytes"], packages["max_view_source_lines"], packages["max_view_type_declarations"],
                      packages.get("max_view_setup_bytes", 0), packages.get("max_view_setup_lines", 80))
    return replace(
        base,
        max_caller_bytes=caller_bytes or packages.get("max_view_caller_bytes", 0) or DEFAULT_CALLER_BYTES,
        max_caller_lines=caller_lines or packages.get("max_view_caller_lines", base.max_caller_lines),
        max_callers=callers or packages.get("max_view_callers", base.max_callers))


def both_views(package: Mapping[str, Any], core: Any, limits: ViewLimits, known: KnownCallers | None = None
               ) -> tuple[PackageView, PackageView]:
    """The view without and with callers; everything else about them is the same."""
    if package.get("kind") != "finding_lead":
        raise ValueError("only the package of a scanner lead has callers in its view")
    reader = source_reads(core, job_id="compare-view-callers")
    if reader is None:
        raise ValueError("this index cannot read source")
    setup = setup_functions(reader)
    return (build_view(package, core, replace(limits, max_caller_bytes=0), setup=setup),
            build_view(package, core, limits, setup=setup, callers=view_callers(reader, known)))


def _bytes(document: Mapping[str, Any]) -> int:
    return len(json.dumps(document, sort_keys=True, ensure_ascii=False).encode("utf-8"))


def difference(without: PackageView, with_callers: PackageView) -> dict[str, Any]:
    before, after = _bytes(without.document), _bytes(with_callers.document)
    rows = [row for row in with_callers.document["source"] if row["role"].startswith("caller:")]
    unchanged = ("leads", "neighborhood", "build", "corroboration", "tags", "other_context", "omitted", "files")
    changed = [name for name in unchanged if without.document[name] != with_callers.document[name]]
    if without.document["source"] != [row for row in with_callers.document["source"] if row not in rows]:
        changed.insert(0, "source")
    return {
        "bytes_without": before, "bytes_with": after, "bytes_added": after - before,
        # Prose has about 4 bytes in a token, source code with its line numbers down to 2.
        "estimated_tokens_added": [(after - before) // 4, (after - before) // 2],
        "callers": [{"name": row["role"].partition(":")[2], "path": row["path"], "lines": row["lines"], **row["calls"]}
                    for row in rows],
        "said_about_callers": [row["text"] for row in with_callers.document["material_gaps"]
                               if row["text"].startswith("callers: ")],
        "sections_changed_by_callers": changed,
    }


def _package_paths(named: Sequence[Path]) -> list[Path]:
    return [path for item in named for path in (sorted(item.glob("*.json")) if item.is_dir() else [item])]


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="compare-view-callers", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--runs-dir", type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--package", type=Path, required=True, action="append",
                        help="a stored package, <assembly>/packages/<package id>.json, or that folder; can be repeated")
    parser.add_argument("--out", type=Path, required=True, help="a folder outside the runs")
    parser.add_argument("--metadata-root", type=Path,
                        help="where the program stores of the run are; without it callers come from the code graph and the text")
    parser.add_argument("--config", type=Path, default=ROOT / "appsec-review.toml")
    parser.add_argument("--caller-bytes", type=int)
    parser.add_argument("--caller-lines", type=int)
    parser.add_argument("--callers", type=int)
    args = parser.parse_args(argv)
    runs, out = args.runs_dir.resolve(), args.out.resolve()
    if out == runs or runs in out.parents:
        parser.error("--out must be outside --runs-dir: nothing is written into a run")
    if any(number is not None and number <= 0 for number in (args.caller_bytes, args.caller_lines, args.callers)):
        parser.error("--caller-bytes, --caller-lines and --callers must be above 0")
    run_root = runs / args.run_id
    refuse_archived(run_root)
    limits = configured_limits(args.config, caller_bytes=args.caller_bytes, caller_lines=args.caller_lines,
                               callers=args.callers)
    core = RetrievalCore(runs, args.run_id, log=_NoLog())
    known, missing = None, ["program stores were not asked: no --metadata-root"]
    if args.metadata_root is not None:
        stores = published_stores(run_root, args.metadata_root)
        known, missing = ProgramCallers(stores.paths, stores.gaps).look_up, list(stores.gaps)
    out.mkdir(parents=True, exist_ok=True)
    results, skipped = {}, {}
    for path in _package_paths(args.package):
        package = resolve_package_document(path)
        if package.get("kind") != "finding_lead":
            skipped[path.stem] = "not the package of a scanner lead"
            continue
        without, with_callers = both_views(package, core, limits, known)
        atomic_json(out / f"{path.stem}.without.json", dict(without.document))
        atomic_json(out / f"{path.stem}.with.json", dict(with_callers.document))
        results[path.stem] = difference(without, with_callers)
    atomic_json(out / "summary.json", {
        "limits": {name: getattr(limits, name) for name in limits.__dataclass_fields__},
        "missing_program_stores": missing, "packages": results, "skipped": skipped})
    print(f"{len(results)} package(s) compared, {len(skipped)} skipped; see {out / 'summary.json'}")
    return 0 if results else 1


if __name__ == "__main__":
    raise SystemExit(main())
