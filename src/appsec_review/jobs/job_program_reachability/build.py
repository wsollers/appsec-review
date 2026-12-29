"""Turns the results of the pack into a store. Runs as a process of its own, because it needs gigabytes for a large program."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

from appsec_review.config.declared_entry_points import DeclaredEntryPoint
from appsec_review.reachability.export import load_export
from appsec_review.reachability.tables import build_export

OTHER_BUILD = "the database has no file of the compile list"


def build(request: dict[str, Any]) -> dict[str, Any]:
    folder = Path(request["folder"])
    source_files = json.loads(Path(request["source_files"]).read_text(encoding="utf-8"))
    archive = request["source_archive"]
    gaps: list[str] = []

    def export(lists: tuple[Path, ...]) -> dict[str, Any]:
        return build_export(request["results"], folder / "export", database_sha256=request["database_identity"],
                            source_root=request["source_root"], source_files=source_files, compile_lists=lists,
                            source_archive=archive, windows_paths=request["windows_paths"],
                            accepted_empty=request["accepted_empty"])

    try:
        manifest = export((Path(request["compile_list"]),) if request["compile_list"] else ())
    except ValueError as exc:
        if not request["compile_list"] or OTHER_BUILD not in str(exc):
            raise
        gaps.append(f"the build's list of compiled files isn't used: {exc}")
        manifest = export(())
    loaded = load_export(folder / "export", folder / "program.sqlite", build=request["build"],
                         windows_paths=request["windows_paths"], declared=[DeclaredEntryPoint(**row) for row in request["declared"]],
                         evidence=[Path(path) for path in request["evidence"]], binaries=request["binaries"])
    return {"complete": manifest["complete"], "missing": sorted(manifest["unusable"]),
            "accepted_empty": manifest["accepted_empty"], "rows": manifest["rows"],
            "warnings": [*manifest["warnings"], *loaded["warnings"], *gaps], "declared_problems": loaded["declared_problems"]}


def main() -> int:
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
        result = build(request)
    except MemoryError:
        print(f"error: it needs more than its {request['memory_mb']} MB (build_memory_mb)", file=sys.stderr)
        return 1
    except (ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    path.with_name("result.json").write_text(json.dumps(result), encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())