"""The source archive of a stand-in CodeQL database."""
from __future__ import annotations

from collections.abc import Iterable
import json
from pathlib import Path
import zipfile

from appsec_review.codeql import query_policy


def write_source_archive(database: Path, paths: Iterable[str]) -> None:
    """Archive the target-relative ``paths`` where the extractors put the workspace's files."""
    with zipfile.ZipFile(database / "src.zip", "w") as archive:
        archive.writestr("usr/include/stdio.h", "")
        for path in paths:
            archive.writestr(f"scratch/workspace/{path}", "")


def archive_workspace(scratch: Path) -> None:
    """Archive every file of the staged workspace, as the extractors do when they see them all."""
    workspace = scratch / "workspace"
    write_source_archive(scratch / "database", sorted(
        path.relative_to(workspace).as_posix() for path in workspace.rglob("*") if path.is_file()))


def record_query_selection(scratch_root: Path) -> None:
    """The record the staged runner leaves beside the results, for a fake that runs no query."""
    policy = query_policy.read_policy(scratch_root / "runner" / query_policy.POLICY_NAME)
    (scratch_root / "sarif" / query_policy.SELECTION_NAME).write_text(
        json.dumps(query_policy.select([], policy)[1]), encoding="utf-8")
