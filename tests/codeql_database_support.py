"""The source archive of a stand-in CodeQL database."""
from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path
import zipfile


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
