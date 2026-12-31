"""Bounded, manifest-exact, run-owned scratch copies with explicit cleanup."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
from typing import Any, Mapping, Sequence

from appsec_review.config.remediation import RemediationBounds
from appsec_review.jobs.job_poc_generation.buildctx import (
    AcceptedBuilds, AcceptedTree, BuildUnit, CopyDoesNotFit, accepted_tree, copy_accepted, each_batch, workspace_bytes,
)
from appsec_review.jobs.job_remediation_planning.patches import PatchError, relative_path
from appsec_review.review.models import IntegrityError


class WorkspaceLimit(ValueError):
    """A safe scratch copy cannot fit its commissioned resource bounds."""


def admit_source_context(files: Any, builds: AcceptedBuilds, bounds: RemediationBounds, *,
                         run_root: Path) -> dict[str, BuildUnit]:
    """Re-admit the entire planning context without truncating or rewriting accepted source text."""
    if not isinstance(files, list):
        raise IntegrityError("proposal source context files are malformed")
    if len(files) > bounds.max_source_files:
        raise WorkspaceLimit("source_file_bound_reached")
    admitted: dict[str, BuildUnit] = {}
    total = 0
    for source in files:
        if not isinstance(source, Mapping) or not isinstance(source.get("text"), str):
            raise IntegrityError("proposal source context file is malformed")
        try:
            name = relative_path(source.get("path"))
        except PatchError as exc:
            # The context was chosen by planning, not by the proposed patch, so this says nothing about the patch.
            raise WorkspaceLimit("source_context_path_not_supported") from exc
        if name in admitted:
            raise IntegrityError("proposal source context contains duplicate paths")
        try:
            expected = source["text"].encode("utf-8")
        except UnicodeEncodeError as exc:
            raise IntegrityError("proposal source context is not UTF-8") from exc
        limit = min(bounds.max_file_bytes, bounds.max_source_bytes - total)
        if len(expected) > limit:
            raise WorkspaceLimit("source_byte_bound_reached")
        located = builds.locate(name)
        build: Any = located.unit
        if build is None and hasattr(builds, "locate_workspace_file"):
            build = builds.locate_workspace_file(name)
        if build is None or build.identity() != source.get("build"):
            raise IntegrityError("proposal source build identity changed")
        if run_root.resolve() not in build.workspace.resolve().parents:
            raise IntegrityError("accepted remediation source workspace is not run-owned")
        if build.workspace_manifest.get(name) != source.get("sha256"):
            raise IntegrityError("proposal source hash differs from accepted workspace")
        data = workspace_bytes(build.workspace, build.workspace_manifest, name, byte_limit=limit)
        if data is None:
            raise WorkspaceLimit("source_byte_bound_reached")
        if data != expected:
            raise IntegrityError("proposal source text differs from accepted workspace bytes")
        total += len(data)
        admitted[name] = build
    return admitted


def materialize(build: BuildUnit, destination: Path, bounds: RemediationBounds, *, run_root: Path,
                tree: AcceptedTree | None = None, also: Sequence[Path] = ()) -> None:
    """Copy the accepted workspace to ``destination`` and to the directories in ``also``, reading each file once."""
    destinations = (destination, *also)
    if run_root.resolve() not in build.workspace.resolve().parents:
        raise IntegrityError("accepted remediation source workspace is not run-owned")
    if len(build.workspace_manifest) > bounds.max_workspace_files:
        raise WorkspaceLimit("workspace_file_bound_reached")
    if any(target.exists() for target in destinations):
        raise IntegrityError("remediation scratch workspace already exists")
    for target in destinations:
        target.mkdir(parents=True)
    # The build accepted these files, so its path rule applies. The stricter patch rule is for the paths of a patch.
    try:
        copy_accepted(tree or accepted_tree(build.workspace, build.workspace_manifest), *destinations)
    except CopyDoesNotFit as exc:
        raise WorkspaceLimit(str(exc)) from exc


def file_sizes(root: Path, bounds: RemediationBounds) -> dict[str, int]:
    """The size of every regular file below ``root``, sorted by path; a link of any kind is an integrity failure."""
    sizes: dict[str, int] = {}
    folders = [""]
    while folders:
        folder = folders.pop()
        try:
            entries = list(os.scandir(root / folder))
        except (FileNotFoundError, NotADirectoryError, PermissionError):
            continue        # its files are then missing from the result
        for entry in entries:
            if entry.is_symlink() or (hasattr(entry, "is_junction") and entry.is_junction()):
                raise IntegrityError("scratch workspace contains an unexpected symlink or junction")
            if entry.is_dir(follow_symlinks=False):
                folders.append(f"{folder}{entry.name}/")
            elif entry.is_file(follow_symlinks=False):
                if len(sizes) >= bounds.max_workspace_files:
                    raise WorkspaceLimit("scratch_workspace_bound_reached")
                sizes[folder + entry.name] = entry.stat(follow_symlinks=False).st_size
    return dict(sorted(sizes.items()))


def manifest(root: Path, bounds: RemediationBounds) -> dict[str, str]:
    sizes = file_sizes(root, bounds)

    def digest(relative: str) -> str:
        with (root / relative).open("rb") as stream:
            return hashlib.sha256(stream.read(sizes[relative] + 1)).hexdigest()

    return {name: value for batch in each_batch(sizes, lambda names: [(name, digest(name)) for name in names])
            for name, value in batch}


def cleanup(root: Path, run_root: Path) -> dict[str, Any]:
    if run_root.resolve() not in root.resolve().parents or root.name != "scratch":
        raise IntegrityError("cleanup path is not a named attempt-owned remediation scratch directory")
    created = root.exists()
    try:
        if created:
            shutil.rmtree(root)
    except OSError as exc:
        return {"workspace": root.relative_to(run_root).as_posix(), "created": created,
                "removed": False, "error": f"{type(exc).__name__}:{str(exc)[:160]}"}
    return {"workspace": root.relative_to(run_root).as_posix(), "created": created,
            "removed": not root.exists(), "error": None}
