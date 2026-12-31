"""The images a model is made with and compared in.

A project can be compiled in an image of its own instead of the catalog image. A comparison must
build in the same one, so a capture names its image by tag and ID and the ID is checked before
every launch.
"""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
from types import MappingProxyType

from appsec_review.container_runtime.catalog import ContainerCatalog, load_catalog

from .determination.identity import OutsideSource, Tool
from .extract.library import LeanBuildError, lean_lock
from .runner import LeanContainerRunner

NATIVE_TOOL_ID = "tool-native-cpp"


def native_catalog(repository_root: Path, image: OutsideSource) -> ContainerCatalog:
    """The tool catalog with the native tool bound to ``image``.

    ``image.name`` is the image tag and ``image.sha256`` the image ID without ``sha256:``. The limits
    of the native tool stay as they are in the catalog.
    """
    catalog = load_catalog(repository_root)
    tool = replace(catalog.tool(NATIVE_TOOL_ID), tag=image.name, expected_image_id=f"sha256:{image.sha256}")
    return ContainerCatalog(catalog.source, catalog.runtime_policy, catalog.policy,
                            MappingProxyType({**catalog.tools, NATIVE_TOOL_ID: tool}))


def lean_toolchain(runner: LeanContainerRunner, folder: Path) -> Tool:
    """The Lean that ``runner`` starts: the version it reports and the ID of its image.

    A manifest must be made with this value, because later jobs compare it with their own.
    """
    with lean_lock():
        done = runner.execute(("/opt/lean/bin/lean", "--version"), target_mount_dir=folder / "target", scratch_dir=folder)
    if not done.ok or done.receipt_path is None or not done.stdout.strip():
        raise LeanBuildError(f"Lean did not report its version: {done.error_detail or done.status}")
    image = json.loads(done.receipt_path.read_bytes())["image_id"]
    return Tool("lean", done.stdout.strip().splitlines()[0][:200], image.removeprefix("sha256:"))


class LeanVersions:
    """The Lean in each image that was used so far. To ask it, a container has to wait for its turn."""

    def __init__(self) -> None:
        self._known: dict[str, Tool] = {}

    def of(self, runner: LeanContainerRunner, folder: Path) -> Tool:
        """The same as ``lean_toolchain``, which is only called if the image was not used before."""
        if known := self._known.get(runner.image_id().removeprefix("sha256:")):
            return known
        found = lean_toolchain(runner, folder)
        self._known[found.sha256] = found
        return found
