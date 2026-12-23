"""The build and the compiled models that the generation job left behind for one component."""
from __future__ import annotations

from collections.abc import Mapping
import json
from pathlib import Path, PurePosixPath

from appsec_review.lean.determination.identity import DocumentRef
from appsec_review.lean.determination.model import ModelManifest
from appsec_review.lean.extract.boundary import with_boundary
from appsec_review.lean.extract.inventory import Program
from appsec_review.lean.saved_capture import INDEX_NAME, SavedCapture, load_capture


class SavedModels:
    """``files`` are the tool files of the generation job, by published name. Not safe across threads."""

    def __init__(self, files: Mapping[str, Path], run_root: Path) -> None:
        self.files, self.run_root = files, run_root
        self._captures: dict[str, SavedCapture] = {}
        self._programs: dict[str, Program] = {}

    def capture(self, inventory: DocumentRef) -> SavedCapture:
        """The build an inventory was made from. Loading one reads the whole source, so it is done once."""
        if inventory.sha256 not in self._captures:
            for name, path in self.files.items():
                if PurePosixPath(name).name != INDEX_NAME:
                    continue
                if json.loads(path.read_bytes()).get("inventory") == {"id": inventory.id, "sha256": inventory.sha256}:
                    self._captures[inventory.sha256] = load_capture(path.parent, self.run_root, inventory)
                    break
            else:
                raise LookupError(f"no saved capture belongs to inventory {inventory.id}")
        return self._captures[inventory.sha256]

    def program(self, manifest: ModelManifest) -> Program:
        """The compiled code, read with the boundary functions the component's models were made with."""
        inventory = manifest.inventory
        if inventory.sha256 not in self._programs:
            self._programs[inventory.sha256] = Program(self.capture(inventory).capture)
        return with_boundary(self._programs[inventory.sha256], [row.symbol for row in manifest.boundary_functions])

    def compiled(self, folder: str, missing: Path) -> Path:
        """Where the generation job left the compiled models, or ``missing``, which need not exist."""
        prefix = f"{folder}/lean/"
        for name, path in self.files.items():
            if name.startswith(prefix):
                return path.parents[len(PurePosixPath(name[len(prefix):]).parts) - 1]
        return missing
