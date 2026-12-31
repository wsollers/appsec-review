from __future__ import annotations

import argparse
from datetime import datetime
from pathlib import Path


def repository_root_of_run(run_root: Path) -> Path:
    """The folder that holds ``runs``; a run may sit in a per-product folder below it."""
    for parent in run_root.parents:
        if parent.name == "runs":
            return parent.parent
    return run_root.parent.parent


def refuse_archived(run_root: Path) -> Path:
    """The run, unless its data was moved to the archive: what stays here would read as "nothing found"."""
    if (Path(run_root) / "ARCHIVED.json").is_file():
        raise FileNotFoundError(
            f"run {Path(run_root).name} was archived and its data deleted here; restore it first "
            "(docs/operations/run-archive-and-disk-upkeep.md)"
        )
    return run_root


def run_folder(value: str) -> Path:
    """The ``type`` of a command line argument that names a run folder to read."""
    try:
        return refuse_archived(Path(value))
    except FileNotFoundError as error:
        raise argparse.ArgumentTypeError(str(error)) from None


class RunStore:
    def __init__(self, root: Path):
        self.root = Path(root)

    def create(self, instant: datetime) -> tuple[str, Path]:
        self.root.mkdir(parents=True, exist_ok=True)
        prefix = instant.date().isoformat()
        for serial in range(1, 10_000):
            run_id = f"{prefix}-{serial:04d}"
            path = self.root / run_id
            try:
                path.mkdir()
            except FileExistsError:
                continue
            (path / "jobs").mkdir(parents=True, exist_ok=True)
            (path / "data" / "configuration").mkdir(parents=True, exist_ok=True)
            (path / "data" / "logs").mkdir(parents=True, exist_ok=True)
            return run_id, path
        raise RuntimeError(f"daily run id space exhausted for {prefix}")

    def resolve(self, run_id: str) -> Path:
        if len(run_id) != 15 or run_id[4] != "-" or run_id[7] != "-" or run_id[10] != "-":
            raise ValueError(f"invalid run id: {run_id}")
        path = (self.root / run_id).resolve()
        root = self.root.resolve()
        if path.parent != root or not path.is_dir():
            raise FileNotFoundError(f"run does not exist: {run_id}")
        # Its job records are still here, so a resume would take deleted outputs for accepted ones.
        return refuse_archived(path)
