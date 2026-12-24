"""What the proof jobs take over from a real run of the model job. Its Lean needs no container."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.jobs.artifacts import LEAN_FACT_TOOL_IO, LEAN_MODEL_GENERATION_TOOL_IO
from appsec_review.jobs.job_lean_determination.tools import SUMMARY_NAME, Workshop
from appsec_review.jobs.job_lean_model_generation.settings import JOB_ID as MODEL_JOB_ID
from appsec_review.lean.determination.counterexample import Budget
from appsec_review.lean.extract import library
from appsec_review.lean.extract.compiled_modules import INDEX_NAME
from appsec_review.runtime.artifacts import ResolvedInput
from tests.unit.job_lean_model_generation import fakes
from tests.unit.job_lean_model_generation.harness import Outcome
from tests.unit.job_lean_model_generation.test_job import NAME, Bench, manifest_of
from tests.unit.lean_determination.examples import ROOT
from tests.unit.lean_determination.fake_lean import FakeLean

SETTINGS = {"jobs": {MODEL_JOB_ID: {"settings": {}}, "job_lean_correspondence": {"settings": {}}}}


@dataclass
class Scene:
    """The facts job after a run of the model job for two contracts with the same code."""

    root: Path
    models: Outcome
    monkeypatch: pytest.MonkeyPatch
    lean: fakes.FakeLean = field(default_factory=fakes.FakeLean)
    saved: dict[str, Any] = field(default_factory=dict)

    @property
    def folder(self) -> Path:
        return self.models.out / LEAN_MODEL_GENERATION_TOOL_IO.name

    def open(self) -> Workshop:
        """A workshop that has compiled the models of both contracts."""
        rows = [ResolvedInput(LEAN_MODEL_GENERATION_TOOL_IO, "default", path, path.relative_to(self.folder).as_posix())
                for path in sorted(self.folder.rglob("*")) if path.is_file()]
        job = SimpleNamespace(inputs=lambda _: rows, run_root=self.root, repository_root=ROOT,
                              config=SimpleNamespace(job_id=LEAN_FACT_TOOL_IO.job),
                              write_json=lambda _artifact, name, document: self.saved.update({name: document}))
        unit: Any = SimpleNamespace(job=job, unit_root=self.root / "unit")
        shop = Workshop(unit, SETTINGS, Budget(), SimpleNamespace(watch=lambda *_: None))  # type: ignore[arg-type]
        container = FakeLean(self.root)
        container.images["version"] = f"sha256:{fakes.LEAN.sha256}"
        self.monkeypatch.setattr(shop.checker, "_runner", container)
        assert shop.proof_checker()
        self.monkeypatch.setattr(shop.checker, "_runner", self.lean)
        for name in (NAME, "second"):
            manifest = manifest_of(self.models, name)
            texts = {row.module: (self.models.out / "lean_model_package" / name / row.path).read_text()
                     for row in manifest.modules}
            ground: Any = SimpleNamespace(folder=name, component=SimpleNamespace(manifest=manifest, modules=texts))
            shop.tools(ground).open_checker()
        return shop


@pytest.fixture
def scene(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Scene:
    monkeypatch.setattr(library, "LOCK", tmp_path / "lean.lock")
    bench = Bench(tmp_path / "models", monkeypatch)
    bench.folder.mkdir()
    return Scene(tmp_path, bench.run({name: bench.contract(name=name) for name in (NAME, "second")}), monkeypatch)


def test_what_the_model_job_compiled_is_not_compiled_again(scene: Scene) -> None:
    shop = scene.open()
    made = scene.models.result["compiled_models"]
    assert scene.lean.compiled == []
    assert shop.compiled_models() == {"compiled": 0, "reused": made["compiled"], "previous_unusable": None}
    for name in (NAME, "second"):
        kept = scene.saved[f"{name}/taken-over-models.json"]
        assert kept["manifest"] == {"id": (ref := manifest_of(scene.models, name).ref).id, "sha256": ref.sha256}
        assert kept["index_sha256"] == made["index_sha256"]
        assert kept["modules"].keys() >= {row.module for row in manifest_of(scene.models, name).modules}


def _no_summary(folder: Path) -> None:
    (folder / SUMMARY_NAME).unlink()


def _no_digest(folder: Path) -> None:
    summary = json.loads((folder / SUMMARY_NAME).read_text())
    del summary["compiled_models"]["index_sha256"]
    _write(folder / SUMMARY_NAME, json.dumps(summary))


def _no_list(folder: Path) -> None:
    (folder / INDEX_NAME).unlink()


def _other_list(folder: Path) -> None:
    _write(folder / INDEX_NAME, (folder / INDEX_NAME).read_text() + "\n")


def _write(path: Path, text: str) -> None:
    path.unlink()
    path.write_text(text)


@pytest.mark.parametrize(("change", "reason"), [
    (_no_summary, "left no summary.json"), (_no_digest, "recorded no digest"), (_no_list, "No such file"),
    (_other_list, "its SHA-256 differs")], ids=["no summary", "no digest", "no list", "another list"])
def test_without_a_list_that_fits_lean_compiles_each_model_once(change: Callable[[Path], None], reason: str,
                                                               scene: Scene) -> None:
    scene.folder.chmod(0o755)
    change(scene.folder)
    said = scene.open().compiled_models()
    assert said["reused"] == 0 and reason in said["previous_unusable"]
    assert said["compiled"] == len(scene.lean.compiled) == len(set(scene.lean.compiled)) > 3
    assert all(row["modules"] == {} and row["index_sha256"] is None for row in scene.saved.values())
