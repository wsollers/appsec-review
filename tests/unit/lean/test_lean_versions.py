"""How often Lean is asked for its version."""
from __future__ import annotations

from contextlib import nullcontext
from pathlib import Path

import pytest

from appsec_review.container_runtime.executor import CommandOutcome, ContainerExecutor, ImageMismatchError
from appsec_review.lean import images
from appsec_review.lean.extract.library import LeanBuildError
from appsec_review.lean.images import LeanVersions
from appsec_review.lean.runner import LeanContainerRunner
from appsec_review.signing.images import ImageSignatureVerifier

ROOT = Path(__file__).resolve().parents[3]
ONE, TWO = "1" * 64, "2" * 64


@pytest.fixture(autouse=True)
def _no_real_lean_runs(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(images, "lean_lock", nullcontext)


class _AnyImage(ImageSignatureVerifier):
    def __init__(self) -> None:
        pass

    def verify(self, image_id: str, *, reference: str | None = None) -> None:
        return None


class _Docker:
    """Answers for Docker, and counts the containers."""

    def __init__(self) -> None:
        self.image, self.exit_code, self.started = ONE, 0, 0

    def __call__(self, argv: tuple[str, ...], timeout: float, *_: object) -> CommandOutcome:
        if argv[:3] == ("docker", "image", "inspect"):
            return CommandOutcome(0, f"sha256:{self.image}".encode(), b"")
        self.started += argv[1] == "run"
        return CommandOutcome(self.exit_code, f"Lean of {self.image[0]}\n".encode(), b"")


def _runner(folder: Path, docker: _Docker, pin: str = "") -> LeanContainerRunner:
    pins = {"configuration_host_pins": {"document": {"images": {"appsec-review/tool-lean:4.37.1": f"sha256:{pin}"}}}}
    return LeanContainerRunner(
        repository_root=ROOT, run_root=folder, resolved_config=pins if pin else None,
        executor_factory=lambda catalog, root: ContainerExecutor(catalog, root, runner=docker,
                                                                image_verifier=_AnyImage()))


def test_lean_is_asked_once_for_each_image(tmp_path: Path) -> None:
    docker, versions = _Docker(), LeanVersions()

    found = [versions.of(_runner(tmp_path / name, docker), tmp_path / name / "version") for name in ("a", "b")]

    assert docker.started == 1 and found[0] == found[1]
    assert (found[0].version, found[0].sha256) == ("Lean of 1", ONE)
    docker.image = TWO
    assert versions.of(_runner(tmp_path / "c", docker), tmp_path / "c" / "version").sha256 == TWO
    assert docker.started == 2


def test_a_known_version_does_not_help_an_image_that_is_not_the_pinned_one(tmp_path: Path) -> None:
    docker, versions = _Docker(), LeanVersions()
    versions.of(_runner(tmp_path, docker), tmp_path / "version")

    with pytest.raises(ImageMismatchError):
        versions.of(_runner(tmp_path, docker, TWO), tmp_path / "version")


def test_a_failed_question_is_asked_again(tmp_path: Path) -> None:
    docker, versions = _Docker(), LeanVersions()
    docker.exit_code = 1
    with pytest.raises(LeanBuildError, match="did not report its version"):
        versions.of(_runner(tmp_path, docker), tmp_path / "version")
    docker.exit_code = 0

    assert versions.of(_runner(tmp_path, docker), tmp_path / "version").version == "Lean of 1"
    assert docker.started == 2
