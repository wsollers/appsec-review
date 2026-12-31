"""What is checked before and after the comparison library is asked."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.container_runtime.executor import CommandOutcome, ImageMismatchError
from appsec_review.jobs.job_lean_correspondence import comparing
from appsec_review.jobs.job_lean_correspondence.comparing import Images, LibraryComparisons, copy_compiled
from appsec_review.jobs.job_lean_correspondence.correspond import ImageNotUsable, ModelMismatch
from appsec_review.lean.contracts import LEAN_IMAGE_TAG_DEFAULT
from appsec_review.lean.determination.identity import OutsideSource
from appsec_review.lean.extract.library import LeanBuildError
from appsec_review.lean.fleet import LEAN_FLEET_ENV
from appsec_review.lean.images import native_catalog
from appsec_review.lean.runner import LeanContainerRunner
from tests.unit.job_lean_correspondence.fakes import HARNESS, state_of
from tests.unit.lean.fake_fleet import Fleet
from tests.unit.lean_determination.examples import Target


def test_only_compiled_modules_are_copied(tmp_path: Path) -> None:
    out = tmp_path / "made" / "out" / "Model"
    out.mkdir(parents=True)
    for name in ("F.olean", "F.stamp", "F.txt"):
        (out / name).write_text(name)
    (out / "Link.olean").symlink_to(out / "F.olean")

    assert copy_compiled(tmp_path / "made", tmp_path / "mine") == 1
    assert sorted(path.name for path in (tmp_path / "mine").rglob("*.*")) == ["F.olean", "F.stamp"]
    assert copy_compiled(tmp_path / "missing", tmp_path / "mine") == 0


def test_a_function_is_compared_only_with_the_model_the_manifest_names(monkeypatch: pytest.MonkeyPatch) -> None:
    state = state_of(Target())
    parse, read = (next(row for row in state.manifest.functions if row.function_id == name)
                   for name in ("parse", "read_u16"))
    program: Any = SimpleNamespace(by_key={parse.key: ("src/packet.cpp", "parse")})
    comparisons = LibraryComparisons(state, HARNESS, program,
                                     SimpleNamespace(library=None), Images())  # type: ignore[arg-type]

    monkeypatch.setattr(comparing, "model_digest", lambda *_: parse.model_sha256)
    assert comparisons.key(parse) == ("src/packet.cpp", "parse")
    with pytest.raises(ModelMismatch, match="the saved capture has no function"):
        comparisons.key(read)
    monkeypatch.setattr(comparing, "model_digest", lambda *_: "0" * 64)
    with pytest.raises(ModelMismatch, match="another model than the manifest names"):
        comparisons.key(parse)


@pytest.mark.parametrize("image, expected, reason", [
    (CommandOutcome(0, b"sha256:" + b"0" * 64, b""), ImageNotUsable, "digest mismatch for tool-native-cpp"),
    (CommandOutcome(1, b"", b""), ImageNotUsable, "not locally available: tool-native-cpp"),
    (CommandOutcome(0, b"not an image ID", b""), LeanBuildError, "Lean did not run"),
], ids=["another-image", "no-image", "other-failure"])
def test_an_image_that_cannot_be_used_is_told_from_other_failures(
        tmp_path: Path, image: CommandOutcome, expected: type[Exception], reason: str) -> None:
    images, work = Images(), tmp_path / "work"
    (work / "target").mkdir(parents=True)
    catalog = native_catalog(Path.cwd(), OutsideSource("tool-native-cpp:made-up", "1" * 64))
    tool = catalog.tool("tool-native-cpp").executable

    def executor(_catalog: Any, run_root: Path) -> Any:
        made = comparing._RecordingExecutor(catalog, run_root, lambda _: None, images)
        made.runner = lambda *_: image
        return made

    lean = LeanContainerRunner(repository_root=Path.cwd(), run_root=tmp_path, tool_id="tool-native-cpp",
                               executor_factory=executor)

    def compare(*_: Any) -> Any:
        done = lean.execute((tool, "--version"), target_mount_dir=work / "target", scratch_dir=work)
        raise LeanBuildError(f"Lean did not run: {done.error_detail or done.status}")

    comparisons = LibraryComparisons(state_of(Target()), HARNESS, SimpleNamespace(),  # type: ignore[arg-type]
                                     SimpleNamespace(compare=compare), images)

    with pytest.raises(expected, match=reason):
        comparisons.compare("src/packet.cpp", ["parse"], {})


def test_a_fleet_that_gives_no_result_says_nothing_about_the_model(tmp_path: Path,
                                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    fleet, images, work = Fleet(tmp_path / "fleet"), Images(), tmp_path / "work"
    fleet.plan(raises="no server is running")
    monkeypatch.setenv(LEAN_FLEET_ENV, str(fleet.folder))
    (work / "target").mkdir(parents=True)
    pinned = {"images": {LEAN_IMAGE_TAG_DEFAULT: "sha256:" + "4" * 64}}
    lean = LeanContainerRunner(
        repository_root=Path.cwd(), run_root=tmp_path, resolved_config={"configuration_host_pins": {"document": pinned}},
        executor_factory=lambda catalog, root: comparing._RecordingFleetExecutor(catalog, root, lambda _: None, images))

    def compare(*_: Any) -> Any:
        done = lean.execute(("/opt/lean/bin/lean", "--version"), target_mount_dir=work / "target", scratch_dir=work)
        raise LeanBuildError(f"Lean did not run: {done.status}")

    comparisons = LibraryComparisons(state_of(Target()), HARNESS, SimpleNamespace(),  # type: ignore[arg-type]
                                     SimpleNamespace(compare=compare), images)

    with pytest.raises(ImageNotUsable, match="no server is running"):
        comparisons.compare("src/packet.cpp", ["parse"], {})


def test_an_image_failure_that_was_overcome_is_not_blamed_for_a_later_one() -> None:
    images = Images()

    def compare(*_: Any) -> Any:
        raise LeanBuildError("another failure")

    comparisons = LibraryComparisons(state_of(Target()), HARNESS, SimpleNamespace(),  # type: ignore[arg-type]
                                     SimpleNamespace(compare=compare), images)
    images.fault = str(ImageMismatchError("local image digest mismatch"))

    with pytest.raises(LeanBuildError, match="another failure"):
        comparisons.compare("src/packet.cpp", ["parse"], {})
