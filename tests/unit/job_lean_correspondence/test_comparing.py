"""What is checked before and after the comparison library is asked."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.jobs.job_lean_correspondence import comparing
from appsec_review.jobs.job_lean_correspondence.comparing import CheckedBuild, LibraryComparisons, copy_compiled
from appsec_review.jobs.job_lean_correspondence.correspond import ModelMismatch
from appsec_review.lean.extract.library import LeanBuild, LeanBuildError
from tests.unit.job_lean_correspondence.fakes import HARNESS, state_of
from tests.unit.lean_determination.examples import Target

DRIVER = ("lean", "--run", "/scratch/src/Driver.lean")


@pytest.mark.parametrize("argv, answers, refused", [
    (DRIVER, "0 ok 1\n1 ok 2\n", False),
    (DRIVER, "0 ok 1\n", True),
    (("lean", "-o", "Other.olean"), "", False),
], ids=["complete", "cut-short", "other-command"])
def test_a_run_of_the_models_must_answer_every_input(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                     argv: tuple[str, ...], answers: str, refused: bool) -> None:
    done = SimpleNamespace(status="timeout", stdout="", stderr="killed")
    monkeypatch.setattr(LeanBuild, "run", lambda self, argv: done)
    (tmp_path / "cases0.txt").write_text("0 f 1\n1 f 2\n")
    (tmp_path / "model0.txt").write_text(answers)
    build = CheckedBuild.__new__(CheckedBuild)
    build.folder = tmp_path

    if refused:
        with pytest.raises(LeanBuildError, match="left 1 inputs without a result"):
            build.run(argv)
    else:
        assert build.run(argv) is done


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
    comparisons = LibraryComparisons(state, HARNESS, program, SimpleNamespace(library=None))  # type: ignore[arg-type]

    monkeypatch.setattr(comparing, "model_digest", lambda *_: parse.model_sha256)
    assert comparisons.key(parse) == ("src/packet.cpp", "parse")
    with pytest.raises(ModelMismatch, match="the saved capture has no function"):
        comparisons.key(read)
    monkeypatch.setattr(comparing, "model_digest", lambda *_: "0" * 64)
    with pytest.raises(ModelMismatch, match="another model than the manifest names"):
        comparisons.key(parse)
