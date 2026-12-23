"""What is checked before and after the comparison library is asked."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.jobs.job_lean_correspondence import comparing
from appsec_review.jobs.job_lean_correspondence.comparing import LibraryComparisons, copy_compiled
from appsec_review.jobs.job_lean_correspondence.correspond import ModelMismatch
from tests.unit.job_lean_correspondence.fakes import HARNESS, state_of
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
    comparisons = LibraryComparisons(state, HARNESS, program, SimpleNamespace(library=None))  # type: ignore[arg-type]

    monkeypatch.setattr(comparing, "model_digest", lambda *_: parse.model_sha256)
    assert comparisons.key(parse) == ("src/packet.cpp", "parse")
    with pytest.raises(ModelMismatch, match="the saved capture has no function"):
        comparisons.key(read)
    monkeypatch.setattr(comparing, "model_digest", lambda *_: "0" * 64)
    with pytest.raises(ModelMismatch, match="another model than the manifest names"):
        comparisons.key(parse)
