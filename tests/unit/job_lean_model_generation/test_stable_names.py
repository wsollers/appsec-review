"""A new or removed file leaves the names of everything else as they were."""

from __future__ import annotations

from pathlib import Path

import pytest

from appsec_review.lean.extract.library import Library
from tests.unit.job_lean_model_generation.test_boundary import Code

HEADER = "image size and 3\nlocal image head and 3\n"
USER = f"{HEADER}local own and 1\nnext call size head own\n"


def texts(folder: Path, files: dict[str, str]) -> dict[str, str]:
    """The model of each function, by its key in the inventory."""
    folder.mkdir()
    program = Code(folder, files, ("next",)).program
    library = Library(program.project, program.canonical)
    return {key: library.module(body).text for key, body in program.by_key.items()}


@pytest.mark.parametrize("name", ["a.c", "z.c"], ids=["first", "last"])
def test_one_more_file_that_uses_a_header_changes_no_other_model(tmp_path: Path, name: str) -> None:
    before = texts(tmp_path / "before", {"m.c": USER})
    after = texts(tmp_path / "after", {"m.c": USER, name: f"{HEADER}other call size head\n"})

    assert set(before) == {"size", "head@usr/include/lib.h", "own@m.c", "next"}
    assert before == {key: text for key, text in after.items() if key != "other"}


@pytest.mark.parametrize("line,variable", [
    ("local image head and 4", ""),
    ("local image head ir %r = load i32, ptr @count ; ret i32 %r", "count top internal global i32 0"),
], ids=["other-code", "own-variable"])
def test_copies_that_differ_are_named_after_their_files(tmp_path: Path, line: str, variable: str) -> None:
    other = line if variable else line.replace("4", "3")
    found = texts(tmp_path / "code", {"a.c": f"{line}\n{variable}\n", "m.c": f"{other}\n{variable}\nnext call head\n"})
    assert set(found) == {"head@a.c", "head@m.c", "next"} and "Model.m_c.head" in found["next"]


def test_two_functions_never_share_a_module(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="own in .* and own in .* would both be named Model.m_1_c.own"):
        texts(tmp_path / "code", {"m-1.c": "local own and 1\n", "m_1.c": "local own and 2\n"})
