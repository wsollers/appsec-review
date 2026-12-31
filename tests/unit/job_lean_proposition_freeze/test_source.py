"""The code that the author of a statement gets to see."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, cast

from appsec_review.jobs.job_lean_proposition_freeze.source import read_source
from appsec_review.lean.determination.identity import SourceLocation, lines_sha256
from appsec_review.lean.determination.inventory import CodeLines
from tests.unit.lean_determination.examples import FUNCTIONS, PATH, Target, claim


def test_initial_values_are_shown_with_the_constructor_that_runs_them(tmp_path: Path) -> None:
    text = "\n".join(f"line {number};" for number in range(1, 50)) + "\n"
    (tmp_path / PATH).parent.mkdir(parents=True)
    (tmp_path / PATH).write_text(text)
    parse = next(row for row in FUNCTIONS if row.linkage_name == "parse")
    made = replace(parse, code_elsewhere=(CodeLines(PATH, 44, 45),), source_text_sha256=lines_sha256(
        text.encode(), parse.start_line or 0, parse.end_line or 0))
    target = Target(functions=tuple(made if row is parse else row for row in FUNCTIONS))
    row = claim(target, locations=(SourceLocation(PATH, 45, 45),))
    component = cast(Any, SimpleNamespace(graph=target.graph, manifest=target.manifest))
    shown = read_source(tmp_path, row, (), component, 200)
    assert [(item.start_line, item.end_line) for item in shown.excerpts][:2] == [(parse.start_line, parse.end_line), (44, 45)]
    assert shown.excerpts[1].text == "line 44;\nline 45;"
    small = read_source(tmp_path, row, (), component, (parse.end_line or 0) - (parse.start_line or 0) + 2)
    (tmp_path / PATH).unlink()
    assert read_source(tmp_path, row, (), component, 200, {PATH: text.encode()}) == shown
    assert any(item.startswith(f"code that {parse.qualified_name} contains ({PATH}:44-45)") for item in small.omitted)
