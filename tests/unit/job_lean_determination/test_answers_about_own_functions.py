"""An answer about a function of the target was given for its code, so it ends when that code changes."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path

import pytest

from tests.unit.job_lean_determination.run import edited, run, target
from tests.unit.job_lean_determination.test_outside_answers import ATOI, CONFIRMED, NOT_SUPPORTED, agents, asked, relies_on
from tests.unit.job_lean_determination.test_rounds import given
from tests.unit.job_lean_statement_check.scene import SOURCE

OWN = replace(ATOI, symbol="unrelated")


@pytest.mark.parametrize("before,after", [("yes", "no"), ("no", "yes"), ("cannot_tell", "yes")])
@pytest.mark.parametrize("changed", [("unrelated",), ("unrelated", "parse")])
def test_an_answer_about_a_function_of_the_target_is_for_its_code(
    tmp_path: Path, before: str, after: str, changed: tuple[str, ...],
) -> None:
    first = run(tmp_path, given(target()), agents(lambda _: before), searched=relies_on(OWN), source=SOURCE)
    assert first.decided == {"V-1": CONFIRMED if before == "yes" else NOT_SUPPORTED}
    place = first.given.target
    for name in changed:
        place = edited(place, name)
    now = run(tmp_path, given(place), agents(lambda _: after), name="run-2", previous=[first.as_round()],
              searched=relies_on(OWN))
    assert now.decided == {"V-1": CONFIRMED if after == "yes" else NOT_SUPPORTED}


def test_a_change_elsewhere_does_not_end_the_answer(tmp_path: Path) -> None:
    first = run(tmp_path, given(target()), agents(), searched=relies_on(OWN), source=SOURCE)
    now = run(tmp_path, given(edited(first.given.target, "parse")), agents(), name="run-2",
              previous=[first.as_round()], searched=relies_on(OWN))
    assert (now.decided, asked(now)) == ({"V-1": CONFIRMED}, [])
