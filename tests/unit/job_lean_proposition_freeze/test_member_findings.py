"""What the expected answer to each made-up finding about members and data without a value leads to.

The findings and what is expected of them were written before any model was asked.
"""
from __future__ import annotations

import json
from pathlib import Path
import re
from typing import Any

import pytest

from appsec_review.lean.determination.acceptance import refutation_obstacles
from appsec_review.lean.determination.identity import lines_sha256
from appsec_review.lean.determination.inventory import FunctionFingerprint
from appsec_review.lean.determination.model import CallPlace, UncheckedLimit
from appsec_review.lean.determination.vocabulary import LimitAccess, ModelErrorKind, UndecidedReason as Reason
from tests.unit.lean_determination import examples
from tests.unit.lean_determination.examples import PATH, claim, function

from .run import Bench, Model, answer

ROWS: list[dict[str, Any]] = json.loads(
    Path(examples.__file__).with_name("member_findings.json").read_text(encoding="utf-8"))["findings"]
OPENING = re.compile(r"^(?:static )?\w+ (\w+)\(.*\)$")


def functions(lines: list[str]) -> tuple[FunctionFingerprint, ...]:
    """Each function of the source. Its text goes from its name to the next brace in the first column."""
    found = [(match[1], number, number + lines[number - 1:].index("}"))
             for number, line in enumerate(lines, 1) if (match := OPENING.match(line))]
    text = ("\n".join(lines) + "\n").encode()
    return tuple(function(name, start, name, tuple(other for other, _, _ in found if other != name and any(
        f"{other}(" in line for line in lines[start:end])), end_line=end,
        source_text_sha256=lines_sha256(text, start, end)) for name, start, end in found)


def limits(rows: tuple[FunctionFingerprint, ...], lines: list[str]) -> tuple[UncheckedLimit, ...]:
    """The copy inside the helper, which gets a pointer into a member and a length that is not fixed."""
    helper, entry = rows
    inside = next(number for number in range(helper.start_line, helper.end_line) if "memcpy(" in lines[number - 1])
    call = next(number for number in range(entry.start_line, entry.end_line)
                if f"{helper.linkage_name}(" in lines[number - 1])
    return (UncheckedLimit(PATH, inside, None, LimitAccess.LIBRARY_CALL, CallPlace(PATH, call)),)


@pytest.mark.parametrize("row", ROWS, ids=lambda row: row["finding_id"])
def test_the_expected_answer_gets_a_statement_that_dismisses_only_what_the_model_can_see(
        repository: Bench, row: dict[str, Any]) -> None:
    lines, wanted = row["source"], row["expected"]
    rows = functions(lines)
    entry = rows[-1].linkage_name
    target = repository.target("\n".join(lines) + "\n", needs=("readable(p, n.toNat)", "writable(out, cap.toNat)"))
    target = type(target)(target.name, rows, root=target.root, commit=target.commit, needs=target.needs,
                          scope=(entry,), called=(entry,), faults=tuple(sorted(ModelErrorKind)),
                          limits=limits(rows, lines) if len(rows) == 2 else ())
    about = claim(target, cwe=None, hint=None, title=row["title"], statement=row["statement"])
    model = Model([answer(entry, **{name: wanted[name] for name in (
        "template", "ensures", "error_kinds", "failure_classes")})])
    outcome = repository.freeze(target, [about], model)
    assert [item.result for item in outcome.row().tries] == ["frozen"], outcome.row().explanation
    frozen = outcome.frozen["V-1"]
    reasons = {item.reason for item in refutation_obstacles(about, frozen, target.checked(about, frozen))}
    why = wanted["not_dismissed_because"]
    # ``USED_PART_NOT_CHECKED`` is about the contract: it says how much fits into ``out``, not how much is in it.
    assert reasons & {Reason.MEMBER_BOUNDS_NOT_CHECKED, Reason.ELEMENT_BOUNDS_NOT_CHECKED,
                      Reason.UNSET_DATA_NOT_COVERED} == ({why} if why else set())
