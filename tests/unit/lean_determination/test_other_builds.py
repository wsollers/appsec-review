"""A proof covers what one project compiles. Other projects of the target can compile the same files."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.contracts import validate_lean_document
from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import check_determination, refutation_obstacles
from appsec_review.lean.determination.component import Program
from appsec_review.lean.determination.identity import SourceLocation
from appsec_review.lean.determination.inventory import CodeLines
from appsec_review.lean.determination.model import ModelManifest, check_manifest
from appsec_review.lean.determination.other_builds import OtherBuild
from tests.unit.lean_determination.examples import (
    PATH,
    ROOT,
    Target,
    claim,
    closed,
    confirmed,
    freeze,
    refuted,
    sha,
    shared,
)
from tests.unit.lean_determination.test_acceptance import reopened
from tests.unit.lean_determination.test_upkeep import K, decided, planned

R, B = V.UndecidedReason, V.BuildComparisonResult
SCHEMA = "lean-model-manifest.schema.json"
READER = SourceLocation(PATH, 4, None, None, "read_u16", sha("line"))


def elsewhere(name: str | None = "parse", first: int | None = 11, result: B = B.DIFFERENT, **changes: Any) -> OtherBuild:
    """What the project in ``game`` compiles. By default it has other code for ``parse``."""
    row = OtherBuild("game", "unit-game", PATH, first, first + 9 if first else None, name,
                     (name,) if name in ("parse", "read_u16") else (), result,
                     None if result is B.SAME else "it compiles replacement headers", (PATH,))
    return replace(row, **changes)


WHOLE = elsewhere(None, None, B.NOT_COMPARED, reason="cmake does not find libzip", main_paths=())
OTHER = "project game compiles other code for {} in src/packet.cpp:{}: it compiles replacement headers"
UNKNOWN = "the code of project game for src/packet.cpp was not compared: cmake does not find libzip"
NOT_LOOKED = "nothing shows whether another project of the target compiles this code in another way"


@pytest.mark.parametrize("builds, subject, problem", [
    ((), None, None),
    (None, None, NOT_LOOKED),
    ((elsewhere(result=B.SAME),), None, None),
    ((elsewhere(),), "game", OTHER.format("parse", 11)),
    ((elsewhere("read_u16", 1),), "game", OTHER.format("read_u16", 1)),
    ((elsewhere("serve", 21),), None, None),
    ((elsewhere("parse_replacement", 12),), "game", OTHER.format("parse_replacement", 12)),
    ((elsewhere("parse", 311, function_ids=()),), "game", OTHER.format("parse", 311)),
    ((elsewhere("parse", 311, function_ids=()), elsewhere(result=B.SAME)), None, None),
    ((elsewhere("parse", source_path="src/other.cpp", function_ids=()),), None, None),
    ((elsewhere("Packet", source_path="src/other.cpp", code_elsewhere=(CodeLines(PATH, 14, 14),)),), "game",
     OTHER.format("Packet", 11).replace("packet.cpp", "other.cpp")),
    ((elsewhere("Packet", source_path="src/other.cpp", code_elsewhere=(CodeLines(PATH, 99, 99),)),), None, None),
    ((WHOLE,), "game", UNKNOWN),
    ((replace(WHOLE, source_path="src/other.h"),), None, None),
    ((replace(WHOLE, source_path="src/other.h", function_ids=("read_u16",)),), "game",
     UNKNOWN.replace("packet.cpp", "other.h")),
], ids=["no-other-project", "nothing-looked", "same", "different", "different-callee", "different-caller",
        "only-the-other-has-code-there", "found-by-name", "name-found-on-the-lines", "another-file",
        "compiled-into-another-file", "another-line-compiled-into-another-file",
        "file-not-compared", "other-file-not-compared", "header-of-a-callee-not-compared"])
def test_a_refutation_needs_every_project_to_have_the_code_that_was_proved(
        builds: tuple[OtherBuild, ...] | None, subject: str | None, problem: str | None) -> None:
    target = Target(builds=builds)
    row = claim(target)
    proposition = freeze(target, row)
    state = target.checked(row, proposition)
    result = refuted(target, row, proposition)
    assert check_determination(result, row, proposition, state) == ((problem,) if problem else ())
    assert check_determination(confirmed(target, row, proposition), row, proposition, state) == ()
    open_ = closed(reopened(result, R.OTHER_BUILD_NOT_COVERED, subject, remaining_effects=()))
    assert check_determination(open_, row, proposition, state) == (
        () if problem else ("nothing shows that the finding is other_build_not_covered",))


def test_code_of_another_project_counts_where_the_claim_also_covers_a_function_of_ours() -> None:
    """Lines 11 to 40 hold ``parse`` here, and further down a function that only the other project compiles."""
    target = Target(builds=(elsewhere("replacement", 32),))
    row = claim(target, locations=(SourceLocation(PATH, 11, 19, None, None, sha("lines")),))
    wide = claim(target, locations=(SourceLocation(PATH, 11, 40, None, None, sha("lines")),))
    for item, expected in ((row, False), (wide, True)):
        proposition = freeze(target, item)
        reasons = {found.reason for found in refutation_obstacles(item, proposition, target.checked(item, proposition))}
        assert (R.OTHER_BUILD_NOT_COVERED in reasons) is expected


@pytest.mark.parametrize("mains, problem", [
    ((PATH,), None),
    ((PATH, "game/main.cpp"), "its main function in game/main.cpp belongs to no program of the contract"),
    ((), "no program of it is known, so nothing shows what calls that code"),
], ids=["program-of-the-contract", "own-program", "library-only"])
def test_the_callers_in_a_project_with_the_same_code_have_to_be_known(mains: tuple[str, ...], problem: str | None) -> None:
    rows = tuple(elsewhere(name, first, B.SAME, main_paths=mains) for name, first in (("parse", 11), ("read_u16", 1)))
    target = Target(builds=rows)
    row = claim(target)
    proposition = freeze(target, row)
    state = target.checked(row, proposition)
    result = refuted(target, row, proposition)
    expected = (f"project game has the same code, and {problem}",) if problem else ()
    assert check_determination(result, row, proposition, state) == expected
    open_ = closed(reopened(result, R.CALLERS_NOT_COVERED, "game", remaining_effects=()))
    assert (check_determination(open_, row, proposition, state) == ()) is bool(problem)
    # read_u16 needs nothing from its callers.
    row = claim(target, locations=(READER,))
    proposition = freeze(target, row, function_id="read_u16")
    assert check_determination(refuted(target, row, proposition), row, proposition,
                               target.checked(row, proposition)) == ()


@pytest.mark.parametrize("builds, problem", [
    ((elsewhere("net::Buffer::add", 41, function_ids=("buffer_add",)),), OTHER.format("net::Buffer::add", 41)),
    (None, NOT_LOOKED),
    ((elsewhere("net::Buffer::add", 41, B.SAME, function_ids=("buffer_add",)),), None),
    ((elsewhere("net::Buffer::add", 41, B.SAME, function_ids=("buffer_add",), main_paths=("game/main.cpp",)),),
     "project game has the same code, and its main function in game/main.cpp belongs to no program of the contract"),
], ids=["different", "nothing-looked", "same", "same-with-another-program"])
def test_a_shared_fact_needs_the_functions_of_the_other_contract_to_be_the_same_in_every_project(
        builds: tuple[OtherBuild, ...] | None, problem: str | None) -> None:
    target = shared(buffers={"builds": builds})
    row = claim(target)
    proposition = freeze(target, row)
    state = target.checked(row, proposition)
    found = [(item.reason, item.text) for item in refutation_obstacles(row, proposition, state)]
    assert found == ([(R.INTERNAL_FACT_NOT_PROVED, f"contract buffers, whose functions keep buffer-count: {problem}")]
                     if problem else [])


@pytest.mark.parametrize("before, after, reopens", [
    ((elsewhere(result=B.SAME),), (elsewhere(result=B.SAME, start_line=15, end_line=30),), False),
    ((elsewhere(result=B.SAME),), (elsewhere(),), True),
    ((), (WHOLE,), True),
    ((), (elsewhere("serve", 21),), False),
    ((), None, True),
    ((elsewhere(result=B.SAME),), (elsewhere(result=B.SAME, main_paths=(PATH, "game/main.cpp")),), True),
], ids=["only-lines-moved", "now-different", "new-project", "unused-function", "no-longer-looked", "new-program"])
def test_a_change_in_another_project_reopens_a_refutation(
        before: tuple[OtherBuild, ...], after: tuple[OtherBuild, ...] | None, reopens: bool) -> None:
    one = Target(builds=before)
    row = planned(decided(one), one.changed("two", builds=after)).claims[0]
    assert [item.kind for item in row.decision.changes] == ([K.OTHER_BUILDS] if reopens else [])
    assert row.outcome is (V.Outcome.UNDECIDED if reopens else V.Outcome.REFUTED)


def test_a_result_names_the_project_that_was_analysed() -> None:
    target = Target(project="server", programs=(Program("server", PATH, True, None),), builds=(elsewhere(),))
    row = claim(target)
    result = confirmed(target, row, freeze(target, row))
    assert result.build and result.build.project == "server"
    closed(result)
    old = target.manifest.to_dict()
    del old["other_builds"], old["build"]["project"]
    read = ModelManifest.from_mapping(old)
    assert (read.other_builds, read.build.project) == (None, None)


@pytest.mark.parametrize("change, problem", [
    ({"qualified_name": None}, "needs end_line"),
    ({"end_line": 10}, "needs end_line"),
    ({"start_line": None, "end_line": None, "qualified_name": None}, "is not_compared for a whole file"),
    ({"reason": None}, "is null exactly if the code is the same"),
    ({"qualified_name": None, "start_line": None, "end_line": None, "result": "not_compared",
      "code_elsewhere": [{"source_path": PATH, "start_line": 1, "end_line": 1}]}, "is empty for a whole file"),
    ({"result": "same"}, "is null exactly if the code is the same"),
    ({"result": "same", "reason": None, "function_ids": []}, "names the functions that have the same code"),
], ids=["no-name", "ends-before-it-starts", "whole-file-compared", "whole-file-elsewhere", "no-reason", "reason-for-same", "same-as-nothing"])
def test_a_row_says_what_was_compared_with_what(change: dict[str, Any], problem: str) -> None:
    raw = Target(builds=(elsewhere(), WHOLE)).manifest.to_dict()
    assert validate_lean_document(SCHEMA, raw, ROOT) == []
    assert ModelManifest.from_mapping(raw).to_dict() == raw
    wrong = {**raw, "other_builds": [{**raw["other_builds"][0], **change}]}
    with pytest.raises(ValueError, match=problem):
        ModelManifest.from_mapping(wrong)
    if change != {"end_line": 10}:
        assert validate_lean_document(SCHEMA, wrong, ROOT)


def test_a_row_names_only_functions_of_the_manifest() -> None:
    target = Target(builds=(elsewhere(function_ids=("parse", "gone")),))
    assert check_manifest(target.manifest, target.contract) == (
        "the code of project game at parse in src/packet.cpp:11 was compared with unknown function gone",)
