"""An agreement on the code as recorded still counts after a later change of the code."""
from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import correspondence_use
from appsec_review.lean.determination.bundle import (
    INDEX_NAME, BundleIndex, RoundBundle, check_bundle, load_bundle, recorded_clearances, recorded_disagreements, save_bundle)
from appsec_review.lean.determination.disagreements import KnownDisagreements, OwnModel
from appsec_review.lean.determination.model import ModelDisagreement
from appsec_review.storage.atomic import canonical_json
from tests.unit.lean_determination.examples import (
    Target, claim, closed, confirmed, finished, follows, freeze, function, seen, sha, tool)
from tests.unit.lean_determination.test_disagreements import answering, parts
from tests.unit.lean_determination.test_disagreements_changed_code import SERVE

BOTH = ("parse", "read_u16")
NEW_TEXT = {"rewritten": BOTH}
TRANSLATOR = {"translator": tool("translator", "2"), **NEW_TEXT}
SUPPORT = {"support": tool("support", "2"), **NEW_TEXT}
TEST = {"harness": "another test program"}
FIXES = pytest.mark.parametrize("fix", [TRANSLATOR, SUPPORT, TEST], ids=["translator", "support", "test-program"])
CHANGES = pytest.mark.parametrize("read, parse", [(1, 0), (0, 1), (1, 1)], ids=["called-code", "own-code", "both"])


def target(name: str, read: int = 0, parse: int = 0, **more: Any) -> Target:
    layout = more.pop("layout", {})
    return Target(name=name, functions=(
        function("read_u16", 1, f"read {read}", **layout), function("parse", 11, f"parse {parse}", ("read_u16",)), SERVE), **more)


class Rounds:
    """Rounds that are each saved and loaded again. The first one finds that parse and its model differ."""

    def __init__(self, folder: Any, kind: V.DisagreementKind = V.DisagreementKind.DIFFERS) -> None:
        self.folder, first = folder, target("one")
        self.item = seen(first, kind=kind)
        self.bundles: list[RoundBundle] = []
        self.targets: list[Target] = []
        self.add(first, self.item)

    def add(self, now: Target, *found: ModelDisagreement) -> RoundBundle:
        row, last = claim(now), self.bundles[-1] if self.bundles else None
        statement = freeze(now, row)
        result = confirmed(now, row, statement)
        bundle = finished(now, (row,), (statement,), (follows(result, last) if last else result,), last)
        path = self.folder / str(len(self.bundles))
        self.bundles.append(load_bundle(path, save_bundle(path, replace(bundle, disagreements=found)).sha256))
        self.targets.append(now)
        return self.bundles[-1]

    def agree(self, name: str, read: int = 0, parse: int = 0, functions: tuple[str, ...] | None = BOTH, **more: Any) -> list[str]:
        """A further round in which the input agreed, and the models that are still held back in it."""
        problem = {"problem": more.pop("problem")} if "problem" in more else {}
        now = answering(target(name, read, parse, earlier=self.targets[-1], **more), self.item, functions=functions, **problem)
        left = self.left(now)
        self.add(now)
        return left

    def known(self, now: Target) -> KnownDisagreements:
        last = self.bundles[-1:]
        return KnownDisagreements.of(recorded_disagreements(last), parts(now, *now.beside), recorded_clearances(last))

    def left(self, now: Target) -> list[str]:
        known = self.known(now)
        return [name for name in BOTH if known.against(now.manifest.function(name), now.graph)]


@FIXES
@CHANGES
def test_a_correction_lasts_when_the_code_changes_later(tmp_path: Any, fix: dict[str, Any], read: int, parse: int) -> None:
    rounds = Rounds(tmp_path)
    assert rounds.agree("two", **fix) == []
    assert rounds.agree("three", read, parse, **fix) == []
    assert rounds.agree("four", read, parse, **fix) == []
    assert rounds.agree("five", 2 * read, 2 * parse, **fix) == []
    assert recorded_disagreements(rounds.bundles[-1:]) == (rounds.item,)


@CHANGES
@pytest.mark.parametrize("listed", [None, ("parse",), ("read_u16",), ("serve",)], ids=["no-list", "parse", "read", "neither"])
def test_only_functions_that_the_agreeing_run_lists_are_remembered(
        tmp_path: Any, listed: tuple[str, ...] | None, read: int, parse: int) -> None:
    rounds = Rounds(tmp_path)
    assert rounds.agree("two", functions=listed, **TRANSLATOR) == []
    changed = {"read_u16": read, "parse": parse}
    assert rounds.agree("three", read, parse, **TRANSLATOR) == [
        name for name in BOTH if name not in (listed or ()) and not changed[name]]


@CHANGES
@pytest.mark.parametrize("answer, left", [
    ({"functions": ("parse",)}, ["read_u16"]), ({"functions": None}, ["read_u16"]), ({"problem": "no"}, [*BOTH])],
    ids=["parse-only", "no-list", "does-not-fit"])
def test_the_input_must_still_agree_and_the_function_must_run(
        tmp_path: Any, answer: dict[str, Any], left: list[str], read: int, parse: int) -> None:
    rounds = Rounds(tmp_path)
    assert rounds.agree("two", **TRANSLATOR) == []
    if "problem" in answer:
        answer = {"functions": None, **answer}
    assert rounds.agree("three", read, parse, **answer, **TRANSLATOR) == left
    assert rounds.left(target("four", 2 * read, 2 * parse, earlier=rounds.targets[-1], **TRANSLATOR)) == [*BOTH]


@pytest.mark.parametrize("first, later, left", [
    (TRANSLATOR, {**TRANSLATOR, "translator": tool("translator", "3")}, []),
    (TRANSLATOR, {**TRANSLATOR, **SUPPORT}, ["parse"]),
    (TRANSLATOR, {}, ["parse"]),
    (SUPPORT, {**SUPPORT, "rewritten": ("read_u16",)}, ["parse"]),
    (TRANSLATOR, {**TRANSLATOR, **TEST}, []),
    (TEST, {"harness": "a third one"}, ["parse"]),
    (TEST, {}, ["parse"]),
    ({**TRANSLATOR, **TEST}, TRANSLATOR, ["parse"]),
    ({**TRANSLATOR, **TEST}, {**TRANSLATOR, **TEST}, []),
    (TRANSLATOR, {**TRANSLATOR, "layout": {"types_sha256": sha("another layout")}}, []),
], ids=["translator-same-text", "support-library", "first-translator", "other-text", "other-test", "third-test",
        "first-test", "both-then-first-test", "both-kept", "callee-other-types"])
def test_what_changes_together_with_the_code(tmp_path: Any, first: dict[str, Any], later: dict[str, Any], left: list[str]) -> None:
    """Only the same text counts, and after a corrected test program only the same one."""
    rounds = Rounds(tmp_path)
    assert rounds.agree("two", **first) == []
    now = answering(target("three", 1, 0, earlier=rounds.targets[-1], **later), rounds.item, functions=BOTH)
    assert rounds.left(now) == left
    text = rounds.known(now).explain(rounds.item, now.manifest.function("parse"), now.graph) if left else ""
    assert ("An earlier round had ended this for parse" in text) == bool(left)


def test_a_support_library_that_was_edited_later_needs_its_own_agreement_on_the_old_code(tmp_path: Any) -> None:
    rounds, both = Rounds(tmp_path), {**TRANSLATOR, **SUPPORT}
    assert rounds.agree("two", **TRANSLATOR) == []
    assert rounds.agree("three", **both) == []
    assert rounds.agree("four", 1, 0, **both) == []
    assert rounds.agree("five", 1, 0, **TRANSLATOR) == []
    assert rounds.agree("six", 1, 0) == ["parse"]


def test_an_agreement_on_other_code_leaves_nothing_behind(tmp_path: Any) -> None:
    """parse itself has not changed, but nobody knows whether the old read_u16 would agree as well."""
    rounds = Rounds(tmp_path)
    assert rounds.agree("two", 1, 0, **TRANSLATOR) == ["parse"]
    assert recorded_clearances(rounds.bundles) == ()
    assert rounds.agree("three", 2, 0, **TRANSLATOR) == ["parse"]
    assert rounds.agree("four", 0, 0, **TRANSLATOR) == []
    assert rounds.agree("five", 2, 0, **TRANSLATOR) == []


def test_an_agreement_of_the_recorded_model_leaves_nothing_behind(tmp_path: Any) -> None:
    rounds = Rounds(tmp_path)
    assert rounds.agree("two") == [*BOTH]
    assert recorded_clearances(rounds.bundles) == ()


def test_a_later_difference_counts_as_ever(tmp_path: Any) -> None:
    rounds = Rounds(tmp_path)
    rounds.agree("two", **TRANSLATOR)
    three = target("three", 1, 0, earlier=rounds.targets[-1], **TRANSLATOR)
    rounds.add(answering(three, rounds.item, functions=BOTH), seen(three))
    assert rounds.agree("four", 1, 0, **TRANSLATOR) == [*BOTH]


def test_an_open_result_ends_with_any_new_model_and_later_with_the_remembered_one(tmp_path: Any) -> None:
    rounds = Rounds(tmp_path, V.DisagreementKind.NO_MATCHING_RUN)
    assert rounds.agree("two", **TEST) == []
    assert rounds.agree("three", 0, 1, **TEST) == []
    assert rounds.agree("four", 0, 1) == ["read_u16"]


@pytest.mark.parametrize("theirs, left", [({}, []), ({"rewritten": ("read_u16",)}, ["parse"])], ids=["same-text", "other-text"])
def test_an_agreement_counts_in_another_contract_only_for_the_same_text(
        tmp_path: Any, theirs: dict[str, Any], left: list[str]) -> None:
    """The other contract models both functions as well, but no comparison of its own ran the input."""
    def other(name: str, read: int = 0) -> Target:
        return target(name, read, component="other", **{**TRANSLATOR, **theirs})

    rounds = Rounds(tmp_path)
    before = other("one", 1)
    assert [bool(rounds.known(replace(rounds.targets[0], beside=(before,))).against(
        before.manifest.function(name), before.graph)) for name in BOTH] == [True, True]
    rounds.agree("two", **TRANSLATOR)
    second = other("three", 1)
    three = replace(answering(target("three", 1, 0, earlier=rounds.targets[-1], **TRANSLATOR), rounds.item, functions=BOTH),
                    beside=(second,))
    known = rounds.known(three)
    assert not any(known.against(three.manifest.function(name), three.graph) for name in BOTH)
    assert [name for name in BOTH if known.against(second.manifest.function(name), second.graph)] == left


def test_the_same_agreement_is_kept_once_with_the_round_that_had_it_first(tmp_path: Any) -> None:
    rounds = Rounds(tmp_path)
    for name in ("two", "three", "four"):
        rounds.agree(name, **TRANSLATOR)
    row, = recorded_clearances(rounds.bundles[-1:])
    assert (row.round_id, row.disagreement) == ("round-two", rounds.item.ref.sha256)
    assert row.functions == tuple(OwnModel.of(rounds.targets[1].manifest.function(name)) for name in BOTH)
    assert [(len(item.clearances), len(item.kept_clearances)) for item in rounds.bundles] == [(0, 0), (1, 0), (0, 1), (0, 1)]


def test_a_decision_names_the_comparison_that_it_relies_on(tmp_path: Any) -> None:
    rounds = Rounds(tmp_path)

    def named(now: Target) -> dict[str, list[Any]]:
        state = replace(now.state, disagreements=rounds.known(now))
        return {name: [(row.disagreement, row.record) for row in correspondence_use(name, state).ended] for name in BOTH}

    def answered(name: str, read: int = 0) -> Target:
        return answering(target(name, read, earlier=rounds.targets[-1], **TRANSLATOR), rounds.item, functions=BOTH)

    digest, two = rounds.item.ref.sha256, answered("two")
    second = two.compared.correspondences["parse"].ref
    assert named(two) == {name: [(digest, second)] for name in BOTH}
    rounds.add(two)
    three = answered("three", 1)
    third = three.compared.correspondences["parse"].ref
    assert third != second
    assert named(three) == {"parse": [(digest, second)], "read_u16": [(digest, third)]}
    assert named(target("three", 1, earlier=two, **TRANSLATOR)) == {name: [] for name in BOTH}


# -- the saved list

def edited(rounds: Rounds, change: Any) -> RoundBundle:
    """The last bundle, loaded again after ``change`` edited its list."""
    path = rounds.folder / str(len(rounds.bundles) - 1) / INDEX_NAME
    raw = json.loads(path.read_bytes())
    change(raw)
    path.parent.chmod(0o755)
    path.chmod(0o644)
    path.write_bytes(canonical_json(raw))
    return load_bundle(path.parent, sha(path.read_bytes().decode()))


@pytest.mark.parametrize("key", ["parse", "_ZN9CSnapshot8DataSizeEv", "_ZL3fooi@src/engine/a b.cpp"])
def test_the_saved_lists_follow_the_schema_with_the_names_of_real_functions(tmp_path: Any, key: str) -> None:
    rounds = Rounds(tmp_path)
    for name, read in (("two", 0), ("three", 1)):
        rounds.agree(name, read, **TRANSLATOR)
        raw = json.loads((tmp_path / str(len(rounds.bundles) - 1) / INDEX_NAME).read_bytes())
        (listed,) = raw["clearances" if name == "two" else "kept_clearances"]
        listed["functions"][0]["key"] = key
        assert key in str(closed(BundleIndex.from_mapping(raw)))


def test_without_the_list_the_difference_counts(tmp_path: Any) -> None:
    rounds = Rounds(tmp_path)
    rounds.agree("two", **TRANSLATOR)
    rounds.bundles[-1] = edited(rounds, lambda raw: raw.pop("clearances"))
    assert rounds.agree("three", 1, 0, **TRANSLATOR) == ["parse"]


@pytest.mark.parametrize("change", [
    lambda raw: raw.update(clearances=None),
    lambda raw: raw["clearances"][0].pop("functions"),
    lambda raw: raw["clearances"][0]["functions"].clear(),
    lambda raw: raw["clearances"][0]["functions"][0].update(model_text_sha256=sha("another text")),
    lambda raw: raw["clearances"][0].update(test_sha256=sha("another test program")),
    lambda raw: raw["clearances"][0].update(disagreement=sha("another one")),
    lambda raw: raw["clearances"][0].update(round_id="round-one"),
    lambda raw: raw.update(kept_clearances=raw["clearances"]),
    lambda raw: raw.update(kept_clearances=[{**raw["clearances"][0], "round_id": "round-0", "disagreement": sha("another one")}]),
], ids=["null", "no-functions", "empty", "text", "test", "disagreement", "round", "kept-from-this-round", "kept-without-it"])
def test_a_damaged_list_is_refused(tmp_path: Any, change: Any) -> None:
    rounds = Rounds(tmp_path)
    rounds.agree("two", **TRANSLATOR)
    with pytest.raises(ValueError):
        edited(rounds, change)


def test_a_round_says_which_agreement_nothing_shows(tmp_path: Any) -> None:
    rounds = Rounds(tmp_path)
    rounds.agree("two", **TRANSLATOR)
    bundle = rounds.bundles[-1]
    assert not check_bundle(bundle)
    record = replace(bundle.clearances[0], functions=bundle.clearances[0].functions[:1])
    assert list(check_bundle(replace(bundle, clearances=(record,)))) == [
        "the comparisons of this round do not show that an earlier disagreement ended"]