"""A saved round is read back exactly or refused, and removed code keeps its history."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import undecided
from appsec_review.lean.determination.bundle import (
    INDEX_NAME,
    RoundBundle,
    check_bundle,
    complete_bundle,
    load_bundle,
    save_bundle,
)
from appsec_review.lean.determination.identity import Cost
from appsec_review.lean.determination.result import EarlierDecision
from appsec_review.lean.determination.tracing import follow_claim
from tests.unit.lean_determination.examples import (
    Target,
    claim,
    closed,
    finished,
    follows,
    freeze,
    function,
    refuted,
    removed,
    sha,
)


def first_round(target: Target) -> RoundBundle:
    row = claim(target)
    proposition = freeze(target, row)
    return finished(target, (row,), (proposition,), (refuted(target, row, proposition),))


def without_parse(target: Target, name: str) -> Target:
    """The next snapshot, in which ``serve`` reads the packet itself."""
    return target.changed(name, function("serve", 11, "serve alone", ("read_u16",)), removed=("parse",),
                          scope=("serve", "read_u16"))


def removal_round(target: Target, previous: RoundBundle, last: Target) -> RoundBundle:
    row = previous.claims.claims[0]
    gone = follow_claim(row, last.graph, target.graph).claim
    return finished(target, (gone,), (), (follows(removed(target, row, last), previous),), previous)


def test_round_is_read_back_exactly(tmp_path: Path) -> None:
    bundle = first_round(Target())
    ref = save_bundle(tmp_path / "bundle", bundle)
    closed(bundle.index)
    assert load_bundle(tmp_path / "bundle", ref.sha256) == bundle
    assert ref == bundle.ref


def _change(path: Path) -> None:
    path.write_bytes(path.read_bytes().replace(b"demo", b"dem0"))


def _link(path: Path) -> None:
    target = path.with_name("elsewhere")
    path.rename(target)
    path.symlink_to(target)


@pytest.mark.parametrize("damage, message", [(_change, "was changed"), (Path.unlink, "is missing"),
                                             (_link, "not a regular file")], ids=["changed", "missing", "link"])
@pytest.mark.parametrize("name", ["index", "document", "source"])
def test_damaged_file_is_refused(tmp_path: Path, name: str, damage: Callable[[Path], None], message: str) -> None:
    bundle = first_round(Target())
    ref = save_bundle(tmp_path / "bundle", bundle)
    path = tmp_path / "bundle" / {"index": INDEX_NAME, "document": f"documents/{bundle.results[0].ref.sha256}.json",
                                  "source": f"sources/{sha('proof source')}"}[name]
    if name == "source" and damage is _change:
        path.write_bytes(b"another proof")
    elif name == "index" and damage is _change:
        path.write_bytes(path.read_bytes() + b"\n")
    else:
        damage(path)
    with pytest.raises(ValueError, match=message):
        load_bundle(tmp_path / "bundle", ref.sha256)


def test_unlisted_file_and_occupied_directory_are_refused(tmp_path: Path) -> None:
    bundle = first_round(Target())
    ref = save_bundle(tmp_path, bundle)
    (tmp_path / "documents" / "note.json").write_text("{}")
    with pytest.raises(ValueError, match="not listed"):
        load_bundle(tmp_path, ref.sha256)
    with pytest.raises(ValueError, match="not an empty directory"):
        save_bundle(tmp_path, bundle)


def test_consistent_bundle_with_another_digest_is_refused(tmp_path: Path) -> None:
    """Someone who rewrites the list as well leaves a bundle that is valid but is not this one."""
    expected = first_round(Target()).ref
    other = Target(name="other")
    save_bundle(tmp_path, first_round(other))
    with pytest.raises(ValueError, match="was changed"):
        load_bundle(tmp_path, expected.sha256)


def test_records_that_do_not_belong_together_are_refused(tmp_path: Path) -> None:
    target = Target()
    bundle, other = first_round(target), first_round(Target(name="other"))
    for changed, message in ((replace(bundle, inventory=other.inventory), "different inventory"),
                             (replace(bundle, claims=other.claims), "different claim set"),
                             (replace(bundle, results=()), "has 0 results"),
                             (replace(bundle, propositions=()), "statement for claim V-1 is missing"),
                             (replace(bundle, correspondences=()), "correspondence record for claim V-1"),
                             (replace(bundle, sources={sha("a"): b"b"}), "does not have that digest")):
        assert any(message in row for row in check_bundle(changed))
        with pytest.raises(ValueError, match=message):
            save_bundle(tmp_path / "bundle", changed)
    assert not (tmp_path / "bundle").exists()


def test_removed_code_keeps_its_inventory_and_decision_in_every_later_round(tmp_path: Path) -> None:
    one = Target()
    first = first_round(one)
    two = without_parse(one, "two")
    second = removal_round(two, first, one)
    three = two.changed("three")
    third = removal_round(three, second, one)
    for bundle in (second, third):
        assert [(row.inventory, row.decision) for row in bundle.history] == [
            (first.inventory.ref, EarlierDecision.of(first.results[0], "round-one"))]
        assert (bundle.kept_inventories, bundle.kept_results) == ((first.inventory,), first.results)
        assert set(bundle.kept_correspondences) == set(first.correspondences)
        assert bundle.propositions == first.propositions and bundle.sources == first.sources
    ref = save_bundle(tmp_path, third)
    assert load_bundle(tmp_path, ref.sha256) == third
    for lost in (replace(third, kept_inventories=()), replace(third, kept_results=()), replace(third, history=())):
        assert check_bundle(lost)


def test_history_ends_when_the_claim_is_decided_again() -> None:
    one = Target()
    first = first_round(one)
    second = removal_round(without_parse(one, "two"), first, one)
    three = one.changed("three")
    row = follow_claim(second.claims.claims[0], one.graph, three.graph).claim
    proposition = freeze(three, row)
    again = follows(refuted(three, row, proposition), second)
    third = finished(three, (row,), (proposition,), (again,), second)
    assert (third.history, third.kept_inventories, third.kept_results) == ((), (), ())


def test_undecided_claim_keeps_its_last_decision() -> None:
    one = Target()
    first = first_round(one)
    two = one.changed("two", function("parse", 11, "parse again", ("read_u16",)))
    row = follow_claim(first.claims.claims[0], one.graph, two.graph).claim
    result = undecided(row, V.UndecidedReason.TOOL_FAILURE, "The prover stopped.", cost=Cost(wall_ms=1))
    second = finished(two, (row,), (), (follows(result, first),), first)
    assert second.results[0].basis is V.DecisionBasis.WITHDRAWN
    assert [(item.inventory, item.decision) for item in second.history] == [
        (None, EarlierDecision.of(first.results[0], "round-one"))]


def test_round_that_does_not_follow_the_previous_bundle_is_refused() -> None:
    one = Target()
    first = first_round(one)
    second = removal_round(without_parse(one, "two"), first, one)
    with pytest.raises(ValueError, match="does not follow the previous bundle"):
        complete_bundle(second, None)
    with pytest.raises(ValueError, match="does not follow the previous bundle"):
        complete_bundle(first, second)
    wrong = replace(second.results[0], previous=replace(second.results[0].previous, round_id="round-zero"))
    with pytest.raises(ValueError, match="wrong round"):
        finished(without_parse(one, "two"), second.claims.claims, (), (wrong,), first)
