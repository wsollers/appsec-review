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
    load_correspondence_part,
    save_bundle,
)
from appsec_review.lean.determination.identity import Cost
from appsec_review.lean.determination.result import EarlierDecision, ProofPart
from appsec_review.lean.determination.rounds import RefutationCount, RoundItem, check_round
from appsec_review.lean.determination.tracing import follow_claim
from tests.unit.lean_determination.examples import (
    Target,
    agent,
    buffered,
    called_by,
    claim,
    closed,
    finished,
    follows,
    freeze,
    function,
    refuted,
    removed,
    seen,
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


def test_correspondence_part_is_read_without_opening_anything_else(tmp_path: Path) -> None:
    one = Target()
    first = first_round(one)
    bundle = removal_round(without_parse(one, "two"), first, one)
    ref = save_bundle(tmp_path, bundle)
    needed = (bundle.contract, bundle.inventory, *bundle.correspondences, *bundle.kept_correspondences)
    paths = {tmp_path / "documents" / f"{row.ref.sha256}.json" for row in needed}
    others = {path for path in tmp_path.rglob("*") if path.is_file()} - paths - {tmp_path / INDEX_NAME}
    assert bundle.kept_correspondences and others
    for path in others:
        path.write_bytes(b"not what the list says")
    part = load_correspondence_part(tmp_path, ref.sha256)
    assert (part.round_id, part.contract, part.inventory, part.correspondences, part.kept_correspondences) == (
        bundle.record.round_id, bundle.contract, bundle.inventory, bundle.correspondences,
        bundle.kept_correspondences)
    for path in sorted(paths):
        payload = path.read_bytes()
        path.write_bytes(payload + b" ")
        with pytest.raises(ValueError, match="was changed"):
            load_correspondence_part(tmp_path, ref.sha256)
        path.write_bytes(payload)
    with pytest.raises(ValueError, match="was changed"):
        load_correspondence_part(tmp_path, first.ref.sha256)


def test_tests_of_a_description_are_saved_with_the_round_that_they_count_for(tmp_path: Path) -> None:
    one = Target()
    without = first_round(one)
    assert "description_tests" not in without.index.to_dict(), "a round saved before keeps its digest"
    first = replace(without, description_tests=(called_by(one, "parse"), called_by(one, "serve")))
    ref = save_bundle(tmp_path, first)
    closed(first.index)
    assert load_bundle(tmp_path, ref.sha256) == first
    assert load_correspondence_part(tmp_path, ref.sha256).description_tests == first.description_tests
    path = tmp_path / "documents" / f"{first.description_tests[1].ref.sha256}.json"
    payload = path.read_bytes()
    for damage, message in ((lambda: path.write_bytes(payload.replace(b"result = 0", b"result = 1")), "was changed"),
                            (path.unlink, "is missing")):
        damage()
        for load in (load_bundle, load_correspondence_part):
            with pytest.raises(ValueError, match=message):
                load(tmp_path, ref.sha256)
    assert removal_round(without_parse(one, "two"), first, one).description_tests == ()


def test_records_of_wrong_models_are_saved_with_the_round(tmp_path: Path) -> None:
    one = Target()
    without = first_round(one)
    assert "disagreements" not in without.index.to_dict(), "a round saved before keeps its digest"
    found = seen(one)
    first = replace(without, disagreements=(found,))
    ref = save_bundle(tmp_path, first)
    closed(first.index)
    assert load_bundle(tmp_path, ref.sha256) == first
    assert load_correspondence_part(tmp_path, ref.sha256).disagreements == (found,)
    foreign = replace(found, functions=(replace(found.functions[0], model_sha256=sha("another model")),))
    for rows, message in (((foreign,), "a model that it does not have"), ((found, found), "is there twice")):
        with pytest.raises(ValueError, match=message):
            save_bundle(tmp_path / "bundle", replace(without, disagreements=rows))
    (tmp_path / "documents" / f"{found.ref.sha256}.json").unlink()
    for load in (load_bundle, load_correspondence_part):
        with pytest.raises(ValueError, match="is missing"):
            load(tmp_path, ref.sha256)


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
                             (replace(bundle, contract=other.contract), "about a different contract"),
                             (replace(bundle, statement_checks=()), "statement check for claim V-1 is missing"),
                             (replace(bundle, results=()), "has 0 results"),
                             (replace(bundle, propositions=()), "statement for claim V-1 is missing"),
                             (replace(bundle, correspondences=()), "correspondence record for claim V-1"),
                             (replace(bundle, sources={sha("a"): b"b"}), "does not have that digest"),
                             (replace(bundle, description_tests=(
                                 called_by(target, "parse"), replace(called_by(target, "parse"), contradictions=()))),
                              "tested twice for the same function")):
        assert any(message in row for row in check_bundle(changed))
        with pytest.raises(ValueError, match=message):
            save_bundle(tmp_path / "bundle", changed)
    assert not (tmp_path / "bundle").exists()


def test_a_module_of_a_saved_proof_cannot_be_swapped(tmp_path: Path) -> None:
    bundle = first_round(Target())
    done = bundle.results[0].proof
    assert done is not None
    kept = {sha("help"): b"help", sha("proof source"): b"proof source"}
    one = replace(bundle, sources=kept, results=(replace(bundle.results[0], proof=replace(
        done, modules=(ProofPart("Proof.Help", sha("help")), *done.modules))),))
    again = finished(Target(), one.claims.claims, one.propositions, one.results)
    ref = save_bundle(tmp_path / "bundle", replace(again, sources=kept))
    assert load_bundle(tmp_path / "bundle", ref.sha256).results == one.results
    path = tmp_path / "bundle" / f"sources/{sha('help')}"
    path.write_bytes(b"hel0")
    with pytest.raises(ValueError, match="was changed"):
        load_bundle(tmp_path / "bundle", ref.sha256)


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
        assert bundle.statement_checks == first.statement_checks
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


def test_a_claim_ends_only_with_a_recorded_reason() -> None:
    one = Target()
    rows = (claim(one), claim(one, claim_id="V-2", title="The same read, reported twice"))
    stated = tuple(freeze(one, row) for row in rows)
    first = finished(one, rows, stated, tuple(refuted(one, *pair) for pair in zip(rows, stated)))
    two = one.changed("two", function("parse", 11, "parse again", ("read_u16",)))
    kept = follow_claim(rows[0], one.graph, two.graph).claim
    result = follows(undecided(kept, V.UndecidedReason.TOOL_FAILURE, "The prover stopped."), first)
    with pytest.raises(ValueError, match="decision for claim V-2 is followed 0 times"):
        finished(two, (kept,), (), (result,), first)

    ended = RoundItem.for_ended_claim(first.results[1], V.ClaimEndReason.MERGED, "It repeats V-1.")
    second = finished(two, (kept,), (), (result,), first, (ended,))
    item = next(row for row in second.record.items if row.subject == "V-2")
    assert (item.disposition, item.ended, item.previous) == (
        V.Disposition.RETIRED, V.ClaimEndReason.MERGED, first.results[1].ref)
    assert [row.claim_id for row in second.history] == ["V-1"]

    with pytest.raises(ValueError, match="ends the claim of another decision"):
        finished(two, (kept,), (), (result,), first, (replace(ended, previous=first.results[0].ref),))
    for lost in ({"ended": None}, {"previous": None}, {"disposition": V.Disposition.INVALIDATED}):
        with pytest.raises(ValueError, match="ended|ends a claim"):
            closed(replace(second.record, items=tuple(replace(row, **lost) if row == item else row
                                                      for row in second.record.items)))


def test_every_answer_is_kept_and_a_later_yes_does_not_replace_a_no() -> None:
    one = Target()
    first = first_round(one)
    row = first.claims.claims[0]
    asked = one.checks(row, first.propositions[0], V.CheckAnswer.NO, checker=agent("statement-checker", "model-c"))
    first = complete_bundle(replace(first, statement_checks=(*first.statement_checks, *asked)), None)
    two = one.changed("two")
    result = follows(undecided(row, V.UndecidedReason.TOOL_FAILURE, "The prover stopped."), first)
    second = finished(two, (follow_claim(row, one.graph, two.graph).claim,), (), (
        replace(result, snapshot=two.snapshot),), first)
    assert second.statement_checks == first.statement_checks


def test_a_round_follows_one_component_only() -> None:
    one = Target()
    first, second = first_round(one), first_round(one.changed("two"))
    other = replace(first, contract=replace(first.contract, contract_id="other"))
    with pytest.raises(ValueError, match="about a different component"):
        complete_bundle(second, other)


def test_a_round_keeps_the_proofs_of_facts_that_its_decisions_name(tmp_path: Path) -> None:
    bundle = first_round(buffered())
    ref = save_bundle(tmp_path, bundle)
    closed(bundle.index)
    assert len(bundle.fact_proofs) == 3 and load_bundle(tmp_path, ref.sha256) == bundle
    assert check_bundle(bundle) == ()
    lost = replace(bundle, fact_proofs=bundle.fact_proofs[1:], fact_statements=bundle.fact_statements[1:])
    assert f"the proof of a fact for claim {bundle.results[0].claim.id} is missing" in check_bundle(lost)
    unstated = replace(bundle, fact_statements=bundle.fact_statements[1:])
    assert check_bundle(unstated) != ()


def test_a_round_counts_its_refutations_and_their_limits() -> None:
    record, results = (bundle := first_round(buffered())).record, bundle.results
    assert record.refutations == RefutationCount(
        refuted=1, judged=1, not_carried_over=0, remaining_effects=0, standing_assumptions=1)
    assert check_round(record, (), results) == ()
    hidden = replace(record, refutations=replace(record.refutations, judged=0))
    assert check_round(hidden, (), results) == ("the round miscounts its refutations or their limits",)
