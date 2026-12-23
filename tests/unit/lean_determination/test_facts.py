"""What has to be proved about an object's own state, and when it counts as proved."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.component import FactWording, Precondition
from appsec_review.lean.determination.facts import (
    FactNeed,
    FactProof,
    FactStatement,
    entry_problems,
    fact_needs,
    index_facts,
    misfiled_state,
)
from appsec_review.lean.determination.helper_module import used_definitions
from appsec_review.lean.determination.inventory import IncompleteUnit
from tests.unit.lean_determination.examples import BUFFER, FACT, PATH, Target, buffered, function, sha, tool
from tests.unit.lean_determination.scenes import NO_UB, Scene, ensures, left_open

ESTABLISHED, KEPT = V.FactPart.ESTABLISHED, V.FactPart.KEPT


def needs(target: Target, *names: str) -> tuple[FactNeed, ...]:
    return fact_needs(names or ("buffer-count",), target.contract, target.manifest, target.graph)


def stated(target: Target) -> dict[str, FactStatement]:
    return {row.function_id: row for row in target.fact_statements}


def test_each_listed_function_needs_its_own_proof_and_an_ending_one_needs_none() -> None:
    assert [(row.function_id, row.part, row.model_functions, row.assumption_ids)
            for row in buffered().fact_statements] == [
        ("buffer_add", KEPT, ("buffer_add",), ("buffer-count",)),
        ("buffer_new", ESTABLISHED, ("buffer_new",), ()),
        ("parse", KEPT, ("parse", "read_u16"), ("buffer-count", "caller-length"))]


def test_a_proof_that_uses_a_fact_says_that_it_assumes_no_earlier_memory_error() -> None:
    rows = stated(buffered())
    assert {name: [item.value for item in row.standing_assumptions] for name, row in rows.items()} == {
        "buffer_add": ["no_earlier_memory_error"], "buffer_new": [], "parse": ["no_earlier_memory_error"]}
    silent = {key: value for key, value in rows["parse"].to_dict().items() if key != "standing_assumptions"}
    with pytest.raises(ValueError, match="must say what that takes for granted"):
        FactStatement.from_mapping(silent)


def test_only_a_function_that_has_to_keep_a_fact_may_assume_it_on_entry() -> None:
    rows = stated(buffered())
    allowed = {name: [line for line in row.reading if line.startswith("Allowed means")] for name, row in rows.items()}
    assert allowed["buffer_new"] == []
    assert any(FACT.statement in line for line in allowed["buffer_add"])
    assert len(allowed["parse"]) == 2


def test_a_fact_has_to_hold_after_an_exception_and_not_after_a_stop() -> None:
    plain = stated(buffered())["buffer_add"]
    assert "or throws an exception" in plain.reading[1] and "Thrown" in plain.statement.source
    assert not any("may also stop" in line for line in plain.reading)
    abort = left_open("abort", None, ends=True)
    stops = stated(buffered(generated=(("buffer_add", abort),)))["buffer_add"]
    assert stops.reading[-1] == "The program may also stop in abort. No object is left then."
    assert stops.statement_sha256 != plain.statement_sha256


def test_a_use_of_an_object_that_is_gone_breaks_no_fact_and_still_breaks_every_other_statement() -> None:
    row = stated(buffered())["buffer_add"]
    ending = row.statement.source.split("def Holds ")[1].split("\n\n")[0]
    assert ending.split(":=\n")[1].startswith("  usedGone' (outcome fuel' mem' ") and "= true ∨\n" in ending
    occurs = row.statement.source.split("def Occurs ")[1].split("\n\n")[0]
    assert "usedGone'" not in occurs
    assert any("does not count against this" in line and "no memory error happened earlier" in line for line in row.reading)
    assert any("def usedGone' " in text for text in used_definitions(row.statement))
    for chosen in (NO_UB, replace(NO_UB, may_throw=True), ensures("result.toNat = 0")):
        other = Scene.of("dangling(p) ∨ readable(p, 1)").statement(chosen)
        assert not any("usedGone'" in text for text in other.sources.values())


def test_a_function_that_returns_the_object_is_asked_about_its_result() -> None:
    wording = FactWording("buffer_new", "result.toNat = 0 ∨ u32(p) ≤ 4")
    row = stated(buffered(keepers={"wordings": (wording,)}))["buffer_new"]
    assert "the returned value (unsigned) equals 0" in row.reading[1]
    assert "exception" not in row.reading[1] and "Thrown" not in row.statement.source


@pytest.mark.parametrize("target, function_id, problem", [
    (buffered(function("buffer_size", 61, "size", qualified_name="net::Buffer::size")), None,
     "net::Buffer::size (buffer_size) is a member of net::Buffer, and the contract does not say what it does to the fact"),
    (buffered(incomplete=(IncompleteUnit("src/broken.cpp", "It does not compile."),)), None,
     "part of the target did not compile, so other functions that can change the object are unknown"),
    (buffered(keepers={"established_by": (), "ended_by": ("buffer_new", "buffer_free")}), None,
     "the contract names no function that makes it true"),
    (buffered(not_modeled=frozenset({"buffer_add"})), "buffer_add", "net::Buffer::add has no model"),
], ids=["member-not-listed", "unit-missing", "never-established", "keeper-not-modeled"])
def test_a_fact_that_something_unknown_could_break_cannot_be_proved(target: Target, function_id: str | None,
                                                                   problem: str) -> None:
    open_needs = [row for row in needs(target) if row.problem is not None]
    assert [row.function_id for row in open_needs] == [function_id]
    assert problem in str(open_needs[0].problem)


@pytest.mark.parametrize("receives, demanded", [(True, True), (None, True), (False, False)])
def test_a_member_may_be_left_out_only_if_it_is_known_to_receive_no_object(receives: bool | None, demanded: bool) -> None:
    unlisted = function("buffer_max", 61, "max", qualified_name="net::Buffer::max", receives_object=receives)
    assert any("net::Buffer::max" in str(row.problem) for row in needs(buffered(unlisted))) is demanded


def test_a_proof_that_uses_another_fact_needs_that_fact_too() -> None:
    size = replace(FACT, assumption_id="buffer-size", statement="A buffer's size is at most nine.",
                   lean_expr="u32(p) ≤ 9")
    target = buffered(on_entry=(Precondition("sized", "The buffer is made.", "u32(p) ≤ 9", ("buffer-size",)),))
    target = replace(target, facts=(FACT, size))
    assert {row.fact for row in needs(target)} == {"buffer-count", "buffer-size"}


def test_a_statement_changes_only_with_what_it_rests_on() -> None:
    one = buffered()
    before = stated(one)
    after = stated(one.changed("two", function("read_u16", 1, "read again")))
    assert {name for name in before if before[name].ref != after[name].ref} == {"parse"}


def test_a_statement_is_refused_when_it_assumes_what_it_has_to_establish() -> None:
    rows = {name: row.to_dict() for name, row in stated(buffered()).items()}
    for raw, message in (
            ({**rows["buffer_new"], "assumption_ids": ["buffer-count"]}, "relies on its own fact exactly when"),
            ({**rows["buffer_add"], "assumption_ids": []}, "relies on its own fact exactly when"),
            ({**rows["parse"], "model_functions": ["read_u16"]}, "must include its own function")):
        with pytest.raises(ValueError, match=message):
            FactStatement.from_mapping(raw)


def changed(row: FactProof, **parts: Mapping[str, Any]) -> FactProof:
    return replace(row, **{name: replace(getattr(row, name), **change) for name, change in parts.items()})


def test_a_proof_counts_only_with_the_kernel_the_checker_and_an_allowed_input() -> None:
    target = buffered()
    proof = target.fact_proofs[0]
    assert proof.problem(target.checker) is None
    assert proof.problem(tool("checker", "2")) is not None
    for wrong in (changed(proof, proof={"kernel_replayed": False}), changed(proof, proof={"axioms": ("sorryAx",)}),
                  changed(proof, proof={"type_is_frozen_statement": False})):
        assert wrong.problem(target.checker) is not None
    message = "it was not shown that any input is allowed, so the proof may say nothing"
    assert changed(proof, satisfiability={"satisfiable": False}).problem(target.checker) == message
    assert replace(proof, satisfiability=None).problem(target.checker) == message
    assert replace(proof, proof=None, detail="Timeout.").problem(target.checker) == "no proof was found: Timeout."


def test_a_record_with_another_statements_evidence_is_refused() -> None:
    proof = buffered().fact_proofs[0]
    for wrong, message in ((changed(proof, proof={"proposition_sha256": sha("other")}), "about another statement"),
                           (replace(proof, unfinished=True), "its attempt was finished")):
        with pytest.raises(ValueError, match=message):
            FactProof.from_mapping(wrong.to_dict())


def test_a_later_failed_attempt_does_not_hide_a_proof() -> None:
    target = buffered()
    proof = target.fact_proofs[0]
    failed = replace(proof, proof=None, detail="Timeout.")
    assert index_facts((proof, failed), target.checker) == index_facts((failed, proof), target.checker) == {
        proof.statement.sha256: proof}


def test_a_fact_is_not_assumed_where_a_listed_function_makes_the_call_itself() -> None:
    adds = replace(BUFFER[1], callees=("parse",))
    frees = replace(BUFFER[2], callees=("parse",))

    def problems(target: Target, template: V.PropertyTemplate) -> tuple[tuple[str, str], ...]:
        return entry_problems(("parse",), template, ("buffer-count", "caller-length"), target.contract,
                              target.manifest, target.graph)

    undefined, other = V.PropertyTemplate.NO_UNDEFINED_BEHAVIOR, V.PropertyTemplate.POSTCONDITION
    assert problems(buffered(), other) == ()
    assert problems(buffered(adds), undefined) == ()
    assert problems(buffered(adds), other) == ((
        "buffer-count", "net::Buffer::add calls parse itself, and buffer-count is not shown to hold at that point"),)
    assert len(problems(buffered(frees), undefined)) == 1


@pytest.mark.parametrize("expression, found", [
    ("u32(this_) ≤ 4", True),
    ("readable(this_, 8)", False),
    ("u32(this_) ≤ n.toNat", False),
    ("plain(p, n.toNat) ∧ u32(this_) ≤ 4", True),
], ids=["content", "memory-only", "with-an-argument", "one-part"])
def test_object_state_filed_as_the_callers_duty_is_found(expression: str, found: bool) -> None:
    target = Target()
    manifest = target.manifest
    parse = manifest.function("parse")
    assert parse is not None
    this = replace(parse.parameters[0], name="this_")
    manifest = replace(manifest, functions=tuple(
        replace(row, parameters=(this, *row.parameters)) if row.function_id == "parse" else row
        for row in manifest.functions))
    contract = replace(target.contract, functions=tuple(
        replace(row, preconditions=tuple(replace(item, lean_expr=expression) for item in row.preconditions))
        for row in target.contract.functions))
    rows = misfiled_state(("parse",), contract, manifest)
    assert [name for name, _ in rows] == ["caller-length"] * found
    assert all("u32(this_) ≤ 4" in text for _, text in rows)
