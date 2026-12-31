"""Members of an object's class that need no proof, because the compiled code shows they cannot change the object."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.lean.determination import vocabulary as V
from appsec_review.lean.determination.acceptance import check_determination
from appsec_review.lean.determination.dependencies import decision_dependencies
from appsec_review.lean.determination.identity import OutsideSource
from appsec_review.lean.determination.inventory import FunctionFingerprint
from appsec_review.lean.determination.model import ModelManifest, check_manifest
from appsec_review.lean.determination.object_access import AccessWay, FoundObject, FunctionAccess, ObjectKind
from tests.unit.lean_determination.examples import (
    Target,
    buffered,
    closed,
    function,
    looked,
    refuted,
    sha,
    shared,
)
from tests.unit.lean_determination.test_facts import needs
from tests.unit.lean_determination.test_shared_facts import case, obstacles

SCHEMAS = Path(__file__).resolve().parents[3] / "docs/schemas/lean"


def member(name: str = "size", **changes: Any) -> FunctionFingerprint:
    return function(f"buffer_{name.strip('~')}", 61, name, **{
        "qualified_name": f"net::Buffer::{name}", "receives_object": True, **changes})


SIZE = member()


def can(way: AccessWay) -> FunctionAccess:
    return FunctionAccess("buffer_size", (way,), ("it calls recv",) if way is AccessWay.UNCLEAR else ())


def open_members(target: Target) -> list[str]:
    return [str(row.problem) for row in needs(target) if row.problem is not None]


def test_a_member_that_cannot_change_the_object_needs_no_proof() -> None:
    assert open_members(looked(buffered(SIZE))) == []


@pytest.mark.parametrize("target", [
    buffered(SIZE),
    buffered(SIZE, access=()),
    looked(buffered(SIZE), obstacles=("the program is too large",)),
    looked(buffered(SIZE), content_sha256=sha("other words")),
    looked(buffered(SIZE), listed=("buffer_add", "buffer_new", "parse")),
    looked(buffered(SIZE), objects=(FoundObject(ObjectKind.OUTSIDE, "getenv", None),)),
    *(looked(buffered(SIZE), can(way)) for way in (AccessWay.WRITE, AccessWay.RELEASE, AccessWay.UNCLEAR)),
    looked(buffered(member(receives_object=None))),
    looked(buffered(member(compiler_generated=True))),
    looked(buffered(member(outside=OutsideSource("image", sha("image"))))),
    looked(buffered(member("Buffer"))),
    looked(buffered(member("~Buffer"))),
], ids=["nobody-looked", "no-row", "obstacle", "other-text", "other-functions", "outside-object", "writes", "releases",
        "unclear", "receiver-unknown", "generated", "library", "constructor", "destructor"])
def test_a_member_stays_open_unless_the_code_shows_that_it_changes_nothing(target: Target) -> None:
    problem, = open_members(target)
    assert "is a member of net::Buffer, and the contract does not say what it does to the fact" in problem


def test_a_listed_function_needs_its_proof_even_if_it_writes_nothing() -> None:
    before = buffered()
    after = looked(before, functions=())
    assert [(row.function_id, row.statement) for row in needs(after)] == [
        (row.function_id, row.statement) for row in needs(before)]


def test_a_refutation_names_the_members_it_left_out() -> None:
    target = looked(buffered(SIZE))
    row, proposition, state = case(target)
    result = closed(refuted(target, row, proposition))
    assert check_determination(result, row, proposition, state) == ()
    assert [(item.fact, item.key, item.name) for item in result.unchanging] == [
        ("buffer-count", "buffer_size", "net::Buffer::size")]
    assert check_determination(replace(result, unchanging=()), row, proposition, state) == (
        "result does not list the members that a fact about an object needs no proof for",)


def test_what_the_code_shows_about_a_member_is_something_a_decision_depends_on() -> None:
    def proofs(target: Target) -> str:
        row, proposition, state = case(target)
        found, = (item.sha256 for item in decision_dependencies(row, proposition, state)
                  if item.kind is V.DependencyKind.FACT_PROOF)
        return found

    plain, left_out = buffered(), looked(buffered(SIZE))
    assert proofs(looked(plain)) == proofs(plain), "nothing is left out, so earlier decisions stay"
    more = looked(buffered(SIZE), listed=("buffer_add", "buffer_free", "buffer_new", "parse", "serve"))
    others = looked(buffered(SIZE, member("capacity")))
    assert len({proofs(target) for target in (plain, left_out, others)}) == 3
    assert proofs(more) == proofs(left_out), "only the functions that keep the fact now count"


def test_each_contract_needs_its_own_answer_for_a_fact_that_several_keep() -> None:
    both = shared(SIZE)
    listed = ("buffer_add", "buffer_free", "buffer_new", "parse")
    theirs, = both.beside
    ours_only = looked(both)
    everyone = looked(replace(both, beside=(looked(theirs, listed=listed),)))
    assert [text for _, _, text in obstacles(ours_only)] == [
        "contract buffers: buffer-count is not proved: net::Buffer::size (buffer_size) is a member of net::Buffer, "
        "and the contract does not say what it does to the fact"]
    assert obstacles(everyone) == set()
    row, proposition, _ = case(everyone)
    result = closed(refuted(everyone, row, proposition))
    assert [item.key for item in result.unchanging] == ["buffer_size"]
    assert [item.key for part in result.shared for item in part.unchanging] == ["buffer_size"]


@pytest.mark.parametrize("changes", [{"contract_id": "other"}, {"assumption_id": "caller-length"}],
                         ids=["other-contract", "not-about-an-object"])
def test_an_answer_has_to_be_about_a_fact_of_the_contract(changes: dict[str, str]) -> None:
    target = looked(buffered(), **changes)
    problem, = check_manifest(target.manifest, target.contract)
    assert "which is not a fact of the contract" in problem


def test_a_manifest_from_before_there_were_answers_keeps_its_identity_and_has_none() -> None:
    manifest = buffered(SIZE).manifest
    old = manifest.to_dict()
    assert "fact_access" not in old
    read = ModelManifest.from_mapping(old)
    assert (read.fact_access, read.identity_sha256) == (None, manifest.identity_sha256)


def test_the_model_and_the_record_describe_an_answer_in_the_same_way() -> None:
    record, manifest = (json.loads((SCHEMAS / f"{name}.schema.json").read_text(encoding="utf-8"))["$defs"]
                        for name in ("lean-object-access", "lean-model-manifest"))
    for name in ("found_object", "function_access", "fact_access", "reference"):
        assert (name, manifest[name]) == (name, record[name])
