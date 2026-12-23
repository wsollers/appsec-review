"""What the compiled code says about who can change an object decides what a question about a fact shows."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path

import pytest

from appsec_review.jobs import artifacts as A
from appsec_review.jobs.job_lean_statement_check.sources import Code, for_assumption
from appsec_review.lean.determination.identity import DocumentRef
from appsec_review.lean.determination.object_access import (
    AccessWay, FactAccess, FoundObject, FunctionAccess, ObjectAccess, ObjectKind,
)
from tests.unit.job_lean_statement_check.scene import BUFFER_SOURCE, buffer_target, code_of, finding, functions_in
from tests.unit.job_lean_statement_check.test_job import command, inputs, run
from tests.unit.job_lean_statement_check.test_missing_functions import DEEP, LONG, grown, headed
from tests.unit.lean_determination.examples import claim_set, freeze

#: A static member that the contract does not list. It gets no object as ``this`` and changes the one it is passed.
STATIC = """\
namespace net {
void Buffer::refill(Buffer *other) {
""" + LONG + """\
    other->count = 9;
}
}
"""
LISTED = ("buffer_add", "buffer_free", "buffer_new", "parse")
BUFFER = FoundObject(ObjectKind.HEAP, "fill", 21)


def with_access(code: Code, record: FactAccess, inventory: DocumentRef | None = None) -> Code:
    return Code(code.contract, code.manifest, code.graph, code.files, code.limit,
                ObjectAccess("access", inventory or code.graph.inventory.ref, (record,)))


def shown(root: Path, limit: int = 60_000, inventory: DocumentRef | None = None, **changes: object) -> tuple[str, tuple[str, ...]]:
    """The source and the notes for the buffer's fact, with a record that has these values."""
    scene, code = grown(buffer_target(), BUFFER_SOURCE, DEEP, {
        "relay": ("hand_on",), "hand_on": ("plain", "set"), "set": (), "plain": (), "wipe": ()},
        root, limit, fill=("relay",))
    fact = scene.contract.assumption("buffer-count")
    assert fact is not None
    record = replace(FactAccess(
        scene.contract.contract_id, fact.assumption_id, fact.content_sha256, LISTED, ("src/main.cpp",), (BUFFER,),
        (FunctionAccess("buffer_add", (AccessWay.WRITE,), ()), FunctionAccess("set", (AccessWay.WRITE,), ())),
        ("fill",), (), ()), **changes)
    excerpts, omitted, _ = for_assumption(with_access(code, record, inventory), fact)
    return "\n".join(row.text for row in excerpts), omitted


def test_only_the_functions_that_can_change_the_object_are_named(tmp_path: Path) -> None:
    source, omitted = shown(tmp_path)
    assert "*count = 9;" in source and "void fill(" in source
    assert "void wipe(" not in source, "it takes such an object but never gets this one"
    assert not [row for row in omitted if row.startswith("NOT SHOWN")]
    note = headed(omitted, "THE ONLY FUNCTIONS THAT CAN CHANGE IT")
    assert "src/main.cpp was followed: net::Buffer::add (src/packet.cpp:17) changes it; set (src/packet.cpp:" in note
    assert headed(omitted, "THE ONLY FUNCTIONS IN WHICH THE ORDER MATTERS") == (
        "THE ONLY FUNCTIONS IN WHICH THE ORDER MATTERS. They call a listed function, or can reach one while the "
        "condition may not be true: fill (src/packet.cpp:21).")


def test_a_function_that_can_change_it_and_a_caller_are_named_when_they_do_not_fit(tmp_path: Path) -> None:
    _, omitted = shown(tmp_path, 1100, around=("wipe",))
    assert "set (src/packet.cpp:" in headed(omitted, "NOT SHOWN, BUT THEY MAY CHANGE IT")
    assert "wipe (src/packet.cpp:" in headed(omitted, "NOT SHOWN, BUT THEY CAN CALL THE FUNCTION")


def test_what_could_not_be_followed_is_said_with_its_reason(tmp_path: Path) -> None:
    _, omitted = shown(tmp_path, called_outside=("parse",), around=(), functions=(
        FunctionAccess("plain", (AccessWay.UNCLEAR,), ("it runs assembly",)),
        FunctionAccess("set", (AccessWay.CREATE, AccessWay.RELEASE, AccessWay.WRITE), ())))
    note = headed(omitted, "THE ONLY FUNCTIONS THAT CAN CHANGE IT")
    assert "may change it, and part of it could not be followed (it runs assembly)" in note
    assert "makes, changes and frees it" in note
    assert "code outside the build, which can call parse" in headed(omitted, "THE ONLY FUNCTIONS IN WHICH THE ORDER MATTERS")


@pytest.mark.parametrize("changes", [
    {"content_sha256": "0" * 64}, {"listed": LISTED[1:]}, {"obstacles": ("the program is too large",)},
    {"assumption_id": "another-fact"},
])
def test_an_answer_that_does_not_settle_this_fact_is_not_used(tmp_path: Path, changes: dict[str, object]) -> None:
    source, omitted = shown(tmp_path, **changes)
    assert "void wipe(" in source
    assert not [row for row in omitted if row.startswith(("THE ONLY", "The listed"))]


@pytest.mark.parametrize("changes,problem", [
    ({"inventory": DocumentRef("other", "0" * 64)}, "a different inventory"),
    ({"around": ("nobody",)}, "names a function that the inventory does not have"),
])
def test_an_answer_about_other_code_is_refused(tmp_path: Path, changes: dict[str, object], problem: str) -> None:
    with pytest.raises(ValueError, match=problem):
        shown(tmp_path, **changes)  # type: ignore[arg-type]


@pytest.mark.parametrize("limit, ways, source, named", [
    (60_000, None, True, ()),
    (1_100, None, False, ("NOT SHOWN, BUT THEY MAY CHANGE IT",)),
    (60_000, (AccessWay.WRITE,), True, ("THE ONLY FUNCTIONS THAT CAN CHANGE IT",)),
    (1_100, (AccessWay.WRITE,), False, ("NOT SHOWN, BUT THEY MAY CHANGE IT", "THE ONLY FUNCTIONS THAT CAN CHANGE IT")),
    (1_100, (), False, ()),
], ids=["unknown", "unknown-and-no-room", "changes-it", "changes-it-and-no-room", "cannot-change-it"])
def test_a_static_member_that_no_list_has_is_shown_or_named_until_it_cannot_change_the_object(
        tmp_path: Path, limit: int, ways: tuple[AccessWay, ...] | None, source: bool, named: tuple[str, ...]) -> None:
    """``ways`` is what the compiled code says that the function does to the object, or None if it settles nothing."""
    scene = buffer_target()
    (refill,) = functions_in(BUFFER_SOURCE + STATIC, {"net::Buffer::refill": ()})
    scene = replace(scene, functions=(*scene.functions, replace(refill, receives_object=False)))
    code = code_of(scene, tmp_path, BUFFER_SOURCE + STATIC, limit)
    fact = scene.contract.assumption("buffer-count")
    assert fact is not None
    if ways is not None:
        found = [FunctionAccess("buffer_add", (AccessWay.WRITE,), ()), *([FunctionAccess("refill", ways, ())] if ways else [])]
        code = with_access(code, FactAccess(
            scene.contract.contract_id, fact.assumption_id, fact.content_sha256, LISTED, ("src/main.cpp",), (BUFFER,),
            tuple(found), (), (), ()))
    excerpts, omitted, _ = for_assumption(code, fact)
    assert ("other->count = 9;" in "\n".join(row.text for row in excerpts)) is source
    headings = ("NOT SHOWN, BUT THEY MAY CHANGE IT", "THE ONLY FUNCTIONS THAT CAN CHANGE IT")
    assert tuple(heading for heading in headings if any(
        row.startswith(heading) and "net::Buffer::refill (src/packet.cpp:" in row for row in omitted)) == named


def test_the_job_and_the_command_use_the_record_made_from_their_inventory(tmp_path: Path) -> None:
    scene, claim = buffer_target(), finding()
    fact = scene.contract.assumption("buffer-count")
    assert fact is not None
    record = ObjectAccess("access", scene.graph.inventory.ref, (FactAccess(
        scene.contract.contract_id, fact.assumption_id, fact.content_sha256, LISTED, ("src/main.cpp",), (BUFFER,),
        (FunctionAccess("buffer_add", (AccessWay.WRITE,), ()),), (), (), ()),))
    other = replace(record, inventory=DocumentRef("inventory:debug", "0" * 64))
    files = {**inputs((freeze(scene, claim),), (claim,)),
             A.LEAN_CLAIM_SET: {"lean-claim-set.json": claim_set(scene, claim).to_dict()},
             A.LEAN_COMPONENT_CONTRACT: {"packet/component-contract.json": scene.contract.to_dict()},
             A.LEAN_MODEL_MANIFEST: {"packet/model-manifest.json": scene.manifest.to_dict()},
             A.LEAN_SNAPSHOT_INVENTORY: {"release/snapshot-inventory.json": scene.graph.inventory.to_dict()},
             A.LEAN_OBJECT_ACCESS: {"debug/object-access.json": other.to_dict(), "release/object-access.json": record.to_dict()}}
    done = run(tmp_path, files, source=BUFFER_SOURCE)
    asked = done.documents(A.LEAN_STATEMENT_CHECK_REQUEST)
    assert sum(any(row.startswith("THE ONLY FUNCTIONS THAT CAN CHANGE IT") for row in document["omitted"])
               for document in asked.values()) == 1
    path = next(row.path for row in done.context.inputs(A.LEAN_OBJECT_ACCESS) if row.path.parent.name == "release")
    command(done, tmp_path, "--requests-only", "--object-access", str(path))
    assert asked == {row.name: json.loads(row.read_bytes()) for row in sorted(
        (tmp_path / "command" / A.LEAN_STATEMENT_CHECK_REQUEST.name).glob("*.json"))}
