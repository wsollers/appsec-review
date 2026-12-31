"""The hash of a manifest or an inventory takes seconds for thousands of functions, and the jobs ask for it often."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import _fields
from appsec_review.lean.determination.inventory import SnapshotInventory
from appsec_review.lean.determination.model import ModelManifest
from appsec_review.storage.atomic import canonical_json_sha256
from tests.unit.lean_determination.examples import Target


Kind = type[ModelManifest] | type[SnapshotInventory]
KINDS = pytest.mark.parametrize("kind, name", [(ModelManifest, "manifest_id"), (SnapshotInventory, "inventory_id")],
                                ids=["manifest", "inventory"])


@pytest.fixture(scope="module")
def documents() -> dict[Kind, dict[str, Any]]:
    target = Target()
    return {ModelManifest: target.manifest.to_dict(), SnapshotInventory: target.graph.inventory.to_dict()}


@KINDS
def test_a_large_document_is_hashed_only_once(documents: dict[Kind, dict[str, Any]], kind: Kind, name: str,
                                              monkeypatch: pytest.MonkeyPatch) -> None:
    document, hashed = documents[kind], []
    row = kind.from_mapping(document)

    def count(value: object) -> str:
        hashed.append(value)
        return canonical_json_sha256(value)

    monkeypatch.setattr(_fields, "canonical_json_sha256", count)
    digests = {row.ref.sha256, row.ref.sha256, row.identity_sha256}
    assert digests == {canonical_json_sha256(document)}
    assert hashed == [document]


@KINDS
def test_the_remembered_hash_belongs_to_one_object(documents: dict[Kind, dict[str, Any]], kind: Kind, name: str) -> None:
    document = documents[kind]
    asked, other = kind.from_mapping(document), kind.from_mapping(document)
    before = asked.ref
    assert (asked, hash(asked), repr(asked), asked.to_dict()) == (other, hash(other), repr(other), document)
    copy = replace(asked, **{name: "another"})
    assert copy.identity_sha256 == canonical_json_sha256({**document, name: "another"}) != before.sha256
    assert asked.ref == before
