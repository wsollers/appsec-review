"""The hash of a manifest takes seconds for thousands of functions, and the jobs ask for it once per function."""
from __future__ import annotations

from dataclasses import replace
from typing import Any

import pytest

from appsec_review.lean.determination import _fields
from appsec_review.lean.determination.model import ModelManifest
from appsec_review.storage.atomic import canonical_json_sha256
from tests.unit.lean_determination.examples import Target


@pytest.fixture(scope="module")
def document() -> dict[str, Any]:
    return Target().manifest.to_dict()


def test_a_manifest_is_hashed_only_once(document: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    manifest, hashed = ModelManifest.from_mapping(document), []

    def count(value: object) -> str:
        hashed.append(value)
        return canonical_json_sha256(value)

    monkeypatch.setattr(_fields, "canonical_json_sha256", count)
    digests = {manifest.ref.sha256, manifest.ref.sha256, manifest.identity_sha256}
    assert digests == {canonical_json_sha256(document)}
    assert hashed == [document]


def test_the_remembered_hash_belongs_to_one_manifest_object(document: dict[str, Any]) -> None:
    asked, other = ModelManifest.from_mapping(document), ModelManifest.from_mapping(document)
    before = asked.ref
    assert (asked, hash(asked), repr(asked), asked.to_dict()) == (other, hash(other), repr(other), document)
    copy = replace(asked, manifest_id="model-copy")
    assert copy.identity_sha256 == canonical_json_sha256({**document, "manifest_id": "model-copy"}) != before.sha256
    assert asked.ref == before
