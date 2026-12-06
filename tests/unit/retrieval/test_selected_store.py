"""A retained selected store revalidates backing custody and rejects unselected shards."""
from dataclasses import asdict
import json

import pytest

from appsec_review.retrieval.index import IndexSelection
from appsec_review.indexing.store import shard_summary
from appsec_review.review.scope import accept_manifest
from appsec_review.storage.validation import validation_scope
from tests.unit.retrieval.test_selected_manifest import SOURCE, fixture


READERS = ("entities", "coverage", "relations", "entity_ids")


def consume(store, method):
    return (store.entity_ids() if method == "entity_ids"
            else list(getattr(store, method)(store.shards)))


def scope_for(value, *, selected=True):
    selection = IndexSelection(
        SOURCE.producer_indexes, ((value.custody_job, value.custody_output),)) if selected else None
    return accept_manifest(value.root, manifest_path=value.manifest,
                           manifest_sha256=value.sha, selection=selection)


@pytest.mark.parametrize("kind", ["generated", "binary"])
@pytest.mark.parametrize("method", READERS)
def test_retained_store_revalidates_backing_bytes(tmp_path, kind, method):
    value = fixture(tmp_path, generated=kind == "generated", binary=kind == "binary")
    store = scope_for(value).store
    consume(store, method)
    backing = json.loads((value.root / value.backing["path"]).read_text())
    path = value.root / backing["source"]["path"]
    path.chmod(0o600)
    path.write_bytes(b"changed")
    with pytest.raises(ValueError, match="source publication"):
        consume(store, method)


@pytest.mark.parametrize("kind", ["generated", "binary"])
def test_unselected_store_keeps_default_behavior(tmp_path, kind):
    value = fixture(tmp_path, generated=kind == "generated", binary=kind == "binary")
    scope = scope_for(value, selected=False)
    expected = {method: consume(scope.store, method) for method in READERS}
    assert {method: consume(scope.store, method) for method in READERS} == expected


@pytest.mark.parametrize("kind", ["generated", "binary"])
def test_selected_summary_cannot_reuse_a_broader_admitted_summary(tmp_path, kind):
    value = fixture(tmp_path, generated=kind == "generated", binary=kind == "binary")
    scope = scope_for(value)
    shard = scope.shards[0]
    with validation_scope(value.root) as validation:
        validation.records[("admitted-summary", shard["sha256"], validation.target_snapshot)] = {
            "entity_count": 2, "coverage": []}
        with pytest.raises(ValueError, match="custody dependency is not selected"):
            shard_summary(value.root, shard, selection=SOURCE, manifest=scope._manifest)


@pytest.mark.parametrize("method", ("entities", "coverage", "relations"))
def test_selected_store_does_not_open_other_granted_shards(tmp_path, method):
    value = fixture(tmp_path, generated=True)
    scope = scope_for(value)
    other = asdict(value.indexes[1])
    with pytest.raises(ValueError, match="outside the selected store"):
        list(getattr(scope.store, method)((other,)))
