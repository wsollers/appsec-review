"""Bounded-batch and single-pass iterator regressions for IndexBuilder."""

from __future__ import annotations

from collections.abc import ItemsView, Iterable, Iterator, Mapping
from dataclasses import replace
from pathlib import Path
import random
import sqlite3
from typing import TypeVar

import pytest

from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    LogicalIdentity,
    RelationKind,
    RelationRecord,
    SourceLocation,
)
from appsec_review.retrieval import index as index_module
from appsec_review.storage import file_sha256

SNAPSHOT = "a" * 64
FILE_SHA = "b" * 64
T = TypeVar("T")


class SinglePassStream(Iterable[T]):
    """Iterable that refuses a second pass and records yielded count."""

    def __init__(self, items: list[T]) -> None:
        self._items = list(items)
        self.passes = 0
        self.yielded = 0

    def __iter__(self) -> Iterator[T]:
        if self.passes >= 1:
            raise RuntimeError("iterator was traversed more than once")
        self.passes += 1
        for item in self._items:
            self.yielded += 1
            yield item


def _make_dataset(count: int = 22) -> tuple[list[EntityRecord], list[RelationRecord]]:
    entities: list[EntityRecord] = []
    for idx in range(count):
        ident = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"idx": idx})
        loc = (
            SourceLocation(
                target_snapshot=SNAPSHOT,
                path=f"src/mod_{idx % 4}.c",
                file_sha256=FILE_SHA,
                start_byte=idx * 10,
                end_byte=idx * 10 + 8,
                start_line=idx + 1,
                end_line=idx + 1,
                start_column=1,
                end_column=9,
                producer_location={"line": idx + 1},
                mapping_method="exact",
                confidence=1.0,
            )
            if idx % 3 != 0
            else None
        )
        entities.append(
            EntityRecord(
                identity=ident,
                native_id=f"sym:{idx}",
                name=f"func_{idx:03d}",
                text=f"void func_{idx:03d}(int arg_{idx}) {{ return; }}",
                payload={"ordinal": idx, "tags": [f"t{idx % 5}"]},
                location=loc,
            )
        )
    relations: list[RelationRecord] = []
    for idx in range(count - 1):
        relations.append(
            RelationRecord(
                kind=RelationKind.CALLS,
                source_id=entities[idx].identity.value,
                target_id=entities[idx + 1].identity.value,
                exact=True,
                confidence=0.6,
                payload={"hop": idx, "source": "weak"},
            )
        )
    return entities, relations


def test_single_pass_unordered_streams_bound_live_batches_and_match_reference_bytes(
    tmp_path: Path,
) -> None:
    entities, relations = _make_dataset(25)
    # Add cross-batch identical entity duplicates and cross-batch stronger relation duplicates.
    dup_entity = entities[2]
    stronger_rel = RelationRecord(
        kind=RelationKind.CALLS,
        source_id=entities[1].identity.value,
        target_id=entities[2].identity.value,
        exact=True,
        confidence=0.95,
        payload={"hop": 1, "source": "strong"},
    )
    weaker_rel = RelationRecord(
        kind=RelationKind.CALLS,
        source_id=entities[4].identity.value,
        target_id=entities[5].identity.value,
        exact=True,
        confidence=0.2,
        payload={"hop": 4, "source": "weaker"},
    )

    ref_builder = IndexBuilder(
        tmp_path / "ref" / "shard.sqlite",
        name="analysis",
        fingerprint="1" * 64,
        target_snapshot=SNAPSHOT,
        shard_id="unit",
    )
    for item in [*entities, dup_entity]:
        ref_builder.add_entity(item)
    for rel in [*relations, stronger_rel, weaker_rel]:
        ref_builder.add_relation(rel)
    ref_builder.add_coverage("cpg", "complete")
    ref_digest = ref_builder.build()

    shuffled_entities = [*entities, dup_entity]
    rng = random.Random(20261204)
    rng.shuffle(shuffled_entities)
    # Force identical duplicate across batch_size=4 boundary (positions 0 and 11).
    shuffled_entities.remove(dup_entity)
    shuffled_entities.remove(dup_entity)
    shuffled_entities.insert(0, dup_entity)
    shuffled_entities.insert(11, dup_entity)

    shuffled_relations = [stronger_rel, *relations, weaker_rel]
    rng.shuffle(shuffled_relations)

    entity_stream = SinglePassStream(shuffled_entities)
    relation_stream = SinglePassStream(shuffled_relations)

    stream_builder = IndexBuilder(
        tmp_path / "stream" / "shard.sqlite",
        name="analysis",
        fingerprint="1" * 64,
        target_snapshot=SNAPSHOT,
        shard_id="unit",
        batch_size=4,
    )
    stream_builder.add_entities(entity_stream)
    stream_builder.add_relations(relation_stream)
    stream_builder.add_coverage("cpg", "complete")
    stream_digest = stream_builder.build()

    assert entity_stream.passes == 1
    assert relation_stream.passes == 1
    assert stream_builder.max_live_entity_batch <= 4
    assert stream_builder.max_live_relation_batch <= 4
    assert stream_builder.entity_count == len(entities)
    assert stream_builder.collapsed_identical_records == 1
    assert stream_digest == ref_digest
    assert (tmp_path / "stream" / "shard.sqlite").read_bytes() == (
        tmp_path / "ref" / "shard.sqlite"
    ).read_bytes()


def test_conflicting_entity_across_batch_boundary_fails_cleanly(tmp_path: Path) -> None:
    entities, _ = _make_dataset(7)
    conflicting = EntityRecord(
        identity=entities[0].identity,
        native_id=entities[0].native_id,
        name=entities[0].name,
        text=entities[0].text,
        payload={"ordinal": 999},
        location=entities[0].location,
    )
    # Place entities[0] in batch 0 (idx 0) and conflicting in batch 2 (idx 6) with batch_size=3.
    ordered = [entities[0], *entities[1:6], conflicting]
    stream = SinglePassStream(ordered)
    target = tmp_path / "conflict" / "shard.sqlite"
    builder = IndexBuilder(
        target,
        name="analysis",
        fingerprint="2" * 64,
        target_snapshot=SNAPSHOT,
        batch_size=3,
    )
    builder.add_entities(stream)
    with pytest.raises(ValueError, match="conflicting entities"):
        builder.build()
    assert stream.passes == 1
    assert not target.exists()
    assert list(target.parent.glob(".building-*")) == []


def test_empty_single_pass_streams_publish_valid_empty_shard(tmp_path: Path) -> None:
    ref = IndexBuilder(
        tmp_path / "ref_empty.sqlite",
        name="source",
        fingerprint="3" * 64,
        target_snapshot=SNAPSHOT,
    )
    ref_digest = ref.build()

    ent_stream: SinglePassStream[EntityRecord] = SinglePassStream([])
    rel_stream: SinglePassStream[RelationRecord] = SinglePassStream([])
    streamed = IndexBuilder(
        tmp_path / "stream_empty.sqlite",
        name="source",
        fingerprint="3" * 64,
        target_snapshot=SNAPSHOT,
        batch_size=2,
    )
    streamed.add_entities(ent_stream)
    streamed.add_relations(rel_stream)
    stream_digest = streamed.build()

    assert ent_stream.passes == 1
    assert rel_stream.passes == 1
    assert streamed.max_live_entity_batch == 0
    assert streamed.max_live_relation_batch == 0
    assert streamed.entity_count == 0
    assert stream_digest == ref_digest == file_sha256(tmp_path / "stream_empty.sqlite")


def test_list_path_batches_executemany_and_cleans_up_on_write_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    entities, relations = _make_dataset(15)
    batch_lengths: list[int] = []
    real_connect = sqlite3.connect

    class _BatchCheckedConn:
        def __init__(self, inner: sqlite3.Connection) -> None:
            self._inner = inner

        def executemany(self, sql: str, seq):  # type: ignore[no-untyped-def]
            materialized = list(seq)
            if "INTO metadata" not in sql and "INTO coverage" not in sql:
                batch_lengths.append(len(materialized))
            return self._inner.executemany(sql, materialized)

        def __getattr__(self, name: str):  # type: ignore[no-untyped-def]
            return getattr(self._inner, name)

    monkeypatch.setattr(
        index_module.sqlite3,
        "connect",
        lambda *a, **kw: _BatchCheckedConn(real_connect(*a, **kw)),
    )

    small = IndexBuilder(
        tmp_path / "batched.sqlite",
        name="analysis",
        fingerprint="4" * 64,
        target_snapshot=SNAPSHOT,
        batch_size=4,
    )
    for item in entities:
        small.add_entity(item)
    for rel in relations:
        small.add_relation(rel)
    batched_digest = small.build()
    assert batch_lengths
    assert max(batch_lengths) <= 4
    assert small.max_live_entity_batch <= 4
    assert small.max_live_relation_batch <= 4

    monkeypatch.setattr(index_module.sqlite3, "connect", real_connect)
    unbatched = IndexBuilder(
        tmp_path / "unbatched.sqlite",
        name="analysis",
        fingerprint="4" * 64,
        target_snapshot=SNAPSHOT,
        batch_size=1000,
    )
    for item in entities:
        unbatched.add_entity(item)
    for rel in relations:
        unbatched.add_relation(rel)
    assert batched_digest == unbatched.build()

    # Simulate transaction failure mid-write and confirm nothing is published.
    def _failing_connect(*a, **kw):  # type: ignore[no-untyped-def]
        conn = real_connect(*a, **kw)

        class _FailOnRelations:
            def executemany(self, sql: str, seq):  # type: ignore[no-untyped-def]
                if "INTO relations" in sql:
                    raise sqlite3.OperationalError("simulated disk full during relations")
                return conn.executemany(sql, seq)

            def __getattr__(self, name: str):  # type: ignore[no-untyped-def]
                return getattr(conn, name)

        return _FailOnRelations()

    monkeypatch.setattr(index_module.sqlite3, "connect", _failing_connect)
    failed_path = tmp_path / "failed" / "shard.sqlite"
    failing = IndexBuilder(
        failed_path,
        name="analysis",
        fingerprint="5" * 64,
        target_snapshot=SNAPSHOT,
        batch_size=4,
    )
    failing.add_entities(SinglePassStream(entities))
    failing.add_relations(SinglePassStream(relations))
    with pytest.raises(sqlite3.OperationalError, match="simulated disk full"):
        failing.build()
    assert not failed_path.exists()
    assert list(failed_path.parent.glob(".building-*")) == []


def test_default_public_interface_bounds_executemany_batches(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    entities, relations = _make_dataset(1_150)
    batch_lengths: list[int] = []
    real_connect = sqlite3.connect

    class _BatchCheckedConn:
        def __init__(self, inner: sqlite3.Connection) -> None:
            self._inner = inner

        def executemany(self, sql: str, seq):  # type: ignore[no-untyped-def]
            materialized = list(seq)
            if "INTO metadata" not in sql and "INTO coverage" not in sql:
                batch_lengths.append(len(materialized))
            return self._inner.executemany(sql, materialized)

        def __getattr__(self, name: str):  # type: ignore[no-untyped-def]
            return getattr(self._inner, name)

    monkeypatch.setattr(
        index_module.sqlite3,
        "connect",
        lambda *a, **kw: _BatchCheckedConn(real_connect(*a, **kw)),
    )

    builder = IndexBuilder(
        tmp_path / "default_batches.sqlite",
        name="analysis",
        fingerprint="6" * 64,
        target_snapshot=SNAPSHOT,
    )
    for item in entities:
        builder.add_entity(item)
    for rel in relations:
        builder.add_relation(rel)
    builder.build()
    assert batch_lengths
    assert max(batch_lengths) <= 1_000


def _sorted_shard(path: Path, entities: list[EntityRecord], relations: list[RelationRecord], *,
                  batch_size: int = 4) -> tuple[IndexBuilder, str]:
    builder = IndexBuilder(path, name="analysis", fingerprint="1" * 64, target_snapshot=SNAPSHOT,
                           shard_id="unit", batch_size=batch_size)
    builder.add_sorted_records(SinglePassStream(entities), SinglePassStream(relations))
    builder.add_coverage("cpg", "partial", "one gap")
    return builder, builder.build()


@pytest.mark.parametrize("count", (0, 1, 25, 400))
def test_sorted_records_give_the_staged_writer_bytes(tmp_path: Path, count: int) -> None:
    entities, relations = _make_dataset(count)
    staged = IndexBuilder(tmp_path / "staged" / "shard.sqlite", name="analysis", fingerprint="1" * 64,
                          target_snapshot=SNAPSHOT, shard_id="unit", batch_size=4)
    staged.add_entities(entities)
    staged.add_relations(relations)
    staged.add_coverage("cpg", "partial", "one gap")
    expected = staged.build()

    path = tmp_path / "sorted" / "shard.sqlite"
    builder, digest = _sorted_shard(
        path, sorted(entities, key=lambda item: item.identity.value),
        sorted(relations, key=lambda item: item.relation_id))

    assert digest == expected == file_sha256(path)
    assert builder.entity_count == staged.entity_count == count
    assert builder.max_live_entity_batch <= 4 and builder.max_live_relation_batch <= 4
    assert [item.name for item in path.parent.iterdir()] == [path.name]


@pytest.mark.parametrize("fault", ("entity order", "entity repeat", "relation order", "relation repeat"))
def test_sorted_records_refuse_any_other_order(tmp_path: Path, fault: str) -> None:
    entities, relations = _make_dataset(9)
    entities.sort(key=lambda item: item.identity.value)
    relations.sort(key=lambda item: item.relation_id)
    records: list[EntityRecord] | list[RelationRecord] = entities if fault.startswith("entity") else relations
    if fault.endswith("order"):
        records.reverse()
    else:
        records.insert(4, records[3])  # type: ignore[arg-type]
    path = tmp_path / "shard" / "shard.sqlite"

    with pytest.raises(ValueError, match="not in unique key order"):
        _sorted_shard(path, entities, relations)

    assert not path.exists()


def test_sorted_records_do_not_mix_with_other_records(tmp_path: Path) -> None:
    entities, relations = _make_dataset(3)
    builder = IndexBuilder(tmp_path / "shard.sqlite", name="analysis", fingerprint="1" * 64,
                           target_snapshot=SNAPSHOT)
    builder.add_sorted_records(entities[:1], ())
    builder.add_entity(entities[1])
    with pytest.raises(ValueError, match="mixes sorted streams"):
        builder.build()


class _DecodedPayload(Mapping[str, object]):
    """A payload that counts its decodes, as a compressed producer payload does."""

    def __init__(self, data: dict[str, object]) -> None:
        self._data = data
        self.decodes = 0

    def __getitem__(self, key: str) -> object:
        self.decodes += 1
        return self._data[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    def __len__(self) -> int:
        return len(self._data)

    def items(self) -> ItemsView[str, object]:
        self.decodes += 1
        return self._data.items()


def test_sorted_writer_decodes_each_payload_once_and_writes_the_same_shard(tmp_path: Path) -> None:
    entities, relations = _make_dataset()
    digests = []
    payloads: list[_DecodedPayload] = []
    for lazy in (False, True):
        builder = IndexBuilder(
            tmp_path / str(lazy) / "shard.sqlite", name="analysis", fingerprint="1" * 64,
            target_snapshot=SNAPSHOT, shard_id="unit",
        )
        streams: list[list[EntityRecord] | list[RelationRecord]] = []
        for records, key in ((entities, lambda r: r.identity.value), (relations, lambda r: r.relation_id)):
            ordered = sorted(records, key=key)
            if lazy:
                payloads += [_DecodedPayload(dict(record.payload)) for record in ordered]
                ordered = [
                    replace(record, payload=payload)
                    for record, payload in zip(ordered, payloads[-len(ordered):], strict=True)
                ]
            streams.append(ordered)
        for payload in payloads:
            payload.decodes = 0
        builder.add_sorted_records(streams[0], streams[1])
        digests.append(builder.build())

    assert digests[0] == digests[1]
    assert {payload.decodes for payload in payloads} == {1}
