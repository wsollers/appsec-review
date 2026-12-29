"""Publication of derived link and precomputed shards with content-addressed reuse.

A derived shard is keyed by its rule version, the exact identities of the accepted shards and
pinned artifacts it reads, and its bounded settings. An unchanged key reuses the immutable shard;
changing one rule rebuilds only that shard and the products that declare it as an input.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from itertools import islice
import json
import os
from pathlib import Path
import re
from typing import Any

from appsec_review.indexing.store import digest
from appsec_review.retrieval.index import INDEX_SCHEMA, IndexBuilder, IndexIdentity
from appsec_review.retrieval.model import (
    EntityKind, EntityRecord, LogicalIdentity, RelationKind, RelationRecord, SourceLocation,
    producer_data_cuts,
)
from appsec_review.retrieval.precomputed import FACT_SCHEMA
from appsec_review.storage import canonical_json, file_sha256
from appsec_review.storage.shared import safe_path


DERIVED_SCHEMA = "appsec-review/derived-shard/1"
AUTHORITY = "computed from accepted run-owned evidence; a fact or link is not a tool finding"
PUBLISHED_GAP_LIMIT = 2_000


_OMITTED = re.compile(r"truncated: (\d+) additional gap\(s\) omitted.*")
_NOTHING = re.compile(r"(?i)\bnothing (?:was |is )?mapped\b|(?<![\d.,])0 (?:were |was |are )?mapped\b"
                      r"|(?<![\d.,])0 of [1-9]|\bno [\w -]+ fact was derivable\b")
_VARIABLE = re.compile(r"""'[^']*'|"[^"]*"|\S*[\d/\\]\S*""")


def says_nothing_mapped(gap: str) -> bool:
    """Whether a gap reports an empty result; a shortened list must never leave such a gap out."""
    return _NOTHING.search(gap) is not None


def _shortened(values: Sequence[str], limit: int) -> list[tuple[str, str]]:
    """The gaps that fit, each with a note on how many of its kind are left out, then the total left out."""
    earlier = [_OMITTED.fullmatch(value) for value in values]
    values = [value for value, match in zip(values, earlier) if match is None]
    omitted = sum(int(match.group(1)) for match in earlier if match is not None)
    kinds = [_VARIABLE.sub("#", value) for value in values]
    first: dict[str, int] = {}
    for index, kind in enumerate(kinds):
        first.setdefault(kind, index)
    examples = sorted(first.values(), key=lambda index: (
        0 if says_nothing_mapped(values[index]) else 1 if "unavailable" in values[index].lower() else 2, index))
    chosen = examples[:max(limit - 1, 0)]
    others = (index for index in range(len(values)) if first[kinds[index]] != index)
    chosen.extend(islice(others, max(limit - 1 - len(chosen), 0)))
    kept = set(chosen)
    left = Counter(kind for index, kind in enumerate(kinds) if index not in kept)
    leading = [index for index in examples if index in kept and says_nothing_mapped(values[index])]
    rows = []
    for index in [*leading, *sorted(kept.difference(leading))]:
        more = left[kinds[index]] if len(first) > 1 and first[kinds[index]] == index else 0
        rows.append((values[index], f" (+{more} more of this kind)" if more else ""))
    total = f"truncated: {omitted + len(values) - len(kept)} additional gap(s) omitted"
    hidden = len(examples) - sum(1 for index in examples if index in kept)
    return [*rows, (total, f", {hidden} kind(s) of gap not shown" if hidden else "")]


def bounded_gaps(gaps: Sequence[str], *, limit: int = 20, characters: int = 300) -> list[str]:
    """Bound display diagnostics while explicitly accounting for every omitted gap and character.

    A list over the limit keeps one example of every kind of gap before it repeats a kind, and puts the
    gaps that say nothing was mapped first. Gaps are of one kind when they differ only in names in quotes,
    numbers, identifiers and paths.
    """
    values = [str(gap) for gap in gaps]
    result = []
    for value, note in _shortened(values, limit) if len(values) > limit else ((value, "") for value in values):
        if len(value) + len(note) > characters:
            # Reserve a fixed suffix budget so the omitted count includes the displaced text.
            prefix = value[:characters - 64 - len(note)]
            value = f"{prefix} [truncated: {len(value) - len(prefix)} characters omitted]"
        result.append(value + note)
    return result


@dataclass(slots=True)
class Derived:
    """Entities, relations and coverage of one derived shard before publication."""

    entities: list[EntityRecord] = field(default_factory=list)
    relations: list[RelationRecord] = field(default_factory=list)
    coverage: list[tuple[str, str, str | None]] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    counts: dict[str, int] = field(default_factory=dict)

    def count(self, name: str, amount: int = 1) -> None:
        self.counts[name] = self.counts.get(name, 0) + amount

    def gap(self, text: str) -> None:
        if text not in self.gaps:
            self.gaps.append(text)

    def relate(self, kind: RelationKind, source: str, target: str, *, exact: bool, confidence: float,
               method: str, ambiguity: str | None = None, **payload: Any) -> None:
        self.relations.append(RelationRecord(kind, source, target, exact, confidence,
                                             None if exact else (ambiguity or f"{method} join"),
                                             {"mapping_method": method, **payload}))
        self.count("exact_links" if exact else "ambiguous_links")


def location_from(snapshot: str, value: Mapping[str, Any] | None, method: str | None = None) -> SourceLocation | None:
    """Copy an accepted upstream location; the mapping method and ambiguity are preserved."""
    if not value or value.get("path") is None or value.get("file_sha256") is None:
        return None
    return SourceLocation(
        snapshot, str(value["path"]), str(value["file_sha256"]), int(value["start_byte"]), int(value["end_byte"]),
        int(value["start_line"]), int(value["end_line"]), int(value["start_column"]), int(value["end_column"]),
        {"copied_from": "accepted-upstream-location"}, method or str(value.get("mapping_method") or "upstream"),
        float(value.get("confidence") if value.get("confidence") is not None else 1.0),
        bool(value.get("ambiguous")))


def fact(snapshot: str, query_set: str, rule_version: str, key: Mapping[str, Any], *, name: str, text: str,
         result: Mapping[str, Any], basis: str, upstream: Sequence[Mapping[str, Any]],
         subject_identity: str | None = None, subject_path: str | None = None, status: str = "complete",
         gaps: Sequence[str] = (), location: Mapping[str, Any] | SourceLocation | None = None,
         fact_type: str = "fact") -> EntityRecord:
    """Build one ``precomputed_fact`` entity under the versioned fact contract."""
    identity = LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, snapshot, {"query_set": query_set, "key": dict(key)})
    payload = {
        "schema": FACT_SCHEMA, "query_set": query_set, "fact_type": fact_type, "rule_version": rule_version,
        "subject_identity": subject_identity, "subject_path": subject_path, "result": dict(result),
        "basis": basis, "upstream": list(upstream)[:32], "coverage_status": status,
        "gaps": bounded_gaps(gaps), "authority": AUTHORITY,
    }
    resolved = location if isinstance(location, SourceLocation) or location is None else location_from(snapshot, location)
    return EntityRecord(identity, digest(dict(key))[:32], name[:512], text[:4096], payload, resolved)


def _write_checkpoint(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.is_file():
        if path.read_bytes() == payload:
            return
        raise ValueError(f"immutable derived checkpoint conflicts with existing bytes: {path}")
    tmp = path.parent / f".tmp.{path.name}.{os.getpid()}"
    tmp.write_bytes(payload)
    os.chmod(tmp, 0o444)
    os.replace(tmp, path)


STORE_LIMITS_RULE = "store-limits/2"


def record_store_cuts(derived: Derived) -> None:
    """Report what the row store will leave out: it keeps only the first part of a long list, object or text.

    A product that must keep every entry stores it in relations or pages; for all others the loss is a gap of the
    row and of the shard, counted by field.
    """
    lost: dict[tuple[str, str], list[int]] = {}
    for record in (*derived.entities, *derived.relations):
        cuts = producer_data_cuts(record.payload)
        if not cuts:
            continue
        for key, amount in cuts.items():
            total = lost.setdefault(key, [0, 0])
            total[0] += amount
            total[1] += 1
        if isinstance(record, EntityRecord) and isinstance(record.payload.get("gaps"), list):
            record.payload["gaps"] = bounded_gaps([
                *(f"truncated: store limit: {amount} {unit} of {name} omitted"
                  for (name, unit), amount in sorted(cuts.items())), *record.payload["gaps"]])
            if record.payload.get("coverage_status") == "complete":
                record.payload["coverage_status"] = "partial"
    for (name, unit), (amount, rows) in sorted(lost.items()):
        gap = f"truncated: store limit: {amount} {unit} of {name} omitted on {rows} row(s)"
        derived.gap(gap)
        derived.coverage.append(("store_limits", "partial", gap))
        derived.count(f"store_omitted:{name}", amount)


def publish_derived(
    run_root: Path, *, index: str, shard_id: str, job_id: str, unit_id: str, rule: str, rule_version: str,
    snapshot: str, inputs: Mapping[str, Any], build: Callable[[], Derived],
    producer: Mapping[str, Any] | None = None,
    shared: Any = None,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """Publish or reuse one derived shard; ``inputs`` must fully identify everything ``build`` reads."""
    del shared
    fingerprint = digest({"schema": DERIVED_SCHEMA, "index": index, "shard_id": shard_id, "rule": rule,
                          "rule_version": rule_version, "store_limits": STORE_LIMITS_RULE,
                          "target_snapshot": snapshot, "inputs": inputs})
    if output_dir is not None:
        base_out = Path(output_dir)
        path = base_out / index / shard_id / f"{fingerprint}.sqlite"
        checkpoint = base_out / "checkpoints" / index / shard_id / f"{fingerprint}.json"
    else:
        path = run_root / "data" / "indices" / index / shard_id / f"{fingerprint}.sqlite"
        checkpoint = run_root / "data" / "indexing" / "checkpoints" / index / shard_id / f"{fingerprint}.json"
    safe_path(run_root, path.relative_to(run_root).as_posix())
    safe_path(run_root, checkpoint.relative_to(run_root).as_posix())
    if path.is_file() and checkpoint.is_file():
        document = json.loads(checkpoint.read_text(encoding="utf-8"))
        identity = document.get("index_identity", {})
        if (document.get("schema") != DERIVED_SCHEMA or document.get("fingerprint") != fingerprint
                or document.get("inputs_sha256") != digest(inputs)
                or identity.get("relative_path") != path.relative_to(run_root).as_posix()
                or file_sha256(path) != identity.get("sha256")):
            raise ValueError("derived checkpoint/shard integrity mismatch")
        return {**document, "reused": True, "shared_receipt": None}
    if checkpoint.exists():
        raise ValueError("derived checkpoint has no immutable shard")
    derived = build()
    record_store_cuts(derived)
    builder = IndexBuilder(path, name=index, fingerprint=fingerprint, target_snapshot=snapshot, shard_id=shard_id)
    seen: set[str] = set()
    for entity in derived.entities:
        if entity.identity.value not in seen:
            seen.add(entity.identity.value)
            builder.add_entity(entity)
    relation_ids: set[str] = set()
    for relation in derived.relations:
        if relation.relation_id not in relation_ids:
            relation_ids.add(relation.relation_id)
            builder.add_relation(relation)
    for area, status, gap in derived.coverage:
        builder.add_coverage(area, status, gap)
    sha = builder.build()
    states = [status for _area, status, _gap in derived.coverage]
    terminal = ("UNAVAILABLE" if states and all(value == "unavailable" for value in states) else
                "PARTIAL" if derived.gaps or any(value != "complete" for value in states) else "SUCCEEDED")
    identity = IndexIdentity(index, INDEX_SCHEMA, sha, fingerprint, path.relative_to(run_root).as_posix(),
                             {"job": job_id, "unit": unit_id, "rule": rule, "rule_version": rule_version,
                              **dict(producer or {})}, tuple(bounded_gaps(derived.gaps, limit=50)), shard_id)
    document = {"schema": DERIVED_SCHEMA, "fingerprint": fingerprint, "rule": rule, "rule_version": rule_version,
                "index_identity": asdict(identity), "inputs_sha256": digest(inputs),
                "counts": {**dict(sorted(derived.counts.items())), "entities": len(seen),
                           "relations": len(relation_ids)},
                "gaps": bounded_gaps(derived.gaps, limit=PUBLISHED_GAP_LIMIT, characters=4096),
                "gap_count": len(derived.gaps), "terminal_status": terminal}
    _write_checkpoint(checkpoint, canonical_json(document))
    return {**document, "reused": False, "shared_receipt": None}
