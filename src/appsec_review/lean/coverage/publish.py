"""Write the shards of the index and the manifest that names them."""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from appsec_review.private_index import INDEX
from appsec_review.retrieval.index import index_fingerprint
from appsec_review.retrieval.model import EntityKind, EntityRecord, LogicalIdentity
from appsec_review.storage.atomic import canonical_json_sha256

from . import builder
from .binaries import IMAGE
from .builder import FINDINGS, FUNCTIONS, CoverageBuilder
from .query import LOOKUP_ONLY, MANIFEST_SCHEMA, totals
from .records import Row

#: Raise it when equal inputs would give other rows.
FORMAT = "1"


def _entities(rows: Mapping[str, Sequence[Row]], target_snapshot: str) -> Iterable[EntityRecord]:
    def entity(kind: EntityKind, key: str, name: str, payload: Row) -> EntityRecord:
        return EntityRecord(LogicalIdentity.derive(kind, target_snapshot, {"lean_coverage": key}), key[:4096],
                            name[:4096], "", payload)

    for row in rows.get(builder.FUNCTION_ROWS.name, ()):
        yield entity(EntityKind.SYMBOL, row["function_key"], row["qualified_name"] or row["function_key"], {
            name: row[name] for name in ("path", "start_line", "end_line", "kind", "level", "binary_status")})
    for row in rows.get(builder.BINARIES.name, ()):
        if row["role"] == IMAGE:
            yield entity(EntityKind.EXECUTABLE, row["sha256"], row["name"], {
                name: row[name] for name in ("sha256", "build_id", "kind")})
    for row in rows.get(builder.FINDING_ROWS.name, ()):
        yield entity(EntityKind.FINDING_PACKAGE, row["claim_id"], row["claim_id"], {
            name: row[name] for name in ("source_finding_id", "status", "outcome")})


def write_shard(folder: Path, shard: str, rows: Mapping[str, Sequence[Row]], *, target_snapshot: str) -> Row:
    """Write one shard and return its line in the manifest. The same rows give the same file."""
    sources = rows[builder.SOURCES.name]
    fingerprint = index_fingerprint(
        name=INDEX, target_snapshot=target_snapshot,
        producer_artifacts=[{"path": row["path"], "sha256": row["sha256"]} for row in sources],
        tool_identity={"name": INDEX, "format": FORMAT}, parser_identity=canonical_json_sha256(rows),
        normalizer_identity=shard, mapping_identity=FORMAT)
    path = folder / f"{shard}.sqlite"
    index = CoverageBuilder(path, shard=shard, fingerprint=fingerprint, target_snapshot=target_snapshot, rows=rows)
    for entity in _entities(rows, target_snapshot):
        index.add_entity(entity)
    gaps = totals(rows[builder.GAPS.name])
    index.add_coverage(shard, "partial" if gaps else "complete",
                       ", ".join(f"{code}: {count}" for code, count in gaps.items()) or None)
    sha256 = index.build()
    return {"shard": shard, "path": path.name, "sha256": sha256, "fingerprint": fingerprint,
            "rows": {name: len(items) for name, items in sorted(rows.items())}, "gaps": gaps}


def manifest(run_id: str, target_snapshot: str, shards: Sequence[Row], parts: Mapping[str, Mapping[str, Sequence[Row]]],
             failures: Mapping[str, str]) -> dict[str, Any]:
    sources = {row["path"]: row for rows in parts.values() for row in rows[builder.SOURCES.name]}
    overall = next((row for row in parts.get(FUNCTIONS, {}).get(builder.TOTALS.name, ()) if row["scope"] == "all"), None)
    return {
        "schema": MANIFEST_SCHEMA, "run_id": run_id, "target_snapshot": target_snapshot, "shards": list(shards),
        "missing_parts": {name: failures.get(name, "the run has no such records") for name in (FUNCTIONS, FINDINGS)
                          if name not in parts},
        "functions": overall, "inputs": [sources[name] for name in sorted(sources)], "note": LOOKUP_ONLY,
    }
