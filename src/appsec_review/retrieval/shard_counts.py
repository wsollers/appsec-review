"""Row counts of a sealed index shard, counted once per run and remembered in a receipt.

Counting reads the whole entity table and parses the payload of every AST row. The receipt is bound to
the shard's SHA-256 and to this module's code; without a matching one the shard is counted again.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from functools import lru_cache
from pathlib import Path
import sqlite3
from typing import Any

from appsec_review.retrieval import syntax_contract
from appsec_review.storage import platform_file_sha256

Counts = tuple[tuple[str, int], ...]

COUNTS = "counts"


def projection_counts(database: sqlite3.Connection, shard: Mapping[str, Any]) -> Counts:
    # Count queryable rows, not generic AST or inventory entities from a different producer.
    name = shard["name"]
    if name == "analysis" and shard.get("producer", {}).get("job") == "job_tree_sitter_ast":
        # Nearly every row is an AST node and few carry either block: read the table once in its own order
        # (the "+" keeps the kind index out) and look up the location of a matching row only.
        cfg, syntax = database.execute(
            "SELECT count(*) FILTER (WHERE json_extract(e.payload_json, '$.cfg.schema')=?1), "
            "count(*) FILTER (WHERE json_extract(e.payload_json, '$.syntax.schema')=?2 "
            "AND json_type(e.payload_json, '$.syntax.source_identity')='text') "
            "FROM entities e CROSS JOIN locations l ON e.identity=l.entity_id WHERE +e.kind='ast_node' "
            "AND (json_extract(e.payload_json, '$.cfg.schema')=?1 "
            "OR json_extract(e.payload_json, '$.syntax.schema')=?2)",
            (syntax_contract.CFG_SCHEMA, syntax_contract.SCHEMA)).fetchone()
        return (("cfg_function", cfg), ("syntax", syntax))
    if name == "inventory":
        count, = database.execute(
            "SELECT count(*) FROM entities WHERE json_extract(payload_json, '$.job_id')='job_sanitizer_build' "
            "AND json_extract(payload_json, '$.record_type')='sanitizer_readiness'").fetchone()
        return (("sanitizer_readiness", count),)
    return ()


def count_rows(database: sqlite3.Connection, shard: Mapping[str, Any]) -> tuple[Counts, Counts]:
    """The rows of each entity kind and of each projection, read from the shard."""
    kinds = tuple((kind, rows) for kind, rows in database.execute(
        "SELECT kind, count(*) FROM entities GROUP BY kind ORDER BY kind"))
    return kinds, projection_counts(database, shard)


@lru_cache(maxsize=1)
def _validator() -> str | None:
    """The version of the counting code: a change to it asks for a new count."""
    try:
        return "/".join((COUNTS, "1", *(platform_file_sha256(Path(str(source)))
                                        for source in (__file__, syntax_contract.__file__))))
    except (OSError, ValueError):
        return None


def _restored(_sha256: str, result: Any) -> tuple[Counts, Counts]:
    def counts(rows: Iterable[Any]) -> Counts:
        found = tuple((name, number) for name, number in rows)
        if not all(isinstance(name, str) and type(number) is int and number >= 0 for name, number in found):
            raise ValueError("shard counts are malformed")
        return found

    kinds, projections = result
    return counts(kinds), counts(projections)


def shard_counts(run_root: Path, path: Path, shard: Mapping[str, Any], database: sqlite3.Connection, *,
                 wait: bool) -> tuple[Counts, Counts]:
    """What ``count_rows`` returns, or what it returned to another process of this run.

    ``wait`` lets a process wait for another one that is counting the same shard. A lookup with a short
    deadline must not.
    """
    from appsec_review.storage.shard_receipts import ShardCheck, checked_once
    from appsec_review.storage.validation import current_validation

    sha256 = str(shard["sha256"])
    validation = current_validation(run_root)
    return checked_once(
        ShardCheck(run_root, path, COUNTS, _validator(), sha256,
                   {"name": shard["name"], "producer_job": shard.get("producer", {}).get("job")},
                   None if validation is None else validation.verified_stamp(path, sha256)),
        lambda: count_rows(database, shard), describe=lambda counts: (sha256, counts), restore=_restored, wait=wait)
