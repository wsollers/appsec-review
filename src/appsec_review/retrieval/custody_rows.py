"""The locations of a shard whose source text is not the target's own file."""

from __future__ import annotations

from collections.abc import Iterator
import json
import sqlite3

from appsec_review.retrieval.model import canonical_json
from appsec_review.retrieval.source_resolution import source_native

# Nearly every location only names the tool that reported it, and a shard has millions of them. SQLite
# passes on the few that ``source_native`` can say something about: those that name a source domain or
# backing, that may spell those names with escapes, or that are not a JSON object and must be refused.
_CANDIDATES = (
    "SELECT DISTINCT path, file_sha256, producer_location_json FROM locations "
    "WHERE producer_location_json NOT IN ('{}', '{\"source_domain\":\"target\"}') "
    "AND (instr(producer_location_json, 'source_') OR instr(producer_location_json, '\\u') "
    "OR substr(producer_location_json, 1, 1) <> '{' OR NOT json_valid(producer_location_json))"
)


def selected_custody_rows(database: sqlite3.Connection) -> Iterator[tuple[str, str, bytes]]:
    """What ``index._selected_custody_rows`` returns, without parsing every location in Python."""
    for path, sha256, raw in database.execute(_CANDIDATES):
        native = source_native(json.loads(raw))
        if native:
            yield path, sha256, canonical_json(native)
