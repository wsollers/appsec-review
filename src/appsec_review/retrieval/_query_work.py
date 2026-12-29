"""Physical shard work observed during one logical retrieval operation."""
from __future__ import annotations

from contextvars import ContextVar
from dataclasses import dataclass, field
import json
import sqlite3
from typing import Any, Mapping, Sequence, TYPE_CHECKING

if TYPE_CHECKING:
    from .core import ShardGroup


class RequestError(ValueError):
    """The arguments cannot be answered. The caller's mistake, never a fault of the index."""


class CursorError(RequestError):
    """The cursor is not one that this request returned."""


@dataclass(slots=True)
class _QueryWork:
    tool: str
    request_hash: str
    started: float
    indexes: dict[str, ShardGroup]
    response: Mapping[str, Any] | None = None
    duration_ms: int | None = None
    result_count: int | None = None
    considered: set[str] = field(default_factory=set)
    shards_candidate: int = 0
    shards_opened: int = 0
    route_cache_hit: bool | None = None
    snapshot_cache_hits: int = 0
    snapshot_cache_misses: int = 0
    diagnostics: dict[str, Any] | None = None
    worker_wait_ms: int | None = None  # Set on the outermost lookup of a request to a worker process.
    swift_enabled: bool | None = None  # The run's setting, checked once per lookup.
    list_hash: str = ""  # What its cursors are bound to: the request without its page size.

    def complete(self, response: Mapping[str, Any], *, duration_ms: int | None = None,
                 result_count: int | None = None) -> None:
        if self.response is not None:
            raise RuntimeError("retrieval query already completed")
        self.response = response
        self.duration_ms = duration_ms
        self.result_count = result_count

    def consider(self, name: str) -> None:
        if name not in self.considered:
            self.considered.add(name)
            self.shards_candidate += len(dict.get(self.indexes, name, ()))

    def route(self, hit: bool) -> None:
        # A mixed lookup wasn't served wholly by warm routes. None means no route was consulted.
        self.route_cache_hit = hit and self.route_cache_hit is not False

    def include(self, child: _QueryWork) -> None:
        self.shards_candidate += child.shards_candidate
        self.shards_opened += child.shards_opened
        self.snapshot_cache_hits += child.snapshot_cache_hits
        self.snapshot_cache_misses += child.snapshot_cache_misses
        if child.route_cache_hit is not None:
            self.route(child.route_cache_hit)

    def metrics(self) -> dict[str, int | bool | None]:
        return {"shards_candidate": self.shards_candidate, "shards_opened": self.shards_opened,
                "route_cache_hit": self.route_cache_hit, "snapshot_cache_hits": self.snapshot_cache_hits,
                "snapshot_cache_misses": self.snapshot_cache_misses}


_QUERY: ContextVar[_QueryWork | None] = ContextVar("appsec_retrieval_query", default=None)


def query_active() -> bool:
    return _QUERY.get() is not None


_DEFAULT_SQLITE_CONNECT = sqlite3.connect


def connect_shard(uri: str, *, timeout: float = 5.0) -> sqlite3.Connection:
    """Count successful opens, including custody-only reads; the caller owns the handle."""
    if sqlite3.connect is _DEFAULT_SQLITE_CONNECT:
        database = sqlite3.connect(uri, uri=True, timeout=timeout, check_same_thread=False)
    else:
        database = sqlite3.connect(uri, uri=True, timeout=timeout)
    work = _QUERY.get()
    if work is not None:
        work.shards_opened += 1
    return database


def read_packed(database: sqlite3.Connection, columns: str, source: str,
                values: Sequence[Any] = ()) -> list[list[Any]]:
    """All rows of ``SELECT columns FROM source`` in one piece. Their order is not defined.

    ``sqlite3`` gives up the interpreter lock for every row it hands over. Beside other busy threads
    each row then waits for a thread switch, so a lookup of a few thousand rows took over ten seconds.

    Columns must be text, integers or NULL. Append ``|| ''`` to a ``json_extract`` text column:
    SQLite would otherwise insert its value as JSON and not as text.
    """
    row = database.execute(f"SELECT json_group_array(json_array({columns})) FROM {source}", values).fetchone()
    return json.loads(row[0])
