"""What the club bridge's zero-guard check needs from all code-graph and CFG rows of one source file.

A file can have more than 100,000 graph rows and several claims. The rows are read once per file, one page at a
time, and only the few fields that the check compares are kept. A read that stops early, for whatever reason, is
never complete, so it can never support "no guard here".
"""
from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field
import threading
import time
from typing import Any, NamedTuple
import weakref

from appsec_review.machine_faults import raise_machine_fault
from appsec_review.review.independent_club import LOGICAL_ID_RE

# One read of a file stops at either bound. The largest file seen so far has about 100,000 graph rows.
MAX_FILE_ROWS = 1_000_000
MAX_FILE_SECONDS = 300.0
# An incomplete read is repeated for the next claim, unless it already took this long.
_RETRY_BELOW_SECONDS = 30.0
_MAX_CACHED_ROWS = 1_000_000

FUNCTION_ROW_KINDS = frozenset({"symbol", "sink_site", "call_site", "entry_point", "dataflow_path"})


def pos_int(val: Any) -> int | None:
    return val if isinstance(val, int) and not isinstance(val, bool) and val >= 1 else None


def _line_span(loc: Any) -> tuple[int | None, int | None]:
    if not isinstance(loc, Mapping):
        return None, None
    s = pos_int(loc.get("start_line") if loc.get("start_line") is not None else loc.get("line"))
    e = pos_int(loc.get("end_line"))
    return (None, None) if s is None else (s, max(s, e if e is not None else s))


def row_line_span(row: Mapping[str, Any]) -> tuple[int | None, int | None]:
    return _line_span(row.get("location"))


def spans_overlap(a_start: int | None, a_end: int | None, b_start: int | None, b_end: int | None) -> bool:
    if a_start is None or b_start is None:
        return False
    ae = max(a_start, a_end if a_end is not None else a_start)
    be = max(b_start, b_end if b_end is not None else b_start)
    return a_start <= be and b_start <= ae


@dataclass
class EnclosingFunction:
    """The function around a cited construct: its line range and everything known to belong to it."""

    start: int | None = None
    end: int | None = None
    symbols: set[str] = field(default_factory=set)
    names: set[str] = field(default_factory=set)
    sinks: set[str] = field(default_factory=set)

    def widen(self, start: int | None, end: int | None) -> None:
        if start is None or end is None:
            return
        self.start = start if self.start is None else min(self.start, start)
        self.end = end if self.end is None else max(self.end, end)

    def add_links(self, fact: "FileFact") -> None:
        self.symbols.update(item for item in (fact.own_symbol, fact.symbol) if item and LOGICAL_ID_RE.fullmatch(item))
        self.names.update(item for item in (fact.own_name, fact.qualified_name, fact.function, fact.display) if item)
        self.sinks.update(item for item in (fact.own_sink, fact.sink) if item and LOGICAL_ID_RE.fullmatch(item))

    def contains(self, fact: "FileFact") -> bool:
        return (
            self.start is None
            or spans_overlap(self.start, self.end, fact.start, fact.end)
            or (fact.sink is not None and fact.sink in self.sinks)
            or (fact.function is not None and fact.function in self.names)
            or (fact.symbol is not None and fact.symbol in self.symbols)
            or (fact.display is not None and fact.display in self.names)
            or spans_overlap(self.start, self.end, fact.condition_start, fact.condition_end)
        )


class FileFact(NamedTuple):
    """The fields of a graph row that tie it to a function."""

    start: int | None
    end: int | None
    sink: str | None
    function: str | None
    symbol: str | None
    display: str | None
    condition_start: int | None
    condition_end: int | None
    own_symbol: str | None
    own_name: str | None
    own_sink: str | None
    qualified_name: str | None


def _text(value: Any) -> str | None:
    return (value.strip() or None) if isinstance(value, str) else None


def file_fact(row: Mapping[str, Any]) -> FileFact:
    kind, identity = str(row.get("kind") or ""), str(row.get("identity") or "")
    known = LOGICAL_ID_RE.fullmatch(identity) is not None
    payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else {}
    result = payload.get("result") if isinstance(payload.get("result"), Mapping) else {}
    enclosing = result.get("enclosing_function") if isinstance(result.get("enclosing_function"), Mapping) else {}
    sink = result.get("sink") if isinstance(result.get("sink"), Mapping) else {}
    condition = result.get("condition") if isinstance(result.get("condition"), Mapping) else {}
    symbol, sink_site = enclosing.get("symbol"), sink.get("sink_site")
    return FileFact(
        *row_line_span(row),
        sink_site if isinstance(sink_site, str) else None,
        _text(result.get("function")),
        symbol if isinstance(symbol, str) else None,
        _text(enclosing.get("display")),
        *_line_span(condition.get("location")),
        identity if known and kind == "symbol" else None,
        _text(str(row.get("name") or "")) if known and kind == "symbol" else None,
        identity if known and kind == "sink_site" else None,
        _text(payload.get("qualified_name")),
    )


def _is_active_guard_fact(row: Mapping[str, Any]) -> bool:
    payload = row.get("payload")
    res = payload.get("result") if isinstance(payload, Mapping) else None
    if isinstance(res, Mapping) and res.get("guard_state") == "none" and res.get("condition") in (None, ""):
        return False
    return True


def _is_active_range_fact(row: Mapping[str, Any]) -> bool:
    payload = row.get("payload")
    res = payload.get("result") if isinstance(payload, Mapping) else None
    if not isinstance(res, Mapping):
        return True
    if res.get("applicability") == "not_applicable":
        return False
    interval = res.get("interval")
    if (
        isinstance(interval, Mapping)
        and interval.get("lower") == "unknown"
        and interval.get("upper") == "unknown"
        and not res.get("conversions")
        and not res.get("sign_change")
    ):
        return False
    return True


def read_file_pages(query: Callable[..., Mapping[str, Any]], *, clock: Callable[[], float] = time.monotonic,
                    **parameters: Any) -> Iterator[list[Mapping[str, Any]]]:
    """Yield the pages of a cursor-paged query; raise ``LookupError`` if some of its rows cannot be read."""
    cursor: str | None = None
    rows, deadline = 0, clock() + MAX_FILE_SECONDS
    while True:
        response = query(cursor=cursor, **parameters)
        page = list(response.get("results") or ())
        cursor = (response.get("pagination") or {}).get("next_cursor")
        if response.get("status") != "ok" or (cursor is None and response.get("truncated")):
            raise LookupError("a page of the file's rows was not read in full")
        yield page
        if cursor is None:
            return
        rows += len(page)
        if not page or rows >= MAX_FILE_ROWS or clock() >= deadline:
            raise LookupError("the file has more rows than one read may take")


class GraphFile:
    """All graph rows of one file, reduced to what the zero-guard check compares."""

    def __init__(self, pages: Iterable[Iterable[Mapping[str, Any]]]) -> None:
        shared: dict[Any, Any] = {}
        spans: dict[str, tuple[int, int, str | None]] = {}
        by_symbol: dict[str, tuple[int, int]] = {}
        by_name: dict[str, tuple[int, int]] = {}
        self.function_rows: list[FileFact] = []
        self.sinks: list[tuple[FileFact, Mapping[str, Any]]] = []
        # Rows that differ in nothing the check compares are kept once: guard rows repeat a lot.
        active: dict[FileFact, None] = {}

        def extend(extents: dict[str, tuple[int, int]], key: str | None, start: int, end: int) -> None:
            if key:
                low, high = extents.get(key, (start, end))
                extents[key] = (min(low, start), max(high, end))

        for page in pages:
            for row in page:
                kind = str(row.get("kind") or "")
                fact = FileFact._make(shared.setdefault(item, item) for item in file_fact(row))
                if fact.start is not None and fact.end is not None:
                    for key in {fact.own_symbol, fact.symbol}:
                        extend(by_symbol, key, fact.start, fact.end)
                    for key in {fact.own_name, fact.qualified_name, fact.function, fact.display}:
                        extend(by_name, key, fact.start, fact.end)
                    if fact.own_symbol:
                        spans[fact.own_symbol] = (fact.start, fact.end, fact.own_name)
                if kind in FUNCTION_ROW_KINDS:
                    self.function_rows.append(fact)
                    if kind == "sink_site":
                        scope = (row.get("payload") or {}).get("scope")
                        if isinstance(scope, Mapping):
                            key = ("scope", repr(scope.get("scope_id")), repr(scope.get("language")))
                            scope = shared.setdefault(key, {name: scope.get(name) for name in ("scope_id", "language")})
                        self.sinks.append((fact, {"identity": row.get("identity"), "payload": {"scope": scope}}))
                elif (kind == "guard_fact" and _is_active_guard_fact(row)) or (
                        kind == "range_fact" and _is_active_range_fact(row)):
                    active.setdefault(fact)
        self.active_facts = list(active)
        # A symbol spans its own lines and those of every row that names it as its function.
        self.symbols: list[tuple[str, int, int, str | None]] = []
        for symbol, (start, end, name) in spans.items():
            extents = [(start, end), by_symbol.get(symbol, (start, end)), by_name.get(name or "", (start, end))]
            self.symbols.append((symbol, min(low for low, _ in extents), max(high for _, high in extents), name))

    def __len__(self) -> int:
        return len(self.function_rows) + len(self.active_facts)


class _Slot:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.kept = False
        self.value: Any = None


class FileReads:
    """Values read per file, shared by all claims and threads that use one retrieval core."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._slots: OrderedDict[tuple[str, str], _Slot] = OrderedDict()

    def get(self, kind: str, path: str, load: Callable[[], Any], *,
            clock: Callable[[], float] = time.monotonic) -> Any | None:
        """The value of ``load``, or ``None`` when it could not read everything. Claims on one file wait for one read."""
        with self._lock:
            slot = self._slots.setdefault((kind, path), _Slot())
            self._slots.move_to_end((kind, path))
        with slot.lock:
            if slot.kept:
                return slot.value
            started = clock()
            try:
                value = load()
            except Exception as exc:
                raise_machine_fault(exc)
                value = None
            slot.value, slot.kept = value, value is not None or clock() - started >= _RETRY_BELOW_SECONDS
        with self._lock:
            sizes = {key: len(held.value) if held.value is not None else 0 for key, held in self._slots.items()}
            total = sum(sizes.values())
            for key in list(self._slots):
                if total <= _MAX_CACHED_ROWS or key == (kind, path):
                    break
                total -= sizes[key]
                del self._slots[key]
        return value


_READS: "weakref.WeakKeyDictionary[Any, FileReads]" = weakref.WeakKeyDictionary()
_READS_LOCK = threading.Lock()


def file_reads(core: Any) -> FileReads:
    with _READS_LOCK:
        return _READS.setdefault(core, FileReads())
