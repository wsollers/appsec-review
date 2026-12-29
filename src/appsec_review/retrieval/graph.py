"""``query_code_graph``: bounded reads of accepted ``graph`` shards.

docs/architecture/code-graph-precomputation.md section 5 is the normative specification. Nothing here
analyses code: every mode reads hash-verified facts and relations that ``job_code_graph_index``
published, and the ``callers``/``callees`` closure is a bounded walk over stored ``CALLS`` and
``CONTAINS`` relations. Every bound reached, every unsound frontier and every missing shard is a named
gap; an empty result is never a claim of absence.

Shard contract read here (published by ``job_code_graph_index``): one ``graph`` shard per
``(scope, family)`` whose manifest ``producer`` carries ``family`` (a ``Family`` value) and, when known,
``scope_id``. Graph fact payloads follow ``appsec-review/graph-fact/1``.
"""
from __future__ import annotations

from collections import Counter
from contextlib import ExitStack, closing, contextmanager
import json
import sqlite3
import sys
from typing import TYPE_CHECKING, Any, Callable, Iterable, Iterator, Mapping

from appsec_review.graph.contract import (
    DEPTH_MODES, GRAPH_INDEX, MAX_TOOL_DEPTH, MAX_TOOL_LIMIT, MODE_FAMILY, MODE_SUBJECT_KINDS, QUERY_CODE_GRAPH,
    SINK_CLASS_MODES, SOURCE_CLASS_MODES, Dispatch, Family, GraphSettings, GuardState, Mode, SinkClass, SourceClass,
)
from appsec_review.retrieval._query_work import _QUERY, RequestError, read_packed
from appsec_review.retrieval.cpg_index import (
    ALTERNATE_CPG_SHARD_ID, DiskCpgView, GraphLookupUnavailable, alternate_cpg_shards, cover_sinks,
    open_graph_lookup, reuse_verified_digest,
)
from appsec_review.retrieval.model import EntityKind, LogicalIdentity, RelationKind, normalize_relative_path
from appsec_review.retrieval.router import deep_clone_json, summarize_shard_coverage_gaps
from appsec_review.retrieval.short_rows import SHORT_MODES, UNRESOLVED_CANDIDATE, full_bytes, line_bytes
from appsec_review.review.fact_summary import is_own_declaration

if TYPE_CHECKING:  # pragma: no cover
    from appsec_review.retrieval.core import RetrievalCore

TOOL_RULE = "query-code-graph/1"
_BASE = "SELECT e.*, l.*, {sort} AS sort_key FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity WHERE "
_KEYS = "SELECT e.identity, {sort} AS sort_key FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity WHERE "
_GUARD_ORDER = "CASE json_extract(e.payload_json, '$.result.guard_state') " + " ".join(
    f"WHEN '{state.value}' THEN {rank}" for rank, state in enumerate(GuardState)) + f" ELSE {len(GuardState)} END"
_LAST = 2_147_483_647
_LISTED = "IN (SELECT value FROM json_each(?))"
_BUILT_AT_ONCE = 100
# More graph symbols than this under one name say nothing about which of them is the subject.
_MAX_SAME_NAME = 1000
_CALL_SITES_PER_READ = 5000
_SORT = {
    Mode.PATHS: f"COALESCE(CAST(json_extract(e.payload_json, '$.result.hop_count') AS INTEGER), {_LAST})",
    Mode.GUARDS: _GUARD_ORDER,
    Mode.RANGES: f"COALESCE(CAST(json_extract(e.payload_json, '$.result.operand_index') AS INTEGER), {_LAST})",
}


def request_error(parameters: Mapping[str, Any]) -> str | None:
    """The structural check shared by the core and the review-cell capability (section 5.1/5.2).

    Returns a bounded reason when the mode, subject kind, ``depth`` or class filters do not fit
    together; ``None`` when the request is well-formed. Caps (limit, depth bound) are checked
    separately by each caller because they depend on its own limits.
    """
    try:
        mode = Mode(parameters.get("mode"))
    except ValueError:
        return "mode is not in the closed set"
    try:
        kind = LogicalIdentity.parse(parameters.get("subject")).kind
    except (ValueError, TypeError):
        return "subject must be an exact logical identity"
    if kind not in MODE_SUBJECT_KINDS[mode]:
        return f"mode {mode.value} does not accept a {kind.value} subject"
    if parameters.get("depth") is not None:
        if mode not in DEPTH_MODES:
            return "depth applies only to callers and callees"
        depth = parameters["depth"]
        if isinstance(depth, bool) or not isinstance(depth, int) or not 1 <= depth <= MAX_TOOL_DEPTH:
            return f"depth must be an integer between 1 and {MAX_TOOL_DEPTH}"
    for name, modes, vocabulary in (("sink_class", SINK_CLASS_MODES, SinkClass),
                                    ("source_class", SOURCE_CLASS_MODES, SourceClass)):
        value = parameters.get(name)
        if value is None:
            continue
        if mode not in modes:
            return f"{name} does not apply to mode {mode.value}"
        try:
            vocabulary(value)
        except ValueError:
            return f"{name} is not in the closed set"
    return None


def _short_name(name: str) -> str:
    """The unqualified function name, without a parameter list or template arguments."""
    operator = name.rfind("operator")
    if (operator == 0 or operator > 0 and name[operator - 1] in ": ") and not name[operator + 8:operator + 9].isalnum():
        tail = name[operator:]
        return "operator()" if tail.startswith("operator()") else tail.split("(", 1)[0].strip()
    head, depth, kept = name.replace("(anonymous namespace)", ""), 0, []
    for char in head:
        if char == "<":
            depth += 1
        elif char == ">":
            depth = max(0, depth - 1)
        elif char == "(" and not depth:
            break
        elif not depth:
            kept.append(char)
    return "".join(kept).rsplit("::", 1)[-1].strip()


def _same_file_in_another_spelling(rows: list[list[Any]], path: str) -> list[list[Any]]:
    """The rows whose path (last column) is ``path`` apart from case and slashes, unless two files match.

    Windows debug information does not keep the case or the slashes of the source tree.
    """
    wanted = path.replace("\\", "/").casefold()
    found = [row for row in rows if row[3] and row[3].replace("\\", "/").casefold() == wanted]
    return found if len({row[3] for row in found}) == 1 else []


def _inexact(match: Mapping[str, Any] | None) -> bool:
    return match is not None and not match["exact"]


def _restore_paths(raw: Any, safe: Any) -> Any:
    """Graph step/condition locations keep their target-relative path.

    ``RetrievalCore._safe_payload`` drops every ``path`` key as defense in depth; a graph fact's embedded
    ``SourceLocation`` is only resolvable with it, so a path that is a canonical target-relative path is
    put back. Anything that is not (absolute, traversal, non-string) stays dropped.
    """
    if isinstance(raw, Mapping) and isinstance(safe, dict):
        for key, child in safe.items():
            if key in raw:
                safe[key] = _restore_paths(raw[key], child)
        value = raw.get("path")
        if isinstance(value, str):
            try:
                safe["path"] = normalize_relative_path(value)
            except ValueError:
                pass
        return safe
    if isinstance(raw, (list, tuple)) and isinstance(safe, list):
        return [_restore_paths(item, child) for item, child in zip(raw, safe)]
    return safe


# A call site to return: its identity, the position of the shard it is read from, and the row's extra fields.
_Site = tuple[str, int, dict[str, Any]]


class _GraphQuery:
    def __init__(self, core: "RetrievalCore", settings: GraphSettings, *, mode: Mode, subject: str,
                 depth: int | None, sink_class: str | None, source_class: str | None):
        self.core, self.settings = core, settings
        self.mode, self.family = mode, MODE_FAMILY[mode]
        self.subject, self.subject_kind = subject, LogicalIdentity.parse(subject).kind
        self.depth, self.sink_class, self.source_class = depth, sink_class, source_class
        self.gaps: list[str] = []
        self.totals: dict[str, Any] | None = None
        self.calls: dict[str, Any] = {}         # what a cell's list of calls leaves out
        self.subject_known = True
        # The graph's own symbols for the subject, each with how it was matched (None: the subject itself).
        self.symbols: dict[str, dict[str, Any] | None] = {subject: None}

    # -- shards ---------------------------------------------------------------------------------
    def _shards(self, family: Family | None = None) -> list[Mapping[str, Any]]:
        return [shard for shard in self.core.indexes.get(GRAPH_INDEX, ())
                if family is None or (shard.get("producer") or {}).get("family") == family.value]

    def _subject_scopes(self, databases: Iterable[tuple[Mapping[str, Any], sqlite3.Connection]]) -> list[str]:
        """Scope ids the subject is known in, from graph fact payloads or shard producers."""
        scopes: set[str] = set()
        subjects = json.dumps(sorted(self.symbols))
        for shard, database in databases:
            rows = database.execute(
                "SELECT DISTINCT json_extract(e.payload_json, '$.scope.scope_id') AS scope FROM entities e "
                f"WHERE e.identity {_LISTED} "
                f"OR e.identity IN (SELECT target_id FROM relations WHERE source_id {_LISTED}) "
                f"OR e.identity IN (SELECT source_id FROM relations WHERE target_id {_LISTED})",
                (subjects, subjects, subjects)).fetchall()
            found = {str(row["scope"]) for row in rows if row["scope"]}
            if not found and rows:
                producer_scope = (shard.get("producer") or {}).get("scope_id")
                if producer_scope:
                    found.add(str(producer_scope))
            scopes |= found
        return sorted(scopes)

    # -- subject symbols --------------------------------------------------------------------------
    def _join_symbol_subject(self, databases: list[tuple[Mapping[str, Any], sqlite3.Connection]],
                             deadline: float) -> None:
        """Find the graph's own symbols for a function another producer identified.

        Every producer derives its own symbol identity (debug symbols, target catalog, compiled graph,
        clangd), but graph relations name only the graph's. The definition joins them: same file, line
        and unqualified name. A name match without the line is kept, marked inexact.
        """
        self.core._check_deadline(deadline)
        if any(database.execute("SELECT 1 FROM entities WHERE identity=? AND kind='symbol'",
                                (self.subject,)).fetchone() for _, database in databases):
            self.symbols = self._with_partners(databases, self.symbols)
            return
        entity = self._subject_entity()
        if entity is not None:
            location = entity.get("location") or {}
            self.symbols.update(self._matching_symbols(
                databases, deadline, str(entity.get("name") or ""), location.get("path"), location.get("start_line")))
        self.symbols = self._with_partners(databases, self.symbols)
        if any(database.execute("SELECT 1 FROM relations WHERE source_id=? OR target_id=? LIMIT 1",
                                (self.subject, self.subject)).fetchone() for _, database in databases):
            return
        joined = [match for match in self.symbols.values() if match is not None]
        if not joined:
            self.subject_known = False
            self.gaps.append("the subject has no matching symbol in the accepted code graph; its "
                             f"{self.mode.value} are unknown, not absent")
        elif not any(match["exact"] for match in joined):
            self.gaps.append("the subject is joined to the code graph by name, not by its definition line; rows "
                             "may belong to another function of that name")

    def _matching_symbols(self, databases, deadline: float, name: str, path: str | None,
                          line: int | None) -> dict[str, dict[str, Any]]:
        short = _short_name(name)
        if not short:
            return {}
        in_file: list[list[Any]] = []
        for _, database in databases:
            self.core._check_deadline(deadline)
            if path:
                in_file += read_packed(
                    database, "e.identity, e.name, l.start_line",
                    "locations l CROSS JOIN entities e ON e.identity=l.entity_id "
                    "WHERE l.path=? AND e.kind='symbol' AND instr(e.name, ?)", (path, short))
        in_file = [row for row in in_file if _short_name(row[1]) == short]
        # Only names equal to one of these are found: the name index cannot serve "ends with", and a shard
        # may hold millions of symbols.
        full = name.split("(", 1)[0].strip()
        named: list[list[Any]] = []
        if not in_file:
            for _, database in databases:
                self.core._check_deadline(deadline)
                named += read_packed(
                    database, "identity, name, start_line, path",
                    "(SELECT e.identity, e.name, l.start_line, l.path FROM entities e LEFT JOIN locations l "
                    f"ON l.entity_id=e.identity WHERE e.name {_LISTED} AND +e.kind='symbol' LIMIT ?)",
                    (json.dumps(sorted({short, full, name})), _MAX_SAME_NAME + 1))
            if path:
                in_file = _same_file_in_another_spelling(named, path)
        exact = [row for row in in_file if line is not None and row[2] == line]
        if exact:
            return {row[0]: {"method": "definition-line", "exact": True} for row in exact}
        if in_file:
            return {row[0]: {"method": "name-and-file", "exact": False} for row in in_file}
        if "::" in name:
            named = [row for row in named if row[1] in {full, name}]
        if len({row[1] for row in named}) > 1 or len(named) > _MAX_SAME_NAME:
            self.gaps.append(f"at least {len(named)} code graph symbols share the subject's name; none was chosen")
            return {}
        return {row[0]: {"method": "name-only", "exact": False} for row in named}

    def _with_partners(self, databases, symbols: Mapping[str, dict[str, Any] | None]
                       ) -> dict[str, dict[str, Any] | None]:
        """``symbols`` plus the identities ``SAME_AS`` relations join them to."""
        joined = dict(symbols)
        listed = json.dumps(sorted(symbols))
        for _, database in databases:
            for source, target, exact, method in sorted(read_packed(
                    database, "source_id, target_id, exact, json_extract(payload_json, '$.method') || ''",
                    f"relations WHERE kind='SAME_AS' AND (source_id {_LISTED} OR target_id {_LISTED})",
                    (listed, listed)), key=lambda row: (not row[2], row[0], row[1])):
                known, other = (source, target) if source in symbols else (target, source)
                match = symbols[known]
                joined.setdefault(other, {"method": f"same-as:{method}",
                                          "exact": bool(exact) and (match is None or match["exact"])})
        return joined

    def _coverage_from_facts(self, shard: Mapping[str, Any], facts: Any) -> list[tuple[str, str, str | None]]:
        shard_id = str(shard.get("shard_id", "default"))
        rows = list(facts.coverage)
        for area, status, gap in rows:
            if gap:
                for sg in summarize_shard_coverage_gaps([gap]):
                    self.gaps.append(f"{GRAPH_INDEX}/{shard_id}: coverage {area}: {status}: {sg}")
            else:
                self.gaps.append(f"{GRAPH_INDEX}/{shard_id}: coverage {area}: {status}")
        for gap in summarize_shard_coverage_gaps(list(shard.get("gaps", ()))):
            self.gaps.append(f"{GRAPH_INDEX}/{shard_id}: {gap}")
        return rows

    def _row(self, row: sqlite3.Row, shard: Mapping[str, Any], **extra: Any) -> dict[str, Any]:
        item = self.core._entity(row, GRAPH_INDEX)
        item["payload"] = _restore_paths(json.loads(row["payload_json"]), item["payload"])
        item["shard_id"] = str(shard.get("shard_id", "default"))
        item.update(extra)
        return item

    # -- run ------------------------------------------------------------------------------------
    def run(self, deadline: float, offset: int, limit: int, page_bytes: int | None = None,
            page_rows: int | None = None, continued: bool = False) -> tuple:
        """One page: ``limit`` rows, or, for a review cell, as many rows as fill ``page_bytes``."""
        by_bytes = page_bytes is not None or page_rows is not None
        # The order of the rows does not depend on the bound, so a page filled by bytes continues any other page.
        bound = sys.maxsize if by_bytes else offset + limit + 1
        all_graph_shards = self._shards()
        family_shards = self._shards(self.family)
        router = self.core._router
        use_router_cache = self.core._can_use_router_cache()
        facts_by_shard: list[tuple[Mapping[str, Any], Any, Any]] = []
        stamps_list: list[tuple[tuple[str, str, str], tuple[int, ...]]] = []
        for shard in all_graph_shards:
            with self.core._routed_read(shard, deadline, read_rows=False) as (facts, _):
                prof = router.get_profile(shard, facts, open_db=lambda s=shard: self.core._database(s, deadline))
                facts_by_shard.append((shard, facts, prof))
                stamps_list.append((prof.shard_key, facts.stamp))
        stamps_key = tuple(stamps_list)
        prof_by_key = {prof.shard_key: (facts, prof) for _s, facts, prof in facts_by_shard}

        with ExitStack() as stack:
            opened_by_key: dict[tuple[str, str, str], sqlite3.Connection] = {}

            def ensure_open(shard: Mapping[str, Any]) -> sqlite3.Connection:
                skey = _shard_key(shard)
                conn = opened_by_key.get(skey)
                if conn is None:
                    conn = stack.enter_context(closing(self.core._database(shard, deadline)))
                    opened_by_key[skey] = conn
                return conn

            if self.subject_kind is EntityKind.SYMBOL:
                self._join_symbol_subject([(shard, ensure_open(shard)) for shard, _facts, prof in facts_by_shard
                                           if EntityKind.SYMBOL.value in prof.entity_kinds], deadline)

            cached_scopes = router.get_graph_subject_scopes(stamps_key, self.subject) if use_router_cache else None
            if cached_scopes is not None:
                scopes = list(cached_scopes)
            else:
                subj_kind_val = self.subject_kind.value
                scope_dbs: list[tuple[Mapping[str, Any], sqlite3.Connection]] = []
                for shard, _facts, prof in facts_by_shard:
                    if not use_router_cache or (subj_kind_val in prof.entity_kinds or bool(prof.edge_relations)):
                        scope_dbs.append((shard, ensure_open(shard)))
                scopes = self._subject_scopes(scope_dbs)
                if use_router_cache:
                    router.put_graph_subject_scopes(stamps_key, self.subject, scopes)

            covered = {str((shard.get("producer") or {}).get("scope_id")) for shard in family_shards}
            scope_text = ", ".join(scopes) if scopes else "the subject's scope (subject not found in accepted graph shards)"
            if not family_shards:
                self.gaps.append(f"accepted graph {self.family.value} index is unavailable for {scope_text}")
            else:
                missing = [scope for scope in scopes if scope not in covered and "None" not in covered]
                if missing:
                    self.gaps.append(f"accepted graph {self.family.value} index is unavailable for "
                                     f"{', '.join(missing)}")
            coverage: list[tuple[str, str, str | None]] = []
            family_dbs: list[tuple[Mapping[str, Any], sqlite3.Connection]] = []
            for shard in family_shards:
                self.core._check_deadline(deadline)
                skey = _shard_key(shard)
                facts, prof = prof_by_key[skey]
                coverage.extend(self._coverage_from_facts(shard, facts))
                if not use_router_cache or bool(prof.entity_kinds) or bool(prof.edge_relations):
                    family_dbs.append((shard, ensure_open(shard)))
            truncated = False
            wanted = slice(offset, offset + limit)  # Only the rows of the requested page are built.

            def built(rows: list, build: Callable[[list], list[dict[str, Any]]]) -> list[dict[str, Any]]:
                return self._filled(rows, build, offset, page_bytes, page_rows) if by_bytes else build(rows[wanted])

            if self.mode in DEPTH_MODES:
                rows, truncated = self._closure(family_dbs, deadline, bound, listed=not by_bytes)
                totals = _totals(rows)
                # The calls with an unknown target are the same for every function. A cell gets them as a list of
                # their own, which begins where the calls that concern its subject end and is read only on request.
                unknown_list = by_bytes and continued and offset >= totals["rows"]
                if by_bytes and not unknown_list:
                    rows = rows[:totals["rows"]]
                page = built(rows, lambda sites: self._site_rows(family_dbs, sites, deadline))
                self.totals = totals
                self.calls = {"unknown_targets_listed": True} if unknown_list else {
                    "no_call_recorded": len(rows) == len(page) and all(
                        is_own_declaration(row["payload"]) for row in page)
                } if offset == 0 and family_shards and self.subject_known else {}
            elif self.mode is Mode.SARIF_PATH:
                # Broken correlations hang on the sink_site (no path joins the flow's endpoints).
                sink_dbs = [
                    (shard, ensure_open(shard))
                    for shard, _facts, prof in facts_by_shard
                    if shard not in family_shards
                    and (shard.get("producer") or {}).get("family") == Family.SINK_SITE.value
                    and (not use_router_cache or bool(prof.entity_kinds) or bool(prof.edge_relations))
                ]
                rows = self._sarif(family_dbs + sink_dbs, deadline, bound)
                page = built(rows, list)
            else:
                rows = self._select(family_dbs, deadline, bound)
                page = built(rows, lambda sites: self._site_rows(family_dbs, sites, deadline))
                self.totals = {"rows": len(rows)}
        has_more = len(rows) > offset + len(page)
        if has_more:
            truncated = True
        if has_more and not by_bytes:
            self.gaps.append(f"query_code_graph result limit {limit} reached; further {self.family.value} rows are "
                             "available through the cursor")
        if (not rows and not (self.totals or {}).get("unknown_target") and family_shards and coverage
                and all(status == "complete" for _, status, _ in coverage)):
            self.gaps.append(
                f"no {self.family.value} row for this subject within the catalog, bounds and model coverage of the "
                "accepted graph export; absence is a gap, not evidence that none exists")
        return page, self.gaps, has_more, offset, truncated

    def _filled(self, rows: list, build: Callable[[list], list[dict[str, Any]]], offset: int,
                page_bytes: int | None, page_rows: int | None) -> list[dict[str, Any]]:
        """The rows from ``offset`` on that fit; always one, so that a list can never stand still."""
        mode = self.mode.value
        page: list[dict[str, Any]] = []
        used = 0
        for start in range(offset, len(rows), _BUILT_AT_ONCE):
            for row in build(rows[start:start + _BUILT_AT_ONCE]):
                used += line_bytes(row, mode) if mode in SHORT_MODES else full_bytes(row)
                if page and ((page_bytes is not None and used > page_bytes)
                             or (page_rows is not None and len(page) >= page_rows)):
                    return page
                page.append(row)
        return page

    # -- subject-scoped selection ---------------------------------------------------------------
    def _subject_clause(self) -> tuple[str, list[Any]] | None:
        subject, kind, mode = self.subject, self.subject_kind, self.mode
        symbols = json.dumps(sorted(self.symbols))
        contains = "e.identity IN (SELECT target_id FROM relations WHERE kind='CONTAINS' AND source_id=?)"
        if mode in {Mode.SINKS, Mode.ENTRY_POINTS}:
            if kind is EntityKind.SYMBOL:
                return ("(e.identity IN (SELECT target_id FROM relations WHERE kind='CONTAINS' AND source_id "
                        f"{_LISTED}) OR json_extract(e.payload_json, '$.result.enclosing_function.symbol') {_LISTED})",
                        [symbols, symbols])
            if kind is EntityKind.SOURCE_FILE:
                path = self._subject_path()
                return (f"({contains} OR l.path = ?)", [subject, path]) if path else None
            if kind is EntityKind.COMPONENT:
                component = self._subject_entity()
                if component is None:
                    return None
                return (f"({contains} OR json_extract(e.payload_json, '$.scope.component_id') = ?)",
                        [subject, str(component.get("native_id"))])
            self.gaps.append(f"{kind.value} membership is resolved only through graph CONTAINS relations from the "
                             "subject; facts without such a relation are not returned")
            return contains, [subject]
        if mode is Mode.PATHS:
            steps = "EXISTS (SELECT 1 FROM json_each(e.payload_json, '$.result.steps') s WHERE "
            if kind is EntityKind.SINK_SITE:
                return "json_extract(e.payload_json, '$.result.sink.sink_site') = ?", [subject]
            if kind is EntityKind.ENTRY_POINT:
                return "json_extract(e.payload_json, '$.result.source.entry_point') = ?", [subject]
            if kind is EntityKind.SYMBOL:
                return steps + f"json_extract(s.value, '$.symbol') {_LISTED})", [symbols]
            path = self._subject_path()
            if not path:
                return None
            return f"(l.path = ? OR {steps}json_extract(s.value, '$.location.path') = ?))", [path, path]
        if mode is Mode.GUARDS:
            return ("(json_extract(e.payload_json, '$.result.sink.sink_site') = ? OR e.identity IN "
                    "(SELECT source_id FROM relations WHERE kind='GUARDS' AND target_id=?))", [subject, subject])
        if mode is Mode.RANGES:
            return ("(json_extract(e.payload_json, '$.result.sink.sink_site') = ? OR e.identity IN "
                    "(SELECT source_id FROM relations WHERE kind='DERIVED_FROM' AND target_id=?))", [subject, subject])
        if mode is Mode.SUMMARY:
            return (f"(json_extract(e.payload_json, '$.result.function.symbol') {_LISTED} OR e.identity IN "
                    f"(SELECT source_id FROM relations WHERE kind='DERIVED_FROM' AND target_id {_LISTED}))",
                    [symbols, symbols])
        raise AssertionError(f"unhandled mode {mode}")  # pragma: no cover

    def _subject_entity(self) -> Mapping[str, Any] | None:
        response = self.core.find(identity=self.subject, limit=1)
        found = response["results"]
        if not found and response.get("status") == "timeout":
            raise sqlite3.OperationalError("interrupted")
        if not found:
            self.gaps.append(f"subject {self.subject_kind.value} was not found in accepted indexes")
            return None
        return found[0]

    def _subject_path(self) -> str | None:
        entity = self._subject_entity()
        if entity is None:
            return None
        location = entity.get("location") or {}
        if not location.get("path"):
            self.gaps.append("subject source_file has no resolving location")
            return None
        return str(location["path"])

    def _select(self, databases, deadline: float, bound: int) -> list[_Site]:
        clause = self._subject_clause()
        if clause is None:
            return []
        condition, values = clause
        conditions, values = ["e.kind = ?", condition], [self.family.value, *values]
        for name, value, field in (("sink_class", self.sink_class, {Mode.SINKS: "$.result.sink_class",
                                                                     Mode.PATHS: "$.result.sink.sink_class"}),
                                   ("source_class", self.source_class, {
                                       Mode.ENTRY_POINTS: "$.result.source_class",
                                       Mode.PATHS: "$.result.source.source_class"})):
            if value is not None:
                conditions.append("json_extract(e.payload_json, ?) = ?")
                values.extend((field[self.mode], value))
        sql = (_KEYS.format(sort=_SORT.get(self.mode, "0")) + " AND ".join(conditions)
               + " ORDER BY sort_key, e.identity LIMIT ?")
        found: list[tuple[int, str, str, int]] = []
        for position, (shard, database) in enumerate(databases):
            self.core._check_deadline(deadline)
            shard_id = str(shard.get("shard_id", "default"))
            found.extend((int(row["sort_key"]), row["identity"], shard_id, position)
                         for row in database.execute(sql, [*values, bound]))
        return [(identity, position, {}) for _, identity, _, position in sorted(found)[:bound]]

    # -- SARIF correlation ----------------------------------------------------------------------
    def _sarif(self, databases, deadline: float, bound: int) -> list[dict[str, Any]]:
        """One row per correlated code flow (``graph-sarif-correlation/1``).

        ``job_code_graph_index`` publishes one ``DERIVED_FROM`` relation per (path, observation) whose
        payload lists every correlated code flow in order (``code_flows``), and, for a flow whose sink
        matched but no path joins it, a ``DERIVED_FROM`` from the ``sink_site`` with state ``broken``.
        Each bridged or partial code flow becomes one ``dataflow_path`` row; partial and broken flows are
        named gaps, and a broken flow never yields a path row.
        """
        from appsec_review.graph.correlate import CORRELATION_RULE

        sql = ("SELECT e.*, l.*, r.relation_id AS correlation_id, r.exact AS correlation_exact, "
               "r.ambiguity AS correlation_ambiguity, r.payload_json AS correlation_json, 0 AS sort_key "
               "FROM relations r JOIN entities e ON e.identity = r.source_id "
               "LEFT JOIN locations l ON l.entity_id = e.identity "
               "WHERE r.kind = ? AND r.target_id = ? AND e.kind IN (?, ?) "
               "AND json_extract(r.payload_json, '$.rule') = ? ORDER BY e.identity LIMIT ?")
        found: list[tuple[int, int, str, str, dict[str, Any]]] = []
        correlations = 0
        for shard, database in databases:
            self.core._check_deadline(deadline)
            for row in database.execute(sql, (RelationKind.DERIVED_FROM.value, self.subject,
                                              Family.DATAFLOW_PATH.value, Family.SINK_SITE.value, CORRELATION_RULE,
                                              bound)):
                correlations += 1
                relation = self.core._safe_payload(json.loads(row["correlation_json"]))
                flows = relation.get("code_flows") if isinstance(relation, Mapping) else None
                if not isinstance(flows, list) or not flows:
                    self.gaps.append(f"sarif correlation {row['correlation_id']} lists no code flows")
                    continue
                for flow in flows:
                    if not isinstance(flow, Mapping):
                        continue
                    code_flow, thread_flow = flow.get("code_flow"), flow.get("thread_flow", 0)
                    state = flow.get("state")
                    if row["kind"] != Family.DATAFLOW_PATH.value:
                        state = "broken"
                    if state != "bridged":
                        counts = {name: len(flow.get(name) or ()) if isinstance(flow.get(name), list)
                                  else flow.get(name) for name in ("matched_steps", "ambiguous_steps",
                                                                   "unmatched_steps")}
                        self.gaps.append(
                            f"sarif correlation code_flow {code_flow} is {state or 'unknown'} (thread_flow "
                            f"{thread_flow}): matched {counts['matched_steps']}, ambiguous "
                            f"{counts['ambiguous_steps']}, unmatched {counts['unmatched_steps']}"
                            + (f"; reason {flow['reason']}" if flow.get("reason") else ""))
                    if state not in {"bridged", "partial"}:
                        continue
                    item = self._row(row, shard, correlation={
                        "relation_id": row["correlation_id"],
                        "exact": bool(row["correlation_exact"]) and state == "bridged",
                        "ambiguity": row["correlation_ambiguity"], "rule": relation.get("rule"),
                        "relation_state": relation.get("state"), **dict(flow)})
                    found.append((int(code_flow) if isinstance(code_flow, int) else _LAST,
                                  int(thread_flow) if isinstance(thread_flow, int) else _LAST,
                                  row["identity"], item["shard_id"], item))
        if not correlations:
            self.gaps.append("no accepted SARIF correlation exists for this observation; its CodeQL flow is not "
                             "bridged to a graph path")
        found.sort(key=lambda item: item[:4])
        return [item[4] for item in found[:bound]]

    # -- callers / callees closure --------------------------------------------------------------
    def _closure(self, databases, deadline: float, bound: int, *, listed: bool = True) -> tuple[list[_Site], bool]:
        """Call sites in order: proven ones by depth, exact before inexact, then unresolved candidates.

        Without ``listed`` the answer itself says that the candidates are not among its rows.
        """
        rows, truncated, touched = self._proven_sites(databases, deadline, bound)
        candidates: dict[str, tuple[int, int]] = {}
        proven = {site for site, _, _ in rows}
        for position, level in touched.items():
            self.core._check_deadline(deadline)
            shard, database = databases[position]
            # One more than the page can hold, so that a cut is always noticed.
            unresolved, finished = self._unresolved_sites(shard, database, deadline, bound + 1)
            if not finished:
                truncated = True
                self.gaps.append(f"{GRAPH_INDEX}/{shard.get('shard_id', 'default')}: there was no time to look at every "
                                 "call site for unresolved indirect calls; not every candidate row is listed")
            for site in unresolved:
                if site not in proven:
                    candidates[site] = min(candidates.get(site, (level, position)), (level, position))
            if unresolved and listed:
                self.gaps.append(
                    f"{GRAPH_INDEX}/{shard.get('shard_id', 'default')}: callers closure is unsound: unresolved indirect "
                    "call sites in this scope may call the frontier and are returned as candidate rows")
        kept = sorted(candidates, key=lambda site: (candidates[site][0], site))[:bound - len(rows)]
        rows += [(site, candidates[site][1], {"depth": candidates[site][0], "closure_role": UNRESOLVED_CANDIDATE})
                 for site in kept]
        if len(kept) < len(candidates) and not truncated:
            self.gaps.append(f"{self.mode.value} closure stopped at the result bound; not every unresolved indirect "
                             "call site is listed")
            truncated = True
        return rows, truncated

    def _unresolved_sites(self, shard: Mapping[str, Any], database: sqlite3.Connection, deadline: float,
                          wanted: int) -> tuple[tuple[str, ...], bool]:
        """The first ``wanted`` unresolved indirect call sites of a shard, and whether the search was finished.

        No index holds the dispatch of a call site, and a shard may hold millions. The search stops at half of
        the time left, because the proven callers must still be returned, and the next lookup continues it.
        """
        known, key = self.core.unresolved_call_sites, str(shard["sha256"])
        after, sites, complete = known.get(key, ("", (), False))
        until = self.core.clock() + (deadline - self.core.clock()) / 2
        while not complete and len(sites) < wanted:
            if self.core.clock() > until:
                return sites, False
            read = sorted(read_packed(
                database, "identity, unresolved",
                "(SELECT identity, json_extract(payload_json, '$.result.callee.dispatch') = ? AS unresolved "
                "FROM entities WHERE kind='call_site' AND identity > ? ORDER BY identity LIMIT ?)",
                (Dispatch.UNRESOLVED_INDIRECT.value, after, _CALL_SITES_PER_READ)), key=lambda row: row[0])
            complete = len(read) < _CALL_SITES_PER_READ
            for site, unresolved in read:
                after = site
                if unresolved:
                    sites += (site,)
                    if len(sites) == wanted:
                        complete = False
                        break
            known[key] = (after, sites, complete)
        return sites[:wanted], True

    def _proven_sites(self, databases, deadline: float, bound: int
                      ) -> tuple[list[_Site], bool, dict[int, int]]:
        """``(sites, truncated, touched)``: ``touched`` is the depth at which each shard first knew the frontier."""
        callers = self.mode is Mode.CALLERS
        subject_side, site_side = ("target_id", "source_id") if callers else ("source_id", "target_id")
        site_source = (f"relations r CROSS JOIN entities e ON e.identity=r.{site_side} WHERE r.kind="
                       f"'{'CALLS' if callers else 'CONTAINS'}' AND r.{subject_side} {_LISTED} AND e.kind='call_site'")
        touch_sql = (f"SELECT 1 FROM relations WHERE (kind='CALLS' AND target_id {_LISTED}) OR "
                     f"(kind='CONTAINS' AND source_id {_LISTED}) LIMIT 1")
        rows: list[_Site] = []
        touched: dict[int, int] = {}
        seen: set[str] = set()
        matches = dict(self.symbols)
        expanded, frontier = set(matches), set(matches)
        depth = int(self.depth or 1)
        for level in range(1, depth + 1):
            # Call site -> (inexact match, position of its shard, frontier symbol it was found through).
            level_sites: dict[str, tuple[bool, int, str]] = {}
            listed = json.dumps(sorted(frontier))
            for position, (_, database) in enumerate(databases):
                self.core._check_deadline(deadline)
                for inexact in (False, True):
                    symbols = sorted(item for item in frontier if _inexact(matches[item]) is inexact)
                    # A common function has more call sites than a page can hold. Read only those that can be
                    # on it, and one more, so that a cut is noticed.
                    for symbol, site in read_packed(
                            database, "symbol, site",
                            f"(SELECT min(r.{subject_side}) AS symbol, e.identity AS site FROM {site_source} "
                            "GROUP BY e.identity ORDER BY e.identity LIMIT ?)",
                            (json.dumps(symbols), min(bound + len(seen) + 1, sys.maxsize))) if symbols else ():
                        found = (inexact, position, symbol)
                        level_sites[site] = min(level_sites.get(site, found), found)
                if callers and position not in touched and database.execute(touch_sql, (listed, listed)).fetchone():
                    touched[position] = level
            new = sorted((site for site in level_sites if site not in seen),
                         key=lambda site: (level_sites[site][0], site))
            kept = new[:bound - len(rows)]
            seen.update(kept)
            for site in kept:
                _, position, symbol = level_sites[site]
                extra: dict[str, Any] = {"depth": level}
                if matches[symbol]:
                    extra["matched_symbol"] = {"identity": symbol, **matches[symbol]}
                rows.append((site, position, extra))
            if len(kept) < len(new):
                self.gaps.append(f"{self.mode.value} closure stopped at the result bound at depth {level}")
                return rows, True, touched
            next_frontier: set[str] = set()
            for site, neighbors in self._neighbors(databases, {site: level_sites[site][1] for site in kept},
                                                   deadline).items():
                match = matches[level_sites[site][2]]
                for symbol in neighbors:
                    next_frontier.add(symbol)
                    if not _inexact(match):
                        matches[symbol] = None
                    matches.setdefault(symbol, match)
            partners = self._with_partners(databases, {item: matches[item] for item in next_frontier})
            matches = partners | matches
            frontier = set(partners) - expanded
            expanded |= frontier
            if not frontier:
                return rows, False, touched
        # The depth bound was reached with an unexpanded frontier: say whether rows lie beyond it.
        listed = json.dumps(sorted(frontier))
        for _, database in databases:
            self.core._check_deadline(deadline)
            if database.execute(f"SELECT 1 FROM {site_source} LIMIT 1", (listed,)).fetchone():
                self.gaps.append(f"{self.mode.value} closure depth bound {depth} reached; deeper call sites "
                                 "were not expanded")
                return rows, True, touched
        return rows, False, touched

    def _site_rows(self, databases, sites: list[_Site], deadline: float) -> list[dict[str, Any]]:
        stored: dict[tuple[int, str], sqlite3.Row] = {}
        for position, (_, database) in enumerate(databases):
            wanted = [site for site, at, _ in sites if at == position]
            if wanted:
                self.core._check_deadline(deadline)
                for row in database.execute(_BASE.format(sort="0") + f"e.identity {_LISTED}", (json.dumps(wanted),)):
                    stored[position, row["identity"]] = row
        return [self._row(stored[position, site], databases[position][0], **extra) for site, position, extra in sites]

    def _neighbors(self, databases, sites: Mapping[str, int], deadline: float) -> dict[str, set[str]]:
        """The next frontier symbol(s) of each call site: its caller (callers) or callee (callees)."""
        callers = self.mode is Mode.CALLERS
        found: dict[str, set[str]] = {site: set() for site in sites}
        named = f"json_extract(e.payload_json, '$.result.{'caller' if callers else 'callee'}.symbol') || ''"
        for position, (_, database) in enumerate(databases):
            wanted = [site for site, at in sites.items() if at == position]
            if wanted:
                self.core._check_deadline(deadline)
                for site, symbol in read_packed(database, f"e.identity, {named}", f"entities e WHERE e.identity {_LISTED}",
                                                (json.dumps(wanted),)):
                    if symbol is not None:
                        found[site].add(symbol)
        columns, source = (("target_id, source_id", f"relations WHERE kind='CONTAINS' AND target_id {_LISTED}")
                           if callers else
                           ("source_id, target_id", f"relations WHERE kind='CALLS' AND source_id {_LISTED}"))
        listed = json.dumps(sorted(found))
        for _, database in databases:
            for site, other in read_packed(database, columns, source, (listed,)):
                found[site].add(other)
        return {site: {value for value in values if _is_symbol(value)} for site, values in found.items()}


def _shard_key(shard: Mapping[str, Any]) -> tuple[str, str, str]:
    return str(shard["name"]), str(shard.get("shard_id", "default")), str(shard["sha256"])


def prepare_unresolved_sites(core: "RetrievalCore", shard: Mapping[str, Any], database: sqlite3.Connection) -> None:
    """Find a shard's unresolved indirect call sites, outside every query deadline, for all later lookups."""
    core.unresolved_call_sites[str(shard["sha256"])] = ("", tuple(sorted(site for (site,) in read_packed(
        database, "identity",
        "entities WHERE kind='call_site' AND json_extract(payload_json, '$.result.callee.dispatch')=?",
        (Dispatch.UNRESOLVED_INDIRECT.value,)))), True)


def _totals(rows: list[_Site]) -> dict[str, Any]:
    """The calls that concern the subject, whole and at each depth, and how many more have an unknown target."""
    depths = Counter(extra["depth"] for _, _, extra in rows if extra.get("closure_role") != UNRESOLVED_CANDIDATE)
    return {"rows": sum(depths.values()), "by_depth": {str(depth): depths[depth] for depth in sorted(depths)},
            "unknown_target": len(rows) - sum(depths.values())}


def _is_symbol(value: str) -> bool:
    try:
        return LogicalIdentity.parse(value).kind is EntityKind.SYMBOL
    except ValueError:
        return False


def query_code_graph(core: "RetrievalCore", settings: GraphSettings, *, mode: str, subject: str,
                     depth: int | None = None, sink_class: str | None = None, source_class: str | None = None,
                     limit: int = 20, cursor: str | None = None, _cell_bytes: int | None = None,
                     _cell_rows: int | None = None) -> dict[str, Any]:
    """Run one ``query_code_graph`` request against ``core``'s accepted manifest.

    A review cell asks for a page of ``_cell_bytes`` bytes, or of ``_cell_rows`` rows, instead of ``limit`` rows. Only
    the application sets these. The answer then also has ``list_totals``; its cursor continues at any page size. Its
    callers are the calls that concern the subject; ``unknown_target_cursor`` starts the list of those with an unknown
    target. Everyone else gets both in one list.
    """
    error = request_error({"mode": mode, "subject": subject, "depth": depth, "sink_class": sink_class,
                           "source_class": source_class})
    if error:
        raise RequestError(f"schema_violation: {error}")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= min(MAX_TOOL_LIMIT,
                                                                                          core.limits.max_results):
        raise RequestError("result limit exceeds bound")
    parsed = Mode(mode)
    if parsed in DEPTH_MODES:
        cap = min(MAX_TOOL_DEPTH, settings.max_call_depth, core.limits.max_depth)
        depth = 1 if depth is None else depth
        if not 1 <= depth <= cap:
            raise RequestError(f"depth exceeds bound {cap}")
    parameters = {"mode": parsed.value, "subject": subject, "depth": depth, "sink_class": sink_class,
                  "source_class": source_class, "limit": limit, "cursor": cursor}
    request_hash = core._request_hash(QUERY_CODE_GRAPH, parameters)
    offset = core._offset(cursor, request_hash)
    query = _GraphQuery(core, settings, mode=parsed, subject=subject, depth=depth, sink_class=sink_class,
                        source_class=source_class)
    response = core._execute(QUERY_CODE_GRAPH, parameters, lambda deadline: query.run(
        deadline, offset, limit, _cell_bytes, _cell_rows, cursor is not None))
    if (_cell_bytes is not None or _cell_rows is not None) and query.totals is not None:
        response.update({"list_totals": query.totals, **query.calls})
        if "no_call_recorded" in query.calls and query.totals["unknown_target"]:
            response["unknown_target_cursor"] = core._cursor(query.totals["rows"], request_hash)
    return response


QUERY_CPG_SLICE = "query_cpg_slice"
QUERY_CALL_PATHS = "query_call_paths"


@contextmanager
def _accepted_graph(core: "RetrievalCore", deadline: float) -> Iterator[tuple[DiskCpgView | None, list[str]]]:
    """``(view or None, gaps)``: the accepted graph's lookup view and what its coverage leaves open."""
    from appsec_review.storage.validation import validation_scope

    gaps: list[str] = []
    shards = alternate_cpg_shards(core)
    if not shards:
        gaps.append("accepted analysis/alternate-cpg shard is unavailable")
        yield None, gaps
        return
    with ExitStack() as stack:
        stack.enter_context(validation_scope(core.run_root))
        for shard in shards:
            reuse_verified_digest(core, shard)
            # Kept open for the whole lookup: this read applies the caller's access rules to the shard.
            facts, _ = stack.enter_context(core._routed_read(shard, deadline))
            shard_id = str(shard.get("shard_id", ALTERNATE_CPG_SHARD_ID))
            for area, status, gap in facts.coverage:
                if gap:
                    gaps.extend(f"analysis/{shard_id}: coverage {area}: {status}: {summary}"
                                for summary in summarize_shard_coverage_gaps([gap]))
                elif status != "complete":
                    gaps.append(f"analysis/{shard_id}: coverage {area}: {status}")
            gaps.extend(f"analysis/{shard_id}: {gap}"
                        for gap in summarize_shard_coverage_gaps(list(shard.get("gaps", ()))))
        graph = None
        try:
            graph = stack.enter_context(open_graph_lookup(core, shards, deadline))
        except GraphLookupUnavailable as exc:
            gaps.append(str(exc))
            work = _QUERY.get()
            if work is not None:
                work.diagnostics = {**(work.diagnostics or {}), "graph_lookup": "unavailable"}
        yield graph, gaps


def query_cpg_slice(
    core: "RetrievalCore",
    *,
    criterion_node_id: str | None = None,
    path: str | None = None,
    line: int | None = None,
    function_name: str | None = None,
    direction: str = "backward",
    max_depth: int = 8,
    edge_kinds: Iterable[str] | None = None,
    limit: int = 50,
    cursor: str | None = None,
) -> dict[str, Any]:
    """Run a bounded backward or forward slice against the accepted ``alternate-cpg`` shard."""
    from appsec_review.jobs.job_code_graph_index.alternate_cpg import (
        CPG_EDGE_KINDS, MAX_PATH_STATES, walk_cpg_slice,
    )

    if direction not in {"backward", "forward"}:
        raise RequestError("schema_violation: direction must be 'backward' or 'forward'")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or not 1 <= max_depth <= 16:
        raise RequestError("schema_violation: max_depth must be an integer between 1 and 16")
    if criterion_node_id is None and path is None and line is None and function_name is None:
        raise RequestError(
            "schema_violation: query_cpg_slice requires criterion_node_id, path, line, or function_name"
        )
    if line is not None and (isinstance(line, bool) or not isinstance(line, int) or line < 1):
        raise RequestError("schema_violation: line must be an integer >= 1")
    norm_path = normalize_relative_path(path) if path is not None else None
    kinds_tuple = tuple(sorted({str(k) for k in edge_kinds})) if edge_kinds is not None else None
    if kinds_tuple is not None:
        bad = [k for k in kinds_tuple if k not in CPG_EDGE_KINDS]
        if bad:
            raise RequestError("schema_violation: unknown edge_kinds: " + ", ".join(bad))
    cap = min(MAX_TOOL_LIMIT, core.limits.max_results)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= cap:
        raise RequestError("result limit exceeds bound")

    parameters = {
        "criterion_node_id": criterion_node_id,
        "path": norm_path,
        "line": line,
        "function_name": function_name,
        "direction": direction,
        "max_depth": max_depth,
        "edge_kinds": list(kinds_tuple) if kinds_tuple is not None else None,
        "limit": limit,
        "cursor": cursor,
    }
    request_hash = core._request_hash(QUERY_CPG_SLICE, parameters)
    offset = core._offset(cursor, request_hash)

    def operation(deadline: float) -> tuple[list[dict[str, Any]], list[str], bool, int, bool]:
        with _accepted_graph(core, deadline) as (graph, gaps):
            if graph is None:
                return [], gaps, False, offset, False
            core._check_deadline(deadline)
            walk = walk_cpg_slice(
                graph,
                criterion_node_id=criterion_node_id,
                path=norm_path,
                line=line,
                function_name=function_name,
                direction=direction,
                max_depth=max_depth,
                edge_kinds=kinds_tuple,
                # Admission remains a stable breadth/location prefix as cursor budgets grow. The walk doesn't
                # depend on ``limit``: a row names edges and guards of the whole walk, so the same offset
                # gives the same rows for every page size.
                max_nodes=min(max(offset + cap + 1, 100), MAX_PATH_STATES),
                check_deadline=lambda: core._check_deadline(deadline),
            )
            if walk is not None:
                gaps.extend(walk["gaps"])
            if walk is None or not walk["nodes"]:
                gaps.append("no Alternate CPG node matched the slice criterion")
                return [], gaps, False, offset, False
            page = walk["nodes"][offset : offset + limit]
            incident: dict[str, list[dict[str, Any]]] = {node_id: [] for node_id, _ in page}
            for edge in graph.full_edges([edge for edge in walk["edges"]
                                          if edge["source_id"] in incident or edge["target_id"] in incident]):
                for endpoint in (str(edge["source_id"]), str(edge["target_id"])):
                    if endpoint in incident:
                        incident[endpoint].append(edge)
            nodes = graph.full_nodes(list(incident))
            results = [
                {
                    **nodes[node_id],
                    **fields,
                    "direction": direction,
                    "criterion_ids": walk["criterion_ids"],
                    "incident_edges": incident[node_id],
                    "slice_guard_dominators": walk["guard_dominators"],
                    "slice_resolution_tiers": walk["resolution_tiers"],
                }
                for node_id, fields in page
            ]
            has_more = len(walk["nodes"]) > offset + limit
            return deep_clone_json(results), gaps, has_more, offset, bool(has_more or walk["truncated"])

    return core._execute(QUERY_CPG_SLICE, parameters, operation)


def query_call_paths(
    core: "RetrievalCore",
    *,
    source: str | None = None,
    sink: str | None = None,
    sink_class: str | None = None,
    entrypoint_only: bool = False,
    language: str | None = None,
    max_hops: int = 10,
    limit: int = 20,
    cursor: str | None = None,
) -> dict[str, Any]:
    """Find bounded inter-procedural call/dataflow paths in the accepted ``alternate-cpg`` shard."""
    from appsec_review.jobs.job_code_graph_index.alternate_cpg import (
        MOVED_ENDS, interprocedural_path_chains, interprocedural_path_record,
    )

    if isinstance(max_hops, bool) or not isinstance(max_hops, int) or not 1 <= max_hops <= 16:
        raise RequestError("schema_violation: max_hops must be an integer between 1 and 16")
    cap = min(MAX_TOOL_LIMIT, core.limits.max_results)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= cap:
        raise RequestError("result limit exceeds bound")

    parameters = {
        "source": source,
        "sink": sink,
        "sink_class": sink_class,
        "entrypoint_only": bool(entrypoint_only),
        "language": language,
        "max_hops": max_hops,
        "limit": limit,
        "cursor": cursor,
    }
    request_hash = core._request_hash(QUERY_CALL_PATHS, parameters)
    offset = core._offset(cursor, request_hash)

    def operation(deadline: float) -> tuple[list[dict[str, Any]], list[str], bool, int, bool]:
        with _accepted_graph(core, deadline) as (graph, gaps):
            if graph is None:
                return [], gaps, False, offset, False
            core._check_deadline(deadline)
            diagnostics: dict[str, Any] = {}
            search: dict[str, Any] = {
                "source": source, "sink": sink, "sink_class": sink_class, "entrypoint_only": bool(entrypoint_only),
                "language": language, "max_hops": max_hops, "check_deadline": lambda: core._check_deadline(deadline),
            }
            chains = interprocedural_path_chains(graph, max_paths=max(offset + limit + 1, 50), stats=diagnostics,
                                                 **search)
            # That search looks at every path, so common sinks can use up its limits before it comes to the others.
            last = deadline - core.limits.timeout_ms / 4000
            chains, found = cover_sinks(graph, chains, diagnostics["cuts"], limit=limit,
                                        out_of_time=lambda: core.clock() > last, **search)
            # Readers may cut long lists of gaps, and why there is no path matters most.
            gaps[:0] = found
            gaps.extend(diagnostics["gaps"])
            page = chains[offset : offset + limit]
            walked = [edge for _, chain, _ in page for edge in chain]
            # The search goes from function to function, not from node to node, and it knows the direction of a
            # data-flow step also where an older graph does not record it.
            searched = ("source_id", "target_id", "flow_direction", *MOVED_ENDS)
            edges = iter([{**record, **{key: edge[key] for key in searched if key in edge}}
                          for edge, record in zip(walked, graph.full_edges(walked), strict=True)])
            results = [
                interprocedural_path_record(graph.nodes, node_ids, [next(edges) for _ in chain], signature)
                for node_ids, chain, signature in page
            ]
            has_more = len(chains) > offset + limit
            return deep_clone_json(results), gaps, has_more, offset, bool(diagnostics.get("truncated"))

    return core._execute(QUERY_CALL_PATHS, parameters, operation)


__all__ = [
    "QUERY_CALL_PATHS",
    "QUERY_CPG_SLICE",
    "TOOL_RULE",
    "query_call_paths",
    "query_code_graph",
    "query_cpg_slice",
    "request_error",
]


ALT_PATH_SHARD = "analysis/alternate-cpg"
ALT_SCHEMA = "appsec-review/alternate-cpg/1"


def alternate_path_shard(shard: Mapping[str, Any]) -> bool:
    producer = shard.get("producer") or {}
    return (f"{shard.get('name')}/{shard.get('shard_id')}" == ALT_PATH_SHARD
            and producer.get("job") == "job_code_graph_index" and producer.get("kind") == "alternate_cpg"
            and producer.get("schema") == ALT_SCHEMA)


def cited_path(core: RetrievalCore, *, identity: str, shard: Mapping[str, Any]) -> Mapping[str, Any] | None:
    """Point read for the application, not a worker tool. Never enumerate paths to a sink."""
    if (LogicalIdentity.parse(identity).kind is not EntityKind.DATAFLOW_PATH
            or shard not in core.indexes.get(shard.get("name"), ())
            or shard.get("producer", {}).get("job") != "job_code_graph_index"
            or not (alternate_path_shard(shard) or (shard["name"] == GRAPH_INDEX
                    and shard["producer"].get("family") == Family.DATAFLOW_PATH.value))):
        return None

    def operation(deadline):
        with closing(core._database(shard, deadline)) as db:
            row = db.execute("SELECT payload_json FROM entities WHERE identity=? AND kind=?",
                             (identity, Family.DATAFLOW_PATH.value)).fetchone()
            if row is None:
                return [], [], False, 0
            raw = json.loads(row[0])
            return [_restore_paths(raw, core._safe_payload(raw))], [], False, 0

    response = core._execute("cited_graph_path", {"identity": identity, "shard_sha256": shard["sha256"]}, operation)
    return response["results"][0] if response["results"] and not response["truncated"] else None


def cited_cpg_nodes(core: RetrievalCore, shard: Mapping[str, Any], ids: tuple[str, ...]) -> dict[str, dict]:
    """Point reads of only the endpoints named by one stored path, from the very same shard."""
    if (not alternate_path_shard(shard) or shard not in core.indexes.get("analysis", ())
            or not 1 <= len(ids) <= 17):
        return {}
    # Publisher derives logical IDs from native node ID and node kind. Do not try other indexes
    # or nearest-function matches when an endpoint is absent from this pinned publication.
    from appsec_review.jobs.job_code_graph_index.alternate_cpg import _NODE_ENTITY_KIND
    expected = {LogicalIdentity.derive(kind, core.manifest["target_snapshot"], {"cpg_node_id": n}).value: n
                for n in ids for kind in set(_NODE_ENTITY_KIND.values())}

    def operation(deadline):
        sql = ("SELECT e.identity,e.native_id,e.name,e.kind,l.path,l.file_sha256,l.start_line,l.end_line,"
               "l.target_snapshot,l.ambiguous,l.confidence FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity "
               "WHERE json_extract(e.payload_json,'$.schema')=? AND json_extract(e.payload_json,'$.cpg_record')='cpg_node' "
               "AND e.identity IN (" + ",".join("?" for _ in expected) + ") ORDER BY e.identity")
        with closing(core._database(shard, deadline)) as db:
            rows = [dict(row) for row in db.execute(sql, (ALT_SCHEMA, *expected))
                    if expected[row["identity"]] == row["native_id"]]
        return rows, [], False, 0

    response = core._execute("cited_cpg_nodes", {"shard_sha256": shard["sha256"], "native_ids": ids}, operation)
    if response["truncated"]:
        return {}
    rows = response["results"]
    return {r["native_id"]: r for r in rows if sum(item["native_id"] == r["native_id"] for item in rows) == 1}
