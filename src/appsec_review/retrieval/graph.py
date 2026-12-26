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

from contextlib import ExitStack, closing
import json
import sqlite3
from typing import TYPE_CHECKING, Any, Iterable, Mapping

from appsec_review.graph.contract import (
    DEPTH_MODES, GRAPH_INDEX, MAX_TOOL_DEPTH, MAX_TOOL_LIMIT, MODE_FAMILY, MODE_SUBJECT_KINDS, QUERY_CODE_GRAPH,
    SINK_CLASS_MODES, SOURCE_CLASS_MODES, Dispatch, Family, GraphSettings, GuardState, Mode, SinkClass, SourceClass,
)
from appsec_review.retrieval.model import EntityKind, LogicalIdentity, RelationKind, normalize_relative_path
from appsec_review.retrieval.router import deep_clone_json, summarize_shard_coverage_gaps

if TYPE_CHECKING:  # pragma: no cover
    from appsec_review.retrieval.core import RetrievalCore

TOOL_RULE = "query-code-graph/1"
_BASE = "SELECT e.*, l.*, {sort} AS sort_key FROM entities e LEFT JOIN locations l ON l.entity_id=e.identity WHERE "
_GUARD_ORDER = "CASE json_extract(e.payload_json, '$.result.guard_state') " + " ".join(
    f"WHEN '{state.value}' THEN {rank}" for rank, state in enumerate(GuardState)) + f" ELSE {len(GuardState)} END"
_LAST = 2_147_483_647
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


class _GraphQuery:
    def __init__(self, core: "RetrievalCore", settings: GraphSettings, *, mode: Mode, subject: str,
                 depth: int | None, sink_class: str | None, source_class: str | None):
        self.core, self.settings = core, settings
        self.mode, self.family = mode, MODE_FAMILY[mode]
        self.subject, self.subject_kind = subject, LogicalIdentity.parse(subject).kind
        self.depth, self.sink_class, self.source_class = depth, sink_class, source_class
        self.gaps: list[str] = []

    # -- shards ---------------------------------------------------------------------------------
    def _shards(self, family: Family | None = None) -> list[Mapping[str, Any]]:
        return [shard for shard in self.core.indexes.get(GRAPH_INDEX, ())
                if family is None or (shard.get("producer") or {}).get("family") == family.value]

    def _subject_scopes(self, databases: Iterable[tuple[Mapping[str, Any], sqlite3.Connection]]) -> list[str]:
        """Scope ids the subject is known in, from graph fact payloads or shard producers."""
        scopes: set[str] = set()
        for shard, database in databases:
            rows = database.execute(
                "SELECT DISTINCT json_extract(e.payload_json, '$.scope.scope_id') AS scope FROM entities e "
                "WHERE e.identity=? OR e.identity IN (SELECT target_id FROM relations WHERE source_id=?) "
                "OR e.identity IN (SELECT source_id FROM relations WHERE target_id=?) LIMIT 8",
                (self.subject, self.subject, self.subject)).fetchall()
            found = {str(row["scope"]) for row in rows if row["scope"]}
            if not found and rows:
                producer_scope = (shard.get("producer") or {}).get("scope_id")
                if producer_scope:
                    found.add(str(producer_scope))
            scopes |= found
        return sorted(scopes)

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
    def run(self, deadline: float, offset: int, limit: int) -> tuple:
        bound = offset + limit + 1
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
                skey = (str(shard["name"]), str(shard.get("shard_id", "default")), str(shard["sha256"]))
                conn = opened_by_key.get(skey)
                if conn is None:
                    conn = stack.enter_context(closing(self.core._database(shard, deadline)))
                    opened_by_key[skey] = conn
                return conn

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
                skey = (str(shard["name"]), str(shard.get("shard_id", "default")), str(shard["sha256"]))
                facts, prof = prof_by_key[skey]
                coverage.extend(self._coverage_from_facts(shard, facts))
                if not use_router_cache or bool(prof.entity_kinds) or bool(prof.edge_relations):
                    family_dbs.append((shard, ensure_open(shard)))
            truncated = False
            if self.mode in DEPTH_MODES:
                rows, truncated = self._closure(family_dbs, deadline, bound)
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
            else:
                rows = self._select(family_dbs, deadline, bound)
        page = rows[offset:offset + limit]
        has_more = len(rows) > offset + limit
        if has_more:
            truncated = True
            self.gaps.append(f"query_code_graph result limit {limit} reached; further {self.family.value} rows are "
                             "available through the cursor")
        if not rows and family_shards and coverage and all(status == "complete" for _, status, _ in coverage):
            self.gaps.append(
                f"no {self.family.value} row for this subject within the catalog, bounds and model coverage of the "
                "accepted graph export; absence is a gap, not evidence that none exists")
        return page, self.gaps, has_more, offset, truncated

    # -- subject-scoped selection ---------------------------------------------------------------
    def _subject_clause(self) -> tuple[str, list[Any]] | None:
        subject, kind, mode = self.subject, self.subject_kind, self.mode
        contains = "e.identity IN (SELECT target_id FROM relations WHERE kind='CONTAINS' AND source_id=?)"
        if mode in {Mode.SINKS, Mode.ENTRY_POINTS}:
            if kind is EntityKind.SYMBOL:
                return (f"({contains} OR json_extract(e.payload_json, '$.result.enclosing_function.symbol') = ?)",
                        [subject, subject])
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
                return steps + "json_extract(s.value, '$.symbol') = ?)", [subject]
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
            return ("(json_extract(e.payload_json, '$.result.function.symbol') = ? OR e.identity IN "
                    "(SELECT source_id FROM relations WHERE kind='DERIVED_FROM' AND target_id=?))", [subject, subject])
        raise AssertionError(f"unhandled mode {mode}")  # pragma: no cover

    def _subject_entity(self) -> Mapping[str, Any] | None:
        found = self.core.find(identity=self.subject, limit=1)["results"]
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

    def _select(self, databases, deadline: float, bound: int) -> list[dict[str, Any]]:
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
        sql = (_BASE.format(sort=_SORT.get(self.mode, "0")) + " AND ".join(conditions)
               + " ORDER BY sort_key, e.identity LIMIT ?")
        found: list[tuple[int, str, str, dict[str, Any]]] = []
        for shard, database in databases:
            self.core._check_deadline(deadline)
            for row in database.execute(sql, [*values, bound]):
                item = self._row(row, shard)
                found.append((int(row["sort_key"]), row["identity"], item["shard_id"], item))
        found.sort(key=lambda item: item[:3])
        return [item[3] for item in found[:bound]]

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
    def _closure(self, databases, deadline: float, bound: int) -> tuple[list[dict[str, Any]], bool]:
        callers = self.mode is Mode.CALLERS
        site_sql = _BASE.format(sort="0") + "e.kind = 'call_site' AND e.identity IN (" + (
            "SELECT source_id FROM relations WHERE kind='CALLS' AND target_id=?" if callers else
            "SELECT target_id FROM relations WHERE kind='CONTAINS' AND source_id=?") + ") ORDER BY e.identity LIMIT ?"
        touch_sql = ("SELECT 1 FROM relations WHERE (kind='CALLS' AND target_id=?) OR "
                     "(kind='CONTAINS' AND source_id=?) LIMIT 1")
        unresolved_sql = (_BASE.format(sort="0") + "e.kind = 'call_site' AND "
                          "json_extract(e.payload_json, '$.result.callee.dispatch') = ? ORDER BY e.identity LIMIT ?")
        rows: list[dict[str, Any]] = []
        seen: set[str] = set()
        expanded, frontier = {self.subject}, {self.subject}
        unresolved_done: set[str] = set()
        depth = int(self.depth or 1)
        for level in range(1, depth + 1):
            level_rows: dict[str, tuple[Mapping[str, Any], sqlite3.Row, str | None]] = {}
            for shard, database in databases:
                shard_id = str(shard.get("shard_id", "default"))
                for symbol in sorted(frontier):
                    self.core._check_deadline(deadline)
                    for row in database.execute(site_sql, (symbol, bound)):
                        level_rows.setdefault(row["identity"], (shard, row, None))
                    if callers and shard_id not in unresolved_done and database.execute(
                            touch_sql, (symbol, symbol)).fetchone():
                        unresolved_done.add(shard_id)
                        count = 0
                        for row in database.execute(unresolved_sql, (Dispatch.UNRESOLVED_INDIRECT.value, bound)):
                            count += 1
                            level_rows.setdefault(row["identity"], (shard, row, "unresolved_indirect_candidate"))
                        if count:
                            self.gaps.append(
                                f"{GRAPH_INDEX}/{shard_id}: callers closure is unsound: unresolved indirect call "
                                "sites in this scope may call the frontier and are returned as candidate rows")
            new = sorted(identity for identity in level_rows if identity not in seen)
            next_frontier: set[str] = set()
            for identity in new:
                if len(rows) >= bound:
                    self.gaps.append(f"{self.mode.value} closure stopped at the result bound at depth {level}")
                    return rows, True
                seen.add(identity)
                shard, row, role = level_rows[identity]
                extra: dict[str, Any] = {"depth": level}
                if role:
                    extra["closure_role"] = role
                rows.append(self._row(row, shard, **extra))
                if role is None:
                    next_frontier |= self._neighbors(databases, identity, json.loads(row["payload_json"]))
            frontier = next_frontier - expanded
            expanded |= frontier
            if not frontier:
                return rows, False
        # The depth bound was reached with an unexpanded frontier: say whether rows lie beyond it.
        for shard, database in databases:
            for symbol in sorted(frontier):
                self.core._check_deadline(deadline)
                if database.execute(site_sql, (symbol, 1)).fetchone():
                    self.gaps.append(f"{self.mode.value} closure depth bound {depth} reached; deeper call sites "
                                     "were not expanded")
                    return rows, True
        return rows, False

    def _neighbors(self, databases, site: str, payload: Mapping[str, Any]) -> set[str]:
        """The next frontier symbol(s) of one call site: its caller (callers) or callee (callees)."""
        callers = self.mode is Mode.CALLERS
        result = payload.get("result") if isinstance(payload.get("result"), Mapping) else {}
        side = result.get("caller" if callers else "callee")
        found: set[str] = set()
        if isinstance(side, Mapping) and isinstance(side.get("symbol"), str):
            found.add(side["symbol"])
        sql = ("SELECT source_id AS other FROM relations WHERE kind='CONTAINS' AND target_id=?" if callers else
               "SELECT target_id AS other FROM relations WHERE kind='CALLS' AND source_id=?")
        for _, database in databases:
            found.update(str(row["other"]) for row in database.execute(sql + " ORDER BY other LIMIT 64", (site,)))
        valid = set()
        for value in found:
            try:
                if LogicalIdentity.parse(value).kind is EntityKind.SYMBOL:
                    valid.add(value)
            except ValueError:
                continue
        return valid


def query_code_graph(core: "RetrievalCore", settings: GraphSettings, *, mode: str, subject: str,
                     depth: int | None = None, sink_class: str | None = None, source_class: str | None = None,
                     limit: int = 20, cursor: str | None = None) -> dict[str, Any]:
    """Run one ``query_code_graph`` request against ``core``'s accepted manifest."""
    error = request_error({"mode": mode, "subject": subject, "depth": depth, "sink_class": sink_class,
                           "source_class": source_class})
    if error:
        raise ValueError(f"schema_violation: {error}")
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= min(MAX_TOOL_LIMIT,
                                                                                          core.limits.max_results):
        raise ValueError("result limit exceeds bound")
    parsed = Mode(mode)
    if parsed in DEPTH_MODES:
        cap = min(MAX_TOOL_DEPTH, settings.max_call_depth, core.limits.max_depth)
        depth = 1 if depth is None else depth
        if not 1 <= depth <= cap:
            raise ValueError(f"depth exceeds bound {cap}")
    parameters = {"mode": parsed.value, "subject": subject, "depth": depth, "sink_class": sink_class,
                  "source_class": source_class, "limit": limit, "cursor": cursor}
    request_hash = core._request_hash(QUERY_CODE_GRAPH, parameters)
    offset = core._offset(cursor, request_hash)
    query = _GraphQuery(core, settings, mode=parsed, subject=subject, depth=depth, sink_class=sink_class,
                        source_class=source_class)
    return core._execute(QUERY_CODE_GRAPH, parameters, lambda deadline: query.run(deadline, offset, limit))


QUERY_CPG_SLICE = "query_cpg_slice"
QUERY_CALL_PATHS = "query_call_paths"


# These queries hold the graph as Python objects, measured at about 5 KB for each stored row.
_MAX_LOADED_CPG_ROWS = 800_000


def _loadable_cpg_rows(database: sqlite3.Connection, loaded: int = 0) -> int | None:
    """Rows held once this shard joins the ``loaded`` ones, or ``None`` past the memory bound."""
    for table in ("entities", "relations"):
        loaded += int(database.execute(
            f"SELECT COUNT(*) FROM (SELECT 1 FROM {table} LIMIT ?)",  # noqa: S608 - fixed names
            (_MAX_LOADED_CPG_ROWS - loaded + 1,)).fetchone()[0])
        if loaded > _MAX_LOADED_CPG_ROWS:
            return None
    return loaded


def _oversized_cpg_gap(shard_id: str) -> str:
    return (f"analysis/{shard_id}: alternate_cpg_query_memory_bound: the graph has more than "
            f"{_MAX_LOADED_CPG_ROWS} rows; slices and call paths were not computed")


def _load_accepted_alternate_cpg(
    core: "RetrievalCore",
    deadline: float,
) -> tuple[dict[str, Any] | None, Any, list[str]]:
    from appsec_review.jobs.job_code_graph_index.alternate_cpg import (
        ALTERNATE_CPG_SHARD_ID,
        build_cpg_runtime_index,
        load_cpg_from_sqlite,
    )

    gaps: list[str] = []
    shards = [
        shard
        for shard in core.indexes.get("analysis", ())
        if str(shard.get("shard_id", "")) == ALTERNATE_CPG_SHARD_ID
        or (shard.get("producer") or {}).get("kind") == "alternate_cpg"
    ]
    if not shards:
        gaps.append("accepted analysis/alternate-cpg shard is unavailable")
        return None, None, gaps

    use_router_cache = core._can_use_router_cache()
    if len(shards) == 1 and use_router_cache:
        shard = shards[0]
        shard_id = str(shard.get("shard_id", ALTERNATE_CPG_SHARD_ID))
        skey = ("analysis", shard_id, str(shard["sha256"]))
        with core._routed_read(shard, deadline, read_rows=False) as (facts, _):
            cached = core._router.get_cpg(skey, facts.stamp)
            if cached is not None:
                cpg_doc, rt_idx, cached_gaps = cached
                return cpg_doc, rt_idx, list(cached_gaps)
            shard_gaps: list[str] = []
            for area, status, gap in facts.coverage:
                if status != "complete" or gap:
                    if gap:
                        for sg in summarize_shard_coverage_gaps([gap]):
                            shard_gaps.append(f"analysis/{shard_id}: coverage {area}: {status}: {sg}")
                    else:
                        shard_gaps.append(f"analysis/{shard_id}: coverage {area}: {status}")
            for gap in summarize_shard_coverage_gaps(list(shard.get("gaps", ()))):
                shard_gaps.append(f"analysis/{shard_id}: {gap}")
            with closing(core._database(shard, deadline)) as database:
                if _loadable_cpg_rows(database) is None:
                    return None, None, [*shard_gaps, _oversized_cpg_gap(shard_id)]
                loaded = load_cpg_from_sqlite(database, check_deadline=lambda: core._check_deadline(deadline))
            cpg_doc = {
                "nodes": loaded["nodes"],
                "edges": loaded["edges"],
                "paths": loaded["paths"],
                **({"max_slice_depth": int(loaded["max_slice_depth"])} if "max_slice_depth" in loaded else {}),
            }
            rt_idx = build_cpg_runtime_index(cpg_doc)
            cpg_doc, rt_idx, stored_gaps = core._router.put_cpg(skey, facts.stamp, cpg_doc, rt_idx, shard_gaps)
            return cpg_doc, rt_idx, list(stored_gaps)

    merged_nodes: dict[str, dict[str, Any]] = {}
    merged_edges: dict[str, dict[str, Any]] = {}
    merged_paths: dict[str, dict[str, Any]] = {}
    slice_depth: int | None = None
    loaded_rows: int | None = 0
    with ExitStack() as stack:
        for shard in shards:
            core._check_deadline(deadline)
            database = stack.enter_context(closing(core._database(shard, deadline)))
            shard_id = str(shard.get("shard_id", ALTERNATE_CPG_SHARD_ID))
            for row in database.execute("SELECT area, status, gap FROM coverage ORDER BY area, status, gap"):
                if row["status"] != "complete" or row["gap"]:
                    if row["gap"]:
                        for sg in summarize_shard_coverage_gaps([row["gap"]]):
                            gaps.append(f"analysis/{shard_id}: coverage {row['area']}: {row['status']}: {sg}")
                    else:
                        gaps.append(f"analysis/{shard_id}: coverage {row['area']}: {row['status']}")
            for gap in summarize_shard_coverage_gaps(list(shard.get("gaps", ()))):
                gaps.append(f"analysis/{shard_id}: {gap}")
            loaded_rows = _loadable_cpg_rows(database, loaded_rows)
            if loaded_rows is None:
                return None, None, [*gaps, _oversized_cpg_gap(shard_id)]
            loaded = load_cpg_from_sqlite(database, check_deadline=lambda: core._check_deadline(deadline))
            if "max_slice_depth" in loaded:
                depth = int(loaded["max_slice_depth"])
                slice_depth = depth if slice_depth is None else min(slice_depth, depth)
            for node in loaded["nodes"]:
                merged_nodes.setdefault(str(node["node_id"]), node)
            for edge in loaded["edges"]:
                merged_edges.setdefault(str(edge["edge_id"]), edge)
            for path_rec in loaded["paths"]:
                merged_paths.setdefault(str(path_rec["path_id"]), path_rec)

    merged_cpg = {
        "nodes": [merged_nodes[k] for k in sorted(merged_nodes)],
        "edges": [merged_edges[k] for k in sorted(merged_edges)],
        "paths": [merged_paths[k] for k in sorted(merged_paths)],
        **({"max_slice_depth": slice_depth} if slice_depth is not None else {}),
    }
    return merged_cpg, build_cpg_runtime_index(merged_cpg), gaps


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
        CPG_EDGE_KINDS, MAX_PATH_STATES, compute_cpg_slice,
    )

    if direction not in {"backward", "forward"}:
        raise ValueError("schema_violation: direction must be 'backward' or 'forward'")
    if isinstance(max_depth, bool) or not isinstance(max_depth, int) or not 1 <= max_depth <= 16:
        raise ValueError("schema_violation: max_depth must be an integer between 1 and 16")
    if criterion_node_id is None and path is None and line is None and function_name is None:
        raise ValueError(
            "schema_violation: query_cpg_slice requires criterion_node_id, path, line, or function_name"
        )
    if line is not None and (isinstance(line, bool) or not isinstance(line, int) or line < 1):
        raise ValueError("schema_violation: line must be an integer >= 1")
    norm_path = normalize_relative_path(path) if path is not None else None
    kinds_tuple = tuple(sorted({str(k) for k in edge_kinds})) if edge_kinds is not None else None
    if kinds_tuple is not None:
        bad = [k for k in kinds_tuple if k not in CPG_EDGE_KINDS]
        if bad:
            raise ValueError("schema_violation: unknown edge_kinds: " + ", ".join(bad))
    cap = min(MAX_TOOL_LIMIT, core.limits.max_results)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= cap:
        raise ValueError("result limit exceeds bound")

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
        cpg, rt_index, gaps = _load_accepted_alternate_cpg(core, deadline)
        if cpg is None:
            return [], gaps, False, offset, False
        core._check_deadline(deadline)
        slice_doc = compute_cpg_slice(
            cpg,
            criterion_node_id=criterion_node_id,
            path=norm_path,
            line=line,
            function_name=function_name,
            direction=direction,
            max_depth=max_depth,
            edge_kinds=kinds_tuple,
            # Admission remains a stable breadth/location prefix as cursor budgets grow.
            max_nodes=min(max(offset + limit + 1, 100), MAX_PATH_STATES),
            check_deadline=lambda: core._check_deadline(deadline),
            runtime_index=rt_index,
        )
        gaps.extend(slice_doc.get("gaps", ()))
        nodes = slice_doc["nodes"]
        if not nodes:
            gaps.append("no Alternate CPG node matched the slice criterion")
            return [], gaps, False, offset, False
        edges_by_endpoint: dict[str, list[dict[str, Any]]] = {}
        for edge in slice_doc["edges"]:
            for endpoint in (str(edge["source_id"]), str(edge["target_id"])):
                edges_by_endpoint.setdefault(endpoint, []).append(edge)
        enriched = [
            {
                **node,
                "direction": direction,
                "criterion_ids": slice_doc["criterion_ids"],
                "incident_edges": edges_by_endpoint.get(str(node["node_id"]), []),
                "slice_guard_dominators": slice_doc["guard_dominators"],
                "slice_resolution_tiers": slice_doc["resolution_tiers"],
            }
            for node in nodes
        ]
        has_more = len(enriched) > offset + limit
        return deep_clone_json(enriched[offset : offset + limit]), gaps, has_more, offset, bool(has_more or slice_doc["truncated"])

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
    from appsec_review.jobs.job_code_graph_index.alternate_cpg import find_interprocedural_paths

    if isinstance(max_hops, bool) or not isinstance(max_hops, int) or not 1 <= max_hops <= 16:
        raise ValueError("schema_violation: max_hops must be an integer between 1 and 16")
    cap = min(MAX_TOOL_LIMIT, core.limits.max_results)
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= cap:
        raise ValueError("result limit exceeds bound")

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
        cpg, rt_index, gaps = _load_accepted_alternate_cpg(core, deadline)
        if cpg is None:
            return [], gaps, False, offset, False
        core._check_deadline(deadline)
        diagnostics: dict[str, Any] = {}
        paths = find_interprocedural_paths(
            cpg,
            source=source,
            sink=sink,
            sink_class=sink_class,
            entrypoint_only=bool(entrypoint_only),
            language=language,
            max_hops=max_hops,
            max_paths=max(offset + limit + 1, 50),
            diagnostics=diagnostics,
            check_deadline=lambda: core._check_deadline(deadline),
            runtime_index=rt_index,
        )
        gaps.extend(diagnostics.get("gaps", ()))
        if not paths:
            gaps.append(
                f"no Alternate CPG inter-procedural path matched within max_hops={max_hops}; "
                "absence beyond the hop bound or unresolved dynamic dispatch is not excluded"
            )
        has_more = len(paths) > offset + limit
        return deep_clone_json(paths[offset : offset + limit]), gaps, has_more, offset, bool(diagnostics.get("truncated"))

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
