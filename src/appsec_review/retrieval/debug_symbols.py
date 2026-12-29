"""One bounded, hash-pinned query surface for DWARF and PDB normalized evidence."""
from __future__ import annotations

from contextlib import ExitStack, closing
import json
import re
import time
from typing import Any, Mapping

from appsec_review.debug_symbols.contract import INDEX_NAME, MAX_LIMIT, QUERY_TOOL, QueryMode, RecordKind
from appsec_review.debug_symbols.filtering import (
    is_stdlib_or_compiler_symbol,
    is_system_or_builtin_path,
    is_third_party_path,
    strip_type_decorators,
)
from appsec_review.graph.contract import FAMILY_KINDS
from appsec_review.retrieval._query_work import RequestError
from appsec_review.retrieval.debug_symbol_index import ARTIFACT_KINDS, address_prefixes
from appsec_review.retrieval.model import EntityKind, LogicalIdentity

ARGUMENTS = frozenset({"mode", "artifact_identity", "subject", "address", "limit", "cursor"})
_MODE_KIND = {
    QueryMode.SYMBOL: RecordKind.SYMBOL, QueryMode.SOURCE_RANGES: RecordKind.SOURCE_RANGE,
    QueryMode.TYPE_LAYOUT: RecordKind.TYPE_LAYOUT, QueryMode.INLINE_FRAMES: RecordKind.INLINE_FRAME,
    QueryMode.COMPILATION_UNITS: RecordKind.COMPILATION_UNIT,
}
_NAME_SUBJECT_MODES = frozenset({
    QueryMode.SYMBOL,
    QueryMode.TYPE_LAYOUT,
    QueryMode.INLINE_FRAMES,
    QueryMode.SOURCE_RANGES,
})
_SUBJECT_KINDS = {
    QueryMode.SYMBOL: {EntityKind.SYMBOL},
    QueryMode.ADDRESS: {EntityKind.SYMBOL, EntityKind.SOURCE_SPAN, EntityKind.IR_ENTITY, EntityKind.COMPILE_UNIT},
    QueryMode.SOURCE_RANGES: {EntityKind.SOURCE_FILE, EntityKind.SOURCE_SPAN, EntityKind.SYMBOL, EntityKind.COMPILE_UNIT},
    QueryMode.TYPE_LAYOUT: {EntityKind.SYMBOL, EntityKind.IR_ENTITY, EntityKind.SOURCE_FILE, EntityKind.SOURCE_SPAN},
    QueryMode.INLINE_FRAMES: {EntityKind.SYMBOL, EntityKind.IR_ENTITY},
    QueryMode.COMPILATION_UNITS: {EntityKind.COMPILE_UNIT},
    QueryMode.GRAPH_LINKS: {EntityKind.SYMBOL, EntityKind.SOURCE_SPAN, EntityKind.IR_ENTITY, EntityKind.COMPILE_UNIT},
    QueryMode.COVERAGE: set(),
}
MAX_OFFSET = 100_000
MAX_SYMBOL_NAME_LEN = 256
_PLAIN_SYMBOL_SUBJECT_RE = re.compile(
    r"^(?:(?:const|volatile|restrict|struct|class|union|enum|typename)\s+)*"
    r"(?:[A-Za-z_][A-Za-z0-9_]*::)*~?[A-Za-z_][A-Za-z0-9_]*"
    r"(?:<[A-Za-z0-9_:, *&<>]+>)?$"
)
_SINGLE_COLON_RE = re.compile(r"(?<!:):(?!:)")
_PRIMITIVE_LAYOUT_KINDS = frozenset({"base_type"})


def normalize_symbol_subject(value: Any) -> str | None:
    """Validate and normalize a bounded plain/qualified symbol or type name (1..256 chars)."""
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_SYMBOL_NAME_LEN:
        return None
    trimmed = value.strip()
    if not 1 <= len(trimmed) <= MAX_SYMBOL_NAME_LEN:
        return None
    if trimmed.startswith("asr:") or _SINGLE_COLON_RE.search(trimmed):
        return None
    if any(tok in trimmed for tok in ("/", "\\", "..", ";", "--", "/*", "*/", "\x00", "\n", "\r", "\t")):
        return None
    if _PLAIN_SYMBOL_SUBJECT_RE.fullmatch(trimmed) is None:
        return None
    cleaned = strip_type_decorators(trimmed)
    return cleaned if cleaned else trimmed


def _parse_subject(subject: Any, mode: QueryMode) -> tuple[EntityKind | None, str | None, str | None]:
    """Return ``(logical_kind, plain_symbol_name, error_message)``."""
    try:
        kind = LogicalIdentity.parse(subject).kind
    except (ValueError, TypeError):
        if mode in _NAME_SUBJECT_MODES:
            norm_name = normalize_symbol_subject(subject)
            if norm_name is not None:
                return None, norm_name, None
        return None, None, "subject must be an exact accepted logical identity"
    if kind not in _SUBJECT_KINDS[mode]:
        return None, None, f"mode {mode.value} does not accept this subject kind"
    return kind, None, None


def request_error(parameters: Mapping[str, Any]) -> str | None:
    if set(parameters) - ARGUMENTS:
        return "unknown debug-symbol query parameters"
    try:
        mode = QueryMode(parameters.get("mode"))
    except (ValueError, TypeError):
        return "mode is not in the closed debug-symbol set"
    if parameters.get("artifact_identity") is not None:
        try:
            art_kind = LogicalIdentity.parse(parameters["artifact_identity"]).kind
        except (ValueError, TypeError):
            return "artifact_identity must be an exact accepted logical identity"
        if art_kind not in ARTIFACT_KINDS:
            return f"mode {mode.value} does not accept this artifact_identity kind"
    if parameters.get("subject") is not None:
        _skind, _sname, subj_err = _parse_subject(parameters["subject"], mode)
        if subj_err is not None:
            return subj_err
    if mode in {QueryMode.ADDRESS, QueryMode.COVERAGE} and not parameters.get("artifact_identity"):
        return f"mode {mode.value} requires artifact_identity"
    if mode is QueryMode.GRAPH_LINKS and not parameters.get("subject"):
        return "graph_links requires an exact subject; artifact-wide inferred graph joins are not supported"
    if not parameters.get("subject") and not parameters.get("artifact_identity"):
        return f"mode {mode.value} requires an exact subject or artifact_identity"
    address = parameters.get("address")
    if mode is QueryMode.ADDRESS:
        if type(address) is not int or not 0 <= address < 2**64:
            return "address must be an unsigned 64-bit build-relative integer"
    elif address is not None:
        return "address applies only to address mode"
    limit = parameters.get("limit", 20)
    if type(limit) is not int or not 1 <= limit <= MAX_LIMIT:
        return f"limit must be an integer between 1 and {MAX_LIMIT}"
    cursor = parameters.get("cursor")
    if cursor is not None and (not isinstance(cursor, str) or not 1 <= len(cursor) <= 4096):
        return "cursor must be a bounded query-bound token"
    return None


def row_in_scope(row: Mapping[str, Any], in_scope, graph_scopes=()) -> bool:
    """Closure over an accepted artifact, verified source or exact native parent; never kind-wide."""
    if not isinstance(row, Mapping) or row.get("index") != INDEX_NAME:
        return False
    try:
        identity = LogicalIdentity.parse(row.get("identity"))
    except (ValueError, TypeError):
        return False
    data = row.get("payload")
    if not isinstance(data, Mapping) or row.get("kind") != identity.kind.value:
        return False
    artifact = data.get("artifact_identity")
    try:
        artifact_kind = LogicalIdentity.parse(artifact).kind
    except (ValueError, TypeError):
        return False
    if artifact_kind not in ARTIFACT_KINDS:
        return False
    overlap = data.get("source_range_relation", {})
    overlap_subject = (overlap.get("subject_identity") if isinstance(overlap, Mapping)
                       and data.get("record_kind") == RecordKind.SOURCE_RANGE.value
                       and overlap.get("ownership") == "not_established"
                       and overlap.get("kind") in {"address_overlap", "native_parent"} else None)
    ref_source = (data.get("referenced_source_identity")
                  if data.get("record_kind") == RecordKind.TYPE_LAYOUT.value else None)
    if not any(isinstance(value, str) and in_scope(value) for value in (
        row["identity"], artifact, data.get("source_identity"), data.get("parent_identity"),
        overlap_subject, ref_source)):
        return False
    return all(isinstance(link, Mapping) and link.get("exact") is True and
               (in_scope(link.get("graph_identity")) or link.get("graph_scope") in graph_scopes)
               for link in row.get("graph_links", ()))


def _is_first_party_db_row(
    ename: str,
    payload_json: str | None,
    source_identity: str | None,
    loc_path: str | None,
) -> tuple[bool, Mapping[str, Any]]:
    try:
        pdata = json.loads(payload_json) if payload_json else {}
    except ValueError:
        pdata = {}
    if not isinstance(pdata, Mapping):
        pdata = {}
    if pdata.get("inlinee_is_system") is True or pdata.get("inlinee_is_third_party") is True:
        return False, pdata
    eff_path = loc_path or pdata.get("source_path")
    if isinstance(eff_path, str) and eff_path:
        if is_system_or_builtin_path(eff_path) or is_third_party_path(eff_path):
            return False, pdata
        return True, pdata
    if not source_identity and is_stdlib_or_compiler_symbol(
        ename or "",
        linkage_name=str(pdata.get("linkage_name") or ""),
        qualified_name=str(pdata.get("qualified_name") or ""),
    ):
        return False, pdata
    return True, pdata


def _name_matches_row(norm_name: str, ename: str, pdata: Mapping[str, Any]) -> bool:
    """Verify exact or unqualified suffix match against entity name or qualified_name."""
    qname = str(pdata.get("qualified_name") or "").strip()
    candidates = [c for c in (ename.strip(), strip_type_decorators(ename), qname, strip_type_decorators(qname)) if c]
    if not candidates:
        return False
    no_tmpl_norm = norm_name.split("<", 1)[0].strip()
    for cand in candidates:
        cand_base = cand.split("<", 1)[0].strip()
        if cand == norm_name or cand_base == norm_name:
            return True
        if cand.endswith("::" + norm_name) or cand_base.endswith("::" + no_tmpl_norm):
            return True
    if "::" in norm_name and not qname and "::" not in ename:
        leaf = no_tmpl_norm.split("::")[-1]
        if ename.strip() == leaf or ename.split("<", 1)[0].strip() == leaf:
            return True
    return False


def _has_table(database, table_name: str) -> bool:
    return database.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (table_name,),
    ).fetchone() is not None


def _resolve_named_records(
    database,
    norm_name: str,
    record_kinds: tuple[str, ...],
    artifact_identity: str | None = None,
    limit: int = 200,
) -> list[tuple[str, str, str]]:
    """Resolve ``(identity, artifact_identity, record_kind)`` for first-party records matching ``norm_name``."""
    leaf = norm_name.split("<", 1)[0].split("::")[-1].strip()
    probe_keys = sorted({k for k in (norm_name, norm_name.split("<", 1)[0].strip(), leaf) if k})
    if not probe_keys or not record_kinds:
        return []
    kind_ph = ",".join("?" for _ in record_kinds)
    key_ph = ",".join("?" for _ in probe_keys)
    art_clause = " AND d.artifact_identity=?" if artifact_identity else ""
    art_args = [artifact_identity] if artifact_identity else []

    if _has_table(database, "debug_symbol_names"):
        n_art = "n.artifact_identity=? AND " if artifact_identity else ""
        sql = (
            f"SELECT DISTINCT d.identity, d.artifact_identity, d.record_kind, d.source_identity, "
            f"e.name, e.payload_json, l.path "
            f"FROM debug_symbol_names n "
            f"JOIN debug_symbol_records d ON d.identity = n.identity "
            f"JOIN entities e ON e.identity = d.identity "
            f"LEFT JOIN locations l ON l.entity_id = d.identity "
            f"WHERE {n_art}n.lookup_name IN ({key_ph}) AND n.record_kind IN ({kind_ph}) "
            f"ORDER BY d.identity LIMIT ?"
        )
        raw_rows = database.execute(sql, [*art_args, *probe_keys, *record_kinds, limit]).fetchall()
    else:
        like_patterns = [f"%::{k}" for k in probe_keys]
        like_clause = " OR ".join("e.name LIKE ?" for _ in like_patterns)
        sql = (
            f"SELECT d.identity, d.artifact_identity, d.record_kind, d.source_identity, "
            f"e.name, e.payload_json, l.path "
            f"FROM debug_symbol_records d "
            f"JOIN entities e ON e.identity = d.identity "
            f"LEFT JOIN locations l ON l.entity_id = d.identity "
            f"WHERE d.record_kind IN ({kind_ph}){art_clause} "
            f"AND (e.name IN ({key_ph}) OR {like_clause}) "
            f"ORDER BY d.identity LIMIT ?"
        )
        raw_rows = database.execute(
            sql, [*record_kinds, *art_args, *probe_keys, *like_patterns, limit]
        ).fetchall()

    matched: list[tuple[str, str, str]] = []
    for ident, art_id, rkind, src_id, ename, pjson, lpath in raw_rows:
        ok, pdata = _is_first_party_db_row(ename or "", pjson, src_id, lpath)
        if not ok:
            continue
        if not _name_matches_row(norm_name, ename or "", pdata):
            continue
        matched.append((ident, art_id, rkind))
    return matched


def _resolve_type_layout_identities_for_source(
    database,
    subject: str,
    source_kind: EntityKind,
    artifact_identity: str | None = None,
    limit: int = 200,
) -> list[str]:
    """Resolve first-party ``TYPE_LAYOUT`` identities declared in or referenced by ``subject`` file/span."""
    source_ids: set[str] = set()
    if source_kind is EntityKind.SOURCE_FILE:
        source_ids.add(subject)
    else:
        for (sid,) in database.execute(
            "SELECT source_identity FROM debug_symbol_records WHERE identity=? AND source_identity IS NOT NULL",
            (subject,),
        ):
            source_ids.add(sid)
        if not source_ids:
            for (lpath,) in database.execute("SELECT path FROM locations WHERE entity_id=? LIMIT 5", (subject,)):
                if lpath:
                    for (sid,) in database.execute(
                        "SELECT DISTINCT d.source_identity FROM debug_symbol_records d "
                        "JOIN locations l ON l.entity_id = d.identity "
                        "WHERE l.path=? AND d.source_identity IS NOT NULL LIMIT 10",
                        (lpath,),
                    ):
                        source_ids.add(sid)
    if not source_ids:
        return []

    sid_list = sorted(source_ids)
    sid_ph = ",".join("?" for _ in sid_list)
    art_filter = " AND d.artifact_identity=?" if artifact_identity else ""
    art_args = [artifact_identity] if artifact_identity else []

    cu_pairs: set[tuple[str, str]] = set()
    ref_type_tokens: set[str] = set()
    sym_sql = (
        f"SELECT d.artifact_identity, d.record_kind, d.native_key, d.parent_key, e.payload_json "
        f"FROM debug_symbol_records d "
        f"JOIN entities e ON e.identity = d.identity "
        f"WHERE (d.source_identity IN ({sid_ph}) OR d.identity=?) "
        f"AND d.record_kind IN ('compilation_unit', 'symbol', 'source_range'){art_filter} LIMIT 256"
    )
    for art_id, rkind, nkey, pkey, pjson in database.execute(sym_sql, [*sid_list, subject, *art_args]):
        if rkind == RecordKind.COMPILATION_UNIT.value:
            cu_pairs.add((art_id, nkey))
        else:
            if pkey:
                cu_pairs.add((art_id, pkey))
            if rkind == RecordKind.SYMBOL.value and pjson:
                try:
                    pdata = json.loads(pjson)
                except ValueError:
                    pdata = {}
                sig = pdata.get("signature") if isinstance(pdata, Mapping) else None
                if isinstance(sig, Mapping):
                    for raw_t in [sig.get("return_type"), *(sig.get("parameter_types") or ())]:
                        if isinstance(raw_t, str) and raw_t:
                            cleaned = strip_type_decorators(raw_t)
                            if cleaned and not cleaned.startswith("<"):
                                ref_type_tokens.add(cleaned)
                                ref_type_tokens.add(cleaned.split("::")[-1])

    clauses = [f"d.source_identity IN ({sid_ph})"]
    args: list[Any] = [*sid_list]
    if cu_pairs:
        cu_keys = sorted({ck for _, ck in cu_pairs})[:64]
        cu_ph = ",".join("?" for _ in cu_keys)
        clauses.append(f"d.parent_key IN ({cu_ph})")
        args.extend(cu_keys)
    if ref_type_tokens:
        t_names = sorted(t for t in ref_type_tokens if 1 <= len(t) <= 160)[:64]
        if t_names:
            t_ph = ",".join("?" for _ in t_names)
            clauses.append(f"e.name IN ({t_ph})")
            args.extend(t_names)

    sql = (
        f"SELECT d.identity, d.artifact_identity, d.source_identity, d.parent_key, "
        f"e.name, e.payload_json, l.path "
        f"FROM debug_symbol_records d "
        f"JOIN entities e ON e.identity = d.identity "
        f"LEFT JOIN locations l ON l.entity_id = d.identity "
        f"WHERE d.record_kind = 'type_layout'{art_filter} AND ({' OR '.join(clauses)}) "
        f"ORDER BY d.identity LIMIT ?"
    )
    out: list[str] = []
    for ident, art_id, src_id, pkey, ename, pjson, lpath in database.execute(sql, [*art_args, *args, limit]):
        ok, pdata = _is_first_party_db_row(ename or "", pjson, src_id, lpath)
        if not ok:
            continue
        if pdata.get("type_kind") in _PRIMITIVE_LAYOUT_KINDS:
            continue
        qname = str(pdata.get("qualified_name") or "")
        direct = bool(src_id and src_id in source_ids)
        in_cu = bool(pkey and (art_id, pkey) in cu_pairs)
        by_sig = bool(
            (ename and (ename in ref_type_tokens or ename.split("::")[-1] in ref_type_tokens))
            or (qname and (qname in ref_type_tokens or qname.split("::")[-1] in ref_type_tokens))
        )
        if direct or in_cu or by_sig:
            out.append(ident)
    return out


def _graph_links(core, databases, subject, deadline, limit):
    links: dict[str, dict[str, Any]] = {}
    truncated = False
    graph_databases = [(shard, database) for shard, database in databases if shard["name"] == "graph"]
    allowed = {kind.value for kind in FAMILY_KINDS.values()}
    for _shard, database in databases:
        core._check_deadline(deadline)
        rows = database.execute(
            "SELECT * FROM relations WHERE exact=1 AND ambiguity IS NULL AND "
            "(source_id=? OR target_id=?) ORDER BY relation_id LIMIT ?",
            (subject, subject, limit + 1)).fetchall()
        truncated |= len(rows) > limit
        for relation in rows:
            endpoint = relation["target_id"] if relation["source_id"] == subject else relation["source_id"]
            if LogicalIdentity.parse(endpoint).kind.value not in allowed:
                continue
            for shard, graph_db in graph_databases:
                fact = graph_db.execute("SELECT identity,payload_json FROM entities WHERE identity=?", (endpoint,)).fetchone()
                if fact:
                    scope = json.loads(fact["payload_json"]).get("scope", {})
                    links[relation["relation_id"]] = {
                        "relation_id": relation["relation_id"], "kind": relation["kind"],
                        "source_id": relation["source_id"], "target_id": relation["target_id"],
                        "exact": True, "confidence": relation["confidence"],
                        "graph_identity": endpoint, "graph_shard_sha256": shard["sha256"],
                        "graph_scope": scope.get("scope_id") if isinstance(scope, Mapping) else None,
                    }
                    break
    return [links[key] for key in sorted(links)][:limit], truncated or len(links) > limit


def query_debug_symbols(core, *, mode: str, artifact_identity: str | None = None,
                        subject: str | None = None, address: int | None = None,
                        limit: int = 20, cursor: str | None = None) -> dict[str, Any]:
    parameters = dict(mode=mode, artifact_identity=artifact_identity, subject=subject,
                      address=address, limit=limit, cursor=cursor)
    if error := request_error(parameters):
        raise RequestError(error)
    if limit > core.limits.max_results:
        raise RequestError("limit exceeds retrieval result bound")
    query_mode = QueryMode(mode)
    subject_kind: EntityKind | None = None
    subject_name: str | None = None
    if subject is not None:
        subject_kind, subject_name, _ = _parse_subject(subject, query_mode)
    request_hash = core._request_hash(QUERY_TOOL, parameters)
    offset = core._offset(cursor, request_hash)
    if offset > MAX_OFFSET:
        raise RequestError("debug-symbol cursor exceeds maximum page traversal")
    targets = {(shard.get("producer") or {}).get("compiler_target")
               for shard in core.indexes.get(INDEX_NAME, ())
               if (shard.get("producer") or {}).get("compiler_target") in {"clang", "msvc"}}

    def completed(response=None, *, failed=False, duration_ms=0):
        core.log.write("DEBUG_SYMBOL_QUERY_COMPLETED", run_id=core.run_id, job_id="retrieval",
                       trigger="mcp", orchestrator="retrieval", details={
                           "mode": query_mode.value,
                           "compiler_target": next(iter(targets)) if len(targets) == 1 else "mixed" if targets else "unknown",
                           "returned_count": len(response["results"]) if response else 0,
                           "gap_count": len(response["coverage_gaps"]) if response else 1,
                           "duration_ms": response["duration_ms"] if response else duration_ms,
                           "truncated_count": int(response["truncated"]) if response else 0,
                           "terminal_status": ("FAILED" if failed else "COMPLETED_WITH_GAPS"
                                               if response and response["coverage_gaps"] else "SUCCEEDED"),
                       })

    def operation(deadline):
        gaps: list[str] = []
        rows: dict[str, dict[str, Any]] = {}
        shards = core.indexes.get(INDEX_NAME, ())
        if not shards:
            return [], ["accepted debug_symbols index is unavailable"], False, offset
        bound = offset + limit + 1
        covered = False
        link_truncated = False
        with ExitStack() as stack:
            use_router = core._can_use_router_cache()
            opened = []
            for shard in shards:
                if use_router and artifact_identity:
                    with core._routed_read(shard, deadline, read_rows=False) as (facts, _):
                        prof = core._router.ensure_debug_artifacts(
                            shard, facts, lambda s=shard: core._database(s, deadline)
                        )
                        if prof.debug_artifacts is not None and artifact_identity not in prof.debug_artifacts:
                            continue
                opened.append((shard, stack.enter_context(closing(core._database(shard, deadline)))))
            graph = []
            if query_mode is QueryMode.GRAPH_LINKS:
                graph_candidates = core.indexes.get("graph", ())
                if not graph_candidates:
                    gaps.append("accepted graph index is unavailable; debug data does not establish graph edges")
                else:
                    allowed_graph_kinds = {kind.value for kind in FAMILY_KINDS.values()}
                    for gshard in graph_candidates:
                        if use_router:
                            with core._routed_read(gshard, deadline, read_rows=False) as (gfacts, _):
                                gprof = core._router.get_profile(
                                    gshard, gfacts, open_db=lambda s=gshard: core._database(s, deadline)
                                )
                                if gprof.entity_kinds.isdisjoint(allowed_graph_kinds) and not gprof.edge_relations:
                                    continue
                        graph.append((gshard, stack.enter_context(closing(core._database(gshard, deadline)))))
            for shard, database in opened:
                core._check_deadline(deadline)
                named_matches: list[tuple[str, str, str]] = []
                if subject_name is not None:
                    target_rks = {
                        QueryMode.SYMBOL: (RecordKind.SYMBOL.value,),
                        QueryMode.TYPE_LAYOUT: (RecordKind.TYPE_LAYOUT.value,),
                        QueryMode.INLINE_FRAMES: (RecordKind.INLINE_FRAME.value, RecordKind.SYMBOL.value),
                        QueryMode.SOURCE_RANGES: (RecordKind.SYMBOL.value,),
                    }[query_mode]
                    named_matches = _resolve_named_records(
                        database, subject_name, target_rks, artifact_identity=artifact_identity,
                    )

                if artifact_identity:
                    scoped_artifacts = [artifact_identity]
                    if not database.execute(
                        "SELECT 1 FROM debug_symbol_records WHERE artifact_identity=? UNION ALL "
                        "SELECT 1 FROM coverage WHERE area=? LIMIT 1",
                        (artifact_identity, artifact_identity)).fetchone():
                        continue
                elif subject_name is not None:
                    if named_matches:
                        scoped_artifacts = sorted({art_id for _, art_id, _ in named_matches})[:101]
                    else:
                        cov_areas = [
                            r[0] for r in database.execute("SELECT DISTINCT area FROM coverage LIMIT 101")
                            if isinstance(r[0], str) and r[0].startswith("asr:")
                        ]
                        if not cov_areas:
                            continue
                        covered = True
                        continue
                    if len(scoped_artifacts) > 100:
                        gaps.append("source-to-artifact coverage inventory bound reached")
                else:
                    scoped_artifacts = [row[0] for row in database.execute(
                        "SELECT artifact_identity FROM debug_symbol_records WHERE identity=? UNION "
                        "SELECT artifact_identity FROM debug_symbol_records WHERE source_identity=? LIMIT 101",
                        (subject, subject))]
                    if not scoped_artifacts and query_mode is QueryMode.TYPE_LAYOUT and subject_kind is EntityKind.SOURCE_SPAN:
                        tl_probe = _resolve_type_layout_identities_for_source(
                            database, subject, subject_kind, artifact_identity=None, limit=16,
                        )
                        if tl_probe:
                            ph = ",".join("?" for _ in tl_probe)
                            scoped_artifacts = [
                                row[0] for row in database.execute(
                                    f"SELECT DISTINCT artifact_identity FROM debug_symbol_records WHERE identity IN ({ph}) LIMIT 101",
                                    tl_probe,
                                )
                            ]
                    if not scoped_artifacts:
                        continue
                    if len(scoped_artifacts) > 100:
                        gaps.append("source-to-artifact coverage inventory bound reached")
                covered = True
                target = (shard.get("producer") or {}).get("compiler_target")
                if target in {"clang", "msvc"}:
                    targets.add(target)
                if shard.get("gaps"):
                    gaps.append(f"debug_symbols shard reports {len(shard['gaps'])} unscoped gaps; "
                                "only exact artifact coverage is published")
                coverage = [dict(row) for row in database.execute(
                    "SELECT area,status,gap FROM coverage WHERE area IN (" +
                    ",".join("?" for _ in scoped_artifacts) +
                    ") ORDER BY area,status,gap LIMIT 201", scoped_artifacts)]
                if not coverage:
                    gaps.append("exact artifact debug-symbol coverage inventory is unavailable")
                gaps.extend(f"debug_symbols: {row['area']}: {row['status']}" +
                            (f": {row['gap']}" if row["gap"] else "")
                            for row in coverage if row["status"] != "complete" or row["gap"])
                if len(coverage) > 200:
                    gaps.append("debug-symbol coverage row bound reached")
                if query_mode is QueryMode.COVERAGE:
                    rows[str(shard.get("shard_id", "default"))] = {
                        "identity": artifact_identity, "kind": LogicalIdentity.parse(artifact_identity).kind.value,
                        "index": INDEX_NAME, "shard_id": str(shard.get("shard_id", "default")),
                        "artifact_reference": {"index": INDEX_NAME, "identity": artifact_identity,
                                               "shard_sha256": shard["sha256"]},
                        "payload": {"artifact_identity": artifact_identity, "coverage": coverage[:200]},
                    }
                    continue
                clauses, args = [], []
                source_range_relation = "address_overlap"
                resolved_fn_subjects: list[str] = []
                if artifact_identity:
                    clauses.append("d.artifact_identity=?")
                    args.append(artifact_identity)
                if query_mode in _MODE_KIND:
                    clauses.append("d.record_kind=?")
                    args.append(_MODE_KIND[query_mode].value)

                if subject_name is not None:
                    if not named_matches:
                        continue
                    matched_ids = [ident for ident, _, _ in named_matches]
                    if query_mode in {QueryMode.SYMBOL, QueryMode.TYPE_LAYOUT}:
                        ph = ",".join("?" for _ in matched_ids)
                        clauses.append(f"d.identity IN ({ph})")
                        args.extend(matched_ids)
                    elif query_mode is QueryMode.INLINE_FRAMES:
                        ph = ",".join("?" for _ in matched_ids)
                        clauses.append(
                            f"(d.identity IN ({ph}) OR d.identity IN ("
                            f"SELECT child.identity FROM debug_symbol_records parent "
                            f"JOIN debug_symbol_records child ON child.artifact_identity=parent.artifact_identity "
                            f"AND child.parent_key=parent.native_key WHERE parent.identity IN ({ph})))"
                        )
                        args.extend([*matched_ids, *matched_ids])
                    elif query_mode is QueryMode.SOURCE_RANGES:
                        resolved_fn_subjects = matched_ids
                        ph = ",".join("?" for _ in matched_ids)
                        if _has_table(database, "debug_symbol_intervals"):
                            clauses.append(
                                f"d.identity IN (SELECT line.identity FROM debug_symbol_intervals function "
                                f"JOIN debug_symbol_intervals line ON line.artifact_identity=function.artifact_identity "
                                f"AND line.start < function.end AND function.start < line.end "
                                f"WHERE function.identity IN ({ph}))"
                            )
                            args.extend(matched_ids)
                            clauses.append(
                                f"EXISTS (SELECT 1 FROM debug_symbol_records function WHERE function.identity IN ({ph}) "
                                f"AND (d.parent_key=function.parent_key OR d.parent_key=function.native_key "
                                f"OR d.parent_key IS NULL OR function.parent_key IS NULL))"
                            )
                            args.extend(matched_ids)
                        else:
                            source_range_relation = "native_parent"
                            clauses.append(
                                f"EXISTS (SELECT 1 FROM debug_symbol_records function WHERE function.identity IN ({ph}) "
                                f"AND d.parent_key=function.native_key AND d.artifact_identity=function.artifact_identity)"
                            )
                            args.extend(matched_ids)
                            gaps.append("source-range interval lookup unavailable; reindex required")
                elif subject:
                    assert subject_kind is not None
                    if query_mode is QueryMode.TYPE_LAYOUT and subject_kind in {
                        EntityKind.SOURCE_FILE, EntityKind.SOURCE_SPAN,
                    }:
                        tl_ids = _resolve_type_layout_identities_for_source(
                            database, subject, subject_kind, artifact_identity=artifact_identity, limit=max(200, bound),
                        )
                        if not tl_ids:
                            continue
                        ph = ",".join("?" for _ in tl_ids)
                        clauses.append(f"d.identity IN ({ph})")
                        args.extend(tl_ids)
                    elif query_mode is QueryMode.SOURCE_RANGES and subject_kind in {
                        EntityKind.SOURCE_FILE, EntityKind.SOURCE_SPAN,
                    }:
                        clauses.append("d.identity IN (SELECT identity FROM debug_symbol_records "
                                       "WHERE source_identity=? UNION SELECT identity FROM debug_symbol_records "
                                       "WHERE identity=?)")
                        args.extend([subject, subject])
                    elif query_mode is QueryMode.SOURCE_RANGES and subject_kind is EntityKind.SYMBOL:
                        resolved_fn_subjects = [subject]
                        if _has_table(database, "debug_symbol_intervals"):
                            clauses.append(
                                "d.identity IN (SELECT line.identity FROM debug_symbol_intervals function "
                                "JOIN debug_symbol_intervals line ON line.artifact_identity=function.artifact_identity "
                                "AND line.start < function.end AND function.start < line.end "
                                "WHERE function.identity=?)")
                            args.append(subject)
                            clauses.append(
                                "EXISTS (SELECT 1 FROM debug_symbol_records function WHERE function.identity=? "
                                "AND (d.parent_key=function.parent_key OR d.parent_key=function.native_key "
                                "OR d.parent_key IS NULL OR function.parent_key IS NULL))")
                            args.append(subject)
                        else:
                            source_range_relation = "native_parent"
                            clauses.append(
                                "EXISTS (SELECT 1 FROM debug_symbol_records function WHERE function.identity=? "
                                "AND d.parent_key=function.native_key AND d.artifact_identity=function.artifact_identity)")
                            args.append(subject)
                            gaps.append("source-range interval lookup unavailable; reindex required")
                    elif query_mode in {QueryMode.INLINE_FRAMES, QueryMode.SOURCE_RANGES}:
                        clauses.append("d.identity IN (SELECT identity FROM debug_symbol_records WHERE identity=? "
                                       "UNION SELECT child.identity FROM debug_symbol_records parent "
                                       "JOIN debug_symbol_records child ON child.artifact_identity=parent.artifact_identity "
                                       "AND child.parent_key=parent.native_key WHERE parent.identity=?)")
                        args.extend([subject, subject])
                    else:
                        clauses.append("d.identity=?")
                        args.append(subject)
                if query_mode is QueryMode.ADDRESS:
                    prefixes = address_prefixes(address)
                    clauses.append("d.identity IN (SELECT identity FROM debug_symbol_addresses "
                                   "WHERE artifact_identity=? AND prefix IN (" +
                                   ",".join("?" for _ in prefixes) + "))")
                    args.extend([artifact_identity, *prefixes])
                query = (
                    "SELECT e.*,l.*,p.identity AS parent_identity FROM debug_symbol_records d "
                    "JOIN entities e ON e.identity=d.identity "
                    "LEFT JOIN locations l ON l.entity_id=e.identity "
                    "LEFT JOIN debug_symbol_records p ON p.artifact_identity=d.artifact_identity "
                    "AND p.native_key=d.parent_key WHERE " + (" AND ".join(clauses) or "1") +
                    " ORDER BY d.identity LIMIT ?")
                for row in database.execute(query, [*args, bound]):
                    core._check_deadline(deadline)
                    item = core._entity(row, INDEX_NAME)
                    item["shard_id"] = str(shard.get("shard_id", "default"))
                    item["artifact_reference"] = {"index": INDEX_NAME, "identity": row["identity"],
                                                  "shard_sha256": shard["sha256"]}
                    item["payload"].pop("parent_identity", None)
                    item["payload"].pop("source_range_relation", None)
                    item["payload"].pop("referenced_source_identity", None)
                    if row["parent_identity"]:
                        item["payload"]["parent_identity"] = row["parent_identity"]
                    if query_mode is QueryMode.SOURCE_RANGES and resolved_fn_subjects:
                        item["payload"]["source_range_relation"] = {
                            "kind": source_range_relation,
                            "subject_identity": resolved_fn_subjects[0],
                            "ownership": "not_established",
                        }
                    if (query_mode is QueryMode.TYPE_LAYOUT and subject
                            and subject_kind in {EntityKind.SOURCE_FILE, EntityKind.SOURCE_SPAN}
                            and item["payload"].get("source_identity") != subject):
                        item["payload"]["referenced_source_identity"] = subject
                    target = item["payload"].get("compiler_target")
                    if target in {"clang", "msvc"}:
                        targets.add(target)
                    if query_mode is QueryMode.GRAPH_LINKS:
                        item["graph_links"], clipped = _graph_links(
                            core, opened + graph, row["identity"], deadline, limit)
                        link_truncated |= clipped
                        if not item["graph_links"]:
                            continue
                    rows.setdefault(item["identity"], item)
        ordered = [rows[key] for key in sorted(rows)]
        if not covered:
            gaps.append("accepted debug-symbol coverage is unavailable for the requested artifact or subject")
        elif not ordered:
            gaps.append("no matching debug-symbol records within accepted coverage; not evidence of absence")
        more = len(ordered) > offset + limit
        traversal_limited = more and offset + limit > MAX_OFFSET
        if traversal_limited:
            more = False
            gaps.append("debug-symbol page traversal bound reached; additional rows were withheld")
        if more:
            gaps.append("debug-symbol row limit reached; continue with the query-bound cursor")
        if link_truncated:
            gaps.append("exact graph relationship bound reached; additional relationships were not inspected")
        return ordered[offset:offset + limit], gaps, more, offset, more or link_truncated or traversal_limited

    started = time.monotonic()
    try:
        response = core._execute(QUERY_TOOL, parameters, operation)
    except BaseException:
        completed(failed=True, duration_ms=max(0, int((time.monotonic() - started) * 1000)))
        raise
    if response["truncated"] and not response["results"] and response["pagination"]["next_cursor"]:
        response["pagination"]["next_cursor"] = None
        response["coverage_gaps"] = [
            "single debug-symbol record exceeds response byte budget; no continuation can make progress"
            if gap.startswith("response byte budget") else gap for gap in response["coverage_gaps"]]
    completed(response)
    return response
