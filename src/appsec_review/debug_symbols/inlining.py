"""Bounded Turn-0 pre-inlining of first-party DWARF/PDB TYPE_LAYOUT and INLINE_FRAME facts."""
from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping, Sequence
from contextlib import ExitStack, closing, contextmanager
import json
import re
import sqlite3
import time
from typing import Any

from appsec_review.config.timeouts import TimeoutSettings
from appsec_review.debug_symbols.contract import INDEX_NAME, RecordKind
from appsec_review.debug_symbols.filtering import (
    is_stdlib_or_compiler_symbol,
    is_system_or_builtin_path,
    is_third_party_path,
    strip_type_decorators,
)
from appsec_review.retrieval.model import LogicalIdentity
from appsec_review.retrieval.workers import LookupUnanswered, WorkerRetrievalCore

MAX_COMPILED_DEBUG_RECORDS = 16
MAX_COMPILED_DEBUG_BYTES = 2_048
# Used when the core carries no ``debug_lookup_seconds`` of its own.
COMPILED_DEBUG_LOOKUP_SECONDS = float(TimeoutSettings().quick_tool_seconds)
_MAX_MEMBERS_PER_LAYOUT = 12
_AGGREGATE_TYPE_KINDS = frozenset({
    "structure_type",
    "class_type",
    "union_type",
    "array_type",
    "typedef",
    "LF_STRUCTURE",
    "LF_CLASS",
    "LF_UNION",
    "LF_ARRAY",
})
_PRIMITIVE_TYPE_KINDS = frozenset({"base_type", "pointer_type", "enumeration_type", "LF_ENUM"})


def _unwrap_core(core: Any) -> Any:
    seen: set[int] = set()
    cur = core
    while cur is not None and id(cur) not in seen:
        seen.add(id(cur))
        nxt = getattr(cur, "_core", None)
        if nxt is None:
            nxt = getattr(cur, "_raw", None)
        if nxt is None:
            break
        cur = nxt
    return cur


def _candidate_path_variants(paths: Iterable[str]) -> tuple[str, ...]:
    out: list[str] = []
    seen: set[str] = set()
    for raw in paths:
        if not isinstance(raw, str):
            continue
        cleaned = raw.strip().replace("\\", "/").lstrip("/")
        if not cleaned or is_system_or_builtin_path(cleaned) or is_third_party_path(cleaned):
            continue
        variants = (
            (cleaned, cleaned.removeprefix("source/"))
            if cleaned.startswith("source/")
            else (cleaned, f"source/{cleaned}")
        )
        for v in variants:
            if v and v not in seen:
                seen.add(v)
                out.append(v)
    return tuple(out)


def _format_member_desc(member: Mapping[str, Any], next_offset: int | None) -> tuple[dict[str, Any], str]:
    mname = str(member.get("name") or "<anon>").strip()[:64]
    offset = member.get("offset")
    mtype = str(member.get("type") or "unknown").strip()[:80]
    mbytes = member.get("byte_size")
    bounds = member.get("array_bounds")
    if isinstance(bounds, (list, tuple)) and bounds and all(isinstance(b, int) and b > 0 for b in bounds):
        dims = "".join(f"[{b}]" for b in bounds[:4])
        if mtype.endswith("[]"):
            mtype = mtype[:-2] + dims
        elif "[" not in mtype:
            mtype = mtype + dims
    inferred_bytes = mbytes if isinstance(mbytes, int) and mbytes > 0 else None
    if inferred_bytes is None and isinstance(offset, int) and isinstance(next_offset, int) and next_offset > offset:
        inferred_bytes = next_offset - offset
    compact: dict[str, Any] = {"name": mname, "offset": offset, "type": mtype}
    if inferred_bytes is not None:
        compact["byte_size"] = inferred_bytes
    if isinstance(bounds, (list, tuple)) and bounds:
        compact["array_bounds"] = [int(b) for b in bounds[:4] if isinstance(b, int) and b > 0]
    off_str = f"+{offset}" if isinstance(offset, int) else "+?"
    size_str = f"{inferred_bytes}B " if inferred_bytes is not None else ""
    return compact, f"{mname} @ {off_str} ({size_str}{mtype})"


def format_type_layout_record(
    identity: str,
    name: str,
    payload: Mapping[str, Any],
    *,
    source_path: str | None = None,
    line: int | None = None,
) -> dict[str, Any] | None:
    """Format one normalized ``TYPE_LAYOUT`` row into a compact model-facing dict."""
    type_kind = str(payload.get("type_kind") or "structure_type")
    if type_kind in _PRIMITIVE_TYPE_KINDS:
        return None
    qname = str(payload.get("qualified_name") or "").strip()
    display_name = (qname or name or "").strip()
    if not display_name or display_name.startswith(("source-name-sha256:", "<")):
        return None
    byte_size = payload.get("byte_size")
    if byte_size is None:
        byte_size = payload.get("size_bytes")
    if not isinstance(byte_size, int) or isinstance(byte_size, bool) or byte_size <= 0:
        return None

    raw_members = payload.get("members") if isinstance(payload.get("members"), (list, tuple)) else ()
    valid_members = [m for m in raw_members if isinstance(m, Mapping)]
    # Skip typedefs without members unless they alias a fixed-size array.
    if type_kind == "typedef" and not valid_members and not payload.get("dimensions"):
        return None

    compact_members: list[dict[str, Any]] = []
    member_descs: list[str] = []
    for idx, member in enumerate(valid_members[:_MAX_MEMBERS_PER_LAYOUT]):
        next_off: int | None = None
        if idx + 1 < len(valid_members):
            cand_off = valid_members[idx + 1].get("offset")
            if isinstance(cand_off, int):
                next_off = cand_off
        elif isinstance(byte_size, int):
            next_off = byte_size
        cm, desc = _format_member_desc(member, next_off)
        compact_members.append(cm)
        member_descs.append(desc)

    dimensions = payload.get("dimensions") if isinstance(payload.get("dimensions"), (list, tuple)) else ()
    elem_type = payload.get("element_type")
    if not member_descs and dimensions and isinstance(elem_type, str):
        counts = [d.get("count") for d in dimensions if isinstance(d, Mapping) and isinstance(d.get("count"), int)]
        if counts:
            dims_txt = "".join(f"[{c}]" for c in counts[:4])
            member_descs.append(f"elements: {elem_type}{dims_txt}")

    omitted_members = max(0, len(valid_members) - len(compact_members))
    suffix = f", ... (+{omitted_members} more)" if omitted_members else ""
    members_joined = ", ".join(member_descs)
    summary = (
        f"{display_name} ({byte_size}B): {members_joined}{suffix}"
        if members_joined
        else f"{display_name} ({byte_size}B)"
    )[:360]

    rec: dict[str, Any] = {
        "ref": identity,
        "kind": "type_layout",
        "name": display_name[:160],
        "type_kind": type_kind,
        "byte_size": byte_size,
        "members": compact_members,
        "summary": summary,
    }
    if omitted_members:
        rec["members_omitted"] = omitted_members
    if isinstance(source_path, str) and source_path:
        rec["source_path"] = source_path[:240]
    if isinstance(line, int) and not isinstance(line, bool) and line > 0:
        rec["line"] = line
    return rec


def format_inline_frame_record(
    identity: str,
    name: str,
    payload: Mapping[str, Any],
    *,
    parent_name: str | None = None,
    source_path: str | None = None,
    line: int | None = None,
) -> dict[str, Any] | None:
    """Format one normalized ``INLINE_FRAME`` row into a compact model-facing dict."""
    qname = str(payload.get("qualified_name") or "").strip()
    display_name = (qname or name or "").strip()
    if not display_name or display_name.startswith(("source-name-sha256:", "<")):
        return None
    enclosing = (parent_name or "").strip()
    loc_part = (
        f" @ {source_path}:{line}"
        if source_path and isinstance(line, int) and line > 0
        else (f" @ {source_path}" if source_path else "")
    )
    into_part = f" in {enclosing}" if enclosing else ""
    summary = f"inline {display_name}{into_part}{loc_part}"[:240]
    rec: dict[str, Any] = {
        "ref": identity,
        "kind": "inline_frame",
        "name": display_name[:160],
        "summary": summary,
    }
    if enclosing:
        rec["inlined_into"] = enclosing[:160]
    if isinstance(source_path, str) and source_path:
        rec["source_path"] = source_path[:240]
    if isinstance(line, int) and not isinstance(line, bool) and line > 0:
        rec["line"] = line
    return rec


def _has_fixed_buffer_member(rec: Mapping[str, Any]) -> bool:
    for m in rec.get("members", ()) or ():
        if not isinstance(m, Mapping):
            continue
        if m.get("array_bounds") or "[" in str(m.get("type") or ""):
            return True
    return False


def _extract_signature_type_tokens(sig: Any) -> set[str]:
    if not isinstance(sig, Mapping):
        return set()
    tokens: set[str] = set()
    raw_types = [sig.get("return_type"), *(sig.get("parameter_types") or ())]
    for item in raw_types:
        if not isinstance(item, str) or not item:
            continue
        cleaned = strip_type_decorators(item)
        if cleaned and not cleaned.startswith("<"):
            tokens.add(cleaned)
            tokens.add(cleaned.split("::")[-1])
    return tokens


def _utf8_json_bytes(value: Any) -> int:
    return len(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))


class _LookupBudgetExceeded(Exception):
    pass


def _lookup_seconds(raw_core: Any) -> float:
    configured = getattr(getattr(raw_core, "limits", None), "debug_lookup_seconds", None)
    return COMPILED_DEBUG_LOOKUP_SECONDS if configured is None else float(configured)


@contextmanager
def _lookup_budget(gaps: list[str], seconds: float) -> Iterator[None]:
    """Leave the shard loop when its time budget runs out, naming the gap; other errors pass through."""
    try:
        yield
    except (_LookupBudgetExceeded, sqlite3.OperationalError) as exc:
        if isinstance(exc, sqlite3.OperationalError) and str(exc) != "interrupted":
            raise
        gaps.append(f"debug symbol layout lookup stopped at its {seconds:g} s time budget; "
                    "layouts and inline frames of the remaining shards are missing")


def _shard_name(shard: Any) -> str:
    return str(shard.get("shard_id") or "unknown")[:120] if isinstance(shard, Mapping) else "unknown"


def _in(values: Sequence[str]) -> str:
    return "(" + ",".join("?" for _ in values) + ")"


def _shard_artifacts(db: sqlite3.Connection) -> list[str]:
    """The shard's artifacts, one index step each, so parent keys can be looked up instead of scanned for."""
    return [row[0] for row in db.execute(
        "WITH RECURSIVE a(x) AS (SELECT min(artifact_identity) FROM debug_symbol_records UNION ALL "
        "SELECT (SELECT min(artifact_identity) FROM debug_symbol_records WHERE artifact_identity > a.x) "
        "FROM a WHERE a.x IS NOT NULL) SELECT x FROM a WHERE x IS NOT NULL"
    )]


def _matching_records(
    kinds: Sequence[str],
    *,
    sources: Sequence[str] = (),
    paths: Sequence[str] = (),
    names: Sequence[str] = (),
    parents: Sequence[str] = (),
    artifacts: Sequence[str] = (),
) -> tuple[str, list[str]]:
    """The condition "kind matches and (source OR path OR name OR parent matches)" as a union of index lookups.

    Written as one ``OR``, SQLite reads every record of the kind; a linked program has tens of thousands.
    The ``+`` keeps it from doing the same for the parents.
    """
    selects: list[str] = []
    args: list[str] = [*kinds]
    if sources:
        selects.append(f"SELECT identity FROM debug_symbol_records WHERE source_identity IN {_in(sources)} "
                       f"AND record_kind IN {_in(kinds)}")
        args.extend((*sources, *kinds))
    if paths:
        selects.append(f"SELECT entity_id FROM locations WHERE path IN {_in(paths)}")
        args.extend(paths)
    if names:
        selects.append(f"SELECT identity FROM entities WHERE name IN {_in(names)}")
        args.extend(names)
    if parents and artifacts:
        selects.append(f"SELECT identity FROM debug_symbol_records WHERE artifact_identity IN {_in(artifacts)} "
                       f"AND parent_key IN {_in(parents)} AND +record_kind IN {_in(kinds)}")
        args.extend((*artifacts, *parents, *kinds))
    if not selects:
        return "", []
    return f"d.record_kind IN {_in(kinds)} AND d.identity IN ({' UNION '.join(selects)})", args


def _layouts_and_gaps(core: Any, **query: Any) -> tuple[list[dict[str, Any]], tuple[str, ...], list[str]]:
    gaps: list[str] = []
    return *build_compiled_debug_layouts(core, **query, gaps_out=gaps), gaps


def build_compiled_debug_layouts(
    core: Any,
    *,
    source_paths: Sequence[str] = (),
    source_ids: Sequence[str] = (),
    function_names: Sequence[str] = (),
    type_candidates: Sequence[str] = (),
    max_records: int = MAX_COMPILED_DEBUG_RECORDS,
    max_bytes: int = MAX_COMPILED_DEBUG_BYTES,
    gaps_out: list[str] | None = None,
    seconds: float | None = None,
) -> tuple[list[dict[str, Any]], tuple[str, ...]]:
    """Query accepted ``debug_symbols`` shards for compact first-party ``TYPE_LAYOUT`` and ``INLINE_FRAME`` facts.

    Enforces ``<= max_records`` (default 16) and ``<= max_bytes`` (default 2,048 UTF-8 JSON bytes) and takes
    at most ``seconds`` (default: the core's ``debug_lookup_seconds``).
    A shard that cannot be opened, or a time budget that runs out, is named in ``gaps_out``; the facts found
    in the other shards are still returned.
    """
    if core is None or max_records <= 0 or max_bytes <= 2:
        return [], ()
    raw_core = _unwrap_core(core)
    indexes = getattr(raw_core, "indexes", None)
    if not isinstance(indexes, Mapping):
        return [], ()
    shards = indexes.get(INDEX_NAME, ())
    if not shards or not hasattr(raw_core, "_database"):
        return [], ()
    gaps = gaps_out if gaps_out is not None else []
    seconds = _lookup_seconds(raw_core) if seconds is None else seconds
    if isinstance(raw_core, WorkerRetrievalCore):
        try:
            records, identities, found_gaps = raw_core.run_read(
                f"{__name__}:_layouts_and_gaps", source_paths=tuple(source_paths), source_ids=tuple(source_ids),
                function_names=tuple(function_names), type_candidates=tuple(type_candidates),
                max_records=max_records, max_bytes=max_bytes, seconds=seconds, limit_s=seconds)
        except LookupUnanswered as gap:
            records, identities, found_gaps = [], (), [f"debug symbol layout {gap}"]
        gaps.extend(found_gaps)
        return records, identities

    path_variants = _candidate_path_variants(source_paths)
    valid_source_ids = tuple(
        dict.fromkeys(
            sid for sid in source_ids
            if isinstance(sid, str) and sid.startswith(("asr:source_file:", "asr:source_span:"))
        )
    )
    fn_set = {
        fn.strip()
        for fn in function_names
        if isinstance(fn, str) and fn.strip() and not is_stdlib_or_compiler_symbol(fn.strip())
    }
    fn_unqual_set = {fn.split("::")[-1] for fn in fn_set}
    type_cand_set = {
        strip_type_decorators(tc)
        for tc in type_candidates
        if isinstance(tc, str) and strip_type_decorators(tc)
    }
    type_cand_unqual = {tc.split("::")[-1] for tc in type_cand_set}

    if not path_variants and not valid_source_ids and not fn_set and not type_cand_set:
        return [], ()

    deadline = time.monotonic() + seconds
    layout_candidates: list[tuple[tuple[int, int, str, str], str, dict[str, Any]]] = []
    inline_candidates: list[tuple[tuple[int, str, int, str], str, dict[str, Any]]] = []
    seen_layouts: set[tuple[str, int]] = set()
    seen_inlines: set[tuple[str, str, str, int]] = set()

    with _lookup_budget(gaps, seconds), ExitStack() as stack:
        for shard in shards:
            if time.monotonic() > deadline:
                raise _LookupBudgetExceeded
            try:
                db = stack.enter_context(closing(raw_core._database(shard, deadline)))
            except Exception as exc:
                if time.monotonic() > deadline:
                    raise _LookupBudgetExceeded from exc
                gaps.append(f"debug symbol shard {_shard_name(shard)} could not be opened ({type(exc).__name__})")
                continue
            artifacts = _shard_artifacts(db)

            matched_source_ids: set[str] = set(valid_source_ids)
            if path_variants:
                placeholders = ",".join("?" for _ in path_variants)
                for (sid,) in db.execute(
                    f"SELECT DISTINCT d.source_identity FROM debug_symbol_records d "
                    f"JOIN locations l ON l.entity_id = d.identity "
                    f"WHERE l.path IN ({placeholders}) AND d.source_identity IS NOT NULL LIMIT 256",
                    path_variants,
                ):
                    if isinstance(sid, str) and sid:
                        matched_source_ids.add(sid)

            # Identify compilation units and symbols in scope for these files / functions.
            scoped_cu_pairs: set[tuple[str, str]] = set()
            scoped_fn_By_native: dict[tuple[str, str], str] = {}
            referenced_type_names: set[str] = set(type_cand_set) | set(type_cand_unqual)

            sym_where, sym_args = _matching_records(
                ("compilation_unit", "symbol"),
                sources=sorted(matched_source_ids), paths=path_variants, names=sorted(fn_unqual_set),
            )
            if sym_where:
                sym_sql = (
                    "SELECT d.artifact_identity, d.record_kind, d.native_key, d.parent_key, "
                    "e.name, e.payload_json, l.path "
                    "FROM debug_symbol_records d "
                    "JOIN entities e ON e.identity = d.identity "
                    "LEFT JOIN locations l ON l.entity_id = d.identity "
                    f"WHERE {sym_where} ORDER BY d.identity LIMIT 256"
                )
                for art_id, rkind, nkey, pkey, ename, pjson, lpath in db.execute(sym_sql, sym_args):
                    if lpath and (is_system_or_builtin_path(lpath) or is_third_party_path(lpath)):
                        continue
                    if rkind == RecordKind.COMPILATION_UNIT.value:
                        scoped_cu_pairs.add((art_id, nkey))
                    elif rkind == RecordKind.SYMBOL.value:
                        scoped_fn_By_native[(art_id, nkey)] = ename or ""
                        if pkey:
                            scoped_cu_pairs.add((art_id, pkey))
                        try:
                            pdata = json.loads(pjson) if pjson else {}
                        except ValueError:
                            pdata = {}
                        if isinstance(pdata, Mapping):
                            referenced_type_names.update(_extract_signature_type_tokens(pdata.get("signature")))

            # Query candidate TYPE_LAYOUT rows in scoped files, CUs, or referenced type names.
            tl_where, tl_args = _matching_records(
                ("type_layout",),
                sources=sorted(matched_source_ids), paths=path_variants,
                names=sorted(n for n in referenced_type_names if 1 <= len(n) <= 160)[:64],
                parents=sorted({ck for _, ck in scoped_cu_pairs})[:64], artifacts=artifacts,
            )
            if tl_where:
                tl_sql = (
                    "SELECT d.identity, d.artifact_identity, d.source_identity, d.parent_key, "
                    "e.name, e.payload_json, l.path, l.start_line "
                    "FROM debug_symbol_records d "
                    "JOIN entities e ON e.identity = d.identity "
                    "LEFT JOIN locations l ON l.entity_id = d.identity "
                    f"WHERE {tl_where} ORDER BY d.identity LIMIT 256"
                )
                for eid, art_id, src_id, pkey, ename, pjson, lpath, sline in db.execute(tl_sql, tl_args):
                    try:
                        LogicalIdentity.parse(eid)
                        pdata = json.loads(pjson) if pjson else {}
                    except ValueError:
                        continue
                    if not isinstance(pdata, Mapping):
                        continue
                    eff_path = lpath or pdata.get("source_path")
                    if isinstance(eff_path, str) and (
                        is_system_or_builtin_path(eff_path) or is_third_party_path(eff_path)
                    ):
                        continue
                    if not eff_path and is_stdlib_or_compiler_symbol(
                        ename or "",
                        qualified_name=str(pdata.get("qualified_name") or ""),
                    ):
                        continue
                    if pdata.get("type_kind") not in _AGGREGATE_TYPE_KINDS:
                        continue
                    # Require CU membership, direct file match, or explicit type-name match.
                    direct_file = bool(
                        (src_id and src_id in matched_source_ids)
                        or (isinstance(eff_path, str) and eff_path in path_variants)
                    )
                    qname = str(pdata.get("qualified_name") or "")
                    named_match = bool(
                        (ename and (ename in referenced_type_names or ename.split("::")[-1] in referenced_type_names))
                        or (qname and (qname in referenced_type_names or qname.split("::")[-1] in referenced_type_names))
                    )
                    in_cu = bool(pkey and (art_id, pkey) in scoped_cu_pairs)
                    if not (direct_file or named_match or in_cu):
                        continue
                    formatted = format_type_layout_record(
                        eid,
                        ename or "",
                        pdata,
                        source_path=eff_path if isinstance(eff_path, str) else None,
                        line=sline if isinstance(sline, int) else pdata.get("line"),
                    )
                    if formatted is None:
                        continue
                    dedup = (formatted["name"], int(formatted["byte_size"]))
                    if dedup in seen_layouts:
                        continue
                    seen_layouts.add(dedup)
                    tier = 0 if (direct_file or named_match) else 1
                    buf_prio = 0 if _has_fixed_buffer_member(formatted) else 1
                    sort_key = (tier, buf_prio, formatted["name"], eid)
                    layout_candidates.append((sort_key, eid, formatted))

            # Query candidate INLINE_FRAME rows in scoped files or functions.
            if_where, if_args = _matching_records(
                ("inline_frame",),
                sources=sorted(matched_source_ids), paths=path_variants,
                parents=sorted({nk for _, nk in scoped_fn_By_native})[:64], artifacts=artifacts,
            )
            if if_where:
                if_sql = (
                    "SELECT d.identity, d.artifact_identity, d.parent_key, "
                    "e.name, e.payload_json, l.path, l.start_line, p_ent.name "
                    "FROM debug_symbol_records d "
                    "JOIN entities e ON e.identity = d.identity "
                    "LEFT JOIN locations l ON l.entity_id = d.identity "
                    "LEFT JOIN debug_symbol_records p_rec "
                    "  ON p_rec.artifact_identity = d.artifact_identity AND p_rec.native_key = d.parent_key "
                    "LEFT JOIN entities p_ent ON p_ent.identity = p_rec.identity "
                    f"WHERE {if_where} ORDER BY d.identity LIMIT 128"
                )
                for eid, art_id, pkey, ename, pjson, lpath, sline, parent_ename in db.execute(if_sql, if_args):
                    try:
                        LogicalIdentity.parse(eid)
                        pdata = json.loads(pjson) if pjson else {}
                    except ValueError:
                        continue
                    if not isinstance(pdata, Mapping):
                        continue
                    if pdata.get("inlinee_is_system") is True or pdata.get("inlinee_is_third_party") is True:
                        continue
                    eff_path = lpath or pdata.get("source_path")
                    if isinstance(eff_path, str) and (
                        is_system_or_builtin_path(eff_path) or is_third_party_path(eff_path)
                    ):
                        continue
                    if is_stdlib_or_compiler_symbol(
                        ename or "",
                        qualified_name=str(pdata.get("qualified_name") or ""),
                    ):
                        continue
                    parent_fn = parent_ename or scoped_fn_By_native.get((art_id, pkey or ""), "")
                    eff_line = sline if isinstance(sline, int) else pdata.get("line")
                    formatted = format_inline_frame_record(
                        eid,
                        ename or "",
                        pdata,
                        parent_name=parent_fn if isinstance(parent_fn, str) else None,
                        source_path=eff_path if isinstance(eff_path, str) else None,
                        line=eff_line if isinstance(eff_line, int) else None,
                    )
                    if formatted is None:
                        continue
                    dedup_if = (
                        formatted["name"],
                        str(formatted.get("inlined_into") or ""),
                        str(formatted.get("source_path") or ""),
                        int(formatted.get("line") or 0),
                    )
                    if dedup_if in seen_inlines:
                        continue
                    seen_inlines.add(dedup_if)
                    direct = 0 if (isinstance(eff_path, str) and eff_path in path_variants) else 1
                    sort_if = (
                        direct,
                        str(formatted.get("source_path") or ""),
                        int(formatted.get("line") or 0),
                        formatted["name"],
                    )
                    inline_candidates.append((sort_if, eid, formatted))

    layout_candidates.sort(key=lambda item: item[0])
    inline_candidates.sort(key=lambda item: item[0])

    # Reserve up to 4 slots for inline frames when both layouts and inline frames exist.
    inline_quota = min(len(inline_candidates), max(0, min(4, max_records // 4 or 1))) if layout_candidates else min(len(inline_candidates), max_records)
    layout_quota = max_records - inline_quota
    ordered_pool: list[tuple[str, dict[str, Any]]] = [
        *((eid, rec) for _, eid, rec in layout_candidates[:layout_quota]),
        *((eid, rec) for _, eid, rec in inline_candidates[:inline_quota]),
        *((eid, rec) for _, eid, rec in layout_candidates[layout_quota:]),
        *((eid, rec) for _, eid, rec in inline_candidates[inline_quota:]),
    ]

    selected: list[dict[str, Any]] = []
    selected_eids: list[str] = []
    seen_refs: set[str] = set()
    for eid, rec in ordered_pool:
        if len(selected) >= max_records:
            break
        if eid in seen_refs:
            continue
        trial = [*selected, rec]
        if _utf8_json_bytes(trial) <= max_bytes:
            selected.append(rec)
            selected_eids.append(eid)
            seen_refs.add(eid)
        elif rec.get("members"):
            slim_rec = {k: v for k, v in rec.items() if k not in {"members", "members_omitted"}}
            if _utf8_json_bytes([*selected, slim_rec]) <= max_bytes:
                selected.append(slim_rec)
                selected_eids.append(eid)
                seen_refs.add(eid)

    return selected, tuple(selected_eids)
