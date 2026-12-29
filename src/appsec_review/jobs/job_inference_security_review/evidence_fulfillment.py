"""Deterministic Round 2 evidence-request fulfillment, skill bundle attachment, and thinking budgets (T-173)."""
from __future__ import annotations

from dataclasses import dataclass
import inspect
import json
from pathlib import Path
import re
from typing import Any, Callable, Mapping, Sequence

from appsec_review.guidance.compose import bundle_sha256, section_sha256, verify_bundle
from appsec_review.guidance.fragments import GuidanceError
from appsec_review.guidance.skills import REVIEW_QUERY_SKILL as EVIDENCE_QUERYING_SKILL_ID, load_runtime_skill
from appsec_review.line_numbers import line_number
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.retrieval.core import RetrievalGap, RetrievalIntegrityError, retrieval_caller
from appsec_review.review.fact_summary import summarize_fact
from appsec_review.review.identity import sha256_hex
from appsec_review.review.models import IntegrityError, Role

DEFAULT_MAX_EVIDENCE_REQUESTS = 4
MAX_CITATIONS_PER_REQUEST = 3
MAX_COVERAGE_GAPS_SUMMARY_BYTES = 512

_ONE_HOP_TRACE_LIMIT = 16
_PATH_FIND_LIMIT = 16
_TOKEN_FIND_LIMIT = 8
_MAX_PRELIMINARY_FIND_CANDIDATES = 12
_TOOL_OBSERVATION_PREFIX = "asr:tool_observation:"
_PATH_LOOKUP_INDEXES: tuple[str, ...] = ("graph", "analysis", "source")
_NAME_LOOKUP_INDEXES: tuple[str, ...] = ("graph", "source")

_ABSTRACT_KIND_TARGETS: Mapping[str, frozenset[str]] = {
    "source_line": frozenset({"source_file", "source_span", "ast_node", "symbol", "call_site", "sink_site"}),
    "compiled_view": frozenset({
        "ir_entity", "object_file", "library", "executable", "binary_function",
        "binary_call_site", "binary_import", "binary_string", "bytecode_module",
        "managed_assembly", "wasm_module",
    }),
    "dataflow": frozenset({"dataflow_path", "flow_summary", "entry_point", "guard_fact", "range_fact"}),
    "configuration": frozenset({"build_action", "compile_unit", "evidence_artifact", "package"}),
    "build_provenance": frozenset({
        "build_action", "compile_unit", "build_artifact", "object_file",
        "library", "executable", "package", "archive_member",
    }),
    "deployment": frozenset({"build_artifact", "evidence_artifact", "package", "archive_member", "executable"}),
    "run_artifact": frozenset({"evidence_artifact", "build_artifact"}),
}
_STRUCTURED_FACT_KINDS: frozenset[str] = frozenset({
    "guard_fact", "range_fact", "sink_site", "dataflow_path",
    "flow_summary", "call_site", "entry_point",
})

DEFAULT_QUERYING_SKILL_ROLES = frozenset({
    Role.HYPOTHESIS_HUNTER,
    Role.RED_TEAM_ANALYST,
    Role.BLUE_TEAM_REFUTER,
    Role.INDEPENDENT_VERIFIER,
    Role.ADJUDICATION_JUDGE,
    Role.ATTACK_CHAIN_ANALYST,
})

_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_./:-]{2,120}")
_LINE_RE = re.compile(r"([A-Za-z0-9_./-]+\.[A-Za-z0-9_+]+):(\d+)")
_STOPWORDS = frozenset({
    "the", "and", "for", "with", "from", "into", "that", "this", "check", "verify",
    "confirm", "whether", "need", "needs", "line", "lines", "file", "function", "method",
    "guard", "guards", "slice", "slices", "path", "paths", "caller", "callers", "callee",
    "callees", "source", "sink", "taint", "claim", "predicate", "evidence", "request",
})


def attach_querying_skill_to_bundle(
    repository_root: Path,
    bundle: dict[str, Any],
    *,
    role: Role,
    task: str,
    job_id: str = "job_inference_security_review",
    force: bool = False,
) -> dict[str, Any]:
    """Append querying guidance once, preserving the role/persona/binary selection, and reseal."""
    eligible = force or role in DEFAULT_QUERYING_SKILL_ROLES
    if not eligible:
        return bundle
    procedures = next((sec for sec in bundle["sections"] if sec["name"] == "procedures"), None)
    if procedures is None:
        raise GuidanceError("selected evidence querying skill requires a procedures section")
    items = list(procedures.get("items", ()))
    if any(item.get("id") == EVIDENCE_QUERYING_SKILL_ID for item in items):
        return bundle
    skill = load_runtime_skill(repository_root, EVIDENCE_QUERYING_SKILL_ID, job_id=job_id,
                               fallback_to_package=False)
    items.append({"id": skill.name, "path": skill.path, "text": skill.text, "source_sha256": skill.sha256})
    procedures["items"] = items
    procedures["sha256"] = section_sha256(procedures)
    bundle["section_sha256"]["procedures"] = procedures["sha256"]
    bundle["sha256"] = bundle_sha256(bundle)
    verify_bundle(bundle)
    return bundle


@dataclass(frozen=True)
class EvidenceFulfillmentOutcome:
    """Resolved Round 2 evidence records, referenced package entities, and telemetry counters."""

    fulfilled_items: tuple[dict[str, Any], ...]
    extra_entities: tuple[str, ...]
    fulfilled_count: int
    unfulfilled_count: int


def _extract_query_terms(need: str) -> tuple[list[tuple[str, int]], list[str]]:
    line_refs = [(m.group(1), line_number(m.group(2))) for m in _LINE_RE.finditer(need)]
    tokens: list[str] = []
    for raw in _TOKEN_RE.findall(need):
        cleaned = raw.strip(".:/-")
        low = cleaned.lower()
        if len(cleaned) >= 3 and low not in _STOPWORDS and cleaned not in tokens:
            tokens.append(cleaned)
    return line_refs, tokens[:8]


def summarize_coverage_gaps_bounded(
    raw_gaps: Sequence[Any],
    *,
    max_bytes: int = MAX_COVERAGE_GAPS_SUMMARY_BYTES,
) -> dict[str, Any] | None:
    """Return a deterministic compact summary (<= max_bytes UTF-8 JSON) without raw gap lists."""
    if not raw_gaps:
        return None
    total = len(raw_gaps)
    codes: list[str] = []
    seen_codes: set[str] = set()
    for entry in raw_gaps:
        raw_str = str(entry.get("code") or entry.get("reason") or entry) if isinstance(entry, Mapping) else str(entry)
        head = raw_str.split(":", 1)[0].strip()[:64]
        if not head:
            head = "gap"
        if head not in seen_codes:
            seen_codes.add(head)
            codes.append(head)
    codes.sort()
    kept = list(codes[:16])
    while True:
        summary: dict[str, Any] = {
            "count": total,
            "unique_codes": kept,
        }
        if len(kept) < len(codes):
            summary["omitted_unique_codes"] = len(codes) - len(kept)
        encoded = json.dumps(summary, sort_keys=True, separators=(",", ":")).encode("utf-8")
        if len(encoded) <= max_bytes or not kept:
            if len(encoded) > max_bytes:
                return {"count": total, "unique_codes": []}
            return summary
        kept.pop()


def _citation_from_record(record: Mapping[str, Any], response: Mapping[str, Any]) -> dict[str, Any]:
    payload = record.get("payload") if isinstance(record.get("payload"), Mapping) else {}
    loc = record.get("location") if isinstance(record.get("location"), Mapping) else None
    shards = [item for item in response["indexes"]
              if (item["name"], item["shard_id"]) == (record["index"], record["shard_id"])]
    if len(shards) != 1:
        raise IntegrityError("follow-up evidence is not bound to one accepted shard")
    citation: dict[str, Any] = {
        "entity_id": str(record["identity"]),
        "kind": str(record.get("kind", "")),
        "name": str(record.get("name", ""))[:200],
        "index": str(record.get("index", "")),
        "shard_id": str(record.get("shard_id", "")),
        "shard_sha256": shards[0]["sha256"],
        "content_sha256": sha256_hex(record),
        "index_manifest_sha256": response["index_manifest"]["sha256"],
        "truncated": response["truncated"],
        "summary": summarize_fact(str(record.get("kind", "")), payload, line=loc.get("start_line") if isinstance(loc, Mapping) and isinstance(loc.get("start_line"), int) else None)[:400],
    }
    if loc:
        citation["location"] = dict(loc)
    for key in ("guard_polarity", "resolution_tier", "verdict", "control_id"):
        if key in payload and payload[key] is not None:
            citation[key] = str(payload[key])[:120]
    if "guard_polarity" not in citation:
        result = payload.get("result")
        if isinstance(result, Mapping) and result.get("polarity") is not None:
            citation["guard_polarity"] = str(result["polarity"])[:120]
    return citation


def _payload_search_terms(payload: Mapping[str, Any]) -> str:
    parts: list[str] = [
        str(payload.get("guard_polarity", "")),
        str(payload.get("symbol", "")),
        str(payload.get("qualified_name", "")),
    ]
    result = payload.get("result")
    if isinstance(result, Mapping):
        if result.get("polarity") is not None:
            parts.append(str(result["polarity"]))
        for subkey in ("condition", "callee", "caller", "api", "api_or_parameter"):
            holder = result.get(subkey)
            if isinstance(holder, Mapping) and holder.get("display") is not None:
                parts.append(str(holder["display"]))
    return " ".join(p for p in parts if p)


def _matches_record(
    record: Mapping[str, Any],
    *,
    line_refs: Sequence[tuple[str, int]],
    tokens: Sequence[str],
) -> int:
    score = 0
    name = str(record.get("name", ""))
    kind = str(record.get("kind", ""))
    loc = record.get("location") if isinstance(record.get("location"), Mapping) else {}
    path = str(loc.get("path", ""))
    start = loc.get("start_line")
    end = loc.get("end_line") or start
    payload = record.get("payload") if isinstance(record.get("payload"), Mapping) else {}
    haystack = f"{name} {kind} {path} {_payload_search_terms(payload)}".lower()

    for ref_path, ref_line in line_refs:
        if path and (path.endswith(ref_path) or ref_path.endswith(Path(path).name)):
            score += 3
            if isinstance(start, int) and isinstance(end, int) and start <= ref_line <= end:
                score += 5
    for token in tokens:
        t_low = token.lower()
        if t_low == name.lower() or ("::" in t_low and t_low.rsplit("::", 1)[-1] == name.lower()):
            score += 5
        elif t_low in haystack:
            score += 2
    return score


def _score_cross_file_candidate(
    record: Mapping[str, Any],
    *,
    line_refs: Sequence[tuple[str, int]],
    tokens: Sequence[str],
    requested_kind: str,
    is_one_hop: bool,
) -> int:
    score = _matches_record(record, line_refs=line_refs, tokens=tokens)
    if is_one_hop:
        score += 4
    if score <= 0:
        return 0
    kind = str(record.get("kind", ""))
    if requested_kind:
        if kind == requested_kind:
            score += 3
        elif kind in _ABSTRACT_KIND_TARGETS.get(requested_kind, frozenset()):
            score += 2
    if kind in _STRUCTURED_FACT_KINDS:
        score += 1
    return score


def _bounded_limit(core: Any, desired: int) -> int:
    limits = getattr(core, "limits", None)
    max_results = getattr(limits, "max_results", None)
    if isinstance(max_results, int) and max_results > 0:
        return min(desired, max_results)
    return desired


def _select_lookup_indexes(
    core: Any,
    preferred: tuple[str, ...],
    *,
    fallback: tuple[str, ...],
) -> tuple[str, ...]:
    raw_indexes = getattr(core, "indexes", None)
    if isinstance(raw_indexes, Mapping):
        present = tuple(idx for idx in preferred if idx in raw_indexes)
        return present
    return fallback


def _trace_neighbor_ids(core: Any, anchor_id: str, *, limit: int) -> list[str]:
    trace_fn = getattr(core, "trace", None)
    if not callable(trace_fn) or limit < 1:
        return []
    try:
        params = inspect.signature(trace_fn).parameters
    except (TypeError, ValueError):
        params = {}
    has_var_kw = any(p.kind is inspect.Parameter.VAR_KEYWORD for p in params.values())
    kwargs: dict[str, Any] = {"depth": 1, "limit": limit}
    if "identity" in params or has_var_kw or not params:
        kwargs["identity"] = anchor_id
    elif "subject" in params:
        kwargs["subject"] = anchor_id
    else:
        kwargs["identity"] = anchor_id
    try:
        resp = trace_fn(**kwargs)
    except (RetrievalIntegrityError, IntegrityError):
        raise
    except (RetrievalGap, LookupError, ValueError, PermissionError, TypeError) as exc:
        raise_machine_fault(exc)
        return []
    if not isinstance(resp, Mapping) or resp.get("status", "ok") != "ok":
        return []
    results = resp.get("results", ())
    if not isinstance(results, Sequence):
        return []
    neighbors: list[str] = []
    for row in results:
        if not isinstance(row, Mapping):
            continue
        for key in ("source_id", "target_id", "identity"):
            val = row.get(key)
            if isinstance(val, str) and val and val != anchor_id and val not in neighbors:
                neighbors.append(val)
    return neighbors


def _lookup_index_candidates(
    core: Any,
    *,
    line_refs: Sequence[tuple[str, int]],
    tokens: Sequence[str],
) -> list[Mapping[str, Any]]:
    find_fn = getattr(core, "find", None)
    if not callable(find_fn):
        return []
    candidates: list[Mapping[str, Any]] = []
    path_limit = _bounded_limit(core, _PATH_FIND_LIMIT)
    token_limit = _bounded_limit(core, _TOKEN_FIND_LIMIT)
    path_indexes = _select_lookup_indexes(core, _PATH_LOOKUP_INDEXES, fallback=_PATH_LOOKUP_INDEXES)
    name_indexes = _select_lookup_indexes(core, _PATH_LOOKUP_INDEXES, fallback=_NAME_LOOKUP_INDEXES)

    if path_indexes and path_limit >= 1:
        seen_paths: set[str] = set()
        for ref_path, _ref_line in line_refs:
            if not ref_path or ref_path in seen_paths:
                continue
            seen_paths.add(ref_path)
            try:
                resp = find_fn(path=ref_path, indexes=path_indexes, limit=path_limit)
            except (RetrievalIntegrityError, IntegrityError):
                raise
            except (RetrievalGap, LookupError, ValueError, PermissionError, TypeError) as exc:
                raise_machine_fault(exc)
                continue
            if isinstance(resp, Mapping) and resp.get("status", "ok") == "ok":
                for item in resp.get("results", ()):
                    if isinstance(item, Mapping):
                        candidates.append(item)

    if name_indexes and token_limit >= 1:
        queried_names: set[str] = set()
        for token in tokens:
            if _LINE_RE.fullmatch(token):
                continue
            variants = [token]
            if "::" in token:
                tail = token.rsplit("::", 1)[-1]
                if len(tail) >= 3:
                    variants.append(tail)
            for name_query in variants:
                if name_query in queried_names:
                    continue
                queried_names.add(name_query)
                try:
                    resp = find_fn(name=name_query, indexes=name_indexes, limit=token_limit)
                except (RetrievalIntegrityError, IntegrityError):
                    raise
                except (RetrievalGap, LookupError, ValueError, PermissionError, TypeError) as exc:
                    raise_machine_fault(exc)
                    continue
                if isinstance(resp, Mapping) and resp.get("status", "ok") == "ok":
                    for item in resp.get("results", ()):
                        if isinstance(item, Mapping):
                            candidates.append(item)
    return candidates


def fulfill_evidence_requests(
    core: Any,
    package_entities: Sequence[str],
    pending_requests: Sequence[Mapping[str, Any]],
    *,
    unfulfilled_prior: int = 0,
    max_requests: int = DEFAULT_MAX_EVIDENCE_REQUESTS,
    admitted_scope_entities: Sequence[str] | None = None,
    enable_one_hop_expansion: bool = False,
    on_answer: Callable[[Mapping[str, Any]], None] | None = None,
) -> EvidenceFulfillmentOutcome:
    """Deliver canonical pending-obligation evidence within package or admitted review scope.

    ``on_answer`` sees each lookup's answers while they are held; it must not change them.
    """
    if max_requests < 0:
        raise ValueError("max_requests must be non-negative")
    cross_file_enabled = admitted_scope_entities is not None or bool(enable_one_hop_expansion)
    is_scanner_blind = bool(getattr(core, "scanner_blind", False))
    allowed = frozenset(
        str(e) for e in package_entities
        if not (is_scanner_blind and str(e).startswith(_TOOL_OBSERVATION_PREFIX))
    )
    scope_boundary: frozenset[str] | None = (
        frozenset(
            str(e) for e in admitted_scope_entities
            if not str(e).startswith(_TOOL_OBSERVATION_PREFIX)
        )
        if admitted_scope_entities is not None
        else None
    )
    admissible_ceiling: frozenset[str] | None = (
        allowed | scope_boundary if scope_boundary is not None else None
    )

    admitted = list(pending_requests[:max_requests])
    overflow = max(0, len(pending_requests) - len(admitted))

    records_by_id: dict[str, Mapping[str, Any]] = {}
    responses_by_id: dict[str, Mapping[str, Any]] = {}

    def _resolve_batch(eids: Sequence[str]) -> None:
        unresolved = sorted({eid for eid in eids if eid not in responses_by_id})
        if not unresolved:
            return
        # Each identity keeps its own shard binding, truncation and gaps. No combined
        # envelope may be attributed to a citation from a different lookup.
        with retrieval_caller(job_id="job_inference_security_review", caller_kind="evidence_fulfillment"):
            responses = core.resolve_identities(unresolved)
        if on_answer is not None:
            on_answer(responses)
        for eid in unresolved:
            response = responses.get(eid)
            if not isinstance(response, Mapping):
                continue
            responses_by_id[eid] = response
            if response.get("status") != "ok":
                continue
            found = response.get("results") or ()
            if found:
                if found[0]["identity"] != eid:
                    raise IntegrityError("follow-up retrieval returned a different entity")
                if is_scanner_blind and (
                    eid.startswith(_TOOL_OBSERVATION_PREFIX)
                    or str(found[0].get("kind", "")) == "tool_observation"
                ):
                    continue
                records_by_id[eid] = found[0]

    if admitted and allowed:
        _resolve_batch(sorted(allowed))

    fulfilled_items: list[dict[str, Any]] = []
    extra_entities: set[str] = set()
    fulfilled_count = 0
    unfulfilled_count = unfulfilled_prior + overflow

    for req in admitted:
        obligation_id = str(req["obligation_id"])
        question = str(req["question"])
        requested_kind = str(req.get("requested_kind", ""))
        anchors = [str(a) for a in req.get("anchors", ()) if str(a) in allowed]
        line_refs, tokens = _extract_query_terms(question)

        citations: list[dict[str, Any]] = []
        seen_eids: set[str] = set()

        for anchor_id in anchors:
            rec = records_by_id.get(anchor_id)
            if rec is not None and anchor_id not in seen_eids:
                seen_eids.add(anchor_id)
                extra_entities.add(anchor_id)
                citations.append(_citation_from_record(rec, responses_by_id[anchor_id]))
                if len(citations) >= MAX_CITATIONS_PER_REQUEST:
                    break

        if not cross_file_enabled:
            if len(citations) < MAX_CITATIONS_PER_REQUEST and (line_refs or tokens):
                scored: list[tuple[int, str, Mapping[str, Any]]] = []
                for eid, rec in records_by_id.items():
                    if eid in seen_eids:
                        continue
                    match_score = _matches_record(rec, line_refs=line_refs, tokens=tokens)
                    if match_score > 0:
                        scored.append((match_score, eid, rec))
                scored.sort(key=lambda item: (-item[0], item[1]))
                for _score, eid, rec in scored[: MAX_CITATIONS_PER_REQUEST - len(citations)]:
                    seen_eids.add(eid)
                    extra_entities.add(eid)
                    citations.append(_citation_from_record(rec, responses_by_id[eid]))
        elif len(citations) < MAX_CITATIONS_PER_REQUEST:
            scoped_anchors = [
                str(a) for a in req.get("anchors", ())
                if scope_boundary is not None
                and str(a) in scope_boundary
                and str(a) not in allowed
                and str(a) not in seen_eids
                and not str(a).startswith(_TOOL_OBSERVATION_PREFIX)
            ]
            one_hop_ids: list[str] = []
            if anchors and callable(getattr(core, "trace", None)):
                trace_limit = _bounded_limit(core, _ONE_HOP_TRACE_LIMIT)
                with retrieval_caller(job_id="job_inference_security_review", caller_kind="evidence_fulfillment"):
                    for anchor_id in anchors:
                        for nid in _trace_neighbor_ids(core, anchor_id, limit=trace_limit):
                            if (
                                nid in seen_eids
                                or nid.startswith(_TOOL_OBSERVATION_PREFIX)
                                or (admissible_ceiling is not None and nid not in admissible_ceiling)
                                or nid in one_hop_ids
                            ):
                                continue
                            one_hop_ids.append(nid)

            one_hop_set = frozenset(one_hop_ids)
            preliminary_find_ids: list[str] = []
            if (line_refs or tokens) and callable(getattr(core, "find", None)):
                with retrieval_caller(job_id="job_inference_security_review", caller_kind="evidence_fulfillment"):
                    raw_candidates = _lookup_index_candidates(core, line_refs=line_refs, tokens=tokens)
                prelim_scored: list[tuple[int, str]] = []
                seen_prelim: set[str] = set()
                for cand in raw_candidates:
                    cid = str(cand.get("identity", ""))
                    if (
                        not cid
                        or cid in seen_eids
                        or cid in seen_prelim
                        or cid.startswith(_TOOL_OBSERVATION_PREFIX)
                        or str(cand.get("kind", "")) == "tool_observation"
                        or (admissible_ceiling is not None and cid not in admissible_ceiling)
                    ):
                        continue
                    seen_prelim.add(cid)
                    cscore = _score_cross_file_candidate(
                        cand,
                        line_refs=line_refs,
                        tokens=tokens,
                        requested_kind=requested_kind,
                        is_one_hop=(cid in one_hop_set),
                    )
                    if cscore > 0:
                        prelim_scored.append((cscore, cid))
                prelim_scored.sort(key=lambda item: (-item[0], item[1]))
                preliminary_find_ids = [cid for _s, cid in prelim_scored[:_MAX_PRELIMINARY_FIND_CANDIDATES]]

            _resolve_batch([*scoped_anchors, *one_hop_ids, *preliminary_find_ids])

            for scoped_anchor_id in scoped_anchors:
                rec = records_by_id.get(scoped_anchor_id)
                if (
                    rec is None
                    or scoped_anchor_id in seen_eids
                    or scoped_anchor_id.startswith(_TOOL_OBSERVATION_PREFIX)
                    or str(rec.get("kind", "")) == "tool_observation"
                    or (admissible_ceiling is not None and scoped_anchor_id not in admissible_ceiling)
                ):
                    continue
                seen_eids.add(scoped_anchor_id)
                extra_entities.add(scoped_anchor_id)
                citations.append(_citation_from_record(rec, responses_by_id[scoped_anchor_id]))
                if len(citations) >= MAX_CITATIONS_PER_REQUEST:
                    break

            if len(citations) < MAX_CITATIONS_PER_REQUEST:
                candidate_pool = (set(allowed) | one_hop_set | set(preliminary_find_ids)) - seen_eids
                ranked: list[tuple[int, int, str, Mapping[str, Any]]] = []
                for eid in candidate_pool:
                    rec = records_by_id.get(eid)
                    if rec is None:
                        continue
                    if eid not in allowed and (
                        eid.startswith(_TOOL_OBSERVATION_PREFIX)
                        or str(rec.get("kind", "")) == "tool_observation"
                    ):
                        continue
                    if admissible_ceiling is not None and eid not in admissible_ceiling:
                        continue
                    cscore = _score_cross_file_candidate(
                        rec,
                        line_refs=line_refs,
                        tokens=tokens,
                        requested_kind=requested_kind,
                        is_one_hop=(eid in one_hop_set),
                    )
                    if cscore > 0:
                        ranked.append((cscore, 0 if eid in allowed else 1, eid, rec))
                ranked.sort(key=lambda item: (-item[0], item[1], item[2]))
                for _score, _in_pkg, eid, rec in ranked[: MAX_CITATIONS_PER_REQUEST - len(citations)]:
                    if admissible_ceiling is not None and eid not in admissible_ceiling:
                        raise IntegrityError("follow-up citation escaped admitted scope boundary")
                    seen_eids.add(eid)
                    extra_entities.add(eid)
                    citations.append(_citation_from_record(rec, responses_by_id[eid]))

        if citations:
            fulfilled_count += 1
            combined_gaps: list[Any] = []
            for cit in citations:
                resp = responses_by_id.get(str(cit["entity_id"]))
                if isinstance(resp, Mapping):
                    resp_gaps = resp.get("coverage_gaps")
                    if isinstance(resp_gaps, Sequence) and not isinstance(resp_gaps, (str, bytes)):
                        combined_gaps.extend(resp_gaps)
            gaps_summary = summarize_coverage_gaps_bounded(combined_gaps)
            item_doc: dict[str, Any] = {
                "obligation_id": obligation_id,
                "claim_id": str(req.get("claim_id", "")),
                "predicate": str(req.get("predicate", "")),
                "requested_kind": req["requested_kind"],
                "question": question[:500],
                "resolved_citations": citations,
            }
            if gaps_summary is not None:
                item_doc["coverage_gaps_summary"] = gaps_summary
            fulfilled_items.append(item_doc)
        else:
            unfulfilled_count += 1

    return EvidenceFulfillmentOutcome(
        fulfilled_items=tuple(fulfilled_items),
        extra_entities=tuple(sorted(extra_entities)),
        fulfilled_count=fulfilled_count,
        unfulfilled_count=unfulfilled_count,
    )
