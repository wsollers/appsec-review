"""Pure helpers and scanner-blind enforcement for a cell's retrieval turns (review-protocol-v2.md section 5).

* :func:`adapt_graph_request` makes ``query_code_graph`` forgiving only where the application can decide
  deterministically: a ``depth`` or class filter that the mode ignores is dropped, a cell label on ``subject`` is
  resolved from the cell's label table, and a subject of a kind the mode does not take is replaced by the one
  identity it unambiguously stands for (a call site by the symbol it calls or is in, a guard or range by its sink,
  a sink or entry point by its enclosing function, an AST node or source span by its single enclosing symbol or
  sink, a single-sink symbol or call site by that sink, a single-symbol or single-sink source file by that entity,
  or a non-blind tool observation by the single sink at its location). The response says what was changed.
* :func:`corrected_shape` is the one-line answer to a denied request: a well-formed request for the same intent.
* :func:`expand_plan` lists the typed requests ``expand`` runs for one identity. ``expand`` has no query logic of
  its own: every request goes through ``CellCapability.authorize`` and ``RetrievalCore`` like a model request.
* :func:`filter_retrieval_rows`, :func:`sanitize_retrieval_response`, and :class:`ScannerBlindRetrievalCore`
  guarantee fail-closed stripping of ``tool_observation`` rows, ``asr:tool_observation:`` identities, and
  ``observations`` index rows across every retrieval result path when ``scanner_blind=True``.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
import re
from typing import Any

from appsec_review.graph.contract import (
    DEPTH_MODES,
    GRAPH_INDEX,
    MAX_TOOL_DEPTH,
    MODE_SUBJECT_KINDS,
    QUERY_CODE_GRAPH,
    SINK_CLASS_MODES,
    SOURCE_CLASS_MODES,
    Mode,
)
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.retrieval.by_name import lookup
from appsec_review.retrieval.core import RetrievalGap, RetrievalIntegrityError
from appsec_review.retrieval.model import EntityKind, LogicalIdentity
from appsec_review.review.models import IntegrityError
from appsec_review.review.capability import (
    EVIDENCE_BEARING_PREFIXES,
    _LOGICAL_ID,
    RESOLVE_EVIDENCE,
    EXPAND_TOOL,
    INDEX_PARAMETER_TOOLS,
    LOCATOR_TOOLS,
    READ_SOURCE_TOOL,
    SITE_LOCATOR_TOOLS,
    SCANNER_BLIND_FORBIDDEN_INDEXES,
    SCANNER_BLIND_FORBIDDEN_TOOLS,
    TOOL_INDEXES,
    TOOL_OBSERVATION_PREFIX,
    TOOL_SCHEMAS,
    AuthorityDenied,
    CellCapability,
    normalize_request,
)

EXPAND_DEPTH = 3

_IDENTITY_ROW_KEYS = (
    "id",
    "entity_id",
    "identity",
    "logical_id",
    "source_identity",
    "ast_identity",
    "source_id",
    "target_id",
    "subject",
    "artifact_identity",
    "observation",
)


def _is_blind(scanner_blind: bool, capability: CellCapability | None, core: Any = None) -> bool:
    return bool(
        scanner_blind
        or (capability is not None and capability.scanner_blind)
        or getattr(core, "scanner_blind", False)
    )


def _unwrap_core(core: Any) -> Any:
    seen_ids: set[int] = set()
    cur = core
    while cur is not None and id(cur) not in seen_ids:
        seen_ids.add(id(cur))
        nxt = getattr(cur, "_core", None)
        if nxt is None:
            nxt = getattr(cur, "_raw", None)
        if nxt is None:
            break
        cur = nxt
    return cur


def _resolve_capability(core: Any, capability: CellCapability | None) -> CellCapability | None:
    if capability is not None:
        return capability
    direct = getattr(core, "_capability", None)
    if isinstance(direct, CellCapability):
        return direct
    nested = getattr(getattr(core, "_blind", None), "_capability", None)
    if isinstance(nested, CellCapability):
        return nested
    return None


def graph_depth_cap(core: Any) -> int:
    """Return the executable ``query_code_graph`` closure depth bound for ``core`` (``<= MAX_TOOL_DEPTH``)."""
    raw = _unwrap_core(core)
    cap = MAX_TOOL_DEPTH
    graph_settings = getattr(raw, "graph_settings", None)
    max_call_depth = getattr(graph_settings, "max_call_depth", None)
    if type(max_call_depth) is int and max_call_depth >= 1:
        cap = min(cap, max_call_depth)
    limits = getattr(raw, "limits", None)
    limits_max_depth = getattr(limits, "max_depth", None)
    if type(limits_max_depth) is int and limits_max_depth >= 1:
        cap = min(cap, limits_max_depth)
    return max(1, cap)


def _clamp_graph_depth_value(
    raw_depth: Any,
    *,
    core: Any,
    capability: CellCapability | None = None,
) -> tuple[int, str] | None:
    if type(raw_depth) is not int:
        return None
    eff_cap = _resolve_capability(core, capability)
    max_allowed = eff_cap.max_depth if eff_cap is not None else 8
    g_cap = graph_depth_cap(core)
    if 1 <= raw_depth <= max_allowed and raw_depth > g_cap:
        return g_cap, f"depth {raw_depth} exceeds graph bound {g_cap}; clamped to {g_cap}"
    return None


def _clamp_graph_call_kwargs(
    core: Any,
    capability: CellCapability | None,
    kwargs: Mapping[str, Any],
) -> tuple[dict[str, Any], str | None, int | None]:
    call_kwargs = dict(kwargs)
    mode = _mode(call_kwargs.get("mode"))
    if mode in DEPTH_MODES and "depth" in call_kwargs:
        clamped = _clamp_graph_depth_value(call_kwargs.get("depth"), core=core, capability=capability)
        if clamped is not None:
            call_kwargs["depth"] = clamped[0]
            return call_kwargs, clamped[1], clamped[0]
    return call_kwargs, None, None


def _attach_clamped_depth_metadata(
    response: Any,
    clamped_depth: int | None,
    clamped_note: str | None,
) -> Any:
    if clamped_depth is None or clamped_note is None or not isinstance(response, Mapping):
        return response
    out = dict(response)
    out["clamped_depth"] = clamped_depth
    existing_adapted = out.get("adapted")
    if isinstance(existing_adapted, list):
        out["adapted"] = [*existing_adapted, clamped_note]
    else:
        out["adapted"] = [clamped_note]
    return out


def is_scanner_observation_row(row: Mapping[str, Any]) -> bool:
    """Whether ``row`` is or references a scanner ``tool_observation`` entity or observation shard row."""
    if not isinstance(row, Mapping):
        return False
    if row.get("kind") == "tool_observation" or row.get("index") in SCANNER_BLIND_FORBIDDEN_INDEXES:
        return True
    index_identity = row.get("index_identity")
    if isinstance(index_identity, Mapping) and index_identity.get("name") in SCANNER_BLIND_FORBIDDEN_INDEXES:
        return True
    artifact_ref = row.get("artifact_reference")
    if isinstance(artifact_ref, Mapping) and artifact_ref.get("index") in SCANNER_BLIND_FORBIDDEN_INDEXES:
        return True
    if str(row.get("identity") or "").startswith("coverage:observations:"):
        return True
    if any(str(row.get(key) or "").startswith(TOOL_OBSERVATION_PREFIX) for key in _IDENTITY_ROW_KEYS):
        return True
    entity = row.get("entity")
    if isinstance(entity, Mapping) and is_scanner_observation_row(entity):
        return True
    return False


def _sanitize_blind_row(row: Mapping[str, Any]) -> dict[str, Any] | None:
    if is_scanner_observation_row(row):
        return None
    cleaned = dict(row)
    if isinstance(cleaned.get("entity"), Mapping):
        cleaned["entity"] = dict(cleaned["entity"])
    if isinstance(cleaned.get("relationships"), (list, tuple)):
        original_rels = cleaned["relationships"]
        kept_rels = [
            dict(rel) for rel in original_rels
            if isinstance(rel, Mapping) and not is_scanner_observation_row(rel)
        ]
        if cleaned.get("entity") is None and original_rels and not kept_rels:
            return None
        cleaned["relationships"] = kept_rels
    if isinstance(cleaned.get("hops"), (list, tuple)):
        if any(isinstance(hop, Mapping) and is_scanner_observation_row(hop) for hop in cleaned["hops"]):
            return None
    return cleaned


def filter_graph_rows(
    rows: Iterable[Mapping[str, Any]],
    *,
    capability: CellCapability | None = None,
    scanner_blind: bool = False,
) -> list[dict[str, Any]]:
    """Filter retrieval/graph rows fail-closed against ``capability`` and scanner-blind rules."""
    blind = _is_blind(scanner_blind, capability)
    kept: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        item = _sanitize_blind_row(row) if blind else dict(row)
        if item is None:
            continue
        if capability is not None and item.get("index") == GRAPH_INDEX and not capability.graph_row_in_scope(item):
            continue
        kept.append(item)
    return kept


def filter_retrieval_rows(
    rows: Iterable[Mapping[str, Any]],
    *,
    tool: str | None = None,
    capability: CellCapability | None = None,
    scanner_blind: bool = False,
) -> list[dict[str, Any]]:
    """Filter rows from any retrieval tool (``query_artifacts``, ``query_ci_configuration``, ``search``,
    ``find``, ``trace``, ``expand``, ``resolve_evidence``, etc.) fail-closed when ``scanner_blind=True``."""
    blind = _is_blind(scanner_blind, capability)
    kept: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        item = _sanitize_blind_row(row) if blind else dict(row)
        if item is None:
            continue
        if capability is not None:
            row_index = item.get("index")
            if row_index is not None and row_index not in capability.indexes:
                continue
            if row_index == GRAPH_INDEX and (capability.graph_scopes or capability.read_view_sha256 is None):
                if not capability.graph_row_in_scope(item):
                    continue
            if (tool == "resolve_evidence" or "relationships" in item) and isinstance(item.get("relationships"), list):
                item["relationships"] = [
                    rel for rel in item["relationships"]
                    if rel.get("index") is None or rel.get("index") in capability.indexes
                ]
        kept.append(item)
    return kept


def _is_observation_gap(gap_text: str) -> bool:
    return (
        gap_text.startswith("observations/")
        or gap_text == "observations index is unavailable"
        or gap_text == "artifact scanner observation indexes are unavailable"
        or TOOL_OBSERVATION_PREFIX in gap_text
    )


def sanitize_retrieval_response(
    tool: str,
    response: Mapping[str, Any],
    *,
    capability: CellCapability | None = None,
    scanner_blind: bool = False,
) -> dict[str, Any]:
    """Sanitize a ``RetrievalCore`` tool response fail-closed under ``scanner_blind=True``."""
    blind = _is_blind(scanner_blind, capability)
    if not blind:
        return dict(response)
    cleaned = dict(response)
    raw_results = response.get("results")
    if isinstance(raw_results, (list, tuple)):
        filtered = filter_retrieval_rows(
            (row for row in raw_results if isinstance(row, Mapping)),
            tool=tool,
            capability=capability,
            scanner_blind=True,
        )
        cleaned["results"] = filtered
        # The signed cursor stays: it carries a position only, and without it the rows after this page were lost.
    raw_gaps = response.get("coverage_gaps")
    if isinstance(raw_gaps, (list, tuple)):
        cleaned["coverage_gaps"] = [
            str(gap) for gap in raw_gaps if not _is_observation_gap(str(gap))
        ]
    return cleaned


def _result(entity: Mapping[str, Any]) -> Mapping[str, Any]:
    payload = entity.get("payload") if isinstance(entity.get("payload"), Mapping) else {}
    return payload.get("result") if isinstance(payload.get("result"), Mapping) else {}


def _identity(value: Any) -> str | None:
    try:
        return LogicalIdentity.parse(value).value
    except (ValueError, TypeError, AttributeError):
        return None


def related_identities(
    entity: Mapping[str, Any],
    *,
    scanner_blind: bool = False,
    capability: CellCapability | None = None,
) -> list[str]:
    """Identities a fact names that a reviewer asking "more about this" needs next (sink, function, endpoints)."""
    blind = _is_blind(scanner_blind, capability)
    if blind and is_scanner_observation_row(entity):
        return []
    result = _result(entity)
    kind = entity.get("kind")
    found: list[str | None] = []
    if kind in {"guard_fact", "range_fact"}:
        found.append(_identity((result.get("sink") or {}).get("sink_site")))
    elif kind == "call_site":
        found += [_identity((result.get("caller") or {}).get("symbol")), _identity((result.get("callee") or {}).get("symbol"))]
    elif kind == "dataflow_path":
        found += [_identity((result.get("sink") or {}).get("sink_site")),
                  _identity((result.get("source") or {}).get("entry_point"))]
    elif kind in {"sink_site", "entry_point"}:
        found.append(_identity((result.get("enclosing_function") or {}).get("symbol")))
    return [
        item for item in dict.fromkeys(found)
        if item and not (blind and item.startswith(TOOL_OBSERVATION_PREFIX))
    ]


def expand_plan(
    ref: str,
    *,
    max_depth: int,
    scanner_blind: bool = False,
    capability: CellCapability | None = None,
) -> list[tuple[str, dict[str, Any]]]:
    """The typed requests ``expand`` runs for ``ref`` before following the identities its fact names."""
    blind = _is_blind(scanner_blind, capability)
    if blind and isinstance(ref, str) and ref.startswith(TOOL_OBSERVATION_PREFIX):
        return []
    kind = LogicalIdentity.parse(ref).kind.value
    if blind and kind == "tool_observation":
        return []
    plan: list[tuple[str, dict[str, Any]]] = [("find", {"identity": ref})]
    depth = max(1, min(EXPAND_DEPTH, max_depth))
    if kind == "sink_site":
        plan += [(QUERY_CODE_GRAPH, {"mode": mode, "subject": ref}) for mode in ("guards", "ranges", "paths")]
    elif kind == "entry_point":
        plan.append((QUERY_CODE_GRAPH, {"mode": "paths", "subject": ref}))
    elif kind == "symbol":
        plan += [(QUERY_CODE_GRAPH, {"mode": "callers", "subject": ref, "depth": depth}),
                 (QUERY_CODE_GRAPH, {"mode": "callees", "subject": ref, "depth": depth}),
                 (QUERY_CODE_GRAPH, {"mode": "sinks", "subject": ref})]
    elif kind in {"tool_observation", "source_file", "component", "build_unit"}:
        plan.append(("trace", {"identity": ref, "depth": 1}))
    return plan


def execute_expand(
    core: Any,
    ref: str,
    *,
    max_depth: int,
    capability: CellCapability | None = None,
    scanner_blind: bool = False,
    seen: set[str] | frozenset[str] = frozenset(),
) -> dict[str, Any]:
    """Execute ``expand`` for ``ref`` and sanitize all returned rows when ``scanner_blind=True``."""
    blind = _is_blind(scanner_blind, capability, core)
    queue = expand_plan(ref, max_depth=max_depth, scanner_blind=blind, capability=capability)
    if not queue:
        return {"results": [], "coverage_gaps": [], "truncated": False, "pagination": {}}
    planned = {params["identity"] for tool, params in queue if tool == "find"}
    done: set[str] = set()
    results: list[dict[str, Any]] = []
    gaps: list[str] = []
    truncated = False
    manifest: Mapping[str, Any] = {}
    while queue:
        tool, params = queue.pop(0)
        if capability is not None:
            decision = capability.authorize({"tool": tool, "parameters": params}, queries_used=0, granted=seen)
            if isinstance(decision, AuthorityDenied):
                continue
            if decision.filter_sha256 in done:
                continue
            done.add(decision.filter_sha256)
            call_tool, call_params = decision.tool, dict(decision.parameters)
        else:
            key = f"{tool}:{sorted(params.items())!r}"
            if key in done:
                continue
            done.add(key)
            call_tool, call_params = tool, dict(params)
        if call_tool == QUERY_CODE_GRAPH and type(call_params.get("depth")) is int:
            call_params["depth"] = min(call_params["depth"], graph_depth_cap(core))
        raw_resp = lookup(core, call_tool)(**call_params)
        resp = sanitize_retrieval_response(call_tool, raw_resp, capability=capability, scanner_blind=blind)
        manifest = resp.get("index_manifest") or manifest
        gaps.extend(str(item) for item in resp.get("coverage_gaps", ()) or ())
        truncated = truncated or bool(resp.get("truncated"))
        rows = [dict(row) for row in resp.get("results", ()) or () if isinstance(row, Mapping)]
        results.extend(rows)
        if call_tool == "find" and call_params.get("identity") == ref:
            for row in rows[:1]:
                for item in related_identities(row, scanner_blind=blind, capability=capability):
                    if item not in planned:
                        planned.add(item)
                        queue.append(("find", {"identity": item}))
    unique: dict[str, dict[str, Any]] = {}
    for row in results:
        unique.setdefault(str(row.get("identity", id(row))), row)
    combined = {
        "results": list(unique.values()),
        "coverage_gaps": list(dict.fromkeys(gaps))[:20],
        "truncated": truncated,
        "index_manifest": manifest,
        "pagination": {},
    }
    return sanitize_retrieval_response(EXPAND_TOOL, combined, capability=capability, scanner_blind=blind)


class ScannerBlindRetrievalCore:
    """Fail-closed ``RetrievalCore`` wrapper that strips ``observations`` and ``tool_observation`` rows
    from every retrieval method (``query_artifacts``, ``query_ci_configuration``, ``search``, ``find``,
    ``trace``, ``expand``, ``resolve_evidence``, etc.)."""

    scanner_blind: bool = True

    def __init__(self, core: Any, *, capability: CellCapability | None = None) -> None:
        self._core = core
        self._capability = capability

    @property
    def indexes(self) -> Any:
        raw = getattr(self._core, "indexes", None)
        if isinstance(raw, Mapping):
            return {k: v for k, v in raw.items() if k not in SCANNER_BLIND_FORBIDDEN_INDEXES}
        return raw

    def _default_indexes(self) -> list[str]:
        if self._capability is not None:
            return [idx for idx in self._capability.indexes if idx not in SCANNER_BLIND_FORBIDDEN_INDEXES]
        raw = getattr(self._core, "indexes", None)
        if isinstance(raw, Mapping):
            return sorted(k for k in raw if k not in SCANNER_BLIND_FORBIDDEN_INDEXES)
        return []

    def expand(self, *, ref: str, max_depth: int | None = None, seen: set[str] | frozenset[str] = frozenset()) -> dict[str, Any]:
        depth = max_depth if max_depth is not None else (
            self._capability.max_depth if self._capability is not None else EXPAND_DEPTH
        )
        return execute_expand(
            self._core,
            ref,
            max_depth=depth,
            capability=self._capability,
            scanner_blind=True,
            seen=seen,
        )

    def dataset_inventory(self, indexes: Iterable[str] | None = None) -> dict[str, Any]:
        allowed = [
            idx for idx in (self._default_indexes() if indexes is None else indexes)
            if idx not in SCANNER_BLIND_FORBIDDEN_INDEXES
        ]
        raw = self._core.dataset_inventory(allowed)
        if isinstance(raw, Mapping):
            return {k: v for k, v in raw.items() if k not in SCANNER_BLIND_FORBIDDEN_INDEXES}
        return raw

    def resolve_identities(self, identities: Iterable[str], *, indexes: Iterable[str] | None = None) -> dict[str, Any]:
        clean_ids = [eid for eid in identities if not str(eid).startswith(TOOL_OBSERVATION_PREFIX)]
        allowed = [
            idx for idx in (self._default_indexes() if indexes is None else indexes)
            if idx not in SCANNER_BLIND_FORBIDDEN_INDEXES
        ]
        resolved = self._core.resolve_identities(clean_ids, indexes=allowed) if clean_ids else {}
        out: dict[str, Any] = {}
        for eid in identities:
            if str(eid).startswith(TOOL_OBSERVATION_PREFIX) or eid not in resolved:
                out[eid] = {"results": [], "indexes": []}
            else:
                entry = sanitize_retrieval_response("find", resolved[eid], capability=self._capability, scanner_blind=True)
                if isinstance(entry.get("indexes"), list):
                    entry["indexes"] = [
                        shard for shard in entry["indexes"]
                        if isinstance(shard, Mapping) and shard.get("name") not in SCANNER_BLIND_FORBIDDEN_INDEXES
                    ]
                out[eid] = entry
        return out

    def __getattr__(self, name: str) -> Any:
        if name in SCANNER_BLIND_FORBIDDEN_TOOLS:
            def _forbidden(*_args: Any, **_kwargs: Any) -> Any:
                raise PermissionError(f"{name} is forbidden in scanner-blind cells")
            return _forbidden
        if name in TOOL_INDEXES and not (TOOL_INDEXES[name] - SCANNER_BLIND_FORBIDDEN_INDEXES):
            def _forbidden_idx(*_args: Any, **_kwargs: Any) -> Any:
                raise PermissionError(f"{name} reads only forbidden scanner indexes")
            return _forbidden_idx
        target = lookup(self._core, name)
        if name not in TOOL_SCHEMAS or not callable(target):
            return target

        def _wrapped(*args: Any, **kwargs: Any) -> Any:
            call_kwargs = dict(kwargs)
            if any(
                isinstance(val, str) and val.startswith(TOOL_OBSERVATION_PREFIX)
                for val in call_kwargs.values()
            ):
                raise PermissionError("tool_observation identities are forbidden in scanner-blind cells")
            if call_kwargs.get("kind") == "tool_observation" or (
                isinstance(call_kwargs.get("kinds"), (list, tuple)) and "tool_observation" in call_kwargs["kinds"]
            ):
                raise PermissionError("tool_observation kind is forbidden in scanner-blind cells")
            if name in INDEX_PARAMETER_TOOLS:
                req_indexes = call_kwargs.get("indexes")
                if req_indexes is None:
                    call_kwargs["indexes"] = self._default_indexes()
                elif set(req_indexes) & SCANNER_BLIND_FORBIDDEN_INDEXES:
                    raise PermissionError("observations index is forbidden in scanner-blind cells")
            clamped_note: str | None = None
            clamped_depth: int | None = None
            if name == QUERY_CODE_GRAPH:
                call_kwargs, clamped_note, clamped_depth = _clamp_graph_call_kwargs(
                    self._core, self._capability, call_kwargs
                )
            response = target(*args, **call_kwargs)
            if isinstance(response, Mapping):
                sanitized = sanitize_retrieval_response(name, response, capability=self._capability, scanner_blind=True)
                return _attach_clamped_depth_metadata(sanitized, clamped_depth, clamped_note)
            return response

        return _wrapped


class _BoundCellRetrievalCore:
    """Cell-bound ``RetrievalCore`` wrapper clamping ``query_code_graph`` closure depth to the executable graph cap."""

    scanner_blind: bool = False

    def __init__(self, core: Any, *, capability: CellCapability | None = None) -> None:
        self._core = core
        self._capability = capability

    def query_code_graph(self, *args: Any, **kwargs: Any) -> Any:
        call_kwargs, clamped_note, clamped_depth = _clamp_graph_call_kwargs(
            self._core, self._capability, kwargs
        )
        response = self._core.query_code_graph(*args, **call_kwargs)
        return _attach_clamped_depth_metadata(response, clamped_depth, clamped_note)

    def __getattr__(self, name: str) -> Any:
        return lookup(self._core, name)


def bind_cell_core(
    core: Any,
    *,
    capability: CellCapability | None = None,
    scanner_blind: bool = False,
) -> Any:
    """Return a cell-bound retrieval wrapper (fail-closed :class:`ScannerBlindRetrievalCore` when ``scanner_blind=True``)."""
    raw_core = core._core if isinstance(core, (ScannerBlindRetrievalCore, _BoundCellRetrievalCore)) else core
    eff_cap = capability if capability is not None else getattr(core, "_capability", None)
    if _is_blind(scanner_blind, eff_cap, core):
        return ScannerBlindRetrievalCore(raw_core, capability=eff_cap)
    return _BoundCellRetrievalCore(raw_core, capability=eff_cap)


def corrected_shape(
    request: Any,
    code: str,
    granted: Any,
    *,
    scanner_blind: bool = False,
    capability: CellCapability | None = None,
) -> dict[str, Any]:
    """A well-formed request for the intent of a denied one (never executed; shown to the model)."""
    if isinstance(granted, CellCapability):
        blind = _is_blind(scanner_blind, capability) or granted.scanner_blind
        granted_tools: Iterable[str] = granted.tools
    else:
        blind = _is_blind(scanner_blind, capability)
        granted_tools = granted
    if blind:
        granted_tools = [
            item for item in granted_tools
            if item not in SCANNER_BLIND_FORBIDDEN_TOOLS
            and not (item in TOOL_INDEXES and not (TOOL_INDEXES[item] - SCANNER_BLIND_FORBIDDEN_INDEXES))
        ]
    normalized = normalize_request(request)
    tool = normalized.get("tool") if isinstance(normalized, Mapping) else None
    tool = tool if isinstance(tool, str) else None
    parameters = normalized.get("parameters") if isinstance(normalized, Mapping) else None
    parameters = parameters if isinstance(parameters, Mapping) else {}
    if (
        code in {"unknown_tool", "tool_not_granted"}
        or tool not in TOOL_SCHEMAS
        or (blind and tool in SCANNER_BLIND_FORBIDDEN_TOOLS)
    ):
        return {"use_one_of": sorted(granted_tools),
                "shape": {"tool": "<one of use_one_of>", "parameters": {"<name from tool_catalog>": "<value>"}}}
    if code in {"entity_out_of_scope", "unknown_label"}:
        return {"tool": EXPAND_TOOL, "parameters": {"label": "<a label shown in the package or a Q label>"}}
    path = parameters.get("path") if isinstance(parameters.get("path"), str) else None
    if (
        tool == RESOLVE_EVIDENCE
        and code == "schema_violation"
        and isinstance(parameters.get("identity"), str)
        and _LOGICAL_ID.fullmatch(parameters["identity"])
        and not parameters["identity"].startswith(EVIDENCE_BEARING_PREFIXES)
    ):
        if "find" in set(granted_tools):
            return {
                "tool": "find",
                "parameters": {"identity": parameters["identity"]},
                "note": "resolve_evidence accepts only evidence-bearing identities; use find or trace for other entity kinds",
            }
        allowed_kinds = ["evidence_artifact", "finding_package"] + ([] if blind else ["tool_observation"])
        return {
            "tool": RESOLVE_EVIDENCE,
            "parameters": {"identity": "<one of: " + ", ".join(allowed_kinds) + ">"},
            "note": "resolve_evidence accepts only evidence-bearing identities",
        }
    if tool == READ_SOURCE_TOOL:
        return {"tool": tool, "parameters": {"locator": {"path": path or "<a file path>", "line": "<line number>"}},
                "note": "add end_line for exactly those lines, or character for a long line from there on; or give name "
                        "for a definition and its uses"}
    if tool in LOCATOR_TOOLS and (path is not None or code == "invalid_locator"):
        shape = {"tool": tool, "parameters": {"locator": {"path": path or "<a file path shown in the package>",
                                                          "line": "<line number>"}}}
        return shape if tool in SITE_LOCATOR_TOOLS else {**shape, "note": "leave out line for the whole file"}
    schema = TOOL_SCHEMAS[tool]
    properties = schema.get("properties", {})
    names = list(schema.get("required", ())) or sorted(properties)[:1]
    shape: dict[str, Any] = {"tool": tool, "parameters": {name: f"<{name}>" for name in names}}
    if tool == QUERY_CODE_GRAPH:
        mode = _mode(parameters.get("mode"))
        if mode is not None:
            shape["parameters"]["mode"] = mode.value
            allowed_kinds = [
                kind.value for kind in MODE_SUBJECT_KINDS[mode]
                if not (blind and kind is EntityKind.TOOL_OBSERVATION)
            ]
            shape["parameters"]["subject"] = "<one of: " + ", ".join(sorted(allowed_kinds)) + ">"
            raw_subj = parameters.get("subject")
            if (
                isinstance(raw_subj, str)
                and raw_subj.startswith("asr:source_file:")
                and EntityKind.SOURCE_FILE not in MODE_SUBJECT_KINDS[mode]
            ):
                if EntityKind.SINK_SITE in MODE_SUBJECT_KINDS[mode]:
                    shape["note"] = (
                        f"mode {mode.value} requires a single sink_site subject; "
                        "run query_code_graph with mode='sinks' on this source_file first"
                    )
                else:
                    shape["note"] = (
                        f"mode {mode.value} requires a single symbol subject; "
                        "use find (kind='symbol', locator=...) or mode='sinks'/'paths' on this source_file first"
                    )
            else:
                shape["note"] = ("depth applies only to callers and callees" if mode not in DEPTH_MODES else
                                 "depth is 1 to the cell depth cap")
    if code == "invalid_cursor":
        shape = {"tool": tool, "parameters": {name: value for name, value in parameters.items()
                                              if name != "cursor" and isinstance(value, (str, int))},
                 "note": "without a cursor the list starts again"}
    if code == "depth_cap_exceeded":
        shape["note"] = "lower depth; the cell cap is in capability"
    return shape


_LABEL_RE = re.compile(r"^[A-Z][0-9]+$")
_FUNCTION_AST_NAMES_BY_LANG: Mapping[str, tuple[str, ...]] = {
    "c": ("function_definition",),
    "cpp": ("function_definition", "lambda_expression"),
    "c++": ("function_definition", "lambda_expression"),
    "c/c++": ("function_definition", "lambda_expression"),
    "python": ("function_definition",),
    "py": ("function_definition",),
    "java": ("method_declaration", "constructor_declaration"),
    "csharp": ("method_declaration", "constructor_declaration", "local_function_statement"),
    "c#": ("method_declaration", "constructor_declaration", "local_function_statement"),
    "javascript": ("function_declaration", "method_definition", "arrow_function", "function_expression"),
    "typescript": ("function_declaration", "method_definition", "arrow_function", "function_expression"),
    "tsx": ("function_declaration", "method_definition", "arrow_function", "function_expression"),
    "go": ("function_declaration", "method_declaration", "func_literal"),
    "rust": ("function_item",),
    "ruby": ("method", "singleton_method"),
    "php": ("function_definition", "method_declaration"),
}
_DEFAULT_FUNCTION_AST_NAMES: tuple[str, ...] = (
    "function_definition",
    "method_declaration",
    "function_declaration",
    "method_definition",
    "function_item",
)


def _mode(value: Any) -> Mode | None:
    try:
        return Mode(value)
    except ValueError:
        return None


def _pos_int(value: Any) -> int | None:
    return value if type(value) is int and value >= 1 else None


def _entity_span(
    entity: Mapping[str, Any],
    *,
    kind: EntityKind | None = None,
) -> tuple[str | None, int | None, int | None]:
    location = entity.get("location") if isinstance(entity.get("location"), Mapping) else {}
    raw_path = location.get("path")
    path = raw_path if isinstance(raw_path, str) and raw_path else None
    if path is None and kind is EntityKind.SOURCE_FILE:
        name = entity.get("name")
        if isinstance(name, str) and name and not name.startswith("/") and ".." not in name:
            path = name
    start = _pos_int(location.get("start_line") if location.get("start_line") is not None else location.get("line"))
    end = _pos_int(location.get("end_line"))
    if start is None:
        return path, None, None
    return path, start, max(start, end if end is not None else start)


def _find_limit(core: Any) -> int:
    raw = _unwrap_core(core)
    max_results = getattr(getattr(raw, "limits", None), "max_results", 100)
    if type(max_results) is int and max_results >= 1:
        return min(100, max_results)
    return 100


def _core_has_index(core: Any, index_name: str, capability: CellCapability | None) -> bool:
    if capability is not None and index_name not in capability.indexes:
        return False
    raw_indexes = getattr(_unwrap_core(core), "indexes", None)
    return isinstance(raw_indexes, Mapping) and index_name in raw_indexes


class _Unanswered(Exception):
    """A ``find`` the subject adaptation needs gave no complete answer, for the reason in ``str()``."""


def _find_or_raise(
    core: Any,
    *,
    scanner_blind: bool,
    capability: CellCapability | None,
    **kwargs: Any,
) -> Mapping[str, Any]:
    call_kwargs = dict(kwargs)
    if (
        scanner_blind
        and "indexes" not in call_kwargs
        and not getattr(core, "scanner_blind", False)
        and isinstance(getattr(core, "indexes", None), Mapping)
    ):
        allowed = [idx for idx in core.indexes if idx not in SCANNER_BLIND_FORBIDDEN_INDEXES]
        if not allowed:
            return {"results": []}
        call_kwargs["indexes"] = allowed
    try:
        resp = core.find(**call_kwargs)
    except (IntegrityError, RetrievalIntegrityError):
        raise
    except (LookupError, PermissionError):  # Not there, or not for this cell to read.
        return {"results": []}
    except (RetrievalGap, ValueError) as exc:
        raise_machine_fault(exc)
        raise _Unanswered(type(exc).__name__) from exc
    if resp.get("status", "ok") != "ok":
        raise _Unanswered(str(resp["status"]))
    return resp


def _filter_candidate_rows(
    rows: Iterable[Any],
    *,
    scanner_blind: bool,
    capability: CellCapability | None,
) -> list[Mapping[str, Any]]:
    kept: list[Mapping[str, Any]] = []
    for item in rows:
        if not isinstance(item, Mapping):
            continue
        if scanner_blind and is_scanner_observation_row(item):
            continue
        identity = _identity(item.get("identity"))
        if identity is None or (scanner_blind and identity.startswith(TOOL_OBSERVATION_PREFIX)):
            continue
        if (
            capability is not None
            and capability.graph_scopes
            and item.get("index") == GRAPH_INDEX
            and not (capability.graph_row_in_scope(item) or capability.entity_in_scope(identity))
        ):
            continue
        kept.append(item)
    return kept


def _find_all_rows(
    core: Any,
    *,
    scanner_blind: bool,
    capability: CellCapability | None,
    **kwargs: Any,
) -> list[Mapping[str, Any]]:
    """The rows of every page: which symbol or sink is meant can only be told from all of them."""
    rows: list[Mapping[str, Any]] = []
    page: dict[str, Any] = {}
    while True:
        resp = _find_or_raise(
            core,
            scanner_blind=scanner_blind,
            capability=capability,
            limit=_find_limit(core),
            **kwargs,
            **page,
        )
        rows += _filter_candidate_rows(resp["results"], scanner_blind=scanner_blind, capability=capability)
        cursor = (resp.get("pagination") or {}).get("next_cursor")
        if cursor is None or cursor == page.get("cursor"):
            if resp.get("truncated"):
                raise _Unanswered("not every row was returned")
            return rows
        page = {"cursor": cursor}


def _is_codeql_export_symbol(row: Mapping[str, Any]) -> bool:
    payload = row.get("payload")
    if not isinstance(payload, Mapping):
        return False
    producer = payload.get("producer")
    return producer == "codeql-export" or (
        isinstance(producer, Mapping) and producer.get("name") == "codeql-export"
    )


def _canonical_symbols(rows: list[Mapping[str, Any]]) -> list[Mapping[str, Any]]:
    codeql_rows = [row for row in rows if _is_codeql_export_symbol(row)]
    if codeql_rows:
        return codeql_rows
    graph_rows = [row for row in rows if row.get("index") == GRAPH_INDEX]
    if graph_rows:
        primary = [
            row for row in graph_rows
            if not (isinstance(row.get("payload"), Mapping) and row["payload"].get("fact") == "symbols")
        ]
        return primary if primary else graph_rows
    return rows


def _find_symbol_rows(
    core: Any,
    path: str,
    *,
    scanner_blind: bool,
    capability: CellCapability | None,
) -> list[Mapping[str, Any]]:
    if _core_has_index(core, GRAPH_INDEX, capability):
        graph_syms = _find_all_rows(
            core,
            scanner_blind=scanner_blind,
            capability=capability,
            kind="symbol",
            path=path,
            indexes=(GRAPH_INDEX,),
        )
        if graph_syms:
            return _canonical_symbols(graph_syms)
    all_syms = _find_all_rows(
        core,
        scanner_blind=scanner_blind,
        capability=capability,
        kind="symbol",
        path=path,
    )
    return _canonical_symbols(all_syms)


def _find_sink_rows(
    core: Any,
    path: str,
    *,
    scanner_blind: bool,
    capability: CellCapability | None,
) -> list[Mapping[str, Any]]:
    extra: dict[str, Any] = (
        {"indexes": (GRAPH_INDEX,)} if _core_has_index(core, GRAPH_INDEX, capability) else {}
    )
    return _find_all_rows(
        core,
        scanner_blind=scanner_blind,
        capability=capability,
        kind="sink_site",
        path=path,
        **extra,
    )



def _enclosing_ast_function_start(
    core: Any,
    entity: Mapping[str, Any],
    path: str,
    start_line: int,
    end_line: int,
    *,
    scanner_blind: bool,
    capability: CellCapability | None,
) -> int | None:
    payload = entity.get("payload") if isinstance(entity.get("payload"), Mapping) else {}
    lang_raw = str(payload.get("language") or "").strip().lower()
    fn_names = _FUNCTION_AST_NAMES_BY_LANG.get(lang_raw, _DEFAULT_FUNCTION_AST_NAMES)
    block_id = payload.get("cfg_block_id")
    want_cfg_fn = (
        block_id.rsplit(":", 1)[0]
        if isinstance(block_id, str) and block_id.startswith("cfgfn:") and block_id.count(":") >= 2
        else None
    )
    extra: dict[str, Any] = (
        {"indexes": ("analysis",)} if _core_has_index(core, "analysis", capability) else {}
    )
    candidates: list[tuple[int, int]] = []
    exact_cfg_starts: set[int] = set()
    for fn_name in fn_names:
        rows = _find_all_rows(
            core,
            scanner_blind=scanner_blind,
            capability=capability,
            kind="ast_node",
            name=fn_name,
            path=path,
            **extra,
        )
        for row in rows:
            _p, s, e = _entity_span(row)
            if s is None or e is None:
                continue
            row_payload = row.get("payload") if isinstance(row.get("payload"), Mapping) else {}
            cfg_meta = row_payload.get("cfg") if isinstance(row_payload.get("cfg"), Mapping) else {}
            if want_cfg_fn is not None and cfg_meta.get("function_id") == want_cfg_fn:
                exact_cfg_starts.add(s)
            if s <= start_line and end_line <= e:
                candidates.append((e - s, s))
    if len(exact_cfg_starts) == 1:
        return next(iter(exact_cfg_starts))
    if not candidates:
        return None
    min_width = min(w for w, _s in candidates)
    starts = {s for w, s in candidates if w == min_width}
    return next(iter(starts)) if len(starts) == 1 else None


def _resolve_enclosing_symbol(
    core: Any,
    entity: Mapping[str, Any],
    path: str,
    start_line: int,
    end_line: int,
    *,
    scanner_blind: bool,
    capability: CellCapability | None,
) -> str | None:
    symbols = _find_symbol_rows(core, path, scanner_blind=scanner_blind, capability=capability)
    if not symbols:
        return None
    sym_spans: list[tuple[str, int, int]] = []
    for item in symbols:
        sid = _identity(item.get("identity"))
        _p, s, e = _entity_span(item)
        if sid is not None and s is not None and e is not None:
            sym_spans.append((sid, s, e))
    if not sym_spans:
        return None
    known_ids = {sid for sid, _s, _e in sym_spans}
    exact_span = sorted({sid for sid, s, e in sym_spans if (s, e) == (start_line, end_line)})
    if exact_span:
        return exact_span[0] if len(exact_span) == 1 else None
    exact_start = sorted({sid for sid, s, _e in sym_spans if s == start_line})
    if exact_start:
        return exact_start[0] if len(exact_start) == 1 else None
    enclosing = [(e - s, sid) for sid, s, e in sym_spans if s <= start_line and end_line <= e]
    if enclosing:
        min_width = min(w for w, _sid in enclosing)
        innermost = sorted({sid for w, sid in enclosing if w == min_width})
        return innermost[0] if len(innermost) == 1 else None
    fact_symbols: set[str] = set()
    for srow in _find_sink_rows(core, path, scanner_blind=scanner_blind, capability=capability):
        _p, s, e = _entity_span(srow)
        if s is not None and e is not None and start_line <= s and e <= end_line:
            enc_sym = _identity((_result(srow).get("enclosing_function") or {}).get("symbol"))
            if enc_sym in known_ids:
                fact_symbols.add(enc_sym)
    if len(fact_symbols) == 1:
        return next(iter(fact_symbols))
    if len(fact_symbols) > 1:
        return None
    fn_start = _enclosing_ast_function_start(
        core,
        entity,
        path,
        start_line,
        end_line,
        scanner_blind=scanner_blind,
        capability=capability,
    )
    if fn_start is not None:
        by_fn_start = sorted({sid for sid, s, _e in sym_spans if s == fn_start})
        if len(by_fn_start) == 1:
            return by_fn_start[0]
    return None


def _resolve_single_sink(
    core: Any,
    subject: str,
    kind: EntityKind,
    path: str,
    start_line: int | None,
    end_line: int | None,
    *,
    scanner_blind: bool,
    capability: CellCapability | None,
) -> str | None:
    sinks = _find_sink_rows(core, path, scanner_blind=scanner_blind, capability=capability)
    if not sinks:
        return None
    if kind is EntityKind.SOURCE_FILE:
        unique_file_sinks = sorted(
            {sid for item in sinks if (sid := _identity(item.get("identity"))) is not None}
        )
        return unique_file_sinks[0] if len(unique_file_sinks) == 1 else None
    if kind is EntityKind.SYMBOL:
        alias_symbols = {subject}
        if start_line is not None and start_line == end_line:
            co_syms = _find_symbol_rows(core, path, scanner_blind=scanner_blind, capability=capability)
            same_line_syms = {
                sid
                for item in co_syms
                if (sid := _identity(item.get("identity"))) is not None
                and _entity_span(item)[1] == start_line
            }
            if len(same_line_syms) == 1:
                alias_symbols |= same_line_syms
        by_enclosing = sorted({
            sid
            for item in sinks
            if (sid := _identity(item.get("identity"))) is not None
            and _identity((_result(item).get("enclosing_function") or {}).get("symbol")) in alias_symbols
        })
        if by_enclosing:
            return by_enclosing[0] if len(by_enclosing) == 1 else None
    if start_line is None or end_line is None:
        return None
    sink_spans: list[tuple[str, int, int]] = []
    for item in sinks:
        sid = _identity(item.get("identity"))
        _p, s, e = _entity_span(item)
        if sid is not None and s is not None and e is not None:
            sink_spans.append((sid, s, e))
    if not sink_spans:
        return None
    exact_span = sorted({sid for sid, s, e in sink_spans if (s, e) == (start_line, end_line)})
    if exact_span:
        return exact_span[0] if len(exact_span) == 1 else None
    contained = sorted({sid for sid, s, e in sink_spans if start_line <= s and e <= end_line})
    if contained:
        return contained[0] if len(contained) == 1 else None
    if start_line == end_line:
        same_start = sorted({sid for sid, s, _e in sink_spans if s == start_line})
        if len(same_start) == 1:
            return same_start[0]
    return None


def adapt_graph_request(
    core: Any,
    request: Any,
    *,
    scanner_blind: bool = False,
    capability: CellCapability | None = None,
    labels: Mapping[str, str] | None = None,
    seen: set[str] | frozenset[str] | None = None,
    gaps_out: list[str] | None = None,
) -> tuple[Any, list[str]]:
    """``(request, notes)``: the request with deterministic mode/subject repairs applied, and what changed.

    A subject whose lookup went unanswered stays as it is and is named in ``gaps_out``.
    """
    eff_cap = _resolve_capability(core, capability)
    blind = _is_blind(scanner_blind, eff_cap, core)
    normalized = normalize_request(request)
    if not isinstance(normalized, Mapping) or normalized.get("tool") != QUERY_CODE_GRAPH:
        return request, []
    parameters = normalized.get("parameters")
    if not isinstance(parameters, Mapping):
        return request, []
    params, notes = dict(parameters), []
    mode = _mode(params.get("mode"))
    raw_subject = params.get("subject")
    subject = _identity(raw_subject)
    if (
        subject is None
        and isinstance(raw_subject, str)
        and labels is not None
        and _LABEL_RE.fullmatch(raw_subject)
    ):
        resolved_label = _identity(labels.get(raw_subject))
        if resolved_label is not None:
            if blind and (
                resolved_label.startswith(TOOL_OBSERVATION_PREFIX)
                or LogicalIdentity.parse(resolved_label).kind is EntityKind.TOOL_OBSERVATION
            ):
                return request, []
            subject = resolved_label
            params["subject"] = subject
            notes.append(f"subject label {raw_subject} resolved to {subject[-12:]}")
    if mode is None or subject is None:
        return request, []
    if blind and subject.startswith(TOOL_OBSERVATION_PREFIX):
        return request, []
    if params.get("depth") is not None and mode not in DEPTH_MODES:
        params.pop("depth")
        notes.append("depth applies only to callers and callees; it was dropped")
    elif mode in DEPTH_MODES and "depth" in params:
        clamped = _clamp_graph_depth_value(params.get("depth"), core=core, capability=eff_cap)
        if clamped is not None:
            params["depth"] = clamped[0]
            notes.append(clamped[1])
    for name, modes in (("sink_class", SINK_CLASS_MODES), ("source_class", SOURCE_CLASS_MODES)):
        if params.get(name) is not None and mode not in modes:
            params.pop(name)
            notes.append(f"{name} does not apply to mode {mode.value}; it was dropped")
    kind = LogicalIdentity.parse(subject).kind
    if blind and kind is EntityKind.TOOL_OBSERVATION:
        return ({"tool": QUERY_CODE_GRAPH, "parameters": params}, notes) if notes else (request, [])
    if (
        eff_cap is not None
        and eff_cap.read_view_sha256 is None
        and seen is not None
        and not (eff_cap.entity_in_scope(subject) or subject in seen)
    ):
        return ({"tool": QUERY_CODE_GRAPH, "parameters": params}, notes) if notes else (request, [])
    if kind not in MODE_SUBJECT_KINDS[mode]:
        mapped = None
        try:
            mapped = _map_subject(core, mode, subject, kind, scanner_blind=blind, capability=eff_cap)
        except _Unanswered as gap:
            if gaps_out is not None:
                gaps_out.append(f"lookup unanswered: which subject of mode {mode.value} this {kind.value} stands for "
                                f"could not be looked up ({gap})")
        if mapped is not None:
            params["subject"] = mapped[0]
            notes.append(mapped[1])
    return ({"tool": QUERY_CODE_GRAPH, "parameters": params}, notes) if notes else (request, [])


def _map_subject(
    core: Any,
    mode: Mode,
    subject: str,
    kind: EntityKind,
    *,
    scanner_blind: bool = False,
    capability: CellCapability | None = None,
) -> tuple[str, str] | None:
    if scanner_blind and (kind is EntityKind.TOOL_OBSERVATION or subject.startswith(TOOL_OBSERVATION_PREFIX)):
        return None
    found = _find_or_raise(
        core,
        scanner_blind=scanner_blind,
        capability=capability,
        identity=subject,
        limit=1,
    )["results"]
    if not found or not isinstance(found[0], Mapping):
        return None
    entity = found[0]
    if scanner_blind and is_scanner_observation_row(entity):
        return None
    result = _result(entity)
    accepted = MODE_SUBJECT_KINDS[mode]
    path, start_line, end_line = _entity_span(entity, kind=kind)
    target: str | None = None
    if kind is EntityKind.CALL_SITE and mode in {Mode.CALLERS, Mode.CALLEES}:
        side = "callee" if mode is Mode.CALLERS else "caller"
        target = _identity((result.get(side) or {}).get("symbol"))
    elif kind in {EntityKind.SINK_SITE, EntityKind.ENTRY_POINT} and EntityKind.SYMBOL in accepted:
        target = _identity((result.get("enclosing_function") or {}).get("symbol"))
    elif kind in {EntityKind.GUARD_FACT, EntityKind.RANGE_FACT, EntityKind.DATAFLOW_PATH} and EntityKind.SINK_SITE in accepted:
        target = _identity((result.get("sink") or {}).get("sink_site"))
    if target is None and EntityKind.SYMBOL in accepted and kind in {
        EntityKind.AST_NODE,
        EntityKind.SOURCE_SPAN,
        EntityKind.SOURCE_FILE,
        EntityKind.TOOL_OBSERVATION,
    }:
        if kind is EntityKind.SOURCE_FILE and path:
            file_syms = _find_symbol_rows(core, path, scanner_blind=scanner_blind, capability=capability)
            unique_syms = sorted(
                {sid for item in file_syms if (sid := _identity(item.get("identity"))) is not None}
            )
            target = unique_syms[0] if len(unique_syms) == 1 else None
        elif path and start_line is not None and end_line is not None:
            target = _resolve_enclosing_symbol(
                core,
                entity,
                path,
                start_line,
                end_line,
                scanner_blind=scanner_blind,
                capability=capability,
            )
    if target is None and EntityKind.SINK_SITE in accepted and kind in {
        EntityKind.CALL_SITE,
        EntityKind.AST_NODE,
        EntityKind.SOURCE_SPAN,
        EntityKind.SYMBOL,
        EntityKind.SOURCE_FILE,
    }:
        if path:
            target = _resolve_single_sink(
                core,
                subject,
                kind,
                path,
                start_line,
                end_line,
                scanner_blind=scanner_blind,
                capability=capability,
            )
    if target is None and not scanner_blind and kind is EntityKind.TOOL_OBSERVATION and EntityKind.SINK_SITE in accepted:
        if path and start_line is not None:
            sinks = _find_sink_rows(core, path, scanner_blind=False, capability=capability)
            same = sorted({
                sid
                for item in sinks
                if (sid := _identity(item.get("identity"))) is not None
                and _entity_span(item)[1] == start_line
            })
            target = same[0] if len(same) == 1 else None
    if (
        target is None
        or (scanner_blind and target.startswith(TOOL_OBSERVATION_PREFIX))
        or LogicalIdentity.parse(target).kind not in accepted
    ):
        return None
    return target, (f"mode {mode.value} does not take a {kind.value} subject; the {LogicalIdentity.parse(target).kind.value} "
                    f"it names was used instead ({target[-12:]})")

__all__ = [
    "EXPAND_DEPTH",
    "ScannerBlindRetrievalCore",
    "adapt_graph_request",
    "bind_cell_core",
    "corrected_shape",
    "execute_expand",
    "expand_plan",
    "filter_graph_rows",
    "filter_retrieval_rows",
    "graph_depth_cap",
    "is_scanner_observation_row",
    "related_identities",
    "sanitize_retrieval_response",
]
