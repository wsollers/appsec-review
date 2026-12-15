"""Pure helpers and scanner-blind enforcement for a cell's retrieval turns (review-protocol-v2.md section 5).

* :func:`adapt_graph_request` makes ``query_code_graph`` forgiving only where the application can decide
  deterministically: a ``depth`` or class filter that the mode ignores is dropped, and a subject of a kind the
  mode does not take is replaced by the one identity it unambiguously stands for (a call site by the symbol it
  calls or is in, a guard or range by its sink, a sink or entry point by its enclosing function, a tool
  observation by the single sink at its location). The response says what was changed.
* :func:`corrected_shape` is the one-line answer to a denied request: a well-formed request for the same intent.
* :func:`expand_plan` lists the typed requests ``expand`` runs for one identity. ``expand`` has no query logic of
  its own: every request goes through ``CellCapability.authorize`` and ``RetrievalCore`` like a model request.
* :func:`filter_retrieval_rows`, :func:`sanitize_retrieval_response`, and :class:`ScannerBlindRetrievalCore`
  guarantee fail-closed stripping of ``tool_observation`` rows, ``asr:tool_observation:`` identities, and
  ``observations`` index rows across every retrieval result path when ``scanner_blind=True``.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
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
from appsec_review.retrieval.model import EntityKind, LogicalIdentity
from appsec_review.review.capability import (
    EVIDENCE_BEARING_PREFIXES,
    _LOGICAL_ID,
    RESOLVE_EVIDENCE,
    EXPAND_TOOL,
    INDEX_PARAMETER_TOOLS,
    LOCATOR_TOOLS,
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
        if len(filtered) != len(raw_results):
            if isinstance(cleaned.get("pagination"), Mapping):
                cleaned["pagination"] = {**cleaned["pagination"], "next_cursor": None}
            if "next_cursor" in cleaned:
                cleaned["next_cursor"] = None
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
        raw_resp = getattr(core, call_tool)(**call_params)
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
        target = getattr(self._core, name)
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
        return getattr(self._core, name)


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
    if tool in LOCATOR_TOOLS and (path is not None or code == "invalid_locator"):
        return {"tool": tool, "parameters": {"locator": {"path": path or "<a file path shown in the package>",
                                                         "line": "<line number>"}}}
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
            shape["note"] = ("depth applies only to callers and callees" if mode not in DEPTH_MODES else
                             "depth is 1 to the cell depth cap")
    if code in {"page_cap_exceeded", "depth_cap_exceeded"}:
        shape["note"] = "lower limit or depth; the cell caps are in capability"
    return shape


def _mode(value: Any) -> Mode | None:
    try:
        return Mode(value)
    except ValueError:
        return None


def adapt_graph_request(
    core: Any,
    request: Any,
    *,
    scanner_blind: bool = False,
    capability: CellCapability | None = None,
) -> tuple[Any, list[str]]:
    """``(request, notes)``: the request with deterministic mode/subject repairs applied, and what changed."""
    blind = _is_blind(scanner_blind, capability, core)
    normalized = normalize_request(request)
    if not isinstance(normalized, Mapping) or normalized.get("tool") != QUERY_CODE_GRAPH:
        return request, []
    parameters = normalized.get("parameters")
    if not isinstance(parameters, Mapping):
        return request, []
    params, notes = dict(parameters), []
    mode = _mode(params.get("mode"))
    subject = _identity(params.get("subject"))
    if mode is None or subject is None:
        return request, []
    if blind and subject.startswith(TOOL_OBSERVATION_PREFIX):
        return request, []
    if params.get("depth") is not None and mode not in DEPTH_MODES:
        params.pop("depth")
        notes.append("depth applies only to callers and callees; it was dropped")
    elif mode in DEPTH_MODES and "depth" in params:
        clamped = _clamp_graph_depth_value(params.get("depth"), core=core, capability=capability)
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
    if kind not in MODE_SUBJECT_KINDS[mode]:
        mapped = _map_subject(core, mode, subject, kind, scanner_blind=blind)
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
) -> tuple[str, str] | None:
    if scanner_blind and (kind is EntityKind.TOOL_OBSERVATION or subject.startswith(TOOL_OBSERVATION_PREFIX)):
        return None
    try:
        found = core.find(identity=subject, limit=1)["results"]
    except (ValueError, LookupError, PermissionError):
        return None
    if not found:
        return None
    entity = found[0]
    if scanner_blind and is_scanner_observation_row(entity):
        return None
    result = _result(entity)
    accepted = MODE_SUBJECT_KINDS[mode]
    target: str | None = None
    if kind is EntityKind.CALL_SITE and mode in {Mode.CALLERS, Mode.CALLEES}:
        side = "callee" if mode is Mode.CALLERS else "caller"
        target = _identity((result.get(side) or {}).get("symbol"))
    elif kind in {EntityKind.SINK_SITE, EntityKind.ENTRY_POINT} and EntityKind.SYMBOL in accepted:
        target = _identity((result.get("enclosing_function") or {}).get("symbol"))
    elif kind in {EntityKind.GUARD_FACT, EntityKind.RANGE_FACT, EntityKind.DATAFLOW_PATH} and EntityKind.SINK_SITE in accepted:
        target = _identity((result.get("sink") or {}).get("sink_site"))
    elif not scanner_blind and kind is EntityKind.TOOL_OBSERVATION and EntityKind.SINK_SITE in accepted:
        location = entity.get("location") or {}
        if location.get("path") and location.get("start_line"):
            try:
                sinks = core.find(kind="sink_site", path=location["path"], limit=100)["results"]
            except (ValueError, LookupError, PermissionError):
                sinks = []
            same = sorted({item["identity"] for item in sinks
                           if (item.get("location") or {}).get("start_line") == location["start_line"]})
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
