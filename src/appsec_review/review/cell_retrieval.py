"""Pure helpers of a cell's retrieval turns (review-protocol-v2.md section 5).

* :func:`adapt_graph_request` makes ``query_code_graph`` forgiving only where the application can decide
  deterministically: a ``depth`` or class filter that the mode ignores is dropped, and a subject of a kind the
  mode does not take is replaced by the one identity it unambiguously stands for (a call site by the symbol it
  calls or is in, a guard or range by its sink, a sink or entry point by its enclosing function, a tool
  observation by the single sink at its location). The response says what was changed.
* :func:`corrected_shape` is the one-line answer to a denied request: a well-formed request for the same intent.
* :func:`expand_plan` lists the typed requests ``expand`` runs for one identity. ``expand`` has no query logic of
  its own: every request goes through ``CellCapability.authorize`` and ``RetrievalCore`` like a model request.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from appsec_review.graph.contract import (
    DEPTH_MODES, GRAPH_INDEX, MODE_SUBJECT_KINDS, QUERY_CODE_GRAPH, SINK_CLASS_MODES, SOURCE_CLASS_MODES, Mode,
)
from appsec_review.retrieval.model import EntityKind, LogicalIdentity
from appsec_review.review.capability import (
    EXPAND_TOOL,
    LOCATOR_TOOLS,
    SCANNER_BLIND_FORBIDDEN_INDEXES,
    SCANNER_BLIND_FORBIDDEN_TOOLS,
    TOOL_OBSERVATION_PREFIX,
    TOOL_SCHEMAS,
    CellCapability,
    normalize_request,
)

EXPAND_DEPTH = 3


def _is_blind(scanner_blind: bool, capability: CellCapability | None) -> bool:
    return bool(scanner_blind or (capability is not None and capability.scanner_blind))


def is_scanner_observation_row(row: Mapping[str, Any]) -> bool:
    """Whether ``row`` is or references a scanner ``tool_observation`` entity or observation shard row."""
    if not isinstance(row, Mapping):
        return False
    if row.get("kind") == "tool_observation" or row.get("index") in SCANNER_BLIND_FORBIDDEN_INDEXES:
        return True
    return any(
        str(row.get(key) or "").startswith(TOOL_OBSERVATION_PREFIX)
        for key in ("id", "entity_id", "identity", "source_id", "target_id")
    )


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
        if blind and is_scanner_observation_row(row):
            continue
        if capability is not None and row.get("index") == GRAPH_INDEX and not capability.graph_row_in_scope(row):
            continue
        kept.append(dict(row))
    return kept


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
        granted_tools = [item for item in granted_tools if item not in SCANNER_BLIND_FORBIDDEN_TOOLS]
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
    blind = _is_blind(scanner_blind, capability)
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
    except (ValueError, LookupError):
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
            except (ValueError, LookupError):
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
    "adapt_graph_request",
    "corrected_shape",
    "expand_plan",
    "filter_graph_rows",
    "is_scanner_observation_row",
    "related_identities",
]
