"""Operator projections of hunter observations. None of these fields are worker inputs."""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
import re
from typing import Any

from appsec_review.review.capability import IDENTITY_PARAMETERS, LOCATOR_TOOLS, TOOL_SCHEMAS
from appsec_review.review.identity import sha256_hex
from appsec_review.review.labels import LABEL, LOGICAL_ID, LabelTable
from appsec_review.review.models import IntegrityError

SCHEMA = "appsec-review/hunter-activity/1"
MAX_IDS = 128
_NUMBERS = {"limit", "depth", "offset", "line", "start_line", "end_line", "context_lines"}
_FILES = {"gaps.jsonl", "corroborating_findings.jsonl", "unit_context.jsonl", "function_source.jsonl",
          "omitted_rows.jsonl"}
_CONTEXT_GROUP = re.compile(r"U[0-9]+")       # a line of the unit context that stands for several entries
_GAPS = {"missing", "skipped", "failed", "unavailable", "partial", "stale", "ambiguous", "truncated", "unresolved"}


def _identity(value: Any) -> bool:
    return isinstance(value, str) and bool(LOGICAL_ID.fullmatch(value))


def _inventory(entries: Iterable[tuple[str, str | None, str]], origins: Mapping | None = None) -> dict:
    rows = sorted(set(entries), key=lambda row: (row[0], row[1] or "", row[2]))
    return {"items": [{"id": ref, "label": label, "source_type": source,
                       "evidence_origin": "scanner_derived" if ref.startswith("asr:tool_observation:") else "unknown",
                       "selection_origin": (origins or {}).get(ref, "unknown")}
                      for ref, label, source in rows[:MAX_IDS]],
            "omitted": max(0, len(rows) - MAX_IDS)}


def assignment(spec, capability, package: Mapping, routing: Mapping, bundle: Mapping, *, configured: bool) -> dict:
    from appsec_review.review.behavior import DEFAULT_QUESTION, QUESTIONS
    from appsec_review.review.units import SIGNALS
    scope = package.get("scope") or {}
    operation = scope.get("operation") or {}
    panel = next((row for row in routing.get("panel", ()) if
                  (row["persona"], row["strategy"]) == (spec.persona, spec.strategy)), {})
    rank = package.get("rank") or {}
    signals = {row["signal"]: row["value"] for row in rank.get("basis", ()) if row.get("signal") in SIGNALS
               and (row.get("value") is None or type(row["value"]) is int)}
    basis = ("configured_unit" if configured else "campaign_area" if package.get("campaign_area")
             else "rank" if rank else "unknown")
    component, site = scope.get("component_id"), operation.get("operation_id")
    plan = (package.get("campaign_area") or {}).get("plan_id")
    return {"schema": SCHEMA, "package_id": spec.package_id, "package_sha256": spec.package_sha256,
            "component_id": component if isinstance(component, str) and re.fullmatch(r"component:\d{1,10}", component)
            else None, "operation_id": site if isinstance(site, str) and re.fullmatch(r"operation-[0-9a-f]{64}", site)
            else None, "operation_source": operation.get("source_id") if _identity(operation.get("source_id")) else None,
            "operation_questions": [question for question in operation.get("questions", ())
                                    if question == DEFAULT_QUESTION or question in QUESTIONS.values()],
            "campaign_plan_id": plan if isinstance(plan, str) and re.fullmatch(r"plan-[0-9a-f]{64}", plan) else None,
            "role": spec.role.value, "persona": spec.persona, "round": spec.round, "task": spec.task,
            "provider": spec.provider, "model": spec.model, "reasoning": spec.reasoning,
            "selection": basis, "rank_position": rank.get("position"), "rank_signals": signals,
            "persona_basis": panel.get("persona_basis", "unknown"), "panel_slot": panel.get("slot"),
            "selection_origin": ("scanner_derived" if basis == "rank" and (signals.get("lead_hints") or 0) > 0
                                 else "unknown"),
            "scanner_blind_grant": capability.scanner_blind, "capability_sha256": capability.capability_sha256,
            "guidance_bundle_sha256": spec.guidance_bundle_sha256, "guidance_file_sha256": sha256_hex(bundle),
            "budgets": {"max_queries": capability.max_queries, "max_turns": capability.max_turns,
                        "max_depth": capability.max_depth, "page_size": capability.page_size,
                        "max_result_bytes": capability.max_result_bytes, "max_input_tokens": spec.max_input_tokens,
                        "max_output_tokens": spec.max_output_tokens, "timeout_seconds": spec.timeout_seconds},
            "tools_not_admitted": list((spec.admission or {}).get("omitted_unavailable_tools", ()))}


def safe_parameters(request: Any, capability, labels: LabelTable, seen: set[str]) -> dict:
    """Only declared fields, grants and bounded scalar values; never echo an unknown key."""
    if not isinstance(request, Mapping):
        return {"tool": "unknown", "parameters": {}, "omitted": 1}
    tool = request.get("tool")
    tool = tool if isinstance(tool, str) and tool in TOOL_SCHEMAS else "unknown"
    params = request.get("parameters", {})
    if not isinstance(params, Mapping):
        return {"tool": tool, "parameters": {}, "omitted": 1}
    fields = TOOL_SCHEMAS.get(tool, {}).get("properties", {})
    kept = {}
    nested_omitted = 0
    for key, value in params.items():
        if key == "locator" and tool in LOCATOR_TOOLS and isinstance(value, Mapping):
            line = value.get("line")
            if type(line) is int and 1 <= line <= 10_000_000:
                kept[key] = {"line": line}
                nested_omitted += len(value) - 1
            continue
        if key not in fields:
            continue
        schema = fields[key]
        if key in _NUMBERS and type(value) is int and (
                max(0, schema.get("minimum", 0)) <= value <= min(10_000_000, schema.get("maximum", 10_000_000))):
            kept[key] = value
        elif key in IDENTITY_PARAMETERS and _identity(value) and (
                value in capability.entities or value in seen):
            kept[key] = value
        elif key == "label" and isinstance(value, str) and (
                _CONTEXT_GROUP.fullmatch(value) or LABEL.fullmatch(value) and labels.resolve(value)):
            kept[key] = value
        elif key == "files" and isinstance(value, str) and (value in _FILES or _CONTEXT_GROUP.fullmatch(value)):
            kept[key] = value
        elif isinstance(value, str) and value in schema.get("enum", ()):
            kept[key] = value
        elif key == "indexes" and isinstance(value, list) and len(value) <= len(capability.indexes) and all(
                isinstance(item, str) and item in capability.indexes for item in value):
            kept[key] = list(value)
    return {"tool": tool, "parameters": kept,
            "omitted": nested_omitted + len(params) - len(kept) + len(set(request) - {"tool", "parameters"})}


def not_executed(requests, capability, labels, seen):
    return [{"index": i, "status": "not_executed", "activity": safe_parameters(item, capability, labels, seen)}
            for i, item in enumerate(requests)]


def given(request, labels: LabelTable) -> dict:
    """Read the application-owned sections present in this request, not the superset in PackageView.labels."""
    task = request.task_input
    inputs = task["input"]
    package = inputs.get("package", {})
    nb = package.get("neighborhood", {})
    entries = []
    unresolved = 0

    def add(label, source):
        nonlocal unresolved
        identity = labels.resolve(label)
        if _identity(identity):
            entries.append((identity, label if LABEL.fullmatch(label) else None, source))
        else:
            unresolved += 1

    for section in ("leads", "source", "corroboration", "tags", "other_context"):
        for row in package.get(section, ()):
            add(row.get("label"), section)
    if package.get("build"):
        add(package["build"].get("label"), "build")
    for section in ("sinks", "ranges", "guards", "callers", "callees", "flows", "entries", "memory"):
        for row in nb.get(section, ()):
            add(row.get("label"), section)
    for section in ("hops", "entries"):
        for row in (nb.get("chain") or {}).get(section, ()):
            add(row.get("label"), section)
    for group, fields in (("known_claims", ("affected_labels", "evidence_labels")),
                          ("variant_seeds", ("affected_labels", "evidence_labels")),
                          ("evidence_requests", ("anchors",))):
        for row in inputs.get(group, ()):
            for key in fields:
                for token in row.get(key, ()):
                    add(token, group)
    for row in inputs.get("fulfilled_evidence", ()):
        for citation in row.get("resolved_citations", ()):
            add(citation.get("label"), "fulfilled_evidence")
    cap = task["capability"]
    card = request.capability_artifact_card
    return {"shown": _inventory(entries),
            "unresolved_labels": unresolved,
            "query_addresses": _inventory((ref, None, ref.split(":")[1]) for ref in cap["entities"] if _identity(ref)),
            "query_tools": list(cap["tools"]), "indexes": list(cap["indexes"]),
            "entity_prefix_count": len(cap["entity_prefixes"]), "graph_scope_count": len(cap["graph_scopes"]),
            "turn_limits": {key: task["capability_limits"][key] for key in (
                "min_requests_per_turn", "max_requests_per_turn", "max_window_lines")},
            "query_files": {name: row["count"] for name, row in package.get("files", {}).items() if name in _FILES},
            "datasets": [{key: row[key] for key in ("name", "availability", "gap")} for row in card["datasets"]],
            "view_rows_omitted": sum(v for v in package.get("omitted", {}).values() if type(v) is int and v >= 0),
            "view_over_budget": package.get("omitted", {}).get("view_over_budget") is True,
            "material_gaps": len(package.get("material_gaps", ())),
            "card_items_omitted": card["coverage"]["omitted_card_items"]}


def returns(response: Mapping, bounded: Mapping, allowed: set[str], labels: LabelTable, *,
            skipped: int, raw_count: int | None) -> dict:
    """Record anchors of scoped rows only; nested payload strings are not evidence IDs."""
    entries = []
    origins = {}
    unaddressed = 0
    for row in bounded["results"]:
        before = len(entries)
        entity = row.get("entity") if isinstance(row.get("entity"), Mapping) else row
        relations = row.get("relationships") if bounded["tool"] == "resolve_evidence" else None
        for record in (entity, *(relations if isinstance(relations, list) else ())):
            if not isinstance(record, Mapping):
                continue
            for key in ("identity", "ref", "source_identity", "ast_identity", "logical_id", "source_id", "target_id"):
                ref = record.get(key)
                if _identity(ref) and ref in allowed:
                    label = row.get("label") if key == "identity" and record is entity else None
                    entries.append((ref, label if label and labels.resolve(label) == ref else None, ref.split(":")[1]))
            # Identifiable-data metadata may explicitly record how a site was selected.
            # A scanner-blind grant alone says nothing about the upstream site's provenance.
            payload = record.get("payload")
            if isinstance(payload, Mapping) and payload.get("privacy_metadata_only") is True:
                for citation in payload.get("evidence", ()):
                    if not isinstance(citation, Mapping):
                        continue
                    ref = citation.get("ref")
                    if not _identity(ref) or ref not in allowed:
                        continue
                    entries.append((ref, None, ref.split(":")[1]))
                    behavior = citation.get("behavior")
                    origin = (behavior.get("selection_origin") if isinstance(behavior, Mapping)
                              else citation.get("selection_origin"))
                    if origin in ("scanner_independent", "scanner_derived"):
                        origins[ref] = origin if origins.get(ref, origin) == origin else "unknown"
        unaddressed += len(entries) == before
    partial = bool(bounded["coverage_gaps"] or bounded["gaps_truncated"] or bounded["next_cursor"] or skipped
                   or bounded["withheld_out_of_scope"]
                   or any(row.get("excerpt_truncated") for row in bounded["results"]))
    status = response.get("status", "ok")
    other_refs = allowed - {row[0] for row in entries}
    return {"scoped_evidence": _inventory(entries, origins), "lookup_rows": raw_count,
            "other_scoped_references": _inventory((ref, None, ref.split(":")[1]) for ref in other_refs),
            "scoped_rows_without_id": unaddressed, "skipped_subqueries": skipped,
            "result_state": ("unknown" if raw_count is None or status not in ("ok", "partial", "timeout")
                             else "timeout" if status == "timeout" else "truncated" if bounded["truncated"]
                             else "partial" if partial or status == "partial" else "empty" if not raw_count
                             else "filtered" if not bounded["results"] else "returned")}


def dispatch(receipt, request) -> dict:
    state = ("not_dispatched" if not receipt.dispatched else
             "replay" if receipt.usage.source == "replay" else "dispatched")
    # Hash the exact application response in the prepared transcript, not a queued lookup.
    previous = request.transcript[-1] if request.transcript else {}
    delivered = [{"turn": previous["turn"], "index": row["index"], "sha256": sha256_hex(row)}
                 for row in previous.get("responses", ())] if state == "dispatched" else []
    return {"state": state, "execution_id": receipt.execution_id, "invocation_id": receipt.invocation_id,
            "failure_category": receipt.category,
            "sequence": receipt.sequence, "request_sha256": receipt.request_sha256, "included_returns": delivered}


def finished(receipt: Mapping) -> dict:
    status, reason = receipt["status"], (receipt["reason"] or "").split(":", 1)[0]
    result = receipt["result"]
    if status == "succeeded" and isinstance(result, Mapping) and result.get("schema") == \
            "appsec-review/red-discovery-result/1":
        gaps = Counter(row["kind"] if row["kind"] in _GAPS else "unknown" for row in result["gaps"])
        missing = len(result["evidence_requests"])
        disposition = ("proposed" if result["proposals"] else "missing_evidence" if gaps or missing
                       or result["result_status"] == "partial" else "no_supported_claim")
        cited = _inventory((row["entity_id"], None, row["entity_id"].split(":")[1])
                           for row in result["evidence_refs"] if _identity(row["entity_id"]))
        return {"status": status, "disposition": disposition, "stop_reason": "validated_final",
                "cited": cited, "reported_gaps": dict(gaps), "open_evidence_requests": missing,
                "attempt_gap_classes": sorted({row["gap_class"] for row in receipt["gaps"]})}
    if status == "succeeded":
        raise IntegrityError("succeeded hunter lacks a validated discovery result")
    stop = reason if reason in {"cell_budget_exceeded", "cap_reached_without_final", "provider_timeout",
                                "provider_error", "model_output_unparseable", "malformed_turn", "final_result_rejected",
                                "repeated_denial", "run_stopped", "execution_contract_error"} else "unknown"
    if stop == "cell_budget_exceeded":
        detail = receipt["reason"].partition(":")[2]
        if detail in ("cell_deadline", "cell_token_cap", "team_package_not_admitted"):
            stop = detail
        elif detail.startswith("job budget exhausted ("):
            stop = "job_budget_exhausted"
    return {"status": status, "disposition": "budget_exhausted" if receipt["gap_class"] == "budget_gap"
            else "no_validated_result", "stop_reason": stop, "cited": None,
            "attempt_gap_classes": sorted({row["gap_class"] for row in receipt["gaps"]})}


def attempt_events(receipt: Mapping, source: Mapping) -> list[dict]:
    """Join by exact bounded return in the next request of this attempt, never by a shared ID."""
    turns = receipt["turns"]
    events = []
    package_turn = None
    for index, turn in enumerate(turns):
        number = index + 1
        if turn["turn"] != number:
            raise IntegrityError("hunter receipt turn order changed")
        current = turn.get("hunter_dispatch")
        if current is not None and current["request_sha256"] != turn["request_sha256"]:
            raise IntegrityError("hunter dispatch and prepared request disagree")
        state = current["state"] if current is not None else "dispatch_unknown"
        if "given" in turn:
            if state != "dispatched":
                raise IntegrityError("undispatched hunter evidence marked as shown")
            package_turn = number
        events.append({"event": "given_evidence", "turn": number, "dispatch": state,
                       "request_sha256": turn["request_sha256"], "given": turn.get("given"),
                       "package_inventory_turn": package_turn if state == "dispatched" else None,
                       "invocation_id": current["invocation_id"] if current else None,
                       "failure_category": current["failure_category"] if current else None,
                       "execution_id": current["execution_id"] if current else None,
                       "sequence": current["sequence"] if current else None})
        following = turns[index + 1].get("hunter_dispatch") if number < len(turns) else None
        included = {row["index"]: row for row in following["included_returns"]} if following else {}
        for call in (*turn["retrievals"], *turn.get("hunter_not_executed", ())):
            capture = call["activity"]
            delivered = included.pop(call["index"], None)
            if delivered and (following["state"] != "dispatched" or delivered["turn"] != number
                              or delivered["sha256"] != capture.get("return_sha256")):
                raise IntegrityError("hunter return differs from the dispatched application response")
            disposition = ("included" if delivered else "unknown" if following is None and number < len(turns)
                           else "not_included")
            events.append({"event": "requested_returned", "turn": number, "index": call["index"],
                           **{key: capture[key] for key in ("tool", "parameters", "omitted", "adapted", "error_code",
                              "effective_parameters", "effective_omitted", "result_state", "lookup_rows",
                              "scoped_evidence", "other_scoped_references", "scoped_rows_without_id",
                              "skipped_subqueries") if key in capture},
                           **{key: call[key] for key in ("status", "denial_code", "result_count", "withheld_count",
                              "gap_count", "gaps_truncated", "truncated") if key in call},
                           "delivery": disposition, "included_in_turn": number + 1 if delivered else None})
        if included:
            raise IntegrityError("hunter dispatch names an unrecorded return")
    events.append({"event": "finished", **finished(receipt)})
    return [{**row, "attempt": receipt["attempt"], "receipt": dict(source)} for row in events]
