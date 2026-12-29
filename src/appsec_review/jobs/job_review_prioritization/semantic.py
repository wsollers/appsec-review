"""Semgrep pattern evidence and CodeQL source-to-sink paths from accepted upstream jobs.

Semgrep contributes ``observed_syntax`` matches from the hash-pinned ``review-signals.yml`` pack.
CodeQL contributes ``verified_semantic_path`` records: the shortest SARIF code flow per
(rule, source, sink) of a path-problem result.  A CodeQL path is evidence that CodeQL's dataflow
model connects the two locations; it is not a confirmed vulnerability, and paths are never inferred
from co-location or import reachability.  An unavailable or failed producer is a named gap.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
import hashlib
import json
from pathlib import Path
from typing import Any

from .inputs import accepted_handoff, has_handoff, producer_entities, read_json
from .rules import OBSERVED, SEMANTIC


SEMGREP_MARKER = "appsec-review.review-signal."
# Every ranked file and function repeats its coverage gaps, so one item's copy must stay short.
MAX_ITEM_GAP_CHARS = 240
_RUN_LEVEL = "in this run's semantic evidence"
SEMGREP_CATEGORIES = frozenset({"ingress", "sink", "privilege_shift", "sensitive_wrapper", "state_mutation",
                                "custom_parsing", "public_api", "validator", "parser", "middleware"})
# Catalog language -> CodeQL extractor language covering it.
CODEQL_LANGUAGES = {"C": "cpp", "C++": "cpp", "C/C++": "cpp", "Java": "java", "C#": "csharp", "Go": "go",
                    "JavaScript": "javascript", "JSX": "javascript", "TypeScript": "javascript", "TSX": "javascript",
                    "Python": "python", "Rust": "rust", "Ruby": "ruby"}
_CODEQL_ALIASES = {
    **{k.lower(): v for k, v in CODEQL_LANGUAGES.items()},
    "c": "cpp", "cpp": "cpp", "c++": "cpp", "c/c++": "cpp",
    "java": "java", "csharp": "csharp", "c#": "csharp", "cs": "csharp",
    "go": "go", "golang": "go",
    "javascript": "javascript", "js": "javascript", "jsx": "javascript",
    "typescript": "javascript", "ts": "javascript", "tsx": "javascript",
    "python": "python", "py": "python",
    "rust": "rust", "rs": "rust",
    "ruby": "ruby", "rb": "ruby",
}


def _codeql_language(language: str | None) -> str | None:
    if not isinstance(language, str) or not language.strip():
        return None
    return CODEQL_LANGUAGES.get(language) or _CODEQL_ALIASES.get(language.strip().lower())


def _semgrep_pack(repository_root: Path) -> Mapping[str, Any]:
    try:
        lock = json.loads((repository_root / "rules" / "semgrep" / "rules.lock.json").read_text(encoding="utf-8"))
        return {"bundle": lock.get("bundle"), "sha256": lock["files"]["review-signals.yml"]["sha256"],
                "banned_sha256": lock["files"].get("banned-functions.yml", {}).get("sha256")}
    except (OSError, KeyError, ValueError):
        return {"verified": False}


def semgrep_signals(run_root: Path, repository_root: Path) -> dict[str, Any]:
    pack = _semgrep_pack(repository_root)
    if not has_handoff(run_root, "job_evidence_collection"):
        return {"status": "UNAVAILABLE", "signals": [], "pack": pack,
                "gaps": ["semgrep_review_signals_unavailable: evidence collection has no accepted handoff"]}
    handoff, handoff_sha = accepted_handoff(run_root, "job_evidence_collection")
    output = handoff.get("outputs", {}).get("evidence_publication.publish_handoff", {})
    document = read_json(run_root, output["artifact"])
    disposition = next((item for item in document.get("dispositions", ()) if item.get("tool_id") == "tool-semgrep"),
                       None)
    if disposition is None:
        return {"status": "UNAVAILABLE", "signals": [], "pack": pack, "handoff_sha256": handoff_sha,
                "gaps": ["semgrep_review_signals_unavailable: Semgrep was not planned for this target"]}
    gaps = [f"semgrep: {gap}" for gap in disposition.get("gaps", ())][:20]
    if disposition.get("terminal_status") not in {"SUCCEEDED", "PARTIAL"}:
        return {"status": "UNAVAILABLE", "signals": [], "pack": pack, "handoff_sha256": handoff_sha,
                "gaps": [f"semgrep_review_signals_unavailable: Semgrep disposition "
                         f"{disposition.get('terminal_status')}", *gaps]}
    signals = []
    for _shard, entity in producer_entities(run_root, output["index_manifest"], job="job_evidence_collection",
                                            kind="tool_observation", producer="tool-semgrep"):
        payload = entity["payload"]
        rule = str(payload.get("native_rule_id", ""))
        if SEMGREP_MARKER not in rule:
            continue
        rule = rule[rule.index(SEMGREP_MARKER):]
        parts = rule[len(SEMGREP_MARKER):].split(".")
        location = payload.get("location") or {}
        if not parts or parts[0] not in SEMGREP_CATEGORIES or not location.get("path"):
            gaps.append(f"semgrep review signal without category or location: {rule[:128]}")
            continue
        signals.append({
            "rule_id": rule, "rules": (
                f"semgrep-banned-functions@{pack.get('banned_sha256') or 'unverified'}"
                if ".cpp-banned-function-" in rule else
                f"semgrep-review-signals@{pack.get('sha256', 'unverified')}"),
            "producer": "semgrep", "basis": OBSERVED, "category": parts[0],
            "surface": parts[1] if len(parts) > 2 else parts[0], "path": location["path"],
            "file_sha256": location.get("source_sha256"), "start_line": int(location.get("start_line") or 1),
            "end_line": int(location.get("end_line") or location.get("start_line") or 1),
            "start_column": location.get("start_column"), "end_column": location.get("end_column"),
            "start_byte": location.get("start_byte"), "end_byte": location.get("end_byte"),
            "observation": entity["identity"],
            "function_id": None, "detail": {"message": str(payload.get("message") or "")[:512],
                                            "evidence_id": payload.get("evidence_id")},
        })
    return {"status": "PARTIAL" if gaps else "SUCCEEDED", "signals": signals, "pack": pack,
            "handoff_sha256": handoff_sha, "gaps": gaps}


def _flow_location(location: Mapping[str, Any]) -> dict[str, Any]:
    result = {key: location.get(key) for key in (
        "path", "file_sha256", "start_line", "end_line", "start_column", "end_column",
        "start_byte", "end_byte")}
    native = location.get("producer_location")
    if isinstance(native, Mapping):
        result["producer_location"] = dict(native)
        region = native.get("region")
        if isinstance(region, Mapping):
            # The SARIF normalizer defaults absent columns to 1 for display. Only an explicitly
            # reported column may be used as an exact point for function ownership.
            result["start_column"] = region.get("startColumn")
            result["end_column"] = region.get("endColumn")
            if "byteOffset" in region:
                result["start_byte"] = region["byteOffset"]
                if type(region["byteOffset"]) is int and type(region.get("byteLength")) is int:
                    result["end_byte"] = region["byteOffset"] + region["byteLength"]
    result["column_encoding"] = location.get("column_encoding") or (
        native.get("columnKind") if isinstance(native, Mapping) else None)
    return result


def codeql_paths(run_root: Path, *, limit: int, step_limit: int = 128) -> dict[str, Any]:
    if not has_handoff(run_root, "job_codeql_analysis"):
        return {"status": "UNAVAILABLE", "paths": [], "languages": {},
                "gaps": ["semantic_paths_unavailable: CodeQL analysis has no accepted handoff"]}
    handoff, handoff_sha = accepted_handoff(run_root, "job_codeql_analysis")
    outputs = handoff.get("outputs", {})
    output = outputs.get("acceptance.publish_handoff") or next(
        (val for key, val in sorted(outputs.items())
         if key.endswith(".acceptance.publish_handoff") and isinstance(val, Mapping)),
        {},
    )
    summary = read_json(run_root, output["artifact"])
    scopes = list(summary.get("scopes", ()))
    languages: dict[str, str] = {}
    gaps: list[str] = []
    scoped_reasons = {str(gap) for scope in scopes for gap in scope.get("gaps", ())}
    global_gaps = [f"semantic_paths_partial: {gap}" for gap in summary.get("gaps", ())
                   if str(gap) not in scoped_reasons]
    if not scopes:
        global_gaps.append("semantic_paths_unavailable: CodeQL scope coverage is missing")
    for scope in scopes:
        language = str(scope.get("language"))
        status = str(scope.get("terminal_status") or "UNAVAILABLE")
        previous = languages.get(language)
        languages[language] = status if previous in (None, status) else "PARTIAL"
        if status != "SUCCEEDED" or scope.get("gaps"):
            gaps.append(_scope_gap(scope))
        if scope.get("gaps"):
            languages[language] = "PARTIAL"
    gaps.extend(global_gaps)
    coverage = {"scopes": scopes, "global_gaps": global_gaps, "omitted_paths": {},
                "summary_artifact": dict(output["artifact"])}
    if not output.get("index_manifest"):
        return {"status": "UNAVAILABLE", "paths": [], "languages": languages, **coverage,
                "handoff_sha256": handoff_sha,
                "gaps": ["semantic_paths_unavailable: CodeQL published no index manifest", *gaps]}
    best: dict[tuple[str, str, str], dict[str, Any]] = {}
    merged_flows = 0
    for _shard, entity in producer_entities(run_root, output["index_manifest"], job="job_codeql_analysis",
                                            kind="tool_observation"):
        payload = entity["payload"]
        flows = [item for item in payload.get("flows", ()) if isinstance(item, Mapping)]
        groups: dict[Any, list[Mapping[str, Any]]] = {}
        for flow in flows:
            groups.setdefault((flow.get("code_flow"), flow.get("thread_flow")), []).append(flow)
        if any(None in key for key in groups) and len(flows) > 1:
            merged_flows += 1
        for flow_key, steps in groups.items():
            mapped = [step for step in sorted(steps, key=lambda item: int(item.get("ordinal", 0)))
                      if isinstance(step.get("location"), Mapping) and step["location"].get("path")]
            if len(mapped) < 2 or len(mapped) != len(steps):
                reason = f"semantic_path_locations_unavailable: {payload.get('rule_id')}"
                gaps.append(reason)
                global_gaps.append(reason)
                continue
            if len(mapped) > step_limit:
                reason = f"semantic_path_step_bound_reached: {payload.get('rule_id')} has {len(mapped)} steps"
                gaps.append(reason)
                for path in {step["location"]["path"] for step in mapped}:
                    coverage["omitted_paths"].setdefault(path, []).append(reason)
                continue
            mapped = [{**step, "location": _flow_location(step["location"])} for step in mapped]
            source, sink = mapped[0]["location"], mapped[-1]["location"]
            key = (str(payload.get("rule_id")),
                   f"{source['path']}:{source['start_line']}:{source.get('start_column')}:{source.get('start_byte')}",
                   f"{sink['path']}:{sink['start_line']}:{sink.get('start_column')}:{sink.get('start_byte')}")
            candidate = {
                "rule_id": str(payload.get("rule_id")), "rules": str(payload.get("query_identity")),
                "producer": "codeql", "basis": SEMANTIC, "category": "semantic_path", "surface": "dataflow",
                "language": payload.get("language"), "observation": entity["identity"], "steps": len(mapped),
                "code_flow": flow_key[0], "thread_flow": flow_key[1],
                "flow_steps": [{"ordinal": index, "message": str(step.get("message") or "")[:256],
                                "location": dict(step["location"])}
                               for index, step in enumerate(mapped)],
                "source": dict(source), "sink": dict(sink),
                "message": str(payload.get("message") or "")[:512],
            }
            current = best.get(key)
            if current is None or (candidate["steps"], candidate["observation"]) < (current["steps"],
                                                                                   current["observation"]):
                best[key] = candidate
    paths = sorted(best.values(), key=lambda item: (item["steps"], item["rule_id"], item["sink"]["path"],
                                                    item["sink"]["start_line"]))
    if merged_flows:
        reason = f"semantic_path_flow_boundaries_unavailable: {merged_flows} results lack code_flow indices"
        gaps.append(reason)
        global_gaps.append(reason)
    if len(paths) > limit:
        reason = f"semantic_paths_truncated: kept {limit} of {len(paths)} shortest paths"
        gaps.append(reason)
        for item in paths[limit:]:
            for path in {step["location"]["path"] for step in item["flow_steps"]}:
                coverage["omitted_paths"].setdefault(path, []).append(reason)
        paths = paths[:limit]
    for item in paths:
        item["path_id"] = "path-" + hashlib.sha256(json.dumps(
            [item["rule_id"], item["source"], item["sink"], item["code_flow"], item["thread_flow"],
             item["observation"]], sort_keys=True).encode()).hexdigest()[:24]
    return {"status": "PARTIAL" if gaps else "SUCCEEDED", "paths": paths, "languages": languages, **coverage,
            "handoff_sha256": handoff_sha, "gaps": gaps}


def _scope_gap(scope: Mapping[str, Any]) -> str:
    return (f"semantic_paths_partial: CodeQL {scope.get('language')} scope {scope.get('scope_id')} "
            f"root={scope.get('root')} build_unit={scope.get('build_unit_id')} "
            f"profile={scope.get('query_profile')} {scope.get('terminal_status') or 'UNAVAILABLE'}"
            + (": " + "; ".join(map(str, scope["gaps"])) if scope.get("gaps") else ""))


def _item_scope_gap(scope: Mapping[str, Any]) -> str:
    """The scope's gap as one ranked item carries it: long reason lists stay in the run-level evidence."""
    full = _scope_gap(scope)
    if len(full) <= MAX_ITEM_GAP_CHARS:
        return full
    return _scope_gap({**scope, "gaps": ()}) + f": {len(scope['gaps'])} reasons {_RUN_LEVEL}"


def _item_run_gaps(gaps: Iterable[Any]) -> list[str]:
    """Run-wide gaps as one ranked item carries them: one line per kind once they stop being short."""
    kinds: dict[str, list[str]] = {}
    for gap in dict.fromkeys(map(str, gaps)):
        kinds.setdefault(gap.split(":", 1)[0], []).append(gap)
    return [line for kind, found in kinds.items()
            for line in (found if sum(map(len, found)) <= MAX_ITEM_GAP_CHARS
                         else [f"{kind[:MAX_ITEM_GAP_CHARS]}: {len(found)} run-wide reasons {_RUN_LEVEL}"])]


def file_coverage(codeql: Mapping[str, Any], path: str, language: str,
                  build_unit_id: str | None = None) -> list[str]:
    """Missing/partial scope or omitted paths cannot establish a measured zero for this file."""
    if codeql.get("status") not in {"SUCCEEDED", "PARTIAL"}:
        return _item_run_gaps(codeql.get("gaps") or ("semantic_paths_unavailable",))
    matching = [scope for scope in codeql.get("scopes", ())
                if scope.get("language") == _codeql_language(language)
                and isinstance(scope.get("root"), str)
                and (scope["root"] in ("", ".") or path == scope["root"]
                     or path.startswith(scope["root"].rstrip("/") + "/"))
                and (build_unit_id is None or scope.get("build_unit_id") in (None, build_unit_id))]
    gaps = _item_run_gaps(codeql.get("global_gaps", ()))
    if not matching:
        gaps.append(f"semantic_paths_unavailable: no analyzed CodeQL scope covers {path}")
    gaps.extend(_item_scope_gap(scope) for scope in matching
                if scope.get("terminal_status") != "SUCCEEDED" or scope.get("gaps"))
    gaps.extend(codeql.get("omitted_paths", {}).get(path, ()))
    return list(dict.fromkeys(gaps))
