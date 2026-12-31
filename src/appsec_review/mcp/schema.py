"""Machine-readable public MCP tool schema."""

from __future__ import annotations

from typing import Any

from .owasp import QUERY_TOOL_SCHEMA
from appsec_review.graph.contract import MAX_TOOL_DEPTH, MAX_TOOL_LIMIT, QUERY_CODE_GRAPH, Mode, SinkClass, SourceClass
from appsec_review.retrieval.index import INDEX_NAMES
from appsec_review.retrieval.model import EntityKind, RelationKind
from appsec_review.retrieval.neighborhood import (
    DIRECTIONS, INCLUDES, LANGUAGE_PATTERN, LIST_CODEQL_DATABASES, QUERY_CODEQL_NEIGHBORHOOD, SEED_PATTERN)
from appsec_review.retrieval.observations import OBSERVATION_CLASSES, REPORTED_SEVERITIES
from appsec_review.retrieval.precomputed import QUERY_SETS
from appsec_review.debug_symbols.contract import QUERY_TOOL, QueryMode
from appsec_review.retrieval.syntax import QUERY_SYNTAX, MODES, MAX_NAME_BYTES


IDENTITY = {"type": "string", "pattern": "^asr:[a-z][a-z0-9_]*:[0-9a-f]{64}$"}
RESOLVE_EVIDENCE_IDENTITY = {
    "type": "string",
    "pattern": "^asr:(evidence_artifact|finding_package|tool_observation):[0-9a-f]{64}$",
}
INDEX = {"type": "string", "enum": list(INDEX_NAMES)}
ENTITY_KIND = {"type": "string", "enum": [k.value for k in EntityKind]}
RELATION_KIND = {"type": "string", "enum": [r.value for r in RelationKind]}
_SARIF_PATH_NOTE = "; sarif_path accepts asr:tool_observation:... when non-blind"

TOOLS: tuple[dict[str, Any], ...] = (
    {"name": QUERY_TOOL,
     "description": "Query accepted build-bound DWARF/PDB evidence, not inferred call graphs. "
                    "Every mode requires an exact subject or artifact identity; address and coverage require "
                    "artifact_identity. Address is build-relative, unsigned and half-open. Source ranges accept "
                    "verified source identities; layouts enumerate an artifact or take an exact normalized type identity.",
     "inputSchema": {"type": "object", "additionalProperties": False, "required": ["mode"], "properties": {
         "mode": {"type": "string", "enum": [mode.value for mode in QueryMode]},
         "artifact_identity": IDENTITY, "subject": IDENTITY,
         "address": {"type": "integer", "minimum": 0, "maximum": 2**64 - 1},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "search", "description": "Full-text search accepted immutable evidence indexes.",
     "inputSchema": {"type": "object", "additionalProperties": False, "required": ["query"], "properties": {
         "query": {"type": "string", "minLength": 1, "maxLength": 4096},
         "indexes": {"type": "array", "items": INDEX, "uniqueItems": True},
         "kinds": {"type": "array", "items": ENTITY_KIND, "uniqueItems": True},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100}, "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "find",
     "description": "Find entities using exact structured filters. At least one filter "
                    "(identity, kind, name, or path; or locator in review cells) is required; "
                    "calling find with empty parameters or only indexes, limit, or cursor fails.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "identity": IDENTITY, "kind": ENTITY_KIND, "name": {"type": "string", "maxLength": 4096},
         "path": {"type": "string", "maxLength": 4096}, "indexes": {"type": "array", "items": INDEX, "uniqueItems": True},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100}, "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "read_excerpt", "description": "Read a hash-verified excerpt for an indexed source identity.",
     "inputSchema": {"type": "object", "additionalProperties": False, "required": ["identity"], "properties": {
         "identity": IDENTITY, "context_lines": {"type": "integer", "minimum": 0, "maximum": 20},
     }}},
    {"name": "trace", "description": "Traverse bounded typed relationships from one logical identity.",
     "inputSchema": {"type": "object", "additionalProperties": False, "required": ["identity"], "properties": {
         "identity": IDENTITY, "relations": {"type": "array", "items": RELATION_KIND, "uniqueItems": True},
         "depth": {"type": "integer", "minimum": 1, "maximum": 8},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
     }}},
    {"name": "resolve_evidence", "description": "Resolve an observation, evidence artifact, or finding package to supporting identities.",
     "inputSchema": {"type": "object", "additionalProperties": False, "required": ["identity"], "properties": {
         "identity": RESOLVE_EVIDENCE_IDENTITY, "limit": {"type": "integer", "minimum": 1, "maximum": 100},
     }}},
    {"name": "coverage", "description": "Report accepted-index producers, entity/relation counts, coverage, and gaps.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "indexes": {"type": "array", "items": INDEX, "uniqueItems": True},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "query_artifacts", "description": "Query accepted produced artifacts and linked indexed evidence by exact facets.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "artifact_identity": IDENTITY,
         "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
         "kind": ENTITY_KIND,
         "format": {"type": "string", "maxLength": 4096},
         "language": {"type": "string", "maxLength": 4096},
         "runtime": {"type": "string", "maxLength": 4096},
         "platform": {"type": "string", "maxLength": 4096},
         "architecture": {"type": "string", "maxLength": 4096},
         "build_unit": {"type": "string", "maxLength": 4096},
         "project": {"type": "string", "maxLength": 4096},
         "component": {"type": "string", "maxLength": 4096},
         "producing_build_action": IDENTITY,
         "package": {"type": "string", "maxLength": 4096},
         "purl": {"type": "string", "maxLength": 4096},
         "scanner": {"type": "string", "maxLength": 4096},
         "tool": {"type": "string", "maxLength": 4096},
         "coverage_status": {"type": "string", "enum": ["complete", "partial", "unavailable", "stale"]},
         "shard": {"type": "string", "pattern": "^[A-Za-z0-9_.-]{1,128}$"},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "query_build_security", "description": "Query accepted post-build security shards by exact scope.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "project": {"type": "string", "maxLength": 4096},
         "build_root": {"type": "string", "maxLength": 4096},
         "build_action": {"type": "string", "maxLength": 4096},
         "configuration": {"type": "string", "maxLength": 4096},
         "compile_unit": {"type": "string", "maxLength": 4096},
         "linked_artifact": {"type": "string", "maxLength": 4096},
         "producer": {"type": "string", "maxLength": 4096},
         "shard": {"type": "string", "maxLength": 128},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "query_ci_configuration", "description": "Query accepted CI observations and canonical findings by exact provider and hierarchy facets.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "provider": {"type": "string", "maxLength": 4096},
         "pipeline": {"type": "string", "maxLength": 4096},
         "workflow": {"type": "string", "maxLength": 4096},
         "stage": {"type": "string", "maxLength": 4096},
         "job": {"type": "string", "maxLength": 4096},
         "step": {"type": "string", "maxLength": 4096},
         "tool": {"type": "string", "maxLength": 4096},
         "rule": {"type": "string", "maxLength": 4096},
         "category": {"type": "string", "maxLength": 4096},
         "canonical_finding": {"type": "string", "maxLength": 4096},
         "shard": {"type": "string", "maxLength": 128},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "query_codeql", "description": "Query accepted CodeQL observations by exact language, scope, rule, and source facets.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "language": {"type": "string", "maxLength": 128},
         "source_language": {"type": "string", "maxLength": 128},
         "scope": {"type": "string", "maxLength": 128},
         "build_unit": {"type": "string", "maxLength": 128},
         "rule": {"type": "string", "maxLength": 4096},
         "level": {"type": "string", "maxLength": 128},
         "path": {"type": "string", "maxLength": 4096},
         "shard": {"type": "string", "pattern": "^codeql-[A-Za-z0-9_.-]{1,120}$"},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "query_change_context", "description": "Query accepted change-context review-priority records in rank order; they order review work and are never findings.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "scope": {"type": "string", "enum": ["file", "function", "component"]},
         "path": {"type": "string", "maxLength": 4096},
         "component": {"type": "string", "maxLength": 4096},
         "signal": {"type": "string", "enum": ["fast_review_change_count", "stale_approval_change_count",
                                               "unapproved_mainline_change_count", "off_hours_change_count",
                                               "pre_deployment_change_count", "sprawling_change_count",
                                               "repeated_repair_peak", "fix_on_fix_event_count",
                                               "untested_production_change_count",
                                               "lifetime_principal_author_share", "departed_dominant_owner"]},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "query_hotspots", "description": "Query accepted priority-index hotspots in rank order, including metrics and evidence links.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "scope": {"type": "string", "enum": ["file", "function"]},
         "path": {"type": "string", "maxLength": 4096},
         "min_score": {"type": "number", "minimum": 0, "maximum": 100},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "query_precomputed", "description": "Query accepted, hash-verified precomputed code facts by named set and exact subject; no analysis runs during retrieval.",
     "inputSchema": {"type": "object", "additionalProperties": False, "required": ["query_set"], "properties": {
         "query_set": {"type": "string", "enum": list(QUERY_SETS)},
         "subject": IDENTITY,
         "path": {"type": "string", "maxLength": 4096},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": QUERY_SYNTAX, "description": "Query precomputed syntax-only definitions, written calls, imports or identifier occurrences within one exact source-file or AST identity. Names and call targets are unresolved; results never establish semantic references or dataflow. No parsing or source-tree scanning runs during retrieval.",
     "inputSchema": {"type": "object", "additionalProperties": False, "required": ["mode", "subject"], "properties": {
         "mode": {"type": "string", "enum": list(MODES)},
         "subject": {"type": "string", "pattern": "^asr:(source_file|ast_node):[0-9a-f]{64}$"},
         "name": {"type": "string", "minLength": 1, "maxLength": MAX_NAME_BYTES},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": QUERY_CODE_GRAPH,
     "description": "Query accepted, hash-verified code-graph facts (calls, sinks, entry points, paths, guards, "
                    "ranges, summaries) by mode and exact subject identity; no analysis runs during retrieval and "
                    "every bound reached is a gap. "
                    "Subject kinds by mode: callers, callees, and summary require asr:symbol:...; "
                    'guards and ranges require asr:sink_site:... (call mode="sinks" on a symbol or source_file '
                    "first to list its sink_site IDs); paths accepts sink_site, entry_point, symbol, or source_file; "
                    "sinks and entry_points accept symbol, source_file, component, or review_unit"
                    f"{_SARIF_PATH_NOTE}. "
                    f"depth (1..max_depth, max {MAX_TOOL_DEPTH}) applies only to callers and callees "
                    "(omit depth on all other modes); sink_class applies only to sinks and paths; "
                    "source_class applies only to entry_points and paths.",
     "inputSchema": {"type": "object", "additionalProperties": False, "required": ["mode", "subject"], "properties": {
         "mode": {"type": "string", "enum": [mode.value for mode in Mode]},
         "subject": IDENTITY,
         "depth": {"type": "integer", "minimum": 1, "maximum": MAX_TOOL_DEPTH},
         "sink_class": {"type": "string", "enum": [value.value for value in SinkClass]},
         "source_class": {"type": "string", "enum": [value.value for value in SourceClass]},
         "limit": {"type": "integer", "minimum": 1, "maximum": MAX_TOOL_LIMIT},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": LIST_CODEQL_DATABASES, "description": "List the accepted CodeQL database cards (language, root, build unit, seeding mode and depth, seed ledger, coverage, gaps); pass a card's database identity to query_codeql_neighborhood. No analysis runs during retrieval.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "language": {"type": "string", "pattern": LANGUAGE_PATTERN},
         "limit": {"type": "integer", "minimum": 1, "maximum": MAX_TOOL_LIMIT},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": QUERY_CODEQL_NEIGHBORHOOD, "description": "Read the precomputed call closure around one seed, symbol or observation of one CodeQL database, with the requested fact families; outside the precomputed neighborhood, depth and frontier bounds are named gaps, never absence. No analysis runs during retrieval.",
     "inputSchema": {"type": "object", "additionalProperties": False, "required": ["database"], "properties": {
         "database": {"type": "string", "pattern": "^asr:codeql_database:[0-9a-f]{64}$"},
         "seed": {"type": "string", "pattern": SEED_PATTERN, "maxLength": 4096},
         "symbol": {"type": "string", "minLength": 1, "maxLength": 4096},
         "observation": {"type": "string", "pattern": "^asr:tool_observation:[0-9a-f]{64}$"},
         "direction": {"type": "string", "enum": list(DIRECTIONS)},
         "depth": {"type": "integer", "minimum": 0, "maximum": MAX_TOOL_DEPTH},
         "limit": {"type": "integer", "minimum": 1, "maximum": MAX_TOOL_LIMIT},
         "include": {"type": "array", "items": {"type": "string", "enum": list(INCLUDES)}, "uniqueItems": True,
                     "minItems": 1, "maxItems": len(INCLUDES)},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "query_observations", "description": "Filter accepted scanner observations by exact scanner, rule, normalized reported severity, suppression/duplicate state, source/artifact and location; returns native severity and the normalization rule. Tool observations are never confirmed findings; rule is the analyzer check, and seed (path:line), function, fix_it and min_trace_length select seeded Clang-Tidy / Clang Static Analyzer diagnostics.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "scanner": {"type": "string", "maxLength": 4096},
         "rule": {"type": "string", "maxLength": 4096},
         "severity": {"type": "string", "enum": list(REPORTED_SEVERITIES)},
         "observation_class": {"type": "string", "enum": list(OBSERVATION_CLASSES)},
         "suppressed": {"type": "boolean"},
         "duplicate": {"type": "boolean"},
         "source": IDENTITY,
         "artifact": IDENTITY,
         "path": {"type": "string", "maxLength": 4096},
         "start_line": {"type": "integer", "minimum": 1},
         "end_line": {"type": "integer", "minimum": 1},
         "shard": {"type": "string", "pattern": "^[A-Za-z0-9_.-]{1,128}$"},
         "seed": {"type": "string", "pattern": SEED_PATTERN, "maxLength": 4096},
         "function": {"type": "string", "minLength": 1, "maxLength": 4096},
         "fix_it": {"type": "boolean"},
         "min_trace_length": {"type": "integer", "minimum": 0, "maximum": 100000},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "query_dataset_inventory", "description": "Bounded catalog of the accepted dataset inventory: every dataset's disposition, query route, coverage and exception reason, the publication audit, and language/build-unit/input-source coverage cells.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "record_type": {"type": "string", "enum": ["dataset", "audit", "coverage_cell"]},
         "job": {"type": "string", "maxLength": 256},
         "family": {"type": "string", "maxLength": 256},
         "disposition": {"type": "string", "enum": ["indexed", "artifact_only", "protected", "unavailable"]},
         "coverage_state": {"type": "string", "enum": ["complete", "partial", "stale", "unavailable"]},
         "sensitivity": {"type": "string", "enum": ["public", "internal", "sensitive", "secret"]},
         "cell_type": {"type": "string", "enum": ["language", "build_unit", "producer_consumer", "input_source",
                                                  "query_set", "graph_follow_up", "fts_validation"]},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    QUERY_TOOL_SCHEMA,
    {"name": "query_cfg_function",
     "description": "Read indexed intra-procedural CFGs. Either item limit selects compact pages of one function "
                    "with block, branch, call, exit and edge summaries. Follow next_cursor with the same filters "
                    "and limits; the other item limit defaults to limit. Review cells always use compact pages.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "subject": {"type": "string", "pattern": "^asr:(source_file|ast_node):[0-9a-f]{64}$"},
         "function_name": {"type": "string", "minLength": 1, "maxLength": 256},
         "path": {"type": "string", "maxLength": 4096},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "block_limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "edge_limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "query_input_routes",
     "description": "Where outside input (network, ipc, file, command line, environment) enters the C/C++ builds and which "
                    "functions it is known to reach, worked out before the review. mode=entries lists the entry places; "
                    "mode=routes gives known routes from an entry place to a function, or the best one for each function of a file; "
                    "mode=reaches lists what the input of an entry place, a file or a function leads to, nearest first. Each step "
                    "says where it is called and whether it is exact or possible. folder keeps results below that folder. No "
                    "known route never means that input can't get there, and a route does not show which value arrives.",
     "inputSchema": {"type": "object", "additionalProperties": False, "required": ["mode"], "properties": {
         "mode": {"type": "string", "enum": ["entries", "routes", "reaches"]},
         "function_name": {"type": "string", "minLength": 1, "maxLength": 4096},
         "path": {"type": "string", "maxLength": 4096},
         "line": {"type": "integer", "minimum": 1},
         "folder": {"type": "string", "minLength": 1, "maxLength": 4096},
         "input_kind": {"type": "string", "enum": ["network", "ipc", "file", "command_line", "environment"]},
         "include_passed_on": {"type": "boolean"},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "query_guard_dominators",
     "description": "Return CFG branch guards and polarity dominating or enclosing a site.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "subject": {"type": "string", "pattern": "^asr:(source_file|ast_node):[0-9a-f]{64}$"},
         "path": {"type": "string", "maxLength": 4096},
         "line": {"type": "integer", "minimum": 1, "maximum": 10000000},
         "node_id": {"type": "string", "minLength": 1, "maxLength": 256},
         "polarity": {"type": "string", "minLength": 1, "maxLength": 64},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "query_cpg_slice",
     "description": "Compute a bounded backward or forward Alternate CPG slice from a criterion.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "criterion_node_id": {"type": "string", "minLength": 1, "maxLength": 256},
         "path": {"type": "string", "maxLength": 4096},
         "line": {"type": "integer", "minimum": 1, "maximum": 10000000},
         "function_name": {"type": "string", "minLength": 1, "maxLength": 256},
         "direction": {"type": "string", "enum": ["backward", "forward"]},
         "max_depth": {"type": "integer", "minimum": 1, "maximum": 16},
         "edge_kinds": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 64}, "uniqueItems": True},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "query_call_paths",
     "description": "Find bounded multi-hop Alternate CPG call paths toward sinks or callees.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "source": {"type": "string", "minLength": 1, "maxLength": 256},
         "sink": {"type": "string", "minLength": 1, "maxLength": 256},
         "sink_class": {"type": "string", "minLength": 1, "maxLength": 128},
         "entrypoint_only": {"type": "boolean"},
         "language": {"type": "string", "minLength": 1, "maxLength": 64},
         "max_hops": {"type": "integer", "minimum": 1, "maximum": 16},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "query_threat_boundaries",
     "description": "Query precomputed threat-model trust boundaries and crossing points.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "subject": IDENTITY,
         "path": {"type": "string", "maxLength": 4096},
         "boundary_id": {"type": "string", "minLength": 1, "maxLength": 256},
         "trust_level": {"type": "string", "minLength": 1, "maxLength": 64},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "query_owasp_gaps",
     "description": "Query precomputed OWASP control-assessment gaps by component or control.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "subject": IDENTITY,
         "component_id": {"type": "string", "minLength": 1, "maxLength": 256},
         "control_id": {"type": "string", "minLength": 1, "maxLength": 128},
         "status": {"type": "string", "minLength": 1, "maxLength": 64},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "query_doc_drift",
     "description": "Query documentation and OpenAPI specification-versus-handler drift records.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "subject": IDENTITY,
         "path": {"type": "string", "maxLength": 4096},
         "drift_kind": {"type": "string", "minLength": 1, "maxLength": 128},
         "severity": {"type": "string", "enum": list(REPORTED_SEVERITIES)},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "query_engineering_signals",
     "description": "Query engineering risk, hotspot, churn, or ownership signals.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "path": {"type": "string", "maxLength": 4096},
         "subject": IDENTITY,
         "signal_family": {"type": "string", "minLength": 1, "maxLength": 128},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "query_sca_reachability",
     "description": "Query dependency advisory and call-reachability records.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "subject": IDENTITY,
         "package": {"type": "string", "minLength": 1, "maxLength": 256},
         "advisory_id": {"type": "string", "minLength": 1, "maxLength": 128},
         "reachability_class": {"type": "string", "minLength": 1, "maxLength": 64},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
    {"name": "query_sanitizer_readiness",
     "description": "Query build-unit sanitizer and fuzzing readiness status.",
     "inputSchema": {"type": "object", "additionalProperties": False, "properties": {
         "build_unit": {"type": "string", "minLength": 1, "maxLength": 256},
         "sanitizer": {"type": "string", "minLength": 1, "maxLength": 64},
         "status": {"type": "string", "minLength": 1, "maxLength": 64},
         "limit": {"type": "integer", "minimum": 1, "maximum": 100},
         "cursor": {"type": "string", "maxLength": 4096},
     }}},
)
