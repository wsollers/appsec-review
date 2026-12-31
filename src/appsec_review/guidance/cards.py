"""Bounded projections of admitted state, never a new source of retrieval authority."""
from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import json
from pathlib import PurePosixPath
import re
import time
from typing import TYPE_CHECKING, Any

from appsec_review.storage import canonical_json
from .fragments import GuidanceError

if TYPE_CHECKING:
    from appsec_review.review.capability import CellCapability

GrantPopulationLookup = Callable[[Any, "CellCapability"], Mapping[str, Any]]

CARD_SCHEMA = "appsec-review/capability-artifact-card/1"
REVIEWER_DIRECTORY = "appsec-review/reported-issue-evidence-directory/1"
REPORTED_ISSUE_TASKS = frozenset({("blue_team_refuter", "blue_control"), ("independent_verifier", "blind_verifier")})
# Application-enforced alternatives not expressed by ordinary required properties.
REVIEW_SELECTORS = {
    "expand": "exactly one of label, ref, files; offset pages files",
    "find": "at least one of identity, kind, name, locator; indexes, limit and cursor are not filters",
    "query_code_graph": (
        'callers/callees/summary require asr:symbol; guards/ranges require asr:sink_site '
        '(call mode="sinks" on symbol/source_file first); paths takes sink_site/entry_point/symbol/source_file; '
        "sinks/entry_points take symbol/source_file/component/review_unit; depth only on callers/callees; "
        "sink_class only on sinks/paths; source_class only on entry_points/paths"
    ),
    "query_codeql_neighborhood": "database plus exactly one of seed, symbol, observation",
    "query_debug_symbols": "exact subject or artifact_identity; coverage and address require artifact_identity",
    "query_cfg_function": "subject, function_name or locator",
    "query_input_routes": "mode routes and reaches need function_name or locator; input_kind and include_passed_on only with "
                          "mode entries; folder narrows any mode",
    "query_guard_dominators": "subject, locator or node_id; line identifies a site",
    "query_cpg_slice": "criterion_node_id, locator, line or function_name",
}
MAX_CARD_BYTES = 32768
MAX_ITEMS = 64
_SHA = re.compile(r"^[0-9a-f]{64}$")
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/+-]{0,255}$")
_PROTECTED = {"AGENTS.md", "CLAUDE.md"}
_LIMITS = ("max_queries", "max_turns", "page_size", "max_depth", "max_result_bytes",
           "max_input_tokens", "max_output_tokens", "min_requests_per_turn", "max_requests_per_turn",
           "max_source_lines", "max_window_lines", "max_calls", "min_documents", "max_documents",
           "max_request_bytes", "max_response_bytes", "max_text_chars", "max_list_items",
           "max_citations", "max_hypotheses", "max_observations", "max_claim_chars", "max_claims",
           "min_citations_per_claim", "max_citations_per_claim", "max_edits", "max_patch_files",
           "max_patch_bytes", "max_mission_chars", "max_proposals")
_REMAINING = ("remaining_queries", "remaining_turns", "final_required",
              "min_requests_this_turn", "max_requests_this_turn")
_OPEN_LISTS = ("open_lists", "continuations_only")
CITATIONS = {
    "review": "Use cell-local labels such as S1/K1, or already admitted asr:<kind>:<sha256> identities. "
              "Never invent a label, path citation, or another cell's reference.",
    "allowed_evidence_ref": "evidence_refs contains exact strings from allowed_evidence_refs.",
    "candidate_issue": "Answer for exactly the issue_id values of the request; name code only by the source labels and "
                       "line numbers it shows.",
    "comparison_span": "Cite only exact evidence_id, span index, line and quote from the supplied excerpts.",
    "brief_id": "Reference files, functions and entry points only by the F, N and E ids of the supplied brief; "
                "an id the brief does not list is refused. A plan orders hunting and establishes nothing.",
    "inventory_path_sha256": "need_evidence requests contain exactly path, sha256 and reason; copy the "
                             "path/hash pair from evidence_inventory. Recipes name admitted build-unit IDs.",
    "supplied_build_context": "No citation field is accepted. Explain the supplied diagnostics in reason; "
                             "use only admitted repair_options. A proposal is not a successful build.",
    "build_evidence_id": "Each evidence_ids entry is a supplied build_action_id, compile_unit_id, "
                         "artifact_id or artifact sha256; absent producers do not establish a result.",
    "candidate_path": "Copy only supplied candidate IDs and catalog/supporting paths. A catalog path "
                      "is context, not evidence that an unread file establishes a release.",
    "native_source_ref": "Each citations item is exactly {path, start_line, end_line, quote}. Copy a "
                         "supplied excerpt path, inclusive displayed lines and exact text from that span.",
    "poc_source_location": "Use the brief's labels and accepted declaration/source locations in the "
                           "specified answer fields; no invented functions, paths or executed-result claims.",
    "read_source_lines": "Each places item is exactly {path, start_line, end_line, why} and names lines of the "
                         "target that this conversation has already shown you.",
    "relation_id": "evidence_ids contains exact supplied relation_id strings, not source paths, "
                    "claim IDs, arbitrary hashes or the planner's argument.",
    "owasp_typed_reference": "Copy a complete accepted typed reference, including source_identity and "
                             "locator, from evidence or expansion. A source identity alone is not a citation.",
    "owasp_work_product": "Report only the current stage's public work product. Intermediate evidence IDs "
                          "refer to supplied records, not final decision citations.",
    "lead_fact": "Name a supplied lead_id exactly once; tool_fact is null or that lead's supplied "
                 "tool_fact id. Triage is prioritization, not a verified finding.",
    "cited_line": "Each claim cites a supplied excerpt as exactly {path, line} or a supplied deterministic "
                  "facet as exactly {assignment_id}. Values come from allowed_values; nothing else is evidence.",
    "modeled_symbol": "lean_imports and modeled_symbols name only modules and declarations present in the "
                      "supplied formalization package; unmodeled scope or missing specifications are reported "
                      "via disposition, never by inventing axioms or sorry.",
    "checked_source": "reason points at supplied excerpts as path:line. Source named in omitted was not "
                      "supplied and is evidence of nothing.",
    "finding_text": "reason says what the supplied text reports. There is no source to cite, and nothing outside "
                    "the text counts.",
    "modeled_function": "function_id names one supplied function, and assumptions answers every ID in that "
                        "function's answer_for. Expressions use only that function's parameters, its result and the supplied "
                        "memory facts. A finding that no supplied template answers is no_property.",
}


def _safe_id(value: Any) -> bool:
    return (isinstance(value, str) and bool(_ID.fullmatch(value)) and ".." not in value
            and not any(part in _PROTECTED or part.startswith(".") and part != "."
                        for part in PurePosixPath(value).parts)
            and not value.startswith(("http:", "https:", "file:", "ghp_", "github_pat_", "sk_live_")))


def _ids(values: Sequence[Any]) -> list[str]:
    return sorted({value for value in values if _safe_id(value)})


def _counts(value: Mapping[str, Any], keys: Sequence[str]) -> dict[str, int | bool]:
    return {key: value[key] for key in keys if key in value and (
        type(value[key]) is int and value[key] >= 0 or key == "final_required" and type(value[key]) is bool)}


def dataset(name: str, *, available: bool, authority: str = "context",
            producer: str | None = None, accepted_sha256: str | None = None) -> dict[str, Any]:
    if not _safe_id(name) or authority not in {"direct", "context", "provisional"}:
        raise GuidanceError("invalid card dataset")
    row: dict[str, Any] = {"name": name, "availability": "available" if available else "not_supplied",
                           "evidence_authority": authority, "producer": None, "accepted_sha256": None}
    if producer is not None:
        if not re.fullmatch(r"job_[a-z0-9_]+", producer):
            raise GuidanceError("invalid card producer identity")
        row["producer"] = producer
    if accepted_sha256 is not None:
        if not _SHA.fullmatch(accepted_sha256):
            raise GuidanceError("invalid card accepted identity")
        row["accepted_sha256"] = accepted_sha256
    return row


def seal_card(value: Mapping[str, Any], *, max_bytes: int = MAX_CARD_BYTES) -> dict[str, Any]:
    """Canonical order and hard byte cap. Never silently truncate a tool schema or grant."""
    card = json.loads(canonical_json(dict(value)))
    card.pop("sha256", None)
    card["sha256"] = hashlib.sha256(canonical_json(card)).hexdigest()
    if len(canonical_json(card)) > max_bytes:
        raise GuidanceError(f"Capability & Artifact Card exceeds its {max_bytes}-byte bound")
    return card


def verify_card(card: Mapping[str, Any]) -> dict[str, Any]:
    if card.get("schema") != CARD_SCHEMA or seal_card(card) != card:
        raise GuidanceError("Capability & Artifact Card identity changed")
    return dict(card)


def _bounded_card(card: dict[str, Any]) -> dict[str, Any]:
    # Keep complete operation schemas and one availability row per dataset. Additional identity
    # samples are optional presentation, never grants; omitted counts remain part of the hash.
    while len(canonical_json({**card, "sha256": "0" * 64})) > MAX_CARD_BYTES:
        scopes = [key for key in sorted(card["scope"], reverse=True)
                  if isinstance(card["scope"][key], list) and card["scope"][key]]
        duplicate = next((index for index in range(len(card["datasets"]) - 1, 0, -1)
                          if card["datasets"][index]["name"] == card["datasets"][index - 1]["name"]), None)
        if scopes:
            card["scope"][scopes[0]].pop()
        elif duplicate is not None:
            card["datasets"].pop(duplicate)
        else:
            raise GuidanceError("Capability & Artifact Card schemas exceed its byte bound")
        card["coverage"]["omitted_card_items"] += 1
    return seal_card(card)


def review_tool_catalog(tools: Sequence[str], *, lookup_page_size: int | None = None,
                        capability: Mapping[str, Any] | None = None,
                        scanner_blind: bool | None = None) -> list[dict[str, Any]]:
    from appsec_review.mcp.schema import TOOLS, _SARIF_PATH_NOTE
    from appsec_review.review.capability import (
        EXPAND_SCHEMA, EXPAND_TOOL, FORBIDDEN_PARAMETERS, LOCATOR_TOOLS, READ_SOURCE_SCHEMA,
        READ_SOURCE_TOOL, SCANNER_BLIND_FORBIDDEN_TOOLS, SITE_LOCATOR_TOOLS,
    )
    if scanner_blind is not None and type(scanner_blind) is not bool:
        raise GuidanceError("invalid scanner_blind flag")
    cap_blind = bool(capability and capability.get("scanner_blind"))
    if scanner_blind is False and cap_blind:
        raise GuidanceError("scanner-blind capability requires scanner-blind tool catalog")
    blind = bool(scanner_blind) or cap_blind
    by_name = {tool["name"]: tool for tool in TOOLS}
    locator = {"type": "object", "required": ["path", "line"],
               "properties": {"path": {"type": "string"}, "line": {"type": "integer", "minimum": 1}}}
    catalog = []
    for name in sorted(tools):
        if blind and name in SCANNER_BLIND_FORBIDDEN_TOOLS:
            continue
        if name == EXPAND_TOOL:
            catalog.append({"name": name, "parameters": EXPAND_SCHEMA, "description": (
                "More about one item you can already see: the labelled rows that bear on a label (a sink, guard, "
                "function, flow, call site), within your grant. Give exactly one of label, ref or files; files "
                "names a file listed under the package files and offset pages it.")})
        elif name == READ_SOURCE_TOOL:
            catalog.append({"name": name, "parameters": {**READ_SOURCE_SCHEMA, "properties": {
                **READ_SOURCE_SCHEMA["properties"], "locator": {"type": "object", "required": ["path"], "properties": {
                    **locator["properties"], "end_line": {"type": "integer", "minimum": 1},
                    "character": {"type": "integer", "minimum": 1}}}}}, "description": (
                "Read source with line numbers, from any file of the source snapshot. locator {path, line} gives the "
                "whole function around the line; {path, line, end_line} exactly those lines; {path} the file from its "
                "start. name gives the definition of a function or type in full and every line that uses the name "
                "(calls, reads, writes), each with its enclosing function; add locator {path} to keep to one file. "
                "Where an answer was cut, read_on is the locator that continues it; cut_lines lists lines that are too "
                "long to show whole, and {path, line, character} gives such a line from that character on. Works where "
                "the graph and syntax tools have nothing.")})
        elif name in by_name:
            schema = by_name[name]["inputSchema"]
            description = by_name[name].get("description", "")
            if blind:
                if name == "query_code_graph":
                    description = description.replace(_SARIF_PATH_NOTE, "")
                    mode_prop = schema["properties"]["mode"]
                    schema = {**schema, "properties": {
                        **schema["properties"],
                        "mode": {**mode_prop, "enum": [m for m in mode_prop["enum"] if m != "sarif_path"]},
                    }}
                elif name == "query_codeql_neighborhood":
                    description = description.replace("seed, symbol or observation", "seed or symbol")
                    schema = {**schema, "properties": {
                        k: v for k, v in schema["properties"].items() if k != "observation"
                    }}
                elif name == "resolve_evidence":
                    description = description.replace("observation, evidence artifact,", "evidence artifact")
                    id_prop = schema["properties"].get("identity", {})
                    if "pattern" in id_prop and "|tool_observation" in id_prop["pattern"]:
                        schema = {**schema, "properties": {
                            **schema["properties"],
                            "identity": {**id_prop, "pattern": id_prop["pattern"].replace("|tool_observation", "")},
                        }}
                props = schema.get("properties", {})
                if "kind" in props and "enum" in props["kind"] and "tool_observation" in props["kind"]["enum"]:
                    schema = {**schema, "properties": {
                        **props,
                        "kind": {**props["kind"], "enum": [k for k in props["kind"]["enum"] if k != "tool_observation"]},
                    }}
                    props = schema["properties"]
                if (
                    "kinds" in props
                    and isinstance(props["kinds"].get("items"), Mapping)
                    and "enum" in props["kinds"]["items"]
                    and "tool_observation" in props["kinds"]["items"]["enum"]
                ):
                    items_prop = props["kinds"]["items"]
                    schema = {**schema, "properties": {
                        **props,
                        "kinds": {**props["kinds"], "items": {
                            **items_prop,
                            "enum": [k for k in items_prop["enum"] if k != "tool_observation"],
                        }},
                    }}
            if name in LOCATOR_TOOLS:
                site = name in SITE_LOCATOR_TOOLS
                schema = {**schema, "properties": {**schema["properties"], "locator": locator if site else {
                    **locator, "required": ["path"]}}}
                description += (" Instead of a path, give locator {path, line} naming a file and line shown in the "
                                "package" + ("" if site else ", or {path} for the whole file")
                                + "; the application resolves it to identities in the package scope.")
            # The application fills every page with as many rows as fit, so a page size is not the worker's to choose.
            schema = {**schema, "properties": {k: v for k, v in schema["properties"].items() if k != "limit"}}
            catalog.append({"name": name, "description": description, "parameters": schema})
        else:
            raise GuidanceError("card names an unlisted review operation")
    if lookup_page_size is not None:
        if (capability is None or type(lookup_page_size) is not int
                or not 1 <= lookup_page_size <= capability["page_size"]):
            raise GuidanceError("invalid reviewer lookup page bound")
        for op in catalog:
            schema = op["parameters"]
            fields = {k: v for k, v in schema["properties"].items() if k not in FORBIDDEN_PARAMETERS}
            if "indexes" in fields:
                fields["indexes"] = {**fields["indexes"], "items": {**fields["indexes"]["items"],
                                     "enum": list(capability["indexes"])}}
            if "depth" in fields:
                fields["depth"] = {**fields["depth"], "maximum": min(fields["depth"]["maximum"], capability["max_depth"])}
            if op["name"] == "query_debug_symbols" and "graph" not in capability["indexes"]:
                fields["mode"] = {**fields["mode"], "enum": [m for m in fields["mode"]["enum"] if m != "graph_links"]}
            op["parameters"] = {**schema, "properties": fields}
            if selectors := REVIEW_SELECTORS.get(op["name"]):
                if blind and op["name"] == "query_codeql_neighborhood":
                    selectors = "database plus exactly one of seed, symbol"
                op["selectors"] = selectors
    return catalog


# These are read routes, not grants. Each selector mirrors the corresponding retrieval
# reader's index and producer/shard discriminator. Counts refer to backing rows, not
# matching results for a particular argument, completeness, or confirmed findings.
@dataclass(frozen=True)
class _Source:
    index: str
    kinds: tuple[str, ...] = ()
    job: str = ""
    producer_kind: str = ""
    query_set: str = ""
    shard_prefix: str = ""
    projection: str = ""
    shard: str = ""

    def accepts(self, row: Mapping[str, Any]) -> bool:
        producer = row["producer"]
        return ((not self.job or producer.get("job") == self.job)
                and (not self.producer_kind or producer.get("kind") == self.producer_kind)
                and (not self.query_set or producer.get("query_set") == self.query_set)
                and (not self.shard_prefix or row["shard_id"].startswith(self.shard_prefix))
                and (not self.shard or row["shard_id"] == self.shard))

    def count(self, row: Mapping[str, Any]) -> int | None:
        if self.projection:
            return row.get("projection_counts", {}).get(self.projection)
        if self.kinds:
            counts = row.get("kind_counts")
            return sum(counts.get(kind, 0) for kind in self.kinds) if counts is not None else None
        return row.get("entity_count")


_TREE = "job_tree_sitter_ast"
_GRAPH_KINDS = ("sink_site", "range_fact", "guard_fact", "call_site", "entry_point", "dataflow_path", "flow_summary")
_DATASETS = {
    "source": (_Source("source", ("source_file", "source_span")),),
    "syntax": (_Source("analysis", job=_TREE, projection="syntax"),),
    "cfg": (_Source("analysis", job=_TREE, projection="cfg_function"),),
    "alternate_cpg": (_Source("analysis", shard="alternate-cpg"), _Source("analysis", producer_kind="alternate_cpg")),
    "code_graph": (_Source("graph", _GRAPH_KINDS),),
    "codeql_databases": (_Source("graph", ("codeql_database",), producer_kind="codeql_database"),),
    "codeql_observations": (_Source("observations", ("tool_observation",), shard_prefix="codeql-"),),
    "scanner_observations": (_Source("observations", ("tool_observation",)),),
    "artifacts": (_Source("artifacts"),),
    "build_security": (_Source("build_security"),),
    "ci_configuration": tuple(_Source(index, shard_prefix="ci_") for index in ("observations", "evidence")),
    "debug_symbols": (_Source("debug_symbols"),),
    "binary": (_Source("binary", ("binary_function", "binary_call_site", "binary_import", "binary_string")),),
    "change_context": (_Source("history", ("change_context_signal",), shard_prefix="change-context"),),
    "hotspots": (_Source("priority", ("priority_item",)),),
    "precomputed": (_Source("precomputed", ("precomputed_fact",)),),
    "dataset_inventory": (_Source("inventory"),),
    "threat_boundaries": (_Source("precomputed", ("precomputed_fact",), query_set="threat_boundaries"),),
    "control_evidence": (_Source("precomputed", ("precomputed_fact",), query_set="control_evidence"),),
    "document_context": (_Source("precomputed", ("precomputed_fact",), query_set="document_context"),
                         _Source("observations", job="job_document_issue_analysis"),
                         _Source("observations", shard_prefix="document")),
    "engineering_signals": (_Source("history"), _Source("priority"),
                            _Source("precomputed", query_set="history_context"),
                            *(_Source(index, job=job) for index in ("analysis", "observations", "evidence")
                              for job in ("job_test_coverage", "job_profile_data"))),
    "dependency_advisories": (_Source("precomputed", query_set="dependency_advisories"),
                              *(_Source(index, job="job_dependency_intelligence")
                                for index in ("components", "observations", "inventory"))),
    "sanitizer_readiness": tuple(_Source(index, projection="sanitizer_readiness")
                                for index in ("build_security", "inventory")),
}
# Datasets that another job's index serves, not a shard of the review index: name and the index its places come from.
_FILE_DATASETS = {"input_routes": "source"}
_TOOL_DATASET = {
    "read_excerpt": "source", "query_syntax": "syntax", "query_cfg_function": "cfg",
    "query_guard_dominators": "cfg", "query_cpg_slice": "alternate_cpg", "query_call_paths": "alternate_cpg",
    "query_code_graph": "code_graph", "list_codeql_databases": "codeql_databases",
    "query_codeql_neighborhood": "codeql_databases", "query_codeql": "codeql_observations",
    "query_observations": "scanner_observations", "query_artifacts": "artifacts",
    "query_build_security": "build_security", "query_ci_configuration": "ci_configuration",
    "query_debug_symbols": "debug_symbols", "query_input_routes": "input_routes",
    "query_change_context": "change_context", "query_hotspots": "hotspots",
    "query_dataset_inventory": "dataset_inventory", "query_precomputed": "precomputed",
    "query_threat_boundaries": "threat_boundaries", "query_owasp_gaps": "control_evidence",
    "query_doc_drift": "document_context", "query_engineering_signals": "engineering_signals",
    "query_sca_reachability": "dependency_advisories", "query_sanitizer_readiness": "sanitizer_readiness",
}


def _digest(value: Any) -> str:
    return hashlib.sha256(canonical_json(value)).hexdigest()


def catalog_digest(catalog: Sequence[Mapping[str, Any]]) -> str:
    return _digest(catalog)


def review_population(core: Any, indexes: Sequence[str], *, job_id: str = "guidance_admission",
                      index_families: bool = False) -> dict[str, dict[str, Any]]:
    """Verified run-local backing populations. A missing measurement is not a zero count."""
    admitted = set(indexes)
    from appsec_review.retrieval.core import retrieval_caller
    with retrieval_caller(job_id=job_id, caller_kind="admission_population"):
        inventory = core.dataset_inventory(sorted(admitted)) if admitted and hasattr(core, "dataset_inventory") else {}
    populations = {}
    selectors_by_family = {**_DATASETS, "indexed_entities": tuple(_Source(i) for i in sorted(admitted))}
    if index_families:
        # Also account for accepted kinds served by generic lookup alone (e.g. build/compile_unit).
        selectors_by_family.update({f"index/{i}": (_Source(i),) for i in sorted(admitted)})
    for name, selectors in selectors_by_family.items():
        sources = [s for s in selectors if s.index in admitted]
        matches = {(s.index, row["shard_id"]): (row, s.count(row)) for s in sources
                   for row in inventory.get(s.index, ()) if s.accepts(row)}
        bindings = [(index, shard, row["sha256"]) for (index, shard), (row, _) in sorted(matches.items())]
        unknown = any(s.index not in inventory for s in sources) or any(n is None for _, n in matches.values())
        count = sum(n for _, n in matches.values() if n is not None)
        gap_count = sum(len(row["coverage_gaps"]) for row, _ in matches.values())
        state, reason = (
            ("not_admitted", "index_not_admitted") if not sources else
            ("partial", "population_unknown") if unknown else
            ("partial", "producer_coverage_gap") if gap_count else
            ("unavailable", "no_accepted_shard") if not bindings else
            ("unavailable", "no_backing_rows") if count == 0 else ("available", None))
        producers = {row["producer"].get("job") for row, _ in matches.values()}
        producer = next(iter(producers)) if len(producers) == 1 else None
        populations[name] = {
            "name": name, "availability": state, "evidence_authority": "direct" if name == "source" else "context",
            "row_count": None if unknown or not sources else count, "known_row_count": count,
            "shard_count": len(bindings), "coverage_gap_count": gap_count, "gap": reason,
            "producer": producer if isinstance(producer, str) and re.fullmatch(r"job_[a-z0-9_]+", producer) else None,
            "accepted_sha256": bindings[0][2] if len(bindings) == 1 else None,
            "bindings_sha256": _digest(bindings) if bindings else None,
        }
        if name.startswith("index/"):
            from appsec_review.retrieval.model import EntityKind
            counts = [row.get("kind_counts") for row, _ in matches.values()]
            populations[name]["find_kinds"] = sorted({EntityKind(k).value for c in counts if c is not None
                                                      for k, n in c.items() if n > 0})
            populations[name]["kinds_measured"] = not unknown and all(c is not None for c in counts)
            populations[name]["known_producers"] = sorted(p for p in producers if isinstance(p, str)
                                                         and re.fullmatch(r"job_[a-z0-9_]+", p))
    if ("precomputed" in admitted
            and populations.get("control_evidence", {}).get("known_row_count", 0) == 0
            and hasattr(core, "_load_sealed_owasp_control_gaps")):
        sealed = core.run_read(f"{__name__}:_sealed_control_gaps")
        if sealed is not None:
            sealed_rows, sealed_gaps = sealed
            if sealed_rows:
                ce = populations["control_evidence"]
                ce["row_count"] = len(sealed_rows)
                ce["known_row_count"] = len(sealed_rows)
                ce["coverage_gap_count"] = len(sealed_gaps)
                ce["availability"] = "partial" if sealed_gaps else "available"
                ce["gap"] = "producer_coverage_gap" if sealed_gaps else None
                ce["producer"] = "job_owasp_control_assessment"
    populations["input_routes"] = _input_routes(core, bool(admitted))
    return populations


def _input_routes(core: Any, admitted: bool) -> dict[str, Any]:
    """The row of the index of outside-input routes. It is no shard of the review index: another job makes it."""
    found = (core.run_read(f"{__name__}:_input_route_population") if admitted and hasattr(core, "run_read") else
             {"count": 0, "builds": 0, "gaps": 0, "reason": None, "sha256": None})
    state, reason = (("not_admitted", "index_not_admitted") if not admitted else
                     ("unavailable", "no_accepted_shard") if not found["builds"] else
                     ("partial", "producer_coverage_gap") if found["gaps"] else
                     ("unavailable", "no_backing_rows") if not found["count"] else ("available", None))
    return {"name": "input_routes", "availability": state, "evidence_authority": "context",
            "row_count": found["count"] if admitted else None, "known_row_count": found["count"], "shard_count": found["builds"],
            "coverage_gap_count": found["gaps"], "gap": reason, "producer": "job_input_route_index" if found["builds"] else None,
            "accepted_sha256": found["sha256"], "bindings_sha256": _digest([found["sha256"]]) if found["sha256"] else None}


def _input_route_population(core: Any) -> dict[str, Any]:
    from appsec_review.retrieval.input_routes import population
    return population(core)


def _sealed_control_gaps(core: Any) -> Any:
    return core._load_sealed_owasp_control_gaps(time.monotonic() + 5.0)


def populated_review_tools(candidates: Sequence[str], indexes: Sequence[str], population: Mapping[str, Any]
                           ) -> tuple[str, ...]:
    """Only narrow the caller's role allowlist; the capability still enforces every request."""
    from appsec_review.review.capability import SCANNER_BLIND_FORBIDDEN_INDEXES, TOOL_INDEXES, tool_has_granted_index
    scanner_blind = not bool(set(indexes) & SCANNER_BLIND_FORBIDDEN_INDEXES)
    generic = {"expand", "read_source", "find", "search", "trace", "resolve_evidence"}
    return tuple(sorted(tool for tool in set(candidates)
                        if (tool not in TOOL_INDEXES or tool_has_granted_index(tool, indexes, scanner_blind=scanner_blind))
                        and (tool == "coverage" and bool(indexes) or
                             population[_TOOL_DATASET.get(tool, "indexed_entities")]["known_row_count"] > 0
                             and (tool in generic or tool in _TOOL_DATASET))))


def review_query_sources(tools: Sequence[str], population: Mapping[str, Any]) -> tuple[str, ...]:
    """Distinct graph/structural routes usable by this role, never inferred from worker text."""
    from .skills import REVIEW_QUERY_DATASETS
    return tuple(sorted({source for name in tools if (source := _TOOL_DATASET.get(name)) in REVIEW_QUERY_DATASETS
                         and population[source]["known_row_count"] > 0}))


def review_admission(core: Any, capability: Any, *, job_id: str = "guidance_admission",
                     reviewer_directory: bool = False, grant_population: GrantPopulationLookup | None = None
                     ) -> dict[str, Any]:
    capability.verify()
    if core.manifest_sha256 != capability.manifest_sha256:
        raise GuidanceError("card manifest differs from the issued capability")
    if reviewer_directory and (capability.scanner_blind or capability.role not in {r for r, _ in REPORTED_ISSUE_TASKS}):
        raise GuidanceError("reported-issue directory is not available to this capability")
    if grant_population is not None:
        population = grant_population(core, capability)
        if not reviewer_directory:
            population = {name: row for name, row in population.items() if not name.startswith("index/")}
    else:
        population = review_population(core, capability.indexes, job_id=job_id, index_families=reviewer_directory)
    # This is an attribution lookup, not the availability decision. A miss cannot certify
    # the absence of a dataset. Retain each checked response's own qualification in the hash.
    seeds = sorted(capability.entities)[:MAX_ITEMS]
    receipts = {}
    if seeds and capability.indexes and hasattr(core, "resolve_identities"):
        cache = getattr(core, "_admission_seed_receipt_cache", None)
        cache_lock = getattr(core, "_admission_seed_receipt_lock", None)
        if cache is None:
            import threading as _threading
            cache = {}
            cache_lock = _threading.Lock()
            try:
                setattr(core, "_admission_seed_receipt_cache", cache)
                setattr(core, "_admission_seed_receipt_lock", cache_lock)
            except AttributeError:
                cache = None
        idx_key = (core.manifest_sha256, tuple(capability.indexes))
        missing_seeds: list[str] = []
        if cache is not None and cache_lock is not None:
            with cache_lock:
                for eid in seeds:
                    hit = cache.get((idx_key, eid))
                    if hit is not None:
                        receipts[eid] = dict(hit)
                    else:
                        missing_seeds.append(eid)
        else:
            missing_seeds = list(seeds)
        if missing_seeds:
            from appsec_review.retrieval.core import retrieval_caller
            with retrieval_caller(job_id=job_id, caller_kind="admission_population"):
                resolved = core.resolve_identities(missing_seeds, indexes=capability.indexes)
            newly_computed: dict[str, dict[str, Any]] = {}
            for eid in missing_seeds:
                response = resolved[eid]
                rows = response["results"]
                if rows and rows[0]["identity"] != eid:
                    raise GuidanceError("seed attribution returned a different entity")
                found = rows[0] if rows else None
                binding = None
                if found:
                    shards = [shard for shard in response["indexes"] if (shard["name"], shard["shard_id"]) ==
                              (found["index"], found["shard_id"])]
                    if len(shards) != 1 or found["index"] not in capability.indexes:
                        raise GuidanceError("seed attribution has no unique admitted shard")
                    binding = shards[0]["sha256"]
                rec = {"status": response["status"], "shard_sha256": binding,
                       "content_sha256": _digest(found) if found else None,
                       "truncated": response["truncated"], "coverage_gap_count": len(response["coverage_gaps"]),
                       "coverage_gaps_sha256": _digest(response["coverage_gaps"])}
                receipts[eid] = rec
                newly_computed[eid] = rec
            if cache is not None and cache_lock is not None and newly_computed:
                with cache_lock:
                    if len(cache) > 65536:
                        cache.clear()
                    for eid, rec in newly_computed.items():
                        cache[(idx_key, eid)] = dict(rec)
        receipts = {eid: receipts[eid] for eid in seeds}
    directory = {}
    if reviewer_directory:
        limits = getattr(core, "limits", None)
        directory = {"reviewer_directory": REVIEWER_DIRECTORY,
                     "lookup_page_size": min(capability.page_size, getattr(limits, "max_results", capability.page_size))}
    return {**directory, "datasets": list(population.values()), "manifest_sha256": capability.manifest_sha256,
            "package_sha256": capability.package_sha256, "seed_receipts": receipts,
            "seed_receipts_sha256": _digest(receipts),
            "producer_lookup_omitted": len(capability.entities) - len(receipts)}


def _population_row(raw: Mapping[str, Any], index_names: Sequence[str] = ()) -> dict[str, Any]:
    name = raw["name"]
    state = raw["availability"]
    if (name not in {*_DATASETS, *_FILE_DATASETS, "indexed_entities", *(f"index/{i}" for i in index_names)}
            or state not in {"available", "unavailable", "not_admitted", "partial"}):
        raise GuidanceError("invalid review dataset state")
    row = dataset(name, available=False, authority=raw["evidence_authority"], producer=raw.get("producer"),
                  accepted_sha256=raw.get("accepted_sha256"))
    row["availability"] = state
    bindings = raw["bindings_sha256"]
    if bindings is not None and not _SHA.fullmatch(str(bindings)):
        raise GuidanceError("invalid review shard-set digest")
    row["bindings_sha256"] = bindings
    for key in ("row_count", "known_row_count", "shard_count", "coverage_gap_count"):
        value = raw[key]
        if (value is not None or key != "row_count") and (type(value) is not int or value < 0):
            raise GuidanceError("invalid review dataset count")
        row[key] = value
    if raw["gap"] not in {None, "index_not_admitted", "population_unknown", "producer_coverage_gap",
                           "no_accepted_shard", "no_backing_rows"}:
        raise GuidanceError("invalid review dataset gap")
    row["gap"] = raw["gap"]
    if name.startswith("index/"):
        from appsec_review.retrieval.model import EntityKind
        row["find_kinds"] = sorted({EntityKind(k).value for k in raw["find_kinds"]})
        if type(raw["kinds_measured"]) is not bool:
            raise GuidanceError("invalid index kind measurement")
        row["kinds_measured"] = raw["kinds_measured"]
        producers = raw["known_producers"]
        if not all(isinstance(p, str) and re.fullmatch(r"job_[a-z0-9_]+", p) for p in producers):
            raise GuidanceError("invalid index producer")
        row["known_producers"] = sorted(set(producers))
    return row


def _reviewer_rows(raw_rows: Sequence[Mapping[str, Any]], tools: set[str], indexes: Sequence[str]
                   ) -> list[dict[str, Any]]:
    """Join backing populations and *issued* routes; generic lookups address indices, not specialized projections."""
    from appsec_review.review.capability import INDEX_PARAMETER_TOOLS
    expected = {*_DATASETS, *_FILE_DATASETS, "indexed_entities", *(f"index/{i}" for i in indexes)}
    if len(raw_rows) != len(expected) or {r["name"] for r in raw_rows} != expected:
        raise GuidanceError("incomplete reviewer evidence directory")
    rows = []
    for raw in raw_rows:
        row = _population_row(raw, indexes)
        name = row["name"]
        if name.startswith("index/"):
            row["operations"] = sorted(tools & INDEX_PARAMETER_TOOLS)
        elif name == "indexed_entities":
            row["operations"] = sorted(tools - _TOOL_DATASET.keys())
        elif name in _FILE_DATASETS:
            if _FILE_DATASETS[name] not in indexes:
                continue
            row["indexes"] = [_FILE_DATASETS[name]]
            row["operations"] = sorted(t for t in tools if _TOOL_DATASET.get(t) == name)
        else:
            scope = sorted({s.index for s in _DATASETS[name]} & set(indexes))
            if not scope:
                continue
            row["indexes"] = scope
            row["operations"] = sorted(t for t in tools if _TOOL_DATASET.get(t) == name)
        rows.append(row)
    return rows


def _operation(name: str, properties: Mapping[str, Any], required: Sequence[str]) -> dict[str, Any]:
    return {"name": name, "parameters": {"type": "object", "additionalProperties": False,
            "required": list(required), "properties": dict(properties)}}


def request_card(request: Any) -> dict[str, Any]:
    """Select only known request fields; target text and opaque metadata are never traversed."""
    is_review = hasattr(request, "task_input")
    task = request.task_input if is_review else request.summary
    capability = task.get("capability", {}) if is_review else {}
    protocol = task.get("turn_protocol", {}) if is_review else {}
    admission = task.get("artifact_admission", {})
    scope: dict[str, Any] = {}
    rows: list[dict[str, Any]] = []
    operations: list[Mapping[str, Any]] = []
    citation = "review"
    omissions = 0
    gaps = 0
    catalog_sha = None
    directory = None

    def scope_ids(key: str, values: Sequence[Any]) -> None:
        nonlocal omissions
        selected = _ids(values)
        scope[key] = selected[:MAX_ITEMS]
        omissions += max(0, len(selected) - MAX_ITEMS)

    def scope_files(values: Sequence[Any]) -> None:
        nonlocal omissions
        selected = sorted({(row["path"], row["sha256"]) for row in values if isinstance(row, Mapping)
                           and _safe_id(row.get("path")) and _SHA.fullmatch(str(row.get("sha256", "")))})
        scope["file_identities"] = [{"path": path, "sha256": sha} for path, sha in selected[:MAX_ITEMS]]
        omissions += max(0, len(selected) - MAX_ITEMS)

    if is_review:
        from .workers import REVIEW_DISPATCHED, WORKBENCH_DISPATCHED
        if request.role == "bounded_comparator":
            if (request.schema != "appsec-review/bounded-comparison-answer/1" or request.transcript
                    or set(task) != {"task", "question", "evidence", "capability_limits"}
                    or task["task"] != "compare_approved_question"
                    or task["capability_limits"] != {"max_queries": 0, "max_turns": 1}):
                raise GuidanceError("bounded comparator requires one final-only source comparison")
            citation = "comparison_span"
            rows = [dataset("approved_source_excerpts", available=bool(task["evidence"]), authority="direct")]
        elif request.role in REVIEW_DISPATCHED and request.role not in {
                "lead_triager", "hunt_planner", "pre_vetting_scorer"}:
            from appsec_review.review.capability import IN_PROCESS_TOOLS
            granted = set(capability.get("tools", ()))
            page = admission.get("lookup_page_size") if "reviewer_directory" in admission else None
            expected = {item["name"]: item for item in review_tool_catalog(sorted(granted), lookup_page_size=page,
                                                                          capability=capability)}
            catalog = protocol.get("tool_catalog", ())
            for operation in catalog:
                if operation["name"] not in granted or operation["name"] not in IN_PROCESS_TOOLS:
                    raise GuidanceError("card operation is not granted to the review cell")
                if operation != expected[operation["name"]]:
                    raise GuidanceError("card operation differs from the exact tool catalog")
            if sorted(row["name"] for row in catalog) != sorted(granted):
                raise GuidanceError("review catalog must identify every granted operation exactly once")
            catalog_sha = catalog_digest(catalog)
            if "reviewer_directory" in admission:
                if (admission["reviewer_directory"] != REVIEWER_DIRECTORY or
                        (request.role, task.get("task")) not in REPORTED_ISSUE_TASKS):
                    raise GuidanceError("invalid reported-issue directory selection")
                if page is None:
                    raise GuidanceError("missing reviewer lookup page bound")
                rows = _reviewer_rows(admission["datasets"], granted, capability["indexes"])
                directory = {
                    "schema": REVIEWER_DIRECTORY,
                    "scope": ("Accepted read view" if capability.get("read_view_sha256") else "Package entity scope"),
                    "use": "The labelled package may be sufficient. Choose the question, lookup or final answer. "
                           "Each index/ row covers one admitted index; named families are overlapping projections. "
                           "Operations are granted routes, not guaranteed matches. Counts are for admitted shards "
                           "before entity and query filters. A binding hash or producer is not proof of a fact.",
                    "paging": "A page of a lookup holds as many rows as fit. Continue only with its returned "
                              "next_cursor, same tool and filters; that costs no query. "
                              "list_complete true means nothing is left. "
                              "If truncated without a cursor, narrow the request or record the gap.",
                    "citation": "Cite the actual package or returned row's cell-local label in cites for the predicate. "
                                "A complete empty lookup means no match for that filter and scope. Partial, unknown, "
                                "withheld, truncated or unavailable evidence leaves a gap; independent families "
                                "remain usable. A directory row is never a citation.",
                }
                if "find" in granted:
                    directory["find"] = ("Use an exact identity, name, measured kind from index/<index>.find_kinds, "
                                         "or locator {path,line} from the package ({path} alone is the whole "
                                         "file). indexes and cursor are "
                                         "not filters. Use the resulting identity to address the row.")
                if "read_excerpt" in granted:
                    directory["body"] = ("For a relevant definition with a resolving source location, send "
                                         "read_excerpt with its exact identity (not a label or path). Read the "
                                         "returned excerpt and its line range; a declaration, name or clipped body "
                                         "does not establish the missing behavior.")
                if "expand" in granted:
                    directory["expand"] = ("Use one displayed label or ref, or one file listed in package.files. "
                                           "Page a listed file using its returned next_offset as offset.")
            else:
                rows = [_population_row(row) for row in admission.get("datasets", ())]
            for key in ("manifest_sha256", "package_sha256", "seed_receipts_sha256"):
                if _SHA.fullmatch(str(admission.get(key, ""))):
                    scope[key] = admission[key]
            for key in ("capability_sha256", "read_view_sha256"):
                if _SHA.fullmatch(str(capability.get(key, ""))):
                    scope[key] = capability[key]
            for key in ("entities", "entity_prefixes", "graph_scopes", "indexes"):
                values = sorted(set(capability.get(key, ())))
                scope[key + "_count"] = len(values)
                scope[key + "_sha256"] = _digest(values)
            omissions += sum(int(admission.get(key, 0)) for key in
                             ("producer_lookup_omitted", "dataset_rows_omitted"))
            gaps = int(admission.get("material_gap_count", 0))
            omissions += sum(value for value in admission.get("view_omitted", {}).values()
                             if type(value) is int and value >= 0)
        elif request.role == "hunt_planner":
            # The planner reads one bounded attack-surface brief (review/hunt_plan.py): paths, names, lines and
            # counts from accepted indices under short ids. It cites those ids; it retrieves nothing.
            citation = "brief_id"
            brief = task.get("brief", {}) if isinstance(task.get("brief"), Mapping) else {}
            scope_ids("paths", [row.get("path") for row in brief.get("files", ()) if isinstance(row, Mapping)])
            rows = [dataset("attack_surface_brief", available=bool(brief.get("files")), authority="context")]
            gaps = len(brief.get("gaps", ()))
        elif request.role == "lead_triager":
            citation = "lead_fact"
            scope_ids("lead_ids", [row.get("lead_id") for row in task.get("findings", ())])
            rows = [dataset("lead_excerpts", available=bool(task.get("findings")), authority="provisional")]
        elif request.role == "pre_vetting_scorer":
            citation = "candidate_issue"
            scope_ids("issue_ids", [row.get("issue_id") for row in task.get("issues", ())])
            rows = [dataset("package_excerpts", available=bool(task.get("sources")), authority="provisional")]
        elif request.role == "applicability_router":
            rows = [dataset("accepted_component_evidence", available=bool(task.get("evidence")))]
        elif request.role in WORKBENCH_DISPATCHED:
            citation = "owasp_typed_reference"
            # The assembled request (owasp_workbench/batching.py) carries each evidence record once under
            # `evidence`; rows cite it by evidence_ids. Per-package `evidence_references` is the older shape.
            shared = task.get("evidence", {})
            refs = [item["reference"] for item in (shared.values() if isinstance(shared, Mapping) else ())
                    if isinstance(item, Mapping) and isinstance(item.get("reference"), Mapping)]
            refs += [item["reference"] for package in task.get("packages", ())
                     for item in package.get("evidence_references", ())]
            scope_ids("identities", [ref.get("source_identity") for ref in refs])
            rows = [dataset("accepted_component_evidence", available=bool(refs))]
            bindings = sorted({ref["publication"]["sha256"] for ref in refs
                               if isinstance(ref.get("publication"), Mapping)
                               and _SHA.fullmatch(str(ref["publication"].get("sha256", "")))})
            scope_ids("accepted_shard_identities", bindings)
            operations = [_operation("retrieve", {
                "source_identity": {"type": "string"},
                "locator": {"oneOf": [
                    {"type": "null"},
                    {"type": "object", "additionalProperties": False,
                     "required": ["kind", "path", "file_sha256", "lines", "source_custody"],
                     "properties": {"kind": {"const": "source"}, "path": {"type": "string"},
                                    "file_sha256": {"type": "string"},
                                    "lines": {"type": "array", "minItems": 2, "maxItems": 2,
                                              "items": {"type": "integer", "minimum": 1}},
                                    "source_custody": {"type": ["object", "null"]}}},
                    {"type": "object", "additionalProperties": False,
                     "required": ["kind", "pointer", "artifact_sha256"],
                     "properties": {"kind": {"enum": ["artifact", "structured_fact"]},
                                    "pointer": {"type": "string"},
                                    "artifact_sha256": {"type": ["string", "null"]}}},
                ]}},
                ("source_identity", "locator"))]
            operations[0]["constraints"] = {
                "source_identity_must_be_admitted": True,
                "locator_must_match_accepted_identity_and_custody": True,
                "source_lines_must_be_ordered_within_subject_and_configured_cap": True}
            if stage := task.get("review_stage"):
                if stage != "elaborate":
                    operations = []
                if stage != "conclude":
                    citation = "owasp_work_product"
        elif request.role == "poc_writer":
            from appsec_review.jobs.job_poc_generation.writer import tool_catalog
            citation = "poc_source_location"
            body = task.get("input", {})
            scope_ids("paths", [row.get("path") for row in body.get("declarations", ())])
            scope_files(body.get("declarations", ()))
            rows = [dataset("accepted_declarations", available=bool(body.get("declarations")), authority="direct"),
                    dataset("build_facts", available=bool(body.get("build_facts")))]
            poc_limits = task.get("capability_limits", {})
            poc_kwargs: dict[str, int] = {}
            for _poc_key in ("max_window_lines", "max_declaration_name_chars"):
                _val = poc_limits.get(_poc_key, protocol.get(_poc_key))
                if type(_val) is int and _val >= 1:
                    poc_kwargs[_poc_key] = _val
            expected = {item["name"]: item for item in (tool_catalog(**poc_kwargs) if poc_kwargs else tool_catalog())}
            for operation in protocol.get("tool_catalog", ()):
                if operation["name"] not in expected or operation["parameters"] != expected[
                        operation["name"]]["parameters"]:
                    raise GuidanceError("card names an unlisted PoC operation or altered schema")
                operations.append(expected[operation["name"]])
            gaps = len(body.get("gaps", ()))
        elif request.role in {"remediation_writer", "remediation_reviewer"}:
            citation = "relation_id"
            body = task.get("task", {})
            refs = body.get("accepted_evidence", ())
            scope_ids("relation_ids", [row.get("relation_id") for row in refs])
            scope_ids("paths", [row.get("path") for row in body.get("source_files", ())])
            scope_files(body.get("source_files", ()))
            rows = [dataset("accepted_evidence_relations", available=bool(refs)),
                    dataset("accepted_source", available=bool(body.get("source_files")), authority="direct")]
            if "retrieve" in task.get("protocol", {}).get("actions", ()):
                rem_window = task.get("capability_limits", {}).get(
                    "max_window_lines", task.get("protocol", {}).get("max_window_lines", 240))
                operations = [_operation("retrieve", {
                    "path": {"type": "string"}, "start_line": {"type": "integer", "minimum": 1},
                    "end_line": {"type": "integer", "minimum": 1}}, ("path", "start_line", "end_line"))]
                operations[0]["constraints"] = {
                    "max_window_lines": rem_window if type(rem_window) is int and rem_window >= 1 else 240,
                    "path_must_be_admitted": True,
                }
            gaps = len(body.get("source_gaps", ()))
        elif request.role == "source_only_judge":
            from appsec_review.jobs.job_source_only_judgment.source_reader import tool_catalog as source_tools
            citation = "read_source_lines"
            places = task.get("input", {}).get("finding", {}).get("places", ())
            scope_ids("paths", [row.get("path") for row in places])
            rows = [dataset("accepted_source", available=True, authority="direct")]
            expected = {item["name"]: item["parameters"] for item in source_tools()}
            for operation in protocol.get("tool_catalog", ()):
                if expected.get(operation["name"]) != operation["parameters"]:
                    raise GuidanceError("card names an unlisted source operation or altered schema")
                operations.append(operation)
            gaps = 0
    else:
        from .workers import SPECIALIZED_WORKERS
        selected = next((worker for worker in SPECIALIZED_WORKERS.values() if worker.response == request.schema), None)
        citation = selected.citation if selected else "supplied_build_context"
        scope_ids("paths", request.allowed_paths)
        scope_ids("build_unit_ids", request.allowed_build_units)
        scope_ids("component_ids", request.allowed_components)
        if citation == "allowed_evidence_ref":
            scope_ids("evidence_refs", task.get("allowed_evidence_refs", ()))
            rows = [dataset("native_candidate", available=bool(task.get("candidate")), authority="provisional")]
        elif citation in {"candidate_path", "native_source_ref"}:
            body = task.get("payload", {})
            scope_ids("candidate_ids", [body.get("candidate_id"), *(
                row.get("candidate_id") for row in body.get("candidates", ()) if isinstance(row, Mapping))])
            scope_ids("paths", body.get("available_files", ()) if citation == "candidate_path" else
                      [row.get("path") for row in body.get("files", ()) if isinstance(row, Mapping)])
            scope_files(body.get("files", ()))
            rows = [dataset("component_local_excerpts" if citation == "native_source_ref" else "candidate_catalog",
                            available=any(isinstance(row, Mapping) for row in body.get("files", ()))
                            if citation == "native_source_ref" else bool(
                                body.get("candidates") or body.get("available_files")),
                            authority="direct" if citation == "native_source_ref" else "context")]
        elif citation == "build_evidence_id":
            refs = [row.get(key) for name, keys in (("actions", ("build_action_id", "compile_unit_id")),
                    ("artifacts", ("artifact_id", "sha256"))) for row in task.get(name, ()) for key in keys]
            scope_ids("evidence_refs", refs)
            rows = [dataset(name, available=bool(task.get(name))) for name in
                    ("actions", "artifacts", "deterministic_results")]
        elif citation == "cited_line":
            # T-5008 collation model pass: the supplied excerpts and deterministic facets are the only scope.
            excerpts = [row for row in task.get("excerpts", ()) if isinstance(row, Mapping)]
            scope_ids("paths", [*request.allowed_paths, *(row.get("path") for row in excerpts)])
            scope_ids("assignment_ids", [row.get("assignment_id") for row in task.get("deterministic_facets", ())
                                         if isinstance(row, Mapping)])
            rows = [dataset("first_party_excerpts", available=bool(excerpts), authority="direct"),
                    dataset("deterministic_facets", available=bool(task.get("deterministic_facets")))]
        elif citation == "checked_source":
            check = task.get("check")
            excerpts = check.get("excerpts") if isinstance(check, Mapping) else None
            scope_ids("paths", request.allowed_paths)
            rows = [dataset("source_excerpts", available=bool(excerpts), authority="direct")]
        elif citation == "finding_text":
            rows = [dataset("finding_text", available=bool(task.get("finding")), authority="provisional")]
        elif citation == "modeled_function":
            shown = [row for row in task.get("source", ()) if isinstance(row, Mapping)]
            scope_ids("paths", [*request.allowed_paths, *(row.get("path") for row in shown)])
            rows = [dataset("first_party_excerpts", available=bool(shown), authority="direct"),
                    dataset("modeled_functions", available=bool(task.get("functions")))]
            omissions += len(task.get("source_not_shown", ()))
        elif citation == "inventory_path_sha256":
            scope_files([*task.get("evidence_inventory", ()), *(
                row for unit in task.get("build_units", ())
                for row in unit.get("descriptor_package", {}).get("documents", ()))])
            rows = [dataset("accepted_descriptors", available=any(
                unit.get("descriptor_package", {}).get("documents") for unit in task.get("build_units", ())),
                            authority="direct"),
                    dataset("evidence_inventory", available=bool(task.get("evidence_inventory")))]
            if task.get("feedback_limits") is not None:
                operations = [_operation("need_evidence", {
                    "path": {"type": "string"}, "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                    "reason": {"type": "string"}}, ("path", "sha256", "reason"))]
            omissions += int(task.get("evidence_inventory_omitted", 0))
        else:
            rows = [dataset("accepted_recipe", available=bool(task.get("accepted_recipe"))),
                    dataset("probe_diagnostics", available=bool(task.get("failure")), authority="provisional")]
        gaps = len(task.get("coverage_gaps", ()))

    # These are explicit job-selected artifact bindings, not arbitrary producer metadata.
    if not is_review:
        by_name = {row["name"]: row for row in rows}
        for binding in admission.get("datasets", ()):
            name = binding.get("name")
            if name not in by_name:
                raise GuidanceError("artifact admission names an unrelated worker dataset")
            prior = by_name[name]
            by_name[name] = dataset(name, available=prior["availability"] == "available",
                                   authority=prior["evidence_authority"],
                                   producer=binding.get("producer"), accepted_sha256=binding.get("accepted_sha256"))
        rows = list(by_name.values())
    limits = {**_counts(capability, _LIMITS), **_counts(protocol, _LIMITS),
              **_counts(task.get("capability_limits", {}), _LIMITS),
              **_counts(task.get("feedback_limits", {}), _LIMITS),
              "max_input_tokens": request.max_input_tokens, "max_output_tokens": request.max_output_tokens}
    remaining = {"remaining_queries": limits["max_queries"]} if "max_queries" in limits else {}
    if "max_turns" in limits:
        remaining.update(remaining_turns=limits["max_turns"], final_required=limits["max_turns"] == 1)
    if is_review:
        remaining.update(_counts(task.get("remaining_budget", {}), _REMAINING))
        for turn in request.transcript:
            if turn.get("from") == "application" or turn.get("speaker") == "application":
                for name in _OPEN_LISTS:
                    remaining.pop(name, None)
                remaining.update(_counts(turn, (*_REMAINING, *_OPEN_LISTS)))
        supplied = task.get("protocol")
        if isinstance(supplied, Mapping) and type(supplied.get("queries_remaining")) is int:
            remaining["remaining_queries"] = supplied["queries_remaining"]
    identity = request.guidance_bundle_sha256 if is_review else task.get("guidance_bundle_sha256")
    card = {
        "schema": CARD_SCHEMA, "title": "Capability & Artifact Card", "role": request.role if _safe_id(request.role) else
        "build_recipe_worker", "transport": "application_mediated; no direct model tools",
        "guidance_bundle_sha256": identity if isinstance(identity, str) and _SHA.fullmatch(identity) else None,
        "datasets": sorted(rows, key=lambda row: (row["name"], row.get("accepted_sha256") or "")),
        "operations": sorted(operations, key=lambda row: row["name"]),
        "citation_contract": {"id": citation, "rule": CITATIONS[citation], "response_schema": request.schema},
        "scope": scope, "limits": limits, "remaining": remaining,
        "coverage": {"named_gap_count": gaps, "omitted_card_items": omissions,
                     "unbound_dataset_identities": sum(not (row["accepted_sha256"] or row.get("bindings_sha256")) for row in rows),
                     "absence_is_not_evidence": True,
                     "raw_protected_artifacts": "not available; only admitted projections"},
    }
    if catalog_sha is not None:
        card["catalog_sha256"] = catalog_sha
        card["operations"] = sorted(granted)
        if directory is not None:
            card["reviewer_directory"] = directory
            open_lists = remaining.get("open_lists", 0)
            if remaining.get("remaining_queries") == 0 and not open_lists:
                remaining["final_required"] = True
            if {"remaining_queries", "final_required"} <= remaining.keys() and {
                    "min_requests_per_turn", "max_requests_per_turn"} <= limits.keys():
                maximum = 0 if remaining["final_required"] else min(remaining["remaining_queries"] + open_lists,
                                                                   limits["max_requests_per_turn"])
                remaining.setdefault("max_requests_this_turn", maximum)
                remaining.setdefault("min_requests_this_turn", min(limits["min_requests_per_turn"], maximum))
            return _bounded_card(card)
        populated = {row["name"] for row in rows if row["known_row_count"] > 0}
        alternatives = ("query_cpg_slice", "query_call_paths", "query_cfg_function",
                        "query_guard_dominators", "query_syntax", "read_excerpt", "find")
        card["fallback_tools"] = [tool for tool in alternatives
                                  if tool in granted and _TOOL_DATASET.get(tool, "indexed_entities") in populated]
    return _bounded_card(card)
