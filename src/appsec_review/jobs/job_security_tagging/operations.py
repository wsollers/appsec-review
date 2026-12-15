"""Memory and synchronization operations from accepted graph sites and written syntax calls."""

from __future__ import annotations

from collections.abc import Mapping
import hashlib
from typing import Any

from appsec_review.graph.catalog import LANGUAGE_ALIASES
from appsec_review.graph.crosscheck import SourceFile
from appsec_review.retrieval import EntityKind, LogicalIdentity, SourceLocation
from appsec_review.retrieval.source_resolution import source_native
from appsec_review.retrieval.syntax_contract import SCHEMA as SYNTAX_SCHEMA
from appsec_review.review.dispositions import FIRST_PARTY, SourceDispositions
from appsec_review.seeding.ledger import MAX_SOURCES_PER_SEED
from appsec_review.storage import canonical_json
from appsec_review.swift_policy import SWIFT_KNOWN_GAP, is_swift_path

from .behavior import Origin, SelectionCards, behavior_evidence
from .producers import (
    AcceptedIndexes, Row, Scope, _evidence, _exact_location, _graph_location,
    _is_excluded_disposition_site, _resolving_span, _site_subjects,
)
from .taxonomy import CapabilityRules, OperationRule, Vocabulary, assignment, merge_assignments


def _selection_origin(card: Mapping[str, Any]) -> Origin:
    ledger = card.get("seeded")
    if not isinstance(ledger, Mapping) or ledger.get("mode") != card.get("mode"):
        return "unknown"
    if card.get("mode") == "whole_program":
        return ("scanner_independent" if ledger.get("seed_count") == ledger.get("resolved_seed_count") == 0
                and ledger.get("seeds") == [] else "unknown")
    seeds = ledger.get("seeds")
    if card.get("mode") != "seeded" or not isinstance(seeds, list) or len(seeds) != ledger.get("seed_count"):
        return "unknown"
    resolved = [seed for seed in seeds if isinstance(seed, Mapping) and seed.get("status") == "resolved"]
    if not resolved or len(resolved) != ledger.get("resolved_seed_count"):
        return "unknown"
    origins: set[Origin] = set()
    for seed in resolved:
        sources = seed.get("sources")
        # A full card list may omit a source with a different origin.
        if not isinstance(sources, list) or not 0 < len(sources) < MAX_SOURCES_PER_SEED:
            return "unknown"
        for source in sources:
            if not isinstance(source, Mapping):
                return "unknown"
            if (source.get("origin") in ("upstream_observation", "current_observation")
                    and source.get("entity_kind") == "tool_observation"):
                origins.add("scanner_derived")
            elif (source.get("origin") == "structural" and (source.get("tier"), source.get("entity_kind"))
                  in (("cfg_function", "ast_node"), ("catalog_symbol", "symbol"))):
                origins.add("scanner_independent")
            else:
                return "unknown"
    # A mixed neighborhood does not identify which seed selected this individual site.
    return origins.pop() if len(origins) == 1 else "unknown"


def graph_selection_cards(indexes: AcceptedIndexes, limit: int) -> SelectionCards:
    """Verified scope selection provenance and its original card citation."""
    result: dict[str, tuple[Origin, dict[str, Any]]] = {}
    conflicted = set()
    for shard in indexes.shards("graph"):
        producer = shard.get("producer", {})
        if producer.get("kind") != "codeql_database" or producer.get("job") != "job_code_graph_index":
            continue
        rows, truncated = indexes.rows(shard, ("codeql_database",), limit)
        scope_id = producer.get("scope_id")
        if not isinstance(scope_id, str) or not scope_id:
            continue
        if truncated or len(rows) != 1:
            conflicted.add(scope_id)
            continue
        row, = rows
        card = row.payload
        if not (card.get("schema") == "appsec-review/codeql-database/1"
                and card.get("scope_id") == row.native_id == scope_id):
            conflicted.add(scope_id)
            continue
        expected = LogicalIdentity.derive(EntityKind.CODEQL_DATABASE, indexes.target_snapshot, {
            key: card.get(key) for key in ("scope_id", "database_identity", "export_identity", "export_status")})
        if row.identity != expected.value:
            conflicted.add(scope_id)
            continue
        value = _selection_origin(card), {**_evidence(row, shard), "mode": card.get("mode")}
        if result.setdefault(scope_id, value) != value:
            conflicted.add(scope_id)
    return {key: value for key, value in result.items() if key not in conflicted}


def graph_selection_origins(indexes: AcceptedIndexes, limit: int) -> dict[str, Origin]:
    """Scope → selection origin from the accepted CodeQL database cards. A missing key is unknown."""
    return {key: value[0] for key, value in graph_selection_cards(indexes, limit).items()}


def _graph_matches(row: Row, rules: tuple[OperationRule, ...]) -> list[OperationRule]:
    payload = row.payload
    if payload["producer"]["name"] != "codeql-export":
        return []
    language = LANGUAGE_ALIASES.get(payload["scope"]["language"].strip().lower())
    result = payload["result"]
    if row.kind == "sink_site":
        return [r for r in rules if r.language == language and r.sink_class
                and r.sink_class == result.get("sink_class")
                and (not r.catalog_rules or result.get("catalog_rule") in r.catalog_rules)]
    callee = result["callee"]
    # This export dispatch identifies a resolved external declaration, not a resolved body. Source
    # implementations (including same-named replacements), ambiguous targets and secondary-only
    # written names do not establish library semantics. An external target often has no local symbol.
    if (callee.get("dispatch") != "external_undefined" or type(callee.get("candidate_count")) is not int
            or callee["candidate_count"] != 1 or not isinstance(callee.get("declared_in"), str)):
        return []
    owners = callee["declared_in"].split(",")
    return [r for r in rules if r.language == language and callee["display"] in r.names
            and not r.declared_in.isdisjoint(owners)]


def _syntax_location(row: Row, shard: Mapping[str, Any], snapshot: str) -> SourceLocation:
    payload = row.payload
    location = _exact_location(row, snapshot)
    producer = shard["producer"]
    grammar = producer["grammar"]
    syntax = payload["syntax"]
    if (payload.get("schema") != "appsec-review/tree-sitter-normalizer/1"
            or syntax.get("schema") != SYNTAX_SCHEMA or syntax.get("category") != "call_expression"
            or syntax.get("resolution") != "unresolved" or syntax.get("syntax_only") is not True
            or payload.get("grammar_native_type") != "call_expression" or row.name != "call_expression"
            or payload.get("syntax_only") is not True or payload.get("named") is not True
            or any(payload.get(key) is not False for key in ("error", "missing", "extra", "has_error"))
            or location.mapping_method != "tree-sitter-byte-and-point-exact"
            or payload["language"] != producer["language"] or payload["scope_id"] != producer["scope_id"]
            or grammar["grammar"] not in ("c", "cpp", "rust")
            or grammar["grammar"] != location.producer_location.get("grammar")
            or LANGUAGE_ALIASES.get(grammar["grammar"]) != LANGUAGE_ALIASES.get(payload["language"].strip().lower())):
        raise ValueError("not an exact, unambiguous syntax call for the accepted grammar")
    source_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, snapshot, {
        "path": location.path, "sha256": location.file_sha256})
    ordinal = location.producer_location.get("ordinal_path")
    if (syntax.get("source_identity") != source_id.value or not isinstance(ordinal, list) or not ordinal
            or any(type(i) is not int or i < 0 for i in ordinal)
            or row.native_id != "/".join(map(str, ordinal))):
        raise ValueError("syntax call does not resolve to the accepted source and ordinal")
    expected = LogicalIdentity.derive(EntityKind.AST_NODE, snapshot, {
        "scope_id": payload["scope_id"], "grammar_sha256": grammar["sha256"], "path": location.path,
        "file_sha256": location.file_sha256, "ordinal_path": ordinal, "type": payload["grammar_native_type"],
        "start_byte": location.start_byte, "end_byte": location.end_byte})
    if expected.value != row.identity:
        raise ValueError("syntax call identity does not resolve to the accepted node")
    return location


def _syntax_span(location: SourceLocation, source: SourceFile, syntax: Mapping[str, Any]) -> bool:
    # Tree-sitter columns count bytes, unlike graph export's UTF-16 columns.
    def offset(point: Any) -> int | None:
        if (not isinstance(point, (tuple, list)) or len(point) != 2
                or any(type(n) is not int or n < 0 for n in point)):
            return None
        line, column = point
        if line >= source.line_count:
            return None
        pos = source.line_starts[line] + column
        end = source.line_starts[line + 1] - 1 if line + 1 < source.line_count else source.size
        return pos if pos <= end else None

    span = syntax["name_span"]
    start, end = span["start_byte"], span["end_byte"]
    return (offset((location.start_line - 1, location.start_column - 1)) == location.start_byte
            and offset((location.end_line - 1, location.end_column - 1)) == location.end_byte
            and type(start) is int and type(end) is int and location.start_byte == start < end < location.end_byte
            and (offset(span["start_point"]), offset(span["end_point"])) == (start, end)
            and source.data[start:end] == syntax["written_name"].encode("utf-8"))


def collect_behavior_facts(indexes: AcceptedIndexes, scope: Scope, vocabulary: Vocabulary,
                           rules: CapabilityRules, limit: int, *,
                           enable_swift: bool = False,
                           selection_cards: SelectionCards | None = None,
                           dispositions: SourceDispositions | None = None) -> tuple[list[dict[str, Any]], list[str]]:
    """Independent operations only. No acquisition success, release pairing, ownership or thread-safety claim."""
    if not rules.operation_rules:
        return [], []
    active_dispositions = scope.dispositions if dispositions is None else dispositions
    records: list[dict[str, Any]] = []
    gaps: set[str] = set()
    cards = graph_selection_cards(indexes, limit) if selection_cards is None else selection_cards
    pending = []
    seen: dict[str, bytes] = {}
    conflicts: set[str] = set()
    for index in ("graph", "analysis"):
        for shard in indexes.shards(index):
            producer = shard.get("producer", {})
            if index == "analysis":
                if producer.get("job") != "job_tree_sitter_ast":
                    continue
                language = LANGUAGE_ALIASES.get(str(producer.get("language", "")).strip().lower())
                written = [r for r in rules.operation_rules if r.language == language and r.written_calls]
                names = tuple(sorted({name for r in written for name in r.names}))
                if not names:
                    continue
                rows, truncated = indexes.written_calls(shard, names, limit)
            else:
                if (producer.get("job") != "job_code_graph_index" or producer.get("kind")
                        or producer.get("family") not in (None, "call_site", "sink_site")):
                    continue
                rows, truncated = indexes.rows(shard, ("call_site", "sink_site"), limit)
            if truncated:
                gaps.add(f"behavior:entity_bound: {index}/{shard.get('shard_id')}: {limit}")
            for row in rows:
                digest = hashlib.sha256(canonical_json([row.native_id, row.payload, row.location])).digest()
                if seen.setdefault(row.identity, digest) != digest:
                    conflicts.add(row.identity)
                try:
                    matched = ([r for r in written if row.payload["syntax"]["written_name"] in r.names]
                               if index == "analysis" else _graph_matches(row, rules.operation_rules))
                    if not matched:
                        continue
                    if _is_excluded_disposition_site(row, scope.target_snapshot, active_dispositions):
                        continue
                    location = (_syntax_location(row, shard, scope.target_snapshot) if index == "analysis"
                                else _graph_location(row, scope.target_snapshot))
                    if active_dispositions.classify(location.path) != FIRST_PARTY:
                        continue
                    if index == "graph" and row.payload["admissibility"]["direct_eligible"] is not True:
                        raise ValueError("graph site is not direct eligible")
                    if index == "graph" and producer["scope_id"] != row.payload["scope"]["scope_id"]:
                        raise ValueError("graph scope differs from its accepted shard")
                    if not enable_swift and (is_swift_path(location.path) or matched[0].language == "swift"):
                        gaps.add(SWIFT_KNOWN_GAP)
                        continue
                    pending.append((location, row, shard, matched))
                except (ValueError, KeyError, TypeError, AttributeError) as exc:
                    gaps.add(f"behavior:invalid_site: {row.identity}: {exc}")

    cached_key = source = source_error = None
    for location, row, shard, matched in sorted(pending, key=lambda item: (item[0].path, item[1].identity)):
        if row.identity in conflicts:
            gaps.add(f"behavior:conflicting_site: {row.identity}")
            continue
        try:
            key = (location.path, location.file_sha256, canonical_json(source_native(location.producer_location)))
            if cached_key != key:
                cached_key, source, source_error = key, None, None
                try:
                    source = SourceFile(location.file_sha256, indexes.source_bytes(row.location))
                except (OSError, ValueError, TypeError, KeyError) as exc:
                    source_error = str(exc)
            if source is None:
                raise ValueError(source_error)
            evidence = {**_evidence(row, shard), "index_producer": dict(shard["producer"])}
            function_id = None
            if shard["name"] == "analysis":
                syntax = row.payload["syntax"]
                if not _syntax_span(location, source, syntax):
                    raise ValueError("written callee does not resolve at the exact accepted call span")
                basis, selection = "declared", "scanner_independent"
                evidence.update(syntax=dict(syntax), native_id=row.native_id)
                # enclosing_definition is an AST node (possibly a type), not a resolved function symbol.
            else:
                if not _resolving_span(location, source):
                    raise ValueError("graph location does not resolve to the exact accepted span")
                p = row.payload
                graph_scope = p["scope"]
                owners = scope.ownership(location.path).component_ids
                if graph_scope["component_id"] and owners and graph_scope["component_id"] not in owners:
                    raise ValueError("graph scope and source ownership disagree")
                block = p["result"].get("caller" if row.kind == "call_site" else "enclosing_function")
                if isinstance(block, Mapping) and block.get("symbol") is not None:
                    function_id = LogicalIdentity(EntityKind.SYMBOL, block["symbol"]).value
                basis = "invoked"
                selection, citation = cards.get(graph_scope["scope_id"], ("unknown", None))
                fields = (("callee", "caller") if row.kind == "call_site"
                          else ("sink_class", "argument_index", "catalog_rule", "model", "enclosing_function"))
                evidence.update(graph_family=row.kind, graph_scope=graph_scope, graph_producer=p["producer"],
                                graph_upstream=p["upstream"], graph_result={
                                    key: p["result"][key] for key in fields if key in p["result"]})
                if citation is not None:
                    evidence["selection_card"] = citation
            for rule in matched:
                behavior = behavior_evidence(rule.operation, evidence_origin="scanner_independent",
                                             selection_origin=selection, function_id=function_id)
                for subject in _site_subjects(scope, location):
                    records.append(assignment(
                        vocabulary=vocabulary, tag=rule.tag, basis=basis, subject=subject,
                        producer={"name": "tree-sitter" if basis == "declared" else "codeql-export",
                                  "rule_id": rule.id, "version": rules.sha256},
                        evidence=[{**evidence, "behavior": behavior}],
                        confidence="medium" if basis == "declared" else "high"))
        except (ValueError, KeyError, TypeError, AttributeError) as exc:
            gaps.add(f"behavior:unresolved_site: {row.identity}: {exc}")
    return merge_assignments(records), sorted(gaps)
