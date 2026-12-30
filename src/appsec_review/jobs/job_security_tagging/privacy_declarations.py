"""Closed privacy categories from request schemas of accepted OpenAPI operations."""

from __future__ import annotations

from array import array
from bisect import bisect_left
from collections.abc import Iterator, Mapping
import hashlib
from itertools import accumulate, groupby
import json
from pathlib import Path, PurePosixPath
import re
from typing import Any

from yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

from appsec_review.indexing import document_interfaces as spec
from appsec_review.identifiable_data import Category, PrivacyCatalog
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.retrieval import EntityKind, LogicalIdentity
from appsec_review.retrieval.source_resolution import MAX_SOURCE_BYTES, read_source_bytes
from appsec_review.review.dispositions import FIRST_PARTY, SourceDispositions

from .behavior import behavior_evidence
from .producers import AcceptedIndexes, Row, Scope
from .taxonomy import CapabilityRules, Vocabulary, assignment, merge_assignments


_UNIT = "retrieval_indexes.build_target_documents"
_OPERATIONS = """e.kind = 'document_record'
    AND l.ambiguous = 0
    AND json_extract(e.payload_json, '$.record_type') = 'target_document'
    AND json_extract(e.payload_json, '$.document_kind') = 'openapi'
    AND json_extract(e.payload_json, '$.subtype') = 'operation'
    AND json_extract(e.payload_json, '$.authority') = 'declared'"""
_METHODS = {"GET", "PUT", "POST", "DELETE", "OPTIONS", "HEAD", "PATCH", "TRACE"}
_MEDIA = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]*/(?:[A-Za-z0-9][A-Za-z0-9!#$&^_.+-]*|\*)|\*/\*)")
_STRING = "tag:yaml.org,2002:str"
_PARSE_BUDGET = {"max_depth": 64, "max_nodes": 200_000}
_MAX_REF_DEPTH = 16
_PREFIX = "privacy-declaration:"


class _Gap(ValueError):
    """Only constant codes from this module may be reported."""


def _raw_members(node: Node | None) -> dict[str, tuple[ScalarNode, Node]]:
    if not isinstance(node, MappingNode) or node.tag != "tag:yaml.org,2002:map":
        raise _Gap("unsupported_shape")
    members = spec._mapping(node)
    if any(key.tag != _STRING for key, _ in members.values()):
        raise _Gap("unsupported_shape")
    return members


def _members(node: Node | None) -> dict[str, tuple[ScalarNode, Node]]:
    members = _raw_members(node)
    if "$ref" in members:
        raise _Gap("unsupported_reference")
    return members


def _text(node: Node | None) -> str | None:
    return node.value if isinstance(node, ScalarNode) and node.tag == _STRING else None


def _value(members: Mapping[str, tuple[ScalarNode, Node]], key: str) -> Node | None:
    pair = members.get(key)
    return pair[1] if pair else None


class _Document:
    def __init__(self, raw: bytes, suffix: str):
        text = raw.decode("utf-8-sig")
        self.bom = 3 if raw.startswith(b"\xef\xbb\xbf") else 0
        # Composition supplies exact token marks, including for compact JSON. Don't
        # reinterpret malformed JSON as YAML or accept YAML-specific line separators.
        if suffix == ".json":
            spec.json_document(text, **_PARSE_BUDGET)
        if any(char in text for char in "\x85\u2028\u2029"):
            raise _Gap("unsupported_line_break")
        self.root_node = spec._compose(text, **_PARSE_BUDGET)
        root = _members(self.root_node)
        if not re.fullmatch(r"3\.[01]\.[0-9]+", _text(_value(root, "openapi")) or ""):
            raise _Gap("unsupported_version")
        self.paths = _members(_value(root, "paths"))
        self.lines = [0, *(m.end() for m in re.finditer(rb"\r\n|\r|\n", raw)), len(raw)]
        # Translate character marks without rescanning a long, minified line per field.
        self.bytes = (range(len(text) + 1) if text.isascii() else
                      array("I", accumulate((len(c.encode("utf-8")) for c in text), initial=0)))
        self.wide = array("I", (i for i, c in enumerate(text) if ord(c) > 0xffff))
        components_pair = root.get("components")
        if components_pair is not None:
            comp_key, comp_node = components_pair
            self.components_span: tuple[int, int] | None = (
                self.bom + self.bytes[comp_key.start_mark.index],
                self.bom + self.bytes[comp_node.end_mark.index],
            )
        else:
            self.components_span = None

    def resolve(self, node: Node | None,
                seen: frozenset[str] = frozenset()) -> tuple[dict[str, tuple[ScalarNode, Node]], frozenset[str]]:
        current = node
        visited = seen
        while True:
            members = _raw_members(current)
            if "$ref" not in members:
                return members, visited
            ref = _text(_value(members, "$ref"))
            if (ref is None or not ref.startswith("#/components/")
                    or ref in visited or len(visited) >= _MAX_REF_DEPTH):
                raise _Gap("unsupported_reference")
            parts = [segment.replace("~1", "/").replace("~0", "~") for segment in ref[2:].split("/")]
            if len(parts) < 3 or any(not part for part in parts):
                raise _Gap("unsupported_reference")
            target: Node | None = self.root_node
            for part in parts:
                if isinstance(target, MappingNode) and target.tag == "tag:yaml.org,2002:map":
                    target_members = _raw_members(target)
                    pair = target_members.get(part)
                    if pair is None:
                        raise _Gap("unsupported_reference")
                    target = pair[1]
                elif isinstance(target, SequenceNode) and target.tag == "tag:yaml.org,2002:seq" and part.isdigit():
                    index = int(part)
                    if not 0 <= index < len(target.value):
                        raise _Gap("unsupported_reference")
                    target = target.value[index]
                else:
                    raise _Gap("unsupported_reference")
            visited = visited | {ref}
            current = target

    def location(self, token: ScalarNode, parent: Mapping[str, Any], *, via_ref: bool = False) -> dict[str, Any]:
        start, end = token.start_mark, token.end_mark
        if start.line != end.line or start.index >= end.index:
            raise _Gap("unsupported_token_span")

        def point(mark):
            utf16 = mark.column + bisect_left(self.wide, mark.index) - bisect_left(
                self.wide, mark.index - mark.column)
            return self.bom + self.bytes[mark.index], 1 + utf16 + int(bool(self.bom) and mark.line == 0)

        first, column = point(start)
        last, end_column = point(end)
        in_operation = parent["start_byte"] <= first < last <= parent["end_byte"]
        in_components = (
            via_ref
            and self.components_span is not None
            and self.components_span[0] <= first < last <= self.components_span[1]
            and 0 <= first < last <= self.lines[-1]
        )
        if not (in_operation or in_components):
            raise _Gap("unresolved_operation")
        return {**{k: parent[k] for k in ("target_snapshot", "path", "file_sha256")},
                "start_byte": first, "end_byte": last, "start_line": start.line + 1, "end_line": end.line + 1,
                "start_column": column, "end_column": end_column, "mapping_method": "openapi-declaration-exact",
                "confidence": 1.0, "producer_location": {}}

    def content(self, row: Row) -> tuple[dict[str, tuple[ScalarNode, Node]], frozenset[str]]:
        fields, loc = row.payload["fields"], row.location
        route, method = fields["route"], fields["method"]
        if (fields.get("protocol") != "http" or not isinstance(route, str) or not route.startswith("/")
                or method not in _METHODS or route not in self.paths):
            raise _Gap("unresolved_operation")
        path = _members(self.paths[route][1])
        if method.lower() not in path or sum(k.lower() == method.lower() for k in path) != 1:
            raise _Gap("unresolved_operation")
        key, operation = path[method.lower()]
        members = _members(operation)
        first, last = ((key.start_mark.line + 1, operation.end_mark.line + 1) if operation.flow_style else
                       spec._span(key, operation))
        # Rebind the producer's native operation ID: the retrieval projection may
        # truncate route text, and distinct compact operations can share every line.
        identity = [loc["target_snapshot"], loc["path"], loc["file_sha256"], "openapi", "operation",
                    first, last, f"{method} {route}"]
        has_body = "requestBody" in members
        if (fields.get("request_body") is not has_body
                or row.native_id != hashlib.sha256(json.dumps(identity, ensure_ascii=False).encode()).hexdigest()
                or (first, last) != (loc["start_line"], loc["end_line"])
                or (self.lines[first - 1], self.lines[last]) != (loc["start_byte"], loc["end_byte"])):
            raise _Gap("unresolved_operation")
        if not has_body:
            return {}, frozenset()
        body, body_refs = self.resolve(_value(members, "requestBody"))
        return self.resolve(_value(body, "content"), body_refs)


def _schema_kinds(node: Node | None) -> tuple[str, ...]:
    if node is None:
        return ()
    scalar = _text(node)
    if scalar is not None:
        return (scalar,)
    if isinstance(node, SequenceNode) and node.tag == "tag:yaml.org,2002:seq" and node.value:
        items = [_text(item) for item in node.value]
        if all(item is not None for item in items):
            non_null = tuple(item for item in items if item is not None and item != "null")
            return non_null or ("null",)
    raise _Gap("unsupported_schema")


def _matches(doc: _Document, schema: Node | None, catalog: PrivacyCatalog, gaps: set[str], *,
             field: ScalarNode | None = None, media: ScalarNode | None = None,
             seen: frozenset[str] = frozenset(), field_via_ref: bool = False,
             media_via_ref: bool = False
             ) -> Iterator[tuple[Category, ScalarNode, bool]]:
    try:
        members, resolved_seen = doc.resolve(schema, seen)
        in_ref = bool(resolved_seen)
        if {"not", "if", "then", "else", "$dynamicRef"} & members.keys():
            raise _Gap("unsupported_schema")
        read_only = _value(members, "readOnly")
        if read_only is not None:
            if not isinstance(read_only, ScalarNode) or read_only.tag != "tag:yaml.org,2002:bool":
                raise _Gap("unsupported_schema")
            if read_only.value.lower() not in {"false", "no", "off"}:
                return
        compositions = [key for key in ("allOf", "oneOf", "anyOf") if key in members]
        for comp_key in compositions:
            seq = _value(members, comp_key)
            if not isinstance(seq, SequenceNode) or seq.tag != "tag:yaml.org,2002:seq" or not seq.value:
                raise _Gap("unsupported_schema")
            for branch in seq.value:
                yield from _matches(doc, branch, catalog, gaps, field=field, media=media,
                                    seen=resolved_seen, field_via_ref=field_via_ref,
                                    media_via_ref=media_via_ref)
        if not members:
            return
        kinds, fmt = _schema_kinds(_value(members, "type")), _value(members, "format")
        if not kinds and "properties" in members:
            kinds = ("object",)
        if not kinds:
            if compositions:
                return
            raise _Gap("unsupported_schema")
        for kind in kinds:
            if kind == "object":
                object_category = catalog.match("object_field", _text(field))
                if field is not None and object_category is not None:
                    yield object_category, field, field_via_ref
                if ("patternProperties" in members or "unevaluatedProperties" in members
                        or isinstance(_value(members, "additionalProperties"), MappingNode)):
                    gaps.add("unsupported_schema")
                properties = _value(members, "properties")
                if properties is not None:
                    prop_members, prop_seen = doc.resolve(properties, resolved_seen)
                    prop_in_ref = bool(prop_seen)
                    for key, child in prop_members.values():
                        yield from _matches(doc, child, catalog, gaps, field=key,
                                            seen=prop_seen, field_via_ref=prop_in_ref,
                                            media_via_ref=media_via_ref)
            elif kind == "array":
                if "prefixItems" in members or "contains" in members:
                    raise _Gap("unsupported_schema")
                yield from _matches(doc, _value(members, "items"), catalog, gaps, field=field,
                                    seen=resolved_seen, field_via_ref=field_via_ref,
                                    media_via_ref=media_via_ref)
            elif kind in {"boolean", "null"}:
                continue  # A notification preference or nullable branch is not personal data.
            elif kind in {"string", "number", "integer"}:
                binary = kind == "string" and _text(fmt) == "binary"
                candidates = (
                    (("upload_field", field, field_via_ref), ("media_type", media, media_via_ref))
                    if binary else
                    (("field", field, field_via_ref), ("format", fmt if kind == "string" else None, in_ref))
                )
                matches: dict[Category, tuple[ScalarNode, bool]] = {}
                for selector, token, token_via_ref in candidates:
                    category = catalog.match(selector, _text(token))
                    if category is not None and token is not None:
                        matches.setdefault(category, (token, token_via_ref))
                if len(matches) > 1:
                    raise _Gap("conflicting_selectors")
                for category, (token, token_via_ref) in matches.items():
                    yield category, token, token_via_ref
            else:
                raise _Gap("unsupported_schema")
    except _Gap as exc:
        gaps.add(exc.args[0])


def _load(indexes: AcceptedIndexes, path: str, digest: str, byte_limit: int) -> _Document:
    suffix = PurePosixPath(path).suffix.lower()
    if suffix not in {".json", ".yml", ".yaml"}:
        raise _Gap("unsupported_format")
    try:
        raw = read_source_bytes(indexes.run_root, Path(indexes.manifest["target_root"]),
                                target_snapshot=indexes.target_snapshot, path=path, sha256=digest,
                                limit=min(byte_limit, MAX_SOURCE_BYTES))
    except (ValueError, OSError) as exc:
        raise_machine_fault(exc)
        code = "source_bound" if exc.args == ("source exceeds excerpt verification bound",) else "source_unavailable"
        raise _Gap(code) from None
    try:
        return _Document(raw, suffix)
    except _Gap:
        raise
    except spec.DocumentParseError as exc:
        code = "parser_bound" if exc.args == ("specification parsing bound reached",) else "unsupported_document"
        raise _Gap(code) from None
    except (ValueError, RecursionError):
        raise _Gap("unsupported_document") from None


def _declarations(doc: _Document, row: Row, shard: Mapping[str, Any], catalog: PrivacyCatalog,
                  scope: Scope, gaps: set[str]) -> Iterator[tuple[Category, dict, dict]]:
    try:
        content, content_refs = doc.content(row)
    except _Gap as exc:
        gaps.add(exc.args[0])
        return
    except (KeyError, IndexError, TypeError):
        gaps.add("unresolved_operation")
        return
    emitted_sites: set[tuple[str, int, int]] = set()
    for media, obj in content.values():
        if not _MEDIA.fullmatch(media.value):
            gaps.add("unsupported_media")
            continue
        try:
            obj_members, obj_refs = doc.resolve(obj, content_refs)
            schema = _value(obj_members, "schema")
            for category, token, via_ref in _matches(doc, schema, catalog, gaps,
                                                     media=media, seen=obj_refs,
                                                     media_via_ref=bool(content_refs)):
                loc = doc.location(token, row.location, via_ref=via_ref)
                dedup_key = (category.id, loc["start_byte"], loc["end_byte"])
                if dedup_key in emitted_sites:
                    continue
                emitted_sites.add(dedup_key)
                path, digest = loc["path"], loc["file_sha256"]
                site = LogicalIdentity.derive(EntityKind.SOURCE_SPAN, scope.target_snapshot, {
                    "path": path, "sha256": digest, "start_byte": loc["start_byte"], "end_byte": loc["end_byte"]})
                behavior = "possible-upload" if category.kind == "potential_upload" else "declared-field"
                citation = {"ref": row.identity, "index": "documents", "index_sha256": shard["sha256"],
                            "shard_id": shard.get("shard_id", "default"), "path": path,
                            "file_sha256": digest, "location": loc,
                            "span": {"start_line": loc["start_line"], "end_line": loc["end_line"]},
                            "behavior": behavior_evidence(behavior, evidence_origin="scanner_independent",
                                                          selection_origin="scanner_independent")}
                for subject in scope.subjects("source_span", site.value, path, native_address=site.value):
                    yield category, subject, citation
        except _Gap as exc:
            gaps.add(exc.args[0])


def collect_privacy_declarations(indexes: AcceptedIndexes, scope: Scope, vocabulary: Vocabulary,
                                 rules: CapabilityRules, limit: int, *, max_source_bytes: int,
                                 dispositions: SourceDispositions | None = None
                                 ) -> tuple[list[dict[str, Any]], list[str]]:
    """Classify declaration tokens only; never samples, actual content, reads or flows."""
    if rules.privacy is None:
        return [], [_PREFIX + "catalog_unavailable"]
    if scope.target_snapshot != indexes.target_snapshot:
        return [], [_PREFIX + "snapshot_mismatch"]
    if min(limit, max_source_bytes) <= 0:
        return [], [_PREFIX + "collection_bound"]
    active_dispositions = scope.dispositions if dispositions is None else dispositions
    records, gaps = [], set()
    found = False
    for shard in indexes.shards("documents"):
        producer = shard.get("producer", {})
        if producer.get("job") != "job_target_catalog" or producer.get("unit") != _UNIT:
            continue
        # Permission, custody and digest failures must propagate, not become an accepted coverage gap.
        rows, truncated = indexes._rows(shard, _OPERATIONS, (), limit)
        if shard.get("gaps"):
            gaps.add("catalog_reports_gaps")
        if truncated:
            gaps.add("operation_bound")
        pending = []
        for row in rows:
            loc = row.location or {}
            if isinstance(loc.get("path"), str) and active_dispositions.classify(loc["path"]) != FIRST_PARTY:
                continue
            found = True
            if (loc.get("target_snapshot") != scope.target_snapshot or loc.get("confidence") != 1.0
                    or loc.get("mapping_method") != "source-line-exact" or loc.get("ambiguous")
                    or not isinstance(loc.get("path"), str) or not isinstance(loc.get("file_sha256"), str)
                    or not re.fullmatch("[0-9a-f]{64}", loc["file_sha256"])
                    or not isinstance(row.native_id, str) or not re.fullmatch("[0-9a-f]{64}", row.native_id)
                    or LogicalIdentity.derive(EntityKind.DOCUMENT_RECORD, scope.target_snapshot,
                                              {"record_id": row.native_id}).value != row.identity):
                gaps.add("unresolved_operation")
                continue
            pending.append(((loc["path"], loc["file_sha256"]), row))
        pending.sort(key=lambda item: item[0])
        for (path, digest), group in groupby(pending, key=lambda item: item[0]):
            try:
                doc = _load(indexes, path, digest, max_source_bytes)
            except _Gap as exc:
                gaps.add(exc.args[0])
                continue
            for _, row in group:
                for category, subject, citation in _declarations(doc, row, shard, rules.privacy, scope, gaps):
                    if len(records) >= limit:
                        gaps.add("assignment_bound")
                        return merge_assignments(records), sorted(_PREFIX + code for code in gaps)
                    records.append(assignment(vocabulary=vocabulary, tag=category.tag(), basis="declared",
                                              subject=subject, evidence=[citation], producer={
                                                  "name": "openapi-schema", "rule_id": category.id,
                                                  "version": rules.sha256}))
    if not found:
        gaps.add("openapi_operations_unavailable")
    return merge_assignments(records), sorted(_PREFIX + code for code in gaps)
