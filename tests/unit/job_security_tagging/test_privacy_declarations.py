from dataclasses import replace
import hashlib
import json

import pytest

from appsec_review.jobs.job_security_tagging import privacy_declarations as declarations
from appsec_review.jobs.job_security_tagging.producers import AcceptedIndexes
from appsec_review.jobs.job_security_tagging.taxonomy import (
    CAPABILITY_RULES_SCHEMA, parse_capability_rules, validate_assignment,
)
from appsec_review.retrieval import EntityKind, LogicalIdentity, SourceLocation
from tests.unit.job_target_catalog.support import INDEX_UNITS, PARTITION, context, handler, partition, source

from .helpers import SNAPSHOT, scope, taxonomy


def indexed(tmp_path, raw, *, filename="openapi.json", max_records=100):
    unit_id = INDEX_UNITS[3]
    unit = context(tmp_path, unit_id)
    unit.job.source_fingerprint = SNAPSHOT
    unit.job.config.typed_settings = replace(unit.job.config.typed_settings, max_records=max_records)
    unit.outputs[PARTITION] = partition([source(unit, filename, raw)])
    shard = handler(unit_id)(unit)["index_identity"]
    indexes = object.__new__(AcceptedIndexes)
    indexes.identities, indexes.target_snapshot = [shard], SNAPSHOT
    indexes.run_root, indexes.manifest = unit.job.run_root, {"target_root": str(unit.job.target_root)}
    return indexes


def collect(indexes, *, limit=20, byte_limit=4096, edited=None):
    vocabulary, rules, _ = taxonomy()
    if edited is not None:
        rules = parse_capability_rules(edited, hashlib.sha256(json.dumps(edited).encode()).hexdigest(), vocabulary)
    records, gaps = declarations.collect_privacy_declarations(
        indexes, scope(), vocabulary, rules, limit, max_source_bytes=byte_limit)
    for record in records:
        validate_assignment(vocabulary, record)
    return records, gaps


def post(content):
    return {"post": {"requestBody": {"content": content}}}


def test_compact_json_exact_tokens_categories_not_content_or_movement(tmp_path, caplog):
    binary = {"type": "string", "format": "binary"}
    marker = "FIXTURE_SAMPLE_812"
    nested = {"type": "object", "properties": {
        "profilePhoto": {"type": "array", "items": binary},
        "latitude": {"type": "number"}, "fixtureContact": {"type": "string", "format": "idn-email"},
        "jobId": {"type": "integer"}, "productPrice": {"type": "number"},
        "archive": {"type": "string", "default": "fixture.zip"},
        "GPSLatitude": {"type": "number", "readOnly": True},
    }}
    content = {"image/jpeg": {"schema": binary, "example": marker},
               "multipart/form-data": {"schema": {"type": "object", "properties": {
                   "fixtureContainer": {"type": "array", "items": nested}
               }}, "examples": {"fixture": {"value": {"email": marker, "deviceIdentifier": marker}}}}}
    doc = {"openapi": "3.0.3", "info": {"title": "fixture-\U0001f539"}, "paths": {"/fixture-route": post(content)}}
    raw = b"\xef\xbb\xbf" + json.dumps(doc, ensure_ascii=False, separators=(",", ":")).encode()
    indexes = indexed(tmp_path, raw)
    expected = {
        ("data:potential-upload:photo", b'"image/jpeg"'), ("data:potential-upload:photo", b'"profilePhoto"'),
        ("data:personal-field:gps-coordinate", b'"latitude"'), ("data:personal-field:email", b'"idn-email"'),
    }
    caplog.clear()
    records, gaps = collect(indexes)
    assert len(records) == len(expected)
    rows, _ = indexes.rows(indexes.identities[0], ("document_record",), 20)
    for record in records:
        ev, = record["evidence"]
        loc = SourceLocation(**ev["location"])
        assert record["basis"] == "declared" and record["flow_role"] is None
        expected.remove((record["tag"], raw[loc.start_byte:loc.end_byte]))
        subject = record["subject"]
        assert subject["kind"] == "source_span"
        assert subject["native_address"] == subject["logical_id"]
        assert subject["logical_id"] == LogicalIdentity.derive(EntityKind.SOURCE_SPAN, SNAPSHOT, {
            "path": loc.path, "sha256": hashlib.sha256(raw).hexdigest(),
            "start_byte": loc.start_byte, "end_byte": loc.end_byte}).value
        assert loc.start_line == loc.end_line == 1
        assert loc.start_column == 1 + len(raw[:loc.start_byte].decode().encode("utf-16-le")) // 2
        assert ev["ref"] == rows[0].identity and ev["index_sha256"] == indexes.identities[0]["sha256"]
        assert ev["behavior"] == {
            "operation": "possible-upload" if "potential-upload" in record["tag"] else "declared-field",
            "function_id": None, "evidence_origin": "scanner_independent", "selection_origin": "scanner_independent"}
    assert not expected
    wire = json.dumps([records, gaps]) + caplog.text
    for forbidden in (marker, "fixtureContainer", "fixtureContact", "/fixture-route", "profilePhoto",
                      "fixture.zip", "image/jpeg", "GPSLatitude", "idn-email"):
        assert forbidden not in wire
        assert hashlib.sha256(forbidden.encode()).hexdigest() not in wire


def test_yaml_catalog_edit_selects_only_structural_keys_and_keeps_the_wire_closed(tmp_path):
    text = """openapi: 3.1.0
paths:
  /synthetic:
    post:
      requestBody:
        content:
          application/json:
            schema:
              type: object
              properties:
                fixtureAlias: {type: string}
                latitude: {type: number}
"""
    raw = text.replace("\n", "\r\n").encode()
    edited = {"schema": CAPABILITY_RULES_SCHEMA, "identifiable_data": {
        "schema": "appsec-review/identifiable-data-catalog/1", "output_classes": ["file_write"],
        "categories": [{"id": "synthetic-class", "kind": "personal_field", "selectors": {"field": ["fixtureAlias"]}}]}}
    records, gaps = collect(indexed(tmp_path, raw, filename="api/openapi.yml"), edited=edited)
    record, = records
    assert record["tag"] == "data:personal-field:synthetic-class"
    loc = record["evidence"][0]["location"]
    assert raw[loc["start_byte"]:loc["end_byte"]] == b"fixtureAlias"
    assert loc["start_line"] == loc["end_line"] == 11
    assert "fixtureAlias" not in json.dumps([records, gaps])


def test_request_schema_is_not_a_route_response_example_reference_or_filename(tmp_path):
    sample = {"type": "object", "properties": {"deviceIdentifier": {"type": "string"}}}
    content = {
        "image/jpeg": {"example": "fixture.jpeg", "schema": {"type": "string"}},
        "application/json": {"schema": {"type": "object", "properties": {
            "email": {"$ref": "https://fixture.invalid/not-fetched", "type": "string"},
            "deviceIdentifier": {"not": {"type": "string"}},
            "productPrice": {"type": "number", "examples": [sample]},
            "jobId": {"type": "integer", "default": sample},
            "profilePhoto": {"type": "string"},
            "phoneNumber": {"type": "string", "format": "email"},
        }}},
        "example": {"schema": sample},
    }
    operation = post(content)
    operation["post"]["responses"] = {"200": {"content": {"application/json": {"schema": sample}}}}
    doc = {"openapi": "3.0.3", "components": {"schemas": {"Fixture": sample}},
           "paths": {"/email/profilePhoto": operation}}
    records, gaps = collect(indexed(tmp_path, json.dumps(doc).encode(), filename="profilePhoto-openapi.json"))
    assert records == []
    assert {"privacy-declaration:unsupported_schema", "privacy-declaration:unsupported_reference",
            "privacy-declaration:unsupported_media", "privacy-declaration:conflicting_selectors"} <= set(gaps)
    assert not any("fixture.invalid" in gap or "profilePhoto" in gap for gap in gaps)


def test_only_an_admitted_operation_even_on_shared_source_line(tmp_path):
    doc = {"openapi": "3.0.3", "paths": {
        "/admitted": {"get": {"responses": {}}},
        "/omitted": post({"image/jpeg": {"schema": {"type": "string", "format": "binary"}}}),
    }}
    indexes = indexed(tmp_path, json.dumps(doc).encode(), max_records=1)
    assert collect(indexes) == ([], ["privacy-declaration:catalog_reports_gaps"])


def test_object_fields_and_archive_members_are_distinct_from_their_contents(tmp_path):
    properties = {
        "billingAddress": {"type": "object", "properties": {"jobId": {"type": "integer"}}},
        "customerTransactions": {"type": "array", "items": {"type": "object", "properties": {}}},
        "archiveMembers": {"type": "array", "items": {"type": "string", "format": "binary"}},
        "email": {"type": "boolean"}, "exif": {"type": "string"}, "price": {"type": "number"},
    }
    doc = {"openapi": "3.0.3", "paths": {"/inputs": post({
        "multipart/form-data": {"schema": {"type": "object", "properties": properties}}})}}
    records, gaps = collect(indexed(tmp_path, json.dumps(doc).encode()))
    assert gaps == ["privacy-declaration:catalog_reports_gaps"]  # no other document kinds in this fixture
    assert {(r["tag"], r["basis"]) for r in records} == {
        ("data:personal-field:postal-address", "declared"),
        ("data:personal-field:personal-transaction", "declared"),
        ("data:potential-upload:archive-member", "declared")}


def test_projected_route_must_rebind_to_the_accepted_operation_identity(tmp_path, monkeypatch):
    media = {"image/jpeg": {"schema": {"type": "string", "format": "binary"}}}
    doc = {"openapi": "3.0.3", "paths": {"/admitted": post({}), "/other": post(media)}}
    indexes = indexed(tmp_path, json.dumps(doc).encode(), max_records=1)
    # Both operations have the same catalog line/byte range. A misdirected
    # operation projection must not turn the omitted operation into evidence.
    rows, _ = indexes.rows(indexes.identities[0], ("document_record",), 10)
    row, = rows
    changed = {**row.payload, "fields": {**row.payload["fields"], "route": "/other"}}
    monkeypatch.setattr(indexes, "_rows", lambda *_: ([replace(row, payload=changed)], False))
    records, gaps = collect(indexes)
    assert not records and "privacy-declaration:unresolved_operation" in gaps


@pytest.mark.parametrize("case,expected", [
    ("changed", "source_unavailable"), ("byte-limit", "source_bound"), ("parser-limit", "parser_bound"),
    ("wrong-producer", "openapi_operations_unavailable"),
    ("swagger", "unsupported_version"),
])
def test_unavailable_untrusted_and_bounded_sources_emit_safe_gaps(tmp_path, monkeypatch, case, expected):
    doc = {"openapi": "3.0.3", "paths": {
        "/FIXTURE_PRIVATE_ROUTE": post({"image/jpeg": {"schema": {"type": "string", "format": "binary"}}})}}
    if case == "swagger":
        doc = {"swagger": "2.0", "paths": {"/FIXTURE_PRIVATE_ROUTE": {"get": {}}}}
    indexes = indexed(tmp_path, json.dumps(doc).encode())
    if case == "changed":
        (tmp_path / "target" / "openapi.json").write_bytes(b"FIXTURE_PRIVATE_ROUTE")
    elif case == "parser-limit":
        monkeypatch.setitem(declarations._PARSE_BUDGET, "max_nodes", 4)
    elif case == "wrong-producer":
        indexes.identities[0]["producer"]["job"] = "job_fixture"
    records, gaps = collect(indexes, byte_limit=4 if case == "byte-limit" else 4096)
    assert not records and "privacy-declaration:" + expected in gaps
    assert "FIXTURE_PRIVATE_ROUTE" not in json.dumps(gaps)


def test_shard_integrity_failure_is_not_an_accepted_declaration_gap(tmp_path):
    indexes = indexed(tmp_path, b'{"openapi":"3.0.3","paths":{}}')
    indexes.identities[0]["sha256"] = "0" * 64
    with pytest.raises(ValueError, match="integrity mismatch"):
        collect(indexes)


def test_operation_and_result_caps_limit_distinct_work(tmp_path):
    binary = {"schema": {"type": "string", "format": "binary"}}
    body = {"image/jpeg": binary, "application/pdf": binary}
    doc = {"openapi": "3.0.3", "paths": {"/one": post(body), "/two": post(body)}}
    records, gaps = collect(indexed(tmp_path, json.dumps(doc).encode()), limit=1)
    assert len(records) == 1
    assert {"privacy-declaration:operation_bound", "privacy-declaration:assignment_bound"} <= set(gaps)


def test_local_component_refs_compositions_and_untyped_schemas_resolve_without_gaps(tmp_path):
    raw = """openapi: 3.0.3
paths:
  /telemetry:
    post:
      requestBody:
        content:
          application/json:
            schema:
              oneOf:
                - $ref: '#/components/schemas/TelemetryBatchInput'
                - $ref: '#/components/schemas/TelemetryEventInput'
      responses:
        '202':
          description: accepted
  /crash:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/CrashReportSubmission'
      responses:
        '202':
          description: accepted
components:
  schemas:
    TelemetryEventInput:
      type: object
      properties:
        deviceIdentifier:
          type: string
        contact:
          allOf:
            - type: object
              properties:
                email:
                  type: string
                  format: email
    TelemetryBatchInput:
      type: object
      properties:
        events:
          type: array
          items:
            $ref: '#/components/schemas/TelemetryEventInput'
    CrashReportSubmission:
      type: object
      properties:
        breadcrumbs:
          type: array
          items: {}
        latitude:
          anyOf:
            - type: number
            - type: 'null'
""".encode("utf-8")
    records, gaps = collect(indexed(tmp_path, raw, filename="openapi.yaml"))
    assert gaps == ["privacy-declaration:catalog_reports_gaps"]
    tags = {record["tag"] for record in records}
    assert {
        "data:personal-field:device-id",
        "data:personal-field:email",
        "data:personal-field:gps-coordinate",
    } <= tags
    for record in records:
        loc = record["evidence"][0]["location"]
        token_bytes = raw[loc["start_byte"]:loc["end_byte"]]
        assert token_bytes in {b"deviceIdentifier", b"email", b"latitude"}

    # Cyclic local $ref fails closed with unsupported_reference rather than recursing infinitely.
    cycle_doc = {
        "openapi": "3.0.3",
        "paths": {"/loop": post({"application/json": {"schema": {"$ref": "#/components/schemas/Loop"}}})},
        "components": {"schemas": {"Loop": {"$ref": "#/components/schemas/Loop"}}},
    }
    cycle_dir = tmp_path / "cycle"
    cycle_dir.mkdir()
    cycle_records, cycle_gaps = collect(indexed(cycle_dir, json.dumps(cycle_doc).encode()))
    assert cycle_records == []
    assert "privacy-declaration:unsupported_reference" in cycle_gaps
