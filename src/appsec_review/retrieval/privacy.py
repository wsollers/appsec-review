"""Public structural metadata for identifiable-data assignments; no samples or value hashes."""
from collections.abc import Mapping
import re
from typing import Any


def _fields(record: Any, names: str) -> dict[str, Any]:
    if not isinstance(record, Mapping):
        return {}
    return {k: record[k] for k in names.split() if k in record
            and (record[k] is None or isinstance(record[k], (str, int, float, bool)))}


def _items(value: Any) -> list:
    return value if isinstance(value, list) else []


def assignment_metadata(record: Mapping[str, Any], *, subject_only: bool = False) -> dict[str, Any]:
    subject = _fields(record.get("subject"), "kind logical_id component_id project_id")
    if subject_only:
        return {"privacy_metadata_only": True, "subject": subject}
    result = _fields(record, "schema assignment_id tag namespace family basis flow_role crosswalk_rule "
                             "confidence vocabulary_sha256 crosswalk_sha256")
    result["privacy_metadata_only"] = True
    result["producer"] = _fields(record.get("producer"), "name rule_id version")
    result["subject"] = subject
    result["derived_from"] = [ref for ref in _items(record.get("derived_from"))
                              if isinstance(ref, str) and re.fullmatch(r"tag:[0-9a-f]{64}", ref)]
    result["evidence"] = []
    for item in _items(record.get("evidence")):
        if not isinstance(item, Mapping):
            continue
        citation = _fields(item, "ref index shard_id index_sha256 file_sha256 graph_family source_class "
                                 "evidence_origin selection_origin value_binding")
        for key, fields in (
            ("span", "start_line end_line"),
            ("location", "target_snapshot file_sha256 start_byte end_byte start_line end_line "
                         "start_column end_column mapping_method confidence ambiguous"),
            ("behavior", "operation evidence_origin selection_origin function_id"),
            ("selection_card", "ref index shard_id index_sha256 mode"),
            ("graph_scope", "scope_id language build_unit_id component_id"),
            ("graph_producer", "name tool_version export_pack_sha256 catalog_version rule_version"),
            ("index_producer", "job unit language scope_id build_unit_id rule catalog_release family kind attempt_id"),
        ):
            if key in item:
                citation[key] = _fields(item[key], fields)
        if "graph_upstream" in item:
            citation["graph_upstream"] = [_fields(pin, "index shard_id sha256") for pin in _items(item["graph_upstream"])]
        result["evidence"].append(citation)
    return result
