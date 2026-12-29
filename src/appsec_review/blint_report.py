"""Assemble blint 3.4.0's report directory into one bounded JSON document.

blint 3.4.0 has no ``--format``/``--output`` options and never writes JSON to stdout (stdout is a
rich-text table). With ``--reports <dir>`` it writes, per run:

* ``findings.json`` ``{"scan_id", "created", "findings": [...]}`` only when there are findings;
* ``reviews.json`` ``{"scan_id", "created", "reviews": [...]}`` only when there are reviews;
* ``<lowercased basename>-metadata.json`` for every binary it actually analyzed;
* ``blint-output.html``, a console rendering (ignored here).

A binary with no findings therefore has a metadata file but no ``findings.json``; an input blint
did not analyze has neither. The assembled ``analyzed`` list is what distinguishes "clean" from
"not analyzed", so callers can keep the latter a coverage gap.
"""

from __future__ import annotations

from collections.abc import Mapping
import json
from pathlib import Path
from typing import Any


SCHEMA = "appsec-review/blint-report/1"
FINDINGS_FILE = "findings.json"
REVIEWS_FILE = "reviews.json"
METADATA_SUFFIX = "-metadata.json"
MAX_REPORT_BYTES = 64 * 1024 * 1024
# Per-binary metadata carries exception and symbol tables, about 70 MB for a large game executable.
MAX_METADATA_BYTES = 128 * 1024 * 1024
MAX_ITEMS = 20_000
# Hardening facts kept from each per-binary metadata file (the rest — strings, symbols — is large).
_DIRECT_METADATA_FIELDS = (
    "file_path", "binary_type", "exe_type", "file_type", "machine_type",
    "is_pie", "has_nx", "relro", "static", "stripped", "rpath", "runpath",
    "is_shared_library", "has_canary", "fortify", "llvm_target_tuple",
)
METADATA_FIELDS = (
    *_DIRECT_METADATA_FIELDS,
    "canary", "pie", "nx", "fortify_source", "has_rpath", "has_runpath",
    "dso", "shared_library", "security_properties",
)
_PROPERTY_MAPPINGS: tuple[tuple[str, tuple[str, ...], tuple[str, ...]], ...] = (
    ("has_canary", ("canary", "has_canary"), ("has_canary", "canary")),
    ("is_pie", ("pie", "is_pie"), ("is_pie", "pie")),
    ("has_nx", ("nx", "has_nx"), ("has_nx", "nx")),
    ("relro", ("relro",), ("relro",)),
    ("fortify", ("fortify", "fortify_source"), ("fortify", "fortify_source")),
    ("static", ("static",), ("static",)),
    ("stripped", ("stripped",), ("stripped",)),
    ("rpath", ("rpath", "has_rpath"), ("rpath", "has_rpath")),
    ("runpath", ("runpath", "has_runpath"), ("runpath", "has_runpath")),
    ("is_shared_library", ("dso", "shared_library", "is_shared_library"),
     ("is_shared_library", "dso", "shared_library")),
)
FINDING_FIELDS = ("id", "title", "severity", "filename", "exe_name", "exe_type")


def _load(path: Path) -> Any:
    if path.stat().st_size > MAX_REPORT_BYTES:
        raise ValueError(f"blint report exceeds the parser byte bound: {path.name}")
    return json.loads(path.read_text(encoding="utf-8"))


def _first_non_none(mapping: Mapping[str, Any], keys: tuple[str, ...]) -> Any:
    for key in keys:
        if key in mapping and mapping[key] is not None:
            return mapping[key]
    return None


def _copy_security_properties(raw_props: Mapping[str, Any]) -> dict[str, Any]:
    props: dict[str, Any] = {}
    for key, value in raw_props.items():
        if not isinstance(key, str):
            continue
        if value is None or isinstance(value, (bool, int, float)):
            props[key] = value
        elif isinstance(value, str):
            props[key] = value[:1024]
        elif isinstance(value, list) and all(
            item is None or isinstance(item, (bool, int, float, str)) for item in value[:64]
        ):
            props[key] = [item[:1024] if isinstance(item, str) else item for item in value[:64]]
    for short_key, legacy_key in (("canary", "has_canary"), ("pie", "is_pie"), ("nx", "has_nx")):
        if _first_non_none(props, (short_key,)) is None:
            alias_val = _first_non_none(props, (legacy_key,))
            if alias_val is not None:
                props[short_key] = alias_val
    return props


def _assemble_metadata(report_name: str, document: Mapping[str, Any]) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "report": report_name,
        **{key: document[key] for key in _DIRECT_METADATA_FIELDS if key in document},
    }
    for canonical, _, top_keys in _PROPERTY_MAPPINGS:
        if entry.get(canonical) is None:
            fallback = _first_non_none(document, top_keys)
            if fallback is not None:
                entry[canonical] = fallback
    raw_props = document.get("security_properties")
    if isinstance(raw_props, Mapping):
        props = _copy_security_properties(raw_props)
        for canonical, prop_keys, _ in _PROPERTY_MAPPINGS:
            value = _first_non_none(props, prop_keys)
            if value is not None:
                entry[canonical] = value
        for short_key, canonical in (("canary", "has_canary"), ("pie", "is_pie"), ("nx", "has_nx")):
            if _first_non_none(props, (short_key,)) is None and entry.get(canonical) is not None:
                props[short_key] = entry[canonical]
        entry["security_properties"] = props
    return entry


def _items(document: Any, key: str) -> tuple[list[dict[str, Any]], bool, int]:
    values = document.get(key, []) if isinstance(document, Mapping) else []
    if not isinstance(values, list):
        raise ValueError(f"blint {key} report is malformed")
    return ([{**dict(item), "_native_selector": {"kind": "json_pointer", "value": f"/{key}/{index}"}}
             for index, item in enumerate(values[:MAX_ITEMS]) if isinstance(item, Mapping)],
            len(values) > MAX_ITEMS, len(values))


def assemble(reports_dir: Path) -> dict[str, Any]:
    """Read a blint ``--reports`` directory; malformed JSON raises (a parse gap, never 'clean').

    A metadata file over ``MAX_METADATA_BYTES`` is listed in ``skipped_metadata`` and the other
    binaries and all findings are kept.
    """
    findings_path, reviews_path = reports_dir / FINDINGS_FILE, reports_dir / REVIEWS_FILE
    finding_items, finding_truncated, finding_total = (
        _items(_load(findings_path), "findings") if findings_path.is_file() else ([], False, 0))
    review_items, review_truncated, review_total = (
        _items(_load(reviews_path), "reviews") if reviews_path.is_file() else ([], False, 0))
    findings = [{**{key: item.get(key) for key in FINDING_FIELDS if key in item},
                 "_native_selector": item["_native_selector"], "_native_report": FINDINGS_FILE}
                for item in finding_items]
    reviews = [{key: item.get(key) for key in ("id", "title", "severity", "filename", "exe_name")
                if key in item}
               for item in review_items]
    analyzed: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    metadata_paths = sorted(reports_dir.glob("*" + METADATA_SUFFIX))
    for path in metadata_paths[:MAX_ITEMS]:
        size = path.stat().st_size
        if size > MAX_METADATA_BYTES:
            skipped.append({"report": path.name, "size_bytes": size})
            continue
        document = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(document, Mapping):
            raise ValueError(f"blint metadata report is malformed: {path.name}")
        analyzed.append(_assemble_metadata(path.name, document))
    return {"schema": SCHEMA, "findings": findings, "finding_count": len(findings),
            "reviews": reviews, "analyzed": analyzed, "analyzed_count": len(analyzed),
            "skipped_metadata": skipped,
            "truncated": finding_truncated or review_truncated or len(metadata_paths) > MAX_ITEMS,
            "reported_counts": {"findings": finding_total, "reviews": review_total,
                                "analyzed": len(metadata_paths)}}


def write(reports_dir: Path, destination: Path) -> Path:
    destination.write_text(json.dumps(assemble(reports_dir), sort_keys=True), encoding="utf-8")
    return destination
