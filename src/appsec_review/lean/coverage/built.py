"""Rows that show the built files as they are, and where each function ended up in them."""
from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from typing import Any

from appsec_review.retrieval.model import sanitize_producer_data

from .binaries import Binary, BinaryEvidence, DebugFunction
from .placement import IN_BINARY, INLINED, NOT_CHECKED, Found, Placement, Wanted
from .records import Inputs, Row

#: What a reader must not conclude from a function being found.
NOT_A_MATCH = ("Finding the function shows that code of it ships. It does not show that a Lean model behaves like "
               "that code.")


def placement_of(wanted: Wanted, rows: Sequence[tuple[Binary, DebugFunction]]) -> Placement:
    """Where a function is that only the debug information names."""
    by_image: dict[str, list[tuple[Binary, DebugFunction]]] = defaultdict(list)
    for image, row in rows:
        by_image[image.sha256].append((image, row))
    found = []
    for group in by_image.values():
        functions = tuple(row for _image, row in group)
        item = Found(group[0][0], IN_BINARY if any(row.ranges for row in functions) else INLINED,
                     source_check="debug_information", debug=functions)
        item.ranges = tuple(sorted({part for row in functions for part in row.ranges}))
        item.callers = _callers(functions)
        found.append(item)
    status = IN_BINARY if any(row.status == IN_BINARY for row in found) else INLINED
    return Placement(wanted, status, found)


def _callers(rows: Iterable[DebugFunction]) -> tuple[tuple[str, int], ...]:
    counts: dict[str, int] = defaultdict(int)
    for row in rows:
        for caller, _ranges in row.inlined:
            counts[caller] += 1
    return tuple(sorted(counts.items()))


def _options_used(evidence: BinaryEvidence, wanted: Wanted, found: Found) -> list[str]:
    """The options of the object files this code can have come from. More than one means it is not known which."""
    linked = [row for row in evidence.compiled(wanted.name) if found.binary.sha256 in evidence.images_of(row)]
    units = {row.unit for row in found.debug if row.unit}
    if units and (exact := [row for row in linked if row.unit in units]):
        linked = exact
    if not linked and units:
        linked = [row for row in evidence.role("object")
                  if row.unit in units and found.binary.sha256 in evidence.images_of(row)]
    return sorted({row.flags for row in linked if row.flags})


def placement_rows(key: str, placement: Placement, evidence: BinaryEvidence) -> list[Row]:
    rows = []
    for found in placement.found:
        image = found.binary
        rows.append({
            "function_key": key, "binary_sha256": image.sha256, "binary": image.name, "build_id": image.build_id,
            "status": found.status, "reason": found.reason, "source_check": found.source_check,
            "addresses": [hex(item) for item in found.addresses],
            "ranges": [[hex(start), hex(end)] for start, end in found.ranges],
            "separate_copies": len(found.addresses or found.ranges),
            "inlined_into": [{"function": name, "copies": count} for name, count in found.callers],
            "other_symbols": list(found.variants),
            "flags": _options_used(evidence, placement.wanted, found),
            "debug_symbols": sorted({row.identity for row in found.debug}),
            "source_places": sorted({f"{row.path}:{row.line}" for row in found.debug if row.path}),
            "sources": image.sources,
        })
    return rows


def binary_rows(evidence: BinaryEvidence) -> list[Row]:
    return [{
        "sha256": row.sha256, "name": row.name, "role": row.role, "kind": row.kind, "build_id": row.build_id,
        "delivery_status": row.delivery, "symbol_table": row.symbol_table, "debug_information": row.debug,
        "debug_information_gap": row.debug_gap, "third_party_records_left_out": row.left_out,
        "compiled_from": row.unit, "flags": row.flags, "linked_into": sorted(row.linked_into),
        "identities": sorted(row.identities), "sources": row.sources,
    } for row in sorted(evidence.binaries.values(), key=lambda row: row.sha256)]


def flag_rows(evidence: BinaryEvidence) -> list[Row]:
    return [{**row, "options": sanitize_producer_data(row["options"])} for _key, row in sorted(evidence.flags.items())]


def compiled_versions(placement: Placement | None, evidence: BinaryEvidence) -> Row | None:
    """How often the function was compiled before linking, or nothing when no object file is indexed."""
    if placement is None or not evidence.role("object"):
        return None
    return {"count": len(placement.compiled),
            "objects": [{"object": row.name, "sha256": row.sha256, "unit": row.unit, "flags": row.flags}
                        for row in placement.compiled]}


def build_summary(placement: Placement | None) -> Row:
    if placement is None:
        return {"status": NOT_CHECKED, "programs": [], "not_found_because": {}}
    return {"status": placement.status, "programs": sorted(row.binary.name for row in placement.found),
            "not_found_because": dict(sorted(Counter(placement.elsewhere.values()).items()))}


def report_evidence_gaps(evidence: BinaryEvidence, inputs: Inputs) -> None:
    if not evidence.images:
        inputs.gap("no_binary_evidence", "build", "no program or shared library of this build is indexed, so nothing "
                                                  "here says what ships")
        return
    if not evidence.commands:
        inputs.gap("no_build_commands", "build", "the compiler options of the built files are unknown")
    for image in evidence.images:
        missing = [text for text, wrong in (
            (f"symbol table: {image.symbol_table}", image.symbol_table != "complete"),
            (f"debug information: {image.debug}" + (f" ({image.debug_gap})" if image.debug_gap else ""),
             image.debug != "usable"),
            ("no build ID", image.build_id is None)) if wrong]
        if missing:
            inputs.gap("binary_evidence_incomplete", image.name, "; ".join(missing))


def differing_options(model: Sequence[str], built: Sequence[str]) -> dict[str, Any]:
    """Options only one side was built with. No ``-O`` option means ``-O0``."""
    return {"only_model": [item for item in model if item not in built],
            "only_built": [item for item in built if item not in model]}
