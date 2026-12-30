"""Pinned schema digests for ``job_detailed_finding_report``."""
from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

from appsec_review.jobs.engineering_contracts import (
    DETAILED_FINDING_REPORT_HANDOFF_SCHEMA,
    DETAILED_FINDING_REPORT_SCHEMA,
)

DETAILED_FINDING_REPORT_SCHEMA_SHA256: Mapping[str, str] = MappingProxyType({
    "detailed-finding-report-handoff.schema.json": "bd3d0fea3a6bff68ef28fd6060453106a86ca4efd80df1e64d20afc19b519a6f",
    "detailed-finding-report.schema.json": "1a62342d5a589b0841e998a8a133a9f4466c10be4baf8b4bdd3514bcccb82b36",
})

GATE_SCHEMA_SHA256: Mapping[str, str] = MappingProxyType({
    "common.schema.json": "2001c936b01c0d366244d62cabdf5b17c62e09b7365d44970a4929a69cc8cb5d",
    "final-publication-gate.schema.json": "9b0f659636a27b9ddc0e9a1e3e4d8370e685d0acb3d1aa8a44ed302e7b9dc9d0",
    "final-report-pdf-receipt.schema.json": "e7251e7025f9effd79a7390a1ae6119bd101eaf69d91c31d9b3f1ef57199134a",
})

__all__ = [
    "DETAILED_FINDING_REPORT_HANDOFF_SCHEMA",
    "DETAILED_FINDING_REPORT_SCHEMA",
    "DETAILED_FINDING_REPORT_SCHEMA_SHA256",
    "GATE_SCHEMA_SHA256",
]
