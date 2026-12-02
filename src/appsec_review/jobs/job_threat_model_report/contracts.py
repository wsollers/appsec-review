"""Pinned schema digests for ``job_threat_model_report``."""
from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

from appsec_review.jobs.engineering_contracts import (
    THREAT_MODEL_REPORT_HANDOFF_SCHEMA,
    THREAT_MODEL_REPORT_SCHEMA,
)

THREAT_MODEL_REPORT_SCHEMA_SHA256: Mapping[str, str] = MappingProxyType({
    "threat-model-report-handoff.schema.json": "7dc2ed60c737ffc58b9c6e9e4fc205e98fb08a483318c88276e239095c752641",
    "threat-model-report.schema.json": "a4ca74a6d28fe73e3682df374f7c9f1a729c1c071c87738a1c0585d03c9c7f25",
})

PDF_RECEIPT_SCHEMA_SHA256: Mapping[str, str] = MappingProxyType({
    "common.schema.json": "5a81b5d22f8b55c5261e9b00b683f313a66e30f4263412815c2e22c70129add5",
    "final-report-pdf-receipt.schema.json": "e7251e7025f9effd79a7390a1ae6119bd101eaf69d91c31d9b3f1ef57199134a",
})

__all__ = [
    "PDF_RECEIPT_SCHEMA_SHA256",
    "THREAT_MODEL_REPORT_HANDOFF_SCHEMA",
    "THREAT_MODEL_REPORT_SCHEMA",
    "THREAT_MODEL_REPORT_SCHEMA_SHA256",
]
