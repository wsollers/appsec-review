"""Pinned schema digests for ``job_threat_model_report``."""
from __future__ import annotations

from collections.abc import Mapping
from types import MappingProxyType

from appsec_review.jobs.engineering_contracts import (
    THREAT_MODEL_REPORT_HANDOFF_SCHEMA,
    THREAT_MODEL_REPORT_SCHEMA,
)

THREAT_MODEL_REPORT_SCHEMA_SHA256: Mapping[str, str] = MappingProxyType({
    "threat-model-report-handoff.schema.json": "7e7db5a6a7624a2046a2a14bfab6254b990c47416dd07d4578d161b56550e780",
    "threat-model-report.schema.json": "63f1c1e4dff756090a53e4a1b0a69c27f1186d83800712d50bfdc77e99e6cbbb",
})

PDF_RECEIPT_SCHEMA_SHA256: Mapping[str, str] = MappingProxyType({
    "common.schema.json": "760e72f05394555b87096aab72311eb30a29f2783421b02798a869cfff077211",
    "final-report-pdf-receipt.schema.json": "e7251e7025f9effd79a7390a1ae6119bd101eaf69d91c31d9b3f1ef57199134a",
})

__all__ = [
    "PDF_RECEIPT_SCHEMA_SHA256",
    "THREAT_MODEL_REPORT_HANDOFF_SCHEMA",
    "THREAT_MODEL_REPORT_SCHEMA",
    "THREAT_MODEL_REPORT_SCHEMA_SHA256",
]
