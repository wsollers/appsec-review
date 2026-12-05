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
    "threat-model-report.schema.json": "6925868e4d39b9aba9326098876bd8a461bf570c7199843cf0014fd0ca4e3e23",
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
