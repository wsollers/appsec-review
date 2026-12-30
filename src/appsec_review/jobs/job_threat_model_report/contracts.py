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
    "threat-model-report.schema.json": "2a6828209b588adc474f58edc139a8092d3b4b16b5fe98153625a4bd322915d1",
})

PDF_RECEIPT_SCHEMA_SHA256: Mapping[str, str] = MappingProxyType({
    "common.schema.json": "5dad4c421d43facd4ac346c0e4e3dc72ac4e56c06f3cb834f98634e857e26793",
    "final-report-pdf-receipt.schema.json": "e7251e7025f9effd79a7390a1ae6119bd101eaf69d91c31d9b3f1ef57199134a",
})

__all__ = [
    "PDF_RECEIPT_SCHEMA_SHA256",
    "THREAT_MODEL_REPORT_HANDOFF_SCHEMA",
    "THREAT_MODEL_REPORT_SCHEMA",
    "THREAT_MODEL_REPORT_SCHEMA_SHA256",
]
