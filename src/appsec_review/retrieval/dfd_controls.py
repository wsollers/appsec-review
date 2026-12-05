"""Closed lookup contract for generated DFD routing metadata, not scanner findings."""

import re


QUERY = "query_dfd_controls"
SCHEMA = "appsec-review/dfd-control-lookup/1"
SHARD = "threat-model-stride"
PRODUCER = "job_threat_model_generation"
SUBJECT = r"(?:flow|threat):[0-9a-f]{16}"
VIEWS = ("assessment", "boundary_context")


def validate_lookup(subject: str, view: str) -> None:
    if not isinstance(subject, str) or not re.fullmatch(SUBJECT, subject):
        raise ValueError("an exact flow or threat identity is required")
    if view not in VIEWS or (view == "boundary_context" and not subject.startswith("flow:")):
        raise ValueError("boundary context requires a flow identity")
