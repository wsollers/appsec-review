"""Deterministic static-analysis evidence collection job."""

from .job import CAPABILITIES, CONSUMES, PRODUCES, TOPOLOGY, build_job, load_target_catalog, plan_applicability

__all__ = [
    "CAPABILITIES",
    "CONSUMES",
    "PRODUCES",
    "TOPOLOGY",
    "build_job",
    "load_target_catalog",
    "plan_applicability",
]
