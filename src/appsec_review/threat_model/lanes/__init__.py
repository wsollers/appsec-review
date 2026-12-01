"""Evidence lanes of the generated threat model (T-107); each is a pure function over an EvidenceView."""
from __future__ import annotations

from appsec_review.threat_model.lanes.declarations import extract_declarations
from appsec_review.threat_model.lanes.interactions import extract_interactions, interactions
from appsec_review.threat_model.lanes.structure import structure

__all__ = [
    "extract_declarations",
    "extract_interactions",
    "interactions",
    "structure",
]
