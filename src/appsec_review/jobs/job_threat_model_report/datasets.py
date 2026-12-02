"""Dataset publication declarations and input contract for ``job_threat_model_report``."""
from __future__ import annotations

from appsec_review.jobs.engineering_contracts import THREAT_MODEL_REPORT_SCHEMA
from appsec_review.jobs.job_threat_model_generation.datasets import DATASETS as _THREAT_MODEL_DATASETS
from appsec_review.runtime.contracts import (
    Availability,
    DispatchClass,
    JobContract,
    MissingPolicy,
    TargetAccess,
    accepted_inputs,
)
from appsec_review.runtime.datasets import EvidenceAuthority, artifact_only

_A = "data/jobs/job_threat_model_report/attempts/*"

DATASETS = (
    artifact_only(
        "threat_model_reports",
        "acceptance",
        "threat_model",
        THREAT_MODEL_REPORT_SCHEMA,
        "The machine-readable STRIDE threat model report (threat-model-report.json), its deterministic Markdown "
        "(threat-model-report.md), HTML (threat-model-report.html), standalone SVG diagrams (diagrams/**), and "
        "vector LaTeX/PDF (threat-model-report.tex, threat-model-report.pdf, receipt.json and retained renderer "
        "logs), all hash-pinned by the accepted handoff.",
        artifacts=(
            _A + "/steps/load/**",
            _A + "/steps/report/tasks/assemble/**",
            _A + "/steps/report/tasks/render/**",
            _A + "/steps/report/tasks/render_pdf/**",
            _A + "/steps/acceptance/**",
        ),
        reason="rendered visual STRIDE threat-model report; routing context, not general retrieval evidence",
        sensitivity="internal",
        authority=EvidenceAuthority.ROUTING_CONTEXT,
    ),
)

CONTRACT = JobContract(
    inputs=tuple(
        accepted_inputs(
            "job_threat_model_generation",
            _THREAT_MODEL_DATASETS,
            output_kinds=(
                "generated_dfd",
                "generated_threat_model",
                "generated_model_evidence",
                "generated_model_views",
                "threat_model_documents",
            ),
            availability=Availability.REQUIRED,
            missing=MissingPolicy.REJECT,
            authority=EvidenceAuthority.ROUTING_CONTEXT,
        )
    ),
    schedule_after=("job_threat_model_generation",),
    dispatch=DispatchClass.REVIEW_GRAPH,
    target_access=TargetAccess.ACCEPTED_EVIDENCE,
    always_execute=False,
    propagate_handoff=True,
)

CONSUMES = CONTRACT.consumes
