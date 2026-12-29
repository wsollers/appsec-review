"""Contract, artifact, topology, and settings unit tests for job_final_publication_gate."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.artifacts import PUBLICATION_GATE_DECISIONS, REVIEW_SCOPE
from appsec_review.jobs.engineering_contracts import FINAL_PUBLICATION_GATE_HANDOFF_SCHEMA
from appsec_review.jobs.job_final_publication_gate import build_job
from appsec_review.jobs.job_final_publication_gate.job import CONSUMES, JOB_ID, PRODUCES, TOPOLOGY, _validate
from appsec_review.jobs.job_final_publication_gate.settings import (
    SCHEMA_MAX_PACKAGES, FinalPublicationGateSettings,
)
from appsec_review.runtime.contracts import DispatchClass, TargetAccess, validate_job_artifacts
from appsec_review.runtime.registry import builtin_registry

ROOT = Path(__file__).resolve().parents[3]


def test_settings_parse_valid_bounds_and_reject_invalid_mappings() -> None:
    parsed = FinalPublicationGateSettings.from_mapping({"enabled": True, "max_packages": 1})
    assert parsed.enabled is True and parsed.max_packages == 1
    upper = FinalPublicationGateSettings.from_mapping({"enabled": False, "max_packages": SCHEMA_MAX_PACKAGES})
    assert upper.enabled is False and upper.max_packages == SCHEMA_MAX_PACKAGES

    for bad in (None, "not-a-mapping", {"enabled": True}, {"enabled": True, "max_packages": 10, "extra": 1}):
        with pytest.raises(ValueError, match="documented keys"):
            FinalPublicationGateSettings.from_mapping(bad)  # type: ignore[arg-type]

    for bad_enabled in (1, "true", None):
        with pytest.raises(ValueError, match="enabled must be a boolean"):
            FinalPublicationGateSettings.from_mapping({"enabled": bad_enabled, "max_packages": 10})

    for bad_limit in (True, False, 0, -5, SCHEMA_MAX_PACKAGES + 1, "10", 1.5):
        with pytest.raises(ValueError, match="max_packages must be an integer"):
            FinalPublicationGateSettings.from_mapping({"enabled": True, "max_packages": bad_limit})


def test_job_contract_datasets_registry_and_input_validator_parity() -> None:
    config = load_config(ROOT / "appsec-review.toml")
    job_cfg = config.job(JOB_ID)
    job = builtin_registry().build(JOB_ID)
    validate_job_artifacts(job)
    assert job.job_id == JOB_ID
    assert job.schema_identity == FINAL_PUBLICATION_GATE_HANDOFF_SCHEMA
    assert job.produces == PRODUCES == (PUBLICATION_GATE_DECISIONS, REVIEW_SCOPE)
    assert job.consumes == CONSUMES
    assert job.dispatch == DispatchClass.REVIEW_GRAPH
    assert job.target_access == TargetAccess.ACCEPTED_EVIDENCE
    assert job.propagate_handoff is True
    assert tuple(u.unit_id for u in job.units) == (
        "load.verify_review", "gate.classify", "acceptance.publish_handoff",
    )
    assert {
        "job_inference_security_review", "job_poc_generation", "job_remediation_planning",
        "job_remediation_validation", "job_dossier_publication", "job_language_build",
    } <= set(job.upstream_jobs)

    _validate(SimpleNamespace(config=job_cfg), None)
    with pytest.raises(ValueError, match="topology does not match"):
        _validate(SimpleNamespace(config=SimpleNamespace(steps={"load": None, "gate": None}, step=job_cfg.step, settings=job_cfg.settings)), None)

    def broken_step(name: str):
        return SimpleNamespace(tasks=("wrong_task",)) if name == "gate" else job_cfg.step(name)

    with pytest.raises(ValueError, match="task configuration mismatch: gate"):
        _validate(SimpleNamespace(config=SimpleNamespace(steps=TOPOLOGY, step=broken_step, settings=job_cfg.settings)), None)
    with pytest.raises(ValueError, match="max_packages"):
        _validate(SimpleNamespace(config=SimpleNamespace(steps=TOPOLOGY, step=job_cfg.step, settings={"enabled": True, "max_packages": 0})), None)
    assert build_job(repository_root=ROOT).job_id == JOB_ID
