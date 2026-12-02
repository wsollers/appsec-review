"""Contract, dataset, schema, operational, topology, and settings unit tests for job_threat_model_report."""
from __future__ import annotations

import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.config.operational import OPERATIONAL_SETTINGS
from appsec_review.indexing.input_matrix import job_contract_matrix
from appsec_review.jobs.engineering_contracts import (
    THREAT_MODEL_REPORT_HANDOFF_SCHEMA,
    THREAT_MODEL_REPORT_SCHEMA,
)
from appsec_review.jobs.job_threat_model_report import JOB_ID, build_job
from appsec_review.jobs.job_threat_model_report.contracts import (
    PDF_RECEIPT_SCHEMA_SHA256,
    THREAT_MODEL_REPORT_SCHEMA_SHA256,
)
from appsec_review.jobs.job_threat_model_report.datasets import (
    CONSUMES,
    CONTRACT,
    DATASETS,
)
from appsec_review.jobs.job_threat_model_report.job import TOPOLOGY, _validate
from appsec_review.jobs.job_threat_model_report.settings import (
    DEFAULT_IMAGE_ID,
    DEFAULT_IMAGE_TAG,
    ThreatModelReportSettings,
)
from appsec_review.orchestration.topology import WAVE1_REQUIRED, describe_wave1, wave1_dependencies
from appsec_review.runtime.contracts import (
    Availability,
    DispatchClass,
    EvidenceAuthority,
    InputChannel,
    MissingPolicy,
    TargetAccess,
)
from appsec_review.runtime.registry import builtin_registry

ROOT = Path(__file__).resolve().parents[3]
IMAGE_TAG = DEFAULT_IMAGE_TAG
IMAGE_ID = "sha256:" + "ab" * 32


def test_schema_files_exist_and_match_pinned_digests() -> None:
    schema_dir = ROOT / "docs" / "schemas" / "threat-model-report" / "v1"
    for filename, expected_sha in THREAT_MODEL_REPORT_SCHEMA_SHA256.items():
        path = schema_dir / filename
        assert path.is_file(), f"missing schema {filename}"
        assert hashlib.sha256(path.read_bytes()).hexdigest() == expected_sha

    gate_dir = ROOT / "docs" / "schemas" / "final-report"
    for filename, expected_sha in PDF_RECEIPT_SCHEMA_SHA256.items():
        path = gate_dir / filename
        assert path.is_file(), f"missing receipt schema {filename}"
        assert hashlib.sha256(path.read_bytes()).hexdigest() == expected_sha


def test_settings_defaults_bounds_identity_and_invalid_inputs() -> None:
    defaults = ThreatModelReportSettings.defaults()
    assert defaults.enabled is True
    assert defaults.include_pieces is True
    assert defaults.include_roles_and_assumptions is True
    assert defaults.include_boundary_controls is True
    assert defaults.max_threats_per_section == 200
    assert defaults.table_page_rows == 18
    assert defaults.render_pdf is False
    assert defaults.image_tag == IMAGE_TAG
    assert defaults.image_id == DEFAULT_IMAGE_ID

    base = defaults.as_dict()
    assert ThreatModelReportSettings.from_mapping(base) == defaults

    custom = ThreatModelReportSettings.from_mapping(
        {
            "enabled": True,
            "include_pieces": False,
            "include_roles_and_assumptions": False,
            "include_boundary_controls": True,
            "max_threats_per_section": 25,
            "table_page_rows": 12,
            "render_pdf": True,
            "image_tag": IMAGE_TAG,
            "image_id": IMAGE_ID,
            "render_timeout_seconds": 120,
            "max_pdf_bytes": 16777216,
        }
    )
    assert custom.identity() == {
        "include_pieces": False,
        "include_roles_and_assumptions": False,
        "include_boundary_controls": True,
        "max_threats_per_section": 25,
        "table_page_rows": 12,
    }
    assert custom.pdf_identity()["image_id"] == IMAGE_ID
    assert custom.settings_sha256() != defaults.settings_sha256()

    for bad_mapping in (None, "bad", ["list"], {}, {**base, "unknown_setting": 1}):
        with pytest.raises(ValueError, match="documented keys"):
            ThreatModelReportSettings.from_mapping(bad_mapping)  # type: ignore[arg-type]

    for bool_key in (
        "enabled",
        "include_pieces",
        "include_roles_and_assumptions",
        "include_boundary_controls",
        "render_pdf",
    ):
        for bad_bool in (1, 0, "true", None):
            with pytest.raises(ValueError, match=f"{bool_key} must be a boolean"):
                ThreatModelReportSettings.from_mapping({**base, bool_key: bad_bool})

    for bad_max in (0, 2001, True, "200", None):
        with pytest.raises(ValueError, match="max_threats_per_section must be an integer in"):
            ThreatModelReportSettings.from_mapping({**base, "max_threats_per_section": bad_max})

    for bad_rows in (4, 101, False, "18", None):
        with pytest.raises(ValueError, match="table_page_rows must be an integer in"):
            ThreatModelReportSettings.from_mapping({**base, "table_page_rows": bad_rows})

    for bad_timeout in (0, 601, True, "300", None):
        with pytest.raises(ValueError, match="render_timeout_seconds must be an integer in"):
            ThreatModelReportSettings.from_mapping({**base, "render_timeout_seconds": bad_timeout})

    for bad_bytes in (0, 67108865, False, 1.5, None):
        with pytest.raises(ValueError, match="max_pdf_bytes must be an integer in"):
            ThreatModelReportSettings.from_mapping({**base, "max_pdf_bytes": bad_bytes})

    for bad_tag in ("", " tag", "-tag", None, 42):
        with pytest.raises(ValueError, match="image_tag must be a nonempty image tag"):
            ThreatModelReportSettings.from_mapping({**base, "image_tag": bad_tag})

    for bad_id in ("latest", "sha256:abc", "ab" * 32, None):
        with pytest.raises(ValueError, match="image_id must be an immutable sha256 image identity"):
            ThreatModelReportSettings.from_mapping({**base, "image_id": bad_id})


def test_contract_datasets_registry_operational_and_topology_parity() -> None:
    config = load_config(ROOT / "appsec-review.toml")
    registry = builtin_registry()
    registry.require_matches(config.jobs.keys(), surface="appsec-review.toml")
    job = registry.build(JOB_ID)
    job_cfg = config.job(JOB_ID)

    assert job.job_id == JOB_ID == "job_threat_model_report"
    assert job.name == job_cfg.name == "threat_model_report"
    assert job.schema_identity == THREAT_MODEL_REPORT_HANDOFF_SCHEMA
    assert job.strict_gaps is True
    assert job.contract == CONTRACT
    assert job.datasets == DATASETS
    assert job.consumes == CONSUMES == ("job_threat_model_generation",)

    assert CONTRACT.dispatch is DispatchClass.REVIEW_GRAPH
    assert CONTRACT.target_access is TargetAccess.ACCEPTED_EVIDENCE
    assert CONTRACT.schedule_after == ("job_threat_model_generation",)
    assert all(inp.channel is InputChannel.HANDOFF for inp in CONTRACT.inputs)
    assert all(inp.authority is EvidenceAuthority.ROUTING_CONTEXT for inp in CONTRACT.inputs)
    handoff_inputs = [inp for inp in CONTRACT.inputs if inp.output_kind == "handoff"]
    dataset_inputs = [inp for inp in CONTRACT.inputs if inp.output_kind != "handoff"]
    assert len(handoff_inputs) == 1
    assert handoff_inputs[0].availability is Availability.REQUIRED
    assert handoff_inputs[0].missing is MissingPolicy.REJECT
    assert {inp.output_kind for inp in dataset_inputs} == {
        "generated_dfd",
        "generated_threat_model",
        "generated_model_evidence",
        "generated_model_views",
        "threat_model_documents",
    }

    assert len(DATASETS) == 1
    ds = DATASETS[0]
    assert ds.output_kind == "threat_model_reports"
    assert ds.schema == THREAT_MODEL_REPORT_SCHEMA
    assert ds.disposition == "artifact_only"
    assert ds.authority is EvidenceAuthority.ROUTING_CONTEXT

    assert {step: tuple(job_cfg.step(step).tasks) for step in job_cfg.steps} == dict(TOPOLOGY)

    wave1 = describe_wave1(config, registry)
    jobs = {entry["job_id"]: entry for entry in wave1["jobs"]}
    order = list(jobs)
    assert (
        order.index("job_threat_model_generation")
        < order.index(JOB_ID)
        < order.index("job_review_data_indexing")
    )
    assert jobs[JOB_ID]["dependencies"] == ["job_threat_model_generation"]
    assert jobs[JOB_ID]["upstream_handoffs"] == ["job_threat_model_generation"]
    assert JOB_ID in jobs["job_review_data_indexing"]["dependencies"]
    assert JOB_ID in jobs["job_review_data_indexing"]["upstream_handoffs"]

    op_keys = {setting.path for setting in OPERATIONAL_SETTINGS if setting.job_id == JOB_ID}
    assert op_keys == {
        ("settings", "max_pdf_bytes"),
        ("settings", "max_threats_per_section"),
        ("settings", "render_timeout_seconds"),
        ("settings", "table_page_rows"),
    }

    matrix_entries = {row["job_id"]: row for row in job_contract_matrix(config, registry)}
    assert JOB_ID in matrix_entries
    assert [ds["output_kind"] for ds in matrix_entries[JOB_ID]["datasets"]] == ["threat_model_reports"]

    from dataclasses import replace

    disabled_ctx = SimpleNamespace(
        config=replace(job_cfg, settings={**job_cfg.settings, "enabled": False})
    )
    with pytest.raises(ValueError, match="job_threat_model_report is disabled"):
        _validate(disabled_ctx)  # type: ignore[arg-type]

    # Disabling job_threat_model_generation while keeping job_threat_model_report enabled must fail topology validation.
    with pytest.raises(ValueError, match="job_threat_model_report requires enabled job_threat_model_generation"):
        wave1_dependencies((WAVE1_REQUIRED - {"job_threat_model_generation"}) | {JOB_ID})
