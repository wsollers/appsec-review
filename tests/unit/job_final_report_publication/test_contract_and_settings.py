"""Contract, dataset, topology, and settings unit tests for job_final_report_publication."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.engineering_contracts import (
    FINAL_REPORT_HANDOFF_SCHEMA, FINAL_REPORT_SCHEMA,
)
from appsec_review.jobs.artifacts import (
    FINAL_REPORT_LEAN_COVERAGE, FINAL_REPORT_PUBLICATIONS, FINAL_REPORT_SARIF, FINAL_REPORT_SARIF_ACCOUNTING,
    LEAN_COVERAGE_INDEX, LEAN_COVERAGE_MANIFEST, PUBLICATION_GATE_DECISIONS,
)
from appsec_review.jobs.job_final_report_publication import JOB_ID, build_job
from appsec_review.jobs.job_final_report_publication.job import CONSUMES, PRODUCES, TOPOLOGY, _validate
from appsec_review.jobs.job_final_report_publication.settings import FinalReportSettings
from appsec_review.jobs.lean_decisions import PAGE_INPUTS
from appsec_review.orchestration.topology import describe_wave1, wave1_dependencies
from appsec_review.runtime.contracts import DispatchClass, TargetAccess, validate_job_artifacts
from appsec_review.runtime.registry import builtin_registry

ROOT = Path(__file__).resolve().parents[3]
IMAGE_TAG = "appsec-review/tool-report-latex:1.0.0"
IMAGE_ID = "sha256:" + "ab" * 32
PDF = {"render_pdf": True, "image_tag": IMAGE_TAG, "image_id": IMAGE_ID, "render_timeout_seconds": 600,
       "max_pdf_bytes": 16777216}


def test_settings_parse_bounds_identity_and_reject_invalid_mappings() -> None:
    lower = FinalReportSettings.from_mapping(
        {"enabled": True, "markdown_evidence_ids": 0, "markdown_gap_ids": 0, **PDF,
         "render_timeout_seconds": 1, "max_pdf_bytes": 1}
    )
    assert lower == FinalReportSettings(True, 0, 0, True, IMAGE_TAG, IMAGE_ID, 1, 1)
    assert lower.identity() == {"markdown_evidence_ids": 0, "markdown_gap_ids": 0}
    assert lower.pdf_identity() == {**PDF, "render_timeout_seconds": 1, "max_pdf_bytes": 1}
    assert lower.settings_sha256() != FinalReportSettings.from_mapping(
        {"enabled": True, "markdown_evidence_ids": 0, "markdown_gap_ids": 0, **PDF}).settings_sha256()

    upper = FinalReportSettings.from_mapping(
        {"enabled": False, "markdown_evidence_ids": 256, "markdown_gap_ids": 256, **PDF, "render_pdf": False,
         "max_pdf_bytes": 67108864}
    )
    assert upper == FinalReportSettings(False, 256, 256, False, IMAGE_TAG, IMAGE_ID, 600, 67108864)
    assert upper.identity() == {"markdown_evidence_ids": 256, "markdown_gap_ids": 256}

    for bad in (
        None,
        "not-a-mapping",
        {"enabled": True, "markdown_evidence_ids": 8, **PDF},
        {"enabled": True, "markdown_evidence_ids": 8, "markdown_gap_ids": 16},
        {"enabled": True, "markdown_evidence_ids": 8, "markdown_gap_ids": 16, **PDF, "extra": 1},
    ):
        with pytest.raises(ValueError, match="documented keys"):
            FinalReportSettings.from_mapping(bad)  # type: ignore[arg-type]

    for bad_enabled in (1, 0, "true", None):
        with pytest.raises(ValueError, match="enabled must be a boolean"):
            FinalReportSettings.from_mapping(
                {"enabled": bad_enabled, "markdown_evidence_ids": 8, "markdown_gap_ids": 16, **PDF}
            )
        with pytest.raises(ValueError, match="render_pdf must be a boolean"):
            FinalReportSettings.from_mapping(
                {"enabled": True, "markdown_evidence_ids": 8, "markdown_gap_ids": 16, **PDF, "render_pdf": bad_enabled}
            )

    for key in ("markdown_evidence_ids", "markdown_gap_ids"):
        for bad_bound in (True, False, -1, 257, "8", 1.5, None):
            payload = {"enabled": True, "markdown_evidence_ids": 8, "markdown_gap_ids": 16, **PDF, key: bad_bound}
            with pytest.raises(ValueError, match=f"{key} must be an integer in \\[0, 256\\]"):
                FinalReportSettings.from_mapping(payload)

    base = {"enabled": True, "markdown_evidence_ids": 8, "markdown_gap_ids": 16, **PDF}
    for key, bad_bounds in (("render_timeout_seconds", (0, 28801, True, "600", None)),
                            ("max_pdf_bytes", (0, 67108865, False, 1.0, None))):
        for bad_bound in bad_bounds:
            with pytest.raises(ValueError, match=f"{key} must be an integer in"):
                FinalReportSettings.from_mapping({**base, key: bad_bound})
    for bad_tag in ("", " tag", "-tag", None, 1):
        with pytest.raises(ValueError, match="image_tag must be a nonempty image tag"):
            FinalReportSettings.from_mapping({**base, "image_tag": bad_tag})
    for bad_id in ("latest", "sha256:abc", "ab" * 32, None):
        with pytest.raises(ValueError, match="image_id must be an immutable sha256 image identity"):
            FinalReportSettings.from_mapping({**base, "image_id": bad_id})


def test_contract_datasets_registry_topology_and_input_validator_parity() -> None:
    config = load_config(ROOT / "appsec-review.toml")
    job_cfg = config.job(JOB_ID)
    registry = builtin_registry()
    job = registry.build(JOB_ID)

    validate_job_artifacts(job)
    assert job.job_id == JOB_ID == "job_final_report_publication"
    assert job.name == "final_report_publication"
    assert job.schema_identity == FINAL_REPORT_HANDOFF_SCHEMA
    assert job.produces == PRODUCES == (
        FINAL_REPORT_PUBLICATIONS, FINAL_REPORT_SARIF, FINAL_REPORT_SARIF_ACCOUNTING,
        FINAL_REPORT_LEAN_COVERAGE,
    )
    assert job.consumes == CONSUMES == (
        PUBLICATION_GATE_DECISIONS, *PAGE_INPUTS, LEAN_COVERAGE_INDEX, LEAN_COVERAGE_MANIFEST)
    assert LEAN_COVERAGE_INDEX.optional and LEAN_COVERAGE_MANIFEST.optional and FINAL_REPORT_LEAN_COVERAGE.optional
    assert job.upstream_jobs == ("job_final_publication_gate", "job_lean_round_record", "job_lean_claim_intake",
                                 "job_dependency_intelligence", "job_lean_coverage_indexing")
    assert job.schedule_after == ("job_final_publication_gate",)
    assert job.dispatch == DispatchClass.REVIEW_GRAPH
    assert job.target_access == TargetAccess.ACCEPTED_EVIDENCE
    assert job.always_execute is False
    assert job.propagate_handoff is True
    assert FINAL_REPORT_SCHEMA.startswith("appsec-review/final-report/")

    assert tuple(u.unit_id for u in job.units) == (
        "load.accepted_gate",
        "report.assemble",
        "report.render",
        "report.render_pdf",
        "acceptance.publish_handoff",
    )
    assert {u.unit_id: u.dependencies for u in job.units} == {
        "load.accepted_gate": (),
        "report.assemble": ("load.accepted_gate",),
        "report.render": ("load.accepted_gate", "report.assemble"),
        "report.render_pdf": ("load.accepted_gate", "report.assemble"),
        "acceptance.publish_handoff": ("load.accepted_gate", "report.assemble", "report.render", "report.render_pdf"),
    }
    assert TOPOLOGY == {"load": ("accepted_gate",), "report": ("assemble", "render", "render_pdf"),
                        "acceptance": ("publish_handoff",)}
    assert tuple(job_cfg.step("report").tasks) == ("assemble", "render", "render_pdf")
    assert job_cfg.settings["render_pdf"] is True and job_cfg.settings["image_id"].startswith("sha256:")

    wave = {item["job_id"]: item for item in describe_wave1(config, registry)["jobs"]}
    assert wave[JOB_ID]["dependencies"] == ["job_final_publication_gate"]
    depended = {dep for item in wave.values() for dep in item["dependencies"]}
    assert JOB_ID not in depended

    without_self = set(registry.job_ids()) - {"job_third_party_data_sync", JOB_ID}
    assert JOB_ID not in (wave1_dependencies(without_self) or {})

    job.input_validators[0](SimpleNamespace(config=job_cfg), None)
    _validate(SimpleNamespace(config=job_cfg), None)

    wrong_steps = SimpleNamespace(
        config=SimpleNamespace(steps={"load": None, "report": None}, step=job_cfg.step, settings=job_cfg.settings)
    )
    with pytest.raises(ValueError, match="final report topology does not match configuration"):
        _validate(wrong_steps, None)

    for bad_step in ("load", "report", "acceptance"):
        def broken_step(name: str, target: str = bad_step):
            if name == target:
                return SimpleNamespace(tasks=("unexpected_task",))
            return job_cfg.step(name)

        wrong_tasks = SimpleNamespace(
            config=SimpleNamespace(steps=TOPOLOGY, step=broken_step, settings=job_cfg.settings)
        )
        with pytest.raises(ValueError, match=f"final report task configuration mismatch: {bad_step}"):
            _validate(wrong_tasks, None)

    wrong_settings = SimpleNamespace(
        config=SimpleNamespace(
            steps=TOPOLOGY,
            step=job_cfg.step,
            settings={"enabled": True, "markdown_evidence_ids": -1, "markdown_gap_ids": 16, **PDF},
        )
    )
    with pytest.raises(ValueError, match="markdown_evidence_ids"):
        _validate(wrong_settings, None)

    direct = build_job(repository_root=ROOT)
    assert direct.job_id == JOB_ID


def test_schema_digests_and_profile_enum_match_repository_contracts() -> None:
    import hashlib
    import json
    from appsec_review.config.loader import PROFILES
    from appsec_review.jobs.job_final_report_publication.contracts import FINAL_REPORT_SCHEMA_SHA256

    schema_dir = ROOT / "docs" / "schemas" / "final-report"
    on_disk = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(schema_dir.glob("*.schema.json"))}
    assert dict(FINAL_REPORT_SCHEMA_SHA256) == on_disk

    v4 = json.loads((schema_dir / "final-report-v4.schema.json").read_text(encoding="utf-8"))
    enum_profiles = set(v4["properties"]["provenance"]["properties"]["configuration_profile"]["properties"]["name"]["enum"])
    assert set(PROFILES).issubset(enum_profiles)
