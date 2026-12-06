"""Code-level environment contracts, launch modes, and immutable Artifact contract pins."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

from jsonschema import Draft202012Validator
import pytest

from appsec_review.config import BuildEnvironmentSettings, load_config
from appsec_review.indexing.store import accepted_handoff
from appsec_review.interchange import validate_unit_output
from appsec_review.jobs.artifacts import (
    BUILD_ENVIRONMENT,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
    COMPONENTS,
    DECLARATION_SYMBOLS,
    SOURCE_FILES,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
)
from appsec_review.jobs.job_build_environment_analysis import (
    build_job as package_build_job,
    load_environment as package_load_environment,
)
from appsec_review.jobs.job_build_environment_analysis.job import (
    CONSUMES,
    JOB_ID,
    PRODUCES,
    SCHEMA,
    analyze_environment,
    build_job,
    environment_contract,
    load_environment,
    optional_prior_environment_handoffs,
    planning_environment_inputs,
)
from appsec_review.runtime.contracts import DispatchClass, TargetAccess
from appsec_review.storage import file_sha256
from tests.handoff_fixture import write_fixture_handoff

ROOT = Path(__file__).resolve().parents[3]
PUBLISH = "environment_analysis.publish_handoff"
SOURCE = "synthetic-environment-source"
CATALOG_SHA = "c" * 64


def _catalog(root: Path, attempt_id: str = "attempt_0001", source: str = SOURCE) -> str:
    attempt = root / "jobs/job_target_catalog/default" / attempt_id
    write_fixture_handoff(
        root,
        attempt / "handoff.json",
        {"job_id": "job_target_catalog", "source_fingerprint": source},
    )
    return accepted_handoff(root, "job_target_catalog").sha256


def test_every_input_requirement_field_and_package_exports_are_pinned():
    assert package_build_job is build_job
    assert package_load_environment is load_environment
    assert PRODUCES == (BUILD_ENVIRONMENT,)
    assert CONSUMES == (
        TARGET_ARTIFACT_INPUTS,
        SOURCE_FILES,
        DECLARATION_SYMBOLS,
        COMPONENTS,
        TARGET_DOCUMENTS,
        BUILD_UNITS,
        CATALOG_DOCUMENTS,
    )
    assert BUILD_ENVIRONMENT.job == JOB_ID
    assert BUILD_ENVIRONMENT.schema == SCHEMA
    assert BUILD_ENVIRONMENT.indexes == ()

    job = build_job()
    assert job.produces == PRODUCES
    assert job.consumes == CONSUMES
    assert job.upstream_jobs == ("job_target_catalog",)
    assert job.dispatch is DispatchClass.REVIEW_GRAPH
    assert job.target_access is TargetAccess.CHECKOUT
    assert job.always_execute is False and job.propagate_handoff is True
    assert job.strict_gaps is True


def _write_published_environment(
    root: Path,
    *,
    handoff_source: str = SOURCE,
    artifact_source: str = SOURCE,
    handoff_catalog_sha: str = CATALOG_SHA,
    artifact_catalog_sha: str = CATALOG_SHA,
):
    actual_catalog_sha = _catalog(root)
    if handoff_catalog_sha == CATALOG_SHA:
        handoff_catalog_sha = actual_catalog_sha
    if artifact_catalog_sha == CATALOG_SHA:
        artifact_catalog_sha = actual_catalog_sha
    attempt = root / "jobs" / JOB_ID / "default/attempt_0001"
    payload = b"SDK_ROOT=tools/sdk\n"
    value = analyze_environment(
        {
            "source_fingerprint": artifact_source,
            "catalog_handoff_sha256": artifact_catalog_sha,
            "files": [
                {
                    "path": "setup.sh",
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "size_bytes": len(payload),
                }
            ],
        },
        lambda item, bound: payload,
        replace(BuildEnvironmentSettings(), max_scripts=64, max_assignments=4096, max_depth=8, deadline_seconds=60),
    )
    events: list[tuple[str, dict]] = []

    def write_bytes(artifact, rel: str, raw: bytes) -> Path:
        dest = attempt / "out" / artifact.name / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(raw)
        return dest

    context = SimpleNamespace(
        job=SimpleNamespace(
            run_root=root,
            attempt_root=attempt,
            events=SimpleNamespace(write=lambda event, **details: events.append((event, details))),
            write_bytes=write_bytes,
        ),
        unit_id=PUBLISH,
        unit_root=attempt / "environment_analysis/publish_handoff",
        output=lambda unit_id: {"environment": value},
    )
    output = build_job().units[1].handler(context)
    validate_unit_output(output, unit_id=PUBLISH, strict_gaps=True)
    write_fixture_handoff(
        root,
        attempt / "handoff.json",
        {
            "job_id": JOB_ID,
            "outputs": {PUBLISH: output},
            "schema_identity": SCHEMA,
            "source_fingerprint": handoff_source,
            "upstream_handoff_sha256": {"job_target_catalog": handoff_catalog_sha},
        },
    )
    digest = accepted_handoff(root, JOB_ID).sha256
    current_output = {
        **output,
        "artifact": {
            **output["artifact"],
            "path": f"jobs/{JOB_ID}/default/current/out/build_environment/build-environment.json",
        },
    }
    config = SimpleNamespace(jobs={JOB_ID: SimpleNamespace(settings={"enabled": True})})
    return root, config, digest, output, current_output, value, events


@pytest.fixture
def published_environment(tmp_path):
    return _write_published_environment(tmp_path / "synthetic-run")


def test_publication_matches_declared_artifact_schema_and_bytes(published_environment):
    root, _, _, output, _, value, events = published_environment
    identity = output["artifact"]
    path = root / identity["path"]
    assert identity["path"].endswith("/out/build_environment/build-environment.json")
    assert output == {"schema": SCHEMA, "artifact": identity, "gaps": [], "terminal_status": "SUCCEEDED"}
    assert identity["size_bytes"] == len(path.read_bytes())
    assert identity["sha256"] == file_sha256(path)
    assert json.loads(path.read_bytes()) == value
    assert value["schema"] == BUILD_ENVIRONMENT.schema
    schema_path = ROOT / "docs/schemas/build-environment-analysis.schema.json"
    Draft202012Validator(json.loads(schema_path.read_bytes())).validate(value)
    assert value["declarations"][0]["value"] == "tools/sdk"
    assert events == [
        (
            "BUILD_ENVIRONMENT_PUBLISHED",
            {
                "unit_id": PUBLISH,
                "availability": "AVAILABLE",
                "coverage": "complete",
                "gap_count": 0,
                "artifact": identity,
            },
        )
    ]


def test_optional_prior_and_expected_current_resolve_accepted_output(published_environment):
    root, config, digest, _, current_output, value, _ = published_environment
    opt_contract = environment_contract(config, {"environment_mode": "OPTIONAL_PRIOR"}, {JOB_ID: digest})
    assert optional_prior_environment_handoffs(opt_contract) == {JOB_ID: digest}
    loaded = load_environment(root, SOURCE, opt_contract)
    assert loaded["artifact"] == current_output["artifact"] and loaded["evidence"] == value
    assert loaded["availability"] == "AVAILABLE"

    cur_contract = environment_contract(config, {"workflow": "wave1_review"}, {JOB_ID: digest})
    assert optional_prior_environment_handoffs(cur_contract) == {}
    cur_loaded = load_environment(root, SOURCE, cur_contract)
    assert cur_loaded["availability"] == "AVAILABLE" and cur_loaded["expected_producer"] == JOB_ID


@pytest.mark.parametrize("stale", [False, True], ids=["current-source", "stale-source"])
def test_optional_prior_is_readable_under_the_inputs_selected_for_its_claim(published_environment, stale):
    root, config, digest, _, current_output, value, _ = published_environment
    source = "later-synthetic-source" if stale else SOURCE
    orchestration = {"environment_mode": "OPTIONAL_PRIOR", "environment_reference": digest}
    contract, upstream = planning_environment_inputs(config, root, source, orchestration, {JOB_ID: digest})
    assert contract["reference"] == digest and contract["mode"] == "OPTIONAL_PRIOR"
    assert JOB_ID not in upstream
    assert optional_prior_environment_handoffs(contract) == {JOB_ID: digest}
    loaded = load_environment(root, source, contract)
    assert loaded["reference"] == digest
    assert loaded["availability"] == ("UNAVAILABLE" if stale else "AVAILABLE")
    assert loaded["artifact"] == (None if stale else current_output["artifact"])
    assert loaded["evidence"] == (None if stale else value)


def test_planning_environment_inputs_preserves_non_optional_upstream(tmp_path):
    config = SimpleNamespace(jobs={JOB_ID: SimpleNamespace(settings={"enabled": True})})
    contract, required = planning_environment_inputs(
        config, tmp_path, SOURCE, {"workflow": "wave1_review"}, {JOB_ID: "a" * 64}
    )
    assert contract["mode"] == "EXPECTED_CURRENT"
    assert required == {JOB_ID: "a" * 64}


@pytest.mark.parametrize(
    "enabled,orchestration,upstream,match",
    [
        (True, {"environment_mode": "INVALID"}, {}, "unsupported explicit environment mode"),
        (True, {"environment_reference": "a" * 64}, {}, "requires optional prior mode"),
        (True, {"environment_mode": "OPTIONAL_PRIOR", "environment_reference": "not-a-hash"}, {}, "exact hash"),
        (True, {"environment_mode": "OPTIONAL_PRIOR", "environment_reference": 123}, {}, "exact hash"),
        (False, {"environment_mode": "OPTIONAL_PRIOR"}, {JOB_ID: "a" * 64}, "disabled environment producer"),
        (True, {"workflow": "wave1_review", "environment_mode": "OPTIONAL_PRIOR"}, {JOB_ID: "a" * 64}, "scheduled environment"),
        (True, {"workflow": "project_build_review", "environment_mode": "OPTIONAL_PRIOR"}, {JOB_ID: "a" * 64}, "scheduled environment"),
        (True, {"environment_mode": "OPTIONAL_PRIOR", "environment_reference": "a" * 64}, {JOB_ID: "b" * 64}, "conflicting optional"),
        (True, {"environment_mode": "OPTIONAL_PRIOR"}, {}, "explicitly supplied exact reference"),
        (True, {"environment_mode": "OPTIONAL_PRIOR"}, {JOB_ID: "bad"}, "explicitly supplied exact reference"),
    ],
    ids=[
        "bad-mode",
        "ref-without-opt",
        "bad-ref-str",
        "bad-ref-int",
        "disabled-opt",
        "wave1-opt",
        "proj-build-opt",
        "conflicting-ref",
        "missing-opt-ref",
        "invalid-upstream-ref",
    ],
)
def test_environment_contract_rejects_invalid_and_contradictory_modes(enabled, orchestration, upstream, match):
    config = SimpleNamespace(jobs={JOB_ID: SimpleNamespace(settings={"enabled": enabled})})
    with pytest.raises(ValueError, match=match):
        environment_contract(config, orchestration, upstream)


def test_environment_contract_and_load_environment_absent_and_disabled_modes(tmp_path):
    config = load_config(ROOT / "appsec-review.toml")
    not_run = environment_contract(config, {}, {})
    assert not_run["mode"] == "NOT_RUN" and not_run["expected_producer"] is None
    assert load_environment(tmp_path, "s", not_run)["availability"] == "ABSENT"

    unconfigured = SimpleNamespace(jobs={})
    assert environment_contract(unconfigured, {}, {})["mode"] == "NOT_RUN"

    jobs = dict(config.jobs)
    jobs[JOB_ID] = replace(jobs[JOB_ID], settings={**jobs[JOB_ID].settings, "enabled": False})
    disabled_cfg = replace(config, jobs=jobs)
    disabled = environment_contract(disabled_cfg, {}, {JOB_ID: "a" * 64})
    assert disabled["mode"] == "DISABLED" and disabled["expected_producer"] is None
    assert load_environment(tmp_path, "s", disabled)["availability"] == "DISABLED"


def test_load_environment_validates_contract_pointers_lineage_and_source(tmp_path):
    valid = {
        "schema": "appsec-review/build-environment-availability/1",
        "workflow": "wave1_review",
        "expected_producer": JOB_ID,
        "mode": "EXPECTED_CURRENT",
        "reference": "a" * 64,
        "reason": "workflow requires the current accepted producer",
    }
    for bad in (
        {"schema": "bad"},
        {**valid, "schema": "other/1"},
        {**valid, "mode": "OTHER"},
        {**valid, "workflow": ""},
        {**valid, "reason": ""},
        {**valid, "expected_producer": None},
        {**valid, "mode": "NOT_RUN", "expected_producer": JOB_ID, "workflow": "standalone"},
        {**valid, "mode": "NOT_RUN", "expected_producer": None, "workflow": "wave1_review"},
    ):
        with pytest.raises(ValueError, match="invalid authoritative environment launch contract"):
            load_environment(tmp_path, SOURCE, bad)

    missing_root = tmp_path / "missing-run"
    missing_root.mkdir()
    with pytest.raises(ValueError, match="accepted build environment output is unavailable"):
        load_environment(missing_root, SOURCE, valid)

    root, _, digest, _, _, _, _ = _write_published_environment(tmp_path / "mismatch-ref")
    with pytest.raises(ValueError, match="environment reference is not the accepted producer"):
        load_environment(root, SOURCE, {**valid, "reference": "f" * 64})

    with pytest.raises(ValueError, match="expected current environment producer has the wrong source"):
        load_environment(root, "wrong-source", {**valid, "reference": digest})

    _catalog(root, "attempt_0002", "new-source")
    with pytest.raises(ValueError, match="does not consume the current catalog"):
        load_environment(root, SOURCE, {**valid, "reference": digest})

    src_diff_root, _, src_diff_digest, _, _, _, _ = _write_published_environment(
        tmp_path / "handoff-src-diff", handoff_source="other-handoff-source", artifact_source=SOURCE
    )
    with pytest.raises(ValueError, match="environment handoff and artifact source differ"):
        load_environment(src_diff_root, SOURCE, {**valid, "reference": src_diff_digest})

    cat_diff_root, _, cat_diff_digest, _, _, _, _ = _write_published_environment(
        tmp_path / "handoff-cat-diff", handoff_catalog_sha="e" * 64, artifact_catalog_sha="d" * 64
    )
    with pytest.raises(ValueError, match="does not consume the current catalog"):
        load_environment(cat_diff_root, SOURCE, {**valid, "reference": cat_diff_digest})
