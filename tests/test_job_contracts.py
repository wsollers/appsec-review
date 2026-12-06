from __future__ import annotations

from dataclasses import replace

import pytest

from appsec_review.runtime.artifacts import Artifact
from appsec_review.runtime.contracts import (
    DispatchClass, TargetAccess, validate_job_artifacts, validate_registry_contracts,
)
from appsec_review.runtime.job import Job


def _artifact(job: str = "job_source", name: str = "facts", **kwargs) -> Artifact:
    defaults = {"pattern": "*.json", "kind": "json"}
    defaults.update(kwargs)
    return Artifact(job=job, name=name, **defaults)


def test_contract_roundtrip_and_job_projection():
    src = _artifact()
    job = Job(
        "job_consumer", "consumer", lambda _: {},
        consumes=(src,),
        schedule_after=("job_gate",),
        target_access=TargetAccess.ACCEPTED_EVIDENCE,
    )
    validate_job_artifacts(job)
    assert job.upstream_jobs == ("job_source",)
    assert "job_gate" not in job.upstream_jobs
    assert set(job.all_dependencies) == {"job_source", "job_gate"}
    assert job.target_access is TargetAccess.ACCEPTED_EVIDENCE


@pytest.mark.parametrize(("field", "value"), [
    ("job", "../foreign"),
    ("job", "not_a_job"),
    ("name", ""),
    ("name", "bad/name"),
    ("pattern", ""),
    ("pattern", "../escape.json"),
    ("pattern", "/abs.json"),
    ("pattern", "bad\\slash.json"),
    ("kind", "conclusion"),
    ("optional", "yes"),
])
def test_closed_input_values(field, value):
    kwargs = {"job": "job_source", "name": "facts", "pattern": "*.json", "kind": "json", field: value}
    with pytest.raises((TypeError, ValueError)):
        Artifact(**kwargs)


def test_required_optional_conditional():
    optional = _artifact(optional=True)
    required = replace(optional, optional=False)
    dir_artifact = Artifact(job="job_source", name="codeql_db", pattern="*", kind="dir")
    assert optional.optional is True
    assert required.optional is False
    assert dir_artifact.kind == "dir"


def test_dispatch_classes_and_external_inputs():
    maintenance = Job(
        "job_feed", "feed", lambda _: {},
        produces=(_artifact("job_feed", "snapshot"),),
        dispatch=DispatchClass.MAINTENANCE,
        target_access=TargetAccess.NONE,
    )
    validate_job_artifacts(maintenance)
    assert maintenance.upstream_jobs == ()
    assert maintenance.dispatch is DispatchClass.MAINTENANCE
    assert maintenance.target_access is TargetAccess.NONE


def test_duplicates_self_and_unknown_outputs():
    art = _artifact()
    with pytest.raises(ValueError, match="duplicate consumed artifact"):
        Job("job_consumer", "consumer", lambda _: {}, consumes=(art, art))
    with pytest.raises(ValueError, match="duplicate produced artifact"):
        Job("job_source", "source", lambda _: {}, produces=(art, art))
    with pytest.raises(ValueError, match="cannot consume its own"):
        Job("job_source", "source", lambda _: {}, produces=(art,), consumes=(art,))
    foreign = _artifact("job_other", "facts")
    with pytest.raises(ValueError, match="cannot declare Artifact owned by"):
        Job("job_source", "source", lambda _: {}, produces=(foreign,))
    with pytest.raises(ValueError, match="cannot schedule_after itself"):
        Job("job_source", "source", lambda _: {}, schedule_after=("job_source",))


def test_registry_contract_validation_rejects_mismatches_and_cycles():
    src_art = _artifact("job_source", "facts", kind="json")
    wrong_art = _artifact("job_source", "facts", kind="sqlite")
    producer = Job("job_source", "source", lambda _: {}, produces=(src_art,))
    bad_consumer = Job("job_consumer", "consumer", lambda _: {}, consumes=(wrong_art,))
    with pytest.raises(ValueError, match="not an exact member"):
        validate_registry_contracts([producer, bad_consumer])

    missing_consumer = Job("job_consumer", "consumer", lambda _: {}, consumes=(_artifact("job_missing", "facts"),))
    with pytest.raises(ValueError, match="is not registered"):
        validate_registry_contracts([producer, missing_consumer])

    a_art = _artifact("job_a", "a_out")
    b_art = _artifact("job_b", "b_out")
    job_a = Job("job_a", "a", lambda _: {}, produces=(a_art,), consumes=(b_art,))
    job_b = Job("job_b", "b", lambda _: {}, produces=(b_art,), consumes=(a_art,))
    with pytest.raises(ValueError, match="dependency cycle"):
        validate_registry_contracts([job_a, job_b])
