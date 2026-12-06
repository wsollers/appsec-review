"""Pin the no-upstream Artifact contract and the exact run-owned input/output file identities."""

from __future__ import annotations

from fnmatch import fnmatchcase
import hashlib
import json
from pathlib import Path

from appsec_review.jobs.artifacts import MODEL_CONNECTIVITY
from appsec_review.jobs.job_model_connectivity import CONSUMES, PRODUCES
from appsec_review.jobs.job_model_connectivity.job import build_job
from appsec_review.runtime.contracts import DispatchClass, TargetAccess, validate_job_artifacts

from .support import ATTEMPT, PUBLISH, RESOLVE, SCHEMA, VERIFY, context, handler, serving, write_configuration


OUT_DIR = f"{ATTEMPT}/out/model_connectivity"
VERIFY_REL = f"{OUT_DIR}/model-connectivity.json"
PUBLISH_REL = f"{OUT_DIR}/model-connectivity-handoff.json"


def test_contract_has_no_input_requirements_or_target_authority() -> None:
    assert PRODUCES == (MODEL_CONNECTIVITY,)
    assert CONSUMES == ()
    job = build_job()
    validate_job_artifacts(job)
    assert job.produces == (MODEL_CONNECTIVITY,)
    assert job.consumes == ()
    assert job.upstream_jobs == ()
    assert job.schedule_after == ()
    assert job.dispatch is DispatchClass.REVIEW_GRAPH
    assert job.target_access is TargetAccess.NONE
    assert job.always_execute is True
    assert job.propagate_handoff is False


def test_dataset_pins_every_field_and_both_artifact_globs() -> None:
    assert MODEL_CONNECTIVITY.job == "job_model_connectivity"
    assert MODEL_CONNECTIVITY.name == "model_connectivity"
    assert MODEL_CONNECTIVITY.pattern == "*.json"
    assert MODEL_CONNECTIVITY.kind == "json"
    assert MODEL_CONNECTIVITY.optional is False
    assert MODEL_CONNECTIVITY.step == "publication"
    assert MODEL_CONNECTIVITY.family == "configuration"
    assert MODEL_CONNECTIVITY.schema == "appsec-review/model-preflight/1"
    assert MODEL_CONNECTIVITY.sensitivity == "internal"
    assert MODEL_CONNECTIVITY.disposition == "artifact_only"
    assert MODEL_CONNECTIVITY.description == "Model endpoint connectivity and capability verification summary."
    assert MODEL_CONNECTIVITY.indexes == ()
    assert MODEL_CONNECTIVITY.query_route == (
        "query_dataset_inventory (sanitized identity, hash, status and coverage only)"
    )
    assert MODEL_CONNECTIVITY.store == "retrieval"
    assert MODEL_CONNECTIVITY.authority == "operational"
    assert fnmatchcase("model-connectivity.json", MODEL_CONNECTIVITY.pattern)
    assert fnmatchcase("model-connectivity-handoff.json", MODEL_CONNECTIVITY.pattern)


def test_resolve_reads_only_the_manifest_and_hash_pinned_resolved_configuration(
    tmp_path: Path, monkeypatch,
) -> None:
    unit = context(tmp_path, RESOLVE)
    write_configuration(unit.job.run_root, {"jobs": {
        "job_a": {"settings": {"model": {"provider": "p", "model": "m"}}},
    }})
    reads = []
    original_open = Path.open

    def record_open(path, *args, **kwargs):
        mode = args[0] if args else kwargs.get("mode", "r")
        if "r" in mode:
            reads.append(path.relative_to(unit.job.run_root).as_posix())
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", record_open)
    result = handler(RESOLVE)(unit)
    assert reads == [
        "data/configuration/manifest.json",
        "data/configuration/resolved.json",
        "data/configuration/resolved.json",
    ]
    assert result == {
        "required": [{
            "job_id": "job_a", "setting": "settings.model", "provider": "p", "model": "m", "enabled": True,
        }],
        "not_required": [], "model_count": 1, "not_required_count": 0,
    }
    assert sorted(path.relative_to(unit.job.run_root).as_posix()
                  for path in unit.job.run_root.rglob("*") if path.is_file()) == [
        "data/configuration/manifest.json", "data/configuration/resolved.json",
    ]


def test_each_published_file_matches_its_declared_glob_schema_and_content_hash(tmp_path: Path) -> None:
    calls = []
    resolved = {
        "required": [{"job_id": "job_a", "provider": "p", "model": "m"}],
        "not_required": [],
    }
    verify_unit = context(tmp_path, VERIFY, {RESOLVE: resolved})
    verified = handler(VERIFY, check_models=serving(calls))(verify_unit)
    publish_unit = context(tmp_path, PUBLISH, {VERIFY: verified})
    published = handler(PUBLISH)(publish_unit)
    run_root = verify_unit.job.run_root
    expected_pairs = ((verified, VERIFY_REL), (published, PUBLISH_REL))
    assert sorted(path.relative_to(run_root).as_posix()
                  for path in run_root.rglob("*") if path.is_file()) == sorted([VERIFY_REL, PUBLISH_REL])
    for result, relative in expected_pairs:
        identity = result["artifact"]
        data = (run_root / relative).read_bytes()
        document = json.loads(data)
        assert identity == {
            "path": relative, "sha256": hashlib.sha256(data).hexdigest(), "size_bytes": len(data),
        }
        assert fnmatchcase(Path(relative).name, MODEL_CONNECTIVITY.pattern)
        assert document["schema"] == result["schema"] == MODEL_CONNECTIVITY.schema == SCHEMA
    verify_document = json.loads((run_root / VERIFY_REL).read_bytes())
    assert verify_document == {
        "schema": SCHEMA, **resolved,
        "providers": {"p": {
            "provider": "p", "transport": True, "method": "probe", "error": None,
            "models": {"m": {"available": True, "detail": "fixture answered"}},
        }},
        "unavailable": [], "unavailable_not_required": [], "gaps": [],
    }
    assert json.loads((run_root / PUBLISH_REL).read_bytes()) == {
        "schema": SCHEMA, "artifact": verified["artifact"],
        "providers": ["p"], "verified": ["p/m"], "not_required": [], "unavailable_not_required": [],
    }
    assert calls == [("p", ("m",), 37)]
