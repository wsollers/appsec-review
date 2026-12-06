from __future__ import annotations

from copy import deepcopy
import importlib
import json
from pathlib import Path

import pytest

from appsec_review.interchange import (
    ArtifactReference, NativeResultReference, ObservationMetadata, ResultSelector,
)
from appsec_review.observability.spans import OperationSpan
from appsec_review.retrieval import (
    EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity, RetrievalCore,
    sanitize_producer_data, write_manifest,
)
from appsec_review.retrieval.observations import (
    classify, native_severity_of, normalize_reported_severity, observation_projection, rule_of, scanner_of,
)
from appsec_review.storage import atomic_json, file_sha256
from tests.handoff_fixture import write_fixture_handoff


JOB = "job_evidence_collection"
ATTEMPT = "attempt_0001"
SNAPSHOT = "target-sha256:" + "1" * 64


def _common(*, kind="finding"):
    native = NativeResultReference(
        ArtifactReference("data/shared/objects/" + "a" * 64, "a" * 64, 10),
        ResultSelector("json_pointer", "/runs/0/results/0"), "scanner-parser/1",
        retention_receipt=ArtifactReference(
            f"data/jobs/{JOB}/attempts/{ATTEMPT}/shared/native-output/" + "b" * 64 + ".json", "b" * 64, 20),
    )
    return ObservationMetadata(
        "source_sast", kind, "tool-semgrep", "security.rule",
        {"value": "high", "native": "ERROR", "basis": "native-label", "rule": "reported-severity/1"},
        (native,), (), "scanner-record/1",
    ).as_dict()


def test_common_metadata_has_one_authority_over_legacy_payload():
    common = _common()
    payload = {"common": common, "producer": "codeql", "rule": "wrong", "severity": "LOW",
               "category": "secret", "security_severity": 10}
    assert scanner_of(payload) == "tool-semgrep"
    assert rule_of(payload) == "security.rule"
    assert classify(payload) == "source_sast"
    assert native_severity_of(payload) == "ERROR"
    assert normalize_reported_severity(payload) == common["reported_severity"]
    assert observation_projection(payload).as_dict() == common


@pytest.mark.parametrize("bad", [None, {}, {"schema": "wrong"}, {**_common(), "record_kind": "confirmed"},
                                      {**_common(), "raw": "secret"}])
@pytest.mark.parametrize("reader", [scanner_of, rule_of, classify, native_severity_of,
                                    normalize_reported_severity, observation_projection])
def test_malformed_common_never_falls_back_to_legacy(reader, bad):
    with pytest.raises(ValueError):
        reader({"common": bad, "producer": "codeql", "rule_id": "valid-legacy", "severity": "HIGH"})


@pytest.mark.parametrize(("payload", "scanner", "kind", "severity"), [
    ({"producer": "codeql", "rule_id": "cpp/rule", "producer_level": "error"}, "codeql", "source_sast", "high"),
    ({"tool_id": "tool-spotbugs", "category": "binary", "severity": 1}, "tool-spotbugs", "binary", "high"),
    ({"scanner_identity": "custom", "category": "secret_detection", "severity": "unmapped"},
     "custom", "secret", "unknown"),
    ({"tool_id": "tool-spotbugs", "category": "bytecode_analysis", "severity": "HIGH"},
     "tool-spotbugs", "source_sast", "high"),
])
def test_legacy_parity_projects_explicit_provenance_gap_without_invented_native_refs(payload, scanner, kind, severity):
    common = observation_projection(payload)
    assert (common.scanner, common.observation_class, common.reported_severity["value"]) == (scanner, kind, severity)
    assert common.evidence_refs == () and len(common.gap_ids) == 1
    assert common.record_kind == "observation"


def test_safe_projection_keeps_only_validated_common_reference_paths():
    common = _common()
    payload = {"common": common, "path": "hidden", "nested": {"path": "hidden"},
               "stdout": "secret-native-bytes", "argv": ["secret-command"], "environment": {"TOKEN": "secret"}}
    safe = RetrievalCore._safe_payload(payload)
    assert safe["common"]["evidence_refs"][0]["artifact"]["path"] == common["evidence_refs"][0]["artifact"]["path"]
    assert safe["common"]["evidence_refs"][0]["retention_receipt"]["path"].endswith(".json")
    assert "hidden" not in json.dumps(safe) and "secret-native-bytes" not in json.dumps(safe)
    assert set(safe) == {"common", "nested"}
    bad = deepcopy(common)
    bad["evidence_refs"][0]["artifact"]["path"] = "logs/pipeline.jsonl"
    with pytest.raises(ValueError, match="namespace"):
        RetrievalCore._safe_payload({"common": bad})
    bad = deepcopy(common)
    bad["evidence_refs"][0]["artifact"]["path"] = "../target/secrets"
    with pytest.raises(ValueError, match="canonical"):
        RetrievalCore._safe_payload({"common": bad})


def test_common_projection_preserves_typed_secret_labels_selectors_and_execution_references():
    common = _common()
    common["observation_class"] = "secret"
    native = common["evidence_refs"][0]
    native["selector"]["value"] = "/files/customer-secret.json/findings/0"
    native["execution_reference"] = {
        "path": f"data/jobs/{JOB}/attempts/{ATTEMPT}/steps/scan/tasks/semgrep/"
                "scratch/invocation_001/attempt_01/execution.json",
        "sha256": "c" * 64, "size_bytes": 100,
    }
    native["retention_receipt"]["path"] = native["retention_receipt"]["path"].replace(
        JOB, "job_artifact_security_analysis")
    assert RetrievalCore._safe_payload({"common": common})["common"] == common
    assert sanitize_producer_data({"common": common, "password": "do-not-copy"}) == {
        "common": common, "password": "<redacted>"}


def test_common_metadata_round_trips_indexing_without_weakening_arbitrary_payload_redaction(tmp_path):
    common = _common()
    common["observation_class"] = "secret"
    common["evidence_refs"][0]["selector"]["value"] = "/files/secret.json/results/0"
    common["evidence_refs"][0]["retention_receipt"]["path"] = common["evidence_refs"][0][
        "retention_receipt"]["path"].replace(JOB, "job_artifact_security_analysis")
    core = _query_core(tmp_path, [{"common": common, "password": "do-not-copy",
                                  "nested": {"path": "hidden", "API_TOKEN": "do-not-copy"}}])
    item = core.query_observations(observation_class="secret")["results"][0]["payload"]
    assert item["common"] == common
    assert "do-not-copy" not in json.dumps(item) and "hidden" not in json.dumps(item)


def test_operational_consumers_accept_completed_instances_and_ignore_unaccepted_attempts(tmp_path):
    from appsec_review.indexing.store import accepted_handoff
    from appsec_review.runtime.artifacts import Artifact, completed_instances, resolve_artifact_inputs

    root = tmp_path / "2026-10-28-0001"
    artifact = Artifact(job=JOB, name="static_tool_observations", pattern="*.sqlite", kind="sqlite", optional=True)
    out_file = root / "jobs" / JOB / "default" / ATTEMPT / "out" / artifact.name / "semgrep.sqlite"
    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_bytes(b"SQLite format 3\x00")
    staging = root / "jobs" / JOB / "default" / ATTEMPT / "fixture.json"
    write_fixture_handoff(root, staging, {"job_id": JOB, "outputs": {}, "source_fingerprint": SNAPSHOT})

    accepted = accepted_handoff(root, JOB)
    assert accepted is not None and accepted.job_id == JOB
    assert len(completed_instances(root, JOB)) == 1
    resolved = resolve_artifact_inputs(root, artifact)
    assert len(resolved) == 1 and resolved[0].path.name == "semgrep.sqlite"

    status_path = root / "jobs" / JOB / "default" / ATTEMPT / "status.json"
    original = json.loads(status_path.read_text(encoding="utf-8"))
    for bad_status in ("FAILED", "REJECTED", "RUNNING"):
        atomic_json(status_path, {**original, "terminal_status": bad_status})
        assert completed_instances(root, JOB) == []
        assert accepted_handoff(root, JOB) is None
        assert resolve_artifact_inputs(root, artifact) == []

    atomic_json(status_path, original)
    assert accepted_handoff(root, JOB) is not None


def _query_core(tmp_path, payloads):
    root = tmp_path / "2026-10-28-0001"
    shard = root / "data" / "indices" / "observations.sqlite"
    builder = IndexBuilder(shard, name="observations", fingerprint="c" * 64, target_snapshot=SNAPSHOT)
    for number, payload in enumerate(payloads):
        identity = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"row": number})
        builder.add_entity(EntityRecord(identity, str(number), "observation", "indexed-only", payload))
    sha = builder.build()
    manifest = root / "data" / "indices" / "manifest.json"
    target = tmp_path / "target"
    target.mkdir()
    write_manifest(manifest, run_id=root.name, target_snapshot=SNAPSHOT, target_root=target, indexes=[
        IndexIdentity("observations", "appsec-review/retrieval-index/2", sha, "c" * 64,
                      shard.relative_to(root).as_posix(), {"job": JOB})])
    return RetrievalCore(tmp_path, root.name, manifest_path=manifest)


def test_queries_use_common_metadata_preserve_summary_and_never_resolve_native_reports(tmp_path, monkeypatch):
    core = _query_core(tmp_path, [
        {"common": _common()}, {"common": _common(kind="scan_summary")},
        {"producer": "legacy", "category": "source_sast", "severity": "HIGH"},
    ])
    original = Path.read_bytes

    def forbid_native(path):
        assert "objects" not in path.parts, "query opened a native scanner report"
        return original(path)

    monkeypatch.setattr(Path, "read_bytes", forbid_native)
    response = core.query_observations(scanner="tool-semgrep", severity="high")
    assert len(response["results"]) == 2
    assert {row["payload"]["common"]["record_kind"] for row in response["results"]} == {"finding", "scan_summary"}
    assert all("not an adjudicated finding" in row["authority"] for row in response["results"])
    legacy = core.query_observations(scanner="legacy")["results"][0]["payload"]
    assert legacy["common"]["evidence_refs"] == []
    assert legacy["provenance_gaps"] == ["provenance_unavailable"]


def test_indexing_rejects_malformed_common_explicitly(tmp_path):
    with pytest.raises(ValueError, match="common observation metadata"):
        _query_core(tmp_path, [{"common": None, "producer": "codeql"}])


def test_fixed_interchange_span_counters_remain_closed():
    span = OperationSpan("interchange")
    for name in ("handoff_validations", "native_output_references", "native_output_bytes",
                 "observation_references", "provenance_gaps"):
        span.count(name)
    assert len(span.counters) == 5
    for name in ("native-rule/customer-secret", "data/native/result.json"):
        with pytest.raises(ValueError):
            span.count(name)
