from __future__ import annotations

from dataclasses import asdict
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3

import pytest

from appsec_review.guidance.compose import load_registry
from appsec_review.guidance.skills import load_runtime_skill
from appsec_review.jobs.engineering_contracts import DEPENDENCY_INTELLIGENCE_HANDOFF_SCHEMA
from appsec_review.jobs.job_dependency_intelligence import (
    HttpResponse, ScorecardCache, ScorecardCacheError, ScorecardClient, ScorecardError,
    apply_model_resolution, build_job, deduplicate_repositories, infer_maximal_exposure,
    load_accepted_dependency_intelligence, normalize_dependencies, parse_native_candidates,
)
from appsec_review.jobs.job_dependency_intelligence.inference import ResolutionBudget, resolve_with_inference
from appsec_review.jobs.job_dependency_intelligence.resolution import allowed_evidence_refs
from appsec_review.inference import ModelOutputError, ModelResult, parse_model_payload
from appsec_review.retrieval import EntityKind, EntityRecord, IndexBuilder, IndexIdentity, LogicalIdentity
from appsec_review.retrieval.index import write_manifest
from appsec_review.storage import atomic_json, file_sha256


def test_native_detection_covers_link_loader_and_metadata_and_deduplicates() -> None:
    candidates, gaps = parse_native_candidates(
        [{"command_id": "cmd-1", "argv": ["clang++", "main.o", "-lz", "-Wl,-lssl", "/opt/lib/libcurl.a"],
          "argv_sha256": "a" * 64},
         {"command_id": "cmd-2", "argv": ["ld", "-l", "z"], "argv_sha256": "b" * 64}],
        artifacts=[{"sha256": "c" * 64, "loader_dependencies": ["libssl.so.3", "libz.so.1"]}],
        metadata_files=[{"path": "lib/pkgconfig/zlib.pc", "sha256": "d" * 64,
                         "fields": {"Name": "z", "Version": "1.3", "URL": "https://github.com/madler/zlib"}}],
    )
    assert gaps == []
    by_name = {item["native_name"].casefold(): item for item in candidates}
    assert set(by_name) == {"curl", "ssl", "z"}
    assert len(by_name["z"]["observations"]) == 4
    assert by_name["z"]["metadata"]["repository_url"] == "https://github.com/madler/zlib"
    assert {row["kind"] for row in by_name["ssl"]["observations"]} == {
        "linker_forwarded_flag", "loader_needed"}


def test_native_detection_records_command_bounds() -> None:
    candidates, gaps = parse_native_candidates(
        [{"argv": ["cc", "-lfoo", "-lbar"]}], max_tokens_per_command=2, max_candidates=10)
    assert [item["native_name"] for item in candidates] == ["foo"]
    assert gaps == ["native invocation 0 exceeds command token bound (2)"]


def test_native_detection_retains_structured_and_explicit_debug_build_context() -> None:
    candidates, gaps = parse_native_candidates([
        {"command_id": "cmd-1", "argv": ["clang", "-g", "main.o", "-lexample"]},
        {"command_id": "cmd-2", "argv": ["link", "x.obj", "example.lib"],
         "configuration": "preproduction"},
    ])
    assert gaps == []
    assert {item["configuration"] for item in candidates[0]["observations"]} == {
        "debug", "preproduction"}


def test_normalization_prefers_package_repository_metadata_and_deduplicates() -> None:
    dependencies, gaps = normalize_dependencies(
        [{"name": "zlib", "constraint": "1.3", "source": "package.json"}],
        [{"name": "zlib", "version": "1.3", "repository_url": "https://github.com/madler/zlib.git",
          "observation_id": "sbom:1"},
         {"name": "openssl", "version": "3.0", "observation_id": "sbom:2"}],
        [], supported_hosts=("github.com",), max_dependencies=10)
    assert gaps == []
    zlib = next(item for item in dependencies if item["name"] == "zlib")
    assert zlib["repository"]["url"] == "https://github.com/madler/zlib"
    assert zlib["resolution_basis"] == "package_metadata"
    assert zlib["exact_repository_identity"] is True
    assert len(dependencies) == 2


def test_repository_deduplication_groups_dependency_fanout_before_requests() -> None:
    repositories, gaps = deduplicate_repositories([
        {"dependency_id": "dependency-a", "repository": {
            "host": "github.com", "owner": "OpenSSF", "name": "Scorecard",
            "url": "https://github.com/OpenSSF/Scorecard"}},
        {"dependency_id": "dependency-b", "repository": {
            "host": "GITHUB.COM", "owner": "openssf", "name": "scorecard",
            "url": "https://github.com/openssf/scorecard"}},
        {"dependency_id": "dependency-c", "repository": None},
    ], max_repositories=10)
    assert gaps == []
    assert len(repositories) == 1
    assert repositories[0]["dependency_ids"] == ["dependency-a", "dependency-b"]


def test_repository_deduplication_records_bound_per_affected_dependency() -> None:
    repositories, gaps = deduplicate_repositories([
        {"dependency_id": f"dependency-{name}", "repository": {
            "host": "github.com", "owner": "example", "name": name,
            "url": f"https://github.com/example/{name}"}}
        for name in ("a", "b")
    ], max_repositories=1)
    assert len(repositories) == 1
    assert gaps == [{"dependency_id": "dependency-b", "kind": "repository_bound",
                     "detail": "repository deduplication bound exceeded (1)"}]


@pytest.mark.parametrize(("field", "value", "expected"), [
    ("location", "devDependencies", "DEV"),
    ("configuration", "Debug", "DEBUG"),
    ("scope", "integration-test", "QA"),
    ("environment", "staging", "PREPROD"),
    ("usage", "runtime", "PROD"),
])
def test_exposure_classifier_covers_the_closed_ordered_vocabulary(
        field: str, value: str, expected: str) -> None:
    evidence = infer_maximal_exposure({field: value, "observation_id": "obs-1"}, "declared")
    assert {item["exposure"] for item in evidence} == {expected}
    assert all(item["evidence_id"] == "obs-1" for item in evidence)


def test_normalization_retains_conflicting_exposure_and_chooses_maximum() -> None:
    dependencies, gaps = normalize_dependencies(
        [
            {"name": "example", "constraint": "1", "location": "devDependencies",
             "observation_id": "manifest-dev"},
            {"name": "example", "constraint": "1", "scope": "qa",
             "observation_id": "manifest-qa"},
            {"name": "example", "constraint": "1", "environment": "preproduction",
             "observation_id": "manifest-preprod"},
        ], [], [], supported_hosts=("github.com",), max_dependencies=10)
    assert gaps == []
    dependency = dependencies[0]
    assert dependency["maximal_exposure"] == "PREPROD"
    assert dependency["exposure_inference_basis"] == "maximum-observed-evidence"
    assert {item["exposure"] for item in dependency["exposure_evidence"]} == {
        "DEV", "QA", "PREPROD"}
    assert {item["evidence_id"] for item in dependency["exposure_evidence"]} == {
        "manifest-dev", "manifest-qa", "manifest-preprod"}


def test_unknown_exposure_conservatively_defaults_to_prod() -> None:
    dependencies, gaps = normalize_dependencies(
        [{"name": "example", "constraint": "1", "source": "package.json"}], [], [],
        supported_hosts=("github.com",), max_dependencies=10)
    assert gaps == []
    assert dependencies[0]["maximal_exposure"] == "PROD"
    assert dependencies[0]["exposure_inference_basis"] == "conservative-default"
    assert dependencies[0]["exposure_evidence"] == []


def test_exposure_evidence_is_deduplicated_with_dependency_observations() -> None:
    record = {"name": "example", "constraint": "1", "scope": "test",
              "observation_id": "same-observation"}
    dependencies, gaps = normalize_dependencies(
        [record, dict(record)], [], [], supported_hosts=("github.com",), max_dependencies=10)
    assert gaps == []
    assert len(dependencies[0]["observations"]) == 1
    assert len(dependencies[0]["exposure_evidence"]) == 1
    assert dependencies[0]["maximal_exposure"] == "QA"


def test_native_loader_and_configuration_evidence_conflict_and_propagate() -> None:
    native = {"candidate_id": "native-dependency-a", "native_name": "example",
              "observations": [
                  {"command_id": "cmd-1", "kind": "link_flag", "configuration": "debug"},
                  {"artifact_sha256": "a" * 64, "kind": "loader_needed", "value": "libexample.so"},
              ]}
    (dependency,), gaps = normalize_dependencies(
        [], [], [native], supported_hosts=("github.com",), max_dependencies=10)
    assert gaps == [] and dependency["maximal_exposure"] == "PROD"
    assert {item["basis"] for item in dependency["exposure_evidence"]} == {
        "native-build-configuration", "runtime-loader"}
    proposal = {"schema": "appsec-review/native-dependency-resolution-proposal/1",
                "candidate_id": "native-dependency-a",
                "repository": {"host": "github.com", "owner": "example", "name": "example",
                               "url": "https://github.com/example/example"},
                "confidence": .7, "evidence_refs": ["cmd-1"], "rationale": "bounded evidence"}
    resolved = apply_model_resolution(dependency, proposal, supported_hosts=("github.com",))
    assert resolved["maximal_exposure"] == dependency["maximal_exposure"]
    assert resolved["exposure_evidence"] == dependency["exposure_evidence"]


def test_model_resolution_is_validated_and_never_exact() -> None:
    native = {"candidate_id": "native-dependency-a", "native_name": "mystery",
              "observations": [{"command_id": "cmd-1", "kind": "link_flag", "value": "-lmystery"}]}
    dependency = {"dependency_id": "dependency-a", "name": "mystery", "repository": None,
                  "observations": [{"evidence_id": "native:1"}], "native_candidate": native}
    proposal = {"schema": "appsec-review/native-dependency-resolution-proposal/1",
                "candidate_id": "native-dependency-a",
                "repository": {"host": "github.com", "owner": "example", "name": "mystery",
                               "url": "https://github.com/example/mystery"},
                "confidence": .72, "evidence_refs": ["cmd-1"], "rationale": "name and link evidence agree"}
    resolved = apply_model_resolution(dependency, proposal, supported_hosts=("github.com",))
    assert resolved["resolution_basis"] == "model_inference"
    assert resolved["exact_repository_identity"] is False
    assert resolved["resolution_confidence"] == .72
    with pytest.raises(ValueError, match="outside the candidate"):
        apply_model_resolution(dependency, {**proposal, "evidence_refs": ["invented"]},
                               supported_hosts=("github.com",))
    with pytest.raises(ValueError, match="between 0 and 0.95"):
        apply_model_resolution(dependency, {**proposal, "confidence": 1.0},
                               supported_hosts=("github.com",))


def test_native_inference_is_injectable_and_pins_registered_guidance(tmp_path: Path) -> None:
    candidate = {"candidate_id": "native-dependency-a", "native_name": "mystery",
                 "observations": [{"command_id": "cmd-1", "kind": "link_flag", "value": "-lmystery"}]}
    dependency = {"dependency_id": "dependency-a", "name": "mystery", "repository": None,
                  "observations": [{"evidence_id": "native:1"}], "native_candidate": candidate}
    seen = []
    def fake_infer(request, *, timeout_seconds: int) -> ModelResult:
        seen.append((request, timeout_seconds))
        return ModelResult({"schema": "appsec-review/native-dependency-resolution-proposal/1",
            "candidate_id": "native-dependency-a",
            "repository": {"host": "github.com", "owner": "example", "name": "mystery",
                           "url": "https://github.com/example/mystery"},
            "confidence": .6, "evidence_refs": ["cmd-1"], "rationale": "bounded evidence"})
    model = {"enabled": True, "provider": "fake", "model": "fake", "reasoning": "low",
             "max_input_tokens": 10000, "max_output_tokens": 1000, "timeout_seconds": 7, "retries": 0}
    resolved, gap = resolve_with_inference(dependency, repository_root=Path(__file__).parents[3],
        run_root=tmp_path, model=model, supported_hosts=("github.com",), infer=fake_infer,
        max_candidate_bytes=10000)
    assert gap is None and resolved["exact_repository_identity"] is False
    assert seen[0][0].persona == "dependency_repository_investigator" and seen[0][1] == 7
    assert list((tmp_path / "data/guidance").iterdir())


def test_scorecard_success_retains_exact_bytes_and_context_semantics() -> None:
    raw = json.dumps({"score": 7.4, "date": "2026-01-01", "commit": "abc",
                      "checks": [{"name": "Maintained", "score": 8, "reason": "recent"}]}).encode()
    calls = []
    def transport(url: str, **kwargs) -> HttpResponse:
        calls.append((url, kwargs))
        return HttpResponse(200, raw, {})
    client = ScorecardClient(base_url="https://api.securityscorecards.dev",
        allowed_hosts=("api.securityscorecards.dev",), max_requests=2, max_response_bytes=4096,
        timeout_seconds=3, retries=0, transport=transport)
    record, response = client.fetch({"host": "github.com", "owner": "ossf", "name": "scorecard"})
    assert response == raw
    assert record["context_only"] is True and record["security_finding"] is False
    assert record["score"] == 7.4
    assert calls[0][0].endswith("/projects/github.com/ossf/scorecard")


def test_scorecard_cache_reuses_fresh_exact_bytes_and_expires_by_tunable_age(tmp_path: Path) -> None:
    instant = datetime(2026, 10, 14, 12, tzinfo=timezone.utc)
    now = [instant]
    cache = ScorecardCache(tmp_path / "cache", max_age_seconds=3600, max_response_bytes=4096,
                           clock=lambda: now[0])
    repository = {"host": "github.com", "owner": "ossf", "name": "scorecard"}
    raw = json.dumps({"score": 8, "checks": []}).encode()
    stored = cache.store(repository, raw)
    assert stored["status"] == "refresh"
    payload, hit = cache.load(repository)
    assert payload == raw and hit["status"] == "hit" and hit["age_seconds"] == 0
    client = ScorecardClient(base_url="https://api.securityscorecards.dev",
        allowed_hosts=("api.securityscorecards.dev",), max_requests=1, max_response_bytes=4096,
        timeout_seconds=3, retries=0,
        transport=lambda *_args, **_kwargs: pytest.fail("fresh cache must avoid HTTP"))
    record, normalized_raw = client.normalize(repository, payload)
    assert record["score"] == 8 and normalized_raw == raw and client.requests == 0
    now[0] += timedelta(seconds=3601)
    payload, stale = cache.load(repository)
    assert payload is None and stale["status"] == "stale" and stale["age_seconds"] == 3601


def test_scorecard_cache_rejects_tampered_content_addressed_blob(tmp_path: Path) -> None:
    cache = ScorecardCache(tmp_path / "cache", max_age_seconds=3600, max_response_bytes=4096)
    repository = {"host": "github.com", "owner": "ossf", "name": "scorecard"}
    stored = cache.store(repository, b'{"score":8,"checks":[]}')
    blob = next((tmp_path / "cache" / "blobs").iterdir())
    blob.write_bytes(b"changed")
    with pytest.raises(ScorecardCacheError, match="invalid Scorecard cache entry"):
        cache.load(repository)
    assert stored["response_sha256"] != file_sha256(blob)


@pytest.mark.parametrize("status,kind", [(404, "not_found"), (429, "rate_limit"), (503, "request_failure")])
def test_scorecard_missing_rate_limit_and_failure_are_typed(status: int, kind: str) -> None:
    client = ScorecardClient(base_url="https://api.securityscorecards.dev",
        allowed_hosts=("api.securityscorecards.dev",), max_requests=1, max_response_bytes=4096,
        timeout_seconds=3, retries=0, transport=lambda *_args, **_kwargs: HttpResponse(status, b"{}", {}))
    with pytest.raises(ScorecardError) as caught:
        client.fetch({"host": "github.com", "owner": "o", "name": "r"})
    assert caught.value.kind == kind


def test_scorecard_malformed_and_request_bounds_are_typed() -> None:
    malformed = ScorecardClient(base_url="https://api.securityscorecards.dev",
        allowed_hosts=("api.securityscorecards.dev",), max_requests=1, max_response_bytes=4096,
        timeout_seconds=3, retries=0, transport=lambda *_args, **_kwargs: HttpResponse(200, b"[]", {}))
    with pytest.raises(ScorecardError) as caught:
        malformed.fetch({"host": "github.com", "owner": "o", "name": "r"})
    assert caught.value.kind == "malformed_response"
    assert caught.value.response is not None and caught.value.response.body == b"[]"
    with pytest.raises(ScorecardError) as caught:
        malformed.fetch({"host": "github.com", "owner": "o", "name": "r"})
    assert caught.value.kind == "bounds"


def test_guidance_and_job_public_api_are_registered() -> None:
    root = Path(__file__).parents[3]
    registry = load_registry(root)
    assert registry["roles"]["native_dependency_resolver"]["responsibility"]
    assert registry["personas"]["dependency_repository_investigator"]["viewpoint"]
    skill = load_runtime_skill(root, "native-dependency-resolution", job_id="job_dependency_intelligence")
    assert skill.name == "native-dependency-resolution"
    job = build_job()
    assert [unit.unit_id for unit in job.units][2:7] == [
        "resolution.curate_components", "resolution.investigate_components",
        "resolution.infer_repositories", "repositories.deduplicate", "scorecards.fetch"]
    assert set(job.upstream_jobs) == {
        "job_artifact_indexing", "job_cpp_compiled_analysis", "job_evidence_collection",
        "job_language_build", "job_target_catalog",
    }
    assert {item.name for item in job.produces} == {
        "dependency_context", "scorecard_responses", "dependency_intelligence_handoff",
        "native_discovery", "native_spdx", "native_sbom_provenance", "native_sbom_metrics",
        "native_component_curation", "native_metadata_investigation", "native_inference_metrics",
        "dependency_auxiliary_io", "native_advisory_observations", "native_advisory_lookup", "sca_reachability",
    }


def test_accepted_publication_verifies_handoff_index_and_hashes(tmp_path: Path) -> None:
    run_root = tmp_path / "run"
    snapshot = "f" * 64
    fingerprint = "e" * 64
    attempt_out = run_root / "jobs" / "job_dependency_intelligence" / "default" / "attempt_0001" / "out"
    index_path = attempt_out / "dependency_context" / "dependencies.sqlite"
    builder = IndexBuilder(index_path, name="inventory", fingerprint=fingerprint,
                           target_snapshot=snapshot, shard_id="dependency-intelligence")
    identity = LogicalIdentity.derive(EntityKind.DEPENDENCY_PACKAGE, snapshot, {"name": "zlib"})
    exposure = {"dependency_id": "dependency-zlib", "name": "zlib", "maximal_exposure": "QA",
                "exposure_inference_basis": "maximum-observed-evidence",
                "exposure_evidence": [{"exposure": "QA", "basis": "structured-scope",
                                       "source": "declared", "evidence_id": "manifest-1",
                                       "field": "scope", "value": "test", "matched_term": "test"}]}
    builder.add_entity(EntityRecord(identity, "dependency-zlib", "zlib", "dependency zlib", exposure))
    builder.add_coverage("dependency-zlib", "complete")
    index_sha = builder.build()
    index = IndexIdentity("inventory", "appsec-review/retrieval-index/2", index_sha, fingerprint,
                          index_path.relative_to(run_root).as_posix(),
                          {"job": "job_dependency_intelligence"}, (), "dependency-intelligence")
    manifest_path = attempt_out / "dependency_intelligence_handoff" / "dependency-manifest.json"
    write_manifest(manifest_path, run_id="run", target_snapshot=snapshot, target_root=tmp_path,
                   indexes=(index,))
    manifest_identity = {"path": manifest_path.relative_to(run_root).as_posix(),
                         "sha256": file_sha256(manifest_path), "size_bytes": manifest_path.stat().st_size}
    document = {"schema": DEPENDENCY_INTELLIGENCE_HANDOFF_SCHEMA, "source_fingerprint": snapshot,
                "upstream_handoffs": {}, "dependencies": [exposure], "scorecards": [], "gaps": [],
                "index_identity": asdict(index), "index_manifest": manifest_identity,
                "security_findings": [], "scorecard_semantics": "review-context-and-red-team-seed-only"}
    published = attempt_out / "dependency_intelligence_handoff" / "published.json"
    atomic_json(published, document)
    artifact = {"path": published.relative_to(run_root).as_posix(), "sha256": file_sha256(published),
                "size_bytes": published.stat().st_size}
    framework = run_root / "jobs" / "job_dependency_intelligence" / "default" / "attempt_0001" / "handoff.json"
    from tests.handoff_fixture import write_fixture_handoff
    write_fixture_handoff(run_root, framework, {"source_fingerprint": snapshot, "status": "ACCEPTED",
                            "job_id": "job_dependency_intelligence", "attempt_id": "attempt_0001",
                            "outputs": {"acceptance.publish_handoff": {"artifact": artifact}},
                            "artifacts": [artifact, manifest_identity]})
    loaded = load_accepted_dependency_intelligence(run_root)
    assert loaded["schema"] == DEPENDENCY_INTELLIGENCE_HANDOFF_SCHEMA
    assert loaded["dependencies"][0]["maximal_exposure"] == "QA"
    with sqlite3.connect(index_path) as database:
        payload = json.loads(database.execute(
            "SELECT payload_json FROM entities WHERE native_id = 'dependency-zlib'").fetchone()[0])
    assert payload["maximal_exposure"] == "QA"
    assert payload["exposure_evidence"] == exposure["exposure_evidence"]
    from appsec_review.runtime.artifacts import unseal_tree
    unseal_tree(attempt_out.parent)
    index_path.write_bytes(b"changed")
    with pytest.raises(ValueError, match="(?:index|target evidence|sha256).*mismatch"):
        load_accepted_dependency_intelligence(run_root)


# ----------------------------------------------------------------------------------------- T-5022
T5022 = Path(__file__).parents[2] / "fixtures" / "dependency_intelligence" / "t5022"
PROPOSAL = "appsec-review/native-dependency-resolution-proposal/1"
MODEL = {"enabled": True, "provider": "fake", "model": "fake", "reasoning": "low",
         "max_input_tokens": 32000, "max_output_tokens": 4000, "timeout_seconds": 7, "retries": 1}


def _fixture(name: str) -> dict:
    return json.loads((T5022 / f"{name}.json").read_text(encoding="utf-8"))


def _dependency(fixture: dict, dependency_id: str = "dependency-a") -> dict:
    candidate = fixture["request"]["summary"]["candidate"]
    return {"dependency_id": dependency_id, "name": candidate["native_name"], "repository": None,
            "observations": [{"source": "native", "evidence_id": candidate["candidate_id"],
                              "candidate_id": candidate["candidate_id"]}],
            "native_candidate": candidate}


def _resolve(dependency, infer, *, budget=None, tmp_path, model=MODEL):
    return resolve_with_inference(dependency, repository_root=Path(__file__).parents[3], run_root=tmp_path,
                                  model=model, supported_hosts=("github.com", "gitlab.com"), infer=infer,
                                  max_candidate_bytes=32768, budget=budget)


def test_the_evidence_allowlist_offers_only_identities_that_exist() -> None:
    fixture = _fixture("failed-first-attempt")
    dependency = _dependency(fixture)
    candidate = dependency["native_candidate"]
    assert "None" in fixture["request"]["summary"]["allowed_evidence_refs"]      # what 0005 sent
    allowed = allowed_evidence_refs(dependency, candidate)
    assert "None" not in allowed
    assert allowed == {candidate["candidate_id"], *(item["evidence_id"] for item in candidate["observations"])}
    with_command = {**candidate, "observations": [{"command_id": "cmd-1", "kind": "link_flag", "value": "-lm"}]}
    assert allowed_evidence_refs(dependency, with_command) == {candidate["candidate_id"], "cmd-1"}


def test_a_replayed_0005_request_yields_exactly_one_valid_proposal(tmp_path: Path) -> None:
    """The recorded failed reply, parsed by the repaired transport parser, resolves without a gap."""
    fixture = _fixture("failed-first-attempt")
    dependency = _dependency(fixture)
    requests = []

    def replay(request, *, timeout_seconds: int) -> ModelResult:
        requests.append(request)
        reply = fixture["reply"]
        return ModelResult(parse_model_payload(reply["result"], PROPOSAL), input_tokens=reply["usage"]["input_tokens"],
                           output_tokens=reply["usage"]["output_tokens"], raw_response=reply["result"])

    resolved, gap = _resolve(dependency, replay, tmp_path=tmp_path)
    assert gap is None and len(requests) == 1 and not requests[0].repair_errors
    assert resolved["repository"] is None                       # a null proposal with confidence zero
    assert "None" not in requests[0].summary["allowed_evidence_refs"]
    assert requests[0].max_output_tokens == 4000 == fixture["request"]["max_output_tokens"]


def test_a_repaired_0005_reply_with_a_repository_is_admitted_with_its_evidence(tmp_path: Path) -> None:
    fixture = _fixture("failed-second-attempt")
    dependency = _dependency(fixture)
    proposal = parse_model_payload(fixture["reply"]["result"], PROPOSAL)
    assert proposal["repository"]["url"] == "https://github.com/lz4/lz4"
    assert set(proposal["evidence_refs"]) <= allowed_evidence_refs(dependency, dependency["native_candidate"])
    resolved, gap = _resolve(dependency, lambda request, *, timeout_seconds: ModelResult(proposal), tmp_path=tmp_path)
    assert gap is None and resolved["resolution_basis"] == "model_inference"
    assert resolved["exact_repository_identity"] is False and resolved["resolution_confidence"] == 0.6


def test_the_rendered_task_names_the_schema_field(tmp_path: Path) -> None:
    seen = []

    def capture(request, *, timeout_seconds: int) -> ModelResult:
        seen.append(request)
        return ModelResult({"schema": PROPOSAL, "candidate_id": "native-dependency-3f5a6aac5994fb1fcf94c7153ced20cd",
                            "repository": None, "confidence": 0, "evidence_refs": [], "rationale": ""})

    _resolve(_dependency(_fixture("failed-first-attempt")), capture, tmp_path=tmp_path)
    task = seen[0].guidance.split("<<<task id=native_repository_resolution")[1].split("<<<end task>>>")[0]
    assert "`schema`, whose value is exactly `" + PROPOSAL + "`" in task
    assert "exactly one JSON object and nothing else" in task


def _failing(failure_class: str = "schema_mismatch"):
    calls = []

    def infer(request, *, timeout_seconds: int) -> ModelResult:
        calls.append(request)
        raise ModelOutputError(f"expected exactly one {PROPOSAL} JSON object, found 0",
                               raw_response="{}", rejected_output="{}", failure_class=failure_class,
                               stop_reason="end_turn", usage={"input_tokens": 2, "output_tokens": 9, "cache_tokens": None})
    return infer, calls


def test_a_contract_failure_becomes_one_gap_naming_its_class_after_the_typed_retries(tmp_path: Path) -> None:
    infer, calls = _failing()
    budget = ResolutionBudget(8)
    resolved, gap = _resolve(_dependency(_fixture("failed-first-attempt")), infer, budget=budget, tmp_path=tmp_path)
    assert len(calls) == MODEL["retries"] + 1 == 2
    assert calls[1].repair_errors and calls[1].repair_errors[0].startswith("schema_mismatch: ModelOutputError")
    assert gap["kind"] == "model_failure" and gap["failure_class"] == "schema_mismatch"
    assert gap["detail"].startswith("schema_mismatch: ModelOutputError: expected exactly one")
    assert resolved["repository"] is None and budget.failures == 1


def test_an_identical_candidate_set_is_asked_once_per_unit_and_its_failure_reused(tmp_path: Path) -> None:
    infer, calls = _failing()
    budget = ResolutionBudget(8)
    fixture = _fixture("failed-first-attempt")
    first, first_gap = _resolve(_dependency(fixture, "dependency-a"), infer, budget=budget, tmp_path=tmp_path)
    second, second_gap = _resolve(_dependency(fixture, "dependency-b"), infer, budget=budget, tmp_path=tmp_path)
    assert len(calls) == 2 and budget.failures == 1                     # no third or fourth call
    assert second_gap["dependency_id"] == "dependency-b" and second_gap["kind"] == "model_failure"
    assert second_gap["failure_class"] == "schema_mismatch" and "not re-asked" in second_gap["detail"]
    # A successful outcome is reused the same way, re-validated against the dependency that carries it.
    proposal = parse_model_payload(_fixture("failed-second-attempt")["reply"]["result"], PROPOSAL)
    seen = []
    def succeed(request, *, timeout_seconds: int) -> ModelResult:
        seen.append(request)
        return ModelResult(proposal)
    other = _fixture("failed-second-attempt")
    resolved_a, _ = _resolve(_dependency(other, "dependency-c"), succeed, budget=budget, tmp_path=tmp_path)
    resolved_b, gap_b = _resolve(_dependency(other, "dependency-d"), succeed, budget=budget, tmp_path=tmp_path)
    assert len(seen) == 1 and gap_b is None
    assert resolved_b["dependency_id"] == "dependency-d" and resolved_b["repository"] == resolved_a["repository"]


def test_the_typed_failure_limit_stops_asking_a_worker_that_keeps_failing(tmp_path: Path) -> None:
    infer, calls = _failing("no_json_object")
    budget = ResolutionBudget(2)
    first = _fixture("failed-first-attempt")
    second = _fixture("failed-second-attempt")
    third_candidate = {**first["request"]["summary"]["candidate"], "candidate_id": "native-dependency-third",
                       "native_name": "third"}
    third = {"request": {"summary": {"candidate": third_candidate}}}
    for name, fixture in (("a", first), ("b", second)):
        _, gap = _resolve(_dependency(fixture, f"dependency-{name}"), infer, budget=budget, tmp_path=tmp_path)
        assert gap["kind"] == "model_failure" and gap["failure_class"] == "no_json_object"
    assert len(calls) == 4 and budget.exhausted
    resolved, gap = _resolve(_dependency(third, "dependency-c"), infer, budget=budget, tmp_path=tmp_path)
    assert len(calls) == 4                                              # no call for the third candidate
    assert gap == {"dependency_id": "dependency-c", "kind": "model_failure_bound",
                   "detail": "native repository inference stopped after 2 candidate sets failed the "
                             "response contract (inference_failure_limit=2)"}
    assert resolved["repository"] is None
    # A candidate already answered is still served from the unit's memo after the limit.
    _, reused = _resolve(_dependency(first, "dependency-e"), infer, budget=budget, tmp_path=tmp_path)
    assert len(calls) == 4 and reused["kind"] == "model_failure"


@pytest.mark.parametrize("limit", [0, -1, "8", 2.0, True])
def test_the_failure_limit_is_a_positive_integer(limit) -> None:
    with pytest.raises(ValueError):
        ResolutionBudget(limit)


def test_the_central_configuration_declares_the_failure_limit() -> None:
    import tomllib
    settings = tomllib.loads((Path(__file__).parents[3] / "appsec-review.toml").read_text(encoding="utf-8"))[
        "jobs"]["job_dependency_intelligence"]["settings"]
    assert type(settings["inference_failure_limit"]) is int and settings["inference_failure_limit"] >= 1
def test_structured_upstream_gaps_unpack_without_nested_dict_repr() -> None:
    from appsec_review.interchange import GAP_SCHEMA, GapCode
    from appsec_review.jobs.job_dependency_intelligence.integration import (
        format_gap_reason, normalize_upstream_producer_gaps,
    )

    inner = {"detail": "native build unit at . was not built: job_project_build reported BLOCKED",
             "unit_id": "build-unit-b9c931fa551e02bd12b2"}
    middle = {
        "code": "producer_reported_gap",
        "consumer_job_id": "job_dependency_intelligence",
        "detail": repr(inner),
        "producer_job_id": "job_language_build",
        "schema": "appsec-review/producer-gap/1",
    }
    outer = {"detail": repr(middle)}
    reason = format_gap_reason(outer)
    assert reason == (
        "job_language_build: build-unit-b9c931fa551e02bd12b2: "
        "native build unit at . was not built: job_project_build reported BLOCKED"
    )
    assert "{'" not in reason and '{"' not in reason

    partition_gap = {"path": "third_party/foo/Cargo.toml", "reason": repr(middle)}
    partition_reason = format_gap_reason(partition_gap)
    assert "third_party/foo/Cargo.toml" in partition_reason
    assert "{'" not in partition_reason

    triple_nested_real = json.dumps({
        "dependency_id": "",
        "detail": repr({
            "detail": repr({
                "code": "producer_reported_gap",
                "evidence_refs": [],
                "gap_id": "cf60deb0ed92c6db29a5c0491cb0df0ec685aa9fad71ecf98f1190c892034db1",
                "reason": "build-unit-be860cfdf9391e4c4ac7: build execution blocked",
                "retryable": False,
                "schema": "appsec-review/producer-gap/1",
                "scope_id": "build-unit-be860cfdf9391e4c4ac7",
                "unit_id": None,
            }),
            "evidence_ids": [],
            "kind": "upstream_partial",
            "scope": "language-build",
        }),
        "kind": "sca_reachability_gap",
    })
    normalized = normalize_upstream_producer_gaps(
        [outer, partition_gap, triple_nested_real],
        unit_id="inputs.load_accepted",
    )
    assert len(normalized) == 3
    for record in normalized:
        assert record["schema"] == GAP_SCHEMA and record["code"] in set(GapCode)
        assert record["unit_id"] == "inputs.load_accepted"
        assert "{'" not in record["reason"] and '{"' not in record["reason"]


def test_xxhash_include_guard_extracts_version_and_reaches_cpe_selection(tmp_path: Path) -> None:
    import hashlib
    from appsec_review.jobs.job_dependency_intelligence.curation import curate_native_components
    from appsec_review.jobs.job_dependency_intelligence.discovery import discover_native_dependencies
    from appsec_review.jobs.job_dependency_intelligence.investigation import investigate_native_metadata
    from appsec_review.jobs.job_dependency_intelligence.native_advisories import LookupBounds, select_components
    from appsec_review.jobs.job_dependency_intelligence.native_inference_contracts import (
        CURATION_SCHEMA, METADATA_SCHEMA, PLAN_SCHEMA, NativeInferenceBounds,
    )
    from appsec_review.jobs.job_dependency_intelligence.native_inference_runtime import NativeProposer
    from appsec_review.jobs.job_dependency_intelligence.native_sbom_contracts import NativeBounds

    sources = {
        "third_party/lz4/lib/lz4.h": (
            b"#if !defined(LZ4_H_2983827168210)\n"
            b"#define LZ4_H_2983827168210\n"
            b"#define LZ4_VERSION_MAJOR    1\n"
            b"#define LZ4_VERSION_MINOR    9\n"
            b"#define LZ4_VERSION_RELEASE  1\n"
            b"#endif\n"
        ),
        "third_party/lz4/lib/lz4.c": b"int LZ4_versionNumber(void) { return 10901; }\n",
        "third_party/lz4/lib/xxhash.h": (
            b"#pragma once\n"
            b"#ifndef XXHASH_H_5627135585666179\n"
            b"#define XXHASH_H_5627135585666179 1\n"
            b"#define XXH_VERSION_MAJOR    0\n"
            b"#define XXH_VERSION_MINOR    6\n"
            b"#define XXH_VERSION_RELEASE  5\n"
            b"#define XXH_VERSION_NUMBER  (XXH_VERSION_MAJOR *100*100 + XXH_VERSION_MINOR *100 + XXH_VERSION_RELEASE)\n"
            b"#endif\n"
        ),
        "third_party/lz4/lib/xxhash.c": b"#define XXH_STATIC_LINKING_ONLY\n#include \"xxhash.h\"\n",
    }
    upstream = {"path": "data/catalog.json", "sha256": "a" * 64, "size_bytes": 100}
    files = [
        {"domain": "target", "root_id": "target", "path": rel_path,
         "sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw),
         "upstream": dict(upstream), "backing": None}
        for rel_path, raw in sorted(sources.items())
    ]
    native_bounds = NativeBounds(100, 100, 100, 262144, 8388608, 100, 1000, 100, 4096, 512)
    disc = discover_native_dependencies(
        source_fingerprint="snapshot-xxh", files=files, invocations=[], artifacts=[],
        read_file=lambda f, limit: sources[f["path"]][:limit], bounds=native_bounds,
    )
    assert {(c["native_name"], c["release"]["value"]) for c in disc["candidates"]} == {
        ("lz4", "1.9.1"), ("xxhash", "0.6.5")
    }
    assert not any(
        g["scope"] == "third_party/lz4/lib/xxhash.h" and "conditional version macro" in g["detail"]
        for g in disc["gaps"]
    )

    def fake_infer(req, *, timeout_seconds: int | None = None) -> ModelResult:
        stage = req.summary["stage"]
        payload = req.summary["payload"]
        if stage == "curate":
            by_name = {c["native_name"]: c["candidate_id"] for c in payload["candidates"]}
            proposal = {
                "schema": CURATION_SCHEMA,
                "input_records": payload["input_records"],
                "libraries": [
                    {"name": "lz4", "kind": "library", "candidate_ids": [by_name["lz4"]],
                     "supporting_paths": ["third_party/lz4/lib/lz4.c", "third_party/lz4/lib/lz4.h"],
                     "basis": "lz4 sources"},
                    {"name": "xxhash", "kind": "library", "candidate_ids": [by_name["xxhash"]],
                     "supporting_paths": ["third_party/lz4/lib/xxhash.c", "third_party/lz4/lib/xxhash.h"],
                     "basis": "vendored xxhash library"},
                ],
                "rejected_candidate_ids": [],
                "uncertain_candidate_ids": [],
                "sdk_groups": [],
            }
        elif stage == "plan":
            hdr = "third_party/lz4/lib/lz4.h" if payload["candidate"]["name"] == "lz4" else "third_party/lz4/lib/xxhash.h"
            proposal = {"schema": PLAN_SCHEMA, "candidate_id": payload["candidate_id"],
                        "files": [hdr], "version_patterns": ["VERSION_MAJOR"]}
        elif stage == "metadata":
            f0 = payload["files"][0]
            lines = {row["line"]: row["text"] for row in f0["lines"]}
            prefix = "LZ4" if "lz4.h" in f0["path"] else "XXH"
            maj = next(ln for ln, txt in lines.items() if f"{prefix}_VERSION_MAJOR" in txt)
            rel = next(ln for ln, txt in lines.items() if f"{prefix}_VERSION_RELEASE" in txt)
            quote = "".join(lines[i] for i in range(maj, rel + 1))
            proposal = {
                "schema": METADATA_SCHEMA,
                "candidate_id": payload["candidate_id"],
                "claims": [{"field": "version", "value": "1.9.1" if prefix == "LZ4" else "0.6.5",
                            "citations": [{"path": f0["path"], "start_line": maj, "end_line": rel, "quote": quote}]}],
            }
        else:
            raise AssertionError(stage)
        return ModelResult(proposal=proposal, input_tokens=50, output_tokens=25, raw_response=json.dumps(proposal))

    bounds = NativeInferenceBounds()
    proposer = NativeProposer(
        repository_root=Path(__file__).parents[3], run_root=tmp_path,
        model={"enabled": True, "provider": "fake", "model": "fake", "reasoning": "low",
               "max_input_tokens": 100000, "max_output_tokens": 8000, "timeout_seconds": 10, "retries": 0},
        infer=fake_infer, bounds=bounds, unit_id="resolution.curate_components",
    )
    curated = curate_native_components(disc, files, propose=proposer, bounds=bounds)
    assert {(c["native_name"], c["identity"]["value"], c["identity"]["status"])
            for c in curated["discovery"]["candidates"]} == {
        ("lz4", "lz4", "inferred"), ("xxhash", "xxhash", "inferred")
    }
    assert not any(g["scope"] == "third_party/lz4" for g in curated["discovery"]["gaps"])

    investigated = investigate_native_metadata(
        curated["discovery"], files,
        read_file=lambda f, limit: sources[f["path"]][:limit],
        bounds=bounds, propose=proposer,
    )
    normalized, norm_gaps = normalize_dependencies(
        [], [], investigated["discovery"]["candidates"],
        supported_hosts=("github.com",), max_dependencies=20,
    )
    assert norm_gaps == []
    components, comp_gaps, cpe_gaps = select_components(normalized, LookupBounds(20, 20, 20))
    assert {(c.name, c.version) for c in components} == {("lz4", "1.9.1"), ("xxhash", "0.6.5")}
    assert comp_gaps == [] and cpe_gaps == []


def test_ambiguous_conditional_version_macros_remain_unevaluated() -> None:
    import hashlib
    from appsec_review.jobs.job_dependency_intelligence.discovery import discover_native_dependencies
    from appsec_review.jobs.job_dependency_intelligence.native_sbom_contracts import NativeBounds

    raw = (
        b"#ifndef XXHASH_H_GUARD\n"
        b"#define XXHASH_H_GUARD 1\n"
        b"#if defined(XXH_LEGACY_ABI)\n"
        b"#define XXH_VERSION_MAJOR 0\n"
        b"#define XXH_VERSION_MINOR 5\n"
        b"#define XXH_VERSION_RELEASE 0\n"
        b"#else\n"
        b"#define XXH_VERSION_MAJOR 0\n"
        b"#define XXH_VERSION_MINOR 6\n"
        b"#define XXH_VERSION_RELEASE 5\n"
        b"#endif\n"
        b"#endif\n"
    )
    files = [{
        "domain": "target", "root_id": "target", "path": "third_party/xxhash/xxhash.h",
        "sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw),
        "upstream": {"path": "data/catalog.json", "sha256": "b" * 64, "size_bytes": 50},
        "backing": None,
    }]
    disc = discover_native_dependencies(
        source_fingerprint="snapshot-cond", files=files, invocations=[], artifacts=[],
        read_file=lambda _f, limit: raw[:limit],
        bounds=NativeBounds(100, 100, 100, 262144, 8388608, 100, 1000, 100, 4096, 512),
    )
    xxh = next(c for c in disc["candidates"] if c["native_name"] == "xxhash")
    assert xxh["release"]["value"] is None
    assert any("conditional version macro is not evaluated" in g["detail"] for g in disc["gaps"])


def test_metadata_plan_subset_selection_emits_no_unread_gap_and_fits_proposer_summary_bound(tmp_path: Path) -> None:
    import hashlib
    from appsec_review.jobs.job_dependency_intelligence.discovery import discover_native_dependencies
    from appsec_review.jobs.job_dependency_intelligence.investigation import investigate_native_metadata
    from appsec_review.jobs.job_dependency_intelligence.native_inference_contracts import (
        METADATA_SCHEMA, PLAN_SCHEMA, NativeInferenceBounds,
    )
    from appsec_review.jobs.job_dependency_intelligence.native_inference_runtime import NativeProposer
    from appsec_review.jobs.job_dependency_intelligence.native_sbom_contracts import NativeBounds

    header_lines = [
        "#ifndef LZ4_H_GUARD\n",
        "#define LZ4_H_GUARD 1\n",
        "#define LZ4_VERSION_MAJOR 1\n",
        "#define LZ4_VERSION_MINOR 9\n",
        "#define LZ4_VERSION_RELEASE 4\n",
    ] + [f"int lz4_api_func_{idx}(int x);\n" for idx in range(180)] + ["#endif\n"]
    sources = {
        "third_party/lz4/lz4.h": "".join(header_lines).encode("utf-8"),
        "third_party/lz4/lz4hc.h": b"int lz4hc(void);\n",
        "third_party/lz4/lz4frame.h": b"int lz4frame(void);\n",
        "third_party/lz4/README.md": b"LZ4 library\n",
        "third_party/lz4/COPYING": b"BSD-2-Clause\n",
    }
    upstream = {"path": "data/catalog.json", "sha256": "c" * 64, "size_bytes": 100}
    files = [
        {"domain": "target", "root_id": "target", "path": rel_path,
         "sha256": hashlib.sha256(raw).hexdigest(), "size_bytes": len(raw),
         "upstream": dict(upstream), "backing": None}
        for rel_path, raw in sorted(sources.items())
    ]
    disc = discover_native_dependencies(
        source_fingerprint="snapshot-plan", files=files, invocations=[], artifacts=[],
        read_file=lambda f, limit: sources[f["path"]][:limit],
        bounds=NativeBounds(100, 100, 100, 262144, 8388608, 100, 1000, 100, 4096, 512),
    )
    tight_bounds = NativeInferenceBounds(max_payload_bytes=4096)

    def fake_infer(req, *, timeout_seconds: int | None = None) -> ModelResult:
        stage = req.summary["stage"]
        payload = req.summary["payload"]
        if stage == "plan":
            assert len(payload["available_files"]) == 5
            proposal = {"schema": PLAN_SCHEMA, "candidate_id": payload["candidate_id"],
                        "files": ["third_party/lz4/lz4.h"], "version_patterns": ["LZ4_VERSION_MAJOR"]}
        elif stage == "metadata":
            f0 = payload["files"][0]
            lines = {row["line"]: row["text"] for row in f0["lines"]}
            quote = "".join(lines[i] for i in (3, 4, 5))
            proposal = {
                "schema": METADATA_SCHEMA,
                "candidate_id": payload["candidate_id"],
                "claims": [{"field": "version", "value": "1.9.4",
                            "citations": [{"path": f0["path"], "start_line": 3, "end_line": 5, "quote": quote}]}],
            }
        else:
            raise AssertionError(stage)
        return ModelResult(proposal=proposal, input_tokens=40, output_tokens=20, raw_response=json.dumps(proposal))

    proposer = NativeProposer(
        repository_root=Path(__file__).parents[3], run_root=tmp_path,
        model={"enabled": True, "provider": "fake", "model": "fake", "reasoning": "low",
               "max_input_tokens": 100000, "max_output_tokens": 4000, "timeout_seconds": 10, "retries": 0},
        infer=fake_infer, bounds=tight_bounds, unit_id="resolution.investigate_components",
    )
    inv = investigate_native_metadata(
        disc, files, read_file=lambda f, limit: sources[f["path"]][:limit],
        bounds=tight_bounds, propose=proposer,
    )
    assert not any("catalog files unread" in g["detail"] for g in inv["discovery"]["gaps"])
    assert inv["metrics"]["omitted_files"] == 0
    cand = inv["discovery"]["candidates"][0]
    assert cand["release"]["value"] == "1.9.4" and cand["release"]["status"] == "corroborated"
