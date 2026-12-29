"""Generated-map projection and bounded artifact reader with only admission/retrieval faked."""
from copy import deepcopy
from types import SimpleNamespace
import json

import pytest

from appsec_review.review.behavior import MODEL_JOB, graph_operations, load_model, project_model
from appsec_review.review.models import IntegrityError
from appsec_review.storage import file_sha256
from appsec_review.threat_model.assemble import Assembly
from appsec_review.threat_model.contract import (
    Basis, Boundary, BoundaryKind, Element, ElementKind, EvidenceRef, Flow, Interaction,
    Mitigation, MitigationState, NameBasis, Origin, Publication, Stride, Threat, ThreatState,
    UnknownKind, canonical, element_id, unknown,
)
from appsec_review.threat_model.documents import build_documents, plain

from .support import ENTRY, SHA, SINK, SNAPSHOT, Scope, graph_row


def model_documents(count=1, *, threat_count=0, with_unknown=False, split_anchors=False):
    publication = Publication("job_code_graph_index", "code_graph_facts", "graph", "facts", SHA)
    ref = EvidenceRef(element_id("ev", [SINK, SHA, None]), "index_entity", SINK, "sink_site",
                      publication, None, "c" * 64, Basis.VERIFIED_SEMANTIC, "fixture/1")
    entry_ref = EvidenceRef(element_id("ev", [ENTRY, SHA, None]), "index_entity", ENTRY, "entry_point",
                            publication, None, "c" * 64, Basis.VERIFIED_SEMANTIC, "fixture/1")
    process, external, boundary = "proc:" + "1" * 16, "ext:" + "2" * 16, "tb:" + "3" * 16
    assembly = Assembly(elements=(
        Element(process, ElementKind.PROCESS, "service", NameBasis.DECLARED_NAME, Basis.DECLARED, (ref,)),
        Element(external, ElementKind.EXTERNAL_ENTITY, "peer", NameBasis.DERIVED, Basis.DERIVED, (ref,))),
        flows=tuple(Flow("flow:" + f"{number:016x}", external, process, Interaction.NETWORK_RECEIVE,
                         Basis.DERIVED, (entry_ref if split_anchors and number else ref,), (boundary,))
                    for number in range(count)),
        boundaries=(Boundary(boundary, BoundaryKind.NETWORK, (process,), Basis.DERIVED, (ref,)),),
        unknowns=(unknown(UnknownKind.DEPLOYMENT_NOT_DESCRIBED, "Deployment is not established"),)
        if with_unknown else ())
    origin = Origin("fixture", "attempt_0001", SNAPSHOT, {})
    threats = tuple(Threat("threat:" + f"{number:016x}", ThreatState.CANDIDATE, Stride.TAMPERING,
                           "test-template", "Candidate", "Can input cross the boundary?", (process,),
                           (assembly.flows[0].id,), (boundary,), (ref,), ("input_control",),
                           Mitigation(MitigationState.NOT_EXAMINED)) for number in range(threat_count))
    documents = build_documents(origin, assembly, threats, (), ())
    return tuple(plain(value) for value in (documents.dfd, documents.threat_model,
                                           documents.evidence, documents.result))


def project(docs=None, *, resolve=lambda _: True, limit=8):
    operations, _ = graph_operations(Scope(graph=[graph_row()]), limit=8)
    return project_model(*(docs or model_documents()), run_id="fixture", snapshot=SNAPSHOT,
                         operations=operations, resolve=resolve, limit=limit)


def test_original_anchor_join_retains_generated_authority_and_boundary():
    docs = model_documents()
    before = deepcopy(docs)
    seen = []
    joined, gaps = project(docs, resolve=lambda ref: seen.append(ref["entity_id"]) or True)
    assert not gaps and seen == [SINK] and docs == before
    context, = next(iter(joined.values()))
    assert context["authority"] == "routing_context" and context["basis"] == "derived"
    assert context["boundary_ids"] == ["tb:" + "3" * 16]
    assert context["interaction"] == "network_receive"


def test_a_model_from_before_the_priority_factors_still_gives_context():
    docs = model_documents(threat_count=2)
    for threat in docs[1]["threats"]:
        del threat["priority_factors"], threat["relevant_asset_count"]
    joined, gaps = project(docs)
    assert not gaps and len(next(iter(joined.values()))) == 1


def test_no_similarity_join_for_unrelated_original_identity():
    docs = model_documents()
    operations, _ = graph_operations(Scope(graph=[graph_row(identity="asr:sink_site:" + "8" * 64)]), limit=8)
    joined, gaps = project_model(*docs, run_id="fixture", snapshot=SNAPSHOT, operations=operations,
                                resolve=lambda _: pytest.fail("unrelated identity must not be resolved"), limit=8)
    assert not gaps and list(joined.values()) == [()]


@pytest.mark.parametrize("field,value", [("run_id", "foreign"), ("target_snapshot", "foreign")])
def test_foreign_model_fails_before_context_projection(field, value):
    docs = model_documents()
    for document in docs:
        document["origin"][field] = value
    with pytest.raises(IntegrityError, match="another review scope"):
        project(docs)


def test_source_reference_must_resolve_in_the_accepted_scope():
    with pytest.raises(IntegrityError, match="accepted evidence"):
        project(resolve=lambda _: False)


def test_inline_reference_cannot_disagree_with_registry():
    docs = model_documents()
    docs[0]["flows"][0]["evidence"][0]["content_sha256"] = "d" * 64
    with pytest.raises(IntegrityError, match="evidence registry"):
        project(docs)


def test_context_cap_and_reference_resolution_are_bounded():
    seen = []
    joined, gaps = project(model_documents(3), resolve=lambda ref: seen.append(ref) or True, limit=1)
    assert len(next(iter(joined.values()))) == 1
    assert len(seen) == 1
    assert all(gap.state == "truncated" for gap in gaps) and gaps


def test_invalid_context_limit_fails():
    with pytest.raises(ValueError, match="positive"):
        project(limit=0)


def test_candidate_threat_cap_counts_omitted_questions_not_findings():
    joined, gaps = project(model_documents(threat_count=3), limit=1)
    assert len(next(iter(joined.values()))[0]["threat_ids"]) == 1
    assert any("2 candidate threat references omitted" in gap.reason for gap in gaps)


def test_context_union_is_bounded_across_original_anchors():
    operations, _ = graph_operations(Scope(graph=[graph_row(), graph_row(ENTRY, "entry_point", "remote")]), limit=8)
    joined, gaps = project_model(*model_documents(2, split_anchors=True), run_id="fixture", snapshot=SNAPSHOT,
                                operations=operations, resolve=lambda _: True, limit=1)
    assert len(next(iter(joined.values()))) == 1
    assert any("1 generated contexts omitted" in gap.reason for gap in gaps)


def test_generated_unknowns_remain_explicit_coverage_limits():
    joined, gaps = project(model_documents(with_unknown=True))
    assert joined and any(gap.state == "partial" and "unknowns" in gap.reason for gap in gaps)


def reader_fixture(tmp_path, monkeypatch):
    from appsec_review.indexing import store as index_store
    from appsec_review.indexing.store import AcceptedHandoff
    scope = Scope(graph=[graph_row()])
    scope.run_root = tmp_path
    scope.shards = ({"name": "graph", "shard_id": "facts", "sha256": SHA},)
    docs = model_documents()
    references = {}
    for name, document in zip(("dfd.json", "threat-model.json", "evidence.json"), docs[:3]):
        path = tmp_path / name
        path.write_bytes(canonical(document))
        references[name] = {"path": name, "sha256": file_sha256(path), "size_bytes": path.stat().st_size}
    result = {**docs[3], "artifacts": references}
    path = tmp_path / "result.json"
    path.write_bytes(canonical(result))
    result_ref = {"path": path.name, "sha256": file_sha256(path), "size_bytes": path.stat().st_size}
    handoff = {"outputs": {"publication.publish_handoff": {"artifact": result_ref}},
               "artifacts": [result_ref, *references.values()]}
    accepted = AcceptedHandoff(job_id=MODEL_JOB, handoff=handoff, sha256=SHA, path="handoff.json")
    calls = []

    def upstream(root, job_id):
        assert root == tmp_path and job_id == MODEL_JOB
        calls.append((root, job_id))
        return accepted

    monkeypatch.setattr(index_store, "accepted_handoff", upstream)
    core = SimpleNamespace(find=lambda **_: {"truncated": False, "results": [graph_row()]})
    operations, _ = graph_operations(scope, limit=8)
    return scope, core, operations, calls, handoff


def test_reader_binds_hashes_and_records_each_declared_read(tmp_path, monkeypatch):
    scope, core, operations, calls, _ = reader_fixture(tmp_path, monkeypatch)
    joined, gaps, identity = load_model(scope, operations, core=core, max_bytes=100_000, limit=8)
    assert joined and not gaps and identity["handoff"]["sha256"] == SHA
    assert calls == [(tmp_path, MODEL_JOB)]
    assert set(identity["artifacts"]) == {"dfd.json", "threat-model.json", "evidence.json", "result.json"}


def test_absent_optional_model_is_a_gap(tmp_path, monkeypatch):
    from appsec_review.indexing import store as index_store
    scope = Scope()
    scope.run_root = tmp_path
    monkeypatch.setattr(index_store, "accepted_handoff", lambda *a, **k: None)
    joined, gaps, identity = load_model(scope, (), core=None, max_bytes=100, limit=1)
    assert joined == {} and identity is None and gaps[0].state == "missing"


def test_read_budget_is_a_named_gap_not_partial_model_context(tmp_path, monkeypatch):
    scope, core, operations, _, _ = reader_fixture(tmp_path, monkeypatch)
    joined, gaps, identity = load_model(scope, operations, core=core, max_bytes=1, limit=8)
    assert not joined and identity is None and gaps[0].state == "truncated"
    assert "limit 1;" in gaps[0].reason


@pytest.mark.parametrize("fault", ["changed", "unbound", "foreign-shard", "unresolved", "wrong-kind"])
def test_corrupt_supplied_model_cannot_degrade_to_a_clean_result(tmp_path, monkeypatch, fault):
    scope, core, operations, _, handoff = reader_fixture(tmp_path, monkeypatch)
    if fault == "changed":
        (tmp_path / "dfd.json").write_text("{}")
    elif fault == "unbound":
        handoff["artifacts"] = handoff["artifacts"][:1]
    elif fault == "foreign-shard":
        scope.shards = ()
    elif fault == "unresolved":
        core.find = lambda **_: {"truncated": False, "results": []}
    else:
        core.find = lambda **_: {"truncated": False, "results": [{**graph_row(), "kind": "source_file"}]}
    with pytest.raises((IntegrityError, ValueError)):
        load_model(scope, operations, core=core, max_bytes=100_000, limit=8)


def test_reader_resolves_modern_immutable_artifact_directory(tmp_path):
    from appsec_review.jobs.artifacts import (
        GENERATED_DFD,
        GENERATED_MODEL_EVIDENCE,
        GENERATED_THREAT_MODEL,
        THREAT_MODEL_DOCUMENTS,
    )
    scope = Scope(graph=[graph_row()])
    scope.run_root = tmp_path
    scope.shards = ({"name": "graph", "shard_id": "facts", "sha256": SHA},)
    from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
    inst_dir = tmp_path / "jobs" / MODEL_JOB / "default"
    attempt_dir = inst_dir / "attempt_0001"
    attempt_dir.mkdir(parents=True)
    write_instance_status(
        attempt_dir,
        run_id="run",
        job_id=MODEL_JOB,
        instance="default",
        attempt_id="attempt_0001",
        terminal_status="SUCCEEDED",
        started_at="2026-01-01T00:00:00Z",
        completed_at="2026-01-01T00:00:01Z",
        duration_ms=10,
    )
    flip_current_symlink(inst_dir, "attempt_0001")
    dfd, threat_model, evidence, result = model_documents()
    references = {}
    for art, name, doc in (
        (GENERATED_DFD, "dfd.json", dfd),
        (GENERATED_THREAT_MODEL, "threat-model.json", threat_model),
        (GENERATED_MODEL_EVIDENCE, "evidence.json", evidence),
    ):
        out_dir = attempt_dir / "out" / art.name
        out_dir.mkdir(parents=True, exist_ok=True)
        fp = out_dir / name
        fp.write_bytes(canonical(doc))
        rel = f"jobs/{MODEL_JOB}/default/current/out/{art.name}/{name}"
        references[name] = {"path": rel, "sha256": file_sha256(fp), "size_bytes": fp.stat().st_size}
    res_dir = attempt_dir / "out" / THREAT_MODEL_DOCUMENTS.name
    res_dir.mkdir(parents=True, exist_ok=True)
    (res_dir / "result.json").write_bytes(canonical({**result, "artifacts": references}))
    core = SimpleNamespace(find=lambda **_: {"truncated": False, "results": [graph_row()]})
    operations, _ = graph_operations(scope, limit=8)
    joined, gaps, identity = load_model(scope, operations, core=core, max_bytes=100_000, limit=8)
    assert joined and not gaps
    assert identity["handoff"]["path"] == f"jobs/{MODEL_JOB}/default/attempt_0001/status.json" and len(identity["handoff"]["sha256"]) == 64
    assert set(identity["artifacts"]) == {"dfd.json", "threat-model.json", "evidence.json", "result.json"}

    # The limit is the total of the four documents.
    total = sum(path.stat().st_size for path in (attempt_dir / "out").rglob("*.json"))
    assert load_model(scope, operations, core=core, max_bytes=total, limit=8)[0] == joined
    joined, gaps, identity = load_model(scope, operations, core=core, max_bytes=total - 1, limit=8)
    assert not joined and identity is None
    assert [(gap.producer, gap.scope, gap.state) for gap in gaps] == [("behavior_model", "run", "truncated")]
    assert f"{total} bytes, limit {total - 1}" in gaps[0].reason
