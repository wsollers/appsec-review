"""Static per-finding path assessment and accepted manifest -> protected reports. No worker calls."""
from __future__ import annotations

from contextlib import closing
from dataclasses import asdict, replace
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.graph.contract import Family
from appsec_review.jobs.job_inference_security_review import chains
from appsec_review.reporting.dossier_render import render_dossier_markdown
from appsec_review.reporting.dossiers import build_dossier
from appsec_review.reporting.executive_report import BoundDossier, _finding_blocks
from appsec_review.retrieval import EntityKind, EntityRecord, LogicalIdentity, RetrievalCore, write_manifest
from appsec_review.retrieval.workers import open_worker_core
from appsec_review.review.budget import JobBudget
from appsec_review.review.evidence import resolve_relation
from appsec_review.storage import file_sha256
from appsec_review.review.ledger import LedgerWriter, merge_shards, project, relation_json
from appsec_review.review.models import CellRecord, CellStatus, ClaimState, IntegrityError, Lane, Predicate, RelationKind, Role
from tests.dossier_fixture import seed
from tests.fixtures.inference_review.acceptance import JOB, ROOT
from tests.review.test_attack_chains import SCHEMAS, claims
from tests.review.test_graph_admissibility import CELL, RECEIPT, RUN_ID, SNAPSHOT, accepted_graph_run, graph_entity, results_for


class ChainInfer:
    def __init__(self, *, inner=None):
        self.inner, self.requests = inner, []

    def __call__(self, request, *, timeout_seconds):
        assert not request.task_input.get("task", "").startswith("chain_"), "path checking must not launch a model"
        return self.inner(request, timeout_seconds=timeout_seconds)


def stored_alternate(tmp_path, mode):
    from appsec_review.jobs.job_code_graph_index.alternate_cpg import ALTERNATE_CPG_SCHEMA, publish_alternate_cpg
    root = tmp_path / "runs" / RUN_ID
    target = tmp_path / "source"
    target.mkdir()
    source = target / "notes.py"
    source.write_text("# note\n" * 3)
    nodes, hops = [], []
    for i, name in enumerate(("receiveNote", "checkNote", "storeNote")):
        node = {"node_id": f"node:{i}", "name": name, "node_kind": "function" if i < 2 else "sink",
                "resolution_tier": "clangd_semantic", "language": "python", "path": "notes.py",
                "start_line": i + 1, "end_line": i + 1,
                "location": {"confidence": 1.0, "ambiguous": False, "file_sha256": file_sha256(source),
                             "mapping_method": "pinned", "start_byte": i * 7, "end_byte": i * 7 + 6}}
        nodes.append(node)
        if i:
            hops.append({"step_index": i - 1, "edge_id": f"edge:{i}", "source_id": f"node:{i - 1}",
                         "target_id": f"node:{i}", "source_name": nodes[i - 1]["name"], "target_name": name,
                         "edge_kind": "CALLS", "exact": i == 1, "path": "notes.py", "line": i,
                         "resolution_tier": "clangd_semantic" if i == 1 else "syntactic_fallback",
                         "guard_dominators": [{"branch": "true_branch", "guard_expression": "scopePresent"}]})
    path_id = "cpg:path:example"
    record = {"schema": ALTERNATE_CPG_SCHEMA, "record_type": "cpg_path", "path_id": path_id,
              "source_id": "node:0", "sink_id": "node:2", "hop_count": 2, "resolution_tier": "hybrid_fused",
              "entrypoint_linked": True, "hops": hops, "exact": False}
    if mode == "alt_disconnected":
        hops[1]["source_id"] = "node:0"
    if mode == "alt_structured":  # Force the publisher's second, structured record encoding.
        record["producer_note"] = "n" * 9000
    _, shard = publish_alternate_cpg(root, root / "publication", {"run_id": RUN_ID, "target_snapshot": SNAPSHOT,
        "nodes": nodes, "edges": [], "paths": [record]}, job_id="job_code_graph_index", unit_id="fixture")
    manifest = root / "manifest.json"
    write_manifest(manifest, run_id=RUN_ID, target_snapshot=SNAPSHOT, target_root=target, indexes=[shard])
    core = RetrievalCore(root.parent, RUN_ID, manifest_path=manifest, manifest_sha256=file_sha256(manifest))
    return core, {"ordered": LogicalIdentity.derive(EntityKind.DATAFLOW_PATH, SNAPSHOT, {"cpg_path_id": path_id}).value,
                  "sink": LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"cpg_node_id": "node:2"}).value}


def fixture(tmp_path, mode):
    def extra(ids, add, condition, sink_span, call):
        steps = []
        for n, (name, loc, role) in enumerate([("receiveNote", condition, "source"), ("checkNote", sink_span, "call"),
                                               ("storeNote", call, "sink")]):
            sym = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"name": name})
            add(name, EntityRecord(sym, name, name, "", {}))
            steps.append({"n": n, "location": asdict(loc), "role": role, "symbol": sym.value})
        if mode == "ambiguous":
            steps[1]["location"]["ambiguous"] = True
        result = {**results_for(Family.DATAFLOW_PATH, sink=ids["sink"], entry=ids["entry"]), "steps": steps,
                  "hop_count": 5 if mode == "partial" else 2, "truncated_steps": mode == "partial",
                  "guards": [ids["guard"]], "sanitizers": [{"api": "scopeFilter", "location": asdict(condition)}]}
        add("ordered", graph_entity(Family.DATAFLOW_PATH, {"source_identity": ids["entry"], "sink_identity": ids["sink"],
                                                       "step_locations_sha256": "a" * 64}, result, call))

    if mode.startswith("alt_"):
        core, ids = stored_alternate(tmp_path, mode)
    else:
        runs, ids = accepted_graph_run(tmp_path, extra, family=Family.DATAFLOW_PATH)
        core = RetrievalCore(runs, RUN_ID)
    settings = load_config(ROOT / "appsec-review.toml").job(JOB).typed_settings
    ctx = SimpleNamespace(run_root=core.run_root, run_id=RUN_ID, core=core, schemas=SCHEMAS,
                          budget=JobBudget(tmp_path / "budget", settings.budgets),
                          settings=replace(settings, rounds=replace(settings.rounds, max_attack_chains=3)))
    left, right = claims()
    if mode == "different_sink":
        left = replace(left, affected_entities=("asr:sink_site:" + "1" * 64,))
    elif mode != "foreign_sink":
        left = replace(left, affected_entities=(ids["sink"],))
    root = core.run_root / "data" / "check"
    writer = LedgerWriter(root / "input.jsonl", "adjudication")
    writer.cell_terminal(CellRecord(
        cell_id=CELL, lane=Lane.LEAD, package_id="pkg-1", role=Role.RED_TEAM_ANALYST,
        persona="generalist", stack_profile="generic", task="lead_red", claim_id=None,
        status=CellStatus.SUCCEEDED, attempts=1,
    ))
    for claim in (left, right):
        writer.propose_claim(claim)
        writer.transition(claim.claim_id, ClaimState.PROPOSED, ClaimState.SUPPORTED, reason="adjudication",
                          adjudication_id="adjudication-" + "a" * 64)
        writer.transition(claim.claim_id, ClaimState.SUPPORTED, ClaimState.CONFIRMED, reason="adjudication",
                          adjudication_id="adjudication-" + "b" * 64)
    def resolve(kind):
        return resolve_relation(core, claim_id=left.claim_id, predicate=Predicate.SOURCE_TO_SINK_REACHABILITY,
                                kind=kind, entity_id=ids["ordered"], producing_cell_id=CELL,
                                retrieval_receipt_sha256=RECEIPT)
    relation = resolve(RelationKind.QUALIFIES if mode.startswith("alt_") else RelationKind.SUPPORTS)
    if mode == "changed":
        relation = replace(relation, content_sha256="0" * 64)
    writer.add_relation(relation)
    counter = []
    if mode == "counter":
        contra = resolve(RelationKind.CONTRADICTS)
        writer.add_relation(contra)
        counter.append(contra.relation_id)
    writer.seal()
    projection = project(merge_shards([writer.path]).events)
    cited = [] if mode == "uncited" or mode.startswith("alt_") else [relation.relation_id]
    records = [{"state": "confirmed", "claim_id": left.claim_id, "adjudication_id": "adjudication-" + "b" * 64,
                "counted_relation_ids": cited + counter, "predicates": [{"predicate": relation.predicate.value,
                "supporting": cited, "contradicting": counter}]},
               {"state": "confirmed", "claim_id": right.claim_id, "adjudication_id": "adjudication-" + "b" * 64,
                "counted_relation_ids": [], "predicates": []}]
    compose = chains.compose(ctx, projection, records, seeds=[{"seed": "untrusted"}],
                             out_dir=root, ledger_path=root / "compose.jsonl", stream="compose")
    refute = chains.challenge(ctx, compose, None, kind="refuter", out_dir=root,
                              ledger_path=root / "refute.jsonl", stream="refute")
    verify = chains.challenge(ctx, compose, refute, kind="weakest_link_verifier", out_dir=root,
                              ledger_path=root / "verify.jsonl", stream="verify")
    assert compose["expected_cells"] == refute["expected_cells"] == verify["expected_cells"] == {}
    manifest = chains.verify_publication(core.run_root, projection, verify["attack_chain_manifest"], SCHEMAS, RUN_ID)
    assert not manifest["items"] and not projection.attack_chains and manifest["exploration"]["expanded"] == 0
    return manifest, relation, core, verify


@pytest.mark.parametrize("mode,status", [("complete", "statically_supported"), ("partial", "unverified"),
                                         ("ambiguous", "unverified"), ("counter", "unverified")])
def test_adjudicated_path_reaches_both_reports_in_producer_order(tmp_path, mode, status):
    manifest, relation, core, verify = fixture(tmp_path, mode)
    [path] = manifest["finding_paths"]
    assert path["status"] == status
    data = seed(tmp_path / "report")
    finding = data["finding"]
    finding.update(claim_id=relation.claim_id, adjudication_id=path["adjudication_id"], direct_evidence=[relation.relation_id])
    data["claim"]["claim_id"] = relation.claim_id
    data["relations"] = [relation_json(relation)]
    data["provenance"].update(source_manifest={"sha256": core.manifest_sha256}, attack_chain_manifest=verify["attack_chain_manifest"])
    dossier = build_dossier(kind="confirmed_finding", finding_paths=[path], **data)
    executive = repr(_finding_blocks(1, finding, BoundDossier(dossier["dossier_id"], dossier["kind"], dossier["finding"], dossier)))
    for report in (executive, render_dossier_markdown(dossier).replace(r"\_", "_")):
        section = report[report.index("Cited static path"):] if "Cited static path" in report else report
        assert section.index("receiveNote") < section.index("checkNote") < section.index("storeNote")
        for text in ("scopeFilter", "src/copy.c:", relation.relation_id, relation.content_sha256, core.manifest_sha256):
            assert text in report
        assert "not a runtime observation" in report and "synthetic_fixture_only" in report
    if mode == "partial":
        middle = [r["assessment"] for r in dossier["finding_path_rows"] if r["stage"] == "Missing transition"]
        assert middle == ["[unverified link]"]
    if mode == "ambiguous":
        assert path["steps"][1]["span"] is None
    if mode == "counter":
        assert path["counter_relations"] and any(r["stage"] == "Counterevidence" for r in dossier["finding_path_rows"])
    with pytest.raises(IntegrityError, match="finding path"):
        build_dossier(kind="confirmed_finding", finding_paths=[{**path, "adjudication_id": "stale"}], **data)


@pytest.mark.parametrize("mode", ["uncited", "foreign_sink", "different_sink", "changed"])
def test_no_discovery_or_promotion_on_bad_binding(tmp_path, mode):
    if mode == "changed":
        with pytest.raises(IntegrityError, match="differs from the adjudicated citation"):
            fixture(tmp_path, mode)
        return
    manifest, *_ = fixture(tmp_path, mode)
    if mode == "uncited":
        assert manifest["finding_paths"] == []
    else:
        [path] = manifest["finding_paths"]
        expected = "statically_contradicted" if mode == "different_sink" else "unverified"
        assert path["steps"] == [] and path["status"] == expected


@pytest.mark.parametrize("mode", ["alt_json", "alt_structured", "alt_disconnected"])
def test_cited_stored_alternate_path_is_static_noncounted_context(tmp_path, mode):
    manifest, relation, core, verify = fixture(tmp_path, mode)
    [path] = manifest["finding_paths"]
    assert path["status"] == "unverified" and path["citation"]["shard_id"] == "analysis/alternate-cpg"
    if mode == "alt_disconnected":
        assert not path["steps"] and any("discontinuous" in gap for gap in path["limitations"])
        return
    assert [s["symbol"] for s in path["steps"]] == ["receiveNote", "checkNote", "storeNote"]
    assert [s["gap_before"] for s in path["steps"]] == [False, False, True]
    assert any("unknown or unrecorded direction" in gap for gap in path["limitations"])
    assert path["steps"][1]["incoming_edge"]["site"]["start_line"] == 1
    data = seed(tmp_path / "report")
    data["finding"].update(claim_id=relation.claim_id, adjudication_id=path["adjudication_id"], direct_evidence=[])
    data["claim"]["claim_id"] = relation.claim_id
    data["relations"] = [relation_json(relation)]
    data["provenance"].update(source_manifest={"sha256": core.manifest_sha256}, attack_chain_manifest=verify["attack_chain_manifest"])
    dossier = build_dossier(kind="confirmed_finding", finding_paths=[path], **data)
    executive = repr(_finding_blocks(1, data["finding"], BoundDossier(dossier["dossier_id"], dossier["kind"], dossier["finding"], dossier)))
    for report in (executive, render_dossier_markdown(dossier).replace(r"\_", "_").replace(r"\[", "[").replace(r"\]", "]")):
        for text in ("scopePresent", "true_branch", "notes.py:3", "[unverified link]", "syntactic_fallback", relation.content_sha256):
            assert text in report
        assert report.index("receiveNote") < report.index("checkNote") < report.index("storeNote")
    assert dossier["evidence"] == []  # Not a new finding-support citation.

@pytest.mark.parametrize("mode", ["complete", "alt_json"])
def test_a_worker_core_assesses_a_cited_path_like_a_direct_core(tmp_path, monkeypatch, mode):
    assess, assessed = chains.finding_paths.assess, []

    def compare(ctx, *args, cache, **kwargs):
        direct = assess(ctx, *args, cache={}, **kwargs)
        manifest = ctx.run_root / "manifest.json" if mode == "alt_json" else None
        with closing(open_worker_core(ctx.run_root, manifest_path=manifest,
                                      manifest_sha256=ctx.core.manifest_sha256)) as core:
            assessed.append(assess(SimpleNamespace(**{**vars(ctx), "core": core}), *args, cache={}, **kwargs))
        assert assessed[-1] == direct
        return direct

    monkeypatch.setattr(chains.finding_paths, "assess", compare)
    fixture(tmp_path, mode)
    [path] = assessed
    assert [step["symbol"] for step in path["steps"]] == ["receiveNote", "checkNote", "storeNote"]


def test_finding_paths_attributes_retrieval_memoizes_entities_and_validates_schema(tmp_path, monkeypatch):
    import json
    from appsec_review.retrieval.core import retrieval_caller

    runs, ids = accepted_graph_run(
        tmp_path,
        lambda ids_map, add, condition, sink_span, call: (
            add("shared_sym", EntityRecord(
                LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"name": "sharedSym"}),
                "sharedSym", "sharedSym", "", {},
            )),
            add("ordered", graph_entity(
                Family.DATAFLOW_PATH,
                {"source_identity": ids_map["entry"], "sink_identity": ids_map["sink"], "step_locations_sha256": "b" * 64},
                {
                    **results_for(Family.DATAFLOW_PATH, sink=ids_map["sink"], entry=ids_map["entry"]),
                    "steps": [
                        {"n": 0, "location": asdict(condition), "role": "source", "symbol": ids_map["shared_sym"]},
                        {"n": 1, "location": asdict(sink_span), "role": "call", "symbol": ids_map["shared_sym"]},
                        {"n": 2, "location": asdict(call), "role": "sink", "symbol": ids_map["shared_sym"]},
                    ],
                    "hop_count": 2,
                    "truncated_steps": False,
                    "guards": [ids_map["guard"]],
                    "sanitizers": [],
                },
                call,
            )),
        ),
        family=Family.DATAFLOW_PATH,
    )
    core = RetrievalCore(runs, RUN_ID)
    find_calls: list[str] = []
    orig_find = core.find

    def tracked_find(*, identity: str, **kwargs):
        find_calls.append(identity)
        return orig_find(identity=identity, **kwargs)

    monkeypatch.setattr(core, "find", tracked_find)

    settings = load_config(ROOT / "appsec-review.toml").job(JOB).typed_settings
    ctx = SimpleNamespace(
        run_root=core.run_root, run_id=RUN_ID, core=core, schemas=SCHEMAS,
        budget=JobBudget(tmp_path / "budget", settings.budgets), settings=settings,
    )
    left, _ = claims()
    left = replace(left, affected_entities=(ids["sink"],))
    root = core.run_root / "data" / "check"
    writer = LedgerWriter(root / "input.jsonl", "adjudication")
    writer.cell_terminal(CellRecord(
        cell_id=CELL, lane=Lane.LEAD, package_id="pkg-1", role=Role.RED_TEAM_ANALYST,
        persona="generalist", stack_profile="generic", task="lead_red", claim_id=None,
        status=CellStatus.SUCCEEDED, attempts=1,
    ))
    writer.propose_claim(left)
    writer.transition(left.claim_id, ClaimState.PROPOSED, ClaimState.SUPPORTED, reason="supported")
    writer.transition(left.claim_id, ClaimState.SUPPORTED, ClaimState.CONFIRMED, reason="adjudication",
                      adjudication_id="adjudication-" + "b" * 64)
    with retrieval_caller(job_id="job_inference_security_review", caller_kind="test_setup"):
        rel = resolve_relation(core, claim_id=left.claim_id, predicate=Predicate.SOURCE_TO_SINK_REACHABILITY,
                               kind=RelationKind.SUPPORTS, entity_id=ids["ordered"], producing_cell_id=CELL,
                               retrieval_receipt_sha256=RECEIPT)
    writer.add_relation(rel)
    writer.seal()
    projection = project(merge_shards([writer.path]).events)
    records = [{
        "state": "confirmed", "claim_id": left.claim_id, "adjudication_id": "adjudication-" + "b" * 64,
        "counted_relation_ids": [rel.relation_id],
        "predicates": [{"predicate": rel.predicate.value, "supporting": [rel.relation_id], "contradicting": []}],
    }]

    find_calls.clear()
    compose = chains.compose(ctx, projection, records, seeds=[], out_dir=root,
                             ledger_path=root / "compose.jsonl", stream="compose")
    refute = chains.challenge(ctx, compose, None, kind="refuter", out_dir=root,
                              ledger_path=root / "refute.jsonl", stream="refute")
    verify = chains.challenge(ctx, compose, refute, kind="weakest_link_verifier", out_dir=root,
                              ledger_path=root / "verify.jsonl", stream="verify")
    manifest = chains.verify_publication(core.run_root, projection, verify["attack_chain_manifest"], SCHEMAS, RUN_ID)
    assert len(manifest["finding_paths"]) == 1
    path = manifest["finding_paths"][0]
    assert path["schema"] == "appsec-review/finding-path/1"
    SCHEMAS.validate("finding-path", path)
    assert SCHEMAS.errors("finding-path", {k: v for k, v in path.items() if k != "schema"})
    assert SCHEMAS.errors("finding-path", {**path, "schema": "appsec-review/finding-path/0"})

    # shared_sym appeared in all 3 steps, yet memoization looks it up once.
    assert find_calls.count(ids["shared_sym"]) == 1

    log_path = core.run_root / "data" / "logs" / "pipeline.jsonl"
    events = [json.loads(line) for line in log_path.read_text(encoding="utf-8").splitlines()]
    retrieval_events = [e for e in events if e["event_type"] in {"RETRIEVAL_QUERY", "RETRIEVAL_SUBOP_COMPLETED"}]
    assert retrieval_events
    assert all(e["job_id"] == "job_inference_security_review" for e in retrieval_events)
    assert all(e["details"].get("caller_kind") in {"test_setup", "finding_path_verification"} for e in retrieval_events)


@pytest.mark.parametrize("cell_status", [CellStatus.FAILED, CellStatus.TIMED_OUT, None])
def test_cited_alternate_cpg_ignores_non_succeeded_cells(tmp_path, cell_status):
    core, ids = stored_alternate(tmp_path, "alt_json")
    settings = load_config(ROOT / "appsec-review.toml").job(JOB).typed_settings
    ctx = SimpleNamespace(
        run_root=core.run_root, run_id=RUN_ID, core=core, schemas=SCHEMAS,
        budget=JobBudget(tmp_path / "budget", settings.budgets), settings=settings,
    )
    left, _ = claims()
    left = replace(left, affected_entities=(ids["sink"],))
    root = core.run_root / "data" / "check"
    writer = LedgerWriter(root / "input.jsonl", "adjudication")
    if cell_status is not None:
        writer.cell_terminal(CellRecord(
            cell_id=CELL, lane=Lane.LEAD, package_id="pkg-1", role=Role.RED_TEAM_ANALYST,
            persona="generalist", stack_profile="generic", task="lead_red", claim_id=None,
            status=cell_status, attempts=1, gap_ids=("gap-" + "1" * 64,),
        ))
    writer.propose_claim(left)
    writer.transition(left.claim_id, ClaimState.PROPOSED, ClaimState.SUPPORTED, reason="supported")
    writer.transition(left.claim_id, ClaimState.SUPPORTED, ClaimState.CONFIRMED, reason="adjudication",
                      adjudication_id="adjudication-" + "b" * 64)
    rel = resolve_relation(core, claim_id=left.claim_id, predicate=Predicate.SOURCE_TO_SINK_REACHABILITY,
                           kind=RelationKind.QUALIFIES, entity_id=ids["ordered"], producing_cell_id=CELL,
                           retrieval_receipt_sha256=RECEIPT)
    writer.add_relation(rel)
    writer.seal()
    projection = project(merge_shards([writer.path]).events)
    records = [{
        "state": "confirmed", "claim_id": left.claim_id, "adjudication_id": "adjudication-" + "b" * 64,
        "counted_relation_ids": [], "predicates": [],
    }]
    compose = chains.compose(ctx, projection, records, seeds=[], out_dir=root,
                             ledger_path=root / "compose.jsonl", stream="compose")
    refute = chains.challenge(ctx, compose, None, kind="refuter", out_dir=root,
                              ledger_path=root / "refute.jsonl", stream="refute")
    verify = chains.challenge(ctx, compose, refute, kind="weakest_link_verifier", out_dir=root,
                              ledger_path=root / "verify.jsonl", stream="verify")
    manifest = chains.verify_publication(core.run_root, projection, verify["attack_chain_manifest"], SCHEMAS, RUN_ID)
    assert manifest["finding_paths"] == []


def test_chain_composition_exports_severity_rank_and_max_severity() -> None:
    from appsec_review.review.chain_composition import SEVERITY_RANK, max_severity

    assert SEVERITY_RANK["critical"] > SEVERITY_RANK["high"] > SEVERITY_RANK["medium"] > SEVERITY_RANK["low"]
    assert max_severity("low", "high", "medium") == "high"
    assert max_severity(None, "unknown") is None
