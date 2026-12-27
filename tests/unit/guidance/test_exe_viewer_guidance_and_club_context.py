"""Focused unit regressions for Wave-4 Chunk 11: exe_viewer guidance and Club inline dissection context."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.config.independent_club import parse_independent_club_settings
from appsec_review.guidance import (
    compose_bundle,
    load_runtime_skill,
    pin_bundle,
    render_prompt,
    verify_bundle,
)
from appsec_review.guidance.fragments import load_tool_names, validate_procedure_text
from appsec_review.guidance.workers import worker_bundle
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.jobs.job_independent_review_club.dissection_scope import assemble_dissection_board
from appsec_review.jobs.job_independent_review_club.job import open_club_retrieval_core
from appsec_review.jobs.job_independent_review_club.manager import (
    ClubManager,
    build_inline_binary_dissection_context,
)
from appsec_review.jobs.job_security_tagging.crosswalk import load_crosswalk
from appsec_review.jobs.job_security_tagging.taxonomy import load_vocabulary
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RetrievalCore,
    SourceLocation,
    index_fingerprint,
    write_manifest,
)
from appsec_review.review.independent_club import COHORT_ID
from appsec_review.storage import canonical_json, file_sha256
from tests.config_support import toml_document

ROOT = Path(__file__).resolve().parents[3]
TAXONOMY_DIR = ROOT / "data" / "reference" / "taxonomy"
SNAPSHOT = "8" * 64
PEELF_PRODUCER = "tool-exe-viewer:peelf_dissection/1"


@pytest.fixture(scope="module")
def taxonomy():
    vocab_path = TAXONOMY_DIR / "vocabulary.json"
    cw_path = TAXONOMY_DIR / "crosswalk.json"
    vocabulary = load_vocabulary(vocab_path, file_sha256(vocab_path))
    crosswalk = load_crosswalk(cw_path, file_sha256(cw_path), vocabulary)
    return vocabulary, crosswalk


@pytest.mark.parametrize(
    ("role", "task", "job", "persona", "binary_evidence"),
    [
        ("red_team_analyst", "lead_red_stack", "inference-security-review", "memory_safety_native", True),
        ("blue_team_refuter", "blue_control", "inference-security-review", "memory_safety_native", True),
        ("independent_verifier", "blind_verifier", "inference-security-review", "memory_safety_native", True),
        ("club_inside_out_reviewer", "inside_out_reading", "independent-review-club", "memory_safety_native", True),
        ("club_blue_challenger", "embedded_blue_challenge", "independent-review-club", "memory_safety_native", True),
        ("club_team_lead", "reconcile_readings", "independent-review-club", "generalist", True),
    ],
    ids=[
        "red-binary",
        "blue-binary",
        "verifier-binary",
        "club-inside-out",
        "club-blue",
        "club-lead",
    ],
)
def test_review_and_club_bundles_compose_verify_and_render_with_exe_viewer_guidance(
    tmp_path: Path,
    taxonomy,
    role: str,
    task: str,
    job: str,
    persona: str,
    binary_evidence: bool,
) -> None:
    vocabulary, crosswalk = taxonomy
    task_input = {"cohort": COHORT_ID} if job == "independent-review-club" else {"package_id": "pkg-1"}
    bundle = compose_bundle(
        ROOT,
        role=role,
        persona=persona,
        stack="cpp_native_service",
        task=task,
        task_input=task_input,
        capability={"granted_tools": []},
        vocabulary=vocabulary,
        crosswalk=crosswalk,
        job=job,
        binary_evidence=binary_evidence,
    )
    assert verify_bundle(bundle) == bundle["sha256"]
    prompt = render_prompt(bundle)
    assert "peelf_dissection" in prompt
    assert "@binary/<binary sha256>/<function address>.c" in prompt
    if job == "independent-review-club":
        assert "module_binary_dissection" in prompt
    pinned = pin_bundle(tmp_path / f"run-{role}", bundle)
    assert pinned["bundle_sha256"] == bundle["sha256"]


def test_runtime_skills_and_remediation_writer_validate_all_contracts(tmp_path: Path) -> None:
    tools = load_tool_names(ROOT)

    bin_skill = load_runtime_skill(ROOT, "binary-evidence", job_id="job_inference_security_review")
    club_bin_skill = load_runtime_skill(ROOT, "binary-evidence", job_id="job_independent_review_club")
    assert bin_skill == club_bin_skill
    validate_procedure_text("binary-evidence", bin_skill.body, tools)
    for phrase in (
        "@binary/<binary sha256>/<function address>.c",
        "First-party compiled function dissection (`peelf_dissection`)",
        "tool-exe-viewer:peelf_dissection/1",
        "stack_frame_bytes",
        "local_buffers",
        "has_stack_canary",
        "has_ibt_endbr",
        "dominating_guards",
        "decompiled_pseudo_c",
    ):
        assert phrase in bin_skill.body

    pb_skill = load_runtime_skill(
        ROOT,
        "post-build-security-assessment",
        job_id="job_post_build_security_assessment",
    )
    validate_procedure_text("post-build-security-assessment", pb_skill.body, tools)
    assert len(pb_skill.text) < 4200
    for phrase in (
        "peelf_binary_dissection",
        "entry_to_sink_traces",
        "rtti_classes",
        "clr_metadata",
        "wire_id_note",
        "A*",
        "CU*",
        "B*",
        "S*",
    ):
        assert phrase in pb_skill.body

    poc_skill = load_runtime_skill(ROOT, "poc-writer", job_id="job_poc_generation")
    assert len(poc_skill.text) < 12500
    for phrase in (
        "compiled_functions",
        "local_buffers",
        "stack_frame_bytes",
        "target_module",
        "poc_<case>",
        "poc_<control>",
    ):
        assert phrase in poc_skill.body

    for worker_id, expected_phrase in (
        ("post_build", "peelf_binary_dissection"),
        ("poc_writer", "compiled_functions"),
        ("remediation_writer", "compiled_binary_facts"),
    ):
        bundle = worker_bundle(ROOT, worker_id)
        assert verify_bundle(bundle) == bundle["sha256"]
        rendered = render_prompt(bundle)
        assert expected_phrase in rendered
        if worker_id == "remediation_writer":
            assert "ptr + len < ptr" in rendered
            assert "dominating_guards" in rendered
        pin_bundle(tmp_path / f"worker-{worker_id}", bundle)


def _loc(path: str, content: str, start_line: int, end_line: int) -> SourceLocation:
    raw = content.encode("utf-8")
    return SourceLocation(
        target_snapshot=SNAPSHOT,
        path=path,
        file_sha256=hashlib.sha256(raw).hexdigest(),
        start_byte=0,
        end_byte=max(1, len(raw) - 1),
        start_line=start_line,
        end_line=end_line,
        start_column=1,
        end_column=1,
        producer_location={"path": path, "line": start_line},
        mapping_method="dwarf_line_table",
        confidence=1.0,
    )


def _write_shard(
    run_root: Path,
    name: str,
    shard_id: str,
    producer: dict[str, Any],
    entities: list[EntityRecord],
) -> IndexIdentity:
    fp = index_fingerprint(
        name=name,
        target_snapshot=SNAPSHOT,
        producer_artifacts=[{"shard": shard_id}],
        tool_identity=producer,
        parser_identity="test/1",
        normalizer_identity="test/1",
        mapping_identity="test/1",
    )
    db_path = run_root / "data" / "indices" / name / shard_id / f"{fp}.sqlite"
    builder = IndexBuilder(db_path, name=name, fingerprint=fp, target_snapshot=SNAPSHOT, shard_id=shard_id)
    for ent in entities:
        builder.add_entity(ent)
    builder.add_coverage(f"{name}:{shard_id}", "complete", None)
    sha = builder.build()
    return IndexIdentity(
        name,
        "appsec-review/retrieval-index/2",
        sha,
        fp,
        db_path.relative_to(run_root).as_posix(),
        producer,
        (),
        shard_id,
    )


def test_build_inline_binary_dissection_context_relabels_and_stays_sast_blind(tmp_path: Path) -> None:
    cpp_path = "app/packet.cpp"
    cpp_src = "void parse_packet(const char *p, unsigned n) { char buf[640]; }\n"
    target_root = tmp_path / "target"
    (target_root / "app").mkdir(parents=True, exist_ok=True)
    (target_root / cpp_path).write_text(cpp_src, encoding="utf-8")

    fn_loc = _loc(cpp_path, cpp_src, 1, 1)
    src_ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": cpp_path}),
        cpp_path,
        cpp_path,
        cpp_src,
        {"path": cpp_path, "sha256": hashlib.sha256(cpp_src.encode("utf-8")).hexdigest()},
        fn_loc,
    )
    peelf_id = LogicalIdentity.derive(EntityKind.BINARY_FUNCTION, SNAPSHOT, {"peelf": "parse_packet"})
    peelf_ent = EntityRecord(
        peelf_id,
        "parse_packet",
        "relay::parse_packet",
        "parse_packet frame=672B canary=False",
        {
            "producer": PEELF_PRODUCER,
            "function": "parse_packet",
            "demangled_name": "relay::parse_packet",
            "stack_frame_bytes": 672,
            "has_stack_canary": False,
            "has_ibt_endbr": True,
            "local_buffers": [
                {"name": f"buf_{i}", "type": "char[640]", "size_bytes": 640, "frame_offset": -648 - i}
                for i in range(8)
            ],
            "dominating_guards": [f"cmp rdx, 0x{280 + i:x}; jae fail" for i in range(8)],
            "decompiled_pseudo_c": "void parse_packet(const char *p, size_t n) { " + ("x = 1; " * 200) + "}",
            "source_file": cpp_path,
            "source_line": 1,
        },
        fn_loc,
    )
    # Poison SAST tool_observation and non-peelf binary_function at the exact same location: both must be ignored!
    sast_obs_id = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"sast": "poison"})
    sast_obs_ent = EntityRecord(
        sast_obs_id,
        "parse_packet",
        "sast_poison",
        "SAST finding",
        {"producer": PEELF_PRODUCER, "scanner": "semgrep", "stack_frame_bytes": 999},
        fn_loc,
    )
    ghidra_id = LogicalIdentity.derive(EntityKind.BINARY_FUNCTION, SNAPSHOT, {"ghidra": "parse_packet"})
    ghidra_ent = EntityRecord(
        ghidra_id,
        "parse_packet",
        "parse_packet",
        "ghidra",
        {"producer": "ghidra-decompile/1", "stack_frame_bytes": 128},
        fn_loc,
    )

    # 1. Guard checks: None core, missing build_security shard, non-native paths, and noise-only shard.
    assert build_inline_binary_dissection_context(None, [cpp_path]) == ([], ())

    run_empty = tmp_path / "runs" / "2026-12-15-0101"
    src_shard_e = _write_shard(run_empty, "source", "src", {"job": "job_source_indexing"}, [src_ent])
    noise_shard = _write_shard(
        run_empty,
        "build_security",
        "bs-noise",
        {"job": "job_post_build_security_assessment"},
        [sast_obs_ent, ghidra_ent],
    )
    m_no_bs = run_empty / "data" / "indices" / "manifests" / "no_bs.json"
    write_manifest(m_no_bs, run_id="2026-12-15-0101", target_snapshot=SNAPSHOT, target_root=target_root, indexes=(src_shard_e,))
    core_no_bs = RetrievalCore(tmp_path / "runs", "2026-12-15-0101", manifest_path=m_no_bs)
    assert build_inline_binary_dissection_context(core_no_bs, [cpp_path]) == ([], ())

    m_noise = run_empty / "data" / "indices" / "manifests" / "noise.json"
    write_manifest(
        m_noise,
        run_id="2026-12-15-0101",
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=(src_shard_e, noise_shard),
    )
    core_noise = RetrievalCore(tmp_path / "runs", "2026-12-15-0101", manifest_path=m_noise)
    assert build_inline_binary_dissection_context(core_noise, [cpp_path]) == ([], ())

    # 2. Populated build_security shard with peelf_dissection/1 + SAST poison: returns A*-relabeled record only.
    run_pop = tmp_path / "runs" / "2026-12-15-0102"
    src_shard_p = _write_shard(run_pop, "source", "src", {"job": "job_source_indexing"}, [src_ent])
    peelf_shard = _write_shard(
        run_pop,
        "build_security",
        "bs-peelf",
        {"job": "job_post_build_security_assessment"},
        [sast_obs_ent, ghidra_ent, peelf_ent],
    )
    m_pop = run_pop / "data" / "indices" / "manifests" / "pop.json"
    write_manifest(
        m_pop,
        run_id="2026-12-15-0102",
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=(src_shard_p, peelf_shard),
    )
    core_pop = RetrievalCore(tmp_path / "runs", "2026-12-15-0102", manifest_path=m_pop)

    assert build_inline_binary_dissection_context(core_pop, ["app/service.py", "app/ui.ts"]) == ([], ())

    records, entity_ids = build_inline_binary_dissection_context(
        core_pop,
        [cpp_path],
        label_by_entity={peelf_id.value: "A7"},
    )
    assert entity_ids == (peelf_id.value,)
    assert sast_obs_id.value not in entity_ids
    assert len(records) == 1
    rec = records[0]
    assert rec["label"] == "A7"
    assert rec["function"] == "relay::parse_packet"
    assert rec["source_file"] == cpp_path
    assert rec["source_line"] == 1
    assert rec["stack_frame_bytes"] == 672
    assert rec["has_stack_canary"] is False
    assert rec["has_ibt_endbr"] is True
    assert len(rec["local_buffers"]) == 6
    assert rec["local_buffers"][0] == {"name": "buf_0", "type": "char[640]", "size_bytes": 640, "frame_offset": -648}
    assert len(rec["dominating_guards"]) == 6
    assert isinstance(rec["decompiled_pseudo_c"], str) and len(rec["decompiled_pseudo_c"]) <= 800
    serialized = json.dumps(records, sort_keys=True, separators=(",", ":"))
    assert len(serialized) <= 6_000
    assert "asr:" not in serialized


def test_club_manager_injects_module_binary_dissection_and_grants_citable_a_label(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)
    run_id = "2026-12-15-0103"
    run_root = tmp_path / "runs" / run_id
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)

    cfg_dir = run_root / "data" / "configuration"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    resolved_bytes = canonical_json(
        {"jobs": {"job_inference_security_review": {"settings": {"source_dispositions": {}}}}}
    )
    (cfg_dir / "resolved.json").write_bytes(resolved_bytes)
    rsha = hashlib.sha256(resolved_bytes).hexdigest()
    (cfg_dir / "manifest.json").write_bytes(
        canonical_json(
            {
                "schema": "appsec-review/run-configuration/2",
                "resolved": {"path": "resolved.json", "sha256": rsha},
                "resolved_sha256": rsha,
            }
        )
    )

    cpp_path = "app/packet.cpp"
    cpp_src = "void parse_packet(const char *p, unsigned n) { char buf[640]; }\n"
    target_root = tmp_path / "target_club"
    (target_root / "app").mkdir(parents=True, exist_ok=True)
    (target_root / cpp_path).write_text(cpp_src, encoding="utf-8")
    (target_root / "app" / "CMakeLists.txt").write_text("project(app)\n", encoding="utf-8")

    fn_loc = _loc(cpp_path, cpp_src, 1, 1)
    src_ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": cpp_path}),
        cpp_path,
        cpp_path,
        cpp_src,
        {"path": cpp_path, "sha256": hashlib.sha256(cpp_src.encode("utf-8")).hexdigest()},
        fn_loc,
    )
    sym_id = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"sym": "parse_packet"})
    sym_ent = EntityRecord(
        sym_id,
        "parse_packet",
        "parse_packet",
        "void parse_packet(const char *p, unsigned n)",
        {"kind": "function"},
        fn_loc,
    )
    comp_ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component_id": "app"}),
        "app",
        "app",
        "component app",
        {"component_id": "app", "name": "app", "root": "app", "manifest": "app/CMakeLists.txt", "ecosystem": "cpp"},
        fn_loc,
    )
    peelf_id = LogicalIdentity.derive(EntityKind.BINARY_FUNCTION, SNAPSHOT, {"peelf": "parse_packet"})
    peelf_ent = EntityRecord(
        peelf_id,
        "parse_packet",
        "parse_packet",
        "parse_packet frame=672B canary=False buffers=buf:char[640]",
        {
            "producer": PEELF_PRODUCER,
            "function": "parse_packet",
            "stack_frame_bytes": 672,
            "has_stack_canary": False,
            "has_ibt_endbr": True,
            "local_buffers": [{"name": "buf", "type": "char[640]", "size_bytes": 640}],
            "dominating_guards": ["cmp esi, 0x400; jae ret"],
            "decompiled_pseudo_c": "void parse_packet(const char *p, unsigned n) { char buf[640]; }",
            "source_file": cpp_path,
            "source_line": 1,
        },
        fn_loc,
    )

    shards = (
        _write_shard(run_root, "source", "src", {"job": "job_source_indexing"}, [src_ent]),
        _write_shard(run_root, "graph", "gr", {"job": "job_code_graph_index"}, [sym_ent]),
        _write_shard(run_root, "components", "comp", {"job": "job_component_inventory"}, [comp_ent]),
        _write_shard(run_root, "build_security", "bs", {"job": "job_post_build_security_assessment"}, [peelf_ent]),
    )
    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_id,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=shards,
    )
    msha = file_sha256(manifest_path)
    scope = assemble_dissection_board(run_root=run_root, manifest_path=manifest_path, manifest_sha256=msha)
    core = open_club_retrieval_core(
        run_root,
        manifest_path=manifest_path,
        manifest_sha256=msha,
        selection=scope.index_selection,
        read_view_sha256=scope.read_view_sha256,
    )
    area_id = scope.board_items[0].area_id

    captured_inputs: dict[str, dict[str, Any]] = {}

    def _fake_infer(request: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        ti = dict(request.task_input)
        inner = dict(ti.get("input") or {})
        captured_inputs[f"{request.role}:{ti.get('task')}"] = ti
        area_ents = inner.get("area_entities") or []
        sym_lbl = next(
            (e["label"] for e in area_ents if e.get("kind") == "symbol"),
            area_ents[0]["label"] if area_ents else "A1",
        )
        bin_lbl = next(
            (e["label"] for e in area_ents if e.get("kind") == "binary_function"),
            sym_lbl,
        )
        if request.role == "club_outside_in_reviewer":
            proposal = {
                "action": "final",
                "result": {
                    "schema": "appsec-review/club-reviewer-observation/1",
                    "direction": "outside_in",
                    "prediction": "Packet length must fit destination buffer.",
                    "observation_summary": f"Contract on {sym_lbl} bounds copy.",
                    "citations": [sym_lbl],
                    "strongest_counterevidence": "None.",
                    "counterevidence_citations": [],
                    "uncertainty_and_limits": "Caller framing outside slice.",
                    "missing_fact": None,
                    "missing_supplier": None,
                },
            }
        elif request.role == "club_inside_out_reviewer":
            proposal = {
                "action": "final",
                "result": {
                    "schema": "appsec-review/club-reviewer-observation/1",
                    "direction": "inside_out",
                    "prediction": "Guard checks 1024 against 640-byte stack buffer.",
                    "observation_summary": f"Function {sym_lbl} dissected as {bin_lbl} has char[640].",
                    "citations": [sym_lbl, bin_lbl],
                    "strongest_counterevidence": "None.",
                    "counterevidence_citations": [],
                    "uncertainty_and_limits": "None.",
                    "missing_fact": None,
                    "missing_supplier": None,
                },
            }
        elif request.role == "club_team_lead":
            if ti.get("task") == "select_and_frame_area":
                proposal = {
                    "action": "final",
                    "result": {
                        "schema": "appsec-review/club-lead-selection/1",
                        "area_id": area_id,
                        "selection_reason": "Native parser slice.",
                        "outside_in_question": "What packet size contract applies?",
                        "inside_out_question": "Does parse_packet check buf capacity?",
                        "shared_boundaries_noted": [],
                    },
                }
            else:
                proposal = {
                    "action": "final",
                    "result": {
                        "schema": "appsec-review/club-lead-reconciliation/1",
                        "outcome": "propositions_emitted",
                        "reconciliation_summary": f"Guard permits 1024B into 640B buffer ({sym_lbl}, {bin_lbl}).",
                        "propositions": [
                            {
                                "neutral_predicate": "parse_packet permits n up to 1024 into 640-byte stack buffer.",
                                "security_predicate": "memory_corruption",
                                "cwe_id": "CWE-787",
                                "affected_entities": [sym_lbl],
                                "citations": [sym_lbl, bin_lbl],
                                "lead_position": "disagrees_proceed",
                            }
                        ],
                        "cross_team_questions": [],
                        "followup_requests": [],
                    },
                }
        else:
            proposal = {
                "action": "final",
                "result": {
                    "schema": "appsec-review/club-blue-challenge/1",
                    "challenges": [
                        {
                            "proposition_index": 0,
                            "disposition": "unresolved",
                            "scope_critique": f"Dissection {bin_lbl} confirms 640B buffer and canary=False.",
                            "alternative_explanation": "Upstream caller may cap length.",
                            "citations": [bin_lbl],
                        }
                    ],
                },
            }
        raw = json.dumps({"schema": request.schema, **proposal})
        return ModelResult(proposal=json.loads(raw), input_tokens=50, output_tokens=25, cache_tokens=0, raw_response=raw)

    raw_cfg = toml_document(ROOT / "appsec-review.toml")
    settings = replace(
        parse_independent_club_settings(raw_cfg["jobs"]["job_independent_review_club"]["settings"]),
        teams=1,
        max_concurrent_inflight_calls=2,
    )
    mgr = ClubManager(
        run_id=run_id,
        attempt_id="attempt_0001",
        repository_root=ROOT,
        run_root=run_root,
        attempt_root=attempt_root,
        settings=settings,
        scope=scope,
        core=core,
        infer=_fake_infer,
    )
    result = mgr.run()

    assert "module_binary_dissection" not in captured_inputs["club_team_lead:select_and_frame_area"]["input"]
    assert "module_binary_dissection" not in captured_inputs["club_outside_in_reviewer:outside_in_reading"]["input"]
    for key in (
        "club_inside_out_reviewer:inside_out_reading",
        "club_blue_challenger:embedded_blue_challenge",
        "club_team_lead:reconcile_readings",
    ):
        inner = captured_inputs[key]["input"]
        dis = inner.get("module_binary_dissection")
        assert isinstance(dis, list) and len(dis) == 1
        bin_label = dis[0]["label"]
        assert bin_label.startswith("A")
        area_labels = {
            e["label"] for e in inner["area_entities"] if e.get("kind") == "binary_function"
        }
        assert bin_label in area_labels
        assert peelf_id.value in captured_inputs[key]["capability"]["entities"]

    assert len(result.verifier_propositions) == 1
    assert peelf_id.value in result.verifier_propositions[0].admitted_evidence_ids
    assert peelf_id.value in result.reconciliations[0]['propositions'][0]['citations']
    assert len(result.blue_challenges) == 1
    assert peelf_id.value in result.blue_challenges[0].citations
