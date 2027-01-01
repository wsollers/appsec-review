"""Focused unit regressions for Club inline excerpt bounds, entity-anchored tail windows,
in-origin truncated follow-up recovery, and prose-invariant bounce settlement."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import threading
from typing import Any

import pytest

from appsec_review.config.independent_club import (
    IndependentClubSettings,
    parse_independent_club_settings,
)
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.jobs.job_independent_review_club.dissection_scope import (
    DissectionBoardScope,
    assemble_dissection_board,
)
from appsec_review.jobs.job_independent_review_club.job import open_club_retrieval_core
from appsec_review.jobs.job_independent_review_club.manager import (
    ClubManager,
    build_inline_module_excerpts,
)
from appsec_review.jobs.job_independent_review_club.publication import (
    audit_published_sast_blindness,
    serialize_club_run_result,
)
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
from appsec_review.review.independent_club import FollowupResolution
from appsec_review.storage import canonical_json, file_sha256
from tests.config_support import toml_document

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "7" * 64


def _club_settings(
    *,
    teams: int = 1,
    max_reanalysis_bounces: int = 0,
    max_followups: int = 1,
    max_areas: int = 8,
) -> IndependentClubSettings:
    raw = toml_document(REPO_ROOT / "appsec-review.toml")[
        "jobs"
    ]["job_independent_review_club"]["settings"]
    parsed = parse_independent_club_settings(raw)
    return replace(
        parsed,
        teams=teams,
        max_concurrent_inflight_calls=max(2, teams * 2),
        max_areas_per_run=max_areas,
        max_autonomous_followups_per_team=max_followups,
        max_followup_depth=1,
        max_reanalysis_bounces=max_reanalysis_bounces,
    )


def _write_run_config(run_root: Path) -> None:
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


def _loc(path: str, content: str, start_line: int = 1, end_line: int | None = None) -> SourceLocation:
    raw = content.encode("utf-8")
    total_lines = max(1, len(content.splitlines()))
    return SourceLocation(
        target_snapshot=SNAPSHOT,
        path=path,
        file_sha256=hashlib.sha256(raw).hexdigest(),
        start_byte=0,
        end_byte=max(1, len(raw)),
        start_line=start_line,
        end_line=end_line if end_line is not None else total_lines,
        start_column=1,
        end_column=1,
        producer_location={"path": path, "line": start_line},
        mapping_method="source-line-exact",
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


def test_455_line_cpp_header_fits_without_truncation_in_reviewer_and_reconcile_excerpts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)
    run_id = "2026-12-16-8801"
    run_root = tmp_path / "runs" / run_id
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    _write_run_config(run_root)

    target_root = tmp_path / "target_header_455"
    cmake_path = "codec/CMakeLists.txt"
    cmake_src = "cmake_minimum_required(VERSION 3.24)\nproject(frame_codec LANGUAGES CXX)\n" + ("# build opt\n" * 28)
    docker_path = "codec/Dockerfile"
    docker_src = "FROM debian:bookworm-slim\nWORKDIR /srv/codec\n" + ("# layer meta\n" * 34)

    hdr_lines = ["#pragma once", "#include <cstdint>", "#include <cstring>", "namespace codec {"]
    for ln in range(5, 420):
        hdr_lines.append(f"int f{ln:03d}(int v) {{ return v ^ {ln}; }}")
    hdr_lines.extend([
        "inline bool verify_detached_tag(const uint8_t* expected, const uint8_t* actual, size_t tag_len) {",
        "    return tag_len == 32 && expected[0] == actual[0];",
        "}",
        "inline void copy_untrusted_frame(uint8_t* fixed_slot, const uint8_t* wire_buf, size_t wire_len) {",
        "    std::memcpy(fixed_slot, wire_buf, wire_len);",
        "}",
    ])
    while len(hdr_lines) < 454:
        hdr_lines.append(f"// trailing header commentary line {len(hdr_lines) + 1}")
    hdr_lines.append("} // namespace codec")
    assert len(hdr_lines) == 455
    hdr_path = "codec/include/frame_verifier.hpp"
    hdr_src = "\n".join(hdr_lines) + "\n"
    assert 15_000 <= len(hdr_src) <= 20_000

    for rel_p, text in ((cmake_path, cmake_src), (docker_path, docker_src), (hdr_path, hdr_src)):
        fp = target_root / rel_p
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(text, encoding="utf-8")

    # Simulate partial catalog location span (end_line=120 > 20) so read_excerpt(context_lines=0)
    # returns only lines 1..120 with excerpt_truncated=False unless read_source_lines is invoked.
    hdr_file_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": hdr_path})
    cmake_file_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": cmake_path})
    docker_file_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": docker_path})
    sym_id = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": hdr_path, "sym": "copy_untrusted_frame"})
    sink_id = LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"path": hdr_path, "sink": "memcpy_424"})

    src_ents = [
        EntityRecord(
            hdr_file_id,
            hdr_path,
            hdr_path,
            "\n".join(hdr_lines[:120]),
            {"path": hdr_path, "language": "C++"},
            _loc(hdr_path, hdr_src, start_line=1, end_line=120),
        ),
        EntityRecord(cmake_file_id, cmake_path, cmake_path, cmake_src, {"path": cmake_path}, _loc(cmake_path, cmake_src)),
        EntityRecord(docker_file_id, docker_path, docker_path, docker_src, {"path": docker_path}, _loc(docker_path, docker_src)),
    ]
    graph_ents = [
        EntityRecord(
            sym_id,
            "copy_untrusted_frame",
            "codec::copy_untrusted_frame",
            hdr_lines[422],
            {"kind": "function", "scope": {"scope_id": "cpp:codec"}},
            _loc(hdr_path, hdr_src, start_line=423, end_line=425),
        ),
        EntityRecord(
            sink_id,
            "memcpy",
            "std::memcpy",
            hdr_lines[423],
            {"scope": {"scope_id": "cpp:codec"}, "result": {"sink_class": "memory_copy"}},
            _loc(hdr_path, hdr_src, start_line=424, end_line=424),
        ),
    ]
    comp_ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component_id": "codec"}),
        "codec",
        "codec",
        "component codec",
        {"component_id": "codec", "name": "codec", "root": "codec", "manifest": cmake_path, "ecosystem": "cpp"},
        _loc(hdr_path, hdr_src, 1, 1),
    )

    shards = (
        _write_shard(run_root, "source", "src", {"job": "job_target_catalog"}, src_ents),
        _write_shard(run_root, "graph", "gr", {"job": "job_code_graph_index"}, graph_ents),
        _write_shard(run_root, "components", "comp", {"job": "job_target_catalog"}, [comp_ent]),
    )
    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(manifest_path, run_id=run_id, target_snapshot=SNAPSHOT, target_root=target_root, indexes=shards)
    msha = file_sha256(manifest_path)
    scope = assemble_dissection_board(run_root=run_root, manifest_path=manifest_path, manifest_sha256=msha)
    core = open_club_retrieval_core(
        run_root,
        manifest_path=manifest_path,
        manifest_sha256=msha,
        selection=scope.index_selection,
        read_view_sha256=scope.read_view_sha256,
    )

    raw_ex_row = core.read_excerpt(identity=hdr_file_id.value, context_lines=0)["results"][0]
    assert raw_ex_row["excerpt_truncated"] is False
    assert len(raw_ex_row["excerpt"].splitlines()) == 120

    seen_excerpts_by_turn: dict[str, dict[str, dict[str, Any]]] = {}
    area_id = scope.board_items[0].area_id

    def _infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        task_name = str(req.task_input.get("task"))
        inner = dict(req.task_input.get("input") or {})
        ex_list = inner.get("module_source_excerpts") or []
        if ex_list:
            seen_excerpts_by_turn[f"{req.role}:{task_name}"] = {str(item["path"]): dict(item) for item in ex_list}
        area_ents = inner.get("area_entities") or []
        sym_lbl = next((e["label"] for e in area_ents if e.get("kind") == "symbol"), "A1")
        sink_lbl = next((e["label"] for e in area_ents if e.get("kind") == "sink_site"), sym_lbl)

        if req.role == "club_team_lead" and task_name == "select_and_frame_area":
            payload: dict[str, Any] = {
                "schema": "appsec-review/club-lead-selection/1",
                "area_id": area_id,
                "selection_reason": "Inspect frame verifier header.",
                "outside_in_question": "Does frame header bound wire_len?",
                "inside_out_question": "Does copy_untrusted_frame check capacity?",
                "shared_boundaries_noted": [],
            }
        elif req.role in {"club_outside_in_reviewer", "club_inside_out_reviewer"}:
            direction = "outside_in" if req.role == "club_outside_in_reviewer" else "inside_out"
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": direction,
                "prediction": "Header bounds wire_len before copy.",
                "observation_summary": f"Read full 455-line header for {sym_lbl} and {sink_lbl}.",
                "citations": [sym_lbl, sink_lbl],
                "strongest_counterevidence": "Unbounded std::memcpy at line 424.",
                "counterevidence_citations": [sink_lbl],
                "uncertainty_and_limits": "None.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        elif req.role == "club_team_lead" and task_name == "reconcile_readings":
            payload = {
                "schema": "appsec-review/club-lead-reconciliation/1",
                "outcome": "propositions_emitted",
                "reconciliation_summary": "Full header confirmed unchecked memcpy at line 424.",
                "propositions": [
                    {
                        "neutral_predicate": "copy_untrusted_frame copies wire_len bytes into fixed_slot via std::memcpy without capacity check.",
                        "security_predicate": "memory_corruption",
                        "cwe_id": "CWE-120",
                        "affected_entities": [sym_lbl, sink_lbl],
                        "citations": [sym_lbl, sink_lbl],
                        "lead_position": "disagrees_proceed",
                    }
                ],
                "cross_team_questions": [],
                "followup_requests": [],
            }
        else:
            payload = {"schema": "appsec-review/club-blue-challenge/1", "challenges": []}

        raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
        return ModelResult(proposal=json.loads(raw), input_tokens=40, output_tokens=20, raw_response=raw)

    mgr = ClubManager(
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=REPO_ROOT,
        run_id=run_id,
        attempt_id="attempt_0001",
        settings=_club_settings(teams=1, max_reanalysis_bounces=0, max_areas=1),
        scope=scope,
        core=core,
        infer=_infer,
        retry_backoff_seconds=(),
    )
    result = mgr.run()
    assert len(result.verifier_propositions) == 1

    for turn_key in (
        "club_outside_in_reviewer:outside_in_reading",
        "club_inside_out_reviewer:inside_out_reading",
        "club_team_lead:reconcile_readings",
    ):
        assert turn_key in seen_excerpts_by_turn
        hdr_ex = seen_excerpts_by_turn[turn_key][hdr_path]
        assert hdr_ex["truncated"] is False
        assert len(hdr_ex["excerpt"].splitlines()) == 455
        assert "std::memcpy(fixed_slot, wire_buf, wire_len);" in hdr_ex["excerpt"]
        assert "} // namespace codec" in hdr_ex["excerpt"]


def test_large_1100_line_cpp_file_includes_entity_anchored_tail_window_within_budget(
    tmp_path: Path,
) -> None:
    run_id = "2026-12-16-8802"
    run_root = tmp_path / "runs" / run_id
    target_root = tmp_path / "target_large_1100"

    cpp_path = "decoder/src/packet_decoder.cpp"
    lines: list[str] = []
    for ln in range(1, 1101):
        if ln == 949:
            lines.append("void decode_tail_segment(char* dst_buf, const char* wire_src, size_t n_bytes) {")
        elif ln == 950:
            lines.append("    std::memcpy(dst_buf, wire_src, n_bytes); // critical tail sink at line 950")
        elif ln == 951:
            lines.append("}")
        else:
            lines.append(f"int stage_step_{ln:04d}(int acc) {{ return acc + {ln}; }} // padding_col_0123456789")
    cpp_src = "\n".join(lines) + "\n"
    assert len(lines) == 1_100
    assert len(cpp_src) >= 40_000

    full_p = target_root / cpp_path
    full_p.parent.mkdir(parents=True, exist_ok=True)
    full_p.write_text(cpp_src, encoding="utf-8")

    src_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": cpp_path})
    sym_id = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": cpp_path, "sym": "decode_tail_segment"})
    sink_id = LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"path": cpp_path, "sink": "memcpy_950"})

    src_ent = EntityRecord(src_id, cpp_path, cpp_path, cpp_src[:4000], {"path": cpp_path}, _loc(cpp_path, cpp_src, 1, 100))
    sym_ent = EntityRecord(
        sym_id,
        "decode_tail_segment",
        "decode_tail_segment",
        lines[948],
        {"kind": "function"},
        _loc(cpp_path, cpp_src, start_line=949, end_line=951),
    )
    sink_ent = EntityRecord(
        sink_id,
        "memcpy",
        "std::memcpy",
        lines[949],
        {"result": {"sink_class": "memory_copy"}},
        _loc(cpp_path, cpp_src, start_line=950, end_line=950),
    )
    shards = (
        _write_shard(run_root, "source", "src", {"job": "job_target_catalog"}, [src_ent]),
        _write_shard(run_root, "graph", "gr", {"job": "job_code_graph_index"}, [sym_ent, sink_ent]),
    )
    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(manifest_path, run_id=run_id, target_snapshot=SNAPSHOT, target_root=target_root, indexes=shards)
    core = RetrievalCore(tmp_path / "runs", run_id, manifest_path=manifest_path)

    labelled = [
        {"label": "A1", "entity_id": src_id.value, "kind": "source_file", "path": cpp_path, "lines": "1-100"},
        {"label": "A2", "entity_id": sym_id.value, "kind": "symbol", "path": cpp_path, "lines": "949-951"},
        {"label": "A3", "entity_id": sink_id.value, "kind": "sink_site", "path": cpp_path, "lines": "950-950"},
    ]
    excerpts = build_inline_module_excerpts(core, labelled, max_file_chars=24_000, max_total_chars=48_000)
    assert len(excerpts) == 1
    ex = excerpts[0]
    assert ex["path"] == cpp_path
    assert ex["truncated"] is True
    assert len(ex["excerpt"]) <= 24_000
    assert lines[0] in ex["excerpt"]
    assert "omitted; entity window lines 931-969]" in ex["excerpt"]
    assert lines[931] in ex["excerpt"]
    assert "std::memcpy(dst_buf, wire_src, n_bytes); // critical tail sink at line 950" in ex["excerpt"]
    assert lines[967] in ex["excerpt"]

    # When no entities fall past the prefix, preserve raw_ex[:budget] behavior.
    prefix_only_labelled = [
        {"label": "A1", "entity_id": src_id.value, "kind": "source_file", "path": cpp_path},
        {"label": "A2", "entity_id": sym_id.value, "kind": "symbol", "path": cpp_path, "start_line": 5, "end_line": 10},
    ]
    prefix_excerpts = build_inline_module_excerpts(
        core, prefix_only_labelled, max_file_chars=24_000, max_total_chars=48_000
    )
    assert prefix_excerpts[0]["truncated"] is True
    assert prefix_excerpts[0]["excerpt"] == "\n".join(lines)[:24_000]
    assert "entity window lines" not in prefix_excerpts[0]["excerpt"]


def test_in_origin_followup_on_split_file_dispatches_depth1_with_missing_tail_lines(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)
    run_id = "2026-12-16-8803"
    run_root = tmp_path / "runs" / run_id
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    _write_run_config(run_root)

    target_root = tmp_path / "target_trunc_fup"
    src_path = "archive/src/tar_unpacker.cpp"
    file_lines: list[str] = ["int unpack_entry_header(const char* hdr, int len) { return len > 0 ? 0 : -1; }"]
    for ln in range(2, 760):
        file_lines.append(f"int header_helper_{ln:04d}(int x) {{ return (x * 3) + {ln}; }} // pad_archive_line")
    file_lines.extend([
        "static void write_untrusted_tar_target(const char* root_dir, const char* raw_entry_name, const char* data) {",
        "    // Unindexed static tail helper in another slice: joins raw_entry_name without '../' check",
        "    char full_dest[512];",
        '    snprintf(full_dest, sizeof(full_dest), "%s/%s", root_dir, raw_entry_name);',
        "}",
    ])
    src_text = "\n".join(file_lines) + "\n"
    assert len(src_text) > 30_000

    (target_root / src_path).parent.mkdir(parents=True, exist_ok=True)
    (target_root / src_path).write_text(src_text, encoding="utf-8")
    (target_root / "archive" / "CMakeLists.txt").write_text("project(archive_mod)\n", encoding="utf-8")

    src_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": src_path})
    top_sym_id = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": src_path, "sym": "unpack_entry_header"})
    sast_id = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"path": src_path, "alert": "tar-slip"})

    shards = (
        _write_shard(
            run_root,
            "source",
            "src",
            {"job": "job_target_catalog"},
            [EntityRecord(src_id, src_path, src_path, src_text[:2000], {"path": src_path}, _loc(src_path, src_text))],
        ),
        _write_shard(
            run_root,
            "graph",
            "gr",
            {"job": "job_code_graph_index"},
            [
                EntityRecord(
                    top_sym_id,
                    "unpack_entry_header",
                    "unpack_entry_header",
                    file_lines[0],
                    {"kind": "function", "scope": {"scope_id": "cpp:archive"}},
                    _loc(src_path, src_text, 1, 1),
                )
            ],
        ),
        _write_shard(
            run_root,
            "components",
            "comp",
            {"job": "job_target_catalog"},
            [
                EntityRecord(
                    LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component_id": "archive"}),
                    "archive",
                    "archive",
                    "component archive",
                    {
                        "component_id": "archive",
                        "name": "archive",
                        "root": "archive",
                        "manifest": "archive/CMakeLists.txt",
                        "ecosystem": "cpp",
                    },
                    _loc(src_path, src_text, 1, 1),
                )
            ],
        ),
        _write_shard(
            run_root,
            "observations",
            "obs",
            {"job": "job_semgrep"},
            [
                EntityRecord(
                    sast_id,
                    "SAST-TAR",
                    "write_untrusted_tar_target",
                    "withheld scanner finding",
                    {"rule_id": "cpp.tar-slip"},
                    _loc(src_path, src_text, 760, 764),
                )
            ],
        ),
    )
    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(manifest_path, run_id=run_id, target_snapshot=SNAPSHOT, target_root=target_root, indexes=shards)
    msha = file_sha256(manifest_path)
    scope: DissectionBoardScope = assemble_dissection_board(
        run_root=run_root, manifest_path=manifest_path, manifest_sha256=msha
    )
    core = open_club_retrieval_core(
        run_root,
        manifest_path=manifest_path,
        manifest_sha256=msha,
        selection=scope.index_selection,
        read_view_sha256=scope.read_view_sha256,
    )
    area_id = scope.board_items[0].area_id
    r1_followup_rows: list[dict[str, Any]] = []

    def _infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        task_name = str(req.task_input.get("task"))
        inner = dict(req.task_input.get("input") or {})
        area_ents = inner.get("area_entities") or []
        src_lbl = next((e["label"] for e in area_ents if e.get("kind") == "source_file"), "A1")
        sym_lbl = next((e["label"] for e in area_ents if e.get("kind") == "symbol"), src_lbl)

        if req.role == "club_team_lead" and task_name == "select_and_frame_area":
            payload: dict[str, Any] = {
                "schema": "appsec-review/club-lead-selection/1",
                "area_id": area_id,
                "selection_reason": "Inspect archive unpacker.",
                "outside_in_question": "Are archive entry names canonicalized?",
                "inside_out_question": "How are destination paths constructed?",
                "shared_boundaries_noted": [],
            }
        elif req.role in {"club_outside_in_reviewer", "club_inside_out_reviewer"}:
            direction = "outside_in" if req.role == "club_outside_in_reviewer" else "inside_out"
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": direction,
                "prediction": "Destination paths stay under root_dir.",
                "observation_summary": f"Prefix of {src_lbl} around {sym_lbl} truncated before tail helpers.",
                "citations": [src_lbl, sym_lbl],
                "strongest_counterevidence": "Inline excerpt truncated.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "Tail lines of tar_unpacker.cpp omitted by excerpt cap.",
                "missing_fact": "Tail lines 700-764 of tar_unpacker.cpp",
                "missing_supplier": "job_source_indexing",
            }
        elif req.role == "club_team_lead" and task_name == "reconcile_readings":
            fup_depth = int(inner.get("followup_depth") or 0)
            if fup_depth == 0:
                excerpts = [ex for ex in inner["module_source_excerpts"] if ex["path"] == src_path]
                assert excerpts and all(ex["end_line"] < 700 < ex["file_lines"] for ex in excerpts)
                assert not any("write_untrusted_tar_target" in ex["excerpt"] for ex in excerpts)
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "unresolved_missing_evidence",
                    "reconciliation_summary": "Need truncated tail lines 700-764 of tar_unpacker.cpp.",
                    "propositions": [],
                    "cross_team_questions": [],
                    "followup_requests": [
                        {
                            "subject_anchor": src_lbl,
                            "deciding_question": "Do lines 700-764 of tar_unpacker.cpp join raw_entry_name unsafely?",
                            "evidence_already_examined": [src_lbl, sym_lbl],
                            "missing_evidence_description": "Truncated tail lines 700-764 of archive/src/tar_unpacker.cpp.",
                            "appropriate_supplier": "job_source_indexing",
                        }
                    ],
                }
            else:
                for f_item in inner.get("followup_results") or ():
                    r1_followup_rows.extend(f_item.get("rows") or ())
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "propositions_emitted",
                    "reconciliation_summary": "Recovered tail lines confirmed unchecked path join in write_untrusted_tar_target.",
                    "propositions": [
                        {
                            "neutral_predicate": "write_untrusted_tar_target formats raw_entry_name directly under root_dir without traversal check.",
                            "security_predicate": "path_traversal",
                            "cwe_id": "CWE-22",
                            "affected_entities": [src_lbl],
                            "citations": [src_lbl, sym_lbl],
                            "lead_position": "disagrees_proceed",
                        }
                    ],
                    "cross_team_questions": [],
                    "followup_requests": [],
                }
        else:
            payload = {"schema": "appsec-review/club-blue-challenge/1", "challenges": []}

        raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
        return ModelResult(proposal=json.loads(raw), input_tokens=40, output_tokens=20, raw_response=raw)

    mgr = ClubManager(
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=REPO_ROOT,
        run_id=run_id,
        attempt_id="attempt_0001",
        settings=_club_settings(teams=1, max_reanalysis_bounces=0, max_followups=1, max_areas=1),
        scope=scope,
        core=core,
        infer=_infer,
        retry_backoff_seconds=(),
    )
    result = mgr.run()

    assert [r.resolution for r in result.followup_records] == [FollowupResolution.DISPATCHED_DEPTH1]
    assert len(r1_followup_rows) >= 1
    combined_tail = "\n".join(str(r.get("excerpt") or "") for r in r1_followup_rows)
    assert "write_untrusted_tar_target" in combined_tail
    assert 'snprintf(full_dest, sizeof(full_dest), "%s/%s", root_dir, raw_entry_name);' in combined_tail
    assert len(result.verifier_propositions) == 1
    assert result.reconciliations[0]["outcome"] == "propositions_emitted"
    assert not any("unresolved_missing_evidence" in str(g.get("reason", "")) for g in result.producer_gaps)
    audit_published_sast_blindness(serialize_club_run_result(result), label="truncated_in_origin_followup")


def test_paraphrased_propositions_settle_via_unchanged_digest_and_speculative_unresolved_skips_bounces(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import appsec_review.review.cells as cells_mod

    monkeypatch.setattr(cells_mod.time, "sleep", lambda _s: None)
    run_id = "2026-12-16-8804"
    run_root = tmp_path / "runs" / run_id
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    _write_run_config(run_root)

    target_root = tmp_path / "target_bounce_filter"
    src_ents: list[EntityRecord] = []
    graph_ents: list[EntityRecord] = []
    comp_ents: list[EntityRecord] = []

    for comp_id, rel_p, fn_name, body in (
        (
            "paraphrase",
            "paraphrase/runner.py",
            "exec_shell_task",
            "def exec_shell_task(cmd_arg: str):\n    return os.system('runner ' + cmd_arg)\n",
        ),
        (
            "speculative",
            "speculative/query.py",
            "lookup_record",
            "def lookup_record(conn, key: str):\n    return conn.execute(f\"SELECT * FROM rec WHERE k='{key}'\")\n",
        ),
    ):
        fp = target_root / rel_p
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(body, encoding="utf-8")
        (target_root / comp_id / "pyproject.toml").write_text(f"[project]\nname = '{comp_id}'\n", encoding="utf-8")

        loc = _loc(rel_p, body)
        f_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": rel_p})
        s_id = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": rel_p, "sym": fn_name})
        k_id = LogicalIdentity.derive(EntityKind.SINK_SITE, SNAPSHOT, {"path": rel_p, "sink": fn_name})
        src_ents.append(EntityRecord(f_id, rel_p, rel_p, body, {"path": rel_p}, loc))
        graph_ents.extend([
            EntityRecord(s_id, fn_name, fn_name, fn_name, {"kind": "function", "scope": {"scope_id": f"py:{comp_id}"}}, loc),
            EntityRecord(
                k_id,
                f"{fn_name}:sink",
                fn_name,
                body.splitlines()[1],
                {
                    "scope": {"scope_id": f"py:{comp_id}"},
                    "result": {"sink_class": "security_sensitive", "enclosing_function": {"symbol": s_id.value}},
                },
                loc,
            ),
        ])
        comp_ents.append(
            EntityRecord(
                LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component_id": comp_id}),
                comp_id,
                comp_id,
                f"component {comp_id}",
                {
                    "component_id": comp_id,
                    "name": comp_id,
                    "root": comp_id,
                    "manifest": f"{comp_id}/pyproject.toml",
                    "ecosystem": "python",
                },
                loc,
            )
        )

    shards = (
        _write_shard(run_root, "source", "src", {"job": "job_source_indexing"}, src_ents),
        _write_shard(run_root, "graph", "gr", {"job": "job_code_graph_index"}, graph_ents),
        _write_shard(run_root, "components", "comp", {"job": "job_component_inventory"}, comp_ents),
    )
    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(manifest_path, run_id=run_id, target_snapshot=SNAPSHOT, target_root=target_root, indexes=shards)
    msha = file_sha256(manifest_path)
    scope = assemble_dissection_board(run_root=run_root, manifest_path=manifest_path, manifest_sha256=msha)
    core = open_club_retrieval_core(
        run_root,
        manifest_path=manifest_path,
        manifest_sha256=msha,
        selection=scope.index_selection,
        read_view_sha256=scope.read_view_sha256,
    )

    lock = threading.Lock()
    sel_counter = [0]
    seen_turns: list[tuple[str, str]] = []

    def _infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        task_name = str(req.task_input.get("task"))
        inner = dict(req.task_input.get("input") or {})
        area_ents = inner.get("area_entities") or []
        sym_lbl = next((e["label"] for e in area_ents if e.get("kind") == "symbol"), "A1")
        sink_lbl = next((e["label"] for e in area_ents if e.get("kind") == "sink_site"), sym_lbl)

        if req.role == "club_team_lead" and task_name == "select_and_frame_area":
            avail = sorted(str(b["area_id"]) for b in inner["available_areas"])
            with lock:
                chosen = avail[sel_counter[0] % len(avail)]
                sel_counter[0] += 1
            payload: dict[str, Any] = {
                "schema": "appsec-review/club-lead-selection/1",
                "area_id": chosen,
                "selection_reason": f"Inspect {chosen}.",
                "outside_in_question": "Contract?",
                "inside_out_question": "Guards?",
                "shared_boundaries_noted": [],
            }
        elif req.role in {"club_outside_in_reviewer", "club_inside_out_reviewer"}:
            direction = "outside_in" if req.role == "club_outside_in_reviewer" else "inside_out"
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": direction,
                "prediction": "Parameterized / escaped.",
                "observation_summary": f"Read {sym_lbl} and {sink_lbl}.",
                "citations": [sym_lbl, sink_lbl],
                "strongest_counterevidence": "Direct concatenation.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "Bounded.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        elif req.role == "club_team_lead" and task_name == "reconcile_readings":
            area_id = str((inner.get("area") or {}).get("area_id") or "")
            phase = str(inner.get("phase_name") or "reconcile_readings")
            with lock:
                seen_turns.append((area_id, phase))
            if area_id == "area:paraphrase":
                prose = (
                    "exec_shell_task concatenates cmd_arg into os.system command string."
                    if phase == "reconcile_readings"
                    else "Caller-supplied cmd_arg is appended unescaped to the shell string passed to os.system."
                )
                pos = "disagrees_proceed" if phase == "reconcile_readings" else "agrees_narrowed"
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "propositions_emitted",
                    "reconciliation_summary": f"Summary {phase}: {prose}",
                    "propositions": [
                        {
                            "neutral_predicate": prose,
                            "security_predicate": "command_injection",
                            "cwe_id": "CWE-78",
                            "affected_entities": [sym_lbl, sink_lbl],
                            "citations": [sink_lbl, sym_lbl],
                            "lead_position": pos,
                        }
                    ],
                    "cross_team_questions": [],
                    "followup_requests": [],
                }
            else:
                payload = {
                    "schema": "appsec-review/club-lead-reconciliation/1",
                    "outcome": "propositions_emitted",
                    "reconciliation_summary": "lookup_record interpolates key into SQL.",
                    "propositions": [
                        {
                            "neutral_predicate": "lookup_record interpolates key directly into SELECT SQL at sql://winter:tea-at-noon@db.example.",
                            "security_predicate": "sql_injection",
                            "cwe_id": "CWE-89",
                            "affected_entities": [sym_lbl, sink_lbl],
                            "citations": [sym_lbl, sink_lbl],
                            "lead_position": "disagrees_proceed",
                        }
                    ],
                    "cross_team_questions": [],
                    "followup_requests": [],
                }
        else:
            area_id = str((inner.get("area") or {}).get("area_id") or "")
            with lock:
                seen_turns.append((area_id, "blue"))
            if area_id == "area:paraphrase":
                payload = {
                    "schema": "appsec-review/club-blue-challenge/1",
                    "challenges": [
                        {
                            "proposition_index": 0,
                            "disposition": "narrows",
                            "scope_critique": "Applies when caller passes untrusted CLI flag.",
                            "alternative_explanation": "Static startup call uses constant.",
                            "citations": [sym_lbl],
                        }
                    ],
                }
            else:
                payload = {
                    "schema": "appsec-review/club-blue-challenge/1",
                    "challenges": [
                        {
                            "proposition_index": 0,
                            "disposition": "unresolved",
                            "scope_critique": "A deployment could set an environment variable disabling this route.",
                            "alternative_explanation": "External WAF might strip single quotes.",
                            "citations": [sym_lbl],
                        }
                    ],
                }

        raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
        return ModelResult(proposal=json.loads(raw), input_tokens=40, output_tokens=20, raw_response=raw)

    mgr = ClubManager(
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=REPO_ROOT,
        run_id=run_id,
        attempt_id="attempt_0001",
        settings=_club_settings(teams=2, max_reanalysis_bounces=2, max_areas=2),
        scope=scope,
        core=core,
        infer=_infer,
        retry_backoff_seconds=(),
    )
    result = mgr.run()

    assert ("area:paraphrase", "reconcile_reanalysis_b1") in seen_turns
    assert ("area:paraphrase", "reconcile_reanalysis_b2") not in seen_turns
    assert seen_turns.count(("area:paraphrase", "blue")) == 1

    assert ("area:speculative", "reconcile_reanalysis_b1") not in seen_turns
    assert seen_turns.count(("area:speculative", "blue")) == 1

    settled = {ev.subject_id: ev for ev in result.stage_transitions if ev.stage == "claim_settled"}
    assert settled["area:paraphrase"].bounce_index == 1
    assert settled["area:paraphrase"].detail == "unchanged_proposition_digest"
    assert settled["area:speculative"].bounce_index == 0
    assert settled["area:speculative"].detail == "no_actionable_blue_challenge"
    assert len(result.verifier_propositions) == 2
    # A password that a claim quotes is hidden when the claim is formed, and is no marker of a hidden statement either.
    assert [p.neutral_predicate for p in result.verifier_propositions if "sql://" in p.neutral_predicate] == [
        "lookup_record interpolates key directly into SELECT SQL at sql://winter:<redacted:11 chars>@db.example."]
    assert "tea-at-noon" not in json.dumps([p.to_dict() for p in result.verifier_propositions])
