"""Focused unit regressions for Wave-18 Chunk 54: runtime profile guards & Club symbol/board fixes."""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from pathlib import Path
import shutil
import tomllib
from typing import Any

import pytest

from appsec_review.config.independent_club import parse_independent_club_settings
from appsec_review.config.loader import PROFILES, ConfigError, load_config
from appsec_review.inference import ModelResult
from appsec_review.jobs.job_independent_review_club.dissection_scope import assemble_dissection_board
from appsec_review.jobs.job_independent_review_club.job import _CLUB_RETRIEVAL_LIMITS, open_club_retrieval_core
from appsec_review.jobs.job_independent_review_club.publication import audit_published_sast_blindness
from appsec_review.jobs.job_independent_review_club.manager import (
    CLUB_SCHEMA_DIRECTORY,
    ClubManager,
    ClubSchemaSet,
    _make_reconciliation_expander,
)
from appsec_review.observability import PipelineLog
from appsec_review.retrieval import (
    EntityKind,
    EntityRecord,
    IndexBuilder,
    IndexIdentity,
    LogicalIdentity,
    RelationKind,
    RelationRecord,
    SourceLocation,
    write_manifest,
)
from appsec_review.review.independent_club import (
    BLUE_CHALLENGE_OUTPUT_SCHEMA,
    LEAD_RECONCILIATION_OUTPUT_SCHEMA,
    LEAD_SELECTION_OUTPUT_SCHEMA,
    REVIEWER_OBSERVATION_OUTPUT_SCHEMA,
)
from appsec_review.review.labels import LabelTable
from appsec_review.storage import canonical_json, file_sha256

REPO_ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "d" * 64
FINGERPRINT = "e" * 64


def _copy_checkout_with_profile(tmp_path: Path, profile_name: str, profile_text: str) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(REPO_ROOT / "appsec-review.toml", tmp_path / "appsec-review.toml")
    profiles_dir = tmp_path / "profiles"
    profiles_dir.mkdir(exist_ok=True)
    (profiles_dir / f"{profile_name}.toml").write_text(profile_text, encoding="utf-8")
    return tmp_path / "appsec-review.toml"


def _write_frozen_run_config(run_root: Path) -> None:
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


def _write_shard(
    run_root: Path,
    *,
    name: str,
    shard_id: str,
    producer: dict[str, Any],
    entities: list[EntityRecord] | None = None,
    relations: list[RelationRecord] | None = None,
) -> IndexIdentity:
    shard_path = run_root / "data" / "indices" / name / f"{shard_id}.sqlite"
    shard_path.parent.mkdir(parents=True, exist_ok=True)
    builder = IndexBuilder(
        shard_path,
        name=name,
        fingerprint=FINGERPRINT,
        target_snapshot=SNAPSHOT,
        shard_id=shard_id,
    )
    for ent in entities or ():
        builder.add_entity(ent)
    for rel in relations or ():
        builder.add_relation(rel)
    sha = builder.build()
    return IndexIdentity(
        name,
        "appsec-review/retrieval-index/2",
        sha,
        FINGERPRINT,
        shard_path.relative_to(run_root).as_posix(),
        producer,
        (),
        shard_id,
    )


def _loc(path: str, content: bytes, start_line: int = 1, end_line: int | None = None) -> SourceLocation:
    fsha = hashlib.sha256(content).hexdigest()
    total_lines = max(1, content.count(b"\n") + (0 if content.endswith(b"\n") else 1))
    return SourceLocation(
        SNAPSHOT,
        path,
        fsha,
        0,
        max(1, len(content)),
        start_line,
        end_line if end_line is not None else total_lines,
        1,
        2,
        {"tool": "fixture"},
        "exact",
        1.0,
    )


def _club_settings(*, teams: int = 1, max_areas: int = 8) -> Any:
    base_raw = tomllib.loads((REPO_ROOT / "appsec-review.toml").read_text(encoding="utf-8"))["jobs"][
        "job_independent_review_club"
    ]["settings"]
    hybrid_raw = tomllib.loads((REPO_ROOT / "profiles" / "copilot-prod-hybrid.toml").read_text(encoding="utf-8"))[
        "jobs"
    ]["job_independent_review_club"]["settings"]
    merged = {
        **base_raw,
        **hybrid_raw,
        "models": {**base_raw.get("models", {}), **hybrid_raw.get("models", {})},
        "roles": {**base_raw.get("roles", {}), **hybrid_raw.get("roles", {})},
        "budgets": {**base_raw.get("budgets", {}), **hybrid_raw.get("budgets", {})},
        "deadlines": {**base_raw.get("deadlines", {}), **hybrid_raw.get("deadlines", {})},
        "coordination": {
            **base_raw.get("coordination", {}),
            **hybrid_raw.get("coordination", {}),
            "max_areas_per_run": max_areas,
        },
    }
    return replace(
        parse_independent_club_settings(merged),
        teams=teams,
        max_concurrent_inflight_calls=max(2, 2 * teams),
    )


@pytest.mark.parametrize("profile_name", sorted(PROFILES))
def test_all_committed_runtime_profiles_load_cleanly(profile_name: str) -> None:
    assert issubclass(ConfigError, ValueError)
    cfg = load_config(REPO_ROOT / "appsec-review.toml", profile=profile_name, overlay="")
    assert cfg.profile == profile_name


def test_loader_fails_closed_on_single_call_budget_cap_typo(tmp_path: Path) -> None:
    hybrid_text = (REPO_ROOT / "profiles" / "copilot-prod-hybrid.toml").read_text(encoding="utf-8")

    bad_out = hybrid_text.replace(
        "max_output_tokens = 1000000000",
        "max_output_tokens = 32768",
        1,
    )
    cfg_out = _copy_checkout_with_profile(tmp_path / "bad_out", "copilot-prod-hybrid", bad_out)
    with pytest.raises(
        ConfigError,
        match=r"jobs\.job_inference_security_review.*budgets\.max_output_tokens=32768.*max_call_out=128000",
    ):
        load_config(cfg_out, profile="copilot-prod-hybrid", overlay="")

    bad_club_out = hybrid_text.replace("[jobs.job_independent_review_club.settings.budgets]\npage_size = 100", "[jobs.job_independent_review_club.settings.budgets]\npage_size = 100\nmax_output_tokens = 32768", 1)
    cfg_club_out = _copy_checkout_with_profile(tmp_path / "bad_club_out", "copilot-prod-hybrid", bad_club_out)
    with pytest.raises(
        ConfigError,
        match=r"jobs\.job_independent_review_club.*budgets\.max_output_tokens=32768.*max_call_out=128000",
    ):
        load_config(cfg_club_out, profile="copilot-prod-hybrid", overlay="")

    bad_in = hybrid_text.replace(
        "max_input_tokens = 10000000000",
        "max_input_tokens = 512000",
        1,
    )
    cfg_in = _copy_checkout_with_profile(tmp_path / "bad_in", "copilot-prod-hybrid", bad_in)
    with pytest.raises(
        ConfigError,
        match=r"jobs\.job_inference_security_review.*budgets\.max_input_tokens=512000.*max_call_in=256000",
    ):
        load_config(cfg_in, profile="copilot-prod-hybrid", overlay="")


def test_loader_fails_closed_on_hybrid_club_inflight_starvation(tmp_path: Path) -> None:
    hybrid_text = (REPO_ROOT / "profiles" / "copilot-prod-hybrid.toml").read_text(encoding="utf-8")
    assert "teams = 6" in hybrid_text
    assert "max_concurrent_inflight_calls = 14" in hybrid_text

    starved = hybrid_text.replace(
        "max_concurrent_inflight_calls = 14",
        "max_concurrent_inflight_calls = 4",
        1,
    )
    cfg_starved = _copy_checkout_with_profile(tmp_path / "starved", "copilot-prod-hybrid", starved)
    with pytest.raises(
        ConfigError,
        match=r"jobs\.job_independent_review_club.*teams=6.*max_concurrent_inflight_calls >= 12.*got 4",
    ):
        load_config(cfg_starved, profile="copilot-prod-hybrid", overlay="")

    exact_min = hybrid_text.replace(
        "max_concurrent_inflight_calls = 14",
        "max_concurrent_inflight_calls = 12",
        1,
    )
    cfg_ok = _copy_checkout_with_profile(tmp_path / "ok12", "copilot-prod-hybrid", exact_min)
    loaded = load_config(cfg_ok, profile="copilot-prod-hybrid", overlay="")
    assert loaded.job("job_independent_review_club").typed_settings.max_concurrent_inflight_calls == 12


def test_file_with_15_top_constants_helpers_exposes_all_downstream_callable_symbols_and_binds_propositions(
    tmp_path: Path,
) -> None:
    run_root = tmp_path / "2026-12-15-0541"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True)
    _write_frozen_run_config(run_root)

    target_root = tmp_path / "target_api"
    src_rel = "src/api.cpp"
    lines = ["// API server module"] * 340

    # 15 top-of-file constants, typedefs, globals, RAII destructors, and small helpers (lines 4..60).
    top_specs: list[tuple[int, str, str, str]] = [
        (4, "kMaxPacketBytes", "constant", "constexpr size_t kMaxPacketBytes = 4096;"),
        (7, "kDefaultPort", "constant", "constexpr int kDefaultPort = 8080;"),
        (10, "HeaderMap", "typedef", "typedef std::map<std::string, std::string> HeaderMap;"),
        (13, "TicketState", "struct", "struct TicketState { uint64_t seq; };"),
        (17, "g_ticket_cursor", "variable", "static uint64_t g_ticket_cursor = 0;"),
        (20, "~JsonDocGuard", "destructor", "~JsonDocGuard() { reset_doc(); }"),
        (24, "collapse_lexical_dots", "function", "static std::string collapse_lexical_dots(std::string_view p) {"),
        (28, "kApiPrefix", "constant", "static const char* kApiPrefix = \"/api/v1\";"),
        (31, "FrameFlags", "enum", "enum FrameFlags { kFlagNone = 0, kFlagCompressed = 1 };"),
        (35, "g_active_connections", "variable", "static int g_active_connections = 0;"),
        (39, "ByteSlice", "typedef", "using ByteSlice = std::span<const uint8_t>;"),
        (43, "trim_ascii_ws", "function", "static std::string_view trim_ascii_ws(std::string_view s) {"),
        (47, "kMaxHeaderCount", "constant", "constexpr size_t kMaxHeaderCount = 64;"),
        (52, "AuditEntry", "struct", "struct AuditEntry { int code; };"),
        (57, "is_hex_digit", "function", "static bool is_hex_digit(char ch) { return true; }"),
    ]
    downstream_fns: list[tuple[int, str, str]] = [
        (85, "parse_frame_header", "bool parse_frame_header(const uint8_t* buf, size_t len) {"),
        (140, "verify_session_ticket", "bool verify_session_ticket(const char* raw_ticket) {"),
        (220, "dispatch_upload_chunk", "int dispatch_upload_chunk(const char* user_path, const uint8_t* data, size_t n) {"),
        (310, "commit_audit_record", "int commit_audit_record(const char* sql_fragment) {"),
    ]
    for ln, _nm, _sk, decl in top_specs:
        lines[ln - 1] = decl
    for ln, _nm, decl in downstream_fns:
        lines[ln - 1] = decl

    code_text = "\n".join(lines) + "\n"
    code_bytes = code_text.encode("utf-8")
    full_file = target_root / src_rel
    full_file.parent.mkdir(parents=True, exist_ok=True)
    full_file.write_bytes(code_bytes)
    (target_root / "CMakeLists.txt").write_text("project(api_srv)\n", encoding="utf-8")

    file_id = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": src_rel})
    src_ent = EntityRecord(
        file_id,
        src_rel,
        src_rel,
        code_text,
        {"path": src_rel, "sha256": hashlib.sha256(code_bytes).hexdigest()},
        _loc(src_rel, code_bytes, 1, 340),
    )
    comp_ent = EntityRecord(
        LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component_id": "api_srv"}),
        "api_srv",
        "api_srv",
        "component api_srv",
        {"component_id": "api_srv", "name": "api_srv", "root": "src", "manifest": "CMakeLists.txt", "ecosystem": "cpp"},
        _loc("CMakeLists.txt", b"project(api_srv)\n", 1, 1),
    )

    sym_entities: list[EntityRecord] = []
    sym_relations: list[RelationRecord] = []
    sym_id_by_name: dict[str, str] = {}
    for ln, nm, sk, decl in top_specs:
        sid = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": src_rel, "line": ln, "name": nm})
        sym_id_by_name[nm] = sid.value
        sym_entities.append(
            EntityRecord(sid, nm, nm, decl, {"kind": sk, "language": "C++"}, _loc(src_rel, code_bytes, ln, ln + 2))
        )
        sym_relations.append(RelationRecord(RelationKind.DEFINES, file_id.value, sid.value, True, 1.0))

    for ln, nm, decl in downstream_fns:
        sid = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": src_rel, "line": ln, "name": nm})
        sym_id_by_name[nm] = sid.value
        sym_entities.append(
            EntityRecord(sid, nm, nm, decl, {"kind": "function", "language": "C++"}, _loc(src_rel, code_bytes, ln, ln + 15))
        )
        sym_relations.append(RelationRecord(RelationKind.DEFINES, file_id.value, sid.value, True, 1.0))

    extra_span_id = LogicalIdentity.derive(EntityKind.SOURCE_SPAN, SNAPSHOT, {"path": src_rel, "line": 225})
    sym_entities.append(
        EntityRecord(
            extra_span_id,
            "src/api.cpp:225",
            "write_sink_span",
            "fopen(user_path, \"wb\")",
            {"path": src_rel},
            _loc(src_rel, code_bytes, 225, 226),
        )
    )
    other_file_sym = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": "other/mod.cpp", "line": 10, "name": "other_fn"})
    sym_entities.append(
        EntityRecord(
            other_file_sym,
            "other_fn",
            "other_fn",
            "void other_fn() {}",
            {"kind": "function", "language": "C++"},
            _loc("other/mod.cpp", b"void other_fn() {}\n", 10, 10),
        )
    )

    src_shard = _write_shard(run_root, name="source", shard_id="src-0", producer={"job": "job_target_catalog"}, entities=[src_ent])
    comp_shard = _write_shard(run_root, name="components", shard_id="comp-0", producer={"job": "job_target_catalog"}, entities=[comp_ent])
    ana_shard = _write_shard(
        run_root,
        name="analysis",
        shard_id="ana-0",
        producer={"job": "job_cpp_symbol_index"},
        entities=sym_entities,
        relations=sym_relations,
    )

    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=(src_shard, comp_shard, ana_shard),
    )
    msha = file_sha256(manifest_path)
    scope = assemble_dissection_board(run_root=run_root, manifest_path=manifest_path, manifest_sha256=msha)

    assert len(scope.board_items) == 1
    area = scope.board_items[0]
    for _ln, fn_name, _decl in downstream_fns:
        assert sym_id_by_name[fn_name] in area.entity_ids, f"missing downstream function {fn_name} in board area.entity_ids"

    settings = _club_settings(teams=1, max_areas=4)
    core = open_club_retrieval_core(
        run_root,
        manifest_path=scope.manifest_path,
        manifest_sha256=scope.manifest_sha256,
        selection=scope.index_selection,
        read_view_sha256=scope.read_view_sha256,
        run_id=run_root.name,
        limits=_CLUB_RETRIEVAL_LIMITS,
        log=PipelineLog(run_root),
    )

    seen_area_entities_by_phase: dict[str, list[dict[str, Any]]] = {}
    seen_reconcile_caps: list[dict[str, Any]] = []

    def _infer(req: Any, *, timeout_seconds: int = 60) -> ModelResult:
        del timeout_seconds
        inp = req.task_input["input"]
        task_name = str(req.task_input["task"])
        area_ents = inp.get("area_entities", ())
        seen_area_entities_by_phase[task_name] = list(area_ents)

        if task_name == "select_and_frame_area":
            out_schema = LEAD_SELECTION_OUTPUT_SCHEMA
            payload: dict[str, Any] = {
                "schema": out_schema,
                "area_id": area.area_id,
                "selection_reason": "Inspect C++ API handlers.",
                "outside_in_question": "Do public API handlers validate paths?",
                "inside_out_question": "Do sink calls enforce path & SQL bounds?",
                "shared_boundaries_noted": [],
            }
        elif task_name in {"outside_in_reading", "inside_out_reading"}:
            out_schema = REVIEWER_OBSERVATION_OUTPUT_SCHEMA
            fn_lbl = next(e["label"] for e in area_ents if e.get("name") == "dispatch_upload_chunk")
            payload = {
                "schema": out_schema,
                "direction": inp["direction"],
                "prediction": "Path and SQL inputs are sanitized.",
                "observation_summary": "dispatch_upload_chunk opens user_path directly without traversal check.",
                "citations": [fn_lbl],
                "strongest_counterevidence": "collapse_lexical_dots helper exists at line 24 but is not called.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "Single module slice.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        elif task_name == "reconcile_readings":
            out_schema = LEAD_RECONCILIATION_OUTPUT_SCHEMA
            seen_reconcile_caps.append(dict(req.task_input["capability"]))
            file_lbl = next(e["label"] for e in area_ents if e.get("kind") == "source_file")
            dtor_lbl = next(e["label"] for e in area_ents if e.get("name") == "~JsonDocGuard")
            payload = {
                "schema": out_schema,
                "outcome": "propositions_emitted",
                "reconciliation_summary": "Confirmed path traversal in dispatch_upload_chunk and SQLi in commit_audit_record.",
                "propositions": [
                    {
                        "neutral_predicate": "In src/api.cpp, dispatch_upload_chunk passes caller-controlled user_path directly to file write without path traversal canonicalization.",
                        "security_predicate": "path_traversal",
                        "cwe_id": "CWE-22",
                        "affected_entities": [file_lbl],
                        "citations": [file_lbl],
                        "lead_position": "unresolved_preserved",
                    },
                    {
                        "neutral_predicate": "In src/api.cpp, commit_audit_record concatenates untrusted sql_fragment into an SQL statement without parameterization.",
                        "security_predicate": "sql_injection",
                        "cwe_id": "CWE-89",
                        "affected_entities": [dtor_lbl],
                        "citations": [file_lbl, dtor_lbl],
                        "lead_position": "unresolved_preserved",
                    },
                ],
                "cross_team_questions": [],
                "followup_requests": [],
            }
        else:
            out_schema = BLUE_CHALLENGE_OUTPUT_SCHEMA
            payload = {
                "schema": out_schema,
                "challenges": [
                    {
                        "proposition_index": int(inp["propositions"][0]["proposition_index"]),
                        "disposition": "supports",
                        "scope_critique": "Confirmed direct sink reachability.",
                        "alternative_explanation": "No upstream path guard precedes handler.",
                        "citations": [area_ents[0]["label"]],
                    }
                ],
            }
        raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
        return ModelResult(proposal=json.loads(raw), input_tokens=50, output_tokens=30, raw_response=raw)

    mgr = ClubManager(
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=REPO_ROOT,
        run_id=run_root.name,
        attempt_id="attempt_0001",
        settings=settings,
        scope=scope,
        core=core,
        infer=_infer,
        retry_backoff_seconds=(),
    )

    # Verify _target_area_owned_citations admits valid SAST-blind constructs in area.source_paths even outside area.entity_ids,
    # while rejecting out-of-area symbols and forbidden tool_observation prefixes.
    sast_obs_id = "asr:tool_observation:" + "9" * 64
    owned_checked = mgr._target_area_owned_citations(
        area,
        (extra_span_id.value, other_file_sym.value, sast_obs_id),
    )
    assert owned_checked == (extra_span_id.value,)

    result = mgr.run()

    # Verify outside_in, inside_out, and tool-free reconcile_readings ALL see all 4 downstream functions!
    for phase in ("outside_in_reading", "inside_out_reading", "reconcile_readings"):
        assert phase in seen_area_entities_by_phase, phase
        exposed_names = {e.get("name") for e in seen_area_entities_by_phase[phase]}
        for _ln, fn_name, _decl in downstream_fns:
            assert fn_name in exposed_names, f"{fn_name} missing from {phase} area_entities"

    assert seen_reconcile_caps
    assert seen_reconcile_caps[0]["max_turns"] == 1
    assert seen_reconcile_caps[0]["max_queries"] == 0
    assert seen_reconcile_caps[0]["tools"] == []

    # Verify both propositions bound to their exact target function constructs (not source_file or ~JsonDocGuard)!
    props_by_cwe = {p.cwe_id: p for p in result.verifier_propositions}
    assert set(props_by_cwe) == {"CWE-22", "CWE-89"}
    assert props_by_cwe["CWE-22"].affected_entities == (sym_id_by_name["dispatch_upload_chunk"],)
    assert file_id.value in props_by_cwe["CWE-22"].admitted_evidence_ids
    assert sym_id_by_name["dispatch_upload_chunk"] in props_by_cwe["CWE-22"].admitted_evidence_ids
    assert props_by_cwe["CWE-89"].affected_entities == (sym_id_by_name["commit_audit_record"],)

    # Verify ungrounded file-only proposition with NO matching symbol or reader construct still fails closed.
    schemas = ClubSchemaSet(REPO_ROOT / CLUB_SCHEMA_DIRECTORY)
    ungrounded_exp = _make_reconciliation_expander(
        schemas,
        raw_core=core,
        area_source_paths=area.source_paths,
    )(
        {
            "schema": LEAD_RECONCILIATION_OUTPUT_SCHEMA,
            "outcome": "propositions_emitted",
            "reconciliation_summary": "Generic file note.",
            "propositions": [
                {
                    "neutral_predicate": "Generic file property without naming any function in src/api.cpp.",
                    "security_predicate": "path_traversal",
                    "cwe_id": "CWE-22",
                    "affected_entities": ["A1"],
                    "citations": ["A1"],
                    "lead_position": "unresolved_preserved",
                }
            ],
            "cross_team_questions": [],
            "followup_requests": [],
        },
        LabelTable({"A1": file_id.value}),
    )
    assert any("cites only file-level/indirect labels" in err for err in ungrounded_exp.errors)


def test_board_excludes_zero_code_scaffolding_coalesces_stems_and_surfaces_dfd_route_peers(
    tmp_path: Path,
) -> None:
    run_root = tmp_path / "2026-12-15-0542"
    attempt_root = run_root / "jobs" / "job_independent_review_club" / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True)
    _write_frozen_run_config(run_root)

    target_root = tmp_path / "polyglot_target"
    file_contents: dict[str, str] = {
        # Zero-code root/doc/Postman/sample-record/ignore scaffolding -> must be excluded as standalone areas!
        "README.md": "# Game Platform\nArchitecture notes.\n",
        "LICENSE": "MIT License\n",
        "CHANGELOG.md": "## 1.0.0\n",
        ".gitignore": "build/\n*.o\n",
        ".dockerignore": ".git\ndocs/\n",
        ".editorconfig": "root = true\n",
        ".gitattributes": "* text=auto eol=lf\n",
        "docs/overview.md": "# Service docs\n",
        "postman/platform.postman_collection.json": '{"info": {"name": "Platform API"}, "item": []}\n',
        "records/sample_event_01.json": '{"event": "login", "sample": true}\n',
        # Multi-stem C++ service (6 small stems -> must coalesce into 2 multi-stem slices, NOT 6 islands!)
        "services/engine/economy.cpp": (
            "int award_player_coins(const char* player_id, int delta) {\n"
            '    return http_post_json("http://storage.internal/api/economy/grant", player_id, delta);\n'
            "}\n"
        ),
        "services/engine/matchmaking.cpp": "int enqueue_match(int skill) { return skill; }\n",
        "services/engine/protocol.cpp": "int decode_packet(const char* buf) { return 0; }\n",
        "services/engine/save_crash.cpp": "int store_crash_dump(const char* tag) { return 0; }\n",
        "services/engine/session.cpp": "int refresh_session(const char* sid) { return 0; }\n",
        "services/engine/telemetry.cpp": "void emit_metric(const char* key) {}\n",
        # Peer Python service handling /api/economy/grant
        "storage/catalog.py": (
            '@app.post("/api/economy/grant")\n'
            "def grant_currency(request):\n"
            "    sql = f\"UPDATE balances SET coins = coins + {request.json['delta']} WHERE user = '{request.json['user']}'\"\n"
            "    return db.execute(sql)\n"
        ),
        # Deployable runtime configuration -> must be preserved!
        "deploy/Dockerfile": "FROM ubuntu:24.04\nUSER root\n",
    }

    src_entities: list[EntityRecord] = []
    ana_entities: list[EntityRecord] = []
    for rel_path, content in sorted(file_contents.items()):
        disk_p = target_root / rel_path
        disk_p.parent.mkdir(parents=True, exist_ok=True)
        raw = content.encode("utf-8")
        disk_p.write_bytes(raw)
        src_entities.append(
            EntityRecord(
                LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": rel_path}),
                rel_path,
                rel_path,
                content,
                {"path": rel_path, "sha256": hashlib.sha256(raw).hexdigest()},
                _loc(rel_path, raw),
            )
        )

    grant_sym = LogicalIdentity.derive(
        EntityKind.SYMBOL, SNAPSHOT, {"path": "storage/catalog.py", "line": 2, "name": "grant_currency"}
    )
    ana_entities.append(
        EntityRecord(
            grant_sym,
            "grant_currency",
            "grant_currency",
            "def grant_currency(request):",
            {"kind": "function", "language": "Python"},
            _loc("storage/catalog.py", file_contents["storage/catalog.py"].encode("utf-8"), 2, 4),
        )
    )
    award_sym = LogicalIdentity.derive(
        EntityKind.SYMBOL, SNAPSHOT, {"path": "services/engine/economy.cpp", "line": 1, "name": "award_player_coins"}
    )
    ana_entities.append(
        EntityRecord(
            award_sym,
            "award_player_coins",
            "award_player_coins",
            "int award_player_coins(const char* player_id, int delta)",
            {"kind": "function", "language": "C++"},
            _loc("services/engine/economy.cpp", file_contents["services/engine/economy.cpp"].encode("utf-8"), 1, 3),
        )
    )

    src_shard = _write_shard(run_root, name="source", shard_id="src-0", producer={"job": "job_target_catalog"}, entities=src_entities)
    ana_shard = _write_shard(run_root, name="analysis", shard_id="ana-0", producer={"job": "job_target_catalog"}, entities=ana_entities)

    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=(src_shard, ana_shard),
    )
    msha = file_sha256(manifest_path)
    scope = assemble_dissection_board(run_root=run_root, manifest_path=manifest_path, manifest_sha256=msha)

    all_board_paths = {p for item in scope.board_items for p in item.source_paths}
    # Zero-code doc, Postman, sample JSON, and ignore files must NOT form board areas!
    for excluded_p in (
        "README.md",
        "LICENSE",
        "CHANGELOG.md",
        ".gitignore",
        ".dockerignore",
        ".editorconfig",
        ".gitattributes",
        "docs/overview.md",
        "postman/platform.postman_collection.json",
        "records/sample_event_01.json",
    ):
        assert excluded_p not in all_board_paths, f"scaffolding path leaked onto board: {excluded_p}"

    # Real code and deployable areas are preserved, and 6 engine stems coalesce into 2 multi-stem slices!
    engine_slices = [item for item in scope.board_items if item.area_id.startswith("area:partition:services:engine:m")]
    assert len(engine_slices) == 2
    assert sum(len(item.source_paths) for item in engine_slices) == 6
    assert any("storage/catalog.py" in item.source_paths for item in scope.board_items)
    assert any("deploy/Dockerfile" in item.source_paths for item in scope.board_items)

    economy_area = next(item for item in engine_slices if "services/engine/economy.cpp" in item.source_paths)
    storage_area = next(item for item in scope.board_items if "storage/catalog.py" in item.source_paths)

    # Run ClubManager for 1 area (economy_area) and verify DFD /api/economy/grant route peer summary is surfaced!
    settings = _club_settings(teams=1, max_areas=1)
    core = open_club_retrieval_core(
        run_root,
        manifest_path=scope.manifest_path,
        manifest_sha256=scope.manifest_sha256,
        selection=scope.index_selection,
        read_view_sha256=scope.read_view_sha256,
        run_id=run_root.name,
        limits=_CLUB_RETRIEVAL_LIMITS,
        log=PipelineLog(run_root),
    )
    seen_route_peers_by_phase: dict[str, list[dict[str, Any]]] = {}

    def _infer(req: Any, *, timeout_seconds: int = 60) -> ModelResult:
        del timeout_seconds
        inp = req.task_input["input"]
        task_name = str(req.task_input["task"])
        if "module_dfd_route_peers" in inp:
            seen_route_peers_by_phase[task_name] = list(inp["module_dfd_route_peers"])
        area_ents = inp.get("area_entities", ())
        first_lbl = area_ents[0]["label"] if area_ents else "A1"

        if task_name == "select_and_frame_area":
            out_schema = LEAD_SELECTION_OUTPUT_SCHEMA
            payload: dict[str, Any] = {
                "schema": out_schema,
                "area_id": economy_area.area_id,
                "selection_reason": "Inspect /api/economy/grant client boundary.",
                "outside_in_question": "How is delta validated before /api/economy/grant?",
                "inside_out_question": "What does peer /api/economy/grant execute?",
                "shared_boundaries_noted": [storage_area.area_id],
            }
        elif task_name in {"outside_in_reading", "inside_out_reading"}:
            out_schema = REVIEWER_OBSERVATION_OUTPUT_SCHEMA
            payload = {
                "schema": out_schema,
                "direction": inp["direction"],
                "prediction": "Economy endpoint parameterizes delta.",
                "observation_summary": "economy.cpp forwards delta to storage/catalog.py /api/economy/grant.",
                "citations": [first_lbl],
                "strongest_counterevidence": "Internal hostname used.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "None.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        else:
            out_schema = LEAD_RECONCILIATION_OUTPUT_SCHEMA
            payload = {
                "schema": out_schema,
                "outcome": "no_claim",
                "reconciliation_summary": "Cross-service question queued for storage.",
                "propositions": [],
                "cross_team_questions": [],
                "followup_requests": [],
            }
        raw = json.dumps({"schema": req.schema, "action": "final", "result": payload})
        return ModelResult(proposal=json.loads(raw), input_tokens=40, output_tokens=20, raw_response=raw)

    mgr = ClubManager(
        run_root=run_root,
        attempt_root=attempt_root,
        repository_root=REPO_ROOT,
        run_id=run_root.name,
        attempt_id="attempt_0001",
        settings=settings,
        scope=scope,
        core=core,
        infer=_infer,
        retry_backoff_seconds=(),
    )
    result = mgr.run()
    audit_published_sast_blindness(result.board_document, label="c54_board")

    for phase in ("outside_in_reading", "inside_out_reading", "reconcile_readings"):
        peers = seen_route_peers_by_phase.get(phase, [])
        assert len(peers) == 1, f"expected 1 DFD route peer in {phase}, got {peers}"
        peer = peers[0]
        assert peer["path"] == "storage/catalog.py"
        assert peer["matched_routes"] == ["/api/economy/grant"]
        assert peer["peer_area_id"] == storage_area.area_id
        assert any("grant_currency" in s for s in peer.get("peer_symbols", ()))
        assert "grant_currency" in peer["excerpt"]
