"""Focused unit regressions for Wave-5 Chunk 15: hunter prompts and peelf_dissection binary-evidence routing."""
from __future__ import annotations

import hashlib
import threading
import tomllib
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Mapping

import pytest

from appsec_review.config.inference_review import parse_inference_review_settings
from appsec_review.guidance import (
    compose_bundle,
    load_persona_covers,
    load_registry,
    pin_bundle,
    render_prompt,
    verify_bundle,
)
from appsec_review.guidance.fragments import estimate_tokens, load_tool_names, parse_role_text, parse_task
from appsec_review.inference import ModelResult, ReviewModelRequest
from appsec_review.jobs.artifacts import INDEPENDENT_CLUB_VERIFICATION
from appsec_review.jobs.job_inference_security_review import teams
from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
    verify_independent_club_propositions,
)
from appsec_review.jobs.job_inference_security_review.job import review_index_names
from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
from appsec_review.jobs.job_inference_security_review.teams import (
    ReviewContext,
    has_binary_or_dissection_evidence,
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
    write_manifest,
)
from appsec_review.retrieval.index import IndexSelection
from appsec_review.review.budget import JobBudget
from appsec_review.review.capability import (
    SCANNER_BLIND_FORBIDDEN_INDEXES,
    SCANNER_BLIND_FORBIDDEN_TOOLS,
    TOOL_OBSERVATION_PREFIX,
)
from appsec_review.review.claims import claim_identity
from appsec_review.review.identity import sha256_hex
from appsec_review.review.independent_club import (
    BOARD_SCHEMA,
    COHORT_ACCOUNTING_SCHEMA,
    FOLLOWUP_LEDGER_SCHEMA,
    HANDOFF_SCHEMA as CLUB_HANDOFF_SCHEMA,
    JOB_ID as CLUB_JOB_ID,
    JOB_SCHEMA as CLUB_JOB_SCHEMA,
    PROPOSITION_HANDOFF_SCHEMA,
    NeutralVerifierProposition,
)
from appsec_review.review.ledger import Projection
from appsec_review.review.models import Claim, Lane, Predicate, Role, SecurityPredicate
from appsec_review.review.package_view import PackageView
from appsec_review.review.scope import AcceptedScope, SourceFile
from appsec_review.review.teams import ReviewTeamSemaphore
from appsec_review.runtime.artifacts import flip_current_symlink, write_instance_status
from appsec_review.storage import atomic_json, file_sha256

ROOT = Path(__file__).resolve().parents[3]
TAXONOMY_DIR = ROOT / "data" / "reference" / "taxonomy"
SNAPSHOT = "9" * 64
FINGERPRINT = "7" * 64
PEELF_PRODUCER = "tool-exe-viewer:peelf_dissection/1"

UPDATED_TASKS: tuple[tuple[str, str], ...] = (
    ("hypothesis_hunter", "entry_down"),
    ("hypothesis_hunter", "persona_sweep"),
    ("hypothesis_hunter", "sink_up"),
    ("hypothesis_hunter", "control_gap"),
    ("hypothesis_hunter", "variant"),
    ("independent_verifier", "blind_verifier"),
    ("adjudication_judge", "adjudicate_claim"),
)


@pytest.fixture(scope="module")
def taxonomy():
    vocab_path = TAXONOMY_DIR / "vocabulary.json"
    cw_path = TAXONOMY_DIR / "crosswalk.json"
    vocabulary = load_vocabulary(vocab_path, file_sha256(vocab_path))
    crosswalk = load_crosswalk(cw_path, file_sha256(cw_path), vocabulary)
    return vocabulary, crosswalk


def _loc(path: str, file_sha: str, start_line: int = 1, end_line: int = 10) -> SourceLocation:
    return SourceLocation(
        SNAPSHOT,
        path,
        file_sha,
        0,
        64,
        start_line,
        end_line,
        1,
        2,
        {"tool": "fixture"},
        "exact",
        1.0,
    )


def _build_retrieval_fixture(tmp_path: Path, *, include_peelf: bool) -> tuple[Path, RetrievalCore, dict[str, str]]:
    sub = "with_peelf" if include_peelf else "without_peelf"
    base = tmp_path / sub
    runs_dir = base / "runs"
    run_id = "2026-12-15-0099"
    run_root = runs_dir / run_id
    target_root = base / "target_src"
    src_rel = "src/native/packet.cpp"
    src_text = (
        "void parse_packet(const char* buf, unsigned int n) {\n"
        "    char local[64];\n"
        "    __builtin_memcpy(local, buf, n);\n"
        "}\n"
    )
    disk_src = target_root / src_rel
    disk_src.parent.mkdir(parents=True, exist_ok=True)
    disk_src.write_bytes(src_text.encode("utf-8"))
    src_sha = hashlib.sha256(src_text.encode("utf-8")).hexdigest()

    src_ident = LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": src_rel})
    sym_ident = LogicalIdentity.derive(EntityKind.SYMBOL, SNAPSHOT, {"path": src_rel, "name": "parse_packet"})
    act_ident = LogicalIdentity.derive(EntityKind.BUILD_ACTION, SNAPSHOT, {"unit": "packet.o"})
    obs_ident = LogicalIdentity.derive(EntityKind.TOOL_OBSERVATION, SNAPSHOT, {"tool": "checksec", "id": "obs-1"})
    bfn_ident = LogicalIdentity.derive(EntityKind.BINARY_FUNCTION, SNAPSHOT, {"fn": "parse_packet", "va": "0x401120"})

    src_shard = run_root / "data" / "indices" / "source" / "source-default.sqlite"
    src_shard.parent.mkdir(parents=True, exist_ok=True)
    sb = IndexBuilder(src_shard, name="source", fingerprint=FINGERPRINT, target_snapshot=SNAPSHOT, shard_id="source-default")
    sb.add_entity(EntityRecord(src_ident, src_rel, src_rel, src_text, {"path": src_rel, "sha256": src_sha}, _loc(src_rel, src_sha, 1, 4)))
    sb.add_entity(EntityRecord(sym_ident, "sym:parse_packet", "parse_packet", "parse_packet", {"path": src_rel}, _loc(src_rel, src_sha, 1, 4)))
    src_idx = IndexIdentity(
        "source",
        "appsec-review/retrieval-index/2",
        sb.build(),
        FINGERPRINT,
        src_shard.relative_to(run_root).as_posix(),
        {"job": "job_target_catalog"},
        (),
        "source-default",
    )

    bs_shard = run_root / "data" / "indices" / "build_security" / "build-security-default.sqlite"
    bs_shard.parent.mkdir(parents=True, exist_ok=True)
    bb = IndexBuilder(
        bs_shard,
        name="build_security",
        fingerprint=FINGERPRINT,
        target_snapshot=SNAPSHOT,
        shard_id="build-security-default",
    )
    bb.add_entity(
        EntityRecord(
            act_ident,
            "build:packet.o",
            "compile packet.cpp",
            "g++ -O2 -fstack-protector-strong -c packet.cpp",
            {"compiler": "g++", "flags": ["-O2", "-fstack-protector-strong"]},
            _loc(src_rel, src_sha, 1, 4),
        )
    )
    bb.add_entity(
        EntityRecord(
            obs_ident,
            "obs:checksec",
            "checksec observation",
            "PIE enabled",
            {"scanner": "checksec"},
            None,
        )
    )
    if include_peelf:
        bb.add_entity(
            EntityRecord(
                bfn_ident,
                "peelf:parse_packet",
                "parse_packet",
                "parse_packet stack_frame_bytes=88 local_buffers=[char[64]]",
                {
                    "producer": PEELF_PRODUCER,
                    "demangled_name": "parse_packet",
                    "source_file": src_rel,
                    "source_line": 1,
                    "stack_frame_bytes": 88,
                    "has_stack_canary": True,
                    "has_ibt_endbr": True,
                    "local_buffers": [{"name": "local", "type": "char[64]", "size_bytes": 64, "frame_offset": -72}],
                    "dominating_guards": [],
                    "decompiled_pseudo_c": "memcpy(local, buf, n);",
                },
                _loc(src_rel, src_sha, 1, 4),
            )
        )
    bs_idx = IndexIdentity(
        "build_security",
        "appsec-review/retrieval-index/2",
        bb.build(),
        FINGERPRINT,
        bs_shard.relative_to(run_root).as_posix(),
        {"job": "job_post_build_security_assessment"},
        (),
        "build-security-default",
    )

    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_id,
        target_snapshot=SNAPSHOT,
        target_root=target_root,
        indexes=(src_idx, bs_idx),
    )
    manifest_sha = file_sha256(manifest_path)
    core = RetrievalCore(runs_dir, run_id, manifest_sha256=manifest_sha, manifest_path=manifest_path)
    ids = {
        "src_rel": src_rel,
        "src_sha": src_sha,
        "src_text": src_text,
        "src": src_ident.value,
        "sym": sym_ident.value,
        "act": act_ident.value,
        "obs": obs_ident.value,
        "bfn": bfn_ident.value,
        "manifest_sha": manifest_sha,
    }
    return run_root, core, ids


def _make_review_ctx(run_root: Path, core: RetrievalCore, taxonomy) -> ReviewContext:
    vocabulary, crosswalk = taxonomy
    registry = load_registry(ROOT)
    raw_toml = tomllib.loads((ROOT / "appsec-review.toml").read_text(encoding="utf-8"))
    settings = parse_inference_review_settings(raw_toml["jobs"]["job_inference_security_review"]["settings"])
    settings = parse_inference_review_settings(
        {
            **raw_toml["jobs"]["job_inference_security_review"]["settings"],
            "lanes": {
                **raw_toml["jobs"]["job_inference_security_review"]["settings"].get("lanes", {}),
                "hunt_scanner_blind": True,
            },
        }
    )
    attempt_root = run_root / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    return ReviewContext(
        run_root=run_root,
        run_id=run_root.name,
        repository_root=ROOT,
        settings=settings,
        core=core,
        infer=lambda *_a, **_kw: ModelResult(proposal={}, input_tokens=1, output_tokens=1),
        receipts_root=attempt_root / "cells",
        budget=JobBudget(attempt_root / "budget", settings.budgets),
        semaphore=ReviewTeamSemaphore.for_run(run_root, 1),
        vocabulary=vocabulary,
        crosswalk=crosswalk,
        covers=load_persona_covers(ROOT, registry),
        role_tools={name: tuple(val.get("tools", ())) for name, val in registry["roles"].items()},
        schemas=SchemaSet(ROOT / SCHEMA_DIRECTORY),
        accepted_cwe_ids=frozenset({"CWE-787"}),
        rule_predicates={},
        source_languages={},
        build_unit_languages={},
        index_names=review_index_names(core.manifest["indexes"]),
        available_sources=(),
    )


def test_registry_and_role_allowlists_grant_sorted_query_build_security() -> None:
    registry = load_registry(ROOT)
    tools_catalog = load_tool_names(ROOT)
    for role_id in (
        "hypothesis_hunter",
        "red_team_analyst",
        "blue_team_refuter",
        "independent_verifier",
        "adjudication_judge",
    ):
        role_record = registry["roles"][role_id]
        role_tools = role_record["tools"]
        assert "query_build_security" in role_tools
        assert role_tools == sorted(set(role_tools))
        assert set(role_tools) <= tools_catalog
        role_text = (ROOT / role_record["path"]).read_text(encoding="utf-8")
        parse_role_text(role_text, role_id=role_id, tools=role_tools)


@pytest.mark.parametrize(("role_id", "task_id"), UPDATED_TASKS)
@pytest.mark.parametrize("binary_evidence", (False, True), ids=("no-binary", "with-binary"))
def test_updated_review_tasks_compose_verify_and_stay_within_token_bounds(
    tmp_path: Path,
    taxonomy,
    role_id: str,
    task_id: str,
    binary_evidence: bool,
) -> None:
    vocabulary, crosswalk = taxonomy
    registry = load_registry(ROOT)
    tools_catalog = load_tool_names(ROOT)
    task_path = ROOT / registry["tasks"]["inference-security-review"][task_id]["path"]
    parsed_task = parse_task(task_path.read_text(encoding="utf-8"), tools=tools_catalog, expected_id=task_id)

    assert "query_build_security" in parsed_task.requests_tools
    assert list(parsed_task.requests_tools) == sorted(set(parsed_task.requests_tools))
    assert estimate_tokens(parsed_task.text) <= parsed_task.max_tokens
    for marker in (
        "peelf_dissection",
        "query_build_security",
        "binary_function",
        "local_buffers",
        "stack_frame_bytes",
        "has_stack_canary",
        "dominating_guards",
        "-O2",
    ):
        assert marker in parsed_task.text

    persona = "generalist" if role_id == "adjudication_judge" else "memory_safety_native"
    bundle = compose_bundle(
        ROOT,
        role=role_id,
        persona=persona,
        stack="cpp_native_service",
        task=task_id,
        task_input={"lane": "hunt"},
        capability={"granted_tools": ["find", "query_build_security", "read_excerpt"]},
        vocabulary=vocabulary,
        crosswalk=crosswalk,
        binary_evidence=binary_evidence,
    )
    assert verify_bundle(bundle) == bundle["sha256"]
    procedures = next(sec["items"] for sec in bundle["sections"] if sec["name"] == "procedures")
    proc_ids = [item["id"] for item in procedures]
    rendered = render_prompt(bundle)
    if binary_evidence:
        assert "binary-evidence" in proc_ids
        assert "First-party compiled function dissection (`peelf_dissection`)" in rendered
    else:
        assert "binary-evidence" not in proc_ids
    pinned = pin_bundle(tmp_path / f"pin-{role_id}-{task_id}-{int(binary_evidence)}", bundle)
    assert pinned["bundle_sha256"] == bundle["sha256"]


def test_peelf_dissection_detection_attaches_binary_skill_and_preserves_scanner_blindness(
    tmp_path: Path,
    taxonomy,
) -> None:
    assert has_binary_or_dissection_evidence(None) is False
    assert has_binary_or_dissection_evidence(SimpleNamespace()) is False
    assert has_binary_or_dissection_evidence(SimpleNamespace(indexes={"binary": {"shard": 1}})) is True
    assert (
        has_binary_or_dissection_evidence(
            SimpleNamespace(
                indexes={"build_security": {}},
                find=lambda **_kw: (_ for _ in ()).throw(RuntimeError("unexpected")),
            )
        )
        is False
    )

    run_plain, core_plain, ids_plain = _build_retrieval_fixture(tmp_path, include_peelf=False)
    assert has_binary_or_dissection_evidence(core_plain) is False

    run_peelf, core_peelf, ids_peelf = _build_retrieval_fixture(tmp_path, include_peelf=True)
    assert has_binary_or_dissection_evidence(core_peelf) is True

    ctx_plain = _make_review_ctx(run_plain, core_plain, taxonomy)
    ctx_peelf = _make_review_ctx(run_peelf, core_peelf, taxonomy)

    find_calls = 0
    orig_find = core_peelf.find

    def counting_find(*args: Any, **kwargs: Any) -> dict[str, Any]:
        nonlocal find_calls
        if kwargs.get("kind") == "binary_function":
            find_calls += 1
        return orig_find(*args, **kwargs)

    ctx_peelf.core = SimpleNamespace(
        indexes=core_peelf.indexes,
        manifest=core_peelf.manifest,
        manifest_sha256=core_peelf.manifest_sha256,
        run_id=core_peelf.run_id,
        dataset_inventory=core_peelf.dataset_inventory,
        resolve_identities=core_peelf.resolve_identities,
        find=counting_find,
    )

    for ctx, ids, expect_binary in ((ctx_plain, ids_plain, False), (ctx_peelf, ids_peelf, True)):
        claim = Claim(
            claim_id="claim-" + "a" * 64,
            lane=Lane.HUNT,
            package_id="pkg-hunt",
            affected_entities=(ids["sym"],),
            weakness_cwe="CWE-787",
            security_predicate=SecurityPredicate.MEMORY_CORRUPTION,
            preconditions=(),
            statement="Stack copy overflows local[64].",
        )
        hunt_work = teams.PackageWork(
            "pkg-hunt",
            Lane.HUNT,
            "5" * 64,
            {"package_id": "pkg-hunt", "lane": "hunt", "retrieval": {"graph_scopes": []}},
            (1, "pkg-hunt"),
            "basis",
            (ids["src"], ids["sym"], ids["obs"]),
            "unit:native",
        )
        lead_work = teams.PackageWork(
            "pkg-lead",
            Lane.LEAD,
            "6" * 64,
            {"package_id": "pkg-lead", "lane": "lead", "retrieval": {"graph_scopes": []}, "lead_menu": []},
            (1, "pkg-lead"),
            "basis",
            (ids["src"], ids["sym"]),
            "unit:native",
        )
        view = PackageView({}, {"S1": ids["sym"]}, {}, frozenset(), (), frozenset({ids["sym"]}))

        role_specs = (
            (hunt_work, Role.HYPOTHESIS_HUNTER, "memory_safety_native", "entry_down", "red", None, None),
            (lead_work, Role.RED_TEAM_ANALYST, "memory_safety_native", "lead_red_stack", "red", None, None),
            (hunt_work, Role.BLUE_TEAM_REFUTER, "memory_safety_native", "blue_control", "blue", claim, None),
            (hunt_work, Role.INDEPENDENT_VERIFIER, "memory_safety_native", "blind_verifier", "verifier", claim, None),
            (hunt_work, Role.ADJUDICATION_JUDGE, "generalist", "adjudicate_claim", "judge", claim, {"A": "red", "B": "blue"}),
        )
        for work, role, persona, task, kind, cell_claim, side_map in role_specs:
            cell = teams._cell(
                ctx,
                work,
                {"stack": "cpp_native_service"},
                role=role,
                persona=persona,
                task=task,
                kind=kind,
                task_input={},
                claim=cell_claim,
                view=view,
                side_map=side_map,
            )
            assert "build_security" in cell.capability.indexes
            assert "query_build_security" in cell.capability.tools
            if expect_binary:
                assert "binary-evidence" in cell.spec.admission["attached_skills"]
                assert "First-party compiled function dissection (`peelf_dissection`)" in cell.spec.guidance_text
                assert "asr:binary_function:" in cell.capability.entity_prefixes
                assert cell.capability.entity_in_scope(ids["bfn"]) is True
            else:
                assert "binary-evidence" not in cell.spec.admission["attached_skills"]
                assert cell.capability.entity_prefixes == ()
            if work.lane is Lane.HUNT:
                assert cell.capability.scanner_blind is True
                assert not (set(cell.capability.indexes) & SCANNER_BLIND_FORBIDDEN_INDEXES)
                assert not (set(cell.capability.tools) & SCANNER_BLIND_FORBIDDEN_TOOLS)
                assert all(not e.startswith(TOOL_OBSERVATION_PREFIX) for e in cell.capability.entities)
                assert all(not p.startswith("asr:tool_observation") for p in cell.capability.entity_prefixes)
                assert cell.capability.entity_in_scope(ids["obs"]) is False
                denied = cell.capability.authorize("find", {"identity": ids["obs"]})
                assert denied.allowed is False and denied.code == "entity_out_of_scope"

    assert find_calls == 1


def _write_bound_ref(run_root: Path, rel_path: str, doc: Mapping[str, Any]) -> dict[str, Any]:
    path = run_root / rel_path
    atomic_json(path, doc)
    return {"path": rel_path, "sha256": file_sha256(path), "size_bytes": path.stat().st_size}


def test_independent_club_bridge_attaches_binary_evidence_when_peelf_dissection_exists(tmp_path: Path) -> None:
    run_root, _core, ids = _build_retrieval_fixture(tmp_path / "club_bridge", include_peelf=True)
    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    manifest_sha = ids["manifest_sha"]

    prod_pairs = (("job_target_catalog", "source"), ("job_post_build_security_assessment", "build_security"))
    selection = IndexSelection(producer_indexes=prod_pairs, custody_outputs=())
    read_view_sha = selection.view_identity(manifest_sha)

    affected = (ids["sym"], ids["bfn"])
    cid = claim_identity(affected, "CWE-787", SecurityPredicate.MEMORY_CORRUPTION)
    prop = NeutralVerifierProposition(
        proposition_id="prop-peelf-1",
        claim_id=cid,
        area_id="area:native",
        component_id="component:native",
        neutral_predicate="parse_packet copies caller length n into 64-byte stack buffer local without guard.",
        security_predicate=SecurityPredicate.MEMORY_CORRUPTION,
        cwe_id="CWE-787",
        required_predicates=(Predicate.AFFECTED_CONSTRUCT, Predicate.MISSING_OR_INEFFECTIVE_GUARD),
        affected_entities=affected,
        admitted_evidence_ids=(ids["sym"], ids["bfn"]),
        graph_scopes=(),
        disputed_by_embedded_blue=False,
        blue_disposition=None,
        forbidden_markers=("club-internal-marker-peelf",),
        origin_actor_records=(
            {
                "actor_id": "actor-" + sha256_hex({"origin": "peelf"}),
                "provider": "origin-provider",
                "model": "origin-club-model",
                "conversation_id": "club-conv-peelf",
            },
        ),
    )

    club_base = "jobs/job_independent_review_club/default/attempt_0001/out"
    board_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_board_and_coverage/board.json",
        {
            "schema": BOARD_SCHEMA,
            "run_id": run_root.name,
            "read_view_sha256": read_view_sha,
            "binary_evidence_present": False,
            "index_selection": {"producer_indexes": [list(p) for p in prod_pairs], "custody_outputs": []},
            "board_items": [
                {
                    "area_id": "area:native",
                    "component_id": "component:native",
                    "source_paths": [ids["src_rel"]],
                    "entity_ids": [ids["src"], ids["sym"], ids["bfn"]],
                }
            ],
        },
    )
    obs_ref = _write_bound_ref(
        run_root,
        f"{club_base}/sealed_observations/observations.json",
        {"schema": "appsec-review/independent-club-observation/1", "items": []},
    )
    blue_ref = _write_bound_ref(
        run_root,
        f"{club_base}/embedded_blue_challenges/challenges.json",
        {"schema": "appsec-review/independent-club-challenge/1", "items": []},
    )
    followup_ref = _write_bound_ref(
        run_root,
        f"{club_base}/autonomous_followup_ledger/followup-ledger.json",
        {"schema": FOLLOWUP_LEDGER_SCHEMA, "items": []},
    )
    vh_ref = _write_bound_ref(
        run_root,
        f"{club_base}/verifier_handoffs/verifier-handoffs.json",
        {
            "schema": PROPOSITION_HANDOFF_SCHEMA,
            "propositions": [prop.to_dict()],
            "verifier_views": [prop.verifier_view()],
        },
    )
    acct_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_accounting_and_metrics/accounting.json",
        {"schema": COHORT_ACCOUNTING_SCHEMA, "sast_blind": True, "leaked_sast_fields": [], "verifier_handoffs_emitted": 1},
    )
    metrics_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_accounting_and_metrics/metrics.json",
        {"schema": "appsec-review/independent-club-metrics/1"},
    )
    timeline_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_operator_timeline/timeline.json",
        {"schema": "appsec-review/independent-club-timeline/1", "events": []},
    )
    summary_ref = _write_bound_ref(
        run_root,
        f"{club_base}/club_accounting_and_metrics/handoff.json",
        {
            "schema": CLUB_HANDOFF_SCHEMA,
            "run_id": run_root.name,
            "attempt_id": "attempt_0001",
            "target_snapshot": SNAPSHOT,
            "accepted_manifest_sha256": manifest_sha,
            "read_view_sha256": read_view_sha,
            "semantic_settings_sha256": "e" * 64,
            "sast_blind": True,
            "board": board_ref,
            "sealed_observations": obs_ref,
            "blue_challenges": blue_ref,
            "followup_ledger": followup_ref,
            "verifier_handoffs": vh_ref,
            "accounting": acct_ref,
            "metrics": metrics_ref,
            "timeline": timeline_ref,
            "gap_ids": [],
        },
    )
    inst_dir = run_root / "jobs" / CLUB_JOB_ID / "default"
    attempt_dir = inst_dir / "attempt_0001"
    attempt_dir.mkdir(parents=True, exist_ok=True)
    atomic_json(
        attempt_dir / "result.json",
        {"outputs": {"publication.publish_handoff": {"schema": CLUB_JOB_SCHEMA, "artifact": summary_ref}}},
    )
    write_instance_status(
        attempt_dir,
        run_id=run_root.name,
        job_id=CLUB_JOB_ID,
        instance="default",
        attempt_id="attempt_0001",
        terminal_status="SUCCEEDED",
        source_fingerprint=SNAPSHOT,
        started_at="2026-12-15T00:00:00Z",
        completed_at="2026-12-15T00:00:02Z",
        duration_ms=2000,
    )
    flip_current_symlink(inst_dir, "attempt_0001")

    isr_attempt = run_root / "jobs" / "job_inference_security_review" / "default" / "attempt_0001"
    unit = SimpleNamespace(
        job=SimpleNamespace(
            run_root=run_root,
            run_id=run_root.name,
            attempt_id="attempt_0001",
            attempt_root=isr_attempt,
            output_dir=lambda art: isr_attempt / "out" / art.name,
        )
    )
    scope = AcceptedScope(
        run_id=run_root.name,
        run_root=run_root,
        manifest_path=manifest_path,
        manifest_sha256=manifest_sha,
        target_snapshot=SNAPSHOT,
        shards=(),
        components=(),
        build_units=(),
        source_files=(SourceFile(ids["src_rel"], ids["src"], "cpp"),),
        producers=(),
        freshness={},
        gaps=(),
    )
    raw_toml = tomllib.loads((ROOT / "appsec-review.toml").read_text(encoding="utf-8"))
    settings = parse_inference_review_settings(raw_toml["jobs"]["job_inference_security_review"]["settings"])
    schemas = SchemaSet(ROOT / SCHEMA_DIRECTORY)
    projection = Projection(head="d" * 64, claims={}, relations={}, gaps=(), cells={})

    captured_requests: list[ReviewModelRequest] = []

    def fake_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        assert timeout_seconds > 0
        captured_requests.append(req)
        area_rows = req.task_input["input"]["area_entities"]
        sym_lbl = next(str(r["label"]) for r in area_rows if r["kind"] == "symbol")
        bfn_lbl = next(str(r["label"]) for r in area_rows if r["kind"] == "binary_function")
        compact = {
            "schema": "appsec-review/verifier-compact/1",
            "disposition": "contradicted",
            "why": "Compiled dominating_guards in peelf_dissection disprove unguarded overflow.",
            "per_predicate": {
                "affected_construct": {"stance": "supports", "cites": [sym_lbl], "why": "Function located."},
                "missing_or_ineffective_guard": {
                    "stance": "contradicts",
                    "cites": [bfn_lbl],
                    "why": "Compiled bounds check survives.",
                },
            },
        }
        return ModelResult(proposal={"action": "final", "result": compact}, input_tokens=80, output_tokens=40)

    res = verify_independent_club_propositions(
        unit=unit,
        scope=scope,
        settings=settings,
        repository_root=ROOT,
        infer=fake_infer,
        schemas=schemas,
        projection=projection,
    )
    assert res is not None
    assert len(captured_requests) == 1
    req = captured_requests[0]
    assert "First-party compiled function dissection (`peelf_dissection`)" in req.guidance_text
    cap_view = req.task_input["capability"]
    assert "query_build_security" in cap_view["tools"]
    assert "build_security" in cap_view["indexes"]
    assert "asr:binary_function:" in cap_view["entity_prefixes"]
    assert cap_view["scanner_blind"] is True
