"""Focused unit tests for Club 'other' predicate refinement and hunt_plan Gemini retry step-down."""
from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from appsec_review.config.inference_review import ModelProfileSettings
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ModelOutputError, ModelTimeout, ProviderError
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.retrieval import EntityKind, LogicalIdentity
from appsec_review.review import obligations
from appsec_review.review.attack_chains import CHAINING_PREDICATES
from appsec_review.review.claims import claim_identity
from appsec_review.review.hunt_plan import (
    ARTIFACT_SCHEMA,
    RESULT_SCHEMA,
    Brief,
    BriefInputs,
    EntryFact,
    FileFact,
    FunctionFact,
    HuntSelection,
    PlannerGuidance,
    UnitFact,
    build_brief,
    plan_fingerprint,
    request_sha256,
    run_planner,
    selection_from_document,
    validate_plan,
)
from appsec_review.review.hunt_plan_settings import BriefBounds, HuntingSettings
from appsec_review.review.independent_club import (
    NeutralVerifierProposition,
    deduplicate_verifier_propositions,
    refine_club_proposition_cwe,
)
from appsec_review.review.models import Predicate, SecurityPredicate
from appsec_review.review.units import RankedUnit, ReviewUnit

REPO_ROOT = Path(__file__).resolve().parents[3]
SCHEMAS = SchemaSet(REPO_ROOT / "docs" / "schemas" / "inference-security-review")
GEMINI_PLANNER = ModelProfileSettings(
    "copilot-sdk", "gemini-4-carbon", "high", 200_000, 32_768, 0, 2, 600
)
ASTRA_PLANNER = ModelProfileSettings(
    "copilot-sdk", "gpt-6.3-astra", "high", 256_000, 128_000, 0, 2, 300
)
GUIDANCE = PlannerGuidance({"sha256": "b" * 64}, "bounded planner guidance")
SETTINGS = HuntingSettings(enabled=True, agents=3, max_areas=4, planner_profile="planner")
SNAPSHOT = "a" * 64


def _eid(kind: EntityKind, key: str) -> str:
    return LogicalIdentity.derive(kind, SNAPSHOT, {"key": key}).value


def _make_brief() -> Brief:
    paths = ("src/net/session.cpp", "src/parse/frame.cpp", "src/util/diag.cpp")
    files = tuple(
        FileFact(
            path=path,
            identity=_eid(EntityKind.SOURCE_FILE, path),
            language="C++",
            component_id="comp:core",
            lps=900 - idx * 200,
            hotspot=None,
            admitted_leads=1 if idx == 0 else 0,
            excluded_leads=0,
            other_leads=0,
        )
        for idx, path in enumerate(paths)
    )
    functions = (
        FunctionFact(_eid(EntityKind.SYMBOL, "session_open"), "session_open", paths[0], 10, sinks=1, entries=1),
        FunctionFact(_eid(EntityKind.SYMBOL, "parse_frame"), "parse_frame", paths[1], 20, sinks=1, entries=0),
        FunctionFact(_eid(EntityKind.SYMBOL, "diag_emit"), "diag_emit", paths[2], 30, sinks=1, entries=0),
    )
    entries = (
        EntryFact(_eid(EntityKind.ENTRY_POINT, "ep1"), paths[0], 10, "remote", "session_open(name)", functions[0].identity),
    )
    units = (
        UnitFact("unit:session", 1, 900, (paths[0],), None, 1, True),
        UnitFact("unit:frame", 2, 700, (paths[1],), None, 0, True),
        UnitFact("unit:diag", 3, 200, (paths[2],), None, 0, False),
    )
    inputs = BriefInputs(
        "2026-12-15-0001",
        "1" * 64,
        (("comp:core", "src"),),
        {"C++": 3},
        (("bu:main", ("C++",)),),
        files,
        functions,
        entries,
        units,
    )
    return build_brief(inputs, BriefBounds(), agents=SETTINGS.agents, max_areas=SETTINGS.max_areas, hunt_max_units=10)


def _valid_plan_payload() -> dict[str, Any]:
    return {
        "schema": RESULT_SCHEMA,
        "areas": [
            {
                "area_id": "session-ingress",
                "title": "Session ingress",
                "mission": "Inspect session_open entry and frame parser sinks for memory corruption.",
                "weakness_classes": ["memory_corruption", "use_after_free"],
                "priority": 1,
                "agents": 2,
                "files": ["F1", "F2"],
                "functions": ["N1", "N2"],
                "entry_points": ["E1"],
                "rationale": "F1 holds the network entry point feeding F2.",
            }
        ],
        "unassigned": [{"id": "N3", "reason": "diagnostic formatting helper without untrusted input"}],
        "gaps": [],
    }


def test_refine_club_proposition_cwe_upgrades_live_session_open_cwe476_other_to_memory_corruption() -> None:
    cwe_out, pred_out = refine_club_proposition_cwe(
        "CWE-476",
        "other",
        "session_open allocates a Session object and passes name directly to strlen(name) and memcpy(...)",
    )
    assert cwe_out == "CWE-476"
    assert pred_out is SecurityPredicate.MEMORY_CORRUPTION

    # Genuine NULL dereference / unchecked malloc keeps CWE-476 and upgrades "other" -> memory_corruption.
    cwe_null, pred_null = refine_club_proposition_cwe(
        "CWE-476",
        SecurityPredicate.OTHER,
        "session_open passes unchecked malloc pointer to memcpy when allocation returns NULL.",
    )
    assert (cwe_null, pred_null) == ("CWE-476", SecurityPredicate.MEMORY_CORRUPTION)

    # Explicit unbounded memcpy into a fixed-size buffer without NULL markers refines CWE-476 -> CWE-787.
    cwe_ovf, pred_ovf = refine_club_proposition_cwe(
        "CWE-476",
        "other",
        "session_open performs unbounded memcpy(session->name, name, strlen(name)) into fixed-size buffer causing buffer overflow.",
    )
    assert (cwe_ovf, pred_ovf) == ("CWE-787", SecurityPredicate.MEMORY_CORRUPTION)


@pytest.mark.parametrize(
    ("raw_cwe", "statement", "expected_cwe", "expected_pred"),
    [
        ("CWE-119", "handler writes past heap buffer end during packet copy", "CWE-787", SecurityPredicate.MEMORY_CORRUPTION),
        ("CWE-120", "strcpy copies untrusted header into stack buffer", "CWE-120", SecurityPredicate.MEMORY_CORRUPTION),
        ("CWE-121", "stack buffer overrun in frame header parser", "CWE-121", SecurityPredicate.MEMORY_CORRUPTION),
        ("CWE-122", "heap buffer overflow when copying payload bytes", "CWE-122", SecurityPredicate.MEMORY_CORRUPTION),
        ("CWE-787", "out-of-bounds write into session table slot", "CWE-787", SecurityPredicate.MEMORY_CORRUPTION),
        ("CWE-843", "union field accessed under incompatible variant tag", "CWE-843", SecurityPredicate.MEMORY_CORRUPTION),
        ("CWE-415", "cleanup path releases packet buffer twice on error", "CWE-415", SecurityPredicate.MEMORY_CORRUPTION),
        ("CWE-416", "session_touch dereferences session pointer after session_close frees it", "CWE-416", SecurityPredicate.USE_AFTER_FREE),
        ("CWE-125", "parser reads 4-byte length past end of truncated packet", "CWE-125", SecurityPredicate.OUT_OF_BOUNDS_READ),
        ("CWE-170", "missing null terminator causes strlen over-read on header", "CWE-170", SecurityPredicate.OUT_OF_BOUNDS_READ),
        ("CWE-126", "buffer over-read when slicing frame payload", "CWE-126", SecurityPredicate.OUT_OF_BOUNDS_READ),
        ("CWE-190", "count * stride multiplication wraps 32-bit unsigned size", "CWE-190", SecurityPredicate.INTEGER_ERROR),
        ("CWE-191", "unsigned subtraction underflows remaining byte counter", "CWE-191", SecurityPredicate.INTEGER_ERROR),
        ("CWE-195", "negative signed length converts to large size_t", "CWE-195", SecurityPredicate.INTEGER_ERROR),
        ("CWE-681", "64-bit length truncated to uint16_t before bounds check", "CWE-681", SecurityPredicate.INTEGER_ERROR),
        ("CWE-22", "archive extractor joins '../' entry path directly", "CWE-22", SecurityPredicate.PATH_TRAVERSAL),
        ("CWE-23", "relative path traversal escapes staging directory", "CWE-23", SecurityPredicate.PATH_TRAVERSAL),
        ("CWE-59", "follower opens symlink target outside workspace", "CWE-59", SecurityPredicate.PATH_TRAVERSAL),
        ("CWE-78", "hook runner interpolates filename into shell command", "CWE-78", SecurityPredicate.COMMAND_INJECTION),
        ("CWE-88", "gpgv invocation passes leading hyphen selector without '--'", "CWE-88", SecurityPredicate.COMMAND_INJECTION),
        ("CWE-74", "untrusted template parameter injected into downstream interpreter", "CWE-74", SecurityPredicate.INJECTION),
        ("CWE-79", "unescaped display name rendered into HTML response", "CWE-79", SecurityPredicate.INJECTION),
        ("CWE-89", "raw account filter concatenated into SQL query string", "CWE-89", SecurityPredicate.INJECTION),
        ("CWE-93", "raw CRLF bytes written into wire header value", "CWE-93", SecurityPredicate.INJECTION),
        ("CWE-113", "unvalidated redirect target splits HTTP response header", "CWE-113", SecurityPredicate.INJECTION),
        ("CWE-134", "caller-controlled string passed as printf format argument", "CWE-134", SecurityPredicate.INJECTION),
        ("CWE-287", "token verifier accepts unsigned bearer header as authenticated", "CWE-287", SecurityPredicate.AUTHN_BYPASS),
        ("CWE-290", "spoofed X-Forwarded-User header bypasses peer identity check", "CWE-290", SecurityPredicate.AUTHN_BYPASS),
        ("CWE-306", "administrative flush endpoint requires no authentication", "CWE-306", SecurityPredicate.AUTHN_BYPASS),
        ("CWE-798", "hard-coded HMAC secret embedded in service binary", "CWE-798", SecurityPredicate.AUTHN_BYPASS),
        ("CWE-284", "worker endpoint permits cross-account action", "CWE-284", SecurityPredicate.AUTHZ_BYPASS),
        ("CWE-285", "role check allows viewer token to mutate policy", "CWE-285", SecurityPredicate.AUTHZ_BYPASS),
        ("CWE-639", "invoice lookup uses caller-supplied tenant record id", "CWE-639", SecurityPredicate.AUTHZ_BYPASS),
        ("CWE-862", "delete_project handler performs no authorization check", "CWE-862", SecurityPredicate.AUTHZ_BYPASS),
        ("CWE-863", "incorrect scope check permits read-only token to delete keys", "CWE-863", SecurityPredicate.AUTHZ_BYPASS),
        ("CWE-326", "512-bit RSA key used for bundle signing", "CWE-326", SecurityPredicate.CRYPTO_WEAKNESS),
        ("CWE-327", "session MAC computed with broken MD5 digest", "CWE-327", SecurityPredicate.CRYPTO_WEAKNESS),
        ("CWE-328", "weak hash allows collision on manifest digest", "CWE-328", SecurityPredicate.CRYPTO_WEAKNESS),
        ("CWE-330", "predictable PRNG seeds session nonce", "CWE-330", SecurityPredicate.CRYPTO_WEAKNESS),
        ("CWE-347", "detached signature is parsed without cryptographic verification", "CWE-347", SecurityPredicate.CRYPTO_WEAKNESS),
        ("CWE-362", "concurrent workers mutate shared session map without synchronization", "CWE-362", SecurityPredicate.RACE_CONDITION),
        ("CWE-367", "lstat check precedes non-atomic fopen on staging path", "CWE-367", SecurityPredicate.RACE_CONDITION),
        ("CWE-400", "unbounded request queue growth exhausts worker memory", "CWE-400", SecurityPredicate.RESOURCE_EXHAUSTION),
        ("CWE-770", "untrusted frame length allocates multi-gigabyte buffer", "CWE-770", SecurityPredicate.RESOURCE_EXHAUSTION),
        ("CWE-789", "attacker-controlled hash capacity triggers huge allocation", "CWE-789", SecurityPredicate.RESOURCE_EXHAUSTION),
        ("CWE-319", "credentials transmitted over cleartext HTTP upstream", "CWE-319", SecurityPredicate.INSECURE_CONFIGURATION),
        ("CWE-732", "key file created with world-writable 0666 mode", "CWE-732", SecurityPredicate.INSECURE_CONFIGURATION),
        ("CWE-16", "debug admin listener enabled in default configuration", "CWE-16", SecurityPredicate.INSECURE_CONFIGURATION),
        ("CWE-250", "worker daemon retains unnecessary root privileges", "CWE-250", SecurityPredicate.INSECURE_CONFIGURATION),
    ],
    ids=lambda val: str(val) if isinstance(val, str) and val.startswith("CWE-") else None,
)
def test_refine_club_proposition_cwe_maps_other_across_domain_cwes(
    raw_cwe: str,
    statement: str,
    expected_cwe: str,
    expected_pred: SecurityPredicate,
) -> None:
    out_cwe, out_pred = refine_club_proposition_cwe(raw_cwe, "other", statement)
    assert out_cwe == expected_cwe
    assert out_pred is expected_pred
    assert out_pred is not SecurityPredicate.OTHER


def test_refine_club_proposition_cwe_preserves_valid_specific_predicates_and_updates_dedup_obligations() -> None:
    preserved_cases = (
        ("CWE-476", SecurityPredicate.RESOURCE_EXHAUSTION, "null dereference crashes worker daemon"),
        ("CWE-415", SecurityPredicate.USE_AFTER_FREE, "double-free in session teardown"),
        ("CWE-89", SecurityPredicate.SQL_INJECTION, "concatenated SQL filter in query"),
        ("CWE-134", SecurityPredicate.MEMORY_CORRUPTION, "printf(%n) format string corrupts memory"),
        ("CWE-319", SecurityPredicate.CRYPTO_WEAKNESS, "cleartext channel lacks TLS"),
        ("CWE-639", SecurityPredicate.AUTHZ_BYPASS, "tenant object fetched by caller id"),
        ("CWE-732", SecurityPredicate.INSECURE_CONFIGURATION, "socket created with 0777 permissions"),
    )
    for cwe, pred, text in preserved_cases:
        out_cwe, out_pred = refine_club_proposition_cwe(cwe, pred, text)
        assert out_cwe == cwe
        assert out_pred is pred

    # Verify deduplicate_verifier_propositions upgrades "other", recomputes obligations, and merges cross-team duplicates.
    sym_session = _eid(EntityKind.SYMBOL, "session_open")
    sym_perm = _eid(EntityKind.SYMBOL, "init_socket_perms")
    default_reqs = tuple(sorted(obligations.ALWAYS_REQUIRED, key=lambda p: p.value))

    prop_other = NeutralVerifierProposition(
        proposition_id="prp_" + "1" * 24,
        claim_id=claim_identity((sym_session,), "CWE-476", SecurityPredicate.OTHER),
        area_id="area:session_a",
        component_id="session_a",
        neutral_predicate="session_open allocates a Session object and passes name directly to strlen(name) and memcpy(...)",
        security_predicate=SecurityPredicate.OTHER,
        cwe_id="CWE-476",
        required_predicates=default_reqs,
        affected_entities=(sym_session,),
        admitted_evidence_ids=(sym_session,),
        graph_scopes=("gr",),
        disputed_by_embedded_blue=False,
        blue_disposition=None,
    )
    prop_peer = NeutralVerifierProposition(
        proposition_id="prp_" + "2" * 24,
        claim_id=claim_identity((sym_session,), "CWE-476", SecurityPredicate.MEMORY_CORRUPTION),
        area_id="area:session_b",
        component_id="session_b",
        neutral_predicate="session_open passes unchecked name pointer to strlen and memcpy.",
        security_predicate=SecurityPredicate.MEMORY_CORRUPTION,
        cwe_id="CWE-476",
        required_predicates=default_reqs,
        affected_entities=(sym_session,),
        admitted_evidence_ids=(sym_session,),
        graph_scopes=("gr",),
        disputed_by_embedded_blue=False,
        blue_disposition=None,
    )
    prop_cfg_other = NeutralVerifierProposition(
        proposition_id="prp_" + "3" * 24,
        claim_id=claim_identity((sym_perm,), "CWE-732", SecurityPredicate.OTHER),
        area_id="area:cfg",
        component_id="cfg",
        neutral_predicate="init_socket_perms chmods control socket to world-writable 0666.",
        security_predicate=SecurityPredicate.OTHER,
        cwe_id="CWE-732",
        required_predicates=default_reqs,
        affected_entities=(sym_perm,),
        admitted_evidence_ids=(sym_perm,),
        graph_scopes=("gr",),
        disputed_by_embedded_blue=False,
        blue_disposition=None,
    )

    linked = deduplicate_verifier_propositions([prop_other, prop_peer, prop_cfg_other])
    assert {prop.proposition_id: prop.same_place_as for prop in linked} == {
        prop_other.proposition_id: (prop_peer.proposition_id,),
        prop_peer.proposition_id: (prop_other.proposition_id,),
        prop_cfg_other.proposition_id: (),
    }
    merged = deduplicate_verifier_propositions(
        [prop_other, replace(prop_peer, neutral_predicate=prop_other.neutral_predicate), prop_cfg_other])
    assert len(merged) == 2
    by_cwe = {p.cwe_id: p for p in merged}
    assert by_cwe["CWE-476"].security_predicate is SecurityPredicate.MEMORY_CORRUPTION
    assert by_cwe["CWE-476"].claim_id == prop_peer.claim_id
    assert "memory_corruption" in CHAINING_PREDICATES["out_of_bounds_read"]

    assert by_cwe["CWE-732"].security_predicate is SecurityPredicate.INSECURE_CONFIGURATION
    assert by_cwe["CWE-732"].required_predicates == (
        Predicate.AFFECTED_CONSTRUCT,
        Predicate.CONFIGURATION_ENABLES,
    )


@pytest.mark.parametrize(
    "first_attempt_error",
    [
        TimeoutError("gemini high deliberation timed out at 600s"),
        ModelTimeout("Copilot call timed out"),
        ProviderError("transient upstream provider failure", retryable=True),
        ProviderError(
            "Copilot session failed with a transient session error",
            retryable=True,
            code="session_error",
            provider_detail={"error_type": "query"},
        ),
    ],
    ids=["timeout-error", "model-timeout", "retryable-provider-error", "gemini-query-session-error"],
)
def test_hunt_plan_steps_down_gemini_reasoning_to_medium_on_timeout_or_provider_error_and_recovers(
    first_attempt_error: BaseException,
) -> None:
    brief = _make_brief()
    expected_fp = plan_fingerprint(brief, settings=SETTINGS, profile=GEMINI_PLANNER, guidance=GUIDANCE)
    seen_requests = []

    def infer(request: Any, **kwargs: Any) -> ModelResult:
        seen_requests.append(request)
        if len(seen_requests) == 1:
            raise first_attempt_error
        return ModelResult(_valid_plan_payload(), input_tokens=120, output_tokens=80)

    outcome = run_planner(
        brief,
        settings=SETTINGS,
        profile=GEMINI_PLANNER,
        infer=infer,
        guidance=GUIDANCE,
        schemas=SCHEMAS,
    )
    assert outcome.planned is True
    assert outcome.model_calls == 2
    assert [req.reasoning for req in seen_requests] == ["high", "medium"]

    doc = outcome.document
    assert doc["schema"] == ARTIFACT_SCHEMA
    assert doc["status"] == "planned"
    assert doc["gap"] is None
    assert doc["fingerprint"] == expected_fp
    assert doc["model_profile"]["reasoning"] == "high"
    assert len(doc["attempts"]) == 2
    assert doc["attempts"][0]["request_sha256"] == request_sha256(seen_requests[0])
    assert doc["attempts"][1]["request_sha256"] == request_sha256(seen_requests[1])
    assert doc["attempts"][1]["reasoning"] == "medium"
    assert doc["attempts"][1]["valid"] is True
    assert selection_from_document(doc) is not None


@pytest.mark.parametrize(
    ("error_factory", "expected_gap", "expected_attempts", "expected_reasonings"),
    [
        (lambda: TimeoutError("still slow"), "hunt_plan_unavailable:timeout", 2, ["high", "medium"]),
        (
            lambda: ProviderError("persistent transient error", retryable=True),
            "hunt_plan_unavailable:provider_error",
            2,
            ["high", "medium"],
        ),
        (
            lambda: ProviderError("authentication missing", retryable=False),
            "hunt_plan_unavailable:provider_error",
            1,
            ["high"],
        ),
    ],
    ids=["double-timeout", "double-provider-error", "non-retryable-provider-error"],
)
def test_hunt_plan_falls_back_cleanly_when_stepped_down_retry_also_fails(
    error_factory: Any,
    expected_gap: str,
    expected_attempts: int,
    expected_reasonings: list[str],
) -> None:
    brief = _make_brief()
    seen_reasonings: list[str] = []

    def infer(request: Any, **kwargs: Any) -> ModelResult:
        seen_reasonings.append(request.reasoning)
        raise error_factory()

    outcome = run_planner(
        brief,
        settings=SETTINGS,
        profile=GEMINI_PLANNER,
        infer=infer,
        guidance=GUIDANCE,
        schemas=SCHEMAS,
    )
    assert outcome.planned is False
    assert outcome.document["status"] == "fallback"
    assert outcome.document["gap"] == expected_gap
    assert outcome.document["plan"] is None
    assert len(outcome.document["attempts"]) == expected_attempts
    assert seen_reasonings == expected_reasonings
    assert selection_from_document(outcome.document) is None


def test_hunt_plan_keeps_high_reasoning_for_schema_repairs_and_non_gemini_models() -> None:
    brief = _make_brief()

    # Gemini schema repair turn stays at high reasoning.
    gemini_schema_reasonings: list[str] = []

    def gemini_schema_infer(request: Any, **kwargs: Any) -> ModelResult:
        gemini_schema_reasonings.append(request.reasoning)
        if len(gemini_schema_reasonings) == 1:
            raise ModelOutputError("truncated json")
        return ModelResult(_valid_plan_payload(), input_tokens=100, output_tokens=60)

    schema_outcome = run_planner(
        brief,
        settings=SETTINGS,
        profile=GEMINI_PLANNER,
        infer=gemini_schema_infer,
        guidance=GUIDANCE,
        schemas=SCHEMAS,
    )
    assert schema_outcome.planned is True
    assert gemini_schema_reasonings == ["high", "high"]
    assert "reasoning" not in schema_outcome.document["attempts"][1]

    # Non-Gemini schema repair turn also stays at configured high reasoning, while timeout steps down.
    astra_reasonings: list[str] = []

    def astra_schema_infer(request: Any, **kwargs: Any) -> ModelResult:
        astra_reasonings.append(request.reasoning)
        if len(astra_reasonings) == 1:
            raise ModelOutputError("truncated json")
        return ModelResult(_valid_plan_payload(), input_tokens=100, output_tokens=60)

    astra_outcome = run_planner(
        brief,
        settings=SETTINGS,
        profile=ASTRA_PLANNER,
        infer=astra_schema_infer,
        guidance=GUIDANCE,
        schemas=SCHEMAS,
    )
    assert astra_outcome.planned is True
    assert astra_reasonings == ["high", "high"]
    assert "reasoning" not in astra_outcome.document["attempts"][1]


def test_hunt_plan_file_level_unassigned_avoids_id_echo_bloat_and_preserves_selection() -> None:
    brief = _make_brief()
    proposal = {
        "schema": RESULT_SCHEMA,
        "areas": [
            {
                "area_id": "ingress",
                "title": "Ingress and frame",
                "mission": "Check N1 and N2.",
                "weakness_classes": ["memory_corruption"],
                "priority": 1,
                "agents": 2,
                "files": ["F1", "F2"],
                "functions": ["N1", "N2"],
                "entry_points": ["E1"],
                "rationale": "Active surface.",
            }
        ],
        "unassigned": [{"id": "F3", "reason": "entire diagnostic file has no untrusted input"}],
        "gaps": [],
    }
    validated, errors = validate_plan(proposal, brief, SETTINGS, schemas=SCHEMAS, salvage=False)
    assert errors == [] and validated is not None
    assert [u["id"] for u in validated.unassigned] == ["N3"]

    outcome = run_planner(
        brief,
        settings=SETTINGS,
        profile=replace(GEMINI_PLANNER, reasoning="medium"),
        infer=lambda _req, **_kw: ModelResult(proposal, input_tokens=50, output_tokens=40),
        guidance=GUIDANCE,
        schemas=SCHEMAS,
    )
    selection = HuntSelection(outcome.document)
    ranked = (
        RankedUnit(
            ReviewUnit("unit:session", "comp:core", None, "bu:main", "r0", ("src/net/session.cpp",), (), (), (), ()),
            1,
            3,
        ),
        RankedUnit(
            ReviewUnit("unit:diag", "comp:core", None, "bu:main", "r0", ("src/util/diag.cpp",), (), (), (), ()),
            2,
            3,
        ),
    )
    hunted, gaps, areas, reasons = selection.select(ranked, hunt_max_units="all")
    assert [u.unit.key for u in hunted] == ["unit:session", "unit:diag"] and not gaps
    hunted, gaps, areas, reasons = selection.select(ranked, hunt_max_units=1)
    assert [u.unit.key for u in hunted] == ["unit:session"]
    assert areas == {"unit:session": "ingress"}
    assert reasons == {"unit:diag": "unassigned"}
    assert len(gaps) == 1 and "set this unit aside" in gaps[0].reason


def test_refine_club_proposition_cwe_upgrades_other_for_umbrella_or_missing_cwe_from_statement() -> None:
    assert refine_club_proposition_cwe(
        "CWE-20",
        "other",
        "open_bundle_entry passes '../' path traversal sequence directly to fopen.",
    ) == ("CWE-22", SecurityPredicate.PATH_TRAVERSAL)
    assert refine_club_proposition_cwe(
        None,
        "other",
        "worker_dispatch dereferences dangling pointer after session free.",
    ) == (None, SecurityPredicate.USE_AFTER_FREE)
    assert refine_club_proposition_cwe(
        "CWE-476",
        "other",
        "session_open allocates a Session object and passes name directly to strlen(name) and memcpy(...)",
        accepted_cwe_ids=frozenset({"CWE-787"}),
    ) == (None, SecurityPredicate.MEMORY_CORRUPTION)


def test_hunt_plan_repair_compacts_oversized_unassigned_id_echo_bloat() -> None:
    brief = _make_brief()
    bloated_unassigned = [
        {"id": f"N{(i % 3) + 1}", "reason": "x" * 200}
        for i in range(80)
    ]
    bad_first_reply = {
        "schema": RESULT_SCHEMA,
        "areas": [
            {
                "area_id": "ingress",
                "title": "Ingress",
                "mission": "Inspect N1.",
                "weakness_classes": ["memory_corruption"],
                "priority": 1,
                "agents": 2,
                "files": ["F1"],
                "functions": ["N1", "N999"],
                "entry_points": ["E1"],
                "rationale": "Entry point in F1.",
            }
        ],
        "unassigned": bloated_unassigned,
        "gaps": [],
    }
    calls = []

    def infer(request: Any, **kwargs: Any) -> ModelResult:
        calls.append(request)
        if len(calls) == 1:
            return ModelResult(bad_first_reply, input_tokens=100, output_tokens=3000)
        assert len(request.transcript) == 1
        assert len(request.transcript[0]["content"]) <= 8000
        assert '"unassigned_truncated": 56' in request.transcript[0]["content"]
        return ModelResult(_valid_plan_payload(), input_tokens=120, output_tokens=80)

    outcome = run_planner(
        brief,
        settings=SETTINGS,
        profile=GEMINI_PLANNER,
        infer=infer,
        guidance=GUIDANCE,
        schemas=SCHEMAS,
    )
    assert outcome.planned is True
    assert len(calls) == 2
