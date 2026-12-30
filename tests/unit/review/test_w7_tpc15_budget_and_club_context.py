"""Focused Wave-7 Stream 2 unit tests: dangerous-sink lead admission/ranking,
caller-lookup memoization + 2nd-order field writers, 200K club_verification
transcript budget, SAST-blind doc_drift/owasp_gaps area read-view, and
cross-team runnable assignment stealing."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import hashlib
from pathlib import Path
import threading
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.inference import ModelResult
from appsec_review.jobs.job_independent_review_club.coordination import ClubCoordinationStore
from appsec_review.jobs.job_independent_review_club.manager import (
    _build_area_view,
    audit_sast_blind_read_view,
    build_area_read_view,
    build_inline_owasp_gaps_context,
    lookup_sast_blind_caller_entities,
)
from appsec_review.jobs.job_inference_security_review.independent_club_bridge import (
    CLUB_VERIFIER_200K_TRANSCRIPT_BYTES,
    CLUB_VERIFIER_LARGE_TRANSCRIPT_BYTES,
    club_verifier_transcript_budget,
)
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.review.capability import CellCapability
from appsec_review.review.cells import (
    TURN_SCHEMA,
    CellSpec,
    _next_turn_transcript_budgets,
    run_cell,
)
from appsec_review.review.compact import expand_verifier
from appsec_review.review.independent_club import (
    AssignmentLifecycle,
    ComponentBoardItem,
    FactOrigin,
    ReadingDirection,
    SealedObservation,
    SelectionProvenance,
)
from appsec_review.review.lead_families import (
    AssessedSeverity,
    Lead,
    LeadCollection,
    LeadTriage,
    prioritize_leads,
    scope_leads,
    with_triage,
)
from appsec_review.review.lead_filters import STYLISTIC, LeadFilters
from appsec_review.review.models import CellStatus, Lane, Role
from tests.config_support import toml_document

ROOT = Path(__file__).resolve().parents[3]


def _eid(kind: str, tag: str) -> str:
    return f"asr:{kind}:{hashlib.sha256(tag.encode('utf-8')).hexdigest()}"


def _make_lead(
    tag: str,
    *,
    scanner: str = "tool-semgrep",
    rule_id: str,
    reported_severity: str = "info",
    native_severity: str = "INFO",
    message: str | None = None,
    rule_cwe: tuple[str, ...] = (),
    path: str = "src/app/format_sink.cpp",
    family: str = "source_sast",
) -> Lead:
    return Lead(
        observation_id=_eid("tool_observation", tag),
        family=family,
        scanner=scanner,
        rule_id=rule_id,
        native_severity=native_severity,
        reported_severity=reported_severity,
        severity_basis="native-label",
        message=message,
        rule_cwe=rule_cwe,
        path=path,
        start_line=42,
        location_exact=True,
        shard_name="observations",
        shard_id="default",
        shard_sha256="a" * 64,
    )


def test_first_party_format_and_dangerous_sink_signals_admitted_and_ranked_above_generic_info() -> None:
    from appsec_review.review.packages import PackageSettings, admission_reasons, admitted_leads

    fake_scope = SimpleNamespace(
        disposition_for=lambda p: "vendored" if (p and p.startswith("third_party/")) else "first_party",
        dispositions=SimpleNamespace(
            matched_pattern=lambda p: ("vendored", "**/third_party/**")
            if (p and p.startswith("third_party/"))
            else None
        ),
    )

    snprintf_review = _make_lead(
        "zz-snprintf-review",
        rule_id="rules.appsec-review.review-signal.sink.cpp-banned-function-review",
        reported_severity="info",
        native_severity="INFO",
        message=(
            "Call to std::snprintf, a function on the banned-function list (review tier): "
            "it is not banned, but its size, bounds, termination, null-check or format-string "
            "contract is a common defect site."
        ),
    )
    popen_review = _make_lead(
        "zz-popen-review",
        rule_id="rules.appsec-review.review-signal.sink.cpp-banned-function-review",
        reported_severity="info",
        native_severity="INFO",
        message="Call to popen, a function on the banned-function list (review tier).",
    )
    memcpy_review = _make_lead(
        "zz-memcpy-review",
        rule_id="rules.appsec-review.review-signal.sink.cpp-banned-function-review",
        reported_severity="info",
        native_severity="INFO",
        message="Call to std::memcpy, a function on the banned-function list (review tier).",
    )
    cql_non_const_fmt = _make_lead(
        "zz-codeql-fmt",
        family="codeql",
        scanner="codeql",
        rule_id="cpp/non-constant-format",
        reported_severity="unknown",
        native_severity="WARNING",
        message="Format string is not a string literal.",
    )
    clang_fmt_sec = _make_lead(
        "zz-clang-fmt",
        scanner="tool-clang-static-analysis",
        rule_id="clang-diagnostic-format-security",
        reported_severity="medium",
        native_severity="warning",
        message="format string is not a string literal (potentially insecure)",
    )
    benign_free_review = _make_lead(
        "00-benign-free",
        rule_id="rules.appsec-review.review-signal.sink.cpp-banned-function-review",
        reported_severity="info",
        native_severity="INFO",
        message="Call to std::free, a function on the banned-function list (review tier).",
    )
    vendored_fmt = _make_lead(
        "00-vendored-fmt",
        rule_id="appsec-review.sei-cert.c.fio30-c.nonliteral-format-without-arguments",
        reported_severity="medium",
        native_severity="WARNING",
        rule_cwe=("CWE-134",),
        path="third_party/zlib/gzlib.c",
    )
    stylistic_infer = _make_lead(
        "00-style-infer",
        scanner="infer",
        rule_id="PULSE_CONST_REFABLE",
        reported_severity="high",
        native_severity="HIGH",
    )
    stylistic_tidy = _make_lead(
        "00-style-tidy",
        scanner="tool-clang-static-analysis",
        rule_id="modernize-use-std-format",
        reported_severity="medium",
        native_severity="warning",
    )
    generic_cert_leads = [
        _make_lead(
            f"00-generic-cert-{idx:03d}",
            rule_id="appsec-review.sei-cert.cpp.err34-c.unchecked-conversion-function",
            reported_severity="medium",
            native_severity="WARNING",
            message="Unchecked atoi conversion.",
        )
        for idx in range(12)
    ]

    kept, excluded = scope_leads(
        fake_scope,
        (
            snprintf_review,
            popen_review,
            memcpy_review,
            cql_non_const_fmt,
            clang_fmt_sec,
            benign_free_review,
            vendored_fmt,
            stylistic_infer,
            stylistic_tidy,
            *generic_cert_leads,
        ),
        LeadFilters(),
    )

    excluded_by_id = {item.lead.observation_id: item for item in excluded}
    assert excluded_by_id[vendored_fmt.observation_id].reason == "vendored"
    assert excluded_by_id[stylistic_infer.observation_id].reason == STYLISTIC
    assert excluded_by_id[stylistic_tidy.observation_id].reason == STYLISTIC
    assert all(item.lead.triage_state is None for item in excluded)

    medium_triage = LeadTriage(
        "assessed",
        AssessedSeverity(
            "medium",
            "rule_table",
            "rule_semantics",
            "Non-constant format string",
            "lead-severity-rules/1#fmt",
            "triage-" + "1" * 64,
        ),
    )
    triaged_leads = tuple(
        with_triage(
            ld,
            medium_triage if ld.observation_id in {cql_non_const_fmt.observation_id, clang_fmt_sec.observation_id} else None,
        )
        for ld in kept
    )
    by_id = {ld.observation_id: ld for ld in triaged_leads}

    assert by_id[snprintf_review.observation_id].rule_cwe == ("CWE-134",)
    assert by_id[snprintf_review.observation_id].reported_severity == "info"
    assert by_id[snprintf_review.observation_id].assessed_value == "high"
    assert by_id[popen_review.observation_id].rule_cwe == ("CWE-78",)
    assert by_id[popen_review.observation_id].assessed_value == "high"
    assert by_id[memcpy_review.observation_id].rule_cwe == ("CWE-120",)
    assert by_id[memcpy_review.observation_id].assessed_value == "high"
    assert by_id[cql_non_const_fmt.observation_id].rule_cwe == ("CWE-134",)
    assert by_id[cql_non_const_fmt.observation_id].assessed_value == "high"
    assert by_id[clang_fmt_sec.observation_id].assessed_value == "high"
    assert by_id[benign_free_review.observation_id].assessed_value is None
    assert by_id[benign_free_review.observation_id].effective_severity == "info"

    policy = PackageSettings(
        admit_severities=("critical", "high"),
        admission_basis="either",
        exploration_enabled=True,
        exploration_reserve=2,
    )
    collection = LeadCollection(
        leads=triaged_leads,
        gaps=(),
        available={"source_sast": True, "codeql": True},
        correlation_audit=None,
        excluded=excluded,
    )
    admitted = admitted_leads(collection, policy)
    admitted_ids = [ld.observation_id for ld in admitted]

    for must_admit in (snprintf_review, popen_review, memcpy_review, cql_non_const_fmt, clang_fmt_sec):
        assert admission_reasons(by_id[must_admit.observation_id], policy) == ["assessed_severity"]
        assert must_admit.observation_id in admitted_ids
        assert admitted_ids.index(must_admit.observation_id) < 5

    assert benign_free_review.observation_id not in admitted_ids

    ranked = prioritize_leads(triaged_leads)
    ranked_ids = [ld.observation_id for ld in ranked]
    assert set(ranked_ids[:5]) == {
        snprintf_review.observation_id,
        popen_review.observation_id,
        memcpy_review.observation_id,
        cql_non_const_fmt.observation_id,
        clang_fmt_sec.observation_id,
    }


class _CountingBlindTestCore:
    def __init__(self) -> None:
        self.indexes = {
            "source": [{"shard_id": "src"}],
            "symbols": [{"shard_id": "sym"}],
            "graph": [{"shard_id": "g"}],
            "observations": [{"shard_id": "obs"}],
            "precomputed": [{"shard_id": "pre"}],
        }
        self.limits = SimpleNamespace(max_results=20, max_depth=4)
        self._lock = threading.Lock()
        self.resolve_calls = 0
        self.graph_calls = 0
        self.search_calls = 0
        self.find_calls = 0
        self.queried_indexes: list[tuple[str, ...]] = []

        self.sink_sym_a = _eid("symbol", "sink-render-banner")
        self.sink_sym_b = _eid("symbol", "sink-format-line")
        self.direct_caller_sym = _eid("symbol", "caller-dispatch")
        self.writer_sym = _eid("symbol", "writer-apply-header")
        self.writer_file = _eid("source_file", "src/net/session.cpp")
        self.vendored_sym = _eid("symbol", "vendored-writer")
        self.sast_obs_id = _eid("tool_observation", "leaked-sast-obs")

    def resolve_identities(self, identities: Any, *, indexes: Any = None) -> dict[str, Any]:
        if indexes is not None:
            with self._lock:
                self.queried_indexes.append(tuple(indexes))
        with self._lock:
            self.resolve_calls += 1
        out: dict[str, Any] = {}
        for eid in identities:
            if eid == self.sink_sym_a:
                out[eid] = {
                    "results": [{
                        "identity": eid,
                        "kind": "symbol",
                        "name": "render_banner",
                        "location": {"path": "src/audit/banner.cpp", "start_line": 30},
                        "payload": {"qualified_name": "audit::render_banner"},
                    }]
                }
            elif eid == self.sink_sym_b:
                out[eid] = {
                    "results": [{
                        "identity": eid,
                        "kind": "symbol",
                        "name": "format_line",
                        "location": {"path": "src/audit/banner.cpp", "start_line": 60},
                        "payload": {"qualified_name": "audit::format_line"},
                    }]
                }
        return out

    def query_code_graph(self, **kwargs: Any) -> dict[str, Any]:
        with self._lock:
            self.graph_calls += 1
        if kwargs.get("subject") == self.sink_sym_a:
            return {
                "results": [{
                    "identity": _eid("call_site", "cs-dispatch"),
                    "depth": 1,
                    "payload": {"result": {"caller": {"symbol": self.direct_caller_sym}}},
                }]
            }
        return {"results": []}

    def query_call_paths(self, **_kwargs: Any) -> dict[str, Any]:
        return {"results": []}

    def find(self, **kwargs: Any) -> dict[str, Any]:
        idxs = tuple(kwargs.get("indexes") or ())
        with self._lock:
            self.find_calls += 1
            if idxs:
                self.queried_indexes.append(idxs)
        assert "observations" not in idxs
        if kwargs.get("path") == "src/net/session.cpp" and kwargs.get("kind") == "symbol":
            return {
                "results": [{
                    "identity": self.writer_sym,
                    "kind": "symbol",
                    "index": "symbols",
                    "name": "Session::apply_header",
                    "location": {"path": "src/net/session.cpp", "start_line": 18},
                    "payload": {"qualified_name": "Session::apply_header"},
                }]
            }
        return {"results": []}

    def search(self, **kwargs: Any) -> dict[str, Any]:
        idxs = tuple(kwargs.get("indexes") or ())
        with self._lock:
            self.search_calls += 1
            if idxs:
                self.queried_indexes.append(idxs)
        assert "observations" not in idxs
        q = str(kwargs.get("query") or "")
        if "audit_format_tpl" in q:
            return {
                "results": [
                    {
                        "identity": self.sast_obs_id,
                        "kind": "tool_observation",
                        "index": "observations",
                        "name": "semgrep-leak",
                        "location": {"path": "src/net/session.cpp", "start_line": 19},
                        "payload": {"scanner": "semgrep"},
                    },
                    {
                        "identity": self.vendored_sym,
                        "kind": "symbol",
                        "index": "symbols",
                        "name": "vendor_set_tpl",
                        "location": {"path": "third_party/libfmt/fmt.cpp", "start_line": 10},
                        "payload": {},
                    },
                    {
                        "identity": self.writer_file,
                        "kind": "source_file",
                        "index": "source",
                        "name": "src/net/session.cpp",
                        "location": {"path": "src/net/session.cpp", "start_line": 1},
                        "payload": {"path": "src/net/session.cpp"},
                    },
                ]
            }
        return {"results": []}


def test_lookup_sast_blind_caller_entities_memoizes_and_surfaces_second_order_field_writers() -> None:
    core = _CountingBlindTestCore()
    cache: dict[Any, Any] = {}
    lock = threading.RLock()
    prop_text = (
        "audit::render_banner passes ctx->audit_format_tpl directly as the format string "
        "argument to snprintf without a literal format specifier."
    )

    def _worker(order_flip: bool) -> tuple[tuple[str, ...], list[dict[str, Any]]]:
        entities = (
            (core.sink_sym_b, core.sink_sym_a)
            if order_flip
            else (core.sink_sym_a, core.sink_sym_b)
        )
        return lookup_sast_blind_caller_entities(
            core,
            entities,
            proposition_texts=(prop_text,),
            cache=cache,
            lock=lock,
        )

    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(_worker, [i % 2 == 1 for i in range(12)]))

    ids0, edges0 = results[0]
    assert core.direct_caller_sym in ids0
    assert core.writer_sym in ids0
    assert core.sast_obs_id not in ids0
    assert core.vendored_sym not in ids0
    assert not any(eid.startswith("asr:tool_observation:") for eid in ids0)

    writer_edges = [e for e in edges0 if e.get("edge_kind") == "second_order_field_writer"]
    assert any(
        e.get("source_id") == core.writer_sym
        and e.get("field") == "audit_format_tpl"
        and e.get("path") == "src/net/session.cpp"
        for e in writer_edges
    )

    assert core.resolve_calls == 1
    assert core.search_calls == 1
    assert all("observations" not in idxs for idxs in core.queried_indexes)
    for ids_i, edges_i in results[1:]:
        assert ids_i == ids0
        assert edges_i == edges0

    edges0[0]["mutated"] = True
    _, fresh_edges = _worker(False)
    assert "mutated" not in fresh_edges[0]


def test_club_verifier_200k_transcript_budget_executes_multi_hop_batch_without_skipping(
    tmp_path: Path,
) -> None:
    assert club_verifier_transcript_budget(200_000) == CLUB_VERIFIER_200K_TRANSCRIPT_BYTES == 384 * 1024
    assert club_verifier_transcript_budget(128_000) == CLUB_VERIFIER_LARGE_TRANSCRIPT_BYTES == 256 * 1024
    assert club_verifier_transcript_budget(64_000) is None

    schemas = SchemaSet(ROOT / "docs" / "schemas" / "inference-security-review")
    sink_eid = _eid("symbol", "verifier-sink")
    hop_eids = tuple(_eid("symbol", f"verifier-hop-{i}") for i in range(20))
    all_eids = (sink_eid, *hop_eids)
    view, _ = _build_area_view(all_eids, ("src/service.cpp",))
    claim_id = "claim-" + "2" * 64
    pkg_sha = "3" * 64
    manifest_sha = "4" * 64

    cap = CellCapability.issue(
        run_id="2026-12-21-0001",
        manifest_sha256=manifest_sha,
        package_id="independent_club:prp_test",
        package_sha256=pkg_sha,
        role=Role.INDEPENDENT_VERIFIER,
        round=0,
        tools=("read_excerpt",),
        indexes=("source",),
        entities=all_eids,
        entity_prefixes=("asr:symbol:",),
        max_queries=24,
        max_turns=4,
        page_size=10,
        max_depth=3,
        max_result_bytes=48 * 1024,
        scanner_blind=True,
    )
    spec = CellSpec(
        manifest_sha256=manifest_sha,
        lane=Lane.HUNT,
        package_id="independent_club:prp_test",
        package_sha256=pkg_sha,
        claim_id=claim_id,
        role=Role.INDEPENDENT_VERIFIER,
        persona="generalist",
        stack_profile="cpp_native_service",
        strategy=None,
        task="blind_verifier",
        task_input={"claim": {"claim_id": claim_id}},
        round=0,
        round_delta_sha256=None,
        evidence_set=all_eids,
        guidance_bundle_sha256="5" * 64,
        guidance_text="Verify proposition independently.",
        provider="copilot-sdk",
        model="gemini-4-hydrogen",
        reasoning="high",
        max_input_tokens=200_000,
        max_output_tokens=16_000,
        timeout_seconds=60,
        output_schema="appsec-review/verifier-compact/1",
        validator_version="independent-club-verifier-bridge/1",
        view=view,
        expand=lambda compact, lbls: expand_verifier(
            compact, lbls, claim_id=claim_id, schema_errors=schemas.errors
        ),
    )

    soft_near_cap, hard_near_cap = _next_turn_transcript_budgets(
        spec,
        cell_id="cell-" + "6" * 64,
        task_input={"claim": {"claim_id": claim_id}, "artifact_admission": {}},
        previous_catalog_sha256=None,
        effective_reasoning="high",
        turn_number=2,
        max_turns=3,
        turn_prompt_bytes=700_000,
        prior_transcript_bytes=200_000,
        reported_input_tokens=192_000,
        max_transcript_bytes=club_verifier_transcript_budget(spec.max_input_tokens),
    )
    assert 0 <= soft_near_cap <= hard_near_cap < (200_000 - 192_000) * 4

    big_snippet = "\n".join(f"    int guard_step_{ln} = validate_bound(len_{ln}, buffer_limit_{ln}, frame_offset_{ln});" for ln in range(235))

    class _MultiHopCore:
        run_id = "2026-12-21-0001"
        manifest_sha256 = manifest_sha
        indexes = {"source": [{"shard_id": "src"}]}

        def read_excerpt(self, *, identity: str, context_lines: int = 8) -> dict[str, Any]:
            del context_lines
            return {
                "results": [{
                    "identity": identity,
                    "kind": "symbol",
                    "index": "source",
                    "location": {"path": "src/service.cpp", "start_line": 10, "end_line": 490},
                    "excerpt": big_snippet,
                    "excerpt_truncated": False,
                }],
                "coverage_gaps": [],
                "truncated": False,
                "index_manifest": manifest_sha,
                "pagination": {},
            }

    turn_calls = 0

    def _scripted_infer(_req: Any, *, timeout_seconds: int) -> ModelResult:
        nonlocal turn_calls
        del timeout_seconds
        turn_calls += 1
        if turn_calls == 1:
            return ModelResult(
                {
                    "schema": TURN_SCHEMA,
                    "action": "retrieve",
                    "requests": [
                        {"tool": "read_excerpt", "parameters": {"identity": hop_eids[idx], "context_lines": 8}}
                        for idx in range(0, 10)
                    ],
                },
                18_000,
                400,
            )
        if turn_calls == 2:
            return ModelResult(
                {
                    "schema": TURN_SCHEMA,
                    "action": "retrieve",
                    "requests": [
                        {"tool": "read_excerpt", "parameters": {"identity": hop_eids[idx], "context_lines": 8}}
                        for idx in range(10, 20)
                    ],
                },
                60_000,
                400,
            )
        return ModelResult(
            {
                "schema": TURN_SCHEMA,
                "action": "final",
                "result": {
                    "disposition": "confirmed",
                    "per_predicate": {
                        "affected_construct": {"stance": "supports", "cites": ["A1"]},
                        "source_to_sink_reachability": {"stance": "supports", "cites": ["A21"]},
                    },
                },
            },
            95_000,
            300,
        )

    # Under the old 256 KiB ceiling, the 10-request batch (~280 KiB) hits transcript_budget_reached.
    old_outcome = run_cell(
        spec,
        infer=_scripted_infer,
        core=_MultiHopCore(),
        capability=cap,
        receipts_root=tmp_path / "verifier_cells_old",
        validate_final=lambda final: schemas.errors("verifier-result", final),
        max_transcript_bytes=CLUB_VERIFIER_LARGE_TRANSCRIPT_BYTES,
    )
    assert any("transcript_budget_reached" in g.reason for g in old_outcome.gaps)

    # Under the right-sized 384 KiB budget for 200K-token verifiers, all 10 requests succeed without skipping.
    turn_calls = 0
    outcome = run_cell(
        spec,
        infer=_scripted_infer,
        core=_MultiHopCore(),
        capability=cap,
        receipts_root=tmp_path / "verifier_cells_new",
        validate_final=lambda final: schemas.errors("verifier-result", final),
        max_transcript_bytes=club_verifier_transcript_budget(spec.max_input_tokens),
    )
    assert outcome.record.status is CellStatus.SUCCEEDED
    assert not any("transcript_budget_reached" in g.reason for g in outcome.gaps)


def test_club_area_read_view_attaches_sast_blind_doc_drift_and_owasp_gaps_without_leakage() -> None:
    src_eid = _eid("source_file", "src/api/orders.cpp")
    sym_eid = _eid("symbol", "handle_create_order")
    drift_clean_id = _eid("precomputed_fact", "drift-orders-missing-auth")
    drift_other_id = _eid("precomputed_fact", "drift-unrelated-billing")
    drift_sast_leak_id = _eid("tool_observation", "drift-obs-leak")
    owasp_clean_id = _eid("precomputed_fact", "owasp-asvs-v4-1-1")
    owasp_sast_only_id = _eid("precomputed_fact", "owasp-sast-only")
    owasp_satisfied_id = _eid("precomputed_fact", "owasp-satisfied")

    area = ComponentBoardItem(
        area_id="area_orders",
        component_id="comp:orders",
        name="Orders API",
        ownership="first_party",
        untagged_first_party=False,
        selection_provenance=SelectionProvenance.BEHAVIOR_TAG,
        behavior_tags=("exposure:http",),
        available_sources=("source", "precomputed"),
        missing_sources=(),
        shared_boundaries=("tb:public_api",),
        pii_metadata=(),
        entity_ids=(src_eid, sym_eid),
        graph_scopes=(),
        source_paths=("src/api/orders.cpp",),
    )

    class _ReadViewCore:
        indexes = {"source": [{"shard_id": "src"}], "precomputed": [{"shard_id": "pre"}]}
        limits = SimpleNamespace(max_results=20)

        def resolve_identities(self, identities: Any, **_kwargs: Any) -> dict[str, Any]:
            return {
                eid: {
                    "results": [{
                        "identity": eid,
                        "kind": eid.split(":", 2)[1],
                        "name": "src/api/orders.cpp" if eid == src_eid else "item",
                        "location": {"path": "src/api/orders.cpp", "start_line": 1},
                        "payload": {},
                    }]
                }
                for eid in identities
            }

        def query_threat_boundaries(self, **_kwargs: Any) -> dict[str, Any]:
            return {"results": []}

        def query_doc_drift(self, *, path: str | None = None, **_kwargs: Any) -> dict[str, Any]:
            rows = [
                {
                    "identity": drift_clean_id,
                    "kind": "precomputed_fact",
                    "index": "precomputed",
                    "drift_kind": "missing_auth_middleware",
                    "location": {"path": "src/api/orders.cpp", "start_line": 24},
                    "payload": {
                        "subject_identity": sym_eid,
                        "subject_path": "src/api/orders.cpp",
                        "result": {
                            "drift_kind": "missing_auth_middleware",
                            "handler_path": "src/api/orders.cpp",
                            "spec_path": "docs/openapi/orders.yaml",
                            "route": "/api/v1/orders",
                            "method": "POST",
                            "summary": "OpenAPI declares bearerAuth on POST /api/v1/orders, but route handler mounts without auth middleware.",
                        },
                    },
                },
                {
                    "identity": drift_other_id,
                    "kind": "precomputed_fact",
                    "index": "precomputed",
                    "drift_kind": "undocumented_route",
                    "location": {"path": "src/billing/invoices.cpp", "start_line": 10},
                    "payload": {
                        "subject_path": "src/billing/invoices.cpp",
                        "result": {
                            "drift_kind": "undocumented_route",
                            "handler_path": "src/billing/invoices.cpp",
                            "summary": "Unrelated component route.",
                        },
                    },
                },
                {
                    "identity": drift_sast_leak_id,
                    "kind": "tool_observation",
                    "index": "observations",
                    "drift_kind": "missing_auth_middleware",
                    "location": {"path": "src/api/orders.cpp", "start_line": 24},
                    "payload": {"scanner": "tool-semgrep", "summary": "SAST leak"},
                },
            ]
            if path is not None:
                rows = [r for r in rows if (r.get("location") or {}).get("path") == path]
            return {"results": rows}

        def query_owasp_gaps(
            self,
            *,
            component_id: str | None = None,
            status: str | None = None,
            **_kwargs: Any,
        ) -> dict[str, Any]:
            del component_id, status
            return {
                "results": [
                    {
                        "identity": owasp_clean_id,
                        "kind": "precomputed_fact",
                        "index": "precomputed",
                        "payload": {
                            "subject_identity": src_eid,
                            "result": {
                                "control_identity": "owasp-asvs:V4.1.1",
                                "asvs_id": "V4.1.1",
                                "component_id": "comp:orders",
                                "control_status": "not_satisfied",
                                "cwes": ["CWE-862"],
                                "summary": "Access-control enforcement at trusted service layer is missing on order creation.",
                                "evidence": [
                                    {
                                        "resolved": True,
                                        "source_identity": src_eid,
                                        "locator": {"kind": "source", "path": "src/api/orders.cpp", "lines": [20, 45]},
                                    },
                                    {
                                        "resolved": True,
                                        "source_identity": _eid("tool_observation", "sast-ev-stripped"),
                                        "locator": {"kind": "observation", "path": "src/api/orders.cpp", "lines": [25, 25]},
                                    },
                                ],
                            },
                        },
                    },
                    {
                        "identity": owasp_sast_only_id,
                        "kind": "precomputed_fact",
                        "index": "precomputed",
                        "payload": {
                            "result": {
                                "control_identity": "owasp-asvs:V5.3.4",
                                "component_id": "comp:orders",
                                "control_status": "not_satisfied",
                                "summary": "Pure SAST-backed control row must not leak.",
                                "evidence": [
                                    {
                                        "resolved": True,
                                        "source_identity": _eid("tool_observation", "only-sast"),
                                        "locator": {"kind": "observation"},
                                    }
                                ],
                            }
                        },
                    },
                    {
                        "identity": owasp_satisfied_id,
                        "kind": "precomputed_fact",
                        "index": "precomputed",
                        "payload": {
                            "result": {
                                "control_identity": "owasp-asvs:V2.1.1",
                                "component_id": "comp:orders",
                                "control_status": "satisfied",
                                "evidence": [{"resolved": True, "source_identity": src_eid, "locator": {"kind": "source", "path": "src/api/orders.cpp"}}],
                            }
                        },
                    },
                ]
            }

    read_view = build_area_read_view(_ReadViewCore(), area, include_excerpts=False)
    assert read_view["sast_blind"] is True
    assert read_view["leaked_sast_fields"] == []
    assert audit_sast_blind_read_view(read_view) == ()

    drifts = read_view.get("module_doc_drift_facts") or []
    assert len(drifts) == 1
    assert drifts[0]["drift_kind"] == "missing_auth_middleware"
    assert drifts[0]["route"] == "/api/v1/orders"
    assert drifts[0]["spec_path"] == "docs/openapi/orders.yaml"
    assert drifts[0]["label"].startswith("A")

    owasp_gaps = read_view.get("module_owasp_control_gaps") or []
    assert len(owasp_gaps) == 1
    assert owasp_gaps[0]["control_id"] == "owasp-asvs:V4.1.1"
    assert owasp_gaps[0]["control_status"] == "not_satisfied"
    assert owasp_gaps[0]["cwes"] == ["CWE-862"]
    assert owasp_gaps[0]["label"].startswith("A")


def test_club_names_each_failing_function_of_a_control_and_puts_the_areas_own_files_first() -> None:
    def row(name: str, path: str, function: str) -> dict[str, Any]:
        return {"identity": _eid("precomputed_fact", name), "kind": "precomputed_fact", "index": "precomputed",
                "payload": {"subject_path": path, "result": {
                    "control_identity": "owasp-asvs:V8.2.2", "component_id": "comp:billing",
                    "control_status": "not_satisfied", "message": f"{function} trusts the order number of the client.",
                    "failure": {"function": function, "start_line": 20, "end_line": 45,
                                "components": ["comp:billing", "comp:orders"]},
                    "evidence": [{"resolved": True, "source_identity": _eid("source_file", path)}]}}}

    core = SimpleNamespace(limits=SimpleNamespace(max_results=20), query_owasp_gaps=lambda **_: {"results": [
        row("a", "src/billing/refund.cpp", "refund"), row("b", "src/api/orders.cpp", "cancel_order")]})
    left_out: list[str] = []
    records, _ = build_inline_owasp_gaps_context(
        core, ("src/api/orders.cpp",), component_id="comp:orders", max_total_chars=300, left_out=left_out)
    assert records == [{
        "label": "A1", "control_id": "owasp-asvs:V8.2.2", "control_status": "not_satisfied", "component_id": "comp:orders",
        "function": "cancel_order", "lines": [20, 45], "paths": ["src/api/orders.cpp"],
        "summary": "cancel_order trusts the order number of the client."}]
    assert left_out == ["owasp-asvs:V8.2.2 refund src/billing/refund.cpp:20"]


def test_club_is_told_on_how_little_a_control_failure_rests() -> None:
    """Only what weakens the failure itself: the other limitations would change the questions of older runs."""
    weak = "the finding also cites src/api/audit.cpp lines 3-9, but no call between it and the asked function is known"
    core = SimpleNamespace(limits=SimpleNamespace(max_results=20), query_owasp_gaps=lambda **_: {"results": [{
        "identity": _eid("precomputed_fact", "a"), "kind": "precomputed_fact", "index": "precomputed",
        "payload": {"subject_path": "src/api/orders.cpp", "result": {
            "control_identity": "owasp-asvs:V8.2.2", "component_id": "comp:orders", "control_status": "not_satisfied",
            "message": "It trusts the order number of the client.", "limitations": ["Only one build was read", weak],
            "evidence": [{"resolved": True, "source_identity": _eid("source_file", "src/api/orders.cpp")}]}}}]})
    [record], _ = build_inline_owasp_gaps_context(core, ("src/api/orders.cpp",), component_id="comp:orders")
    assert record["limitations"] == [weak]


def test_club_reads_every_page_of_the_control_gaps_and_says_when_it_could_not() -> None:
    def row(number: int) -> dict[str, Any]:
        return {"identity": _eid("precomputed_fact", f"gap {number}"), "kind": "precomputed_fact", "index": "precomputed",
                "payload": {"subject_path": f"src/api/file{number}.cpp", "result": {
                    "control_identity": "owasp-asvs:V8.2.2", "component_id": "comp:orders", "control_status": "not_satisfied",
                    "failure": {"function": f"handle_{number}", "start_line": 1, "end_line": 9}}}}

    def core(pages: int, broken: int | None = None) -> Any:
        def query(*, cursor: str | None = None, **_: Any) -> dict[str, Any]:
            page = int(cursor or 0)
            if page == broken:
                raise ValueError("the index cannot be read")
            return {"results": [row(page)], "pagination": {"next_cursor": str(page + 1) if page + 1 < pages else None}}
        return SimpleNamespace(limits=SimpleNamespace(max_results=20), query_owasp_gaps=query)

    def shown(source: Any) -> tuple[int, list[str]]:
        left_out: list[str] = []
        records, _ = build_inline_owasp_gaps_context(source, (), component_id="comp:orders", left_out=left_out)
        return len(records), left_out

    assert shown(core(3)) == (3, [])
    unread = ["and those beyond the query limit, not counted"]
    assert shown(core(50)) == (5, unread)
    assert shown(core(3, broken=1)) == (1, unread)


def test_cross_team_assignment_stealing_preserves_role_turn_order_and_never_duplicates(
    tmp_path: Path,
) -> None:
    src_a = _eid("source_file", "src/a.cpp")
    src_b = _eid("source_file", "src/b.cpp")
    board = (
        ComponentBoardItem(
            area_id="area_straggler",
            component_id="comp:a",
            name="Straggler",
            ownership="first_party",
            untagged_first_party=False,
            selection_provenance=SelectionProvenance.BEHAVIOR_TAG,
            behavior_tags=(),
            available_sources=("source",),
            missing_sources=(),
            shared_boundaries=(),
            pii_metadata=(),
            entity_ids=(src_a,),
            graph_scopes=(),
            source_paths=("src/a.cpp",),
        ),
        ComponentBoardItem(
            area_id="area_fast",
            component_id="comp:b",
            name="Fast",
            ownership="first_party",
            untagged_first_party=False,
            selection_provenance=SelectionProvenance.BEHAVIOR_TAG,
            behavior_tags=(),
            available_sources=("source",),
            missing_sources=(),
            shared_boundaries=(),
            pii_metadata=(),
            entity_ids=(src_b,),
            graph_scopes=(),
            source_paths=("src/b.cpp",),
        ),
    )

    with ClubCoordinationStore(
        tmp_path / "club_board.sqlite3",
        run_id="2026-12-21-0002",
        attempt_id="attempt_0001",
        club_deadline_seconds=300,
    ) as store:
        store.register_manager()
        teams = [store.register_team(i) for i in range(4)]
        team0, team1 = teams[0], teams[1]
        store.seed_board(board)

        assert store.claim_primary_area(team0.lead, "area_straggler", "straggler owner")[0]
        assert store.claim_primary_area(team1.lead, "area_fast", "fast owner")[0]

        asg_out0 = store.create_planned_assignment(
            team0.outside_in,
            logical_key="outside_in|team0|area_straggler",
            area_id="area_straggler",
            phase_name="outside_in_reading",
        )
        asg_in0 = store.create_planned_assignment(
            team0.inside_out,
            logical_key="inside_out|team0|area_straggler",
            area_id="area_straggler",
            phase_name="inside_out_reading",
        )
        asg_rec0 = store.create_planned_assignment(
            team0.lead,
            logical_key="reconcile|team0|area_straggler|r0",
            area_id="area_straggler",
            phase_name="reconcile_readings",
        )
        asg_own1 = store.create_planned_assignment(
            team1.outside_in,
            logical_key="outside_in|team1|area_fast",
            area_id="area_fast",
            phase_name="outside_in_reading",
        )

        # Own-team queue priority: team1 claims its own assignment first.
        lease_own1 = store.claim_next_runnable_assignment(team1, allow_cross_team=True)
        assert lease_own1 is not None and lease_own1.assignment_id == asg_own1
        assert lease_own1.team_id == team1.team_id
        store.record_assignment_return(team1.outside_in, lease_own1.assignment_id, lease_own1.attempt_id, payload={"ok": True})
        store.finalize_assignment(
            team1.outside_in,
            lease_own1.assignment_id,
            lease_own1.attempt_id,
            lifecycle=AssignmentLifecycle.SIGNED_OFF_FINAL,
            payload={"ok": True},
        )
        store.close_area(team1.lead, "area_fast")

        # Turn-order & Lead ownership invariant: idle team1 steals inside_out_reading, never reconcile_readings.
        lease_steal_out = store.claim_next_runnable_assignment(team0.outside_in, allow_cross_team=False)
        assert lease_steal_out is not None and lease_steal_out.assignment_id == asg_out0
        lease_steal_in = store.claim_next_runnable_assignment(team1, allow_cross_team=True)
        assert lease_steal_in is not None and lease_steal_in.assignment_id == asg_in0
        assert lease_steal_in.role is Role.CLUB_INSIDE_OUT_REVIEWER
        assert lease_steal_in.participant_id == team1.inside_out.participant_id

        assert store.claim_next_runnable_assignment(team0, allow_cross_team=True) is None
        assert store.claim_next_runnable_assignment(team1, allow_cross_team=True) is None

        for tok, lease_r, direction in (
            (team0.outside_in, lease_steal_out, ReadingDirection.OUTSIDE_IN),
            (team1.inside_out, lease_steal_in, ReadingDirection.INSIDE_OUT),
        ):
            assert lease_r.attempt_id is not None
            store.record_assignment_return(tok, lease_r.assignment_id, lease_r.attempt_id, payload={"dir": direction.value})
            store.seal_reviewer_observation(
                tok,
                SealedObservation(
                    observation_id="",
                    team_id=team0.team_id,
                    area_id="area_straggler",
                    participant_id=tok.participant_id,
                    assignment_id=lease_r.assignment_id,
                    attempt_id=lease_r.attempt_id,
                    direction=direction,
                    persona="generalist",
                    prediction="pred",
                    observation_summary="summary",
                    citations=(src_a,),
                    strongest_counterevidence="none",
                    counterevidence_citations=(),
                    uncertainty_and_limits="none",
                    missing_fact=None,
                    missing_supplier=None,
                    fact_origin=FactOrigin.INDEPENDENT,
                ),
            )
            store.mark_included_in_dispatch(team0.lead, lease_r.assignment_id, lease_r.attempt_id)
            store.finalize_assignment(
                tok,
                lease_r.assignment_id,
                lease_r.attempt_id,
                lifecycle=AssignmentLifecycle.SIGNED_OFF_FINAL,
                payload={"dir": direction.value},
            )

        assert store.are_both_observations_sealed(team0.team_id, "area_straggler")
        assert store.claim_next_runnable_assignment(team1, allow_cross_team=True) is None
        rec_lease = store.claim_next_runnable_assignment(team0, allow_cross_team=False)
        assert rec_lease is not None and rec_lease.assignment_id == asg_rec0
        assert rec_lease.attempt_id is not None
        store.record_assignment_return(team0.lead, rec_lease.assignment_id, rec_lease.attempt_id, payload={"outcome": "propositions_emitted"})
        store.finalize_assignment(
            team0.lead,
            rec_lease.assignment_id,
            rec_lease.attempt_id,
            lifecycle=AssignmentLifecycle.SIGNED_OFF_FINAL,
            payload={"outcome": "propositions_emitted"},
        )

        # Concurrent cross-team stealing of 6 Embedded Blue batches across all 4 teams: zero duplicates.
        blue_ids = [
            store.create_planned_assignment(
                team0.blue,
                logical_key=f"blue|team0|area_straggler|batch{idx}",
                area_id="area_straggler",
                phase_name="embedded_blue_challenge",
            )
            for idx in range(6)
        ]

        claimed_leases: list[Any] = []
        claim_lock = threading.Lock()
        first_claims = threading.Barrier(8, timeout=20)     # one team must not finish all batches before the others start

        def _steal_loop(worker_idx: int) -> None:
            cand_team = teams[worker_idx % len(teams)]
            waited = False
            while True:
                lease_b = store.claim_next_runnable_assignment(cand_team, allow_cross_team=True)
                if not waited:
                    waited = True
                    first_claims.wait()
                if lease_b is None:
                    return
                assert lease_b.role is Role.CLUB_BLUE_CHALLENGER
                assert lease_b.attempt_id is not None
                tok_b = cand_team.token_for_role(Role.CLUB_BLUE_CHALLENGER)
                store.record_assignment_return(tok_b, lease_b.assignment_id, lease_b.attempt_id, payload={"ok": 1})
                store.finalize_assignment(
                    tok_b,
                    lease_b.assignment_id,
                    lease_b.attempt_id,
                    lifecycle=AssignmentLifecycle.SIGNED_OFF_FINAL,
                    payload={"ok": 1},
                )
                with claim_lock:
                    claimed_leases.append(lease_b)

        with ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(_steal_loop, range(8)))

        assert sorted(l.assignment_id for l in claimed_leases) == sorted(blue_ids)
        assert len(claimed_leases) == 6
        assert any(l.team_id != team0.team_id for l in claimed_leases)
        persisted = {row["assignment_id"]: row for row in store.list_assignments()}
        for bid in blue_ids:
            assert persisted[bid]["attempt_count"] == 1
            assert persisted[bid]["lifecycle"] == AssignmentLifecycle.SIGNED_OFF_FINAL.value

        store.close_area(team0.lead, "area_straggler")
        summary = store.close_session()
        assert summary["areas_closed"] == 2
        assert summary["inflight_count"] == 0


def test_club_manager_wires_inline_doc_drift_owasp_gaps_and_steals_straggler_batches(
    tmp_path: Path,
) -> None:
    from dataclasses import replace as dc_replace
    import hashlib as _hl

    from appsec_review.config.independent_club import parse_independent_club_settings
    from appsec_review.inference import ReviewModelRequest
    from appsec_review.jobs.job_independent_review_club.dissection_scope import assemble_dissection_board
    from appsec_review.jobs.job_independent_review_club.job import open_club_retrieval_core
    from appsec_review.jobs.job_independent_review_club.manager import ClubManager
    from appsec_review.retrieval import (
        EntityKind,
        EntityRecord,
        IndexBuilder,
        IndexIdentity,
        LogicalIdentity,
        SourceLocation,
        index_fingerprint,
        write_manifest,
    )
    from appsec_review.storage import canonical_json, file_sha256

    run_root = tmp_path / "runs" / "2026-12-21-0099"
    cfg_dir = run_root / "data" / "configuration"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    resolved_bytes = canonical_json(
        {"jobs": {"job_inference_security_review": {"settings": {"source_dispositions": {}}}}}
    )
    (cfg_dir / "resolved.json").write_bytes(resolved_bytes)
    rsha = _hl.sha256(resolved_bytes).hexdigest()
    (cfg_dir / "manifest.json").write_bytes(
        canonical_json(
            {
                "schema": "appsec-review/run-configuration/2",
                "resolved": {"path": "resolved.json", "sha256": rsha},
                "resolved_sha256": rsha,
            }
        )
    )

    snap = "8" * 64
    target_root = tmp_path / "target_mgr"
    rel_path = "orders/handler.py"
    manifest_rel = "orders/pyproject.toml"
    code = "\n".join(f"def op_{i}(req):\n    return req.get('k_{i}')\n" for i in range(8))
    src_file = target_root / rel_path
    src_file.parent.mkdir(parents=True, exist_ok=True)
    src_file.write_text(code, encoding="utf-8")
    (target_root / manifest_rel).write_text("[project]\nname = 'orders'\n", encoding="utf-8")

    raw = code.encode("utf-8")
    fsha = _hl.sha256(raw).hexdigest()
    loc = SourceLocation(snap, rel_path, fsha, 0, len(raw) - 1, 1, len(code.splitlines()), 1, 1, {"tool": "t"}, "exact", 1.0)
    src_lid = LogicalIdentity.derive(EntityKind.SOURCE_FILE, snap, {"path": rel_path})
    src_entities = [EntityRecord(src_lid, rel_path, rel_path, code, {"path": rel_path, "sha256": fsha}, loc)]
    comp_entities = [
        EntityRecord(
            LogicalIdentity.derive(EntityKind.COMPONENT, snap, {"component_id": "comp:orders"}),
            "comp:orders",
            "orders",
            "component orders",
            {"component_id": "comp:orders", "name": "orders", "root": "orders", "manifest": manifest_rel, "ecosystem": "python"},
            loc,
        )
    ]
    graph_entities = [
        EntityRecord(
            LogicalIdentity.derive(EntityKind.SYMBOL, snap, {"path": rel_path, "op": i}),
            f"op_{i}",
            f"op_{i}",
            f"def op_{i}",
            {"kind": "function", "scope": {"scope_id": "py:orders"}},
            loc,
        )
        for i in range(8)
    ]
    drift_entities = [
        EntityRecord(
            LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, snap, {"drift": 1}),
            "drift:orders",
            "missing_auth_middleware",
            "missing auth",
            {
                "fact_type": "doc_drift",
                "subject_identity": src_lid.value,
                "subject_path": rel_path,
                "result": {
                    "drift_kind": "missing_auth_middleware",
                    "handler_path": rel_path,
                    "route": "/api/orders",
                    "method": "POST",
                    "summary": "Spec requires auth middleware on /api/orders.",
                },
            },
            loc,
        )
    ]
    ctrl_entities = [
        EntityRecord(
            LogicalIdentity.derive(EntityKind.PRECOMPUTED_FACT, snap, {"owasp": 1}),
            "ctrl:orders",
            "owasp-asvs:V4.1.1",
            "V4.1.1 not_satisfied",
            {
                "fact_type": "control_assessment",
                "subject_identity": src_lid.value,
                "result": {
                    "assessment_mode": "assessment", "applicability": "applicable", "verification_status": "independently_assessed",
                    "production_eligible": True,
                    "control_identity": "owasp-asvs:V4.1.1",
                    "asvs_id": "V4.1.1",
                    "component_id": "comp:orders",
                    "control_status": "not_satisfied",
                    "unresolved_evidence": 0,
                    "cwes": ["CWE-862"],
                    "summary": "Missing server-side authorization check on orders endpoint.",
                    "evidence": [
                        {
                            "resolved": True,
                            "source_identity": src_lid.value,
                            "locator": {"kind": "source", "path": rel_path, "lines": [1, 10]},
                        }
                    ],
                },
            },
            None,
        )
    ]

    shards: list[IndexIdentity] = []
    for name, sid, producer_meta, ents in (
        ("source", "src", {"job": "job_source_indexing"}, src_entities),
        ("graph", "gr", {"job": "job_code_graph_index"}, graph_entities),
        ("components", "comp", {"job": "job_component_inventory"}, comp_entities),
        ("precomputed", "doc_ctrl", {"job": "job_document_issue_analysis", "query_set": "document_context"}, drift_entities),
        ("precomputed", "ctrl_ev", {"job": "job_owasp_control_assessment", "query_set": "control_evidence"}, ctrl_entities),
    ):
        fp = index_fingerprint(
            name=name,
            target_snapshot=snap,
            producer_artifacts=[{"shard": sid}],
            tool_identity=producer_meta,
            parser_identity="test/1",
            normalizer_identity="test/1",
            mapping_identity="test/1",
        )
        db_path = run_root / "data" / "indices" / name / sid / f"{fp}.sqlite"
        builder = IndexBuilder(db_path, name=name, fingerprint=fp, target_snapshot=snap, shard_id=sid)
        for ent in ents:
            builder.add_entity(ent)
        builder.add_coverage(f"{name}:{sid}", "complete", None)
        sha = builder.build()
        shards.append(
            IndexIdentity(
                name,
                "appsec-review/retrieval-index/2",
                sha,
                fp,
                db_path.relative_to(run_root).as_posix(),
                producer_meta,
                (),
                sid,
            )
        )

    manifest_path = run_root / "data" / "indices" / "manifests" / "accepted.json"
    write_manifest(
        manifest_path,
        run_id=run_root.name,
        target_snapshot=snap,
        target_root=target_root,
        indexes=tuple(shards),
    )
    msha = file_sha256(manifest_path)

    base_raw = toml_document(ROOT / "appsec-review.toml")["jobs"]["job_independent_review_club"]["settings"]
    settings = dc_replace(
        parse_independent_club_settings(base_raw),
        teams=3,
        max_areas_per_run=1,
        max_concurrent_inflight_calls=4,
        max_reanalysis_bounces=0,
    )
    scope = assemble_dissection_board(run_root=run_root, manifest_path=manifest_path, manifest_sha256=msha, max_areas=4)
    assert scope.leaked_sast_fields == ()

    seen_reader_inputs: list[dict[str, Any]] = []
    seen_lock = threading.Lock()

    def _mock_infer(req: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        del timeout_seconds
        task_name = str(req.task_input.get("task") or "")
        inner = dict(req.task_input.get("input") or {})
        area_ents = inner.get("area_entities") or []
        sym_labels = [e["label"] for e in area_ents if e.get("kind") == "symbol"]
        sym0 = sym_labels[0] if sym_labels else "A1"

        if req.role == "club_team_lead" and task_name == "select_and_frame_area":
            aid = inner["available_areas"][0]["area_id"]
            payload: dict[str, Any] = {
                "schema": "appsec-review/club-lead-selection/1",
                "area_id": aid,
                "selection_reason": "Primary first-party orders API.",
                "outside_in_question": "What auth contracts apply?",
                "inside_out_question": "How are handlers guarded?",
                "shared_boundaries_noted": [],
            }
        elif req.role in {"club_outside_in_reviewer", "club_inside_out_reviewer"}:
            with seen_lock:
                seen_reader_inputs.append(inner)
            direction = "outside_in" if req.role == "club_outside_in_reviewer" else "inside_out"
            payload = {
                "schema": "appsec-review/club-reviewer-observation/1",
                "direction": direction,
                "prediction": "Auth check missing on order handlers.",
                "observation_summary": "Handlers execute without bearer middleware.",
                "citations": [sym0],
                "strongest_counterevidence": "None observed in module.",
                "counterevidence_citations": [],
                "uncertainty_and_limits": "Upstream gateway not in module.",
                "missing_fact": None,
                "missing_supplier": None,
            }
        elif req.role == "club_team_lead":
            props = [
                {
                    "neutral_predicate": f"op_{i} processes request without authorization check.",
                    "security_predicate": "authz_bypass",
                    "cwe_id": "CWE-862",
                    "affected_entities": [sym_labels[i % len(sym_labels)] if sym_labels else sym0],
                    "citations": [sym_labels[i % len(sym_labels)] if sym_labels else sym0],
                    "lead_position": "disagrees_proceed",
                }
                for i in range(8)
            ]
            payload = {
                "schema": "appsec-review/club-lead-reconciliation/1",
                "outcome": "propositions_emitted",
                "reconciliation_summary": "8 unauthenticated order operations identified.",
                "propositions": props,
                "cross_team_questions": [],
                "followup_requests": [],
            }
        else:
            batch_props = inner.get("propositions") or []
            payload = {
                "schema": "appsec-review/club-blue-challenge/1",
                "challenges": [
                    {
                        "proposition_index": int(bp["proposition_index"]),
                        "disposition": "unresolved",
                        "scope_critique": "No dominating auth middleware in module slice.",
                        "alternative_explanation": "Gateway could enforce auth upstream.",
                        "citations": list(bp["citations"])[:1] or [sym0],
                    }
                    for bp in batch_props
                ],
            }
        return ModelResult({"schema": TURN_SCHEMA, "action": "final", "result": payload}, 200, 80)

    attempt_root = tmp_path / "club_attempt"
    attempt_root.mkdir(parents=True, exist_ok=True)
    core = open_club_retrieval_core(
        run_root,
        manifest_path=manifest_path,
        manifest_sha256=msha,
        selection=scope.index_selection,
        read_view_sha256=scope.read_view_sha256,
    )
    try:
        mgr = ClubManager(
            run_id=run_root.name,
            attempt_id="attempt_0001",
            attempt_root=attempt_root,
            run_root=run_root,
            repository_root=ROOT,
            scope=scope,
            settings=settings,
            core=core,
            infer=_mock_infer,
            retry_backoff_seconds=(),
        )
        res = mgr.run()
    finally:
        core.close()

    assert res.accounting.sast_blind is True
    assert res.accounting.leaked_sast_fields == ()
    assert res.accounting.areas_closed == 1
    assert len(res.blue_challenges) == 8
    assert seen_reader_inputs
    for r_in in seen_reader_inputs:
        assert audit_sast_blind_read_view(r_in) == ()
        assert r_in.get("module_doc_drift_facts")
        assert r_in.get("module_owasp_control_gaps")


@pytest.mark.parametrize("path_kind, start", [
    (None, "caller"), ("calls", "caller"), ("returns_first", "path_start"), ("unproven_flow", "path_start")])
def test_only_a_path_of_calls_names_a_caller(path_kind: str | None, start: str) -> None:
    core = _CountingBlindTestCore()
    hop = {"step_index": 0, "source_name": "collect", "target_name": "render", "edge_kind": "TAINT_STEP",
           "flow_direction": "return"}
    core.query_code_graph = lambda **_: {"status": "ok", "results": []}  # type: ignore[method-assign]
    core.query_call_paths = lambda **_: {"status": "ok", "results": [  # type: ignore[method-assign]
        {"source_name": "collect", "sink_name": "render", "hops": [hop], **({"path_kind": path_kind} if path_kind else {})}]}
    _, edges = lookup_sast_blind_caller_entities(core, (core.sink_sym_a,))

    found = [edge for edge in edges if isinstance(edge.get("hops"), list)]
    assert found
    for edge in found:
        assert edge[start] == "collect" and ("caller" in edge) == (start == "caller")
        assert edge["hops"][0]["flow_direction"] == "return"
    assert any("no caller was found" in str(edge) for edge in edges) == (start != "caller")


def test_inline_boundary_context_takes_each_files_best_boundary_and_bounds_shared_names(monkeypatch) -> None:
    from appsec_review.jobs.job_independent_review_club import manager

    asked: list[dict[str, Any]] = []

    class _Core:
        def query_threat_boundaries(self, **filters: Any) -> dict[str, Any]:
            asked.append(filters)
            names = ([filters["boundary_id"]] if "boundary_id" in filters
                     else [f"best:{filters['path']}", *(f"wide{i}" for i in range(5))])
            return {"results": [{"name": name, "payload": {"result": {"boundary_id": name}}} for name in names]}

    monkeypatch.setattr(manager, "bind_cell_core", lambda core, **_kwargs: core)
    paths = [f"src/f{i}.c" for i in range(7)]
    names = [item["name"] for item in manager.build_inline_dfd_threat_context(_Core(), paths, ())]
    assert names == [*(f"best:{path}" for path in paths), "wide0"]
    names = [item["name"] for item in manager.build_inline_dfd_threat_context(_Core(), (), ("tb:edge", "dfd:x"))]
    assert names == ["tb:edge"] and asked[-1] == {"boundary_id": "tb:edge", "limit": 1}

    shown = manager._shown_shared_boundaries([*(f"dfd:{i}" for i in range(40)), "tb:edge"])
    assert shown["shared_boundaries"][0] == "tb:edge" and len(shown["shared_boundaries"]) == 32
    assert shown["shared_boundaries_omitted"] == 9
