"""Focused unit regressions for MCP and review tool-catalog cross-parameter schema contracts."""
from __future__ import annotations

from dataclasses import replace
import json
from pathlib import Path

import pytest

from appsec_review.graph.contract import (
    DEPTH_MODES,
    MAX_TOOL_DEPTH,
    MODE_SUBJECT_KINDS,
    QUERY_CODE_GRAPH,
    SINK_CLASS_MODES,
    SOURCE_CLASS_MODES,
    Mode,
)
from appsec_review.guidance.cards import (
    REVIEW_SELECTORS,
    catalog_digest,
    review_tool_catalog,
    verify_card,
)
from appsec_review.guidance.fragments import GuidanceError
from appsec_review.inference import ReviewModelRequest
from appsec_review.inference.request import review_prompt, review_user_text
from appsec_review.mcp.schema import TOOLS
from appsec_review.retrieval.core import RetrievalCore
from appsec_review.retrieval.graph import request_error as graph_request_error
from appsec_review.review.capability import (
    AuthorityDenied,
    Authorized,
    CellCapability,
    IN_PROCESS_TOOLS,
    SCANNER_BLIND_FORBIDDEN_TOOLS,
)
from appsec_review.review.models import Role

ROOT = Path(__file__).resolve().parents[3]
SYMBOL_ID = "asr:symbol:" + "1" * 64
SOURCE_FILE_ID = "asr:source_file:" + "2" * 64
SINK_SITE_ID = "asr:sink_site:" + "3" * 64
ENTRY_POINT_ID = "asr:entry_point:" + "4" * 64
OBS_ID = "asr:tool_observation:" + "5" * 64


def _mcp_by_name() -> dict[str, dict]:
    return {tool["name"]: tool for tool in TOOLS}


def _issue_capability(*, scanner_blind: bool = False, tools: tuple[str, ...] = ("find", "query_code_graph")) -> CellCapability:
    indexes = ("source", "graph") if scanner_blind else ("source", "graph", "observations")
    entities = (SYMBOL_ID, SOURCE_FILE_ID, SINK_SITE_ID, ENTRY_POINT_ID)
    if not scanner_blind:
        entities = (*entities, OBS_ID)
    return CellCapability.issue(
        run_id="2026-12-15-0001",
        manifest_sha256="a" * 64,
        package_id="pkg-verifier-1",
        package_sha256="b" * 64,
        role=Role.INDEPENDENT_VERIFIER,
        round=1,
        tools=tools,
        indexes=indexes,
        entities=entities,
        graph_scopes=("scope-cpp-main",),
        max_queries=6,
        max_turns=4,
        page_size=20,
        max_depth=3,
        max_result_bytes=16384,
        scanner_blind=scanner_blind,
    )


def _assert_graph_contract_text(text: str, *, allow_sarif_path: bool) -> None:
    assert "callers" in text and "callees" in text and "summary" in text
    assert "asr:symbol" in text
    assert "guards" in text and "ranges" in text
    assert "asr:sink_site" in text
    assert 'mode="sinks"' in text
    assert "paths" in text and "entry_point" in text
    assert "sinks" in text and "entry_points" in text
    assert "component" in text and "review_unit" in text
    assert "depth" in text and ("callers and callees" in text or "only on callers/callees" in text)
    assert "sink_class" in text and ("sinks and paths" in text or "sinks/paths" in text)
    assert "source_class" in text and ("entry_points and paths" in text or "entry_points/paths" in text)
    if allow_sarif_path:
        assert "sarif_path" in text and "tool_observation" in text
    else:
        assert "sarif_path" not in text
        assert "tool_observation" not in text


def test_mcp_schema_and_review_tool_catalog_surface_graph_and_find_contracts() -> None:
    mcp_tools = _mcp_by_name()
    mcp_graph = mcp_tools[QUERY_CODE_GRAPH]
    mcp_find = mcp_tools["find"]

    _assert_graph_contract_text(mcp_graph["description"], allow_sarif_path=True)
    assert f"max {MAX_TOOL_DEPTH}" in mcp_graph["description"]
    assert "omit depth on all other modes" in mcp_graph["description"]

    for filter_key in ("identity", "kind", "name", "path", "locator"):
        assert filter_key in mcp_find["description"]
    assert "At least one filter" in mcp_find["description"]

    review_entries = {
        entry["name"]: entry
        for entry in review_tool_catalog(["query_code_graph", "find"])
    }
    assert set(review_entries) == {"find", "query_code_graph"}
    _assert_graph_contract_text(review_entries["query_code_graph"]["description"], allow_sarif_path=True)
    assert review_entries["query_code_graph"]["parameters"]["properties"]["mode"]["enum"] == [
        mode.value for mode in Mode
    ]

    find_desc = review_entries["find"]["description"]
    for filter_key in ("identity", "kind", "name", "path", "locator"):
        assert filter_key in find_desc
    assert "locator" in review_entries["find"]["parameters"]["properties"]
    assert "At least one filter" in find_desc


def test_graph_contract_matches_runtime_validator_and_prevents_turn1_schema_violations() -> None:
    assert {mode.value for mode in DEPTH_MODES} == {"callers", "callees"}
    assert {mode.value for mode in SINK_CLASS_MODES} == {"sinks", "paths"}
    assert {mode.value for mode in SOURCE_CLASS_MODES} == {"entry_points", "paths"}
    assert {kind.value for kind in MODE_SUBJECT_KINDS[Mode.GUARDS]} == {"sink_site"}
    assert {kind.value for kind in MODE_SUBJECT_KINDS[Mode.RANGES]} == {"sink_site"}
    assert {kind.value for kind in MODE_SUBJECT_KINDS[Mode.CALLERS]} == {"symbol"}
    assert {kind.value for kind in MODE_SUBJECT_KINDS[Mode.CALLEES]} == {"symbol"}
    assert {kind.value for kind in MODE_SUBJECT_KINDS[Mode.SUMMARY]} == {"symbol"}
    assert {kind.value for kind in MODE_SUBJECT_KINDS[Mode.SARIF_PATH]} == {"tool_observation"}

    blind_cap = _issue_capability(scanner_blind=True)
    invalid_requests = (
        {"mode": "guards", "subject": SYMBOL_ID},
        {"mode": "ranges", "subject": SOURCE_FILE_ID},
        {"mode": "sinks", "subject": SYMBOL_ID, "depth": 1},
        {"mode": "paths", "subject": SINK_SITE_ID, "depth": 1},
        {"mode": "guards", "subject": SINK_SITE_ID, "sink_class": "memory_write"},
        {"mode": "sinks", "subject": SYMBOL_ID, "source_class": "remote"},
    )
    for bad_params in invalid_requests:
        assert graph_request_error(bad_params) is not None
        decision = blind_cap.authorize({"tool": QUERY_CODE_GRAPH, "parameters": bad_params})
        assert isinstance(decision, AuthorityDenied)
        assert decision.code == "schema_violation"

    valid_requests = (
        {"mode": "sinks", "subject": SYMBOL_ID, "sink_class": "memory_write"},
        {"mode": "sinks", "subject": SOURCE_FILE_ID},
        {"mode": "guards", "subject": SINK_SITE_ID},
        {"mode": "ranges", "subject": SINK_SITE_ID},
        {"mode": "paths", "subject": SINK_SITE_ID, "sink_class": "memory_write", "source_class": "remote"},
        {"mode": "callers", "subject": SYMBOL_ID, "depth": 2},
        {"mode": "callees", "subject": SYMBOL_ID, "depth": 3},
        {"mode": "summary", "subject": SYMBOL_ID},
    )
    for good_params in valid_requests:
        assert graph_request_error(good_params) is None
        decision = blind_cap.authorize({"tool": QUERY_CODE_GRAPH, "parameters": good_params})
        assert isinstance(decision, Authorized)

    # Filterless find({}, {"limit": 20}, {"indexes": ["source"]}) is rejected by RetrievalCore.find.
    dummy_core = object.__new__(RetrievalCore)
    for empty_kwargs in ({}, {"limit": 20}, {"indexes": ["source"], "limit": 10}):
        with pytest.raises(ValueError, match="at least one structured filter"):
            RetrievalCore.find(dummy_core, **empty_kwargs)


def test_scanner_blind_catalog_strips_sarif_path_and_tool_observation_across_turns() -> None:
    blind_direct = {
        entry["name"]: entry
        for entry in review_tool_catalog(
            ["query_code_graph", "find", "query_codeql_neighborhood", "resolve_evidence"],
            scanner_blind=True,
        )
    }
    _assert_graph_contract_text(blind_direct["query_code_graph"]["description"], allow_sarif_path=False)
    blind_modes = blind_direct["query_code_graph"]["parameters"]["properties"]["mode"]["enum"]
    assert "sarif_path" not in blind_modes
    assert set(blind_modes) == {mode.value for mode in Mode if mode is not Mode.SARIF_PATH}
    assert "observation" not in blind_direct["query_codeql_neighborhood"]["parameters"]["properties"]
    assert "observation" not in blind_direct["query_codeql_neighborhood"]["description"]
    assert "observation" not in blind_direct["resolve_evidence"]["description"]

    # Full IN_PROCESS_TOOLS projection in scanner-blind mode drops forbidden scanner tools and all observation terms.
    all_blind = review_tool_catalog(sorted(IN_PROCESS_TOOLS), scanner_blind=True)
    all_blind_names = {entry["name"] for entry in all_blind}
    assert not (all_blind_names & SCANNER_BLIND_FORBIDDEN_TOOLS)
    serialized_blind = json.dumps(all_blind)
    assert "sarif_path" not in serialized_blind
    assert "tool_observation" not in serialized_blind

    # Capability-driven scanner_blind=True matches explicit scanner_blind=True on Turn 1 and Turn 2+.
    cap = _issue_capability(
        scanner_blind=True,
        tools=("expand", "find", "query_code_graph", "query_codeql_neighborhood", "resolve_evidence"),
    )
    grant = cap.public_view()
    assert grant["scanner_blind"] is True
    cap_catalog = review_tool_catalog(cap.tools, capability=grant)
    assert cap_catalog == review_tool_catalog(cap.tools, scanner_blind=True)

    task_input = {
        "capability": grant,
        "turn_protocol": {"tool_catalog": cap_catalog},
        "artifact_admission": {},
    }
    turn1_req = ReviewModelRequest(
        "appsec-review/worker-turn/1",
        cap.role.value,
        "generalist",
        "generic",
        "4" * 64,
        "guidance",
        task_input,
        (),
        "copilot-sdk",
        "fixture",
        "high",
        32000,
        8000,
    )
    card = verify_card(turn1_req.capability_artifact_card)
    turn1_wire = review_user_text(turn1_req)
    assert "sarif_path" not in turn1_wire
    assert "tool_observation" not in turn1_wire

    turn2_req = replace(
        turn1_req,
        transcript=({"from": "application", "remaining_queries": 5, "remaining_turns": 3, "final_required": False},),
        task_input={
            **task_input,
            "artifact_admission": {"previous_catalog_sha256": catalog_digest(cap_catalog)},
        },
    )
    turn2_prompt = review_prompt(turn2_req, include_guidance=False)
    assert turn2_prompt["task_input"]["turn_protocol"]["catalog_format"] == "typed_signatures"
    sigs = {sig["name"]: sig for sig in turn2_prompt["task_input"]["turn_protocol"]["tool_catalog"]}
    assert "sarif_path" not in sigs["query_code_graph"]["fields"]["mode"]
    _assert_graph_contract_text(sigs["query_code_graph"]["selectors"], allow_sarif_path=False)
    assert "identity" in sigs["find"]["selectors"] and "locator" in sigs["find"]["selectors"]
    assert REVIEW_SELECTORS["find"] == sigs["find"]["selectors"]
    assert REVIEW_SELECTORS["query_code_graph"] == sigs["query_code_graph"]["selectors"]
    assert card["catalog_sha256"] == catalog_digest(cap_catalog)


def test_scanner_blind_catalog_mismatch_or_bad_flag_fails_closed() -> None:
    cap = _issue_capability(scanner_blind=True)
    grant = cap.public_view()

    with pytest.raises(GuidanceError, match="invalid scanner_blind"):
        review_tool_catalog(["find"], scanner_blind="true")  # type: ignore[arg-type]

    with pytest.raises(GuidanceError, match="scanner-blind capability"):
        review_tool_catalog(["find", "query_code_graph"], capability=grant, scanner_blind=False)

    # Advertising a non-blind query_code_graph catalog to a scanner-blind capability fails request_card validation.
    unblinded_catalog = review_tool_catalog(cap.tools)
    with pytest.raises(GuidanceError, match="differs from the exact tool catalog"):
        ReviewModelRequest(
            "appsec-review/worker-turn/1",
            cap.role.value,
            "generalist",
            "generic",
            "4" * 64,
            "guidance",
            {"capability": grant, "turn_protocol": {"tool_catalog": unblinded_catalog}, "artifact_admission": {}},
            (),
            "offline",
            "fixture",
            "high",
            32000,
            8000,
        )

    # Reviewer-directory lookup_page_size mode populates selectors for find, query_code_graph, and blind neighborhood.
    bounded = {
        entry["name"]: entry
        for entry in review_tool_catalog(
            ["find", "query_code_graph", "query_codeql_neighborhood"],
            capability=grant,
            lookup_page_size=10,
        )
    }
    assert bounded["find"]["selectors"] == REVIEW_SELECTORS["find"]
    assert bounded["query_code_graph"]["selectors"] == REVIEW_SELECTORS["query_code_graph"]
    assert bounded["query_codeql_neighborhood"]["selectors"] == "database plus exactly one of seed, symbol"
    assert bounded["query_code_graph"]["parameters"]["properties"]["depth"]["maximum"] == cap.max_depth


def test_published_mcp_catalog_and_worker_turn_schema_remain_in_sync() -> None:
    from scripts.documentation import worker_turn_schema

    published = json.loads((ROOT / "docs" / "schemas" / "retrieval-mcp-tools.json").read_text(encoding="utf-8"))
    assert published["tools"] == [
        {
            "name": tool["name"],
            "required": list(tool["inputSchema"].get("required", [])),
            "properties": list(tool["inputSchema"]["properties"]),
        }
        for tool in TOOLS
    ]

    checked_in_turn = json.loads(
        (ROOT / "docs" / "schemas" / "inference-security-review" / "worker-turn.schema.json").read_text(encoding="utf-8")
    )
    assert checked_in_turn == worker_turn_schema()
