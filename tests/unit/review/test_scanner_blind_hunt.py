"""Focused unit tests for Plan 2 Chunk 2: scanner-blind hunt, fixed unit selection, and capability enforcement."""
from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.review.capability import CAPABILITY_SCHEMA, CellCapability
from appsec_review.review.identity import sha256_hex
from appsec_review.review.models import IntegrityError, Role
from appsec_review.review.cell_retrieval import (
    adapt_graph_request,
    corrected_shape,
    expand_plan,
    filter_graph_rows,
    related_identities,
)
from appsec_review.review.dispositions import FIRST_PARTY
from appsec_review.review.hunt_plan import (
    ARTIFACT_SCHEMA,
    HuntCohort,
    build_brief,
    build_hunt_scope_accounting,
    gather_inputs,
    select_units,
    selection_from_document,
)
from appsec_review.review.hunt_plan_settings import BriefBounds
from appsec_review.review.lead_families import Lead
from appsec_review.review.ranking import RankWeights
from appsec_review.review.package_view import (
    UNIT_CONTEXT_FILE,
    ViewLimits,
    audit_scanner_blind_leakage,
    build_package_view,
    build_view,
    file_bytes,
)
from appsec_review.review.units import (
    ReviewUnit,
    Signal,
    rank_units,
    resolve_configured_hunt_units,
    select_hunts,
)

RUN_ID = "2026-12-04-0001"
MANIFEST_SHA = "1" * 64
PACKAGE_SHA = "2" * 64
FILE_SHA = "3" * 64
OBS_ID_A = "asr:tool_observation:" + "a" * 64
OBS_ID_B = "asr:tool_observation:" + "b" * 64
SRC_ID = "asr:source_file:" + "c" * 64
SYM_ID = "asr:symbol:" + "d" * 64
SINK_ID = "asr:sink_site:" + "e" * 64
ENTRY_ID = "asr:entry_point:" + "f" * 64
TAG_ID = "asr:tag_assignment:" + "9" * 64
CBMC_ID = "asr:review_signal:" + "8" * 64


def _make_lead(obs_id: str, path: str, line: int, *, scanner: str = "semgrep", family: str = "source_sast") -> Lead:
    return Lead(
        observation_id=obs_id,
        family=family,
        scanner=scanner,
        rule_id=f"{scanner}.rule.1",
        native_severity="ERROR",
        reported_severity="high",
        severity_basis="reported",
        message="tainted command execution",
        rule_cwe=("CWE-78",),
        path=path,
        start_line=line,
        location_exact=True,
        shard_name="source_sast",
        shard_id="semgrep",
        shard_sha256="7" * 64,
        suppression_status="active",
    )


def _make_unit(
    key: str,
    path: str,
    *,
    lps: int,
    lead_points: int = 0,
    leads: tuple[Lead, ...] = (),
) -> ReviewUnit:
    signals = (
        Signal("lps", lps, None),
        Signal("hotspot", 100, None),
        Signal("lead_hints", lead_points, None),
        Signal("tag_density", 50, None),
        Signal("facets", 50, None),
        Signal("sii", 0, None),
        Signal("epss", 0, None),
        Signal("kev", 0, None),
    )
    return ReviewUnit(
        key=key,
        component_id="comp-core",
        trust_boundary_id=None,
        build_unit_id="bu-main",
        range_label="r0000",
        paths=(path,),
        source_ids=(SRC_ID,),
        leads=leads,
        context=(),
        signals=signals,
        operation=None,
    )


def test_capability_hash_stability_when_not_scanner_blind_and_change_when_blind() -> None:
    kwargs: dict[str, Any] = {
        "run_id": RUN_ID,
        "manifest_sha256": MANIFEST_SHA,
        "package_id": "pkg-hunt-01",
        "package_sha256": PACKAGE_SHA,
        "role": Role.RED_TEAM_ANALYST,
        "round": 0,
        "tools": ("search", "find", "read_excerpt", "query_code_graph"),
        "indexes": ("source", "inventory", "graph"),
        "entities": (SRC_ID, SYM_ID),
        "entity_prefixes": ("asr:sink_site:",),
        "graph_scopes": ("scope-c",),
        "max_queries": 3,
        "max_turns": 4,
        "page_size": 10,
        "max_depth": 3,
        "max_result_bytes": 8192,
    }
    cap_default = CellCapability.issue(**kwargs)
    cap_false = CellCapability.issue(**kwargs, scanner_blind=False)

    expected_legacy_body = {
        "schema": CAPABILITY_SCHEMA,
        "run_id": RUN_ID,
        "manifest_sha256": MANIFEST_SHA,
        "package_id": "pkg-hunt-01",
        "package_sha256": PACKAGE_SHA,
        "role": Role.RED_TEAM_ANALYST.value,
        "round": 0,
        "tools": ["find", "query_code_graph", "read_excerpt", "search"],
        "indexes": ["graph", "inventory", "source"],
        "entities": sorted([SRC_ID, SYM_ID]),
        "entity_prefixes": ["asr:sink_site:"],
        "graph_scopes": ["scope-c"],
        "max_queries": 3,
        "max_turns": 4,
        "page_size": 10,
        "max_depth": 3,
        "max_result_bytes": 8192,
    }
    legacy_sha = sha256_hex(expected_legacy_body)

    assert "scanner_blind" not in cap_default.body()
    assert "scanner_blind" not in cap_default.semantic_body()
    assert "scanner_blind" not in cap_default.public_view()
    assert cap_default.body() == expected_legacy_body
    assert cap_default.capability_sha256 == legacy_sha
    assert cap_false.capability_sha256 == legacy_sha

    cap_blind = CellCapability.issue(**kwargs, scanner_blind=True)
    assert cap_blind.scanner_blind is True
    assert cap_blind.body()["scanner_blind"] is True
    assert cap_blind.semantic_body()["scanner_blind"] is True
    assert cap_blind.public_view()["scanner_blind"] is True
    assert cap_blind.capability_sha256 != cap_default.capability_sha256

    assert CellCapability.from_json(cap_default.to_json()) == cap_default
    assert CellCapability.from_json(cap_blind.to_json()) == cap_blind

    tampered = cap_blind.to_json()
    tampered["scanner_blind"] = False
    with pytest.raises(IntegrityError, match="hash check"):
        CellCapability.from_json(tampered)


@pytest.mark.parametrize(
    ("extra_kwargs", "expected_match"),
    [
        ({"indexes": ("source", "observations")}, "observations"),
        ({"tools": ("read_excerpt", "query_observations")}, "query_observations"),
        ({"tools": ("read_excerpt", "query_codeql")}, "query_codeql"),
        ({"entities": (SRC_ID, OBS_ID_A)}, "tool_observation"),
        ({"entity_prefixes": ("asr:tool_observation:",)}, "tool_observation"),
        ({"entity_prefixes": ("asr:",)}, "tool_observation"),
    ],
)
def test_scanner_blind_capability_issue_rejects_scanner_grants(
    extra_kwargs: dict[str, Any], expected_match: str
) -> None:
    base_kwargs: dict[str, Any] = {
        "run_id": RUN_ID,
        "manifest_sha256": MANIFEST_SHA,
        "package_id": "pkg-hunt-01",
        "package_sha256": PACKAGE_SHA,
        "role": Role.RED_TEAM_ANALYST,
        "round": 0,
        "indexes": ("source", "inventory"),
        "tools": ("read_excerpt", "find"),
        "entities": (SRC_ID,),
        "max_queries": 3,
        "max_turns": 4,
        "page_size": 10,
        "max_depth": 3,
        "scanner_blind": True,
    }
    base_kwargs.update(extra_kwargs)
    with pytest.raises(ValueError, match=expected_match):
        CellCapability.issue(**base_kwargs)


def test_scanner_blind_capability_and_cell_retrieval_fail_closed() -> None:
    common_kwargs: dict[str, Any] = {
        "run_id": RUN_ID,
        "manifest_sha256": MANIFEST_SHA,
        "package_id": "pkg-blind-02",
        "package_sha256": PACKAGE_SHA,
        "role": Role.RED_TEAM_ANALYST,
        "round": 0,
        "indexes": ("source", "inventory", "graph"),
        "tools": ("read_excerpt", "find", "query_code_graph"),
        "entities": (SRC_ID, SYM_ID, SINK_ID),
        "entity_prefixes": ("asr:symbol:", "asr:sink_site:"),
        "graph_scopes": ("scope-c",),
        "max_queries": 5,
        "max_turns": 4,
        "page_size": 10,
        "max_depth": 3,
    }
    cap_non_blind = CellCapability.issue(**common_kwargs, scanner_blind=False)
    cap = CellCapability.issue(**common_kwargs, scanner_blind=True)

    assert cap.entity_in_scope(SYM_ID) is True
    assert cap.entity_in_scope(OBS_ID_A) is False

    valid_sink_row = {
        "index": "graph",
        "kind": "sink_site",
        "identity": SINK_ID,
        "payload": {"scope": {"scope_id": "scope-c"}},
    }
    obs_graph_row = {
        "index": "graph",
        "kind": "tool_observation",
        "identity": OBS_ID_A,
        "payload": {"scope": {"scope_id": "scope-c"}},
    }
    assert cap_non_blind.graph_row_in_scope(obs_graph_row) is True
    assert cap.graph_row_in_scope(valid_sink_row) is True
    assert cap.graph_row_in_scope(obs_graph_row) is False
    assert cap.graph_row_in_scope({**valid_sink_row, "entity_id": OBS_ID_A}) is False
    assert cap.graph_row_in_scope({**valid_sink_row, "id": OBS_ID_B}) is False

    denied_obs = cap.authorize("query_observations", {"limit": 5})
    assert denied_obs.allowed is False and denied_obs.code == "tool_not_granted"

    denied_codeql = cap.authorize("query_codeql", {"limit": 5})
    assert denied_codeql.allowed is False and denied_codeql.code == "tool_not_granted"

    denied_entity = cap.authorize("find", {"identity": OBS_ID_A})
    assert denied_entity.allowed is False and denied_entity.code == "entity_out_of_scope"

    denied_kind = cap.authorize({"tool": "find", "parameters": {"kind": "tool_observation"}})
    assert denied_kind.allowed is False and denied_kind.code == "entity_out_of_scope"

    denied_index = cap.authorize({"tool": "find", "parameters": {"indexes": ["observations"]}})
    assert denied_index.allowed is False and denied_index.code == "index_not_granted"

    allowed_source = cap.authorize("read_excerpt", {"identity": SRC_ID})
    assert allowed_source.allowed is True

    obs_entity = {"kind": "tool_observation", "payload": {"result": {"enclosing_function": {"symbol": SYM_ID}}}}
    assert related_identities(obs_entity, capability=cap) == []
    sink_to_sym = {"kind": "sink_site", "payload": {"result": {"enclosing_function": {"symbol": SYM_ID}}}}
    sink_to_obs = {"kind": "sink_site", "payload": {"result": {"enclosing_function": {"symbol": OBS_ID_A}}}}
    assert related_identities(sink_to_sym, capability=cap) == [SYM_ID]
    assert related_identities(sink_to_obs, capability=cap) == []

    assert expand_plan(OBS_ID_A, max_depth=3, capability=cap_non_blind) != []
    assert expand_plan(OBS_ID_A, max_depth=3, capability=cap) == []
    calls_sym = expand_plan(SYM_ID, max_depth=3, capability=cap)
    assert calls_sym and all(tool not in {"query_observations", "query_codeql"} for tool, _params in calls_sym)

    shape_obs = corrected_shape(
        {"tool": "query_observations", "parameters": {"bad": 1}},
        "schema_violation",
        (*cap.tools, "query_observations", "query_codeql"),
        capability=cap,
    )
    assert "query_observations" not in shape_obs["use_one_of"]
    assert "query_codeql" not in shape_obs["use_one_of"]

    class _GraphMapCore:
        def find(self, **kwargs: Any) -> dict[str, Any]:
            if kwargs.get("identity") == OBS_ID_A:
                return {"results": [{"identity": OBS_ID_A, "kind": "tool_observation", "location": {"path": "src/exec.c", "start_line": 12}}]}
            if kwargs.get("kind") == "sink_site":
                return {"results": [{"identity": SINK_ID, "kind": "sink_site", "location": {"path": "src/exec.c", "start_line": 12}}]}
            return {"results": []}

    obs_graph_req = {"tool": "query_code_graph", "parameters": {"mode": "guards", "subject": OBS_ID_A}}
    adapted_non_blind, notes_non_blind = adapt_graph_request(_GraphMapCore(), obs_graph_req, capability=cap_non_blind)
    assert adapted_non_blind["parameters"]["subject"] == SINK_ID and notes_non_blind

    adapted_blind, notes_blind = adapt_graph_request(_GraphMapCore(), obs_graph_req, capability=cap)
    assert adapted_blind == obs_graph_req and notes_blind == []

    filtered_rows = filter_graph_rows(
        [
            valid_sink_row,
            obs_graph_row,
            {**valid_sink_row, "entity_id": OBS_ID_A},
        ],
        capability=cap,
    )
    assert filtered_rows == [valid_sink_row]


def test_scanner_blind_ranking_ignores_leads_and_fixed_unit_keys_preserve_exact_order() -> None:
    lead_a = _make_lead(OBS_ID_A, "src/low_structural.c", 15, scanner="semgrep")
    lead_b = _make_lead(OBS_ID_B, "src/low_structural.c", 18, scanner="codeql")

    unit_structural = _make_unit("unit-structural", "src/high_structural.c", lps=600, lead_points=0, leads=())
    unit_scanner_boosted = _make_unit(
        "unit-scanner",
        "src/low_structural.c",
        lps=300,
        lead_points=500,
        leads=(lead_a, lead_b),
    )
    unit_third = _make_unit("unit-third", "src/mid_structural.c", lps=450, lead_points=0, leads=())

    assisted_ranked = rank_units([unit_structural, unit_scanner_boosted, unit_third], scanner_blind=False)
    assert [item.unit.key for item in assisted_ranked] == ["unit-scanner", "unit-structural", "unit-third"]
    assert assisted_ranked[0].unit.score == 1000

    blind_ranked = rank_units([unit_structural, unit_scanner_boosted, unit_third], scanner_blind=True)
    assert [item.unit.key for item in blind_ranked] == ["unit-structural", "unit-third", "unit-scanner"]
    scanner_blind_entry = next(item for item in blind_ranked if item.unit.key == "unit-scanner")
    assert scanner_blind_entry.unit.score == 500
    lead_sig = next(sig for sig in scanner_blind_entry.unit.signals if sig.signal == "lead_hints")
    assert lead_sig.value == 0

    matched, missing = resolve_configured_hunt_units(
        [unit_structural, unit_scanner_boosted, unit_third],
        ("unit-third", "unit-missing-1", "unit-scanner", "unit-third", "unit-missing-2"),
    )
    assert [u.key for u in matched] == ["unit-third", "unit-scanner"]
    assert missing == ("unit-missing-1", "unit-missing-2")

    selected_direct = select_hunts(
        [unit_structural, unit_scanner_boosted, unit_third],
        1,
        unit_keys=("unit-third", "unit-structural"),
    )
    assert [u.key for u in selected_direct] == ["unit-third", "unit-structural"]

    hunted_fixed, fixed_gaps = select_hunts(
        assisted_ranked,
        1,
        unit_keys=("unit-third", "unit-structural"),
    )
    assert [item.unit.key for item in hunted_fixed] == ["unit-third", "unit-structural"]
    assert [gap.scope for gap in fixed_gaps] == ["unit-scanner"]

    hunted_blind, blind_gaps = select_hunts(
        assisted_ranked,
        2,
        admitted_ids={OBS_ID_A},
        lead_hints={OBS_ID_B: 500},
        scanner_blind=True,
    )
    assert [item.unit.key for item in hunted_blind] == ["unit-structural", "unit-third"]
    assert [gap.scope for gap in blind_gaps] == ["unit-scanner"]


def test_hunt_plan_gather_inputs_select_units_and_scope_accounting() -> None:
    lead_a = _make_lead(OBS_ID_A, "src/handler.c", 10, scanner="semgrep", family="command_injection")
    lead_b = _make_lead(OBS_ID_B, "src/handler.c", 25, scanner="codeql", family="sql_injection")

    class _FakeStore:
        def entities(self, shards: Any, *, kinds: tuple[str, ...] = ()) -> list[dict[str, Any]]:
            del shards, kinds
            return []

    fake_scope = SimpleNamespace(
        run_id=RUN_ID,
        manifest_sha256=MANIFEST_SHA,
        store=_FakeStore(),
        components=(SimpleNamespace(component_id="comp-core", root="src"),),
        build_units=(SimpleNamespace(build_unit_id="bu-main", languages=("c",)),),
        source_files=(
            SimpleNamespace(path="src/handler.c", identity=SRC_ID, language="c", disposition=FIRST_PARTY),
        ),
        component_for=lambda _path: SimpleNamespace(component_id="comp-core"),
        producer=lambda _name: SimpleNamespace(shards=()),
    )
    fake_collection = SimpleNamespace(leads=(lead_a, lead_b), excluded=(SimpleNamespace(lead=lead_b),))
    fake_graph = SimpleNamespace(
        available=True,
        symbols={
            SYM_ID: SimpleNamespace(identity=SYM_ID, name="handle_request", path="src/handler.c", line=10),
            OBS_ID_A: SimpleNamespace(identity=OBS_ID_A, name="leaked_obs_symbol", path="src/handler.c", line=10),
        },
        facts={
            SINK_ID: SimpleNamespace(
                identity=SINK_ID, kind="sink_site", function=SYM_ID, path="src/handler.c",
                line=12, klass="command_exec", summary="system(cmd)",
            ),
            ENTRY_ID: SimpleNamespace(
                identity=ENTRY_ID, kind="entry_point", function=SYM_ID, path="src/handler.c",
                line=10, klass="http_handler", summary="POST /run",
            ),
            OBS_ID_B: SimpleNamespace(
                identity=OBS_ID_B, kind="tool_observation", function=SYM_ID, path="src/handler.c",
                line=10, klass="scanner_hit", summary="semgrep hit",
            ),
        },
    )
    unit_handler = _make_unit("unit-handler", "src/handler.c", lps=200, lead_points=450, leads=(lead_a, lead_b))
    unit_clean = _make_unit("unit-clean", "src/clean.c", lps=500, lead_points=0, leads=())
    assisted_ranked = rank_units([unit_handler, unit_clean], scanner_blind=False)
    rank_weights = RankWeights()

    assisted_inputs = gather_inputs(
        fake_scope, fake_collection, assisted_ranked, fake_graph,
        admitted_ids=(OBS_ID_A,), rank_weights=rank_weights, scanner_blind=False,
    )
    assert assisted_inputs.lead_counts_by_family == {"command_injection": 1, "sql_injection": 1}
    assert assisted_inputs.unadmitted_lead_counts == {"src/handler.c": 1}
    assisted_brief = build_brief(assisted_inputs, BriefBounds(), agents=2, max_areas=4, hunt_max_units=2)
    assert len(assisted_brief.document["lead_density"]) == 1

    blind_inputs = gather_inputs(
        fake_scope, fake_collection, assisted_ranked, fake_graph,
        admitted_ids=(OBS_ID_A,), rank_weights=rank_weights, scanner_blind=True,
    )
    assert blind_inputs.scanner_blind is True
    assert blind_inputs.lead_counts_by_family == {}
    assert blind_inputs.unadmitted_lead_counts == {}
    assert all(f.admitted_leads == 0 and f.excluded_leads == 0 and f.other_leads == 0 for f in blind_inputs.files)
    assert all(fn.leads == 0 and not fn.identity.startswith("asr:tool_observation:") for fn in blind_inputs.functions)
    assert all(u.lead_count == 0 for u in blind_inputs.units)
    assert [u.key for u in blind_inputs.units] == ["unit-clean", "unit-handler"]

    blind_brief = build_brief(blind_inputs, BriefBounds(), agents=2, max_areas=4, hunt_max_units=2)
    assert blind_brief.document["lead_density"] == []
    assert all(row["leads"] == {"admitted": 0, "excluded": 0, "other": 0} for row in blind_brief.document["files"])
    assert all(row["leads"] == 0 for row in blind_brief.document["functions"])
    assert all(row["leads"] == 0 for row in blind_brief.document["candidate_units"])
    assert "asr:tool_observation:" not in json.dumps(blind_brief.document)

    plan_doc = {
        "schema": ARTIFACT_SCHEMA,
        "status": "planned",
        "plan_id": "plan-01",
        "plan": {
            "areas": [
                {
                    "area_id": "area-handler",
                    "title": "Handler surface",
                    "mission": "Inspect request handler",
                    "weakness_classes": ["CWE-78"],
                    "priority": 1,
                    "agents": 1,
                    "status": "reached",
                    "files": [{"path": "src/handler.c"}],
                    "functions": [{"identity": SYM_ID, "name": "handle_request", "path": "src/handler.c", "line": 10}],
                    "entry_points": [],
                }
            ],
            "unassigned": [],
        },
    }
    selection = selection_from_document(plan_doc)
    hunted_cfg, _gaps_cfg, assignments_cfg, _reasons_cfg = select_units(
        assisted_ranked, 1, selection=selection, unit_keys=("unit-clean", "unit-handler"), scanner_blind=True,
    )
    assert [item.unit.key for item in hunted_cfg] == ["unit-clean", "unit-handler"]
    assert assignments_cfg == {"unit-handler": "area-handler"}

    hunted_fb, _gaps_fb, _assign_fb, reasons_fb = select_units(
        assisted_ranked, 1, selection=None, scanner_blind=True,
    )
    assert [item.unit.key for item in hunted_fb] == ["unit-clean"]
    assert reasons_fb == {"unit-handler": "below_hunt_cutoff"}

    accounting = build_hunt_scope_accounting(
        scanner_blind=True,
        configured_unit_keys=("unit-clean", "unit-missing", "unit-handler", "unit-clean"),
        assigned_unit_keys=("unit-clean", "unit-handler"),
        completed_unit_keys=("unit-clean",),
        incomplete_units=(("unit-handler", "cell_timeout"),),
    )
    assert accounting.cohort is HuntCohort.INDEPENDENT_SCANNER_BLIND
    assert accounting.configured_unit_keys == ("unit-clean", "unit-missing", "unit-handler")
    assert accounting.incomplete_units == (("unit-handler", "cell_timeout"), ("unit-missing", "unit_not_in_scope"))
    assert accounting.scope_complete is False

    assisted_accounting = build_hunt_scope_accounting(
        scanner_blind=False,
        configured_unit_keys=("unit-clean",),
        assigned_unit_keys=("unit-clean",),
        completed_unit_keys=("unit-clean",),
        leaked_scanner_fields=("lead_menu",),
    )
    assert assisted_accounting.cohort is HuntCohort.SCANNER_ASSISTED_DIAGNOSTIC
    assert assisted_accounting.scope_complete is True

    with pytest.raises(ValueError, match="leaked scanner fields"):
        build_hunt_scope_accounting(
            scanner_blind=True,
            configured_unit_keys=("unit-clean",),
            assigned_unit_keys=("unit-clean",),
            completed_unit_keys=("unit-clean",),
            leaked_scanner_fields=("lead_menu",),
        )


class _StubCore:
    def find(self, **kwargs: Any) -> dict[str, Any]:
        identity = kwargs.get("identity")
        if identity == TAG_ID:
            return {"results": [{"identity": TAG_ID, "kind": "tag_assignment", "name": "input.http", "payload": {}}]}
        if identity == CBMC_ID:
            return {
                "results": [{
                    "identity": CBMC_ID,
                    "kind": "review_signal",
                    "payload": {
                        "schema": "appsec-review/cbmc-result/1",
                        "judgment": "inconclusive",
                        "function": "handle_request",
                        "reason": "unwind bound reached",
                        "property_count": 1,
                        "candidate_count": 0,
                        "unwind_limits_attempted": [8],
                        "assumptions": [],
                        "gaps": [],
                        "properties": [],
                        "omitted_properties": 0,
                    },
                }]
            }
        if identity in {OBS_ID_A, OBS_ID_B}:
            return {
                "results": [{
                    "identity": identity,
                    "kind": "tool_observation",
                    "location": {"path": "src/handler.c", "start_line": 4, "end_line": 4, "file_sha256": FILE_SHA},
                    "payload": {},
                }]
            }
        return {"results": []}

    def read_source_lines(self, *, identity: str) -> tuple[dict[str, Any] | None, str | None]:
        if identity == SRC_ID:
            lines = [
                "int handle_request(const char *cmd) {",
                "    if (!cmd) return -1;",
                "    return run_shell(cmd);",
                "}",
            ]
            return ({
                "location": {"path": "src/handler.c", "start_line": 1, "end_line": 4, "file_sha256": FILE_SHA},
                "lines": lines,
            }, None)
        return None, "not found"


def _sample_hunt_package(*, contaminated: bool) -> dict[str, Any]:
    unit_ctx_rows = [{"ref": TAG_ID, "role": "security_tag", "kind": "tag_assignment"}]
    unit_ctx_bytes = file_bytes(unit_ctx_rows)
    unit_ctx_sha = hashlib.sha256(unit_ctx_bytes).hexdigest()
    pkg: dict[str, Any] = {
        "kind": "hunt",
        "lane": "hunt",
        "lead_family": "injection" if contaminated else None,
        "scope": {
            "component_id": "comp-core",
            "build_unit_id": "bu-main",
            "partition_key": "unit-handler#op1",
            "operation": {
                "source_id": SRC_ID,
                "path": "src/handler.c",
                "file_sha256": FILE_SHA,
                "start_line": 1,
                "end_line": 4,
                "questions": ["Does handle_request pass untrusted input to run_shell?"],
                "limitations": [],
                "model_context": [],
            },
        },
        "partition": {"strategy": "operation"},
        "rank": {
            "position": 1,
            "unit_count": 2,
            "score": 950 if contaminated else 500,
            "basis": [
                {"signal": "lps", "value": 500, "reason": None},
                {"signal": "lead_hints", "value": 450 if contaminated else 0, "reason": None},
            ],
        },
        "lead_menu": ([{
            "observation_id": OBS_ID_A,
            "lead_family": "injection",
            "scanner": "semgrep",
            "rule_id": "semgrep.exec",
            "reported_severity": "high",
            "native_severity": "ERROR",
            "message": "command execution",
            "rule_cwe": ["CWE-78"],
            "location_exact": True,
            "suppression_status": "active",
            "duplicate_of": None,
            "weaknesses": [],
        }] if contaminated else []),
        "neighborhood": {
            "rule": "appsec-review/neighborhood/1",
            "call_depth": 1,
            "chain": {"reached": True, "depth_limit": 4, "hops": [], "entries": []},
            "bound": None,
            "slice": None,
            "function": {"name": "handle_request", "path": "src/handler.c", "start_line": 1, "basis": "symbol", "symbol": SYM_ID},
            "sinks": [{"ref": SINK_ID, "summary": "run_shell(cmd)", "where": {"path": "src/handler.c", "line": 3}}],
            "ranges": [],
            "guards": [],
            "callers": [],
            "callees": [],
            "flows": [],
            "entries": [{"ref": ENTRY_ID, "summary": "POST /run", "where": {"path": "src/handler.c", "line": 1}}],
            "corroboration": (
                [{"ref": OBS_ID_B, "scanner": "codeql", "rule": "cpp/command-line-injection", "severity": "high", "message": "cmd"}]
                if contaminated else []
            ),
            "build": None,
        },
        "context": (
            [
                {"id": TAG_ID, "role": "security_tag", "kind": "tag_assignment"},
                {"id": CBMC_ID, "role": "bounded_analysis", "kind": "review_signal"},
                {"id": OBS_ID_B, "role": "corroboration", "kind": "tool_observation"},
            ]
            if contaminated else [{"id": TAG_ID, "role": "security_tag", "kind": "tag_assignment"}]
        ),
        "coverage_gaps": (
            [{"producer": "bounded_analysis", "scope": OBS_ID_A, "state": "unavailable", "reason": "no seed result"}]
            if contaminated else []
        ),
        "proof_obligations": ["input_sanitization"],
        "retrieval": {
            "entity_ids": [SRC_ID, SYM_ID, SINK_ID, ENTRY_ID, TAG_ID, *([OBS_ID_A, OBS_ID_B] if contaminated else [])],
            "indexes": ["inventory", "symbols", "code_graph", *(["observations"] if contaminated else [])],
            "graph_families": ["sink_site", "entry_point"],
        },
        "truncation": None,
        "unit_context": {
            "schema": "appsec-review/package-unit-context/2",
            "sha256": unit_ctx_sha,
            "size_bytes": len(unit_ctx_bytes),
            "counts": {"context_entries": 1, "source_ids": 1, "entity_ids": 5},
        },
        "unit_facets": None,
        "campaign_area": None,
    }
    if contaminated:
        pkg["rule_predicates"] = [{"scanner": "semgrep", "rule_id": "semgrep.exec"}]
        pkg["bounded_analysis"] = {"for_leads": [OBS_ID_A], "corroborating_findings": [OBS_ID_B]}
    return pkg


def test_package_view_hash_stability_blind_sanitization_and_leakage_auditor() -> None:
    core = _StubCore()
    limits = ViewLimits()

    clean_pkg = _sample_hunt_package(contaminated=False)
    baseline_view = build_view(clean_pkg, core, limits)
    non_blind_view = build_package_view(clean_pkg, core, limits, scanner_blind=False)
    assert non_blind_view.document == baseline_view.document
    assert non_blind_view.view_sha256 == baseline_view.view_sha256
    assert audit_scanner_blind_leakage(clean_pkg, non_blind_view.document) == ()

    contaminated_pkg = _sample_hunt_package(contaminated=True)
    assisted_view = build_package_view(contaminated_pkg, core, limits, scanner_blind=False)
    leaks = audit_scanner_blind_leakage(contaminated_pkg, assisted_view.document)
    assert "lead_menu" in leaks
    assert "rule_predicates" in leaks
    assert "bounded_analysis.for_leads" in leaks
    assert "bounded_analysis.corroborating_findings" in leaks
    assert any(path.endswith(".kind") for path in leaks)
    assert any("retrieval.entity_ids" in path for path in leaks)
    assert "view.leads" in leaks
    assert "view.corroboration" in leaks

    blind_view = build_package_view(contaminated_pkg, core, limits, scanner_blind=True)
    assert blind_view.document["leads"] == []
    assert blind_view.document["lead_family"] is None
    assert blind_view.document["corroboration"] == []
    assert "corroborating_findings.jsonl" not in blind_view.document["files"]
    assert blind_view.lead_refs == ()
    assert all(not ref.startswith("asr:tool_observation:") for ref in blind_view.packaged_refs)
    assert all(not ref.startswith("asr:tool_observation:") for ref in blind_view.labels.values())
    assert "asr:tool_observation:" not in json.dumps(blind_view.document)
    assert UNIT_CONTEXT_FILE in blind_view.files
    assert all(
        row["kind"] != "tool_observation" and row["role"] != "bounded_analysis"
        for row in blind_view.files[UNIT_CONTEXT_FILE]
    )
    assert audit_scanner_blind_leakage(clean_pkg, blind_view.document) == ()
