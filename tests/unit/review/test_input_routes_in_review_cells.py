"""Reviewers use ``query_input_routes`` like any other lookup: granted, explained, paged and cited in a cell."""
from __future__ import annotations

import pytest

from appsec_review.guidance import load_registry, load_runtime_skill
from appsec_review.guidance.cards import populated_review_tools, review_population
from appsec_review.guidance.skills import select_review_procedures
from appsec_review.jobs.job_independent_review_club.dissection_scope import DISSECTION_TOOLS
from appsec_review.retrieval import RetrievalCore
from appsec_review.retrieval.by_name import lookup
from appsec_review.review.cells import run_cell
from appsec_review.review.models import CellStatus, Role
from tests.review.test_cells import LEAD, ScriptedInfer, capability, final, retrieve, spec, validate, view_for
from tests.review.test_full_lists import ListReader
from tests.test_guidance_compose import ROOT
from tests.test_retrieval_core import RUN_ID
from tests.unit.retrieval.test_input_routes_lookup import _forget, make  # noqa: F401  (fixtures)

TOOL = "query_input_routes"
READERS = [role for role, record in sorted(load_registry(ROOT)["roles"].items()) if TOOL in record.get("tools", ())]


def cell(core, infer, tmp_path, *, paths=("src/auth.c",), **limits):
    grant = dict(run_id=RUN_ID, manifest_sha256=core.manifest_sha256, tools=(TOOL,), entities=(LEAD,), max_result_bytes=None)
    return run_cell(
        spec(manifest_sha256=core.manifest_sha256, max_input_tokens=128_000,
             view=view_for(labels={"L1": LEAD}, packaged_refs=frozenset({LEAD}), locator_paths=frozenset(paths))),
        infer=infer, core=core, capability=capability(**{**grant, **limits}), receipts_root=tmp_path / "cells", validate_final=validate)


def ask(**parameters):
    return retrieve({"tool": TOOL, "parameters": parameters})


def test_a_route_to_the_code_under_review_can_be_cited(make, tmp_path):  # noqa: F811
    core = make()
    source = core.find(kind="source_file", path="src/auth.c", limit=1)["results"][0]["identity"]
    infer = ScriptedInfer(ask(mode="routes", locator={"path": "src/auth.c", "line": 3}), final(source))
    outcome = cell(core, infer, tmp_path)
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.gaps == ()
    row = infer.requests[1].transcript[-1]["responses"][0]["results"][0]
    assert (row["identity"], row["label"][0], row["certainty"]) == (source, "Q", "exact")
    assert [step["function"] for step in row["steps"]] == ["receive", "parse", "authenticate"]


def test_places_outside_the_package_are_shown_but_not_citable(make, tmp_path):  # noqa: F811
    core = make()
    infer = ScriptedInfer(ask(mode="entries"), final(LEAD))
    outcome = cell(core, infer, tmp_path, paths=("src/other.c",))
    answer = infer.requests[1].transcript[-1]["responses"][0]
    assert outcome.record.status is CellStatus.SUCCEEDED and answer["withheld_out_of_scope"] == 0
    rows = {row["name"]: row for row in answer["results"]}
    assert set(rows) == {"receive", "main"} and rows["main"]["outside_package"] is True
    assert not any("identity" in row or "label" in row for row in rows.values())


def test_a_long_list_is_read_to_its_end(make, tmp_path):  # noqa: F811
    core = make()
    whole = lookup(core, TOOL)(mode="reaches", function_name="receive")["results"]
    reader = ListReader({"tool": TOOL, "parameters": {"mode": "reaches", "function_name": "receive", "limit": 2}}, cited=(LEAD,))
    assert cell(core, reader, tmp_path, max_queries=8, max_turns=8).record.status is CellStatus.SUCCEEDED
    assert [row["name"] for row in reader.rows()] == [row["name"] for row in whole] and len(reader.pages[0]) > 1


def test_no_known_route_reaches_the_reviewer_with_its_meaning(make, tmp_path):  # noqa: F811
    infer = ScriptedInfer(ask(mode="routes", function_name="alone"), final(LEAD))
    cell(make(), infer, tmp_path)
    answer = infer.requests[1].transcript[-1]["responses"][0]
    assert answer["results"] == [] and "does not show that outside input can't get there" in " ".join(answer["coverage_gaps"])


def test_a_request_without_a_place_comes_back_with_the_reason(make, tmp_path):  # noqa: F811
    infer = ScriptedInfer(ask(mode="routes"), final(LEAD))
    cell(make(), infer, tmp_path)
    answer = infer.requests[1].transcript[-1]["responses"][0]
    assert answer["status"] == "denied" and "function_name" in str(answer)


def test_the_tool_is_only_offered_when_the_index_is_there(make):  # noqa: F811
    without = RetrievalCore(make.runs, RUN_ID)
    assert populated_review_tools((TOOL,), ("source",), missing := review_population(without, ("source",))) == ()
    assert (missing["input_routes"]["availability"], missing["input_routes"]["known_row_count"]) == ("unavailable", 0)
    there = review_population(make(), ("source",))
    assert populated_review_tools((TOOL,), ("source",), there) == (TOOL,)
    assert (there["input_routes"]["availability"], there["input_routes"]["known_row_count"]) == ("available", 3)


def test_hunters_challengers_and_verifiers_have_the_tool_and_its_skill():
    assert {"club_outside_in_reviewer", "club_inside_out_reviewer", "club_blue_challenger", "hypothesis_hunter", "red_team_analyst",
            "blue_team_refuter", "independent_verifier"} <= set(READERS)
    assert TOOL in DISSECTION_TOOLS


@pytest.mark.parametrize("role", READERS)
def test_the_skill_comes_with_the_grant(role):
    assert role in {member.value for member in Role}
    chosen = [select_review_procedures(role=role, task="any", input_routes=granted) for granted in (False, True)]
    assert (*chosen[0], "outside-input-routes") == chosen[1]
    job = "job_independent_review_club" if role.startswith("club_") else "job_inference_security_review"
    text = load_runtime_skill(ROOT, "outside-input-routes", job_id=job, fallback_to_package=False).text
    assert "not known" in text or "no known route" in text.lower()
