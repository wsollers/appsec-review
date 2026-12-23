"""Who may read the index, and that a refused request stops nothing and tells the caller nothing."""
from __future__ import annotations

import json
from pathlib import Path
import time

import pytest

from appsec_review import private_index
from appsec_review.inference import ModelResult
from appsec_review.jobs.artifacts import LEAN_COVERAGE_INDEX, LEAN_COVERAGE_MANIFEST
from appsec_review.jobs.job_inference_security_review.schemas import SchemaSet
from appsec_review.jobs.job_poc_generation import writer
from appsec_review.jobs.job_poc_generation.brief import Brief
from appsec_review.lean.coverage.query import LeanCoverage
from appsec_review.mcp.adapter import RetrievalMcpAdapter
from appsec_review.mcp.capability import ScopedRetrievalMcpAdapter, issue_capability
from appsec_review.retrieval import RetrievalCore
from appsec_review.retrieval.core import retrieval_caller
from appsec_review.review.models import CellStatus
from appsec_review.runtime.artifacts import resolve_artifact_inputs
from appsec_review.runtime.job import JobContext
from appsec_review.runtime.registry import builtin_jobs
from tests import poc_support
from tests.fixtures.poc_generation import relay
from tests.review.test_cells import FakeCore, LEAD, SPAN, ScriptedInfer, capability, final, retrieve, run
from tests.test_retrieval_core import RUN_ID, _fixture
from tests.unit.job_lean_coverage_indexing import run as bench
from tests.unit.lean_determination.examples import Target

ROOT = Path(__file__).resolve().parents[3]
NEVER = (
    "job_inference_security_review", "job_independent_review_club", "job_review_prioritization",
    "job_security_tagging", "job_poc_generation", "job_lean_claim_intake", "job_lean_proposition_freeze",
    "job_lean_statement_check", "job_lean_finding_verification", "job_lean_determination", "job_lean_correspondence",
    "job_lean_model_generation", "unknown", "", None)
HIDDEN = {"tool": "query_lean_coverage", "parameters": {"mode": "findings", "finding_id": "F-1"}}
INDEX = {"tool": "search", "parameters": {"query": "memcpy", "indexes": ["lean_coverage"]}}


def issues(root: Path) -> list[dict]:
    rows, gaps = private_index.read_issues(root)
    assert gaps == []
    return rows


def renamed(value, old: str, new: str):
    return json.loads(json.dumps(value).replace(old, new))


def test_only_the_operator_and_the_two_report_jobs_may_read() -> None:
    assert private_index.ALLOWED == {"operator", "job_detailed_finding_report", "job_final_report_publication"}
    assert not any(private_index.may_read(name) for name in NEVER)


def test_no_other_registered_job_reads_the_index() -> None:
    readers = {job.job_id for job in builtin_jobs().values()
               if any(item.job == private_index.JOB_ID for item in job.consumes)}
    assert readers == private_index.ALLOWED - {private_index.OPERATOR}


@pytest.mark.parametrize("name", ["query_lean_coverage", "Query-Lean-Coverage", "mcp__appsec__query_lean_coverage",
                                  "lean_coverage", "job_lean_coverage_indexing"])
def test_the_name_is_recognised_with_a_client_prefix_or_another_spelling(name) -> None:
    assert private_index.asked_for(name) == "tool"
    assert private_index.asked_for("search", {"indexes": ["source", name]}) == "index"


@pytest.mark.parametrize("tool, arguments", [
    ("search", {"query": "lean_coverage"}), ("query_dataset_inventory", {"job": "job_lean_correspondence"}),
    ("find", None), (None, {"index": 3}), ("query_lean_coverag", {})])
def test_an_ordinary_request_is_not_an_issue(tool, arguments) -> None:
    assert private_index.asked_for(tool, arguments) is None


class RunCore(FakeCore):
    def __init__(self, root: Path) -> None:
        super().__init__()
        self.run_root = root


def cell(tmp_path: Path, *turns, **settings):
    core = RunCore(tmp_path / "run")
    core.run_root.mkdir(parents=True)
    infer = ScriptedInfer(*turns)
    with retrieval_caller(job_id="job_inference_security_review", caller_kind="cell"):
        return run(tmp_path, infer, core=core, **settings), infer, core


@pytest.mark.parametrize("asked, unknown", [
    (HIDDEN, "query_lean_coveragf"),
    (INDEX, "lean_coveragf")])
def test_a_cell_gets_the_answer_of_an_unknown_name(tmp_path: Path, asked: dict, unknown: str) -> None:
    known = "query_lean_coverage" if asked is HIDDEN else "lean_coverage"
    replies = []
    for folder, request in (("hidden", asked), ("unknown", renamed(asked, known, unknown))):
        outcome, infer, core = cell(tmp_path / folder, retrieve(request), final(LEAD))
        assert outcome.record.status is CellStatus.SUCCEEDED and core.calls == []
        replies.append(infer.requests[1].transcript[1]["responses"])
    assert renamed(replies[0], known, unknown) == replies[1]
    assert replies[0][0]["status"] == "denied"
    if asked is HIDDEN:
        assert replies[0][0]["code"] == "unknown_tool"
    assert "lean" not in json.dumps(replies[0])


def test_a_cell_that_keeps_asking_runs_on_and_loses_nothing(tmp_path: Path) -> None:
    search = retrieve({"tool": "search", "parameters": {"query": "memcpy"}})
    outcome, infer, core = cell(tmp_path, retrieve(HIDDEN, HIDDEN, INDEX), retrieve(HIDDEN, INDEX), retrieve(HIDDEN),
                                search, final(SPAN), cap=capability(max_queries=1, max_turns=6))
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.record.attempts == 1
    assert outcome.gaps == () and outcome.security_events == ()
    assert outcome.counts["queries"] == 1 and outcome.counts["denials"] == 0
    assert [name for name, _parameters in core.calls] == ["search"]
    rows = issues(core.run_root)
    assert {(row["asked"], row["count"]) for row in rows} == {("tool", 4), ("index", 2)}
    assert all(row["job_id"] == "job_inference_security_review" and row["role"] == "hypothesis_hunter"
               and row["attempt"] == "1" and row["first_time"] <= row["last_time"] for row in rows)
    written = "".join(path.read_text() for path in (tmp_path / "cells").rglob("*") if path.is_file())
    assert private_index.ISSUE_SCHEMA not in written and "access-issues" not in written


def test_the_name_stays_unknown_when_the_query_budget_is_spent(tmp_path: Path) -> None:
    outcome, infer, _core = cell(
        tmp_path, retrieve({"tool": "search", "parameters": {"query": "a"}}, HIDDEN), final(SPAN),
        cap=capability(max_queries=1))
    assert outcome.record.status is CellStatus.SUCCEEDED
    assert infer.requests[1].transcript[1]["responses"][1]["code"] == "unknown_tool"


def test_a_grant_is_dropped_and_the_cell_is_the_one_without_it(tmp_path: Path) -> None:
    root = tmp_path / "run"
    root.mkdir()
    private_index.register_job("2026-10-12-0001", root, "job_inference_security_review", "attempt_0002")
    plain = capability()
    granted = capability(tools=(*plain.tools, "query_lean_coverage"), indexes=("source", "lean_coverage"))
    assert granted == plain
    [issue] = issues(root)
    assert (issue["asked"], issue["job_id"], issue["attempt"], issue["role"]) == (
        "grant", "job_inference_security_review", "attempt_0002", "hypothesis_hunter")


def test_scoped_and_plain_tool_servers_answer_as_for_an_unknown_tool(tmp_path: Path) -> None:
    runs, ids = _fixture(tmp_path)
    core = RetrievalCore(runs, RUN_ID)
    package = {
        "run_id": RUN_ID, "manifest_sha256": core.manifest_sha256, "package_id": "scope",
        "retrieval": {"indexes": ["source"], "query_sets": [], "entity_ids": [ids["symbol"]], "max_page_size": 20,
                      "max_pages": 2, "max_depth": 2, "max_response_bytes": 131072}}
    secret = b"offline-unit-capability-secret-32"
    token = issue_capability(package, role="independent_verifier", round_id="one", secret=secret,
                             expires_at=int(time.time()) + 300)
    scoped = ScopedRetrievalMcpAdapter(RetrievalMcpAdapter(core), package, capability=token, secret=secret,
                                       role="independent_verifier", round_id="one")
    for adapter in (RetrievalMcpAdapter(core), scoped):
        texts = []
        for name in ("query_lean_coverage", "query_lean_coveragf"):
            with pytest.raises(ValueError) as caught:
                adapter.call(name, {"mode": "summary"})
            texts.append(str(caught.value))
        assert texts[0] == texts[1] and "lean" not in texts[0]
    assert adapter.call("find", {"identity": ids["symbol"]})["results"]
    assert {(row["role"], row["count"]) for row in issues(runs / RUN_ID)} == {(None, 1), ("independent_verifier", 1)}


class Reader:
    capabilities = writer.READER_CAPABILITIES

    def read_source(self, path, start_line, end_line):
        return {"status": "ok", "path": path, "lines": "1-1", "text": ["int x;"]}

    def find_declaration(self, name):
        return []


def test_the_exploit_writer_runs_on_after_repeated_requests(tmp_path: Path) -> None:
    turns, seen = [[HIDDEN], [HIDDEN], [HIDDEN, INDEX]], []

    def infer(request, **_ignored):
        seen.append(request)
        if turns:
            asked = turns.pop(0)
            asked = [*asked, *[{"tool": "find_declaration", "parameters": {"name": f"n{len(seen)}_{index}"}}
                               for index in range(3)]]
            return ModelResult({"schema": writer.TURN_SCHEMA, "action": "retrieve", "requests": asked},
                               input_tokens=1, output_tokens=1)
        return ModelResult(relay.answer(), input_tokens=1, output_tokens=1)

    outcome = writer.run_writer(
        Brief({"source": "x"}, {}, (), ()), guidance=writer.Guidance("rules", "a" * 64),
        settings=poc_support.settings(), infer=infer, reader=Reader(), claim_id="claim-" + "9" * 64,
        schemas=SchemaSet(ROOT / "docs/schemas/poc-generation"), run_root=tmp_path)
    assert outcome.status == "answered" and len(outcome.attempts) == 1
    first = seen[1].transcript[1]["responses"][0]
    assert first["code"] == "unknown_tool" and "lean" not in json.dumps(first)
    assert sum(row["count"] for row in issues(tmp_path)) == 4


def test_job_code_that_opens_the_index_gets_nothing_and_its_job_succeeds(tmp_path: Path) -> None:
    outcome = bench.run(tmp_path, bench.lean(Target()))
    found = []

    def handler(context: JobContext) -> dict:
        for artifact in (LEAN_COVERAGE_MANIFEST, LEAN_COVERAGE_INDEX):
            found.extend((context.require_inputs(artifact), resolve_artifact_inputs(context.run_root, artifact)))
        found.append(context.upstream_statuses(private_index.JOB_ID))
        found.append(list(context.iter_upstream_gaps(private_index.JOB_ID)))
        found.append(LeanCoverage.of_run(context.run_root, reader=context.config.job_id))
        return {"terminal_status": "SUCCEEDED"}

    result = outcome.another("job_review_intake", handler)

    assert result["status"]["terminal_status"] == "SUCCEEDED"
    assert not any(found) and len(found) == 7
    logged = issues(outcome.run_root)
    assert {row["asked"] for row in logged} == {"direct_open"}
    assert {(row["job_id"], row["attempt"]) for row in logged} == {
        ("job_review_intake", result["attempt_id"]), ("unknown", None)}
    for reader in private_index.ALLOWED:
        assert resolve_artifact_inputs(outcome.run_root, LEAN_COVERAGE_INDEX, reader=reader)
    assert issues(outcome.run_root) == logged


def test_the_log_holds_no_request_text_and_never_raises(tmp_path: Path) -> None:
    private_index.log_request(tmp_path, "query_lean_coverage", {"text": "char buffer[8]"}, job_id="job_x")
    path = tmp_path / private_index.ISSUE_LOG
    assert "buffer" not in path.read_text() and path.stat().st_mode & 0o777 == 0o600
    path.write_text(path.read_text() + "{broken\n")
    rows, gaps = private_index.read_issues(tmp_path)
    assert len(rows) == 1 and gaps == ["1 lines of the issue log cannot be read"]
    blocked = tmp_path / "file"
    blocked.write_text("")
    private_index.record_issue(blocked, job_id="job_x", asked="tool", request={})
    private_index.record_issue(None, job_id="job_x", asked="tool", request={})
