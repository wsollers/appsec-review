from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.inference import ModelOutputError, ModelResult, ReviewModelRequest, recording
from appsec_review.inference.errors import ProviderError
from appsec_review.machine_faults import MachineFault
from appsec_review.review.capability import CellCapability
from appsec_review.retrieval.core import RetrievalIntegrityError
from appsec_review.review.cells import (
    TURN_SCHEMA, CellBudgetExceeded, CellSpec, cell_fingerprint, reuse_or_run, run_cell,
)
from appsec_review.review.models import CellStatus, GapClass, IntegrityError, Lane, Role

MANIFEST = "1" * 64
SPAN = "asr:source_span:" + "a" * 64
SINK = "asr:source_span:" + "b" * 64
OUTSIDE = "asr:source_span:" + "f" * 64
LEAD = "asr:tool_observation:" + "c" * 64
SECRET_EXCERPT = "memcpy(dst, src, attacker_len); /* target text */"
GUIDANCE = "GOVERNING RULES TEXT that must never be copied into a receipt"


class FakeCore:
    """Same method names and response envelope shape as `RetrievalCore`."""

    manifest_sha256 = MANIFEST

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def _envelope(self, tool: str, results: list[dict[str, Any]]) -> dict[str, Any]:
        return {"schema": "appsec-review/retrieval-response/1", "tool": tool, "run_id": "2026-10-12-0001",
                "index_manifest": {"schema": "x", "sha256": MANIFEST, "content_sha256": "2" * 64},
                "indexes": [], "results": results, "pagination": {"next_cursor": None},
                "coverage_gaps": [], "truncated": False, "duration_ms": 1}

    def search(self, **parameters):
        self.calls.append(("search", parameters))
        return self._envelope("search", [
            {"identity": SPAN, "kind": "source_span", "name": "copy", "payload": {}, "index": "source",
             "shard_id": "default", "location": {"path": "src/a.c", "start_line": 3, "end_line": 4}},
            {"identity": OUTSIDE, "kind": "source_span", "name": "other", "payload": {}, "index": "source",
             "shard_id": "default"},
        ])

    def read_excerpt(self, **parameters):
        self.calls.append(("read_excerpt", parameters))
        return self._envelope("read_excerpt", [
            {"identity": parameters["identity"], "kind": "source_span", "excerpt": SECRET_EXCERPT,
             "payload": {"calls": SINK}, "index": "source", "shard_id": "default"}])

    def find(self, **parameters):
        self.calls.append(("find", parameters))
        raise ValueError("invalid logical identifier")


class ScriptedInfer:
    def __init__(self, *script: Any) -> None:
        self.script = list(script)
        self.requests: list[ReviewModelRequest] = []

    def __call__(self, request: ReviewModelRequest, *, timeout_seconds: int) -> ModelResult:
        assert isinstance(request, ReviewModelRequest) and timeout_seconds == 60
        self.requests.append(request)
        step = self.script.pop(0)
        if isinstance(step, BaseException):
            raise step
        if isinstance(step, ModelResult):
            return step
        return ModelResult({"schema": TURN_SCHEMA, **step}, input_tokens=100, output_tokens=10)


def over_cap(turn: dict[str, Any], output_tokens: int = 9000, *, input_tokens: int = 100) -> ModelResult:
    """A reply whose token usage exceeds the spec's per-call cap after it was parsed."""
    return ModelResult({"schema": TURN_SCHEMA, **turn}, input_tokens=input_tokens, output_tokens=output_tokens)


def retrieve(*requests: dict[str, Any]) -> dict[str, Any]:
    return {"action": "retrieve", "requests": list(requests)}


def final(*cited: str) -> dict[str, Any]:
    return {"action": "final", "result": {"hypotheses": [{"entities": list(cited), "statement": "x"}]}}


def validate(result) -> list[str]:
    return [] if isinstance(result.get("hypotheses"), list) else ["hypotheses is required"]


def spec(**overrides) -> CellSpec:
    values = dict(
        manifest_sha256=MANIFEST, lane=Lane.HUNT, package_id="package-1", package_sha256="3" * 64,
        claim_id=None, role=Role.HYPOTHESIS_HUNTER, persona="native_memory_safety",
        stack_profile="c_cpp", strategy="sink_up", task="hunt/sink_up", task_input={"lead": LEAD},
        round=0, round_delta_sha256=None, evidence_set=(LEAD,), guidance_bundle_sha256="4" * 64,
        guidance_text=GUIDANCE, provider="claude-cli", model="claude-opus-5-5", reasoning="high",
        max_input_tokens=32000, max_output_tokens=8000, timeout_seconds=60,
        output_schema="appsec-review/red-discovery-result/1", validator_version="red-discovery-validator/1")
    values.update(overrides)
    return CellSpec(**values)


def capability(**overrides) -> CellCapability:
    values = dict(run_id="2026-10-12-0001", manifest_sha256=MANIFEST, package_id="package-1",
                  package_sha256="3" * 64, role=Role.HYPOTHESIS_HUNTER, round=0,
                  tools=("search", "read_excerpt", "find"), indexes=("source",),
                  entities=(SPAN, SINK, LEAD), entity_prefixes=(), max_queries=4, max_turns=4,
                  page_size=10, max_depth=2, max_result_bytes=16384)
    values.update(overrides)
    return CellCapability.issue(**values)


def run(tmp_path: Path, infer, *, cell_spec=None, cap=None, core=None, **retry):
    return run_cell(cell_spec or spec(), infer=infer, core=core or FakeCore(), capability=cap or capability(),
                    receipts_root=tmp_path / "cells", validate_final=validate, **retry)


def test_retrieve_then_final_succeeds_with_bounded_scoped_results(tmp_path: Path) -> None:
    core = FakeCore()
    infer = ScriptedInfer(
        retrieve({"tool": "search", "parameters": {"query": "memcpy"}}),
        retrieve({"tool": "read_excerpt", "parameters": {"identity": SPAN}}),
        final(SPAN, SINK, LEAD))
    outcome = run(tmp_path, infer, core=core)
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.record.attempts == 1
    assert outcome.result == final(SPAN, SINK, LEAD)["result"] and outcome.gaps == ()
    assert outcome.counts["queries"] == 2 and outcome.counts["turns"] == 3
    assert outcome.counts["input_tokens"] == 300 and outcome.counts["output_tokens"] == 30
    assert core.calls[0] == ("search", {"query": "memcpy", "indexes": ["source"], "limit": 10})
    # The application turn carries identities; the out-of-scope row is withheld, not shown.
    application = infer.requests[1].transcript[1]
    response = application["responses"][0]
    assert [row["identity"] for row in response["results"]] == [SPAN]
    assert response["withheld_out_of_scope"] == 1
    assert infer.requests[0].task_input["capability"]["tools"] == ["find", "read_excerpt", "search"]
    assert outcome.record.cell_id == cell_fingerprint(spec(), capability())
    receipt = json.loads(outcome.receipt_paths[0].read_text(encoding="utf-8"))
    assert receipt["status"] == "succeeded" and receipt["turns"][0]["retrievals"][0]["withheld_count"] == 1
    assert outcome.receipt_paths[0] == tmp_path / "cells" / outcome.record.cell_id / "attempt-1.json"


def test_receipts_hold_hashes_not_prompts_guidance_or_retrieved_text(tmp_path: Path) -> None:
    infer = ScriptedInfer(retrieve({"tool": "read_excerpt", "parameters": {"identity": SPAN}}), final(SPAN))
    outcome = run(tmp_path, infer)
    text = outcome.receipt_paths[0].read_text(encoding="utf-8")
    assert GUIDANCE not in text and SECRET_EXCERPT not in text and "memcpy" not in text
    turn = json.loads(text)["turns"][1]
    assert set(turn) >= {"request_sha256", "transcript_sha256", "response_sha256"}
    assert all(len(turn[key]) == 64 for key in ("request_sha256", "transcript_sha256", "response_sha256"))


@pytest.mark.parametrize("stop", [False, True], ids=["no-claim", "last-return-interrupted"])
def test_hunter_activity_separates_dispatch_return_and_citation(tmp_path, stop):
    from appsec_review.jobs.job_inference_security_review.schemas import SCHEMA_DIRECTORY, SchemaSet
    from appsec_review.review.hunter_activity import attempt_events
    from appsec_review.storage import file_sha256

    class CallLimit:
        def reserve(self, request):
            if stop and request.transcript:
                raise CellBudgetExceeded("cell_deadline")
            return "reservation"

        def settle(self, reservation, *, usage, dispatched):
            pass

    private = "private.user@example.invalid"
    search = {"tool": "search", "parameters": {"query": private, "limit": 2}}
    denied = {"tool": "find", "parameters": {"path": private}}
    package = {"source": [{"label": "L1", "text": SECRET_EXCERPT}]}
    result = {"schema": "appsec-review/red-discovery-result/1", "package": {"basis_sha256": MANIFEST},
              "role": "hypothesis_hunter", "round_id": "0", "result_status": "completed",
              **{key: [] for key in ("lead_accounting", "proposals", "proof_obligations", "taint_paths", "chain_seeds",
                                    "evidence_refs", "evidence_requests", "gaps")}}
    infer = ScriptedInfer(retrieve(search, denied), {"action": "final", "result": result})
    schemas = SchemaSet(Path(__file__).resolve().parents[2] / SCHEMA_DIRECTORY)
    outcome = run_cell(spec(view=view_for(), task_input={"package": package}), infer=infer, core=FakeCore(),
                       capability=capability(), receipts_root=tmp_path,
                       validate_final=lambda doc: schemas.errors("red-discovery-result", doc), accounting=CallLimit())
    path, = outcome.receipt_paths
    events = attempt_events(json.loads(path.read_bytes()), {"path": path.name, "sha256": file_sha256(path)})
    first, lookup, denial, second, finish = events
    assert {row["id"] for row in first["given"]["shown"]["items"]} == {LEAD}
    assert {row["id"] for row in first["given"]["query_addresses"]["items"]} == {LEAD, SPAN, SINK}
    assert lookup["lookup_rows"] == 2 and lookup["withheld_count"] == 1
    assert [row["id"] for row in lookup["scoped_evidence"]["items"]] == [SPAN]
    assert lookup["parameters"] == {"limit": 2} and lookup["omitted"] == 1
    assert denial["status"] == "denied" and denial["denial_code"] == "forbidden_parameter"
    assert denial["parameters"] == {} and denial["omitted"] == 1
    assert not any(secret in json.dumps(events) for secret in (private, SECRET_EXCERPT, OUTSIDE))
    if stop:
        assert len(infer.requests) == 1 and second["dispatch"] == "not_dispatched"
        assert lookup["delivery"] == "not_included" and lookup["included_in_turn"] is None
        assert finish["disposition"] == "budget_exhausted" and finish["cited"] is None
    else:
        assert second["dispatch"] == "dispatched" and second["package_inventory_turn"] == 1
        assert lookup["delivery"] == "included" and lookup["included_in_turn"] == 2
        assert finish["disposition"] == "no_supported_claim" and finish["cited"]["items"] == []


def test_denials_are_feedback_with_a_corrected_shape_not_gaps_and_the_loop_continues(tmp_path: Path) -> None:
    infer = ScriptedInfer(
        retrieve({"tool": "read_excerpt", "parameters": {"identity": OUTSIDE}},
                 {"tool": "shell", "parameters": {"cmd": "cat /etc/passwd"}},
                 {"tool": "search", "parameters": {"query": "strcpy.*buf"}}),
        retrieve({"tool": "read_excerpt", "parameters": {"identity": SPAN}}),
        final(SPAN))
    outcome = run(tmp_path, infer)
    assert outcome.record.status is CellStatus.SUCCEEDED
    assert outcome.gaps == () and outcome.record.gap_ids == ()          # a denied request is not a ledger gap
    assert [event["denial_code"] for event in outcome.security_events] == [
        "entity_out_of_scope", "unknown_tool", "regex_like_value"]     # it is still a security event
    assert all("cat /etc/passwd" not in json.dumps(event) for event in outcome.security_events)
    responses = infer.requests[1].transcript[1]["responses"]
    assert [item["status"] for item in responses] == ["denied"] * 3
    assert [item["code"] for item in responses] == ["entity_out_of_scope", "unknown_tool", "regex_like_value"]
    assert all(item["reason"] and item["corrected"] and item["counted_as_query"] for item in responses)
    assert responses[0]["corrected"]["tool"] == "expand" and "use_one_of" in responses[1]["corrected"]
    assert outcome.counts["denials"] == 3 and outcome.counts["queries"] == 4        # each denial costs one query


def test_the_same_denial_twice_ends_the_cell_with_one_authority_gap(tmp_path: Path) -> None:
    denied = {"tool": "read_excerpt", "parameters": {"identity": OUTSIDE}}
    infer = ScriptedInfer(retrieve(denied), retrieve(denied), final(SPAN))
    outcome = run(tmp_path, infer)
    assert outcome.record.status is CellStatus.INVALID and len(infer.requests) == 2
    [gap] = outcome.gaps
    assert gap.gap_class is GapClass.AUTHORITY_ERROR
    assert gap.reason == "repeated_denial:entity_out_of_scope:read_excerpt"
    assert OUTSIDE not in outcome.receipt_paths[-1].read_text()
    different = ScriptedInfer(retrieve(denied), retrieve({"tool": "read_excerpt", "parameters": {"identity": SINK}}),
                              final(SINK))
    assert run(tmp_path / "other", different).record.status is CellStatus.SUCCEEDED


class RowCore(FakeCore):
    """A core whose ``find`` returns located rows, to exercise ``expand`` and locators."""

    def find(self, **parameters):
        self.calls.append(("find", parameters))
        rows = [{"identity": SPAN, "kind": "source_span", "name": "copy", "payload": {}, "index": "source",
                 "shard_id": "default", "location": {"path": "src/a.c", "start_line": 3, "end_line": 4}},
                {"identity": SINK, "kind": "source_span", "name": "far", "payload": {}, "index": "source",
                 "shard_id": "default", "location": {"path": "src/a.c", "start_line": 40, "end_line": 41}}]
        if "identity" in parameters:
            rows = [row for row in rows if row["identity"] == parameters["identity"]]
        return self._envelope("find", rows)


def view_for(**overrides):
    from appsec_review.review.package_view import PackageView
    values = dict(document={}, labels={"L1": LEAD, "K1": SPAN}, files={"gaps.jsonl": ({"gap_id": "gap-1"}, {"gap_id": "gap-2"})},
                  locator_paths=frozenset({"src/a.c"}), lead_refs=(LEAD,), packaged_refs=frozenset({LEAD, SPAN, SINK}))
    values.update(overrides)
    return PackageView(**values)


def test_expand_answers_a_label_with_labelled_rows_and_counts_one_query(tmp_path: Path) -> None:
    cap = capability(tools=("find", "expand"), entities=(SPAN, SINK, LEAD))
    infer = ScriptedInfer(retrieve({"tool": "expand", "parameters": {"label": "K1"}}),
                          retrieve({"tool": "expand", "parameters": {"files": "gaps.jsonl", "offset": 1}}),
                          retrieve({"tool": "expand", "parameters": {"label": "K9"}}), final(SPAN))
    core = RowCore()
    outcome = run(tmp_path, infer, cell_spec=spec(view=view_for()), cap=cap, core=core)
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.gaps == ()
    first, second, third = (infer.requests[index].transcript[-1]["responses"][0] for index in (1, 2, 3))
    assert first["status"] == "ok" and [(row["identity"], row["label"]) for row in first["results"]] == [(SPAN, "K1")]
    assert core.calls[0][0] == "find" and core.calls[0][1]["identity"] == SPAN
    assert second["results"] == [{"gap_id": "gap-2"}] and second["count"] == 2
    assert third["status"] == "denied" and third["code"] == "unknown_label"
    assert outcome.counts["queries"] == 3


SINK_SITE = "asr:sink_site:" + "d" * 64
SYMBOL = "asr:symbol:" + "e" * 64


class SinkCore(FakeCore):
    """``find`` answers a sink-site fact that names its enclosing function, and the function itself."""

    def find(self, **parameters):
        self.calls.append(("find", parameters))
        rows = {SINK_SITE: {"identity": SINK_SITE, "kind": "sink_site", "name": "memcpy", "index": "code-graph",
                            "shard_id": "default", "location": {"path": "src/a.c", "start_line": 16, "end_line": 16},
                            "payload": {"result": {"enclosing_function": {"symbol": SYMBOL}}}},
                SYMBOL: {"identity": SYMBOL, "kind": "symbol", "name": "parse_header", "index": "code-graph",
                         "shard_id": "default", "location": {"path": "src/a.c", "start_line": 10, "end_line": 30},
                         "payload": {}}}
        return self._envelope("find", [rows[parameters["identity"]]] if parameters.get("identity") in rows else [])


def test_expand_follows_the_identities_a_sink_fact_names_while_graph_requests_are_queued(tmp_path: Path) -> None:
    """Run 2026-11-15-0005 lost 566 cell turns to ``tool_error:expand:KeyError``: expand_plan queues graph
    sub-requests (``subject``) behind the first ``find`` for sink, entry-point and symbol references, and the
    follow-up planner read ``identity`` from every queued request."""
    cap = capability(tools=("find", "expand"), entities=(SINK_SITE, SYMBOL, LEAD))
    infer = ScriptedInfer(retrieve({"tool": "expand", "parameters": {"label": "K1"}}), final(SINK_SITE))
    core = SinkCore()
    view = view_for(labels={"L1": LEAD, "K1": SINK_SITE}, packaged_refs=frozenset({LEAD, SINK_SITE, SYMBOL}))
    outcome = run(tmp_path, infer, cell_spec=spec(view=view), cap=cap, core=core)
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.gaps == ()
    response = infer.requests[1].transcript[-1]["responses"][0]
    assert response["status"] == "ok"
    assert [row["identity"] for row in response["results"]] == [SINK_SITE, SYMBOL]
    assert [params["identity"] for name, params in core.calls if name == "find"] == [SINK_SITE, SYMBOL]
    # The graph sub-requests the plan queued were not granted to this cell and are reported, not executed.
    assert {item["tool"] for item in response.get("skipped", ())} == {"query_code_graph"}


class BrokenFindCore(FakeCore):
    def find(self, **parameters):
        raise ValueError("private detail of the index")


def test_tool_errors_record_the_request_and_the_failure_site(tmp_path: Path) -> None:
    infer = ScriptedInfer(retrieve({"tool": "find", "parameters": {"kind": "sink_site"}}), final())
    outcome = run(tmp_path, infer, core=BrokenFindCore())
    assert outcome.record.status is CellStatus.SUCCEEDED
    gap, = outcome.gaps
    assert gap.gap_class is GapClass.COVERAGE_GAP
    assert gap.reason.startswith("tool_error:find:ValueError at test_cells.py:")
    receipt = json.loads(next((tmp_path / "cells").rglob("attempt-1.json")).read_text())
    call = receipt["turns"][0]["retrievals"][0]
    assert call["status"] == "tool_error" and call["error_class"] == "ValueError"
    assert "request" not in call and "traceback" not in call
    assert call["activity"]["error_code"] == "invalid_value"
    assert "private detail" not in json.dumps(call)


@pytest.mark.parametrize("tool", ["find", "expand"])
@pytest.mark.parametrize("error, contained", [
    (ValueError("odd request"), True), (LookupError("not there"), True), (KeyError("row_id"), False),
    (IndexError("list index out of range"), False), (OSError(24, "Too many open files"), False),
    ("machine", False)], ids=["value", "lookup", "key", "index", "files", "caused-by-machine"])
def test_only_a_lookup_that_failed_over_its_request_is_a_gap(tmp_path: Path, tool, error, contained) -> None:
    class Core(SinkCore):
        def find(self, **_parameters):
            if error == "machine":
                raise ValueError("the index could not be read") from OSError(24, "Too many open files")
            raise error

    asked = {"find": {"kind": "sink_site"}, "expand": {"label": "K1"}}[tool]
    infer = ScriptedInfer(retrieve({"tool": tool, "parameters": asked}), final(LEAD))
    view = view_for(labels={"L1": LEAD, "K1": SINK_SITE}, packaged_refs=frozenset({LEAD, SINK_SITE, SYMBOL}))

    def cell():
        return run(tmp_path, infer, cell_spec=spec(view=view), core=Core(),
                   cap=capability(tools=("find", "expand"), entities=(SINK_SITE, SYMBOL, LEAD)))

    if contained:
        assert cell().record.status is CellStatus.SUCCEEDED and len(infer.requests) == 2
    else:
        with pytest.raises(MachineFault if error == "machine" else type(error)):
            cell()


def test_an_unknown_kind_is_denied_before_the_index_is_asked(tmp_path: Path) -> None:
    infer = ScriptedInfer(retrieve({"tool": "find", "parameters": {"kind": "not_a_kind"}}), final())
    outcome = run(tmp_path, infer, core=BrokenFindCore())
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.counts["denials"] == 1
    reply = infer.requests[1].transcript[1]["responses"][0]
    assert (reply["status"], reply["code"]) == ("denied", "schema_violation")
    receipt = json.loads(next((tmp_path / "cells").rglob("attempt-1.json")).read_text())
    call = receipt["turns"][0]["retrievals"][0]
    assert call["status"] == "denied" and call["activity"]["omitted"] == 1
    assert "not_a_kind" not in json.dumps(call)


def test_retrieved_rows_get_q_labels_that_the_final_answer_can_cite(tmp_path: Path) -> None:
    infer = ScriptedInfer(retrieve({"tool": "search", "parameters": {"query": "memcpy"}}), final(SPAN))
    run(tmp_path, infer, core=RowCore())
    rows = infer.requests[1].transcript[1]["responses"][0]["results"]
    assert rows[0]["label"] == "Q1"
    receipt = json.loads(next((tmp_path / "cells").rglob("attempt-1.json")).read_text())
    assert receipt["label_table"]["retrieved"] == {"Q1": SPAN}


def test_a_locator_names_a_file_and_line_inside_the_package_scope(tmp_path: Path) -> None:
    cap = capability(tools=("find", "expand"), entities=(SPAN, SINK, LEAD))
    ok = {"tool": "find", "parameters": {"locator": {"path": "src/a.c", "line": 3}}}
    outside = {"tool": "find", "parameters": {"locator": {"path": "src/other.c", "line": 3}}}
    flat = {"tool": "find", "parameters": {"path": "src/a.c"}}
    infer = ScriptedInfer(retrieve(ok, outside, flat), final(SPAN))
    core = RowCore()
    outcome = run(tmp_path, infer, cell_spec=spec(view=view_for()), cap=cap, core=core)
    responses = infer.requests[1].transcript[1]["responses"]
    assert core.calls == [("find", {"path": "src/a.c", "line": 3, "indexes": ["source"], "limit": 10})]
    assert [row["identity"] for row in responses[0]["results"]] == [SPAN]          # only rows covering line 3
    assert responses[1]["code"] == "entity_out_of_scope"
    assert responses[2]["code"] == "forbidden_parameter"
    assert responses[2]["corrected"] == {"tool": "find", "parameters": {"locator": {
        "path": "src/a.c", "line": "<line number>"}}, "note": "leave out line for the whole file"}
    assert outcome.gaps == ()


def test_tool_errors_are_coverage_gaps_not_failures(tmp_path: Path) -> None:
    infer = ScriptedInfer(retrieve({"tool": "find", "parameters": {"kind": "sink_site"}}), final())
    outcome = run(tmp_path, infer, core=BrokenFindCore())
    assert outcome.record.status is CellStatus.SUCCEEDED
    assert [gap.gap_class for gap in outcome.gaps] == [GapClass.COVERAGE_GAP]


def test_a_lookup_that_times_out_says_so_every_time(tmp_path: Path) -> None:
    class SlowCore(FakeCore):
        def search(self, **parameters):
            return {**self._envelope("search", []), "status": "timeout", "truncated": True,
                    "coverage_gaps": ["query execution-time budget exceeded"]}

    infer = ScriptedInfer(retrieve({"tool": "search", "parameters": {"query": "copy"}}),
                          retrieve({"tool": "search", "parameters": {"query": "guard"}}), final())
    run(tmp_path, infer, core=SlowCore())
    answers = [reply for entry in infer.requests[-1].transcript for reply in entry.get("responses", ())]
    assert [(reply["status"], reply["timed_out"], reply["truncated"], reply["list_complete"], reply["results"])
            for reply in answers] == [("timeout", True, True, False, [])] * 2


@pytest.mark.parametrize("slow", [False, True], ids=["all-in-time", "one-late"])
def test_an_expansion_says_which_of_its_lookups_ran_out_of_time(tmp_path: Path, slow) -> None:
    class Core(SinkCore):
        late = slow

        def find(self, **parameters):
            if parameters.get("identity") == SYMBOL and self.late:
                self.late = False
                return {**self._envelope("find", []), "status": "timeout", "truncated": True,
                        "coverage_gaps": ["query execution-time budget exceeded"]}
            return super().find(**parameters)

    core, answers = Core(), []

    def infer(request, *, timeout_seconds):
        if request.transcript:
            answers.append(request.transcript[-1]["responses"][0])
        again = answers[-1].get("continue_with") if answers else [{"tool": "expand", "parameters": {"label": "K1"}}]
        return ModelResult({"schema": TURN_SCHEMA, **(retrieve(*again) if again else final(LEAD))},
                           input_tokens=100, output_tokens=10)

    outcome = run(tmp_path, infer, core=core, cap=capability(tools=("find", "expand"), entities=(SINK_SITE, SYMBOL, LEAD)),
                  cell_spec=spec(view=view_for(labels={"L1": LEAD, "K1": SINK_SITE},
                                               packaged_refs=frozenset({LEAD, SINK_SITE, SYMBOL}))))
    assert outcome.record.status is CellStatus.SUCCEEDED
    first = answers[0]
    if slow:
        assert (first["status"], first["timed_out"], first["list_complete"]) == ("timeout", True, False)
        assert [row["identity"] for row in first["results"]] == [SINK_SITE]
        assert len(answers) == 2 and answers[1]["status"] == "ok"
        assert [row["identity"] for row in answers[1]["results"]] == [SYMBOL]
    else:
        assert len(answers) == 1 and first["status"] == "ok" and first["list_complete"] is True
        assert [row["identity"] for row in first["results"]] == [SINK_SITE, SYMBOL]


def test_a_lookup_that_ends_in_time_is_answered_as_before(tmp_path: Path) -> None:
    infer = ScriptedInfer(retrieve({"tool": "search", "parameters": {"query": "copy"}}), final())
    run(tmp_path, infer)
    [reply] = infer.requests[-1].transcript[-1]["responses"]
    assert json.dumps({**reply, "results": []}, sort_keys=True) == json.dumps({
        "coverage_gaps": [], "gaps_truncated": False, "index": 0, "index_manifest_sha256": MANIFEST,
        "list_complete": True, "next_cursor": None, "results": [], "status": "ok", "tool": "search",
        "truncated": False, "withheld_out_of_scope": 1})


def test_a_blind_reply_keeps_the_cursor_to_its_later_pages() -> None:
    from appsec_review.review.cell_retrieval import sanitize_retrieval_response

    rows = [{"identity": SPAN, "kind": "source_span", "payload": {}}, {"identity": LEAD, "kind": "tool_observation", "payload": {}}]
    for cursor in ("next", None):
        reply = sanitize_retrieval_response("find", {
            "results": rows, "pagination": {"next_cursor": cursor}, "coverage_gaps": [], "truncated": False,
        }, scanner_blind=True)
        assert [row["identity"] for row in reply["results"]] == [SPAN]
        assert reply["truncated"] is False and reply["pagination"]["next_cursor"] == cursor


def test_at_the_turn_cap_the_next_turn_must_be_final(tmp_path: Path) -> None:
    search = {"tool": "search", "parameters": {"query": "copy"}}
    infer = ScriptedInfer(retrieve(search), retrieve(search), retrieve(search))
    outcome = run(tmp_path, infer, cap=capability(max_turns=3))
    assert outcome.record.status is CellStatus.TIMED_OUT
    assert [gap.gap_class for gap in outcome.gaps] == [GapClass.BUDGET_GAP]
    assert infer.requests[-1].transcript[-1]["final_required"] is True
    assert outcome.counts["turns"] == 3 and outcome.result is None


def test_query_cap_denies_extra_requests_and_then_requires_final(tmp_path: Path) -> None:
    search = {"tool": "search", "parameters": {"query": "copy"}}
    infer = ScriptedInfer(retrieve(search, search, search), final(SPAN))
    outcome = run(tmp_path, infer, cap=capability(max_queries=2))
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.counts["queries"] == 2
    assert [event["denial_code"] for event in outcome.security_events] == ["query_cap_exceeded"]
    assert infer.requests[1].transcript[1]["final_required"] is True


def test_a_rejected_final_answer_keeps_the_compact_document_in_its_receipt(tmp_path: Path) -> None:
    """Run 2026-11-16-0005: five lane A packages were rejected on shape and the receipts retained nothing of what
    the model wrote (``compact_result`` null), so the rejections could not be diagnosed after the run."""
    from appsec_review.review.compact import Expansion
    sent = {"claims": [{"id": "c1"}], "evidence_requests": [{"question": "q"}]}
    rejection = "red-compact: $: unexpected property evidence_requests; allowed: blocked, chain_seeds, claims, no_claim, schema"

    def expand(compact, labels):
        return Expansion(feedback=["red: claim c1 poc_basis did not satisfy the schema and was dropped"], errors=[rejection])

    outcome = run(tmp_path, ScriptedInfer({"action": "final", "result": sent}), cell_spec=spec(expand=expand))
    assert outcome.record.status is CellStatus.INVALID and outcome.result is None
    receipt = json.loads(outcome.receipt_paths[0].read_text(encoding="utf-8"))
    assert receipt["status"] == "invalid" and receipt["reason"] == "final_result_rejected"
    assert receipt["compact_result"] == sent and receipt["result"] is None
    assert receipt["repair_errors"] == [rejection]
    assert receipt["feedback"] == ["red: claim c1 poc_basis did not satisfy the schema and was dropped"]
    # A direct (unexpanded) answer rejected by the validators is retained the same way.
    direct = run(tmp_path / "direct", ScriptedInfer(final(SINK)))
    receipt = json.loads(direct.receipt_paths[0].read_text(encoding="utf-8"))
    assert receipt["status"] == "invalid" and receipt["compact_result"] == final(SINK)["result"]


def test_citing_an_identity_not_seen_in_the_cell_is_a_schema_error(tmp_path: Path) -> None:
    infer = ScriptedInfer(final(SINK))      # in entity scope but never retrieved or packaged
    outcome = run(tmp_path, infer)
    assert outcome.record.status is CellStatus.INVALID and outcome.result is None
    assert [gap.gap_class for gap in outcome.gaps] == [GapClass.SCHEMA_ERROR]


@pytest.mark.parametrize("turn", [
    {"action": "final", "result": {"hypotheses": []}, "note": "extra"},
    {"action": "retrieve", "requests": []},
    {"action": "shell", "requests": []},
])
def test_malformed_turns_are_invalid(tmp_path: Path, turn) -> None:
    outcome = run(tmp_path, ScriptedInfer(turn))
    assert outcome.record.status is CellStatus.INVALID


def test_retry_creates_a_new_attempt_under_the_same_fingerprint_and_keeps_the_failed_receipt(tmp_path: Path) -> None:
    cap = capability()
    infer = ScriptedInfer(final(OUTSIDE), final(LEAD))
    outcome = run(tmp_path, infer, cap=cap, max_attempts=2, retry_on_invalid_output=True,
                  response_remediation_attempts=0)
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.record.attempts == 2
    first, second = outcome.receipt_paths
    assert (first.name, second.name) == ("attempt-1.json", "attempt-2.json") and first.parent == second.parent
    assert json.loads(first.read_text(encoding="utf-8"))["status"] == "invalid"
    assert first.parent.name == outcome.record.cell_id == cell_fingerprint(spec(), cap)
    # The retry repairs; it never widens tools or caps.
    assert infer.requests[1].repair_errors and infer.requests[1].task_input == infer.requests[0].task_input
    assert outcome.gaps == ()


def test_invalid_output_is_not_retried_unless_enabled(tmp_path: Path) -> None:
    infer = ScriptedInfer(final(OUTSIDE), final(LEAD))
    outcome = run(tmp_path, infer, max_attempts=2, retry_on_invalid_output=False)
    assert outcome.record.status is CellStatus.INVALID and len(infer.requests) == 1


@pytest.mark.parametrize(("error", "status"), [
    (ProviderError("Claude CLI exited 1", retryable=True), CellStatus.FAILED),
    (TimeoutError("slow"), CellStatus.TIMED_OUT),
])
def test_provider_failures_are_worker_gaps_never_exceptions(tmp_path: Path, error, status) -> None:
    infer = ScriptedInfer(error, error)
    outcome = run(tmp_path, infer, max_attempts=2)
    assert outcome.record.status is status and outcome.record.attempts == 2
    assert [gap.gap_class for gap in outcome.gaps] == [GapClass.WORKER_GAP]
    assert len(outcome.receipt_paths) == 2


@pytest.mark.parametrize(("error", "paid_again"), [
    (RuntimeError("can't start new thread"), 1), (OSError(28, "No space left on device"), 1), (KeyError("bug"), 2),
], ids=["thread", "disk", "code"])
def test_a_system_fault_leaves_the_cell_and_a_machine_fault_keeps_its_paid_turns(
        tmp_path: Path, monkeypatch, error, paid_again) -> None:
    monkeypatch.setenv(recording.MODE_ENVIRONMENT, "reuse")

    def cell(number: int, infer):
        with recording.unit_scope(run_root=tmp_path / "2026-10-12-0001", job_id="job_paid", repository_root=None,
                                  target_root=None, run_id="2026-10-12-0001", attempt_id=f"attempt_{number:04d}",
                                  unit_id="unit"):
            return run(tmp_path / str(number), recording.recorded(infer), max_attempts=2)

    turns = (retrieve({"tool": "search", "arguments": {"query": "memcpy"}}), final(SPAN))
    with pytest.raises(type(error)):
        cell(1, ScriptedInfer(turns[0], error))
    restarted = ScriptedInfer(*turns[-paid_again:])
    assert cell(2, restarted).record.status is CellStatus.SUCCEEDED
    assert len(restarted.requests) == paid_again


def test_unparseable_model_output_is_a_schema_error(tmp_path: Path) -> None:
    outcome = run(tmp_path, ScriptedInfer(ModelOutputError("no object")))
    assert outcome.record.status is CellStatus.INVALID
    assert [gap.gap_class for gap in outcome.gaps] == [GapClass.SCHEMA_ERROR]


def test_reuse_skips_inference_and_a_changed_validator_reruns(tmp_path: Path) -> None:
    first = run(tmp_path, ScriptedInfer(retrieve({"tool": "read_excerpt", "parameters": {"identity": SPAN}}),
                                        final(SPAN)))
    never = ScriptedInfer()
    reused = reuse_or_run(spec(), infer=never, core=FakeCore(), capability=capability(),
                          receipts_root=tmp_path / "cells", validate_final=validate)
    assert reused.reused and never.requests == [] and reused.result == first.result
    assert reused.record == first.record
    # A result the current validator rejects is not reused; the cell runs as a new attempt.
    again = ScriptedInfer(final(LEAD))
    rerun = reuse_or_run(spec(), infer=again, core=FakeCore(), capability=capability(),
                         receipts_root=tmp_path / "cells", validate_final=lambda result: ["stricter"])
    assert not rerun.reused and len(again.requests) == 1 and rerun.record.attempts == 2


def test_tampered_receipt_is_an_integrity_error(tmp_path: Path) -> None:
    outcome = run(tmp_path, ScriptedInfer(final(LEAD)))
    path = outcome.receipt_paths[0]
    receipt = json.loads(path.read_text(encoding="utf-8"))
    receipt["result"]["hypotheses"] = []
    path.write_text(json.dumps(receipt), encoding="utf-8")
    with pytest.raises(IntegrityError):
        reuse_or_run(spec(), infer=ScriptedInfer(), core=FakeCore(), capability=capability(),
                     receipts_root=tmp_path / "cells", validate_final=validate)


def test_capability_or_core_bound_to_another_cell_is_an_integrity_error(tmp_path: Path) -> None:
    with pytest.raises(IntegrityError):
        run(tmp_path, ScriptedInfer(), cap=capability(package_id="package-2"))
    core = FakeCore()
    core.manifest_sha256 = "9" * 64
    with pytest.raises(IntegrityError):
        run(tmp_path, ScriptedInfer(), core=core)


def test_fingerprint_tracks_semantic_inputs_but_not_capacity() -> None:
    base = cell_fingerprint(spec(), capability())
    for changed in (spec(evidence_set=(LEAD, SPAN)), spec(guidance_bundle_sha256="5" * 64),
                    spec(model="claude-sonnet-5"), spec(provider="anthropic-api"),
                    spec(validator_version="red-discovery-validator/2"), spec(task_input={"lead": SPAN}),
                    spec(round_delta_sha256="6" * 64), spec(persona="")):
        assert cell_fingerprint(changed, capability()) != base
    assert cell_fingerprint(spec(), capability(max_queries=5)) != base
    assert cell_fingerprint(spec(), capability(tools=("search",))) != base
    # Run identity is not semantic, and neither is evidence ordering; retry and concurrency
    # settings are not fingerprint inputs at all.
    assert cell_fingerprint(spec(), capability(run_id="2026-10-13-0002")) == base
    assert cell_fingerprint(spec(evidence_set=(LEAD, LEAD)), capability()) == base
    assert set(cell_fingerprint.__code__.co_varnames[:cell_fingerprint.__code__.co_argcount]) == {
        "spec", "capability"}
    assert not {"workers", "review_teams", "max_attempts", "pool"} & set(CellSpec.__dataclass_fields__)


def test_retry_settings_do_not_change_the_cell_id(tmp_path: Path) -> None:
    one = run(tmp_path / "a", ScriptedInfer(final(LEAD)), max_attempts=1)
    three = run(tmp_path / "b", ScriptedInfer(final(LEAD)), max_attempts=3, retry_on_invalid_output=True)
    assert one.record.cell_id == three.record.cell_id


def test_retrieval_integrity_errors_are_typed_and_block(tmp_path: Path) -> None:
    class TamperedCore(FakeCore):
        def search(self, **parameters):
            raise RetrievalIntegrityError("index integrity mismatch: source")

    infer = ScriptedInfer(retrieve({"tool": "search", "parameters": {"query": "memcpy"}}), final(LEAD))
    with pytest.raises(IntegrityError):
        run(tmp_path, infer, core=TamperedCore())

    class MessageOnlyCore(FakeCore):
        def search(self, **parameters):
            raise ValueError("integrity mismatch mentioned by an ordinary tool error")

    outcome = run(tmp_path / "plain", ScriptedInfer(retrieve({"tool": "search", "parameters": {"query": "memcpy"}}),
                                                    final(LEAD)), core=MessageOnlyCore())
    assert outcome.record.status is CellStatus.SUCCEEDED
    assert [gap.gap_class for gap in outcome.gaps] == [GapClass.COVERAGE_GAP]


def test_cell_budget_exceeded_times_out_with_a_budget_gap_and_is_never_retried(tmp_path: Path) -> None:
    infer = ScriptedInfer(CellBudgetExceeded("cell_token_cap"), final(LEAD))
    outcome = run(tmp_path, infer, max_attempts=3, retry_on_timeout=True, retry_on_invalid_output=True)
    assert outcome.record.status is CellStatus.TIMED_OUT and outcome.record.attempts == 1
    assert [(gap.gap_class, gap.reason) for gap in outcome.gaps] == [
        (GapClass.BUDGET_GAP, "cell_budget_exceeded:cell_token_cap")]


def test_a_final_turn_over_the_output_cap_keeps_its_answer_and_records_a_budget_gap(tmp_path: Path) -> None:
    """Run 2026-11-16-0005: 5 of 12 hunters ended cell_token_cap after a complete final reply was parsed."""
    outcome = run(tmp_path, ScriptedInfer(over_cap(final(LEAD))), max_attempts=3, retry_on_timeout=True)
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.result == final(LEAD)["result"]
    assert outcome.record.attempts == 1
    assert [(gap.gap_class, gap.reason) for gap in outcome.gaps] == [
        (GapClass.BUDGET_GAP, "model_token_cap: final turn used 9000 of 8000 output tokens")]
    receipt = json.loads(outcome.receipt_paths[0].read_text(encoding="utf-8"))
    assert receipt["status"] == "succeeded" and receipt["result"] == final(LEAD)["result"]
    assert [gap["reason"] for gap in receipt["gaps"]] == ["model_token_cap: final turn used 9000 of 8000 output tokens"]
    assert receipt["gaps"][0]["gap_class"] == "budget_gap" and receipt["gaps"][0]["gap_id"] == outcome.gaps[0].gap_id
    [turn] = receipt["turns"]
    assert turn["output_tokens"] == 9000 and turn["execution"]["failure_category"] is not None
    assert receipt["counts"]["output_tokens"] == 9000


def test_a_final_turn_over_the_output_cap_is_still_validated_like_any_other(tmp_path: Path) -> None:
    outcome = run(tmp_path, ScriptedInfer(over_cap(final(SINK))))      # in entity scope but never seen: a schema error
    assert outcome.record.status is CellStatus.INVALID and outcome.result is None
    assert {(gap.gap_class, gap.reason) for gap in outcome.gaps} == {
        (GapClass.BUDGET_GAP, "model_token_cap: final turn used 9000 of 8000 output tokens"),
        (GapClass.SCHEMA_ERROR, "final_result_rejected")}


def test_a_retrieve_turn_over_the_output_cap_ends_the_cell_as_a_token_cap_timeout(tmp_path: Path) -> None:
    infer = ScriptedInfer(over_cap(retrieve({"tool": "search", "parameters": {"query": "memcpy"}})), final(LEAD))
    # Reasoning cannot go below "low", so asking the turn again has nothing to change.
    outcome = run(tmp_path, infer, cell_spec=spec(reasoning="low"), max_attempts=3, retry_on_timeout=True,
                  retry_on_invalid_output=True)
    assert outcome.record.status is CellStatus.TIMED_OUT and outcome.record.attempts == 1 and outcome.result is None
    assert infer.script == [final(LEAD)]                                 # the cell did not continue
    assert [(gap.gap_class, gap.reason) for gap in outcome.gaps] == [
        (GapClass.BUDGET_GAP, "model_token_cap: retrieve turn used 9000 of 8000 output tokens"),
        (GapClass.BUDGET_GAP, "cell_budget_exceeded:cell_token_cap")]
    receipt = json.loads(outcome.receipt_paths[0].read_text(encoding="utf-8"))
    assert receipt["reason"] == "cell_budget_exceeded:cell_token_cap"
    assert [gap["reason"] for gap in receipt["gaps"]] == [gap.reason for gap in outcome.gaps]


def test_a_retrieve_turn_over_the_output_cap_is_asked_again_with_less_reasoning(tmp_path: Path) -> None:
    infer = ScriptedInfer(over_cap(retrieve({"tool": "search", "parameters": {"query": "memcpy"}})),
                          ModelResult({"schema": TURN_SCHEMA, **final(LEAD)}, 100, 20))
    outcome = run(tmp_path, infer, cell_spec=spec(reasoning="high"), max_attempts=3, retry_on_timeout=True,
                  retry_on_invalid_output=True)
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.record.attempts == 1
    assert [request.reasoning for request in infer.requests] == ["high", "medium"]
    receipt = json.loads(outcome.receipt_paths[0].read_text(encoding="utf-8"))
    assert receipt["turns"][-1]["execution"]["retry_reason"] == "budget"
    # The call that was asked again is paid for: its tokens are in the totals and its request stays traceable.
    counts = {"input_tokens": 200, "output_tokens": 9020, "turns": 1}
    assert {name: receipt["counts"][name] for name in counts} == counts
    assert outcome.counts["output_tokens"] == 9020
    [replaced] = receipt["superseded_turns"]
    assert replaced["output_tokens"] == 9000 and replaced["request_sha256"] != receipt["turns"][0]["request_sha256"]


def test_every_call_of_a_turn_asked_three_times_is_in_the_receipt(tmp_path: Path) -> None:
    look = retrieve({"tool": "search", "parameters": {"query": "memcpy"}})
    infer = ScriptedInfer(look, over_cap(look, 9000), over_cap(look, 8500), final(LEAD))
    outcome = run(tmp_path, infer, cell_spec=spec(reasoning="high"), max_attempts=3, retry_on_timeout=True,
                  retry_on_invalid_output=True)
    assert outcome.record.status is CellStatus.SUCCEEDED and infer.script == []
    receipt = json.loads(outcome.receipt_paths[0].read_text(encoding="utf-8"))
    assert [turn["output_tokens"] for turn in receipt["turns"]] == [10, 10]
    assert [turn["output_tokens"] for turn in receipt["superseded_turns"]] == [9000, 8500]
    assert receipt["counts"]["output_tokens"] == 17_520 and receipt["counts"]["input_tokens"] == 400
    # A restarted worker takes such an answer over like any other.
    reused = reuse_or_run(spec(reasoning="high"), infer=ScriptedInfer(), core=FakeCore(), capability=capability(),
                          receipts_root=tmp_path / "cells", validate_final=validate)
    assert reused.reused and reused.result == outcome.result


def test_a_cell_without_a_repeated_turn_has_no_superseded_turns(tmp_path: Path) -> None:
    receipt = json.loads(run(tmp_path, ScriptedInfer(final(LEAD))).receipt_paths[0].read_text(encoding="utf-8"))
    assert "superseded_turns" not in receipt


def test_an_input_token_cap_overrun_keeps_a_valid_final_and_stops_retrieve(tmp_path: Path) -> None:
    """Run 2026-11-29-0001: dense JSON transcripts exceeded max_input_tokens post-call after valid final replies."""
    kept = run(tmp_path / "final", ScriptedInfer(over_cap(final(LEAD), output_tokens=6357, input_tokens=176_389)),
               cell_spec=spec(max_input_tokens=128_000), max_attempts=3, retry_on_timeout=True)
    assert kept.record.status is CellStatus.SUCCEEDED and kept.result == final(LEAD)["result"]
    assert kept.record.attempts == 1
    assert [(gap.gap_class, gap.reason) for gap in kept.gaps] == [
        (GapClass.BUDGET_GAP, "model_token_cap: final turn used 176389 of 128000 input tokens")]
    receipt = json.loads(kept.receipt_paths[0].read_text(encoding="utf-8"))
    assert receipt["counts"]["input_tokens"] == 176_389 and receipt["turns"][0]["execution"]["failure_category"] == "budget"

    stopped_infer = ScriptedInfer(
        over_cap(retrieve({"tool": "search", "parameters": {"query": "memcpy"}}),
                 output_tokens=7270, input_tokens=209_906),
        final(LEAD),
    )
    stopped = run(tmp_path / "retrieve", stopped_infer, cell_spec=spec(max_input_tokens=128_000),
                  max_attempts=3, retry_on_timeout=True, retry_on_invalid_output=True)
    assert stopped.record.status is CellStatus.TIMED_OUT and stopped.record.attempts == 1 and stopped.result is None
    assert stopped_infer.script == [final(LEAD)]
    assert [(gap.gap_class, gap.reason) for gap in stopped.gaps] == [
        (GapClass.BUDGET_GAP, "model_token_cap: retrieve turn used 209906 of 128000 input tokens"),
        (GapClass.BUDGET_GAP, "cell_budget_exceeded:cell_token_cap")]


def test_default_cell_capability_and_retrieval_do_not_truncate_tool_response_bytes(tmp_path: Path) -> None:
    """A row larger than its page comes whole, and alone, while the conversation has room for it."""
    from appsec_review.jobs.job_inference_security_review.teams import MAX_RESULT_BYTES
    from appsec_review.retrieval.core import RetrievalLimits

    assert MAX_RESULT_BYTES is None
    limits = RetrievalLimits()
    assert limits.max_response_bytes is None and limits.max_excerpt_bytes is None

    default_cap = CellCapability.issue(
        run_id="run-1", manifest_sha256=MANIFEST, package_id="package-1", package_sha256="3" * 64,
        role=Role.HYPOTHESIS_HUNTER, round=0, tools=("search", "read_excerpt", "query_cfg_function"),
        indexes=("source",), entities=(SPAN, SINK, LEAD), max_queries=8, max_turns=4, page_size=10, max_depth=2,
    )
    assert default_cap.max_result_bytes is None
    assert default_cap.body()["max_result_bytes"] is None
    assert cell_fingerprint(spec(), default_cap) == cell_fingerprint(spec(), default_cap)

    large_blob = "z" * 120_000

    class UncappedCore(FakeCore):
        def search(self, *, query, **kw):
            return self._envelope("search", [
                {"identity": SINK, "index": "source", "kind": "snippet", "text": large_blob},
                {"identity": OUTSIDE, "index": "source", "kind": "snippet", "text": "out-of-scope"},
            ])

    infer = ScriptedInfer(
        retrieve({"tool": "search", "parameters": {"query": "large"}}),
        final(SINK),
    )
    outcome = run(tmp_path / "uncapped", infer, core=UncappedCore(), cap=default_cap,
                  cell_spec=spec(max_input_tokens=128_000))
    assert outcome.record.status is CellStatus.SUCCEEDED and outcome.result == final(SINK)["result"]
    response = infer.requests[1].transcript[-1]["responses"][0]
    assert response["truncated"] is False
    assert len(response["results"]) == 1
    assert response["results"][0]["text"] == large_blob

    class TwoRowCore(UncappedCore):
        def search(self, *, query, **kw):
            return self._envelope("search", [
                {"identity": identity, "index": "source", "kind": "snippet", "text": large_blob}
                for identity in (SINK, LEAD)])

    infer = ScriptedInfer(retrieve({"tool": "search", "parameters": {"query": "large"}}), final(SINK))
    run(tmp_path / "two-rows", infer, core=TwoRowCore(), cap=default_cap, cell_spec=spec(max_input_tokens=128_000))
    response = infer.requests[1].transcript[-1]["responses"][0]
    assert response["truncated"] is True
    assert [(row["identity"], row["text"]) for row in response["results"]] == [(SINK, large_blob)]


def test_input_tokens_reaching_85_percent_of_cap_sets_final_required_without_truncating_responses(tmp_path: Path) -> None:
    """When provider-reported input_tokens reaches >= 85% of max_input_tokens, final_required is set without byte truncation."""
    large_blob = "abcd " * 2_000

    class LargeCore(FakeCore):
        def search(self, *, query, **kw):
            return self._envelope("search", [{"identity": SINK, "index": "source", "kind": "snippet", "text": large_blob}])

    default_cap = CellCapability.issue(
        run_id="run-1", manifest_sha256=MANIFEST, package_id="package-1", package_sha256="3" * 64,
        role=Role.HYPOTHESIS_HUNTER, round=0, tools=("search",), indexes=("source",),
        entities=(SPAN, SINK, LEAD), max_queries=16, max_turns=4, page_size=10, max_depth=2,
    )
    near_cap_infer = ScriptedInfer(
        ModelResult({"schema": TURN_SCHEMA, **retrieve({"tool": "search", "parameters": {"query": "q1"}})},
                    input_tokens=27_200, output_tokens=400),
        final(SINK),
    )
    succeeded = run(tmp_path / "near-cap", near_cap_infer, core=LargeCore(), cap=default_cap,
                    cell_spec=spec(max_input_tokens=32_000))
    assert succeeded.record.status is CellStatus.SUCCEEDED and succeeded.result == final(SINK)["result"]
    app_turn = near_cap_infer.requests[1].transcript[-1]
    assert app_turn["final_required"] is True
    assert app_turn["responses"][0]["results"][0]["text"] == large_blob

    ignored_infer = ScriptedInfer(
        ModelResult({"schema": TURN_SCHEMA, **retrieve({"tool": "search", "parameters": {"query": "q1"}})},
                    input_tokens=27_200, output_tokens=400),
        retrieve({"tool": "search", "parameters": {"query": "extra"}}),
    )
    ignored = run(tmp_path / "ignored", ignored_infer, core=LargeCore(), cap=default_cap,
                  cell_spec=spec(max_input_tokens=32_000))
    assert ignored.record.status is CellStatus.TIMED_OUT
    assert [(gap.gap_class, gap.reason) for gap in ignored.gaps] == [
        (GapClass.BUDGET_GAP, "cap_reached_without_final")]

    # Turn 1 is below 85% (100,000 of 128,000), but its page of 19,000 bytes projects turn 2 to 85% or more,
    # so turn 2 immediately receives final_required=True, with the page whole.
    huge_blob = "efgh " * 3_800

    class HugeCore(FakeCore):
        def search(self, *, query, **kw):
            return self._envelope("search", [{"identity": SINK, "index": "source", "kind": "snippet", "text": huge_blob}])

    projected_infer = ScriptedInfer(
        ModelResult({"schema": TURN_SCHEMA, **retrieve({"tool": "search", "parameters": {"query": "q1"}})},
                    input_tokens=100_000, output_tokens=400),
        final(SINK),
    )
    projected = run(tmp_path / "projected-near-cap", projected_infer, core=HugeCore(), cap=default_cap,
                    cell_spec=spec(max_input_tokens=128_000))
    assert projected.record.status is CellStatus.SUCCEEDED and projected.result == final(SINK)["result"]
    projected_turn = projected_infer.requests[1].transcript[-1]
    assert projected_turn["final_required"] is True
    assert projected_turn["responses"][0]["results"][0]["text"] == huge_blob


class RowsCore(FakeCore):
    """``search`` answers with one row whose inner list ``edges`` has as many entries of 100 bytes as the query says."""

    @staticmethod
    def edges(count: str) -> list[dict[str, Any]]:
        return [{"n": n, "text": "e" * 80} for n in range(int(count))]

    def search(self, *, query, **kw):
        return self._envelope("search", [{"identity": SINK, "index": "source", "kind": "snippet", "name": f"row_{query}",
                                          "payload": {"edges": self.edges(query)}}])


def _ask(*sizes: int) -> dict[str, Any]:
    return retrieve(*({"tool": "search", "parameters": {"query": str(size)}} for size in sizes))


def _large_rows(tmp_path: Path, *script: Any, **limits: Any):
    infer = ScriptedInfer(*script)
    outcome = run(tmp_path, infer, core=RowsCore(), cap=capability(
        max_turns=8, max_result_bytes=None, **{"max_queries": 16, **limits}), cell_spec=spec(max_input_tokens=200_000))
    assert outcome.record.status is CellStatus.SUCCEEDED
    return outcome, [request.transcript[-1] for request in infer.requests[1:]]


def test_a_row_that_leaves_the_next_turn_no_room_is_shortened_with_a_mark_and_a_gap(tmp_path: Path) -> None:
    """The row fits in the turn's 256 KB, but then the cell could not ask anything more."""
    outcome, turns = _large_rows(tmp_path, _ask(2_300), _ask(3), final(SINK))
    row = turns[0]["responses"][0]["results"][0]
    shown = row["payload"]["edges"]
    assert 0 < len(shown) < 2_300 and shown == RowsCore.edges("2300")[:len(shown)]
    assert row["identity"] == SINK and row["shortened"]["cut"] == {"payload.edges": f"{len(shown)} of 2300 entries shown"}
    assert 256 * 1024 - 32 * 1024 < row["shortened"]["whole_row_bytes"] < 256 * 1024
    assert "no room for the whole row" in row["shortened"]["rest"]
    assert turns[0]["responses"][0]["truncated"] is True and turns[0]["final_required"] is False
    assert turns[1]["responses"][0]["results"][0]["payload"]["edges"] == RowsCore.edges("3")
    assert [(gap.gap_class, gap.reason) for gap in outcome.gaps] == [
        (GapClass.BUDGET_GAP, 'row_not_shown_whole: search: Q1 | snippet | row_2300: '
                              f'{{"payload.edges": "{len(shown)} of 2300 entries shown"}}')]
    receipt = json.loads(outcome.receipt_paths[0].read_text(encoding="utf-8"))
    assert receipt["turns"][0]["retrievals"][0]["shortened_row_bytes"] == row["shortened"]["whole_row_bytes"]


def test_a_large_row_leaves_room_for_the_other_requests_and_comes_whole_when_asked_alone(tmp_path: Path) -> None:
    outcome, turns = _large_rows(tmp_path, _ask(1_100, 4, 5), _ask(1_100), final(SINK))
    large, *others = turns[0]["responses"]
    assert [answer["status"] for answer in turns[0]["responses"]] == ["ok"] * 3 and turns[0]["final_required"] is False
    assert [answer["results"][0]["payload"]["edges"] for answer in others] == [RowsCore.edges("4"), RowsCore.edges("5")]
    mark = large["results"][0]["shortened"]
    assert "of 1100 entries shown" in mark["cut"]["payload.edges"]
    assert "send the same request again as the only request of your next turn" in mark["rest"]
    again = turns[1]["responses"][0]
    assert again["results"][0]["payload"]["edges"] == RowsCore.edges("1100") and "shortened" not in again["results"][0]
    assert outcome.gaps == ()


def test_the_last_turn_uses_the_room_the_next_one_would_need(tmp_path: Path) -> None:
    outcome, turns = _large_rows(tmp_path, _ask(2_300), final(SINK), max_queries=1)
    assert turns[0]["responses"][0]["results"][0]["payload"]["edges"] == RowsCore.edges("2300")
    assert turns[0]["final_required"] is True and outcome.gaps == ()


def test_a_reused_answer_near_the_input_cap_leads_to_the_same_next_request(tmp_path: Path) -> None:
    def second_request(name: str, **source):
        infer = ScriptedInfer(
            ModelResult({"schema": TURN_SCHEMA, **retrieve({"tool": "search", "parameters": {"query": "q1"}})},
                        input_tokens=27_200, output_tokens=400, **source),
            final(SINK),
        )
        run(tmp_path / name, infer, cell_spec=spec(max_input_tokens=32_000))
        return infer.requests[1]

    live = second_request("live")
    assert live.transcript[-1]["final_required"] is True
    assert second_request("reused", usage_source="replay", usage_unavailable_reason="recorded_replay") == live


@pytest.mark.parametrize("last, asked", [(final(LEAD), 0), (final(OUTSIDE), 3)], ids=["repaired", "used-up"])
def test_a_restarted_cell_reuses_invalid_answers_only_if_a_valid_one_came(tmp_path, monkeypatch, last, asked) -> None:
    monkeypatch.setenv(recording.MODE_ENVIRONMENT, "reuse")
    script = (retrieve({"tool": "search", "parameters": {"query": "q1"}}),
              ModelOutputError("no object", raw_response="prose"), final(OUTSIDE), last)

    def attempt(number: int, infer: ScriptedInfer):
        with recording.unit_scope(run_root=tmp_path / "2026-10-12-0001", job_id="job_x", repository_root=None,
                                  target_root=None, attempt_id=f"attempt_{number:04d}"):
            return run(tmp_path / str(number), recording.recorded(infer), response_remediation_attempts=2)

    first = attempt(1, ScriptedInfer(*script))
    again = ScriptedInfer(*script[len(script) - asked:])
    second = attempt(2, again)
    assert len(again.requests) == asked and not again.script
    assert (second.record.status, second.result, second.counts["turns"]) == (
        first.record.status, first.result, first.counts["turns"])
    assert first.record.status is (CellStatus.INVALID if asked else CellStatus.SUCCEEDED)


def test_reuse_basis_replaces_manifest_and_package_identity_in_the_fingerprint() -> None:
    base = cell_fingerprint(spec(reuse_basis="9" * 64), capability())
    moved = cell_fingerprint(spec(reuse_basis="9" * 64, manifest_sha256="7" * 64, package_id="package-2",
                                  package_sha256="8" * 64),
                             capability(manifest_sha256="7" * 64, package_id="package-2", package_sha256="8" * 64))
    assert base == moved
    assert cell_fingerprint(spec(reuse_basis="0" * 64), capability()) != base
    assert cell_fingerprint(spec(), capability()) != base


def test_receipt_hashes_ignore_response_wall_clock_fields(tmp_path: Path) -> None:
    class SlowCore(FakeCore):
        def _envelope(self, tool, results):
            return {**super()._envelope(tool, results), "duration_ms": 917}

    receipts = []
    for name, core in (("fast", FakeCore()), ("slow", SlowCore())):
        infer = ScriptedInfer(retrieve({"tool": "search", "parameters": {"query": "memcpy"}}), final(SPAN))
        outcome = run(tmp_path / name, infer, core=core)
        doc = json.loads(outcome.receipt_paths[0].read_text(encoding="utf-8"))
        for turn in doc.get("turns", ()):
            if isinstance(turn.get("hunter_dispatch"), dict):
                turn["hunter_dispatch"] = {
                    **turn["hunter_dispatch"],
                    "execution_id": "<per-invocation>",
                    "invocation_id": "<per-invocation>",
                }
            turn["execution"]["invocation_id"] = "<per-invocation>"
            for item in turn.get("retrievals", ()):
                if isinstance(item, dict) and "duration_ms" in item:
                    item["duration_ms"] = 0
        receipts.append(doc)
    assert receipts[0]["result_sha256"] == receipts[1]["result_sha256"]
    assert (receipts[0]["turns"][0]["retrievals"][0]["activity"]["return_sha256"]
            == receipts[1]["turns"][0]["retrievals"][0]["activity"]["return_sha256"])
    assert (receipts[0]["turns"][0]["retrievals"][0]["response_sha256"]
            == receipts[1]["turns"][0]["retrievals"][0]["response_sha256"])
    assert receipts[0]["turns"][-1]["transcript_sha256"] == receipts[1]["turns"][-1]["transcript_sha256"]
    assert receipts[0] == receipts[1]


# ------------------------------------------------------------------------------------------------ result memo

MEMO_RUN = "2026-10-12-0001"
CLAIM = "claim-" + "9" * 64


def blue_spec(round: int = 0, **overrides) -> CellSpec:
    values = dict(lane=Lane.LEAD, role=Role.BLUE_TEAM_REFUTER, claim_id=CLAIM, strategy=None, task="blue_control",
                  round=round, round_delta_sha256=None if round == 0 else "d" * 64)
    values.update(overrides)
    return spec(**values)


def blue_capability(round: int = 0) -> CellCapability:
    return capability(role=Role.BLUE_TEAM_REFUTER, round=round)


def memo_run(tmp_path: Path, infer, memo, *, round: int = 0, validate_final=validate, **overrides):
    return reuse_or_run(blue_spec(round, **overrides), infer=infer, core=FakeCore(),
                        capability=blue_capability(round), receipts_root=tmp_path / "cells",
                        validate_final=validate_final, memo=memo)


def memo_for(cache, run_id: str = MEMO_RUN):
    from appsec_review.review.result_cache import Memo
    return Memo(cache, run_id)


def seed_pointer(cache, pointer, *, round: int = 1) -> None:
    from appsec_review.review.result_cache import memo_key
    cache.entries[memo_key(blue_spec(round), blue_capability(round), MEMO_RUN)] = pointer.encode()


def test_a_later_round_reuses_the_memoized_result_through_its_own_receipt(tmp_path: Path) -> None:
    from appsec_review.review.result_cache import InMemoryResultCache, MemoPointer
    from appsec_review.storage import file_sha256
    cache = InMemoryResultCache()
    first = memo_run(tmp_path, ScriptedInfer(retrieve({"tool": "read_excerpt", "parameters": {"identity": SPAN}}),
                                             final(SPAN)), memo_for(cache))
    assert (first.reused, first.reuse_source, first.memo_status) == (False, None, "miss")
    assert list(cache.entries.values()) == [MemoPointer(first.record.cell_id, 1, first.record.receipt_sha256).encode()]
    never = ScriptedInfer()
    second = memo_run(tmp_path, never, memo_for(cache), round=1)
    assert never.requests == [] and second.result == first.result      # SPAN was retrieved by the source cell
    assert (second.reused, second.reuse_source, second.memo_status) == (True, "memo", "hit")
    assert second.record.cell_id != first.record.cell_id and second.record.status is CellStatus.SUCCEEDED
    path = tmp_path / "cells" / second.record.cell_id / f"attempt-{second.record.attempts}.json"
    assert second.receipt_paths == (path,) and file_sha256(path) == second.record.receipt_sha256
    receipt = json.loads(path.read_text(encoding="utf-8"))
    assert receipt["reused_from"] == {"cell_id": first.record.cell_id, "attempt": 1,
                                      "receipt_sha256": first.record.receipt_sha256,
                                      "memo_key": next(iter(cache.entries))}
    assert receipt["turns"] == [] and set(receipt["counts"].values()) == {0}
    assert receipt["capability_sha256"] == blue_capability(1).capability_sha256
    assert receipt["seen_identities"] == json.loads(first.receipt_paths[0].read_text())["seen_identities"]
    assert set(second.counts.values()) == {0} and second.gaps == () and cache.puts == 1
    # A resumed attempt reuses the memo receipt as this cell's own; a memo receipt is never a memo source.
    resumed = memo_run(tmp_path, ScriptedInfer(), memo_for(InMemoryResultCache()), round=1)
    assert (resumed.reuse_source, resumed.record) == ("receipt", second.record)
    seed_pointer(cache, MemoPointer(second.record.cell_id, 1, second.record.receipt_sha256), round=2)
    third = memo_run(tmp_path, ScriptedInfer(final(LEAD)), memo_for(cache), round=2)
    assert (third.reused, third.memo_status) == (False, "miss")


@pytest.mark.parametrize("pointer", ["forged", "mismatched_sha", "self", "failed_source", "tampered_source"])
def test_an_untrusted_memo_pointer_is_a_miss_and_the_cell_runs(tmp_path: Path, pointer: str) -> None:
    from appsec_review.review.result_cache import InMemoryResultCache, MemoPointer
    from appsec_review.storage import file_sha256
    cache = InMemoryResultCache()
    if pointer == "failed_source":
        source = memo_run(tmp_path, ScriptedInfer(ProviderError("provider down", retryable=True)), None)
        assert source.record.status is CellStatus.FAILED
    else:
        source = memo_run(tmp_path, ScriptedInfer(final(LEAD)), None)
    sha = file_sha256(source.receipt_paths[0])
    seed_pointer(cache, {
        "forged": MemoPointer("cell-" + "e" * 64, 1, sha),
        "mismatched_sha": MemoPointer(source.record.cell_id, 1, "0" * 64),
        "self": MemoPointer(cell_fingerprint(blue_spec(1), blue_capability(1)), 1, sha),
        "failed_source": MemoPointer(source.record.cell_id, 1, sha),
        "tampered_source": MemoPointer(source.record.cell_id, 1, sha),
    }[pointer])
    if pointer == "tampered_source":
        source.receipt_paths[0].write_text(source.receipt_paths[0].read_text().replace(LEAD, SPAN))
    infer = ScriptedInfer(final(LEAD))
    outcome = memo_run(tmp_path, infer, memo_for(cache), round=1)
    assert len(infer.requests) == 1 and outcome.record.status is CellStatus.SUCCEEDED
    assert (outcome.reused, outcome.reuse_source, outcome.memo_status) == (False, None, "miss")


def test_a_memoized_result_that_fails_revalidation_is_a_miss(tmp_path: Path) -> None:
    from appsec_review.review.result_cache import InMemoryResultCache
    cache = InMemoryResultCache()
    memo_run(tmp_path, ScriptedInfer(final(LEAD)), memo_for(cache))
    stricter = lambda result: [] if result == final(SPAN)["result"] else ["stricter"]  # noqa: E731
    infer = ScriptedInfer(retrieve({"tool": "read_excerpt", "parameters": {"identity": SPAN}}), final(SPAN))
    outcome = memo_run(tmp_path, infer, memo_for(cache), round=1, validate_final=stricter)
    assert len(infer.requests) == 2 and (outcome.reused, outcome.memo_status) == (False, "miss")


def test_memo_entries_never_cross_runs_and_an_unavailable_store_only_runs_the_cell(tmp_path: Path) -> None:
    from appsec_review.review.result_cache import InMemoryResultCache
    cache = InMemoryResultCache()
    memo_run(tmp_path / "a", ScriptedInfer(final(LEAD)), memo_for(cache))
    other = ScriptedInfer(final(LEAD))
    assert memo_run(tmp_path / "a", other, memo_for(cache, "2026-10-12-0002"), round=1).memo_status == "miss"
    assert len(other.requests) == 1
    down = InMemoryResultCache(available=False)
    infer = ScriptedInfer(final(LEAD))
    outcome = memo_run(tmp_path / "b", infer, memo_for(down))
    assert outcome.record.status is CellStatus.SUCCEEDED and len(infer.requests) == 1
    assert (outcome.reused, outcome.memo_status) == (False, "unavailable") and down.unavailable == 2


def test_cells_without_a_memo_or_a_claim_never_consult_it(tmp_path: Path) -> None:
    from appsec_review.review.result_cache import InMemoryResultCache
    cache = InMemoryResultCache()
    plain = memo_run(tmp_path, ScriptedInfer(final(LEAD)), None)
    unbound = memo_run(tmp_path / "x", ScriptedInfer(final(LEAD)), memo_for(cache), claim_id=None)
    assert plain.memo_status is None and unbound.memo_status is None and cache.gets == cache.puts == 0


def test_a_receipt_with_a_malformed_memo_source_is_an_integrity_error(tmp_path: Path) -> None:
    outcome = run(tmp_path, ScriptedInfer(final(LEAD)))
    path = outcome.receipt_paths[0]
    receipt = json.loads(path.read_text(encoding="utf-8"))
    receipt["reused_from"] = {"cell_id": outcome.record.cell_id}
    path.write_text(json.dumps(receipt), encoding="utf-8")
    with pytest.raises(IntegrityError, match="memo source"):
        reuse_or_run(spec(), infer=ScriptedInfer(), core=FakeCore(), capability=capability(),
                     receipts_root=tmp_path / "cells", validate_final=validate)
