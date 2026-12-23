"""What an ESBMC result says, checked on recorded ESBMC output through the real engine and runtime."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.container_runtime.executor import ImageMismatchError, ImageUnavailableError
from appsec_review.jobs.job_esbmc_analysis.analysis import EsbmcAnalysis
from appsec_review.review.bounded_analysis import BoundedAnalysisContext, summary
from tests.unit.job_cbmc_analysis.test_cbmc_analysis import SEED, run_units, runtime_fixture
from tests.unit.job_esbmc_analysis.support import ReplayExecutor, check, seed, settings, unit_fixture

TIMEOUT = (124, "Parsing\n")
NO_HEADER = (6, "/target/source/unit.c:1:10: fatal error: 'missing.h' file not found\nERROR: PARSING ERROR\n")


def failures(result):
    return [item for item in result["properties"] if item["status"] == "FAILURE" and item["kind"] == "safety"]


def test_a_reachable_overrun_is_a_candidate_at_its_source_line(tmp_path):
    [result], executor = check(tmp_path, "read_at")
    assert result["judgment"] == "counterexample_candidate" and result["counterexample_basis"] == "direct"
    assert [item["source"]["path"] for item in failures(result)] == ["native/unit.c"]
    assert failures(result)[0]["source"]["line"] == 9 and failures(result)[0]["trace"]
    assert executor.keys == ["unit.c symbols", "unit.c goto", "check read_at 6"]
    assert result["seed_observation_ids"] == seed("read_at")["observation_ids"]


def test_a_pass_states_its_bounds_and_what_it_can_miss(tmp_path):
    [result], executor = check(tmp_path, "read_at_fixed")
    assert result["judgment"] == "bounded_pass" and result["gaps"] == [] and result["candidate_count"] == 0
    assert result["bounds"] == {"input_limit": 16, "unwind": 20, "object_state": "none", "search_complete": True}
    assert result["branch_coverage"]["branches"] == result["branch_coverage"]["reached"] == 2
    assert executor.keys[2:] == ["check read_at_fixed 6", "check read_at_fixed 20", "coverage read_at_fixed 20"]
    # The limit stands in the result itself, not only in the documentation.
    assert "does not prove the function safe" in result["reason"]
    assert "one struct member into another can be missed" in result["reason"]
    assert any("struct" in item for item in result["false_safe_conditions"])
    assert "counterexample_basis" not in result


def test_a_pass_that_never_reached_a_branch_says_so(tmp_path):
    [result], _ = check(tmp_path, "find_marker")
    assert result["judgment"] == "bounded_pass" and result["gaps"] == ["branches_not_reached"]
    coverage = result["branch_coverage"]
    assert coverage["reached"] < coverage["branches"]
    assert f"{coverage['reached']} of {coverage['branches']} branch outcomes were reached" in result["reason"]


def test_a_larger_input_replaces_a_smaller_pass_with_the_member_overrun_it_finds(tmp_path):
    [result], executor = check(tmp_path, "set_tag")
    assert [(item["judgment"], item["input_limit"]) for item in result["rounds"] if item["kind"] == "check"] == [
        ("bounded_pass", 4), ("counterexample_candidate", 16)]
    assert result["judgment"] == "counterexample_candidate" and result["bounds"]["input_limit"] == 16
    # ESBMC sees the members of an object only when it is allocated with its own type.
    assert "struct record * a0 = (struct record *)malloc(sizeof(*a0));" in executor.sources["check set_tag 6"]


def test_a_loop_beyond_the_unwind_limit_is_undecided(tmp_path):
    [result], executor = check(tmp_path, "mix")
    assert result["judgment"] == "inconclusive" and "unwinding_incomplete" in result["gaps"]
    assert executor.keys[2:] == ["check mix 6", "check mix 20"]
    assert result["bounds"]["search_complete"] is False and result["candidate_count"] == 0


def test_a_failure_behind_a_missing_callee_names_the_stub(tmp_path):
    [result], _ = check(tmp_path, "pick")
    assert result["judgment"] == "counterexample_candidate"
    assert result["counterexample_basis"] == "stubbed_callee" and result["stubs_reached"] == ["lookup"]
    assert result["dependencies"]["stubbed"] == ["lookup"]


def test_object_state_decides_what_a_method_result_means(tmp_path):
    results, executor = check(tmp_path, "push", "last", "at")
    push, last, at = (next(item for item in results if item["function"] == f"Window::{name}")
                      for name in ("push", "last", "at"))
    # Every state passes, so the pass stands for any object.
    assert push["judgment"] == "bounded_pass" and push["bounds"]["object_state"] == "arbitrary"
    assert [item["object_state"] for item in push["object_states"]] == ["constructed", "arbitrary"]
    # Only a state that no caller may be able to create fails.
    assert last["judgment"] == "counterexample_candidate"
    assert last["counterexample_basis"] == "arbitrary_object_state"
    # A freshly constructed object already fails, so nothing else needs checking.
    assert at["judgment"] == "counterexample_candidate" and at["counterexample_basis"] == "direct"
    assert "check at constructed 6" in executor.keys and "check at 6" not in executor.keys


def test_a_fresh_object_cannot_pass_for_states_that_were_not_decided(tmp_path):
    [result], _ = check(tmp_path, "push", overrides={"check push 6": TIMEOUT})
    assert result["judgment"] == "inconclusive" and "timeout" in result["gaps"]
    assert [item["judgment"] for item in result["object_states"]] == ["bounded_pass", "inconclusive"]
    assert "does not prove" not in result["reason"] and result["false_safe_conditions"]


def test_a_pass_keeps_its_smaller_bounds_when_the_larger_ones_do_not_finish(tmp_path):
    [result], _ = check(tmp_path, "read_at_fixed", overrides={
        "check read_at_fixed 20": TIMEOUT, "coverage read_at_fixed 6": TIMEOUT})
    assert result["judgment"] == "bounded_pass" and result["bounds"]["input_limit"] == 4
    assert "larger_bound_incomplete" in result["gaps"]


def test_a_pass_without_a_branch_count_is_marked(tmp_path):
    [result], _ = check(tmp_path, "read_at_fixed", overrides={"coverage read_at_fixed 20": TIMEOUT})
    assert result["judgment"] == "bounded_pass" and result["gaps"] == ["branch_coverage_unavailable"]
    assert "is unknown" in result["reason"]


def test_a_unit_esbmc_cannot_parse_is_one_gap_with_its_error(tmp_path):
    results, executor = check(tmp_path, "read_at", "mix", overrides={"unit.c symbols": NO_HEADER})
    [result] = results
    assert result["judgment"] == "inconclusive" and result["gaps"] == ["parse_error"]
    assert "'missing.h' file not found" in result["reason"]
    assert result["seed_observation_ids"] == seed("read_at")["observation_ids"]
    assert executor.keys == ["unit.c symbols"]


@pytest.mark.parametrize("missing", [True, False], ids=["header-missing", "readable"])
def test_build_image_headers_are_searched_last_and_only_when_one_is_missing(tmp_path, missing):
    scope, row, unit = unit_fixture(tmp_path, "unit.c")
    (scope.case_root / "sysroot/usr/include/x86_64-linux-gnu").mkdir(parents=True)
    executor = ReplayExecutor(unit.job.run_root)
    engine = EsbmcAnalysis(unit, settings(), executor_factory=lambda *_: executor)
    execute, searched = executor.execute, []

    def library_user(request):
        argv = request.argv
        searched.append([argv[at + 1] for at, flag in enumerate(argv) if flag == "--idirafter"])
        absent = missing and not searched[-1]
        executor.answers["unit.c symbols"] = NO_HEADER if absent else recorded
        return execute(request)

    recorded, executor.execute = executor.answers["unit.c symbols"], library_user
    [result] = engine.translation_unit(scope, row, [seed("read_at")], scope.case_root)
    headers = ["/target/sysroot/usr/include/x86_64-linux-gnu", "/target/sysroot/usr/include"]
    assert result["judgment"] == "counterexample_candidate"
    assert searched == ([[], headers, headers, headers] if missing else [[], [], []])
    assert ("/target/sysroot/usr/include" in result["admitted_compile_arguments"]) == missing


def test_a_finding_outside_any_function_and_a_constructor_get_readable_reasons(tmp_path):
    scope, row, unit = unit_fixture(tmp_path, "unit.cpp")
    outside = {**seed("push"), "start_line": 1, "end_line": 1}
    constructor = {**seed("push"), "start_line": 4, "end_line": 4}
    engine = EsbmcAnalysis(unit, settings(), executor_factory=lambda *_: ReplayExecutor(unit.job.run_root))
    first, second = engine.translation_unit(scope, row, [outside, constructor], scope.case_root)
    assert first["judgment"] == second["judgment"] == "not_attempted"
    assert first["gaps"] == ["function_missing"] and " " in first["reason"]
    assert second["gaps"] == ["constructor_or_destructor"] and " " in second["reason"]


@pytest.mark.parametrize("last,spent,code,judged", [
    ("check read_at_fixed 6", 240, "function_time_budget", "bounded_pass"),
    ("unit.c goto", 1200, "time_budget", "not_attempted"),
], ids=["function", "job"])
def test_an_exhausted_time_budget_launches_nothing_more(tmp_path, last, spent, code, judged):
    scope, row, unit = unit_fixture(tmp_path, "unit.c")
    executor = ReplayExecutor(unit.job.run_root)
    ticks = SimpleNamespace(now=0.0)
    engine = EsbmcAnalysis(unit, settings(), executor_factory=lambda *_: executor, clock=lambda: ticks.now)
    execute = executor.execute

    def slow(request):
        result = execute(request)
        if executor.keys[-1] == last:
            ticks.now += spent
        return result

    executor.execute = slow
    [result] = engine.translation_unit(scope, row, [seed("read_at_fixed")], scope.case_root)
    assert executor.keys[-1] == last and result["judgment"] == judged
    assert code in {gap for item in result["rounds"] for gap in item["gaps"]}
    assert result["gaps"] == ([code] if judged == "not_attempted" else [
        "branch_coverage_unavailable", "larger_bound_incomplete"])


def test_an_image_that_changes_during_the_job_is_refused(tmp_path):
    scope, row, unit = unit_fixture(tmp_path, "unit.c")
    executor = ReplayExecutor(unit.job.run_root)
    engine = EsbmcAnalysis(unit, settings(), executor_factory=lambda *_: executor)
    engine.translation_unit(scope, row, [seed("read_at")], scope.case_root)
    executor.image = "sha256:" + "d" * 64
    [result] = engine.translation_unit(scope, row, [seed("mix")], scope.case_root)
    assert result["judgment"] == "not_attempted" and result["gaps"] == ["image_mismatch"]


# --- through the runtime ----------------------------------------------------------------------------


def finish(harness):
    run_units(harness)
    accepted = harness.runner.finalize_attempt(harness.job, harness.claim)
    return accepted, accepted["result"]["outputs"]


def published(harness, outputs):
    from appsec_review.indexing.store import ShardSet
    from appsec_review.retrieval.index import load_verified_manifest

    reference = outputs["acceptance.publish_handoff"]["index_manifest"]
    manifest, _ = load_verified_manifest(harness.root, harness.root / reference["path"], reference["sha256"])
    store = ShardSet(harness.root, manifest["indexes"])
    shards = [item for item in manifest["indexes"] if item["producer"].get("job") == "job_esbmc_analysis"]
    scope = SimpleNamespace(run_root=harness.root, store=store,
                            select=lambda predicate: tuple(s for s in manifest["indexes"] if predicate(s)),
                            shard_sha256=lambda shard: shard["sha256"])
    return [row["payload"] for row in store.entities(shards, kinds=("review_signal",))], scope


def test_a_published_pass_reaches_its_finding_with_its_limits(tmp_path):
    harness = runtime_fixture(tmp_path, checker="esbmc", executor_factory=ReplayExecutor)
    accepted, outputs = finish(harness)
    assert accepted["status"]["terminal_status"] == "SUCCEEDED"
    [payload], scope = published(harness, outputs)
    assert payload["schema"] == "appsec-review/esbmc-result/1" and payload["judgment"] == "bounded_pass"
    shown = summary(payload)
    assert shown["engine"] == "esbmc" and shown["bounds"]["input_limit"] == 16
    assert "one struct member into another can be missed" in shown["reason"]
    assert shown["false_safe_conditions"] == payload["false_safe_conditions"] != []
    context = BoundedAnalysisContext(scope)
    finding = SEED["observation_ids"][0]
    entries, gaps = context.for_leads([SimpleNamespace(path="native/main.c", observation_id=finding)])
    assert len(entries) == 1 and entries[0].role == "bounded_analysis" and gaps == []
    other, missing = context.for_leads(
        [SimpleNamespace(path="native/main.c", observation_id="asr:tool_observation:" + "d" * 64)])
    assert other == [] and [(gap.state, "ESBMC" in gap.reason) for gap in missing] == [("unavailable", True)]


@pytest.mark.parametrize("error,code", [
    (ImageUnavailableError("no such image: appsec-review/tool-esbmc:8.9"), "image_unavailable"),
    (ImageMismatchError("tag resolves to another image"), "image_mismatch"),
], ids=["not-built", "not-the-pinned-image"])
def test_a_host_without_the_image_completes_with_a_recorded_gap(tmp_path, error, code):
    class NoImage:
        def __init__(self, _run: Path):
            self.calls = 0

        def execute(self, _request):
            self.calls += 1
            raise error

    harness = runtime_fixture(tmp_path, checker="esbmc", executor_factory=NoImage)
    accepted, outputs = finish(harness)
    assert accepted["status"]["terminal_status"] == "COMPLETED_WITH_GAPS" and harness.executor.calls == 1
    [payload], scope = published(harness, outputs)
    assert payload["judgment"] == "not_attempted" and payload["gaps"] == [code]
    assert str(error) in payload["reason"]
    _, gaps = BoundedAnalysisContext(scope).for_leads(
        [SimpleNamespace(path="native/main.c", observation_id=SEED["observation_ids"][0])])
    assert [(gap.state, gap.reason) for gap in gaps] == [("partial", f"ESBMC: {code}")]
    analyzed = json.loads((harness.root / outputs["analyze.bounded_checks"]["artifact"]["path"]).read_bytes())
    assert analyzed["counts"] == {"not_attempted": 1}
