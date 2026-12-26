"""A query that never ends must not cost the results of the queries that did."""

from __future__ import annotations

import json
from pathlib import Path
import sys

import pytest

from appsec_review.codeql import query_runner, windows_runtime
from appsec_review.jobs.job_codeql_analysis import batch_export

ROOT = Path(__file__).resolve().parents[3]
QUERIES = ("rules/A-CPP/One.ql", "rules/B-CPP/Two.ql", "rules/C-CPP/Loop.ql")

_FAKE = r'''
import json, sys, time
from pathlib import Path
args, plan = sys.argv[1:], json.loads(Path(__file__).with_suffix(".json").read_text())
if args[:2] == ["resolve", "queries"]:
    print(json.dumps(plan["paths"]))
elif args[:2] == ["database", "interpret-results"]:
    Path(__file__).with_name("interpreted.json").write_text(json.dumps(args))
    Path(args[args.index("--output") + 1]).write_text("{}")
else:
    for number, name in enumerate(plan["finish"], 1):
        key = "codeql/pack/" + name[:-3] + ".bqrs"
        result = Path(args[2]) / "results" / key
        result.parent.mkdir(parents=True, exist_ok=True)
        result.write_text("rows")
        print(f"[{number}/{len(plan['paths'])} eval 1s] Evaluation done; writing results to {key}.",
              file=sys.stderr, flush=True)
    if len(plan["finish"]) < len(plan["paths"]):
        time.sleep(plan["hang"])
        sys.exit(9)
    Path(args[args.index("--output") + 1]).write_text("{}")
'''


def _analyze(tmp_path: Path, finish: tuple[str, ...], *, stall: float = 1.0, stop_after: float = 60.0,
             hang: float = 60.0) -> Path:
    runner = query_runner._load("codeql_runner_under_test", ROOT / "containers/tools/codeql/codeql_runner.py")
    database, output = tmp_path / "query-database", tmp_path / "sarif/results.sarif"
    database.mkdir()
    output.parent.mkdir()
    fake = tmp_path / "codeql.py"
    fake.write_text(f"#!{sys.executable}\n{_FAKE}", encoding="utf-8")
    fake.chmod(0o755)
    fake.with_suffix(".json").write_text(json.dumps({
        "paths": [f"/packs/custom/{name}" for name in QUERIES], "finish": finish, "hang": hang}))
    query_runner.run_analyze(
        [str(fake), "database", "analyze", str(database), "suite.qls", "--format", "sarifv2.1.0",
         "--output", str(output), "--no-download", "--threads", "2", "--ram", "2048", "--max-paths", "4"],
        cwd=tmp_path, environment={}, timings=tmp_path / "query-timings.json", runner=runner,
        batch=batch_export, started=query_runner.time.monotonic(), stall_seconds=stall,
        stop_after=stop_after, poll_seconds=0.05)
    return output


def test_a_stuck_query_keeps_the_finished_ones(tmp_path) -> None:
    output = _analyze(tmp_path, QUERIES[:2])
    command = json.loads((tmp_path / "interpreted.json").read_text())
    assert command[command.index("--") + 2:] == [f"/packs/custom/{name}" for name in QUERIES[:2]]
    assert "--ram" not in command and "--no-download" not in command and "-J=-Xmx2048m" in command
    record = query_runner.load_unfinished(output.parent / query_runner.UNFINISHED_NAME)
    assert (record["reason"], record["unfinished"]) == ("stalled", ["rules/C-CPP/Loop"])
    assert "1 of 3 CodeQL queries did not finish" in query_runner.unfinished_gap(record)
    timings = json.loads((tmp_path / "query-timings.json").read_text())
    assert (timings["expected_query_count"], len(timings["queries"])) == (3, 2)


def test_a_complete_set_is_untouched(tmp_path) -> None:
    output = _analyze(tmp_path, QUERIES, stall=0.0, stop_after=0.0)
    assert output.is_file() and not (tmp_path / "interpreted.json").exists()
    assert query_runner.load_unfinished(output.parent / query_runner.UNFINISHED_NAME) is None


def test_a_set_with_nothing_finished_still_fails(tmp_path) -> None:
    with pytest.raises(RuntimeError, match="exited 9"):
        _analyze(tmp_path, (), stall=0.1, hang=0.5)


def test_the_time_limit_stops_a_set_before_the_container_is_killed() -> None:
    runner = query_runner._load("codeql_runner_under_test", ROOT / "containers/tools/codeql/codeql_runner.py")
    progress = query_runner._Progress(runner)
    progress.read(["[1/3 eval 1s] Evaluation done; writing results to codeql/pack/One.bqrs."])
    now = progress.last
    assert progress.stop_reason(now=now + 100, stall_at=3600, stop_at=now + 200) is None
    assert progress.stop_reason(now=now + 201, stall_at=3600, stop_at=now + 200) == "time_limit"
    assert query_runner.stop_after_seconds(28800) == 25200
    assert query_runner.stop_after_seconds(1800) == 1350


def test_windows_paths_and_same_named_queries_are_told_apart() -> None:
    resolved = [r"C:\codeql\custom\rules\A\X.ql", r"C:\codeql\custom\rules\B\X.ql", r"C:\codeql\custom\rules\B\Y.ql"]
    finished, unfinished = query_runner.split_queries(resolved, ["codeql/pack/rules/B/X"])
    assert finished == [resolved[1]]
    assert unfinished == ["rules/A/X", "rules/B/Y"]


def test_windows_sends_the_staged_runner(tmp_path) -> None:
    scratch, database = tmp_path / "scope", tmp_path / "db"
    (scratch / "runner").mkdir(parents=True)
    database.mkdir()
    arguments = ("query", ["--database", "query-database"], scratch, database, tmp_path)
    assert [name for _path, name in windows_runtime._inputs(*arguments)] == ["query-database"]
    (scratch / "runner" / query_runner.STAGED_NAME).write_text("")
    assert [name for _path, name in windows_runtime._inputs(*arguments)] == ["runner", "query-database"]
