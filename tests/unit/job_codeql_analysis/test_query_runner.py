"""A query that never ends must not cost the results of the queries that did."""

from __future__ import annotations

import json
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from appsec_review.codeql import query_policy, query_runner, windows_runtime
from appsec_review.jobs.job_codeql_analysis import batch_export

ROOT = Path(__file__).resolve().parents[3]
QUERIES = ("rules/A-CPP/One.ql", "rules/B-CPP/Two.ql", "rules/C-CPP/Loop.ql")

_FAKE = r'''
import json, sys, time
from pathlib import Path
args, plan = sys.argv[1:], json.loads(Path(__file__).with_suffix(".json").read_text())
suite = args[-1] if args[0] == "resolve" else args[3]
if suite.endswith("selected-queries.qls"):
    plan["paths"] = [item["query"] for item in json.loads(Path(suite).read_text())]
    plan["finish"] = [name for name in plan["finish"] if any(path.endswith(name) for path in plan["paths"])]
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
             hang: float = 60.0, packs: str = "/packs/custom", policy: dict | None = None) -> Path:
    runner = query_runner._load("codeql_runner_under_test", ROOT / "containers/tools/codeql/codeql_runner.py")
    database, output = tmp_path / "query-database", tmp_path / "sarif/results.sarif"
    database.mkdir()
    output.parent.mkdir()
    fake = tmp_path / "codeql.py"
    fake.write_text(f"#!{sys.executable}\n{_FAKE}", encoding="utf-8")
    fake.chmod(0o755)
    fake.with_suffix(".json").write_text(json.dumps({
        "paths": [f"{packs}/{name}" for name in QUERIES], "finish": finish, "hang": hang}))
    query_runner.run_analyze(
        [str(fake), "database", "analyze", str(database), "suite.qls", "--format", "sarifv2.1.0",
         "--output", str(output), "--no-download", "--threads", "2", "--ram", "2048", "--max-paths", "4"],
        cwd=tmp_path, environment={}, timings=tmp_path / "query-timings.json", runner=runner,
        batch=batch_export, started=query_runner.time.monotonic(), stall_seconds=stall,
        stop_after=stop_after, poll_seconds=0.05, policy=query_policy,
        document=policy or query_policy.build_policy("ALL", "cpp", {}))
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


def _pack(tmp_path: Path) -> str:
    """The set's three queries: one rated high, one low, and one left out by name."""
    for name, rule, severity in zip(QUERIES, ("one", "two", "loop"), ("high", "low", "high")):
        path = tmp_path / "packs" / name
        path.parent.mkdir(parents=True)
        path.write_text(f"/**\n * @id cpp/cert/{rule}\n * @kind problem\n"
                        f" * @tags external/cert/severity/{severity}\n */\nselect 1\n", encoding="utf-8")
    return str(tmp_path / "packs")


LOOP = {"cpp": [{"id": "cpp/cert/loop", "severity": "HIGH", "category": "stylistic", "reason": "Style only."}]}


def test_rules_left_out_are_neither_run_nor_interpreted(tmp_path) -> None:
    policy = query_policy.build_policy("high", "cpp", LOOP)
    output = _analyze(tmp_path, QUERIES, packs=_pack(tmp_path), policy=policy)
    timings = json.loads((tmp_path / "query-timings.json").read_text())
    assert [row["query"] for row in timings["queries"]] == ["codeql/pack/rules/A-CPP/One"]
    assert timings["expected_query_count"] == 1
    record = query_policy.load_selection(output.parent / query_policy.SELECTION_NAME, policy)
    assert (record["minimum_level"], record["query_count"], record["run_count"]) == ("HIGH", 3, 1)
    assert [(item["rule"], item["rating"], item["reason"]) for item in record["left_out"]] == [
        ("cpp/cert/two", "LOW", "below_minimum_level"), ("cpp/cert/loop", "HIGH", "excluded_by_name")]
    assert query_runner.load_unfinished(output.parent / query_runner.UNFINISHED_NAME) is None


def test_a_stuck_query_interprets_only_the_selected_rules(tmp_path) -> None:
    packs = _pack(tmp_path)
    policy = query_policy.build_policy("LOW", "cpp", {"cpp": [{**LOOP["cpp"][0], "id": "cpp/cert/one"}]}, ["file"])
    output = _analyze(tmp_path, QUERIES[:2], packs=packs, policy=policy)
    command = json.loads((tmp_path / "interpreted.json").read_text())
    assert command[command.index("--") + 2:] == [f"{packs}/{QUERIES[1]}"]
    assert "--threat-model=file" not in command, "interpret-results refuses the option"
    record = query_runner.load_unfinished(output.parent / query_runner.UNFINISHED_NAME)
    assert (record["expected_query_count"], record["unfinished"]) == (2, ["rules/C-CPP/Loop"])


def test_a_set_with_no_rule_left_is_a_result(tmp_path) -> None:
    policy = query_policy.build_policy("CRITICAL", "cpp", {})
    output = _analyze(tmp_path, QUERIES, packs=_pack(tmp_path), policy=policy)
    assert output.is_file()
    assert json.loads((tmp_path / "query-timings.json").read_text())["expected_query_count"] == 0


@pytest.mark.parametrize("old_image", [False, True])
def test_the_staged_runner_applies_the_policy_with_either_image_runner(tmp_path, monkeypatch, old_image) -> None:
    staged, output = tmp_path / "runner", tmp_path / "sarif/results.sarif"
    staged.mkdir()
    output.parent.mkdir()
    packs = _pack(tmp_path)
    for module, name in ((query_policy, query_policy.STAGED_NAME), (batch_export, "batch_export.py")):
        (staged / name).write_bytes(Path(module.__file__).read_bytes())
    ran: list[list[str]] = []

    def query(_parsed) -> None:
        run = image._run if old_image else image._run_analyze
        run(["codeql", "database", "analyze", "db", "suite.qls", "--output", str(output)], cwd=tmp_path, environment={})

    image = SimpleNamespace(parser=lambda: SimpleNamespace(parse_args=lambda _c: SimpleNamespace(action="query")),
                            query=query, _make_host_accessible=lambda: None,
                            _run=lambda command, **_k: ran.append(command))
    if not old_image:
        image._run_analyze = None
    load = query_runner._load
    monkeypatch.setattr(query_runner, "_load", lambda name, path: image if name == "codeql_image_runner"
                        else load(name, path))
    monkeypatch.setattr(query_runner, "__file__", str(staged / query_runner.STAGED_NAME))
    monkeypatch.setattr(query_runner, "_resolve_queries", lambda _c, suite, **_k: (
        [item["query"] for item in json.loads(Path(suite).read_text())] if suite != "suite.qls"
        else [f"{packs}/{name}" for name in QUERIES]))
    if not old_image:
        monkeypatch.setattr(query_runner, "run_analyze", lambda command, **keywords: ran.append(
            query_runner.select_queries(command, cwd=keywords["cwd"], environment=None, policy=keywords["policy"],
                                        document=keywords["document"])[0]))
    arguments = ["--stall-seconds", "1", "--stop-after-seconds", "1", "query"]
    assert query_runner.main(arguments) == 2 and not ran, "a missing policy must not run everything"
    (staged / query_policy.POLICY_NAME).write_text(json.dumps(
        query_policy.build_policy("HIGH", "cpp", LOOP, ["stdin", "file"])))
    assert query_runner.main(arguments) == 0
    assert [item["query"] for item in json.loads(Path(ran[0][4]).read_text())] == [f"{packs}/{QUERIES[0]}"]
    assert ran[0][-2:] == ["--threat-model=file", "--threat-model=stdin"]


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
