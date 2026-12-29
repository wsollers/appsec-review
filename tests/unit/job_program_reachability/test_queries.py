"""How the queries of the pack are run, tried again, and kept, without a container."""
from __future__ import annotations

import json
from pathlib import Path
import time

import pytest

from appsec_review.jobs.job_codeql_analysis import batch_export
from appsec_review.jobs.job_program_reachability import pack_runner
from appsec_review.jobs.job_program_reachability.queries import Limits, ResultCache, run_pack
from appsec_review.reachability.pack import FOLDER, ORDER, read_pack
from appsec_review.storage import file_sha256

from .support import _CODEQL, ROOT, results

PACK = read_pack(ROOT / FOLDER)
IDENTITY = "a" * 64


class Container:
    """``answers`` has, for each query, what happens at each try. The default is a result."""

    def __init__(self, folder: Path, **answers: list[str]) -> None:
        self.answers, self.batches, self.events = answers, [], []
        self.cache, self.scratch = ResultCache(folder / "metadata", IDENTITY, "release"), folder / "work"

    def __call__(self, queries, ram, output: Path) -> str:
        self.batches.append(([query.name for query in queries], ram))
        for query in queries:
            answer = self.answers[query.name].pop(0) if self.answers.get(query.name) else ""
            if answer == "killed":
                return "the container ran out of memory"
            sets = {}
            for name in query.result_sets if not answer else ():
                path = output / f"{query.name}.{name}.csv"
                path.write_text("nothing\n")
                sets[name] = {"sha256": file_sha256(path)}
            (output / f"{query.name}.json").write_text(json.dumps({
                "query_sha256": query.sha256, "exit_code": 99 if answer else 0, "reason": answer, "result_sets": sets, "seconds": 1}))
        return ""

    def go(self, attempts: int = 2, pack=PACK):
        return run_pack(pack, self.cache, self, Limits(8192, 12288, attempts), self.scratch,
                        lambda name, **fields: self.events.append((name, fields)))


def test_all_queries_run_in_two_containers_and_are_kept(tmp_path):
    container = Container(tmp_path)
    done = container.go()
    assert container.batches == [(list(ORDER[:5]), 8192), (list(ORDER[5:]), 8192)]
    assert [name for name in ORDER if done[name].folder and not done[name].reused] == list(ORDER)
    assert all(outcome.reused for outcome in container.go().values()) and len(container.batches) == 2


def test_a_failed_query_is_tried_again_alone_with_more_memory(tmp_path):
    container = Container(tmp_path, inputs=["out of memory"])
    assert container.go()["inputs"].attempts == 2
    assert container.batches[1:] == [(list(ORDER[5:]), 8192), (["inputs"], 12288)]
    assert [(fields["attempt"], fields["reason"]) for _name, fields in container.events if fields["query"] == "inputs"] == [
        (1, "out of memory"), (2, "")]


def test_a_container_that_dies_costs_only_the_query_that_it_worked_on(tmp_path):
    """The results of the queries before it are kept. The ones after it get a container each: another may be too large."""
    container = Container(tmp_path, calls=["killed"])
    done = container.go()
    assert container.batches[:4] == [(list(ORDER[:5]), 8192), (["calls"], 12288), (["roots"], 8192), (["shapes"], 8192)]
    assert all(outcome.folder for outcome in done.values())
    assert [name for name in ORDER if done[name].attempts > 1] == ["calls"]


def test_a_required_query_that_fails_ends_the_work_and_an_optional_one_doesnt(tmp_path):
    needed = Container(tmp_path / "needed", functions=["no"] * 3)
    done = needed.go()
    assert (done["functions"].folder, done["functions"].reason, done["functions"].attempts) == (None, "no", 2)
    assert "inputs" not in done

    optional = Container(tmp_path / "optional", shapes=["killed"] * 3, input_returned=["no"] * 3)
    done = optional.go()
    assert {name: done[name].reason for name in ORDER if done[name].folder is None} == {
        "shapes": "the container ran out of memory", "input_returned": "no"}


@pytest.mark.parametrize("damage", ["change", "remove", "other_query", "no_record"])
def test_a_kept_result_that_is_damaged_is_made_again(tmp_path, damage):
    container = Container(tmp_path)
    folder = container.go()["roots"].folder
    record = folder / "roots.json"
    if damage == "change":
        (folder / "roots.roots.csv").write_text("something else\n")
    elif damage == "remove":
        (folder / "roots.roots.csv").unlink()
    elif damage == "no_record":
        record.unlink()
    else:
        record.write_text(json.dumps({**json.loads(record.read_text()), "query_sha256": "0" * 64}))
    container.batches.clear()
    assert container.go()["roots"].folder == folder
    assert container.batches == [(["roots"], 8192)]


def test_results_of_an_older_query_are_removed_and_another_release_shares_nothing(tmp_path):
    container = Container(tmp_path)
    container.go()
    old = container.cache.folder / "roots-0123456789abcdef"
    old.mkdir()
    container.cache.remove_superseded(PACK)
    assert not old.exists() and all(container.cache.find(query) for query in PACK.queries)
    assert not any(ResultCache(tmp_path / "metadata", IDENTITY, "newer").find(query) for query in PACK.queries)


class Scratch:
    """What the runner in the container sees."""

    def __init__(self, folder: Path, monkeypatch: pytest.MonkeyPatch, **limits) -> None:
        self.folder, self.database = folder, folder / "database"
        self.database.mkdir()
        tools = folder / "codeql"
        tools.mkdir()
        (tools / "codeql").write_text(_CODEQL)
        (tools / "codeql").chmod(0o755)
        results(tools)
        monkeypatch.setattr(batch_export, "CODEQL", str(tools / "codeql"))
        monkeypatch.setattr(pack_runner, "_POLL_SECONDS", 0.01)
        monkeypatch.setattr(pack_runner, "_DISK_SECONDS", 0.05)
        monkeypatch.setattr(batch_export, "_terminate_process_group", lambda process, **_options: process.kill())
        self.tools, self.limits = tools, {"ram_mb": 8192, "threads": 4, "query_seconds": 60, "growth_mb": 1, "free_disk_mb": 1, **limits}

    def run(self, *names: str, seconds: float = 60) -> dict[str, dict]:
        (self.folder / "export").mkdir(exist_ok=True)
        (self.folder / "export" / pack_runner.REQUEST_NAME).write_text(json.dumps({**self.limits, "queries": [
            {"name": query.name, "sha256": query.sha256, "result_sets": query.result_sets}
            for query in PACK.queries if query.name in names]}))
        assert pack_runner.run(self.folder, self.database, self.folder / "exports", seconds=seconds) == 0
        return {name: json.loads((self.folder / "exports" / f"{name}.json").read_text()) for name in names}


def test_a_query_that_fills_the_disk_is_ended_and_the_next_one_runs(tmp_path, monkeypatch):
    scratch = Scratch(tmp_path, monkeypatch)
    (scratch.tools / "grow-calls").touch()
    started = time.monotonic()
    found = scratch.run("calls", "roots")
    assert found["calls"]["exit_code"] != 0 and found["calls"]["reason"] == "the working files of the database grew by 2 MB"
    assert found["roots"]["exit_code"] == 0 and time.monotonic() - started < 4
    assert sorted(path.name for path in (tmp_path / "exports").glob("*.csv")) == ["roots.roots.csv"]


def test_a_query_over_its_time_limit_is_ended(tmp_path, monkeypatch):
    scratch = Scratch(tmp_path, monkeypatch, query_seconds=0.2, growth_mb=1000)
    (scratch.tools / "grow-calls").touch()
    assert scratch.run("calls")["calls"]["reason"] == "the time limit passed"


def test_too_little_free_space_ends_a_query(tmp_path, monkeypatch):
    scratch = Scratch(tmp_path, monkeypatch, growth_mb=1000, free_disk_mb=10**9)
    (scratch.tools / "grow-calls").touch()
    assert "MB of disk space were left" in scratch.run("calls")["calls"]["reason"]