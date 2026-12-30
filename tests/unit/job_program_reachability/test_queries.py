"""How the queries of the pack are run, tried again, and kept, without a container."""
from __future__ import annotations

import csv
import json
from pathlib import Path
import shutil
import time

import pytest

from appsec_review.jobs.job_codeql_analysis import batch_export
from appsec_review.jobs.job_program_reachability import pack_runner, queries
from appsec_review.jobs.job_program_reachability.queries import Limits, ResultCache, run_pack
from appsec_review.reachability.pack import FOLDER, ORDER, page_library, read_pack
from appsec_review.storage import file_sha256

from .support import _CODEQL, ROOT, results

PACK = read_pack(ROOT / FOLDER)
IDENTITY = "a" * 64


TOGETHER, ALONE = list(ORDER[:5]), list(ORDER[5:])
LIMITS = {"out of memory": "memory", "too slow": "time", "disk full": "disk"}
ROWS = [[f"k2|f{line}", f"src/{line}, a.cpp", str(line)] for line in range(0, 300, 3)]


class Container:
    """``answers`` has, for each query, what happens at each try. The default is a result: every row whose line is in the part.
    ``most``: the parts of a query that has more than this many rows end with ``trouble``."""

    def __init__(self, folder: Path, *, most: dict[str, int] | None = None, trouble: str = "out of memory", **answers: list[str]) -> None:
        self.answers, self.most, self.trouble = answers, most or {}, trouble
        self.batches, self.events, self.seconds = [], [], []
        self.cache, self.scratch = ResultCache(folder / "metadata", IDENTITY, "release"), folder / "work"
        self.stop_after, self.total = 10**9, 10**6

    def __call__(self, queries, page, ram, seconds, output: Path) -> str:
        if len(self.batches) == self.stop_after:
            raise KeyboardInterrupt
        self.batches.append(([query.name for query in queries], ram) if page == (0, 1) else (queries[0].name, page, ram))
        self.seconds.append(seconds)
        for query in queries:
            rows = [row for row in ROWS if int(row[2]) % page[1] == page[0]]
            answer = self.answers[query.name].pop(0) if self.answers.get(query.name) else (
                self.trouble if len(rows) > self.most.get(query.name, len(rows)) else "")
            if answer == "killed":
                return "the container ended with exit code 137: Killed"
            if answer == "container time":
                return "the container reached its time limit"
            sets = {}
            for name in query.result_sets if not answer else ():
                path = output / f"{query.name}.{name}.csv"
                with path.open("w", newline="") as stream:
                    csv.writer(stream, lineterminator="\n").writerows([["key", "path", "line"], *rows])
                sets[name] = {"sha256": file_sha256(path)}
            (output / f"{query.name}.json").write_text(json.dumps({
                "query_sha256": query.sha256, "exit_code": 99 if answer else 0, "reason": answer, "result_sets": sets, "seconds": 1,
                "page": page, "limit": LIMITS.get(answer, "")}))
        return ""

    def go(self, attempts: int = 2, pack=PACK):
        return run_pack(pack, self.cache, self, Limits(8192, 12288, attempts, 100, self.total), self.scratch,
                        lambda name, **fields: self.events.append((name, fields)))

    def of(self, query: str) -> list:
        """The page and the memory of each container of a query that runs alone."""
        return [((0, 1), batch[1]) if batch[0] == [query] else batch[1:] for batch in self.batches if batch[0] in ([query], query)]


def _table(folder: Path, query: str) -> list[list[str]]:
    with (folder / f"{query}.{query}.csv").open(newline="") as stream:
        return list(csv.reader(stream))


def test_the_queries_that_follow_data_get_a_container_each_and_all_are_kept(tmp_path):
    container = Container(tmp_path)
    done = container.go()
    assert container.batches == [(TOGETHER, 8192), *(([name], 8192) for name in ALONE)]
    assert [name for name in ORDER if done[name].folder and not done[name].reused] == list(ORDER)
    assert all(outcome.reused for outcome in container.go().values()) and len(container.batches) == 5


def test_a_query_that_runs_out_of_memory_gets_more_and_one_that_runs_out_of_time_gets_more_time(tmp_path):
    container = Container(tmp_path, inputs=["out of memory"], calls=["too slow"], roots=["out of memory"])
    done = container.go()
    assert [done[name].attempts for name in ("inputs", "calls", "roots", "gaps")] == [2, 2, 2, 1]
    assert container.batches[:3] == [(TOGETHER, 8192), (["calls"], 8192), (["roots"], 12288)]
    assert container.seconds[:3] == [100, 200, 100]
    assert container.of("inputs") == [((0, 1), 8192), ((0, 1), 12288)]
    assert [(fields["attempt"], fields["reason"]) for _name, fields in container.events if fields["query"] == "inputs"] == [
        (1, "out of memory"), (2, "")]


def test_a_container_that_dies_costs_only_the_query_that_it_worked_on(tmp_path):
    """The results of the queries before it are kept. The ones after it get a container each: another may be too large."""
    container = Container(tmp_path, calls=["killed"], roots=["container time"])
    done = container.go()
    assert container.batches[:5] == [(TOGETHER, 8192), (["calls"], 12288), (["roots"], 8192), (["roots"], 8192), (["shapes"], 8192)]
    assert container.seconds[2:4] == [100, 200]
    assert all(outcome.folder for outcome in done.values())
    assert [name for name in ORDER if done[name].attempts > 1] == ["calls", "roots"]


def test_a_required_query_that_fails_ends_the_work_and_an_optional_one_doesnt(tmp_path):
    needed = Container(tmp_path / "needed", functions=["no"] * 3)
    done = needed.go()
    assert (done["functions"].folder, done["functions"].reason, done["functions"].attempts) == (None, "no", 2)
    assert "inputs" not in done

    optional = Container(tmp_path / "optional", shapes=["killed"] * 3, input_returned=["no"] * 3)
    done = optional.go()
    assert {name: done[name].reason for name in ORDER if done[name].folder is None} == {
        "shapes": "the container ended with exit code 137: Killed", "input_returned": "no"}
    assert optional.of("input_returned") == [((0, 1), 8192), ((0, 1), 12288)], "a smaller part doesn't help against every error"


# 100 rows: 12 or 13 in each of 8 parts, 1 or 2 in each of 64.
@pytest.mark.parametrize("trouble, most, tries, of", [
    ("out of memory", 20, [((0, 1), 8192), ((0, 1), 12288)], [8]), ("too slow", 20, [((0, 1), 8192)], [8]),
    ("disk full", 20, [((0, 1), 8192)], [8]), ("killed", 20, [((0, 1), 8192), ((0, 1), 12288)], [8]),
    ("container time", 20, [((0, 1), 8192)], [8]), ("out of memory", 12, None, [8, 64]), ("out of memory", 2, None, [8, 64])])
def test_a_query_that_is_too_much_for_the_host_is_run_in_parts_that_give_the_same_rows(tmp_path, trouble, most, tries, of):
    whole = Container(tmp_path / "whole").go()["pointer_calls"].folder
    container = Container(tmp_path / "parts", most={"pointer_calls": most}, trouble=trouble)
    outcome = container.go()["pointer_calls"]

    assert sorted(_table(outcome.folder, "pointer_calls")) == sorted(_table(whole, "pointer_calls"))
    assert (outcome.partial, outcome.parts > 1) == (None, True)
    pages = container.of("pointer_calls")
    if tries:
        assert pages == [*tries, *(((number, 8), 12288) for number in range(8))]
    assert sorted({page[1] for page, _ram in pages} - {1}) == of
    assert [folder.name for folder in container.cache.folder.glob("pointer_calls*")] == [outcome.folder.name], "no part is left"
    container.batches.clear()
    assert container.go()["pointer_calls"].reused and not container.batches


def test_a_stopped_job_keeps_the_finished_parts_and_runs_only_the_others(tmp_path):
    container = Container(tmp_path, most={"pointer_calls": 20})
    container.stop_after = 6    # the first five queries, two tries of the whole, and three parts
    with pytest.raises(KeyboardInterrupt):
        container.go()
    container.stop_after, container.batches = 10**9, []
    # The records of the parts are checked like those of a whole query.
    (damaged,) = container.cache.folder.glob("pointer_calls*.part-1-of-8")
    (damaged / "pointer_calls.pointer_calls.csv").write_text("key,path,line\n")
    outcome = container.go()["pointer_calls"]
    assert [page for page, _ram in container.of("pointer_calls")] == [(number, 8) for number in range(1, 8) if number != 2]
    assert len(_table(outcome.folder, "pointer_calls")) == len(ROWS) + 1


def test_parts_of_different_sizes_are_joined_after_a_stop(tmp_path):
    container = Container(tmp_path, most={"pointer_calls": 20})
    container.stop_after = 5
    with pytest.raises(KeyboardInterrupt):
        container.go()
    container.stop_after, container.most, container.batches = 10**9, {"pointer_calls": 12}, []
    outcome = container.go()["pointer_calls"]
    pages = [page for page, _ram in container.of("pointer_calls")]
    assert {page[1] for page in pages} == {8, 64} and not any(page[0] % 8 < 2 for page in pages)
    assert len(_table(outcome.folder, "pointer_calls")) == len(ROWS) + 1


def test_parts_without_a_result_leave_the_query_unfinished_but_what_was_found_is_used(tmp_path):
    container = Container(tmp_path, pointer_calls=["disk full", "", "no", "no", "", "", "", "", "", "no", "no"])
    outcome = container.go()["pointer_calls"]
    assert outcome.folder is None and outcome.reason == "2 of 8 parts have no result: no"
    record = json.loads((outcome.partial / "pointer_calls.json").read_text())
    assert (record["exit_code"], record["reason"]) == (1, outcome.reason)
    lost = {int(row[2]) % 8 for row in ROWS} - {int(row[2]) % 8 for row in _table(outcome.partial, "pointer_calls")[1:]}
    assert len(lost) == 2
    container.batches.clear()
    assert container.go()["pointer_calls"].folder and {page[0] for page, _ram in container.of("pointer_calls")} == lost


def test_lost_parts_dont_stop_the_others_unless_the_container_itself_keeps_failing(tmp_path):
    lost = ["no", "no"]
    container = Container(tmp_path / "answered", pointer_calls=["disk full", "", *lost, *lost, *lost, "", "", "", ""])
    assert container.go()["pointer_calls"].reason == "3 of 8 parts have no result: no"

    # The first part is good, the second is split, and all of its 8 parts lose their container. Then the others run.
    dead = ["killed"] * 2
    container = Container(tmp_path / "split", pointer_calls=["disk full", "", *dead, *dead * 8])
    assert container.go()["pointer_calls"].reason.startswith("8 of 57 parts have no result: ")
    container = Container(tmp_path / "dead", pointer_calls=["disk full", "", *dead * 99])
    assert container.go()["pointer_calls"].reason.startswith("56 of 57 parts have no result: ")
    assert len(container.of("pointer_calls")) == 2 + 1 + 9 * 2


def test_no_part_starts_after_the_time_for_all_of_them(tmp_path, monkeypatch):
    container = Container(tmp_path, pointer_calls=["disk full"])
    clock = iter(range(0, 1000, 10))
    monkeypatch.setattr(queries.time, "monotonic", lambda: next(clock))
    monkeypatch.setattr(container, "total", 45)
    outcome = container.go()["pointer_calls"]
    assert outcome.reason.startswith("5 of 8 parts have no result: ") and "query_total_timeout_seconds" in outcome.reason
    container.batches.clear()
    monkeypatch.undo()
    assert container.go()["pointer_calls"].folder and len(container.of("pointer_calls")) == 5


def test_a_host_that_can_run_no_part_ends_the_query_after_a_few_tries(tmp_path):
    container = Container(tmp_path, most={"input_returned": 0}, trouble="too slow")
    outcome = container.go()["input_returned"]
    assert (outcome.folder, outcome.partial) == (None, None) and "too slow" in outcome.reason
    assert [page[1] for page, _ram in container.of("input_returned")] == [1, 8, 64, 64, 64, 64]
    assert container.seconds[-6:] == [100, 100, 100, 200, 100, 200]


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


@pytest.mark.parametrize("name, value, reused", [
    ("database_identity", "b" * 64, False), ("codeql_release", "newer", False), ("database_identity", None, True), ("codeql_release", None, True)])
def test_a_result_of_another_database_or_release_isnt_used_and_one_that_doesnt_name_them_is(tmp_path, name, value, reused):
    container = Container(tmp_path)
    container.go()
    folder = container.cache.folder
    shutil.copytree(container.cache.path(PACK.queries[3]), part := container.cache.path(PACK.queries[3], (1, 8)))
    for path in folder.glob("*/*.json"):
        record = json.loads(path.read_text())
        assert (record["database_identity"], record["codeql_release"]) == (IDENTITY, "release")
        if path.parent == part:
            record["page"] = [1, 8]
        path.write_text(json.dumps({key: text for key, text in {**record, name: value}.items() if text is not None}))
    assert set(container.cache.pages(PACK.queries[3])) == ({(1, 8)} if reused else set())
    container.batches.clear()
    assert all(outcome.reused is reused for outcome in container.go().values()) and (container.batches == []) is reused


def test_results_of_an_older_query_are_removed_and_another_release_shares_nothing(tmp_path):
    container = Container(tmp_path)
    container.go()
    old = container.cache.folder / "roots-0123456789abcdef"
    part = container.cache.folder / "pointer_calls-0123456789abcdef.part-1-of-8"
    kept = container.cache.path(PACK.queries[5], (1, 8))
    for folder in (old, part, kept):
        folder.mkdir()
    container.cache.remove_superseded(PACK)
    assert not old.exists() and not part.exists() and kept.exists() and all(container.cache.find(query) for query in PACK.queries)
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
        self.tools, self.limits = tools, {"ram_mb": 8192, "threads": 4, "query_seconds": 60, "growth_mb": 1, "free_disk_mb": 1,
                                          "windows_host": False, "enough_ram_mb": 8192, "memory_wait_seconds": 0,
                                          "host_memory_mb": 0, "memory_overhead_mb": 0, **limits}

    def run(self, *names: str, seconds: float = 60) -> dict[str, dict]:
        (self.folder / "export").mkdir(exist_ok=True)
        (self.folder / "export" / pack_runner.REQUEST_NAME).write_text(json.dumps({**self.limits, "page": (0, 1), "queries": [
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
    found = scratch.run("calls")["calls"]
    assert (found["reason"], found["limit"]) == ("the time limit passed", "time")


def test_the_record_has_the_error_of_codeql_and_not_its_warnings(tmp_path, monkeypatch):
    scratch = Scratch(tmp_path, monkeypatch)
    (scratch.tools / "fail-calls").touch()
    found = scratch.run("calls")["calls"]
    assert (found["reason"], found["limit"]) == ("Error: the evaluator ran out of memory", "memory")


def test_the_queries_that_can_be_run_in_parts_get_their_part_from_the_pack(tmp_path):
    assert [query.name for query in PACK.queries if query.paged] == ["pointer_calls", "input_parameters", "input_returned"]
    text = page_library(ROOT / FOLDER, 3, 8)
    assert "int part() { result = 3 }" in text and "int parts() { result = 8 }" in text
    (tmp_path / "Page.qll").write_text(text)
    with pytest.raises(ValueError, match="must have this once"):
        page_library(tmp_path, 1, 8)


def test_too_little_free_space_ends_a_query(tmp_path, monkeypatch):
    scratch = Scratch(tmp_path, monkeypatch, growth_mb=1000, free_disk_mb=10**9)
    (scratch.tools / "grow-calls").touch()
    assert "MB of disk space were left" in scratch.run("calls")["calls"]["reason"]