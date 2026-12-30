"""``job_program_reachability`` in a run: from finished CodeQL databases to the stores that the vetting reads."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
from types import SimpleNamespace

import pytest

from appsec_review.reachability import Program
from appsec_review.reachability.evidence import SCHEMA as EVIDENCE
from appsec_review.reachability.identity import EVIDENCE_FOLDER
from appsec_review.reachability.pack import ORDER, read_pack
from appsec_review.reachability.published import database_lock, published_stores
from appsec_review.reachability.tables import KEY_VERSION
from appsec_review.runtime import execution_safety
from appsec_review.runtime.artifacts import unseal_tree
from appsec_review.runtime.configuration import AttemptConfigurationError
from tests.reachability.test_program_export import SOURCE

from .support import CLIENT, JOB, ROOT, SERVER, Run, _WINDOWS, module


@pytest.fixture(autouse=True)
def _unseal(tmp_path: Path):
    yield
    unseal_tree(tmp_path)


def _contents(folder: Path) -> dict[str, bytes]:
    return {str(path.relative_to(folder)): path.read_bytes() for path in sorted(folder.rglob("*")) if path.is_file()}


def _manifests(run: Run) -> dict[str, object]:
    return {path.name: json.loads(path.read_text())["producer"] for path in sorted(run.store().glob("manifest-*.json"))}


@pytest.mark.parametrize("windows", [False, True], ids=["linux", "windows"])
def test_a_finished_database_gets_a_store_in_both_kinds_of_container(tmp_path, monkeypatch, windows):
    run = Run(tmp_path, monkeypatch, windows=windows)
    before = _contents(run.databases[0])
    summary = run.go()

    (path,) = published_stores(run.root, run.metadata).paths
    with Program(path) as program:
        assert program.build == "server"
        assert {row[0] for row in program.store.execute("SELECT name FROM functions")} >= {"main", "parse"}
    # What is missing is said: there is neither binary evidence nor a list of the files that the build compiled.
    assert run.outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    (database,) = summary["databases"]
    assert [gap.split(":")[1].strip() for gap in database["gaps"]] == ["no compile list", "no binary evidence"]
    assert len(run.gaps()) == len(database["gaps"])
    assert [(row["query"], row["finished"], row["attempts"]) for row in database["queries"]] == [(name, True, 1) for name in ORDER]

    assert [(platform, names) for platform, names, _ram in run.containers.runs] == [
        ("windows" if windows else "linux", list(group)) for group in (ORDER[:5], *zip(ORDER[5:]))]
    assert _contents(run.databases[0]) == before
    assert not [path for path in run.root.rglob("work") if path.is_dir()], "the copy of the database is deleted"
    commands = [words for words in run.containers.commands if "export" in words]
    assert len(commands) == 1 + len(ORDER[5:])
    for words in commands:
        if windows:
            assert "--network=offline" in words and "--isolation=process" in words
        else:
            assert words[words.index("--network") + 1] == "none" and "--read-only" in words
            assert any(word.endswith("dst=/ro-database,readonly") for word in words)


def test_a_store_that_is_already_published_is_used_without_a_container(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch)
    rows = run.go()["databases"][0]["rows"]
    assert set(rows) >= set(ORDER) and (rows["functions"], rows["pointer_calls"], rows["input_parameters"]) == (4, 0, 0)
    run.containers.runs.clear()
    assert [(row["reused"], row["rows"]) for row in run.go()["databases"]] == [(True, rows)]
    assert run.containers.runs == [] and len(run.events("PROGRAM_STORE_REUSED")) == 1


def test_a_failed_query_stops_the_review_and_a_restart_runs_only_what_is_missing(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch, attempts=1)
    run.containers.fail("roots")
    with pytest.raises(Exception, match="roots failed 1 times: Error: the evaluator ran out of memory"):
        run.go()
    assert not run.store().exists()
    assert not [path for path in run.root.rglob("work") if path.is_dir()]

    run.containers.repair()
    run.containers.runs.clear()
    summary = run.go()
    assert run.containers.queries() == ["roots", *ORDER[5:]]
    assert [row["query"] for row in summary["databases"][0]["queries"] if row["reused"]] == ["gaps", "functions", "calls", "shapes"]


def test_a_restart_that_adopted_the_windows_engine_runs_what_is_missing_in_it(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch, attempts=1)
    assert "windows_analysis" not in json.loads(run.config.resolved_json)["jobs"]["job_codeql_analysis"]["settings"]
    run.containers.fail("roots")
    with pytest.raises(Exception, match="roots failed"):
        run.go()
    assert {platform for platform, _names, _ram in run.containers.runs} == {"linux"}

    run.containers.repair()
    run.containers.runs.clear()
    run.containers.commands.clear()
    run.restart_with(monkeypatch, windows_analysis=_WINDOWS, ram_mb=5000, threads=2)
    summary = run.go()
    assert run.containers.queries() == ["roots", *ORDER[5:]]
    assert {(platform, ram) for platform, _names, ram in run.containers.runs} == {("windows", 5000)}
    assert not [words for words in run.containers.commands if words[0] == "docker"], "nothing runs in a Linux container"
    assert [row["query"] for row in summary["databases"][0]["queries"] if row["reused"]] == ["gaps", "functions", "calls", "shapes"]


def test_adopted_codeql_settings_keep_the_results_and_the_identity_of_the_store(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch)
    run.go()
    results, stores = run.metadata / "program-results", _manifests(run)
    before = _contents(results)
    unseal_tree(run.store())
    shutil.rmtree(run.store())
    run.containers.runs.clear()
    run.containers.commands.clear()

    run.restart_with(monkeypatch, windows_analysis=_WINDOWS, ram_mb=5000, threads=2, query_timeout_seconds=28_800)
    summary = run.go()
    assert run.containers.runs == []
    assert {words[0] for words in run.containers.commands} == {"info"}, "only the memory of the host is looked up"
    assert [row["query"] for row in summary["databases"][0]["queries"] if row["reused"]] == list(ORDER)
    assert before and _contents(results) == before and _manifests(run) == stores


def test_a_damaged_configuration_of_a_restart_stops_the_job(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch)
    run.restart_with(monkeypatch, windows_analysis=_WINDOWS)
    path = run.root / f"data/configuration/revisions/{run.runner.config.resolved_sha256}/resolved.json"
    original = module.codeql_settings

    def damaged(run_root):
        path.chmod(0o644)
        path.write_text("{")
        return original(run_root)
    monkeypatch.setattr(module, "codeql_settings", damaged)
    with pytest.raises(AttemptConfigurationError, match="can't be used"):
        run.go()
    assert run.containers.runs == []


@pytest.mark.parametrize("windows, kept", [(False, ["gaps", "functions"]), (True, [])], ids=["linux", "windows"])
def test_a_container_that_is_killed_leaves_its_finished_results_where_that_is_possible(tmp_path, monkeypatch, windows, kept):
    run = Run(tmp_path, monkeypatch, windows=windows, attempts=1)
    run.containers.kill.add("calls")
    with pytest.raises(Exception, match="the query .* failed 1 times"):
        run.go()
    run.containers.repair()
    summary = run.go()
    assert [row["query"] for row in summary["databases"][0]["queries"] if row["reused"]] == kept


def test_a_query_that_the_store_can_do_without_is_a_named_gap_and_is_tried_again_by_the_next_run(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch)
    run.containers.fail("inputs")
    summary = run.go()
    assert any("the query inputs has no result: Error: the evaluator ran out of memory" in gap for gap in run.gaps())
    assert summary["databases"][0]["producer"]["missing"] == ["inputs"]
    assert len(published_stores(run.root, run.metadata).paths) == 1

    run.containers.repair()
    run.containers.runs.clear()
    assert run.go()["databases"][0]["producer"]["missing"] == []
    assert run.containers.queries() == ["inputs"]


@pytest.mark.parametrize("windows", [False, True], ids=["linux", "windows"])
def test_a_query_that_needs_too_much_memory_runs_in_parts_and_gives_the_same_store(tmp_path, monkeypatch, windows):
    whole = Run(tmp_path / "whole", monkeypatch, windows=windows)
    whole.go()
    run = Run(tmp_path / "parts", monkeypatch, windows=windows)
    run.containers.too_much = lambda name, _number, count: name == "pointer_calls" and count == 1
    summary = run.go()

    assert summary["databases"][0]["producer"]["missing"] == []
    (row,) = (row for row in summary["databases"][0]["queries"] if row["query"] == "pointer_calls")
    assert (row["finished"], row["parts"], row["attempts"]) == (True, 8, 10)
    tries = [(page, ram) for (_platform, names, ram), page in zip(run.containers.runs, run.containers.pages, strict=True)
             if names == ["pointer_calls"]]
    assert [page for page, _ram in tries] == [(0, 1), (0, 1), *((number, 8) for number in range(8))]
    assert tries[0][1] < tries[1][1] == tries[-1][1], "the second try has all the memory there is"
    assert [event["parts"] for event in run.events("PROGRAM_QUERY_SPLIT")] == [8]
    contents = [published_stores(one.root, one.metadata).rows[0]["program_sha256"] for one in (whole, run)]
    assert contents[0] == contents[1]


def test_a_part_that_never_finishes_is_a_named_gap_and_the_rest_is_kept(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch)
    run.containers.too_much = lambda name, number, count: name == "pointer_calls" and (count == 1 or number % 8 == 3)
    summary = run.go()
    assert summary["databases"][0]["producer"]["missing"] == ["pointer_calls"]
    assert any("the query pointer_calls is incomplete: " in gap and "parts have no result" in gap for gap in run.gaps())

    run.containers.too_much = lambda *_: False
    run.containers.runs.clear(), run.containers.pages.clear()
    assert run.go()["databases"][0]["producer"]["missing"] == []
    assert run.containers.pages == [(3 + 8 * step, 64) for step in range(8)], "the other parts were finished"


@pytest.mark.parametrize("windows, why", [(False, "memory_mb in [review_policy.resources]"),
                                          (True, "the memory of the Windows container host")], ids=["linux", "windows"])
def test_less_memory_than_the_setting_allows_is_said(tmp_path, monkeypatch, windows, why):
    run = Run(tmp_path, monkeypatch, windows=windows, max_memory_mb=1_000_000)
    run.containers.host_memory_mb = 16_384
    run.containers.fail("inputs")
    run.go()
    (event,) = run.events("PROGRAM_MEMORY_LIMITED")
    assert event["reason"].startswith(why) and event["used_mb"] < 16_384
    assert max(ram for *_, ram in run.containers.runs) <= event["used_mb"]


# A query asks for 7833 MB at first. It needs 3072 MB besides that, and 2048 MB are left to the host.
@pytest.mark.parametrize("windows, total, free, used, known", [
    (True, 65_536, 12_953, 7833, True), (True, 65_536, 12_952, 7832, True), (True, 65_536, 9216, 4096, True),
    (False, 65_536, 1000, 7833, False)], ids=["enough", "less", "least", "linux"])
def test_a_query_takes_only_what_the_windows_host_has_free(tmp_path, monkeypatch, windows, total, free, used, known):
    run = Run(tmp_path, monkeypatch, windows=windows, memory_wait_seconds=1)
    run.containers.memory = lambda: (total, free)
    assert run.go()["databases"][0]["producer"]["missing"] == []
    seen = [event["host_memory"] for event in run.events("PROGRAM_QUERY_FINISHED")]
    assert len(seen) == len(ORDER)
    assert {row["ram_mb"] for row in seen} == {used}
    assert {row["free_mb"] for row in seen} == {free if known else None}
    # The queries share one second of waiting, also across containers.
    assert sum(row["waited_seconds"] for row in seen) == pytest.approx(1 if known and used < 7833 else 0, abs=0.1)


@pytest.mark.parametrize("host, seen, why", [
    (65_536, None, "Windows doesn't say how much memory it has"),
    (65_536, (0, 0), "the container sees 0 MB of memory, but its host has 65536 MB"),
    (65_536, (11_264, 11_000), "the container sees 11264 MB of memory, but its host has 65536 MB"),
    (65_536, (131_072, 60_000), "the container sees 131072 MB of memory, but its host has 65536 MB"),
    (65_536, (65_536, 0), "Windows reports 0 MB as free, of 65536 MB"),
    (65_536, (65_536, 70_000), "Windows reports 70000 MB as free, of 65536 MB"),
    (0, (65_536, 60_000), "Docker doesn't say how much memory the host has")],
    ids=["nothing", "zero", "own limit", "more than installed", "none free", "more free than there is", "docker"])
def test_unknown_memory_of_the_windows_host_gives_a_query_the_least_and_is_said(tmp_path, monkeypatch, host, seen, why):
    run = Run(tmp_path, monkeypatch, windows=True, memory_wait_seconds=1)
    run.containers.host_memory_mb, run.containers.memory = host, lambda: seen
    (row,) = run.go()["databases"]
    assert row["producer"]["missing"] == []
    grants = [event["host_memory"] for event in run.events("PROGRAM_QUERY_FINISHED")]
    assert {(grant["ram_mb"], grant["free_mb"], grant["unknown"], grant["waited_seconds"]) for grant in grants} == {
        (4096, None, why, 0)}
    (event,) = run.events("PROGRAM_HOST_MEMORY_UNKNOWN")
    assert (event["reason"], event["ram_mb"]) == (why, 4096)
    text = f"the free memory of the Windows container host isn't known, so each query got only 4096 MB or less: {why}"
    assert sum(text in gap for gap in run.gaps()) == 1
    assert not published_stores(run.root, run.metadata).gaps, "the store has every result"


def test_unknown_memory_gives_a_query_no_second_try_with_the_same_memory(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch, windows=True, memory_wait_seconds=1)
    run.containers.memory = lambda: None
    run.containers.too_much = lambda name, _number, count: name == "pointer_calls" and count == 1
    assert run.go()["databases"][0]["producer"]["missing"] == []
    pages = [page for (_platform, names, _ram), page in zip(run.containers.runs, run.containers.pages, strict=True)
             if names == ["pointer_calls"]]
    assert pages == [(0, 1), *((number, 8) for number in range(8))]


def test_a_container_with_hyper_v_isolation_uses_its_own_memory(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch, windows={**_WINDOWS, "isolation": "hyperv"}, memory_wait_seconds=1)
    run.containers.memory = lambda: (9000, 100)
    assert run.go()["databases"][0]["producer"]["missing"] == []
    assert {event["host_memory"]["ram_mb"] for event in run.events("PROGRAM_QUERY_FINISHED")} == {7833}
    assert set(run.containers.waits) == {0} and not run.events("PROGRAM_HOST_MEMORY_UNKNOWN")
    assert not any("free memory" in gap for gap in run.gaps())


def test_a_query_waits_until_the_windows_host_has_free_memory(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch, windows=True, memory_wait_seconds=1)
    free = iter([1000, 1000, *[60_000] * 100])
    run.containers.memory = lambda: (65_536, next(free))
    assert run.go()["databases"][0]["producer"]["missing"] == []
    first, *others = [event["host_memory"] for event in run.events("PROGRAM_QUERY_FINISHED")]
    assert (first["ram_mb"], first["free_mb"]) == (7833, 60_000)
    assert [row["waited_seconds"] for row in others] == [0] * len(others)


def test_no_free_memory_on_the_windows_host_is_a_named_gap_and_a_restart_goes_on(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch, windows=True, memory_wait_seconds=1)
    run.containers.memory = lambda: (65_536, 1000 if "pointer_calls" in run.containers.queries() else 60_000)
    late = ORDER[ORDER.index("pointer_calls"):]
    assert run.go()["databases"][0]["producer"]["missing"] == sorted(late)
    assert run.containers.queries() == [*ORDER[:5], *ORDER[5:ORDER.index("pointer_calls") + 1]], "no parts, no other queries"
    message = "has 1000 MB of free memory, but a query needs 9216 MB, and the time to wait for it is over (memory_wait_seconds)"
    assert [message in gap for gap in run.gaps() if "has no result" in gap] == [True] * len(late)
    assert published_stores(run.root, run.metadata).gaps, "the store holds no finding back"

    run.containers.memory = lambda: (65_536, 60_000)
    run.containers.runs.clear()
    assert run.go()["databases"][0]["producer"]["missing"] == []
    assert run.containers.queries() == list(late)


def test_no_free_memory_for_a_required_query_fails_the_job_with_the_reason(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch, windows=True, memory_wait_seconds=1)
    run.containers.memory = lambda: (65_536, 1000)
    with pytest.raises(Exception, match="the Windows container host has 1000 MB of free memory"):
        run.go()
    assert len(run.containers.runs) == 1


def test_a_container_that_was_killed_used_up_the_time_to_wait_for_memory(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch, windows=True, memory_wait_seconds=1)
    free = iter([60_000])
    run.containers.memory = lambda: (65_536, next(free, 10_000))
    run.containers.kill.add(ORDER[0])
    with pytest.raises(Exception, match=f"the query {ORDER[0]} failed"):
        run.go()
    assert len(run.containers.waits) > 1 and run.containers.waits == [1, *[0] * (len(run.containers.waits) - 1)]


def test_a_run_keeps_its_own_store_when_another_run_declares_other_entry_points(tmp_path, monkeypatch):
    place, metadata = "src/parse.cpp:22", tmp_path / "metadata"
    first = Run(tmp_path / "first", monkeypatch, metadata=metadata, declared="src/parse.cpp:plugin_init")
    first.go()
    before = published_stores(first.root, metadata).identity()
    assert first.answers(place) == {place: "reachable"}

    second = Run(tmp_path / "second", monkeypatch, metadata=metadata)
    second.go()
    assert second.answers(place)[place] != "reachable"
    assert second.containers.runs == [], "the results of the queries are the same"

    assert first.answers(place) == {place: "reachable"}
    assert published_stores(first.root, metadata).identity() == before
    first.containers.runs.clear()
    assert first.go()["databases"][0]["reused"] is True


@pytest.mark.parametrize("damage", ["deleted", "changed"])
def test_a_store_that_a_run_names_is_never_replaced_by_another_one(tmp_path, monkeypatch, damage):
    metadata = tmp_path / "metadata"
    run = Run(tmp_path / "first", monkeypatch, metadata=metadata, declared="src/parse.cpp:plugin_init")
    run.go()
    (path,) = published_stores(run.root, metadata).paths
    Run(tmp_path / "second", monkeypatch, metadata=metadata).go()
    if damage == "deleted":
        path.unlink()
    else:
        path.chmod(0o644)
        with path.open("ab") as stream:
            stream.write(b"x")
    found = published_stores(run.root, metadata)
    assert found.paths == () and len(found.gaps) == 1
    # A run that was never told of the job's store doesn't get one that was made for other entry points either.
    assert "no " in found.gaps[0] and "program store" in found.gaps[0]


def test_waiting_for_another_run_has_a_limit_and_ends_when_the_review_is_stopped(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch, wait_timeout_seconds=1)
    with database_lock(run.metadata, SERVER):
        with pytest.raises(Exception, match="another process is making the store of the database"):
            run.go()
        (event,) = run.events("PROGRAM_STORE_WAITING")
        assert event["wait_timeout_seconds"] == 1 and "same database" in event["reason"]

        def stopped():
            raise execution_safety.ReviewStopped("the user stopped the review")
        waiting = module._waiting(SimpleNamespace(job=SimpleNamespace(events=None), unit_id="u"), "server", 60)
        monkeypatch.setattr(execution_safety, "check_running", stopped)
        with pytest.raises(execution_safety.ReviewStopped):
            with database_lock(run.metadata, SERVER, timeout_seconds=60, waiting=waiting):
                raise AssertionError("someone else has the lock")
    assert run.containers.runs == []


def test_a_path_may_have_any_character_that_ends_a_line_elsewhere(tmp_path, monkeypatch):
    odd = ["src/odd\u2028name.cpp", "src/form\x0cfeed.cpp"]
    run = Run(tmp_path, monkeypatch, source=SOURCE | dict.fromkeys(odd, "int x;\n"))
    run.go()
    (path,) = published_stores(run.root, run.metadata).paths
    with Program(path) as program:
        paths = {row[0] for row in program.store.execute("SELECT f.path FROM gaps g JOIN files f ON f.id = g.file")}
    assert paths >= set(odd) and not paths & {"src/odd", "name.cpp", "src/form", "feed.cpp"}


def test_every_database_of_the_run_is_tried_before_the_job_fails(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch, databases={"server": SERVER, "client": CLIENT})
    build = module._database

    def one_fails(unit, settings, pack, identity, scope_id):
        if identity == SERVER:
            raise ValueError("not this one")
        return build(unit, settings, pack, identity, scope_id)
    monkeypatch.setattr(module, "_database", one_fails)
    with pytest.raises(Exception, match="no program store for 1 of 2 C.. databases: server: not this one"):
        run.go()
    assert run.store(CLIENT).is_dir() and not run.store(SERVER).exists()


def test_too_little_disk_space_is_said_before_anything_starts(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch, free_disk_mb=300)
    monkeypatch.setattr(module, "shutil", SimpleNamespace(rmtree=shutil.rmtree, disk_usage=lambda _path: SimpleNamespace(free=200 * 2**20)))
    with pytest.raises(Exception, match="has 200 MB of free disk space, but 300 MB are needed: free_disk_mb = 300"):
        run.go()
    assert run.containers.runs == []


@pytest.mark.parametrize("options", [{"databases": {}}, {"enabled": False}], ids=["no_cpp_database", "switched_off"])
def test_without_a_database_or_switched_off_there_is_nothing_to_do(tmp_path, monkeypatch, options):
    run = Run(tmp_path, monkeypatch, **options)
    assert run.go()["databases"] == []
    assert run.outcome["status"]["terminal_status"] == "NOT_APPLICABLE"
    assert run.containers.runs == []


def test_the_store_is_built_again_only_if_what_it_is_made_from_changes(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch)
    repository = tmp_path / "repository"
    shutil.copytree(ROOT / module.PACK_FOLDER, repository / module.PACK_FOLDER)

    configuration = run.root / "data/configuration"
    configuration.mkdir(parents=True, exist_ok=True)
    (configuration / "resolved.json").write_bytes(run.config.resolved_json)

    def identity() -> str:
        return module.external_input_identity(None, run.root, repository)
    first = identity()
    evidence = run.metadata / EVIDENCE_FOLDER
    (evidence / CLIENT).mkdir(parents=True)
    (evidence / CLIENT / "facts.jsonl").write_text("{}\n")
    assert identity() == first, "facts about a database that the run doesn't have"
    (evidence / SERVER).mkdir()
    (evidence / SERVER / "facts.jsonl").write_text("{}\n")
    with_evidence = identity()
    assert with_evidence != first

    pack = read_pack(repository / module.PACK_FOLDER)
    with (repository / module.PACK_FOLDER / "roots.ql").open("a") as stream:
        stream.write("// changed\n")
    changed = read_pack(repository / module.PACK_FOLDER)
    assert identity() != with_evidence
    assert [new.name for old, new in zip(pack.queries, changed.queries, strict=True) if old.sha256 != new.sha256] == ["roots"]


def test_binary_evidence_becomes_part_of_a_new_store(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch)
    run.go()
    run.containers.runs.clear()
    folder = run.metadata / EVIDENCE_FOLDER / SERVER
    folder.mkdir(parents=True)
    binary = "1" * 64
    (folder / "binaries.txt").write_text(f"{binary}\n")
    (folder / "server.jsonl").write_text("".join(json.dumps(row) + "\n" for row in (
        {"schema": EVIDENCE, "build": "server", "key_version": KEY_VERSION, "database_sha256": SERVER, "tool": "reader",
         "tool_version": "4", "binary": "bin/server", "binary_sha256": binary, "symbols_sha256": None}, {"kind": "end", "rows": 0})))
    summary = run.go()
    assert summary["databases"][0]["evidence_files"] == 1 and not any("no binary evidence" in gap for gap in run.gaps())
    assert run.containers.runs == [], "only the store is built again"
    (path,) = published_stores(run.root, run.metadata).paths
    with Program(path) as program:
        assert binary in json.dumps(program.meta["evidence"])

    (folder / "binaries.txt").write_text("not a hash\n")
    with pytest.raises(Exception, match="must have one SHA-256 per line"):
        run.go()

@pytest.mark.parametrize("change, message", [
    ({"attempts": 0}, "attempts must be a positive integer"), ({"attempts": True}, "attempts must be a positive integer"),
    ({"clean_full_builds": ["server"]}, "clean_full_builds must be a list of database identities"),
    ({"enabled": 1}, "enabled must be a boolean"), ({"other": 1}, "needs exactly these keys")])
def test_settings_that_are_refused(change, message):
    good = dict.fromkeys(module.Settings.__dataclass_fields__, 1) | {"enabled": True, "accepted_empty_tables": [], "clean_full_builds": []}
    assert module.validated(good).attempts == 1
    older = {name: value for name, value in good.items() if name != "clean_full_builds"}
    assert module.validated(older) == module.validated(good)
    with pytest.raises(ValueError, match=f"jobs.{JOB}.settings.*{message}"):
        module.validated(good | change)


def test_the_summary_is_json_without_paths_of_this_computer(tmp_path, monkeypatch):
    run = Run(tmp_path, monkeypatch)
    assert str(tmp_path) not in json.dumps(run.go())