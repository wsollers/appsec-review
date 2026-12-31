"""Which program stores belong to a run: by the identity of the C++ databases that its CodeQL job recorded."""
from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

import pytest

from appsec_review.config.vetting import VettingSettings, parse_vetting
from appsec_review.jobs.artifacts import CODEQL_PLAN_AND_SUMMARY, TREE_SITTER_AST
from appsec_review.reachability import Builder, Function, Program, Root, StoreError, published, query, store as core
from appsec_review.reachability.published import (
    FOLDER, MANIFEST, NO_CODEQL_RESULT, NO_CPP_DATABASE, PublishedStores, publish_stores, published_stores,
)
from appsec_review.reachability.store import FORMAT
from appsec_review.review.issue_gate import STORE_JOB, planned_vetting, reachability_limits, store_job, stores_of_target
from appsec_review.runtime.artifacts import Artifact, INSTANCE_STATUS_SCHEMA
from appsec_review.storage.atomic import file_sha256

SERVER, CLIENT = "a" * 64, "b" * 64
LISTENS = Root("main", "untrusted_input", source="network", detail="recv")


def _store(path: Path, origin: str = SERVER, *, build: str = "server", function: str = "main", listens: Root | None = LISTENS,
           complete: bool = True, unusable: dict[str, str] | None = None) -> Path:
    with Builder(path, build=build, producer="test", origin=origin) as builder:
        builder.add_functions([Function(function, function, "main.cpp", 1, 9, True, False)])
        builder.add_roots([Root(function, "main"), *([listens._replace(function=function)] if listens else ())])
        builder.finish(complete=complete, unusable=unusable)
    return path


def _run(folder: Path, *scopes: tuple[str, str, str | None, str]) -> Path:
    """A run whose CodeQL job recorded these databases: (scope, language, identity, status)."""
    rows = [{"scope_id": scope, "language": language, "database_identity": identity, "terminal_status": status}
            for scope, language, identity, status in scopes for _ in range(2)]  # one row per query profile
    (_completed(folder, CODEQL_PLAN_AND_SUMMARY) / "summary.json").write_text(json.dumps({"scopes": rows}))
    return folder


def _completed(folder: Path, artifact: Artifact) -> Path:
    """The output folder of ``artifact`` in a run whose producer completed."""
    instance = folder / "jobs" / artifact.job / "default"
    attempt = instance / "attempt_0001"
    output = attempt / "out" / artifact.name
    output.mkdir(parents=True)
    (attempt / "status.json").write_text(json.dumps({
        "schema": INSTANCE_STATUS_SCHEMA, "terminal_status": "SUCCEEDED"}))
    (instance / "current").symlink_to("attempt_0001")
    return output


def _cpp(scope: str, identity: str | None, status: str = "SUCCEEDED") -> tuple[str, str, str | None, str]:
    return scope, "cpp", identity, status


def test_a_run_finds_the_stores_of_its_cpp_databases(tmp_path: Path) -> None:
    metadata = tmp_path / "metadata"
    stores = [_store(tmp_path / "s"), _store(tmp_path / "t", build="tools", function="tool")]
    command = [sys.executable, "-m", "appsec_review.reachability", "publish", "--database-identity", SERVER,
               "--metadata-root", str(metadata)]
    for store in stores:
        command += ["--store", str(store)]
    subprocess.run(command, check=True, capture_output=True, text=True)
    publish_stores([_store(tmp_path / "other", CLIENT)], database_identity=CLIENT, metadata_root=metadata)

    run = _run(tmp_path / "run", _cpp("unit-1", SERVER), ("unit-2", "python", CLIENT, "SUCCEEDED"))
    found = published_stores(run, metadata)

    assert [row["build"] for row in found.rows] == ["server", "tools"]
    assert {row["database_identity"] for row in found.rows} == {SERVER}
    assert [path.parent.name for path in found.paths] == [SERVER, SERVER]
    assert found.gaps == ()
    assert found.identity() == published_stores(run, metadata).identity()


def test_new_stores_replace_the_old_ones_and_change_the_identity(tmp_path: Path) -> None:
    metadata, run = tmp_path / "metadata", _run(tmp_path / "run", _cpp("unit-1", SERVER))
    publish_stores([_store(tmp_path / "s")], database_identity=SERVER, metadata_root=metadata)
    before = published_stores(run, metadata)
    publish_stores([_store(tmp_path / "s")], database_identity=SERVER, metadata_root=metadata)
    assert published_stores(run, metadata).identity() == before.identity()

    publish_stores([_store(tmp_path / "s2", function="other")], database_identity=SERVER, metadata_root=metadata)
    after = published_stores(run, metadata)
    assert len(after.paths) == 1
    assert after.identity() != before.identity()
    assert not after.gaps


def test_a_store_with_the_same_content_doesnt_replace_the_file_that_a_run_names(tmp_path: Path) -> None:
    metadata, folder = tmp_path / "metadata", tmp_path / "metadata" / FOLDER / SERVER
    first = publish_stores([_store(tmp_path / "s")], database_identity=SERVER, metadata_root=metadata)
    same = _store(tmp_path / "t")
    with sqlite3.connect(same) as database:
        database.execute("PRAGMA user_version = 7")     # other bytes, same content
    assert publish_stores([same], database_identity=SERVER, metadata_root=metadata) == first
    (stored,) = folder.glob("*.sqlite")
    assert file_sha256(stored) == first["stores"][0]["sha256"] != file_sha256(same)

    stored.chmod(0o600)
    stored.write_bytes(b"damaged")
    again = publish_stores([same], database_identity=SERVER, metadata_root=metadata)
    assert file_sha256(stored) == again["stores"][0]["sha256"] == file_sha256(same)


@pytest.fixture
def later(monkeypatch: pytest.MonkeyPatch) -> None:
    """The files of the test aren't new any more: what is known about a new one is never kept."""
    now = core.time.time_ns
    monkeypatch.setattr(core.time, "time_ns", lambda: now() + 60_000_000_000)


def _change(path: Path) -> None:
    """Another content of the same size, at another time."""
    before = path.stat()
    path.chmod(0o600)
    with sqlite3.connect(path) as database:
        database.execute("UPDATE functions SET start_line = 2")
    os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns + 1))
    assert path.stat().st_size == before.st_size


def test_a_process_reads_a_store_once_to_check_it_and_again_after_a_change(tmp_path: Path, monkeypatch, later) -> None:
    metadata, run, read = tmp_path / "metadata", _run(tmp_path / "run", _cpp("unit-1", SERVER)), []
    # Another process publishes: this one knows nothing about the file.
    subprocess.run([sys.executable, "-m", "appsec_review.reachability", "publish", "--database-identity", SERVER,
                    "--metadata-root", str(metadata), "--store", str(_store(tmp_path / "s"))], check=True, capture_output=True)
    for module, name in ((published, "file_sha256"), (core, "content_hash")):
        monkeypatch.setattr(module, name, lambda *found, _name=name, _real=getattr(module, name): (read.append(_name), _real(*found))[1])

    def answer() -> str:
        found = published_stores(run, metadata)
        query(found.paths, [{"item": 1, "function": "main"}], tmp_path / "answers")
        return json.loads((tmp_path / "answers").read_text())["result"]

    assert (answer(), answer(), read) == ("reachable", "reachable", ["file_sha256"])
    paths = published_stores(run, metadata).paths
    _change(*paths)
    (gap,) = published_stores(run, metadata).gaps
    assert "was changed" in gap and read == ["file_sha256"] * 2
    with pytest.raises(StoreError, match="doesn't match its hash"):
        query(paths, [{"item": 1, "function": "main"}], tmp_path / "answers")


def test_a_verified_store_that_changes_is_refused(tmp_path: Path, later) -> None:
    store = _store(tmp_path / "s")
    for _ in range(2):
        query([store], [{"item": 1, "function": "main"}], tmp_path / "answers")
    _change(store)
    for _ in range(2):
        with pytest.raises(StoreError, match="doesn't match its hash"):
            query([store], [{"item": 1, "function": "main"}], tmp_path / "answers")


def test_a_change_right_after_a_check_is_noticed(tmp_path: Path) -> None:
    """The file system often gives both writes the same time, and the size is the same too."""
    metadata, run = tmp_path / "metadata", _run(tmp_path / "run", _cpp("unit-1", SERVER))
    publish_stores([_store(tmp_path / "s")], database_identity=SERVER, metadata_root=metadata)
    (store,) = published_stores(run, metadata).paths
    good = store.read_bytes()
    _change(store)
    changed = store.read_bytes()

    def verified() -> bool:
        with Program(store) as program:
            try:
                program.verify()
            except StoreError:
                return False
        return True

    def accepted() -> bool:
        return not published_stores(run, metadata).gaps

    for check in (verified, accepted):
        for _ in range(50):
            store.write_bytes(good)
            assert check()
            store.write_bytes(changed)
            assert not check()


def test_a_copy_that_differs_from_the_verified_store_is_not_published(tmp_path: Path, monkeypatch) -> None:
    def copy(source: Path, target: Path) -> None:
        target.write_bytes(source.read_bytes())
        with sqlite3.connect(target) as database:
            database.execute("PRAGMA user_version = 7")

    with monkeypatch.context() as broken:
        broken.setattr(published.shutil, "copyfile", copy)
        with pytest.raises(StoreError, match="was changed while it was published"):
            publish_stores([_store(tmp_path / "s")], database_identity=SERVER, metadata_root=tmp_path / "metadata")
    assert not list((tmp_path / "metadata" / FOLDER / SERVER).glob("manifest*"))


def test_stores_that_cannot_be_published(tmp_path: Path) -> None:
    metadata = tmp_path / "metadata"
    with pytest.raises(StoreError, match="not from"):
        publish_stores([_store(tmp_path / "s", CLIENT)], database_identity=SERVER, metadata_root=metadata)
    with pytest.raises(StoreError, match="without an identity"):
        publish_stores([_store(tmp_path / "n", "")], database_identity=SERVER, metadata_root=metadata)
    with pytest.raises(StoreError, match="build name 'server'"):
        publish_stores([_store(tmp_path / "a"), _store(tmp_path / "b")], database_identity=SERVER, metadata_root=metadata)
    with pytest.raises(StoreError, match="64 hexadecimal"):
        publish_stores([_store(tmp_path / "x", "../up")], database_identity="../up", metadata_root=metadata)
    with pytest.raises(StoreError, match="no store"):
        publish_stores([], database_identity=SERVER, metadata_root=metadata)
    assert not (metadata / FOLDER / SERVER / MANIFEST).exists()


def test_a_database_without_a_usable_store_is_a_named_gap(tmp_path: Path) -> None:
    metadata = tmp_path / "metadata"
    run = _run(tmp_path / "run", _cpp("unit-1", SERVER), _cpp("unit-2", CLIENT), _cpp("unit-3", None, "FAILED"))
    publish_stores([_store(tmp_path / "s")], database_identity=SERVER, metadata_root=metadata)

    found = published_stores(run, metadata)
    assert len(found.paths) == 1
    assert [gap.split("reachability: ")[1] for gap in found.gaps] == [
        "the C++ database of unit-3 did not finish", f"no program store for the C++ database {CLIENT[:12]} of unit-2"]

    with found.paths[0].open("ab") as stream:
        stream.write(b"x")
    changed = published_stores(run, metadata)
    assert changed.paths == ()
    assert "was changed" in changed.gaps[1]

    found.paths[0].unlink()
    assert "no program store" in published_stores(run, metadata).gaps[1]
    (metadata / FOLDER / SERVER / MANIFEST).write_text("[]")
    assert "no usable program store" in published_stores(run, metadata).gaps[1]


@pytest.mark.parametrize("place", ["file_sha256", "Program", "os.listdir"])
def test_a_fault_of_the_machine_does_not_take_a_store_from_a_run(tmp_path: Path, monkeypatch, place: str) -> None:
    metadata = tmp_path / "metadata"
    publish_stores([_store(tmp_path / "s")], database_identity=SERVER, metadata_root=metadata)
    run = _run(tmp_path / "run", _cpp("unit-1", SERVER))
    monkeypatch.setattr(published, "_HASHED", {})

    def fails(*_args, **_options):
        raise OSError(errno.EMFILE, "too many open files")

    owner, _, name = place.rpartition(".")
    with monkeypatch.context() as patched:
        patched.setattr(getattr(published, owner) if owner else published, name, fails)
        with pytest.raises(OSError, match="too many open files"):
            published_stores(run, metadata)
    assert [row["build"] for row in published_stores(run, metadata).rows] == ["server"]


def test_the_same_build_name_in_two_databases_uses_only_one(tmp_path: Path) -> None:
    metadata = tmp_path / "metadata"
    publish_stores([_store(tmp_path / "s")], database_identity=SERVER, metadata_root=metadata)
    publish_stores([_store(tmp_path / "c", CLIENT)], database_identity=CLIENT, metadata_root=metadata)
    found = published_stores(_run(tmp_path / "run", _cpp("unit-1", SERVER), _cpp("unit-2", CLIENT)), metadata)
    assert [row["database_identity"] for row in found.rows] == [SERVER]
    [gap] = found.gaps
    assert "both have a build named server" in gap and "unit-2" in gap


def test_a_run_without_a_codeql_result_says_so(tmp_path: Path) -> None:
    (tmp_path / "run").mkdir()
    found = published_stores(tmp_path / "run", tmp_path / "metadata")
    assert (found.paths, found.rows) == ((), ())
    assert found.gaps == ("reachability: the run has no CodeQL result, so no C++ database",)


@pytest.mark.parametrize("has_result", [True, False])
def test_a_target_with_cpp_files_needs_a_cpp_database(tmp_path: Path, has_result: bool) -> None:
    """For example because the native build failed: CodeQL's summary then lists only the other languages."""
    run = tmp_path / "run"
    run.mkdir()
    if has_result:
        _run(run, ("unit-2", "python", CLIENT, "SUCCEEDED"))
    found = published_stores(run, tmp_path / "metadata")
    assert found.gaps == (() if has_result else (NO_CODEQL_RESULT,))
    for path in ("src/parse.c", "include/PARSE.HPP"):
        assert stores_of_target(found, ["tools/run.py", path]).gaps == (NO_CPP_DATABASE if has_result else NO_CODEQL_RESULT,)
    assert stores_of_target(found, ["tools/run.py", "docs/parse.md", "Makefile"]) == PublishedStores()


def test_what_a_cpp_database_lacks_is_named_whatever_files_there_are(tmp_path: Path) -> None:
    run = _run(tmp_path / "run", _cpp("unit-1", SERVER))
    found = published_stores(run, tmp_path / "metadata")
    assert found.gaps and stores_of_target(found, ["run.py"]) is found
    publish_stores([_store(tmp_path / "s")], database_identity=SERVER, metadata_root=tmp_path / "metadata")
    found = published_stores(run, tmp_path / "metadata")
    assert found.paths and stores_of_target(found, ["src/parse.c"]) is found


STOPS = "the review stops before its first model call: "
NOTHING = "reachability filters nothing, every issue that is severe enough goes on: "
NO_CPP = "reachability can't set any C++ finding aside: "


@pytest.mark.parametrize(("change", "again", "limits"), [
    ("none", (), []),
    ("not-published", (), [f"{NOTHING}no program store for the C++ database {SERVER[:12]} of unit-1"]),
    ("other-format", (), [f"{NOTHING}no usable program store (the store has format old and this version of the code reads "
                          f"{FORMAT}: load the export again with this version, or use the version that made the store) for the "
                          f"C++ database {SERVER[:12]} of unit-1"]),
    ("not-parsed", (), [f"{NO_CPP}the run has no tree-sitter output to check the lines with"]),
    ("not-parsed", (TREE_SITTER_AST.job,), []),
    ("none", (CODEQL_PLAN_AND_SUMMARY.job,), [f"{NOTHING}{CODEQL_PLAN_AND_SUMMARY.job} runs again, and a new C++ database "
                                              "has no program store until one is published for it"]),
], ids=["ready", "not-published", "other-format", "not-parsed", "parsed-again", "database-again"])
def test_the_plan_of_a_run_says_when_reachability_cannot_be_decided(tmp_path, monkeypatch, change, again, limits) -> None:
    metadata, run = tmp_path / "metadata", _run(tmp_path / "run", _cpp("unit-1", SERVER))
    if change != "not-published":
        with monkeypatch.context() as version:
            if change == "other-format":
                version.setattr("appsec_review.reachability.store.FORMAT", "old")
            publish_stores([_store(tmp_path / "s")], database_identity=SERVER, metadata_root=metadata)
    if change != "not-parsed":
        (_completed(run, TREE_SITTER_AST) / "part-0.sqlite").touch()

    planned = planned_vetting(VettingSettings(allow_missing_reachability=True), run, metadata, again=again)
    assert planned["reachability_limits"] == limits
    assert (planned["severities"], planned["reachable_only"]) == (["critical", "high"], True)
    assert [row["build"] for row in planned["program_stores"]] == ([] if limits and limits[0].startswith(NOTHING) else ["server"])

    stops = [text.replace(NOTHING, STOPS).replace(NO_CPP, STOPS) for text in limits]
    if CODEQL_PLAN_AND_SUMMARY.job in again:        # nobody knows yet whether there will be a C++ database
        stops = [f"if the target has C or C++ code, {text}" for text in stops]
    assert planned_vetting(VettingSettings(), run, metadata, again=again)["reachability_limits"] == stops

    severity_only = planned_vetting(VettingSettings(reachable_only=False), run, metadata, again=again)
    assert severity_only["reachability_limits"] == []

    no_table = planned_vetting(parse_vetting(None), run, metadata, again=again)["reachability_limits"]
    assert "has no [vetting] table" in no_table[0] and no_table[1:] == stops


INCOMPLETE = "is incomplete: calls can be missing in it, so it can't show that nothing leads to a function"
NO_INPUT = "knows no function that gets untrusted input, so it can't show that a finding is reachable"


@pytest.mark.parametrize(("store", "says"), [
    ({"complete": False}, [INCOMPLETE]),
    ({"listens": None}, [NO_INPUT]),
    ({"listens": Root("main", "local_input", source="command_line")}, [NO_INPUT]),
    ({"complete": False, "listens": None}, [INCOMPLETE, NO_INPUT]),
], ids=["incomplete", "no-input", "only-local-input", "both"])
def test_a_store_that_cannot_decide_everything_is_named_and_stops_nothing(tmp_path: Path, store, says) -> None:
    metadata, run = tmp_path / "metadata", _run(tmp_path / "run", _cpp("unit-1", SERVER))
    publish_stores([_store(tmp_path / "s"), _store(tmp_path / "t", build="tools", **store)], database_identity=SERVER,
                   metadata_root=metadata)
    (_completed(run, TREE_SITTER_AST) / "part-0.sqlite").touch()

    found = published_stores(run, metadata)
    assert len(found.paths) == 2 and found.gaps == ()
    names = [f"the program store tools of the C++ database {SERVER[:12]} of unit-1 {text}" for text in says]
    for vetting in (VettingSettings(), VettingSettings(allow_missing_reachability=True)):
        assert reachability_limits(vetting, found, parsed=True) == tuple(
            f"reachability can't decide every C++ finding: {text}" for text in names)
        assert planned_vetting(vetting, run, metadata, again=())["reachability_limits"] == list(
            reachability_limits(vetting, found, parsed=True))
    assert reachability_limits(VettingSettings(reachable_only=False), found, parsed=True) == ()
    # What stops the review comes alone: it says more than this.
    assert [text for text in reachability_limits(VettingSettings(), found, parsed=False) if "tools" in text] == []


def test_a_store_that_holds_nothing_back_is_named_only_once(tmp_path: Path) -> None:
    metadata, run = tmp_path / "metadata", _run(tmp_path / "run", _cpp("unit-1", SERVER))
    publish_stores([_store(tmp_path / "s", complete=False, listens=None, unusable={"inputs": "it did not finish"})],
                   database_identity=SERVER, metadata_root=metadata)
    found = published_stores(run, metadata)
    assert len(found.gaps) == 1 and "inputs: it did not finish" in found.gaps[0] and found.warnings == ()


def test_the_plan_says_what_a_run_without_a_cpp_database_does(tmp_path: Path) -> None:
    run = _run(tmp_path / "run", ("unit-2", "python", CLIENT, "SUCCEEDED"))
    (_completed(run, TREE_SITTER_AST) / "part-0.sqlite").touch()
    [limit] = planned_vetting(VettingSettings(), run, tmp_path / "metadata", again=())["reachability_limits"]
    assert limit == f"if the target has C or C++ code, {STOPS}{NO_CPP_DATABASE.removeprefix('reachability: ')}"
    [limit] = planned_vetting(VettingSettings(allow_missing_reachability=True), run, tmp_path / "metadata",
                              again=())["reachability_limits"]
    assert limit == f"{NOTHING}the run has no C++ database"


@pytest.mark.parametrize(("settings", "enabled"), [({}, True), ({"enabled": True}, True), ({"enabled": False}, False)])
def test_whether_the_run_builds_its_program_stores_is_read_from_its_configuration(settings, enabled) -> None:
    assert store_job({"jobs": {STORE_JOB: {"settings": settings}}}) is enabled
    assert store_job({"jobs": {"job_codeql_analysis": {}}}) is None and store_job(None) is None


NEW_RUN = (CODEQL_PLAN_AND_SUMMARY.job, TREE_SITTER_AST.job, STORE_JOB)


@pytest.mark.parametrize(("switched_on", "again", "note", "reason"), [
    (True, NEW_RUN, True, None),
    (True, (STORE_JOB,), True, None),
    (True, (), False, f"no program store for the C++ database {SERVER[:12]} of unit-1"),
    (False, NEW_RUN[:2], False, f"has no program store until {STORE_JOB} is switched on"),
    (None, NEW_RUN[:2], False, "has no program store until one is published for it"),
], ids=["new-run", "only-the-stores", "nothing-again", "switched-off", "no-such-job"])
def test_the_plan_says_when_the_run_builds_the_program_stores_itself(tmp_path: Path, switched_on, again, note, reason) -> None:
    run = _run(tmp_path / "run", _cpp("unit-1", SERVER))
    (_completed(run, TREE_SITTER_AST) / "part-0.sqlite").touch()

    planned = planned_vetting(VettingSettings(), run, tmp_path / "metadata", again=again, store_job=switched_on)
    assert planned["program_stores_note"] == (
        f"The program store of each C++ database will be built by this run ({STORE_JOB})." if note else "")
    assert planned["program_stores"] == [] and len(planned["reachability_limits"]) == (reason is not None)
    assert reason is None or planned["reachability_limits"][0].endswith(reason)


def test_a_store_that_the_run_builds_does_not_make_up_for_a_database_that_failed(tmp_path: Path) -> None:
    run = _run(tmp_path / "run", _cpp("unit-1", SERVER), _cpp("unit-2", None, "FAILED"))
    planned = planned_vetting(VettingSettings(), run, tmp_path / "metadata", again=(STORE_JOB,), store_job=True)
    assert planned["reachability_limits"] == [
        f"{STOPS}the C++ database of unit-2 did not finish", f"{STOPS}the run has no tree-sitter output to check the lines with"]
    severity_only = VettingSettings(reachable_only=False)
    assert planned_vetting(severity_only, run, tmp_path / "metadata", again=NEW_RUN, store_job=True)["program_stores_note"] == ""
