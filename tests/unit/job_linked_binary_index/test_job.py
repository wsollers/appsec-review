"""The job on a run with a Windows build. Only Docker is replaced; its containers run the real runner."""
import errno
import json
import os
import signal

import pytest

from appsec_review.jobs.job_linked_binary_index import build_job, container, index_runner, job as module
from appsec_review.jobs.job_linked_binary_index.job import external_input_identity
from appsec_review.jobs.job_program_reachability import pack_runner
from appsec_review.reachability.recorded_index import RecordedIndex
from appsec_review.storage.lock import FileLock

from .support import IMAGE, ROOT, Build, Killed, sha256

ONE, TWO, THREE = (bytes([number]) * 16 for number in (1, 2, 3))


@pytest.fixture
def build(tmp_path, monkeypatch):
    return Build(tmp_path, monkeypatch)


def reasons(summary):
    return {row["path"]: row["reason"] for row in summary["left_out"]}


def marks(build):
    return [path.name for path in (build.root.parents[1] / "metadata/linked-binary-containers").rglob("*") if path.is_file()]


def outcomes(summary):
    return {row["path"]: row["outcome"] for row in summary["binaries"]}


def test_each_binary_of_the_build_gets_a_recording(build):
    build.linked("bin/engine", ONE)
    build.linked("bin/client", TWO, more=4096)
    summary = build.go()
    assert build.docker.read == ["client.dll", "engine.dll"]    # the largest first
    assert (summary["status"], summary["gaps"], summary["left_out"]) == ("SUCCEEDED", [], [])
    assert build.outcome["status"]["terminal_status"] == "SUCCEEDED"
    for row, path in zip(summary["binaries"], build.recordings(), strict=True):
        recorded = RecordedIndex(path)
        assert (row["recording"], row["recording_sha256"]) == (path.name, sha256(path.read_bytes()))
        assert (row["sha256"], row["symbols_sha256"]) == (recorded.binary_sha256, recorded.symbols_sha256)
        assert (row["database"], row["outcome"], row["exit_code"]) == ("client-database", index_runner.INDEXED, 0)
        assert row["tool_version"] == "1.0" and row["tool_sha256"] == build.docker.tool.sha256 and row["index_bytes"] > 0


def test_the_container_has_no_network_and_the_index_stays_in_a_volume_of_its_own(build):
    build.linked("engine", ONE)
    build.go()
    (create,) = [words for words in build.docker.commands if words[0] == "create"]
    assert {"--network=offline", "--isolation=process", "--memory=8192m", "--cpu-count=6", "--pull=never", "--restart=no"} <= set(create)
    assert create[create.index("--mount") + 1] == r"type=volume,target=C:\work"
    assert create[create.index("--entrypoint") + 2:] == (IMAGE, "-I", r"C:\scratch\linked\index_runner.py", r"C:\scratch", r"C:\work")
    assert not [word for word in create if "bind" in word] and len(build.docker.removed) == 1
    assert not list(build.root.rglob("index.sqlite"))


def test_files_of_the_build_never_lie_where_python_looks_for_modules(build):
    build.linked("pack_runner", ONE)    # the name of a module that the program in the container imports
    staged = {}
    build.docker.before = lambda _name: staged.update(
        {folder: {path.name for path in (build.docker.folder / "guest" / folder).iterdir()} for folder in ("linked", "target")})
    assert outcomes(build.go()) == {"pack_runner.dll": "indexed"}
    assert staged == {"linked": {"request.json", *(path.name for path in container.PROGRAMS)}, "target": {"image.bin", "image.pdb"}}


def test_an_index_with_gaps_is_used_and_named(build):
    build.linked("engine", ONE)
    build.docker.tool.change(exit=3)
    summary = build.go()
    assert (outcomes(summary), summary["binaries"][0]["exit_code"]) == ({"engine.dll": "indexed"}, 3)
    assert len(build.recordings()) == 1


@pytest.mark.parametrize("fault, outcome, reason", [
    ({"exit": 1, "says": "cannot read the symbols"}, "export_failed", "exit code 1: cannot read the symbols"),
    ({"version": {"schema_version": 4, "version": "2", "commit": "c"}}, "wrong_tool", "schema"),
])
def test_a_failed_export_is_a_gap_and_the_other_binaries_are_read(build, fault, outcome, reason):
    build.linked("engine", ONE)
    build.linked("client", TWO, more=4096)
    good = dict(build.docker.tool.plan)
    build.docker.before = lambda name: build.docker.tool.change(**({**good, **fault} if name == "client.dll" else good))
    summary = build.go()
    assert outcomes(summary) == {"client.dll": outcome, "engine.dll": "indexed"}
    assert summary["status"] == build.outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    (gap,) = summary["gaps"]
    assert f"client.dll was not read ({outcome})" in gap and reason in gap and gap in " ".join(build.gaps())
    assert [path.name.startswith("0002-") for path in build.recordings()] == [True]


def test_another_tool_than_the_configured_one_is_not_started(tmp_path, monkeypatch):
    build = Build(tmp_path, monkeypatch, tool_sha256="0" * 64)
    build.linked("engine", ONE)
    assert outcomes(build.go()) == {"engine.dll": "wrong_tool"} and build.docker.tool.asked is None


@pytest.mark.parametrize("change, reason", [
    (lambda docker: setattr(docker, "hangs", True), "TimeoutError: the container did not end within"),
    (lambda docker: setattr(docker, "image", "sha256:" + "b" * 64), "not the configured one"),
    (lambda docker: setattr(docker, "before", lambda _name: (_ for _ in ()).throw(RuntimeError("Windows Docker start failed"))),
     "RuntimeError: Windows Docker start failed"),
], ids=("time limit", "other image", "docker fails"))
def test_a_container_that_fails_is_a_gap_and_is_removed(build, change, reason):
    build.linked("engine", ONE)
    change(build.docker)
    summary = build.go()
    assert outcomes(summary) == {"engine.dll": "container_failed"} and reason in summary["gaps"][0]
    assert build.outcome["status"]["terminal_status"] == "COMPLETED_WITH_GAPS" and not build.recordings()
    assert build.docker.there == set() and not marks(build)


def test_a_fault_of_the_machine_is_left_to_the_runner_which_runs_the_step_again(build):
    build.linked("engine", ONE)

    def full(_name):
        raise OSError(errno.ENOSPC, "No space left on device")
    build.docker.before = full
    with pytest.raises(RuntimeError, match="No space left"):
        build.go()
    assert len(build.docker.removed) == 1 and not marks(build)


def disk_full():
    raise OSError(errno.ENOSPC, "No space left on device")


def killed():
    os.kill(os.getpid(), signal.SIGKILL)


@pytest.mark.parametrize("fails, stays, read, ends", [
    (disk_full, False, ["client.dll", "engine.dll", "client.dll"], {"client.dll": "indexed", "engine.dll": "indexed"}),
    (disk_full, True, ["client.dll", "engine.dll", "client.dll"], {"client.dll": "machine_fault", "engine.dll": "indexed"}),
    (killed, False, ["client.dll", "client.dll", "engine.dll"], {"client.dll": "indexed", "engine.dll": "indexed"}),
    (killed, True, ["client.dll", "client.dll"], {}),
], ids=("full once", "full twice", "killed once", "killed twice"))
def test_the_second_try_reads_only_what_the_first_did_not_finish(build, monkeypatch, tmp_path, fails, stays, read, ends):
    monkeypatch.setenv("APPSEC_REVIEW_OOM_QUIESCE_MAX_SECONDS", "0")
    build.linked("engine", ONE)
    build.linked("client", TWO, more=4096)
    log = tmp_path / "read.txt"

    def before(name):
        with log.open("a") as file:
            file.write(f"{name}\n")
        if name == "client.dll" and (stays or log.read_text().count(name) == 1):
            fails()
    build.docker.before = before
    summary = build.go_in_steps()
    assert log.read_text().split() == read and outcomes(summary) == ends
    assert [row["recording"] for row in summary["binaries"] if row["recording"]] == [path.name for path in build.recordings()]
    unread = [name for name in ("client.dll", "engine.dll") if ends.get(name) != "indexed"]
    assert all(name in " ".join(summary["gaps"]) and name in " ".join(build.gaps()) for name in unread)
    assert summary["status"] == build.outcome["status"]["terminal_status"] == ("COMPLETED_WITH_GAPS" if unread else "SUCCEEDED")


def test_a_killed_worker_costs_only_the_binary_it_was_at(build, monkeypatch, tmp_path):
    monkeypatch.setenv("APPSEC_REVIEW_OOM_QUIESCE_MAX_SECONDS", "0")
    build.linked("engine", ONE)
    build.linked("client", TWO, more=4096)
    build.docker.before = lambda name: name == "engine.dll" and killed()
    summary = build.go_in_steps()
    assert outcomes(summary) == {"client.dll": "indexed"} and reasons(summary) == {"engine.dll": "the job failed before it was read"}
    assert len(build.recordings()) == 1 and summary["status"] == "COMPLETED_WITH_GAPS"


def test_the_container_of_a_killed_worker_is_removed_at_the_next_start_and_no_other_one(build):
    build.linked("engine", ONE)
    build.docker.killed = True
    with pytest.raises(Killed):
        build.go()
    build.docker.killed = False
    (left,) = build.docker.there
    assert marks(build) == [f"{left}.lock"]
    folder = next((build.root.parents[1] / "metadata").rglob(f"{left}.lock")).parent
    running, others = f"appsec-linked-binary-{'a' * 32}", {"appsec-codeql-1", "appsec-linked-binary-by-hand"}
    build.docker.there |= {running, *others}
    (folder / "appsec-linked-binary-by-hand.lock").touch()
    with FileLock(folder / f"{running}.lock"):      # another worker that lives
        summary = build.go()
    assert summary["removed_containers"] == [left] and build.docker.there == {running, *others}
    assert outcomes(summary) == {"engine.dll": "indexed"} and summary["gaps"] == []
    assert set(marks(build)) == {"appsec-linked-binary-by-hand.lock", f"{running}.lock"}


def test_a_container_that_docker_cannot_remove_now_costs_no_recording_and_is_removed_later(build):
    build.linked("engine", ONE)
    build.docker.stuck = True
    assert outcomes(build.go()) == {"engine.dll": "indexed"}
    (left,) = build.docker.there
    assert outcomes(build.go()) == {"engine.dll": "indexed"} and left in build.docker.there    # it still can't
    build.docker.stuck = False
    assert left in build.go()["removed_containers"] and build.docker.there == set() and not marks(build)


def test_an_error_of_the_job_is_a_gap_and_does_not_stop_the_review(build, monkeypatch):
    def broken(_settings):
        raise KeyError("something unexpected")
    build.linked("engine", ONE)
    monkeypatch.setattr(module, "linked_binary_settings", broken)
    summary = build.go()
    assert build.outcome["status"]["terminal_status"] == summary["status"] == "COMPLETED_WITH_GAPS"
    assert summary["binaries"] == [] and "something unexpected" in summary["gaps"][0]


def test_only_binaries_with_a_pdb_of_the_same_link_that_names_reviewed_source_are_read(build):
    build.linked("engine", ONE)
    build.linked("vendor", TWO, r"D:\vendor\src\lib.cpp", r"C:\work\src\..\sdk\lib.h")
    build.image("prebuilt.dll", THREE)
    build.add("damaged.pdb", b"not a PDB", "pdb")
    summary = build.go()
    assert build.docker.read == ["engine.dll"]
    found = reasons(summary)
    assert "names no source file of the reviewed build" in found["vendor.dll"]
    assert "no PDB of the same link" in found["prebuilt.dll"] and "can't be read" in found["damaged.pdb"]
    assert len(summary["gaps"]) == 3 and all(any(name in gap for gap in summary["gaps"]) for name in found)


def test_of_two_pdbs_of_one_link_the_named_one_is_used(build):
    build.image("engine.dll", ONE, pdb="priv1.pdb")
    build.symbols("priv1.pdb", ONE)
    build.symbols("public.pdb", ONE, r"C:\work\src\other.cpp")
    build.symbols("copy/priv1.pdb", ONE)    # the same content
    summary = build.go()
    assert summary["binaries"][0]["symbols_path"].endswith("priv1.pdb") and summary["left_out"] == []


def test_a_binary_with_two_pdbs_in_doubt_is_left_out(build):
    build.image("engine.dll", ONE, pdb="other.pdb")
    build.symbols("a.pdb", ONE)
    build.symbols("b.pdb", ONE, r"C:\work\src\other.cpp")
    summary = build.go()
    assert build.docker.read == [] and "several different PDBs" in reasons(summary)["engine.dll"]
    assert summary["status"] == "COMPLETED_WITH_GAPS"


def test_of_two_copies_of_one_link_the_one_named_like_its_pdb_is_read(build):
    build.image("app_premanifest.exe", ONE)
    build.image("app.exe", ONE, more=512)
    build.symbols("app.pdb", ONE)
    summary = build.go()
    assert build.docker.read == ["app.exe"] and "another copy" in reasons(summary)["app_premanifest.exe"]
    assert summary["gaps"] == []


@pytest.mark.parametrize("settings, read, left", [
    ({"max_binaries": 1}, ["client.dll"], "more than max_binaries"),
    ({"binaries": ["ENG*.dll"]}, ["engine.dll"], "doesn't name it"),
])
def test_what_a_setting_leaves_out_is_named(tmp_path, monkeypatch, settings, read, left):
    build = Build(tmp_path, monkeypatch, **settings)
    build.linked("engine", ONE)
    build.linked("client", TWO, more=4096)
    summary = build.go()
    (other,) = {"engine.dll", "client.dll"} - set(read)
    assert build.docker.read == read and left in reasons(summary)[other]
    assert any(other in gap for gap in build.gaps())


class Clock:
    """The job's clock. It stands still, apart from the seconds that a container takes."""

    def __init__(self, build, monkeypatch, takes):
        self.now = 0.0
        build.docker.before = lambda name: setattr(self, "now", self.now + takes.get(name, 0.0))
        monkeypatch.setattr(module, "time", self)

    def monotonic(self):
        return self.now


def test_binaries_whose_turn_comes_too_late_are_named(build, monkeypatch):
    build.linked("engine", ONE)
    build.linked("client", TWO, more=4096)
    clock = Clock(build, monkeypatch, {"client.dll": 10.0**6})
    summary = build.go()
    assert build.docker.read == ["client.dll"] and "total_timeout_seconds" in reasons(summary)["engine.dll"]
    assert outcomes(summary) == {"client.dll": "indexed"} and clock.now == 10.0**6


def test_a_binary_gets_no_more_than_the_time_that_is_left_for_all(tmp_path, monkeypatch):
    build = Build(tmp_path, monkeypatch, total_timeout_seconds=36_000, timeout_seconds=20_000, memory_wait_seconds=0)
    build.linked("engine", ONE)
    build.linked("client", TWO, more=4096)
    build.linked("editor", THREE, more=2048)
    Clock(build, monkeypatch, {"client.dll": 26_000.0, "editor.dll": 10_000.0})
    move = build.docker.before
    build.docker.before = lambda name: (move(name), setattr(build.docker, "hangs", name == "editor.dll"))
    summary = build.go()
    # The export and reading the index have 20,000 + 7,200 seconds, unless less is left.
    assert build.docker.limits == [pytest.approx(27_200, abs=5), pytest.approx(10_000, abs=5)]
    assert outcomes(summary) == {"client.dll": "indexed", "editor.dll": "too_little_time"}
    assert any("editor.dll" in gap and "total_timeout_seconds was over" in gap for gap in summary["gaps"])
    assert list(reasons(summary)) == ["engine.dll"] and build.docker.there == set()


def test_all_binaries_share_the_time_to_wait_for_memory(tmp_path, monkeypatch):
    build = Build(tmp_path, monkeypatch, memory_wait_seconds=1)
    build.linked("engine", ONE)
    build.linked("client", TWO, more=4096)
    monkeypatch.setattr(pack_runner, "_windows_memory", lambda **_: (65536, 6143))
    summary = build.go()
    assert [row["host_memory"]["waited_seconds"] for row in summary["binaries"]] == [1.0, 0.0]
    assert set(outcomes(summary).values()) == {"too_little_memory"} and not build.recordings()


def test_an_export_does_not_wait_until_the_whole_limit_is_free(build, monkeypatch):
    build.linked("engine", ONE)
    monkeypatch.setattr(pack_runner, "_windows_memory", lambda **_: (65536, 6144))
    (row,) = build.go()["binaries"]
    assert (row["outcome"], row["host_memory"]["waited_seconds"]) == ("indexed", 0.0)


def build_failed(build):
    build.receipt.update(build_outcome="failed", terminal_status="FAILED")


def no_database(build):
    del build.receipt["captured_codeql_database"]


def msbuild(build):
    build.receipts[:] = [{"build_unit_id": "tools", "windows_msvc": {"any": 1}}]


@pytest.mark.parametrize("change, reason", [
    (build_failed, "did not succeed"), (no_database, "recorded no CodeQL database"),
    (msbuild, "only those of a Windows build script"),
])
def test_a_windows_build_that_cannot_be_used_is_a_gap(build, change, reason):
    build.linked("engine", ONE)
    change(build)
    summary = build.go()
    assert build.docker.commands == [] and summary["status"] == "COMPLETED_WITH_GAPS" and reason in summary["gaps"][0]


def linux(build):
    build.receipts[:] = [{"build_unit_id": "server", "build_system": "cmake", "build_outcome": "built"}]


def off(build):
    settings = build.runner.config.jobs["job_linked_binary_index"].settings
    object.__setattr__(build.runner.config.jobs["job_linked_binary_index"], "settings", {**settings, "enabled": False})


@pytest.mark.parametrize("change", [linux, off])
def test_without_a_windows_build_or_when_off_there_is_nothing_to_do(build, change):
    build.linked("engine", ONE)
    change(build)
    summary = build.go()
    assert build.docker.commands == [] and (summary["status"], summary["gaps"]) == ("NOT_APPLICABLE", [])
    assert build.outcome["status"]["terminal_status"] == "NOT_APPLICABLE" and not build.gaps()


def test_a_changed_program_makes_the_job_run_again(tmp_path, monkeypatch):
    before = external_input_identity(None, tmp_path, ROOT)
    changed = tmp_path / "peelf_index.py"
    changed.write_text("# another reader\n")
    monkeypatch.setattr(container, "PROGRAMS", tuple(changed if path.name == changed.name else path for path in container.PROGRAMS))
    assert changed in container.PROGRAMS and external_input_identity(None, tmp_path, ROOT) != before
    assert build_job().external_input_identity is external_input_identity


def test_the_summary_is_plain_json_without_paths_of_the_host(build):
    build.linked("engine", ONE)
    assert str(build.root) not in json.dumps(build.go())
