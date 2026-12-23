"""Host output files stay in their own folder whatever a container left at their names."""
from __future__ import annotations

from collections.abc import Callable
import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
from types import MappingProxyType
from uuid import uuid4

import pytest

from appsec_review.container_runtime import BuildContainerExecutor, BuildProfile, output_files
from appsec_review.container_runtime.catalog import ContainerCatalog, ToolImage, load_catalog
from appsec_review.container_runtime.executor import CommandOutcome, ContainerExecutor, ExecutionRequest
from appsec_review.runtime import execution_safety as safety

pytestmark = pytest.mark.skipif(os.name == "nt", reason="creates POSIX links and FIFOs")

IMAGE = "sha256:" + "a" * 64
CAPTURED = b"captured\n"


class Outside:
    """A file and a folder that no output may reach."""

    def __init__(self, root: Path):
        self.file, self.folder = root / "outside.txt", root / "outside"
        self.file.write_text("untouched")
        self.folder.mkdir()

    def assert_untouched(self) -> None:
        assert self.file.read_text() == "untouched"
        assert list(self.folder.iterdir()) == []


def _clear(path: Path) -> None:
    if path.is_dir() and not path.is_symlink():
        for child in path.iterdir():
            _clear(child)
        path.rmdir()
    else:
        path.unlink(missing_ok=True)


def _file_link(path: Path, outside: Outside) -> None:
    _clear(path)
    path.symlink_to(outside.file)


def _folder_link(path: Path, outside: Outside) -> None:
    _clear(path)
    path.symlink_to(outside.folder)


def _dangling_link(path: Path, outside: Outside) -> None:
    _clear(path)
    path.symlink_to(outside.folder / "new")


def _fifo(path: Path, _outside: Outside) -> None:
    _clear(path)
    os.mkfifo(path)


def _full_folder(path: Path, _outside: Outside) -> None:
    _clear(path)
    (path / "kept").mkdir(parents=True)


@pytest.fixture(params=["descriptor", "path"])
def writer(request: pytest.FixtureRequest, monkeypatch: pytest.MonkeyPatch) -> str:
    monkeypatch.setattr(output_files, "_FOLDER_DESCRIPTORS", request.param == "descriptor")
    return str(request.param)


@pytest.mark.parametrize("plant", [_file_link, _folder_link, _dangling_link, _fifo, _full_folder])
def test_the_file_name_is_replaced_and_never_written_through(tmp_path: Path, writer: str, plant) -> None:
    outside, root = Outside(tmp_path), tmp_path / "root"
    (root / "raw").mkdir(parents=True)
    (root / "raw/tool-file").write_text("kept")
    plant(root / "raw/stdout.bin", outside)
    output_files.write_output(root, "raw/stdout.bin", CAPTURED)
    outside.assert_untouched()
    written = root / "raw/stdout.bin"
    assert stat.S_ISREG(written.lstat().st_mode) and written.read_bytes() == CAPTURED
    assert (root / "raw/tool-file").read_text() == "kept"
    assert not list(root.rglob(".tmp-*"))


@pytest.mark.parametrize("plant", [_file_link, _folder_link, _dangling_link, _fifo])
def test_a_folder_name_is_replaced_and_never_entered(tmp_path: Path, writer: str, plant) -> None:
    outside, root = Outside(tmp_path), tmp_path / "root"
    root.mkdir()
    plant(root / "one", outside)
    output_files.write_output_json(root, "one/two/receipt.json", {"a": 1}, folder_mode=0o700)
    outside.assert_untouched()
    assert not (root / "one").is_symlink()
    assert (root / "one/two/receipt.json").read_bytes() == b'{"a":1}\n'
    assert stat.S_IMODE((root / "one/two").stat().st_mode) == 0o700
    assert stat.S_IMODE((root / "one/two/receipt.json").stat().st_mode) == 0o600


@pytest.mark.parametrize("relative", ["../escape", "raw/../../escape", "/escape", ""])
def test_a_path_that_leaves_the_root_is_refused(tmp_path: Path, relative: str) -> None:
    with pytest.raises(ValueError, match="below its root"):
        output_files.write_output(tmp_path, relative, b"x")


@pytest.fixture
def stop_policy(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """An active review safety policy whose admission controller answers in process."""
    envelope = safety.policy(str(uuid4()), {
        "source_commit": "a" * 40, "target_commit": "b" * 40, "configuration": {"fixture": True}})
    guardian = safety.AdmissionGuardian(envelope, tmp_path / "metadata", resolved_config_sha256="c" * 64)
    guardian.root.mkdir(parents=True)

    def request(client, command, **fields):
        response = guardian._dispatch({"policy_sha256": client.digest, "command": command, **fields})
        if response.get("ok") is not True:
            raise safety.ReviewStopped(response["reason"])
        return response

    monkeypatch.setattr(safety.SafetyClient, "request", request)
    return lambda: safety.safety_scope(envelope)


def _docker(argv: tuple[str, ...], image: str, run: Callable[[tuple[str, ...]], CommandOutcome]) -> CommandOutcome:
    if argv[:2] == ("docker", "run"):
        return run(argv)
    if argv[:3] == ("docker", "image", "inspect"):
        return CommandOutcome(0, image.encode(), b"")
    if argv[:3] == ("docker", "container", "inspect"):
        return CommandOutcome(1, b"", f"No such container: {argv[3]}".encode())
    if argv[:2] == ("docker", "inspect"):
        return CommandOutcome(0, b'[{"Destination":"/","Source":"/"}]', b"")
    return CommandOutcome(0, b"", b"")


@pytest.mark.parametrize("ending", ["finished", "timed out", "timeout raised", "stopped by policy"])
@pytest.mark.parametrize("name,plant", [
    ("raw/stdout.bin", _file_link), ("raw/stderr.bin", _file_link), ("raw", _folder_link),
    ("execution.json", _file_link), ("execution.json", _full_folder),
], ids=["stdout-link", "stderr-link", "raw-link", "receipt-link", "receipt-folder"])
def test_the_executor_writes_only_its_own_files(tmp_path: Path, stop_policy, ending: str, name: str,
                                                plant) -> None:
    outside, scratch = Outside(tmp_path), tmp_path / "run/scratch"
    (tmp_path / "target").mkdir()

    def run(argv: tuple[str, ...]) -> CommandOutcome:
        plant(scratch / name, outside)
        if ending == "timeout raised":
            raise subprocess.TimeoutExpired(argv, 10, output=CAPTURED, stderr=b"warned\n")
        failed = ending != "finished"
        return CommandOutcome(None if failed else 0, CAPTURED, b"warned\n", timed_out=failed)

    tool = ToolImage("tool-fixture", "fixture", "1", "fixture:1", "/bin/fixture", "10001:10001", "none",
                     "1g", "2", 256, 10, 64, IMAGE, tmp_path / "tool.toml", MappingProxyType({}))
    catalog = ContainerCatalog(tmp_path / "catalog.toml", tmp_path / "policy.toml", MappingProxyType(
        {"tmpfs": ["/tmp:rw,size=1m"], "admission_timeout_seconds": 60}), MappingProxyType({"tool-fixture": tool}))
    executor = ContainerExecutor(catalog, tmp_path / "run",
                                 runner=lambda argv, _timeout: _docker(tuple(argv), IMAGE, run))
    request = ExecutionRequest("tool-fixture", ("/bin/fixture",), tmp_path / "target", scratch)

    if ending == "timeout raised":
        with pytest.raises(subprocess.TimeoutExpired):
            executor.execute(request)
    elif ending == "stopped by policy":
        with stop_policy(), pytest.raises(safety.ReviewStopped, match="execution failed"):
            executor.execute(request)
    else:
        executor.execute(request)

    outside.assert_untouched()
    assert not (scratch / "raw").is_symlink() and not (scratch / "execution.json").is_symlink()
    receipt = json.loads((scratch / "execution.json").read_bytes())
    for stream, data in (("stdout", CAPTURED), ("stderr", b"warned\n")):
        path = scratch / f"raw/{stream}.bin"
        assert not path.is_symlink() and path.read_bytes() == data
        assert receipt[f"{stream}_sha256"] == hashlib.sha256(data).hexdigest()


@pytest.mark.parametrize("timed_out", [False, True])
def test_build_output_in_the_workspace_is_not_redirected(tmp_path: Path, stop_policy, timed_out: bool) -> None:
    outside, workspace = Outside(tmp_path), tmp_path / "workspace"
    workspace.mkdir()

    def run(_argv: tuple[str, ...]) -> CommandOutcome:
        _folder_link(workspace / ".appsec-execution", outside)
        return CommandOutcome(None if timed_out else 0, CAPTURED, b"", timed_out=timed_out)

    def runner(argv, _timeout):
        outcome = _docker(tuple(argv), IMAGE, run)
        return outcome.exit_code, outcome.stdout, outcome.stderr, outcome.timed_out

    executor = BuildContainerExecutor(BuildProfile("native", "build:local", IMAGE, "10001:10001"),
                                      timeout_seconds=5, output_bytes=64, network="none", runner=runner)
    arguments = {"workspace": workspace, "working_directory": ".", "environment": {}}
    with stop_policy():
        if timed_out:
            with pytest.raises(safety.ReviewStopped, match="build command failed"):
                executor.execute(("/usr/bin/true",), **arguments)
        else:
            executor.execute(("/usr/bin/true",), **arguments)

    outside.assert_untouched()
    assert not (workspace / ".appsec-execution").is_symlink()
    [retained] = (workspace / ".appsec-execution").iterdir()
    assert (retained / "stdout").read_bytes() == CAPTURED
    assert json.loads((retained / "outcome.json").read_bytes())["timed_out"] is timed_out


@pytest.mark.parametrize("exit_code", [0, 2], ids=["scanned", "failed"])
@pytest.mark.parametrize("plant", [_file_link, _dangling_link])
def test_secret_scan_streams_are_not_redirected(tmp_path: Path, exit_code: int, plant) -> None:
    outside, capture = Outside(tmp_path), tmp_path / "unit/execution-capture/command"
    capture.mkdir(parents=True)
    tool = load_catalog(Path(__file__).parents[3]).tool("tool-gitleaks")

    def run(_argv: tuple[str, ...]) -> CommandOutcome:
        for name in ("stdout", "stderr"):
            plant(capture / "secret-scan" / name, outside)
        (capture / "secret-scan/gitleaks.json").write_text("[]")
        return CommandOutcome(exit_code, CAPTURED, b"")

    def runner(argv, _timeout):
        outcome = _docker(tuple(argv), tool.expected_image_id or IMAGE, run)
        return outcome.exit_code, outcome.stdout, outcome.stderr, outcome.timed_out

    executor = BuildContainerExecutor(BuildProfile("native", "build:local", IMAGE, "10001:10001"),
                                      timeout_seconds=5, output_bytes=64, runner=runner)
    result = executor._scan_capture_secrets(capture, trace_paths=(), finding_limit=10, argv=("true",), environment={})
    assert ("coverage_gap" in result) is (exit_code == 2)
    outside.assert_untouched()
    stdout = capture / "secret-scan/stdout"
    assert not stdout.is_symlink() and stdout.read_bytes() == CAPTURED


@pytest.mark.parametrize("plant", [_file_link, _dangling_link])
def test_a_scan_that_ends_without_streams_replaces_what_was_left(tmp_path: Path, plant) -> None:
    outside, capture = Outside(tmp_path), tmp_path / "unit/execution-capture/command"
    capture.mkdir(parents=True)
    tool = load_catalog(Path(__file__).parents[3]).tool("tool-gitleaks")

    def run(_argv: tuple[str, ...]) -> CommandOutcome:
        plant(capture / "secret-scan/stdout", outside)
        raise OSError("scanner transport failed")

    def runner(argv, _timeout):
        outcome = _docker(tuple(argv), tool.expected_image_id or IMAGE, run)
        return outcome.exit_code, outcome.stdout, outcome.stderr, outcome.timed_out

    executor = BuildContainerExecutor(BuildProfile("native", "build:local", IMAGE, "10001:10001"),
                                      timeout_seconds=5, output_bytes=64, runner=runner)
    result = executor._scan_capture_secrets(capture, trace_paths=(), finding_limit=10, argv=("true",), environment={})
    assert "scanner transport failed" in result["coverage_gap"]
    outside.assert_untouched()
    stdout = capture / "secret-scan/stdout"
    assert not stdout.is_symlink() and stdout.read_bytes() == b""
