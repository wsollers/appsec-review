"""CodeQL logs and receipts stay in their own folder whatever a container left at their names."""
from __future__ import annotations

from collections.abc import Callable, Iterator
from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest

from appsec_review.codeql.runtime import CodeQLExecutor, CodeQLImage
from appsec_review.runtime import execution_safety as safety

pytestmark = pytest.mark.skipif(os.name == "nt", reason="creates POSIX links and FIFOs")

IMAGE = "sha256:" + "a" * 64
LOGS = "executions/inventory"
CAPTURED = b"captured by the host\n"
KEPT = CAPTURED[:8] + CAPTURED[-8:]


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


@pytest.fixture
def outside(tmp_path: Path) -> Iterator[Path]:
    """A folder with one file, neither of which any output may reach."""
    folder = tmp_path / "outside"
    folder.mkdir()
    (folder / "file").write_text("untouched")
    yield folder
    assert [path.name for path in folder.iterdir()] == ["file"]
    assert (folder / "file").read_text() == "untouched"


def _execute(run_root: Path, leave: Callable[[Path], None], *, exit_code: int = 0):
    """Run an action whose container leaves something in ``/scratch`` before the host writes."""
    scratch = run_root / "scratch"

    def runner(argv, _timeout):
        if tuple(argv[:2]) == ("docker", "run"):
            leave(scratch)
            return exit_code, CAPTURED, b"warned\n", False
        if tuple(argv[:3]) == ("docker", "container", "inspect"):
            return 1, b"", f"No such container: {argv[3]}".encode(), False
        return 0, IMAGE.encode(), b"", False

    settings = SimpleNamespace(threads=1, ram_mb=1024, output_bytes=16, inventory_timeout_seconds=30,
                               database_timeout_seconds=30, query_timeout_seconds=30)
    image = CodeQLImage("fixture", "identity", IMAGE, IMAGE, "tag", IMAGE, "tag", "10001:10001", None, None,
                        True, "image.json")
    return CodeQLExecutor(image=image, run_root=run_root, settings=settings, runner=runner).execute(
        "inventory", (), scratch_root=scratch)


def _link(name: str, target: Path) -> Callable[[Path], None]:
    def leave(scratch: Path) -> None:
        (scratch / name).parent.mkdir(parents=True, exist_ok=True)
        (scratch / name).symlink_to(target)
    return leave


@pytest.mark.parametrize("ending", ["finished", "finished under policy", "stopped by policy"])
@pytest.mark.parametrize("name,target", [
    (f"{LOGS}/stdout.bin", "file"), (f"{LOGS}/stderr.bin", "file"), (f"{LOGS}/stdout.bin", "new"),
    (LOGS, "."), ("executions", "."),
], ids=["stdout", "stderr", "dangling-stdout", "action-folder", "executions-folder"])
def test_a_link_the_container_left_is_replaced(tmp_path: Path, outside: Path, stop_policy, ending: str,
                                               name: str, target: str) -> None:
    leave, stopped = _link(name, outside / target), ending == "stopped by policy"
    with nullcontext() if ending == "finished" else stop_policy():
        if stopped:
            with pytest.raises(safety.ReviewStopped, match="permanently stopped"):
                _execute(tmp_path / "run", leave, exit_code=2)
        else:
            _execute(tmp_path / "run", leave)

    logs = tmp_path / "run/scratch" / LOGS
    assert not [path for path in (logs.parent, logs, *logs.iterdir()) if path.is_symlink()]
    assert (logs / "stdout.bin").read_bytes() == KEPT
    assert (logs / "stderr.bin").read_bytes() == b"warned\n"
    receipt = json.loads((logs / ("partial-receipt.json" if stopped else "receipt.json")).read_bytes())
    assert receipt["exit_code"] == (2 if stopped else 0)


def test_the_receipt_describes_the_captured_bytes(tmp_path: Path) -> None:
    def leave(scratch: Path) -> None:
        (scratch / LOGS / "stdout.bin").mkdir(parents=True)
        os.mkfifo(scratch / LOGS / "receipt.json")

    result = _execute(tmp_path / "run", leave)
    receipt = json.loads((tmp_path / "run/scratch" / LOGS / "receipt.json").read_bytes())
    assert receipt["stdout_path"] == result.stdout_path == f"scratch/{LOGS}/stdout.bin"
    assert receipt["stdout_sha256"] == hashlib.sha256(KEPT).hexdigest()
    assert (receipt["stdout_total_bytes"], receipt["stdout_truncated"]) == (len(CAPTURED), True)
    assert receipt["stderr_sha256"] == hashlib.sha256(b"warned\n").hexdigest()
