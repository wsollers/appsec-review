"""A small index in the tool's schema, a program that stands for the tool, and a run with a Windows build."""
from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import struct
import sys
import time
from types import MappingProxyType
import uuid

from appsec_review.codeql import windows_runtime
from appsec_review.config import load_config
from appsec_review.config.linked_binary_index import LinkedBinarySettings
from appsec_review.jobs.artifacts import LANGUAGE_BUILD_RECEIPTS
from appsec_review.jobs.job_linked_binary_index import build_job, container, index_runner
from appsec_review.jobs.job_linked_binary_index.job import JOB_ID
from appsec_review.jobs.job_program_reachability import pack_runner
from appsec_review.runtime import JobRunner, resources
from appsec_review.runtime.artifacts import iter_instance_gaps
from tests.library_reachability_support import write_pe
from tests.reachability.test_binary_index import Export
from tests.test_debug_symbol_pdb import _msf
from tests.unit.job_program_reachability.support import completed

ROOT = Path(__file__).resolve().parents[3]
FINGERPRINT, IMAGE = "f" * 64, "sha256:" + "a" * 64

_TOOL = """#!{python}
import json, os, pathlib, shutil, sys, time
here = pathlib.Path(__file__).parent
plan = json.loads((here / "plan.json").read_text())
if sys.argv[1:] == ["--version"]:
    print(json.dumps(plan["version"]))
    sys.exit(0)
(here / "asked.json").write_text(json.dumps([sys.argv[1:], dict(os.environ)]))
output = pathlib.Path(sys.argv[sys.argv.index("--output") + 1])
if plan["index"]:
    shutil.copytree(plan["index"], output)
print(plan["says"], file=sys.stderr)
time.sleep(plan["sleeps"])
sys.exit(plan["exit"])
"""


def sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


class Tool:
    """``change`` says what the program does; its hash stays the same."""

    def __init__(self, folder: Path) -> None:
        self.folder = folder
        folder.mkdir()
        self.path = folder / "peelf-index"
        self.path.write_text(_TOOL.format(python=sys.executable))
        self.path.chmod(0o755)
        self.sha256 = sha256(self.path.read_bytes())
        self.plan = {"version": {"schema_version": 3, "version": "1.0", "commit": "c1"}, "index": None, "says": "done", "sleeps": 0, "exit": 0}
        self.change()

    def change(self, **plan: object) -> None:
        self.plan.update(plan)
        (self.folder / "plan.json").write_text(json.dumps(self.plan))

    @property
    def asked(self) -> tuple[list[str], dict[str, str]] | None:
        path = self.folder / "asked.json"
        return tuple(json.loads(path.read_text())) if path.exists() else None


def small_index(folder: Path, binary: str, symbols: str, **manifest: object) -> Path:
    """An index of a binary with two functions, in which ``main`` calls ``run``."""
    folder.mkdir()
    export = Export(folder, inputs=[{"id": "image-1", "sha256": binary, "debug_sha256": symbols}], **manifest)
    export.db.execute("UPDATE image SET sha256=?", (binary,))
    export.function(0x1000, "main", 3)
    export.function(0x2000, "run", 9)
    export.call(0x1004, "main", 4, 0x2000)
    export.db.close()
    return export.folder


def _pdb(guid: bytes, sources: Sequence[str]) -> bytes:
    names = b"\0" + b"".join(source.encode() + b"\0" for source in sources)
    info = (struct.pack("<III", 20000404, 1, 1) + guid + struct.pack("<I", 8) + b"/names\0\0"
            + struct.pack("<IIII", 1, 1, 1, 1) + struct.pack("<III", 0, 0, 2) + bytes(4))
    return _msf([b"", info, struct.pack("<3I", 0xeffeeffe, 1, len(names)) + names + bytes(8)])


class Killed(BaseException):
    """The end of the worker's process."""


@dataclass
class Docker:
    """Stands for the Windows Docker host. Its containers run the real runner with ``tool``."""

    folder: Path
    tool: Tool
    commands: list[tuple[str, ...]] = field(default_factory=list)
    read: list[str] = field(default_factory=list)       # the binaries, in the order of their containers
    limits: list[int] = field(default_factory=list)     # the seconds that each container may take
    removed: list[str] = field(default_factory=list)    # the names of the containers
    there: set[str] = field(default_factory=set)        # those that weren't removed yet
    killed: bool = False                                # the worker ends without removing its container
    before: Callable[[str], None] = lambda _name: None  # called when the container of this binary starts
    image: str = IMAGE
    hangs: bool = False
    stuck: bool = False                                 # Docker can't remove a container

    @staticmethod
    def id_of(name: str) -> bytes:
        return sha256(name.encode()).encode()

    def replace(self, monkeypatch) -> None:
        docker = self

        class Client:
            def __init__(self, settings: LinkedBinarySettings, deadline: float) -> None:
                self.settings, self.deadline = settings, deadline

            def verify_daemon_and_image(self) -> str:
                return docker.image

            def checked(self, *words: str) -> bytes:
                docker.commands.append(words)
                if words[0] == "create":
                    docker.there.add(words[words.index("--name") + 1])
                    return docker.id_of(words[words.index("--name") + 1])
                return b"68719476736\n" if words[0] == "info" else b""

            def stream_out(self, _container: str, _guest: str, destination: Path, **_options: object) -> None:
                shutil.copytree(docker.folder / "guest/output", destination)

        def send(_client: Client, _container: str, inputs: Sequence[tuple[Path, str]]) -> None:
            for path, name in inputs:
                (docker.folder / "guest" / name).parent.mkdir(parents=True, exist_ok=True)
                shutil.copy(path, docker.folder / "guest" / name)

        def wait(_client: Client, _container: str, deadline: float, _progress: Path) -> int | None:
            docker.limits.append(round(deadline - time.monotonic()))
            guest = docker.folder / "guest"
            request = json.loads((guest / "linked/request.json").read_text())
            # The machine of the tests may have little space.
            (guest / "linked/request.json").write_text(json.dumps({**request, "disk_mb": 1}))
            docker.read.append(request["binary"])
            docker.before(request["binary"])
            if docker.hangs:
                return None
            made = docker.folder / f"index-{uuid.uuid4().hex}"
            docker.tool.change(index=str(small_index(made, request["binary_sha256"], request["symbols_sha256"])))
            (docker.folder / "guest-work").mkdir()
            return index_runner.run(guest, docker.folder / "guest-work")

        def remove(_client: Client, reference: str, track_key: str, *, finished: bool) -> None:
            if docker.killed:
                raise Killed
            for folder in ("guest", "guest-work"):
                shutil.rmtree(docker.folder / folder, ignore_errors=True)
            if docker.stuck:
                raise RuntimeError("the removal is unconfirmed")
            (name,) = {name for name in docker.there if reference.encode() in (name.encode(), docker.id_of(name))} or {reference}
            docker.there.discard(name)
            docker.removed.append(name)
            resources.container_stopped(track_key)

        monkeypatch.setattr(container, "_WindowsDockerClient", Client)
        monkeypatch.setattr(container, "TOOL", str(self.tool.path))
        monkeypatch.setattr(pack_runner, "_windows_memory", lambda **_: None)
        for name, function in (("_send", send), ("_wait", wait), ("_remove", remove), ("_logs", lambda *_: (b"out", b"err"))):
            monkeypatch.setattr(windows_runtime, name, function)


class Build:
    """A run with the receipt of a Windows build script, whose products are added one by one."""

    def __init__(self, folder: Path, monkeypatch, **settings: object) -> None:
        folder.mkdir(exist_ok=True)
        (folder / "docker").mkdir()
        self.docker = Docker(folder / "docker", Tool(folder / "tool"))
        self.docker.replace(monkeypatch)
        base = load_config(ROOT / "appsec-review.toml")
        mine = replace(base.jobs[JOB_ID], settings=MappingProxyType({
            **base.jobs[JOB_ID].settings, "enabled": True, "docker_context": "windows", "docker_network": "offline",
            "docker_image": "index-tool:1", "docker_image_id": IMAGE, "tool_sha256": self.docker.tool.sha256, **settings}))
        self.runner = JobRunner(replace(base, jobs=MappingProxyType({**base.jobs, JOB_ID: mine}), runtime=replace(
            base.runtime, runs_dir=folder / "runs", data_dir=folder / "data", metadata_dir=folder / "metadata")), oom_guard=False)
        self.run_id, self.root = self.runner.runs.create(datetime(2099, 1, 1, tzinfo=timezone.utc))
        self.products = self.root / "jobs/job_project_build/client/attempt_0001/out/probe_workspaces"
        self.products.mkdir(parents=True)
        self.receipt = {
            "build_unit_id": "client", "build_system": "windows_script", "terminal_status": "SUCCEEDED", "build_outcome": "built",
            "executor_identity": "appsec-review/windows-codeql-container-executor/1",
            "image": {"executor_kind": "windows-container", "image_id": IMAGE},
            "commands": [{"provenance": "operator-windows-build-script"}], "artifacts": [],
            "captured_codeql_database": {"id": "client-database", "language": "cpp", "source_prefix": r"C:\work\src"}}
        self.receipts = [self.receipt]

    def add(self, name: str, content: bytes, format_: str) -> None:
        path = self.products / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
        self.receipt["artifacts"].append({
            "path": path.relative_to(self.root).as_posix(), "workspace_path": name, "sha256": sha256(content),
            "size_bytes": len(content), "format": format_, "kind": "native-output"})

    def image(self, name: str, guid: bytes, *, pdb: str = "arena.pdb", more: int = 0) -> None:
        """``more``: bytes that make the file larger, and its content another one."""
        path = self.products / "image.tmp"
        write_pe(path, {"main": []}, guid=guid)
        content = path.read_bytes().replace(b"arena.pdb\0", pdb.encode().ljust(9, b"_") + b"\0")
        path.unlink()
        self.add(name, content + bytes(more), "pe")

    def symbols(self, name: str, guid: bytes, *sources: str) -> None:
        self.add(name, _pdb(guid, sources or (r"C:\work\src\game\main.cpp",)), "pdb")

    def linked(self, stem: str, guid: bytes, *sources: str, more: int = 0) -> None:
        self.image(f"{stem}.dll", guid, more=more)
        self.symbols(f"{stem}.pdb", guid, *sources)

    def go(self) -> dict:
        """The published summary."""
        self._inputs()
        self.outcome = self.runner.run(build_job(), run_id=self.run_id)
        return self._summary()

    def go_in_steps(self) -> dict:
        """Like Dagster: each step runs in a process of its own, and once more if that ends or raises."""
        self._inputs()
        job = build_job()
        claim = self.runner.begin_attempt(job, run_id=self.run_id)
        for unit in job.units:
            self.runner.execute_unit(job, claim, unit.unit_id, oom_guard=True)
        self.outcome = self.runner.finalize_attempt(job, claim)
        return self._summary()

    def _inputs(self) -> None:
        if not (self.root / "jobs/job_language_build").exists():
            output = completed(self.root, LANGUAGE_BUILD_RECEIPTS)
            (output / "accepted-language-builds.json").write_text(json.dumps({
                "schema": "appsec-review/language-build-handoff/2", "source_fingerprint": FINGERPRINT, "receipts": self.receipts}))

    def _summary(self) -> dict:
        return json.loads((self.output / "linked_binary_index_summary/linked-binaries.json").read_text())

    @property
    def output(self) -> Path:
        return self.root / "jobs" / JOB_ID / "default/current/out"

    def recordings(self) -> list[Path]:
        return sorted(self.output.glob("linked_binary_recordings/*"))

    def gaps(self) -> list[str]:
        return [str(gap) for gap in iter_instance_gaps(self.root / "jobs" / JOB_ID / "default/current")]
