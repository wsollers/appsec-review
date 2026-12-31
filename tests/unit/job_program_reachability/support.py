"""A run with finished C++ databases, and containers that run the real pack runner with a shell script as CodeQL."""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
import shutil
from types import MappingProxyType, SimpleNamespace
from typing import Any

import pytest

from appsec_review.codeql import windows_runtime
from appsec_review.codeql.runtime import CodeQLImage
from appsec_review.config import load_config
from appsec_review.config.declared_entry_points import parse_declared_entry_points
from appsec_review.jobs.artifacts import CODEQL_DATABASE, CODEQL_PLAN_AND_SUMMARY
from appsec_review.jobs.job_codeql_analysis import batch_export, job as codeql_job
from appsec_review.jobs.job_codeql_analysis.planning import SCOPE_SCHEMA
from appsec_review.jobs.job_program_reachability import build_job, container, job as module, pack_runner
from appsec_review.reachability.pack import PAGE, read_pack
from appsec_review.reachability.published import FOLDER as STORES, published_stores
from appsec_review.reachability.query import query
from appsec_review.runtime import JobRunner
from appsec_review.runtime.artifacts import INSTANCE_STATUS_SCHEMA, Artifact, iter_instance_gaps
from appsec_review.runtime.configuration import persist_configuration_revision
from tests.reachability.test_program_export import PLUGIN, SOURCE, Case, call, MAIN, PARSE, RUN

ROOT = Path(__file__).resolve().parents[3]
JOB, FINGERPRINT = module.JOB_ID, "f" * 64
SERVER, CLIENT = "a" * 64, "b" * 64
_WINDOWS = {"enabled": True, "docker_context": "windows-codeql", "docker_network": "offline",
            "docker_image": "codeql-windows:1", "docker_image_id": "sha256:" + "a" * 64}
_CODEQL = r"""#!/bin/sh
here=$(dirname "$0")
for argument in "$@"; do
  case "$argument" in
    --output=*) output=${argument#*=} ;;
    --result-set=*) set=${argument#*=} ;;
    --database=*) database=${argument#*=} ;;
  esac
  last=$argument
done
if [ "$1 $2" = "bqrs decode" ]; then exec cp "$here/results/$(cat "$last").$set.csv" "$output"; fi
name=$(basename "$last" .ql)
if [ -e "$here/grow-$name" ]; then head -c 3000000 /dev/zero > "$database/working-file"; exec sleep 5; fi
if [ -e "$here/fail-$name" ]; then echo "Error: the evaluator ran out of memory" >&2; yes "WARNING: old library" | head -n 30 >&2; exit 99; fi
echo "$name" > "$output"
"""


class Killed(Exception):
    pass


@dataclass
class Containers:
    """Stands for Docker. ``runs`` has the platform, the queries and the memory of each container."""

    folder: Path
    runs: list[tuple[str, list[str], int]] = field(default_factory=list)
    commands: list[tuple[str, ...]] = field(default_factory=list)
    host_memory_mb: int = 65_536
    # Total and free, as a Windows container sees them. Without it, almost everything is free.
    memory: Callable[[], tuple[int, int] | None] | None = None
    pages: list[tuple[int, int]] = field(default_factory=list)
    waits: list[int] = field(default_factory=list)      # how long each container may wait for memory
    kill: set[str] = field(default_factory=set)     # the container ends while it works on this query
    too_much: Callable[[str, int, int], bool] = lambda _name, _number, _count: False    # this part of the query needs too much

    def fail(self, *queries: str) -> None:
        for name in queries:
            (self.folder / f"fail-{name}").touch()

    def repair(self) -> None:
        self.kill.clear()
        for path in self.folder.glob("fail-*"):
            path.unlink()

    def queries(self) -> list[str]:
        return [name for _platform, names, _ram in self.runs for name in names]

    def start(self, platform: str, scratch: Path, database: Path) -> tuple[int, bytes]:
        request = json.loads((scratch / "export" / pack_runner.REQUEST_NAME).read_text())
        self.runs.append((platform, [query["name"] for query in request["queries"]], request["ram_mb"]))
        self.pages.append(tuple(request["page"]))
        self.waits.append(request["memory_wait_seconds"])
        number, count = request["page"]
        text = (scratch / "export/pack" / PAGE).read_text()
        assert f"part() {{ result = {number} }}" in text and f"parts() {{ result = {count} }}" in text
        assert (scratch / "export/_batch_export_runner.py").read_bytes() == Path(pack_runner.__file__).read_bytes()
        assert (scratch / "export/pack/qlpack.yml").is_file()
        assert (database / "codeql-database.yml").is_file()
        try:
            return pack_runner.run(scratch, database, scratch / "exports", seconds=60), b""
        except Killed:
            return 137, b"Killed"

    def docker(self, command: Any, _timeout: int) -> tuple[int, bytes, bytes, bool]:
        words = tuple(map(str, command))
        self.commands.append(words)
        if words[:3] == ("docker", "image", "inspect"):
            return 0, words[3].encode() + b"\n", b"", False
        if words[:3] == ("docker", "volume", "inspect"):
            return 0, b"2099-01-01T00:00:00Z\n", b"", False
        if words[:2] == ("docker", "run") and "export" in words:
            mounts = {match["dst"]: Path(match["src"]) for word in words
                      if (match := re.fullmatch(r"type=bind,src=(?P<src>[^,]+),dst=(?P<dst>[^,]+)(,readonly)?", word))}
            code, stderr = self.start("linux", mounts["/scratch"], mounts["/ro-database"])
            return code, b"", stderr, False
        return 0, b"", b"", False


def _windows_docker(containers: Containers) -> type:
    class Client:
        prefix = ("docker", "--context", "windows-codeql")

        def __init__(self, _settings: Any, deadline: float) -> None:
            self.deadline, self.guest = deadline, containers.folder / "guest"

        def verify_daemon_and_image(self) -> str:
            return str(_WINDOWS["docker_image_id"])

        def checked(self, *words: str) -> bytes:
            containers.commands.append(words)
            return str(containers.host_memory_mb * 2**20).encode() if words[0] == "info" else b"c" * 64

        def stream_out(self, _container: str, _guest: str, destination: Path, **_options: Any) -> None:
            shutil.copytree(self.guest / "exports", destination, dirs_exist_ok=True)
    return Client


def _on_windows(containers: Containers, monkeypatch: pytest.MonkeyPatch) -> None:
    def send(client: Any, _container: str, inputs: Any) -> None:
        shutil.rmtree(client.guest, ignore_errors=True)
        for source, name in inputs:
            shutil.copytree(source, client.guest / name, dirs_exist_ok=True)

    def wait(client: Any, *_args: Any) -> int:
        return containers.start("windows", client.guest, client.guest / "export/database")[0]

    def remove(client: Any, _container: str, track_key: str, **_options: Any) -> None:
        shutil.rmtree(client.guest)
        windows_runtime.resources.container_stopped(track_key)

    for user in (windows_runtime, container):
        monkeypatch.setattr(user, "_WindowsDockerClient", _windows_docker(containers))
    for name, replacement in (("_send", send), ("_wait", wait), ("_remove", remove), ("_logs", lambda *_: (b"", b""))):
        monkeypatch.setattr(windows_runtime, name, replacement)


def linux_image() -> CodeQLImage:
    digest = "sha256:" + "b" * 64
    return CodeQLImage("appsec-review/codeql-derived-image/3", "image", digest, digest, "codeql:test", digest, "codeql:test",
                       "1000:1000", "codeql", "runner", True, "image.json")


def results(folder: Path, change: Callable[[Path], object] = lambda _folder: None) -> None:
    """What the pack finds: ``main`` reads from the network and calls ``parse``; nothing calls ``plugin_init``."""
    case = Case(folder, calls__calls=[call(MAIN, PARSE)], inputs__inputs=[[MAIN, "network", "recv", "return", "src/main.cpp", 2]],
                shapes__shapes=[[key, 0, "false", ""] for key in (MAIN, RUN, PARSE, PLUGIN)])
    for query in read_pack(ROOT / module.PACK_FOLDER).queries:
        for name in query.result_sets:
            path = case.results / f"{query.name}.{name}.csv"
            if not path.exists():
                path.write_text("nothing\n")
    change(case.results)


def scope(name: str) -> dict[str, Any]:
    return {"schema": SCOPE_SCHEMA, "scope_id": name, "language": "cpp", "source_languages": ["C++"], "mode": "none",
            "root": ".", "files": [], "build_unit_id": None, "build_receipt_fingerprint": None,
            "environment_identity": "environment", "commands_permitted": False}


def completed(folder: Path, artifact: Artifact, instance: str = "default") -> Path:
    """The output folder of ``artifact`` in a run whose producer completed."""
    attempt = folder / "jobs" / artifact.job / instance / "attempt_0001"
    output = attempt / "out" / artifact.name
    output.mkdir(parents=True)
    (attempt / "status.json").write_text(json.dumps({"schema": INSTANCE_STATUS_SCHEMA, "terminal_status": "SUCCEEDED"}))
    (attempt.parent / "current").symlink_to("attempt_0001")
    return output


class Run:
    """``windows``: the settings of the Windows engine, or True for made-up ones. ``finished``: a real database, which the
    real containers read; ``source`` is its source. ``index``: ``job_linked_binary_index`` is on;
    None: the run's configuration doesn't name it."""

    def __init__(self, folder: Path, monkeypatch: pytest.MonkeyPatch, *, databases: dict[str, str] | None = None,
                 windows: bool | dict[str, Any] = False, finished: Path | None = None, source: dict[str, str] = SOURCE,
                 declared: str = "", metadata: Path | None = None, index: bool | None = False, **settings: Any) -> None:
        databases = {"server": SERVER} if databases is None else databases
        folder.mkdir(exist_ok=True)
        self.metadata = metadata or folder / "metadata"
        self.metadata.mkdir(exist_ok=True)
        base = load_config(ROOT / "appsec-review.toml")
        mine = base.jobs[JOB]
        document = json.loads(base.resolved_json)
        if windows:
            document["jobs"]["job_codeql_analysis"]["settings"]["windows_analysis"] = _WINDOWS if windows is True else windows
        document["jobs"][JOB]["settings"].update(settings)
        if index is None:
            del document["jobs"]["job_linked_binary_index"]
        else:
            document["jobs"]["job_linked_binary_index"]["settings"]["enabled"] = index
        document["runtime"]["metadata_dir"] = str(self.metadata)
        if declared:
            path, _, function = declared.partition(":")
            document["declared_entry_points"] = {"entries": [{"path": path, "function": function}]}
            mine = replace(mine, declared_entry_points=parse_declared_entry_points(document["declared_entry_points"]))
        resolved = json.dumps(document).encode()
        self.config = replace(
            base, resolved_json=resolved, resolved_sha256=hashlib.sha256(resolved).hexdigest(),
            jobs=MappingProxyType({**base.jobs, JOB: replace(mine, settings=MappingProxyType({
                **mine.settings, "free_disk_mb": 2, **settings}))}),
            runtime=replace(base.runtime, runs_dir=folder / "runs", data_dir=folder / "data", metadata_dir=self.metadata))
        self.runner = JobRunner(self.config, oom_guard=False)
        self.run_id, self.root = self.runner.runs.create(datetime(2099, 1, 1, tzinfo=timezone.utc))
        self.source = folder / "source"
        for path, text in source.items():
            (self.source / path).parent.mkdir(parents=True, exist_ok=True)
            (self.source / path).write_text(text)
        output = completed(self.root, CODEQL_PLAN_AND_SUMMARY)
        (output / "plan.json").write_text(json.dumps({
            "source_fingerprint": FINGERPRINT, "scopes": [scope(name) for name in databases]}))
        (output / "summary.json").write_text(json.dumps({"scopes": [
            {"scope_id": name, "language": "cpp", "database_identity": identity, "terminal_status": "SUCCEEDED"}
            for name, identity in databases.items()]}))
        self.databases = []
        for name in databases:
            database = completed(self.root, CODEQL_DATABASE, name) / "database"
            self.databases.append(database)
            if finished is not None:
                shutil.copytree(finished, database)
                continue
            (database / "db-cpp/default").mkdir(parents=True)
            (database / "codeql-database.yml").write_text("primaryLanguage: cpp\nsourceLocationPrefix: /workspace\n")
            (database / "db-cpp/default/calls.rel").write_bytes(b"R" * 64)
        monkeypatch.setattr(codeql_job, "_receipt_map", lambda _unit: {})
        monkeypatch.setattr(module, "load_target_catalog", lambda *_args, **_options: SimpleNamespace(
            files=[{"path": path} for path in source]))
        if finished is None:
            self._replace_containers(folder, monkeypatch, windows=bool(windows))

    def _replace_containers(self, folder: Path, monkeypatch: pytest.MonkeyPatch, *, windows: bool) -> None:
        tools = folder / "codeql"
        tools.mkdir()
        (tools / "codeql").write_text(_CODEQL)
        (tools / "codeql").chmod(0o755)
        results(tools)
        self.containers = Containers(tools)
        original = pack_runner.run_query

        def run_query(query: dict[str, Any], *args: Any, **options: Any) -> dict[str, Any]:
            if query["name"] in self.containers.kill:
                raise Killed
            if self.containers.too_much(query["name"], *args[0]["page"]):
                self.containers.fail(query["name"])
            try:
                return original(query, *args, **options)
            finally:
                if self.containers.too_much(query["name"], *args[0]["page"]):
                    (self.containers.folder / f"fail-{query['name']}").unlink()
        monkeypatch.setattr(pack_runner, "run_query", run_query)
        monkeypatch.setattr(pack_runner, "_POLL_SECONDS", 0.002)
        monkeypatch.setattr(pack_runner, "_MEMORY_SECONDS", 0.01)
        monkeypatch.setattr(pack_runner, "_windows_memory", lambda: (
            self.containers.memory or (lambda: (self.containers.host_memory_mb, self.containers.host_memory_mb - 1024)))())
        monkeypatch.setattr(batch_export, "CODEQL", str(tools / "codeql"))
        if windows:
            _on_windows(self.containers, monkeypatch)
        else:
            monkeypatch.setattr(codeql_job, "_default_container_runner", self.containers.docker)
            resolve = codeql_job._resolve_image
            monkeypatch.setattr(codeql_job, "_resolve_image", lambda *args, **options: (
                resolve(*args, **options) if options["windows"] else (linux_image(), b"", b"")))

    def go(self) -> dict[str, Any]:
        """The published summary."""
        self.outcome = self.runner.run(build_job(), run_id=self.run_id, target_root=self.source, source_fingerprint=FINGERPRINT)
        (path,) = (self.root / "jobs" / JOB / "default/current/out").rglob(module.SUMMARY_FILENAME)
        return json.loads(path.read_text())

    def restart_with(self, monkeypatch: pytest.MonkeyPatch, **settings: Any) -> None:
        """The next attempt is one of a restart that adopted these settings of the CodeQL job."""
        self.runner._bind_configuration(self.root)
        document = json.loads(self.config.resolved_json)
        document["jobs"]["job_codeql_analysis"]["settings"].update(settings)
        resolved = json.dumps(document).encode()
        changed = replace(self.config, resolved_json=resolved, resolved_sha256=hashlib.sha256(resolved).hexdigest())
        persist_configuration_revision(changed, self.root)
        self.runner = JobRunner(changed, oom_guard=False)
        if "windows_analysis" in settings:
            _on_windows(self.containers, monkeypatch)

    def answers(self, *places: str) -> dict[str, str]:
        """What the vetting of this run learns about each "file:line", from the stores that belong to the run."""
        output = self.root / "answers.jsonl"
        query(published_stores(self.root, self.metadata).paths, (
            {"item": place, "path": place.rpartition(":")[0], "line": int(place.rpartition(":")[2])} for place in places), output)
        return {row["item"]: row["result"] for row in map(json.loads, output.read_text().splitlines())}

    def gaps(self) -> list[str]:
        return [str(gap) for gap in iter_instance_gaps(self.root / "jobs" / JOB / "default" / "current")]

    def events(self, name: str) -> list[dict[str, Any]]:
        rows = [json.loads(line) for path in sorted(self.root.glob(f"jobs/{JOB}/**/events.jsonl"))
                for line in path.read_text().splitlines()]
        return [row for row in rows if row.get("event") == name]

    def store(self, identity: str = SERVER) -> Path:
        return self.metadata / STORES / identity


__all__ = ["CLIENT", "FINGERPRINT", "JOB", "MAIN", "PARSE", "PLUGIN", "ROOT", "SERVER", "Run", "module", "results"]