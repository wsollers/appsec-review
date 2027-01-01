"""scripts/run-upkeep.py against small throwaway runs and a local stand-in for GitHub."""
from __future__ import annotations

import base64
from collections.abc import Iterator
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import socket
import stat
import subprocess
import sys
import threading
import time
from types import ModuleType, SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit
import zipfile

import pytest

from appsec_review.storage.runs import RunStore

if os.name == "nt":
    pytest.skip("run-upkeep.py runs inside Linux (locks, links and /proc)", allow_module_level=True)

SCRIPT = Path(__file__).resolve().parents[1] / "scripts/run-upkeep.py"
OWNER = "william-sollers_xbox"
REPOSITORY = f"{OWNER}/appsec-review-run-data"
TOKEN = "token-of-the-archive-account"
REPORT = "jobs/job_final_report_publication/default"
FEED = "job_third_party_data_sync"
# The script looks at every process of the machine, so tests that run at the same time must not name the same folder.
FINISHED, LATER = f"finished-{os.getpid()}", f"later-{os.getpid()}"


def load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("run_upkeep_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


class FakeGitHub:
    """Releases, release files and repository files; downloads are redirected to a second server."""

    def __init__(self) -> None:
        self.owner, self.visibility = OWNER, "private"
        self.releases: list[dict[str, Any]] = []
        self.assets: dict[int, dict[str, Any]] = {}
        self.pages: dict[str, str] = {"README.md": "# Run data\n\nWritten by hand.\n"}
        self.uploads: list[str] = []
        self.storage_headers: list[dict[str, str]] = []
        self.serial = 0
        self.fail_upload = ""           # answers 502 for this file
        self.damage = ""                # stores this file once with one other byte
        self.cut_downloads = 0          # so many downloads end early
        self.public_after = 0           # the repository becomes public after so many uploads
        self.checked = False            # owner and visibility were asked for since the last write
        self.unchecked: list[str] = []  # writes without that question
        self.servers = [ThreadingHTTPServer(("127.0.0.1", 0), self.handler(part)) for part in ("api", "storage")]
        for server in self.servers:
            threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True).start()
        self.api, self.storage = (f"http://127.0.0.1:{server.server_port}" for server in self.servers)

    def close(self) -> None:
        for server in self.servers:
            server.shutdown()
            server.server_close()

    def handler(self, part: str) -> type[BaseHTTPRequestHandler]:
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *arguments: Any) -> None:
                pass

            def answer(self, code: int, value: Any = None, headers: dict[str, str] | None = None) -> None:
                body = value if isinstance(value, bytes) else json.dumps(value).encode()
                self.send_response(code)
                for name, text in {"Content-Length": str(len(body)), **(headers or {})}.items():
                    self.send_header(name, text)
                self.end_headers()
                self.wfile.write(body)

            def handle_any(self) -> None:
                content = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                {"api": fake.serve_api, "storage": fake.serve_storage}[part](self, urlsplit(self.path), content)

            do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any

        return Handler

    def next_id(self) -> int:
        self.serial += 1
        return self.serial

    def listed(self, release: int) -> list[dict[str, Any]]:
        return [{key: item[key] for key in ("id", "name", "size")} for item in self.assets.values()
                if item["release"] == release]

    def file(self, name: str) -> bytes:
        return next(item["content"] for item in self.assets.values() if item["name"] == name)

    def serve_api(self, request: Any, url: Any, content: bytes) -> None:
        if request.headers.get("Authorization") != f"Bearer {TOKEN}":
            return request.answer(401)
        method, path, query = request.command, url.path, parse_qs(url.query)
        first_page = query.get("page", ["1"]) == ["1"]
        if method in {"POST", "PUT", "PATCH"}:
            self.unchecked += [] if self.checked else [f"{method} {path}"]
            self.checked = False
        if match := re.fullmatch(r"/uploads/(\d+)", path):
            name = query["name"][0]
            if name == self.fail_upload:
                return request.answer(502)
            self.uploads.append(name)
            if len(self.uploads) == self.public_after:
                self.visibility = "public"
            if name == self.damage:
                self.damage = ""
                content = content[:-1] + bytes([content[-1] ^ 1])
            asset = {"id": self.next_id(), "name": name, "size": len(content), "release": int(match[1]), "content": content}
            self.assets[asset["id"]] = asset
            return request.answer(201, {key: asset[key] for key in ("id", "name", "size")})
        path = path.removeprefix(f"/repos/{REPOSITORY}")
        if path == "":
            self.checked = True
            return request.answer(200, {"owner": {"login": self.owner}, "full_name": f"{self.owner}/appsec-review-run-data",
                                        "private": self.visibility == "private", "visibility": self.visibility})
        if path == "/releases" and method == "GET":
            return request.answer(200, self.releases if first_page else [])
        if path == "/releases":
            release = {**json.loads(content), "id": self.next_id()}
            release["upload_url"] = f"{self.api}/uploads/{release['id']}{{?name,label}}"
            self.releases.append(release)
            return request.answer(201, release)
        if match := re.fullmatch(r"/releases/assets/(\d+)", path):
            if method == "DELETE":
                del self.assets[int(match[1])]
                return request.answer(204)
            return request.answer(302, headers={"Location": f"{self.storage}/{match[1]}"})
        if match := re.fullmatch(r"/releases/(\d+)/assets", path):
            return request.answer(200, self.listed(int(match[1])) if first_page else [])
        if match := re.fullmatch(r"/releases/(\d+)", path):
            release = next(item for item in self.releases if item["id"] == int(match[1]))
            if method == "DELETE":
                self.releases.remove(release)
                return request.answer(204)
            release.update(json.loads(content))
            return request.answer(200, release)
        name = path.removeprefix("/contents/")
        if method == "GET":
            if name not in self.pages:
                return request.answer(404)
            return request.answer(200, {"content": base64.encodebytes(self.pages[name].encode()).decode(), "sha": "s"})
        self.pages[name] = base64.b64decode(json.loads(content)["content"]).decode()
        return request.answer(200, {})

    def serve_storage(self, request: Any, url: Any, content: bytes) -> None:
        self.storage_headers.append(dict(request.headers))
        data = self.assets[int(url.path[1:])]["content"]
        if self.cut_downloads:
            self.cut_downloads -= 1
            data = data[: len(data) // 2]
        request.answer(200, data)


class World:
    """Throwaway checkouts, the script under test and the fake GitHub."""

    def __init__(self, root: Path, script: ModuleType, github: FakeGitHub) -> None:
        self.root, self.script, self.github = root, script, github
        self.projects = root / "projects"
        self.look_for_docker = script.docker_is_on

    def run(self, *arguments: str) -> int:
        work = ["--work-dir", str(self.root / "work")] if arguments[0] in {"archive", "restore"} else []
        return self.script.main([*arguments, *work, "--projects", str(self.projects), "--result", str(self.root / "result")])

    def result(self) -> dict[str, Any]:
        return json.loads((self.root / "result").read_text())


@pytest.fixture
def world(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[World]:
    script, github = load_script(), FakeGitHub()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("GH_TOKEN", TOKEN)
    monkeypatch.setattr(script, "API", github.api)
    monkeypatch.setattr(script, "RETRY_SECONDS", (0, 0))
    monkeypatch.setattr(script, "STATE", tmp_path / "state")
    monkeypatch.setattr(script, "CHUNK", 20_000)
    monkeypatch.setattr(script, "PART_BYTES", 200_000)
    # What else runs on the test machine must not decide the outcome.
    monkeypatch.setattr(script, "working_processes", lambda: [])
    here = World(tmp_path, script, github)
    monkeypatch.setattr(script, "docker_is_on", lambda: False)
    monkeypatch.setattr(script, "QUIET_MINUTES", 0, raising=False)
    for name in ("APPSEC_REVIEW_HOST_PINS", "APPSEC_REVIEW_EXCLUSIONS_FILE"):
        monkeypatch.delenv(name, raising=False)
    (tmp_path / "work").mkdir()
    (tmp_path / "state").mkdir()
    (tmp_path / "state/products").write_text("demo  # the only product that may leave this machine\n")
    (tmp_path / "state/reference-folders").touch()
    yield here
    github.close()


def event(name: str, status: str | None = None) -> str:
    details = {"completion_status": status} if status else {}
    return json.dumps({"event_type": name, "timestamp": "2026-01-02T03:04:05Z", "details": details}) + "\n"


def make_run(world: World, run_id: str = "2026-01-02-0001", *, report: str | None = "SUCCEEDED",
             events: str | None = None, checkout: str = "appsec-review", job: str = "job_project_build",
             graph: list[str] | None = None, target: str | None = "/targets/demo") -> Path:
    run = world.projects / checkout / "runs" / run_id

    def put(name: str, content: str | bytes) -> Path:
        path = run / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode() if isinstance(content, str) else content)
        os.utime(path, (1_700_000_000, 1_700_000_000))
        return path

    put("run.json", json.dumps({"target_root": target, "target_git_sha": "none", "created_at": "2026-01-02T01:00:00Z"}))
    put("data/logs/pipeline.jsonl", events if events is not None else
        event("RUN_STARTED") + event("RUN_COMPLETED", "COMPLETED_WITH_GAPS") + event("REPORT_WRITTEN"))
    put("data/telemetry/summary.json", json.dumps({"model_invocations": [
        {"served_model": "model-a", "input_tokens": 1000, "output_tokens": 20}]}))
    # Bigger than one zip and not compressible, so that it goes on in the next one.
    put("data/index/graph.db", b"".join(hashlib.sha512(f"{run_id}{n}".encode()).digest() for n in range(8000)))
    if graph:
        put("data/configuration/graphs/one.json", json.dumps({"jobs": {name: [] for name in graph}}))
    put(f"jobs/{job}/default/attempt_0001/status.json", '{"terminal_status": "SUCCEEDED"}')
    binary = put(f"jobs/{job}/default/attempt_0001/out/build/it's a program", b"\x7fELF" * 500)
    binary.chmod(0o555)
    binary.parent.chmod(0o555)
    (run / f"jobs/{job}/default/current").symlink_to("attempt_0001")
    if report:
        put(f"{REPORT}/attempt_0001/status.json", json.dumps({"terminal_status": report}))
        folder = f"{REPORT}/attempt_0001/out/final_report_publications"
        put(f"{folder}/final-report.json", json.dumps({
            "executive_posture": {"confirmed_by_severity": {"high": 1}, "ship_blocking_count": 1, "release_readiness": "HOLD"},
            "findings": [{"finding_package_id": "FP-1", "title": "Length | from the packet"}],
            "remediation_roadmap": [{"finding_package_id": "FP-1", "technical_severity": "HIGH"}],
            "limitations": [{"statement": "No fuzzing took place."}]}))
        put(f"{folder}/hunt-and-blind-vulns-tracker.json", json.dumps({"vulnerabilities": [
            {"finding_package_id": "FP-1", "affected_locations": ["net.cpp:12"], "summary": "Copies too much."}]}))
        (run / REPORT / "current").symlink_to("attempt_0001")
    return run


def tree(root: Path) -> dict[str, tuple[Any, ...]]:
    found: dict[str, tuple[Any, ...]] = {}
    for path in sorted(root.rglob("*")):
        info = path.lstat()
        if path.is_symlink():
            found[str(path.relative_to(root))] = ("link", os.readlink(path))
        elif path.is_dir():
            found[str(path.relative_to(root))] = ("dir", stat.S_IMODE(info.st_mode))
        else:
            found[str(path.relative_to(root))] = (hashlib.sha256(path.read_bytes()).hexdigest(),
                                                  stat.S_IMODE(info.st_mode), int(info.st_mtime))
    return found


def test_without_apply_it_lists_the_runs_and_changes_nothing(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    run = make_run(world)
    make_run(world, "2026-01-02-0002", events=event("RUN_COMPLETED", "CANCELED"))
    before = tree(world.projects)
    assert world.run("archive") == 0
    shown = capsys.readouterr().out
    assert re.search(rf"then deleted: 1 runs.*{run.name}.*Kept: 1 runs.*0002 .*not finished: ended as CANCELED", shown, re.S)
    assert tree(world.projects) == before and not world.github.releases
    assert sorted(path.name for path in world.script.STATE.iterdir()) == ["products", "reference-folders"]
    assert "WARNING" not in shown


def test_archive_deletes_after_comparison_and_restore_brings_everything_back(world: World) -> None:
    run = make_run(world)
    before = tree(run)
    assert world.run("archive", "--apply") == 0

    (release,) = world.github.releases
    assert release["tag_name"] == "demo-2026-01-02-0001" and release["draft"] is False
    names = {item["name"] for item in world.github.listed(release["id"])}
    assert {"run.zip", "data.index.zip", "data.index.part-2.zip", "data.index.part-3.zip", "jobs.job_project_build.zip",
            "SHA256SUMS.txt", "manifest.json"} <= names
    assert all(item["size"] < 200_000 for item in world.github.listed(release["id"]))
    assert not any("Authorization" in headers for headers in world.github.storage_headers)
    assert world.github.unchecked == []

    page = world.github.pages["runs/demo/2026-01-02-0001/README.md"]
    for text in ("| high | Length \\| from the packet | net.cpp:12 | Copies too much. | FP-1 |", "No fuzzing took place.",
                 "| model-a | 1 | 1,000 | 20 |", "releases/download/demo-2026-01-02-0001/data.index.part-2.zip"):
        assert text in page
    index = world.github.pages["README.md"]
    assert index.startswith("# Run data\n\nWritten by hand.\n")
    assert "| [2026-01-02-0001](runs/demo/2026-01-02-0001/README.md) | demo | 2026-01-02 | COMPLETED_WITH_GAPS | 0 | 1 |" in index

    left = set(tree(run))
    assert {"run.json", "ARCHIVED.json", "data/telemetry/summary.json", f"{REPORT}/current",
            f"{REPORT}/attempt_0001/out/final_report_publications/final-report.json",
            "jobs/job_project_build/default/attempt_0001/status.json"} <= left
    assert not any(name.startswith(("data/index", "data/logs", "jobs/job_project_build/default/attempt_0001/out"))
                   for name in left)
    assert world.result()["compaction_due"] and list((world.root / "work").iterdir()) == []
    with pytest.raises(FileNotFoundError, match="was archived .* restore it first"):
        RunStore(run.parent).resolve(run.name)

    assert world.run("restore", run.name) == 0
    assert (run / "KEEP").read_text().startswith("Restored from the archive")
    (run / "KEEP").unlink()
    assert tree(run) == before
    assert RunStore(run.parent).resolve(run.name) == run.resolve()

    # Archiving the unchanged run again needs no second upload.
    uploads = len(world.github.uploads)
    assert world.run("archive", "--apply") == 0
    assert len(world.github.uploads) == uploads and len(world.github.releases) == 1
    assert not (run / "data/index").exists()


@pytest.mark.skipif(shutil.which("unzip") is None, reason="the commands on the page need unzip")
def test_the_restore_commands_on_the_page_work_without_the_project(world: World, tmp_path: Path) -> None:
    run = make_run(world)
    before = tree(run)
    assert world.run("archive", "--apply") == 0
    page = world.github.pages["runs/demo/2026-01-02-0001/README.md"]
    commands = page.split("By hand:")[1].split("```bash\n")[1].split("```")[0]
    zips = tmp_path / "downloads"
    zips.mkdir()
    for item in world.github.assets.values():
        (zips / item["name"]).write_bytes(item["content"])
    (tmp_path / "bin").mkdir()
    fake_gh = tmp_path / "bin/gh"
    fake_gh.write_text(f'#!/bin/bash\ncp -r "{zips}" "${{@: -1}}"\n')
    fake_gh.chmod(0o755)
    (tmp_path / "elsewhere").mkdir()
    done = subprocess.run(["bash", "-e", "-c", commands], cwd=tmp_path / "elsewhere", text=True, capture_output=True,
                          env={**os.environ, "PATH": f"{tmp_path}/bin:{os.environ['PATH']}"}, check=False)
    assert done.returncode == 0, done.stdout + done.stderr
    restored = tree(tmp_path / "elsewhere" / run.name)
    assert {name: value[0] for name, value in restored.items()} == {name: value[0] for name, value in before.items()}


@pytest.mark.parametrize("case", ["hold", "in-use", "public", "other-owner", "other-repository"])
def test_a_refusal_says_why_and_leaves_everything(world: World, case: str, monkeypatch: pytest.MonkeyPatch,
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    before = tree(make_run(world))
    arguments: list[str] = []
    if case == "hold":
        (world.script.STATE / "holds").mkdir(parents=True)
        (world.script.STATE / "holds/william").write_text("measuring until noon\n")
    elif case == "in-use":
        monkeypatch.setattr(world.script, "working_processes", lambda: ["process 7: pytest"])
    elif case == "public":
        world.github.visibility = "public"
    elif case == "other-owner":
        world.github.owner = "wsollers"
    else:
        arguments = ["--repository", "wsollers/appsec-review"]
    assert world.run("archive", "--apply", *arguments) == 3
    assert {"hold": "hold by william: measuring until noon", "in-use": "process 7: pytest",
            "other-repository": "may only go to william-sollers_xbox"}.get(
                case, "must be a private repository of william-sollers_xbox") in capsys.readouterr().err
    assert tree(world.projects / "appsec-review/runs/2026-01-02-0001") == before
    assert not world.github.releases and not world.github.uploads


def test_a_repository_that_becomes_public_gets_no_further_file(world: World) -> None:
    before = tree(run := make_run(world))
    world.github.public_after = 2
    assert world.run("archive", "--apply") == 3
    assert len(world.github.uploads) == 2 and tree(run) == before


@pytest.mark.parametrize("name", ["jobs.job_final_report_publication.zip", "SHA256SUMS.txt"])
def test_a_damaged_copy_keeps_the_original_and_a_broken_download_is_repeated(world: World, name: str) -> None:
    damaged, good = make_run(world), make_run(world, "2026-01-02-0002", report=None, job=FEED)
    before = tree(damaged)
    world.github.damage, world.github.cut_downloads = name, 1
    assert world.run("archive", "--apply") == 1
    assert tree(damaged) == before
    (failure,) = world.result()["failed"]
    assert "0001" in failure["run"] and "the downloaded file differs" in failure["error"]
    assert world.github.unchecked == []
    # The failure of one run does not hold up the next.
    assert [item["run"] for item in world.result()["archived"]] == ["appsec-review/2026-01-02-0002"]
    assert not (good / "data/index").exists()


def test_an_interrupted_upload_goes_on_where_it_stopped(world: World) -> None:
    before = tree(run := make_run(world))
    world.github.fail_upload = "jobs.job_project_build.zip"
    assert world.run("archive", "--apply") == 1
    assert tree(run) == before and world.github.releases[0]["draft"]
    done = list(world.github.uploads)
    world.github.fail_upload = ""
    assert world.run("archive", "--apply") == 0
    assert "data.index.zip" in done and not set(done) & set(world.github.uploads[len(done):])
    assert len(world.github.releases) == 1 and world.github.releases[0]["draft"] is False
    assert world.run("restore", run.name, "--into", str(world.root / "copy")) == 0
    assert tree(world.root / "copy") == before


@pytest.mark.parametrize("meanwhile", ["change", "hold", "keep", "settings", "restart"])
def test_what_happens_during_the_upload_still_prevents_the_deletion(world: World, monkeypatch: pytest.MonkeyPatch,
                                                                    meanwhile: str) -> None:
    run = make_run(world)
    store = world.script.store
    late, text = {
        "change": (run / "data/index/late", "written meanwhile"),
        "hold": (world.script.STATE / "holds/william", "measuring"),
        "keep": (run / "KEEP", "comparison run"),
        "settings": (world.projects / "appsec-review/profiles/trial.toml", f'predecessor_databases = ["runs/{run.name}/x"]'),
        "restart": (run / "data/logs/pipeline.jsonl", event("RUN_COMPLETED", "SUCCEEDED") + event("RUN_STARTED")),
    }[meanwhile]

    def store_and_change(*arguments: Any) -> dict[str, Any]:
        note = store(*arguments)
        late.parent.mkdir(exist_ok=True)
        late.write_text(text)
        return note

    monkeypatch.setattr(world.script, "store", store_and_change)
    assert world.run("archive", "--apply") == {"change": 1, "hold": 3}.get(meanwhile, 0)
    failed = world.result()["failed"]
    assert ("changed after it was archived" in failed[0]["error"]) if meanwhile == "change" else not failed
    assert (run / "data/index/graph.db").is_file() and not (run / "ARCHIVED.json").exists()


def test_a_run_marked_during_the_pass_is_not_even_uploaded(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    first, second = make_run(world), make_run(world, "2026-01-02-0002")
    store = world.script.store

    def store_and_mark(*arguments: Any) -> dict[str, Any]:
        (second / "KEEP").write_text("comparison run")
        return store(*arguments)

    monkeypatch.setattr(world.script, "store", store_and_mark)
    assert world.run("archive", "--apply") == 0
    assert [item["run"] for item in world.result()["archived"]] == [f"appsec-review/{first.name}"]
    assert len(world.github.releases) == 1 and (second / "data/index/graph.db").is_file()


def test_a_run_is_deleted_only_after_the_quiet_time(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    before = tree(run := make_run(world))
    store = world.script.store
    looks: list[int] = []

    def store_and_count(*arguments: Any) -> dict[str, Any]:
        note = store(*arguments)
        looks.append(0)
        return note

    def working_processes() -> list[str]:
        if looks:
            looks.append(len(looks))
        return ["process 7: less report.md"] if len(looks) == 3 else []

    monkeypatch.setattr(world.script, "store", store_and_count)
    monkeypatch.setattr(world.script, "working_processes", working_processes)
    monkeypatch.setattr(world.script, "IDLE_CHECK_SECONDS", 0.01)
    # Nothing runs right after the upload, but somebody comes back within the quiet time.
    assert world.run("archive", "--apply", "--quiet-minutes", "15") == 3
    assert looks == [0, 1, 2] and tree(run) == before
    uploads = len(world.github.uploads)
    assert world.run("archive", "--apply", "--quiet-minutes", "0.001") == 0
    assert world.github.uploads[uploads:] == ["SHA256SUMS.txt", "manifest.json"] and not (run / "data/index").exists()


def test_a_damaged_archive_is_not_restored(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    run = make_run(world)
    assert world.run("archive", "--apply") == 0
    left = tree(run)
    item = next(item for item in world.github.assets.values() if item["name"] == "data.index.part-2.zip")
    item["content"] = item["content"][:-1] + b"?"
    assert world.run("restore", run.name) == 1
    assert "data.index.part-2.zip" in capsys.readouterr().err
    assert "KEEP" not in tree(run) and tree(run)["ARCHIVED.json"] == left["ARCHIVED.json"]


def cut_off(world: World, monkeypatch: pytest.MonkeyPatch) -> Path:
    """An archived run whose deletion ended early."""
    run = make_run(world)
    delete = world.script.delete_original

    def interrupted(path: Path, *rest: Any) -> Any:
        (path / "data/index/graph.db").unlink()
        raise OSError("power cut")

    monkeypatch.setattr(world.script, "delete_original", interrupted)
    assert world.run("archive", "--apply") == 1
    monkeypatch.setattr(world.script, "delete_original", delete)
    return run


def test_an_interrupted_deletion_is_finished_by_the_next_pass(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    run = cut_off(world, monkeypatch)
    uploads = len(world.github.uploads)
    assert world.run("archive", "--apply") == 0
    assert len(world.github.uploads) == uploads
    note = json.loads((run / "ARCHIVED.json").read_text())
    assert note["complete"] is True and note["not_archived"] == []
    assert not (run / "jobs/job_project_build/default/attempt_0001/out").exists()


def test_keep_also_stops_a_deletion_that_was_interrupted(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    run = cut_off(world, monkeypatch)
    (run / "KEEP").write_text("still reading it")
    before = tree(run)
    assert world.run("archive", "--apply") == 0
    assert tree(run) == before
    (choice,) = world.script.choose(world.projects, [])[1]
    assert choice.note == "KEEP: still reading it; archived, but its deletion was interrupted"


def test_a_resumed_deletion_keeps_what_the_archive_does_not_have(world: World, monkeypatch: pytest.MonkeyPatch,
                                                                 capsys: pytest.CaptureFixture[str]) -> None:
    run = cut_off(world, monkeypatch)
    out = run / "jobs/job_project_build/default/attempt_0001/out"
    changed = out / "build/it's a program"
    changed.chmod(0o755)
    changed.write_bytes(b"built again")
    (run / "data/index/notes.md").write_text("written after the interruption")
    (run / "data/index/latest").symlink_to("notes.md")
    others = ["data/index/latest", "data/index/notes.md", str(changed.relative_to(run))]
    assert world.run("archive", "--apply") == 0
    assert changed.read_bytes() == b"built again" and (run / "data/index/latest").read_text().startswith("written after")
    assert not (run / "data/logs").exists()
    assert json.loads((run / "ARCHIVED.json").read_text())["not_archived"] == others
    shown = capsys.readouterr().out
    assert all(f"    {name}\n" in shown for name in others)


def test_a_resumed_deletion_stops_when_the_archive_is_gone(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    run = cut_off(world, monkeypatch)
    before = tree(run)
    lost = next(key for key, item in world.github.assets.items() if item["name"] == "data.index.part-2.zip")
    del world.github.assets[lost]
    assert world.run("archive", "--apply") == 1
    assert "nothing more was deleted" in world.result()["failed"][0]["error"] and tree(run) == before


@pytest.mark.parametrize("secret", ["ghp_" + "a1B2" * 9, "a-long-database-password"])
def test_a_run_with_a_secret_is_kept_and_its_upload_removed(world: World, secret: str) -> None:
    environment = world.projects / "appsec-review/deploy/dagster/.env"
    environment.parent.mkdir(parents=True)
    environment.write_text("DAGSTER_PG_PASSWORD='a-long-database-password'\nAPPSEC_KEY_FILE=/home/somebody/key.pem\n")
    run = make_run(world)
    # Across the border of two chunks, where a simple search would miss it.
    (run / "data/zz.log").write_text("x" * (world.script.CHUNK - 10) + secret + " /home/somebody/key.pem\n")
    assert world.run("archive", "--apply") == 1
    assert not world.github.releases and "runs/demo/2026-01-02-0001/README.md" not in world.github.pages
    note = (run / "KEEP").read_text()
    assert "data/zz.log contains" in note and secret not in note and (run / "data/index/graph.db").is_file()


def test_only_finished_runs_nobody_needs_are_chosen(world: World) -> None:
    done = event("RUN_COMPLETED", "SUCCEEDED")
    make_run(world, "2026-01-02-0001")
    make_run(world, "2026-01-02-0002", events=done + event("RUN_STARTED") + "x" * 50_000 + "\n")
    make_run(world, "2026-01-02-0003", report="FAILED", events=done)
    make_run(world, "2026-01-02-0004")
    (world.projects / "appsec-review/runs/2026-01-02-0004/KEEP").write_text("comparison run\n")
    make_run(world, "2026-01-02-0005")
    make_run(world, "2026-01-02-0006", events=event("RUN_COMPLETED", "FAILURE"), checkout="appsec-review-other")
    settings = world.projects / "appsec-review-other/profiles/trial.toml"
    settings.parent.mkdir()
    settings.write_text('predecessor_databases = ["runs/2026-01-02-0005/data/x.sqlite"]\n')
    (world.projects / "appsec-review/runs/metadata/2026-01-02-0009").mkdir(parents=True)
    (world.projects / "appsec-review-link").symlink_to(world.projects / "appsec-review")

    todo, kept = world.script.choose(world.projects, [])
    assert [item.run.run_id for item in todo] == ["2026-01-02-0001"]
    assert {item.run.run_id[-1]: item.note for item in kept} == {
        "2": "not finished", "3": "not finished: no published final report (FAILED)", "4": "KEEP: comparison run",
        "5": f"{settings} names it in predecessor_databases", "6": "not finished: ended as FAILURE"}
    named, _ = world.script.choose(world.projects, ["appsec-review-other/2026-01-02-0006", "2026-01-02-0004"])
    assert [item.run.run_id[-1] for item in named] == ["1", "6"]        # KEEP wins over --also


def test_only_allowed_products_leave_this_machine(world: World, capsys: pytest.CaptureFixture[str]) -> None:
    make_run(world, "2026-01-02-0001")
    make_run(world, "product-a/2026-01-02-0002")
    make_run(world, "2026-01-02-0003", target="/targets/product-b")
    make_run(world, "2026-01-02-0004", target=None)
    before = tree(world.projects)
    products = world.script.STATE / "products"
    products.unlink()
    named = ["--also", "appsec-review/product-a/2026-01-02-0002", "--also", "2026-01-02-0003"]
    assert world.run("archive", "--apply", *named) == 0
    assert tree(world.projects) == before and not world.github.releases
    shown = capsys.readouterr().out
    assert f"product-a/2026-01-02-0002 stays: not allowed to be uploaded: product-a, demo is not listed in {products}" in shown

    products.write_text("demo\nproduct-b\n")
    todo, kept = world.script.choose(world.projects, [])
    assert [item.run.run_id[-1] for item in todo] == ["1", "3"]
    assert {item.run.run_id[-1]: item.note for item in kept} == {
        "2": f"not allowed to be uploaded: product-a is not listed in {products}",
        "4": "it does not record what it reviewed, so it can't be uploaded"}


@pytest.mark.parametrize("place", ["configuration", "revision", "path", "link", "name"])
def test_a_run_that_something_here_still_refers_to_stays(world: World, place: str) -> None:
    needed = make_run(world, "2026-01-02-0001")
    stopped = make_run(world, "2026-01-02-0002", events=event("RUN_COMPLETED", "CANCELED"), checkout="appsec-review-other")
    trial = world.root / "keep/trial"
    trial.mkdir(parents=True)
    (world.script.STATE / "reference-folders").write_text(f"# used by hand\n{world.root}/keep\n")
    (trial / "log.txt").write_text("x" * (world.script.CHUNK - 5) + "nothing about a run")
    reason = {"configuration": "the configuration of appsec-review-other/2026-01-02-0002 names it",
              "revision": "the configuration of appsec-review-other/2026-01-02-0002 names it",
              "path": f"{trial}/plan.txt refers to it", "link": f"{trial}/input refers to it",
              "name": f"{trial}/from-2026-01-02-0001 refers to it"}[place]
    if place in {"configuration", "revision"}:
        file = stopped / "data/configuration" / {"configuration": "appsec-review.toml", "revision": "revisions/2/x.json"}[place]
        file.parent.mkdir(parents=True)
        file.write_text(f'predecessor_databases = ["runs/{needed.name}/data/x.sqlite"]\n')
    elif place == "path":
        # Across the border of two chunks, where a simple search would miss it.
        (trial / "plan.txt").write_text("x" * (world.script.CHUNK - len(str(needed)) + 5) + str(needed))
    elif place == "link":
        (trial / "input").symlink_to(needed / "data/index")
    else:
        (trial / f"from-{needed.name}").mkdir()
    todo, kept = world.script.choose(world.projects, [])
    assert not todo and {item.run.path: item.note for item in kept}[needed] == reason


@pytest.mark.parametrize(("place", "own", "used", "stays"), [
    ("tests/test_a.py", 'RUN = "{id}"', 'RUN = "{id}"', False),
    ("src/appsec_review/cli.py", "for example {id}", "for example {id}", False),
    ("docs/a.md", "a run\n    \"{id}\"", "a run\n    \"{id}\"", False),
    # The same file, but the ID was added or the line changed for a trial.
    ("tests/test_a.py", "", 'RUN = "{id}"', True),
    ("tests/test_a.py", 'RUN = "{id}"', 'RUN = "{id}"  # read by the trial', True),
    # Places of a run, whether this repository has the line too or not.
    ("tests/test_a.py", 'ROOT / "runs" / "{id}"', 'ROOT / "runs" / "{id}"', True),
    ("tests/test_a.py", 'ROOT.joinpath(\n    "runs",\n\n    "{id}")', 'ROOT.joinpath(\n    "runs",\n\n    "{id}")', True),
    ("docs/a.md", "less runs/{id}/run.json", "less runs/{id}/run.json", True),
    ("docs/a.md", "F:\\x\\runs\\{id}", "F:\\x\\runs\\{id}", True),
    ("docs/a.md", "${{RUNS}}/{id}", "${{RUNS}}/{id}", True),
    ("docs/a.md", "{path}/run.json", "{path}/run.json", True),
    # Not a file this repository has, or none that only explains something.
    ("tests/test_trial.py", None, 'RUN = "{id}"', True),
    ("scripts/a.py", 'RUN = "{id}"', 'RUN = "{id}"', True),
    ("docs/a.toml", 'run = "{id}"', 'run = "{id}"', True),
    ("notes.txt", None, "input: {id}", True),
], ids=["test", "source", "own-line", "added", "changed-line", "parts", "own-line-part", "relative", "windows", "variable",
        "absolute", "new-file", "script", "settings", "notes"])
def test_examples_in_a_copy_of_the_sources_hold_no_run(world: World, monkeypatch: pytest.MonkeyPatch, place: str,
                                                       own: str | None, used: str, stays: bool) -> None:
    run = make_run(world)
    checkout, copy = world.root / "own", world.root / "keep/trial/code"
    monkeypatch.setattr(world.script, "OWN_CHECKOUT", checkout)
    (copy / "src/appsec_review").mkdir(parents=True)
    for top, text in ((checkout, own), (copy, used)):
        if text is not None:
            (top / place).parent.mkdir(parents=True, exist_ok=True)
            (top / place).write_text(text.format(id=run.name, path=run) + "\n")
    (world.script.STATE / "reference-folders").write_text(f"{world.root}/keep\n")
    todo, kept = world.script.choose(world.projects, [])
    assert [item.note for item in kept] == ([f"{copy / place} refers to it"] if stays else [])
    assert bool(todo) is not stays


def test_nothing_is_deleted_before_the_folders_that_use_runs_are_listed(world: World,
                                                                        capsys: pytest.CaptureFixture[str]) -> None:
    make_run(world)
    before = tree(world.projects)
    folders = world.script.STATE / "reference-folders"
    folders.unlink()
    explained = f"{folders} does not exist. It lists the folders outside the appsec-review checkouts whose files use runs"
    assert world.run("archive") == 0
    warning, first, *_ = capsys.readouterr().out.splitlines()
    assert warning.startswith("WARNING: ") and explained in warning and first.startswith("Would be archived")
    assert world.run("archive", "--apply") == 3
    assert f"refused: {explained}" in capsys.readouterr().err
    assert tree(world.projects) == before and not world.github.releases

    folders.touch()
    upload = world.script.own_secrets

    def removed_meanwhile(*arguments: Any) -> Any:
        folders.unlink(missing_ok=True)
        return upload(*arguments)

    world.script.own_secrets = removed_meanwhile
    assert world.run("archive", "--apply") == 3
    assert explained in capsys.readouterr().err and tree(world.projects) == before


@pytest.mark.parametrize("case", ["missing", "closed", "linked-runs"])
def test_what_cannot_be_searched_stops_the_pass(world: World, case: str, capsys: pytest.CaptureFixture[str]) -> None:
    make_run(world)
    keep = world.root / "keep"
    if case == "closed" and os.getuid() == 0:
        pytest.skip("root can read every folder")
    if case == "linked-runs":
        (world.root / "runs-elsewhere").mkdir()
        (world.projects / "appsec-review-other").mkdir()
        (world.projects / "appsec-review-other/runs").symlink_to(world.root / "runs-elsewhere")
    else:
        (world.script.STATE / "reference-folders").write_text(f"{keep}\n")
    if case == "closed":
        (keep / "trial").mkdir(parents=True)
        (keep / "trial").chmod(0)
    before = tree(world.projects)
    try:
        assert world.run("archive", "--apply") == 1
    finally:
        if case == "closed":
            (keep / "trial").chmod(0o755)
    assert {"missing": f"lists {keep}, which is no folder", "closed": f"{keep}/trial can't be read",
            "linked-runs": "is a link; its runs can't be checked"}[case] in capsys.readouterr().err
    assert tree(world.projects) == before and not world.github.releases


def test_the_run_that_is_about_to_be_restarted_stays(world: World) -> None:
    restarted, other = make_run(world), make_run(world, "2026-01-02-0002")
    before = tree(restarted)
    assert world.run("archive", "--apply", "--except", restarted.name) == 0
    assert tree(restarted) == before and not (other / "data/index").exists()
    (choice,) = world.script.choose(world.projects, [], [restarted.name])[1]
    assert choice.note == "it is about to be restarted"


@pytest.mark.parametrize("option", ["--except", "--also"])
def test_a_mistyped_run_does_not_go_unnoticed(world: World, option: str, capsys: pytest.CaptureFixture[str]) -> None:
    make_run(world)
    make_run(world, checkout="appsec-review-other")
    before = tree(world.projects)
    for name, found in {"2026-01-02-0010": "none", "2026-01-02-0001": "appsec-review-other/2026-01-02-0001"}.items():
        assert world.run("archive", "--apply", option, name) == 1
        assert re.search(rf"{option} {name} must name exactly one run; found: .*{found}", capsys.readouterr().err)
    assert tree(world.projects) == before and not world.github.releases


@pytest.mark.parametrize("listed", ["both", "none", "no-file"])
def test_with_only_nothing_else_goes(world: World, leftover: Path, listed: str, capsys: pytest.CaptureFixture[str]) -> None:
    """What was approved by name goes if it still may; what became ready since then stays."""
    run, later, needed = (make_run(world, f"2026-01-02-000{number}") for number in (1, 2, 3))
    (needed / "KEEP").write_text("a trial reads it")
    folder = leftover.with_name(LATER)
    shutil.copytree(leftover, folder, symlinks=True)
    for name in ("test_a_case", "graphs"):
        (folder / f"{name}current").unlink()
        (folder / f"{name}current").symlink_to(folder / f"{name}0")
    approved = world.root / "approved"
    before = tree(world.projects)
    if listed != "no-file":
        approved.write_text("# approved on Monday\n" + "".join(f"{name}  # yes\n" for name in (
            f"appsec-review/{run.name}", f"appsec-review/{needed.name}", "appsec-review/2025-12-31-0001", leftover)
            if listed == "both"))
    options = ("--only", str(approved))
    if listed == "no-file":
        assert world.run("archive", *options, "--apply") == world.run("tests", *options, "--apply") == 1
        assert tree(world.projects) == before and str(approved) in capsys.readouterr().err
        return

    assert world.run("archive", *options) == world.run("tests", *options) == 0
    assert tree(world.projects) == before
    shown = capsys.readouterr().out
    assert re.search(rf"{later.name} .*it could go, but the file of --only", shown)
    assert re.search(rf"/{LATER} .*it could go, but the file of --only", shown)

    assert world.run("archive", *options, "--apply") == 0
    archived = [item["run"] for item in world.result()["archived"]]
    assert world.run("tests", *options, "--apply") == 0
    deleted = [item["folder"] for item in world.result()["test_folders"]]
    assert (archived, deleted) == (([f"appsec-review/{run.name}"], [str(leftover)]) if listed == "both" else ([], []))
    gone = (str(run.relative_to(world.projects)), str(leftover.relative_to(world.projects))) if listed == "both" else ()
    after = tree(world.projects)
    assert {name: value for name, value in after.items() if not name.startswith(gone)} == {
        name: value for name, value in before.items() if not name.startswith(gone)}
    shown = capsys.readouterr().out
    assert (f"{needed.name} stays: KEEP: a trial reads it" in shown) == (listed == "both")
    assert ("there is nothing to delete: appsec-review/2025-12-31-0001" in shown) == (listed == "both")


def test_a_partial_run_is_archived_only_when_it_is_named(world: World) -> None:
    make_run(world, "2026-01-02-0001", report=None, job=FEED, graph=[FEED])
    make_run(world, "2026-01-02-0002", report=None, job=FEED, graph=[FEED, "job_project_build"])
    make_run(world, "2026-01-02-0003", report=None, graph=[FEED])
    make_run(world, "2026-01-02-0004", report=None)
    unreadable = make_run(world, "2026-01-02-0005", report=None, job=FEED, graph=[FEED])
    (unreadable / "data/configuration/graphs/two.json").write_text("{")

    todo, kept = world.script.choose(world.projects, [])
    assert [item.run.run_id[-1] for item in todo] == ["1"]
    assert {item.run.run_id[-1]: item.note for item in kept} == dict.fromkeys("2345", "partial run without a final report")
    named, _ = world.script.choose(world.projects, ["2026-01-02-0002"])
    assert [(item.run.run_id[-1], item.review) for item in named] == [("1", False), ("2", True)]


def fake_process(proc: Path, number: int, arguments: list[str], comm: str, group: str = "0::/user.slice",
                 state: str = "S") -> Path:
    folder = proc / str(number)
    folder.mkdir(parents=True)
    # The session of this test, as for a program that somebody left running in the background.
    (folder / "stat").write_text(f"{number} ({comm}) {state} 1 {number} {os.getsid(0)} 0\n")
    (folder / "comm").write_text(comm + "\n")
    (folder / "cgroup").write_text(f"{group}\n")
    (folder / "cmdline").write_bytes(b"".join(item.encode() + b"\0" for item in arguments))
    return folder


def test_only_waiting_programs_count_as_idle(tmp_path: Path) -> None:
    proc = tmp_path / "proc"
    fake_process(proc, 1, ["/lib/systemd/systemd"], "systemd", "0::/init.scope")
    fake_process(proc, 11, ["sshd: user@notty"], "sshd")
    fake_process(proc, 12, ["-bash"], "bash")
    fake_process(proc, 13, ["sleep", "infinity"], "sleep")
    fake_process(proc, 14, ["bash", "-c", "make | tee log"], "bash")
    fake_process(proc, 15, ["python3", "-m", "pytest", "tests/a.py"], "python3")
    fake_process(proc, 16, ["postgres"], "postgres", "0::/system.slice/docker-" + "a" * 64 + ".scope")
    fake_process(proc, 17, ["/x/copilot", "--server"], "MainThread")
    fake_process(proc, 18, [], "python3", state="Z")
    fake_process(proc, 19, ["nohup-trial"], "nohup-trial")
    (fake_process(proc, 20, ["make"], "make") / "cmdline").unlink()
    (proc / "20/cmdline").mkdir()
    (fake_process(proc, 21, ["make"], "make") / "stat").unlink()
    found = load_script().working_processes(proc)
    # 20 can't be read, 21 ended while it was looked at.
    assert [line.split(":")[0] for line in found] == ["process 14", "process 15", "process 19", "process 20 can't be checked"]


@pytest.mark.parametrize(("arguments", "group", "works"), [
    (["fstrim", "-av"], "0::/", True), (["/init"], "0::/", False), (["plan9", "--control-socket"], "0::/", False),
    (["/usr/sbin/cron"], "0::/system.slice/cron.service", False), ([], "0::/", False)])
def test_what_root_does_counts_unless_the_system_itself_does_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                                arguments: list[str], group: str, works: bool) -> None:
    proc = tmp_path / "proc"
    fake_process(proc, 1, ["/lib/systemd/systemd"], "systemd", "0::/init.scope")
    folder = fake_process(proc, 11, arguments, "x", group)
    look = Path.stat

    def owned_by_root(path: Path, **options: Any) -> Any:
        info = look(path, **options)
        return os.stat_result([0 if index == 4 else value for index, value in enumerate(info[:10])]) if path == folder else info

    monkeypatch.setattr(Path, "stat", owned_by_root)
    assert bool(load_script().working_processes(proc)) is works


def test_hidden_processes_count_as_in_use(tmp_path: Path) -> None:
    (tmp_path / "proc").mkdir()
    assert load_script().working_processes(tmp_path / "proc") == ["the processes of other users are hidden here"]


def docker_program(world: World, monkeypatch: pytest.MonkeyPatch, engine: dict[str, str], running: str = "") -> Path:
    """A docker command that notes how it was called; returns its notes."""
    (world.root / "bin").mkdir()
    notes = world.root / "docker-calls"
    program = world.root / "bin/docker"
    program.write_text(f"""#!/bin/bash
echo "host=$DOCKER_HOST context=$DOCKER_CONTEXT $*" >> '{notes}'
case "$*" in *" info "*) echo '{json.dumps(engine)}';; *" ps "*) printf '{running}';; esac
""")
    program.chmod(0o755)
    monkeypatch.setenv("PATH", f"{world.root}/bin:{os.environ['PATH']}")
    start = subprocess.Popen.__init__

    def by_path(self: Any, command: Any, *more: Any, **options: Any) -> None:
        # tests/unit/conftest.py allows a fake docker only when it is started by its path.
        start(self, [str(program), *command[1:]] if command[0] == "docker" else command, *more, **options)

    monkeypatch.setattr(subprocess.Popen, "__init__", by_path)
    return notes


@pytest.mark.parametrize("case", ["own", "windows", "other"])
def test_only_the_docker_engine_of_this_machine_is_asked(world: World, monkeypatch: pytest.MonkeyPatch, case: str,
                                                         capsys: pytest.CaptureFixture[str]) -> None:
    before = tree(make_run(world))
    monkeypatch.setattr(world.script, "docker_is_on", lambda: True)
    monkeypatch.setenv("DOCKER_CONTEXT", "windows-codeql")
    monkeypatch.setenv("DOCKER_HOST", "tcp://192.0.2.1:2375")
    engine = {"own": {"OSType": "linux", "Name": socket.gethostname()}, "windows": {"OSType": "windows", "Name": socket.gethostname()},
              "other": {"OSType": "linux", "Name": "docker-desktop"}}[case]
    notes = docker_program(world, monkeypatch, engine)
    assert world.run("images", "--apply") == (0 if case == "own" else 3)
    calls = notes.read_text().splitlines()
    here = "unix:///var/run/docker.sock"
    assert calls and all(line.startswith(f"host={here} context= --host {here} ") for line in calls)
    if case != "own":
        assert len(calls) == 1
        assert world.run("archive", "--apply") == 3
        assert capsys.readouterr().err.count("leads to another Docker engine") == 2
        assert tree(world.projects / "appsec-review/runs/2026-01-02-0001") == before


@pytest.mark.parametrize("case", ["socket-only", "unknown"])
def test_docker_counts_even_when_its_process_is_not_visible(world: World, monkeypatch: pytest.MonkeyPatch, case: str,
                                                            capsys: pytest.CaptureFixture[str]) -> None:
    before = tree(run := make_run(world))
    docker_program(world, monkeypatch, {"OSType": "linux", "Name": socket.gethostname()}, "trial\\t\\t\\n")
    (world.root / "bin/systemctl").write_text("#!/bin/bash\necho inactive\necho inactive\nexit 3\n")
    (world.root / "bin/systemctl").chmod(0o755)
    monkeypatch.setattr(world.script, "docker_is_on", world.look_for_docker)
    look = Path.read_text
    # A real dockerd on the test machine would settle the question.
    monkeypatch.setattr(Path, "read_text", lambda path, *a, **k: "x\n" if path.name == "comm" else look(path, *a, **k))
    monkeypatch.chdir(world.root)       # the path of a socket must be short
    monkeypatch.setattr(world.script, "DOCKER_SOCKET", "s" if case == "socket-only" else "s" * 200, raising=False)
    with socket.socket(socket.AF_UNIX) as engine:
        engine.bind("s")
        engine.listen()
        assert world.run("archive", "--apply") == 3
    expected = "container trial is running" if case == "socket-only" else "Docker can't be checked"
    assert expected in capsys.readouterr().err and tree(run) == before


def look_later(world: World, monkeypatch: pytest.MonkeyPatch, hours: float) -> None:
    """The time of the last change can't be set back, so the script looks from a later time."""
    monkeypatch.setattr(world.script, "time", SimpleNamespace(**{**vars(time), "time": lambda: time.time() + hours * 3600}))


@pytest.fixture
def leftover(world: World, monkeypatch: pytest.MonkeyPatch) -> Path:
    """What pytest left in a checkout, from one process and from a worker, 25 hours ago."""
    checkout = world.projects / "appsec-review"
    folder = checkout / "test/tmp" / FINISHED
    for name in ("test_a_case0/out", "graphs0", "team-handler-template", "popen-gw0/test_b0"):
        (folder / name).mkdir(parents=True)
    for name in ("test_a_case0/out/data", "team-handler-template.lock", "popen-gw0.host-pins.toml", "popen-gw0/test_b0/data"):
        (folder / name).write_text("x")
    for name in ("test_a_case", "graphs"):
        (folder / f"{name}current").symlink_to(folder / f"{name}0")
    (folder / "test_a_case0/out").chmod(0o555)
    (checkout / "src/appsec_review").mkdir(parents=True)
    (checkout / ".gitignore").write_text("/test/tmp/\n")
    subprocess.run(["git", "init", "-q", str(checkout)], check=True)
    look_later(world, monkeypatch, 25)
    return folder


def test_old_test_output_is_deleted_only_with_apply(world: World, leftover: Path, capsys: pytest.CaptureFixture[str]) -> None:
    make_run(world)
    checkout, clone = leftover.parents[2], world.root / "home/trial/a/b/clone"
    (leftover.parent / f"{FINISHED}.xml").write_text("the results of the tests")
    elsewhere = world.root / "elsewhere"
    elsewhere.mkdir()
    (elsewhere / "data").write_bytes(b"x" * 1_000_000)
    os.link(elsewhere / "data", leftover / "test_a_case0/data")     # deleting this name frees nothing
    (leftover / "test_a_case0/input").symlink_to(elsewhere)
    clone.parent.mkdir(parents=True)
    shutil.copytree(checkout, clone, symlinks=True)
    folders = {str(leftover), str(clone / "test/tmp" / FINISHED)}
    before = tree(checkout), tree(clone), tree(elsewhere)

    assert world.run("tests") == 0
    shown = capsys.readouterr().out
    assert re.search(rf"would be deleted: 2, .*  appsec-review/test/tmp/{FINISHED} .*  last change \d{{4}}-\d\d-\d\d\n", shown, re.S)
    listed = {item["folder"]: item["bytes"] for item in world.result()["test_folders"]}
    assert listed.keys() == folders and 0 < listed[str(leftover)] < 1_000_000
    assert (tree(checkout), tree(clone), tree(elsewhere)) == before

    assert world.run("tests", "--apply") == 0
    assert {item["folder"] for item in world.result()["test_folders"]} == folders
    for top, old in ((checkout, before[0]), (clone, before[1])):
        assert tree(top) == {name: value for name, value in old.items() if not re.match(rf"test/tmp/{FINISHED}(/|$)", name)}
        assert (top / f"test/tmp/{FINISHED}.xml").is_file()
    assert tree(elsewhere) == before[2]
    # Otherwise the hourly pass would switch WSL off again and again for a few small folders.
    assert not world.result()["compaction_due"]


@pytest.mark.parametrize(("case", "reason"), [
    ("file", "holds more than test output: notes.md"), ("folder", "holds more than test output: data1"),
    ("worker", "holds more than test output: popen-gw0/notes.md"), ("empty", "not recognized as test output"),
    ("young", "changed in the last 24 hours"), ("tracked", "Git does not ignore it"), ("not-ignored", "Git does not ignore it"),
    ("script", "/keep/again.sh names it"), ("link", "/keep/input names it"), ("run", "/revisions/2/x.json names it"),
    ("open", "uses it"), ("working-folder", "uses it"), ("command", "uses it")])
def test_test_output_somebody_may_need_stays(world: World, leftover: Path, monkeypatch: pytest.MonkeyPatch,
                                             case: str, reason: str) -> None:
    checkout, keep = leftover.parents[2], world.root / "keep"
    keep.mkdir()
    (world.script.STATE / "reference-folders").write_text(f"{keep}\n")
    process = None
    if case in {"file", "worker"}:
        (leftover / ("notes.md" if case == "file" else "popen-gw0/notes.md")).write_text("written by hand")
    elif case == "folder":
        (leftover / "data1").mkdir()        # has a number, but pytest would have added a link to it
    elif case == "empty":
        shutil.rmtree(leftover, onerror=lambda remove, path, _: (os.chmod(Path(path).parent, 0o755), remove(path)))
        leftover.mkdir()
    elif case == "young":
        look_later(world, monkeypatch, 23)
    elif case == "tracked":
        subprocess.run(["git", "-C", str(checkout), "add", "-f", str(leftover / "popen-gw0/test_b0/data")], check=True)
    elif case == "not-ignored":
        (checkout / ".gitignore").unlink()
    elif case == "script":
        (keep / "again.sh").write_text(f"pytest --basetemp=test/tmp/{FINISHED} -q\n")
    elif case == "link":
        (keep / "input").symlink_to(leftover / "graphs0")
    elif case == "run":
        file = make_run(world, checkout="appsec-review-other") / "data/configuration/revisions/2/x.json"
        file.parent.mkdir(parents=True)
        file.write_text(json.dumps({"claims": f"test/tmp/{FINISHED}/test_b0/data"}))
    elif case == "working-folder":
        monkeypatch.chdir(leftover / "graphs0")
    elif case == "command":
        process = subprocess.Popen([sys.executable, "-c", "input()", f"--basetemp=test/tmp/{FINISHED}"], stdin=subprocess.PIPE)
    before = tree(checkout)
    try:
        with open(leftover / "test_a_case0/out/data" if case == "open" else os.devnull):
            assert world.run("tests") == 0
            (kept,) = world.result()["kept"]
            assert kept["folder"] == str(leftover) and reason in kept["stays"] and not world.result()["test_folders"]
            assert world.run("tests", "--apply") == 0
    finally:
        if process:
            process.communicate(b"\n")
    assert not world.result()["test_folders"] and tree(checkout) == before


@pytest.mark.parametrize("linked", ["folder", "test/tmp"])
def test_test_output_behind_a_link_stays(world: World, leftover: Path, linked: str) -> None:
    place, elsewhere = leftover if linked == "folder" else leftover.parent, world.root / "elsewhere"
    place.rename(elsewhere)
    place.symlink_to(elsewhere)
    before = tree(elsewhere)
    assert world.run("tests", "--apply") == 0
    assert not world.result()["test_folders"] and tree(elsewhere) == before


@pytest.mark.parametrize("case", ["hold", "in-use", "comes-back", "no-reference-folders"])
def test_no_test_output_is_deleted_while_the_machine_is_in_use(world: World, leftover: Path, monkeypatch: pytest.MonkeyPatch,
                                                               case: str, capsys: pytest.CaptureFixture[str]) -> None:
    looks: list[int] = []
    if case == "hold":
        (world.script.STATE / "holds").mkdir()
        (world.script.STATE / "holds/william").write_text("measuring until noon\n")
    elif case == "no-reference-folders":
        (world.script.STATE / "reference-folders").unlink()
    else:
        def working_processes() -> list[str]:
            looks.append(1)
            return ["process 7: pytest"] if case == "in-use" or len(looks) == 3 else []

        monkeypatch.setattr(world.script, "working_processes", working_processes)
        monkeypatch.setattr(world.script, "IDLE_CHECK_SECONDS", 0.01)
    before = tree(leftover)
    assert world.run("tests", "--apply", "--quiet-minutes", "15" if case == "comes-back" else "0") == 3
    assert {"hold": "hold by william: measuring until noon", "no-reference-folders": "reference-folders does not exist"}.get(
        case, "process 7: pytest") in capsys.readouterr().err
    assert tree(leftover) == before


@pytest.mark.parametrize("command", ["archive", "tests"])
def test_nothing_is_searched_while_something_is_running(world: World, monkeypatch: pytest.MonkeyPatch, command: str,
                                                        capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr(world.script, "working_processes", lambda: ["process 7: pytest"])
    # Every search starts with the list of checkouts.
    monkeypatch.setattr(world.script, "all_checkouts", lambda *_: pytest.fail("the checkouts were searched"))
    assert world.run(command, "--apply") == 3
    assert "process 7: pytest" in capsys.readouterr().err


@pytest.mark.parametrize(("case", "code"), [("hold", 3), ("error", 1), ("keep", 0)])
def test_what_happens_between_two_deletions_is_respected(world: World, leftover: Path, monkeypatch: pytest.MonkeyPatch,
                                                         case: str, code: int) -> None:
    second = leftover.with_name(LATER)
    shutil.copytree(leftover, second, symlinks=True)
    for name in ("test_a_case", "graphs"):
        (second / f"{name}current").unlink()
        (second / f"{name}current").symlink_to(second / f"{name}0")
    delete = world.script.delete_test_folder

    def delete_and_change(folder: Path) -> None:
        if folder == leftover and case == "error":
            raise PermissionError("not allowed")
        delete(folder)
        if case == "hold":
            (world.script.STATE / "holds").mkdir()
            (world.script.STATE / "holds/william").write_text("measuring\n")
        elif case == "keep":
            (second / "KEEP").write_text("to be compared")

    monkeypatch.setattr(world.script, "delete_test_folder", delete_and_change)
    assert world.run("tests", "--apply") == code
    result = world.result()
    gone, stays = (second, leftover) if case == "error" else (leftover, second)
    assert [item["folder"] for item in result["test_folders"]] == [str(gone)] and not gone.exists() and stays.is_dir()
    assert result["failed"] == ([{"folder": str(leftover), "error": "not allowed"}] if case == "error" else [])


def fake_docker(world: World, monkeypatch: pytest.MonkeyPatch, answers: dict[str, str]) -> list[tuple[str, ...]]:
    calls: list[tuple[str, ...]] = []

    def docker(*arguments: str) -> str:
        calls.append(arguments)
        return next((text for start, text in answers.items() if " ".join(arguments).startswith(start)), "")

    monkeypatch.setattr(world.script, "docker", docker)
    monkeypatch.setattr(world.script, "docker_is_on", lambda: True)
    return calls


def test_only_temporary_images_nothing_refers_to_are_removed(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    names = {
        "a": ["<none>:<none>"], "b": ["appsec-review/tool-x:1-candidate"], "c": ["appsec-review/tool-native-cpp:original-403ca9b1"],
        "d": ["appsec-review-project-base:77", "audit-buildenv-cpp:base"], "e": ["<none>:<none>"],
        "f": ["appsec-review-project-build:99"], "0": ["appsec-review-project-build:88"], "4": ["postgres:16"],
        "1": ["appsec-review/tool-x:1-replaced-111111111111"], "2": ["appsec-review/tool-x:1-replaced-222222222222"],
        "3": ["appsec-review/tool-y:1-replaced-333333333333"], "5": ["appsec-review-project-build:77"],
    }
    created = {"1": "2026-01-01T10:00:00.5Z", "2": "2026-01-02T10:00:00.123456789Z", "3": "2025-12-01T10:00:00Z"}
    images = "\n".join(json.dumps({"ID": f"sha256:{key * 64}", "Repository": name.rpartition(":")[0],
                                   "Tag": name.rpartition(":")[2], "Size": "1GB"}) for key, tags in names.items() for name in tags)
    named = [line for line in images.splitlines() if "<none>" not in line]
    calls = fake_docker(world, monkeypatch, {
        # Docker 29 shows images without a name only when they are asked for.
        "image ls --no-trunc --format {{json .}} --filter dangling=true": "\n".join(sorted({*images.splitlines()} - {*named})),
        "image ls": "\n".join(named), "ps -aq": "c1\n", "inspect": f"sha256:{'e' * 64} demo\n",
        "image inspect": "".join(f"sha256:{key * 64} {when}\n" for key, when in created.items())})
    pins = world.projects / "appsec-review-other/deploy/dagster/host-pins.toml"
    pins.parent.mkdir(parents=True)
    pins.write_text('image = "appsec-review-project-build:99"\n')
    run = make_run(world, events=event("RUN_COMPLETED", "CANCELED"))
    (run / "data/configuration").mkdir()
    (run / "data/configuration/resolved.json").write_text(json.dumps({"image": "appsec-review-project-build:88"}))

    assert world.run("images") == 0
    assert not any(call[:2] == ("image", "rm") for call in calls)
    hold = world.script.STATE / "holds/william"
    hold.parent.mkdir(parents=True)
    hold.write_text("comparing images")
    assert world.run("images", "--apply") == 3
    assert not any(call[:2] == ("image", "rm") for call in calls)
    hold.unlink()
    (world.root / "approved").write_text(f"sha256:{'e' * 64}\n")        # a container uses it by now
    assert world.run("images", "--apply", "--only", str(world.root / "approved")) == 0
    assert not any(call[:2] == ("image", "rm") for call in calls) and not world.result()["images"]
    (world.root / "approved").write_text(f"sha256:{'a' * 64}\n")
    assert world.run("images", "--apply", "--only", str(world.root / "approved")) == 0
    assert [call for call in calls if call[:2] == ("image", "rm")] == [("image", "rm", "--no-prune", "sha256:" + "a" * 64)]
    calls.clear()
    assert world.run("images", "--apply") == 0
    assert [call for call in calls if call[:2] == ("image", "rm")] == [
        ("image", "rm", "--no-prune", "appsec-review/tool-x:1-replaced-111111111111"),
        ("image", "rm", "--no-prune", "appsec-review-project-build:77"), ("image", "rm", "--no-prune", "sha256:" + "a" * 64)]
    assert not any("prune" in call or "volume" in call for call in calls)


IMAGE = "appsec-review-project-build:77"


@pytest.mark.parametrize("place", ["exclusions", "named-in-env", "named-in-environment", "revision", "orchestration"])
def test_an_image_that_any_setting_or_stopped_run_names_stays(world: World, monkeypatch: pytest.MonkeyPatch, place: str) -> None:
    run = make_run(world, events=event("RUN_COMPLETED", "CANCELED"))
    calls = fake_docker(world, monkeypatch, {"image ls": json.dumps({
        "ID": "sha256:" + "a" * 64, "Repository": IMAGE.partition(":")[0], "Tag": "77", "Size": "1GB"})})
    checkout = world.projects / "appsec-review"
    environment = checkout / "deploy/dagster/.env"
    file = {"exclusions": checkout / "data/local-exclusions.toml", "named-in-env": checkout / "local/pins.toml",
            "named-in-environment": world.root / "exclusions.txt", "revision": run / "data/configuration/revisions/2/resolved.json",
            "orchestration": run / "data/orchestration/plan.json"}[place]
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text(f'image = "{IMAGE}"\n')
    if place == "named-in-env":
        environment.parent.mkdir(parents=True)
        environment.write_text("APPSEC_REVIEW_HOST_PINS=local/pins.toml\n")
    elif place == "named-in-environment":
        monkeypatch.setenv("APPSEC_REVIEW_EXCLUSIONS_FILE", str(file))
    assert world.run("images", "--apply") == 0
    assert world.result()["images"] == [] and not any(call[:2] == ("image", "rm") for call in calls)
    file.unlink()
    if place.startswith("named"):
        # A list that is named but missing may have named the image.
        assert world.run("images", "--apply") == 1
        assert not any(call[:2] == ("image", "rm") for call in calls)
    else:
        assert world.run("images", "--apply") == 0
        assert ("image", "rm", "--no-prune", IMAGE) in calls


def untagged(world: World, monkeypatch: pytest.MonkeyPatch, *images: str) -> list[tuple[str, ...]]:
    return fake_docker(world, monkeypatch, {"image ls": "\n".join(
        json.dumps({"ID": image, "Repository": "<none>", "Tag": "<none>", "Size": "1GB"}) for image in images)})


@pytest.mark.parametrize(("place", "digits"), [
    ("appsec-review/appsec-review.toml", 64),
    ("appsec-review/profiles/small.toml", 12),
    ("appsec-review/deploy/dagster/native/windows.toml", 64),
    ("appsec-review/containers/tools/x/assets.lock.json", 20),
    ("appsec-review/docs/walks/this-host/state.md", 64),
    ("appsec-review/test/acceptance/this-host/overlay.toml", 64),
    ("clone/test/acceptance/x-capacity-overlay.toml", 64),
    ("../keep/trial/start.sh", 64),
], ids=["settings", "profile", "native", "lock", "walk", "overlay-of-this-host", "no-git", "reference-folder"])
def test_an_image_without_a_tag_stays_when_any_file_names_its_id(world: World, monkeypatch: pytest.MonkeyPatch, place: str,
                                                                 digits: int, capsys: pytest.CaptureFixture[str]) -> None:
    needed, other = "sha256:" + hashlib.sha256(b"needed").hexdigest(), "sha256:" + hashlib.sha256(b"other").hexdigest()
    checkout = world.projects / "appsec-review"
    subprocess.run(["git", "init", "-q", str(checkout)], check=True)
    (checkout / ".gitignore").write_text("/docs/walks/\n/test/acceptance/*/\n")
    (world.projects / "clone/containers").mkdir(parents=True)
    (world.projects / "clone/containers/catalog.toml").touch()
    (world.root / "keep").mkdir()
    (world.script.STATE / "reference-folders").write_text(f"{world.root}/keep\n")
    calls = untagged(world, monkeypatch, needed, other)
    assert world.run("images") == 0
    shown = capsys.readouterr().out
    assert needed in shown and other in shown

    file = world.projects / place
    file.parent.mkdir(parents=True, exist_ok=True)
    # The ID lies across the border between two reads of the file.
    file.write_text(" " * (world.script.CHUNK - 15) + f"image={needed.removeprefix('sha256:')[:digits]}\n")
    assert world.run("images", "--apply") == 0
    assert [call for call in calls if call[:2] == ("image", "rm")] == [("image", "rm", "--no-prune", other)]


@pytest.mark.parametrize("place", ["projects/appsec-review/notes.txt", "keep/notes.txt"])
def test_images_stay_when_a_file_that_may_name_them_cannot_be_read(world: World, monkeypatch: pytest.MonkeyPatch, place: str,
                                                                   capsys: pytest.CaptureFixture[str]) -> None:
    subprocess.run(["git", "init", "-q", str(world.projects / "appsec-review")], check=True)
    (world.root / "keep").mkdir()
    (world.script.STATE / "reference-folders").write_text(f"{world.root}/keep\n")
    calls = untagged(world, monkeypatch, "sha256:" + "a" * 64)
    (world.root / place).write_text("sha256:" + "a" * 64)
    (world.root / place).chmod(0)
    assert world.run("images", "--apply") == 1
    assert "so it is unknown" in capsys.readouterr().err
    assert not any(call[:2] == ("image", "rm") for call in calls)


def test_no_image_is_removed_before_the_reference_folders_are_listed(world: World, monkeypatch: pytest.MonkeyPatch,
                                                                     capsys: pytest.CaptureFixture[str]) -> None:
    world.projects.mkdir()
    calls = untagged(world, monkeypatch, "sha256:" + "a" * 64)
    (world.script.STATE / "reference-folders").unlink()
    assert world.run("images", "--apply") == 3
    assert "reference-folders does not exist" in capsys.readouterr().err
    assert not any(call[:2] == ("image", "rm") for call in calls)
    assert world.run("images") == 0 and len(world.result()["images"]) == 1


def test_images_stay_when_a_runs_folder_is_a_link(world: World, monkeypatch: pytest.MonkeyPatch,
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    run = make_run(world, events=event("RUN_COMPLETED", "CANCELED"))
    (run / "data/configuration").mkdir()
    (run / "data/configuration/resolved.json").write_text(json.dumps({"image": IMAGE}))
    run.parent.rename(world.root / "runs-elsewhere")
    run.parent.symlink_to(world.root / "runs-elsewhere")
    calls = fake_docker(world, monkeypatch, {"image ls": json.dumps({
        "ID": "sha256:" + "a" * 64, "Repository": IMAGE.partition(":")[0], "Tag": "77", "Size": "1GB"})})
    assert world.run("images", "--apply") == 1
    assert "is a link; its runs can't be checked" in capsys.readouterr().err
    assert not any(call[:2] == ("image", "rm") for call in calls)


def test_checkouts_elsewhere_protect_what_they_name(world: World, monkeypatch: pytest.MonkeyPatch,
                                                    capsys: pytest.CaptureFixture[str]) -> None:
    make_run(world)
    make_run(world, "2026-01-02-0002")
    main, elsewhere = world.projects / "appsec-review", world.root / "elsewhere/trial"
    git = ["git", "-C", str(main), "-c", "user.name=t", "-c", "user.email=t@example.com"]
    for command in (["init", "-q"], ["commit", "-q", "--allow-empty", "-m", "x"],
                    ["worktree", "add", "-q", "--detach", str(elsewhere)]):
        subprocess.run([*git, *command], check=True, capture_output=True)
    (elsewhere / "deploy/dagster").mkdir(parents=True)
    (elsewhere / "deploy/dagster/host-pins.toml").write_text('image = "appsec-review-project-x:1"\n')
    (elsewhere / "deploy/dagster/.env").write_text("DB_PASSWORD=a-password-only-kept-here\n")
    (elsewhere / "trial.toml").write_text('predecessor_databases = ["runs/2026-01-02-0002/data/x.sqlite"]\n')
    (world.projects / "clone/containers").mkdir(parents=True)
    (world.projects / "clone/containers/catalog.toml").write_text('image = "appsec-review-project-y:2"\n')
    calls = fake_docker(world, monkeypatch, {"image ls": "\n".join(
        json.dumps({"ID": f"sha256:{key * 64}", "Repository": f"appsec-review-project-{key}", "Tag": f"{tag}", "Size": "1GB"})
        for key, tag in (("x", 1), ("y", 2)))})

    assert [item.run.run_id for item in world.script.choose(world.projects, [])[0]] == ["2026-01-02-0001"]
    assert b"a-password-only-kept-here" in world.script.own_secrets(world.projects)
    assert world.run("images", "--apply") == 0
    assert not any(call[:2] == ("image", "rm") for call in calls)

    shutil.rmtree(main / ".git")
    (main / ".git").write_text("gitdir: /nowhere\n")
    before = tree(world.projects)
    assert world.run("archive", "--apply") == 1
    assert "can't be listed" in capsys.readouterr().err
    assert tree(world.projects) == before


@pytest.mark.parametrize(("place", "counts"), [("work/a/b/copy", True), (".tools/copy", True),
                                               ("trial/runs/2026-01-09-0001/copy", False)], ids=["deep", "hidden", "in-a-run"])
def test_a_copy_anywhere_in_the_home_folder_protects_what_it_names(world: World, monkeypatch: pytest.MonkeyPatch,
                                                                   place: str, counts: bool) -> None:
    run, copy = make_run(world), world.root / "home" / place
    (copy / "src/appsec_review").mkdir(parents=True)
    (copy / "trial.toml").write_text(f'predecessor_databases = ["runs/{run.name}/data/x.sqlite"]\n')
    (copy / "deleted-meanwhile.toml").symlink_to("nowhere")
    (copy / "deploy/dagster").mkdir(parents=True)
    (copy / "deploy/dagster/.env").write_text("DB_PASSWORD=a-password-only-kept-here\n")
    (copy / "notes.txt").write_text("sha256:" + "a" * 64)
    calls = untagged(world, monkeypatch, "sha256:" + "a" * 64)

    todo, kept = world.script.choose(world.projects, [])
    assert [item.run.run_id for item in (kept if counts else todo)] == [run.name]
    assert (b"a-password-only-kept-here" in world.script.own_secrets(world.projects)) == counts
    assert world.run("images", "--apply") == 0
    assert any(call[:2] == ("image", "rm") for call in calls) != counts


def stack(world: World, monkeypatch: pytest.MonkeyPatch, scripts: dict[str, str]) -> Path:
    """A checkout whose stack scripts note their calls; without other words the stack is off and no review is active."""
    checkout = world.projects / "appsec-review"
    (checkout / "scripts").mkdir(parents=True)
    for name, text in {"stack-stop.sh": "", "stack-status.sh": "exit 1", "stack-start.sh": "", **scripts}.items():
        (checkout / "scripts" / name).write_text(f'echo "{name} $*" >> {world.root}/calls\n{text}\n')
    fake_docker(world, monkeypatch, {
        "ps": f"web\tappsec-review-dagster\t{checkout}/deploy/dagster/docker-compose.yml\n"})
    return checkout


def test_stop_passes_on_the_refusal_of_the_stack(world: World, monkeypatch: pytest.MonkeyPatch,
                                                 capsys: pytest.CaptureFixture[str]) -> None:
    stack(world, monkeypatch, {"stack-stop.sh": "echo 'run 2026-01-02-0001 is active'; exit 3"})
    assert world.run("stop") == 3
    assert "Dagster: run 2026-01-02-0001 is active" in capsys.readouterr().err
    assert (world.root / "calls").read_text() == "stack-stop.sh --dry-run\n"


GUARD, STATUS, START = "stack-stop.sh --dry-run", "stack-status.sh ", "stack-start.sh --no-probe"
READY = "run-readiness.sh --only host"


def test_start_checks_that_a_review_could_start(world: World, monkeypatch: pytest.MonkeyPatch,
                                                capsys: pytest.CaptureFixture[str]) -> None:
    stack(world, monkeypatch, {"run-readiness.sh": "echo 'too little memory'; exit 1"})
    assert world.run("start") == 1
    assert "a review could not start: too little memory" in capsys.readouterr().err
    assert (world.root / "calls").read_text().splitlines() == [GUARD, STATUS, START, READY]
    assert world.result()["up"] is True             # everything runs; only a review could not start yet


def test_a_stack_that_is_up_is_not_started_again(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    stack(world, monkeypatch, {"stack-status.sh": "", "run-readiness.sh": ""})
    assert world.run("start") == 0
    assert (world.root / "calls").read_text().splitlines() == [GUARD, STATUS, READY]
    assert world.result()["up"] is True


@pytest.mark.parametrize("case", ["active", "docker", "no-checkout"])
@pytest.mark.parametrize("arguments", [["start"], ["start", "--check"]], ids=["start", "check"])
def test_nothing_is_started_while_a_review_may_be_active(world: World, monkeypatch: pytest.MonkeyPatch, arguments: list[str],
                                                         case: str, capsys: pytest.CaptureFixture[str]) -> None:
    stack(world, monkeypatch, {"stack-stop.sh": "echo 'run 2026-01-02-0001 is active'; exit 3" if case == "active" else ""})
    if case == "docker":
        def no_answer(*_: str) -> str:
            raise world.script.UpkeepError("no answer\nfrom Docker")
        monkeypatch.setattr(world.script, "docker", no_answer)
    elif case == "no-checkout":
        monkeypatch.setattr(world.script, "docker", lambda *_: "web\tappsec-review-dagster\t\n")
    assert world.run(*arguments) == 3
    reason = {"active": "Dagster: run 2026-01-02-0001 is active", "docker": "a review is active: no answer from Docker",
              "no-checkout": "container web doesn't say which checkout it belongs to"}[case]
    assert re.search(rf"^refused: nothing was started: .*{reason}$", capsys.readouterr().err, re.M)
    calls = world.root / "calls"
    assert (calls.read_text().splitlines() if calls.exists() else []) == ([GUARD] if case == "active" else [])
    assert not (world.root / "result").exists()


def test_the_check_before_a_start_starts_nothing(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    stack(world, monkeypatch, {"run-readiness.sh": ""})
    assert world.run("start", "--check") == 0
    assert (world.root / "calls").read_text().splitlines() == [GUARD]


def test_a_stack_that_was_only_half_stopped_is_started_again(world: World, monkeypatch: pytest.MonkeyPatch,
                                                             capsys: pytest.CaptureFixture[str]) -> None:
    stack(world, monkeypatch, {"stack-stop.sh": '[ "$1" ] || { echo "the webserver hangs"; exit 1; }'})
    assert world.run("stop") == 1
    assert "was not stopped: the webserver hangs" in capsys.readouterr().err
    assert (world.root / "calls").read_text().splitlines() == [GUARD, "stack-stop.sh ", STATUS, START]


def test_both_reasons_are_named_when_a_half_stopped_stack_does_not_start(world: World, monkeypatch: pytest.MonkeyPatch,
                                                                         capsys: pytest.CaptureFixture[str]) -> None:
    stack(world, monkeypatch, {"stack-stop.sh": '[ "$1" ] || { echo "the webserver hangs"; exit 1; }',
                               "stack-start.sh": "echo 'no space'; exit 1"})
    assert world.run("stop") == 1
    said = capsys.readouterr().err
    assert "was not stopped: the webserver hangs; then the Dagster stack did not start: no space" in said


@pytest.mark.parametrize(("docker", "stack_up"), [(False, False), (True, False), (True, True)])
def test_idle_says_what_runs(world: World, monkeypatch: pytest.MonkeyPatch, docker: bool, stack_up: bool) -> None:
    if docker:
        stack(world, monkeypatch, {})
        if not stack_up:
            fake_docker(world, monkeypatch, {"ps": ""})
    assert world.run("idle") == 0
    assert world.result()["running"] == {"docker": docker, "stack": stack_up}


def test_zip_files_open_on_their_own(world: World, tmp_path: Path) -> None:
    make_run(world)
    assert world.run("archive", "--apply") == 0
    one = tmp_path / "one.zip"
    one.write_bytes(world.github.file("jobs.job_project_build.zip"))
    with zipfile.ZipFile(one) as archive:
        assert archive.testzip() is None
        assert "jobs/job_project_build/default/attempt_0001/out/build/it's a program" in archive.namelist()
