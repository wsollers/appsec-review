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
import stat
import subprocess
import sys
import threading
from types import ModuleType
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
    monkeypatch.setattr(script, "docker_is_on", lambda: False)
    (tmp_path / "work").mkdir()
    yield World(tmp_path, script, github)
    github.close()


def event(name: str, status: str | None = None) -> str:
    details = {"completion_status": status} if status else {}
    return json.dumps({"event_type": name, "timestamp": "2026-01-02T03:04:05Z", "details": details}) + "\n"


def make_run(world: World, run_id: str = "2026-01-02-0001", *, report: str | None = "SUCCEEDED",
             events: str | None = None, checkout: str = "appsec-review", job: str = "job_project_build",
             graph: list[str] | None = None) -> Path:
    run = world.projects / checkout / "runs" / run_id

    def put(name: str, content: str | bytes) -> Path:
        path = run / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode() if isinstance(content, str) else content)
        os.utime(path, (1_700_000_000, 1_700_000_000))
        return path

    put("run.json", json.dumps({"target_root": "/targets/demo", "target_git_sha": "none", "created_at": "2026-01-02T01:00:00Z"}))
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
    assert tree(world.projects) == before and not world.github.releases and not world.script.STATE.exists()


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


def test_an_interrupted_deletion_is_finished_by_the_next_pass(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    run = make_run(world)
    delete = world.script.delete_original

    def interrupted(path: Path) -> int:
        (path / "data/index/graph.db").unlink()
        raise OSError("power cut")

    monkeypatch.setattr(world.script, "delete_original", interrupted)
    assert world.run("archive", "--apply") == 1
    monkeypatch.setattr(world.script, "delete_original", delete)
    uploads = len(world.github.uploads)
    assert world.run("archive", "--apply") == 0
    assert len(world.github.uploads) == uploads
    assert json.loads((run / "ARCHIVED.json").read_text())["complete"] is True
    assert not (run / "jobs/job_project_build/default/attempt_0001/out").exists()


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
        "5": "a settings file names it in predecessor_databases", "6": "not finished: ended as FAILURE"}
    named, _ = world.script.choose(world.projects, ["appsec-review-other/2026-01-02-0006", "2026-01-02-0004"])
    assert [item.run.run_id[-1] for item in named] == ["1", "6"]        # KEEP wins over --also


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


def test_only_waiting_programs_count_as_idle(world: World, tmp_path: Path) -> None:
    programs = {
        "11": (["sshd: user@notty"], "sshd", 0), "12": (["-bash"], "bash", 0), "13": (["sleep", "infinity"], "sleep", 0),
        "14": (["bash", "-c", "make | tee log"], "bash", 0), "15": (["python3", "-m", "pytest", "tests/a.py"], "python3", 0),
        "16": (["postgres"], "postgres", "0::/system.slice/docker-" + "a" * 64 + ".scope"),
        "17": (["/x/copilot", "--server"], "MainThread", 0),
    }
    for number, (arguments, comm, group) in programs.items():
        folder = tmp_path / "proc" / number
        folder.mkdir(parents=True)
        (folder / "stat").write_text(f"{number} ({comm}) S 1 {number} {number} 0\n")
        (folder / "comm").write_text(comm + "\n")
        (folder / "cgroup").write_text(f"{group or '0::/user.slice'}\n")
        (folder / "cmdline").write_bytes(b"\0".join(item.encode() for item in arguments) + b"\0")
    found = load_script().working_processes(tmp_path / "proc")
    assert [line.split(":")[0] for line in found] == (["process 14", "process 15"] if os.getuid() >= 1000 else [])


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
        "f": ["appsec-review/tool-y:2-candidate"], "g": ["appsec-review-project-build:88"], "h": ["postgres:16"],
    }
    images = "\n".join(json.dumps({"ID": f"sha256:{key * 64}", "Repository": name.rpartition(":")[0],
                                   "Tag": name.rpartition(":")[2], "Size": "1GB"}) for key, tags in names.items() for name in tags)
    calls = fake_docker(world, monkeypatch, {
        "image ls": images, "ps -aq": "c1\n", "inspect": f"sha256:{'e' * 64} demo\n"})
    pins = world.projects / "appsec-review-other/deploy/dagster/host-pins.toml"
    pins.parent.mkdir(parents=True)
    pins.write_text('image = "appsec-review/tool-y:2-candidate"\n')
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
    assert world.run("images", "--apply") == 0
    assert [call for call in calls if call[:2] == ("image", "rm")] == [
        ("image", "rm", "--no-prune", "sha256:" + "a" * 64), ("image", "rm", "--no-prune", "appsec-review/tool-x:1-candidate")]
    assert not any("prune" in call or "volume" in call for call in calls)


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
    (elsewhere / "deploy/dagster/host-pins.toml").write_text('image = "appsec-review/tool-x:1-candidate"\n')
    (elsewhere / "deploy/dagster/.env").write_text("DB_PASSWORD=a-password-only-kept-here\n")
    (elsewhere / "trial.toml").write_text('predecessor_databases = ["runs/2026-01-02-0002/data/x.sqlite"]\n')
    (world.projects / "clone/containers").mkdir(parents=True)
    (world.projects / "clone/containers/catalog.toml").write_text('image = "appsec-review/tool-y:2-candidate"\n')
    calls = fake_docker(world, monkeypatch, {"image ls": "\n".join(
        json.dumps({"ID": f"sha256:{key * 64}", "Repository": f"appsec-review/tool-{key}", "Tag": f"{tag}-candidate", "Size": "1GB"})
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


def stack(world: World, monkeypatch: pytest.MonkeyPatch, scripts: dict[str, str]) -> Path:
    checkout = world.projects / "appsec-review"
    (checkout / "scripts").mkdir(parents=True)
    for name, text in scripts.items():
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


def test_start_checks_that_a_review_could_start(world: World, monkeypatch: pytest.MonkeyPatch,
                                                capsys: pytest.CaptureFixture[str]) -> None:
    stack(world, monkeypatch, {"stack-start.sh": "", "run-readiness.sh": "echo 'too little memory'; exit 1"})
    assert world.run("start") == 1
    assert "a review could not start: too little memory" in capsys.readouterr().err
    assert (world.root / "calls").read_text() == "stack-start.sh --no-probe\nrun-readiness.sh --only host\n"


def test_zip_files_open_on_their_own(world: World, tmp_path: Path) -> None:
    make_run(world)
    assert world.run("archive", "--apply") == 0
    one = tmp_path / "one.zip"
    one.write_bytes(world.github.file("jobs.job_project_build.zip"))
    with zipfile.ZipFile(one) as archive:
        assert archive.testzip() is None
        assert "jobs/job_project_build/default/attempt_0001/out/build/it's a program" in archive.namelist()
