"""tools/ddnet/ddnet.py refuses the wrong source, configuration or image, and never overlaps another run."""
from __future__ import annotations

import importlib.util
import json
import os
import re
from pathlib import Path
import subprocess
import tomllib
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[3]


@pytest.fixture
def ddnet(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("ddnet_under_test", ROOT / "tools/ddnet/ddnet.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "ROOT", tmp_path)
    monkeypatch.setattr(module, "STATE", tmp_path / "state")
    monkeypatch.setattr(module, "PROC", tmp_path / "proc")
    (tmp_path / "proc").mkdir()
    return module


def git(path: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", *args],
        cwd=path, check=True, text=True, stdout=subprocess.PIPE).stdout.strip()


def repository(path: Path) -> dict[str, str]:
    path.mkdir(parents=True)
    git(path, "init", "-q", "-b", "snapshot")
    (path / "a.cpp").write_text("int a;\n")
    git(path, "add", ".")
    git(path, "commit", "-q", "-m", "one")
    return {"commit": git(path, "rev-parse", "HEAD"), "tree": git(path, "rev-parse", "HEAD^{tree}")}


def test_the_pinned_checkout_is_accepted_and_every_deviation_is_refused(ddnet, tmp_path):
    path = tmp_path / "source"
    entry = repository(path)
    assert ddnet.verify_checkout(path, entry)["commits"] == 1

    with pytest.raises(SystemExit, match="is not at"):
        ddnet.verify_checkout(path, {**entry, "commit": "0" * 40})
    with pytest.raises(SystemExit, match="has tree"):
        ddnet.verify_checkout(path, {**entry, "tree": "0" * 40})
    (path / "extra.cpp").write_text("int b;\n")
    with pytest.raises(SystemExit, match="uncommitted changes"):
        ddnet.verify_checkout(path, entry)
    git(path, "add", ".")
    git(path, "commit", "-q", "-m", "later")
    git(path, "reset", "-q", "--hard", entry["commit"])
    with pytest.raises(SystemExit, match="not reachable from the snapshot"):
        ddnet.verify_checkout(path, entry)


def test_each_snapshot_has_complete_pins_and_its_own_checkout_image_and_configuration(ddnet):
    document = ddnet.snapshots()
    names = sorted(document["snapshots"])
    for name in names:
        entry = document["snapshots"][name]
        assert all(len(entry[key]) == 40 for key in ("commit", "tree", "libs_commit"))
    for owned in (ddnet.checkout_path, ddnet.image_tag, ddnet.config_path, ddnet.pins_path):
        assert len({owned(name) for name in names}) == len(names) == 2
    tag = ("jobs.job_project_build.settings.profiles.native", "tag")
    assert [ddnet.overrides(name, document["facts"])[tag] for name in names] == [ddnet.image_tag(n) for n in names]


def test_a_setting_changes_only_in_its_own_table_and_a_missing_one_stops_the_tool(ddnet):
    text = "[a]\nenabled = true # why\n[a.b]\nenabled = true\n"
    assert ddnet.replace_values(text, {("a", "enabled"): False}) == "[a]\nenabled = false\n[a.b]\nenabled = true\n"
    with pytest.raises(SystemExit, match=r"no \[c\]"):
        ddnet.replace_values(text, {("c", "enabled"): False})
    with pytest.raises(SystemExit, match="0 values named threads"):
        ddnet.replace_values(text, {("a", "threads"): 1})


def test_the_repository_configuration_still_accepts_every_override(ddnet, monkeypatch):
    monkeypatch.setattr(ddnet, "ROOT", ROOT)
    document = ddnet.snapshots()
    for name in sorted(document["snapshots"]):
        assert f"tag = {json.dumps(ddnet.image_tag(name))}" in ddnet.config_text(name, document)


@pytest.fixture
def written(ddnet, tmp_path, monkeypatch):
    """The path and text of the repository's own configuration for 20.2.1, ready to be loaded."""
    monkeypatch.setattr(ddnet, "ROOT", ROOT)
    path, pins, text = tmp_path / "ddnet.toml", tmp_path / "pins.toml", ddnet.config_text("20.2.1", ddnet.snapshots())
    path.write_text(text)
    pins.write_text(Path(os.environ["APPSEC_REVIEW_HOST_PINS"]).read_text().replace(
        "[images]\n", f'[images]\n"{ddnet.image_tag("20.2.1")}" = "sha256:{"0" * 64}"\n', 1))
    monkeypatch.setattr(ddnet, "config_path", lambda _: path)
    monkeypatch.setattr(ddnet, "pins_path", lambda _: pins)
    for variable in ("APPSEC_REVIEW_HOST_PINS", "PYTHONPATH", "PYTHONDONTWRITEBYTECODE"):
        monkeypatch.setenv(variable, "")  # so that what load() sets is undone
    monkeypatch.setattr(ddnet.sys, "path", [*ddnet.sys.path])
    monkeypatch.setattr(ddnet.sys, "dont_write_bytecode", True)
    return path, text


def test_a_lean_run_adds_only_lean_models_and_esbmc_to_the_facts_jobs(ddnet, written):
    facts, lean = ddnet.load("20.2.1"), ddnet.load("20.2.1", lean=True)
    order = ddnet.job_order(lean, (ddnet.LEAN_JOB, ddnet.PUBLICATION_JOB))
    assert sorted(order) == sorted([*facts.collection_graph, ddnet.LEAN_JOB, ddnet.ESBMC_JOB])
    assert order.index("job_cpp_compiled_analysis") < order.index(ddnet.LEAN_JOB) < order.index("job_codeql_analysis")
    assert order.index("job_codeql_analysis") < order.index(ddnet.ESBMC_JOB) < order.index(ddnet.PUBLICATION_JOB)
    assert lean.job(ddnet.LEAN_JOB).settings["target"] == "ddnet"


def test_a_lean_run_refuses_a_configuration_that_still_needs_a_model(ddnet, written):
    path, text = written
    header = "[jobs.job_inference_security_review.settings.models.triage]\n"
    assert header + "enabled = false\n" in text
    path.write_text(text.replace(header + "enabled = false\n", header))
    with pytest.raises(SystemExit, match="would still use a model"):
        ddnet.load("20.2.1", lean=True)


@pytest.mark.parametrize(("argv", "expected"), [
    (["/x/.venv/bin/python", "/x/.venv/bin/appsec-review", "--config", "c", "start", "--target", "t"], True),
    (["python", "-B", "-X", "utf8", "-m", "appsec_review.cli", "resume", "r"], True),
    (["python", "-B", "tools/ddnet/ddnet.py", "facts", "20.2.1"], True),
    (["python", "tools/ddnet/ddnet.py", "github-scan", "20.2.1"], True),
    (["python", "tools/ddnet/ddnet.py", "history", "20.2.1"], True),
    (["python", "tools/ddnet/ddnet.py", "job", "20.2.1", "job_project_build"], True),
    (["python", "tools/ddnet/ddnet.py", "lean", "20.2.1"], True),
    (["python", "tools/ddnet/ddnet.py", "facts", "20.2.1", "--check"], False),
    (["python", "tools/ddnet/ddnet.py", "github-scan", "20.2.1", "--build-only"], False),
    (["appsec-review", "logs", "r"], False),
    (["bash", "start"], False),
    (["bash", "queue.sh", "python", "tools/ddnet/ddnet.py", "history", "20.2.1"], False),
], ids=["start", "module-resume", "facts", "scan", "history", "job", "lean", "check", "build-only", "logs", "unrelated",
        "queued"])
def test_only_commands_that_start_work_count_as_an_active_run(ddnet, argv, expected):
    assert ddnet.starts_work(argv) is expected


def fake_ops(monkeypatch, outcome):
    class OpsError(RuntimeError):
        pass

    def guard(url, containers, force, action):
        assert (url, containers, force) == ("url", ["project"], False)
        if outcome:
            raise OpsError(outcome)
        return []

    monkeypatch.setitem(__import__("sys").modules, "ops", SimpleNamespace(
        OpsError=OpsError, guard_active_runs=guard, default_url=lambda: "url",
        deployment_project=lambda: "project", stack_containers=lambda project: [project]))


def test_active_reviews_combines_the_dagster_stack_and_other_processes(ddnet, tmp_path, monkeypatch):
    fake_ops(monkeypatch, None)
    assert ddnet.active_reviews() == []
    (tmp_path / "proc/999999991").mkdir()
    (tmp_path / "proc/999999991/cmdline").write_bytes(b"python\0-m\0appsec_review.cli\0start\0")
    (tmp_path / "proc/999999992").mkdir()  # a process that ended while it was being read
    fake_ops(monkeypatch, "cannot verify that no run is active")
    assert ddnet.active_reviews() == [
        "cannot verify that no run is active", "process 999999991: python -m appsec_review.cli start"]


@pytest.fixture
def ready(ddnet, tmp_path, monkeypatch):
    """A snapshot that is ready to start, with the run itself replaced by a recorder."""
    from appsec_review import cli

    started = []
    name = "20.2.1"
    document = ddnet.snapshots()
    monkeypatch.setattr(ddnet, "config_text", lambda *_: "current")
    ddnet.config_path(name).write_text("current")
    monkeypatch.setattr(ddnet, "load", lambda _, **__: SimpleNamespace(
        resolved_json=b"{}", collection_only=True, runtime=SimpleNamespace(runs_dir=tmp_path / "runs"), collection_graph={"job": ()}))
    monkeypatch.setattr(ddnet, "verify_checkout", lambda path, entry: {"commit": entry["commit"]})
    monkeypatch.setattr(ddnet, "unavailable_images", lambda _: [])
    monkeypatch.setattr(ddnet, "active_reviews", lambda: [])
    monkeypatch.setattr(cli, "main", lambda argv: started.append(argv) or 0)
    return SimpleNamespace(tool=ddnet, name=name, document=document, started=started)


def test_facts_starts_this_snapshot_as_a_collection_run(ready):
    assert ready.tool.facts(ready.name, ready.document, True) == 0 and ready.started == []
    assert ready.tool.facts(ready.name, ready.document, False) == 0
    [argv] = ready.started
    assert argv[1] == str(ready.tool.config_path(ready.name)) and argv[-1] == "--collection-only"
    assert argv[argv.index("--target") + 1] == str(ready.tool.checkout_path(ready.name))


def test_history_runs_only_the_jobs_it_needs_in_order_in_one_run(ready, monkeypatch):
    from appsec_review.config import load_config
    from appsec_review.runtime import launch, runner

    config, launched = load_config(ROOT / "appsec-review.toml", profile="dev", collection_only=True), []
    monkeypatch.setattr(ready.tool, "load", lambda _, **__: config)
    monkeypatch.setattr(runner, "JobRunner", lambda used: used)
    monkeypatch.setattr(launch, "launch_inputs", lambda job, *, target: target)
    monkeypatch.setattr(launch, "launch", lambda used, job, target, *, run_id: (
        launched.append((job.job_id, used is config, target, run_id))
        or {"run_id": "r1", "status": {"status": "SUCCEEDED"}}))

    assert ready.tool.facts(ready.name, ready.document, True, ready.tool.HISTORY_JOB) == 0 and launched == []
    assert ready.tool.facts(ready.name, ready.document, False, ready.tool.HISTORY_JOB) == 0
    assert ready.started == []
    target = ready.tool.checkout_path(ready.name)
    assert launched == [(job_id, True, target, None if index == 0 else "r1") for index, job_id in enumerate((
        "job_model_connectivity", "job_image_pin_verification", "job_target_acquisition", "job_review_intake",
        "job_target_catalog", "job_source_history_analysis"))]


@pytest.mark.parametrize("blocker", ["unavailable_images", "active_reviews"])
def test_facts_does_not_start_with_a_missing_image_or_beside_another_run(ready, monkeypatch, blocker):
    monkeypatch.setattr(ready.tool, blocker, lambda *_: ["blocked"])
    assert ready.tool.facts(ready.name, ready.document, True) == 1
    assert ready.tool.facts(ready.name, ready.document, False) == 1
    assert ready.started == []


def test_facts_refuses_a_configuration_written_before_the_repository_changed(ready):
    ready.tool.config_path(ready.name).write_text("older")
    with pytest.raises(SystemExit, match="out of date"):
        ready.tool.facts(ready.name, ready.document, False)
    assert ready.started == []


def test_the_github_scan_checks_its_source_and_yields_to_another_run(ddnet, tmp_path, monkeypatch):
    document = ddnet.snapshots()
    source = ddnet.STATE / "20.2.1/github-scan/source"
    entry = repository(source)
    (source / ".git/info/exclude").write_text("ddnet-libs\n")
    libs = repository(source / "ddnet-libs")
    snapshot = {**document["snapshots"]["20.2.1"], "commit": entry["commit"], "libs_commit": libs["commit"]}
    document["snapshots"]["20.2.1"] = snapshot
    containers, real = [], ddnet.run
    monkeypatch.setattr(ddnet, "run", lambda *argv, **options: (
        containers.append(argv) or "" if argv[0] == "docker" else real(*argv, **options)))

    ddnet.github_scan("20.2.1", document, True)
    assert len(containers) == 1 and ddnet.image_tag("20.2.1") in containers[0]

    monkeypatch.setattr(ddnet, "active_reviews", lambda: ["a run"])
    with pytest.raises(SystemExit, match="another run is active: a run"):
        ddnet.github_scan("20.2.1", document, False)
    snapshot["libs_commit"] = "0" * 40
    with pytest.raises(SystemExit, match="ddnet-libs is not a clean checkout"):
        ddnet.github_scan("20.2.1", document, True)
    snapshot["libs_commit"] = libs["commit"]
    (source / "a.cpp").write_text("changed\n")
    with pytest.raises(SystemExit, match="source is not a clean checkout"):
        ddnet.github_scan("20.2.1", document, True)
    assert len(containers) == 1


@pytest.mark.parametrize("suite, expected", [
    (None, ["cpp-code-scanning.qls", "cpp-security-extended.qls"]),
    ("default", ["cpp-code-scanning.qls"]),
    ("extended", ["cpp-security-extended.qls"]),
], ids=["both", "default", "extended"])
def test_the_github_scan_runs_only_the_named_suite(ddnet, monkeypatch, suite, expected):
    document, containers = scannable(ddnet, monkeypatch)

    ddnet.github_scan("20.2.1", document, False, suite)

    analyses = [line for line in containers[0][-1].splitlines() if "codeql database analyze" in line]
    assert [re.search(r"codeql-suites/(\S+)", line)[1] for line in analyses] == expected
    assert all("--sarif-add-snippets" in line for line in analyses)


def test_the_github_scan_queries_a_kept_database_only_if_it_is_complete_and_of_this_commit(ddnet, monkeypatch):
    document, containers = scannable(ddnet, monkeypatch)
    commit = document["snapshots"]["20.2.1"]["commit"]
    database = ddnet.STATE / "20.2.1/github-scan/database"
    for sha, state in ((None, None), ("0" * 40, "true"), (commit, "false")):
        if sha:
            database.mkdir(exist_ok=True)
            (database / "codeql-database.yml").write_text(
                f"creationMetadata:\n  sha: {sha}\n  cliVersion: 2.27.0\nfinalised: {state}\n")
        with pytest.raises(SystemExit, match="not a complete database"):
            ddnet.github_scan("20.2.1", document, False, "extended", True)
    assert containers == []

    (database / "codeql-database.yml").write_text(
        f"creationMetadata:\n  sha: {commit}\n  cliVersion: 2.27.0\nfinalised: true\n")
    ddnet.github_scan("20.2.1", document, False, "extended", True)

    steps = containers[0][-1]
    assert "database create" not in steps and "cpp-security-extended.qls" in steps
    assert 'test "$(codeql version --format=terse)" = 2.27.0' in steps


def scannable(ddnet, monkeypatch):
    """A clean checkout that may be scanned, and the containers that would have been started."""
    document = ddnet.snapshots()
    source = ddnet.STATE / "20.2.1/github-scan/source"
    entry = repository(source)
    (source / ".git/info/exclude").write_text("ddnet-libs\n")
    libs = repository(source / "ddnet-libs")
    document["snapshots"]["20.2.1"] = {
        **document["snapshots"]["20.2.1"], "commit": entry["commit"], "libs_commit": libs["commit"]}
    containers, real = [], ddnet.run
    monkeypatch.setattr(ddnet, "run", lambda *argv, **options: (
        containers.append(argv) or "" if argv[0] == "docker" else real(*argv, **options)))
    monkeypatch.setattr(ddnet, "active_reviews", lambda: [])
    monkeypatch.setattr(ddnet, "codeql_image", lambda name: "sha256:" + "a" * 64)
    return document, containers


def test_only_the_pinned_base_is_built_on_when_the_shared_tag_moves(ddnet, monkeypatch):
    kept = f"audit-buildenv-cpp:base-{ddnet.BASE_ID[7:19]}"
    installed = {ddnet.BASE: "sha256:moved", kept: ddnet.BASE_ID}
    monkeypatch.setattr(ddnet, "present", installed.__contains__)
    monkeypatch.setattr(ddnet, "image_id", installed.__getitem__)
    assert ddnet.base_tag() == kept
    installed[kept] = "sha256:other"
    with pytest.raises(SystemExit, match="no audit-buildenv-cpp tag holds the pinned base"):
        ddnet.base_tag()


@pytest.mark.parametrize("holds, accepted", [("sha256:snapshot", True), ("sha256:unknown", False)])
def test_a_moved_shared_tag_is_accepted_only_for_a_snapshot_image(ddnet, tmp_path, monkeypatch, holds, accepted):
    (tmp_path / "deploy/dagster").mkdir(parents=True)
    (tmp_path / "deploy/dagster/host-pins.toml").write_text(
        f'schema = "s"\npreinstalled_runtimes = []\n[images]\n"{ddnet.BASE}" = "{ddnet.BASE_ID}"\n'
        f'"{ddnet.CODEQL_SOURCE}" = "sha256:c"\n')
    installed = {ddnet.BASE: holds, ddnet.image_tag("20.2.1"): "sha256:snapshot",
                 ddnet.image_tag("2026-03-05"): "sha256:second"}
    monkeypatch.setattr(ddnet, "present", installed.__contains__)
    monkeypatch.setattr(ddnet, "image_id", installed.__getitem__)
    monkeypatch.setattr(ddnet, "config_text", lambda *_: "")
    ddnet.write_config("2026-03-05", ddnet.snapshots(), None)
    pins = tomllib.loads(ddnet.pins_path("2026-03-05").read_text())["images"]
    assert pins[ddnet.BASE] == (holds if accepted else ddnet.BASE_ID)
