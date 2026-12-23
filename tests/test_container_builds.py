from __future__ import annotations

import argparse
import hashlib
import io
import importlib.util
import json
import re
import shutil
import subprocess
import threading
import time
import tomllib
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[1]
BUILD_PATH = ROOT / "containers" / "build.py"
SPEC = importlib.util.spec_from_file_location("container_build", BUILD_PATH)
assert SPEC and SPEC.loader
container_build = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(container_build)


def _usable_bash() -> bool:
    executable = shutil.which("bash")
    if not executable:
        return False
    probe = subprocess.run([executable, "-lc", "exit 0"], capture_output=True, timeout=10)
    return probe.returncode == 0


def test_catalog_accounts_for_every_audited_image() -> None:
    catalog = container_build.load_catalog()
    assert container_build.validate(catalog) == []
    audited = [item for item in catalog["images"] if "legacy_class" in item]
    assert audited
    assert {item["state"] for item in audited} <= {"enabled", "deferred", "replaced", "retired"}


def test_catalog_validation_rejects_tool_runtime_policy_drift(monkeypatch, tmp_path: Path) -> None:
    catalog = container_build.load_catalog()
    relative = Path("containers/tools/clang-static-analysis/tool.toml")
    source = ROOT / relative
    drifted = tmp_path / "tool.toml"
    drifted.write_text(source.read_text(encoding="utf-8").replace(
        'memory = "1g"', 'memory = "2g"'), encoding="utf-8")
    original_safe_path = container_build.safe_path

    def safe_path(value):
        return drifted if Path(value) == relative else original_safe_path(value)

    monkeypatch.setattr(container_build, "safe_path", safe_path)
    assert "tool-clang-static-analysis: memory does not match central runtime policy" in (
        container_build.validate(catalog))


def test_container_docs_track_current_enabled_inventory() -> None:
    catalog = container_build.load_catalog()
    enabled = [item for item in catalog["images"] if item["state"] == "enabled"]
    counts = {kind: sum(item.get("kind") == kind for item in enabled)
              for kind in ("tool", "base", "buildenv")}
    readme = " ".join((ROOT / "containers" / "README.md").read_text(encoding="utf-8").split())
    migration = " ".join((ROOT / "docs" / "reviews" / "container-migration.md")
                         .read_text(encoding="utf-8").split())
    assert f"contains {len(enabled)} images: {counts['tool']} tool images" in readme
    assert f"{counts['tool']} enabled tool images plus {counts['base']} bases" in migration
    assert {item.get("kind") for item in enabled} == set(counts)


def test_dependency_order_puts_base_before_tool() -> None:
    catalog = container_build.load_catalog()
    order = container_build.dependency_order(["tool-gitleaks"], catalog)
    assert order == ["base-ubuntu", "tool-gitleaks"]


@pytest.fixture
def cbmc_smoke():
    path = ROOT / "containers" / "fixtures" / "cbmc" / "smoke.py"
    spec = importlib.util.spec_from_file_location("cbmc_smoke", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.parametrize("success", [True, False], ids=["safe", "counterexample"])
def test_cbmc_smoke_accepts_structured_verification_results(cbmc_smoke, success: bool) -> None:
    records = [
        {"result": [{"description": "cbmc fixture index bound",
                     "status": "SUCCESS" if success else "FAILURE",
                     "trace": [] if success else [{"stepType": "failure"}]}]},
        {"cProverStatus": "success" if success else "failure"},
    ]
    cbmc_smoke.check_result(
        subprocess.CompletedProcess(["cbmc"], 0 if success else 10, json.dumps(records), ""),
        success=success,
    )


@pytest.mark.parametrize("defect", ["exit", "terminal", "empty", "property", "trace"])
def test_cbmc_smoke_rejects_incomplete_or_inconsistent_results(cbmc_smoke, defect: str) -> None:
    success = defect != "trace"
    records = [
        {"result": [{"description": "cbmc fixture index bound",
                     "status": "SUCCESS" if success else "FAILURE", "trace": []}]},
        {"cProverStatus": "success" if success else "failure"},
    ]
    code = 0 if success else 10
    if defect == "exit":
        code = 6
    elif defect == "terminal":
        records[-1]["cProverStatus"] = "failure"
    elif defect == "empty":
        records[0]["result"] = []
    elif defect == "property":
        records[0]["result"][0]["status"] = "UNKNOWN"
    with pytest.raises(RuntimeError):
        cbmc_smoke.check_result(
            subprocess.CompletedProcess(["cbmc"], code, json.dumps(records), ""), success=success,
        )


@pytest.fixture
def esbmc_smoke():
    path = ROOT / "containers" / "fixtures" / "esbmc" / "smoke.py"
    spec = importlib.util.spec_from_file_location("esbmc_smoke", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_ESBMC_ROWS = {
    "safe": ("PASSED", "Access to object out of bounds"),
    "unsafe": ("FAILED", "Access to object out of bounds"),
    "incomplete": ("FAILED", "unwinding assertion loop 3"),
}
_ESBMC_STEPS = {"violations": [{"steps": [{"type": "violation"}]}]}


def _esbmc_output(expected: str, *, rows: bool = True, verdict: str | None = None, code: int | None = None):
    status, description = _ESBMC_ROWS[expected]
    row = f"  {status} [check_lookup.assertion.1]  line   9  {description}\n" if rows else ""
    word = verdict or ("SUCCESSFUL" if expected == "safe" else "FAILED")
    default = 0 if expected == "safe" else 1
    return subprocess.CompletedProcess(
        ["esbmc"], default if code is None else code, f"{row}\nVERIFICATION {word}\n", "")


@pytest.mark.parametrize("expected", ["safe", "unsafe", "incomplete"])
def test_esbmc_smoke_accepts_the_result_each_case_should_give(esbmc_smoke, expected: str) -> None:
    esbmc_smoke.check_result(_esbmc_output(expected), expected=expected, report=_ESBMC_STEPS)


@pytest.mark.parametrize("defect", ["exit", "verdict", "empty", "bound-as-bug", "bug-as-bound", "no-steps"])
def test_esbmc_smoke_rejects_incomplete_or_inconsistent_results(esbmc_smoke, defect: str) -> None:
    expected, completed, report = {
        "exit": ("safe", _esbmc_output("safe", code=6), None),
        "verdict": ("safe", _esbmc_output("safe", verdict="UNKNOWN"), None),
        "empty": ("safe", _esbmc_output("safe", rows=False), None),
        "bound-as-bug": ("unsafe", _esbmc_output("incomplete"), _ESBMC_STEPS),
        "bug-as-bound": ("incomplete", _esbmc_output("unsafe"), _ESBMC_STEPS),
        "no-steps": ("unsafe", _esbmc_output("unsafe"), {"violations": []}),
    }[defect]
    with pytest.raises(RuntimeError):
        esbmc_smoke.check_result(completed, expected=expected, report=report)


@pytest.fixture
def klee_smoke():
    path = ROOT / "containers" / "fixtures" / "klee" / "smoke.py"
    spec = importlib.util.spec_from_file_location("klee_smoke", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _klee_output(completed: int, partial: int, *, code: int = 0, summary: bool = True):
    text = (f"\nKLEE: done: total instructions = 90\nKLEE: done: completed paths = {completed}\n"
            f"KLEE: done: partially completed paths = {partial}\nKLEE: done: generated tests = 2\n")
    return subprocess.CompletedProcess(["klee"], code, "", text if summary else "")


_KLEE_ERROR = ["test000001.ktest", "test000002.ktest", "test000002.ptr.err"]
_KLEE_EARLY = ["test000001.ktest", "test000002.early", "test000002.ktest"]


@pytest.mark.parametrize("expected, partial, files, error", [
    ("safe", 0, ["test000001.ktest"], ""),
    ("unsafe", 1, _KLEE_ERROR, "ptr"),
    ("incomplete", 1, _KLEE_EARLY, ""),
])
def test_klee_smoke_accepts_the_result_each_case_should_give(klee_smoke, expected, partial, files, error) -> None:
    klee_smoke.check_result(_klee_output(1, partial), files, expected=expected, paths=1, error=error)


@pytest.mark.parametrize("defect", [
    "exit", "no-summary", "too-few-paths", "error-as-safe", "cut-short-as-safe", "error-as-incomplete",
    "no-error", "other-error", "no-input",
])
def test_klee_smoke_rejects_incomplete_or_inconsistent_results(klee_smoke, defect: str) -> None:
    clean = ["test000001.ktest"]
    completed, files, expected, error = {
        "exit": (_klee_output(1, 0, code=1), clean, "safe", ""),
        "no-summary": (_klee_output(1, 0, summary=False), clean, "safe", ""),
        "too-few-paths": (_klee_output(0, 0), clean, "safe", ""),
        "error-as-safe": (_klee_output(1, 1), _KLEE_ERROR, "safe", ""),
        "cut-short-as-safe": (_klee_output(1, 1), _KLEE_EARLY, "safe", ""),
        "error-as-incomplete": (_klee_output(1, 1), _KLEE_ERROR, "incomplete", ""),
        "no-error": (_klee_output(1, 0), clean, "unsafe", "ptr"),
        "other-error": (_klee_output(1, 1), _KLEE_ERROR, "unsafe", "overflow"),
        "no-input": (_klee_output(1, 1), ["test000002.ptr.err"], "unsafe", "ptr"),
    }[defect]
    with pytest.raises(RuntimeError):
        klee_smoke.check_result(completed, files, expected=expected, paths=1, error=error)


def test_android_buildenv_recipe_is_hash_locked_and_its_identity_is_host_owned() -> None:
    catalog = container_build.load_catalog()
    image = catalog["by_id"]["audit-buildenv-android"]
    assert image["kind"] == "buildenv"
    assert image["build_network"] == "default"
    assert "image_id" not in image
    lock_path = ROOT / image["assets_lock"]
    lock = json.loads(lock_path.read_text(encoding="utf-8"))
    assert {item["version"] for item in lock["artifacts"]} == {
        "8.9", "15859902", "35_r02", "35.0.0", "37.0.1"}
    assert all(len(item["sha256"]) == 64 and item["bytes"] > 0 for item in lock["artifacts"])
    assert all(item["signature_verification"]["status"] in {
        "verified", "not-performed", "not-published"} for item in lock["artifacts"])

    with (ROOT / "appsec-review.toml").open("rb") as stream:
        config = tomllib.load(stream)
    profile = config["jobs"]["job_project_build"]["settings"]["profiles"]["android"]
    assert profile == {"tag": image["tag"], "user": "10001:10001"}
    from appsec_review.config import load_config
    effective = load_config(ROOT / "appsec-review.toml")
    host_id = json.loads(effective.resolved_json)["configuration_host_pins"]["document"]["images"][image["tag"]]
    assert effective.job("job_project_build").settings["profiles"]["android"]["image_id"] == host_id


def test_continue_on_error_still_returns_failure(monkeypatch, tmp_path: Path) -> None:
    catalog = container_build.load_catalog()
    monkeypatch.setattr(container_build, "RUN_ROOT", tmp_path)

    def fake_build(item, run_dir, **_options):
        status = "failed" if item["id"] == "base-ubuntu" else "passed"
        return {"id": item["id"], "tag": item["tag"], "status": status,
                "duration_seconds": 0.01, "digest": None, "fetch_log": None,
                "build_log": None, **({"error": "fixture"} if status == "failed" else {})}

    monkeypatch.setattr(container_build, "build_one", fake_build)
    monkeypatch.setattr(container_build, "local_image_id", lambda tag: None)
    args = argparse.Namespace(ids=["tool-gitleaks", "base-python"], all=False,
                              jobs=2, continue_on_error=True)
    assert container_build.execute_build(args, catalog) == 1
    summary = json.loads(next(tmp_path.glob("*/summary.json")).read_text())
    by_id = {item["id"]: item for item in summary["results"]}
    assert by_id["base-ubuntu"]["status"] == "failed"
    assert by_id["tool-gitleaks"]["status"] == "blocked"
    assert by_id["base-python"]["status"] == "passed"


@pytest.mark.parametrize("family", ["native-toolchain", "java", "dotnet"])
def test_ubuntu_buildenv_snapshot_has_pinned_https_bootstrap(family: str) -> None:
    dockerfile = (ROOT / "containers" / "buildenv" / family / "Dockerfile").read_text()
    trust_source = _final_base(ROOT / "containers" / "bases" / "python" / "Dockerfile")
    bootstrap = (
        f"COPY --from={trust_source} /etc/ssl/certs/ca-certificates.crt "
        "/etc/ssl/certs/ca-certificates.crt"
    )
    assert "@sha256:" in trust_source
    assert bootstrap in dockerfile
    assert 'APT::Snapshot "20261015T070000Z";' in dockerfile
    assert "/etc/apt/apt.conf.d/50snapshot" in dockerfile
    assert dockerfile.index(bootstrap) < dockerfile.index("apt-get")
    assert "apt-get -o APT::Update::Error-Mode=any update" in dockerfile


def test_parallel_builds_never_exceed_jobs(monkeypatch, tmp_path: Path) -> None:
    catalog = container_build.load_catalog()
    monkeypatch.setattr(container_build, "RUN_ROOT", tmp_path)
    guard = threading.Lock()
    active = 0
    maximum = 0

    def fake_build(item, run_dir, **_options):
        nonlocal active, maximum
        with guard:
            active += 1
            maximum = max(maximum, active)
        time.sleep(0.05)
        with guard:
            active -= 1
        return {"id": item["id"], "tag": item["tag"], "status": "passed",
                "duration_seconds": 0.05, "digest": "sha256:fixture",
                "fetch_log": None, "build_log": None}

    monkeypatch.setattr(container_build, "build_one", fake_build)
    args = argparse.Namespace(ids=["base-ubuntu", "base-python", "base-php", "base-jre"],
                              all=False, jobs=2, continue_on_error=True)
    assert container_build.execute_build(args, catalog) == 0
    assert maximum == 2


def test_osv_functional_smoke_allows_the_runtime_user_to_write(monkeypatch, tmp_path: Path) -> None:
    feed = tmp_path / "data" / "feeds" / "osv"
    snapshot = feed / "snapshots" / "fixture"
    (snapshot / "sources").mkdir(parents=True)
    data = b"fixture database"
    (snapshot / "sources" / "PyPI.zip").write_bytes(data)
    (snapshot / "manifest.json").write_text(json.dumps({
        "files": {"sources/PyPI.zip": {
            "size_bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
        }},
    }))
    (feed / "current.json").write_text(json.dumps({"snapshot_id": "fixture"}))
    monkeypatch.setattr(container_build, "ROOT", tmp_path)
    monkeypatch.setattr(container_build, "RUN_ROOT", tmp_path / "runs")
    monkeypatch.setattr(container_build, "runtime_args", lambda policy: ["docker", "run"])

    def run(argv, **kwargs):
        mount = next(value for value in argv if value.endswith(",dst=/scratch"))
        output = Path(mount.split("src=", 1)[1].split(",dst=", 1)[0])
        assert output.stat().st_mode & 0o002
        (output / "result.json").write_text('{"package": "django"}')
        return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

    monkeypatch.setattr(container_build.subprocess, "run", run)
    catalog = {"by_id": {"tool-osv-scanner": {"tag": "fixture/osv"}}}
    assert container_build.functional_smoke(
        ["tool-osv-scanner"], catalog, {"timeout_seconds": 10},
    ) == 0


@pytest.mark.skipif(not _usable_bash() or not shutil.which("pwsh"),
                    reason="Bash and PowerShell are both required for launcher parity")
def test_bash_and_powershell_selection_parity() -> None:
    ids = ["tool-gitleaks", "tool-semgrep"]
    bash = subprocess.run(["bash", "containers/build-all.sh",
                           "list", "--json", *ids], cwd=ROOT, capture_output=True,
                          text=True, check=True)
    powershell = subprocess.run(["pwsh", "-NoProfile", "-File",
                                 str(ROOT / "containers" / "build-all.ps1"),
                                 "list", "--json", *ids], cwd=ROOT, capture_output=True,
                                text=True, check=True)
    assert json.loads(bash.stdout) == json.loads(powershell.stdout)


def test_named_build_contexts_are_validated_and_passed_to_docker(monkeypatch, tmp_path: Path) -> None:
    catalog = container_build.load_catalog()
    item = dict(catalog["by_id"]["tool-joern"])
    assert item["build_contexts"] == {"shared": "containers/tools/shared"}
    catalog["by_id"]["tool-joern"] = catalog["images"][[i["id"] for i in catalog["images"]].index(
        "tool-joern")] = {**item, "build_contexts": {"shared": "../outside"}}
    assert any("tool-joern" in error and "escapes" in error for error in container_build.validate(catalog))

    calls = []
    monkeypatch.setattr(container_build, "fetch_one", lambda item, log: None)
    monkeypatch.setattr(container_build, "local_image_id", lambda tag: None)
    monkeypatch.setattr(container_build, "run_logged", lambda argv, log, timeout: calls.append(argv) or
                        subprocess.CompletedProcess(argv, 1))
    container_build.build_one(item, tmp_path)
    (argv,) = calls
    assert argv[argv.index("--build-context") + 1] == (
        "shared=" + str(container_build.safe_path("containers/tools/shared")))
    assert "--network=none" in argv


def test_build_timeout_is_passed_to_each_image_and_bounded(monkeypatch, tmp_path: Path) -> None:
    catalog = container_build.load_catalog()
    monkeypatch.setattr(container_build, "RUN_ROOT", tmp_path)
    seen = []

    def fake_build(item, run_dir, *, timeout_seconds, **_options):
        seen.append(timeout_seconds)
        return {"id": item["id"], "tag": item["tag"], "status": "passed", "duration_seconds": 0.01,
                "digest": "sha256:fixture", "fetch_log": None, "build_log": None}

    monkeypatch.setattr(container_build, "build_one", fake_build)
    args = container_build.parser().parse_args(["build", "base-ubuntu", "--timeout-seconds", "120"])
    assert container_build.execute_build(args, catalog) == 0
    assert seen == [120]
    assert json.loads(next(tmp_path.glob("*/summary.json")).read_text())["timeout_seconds"] == 120
    with pytest.raises(ValueError, match="build timeout"):
        container_build.execute_build(container_build.parser().parse_args(
            ["build", "base-ubuntu", "--timeout-seconds", "5"]), catalog)


def test_a_docker_build_timeout_is_a_failed_image(monkeypatch, tmp_path: Path) -> None:
    item = container_build.load_catalog()["by_id"]["base-ubuntu"]
    monkeypatch.setattr(container_build, "fetch_one", lambda item, log: None)
    monkeypatch.setattr(container_build, "local_image_id", lambda tag: None)

    def expire(argv, log, timeout):
        raise subprocess.TimeoutExpired(argv, timeout)

    monkeypatch.setattr(container_build, "run_logged", expire)
    result = container_build.build_one(item, tmp_path, timeout_seconds=60)
    assert result["status"] == "failed" and result["error"] == "docker build timed out after 60 seconds"


def _final_base(dockerfile: Path) -> str:
    """Resolve the final stage's base image through named build stages."""
    stages: dict[str, str] = {}
    base = ""
    for line in dockerfile.read_text(encoding="utf-8").splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0].upper() == "FROM":
            image = parts[1]
            base = stages.get(image, image)
            if len(parts) >= 4 and parts[2].upper() == "AS":
                stages[parts[3]] = base
    return base


def test_tool_manifest_dependency_names_the_dockerfile_final_base() -> None:
    mismatches = {}
    for manifest in sorted((ROOT / "containers" / "tools").glob("*/tool.toml")):
        dockerfile = manifest.parent / "Dockerfile"
        dependency = tomllib.loads(manifest.read_text(encoding="utf-8")).get("dependency")
        if dependency is None or not dockerfile.is_file():
            continue
        if _final_base(dockerfile) != dependency:
            mismatches[manifest.parent.name] = (dependency, _final_base(dockerfile))
    assert mismatches == {}


BUILDKIT_LOG = """\
#1 [internal] load build definition from Dockerfile
#1 transferring dockerfile: 1.20kB done
#1 DONE 0.0s

#2 [internal] load metadata for ubuntu:24.04@sha256:008173c23f95b170204355c12626cb5a965d779a7e1283b09e9cffbb1bf33ca3
#2 DONE 0.0s

#3 [unpack 1/3] FROM ubuntu:24.04@sha256:008173c23f95b170204355c12626cb5a965d779a7e1283b09e9cffbb1bf33ca3
#3 CACHED

#4 [unpack 2/3] COPY downloads/gitleaks.tar.gz /tmp/asset
#4 DONE 0.3s

#5 [unpack 3/3] RUN mkdir -p /opt/tool/bin && tar -xzf /tmp/asset -C /opt/tool/bin gitleaks
#5 1.204 extracting
#5 DONE 12.5s

#6 [stage-1 2/3] COPY --from=unpack /opt/tool/bin/gitleaks /opt/tool/bin/gitleaks
#6 CACHED

#7 [stage-1 3/3] RUN /opt/tool/bin/gitleaks version 2>&1 | grep -F "8.21.2"
#7 0.412 v8.21.2
#7 DONE 0.6s

#8 exporting to image
#8 exporting layers done
#8 DONE 0.4s
"""


def test_buildkit_log_telemetry_counts_cached_and_executed_steps() -> None:
    steps = container_build.parse_buildkit_log(BUILDKIT_LOG)
    assert steps["steps"] == 8 and steps["cached_steps"] == 2 and steps["executed_steps"] == 6
    assert steps["errored_steps"] == 0 and steps["unfinished_steps"] == 0
    assert steps["executed_seconds"] == 13.8
    assert steps["slowest_step"] == {"step": "[unpack 3/3] RUN mkdir -p /opt/tool/bin && tar -xzf /tmp/asset -C /opt/tool/bin gitleaks",
                                     "seconds": 12.5}
    truncated = BUILDKIT_LOG.split("#7 DONE")[0]  # a build that timed out inside step 7
    assert container_build.parse_buildkit_log(truncated)["unfinished_steps"] == 1  # #7 never closes
    assert container_build.parse_buildkit_log("not a buildkit log\n") == {
        "steps": 0, "cached_steps": 0, "executed_steps": 0, "errored_steps": 0, "unfinished_steps": 0,
        "executed_seconds": 0.0, "slowest_step": None}


def test_build_one_records_fetch_and_build_timings_steps_and_image_size(monkeypatch, tmp_path: Path) -> None:
    item = container_build.load_catalog()["by_id"]["tool-gitleaks"]
    monkeypatch.setattr(container_build, "fetch_one", lambda item, log: {"current": 1, "fetched": 0, "bytes": 1000})

    def build(argv, log, timeout):
        assert "--progress=plain" in argv
        # Deterministic exports: a cache-hit rebuild must yield the same image ID (HAL5000, Docker 29).
        assert "--provenance=false" in argv and "--sbom=false" in argv
        log.parent.mkdir(parents=True, exist_ok=True)
        log.write_text(BUILDKIT_LOG, encoding="utf-8")
        return subprocess.CompletedProcess(argv, 0)

    def inspect(argv, **kwargs):
        assert argv[-1] == "{{.Id}} {{.Size}}"
        return subprocess.CompletedProcess(argv, 0, stdout="sha256:" + "ab" * 32 + " 123456789\n", stderr="")

    monkeypatch.setattr(container_build, "run_logged", build)
    monkeypatch.setattr(container_build, "local_image_id", lambda tag: None)
    monkeypatch.setattr(container_build.subprocess, "run", inspect)
    result = container_build.build_one(item, tmp_path, timeout_seconds=60)
    assert result["status"] == "passed" and result["digest"] == "sha256:" + "ab" * 32
    assert result["size_bytes"] == 123456789 and result["assets"] == {"current": 1, "fetched": 0, "bytes": 1000}
    assert result["steps"]["cached_steps"] == 2 and result["steps"]["executed_steps"] == 6
    assert 0 <= result["fetch_seconds"] <= result["duration_seconds"]
    assert 0 <= result["build_seconds"] <= result["duration_seconds"]


def _fake_results(durations: dict[str, float], statuses: dict[str, str] | None = None) -> list[dict]:
    statuses = statuses or {}
    return [{"id": image_id, "tag": f"appsec-review/{image_id}", "status": statuses.get(image_id, "passed"),
             "duration_seconds": seconds, "build_seconds": seconds * 0.9, "fetch_seconds": seconds * 0.1,
             "digest": "sha256:fixture", "fetch_log": None, "build_log": None, "size_bytes": 1_000_000,
             "assets": {"current": 1, "fetched": 1, "bytes": 10},
             "steps": {"steps": 4, "cached_steps": 1, "executed_steps": 3, "errored_steps": 0,
                       "unfinished_steps": 0, "executed_seconds": seconds, "slowest_step": None}}
            for image_id, seconds in durations.items()]


def test_build_metrics_find_the_dependency_critical_path_not_the_slowest_image() -> None:
    catalog = container_build.load_catalog()
    # base-ubuntu -> buildenv-native-toolchain -> audit-buildenv-cpp is a chain of 10 + 100 + 50 = 160 s;
    # tool-svf alone takes 150 s but its chain (tool-native-cpp 5 s) is shorter.
    summary = {"results": _fake_results({"base-ubuntu": 10, "buildenv-native-toolchain": 100,
                                          "audit-buildenv-cpp": 50, "tool-native-cpp": 5, "tool-svf": 150,
                                          "base-python": 3, "tool-zizmor": 2})}
    metrics = container_build.build_metrics(summary, catalog)
    assert metrics["critical_path"] == {"seconds": 160.0, "images": ["base-ubuntu", "buildenv-native-toolchain", "audit-buildenv-cpp"]}
    assert metrics["slowest"][0] == {"id": "tool-svf", "seconds": 150.0, "status": "passed"}
    assert metrics["images"] == 7 and metrics["by_status"] == {"passed": 7}
    assert metrics["cached_steps"] == 7 and metrics["executed_steps"] == 21
    assert metrics["assets_fetched"] == 7 and metrics["size_bytes"] == 7_000_000
    assert metrics["build_seconds"] == round(320 * 0.9, 3)


def test_execute_build_writes_schema_2_summary_with_metrics_and_prints_the_report(monkeypatch, tmp_path: Path, capsys) -> None:
    catalog = container_build.load_catalog()
    monkeypatch.setattr(container_build, "RUN_ROOT", tmp_path)

    def fake_build(item, run_dir, **_options):
        return _fake_results({item["id"]: 1.5})[0]

    monkeypatch.setattr(container_build, "build_one", fake_build)
    monkeypatch.setattr(container_build, "local_image_id", lambda tag: None)
    args = argparse.Namespace(ids=["tool-gitleaks"], all=False, jobs=2, continue_on_error=False)
    assert container_build.execute_build(args, catalog) == 0
    summary = json.loads(next(tmp_path.glob("*/summary.json")).read_text())
    assert summary["schema"] == "appsec-review/container-build-summary/2"
    assert summary["metrics"]["critical_path"]["images"] == ["base-ubuntu", "tool-gitleaks"]
    assert summary["wall_seconds"] >= 0 and summary["started_at"].endswith("+00:00")
    out = capsys.readouterr().out
    assert "critical path 3.0s: base-ubuntu -> tool-gitleaks" in out
    assert re.search(r"^PASSED\s+1\.5\s+0\.2\s+1c/3x\s+1MB\s+tool-gitleaks$", out, re.M)
    # `report` re-reads the summary; a schema-1 summary gets metrics computed on the fly.
    code = container_build.main(["report", str(next(tmp_path.glob("*/summary.json"))), "--json"])
    assert code == 0 and json.loads(capsys.readouterr().out)["images"] == 2
    old = {"schema": "appsec-review/container-build-summary/1", "results": _fake_results({"base-ubuntu": 2})}
    (tmp_path / "old.json").write_text(json.dumps(old), encoding="utf-8")
    assert container_build.main(["report", str(tmp_path / "old.json")]) == 0
    assert "critical path 2.0s: base-ubuntu" in capsys.readouterr().out
    # A newer non-build summary beside it (smoke, security, query packs) is never mistaken for the latest build.
    later = tmp_path / "99999999T999999Z-1" / "summary.json"
    later.parent.mkdir()
    later.write_text(json.dumps({"schema": "appsec-review/container-security-summary/1", "results": []}), encoding="utf-8")
    (tmp_path / "99999999T999999Z-2").mkdir()
    (tmp_path / "99999999T999999Z-2" / "summary.json").write_text(json.dumps({"schema": "other/1"}), encoding="utf-8")
    assert container_build.main(["report", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["images"] == 2
    assert container_build.main(["report", str(later)]) == 2
    assert "not a container build summary" in capsys.readouterr().err


BUILD_DRIVERS = {"autoconf": "2.71", "automake": "1.16.5", "cmake": "3.28.3", "libtool": "2.4.7",
                 "libtool-bin": "2.4.7",  # Debian ships the `libtool` program apart from libtoolize
                 "meson": "1.3.2", "ninja-build": "1.11.1", "pkg-config": "1.8.1"}


def test_build_drivers_live_in_the_shared_toolchain_and_nowhere_else() -> None:
    """T-058: one pinned set of build drivers for every family that builds FROM the toolchain."""
    toolchain = ROOT / "containers" / "buildenv" / "native-toolchain"
    pins = dict(line.split("=", 1) for line in (toolchain / "packages.lock").read_text(encoding="utf-8").splitlines()
                if line and not line.startswith("#"))
    for package, version in BUILD_DRIVERS.items():
        assert package in pins, package
        upstream = pins[package].split(":", 1)[-1] if ":" in pins[package] else pins[package]  # drop the epoch
        assert upstream.startswith(version), (package, pins[package])
    probes = (toolchain / "check-toolchain.sh").read_text(encoding="utf-8")
    for probe in ("cmake --version", "ninja --version", "meson --version", "autoconf --version",
                  "automake --version", "libtool --version"):
        assert probe in probes
    assert "Bazel" in (toolchain / "packages.lock").read_text(encoding="utf-8"), "the lock records why Bazel is absent"
    for family in ("cpp", "go", "php", "python", "rust-wasm", "typescript"):
        dockerfile = (toolchain.parent / family / "Dockerfile").read_text(encoding="utf-8")
        installs = " ".join(line for line in dockerfile.splitlines() if not line.lstrip().startswith("#"))
        for package in BUILD_DRIVERS:
            assert f" {package}=" not in installs, f"{family} re-installs {package}, which the toolchain carries"
    catalog = container_build.load_catalog()["by_id"]
    assert "cmake version 3.28.3" in catalog["buildenv-native-toolchain"]["probe_expect"]
    assert "1.3.2" in catalog["buildenv-native-toolchain"]["probe_expect"]


def _lock_with_local_tar(context: Path, payload: bytes) -> dict:
    return {"artifacts": [{"name": "debs.tar", "url": "https://archive.ubuntu.com/ubuntu/", "path": "downloads/debs.tar",
                           "sha256": hashlib.sha256(payload).hexdigest(), "bytes": len(payload)}]}


def test_host_local_assets_are_acquired_by_the_catalog_helper_then_verified(tmp_path: Path, monkeypatch) -> None:
    """An archive-root URL is not fetchable: the lock pins bytes a host-side helper produces (native-cpp, latex)."""
    context = tmp_path / "ctx"
    context.mkdir()
    payload = b"deterministic deb closure"
    (tmp_path / "assets.lock.json").write_text(json.dumps(_lock_with_local_tar(context, payload)), encoding="utf-8")
    (tmp_path / "acquire.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(container_build, "safe_path", lambda rel: tmp_path / rel if not str(rel).startswith("/") else Path(rel))
    item = {"id": "tool-x", "context": "ctx", "assets_lock": "assets.lock.json", "acquire": "acquire.sh"}
    calls = []

    def fake_runner(argv, **kwargs):
        calls.append(argv)
        (context / "downloads").mkdir(exist_ok=True)
        (context / "downloads" / "debs.tar").write_bytes(payload)   # the helper writes the pinned bytes
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(container_build.subprocess, "run", fake_runner)
    log = io.StringIO()
    counts = container_build.fetch_one(item, log)
    assert counts == {"current": 0, "fetched": 0, "acquired": 1, "bytes": len(payload)}
    assert calls and calls[0][0] == "bash" and calls[0][1].endswith("acquire.sh")
    assert "ACQUIRE tool-x acquire.sh (stale: downloads/debs.tar)" in log.getvalue()
    # Second time: current, no acquisition, no download attempted (the URL is an archive root).
    calls.clear()
    counts = container_build.fetch_one(item, io.StringIO())
    assert counts["current"] == 1 and counts["acquired"] == 0 and calls == []


def test_a_local_file_the_lock_no_longer_matches_is_removed_before_the_helper_runs(tmp_path: Path, monkeypatch) -> None:
    """WSOLLERS1 after the tool-svf re-lock: the helper only produces missing files, so the stale tar stayed."""
    context = tmp_path / "ctx"
    (context / "downloads").mkdir(parents=True)
    payload = b"closure under the new lock"
    (context / "downloads" / "debs.tar").write_bytes(b"closure under the old lock")
    (tmp_path / "assets.lock.json").write_text(json.dumps(_lock_with_local_tar(context, payload)), encoding="utf-8")
    (tmp_path / "acquire.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(container_build, "safe_path", lambda rel: tmp_path / rel if not str(rel).startswith("/") else Path(rel))
    seen = {}

    def fake_runner(argv, **kwargs):
        seen["present_when_run"] = (context / "downloads" / "debs.tar").exists()
        (context / "downloads" / "debs.tar").write_bytes(payload)
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(container_build.subprocess, "run", fake_runner)
    item = {"id": "tool-x", "context": "ctx", "assets_lock": "assets.lock.json", "acquire": "acquire.sh"}
    log = io.StringIO()
    assert container_build.fetch_one(item, log)["acquired"] == 1
    assert seen["present_when_run"] is False
    assert "REMOVE downloads/debs.tar (does not match the lock)" in log.getvalue()


def test_an_acquisition_helper_that_produces_other_bytes_is_a_relock_not_a_pass(tmp_path: Path, monkeypatch) -> None:
    context = tmp_path / "ctx"
    context.mkdir()
    (tmp_path / "assets.lock.json").write_text(json.dumps(_lock_with_local_tar(context, b"pinned")), encoding="utf-8")
    (tmp_path / "acquire.sh").write_text("#!/bin/sh\n", encoding="utf-8")
    monkeypatch.setattr(container_build, "safe_path", lambda rel: tmp_path / rel if not str(rel).startswith("/") else Path(rel))

    def fake_runner(argv, **kwargs):
        (context / "downloads").mkdir(exist_ok=True)
        (context / "downloads" / "debs.tar").write_bytes(b"the archive moved")
        return subprocess.CompletedProcess(argv, 0)

    monkeypatch.setattr(container_build.subprocess, "run", fake_runner)
    item = {"id": "tool-x", "context": "ctx", "assets_lock": "assets.lock.json", "acquire": "acquire.sh"}
    with pytest.raises(RuntimeError, match="do not match the lock.*re-locking is a reviewed edit"):
        container_build.fetch_one(item, io.StringIO())
    with pytest.raises(RuntimeError, match="declares no `acquire` helper"):
        container_build.fetch_one({**item, "acquire": None}, io.StringIO())


def test_the_tree_sitter_lock_names_its_wheels_and_grammars_as_local_files() -> None:
    lock = json.loads((ROOT / "containers" / "tools" / "tree-sitter" / "assets.lock.json").read_text(encoding="utf-8"))
    files = container_build.locked_local_files(lock)
    paths = [f[0] for f in files]
    assert sum(p.startswith("downloads/wheels/") and p.endswith(".whl") for p in paths) == 2
    assert sum(p.startswith("downloads/parsers-linux/") and p.endswith(".so") for p in paths) == len(lock["grammars"]) == 15
    catalog = container_build.load_catalog()["by_id"]
    for image in ("tool-tree-sitter", "tool-native-cpp", "tool-report-latex", "tool-svf"):
        helper = ROOT / catalog[image]["acquire"]
        assert helper.is_file() and helper.stat().st_mode & 0o111, image


def test_selected_ids_skips_manual_images_on_all_unless_include_manual() -> None:
    catalog = container_build.load_catalog()
    default_all = set(
        container_build.selected_ids(
            container_build.parser().parse_args(["build", "--all"]), catalog
        )
    )
    with_manual = set(
        container_build.selected_ids(
            container_build.parser().parse_args(["build", "--all", "--include-manual"]), catalog
        )
    )
    manual_enabled = {
        item["id"]
        for item in catalog["images"]
        if item.get("state") == "enabled" and item.get("manual") and item["architectures"] == ["linux/amd64"]
    }
    assert {"tool-esbmc", "tool-klee", "tool-report-latex", "tool-svf", "tool-joern"} <= manual_enabled
    assert default_all.isdisjoint(manual_enabled)
    assert with_manual - default_all == manual_enabled
    assert "audit-buildenv-msvc" not in with_manual
    with pytest.raises(ValueError, match="requires Windows provisioning"):
        container_build.selected_ids(
            container_build.parser().parse_args(["build", "audit-buildenv-msvc"]), catalog)
    explicit = container_build.selected_ids(
        container_build.parser().parse_args(["build", "tool-svf"]), catalog
    )
    assert explicit == ["tool-svf"]


class FakeDocker:
    """Tags and images as the containerd image store keeps them: an image that loses its last tag is gone."""

    def __init__(self, monkeypatch, tmp_path: Path) -> None:
        self.catalog = container_build.load_catalog()
        self.tags: dict[str, str] = {}
        self.built: list[str] = []
        self.pins = tmp_path / "host-pins.toml"
        self.monkeypatch, self.runs = monkeypatch, tmp_path / "runs"
        monkeypatch.setenv("APPSEC_REVIEW_HOST_PINS", str(self.pins))
        monkeypatch.setattr(container_build, "fetch_one", lambda item, log: {})
        monkeypatch.setattr(container_build, "run_logged", self.build)
        monkeypatch.setattr(container_build.subprocess, "run", self.run)

    def tag(self, image_id: str) -> str:
        return self.catalog["by_id"][image_id]["tag"]

    def pin(self, *image_ids: str) -> None:
        rows = [f"{json.dumps(self.tag(image_id))} = {json.dumps(self.tags[self.tag(image_id)])}" for image_id in image_ids]
        self.pins.write_text("\n".join(['schema = "appsec-review/host-pins/1"', "[images]", *rows]), encoding="utf-8")

    def build(self, argv, log, timeout):
        tag = argv[argv.index("--tag") + 1]
        image_id = next(item["id"] for item in self.catalog["images"]
                        if item.get("tag") == tag.removesuffix("-candidate"))
        self.built.append(image_id)
        self.tags[tag] = self.recipe(image_id)
        return subprocess.CompletedProcess(argv, 0)

    @staticmethod
    def recipe(image_id: str) -> str:
        return "sha256:" + hashlib.sha256(image_id.encode()).hexdigest()

    def run(self, argv, **_options):
        match argv[1:]:
            case ["image", "ls", *_, reference]:
                out = self.tags.get(reference.removeprefix("reference="), "")
            case ["image", "inspect", tag, *_]:
                out = f"{self.tags[tag]} 1000"
            case ["tag", image, tag]:
                assert image in self.tags.values(), f"{image} is gone"
                self.tags[tag], out = image, ""
            case ["image", "rm", tag]:
                out = self.tags.pop(tag)
        return subprocess.CompletedProcess(argv, 0, stdout=out, stderr="")

    def execute(self, *argv: str) -> int:
        self.monkeypatch.setattr(container_build, "RUN_ROOT", self.runs / str(len(list(self.runs.glob("*")))))
        return container_build.execute_build(container_build.parser().parse_args(["build", *argv]), self.catalog)


def test_a_build_uses_existing_dependencies_and_builds_missing_ones(monkeypatch, tmp_path: Path) -> None:
    docker = FakeDocker(monkeypatch, tmp_path)
    assert docker.execute("audit-buildenv-cpp") == 0
    assert docker.built == ["base-ubuntu", "buildenv-native-toolchain", "audit-buildenv-cpp"]
    docker.built.clear()
    del docker.tags[docker.tag("base-ubuntu")]
    assert docker.execute("audit-buildenv-cpp") == 0
    assert docker.built == ["audit-buildenv-cpp"]
    docker.built.clear()
    assert docker.execute("audit-buildenv-cpp", "--rebuild-dependencies") == 0
    assert docker.built == ["base-ubuntu", "buildenv-native-toolchain", "audit-buildenv-cpp"]


@pytest.mark.parametrize(("pins", "options", "moves"), [
    (["base-ubuntu"], [], False),
    (["base-ubuntu"], ["--replace-pinned", "base-ubuntu"], True),
    (["base-python"], [], True),
    (None, [], False),
    (None, ["--replace-pinned", "base-python,base-ubuntu"], True),
], ids=["pinned", "pinned-allowed", "not-pinned", "no-pins", "no-pins-allowed"])
def test_a_shared_tag_moves_only_when_it_may_and_the_old_image_stays(
        monkeypatch, tmp_path: Path, capsys, pins, options, moves) -> None:
    docker = FakeDocker(monkeypatch, tmp_path)
    tag, old, new = docker.tag("base-ubuntu"), "sha256:" + "ab" * 32, docker.recipe("base-ubuntu")
    docker.tags = {tag: old, docker.tag("base-python"): docker.recipe("base-python")}
    if pins is not None:
        docker.pin(*pins)
    assert docker.execute("base-ubuntu", "base-python", *options) == (0 if moves else 1)
    expected = {tag: new, f"{tag}-replaced-{'ab' * 6}": old} if moves else {tag: old, f"{tag}-candidate": new}
    assert docker.tags == {**expected, docker.tag("base-python"): docker.recipe("base-python")}
    report = capsys.readouterr().out
    assert ("--replace-pinned base-ubuntu" in report) is not moves
    assert (f"{tag}-replaced-" in report) is moves


def test_an_image_that_only_the_failing_docker_hides_is_not_rebuilt(monkeypatch, tmp_path: Path) -> None:
    docker = FakeDocker(monkeypatch, tmp_path)
    monkeypatch.setattr(container_build.subprocess, "run", lambda argv, **_options: subprocess.CompletedProcess(
        argv, 1, stdout="", stderr="Cannot connect to the Docker daemon"))
    with pytest.raises(RuntimeError, match="Cannot connect"):
        docker.execute("tool-gitleaks")
    assert docker.execute("base-ubuntu") == 1
    assert not docker.built


def test_a_replacement_that_the_command_does_not_build_is_refused(monkeypatch, tmp_path: Path) -> None:
    docker = FakeDocker(monkeypatch, tmp_path)
    docker.tags[docker.tag("base-ubuntu")] = "sha256:" + "ab" * 32
    with pytest.raises(ValueError, match="does not build: base-ubuntu"):
        docker.execute("tool-gitleaks", "--replace-pinned", "base-ubuntu")
    assert not docker.built
