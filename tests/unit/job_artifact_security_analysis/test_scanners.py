"""Unit tests for scanners.py: bounded JSON/XML parsers, adapters, and ContainerScannerRunner."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review import blint_report
from appsec_review.container_runtime import ContainerExecutor
from appsec_review.jobs.job_artifact_security_analysis import scanners as scanners_module
from appsec_review.jobs.job_artifact_security_analysis.scanners import (
    ADAPTERS,
    INSTALLER_RECORD_PRESENTATION,
    ContainerScannerRunner,
    ScannerAdapter,
    _bounded,
    _execution_token,
    native_result_count,
    parse_json,
    parse_spotbugs,
    scanner_input,
)

from .support import RECORD_METADATA, ROOT, _installed_rows


@pytest.mark.parametrize(("timeout", "limit"), [(1, 8), (10000, 100000000)],
                         ids=["narrower", "catalog-ceiling"])
def test_runner_applies_job_execution_bounds_without_widening_catalog(tmp_path, monkeypatch, timeout, limit):
    runner = ContainerScannerRunner(ROOT, tmp_path, tmp_path / "scratch")
    runner.parser_input_limit_bytes = 32
    monkeypatch.setattr(runner, "identity", lambda *args: {"scanner": "tool-syft"})
    original = runner.catalog.tool("tool-syft")

    class Captured(Exception):
        pass

    def execute(executor, request):
        effective = executor.catalog.tool(request.tool_id)
        assert effective.timeout_seconds == min(timeout, original.timeout_seconds)
        assert effective.output_bytes == min(limit, original.output_bytes)
        assert request.file_size_limit_bytes == 32
        assert runner.catalog.tool("tool-syft") == original
        raise Captured

    monkeypatch.setattr(ContainerExecutor, "execute", execute)
    with pytest.raises(Captured):
        runner("syft", tmp_path / "input", {"canonical_identity": "fixture:input"}, timeout, limit)


def test_real_executor_enforces_job_timeout_retention_and_file_limit_argv(tmp_path):
    from appsec_review.container_runtime.executor import CommandOutcome
    from appsec_review.storage import file_sha256

    run_root = tmp_path / "run"
    source = run_root / "inputs" / "app"
    source.parent.mkdir(parents=True)
    source.write_bytes(b"fixture artifact")
    scanner = ContainerScannerRunner(ROOT, run_root, run_root / "scratch")
    scanner.parser_input_limit_bytes = 32
    image = "sha256:" + "1" * 64
    stdout, stderr = b"stdout beyond retention", b"stderr beyond retention"
    payload = b'{"artifacts":[]}'
    launches, verifications = [], []

    def run_process(argv, timeout):
        if tuple(argv[:3]) == ("docker", "image", "inspect"):
            return CommandOutcome(0, image.encode(), b"")
        assert tuple(argv[:2]) == ("docker", "run"), "unexpected external command"
        launches.append((tuple(argv), timeout))
        [scratch_mount] = [item for item in argv if item.startswith("type=bind,") and "dst=/scratch" in item]
        mount = dict(part.split("=", 1) for part in scratch_mount.split(","))
        (Path(mount["src"]) / "output.json").write_bytes(payload)
        # The full streams reach the executor; this tests retention, not bounded live capture.
        return CommandOutcome(0, stdout, stderr)

    def verify_image(image_id, *, reference):
        verifications.append((image_id, reference))

    scanner.executor = ContainerExecutor(
        scanner.catalog, run_root, runner=run_process,
        image_verifier=SimpleNamespace(verify=verify_image))
    result = scanner("syft", source,
                     {"canonical_identity": "fixture:input", "sha256": file_sha256(source)}, 7, 8)

    [(argv, timeout)] = launches
    assert timeout == 7
    assert argv[argv.index("--ulimit") + 1] == "fsize=32:32"
    assert verifications == [(image, scanner.catalog.tool("tool-syft").tag)] * 2
    assert result["stdout"] == stdout[:8] and result["stderr"] == stderr[:8]
    assert result["truncated"] is True
    assert result["payload"] == payload and result["payload_truncated"] is False
    receipt_path = run_root / result["execution_receipt"]["path"]
    assert file_sha256(receipt_path) == result["execution_receipt"]["sha256"]
    receipt = json.loads(receipt_path.read_bytes())
    assert receipt["limits"]["timeout_seconds"] == 7
    assert receipt["limits"]["stdout_bytes"] == receipt["limits"]["stderr_bytes"] == 8
    assert receipt["limits"]["file_size_bytes"] == receipt["file_size_limit_bytes"] == 32
    assert receipt["stdout_truncated"] is True and receipt["stderr_truncated"] is True
    assert (run_root / receipt["stdout_path"]).read_bytes() == stdout[:8]
    assert (run_root / receipt["stderr_path"]).read_bytes() == stderr[:8]
    assert receipt["stdout_sha256"] == file_sha256(run_root / receipt["stdout_path"])
    assert receipt["stderr_sha256"] == file_sha256(run_root / receipt["stderr_path"])


@pytest.mark.parametrize("source", ["report", "stdout", "blint"], ids=["report", "stdout", "blint"])
def test_runner_bounds_reads_before_materializing_scanner_output(tmp_path, monkeypatch, source):
    runner = ContainerScannerRunner(ROOT, tmp_path, tmp_path / "scratch")
    runner.parser_input_limit_bytes = 32
    monkeypatch.setattr(runner, "identity", lambda *args: {"scanner": "fixture"})
    raw = b'{"artifacts":[]}' + b" " * 1024

    def execute(executor, request):
        (tmp_path / "stdout").write_bytes(raw)
        (tmp_path / "stderr").write_bytes(b"diagnostic" * 100)
        (tmp_path / "receipt").write_bytes(b"{}")
        if source != "stdout":
            name = "app-metadata.json" if source == "blint" else "output.json"
            (request.scratch_root / name).write_bytes(raw)
        return SimpleNamespace(stdout_path="stdout", stderr_path="stderr", receipt_path="receipt",
                               exit_code=0, timed_out=False, stdout_truncated=False,
                               stderr_truncated=False)

    monkeypatch.setattr(ContainerExecutor, "execute", execute)
    original_open = Path.open
    read_sizes = []

    class BoundedReader:
        def __init__(self, stream):
            self.stream = stream

        def __enter__(self):
            return self

        def __exit__(self, *args):
            self.stream.close()

        def read(self, size=-1):
            read_sizes.append(size)
            assert 0 <= size <= 33, "scanner output read was unbounded"
            return self.stream.read(size)

    def guarded_open(path, mode="r", *args, **kwargs):
        stream = original_open(path, mode, *args, **kwargs)
        if "r" in mode and path.name in {"stdout", "stderr", "output.json", "app-metadata.json"}:
            return BoundedReader(stream)
        return stream

    monkeypatch.setattr(Path, "open", guarded_open)
    result = runner("blint" if source == "blint" else "syft", tmp_path / "input",
                    {"canonical_identity": "fixture:input"}, 1, 8)
    assert len(result["stdout"]) <= 8 and len(result["stderr"]) <= 8
    assert result["truncated"] is True
    if source == "stdout":
        assert result["output_file_missing"] and "payload" not in result
        assert result["payload_truncated"] is False
    else:
        assert len(result["payload"]) <= 32 and result["payload_truncated"] is True
    assert read_sizes


def test_bounded_parse_json_native_result_count_and_parse_spotbugs() -> None:
    assert _bounded({"a": 1}) == {"a": 1}

    class CustomObj:
        def __str__(self) -> str:
            return "X" * 5000

    truncations: set[str] = set()
    deep: dict = {"leaf": 1}
    for _ in range(9):
        deep = {"n": deep}
    bounded = _bounded(
        {
            "deep": deep,
            "k" * 140: "v" * 70_000,
            "arr": list(range(20_005)),
            "big_map": {f"m{i}": i for i in range(2_005)},
            "scalars": [None, True, 3, 1.5, CustomObj()],
        },
        truncations=truncations,
    )
    assert truncations == {"depth", "object_members", "object_key", "array_items", "string"}
    assert len(bounded["scalars"][-1]) == 4096

    with pytest.raises(ValueError, match="exceeds parser byte bound"):
        parse_json(bytes(64 * 1024 * 1024 + 1))
    with pytest.raises(ValueError, match="output is empty"):
        parse_json(b"   \n")

    parsed_list = parse_json(b"[1, 2, 3]")
    assert parsed_list["records"] == [1, 2, 3]
    assert parsed_list["_native_result_count"] == 3
    assert parsed_list["_parser_truncated"] is False

    assert native_result_count(42) == 0
    assert native_result_count({"matches": [1, 2]}) == 2
    assert native_result_count({"other": 1}) == 0
    assert (
        native_result_count(
            {
                "results": [
                    "bad",
                    {"packages": ["bad", {"vulnerabilities": [1, 2]}, {"vulnerabilities": "bad"}]},
                ]
            }
        )
        == 2
    )

    with pytest.raises(ValueError, match="SpotBugs XML exceeds parser byte bound"):
        parse_spotbugs(bytes(64 * 1024 * 1024 + 1))
    sb = parse_spotbugs(
        b'<BugCollection xmlns="https://spotbugs.github.io/">'
        b'<BugInstance type="SQL" category="SECURITY" priority="1">'
        b'<SourceLine classname="pkg.A" sourcepath="pkg/A.java" start="3" end="5"/>'
        b"</BugInstance>"
        b'<BugInstance type="XSS" category="SECURITY" priority="2"/>'
        b"</BugCollection>"
    )
    assert sb["finding_count"] == 2 and sb["_parser_truncated"] is False
    assert sb["findings"][0]["class"] == "pkg.A" and sb["findings"][1]["class"] is None

    sb_many = parse_spotbugs(b"<BugCollection>" + (b'<BugInstance type="XSS"/>' * 20_001) + b"</BugCollection>")
    assert sb_many["finding_count"] == 20_000
    assert sb_many["finding_count_reported"] == 20_001
    assert sb_many["_parser_truncated"] is True
    assert sb_many["_parser_bounds"] == ["array_items"]


def test_scanner_adapters_scanner_input_and_execution_token() -> None:
    for capability, adapter in ADAPTERS.items():
        assert adapter.identity == "undeclared"
        argv = adapter.argv(f"/opt/{capability}", "outputs/sample.bin")
        assert argv[0] == f"/opt/{capability}"
        assert any("/target/sample.bin" in item for item in argv)
        assert argv[0] != next(item for item in argv if "/target/sample.bin" in item)
    assert ADAPTERS["blint"].argv("/opt/blint", "sample.bin") == (
        "/opt/blint",
        "--no-banner",
        "--no-error",
        "--quiet",
        "--src",
        "/target/sample.bin",
        "--reports",
        "/scratch",
    )
    assert "--lockfile" in ADAPTERS["osv"].argv("/opt/osv", "Cargo.lock")
    assert ADAPTERS["syft"].parse(b'{"artifacts":[{"name":"x"}]}')["_native_result_count"] == 1
    assert ADAPTERS["spotbugs"].parse(b"<BugCollection/>")["finding_count"] == 0
    with pytest.raises(ValueError, match="unknown scanner capability"):
        ScannerAdapter("other", "tool-other", frozenset({0}), "/scratch/out").argv("/bin/x", "a")

    record = {"dependency_metadata": dict(RECORD_METADATA)}
    assert scanner_input(record, "syft") == {
        "name": "package-lock.json",
        "presentation": INSTALLER_RECORD_PRESENTATION,
        "environment": {"SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES": "true"},
    }
    assert scanner_input(record, "grype")["environment"] == {} == scanner_input(record)["environment"]
    assert scanner_input({"dependency_metadata": {**RECORD_METADATA, "extra": 1}}) is None
    assert scanner_input({"package_metadata": {"role": "installed-dependency-package"}}) is None

    shared = {"sha256": "a" * 64}
    assert _execution_token("syft", {**shared, "canonical_identity": "asr:a:1"}) != _execution_token(
        "syft", {**shared, "canonical_identity": "asr:a:2"}
    )
    with pytest.raises(ValueError, match="canonical identity is required"):
        _execution_token("syft", shared)


def test_container_scanner_runner_identity_caching_and_feed_validation(
    tmp_path: Path, monkeypatch
) -> None:
    run_root = tmp_path / "run"
    run_root.mkdir()
    runner = ContainerScannerRunner(ROOT, run_root, run_root / "scratch", osv_memory="2g")

    monkeypatch.setattr(runner.executor, "resolve_image", lambda tool: "sha256:" + "1" * 64)
    blint_id = runner.identity("blint", {})
    assert blint_id["image"] == "sha256:" + "1" * 64
    # Cached hit
    assert runner.identity("blint", {}) is blint_id

    # Image resolution failure records unavailable
    runner_missing = ContainerScannerRunner(ROOT, run_root, run_root / "scratch2")
    monkeypatch.setattr(
        runner_missing.executor,
        "resolve_image",
        lambda tool: (_ for _ in ()).throw(RuntimeError("no local image")),
    )
    unavailable = runner_missing.identity("syft", {})
    assert "pinned scanner image unavailable" in unavailable["unavailable"]
    with pytest.raises(RuntimeError, match="pinned scanner image unavailable"):
        runner_missing("syft", run_root, {"canonical_identity": "id"}, 10, 1024)

    # Grype valid + version mismatch
    grype_tool = runner.catalog.tool("tool-grype")
    monkeypatch.setattr(scanners_module.grype_feed, "consumer_settings", lambda repo, run: "settings")
    monkeypatch.setattr(
        scanners_module.grype_feed,
        "verify",
        lambda settings, expected_image_id: {
            "tool": {"tool_version": grype_tool.version},
            "snapshot_id": "snap-1",
            "manifest_sha256": "2" * 64,
            "directory": str(tmp_path / "grype-db"),
        },
    )
    grype_id = runner.identity("grype", {})
    assert grype_id["rules"] == {"feed": "grype", "snapshot_id": "snap-1", "manifest_sha256": "2" * 64}

    runner_mismatch = ContainerScannerRunner(ROOT, run_root, run_root / "scratch3")
    monkeypatch.setattr(runner_mismatch.executor, "resolve_image", lambda tool: "sha256:" + "1" * 64)
    monkeypatch.setattr(
        scanners_module.grype_feed,
        "verify",
        lambda settings, expected_image_id: {
            "tool": {"tool_version": "0.0.0-wrong"},
            "snapshot_id": "snap-1",
            "manifest_sha256": "2" * 64,
            "directory": str(tmp_path),
        },
    )
    assert "verified immutable grype database unavailable" in runner_mismatch.identity("grype", {})["unavailable"]

    # OSV valid
    osv_dir = tmp_path / "osv-db"
    osv_dir.mkdir()
    monkeypatch.setattr(scanners_module.osv_feed, "consumer_settings", lambda repo, run: "osv-settings")
    monkeypatch.setattr(
        scanners_module.osv_feed,
        "verify",
        lambda settings: {"snapshot_id": "osv-1", "manifest_sha256": "3" * 64, "directory": str(osv_dir)},
    )
    monkeypatch.setattr(scanners_module, "snapshot_ecosystems", lambda d: {"npm": osv_dir})
    osv_id = runner.identity("osv", {})
    assert osv_id["rules"]["feed"] == "osv"


@pytest.mark.parametrize("capability", ("syft", "grype", "osv"))
def test_runner_stages_installer_record_as_read_only_package_lock(
    tmp_path: Path, monkeypatch, capability: str
) -> None:
    run_root = tmp_path / "run"
    [record, *_anchors] = _installed_rows(run_root)
    path = run_root / record["path"]
    before = path.read_bytes()
    requests = []

    class Captured(Exception):
        pass

    def execute(self, request):
        requests.append(request)
        raise Captured

    monkeypatch.setattr(ContainerExecutor, "execute", execute)
    runner = ContainerScannerRunner(ROOT, run_root, run_root / "scratch", osv_memory="3g")
    monkeypatch.setattr(runner, "identity", lambda *args: {"scanner": "fixture"})
    database = tmp_path / "database"
    (database / "npm").mkdir(parents=True)
    runner._feeds["grype"] = {"directory": str(database)}
    runner._osv_ecosystems = {"npm": database / "npm"}
    with pytest.raises(Captured):
        runner(capability, path, {**record, "canonical_identity": "fixture:record"}, 30, 4096)

    [request] = requests
    staged = [mount for mount in request.extra_mounts if mount.target.startswith("/target/")]
    assert [(mount.source, mount.target, mount.read_only) for mount in staged] == [
        (path, "/target/package-lock.json", True)
    ]
    assert "/target/package-lock.json" in " ".join(request.argv)
    assert request.target_root.parent == run_root / "scratch" / "installer-records"
    assert "node_modules" not in request.target_root.parts
    assert path.read_bytes() == before
    if capability == "osv":
        assert request.memory == "3g"
        assert request.expected_nonzero(128, b"No package sources found", b"") is True


def test_runner_executes_target_intake_missing_osv_ecosystem_blint_and_missing_syft_report(
    tmp_path: Path, monkeypatch
) -> None:
    run_root = tmp_path / "run"
    run_root.mkdir()
    artifact_file = run_root / "data/shared/objects/ab/hash"
    artifact_file.parent.mkdir(parents=True)
    artifact_file.write_bytes(b"version = 3\n")
    runner = ContainerScannerRunner(ROOT, run_root, run_root / "scratch")
    monkeypatch.setattr(runner, "identity", lambda *args: {"scanner": "fixture"})

    # OSV missing ecosystem returns precondition_gap without container execution
    runner._osv_ecosystems = {}
    precond = runner(
        "osv",
        artifact_file,
        {
            "canonical_identity": "asr:target:cargo",
            "sha256": "a" * 64,
            "artifact_origin": "target-intake",
            "target_relative_path": "sub/Cargo.lock",
        },
        30,
        4096,
    )
    assert precond["exit_code"] is None and precond["execution_receipt"] is None
    assert "Cargo" in precond["precondition_gap"] or "crates.io" in precond["precondition_gap"]

    # Blint assembles directory reports; Syft requires its single report file.
    def fake_execute(self, request):
        stdout_rel = f"stdout-{request.tool_id}.bin"
        stderr_rel = f"stderr-{request.tool_id}.bin"
        receipt_rel = f"receipt-{request.tool_id}.json"
        (run_root / stdout_rel).write_bytes(b'{"artifacts":[]}')
        (run_root / stderr_rel).write_bytes(b"")
        (run_root / receipt_rel).write_text("{}", encoding="utf-8")
        if request.tool_id == "tool-blint":
            (request.scratch_root / "findings.json").write_text('{"findings":[]}', encoding="utf-8")
        return SimpleNamespace(
            exit_code=0,
            timed_out=False,
            stdout_path=stdout_rel,
            stderr_path=stderr_rel,
            stdout_truncated=True,
            stderr_truncated=False,
            receipt_path=receipt_rel,
        )

    monkeypatch.setattr(ContainerExecutor, "execute", fake_execute)
    monkeypatch.setattr(
        blint_report,
        "write",
        lambda scratch, out: out.write_text(json.dumps({"analyzed": True, "findings": []}), encoding="utf-8"),
    )
    blint_out = runner(
        "blint",
        artifact_file,
        {
            "canonical_identity": "asr:target:bin",
            "sha256": "b" * 64,
            "artifact_origin": "target-intake",
            "target_relative_path": "bin/app",
        },
        30,
        4096,
    )
    assert blint_out["payload_truncated"] is False
    assert "findings.json" in blint_out["native_reports"]
    assert blint_out["execution_receipt"]["path"] == "receipt-tool-blint.json"

    syft_out = runner(
        "syft",
        artifact_file,
        {"canonical_identity": "asr:produced:pkg", "sha256": "c" * 64},
        30,
        4096,
    )
    assert syft_out["stdout"] == b'{"artifacts":[]}' and syft_out["truncated"]
    assert syft_out["output_file_missing"] and "payload" not in syft_out


def test_cve_bin_tool_adapter_is_offline_and_mounts_the_verified_snapshot(tmp_path: Path, monkeypatch) -> None:
    adapter = ADAPTERS["cve_bin_tool"]
    assert adapter.tool_id == "tool-cve-bin-tool" and adapter.accepted_exit_codes == frozenset({0, 1})
    argv = adapter.argv("/opt/tool/bin/scan-cve-bin-tool", "build/smoke_server")
    assert argv[0] == "/opt/tool/bin/scan-cve-bin-tool" and argv[-1] == "/target/smoke_server"
    # Offline policy: never fetch, never check for a release, every network data source disabled by name.
    assert "--offline" in argv and "--disable-version-check" in argv and "--disable-validation-check" in argv
    assert argv[argv.index("--update") + 1] == "never"
    disabled = set(argv[argv.index("--disable-data-source") + 1].split(","))
    assert disabled == {"CURL", "EPSS", "GAD", "OSV", "PURL2CPE", "REDHAT", "RSD"}
    # NVD stays enabled: the snapshot's rows carry data_source NVD and the tool filters matches by
    # disabled source, so naming it would silently report nothing (the offline flags prevent a fetch).
    assert "NVD" not in disabled
    assert argv[argv.index("--format") + 1] == "json"
    assert argv[argv.index("--output-file") + 1] == adapter.output_file == "/scratch/output.json"
    parsed = adapter.parse(
        b'[{"vendor":"zlib","product":"zlib","version":"1.2.11","cve_number":"CVE-2018-25032","severity":"HIGH"}]')
    assert parsed["records"][0]["cve_number"] == "CVE-2018-25032" and parsed["_native_result_count"] == 1
    assert adapter.parse(b"[]")["records"] == [] and adapter.parse(b"[]")["_native_result_count"] == 0

    run_root = tmp_path / "run"
    run_root.mkdir()
    runner = ContainerScannerRunner(ROOT, run_root, run_root / "scratch")
    monkeypatch.setattr(runner.executor, "resolve_image", lambda tool: "sha256:" + "1" * 64)
    tool = runner.catalog.tool("tool-cve-bin-tool")
    assert tool.executable == "/opt/tool/bin/scan-cve-bin-tool"
    import sqlite3
    import time
    from datetime import datetime

    snapshot = tmp_path / "snapshot"
    snapshot.mkdir()
    source_cve_db = snapshot / "cve.db"
    with sqlite3.connect(source_cve_db) as conn:
        conn.execute("CREATE TABLE cve_severity (cve_number TEXT PRIMARY KEY, severity TEXT)")
    source_version_map = snapshot / "version_map.db"
    expired_datestamp = time.time() - (45 * 86400)
    expected_sqlite_rows = [("3.45.1", "abc123def456"), ("3.46.0", "fedcba987654")]
    with sqlite3.connect(source_version_map) as conn:
        conn.execute("PRAGMA journal_mode = DELETE")
        conn.execute("CREATE TABLE sqlite(version TEXT, sourceId TEXT PRIMARY KEY)")
        conn.execute("CREATE TABLE latest_update_sqlite (datestamp DATETIME PRIMARY KEY)")
        conn.execute("INSERT INTO latest_update_sqlite VALUES (?)", (expired_datestamp,))
        conn.executemany("INSERT INTO sqlite (version, sourceId) VALUES (?, ?)", expected_sqlite_rows)
    source_cve_bytes = source_cve_db.read_bytes()
    source_version_map_bytes = source_version_map.read_bytes()

    verified_for: list[str] = []
    monkeypatch.setattr(scanners_module.cve_bin_tool_feed, "consumer_settings", lambda repo, run: "settings")

    def verify_consumer(settings, *, tool_version):
        assert settings == "settings"
        verified_for.append(tool_version)
        return {"snapshot_id": "sha256-cbt", "manifest_sha256": "4" * 64, "directory": str(snapshot),
                "nvd_snapshot_id": "sha256-nvd", "cve_count": 3}

    monkeypatch.setattr(scanners_module.cve_bin_tool_feed, "verify_consumer", verify_consumer)
    identity = runner.identity("cve_bin_tool", {})
    assert verified_for == [tool.version] == ["3.4"]
    assert identity["scanner"] == "tool-cve-bin-tool" and identity["image"] == "sha256:" + "1" * 64
    assert identity["rules"] == {"feed": "cve-bin-tool", "snapshot_id": "sha256-cbt",
                                 "manifest_sha256": "4" * 64, "nvd_snapshot_id": "sha256-nvd"}
    assert runner.identity("cve_bin_tool", {}) is identity and verified_for == ["3.4"]

    requests = []

    class Captured(Exception):
        pass

    def execute(self, request):
        # Validate against real ContainerExecutor mount-target rules before short-circuiting docker run.
        self._validate(request, self.catalog.tool(request.tool_id))
        requests.append(request)
        raise Captured

    monkeypatch.setattr(ContainerExecutor, "execute", execute)
    binary = run_root / "data" / "build" / "smoke_server"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"\x7fELF" + b"\0" * 60)
    with pytest.raises(Captured):
        runner("cve_bin_tool", binary, {"canonical_identity": "asr:bin", "sha256": "a" * 64}, 30, 4096)
    [request] = requests
    assert request.tool_id == "tool-cve-bin-tool" and request.argv[0] == tool.executable
    assert request.argv[-1] == "/target/smoke_server" and request.target_root == binary.parent
    assert len(request.extra_mounts) == 2
    cve_mount, version_map_mount = request.extra_mounts
    assert (cve_mount.source, cve_mount.target, cve_mount.read_only) == (
        source_cve_db, "/database/cve.db", True
    )
    staged_version_map = version_map_mount.source
    assert (version_map_mount.target, version_map_mount.read_only) == ("/database/version_map.db", True)
    assert runner.scratch_root in staged_version_map.parents
    assert request.scratch_root not in staged_version_map.parents
    assert staged_version_map != source_version_map
    assert not (staged_version_map.parent / "version_map.db-wal").exists()
    assert not (staged_version_map.parent / "version_map.db-shm").exists()
    assert not (staged_version_map.parent / "version_map.db-journal").exists()
    # Immutable feed snapshot files remain byte-identical on disk.
    assert source_cve_db.read_bytes() == source_cve_bytes
    assert source_version_map.read_bytes() == source_version_map_bytes
    # Read-only open mimicking cve_bin_tool/version_signature.py at import time succeeds without write.
    ro_conn = sqlite3.connect(f"file:{staged_version_map}?mode=ro", uri=True)
    try:
        ro_cur = ro_conn.cursor()
        ro_cur.execute("CREATE TABLE IF NOT EXISTS sqlite(version TEXT , sourceId TEXT PRIMARY KEY)")
        ro_cur.execute("CREATE TABLE IF NOT EXISTS latest_update_sqlite (datestamp DATETIME PRIMARY KEY)")
        (refreshed_ts,) = ro_cur.execute("SELECT * FROM latest_update_sqlite").fetchone()
        assert refreshed_ts > expired_datestamp
        assert (datetime.now() - datetime.fromtimestamp(refreshed_ts)).days == 0 < 30
        assert sorted(ro_cur.execute("SELECT version, sourceId FROM sqlite").fetchall()) == expected_sqlite_rows
        ro_conn.commit()
    finally:
        ro_conn.close()
    assert request.environment == {"CVE_BIN_TOOL_DATABASE": "/database"}
    assert request.accepted_exit_codes == frozenset({0, 1})

    # A missing snapshot and a refused verification are named gaps, not exceptions from identity().
    for scratch, error in (("missing", FileNotFoundError("current.json")),
                           ("refused", ValueError("cve-bin-tool manifest hash mismatch"))):
        other = ContainerScannerRunner(ROOT, run_root, run_root / scratch)
        monkeypatch.setattr(other.executor, "resolve_image", lambda tool: "sha256:" + "1" * 64)
        monkeypatch.setattr(scanners_module.cve_bin_tool_feed, "verify_consumer",
                            lambda settings, *, tool_version, error=error: (_ for _ in ()).throw(error))
        unavailable = other.identity("cve_bin_tool", {})
        assert unavailable["unavailable"] == (
            f"verified immutable cve-bin-tool database unavailable: {type(error).__name__}")
        assert "rules" in unavailable and unavailable["rules"] is None
        with pytest.raises(RuntimeError, match="verified immutable cve-bin-tool database unavailable"):
            other("cve_bin_tool", binary, {"canonical_identity": "asr:bin", "sha256": "a" * 64}, 30, 4096)
    assert requests == [request]


def test_cve_bin_tool_feed_consumption_contract_when_sync_absent_or_seeded(
    tmp_path: Path, monkeypatch
) -> None:
    """Regression for run 2026-11-25-0002: real verify_consumer -> verify_current -> observe_external
    inside input_read_scope succeeds both when job_third_party_data_sync is absent/unseeded and when
    its local cve-bin-tool snapshot is seeded while job_third_party_data_sync is unselected."""
    import sqlite3
    from dataclasses import replace as dc_replace
    from appsec_review.jobs.job_artifact_security_analysis.datasets import CONTRACT, DATASETS
    from appsec_review.jobs.job_artifact_security_analysis.job import build_job
    from appsec_review.jobs.job_third_party_data_sync.steps.cve_bin_tool_db_build import database as cve_db
    from appsec_review.runtime.contracts import InputChannel
    from appsec_review.runtime.datasets import dataset_contract
    from appsec_review.runtime.inputs import feed_input_identity, input_read_scope
    from appsec_review.storage import atomic_json, file_sha256, shared
    from tests.fixtures.reference_feeds import nvd_vulnerability, publish_nvd
    from tests.test_shared_layout_provenance import provenance_scope

    import shutil

    repo = tmp_path / "repo"
    repo.mkdir()
    for src_toml in (ROOT / "containers").rglob("*.toml"):
        dst_toml = repo / src_toml.relative_to(ROOT)
        dst_toml.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src_toml, dst_toml)
    shutil.copytree(ROOT / "tools", repo / "tools")
    job = build_job()
    assert job.external_input_identity is feed_input_identity

    def _make_run(name: str, resolved_jobs: dict, *, contract_override=CONTRACT):
        run_root = repo / "runs" / name
        attempt = run_root / "data/jobs/job_artifact_security_analysis/attempts/attempt_0001"
        cfg_path = run_root / "data/configuration/resolved.json"
        atomic_json(cfg_path, {"jobs": resolved_jobs})
        atomic_json(
            run_root / "data/configuration/manifest.json",
            {"resolved_sha256": file_sha256(cfg_path)},
        )
        claim = {
            "run_id": name,
            "job_id": "job_artifact_security_analysis",
            "attempt_id": "attempt_0001",
            "attempt_path": attempt.relative_to(run_root).as_posix(),
            "orchestration": {"system": "dagster", "run_id": f"{name}-1"},
            "repository_root": str(repo),
            "resolved_config_sha256": file_sha256(cfg_path),
            "dataset_contract": dataset_contract(
                "job_artifact_security_analysis",
                sorted({d.step for d in DATASETS}),
                DATASETS,
            ),
        }
        atomic_json(attempt / "claim.json", claim)
        selection = json.loads(job.external_input_identity(None, run_root, repo))
        actor = shared.SharedArtifacts.for_job(
            SimpleNamespace(
                run_root=run_root,
                attempt_root=attempt,
                run_id=name,
                attempt_id="attempt_0001",
                orchestration=claim["orchestration"],
                config=SimpleNamespace(job_id="job_artifact_security_analysis"),
            )
        )
        read_ctx = SimpleNamespace(
            run_root=run_root,
            attempt_root=attempt,
            config=SimpleNamespace(job_id="job_artifact_security_analysis"),
            contract=contract_override,
            upstream_handoffs={},
            external_input_selection=selection,
        )
        scanner = ContainerScannerRunner(repo, run_root, attempt / "steps/analyze/tasks/cve_bin_tool")
        monkeypatch.setattr(scanner.executor, "resolve_image", lambda _tool: "sha256:" + "1" * 64)
        return actor, read_ctx, scanner, selection

    sync_disabled_cfg = {
        "job_third_party_data_sync": {
            "settings": {"enabled": False},
            "steps": {
                "cve_bin_tool_db_build": {
                    "settings": {
                        "feed_root": "data/feeds/cve-bin-tool",
                        "image": "appsec-review/cve-bin-tool:3.4",
                        "tool_version": "3.4",
                        "build_context": "tools/cve-bin-tool",
                    }
                }
            },
        }
    }

    # 1a. job_third_party_data_sync omitted from resolved.json entirely: clean gap, no violation.
    actor_absent, ctx_absent, scanner_absent, sel_absent = _make_run("absent-sync", {})
    assert all(row["status"] == "unavailable" for row in sel_absent["inputs"])
    with provenance_scope(actor_absent), input_read_scope(ctx_absent) as reads_absent:
        id_absent = scanner_absent.identity("cve_bin_tool", {})
    assert id_absent["unavailable"] == "verified immutable cve-bin-tool database unavailable: KeyError"
    assert reads_absent.document()["reads"] == []

    # 1b. job_third_party_data_sync configured (disabled) with unseeded feed dir: clean gap, no violation.
    actor_unseeded, ctx_unseeded, scanner_unseeded, sel_unseeded = _make_run(
        "unseeded-sync", sync_disabled_cfg
    )
    assert all(row["status"] == "unavailable" for row in sel_unseeded["inputs"])
    with provenance_scope(actor_unseeded), input_read_scope(ctx_unseeded) as reads_unseeded:
        id_unseeded = scanner_unseeded.identity("cve_bin_tool", {})
    assert id_unseeded["unavailable"] == (
        "verified immutable cve-bin-tool database unavailable: FileNotFoundError"
    )
    assert reads_unseeded.document()["reads"] == []

    # 2. Publish a real verified cve-bin-tool snapshot under repo/data/feeds/cve-bin-tool while
    # job_third_party_data_sync remains disabled/unselected in the run configuration.
    nvd_root = publish_nvd(tmp_path / "nvd", [nvd_vulnerability("CVE-2026-0001")])
    nvd_pointer = json.loads((nvd_root / "current.json").read_text(encoding="utf-8"))
    resolved_nvd = cve_db.resolve_nvd_snapshot(nvd_root, nvd_pointer)
    cbt_settings = cve_db.CveBinToolSettings.from_mapping(
        repo, sync_disabled_cfg["job_third_party_data_sync"]["steps"]["cve_bin_tool_db_build"]["settings"]
    )

    def _build_sqlite(settings, _input_dir: Path, output_dir: Path):
        output_dir.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(output_dir / "cve.db") as conn:
            conn.execute("CREATE TABLE cve_severity(cve_number TEXT, data_source TEXT)")
            conn.execute("INSERT INTO cve_severity VALUES ('CVE-2026-0001', 'NVD')")
            conn.execute(
                "CREATE TABLE cve_range(cve_number TEXT, data_source TEXT, vendor TEXT, "
                "product TEXT, version TEXT, versionStartIncluding TEXT, versionStartExcluding TEXT, "
                "versionEndIncluding TEXT, versionEndExcluding TEXT)"
            )
        with sqlite3.connect(output_dir / "version_map.db") as conn:
            conn.execute("CREATE TABLE latest_update_sqlite(datestamp DATETIME PRIMARY KEY)")
        (output_dir / "build.json").write_text(
            json.dumps(
                {
                    "tool_version": settings.tool_version,
                    "sources": ["NVD"],
                    "cve_count": 1,
                    "range_count": 0,
                    "layer_records": 1,
                }
            ),
            encoding="utf-8",
        )
        return {
            "image": settings.image,
            "image_id": "sha256:" + "1" * 64,
            "tool_version": settings.tool_version,
        }

    published = cve_db.publish(cbt_settings, cve_db.build(cbt_settings, resolved_nvd, tmp_path / "work", _build_sqlite))

    actor_seeded, ctx_seeded, scanner_seeded, sel_seeded = _make_run("seeded-sync", sync_disabled_cfg)
    cbt_rows = [row for row in sel_seeded["inputs"] if row["selector"] == "cve-bin-tool"]
    assert len(cbt_rows) == 1 and cbt_rows[0]["status"] == "available"
    with provenance_scope(actor_seeded), input_read_scope(ctx_seeded) as reads_seeded:
        id_seeded = scanner_seeded.identity("cve_bin_tool", {})
    assert "unavailable" not in id_seeded
    assert id_seeded["rules"] == {
        "feed": "cve-bin-tool",
        "snapshot_id": published["snapshot_id"],
        "manifest_sha256": published["manifest_sha256"],
        "nvd_snapshot_id": nvd_pointer["snapshot_id"],
    }
    assert [(r["channel"], r["producer"], r["output_kind"]) for r in reads_seeded.document()["reads"]] == [
        ("external", "job_third_party_data_sync", "feed_snapshot")
    ]

    # 3. Prove the exact pre-fix failure mode: without feed_snapshot in CONTRACT.inputs,
    # exiting input_read_scope raises undeclared consumption even though identity() catches ValueError.
    narrow_contract = dc_replace(
        CONTRACT,
        inputs=tuple(i for i in CONTRACT.inputs if i.channel is not InputChannel.EXTERNAL),
    )
    actor_bad, ctx_bad, scanner_bad, _ = _make_run(
        "undeclared-regression", sync_disabled_cfg, contract_override=narrow_contract
    )
    with pytest.raises(
        ValueError,
        match="undeclared consumption by job_artifact_security_analysis: job_third_party_data_sync/feed_snapshot",
    ):
        with provenance_scope(actor_bad), input_read_scope(ctx_bad):
            scanner_bad.identity("cve_bin_tool", {})
