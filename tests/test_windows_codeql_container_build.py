"""Focused unit regressions for Windows CodeQL container build configuration, transport, and pipeline wiring."""
from __future__ import annotations

import base64
import hashlib
import io
import json
from pathlib import Path
import tarfile
from types import SimpleNamespace
import zipfile

import pytest

from appsec_review.config.loader import load_config
from appsec_review.config.windows_build_script import (
    WindowsBuildScriptSettings,
    configured_windows_build_scripts,
    parse_windows_build_script,
)
from appsec_review.container_runtime.codeql_extractor_logs import (
    REPORT_NAME,
    extraction_gaps,
    parse_extractor_log,
    scan_extractor_logs,
)
from appsec_review.container_runtime.windows_codeql_build import (
    WindowsBindMount,
    WindowsCodeQLBuildResult,
    build_container_request_payload,
    compute_windows_drive_mounts,
    safe_extract_tar_stream,
)
from appsec_review.jobs.job_codeql_analysis.job import FrameworkIntegrityError, _inspect_external_database
from appsec_review.jobs.windows_script_build import execute_windows_script_build


def test_narrow_mounts_and_staged_script_never_widen_parent_directory() -> None:
    # Refuses accidental widening to D:\Builds when script sits in shared parent without script_content
    shared_parent = WindowsBuildScriptSettings(
        enabled=True,
        id="client-release",
        language="cpp",
        target_root=".",
        shell="cmd",
        script=r"D:\Builds\build-client.bat",
        source_root=r"D:\Builds\Engine\code",
        working_directory=r"D:\Builds\Engine\code\client",
        allow_host_paths=True,
    )
    with pytest.raises(ValueError, match="Refusing to widen mount"):
        compute_windows_drive_mounts(shared_parent)

    # With script_content, stages ONLY the single script file and mounts ONLY D:\Builds\Engine\code
    staged = parse_windows_build_script(
        {
            "enabled": True,
            "id": "client-release",
            "language": "cpp",
            "target_root": ".",
            "shell": "cmd",
            "script": r"D:\Builds\build-client.bat",
            "script_content": "@echo off\r\ncall build.exe\r\n",
            "source_root": r"D:\Builds\Engine\code",
            "working_directory": r"D:\Builds\Engine\code\client",
            "docker_context": "windows-codeql",
            "docker_network": "appsec-build-offline",
            "docker_image": "audit-codeql-windows:custom-2.27.0",
            "docker_image_id": "sha256:" + ("a" * 64),
            "isolation": "process",
            "vcvars_mode": "none",
            "artifact_directories": [r"D:\Builds\Engine\code\build\out"],
            "min_compiled_files": 5000,
        },
        allow_host_paths=True,
    )
    assert staged is not None
    assert staged.docker_network == "appsec-build-offline"
    payload, mounts = build_container_request_payload(staged)
    assert payload["drive_mappings"] == {"D": r"C:\mounts\drive_d"}
    assert mounts == [
        WindowsBindMount(
            source=r"D:\Builds\Engine\code",
            target=r"C:\mounts\drive_d\Builds\Engine\code",
            readonly=False,
        )
    ]
    assert len(payload["staged_scripts"]) == 1
    assert payload["staged_scripts"][0]["guest_path"] == r"C:\mounts\drive_d\Builds\build-client.bat"
    assert base64.b64decode(payload["staged_scripts"][0]["content_b64"]) == b"@echo off\r\ncall build.exe\r\n"


def test_disjoint_script_folder_mounts_readonly_and_forbids_nat_network() -> None:
    disjoint = WindowsBuildScriptSettings(
        enabled=True,
        id="client-ro-script",
        shell="powershell",
        script=r"D:\docker-windows\local-scripts\invoke.ps1",
        source_root=r"D:\Builds\Engine\code",
        working_directory=r"D:\Builds\Engine\code",
        allow_host_paths=True,
    )
    _, mounts, staged = compute_windows_drive_mounts(disjoint)
    assert staged == []
    assert mounts == [
        WindowsBindMount(
            source=r"D:\Builds\Engine\code",
            target=r"C:\mounts\drive_d\Builds\Engine\code",
            readonly=False,
        ),
        WindowsBindMount(
            source=r"D:\docker-windows\local-scripts",
            target=r"C:\mounts\drive_d\docker-windows\local-scripts",
            readonly=True,
        ),
    ]
    assert mounts[1].as_docker_arg().endswith(",readonly")

    for bad_net in ("nat", "default", "host", "transparent"):
        with pytest.raises(ValueError, match="forbids non-isolated network"):
            WindowsBuildScriptSettings(
                enabled=True,
                id="bad-net",
                script="build.bat",
                docker_network=bad_net,
            )


def test_compute_windows_drive_mounts_rejects_system_drive() -> None:
    settings = WindowsBuildScriptSettings(
        enabled=True,
        id="bad-drive",
        script=r"C:\Projects\build.bat",
        source_root=r"C:\Projects\src",
        working_directory=r"C:\Projects\src",
        allow_host_paths=True,
    )
    with pytest.raises(ValueError, match="data drive"):
        compute_windows_drive_mounts(settings)


def test_safe_extract_tar_stream_strips_root_and_blocks_traversal(tmp_path: Path) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tf:
        data = b"finalised: true\nprimaryLanguage: cpp\n"
        info = tarfile.TarInfo("codeql-db/codeql-database.yml")
        info.size = len(data)
        tf.addfile(info, io.BytesIO(data))
    buf.seek(0)
    dest = tmp_path / "out-db"
    safe_extract_tar_stream(buf, dest, strip_first_component="codeql-db")
    assert (dest / "codeql-database.yml").read_bytes() == b"finalised: true\nprimaryLanguage: cpp\n"

    bad = io.BytesIO()
    with tarfile.open(fileobj=bad, mode="w") as tf:
        sym = tarfile.TarInfo("codeql-db/escape")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        tf.addfile(sym)
    bad.seek(0)
    with pytest.raises(ValueError, match="non-regular"):
        safe_extract_tar_stream(bad, tmp_path / "bad-db", strip_first_component="codeql-db")


def test_execute_windows_script_build_and_codeql_run_db_inspection(tmp_path: Path) -> None:
    run_root = tmp_path / "run"
    repo_root = tmp_path / "repo"
    (repo_root / "data").mkdir(parents=True)
    probe_out = run_root / "jobs" / "job_project_build" / "windows_script_engine" / "attempt_0001" / "out" / "probe_workspaces"
    current_link = run_root / "jobs" / "job_project_build" / "windows_script_engine" / "current"
    probe_out.mkdir(parents=True)
    current_link.symlink_to(probe_out.parent.parent)

    settings = WindowsBuildScriptSettings(
        enabled=True,
        id="engine",
        language="cpp",
        target_root=".",
        shell="cmd",
        script=r"D:\Builds\src\build.bat",
        source_root=r"D:\Builds\src",
        working_directory=r"D:\Builds\src",
        min_compiled_files=1,
        allow_host_paths=True,
    )

    def _fake_executor(ws: WindowsBuildScriptSettings, out_root: Path) -> WindowsCodeQLBuildResult:
        db_dir = out_root / "codeql-db"
        ws_dir = out_root / "workspace"
        lg_dir = out_root / "logs"
        (db_dir / "db-cpp").mkdir(parents=True)
        ws_dir.mkdir(parents=True)
        lg_dir.mkdir(parents=True)
        (db_dir / "codeql-database.yml").write_text(
            "primaryLanguage: cpp\nfinalised: true\nsourceLocationPrefix: D:\\Builds\\src\n",
            encoding="utf-8",
        )
        with zipfile.ZipFile(db_dir / "src.zip", "w") as zf:
            zf.writestr("D_/Builds/src/main.cpp", "int main() { return 0; }\n")
        pe_bytes = b"MZ" + b"\x00" * 126
        (ws_dir / "bin").mkdir(parents=True)
        exe_path = ws_dir / "bin" / "client.exe"
        exe_path.write_bytes(pe_bytes)
        return WindowsCodeQLBuildResult(
            build_id=ws.id,
            language="cpp",
            image_tag=ws.docker_image,
            image_id="sha256:" + ("b" * 64),
            codeql_version="2.27.0",
            archived_source_file_count=1,
            database_dir=db_dir,
            workspace_dir=ws_dir,
            logs_dir=lg_dir,
            artifacts=(
                {
                    "relative_path": "bin/client.exe",
                    "size_bytes": len(pe_bytes),
                    "sha256": hashlib.sha256(pe_bytes).hexdigest(),
                },
            ),
            elapsed_seconds=1.2,
            raw_result={"status": "SUCCEEDED"},
        )

    fake_job = SimpleNamespace(
        run_root=run_root,
        attempt_id="attempt_0001",
        source_fingerprint="c" * 64,
        produces=(),
    )
    fake_unit = SimpleNamespace(job=fake_job)
    receipt = execute_windows_script_build(fake_unit, settings, executor_factory=_fake_executor)
    assert receipt["terminal_status"] == "SUCCEEDED"
    assert receipt["build_system"] == "windows_script"
    assert receipt["image"]["executor_kind"] == "windows-container"
    assert len(receipt["artifacts"]) == 1
    cap = receipt["captured_codeql_database"]
    assert cap["language"] == "cpp"

    resolved_db, manifest = _inspect_external_database(
        repo_root,
        f"run:{cap['run_database_path']}",
        run_root=run_root,
        language="cpp",
    )
    assert resolved_db.is_dir()
    assert len(manifest["tree_sha256"]) == 64

    with pytest.raises(FrameworkIntegrityError):
        _inspect_external_database(repo_root, "run:../escape", run_root=run_root, language="cpp")


_CLIENT = r"D:\Builds\Engine\code\client"


def _extractor_log(error: str, source: str = _CLIENT + r"\render.cpp", echoed: str = "") -> str:
    return "\r\n".join((
        "[E 21:22:37 16064] CodeQL C/C++ Extractor 2.27.0",
        f"[E 21:22:37 16064] Current directory: {_CLIENT}",
        "[E 21:22:37 16064] Processed command line: C:\\codeql\\cpp\\tools\\win64\\extractor.exe "
        f"--trapfolder C:\\scratch\\codeql-db\\trap\\cpp --src_archive C:\\scratch\\codeql-db\\src {source}",
        f"[E 21:22:46 16064] Warning[extractor-c++]: In construct_text_message: {error}",
        f"  {echoed}",
        "[E 21:22:46 16064] Finished compilation TRAP C:\\scratch\\57102540_0.trap.zst",
        "",
    ))


def _missing_header(including: str, header: str = "Common.h") -> str:
    return f'"{including}", line 9: catastrophic error: cannot open source file "{header}"'


def _long_including_file(joined_characters: int) -> str:
    """An including file whose directory and ``Common.h`` join to exactly this many characters."""
    start = _CLIENT + "\\../../shared/"
    return start + "a" * (joined_characters - len(start) - len("/Common.h")) + "/Outer.h"


@pytest.mark.parametrize(
    ("including", "echoed", "including_file", "characters", "at_limit"),
    [
        (_CLIENT + r"\../../shared/Outer.h", '#include "Common.h"', "shared/Outer.h", 50, False),
        (r"..\..\shared\Outer.h", '#include "Common.h"', "shared/Outer.h", 50, False),
        (_long_including_file(259), '#include "Common.h"', None, 259, False),
        (_long_including_file(260), '#include "Common.h"', None, 260, True),
        (_long_including_file(300), "#include <Common.h>", None, None, False),
    ],
    ids=["short", "relative", "below-limit", "at-limit", "angle-include"],
)
def test_extractor_failure_names_compiled_file_and_blames_only_long_paths(
    including: str, echoed: str, including_file: str | None, characters: int | None, at_limit: bool
) -> None:
    failure, = parse_extractor_log(_extractor_log(_missing_header(including), echoed=echoed), r"d:\builds\engine")
    assert failure["source_file"] == "code/client/render.cpp"
    assert failure["error"] == "cannot open source file"
    assert failure["header"] == "Common.h"
    assert including_file is None or failure["including_file"] == including_file
    assert failure["header_path_characters"] == characters
    assert failure["at_windows_path_limit"] is at_limit


def test_extractor_log_scan_separates_other_errors_and_never_reports_unread_logs_as_clean(tmp_path: Path) -> None:
    empty = scan_extractor_logs(tmp_path, "D:\\Builds\\Engine")
    assert empty["fully_checked"] is False
    assert [gap.split(":")[0] for gap in extraction_gaps(empty)] == ["codeql_extraction_not_fully_checked"]

    logs = tmp_path / "log" / "extractor" / "0a" / "1b"
    logs.mkdir(parents=True)
    quoted = '"a.cpp", line 3: error: #error directive: "catastrophic error: cannot open source file"'
    (logs / "00001.log").write_text("[E 21:22:37 16064] Finished\n", encoding="utf-8")
    (logs / "00002.log").write_text(_extractor_log(_missing_header("Outer.h")), encoding="utf-8")
    (logs / "00003.log").write_text(
        _extractor_log('"Outer.h", line 4: catastrophic error: out of memory', source="RENDER.CPP"), encoding="utf-8")
    report = scan_extractor_logs(tmp_path, "D:\\Builds\\Engine")
    assert report["fully_checked"] is True
    assert (report["logs_read"], report["logs_with_failures"], report["affected_file_count"]) == (3, 2, 1)
    assert report["cannot_open_source_file_count"] == 1
    assert report["other_errors"] == {"out of memory": 1}
    gap, = extraction_gaps(report)
    assert gap.startswith("codeql_extraction_incomplete:")
    assert "path limit" not in gap

    (logs / "00004.log").write_text(_extractor_log(quoted), encoding="utf-8")
    (logs / "00005.log").symlink_to(logs / "00002.log")
    report = scan_extractor_logs(tmp_path, "D:\\Builds\\Engine")
    assert report["fully_checked"] is False
    assert (report["logs_read"], report["failure_count"], len(report["not_checked_reasons"])) == (4, 2, 2)


def test_extractor_failures_reach_the_receipt_of_a_build_that_still_succeeded(tmp_path: Path) -> None:
    settings = WindowsBuildScriptSettings(
        enabled=True, id="engine", language="cpp", target_root=".", shell="cmd",
        script=r"D:\Builds\Engine\build.bat", source_root=r"D:\Builds\Engine",
        working_directory=r"D:\Builds\Engine", min_compiled_files=1, allow_host_paths=True,
    )

    def _fake_executor(ws: WindowsBuildScriptSettings, out_root: Path) -> WindowsCodeQLBuildResult:
        logs = out_root / "codeql-db" / "log" / "extractor" / "0a" / "1b"
        logs.mkdir(parents=True)
        for index in range(25):
            (logs / f"{index:05x}.log").write_text(_extractor_log(
                _missing_header(_long_including_file(260)), source=f"file{index:02d}.cpp"), encoding="utf-8")
        return WindowsCodeQLBuildResult(
            build_id=ws.id, language="cpp", image_tag=ws.docker_image, image_id="sha256:" + "b" * 64,
            codeql_version="2.27.0", archived_source_file_count=25, database_dir=out_root / "codeql-db",
            workspace_dir=out_root / "workspace", logs_dir=out_root / "logs", artifacts=(),
            elapsed_seconds=1.0, raw_result={"status": "SUCCEEDED"},
        )

    job = SimpleNamespace(run_root=tmp_path, attempt_id="attempt_0001", source_fingerprint="c" * 64, produces=())
    receipt = execute_windows_script_build(SimpleNamespace(job=job), settings, executor_factory=_fake_executor)

    assert receipt["terminal_status"] == "SUCCEEDED"
    assert receipt["captured_codeql_database"]["language"] == "cpp"
    gap, = receipt["gaps"]
    assert gap.startswith("codeql_extraction_incomplete:")
    assert "Source files affected: 25 (25 of 25 extractor logs)" in gap
    assert "Windows path limit is the likely cause: 25." in gap
    assert "code/client/file04.cpp and 20 more." in gap
    summary = receipt["codeql_extraction"]
    assert (summary["affected_file_count"], len(summary["affected_files"])) == (25, 20)
    report_bytes = (tmp_path / summary["report"]["path"]).read_bytes()
    assert summary["report"]["path"].endswith("/windows_script/" + REPORT_NAME)
    assert hashlib.sha256(report_bytes).hexdigest() == summary["report"]["sha256"]
    assert len(json.loads(report_bytes)["affected_files"]) == 25

def test_local_exclusions_accepts_extended_windows_build_script_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    excl = tmp_path / "local-exclusions.toml"
    excl.write_text(
        """
[[jobs.job_project_build.settings.windows_build_scripts]]
id = "client"
enabled = true
language = "cpp"
target_root = "."
shell = "cmd"
script = "D:\\\\Builds\\\\src\\\\client.bat"
source_root = "D:\\\\Builds\\\\src"
working_directory = "D:\\\\Builds\\\\src"
docker_context = "windows-codeql"
docker_network = "appsec-build-offline"
docker_image = "audit-codeql-windows:custom-2.27.0"
isolation = "process"
vcvars_mode = "none"
threads = 8
ram_mb = 32768
max_parallel_compile_jobs = 8
min_compiled_files = 5000
""".lstrip(),
        encoding="utf-8",
    )
    monkeypatch.setenv("APPSEC_REVIEW_EXCLUSIONS_FILE", str(excl))
    repo_toml = Path(__file__).resolve().parents[1] / "appsec-review.toml"
    cfg = load_config(repo_toml)
    scripts = configured_windows_build_scripts(cfg.job("job_project_build").settings)
    assert len(scripts) == 1
    assert scripts[0].docker_context == "windows-codeql"
    assert scripts[0].docker_network == "appsec-build-offline"
    assert scripts[0].min_compiled_files == 5000


def test_wait_for_container_exit_tolerates_transient_inspect_failures() -> None:
    from appsec_review.container_runtime.windows_codeql_build import _wait_for_container_exit

    calls: list[int] = []

    class _FlakyClient:
        def checked(self, *_args: str) -> bytes:
            calls.append(1)
            if len(calls) <= 3:
                raise RuntimeError("transient TLS read reset")
            if len(calls) == 4:
                return b'{"Running": true, "ExitCode": 0}'
            return b'{"Running": false, "ExitCode": 0}'

    code = _wait_for_container_exit(
        _FlakyClient(),  # type: ignore[arg-type]
        "a" * 64,
        poll_interval_seconds=0.001,
        max_consecutive_failures=6,
    )
    assert code == 0
    assert len(calls) == 5

    class _AlwaysBrokenClient:
        def checked(self, *_args: str) -> bytes:
            raise RuntimeError("daemon unreachable")

    with pytest.raises(RuntimeError, match="consecutive times"):
        _wait_for_container_exit(
            _AlwaysBrokenClient(),  # type: ignore[arg-type]
            "a" * 64,
            poll_interval_seconds=0.001,
            max_consecutive_failures=3,
        )


def test_subst_mount_source_location_prefix_maps_back_to_target_root(tmp_path: Path) -> None:
    from appsec_review.jobs.job_codeql_analysis import sarif, source_coverage

    db_dir = tmp_path / "codeql-db"
    db_dir.mkdir()
    (db_dir / "codeql-database.yml").write_text(
        "primaryLanguage: cpp\n"
        "finalised: true\n"
        "sourceLocationPrefix: C:\\mounts\\drive_d\\Builds\\Engine\\code\n",
        encoding="utf-8",
    )
    with zipfile.ZipFile(db_dir / "src.zip", "w") as zf:
        zf.writestr("C_/mounts/drive_d/Builds/Engine/code/client/render.cpp", "int render() { return 1; }\n")
        zf.writestr("C_/mounts/drive_d/Builds/Engine/libs/sdk/ext.cpp", "int ext() { return 0; }\n")

    detected_prefix = source_coverage.database_source_location_prefix(db_dir)
    assert detected_prefix == r"C:\mounts\drive_d\Builds\Engine\code"

    archived = source_coverage.archived_files(db_dir, source_prefix=r"D:\Builds\Engine\code")
    assert archived is not None
    assert "client/render.cpp" in archived

    files = [{"path": "client/render.cpp", "sha256": "d" * 64}]
    prefixes = (r"D:\Builds\Engine\code", detected_prefix)

    # Case 1: %SRCROOT%-relative SARIF URI
    mapped_rel = sarif.map_location(
        {"artifactLocation": {"uri": "client/render.cpp", "uriBaseId": "%SRCROOT%"}, "region": {"startLine": 12}},
        files=files,
        root=".",
        uri_bases={"%SRCROOT%": {"uri": "file:///C:/mounts/drive_d/Builds/Engine/code/"}},
        source_prefixes=prefixes,
    )
    assert mapped_rel.path == "client/render.cpp"
    assert mapped_rel.confidence == 1.0

    # Case 2: Absolute file:///C:/mounts/drive_d/... SARIF URI
    mapped_abs = sarif.map_location(
        {
            "artifactLocation": {"uri": "file:///C:/mounts/drive_d/Builds/Engine/code/client/render.cpp"},
            "region": {"startLine": 12},
        },
        files=files,
        root=".",
        source_prefixes=prefixes,
    )
    assert mapped_abs.path == "client/render.cpp"
    assert mapped_abs.confidence == 1.0


def test_execute_windows_codeql_container_build_end_to_end_against_real_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json as _json
    import subprocess as _subprocess
    from appsec_review.container_runtime import windows_codeql_build as wcb

    image_id = "sha256:" + ("e" * 64)
    cid = "f" * 64
    yml_bytes = b"primaryLanguage: cpp\nfinalised: true\nsourceLocationPrefix: C:\\mounts\\drive_d\\Builds\\src\n"
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr("C_/mounts/drive_d/Builds/src/main.cpp", "int main() { return 0; }\n")
    zip_bytes = zip_buf.getvalue()
    exe_bytes = b"MZ" + b"\x00" * 62

    def _tar_bytes(entries: dict[str, bytes]) -> bytes:
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as tf:
            for name, payload in entries.items():
                ti = tarfile.TarInfo(name)
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
        return out.getvalue()

    def _run_case(*, succeed: bool, out_dir: Path) -> None:
        removed = {"flag": False}
        res_doc = {
            "schema": "appsec-review/windows-script-build/1",
            "status": "SUCCEEDED" if succeed else "FAILED",
            "error": "" if succeed else "compiler returned exit 3",
            "build_id": "e2e",
            "language": "cpp",
            "codeql_version": "2.27.0",
            "archived_source_file_count": 1,
            "codeql_database_yml_sha256": hashlib.sha256(yml_bytes).hexdigest(),
            "src_zip_sha256": hashlib.sha256(zip_bytes).hexdigest(),
            "artifacts": (
                [
                    {
                        "relative_path": "bin/game.exe",
                        "size_bytes": len(exe_bytes),
                        "sha256": hashlib.sha256(exe_bytes).hexdigest(),
                    }
                ]
                if succeed
                else []
            ),
        }
        result_tar = _tar_bytes({"result.json": _json.dumps(res_doc).encode("utf-8")})
        logs_tar = _tar_bytes({"logs/codeql-create.stderr.log": b"real codeql log line\n"})
        progress_tar = _tar_bytes({"progress.json": b'{"phase":"done"}'})
        db_tar = _tar_bytes(
            {
                "codeql-db/codeql-database.yml": yml_bytes,
                "codeql-db/src.zip": zip_bytes,
            }
        )
        art_tar = _tar_bytes({"artifacts/bin/game.exe": exe_bytes})

        def _fake_run(argv: list[str], **kwargs: object) -> _subprocess.CompletedProcess[bytes]:
            if "context" in argv and "inspect" in argv:
                body = _json.dumps(
                    {
                        "Name": "windows-codeql",
                        "Endpoints": {"docker": {"Host": "tcp://172.30.32.1:2376", "SkipTLSVerify": False}},
                        "TLSMaterial": {"docker": ["ca.pem", "cert.pem", "key.pem"]},
                    }
                ).encode()
                return _subprocess.CompletedProcess(argv, 0, body, b"")
            if "info" in argv:
                return _subprocess.CompletedProcess(argv, 0, b"windows\n", b"")
            if "network" in argv and "inspect" in argv:
                return _subprocess.CompletedProcess(argv, 0, b'{"Driver": "private"}', b"")
            if "image" in argv and "inspect" in argv:
                body = _json.dumps({"Id": image_id, "Os": "windows", "Architecture": "amd64"}).encode()
                return _subprocess.CompletedProcess(argv, 0, body, b"")
            if "create" in argv:
                return _subprocess.CompletedProcess(argv, 0, (cid + "\n").encode(), b"")
            if "cp" in argv or "start" in argv:
                return _subprocess.CompletedProcess(argv, 0, b"", b"")
            if "rm" in argv:
                removed["flag"] = True
                return _subprocess.CompletedProcess(argv, 0, b"", b"")
            if "container" in argv and "inspect" in argv:
                if removed["flag"]:
                    return _subprocess.CompletedProcess(argv, 1, b"", b"Error: No such container")
                code = 0 if succeed else 1
                return _subprocess.CompletedProcess(
                    argv, 0, _json.dumps({"Running": False, "ExitCode": code}).encode(), b""
                )
            raise AssertionError(f"Unexpected docker argv: {argv}")

        class _FakePopen:
            def __init__(self, argv: list[str], **_kwargs: object) -> None:
                src = argv[4]
                if src.endswith("logs"):
                    payload = logs_tar
                elif src.endswith("progress.json"):
                    payload = progress_tar
                elif src.endswith("result.json"):
                    payload = result_tar
                elif src.endswith("codeql-db"):
                    payload = db_tar
                elif src.endswith("artifacts"):
                    payload = art_tar
                else:
                    raise AssertionError(f"Unexpected docker cp source: {src}")
                self.stdout = io.BytesIO(payload)
                self.returncode = 0

            def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
                del timeout
                return b"", b""

            def poll(self) -> int:
                return 0

        monkeypatch.setattr(wcb.subprocess, "run", _fake_run)
        monkeypatch.setattr(wcb.subprocess, "Popen", _FakePopen)

        settings = WindowsBuildScriptSettings(
            enabled=True,
            id="e2e",
            language="cpp",
            shell="cmd",
            script=r"D:\Builds\src\build.bat",
            source_root=r"D:\Builds\src",
            working_directory=r"D:\Builds\src",
            docker_context="windows-codeql",
            docker_network="appsec-build-offline",
            docker_image="audit-codeql-windows:custom-2.27.0",
            docker_image_id=image_id,
            allow_host_paths=True,
        )
        if succeed:
            res = wcb.execute_windows_codeql_container_build(settings, out_dir)
            assert res.archived_source_file_count == 1
            assert (res.logs_dir / "codeql-create.stderr.log").is_file()
            assert len(res.artifacts) == 1
        else:
            with pytest.raises(RuntimeError, match="compiler returned exit 3"):
                wcb.execute_windows_codeql_container_build(settings, out_dir)
            assert (out_dir / "logs" / "codeql-create.stderr.log").is_file()
        assert removed["flag"] is True

    _run_case(succeed=True, out_dir=tmp_path / "ok")
    _run_case(succeed=False, out_dir=tmp_path / "fail")


def test_unconfirmed_cleanup_preserves_verified_build_but_quarantines_resources(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import json as _json
    import subprocess as _subprocess
    from appsec_review.container_runtime import windows_codeql_build as wcb
    from appsec_review.runtime import resources as _resources

    image_id = "sha256:" + ("9" * 64)
    cid = "8" * 64
    yml_bytes = b"primaryLanguage: cpp\nfinalised: true\nsourceLocationPrefix: C:\\mounts\\drive_d\\Builds\\src\n"
    zip_buf = io.BytesIO()
    with zipfile.ZipFile(zip_buf, "w") as zf:
        zf.writestr("C_/mounts/drive_d/Builds/src/main.cpp", "int main() { return 0; }\n")
    zip_bytes = zip_buf.getvalue()

    def _tar_bytes(entries: dict[str, bytes]) -> bytes:
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w") as tf:
            for name, payload in entries.items():
                ti = tarfile.TarInfo(name)
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
        return out.getvalue()

    res_doc = {
        "schema": "appsec-review/windows-script-build/1",
        "status": "SUCCEEDED",
        "build_id": "keep-res",
        "language": "cpp",
        "codeql_version": "2.27.0",
        "archived_source_file_count": 1,
        "codeql_database_yml_sha256": hashlib.sha256(yml_bytes).hexdigest(),
        "src_zip_sha256": hashlib.sha256(zip_bytes).hexdigest(),
        "artifacts": [],
    }
    result_tar = _tar_bytes({"result.json": _json.dumps(res_doc).encode("utf-8")})
    logs_tar = _tar_bytes({"logs/codeql-create.stderr.log": b"ok\n"})
    progress_tar = _tar_bytes({"progress.json": b'{"phase":"done"}'})
    db_tar = _tar_bytes({"codeql-db/codeql-database.yml": yml_bytes, "codeql-db/src.zip": zip_bytes})

    removed = {"flag": False}
    quarantined: list[str] = []

    def _fake_run(argv: list[str], **_kwargs: object) -> _subprocess.CompletedProcess[bytes]:
        if "context" in argv and "inspect" in argv:
            body = _json.dumps(
                {
                    "Name": "windows-codeql",
                    "Endpoints": {"docker": {"Host": "tcp://172.30.32.1:2376", "SkipTLSVerify": False}},
                    "TLSMaterial": {"docker": ["ca.pem", "cert.pem", "key.pem"]},
                }
            ).encode()
            return _subprocess.CompletedProcess(argv, 0, body, b"")
        if "info" in argv:
            return _subprocess.CompletedProcess(argv, 0, b"windows\n", b"")
        if "network" in argv and "inspect" in argv:
            return _subprocess.CompletedProcess(argv, 0, b'{"Driver": "private"}', b"")
        if "image" in argv and "inspect" in argv:
            body = _json.dumps({"Id": image_id, "Os": "windows", "Architecture": "amd64"}).encode()
            return _subprocess.CompletedProcess(argv, 0, body, b"")
        if "create" in argv:
            return _subprocess.CompletedProcess(argv, 0, (cid + "\n").encode(), b"")
        if "cp" in argv or "start" in argv:
            return _subprocess.CompletedProcess(argv, 0, b"", b"")
        if "rm" in argv:
            removed["flag"] = True
            return _subprocess.CompletedProcess(argv, 0, b"", b"")
        if "container" in argv and "inspect" in argv:
            if removed["flag"]:
                # Simulate dropped TLS connection instead of "No such container": must NOT count as absent!
                return _subprocess.CompletedProcess(argv, 1, b"", b"tls: connection reset by peer")
            return _subprocess.CompletedProcess(argv, 0, b'{"Running": false, "ExitCode": 0}', b"")
        raise AssertionError(f"Unexpected argv: {argv}")

    class _FakePopen:
        def __init__(self, argv: list[str], **_kwargs: object) -> None:
            src = argv[4]
            payload = (
                logs_tar if src.endswith("logs")
                else progress_tar if src.endswith("progress.json")
                else result_tar if src.endswith("result.json")
                else db_tar
            )
            self.stdout = io.BytesIO(payload)
            self.returncode = 0

        def communicate(self, timeout: float | None = None) -> tuple[bytes, bytes]:
            del timeout
            return b"", b""

        def poll(self) -> int:
            return 0

    monkeypatch.setattr(wcb.subprocess, "run", _fake_run)
    monkeypatch.setattr(wcb.subprocess, "Popen", _FakePopen)
    orig_quarantine = _resources.quarantine_resources
    monkeypatch.setattr(
        _resources,
        "quarantine_resources",
        lambda reason: (quarantined.append(reason), orig_quarantine(reason)),
    )

    settings = WindowsBuildScriptSettings(
        enabled=True,
        id="keep-res",
        language="cpp",
        shell="cmd",
        script=r"D:\Builds\src\build.bat",
        source_root=r"D:\Builds\src",
        working_directory=r"D:\Builds\src",
        docker_context="windows-codeql",
        docker_network="appsec-build-offline",
        docker_image="audit-codeql-windows:custom-2.27.0",
        docker_image_id=image_id,
        allow_host_paths=True,
    )
    res = wcb.execute_windows_codeql_container_build(settings, tmp_path / "keep")
    assert res.archived_source_file_count == 1
    assert quarantined == ["windows_codeql_removal_unconfirmed"]


def test_extractor_failures_in_a_linux_build_use_posix_paths(tmp_path: Path) -> None:
    root = "/scratch/workspace"
    logs = tmp_path / "log" / "extractor"
    logs.mkdir(parents=True)
    header = "nope/" + "d" * 280 + ".h"
    for index, source in enumerate(("bad.cpp", "BAD.cpp", "'two words.cpp'")):
        (logs / f"{index}.log").write_text("\n".join((
            f"[E 00:37:46 125] Current directory: {root}/src",
            f"[E 00:37:46 125] Processed command line: /codeql/extractor --trapfolder /t -- {source}",
            f'[E 00:37:46 125] Warning[extractor-c++]: In construct_text_message: "{source}", line 2: '
            f'catastrophic error: cannot open source file "{header}"',
            f'  #include "{header}"', "")), encoding="utf-8")
    report = scan_extractor_logs(tmp_path, root)
    assert sorted(report["affected_files"]) == ["src/BAD.cpp", "src/bad.cpp", "src/two words.cpp"]
    assert report["fully_checked"] is True
    failure, *_ = report["failures"]
    assert failure["header"] == header
    assert failure["at_windows_path_limit"] is False
    assert "path limit" not in extraction_gaps(report)[0]
