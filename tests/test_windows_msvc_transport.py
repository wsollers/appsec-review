"""Offline tests: the Windows daemon and signature envelope boundary are fakes."""
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import sys
import tarfile
from unittest.mock import Mock

import pytest

from appsec_review.config.windows_msvc import WindowsMsvcProfile
from appsec_review.container_runtime import windows_msvc as adapter


pytestmark = pytest.mark.skipif(sys.platform != "linux", reason="transport requires native Linux path custody")
_PROFILE = WindowsMsvcProfile("msvc-test", "example/worker:private", "sha256:" + "1" * 64,
                              "14.44.35207", "10.0.26100.0", "2" * 64, "3" * 64)
_ID = "4" * 64
_BINDING = "5" * 64
_DESCRIPTOR = b"pinned descriptor bytes"
_FIXTURES = Path(__file__).parent / "fixtures" / "debug_symbols"


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _archive(root, files, extra=None):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        top = tarfile.TarInfo(root)
        top.type = tarfile.DIRTYPE
        archive.addfile(top)
        for name, data in files.items():
            member = tarfile.TarInfo(f"{root}/{name}")
            member.size = len(data)
            archive.addfile(member, io.BytesIO(data))
        if extra is not None:
            archive.addfile(extra, io.BytesIO(b"x" * extra.size))
    return buffer.getvalue()


class Daemon:
    def __init__(self):
        self.problem = None
        self.commands = []
        self.files = {f"product.{ext}": (_FIXTURES / f"msvc-tiny.{ext}").read_bytes() for ext in ("exe", "pdb")}
        self.files["msbuild.binlog"] = b"private example log"
        self.config = {"User": "ContainerUser", "Entrypoint": list(adapter._ENTRYPOINT), "Cmd": None}

    def run(self, argv, timeout, *, stdout, output_bytes):
        assert 0 < timeout <= 90 and 0 < output_bytes <= 65536
        if argv[0] == "prlimit":
            assert argv[1].startswith("--fsize=") and argv[2] == "--" and stdout is not None
            argv = argv[3:]
        assert argv[:3] == ["docker", "--context", _PROFILE.docker_context]
        command = argv[3:]
        self.commands.append(command)
        op = command[0]
        if op == "context":
            value = json.dumps({"Name": _PROFILE.docker_context, "Endpoints": {"docker": {
                "Host": "tcp://worker:2376", "SkipTLSVerify": self.problem == "unauthenticated"}},
                "TLSMaterial": {"docker": ["ca.pem", "cert.pem", "key.pem"]}}).encode()
        elif op == "info":
            value = b"windows"
        elif op == "network":
            value = b"null"
        elif op == "image":
            image = {"Id": _PROFILE.image_id, "Config": self.config, "Os": "windows", "Architecture": "amd64",
                     "RepoTags": [_PROFILE.image_tag]}
            if self.problem == "wrong-image":
                image["Id"] = "sha256:" + "0" * 64
            value = json.dumps(image).encode()
        elif op == "create":
            value = _ID.encode()
        elif op == "container" and command[3] == "{{json .}}":
            value = json.dumps({
                "Id": _ID, "Image": _PROFILE.image_id, "State": {"Status": "created"},
                "Config": {**self.config, "Labels": {adapter._LABEL: _BINDING}, "Healthcheck": {"Test": ["NONE"]}},
                "HostConfig": {"NetworkMode": "none", "Isolation": "hyperv", "CpuCount": 2,
                               "Memory": 4 * 1024**3, "StorageOpt": {"size": "20G"},
                               "LogConfig": {"Type": "none"}, "RestartPolicy": {"Name": "no"}},
            }).encode()
        elif op == "cp" and command[-1] == "-":
            if command[1].endswith(r"C:\work"):
                stdout.write(_archive("work", {"result.json": b"stale"} if self.problem == "stale" else {}))
            else:
                identities = {name: {"path": name, "size_bytes": len(data), "sha256": _digest(data)}
                              for name, data in self.files.items()}
                manifest = {
                    "schema": "appsec-review/msvc-result/1", "request_identity": _BINDING, "status": "SUCCEEDED",
                    "outputs": [identities["product.exe"], identities["product.pdb"]], "gaps": [],
                    "binlog": identities["msbuild.binlog"],
                }
                if self.problem == "replay":
                    manifest["request_identity"] = "f" * 64
                if self.problem == "digest":
                    manifest["binlog"]["sha256"] = "0" * 64
                files = self.files
                if self.problem == "compile-failure":
                    files = {"msbuild.binlog": self.files["msbuild.binlog"]}
                    manifest.update(status="FAILED", outputs=[], gaps=["windows_msvc_build_failed"])
                stdout.write(_archive("result", {**files, "result.json": json.dumps(manifest).encode()}))
            value = b""
        elif op == "cp":
            assert command[-1] == _ID + r":C:\work"
            upload = Path(command[1])
            self.request = json.loads((upload / "request.json").read_bytes())
            assert (upload / "src" / self.request["project"]).read_bytes() == _DESCRIPTOR
            assert not (upload / "src" / "opaque.data").exists()
            value = b""
        elif op in {"start", "rm"}:
            value = _ID.encode()
        elif op == "wait":
            if self.problem == "timeout":
                return None, b"", b"", True
            value = b"0"
        elif command[:4] == ["container", "inspect", "--format", "{{.Id}}"]:
            if self.problem == "unconfirmed":
                return 1, b"", b"daemon unavailable", False
            return 1, b"", f"Error: No such container: {_ID}".encode(), False
        else:
            raise AssertionError(f"unexpected operation {command}")
        return 0, value, b"", False


@pytest.fixture
def build(tmp_path, monkeypatch):
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.vcxproj").write_bytes(_DESCRIPTOR)
    destination = tmp_path / "export"
    options = dict(workspace=source, destination=destination, project="app.vcxproj",
                   project_sha256=_digest(_DESCRIPTOR), request_identity=_BINDING, timeout_seconds=90)
    verifier = Mock()
    daemon = Daemon()
    monkeypatch.setattr(adapter.safety, "run_process", daemon.run)
    monkeypatch.setattr(adapter, "default_image_verifier", lambda: verifier)
    return options, daemon, verifier


def test_pinned_build_publishes_only_after_removal(build):
    options, daemon, verifier = build
    result = adapter.build_msvc(_PROFILE, **options)
    verifier.verify.assert_called_once_with(_PROFILE.image_id, reference=_PROFILE.image_tag)
    create, = [c for c in daemon.commands if c[0] == "create"]
    assert create[-1] == _PROFILE.image_id and "--pull=never" in create
    assert {"--network=none", "--isolation=hyperv", "--user=ContainerUser"} <= set(create)
    assert not any(c.startswith(("--volume", "--mount", "--entrypoint")) for c in create)
    assert daemon.request["request_identity"] == _BINDING and daemon.request["cl_sha256"] == _PROFILE.cl_sha256
    assert [c[0] for c in daemon.commands][-2:] == ["rm", "container"]
    for row in [*result["outputs"], result["binlog"]]:
        path = options["destination"] / row["path"]
        assert _digest(path.read_bytes()) == row["sha256"]
        assert stat.S_IMODE(path.stat().st_mode) == 0o400
    assert [p.name for p in options["destination"].iterdir()] == ["result"]


@pytest.mark.parametrize("problem", ["wrong-image", "stale", "replay", "digest", "prebuilt", "pdb",
                                     "unconfirmed", "timeout"])
def test_no_success_from_unverified_bytes_or_cleanup(build, problem):
    options, daemon, _ = build
    daemon.problem = problem
    if problem == "prebuilt":
        (options["workspace"] / "opaque.data").write_bytes(daemon.files["product.exe"])
    if problem == "pdb":
        daemon.files["product.pdb"] = (_FIXTURES / "msvc-inline.pdb").read_bytes()
    with pytest.raises((ValueError, RuntimeError, TimeoutError)):
        adapter.build_msvc(_PROFILE, **options)
    assert not list(options["destination"].iterdir())
    assert ("start" in [c[0] for c in daemon.commands]) == (problem not in {"wrong-image", "stale"})
    assert ("rm" in [c[0] for c in daemon.commands]) == (problem != "wrong-image")


def test_compile_failure_keeps_only_the_protected_log(build):
    options, daemon, _ = build
    daemon.problem = "compile-failure"
    result = adapter.build_msvc(_PROFILE, **options)
    assert result["status"] == "FAILED" and result["outputs"] == []
    assert (options["destination"] / result["binlog"]["path"]).read_bytes() == daemon.files["msbuild.binlog"]


def test_context_must_authenticate_before_any_source_leaves_host(build):
    options, daemon, _ = build
    daemon.problem = "unauthenticated"
    with pytest.raises(ValueError, match="authenticated TLS"):
        adapter.build_msvc(_PROFILE, **options)
    assert [c[0] for c in daemon.commands] == ["context"]


@pytest.mark.parametrize("problem", ["native", "descriptor", "destination", "case", "link", "hardlink",
                                     "device", "ads", "alias", "implicit"])
def test_rejects_ambiguous_requests_before_contacting_daemon(build, monkeypatch, problem):
    options, daemon, _ = build
    src = options["workspace"]
    if problem == "native":
        monkeypatch.setenv("APPSEC_NATIVE_ENGINE", "1")
    elif problem == "descriptor":
        (src / "app.vcxproj").write_bytes(b"changed")
    elif problem == "destination":
        options["destination"].mkdir(mode=0o700)
        (options["destination"] / "result.json").write_text("stale")
    elif problem == "case":
        (src / "APP.VCXPROJ").touch()
    elif problem == "link":
        (src / "outside").symlink_to(src.parent, target_is_directory=True)
    elif problem == "hardlink":
        os.link(src / "app.vcxproj", src / "alias.txt")
    else:
        (src / {"device": "NUL.txt", "ads": "test.h:hidden", "alias": "short~1",
                "implicit": "Directory.Build.props"}[problem]).touch()
    with pytest.raises((ValueError, RuntimeError)):
        adapter.build_msvc(_PROFILE, **options)
    assert not daemon.commands


@pytest.mark.parametrize("kind", ["junction", "hardlink", "pax", "parent", "case"])
def test_archive_rejects_noncanonical_entries_without_extracting(tmp_path, kind):
    path = {"parent": "../escape", "case": "RESULT/product.exe"}.get(kind, "result/product.exe")
    member = tarfile.TarInfo(path)
    if kind in {"junction", "hardlink"}:
        member.type = tarfile.SYMTYPE if kind == "junction" else tarfile.LNKTYPE
        member.linkname = "../escape"
    elif kind == "pax":
        member.pax_headers = {"MSWINDOWS.fileattr": "1024"}
    if member.isreg():
        member.size = 1
    buffer = io.BytesIO(_archive("result", {}, extra=member))
    with pytest.raises(ValueError):
        adapter.transfer._read_archive(buffer, "result", tmp_path, lambda: None)
    assert not list(tmp_path.iterdir())
