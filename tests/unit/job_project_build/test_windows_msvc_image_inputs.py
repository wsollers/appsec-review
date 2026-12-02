"""Exercise the image's actual reader, never MSBuild, a target, or a container."""

import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[3]
IMAGE = ROOT / "containers" / "buildenv" / "msvc"
CANARY = ROOT / "deploy" / "windows" / "canary"
pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="requires the Windows Framework and NTFS")


@pytest.mark.parametrize("case", ["clean", "custom-target", "stale-pin", "ambient-import"])
def test_stages_only_fresh_declarative_inputs(tmp_path, case):
    framework = Path(os.environ["SystemRoot"]) / "Microsoft.NET" / "Framework64" / "v4.0.30319"
    if not (framework / "csc.exe").is_file():
        pytest.skip("missing Windows .NET Framework x64 compiler for the trusted reader")
    src, dest = tmp_path / "source", tmp_path / "stage"
    src.mkdir()
    dest.mkdir()
    project = src / "canary.vcxproj"
    shutil.copyfile(CANARY / project.name, project)
    shutil.copyfile(CANARY / "main.cpp", src / "main.cpp")
    for prebuilt in ("product.exe", "product.pdb", "msbuild.binlog", "result.json"):
        (src / prebuilt).write_bytes(b"pre-existing bytes")
    if case == "custom-target":
        project.write_text(project.read_text().replace(
            "</Project>", '<Target Name="Other" BeforeTargets="Build" /></Project>'
        ))
    if case == "ambient-import":
        (src / "Directory.Build.props").write_text("<Project />")
    digest = hashlib.sha256(project.read_bytes()).hexdigest() if case != "stale-pin" else "0" * 64
    env = {**os.environ, "TEMP": str(tmp_path), "TMP": str(tmp_path), "TEST_SOURCE": str(src),
           "TEST_DEST": str(dest), "TEST_DLL": str(tmp_path / "reader.dll"), "TEST_HASH": digest}
    subprocess.run(
        [str(framework / "csc.exe"), "/nologo", "/noconfig", "/target:library", "/out:reader.dll",
         "/reference:System.dll", "/reference:System.Core.dll", "/reference:System.Xml.dll",
         "/reference:System.Xml.Linq.dll", str(IMAGE / "ProjectInput.cs")],
        cwd=tmp_path, env=env, check=True, timeout=5,
    )
    ps = Path(os.environ["SystemRoot"]) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    result = subprocess.run(
        [str(ps), "-NoProfile", "-NonInteractive", "-Command",
         "$ErrorActionPreference='Stop'; Add-Type -Path $env:TEST_DLL; "
         "try { [ProjectInput]::Prepare($env:TEST_SOURCE,'canary.vcxproj',$env:TEST_HASH,"
         "'10.0.22621.0',$env:TEST_DEST) } catch { exit 3 }; exit 0"],
        cwd=tmp_path, env=env, check=False, timeout=5,
    )
    if case == "clean":
        assert result.returncode == 0
        assert {file.name for file in dest.iterdir()} == {"main.cpp", "worker.vcxproj"}
    else:
        assert result.returncode == 3
        assert not list(dest.iterdir())
