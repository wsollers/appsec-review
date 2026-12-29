"""Use the existing inert MSVC fixtures; only the remote build and frozen configuration are supplied."""
from dataclasses import asdict
from pathlib import Path
import shutil
import struct
from types import SimpleNamespace

import pytest

from appsec_review.config.windows_msvc import WindowsMsvcProfile
from appsec_review.config.compiler_target import CompilerTarget
from appsec_review.debug_symbols.readers import extract_symbols
from appsec_review.jobs.build_iterations import digest
from appsec_review.jobs.build_workspace import BuildWorkspace
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.job_artifact_indexing.job import ArtifactIndexIntegrityError, _validate_receipts
from appsec_review.jobs.job_debug_symbol_indexing.job import _producer_image, _reader_build_image
from appsec_review.jobs.job_language_build import windows
from appsec_review.jobs.windows_msvc_admission import windows_image, windows_recipe
from appsec_review.storage import file_sha256
from appsec_review.storage.shared import reference
from tests.test_debug_symbol_readers import export_pdb


_FIXTURES = Path(__file__).resolve().parents[2] / "fixtures" / "debug_symbols"


def _case(tmp_path, monkeypatch, *, prebuilt=False):
    source = tmp_path / "source"
    source.mkdir()
    (source / "app.vcxproj").write_text(
        '<Project xmlns="http://schemas.microsoft.com/developer/msbuild/2003">'
        '<ItemGroup><ClCompile Include="tiny.c"/></ItemGroup></Project>')
    shutil.copyfile(_FIXTURES / "tiny.c", source / "tiny.c")
    if prebuilt:
        shutil.copyfile(_FIXTURES / "msvc-tiny.exe", source / "unrelated.dat")
    profile = WindowsMsvcProfile("win-engine", "private/msvc:release", "sha256:" + "1" * 64,
                                 "14.44.35207", "10.0.26100.0", "2" * 64, "3" * 64)
    monkeypatch.setattr(windows, "configuration_snapshot", lambda root, sha: SimpleNamespace(
        document={"jobs": {"job_project_build": {"settings": {"windows_msvc": {"enabled": True, **asdict(profile)}}}}}))
    root = tmp_path / "run"
    root.mkdir()
    snapshot = source_fingerprint(source)
    shared = BuildWorkspace(root)
    generation = shared.materialize(source, snapshot)
    # Other producers can change the shared tree; this must not change the Windows input.
    (shared.paths.target / "tiny.c").write_bytes(b"not the admitted source")
    settings = {"command_timeout_seconds": 123, "artifact_count_limit": 8}
    unit = SimpleNamespace(job=SimpleNamespace(run_root=root, run_id=root.name, attempt_id="iteration-a",
        source_fingerprint=snapshot, resolved_config_sha256="a" * 64, config=SimpleNamespace(settings=settings)))
    binding = {"project": "app.vcxproj", "project_sha256": file_sha256(source / "app.vcxproj"),
               "configuration": "Release", "platform": "x64", "profile": asdict(profile)}
    dispatch = {"build_unit_id": "build-unit-" + "0" * 20, "family": "native", "root": ".",
                "build_system": "msbuild", "windows_msvc": binding,
                "preparation_identity": "d" * 64, "topology_refinement": {"sha256": "e" * 64}}
    recipe = windows_recipe(dispatch, binding)
    image = windows_image(binding, recipe)
    dispatch.update(recipe=recipe, image=image, recipe_identity=image["recipe_identity"])
    accepted = {"project_build_handoff_sha256": "b" * 64}
    dispatch.update(accepted)
    request = {"run_id": root.name, "attempt_id": unit.job.attempt_id, "language_build_attempt_id": "attempt_0001",
               "generation": generation, "interfaces": [], "products": None, "binding": {"source_identity": snapshot}}
    bound = {"selection": {"status": "selected", "selection_id": "9" * 64,
                           "required_axes": {"os": "windows", "isa": "x86_64"}}, "windows_msvc": binding}
    return unit, dispatch, accepted, request, bound, "c" * 64


def _executor(calls, variant):
    def build(profile, *, workspace, destination, project, project_sha256, request_identity, timeout_seconds):
        assert file_sha256(workspace / project) == project_sha256
        assert file_sha256(workspace / "tiny.c") == file_sha256(_FIXTURES / "tiny.c")
        assert not list(destination.iterdir())
        assert profile.docker_context == "win-engine" and timeout_seconds == 123
        calls.append(request_identity)
        if variant == "toolchain":
            return {"status": "FAILED", "outputs": [], "binlog": None, "gaps": ["windows_msvc_toolchain_pin_mismatch"]}
        result = destination / "result"
        result.mkdir()
        exe, pdb = result / "product.exe", result / "product.pdb"
        shutil.copyfile(_FIXTURES / "msvc-tiny.exe", exe)
        shutil.copyfile(_FIXTURES / ("msvc-inline.pdb" if variant == "wrong-pdb" else "msvc-tiny.pdb"), pdb)
        if variant == "arm64":
            data = bytearray(exe.read_bytes())
            struct.pack_into("<H", data, struct.unpack_from("<I", data, 60)[0] + 4, 0xAA64)
            exe.write_bytes(data)
        log = result / "msbuild.binlog"
        log.write_bytes(b"protected diagnostic content")
        return {"status": "SUCCEEDED", "gaps": [windows.CAPTURE_GAP],
                "outputs": [reference(destination, p) for p in (exe, pdb)], "binlog": reference(destination, log)}
    return build


def test_compile_once_publishes_matched_outputs_not_replay_authority(tmp_path, monkeypatch):
    args = _case(tmp_path, monkeypatch)
    unit, dispatch, _, request, _, _ = args
    calls = []
    receipt = windows.execute(*args, build=_executor(calls, "valid"))
    assert calls == [digest(receipt["request_binding"])]
    assert receipt["request_binding"]["iteration_request_sha256"] == digest(request)
    assert receipt["request_binding"]["declared_translation_units"][0]["sha256"] == file_sha256(_FIXTURES / "tiny.c")
    assert receipt["commands"] == receipt["tool_invocations"] == []
    assert receipt["capture_provenance"]["observed_translation_units"] == []
    assert not receipt["capture_provenance"]["complete"]
    assert receipt["build_outcome"] == "built" and receipt["terminal_status"] == "COMPLETED_WITH_GAPS"
    root = unit.job.run_root
    assert not list((root / receipt["workspace"]).rglob("*.binlog"))
    assert (root / receipt["capture_provenance"]["binlog"]["path"]).read_bytes() == b"protected diagnostic content"
    validated, _ = _validate_receipts(root, unit.job.source_fingerprint, [receipt])
    assert {item["kind"] for item in validated[0]["validated_artifacts"]} == {"executable", "debug-information"}
    producer = _producer_image(receipt)
    assert producer["image_id"] == dispatch["image"]["image_id"] and _reader_build_image(producer) is None
    pair = {item["kind"]: root / item["path"] for item in validated[0]["validated_artifacts"]}

    def export(name, arguments, source, **limits):
        assert name == "native_pdb" and source == pair["debug-information"]
        return export_pdb(tmp_path, source)

    export.identity = "fixture-pdb-reader"
    symbols = extract_symbols(pair["executable"], pair["debug-information"], target=CompilerTarget.MSVC,
                              settings={}, exporter=export)
    assert symbols.records and symbols.producer == export.identity
    receipt["request_binding"]["attempt_id"] = "other"
    with pytest.raises(ArtifactIndexIntegrityError):
        _validate_receipts(root, unit.job.source_fingerprint, [receipt])


@pytest.mark.parametrize("variant,expected", [
    ("wrong-pdb", "pdb_identity_mismatch"), ("arm64", "windows_msvc_expected_x64_executable"),
    ("prebuilt", "windows_msvc_product_matches_preexisting_input"),
    ("toolchain", "windows_msvc_toolchain_pin_mismatch"),
])
def test_failed_pairs_or_toolchain_never_publish_products(tmp_path, monkeypatch, variant, expected):
    args = _case(tmp_path, monkeypatch, prebuilt=variant == "prebuilt")
    receipt = windows.execute(*args, build=_executor([], variant))
    assert receipt["artifacts"] == [] and receipt["product_identity"] is None
    assert receipt["image"]["executor_kind"] == "windows-container"
    assert receipt["build_outcome"] == ("not_run" if variant == "toolchain" else "built")
    assert expected in {gap["reason"] for gap in receipt["gaps"]}


@pytest.mark.parametrize("change", ["sdk", "project", "recipe", "selection", "upstream"])
def test_changed_binding_never_reaches_transport(tmp_path, monkeypatch, change):
    args = _case(tmp_path, monkeypatch)
    _, dispatch, accepted, _, bound, _ = args
    if change == "sdk":
        dispatch["windows_msvc"]["profile"]["sdk_version"] = "10.0.22621.0"
        dispatch["image"] = windows_image(dispatch["windows_msvc"], dispatch["recipe"])
        dispatch["recipe_identity"] = dispatch["image"]["recipe_identity"]
    elif change == "project":
        dispatch["windows_msvc"]["project_sha256"] = "0" * 64
        dispatch["image"] = windows_image(dispatch["windows_msvc"], dispatch["recipe"])
        dispatch["recipe_identity"] = dispatch["image"]["recipe_identity"]
    elif change == "recipe":
        dispatch["recipe"]["build_commands"] = [["msbuild", "other.sln"]]
    elif change == "upstream":
        accepted["project_build_handoff_sha256"] = "0" * 64
    else:
        bound["selection"]["required_axes"]["isa"] = "x86"
    with pytest.raises(ValueError):
        windows.execute(*args, build=lambda *a, **k: pytest.fail("unadmitted dispatch"))
