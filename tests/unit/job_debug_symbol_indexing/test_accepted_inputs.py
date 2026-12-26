"""``_accepted_inputs`` reads the accepted artifact catalog (and, when supplied, the language-build
receipts) into the bounded artifact list the decision freezes. The accepted-handoff readers are
faked at the module boundary; the catalog shard and manifest are real."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from appsec_review.jobs.job_artifact_indexing import canonical_artifact_identity
from appsec_review.jobs.job_debug_symbol_indexing import job as job_module
from appsec_review.jobs.job_debug_symbol_indexing.job import FrameworkIntegrityError, _accepted_inputs
from appsec_review.storage import file_sha256
from tests.unit.job_debug_symbol_indexing.support import (
    ELF, MSF, RUN_ID, SNAPSHOT, artifact, catalog_shard, job_context, manifest, source_shard, unit,
)

IMAGE = {"image_id": "sha256:" + "d" * 64, "image_tag": "accepted/compiler:receipt", "user": "10001:10001"}
SETTINGS = {"max_artifacts": 128, "reader": {"max_input_bytes": 4096}}


@pytest.fixture
def upstream(tmp_path: Path, monkeypatch):
    """Fake the accepted artifact-index and language-build readers; the catalog shard is real."""
    context = job_context(tmp_path)
    state = type("State", (), {})()
    state.context = context
    state.accepted = None
    state.language = None
    state.calls = []
    monkeypatch.setattr(job_module, "_read_catalog",
                        lambda root: state.calls.append(("artifacts", root)) or state.accepted)
    monkeypatch.setattr(job_module, "_has_language_build",
                        lambda root: state.calls.append(("has", "job_language_build")) or state.language is not None)
    monkeypatch.setattr(job_module, "_read_language_build",
                        lambda root: state.calls.append(("language", root)) or state.language)
    return state


def _accepted(run_root, artifacts, *, snapshot=SNAPSHOT, run_id=RUN_ID, target_artifacts=None, language_sha=None,
              gaps=(), shards=None):
    indexes = [catalog_shard(run_root, artifacts, snapshot=snapshot)] if shards is None else shards
    reference = manifest(run_root, indexes, snapshot=snapshot, run_id=run_id)
    return {"schema": "appsec-review/artifact-indexing/1", "source_fingerprint": snapshot,
            "target_artifacts": [item["reference"] for item in artifacts] if target_artifacts is None else target_artifacts,
            "gaps": list(gaps), "language_build_handoff_sha256": language_sha,
            "index_manifest": reference, "handoff_sha256": "7" * 64}


def test_catalog_entries_become_bounded_artifacts_with_their_intake_references(upstream) -> None:
    run_root = upstream.context.run_root
    items = [artifact(run_root, "bin/program", ELF), artifact(run_root, "symbols/program.pdb", MSF, "debug-information"),
             artifact(run_root, "lib/libx.a", b"!<arch>", "library")]
    upstream.accepted = _accepted(run_root, items, gaps=["catalog gap"])
    result = _accepted_inputs(unit(upstream.context, "decide.target"), SETTINGS)
    assert [kind for kind, _ in upstream.calls] == ["artifacts", "has"]
    assert result["artifact_handoff_sha256"] == "7" * 64 and result["language_build_handoff_sha256"] is None
    assert result["upstream_manifest"] == upstream.accepted["index_manifest"]
    assert result["gaps"] == ["catalog gap"]
    expected = [items[0], items[1], items[2]]
    assert result["artifacts"] == [{"artifact_identity": item["artifact_identity"], "kind": item["kind"],
                                    "reference": item["reference"], "build_image": None} for item in expected]


def test_catalog_entries_without_an_intake_reference_use_their_own_payload(upstream) -> None:
    run_root = upstream.context.run_root
    items = [artifact(run_root, "bin/program", ELF)]
    upstream.accepted = _accepted(run_root, items, target_artifacts=[])
    (entry,) = _accepted_inputs(unit(upstream.context, "decide.target"), SETTINGS)["artifacts"]
    assert entry["reference"] == items[0]["reference"] and entry["build_image"] is None


@pytest.mark.parametrize("status", ["SUCCEEDED", "COMPLETED_WITH_GAPS"])
def test_language_build_receipts_bind_produced_artifacts_to_their_build_image(upstream, status) -> None:
    run_root = upstream.context.run_root
    produced = artifact(run_root, "build/app", ELF)
    produced["artifact_identity"] = canonical_artifact_identity(SNAPSHOT, "build-unit-1", produced["reference"]).value
    produced["reference"]["canonical_identity"] = produced["artifact_identity"]
    upstream.accepted = _accepted(run_root, [produced], target_artifacts=[], language_sha="f" * 64)
    upstream.language = {"source_fingerprint": SNAPSHOT, "language_build_handoff_sha256": "f" * 64, "receipts": [
        {"build_unit_id": "build-unit-1", "terminal_status": status, "build_outcome": "built", "image": IMAGE,
         "artifacts": [produced["reference"]]},
        {"build_unit_id": "build-unit-2", "terminal_status": "FAILED", "image": {}, "artifacts": [produced["reference"]]},
        "not a receipt"]}
    result = _accepted_inputs(unit(upstream.context, "decide.target"), SETTINGS)
    assert [kind for kind, _ in upstream.calls] == ["artifacts", "has", "language"]
    (entry,) = result["artifacts"]
    assert entry["build_image"] == {"image_id": IMAGE["image_id"], "user": "10001:10001"}
    assert entry["reference"] == produced["reference"] and result["language_build_handoff_sha256"] == "f" * 64


def _with_compile_database(upstream, arguments, *, sha256=None):
    run_root = upstream.context.run_root
    produced = artifact(run_root, "build/app", ELF)
    database = run_root / "native-compile-commands.json"
    database.write_text(json.dumps({"entries": [{"arguments": ["clang++", *arguments, "-c", "a.cpp"]}]}))
    upstream.accepted = _accepted(run_root, [produced], target_artifacts=[], language_sha="f" * 64)
    upstream.language = {"source_fingerprint": SNAPSHOT, "language_build_handoff_sha256": "f" * 64, "receipts": [
        {"build_unit_id": "u", "terminal_status": "SUCCEEDED", "image": IMAGE, "artifacts": [produced["reference"]],
         "native_compile_database": {"path": database.name, "sha256": sha256 or file_sha256(database)}}]}


def test_compiler_prefix_maps_of_the_accepted_build_are_kept_for_source_resolution(upstream) -> None:
    _with_compile_database(upstream, [
        "-ffile-prefix-map=/workspace=/DDNet", "-fdebug-prefix-map=/workspace/build/=/DDNet/",
        "-ffile-prefix-map=/usr=/toolchain", "-ffile-prefix-map=/workspace_evil=/DDNet",
        "-ffile-prefix-map=/workspace/../etc=/DDNet", "-ffile-prefix-map=/workspace=relative", "-DX=/workspace=/y"])
    result = _accepted_inputs(unit(upstream.context, "decide.target"), SETTINGS)
    assert result["source_path_maps"] == [["/workspace", "/DDNet"], ["/workspace/build", "/DDNet"]]
    assert result["gaps"] == []


def test_an_oversized_or_changed_compile_database_supplies_no_prefix_maps(upstream) -> None:
    _with_compile_database(upstream, ["-ffile-prefix-map=/workspace=/DDNet", "-D" + "x" * 5000])
    result = _accepted_inputs(unit(upstream.context, "decide.target"), SETTINGS)
    assert result["source_path_maps"] == []
    assert [gap.split(":")[0] for gap in result["gaps"]] == ["source_path_maps_unavailable"]
    _with_compile_database(upstream, ["-ffile-prefix-map=/workspace=/DDNet"], sha256="0" * 64)
    with pytest.raises(FrameworkIntegrityError, match="native compile database"):
        _accepted_inputs(unit(upstream.context, "decide.target"), SETTINGS)


def test_language_build_metadata_must_agree_with_the_accepted_catalog(upstream) -> None:
    run_root = upstream.context.run_root
    items = [artifact(run_root, "bin/program", ELF)]
    upstream.accepted = _accepted(run_root, items, language_sha="f" * 64)
    upstream.language = {"source_fingerprint": SNAPSHOT, "language_build_handoff_sha256": "e" * 64, "receipts": []}
    with pytest.raises(ValueError, match="language-build metadata differ"):
        _accepted_inputs(unit(upstream.context, "decide.target"), SETTINGS)
    upstream.language = {"source_fingerprint": "b" * 64, "language_build_handoff_sha256": "f" * 64, "receipts": []}
    with pytest.raises(ValueError, match="language-build metadata differ"):
        _accepted_inputs(unit(upstream.context, "decide.target"), SETTINGS)


def test_conflicting_build_images_for_one_artifact_are_an_integrity_failure(upstream) -> None:
    run_root = upstream.context.run_root
    produced = artifact(run_root, "build/app", ELF)
    upstream.accepted = _accepted(run_root, [produced], target_artifacts=[], language_sha="f" * 64)
    other = {**IMAGE, "image_id": "sha256:" + "e" * 64}
    upstream.language = {"source_fingerprint": SNAPSHOT, "language_build_handoff_sha256": "f" * 64, "receipts": [
        {"build_unit_id": "u", "terminal_status": "SUCCEEDED", "image": IMAGE, "artifacts": [produced["reference"]]},
        {"build_unit_id": "u", "terminal_status": "SUCCEEDED", "image": other, "artifacts": [produced["reference"]]}]}
    with pytest.raises(FrameworkIntegrityError, match="conflicting build image"):
        _accepted_inputs(unit(upstream.context, "decide.target"), SETTINGS)


def test_an_unpinned_receipt_image_is_refused(upstream) -> None:
    run_root = upstream.context.run_root
    produced = artifact(run_root, "build/app", ELF)
    upstream.accepted = _accepted(run_root, [produced], target_artifacts=[], language_sha="f" * 64)
    upstream.language = {"source_fingerprint": SNAPSHOT, "language_build_handoff_sha256": "f" * 64, "receipts": [
        {"build_unit_id": "u", "terminal_status": "SUCCEEDED", "image": {"image_id": "latest"},
         "artifacts": [produced["reference"]]}]}
    with pytest.raises(ValueError, match="image identity is invalid"):
        _accepted_inputs(unit(upstream.context, "decide.target"), SETTINGS)


@pytest.mark.parametrize("defect,message", [
    ("snapshot", "another target snapshot"), ("no-manifest", "no index manifest"),
    ("manifest-run", "another run or target"), ("manifest-bytes", "accepted artifact manifest integrity"),
])
def test_accepted_catalog_must_belong_to_this_run_and_snapshot(upstream, defect, message) -> None:
    run_root = upstream.context.run_root
    items = [artifact(run_root, "bin/program", ELF)]
    if defect == "snapshot":
        upstream.accepted = {**_accepted(run_root, items), "source_fingerprint": "b" * 64}
    elif defect == "no-manifest":
        upstream.accepted = {**_accepted(run_root, items), "index_manifest": None}
    elif defect == "manifest-run":
        upstream.accepted = _accepted(run_root, items, run_id="other-run")
    else:
        upstream.accepted = _accepted(run_root, items)
        (run_root / upstream.accepted["index_manifest"]["path"]).write_text("{}")
    with pytest.raises(ValueError, match=message):
        _accepted_inputs(unit(upstream.context, "decide.target"), SETTINGS)


def test_an_intake_reference_that_disagrees_with_the_catalog_identity_is_refused(upstream) -> None:
    run_root = upstream.context.run_root
    items = [artifact(run_root, "bin/program", ELF)]
    upstream.accepted = _accepted(run_root, items, target_artifacts=[{**items[0]["reference"], "sha256": "0" * 64}])
    with pytest.raises(ValueError, match="does not match catalog identity"):
        _accepted_inputs(unit(upstream.context, "decide.target"), SETTINGS)


def test_the_artifact_limit_is_a_named_gap_and_entries_are_sorted_and_unique(upstream) -> None:
    run_root = upstream.context.run_root
    items = [artifact(run_root, f"bin/program-{index}", ELF + bytes([index])) for index in range(3)]
    upstream.accepted = _accepted(run_root, items)
    result = _accepted_inputs(unit(upstream.context, "decide.target"), {"max_artifacts": 2})
    assert len(result["artifacts"]) == 2
    assert result["gaps"] == ["max_artifacts: accepted artifact catalog exceeded configured limit"]
    assert [item["artifact_identity"] for item in result["artifacts"]] == sorted(
        item["artifact_identity"] for item in items)[:2]
    full = _accepted_inputs(unit(upstream.context, "decide.target"), {"max_artifacts": 3})
    assert len(full["artifacts"]) == 3 and full["gaps"] == []


def test_the_largest_program_is_read_first_and_objects_stay_last(upstream) -> None:
    run_root = upstream.context.run_root
    items = [artifact(run_root, "bin/tool", ELF + b"a"), artifact(run_root, "bin/game", ELF + b"b" * 400),
             artifact(run_root, "bin/server", ELF + b"c" * 200), artifact(run_root, "huge.o", ELF * 90, "object")]
    upstream.accepted = _accepted(run_root, items)
    result = _accepted_inputs(unit(upstream.context, "decide.target"), SETTINGS)
    assert [item["reference"]["workspace_path"] for item in result["artifacts"]] == [
        "bin/game", "bin/server", "bin/tool", "huge.o"]


def test_only_catalog_shards_of_the_artifacts_index_are_read(upstream) -> None:
    run_root = upstream.context.run_root
    items = [artifact(run_root, "bin/program", ELF)]
    other = catalog_shard(run_root, [artifact(run_root, "bin/other", ELF + b"o")], shard_id="members-x")
    source = source_shard(run_root, b"int main;\n")
    upstream.accepted = _accepted(run_root, items, shards=[catalog_shard(run_root, items), other, source])
    result = _accepted_inputs(unit(upstream.context, "decide.target"), SETTINGS)
    assert [item["artifact_identity"] for item in result["artifacts"]] == [items[0]["artifact_identity"]]


def test_a_catalog_without_native_artifacts_is_a_named_gap(upstream) -> None:
    run_root = upstream.context.run_root
    wheel = artifact(run_root, "dist/x.whl", b"PK", "wheel")
    upstream.accepted = _accepted(run_root, [wheel], gaps=["b", "a", "a"])
    result = _accepted_inputs(unit(upstream.context, "decide.target"), SETTINGS)
    assert result["artifacts"] == []
    assert result["gaps"] == ["a", "accepted_artifacts_unavailable: no native artifact catalog entries", "b"]


def test_the_real_catalog_loader_is_called_with_the_run_root(upstream) -> None:
    run_root = upstream.context.run_root
    upstream.accepted = _accepted(run_root, [artifact(run_root, "bin/program", ELF)])
    _accepted_inputs(unit(upstream.context, "decide.target"), SETTINGS)
    assert upstream.calls[0] == ("artifacts", run_root)
    assert file_sha256(run_root / upstream.accepted["index_manifest"]["path"]) == upstream.accepted["index_manifest"]["sha256"]


def test_non_symbol_build_artifacts_and_static_libraries_are_excluded_from_the_catalog(upstream) -> None:
    from appsec_review.retrieval import EntityKind, EntityRecord, INDEX_SCHEMA, IndexBuilder, IndexIdentity, LogicalIdentity
    run_root = upstream.context.run_root
    exe = artifact(run_root, "build/smoke_server", ELF, "executable")
    obj = artifact(run_root, "build/main.cpp.o", ELF + b"o", "object")
    compdb = artifact(run_root, "build/compile_commands.json", b"[]", "compile-database")
    static_lib = artifact(run_root, "build/libsmoke_zlib.a", b"!<arch>\n", "static-library")

    shard_path = run_root / "data" / "indices" / "artifacts" / "catalog-mixed.sqlite"
    builder = IndexBuilder(shard_path, name="artifacts", fingerprint="c" * 64, target_snapshot=SNAPSHOT,
                           shard_id="catalog-mixed")
    for entity_kind, item in (
        (EntityKind.EXECUTABLE, exe),
        (EntityKind.OBJECT_FILE, obj),
        (EntityKind.BUILD_ARTIFACT, compdb),
        (EntityKind.LIBRARY, static_lib),
    ):
        ref_doc = item["reference"]
        ident = LogicalIdentity.derive(entity_kind, SNAPSHOT, {"sha256": ref_doc["sha256"], "path": ref_doc["workspace_path"]})
        item["artifact_identity"] = ident.value
        ref_doc["canonical_identity"] = ident.value
        builder.add_entity(EntityRecord(ident, ref_doc["sha256"], ref_doc["workspace_path"], "", ref_doc))
    builder.add_coverage("fixture", "complete")
    mixed_shard = IndexIdentity("artifacts", INDEX_SCHEMA, builder.build(), "c" * 64,
                                shard_path.relative_to(run_root).as_posix(), {}, (), "catalog-mixed")

    upstream.accepted = _accepted(run_root, [exe, obj, compdb, static_lib], shards=[mixed_shard])
    result = _accepted_inputs(unit(upstream.context, "decide.target"), SETTINGS)
    assert sorted(item["kind"] for item in result["artifacts"]) == ["executable", "object"]
    assert result["gaps"] == []
