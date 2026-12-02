"""Focused unit regressions for ephemeral per-run derived image preparation and terminal cleanup."""

from __future__ import annotations

import json
from pathlib import Path

from appsec_review.container_runtime import (
    BuildProfile,
    DERIVED_IMAGES_CLEANUP_SCHEMA,
    DERIVED_IMAGES_SCHEMA,
    ProjectImageResolver,
    cleanup_run_derived_images,
    record_run_derived_image,
)

BASE_CPP = "sha256:" + "1" * 64
BASE_CODEQL = "sha256:" + "2" * 64
DERIVED_PROJECT = "sha256:" + "a" * 64
DERIVED_CODEQL = "sha256:" + "b" * 64


def test_project_image_resolver_records_ephemeral_native_apt_image_and_supports_native_network_flag(
    tmp_path: Path,
) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "meson.build").write_text("project('sample', 'c')\n", encoding="utf-8")
    run_root = tmp_path / "runs" / "2026-12-02-9999"
    built_tags: set[str] = set()

    def runner(argv, timeout):
        if argv[:3] == ("docker", "image", "inspect"):
            ref = argv[3]
            if ref == "audit-buildenv-cpp:local":
                return 0, BASE_CPP.encode(), b"", False
            if ref in built_tags:
                return 0, DERIVED_PROJECT.encode(), b"", False
            return 1, b"", b"missing", False
        if argv[:3] == ("docker", "buildx", "build"):
            tag = argv[argv.index("--tag") + 1]
            built_tags.add(tag)
            return 0, b"built", b"", False
        raise AssertionError(argv)

    resolver = ProjectImageResolver(
        metadata_root=tmp_path / "metadata",
        target_root=target,
        run_root=run_root,
        runner=runner,
    )
    profile = BuildProfile("native", "audit-buildenv-cpp:local", BASE_CPP, "10001:10001")

    # 1. Native recipe with network_required=True and no system_packages uses pinned base (no missing restore error).
    baseline_recipe = {
        "source_dir": ".",
        "build_system": "meson",
        "dependency_files": ["meson.build"],
        "system_packages": [],
        "network_required": True,
    }
    baseline, _, _ = resolver.resolve(baseline_recipe, profile)
    assert not baseline.customized
    assert baseline.image_id == BASE_CPP
    assert not (run_root / "data" / "orchestration" / "derived-images.json").exists()

    # 2. Native recipe with apt system_packages builds a run-scoped throwaway layer and records it.
    apt_recipe = {
        **baseline_recipe,
        "system_packages": ["libreadline-dev", "libcurl4-openssl-dev", "libicu-dev"],
    }
    derived, _, _ = resolver.resolve(apt_recipe, profile)
    assert derived.customized
    assert derived.image_id == DERIVED_PROJECT
    assert derived.image_tag.startswith("appsec-review-project-native:")

    ledger = json.loads((run_root / "data" / "orchestration" / "derived-images.json").read_text(encoding="utf-8"))
    assert ledger["schema"] == DERIVED_IMAGES_SCHEMA
    assert len(ledger["entries"]) == 1
    assert ledger["entries"][0]["tag"] == derived.image_tag
    assert ledger["entries"][0]["image_id"] == DERIVED_PROJECT
    assert ledger["entries"][0]["base_image_id"] == BASE_CPP


def test_cleanup_removes_child_codeql_then_parent_project_layers_without_touching_bases(
    tmp_path: Path,
) -> None:
    run_root = tmp_path / "runs" / "2026-12-02-9999"
    project_tag = "appsec-review-project-native:111111111111222222222222"
    codeql_tag = "appsec-review-codeql:333333333333444444444444"
    codeql_src_tag = f"appsec-review-codeql-source:{BASE_CODEQL[7:31]}"
    codeql_base_tag = f"appsec-review-codeql-base:{DERIVED_PROJECT[7:31]}"

    record_run_derived_image(
        run_root,
        kind="project:native",
        tag=project_tag,
        image_id=DERIVED_PROJECT,
        base_image_id=BASE_CPP,
    )
    record_run_derived_image(
        run_root,
        kind="codeql",
        tag=codeql_tag,
        image_id=DERIVED_CODEQL,
        base_image_id=BASE_CPP,
        protected_image_ids=(BASE_CODEQL, DERIVED_PROJECT),
        helper_tags=(codeql_src_tag, codeql_base_tag),
    )

    # Simulate Docker state where DERIVED_CODEQL depends on DERIVED_PROJECT, and base images have permanent tags.
    tag_to_id = {
        "audit-buildenv-cpp:local": BASE_CPP,
        "audit-codeql:local": BASE_CODEQL,
        project_tag: DERIVED_PROJECT,
        codeql_tag: DERIVED_CODEQL,
        codeql_src_tag: BASE_CODEQL,
        codeql_base_tag: DERIVED_PROJECT,
    }
    images = {BASE_CPP, BASE_CODEQL, DERIVED_PROJECT, DERIVED_CODEQL}
    rm_order: list[str] = []

    def fake_docker(argv, timeout):
        if argv[:3] == ("docker", "image", "inspect"):
            ref = argv[3]
            fmt = argv[5]
            if fmt == "{{.Id}}":
                if ref in tag_to_id:
                    return 0, tag_to_id[ref].encode(), b"", False
                if ref in images:
                    return 0, ref.encode(), b"", False
                return 1, b"", b"missing", False
            if fmt == "{{json .RepoTags}}":
                if ref not in images:
                    return 1, b"", b"missing", False
                tags = [k for k, v in tag_to_id.items() if v == ref]
                return 0, json.dumps(tags).encode(), b"", False
        if argv[:3] == ("docker", "image", "rm"):
            ref = argv[3]
            rm_order.append(ref)
            if ref in tag_to_id:
                img_id = tag_to_id.pop(ref)
                # Enforce parent-child ordering: DERIVED_PROJECT cannot be deleted while DERIVED_CODEQL exists!
                if img_id == DERIVED_PROJECT and DERIVED_CODEQL in images and not any(
                    v == DERIVED_PROJECT for v in tag_to_id.values()
                ):
                    raise AssertionError("attempted to delete parent project image before child CodeQL image")
                if not any(v == img_id for v in tag_to_id.values()):
                    images.discard(img_id)
                return 0, b"untagged", b"", False
            if ref in images:
                images.remove(ref)
                return 0, b"deleted", b"", False
            return 1, b"", b"no such image", False
        raise AssertionError(argv)

    events: list[tuple[str, dict]] = []

    class FakeLog:
        def write(self, event_type: str, **kwargs):
            events.append((event_type, kwargs))

    receipt = cleanup_run_derived_images(
        run_root, log=FakeLog(), run_id="2026-12-02-9999", dagster_run_id="uuid-1", runner=fake_docker
    )
    assert receipt["schema"] == DERIVED_IMAGES_CLEANUP_SCHEMA
    assert receipt["errors"] == []
    assert rm_order == [codeql_tag, codeql_src_tag, codeql_base_tag, project_tag]
    assert images == {BASE_CPP, BASE_CODEQL}
    assert set(tag_to_id) == {"audit-buildenv-cpp:local", "audit-codeql:local"}
    assert events and events[0][0] == "DERIVED_IMAGES_CLEANED"
