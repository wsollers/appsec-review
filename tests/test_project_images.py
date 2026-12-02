from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import threading
import time

import pytest

from appsec_review.container_runtime import (
    BuildProfile,
    ProjectImageBuildError,
    ProjectImageResolver,
    project_recipe_identity,
)
from appsec_review.container_runtime.project_images import _restore_command
from appsec_review.config.assurance import ComponentReleases
from appsec_review.config.assurance import ResourceBudget
from appsec_review.observability.events import EventLog
from appsec_review.runtime.resources import ImagePreparationUnavailable, review_resource_scope


@pytest.mark.parametrize(("manager", "expected"), (
    ("npm", ("npm", "install", "--ignore-scripts", "--no-audit", "--no-fund")),
    ("pnpm", ("pnpm", "install", "--no-frozen-lockfile", "--ignore-scripts")),
    ("yarn", ("yarn", "install", "--ignore-scripts", "--non-interactive")),
))
def test_lockless_node_restore_uses_the_accepted_package_manager(
        manager: str, expected: tuple[str, ...]) -> None:
    assert _restore_command({
        "build_system": "node", "dependency_files": ["web/package.json"],
        "configure_commands": [], "build_commands": [[manager, "run", "build"]],
    }) == expected


def test_project_image_is_derived_from_recipe_and_reused(tmp_path: Path) -> None:
    target = tmp_path / "target"
    project = target / "web"
    project.mkdir(parents=True)
    (project / "package.json").write_text('{"scripts":{"build":"tsc"}}', encoding="utf-8")
    (project / "package-lock.json").write_text('{"lockfileVersion":3}', encoding="utf-8")
    base_id, derived_id = "sha256:" + "a" * 64, "sha256:" + "b" * 64
    derived_visible: str | None = None
    calls = []

    def runner(argv, timeout):
        nonlocal derived_visible
        calls.append(tuple(argv))
        if argv[:2] == ("docker", "inspect"):
            return 0, json.dumps([{"Destination": "/", "Source": "/"}]).encode(), b"", False
        if argv[:3] == ("docker", "image", "inspect"):
            reference = argv[3]
            if reference == "node-base:local":
                return 0, base_id.encode(), b"", False
            return ((0, derived_visible.encode(), b"", False) if derived_visible
                    else (1, b"", b"missing", False))
        if argv[:3] == ("docker", "buildx", "build"):
            derived_visible = derived_id
            return 0, b"built", b"", False
        raise AssertionError(argv)

    recipe = {
        "schema": "appsec-review/build-recipe/1", "build_unit_id": "build-unit-" + "1" * 20,
        "image_profile": "node", "source_dir": "web", "build_dir": "web/dist",
        "system_packages": [], "environment": {},
        "dependency_files": ["web/package.json", "web/package-lock.json"],
        "configure_commands": [], "build_commands": [["npm", "run", "build"]],
        "expected_outputs": ["web/dist"], "network_required": True,
        "reason": "fixture", "build_system": "node",
    }
    resolver = ProjectImageResolver(metadata_root=tmp_path / "metadata", target_root=target, runner=runner,
                                    releases=ComponentReleases({"platform": "fixture/1",
                                                                "build_toolchain": "fixture/1"}))
    profile = BuildProfile("node", "node-base:local", base_id, "10001:10001")
    first, _, _ = resolver.resolve(recipe, profile)
    with review_resource_scope(tmp_path / "metadata", ResourceBudget(), EventLog(tmp_path / "events.jsonl")):
        second, _, _ = resolver.resolve(recipe, profile)
    derived_visible = None
    rebuilt, _, _ = resolver.resolve(recipe, profile)

    assert first.customized and not first.reused
    assert second.reused and second.image_id == derived_id
    assert first.cache_disposition == "MISS" and second.cache_disposition == "HIT"
    assert second.saved_build_count == 1
    assert not rebuilt.reused and rebuilt.cache_disposition == "REJECTED"
    assert rebuilt.cache_rejection_reason == "image_missing_or_changed"
    assert first.dockerfile_path == second.dockerfile_path
    dockerfile_path = tmp_path / "metadata" / first.dockerfile_path
    dockerfile = dockerfile_path.read_text()
    assert "FROM node-base:local" in dockerfile
    assert '["npm","ci","--ignore-scripts","--no-audit","--no-fund"]' in dockerfile
    assert "ENV NPM_CONFIG_CACHE=/opt/project-deps/npm-cache" in dockerfile
    assert "ENV NODE_PATH=/opt/project/web/node_modules" in dockerfile
    assert "ENV PATH=/opt/project/web/node_modules/.bin:$PATH" in dockerfile
    assert sum(call[:3] == ("docker", "buildx", "build") for call in calls) == 2
    build_call = next(call for call in calls if call[:3] == ("docker", "buildx", "build"))
    assert build_call[build_call.index("--network") + 1] == "default"
    assert build_call[-1] == str(dockerfile_path.parent.resolve())
    assert first.dockerfile_sha256 is None


@pytest.mark.parametrize("customization", ("packages", "network", "repair"))
def test_review_image_cache_miss_never_reaches_unbounded_buildx(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, customization: str
) -> None:
    monkeypatch.setenv("APPSEC_NATIVE_REQUESTED", "1")
    (tmp_path / "go.mod").write_text("module fixture\n", encoding="utf-8")
    base = "sha256:" + "a" * 64
    calls = []

    def runner(argv, timeout):
        calls.append(tuple(argv))
        if argv[:3] == ("docker", "image", "inspect"):
            return 0, base.encode(), b"", False
        return 1, b"", b"unapproved image preparation was reached", False

    recipe = {"source_dir": ".", "system_packages": [], "network_required": False,
              "dependency_files": ["go.mod"], "build_system": "go", "environment": {}}
    if customization == "packages":
        recipe["system_packages"] = ["make"]
    elif customization == "network":
        recipe["network_required"] = True
    else:
        recipe["image_repairs"] = {
            "environment": {"CGO_ENABLED": "0"}, "package_manager": None, "dependency_restores": [],
        }
    resolver = ProjectImageResolver(metadata_root=tmp_path / "metadata", target_root=tmp_path, runner=runner)
    profile = BuildProfile("go", "go-base:local", base, "10001:10001")
    with review_resource_scope(tmp_path / "metadata", ResourceBudget(), EventLog(tmp_path / "events.jsonl")):
        with pytest.raises(ImagePreparationUnavailable, match="no operator-approved builder"):
            resolver.resolve(recipe, profile)
    assert calls == [("docker", "image", "inspect", profile.tag, "--format", "{{.Id}}")]


def test_review_image_allows_pinned_baseline_without_a_builder(tmp_path: Path) -> None:
    base = "sha256:" + "a" * 64
    calls = []

    def runner(argv, timeout):
        calls.append(tuple(argv))
        return 0, base.encode(), b"", False

    resolver = ProjectImageResolver(metadata_root=tmp_path / "metadata", target_root=tmp_path, runner=runner)
    profile = BuildProfile("native", "native-base:local", base, "10001:10001")
    recipe = {"source_dir": ".", "system_packages": [], "network_required": False,
              "dependency_files": [], "build_system": "make", "environment": {}}
    with review_resource_scope(tmp_path / "metadata", ResourceBudget(), EventLog(tmp_path / "events.jsonl")):
        image, stdout, stderr = resolver.resolve(recipe, profile)
    assert image.image_id == base and not image.customized and not stdout and not stderr
    assert calls == [("docker", "image", "inspect", profile.tag, "--format", "{{.Id}}")]


def test_node_workspace_image_restores_and_exposes_root_dependencies(tmp_path: Path) -> None:
    target = tmp_path / "target"
    (target / "apps" / "web").mkdir(parents=True)
    (target / "package.json").write_text('{"private":true}', encoding="utf-8")
    (target / "package-lock.json").write_text('{"lockfileVersion":3}', encoding="utf-8")
    (target / "apps" / "web" / "package.json").write_text('{}', encoding="utf-8")
    recipe = {
        "source_dir": "apps/web", "build_system": "node",
        "dependency_files": ["apps/web/package.json", "package.json", "package-lock.json"],
        "configure_commands": [], "build_commands": [["npm", "run", "build"]],
        "system_packages": [], "network_required": True,
    }
    profile = BuildProfile("node", "node-base:local", "sha256:" + "a" * 64, "10001:10001")
    resolver = ProjectImageResolver(metadata_root=tmp_path / "metadata", target_root=target)
    _identity, dockerfile = resolver.definition(recipe, profile)
    text = dockerfile.decode()
    assert '["npm","--prefix","/opt/project","ci"' in text
    assert "ENV NODE_PATH=/opt/project/node_modules" in text
    assert "ENV PATH=/opt/project/node_modules/.bin:$PATH" in text


def test_project_image_failure_retains_bounded_diagnostics(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "Cargo.toml").write_text("[package]\nname='fixture'\nversion='0.1.0'\n", encoding="utf-8")
    base_id = "sha256:" + "a" * 64

    def runner(argv, _timeout):
        if argv[:3] == ("docker", "image", "inspect"):
            return 0, base_id.encode(), b"", False
        if argv[:3] == ("docker", "buildx", "build"):
            return 1, b"build output", b"specific failure", False
        raise AssertionError(argv)

    recipe = {
        "schema": "appsec-review/build-recipe/1", "build_unit_id": "build-unit-" + "1" * 20,
        "image_profile": "rust", "source_dir": ".", "build_dir": "target",
        "system_packages": ["libssl-dev"], "environment": {}, "dependency_files": ["Cargo.toml"],
        "configure_commands": [], "build_commands": [["cargo", "build"]],
        "expected_outputs": ["target/debug/fixture"], "network_required": False,
        "reason": "fixture", "build_system": "cargo",
    }
    resolver = ProjectImageResolver(metadata_root=tmp_path / "metadata", target_root=target, runner=runner)
    with pytest.raises(ProjectImageBuildError) as raised:
        resolver.resolve(recipe, BuildProfile("rust", "rust-base:local", base_id, "10001:10001"))
    assert raised.value.stdout == b"build output"
    assert raised.value.stderr == b"specific failure"


def test_networked_cargo_image_supplies_a_descriptor_only_fetch_target(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "Cargo.toml").write_text(
        "[package]\nname='fixture'\nversion='0.1.0'\n", encoding="utf-8")
    base_id, derived_id = "sha256:" + "a" * 64, "sha256:" + "b" * 64

    def runner(argv, _timeout):
        if argv[:3] == ("docker", "image", "inspect"):
            return (0, (base_id if argv[3] == "rust-base:local" else derived_id).encode(), b"", False)
        if argv[:3] == ("docker", "buildx", "build"):
            return 0, b"built", b"", False
        raise AssertionError(argv)

    recipe = {
        "schema": "appsec-review/build-recipe/1", "build_unit_id": "build-unit-" + "1" * 20,
        "image_profile": "rust", "source_dir": ".", "build_dir": "target",
        "system_packages": [], "environment": {}, "dependency_files": ["Cargo.toml"],
        "configure_commands": [], "build_commands": [["cargo", "build"]],
        "expected_outputs": ["target/debug/fixture"], "network_required": True,
        "reason": "fixture", "build_system": "cargo",
    }
    resolver = ProjectImageResolver(metadata_root=tmp_path / "metadata", target_root=target, runner=runner)
    image, _, _ = resolver.resolve(recipe, BuildProfile("rust", "rust-base:local", base_id, "10001:10001"))
    context = (tmp_path / "metadata" / image.dockerfile_path).parent
    dockerfile = (context / "Dockerfile").read_text(encoding="utf-8")
    assert (context / "cargo-placeholder.rs").read_text(encoding="utf-8") == "fn main() {}\n"
    assert '["cargo-placeholder.rs","/opt/project/src/main.rs"]' in dockerfile
    assert '["cargo","fetch"]' in dockerfile


def test_image_repairs_render_typed_environment_and_restores_into_the_dockerfile(tmp_path: Path) -> None:
    target = tmp_path / "target"
    (target / "crates" / "tool").mkdir(parents=True)
    (target / "Cargo.toml").write_text("[workspace]\nmembers=['crates/tool']\n", encoding="utf-8")
    (target / "crates" / "tool" / "Cargo.toml").write_text("[package]\nname='tool'\n", encoding="utf-8")
    (target / "crates" / "tool" / "Cargo.lock").write_text("version = 3\n", encoding="utf-8")
    base_id, derived_id = "sha256:" + "a" * 64, "sha256:" + "b" * 64

    def runner(argv, _timeout):
        if argv[:3] == ("docker", "image", "inspect"):
            return (0, (base_id if argv[3] == "rust-base:local" else derived_id).encode(), b"", False)
        if argv[:3] == ("docker", "buildx", "build"):
            return 0, b"built", b"", False
        raise AssertionError(argv)

    recipe = {
        "schema": "appsec-review/build-recipe/1", "build_unit_id": "build-unit-" + "1" * 20,
        "image_profile": "rust", "source_dir": ".", "build_dir": "target",
        "system_packages": [], "environment": {"CARGO_NET_GIT_FETCH_WITH_CLI": "true"},
        "dependency_files": ["Cargo.toml", "crates/tool/Cargo.toml", "crates/tool/Cargo.lock"],
        "configure_commands": [], "build_commands": [["cargo", "build"]],
        "expected_outputs": ["target/debug/tool"], "network_required": False,
        "reason": "fixture", "build_system": "cargo",
        "image_repairs": {"environment": {"CARGO_NET_GIT_FETCH_WITH_CLI": "true"},
                          "package_manager": None,
                          "dependency_restores": [{"manager": "cargo",
                                                   "manifest": "crates/tool/Cargo.toml"}]},
    }
    resolver = ProjectImageResolver(metadata_root=tmp_path / "metadata", target_root=target, runner=runner)
    image, _, _ = resolver.resolve(recipe, BuildProfile("rust", "rust-base:local", base_id, "10001:10001"))
    # A repair without apt packages or network_required still derives an image.
    assert image.customized and image.image_id == derived_id
    context = (tmp_path / "metadata" / image.dockerfile_path).parent
    lines = (context / "Dockerfile").read_text(encoding="utf-8").splitlines()
    assert 'ENV CARGO_NET_GIT_FETCH_WITH_CLI="true"' in lines
    assert lines[-3:] == ["WORKDIR /opt/project/crates/tool", 'RUN ["cargo","fetch","--locked"]',
                          "WORKDIR /opt/project/."]
    assert lines.index('ENV CARGO_NET_GIT_FETCH_WITH_CLI="true"') < lines.index(
        "WORKDIR /opt/project/crates/tool")
    assert 'COPY --chown=10001:10001 ["cargo-placeholder.rs","/opt/project/crates/tool/src/main.rs"]' in lines
    assert (context / "cargo-placeholder.rs").is_file()
    without = {key: value for key, value in recipe.items() if key != "image_repairs"}
    profile = BuildProfile("rust", "rust-base:local", base_id, "10001:10001")
    assert resolver.definition(recipe, profile)[0] != resolver.definition(without, profile)[0]


@pytest.mark.parametrize("image_repairs", (
    {"environment": {"BAD": "a\nRUN id"}, "package_manager": None, "dependency_restores": []},
    {"environment": {"lower": "1"}, "package_manager": None, "dependency_restores": []},
    {"environment": {}, "package_manager": None,
     "dependency_restores": [{"manager": "cargo", "manifest": "../escape/Cargo.toml"}]},
    {"environment": {}, "package_manager": None,
     "dependency_restores": [{"manager": "pip", "manifest": "Cargo.toml"}]},
))
def test_image_repairs_never_render_unvalidated_text(tmp_path: Path, image_repairs) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "Cargo.toml").write_text("[package]\nname='fixture'\n", encoding="utf-8")
    recipe = {"source_dir": ".", "build_system": "cargo", "dependency_files": ["Cargo.toml"],
              "system_packages": [], "network_required": False, "image_repairs": image_repairs}
    resolver = ProjectImageResolver(metadata_root=tmp_path / "metadata", target_root=target)
    with pytest.raises(ValueError, match="image repair"):
        resolver.definition(recipe, BuildProfile("rust", "rust-base:local", "sha256:" + "a" * 64,
                                                 "10001:10001"))


def test_maven_image_primes_clean_plugin_dependencies() -> None:
    assert _restore_command({"build_system": "maven", "dependency_files": ["pom.xml"]}) == (
        "mvn", "-B", "-DskipTests", "clean", "dependency:go-offline")


def test_project_image_identity_ignores_explanatory_reason() -> None:
    profile = BuildProfile("native", "native-base:local", "sha256:" + "a" * 64, "10001:10001")
    recipe = {"schema": "appsec-review/build-recipe/1", "build_unit_id": "build-unit-" + "1" * 20,
              "image_profile": "native", "source_dir": ".", "build_dir": "build",
              "system_packages": [], "environment": {}, "dependency_files": ["CMakeLists.txt"],
              "configure_commands": [["cmake", "-S", ".", "-B", "build"]],
              "build_commands": [["cmake", "--build", "build"]],
              "expected_outputs": ["build/app"], "network_required": False,
              "reason": "first explanation", "build_system": "cmake"}
    first = project_recipe_identity(recipe, profile, {"CMakeLists.txt": "f" * 64})
    second = project_recipe_identity({**recipe, "reason": "different prose"}, profile,
                                     {"CMakeLists.txt": "f" * 64})
    assert first == second


def test_project_image_identity_invalidates_only_relevant_inputs() -> None:
    profile = BuildProfile("native", "native-base:local", "sha256:" + "a" * 64, "10001:10001")
    recipe = {"schema": "appsec-review/build-recipe/1", "build_unit_id": "build-unit-" + "1" * 20,
              "image_profile": "native", "source_dir": ".", "build_dir": "build",
              "system_packages": ["cmake"], "environment": {}, "dependency_files": ["CMakeLists.txt"],
              "configure_commands": [], "build_commands": [["cmake", "--build", "build"]],
              "expected_outputs": ["build/app"], "network_required": False,
              "reason": "explanation", "build_system": "cmake"}
    base = project_recipe_identity(recipe, profile, {"CMakeLists.txt": "f" * 64})
    assert project_recipe_identity({**recipe, "reason": "unrelated query/config prose"}, profile,
                                   {"CMakeLists.txt": "f" * 64}) == base
    assert project_recipe_identity(recipe, profile, {"CMakeLists.txt": "e" * 64}) != base
    assert project_recipe_identity({**recipe, "architecture": "arm64"}, profile,
                                   {"CMakeLists.txt": "f" * 64}) != base


def test_project_image_builds_wait_for_shared_docker_mutation_lock(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    (target / "CMakeLists.txt").write_text("project(fixture)\n", encoding="utf-8")
    base_id, derived_id = "sha256:" + "a" * 64, "sha256:" + "b" * 64
    built: set[str] = set()
    guard, active, maximum = threading.Lock(), 0, 0

    def runner(argv, _timeout):
        nonlocal active, maximum
        if argv[:3] == ("docker", "image", "inspect"):
            reference = argv[3]
            if reference == "native-base:local":
                return 0, base_id.encode(), b"", False
            return (0, derived_id.encode(), b"", False) if reference in built else (1, b"", b"", False)
        if argv[:3] == ("docker", "buildx", "build"):
            tag = argv[argv.index("--tag") + 1]
            with guard:
                active += 1
                maximum = max(maximum, active)
            time.sleep(0.05)
            with guard:
                active -= 1
                built.add(tag)
            return 0, b"built", b"", False
        raise AssertionError(argv)

    base_recipe = {"schema": "appsec-review/build-recipe/1", "image_profile": "native",
                   "source_dir": ".", "build_dir": "build", "system_packages": ["cmake"],
                   "environment": {}, "dependency_files": ["CMakeLists.txt"],
                   "configure_commands": [["cmake", "-S", ".", "-B", "build"]],
                   "build_commands": [["cmake", "--build", "build"]],
                   "expected_outputs": ["build/app"], "network_required": False,
                   "reason": "fixture", "build_system": "cmake"}
    resolver = ProjectImageResolver(metadata_root=tmp_path / "metadata", target_root=target, runner=runner)
    profile = BuildProfile("native", "native-base:local", base_id, "10001:10001")
    with ThreadPoolExecutor(max_workers=2) as pool:
        list(pool.map(lambda ordinal: resolver.resolve(
            {**base_recipe, "build_unit_id": "build-unit-" + str(ordinal) * 20}, profile), (1, 2)))
    assert maximum == 1


@pytest.mark.parametrize("mode", ("strict", "first_party_managed"))
@pytest.mark.parametrize("declared", (False, True))
def test_image_reuse_requires_declarations_never_platform_payload_hashes(
        tmp_path: Path, monkeypatch, mode: str, declared: bool) -> None:
    from appsec_review.config.assurance import AssuranceMode, ReviewPolicy
    from appsec_review.container_runtime import project_images
    from appsec_review.runtime.scope import review_scope

    target = tmp_path / "target"
    target.mkdir()
    (target / "package.json").write_text("{}")
    releases = ComponentReleases({"platform": "fixture/1", "build_toolchain": "fixture/1"} if declared else {})
    policy = ReviewPolicy(mode=AssuranceMode(mode), project_id="fixture",
                          approved_first_party_projects=("fixture",), target_root=str(target),
                          custody="application_private_v1", releases=releases)
    base_id, derived_id = "sha256:" + "a" * 64, "sha256:" + "b" * 64
    builds = []

    def runner(argv, timeout):
        if argv[:3] == ("docker", "image", "inspect"):
            return 0, (base_id if argv[3] == "base" else derived_id).encode(), b"", False
        assert argv[:3] == ("docker", "buildx", "build")
        builds.append(argv[argv.index("--tag") + 1])
        return 0, b"", b"", False

    original = project_images.file_sha256
    hashed = []
    def target_hash_only(path):
        assert path.is_relative_to(target), f"platform payload was hashed: {path}"
        hashed.append(path)
        return original(path)
    monkeypatch.setattr(project_images, "file_sha256", target_hash_only)
    recipe = {"source_dir": ".", "build_system": "node", "dependency_files": ["package.json"],
              "system_packages": [], "network_required": True}
    profile = BuildProfile("node", "base", base_id, "10001:10001")
    run_root = tmp_path / "run-one"
    resolver = ProjectImageResolver(metadata_root=tmp_path / "metadata", target_root=target,
                                    runner=runner, releases=policy.releases, run_root=run_root)
    with review_scope(tmp_path, run_root, target):
        first = resolver.resolve(recipe, profile)[0]
        (tmp_path / "metadata" / first.dockerfile_path).write_text("operator changed supplied template")
        second = resolver.resolve(recipe, profile)[0]
    assert second.reused is declared
    assert len(builds) == (1 if declared else 2)
    assert hashed == [target / "package.json"] * 2
    assert first.dockerfile_sha256 is second.dockerfile_sha256 is None
    if not declared:
        assert second.cache_rejection_reason == "missing_release_identity"
    else:
        other = ProjectImageResolver(metadata_root=tmp_path / "metadata", target_root=target,
                                     runner=runner, releases=releases, run_root=tmp_path / "run-two")
        assert not other.resolve(recipe, profile)[0].reused
        assert len(set(builds)) == 2
        changed = ComponentReleases({**releases.view(), "build_toolchain": "fixture/2"})
        assert project_recipe_identity(recipe, profile, {}, releases=changed) != project_recipe_identity(
            recipe, profile, {}, releases=releases)
        query_only = ComponentReleases({**releases.view(), "query_python": "fixture/2"})
        assert project_recipe_identity(recipe, profile, {}, releases=query_only) == project_recipe_identity(
            recipe, profile, {}, releases=releases)
