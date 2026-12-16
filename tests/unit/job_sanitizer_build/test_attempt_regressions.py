"""Offline attempt, source-copy and catalog regressions; only the build boundary is simulated."""
from __future__ import annotations

from copy import copy
import json
from pathlib import Path
import subprocess
from types import MappingProxyType

import pytest

from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.job_sanitizer_build import JOB_ID, build_job
from appsec_review.jobs.job_sanitizer_build import job as sanitizer_job
from appsec_review.runtime import UnitContext
from appsec_review.storage import atomic_json, file_sha256
from tests.handoff_fixture import write_fixture_handoff
from tests.sanitizer_support import DockerFake, instrumented_elf
from .test_handlers import _doctored, _never_started, _settings, _synthetic_fixture


def collect_artifacts(root: Path, *documents) -> list[dict]:
    seen: dict[str, dict] = {}
    def walk(node):
        if isinstance(node, dict):
            if isinstance(node.get("path"), str) and isinstance(node.get("sha256"), str):
                candidate = root / node["path"]
                if candidate.is_file():
                    seen[node["path"]] = {"path": node["path"], "sha256": node["sha256"]}
            for value in node.values():
                walk(value)
        elif isinstance(node, (list, tuple)):
            for item in node:
                walk(item)
    for doc in documents:
        walk(doc)
    return [seen[k] for k in sorted(seen)]


def _publish_input(ctx, receipts):
    root = ctx.job.run_root
    document = root / "jobs/job_language_build/default/attempt_0001/out/language_build_receipts/accepted-language-builds.json"
    atomic_json(document, {
        "schema": "appsec-review/language-build-handoff/2",
        "source_fingerprint": ctx.job.source_fingerprint, "receipts": receipts,
    })
    handoff = root / "jobs/job_language_build/default/attempt_0001/handoff.json"
    write_fixture_handoff(root, handoff, {"job_id": "job_language_build", "outputs": {
        "acceptance.publish_handoff": {"artifact": sanitizer_job._artifact(root, document)},
    }}, target_snapshot=ctx.job.source_fingerprint)
    return file_sha256(handoff)


def _run_handlers(ctx, upstream, factory, *, attempt="attempt_0001"):
    del upstream
    job = build_job(executor_factory=factory)
    context = copy(ctx.job)
    context.attempt_id = attempt
    context.attempt_root = context.run_root / "jobs" / JOB_ID / "default" / attempt
    from appsec_review.runtime.job import JobContext
    def _real_ctx() -> JobContext:
        return JobContext(
            run_id=context.run_id, attempt_id=attempt, trigger="unit",
            repository_root=Path(__file__).resolve().parents[3],
            run_root=context.run_root, attempt_root=context.attempt_root,
            metadata_root=context.run_root.parent / "metadata", orchestration={},
            config=copy(context.config), events=context.events,
            target_root=context.target_root, source_fingerprint=context.source_fingerprint,
            produces=sanitizer_job.PRODUCES, consumes=sanitizer_job.CONSUMES,
        )
    context.output_dir = lambda artifact, instance="default": _real_ctx().output_dir(artifact, instance=instance)
    context.output_file = lambda artifact, filename, instance="default": _real_ctx().output_file(artifact, filename, instance=instance)
    context.write_json = lambda artifact, filename, payload, instance="default": _real_ctx().write_json(artifact, filename, payload, instance=instance)
    outputs = {}
    for unit in job.units:
        step, task = unit.unit_id.split(".")
        root = context.attempt_root / task / step
        root.mkdir(parents=True, exist_ok=True)
        outputs[unit.unit_id] = unit.handler(UnitContext(
            context, unit.unit_id, step, task, root, MappingProxyType(outputs)))
    published = outputs["acceptance.publish_handoff"]
    assert published["gaps"] == []
    summary = json.loads((context.run_root / published["artifact"]["path"]).read_bytes())
    return outputs, published, summary

@pytest.mark.parametrize("second_fails", [True, False], ids=["failed-replacement", "successful-replacement"])
def test_fresh_attempt_preserves_published_evidence(tmp_path: Path, second_fails: bool) -> None:
    _, _, _, root, receipt, ctx = _synthetic_fixture(tmp_path)
    upstream = _publish_input(ctx, [receipt])
    first_outputs, published, summary = _run_handlers(ctx, upstream, lambda _u, p: DockerFake(p).executor())
    assert first_outputs["build.units"]["terminal_status"] == "SUCCEEDED"
    assert published["terminal_status"] == "SUCCEEDED"
    references = collect_artifacts(root, published, summary)
    original = {ref["path"]: (root / ref["path"]).read_bytes() for ref in references}
    old_workspace = root / summary["units"][0]["workspace"]
    old_files = sanitizer_job._snapshot(old_workspace, 100)

    second_outputs, second, second_summary = _run_handlers(
        ctx, upstream, lambda _u, p: DockerFake(p, fail_ordinal=1 if second_fails else None).executor(),
        attempt="attempt_0002")
    assert second_outputs["build.units"]["terminal_status"] == ("COMPLETED_WITH_GAPS" if second_fails else "SUCCEEDED")
    assert second["terminal_status"] == "SUCCEEDED"
    assert len(second_summary["gaps"]) == int(second_fails)
    assert collect_artifacts(root, published, summary) == references
    assert {path: (root / path).read_bytes() for path in original} == original
    assert sanitizer_job._snapshot(old_workspace, 100) == old_files
    assert summary["units"][0]["workspace"] != second_summary["units"][0]["workspace"]


def test_same_attempt_cannot_replace_its_existing_workspace(tmp_path: Path) -> None:
    _, _, _, root, receipt, ctx = _synthetic_fixture(tmp_path)
    first = sanitizer_job._build_unit(ctx, receipt, _settings(), lambda _u, p: DockerFake(p).executor())
    references = collect_artifacts(root, first)
    result = sanitizer_job._build_unit(ctx, receipt, _settings(), _never_started)
    assert result["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert "already exists" in result["gaps"][0]
    assert collect_artifacts(root, first) == references


@pytest.mark.parametrize("build_dir", ["native/build", "native", "."],
                         ids=["out-of-source", "in-source", "workspace-root"])
def test_fresh_copy_removes_cmake_state_without_dropping_build_sources(tmp_path: Path, build_dir: str) -> None:
    _, target, _, root, receipt, ctx = _synthetic_fixture(tmp_path)
    if build_dir == ".":
        receipt["root"] = "."
        receipt["recipe"]["source_dir"] = "."
        (target / "CMakeLists.txt").write_text("cmake_minimum_required(VERSION 3.20)\n", encoding="utf-8")
    receipt["recipe"]["build_dir"] = build_dir
    relative_build = Path(build_dir).relative_to(Path(receipt["root"])).as_posix()
    configure = ["cmake", "-S", ".", "-B", relative_build]
    build = ["cmake", "--build", relative_build]
    for index, argv in enumerate((configure, build)):
        receipt = _doctored(root, receipt, index, lambda doc, argv=argv: doc.update(
            argv=argv, working_directory=receipt["root"]))
        receipt["commands"][index]["working_directory"] = receipt["root"]
    receipt["recipe"].update(configure_commands=[configure], build_commands=[build])
    cache_root = target / build_dir
    controls = {
        "native/build/kept.cpp": b"int kept() { return 7; }\n",
        "native/tools/build/kept.cmake": b"set(KEPT ON)\n",
        "native/fixtures/CMakeCache.txt": b"example fixture, not this recipe's cache\n",
        "native/vendor/lib.c": b"int vendor() { return 1; }\n",
    }
    for relative, content in controls.items():
        path = target / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    subprocess.run(["git", "init", "-q", str(target)], check=True)
    subprocess.run(["git", "-C", str(target), "add", "."], check=True)
    stale = ("CMakeCache.txt", "CMakeFiles/3.28.3/CMakeCXXCompiler.cmake",
             "CMakeFiles/sample.dir/main.cpp.o", ".ninja_deps", ".ninja_log")
    for relative in stale:
        path = cache_root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"stale compiler configuration or build state\n")
    receipt["recipe"]["dependency_files"] = ["shared/header.h"]
    (target / "shared").mkdir()
    (target / "shared/header.h").write_bytes(b"#define ACCEPTED 1\n")
    ctx.job.source_fingerprint = source_fingerprint(target)
    original = sanitizer_job._snapshot(target, 100)

    class CleanSourceBuild(DockerFake):
        def _build(self, source, environment):
            assert "-fsanitize=address,undefined" in environment["CXXFLAGS"]
            output = source / relative_build / "fresh-app"
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_bytes(instrumented_elf())

        def __call__(self, argv, timeout):
            if tuple(argv[:2]) == ("docker", "run"):
                mount = argv[argv.index("--mount") + 1]
                workspace = Path(dict(part.split("=", 1) for part in mount.split(",") if "=" in part)["src"])
                if not self.runs:
                    for relative in stale:
                        assert not (workspace / build_dir / relative).exists(), relative
                    for relative, content in controls.items():
                        assert (workspace / relative).read_bytes() == content
                    assert (workspace / "shared/header.h").read_bytes() == b"#define ACCEPTED 1\n"
                    assert not (workspace / ".git").exists()
            return super().__call__(argv, timeout)

    result = sanitizer_job._build_unit(ctx, receipt, _settings(), lambda _u, p: CleanSourceBuild(p).executor())
    assert result["terminal_status"] == "SUCCEEDED"
    assert source_fingerprint(target) == ctx.job.source_fingerprint
    assert sanitizer_job._snapshot(target, 100) == original
    manifest = json.loads((root / result["workspace_manifest"]["path"]).read_bytes())
    for relative, content in controls.items():
        assert (root / result["workspace"] / relative).read_bytes() == content
        assert manifest["files"][relative] == file_sha256(target / relative)


@pytest.mark.parametrize("count", [1, 2, 3], ids=["below", "equal", "over"])
def test_output_limit_requires_an_additional_eligible_artifact(tmp_path: Path, count: int) -> None:
    _, target, _, root, receipt, ctx = _synthetic_fixture(tmp_path)
    prebuilt = target / "native" / "z-prebuilt"
    prebuilt.write_bytes(instrumented_elf())
    ctx.job.source_fingerprint = source_fingerprint(target)
    upstream = _publish_input(ctx, [receipt])

    class BoundedBuild(DockerFake):
        def _build(self, source, environment):
            assert "-fsanitize=address,undefined" in environment["CXXFLAGS"]
            build = source / "build"
            build.mkdir(exist_ok=True)
            for index in range(count):
                (build / f"app-{index}").write_bytes(instrumented_elf())
            probe = source / "z-probes/CMakeFiles/3.28.3/CompilerIdCXX"
            probe.mkdir(parents=True)
            (probe / "a.out").write_bytes(instrumented_elf())
            (source / "zz-not-an-artifact.txt").write_text("not eligible\n", encoding="utf-8")

    outputs, published, summary = _run_handlers(ctx, upstream, lambda _u, p: BoundedBuild(p).executor())
    unit = summary["units"][0]
    assert len(unit["outputs"]) == count
    assert published["counts"]["instrumented_outputs"] == count
    assert published["counts"]["instrumented_units"] == 1
    assert published["counts"]["gap_count"] == 0
    assert outputs["build.units"]["terminal_status"] == "SUCCEEDED"
    assert published["terminal_status"] == "SUCCEEDED"
    assert len(summary["gaps"]) == 0
    assert unit["gaps"] == []
    assert collect_artifacts(root, published, summary)


@pytest.mark.parametrize("split", [False, True], ids=["joined", "split"])
def test_cmake_masking_assignment_is_rejected_before_build(tmp_path: Path, split: bool) -> None:
    _, _, _, root, receipt, ctx = _synthetic_fixture(tmp_path)
    assignment = "CMAKE_CXX_FLAGS:STRING=-O0"
    masked = _doctored(root, receipt, 0, lambda doc: doc["argv"].extend(
        ["-D", assignment] if split else ["-D" + assignment]))
    result = sanitizer_job._build_unit(ctx, masked, _settings(), _never_started)
    assert result["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert "command 1 sets a CMake compiler flags cache entry" in result["gaps"][0]
    assert result["workspace"] is None


def test_safety_active_sanitizer_build_keeps_receipts_outside_workspace_and_isolates_attempts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
) -> None:
    from types import SimpleNamespace
    from uuid import uuid4
    from appsec_review.container_runtime import build_executor
    from appsec_review.runtime import execution_safety as safety

    _, _, _, root, receipt, ctx = _synthetic_fixture(tmp_path)
    upstream = _publish_input(ctx, [receipt])
    monkeypatch.setattr(
        build_executor, "default_image_verifier", lambda: SimpleNamespace(verify=lambda *_a, **_kw: None)
    )

    envelope = safety.policy(str(uuid4()), {
        "source_commit": "a" * 40, "target_commit": "b" * 40, "configuration": {"fixture": True},
    })
    guardian = safety.AdmissionGuardian(envelope, root / "metadata", resolved_config_sha256="c" * 64)
    guardian.root.mkdir(parents=True, exist_ok=True)

    def _request(client, command, **fields):
        response = guardian._dispatch({"policy_sha256": client.digest, "command": command, **fields})
        if response.get("ok") is not True:
            raise safety.ReviewStopped(response["reason"])
        return response

    monkeypatch.setattr(safety.SafetyClient, "request", _request)

    class SafetyDockerFake(DockerFake):
        def __call__(self, argv, timeout):
            argv_t = tuple(argv)
            if argv_t[:3] == ("docker", "container", "inspect"):
                return 1, b"", f"No such container: {argv_t[3]}".encode(), False
            return super().__call__(argv_t, timeout)

    fake1 = SafetyDockerFake(build_executor.BuildProfile("native", receipt["image"]["image_tag"],
                                                         receipt["image"]["image_id"], receipt["image"]["user"]))
    monkeypatch.setattr(build_executor, "_run", fake1)

    with safety.safety_scope(envelope):
        out1, pub1, sum1 = _run_handlers(ctx, upstream, None, attempt="attempt_0001")
    assert out1["build.units"]["terminal_status"] == "SUCCEEDED"
    ws1 = root / sum1["units"][0]["workspace"]
    manifest1 = json.loads((root / sum1["units"][0]["workspace_manifest"]["path"]).read_bytes())
    assert not (ws1 / ".appsec-execution").exists()
    assert not any(k.startswith(".appsec-execution") for k in manifest1["files"])
    ev1 = list((ws1.parent / "execution-evidence").rglob("outcome.json"))
    assert len(ev1) == 2
    refs1 = collect_artifacts(root, pub1, sum1)
    bytes1 = {r["path"]: (root / r["path"]).read_bytes() for r in refs1}

    fake2 = SafetyDockerFake(build_executor.BuildProfile("native", receipt["image"]["image_tag"],
                                                         receipt["image"]["image_id"], receipt["image"]["user"]))
    monkeypatch.setattr(build_executor, "_run", fake2)
    with safety.safety_scope(envelope):
        out2, _pub2, sum2 = _run_handlers(ctx, upstream, None, attempt="attempt_0002")
    assert out2["build.units"]["terminal_status"] == "SUCCEEDED"
    assert sum1["units"][0]["workspace"] != sum2["units"][0]["workspace"]
    assert {r["path"]: (root / r["path"]).read_bytes() for r in refs1} == bytes1


def test_fresh_copy_strips_autotools_caches_and_disambiguates_colliding_unit_slugs(tmp_path: Path) -> None:
    _, target, _, root, receipt, ctx = _synthetic_fixture(tmp_path)
    receipt["build_system"] = "autotools"
    receipt["recipe"]["build_dir"] = "native"
    configure = ["./configure"]
    build_cmd = ["make", "-j2"]
    for index, argv in enumerate((configure, build_cmd)):
        receipt = _doctored(root, receipt, index, lambda doc, argv=argv: doc.update(
            argv=argv, working_directory="native"))
        receipt["commands"][index]["working_directory"] = "native"
    receipt["recipe"].update(configure_commands=[configure], build_commands=[build_cmd])

    for stale in ("config.cache", "config.status", "config.log", "autom4te.cache/requests"):
        p = target / "native" / stale
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(b"stale autotools state\n")
    kept_src = target / "native" / "configure.ac"
    kept_src.write_text("AC_INIT([demo], [1.0])\n", encoding="utf-8")
    ctx.job.source_fingerprint = source_fingerprint(target)

    res = sanitizer_job._build_unit(ctx, receipt, _settings(), lambda _u, p: DockerFake(p).executor())
    ws = root / res["workspace"]
    for stale in ("config.cache", "config.status", "config.log", "autom4te.cache"):
        assert not (ws / "native" / stale).exists()
    assert (ws / "native" / "configure.ac").is_file()

    assert sanitizer_job._instance_slug_for_unit("native/a") != sanitizer_job._instance_slug_for_unit("native_a")
    assert sanitizer_job._instance_slug_for_unit("default") != "default"
