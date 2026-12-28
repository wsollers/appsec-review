"""C# files without a usable build get an explicit source-only CodeQL scope."""
from __future__ import annotations

from dataclasses import asdict, replace
import functools
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.codeql import source_only_runner, windows_runtime
from appsec_review.codeql.runtime import CodeQLExecutor, CodeQLImage
from appsec_review.config import load_config
from appsec_review.config.assurance import ComponentReleases, ReviewPolicy
from appsec_review.config.codeql import parse_windows_analysis
from appsec_review.config.loader import _apply_local_exclusions, local_exclusions_keys
from appsec_review.config.operational import MaterialConfigurationChange, operational_changes
from appsec_review.jobs.job_codeql_analysis import job as mod
from appsec_review.jobs.job_codeql_analysis.planning import SOURCE_ONLY_LIMITATION, build_codeql_plan
from appsec_review.storage import canonical_json
from tests.codeql_database_support import write_source_archive
from tests.unit.job_codeql_analysis.test_planning import IMAGE, _file, _receipt

ROOT = Path(__file__).resolve().parents[3]
DOTNET = {"image_tag": "dotnet:local", "image_id": "sha256:" + "d" * 64, "user": "10001:10001"}
AVAILABLE = {"image": DOTNET}
WINDOWS = parse_windows_analysis({"enabled": True, "docker_network": "offline", "docker_image": "codeql-windows:1",
                                  "docker_image_id": "sha256:" + "e" * 64})
SETTINGS = load_config(ROOT / "appsec-review.toml").job("job_codeql_analysis").typed_settings
OTHERS = (_file("native/a.cpp"), _file("web/app.js"), _file("tools/run.py"))
BUILT, UNBUILT = _file("Built/Program.cs"), _file("Loose/Tool.cs")


def _plan(files, receipts=(), fallback=AVAILABLE, **options):
    return build_codeql_plan(
        source_fingerprint="fp", files=files, source_image_id=IMAGE,
        receipts=(_receipt("native-unit", "native", root="native"), *receipts),
        supported_extractors=("cpp", "csharp", "javascript", "python"),
        csharp_source_fallback=fallback, **options)


def _csharp(plan):
    return [(scope.mode, [item["path"] for item in scope.files]) for scope in plan.scopes
            if scope.language == "csharp"]


def test_files_without_a_receipt_get_one_recorded_source_only_scope() -> None:
    plan = _plan((*OTHERS, UNBUILT))

    assert _csharp(plan) == [("none", ["Loose/Tool.cs"])]
    scope = next(scope for scope in plan.scopes if scope.language == "csharp")
    assert plan.as_dict()["source_fallbacks"] == [{
        "language": "csharp", "scope_id": scope.scope_id, "mode": "none", "file_count": 1,
        "reasons": [{"reason": "no matching build receipt", "files": 1}],
        "image": DOTNET, "limitation": SOURCE_ONLY_LIMITATION}]
    assert any("planned as one source-only scope" in gap and "not evidence of safety" in gap for gap in plan.gaps)


@pytest.mark.parametrize(("receipt", "reason"), [
    (_receipt("loose", "dotnet", root="Loose", status="FAILED", workspace=None), "build did not succeed"),
    (_receipt("loose", "dotnet", root="Loose", commands=[]), "build has no replayable commands"),
], ids=["failed", "not_replayable"])
def test_built_files_stay_in_the_build_scope_and_no_file_is_in_two(receipt, reason) -> None:
    plan = _plan((*OTHERS, BUILT, UNBUILT), (_receipt("built", "dotnet", root="Built"), receipt))

    assert sorted(_csharp(plan)) == [("manual", ["Built/Program.cs"]), ("none", ["Loose/Tool.cs"])]
    assert plan.source_fallbacks[0]["reasons"] == [{"reason": reason, "files": 1}]


def test_a_fully_built_target_has_no_fallback() -> None:
    plan = _plan((*OTHERS, BUILT), (_receipt("built", "dotnet", root="Built"),))

    assert _csharp(plan) == [("manual", ["Built/Program.cs"])] and "source_fallbacks" not in plan.as_dict()


def test_disabled_fallback_or_disabled_language_plans_no_source_only_scope() -> None:
    off = _plan((*OTHERS, UNBUILT), fallback=None)
    skipped = _plan((*OTHERS, UNBUILT), language_modes={
        "cpp": "build", "csharp": "disabled", "javascript": "source", "python": "source"})

    assert _csharp(off) == _csharp(skipped) == []
    assert any("no matching accepted build receipt" in gap for gap in off.gaps)


def test_a_missing_dotnet_image_is_reported_as_not_assessed() -> None:
    plan = _plan((*OTHERS, UNBUILT), fallback={"unavailable": "this run has no pinned .NET build image"})

    assert _csharp(plan) == []
    assert any("1 C# file(s)" in gap and "not assessed" in gap and "no pinned .NET" in gap for gap in plan.gaps)


def test_other_languages_keep_the_scopes_they_had_before_the_fallback_existed() -> None:
    plan = _plan((*OTHERS, BUILT, UNBUILT), (_receipt("built", "dotnet", root="Built"),))
    others = [asdict(scope) for scope in plan.scopes if scope.mode != "none" or scope.language != "csharp"]

    assert [scope["language"] for scope in others] == ["cpp", "csharp", "javascript", "python"]
    # Computed with the planner from before the fallback, so sealed databases stay reusable.
    assert hashlib.sha256(canonical_json(others)).hexdigest() == "4f7c9dcb75c2b16f6d11f978bb80d0c52ef46c17d9bef4e57dd1aa60737157b4"


def test_the_setting_is_a_typed_host_choice_that_old_runs_still_admit() -> None:
    def job_settings(**values):
        return {"jobs": {"job_codeql_analysis": {"settings": values}}}

    assert SETTINGS.csharp_source_fallback is True
    host = job_settings(csharp_source_fallback=False)
    assert local_exclusions_keys(host) == ("jobs.job_codeql_analysis.settings.csharp_source_fallback",)
    with pytest.raises(ValueError, match="csharp_source_fallback"):
        local_exclusions_keys(job_settings(csharp_source_fallback="no"))
    before, after = job_settings(threads=2), job_settings(threads=2)
    _apply_local_exclusions(after, host)
    assert [(item["path"], item["before"], item["after"]) for item in operational_changes(before, after)] == [
        (["settings", "csharp_source_fallback"], True, False)]


def test_the_threat_models_are_a_typed_host_choice_that_old_runs_still_admit() -> None:
    def job_settings(**values):
        return {"jobs": {"job_codeql_analysis": {"settings": values}}}

    assert SETTINGS.csharp_threat_models == ("file",)
    host = job_settings(csharp_threat_models=["stdin", "file"])
    assert local_exclusions_keys(host) == ("jobs.job_codeql_analysis.settings.csharp_threat_models",)
    for bad in ("file", ["remote"], ["file", "file"], [1]):
        with pytest.raises(ValueError, match="threat models must be a list"):
            local_exclusions_keys(job_settings(csharp_threat_models=bad))
    before, after = job_settings(threads=2), job_settings(threads=2)
    assert operational_changes(before, job_settings(threads=2, csharp_threat_models=["file"])) == []
    _apply_local_exclusions(after, host)
    assert [(item["path"], item["before"], item["after"]) for item in operational_changes(before, after)] == [
        (["settings", "csharp_threat_models"], ["file"], ["stdin", "file"])]
    after["jobs"]["job_codeql_analysis"]["settings"]["csharp_threat_models"] = ["everything"]
    with pytest.raises(MaterialConfigurationChange):
        operational_changes(before, after)


def test_the_new_settings_leave_the_frozen_configuration_of_a_run_unchanged() -> None:
    resolved = json.loads(load_config(ROOT / "appsec-review.toml").resolved_json)
    settings = resolved["jobs"]["job_codeql_analysis"]["settings"]
    assert not {"csharp_threat_models", "csharp_source_fallback"} & set(settings)


@pytest.mark.parametrize("profile", [{"tag": "dotnet:local", "image_id": DOTNET["image_id"], "user": "10001:10001"},
                                     {"tag": "dotnet:local", "user": "10001:10001"}], ids=["pinned", "unpinned"])
def test_the_runtime_is_the_pinned_dotnet_build_image(tmp_path: Path, monkeypatch, profile) -> None:
    document = {"jobs": {"job_project_build": {"settings": {"profiles": {"dotnet": profile}}}}}
    monkeypatch.setattr(mod, "configuration_snapshot", lambda *_a: SimpleNamespace(document=document))
    unit = SimpleNamespace(job=SimpleNamespace(
        run_root=tmp_path, metadata_root=tmp_path, repository_root=ROOT, resolved_config_sha256="a" * 64,
        review_policy=ReviewPolicy(releases=ComponentReleases({"codeql": "x", "codeql_runner": "x"}))))
    settings = replace(SETTINGS, preinstalled_runtimes=())

    runtime = mod._csharp_source_runtime(unit, settings, [UNBUILT])

    assert runtime == (AVAILABLE if "image_id" in profile else
                       {"unavailable": "this run has no pinned .NET build image"})
    assert mod._csharp_source_runtime(unit, settings, OTHERS) is None
    assert mod._csharp_source_runtime(unit, replace(settings, csharp_source_fallback=False), [UNBUILT]) is None


def test_with_the_windows_container_on_the_runtime_is_its_image() -> None:
    settings = replace(SETTINGS, windows_analysis=WINDOWS)
    image = {"image_tag": WINDOWS.docker_image, "image_id": WINDOWS.docker_image_id, "user": settings.runtime_user}

    assert mod._csharp_source_runtime(None, settings, [UNBUILT]) == {"image": image}
    assert mod._csharp_source_runtime(None, settings, OTHERS) is None


def _database_step(tmp_path: Path, monkeypatch, settings, image) -> tuple:
    run_root = tmp_path / "run"
    attempt = run_root / "jobs/job_codeql_analysis/default/attempt_0001"
    attempt.mkdir(parents=True)
    unit = SimpleNamespace(unit_id="execution.scopes", unit_root=attempt, job=SimpleNamespace(
        run_root=run_root, attempt_root=attempt, attempt_id="attempt_0001", metadata_root=tmp_path / "metadata",
        repository_root=ROOT, source_fingerprint="f" * 64, config=SimpleNamespace(typed_settings=settings),
        events=SimpleNamespace(write=lambda *_a, **_k: None),
        review_policy=ReviewPolicy(releases=ComponentReleases({name: "x" for name in (
            "platform", "build_toolchain", "codeql", "codeql_runner", "extractor_csharp")}))))
    used: list[tuple[str, bool]] = []
    monkeypatch.setattr(mod, "_resolve_image", lambda *_a, **k: (
        used.append((k["build_image_id"], k["windows"])) or image, b"", b""))
    monkeypatch.setattr(mod, "_verify_scope_sources", lambda *_a: None)
    monkeypatch.setattr(mod, "_verify_workspace_scope", lambda *_a: None)

    def copy_target(_unit, workspace: Path) -> None:
        for name in ("Built/Program.cs", "Loose/Tool.cs", "Loose/Tool.csproj"):
            (workspace / name).parent.mkdir(parents=True, exist_ok=True)
            (workspace / name).write_text("x")

    monkeypatch.setattr(mod, "_copy_clean_target", copy_target)
    scope = next(scope for scope in _plan((UNBUILT,)).scopes if scope.language == "csharp")
    return unit, scope, mod._scope_scratch_root(unit, scope.scope_id), used


@pytest.mark.parametrize("exit_code", [0, 2])
def test_the_database_step_runs_offline_on_the_selected_files_only(tmp_path: Path, monkeypatch, exit_code) -> None:
    image = CodeQLImage("appsec-review/codeql-derived-image/3", "a" * 64, IMAGE, IMAGE, "fixture", IMAGE,
                        "fixture", "1000:1000", "fixture", "fixture", True, "fixture.json")
    unit, scope, root, used = _database_step(tmp_path, monkeypatch, SETTINGS, image)
    script = f"/scratch/{source_only_runner.STAGED_DIRECTORY}/{source_only_runner.STAGED_NAME}"
    commands, workspaces = [], []

    def docker(argv, _timeout):
        if argv[:3] == ("docker", "image", "inspect"):
            return 0, (IMAGE + "\n").encode(), b"", False
        if script in argv:
            commands.append(list(argv))
            workspaces.append(sorted(path.name for path in (root / "workspace").rglob("*") if path.is_file()))
            assert source_only_runner.is_staged(root)
            if exit_code == 0:
                (root / "database-export").mkdir()
                write_source_archive(root / "database-export", ("Loose/Tool.cs",))
            return exit_code, b"", b"", False
        return 0, b"", b"", False

    monkeypatch.setattr(mod, "CodeQLExecutor", functools.partial(CodeQLExecutor, runner=docker))

    database = mod._database_one(unit, scope, {scope.scope_id: AVAILABLE})

    assert used == [(DOTNET["image_id"], False)] and workspaces == [["Tool.cs", "Tool.csproj"]]
    [command] = commands
    assert command[command.index("--network") + 1] == "none"
    assert command[command.index("--mode") + 1] == "none"
    assert not (root / source_only_runner.STAGED_DIRECTORY).exists() or exit_code
    if exit_code:
        assert database["terminal_status"] == "FAILED"
        assert any("1 C# file(s)" in gap and "not assessed" in gap for gap in database["gaps"])
    else:
        reused = mod._database_one(unit, scope, {scope.scope_id: AVAILABLE})
        assert (database["database_reused"], reused["database_reused"]) == (False, True)
        for value in (database, reused):
            assert value["terminal_status"] == "SUCCEEDED"
            assert any(SOURCE_ONLY_LIMITATION in gap for gap in value["gaps"])


@pytest.mark.parametrize("stderr", [None, f"codeql-runner: RuntimeError: {source_only_runner.NO_DOTNET}\n", "x\n"],
                         ids=["extracted", "no_dotnet", "other_failure"])
def test_the_windows_container_runs_the_same_step_with_the_same_gaps(tmp_path: Path, monkeypatch, stderr) -> None:
    settings = replace(SETTINGS, windows_analysis=WINDOWS)
    unit, scope, root, used = _database_step(
        tmp_path, monkeypatch, settings, windows_runtime.windows_image(settings, releases={}, repository_root=ROOT))
    created, sent, latched = [], [], []

    class Client:
        def __init__(self, *_a) -> None:
            self.deadline = 0.0

        def verify_daemon_and_image(self) -> str:
            return WINDOWS.docker_image_id

        def checked(self, *arguments, **_k) -> bytes:
            if arguments[0] == "create":
                created.append(arguments)
            return b"e" * 64

    def collect(_client, _id, _action, _argv, scratch) -> None:
        (scratch / "database").mkdir()
        write_source_archive(scratch / "database", ("Loose/Tool.cs",))

    for name, value in {
            "_WindowsDockerClient": Client, "_send": lambda _c, _i, inputs: sent.extend(name for _p, name in inputs),
            "_wait": lambda *_a: 2 if stderr else 0, "_logs": lambda *_a: (b"", (stderr or "").encode()),
            "_collect": collect, "_remove": lambda *_a, **_k: None,
            "safety": SimpleNamespace(active=lambda: True, check_running=lambda: None,
                                      latch=lambda *a, **_k: latched.append(a))}.items():
        monkeypatch.setattr(windows_runtime, name, value)

    database = mod._database_one(unit, scope, {scope.scope_id: mod._csharp_source_runtime(unit, settings, [UNBUILT])})

    assert used == [(WINDOWS.docker_image_id, True)] and sent == ["workspace", "runner"] and latched == []
    [command] = created
    assert "--network=offline" in command
    assert command[command.index(WINDOWS.docker_image_id) + 1:][:2] == (
        r"C:\scratch\runner\source_only_runner.py", "database")
    if stderr is None:
        assert database["terminal_status"] == "SUCCEEDED"
        assert any(SOURCE_ONLY_LIMITATION in gap for gap in database["gaps"])
    else:
        assert database["terminal_status"] == "FAILED"
        [gap] = [gap for gap in database["gaps"] if "1 C# file(s)" in gap and "not assessed" in gap]
        assert (source_only_runner.NO_DOTNET in gap) == ("RuntimeError" in stderr)


def test_with_the_windows_container_on_only_replayed_builds_stay_on_linux() -> None:
    settings = SimpleNamespace(windows_analysis=SimpleNamespace(enabled=True))
    uses = {scope.language: mod._uses_windows(settings, scope)
            for scope in _plan((*OTHERS, UNBUILT)).scopes}
    assert uses == {"cpp": False, "csharp": True, "javascript": True, "python": True}


@pytest.mark.parametrize(("mode", "language", "code"), [
    ("none", "csharp", 0), ("manual", "csharp", 2), ("none", "python", 2)])
def test_the_staged_runner_accepts_only_source_only_csharp(tmp_path: Path, monkeypatch, mode, language, code) -> None:
    load, ran = source_only_runner._load, []

    def load_image_runner(name, _path):
        runner = load(name, ROOT / "containers/tools/codeql/codeql_runner.py")
        assert "csharp" not in runner.NONE_LANGUAGES
        runner.database = lambda args: ran.append((args.language, args.mode, args.language in runner.NONE_LANGUAGES))
        runner._make_host_accessible = lambda: None
        return runner

    monkeypatch.setattr(source_only_runner, "_load", load_image_runner)
    monkeypatch.setattr(source_only_runner.shutil, "which", lambda _name: "dotnet")
    result = source_only_runner.main([
        "database", "--staged-database", "--mode", mode, "--language", language, "--workspace", "workspace",
        "--source-subroot", ".", "--database", "database", "--threads", "1", "--ram", "1024"])
    assert (result, ran) == (code, [("csharp", "none", True)] if code == 0 else [])
