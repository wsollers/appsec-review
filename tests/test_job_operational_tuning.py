"""Job-local tuning through the shared immutable-configuration mechanism; no live tools."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from dataclasses import asdict, replace
from datetime import UTC, datetime
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config import BuildEnvironmentSettings, load_config
from appsec_review.config.operational import MaterialConfigurationChange, operational_changes
from appsec_review.jobs import artifacts as A
from appsec_review.runtime import GraphRunner, Job, JobRunner, Unit, UnitContext, UnitExecutor
from appsec_review.runtime.artifacts import Artifact, completed_instances


def read_attempt_status(attempt_dir: Path) -> dict:
    return json.loads((attempt_dir / 'status.json').read_text(encoding='utf-8'))
from appsec_review.runtime.configuration import configuration_snapshot, persist_configuration_revision
from appsec_review.runtime.contracts import TargetAccess
from appsec_review.runtime.repair import prepare_topological_restart
from appsec_review.runtime.resume import ResumePlanner
from appsec_review.storage import atomic_json, canonical_json, file_sha256


ROOT = Path(__file__).resolve().parents[1]


def _repo_fixture(tmp_path: Path):
    import shutil
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    shutil.copytree(ROOT / "profiles", repo / "profiles")
    for name in ("prompts", "build-support", "releases", "host-pins.toml"):
        src = ROOT / name
        if src.exists():
            (repo / name).symlink_to(src)
    config_path = repo / "appsec-review.toml"
    config_path.write_text((ROOT / "appsec-review.toml").read_text(encoding="utf-8"), encoding="utf-8")
    target = tmp_path / "target"
    target.mkdir(parents=True, exist_ok=True)
    (target / "README.md").write_text("fixture target\n", encoding="utf-8")
    config = load_config(config_path, profile="dev")
    return config_path, config, target

ENVIRONMENT = "job_build_environment_analysis"
CONNECTIVITY = "job_model_connectivity"
TUNINGS = (
    (ENVIRONMENT, ("settings", "deadline_seconds"), 1, 30, "coverage"),
    ("job_debug_symbol_indexing", ("settings", "reader", "timeout_seconds"), 30, 60, "execution"),
    ("job_dossier_publication", ("settings", "render_timeout_seconds"), 30, 60, "execution"),
    (CONNECTIVITY, ("settings", "timeout_seconds"), 30, 60, "execution"),
    ("job_review_intake", ("settings", "model_preflight", "timeout_seconds"), 30, 60, "execution"),
    ("job_review_prioritization", ("settings", "syntax_metrics_reservation", "cpu"), 1, 2, "execution"),
    ("job_review_prioritization", ("settings", "syntax_metrics_reservation", "memory_mb"), 128, 256, "execution"),
    ("job_review_prioritization", ("settings", "syntax_metrics_reservation", "admission_timeout_seconds"),
     5, 10, "execution"),
    ("job_sanitizer_build", ("settings", "command_timeout_seconds"), 60, 120, "execution"),
    ("job_sanitizer_build", ("settings", "workers"), 1, 2, "execution"),
    ("job_source_history_analysis", ("settings", "github", "timeout_seconds"), 30, 60, "execution"),
    ("job_threat_model_generation", ("settings", "reservation", "cpu"), 1, 2, "execution"),
    ("job_threat_model_generation", ("settings", "reservation", "memory_mb"), 128, 256, "execution"),
    ("job_threat_model_generation", ("settings", "reservation", "admission_timeout_seconds"), 5, 10, "execution"),
    ("job_threat_model_generation", ("settings", "max_query_rows"), 1000, 4000, "coverage"),
    ("job_threat_model_generation", ("settings", "max_threats"), 200, 400, "coverage"),
    ("job_threat_model_generation", ("settings", "max_pieces"), 8, 16, "coverage"),
)


@pytest.fixture
def shipped():
    return load_config(ROOT / "appsec-review.toml", profile="dev")


def _set(document, path, value):
    for key in path[:-1]:
        document = document[key]
    document[path[-1]] = value


def _job_settings(config, job_id, **updates):
    from appsec_review.config.loader import parse_threat_model_settings

    settings = json.loads(config.resolved_json)["jobs"][job_id]["settings"]
    settings.update(updates)
    original = config.job(job_id)
    if job_id == "job_threat_model_generation":
        typed = parse_threat_model_settings(settings)
    else:
        assert original.typed_settings is None, "this fixture needs the job's real typed-settings parser"
        typed = None
    return replace(original, settings=settings, typed_settings=typed)


def _unit(tmp_path, config, unit_id, outputs=None):
    step, task = unit_id.split(".")
    run_root = tmp_path / "run"
    attempt = run_root / "data" / "jobs" / config.job_id / "attempts" / "attempt_0002"
    root = attempt / "steps" / step / "tasks" / task
    root.mkdir(parents=True)
    context = SimpleNamespace(
        config=config, run_root=run_root, attempt_root=attempt, attempt_id="attempt_0002",
        metadata_root=tmp_path / "metadata", repository_root=ROOT,
        events=SimpleNamespace(write=lambda *args, **kwargs: None),
        review_policy=SimpleNamespace(resources=object()),
    )
    return UnitContext(context, unit_id, step, task, root, outputs or {})


def _handler(job, unit_id):
    return next(unit.handler for unit in job.units if unit.unit_id == unit_id)


@pytest.mark.parametrize("job_id,path,low,high,category", TUNINGS,
                         ids=[row[0].removeprefix("job_") + "." + ".".join(row[1][1:]) for row in TUNINGS])
def test_reviewed_leaves_record_exact_bidirectional_deltas(shipped, job_id, path, low, high, category):
    original = json.loads(shipped.resolved_json)
    before, after = deepcopy(original), deepcopy(original)
    _set(before, ("jobs", job_id, *path), low)
    _set(after, ("jobs", job_id, *path), high)
    assert hashlib.sha256(canonical_json(before)).digest() != hashlib.sha256(canonical_json(after)).digest()
    for left, right, old, new in ((before, after, low, high), (after, before, high, low)):
        assert operational_changes(left, right) == [{
            "job_id": job_id, "path": list(path), "category": category, "before": old, "after": new,
        }]
    assert json.loads(shipped.resolved_json) == original


@pytest.mark.parametrize("value", [0, -1, True, 1.5, "60", [60]], ids=["zero", "negative", "bool", "float", "str", "list"])
def test_declarations_do_not_coerce_unsupported_types(shipped, value):
    before = json.loads(shipped.resolved_json)
    after = deepcopy(before)
    after["jobs"][CONNECTIVITY]["settings"]["timeout_seconds"] = value
    with pytest.raises(MaterialConfigurationChange):
        operational_changes(before, after)


@pytest.mark.parametrize("path,old,new", [
    (("jobs", "job_change_context_analysis", "settings", "review", "fast_review_seconds"), 30, 60),
    (("jobs", "job_fixture", "settings", "model", "model"), "model-a", "model-b"),
    (("jobs", "job_fixture", "settings", "model", "provider"), "provider-a", "provider-b"),
    (("jobs", "job_fixture", "settings", "model", "reasoning"), "low", "high"),
    (("jobs", "job_codeql_analysis", "settings", "export_queries", "seed_depth"), 3, 4),
    (("jobs", "job_codeql_analysis", "steps", "execution", "workers"), 1, 2),
    (("jobs", "job_codeql_analysis", "steps", "acceptance", "tasks", "publish_handoff", "workers"), 1, 2),
    (("source", "identity"), "source-a", "source-b"),
    (("rules", "identity"), "rules-a", "rules-b"),
    (("schema", "identity"), "schema-a", "schema-b"),
    (("review_policy", "mode"), "strict", "first_party_managed"),
], ids=["scoring", "model", "provider", "reasoning", "scope", "codeql-step", "codeql-task",
        "source", "rules", "schema", "authority"])
def test_mixed_material_changes_are_not_hidden_by_a_timeout(path, old, new):
    before = {"jobs": {CONNECTIVITY: {"settings": {"timeout_seconds": 30}}}}
    node = before
    for key in path[:-1]:
        node = node.setdefault(key, {})
    node[path[-1]] = old
    after = deepcopy(before)
    after["jobs"][CONNECTIVITY]["settings"]["timeout_seconds"] = 60
    _set(after, path, new)
    with pytest.raises(MaterialConfigurationChange):
        operational_changes(before, after)


@pytest.mark.parametrize("damage", ["missing", "unknown"])
def test_missing_or_unknown_leaf_still_refuses(shipped, damage):
    before = json.loads(shipped.resolved_json)
    after = deepcopy(before)
    settings = after["jobs"][CONNECTIVITY]["settings"]
    if damage == "missing":
        del settings["timeout_seconds"]
    else:
        settings["timeout_seconds"] = 60
        settings["other_timeout_seconds"] = 60
    with pytest.raises(MaterialConfigurationChange):
        operational_changes(before, after)


@pytest.mark.parametrize("job_id,path,value", [
    (CONNECTIVITY, ("timeout_seconds",), 601),
    ("job_review_intake", ("model_preflight", "timeout_seconds"), 601),
    (ENVIRONMENT, ("deadline_seconds",), 7201),
    ("job_dossier_publication", ("render_timeout_seconds",), 28801),
    ("job_review_prioritization", ("syntax_metrics_reservation", "cpu"), 257),
    ("job_threat_model_generation", ("reservation", "memory_mb"), 1048577),
], ids=["connectivity", "intake", "environment", "dossier", "syntax-cpu", "threat-memory"])
def test_positive_integer_compatibility_never_replaces_real_job_validation(shipped, job_id, path, value):
    from importlib import import_module

    settings = json.loads(shipped.resolved_json)["jobs"][job_id]["settings"]
    _set(settings, path, value)
    # This deliberately malformed raw input must not carry the previous valid parsed settings.
    config = replace(shipped.job(job_id), settings=settings, typed_settings=None)
    module = import_module(f"appsec_review.jobs.{job_id}.job")
    job = module.build_job(check_models=lambda *args, **kwargs: pytest.fail("no provider call")) \
        if job_id == CONNECTIVITY else module.build_job()
    with pytest.raises(ValueError):
        for validate in job.input_validators:
            validate(SimpleNamespace(config=config), None)


@pytest.mark.parametrize("level", ["step", "task"])
def test_codeql_fixed_worker_validator_remains_authoritative(shipped, level):
    from appsec_review.jobs.job_codeql_analysis.job import build_job

    config = shipped.job("job_codeql_analysis")
    steps = dict(config.steps)
    execution = steps["execution"]
    if level == "step":
        steps["execution"] = replace(execution, workers=2)
    else:
        tasks = dict(execution.tasks)
        tasks["scopes"] = replace(tasks["scopes"], workers=2)
        steps["execution"] = replace(execution, tasks=tasks)
    with pytest.raises(ValueError, match="only action fan-out control"):
        for validate in build_job().input_validators:
            validate(SimpleNamespace(config=replace(config, steps=steps)), None)


def _append_job(path, job_id, name, settings, topology):
    with path.open("a", encoding="utf-8") as stream:
        stream.write(f'\n[jobs.{job_id}]\nname = "{name}"\nworkers = 1\n')
        stream.write(f"\n[jobs.{job_id}.settings]\n")
        for key, value in settings.items():
            stream.write(f"{key} = {json.dumps(value)}\n")
        for step, tasks in topology.items():
            stream.write(f"\n[jobs.{job_id}.steps.{step}]\nworkers = 1\n")
            for task in tasks:
                stream.write(f"\n[jobs.{job_id}.steps.{step}.tasks.{task}]\nworkers = 1\n")


def _retained(root):
    return {path: path.read_bytes() for path in root.rglob("*") if path.is_file()}


def _assert_retained(original):
    assert {path: path.read_bytes() for path in original} == original


def test_new_connectivity_attempt_passes_effective_timeout_without_salvaging_completed_units(tmp_path):
    from appsec_review.jobs.job_model_connectivity.job import ModelConnectivityBlocked, build_job

    config_path, config, target = _repo_fixture(tmp_path)
    initial_timeout = int(config.job(CONNECTIVITY).settings["timeout_seconds"])
    next_timeout = initial_timeout + 30
    seen = []

    def check(provider, names, *, timeout_seconds):
        seen.append((provider, tuple(names), timeout_seconds))
        if timeout_seconds == initial_timeout:
            return {
                "provider": provider,
                "transport": False,
                "method": "fixture",
                "error": "endpoint timed out",
                "models": {name: {"available": False, "detail": "endpoint timed out"} for name in names},
            }
        return {
            "provider": provider,
            "transport": True,
            "method": "fixture",
            "error": None,
            "models": {name: {"available": True, "detail": "fixture"} for name in names},
        }

    first_job = build_job(check_models=check)
    run_id, _ = JobRunner(config).runs.create(datetime.now(UTC))
    with pytest.raises((ModelConnectivityBlocked, RuntimeError)):
        JobRunner(config).run(first_job, target_root=target, source_fingerprint="none", run_id=run_id)
    run_root = config.runtime.runs_dir / run_id
    attempt_1 = run_root / "jobs" / CONNECTIVITY / "default" / "attempt_0001"
    assert read_attempt_status(attempt_1)["terminal_status"] == "FAILED"
    assert not (run_root / "jobs" / CONNECTIVITY / "default" / "current").exists()
    first_count = len(seen)
    assert first_count >= 1

    config_path.write_text(
        config_path.read_text(encoding="utf-8").replace(
            f"# Every graph dispatch makes a live, tool-disabled request to every configured model.\ntimeout_seconds = {initial_timeout}",
            f"# Every graph dispatch makes a live, tool-disabled request to every configured model.\ntimeout_seconds = {next_timeout}",
        ),
        encoding="utf-8",
    )
    tuned = load_config(config_path, profile="dev")
    deltas = operational_changes(json.loads(config.resolved_json), json.loads(tuned.resolved_json))
    assert [(d["job_id"], tuple(d["path"]), d["before"], d["after"]) for d in deltas if d["job_id"]] == [
        (CONNECTIVITY, ("settings", "timeout_seconds"), initial_timeout, next_timeout)
    ]

    persist_configuration_revision(tuned, run_root)  # as a restart does before it starts anything
    second_job = build_job(check_models=check)
    outcome = JobRunner(tuned).run(second_job, target_root=target, source_fingerprint="none", run_id=run_id)
    assert outcome["attempt_id"] == "attempt_0002" and outcome["status"]["terminal_status"] == "SUCCEEDED"
    assert all(timeout == next_timeout for _prov, _names, timeout in seen[first_count:])
    assert len(seen) - first_count >= 1
    assert read_attempt_status(attempt_1)["terminal_status"] == "FAILED"
    current = (run_root / "jobs" / CONNECTIVITY / "default" / "current").resolve()
    assert current.name == "attempt_0002"
    assert read_attempt_status(current)["terminal_status"] == "SUCCEEDED"
    claim = json.loads((current / "claim.json").read_text(encoding="utf-8"))
    assert claim["resolved_config_sha256"] == tuned.resolved_sha256


def test_environment_coverage_is_retained_until_explicit_whole_job_and_downstream_execution(tmp_path, monkeypatch):
    from appsec_review.jobs.job_build_environment_analysis import job as env_module

    config_path, config, target = _repo_fixture(tmp_path)
    config_path.write_text(
        config_path.read_text(encoding="utf-8").replace(
            "\ndeadline_seconds = 180\n",
            "\ndeadline_seconds = 1\n",
        ),
        encoding="utf-8",
    )
    short_cfg = load_config(config_path, profile="dev")

    catalog_art = A.CATALOG_DOCUMENTS
    env_art = A.BUILD_ENVIRONMENT
    downstream_art = Artifact(job="job_language_build", name="downstream_summary", pattern="summary.json", kind="dir")

    runs = {"catalog": 0, "env": [], "downstream": []}

    def run_catalog(unit: UnitContext):
        runs["catalog"] += 1
        out = unit.job.output_dir(catalog_art)
        atomic_json(out / "catalog.json", {"files": ["Makefile"], "seq": runs["catalog"]})
        return {"files": 1}

    def run_env(unit: UnitContext):
        cfg = unit.job.config.typed_settings
        assert isinstance(cfg, BuildEnvironmentSettings)
        runs["env"].append(cfg.deadline_seconds)
        cat_inputs = unit.job.inputs(catalog_art)
        assert len(cat_inputs) == 1
        out = unit.job.output_dir(env_art)
        status = "COMPLETED_WITH_GAPS" if cfg.deadline_seconds == 1 else "SUCCEEDED"
        if status == "COMPLETED_WITH_GAPS":
            unit.job.record_gap({"schema": "appsec-review/producer-gap/1", "category": "environment_deadline", "reason": "deadline 1s reached before probing finished", "retryable": False}, unit_id=unit.unit_id)
        atomic_json(
            out / "environment-profile.json",
            {"deadline_seconds": cfg.deadline_seconds, "complete": cfg.deadline_seconds > 1},
        )
        return {"terminal_status": status, "deadline_seconds": cfg.deadline_seconds}

    def run_downstream(unit: UnitContext):
        env_in = unit.job.inputs(env_art)[0]
        doc = json.loads(env_in.path.read_text(encoding="utf-8"))
        attempt_name = env_in.path.resolve().parents[2].name
        runs["downstream"].append((attempt_name, doc["deadline_seconds"]))
        out = unit.job.output_dir(downstream_art)
        atomic_json(out / "summary.json", {"from_attempt": attempt_name, "complete": doc["complete"]})
        return {"from_attempt": attempt_name}

    u_cat = (Unit("catalog.scan", run_catalog),)
    u_env = (Unit("env.probe", run_env),)
    u_bld = (Unit("build.consume", run_downstream),)
    jobs = (
        Job(
            "job_target_catalog",
            "target_catalog",
            UnitExecutor(u_cat),
            units=u_cat,
            target_access=TargetAccess.CHECKOUT,
            produces=(catalog_art,),
        ),
        Job(
            ENVIRONMENT,
            "build_environment_analysis",
            UnitExecutor(u_env),
            units=u_env,
            target_access=TargetAccess.NONE,
            consumes=(catalog_art,),
            produces=(env_art,),
        ),
        Job(
            "job_language_build",
            "language_build",
            UnitExecutor(u_bld),
            units=u_bld,
            target_access=TargetAccess.NONE,
            consumes=(env_art,),
            produces=(downstream_art,),
        ),
    )

    first = GraphRunner(short_cfg, jobs).run(target_root=target, source_fingerprint="f" * 64)
    run_id = first["run_id"]
    run_root = short_cfg.runtime.runs_dir / run_id
    assert first["jobs"][ENVIRONMENT]["status"]["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert runs == {"catalog": 1, "env": [1], "downstream": [("attempt_0001", 1)]}

    config_path.write_text(
        config_path.read_text(encoding="utf-8").replace("\ndeadline_seconds = 1\n", "\ndeadline_seconds = 45\n"),
        encoding="utf-8",
    )
    tuned_cfg = load_config(config_path, profile="dev")
    deltas = operational_changes(json.loads(short_cfg.resolved_json), json.loads(tuned_cfg.resolved_json))
    assert [(d["job_id"], d["category"], d["before"], d["after"]) for d in deltas] == [
        (ENVIRONMENT, "coverage", 1, 45)
    ]

    # Before running, retained attempt_0001 remains the current published output
    assert [a.name for _, a, _ in completed_instances(run_root, ENVIRONMENT)] == ["attempt_0001"]
    decisions = {
        d.job_id: d
        for d in ResumePlanner(tuned_cfg, run_root, jobs, "f" * 64, target_root=target).plan(emit_event=False)
    }
    assert decisions["job_target_catalog"].action == "REUSE"
    assert decisions[ENVIRONMENT].action == "RUN"
    assert "job configuration identity changed" in decisions[ENVIRONMENT].reasons
    assert decisions["job_language_build"].action == "RUN"

    second = GraphRunner(tuned_cfg, jobs).run(target_root=target, source_fingerprint="f" * 64, run_id=run_id)
    assert second["jobs"]["job_target_catalog"]["attempt_id"] == "attempt_0001"
    assert second["jobs"][ENVIRONMENT]["attempt_id"] == "attempt_0002"
    assert second["jobs"][ENVIRONMENT]["status"]["terminal_status"] == "SUCCEEDED"
    assert second["jobs"]["job_language_build"]["attempt_id"] == "attempt_0002"
    assert runs == {"catalog": 1, "env": [1, 45], "downstream": [("attempt_0001", 1), ("attempt_0002", 45)]}
    assert read_attempt_status(run_root / "jobs" / ENVIRONMENT / "default" / "attempt_0001")[
        "terminal_status"
    ] == "COMPLETED_WITH_GAPS"


def test_intake_preflight_uses_the_effective_job_timeout(tmp_path, shipped):
    from appsec_review.jobs.job_review_intake.job import build_job

    config = _job_settings(shipped, "job_review_intake", model_preflight={"timeout_seconds": 53})
    required = [{"job_id": "job_fixture", "setting": "settings.model", "provider": "fixture",
                 "model": "fixture-model", "enabled": True}]
    calls = []

    def check(provider, names, *, timeout_seconds):
        calls.append(timeout_seconds)
        return {"provider": provider, "transport": True, "method": "fixture", "error": None,
                "models": {name: {"available": True, "detail": "fixture"} for name in names}}

    unit = _unit(tmp_path, config, "model_preflight.verify_models",
                 {"model_preflight.resolve_models": {"required": required, "not_required": []}})
    result = _handler(build_job(check_models=check), unit.unit_id)(unit)
    assert calls == [53] and result["terminal_status"] == "SUCCEEDED"


def test_history_timeout_reaches_the_http_transport(shipped):
    from appsec_review.jobs.job_source_history_analysis.github import GitHubClient
    from appsec_review.jobs.job_source_history_analysis.job import _github_settings

    settings = json.loads(shipped.resolved_json)["jobs"]["job_source_history_analysis"]["settings"]["github"]
    settings.update(repository="fixture/repository", timeout_seconds=53)
    calls = []

    def transport(url, headers, timeout):
        calls.append(timeout)
        return 200, {}, b"{}"

    client = GitHubClient(_github_settings(settings, None), transport)
    client.request("/repos/fixture/repository")
    assert calls == [53]
    settings["timeout_seconds"] = 301
    with pytest.raises(ValueError, match="bounds"):
        _github_settings(settings, None)


@pytest.mark.parametrize("job_id,table,unit_id", [
    ("job_review_prioritization", "syntax_metrics_reservation", "extract.syntax_metrics"),
    ("job_threat_model_generation", "reservation", "facts.structure"),
], ids=["syntax", "threat"])
def test_resource_values_reach_real_handlers_before_external_admission(tmp_path, shipped, monkeypatch,
                                                                    job_id, table, unit_id):
    from importlib import import_module

    module = import_module(f"appsec_review.jobs.{job_id}.job")
    reservation = {"cpu": 2, "memory_mb": 256, "io_slots": 0, "admission_timeout_seconds": 17}
    config = _job_settings(shipped, job_id, **{table: reservation})
    observed = []

    class AdmissionReached(Exception):
        pass

    class Admission:
        def __init__(self, metadata, resources):
            self.metadata = metadata

        def reserve(self, request, **kwargs):
            observed.append((request, kwargs["timeout_seconds"]))
            raise AdmissionReached

    monkeypatch.setattr(module, "ResourceAdmission", Admission)
    unit = _unit(tmp_path, config, unit_id)
    with pytest.raises(AdmissionReached):
        _handler(module.build_job(), unit_id)(unit)
    assert len(observed) == 1
    request, timeout = observed[0]
    assert (request.cpu, request.memory_mb, request.io_slots, timeout) == (2, 256, 0, 17)


def test_sanitizer_new_attempt_uses_effective_pool_and_command_wait(tmp_path, monkeypatch):
    import appsec_review.jobs.job_sanitizer_build.job as sanitizer

    config_path, config, _target = _repo_fixture(tmp_path)
    config_path.write_text(
        config_path.read_text(encoding="utf-8").replace(
            "[jobs.job_sanitizer_build.settings]\nenabled = true\nworkers = 2",
            "[jobs.job_sanitizer_build.settings]\nenabled = true\nworkers = 4",
        ),
        encoding="utf-8",
    )
    config_path.write_text(
        config_path.read_text(encoding="utf-8").replace("command_timeout_seconds = 1800", "command_timeout_seconds = 2400"),
        encoding="utf-8",
    )
    tuned = load_config(config_path, profile="dev")
    deltas = operational_changes(json.loads(config.resolved_json), json.loads(tuned.resolved_json))
    assert {(tuple(d["path"]), d["before"], d["after"]) for d in deltas if d["job_id"]} == {
        (("settings", "workers"), 2, 4),
        (("settings", "command_timeout_seconds"), 1800, 2400),
    }

    pool_workers = []
    seen_timeouts = []

    class Pool(ThreadPoolExecutor):
        def __init__(self, *, max_workers, **kwargs):
            pool_workers.append(max_workers)
            super().__init__(max_workers=max_workers, **kwargs)

    class FakeExecutor:
        def __init__(self, profile, *, timeout_seconds, **kwargs):
            seen_timeouts.append(timeout_seconds)

        def resolve(self):
            return None

        def execute(self, *args, **kwargs):
            raise RuntimeError("stop after capturing effective timeout_seconds")

    receipt = {
        "build_unit_id": "unit-a",
        "family": "native",
        "build_system": "cmake",
        "terminal_status": "SUCCEEDED",
        "build_completed": True,
        "recipe": {"network_required": False},
        "image": {
            "image_tag": "appsec/native:test",
            "image_id": "sha256:" + "a" * 64,
            "user": "1000:1000",
        },
    }

    monkeypatch.setattr(sanitizer, "ThreadPoolExecutor", Pool)
    monkeypatch.setattr(sanitizer, "BuildContainerExecutor", FakeExecutor)
    monkeypatch.setattr(
        sanitizer,
        "load_accepted_language_build",
        lambda _root: {
            "language_build_handoff_sha256": "h1",
            "receipts": [receipt],
        },
    )
    monkeypatch.setattr(sanitizer, "build_succeeded", lambda _r: True)
    monkeypatch.setattr(
        sanitizer,
        "_replay",
        lambda _root, _receipt: (
            [
                {
                    "ordinal": 0,
                    "role": "compile",
                    "argv": ["clang", "-c", "main.c"],
                    "argv_sha256": "1" * 64,
                    "working_directory": ".",
                    "environment": {},
                }
            ],
            None,
        ),
    )
    monkeypatch.setattr(sanitizer, "_prepare_source", lambda _u, _r, ws: (ws.mkdir(parents=True, exist_ok=True) or []))

    job = sanitizer.build_job()
    run_root = tmp_path / "runs" / "2026-09-10-0099"
    attempt_dir = run_root / "jobs" / "job_sanitizer_build" / "default" / "attempt_0001"
    (attempt_dir / "out").mkdir(parents=True, exist_ok=True)
    events = SimpleNamespace(write=lambda *a, **kw: None)
    job_ctx = SimpleNamespace(
        config=tuned.job("job_sanitizer_build"),
        run_root=run_root,
        attempt_id="attempt_0001",
        attempt_root=attempt_dir,
        metadata_root=attempt_dir,
        events=events,
        produces=job.produces,
        output_dir=lambda art, instance="default": (attempt_dir / "out" / instance / art.name),
    )
    loaded_doc = {
        "upstream": {"language_build_handoff_sha256": "h1"},
        "planned": [{"build_unit_id": "unit-a"}],
        "omitted": [],
    }
    unit_ctx = SimpleNamespace(
        unit_id="build.units",
        job=job_ctx,
        output=lambda uid: loaded_doc if uid == "load.accepted_native" else None,
        record_gap=lambda *a, **kw: None,
    )
    build_units = next(u for u in job.units if u.unit_id == "build.units")
    out = build_units.handler(unit_ctx)
    assert pool_workers == [4]
    assert seen_timeouts == [2400]
    assert len(out["units"]) == 1


def test_debug_symbol_reader_receives_effective_timeout(tmp_path, monkeypatch):
    from tests.unit.job_debug_symbol_indexing.test_extract import _run

    result = _run(tmp_path, monkeypatch, settings={"reader": {"timeout_seconds": 53}})
    assert result.result["terminal_status"] == "SUCCEEDED"
    assert len(result.calls) == 1
    assert result.calls[0][3]["timeout_seconds"] == 53


def test_dossier_renderer_retains_timeout_gap_when_a_later_attempt_gets_more_time(tmp_path):
    from appsec_review.reporting.dossier_render import render_dossier
    from tests.dossier_fixture import make_model, settings

    root = tmp_path / "run"
    model = make_model(root)
    waits = []

    def executor(catalog, run_root):
        timeout = catalog.tool("tool-report-latex").timeout_seconds
        waits.append(timeout)

        def execute(request):
            if timeout == 60:
                (request.scratch_root / "report.pdf").write_bytes(b"%PDF-1.4\n" + b"fixture\n" * 8 + b"%%EOF\n")
            return SimpleNamespace(
                receipt_path="absent-external-receipt.json", exit_code=0 if timeout == 60 else 124,
                timed_out=timeout == 30, oom_killed=False, file_size_limit_reached=False,
                terminal_status="SUCCEEDED" if timeout == 60 else "TIMED_OUT",
            )

        return SimpleNamespace(execute=execute)

    first = render_dossier(root, root / "data/attempt_0001", model, settings=settings(render_timeout_seconds=30),
                           repository_root=ROOT, executor_factory=executor)
    original = _retained(root / "data/attempt_0001")
    second = render_dossier(root, root / "data/attempt_0002", model, settings=settings(render_timeout_seconds=60),
                            repository_root=ROOT, executor_factory=executor)
    assert waits == [30, 60]
    assert first["status"] == "render_failed" and first["files"]["pdf"] is None
    assert any("dossier_render_failed" in gap for gap in first["gap_ids"])
    assert second["status"] == "rendered" and second["files"]["pdf"] is not None
    _assert_retained(original)


@pytest.mark.parametrize("path,old,new,category", [
    (("jobs", "job_tree_sitter_ast", "settings", "workers"), 1, 4, "coverage"),
    (("jobs", "job_codeql_analysis", "settings", "query_timeout_seconds"), 60, 120, "coverage"),
    (("jobs", "job_codeql_analysis", "settings", "export_queries", "compile_threads"), 2, 4, "execution"),
    (("jobs", "job_debug_symbol_indexing", "settings", "reader", "timeout_seconds"), 1, 1.5, "execution"),
    (("jobs", "job_review_prioritization", "settings", "syntax_metrics_reservation", "io_slots"), 0, 1, "execution"),
    (("runtime", "operation_sample_interval_seconds"), 0, 0.25, "execution"),
    (("orchestration", "dagster", "pools", "cpp_analysis"), 1, 4, "execution"),
    (("jobs", "job_independent_review_club", "settings", "concurrency", "max_concurrent_inflight_calls"),
     8, "auto", "execution"),
    (("jobs", "job_inference_security_review", "settings", "teams", "review_teams"), 7, "auto", "execution"),
])
def test_extended_tuning_types_and_categories(path, old, new, category):
    before = {}
    node = before
    for key in path[:-1]:
        node = node.setdefault(key, {})
    node[path[-1]] = old
    after = deepcopy(before)
    _set(after, path, new)
    change, = operational_changes(before, after)
    assert (change["before"], change["after"], change["category"]) == (old, new, category)
    _set(after, path, True)
    with pytest.raises(MaterialConfigurationChange):
        operational_changes(before, after)


def test_graph_new_attempt_does_not_reuse_or_delete_prior_checkpoint(tmp_path):
    from appsec_review.jobs.job_code_graph_index.scopes import reuse_checkpoint, save_checkpoint
    shard = tmp_path / "retained.sqlite"
    shard.write_bytes(b"retained")
    result = {"scope_id": "cpp-s1", "shards": [
        {"relative_path": "retained.sqlite", "sha256": file_sha256(shard)}]}
    save_checkpoint(tmp_path, "cpp-s1", "identity", result, attempt_id="attempt_0001")
    assert reuse_checkpoint(tmp_path, "cpp-s1", "identity", attempt_id="attempt_0002") is None
    shard.write_bytes(b"changed")
    assert reuse_checkpoint(tmp_path, "cpp-s1", "identity", attempt_id="attempt_0001") is None
    assert shard.read_bytes() == b"changed"



def test_iteration_configuration_reconstructs_pinned_layers_not_live_source(tmp_path, shipped, monkeypatch):
    from appsec_review.runtime.configuration import ConfigurationSnapshot
    from appsec_review.jobs.job_build_iteration.job import load_iteration_configuration
    import appsec_review.runtime.configuration as snapshots

    pinned = tmp_path / "configuration"
    pinned.mkdir()
    (pinned / "appsec-review.toml").write_bytes(shipped.source_path.read_bytes())
    if shipped.host_pins is not None:
        (pinned / "host-pins.toml").write_bytes(shipped.host_pins.content)
    snapshot = ConfigurationSnapshot(pinned, {
        "sources": list(shipped.layers), "resolved_sha256": shipped.resolved_sha256,
        "selection": {"profile": shipped.profile, "overlay": None,
                      "compiler_target": shipped.compiler_target.value},
    }, json.loads(shipped.resolved_json))
    selected = []
    def resolve(root, expected):
        selected.append(expected)
        return snapshot
    monkeypatch.setattr(snapshots, "configuration_snapshot", resolve)
    read = Path.read_bytes
    def guarded(path):
        if path == shipped.source_path:
            raise AssertionError("iteration read current source rather than its pinned revision")
        return read(path)
    monkeypatch.setattr(Path, "read_bytes", guarded)
    effective = load_iteration_configuration(tmp_path, shipped.resolved_sha256)
    assert selected == [shipped.resolved_sha256]
    assert effective.resolved_json == shipped.resolved_json
    assert effective.job("job_language_build").settings == shipped.job("job_language_build").settings


@pytest.mark.parametrize("job_id,unit_id", [
    ("job_clang_static_analysis", "analyze.scopes"),
    ("job_cpp_symbol_index", "index.scopes"),
    ("job_cpg_analysis", "generate.scopes"),
])
def test_analyzer_effective_workers_reach_real_pool(tmp_path, shipped, monkeypatch, job_id, unit_id):
    import importlib
    module = importlib.import_module(f"appsec_review.jobs.{job_id}.job")
    original = shipped.job(job_id)
    settings = dict(original.settings)
    if job_id == "job_cpg_analysis":
        settings["enabled"] = True
    seen = []
    pool_type = module.ThreadPoolExecutor
    class ObservedPool(pool_type):
        def __init__(self, *, max_workers):
            seen.append(max_workers)
            super().__init__(max_workers=max_workers)
    monkeypatch.setattr(module, "ThreadPoolExecutor", ObservedPool)
    monkeypatch.setattr(module, "accepted_cpp_scopes", lambda root: ({}, [], {}))
    for workers in (1, 3):
        config = replace(original, settings={**settings, "workers": workers})
        unit = _unit(tmp_path / str(workers), config, unit_id, {"load.accepted_cpp": {"scopes": []}})
        result = _handler(module.build_job(), unit_id)(unit)
        assert result["scope_count"] == 0
    assert seen == [1, 3]


@pytest.mark.parametrize("job,path,before_value,after_value", [
    ("job_evidence_collection", ("settings", "osv_memory"), "512m", "3g"),
    ("job_artifact_security_analysis", ("settings", "blint_memory"), "2g", "8g"),
    ("job_debug_symbol_indexing", ("settings", "reader", "memory"), "2g", "8g"),
    ("job_inference_security_review", ("settings", "retry", "backoff_seconds"), [], [0, 2, 10]),
    ("job_poc_generation", ("settings", "retry", "retry_on_timeout"), False, True),
])
def test_reviewed_memory_backoff_and_retry_value_kinds(job, path, before_value, after_value):
    before = {"jobs": {job: {}}}
    node = before["jobs"][job]
    for part in path[:-1]:
        node = node.setdefault(part, {})
    node[path[-1]] = before_value
    after = deepcopy(before)
    _set(after, ("jobs", job, *path), after_value)
    change, = operational_changes(before, after)
    assert change["before"] == before_value and change["after"] == after_value
    _set(after, ("jobs", job, *path), {"untyped": after_value})
    with pytest.raises(MaterialConfigurationChange):
        operational_changes(before, after)


@pytest.mark.parametrize("path", [
    ("job_artifact_security_analysis", "settings", "blint_memory"),
    ("job_debug_symbol_indexing", "settings", "reader", "memory"),
])
def test_a_run_frozen_before_a_memory_setting_existed_can_still_restart(path):
    before = {"jobs": {path[0]: {"settings": {"reader": {}}}}}
    after = deepcopy(before)
    _set(after, ("jobs", *path), "4g")
    assert operational_changes(before, after) == []
    _set(after, ("jobs", *path), "8g")
    assert [change["after"] for change in operational_changes(before, after)] == ["8g"]


def test_source_layer_tuning_records_provenance_but_rejects_model_changes():
    before = {"jobs": {CONNECTIVITY: {"settings": {"timeout_seconds": 30}}}}
    after = deepcopy(before)
    after["jobs"][CONNECTIVITY]["settings"]["timeout_seconds"] = 60
    after["configuration_overlay"] = {
        "path": "capacity.toml", "sha256": "a" * 64,
        "keys": [f"jobs.{CONNECTIVITY}.settings.timeout_seconds"],
        "document": {"jobs": {CONNECTIVITY: {"settings": {"timeout_seconds": 60}}}},
    }
    changes = operational_changes(before, after)
    assert {change["category"] for change in changes} == {"execution", "provenance"}
    after["configuration_overlay"]["document"]["jobs"][CONNECTIVITY]["settings"]["model"] = "different"
    with pytest.raises(MaterialConfigurationChange):
        operational_changes(before, after)


def test_shipped_resolved_config_supports_operational_settings_including_seeded_runtime_and_openvex(shipped):
    from appsec_review.config.operational import OPERATIONAL_SETTINGS

    before = json.loads(shipped.resolved_json)
    assert "operation_progress_interval_seconds" in before["runtime"]
    assert "operation_sample_interval_seconds" in before["runtime"]
    assert "seeded" in before["jobs"]["job_cpp_compiled_analysis"]["settings"]
    assert "seeded" in before["jobs"]["job_clang_static_analysis"]["settings"]
    assert "seeded" in before["jobs"]["job_cpg_analysis"]["settings"]

    after = deepcopy(before)
    expected_count = 0
    for setting in OPERATIONAL_SETTINGS:
        node = after
        for key in setting.resolved_path[:-1]:
            if not isinstance(node, dict) or key not in node:
                node = None
                break
            node = node[key]
        if not isinstance(node, dict):
            continue
        leaf = setting.resolved_path[-1]
        if leaf not in node:
            continue
        current = node[leaf]
        if setting.value_type == "memory":
            node[leaf] = "128g" if current != "128g" else "256g"
        elif setting.value_type == "boolean":
            node[leaf] = not current
        elif setting.value_type == "backoff":
            node[leaf] = [min(3600, item + 1) for item in current] if current else [1]
        elif setting.value_type == "rule":
            node[leaf] = f"{current}0"
        elif setting.value_type == "model_list":
            node[leaf] = current[1:]
        elif setting.value_type == "vetting_severities":
            node[leaf] = [*current, "medium"]
        elif setting.value_type == "positive_integer_or_all":
            node[leaf] = 256 if current == "all" else "all"
        elif setting.value_type == "positive_integer_or_auto":
            node[leaf] = 7 if current == "auto" else "auto"
        elif setting.value_type in {"identifier", "identifier_or_empty"}:
            node[leaf] = f"{current or 'any'}-other"
        elif setting.value_type == "control_list":
            node[leaf] = [*current, "V99.1.1"]
        elif setting.value_type == "batch_list":
            node[leaf] = [*current, "batch-" + "a" * 20]
        elif setting.value_type == "verifier_list":
            node[leaf] = [*current, "other"]
        elif setting.value_type == "data_file_or_empty":
            node[leaf] = "data/other.jsonl"
        elif setting.value_type == "sha256_or_empty":
            node[leaf] = "a" * 64
        elif setting.value_type == "group_effort":
            node[leaf] = "off" if current != "off" else "full"
        elif setting.value_type == "linked_binary":
            node[leaf] = {
                "docker_context": "other-context", "docker_host": "npipe:////./pipe/other",
                "docker_network": "other-network", "docker_image": "other:1",
                "docker_image_id": "sha256:" + "a" * 64, "isolation": "hyperv",
                "tool_sha256": "a" * 64, "binaries": ["*other.dll"],
            }.get(leaf) or current + 1
        elif setting.value_type == "first_check_admitted":
            node[leaf] = "all" if current != "all" else "none"
        elif setting.value_type == "third_look_undecided":
            node[leaf] = "hold" if current != "hold" else "review"
        elif setting.value_type.endswith("integer"):
            node[leaf] = int(current) + 1
        else:
            node[leaf] = float(current) + 0.5
        expected_count += 1

    changes = operational_changes(before, after)
    assert len(changes) == expected_count and expected_count >= 100
    by_target = {(row["job_id"], tuple(row["path"])): row for row in changes}
    assert ("job_cpp_compiled_analysis", ("settings", "seeded_bounds", "unit_limit")) in by_target
    assert ("job_clang_static_analysis", ("settings", "seeded_bounds", "include_scan_files")) in by_target
    assert ("job_cpg_analysis", ("settings", "seeded_bounds", "unit_limit")) in by_target
    assert ("job_cpp_compiled_analysis", ("settings", "seeded_bounds", "function_limit")) in by_target
    assert (None, ("runtime", "operation_progress_interval_seconds")) in by_target
    assert (None, ("runtime", "operation_sample_interval_seconds")) in by_target
    assert ("job_openvex_export", ("settings", "max_action_bytes")) in by_target
    assert ("job_openvex_export", ("settings", "max_bindings")) in by_target
    assert ("job_openvex_export", ("settings", "max_document_bytes")) in by_target
    assert ("job_openvex_export", ("settings", "max_identifier_bytes")) in by_target
    assert ("job_openvex_export", ("settings", "max_manifest_bytes")) in by_target
    assert ("job_openvex_export", ("settings", "max_packages")) in by_target
    assert ("job_openvex_export", ("settings", "timeout_seconds")) in by_target
    declared = {(s.job_id, s.path) for s in OPERATIONAL_SETTINGS}
    assert ("job_remediation_planning", ("settings", "max_workspace_bytes")) not in declared
    assert ("job_remediation_planning", ("settings", "max_workspace_files")) not in declared
    assert ("job_remediation_validation", ("settings", "max_edits")) not in declared
    assert ("job_remediation_validation", ("settings", "max_packages")) not in declared
    assert ("job_remediation_validation", ("settings", "max_patch_bytes")) not in declared
    assert ("job_remediation_validation", ("settings", "max_patch_files")) not in declared


def test_a_continued_run_accepts_all_for_the_review_limits_it_froze_as_integers(shipped):
    after = json.loads(shipped.resolved_json)
    before = deepcopy(after)
    frozen = {("lanes", "hunt_max_units"): 256, ("hunting", "max_areas"): 128,
              ("packages", "max_operation_records"): 2000, ("packages", "max_behavior_artifact_bytes"): 8388608,
              ("rounds", "max_attack_chains"): 50, ("attack_chains", "max_expansions"): 100,
              ("budgets", "max_model_turns"): 100000, ("budgets", "max_input_tokens"): 10000000000,
              ("budgets", "max_output_tokens"): 1000000000, ("budgets", "max_retrieval_queries"): 400000}
    settings = before["jobs"]["job_inference_security_review"]["settings"]
    for (section, name), value in frozen.items():
        settings[section][name] = value
    changes = operational_changes(before, after)
    assert {(*row["path"][1:], row["category"], row["before"], row["after"]) for row in changes} == {
        (*path, "coverage", value, "all") for path, value in frozen.items()}
    assert len(operational_changes(after, before)) == len(frozen)
    later_jobs = {("job_poc_generation", ("settings", "max_candidates")): 96,
                  ("job_lean_finding_verification", ("settings", "max_candidates")): 64,
                  ("job_remediation_planning", ("settings", "bounds", "max_candidates")): 256,
                  ("job_remediation_validation", ("settings", "bounds", "max_candidates")): 256}
    frozen_jobs = deepcopy(after)
    for (job_id, path), value in later_jobs.items():
        table = frozen_jobs["jobs"][job_id]
        for key in path[:-1]:
            table = table[key]
        table[path[-1]] = value
    assert {(row["job_id"], tuple(row["path"]), row["before"], row["after"])
            for row in operational_changes(frozen_jobs, after)} == {
        (*key, value, "all") for key, value in later_jobs.items()}
    for value in ("every", 0, True, None):
        settings["lanes"]["hunt_max_units"] = value
        with pytest.raises(MaterialConfigurationChange):
            operational_changes(after, before)


def test_a_continued_run_that_froze_a_workspace_byte_limit_is_admitted_without_it(shipped):
    after = json.loads(shipped.resolved_json)
    before = deepcopy(after)
    limits = {("job_poc_generation", "build", "workspace_bytes_limit"),
              ("job_remediation_planning", "bounds", "max_workspace_bytes"),
              ("job_remediation_validation", "bounds", "max_workspace_bytes")}
    for job_id, section, name in limits:
        before["jobs"][job_id]["settings"][section][name] = 2**30
    assert {(row["job_id"], *row["path"][1:], row["category"]) for row in operational_changes(before, after)} == {
        (*limit, "coverage") for limit in limits}


def test_codeql_export_query_tree_and_asset_lock_digests_are_operational_coverage_changes(shipped):
    before = json.loads(shipped.resolved_json)
    after = deepcopy(before)
    codeql = after["jobs"]["job_codeql_analysis"]["settings"]
    codeql["asset_lock_sha256"] = "a" * 64
    codeql["languages"]["cpp"]["export_queries"][0]["tree_sha256"] = "b" * 64
    codeql["languages"]["python"]["export_queries"][0]["tree_sha256"] = "c" * 64

    changes = operational_changes(before, after)
    assert [(row["job_id"], row["path"], row["category"]) for row in changes] == [
        ("job_codeql_analysis", ["settings", "asset_lock_sha256"], "coverage"),
        ("job_codeql_analysis", ["settings", "languages", "cpp", "export_queries", "0", "tree_sha256"], "coverage"),
        ("job_codeql_analysis", ["settings", "languages", "python", "export_queries", "0", "tree_sha256"], "coverage"),
    ]

    invalid_digest = deepcopy(after)
    invalid_digest["jobs"]["job_codeql_analysis"]["settings"]["asset_lock_sha256"] = "not-a-sha256"
    with pytest.raises(MaterialConfigurationChange, match="sha256"):
        operational_changes(before, invalid_digest)

    invalid_tree = deepcopy(after)
    invalid_tree["jobs"]["job_codeql_analysis"]["settings"]["languages"]["cpp"]["export_queries"][0]["tree_sha256"] = "Z" * 64
    with pytest.raises(MaterialConfigurationChange, match="sha256"):
        operational_changes(before, invalid_tree)

    material_pack = deepcopy(after)
    material_pack["jobs"]["job_codeql_analysis"]["settings"]["languages"]["cpp"]["export_queries"][0]["file_count"] = 99
    with pytest.raises(MaterialConfigurationChange, match="export_queries"):
        operational_changes(before, material_pack)



def test_a_run_frozen_before_a_debug_symbol_reader_setting_existed_can_still_restart() -> None:
    after = json.loads(load_config("appsec-review.toml").resolved_json)
    before = deepcopy(after)
    reader = before["jobs"]["job_debug_symbol_indexing"]["settings"]["reader"]
    del reader["max_dump_bytes"], reader["max_records_total"]
    assert operational_changes(before, after) == []
