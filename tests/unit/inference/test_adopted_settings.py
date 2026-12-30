"""An attempt uses the shared inference settings that it was admitted with, also when they were adopted at a restart."""
from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timezone
import errno
import json
import os
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from appsec_review.config import inference_settings, load_config
from appsec_review.config.inference_settings import DEFAULT_REFUSAL_FALLBACK_MODELS, run_inference_setting
from appsec_review.config.operational import operational_changes
from appsec_review.inference import copilot_sdk
from appsec_review.inference.execution import CallContext, Execution
from appsec_review.inference.recording import MODE_ENVIRONMENT, RECORDINGS, recorded
from appsec_review.inference.refusal_fallback import resolve_refusal_fallback_models
from appsec_review.inference.response_remediation import resolve_response_remediation_attempts
from appsec_review.jobs.job_independent_review_club.job import _review_settings
from appsec_review.jobs.job_owasp_control_assessment.job import _outage_ratio
from appsec_review.machine_faults import MachineFault
from appsec_review.review import provider_outage
from appsec_review.runtime import Job, JobRunner, Unit, configuration
from appsec_review.runtime.configuration import AttemptConfigurationError, persist_configuration_revision
from appsec_review.storage.shared import PublicationThreadPoolExecutor
from tests.test_repair_admission import fixture
from tests.unit.inference.test_copilot_session_continuation import _request, _resumed, runtime  # noqa: F401
from tests.unit.inference.test_refusal_fallback import HELIUM, HYDROGEN, OPUS, _Models, _refusal
from tests.unit.inference.test_refusal_fallback import _request as _plan_request

ROOT = Path(__file__).resolve().parents[3]
OFF, ON = "[inference]\ncontinue_copilot_sessions = false\n", "[inference]\ncontinue_copilot_sessions = true\n"


def _fallback(*models: str) -> str:
    return f"[inference]\nrefusal_fallback_models = {json.dumps(models)}\n"


def _engine(unit: Any, *, max_calls: int = 9) -> Execution:
    job = unit.job
    return Execution(timeout_seconds=60, max_calls=max_calls, sleep=lambda _seconds: None, context=CallContext(
        job.run_root, job.run_id, job.config.job_id, job.attempt_id, unit.unit_id, "propose"))


def _talk(unit: Any, dispatch: Callable[..., Any] = copilot_sdk.send) -> list[str]:
    """Two turns of one conversation, and what identifies their requests."""
    execution = _engine(unit)
    for turn in (1, 2):
        execution.call(dispatch, _request(turn), timeout_seconds=30)
    return [item.request_sha256 for item in execution.receipts]


class _Run:
    """A run that starts with the settings ``original``; each attempt is made by the real runner."""

    def __init__(self, folder: Path, original: str = "") -> None:
        config, _jobs, _calls = fixture(folder)
        self.folder, self.path, self.common = folder, config.source_path, config.source_path.read_text()
        self.original = self.configuration(original)
        runner = JobRunner(self.original, oom_guard=False)
        self.run_id, self.root = runner.runs.create(datetime(2099, 1, 1, tzinfo=timezone.utc))
        runner._bind_configuration(self.root)

    def configuration(self, text: str) -> Any:
        self.path.write_text(f"{self.common}\n{text}")
        return load_config(self.path)

    def adopt(self, text: str) -> Any:
        """The configuration as a restart stores it. It counts only for an attempt that is started with it."""
        changed = self.configuration(text)
        persist_configuration_revision(changed, self.root)
        assert changed.resolved_sha256 != self.original.resolved_sha256
        return changed

    def attempt(self, work: Callable[[Any], Any], config: Any = None) -> Any:
        """What ``work`` returns when a cell of an attempt with this configuration does it."""
        answers: list[Any] = []

        def cell(unit: Any) -> dict[str, Any]:
            answers.append(work(unit))
            return {"value": 1}

        JobRunner(config or self.original, oom_guard=False).run(
            Job("job_fixture", "fixture", cell, units=(Unit("work.only", cell),)),
            run_id=self.run_id, target_root=self.folder, source_fingerprint="a" * 64)
        return answers[-1]

    def damage(self, changed: Any) -> None:
        configuration._admitted_revision.cache_clear()
        path = self.root / f"data/configuration/revisions/{changed.resolved_sha256}/resolved.json"
        path.chmod(0o644)
        path.write_text(path.read_text()[:-20])


@pytest.mark.parametrize("original, adopted, continued", [
    pytest.param("", OFF, False, id="switched off at the restart"),
    pytest.param(OFF, "", True, id="switched on by leaving it out"),
    pytest.param(OFF, ON, True, id="switched on"),
])
def test_a_restart_switches_continued_sessions(runtime, tmp_path, original, adopted, continued) -> None:  # noqa: F811
    run = _Run(tmp_path, original)
    changed = run.adopt(adopted)

    run.attempt(_talk, changed)

    assert _resumed(runtime) == [False, continued]


def test_attempts_with_different_settings_in_one_process_each_use_their_own(runtime, tmp_path) -> None:  # noqa: F811
    run = _Run(tmp_path)
    off = run.adopt(OFF)
    helium = run.adopt(OFF + 'refusal_fallback_models = ["gemini-helium"]\n')
    seen = [run.attempt(lambda unit: (_talk(unit), resolve_refusal_fallback_models(run_root=unit.job.run_root))[1], config)
            for config in (run.original, off, helium, run.original)]

    assert _resumed(runtime) == [False, True, False, False, False, False, False, True]
    assert seen == [DEFAULT_REFUSAL_FALLBACK_MODELS, DEFAULT_REFUSAL_FALLBACK_MODELS, (HELIUM,), DEFAULT_REFUSAL_FALLBACK_MODELS]


def test_settings_that_were_not_admitted_for_the_attempt_do_not_count(runtime, tmp_path) -> None:  # noqa: F811
    run = _Run(tmp_path, "[turn_limits]\nresponse_remediation_attempts = 2\n")
    run.damage(run.adopt(OFF + _fallback(HELIUM).partition("\n")[2] + "[turn_limits]\nresponse_remediation_attempts = 5\n"))

    limits = run.attempt(lambda unit: (_talk(unit), resolve_response_remediation_attempts(run_root=unit.job.run_root))[1])

    assert _resumed(runtime) == [False, True] and limits == 2
    # Outside an attempt too, only the original is known.
    assert run_inference_setting(run.root, "continue_copilot_sessions") is None
    assert resolve_response_remediation_attempts(run_root=run.root) == 2


def test_a_refused_request_goes_to_the_models_adopted_at_the_restart(tmp_path) -> None:
    run, models = _Run(tmp_path, _fallback(HELIUM)), _Models(claude_opus_56=_refusal())
    changed = run.adopt(_fallback(HYDROGEN))

    def ask(unit: Any) -> None:
        _engine(unit).call(models, _plan_request(), timeout_seconds=30)

    run.attempt(ask)
    run.attempt(ask, changed)

    assert models.models == [OPUS, HELIUM, OPUS, HYDROGEN]


@pytest.mark.parametrize("adopted, attempts", [("[turn_limits]\nresponse_remediation_attempts = 5\n", 5), ("", 3)],
                         ids=["changed", "left out"])
def test_the_number_of_repairs_is_the_one_adopted_at_the_restart(tmp_path, adopted, attempts) -> None:
    run = _Run(tmp_path, "[turn_limits]\nresponse_remediation_attempts = 1\n")
    changed = run.adopt(adopted)

    assert run.attempt(lambda unit: resolve_response_remediation_attempts(run_root=unit.job.run_root)) == 1
    assert run.attempt(lambda _unit: resolve_response_remediation_attempts(), changed) == attempts


def test_the_wait_for_the_provider_is_the_one_adopted_at_the_restart(tmp_path) -> None:
    run = _Run(tmp_path)
    changed = run.adopt("[inference]\nprovider_wait_seconds = 1800\n")

    def wait(unit: Any) -> float:
        return provider_outage.HealthCheck(copilot_sdk.send, unit.job.run_root, unit.job.run_id, "job_fixture", unit.job.attempt_id).wait_seconds()

    assert run.attempt(wait) == provider_outage.WAIT_SECONDS
    assert run.attempt(wait, changed) == 1800
    assert [(item["path"], item["after"]) for item in operational_changes(
        json.loads(run.original.resolved_json), json.loads(changed.resolved_json))] == [
            (["inference", "provider_wait_seconds"], 1800)]


def test_every_paid_job_uses_the_share_adopted_at_the_restart(tmp_path) -> None:
    original, path = load_config(ROOT / "appsec-review.toml"), tmp_path / "appsec-review.toml"
    text = original.source_path.read_text(encoding="utf-8")
    assert text.count("incomplete_gap_ratio = 0.25") == 1
    path.write_text(text.replace("incomplete_gap_ratio = 0.25", "incomplete_gap_ratio = 0.6"), encoding="utf-8")
    changed, root = load_config(path), tmp_path / "run"
    JobRunner(original, oom_guard=False)._bind_configuration(root)
    persist_configuration_revision(changed, root)

    for config, share in ((original, 0.25), (changed, 0.6)):
        unit = SimpleNamespace(job=SimpleNamespace(run_root=root, resolved_config_sha256=config.resolved_sha256))
        assert (_outage_ratio(unit), _review_settings(unit).lanes.incomplete_gap_ratio,
                config.job("job_inference_security_review").typed_settings.lanes.incomplete_gap_ratio) == (share,) * 3
    assert [(item["path"][-1], item["after"]) for item in operational_changes(
        json.loads(original.resolved_json), json.loads(changed.resolved_json))] == [("incomplete_gap_ratio", 0.6)]


@pytest.mark.parametrize("use", [
    pytest.param(lambda unit: _engine(unit, max_calls=1), id="engine for one call"),
    pytest.param(lambda unit: resolve_response_remediation_attempts(run_root=unit.job.run_root), id="repairs"),
])
def test_damaged_settings_stop_the_attempt(tmp_path, use) -> None:
    run = _Run(tmp_path)
    changed = run.adopt(OFF)

    def work(unit: Any) -> None:
        run.damage(changed)
        try:
            use(unit)
        except Exception as error:
            pytest.fail(f"a cell could go on after {error!r}")

    with pytest.raises(AttemptConfigurationError, match=f"{changed.resolved_sha256[:12]}.*can't be used"):
        run.attempt(work, changed)
    assert not (run.root / "jobs/job_fixture/default/current").exists()


def test_damaged_settings_stop_the_attempt_after_a_refusal_too(tmp_path) -> None:
    run = _Run(tmp_path)
    changed, asked = run.adopt(_fallback(HELIUM)), []

    def refuse(request: Any, *, timeout_seconds: float) -> Any:
        asked.append(request.model)
        run.damage(changed)
        raise _refusal()

    with pytest.raises(AttemptConfigurationError, match="can't be used"):
        run.attempt(lambda unit: _engine(unit).call(refuse, _plan_request(), timeout_seconds=30), changed)
    assert asked == [OPUS]


def test_a_worker_thread_uses_the_settings_of_its_attempt(runtime, tmp_path) -> None:  # noqa: F811
    run = _Run(tmp_path)
    changed = run.adopt(OFF)

    def work(unit: Any) -> None:
        with PublicationThreadPoolExecutor(max_workers=1) as pool:
            pool.submit(_talk, unit).result()

    run.attempt(work, changed)
    assert _resumed(runtime) == [False, False]


@pytest.mark.parametrize("form", [
    lambda root: os.path.relpath(root),
    lambda root: root / ".." / root.name,
    lambda root: Path(root.parent, "linked"),
    pytest.param(lambda root: Path(str(root).upper().replace("\\", "/")), marks=pytest.mark.skipif(
        os.name != "nt", reason="only Windows paths ignore case and take both slashes")),
], ids=["relative", "parent", "link", "windows"])
def test_the_run_is_recognised_by_every_form_of_its_path(tmp_path, monkeypatch, form) -> None:
    run = _Run(tmp_path)
    changed = run.adopt(OFF)
    monkeypatch.chdir(tmp_path)
    if os.name != "nt":
        (run.root.parent / "linked").symlink_to(run.root, target_is_directory=True)

    assert run.attempt(lambda _unit: run_inference_setting(Path(form(run.root)), "continue_copilot_sessions"), changed) is False


def _answers(run: _Run) -> list[str]:
    return sorted(path.name for path in (run.root / RECORDINGS / "job_fixture").rglob("*.json"))


def test_an_unrelated_change_keeps_the_requests_and_the_answers_already_paid_for(runtime, tmp_path, monkeypatch) -> None:  # noqa: F811
    monkeypatch.setenv(MODE_ENVIRONMENT, "reuse")
    run = _Run(tmp_path)
    changed = run.adopt("[turn_limits]\nresponse_remediation_attempts = 5\n")
    talk = lambda unit: _talk(unit, recorded(copilot_sdk.send))  # noqa: E731

    first = run.attempt(talk)
    kept = _answers(run)
    second = run.attempt(talk, changed)

    assert first == second and len(runtime.sends) == len(kept) == 2
    assert _answers(run) == kept


@pytest.mark.parametrize("number", [errno.EMFILE, errno.EIO, errno.ENOMEM])
def test_the_settings_of_the_run_are_not_replaced_by_defaults_through_a_fault(tmp_path, monkeypatch, number) -> None:
    run = _Run(tmp_path, OFF + "[turn_limits]\nresponse_remediation_attempts = 5\n")
    inference_settings._section.cache_clear()
    real = Path.read_text

    def failing(self: Path, *args: Any, **options: Any) -> str:
        if self.parent.name == "configuration":
            raise OSError(number, os.strerror(number))
        return real(self, *args, **options)

    with monkeypatch.context() as machine:
        machine.setattr(Path, "read_text", failing)
        for read in (lambda: run_inference_setting(run.root, "continue_copilot_sessions"),
                     lambda: resolve_response_remediation_attempts(run_root=run.root)):
            with pytest.raises((MachineFault, OSError), match=os.strerror(number)):
                read()
    assert run_inference_setting(run.root, "continue_copilot_sessions") is False
    assert resolve_response_remediation_attempts(run_root=run.root) == 5
