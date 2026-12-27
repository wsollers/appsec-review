"""The shared time limits: how a job takes them, and what they may not change."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path
import re
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.config.operational import operational_changes
from appsec_review.config.timeouts import (
    SHARED_TIMEOUT_JOBS, TimeoutSettings, apply_shared_timeouts, parse_timeouts, retrieval_limits,
)
from appsec_review.jobs.cataloging import source_fingerprint
from appsec_review.jobs.job_review_intake import build_job as build_intake
from appsec_review.runtime import GraphRunner
from appsec_review.runtime.configuration import configuration_snapshot, persist_configuration_revision
from appsec_review.runtime.resume import job_config_sha256

ROOT = Path(__file__).resolve().parents[1]
CLUB, HUNT = "job_independent_review_club", "job_inference_security_review"

# The limits in seconds before the shared table existed: the base file, then what each profile changed.
_OLD_BASE = {
    f"{CLUB}/deadlines.club_deadline_seconds": 1800,
    f"{CLUB}/deadlines.worker_assignment_timeout_seconds": 900,
    f"{CLUB}/models.default.timeout_seconds": 900,
    f"{HUNT}/budgets.timeout_seconds": 28800,
    f"{HUNT}/models.default.timeout_seconds": 600,
    f"{HUNT}/models.planner.timeout_seconds": 900,
    f"{HUNT}/models.triage.timeout_seconds": 600,
    f"{HUNT}/models.verifier.timeout_seconds": 600,
    "job_detailed_finding_report/render_timeout_seconds": 600,
    "job_dossier_publication/render_timeout_seconds": 600,
    "job_final_report_publication/render_timeout_seconds": 600,
    "job_lean_finding_verification/command_timeout_seconds": 180,
    "job_lean_finding_verification/models.default.timeout_seconds": 240,
    "job_openvex_export/timeout_seconds": 1800,
    "job_poc_generation/build.command_timeout_seconds": 300,
    "job_poc_generation/models.default.timeout_seconds": 600,
    "job_remediation_planning/writer.timeout_seconds": 600,
    "job_remediation_validation/command_timeout_seconds": 120,
    "job_remediation_validation/reviewer.timeout_seconds": 600,
    "job_source_only_judgment/finding_timeout_seconds": 2400,
    "job_source_only_judgment/models.default.timeout_seconds": 600,
}


def _short_jobs(seconds: int, reviewer: int | None = None) -> dict[str, int]:
    return {
        "job_poc_generation/models.default.timeout_seconds": seconds,
        "job_remediation_planning/writer.timeout_seconds": seconds,
        "job_remediation_validation/reviewer.timeout_seconds": reviewer or seconds,
        "job_source_only_judgment/models.default.timeout_seconds": seconds,
    }


def _hunt(**models: int) -> dict[str, int]:
    return {f"{HUNT}/models.{name}.timeout_seconds": seconds for name, seconds in models.items()}


def _club(assignment: int, **models: int) -> dict[str, int]:
    return {f"{CLUB}/deadlines.worker_assignment_timeout_seconds": assignment,
            **{f"{CLUB}/models.{name}.timeout_seconds": seconds for name, seconds in models.items()}}


_LEAN = "job_lean_finding_verification/models.default.timeout_seconds"
_CAPS = {f"{CLUB}/deadlines.club_deadline_seconds": 28800, f"{HUNT}/budgets.timeout_seconds": 86400}
_DEV = {**_CAPS, **_hunt(default=1800, planner=1200, verifier=1800), **_short_jobs(900), _LEAN: 900}
_PROD = {**_DEV, **_hunt(strong=2400)}
_NEON = {**_CAPS, **_club(1200, default=360, astra=300), **_short_jobs(360, 300), _LEAN: 360,
         **_hunt(blue=300, default=360, planner=300, strong=360, triage=300, verifier=300)}
_FAST = {**_hunt(blue=240, default=240, planner=240, strong=240, triage=180, verifier=240),
         **_club(900, default=240), **_short_jobs(240, 180), f"{HUNT}/budgets.timeout_seconds": 2700}
_OLD_PROFILES: dict[str, dict[str, int]] = {
    "copilot-carbon-prod": _PROD,
    "copilot-dev": _DEV,
    "copilot-dev-astra-6.2": _DEV,
    "copilot-dev-gemini": _DEV,
    "copilot-dev-opus-5.5": _DEV,
    "copilot-fast-triage": _FAST,
    "copilot-prod": _PROD,
    "copilot-prod-astra-6.2": _PROD,
    "copilot-prod-hybrid": _NEON,
    "copilot-prod-neon": _NEON,
    "copilot-prod-neon-hydrogen": {
        **_CAPS, **_club(1200, default=360, fast=300), **_short_jobs(360), _LEAN: 360,
        **_hunt(blue=360, default=360, fallback=360, planner=300, strong=360, triage=300, verifier=360)},
    "copilot-prod-neon-no-build": _NEON,
    "copilot-prod-opus-5.5": _PROD,
    "copilot-prod-opus-5.6": {
        **_CAPS, **_club(1200, default=480, fast=360), **_short_jobs(480), _LEAN: 480,
        **_hunt(blue=480, default=480, fallback=480, planner=360, strong=480, triage=360, verifier=480)},
    "fast-triage": _FAST,
    "prod": {
        f"{HUNT}/budgets.timeout_seconds": 86400, **_hunt(blue=600, default=1800, planner=1200, strong=2400),
        _LEAN: 600, "job_remediation_planning/writer.timeout_seconds": 900,
        "job_remediation_validation/reviewer.timeout_seconds": 900,
        "job_source_only_judgment/models.default.timeout_seconds": 900},
    "wsollers1-dev": {},
}
# Caps on the total time of a stage or a finding: off now, because a stage ends when nothing finishes.
_TOTAL_CAPS = {f"{CLUB}/deadlines.club_deadline_seconds", f"{HUNT}/budgets.timeout_seconds",
               "job_source_only_judgment/finding_timeout_seconds"}


def _resolved(profile: str | None) -> dict:
    return json.loads(load_config(ROOT / "appsec-review.toml", profile=profile, overlay="").resolved_json)


def _value(document: dict, path: str) -> object:
    job, setting = path.split("/")
    value = document["jobs"][job]["settings"]
    for key in setting.split("."):
        value = value[key]
    return value


def _set(document: dict, path: str, seconds: int) -> None:
    job, setting = path.split("/")
    *tables, key = setting.split(".")
    value = document["jobs"][job]["settings"]
    for name in tables:
        value = value[name]
    value[key] = seconds


@pytest.mark.parametrize("profile", ["", *_OLD_PROFILES], ids=lambda name: name or "base")
def test_no_profile_got_a_shorter_limit_than_before(profile):
    document = _resolved(profile or None)
    shorter = {}
    for path, before in {**_OLD_BASE, **_OLD_PROFILES.get(profile, {})}.items():
        now = _value(document, path)
        if now < before and not (now == 0 and path in _TOTAL_CAPS):
            shorter[path] = (before, now)
    assert shorter == {}


def test_a_stage_without_a_total_cap_ends_when_nothing_finishes():
    for profile in (None, *_OLD_PROFILES):
        document = _resolved(profile)
        assert _value(document, f"{CLUB}/deadlines.stage_stall_seconds") == 7200, profile
        assert _value(document, f"{HUNT}/budgets.stage_stall_seconds") == 7200, profile


@pytest.mark.parametrize("profile", ["", *_OLD_PROFILES], ids=lambda name: name or "base")
def test_a_continued_run_accepts_the_shared_timeouts_and_keeps_its_finished_jobs(profile):
    """The frozen configuration has a number per job and no ``[timeouts]``."""
    now = _resolved(profile or None)
    frozen = deepcopy(now)
    del frozen["timeouts"]
    before = {**_OLD_BASE, **_OLD_PROFILES.get(profile, {})}
    for path, seconds in before.items():
        _set(frozen, path, seconds)
    del frozen["jobs"][CLUB]["settings"]["deadlines"]["stage_stall_seconds"]
    del frozen["jobs"][HUNT]["settings"]["budgets"]["stage_stall_seconds"]

    changes = operational_changes(frozen, now)

    assert {change["job_id"] for change in changes} - {None} <= SHARED_TIMEOUT_JOBS
    assert {(change["before"], change["after"]) for change in changes
            if change["job_id"] == CLUB and change["path"][-1] == "club_deadline_seconds"} == {
                (before[f"{CLUB}/deadlines.club_deadline_seconds"], 0)}


def test_a_restarted_run_works_with_the_new_limits_and_not_with_its_frozen_ones(tmp_path):
    root = tmp_path / "repo"
    root.mkdir()
    for entry in ROOT.iterdir():
        if entry.name not in {"appsec-review.toml", "data", "runs", "targets", "test", ".git"}:
            (root / entry.name).symlink_to(entry)
    (root / "data").mkdir()
    (root / "data" / "reference").symlink_to(ROOT / "data" / "reference")
    source = root / "appsec-review.toml"
    current = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    old = re.sub(r"(?ms)^\[timeouts\]\n.*?(?=^\[)", "", current)
    old = re.sub(r'(?m)^stage_stall_seconds = "stage_stall"\n', "", old)
    old = re.sub(r"(?m)^(club_deadline_seconds|timeout_seconds) = 0\b", r"\1 = 28800", old)
    old = re.sub(r'(?m)^(\w+_seconds) = "\w+"', r"\1 = 77", old)
    source.write_text(old, encoding="utf-8")
    frozen = load_config(source, overlay="")
    target = tmp_path / "target"
    target.mkdir()
    (target / "main.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    intake = replace(build_intake(), input_identity=lambda _target: "v1", external_input_identity=None)
    run_id = GraphRunner(frozen, [intake]).run(
        target_root=target, source_fingerprint=source_fingerprint(target))["run_id"]
    run_root = frozen.runtime.runs_dir / run_id
    old_club = load_config(_snapshot=configuration_snapshot(run_root)).job(CLUB).typed_settings
    assert (old_club.club_deadline_seconds, old_club.stage_stall_seconds) == (28800, 0)

    source.write_text(current, encoding="utf-8")
    config = load_config(source, overlay="")
    persist_configuration_revision(config, run_root)
    restarted = load_config(_snapshot=configuration_snapshot(run_root, config.resolved_sha256))

    for effective in (config, restarted):
        club, hunt = (effective.job(name).typed_settings for name in (CLUB, HUNT))
        assert (club.club_deadline_seconds, club.stage_stall_seconds) == (0, 7200)
        assert (hunt.budgets.timeout_seconds, hunt.budgets.stage_stall_seconds) == (0, 7200)
        assert effective.timeouts == TimeoutSettings()
        settings = json.loads(effective.resolved_json)["jobs"]
        assert "77" not in re.findall(r'_seconds": (\d+)', json.dumps(settings))


def test_the_shared_table_is_no_part_of_a_finished_jobs_identity(tmp_path):
    text = (ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    start = text.index("[timeouts]\n")
    end = text.index("\n[", start) + 1
    configs = []
    for name, table in (("without", ""), ("with", "[timeouts]\nlookup_seconds = 45\nnetwork_seconds = 30\n\n")):
        root = tmp_path / name
        root.mkdir()
        for entry in ROOT.iterdir():
            if entry.name not in {"appsec-review.toml", "data", "runs", "targets", "test", ".git"}:
                (root / entry.name).symlink_to(entry)
        (root / "appsec-review.toml").write_text(text[:start] + table + text[end:], encoding="utf-8")
        configs.append(load_config(root / "appsec-review.toml", overlay=""))
    absent, present = configs
    assert "timeouts" not in json.loads(absent.resolved_json)
    assert absent.timeouts != present.timeouts
    finished = sorted(set(absent.jobs) - SHARED_TIMEOUT_JOBS)
    assert len(finished) > 30
    assert [job for job in finished if job_config_sha256(absent, job) != job_config_sha256(present, job)] == []


def test_a_class_name_becomes_seconds_and_an_integer_stays_an_override():
    document = {"jobs": {
        "job_poc_generation": {"settings": {"models": {"default": {"timeout_seconds": "detailed_model"}},
                                            "build": {"command_timeout_seconds": 45}}},
        "job_codeql_analysis": {"settings": {"timeout_seconds": "long_tool"}},
    }}
    apply_shared_timeouts(document, parse_timeouts({"detailed_model_seconds": 2000}))
    settings = document["jobs"]["job_poc_generation"]["settings"]
    assert settings == {"models": {"default": {"timeout_seconds": 2000}}, "build": {"command_timeout_seconds": 45}}
    assert document["jobs"]["job_codeql_analysis"]["settings"]["timeout_seconds"] == "long_tool"
    settings["build"]["command_timeout_seconds"] = "quick"
    with pytest.raises(ValueError, match="command_timeout_seconds must be a number of seconds or one of"):
        apply_shared_timeouts(document, TimeoutSettings())


@pytest.mark.parametrize(("table", "message"), [
    ({"quick_seconds": 5}, "unknown"),
    ({"lookup_seconds": 0}, "lookup_seconds"),
    ({"lookup_seconds": True}, "lookup_seconds"),
    ({"stage_stall_seconds": 1800}, "longer than one model call"),
    ({"quick_model_seconds": 7200}, "longer than one model call"),
], ids=["unknown-key", "zero", "bool", "stall-equals-model", "model-equals-stall"])
def test_a_wrong_table_is_refused(table, message):
    with pytest.raises(ValueError, match=message):
        parse_timeouts(table)


def test_lookups_take_their_limits_from_the_jobs_timeouts():
    timeouts = replace(TimeoutSettings(), lookup_seconds=7, quick_tool_seconds=70)
    limits = retrieval_limits(SimpleNamespace(config=SimpleNamespace(timeouts=timeouts)))
    assert (limits.timeout_ms, limits.debug_lookup_seconds) == (7000, 70)
