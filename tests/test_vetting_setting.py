"""The one setting that decides which severities are vetted."""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
import json
from pathlib import Path

import pytest

from appsec_review.config import load_config, parse_vetting
from appsec_review.config.operational import MaterialConfigurationChange, operational_changes
from appsec_review.config.vetting import SEVERITY_LEVELS
from appsec_review.runtime.resume import job_config_sha256
from tests.fixtures.inference_review.acceptance import write_config

ROOT = Path(__file__).resolve().parents[1]


@pytest.mark.parametrize(("floor", "ceiling", "vetted"), [
    ("critical", None, True), ("high", "high", True), ("low", "high", True), ("medium", "critical", True),
    ("low", "medium", False), ("info", "low", False), ("Medium", None, False),
    (None, None, True), ("unknown", "", True), ("unknown", "medium", False), (None, "high", True),
])
def test_a_range_that_reaches_high_or_has_no_rating_is_vetted(floor, ceiling, vetted) -> None:
    assert parse_vetting(None).admits(floor, ceiling) is vetted


def test_a_wider_setting_vets_more() -> None:
    vetting = parse_vetting({"severities": ["critical", "high", "medium"]})
    assert vetting.admits("medium") and not vetting.admits("low")


@pytest.mark.parametrize("value", [[], ["high"], ["critical", "medium"], ["high", "critical"], "critical", ["serious"]])
def test_a_list_with_a_gap_or_an_unknown_level_is_refused(value) -> None:
    with pytest.raises(ValueError, match="vetting.severities"):
        parse_vetting({"severities": value})


def test_a_continued_run_accepts_a_change() -> None:
    config = load_config(ROOT / "appsec-review.toml")
    assert config.job("job_inference_security_review").vetting is config.vetting
    before = json.loads(config.resolved_json)
    after = deepcopy(before)
    after["vetting"]["severities"] = ["critical", "high", "medium"]
    [change] = operational_changes(before, after)
    assert (change["path"], change["category"]) == (["vetting", "severities"], "coverage")
    after["vetting"]["severities"] = ["high"]
    with pytest.raises(MaterialConfigurationChange):
        operational_changes(before, after)


def test_reachability_can_be_switched_off_and_on_in_a_continued_run() -> None:
    config = load_config(ROOT / "appsec-review.toml")
    assert config.vetting.reachable_only and config.vetting.filters
    before = json.loads(config.resolved_json)
    after = deepcopy(before)
    after["vetting"]["reachable_only"] = False
    [change] = operational_changes(before, after)
    assert (change["path"], change["category"]) == (["vetting", "reachable_only"], "coverage")
    with pytest.raises(ValueError, match="vetting.reachable_only"):
        parse_vetting({"reachable_only": "yes"})


@pytest.mark.parametrize("name", ["not_reachable_is_proof", "allow_missing_reachability", "allow_files_not_built"])
def test_what_lets_more_issues_be_set_aside_or_go_on_is_a_switch_that_is_off(name) -> None:
    config = load_config(ROOT / "appsec-review.toml")
    assert getattr(config.vetting, name) is getattr(parse_vetting(None), name) is False
    before = json.loads(config.resolved_json)
    after = deepcopy(before)
    after["vetting"][name] = True
    [change] = operational_changes(before, after)
    assert (change["path"], change["category"]) == (["vetting", name], "coverage")
    with pytest.raises(ValueError, match=f"vetting.{name}"):
        parse_vetting({name: "yes"})


@pytest.mark.parametrize(("severities", "reachable_only", "filters"), [
    (["critical", "high", "medium", "low", "info"], False, False), (["critical", "high", "medium", "low", "info"], True, True),
    (["critical"], False, True)])
def test_the_gate_is_off_only_when_nothing_can_be_set_aside(severities, reachable_only, filters) -> None:
    assert parse_vetting({"severities": severities, "reachable_only": reachable_only}).filters is filters


def test_the_setting_is_no_part_of_a_finished_jobs_identity() -> None:
    config = load_config(ROOT / "appsec-review.toml")
    vetting = parse_vetting({"severities": ["critical", "high", "medium"]})
    other = replace(config, vetting=vetting,
                    jobs={name: replace(job, vetting=vetting) for name, job in config.jobs.items()})
    assert [name for name in config.jobs if job_config_sha256(config, name) != job_config_sha256(other, name)] == []


def test_only_a_configuration_with_the_table_is_configured(tmp_path) -> None:
    source = write_config(tmp_path, tmp_path / "runs")
    assert load_config(source).job("job_inference_security_review").vetting.configured
    assert parse_vetting({}).configured
    source.write_text(source.read_text().replace("[vetting]\nallow_missing_reachability = true\n", ""))
    without = load_config(source).job("job_inference_security_review").vetting
    assert not without.configured and "configured" not in without.view()


def test_the_first_check_can_only_be_off_while_nothing_is_filtered(tmp_path) -> None:
    source = write_config(tmp_path, tmp_path / "runs")
    table, off = "[jobs.job_inference_security_review.settings.first_check]\nenabled = ", "allow_missing_reachability = true"
    text = source.read_text()
    assert (text.count(table + "true"), text.count(off)) == (1, 1)
    text = text.replace(table + "true", table + "false")
    every_level = f'severities = {json.dumps(SEVERITY_LEVELS)}'

    for vetting in (off, every_level, "reachable_only = false"):
        source.write_text(text.replace(off, vetting))
        with pytest.raises(ValueError, match="first_check.enabled must be true while"):
            load_config(source)
    # Without the table the file still loads: the review itself stops (VettingNotConfiguredError).
    for allowed in (text.replace(off, every_level + "\nreachable_only = false"), text.replace(f"[vetting]\n{off}\n", "")):
        source.write_text(allowed)
        assert not load_config(source).job("job_inference_security_review").typed_settings.first_check.enabled


def test_a_run_frozen_before_the_table_existed_vetted_everything() -> None:
    now = json.loads(load_config(ROOT / "appsec-review.toml").resolved_json)
    frozen = {key: value for key, value in now.items() if key != "vetting"}
    assert {change["path"][1]: (change["before"], change["after"]) for change in operational_changes(frozen, now)} == {
        "severities": (["critical", "high", "medium", "low", "info"], ["critical", "high"]), "reachable_only": (False, True),
        "not_reachable_is_proof": (True, False), "allow_missing_reachability": (True, False), "allow_files_not_built": (True, False)}


def test_a_run_frozen_before_reachability_was_part_of_the_table_was_not_filtered_by_it() -> None:
    now = json.loads(load_config(ROOT / "appsec-review.toml").resolved_json)
    frozen = {**now, "vetting": {"severities": now["vetting"]["severities"]}}
    assert {change["path"][1]: (change["before"], change["after"]) for change in operational_changes(frozen, now)} == {
        "reachable_only": (False, True), "not_reachable_is_proof": (True, False), "allow_missing_reachability": (True, False),
        "allow_files_not_built": (True, False)}


@pytest.mark.parametrize("name", ["not_reachable_is_proof", "allow_missing_reachability", "allow_files_not_built"])
def test_a_review_finished_before_a_switch_existed_is_read_as_it_was_made(name) -> None:
    now = json.loads(load_config(ROOT / "appsec-review.toml").resolved_json)
    frozen = {**now, "vetting": {key: value for key, value in now["vetting"].items() if key != name}}
    [change] = operational_changes(frozen, now)
    assert (change["path"], change["before"], change["after"]) == (["vetting", name], True, False)
