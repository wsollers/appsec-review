from copy import deepcopy
from dataclasses import replace
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import shutil

import pytest

from appsec_review.config import load_config
from appsec_review.config.operational import MaterialConfigurationChange, operational_changes
from appsec_review.runtime import JobRunner, Unit
from appsec_review.runtime import configuration as configuration_mod
from appsec_review.runtime.artifacts import resolve_current_attempt
from appsec_review.runtime.configuration import (
    configuration_snapshot, context_configuration, persist_configuration_revision,
)
from appsec_review.runtime.repair import plan_repair
from appsec_review.runtime.resume import ResumePlanner, job_config_sha256
from tests.test_repair_admission import fixture
from tests.openvex_support import enabled_settings
from tests.release_support import write_release


def _align_config_schema(root, monkeypatch):
    manifest = json.loads((root / "data/configuration/manifest.json").read_text(encoding="utf-8"))
    if manifest.get("schema") != configuration_mod.CONFIGURATION_SCHEMA:
        monkeypatch.setattr(configuration_mod, "CONFIGURATION_SCHEMA", manifest["schema"])


def configured(root, mode="strict"):
    config, jobs, calls = fixture(root)
    with config.source_path.open("a") as stream:
        stream.write('\n[jobs.job_openvex_export]\nname = "openvex_export"\nworkers = 1\n')
        stream.write('\n[jobs.job_openvex_export.settings]\n')
        for key, value in enabled_settings(enabled=False, timeout_seconds=120).to_mapping().items():
            stream.write(f"{key} = {json.dumps(value)}\n")
        stream.write(f'\n[review_policy]\nmode = "{mode}"\n')
        if mode == "first_party_managed":
            stream.write('project_id = "fixture"\napproved_first_party_projects = ["fixture"]\n')
            stream.write(f'target_root = {json.dumps(str(root))}\ncustody = "application_private_v1"\n')
    jobs = (*jobs, replace(jobs[0], job_id="job_openvex_export", name="openvex_export"))
    write_release(root, tuple(job.job_id for job in jobs))
    return load_config(config.source_path), jobs, calls


def increased(config):
    path = config.source_path
    path.write_text(path.read_text().replace("timeout_seconds = 120", "timeout_seconds = 1800"))
    return load_config(path)


@pytest.mark.parametrize("change", ["author", "workers", "policy", "unknown-timeout", "removed", "bool"])
def test_only_declared_execution_fields_are_compatible(tmp_path, change):
    config, _jobs, _calls = configured(tmp_path)
    before = json.loads(config.resolved_json)
    after = deepcopy(before)
    settings = after["jobs"]["job_openvex_export"]["settings"]
    settings["timeout_seconds"] = 1800
    assert operational_changes(before, after) == [{
        "job_id": "job_openvex_export", "path": ["settings", "timeout_seconds"],
        "category": "execution", "before": 120, "after": 1800,
    }]
    if change == "author":
        settings["author"] = "different output"
    elif change == "workers":
        after["jobs"]["job_fixture"]["workers"] = 2
    elif change == "policy":
        after["review_policy"]["mode"] = "first_party_managed"
    elif change == "unknown-timeout":
        settings["other_timeout_seconds"] = 1800
    elif change == "removed":
        del settings["timeout_seconds"]
    else:
        settings["timeout_seconds"] = True
    with pytest.raises(MaterialConfigurationChange):
        operational_changes(before, after)


def test_timeout_edit_preserves_accepted_jobs_without_writing_a_revision_during_preview(tmp_path, monkeypatch):
    config, jobs, _calls = configured(tmp_path)
    output = JobRunner(config).run(jobs[0])
    root = config.runtime.runs_dir / output["status"]["run_id"]
    _align_config_schema(root, monkeypatch)
    original = {path: path.read_bytes() for path in (root / "data/configuration").iterdir() if path.is_file()}
    changed = increased(config)
    plan = plan_repair(changed, root, jobs, "none")
    assert plan["preserved_upstreams"] == {"job_fixture": ["default"]}
    assert plan["reexecute_jobs"] == ["job_openvex_export"]
    assert not (root / "data/configuration/revisions").exists()
    assert all(path.read_bytes() == payload for path, payload in original.items())
    snapshot = persist_configuration_revision(changed, root)
    assert snapshot.sha256 == changed.resolved_sha256
    assert ResumePlanner(changed, root, jobs, "none").accepted(jobs[0], {})[0] == ()
    assert all(path.read_bytes() == payload for path, payload in original.items())
    assert resolve_current_attempt(root, jobs[0].job_id, "default") is not None


@pytest.mark.parametrize("mode", ["strict", "first_party_managed"])
def test_new_attempt_uses_admitted_timeout_and_preserves_failed_attempt(tmp_path, mode, monkeypatch):
    config, jobs, _calls = configured(tmp_path, mode)

    def export(unit):
        timeout = unit.job.config.settings["timeout_seconds"]
        if timeout == 120:
            raise RuntimeError("startup exhausted the original allowance")
        assert context_configuration(unit.job)["jobs"]["job_openvex_export"]["settings"]["timeout_seconds"] == timeout
        return {"timeout_seconds": timeout}

    job = replace(jobs[1], units=(Unit("work.only", export),), schedule_after=("job_fixture",))
    runner = JobRunner(config)
    run_id, root = runner.runs.create(datetime.now(timezone.utc))
    runner.run(jobs[0], run_id=run_id, target_root=tmp_path, source_fingerprint="a" * 64)
    _align_config_schema(root, monkeypatch)
    with pytest.raises(RuntimeError, match="startup exhausted|partial failure"):
        runner.run(job, run_id=run_id)
    prior = root / "jobs/job_openvex_export/default/attempt_0001"
    original = {name: (prior / name).read_bytes() for name in ("claim.json", "status.json")}
    assert not (root / "jobs/job_openvex_export/default/current").exists()
    changed = increased(config)
    plan = plan_repair(changed, root, (jobs[0], job), "none")
    assert plan["reexecute_jobs"] == ["job_openvex_export"]
    persist_configuration_revision(changed, root)
    result = JobRunner(changed).run(job, run_id=run_id)
    assert result["status"]["status"] == "SUCCEEDED"
    assert result["status"]["attempt_id"] == "attempt_0002"
    claim = json.loads((root / "jobs/job_openvex_export/default/attempt_0002/claim.json").read_bytes())
    assert claim["resolved_config_sha256"] == changed.resolved_sha256 != config.resolved_sha256
    assert (root / f"data/configuration/revisions/{changed.resolved_sha256}/resolved.json").is_file()
    assert all((prior / name).read_bytes() == payload for name, payload in original.items())


def test_same_raw_configuration_still_rejects_a_changed_job_hash(tmp_path):
    config, jobs, _calls = configured(tmp_path)
    output = JobRunner(config).run(jobs[0])
    root = config.runtime.runs_dir / output["status"]["run_id"]
    mutated = replace(config, jobs={**config.jobs, jobs[0].job_id: replace(config.job(jobs[0].job_id), workers=2)})
    reasons, _ = ResumePlanner(mutated, root, jobs, "none").accepted(jobs[0], {})
    assert "job configuration identity changed" in reasons


@pytest.mark.parametrize("damage", ["resolved", "delta", "base"])
def test_revision_integrity_is_not_waived_for_compatible_settings(tmp_path, damage, monkeypatch):
    config, _jobs, _calls = configured(tmp_path)
    runner = JobRunner(config)
    _run_id, root = runner.runs.create(datetime.now(timezone.utc))
    runner._bind_configuration(root)
    _align_config_schema(root, monkeypatch)
    changed = increased(config)
    snapshot = persist_configuration_revision(changed, root)
    path = snapshot.directory / ("resolved.json" if damage == "resolved" else "manifest.json")
    document = json.loads(path.read_bytes())
    if damage == "resolved":
        document["jobs"]["job_openvex_export"]["settings"]["timeout_seconds"] = 600
    elif damage == "delta":
        document["operational_changes"][0]["after"] = 600
    else:
        document["base_resolved_sha256"] = "0" * 64
    path.write_text(json.dumps(document))
    with pytest.raises(ValueError, match="hash mismatch|deltas|original run"):
        configuration_snapshot(root, changed.resolved_sha256)


def test_first_party_managed_graph_reuse_signs_original_resolved_config_sha256(tmp_path):
    from appsec_review.runtime import GraphRunner

    config, jobs, calls = configured(tmp_path, "first_party_managed")
    downstream_calls = []
    downstream = replace(
        jobs[1],
        schedule_after=("job_fixture",),
        units=(Unit("work.only", lambda unit: downstream_calls.append(unit.job.attempt_id) or {"value": 1}),),
    )
    graph_jobs = (jobs[0], downstream)
    dependencies = {"job_fixture": (), "job_openvex_export": ("job_fixture",)}
    first = GraphRunner(config, graph_jobs, dependencies=dependencies).run(
        target_root=tmp_path, source_fingerprint="a" * 64,
    )
    run_id = first["run_id"]
    root = config.runtime.runs_dir / run_id
    changed = increased(config)
    plan = plan_repair(
        changed, root, graph_jobs, "a" * 64, target_root=tmp_path,
        restart_from_job="job_openvex_export",
    )
    assert plan["preserved_upstreams"] == {"job_fixture": ["default"]}
    assert plan["reexecute_jobs"] == ["job_openvex_export"]
    second = GraphRunner(changed, graph_jobs, dependencies=dependencies).run(
        run_id=run_id, target_root=tmp_path, source_fingerprint="a" * 64,
        force_from="job_openvex_export",
    )
    assert second["jobs"]["job_fixture"]["decision"]["action"] == "REUSE"
    assert second["jobs"]["job_fixture"]["attempt_id"] == "attempt_0001"
    assert second["jobs"]["job_openvex_export"]["decision"]["action"] == "RUN"
    assert second["jobs"]["job_openvex_export"]["status"]["attempt_id"] == "attempt_0002"
    explicit_reused = JobRunner(changed).begin_or_reuse_attempt(
        jobs[0], run_id=run_id, target_root=tmp_path, source_fingerprint="a" * 64,
    )
    assert explicit_reused["reused"] is True
    assert explicit_reused["resolved_config_sha256"] == config.resolved_sha256 != changed.resolved_sha256
    assert [call for call in calls if call[0] == "job_fixture"] == [
        ("job_fixture", "work.only", "attempt_0001"),
    ]
    assert downstream_calls == ["attempt_0001", "attempt_0002"]


def test_universal_turn_limits_inheritance_and_job_override_precedence(tmp_path):
    import re
    from pathlib import Path
    from appsec_review.config.inference_review import parse_inference_review_settings
    from appsec_review.config.owasp import parse_settings as parse_owasp_settings
    from appsec_review.jobs.job_poc_generation.settings import PocGenerationSettings
    from appsec_review.review.cells import _parse_turn

    def _edit_section(text: str, header: str, *, drop: tuple[str, ...] = (), replace_kv: dict[str, str] | None = None) -> str:
        pattern = re.compile(rf"(?ms)^(\[{re.escape(header)}\]\n)(.*?)(?=^\[|\Z)")
        match = pattern.search(text)
        assert match is not None, f"missing [{header}]"
        lines = []
        for line in match.group(2).splitlines(keepends=True):
            stripped = line.strip()
            if any(re.match(rf"^{re.escape(key)}\s*=", stripped) for key in drop):
                continue
            replaced = False
            for key, raw_val in (replace_kv or {}).items():
                if re.match(rf"^{re.escape(key)}\s*=", stripped):
                    lines.append(f"{key} = {raw_val}\n")
                    replaced = True
                    break
            if not replaced:
                lines.append(line)
        return text[:match.start(2)] + "".join(lines) + text[match.end(2):]

    repo_root = Path(__file__).resolve().parents[1]
    raw_toml = (repo_root / "appsec-review.toml").read_text(encoding="utf-8")
    raw_toml = _edit_section(
        raw_toml,
        "turn_limits",
        replace_kv={
            "min_requests_per_turn": "2",
            "max_requests_per_turn": "24",
            "max_window_lines": "240",
        },
    )
    raw_toml = _edit_section(
        raw_toml,
        "jobs.job_owasp_control_assessment.settings",
        drop=("min_requests_per_turn", "max_requests_per_turn"),
    )
    raw_toml = _edit_section(
        raw_toml,
        "jobs.job_poc_generation.settings.bounds",
        drop=("min_requests_per_turn", "max_requests_per_turn", "max_window_lines"),
    )
    raw_toml = _edit_section(
        raw_toml,
        "jobs.job_inference_security_review.settings.budgets",
        drop=("min_requests_per_turn", "max_window_lines"),
        replace_kv={"max_requests_per_turn": "30"},
    )

    cfg_path = tmp_path / "appsec-review.toml"
    cfg_path.write_text(raw_toml, encoding="utf-8")
    loaded = load_config(cfg_path)

    owasp_parsed = parse_owasp_settings(loaded.job("job_owasp_control_assessment").settings)
    assert (owasp_parsed.min_requests_per_turn, owasp_parsed.max_requests_per_turn) == (2, 24)

    poc_parsed = PocGenerationSettings.from_mapping(loaded.job("job_poc_generation").settings)
    assert (
        poc_parsed.bounds.min_requests_per_turn,
        poc_parsed.bounds.max_requests_per_turn,
        poc_parsed.bounds.max_window_lines,
    ) == (2, 24, 240)

    isr_parsed = parse_inference_review_settings(loaded.job("job_inference_security_review").settings)
    assert (
        isr_parsed.budgets.min_requests_per_turn,
        isr_parsed.budgets.max_requests_per_turn,
        isr_parsed.budgets.max_window_lines,
    ) == (2, 30, 240)
    parsed_turn, err = _parse_turn(
        {"action": "retrieve", "requests": [{"tool": "find", "parameters": {"identity": "x"}}]},
        min_requests=isr_parsed.budgets.min_requests_per_turn,
        max_requests=isr_parsed.budgets.max_requests_per_turn,
    )
    assert parsed_turn == {} and err == "requests must be a list of 2 to 30 retrieval requests"

    bad_toml = _edit_section(raw_toml, "turn_limits", replace_kv={"min_requests_per_turn": "25"})
    bad_path = tmp_path / "bad-appsec-review.toml"
    bad_path.write_text(bad_toml, encoding="utf-8")
    with pytest.raises(ValueError, match="min_requests_per_turn"):
        load_config(bad_path)


def test_new_tunables_are_operationally_compatible_with_legacy_snapshots():
    from pathlib import Path

    repo_root = Path(__file__).resolve().parents[1]
    loaded = load_config(repo_root / "appsec-review.toml")
    after = json.loads(loaded.resolved_json)
    before = deepcopy(after)

    # Simulate an older run snapshot predating [turn_limits] and new job-level bounds,
    # compared against a persisted intermediate revision at the historical d26ca274 baseline.
    before.pop("turn_limits", None)
    before["jobs"]["job_owasp_control_assessment"]["settings"].pop("min_requests_per_turn", None)
    before["jobs"]["job_owasp_control_assessment"]["settings"].pop("max_requests_per_turn", None)
    before["jobs"]["job_project_build"]["settings"].pop("repair_bounds", None)
    before["jobs"]["job_artifact_indexing"]["settings"].pop("max_artifacts", None)

    d26_rev = deepcopy(before)
    d26_rev["turn_limits"] = {
        "min_requests_per_turn": 1,
        "max_requests_per_turn": 12,
        "max_window_lines": 120,
    }
    d26_rev["jobs"]["job_owasp_control_assessment"]["settings"]["min_requests_per_turn"] = 1
    d26_rev["jobs"]["job_owasp_control_assessment"]["settings"]["max_requests_per_turn"] = 12
    d26_rev["jobs"]["job_project_build"]["settings"]["repair_bounds"] = {
        "max_system_packages": 64,
        "max_environment_vars": 16,
        "max_dependency_restores": 8,
        "max_reason_bytes": 4096,
        "max_change_chars": 128,
    }
    d26_rev["jobs"]["job_artifact_indexing"]["settings"]["max_artifacts"] = 5000

    # Historical d26ca274 baseline must yield zero operational changes against legacy snapshot.
    assert operational_changes(before, d26_rev) == []

    # Widened shipped appsec-review.toml tunables must classify cleanly as coverage deltas.
    widened = operational_changes(before, after)
    assert len(widened) == 9
    assert all(item["category"] == "coverage" for item in widened)

    # Legacy snapshots predating job_review_package_assembly bounds classify the widened
    # shipped bounds as coverage deltas while preserving persisted intermediate revisions.
    legacy_pkg = deepcopy(after)
    mid_rev = deepcopy(after)
    mid_defaults = {
        "max_scopes": 500,
        "max_units_per_scope": 24,
        "max_entry_points_per_package": 64,
        "max_sinks_per_package": 96,
        "max_guards_per_package": 64,
        "max_findings_per_package": 96,
        "max_dependencies_per_package": 64,
    }
    for key, val in mid_defaults.items():
        legacy_pkg["jobs"]["job_review_package_assembly"]["settings"].pop(key, None)
        mid_rev["jobs"]["job_review_package_assembly"]["settings"][key] = val
    assert operational_changes(legacy_pkg, mid_rev) == []
    pkg_deltas = operational_changes(legacy_pkg, after)
    assert len(pkg_deltas) == 7
    assert all(item["job_id"] == "job_review_package_assembly" and item["category"] == "coverage" for item in pkg_deltas)

    # Tuning the newly exposed limits must classify cleanly as coverage changes.
    tuned = deepcopy(d26_rev)
    tuned["turn_limits"]["max_requests_per_turn"] = 20
    tuned["jobs"]["job_owasp_control_assessment"]["settings"]["max_requests_per_turn"] = 20
    tuned["jobs"]["job_project_build"]["settings"]["repair_bounds"]["max_system_packages"] = 24
    tuned["jobs"]["job_artifact_indexing"]["settings"]["max_artifacts"] = 20000
    changes = operational_changes(before, tuned)
    assert len(changes) == 4
    assert all(item["category"] == "coverage" for item in changes)


def test_a_run_frozen_without_the_first_check_continues_with_it_and_can_switch_its_model():
    from pathlib import Path

    after = json.loads(load_config(Path(__file__).resolve().parents[1] / "appsec-review.toml").resolved_json)
    before = deepcopy(after)
    old = before["jobs"]["job_inference_security_review"]["settings"]
    assert old.pop("first_check")["enabled"] is True and old["models"].pop("first_check")
    old["triage"]["max_leads"] = 5000

    changes = operational_changes(before, after)
    assert {(item["job_id"], item["category"]) for item in changes} == {("job_inference_security_review", "coverage")}
    assert any("first_check" in item["path"] and "enabled" in item["path"] for item in changes)

    # A run frozen before these existed behaves like their first defaults; only another value is a change.
    first_check = after["jobs"]["job_inference_security_review"]["settings"]["first_check"]
    assert first_check["check_admitted"] == "all"      # not what a run without it did, so it's a coverage change
    without = deepcopy(after)
    del without["jobs"]["job_inference_security_review"]["settings"]["first_check"]["check_admitted"]
    assert [(item["path"][-1], item["category"]) for item in operational_changes(without, after)] == [
        ("check_admitted", "coverage")]
    for name, first, value in (("admit_true_but_harmless", True, False), ("admit_not_real", False, True),
                               ("outage_fallback_model", "", "claude-haiku-5.5"), ("check_admitted", "none", "assessed"),
                               ("second_opinion_profile", "", "second_opinion"),
                               ("max_unusable_share", 1.0, 0.2), ("max_questions", "all", 100)):
        first_check[name] = first
        earlier, changed = deepcopy(after), deepcopy(after)
        del earlier["jobs"]["job_inference_security_review"]["settings"]["first_check"][name]
        assert operational_changes(earlier, after) == []
        changed["jobs"]["job_inference_security_review"]["settings"]["first_check"][name] = value
        for frozen in (earlier, after, before):
            assert ("coverage", name) in {
                (item["category"], item["path"][-1]) for item in operational_changes(frozen, changed)}
        assert [item["path"][-1] for item in operational_changes(changed, after)] == [name]       # and back

    unknown = deepcopy(after)
    unknown["jobs"]["job_inference_security_review"]["settings"]["first_check"]["check_admitted"] = "most"
    with pytest.raises(ValueError):
        operational_changes(after, unknown)

    switched = deepcopy(after)
    model = switched["jobs"]["job_inference_security_review"]["settings"]["models"]["first_check"]
    model["model"] = "gemini-4-hydrogen"
    assert [item["category"] for item in operational_changes(after, switched)] == ["coverage"]


def test_a_run_frozen_before_program_stores_were_a_job_continues_and_says_that_it_is_switched_on():
    now = json.loads(load_config("appsec-review.toml").resolved_json)
    frozen = deepcopy(now)
    del frozen["jobs"]["job_program_reachability"]
    assert operational_changes(frozen, now) == [{
        "job_id": "job_program_reachability", "path": ["settings", "enabled"], "category": "coverage", "before": False, "after": True}]
    settings = now["jobs"]["job_program_reachability"]["settings"]
    settings["enabled"] = False
    assert operational_changes(frozen, now) == []


def test_a_run_frozen_without_the_score_before_vetting_continues_and_can_change_it():
    from pathlib import Path

    after = json.loads(load_config(Path(__file__).resolve().parents[1] / "appsec-review.toml").resolved_json)
    before = deepcopy(after)
    assert before["jobs"]["job_inference_security_review"]["settings"].pop("pre_vetting")
    assert operational_changes(before, after) == []

    for name, value in (("batch_size", 10), ("model_profile", "planner")):
        changed = deepcopy(after)
        changed["jobs"]["job_inference_security_review"]["settings"]["pre_vetting"][name] = value
        for frozen in (before, after):
            assert ("coverage", name) in {
                (item["category"], item["path"][-1]) for item in operational_changes(frozen, changed)}


def test_a_run_frozen_with_the_first_routing_rule_continues_with_the_second():
    from pathlib import Path

    after = json.loads(load_config(Path(__file__).resolve().parents[1] / "appsec-review.toml").resolved_json)
    before = deepcopy(after)
    before["jobs"]["job_inference_security_review"]["settings"]["routing"]["persona_rule"] = "persona-routing/1"
    [change] = operational_changes(before, after)
    assert (change["job_id"], change["category"], change["before"], change["after"]) == (
        "job_inference_security_review", "coverage", "persona-routing/1", "persona-routing/2")
    before["jobs"]["job_inference_security_review"]["settings"]["routing"]["persona_rule"] = "anything"
    with pytest.raises(MaterialConfigurationChange):
        operational_changes(before, after)


def test_a_run_frozen_with_a_fixed_number_of_leads_per_hunt_package_continues_without_it():
    from pathlib import Path

    from appsec_review.config.inference_review import (
        parse_frozen_inference_review_settings, parse_inference_review_settings)

    after = json.loads(load_config(Path(__file__).resolve().parents[1] / "appsec-review.toml").resolved_json)
    before = deepcopy(after)
    settings = before["jobs"]["job_inference_security_review"]["settings"]
    settings["packages"].update(hunt_menu_partition_size=25, hunt_max_menu_partitions=0)
    assert {(item["path"][-1], item["before"], item["after"]) for item in operational_changes(before, after)} == {
        ("hunt_menu_partition_size", 25, None), ("hunt_max_menu_partitions", 0, None)}
    current = after["jobs"]["job_inference_security_review"]["settings"]
    assert parse_frozen_inference_review_settings(settings) == parse_inference_review_settings(current)
    with pytest.raises(ValueError, match="known settings"):
        parse_inference_review_settings(settings)
    settings["packages"]["hunt_menu_partition_size"] = 0
    with pytest.raises(ValueError, match="hunt_menu_partition_size"):
        parse_frozen_inference_review_settings(settings)


def test_all_other_new_job_tunables_load_and_validate_ranges():
    from pathlib import Path
    from appsec_review.config.cbmc import CbmcSettings
    from appsec_review.config.collation import ModelPassSettings
    from appsec_review.config.remediation import RemediationPlanningSettings, RemediationValidationSettings
    from appsec_review.jobs.job_post_build_security_assessment.assessment import parse_post_build_bounds
    from appsec_review.jobs.job_project_build.repair import parse_build_repair_bounds

    repo_root = Path(__file__).resolve().parents[1]
    loaded = load_config(repo_root / "appsec-review.toml")

    rem_plan = RemediationPlanningSettings.from_mapping(loaded.job("job_remediation_planning").settings)
    assert (rem_plan.bounds.min_requests_per_turn, rem_plan.bounds.max_requests_per_turn) == (1, 8)
    assert (rem_plan.bounds.max_window_lines, rem_plan.bounds.max_id_items) == (240, 128)
    bad_rem = deepcopy(dict(loaded.job("job_remediation_planning").settings))
    bad_rem["bounds"] = {**bad_rem["bounds"], "min_requests_per_turn": 9, "max_requests_per_turn": 8}
    with pytest.raises(ValueError, match="min_requests_per_turn"):
        RemediationPlanningSettings.from_mapping(bad_rem)

    rem_val = RemediationValidationSettings.from_mapping(loaded.job("job_remediation_validation").settings)
    assert (rem_val.bounds.min_requests_per_turn, rem_val.bounds.max_requests_per_turn) == (1, 8)

    mp = ModelPassSettings.from_mapping(loaded.job("job_security_tagging").settings["collation"]["model_pass"])
    assert (mp.max_claims_per_component, mp.min_citations_per_claim, mp.max_citations_per_claim, mp.max_claim_chars) == (64, 1, 16, 1200)
    bad_mp = {**loaded.job("job_security_tagging").settings["collation"]["model_pass"], "min_citations_per_claim": 18, "max_citations_per_claim": 16}
    with pytest.raises(ValueError, match="min_citations_per_claim"):
        ModelPassSettings.from_mapping(bad_mp)

    pb_bounds = parse_post_build_bounds(loaded.job("job_post_build_security_assessment").settings["bounds"])
    assert pb_bounds.max_observations == 200 and pb_bounds.max_prompt_actions == 400

    repair_bounds = parse_build_repair_bounds(loaded.job("job_project_build").settings["repair_bounds"])
    assert repair_bounds.max_system_packages == 256 and repair_bounds.max_change_chars == 256

    poc_settings = loaded.job("job_poc_generation").settings["bounds"]
    assert (poc_settings["max_text_chars"], poc_settings["max_list_items"], poc_settings["max_functions"]) == (4000, 24, 4)
    assert loaded.job("job_inference_security_review").settings["hunting"]["max_mission_chars"] == 2000
    assert loaded.job("job_inference_security_review").settings["hunting"]["max_text_chars"] == 2400

    from appsec_review.config.operational import OPERATIONAL_SETTINGS
    poc_operational = {
        s.path[-1]
        for s in OPERATIONAL_SETTINGS
        if s.job_id == "job_poc_generation" and len(s.path) == 3 and s.path[:2] == ("settings", "bounds")
    }
    assert {
        "max_function_lines", "max_file_bytes", "max_includes", "max_functions",
        "max_list_items", "max_text_chars", "max_string_literal_bytes",
        "max_loop_iterations", "max_array_elements", "max_violations",
        "min_requests_per_turn", "max_requests_per_turn", "max_window_lines",
        "max_declaration_rows", "max_declaration_name_chars", "max_harness_bytes",
    } <= poc_operational

    cbmc = CbmcSettings.from_mapping(loaded.job("job_cbmc_analysis").settings)
    assert cbmc.max_proof_runs == 4096

    assert loaded.job("job_target_analysis_plan").settings["feedback"]["min_documents"] == 1
    assert loaded.job("job_target_analysis_plan").settings["proposal_bounds"]["max_proposals"] == 4096
    assert loaded.job("job_review_package_assembly").settings["max_scopes"] == 5000
    assert loaded.job("job_review_package_assembly").settings["max_entry_points_per_package"] == 200
    assert loaded.job("job_review_package_assembly").settings["max_findings_per_package"] == 200
    assert loaded.job("job_review_package_assembly").settings["max_guards_per_package"] == 500
    assert loaded.job("job_document_issue_analysis").settings["max_issue_records"] == 500000
    assert loaded.job("job_artifact_indexing").settings["max_artifacts"] == 100000
    assert loaded.job("job_tree_sitter_ast").settings["max_cfg_edges_per_function"] == 32768


REPOSITORY = Path(__file__).resolve().parents[1]
REVIEW, CONTROLS = "job_inference_security_review", "job_owasp_control_assessment"


def _refused(before, after):
    try:
        operational_changes(before, after)
    except MaterialConfigurationChange as error:
        return str(error).split(": ", 1)[1].split(", ")
    return []


@pytest.mark.parametrize("profile", ["copilot-prod-neon", "copilot-prod-neon-no-build"])
def test_a_run_with_one_verifier_adopts_two_and_repeats_only_the_two_jobs_that_ask_them(tmp_path, profile):
    root = tmp_path / "repository"
    root.mkdir()
    for entry in REPOSITORY.iterdir():
        if entry.name not in {"appsec-review.toml", "data", "profiles", "runs", "test", ".git"}:
            (root / entry.name).symlink_to(entry)
    shutil.copy(REPOSITORY / "appsec-review.toml", root)
    shutil.copytree(REPOSITORY / "profiles", root / "profiles")
    now = load_config(root / "appsec-review.toml", profile=profile)

    # The same profile as it was with one verifier for claims and none for failed controls.
    layer = root / "profiles" / f"{profile}.toml"
    added = (f"[jobs.{REVIEW}.settings.models.verifier_second]", f"[jobs.{REVIEW}.settings.verification]",
             f"[jobs.{CONTROLS}.settings.models.failure_verifier]")
    tables = re.split(r"(?m)^(?=\[)", layer.read_text())
    kept = [table for table in tables if not table.startswith(added)]
    assert len(kept) == len(tables) - len(added)
    verifier, = (number for number, table in enumerate(kept)
                 if table.startswith(f"[jobs.{REVIEW}.settings.models.verifier]"))
    kept[verifier] = re.sub(r'(?m)^model = .*$', 'model = "claude-sonnet-5.5"', kept[verifier])
    layer.write_text("".join(kept).replace('failure_verifier_profile = "failure_verifier"\n', ""))
    before = load_config(root / "appsec-review.toml", profile=profile)

    old, new = json.loads(before.resolved_json), json.loads(now.resolved_json)
    assert "independent_verifiers" not in old["jobs"][REVIEW]["settings"]["verification"]
    changes = {(change["job_id"], *change["path"][1:]): (change["before"], change["after"])
               for change in operational_changes(old, new) if change["category"] != "provenance"}
    assert changes == {
        (REVIEW, "models", "verifier", "model"): ("claude-sonnet-5.5", "claude-opus-5.6"),
        (REVIEW, "verification", "independent_verifiers"): ([], ["verifier", "verifier_second"]),
        (REVIEW, "models", "verifier_second", "max_queries"): (24, 96),
        (REVIEW, "models", "verifier_second", "max_turns"): (4, 12),
        (CONTROLS, "failure_verifier_profile"): ("", "failure_verifier"),
        (CONTROLS, "models", "failure_verifier", "enabled"): (False, True)}
    assert {job_id for job_id in new["jobs"] if job_config_sha256(before, job_id) != job_config_sha256(now, job_id)} == {
        REVIEW, CONTROLS}
    assert _refused(new, old) == []       # and back


@pytest.mark.parametrize("names", [["verifier", "verifier"], ["../verifier"], "verifier", [1], None])
def test_a_list_of_verifiers_that_cannot_be_read_is_not_adopted(names):
    before = json.loads(load_config("appsec-review.toml", profile="copilot-prod-neon").resolved_json)
    after = deepcopy(before)
    after["jobs"][REVIEW]["settings"]["verification"]["independent_verifiers"] = names
    with pytest.raises(MaterialConfigurationChange, match="independent_verifiers"):
        operational_changes(before, after)


# Settings of `copilot-prod-neon` that an existing run must not adopt, each with the reason. A path belongs here
# only by decision; otherwise declare the setting, and its default for older runs, in `config/operational.py`.
NOT_ADOPTABLE: dict[str, str] = {}


def test_an_existing_run_can_adopt_everything_that_the_production_profile_has_changed_since():
    """The frozen profile is the resolved one from before the review had two verifiers, without host image bindings."""
    before = json.loads((REPOSITORY / "tests/fixtures/configuration/copilot-prod-neon-one-verifier.json").read_bytes())
    after = json.loads(load_config(REPOSITORY / "appsec-review.toml", profile="copilot-prod-neon").resolved_json)
    del after["configuration_host_pins"]
    del after["configuration_release_sources"]["build_toolchain"]["host_pins_sha256"]
    refused = [path.removeprefix("configuration_profile.document.") for path in _refused(before, after)]
    assert sorted(set(refused)) == sorted(NOT_ADOPTABLE)


def test_a_run_frozen_before_the_search_of_the_whole_source_keeps_its_requests_until_it_takes_the_setting():
    from appsec_review.config.owasp import parse_resolved_settings

    after = json.loads(load_config("appsec-review.toml").resolved_json)
    before, off = deepcopy(after), deepcopy(after)
    settings = [value["jobs"]["job_owasp_control_assessment"]["settings"] for value in (after, before, off)]
    settings[0]["whole_source_lookups"] = True
    del settings[1]["whole_source_lookups"]
    settings[2]["whole_source_lookups"] = False
    assert [parse_resolved_settings(value).whole_source_lookups for value in settings] == [True, False, False]
    assert operational_changes(before, off) == []
    assert [(item["path"][-1], item["category"]) for item in operational_changes(before, after)] == [
        ("whole_source_lookups", "coverage")]
    settings[2]["whole_source_lookups"] = "yes"
    with pytest.raises(ValueError):
        parse_resolved_settings(settings[2])


def test_a_run_frozen_before_the_check_cards_can_adopt_and_turn_them_on():
    after = json.loads(load_config("appsec-review.toml").resolved_json)
    before, on = deepcopy(after), deepcopy(after)
    del before["jobs"]["job_owasp_control_assessment"]["settings"]["check_cards"]
    on["jobs"]["job_owasp_control_assessment"]["settings"]["check_cards"] = {"enabled": True, "max_places": 300}
    assert operational_changes(before, after) == []
    assert sorted((item["path"][-1], item["category"]) for item in operational_changes(before, on)) == [
        ("enabled", "coverage"), ("max_places", "coverage")]
    more = deepcopy(on)
    more["jobs"]["job_owasp_control_assessment"]["settings"]["check_cards"]["min_places_per_control"] = 5
    for frozen, expected in ((before, ["enabled", "max_places", "min_places_per_control"]), (on, ["min_places_per_control"])):
        assert sorted(item["path"][-1] for item in operational_changes(frozen, more)) == expected


def test_a_run_frozen_before_the_rate_limit_wait_of_the_results_push_can_adopt_and_tune_it():
    after = json.loads(load_config("appsec-review.toml").resolved_json)
    before, tuned = deepcopy(after), deepcopy(after)
    del before["jobs"]["job_results_repository_push"]["settings"]["max_rate_limit_wait_seconds"]
    tuned["jobs"]["job_results_repository_push"]["settings"]["max_rate_limit_wait_seconds"] = 20_000
    assert operational_changes(before, after) == []
    assert [(item["path"][-1], item["category"]) for item in operational_changes(before, tuned)] == [
        ("max_rate_limit_wait_seconds", "execution")]
