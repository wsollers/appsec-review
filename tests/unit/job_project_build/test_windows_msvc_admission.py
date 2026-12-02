import copy
from dataclasses import replace
import hashlib
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.config.windows_msvc import parse_windows_msvc
from appsec_review.jobs.build_topology import compile_build_topology, refine_build_topology, topology_evidence_bundle
from appsec_review.jobs.build_topology_artifacts import guard_action
from appsec_review.jobs.job_build_environment_analysis.job import environment_contract, load_environment
from appsec_review.jobs.job_project_build import job as project
from appsec_review.jobs.job_target_analysis_plan import job as planner
from appsec_review.jobs.windows_msvc_admission import windows_selections


ROOT = Path(__file__).resolve().parents[3]
PROFILE = {"enabled": True, "docker_context": "build-windows", "image_tag": "private/build:ltsc2022",
           "image_id": "sha256:" + "1" * 64, "toolset_version": "14.44.35207",
           "sdk_version": "10.0.26100.0", "cl_sha256": "2" * 64, "link_sha256": "3" * 64}


def _action(content=None, *, driver="canary.vcxproj"):
    if content is None:
        content = (ROOT / "deploy/windows/canary/canary.vcxproj").read_bytes().decode()
    digest = hashlib.sha256(content.encode()).hexdigest()
    return {"build_unit_id": "build-unit-" + "f" * 20, "root": ".", "family": "native", "build_system": "msbuild",
            "markers": [{"path": driver, "sha256": digest}], "recipe": None,
            "descriptor_package": {"documents": [{"path": "canary.vcxproj", "sha256": digest, "content": content}],
                                   "gaps": []}}


@pytest.mark.parametrize("change", ["solution", "managed", "arm", "project-reference", "custom-import",
                                    "wrong-digest", "ambiguous", "disabled"])
def test_remaining_projects_do_not_activate_the_windows_worker(change):
    profile = parse_windows_msvc(PROFILE)
    action = _action()
    text = action["descriptor_package"]["documents"][0]["content"]
    if change == "solution":
        action = _action(driver="other.sln")
    elif change == "managed":
        action.update(family="dotnet", build_system="dotnet")
    elif change == "arm":
        action = _action(text.replace("x64", "ARM64"))
    elif change == "project-reference":
        action = _action(text.replace("</Project>", '<ItemGroup><ProjectReference Include="lib.vcxproj"/></ItemGroup></Project>'))
    elif change == "custom-import":
        action = _action(text.replace("</Project>", '<Import Project="local.targets"/></Project>'))
    elif change == "wrong-digest":
        action["markers"][0]["sha256"] = "0" * 64
    elif change == "disabled":
        profile = None
    actions = [action]
    if change == "ambiguous":
        actions.append({**action, "build_unit_id": "build-unit-" + "e" * 20})
    bindings, refusals = windows_selections(actions, profile)
    assert not bindings
    if change not in {"managed", "disabled"}:
        assert set(refusals) == {item["build_unit_id"] for item in actions}


def test_only_configured_profile_reaches_planning_and_language_dispatch(tmp_path, monkeypatch):
    cfg = load_config(ROOT / "appsec-review.toml")
    base = cfg.job("job_project_build")
    settings = {**base.settings, "windows_msvc": PROFILE}
    project_cfg = replace(base, settings=settings)
    disabled = SimpleNamespace(jobs={})
    assert "windows_msvc" not in environment_contract(disabled, {"windows_msvc": PROFILE}, {})
    launch = environment_contract(SimpleNamespace(jobs={"job_project_build": project_cfg}), {}, {})
    environment = load_environment(tmp_path, "snapshot", launch)
    actions = [_action()]
    graph = compile_build_topology(actions, source_fingerprint="snapshot", environment=environment)
    plan = {"source_fingerprint": "snapshot", "build_environment": environment, "scanner_selections": [],
            "build_topology": {"build_actions": actions, "executable_graph": graph, "evidence_bundle":
                topology_evidence_bundle(actions, source_fingerprint="snapshot", environment=environment)}}
    assert graph["nodes"][0]["disposition"] == "independent"
    monkeypatch.setattr(project, "load_accepted_plan", lambda root: plan)
    monkeypatch.setattr(planner, "load_accepted_plan", lambda root: plan)
    job = SimpleNamespace(config=project_cfg, resolved_config_sha256="b" * 64, source_fingerprint="snapshot",
                          review_policy=cfg.review_policy, run_root=tmp_path, attempt_id="attempt_0001",
                          events=SimpleNamespace(write=lambda *args, **kwargs: None))
    outputs = {}
    handlers = {unit.unit_id: unit.handler for unit in project.build_job(
        executor_factory=lambda *_: pytest.fail("unexpected native execution"),
        image_resolver_factory=lambda *_: pytest.fail("unexpected Linux image resolution")).units}
    for name in ("plan.load_recipes", "image.native", "probe.native", "build_dispatch.native"):
        outputs[name] = handlers[name](SimpleNamespace(job=job, unit_id=name, output=outputs.__getitem__))
    assert outputs["probe.native"]["receipts"] == []
    dispatch, = outputs["build_dispatch.native"]["dispatches"]
    bound = guard_action(tmp_path, dispatch)
    assert not bound["blockers"]
    assert bound["windows_msvc"] == dispatch["windows_msvc"]
    assert all(proof["status"] == "unknown" for proof in bound["enforcement"])
    assert dispatch["execution_owner"] == "job_language_build" and dispatch["capabilities"] == ["build", "binary"]
    assert dispatch["image"]["executor_kind"] == "windows-container"
    for key in ("image", "windows_msvc", "recipe"):
        stale = copy.deepcopy(dispatch)
        if key == "image":
            del stale[key]["executor_kind"]
        elif key == "windows_msvc":
            stale[key]["profile"]["cl_sha256"] = "9" * 64
        else:
            stale[key]["build_commands"][0].append("/p:Platform=ARM64")
        with pytest.raises(ValueError):
            guard_action(tmp_path, stale)
    selected = copy.deepcopy(settings["build_selection"])
    for rule in selected["rules"]:
        if rule["selectors"].get("build_system") == "msbuild":
            rule["axes"]["isa"] = "arm64"
    denied = refine_build_topology(graph, [dispatch], policy=selected, environment=environment)
    assert "windows_msvc_selection_requires_supported_windows_x64_axes" in denied["units"][0]["blockers"]
