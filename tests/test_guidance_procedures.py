"""Pinned, role-selected procedures and evidence-conditioned specialist knowledge."""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path

import pytest

from appsec_review.guidance import GuidanceError, load_registry, load_runtime_skill, render_prompt, verify_bundle
from appsec_review.guidance.compose import bundle_sha256, section_sha256
from appsec_review.guidance.skills import select_review_procedures
from appsec_review.owasp_workbench.guidance import assign as workbench_assign
from appsec_review.owasp_workbench.guidance import compose as workbench_compose
from appsec_review.review.models import IntegrityError
from tests.test_guidance_compose import ROOT, _compose, repo, taxonomy


def _section(bundle, name):
    return next(section for section in bundle["sections"] if section["name"] == name)


@pytest.mark.parametrize(("role", "task", "expected"), [
    ("hypothesis_hunter", "sink_up", ["generative-investigation"]),
    ("hypothesis_hunter", "control_gap", ["generative-investigation", "effective-control-verification"]),
    ("red_team_analyst", "lead_red_stack", ["generative-investigation"]),
    ("blue_team_refuter", "blue_control", ["effective-control-verification"]),
    ("blue_team_refuter", "blue_reachability", ["effective-control-verification"]),
    ("independent_verifier", "blind_verifier", ["predicate-verification"]),
    ("adjudication_judge", "adjudicate_claim", ["conflict-resolution"]),
])
def test_role_task_selects_exact_bounded_procedures(repo, taxonomy, role, task, expected):
    bundle = _compose(repo, taxonomy, role=role, task=task, capability={"granted_tools": []})
    assert bundle["schema"] == "appsec-review/guidance-bundle/3"
    items = _section(bundle, "procedures")["items"]
    assert [item["id"] for item in items] == expected
    for item in items:
        skill = load_runtime_skill(repo, item["id"], job_id="job_inference_security_review")
        assert item == {"id": skill.name, "path": skill.path, "text": skill.text, "source_sha256": skill.sha256}
        assert len(skill.text) <= 2400
    assert len(render_prompt(bundle)) <= 26000
    assert _section(bundle, "receipt")["capability"] == {"granted_tools": []}
    assert select_review_procedures(role="poc_designer", task="sink_up") == ()
    assert verify_bundle(bundle) == bundle["sha256"]


def test_every_registered_review_task_has_bounded_real_rendered_guidance(taxonomy):
    registry = load_registry(ROOT)
    from appsec_review.guidance.compose import load_task

    for task_id in registry["tasks"]["inference-security-review"]:
        task = load_task(ROOT, registry, task_id=task_id)
        for role in task.roles:
            bundle = _compose(ROOT, taxonomy, role=role, task=task_id, capability={"granted_tools": []})
            prompt = render_prompt(bundle)
            assert len(prompt) <= 32000, (role, task_id, len(prompt))
            assert len(_section(bundle, "procedures")["items"]) <= 2


def test_review_guidance_never_advertises_an_unimplemented_in_process_tool():
    from appsec_review.guidance.compose import load_task
    from appsec_review.review.capability import IN_PROCESS_TOOLS
    from appsec_review.review.models import Role

    registry = load_registry(ROOT)
    for role in Role:
        assert set(registry["roles"][role.value]["tools"]) <= IN_PROCESS_TOOLS
    for task_id in registry["tasks"]["inference-security-review"]:
        assert set(load_task(ROOT, registry, task_id=task_id).requests_tools) <= IN_PROCESS_TOOLS


def test_only_selected_skill_changes_bundle_identity(repo, taxonomy):
    first = _compose(repo, taxonomy)
    selected = repo / "pipeline" / "skills" / "generative-investigation" / "SKILL.md"
    selected.write_text(selected.read_text(encoding="utf-8") + "\nCompare the same object at use time.\n",
                        encoding="utf-8")
    changed = _compose(repo, taxonomy)
    assert first["sha256"] != changed["sha256"]
    assert {name for name, sha in first["section_sha256"].items()
            if sha != changed["section_sha256"][name]} == {"procedures"}
    unselected = repo / "pipeline" / "skills" / "conflict-resolution" / "SKILL.md"
    unselected.write_text(unselected.read_text(encoding="utf-8") + "\nCompare versions.\n", encoding="utf-8")
    assert _compose(repo, taxonomy) == changed


def test_selected_skill_source_hash_is_verified_even_if_outer_hashes_are_resealed(repo, taxonomy):
    bundle = _compose(repo, taxonomy)
    procedures = _section(bundle, "procedures")
    procedures["items"][0]["text"] += "\nChanged after selection."
    procedures["sha256"] = section_sha256(procedures)
    bundle["section_sha256"]["procedures"] = procedures["sha256"]
    bundle["sha256"] = bundle_sha256(bundle)
    with pytest.raises(IntegrityError, match="procedure source hash"):
        verify_bundle(bundle)


def test_old_bundle_verification_rendering_and_pinning_still_work(repo, taxonomy, tmp_path):
    from appsec_review.guidance import pin_bundle

    bundle = _compose(repo, taxonomy)
    legacy = deepcopy(bundle)
    legacy["schema"] = "appsec-review/guidance-bundle/2"
    legacy["sections"] = [section for section in legacy["sections"] if section["name"] != "procedures"]
    legacy["section_sha256"].pop("procedures")
    legacy["sha256"] = bundle_sha256(legacy)
    assert verify_bundle(legacy) == legacy["sha256"]
    assert "<<<procedures" not in render_prompt(legacy)
    pinned = pin_bundle(tmp_path / "run", legacy)
    assert json.loads((tmp_path / "run" / pinned["path"]).read_text(encoding="utf-8")) == legacy
    old_workbench = {"schema": "appsec-review/guidance-bundle/1", "role": {"id": "control_assessor"}}
    old_workbench["sha256"] = bundle_sha256(old_workbench)
    assert verify_bundle(old_workbench) == old_workbench["sha256"]


@pytest.mark.parametrize("mutation", ["missing", "unauthorized", "tool", "budget", "policy", "new_policy"])
def test_composer_fails_closed_for_invalid_procedure(repo, taxonomy, mutation):
    path = repo / "pipeline" / "skills" / "generative-investigation" / "SKILL.md"
    if mutation == "missing":
        path.unlink()
    elif mutation == "unauthorized":
        registry_path = repo / "pipeline" / "guidance" / "registry.json"
        registry = json.loads(registry_path.read_text(encoding="utf-8"))
        registry["runtime_skills"]["generative-investigation"]["jobs"] = ["job_project_build"]
        registry_path.write_text(json.dumps(registry), encoding="utf-8")
    else:
        addition = {"tool": "\nCall `read_excerpt`.", "budget": "\nUse a token budget of 20.",
                    "policy": "\npackage_id: new-scope", "new_policy": "\ntimeout_seconds: 99"}[mutation]
        path.write_text(path.read_text(encoding="utf-8") + addition, encoding="utf-8")
    with pytest.raises(GuidanceError):
        _compose(repo, taxonomy)


def test_loader_rejects_selected_link_before_reading_content(repo, monkeypatch):
    path = repo / "pipeline" / "skills" / "generative-investigation" / "SKILL.md"
    original = Path.is_symlink
    monkeypatch.setattr(Path, "is_symlink", lambda self: self == path or original(self))
    with pytest.raises(GuidanceError, match="symbolic link"):
        load_runtime_skill(repo, "generative-investigation", job_id="job_inference_security_review")


@pytest.mark.parametrize(("role", "expected"), [
    ("component_classifier", []),
    ("applicability_router", ["effective-control-verification"]),
    ("evidence_verifier", ["predicate-verification"]),
    ("independent_reviewer", ["predicate-verification"]),
    ("result_adjudicator", ["conflict-resolution"]),
])
def test_workbench_selects_role_appropriate_procedure_without_changing_responsibility(repo, role, expected):
    task = {"task_id": "t", "question": "Assess the assigned control.", "proof_obligations": [],
            "prohibited_claims": []}
    bundle = workbench_compose(repo, role=role, persona=None, task=task)
    assert "persona" not in bundle["selected_sections"]
    assert _section(bundle, "role")["id"] == role
    assert _section(bundle, "role")["text"] == load_registry(repo)["roles"][role]["responsibility"]
    assert [item["id"] for item in _section(bundle, "procedures")["items"]] == expected
    if expected:
        procedures = _section(bundle, "procedures")
        procedures["items"][0]["source_sha256"] = "0" * 64
        procedures["sha256"] = section_sha256(procedures)
        bundle["section_sha256"]["procedures"] = procedures["sha256"]
        bundle["sha256"] = bundle_sha256(bundle)
        with pytest.raises(IntegrityError, match="procedure source hash"):
            verify_bundle(bundle)


@pytest.mark.parametrize(("role", "skill"), [
    ("control_assessor", "effective-control-verification"),
    ("independent_reviewer", "predicate-verification"),
])
def test_workbench_control_area_assignments_match_documented_composed_guidance(role, skill):
    registry = load_registry(ROOT)
    documentation = (ROOT / "docs" / "architecture" / "owasp-control-workbench.md").read_text(
        encoding="utf-8")
    assert f"| `{role}` | `{skill}` |" in documentation
    for domain, persona in registry["assignment"]["domain_persona"].items():
        assignment = workbench_assign(registry, role=role, domain=domain)
        assert assignment == {"role": role, "persona": persona}
        task = {"task_id": domain, "question": "Assess the named obligation against original evidence.",
                "proof_obligations": [], "prohibited_claims": ["component-wide safety"]}
        bundle = workbench_compose(ROOT, **assignment, task=task)
        source_id = registry["persona_migrations"].get(persona, persona)
        assert f"| `{persona}` | `{source_id}` |" in documentation
        assert _section(bundle, "persona")["id"] == persona
        assert _section(bundle, "persona")["source_id"] == source_id
        assert _section(bundle, "role")["id"] == role
        assert [item["id"] for item in _section(bundle, "procedures")["items"]] == [skill]
        assert verify_bundle(bundle) == bundle["sha256"]


def test_hand_offs_are_visible_but_not_delegation(repo, taxonomy):
    for role, task in [("hypothesis_hunter", "sink_up"), ("blue_team_refuter", "blue_control")]:
        bundle = _compose(repo, taxonomy, role=role, task=task, capability={"granted_tools": []})
        assert "Hand-offs" in [part["heading"] for part in _section(bundle, "persona")["sections"]]
        assert "no worker delegates" in _section(bundle, "governing_rules")["text"]
        assert "never a blanket exemption" in render_prompt(bundle)


@pytest.mark.parametrize(("persona", "source_id"), [
    ("api_web", "network_api_surface"), ("deployment_operations", "cloud_container_deployment"),
    ("authentication_session", "authentication_session"),
])
def test_workbench_reuses_pinned_specialist_knowledge_with_closed_task(repo, persona, source_id):
    task = {"task_id": "t", "question": "Assess the assigned control.", "proof_obligations": [],
            "prohibited_claims": []}
    bundle = workbench_compose(repo, role="control_assessor", persona=persona, task=task)
    assert _section(bundle, "persona")["id"] == persona
    assert _section(bundle, "persona")["source_id"] == source_id
    assert "## Effective controls" in _section(bundle, "persona")["text"]
    assert "## Hand-offs" in _section(bundle, "persona")["text"]
    assert [item["id"] for item in _section(bundle, "procedures")["items"]] == ["effective-control-verification"]
    assert len(json.dumps(bundle)) < 13000
    assert verify_bundle(bundle) == bundle["sha256"]
    source = repo / _section(bundle, "persona")["path"]
    source.write_text(source.read_text(encoding="utf-8").replace("## Viewpoint\n", "## Viewpoint\nA bounded lens.\n"),
                      encoding="utf-8")
    changed = workbench_compose(repo, role="control_assessor", persona=persona, task=task)
    assert _section(changed, "persona")["source_sha256"] != _section(bundle, "persona")["source_sha256"]
    assert changed["sha256"] != bundle["sha256"]
    with pytest.raises(ValueError, match="bounded question contract"):
        workbench_compose(repo, role="control_assessor", persona=persona, task={**task, "tools": ["find"]})


def test_postbuild_guidance_requires_a_complete_family_specific_evidence_chain():
    text = load_runtime_skill(ROOT, "post-build-security-assessment",
                              job_id="job_post_build_security_assessment").text
    for phrase in ("Requested setting", "Observed compile/link", "Actual artifact",
                   "Supported consequence or gap", "Native ELF", "Native PE", "Mach-O",
                   "Managed .NET/JVM", "Go/Rust", "WebAssembly", "never proof of attacker reachability"):
        assert phrase in text
    assert len(text) < 4200


def test_inference_tasks_request_cell_local_citations_not_raw_identities():
    directory = ROOT / "pipeline" / "guidance" / "tasks" / "inference-security-review"
    for path in directory.glob("*.md"):
        text = path.read_text(encoding="utf-8")
        assert "resolvable identities" not in text and "resolvable identity" not in text, path
    assert len(load_runtime_skill(ROOT, "poc-writer", job_id="job_poc_generation").text) < 12500


@pytest.mark.parametrize("allowed_job", [
    "job_inference_security_review",
    "job_poc_generation",
    "job_remediation_planning",
    "job_threat_model_generation",
])
def test_evidence_and_graph_querying_runtime_skill_allowed_jobs(repo, allowed_job):
    skill = load_runtime_skill(repo, "evidence-and-graph-querying", job_id=allowed_job, fallback_to_package=False)
    assert skill.name == "evidence-and-graph-querying"
    assert len(skill.text) <= 2400
    for phrase in (
        "codeql_semantic",
        "hybrid_fused",
        "syntactic_fallback",
        "null_check",
        "bounds_check",
        "auth_or_role_check",
        "sanitization_guard",
        "doc_spec_drift",
    ):
        assert phrase in skill.body


@pytest.mark.parametrize("denied_job", [
    "job_project_build",
    "job_remediation_validation",
    "job_target_catalog",
])
def test_evidence_and_graph_querying_runtime_skill_denied_jobs(repo, denied_job):
    with pytest.raises(GuidanceError):
        load_runtime_skill(repo, "evidence-and-graph-querying", job_id=denied_job, fallback_to_package=False)


def test_evidence_and_graph_querying_runtime_skill_lifecycle(repo, taxonomy, tmp_path):
    from appsec_review.guidance import pin_bundle
    from appsec_review.guidance.compose import compose_selected_bundle
    from appsec_review.guidance.workers import worker_bundle
    from appsec_review.jobs.job_inference_security_review.evidence_fulfillment import (
        EVIDENCE_QUERYING_SKILL_ID,
        attach_querying_skill_to_bundle,
    )
    from appsec_review.review.models import Role

    assert EVIDENCE_QUERYING_SKILL_ID == "evidence-and-graph-querying"

    # Compose standard review bundle and attach evidence-and-graph-querying deterministically
    red_bundle = _compose(repo, taxonomy, role="red_team_analyst", task="lead_red_stack", capability={"granted_tools": []})
    red_with_skill = attach_querying_skill_to_bundle(
        repo,
        deepcopy(red_bundle),
        role=Role.RED_TEAM_ANALYST,
        task="lead_red_stack",
    )
    proc_ids = [item["id"] for item in _section(red_with_skill, "procedures")["items"]]
    assert proc_ids == ["generative-investigation", "evidence-and-graph-querying"]
    assert verify_bundle(red_with_skill) == red_with_skill["sha256"]
    rendered_red = render_prompt(red_with_skill)
    assert "evidence-and-graph-querying" in rendered_red
    assert "syntactic_fallback" in rendered_red
    std_pinned = pin_bundle(tmp_path / "run-std", red_with_skill)
    assert json.loads((tmp_path / "run-std" / std_pinned["path"]).read_text(encoding="utf-8")) == red_with_skill

    # Compose selected worker bundle for remediation_writer with evidence-and-graph-querying
    skill = load_runtime_skill(repo, "evidence-and-graph-querying", job_id="job_remediation_planning", fallback_to_package=False)
    base = worker_bundle(repo, "remediation_writer")
    sections = []
    for sec in base["sections"][1:]:
        copy_sec = {k: v for k, v in sec.items() if k != "sha256"}
        if copy_sec["name"] == "procedures":
            copy_sec["items"] = [*copy_sec["items"], {
                "id": skill.name,
                "path": skill.path,
                "text": skill.text,
                "source_sha256": skill.sha256,
            }]
        sections.append(copy_sec)
    sel_bundle = compose_selected_bundle(
        repo,
        job="job_remediation_planning",
        role="remediation_writer",
        sections=sections,
        identity=base["identity"],
    )
    assert verify_bundle(sel_bundle) == sel_bundle["sha256"]
    pinned = pin_bundle(tmp_path / "run-sel", sel_bundle)
    assert json.loads((tmp_path / "run-sel" / pinned["path"]).read_text(encoding="utf-8")) == sel_bundle

    # Tampering with procedure text fails verify_bundle even after outer hash reseal
    tampered = deepcopy(sel_bundle)
    proc_sec = _section(tampered, "procedures")
    proc_sec["items"][-1]["text"] += "\nTampered."
    proc_sec["sha256"] = section_sha256(proc_sec)
    tampered["section_sha256"]["procedures"] = proc_sec["sha256"]
    tampered["sha256"] = bundle_sha256(tampered)
    with pytest.raises(IntegrityError, match="procedure source hash"):
        verify_bundle(tampered)


@pytest.mark.parametrize(("role", "task", "persona", "binary", "expected"), [
    ("hypothesis_hunter", "control_gap", "memory_safety_native", False,
     ["generative-investigation", "effective-control-verification"]),
    ("hypothesis_hunter", "control_gap", "authentication_session", False,
     ["generative-investigation", "effective-control-verification", "stateful-invariant-analysis"]),
    ("hypothesis_hunter", "control_gap", "authentication_session", True,
     ["generative-investigation", "effective-control-verification", "stateful-invariant-analysis",
      "binary-evidence"]),
    ("red_team_analyst", "lead_red_preconditions", "authentication_session", True,
     ["generative-investigation", "stateful-invariant-analysis", "binary-evidence"]),
    ("red_team_analyst", "lead_red_stack", "memory_safety_native", True,
     ["generative-investigation", "binary-evidence"]),
    ("independent_verifier", "blind_verifier", "filesystem_resources", True,
     ["predicate-verification", "stateful-invariant-analysis", "binary-evidence"]),
], ids=["control", "stateful-control", "stateful-control-binary", "red-stateful-binary",
        "red-binary", "verifier-stateful-binary"])
def test_querying_attachment_preserves_supported_compositions(
    taxonomy, tmp_path, role, task, persona, binary, expected,
):
    from appsec_review.guidance import pin_bundle
    from appsec_review.jobs.job_inference_security_review.evidence_fulfillment import (
        EVIDENCE_QUERYING_SKILL_ID, attach_querying_skill_to_bundle,
    )
    from appsec_review.review.models import Role

    original = _compose(ROOT, taxonomy, role=role, task=task, persona=persona, binary_evidence=binary,
                        capability={"granted_tools": [], "max_queries": 4, "max_turns": 2})
    assert [item["id"] for item in _section(original, "procedures")["items"]] == expected
    attached = attach_querying_skill_to_bundle(ROOT, deepcopy(original), role=Role(role), task=task)
    items = _section(attached, "procedures")["items"]
    assert [item["id"] for item in items] == [*expected, EVIDENCE_QUERYING_SKILL_ID]
    assert items[:-1] == _section(original, "procedures")["items"]
    assert {name for name, sha in original["section_sha256"].items()
            if sha != attached["section_sha256"][name]} == {"procedures"}
    skill = load_runtime_skill(ROOT, EVIDENCE_QUERYING_SKILL_ID, job_id="job_inference_security_review",
                               fallback_to_package=False)
    assert items[-1] == {"id": skill.name, "path": skill.path, "text": skill.text,
                         "source_sha256": skill.sha256}
    assert verify_bundle(attached) == attached["sha256"] != original["sha256"]
    assert attach_querying_skill_to_bundle(
        ROOT, deepcopy(attached), role=Role(role), task=task,
    ) == attached
    prompt = render_prompt(attached)
    assert all(item["text"] in prompt for item in items)
    pinned = pin_bundle(tmp_path / "run", attached)
    assert json.loads((tmp_path / "run" / pinned["path"]).read_text()) == attached


@pytest.mark.parametrize("defect", ("missing", "unregistered", "denied"))
def test_querying_attachment_full_bundle_requires_registered_source(repo, taxonomy, defect):
    from appsec_review.jobs.job_inference_security_review.evidence_fulfillment import (
        EVIDENCE_QUERYING_SKILL_ID, attach_querying_skill_to_bundle,
    )
    from appsec_review.review.models import Role

    bundle = _compose(repo, taxonomy, task="control_gap", binary_evidence=True)
    original = deepcopy(bundle)
    if defect == "missing":
        (repo / "pipeline" / "skills" / EVIDENCE_QUERYING_SKILL_ID / "SKILL.md").unlink()
        error = "runtime skill file is unavailable"
    else:
        path = repo / "pipeline" / "guidance" / "registry.json"
        registry = json.loads(path.read_text())
        if defect == "unregistered":
            registry["runtime_skills"].pop(EVIDENCE_QUERYING_SKILL_ID)
            error = "runtime skill is not registered"
        else:
            registry["runtime_skills"][EVIDENCE_QUERYING_SKILL_ID]["jobs"] = ["job_poc_generation"]
            error = "is not allowed for job_inference_security_review"
        path.write_text(json.dumps(registry))
    with pytest.raises(GuidanceError, match=error):
        attach_querying_skill_to_bundle(repo, bundle, role=Role.HYPOTHESIS_HUNTER, task="control_gap")
    assert bundle == original


def test_querying_attachment_cannot_make_an_unwired_task_composable(taxonomy):
    with pytest.raises(GuidanceError, match="task control_gap is not assigned to role red_team_analyst"):
        _compose(ROOT, taxonomy, role="red_team_analyst", task="control_gap", binary_evidence=True)


def test_querying_attachment_source_tampering_is_refused_when_rendered_or_pinned(taxonomy, tmp_path):
    from appsec_review.guidance import pin_bundle
    from appsec_review.jobs.job_inference_security_review.evidence_fulfillment import (
        attach_querying_skill_to_bundle,
    )
    from appsec_review.review.models import Role

    bundle = _compose(ROOT, taxonomy, task="control_gap", persona="authentication_session",
                      binary_evidence=True)
    bundle = attach_querying_skill_to_bundle(
        ROOT, bundle, role=Role.HYPOTHESIS_HUNTER, task="control_gap",
    )
    section = _section(bundle, "procedures")
    section["items"][-1]["text"] += "\nModified after selection."
    section["sha256"] = section_sha256(section)
    bundle["section_sha256"]["procedures"] = section["sha256"]
    bundle["sha256"] = bundle_sha256(bundle)
    with pytest.raises(IntegrityError, match="procedure source hash mismatch: evidence-and-graph-querying"):
        render_prompt(bundle)
    with pytest.raises(IntegrityError, match="procedure source hash mismatch: evidence-and-graph-querying"):
        pin_bundle(tmp_path / "run", bundle)


@pytest.mark.parametrize("over_budget", (False, True), ids=["configured", "over-budget"])
def test_querying_attachment_does_not_bypass_the_request_input_budget(taxonomy, over_budget):
    from appsec_review.config import load_config
    from appsec_review.inference.errors import ExecutionLimit, ModelTokenCapExceeded
    from appsec_review.inference.execution import Execution
    from appsec_review.inference.request import ModelResult, ReviewModelRequest
    from appsec_review.jobs.job_inference_security_review.evidence_fulfillment import (
        attach_querying_skill_to_bundle,
    )
    from appsec_review.review.models import Role

    bundle = _compose(ROOT, taxonomy, task="control_gap", persona="authentication_session",
                      binary_evidence=True, capability={"granted_tools": []})
    bundle = attach_querying_skill_to_bundle(
        ROOT, bundle, role=Role.HYPOTHESIS_HUNTER, task="control_gap",
    )
    profile = load_config(ROOT / "appsec-review.toml").job(
        "job_inference_security_review",
    ).typed_settings.profile_for(Role.HYPOTHESIS_HUNTER)
    request = ReviewModelRequest(
        schema="appsec-review/worker-turn/1", role="hypothesis_hunter", persona="authentication_session",
        stack_profile="cpp_rpc_service", guidance_bundle_sha256=bundle["sha256"],
        guidance_text=render_prompt(bundle), task_input={}, transcript=(), provider=profile.provider,
        model=profile.model, reasoning=profile.reasoning,
        max_input_tokens=1 if over_budget else profile.max_input_tokens,
        max_output_tokens=profile.max_output_tokens,
    )

    def inert_transport(received, *, timeout_seconds):
        assert received == request
        return ModelResult(proposal={"fixture": "no model executed"}, input_tokens=100, output_tokens=5)

    if over_budget:
        byte_capped = Execution(timeout_seconds=10, max_calls=1, max_request_bytes=64)
        with pytest.raises(ExecutionLimit, match="input_byte_bound"):
            byte_capped.call(lambda *_a, **_kw: pytest.fail("explicit max_request_bytes must block pre-dispatch"),
                             request, timeout_seconds=10)
        assert byte_capped.calls == 0
        token_capped = Execution(timeout_seconds=10, max_calls=1)
        with pytest.raises(ModelTokenCapExceeded) as caught:
            token_capped.call(inert_transport, request, timeout_seconds=10)
        assert caught.value.dimension == "input" and caught.value.cap == 1
    else:
        execution = Execution(timeout_seconds=10, max_calls=1)
        assert execution.call(inert_transport, request, timeout_seconds=10).proposal == {
            "fixture": "no model executed",
        }
        assert execution.calls == 1
