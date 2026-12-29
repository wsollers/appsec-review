from __future__ import annotations

import copy
from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from appsec_review.config import PlanningFeedbackSettings
from appsec_review.inference import ModelResult
from appsec_review.inference.errors import ExecutionContractError, PromptLimitExceeded
from appsec_review.jobs.build_discovery import (
    build_recipe_inference_policy, descriptor_package, discover_build_units,
)
from appsec_review.jobs.job_target_analysis_plan import build_job
from appsec_review.jobs.job_target_analysis_plan.job import _verify_source_topology
from appsec_review.jobs.job_target_analysis_plan.planning import (
    PROPOSAL_SCHEMA,
    ambiguity_reasons,
    bounded_feedback,
    deterministic_plan,
    feedback_request,
    prepare_feedback_request,
    summarize_catalog,
    validate_plan,
)
from appsec_review.storage import canonical_json


ROOT = Path(__file__).resolve().parents[3]


def _catalog(count=14, padding=8000):
    texts = {}
    for index in range(count):
        size = padding if isinstance(padding, int) else padding[index]
        texts[f"node-{index:02d}/package.json"] = json.dumps({
            "name": f"synthetic-{index}", "scripts": {"build": "synthetic-compiler"},
            "description": ("x " * ((size + 1) // 2))[:size],
        })
    files = [{"path": path, "sha256": hashlib.sha256(text.encode()).hexdigest(),
              "size_bytes": len(text.encode()), "language": "JSON"} for path, text in texts.items()]
    units = discover_build_units(files)
    assert len(units) == count
    for unit in units:
        unit["descriptor_package"] = {"documents": [
            {"path": item["path"], "sha256": item["sha256"], "content": texts[item["path"]]}
            for item in files if str(Path(item["path"]).parent) == unit["root"]],
            "bounds": {}, "gaps": []}
    return {
        "source_fingerprint": "synthetic-byte-partitions", "catalog_handoff_sha256": "c" * 64,
        "files": files, "components": [], "projects": [], "build_files": [],
        "build_units": units, "gaps": [], "accepted_artifacts": [], "compile_databases": [],
    }


def _resolve(tmp_path, catalog, *, limits=None, max_input_tokens=200000, abstain=False,
             enabled=True, custom_infer="default", target_root=None, repository_root=None,
             summary=None):
    limits = limits or replace(PlanningFeedbackSettings(), max_request_bytes=131_072, units_per_scope=16)
    if summary is None:
        summary = summarize_catalog(catalog, max_items=2000, max_bytes=524288, sample_per_prefix=20)
    plan = deterministic_plan(catalog, summary)
    plan["build_environment"] = {
        "schema": "appsec-review/build-environment-availability/1",
        "workflow": "standalone",
        "expected_producer": None,
        "mode": "NOT_RUN",
        "reference": None,
        "reason": "trusted standalone launch does not schedule the producer",
        "availability": "ABSENT",
        "artifact": None,
        "evidence": None,
    }
    from appsec_review.jobs.job_target_analysis_plan.job import _publish_build_graph
    _publish_build_graph(plan)
    outputs = {
        "catalog_summary.load_accepted_catalog": {"catalog": catalog},
        "catalog_summary.summarize_components": {"summary": summary},
        "analysis_decisions.apply_deterministic_rules": {
            "plan": plan, "ambiguities": ambiguity_reasons(summary)},
    }
    requests = []

    def default_infer(request, *, timeout_seconds):
        requests.append(request)
        assert timeout_seconds > 0
        assert len(canonical_json(asdict(request))) <= min(limits.max_request_bytes, max_input_tokens * 4)
        if abstain:
            return ModelResult({"schema": PROPOSAL_SCHEMA, "action": "final", "component_proposals": [],
                                "build_recipes": [], "hints": [], "abstentions": [
                                    {"build_unit_id": unit_id, "reason": "inert synthetic abstention"}
                                    for unit_id in request.allowed_build_units]})
        recipes = [{
            "schema": "appsec-review/build-recipe/1", "build_unit_id": unit["build_unit_id"],
            "image_profile": "node", "source_dir": unit["root"], "build_dir": unit["root"] + "/build",
            "system_packages": [], "environment": {},
            "dependency_files": [item["path"] for item in unit["markers"]],
            "configure_commands": [], "build_commands": [["npm", "run", "build"]],
            "expected_outputs": [unit["root"] + "/build"], "network_required": True,
            "reason": "inert synthetic descriptor-backed recipe",
        } for unit in request.summary["build_units"]]
        return ModelResult({"schema": PROPOSAL_SCHEMA, "action": "final", "component_proposals": [],
                            "build_recipes": recipes, "hints": [], "abstentions": []})

    infer_fn = default_infer if custom_infer == "default" else custom_infer
    job = build_job(infer=infer_fn)
    job_ns = SimpleNamespace(
        config=SimpleNamespace(settings={"feedback": asdict(limits), "model": {
            "enabled": enabled, "provider": "offline-scripted", "model": "synthetic/1", "reasoning": "low",
            "max_input_tokens": max_input_tokens, "max_output_tokens": 64000,
            "retries": 1, "timeout_seconds": 300, "workers": 2}}),
        tools=SimpleNamespace(enable_swift=False), repository_root=repository_root or ROOT, run_root=tmp_path,
        attempt_root=tmp_path / "jobs/job_target_analysis_plan/default/attempt_0001",
        run_id="synthetic-byte-partitions", attempt_id="attempt_0001", target_root=target_root,
    )
    unit = SimpleNamespace(
        unit_id="analysis_decisions.resolve_ambiguity", output=outputs.__getitem__,
        job=job_ns,
    )
    result = next(item for item in job.units if item.unit_id == unit.unit_id).handler(unit)
    validate_plan(result["plan"], catalog)
    _verify_source_topology(canonical_json(result["plan"]))
    return result, requests


def _combined_request(requests):
    units = sorted((unit for request in requests for unit in request.summary["build_units"]),
                   key=lambda unit: unit["build_unit_id"])
    return replace(requests[0], summary={**requests[0].summary, "build_units": units},
                   allowed_build_units=tuple(unit["build_unit_id"] for unit in units),
                   allowed_paths=tuple(sorted({path for request in requests for path in request.allowed_paths})))


def test_item_trim_preserves_descriptors_and_accounts_for_every_retained_unit():
    catalog = _catalog(2, padding=0)
    original = copy.deepcopy(catalog)
    summary = summarize_catalog(catalog, max_items=2, max_bytes=524288, sample_per_prefix=1)
    assert summary["build_units"] == catalog["build_units"]
    assert summary["bounds"]["items_emitted"] == 2
    assert summary["bounds"]["actual_bytes"] == len(canonical_json(summary))
    assert summary["bounds"]["truncated"] is True
    assert catalog == original
    with pytest.raises(ValueError, match="summary item budget"):
        summarize_catalog(catalog, max_items=1, max_bytes=524288, sample_per_prefix=1)


def test_fitting_summary_has_exact_accounting_without_false_truncation():
    catalog = _catalog(1, padding=0)
    summary = summarize_catalog(catalog, max_items=4, max_bytes=524288, sample_per_prefix=1)
    assert summary["bounds"]["truncated"] is False
    assert summary["bounds"]["items_emitted"] == 4
    assert summary["bounds"]["actual_bytes"] == len(canonical_json(summary))
    bounded = summarize_catalog(catalog, max_items=4, max_bytes=len(canonical_json(summary)),
                                sample_per_prefix=1)
    assert bounded["build_units"] == catalog["build_units"]
    assert bounded["bounds"]["truncated"] is False
    assert bounded["bounds"]["actual_bytes"] == len(canonical_json(bounded))


def test_byte_trimmed_descriptor_is_retrievable_in_real_planning_feedback(tmp_path):
    catalog = _catalog(1, padding=0)
    text = json.dumps({"compilerOptions": {"target": "ES2020"}, "description": "x " * 2000})
    document = {"path": "node-00/tsconfig.json", "sha256": hashlib.sha256(text.encode()).hexdigest(),
                "content": text}
    catalog["build_units"][0]["descriptor_package"]["documents"].append(document)
    catalog["files"].append({"path": document["path"], "sha256": document["sha256"],
                             "size_bytes": len(text.encode()), "language": "JSON"})
    original = copy.deepcopy(catalog)
    target = tmp_path / "target"
    (target / "node-00").mkdir(parents=True)
    (target / document["path"]).write_text(text, encoding="utf-8")
    summary = summarize_catalog(catalog, max_items=20, max_bytes=1800, sample_per_prefix=2)
    assert all(item["path"] != document["path"] for unit in summary["build_units"]
               for item in unit["descriptor_package"]["documents"])
    calls = []

    def infer(request, **_kwargs):
        calls.append(request)
        if len(calls) == 1:
            assert document["path"] in request.allowed_paths
            assert {k: document[k] for k in ("path", "sha256")} | {
                "size_bytes": len(text.encode())} in request.summary["evidence_inventory"]
            return ModelResult({"schema": PROPOSAL_SCHEMA, "action": "need_evidence", "requests": [{
                "path": document["path"], "sha256": document["sha256"], "reason": "accepted compiler options"}]})
        assert request.summary["evidence"] == [document]
        return ModelResult({"schema": PROPOSAL_SCHEMA, "action": "final", "component_proposals": [],
                            "hints": [], "build_recipes": [], "abstentions": [{
                                "build_unit_id": request.allowed_build_units[0], "reason": "no compiler proof"}]})

    result, _ = _resolve(tmp_path / "run", catalog, summary=summary, custom_infer=infer,
                         max_input_tokens=32000, target_root=target)
    assert result["model_calls"] == 2
    assert result["plan"]["planning_evidence"] == [document]
    assert catalog == original


def test_command_policy_reads_the_catalog_descriptor_that_a_bounded_summary_omits(tmp_path):
    catalog = _catalog(1, padding=8000)
    summary = summarize_catalog(catalog, max_items=20, max_bytes=3000, sample_per_prefix=2)
    assert summary["build_units"][0]["descriptor_package"]["documents"] == []
    _, requests = _resolve(tmp_path, catalog, summary=summary)
    policy = requests[0].summary["build_units"][0]["command_policy"]
    assert "descriptor_build_command" in policy
    assert policy == build_recipe_inference_policy(catalog["build_units"][0])


def test_nested_node_rejection_preserves_descriptor_backed_command_normalization(tmp_path):
    catalog = _catalog(1, padding=0)
    calls = []

    def infer(request, **_kwargs):
        calls.append(request)
        unit = request.summary["build_units"][0]
        if len(calls) == 2:
            assert request.repair_errors and request.prior_response is not None
        return ModelResult({"schema": PROPOSAL_SCHEMA, "action": "final", "component_proposals": [],
            "hints": [], "abstentions": [], "build_recipes": [{
                "schema": "appsec-review/build-recipe/1", "build_unit_id": unit["build_unit_id"],
                "image_profile": "node", "source_dir": unit["root"], "build_dir": unit["root"] + "/build",
                "system_packages": [], "environment": {},
                "dependency_files": None if len(calls) == 1 else [item["path"] for item in unit["markers"]],
                "configure_commands": [], "build_commands": [],
                "expected_outputs": [unit["root"] + "/build"], "network_required": False,
                "reason": "accepted package build script",
            }]})

    result, _ = _resolve(tmp_path, catalog, custom_infer=infer, max_input_tokens=32000)
    assert result["model_calls"] == 2 and result["gaps"] == []
    action = result["plan"]["build_topology"]["build_actions"][0]
    assert action["recipe"]["build_commands"] == [["npm", "run", "build"]]
    assert action["executable"] is False


def _external_descriptor_inputs(tmp_path, kind="ancestor"):
    from tests.unit.job_target_analysis_plan.test_feedback import _inputs

    external = "tsconfig.json" if kind == "ancestor" else "shared/Shared.csproj"
    texts = {
        "other/package.json": '{"scripts":{"build":"tsc"}}',
        "other/tsconfig.json": '{"compilerOptions":{"strict":true}}',
        "unrelated.txt": "unrelated catalogued evidence",
    }
    if kind == "ancestor":
        texts["nested/package.json"] = '{"scripts":{"build":"tsc"}}'
        texts[external] = json.dumps({"compilerOptions": {"strict": True}, "padding": "x " * 2000})
        selected_root = "nested"
    else:
        texts["solution/App.sln"] = (
            'Project("{11111111-1111-1111-1111-111111111111}") = "Shared", '
            '"../shared/Shared.csproj", "{22222222-2222-2222-2222-222222222222}"\nEndProject\n')
        texts[external] = '<Project Sdk="Microsoft.NET.Sdk"><!--' + "x " * 2000 + "--></Project>"
        selected_root = "solution"
    target = tmp_path / "target"
    files = []
    for path, text in sorted(texts.items()):
        file = target / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(text, encoding="utf-8")
        files.append({"path": path, "sha256": hashlib.sha256(text.encode()).hexdigest(),
                      "size_bytes": len(text.encode())})
    units = discover_build_units(files, read_text=texts.get)
    for unit in units:
        unit["descriptor_package"] = descriptor_package(target, unit, files)
    selected = next(unit for unit in units if unit["root"] == selected_root)
    document = next(item for item in selected["descriptor_package"]["documents"] if item["path"] == external)
    base, request, _, _ = _inputs()
    catalog = {**base, "files": files, "build_units": units}
    scoped = {**catalog, "build_units": [selected]}
    full = summarize_catalog(scoped, max_items=2000, max_bytes=524288, sample_per_prefix=20)
    summary = summarize_catalog(scoped, max_items=2000,
                                max_bytes=len(canonical_json(full)) - len(document["content"].encode()) // 2,
                                sample_per_prefix=20)
    assert all(item["path"] != external for unit in summary["build_units"]
               for item in unit["descriptor_package"]["documents"])
    request = replace(request, summary=summary, allowed_build_units=(selected["build_unit_id"],),
                      allowed_build_systems=(selected["build_system"],),
                      allowed_image_profiles=(selected["family"],),
                      allowed_paths=tuple(item["path"] for item in selected["markers"]))
    return catalog, scoped, request, summary, target, document


@pytest.mark.parametrize("kind", ["ancestor", "sibling"], ids=["ancestor", "sibling"])
def test_trimmed_external_descriptor_reaches_actual_scoped_feedback(tmp_path, kind):
    from appsec_review.guidance.compose import render_prompt, verify_bundle

    catalog, scoped, request, summary, target, document = _external_descriptor_inputs(tmp_path, kind)
    calls = []
    original = copy.deepcopy(catalog)
    run_root = tmp_path / "run"

    def infer(current, **_kwargs):
        calls.append(current)
        if len(calls) == 1:
            assert document["path"] in current.allowed_paths
            assert {"path": document["path"], "sha256": document["sha256"],
                    "size_bytes": len(document["content"].encode())} in current.summary["evidence_inventory"]
            assert not {"unrelated.txt", "other/tsconfig.json"} & set(current.allowed_paths)
            assert current.summary["evidence_inventory_omitted"] == 0
            digest = current.summary["guidance_bundle_sha256"]
            bundle = json.loads((run_root / "data/guidance" / digest / "bundle.json").read_bytes())
            assert verify_bundle(bundle) == digest and render_prompt(bundle) == current.guidance
            assert "exact descriptor documents already accepted" in current.guidance
            return ModelResult({"schema": PROPOSAL_SCHEMA, "action": "need_evidence", "requests": [{
                "path": document["path"], "sha256": document["sha256"], "reason": "accepted descriptor context"}]})
        assert current.summary["evidence"] == [document]
        return ModelResult({"schema": PROPOSAL_SCHEMA, "action": "final", "component_proposals": [],
                            "build_recipes": [], "hints": [], "abstentions": [{
                                "build_unit_id": current.allowed_build_units[0], "reason": "no build recipe proof"}]})

    result, _ = _resolve(run_root, scoped, summary=summary, custom_infer=infer,
                         max_input_tokens=32000, target_root=target)
    assert result["model_calls"] == 2 and result["plan"]["planning_evidence"] == [document]
    assert catalog == original
    bounded = feedback_request(request, catalog, replace(PlanningFeedbackSettings(), max_request_bytes=1024))
    assert bounded.summary["evidence_inventory"] == []
    captured = {item["path"] for unit in summary["build_units"]
                for item in unit["descriptor_package"]["documents"]}
    assert bounded.summary["evidence_inventory_omitted"] == len(
        {document["path"], *request.allowed_paths} - captured)


@pytest.mark.parametrize("case", ["unrelated", "wrong-unit", "wrong-hash", "missing-grant"],
                         ids=["unrelated", "wrong-unit", "wrong-hash", "missing-grant"])
def test_external_evidence_scope_requires_selected_descriptor_identity_and_grant(tmp_path, case):
    from appsec_review.storage.shared import safe_path

    catalog, _scoped, request, _summary, target, document = _external_descriptor_inputs(tmp_path)
    limits = replace(PlanningFeedbackSettings(), max_calls=1)
    offered = feedback_request(request, catalog, limits)
    inventory_paths = {item["path"] for item in offered.summary["evidence_inventory"]}
    assert document["path"] in inventory_paths
    assert not {"unrelated.txt", "other/tsconfig.json"} & inventory_paths
    path = {"unrelated": "unrelated.txt", "wrong-unit": "other/tsconfig.json"}.get(case, document["path"])
    identity = next(item for item in catalog["files"] if item["path"] == path)
    paths = set(offered.allowed_paths)
    if case == "missing-grant":
        paths.remove(path)
    else:
        paths.add(path)
    offered = replace(offered, allowed_paths=tuple(sorted(paths)))
    reads = []

    def read(item, bound):
        reads.append(item["path"])
        with safe_path(target, item["path"]).open("rb") as stream:
            return stream.read(bound + 1)

    result = bounded_feedback(
        lambda *_a, **_kw: ModelResult({"schema": PROPOSAL_SCHEMA, "action": "need_evidence",
            "requests": [{"path": path, "sha256": "0" * 64 if case == "wrong-hash" else identity["sha256"],
                          "reason": "bounded negative"}]}),
        offered, catalog=catalog, limits=limits, read_document=read,
        cache_root=tmp_path / "cache", identity={})
    assert result["status"] == "BUDGET_EXCEEDED" and result["calls"] == 1
    assert result["errors"] == ["evidence_identity_or_scope_rejected"]
    assert result["documents"] == [] and reads == []


@pytest.mark.parametrize("case", ["bytes", "symlink"], ids=["changed-bytes", "escaped-symlink"])
def test_external_descriptor_actual_read_keeps_hash_and_target_custody_checks(tmp_path, case):
    _catalog, scoped, _request, summary, target, document = _external_descriptor_inputs(tmp_path)
    path = target / document["path"]
    if case == "bytes":
        path.write_text(document["content"] + "\n", encoding="utf-8")
        message = "requested evidence source identity changed"
    else:
        external = tmp_path / "not-target.json"
        external.write_text(document["content"], encoding="utf-8")
        path.unlink()
        path.symlink_to(external)
        message = "symlink|outside|escape"

    def infer(request, **_kwargs):
        assert document["path"] in request.allowed_paths
        return ModelResult({"schema": PROPOSAL_SCHEMA, "action": "need_evidence", "requests": [{
            "path": document["path"], "sha256": document["sha256"], "reason": "accepted descriptor context"}]})

    with pytest.raises(ValueError, match=message):
        _resolve(tmp_path / "run", scoped, summary=summary, custom_infer=infer,
                 max_input_tokens=32000, target_root=target)


def test_external_descriptor_inventory_rejects_conflicting_accepted_identity(tmp_path):
    catalog, _scoped, request, _summary, _target, document = _external_descriptor_inputs(tmp_path)
    document["sha256"] = "0" * 64
    with pytest.raises(ValueError, match="accepted descriptor does not resolve its catalog inventory identity"):
        feedback_request(request, catalog, PlanningFeedbackSettings())


def test_feedback_cache_cannot_promote_an_unrelated_out_of_root_catalog_file(tmp_path):
    from tests.unit.job_target_analysis_plan.test_feedback import _inputs

    catalog, request, final, _texts = _inputs()
    text = "unrelated catalog evidence"
    document = {"path": "outside.txt", "sha256": hashlib.sha256(text.encode()).hexdigest(), "content": text}
    catalog["files"].append({"path": document["path"], "sha256": document["sha256"],
                             "size_bytes": len(text.encode())})
    request = replace(request, allowed_paths=(*request.allowed_paths, document["path"]))
    kwargs = {"catalog": catalog, "limits": PlanningFeedbackSettings(),
              "read_document": None, "cache_root": tmp_path / "cache", "identity": {}}
    accepted = bounded_feedback(lambda *_a, **_kw: ModelResult(final), request, **kwargs)
    assert accepted["status"] == "ACCEPTED"
    path = tmp_path / "cache" / (accepted["cache_key"] + ".json")
    cached = json.loads(path.read_bytes())
    cached["documents"] = [document]
    path.write_bytes(canonical_json(cached))
    with pytest.raises(ValueError, match="complete validated final"):
        bounded_feedback(lambda *_a, **_kw: pytest.fail("invalid cache must not invoke a model"),
                         request, **kwargs)


def test_initial_byte_overflow_partitions_before_any_model_call_without_losing_units(tmp_path, record_property):
    catalog = _catalog()
    original = copy.deepcopy(catalog)
    result, requests = _resolve(tmp_path, catalog)
    assert result["validation_rejections"] == 0, (result["gaps"], result["model_calls"])
    assert result["gaps"] == []
    assert result["plan"]["model"]["status"] == "ACCEPTED"
    assert len(requests) > 1
    assert result["model_calls"] == len(requests)
    combined = _combined_request(requests)
    before_bytes = len(prepare_feedback_request(combined)[1])
    assert before_bytes > 131072
    before = bounded_feedback(
        lambda *_a, **_kw: pytest.fail("overlarge initial scope must not call a model"),
        combined, catalog=catalog,
        limits=replace(PlanningFeedbackSettings(), max_request_bytes=131_072), read_document=None,
        cache_root=tmp_path / "unsplit-cache", identity={"synthetic": "original-count-only-partition"})
    assert before["calls"] == before["metrics"]["request_bytes"] == 0
    assert before["status"] == "BUDGET_EXCEEDED"
    assert before["errors"] == ["feedback_request_byte_bound"]
    record_property("before_bytes", before_bytes)
    record_property("after_bytes", json.dumps(sorted(len(prepare_feedback_request(request)[1])
                                                   for request in requests)))
    record_property("after_scope_units", json.dumps(sorted(len(request.allowed_build_units) for request in requests)))
    ids = [unit_id for request in requests for unit_id in request.allowed_build_units]
    assert sorted(ids) == sorted(unit["build_unit_id"] for unit in catalog["build_units"])
    assert len(ids) == len(set(ids)) == 14
    for request in requests:
        units = request.summary["build_units"]
        assert len(units) <= 16
        assert request.allowed_build_systems == ("node",)
        assert request.allowed_image_profiles == ("node",)
        assert request.allowed_components == request.allowed_scanners == ()
        assert set(request.allowed_paths) == {
            document["path"] for unit in units for document in unit["descriptor_package"]["documents"]}
        for unit in units:
            accepted = next(item for item in original["build_units"]
                            if item["build_unit_id"] == unit["build_unit_id"])
            assert unit["descriptor_package"] == accepted["descriptor_package"]
    assert catalog == original
    actions = result["plan"]["build_topology"]["build_actions"]
    assert len(actions) == 14
    assert all(action["recipe"] is not None and action["executable"] is False for action in actions)


@pytest.mark.parametrize("count,units_per_scope,expected", [(3, 16, [3]), (17, 16, [1, 16]), (5, 2, [1, 2, 2])])
def test_count_bound_and_fitting_scopes_remain_unchanged(tmp_path, count, units_per_scope, expected):
    catalog = _catalog(count, padding=0)
    result, requests = _resolve(tmp_path, catalog, limits=replace(
        PlanningFeedbackSettings(), units_per_scope=units_per_scope))
    assert sorted(len(request.allowed_build_units) for request in requests) == expected
    assert result["gaps"] == [] and result["validation_rejections"] == 0
    assert sorted(unit_id for request in requests for unit_id in request.allowed_build_units) == sorted(
        unit["build_unit_id"] for unit in catalog["build_units"])


def test_token_byte_bound_partitions_even_when_configured_bytes_would_fit(tmp_path):
    catalog = _catalog(4, padding=17000)
    result, requests = _resolve(tmp_path, catalog, max_input_tokens=20000)
    assert 80000 < len(prepare_feedback_request(_combined_request(requests))[1]) <= 131072
    assert len(requests) == 2 and result["gaps"] == []
    assert all(len(prepare_feedback_request(request)[1]) <= 80000 for request in requests)


def test_scope_cap_counts_byte_partitions_without_dropping_unresolved_actions(tmp_path):
    catalog = _catalog()
    result, requests = _resolve(tmp_path, catalog,
                                limits=replace(PlanningFeedbackSettings(), max_request_bytes=131_072, max_scopes=1))
    assert len(requests) == len(result["plan"]["feedback"]) == result["model_calls"] == 1
    assert result["gaps"] == ["feedback_scope_bound: 1 deterministic partitions were not inferred"]
    assert result["plan"]["model"]["status"] == "PARTIAL"
    assert requests[0].allowed_build_units == tuple(sorted(unit["build_unit_id"]
                                                         for unit in catalog["build_units"])[:7])
    actions = result["plan"]["build_topology"]["build_actions"]
    assert len(actions) == 14
    assert {action["build_unit_id"] for action in actions if action["recipe"] is not None} == set(
        requests[0].allowed_build_units)
    assert all(action["requires_inference"] and action["executable"] is False
               for action in actions if action["recipe"] is None)


def test_oversized_single_unit_sheds_detail_and_is_planned_with_its_neighbors(tmp_path):
    catalog = _catalog(3, padding=(140000, 0, 0))
    original = copy.deepcopy(catalog)
    result, requests = _resolve(tmp_path, catalog)
    assert len(requests) == result["model_calls"] == 2
    assert [value["status"] for value in result["plan"]["feedback"]] == ["ACCEPTED", "ACCEPTED"]
    assert result["plan"]["contradictions"] == [] and result["gaps"] == []
    trimmed = next(unit for request in requests for unit in request.summary["build_units"]
                   if unit["root"] == "node-00")
    assert trimmed["detail_omitted"]["documents"] == 1
    assert trimmed["detail_omitted"]["document_bytes"] > 140000
    request = next(request for request in requests if len(request.allowed_build_units) == 1)
    assert "node-00/package.json" in {item["path"] for item in request.summary["evidence_inventory"]}
    actions = result["plan"]["build_topology"]["build_actions"]
    assert len(actions) == 3 and all(action["recipe"] is not None for action in actions)
    assert catalog == original


def _abstain(request):
    return ModelResult({"schema": PROPOSAL_SCHEMA, "action": "final", "component_proposals": [],
                        "build_recipes": [], "hints": [], "abstentions": [
                            {"build_unit_id": unit_id, "reason": "inert synthetic abstention"}
                            for unit_id in request.allowed_build_units]})


def test_provider_prompt_limit_shrinks_the_request_and_retries(tmp_path):
    sizes = []

    def infer(request, *, timeout_seconds):
        sizes.append(len(canonical_json(asdict(request))))
        if sizes[-1] > 60000:
            raise PromptLimitExceeded(tokens=sizes[-1] // 2, cap=30000)
        return _abstain(request)

    result, _ = _resolve(tmp_path, _catalog(1, padding=90000), custom_infer=infer)
    assert len(sizes) == result["model_calls"] == 2
    assert sizes[0] > 60000 >= sizes[1]
    assert not any("model_token_cap" in gap for gap in result["gaps"])


def test_provider_prompt_limit_that_never_fits_is_a_bounded_gap(tmp_path):
    calls = []

    def infer(request, *, timeout_seconds):
        calls.append(request)
        raise PromptLimitExceeded(tokens=300000, cap=256000)

    result, _ = _resolve(tmp_path, _catalog(1, padding=90000), custom_infer=infer)
    assert 1 <= len(calls) <= 4
    assert result["plan"]["feedback"][0]["status"] == "BUDGET_EXCEEDED"
    assert any("model_token_cap" in gap and "300000 of 256000" in gap for gap in result["gaps"])


def test_one_failed_group_does_not_discard_the_other_groups(tmp_path):
    def infer(request, *, timeout_seconds):
        if len(request.allowed_build_units) == 1:
            raise ExecutionContractError("synthetic contract failure")
        return _abstain(request)

    result, _ = _resolve(tmp_path, _catalog(3, padding=(140000, 0, 0)), custom_infer=infer)
    failed, kept = result["plan"]["feedback"]
    assert failed["status"] == "PARTIAL" and kept["status"] != "BUDGET_EXCEEDED"
    assert kept["calls"] == 1 and kept["metrics"]["request_bytes"] > 0
    assert [gap for gap in result["gaps"] if gap.startswith("planning_group_failed: build-unit-")]


def test_partition_order_and_guidance_cache_identity_are_repeatable(tmp_path):
    catalog = _catalog()
    first, first_requests = _resolve(tmp_path, catalog)
    second, second_requests = _resolve(tmp_path, catalog)
    assert second_requests == [] and second["model_calls"] == 0
    assert all(value["cache_hit"] for value in second["plan"]["feedback"])
    assert [value["cache_key"] for value in second["plan"]["feedback"]] == [
        value["cache_key"] for value in first["plan"]["feedback"]]
    assert second["plan"]["build_topology"] == first["plan"]["build_topology"]
    reordered = copy.deepcopy(catalog)
    reordered["build_units"].reverse()
    reordered["files"].reverse()
    third, third_requests = _resolve(tmp_path / "reordered", reordered)
    assert sorted(request.allowed_build_units for request in third_requests) == sorted(
        request.allowed_build_units for request in first_requests)
    assert {request.summary["guidance_bundle_sha256"] for request in third_requests} == {
        request.summary["guidance_bundle_sha256"] for request in first_requests}
    for key, value in first["plan"]["build_topology"].items():
        actual = third["plan"]["build_topology"][key]
        if key in {"build_actions", "build_systems"}:
            assert sorted(actual, key=lambda item: item["build_unit_id"]) == sorted(
                value, key=lambda item: item["build_unit_id"])
        else:
            assert actual == value


def test_partition_sizing_uses_sanitized_bytes_and_preserves_additive_inventory(tmp_path):
    catalog = _catalog(2, padding=0)
    content = "API_TOKEN=" + "synthetic " * 16000
    document = {"path": "node-00/settings.env", "sha256": hashlib.sha256(content.encode()).hexdigest(),
                "content": content}
    unit = next(unit for unit in catalog["build_units"] if unit["root"] == "node-00")
    unit["descriptor_package"]["documents"].append(document)
    catalog["files"].append({"path": document["path"], "sha256": document["sha256"],
                             "size_bytes": len(content.encode())})
    extra = {"path": "node-01/note.txt", "sha256": hashlib.sha256(b"inert note").hexdigest(), "size_bytes": 10}
    catalog["files"].append(extra)
    original = copy.deepcopy(catalog)
    result, requests = _resolve(tmp_path, catalog)
    assert len(requests) == 1 and result["gaps"] == []
    request = requests[0]
    assert request.summary["evidence_inventory"] == [extra]
    assert request.summary["evidence_inventory_omitted"] == 0
    assert extra["path"] in request.allowed_paths
    received = next(unit for unit in request.summary["build_units"] if unit["root"] == "node-00")
    assert next(item["content"] for item in received["descriptor_package"]["documents"]
                if item["path"] == document["path"]) == "[REDACTED assignment]"
    assert catalog == original


def test_byte_splitting_retains_family_system_and_image_profile_boundaries(tmp_path):
    catalog = _catalog(2, padding=80000)
    texts = {
        "android/build.gradle": "plugins { id 'com.android.application' }\n",
        "jvm/build.gradle": "plugins { id 'java' }\n",
        "native/CMakeLists.txt": "project(control)\nadd_executable(control main.c)\n",
        "make/Makefile": "all:\n\ttrue\n",
    }
    files = [{"path": path, "sha256": hashlib.sha256(text.encode()).hexdigest(),
              "size_bytes": len(text.encode())} for path, text in texts.items()]
    units = discover_build_units(files)
    assert len(units) == 4
    for unit in units:
        unit["descriptor_package"] = {"documents": [
            {"path": item["path"], "sha256": item["sha256"], "content": texts[item["path"]]}
            for item in files if str(Path(item["path"]).parent) == unit["root"]],
            "bounds": {}, "gaps": []}
        if unit["root"] == "android":
            unit["descriptor_facts"] = {"kind": "android-gradle-application"}
    catalog["files"].extend(files)
    catalog["build_units"].extend(units)
    result, requests = _resolve(tmp_path, catalog, abstain=True)
    assert result["validation_rejections"] == 0
    assert len(requests) == 6
    keys = []
    for request in requests:
        keys.append((request.summary["build_units"][0]["family"], request.allowed_build_systems[0],
                     request.allowed_image_profiles[0]))
        assert all((unit["family"], unit["build_system"], unit["required_image_profile"]) == keys[-1]
                   for unit in request.summary["build_units"])
    assert sorted(keys) == [
        ("java", "gradle", "android"), ("java", "gradle", "java"),
        ("native", "cmake", "native"), ("native", "make", "native"),
        ("node", "node", "node"), ("node", "node", "node")]
    assert sorted(unit_id for request in requests for unit_id in request.allowed_build_units) == sorted(
        unit["build_unit_id"] for unit in catalog["build_units"])


def test_resolve_ambiguity_handles_not_needed_disabled_unavailable_failed_and_document_reads(tmp_path):
    # 1. No ambiguities -> NOT_NEEDED
    plain_catalog = {
        "source_fingerprint": "plain", "catalog_handoff_sha256": "c" * 64,
        "files": [{"path": "README.md", "sha256": "1" * 64, "size_bytes": 5, "language": "Markdown"}],
        "components": [{"component_id": "component:0001", "root": ".", "manifest": None}],
        "projects": [], "build_files": [], "build_units": [], "gaps": [],
        "accepted_artifacts": [], "compile_databases": [],
    }
    res_plain, _ = _resolve(tmp_path / "plain", plain_catalog)
    assert res_plain["plan"]["model"]["status"] == "NOT_NEEDED"

    # 2.Disabled model -> DISABLED + named gap
    cat_one = _catalog(1, padding=0)
    res_disabled, _ = _resolve(tmp_path / "disabled", cat_one, enabled=False)
    assert res_disabled["plan"]["model"]["status"] == "DISABLED"
    assert any("model is disabled" in g for g in res_disabled["gaps"])

    # 3. infer is None -> UNAVAILABLE + named gap
    res_unavail, _ = _resolve(tmp_path / "unavail", cat_one, custom_infer=None)
    assert res_unavail["plan"]["model"]["status"] == "UNAVAILABLE"
    assert any("model is unavailable" in g for g in res_unavail["gaps"])

    # 4. Ambiguity present (generated/vendor gap) + only Unity build units -> NOT_NEEDED
    unity_text = "scriptingBackend: 1\n"
    unity_file = {
        "path": "game/ProjectSettings/ProjectSettings.asset",
        "sha256": hashlib.sha256(unity_text.encode()).hexdigest(),
        "size_bytes": len(unity_text),
    }
    unity_unit = {
        "build_unit_id": "unity-1",
        "root": "game",
        "family": "dotnet",
        "build_system": "unity",
        "required_image_profile": "dotnet",
        "markers": [{"path": unity_file["path"], "sha256": unity_file["sha256"]}],
        "descriptor_package": {"documents": [{**unity_file, "content": unity_text}], "bounds": {}, "gaps": []},
    }
    unity_catalog = {
        "source_fingerprint": "unity", "catalog_handoff_sha256": "c" * 64,
        "files": [unity_file], "components": [], "projects": [], "build_files": [],
        "build_units": [unity_unit], "gaps": ["generated exclusion"],
        "accepted_artifacts": [], "compile_databases": [],
    }
    res_unity, _ = _resolve(tmp_path / "unity", unity_catalog)
    assert res_unity["plan"]["model"]["status"] == "NOT_NEEDED"

    # 5. All groups fail -> FAILED
    res_failed, _ = _resolve(
        tmp_path / "failed",
        cat_one,
        custom_infer=lambda *_a, **_kw: (_ for _ in ()).throw(TimeoutError("timeout")),
    )
    assert res_failed["plan"]["model"]["status"] == "FAILED"

    # 6. infer_group read_document: target_root=None raises ValueError; real target_root reads file bytes
    note_bytes = b"additive planning note\n"
    note_file = {"path": "node-00/note.txt", "sha256": hashlib.sha256(note_bytes).hexdigest(), "size_bytes": len(note_bytes)}
    cat_ev = _catalog(1, padding=0)
    cat_ev["files"].append(note_file)
    with pytest.raises(ValueError, match="planning evidence source custody is missing"):
        _resolve(
            tmp_path / "no-target",
            cat_ev,
            custom_infer=lambda _req, **_kw: ModelResult({
                "schema": PROPOSAL_SCHEMA,
                "action": "need_evidence",
                "requests": [{"path": note_file["path"], "sha256": note_file["sha256"], "reason": "read note"}],
            }),
            target_root=None,
        )

    target = tmp_path / "real-target"
    (target / "node-00").mkdir(parents=True)
    (target / "node-00/note.txt").write_bytes(note_bytes)
    seen = []

    def ev_infer(req, *, timeout_seconds):
        seen.append(req)
        if len(seen) == 1:
            return ModelResult({
                "schema": PROPOSAL_SCHEMA,
                "action": "need_evidence",
                "requests": [{"path": note_file["path"], "sha256": note_file["sha256"], "reason": "read note"}],
            })
        unit = req.summary["build_units"][0]
        return ModelResult({
            "schema": PROPOSAL_SCHEMA,
            "action": "final",
            "component_proposals": [],
            "build_recipes": [{
                "schema": "appsec-review/build-recipe/1",
                "build_unit_id": unit["build_unit_id"],
                "image_profile": "node",
                "source_dir": unit["root"],
                "build_dir": unit["root"] + "/build",
                "system_packages": [],
                "environment": {},
                "dependency_files": [m["path"] for m in unit["markers"]],
                "configure_commands": [],
                "build_commands": [["npm", "run", "build"]],
                "expected_outputs": [unit["root"] + "/build"],
                "network_required": True,
                "reason": "accepted after evidence read",
            }],
            "hints": [],
            "abstentions": [],
        })

    res_ev, _ = _resolve(tmp_path / "with-target", cat_ev, custom_infer=ev_infer, target_root=target)
    assert res_ev["plan"]["model"]["status"] == "ACCEPTED"
    assert res_ev["plan"]["planning_evidence"][0]["path"] == "node-00/note.txt"
