"""T-5169/T-5170: real planning readers/publication with inert source and an external Infer double."""
from dataclasses import replace
import json

import pytest

from appsec_review.inference import ModelResult
from appsec_review.jobs.bound_artifacts import artifact_ref, read_bound_json
from appsec_review.jobs.job_language_build import load_accepted_language_build
from appsec_review.jobs.job_language_build.native import _row
from appsec_review.jobs.job_poc_generation.buildctx import AcceptedBuilds, COMPILE_DATABASE_SCHEMA, MissingBuild
from appsec_review.jobs.job_remediation_planning import build_job
from appsec_review.runtime.artifacts import unlink_job_current_symlinks
from appsec_review.storage import atomic_json
from tests import remediation_support as support
from tests.handoff_fixture import write_fixture_handoff
from tests.unit.job_remediation_planning.test_coverage_edges import _ctx, _seed_planning, _write

BUILD = "job_language_build"
SOURCE = "native/src/parse.c"
MISSING_BUILD = f"run_owned_source_unavailable:{SOURCE}:no_native_build"
SOURCE_GAP = "source_location_unavailable:evrel-missing"


def _publish_build(env):
    manifest = _write(env.root, "workspace-manifest.json", {"files": env.manifest})
    commands = _write(env.root, "compile-commands.json", {
        "schema": COMPILE_DATABASE_SCHEMA,
        "rows": [_row("clang", "compiler", ["/usr/bin/clang", "-c", f"/workspace/{SOURCE}"],
                      env.workspace, ".", "inert-planning-fixture")],
    })
    receipt_set = _write(env.root, "language-build.json", {
        "schema": "appsec-review/language-build-handoff/2",
        "receipts": [{
            "family": "native", "build_unit_id": "build-unit-fixture", "build_system": "cmake",
            "root": ".", "fingerprint": "a" * 64, "terminal_status": "SUCCEEDED",
            "build_outcome": "built", "workspace": env.workspace.relative_to(env.root).as_posix(),
            "workspace_manifest": manifest, "protected_compile_commands": commands,
            "image": {"image_tag": "inert:fixture", "image_id": "sha256:" + "b" * 64, "user": "1:1"},
            "artifacts": [],
        }],
    })
    path = env.root / "data" / "jobs" / BUILD / "attempts" / "attempt_0001" / "handoff.json"
    reference = write_fixture_handoff(env.root, path, {
        "job_id": BUILD,
        "attempt_id": "attempt_0001",
        "outputs": {"acceptance.publish_handoff": {"artifact": receipt_set}},
    })
    return reference, receipt_set


def _context(env, job):
    attempt = env.root / "jobs" / job.job_id / "default" / "attempt_0001"
    attempt.mkdir(parents=True, exist_ok=True)
    return replace(
        _ctx(env.root, support.planning_settings()),
        attempt_id="attempt_0001",
        attempt_root=attempt,
        metadata_root=attempt,
        produces=job.produces,
        consumes=job.consumes,
    )


def _published(env, result):
    assert not result["failed_units"] and not result["skipped_units"], result
    published = result["outputs"]["acceptance.publish_handoff"]
    summary = read_bound_json(env.root, published["artifact"])
    assert summary["gaps"] == published["gaps"]
    assert published["item_count"] == len(summary["items"]) == 1
    return published, summary, summary["items"][0]


@pytest.mark.parametrize("available", [False, True], ids=["absent", "available-unsupplied"])
def test_optional_build_without_admitted_pin_publishes_gap_not_contract_violation(
        tmp_path, monkeypatch, available):
    env = _seed_planning(tmp_path, monkeypatch, candidate_count=1)
    if available:
        _publish_build(env)
        unlink_job_current_symlinks(env.root, BUILD)
        (env.root / "data" / "jobs" / BUILD / "latest.json").unlink(missing_ok=True)
    writer = support.Writer()
    job = build_job(infer=writer, core_factory=lambda *_: env.core, repository_root=support.ROOT)
    result = job.execute(_context(env, job))
    published, summary, row = _published(env, result)
    assert published["terminal_status"] == result["status"] == "COMPLETED_WITH_GAPS"
    assert row["status"] == "manual_design_required"
    assert row["gap_ids"] == [MISSING_BUILD, "remediation_planning:claim-1:manual_design_required"]
    assert summary["gaps"] == sorted(row["gap_ids"])
    plan = read_bound_json(env.root, row["plan"])
    context = read_bound_json(env.root, plan["provenance"]["source_context"])
    assert context["files"] == [] and context["gaps"] == plan["gaps"] == [MISSING_BUILD]
    assert plan["patch"] is None and plan["assurance"]["runtime_verified"] is False
    assert len(writer.requests) == 1
    assert writer.requests[0].task_input["task"]["source_files"] == []


def test_supplied_optional_build_uses_real_verified_source_and_records_read(tmp_path, monkeypatch):
    env = _seed_planning(tmp_path, monkeypatch, candidate_count=1)
    _publish_build(env)
    before = env.src_file.read_bytes()
    writer = support.Writer(retrieve=True)
    job = build_job(infer=writer, core_factory=lambda *_: env.core, repository_root=support.ROOT)
    result = job.execute(_context(env, job))
    published, summary, row = _published(env, result)
    assert published["terminal_status"] == result["status"] == "SUCCEEDED"
    assert row["status"] == "proposal_generated" and summary["gaps"] == row["gap_ids"] == []
    plan = read_bound_json(env.root, row["plan"])
    source = read_bound_json(env.root, plan["provenance"]["source_context"])["files"][0]
    assert source["path"] == SOURCE and source["sha256"] == env.src_sha
    assert source["text"].encode() == before and source["build"]["build_unit_id"] == "build-unit-fixture"
    assert source["relation_id"] == "evrel-1" and source["entity_id"] == "entity-1"
    assert read_bound_json(env.root, plan["patch"])["files"][0]["before_sha256"] == env.src_sha
    assert env.src_file.read_bytes() == before
    assert len(writer.requests) == 2 and writer.requests[1].transcript


@pytest.mark.parametrize("defect,message", [
    ("receipt-bytes", "artifact identity changed"),
    ("bad-schema", "schema is unsupported"),
    ("source-bytes", "accepted source bytes changed"),
])
def test_optional_does_not_hide_denied_foreign_or_tampered_builds(
        tmp_path, monkeypatch, defect, message):
    env = _seed_planning(tmp_path, monkeypatch, candidate_count=1)
    _reference, receipt_set = _publish_build(env)
    writer = support.Writer()
    job = build_job(infer=writer, core_factory=lambda *_: env.core, repository_root=support.ROOT)
    context = _context(env, job)
    if defect == "receipt-bytes":
        path = env.root / receipt_set["path"]
        path.write_bytes(path.read_bytes() + b"\n")
    elif defect == "bad-schema":
        path = env.root / receipt_set["path"]
        doc = json.loads(path.read_text(encoding="utf-8"))
        doc["schema"] = "wrong/1"
        atomic_json(path, doc)
        new_ref = artifact_ref(env.root, path)
        res_path = env.root / "jobs" / BUILD / "default" / "attempt_0001" / "result.json"
        res_doc = json.loads(res_path.read_text(encoding="utf-8"))
        res_doc["outputs"]["acceptance.publish_handoff"]["artifact"] = new_ref
        atomic_json(res_path, res_doc)
    else:
        env.src_file.write_bytes(b"changed source;\n")
    result = job.execute(context)
    assert result["failed_units"] == ["assess.propose"]
    assert result["skipped_units"] == ["acceptance.publish_handoff"]
    assert message in result["units"]["assess.propose"]["error"]["message"]
    assert "acceptance.publish_handoff" not in result["outputs"]
    assert writer.requests == []


def test_required_build_reader_still_records_missing_input_violation(tmp_path):
    run_dir = tmp_path / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    with pytest.raises(ValueError, match="accepted job_language_build handoff is required"):
        load_accepted_language_build(run_dir)
    with pytest.raises(MissingBuild):
        _ = AcceptedBuilds(run_dir).accepted


@pytest.mark.parametrize("outcome", ["invalid-output", "timeout", "invalid-patch", "proposal"])
def test_source_gaps_survive_writer_and_patch_failures_into_published_summary(tmp_path, monkeypatch, outcome):
    env = _seed_planning(tmp_path, monkeypatch, candidate_count=1)
    _publish_build(env)
    before = env.src_file.read_bytes()
    relations = [{"relation_id": "evrel-missing", "entity_id": "entity-missing"},
                 {"relation_id": "evrel-1", "entity_id": "entity-1"}]
    env.review_doc["packages"][0]["direct_evidence"] = [row["relation_id"] for row in relations]
    env.review_doc["inputs"]["projection"] = _write(
        env.root, "gapped-projection.json", {"relations": {"claim-1": relations}})
    find = env.core.find
    monkeypatch.setattr(env.core, "find", lambda *, identity, limit:
                        {"results": []} if identity == "entity-missing" else find(identity=identity, limit=limit))
    requests = []
    writer = support.Writer()

    def infer(request, *, timeout_seconds):
        requests.append(request)
        if outcome == "invalid-output":
            return ModelResult({"action": "final", "result": {}})
        if outcome == "timeout":
            raise TimeoutError("sensitive provider diagnostics must not be published")
        if outcome == "invalid-patch":
            patch = support.patch("native/src/other.c", env.src_sha, start=0)
            return ModelResult({"action": "final", "result": support.answer(["evrel-1"], patch)})
        return writer(request, timeout_seconds=timeout_seconds)

    job = build_job(infer=infer, core_factory=lambda *_: env.core, repository_root=support.ROOT)
    context = _context(env, job)
    result = job.execute(context)
    published, summary, row = _published(env, result)
    assert published["terminal_status"] == result["status"] == "COMPLETED_WITH_GAPS"
    expected_gaps = [SOURCE_GAP]
    if outcome == "proposal":
        assert row["status"] == "proposal_generated"
        plan = read_bound_json(env.root, row["plan"])
        assert plan["gaps"] == [SOURCE_GAP] and plan["assurance"]["runtime_verified"] is False
        assert read_bound_json(env.root, plan["patch"])["files"][0]["before_sha256"] == env.src_sha
    else:
        if outcome == "timeout":
            expected_gaps.append("remediation_planning:claim-1:incomplete_coverage:operational_deadline")
        expected_gaps.append("remediation_planning:claim-1:insufficient_evidence")
        assert row["status"] == "insufficient_evidence" and row["plan"] is None
        prefix = {"invalid-output": "invalid_output:", "timeout": "model_failure:TimeoutError",
                  "invalid-patch": "invalid_patch:"}[outcome]
        assert row["reason"].startswith(prefix) and len(row["reason"]) <= 200
        assert "sensitive provider diagnostics" not in row["reason"]
        assert not list(context.attempt_root.rglob("patch.json"))
    assert row["gap_ids"] == expected_gaps and summary["gaps"] == sorted(expected_gaps)
    assert len(requests) == (2 if outcome == "timeout" else 1)
    task = requests[0].task_input["task"]
    assert task["source_gaps"] == [SOURCE_GAP] and task["accepted_evidence"] == relations
    assert task["source_files"][0]["sha256"] == env.src_sha
    source_path, = context.attempt_root.rglob("source-context.json")
    source_context = json.loads(source_path.read_text())
    assert source_context["gaps"] == [SOURCE_GAP] and source_context["relations"] == relations
    assert source_context["finding"] == row["finding"]
    receipt_path, = context.attempt_root.rglob("writer-receipt.json")
    receipt = json.loads(receipt_path.read_text())
    assert receipt["status"] == ("failed" if outcome in {"invalid-output", "timeout"} else "answered")
    if outcome in {"invalid-output", "timeout"}:
        assert receipt["reason"] == row["reason"]
    assert env.src_file.read_bytes() == before


def test_a_path_the_patch_format_cannot_name_costs_only_its_own_finding(tmp_path, monkeypatch):
    env = _seed_planning(tmp_path, monkeypatch, candidate_count=2)
    spaced = "native/third party/parse.c"
    target = env.workspace / spaced
    target.parent.mkdir(parents=True)
    target.write_bytes(env.src_file.read_bytes())
    env.manifest[spaced] = env.src_sha
    _publish_build(env)
    find = env.core.find

    def located(*, identity, limit):
        found = find(identity=identity, limit=limit)
        if identity == "entity-1":
            found["results"][0]["location"]["path"] = spaced
        return found

    monkeypatch.setattr(env.core, "find", located)
    job = build_job(infer=support.Writer(), core_factory=lambda *_: env.core, repository_root=support.ROOT)
    result = job.execute(_context(env, job))
    assert not result["failed_units"], result
    first, second = read_bound_json(env.root, result["outputs"]["acceptance.publish_handoff"]["artifact"])["items"]
    assert f"source_path_unsupported:{spaced}" in first["gap_ids"] and first["status"] != "proposal_generated"
    assert second["status"] == "proposal_generated" and second["gap_ids"] == []


def test_parallel_candidates_preserve_optional_build_absence_and_source_gaps(
        tmp_path, monkeypatch):
    """RMP-02 & RMP-03 under parallel candidate planning (max_workers=4)."""
    # 1. Parallel RMP-02: optional native build absent across 3 concurrent candidates
    env_nobuild = _seed_planning(tmp_path / "parallel-nobuild", monkeypatch, candidate_count=3)
    writer_nb = support.Writer()
    job_nb = build_job(infer=writer_nb, core_factory=lambda *_: env_nobuild.core,
                       repository_root=support.ROOT, max_workers=4)
    res_nb = job_nb.execute(_context(env_nobuild, job_nb))
    assert not res_nb["failed_units"], res_nb
    pub_nb = res_nb["outputs"]["acceptance.publish_handoff"]
    assert pub_nb["terminal_status"] == "COMPLETED_WITH_GAPS"
    summary_nb = read_bound_json(env_nobuild.root, pub_nb["artifact"])
    assert len(summary_nb["items"]) == 3
    for idx, row in enumerate(summary_nb["items"], start=1):
        assert row["status"] == "manual_design_required"
        assert row["gap_ids"] == [MISSING_BUILD, f"remediation_planning:claim-{idx}:manual_design_required"]

    # 2. Parallel RMP-03: 4 concurrent candidates (proposal, invalid-output, timeout, invalid-patch)
    # all retain their individual source_location_unavailable gap in canonical 0..3 order.
    env_par = _seed_planning(tmp_path / "parallel-gaps", monkeypatch, candidate_count=4)
    _publish_build(env_par)
    rel_map = {}
    for idx, pkg in enumerate(env_par.review_doc["packages"], start=1):
        rels = [
            {"relation_id": f"evrel-missing-{idx}", "entity_id": "entity-missing"},
            {"relation_id": f"evrel-{idx}", "entity_id": f"entity-{idx}"},
        ]
        pkg["direct_evidence"] = [r["relation_id"] for r in rels]
        rel_map[pkg["claim_id"]] = rels
    env_par.review_doc["inputs"]["projection"] = _write(
        env_par.root, "parallel-gapped-projection.json", {"relations": rel_map}
    )
    orig_find = env_par.core.find
    monkeypatch.setattr(
        env_par.core,
        "find",
        lambda *, identity, limit=1: {"results": []} if identity == "entity-missing" else orig_find(identity=identity, limit=limit),
    )
    base_writer = support.Writer()

    def parallel_infer(request, *, timeout_seconds):
        cid = request.cell_id.split(":")[-1]
        if cid == "claim-1":
            return base_writer(request, timeout_seconds=timeout_seconds)
        if cid == "claim-2":
            return ModelResult({"action": "final", "result": {}})
        if cid == "claim-3":
            raise TimeoutError("parallel timeout")
        bad_patch = support.patch("native/src/other.c", env_par.src_sha, start=0)
        return ModelResult({"action": "final", "result": support.answer(["evrel-4"], bad_patch)})

    job_par = build_job(infer=parallel_infer, core_factory=lambda *_: env_par.core,
                        repository_root=support.ROOT, max_workers=4)
    res_par = job_par.execute(_context(env_par, job_par))
    assert not res_par["failed_units"], res_par
    pub_par = res_par["outputs"]["acceptance.publish_handoff"]
    summary_par = read_bound_json(env_par.root, pub_par["artifact"])
    assert [row["finding"]["claim_id"] for row in summary_par["items"]] == [
        "claim-1", "claim-2", "claim-3", "claim-4",
    ]
    assert [row["status"] for row in summary_par["items"]] == [
        "proposal_generated", "insufficient_evidence", "insufficient_evidence", "insufficient_evidence",
    ]
    for idx, row in enumerate(summary_par["items"], start=1):
        expected_src_gap = f"source_location_unavailable:evrel-missing-{idx}"
        assert expected_src_gap in row["gap_ids"]
        assert expected_src_gap in summary_par["gaps"]
