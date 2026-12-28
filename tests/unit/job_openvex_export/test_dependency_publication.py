from copy import deepcopy
from dataclasses import replace
import hashlib
import json
from types import SimpleNamespace

import pytest

from appsec_review.jobs.job_dependency_intelligence.job import build_job as dependency_job
from appsec_review.jobs.job_dependency_intelligence.reachability import (
    DependencyIntelligenceSettings, evaluate_sca_reachability,
)
from appsec_review.interchange import GapCode, producer_gap, validate_unit_output
from appsec_review.jobs.job_openvex_export import contracts as c, inputs
from appsec_review.jobs.job_openvex_export.dependencies import DEPENDENCY_JOB, dependency_projection
from appsec_review.runtime import UnitContext
from appsec_review.jobs.job_openvex_export.inputs import pinned_upstream_scope
from tests.openvex_input_support import AcceptedInputDisk
from tests.openvex_support import ROOT, enabled_settings
from tests.test_openvex_job_units import ExportUnits


def dependency(disk, *, include_reachability=True, source_fingerprint=None, document=None, gaps=()):
    advisory = {
        "advisory_id": "CVE-2026-12345", "cve_ids": ["CVE-2026-12345"],
        "package_name": "example", "package_version": "1.0", "purl": "pkg:pypi/example@1.0",
        "ecosystem": "pypi", "severity": "high", "direct": True, "match_sources": ["accepted-osv"],
        "affected_symbols": ["parse"], "affected_modules": ["example"], "reachability": "symbol_reachable",
        "ffi_mechanisms": [], "call_sites": [{"path": "source.py", "line": 3, "symbol": "parse"}],
        "dependency_ids": ["dep-1"],
    }
    unreachable = {**advisory, "advisory_id": "CVE-2026-12346", "cve_ids": ["CVE-2026-12346"],
                   "reachability": "unreachable_in_target", "call_sites": []}
    document = document if document is not None else {
        "schema": "appsec-review/sca-reachability/1",
        "source_fingerprint": source_fingerprint or disk.snapshot,
        "configured_osv_mode": "index", "osv_matching_mode": "index",
        "advisories": [advisory, unreachable],
        "telemetry": {"advisories_matched": 2, "osv_matching_mode": "index",
                      "symbol_reachable_count": 1, "ffi_boundary_matches": 0},
    }
    prefix = f"data/jobs/{DEPENDENCY_JOB}/attempts/attempt_0001"
    ref = disk.put(f"{prefix}/sca-reachability.json", document)
    discovery = disk.put(f"{prefix}/native-discovery.json", {"candidates": []})
    # Execute the real producer's publication unit, not its external acquisition/inference stages.
    outputs = {
        "inputs.load_accepted": {
            "upstream_handoffs": {},
            "unity_inventory_artifact": disk.put(f"{prefix}/unity.json", {"packages": []}),
        },
        "resolution.detect_dependencies": {"native_discovery": discovery},
        "resolution.curate_components": {"artifact": disk.put(f"{prefix}/curation.json", {})},
        "resolution.investigate_components": {
            "native_discovery": discovery, "artifact": disk.put(f"{prefix}/metadata.json", {}),
        },
        "resolution.infer_repositories": {"dependencies": [
            {"dependency_id": "dep-1", "name": "example", "version": "1.0", "purl": "pkg:pypi/example@1.0"},
        ]},
        "repositories.deduplicate": {"repositories": []},
        "scorecards.fetch": {"records": [], "request_count": 0, "repository_count": 0, "cache_hit_count": 0},
        "publication.publish_context": {
            "index_identity": {}, "index_manifest": disk.manifest_ref, "gaps": list(gaps),
            "telemetry": document["telemetry"],
            **({"sca_reachability": ref} if include_reachability else {}),
        },
        "publication.publish_sbom": {},
        "publication.native_advisory_lookup": {},
    }
    unit = next(unit for unit in dependency_job().units if unit.unit_id == "acceptance.publish_handoff")
    step, task = unit.unit_id.split(".")
    unit_root = disk.root / prefix / "steps" / step / "tasks" / task
    unit_root.mkdir(parents=True)
    context = UnitContext(
        SimpleNamespace(run_root=disk.root, source_fingerprint=disk.snapshot),
        unit.unit_id, step, task, unit_root, outputs,
    )
    published = dict(unit.handler(context))
    handoff = disk.handoff(DEPENDENCY_JOB, {unit.unit_id: published})
    handoff["attempt_id"] = "attempt_0001"
    accepted = disk.publish(DEPENDENCY_JOB, handoff)
    return ref, accepted


def produced_reachability(disk, *, scenario="reachable"):
    """Run the actual SCA serializer over tiny, hash-bound Python/non-Python inputs."""
    target = disk.root / "source-fixture"
    target.mkdir()
    native = scenario == "native"
    source = b'import example\nexample.parse("input")\n'
    if native:
        source = b'import example from "example"; example.parse("input");\n'
    path = target / ("main.js" if native else "main.py")
    path.write_bytes(source)
    dependencies = [{
        "dependency_id": "dep-1", "name": "example", "version": "1.0",
        "purl": "pkg:pypi/example@1.0", "ecosystem": "pypi", "direct": True,
    }]
    observation = {
        "advisory": "CVE-2026-12345", "package": "example", "version": "1.0",
        "purl": "pkg:pypi/example@1.0", "ecosystem": "pypi",
        "affected_symbols": ["example.parse"], "affected_modules": ["example"],
    }
    if scenario in {"null", "null-version", "no-purl", "invalid-purl", "malformed-pkg-purl"}:
        observation["purl"] = (
            "pkg:pypi/bad space@1.0"
            if scenario == "malformed-pkg-purl"
            else ("not-a-package-url" if scenario == "invalid-purl" else None)
        )
        if scenario == "null":
            observation["ecosystem"] = None
        if scenario == "null-version":
            observation["version"] = None
    elif scenario == "null-metadata":
        observation.update(purl="pkg:pypi/example", ecosystem=None, version=None)
    elif scenario == "ambiguous":
        dependencies.append({
            **dependencies[0], "dependency_id": "dep-2", "version": "2.0", "purl": "pkg:pypi/example@2.0",
        })
    observations = [] if scenario == "empty" else [observation]
    if scenario == "mixed":
        observations.append({**observation, "advisory": "CVE-2026-12346", "purl": None, "ecosystem": None})
    return evaluate_sca_reachability(
        source_fingerprint=disk.snapshot, repository_root=ROOT, run_root=disk.root,
        target_root=target, dependencies=dependencies,
        scanner_advisories=observations,
        partition_files=[{"path": path.name, "sha256": hashlib.sha256(source).hexdigest()}],
        settings=DependencyIntelligenceSettings(osv_version_matching="disabled"),
    )


def admitted(disk, accepted):
    return pinned_upstream_scope({
        inputs.GATE_JOB: disk.gate_job_ref["sha256"],
        inputs.REVIEW_JOB: disk.review_job_ref["sha256"],
        DEPENDENCY_JOB: accepted["sha256"],
    })


def publish_export(disk, units, accepted=None):
    """Serialize real export-unit outputs through the common handoff fixture publisher."""
    handoff = disk.handoff(c.JOB_ID, deepcopy(units.outputs))
    handoff.update({
        "attempt_id": units.context.attempt_id,
        "completion_status": units.outputs["acceptance.publish_handoff"]["terminal_status"],
        "schema_identity": c.OPENVEX_EXPORT_HANDOFF_SCHEMA,
        "implementation_identity": units.implementation_identity,
        "upstream_handoff_sha256": {
            inputs.GATE_JOB: disk.gate_job_ref["sha256"],
            inputs.REVIEW_JOB: disk.review_job_ref["sha256"],
            **({DEPENDENCY_JOB: accepted["sha256"]} if accepted else {}),
        },
    })
    return c.ArtifactRef.from_mapping(disk.publish(c.JOB_ID, handoff))


def accepted_dependency_export(tmp_path, monkeypatch, *, scenario="reachable", publish=True, settings=None):
    disk = AcceptedInputDisk(tmp_path, monkeypatch, buckets=(), settings=settings)
    accepted = None
    if scenario not in {"absent", "legacy"}:
        _, accepted = dependency(disk, document=produced_reachability(disk, scenario=scenario))
    if scenario == "unadmitted":
        accepted = None
    units = ExportUnits(disk)
    pins = {
        inputs.GATE_JOB: disk.gate_job_ref["sha256"], inputs.REVIEW_JOB: disk.review_job_ref["sha256"],
        **({DEPENDENCY_JOB: accepted["sha256"]} if accepted else {}),
    }
    with pinned_upstream_scope(pins):
        units.assemble()
        units.execute("acceptance.publish_handoff")
    if scenario == "legacy":
        for output in units.outputs.values():
            output.pop("dependencies", None)
            output.pop("dependency_source", None)
    reference = publish_export(disk, units, accepted) if publish else None
    return disk, units, accepted, reference


def test_real_openvex_units_publish_conservative_dependency_companion_and_reject_tampering(tmp_path, monkeypatch):
    disk = AcceptedInputDisk(tmp_path, monkeypatch)
    reference, accepted = dependency(disk)
    units = ExportUnits(disk)
    pins = {inputs.GATE_JOB: disk.gate_job_ref["sha256"], inputs.REVIEW_JOB: disk.review_job_ref["sha256"],
            DEPENDENCY_JOB: accepted["sha256"]}
    with pinned_upstream_scope(pins):
        assembled = units.assemble()
        result = units.execute("acceptance.publish_handoff")
        companion = assembled["dependencies"]
        assert result["dependencies"] == companion
        assert companion["statements_by_status"] == {"affected": 1, "not_affected": 0, "under_investigation": 1}
        doc = json.loads((disk.root / companion["document"]["path"]).read_bytes())
        assert [row["status"] for row in doc["statements"]] == ["affected", "under_investigation"]
        assert all("justification" not in row for row in doc["statements"])
        assert companion["gaps"] and result["terminal_status"] == "COMPLETED_WITH_GAPS"
        accounting = json.loads((disk.root / companion["artifact"]["path"]).read_bytes())
        assert accounting["source"] == {
            "handoff": accepted, "artifact": reference, "gate": disk.gate_ref,
        }
        loaded_verified = c.VerifiedInputs.from_mapping(
            json.loads((disk.root / units.outputs["load.verify_inputs"]["artifact"]["path"]).read_bytes())
        )
        inv = {ref.path: ref for ref in loaded_verified.input_inventory}
        assert inv[accepted["path"]].sha256 == accepted["sha256"]
    with pinned_upstream_scope(pins):
        (disk.root / companion["document"]["path"]).write_bytes(b"{}")
        with pytest.raises(c.ExportError):
            units.execute("acceptance.publish_handoff")


def test_other_published_ids_of_an_advisory_reach_the_statement(tmp_path, monkeypatch):
    disk = AcceptedInputDisk(tmp_path, monkeypatch)
    document = produced_reachability(disk)
    document["advisories"][0]["aliases"] = ["GHSA-aaaa-aaaa-aaaa"]
    _, accepted = dependency(disk, document=document)
    with admitted(disk, accepted):
        verified = inputs.verify_inputs(disk.root, disk.settings, ROOT)
        _, payload = dependency_projection(disk.root, verified, disk.settings, ROOT, "test-release")
    [statement] = json.loads(payload)["statements"]
    assert statement["vulnerability"]["name"] == "CVE-2026-12345"
    assert "GHSA-aaaa-aaaa-aaaa" in statement["vulnerability"]["aliases"]


def test_unadmitted_dependency_pointer_is_not_consumed_and_gate_pin_survives_pointer_movement(tmp_path, monkeypatch):
    disk = AcceptedInputDisk(tmp_path, monkeypatch)
    dependency(disk)
    units = ExportUnits(disk)
    pins = {inputs.GATE_JOB: disk.gate_job_ref["sha256"], inputs.REVIEW_JOB: disk.review_job_ref["sha256"]}
    with pinned_upstream_scope(pins):
        assert units.assemble()["dependencies"] is None
    # A direct declared read without its required pin is rejected, even though latest exists.
    with pinned_upstream_scope({}):
        with pytest.raises(c.ExportError):
            inputs._accepted(inputs.BoundedInputReader(disk.root, disk.settings), inputs.GATE_JOB)


def test_pinned_dependency_is_not_replaced_by_a_newer_accepted_pointer(tmp_path, monkeypatch):
    disk = AcceptedInputDisk(tmp_path, monkeypatch)
    reference, accepted = dependency(disk)
    units = ExportUnits(disk)
    pins = {inputs.GATE_JOB: disk.gate_job_ref["sha256"], inputs.REVIEW_JOB: disk.review_job_ref["sha256"],
            DEPENDENCY_JOB: accepted["sha256"]}
    with pinned_upstream_scope(pins):
        companion = units.assemble()["dependencies"]
    accounting = json.loads((disk.root / companion["artifact"]["path"]).read_bytes())
    assert accounting["source"]["handoff"] == accepted
    assert accounting["source"]["artifact"] == reference

    handoff = json.loads((disk.root / accepted["path"]).read_bytes())
    newer = deepcopy(handoff)
    newer["attempt_id"] = "attempt_0002"
    disk.publish(DEPENDENCY_JOB, newer)
    with pinned_upstream_scope({DEPENDENCY_JOB: accepted["sha256"]}):
        with pytest.raises(c.ExportError) as exc_info:
            inputs._accepted(inputs.BoundedInputReader(disk.root, disk.settings), DEPENDENCY_JOB)
    assert exc_info.value.reason == c.ExportFailureReason.INPUT_STALE


@pytest.mark.parametrize(("mutation", "reason"), [
    ("missing", c.ExportFailureReason.INPUT_MISSING),
    ("tampered", c.ExportFailureReason.INPUT_TAMPERED),
    ("snapshot", c.ExportFailureReason.IDENTITY_CONFLICT),
])
def test_dependency_publication_refuses_missing_or_conflicting_reachability(tmp_path, monkeypatch, mutation, reason):
    disk = AcceptedInputDisk(tmp_path, monkeypatch)
    reference, accepted = dependency(
        disk, include_reachability=mutation != "missing",
        source_fingerprint="f" * 64 if mutation == "snapshot" else None,
    )
    if mutation == "tampered":
        (disk.root / reference["path"]).write_bytes(b"{}")
    units = ExportUnits(disk)
    pins = {inputs.GATE_JOB: disk.gate_job_ref["sha256"], inputs.REVIEW_JOB: disk.review_job_ref["sha256"],
            DEPENDENCY_JOB: accepted["sha256"]}
    with pinned_upstream_scope(pins):
        with pytest.raises(c.ExportError) as error:
            units.execute("load.verify_inputs")
    assert error.value.reason == reason


def test_dependency_publication_requires_the_certified_configuration(tmp_path, monkeypatch):
    disk = AcceptedInputDisk(tmp_path, monkeypatch)
    _, accepted = dependency(disk)
    verified = inputs.verify_inputs(disk.root, disk.settings, ROOT)
    configuration = c.ArtifactRef.from_mapping(disk.put("data/configuration/other.json", {}))
    verified = replace(
        verified, provenance=replace(verified.provenance, resolved_configuration=configuration),
        input_inventory=(*verified.input_inventory, c.SizedArtifactRef(
            configuration.path, configuration.sha256, (disk.root / configuration.path).stat().st_size)),
    )
    with pinned_upstream_scope({DEPENDENCY_JOB: accepted["sha256"]}):
        with pytest.raises(c.ExportError, match="configuration differs") as error:
            dependency_projection(disk.root, verified, disk.settings, ROOT, "test-release")
    assert error.value.reason == c.ExportFailureReason.IDENTITY_CONFLICT


@pytest.mark.parametrize("changed", ["configuration", "snapshot"])
def test_dependency_product_identifies_exact_source_and_configuration(tmp_path, monkeypatch, changed):
    documents, products = [], []
    for index in range(2):
        root = tmp_path / str(index)
        root.mkdir()
        settings = enabled_settings(repository_iri="https://example.test/repository")
        if changed == "configuration" and index:
            settings = replace(settings, action_statement="Review the accepted evidence.")
        disk = AcceptedInputDisk(root, monkeypatch, settings=settings,
                                 snapshot=str(index + 1) * 64 if changed == "snapshot" else None)
        _, accepted = dependency(disk, document=produced_reachability(disk))
        with admitted(disk, accepted):
            verified = inputs.verify_inputs(disk.root, disk.settings, ROOT)
            _, payload = dependency_projection(disk.root, verified, disk.settings, ROOT, "test-release")
        document = json.loads(payload)
        product = document["statements"][0]["products"][0]
        assert product["@id"] == c.source_product_id(
            verified.source.repository_iri, disk.snapshot, disk.config_ref["sha256"])
        assert product["subcomponents"] == [{"identifiers": {"purl": "pkg:pypi/example@1.0"}}]
        documents.append(payload)
        products.append(product["@id"])
    assert documents[0] != documents[1]
    assert products[0] != products[1]


@pytest.mark.parametrize("scenario", ["empty", "reachable"])
def test_dependency_preserves_producer_gaps_independent_of_statement_status(tmp_path, monkeypatch, scenario):
    disk = AcceptedInputDisk(tmp_path, monkeypatch)
    document = produced_reachability(disk, scenario=scenario)
    legacy = {"dependency_id": "dep-1", "kind": "lookup_failed", "detail": "original lookup failure"}
    structured = producer_gap(GapCode.TRUNCATED, "source_file_limit_exceeded", scope_id="dep-1")
    _, accepted = dependency(disk, document=document, gaps=[structured, structured, legacy])
    units = ExportUnits(disk)
    with admitted(disk, accepted):
        assembled = units.assemble()
        published = units.execute("acceptance.publish_handoff")
    companion = assembled["dependencies"]
    result = json.loads((disk.root / companion["artifact"]["path"]).read_bytes())
    assert result["terminal_status"] == "COMPLETED_WITH_GAPS"
    assert result["gaps"].count(structured) == 1
    reasons = [gap["reason"] for gap in result["gaps"]]
    assert all(reason in reasons for reason in document["gaps"])
    legacy_gap = next(gap for gap in result["gaps"] if "original lookup failure" in gap["reason"])
    assert json.loads(legacy_gap["reason"]) == legacy
    assert {**accepted, "size_bytes": (disk.root / accepted["path"]).stat().st_size} in legacy_gap["evidence_refs"]
    assert all(gap in published["gaps"] for gap in result["gaps"])
    validate_unit_output(published, unit_id="acceptance.publish_handoff", strict_gaps=True)
    if scenario == "empty":
        assert result["document"] is None
    else:
        vex = json.loads((disk.root / result["document"]["path"]).read_bytes())
        assert [row["status"] for row in vex["statements"]] == ["affected"]
        assert all(reason in vex["statements"][0]["status_notes"] for reason in document["gaps"])
        assert vex["statements"][0]["status_notes"].count("source_file_limit_exceeded") == 1


@pytest.mark.parametrize("scenario", ["null", "null-version", "no-purl", "invalid-purl", "malformed-pkg-purl"])
def test_unprojectable_producer_coordinates_are_accounted_without_breaking_primary_export(
        tmp_path, monkeypatch, scenario):
    disk = AcceptedInputDisk(tmp_path, monkeypatch)
    document = produced_reachability(disk, scenario=scenario)
    reference, accepted = dependency(disk, document=document)
    units = ExportUnits(disk)
    with admitted(disk, accepted):
        assembled = units.assemble()
        published = units.execute("acceptance.publish_handoff")
    assert published["item_count"] == 1
    assert assembled["document"] is not None
    companion = published["dependencies"]
    assert companion["document"] is None
    assert sum(companion["statements_by_status"].values()) == 0
    gaps = [gap for gap in companion["gaps"] if "coordinate" in gap["reason"]]
    assert len(gaps) == 1
    assert "CVE-2026-12345" in gaps[0]["reason"] and "example" in gaps[0]["reason"]
    assert {**reference, "size_bytes": (disk.root / reference["path"]).stat().st_size} in gaps[0]["evidence_refs"]
    assert companion["gaps"] and published["terminal_status"] == "COMPLETED_WITH_GAPS"


@pytest.mark.parametrize("scenario", ["ambiguous", "native"])
def test_producer_ambiguous_and_non_python_evidence_never_becomes_positive_or_clean(
        tmp_path, monkeypatch, scenario):
    disk = AcceptedInputDisk(tmp_path, monkeypatch)
    document = produced_reachability(disk, scenario=scenario)
    assert document["advisories"][0]["reachability"] != "symbol_reachable"
    _, accepted = dependency(disk, document=document)
    with admitted(disk, accepted):
        verified = inputs.verify_inputs(disk.root, disk.settings, ROOT)
        result, payload = dependency_projection(disk.root, verified, disk.settings, ROOT, "test-release")
    assert result["statements_by_status"] == {"affected": 0, "not_affected": 0, "under_investigation": 1}
    assert json.loads(payload)["statements"][0]["status"] == "under_investigation"
    assert result["terminal_status"] == "COMPLETED_WITH_GAPS"


@pytest.mark.parametrize("scenario", ["mixed", "null-metadata"])
def test_available_purl_is_preserved_beside_nullable_coordinates(tmp_path, monkeypatch, scenario):
    disk = AcceptedInputDisk(tmp_path, monkeypatch)
    document = produced_reachability(disk, scenario=scenario)
    if scenario == "null-metadata":
        assert document["advisories"][0]["package_version"] is None
        assert document["advisories"][0]["ecosystem"] is None
    _, accepted = dependency(disk, document=document)
    with admitted(disk, accepted):
        verified = inputs.verify_inputs(disk.root, disk.settings, ROOT)
        result, payload = dependency_projection(disk.root, verified, disk.settings, ROOT, "test-release")
    statements = json.loads(payload)["statements"]
    assert len(statements) == 1
    assert statements[0]["products"][0]["subcomponents"] == [
        {"identifiers": {"purl": document["advisories"][0]["purl"]}}]
    assert statements[0]["status"] == ("affected" if scenario == "mixed" else "under_investigation")
    assert result["terminal_status"] == "COMPLETED_WITH_GAPS"
    if scenario == "mixed":
        assert any("CVE-2026-12346" in gap["reason"] and "coordinate" in gap["reason"] for gap in result["gaps"])


def test_empty_dependency_result_uses_result_not_document_bound_at_creation_and_acceptance(tmp_path, monkeypatch):
    disk = AcceptedInputDisk(tmp_path, monkeypatch, buckets=(), settings=enabled_settings(max_document_bytes=1))
    _, accepted = dependency(disk, document=produced_reachability(disk, scenario="empty"))
    units = ExportUnits(disk)
    with admitted(disk, accepted):
        assembled = units.assemble()
        published = units.execute("acceptance.publish_handoff")
    assert assembled["document"] is None
    assert published["dependencies"]["document"] is None
    result = disk.root / published["dependencies"]["artifact"]["path"]
    assert 1 < result.stat().st_size <= c.MAX_RESULT_BYTES


def test_dependency_result_bound_is_enforced_before_writing_accounting(tmp_path, monkeypatch):
    disk = AcceptedInputDisk(tmp_path, monkeypatch, buckets=())
    document = produced_reachability(disk, scenario="empty")
    document["gaps"].append("original failure: " + "x" * c.MAX_RESULT_BYTES)
    _, accepted = dependency(disk, document=document)
    units = ExportUnits(disk)
    with admitted(disk, accepted):
        units.execute("load.verify_inputs")
        with pytest.raises(c.ExportError) as error:
            units.execute("export.assemble")
    assert error.value.reason == c.ExportFailureReason.BOUND_EXCEEDED
    assert not (units.context.attempt_root / "out/openvex_dependency_accounting/openvex-dependencies-result.json").exists()
    events = [json.loads(row) for row in units.context.events.path.read_text().splitlines()]
    assert not any(row["event"] == "OPENVEX_EXPORT_COMPLETED" for row in events)


def test_dependency_inventory_is_in_verified_inputs_and_input_telemetry(tmp_path, monkeypatch):
    disk = AcceptedInputDisk(tmp_path, monkeypatch)
    reference, accepted = dependency(disk, document=produced_reachability(disk))
    units = ExportUnits(disk)
    with admitted(disk, accepted):
        loaded = units.execute("load.verify_inputs")
    verified = c.VerifiedInputs.from_mapping(json.loads((disk.root / loaded["artifact"]["path"]).read_bytes()))
    inventory = {ref.path: ref for ref in verified.input_inventory}
    assert reference["path"] in inventory
    assert accepted["path"] in inventory
    assert inventory[reference["path"]].sha256 == reference["sha256"]
    assert len(inventory) == len(verified.input_inventory)
    events = [json.loads(row) for row in units.context.events.path.read_text().splitlines()]
    event = next(row for row in events if row["event"] == "OPENVEX_INPUTS_VERIFIED")
    assert event["binding_count"] == len(inventory)
    assert event["input_bytes"] == sum(ref.size_bytes for ref in inventory.values())


@pytest.mark.parametrize("bound", ["max_bindings", "bytes"])
def test_dependency_inputs_count_bindings_without_rejecting_aggregate_bytes(tmp_path, monkeypatch, bound):
    baseline = tmp_path / "baseline"
    baseline.mkdir()
    disk = AcceptedInputDisk(baseline, monkeypatch, buckets=())
    units = ExportUnits(disk)
    loaded = units.execute("load.verify_inputs")
    verified = c.VerifiedInputs.from_mapping(json.loads((disk.root / loaded["artifact"]["path"]).read_bytes()))
    baseline_bytes = verified.total_input_bytes
    bounded = tmp_path / "bounded"
    bounded.mkdir()
    overrides = {"max_bindings": len(verified.input_inventory)} if bound == "max_bindings" else {"max_document_bytes": 4096}
    disk = AcceptedInputDisk(bounded, monkeypatch, buckets=(), settings=enabled_settings(**overrides))
    _, accepted = dependency(disk, document=produced_reachability(disk, scenario="empty"))
    units = ExportUnits(disk)
    with admitted(disk, accepted):
        if bound == "max_bindings":
            with pytest.raises(c.ExportError) as error:
                units.execute("load.verify_inputs")
            assert error.value.reason == c.ExportFailureReason.BOUND_EXCEEDED
            assert not (units.context.attempt_root / "out/openvex_verified_inputs/verified-inputs.json").exists()
        else:
            loaded = units.execute("load.verify_inputs")
            verified = c.VerifiedInputs.from_mapping(
                json.loads((disk.root / loaded["artifact"]["path"]).read_bytes()))
            assert verified.total_input_bytes > baseline_bytes


def test_complete_dependency_inventory_fits_its_exact_unique_binding_bound(tmp_path, monkeypatch):
    initial = tmp_path / "initial"
    initial.mkdir()
    disk = AcceptedInputDisk(initial, monkeypatch, buckets=())
    _, accepted = dependency(disk, document=produced_reachability(disk, scenario="empty"))
    units = ExportUnits(disk)
    with admitted(disk, accepted):
        loaded = units.execute("load.verify_inputs")
    verified = c.VerifiedInputs.from_mapping(json.loads((disk.root / loaded["artifact"]["path"]).read_bytes()))
    bounded = tmp_path / "bounded"
    bounded.mkdir()
    disk = AcceptedInputDisk(
        bounded, monkeypatch, buckets=(), settings=enabled_settings(max_bindings=len(verified.input_inventory)))
    _, accepted = dependency(disk, document=produced_reachability(disk, scenario="empty"))
    units = ExportUnits(disk)
    with admitted(disk, accepted):
        units.assemble()
        published = units.execute("acceptance.publish_handoff")
    assert published["dependencies"]["document"] is None


def test_dependency_input_tampering_after_load_is_rejected_before_publication(tmp_path, monkeypatch):
    disk = AcceptedInputDisk(tmp_path, monkeypatch)
    reference, accepted = dependency(disk, document=produced_reachability(disk))
    units = ExportUnits(disk)
    with admitted(disk, accepted):
        units.execute("load.verify_inputs")
        (disk.root / reference["path"]).write_bytes(b"{}\n")
        with pytest.raises(c.ExportError):
            units.execute("export.assemble")
    assert "export.assemble" not in units.outputs


def test_dependency_telemetry_is_separate_and_only_emitted_after_output_reproof(tmp_path, monkeypatch):
    from datetime import datetime, timedelta, timezone
    disk = AcceptedInputDisk(tmp_path, monkeypatch, buckets=())
    _, accepted = dependency(disk, document=produced_reachability(disk))
    units = ExportUnits(disk)
    disk.put((units.context.attempt_root / "claim.json").relative_to(disk.root).as_posix(), {
        "started_at": (datetime.now(timezone.utc) - timedelta(seconds=1)).isoformat(),
    })
    with admitted(disk, accepted):
        units.assemble()
        events = [json.loads(row) for row in units.context.events.path.read_text().splitlines()]
        assert not any("openvex.cve_total_statements" in row for row in events)
        result = units.execute("acceptance.publish_handoff")
    events = [json.loads(row) for row in units.context.events.path.read_text().splitlines()]
    completed = next(row for row in events if row["event"] == "OPENVEX_EXPORT_COMPLETED")
    assert completed["openvex.cve_statements_by_status"] == {
        "affected": 1, "not_affected": 0, "under_investigation": 0,
    }
    assert completed["openvex.cve_total_statements"] == 1
    assert completed["openvex.cve_coverage_gap_statements"] == 0
    assert result["item_count"] == 0
    with admitted(disk, accepted):
        (disk.root / result["dependencies"]["artifact"]["path"]).write_bytes(b"{}\n")
        with pytest.raises(c.ExportError):
            units.execute("acceptance.publish_handoff")
    events = [json.loads(row) for row in units.context.events.path.read_text().splitlines()]
    assert sum(row["event"] == "OPENVEX_EXPORT_COMPLETED" for row in events) == 1


@pytest.mark.parametrize("with_result_json", [True, False], ids=["with-result-json", "pure-t5275-out-only"])
def test_di05_real_dependency_intelligence_t5275_output_loads_end_to_end_in_openvex(
    tmp_path, monkeypatch, with_result_json,
):
    from appsec_review.config import load_config
    from appsec_review.indexing.store import _HANDOFF_MEMO, accepted_handoff
    from appsec_review.jobs.accepted_review import accepted_handoff_binding
    from appsec_review.jobs.job_dependency_intelligence.job import (
        CONSUMES as DEP_CONSUMES,
        JOB_ID as DEP_JOB_ID,
        PRODUCES as DEP_PRODUCES,
        build_job as build_dep_job,
    )
    from appsec_review.jobs.job_openvex_export.reporting import (
        read_accepted_dependency_export,
        read_accepted_export,
    )
    from appsec_review.observability import EventLog, PipelineLog
    from appsec_review.runtime import JobContext
    from appsec_review.runtime.artifacts import (
        flip_current_symlink,
        seal_tree,
        write_instance_status,
    )
    from appsec_review.storage import atomic_json
    from tests.unit.job_dependency_intelligence.test_job_graph import (
        SNAPSHOT as GRAPH_SNAPSHOT,
        _framework,
        _manifest,
        _owner_scope,
        _seed_upstreams,
    )
    from tests.unit.job_dependency_intelligence.test_sca_reachability import _build_osv_sqlite, _pin

    disk = AcceptedInputDisk(tmp_path, monkeypatch, snapshot=GRAPH_SNAPSHOT)
    target = tmp_path / "target"
    target.mkdir()
    _seed_upstreams(
        disk.root,
        target,
        files={"src/app.py": b"import demo\ndemo.unsafe('payload')\n"},
        declared_dependencies=[
            {
                "name": "demo",
                "version": "1.0.0",
                "purl": "pkg:pypi/demo@1.0.0",
                "ecosystem": "pypi",
                "path": "requirements.txt",
            }
        ],
        observations=[],
        source_syft=False,
        language_gaps=["native build skipped"],
    )
    # Seed a dedicated tool-grype scanner observations shard (separate from tool-syft inventory):
    ev_out = disk.root / "jobs" / "job_evidence_collection" / "default" / "attempt_0001" / "out" / "static_tool_observations"
    grype_manifest, grype_members = _manifest(
        disk.root,
        target,
        "observations-grype",
        observations=[
            {"package": "unpinned-lib", "advisory": "CVE-2026-9090", "severity": "MEDIUM", "tool_id": "tool-grype"},
            {
                "package": "demo",
                "version": "1.0.0",
                "purl": "pkg:pypi/demo@1.0.0",
                "advisory": "CVE-2026-8080",
                "severity": "HIGH",
                "tool_id": "tool-grype",
            },
        ],
        producer="tool-grype",
        out_dir=ev_out,
    )
    _framework(
        disk.root,
        "job_evidence_collection",
        {"evidence_publication.publish_handoff": {"index_manifest": grype_manifest}},
        grype_members,
        attempt="attempt_0002",
    )
    _HANDOFF_MEMO.clear()

    osv_db = tmp_path / "osv.sqlite"
    _build_osv_sqlite(
        osv_db,
        [
            {
                "id": "GHSA-demo-8080",
                "aliases": ["CVE-2026-8080"],
                "database_specific": {"severity": "CRITICAL"},
                "affected": [
                    {
                        "package": {"ecosystem": "PyPI", "name": "demo"},
                        "versions": ["1.0.0"],
                        "ecosystem_specific": {"imports": [{"path": "demo", "symbols": ["unsafe"]}]},
                    }
                ],
            }
        ],
    )
    osv_pin = _pin(tmp_path / "osv-feed", osv_db)

    cfg = load_config(ROOT / "appsec-review.toml", profile="dev", overlay="")
    dep_job_cfg = replace(
        cfg.job(DEP_JOB_ID),
        settings={
            **cfg.job(DEP_JOB_ID).settings,
            "model": {**cfg.job(DEP_JOB_ID).settings["model"], "enabled": False},
            "native_inference": {**cfg.job(DEP_JOB_ID).settings["native_inference"], "enabled": False},
        },
    )
    dep_attempt = disk.root / "jobs" / DEP_JOB_ID / "default" / "attempt_0001"
    dep_attempt.mkdir(parents=True, exist_ok=True)
    (dep_attempt / "out").mkdir(exist_ok=True)
    dep_ctx = JobContext(
        run_id=disk.root.name,
        attempt_id="attempt_0001",
        trigger="manual",
        repository_root=ROOT,
        run_root=disk.root,
        attempt_root=dep_attempt,
        metadata_root=disk.root / "metadata",
        orchestration={},
        config=dep_job_cfg,
        tools=replace(cfg.tools, enable_native_advisory_lookup=False),
        events=EventLog(dep_attempt / "logs" / "events.jsonl", PipelineLog(disk.root)),
        target_root=target,
        source_fingerprint=disk.snapshot,
        evidence_target_snapshot=disk.snapshot,
        resolved_config_sha256=disk.config_ref["sha256"],
        produces=DEP_PRODUCES,
        consumes=DEP_CONSUMES,
    )
    atomic_json(
        dep_attempt / "claim.json",
        {
            "run_id": disk.root.name,
            "job_id": DEP_JOB_ID,
            "attempt_id": "attempt_0001",
            "source_fingerprint": disk.snapshot,
            "evidence_target_snapshot": disk.snapshot,
            "resolved_config_sha256": disk.config_ref["sha256"],
            "started_at": "2026-10-28T09:59:00+00:00",
        },
    )

    built_dep = build_dep_job(osv_snapshot=osv_pin)
    dep_outputs = {}
    for unit in built_dep.units:
        step, task = unit.unit_id.split(".")
        u_root = dep_attempt / task / step
        u_root.mkdir(parents=True, exist_ok=True)
        uctx = UnitContext(dep_ctx, unit.unit_id, step, task, u_root, dep_outputs)
        if unit.unit_id in {"publication.publish_context", "acceptance.publish_handoff"}:
            dep_outputs[unit.unit_id] = dict(unit.handler(uctx))
        else:
            with _owner_scope(dep_ctx):
                dep_outputs[unit.unit_id] = dict(unit.handler(uctx))

    if with_result_json:
        atomic_json(
            dep_attempt / "result.json",
            {"status": dep_outputs["acceptance.publish_handoff"]["terminal_status"], "outputs": dep_outputs},
        )
    seal_tree(dep_attempt / "out")
    write_instance_status(
        dep_attempt,
        run_id=disk.root.name,
        job_id=DEP_JOB_ID,
        instance="default",
        attempt_id="attempt_0001",
        terminal_status=dep_outputs["acceptance.publish_handoff"]["terminal_status"],
        started_at="2026-10-28T09:59:00+00:00",
        completed_at="2026-10-28T09:59:30+00:00",
        duration_ms=30000,
        gap_count=len(dep_outputs["acceptance.publish_handoff"]["gaps"]),
        source_fingerprint=disk.snapshot,
        resolved_config_sha256=disk.config_ref["sha256"],
    )
    flip_current_symlink(dep_attempt.parent, "attempt_0001")
    _HANDOFF_MEMO.clear()

    assert accepted_handoff(disk.root, DEP_JOB_ID) is not None
    bound_dep = accepted_handoff_binding(disk.root, DEP_JOB_ID)
    assert bound_dep is not None
    _, dep_ref = bound_dep

    units = ExportUnits(disk)
    pins = {
        inputs.GATE_JOB: disk.gate_job_ref["sha256"],
        inputs.REVIEW_JOB: disk.review_job_ref["sha256"],
        DEPENDENCY_JOB: dep_ref["sha256"],
    }
    with pinned_upstream_scope(pins):
        assembled = units.assemble()
        published = units.execute("acceptance.publish_handoff")

    companion = published["dependencies"]
    assert companion is not None
    assert companion["statements_by_status"] == {"affected": 1, "not_affected": 0, "under_investigation": 0}
    vex_doc = json.loads((disk.root / companion["document"]["path"]).read_bytes())
    assert len(vex_doc["statements"]) == 1
    stmt = vex_doc["statements"][0]
    assert stmt["vulnerability"]["name"] == "CVE-2026-8080"
    assert "GHSA-demo-8080" in stmt["vulnerability"].get("aliases", [])
    assert stmt["status"] == "affected"
    assert stmt["products"][0]["subcomponents"] == [{"identifiers": {"purl": "pkg:pypi/demo@1.0.0"}}]
    assert any("CVE-2026-9090" in g["reason"] and "coordinate" in g["reason"] for g in companion["gaps"])
    assert assembled["dependencies"] == companion

    export_ref = publish_export(disk, units, dep_ref)
    read_accepted_export(disk.root, export_ref, disk.settings, ROOT)
    dep_acc = read_accepted_dependency_export(disk.root, export_ref, disk.settings, ROOT)
    assert dep_acc is not None
    assert dep_acc["statements_by_status"] == {"affected": 1, "not_affected": 0, "under_investigation": 0}
