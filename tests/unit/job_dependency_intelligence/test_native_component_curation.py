from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
import hashlib
import json
from pathlib import Path

import pytest

from appsec_review.jobs.job_dependency_intelligence.curation import (
    DECISION_TOKENS, ENVELOPE_TOKENS, curate_native_components, curation_batch_size,
)
from appsec_review.jobs.job_dependency_intelligence.discovery import discover_native_dependencies
from appsec_review.jobs.job_dependency_intelligence.native_inference_contracts import (
    CURATION_SCHEMA, INFERENCE_COUNTERS, NativeInferenceBounds, NativeInferenceError,
    NativeInferenceOverCap,
)
from appsec_review.jobs.job_dependency_intelligence.native_sbom_contracts import (
    GAP_KINDS, NativeBounds, NativeInputIntegrityError, evidence_identity,
)
from appsec_review.storage import canonical_json


BOUNDS = NativeInferenceBounds()
DISCOVERY_BOUNDS = NativeBounds(
    candidate_limit=100, command_token_limit=100, file_limit=100, bytes_per_file=10000,
    source_bytes_limit=100000, root_limit=100, evidence_limit=1000, evidence_per_candidate=100,
    field_bytes=4096, path_chars=512,
)
REF = {"path": "data/catalog.json", "sha256": "a" * 64, "size_bytes": 100}
FIXTURES = Path(__file__).parents[2] / "fixtures" / "dependency_intelligence"


def command(argv, *, root_id="unit-a", command_id="cmd-1", row=0):
    """One accepted link command; its evidence is run-owned (domain run) and names REF's path."""
    return {"root_id": root_id, "directory": ".", "argv": argv,
            "argv_sha256": hashlib.sha256(canonical_json(argv)).hexdigest(),
            "command_id": command_id, "path_mappings": {"/target": "."},
            "evidence_source": {"artifact": dict(REF), "json_pointer": f"/rows/{row}"}}


def discover(contents, *, domain="target", root_id="target", invocations=()):
    data = {path: value.encode() for path, value in contents.items()}
    files = [
        {"domain": domain, "root_id": root_id, "path": path,
         "sha256": hashlib.sha256(value).hexdigest(), "size_bytes": len(value),
         "upstream": dict(REF), "backing": None if domain == "target" else {
             "path": "data/backings/" + hashlib.sha256(value).hexdigest(),
             "sha256": hashlib.sha256(value).hexdigest(), "size_bytes": len(value)}}
        for path, value in data.items()
    ]
    result = discover_native_dependencies(
        source_fingerprint="snapshot-1", files=files, invocations=list(invocations), artifacts=[],
        read_file=lambda file, limit: data[file["path"]][:limit], bounds=DISCOVERY_BOUNDS,
    )
    return result, files


def merge_inputs(*inputs):
    discovery = deepcopy(inputs[0][0])
    discovery["candidates"] = [row for result, _ in inputs for row in result["candidates"]]
    discovery["evidence"] = [row for result, _ in inputs for row in result["evidence"]]
    discovery["gaps"] = [row for result, _ in inputs for row in result["gaps"]]
    return discovery, [file for _, files in inputs for file in files]


def library(name, ids, paths, *, kind="library"):
    return {"name": name, "kind": kind, "candidate_ids": sorted(ids),
            "supporting_paths": sorted(paths), "basis": "Specific authenticated header paths"}


def proposal(payload, libraries=(), groups=(), *, rejected=(), uncertain=()):
    return {"schema": CURATION_SCHEMA, "input_records": payload["input_records"],
            "libraries": sorted(libraries, key=lambda row: row["name"].casefold().replace("_", "-")),
            "sdk_groups": sorted(groups, key=lambda row: row["name"]),
            "rejected_candidate_ids": sorted(rejected), "uncertain_candidate_ids": sorted(uncertain)}


def retain(stage, payload):
    assert stage == "curate"
    return proposal(payload, [
        library(row["native_name"], [row["candidate_id"]], row["context_paths"])
        for row in payload["candidates"]
    ])


def run(inputs, propose=retain, *, bounds=BOUNDS, max_output_tokens=None):
    original = deepcopy(inputs)
    result = curate_native_components(*inputs, propose=propose, bounds=bounds,
                                      max_output_tokens=max_output_tokens)
    assert inputs == original
    assert set(result["metrics"]) <= set(INFERENCE_COUNTERS)
    assert not set(result["metrics"]) & {"model_calls", "model_failures", "input_tokens",
                                       "output_tokens", "cache_tokens", "unknown_usage_calls"}
    assert all(type(count) is int and count >= 0 for count in result["metrics"].values())
    assert all(gap["kind"] in GAP_KINDS for gap in result["gaps"])
    evidence = {row["evidence_id"]: row for row in result["discovery"]["evidence"]}
    assert all(evidence_identity(row) == key for key, row in evidence.items())
    effective = {row["candidate_id"] for row in result["discovery"]["candidates"]}
    for candidate in result["discovery"]["candidates"]:
        assert set(candidate["evidence_ids"]) <= evidence.keys()
        for field in ("identity", "release", "upstream"):
            assert set(candidate[field]["evidence_ids"]) <= evidence.keys()
    for component in result["components"]:
        assert set(component["candidate_ids"]) <= effective
        assert set(component["source_candidate_ids"]) <= {
            row["candidate_id"] for row in inputs[0]["candidates"]}
    return result


def component(result, name):
    return next(row for row in result["components"] if row["name"] == name)


def reasons(result):
    return " ".join(row["detail"] for row in result["gaps"])


def test_generic_headers_split_into_unfamiliar_named_frameworks_without_io(monkeypatch):
    inputs = discover({
        "include/AsterFramework.h": "// interface\n",
        "include/CometFramework.hpp": "// interface\n",
    })
    source_id = inputs[0]["candidates"][0]["candidate_id"]

    def propose(stage, payload):
        assert stage == "curate"
        row, = payload["candidates"]
        assert row["candidate_id"] == source_id
        assert row["package_root"] == "include"
        assert not {"evidence", "files", "observations", "metadata"} & row.keys()
        assert row["context_paths"] == ["include/AsterFramework.h", "include/CometFramework.hpp"]
        return proposal(payload, [
            library("asterframework", [source_id], ["include/AsterFramework.h"]),
            library("cometframework", [source_id], ["include/CometFramework.hpp"]),
        ])

    def no_io(*args, **kwargs):
        raise AssertionError("curation attempted host I/O")

    monkeypatch.setattr(Path, "read_bytes", no_io)
    monkeypatch.setattr(Path, "read_text", no_io)
    monkeypatch.setattr(Path, "glob", no_io)
    monkeypatch.setattr(Path, "rglob", no_io)
    result = run(inputs, propose)
    assert [row["name"] for row in result["components"]] == ["asterframework", "cometframework"]
    assert result["metrics"]["uncertain_candidates"] == 0
    for candidate in result["discovery"]["candidates"]:
        assert candidate["identity"]["status"] == "inferred"
        assert candidate["release"]["status"] == "unknown"
        assert candidate["metadata"]["curation"]["source_candidate_ids"] == [source_id]


def family(payload, *, prefix="qx"):
    row, = payload["candidates"]
    identifier = row["candidate_id"]
    names = [prefix + "core", prefix + "paint"]
    libraries = [library(name, [identifier], [
        path for path in row["context_paths"] if Path(path).stem.casefold() == name
    ], kind="sdk-component") for name in names]
    groups = [{"name": prefix + "-sdk", "component_names": names, "candidate_ids": [identifier],
               "supporting_paths": row["context_paths"],
               "basis": "Shared namespace and authenticated SDK include subtree"}]
    return proposal(payload, libraries, groups)


def test_prefix_family_retains_components_and_inferred_group_not_package_boundary():
    inputs = discover({"QXSDK/include/QXCore.h": "// core", "QXSDK/include/QXPaint.h": "// paint"})
    result = run(inputs, lambda stage, payload: family(payload))
    assert {"qxcore", "qxpaint"} == {row["name"] for row in result["components"]}
    group, = result["sdk_groups"]
    assert group["component_ids"] == sorted(component(result, name)["component_id"]
                                             for name in ("qxcore", "qxpaint"))
    assert result["discovery"]["coverage"]["curation"]["grouping_status"] == "inferred"
    assert all(row["identity"]["status"] != "corroborated"
               for row in result["discovery"]["candidates"])


def test_prefix_collision_does_not_authorize_merging_independent_libraries():
    inputs = discover({"vendor/QXCore/QXCore.h": "// core", "vendor/QXPaint/QXPaint.h": "// paint"})

    def propose(stage, payload):
        return proposal(payload, [library("qx", [
            row["candidate_id"] for row in payload["candidates"]
        ], [path for row in payload["candidates"] for path in row["context_paths"]])])

    result = run(inputs, propose)
    assert {row["name"] for row in result["components"]} == {"qxcore", "qxpaint"}
    assert result["metrics"]["uncertain_candidates"] == 2
    assert "name-specific path" in reasons(result)


def test_prefix_collision_does_not_authorize_group_without_packaging_context():
    inputs = discover({"vendor/QXCore/QXCore.h": "// core", "vendor/QXPaint/QXPaint.h": "// paint"})

    def propose(stage, payload):
        libraries = [library(row["native_name"], [row["candidate_id"]], row["context_paths"],
                             kind="sdk-component") for row in payload["candidates"]]
        return proposal(payload, libraries, [{
            "name": "qx-sdk", "component_names": sorted(row["name"] for row in libraries),
            "candidate_ids": sorted(row["candidate_id"] for row in payload["candidates"]),
            "supporting_paths": sorted(path for row in libraries for path in row["supporting_paths"]),
            "basis": "Names have same prefix",
        }])

    result = run(inputs, propose)
    assert not result["sdk_groups"]
    assert {row["name"] for row in result["components"]} == {"qxcore", "qxpaint"}
    assert "coherent SDK packaging" in reasons(result)


def test_duplicate_copies_retain_roots_and_never_exchange_versions():
    inputs = merge_inputs(
        discover({"vendor/flux/flux.h": '#define FLUX_VERSION "1.2.3"\n'}),
        discover({"prefix/flux/flux.h": '#define FLUX_VERSION "4.5.6"\n'},
                 domain="workspace", root_id="build-root"),
    )

    def propose(stage, payload):
        return proposal(payload, [library("flux", [
            row["candidate_id"] for row in payload["candidates"]
        ], [path for row in payload["candidates"] for path in row["context_paths"]])])

    result = run(inputs, propose)
    curated, = result["components"]
    assert len(curated["candidate_ids"]) == 2
    copies = result["discovery"]["candidates"]
    assert {(row["root_id"], row["package_root"], row["release"]["value"]) for row in copies} == {
        ("target", "vendor/flux", "1.2.3"), ("build-root", "prefix/flux", "4.5.6")}
    assert {row["metadata"]["curation"]["domain"] for row in copies} == {"target", "workspace"}


def test_identical_root_strings_in_different_domains_cannot_alias_effective_ids():
    left = discover({"include/flux.h": '#define FLUX_VERSION "1.2.3"\n'})
    right = discover({"include/flux.h": '#define FLUX_VERSION "4.5.6"\n'},
                     domain="workspace", root_id="target")
    # Discovery's legacy candidate helper omits domain; accepted source IDs must still be unique.
    right[0]["candidates"][0]["candidate_id"] += "-workspace"
    inputs = merge_inputs(left, right)

    def propose(stage, payload):
        return proposal(payload, [library("flux", [row["candidate_id"] for row in payload["candidates"]],
                                         ["include/flux.h"])])

    result = run(inputs, propose)
    assert len(component(result, "flux")["candidate_ids"]) == 2
    assert {row["release"]["value"] for row in result["discovery"]["candidates"]} == {"1.2.3", "4.5.6"}


@pytest.mark.parametrize("disposition", ["rename", "reject", "uncertain"])
def test_corroborated_identity_release_upstream_and_metadata_are_preserved(disposition):
    inputs = discover({
        "vendor/zlib/zlib.h": '#define ZLIB_VERSION "1.3.1"\n',
        "vendor/zlib/README": "Package: zlib\nVersion: 1.3.1\nRepository: https://github.com/acme/zlib\n",
        "vendor/zlib/zlib.pc": "Name: zlib\nVersion: 1.3.1\nURL: https://github.com/acme/zlib\n",
        "vendor/zlib/Other.h": "// not zlib metadata\n",
    })
    original, = inputs[0]["candidates"]
    assert all(original[field]["status"] == "corroborated"
               for field in ("identity", "release", "upstream"))

    def propose(stage, payload):
        identifier = original["candidate_id"]
        if disposition == "rename":
            return proposal(payload, [library("other", [identifier], ["vendor/zlib/Other.h"])])
        return proposal(payload, **{disposition if disposition == "uncertain" else "rejected":
                                    [identifier]})

    result = run(inputs, propose)
    retained = next(row for row in result["discovery"]["candidates"] if row["native_name"] == "zlib")
    for field in ("identity", "release", "upstream", "repository", "observations", "evidence_ids"):
        assert retained[field] == original[field]
    assert retained["metadata"]["version"] == "1.3.1"
    assert result["metrics"]["uncertain_candidates"] == 1
    assert result["metrics"]["excluded_candidates"] == 0
    if disposition == "rename":
        renamed = next(row for row in result["discovery"]["candidates"] if row["native_name"] == "other")
        assert renamed["release"]["status"] == "unknown"
        assert renamed["upstream"]["status"] == "unknown"
        assert "version" not in renamed["metadata"]


def test_rejected_uncertain_and_unaccounted_have_distinct_explicit_accounting():
    inputs = discover({f"include/{name}/{name}.h": "// header\n" for name in ("first", "next", "last")})
    ids = sorted(row["candidate_id"] for row in inputs[0]["candidates"])
    result = run(inputs, lambda stage, payload: proposal(payload, rejected=[ids[0]], uncertain=[ids[1]]))
    assert result["metrics"]["excluded_candidates"] == 1
    assert result["metrics"]["uncertain_candidates"] == 2
    assert {row["candidate_id"]: row["decision"] for row in result["decisions"]} == {
        ids[0]: "rejected", ids[1]: "uncertain", ids[2]: "uncertain"}
    assert len(result["discovery"]["candidates"]) == 2
    assert "unaccounted" in reasons(result)


@pytest.mark.parametrize("mutation", [
    "schema", "count", "count-bool", "extra", "unknown-id", "unknown-path", "wrong-owner",
    "overlap", "selected-rejected", "duplicate-ids", "bad-kind", "unsorted",
    "oversized-name", "oversized-basis", "empty-basis", "no-paths", "status", "none", "kind-list",
])
def test_malformed_proposals_preserve_all_originals_with_named_gap(mutation):
    inputs = discover({"vendor/alpha/alpha.h": "// alpha", "vendor/beta/beta.h": "// beta"})

    def propose(stage, payload):
        result = retain(stage, payload)
        first, second = result["libraries"]
        if mutation == "schema":
            result["schema"] = "wrong"
        elif mutation == "count":
            result["input_records"] += 1
        elif mutation == "count-bool":
            result["input_records"] = True
        elif mutation == "extra":
            result["confidence"] = 1
        elif mutation == "unknown-id":
            first["candidate_ids"] = ["unowned"]
        elif mutation == "unknown-path":
            first["supporting_paths"] = ["include/not-accepted.h"]
        elif mutation == "wrong-owner":
            first["supporting_paths"] = second["supporting_paths"]
        elif mutation == "overlap":
            result.update(libraries=[], rejected_candidate_ids=first["candidate_ids"],
                          uncertain_candidate_ids=first["candidate_ids"])
        elif mutation == "selected-rejected":
            result["rejected_candidate_ids"] = first["candidate_ids"]
        elif mutation == "duplicate-ids":
            first["candidate_ids"] *= 2
        elif mutation == "bad-kind":
            first["kind"] = "corroborated-package"
        elif mutation == "kind-list":
            first["kind"] = []
        elif mutation == "unsorted":
            result["libraries"].reverse()
        elif mutation == "oversized-name":
            first["name"] = "a" * 257
        elif mutation == "oversized-basis":
            first["basis"] = "a" * (BOUNDS.field_bytes + 1)
        elif mutation == "empty-basis":
            first["basis"] = ""
        elif mutation == "no-paths":
            first["supporting_paths"] = []
        elif mutation == "status":
            first["status"] = "corroborated"
        elif mutation == "none":
            return None
        return result

    result = run(inputs, propose)
    assert {row["name"] for row in result["components"]} == {"alpha", "beta"}
    assert result["metrics"]["uncertain_candidates"] == 2
    assert "invalid proposal" in reasons(result)


@pytest.mark.parametrize("mutation", ["ids", "paths", "member", "kind", "duplicates", "name"])
def test_invalid_sdk_member_unions_and_references_are_not_published(mutation):
    inputs = discover({"QXSDK/include/QXCore.h": "// core", "QXSDK/include/QXPaint.h": "// paint"})

    def propose(stage, payload):
        result = family(payload)
        group, = result["sdk_groups"]
        if mutation == "ids":
            group["candidate_ids"] = ["unowned"]
        elif mutation == "paths":
            group["supporting_paths"] = group["supporting_paths"][:1]
        elif mutation == "member":
            group["component_names"] = ["not-selected", "qxcore"]
        elif mutation == "kind":
            result["libraries"][0]["kind"] = "library"
        elif mutation == "duplicates":
            group["component_names"] = ["qxcore", "qxcore"]
        elif mutation == "name":
            group["name"] = "../qx"
        return result

    result = run(inputs, propose)
    assert not result["sdk_groups"]
    assert result["metrics"]["uncertain_candidates"] == 1
    assert "invalid proposal" in reasons(result)


def test_batches_and_max_calls_retain_omitted_originals():
    inputs = discover({f"vendor/pkg{index}/pkg{index}.h": "// header" for index in range(5)})
    calls = []

    def propose(stage, payload):
        calls.append(payload)
        assert len(payload["candidates"]) <= 2
        return retain(stage, payload)

    result = run(inputs, propose, bounds=replace(BOUNDS, batch_candidates=2, max_calls=1))
    assert len(calls) == 1
    assert result["metrics"]["input_candidates"] == len(result["components"]) == 5
    assert result["metrics"]["omitted_candidates"] == 3
    assert result["metrics"]["uncertain_candidates"] == 3
    assert "max_calls" in reasons(result)


def test_payload_bytes_partition_batches_and_preserve_single_oversize_context():
    inputs = discover({f"vendor/pkg{index}/pkg{index}.h": "// header" for index in range(3)})
    payload_sizes = []
    run(inputs, lambda stage, payload: (payload_sizes.append(len(canonical_json(payload)))
                                       or retain(stage, payload)),
        bounds=replace(BOUNDS, batch_candidates=1))
    limit = max(payload_sizes)
    calls = []

    def propose(stage, payload):
        assert len(canonical_json(payload)) <= limit
        calls.append(payload["input_records"])
        return retain(stage, payload)

    result = run(inputs, propose, bounds=replace(BOUNDS, max_payload_bytes=limit))
    assert calls == [1, 1, 1]
    assert not result["gaps"]
    bounded = run(inputs, lambda *_: pytest.fail("oversized payload reached callback"),
                  bounds=replace(BOUNDS, max_payload_bytes=10))
    assert bounded["metrics"]["omitted_candidates"] == 3
    assert bounded["metrics"]["uncertain_candidates"] == 3
    assert "max_payload_bytes" in reasons(bounded)


def test_oversized_response_preserves_originals():
    inputs = discover({"include/alpha.h": "// header"})

    def propose(stage, payload):
        result = retain(stage, payload)
        result["libraries"][0]["basis"] = "x" * BOUNDS.max_payload_bytes
        return result

    result = run(inputs, propose)
    assert result["metrics"]["uncertain_candidates"] == 1
    assert "proposal exceeds max_payload_bytes" in reasons(result)


def test_component_limit_caps_inference_but_not_conservative_originals():
    inputs = discover({"include/Aster.h": "// header", "include/Comet.h": "// header"})

    def propose(stage, payload):
        identifier = payload["candidates"][0]["candidate_id"]
        return proposal(payload, [
            library("aster", [identifier], ["include/Aster.h"]),
            library("comet", [identifier], ["include/Comet.h"]),
        ])

    result = run(inputs, propose, bounds=replace(BOUNDS, component_limit=1))
    assert {row["name"] for row in result["components"]} == {"aster", "include"}
    assert result["metrics"]["omitted_candidates"] == 1
    assert result["metrics"]["uncertain_candidates"] == 1
    assert "component_limit" in reasons(result)


def test_group_limit_omits_groups_without_dropping_components():
    inputs = discover({
        f"SDK/include/{name}.h": "// header"
        for name in ("QXCore", "QXPaint", "RYCore", "RYPaint")
    })

    def propose(stage, payload):
        identifier = payload["candidates"][0]["candidate_id"]
        libraries = [library(Path(path).stem.casefold(), [identifier], [path], kind="sdk-component")
                     for path in payload["candidates"][0]["context_paths"]]
        groups = [{
            "name": prefix + "-sdk", "component_names": [prefix + "core", prefix + "paint"],
            "candidate_ids": [identifier], "supporting_paths": sorted(
                path for row in libraries if row["name"].startswith(prefix)
                for path in row["supporting_paths"]),
            "basis": "Shared namespace and SDK packaging",
        } for prefix in ("qx", "ry")]
        return proposal(payload, libraries, groups)

    result = run(inputs, propose, bounds=replace(BOUNDS, group_limit=1))
    assert len(result["sdk_groups"]) == 1
    assert {"qxcore", "qxpaint", "rycore", "rypaint"} <= {
        row["name"] for row in result["components"]}
    assert "group_limit" in reasons(result)


def test_context_file_bound_reports_omitted_catalog_paths_without_losing_evidence():
    inputs = discover({"include/alpha.h": "// header"})
    for index in range(5):
        inputs[1].append({**deepcopy(inputs[1][0]), "path": f"include/extra{index}.h"})
    calls = []

    def propose(stage, payload):
        row, = payload["candidates"]
        assert len(row["context_paths"]) == 2
        assert "include/alpha.h" in row["context_paths"]
        calls.append(payload)
        return retain(stage, payload)

    result = run(inputs, propose, bounds=replace(BOUNDS, files_per_root=2))
    assert len(calls) == 1
    assert result["metrics"]["omitted_files"] == 4
    assert "files_per_root" in reasons(result)
    assert all(row in result["discovery"]["evidence"] for row in inputs[0]["evidence"])


@pytest.mark.parametrize("failure", ["missing", "transport"])
def test_missing_or_failed_model_retains_originals_with_accounting(failure):
    inputs = discover({"include/alpha.h": "// header"})

    def fail(stage, payload):
        raise NativeInferenceError("deadline", "proposal timed out")

    result = run(inputs, None if failure == "missing" else fail)
    assert len(result["components"]) == 1
    assert result["metrics"]["uncertain_candidates"] == 1
    assert ("proposer unavailable" if failure == "missing" else "deadline") in reasons(result)


def test_callback_integrity_errors_are_not_masked():
    inputs = discover({"include/alpha.h": "// header"})

    def fail(stage, payload):
        raise NativeInputIntegrityError("accepted evidence changed")

    with pytest.raises(NativeInputIntegrityError, match="accepted evidence changed"):
        run(inputs, fail)


@pytest.mark.parametrize("damage", ["evidence", "reference", "catalog", "backing", "duplicate"])
def test_input_integrity_failure_occurs_before_model_call(damage):
    inputs = discover({"include/alpha.h": "// header"})
    if damage == "evidence":
        inputs[0]["evidence"][0]["value"] = "tampered"
    elif damage == "reference":
        inputs[0]["candidates"][0]["release"]["evidence_ids"].append("missing")
    elif damage == "catalog":
        inputs[1][0]["sha256"] = "b" * 64
    elif damage == "backing":
        inputs[1][0]["backing"] = {"path": "data/changed", "sha256": "b" * 64, "size_bytes": 0}
    elif damage == "duplicate":
        inputs[0]["candidates"].append({**inputs[0]["candidates"][0], "native_name": "other"})
    with pytest.raises(NativeInputIntegrityError):
        run(inputs, lambda *_: pytest.fail("invalid inputs reached model"))


def test_reader_filled_evidence_backing_is_accepted_when_catalog_backing_is_null():
    """The accepted catalog lists workspace files with a null backing; the discovery reader fills the
    exact-byte backing on the record it reads and the evidence carries it. Regression for the
    smoke-cpp run 2026-11-13-0001, which failed curate_components with "native evidence differs
    from accepted catalog" on every workspace header and license file."""
    discovery, files = discover({"include/alpha.h": "// header"}, domain="workspace", root_id="build-unit-1")
    assert all(row["backing"] is not None for row in discovery["evidence"] if row["domain"] == "workspace")
    catalog = [{**file, "backing": None} for file in files]
    result = run((discovery, catalog), None)
    assert result["schema"] == CURATION_SCHEMA
    assert len(result["components"]) == 1


def test_evidence_backing_with_another_identity_is_still_rejected():
    discovery, files = discover({"include/alpha.h": "// header"}, domain="workspace", root_id="build-unit-1")
    catalog = [{**file, "backing": None} for file in files]
    renamed = {}
    for row in discovery["evidence"]:
        if row["domain"] == "workspace":
            old = row["evidence_id"]
            row["backing"] = {"path": "data/other", "sha256": "b" * 64, "size_bytes": 1}
            row["evidence_id"] = renamed[old] = evidence_identity(row)
    text = canonical_json(discovery).decode()
    for old, new in renamed.items():
        text = text.replace(old, new)
    import json
    with pytest.raises(NativeInputIntegrityError, match="differs from accepted catalog"):
        run((json.loads(text), catalog), None)


def test_callback_payload_mutation_does_not_mutate_input_or_accepted_context():
    inputs = discover({"include/alpha.h": "// header"})

    def propose(stage, payload):
        result = retain(stage, payload)
        payload["candidates"][0]["metadata"] = {"injected": True}
        payload["candidates"][0]["evidence"] = [{"value": "not accepted"}]
        payload["candidates"][0]["context_paths"].append("fabricated/path.h")
        result["libraries"][0]["supporting_paths"] = ["fabricated/path.h"]
        return result

    result = run(inputs, propose)
    assert result["metrics"]["uncertain_candidates"] == 1
    assert all("injected" not in row["metadata"] for row in result["discovery"]["candidates"])


def test_recorded_batch_payload_omits_repeated_provenance_but_preserves_admitted_paths():
    fixture = json.loads((FIXTURES / "run-2026-11-17-0004-curation-batch.json").read_text())
    payloads = []

    def propose(stage, payload):
        payloads.append(deepcopy(payload))
        return retain(stage, payload)

    result = run((fixture["discovery"], fixture["files"]), propose)
    payload, = payloads
    assert len(canonical_json(payload)) < 3000
    assert len(canonical_json(payload)) < len(canonical_json(fixture)) / 3
    assert all(row["context_paths"] for row in payload["candidates"])
    assert {row["candidate_id"] for row in payload["candidates"]} == {
        row["candidate_id"] for row in fixture["discovery"]["candidates"]}
    assert all(row in result["discovery"]["evidence"] for row in fixture["discovery"]["evidence"])


def test_results_are_deterministic_under_input_reordering_and_repeated_calls():
    inputs = discover({"vendor/alpha/alpha.h": "// alpha", "vendor/beta/beta.h": "// beta"})
    expected = run(inputs)
    reversed_inputs = deepcopy(inputs)
    for field in ("candidates", "evidence", "gaps"):
        reversed_inputs[0][field].reverse()
    reversed_inputs[1].reverse()
    assert run(reversed_inputs) == expected
    assert run(inputs) == expected


def test_catalog_only_support_is_bound_as_resolving_path_evidence():
    inputs = discover({"include/alpha.h": "// header"})
    inputs[1].append({**deepcopy(inputs[1][0]), "path": "include/Unfamiliar.hpp"})

    def propose(stage, payload):
        return proposal(payload, [library("unfamiliar", [payload["candidates"][0]["candidate_id"]],
                                         ["include/Unfamiliar.hpp"])])

    result = run(inputs, propose)
    path_evidence, = [row for row in result["discovery"]["evidence"] if row["kind"] == "catalog_path"]
    assert path_evidence["path"] == path_evidence["selector"]["catalog_path"] == "include/Unfamiliar.hpp"
    assert path_evidence["sha256"] == inputs[1][1]["sha256"]
    assert path_evidence["evidence_id"] in result["discovery"]["candidates"][0]["identity"]["evidence_ids"]


def test_empty_discovery_does_not_call_model_or_invent_gaps():
    result = run(discover({}), lambda *_: pytest.fail("empty input reached model"))
    assert not result["components"] and not result["sdk_groups"] and not result["gaps"]
    assert all(value == 0 for value in result["metrics"].values())


def test_renamed_library_must_have_specific_paths_for_every_source_copy():
    inputs = merge_inputs(
        discover({"include/Specific.h": "// interface"}),
        discover({"other/include/Unrelated.h": "// interface"},
                 domain="workspace", root_id="build-root"),
    )

    def propose(stage, payload):
        return proposal(payload, [library("specific", [
            row["candidate_id"] for row in payload["candidates"]
        ], [path for row in payload["candidates"] for path in row["context_paths"]])])

    result = run(inputs, propose)
    assert result["metrics"]["uncertain_candidates"] == 2
    assert not any(row["name"] == "specific" for row in result["components"])
    assert "name-specific path evidence" in reasons(result)


def test_independently_named_inferred_original_is_retained_when_input_is_split():
    inputs = discover({
        "vendor/flux/flux.h": '#define FLUX_VERSION "1.2.3"\n',
        "vendor/flux/Companion.h": "// interface",
    })
    original, = inputs[0]["candidates"]
    assert original["identity"]["status"] == "inferred"

    def propose(stage, payload):
        return proposal(payload, [library("companion", [original["candidate_id"]],
                                         ["vendor/flux/Companion.h"])])

    result = run(inputs, propose)
    assert {row["name"] for row in result["components"]} == {"companion", "flux"}
    retained = next(row for row in result["discovery"]["candidates"] if row["native_name"] == "flux")
    assert retained["release"] == original["release"]
    assert "independently named" in reasons(result)


def test_repeated_sdk_group_across_batches_unions_paths_and_keeps_copies():
    inputs = discover({
        f"{root}/include/{name}.h": "// interface"
        for root in ("pack-one", "pack-two") for name in ("QXCore", "QXPaint")
    })
    result = run(inputs, lambda stage, payload: family(payload),
                 bounds=replace(BOUNDS, batch_candidates=1))
    assert result["metrics"]["uncertain_candidates"] == 0
    assert len(result["sdk_groups"]) == 1
    assert result["sdk_groups"][0]["supporting_paths"] == sorted(file["path"] for file in inputs[1])
    assert all(len(component(result, name)["candidate_ids"]) == 2 for name in ("qxcore", "qxpaint"))
    assert all(len(component(result, name)["source_candidate_ids"]) == 2
               for name in ("qxcore", "qxpaint"))


def test_oversized_input_field_retains_original_without_sending_partial_context():
    inputs = discover({"include/alpha.h": "// header"})
    inputs[0]["candidates"][0]["metadata"]["large_note"] = "x" * (BOUNDS.field_bytes + 1)
    result = run(inputs, lambda *_: pytest.fail("oversized field reached callback"))
    assert result["metrics"]["uncertain_candidates"] == result["metrics"]["omitted_candidates"] == 1
    assert result["discovery"]["candidates"][0]["metadata"]["large_note"] == "x" * (BOUNDS.field_bytes + 1)
    assert "field_bytes" in reasons(result)


def test_mandatory_oversized_fallback_does_not_consume_inferred_component_budget():
    inputs = discover({"vendor/alpha/alpha.h": "// interface", "vendor/beta/beta.h": "// interface"})
    first, second = sorted(inputs[0]["candidates"], key=lambda row: row["candidate_id"])
    first["metadata"]["large_note"] = "x" * (BOUNDS.field_bytes + 1)
    result = run(inputs, bounds=replace(BOUNDS, component_limit=1))
    selected = [row for row in result["decisions"] if row["decision"] == "selected"]
    assert [row["candidate_id"] for row in selected] == [second["candidate_id"]]
    assert len(result["components"]) == 2
    assert result["metrics"]["omitted_candidates"] == 1


def test_merging_same_local_component_with_conflicting_claims_retains_conflict_not_version():
    inputs = discover({
        "vendor/flux/flux.h": '#define FLUX_VERSION "1.2.3"\n',
        "vendor/flux/README": "Package: flux\nVersion: 1.2.3\n",
    })
    original = inputs[0]["candidates"][0]
    duplicate = deepcopy(original)
    duplicate["candidate_id"] += "-second-record"
    duplicate["release"]["value"] = "4.5.6"
    duplicate["metadata"]["version"] = "4.5.6"
    inputs[0]["candidates"].append(duplicate)

    def propose(stage, payload):
        return proposal(payload, [library("flux", [
            row["candidate_id"] for row in payload["candidates"]
        ], ["vendor/flux/flux.h"])])

    result = run(inputs, propose)
    merged, = result["discovery"]["candidates"]
    assert merged["release"]["status"] == "conflicted"
    assert merged["release"]["value"] is None
    assert merged["release"]["alternatives"] == ["1.2.3", "4.5.6"]
    assert "version" not in merged["metadata"]
    assert any(gap["kind"] == "version_conflict" for gap in result["gaps"])


def test_rejection_cannot_suppress_a_deterministic_conflicted_claim():
    inputs = discover({"vendor/flux/flux.h":
                       '#define FLUX_VERSION "1.2.3"\n#define FLUX_VERSION "4.5.6"\n'})
    original, = inputs[0]["candidates"]
    assert original["release"]["status"] == "conflicted"
    result = run(inputs, lambda stage, payload: proposal(
        payload, rejected=[original["candidate_id"]]))
    retained, = result["discovery"]["candidates"]
    assert retained["release"] == original["release"]
    assert result["metrics"]["excluded_candidates"] == 0
    assert result["metrics"]["uncertain_candidates"] == 1
    assert "cannot reject corroborated or conflicted" in reasons(result)


def test_shared_company_namespace_is_not_itself_coherent_sdk_packaging():
    inputs = discover({"company/QXCore/QXCore.h": "// core",
                       "company/QXPaint/QXPaint.h": "// paint"})

    def propose(stage, payload):
        libraries = [library(row["native_name"], [row["candidate_id"]], row["context_paths"],
                             kind="sdk-component") for row in payload["candidates"]]
        return proposal(payload, libraries, [{
            "name": "qx-sdk", "component_names": sorted(row["name"] for row in libraries),
            "candidate_ids": sorted(row["candidate_id"] for row in payload["candidates"]),
            "supporting_paths": sorted(path for row in libraries for path in row["supporting_paths"]),
            "basis": "Vendor namespace has shared name prefix",
        }])

    result = run(inputs, propose)
    assert not result["sdk_groups"]
    assert result["metrics"]["uncertain_candidates"] == 2
    assert "coherent SDK packaging" in reasons(result)


def test_over_cap_reply_that_validates_is_kept_under_a_named_budget_gap():
    """Run 2026-11-17-0003 (D-dependency_intelligence-1): every curation reply exceeded max_output_tokens and
    all 80 decisions became conservative originals although each reply was a complete, valid proposal."""
    inputs = discover({f"vendor/pkg{index}/pkg{index}.h": "// header" for index in range(3)})

    def propose(stage, payload):
        raise NativeInferenceOverCap(retain(stage, payload), tokens=5029, cap=4000)

    result = run(inputs, propose)
    assert len(result["components"]) == 3
    assert result["metrics"]["uncertain_candidates"] == 0
    assert result["metrics"]["curated_components"] == 3
    assert {row["decision"] for row in result["decisions"]} == {"selected"}
    assert not any(row["metadata"]["curation"]["conservative"] for row in result["discovery"]["candidates"])
    gap, = result["gaps"]
    assert gap["kind"] == "bounds" and gap["scope"].startswith("native-curation-batch-")
    assert "model_token_cap" in gap["detail"] and "3 candidates" in gap["detail"]
    assert "5029 of 4000 output tokens" in gap["detail"]
    assert gap["evidence_ids"] == sorted({ref for row in inputs[0]["candidates"] for ref in row["evidence_ids"]})
    assert result["discovery"]["gaps"][-1] == gap


def test_over_cap_reply_that_does_not_validate_stays_a_conservative_fallback():
    inputs = discover({"include/alpha.h": "// header"})

    def propose(stage, payload):
        broken = retain(stage, payload)
        broken["input_records"] = 99
        raise NativeInferenceOverCap(broken, tokens=9143, cap=4000)

    result = run(inputs, propose)
    assert result["metrics"]["uncertain_candidates"] == 1
    decision, = result["decisions"]
    assert decision["decision"] == "uncertain"
    assert "invalid proposal: proposal schema/input_records mismatch" in decision["reason"]
    assert "9143 of 4000 output tokens" in decision["reason"]
    assert all(row["metadata"]["curation"]["conservative"] for row in result["discovery"]["candidates"])
    assert not any("kept the validated proposal" in gap["detail"] for gap in result["gaps"])


def test_curation_batches_are_sized_to_the_output_token_cap():
    assert curation_batch_size(BOUNDS, None) == BOUNDS.batch_candidates
    assert curation_batch_size(BOUNDS, 4000) == (4000 - ENVELOPE_TOKENS) // DECISION_TOKENS == 29
    assert curation_batch_size(BOUNDS, 16000) == BOUNDS.batch_candidates
    assert curation_batch_size(BOUNDS, ENVELOPE_TOKENS) == 1
    assert curation_batch_size(replace(BOUNDS, batch_candidates=2), 16000) == 2
    with pytest.raises(ValueError):
        curation_batch_size(BOUNDS, 0)
    with pytest.raises(ValueError):
        curation_batch_size(BOUNDS, True)
    inputs = discover({f"vendor/pkg{index}/pkg{index}.h": "// header" for index in range(5)})
    sizes = []

    def propose(stage, payload):
        sizes.append(payload["input_records"])
        assert len(payload["candidates"]) == payload["input_records"]
        return retain(stage, payload)

    result = run(inputs, propose, max_output_tokens=ENVELOPE_TOKENS + 2 * DECISION_TOKENS)
    assert sizes == [2, 2, 1]
    assert not result["gaps"] and len(result["components"]) == 5
    unbounded = run(inputs, propose, max_output_tokens=None)
    assert sizes[3:] == [5]
    assert unbounded["components"] == result["components"]


def test_link_command_candidates_cite_their_run_evidence_paths_as_context():
    """Run 2026-11-17-0004 (D-dependency_intelligence-5): a candidate known only from a link command has
    run-owned evidence (domain run) at its build root; keying context by the candidate's domain left
    context_paths empty, and the reply citing the evidence path the request showed was rejected."""
    inputs = discover({}, invocations=[command(["cc", "-o", "app", "main.o", "-lfoo"])])
    candidate, = inputs[0]["candidates"]
    assert candidate["package_root"].startswith("@command/") and candidate["root_id"] == "unit-a"
    assert {row["domain"] for row in inputs[0]["evidence"]} == {"run"}
    seen = []

    def propose(stage, payload):
        seen.extend(payload["candidates"])
        return retain(stage, payload)

    result = run(inputs, propose)
    assert [row["context_paths"] for row in seen] == [[REF["path"]]]
    assert {row["decision"] for row in result["decisions"]} == {"selected"}
    assert result["metrics"]["uncertain_candidates"] == 0 and not result["gaps"]
    assert component(result, "foo")["supporting_paths"] == [REF["path"]]
    effective, = result["discovery"]["candidates"]
    assert effective["metadata"]["curation"]["supporting_paths"] == [REF["path"]]
    assert set(effective["evidence_ids"]) == set(candidate["evidence_ids"])


def test_request_rules_name_context_paths_as_the_exact_supporting_paths():
    inputs = discover({}, invocations=[command(["cc", "-o", "app", "main.o", "-lfoo"])])
    rules = []

    def propose(stage, payload):
        rules.append(payload["rules"])
        return retain(stage, payload)

    run(inputs, propose)
    rules_text, = rules
    assert "a candidate's context_paths are exactly the supporting_paths" in rules_text
    assert "one library entry listing every candidate_id" in rules_text


@pytest.mark.parametrize("shape", ["one-entry", "one-entry-per-candidate"])
def test_same_named_candidates_from_several_commands_become_one_library(shape):
    inputs = discover({}, invocations=[
        command(["cc", "-o", "app", "main.o", "-lfoo"], command_id="cmd-1"),
        command(["cc", "-o", "tool", "tool.o", "-lfoo"], command_id="cmd-2", row=1),
        command(["cc", "-o", "other", "other.o", "-lfoo"], root_id="unit-b", command_id="cmd-3", row=2),
    ])
    candidates = inputs[0]["candidates"]
    assert len(candidates) == 3 and {row["native_name"] for row in candidates} == {"foo"}
    assert len({row["package_root"] for row in candidates}) == 3
    assert {row["root_id"] for row in candidates} == {"unit-a", "unit-b"}

    def propose(stage, payload):
        rows = payload["candidates"]
        if shape == "one-entry":
            libraries = [library("foo", [row["candidate_id"] for row in rows],
                                 {path for row in rows for path in row["context_paths"]})]
        else:
            libraries = [library("foo", [row["candidate_id"]], row["context_paths"]) for row in rows]
        return proposal(payload, libraries)

    result = run(inputs, propose)
    assert {row["decision"] for row in result["decisions"]} == {"selected"}
    assert result["metrics"]["uncertain_candidates"] == 0 and not result["gaps"]
    foo = component(result, "foo")
    assert sorted(foo["source_candidate_ids"]) == sorted(row["candidate_id"] for row in candidates)
    assert len(foo["candidate_ids"]) == 3 and foo["supporting_paths"] == [REF["path"]]


def test_same_named_entries_with_conflicting_kinds_are_rejected_by_name():
    inputs = discover({}, invocations=[
        command(["cc", "-o", "app", "main.o", "-lfoo"], command_id="cmd-1"),
        command(["cc", "-o", "tool", "tool.o", "-lfoo"], command_id="cmd-2", row=1),
    ])

    def propose(stage, payload):
        rows = payload["candidates"]
        return proposal(payload, [
            library("foo", [rows[0]["candidate_id"]], rows[0]["context_paths"]),
            library("foo", [rows[1]["candidate_id"]], rows[1]["context_paths"], kind="sdk-component"),
        ])

    result = run(inputs, propose)
    assert result["metrics"]["uncertain_candidates"] == 2
    assert "duplicate library name foo with conflicting kinds" in reasons(result)


def test_path_outside_every_candidate_context_is_rejected_and_named():
    inputs = discover({"vendor/alpha/alpha.h": "// alpha"})
    identifier = inputs[0]["candidates"][0]["candidate_id"]

    def propose(stage, payload):
        row, = payload["candidates"]
        return proposal(payload, [library("alpha", [row["candidate_id"]],
                                          [*row["context_paths"], "fabricated/evil.h"])])

    result = run(inputs, propose)
    assert result["metrics"]["uncertain_candidates"] == 1
    gap, = [row for row in result["gaps"] if row["kind"] == "unsupported_metadata"]
    assert gap["scope"] == identifier
    assert "library alpha paths are not exact accepted context for its IDs" in gap["detail"]
    assert "outside every referenced candidate's context_paths: fabricated/evil.h" in gap["detail"]
    assert "no cited context path" not in gap["detail"]


def test_candidate_without_a_cited_context_path_is_named_in_the_gap():
    inputs = discover({"vendor/alpha/alpha.h": "// alpha", "vendor/beta/beta.h": "// beta"})
    by_name = {row["native_name"]: row["candidate_id"] for row in inputs[0]["candidates"]}

    def propose(stage, payload):
        rows = {row["native_name"]: row for row in payload["candidates"]}
        return proposal(payload, [library("alpha", [by_name["alpha"], by_name["beta"]],
                                          rows["alpha"]["context_paths"])])

    result = run(inputs, propose)
    assert result["metrics"]["uncertain_candidates"] == 2
    detail = reasons(result)
    assert f"referenced candidates with no cited context path: {by_name['beta']}" in detail
    assert "outside every referenced" not in detail


def test_long_offender_lists_are_truncated_with_a_count():
    inputs = discover({"vendor/alpha/alpha.h": "// alpha"})

    def propose(stage, payload):
        row, = payload["candidates"]
        return proposal(payload, [library("alpha", [row["candidate_id"]],
                                          [*row["context_paths"], *(f"fake/{index}.h" for index in range(7))])])

    result = run(inputs, propose)
    detail = reasons(result)
    assert "fake/0.h, fake/1.h, fake/2.h, fake/3.h, fake/4.h (+2 more)" in detail


def test_run_0004_recorded_curation_batch_passes_validation_after_the_fix():
    """Three candidates of one recorded curate reply of run 2026-11-17-0004 (identifiers, evidence and
    reply entries verbatim): two gcc-s link-flag candidates from different commands and smoke-lz4, each
    cited with the run object path the request showed, which the validator rejected as outside context."""
    fixture = json.loads((FIXTURES / "run-2026-11-17-0004-curation-batch.json").read_text())
    object_path = "data/shared/objects/ef838f97bd3f2d67cf4c79834300ce9ca6475e7e8d34951529d45d8e1eac859c"
    assert all(row["domain"] == "run" and row["path"] == object_path for row in fixture["discovery"]["evidence"])
    assert [row["name"] for row in fixture["proposal"]["libraries"]] == ["gcc-s", "gcc-s", "smoke-lz4"]
    seen = []

    def propose(stage, payload):
        assert stage == "curate"
        seen.extend(payload["candidates"])
        return deepcopy(fixture["proposal"])

    result = run((fixture["discovery"], fixture["files"]), propose)
    assert all(row["context_paths"] == [object_path] for row in seen)
    assert {row["candidate_id"]: row["decision"] for row in result["decisions"]} == {
        row["candidate_id"]: "selected" for row in fixture["discovery"]["candidates"]}
    assert result["metrics"]["uncertain_candidates"] == 0 and not result["gaps"]
    assert sorted(component(result, "gcc-s")["source_candidate_ids"]) == [
        "native-dependency-876e3e0ab9ff1fb6b46106abe2354abd",
        "native-dependency-8e99190ffe22f12941c2a4d67475d9b2"]
    assert component(result, "gcc-s")["supporting_paths"] == [object_path]
    assert component(result, "smoke-lz4")["source_candidate_ids"] == [
        "native-dependency-874022ed01b63797c993ce561fb28ad4"]
def test_curation_task_guidance_agrees_with_single_entry_per_name_rule():
    guidance_path = (
        Path(__file__).resolve().parents[3]
        / "pipeline/guidance/tasks/dependency-intelligence/native_component_curation.md"
    )
    text = guidance_path.read_text(encoding="utf-8")
    assert "Keep separate library entries for distinct roots even when the names repeat" not in text
    assert "name` appears once" in text
    assert '"library"' in text and '"sdk-component"' in text
    assert "context_paths" in text


def test_enclosing_parent_locality_folds_into_nested_child_root_for_same_library():
    discovery, files = discover(
        {
            "vendor/parent_mod/helper.h": "void helper(void);\n",
            "vendor/parent_mod/sdl3_gfx/SDL3_rotozoom.h": "void rotozoom(void);\n",
        }
    )
    # Simulate an enclosing parent root alongside the nested embedded library root.
    assert len(discovery["candidates"]) == 1
    parent_cand = discovery["candidates"][0]
    assert parent_cand["package_root"] == "vendor/parent_mod"
    child_cand = deepcopy(parent_cand)
    child_cand["candidate_id"] = "native-dependency-nested-sdl3-gfx"
    child_cand["native_name"] = "sdl3-gfx"
    child_cand["package_root"] = "vendor/parent_mod/sdl3_gfx"
    child_ev = [
        ev["evidence_id"]
        for ev in discovery["evidence"]
        if str(ev.get("path", "")).startswith("vendor/parent_mod/sdl3_gfx/")
    ]
    child_cand["evidence_ids"] = child_ev
    child_cand["identity"]["evidence_ids"] = child_ev
    discovery["candidates"].append(child_cand)

    def propose(_stage, payload):
        all_ids = [row["candidate_id"] for row in payload["candidates"]]
        return proposal(
            payload,
            [library("sdl3-gfx", all_ids, ["vendor/parent_mod/sdl3_gfx/SDL3_rotozoom.h"])],
        )

    result = run((discovery, files), propose)
    assert [row["package_root"] for row in result["discovery"]["candidates"]] == [
        "vendor/parent_mod/sdl3_gfx"
    ]
    assert [row["name"] for row in result["components"]] == ["sdl3-gfx"]
    assert len(result["components"][0]["candidate_ids"]) == 1
