from __future__ import annotations

from pathlib import Path
import json
from types import SimpleNamespace

import pytest

from appsec_review.config import load_config
from appsec_review.jobs.job_target_catalog import job as catalog
from tests.unit.job_target_catalog.support import (
    COMPILE, COMPONENTS, DEPENDENCIES, INDEX_UNITS, PARTITION, PROJECTS, SYSTEMS, TARGETS,
    context,
)


OPENAPI = b'{"openapi":"3.0.3","paths":{"/x":{"get":{},"post":{}}}}'


def _catalog_repair_projection(tmp_path, openapi_raw, gradle="build.gradle"):
    from appsec_review.interchange import validate_unit_output
    from appsec_review.jobs.job_target_catalog.reader import load_accepted_catalog
    from appsec_review.retrieval import RetrievalCore
    from appsec_review.indexing.store import accepted_handoff
    from appsec_review.storage import file_sha256
    from tests.handoff_fixture import write_fixture_handoff
    from tests.unit.job_target_catalog.support import source

    unit = context(tmp_path, PARTITION)
    unit.job.run_root = tmp_path / "2026-11-20-5196"
    unit.job.attempt_root = unit.job.run_root / "jobs/job_target_catalog/default/attempt_0001"
    repository = tmp_path / "repository"
    repository.mkdir()
    unit.job.repository_root = repository
    unit.job.config.inventory_max_file_bytes = 80_000
    unit.job.config.job_id = "job_target_catalog"
    unit.job.run_id = unit.job.run_root.name
    unit.job.orchestration = {}
    source(unit, gradle, (
        b"plugins { id 'com.android.application' }\nandroid { compileSdk 35 }\n"
        + b"// padding\n" * 7000), None)
    source(unit, "bad/package.json", b"[]", None)
    source(unit, "good/package.json", b'{"dependencies":{"good":"^1"}}', None)
    raw = "# café\r\ndef present():\r\n    pass\r\n".encode()
    entry = source(unit, "present.py", raw)
    source(unit, "omitted.py", b"def omitted():\n" + b"# padding\n" * 9000)
    api_entry = source(unit, "openapi.json", openapi_raw, None)
    root, attempt = unit.job.run_root, unit.job.attempt_root
    job = catalog.build_job()
    orig_pkg = catalog.descriptor_package
    catalog.descriptor_package = lambda *a, **kw: orig_pkg(*a, max_file_bytes=65_536, **kw)
    try:
        for task in job.units:
            unit.unit_id = task.unit_id
            unit.outputs[task.unit_id] = task.handler(unit)
            validate_unit_output(unit.outputs[task.unit_id], unit_id=task.unit_id, strict_gaps=True)
    finally:
        catalog.descriptor_package = orig_pkg
    identity = {"job_id": job.job_id, "source_fingerprint": unit.job.source_fingerprint,
                "schema_identity": job.schema_identity}
    write_fixture_handoff(root, attempt / "handoff.json", {
        **identity, "completion_status": "COMPLETED_WITH_GAPS",
        "outputs": unit.outputs,
    })
    digest = accepted_handoff(unit.job.run_root, "job_target_catalog").sha256
    accepted = load_accepted_catalog(root)
    assert accepted["catalog_handoff_sha256"] == digest
    android = next(build for build in accepted["build_units"] if build["build_system"] == "gradle")
    assert android["required_image_profile"] == "android"
    assert android["descriptor_facts"]["compile_sdk"] == "35"
    assert android["descriptor_package"]["documents"] == []
    assert any("omitted.py" in gap["path"] for gap in accepted["gaps"] if isinstance(gap, dict))
    dependencies = unit.outputs[DEPENDENCIES]
    assert [item["name"] for item in dependencies["dependencies"]] == ["good"]
    assert any(gap["code"] == "parser_error" for gap in dependencies["gaps"])
    published = unit.outputs["publish_catalog.publish_handoff"]
    core = RetrievalCore(root.parent, root.name, manifest_path=root / published["index_manifest"]["path"],
                         manifest_sha256=published["index_manifest"]["sha256"])
    [coverage] = core.coverage(indexes=["analysis"])["results"]
    assert coverage["coverage"][0]["status"] == "partial"
    assert coverage["coverage"][0]["gap"] == unit.outputs[INDEX_UNITS[1]]["gaps"][0]["gap_id"]
    [symbol] = core.find(indexes=["analysis"], kind="symbol", name="present")["results"]
    location = symbol["location"]
    assert location["file_sha256"] == entry["sha256"]
    assert raw[location["start_byte"]:location["end_byte"]] == b"def present():\r\n"
    assert len(core.find(indexes=["documents"], kind="document_record")["results"]) == 2
    return core, api_entry


def test_catalog_repairs_reach_admitted_reader_and_retrieval_projection(tmp_path):
    _catalog_repair_projection(tmp_path, OPENAPI)


def test_a_run_from_before_the_source_rule_keeps_its_components_and_a_fresh_one_adds(tmp_path, monkeypatch):
    from appsec_review.jobs.job_target_catalog.reader import load_accepted_catalog
    from appsec_review.jobs.job_target_catalog.source_components import SourceComponents
    from appsec_review.reporting.target_classes import new_components

    def run(name):
        program = tmp_path / name / "target/server/main.cpp"
        program.parent.mkdir(parents=True)
        program.write_bytes(b"#include <sys/socket.h>\nint main() {\n  return listen(3, 5);\n}\n")
        return _catalog_repair_projection(tmp_path / name, OPENAPI, "app/build.gradle")[0].run_root

    with monkeypatch.context() as before:
        before.setattr(catalog, "source_components", lambda *args, **options: SourceComponents())
        old = run("old")
    known = load_accepted_catalog(old)["components"]
    count, found = new_components(old, tmp_path / "old/target")
    added = found.records(count)
    assert [(item["root"], item["found_by"]) for item in added] == [("server", "listening-source")]
    assert load_accepted_catalog(run("fresh"))["components"] == (*known, *added)


@pytest.mark.parametrize("layout", ["tabs", "escaped", "literal", "tabs-crlf-escaped"])
def test_openapi_json_unicode_and_whitespace_reach_admitted_reader(tmp_path, layout):
    route = "/orders" if layout == "tabs" else "/\U0001f600"
    operation = {"operationId": "orders\U0001f600",
                 "parameters": [{"name": "query\U0001f680", "in": "query"}],
                 "responses": {"200": {"description": "ok"}}}
    spec = {"openapi": "3.0.3", "paths": {route: {"get": operation, "post": operation}}}
    indent = "\t" if layout.startswith("tabs") else "  "
    escaped = layout != "literal"
    text = json.dumps(spec, indent=indent, ensure_ascii=escaped)
    newline = "\r\n" if "crlf" in layout else "\n"
    raw = text.replace("\n", newline).encode()
    core, entry = _catalog_repair_projection(tmp_path, raw)
    rows = core.find(indexes=["documents"], kind="document_record")["results"]
    assert {row["payload"]["fields"]["method"] for row in rows} == {"GET", "POST"}
    for row in rows:
        fields, location = row["payload"]["fields"], row["location"]
        assert row["payload"]["authority"] == "declared"
        assert fields["route"] == route
        assert fields["operation_id"] == operation["operationId"]
        assert fields["parameters"] == operation["parameters"]
        assert location["file_sha256"] == entry["sha256"]
        method = fields["method"].lower()
        block = json.dumps(operation, indent=indent, ensure_ascii=escaped).splitlines()
        expected = (indent * 3 + f'"{method}": ' + block[0] + "\n"
                    + "\n".join(indent * 3 + line for line in block[1:])
                    + ("," if method == "get" else "") + "\n").replace("\n", newline).encode()
        assert raw[location["start_byte"]:location["end_byte"]] == expected

EXPECTED = {
    PARTITION: (),
    "repository_discovery.census_languages": (PARTITION,),
    SYSTEMS: (PARTITION,),
    PROJECTS: (PARTITION, SYSTEMS),
    COMPILE: (PARTITION,),
    TARGETS: (SYSTEMS, COMPILE, PARTITION),
    COMPONENTS: (PROJECTS, PARTITION),
    DEPENDENCIES: (COMPONENTS,),
    INDEX_UNITS[0]: (PARTITION,),
    INDEX_UNITS[1]: (PARTITION,),
    INDEX_UNITS[2]: (COMPONENTS,),
    INDEX_UNITS[3]: (PARTITION,),
    "publish_catalog.validate_catalog": INDEX_UNITS,
    "publish_catalog.publish_handoff": (
        "publish_catalog.validate_catalog", TARGETS, DEPENDENCIES,
        "repository_discovery.census_languages",
    ),
}


def test_graph_ids_dependencies_validators_and_result_identity():
    job = catalog.build_job()
    assert (job.job_id, job.name, job.schema_identity) == (
        "job_target_catalog", "target_catalog", "appsec-review/target-catalog-job/1")
    assert job.strict_gaps is True
    assert {unit.unit_id: unit.dependencies for unit in job.units} == EXPECTED
    assert [unit.handler.__name__ for unit in job.units] == [
        "partition", "census", "build_systems", "projects", "compile_commands", "build_targets",
        "components", "dependencies", "path_index", "symbol_index", "component_index",
        "document_index", "validate_catalog", "publish",
    ]
    assert job.input_validators == (catalog._validate_config,)
    assert job.output_validators == ()
    assert job.result_transform is None
    assert all(unit.output_validators == () for unit in job.units)
    result = {"status": "SUCCEEDED", "outputs": {"example": {"value": 1}}}
    assert job.finalize_result(SimpleNamespace(), result) is result


def test_shipped_configuration_matches_topology():
    config = load_config(Path(__file__).resolve().parents[3] / "appsec-review.toml").job("job_target_catalog")
    catalog._validate_config(SimpleNamespace(config=config), None)
    assert tuple(config.steps) == tuple(catalog.TOPOLOGY)
    for step, tasks in catalog.TOPOLOGY.items():
        assert tuple(config.step(step).tasks) == tasks


@pytest.mark.parametrize("bad_step", ["steps", *sorted(catalog.TOPOLOGY)])
def test_configuration_rejects_missing_steps_and_task_order(bad_step):
    steps = dict(catalog.TOPOLOGY)
    if bad_step == "steps":
        steps.pop("publish_catalog")
    config = SimpleNamespace(steps=steps, step=lambda name: SimpleNamespace(
        tasks=tuple(reversed(catalog.TOPOLOGY[name])) if name == bad_step else catalog.TOPOLOGY[name]))
    message = ("target catalog topology does not match configuration" if bad_step == "steps"
               else f"target catalog task order mismatch: {bad_step}")
    with pytest.raises(catalog.CatalogConfigurationError, match=f"^{message}$"):
        catalog._validate_config(SimpleNamespace(config=config), None)


@pytest.mark.parametrize("unit_id", sorted(EXPECTED))
def test_injected_failure_is_scoped_before_any_handler_read(tmp_path, unit_id):
    job = catalog.build_job(fail_task=unit_id)
    unit = next(unit for unit in job.units if unit.unit_id == unit_id)
    ctx = context(tmp_path, unit_id)
    with pytest.raises(catalog.TargetCatalogFailed, match=f"^injected bounded failure: {unit_id}$"):
        unit.handler(ctx)
    assert ctx.reads == [] and ctx.events == []
