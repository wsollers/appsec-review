from __future__ import annotations

import ast
from fnmatch import fnmatch
import inspect
import json

import pytest

from appsec_review.interchange import validate_unit_output
from appsec_review.jobs.artifacts import (
    BINARY_EVIDENCE,
    BUILD_UNITS,
    CATALOG_DOCUMENTS,
    COMPONENTS as COMPONENTS_ARTIFACT,
    DECLARATION_SYMBOLS,
    MODEL_PREFLIGHT,
    REVIEW_INTAKE,
    SOURCE_FILES,
    TARGET_ARTIFACT_INPUTS,
    TARGET_DOCUMENTS,
)
from appsec_review.jobs.job_target_catalog import CONSUMES, PRODUCES, job as catalog
from appsec_review.runtime.contracts import DispatchClass, TargetAccess, validate_job_artifacts
from tests.unit.job_target_catalog.support import COMPILE, PARTITION, context, handler, partition


def test_every_input_requirement_field_and_dispatch_policy_is_pinned():
    assert CONSUMES == (MODEL_PREFLIGHT, BINARY_EVIDENCE, REVIEW_INTAKE)
    assert PRODUCES == (
        TARGET_ARTIFACT_INPUTS,
        SOURCE_FILES,
        DECLARATION_SYMBOLS,
        COMPONENTS_ARTIFACT,
        TARGET_DOCUMENTS,
        BUILD_UNITS,
        CATALOG_DOCUMENTS,
    )
    job = catalog.build_job()
    validate_job_artifacts(job)
    assert job.produces == PRODUCES
    assert job.consumes == CONSUMES
    assert job.consumed_jobs == ("job_review_intake",)
    assert job.upstream_jobs == ("job_review_intake",)
    assert job.all_dependencies == ("job_review_intake",)
    assert (job.dispatch, job.target_access, job.strict_gaps) == (
        DispatchClass.REVIEW_GRAPH,
        TargetAccess.CHECKOUT,
        True,
    )


def test_every_dataset_field_is_pinned():
    expected = [
        (
            TARGET_ARTIFACT_INPUTS,
            "target_artifact_inputs",
            "appsec-review/target-artifact-intake/1",
            "*.json",
            "json",
            False,
            (),
        ),
        (
            SOURCE_FILES,
            "source_files",
            "appsec-review/retrieval-index/2",
            "**/*.sqlite",
            "sqlite",
            False,
            ("source",),
        ),
        (
            DECLARATION_SYMBOLS,
            "declaration_symbols",
            "appsec-review/retrieval-index/2",
            "**/*.sqlite",
            "sqlite",
            False,
            ("analysis",),
        ),
        (
            COMPONENTS_ARTIFACT,
            "components",
            "appsec-review/retrieval-index/2",
            "**/*.sqlite",
            "sqlite",
            False,
            ("components",),
        ),
        (
            TARGET_DOCUMENTS,
            "target_documents",
            "appsec-review/retrieval-index/2",
            "**/*.sqlite",
            "sqlite",
            False,
            ("documents",),
        ),
        (
            BUILD_UNITS,
            "build_units",
            "appsec-review/retrieval-index/2",
            "**/*.sqlite",
            "sqlite",
            False,
            ("build",),
        ),
        (
            CATALOG_DOCUMENTS,
            "catalog_documents",
            "appsec-review/target-catalog/1",
            "*.json",
            "json",
            False,
            (),
        ),
    ]
    assert len(PRODUCES) == len(expected)
    for art, (expected_art, name, schema, pattern, kind, optional, indexes) in zip(PRODUCES, expected):
        assert art is expected_art
        assert art.job == "job_target_catalog"
        assert (art.name, art.schema, art.pattern, art.kind, art.optional, art.indexes) == (
            name,
            schema,
            pattern,
            kind,
            optional,
            indexes,
        )


def test_each_handler_artifact_name_schema_and_read_write_boundary_is_pinned():
    tree = ast.parse(inspect.getsource(catalog))
    functions = {node.name: node for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
    outputs = {}
    writers = {}
    schemas = {}
    index_schemas = {}
    for name, function in functions.items():
        if name == "build_job":
            continue
        for node in ast.walk(function):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id == "_artifact":
                    outputs.setdefault(name, []).append(ast.literal_eval(node.args[1]))
                if node.func.id in {"IndexBuilder", "atomic_bytes", "write_manifest", "write_json"}:
                    writers.setdefault(name, []).append(node.func.id)
                if node.func.id == "IndexIdentity" and len(node.args) > 1:
                    index_schemas[name] = ast.literal_eval(node.args[1])
            if isinstance(node, ast.Dict):
                for key, value in zip(node.keys, node.values):
                    if isinstance(key, ast.Constant) and key.value == "schema" and isinstance(value, ast.Constant):
                        schemas.setdefault(name, set()).add(value.value)
    assert outputs == {
        "partition": ["artifact-inputs.json", "repository-partition.json"],
        "census": ["language-census.json"],
        "projects": ["projects.json"],
        "build_systems": ["build-systems.json"],
        "compile_commands": ["compile-commands.json"],
        "build_targets": ["build-targets.json"],
        "components": ["components.json"],
        "dependencies": ["dependencies.json"],
        "publish": ["target-catalog.json"],
    }
    assert schemas == {
        "partition": {
            "appsec-review/target-artifact-intake/1",
            "appsec-review/target-artifact-inputs/1",
            "appsec-review/repository-partition/1",
        },
        "census": {"appsec-review/language-census/1"},
        "projects": {"appsec-review/project-catalog/1"},
        "build_systems": {"appsec-review/build-systems/4"},
        "compile_commands": {"appsec-review/compile-commands/1"},
        "build_targets": {"appsec-review/build-targets/2"},
        "components": {"appsec-review/component-catalog/1"},
        "dependencies": {"appsec-review/dependency-catalog/1"},
        "symbol_index": {"appsec-review/retrieval-index/2"},
        "component_index": {"appsec-review/retrieval-index/2"},
        "publish": {"appsec-review/retrieval-index/2", "appsec-review/target-catalog/1"},
    }
    assert writers == {
        "_artifact": ["write_json"],
        "partition": ["atomic_bytes"],
        "path_index": ["IndexBuilder"],
        "symbol_index": ["IndexBuilder"],
        "component_index": ["IndexBuilder"],
        "document_index": ["IndexBuilder"],
        "publish": ["IndexBuilder", "write_manifest"],
    }
    assert index_schemas == {
        "path_index": "appsec-review/retrieval-index/2",
        "document_index": "appsec-review/retrieval-index/2",
    }


@pytest.mark.parametrize(("filename", "schema"), [
    ("build-systems.json", "appsec-review/build-systems/4"),
    ("build-targets.json", "appsec-review/build-targets/2"),
    ("compile-commands.json", "appsec-review/compile-commands/1"),
    ("components.json", "appsec-review/component-catalog/1"),
    ("dependencies.json", "appsec-review/dependency-catalog/1"),
    ("language-census.json", "appsec-review/language-census/1"),
    ("projects.json", "appsec-review/project-catalog/1"),
    ("repository-partition.json", "appsec-review/repository-partition/1"),
    ("target-catalog.json", "appsec-review/target-catalog/1"),
], ids=["systems", "targets", "compile", "components", "dependencies", "languages", "projects", "partition", "catalog"])
def test_catalog_artifact_writer_stays_inside_declared_glob(tmp_path, filename, schema):
    unit = context(tmp_path, "contract")
    result = catalog._artifact(unit, filename, {"schema": schema, "fixture": 1})
    assert result["path"] == f"jobs/job_target_catalog/default/attempt_0001/out/catalog_documents/{filename}"
    assert fnmatch(filename, CATALOG_DOCUMENTS.pattern)
    assert json.loads((unit.job.run_root / result["path"]).read_text(encoding="utf-8")) == {
        "schema": schema,
        "fixture": 1,
    }
    if filename == "target-catalog.json":
        assert schema == CATALOG_DOCUMENTS.schema


def test_missing_compile_database_satisfies_required_typed_gap_contract(tmp_path):
    unit = context(tmp_path, COMPILE, {PARTITION: partition()})
    result = handler(COMPILE)(unit)
    validate_unit_output(result, unit_id=COMPILE, strict_gaps=True)
    [gap] = result["gaps"]
    assert gap["code"] == "producer_reported_gap"
    assert gap["unit_id"] == COMPILE and gap["scope_id"] == "compile_commands.json"
