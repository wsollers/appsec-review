from __future__ import annotations

from dataclasses import asdict, replace
import hashlib
from pathlib import Path, PurePosixPath
from types import SimpleNamespace

from appsec_review.graph.contract import AUTHORITY, GRAPH_FACT_SCHEMA, admissibility, fact_identity
from appsec_review.jobs.cataloging import LANGUAGES, manifest_ecosystem
from appsec_review.jobs.job_security_tagging.job import _taxonomy
from appsec_review.jobs.job_security_tagging.producers import Row, Scope, read_project_sources
from appsec_review.retrieval import EntityKind, LogicalIdentity, SourceLocation
from appsec_review.runtime import UnitContext
from appsec_review.storage import file_sha256

ROOT = Path(__file__).resolve().parents[3]
SNAPSHOT = "target-sha256:" + "7" * 64
DATA = b"query(user_input)\n"


def settings():
    taxonomy = {}
    for key, name in (("vocabulary", "vocabulary"), ("capability_rules", "capability-rules"),
                      ("crosswalk", "crosswalk")):
        path = f"data/reference/taxonomy/{name}.json"
        taxonomy[f"{key}_path"] = path
        taxonomy[f"{key}_sha256"] = file_sha256(ROOT / path)
    return {"taxonomy": taxonomy, "max_entities_per_shard": 100, "max_assignments": 200}


def taxonomy():
    return _taxonomy(ROOT, settings())


def scope(components=None):
    project = LogicalIdentity.derive(EntityKind.PROJECT, SNAPSHOT, {"fixture": "project"}).value
    component = LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"fixture": "component"}).value
    if components is None:
        components = ({"component_id": "component:app", "logical_id": component,
                       "root": ".", "manifest": None, "ecosystem": "python"},)
    return Scope(SNAPSHOT, {"kind": "project", "logical_id": project, "project_id": project,
                            "component_id": None}, tuple(components))


def shard(name="graph", shard_id="scope", digest="a"):
    return {"name": name, "shard_id": shard_id, "sha256": digest * 64,
            "producer": {"job": "job_code_graph_index", "scope_id": "scope", "attempt_id": "attempt:1"}}


def fact(klass="sql_query", *, family="sink_site", language="python", path="src/app.py",
         data=DATA, component="component:app", scope_id="scope", start=0, end=None, argument=0):
    end = len(data.rstrip(b"\n")) if end is None else end
    location = SourceLocation(SNAPSHOT, path, hashlib.sha256(data).hexdigest(),
                              start, end, 1, 1, start + 1, end + 1, {}, "codeql-exact", 1.0)
    field = "source_class" if family == "entry_point" else "sink_class"
    native = {"scope_id": scope_id, "path": path, "start_byte": start, "end_byte": end, field: klass}
    result = {field: klass, "catalog_rule": f"fixture.{klass}", "model": "fixture",
              "enclosing_function": {"symbol": None, "display": "handler"}}
    if family == "sink_site":
        native["argument_index"] = -1 if argument is None else argument
        result["argument_index"] = argument
    payload = {
        "schema": GRAPH_FACT_SCHEMA, "family": family, "authority": AUTHORITY,
        "producer": {"name": "codeql-export", "tool_version": "2.24.0", "export_pack_sha256": "c" * 64,
                     "catalog_version": "fixture/1", "rule_version": "graph-normalize/2"},
        "scope": {"scope_id": scope_id, "language": language, "build_unit_id": "build:1",
                  "component_id": component},
        "exact": True, "coverage_status": "complete", "gaps": [],
        "cross_check": {"rule": "graph-cross-check/1", "state": "not_covered", "producers": []},
        "upstream": [{"index": "source", "shard_id": "source", "sha256": "b" * 64}],
        "result": result,
    }
    payload["admissibility"] = admissibility(payload)
    identity = fact_identity(family, SNAPSHOT, native).value
    return Row(identity, family, identity, klass, payload, asdict(location))


def payload_change(row, **changes):
    payload = {**row.payload, **changes}
    payload["admissibility"] = admissibility(payload)
    return replace(row, payload=payload)


class CannedIndexes:
    """Only accepted-index/source I/O is faked; mapping, validation and identities stay real."""

    def __init__(self, rows=(), *, groups=None, data=DATA, missing=False):
        self.groups = groups if groups is not None else ([] if missing else [(shard(), list(rows))])
        self.data = data
        self.reads = []
        self.source_reads = []
        self.target_snapshot = SNAPSHOT

    def shards(self, name):
        return [identity for identity, _ in self.groups if identity["name"] == name]

    def rows(self, identity, kinds, limit):
        self.reads.append((identity, kinds, limit))
        rows = [row for item, rows in self.groups if item == identity for row in rows if row.kind in kinds]
        rows.sort(key=lambda row: row.identity)
        return rows[:limit], len(rows) > limit

    def each_row(self, identity, kinds, limit):
        rows, capped = self.rows(identity, kinds, limit)
        yield from rows
        if capped:
            yield None

    def source_bytes(self, location):
        self.source_reads.append(dict(location))
        if isinstance(self.data, Exception):
            raise self.data
        if isinstance(self.data, dict):
            return self.data[location["path"]]
        return self.data


def msbuild(*items):
    """One project file that compiles ``items``."""
    return "<Project>" + "".join(f'<ClCompile Include="{item}" />' for item in items) + "</Project>"


def product(files, manifests, *, unreadable=(), extra=(), **scope_fields):
    """Accepted sources and cataloged components, with ownership read by the real project-list reader.

    ``files`` maps path to text; ``manifests`` maps component id to its manifest path.
    """
    data = {path: text.encode() if isinstance(text, str) else text for path, text in files.items()}
    sources = []
    for path, raw in data.items():
        sha = hashlib.sha256(raw).hexdigest()
        sources.append(Row(LogicalIdentity.derive(EntityKind.SOURCE_FILE, SNAPSHOT, {"path": path}).value,
                           "source_file", path, PurePosixPath(path).name,
                           {"language": LANGUAGES.get(PurePosixPath(path).suffix.lower()), "path": path}, {
                               "path": path, "file_sha256": sha, "start_byte": 0, "end_byte": len(raw),
                               "start_line": 1, "end_line": max(1, raw.count(b"\n")), "start_column": 1,
                               "end_column": 1, "target_snapshot": SNAPSHOT, "mapping_method": "fixture-exact",
                               "confidence": 1.0}))
    components, rows = [], []
    for name, manifest in manifests.items():
        logical = LogicalIdentity.derive(EntityKind.COMPONENT, SNAPSHOT, {"component": name}).value
        root = PurePosixPath(manifest).parent.as_posix()
        components.append({"component_id": name, "logical_id": logical, "root": root, "manifest": manifest,
                           "ecosystem": manifest_ecosystem(manifest)})
        rows.append(Row(logical, "component", name, name, {
            "component_id": name, "root": root, "manifest": manifest,
            "manifest_sha256": hashlib.sha256(data[manifest]).hexdigest()}, None))
    for path in unreadable:
        data[path] = OSError("no such file")
    indexes = ProductIndexes(groups=[(shard("components", "default", "e"), rows),
                                     (shard("source", "default", "b"), sources), *extra], data=data)
    folders = replace(scope(components), **scope_fields)
    listing, gaps = read_project_sources(indexes, folders, 1000)
    return indexes, replace(folders, listing=listing), gaps


class ProductIndexes(CannedIndexes):
    def source_bytes(self, location):
        data = super().source_bytes(location)
        if isinstance(data, Exception):
            raise data
        if hashlib.sha256(data).hexdigest() != location["file_sha256"]:
            raise ValueError("target source changed after indexing")
        return data


def unit_context(root, unit_id, outputs=None, *, run_root=None, produces=None, job_id="job_security_tagging"):
    from appsec_review.jobs.job_security_tagging.job import PRODUCES

    run_root = Path(run_root) if run_root is not None else (root / "runs" / "2026-11-13-0001")
    attempt_root = run_root / "jobs" / job_id / "default" / "attempt_0001"
    attempt_root.mkdir(parents=True, exist_ok=True)
    declared = produces if produces is not None else PRODUCES

    def output_dir(artifact):
        if artifact not in declared:
            raise ValueError(f"undeclared output artifact: {artifact.name}")
        out = attempt_root / "out" / artifact.name
        out.mkdir(parents=True, exist_ok=True)
        return out

    def output_file(artifact, relative):
        out = output_dir(artifact) / relative
        out.parent.mkdir(parents=True, exist_ok=True)
        return out

    job = SimpleNamespace(
        repository_root=ROOT,
        run_root=run_root,
        run_id=run_root.name,
        attempt_id="attempt_0001",
        attempt_root=attempt_root,
        config=SimpleNamespace(job_id=job_id, settings=settings(), declared_entry_points=None),
        tools=SimpleNamespace(enable_swift=False),
        source_fingerprint=SNAPSHOT,
        target_root=None,
        produces=declared,
        output_dir=output_dir,
        output_file=output_file,
        open_sqlite_output=output_file,
        record_gap=lambda *args, **kwargs: None,
    )
    step, task = unit_id.split(".")
    return UnitContext(job, unit_id, step, task, job.attempt_root / step / task, outputs or {})
