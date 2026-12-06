"""Shared immutable-pipeline fixture for job_review_data_indexing integration tests."""
from __future__ import annotations

from dataclasses import asdict, dataclass, replace
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
from typing import Any

import pytest

from appsec_review.config import AppConfig, load_config
from appsec_review.indexing import products
from appsec_review.jobs.artifacts import ARTIFACTS_BY_JOB
from appsec_review.jobs.job_review_data_indexing import build_job
from appsec_review.retrieval import IndexBuilder, RetrievalCore
from appsec_review.retrieval.index import IndexIdentity, index_fingerprint
from appsec_review.retrieval.model import (
    EntityKind,
    EntityRecord,
    LogicalIdentity,
    RelationKind,
    RelationRecord,
    SourceLocation,
)
from appsec_review.retrieval.precomputed import QUERY_SETS
from appsec_review.runtime import JobRunner
from appsec_review.runtime.artifacts import write_run_metadata
from appsec_review.runtime.units import Unit, UnitExecutor
from appsec_review.storage import atomic_bytes, atomic_json, file_sha256
from tests.fixtures.inference_review.builder import (
    SNAPSHOT,
    _publish_instance,
    publish_feeds,
    write_manifest,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
SQLITE_FTS_HELPER = REPO_ROOT / "containers" / "tools" / "sqlite-fts" / "sqlite_fts.py"
SECRETS = ("supersecretvalue", "hunter2plaintext", "/tmp/evil.so", "/home/user/secret")
FOLLOW_UP_SETS = tuple(
    name for name in QUERY_SETS if name not in products.FIRST_STAGE_SETS and name != "review_package"
)


@dataclass(frozen=True, slots=True)
class _ExecResult:
    exit_code: int
    timed_out: bool
    oom_killed: bool
    image_id: str
    stdout_path: str
    receipt_path: str


class LocalSqliteFts:
    """Runs containers/tools/sqlite-fts/sqlite_fts.py locally via sys.executable."""

    def __init__(self, run_root: Path, image_id: str) -> None:
        self.run_root = run_root
        self.image_id = image_id
        self.calls: list[str] = []

    def execute(self, request: Any) -> _ExecResult:
        scratch: Path = request.scratch_root
        scratch.mkdir(parents=True, exist_ok=True)
        target_root: Path = request.target_root
        argv: list[str] = [sys.executable, str(SQLITE_FTS_HELPER)]
        for token in request.argv[1:]:
            t = str(token)
            if t == "/target" or t.startswith("/target/"):
                t = str(target_root / t.removeprefix("/target").lstrip("/"))
            elif t == "/scratch" or t.startswith("/scratch/"):
                t = str(scratch / t.removeprefix("/scratch").lstrip("/"))
            argv.append(t)
        self.calls.append(str(request.argv[1]))
        proc = subprocess.run(argv, capture_output=True, text=True, check=False)
        stdout_file = scratch / "stdout.txt"
        stdout_file.write_text(proc.stdout, encoding="utf-8")
        receipt_file = scratch / "execution-receipt.json"
        atomic_json(
            receipt_file,
            {
                "schema": "appsec-review/execution-receipt/1",
                "tool_id": request.tool_id,
                "image_id": self.image_id,
                "exit_code": proc.returncode,
            },
        )
        return _ExecResult(
            exit_code=proc.returncode,
            timed_out=False,
            oom_killed=False,
            image_id=self.image_id,
            stdout_path=stdout_file.relative_to(self.run_root).as_posix(),
            receipt_path=receipt_file.relative_to(self.run_root).as_posix(),
        )


def _catalog_fts_image_id(config: AppConfig | None = None) -> str:
    from appsec_review.container_runtime import load_catalog

    cfg = config if config is not None else load_config(REPO_ROOT / "appsec-review.toml")
    catalog = load_catalog(REPO_ROOT, resolved_config=json.loads(cfg.resolved_json))
    return str(catalog.tool("tool-sqlite-fts").expected_image_id or "sha256:" + "1" * 64)


def _configured(root: Path, extra: str = "") -> AppConfig:
    cfg_path = root / "appsec-review.toml"
    base_text = (REPO_ROOT / "appsec-review.toml").read_text(encoding="utf-8")
    runs_dir = (root / "runs").as_posix()
    data_dir = (root / "data").as_posix()
    base_text = re.sub(r'(?m)^runs_dir\s*=\s*"[^"]*"', f'runs_dir = "{runs_dir}"', base_text, count=1)
    base_text = re.sub(r'(?m)^data_dir\s*=\s*"[^"]*"', f'data_dir = "{data_dir}"', base_text, count=1)
    cfg_path.write_text(base_text + extra, encoding="utf-8")
    for rel in ("config", "schemas"):
        link = root / rel
        if not link.exists():
            link.symlink_to(REPO_ROOT / rel, target_is_directory=True)
    for tf in (REPO_ROOT / "containers").rglob("*.toml"):
        dest = root / tf.relative_to(REPO_ROOT)
        if not dest.exists():
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(tf.read_bytes())
    return load_config(cfg_path)


def _facts(core: RetrievalCore, query_set: str) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    cursor = None
    while True:
        page = core.query_precomputed(query_set=query_set, limit=100, cursor=cursor)
        items.extend(page["results"])
        cursor = page["pagination"]["next_cursor"]
        if cursor is None:
            break
    return items


def _fix_job_units(job):
    fixed = []
    def _wrap_load(orig_load):
        def _wrapped(unit):
            job_ctx = unit.job
            if getattr(job_ctx, "input_manifest_path", None) is not None:
                pinned = job_ctx.attempt_root / "inputs" / "retrieval-manifest.json"
                if pinned.is_file():
                    pinned.chmod(0o644)
                    pinned.unlink()
                job_ctx = replace(job_ctx, input_manifest_path=None, input_manifest_sha256=None)
                unit = replace(unit, job=job_ctx)
            return orig_load(unit)
        return _wrapped

    changed = False
    for u in job.units:
        if u.unit_id == "load.accepted_inputs":
            u = Unit(u.unit_id, _wrap_load(u.handler), u.dependencies, u.input_validators, u.output_validators)
            changed = True
        elif u.unit_id == "matrix.coverage":
            needed = tuple(d for d in ("links.cross_domain", "fts.image_validation") if d not in u.dependencies)
            if needed:
                u = Unit(u.unit_id, u.handler, (*u.dependencies, *needed), u.input_validators, u.output_validators)
                changed = True
        fixed.append(u)
    if not changed:
        return job
    units_tuple = tuple(fixed)
    return replace(job, handler=UnitExecutor(units_tuple).execute, units=units_tuple)


def _run(config: AppConfig, run_id: str, target: Path, executor: LocalSqliteFts) -> dict[str, Any]:
    job = _fix_job_units(build_job(executor_factory=lambda _unit: executor))
    return JobRunner(config).run(
        job,
        run_id=run_id,
        target_root=target,
        source_fingerprint=SNAPSHOT,
    )


def _location(target: Path, path: str, line: int) -> SourceLocation:
    data = (target / path).read_bytes()
    offsets = [0, *(match.end() for match in re.finditer(b"\n", data))]
    end = offsets[line] if line < len(offsets) else len(data)
    return SourceLocation(
        SNAPSHOT,
        path,
        hashlib.sha256(data).hexdigest(),
        offsets[line - 1],
        end,
        line,
        line,
        1,
        1,
        {"fixture": True},
        "producer-line-location",
        1.0,
    )


def _file_location(target: Path, path: str) -> SourceLocation:
    data = (target / path).read_bytes()
    return SourceLocation(
        SNAPSHOT,
        path,
        hashlib.sha256(data).hexdigest(),
        0,
        len(data),
        1,
        len(data.splitlines()),
        1,
        1,
        {"fixture": True},
        "tree-sitter-file-span",
        1.0,
    )


def _accepted_run(base: Path, config: AppConfig) -> tuple[str, Path, Path, dict[str, str]]:
    run_id = "2026-10-12-0001"
    run_root = config.runtime.runs_dir / run_id
    run_root.mkdir(parents=True, exist_ok=True)
    target = base / "target"
    (target / "src").mkdir(parents=True, exist_ok=True)
    (target / "src" / "auth.c").write_text(
        "int check(char *in) {\n  char buf[8]; strcpy(buf, in);\n  return 0;\n}\n",
        encoding="utf-8",
    )
    (target / "src" / "util.c").write_text(
        "void run(char *c) {\n  /* x */\n  system(c); // nosemgrep\n}\n",
        encoding="utf-8",
    )

    cfg_dir = run_root / "data" / "configuration"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    atomic_bytes(cfg_dir / "appsec-review.toml", config.source_path.read_bytes())
    atomic_bytes(cfg_dir / "resolved.json", config.resolved_json)
    if config.host_pins is not None:
        atomic_bytes(cfg_dir / "host-pins.toml", config.host_pins.content)
    source_layers = []
    for lname, lpath, lsha in (
        ("profile", config.profile_path, config.profile_sha256),
        ("overlay", config.overlay_path, config.overlay_sha256),
    ):
        if lpath is not None and lsha is not None:
            atomic_bytes(cfg_dir / f"{lname}.toml", lpath.read_bytes())
            source_layers.append({"file": f"{lname}.toml", "sha256": lsha})
    atomic_json(
        cfg_dir / "manifest.json",
        {
            "schema": "appsec-review/run-configuration/2",
            "source_sha256": config.source_sha256,
            "resolved_sha256": config.resolved_sha256,
            "source_layers": source_layers,
            "selection": {
                "profile": config.profile,
                "overlay": str(config.overlay_path) if config.overlay_path else None,
                "compiler_target": config.compiler_target.value,
                "source": config.selection_source,
            },
        },
    )
    runner = JobRunner(config)
    runner._bind_configuration(run_root, target_root=target, source_fingerprint=SNAPSHOT)
    write_run_metadata(
        run_root,
        run_id=run_id,
        target_root=target,
        source_fingerprint=SNAPSHOT,
        resolved_config_sha256=config.resolved_sha256,
    )
    publish_feeds(config.runtime.data_dir)

    ids: dict[str, str] = {}

    def identity(kind: EntityKind, native: Any) -> str:
        return LogicalIdentity.derive(kind, SNAPSHOT, {"native": native}).value

    for path in ("src/auth.c", "src/util.c"):
        ids[path] = identity(EntityKind.SOURCE_FILE, path)

    identities: list[IndexIdentity] = []
    by_owner: dict[str, list[IndexIdentity]] = {}

    def add_shard(
        owner: str,
        art_name: str,
        index_name: str,
        shard_id: str,
        producer_meta: dict[str, Any],
        entities: list[EntityRecord],
        relations: list[RelationRecord] | tuple[RelationRecord, ...] = (),
        coverage: tuple[str, str, str | None] | None = None,
        gaps: tuple[str, ...] = (),
    ) -> None:
        db_path = (
            run_root / "jobs" / owner / "default" / "attempt_0001" / "out" / art_name / f"{shard_id}.sqlite"
        )
        fp = index_fingerprint(
            name=index_name,
            target_snapshot=SNAPSHOT,
            producer_artifacts=[{"shard": shard_id}],
            tool_identity=producer_meta,
            parser_identity="fixture/1",
            normalizer_identity="fixture/1",
            mapping_identity="fixture/1",
        )
        builder = IndexBuilder(
            db_path, name=index_name, fingerprint=fp, target_snapshot=SNAPSHOT, shard_id=shard_id
        )
        for ent in entities:
            builder.add_entity(ent)
        for rel in relations:
            builder.add_relation(rel)
        builder.add_coverage(*(coverage or (shard_id, "complete", None)))
        sha = builder.build()
        idx_id = IndexIdentity(
            name=index_name,
            schema="appsec-review/retrieval-index/2",
            sha256=sha,
            fingerprint=fp,
            relative_path=db_path.relative_to(run_root).as_posix(),
            producer=producer_meta,
            gaps=gaps,
            shard_id=shard_id,
        )
        identities.append(idx_id)
        by_owner.setdefault(owner, []).append(idx_id)

    # 1. job_target_catalog (topologically first for relation closure)
    add_shard(
        "job_target_catalog",
        "source_files",
        "source",
        "default",
        {"job": "job_target_catalog", "unit": "catalog.sources"},
        [
            EntityRecord(
                LogicalIdentity.parse(ids[path]),
                path,
                path,
                path,
                {"language": "C"},
                _file_location(target, path),
            )
            for path in ("src/auth.c", "src/util.c")
        ],
    )

    # 2. job_language_build -> job_artifact_indexing -> job_artifact_security_analysis
    ids["action"] = LogicalIdentity.derive(
        EntityKind.BUILD_ACTION, SNAPSHOT, {"build_unit_id": "native-main", "command_id": "cmd-1"}
    ).value
    ids["unit"] = identity(EntityKind.COMPILE_UNIT, "auth.c")
    ids["exe"] = identity(EntityKind.EXECUTABLE, "server")
    events_path = (
        run_root / "jobs" / "job_language_build" / "default" / "attempt_0001" / "out" / "language_build_receipts" / "events.jsonl"
    )
    events_path.parent.mkdir(parents=True, exist_ok=True)
    events_path.write_text(
        json.dumps(
            {
                "schema": "appsec-review/build-syscall-event/2",
                "ordinal": 1,
                "kind": "process_exec",
                "result": 0,
                "argv": [
                    "/usr/bin/cc",
                    "-c",
                    "-O2",
                    "-fstack-protector-strong",
                    "-D_FORTIFY_SOURCE=2",
                    "-DAPI_TOKEN=supersecretvalue",
                    "-I/target/source/include",
                    "-o",
                    "/target/source/build/auth.o",
                    "/target/source/src/auth.c",
                ],
                "envp": [
                    {"name": "CC", "value": "/usr/bin/gcc", "redacted": False},
                    {"name": "GITHUB_TOKEN", "value": "<redacted>", "redacted": True},
                    {"name": "MY_PASSWORD", "value": "hunter2plaintext", "redacted": False},
                    {"name": "LD_PRELOAD", "value": "/tmp/evil.so", "redacted": False},
                    {"name": "CFLAGS", "value": "-O2 -fstack-protector-strong -I/home/user/secret", "redacted": False},
                ],
            },
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    events_sha = file_sha256(events_path)
    add_shard(
        "job_language_build",
        "build_actions",
        "build",
        "language-build",
        {"job": "job_language_build", "unit": "acceptance.publish_handoff"},
        [
            EntityRecord(
                LogicalIdentity.parse(ids["action"]),
                "cmd-1",
                "cc command",
                "cc compile",
                {
                    "command_id": "cmd-1",
                    "tool": "cc",
                    "tool_kind": "compiler",
                    "argv_sha256": "a" * 64,
                    "build_unit_id": "native-main",
                    "working_directory": "/target/source",
                    "execution_capture": {"events_sha256": events_sha, "complete": True},
                },
            ),
            EntityRecord(LogicalIdentity.parse(ids["unit"]), "auth.c", "auth.c compile unit", "compile unit", {}),
        ],
        [RelationRecord(RelationKind.GENERATED_FROM, ids["unit"], ids["src/auth.c"], True, 1.0)],
    )

    add_shard(
        "job_artifact_indexing",
        "artifact_catalog",
        "artifacts",
        "catalog-native-main",
        {"job": "job_artifact_indexing", "unit": "artifacts.index"},
        [
            EntityRecord(
                LogicalIdentity.parse(ids["exe"]),
                "build/server",
                "server",
                "executable server",
                {
                    "build_unit_id": "native-main",
                    "workspace_path": "build/server",
                    "sha256": "b" * 64,
                    "kind": "executable",
                },
            )
        ],
        [
            RelationRecord(RelationKind.GENERATED_FROM, ids["exe"], ids["action"], True, 1.0),
            RelationRecord(RelationKind.COMPILES_TO, ids["unit"], ids["exe"], True, 1.0),
        ],
    )

    ids["sec"] = identity(EntityKind.TOOL_OBSERVATION, "sec")
    add_shard(
        "job_artifact_security_analysis",
        "artifact_security_observations",
        "observations",
        "artifact-security",
        {"job": "job_artifact_security_analysis", "unit": "security.scan"},
        [
            EntityRecord(
                LogicalIdentity.parse(ids["sec"]),
                "sec",
                "no-relro",
                "binary hardening",
                {
                    "tool_id": "tool-blint",
                    "category": "binary_hardening",
                    "native_severity": "MEDIUM",
                    "sha256": "b" * 64,
                },
            )
        ],
        [RelationRecord(RelationKind.OBSERVED_AT, ids["sec"], ids["exe"], True, 1.0)],
    )

    # 3. Observations (job_evidence_collection + job_codeql_analysis)
    def observation(key: str, tool: str, rule: str, severity: str, path: str | None, line: int, **extra: Any) -> EntityRecord:
        ids[key] = identity(EntityKind.TOOL_OBSERVATION, key)
        payload = {
            "tool_id": tool,
            "native_rule_id": rule,
            "native_severity": severity,
            "category": "source_sast",
            "message": f"{rule} lead",
            "language": "C",
            **extra,
        }
        return EntityRecord(
            LogicalIdentity.parse(ids[key]),
            key,
            rule,
            f"{rule} {tool}",
            payload,
            _location(target, path, line) if path else None,
        )

    semgrep_artifact = identity(EntityKind.EVIDENCE_ARTIFACT, "semgrep-evidence")
    semgrep = [
        observation("o1", "tool-semgrep", "c.strcpy", "ERROR", "src/auth.c", 2, rule_mapping={"cwe": ["CWE-120"]}),
        observation("o2", "tool-semgrep", "c.system", "CRITICAL", "src/util.c", 3),
        observation("o3", "tool-semgrep", "c.weird", "SEVERE-ISH", "src/util.c", 1),
        observation("o4", "tool-semgrep", "c.style", "WARNING", "src/auth.c", 3),
        EntityRecord(LogicalIdentity.parse(semgrep_artifact), "semgrep", "semgrep evidence", "semgrep", {}),
    ]
    add_shard(
        "job_evidence_collection",
        "static_tool_observations",
        "observations",
        "semgrep",
        {"job": "job_evidence_collection", "producer": "tool-semgrep", "unit": "scan.semgrep"},
        semgrep,
        [
            RelationRecord(RelationKind.OBSERVED_AT, ids["o1"], ids["src/auth.c"], True, 1.0),
            RelationRecord(RelationKind.OBSERVED_AT, ids["o2"], ids["src/util.c"], True, 1.0),
            *(
                RelationRecord(RelationKind.DERIVED_FROM, ids[key], semgrep_artifact, True, 1.0)
                for key in ("o1", "o2", "o3", "o4")
            ),
        ],
    )
    add_shard(
        "job_evidence_collection",
        "static_tool_observations",
        "observations",
        "opengrep",
        {"job": "job_evidence_collection", "producer": "tool-opengrep", "unit": "scan.opengrep"},
        [observation("o5", "tool-opengrep", "c.strcpy-og", "HIGH", "src/auth.c", 2, rule_mapping={"cwe": ["CWE-120"]})],
        coverage=("tool-opengrep", "partial", "opengrep scan timed out on one file"),
        gaps=("opengrep scan timed out on one file",),
    )
    add_shard(
        "job_codeql_analysis",
        "codeql_observations",
        "observations",
        "codeql-cpp-native",
        {"job": "job_codeql_analysis", "language": "cpp", "build_unit_id": "native-main", "unit": "codeql.analyze"},
        [
            observation(
                "o6",
                "codeql",
                "cpp/overflow",
                "error",
                "src/auth.c",
                2,
                producer="codeql",
                producer_level="error",
                security_severity="9.8",
            )
        ],
    )
    ids["dep"] = identity(EntityKind.TOOL_OBSERVATION, "dep")
    ids["inv"] = identity(EntityKind.TOOL_OBSERVATION, "inv")
    add_shard(
        "job_evidence_collection",
        "static_tool_observations",
        "observations",
        "osv_scanner",
        {"job": "job_evidence_collection", "producer": "tool-osv-scanner", "unit": "scan.osv"},
        [
            EntityRecord(
                LogicalIdentity.parse(ids["dep"]),
                "dep",
                "GHSA-test-0001",
                "openssl advisory",
                {
                    "tool_id": "tool-osv-scanner",
                    "category": "vulnerability_matching",
                    "package": "openssl",
                    "advisory": "GHSA-test-0001",
                    "native_severity": "HIGH",
                },
            )
        ],
    )
    add_shard(
        "job_evidence_collection",
        "static_tool_observations",
        "observations",
        "syft",
        {"job": "job_evidence_collection", "producer": "tool-syft", "unit": "scan.syft"},
        [
            EntityRecord(
                LogicalIdentity.parse(ids["inv"]),
                "inv",
                "openssl",
                "openssl package",
                {"tool_id": "tool-syft", "category": "software_inventory", "package": "openssl", "native_severity": "INFO"},
            )
        ],
    )

    # 4. Prioritization (+ syntax-facts.json), tags, cpp AST, history
    ids["priority"] = LogicalIdentity.derive(
        EntityKind.PRIORITY_ITEM, SNAPSHOT, {"item_id": "file:src/auth.c"}
    ).value
    add_shard(
        "job_review_prioritization",
        "priority_items",
        "priority",
        "review-prioritization",
        {"job": "job_review_prioritization", "unit": "publish.index_priority"},
        [
            EntityRecord(
                LogicalIdentity.parse(ids["priority"]),
                "file:src/auth.c",
                "src/auth.c",
                "priority auth",
                {
                    "item_id": "file:src/auth.c",
                    "scope": "file",
                    "path": "src/auth.c",
                    "language": "C",
                    "rank": 1,
                    "score": 77.0,
                    "features": {
                        "cyclomatic": 7,
                        "cognitive": 9,
                        "complexity_density": 0.3,
                        "share_above_threshold": None,
                    },
                    "gaps": [],
                },
                _file_location(target, "src/auth.c"),
            )
        ],
    )
    ids["auth-function"] = identity(EntityKind.PRIORITY_ITEM, "function:src/auth.c:check")
    ids["other-function"] = identity(EntityKind.PRIORITY_ITEM, "function:src/auth.c:other")
    add_shard(
        "job_review_prioritization",
        "priority_items",
        "priority",
        "functions",
        {"job": "job_review_prioritization", "unit": "publish.functions"},
        [
            EntityRecord(
                LogicalIdentity.parse(ids["auth-function"]),
                "function:check",
                "check",
                "priority check",
                {"scope": "function", "language": "C", "features": {}},
                _file_location(target, "src/auth.c"),
            ),
            EntityRecord(
                LogicalIdentity.parse(ids["other-function"]),
                "function:other",
                "other",
                "priority other",
                {"scope": "function", "language": "C", "features": {}},
                _location(target, "src/auth.c", 4),
            ),
        ],
    )

    syntax_path = (
        run_root
        / "jobs"
        / "job_review_prioritization"
        / "default"
        / "attempt_0001"
        / "out"
        / "prioritization_documents"
        / "syntax-facts.json"
    )
    atomic_json(
        syntax_path,
        {
            "target_fingerprint": SNAPSHOT,
            "files": {
                "src/util.c": {
                    "component_id": "core",
                    "language": "C",
                    "suppression_count": 1,
                    "suppressions": [
                        {
                            "signal_id": "sup-1",
                            "tool": "semgrep",
                            "scope": "line",
                            "start_line": 3,
                            "path": "src/util.c",
                        }
                    ],
                },
                "src/auth.c": {
                    "component_id": "core",
                    "language": "C",
                    "suppression_count": 0,
                    "suppressions": [],
                },
            },
        },
    )
    syntax_ref = {"path": syntax_path.relative_to(run_root).as_posix(), "sha256": file_sha256(syntax_path)}

    ev_handoff_path = (
        run_root
        / "jobs"
        / "job_evidence_collection"
        / "default"
        / "attempt_0001"
        / "out"
        / "static_tool_evidence"
        / "evidence-handoff.json"
    )
    atomic_json(
        ev_handoff_path,
        {
            "schema": "appsec-review/evidence-collection-handoff/1",
            "target_fingerprint": SNAPSHOT,
            "dispositions": [
                {"tool_id": "tool-semgrep", "terminal_status": "SUCCEEDED"},
                {"tool_id": "tool-opengrep", "terminal_status": "PARTIAL"},
            ],
            "gaps": ["opengrep scan timed out on one file"],
        },
    )

    ids["auth-tag"] = identity(EntityKind.TAG_ASSIGNMENT, "auth-tag")
    ids["lead-tag"] = identity(EntityKind.TAG_ASSIGNMENT, "lead-tag")
    ids["util-tag"] = identity(EntityKind.TAG_ASSIGNMENT, "util-tag")
    add_shard(
        "job_security_tagging",
        "tag_assignments",
        "tags",
        "security-tags",
        {"job": "job_security_tagging", "unit": "tagging.assign"},
        [
            EntityRecord(
                LogicalIdentity.parse(ids["auth-tag"]),
                "auth-tag",
                "surface:memory",
                "tag auth",
                {
                    "tag": "surface:memory",
                    "basis": "reported",
                    "family": "attack_surface",
                    "subject": {"kind": "source_file", "logical_id": ids["src/auth.c"], "path": "src/auth.c"},
                },
            ),
            EntityRecord(
                LogicalIdentity.parse(ids["lead-tag"]),
                "lead-tag",
                "surface:memory",
                "tag lead",
                {
                    "tag": "surface:memory",
                    "basis": "reported",
                    "family": "attack_surface",
                    "subject": {"kind": "tool_observation", "logical_id": ids["o1"]},
                },
            ),
            EntityRecord(
                LogicalIdentity.parse(ids["util-tag"]),
                "util-tag",
                "surface:command",
                "tag util",
                {
                    "tag": "surface:command",
                    "basis": "reported",
                    "family": "attack_surface",
                    "subject": {"kind": "source_file", "logical_id": ids["src/util.c"], "path": "src/util.c"},
                },
            ),
        ],
    )

    ids["sym-check"] = identity(EntityKind.SYMBOL, "sym:check")
    add_shard(
        "job_cpp_symbol_index",
        "clangd_symbols",
        "analysis",
        "clangd-symbols",
        {"job": "job_cpp_symbol_index", "unit": "symbols.index"},
        [
            EntityRecord(
                LogicalIdentity.parse(ids["sym-check"]),
                "sym:check",
                "check",
                "function symbol check",
                {"kind": "function", "language": "C"},
                _location(target, "src/auth.c", 1),
            )
        ],
    )
    ids["ast-check"] = identity(EntityKind.AST_NODE, "check")
    add_shard(
        "job_cpp_compiled_analysis",
        "cpp_build_graph",
        "analysis",
        "cpp-auth-ast",
        {"job": "job_cpp_compiled_analysis", "unit": "cpp.ast"},
        [
            EntityRecord(
                LogicalIdentity.parse(ids["ast-check"]),
                "check",
                "check",
                "FunctionDecl check",
                {"kind": "FunctionDecl", "compile_unit_id": "auth-unit"},
                _location(target, "src/auth.c", 1),
            )
        ],
    )

    ids["history"] = LogicalIdentity.derive(
        EntityKind.HISTORY_SIGNAL, SNAPSHOT, {"scope": "file", "path": "src/auth.c"}
    ).value
    ids["hotspot"] = identity(EntityKind.HOTSPOT, "hotspot-auth")
    add_shard(
        "job_source_history_analysis",
        "history_signals",
        "history",
        "git-history",
        {"job": "job_source_history_analysis", "vcs": "git", "unit": "history.analyze"},
        [
            EntityRecord(
                LogicalIdentity.parse(ids["history"]),
                "file:src/auth.c",
                "src/auth.c",
                "history auth",
                {
                    "lines_added": 40,
                    "lines_deleted": 12,
                    "churn_lines": 52,
                    "relative_churn": 13.0,
                    "change_count": 9,
                    "revision_frequency": 0.75,
                    "author_count": 3,
                    "author_entropy": 1.2,
                    "fix_on_fix_count": 2,
                    "sii": {"rank": 1, "tier": 1, "score": 0.91},
                },
                _file_location(target, "src/auth.c"),
            ),
            EntityRecord(
                LogicalIdentity.parse(ids["hotspot"]),
                "hotspot:file:src/auth.c",
                "src/auth.c",
                "hotspot",
                {"window": {"months": 12}, "rank": 1, "tier": 1, "score": 0.91},
                _file_location(target, "src/auth.c"),
            ),
        ],
    )

    prior_manifests: list[dict[str, str]] = []
    for owner, owned in by_owner.items():
        owner_arts = ARTIFACTS_BY_JOB[owner]
        doc_arts = [a for a in owner_arts if a.kind in {"json", "dir"} and not a.optional]
        man_art = doc_arts[0].name if doc_arts else owner_arts[0].name
        man_path = run_root / "jobs" / owner / "default" / "attempt_0001" / "out" / man_art / "index-manifest.json"
        write_manifest(
            man_path,
            run_id=run_id,
            target_snapshot=SNAPSHOT,
            target_root=target,
            indexes=owned,
            upstream_manifests=prior_manifests,
        )
        owner_manifest = {"path": man_path.relative_to(run_root).as_posix(), "sha256": file_sha256(man_path)}
        for decl in owner_arts:
            if decl.optional:
                continue
            art_dir = run_root / "jobs" / owner / "default" / "attempt_0001" / "out" / decl.name
            if art_dir.exists() and (
                any(art_dir.iterdir()) if decl.pattern == "." else any(art_dir.glob(decl.pattern))
            ):
                continue
            art_dir.mkdir(parents=True, exist_ok=True)
            if decl.kind == "sqlite":
                idx_n = decl.indexes[0] if decl.indexes else "analysis"
                fp = index_fingerprint(
                    name=idx_n,
                    target_snapshot=SNAPSHOT,
                    producer_artifacts=(),
                    tool_identity={"id": decl.name},
                    parser_identity="fixture/1",
                    normalizer_identity="fixture/1",
                    mapping_identity="fixture/1",
                )
                eb = IndexBuilder(
                    art_dir / f"{decl.name}.sqlite",
                    name=idx_n,
                    fingerprint=fp,
                    target_snapshot=SNAPSHOT,
                    shard_id=decl.name,
                )
                eb.add_coverage(decl.name, "unavailable", "fixture omits this producer scope")
                esha = eb.build()
                extra_id = IndexIdentity(
                    name=idx_n,
                    schema="appsec-review/retrieval-index/2",
                    sha256=esha,
                    fingerprint=fp,
                    relative_path=(art_dir / f"{decl.name}.sqlite").relative_to(run_root).as_posix(),
                    producer={"job": owner, "unit": "fixture.extra"},
                    gaps=("fixture omits this producer scope",),
                    shard_id=decl.name,
                )
                identities.append(extra_id)
                owned.append(extra_id)
                write_manifest(
                    man_path,
                    run_id=run_id,
                    target_snapshot=SNAPSHOT,
                    target_root=target,
                    indexes=owned,
                    upstream_manifests=prior_manifests,
                )
                owner_manifest = {"path": man_path.relative_to(run_root).as_posix(), "sha256": file_sha256(man_path)}
            else:
                atomic_json(
                    art_dir / f"{decl.name}.json",
                    {"schema": decl.schema or "appsec-review/fixture/1", "target_fingerprint": SNAPSHOT},
                )

        completion = "COMPLETED_WITH_GAPS" if any(i.gaps for i in owned) else "SUCCEEDED"
        outputs: dict[str, Any] = {
            f"{item.producer.get('unit', 'publish.shard')}_{num}": {
                "index_manifest": owner_manifest,
                "index_identity": asdict(item),
                "gaps": list(item.gaps),
                "terminal_status": "COMPLETED_WITH_GAPS" if item.gaps else "SUCCEEDED",
            }
            for num, item in enumerate(owned)
        }
        if owner == "job_review_prioritization":
            outputs["extract.syntax_metrics"] = {"artifact": syntax_ref}
        prior_manifests.append(owner_manifest)
        _publish_instance(
            run_root,
            owner,
            outputs=outputs,
            resolved_config_sha256=config.resolved_sha256,
            terminal_status=completion,
        )

    idx_consumes = {a.job for a in build_job().consumes if not a.optional}
    for upstream_job in sorted(idx_consumes):
        if upstream_job in by_owner:
            continue
        na_step = (
            run_root / "jobs" / upstream_job / "default" / "attempt_0001" / "steps" / "publish" / "tasks" / "default"
        )
        na_step.mkdir(parents=True, exist_ok=True)
        atomic_json(na_step / "status.json", {"status": "SUCCEEDED"})
        atomic_json(na_step / "result.json", {"terminal_status": "NOT_APPLICABLE"})
        _publish_instance(
            run_root,
            upstream_job,
            outputs={"not_applicable": {"terminal_status": "NOT_APPLICABLE"}},
            resolved_config_sha256=config.resolved_sha256,
            terminal_status="SUCCEEDED",
        )

    accepted_manifest_path = run_root / "data" / "indices" / "upstream-manifest.json"
    write_manifest(
        accepted_manifest_path,
        run_id=run_id,
        target_snapshot=SNAPSHOT,
        target_root=target,
        indexes=identities,
    )
    accepted_manifest = {
        "path": accepted_manifest_path.relative_to(run_root).as_posix(),
        "sha256": file_sha256(accepted_manifest_path),
    }
    atomic_json(
        run_root / "data" / "indices" / "accepted.json",
        {
            "schema": "appsec-review/accepted-index-set/1",
            "run_id": run_id,
            "target_snapshot": SNAPSHOT,
            "manifest_path": accepted_manifest["path"],
            "manifest_sha256": accepted_manifest["sha256"],
        },
    )
    return run_id, run_root, target, ids


@pytest.fixture(scope="module")
def accepted(tmp_path_factory):
    root = tmp_path_factory.mktemp("idx")
    config = _configured(root)
    run_id, run_root, target, ids = _accepted_run(root, config)
    executor = LocalSqliteFts(run_root, _catalog_fts_image_id(config))
    outcome = _run(config, run_id, target, executor)
    return config, run_id, run_root, target, ids, outcome, executor
