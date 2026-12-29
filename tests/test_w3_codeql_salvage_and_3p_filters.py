"""Wave 3 Stream W3-5 unit regressions: CodeQL batch salvage, C++ 3P filters, and Semgrep/OpenGrep family corroboration."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import sys
import textwrap
from types import MappingProxyType, SimpleNamespace
from typing import Any

import jsonschema
import pytest

from appsec_review.codeql.runtime import (
    EXPORT_BATCH_TIMEOUT_FRACTION,
    batch_export_timeout_seconds,
    graph_export_arguments,
    load_graph_exports,
)
from appsec_review.config import load_config
from appsec_review.config.assurance import ResourceBudget
from appsec_review.graph import contract as graph_contract
from appsec_review.jobs.job_codeql_analysis import batch_export, job as codeql_job
from appsec_review.jobs.job_cpp_compiled_analysis import job as cpp_job
from appsec_review.jobs.job_review_prioritization import job as prio_job
from appsec_review.jobs.job_review_prioritization.inputs import read_json
from appsec_review.retrieval import write_manifest
from appsec_review.runtime import UnitContext

ROOT = Path(__file__).resolve().parents[1]


# ---------------------------------------------------------------------------
# 1. BN-W3-01 / DU-09: CodeQL Export RAM/Threads + Inner Batch Timeout Salvage
# ---------------------------------------------------------------------------


def test_codeql_export_runtime_ram_threads_and_slice_clamping() -> None:
    assert codeql_job.EXPORT_MAX_RAM_MB == 6144
    assert codeql_job.EXPORT_MAX_THREADS == 6
    assert EXPORT_BATCH_TIMEOUT_FRACTION == pytest.approx(0.9)
    assert batch_export_timeout_seconds(1800) == 1620

    base_settings = load_config(ROOT / "appsec-review.toml").job("job_codeql_analysis").typed_settings
    default_budget = ResourceBudget(cpu=8, memory_mb=10240, io_slots=1, staging_memory_mb=512)
    export_rt = codeql_job._export_execution_settings(base_settings, budget=default_budget)
    assert export_rt.threads == 6
    assert export_rt.ram_mb == base_settings.ram_mb == 8192
    assert export_rt.compile_threads == 6
    assert export_rt.compile_ram_mb == 8192

    # Clamp safely when container/slice ResourceBudget is smaller than 6144 MB + overhead
    constrained_budget = ResourceBudget(cpu=4, memory_mb=4096, io_slots=1, staging_memory_mb=512)
    clamped_rt = codeql_job._export_execution_settings(base_settings, budget=constrained_budget)
    assert clamped_rt.threads == 4
    assert clamped_rt.ram_mb == 2560
    assert clamped_rt.ram_mb + 1024 + constrained_budget.staging_memory_mb <= constrained_budget.memory_mb

    # Explicit slice/container ceiling attributes on settings also clamp safely
    slice_capped = SimpleNamespace(
        threads=2,
        ram_mb=4096,
        compile_threads=8,
        compile_ram_mb=8192,
        container_cpus=5,
        container_memory_mb=5120,
    )
    slice_rt = codeql_job._export_execution_settings(slice_capped)
    assert slice_rt.threads == 5
    assert slice_rt.ram_mb == 5120

    argv_with_timeouts = graph_export_arguments(
        database="export/database",
        pack="export/pack",
        columns="export/columns.json",
        asset_lock="export/assets.lock.json",
        language="python",
        output_dir="exports",
        scope_file="export/scope.csv",
        seeds_file="export/seeds.csv",
        row_limit=200000,
        max_bytes=268435456,
        threads=6,
        ram_mb=6144,
        batch_timeout_seconds=1170,
        export_timeout_seconds=1800,
    )
    assert argv_with_timeouts[-4:] == (
        "--batch-timeout-seconds",
        "1170",
        "--export-timeout-seconds",
        "1800",
    )

    rewritten = codeql_job._rewrite_export_docker_command(
        [
            "docker",
            "run",
            "--rm",
            "codeql:pin",
            "python3",
            "/opt/appsec/codeql_runner.py",
            "export",
            "--database",
            "export/database",
        ],
        timeout_seconds=1800,
    )
    assert "/scratch/export/_batch_export_runner.py" in rewritten
    assert "--precompiled" in rewritten
    b_idx = rewritten.index("--batch-timeout-seconds")
    assert rewritten[b_idx + 1] == "1620"
    e_idx = rewritten.index("--export-timeout-seconds")
    assert rewritten[e_idx + 1] == "1800"


def test_batch_export_inner_timeout_reaps_jvm_group_salvages_8_of_9_bqrs_and_bounds_fallback(
    tmp_path: Path,
) -> None:
    pack_root = ROOT / "rules" / "codeql-graph-export"
    columns = json.loads((pack_root / "columns.json").read_text(encoding="utf-8"))
    py_queries = columns["languages"]["python"]["queries"]
    distinct_qfiles = list(dict.fromkeys(q["query_file"] for q in py_queries))
    assert len(distinct_qfiles) == 9
    assert "Guards.ql" in distinct_qfiles

    scratch = tmp_path / "scratch"
    (scratch / "query-database").mkdir(parents=True)
    shutil.copytree(pack_root / "python", scratch / "export-pack")
    shutil.copyfile(pack_root / "columns.json", scratch / "export-columns.json")
    shutil.copyfile(
        ROOT / "containers" / "tools" / "codeql" / "assets.lock.json",
        scratch / "assets.lock.json",
    )
    (scratch / "scope.csv").write_text("whole_program,0\n", encoding="utf-8")
    (scratch / "seeds.csv").write_text("", encoding="utf-8")

    sample_rows: dict[str, list[list[Any]]] = {}
    for q in py_queries:
        row = [1 if col["type"] == "int" else f"val_{col['name']}" for col in q["columns"]]
        sample_rows[q["result_set"]] = [row]

    state_dir = tmp_path / "fake_codeql_state"
    state_dir.mkdir(parents=True)
    (state_dir / "columns.json").write_text(json.dumps(py_queries), encoding="utf-8")
    (state_dir / "rows.json").write_text(json.dumps(sample_rows), encoding="utf-8")
    calls_log = state_dir / "calls.jsonl"
    jvm_pids_file = state_dir / "jvm_pids.txt"

    fake_codeql = tmp_path / "fake_codeql.py"
    fake_codeql.write_text(
        "#!" + sys.executable + "\n" + textwrap.dedent(
            f"""
            import json
            from pathlib import Path
            import subprocess
            import sys
            import time

            STATE = Path({str(state_dir)!r})
            QUERIES = json.loads((STATE / "columns.json").read_text(encoding="utf-8"))
            ROWS = json.loads((STATE / "rows.json").read_text(encoding="utf-8"))
            CALLS = STATE / "calls.jsonl"
            JVM_PIDS = STATE / "jvm_pids.txt"

            argv = sys.argv[1:]
            with CALLS.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(argv) + "\\n")

            if argv[:2] == ["database", "run-queries"]:
                sep = argv.index("--")
                db_dir = Path(argv[sep + 1])
                qfiles = argv[sep + 2:]
                results_dir = db_dir / "results" / "appsec-review" / "graph-export-python"
                results_dir.mkdir(parents=True, exist_ok=True)
                has_guards = False
                completed_idx = 0
                for qf in qfiles:
                    qname = Path(qf).name
                    if qname == "Guards.ql":
                        has_guards = True
                        (results_dir / "Guards.bqrs").write_bytes(b"")
                        continue
                    completed_idx += 1
                    bqrs = results_dir / Path(qname).with_suffix(".bqrs")
                    bqrs.write_bytes(f"valid-bqrs:{{qname}}".encode("utf-8"))
                    sys.stderr.write(
                        f"[{{completed_idx}}/{{len(qfiles)}} eval 12ms] Evaluation done; "
                        f"writing results to appsec-review/graph-export-python/{{bqrs.name}}.\\n"
                    )
                    sys.stderr.flush()
                if has_guards:
                    jvm = subprocess.Popen(
                        [{sys.executable!r}, "-c", "import time; time.sleep(60)"],
                        stdin=subprocess.DEVNULL,
                    )
                    with JVM_PIDS.open("a", encoding="utf-8") as pfh:
                        pfh.write(f"{{jvm.pid}}\\n")
                    time.sleep(60)
                sys.exit(0)

            if argv[:3] == ["bqrs", "info", "--format=json"]:
                bqrs_path = Path(argv[argv.index("--") + 1])
                if not bqrs_path.is_file() or bqrs_path.stat().st_size == 0:
                    sys.exit(2)
                q_stem = bqrs_path.stem + ".ql"
                sets = [
                    {{
                        "name": q["result_set"],
                        "rows": len(ROWS[q["result_set"]]),
                        "columns": [{{"name": c["name"]}} for c in q["columns"]],
                    }}
                    for q in QUERIES
                    if q["query_file"] == q_stem
                ]
                sys.stdout.write(json.dumps({{"result-sets": sets}}))
                sys.exit(0)

            if argv[:3] == ["bqrs", "decode", "--format=json"]:
                rset = argv[argv.index("--result-set") + 1]
                out_file = Path(argv[argv.index("--output") + 1])
                out_file.write_text(
                    json.dumps({{rset: {{"columns": [], "tuples": ROWS[rset]}}}}),
                    encoding="utf-8",
                )
                sys.exit(0)

            sys.exit(1)
            """
        ).lstrip(),
        encoding="utf-8",
    )
    fake_codeql.chmod(0o755)

    argv = [
        "--database", "query-database",
        "--pack", "export-pack",
        "--columns", "export-columns.json",
        "--asset-lock", "assets.lock.json",
        "--language", "python",
        "--output-dir", "exports",
        "--scope-file", "scope.csv",
        "--seeds-file", "seeds.csv",
        "--row-limit", "1000",
        "--max-bytes", str(1 << 24),
        "--threads", "6",
        "--ram", "6144",
        "--batch-timeout-seconds", "0.25",
        "--export-timeout-seconds", "3.0",
    ]
    manifest = batch_export.run_batch_export(
        argv,
        scratch=scratch,
        precompiled=True,
        codeql_bin=str(fake_codeql),
    )

    spawned_jvm_pids = [
        int(line.strip())
        for line in jvm_pids_file.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(spawned_jvm_pids) == 2
    for pid in spawned_jvm_pids:
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)

    recorded_calls = [
        json.loads(line)
        for line in calls_log.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    run_queries_calls = [c for c in recorded_calls if c[:2] == ["database", "run-queries"]]
    assert len(run_queries_calls) == 2
    assert len(run_queries_calls[0][run_queries_calls[0].index("--") + 2 :]) == 9
    fallback_targets = run_queries_calls[1][run_queries_calls[1].index("--") + 2 :]
    assert len(fallback_targets) == 1 and fallback_targets[0].endswith("/Guards.ql")

    assert manifest["batch_fallback"] is True
    assert manifest["batch_timed_out"] is True
    assert len(manifest["salvaged_queries"]) == 8
    assert "Guards.ql" not in manifest["salvaged_queries"]
    assert len(manifest["failed_queries"]) == 1
    assert manifest["failed_queries"][0]["query_file"] == "Guards.ql"
    assert manifest["failed_queries"][0]["timed_out"] is True
    assert any("Guards.ql" in gap and "timed out" in gap for gap in manifest["gaps"])

    exported_docs = load_graph_exports(
        scratch / "exports",
        bytes_limit=graph_contract.GraphSettings().max_export_bytes,
    )
    expected_salvaged_ids = sorted(
        q["query_id"] for q in py_queries if q["query_file"] != "Guards.ql"
    )
    assert sorted(exported_docs) == expected_salvaged_ids
    assert all(doc["row_count"] == 1 for doc in exported_docs.values())


# ---------------------------------------------------------------------------
# 2. DU-02 & DU-06: Exclude third_party/ & Vendor Trees from cppcheck & infer
# ---------------------------------------------------------------------------


def test_cpp_compiled_analysis_excludes_third_party_from_cppcheck_and_infer_retaining_1p(
    tmp_path: Path,
) -> None:
    target = tmp_path / "target"
    files_content = {
        "src/session.cpp": b"int session_open() { return 1; }\n",
        "app/src/game_services.cpp": b"int run_service() { return 2; }\n",
        "third_party/zlib/inflate.c": b"int inflate_stub() { return 0; }\n",
        "third_party/bzip2/compress.c": b"int bz_stub() { return 0; }\n",
        "third_party/lz4/lib/xxhash.c": b"int xxh_stub() { return 0; }\n",
        "third_party/cjson/cJSON.c": b"int cjson_stub() { return 0; }\n",
        "third_party/studio_compat/httplib.h": b"inline int hdr() { return 0; }\n",
        "vendor/minizip/zip.c": b"int zip_stub() { return 0; }\n",
        "external/fmt/format.cc": b"int fmt_stub() { return 0; }\n",
        "deps/uv/loop.c": b"int uv_stub() { return 0; }\n",
        "node_modules/addon/binding.cc": b"int node_stub() { return 0; }\n",
    }
    mapping_files = []
    compile_commands = []
    for rel, raw_bytes in sorted(files_content.items()):
        full = target / rel
        full.parent.mkdir(parents=True, exist_ok=True)
        full.write_bytes(raw_bytes)
        sha = hashlib.sha256(raw_bytes).hexdigest()
        mapping_files.append({
            "target_path": rel,
            "scratch_path": f"source/{rel}",
            "sha256": sha,
        })
        if not rel.endswith(".h"):
            compile_commands.append({
                "directory": "/scratch/source",
                "file": f"/scratch/source/{rel}",
                "target_path": rel,
                "source_sha256": sha,
                "arguments": [
                    "clang++-18" if rel.endswith((".cpp", ".cc")) else "clang-18",
                    "-I/scratch/source/third_party/zlib",
                    "-I/scratch/source/include",
                    "-c",
                    f"/scratch/source/{rel}",
                ],
            })

    run_root = tmp_path / "run"
    attempt_root = run_root / "jobs" / "job_cpp_compiled_analysis" / "default" / "attempt_0001"
    unit_root = attempt_root / "projects" / "infer"
    unit_root.mkdir(parents=True, exist_ok=True)
    job = SimpleNamespace(
        run_id="2026-12-18-test",
        run_root=run_root,
        target_root=target,
        repository_root=tmp_path,
        attempt_id="attempt_0001",
        attempt_root=attempt_root,
        source_fingerprint="a" * 64,
        config=SimpleNamespace(job_id="job_cpp_compiled_analysis", settings={}),
    )
    unit = UnitContext(job, "infer.projects", "infer", "projects", unit_root, MappingProxyType({}))
    case_id = "case-1"
    case_root = cpp_job._case_root(unit, case_id)
    (case_root / "source").mkdir(parents=True, exist_ok=True)
    cdb_file = case_root / "normalized-compile-commands.json"
    cdb_file.write_text("[]", encoding="utf-8")

    catalog = {
        "compile_database": cpp_job._artifact(run_root, cdb_file),
        "compile_commands": compile_commands,
        "mapping": {
            "project_id": "cpp:.",
            "root": ".",
            "case_snapshot": "b" * 64,
            "files": mapping_files,
            "build_files": [],
        },
    }

    infer_db = cpp_job._infer_compile_database(catalog)
    cppcheck_db = cpp_job._cppcheck_compile_database(catalog)
    assert infer_db == cppcheck_db
    assert [row["file"] for row in infer_db] == [
        "/target/source/app/src/game_services.cpp",
        "/target/source/src/session.cpp",
    ]
    assert "-I/target/source/third_party/zlib" in infer_db[1]["arguments"]

    ignore_args = cpp_job.cppcheck_third_party_ignore_args()
    assert ignore_args == (
        "-i", "third_party",
        "-i", "vendor",
        "-i", "external",
        "-i", "deps",
        "-i", "node_modules",
    )
    raw_cppcheck_findings = [
        {"rule_id": "deallocuse", "location": {"path": "src/session.cpp", "start_line": 1}},
        {"rule_id": "nullPointer", "location": {"path": "third_party/lz4/lib/lz4frame.c", "start_line": 9}},
        {"rule_id": "negativeIndex", "path": "third_party/bzip2/compress.c"},
        {"rule_id": "memleak", "file": "/target/vendor/minizip/zip.c"},
    ]
    kept_cppcheck = cpp_job.filter_first_party_cpp_findings(raw_cppcheck_findings)
    assert len(kept_cppcheck) == 1
    assert kept_cppcheck[0]["rule_id"] == "deallocuse"

    captured_requests: list[Any] = []

    class _FakeInferExecutor:
        def execute(self, request: Any) -> Any:
            captured_requests.append(request)
            (request.scratch_root / "execution.json").write_text("{}", encoding="utf-8")
            infer_out = request.scratch_root / "infer-out"
            infer_out.mkdir(parents=True, exist_ok=True)
            (infer_out / "logs").write_text(
                "[1][   progress] Found 2 source files to analyze in /scratch/infer-out\n"
                "[1][   progress] /target/source/src/session.cpp starting\n"
                "[1][   progress] /target/source/src/session.cpp DONE\n"
                "[1][   progress] /target/source/app/src/game_services.cpp starting\n"
                "[1][   progress] /target/source/app/src/game_services.cpp DONE\n",
                encoding="utf-8",
            )
            (infer_out / "report.json").write_text(
                json.dumps([
                    {
                        "bug_type": "USE_AFTER_FREE",
                        "qualifier": "1P session UAF",
                        "severity": "ERROR",
                        "category": "Memory error",
                        "line": 1,
                        "column": 5,
                        "procedure": "session_open",
                        "file": "/target/source/src/session.cpp",
                        "hash": "h1",
                    },
                    {
                        "bug_type": "NULLPTR_DEREFERENCE",
                        "qualifier": "1P service null deref",
                        "severity": "ERROR",
                        "category": "Logic error",
                        "line": 1,
                        "column": 5,
                        "procedure": "run_service",
                        "file": "/target/source/app/src/game_services.cpp",
                        "hash": "h2",
                    },
                    {
                        "bug_type": "UNINITIALIZED_VALUE",
                        "qualifier": "3P header expansion noise",
                        "severity": "WARNING",
                        "category": "Logic error",
                        "line": 1,
                        "column": 1,
                        "procedure": "hdr",
                        "file": "/target/source/third_party/studio_compat/httplib.h",
                        "hash": "h3",
                    },
                    {
                        "bug_type": "DEAD_STORE",
                        "qualifier": "3P unindexed vendor file",
                        "severity": "WARNING",
                        "category": "Dead store",
                        "line": 1,
                        "column": 1,
                        "procedure": "other",
                        "file": "/target/source/third_party/minizip/unzip.c",
                        "hash": "h4",
                    },
                ]),
                encoding="utf-8",
            )
            return SimpleNamespace(
                exit_code=0,
                timed_out=False,
                oom_killed=False,
                image_id="tool-infer",
                image_digest="sha256:" + "d" * 64,
                argv_identity="e" * 64,
            )

    exec_out = cpp_job._run_infer(unit, case_id, catalog, executor_factory=lambda _u: _FakeInferExecutor())
    assert [request.argv[1] for request in captured_requests] == ["capture", "analyze"]
    req_argv = captured_requests[0].argv
    assert "--skip-analysis-in-path" in req_argv
    skip_regex = req_argv[req_argv.index("--skip-analysis-in-path") + 1]
    assert "^" not in skip_regex
    assert "third_party" in skip_regex and "vendor" in skip_regex and "node_modules" in skip_regex

    staged_cdb = json.loads((case_root / "analysis" / "infer-run" / "compile_commands.json").read_text(encoding="utf-8"))
    assert len(staged_cdb) == 2

    index_res = cpp_job._infer_index(unit, case_id, catalog, exec_out)
    assert index_res["terminal_status"] == "SUCCEEDED"
    assert index_res["gaps"] == []
    assert index_res["checkpointable"] is True
    assert index_res["expected_source_files"] == 2
    assert index_res["captured_source_files"] == 2
    assert index_res["observation_count"] == 2
    assert index_res["filtered_third_party_observations"] == 2

    shard_db = run_root / index_res["artifact"]["path"]
    with sqlite3.connect(f"file:{shard_db}?mode=ro", uri=True) as con:
        rows = con.execute("SELECT payload_json FROM entities WHERE kind = 'tool_observation'").fetchall()
    observed_paths = sorted(json.loads(r[0])["target_path"] for r in rows)
    assert observed_paths == ["app/src/game_services.cpp", "src/session.cpp"]


# ---------------------------------------------------------------------------
# 3. DU-01: Deduplicate semgrep + opengrep Twin-Engine Pseudo-Corroboration
# ---------------------------------------------------------------------------


def test_review_prioritization_treats_semgrep_plus_opengrep_as_one_family_and_semgrep_plus_codeql_as_two(
    tmp_path: Path,
) -> None:
    assert prio_job.corroborating_tool_family("semgrep") == "semgrep_family"
    assert prio_job.corroborating_tool_family("tool-semgrep") == "semgrep_family"
    assert prio_job.corroborating_tool_family("opengrep") == "semgrep_family"
    assert prio_job.corroborating_tool_family("tool-opengrep:1.2.0") == "semgrep_family"
    assert prio_job.corroborating_tool_family("codeql") == "codeql"
    assert prio_job.corroborating_tool_family("tool-cppcheck") == "cppcheck"

    assert prio_job.independent_corroborating_families(["semgrep", "opengrep"]) == ("semgrep_family",)
    assert prio_job.count_corroborating_tool_families(["tool-semgrep", "tool-opengrep"]) == 1
    assert prio_job.independent_corroborating_families(["semgrep", "codeql"]) == ("codeql", "semgrep_family")
    assert prio_job.count_corroborating_tool_families(["tool-semgrep", "tool-opengrep", "codeql"]) == 2

    loci = prio_job.corroborate_sast_loci([
        {"tool": "tool-semgrep", "rule_id": "cpp.sqli", "path": "app/src/economy.cpp", "start_line": 42, "end_line": 42, "cwe": "CWE-89"},
        {"tool": "tool-opengrep", "rule_id": "cpp.sqli", "path": "app/src/economy.cpp", "start_line": 42, "end_line": 43, "cwe": "CWE-89"},
        {"tool": "tool-semgrep", "rule_id": "cpp.cmdi", "path": "app/src/api.cpp", "start_line": 88, "end_line": 88, "cwe": "CWE-78"},
        {"tool": "tool-opengrep", "rule_id": "cpp.cmdi", "path": "app/src/api.cpp", "start_line": 88, "end_line": 88, "cwe": "CWE-78"},
        {"tool": "codeql", "rule_id": "cpp/command-line-injection", "path": "app/src/api.cpp", "start_line": 89, "end_line": 89, "cwe": "CWE-78"},
    ])
    by_path = {item["path"]: item for item in loci}

    twin = by_path["app/src/economy.cpp"]
    assert twin["corroborating_scanners"] == ["tool-opengrep", "tool-semgrep"]
    assert twin["corroborating_tool_families"] == ["semgrep_family"]
    assert twin["raw_corroboration_count"] == 2
    assert twin["corroboration_count"] == 1
    assert twin["multi_tool_corroborated"] is False
    assert len(twin["observations"]) == 2

    genuine = by_path["app/src/api.cpp"]
    assert genuine["corroborating_scanners"] == ["codeql", "tool-opengrep", "tool-semgrep"]
    assert genuine["corroborating_tool_families"] == ["codeql", "semgrep_family"]
    assert genuine["raw_corroboration_count"] == 3
    assert genuine["corroboration_count"] == 2
    assert genuine["multi_tool_corroborated"] is True
    assert len(genuine["observations"]) == 3

    raw_corr_doc = {
        "schema": "appsec-review/corroborated-sast-evidence/1",
        "target_fingerprint": "f" * 64,
        "max_findings_per_scope": 5000,
        "cluster_count": 2,
        "clusters": [
            {
                "cluster_id": "cl-twin",
                "cwe_family": "CWE-89",
                "severity": "HIGH",
                "category": "source_sast",
                "message": "Twin Semgrep+OpenGrep SQLi",
                "location": {"path": "web/src/server.js", "start_line": 10, "end_line": 12},
                "corroborating_scanners": ["tool-opengrep", "tool-semgrep"],
                "corroboration_count": 2,
                "scanner_rule_ids": ["tool-opengrep:js.sqli", "tool-semgrep:js.sqli"],
            },
            {
                "cluster_id": "cl-multi",
                "cwe_family": "CWE-78",
                "severity": "CRITICAL",
                "category": "source_sast",
                "message": "Semgrep+OpenGrep corroborated by CodeQL",
                "location": {"path": "py/service.py", "start_line": 5, "end_line": 8},
                "corroborating_scanners": ["tool-opengrep", "tool-semgrep"],
                "corroboration_count": 2,
                "scanner_rule_ids": ["tool-opengrep:py.cmdi", "tool-semgrep:py.cmdi"],
            },
        ],
        "telemetry": {
            "raw_scanner_findings": 4,
            "corroborated_clusters": 2,
            "taint_traces_preserved": 0,
            "post_dedupe_capped_count": 2,
        },
    }
    norm_doc = prio_job.normalize_corroborated_sast_evidence(
        raw_corr_doc,
        codeql_loci=[("py/service.py", 6, 6)],
    )
    assert norm_doc["telemetry"]["raw_corroborated_clusters"] == 2
    assert norm_doc["telemetry"]["corroborated_clusters"] == 1
    assert norm_doc["telemetry"]["twin_engine_single_family_clusters"] == 1
    cl_by_id = {c["cluster_id"]: c for c in norm_doc["clusters"]}
    assert cl_by_id["cl-twin"]["corroborating_scanners"] == ["tool-opengrep", "tool-semgrep"]
    assert cl_by_id["cl-twin"]["corroborating_tool_families"] == ["semgrep_family"]
    assert cl_by_id["cl-twin"]["corroboration_count"] == 1
    assert cl_by_id["cl-twin"]["multi_tool_corroborated"] is False
    assert cl_by_id["cl-multi"]["corroborating_scanners"] == ["codeql", "tool-opengrep", "tool-semgrep"]
    assert cl_by_id["cl-multi"]["corroborating_tool_families"] == ["codeql", "semgrep_family"]
    assert cl_by_id["cl-multi"]["corroboration_count"] == 2
    assert cl_by_id["cl-multi"]["multi_tool_corroborated"] is True

    from tests.unit.job_review_prioritization.test_contract import _job_context
    from tests.unit.job_review_prioritization.test_signals_and_rewiring import (
        SIGNALS_REGISTRY,
        SIGNALS_SCHEMA,
        _artifact_ref,
        _publish_handoff,
        _seed_polyglot_run,
    )

    run_root, target, snapshot, handoffs = _seed_polyglot_run(tmp_path)
    ev_corr = _artifact_ref(
        run_root,
        run_root
        / "jobs"
        / "job_evidence_collection"
        / "default"
        / "attempt_0001"
        / "out"
        / "corroborated_sast_evidence"
        / "corroborated-sast-evidence.json",
        {
            **raw_corr_doc,
            "target_fingerprint": snapshot,
            "clusters": [
                {
                    **raw_corr_doc["clusters"][0],
                    "location": {"path": "web/src/server.js", "start_line": 1, "end_line": 20},
                },
                {
                    **raw_corr_doc["clusters"][1],
                    "location": {"path": "rust/src/lib.rs", "start_line": 1, "end_line": 20},
                    "corroborating_scanners": ["codeql", "tool-opengrep", "tool-semgrep"],
                    "corroboration_count": 3,
                },
            ],
        },
    )
    ev_mf = run_root / "data" / "indices" / "manifests" / "evidence-w3.json"
    write_manifest(ev_mf, run_id=run_root.name, target_snapshot=snapshot, target_root=target, indexes=[])
    ev_doc = _artifact_ref(
        run_root,
        run_root / "fixture" / "evidence-w3.json",
        {
            "schema": "appsec-review/evidence-collection-handoff/1",
            "target_fingerprint": snapshot,
            "dispositions": [{"tool_id": "tool-semgrep", "terminal_status": "SUCCEEDED"}],
            "gaps": [],
            "corroborated_sast_evidence": ev_corr,
        },
    )
    handoffs["job_evidence_collection"] = _publish_handoff(
        run_root,
        "job_evidence_collection",
        {
            "evidence_publication.publish_handoff": {
                "artifact": ev_doc,
                "corroborated_sast_evidence": ev_corr,
                "index_manifest": _artifact_ref(run_root, ev_mf),
            }
        },
    )

    ctx = _job_context(tmp_path, run_root, target, snapshot, handoffs)
    result = prio_job.build_job().execute(ctx)
    pub = result["outputs"]["publish.publish_handoff"]
    signals_doc = read_json(run_root, pub["prioritization_signals_artifact"])
    jsonschema.validate(instance=signals_doc, schema=SIGNALS_SCHEMA, registry=SIGNALS_REGISTRY)

    ranking = read_json(run_root, result["outputs"]["prioritize.score"]["artifact"])
    ranked_files = {item["path"]: item for item in ranking["files"]}

    js_item = ranked_files["web/src/server.js"]
    assert js_item["corroborating_scanners"] == ["tool-opengrep", "tool-semgrep"]
    assert js_item["corroborating_tool_families"] == ["semgrep_family"]
    assert js_item["corroborating_tool_count"] == 1
    assert js_item["multi_tool_corroborated"] is False

    rs_item = ranked_files["rust/src/lib.rs"]
    assert rs_item["corroborating_scanners"] == ["codeql", "tool-opengrep", "tool-semgrep"]
    assert rs_item["corroborating_tool_families"] == ["codeql", "semgrep_family"]
    assert rs_item["corroborating_tool_count"] == 2
    assert rs_item["multi_tool_corroborated"] is True
    assert ranking["sast_corroboration"]["telemetry"]["corroborated_clusters"] == 1


# ---------------------------------------------------------------------------
# 4. job_evidence_collection: tool-cppcheck 3P exclusion & semgrep_family corroboration
# ---------------------------------------------------------------------------


def test_evidence_collection_cppcheck_excludes_third_party_and_vendor_retaining_1p(
    tmp_path: Path,
) -> None:
    from appsec_review.jobs.job_evidence_collection.adapters import (
        Applicability,
        ScanCatalog,
        adapter_registry,
    )
    from appsec_review.jobs.job_evidence_collection.evidence import (
        build_envelope,
        corroborate_sast_records,
    )
    from appsec_review.provenance import json_selector, retain_native_output, select_native
    from appsec_review.storage import shared as shared_storage

    target = tmp_path / "target"
    source_map = {
        "src/session.cpp": "int session(int *p) { return *p; }\n",
        "src/codec.h": "#pragma once\n#include <string_view>\nclass Codec {};\n",
        "third_party/bzip2/compress.c": "int bz(int *p) { return *p; }\n",
        "third_party/cjson/cJSON.c": "int cj(int *p) { return *p; }\n",
        "third_party/lz4/lib/lz4frame.c": "int lz(int *p) { return *p; }\n",
        "third_party/studio_compat/httplib.h": "#pragma once\nclass Server {};\n",
        "vendor/zlib/inflate.c": "int zl(int *p) { return *p; }\n",
        "deps/uv/loop.c": "int uv(int *p) { return *p; }\n",
    }
    catalog_entries = []
    for rel, text in sorted(source_map.items()):
        fpath = target / rel
        fpath.parent.mkdir(parents=True, exist_ok=True)
        raw = text.encode("utf-8")
        fpath.write_bytes(raw)
        catalog_entries.append({"path": rel, "sha256": hashlib.sha256(raw).hexdigest()})

    catalog = ScanCatalog(
        source_fingerprint="f" * 64,
        handoff_sha256="a" * 64,
        files=tuple(catalog_entries),
        projects=(),
        target_root=target,
    )
    cpp_adapter = adapter_registry()["tool-cppcheck"]

    # 1. Source-mode applicability excludes all third_party/vendor/deps files and keeps 1P C/C++ + cpp_headers
    sel = cpp_adapter.applicability(catalog)
    assert sel.applicable is True
    assert sel.files == ("src/codec.h", "src/session.cpp")
    assert sel.families.get("cpp_headers") == ("src/codec.h",)

    # Vendor-only catalog marks cppcheck not applicable
    vendor_only = ScanCatalog(
        source_fingerprint="f" * 64,
        handoff_sha256="a" * 64,
        files=tuple(e for e in catalog_entries if not e["path"].startswith("src/")),
        projects=(),
        target_root=target,
    )
    assert cpp_adapter.applicability(vendor_only).applicable is False

    # 2. _cppcheck_args strips vendor paths if an upstream plan included them, and emits -i in --project mode
    mixed_plan_sel = Applicability(
        True,
        "deterministic catalog applicability",
        tuple(e["path"] for e in catalog_entries),
        "cpp_source_without_build_context",
        families=sel.families,
    )
    src_argv = cpp_adapter.argv("/opt/cppcheck/bin/cppcheck", mixed_plan_sel)
    assert src_argv[-2:] == ("/target/src/codec.h", "/target/src/session.cpp")
    assert not any("third_party" in tok or "vendor" in tok or "deps" in tok for tok in src_argv)

    db_sel = Applicability(
        True,
        "compile db",
        tuple(e["path"] for e in catalog_entries),
        "cpp_compile_database",
        families={"compile_database": ("compile_commands.json",)},
    )
    db_argv = cpp_adapter.argv("/opt/cppcheck/bin/cppcheck", db_sel)
    assert "--project=/inputs/compile_commands.json" in db_argv
    assert "-i" in db_argv and "/target/third_party" in db_argv and "/target/vendor" in db_argv

    # 3. _cppcheck_parser drops 3P findings (e.g. included 3P headers) and 3P syntaxErrors while keeping 1P hits
    xml_payload = (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<results version="2"><cppcheck version="2.22.0"/><errors>'
        '<error id="deallocuse" severity="error" msg="UAF" verbose="UAF" cwe="416">'
        '<location file="/target/src/session.cpp" line="1" column="5"/></error>'
        '<error id="negativeIndex" severity="error" msg="3P bz2" verbose="3P bz2" cwe="787">'
        '<location file="/target/third_party/bzip2/compress.c" line="1" column="5"/></error>'
        '<error id="syntaxError" severity="error" msg="3P syntax" verbose="3P syntax">'
        '<location file="/target/third_party/studio_compat/httplib.h" line="1" column="1"/></error>'
        "</errors></results>\n"
    ).encode("utf-8")
    parsed = cpp_adapter.parse(xml_payload)
    assert [r["rule_id"] for r in parsed] == ["deallocuse"]

    # 4. build_envelope & corroborate_sast_records also drop residual tool-cppcheck vendor findings
    attempt_dir = tmp_path / "attempt_0001"
    attempt_dir.mkdir(parents=True, exist_ok=True)
    owner = shared_storage.SharedArtifacts(
        tmp_path,
        attempt_dir,
        {"job_id": "job_evidence_collection", "attempt_id": "attempt_0001"},
    )
    exec_json = tmp_path / "execution.json"
    exec_json.write_text("{}", encoding="utf-8")
    raw_out = tmp_path / "output.json"
    raw_out.write_text(json.dumps({"results": [{"id": 0}, {"id": 1}]}), encoding="utf-8")
    retained = retain_native_output(
        tmp_path,
        raw_out,
        parser_identity="undeclared",
        complete=True,
        native_result_count=2,
        execution_reference={
            "path": "execution.json",
            "sha256": hashlib.sha256(b"{}").hexdigest(),
            "size_bytes": 2,
        },
        owner=owner,
    )
    env = build_envelope(
        tool={"id": "tool-cppcheck"},
        target_fingerprint="f" * 64,
        applicability={"applicable": True},
        coverage_scope={"kind": "cpp_source_without_build_context"},
        gaps=(),
        raw_artifacts=(),
        parser_identity="cppcheck-xml-diagnostics/1",
        observations=[
            {
                "rule_id": "nullPointer",
                "severity": "error",
                "category": "source_sast",
                "message": "3P null",
                "path": "/target/third_party/cjson/cJSON.c",
                "start_line": 1,
                "end_line": 1,
                "rule_mapping": {"cwe": "CWE-476"},
                "_native_refs": [select_native(retained, json_selector("results", 0)).as_dict()],
            },
            {
                "rule_id": "deallocuse",
                "severity": "error",
                "category": "source_sast",
                "message": "1P UAF",
                "path": "/target/src/session.cpp",
                "start_line": 1,
                "end_line": 1,
                "rule_mapping": {"cwe": "CWE-416"},
                "_native_refs": [select_native(retained, json_selector("results", 1)).as_dict()],
            },
        ],
        cataloged_paths={e["path"] for e in catalog_entries},
        terminal_status="SUCCEEDED",
        run_root=tmp_path,
    )
    assert [r["location"]["path"] for r in env["records"]] == ["src/session.cpp"]
    corr = corroborate_sast_records({"tool-cppcheck": env}, target_fingerprint="f" * 64)
    assert [c["location"]["path"] for c in corr["clusters"]] == ["src/session.cpp"]


def test_evidence_collection_corroborate_sast_records_dedups_semgrep_opengrep_family() -> None:
    from appsec_review.jobs.job_evidence_collection.evidence import corroborate_sast_records

    corr_schema = json.loads(
        (ROOT / "docs" / "schemas" / "evidence-collection" / "corroborated-sast-evidence.schema.json").read_text(
            encoding="utf-8"
        )
    )
    doc = corroborate_sast_records(
        {
            "tool-semgrep": {
                "records": [
                    {
                        "native_rule_id": "cpp.sqli",
                        "severity": "HIGH",
                        "category": "source_sast",
                        "message": "SQLi twin",
                        "location": {"path": "app/src/economy.cpp", "start_line": 20, "end_line": 21},
                        "rule_mapping": {"cwe": "CWE-89"},
                    },
                    {
                        "native_rule_id": "cpp.uaf",
                        "severity": "HIGH",
                        "category": "source_sast",
                        "message": "UAF corroborated",
                        "location": {"path": "app/src/session.cpp", "start_line": 50, "end_line": 50},
                        "rule_mapping": {"cwe": "CWE-416"},
                    },
                ],
                "telemetry": {"raw_scanner_findings": 2},
            },
            "tool-opengrep": {
                "records": [
                    {
                        "native_rule_id": "cert.sqli",
                        "severity": "HIGH",
                        "category": "source_sast",
                        "message": "SQLi twin",
                        "location": {"path": "app/src/economy.cpp", "start_line": 20, "end_line": 21},
                        "rule_mapping": {"cwe": "CWE-89"},
                    },
                    {
                        "native_rule_id": "cert.uaf",
                        "severity": "HIGH",
                        "category": "source_sast",
                        "message": "UAF corroborated",
                        "location": {"path": "app/src/session.cpp", "start_line": 50, "end_line": 50},
                        "rule_mapping": {"cwe": "CWE-416"},
                    },
                ],
                "telemetry": {"raw_scanner_findings": 2},
            },
            "tool-cppcheck": {
                "records": [
                    {
                        "native_rule_id": "deallocuse",
                        "severity": "HIGH",
                        "category": "source_sast",
                        "message": "Use after free",
                        "location": {"path": "app/src/session.cpp", "start_line": 50, "end_line": 50},
                        "rule_mapping": {"cwe": "CWE-416"},
                    }
                ],
                "telemetry": {"raw_scanner_findings": 1},
            },
        },
        target_fingerprint="f" * 64,
    )
    jsonschema.validate(doc, corr_schema)

    # Genuine 2-family cluster (cppcheck + semgrep_family) ranks #1; twin-only cluster does not inflate corroborated_clusters!
    assert doc["telemetry"]["corroborated_clusters"] == 1
    assert [c["location"]["path"] for c in doc["clusters"]] == [
        "app/src/session.cpp",
        "app/src/economy.cpp",
    ]
    multi_cl, twin_cl = doc["clusters"]
    assert multi_cl["corroborating_scanners"] == ["tool-cppcheck", "tool-opengrep", "tool-semgrep"]
    assert multi_cl["corroborating_tool_families"] == ["cppcheck", "semgrep_family"]
    assert multi_cl["corroborating_family_count"] == 2
    assert multi_cl["multi_tool_corroborated"] is True

    assert twin_cl["corroborating_scanners"] == ["tool-opengrep", "tool-semgrep"]
    assert twin_cl["corroborating_tool_families"] == ["semgrep_family"]
    assert twin_cl["corroborating_family_count"] == 1
    assert twin_cl["multi_tool_corroborated"] is False
