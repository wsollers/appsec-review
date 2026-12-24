"""Regression tests for FreeCiv Epoch 4 defects across Infer, IR, CFG, and streaming AST."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
from types import MappingProxyType, SimpleNamespace

from appsec_review.jobs.job_cpp_compiled_analysis import clang_cfg, job as cpp_job, llvm_ir
from appsec_review.jobs.job_cpp_compiled_analysis.job import (
    _AstLocations,
    _NativeCppCatalog,
    _infer_index,
    _ir_source,
    replay_failures,
)
from appsec_review.runtime import UnitContext


def _fake_unit(run_root: Path, target_root: Path) -> UnitContext:
    unit_root = (
        run_root / "data" / "jobs" / "job_cpp_compiled_analysis" / "attempts" / "attempt_0001"
        / "steps" / "infer" / "tasks" / "projects"
    )
    unit_root.mkdir(parents=True, exist_ok=True)
    job = SimpleNamespace(
        run_root=run_root,
        repository_root=run_root,
        target_root=target_root,
        attempt_id="attempt_0001",
        source_fingerprint="f" * 64,
        job_id="job_cpp_compiled_analysis",
        config=SimpleNamespace(job_id="job_cpp_compiled_analysis", project_name="test", settings={}),
    )
    return UnitContext(job, "infer.projects", "infer", "projects", unit_root, MappingProxyType({}))


def test_infer_index_disambiguates_same_key_same_line_pulse_findings_and_dedups_exact_repeats(
    tmp_path: Path,
) -> None:
    run_root = tmp_path / "run"
    target_root = tmp_path / "target"
    src_file = target_root / "common" / "movement.c"
    src_file.parent.mkdir(parents=True)
    src_bytes = b"int is_city_channel_tile(void) {\n  int x = 0;\n  return x;\n}\n"
    src_file.write_bytes(src_bytes)
    src_sha = hashlib.sha256(src_bytes).hexdigest()

    unit = _fake_unit(run_root, target_root)
    case_id = "build-unit-demo"
    case_root = cpp_job._case_root(unit, case_id)
    gen_file = case_root / "build" / "fc_config.h"
    gen_file.parent.mkdir(parents=True)
    gen_bytes = b"#define HAVE_CONFIG 1\n"
    gen_file.write_bytes(gen_bytes)
    gen_sha = hashlib.sha256(gen_bytes).hexdigest()

    infer_out = case_root / "analysis" / "infer-run" / "infer-out"
    infer_out.mkdir(parents=True)
    records = [
        {
            "bug_type": "PULSE_UNINITIALIZED_VALUE",
            "qualifier": "`pdbv.vec` is read without initialization during the call to `dbv_set()`",
            "severity": "ERROR",
            "category": "Memory error",
            "line": 2,
            "column": 3,
            "procedure": "is_city_channel_tile",
            "file": "source/common/movement.c",
            "key": "movement.c|is_city_channel_tile|PULSE_UNINITIALIZED_VALUE",
            "hash": "3c452cac759244309b5a8802472795d1",
            "bug_trace": [{"line_number": 2, "column_number": 3, "description": "call to dbv_set"}],
        },
        {
            "bug_type": "PULSE_UNINITIALIZED_VALUE",
            "qualifier": "`pdbv.vec` is read without initialization during the call to `dbv_free()`",
            "severity": "ERROR",
            "category": "Memory error",
            "line": 2,
            "column": 3,
            "procedure": "is_city_channel_tile",
            "file": "source/common/movement.c",
            "key": "movement.c|is_city_channel_tile|PULSE_UNINITIALIZED_VALUE",
            "hash": "dd479856f69d88900f7695fcd391eacc",
            "bug_trace": [{"line_number": 2, "column_number": 3, "description": "call to dbv_free"}],
        },
        # Exact duplicate of first record should collapse cleanly without ValueError
        {
            "bug_type": "PULSE_UNINITIALIZED_VALUE",
            "qualifier": "`pdbv.vec` is read without initialization during the call to `dbv_set()`",
            "severity": "ERROR",
            "category": "Memory error",
            "line": 2,
            "column": 3,
            "procedure": "is_city_channel_tile",
            "file": "source/common/movement.c",
            "key": "movement.c|is_city_channel_tile|PULSE_UNINITIALIZED_VALUE",
            "hash": "3c452cac759244309b5a8802472795d1",
            "bug_trace": [{"line_number": 2, "column_number": 3, "description": "call to dbv_set"}],
        },
        # Generated header under build/ mapped via build_files
        {
            "bug_type": "DEAD_STORE",
            "qualifier": "dead store in generated header",
            "severity": "WARNING",
            "category": "Liveness",
            "line": 1,
            "column": 1,
            "procedure": "gen_helper",
            "file": "build/fc_config.h",
            "key": "fc_config.h|gen_helper|DEAD_STORE",
            "hash": "11112222333344445555666677778888",
            "bug_trace": [],
        },
    ]
    (infer_out / "report.json").write_text(json.dumps(records), encoding="utf-8")
    exec_artifact = case_root / "infer-execution.json"
    exec_artifact.write_text("{}", encoding="utf-8")
    cdb_artifact = case_root / "compile_commands.json"
    cdb_artifact.write_text("[]", encoding="utf-8")

    cdb_ref = cpp_job._artifact(run_root, cdb_artifact)
    exec_ref = cpp_job._artifact(run_root, exec_artifact)
    catalog = {
        "compile_database": cdb_ref,
        "compile_commands": [{"file": "/scratch/source/common/movement.c", "target_path": "common/movement.c"}],
        "mapping": {
            "project_id": "proj-1",
            "project_key": case_id,
            "case_snapshot": "e" * 64,
            "files": [
                {
                    "scratch_path": "source/common/movement.c",
                    "target_path": "common/movement.c",
                    "sha256": src_sha,
                }
            ],
            "build_files": [
                {
                    "scratch_path": "build/fc_config.h",
                    "sha256": gen_sha,
                }
            ],
        },
    }
    execution = {
        "execution": exec_ref,
        "compile_database": cdb_ref,
        "tool_version": "1.2.0",
        "image_id": "sha256:" + "c" * 64,
        "image_digest": "sha256:" + "c" * 64,
        "exit_code": 0,
        "timed_out": False,
        "oom_killed": False,
        "stderr": "",
        "stdout": "",
    }

    result = _infer_index(unit, case_id, catalog, execution)
    assert result["observation_count"] == 3
    assert not any("did not resolve" in g for g in result["gaps"])

    import sqlite3
    from appsec_review.retrieval.index import IndexSelection, _selected_custody_rows, open_selected_shard
    from appsec_review.retrieval.source_resolution import source_native

    shard_meta = dict(result["index_identity"])
    shard_meta["producer"] = {"job": "job_cpp_compiled_analysis"}
    shard_path = run_root / shard_meta["relative_path"]
    with sqlite3.connect(shard_path) as conn:
        raw_locs = [row[0] for row in conn.execute("SELECT producer_location_json FROM locations").fetchall()]
        assert list(_selected_custody_rows(conn)) == []
    assert raw_locs
    for raw in raw_locs:
        parsed = json.loads(raw)
        assert isinstance(parsed, dict) and parsed.get("tool") == "infer"
        assert source_native(parsed) == {}
    selection = IndexSelection(
        producer_indexes=(("job_cpp_compiled_analysis", "observations"),),
        custody_outputs=(("job_binary_evidence_indexing", "binary_pseudo_c"),),
    )
    manifest = {
        "run_id": run_root.name,
        "target_snapshot": unit.job.source_fingerprint,
        "target_root": str(target_root),
    }
    with open_selected_shard(run_root, shard_meta, selection=selection, manifest=manifest) as db:
        assert db.execute("SELECT COUNT(*) FROM entities").fetchone()[0] == 3


def test_ir_source_filters_sysroot_and_system_headers_and_reuses_cached_line_index(
    tmp_path: Path,
) -> None:
    run_root = tmp_path / "run"
    target_root = tmp_path / "target"
    src_file = target_root / "server" / "srv_main.c"
    src_file.parent.mkdir(parents=True)
    content = b"int a(void) { return 1; }\r\nint b(int v) {\n  return v + 2;\n}\n"
    src_file.write_bytes(content)
    sha = hashlib.sha256(content).hexdigest()

    unit = _fake_unit(run_root, target_root)
    mapping = {
        "project_id": "proj-1",
        "project_key": "build-unit-demo",
        "case_snapshot": "d" * 64,
        "files": [{"scratch_path": "source/server/srv_main.c", "target_path": "server/srv_main.c", "sha256": sha}],
        "build_files": [],
    }
    command = {"directory": "/scratch/build", "compile_unit_id": "cu-1"}
    shared_cache: dict = {}
    shared_lines: dict = {}
    lookup = _AstLocations.build_file_lookup(mapping)
    resolver = _AstLocations(
        unit, mapping, command,
        cache=shared_cache, line_index_cache=shared_lines, file_lookup=lookup,
    )

    for sys_hdr in (
        "/scratch/sysroot/usr/include/gtk-4.0/gtk/gtkpicture.h",
        "/usr/include/c++/13/bits/stl_vector.h",
    ):
        admitted, loc, gap = _ir_source(
            unit, mapping, command,
            SimpleNamespace(path=sys_hdr, linkage_name="GTK_PICTURE", start_line=42),
            resolver=resolver,
        )
        assert (admitted, loc, gap) == (False, None, None)

    # Unmapped project-relative files still emit ir_source_unresolved.
    admitted_missing, _, gap_missing = _ir_source(
        unit, mapping, command,
        SimpleNamespace(path="server/missing.c", linkage_name="missing_fn", start_line=1),
        resolver=resolver,
    )
    assert not admitted_missing and gap_missing == "ir_source_unresolved: missing_fn: server/missing.c"

    # Cached line index matches byte-exact coordinates across CRLF and LF lines.
    admitted_ok, loc_ok, gap_ok = _ir_source(
        unit, mapping, command,
        SimpleNamespace(path="server/srv_main.c", linkage_name="b", start_line=2),
        resolver=resolver,
    )
    assert admitted_ok and gap_ok is None and loc_ok is not None
    assert loc_ok.start_line == 2 and loc_ok.start_byte == len(b"int a(void) { return 1; }\r\n")
    assert len(shared_cache) == 4 and len(shared_lines) == 1


def test_llvm_ir_ignores_clang_call_terminate_without_dbg_and_cfg_parses_parenthesized_heads() -> None:
    ir_text = "\n".join([
        'source_filename = "ruledit.cpp"',
        "define dso_local i32 @_Z4mainv() !dbg !10 {",
        "entry:",
        "  ret i32 0, !dbg !14",
        "}",
        "define linkonce_odr hidden void @__clang_call_terminate(ptr noundef %0) #2 comdat {",
        "  call void @_ZSt9terminatev()",
        "  unreachable",
        "}",
        '!1 = !DIFile(filename: "tools/ruledit/ruledit.cpp", directory: "/scratch/source")',
        '!10 = distinct !DISubprogram(name: "main", linkageName: "_Z4mainv", file: !1, line: 5, spFlags: DISPFlagDefinition)',
        "!14 = !DILocation(line: 6, column: 3, scope: !10)",
    ])
    parsed_ir = llvm_ir.parse_module(ir_text)
    assert parsed_ir.unparsed == ()
    assert [fn.linkage_name for fn in parsed_ir.functions] == ["_Z4mainv"]

    cfg_text = "\n".join([
        "extern int (lua_checkstack)(lua_State *L, int n)",
        " [B2 (ENTRY)]",
        "   Succs (1): B1",
        " [B1]",
        "   1: ({",
        "int _ok = n > 0;",
        "}));",
        "   2: return 1;",
        "   Preds (1): B2",
        "   Succs (1): B0",
        " [B0 (EXIT)]",
        "   Preds (1): B1",
        "",
        "inline QFlags::operator int() const noexcept",
        " [B1 (ENTRY)]",
        "   Succs (1): B0",
        " [B0 (EXIT)]",
        "   Preds (1): B1",
    ])
    parsed_cfg = clang_cfg.parse_cfgs(cfg_text)
    assert parsed_cfg.unparsed == 0
    assert [(fn.qualified_name, fn.name, fn.parameters) for fn in parsed_cfg.functions] == [
        ("lua_checkstack", "lua_checkstack", 2),
        ("QFlags::operator int", "operator int", 0),
    ]


def test_streaming_ast_filter_matches_batch_filter_and_oom_partial_reason(tmp_path: Path) -> None:
    import importlib.util

    driver_path = Path("containers/tools/native-cpp/native.py")
    spec = importlib.util.spec_from_file_location("_native_driver_test", driver_path)
    assert spec is not None and spec.loader is not None
    native_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(native_mod)

    pretty_ast = json.dumps(
        {
            "id": "0x1",
            "kind": "TranslationUnitDecl",
            "loc": {},
            "inner": [
                {
                    "id": "0x2",
                    "kind": "FunctionDecl",
                    "loc": {"file": "/scratch/sysroot/usr/include/gtk-4.0/gtk/gtk.h", "line": 10, "col": 1},
                    "name": "gtk_widget_show",
                    "inner": [],
                },
                {
                    "id": "0x3",
                    "kind": "FunctionDecl",
                    "loc": {"file": "/scratch/source/client/chatline.c", "line": 20, "col": 5},
                    "range": {"begin": {"line": 20, "col": 1}, "end": {"line": 25, "col": 1}},
                    "name": "chatline_append",
                    "mangledName": "chatline_append",
                    "inner": [{"id": "0x4", "kind": "CompoundStmt", "range": {"begin": {"line": 20, "col": 24}, "end": {"line": 25, "col": 1}}}],
                },
            ],
        },
        indent=2,
    ).encode("utf-8") + b"\n"

    batch_bytes, batch_trunc = native_mod._filter_ast_json(pretty_ast, ["chatline_append"])
    stream_bytes, stream_trunc = native_mod._stream_filter_ast_stream(
        io.BytesIO(pretty_ast), ["chatline_append"]
    )
    assert (stream_bytes, stream_trunc) == (batch_bytes, batch_trunc)
    parsed = json.loads(stream_bytes.decode("utf-8"))
    assert [n["name"] for n in parsed["inner"]] == ["chatline_append"]
    assert parsed["inner"][0]["range"]["begin"]["file"] == "/scratch/source/client/chatline.c"

    # Admission timeout wrapper adds headroom when default >= 3600 while honoring small test overrides.
    cat_default = _NativeCppCatalog(SimpleNamespace(admission_timeout_seconds=3600), SimpleNamespace())
    assert cat_default.admission_timeout_seconds >= cpp_job.INFER_TIMEOUT_MAX_SECONDS + cpp_job.NATIVE_CPP_AST_TIMEOUT_MAX_SECONDS
    cat_small = _NativeCppCatalog(SimpleNamespace(admission_timeout_seconds=30), SimpleNamespace())
    assert cat_small.admission_timeout_seconds == 30

    # Partial OOM salvage names "ran out of memory" instead of "timed out".
    receipt_dir = tmp_path / "analysis" / "ast"
    receipt_dir.mkdir(parents=True)
    (receipt_dir / "receipt.json").write_text(
        json.dumps([{"index": 0, "source": "/scratch/source/a.c", "exit_code": 0}]),
        encoding="utf-8",
    )
    commands = [
        {"file": "/scratch/source/a.c", "target_path": "a.c"},
        {"file": "/scratch/source/b.c", "target_path": "b.c"},
    ]
    salvaged = replay_failures(
        tmp_path, "ast", commands, allow_partial=True, interruption_reason="ran out of memory"
    )
    assert salvaged == {1: "b.c: ast replay ran out of memory before completion"}


def test_streaming_ast_filter_retains_namespaced_cpp_linkages_and_over_400_filters(
    tmp_path: Path, monkeypatch
) -> None:
    import importlib.util
    import subprocess

    spec = importlib.util.spec_from_file_location(
        "_native_driver_test_cpp", Path("containers/tools/native-cpp/native.py")
    )
    assert spec is not None and spec.loader is not None
    native_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(native_mod)
    doc = {
        "kind": "TranslationUnitDecl",
        "loc": {"file": "/scratch/source/src/udp_server.cpp", "line": 1, "col": 1},
        "inner": [
            {
                "kind": "NamespaceDecl",
                "name": "studio_udp",
                "loc": {"file": "/scratch/source/include/udp.hpp", "line": 5, "col": 1},
                "inner": [
                    {
                        "kind": "FunctionDecl",
                        "id": "0xhmac",
                        "name": "hmac_sha256",
                        "mangledName": "_ZN10studio_udp11hmac_sha256Ev",
                        "loc": {"line": 8, "col": 5},
                        "inner": [],
                    },
                    {
                        "kind": "FunctionDecl",
                        "id": "0xunwanted",
                        "name": "unused_helper",
                        "mangledName": "_ZN10studio_udp13unused_helperEv",
                        "loc": {"line": 12, "col": 5},
                        "inner": [],
                    },
                ],
            },
            {
                "kind": "NamespaceDecl",
                "loc": {"file": "/scratch/source/src/udp_server.cpp", "line": 20, "col": 1},
                "inner": [
                    {
                        "kind": "CXXRecordDecl",
                        "name": "StudioUdpServer",
                        "loc": {"line": 22, "col": 1},
                        "inner": [
                            {
                                "kind": "CXXMethodDecl",
                                "id": "0xensure",
                                "name": "ensure_session",
                                "mangledName": "_ZN12_GLOBAL__N_115StudioUdpServer14ensure_sessionEi",
                                "loc": {"line": 25, "col": 9},
                                "inner": [],
                            }
                        ],
                    }
                ],
            },
            {
                "kind": "CXXRecordDecl",
                "name": "Server",
                "loc": {"file": "/scratch/source/third_party/httplib.h", "line": 100, "col": 1},
                "inner": [
                    {
                        "kind": "CXXConstructorDecl",
                        "id": "0xserver_ctor_wanted",
                        "name": "Server",
                        "mangledName": "_ZN7httplib6ServerC1Ev",
                        "loc": {"line": 105, "col": 5},
                        "inner": [],
                    },
                    {
                        "kind": "CXXConstructorDecl",
                        "id": "0xserver_ctor_overload",
                        "name": "Server",
                        "mangledName": "_ZN7httplib6ServerC1Ei",
                        "loc": {"line": 108, "col": 5},
                        "inner": [],
                    },
                    {
                        "kind": "CXXMethodDecl",
                        "id": "0xserver_bloated",
                        "name": "unreferenced_method",
                        "mangledName": "_ZN7httplib6Server19unreferenced_methodEv",
                        "loc": {"line": 200, "col": 5},
                        "inner": [],
                    },
                ],
            },
            {
                "kind": "FunctionDecl",
                "id": "0x450",
                "name": "func_0449",
                "mangledName": "_Z9func_0449v",
                "loc": {"file": "/scratch/source/src/udp_server.cpp", "line": 90, "col": 1},
                "inner": [],
            },
        ],
    }
    raw_pretty = json.dumps(doc, indent=2).encode("utf-8")
    filters = [
        *(f"ns::func_{idx:04d}" for idx in range(450)),
        "studio_udp::hmac_sha256",
        "StudioUdpServer::ensure_session",
        "httplib::Server::Server",
    ]
    linkages = [
        *(f"_Z9func_{idx:04d}v" for idx in range(450)),
        "_ZN10studio_udp11hmac_sha256Ev",
        "_ZN12_GLOBAL__N_115StudioUdpServer14ensure_sessionEi",
        "_ZN7httplib6ServerC1Ev",
    ]

    scratch = tmp_path / "scratch"
    (scratch / "source").mkdir(parents=True)
    monkeypatch.setattr(native_mod, "ROOT", scratch)
    monkeypatch.setattr(native_mod, "SOURCE", scratch / "source")
    monkeypatch.setattr(native_mod, "OUT", scratch / "analysis")

    def fake_run(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 0, stdout=raw_pretty, stderr=b"")

    monkeypatch.setattr(subprocess, "run", fake_run)
    (scratch / "replay-ast.json").write_text(
        json.dumps(
            [
                {
                    "index": 0,
                    "directory": str(scratch / "source"),
                    "file": "/scratch/source/src/udp_server.cpp",
                    "target_path": "src/udp_server.cpp",
                    "arguments": ["clang++-18", "-c", "/scratch/source/src/udp_server.cpp"],
                    "ast_filters": filters,
                    "ast_linkages": linkages,
                }
            ]
        ),
        encoding="utf-8",
    )

    assert native_mod.replay("ast") == 0
    receipt = json.loads((scratch / "analysis" / "ast" / "receipt.json").read_text(encoding="utf-8"))
    assert receipt[0]["output_truncated"] is False

    out_doc = json.loads((scratch / "analysis" / "ast" / "tu-0000.json").read_text(encoding="utf-8"))
    kept_mangled: set[str] = set()

    def collect_mangled(node: dict) -> None:
        if node.get("mangledName"):
            kept_mangled.add(str(node["mangledName"]))
        for child in node.get("inner", ()):
            if isinstance(child, dict):
                collect_mangled(child)

    collect_mangled(out_doc)
    assert kept_mangled == {
        "_ZN10studio_udp11hmac_sha256Ev",
        "_ZN12_GLOBAL__N_115StudioUdpServer14ensure_sessionEi",
        "_ZN7httplib6ServerC1Ev",
        "_Z9func_0449v",
    }
