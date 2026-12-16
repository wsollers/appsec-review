"""Focused unit regressions for Stream E Item 16:
- Address-accurate P-code / VA-interval CALLS & PLT/external import resolution;
- Stripped-binary lexical pseudo-C fallback hardened against declarations & literals;
- Basic-block / P-code CFG summaries indexed in binary function shard records;
- prestage_binaries_for_target opt-in Ghidra pre-stage helper.
"""

from __future__ import annotations

from contextlib import closing
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
from typing import Any

import pytest

from appsec_review.binary_decompilation import (
    PRESTAGE_SCHEMA,
    prestage_binaries_for_target,
    store_root,
)
from appsec_review.config import BinaryDecompilationSettings, BinaryRequest, load_config
from appsec_review.container_runtime.executor import CommandOutcome
from appsec_review.jobs.job_binary_evidence_indexing.call_locations import (
    call_line,
    extract_lexical_calls,
)
from appsec_review.jobs.job_binary_evidence_indexing.job import verified_publication
from tests.binary_decompilation_fakes import FakeDocker, write_export
from tests.unit.job_binary_evidence_indexing.test_handlers import (
    BINARY_SHA,
    REPO_ROOT,
    _publish_fixture_binary,
    _published_core,
    _write_raw_tables,
)


def _custom_publication(
    base: Path,
    *,
    functions: list[dict[str, Any]],
    decompiled: list[dict[str, Any]],
    pcode: list[dict[str, Any]] | None = None,
    calls: list[dict[str, Any]] | None = None,
    imports: list[dict[str, Any]] | None = None,
    program: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    def export(root: Path, sha: str) -> None:
        write_export(root, sha, program=program)
        _write_raw_tables(
            root,
            {
                "functions": functions,
                "decompiled": decompiled,
                "pcode": pcode or [],
                "calls": calls or [],
                "imports": imports or [],
                "exports": [],
                "strings": [],
                "gaps": [],
            },
        )
        complete = json.loads((root / "complete.json").read_text(encoding="utf-8"))
        complete["counts"].update(functions=len(functions), strings=0)
        (root / "complete.json").write_text(json.dumps(complete) + "\n", encoding="utf-8")

    _, doc, entry = _publish_fixture_binary(base, export=export)
    return doc, entry


def test_va_intervals_pcode_targets_and_plt_thunks_emit_exact_address_resolved_calls(tmp_path: Path) -> None:
    doc, _ = _custom_publication(
        tmp_path,
        functions=[
            {
                "address": "0x101020",
                "name": "puts@plt",
                "qualified_name": "libc.so.6::puts",
                "is_thunk": True,
                "thunk_target": "libc.so.6::puts",
                "thunk_target_external": True,
                "decompile_status": "skipped_thunk",
            },
            {
                "address": "0x101100",
                "name": "entry_dispatch",
                "body_bytes": 0x60,
                "decompile_status": "ok",
            },
            {
                "address": "0x101200",
                "name": "parse_packet",
                "body_bytes": 0x40,
                "decompile_status": "ok",
            },
        ],
        decompiled=[
            {
                "address": "0x101100",
                "truncated": False,
                "c": (
                    "int entry_dispatch(char *buf)\n"
                    "{\n"
                    '  puts("parse_packet()");\n'
                    "  return parse_packet(buf);\n"
                    "}\n"
                ),
            },
            {
                "address": "0x101200",
                "truncated": False,
                "c": "int parse_packet(char *buf)\n{\n  return (int)buf[0];\n}\n",
            },
        ],
        pcode=[
            {
                "address": "0x101100",
                "truncated": False,
                "operations": [
                    {
                        "address": "0x101118",
                        "order": 1,
                        "mnemonic": "CALL",
                        "output": None,
                        "inputs": ["(ram, 0x101020, 8)"],
                        "callee": "libc.so.6::puts",
                    },
                    {
                        # Mid-function hotpatch/ENDBR64 landing pad 0x101204 inside [0x101200, 0x101240)
                        "address": "0x101128",
                        "order": 2,
                        "mnemonic": "CALL",
                        "output": "(register, 0x0, 4)",
                        "inputs": ["(ram, 0x101204, 8)"],
                        "callee": "parse_packet",
                    },
                    {"address": "0x101130", "order": 3, "mnemonic": "RETURN", "output": None, "inputs": []},
                ],
            }
        ],
        calls=[
            # Indirect in raw listing, recovered by P-code CALL at 0x101128 above!
            {
                "from_function": "0x101100",
                "call_site": "0x101128",
                "to": None,
                "to_name": None,
                "kind": "call",
                "computed": True,
                "unresolved": True,
            }
        ],
        imports=[
            {"library": "libc.so.6", "name": "puts", "kind": "function", "thunks": []},
        ],
    )

    core, result, summary = _published_core(tmp_path, doc)
    assert result["terminal_status"] == "SUCCEEDED"
    assert result["gaps"] == []

    shard_path = core.run_root / summary["binaries"][0]["index_identity"]["relative_path"]
    with closing(sqlite3.connect(f"{shard_path.as_uri()}?mode=ro", uri=True)) as db:
        stored_relations = db.execute("SELECT COUNT(*) FROM relations").fetchone()[0]
        call_rows = db.execute(
            "SELECT source_id, target_id, exact, confidence, ambiguity, payload_json "
            "FROM relations WHERE kind = 'CALLS'"
        ).fetchall()
    assert result["counts"]["relations"] == summary["counts"]["relations"] == stored_relations

    resolutions = {}
    for src_id, dst_id, exact, conf, ambig, payload_json in call_rows:
        payload = json.loads(payload_json)
        target_ent, = core.find(identity=dst_id)["results"]
        resolutions[(src_id.split(":")[1], target_ent["kind"], target_ent["payload"].get("name"))] = (
            bool(exact),
            conf,
            ambig,
            payload.get("resolution"),
        )

    assert resolutions[("binary_function", "binary_function", "parse_packet")] == (True, 1.0, None, "address")
    assert resolutions[("binary_function", "binary_import", "puts")] == (True, 1.0, None, "import_thunk")

    # Verify the call site to parse_packet anchored on line 4 ("return parse_packet(buf);"), NEVER line 3 literal!
    sites = core.find(kind="binary_call_site", indexes=("binary",))["results"]
    pkt_site = next(s for s in sites if s["payload"]["callee_name"] == "parse_packet")
    assert pkt_site["location"]["start_line"] == 4
    excerpt = core.read_excerpt(identity=pkt_site["identity"], context_lines=0)["results"][0]["excerpt"]
    assert excerpt == "  return parse_packet(buf);"


def test_stripped_lexical_fallback_excludes_declarations_and_literals_and_marks_inexact(tmp_path: Path) -> None:
    # Direct unit checks on call_locations hardening first
    tricky = (
        'extern "C" {\n'
        "  int target_fn(int x) noexcept\n"
        "  {\n"
        '    const char *msg = "target_fn(1)";\n'
        '    const char *raw = R"delim(target_fn(2))delim";\n'
        "    /* target_fn(3); */\n"
        "    std::vector<int> target_fn(void);\n"
        "    extern int target_fn(int);\n"
        "    return 0;\n"
        "  }\n"
        "}\n"
    )
    assert call_line(tricky, "target_fn") is None
    assert [site.callee for site in extract_lexical_calls(tricky)] == []

    # Full shard indexing when both calls.jsonl and pcode are empty (stripped / P-code-absent fallback)
    caller_c = (
        "int stripped_entry(int n)\n"
        "{\n"
        '  const char *s = "real_callee()";\n'
        "  extern int fake_decl(void);\n"
        "  return real_callee(n) + ext_log(s);\n"
        "}\n"
    )
    doc, _ = _custom_publication(
        tmp_path,
        functions=[
            {"address": "0x401000", "name": "stripped_entry", "decompile_status": "ok"},
            {"address": "0x402000", "name": "real_callee", "decompile_status": "ok"},
            {"address": "0x403000", "name": "fake_decl", "decompile_status": "ok"},
        ],
        decompiled=[
            {"address": "0x401000", "truncated": False, "c": caller_c},
            # Signature of real_callee itself must NEVER self-call!
            {"address": "0x402000", "truncated": False, "c": "int real_callee(int x)\n{\n  return x + 1;\n}\n"},
            {"address": "0x403000", "truncated": False, "c": "int fake_decl(void)\n{\n  return 0;\n}\n"},
        ],
        pcode=[],
        calls=[],
        imports=[{"library": "libc.so.6", "name": "ext_log", "kind": "function"}],
    )

    core, result, summary = _published_core(tmp_path, doc)
    shard_path = core.run_root / summary["binaries"][0]["index_identity"]["relative_path"]
    with closing(sqlite3.connect(f"{shard_path.as_uri()}?mode=ro", uri=True)) as db:
        stored_relations = db.execute("SELECT COUNT(*) FROM relations").fetchone()[0]
        call_edges = db.execute(
            "SELECT source_id, target_id, exact, confidence, ambiguity, payload_json "
            "FROM relations WHERE kind = 'CALLS'"
        ).fetchall()
    assert result["counts"]["relations"] == summary["counts"]["relations"] == stored_relations

    callee_names = set()
    for _src, dst_id, exact, conf, ambig, payload_json in call_edges:
        payload = json.loads(payload_json)
        assert exact == 0
        assert conf == pytest.approx(0.6)
        assert ambig
        assert payload["resolution"] == "lexical_fallback"
        target_ent, = core.find(identity=dst_id)["results"]
        callee_names.add(target_ent["payload"]["name"])

    assert callee_names == {"real_callee", "ext_log"}
    assert "fake_decl" not in callee_names
    assert "stripped_entry" not in callee_names


def test_pcode_and_basic_block_cfg_summaries_and_tamper_verification(tmp_path: Path) -> None:
    doc, entry = _custom_publication(
        tmp_path,
        functions=[
            {"address": "0x501000", "name": "branchy_dispatch", "decompile_status": "ok"},
            {
                "address": "0x502000",
                "name": "explicit_cfg_fn",
                "decompile_status": "ok",
                "basic_blocks": [
                    {"id": "b0", "start": "0x502000", "end": "0x502010", "op_count": 3, "successors": ["b1", "b2"]},
                    {"id": "b1", "start": "0x502014", "end": "0x502020", "op_count": 2, "successors": ["b3"]},
                    {"id": "b2", "start": "0x502024", "end": "0x502030", "op_count": 2, "successors": ["b3"]},
                    {"id": "b3", "start": "0x502034", "end": "0x502038", "op_count": 1, "successors": []},
                ],
            },
        ],
        decompiled=[
            {"address": "0x501000", "truncated": False, "c": "int branchy_dispatch(int c, void (*fp)(void)) { if (c) fp(); return c; }\n"},
            {"address": "0x502000", "truncated": False, "c": "int explicit_cfg_fn(int a) { return a ? 1 : 2; }\n"},
        ],
        pcode=[
            {
                "address": "0x501000",
                "truncated": False,
                "operations": [
                    {"address": "0x501000", "order": 0, "mnemonic": "COPY", "output": "(unique, 0x1, 4)", "inputs": ["(register, 0x8, 4)"]},
                    {"address": "0x501004", "order": 1, "mnemonic": "LOAD", "output": "(unique, 0x2, 8)", "inputs": ["(const, 0x1b1, 4)", "(register, 0x10, 8)"]},
                    {"address": "0x501008", "order": 2, "mnemonic": "CBRANCH", "output": None, "inputs": ["(ram, 0x501018, 8)", "(unique, 0x1, 4)"]},
                    {"address": "0x501010", "order": 3, "mnemonic": "CALLIND", "output": None, "inputs": ["(unique, 0x2, 8)"]},
                    {"address": "0x501014", "order": 4, "mnemonic": "STORE", "output": None, "inputs": ["(const, 0x1b1, 4)", "(register, 0x10, 8)", "(const, 0x0, 4)"]},
                    {"address": "0x501018", "order": 5, "mnemonic": "RETURN", "output": None, "inputs": ["(const, 0x0, 8)", "(unique, 0x1, 4)"]},
                ],
            }
        ],
        calls=[],
        imports=[],
    )

    core, _, _ = _published_core(tmp_path, doc)
    fn_rows = {
        r["payload"]["name"]: r["payload"]
        for r in core.find(kind="binary_function", indexes=("binary",))["results"]
    }

    cfg1 = fn_rows["branchy_dispatch"]["cfg_summary"]
    assert cfg1["block_count"] == 3
    assert cfg1["edge_count"] == 3
    assert cfg1["cyclomatic_complexity"] == 2
    assert cfg1["pcode_op_count"] == 6
    assert cfg1["op_counts"]["CBRANCH"] == 1
    assert cfg1["op_counts"]["CALLIND"] == 1
    assert cfg1["op_counts"]["COPY"] == 1
    assert cfg1["op_counts"]["LOAD"] == 1
    assert cfg1["op_counts"]["STORE"] == 1
    assert cfg1["op_counts"]["RETURN"] == 1
    assert cfg1["indirect_call_sites"] == ["0x501010"]
    assert len(cfg1["blocks"]) == 3 and len(cfg1["edges"]) == 3

    cfg2 = fn_rows["explicit_cfg_fn"]["cfg_summary"]
    assert cfg2["block_count"] == 4
    assert cfg2["edge_count"] == 4
    assert cfg2["cyclomatic_complexity"] == 2

    # Verify P-code hash custody check fails closed on tampering
    pub_root, _ = verified_publication(doc, entry)
    pcode_file = pub_root / "pcode" / "0x501000.jsonl"
    pcode_file.write_bytes(pcode_file.read_bytes() + b"\n")
    with pytest.raises(Exception, match="does not match|changed"):
        _published_core(tmp_path / "tampered_run", doc)


def _pe_bytes() -> bytes:
    # Minimal valid MZ + e_lfanew=0x40 + PE\0\0 header
    dos = bytearray(0x40)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x40)
    return bytes(dos) + b"PE\x00\x00" + b"\x64\x86" + b"\x00" * 32


def test_prestage_binaries_for_target_configured_reused_discovery_and_failure_modes(tmp_path: Path) -> None:
    base_cfg = load_config(REPO_ROOT / "appsec-review.toml")
    data_dir = tmp_path / "data"
    runtime_cfg = replace(base_cfg.runtime, repository_root=REPO_ROOT, data_dir=data_dir)

    empty_target = tmp_path / "empty_target"
    empty_target.mkdir()
    (empty_target / "README.md").write_text("MZ not a PE binary\n", encoding="utf-8")

    cfg_none = replace(base_cfg, runtime=runtime_cfg, binary_decompilation=BinaryDecompilationSettings())
    res_empty = prestage_binaries_for_target(cfg_none, empty_target, runner=FakeDocker())
    assert res_empty == {
        "schema": PRESTAGE_SCHEMA,
        "status": "NOT_APPLICABLE",
        "decompiled": [],
        "verified": [],
        "discovered_unconfigured": [],
        "gaps": [],
    }

    # Target with ELF + PE binaries: default mode reports discovered_unconfigured without executing Docker
    target = tmp_path / "target"
    elf_file = target / "bin" / "agent"
    pe_file = target / "bin" / "helper.dll"
    elf_file.parent.mkdir(parents=True)
    elf_bytes = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56
    pe_bytes = _pe_bytes()
    elf_file.write_bytes(elf_bytes)
    pe_file.write_bytes(pe_bytes)

    docker_unused = FakeDocker()
    res_unconf = prestage_binaries_for_target(cfg_none, target, runner=docker_unused)
    assert docker_unused.runs == []
    assert res_unconf["status"] == "COMPLETED_WITH_GAPS"
    assert res_unconf["decompiled"] == []
    assert res_unconf["verified"] == []
    assert [(d["path"], d["format"]) for d in res_unconf["discovered_unconfigured"]] == [
        ("bin/agent", "elf"),
        ("bin/helper.dll", "pe"),
    ]
    assert len(res_unconf["gaps"]) == 2

    # Opt-in auto_discover=True decompiles discovered binaries boundedly, then reuses on second call
    docker_auto = FakeDocker()
    res_auto_1 = prestage_binaries_for_target(
        cfg_none, target, runner=docker_auto, auto_discover=True, max_discovered_binaries=1
    )
    assert len(docker_auto.runs) == 1
    assert res_auto_1["status"] == "COMPLETED_WITH_GAPS"
    assert len(res_auto_1["decompiled"]) == 1
    assert res_auto_1["verified"] == []
    assert any("binary_discovery_truncated" in g for g in res_auto_1["gaps"])

    # Configured binary lifecycle: decompile -> verify reuse -> force re-decompile -> clean store
    req = BinaryRequest(
        binary_id="agent-elf",
        path=elf_file,
        sha256=hashlib.sha256(elf_bytes).hexdigest(),
        authorization="unit test authorization",
        required=True,
    )
    cfg_configured = replace(
        base_cfg,
        runtime=runtime_cfg,
        binary_decompilation=BinaryDecompilationSettings(binaries=(req,)),
    )
    # Remove unconfigured helper.dll so configured-only status is SUCCEEDED
    pe_file.unlink()

    docker_cfg = FakeDocker()
    first = prestage_binaries_for_target(cfg_configured, target, runner=docker_cfg)
    assert first["status"] == "SUCCEEDED"
    assert len(first["verified"]) == 1 and first["decompiled"] == []  # Reused from res_auto_1 above!
    assert docker_cfg.runs == []

    forced = prestage_binaries_for_target(cfg_configured, target, force=True, runner=docker_cfg)
    assert forced["status"] == "SUCCEEDED"
    assert len(forced["decompiled"]) == 1 and forced["verified"] == []
    assert len(docker_cfg.runs) == 1
    pub_parent = store_root(data_dir) / req.sha256
    assert not [p.name for p in pub_parent.iterdir() if p.name.startswith(".tmp-old-")]

    # Required binary failure surfaces status="FAILED" with gap
    failing_docker = FakeDocker(outcome=CommandOutcome(1, b"", b"ghidra boom"))
    failed = prestage_binaries_for_target(cfg_configured, target, force=True, runner=failing_docker)
    assert failed["status"] == "FAILED"
    assert any("agent-elf: FAILED:" in g for g in failed["gaps"])
