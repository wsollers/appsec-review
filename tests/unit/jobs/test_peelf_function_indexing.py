"""Focused unit regressions for peelf_dissection binary_function indexing and post_build WireCodec."""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
from types import MappingProxyType
from typing import Any

from appsec_review.config import JobConfig, load_config
from appsec_review.container_runtime.executor import CommandOutcome, ContainerExecutor
from appsec_review.inference.request import ModelRequest, plan_prompt
from appsec_review.inference.wire_codec import encode_request_for_wire
from appsec_review.jobs.job_post_build_security_assessment import build_job
from appsec_review.jobs.job_post_build_security_assessment import job as job_mod
from appsec_review.jobs.job_post_build_security_assessment.assessment import (
    GUIDANCE_IDENTITY,
    INFERENCE_PROPOSAL_SCHEMA,
    INFERENCE_RESPONSE_SCHEMA,
    NORMALIZER_VERSION,
    PARSER_VERSION,
    bound_inference_prompt,
    deterministic_checks,
    shard_fingerprint,
    validate_inference,
)
from appsec_review.jobs.job_post_build_security_assessment.peelf_dissection import (
    PEELF_DISSECTION_SCHEMA,
    PEELF_TRACE_SCHEMA,
    extract_indexable_dissected_functions,
)
from appsec_review.observability import EventLog
from appsec_review.retrieval import RetrievalCore, write_manifest
from appsec_review.retrieval.core import _DENIED_PAYLOAD_FIELD
from appsec_review.runtime.job import JobContext
from appsec_review.storage import atomic_json, file_sha256
from tests.handoff_fixture import write_fixture_handoff

ROOT = Path(__file__).resolve().parents[3]
RUN_ID = "2026-12-14-9200"
JOB_ID = "job_post_build_security_assessment"


def _write_elf64(path: Path, *, executable: bool = True) -> None:
    if not executable:
        ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
        hdr = struct.pack("<HHIQQQIHHHHHH", 1, 62, 1, 0, 0, 0, 0, 64, 56, 0, 64, 0, 0)
        path.write_bytes(ident + hdr)
        return
    dynstr = b"\x00libc.so.6\x00"
    phoff = 64
    phnum = 3
    dynstr_off = phoff + phnum * 56
    dyn_entries = b"".join(
        struct.pack("<qQ", tag, val)
        for tag, val in [(5, dynstr_off), (10, len(dynstr)), (1, 1), (0, 0)]
    )
    dyn_off = dynstr_off + len(dynstr)
    total = dyn_off + len(dyn_entries)
    phdrs = b"".join([
        struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, total, total, 4096),
        struct.pack("<IIQQQQQQ", 2, 6, dyn_off, dyn_off, 0, len(dyn_entries), len(dyn_entries), 8),
        struct.pack("<IIQQQQQQ", 0x6474E551, 6, 0, 0, 0, 0, 0, 16),
    ])
    ident = b"\x7fELF" + bytes([2, 1, 1, 0]) + bytes(8)
    hdr = struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x401000, phoff, 0, 0, 64, 56, phnum, 64, 0, 0)
    path.write_bytes(ident + hdr + phdrs + dynstr + dyn_entries)


def _job_config() -> JobConfig:
    base = load_config(ROOT / "appsec-review.toml").job(JOB_ID)
    model = {
        **dict(base.settings["model"]),
        "enabled": False,
        "provider": "fixture",
        "model": "fixture",
        "reasoning": "medium",
        "max_input_tokens": 32000,
        "max_output_tokens": 1000,
        "timeout_seconds": 10,
        "retries": 0,
    }
    return replace(base, settings=MappingProxyType({"model": MappingProxyType(model)}))


def _make_ctx(run_root: Path, target_root: Path, *, attempt_id: str) -> JobContext:
    attempt_root = run_root / "jobs" / JOB_ID / "default" / attempt_id
    attempt_root.mkdir(parents=True, exist_ok=True)
    metadata_root = run_root / "metadata"
    metadata_root.mkdir(parents=True, exist_ok=True)
    return JobContext(
        run_id=RUN_ID,
        attempt_id=attempt_id,
        trigger="unit_test",
        repository_root=ROOT,
        run_root=run_root,
        attempt_root=attempt_root,
        metadata_root=metadata_root,
        orchestration=MappingProxyType({"driver": "unit"}),
        config=_job_config(),
        events=EventLog(metadata_root / f"{attempt_id}.events.jsonl"),
        target_root=target_root,
        source_fingerprint="snapshot",
        produces=job_mod.PRODUCES,
        consumes=job_mod.CONSUMES,
    )


def _publish_upstream_fixtures(run_root: Path, target_root: Path, projects: dict[str, Any]) -> None:
    normalized_projects: dict[str, Any] = {}
    for case_id, entry in projects.items():
        copied = dict(entry)
        case_dir = run_root / "data" / "cpp" / "projects" / case_id
        comp_db = case_dir / "compile-database.json"
        if not comp_db.is_file():
            atomic_json(comp_db, [])
        copied["compile_database"] = {
            "path": comp_db.relative_to(run_root).as_posix(),
            "sha256": file_sha256(comp_db),
        }
        normalized_projects[case_id] = copied

    cpp_root = run_root / "data" / "cpp"
    material = tuple(p for p in sorted(cpp_root.rglob("*")) if p.is_file() and not p.is_symlink())
    manifest_path = run_root / "data" / "indices" / "manifests" / "cpp.json"
    write_manifest(manifest_path, run_id=RUN_ID, target_snapshot="snapshot", target_root=target_root, indexes=())
    manifest_artifact = {"path": manifest_path.relative_to(run_root).as_posix(), "sha256": file_sha256(manifest_path)}
    outputs: dict[str, Any] = {
        "catalog.projects": {"projects": normalized_projects},
        "acceptance.publish_handoff": {"index_manifest": manifest_artifact},
    }
    attempt = run_root / "data" / "jobs" / "job_cpp_compiled_analysis" / "attempts" / "attempt_0001"
    result_path = attempt / "result.json"
    atomic_json(
        result_path,
        {
            "schema": "appsec-review/unit-execution/2",
            "status": "SUCCEEDED",
            "steps": {},
            "units": {},
            "outputs": outputs,
            "failed_units": [],
            "skipped_units": [],
        },
    )
    result_artifact = {"path": result_path.relative_to(run_root).as_posix(), "sha256": file_sha256(result_path)}
    handoff_path = attempt / "handoff.json"
    write_fixture_handoff(
        run_root,
        handoff_path,
        {
            "job_id": "job_cpp_compiled_analysis",
            "attempt_id": "attempt_0001",
            "status": "ACCEPTED",
            "completion_status": "SUCCEEDED",
            "source_fingerprint": "snapshot",
            "artifacts": [
                result_artifact,
                manifest_artifact,
                *({"path": p.relative_to(run_root).as_posix(), "sha256": file_sha256(p)} for p in material),
            ],
            "resolving_paths": {"result": result_artifact["path"]},
            "outputs": outputs,
        },
    )
    res_file = (run_root / "jobs" / "job_cpp_compiled_analysis" / "default" / "current" / "result.json").resolve()
    res_doc = json.loads(res_file.read_text(encoding="utf-8"))
    res_doc["schema"] = "appsec-review/unit-execution/2"
    res_doc.get("outputs", {}).pop("acceptance.publish_handoff", None)
    atomic_json(res_file, res_doc)

    lang_attempt = run_root / "data" / "jobs" / "job_language_build" / "attempts" / "attempt_0001"
    lang_doc_path = lang_attempt / "language-build.json"
    atomic_json(
        lang_doc_path,
        {"schema": "appsec-review/language-build-handoff/2", "source_fingerprint": "snapshot", "receipts": []},
    )
    lang_artifact = {"path": lang_doc_path.relative_to(run_root).as_posix(), "sha256": file_sha256(lang_doc_path)}
    write_fixture_handoff(
        run_root,
        lang_attempt / "handoff.json",
        {
            "job_id": "job_language_build",
            "attempt_id": "attempt_0001",
            "status": "ACCEPTED",
            "completion_status": "SUCCEEDED",
            "source_fingerprint": "snapshot",
            "artifacts": [lang_artifact],
            "outputs": {"acceptance.publish_handoff": {"artifact": lang_artifact}},
        },
    )


def _assert_no_denied_keys(value: Any) -> None:
    if isinstance(value, Mapping):
        for k, v in value.items():
            assert str(k).lower() != "path", f"Forbidden 'path' key present in payload: {k}"
            assert not _DENIED_PAYLOAD_FIELD.fullmatch(str(k)), f"Denied payload key present: {k}"
            _assert_no_denied_keys(v)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _assert_no_denied_keys(item)


def test_extract_indexable_dissected_functions_bounds_trace_correlation_and_source_matching() -> None:
    assert extract_indexable_dissected_functions({}) == []
    assert extract_indexable_dissected_functions({"peelf_binary_dissection": {"schema": "wrong/1"}}) == []

    long_pseudo_c = "void parse_packet(char *in) { char pkt_buf[640]; strcpy(pkt_buf, in); }\n" * 100
    many_guards = [
        {"address": f"0x4011{i:02x}", "comparison": f"cmp edi, {i}", "branch": "jbe", "path": "must_strip"}
        for i in range(12)
    ]
    many_traces = [
        {
            "sink_symbol": f"sink_{idx}",
            "direct_caller_count": 1,
            "paths": [
                {
                    "entry_symbol": "main",
                    "hops": [
                        {
                            "caller": "parse_packet",
                            "caller_va": "0x401180",
                            "callee": f"sink_{idx}",
                            "call_site_va": f"0x4012{idx:02x}",
                            "dominating_guards": many_guards[idx * 2 : idx * 2 + 2],
                        }
                    ],
                }
            ],
        }
        for idx in range(6)
    ]

    record = {
        "artifact_id": "a" * 64,
        "sha256": "b" * 64,
        "entry_to_sink_traces": {"schema": PEELF_TRACE_SCHEMA, "traces": many_traces},
        "peelf_binary_dissection": {
            "schema": PEELF_DISSECTION_SCHEMA,
            "dissected_functions": [
                {
                    "function": "_Z12parse_packetPKc",
                    "demangled_name": "parse_packet(char const*)",
                    "va": "0x401180",
                    "size": 196,
                    "stack_frame_bytes": 672,
                    "has_stack_canary": False,
                    "has_ibt_endbr": True,
                    "parameters": [{"name": "in", "type": "const char*", "path": "stripped_param_path", "argv": ["x"]}],
                    "local_buffers": [{"name": "pkt_buf", "type": "char[640]", "byte_size": 640, "path": "bad"}],
                    "cfg_summary": {"block_count": 6, "edge_count": 8, "cyclomatic_complexity": 3, "stdout": "bad"},
                    "decompiled_pseudo_c": long_pseudo_c,
                    "source_file": "\\workspace\\src\\net\\packet.cpp",
                    "source_line": 42,
                },
                {
                    "name": "escape_attempt",
                    "va": "0x402000",
                    "stack_frame_bytes": 32,
                    "has_stack_canary": True,
                    "source_file": "../outside/secret.cpp",
                    "source_line": 10,
                },
                {
                    "name": "ambiguous_helper",
                    "va": "0x403000",
                    "stack_frame_bytes": 16,
                    "has_stack_canary": True,
                    "source_file": "common.cpp",
                    "source_line": 7,
                },
            ],
        },
    }
    known_paths = (
        "source/src/net/packet.cpp",
        "source/mod_a/common.cpp",
        "source/mod_b/common.cpp",
    )
    extracted = extract_indexable_dissected_functions(record, known_source_paths=known_paths)
    assert len(extracted) == 3

    fn0 = extracted[0]
    assert fn0["function"] == "_Z12parse_packetPKc"
    assert fn0["matched_source_path"] == "source/src/net/packet.cpp"
    assert fn0["matched_line"] == 42
    assert len(fn0["dominating_guards"]) == 8
    assert len(fn0["sink_traces"]) == 4
    assert len(fn0["decompiled_pseudo_c"]) == 4096
    assert "frame=672B" in fn0["summary"]
    assert "canary=False" in fn0["summary"]
    assert "char[640]" in fn0["summary"]
    assert "src/net/packet.cpp:42" in fn0["summary"]
    _assert_no_denied_keys(fn0["payload"])
    assert fn0["payload"]["producer"] == "tool-exe-viewer:peelf_dissection/1"

    assert extracted[1]["matched_source_path"] is None
    assert extracted[1]["payload"]["source_file"] is None
    assert extracted[2]["matched_source_path"] is None


def test_post_build_wire_codec_compacts_ids_and_reconstitutes_for_validate_inference() -> None:
    act_compile_id = hashlib.sha256(b"action-compile-1").hexdigest()
    cu_id = hashlib.sha256(b"compile-unit-1").hexdigest()
    act_link_id = hashlib.sha256(b"action-link-1").hexdigest()
    obj_art_id = hashlib.sha256(b"artifact-obj-1").hexdigest()
    obj_sha = hashlib.sha256(b"bytes-obj-1").hexdigest()
    exe_art_id = hashlib.sha256(b"artifact-exe-1").hexdigest()
    exe_sha = hashlib.sha256(b"bytes-exe-1").hexdigest()
    guidance_sha = hashlib.sha256(b"guidance-bundle").hexdigest()

    actions = [
        {
            "project": "services/packet",
            "build_root": "data/cpp/projects/unit-peelf/build",
            "configuration": "accepted-recipe",
            "build_action_id": act_compile_id,
            "compile_unit_id": cu_id,
            "linked_artifact_ids": [obj_art_id],
            "input_artifact_ids": [],
            "classification": "compiler",
            "toolchain": {"executable": "clang++"},
            "argv": ["clang++", "-O2", "-fno-stack-protector", "-c", "src/packet.cpp", "-o", "packet.o"],
            "declared_inputs": ["src/packet.cpp"],
            "discovered_inputs": [{"path": "source/src/packet.cpp", "sha256": "c" * 64, "size_bytes": 128}],
            "outputs": ["packet.o"],
            "output_hashes": {obj_art_id: obj_sha},
        },
        {
            "project": "services/packet",
            "build_root": "data/cpp/projects/unit-peelf/build",
            "configuration": "accepted-recipe",
            "build_action_id": act_link_id,
            "compile_unit_id": None,
            "linked_artifact_ids": [exe_art_id],
            "input_artifact_ids": [obj_art_id],
            "classification": "linker_driver",
            "toolchain": {"executable": "clang++"},
            "argv": ["clang++", "packet.o", "-no-pie", "-Wl,-z,relro,-z,now", "-o", "packet_svc"],
            "declared_inputs": ["packet.o"],
            "discovered_inputs": [],
            "outputs": ["packet_svc"],
            "output_hashes": {exe_art_id: exe_sha},
        },
    ]
    artifacts = [
        {
            "artifact_id": obj_art_id,
            "sha256": obj_sha,
            "format": "ELF",
            "kind": "object",
            "architecture": "x86_64",
            "bits": 64,
            "hardening": {"nx_stack": True},
        },
        {
            "artifact_id": exe_art_id,
            "sha256": exe_sha,
            "format": "ELF",
            "kind": "executable",
            "architecture": "x86_64",
            "bits": 64,
            "hardening": {
                "pie": False,
                "relro": True,
                "now": True,
                "nx_stack": True,
                "control_flow": True,
                "stack_canary": False,
                "fortify": False,
            },
        },
    ]
    checks = deterministic_checks(actions, artifacts, family="native")
    raw_summary = bound_inference_prompt({
        "schema": "appsec-review/build-security-inference-request/1",
        "guidance": GUIDANCE_IDENTITY,
        "response_schema": INFERENCE_RESPONSE_SCHEMA,
        "case_id": "unit-peelf",
        "topology": {"actions": len(actions), "artifacts": len(artifacts)},
        "actions": actions,
        "artifacts": artifacts,
        "deterministic_results": checks,
        "guidance_bundle_sha256": guidance_sha,
        "artifact_admission": {
            "datasets": [
                {"name": "actions", "producer": JOB_ID, "accepted_sha256": "1" * 64},
                {"name": "artifacts", "producer": JOB_ID, "accepted_sha256": "2" * 64},
                {"name": "deterministic_results", "producer": JOB_ID, "accepted_sha256": "3" * 64},
            ]
        },
        "coverage_gaps": [],
    })

    req = ModelRequest(
        schema=INFERENCE_PROPOSAL_SCHEMA,
        persona="build_supply_chain",
        role="build_security_assessor",
        guidance="Assess post-build binary posture.",
        summary=raw_summary,
        allowed_scanners=(),
        allowed_build_systems=(),
        allowed_components=(),
        allowed_paths=(),
        allowed_build_units=(),
        provider="copilot-sdk",
        model="gpt-6.3-astra",
        reasoning="high",
        max_input_tokens=64_000,
        max_output_tokens=16_000,
    )

    before_wire = json.dumps(plan_prompt(req), sort_keys=True)
    wire_req, codec = encode_request_for_wire(req)
    after_wire = json.dumps(plan_prompt(wire_req), sort_keys=True)

    assert codec.kind == "post_build"
    assert len(codec.id_to_alias) == len(codec.alias_to_id) == 7
    assert codec.id_to_alias[act_compile_id] == "A1"
    assert codec.id_to_alias[act_link_id] == "A2"
    assert codec.id_to_alias[cu_id] == "CU1"
    assert codec.id_to_alias[obj_art_id] == "B1"
    assert codec.id_to_alias[exe_art_id] == "B2"
    assert codec.id_to_alias[obj_sha] == "S1"
    assert codec.id_to_alias[exe_sha] == "S2"

    assert len(after_wire) < len(before_wire)
    assert "guidance_bundle_sha256" not in wire_req.summary
    assert "artifact_admission" not in wire_req.summary
    assert "wire_id_note" in wire_req.summary
    assert all("output_hashes" not in act for act in wire_req.summary["actions"])
    for raw_hex in (act_compile_id, act_link_id, cu_id, obj_art_id, exe_art_id, obj_sha, exe_sha, guidance_sha):
        assert raw_hex not in after_wire

    assert req.summary["guidance_bundle_sha256"] == guidance_sha

    wire_proposal = {
        "schema": INFERENCE_PROPOSAL_SCHEMA,
        "summary": "Stack protector and PIE disabled on packet_svc.",
        "limitations": ["Evaluated static build commands and ELF headers only."],
        "observations": [
            {
                "claim": "Translation unit explicitly disables stack protector via -fno-stack-protector.",
                "check_id": "gnu.stack_protector",
                "scope": "CU1",
                "evidence_ids": ["A1"],
                "rationale": "Compiler argv contains -fno-stack-protector.",
                "controls": ["CWE-121"],
            },
            {
                "claim": "Linked packet_svc executable is non-PIE.",
                "check_id": "elf.pie",
                "scope": "B2",
                "evidence_ids": ["S2"],
            },
            {
                "claim": "Linked packet_svc executable enables immediate binding.",
                "check_id": "elf.now",
                "scope": "B2",
                "evidence_ids": ["B2"],
            },
        ],
    }
    reconstituted = codec.reconstitute(wire_proposal)
    assert reconstituted["observations"][0]["scope"] == cu_id
    assert reconstituted["observations"][0]["evidence_ids"] == [act_compile_id]
    assert reconstituted["observations"][1]["scope"] == exe_art_id
    assert reconstituted["observations"][1]["evidence_ids"] == [exe_sha]
    assert reconstituted["observations"][2]["scope"] == exe_art_id
    assert reconstituted["observations"][2]["evidence_ids"] == [exe_art_id]

    known = (
        {str(item["build_action_id"]) for item in actions}
        | {str(item["compile_unit_id"]) for item in actions if item.get("compile_unit_id")}
        | {str(item["artifact_id"]) for item in artifacts}
        | {str(item["sha256"]) for item in artifacts}
    )
    aliases = {
        cu_id: act_compile_id,
        obj_art_id: obj_sha,
        exe_art_id: exe_sha,
    }
    validated = validate_inference(
        reconstituted,
        checks=checks,
        evidence_ids=known,
        evidence_aliases=aliases,
    )
    assert validated["rejections"] == []
    assert validated["confirmed_count"] == 2
    assert validated["refuted_count"] == 1


def test_index_case_publishes_binary_function_entities_relations_and_preserves_legacy_fingerprint(
    tmp_path: Path,
) -> None:
    runs = tmp_path / "runs"
    run_root = runs / RUN_ID
    target = tmp_path / "target"
    target.mkdir()

    case_root = run_root / "data" / "cpp" / "projects" / "unit-peelf"
    (case_root / "build" / "CMakeFiles" / "svc.dir").mkdir(parents=True)
    (case_root / "source" / "src").mkdir(parents=True)
    cpp_src = case_root / "source" / "src" / "packet.cpp"
    cpp_src.write_text(
        "#include <cstring>\n"
        + ("// padding\n" * 40)
        + "void parse_packet(const char* input) { char pkt_buf[640]; std::strcpy(pkt_buf, input); }\n",
        encoding="utf-8",
    )
    obj = case_root / "build" / "packet.o"
    _write_elf64(obj, executable=False)
    exe = case_root / "build" / "packet_svc"
    _write_elf64(exe, executable=True)

    (case_root / "build" / "CMakeFiles" / "svc.dir" / "link.txt").write_text(
        f"clang++ {obj} -Wl,-z,relro,-z,now -pie -o {exe}\n",
        encoding="utf-8",
    )
    (case_root / "build" / "compile_commands.json").write_text(
        json.dumps([
            {
                "directory": str(case_root / "build"),
                "file": str(cpp_src),
                "arguments": [
                    "clang++",
                    "-g",
                    "-O2",
                    "-fno-stack-protector",
                    "-c",
                    str(cpp_src),
                    "-o",
                    "packet.o",
                ],
            }
        ]),
        encoding="utf-8",
    )
    _publish_upstream_fixtures(
        run_root,
        target,
        {
            "unit-peelf": {
                "terminal_status": "SUCCEEDED",
                "mapping": {"root": "services/packet", "build_system": "cmake"},
                "outputs": [
                    {"path": "build/packet_svc", "kind": "executable", "sha256": file_sha256(exe), "size_bytes": exe.stat().st_size},
                    {"path": "build/packet.o", "kind": "object", "sha256": file_sha256(obj), "size_bytes": obj.stat().st_size},
                ],
                "image_id": "sha256:" + "1" * 64,
            }
        },
    )

    # 1. Without peelf_binary_dissection nothing about it enters the shard fingerprint.
    ctx_no_peelf = _make_ctx(run_root, target, attempt_id="attempt_0001")
    res_no_peelf = build_job().handler(ctx_no_peelf)
    assert res_no_peelf["status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}
    prov_out = res_no_peelf["outputs"]["provenance.native_units"]["projects"]["unit-peelf"]
    insp_out = res_no_peelf["outputs"]["inspection.native_units"]["projects"]["unit-peelf"]
    det_out = res_no_peelf["outputs"]["deterministic.native_units"]["projects"]["unit-peelf"]
    inf_out = res_no_peelf["outputs"]["inference.native_units"]["projects"]["unit-peelf"]
    upstream_sha = res_no_peelf["outputs"]["load.accepted_cpp_build"]["upstream_manifest"]["sha256"]
    idx_out_no_peelf = res_no_peelf["outputs"]["index.native_units"]["projects"]["unit-peelf"]["index_identity"]

    [case] = res_no_peelf["outputs"]["load.accepted_cpp_build"]["cases"].values()
    expected_fp = shard_fingerprint(
        command_artifacts=[item.get("protected_argv_artifact", {}) for item in prov_out["actions"]],
        binary_hashes=[item["sha256"] for item in insp_out["records"]],
        tool_identity={
            "parser": PARSER_VERSION,
            "normalizer": NORMALIZER_VERSION,
            "images": sorted({str(item.get("toolchain", {}).get("image_digest")) for item in prov_out["actions"]}),
            "tools": sorted({str(item.get("toolchain", {}).get("tool_version")) for item in prov_out["actions"]}),
            "executables": sorted({str(item.get("toolchain", {}).get("executable")) for item in prov_out["actions"]}),
        },
        model_identity=inf_out["model_identity"],
        upstream_manifest_sha256=upstream_sha,
        stage_hashes={
            "provenance": prov_out["artifact"]["sha256"],
            "inspection": insp_out["artifact"]["sha256"],
            "deterministic": det_out["artifact"]["sha256"],
            "inference": inf_out["artifact"]["sha256"],
        },
        semantic_inputs={
            "target_snapshot": "snapshot",
            "family": "native",
            "model_settings": dict(ctx_no_peelf.config.settings["model"]),
            "build_configuration": job_mod._build_configuration(case),
            "archive_member_identity": 2,
        },
    )
    assert idx_out_no_peelf["fingerprint"] == expected_fp

    # 2. With peelf_binary_dissection: binary_function entities + CONTAINS & COMPILES_TO relations indexed
    class FakePeelfExecutor(ContainerExecutor):
        def _docker_bind_source(self, path: Path) -> Path:
            return path

    pseudo_c_text = (
        "void parse_packet(const char *input) {\n"
        "  char pkt_buf[640];\n"
        "  if (strlen(input) <= 1024) { strcpy(pkt_buf, input); }\n"
        "}\n"
    )

    def peelf_executor_factory(catalog, root):
        img_id = "sha256:" + "ab" * 32

        def runner(argv, timeout):
            if argv[1:3] == ("image", "inspect"):
                return CommandOutcome(0, img_id.encode("utf-8"), b"")
            if "run" in argv:
                mounts = [argv[i + 1] for i, v in enumerate(argv) if v == "--mount"]
                spec = next(m for m in mounts if "dst=/scratch" in m)
                scratch = Path(spec.split("src=", 1)[1].split(",dst=")[0])
                out_name = Path(argv[argv.index("--output") + 1]).name
                if "--trace-to" in argv:
                    doc = {
                        "schema": PEELF_TRACE_SCHEMA,
                        "architecture": "x86-64",
                        "traces": [
                            {
                                "sink_symbol": "strcpy",
                                "direct_caller_count": 1,
                                "paths": [
                                    {
                                        "entry_symbol": "main",
                                        "hops": [
                                            {
                                                "caller": "parse_packet",
                                                "callee": "strcpy",
                                                "call_site_va": "0x4011c4",
                                                "source_file": "/workspace/src/packet.cpp",
                                                "source_line": 42,
                                                "dominating_guards": [
                                                    {
                                                        "address": "0x40119a",
                                                        "comparison": "cmp rax, 0x400",
                                                        "branch": "jbe",
                                                        "arm_toward_call": "taken",
                                                        "source_file": "/workspace/src/packet.cpp",
                                                        "source_line": 42,
                                                    }
                                                ],
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                        "errors": [],
                    }
                elif "--dissect" in argv:
                    doc = {
                        "schema": PEELF_DISSECTION_SCHEMA,
                        "architecture": "x86-64",
                        "functions": [
                            {
                                "symbol": "parse_packet",
                                "demangled_symbol": "parse_packet(char const*)",
                                "virtual_address": "0x401180",
                                "size": 112,
                                "source_file": "/workspace/src/packet.cpp",
                                "source_line_start": 42,
                                "source_line_end": 45,
                                "parameters": [{"name": "input", "type": "const char*"}],
                                "decompiled_pseudo_c": pseudo_c_text,
                                "posture": {
                                    "stack_frame_bytes": 672,
                                    "has_stack_canary": False,
                                    "has_indirect_branch_tracking": True,
                                    "dangerous_callees": ["strcpy"],
                                },
                                "locals": [
                                    {
                                        "name": "pkt_buf",
                                        "type": "char[640]",
                                        "byte_size": 640,
                                        "location_or_offset": "[rbp-0x290]",
                                        "is_buffer": True,
                                        "source": "dwarf",
                                    }
                                ],
                                "cfg_summary": {
                                    "block_count": 3,
                                    "edge_count": 3,
                                    "cyclomatic_complexity": 2,
                                    "loop_headers": [],
                                    "guard_branches": [],
                                },
                            }
                        ],
                        "errors": [],
                    }
                else:
                    doc = {
                        "schema_version": 1,
                        "binary": {"architecture": "x86-64"},
                        "imports": [{"name": "strcpy@GLIBC_2.2.5"}],
                        "symbols": [
                            {"name": "parse_packet", "virtual_address": 0x401180, "size": 112, "type": 2, "dynamic": False}
                        ],
                        "clr": {"present": False, "assembly_ref_count": 0, "pinvoke_count": 0, "pinvoke_imports": []},
                        "rtti": {"present": False, "class_count": 0, "orphan_vtable_count": 0, "total_vtable_slots": 0, "classes": [], "orphan_vtables": []},
                    }
                (scratch / out_name).write_text(json.dumps(doc), encoding="utf-8")
                return CommandOutcome(0, b"", b"")
            return CommandOutcome(0, b"", b"")

        return FakePeelfExecutor(catalog, root, runner=runner)

    ctx_peelf = _make_ctx(run_root, target, attempt_id="attempt_0002")
    res_peelf = build_job(executor_factory=peelf_executor_factory).handler(ctx_peelf)
    assert res_peelf["status"] in {"SUCCEEDED", "COMPLETED_WITH_GAPS"}

    pub = res_peelf["outputs"]["publication.publish_handoff"]
    write_fixture_handoff(
        run_root,
        ctx_peelf.attempt_root / "handoff.json",
        {
            "job_id": JOB_ID,
            "attempt_id": "attempt_0002",
            "status": "ACCEPTED",
            "source_fingerprint": "snapshot",
            "artifacts": [pub["index_manifest"], pub["artifact"]],
        },
    )

    core = RetrievalCore(
        runs,
        RUN_ID,
        manifest_path=run_root / pub["index_manifest"]["path"],
        manifest_sha256=pub["index_manifest"]["sha256"],
    )

    fn_hits = core.find(kind="binary_function", indexes=("build_security",))["results"]
    assert len(fn_hits) == 1
    fn_entity = fn_hits[0]
    assert fn_entity["name"] == "parse_packet(char const*)"
    assert fn_entity["payload"]["sink_traces"][0]["sink_symbol"] == "strcpy"
    fn_payload = fn_entity["payload"]
    assert fn_payload["stack_frame_bytes"] == 672
    assert fn_payload["has_stack_canary"] is False
    assert fn_payload["has_ibt_endbr"] is True
    assert fn_payload["local_buffers"][0]["type"] == "char[640]"
    assert fn_payload["local_buffers"][0]["byte_size"] == 640
    assert fn_payload["dominating_guards"][0]["comparison"] == "cmp rax, 0x400"
    assert fn_payload["decompiled_pseudo_c"] == pseudo_c_text
    assert fn_entity["location"]["path"] == "source/src/packet.cpp"
    assert fn_entity["location"]["start_line"] == 42
    assert fn_entity["location"]["end_line"] == 42
    assert fn_entity["location"]["file_sha256"] == file_sha256(cpp_src)

    search_hits = core.search(query="parse_packet", indexes=("build_security",))["results"]
    assert any(h["identity"] == fn_entity["identity"] and h["kind"] == "binary_function" for h in search_hits)

    exe_hits = core.find(name="packet_svc", indexes=("build_security",))["results"]
    assert len(exe_hits) == 1
    contains_trace = core.trace(identity=exe_hits[0]["identity"], relations=("CONTAINS",), depth=1)["results"]
    assert any(
        edge["kind"] == "CONTAINS"
        and edge["source_id"] == exe_hits[0]["identity"]
        and edge["target_id"] == fn_entity["identity"]
        for edge in contains_trace
    )

    src_hits = core.find(kind="source_file", name="packet.cpp", indexes=("build_security",))["results"]
    assert len(src_hits) == 1
    compiles_trace = core.trace(identity=src_hits[0]["identity"], relations=("COMPILES_TO",), depth=1)["results"]
    assert any(
        edge["kind"] == "COMPILES_TO"
        and edge["source_id"] == src_hits[0]["identity"]
        and edge["target_id"] == fn_entity["identity"]
        for edge in compiles_trace
    )

    shard_rel = res_peelf["outputs"]["index.native_units"]["projects"]["unit-peelf"]["artifact"]["path"]
    with sqlite3.connect(f"file:{(run_root / shard_rel).as_posix()}?mode=ro&immutable=1", uri=True) as db:
        rel_rows = db.execute(
            "SELECT kind, source_id, target_id FROM relations WHERE target_id = ?",
            (fn_entity["identity"],),
        ).fetchall()
    assert ("CONTAINS", exe_hits[0]["identity"], fn_entity["identity"]) in rel_rows
    assert ("COMPILES_TO", src_hits[0]["identity"], fn_entity["identity"]) in rel_rows
