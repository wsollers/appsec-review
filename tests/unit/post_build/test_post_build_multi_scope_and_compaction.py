"""Focused regressions for multi-scope post-build inference validation and non-truncating compaction."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from appsec_review.inference import ModelRequest, ModelResult
from appsec_review.inference.wire_codec import encode_request_for_wire
from appsec_review.interchange import GapCode
from appsec_review.jobs.job_post_build_security_assessment import build_job
from appsec_review.jobs.job_post_build_security_assessment.assessment import (
    GUIDANCE_IDENTITY,
    INFERENCE_PROPOSAL_SCHEMA,
    INFERENCE_RESPONSE_SCHEMA,
    PostBuildBounds,
    bound_inference_prompt,
    build_inference_validation_context,
    deterministic_checks,
    validate_inference,
)
from appsec_review.jobs.job_post_build_security_assessment.job import (
    _compact_inference_request,
    _compaction_gap_details,
    _project_inference_artifact,
    _safe_inference_json_bytes,
)
from appsec_review.runtime.artifacts import iter_instance_gaps
from appsec_review.storage import canonical_json, file_sha256
from tests.unit.job_post_build_security_assessment.test_handlers import (
    RUN_ID,
    _job_config,
    _make_ctx,
    _publish_cpp_handoff,
    _publish_language_build_handoff,
    _write_elf64_with_dep,
)


def _hex_id(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8")).hexdigest()


def _studio_udp_unit_fixture() -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Mirror live case build-unit-be860cfdf9391e4c4ac7 (p-934021df0ab1): 4 actions, 4 artifacts, 40 checks (28 applicable)."""
    act_comp_srv = "daeeb0815a1d7ce60fa884335cd44949bc3b5265b68bb65e4a7806cc7fd062c2"
    cu_srv = "87b258aa993e6315e87f614710ccd8c8baf495d3df3e7f36e5ce9e1f9a5ba4a0"
    obj_srv = "c5f2ba6725eca88c72d8d6e092407845a6e950e1f5a0c1289a925a899d2cc1f7"
    sha_obj_srv = "70acfc269bac7e5658ee30855c16dd9022d11ef8e3f837fc18c72b2704bd0f7d"

    act_comp_proto = "dab25f8cf75314e56cd31dfba9d17d7f91e36216ca85a78f2db84e50205b3a6d"
    cu_proto = "d44d53be0caad7a72741728fa407f8929f6f37995520d97b3f84eb8458342b90"
    obj_proto = "e76ef299a897cf87e2bbc74486874d62caacc5dd53002c9ed183443814f85b52"
    sha_obj_proto = "e4e45d4a2d4bcb8dffb4220708dfe79fac3f09a4941d7c67c7e8ffcdfd439ecd"

    act_link_proto = "6f85fe8d5eaba673334402c805a9872ad006a1304e0881dc0025efdd47530808"
    exe_proto = "bb09799a57da74f71a9e1e4cf33504c00405087b2474b207b92339e52a99e4d6"
    sha_exe_proto = "a2482a787bad446ffa3fa3a389f22559ada0a9ce94623a4ec1e4fa0f01ff5f04"

    act_link_srv = "2a9ba9ed8222f9c42d58b311a29cc561bdd59a572033ac92bcd30b1e8978e521"
    exe_srv = "c809d2cb90da8497410252fa6b3b676231e807fca9ddbaa09e4bd7dcfd0d7f43"
    sha_exe_srv = "a7d59f1e9a13668d1cb6e50b6c17ed6608ae2cf3d8e8ea5e46075cced5929b54"

    base_act = {
        "project": "gameserver",
        "build_root": "data/cpp/projects/build-unit-be860cfdf9391e4c4ac7/build",
        "working_directory": "gameserver/build",
        "configuration": "accepted-recipe",
        "toolchain": {"executable": "clang++"},
        "producer": {"job": "job_language_build", "task": "execute.native"},
    }
    actions: list[dict[str, Any]] = [
        {
            **base_act,
            "build_action_id": act_comp_srv,
            "compile_unit_id": cu_srv,
            "classification": "compiler",
            "argv": ["/usr/bin/clang++", "-O2", "-g", "-DNDEBUG", "-c", "src/udp_server.cpp", "-o", "udp_server.cpp.o"],
            "declared_inputs": ["gameserver/gameserver/src/udp_server.cpp"],
            "discovered_inputs": [{"path": "source/src/udp_server.cpp", "sha256": _hex_id("udp_server.cpp"), "size_bytes": 27004}],
            "input_artifact_ids": [obj_srv],
            "linked_artifact_ids": [obj_srv],
            "outputs": ["CMakeFiles/studio-udp-server.dir/src/udp_server.cpp.o"],
            "resolved_outputs": ["build/CMakeFiles/studio-udp-server.dir/src/udp_server.cpp.o"],
            "output_hashes": {obj_srv: sha_obj_srv},
        },
        {
            **base_act,
            "build_action_id": act_comp_proto,
            "compile_unit_id": cu_proto,
            "classification": "compiler",
            "argv": ["/usr/bin/clang++", "-O2", "-g", "-DNDEBUG", "-c", "src/udp_protocol_test.cpp", "-o", "udp_protocol_test.cpp.o"],
            "declared_inputs": ["gameserver/gameserver/src/udp_protocol_test.cpp"],
            "discovered_inputs": [{"path": "source/src/udp_protocol_test.cpp", "sha256": _hex_id("udp_protocol_test.cpp"), "size_bytes": 3542}],
            "input_artifact_ids": [obj_proto],
            "linked_artifact_ids": [obj_proto],
            "outputs": ["CMakeFiles/udp-protocol.dir/src/udp_protocol_test.cpp.o"],
            "resolved_outputs": ["build/CMakeFiles/udp-protocol.dir/src/udp_protocol_test.cpp.o"],
            "output_hashes": {obj_proto: sha_obj_proto},
        },
        {
            **base_act,
            "build_action_id": act_link_proto,
            "compile_unit_id": None,
            "classification": "linker_driver",
            "argv": ["/usr/bin/clang++", "-O2", "-g", "-DNDEBUG", "udp_protocol_test.cpp.o", "-o", "udp-protocol"],
            "declared_inputs": ["CMakeFiles/udp-protocol.dir/src/udp_protocol_test.cpp.o"],
            "discovered_inputs": [{"path": "build/CMakeFiles/udp-protocol.dir/src/udp_protocol_test.cpp.o", "sha256": sha_obj_proto, "size_bytes": 2137832}],
            "input_artifact_ids": [obj_proto],
            "linked_artifact_ids": [exe_proto],
            "outputs": ["udp-protocol"],
            "resolved_outputs": ["build/udp-protocol"],
            "output_hashes": {exe_proto: sha_exe_proto},
        },
        {
            **base_act,
            "build_action_id": act_link_srv,
            "compile_unit_id": None,
            "classification": "linker_driver",
            "argv": ["/usr/bin/clang++", "-O2", "-g", "-DNDEBUG", "udp_server.cpp.o", "-o", "studio-udp-server"],
            "declared_inputs": ["CMakeFiles/studio-udp-server.dir/src/udp_server.cpp.o"],
            "discovered_inputs": [{"path": "build/CMakeFiles/studio-udp-server.dir/src/udp_server.cpp.o", "sha256": sha_obj_srv, "size_bytes": 2899880}],
            "input_artifact_ids": [obj_srv],
            "linked_artifact_ids": [exe_srv],
            "outputs": ["studio-udp-server"],
            "resolved_outputs": ["build/studio-udp-server"],
            "output_hashes": {exe_srv: sha_exe_srv},
        },
    ]

    heavy_sections = [{"name": f".text._ZN8template_{i:03d}Ev", "size": 64, "flags": 6, "offset": i * 64, "type": 1} for i in range(450)]
    heavy_relocs = [f".rela.text._ZN8template_{i:03d}Ev" for i in range(180)]
    heavy_sym_names = [f"_ZN8nlohmann16json_abi_symbol_{i:04d}Ev" for i in range(500)]
    obj_hardening = {
        "pie": None, "relro": False, "now": None, "nx_stack": True,
        "control_flow": None, "stack_canary": None, "fortify": None,
    }
    exe_hardening = {
        "pie": True, "relro": True, "now": False, "nx_stack": True,
        "control_flow": False, "stack_canary": False, "fortify": False,
    }

    def _obj_rec(aid: str, sha: str, rel_path: str) -> dict[str, Any]:
        return {
            "artifact_id": aid, "sha256": sha, "path": f"build/{rel_path}", "run_path": f"jobs/cpp/build/{rel_path}",
            "format": "ELF", "kind": "object", "architecture": 62, "bits": 64,
            "headers": {"machine": 62, "program_header_count": 0, "section_count": 450, "type": 1},
            "sections": heavy_sections, "relocations": heavy_relocs,
            "symbols": {"present": True, "stripped": False, "defined_names": heavy_sym_names, "names": heavy_sym_names},
            "imports": [], "exports": [], "rpath": [], "runpath": [], "dependencies": [], "archive_members": [],
            "debug": {"present": True, "sections": [".debug_info", ".debug_line"]},
            "hardening": dict(obj_hardening), "gaps": [],
        }

    def _exe_rec(aid: str, sha: str, name: str, imports: list[str]) -> dict[str, Any]:
        return {
            "artifact_id": aid, "sha256": sha, "path": f"build/{name}", "run_path": f"jobs/cpp/build/{name}",
            "format": "ELF", "kind": "pie_executable", "architecture": 62, "bits": 64,
            "headers": {"machine": 62, "program_header_count": 13, "section_count": 42, "type": 3},
            "sections": [{"name": ".text", "size": 4096, "flags": 6, "offset": 4096, "type": 1}],
            "relocations": [".rela.dyn", ".rela.plt"],
            "symbols": {"present": True, "stripped": False, "defined_names": heavy_sym_names[:200], "names": heavy_sym_names[:250]},
            "interpreter": "/lib64/ld-linux-x86-64.so.2",
            "imports": imports, "exports": [], "rpath": [], "runpath": [],
            "dependencies": ["libstdc++.so.6", "libc.so.6"], "archive_members": [],
            "build_id": _hex_id(f"build-id:{name}")[:40],
            "debug": {"present": True, "sections": [".debug_info", ".debug_line"]},
            "hardening": dict(exe_hardening), "gaps": [],
        }

    inspection_records = [
        _obj_rec(obj_srv, sha_obj_srv, "CMakeFiles/studio-udp-server.dir/src/udp_server.cpp.o"),
        _obj_rec(obj_proto, sha_obj_proto, "CMakeFiles/udp-protocol.dir/src/udp_protocol_test.cpp.o"),
        _exe_rec(exe_srv, sha_exe_srv, "studio-udp-server", ["recvfrom", "sendto", "memcpy"]),
        _exe_rec(exe_proto, sha_exe_proto, "udp-protocol", ["memcpy"]),
    ]
    checks = deterministic_checks(actions, inspection_records, family="native")
    assert len(checks) == 40
    assert sum(c["status"] != "NOT_APPLICABLE" for c in checks) == 28
    ids = {
        "case_id": "build-unit-be860cfdf9391e4c4ac7",
        "raw_case_id": "p-934021df0ab1",
        "act_comp_srv": act_comp_srv, "cu_srv": cu_srv, "obj_srv": obj_srv, "sha_obj_srv": sha_obj_srv,
        "act_comp_proto": act_comp_proto, "cu_proto": cu_proto, "obj_proto": obj_proto, "sha_obj_proto": sha_obj_proto,
        "act_link_proto": act_link_proto, "exe_proto": exe_proto, "sha_exe_proto": sha_exe_proto,
        "act_link_srv": act_link_srv, "exe_srv": exe_srv, "sha_exe_srv": sha_exe_srv,
    }
    return actions, inspection_records, checks, ids


def test_studio_udp_server_multi_scope_wire_and_alias_observations_validate_cleanly() -> None:
    actions, inspection_records, checks, ids = _studio_udp_unit_fixture()
    projected_records = [_project_inference_artifact(r) for r in inspection_records]
    summary = bound_inference_prompt({
        "schema": "appsec-review/build-security-inference-request/1",
        "guidance": GUIDANCE_IDENTITY,
        "response_schema": INFERENCE_RESPONSE_SCHEMA,
        "case_id": ids["case_id"],
        "topology": {"actions": len(actions), "artifacts": len(projected_records)},
        "actions": actions,
        "artifacts": projected_records,
        "deterministic_results": checks,
        "coverage_gaps": ["8 applicable deterministic checks remain unknown"],
    })
    model_req = ModelRequest(
        schema=INFERENCE_PROPOSAL_SCHEMA,
        persona="build_supply_chain",
        role="build_security_assessor",
        guidance="Assess post-build security.",
        summary=summary,
        allowed_scanners=(),
        allowed_build_systems=(),
        allowed_components=(),
        allowed_paths=(),
        allowed_build_units=(),
        provider="copilot-sdk",
        model="gpt-6.3-astra",
        reasoning="high",
        max_input_tokens=256_000,
        max_output_tokens=128_000,
    )
    _, codec = encode_request_for_wire(model_req)
    b_srv = codec.id_to_alias[ids["exe_srv"]]
    b_proto = codec.id_to_alias[ids["exe_proto"]]
    b_obj_srv = codec.id_to_alias[ids["obj_srv"]]
    b_obj_proto = codec.id_to_alias[ids["obj_proto"]]
    s_srv = codec.id_to_alias[ids["sha_exe_srv"]]
    s_proto = codec.id_to_alias[ids["sha_exe_proto"]]
    a_link_srv = codec.id_to_alias[ids["act_link_srv"]]
    a_link_proto = codec.id_to_alias[ids["act_link_proto"]]
    a_comp_srv = codec.id_to_alias[ids["act_comp_srv"]]
    a_comp_proto = codec.id_to_alias[ids["act_comp_proto"]]
    cu_srv = codec.id_to_alias[ids["cu_srv"]]
    cu_proto = codec.id_to_alias[ids["cu_proto"]]

    wire_proposal = {
        "schema": INFERENCE_PROPOSAL_SCHEMA,
        "summary": "Both studio-udp-server and udp-protocol fail immediate binding, control-flow, stack-canary, and fortify checks.",
        "limitations": ["Eight applicable compiler checks remain UNKNOWN."],
        "observations": [
            {
                "check_id": "elf.now",
                "scope": f"{b_srv}, {b_proto}",
                "claim": "Both ELF executables have RELRO without immediate binding.",
                "evidence_ids": [b_srv, b_proto, a_link_srv, a_link_proto],
                "rationale": "Neither linker invocation requests -Wl,-z,now and both binaries report now=false.",
                "controls": ["Full RELRO"],
            },
            {
                "check_id": "elf.control_flow",
                "scope": ids["case_id"],
                "claim": "Both executables lack ELF control-flow protection metadata.",
                "evidence_ids": [b_srv, b_proto, b_obj_srv, b_obj_proto],
            },
            {
                "check_id": "elf.stack_canary",
                "scope": f"{s_srv}, {s_proto}",
                "claim": "Both executables fail the ELF stack-canary check.",
                "evidence_ids": [s_srv, s_proto, a_comp_srv, a_comp_proto],
            },
            {
                "check_id": "elf.fortify",
                "scope": "studio-udp-server, udp-protocol",
                "claim": "Both executables report fortify=false despite -O2 compilation.",
                "evidence_ids": [a_link_srv, a_link_proto],
            },
            {
                "check_id": "gnu.stack_protector",
                "scope": f"{cu_srv}, {cu_proto}",
                "claim": "Compile-time stack protector posture is unknown across both translation units.",
                "evidence_ids": [cu_srv, cu_proto, a_comp_srv, a_comp_proto],
            },
            {
                "check_id": "gnu.control_flow",
                "scope": f"{a_comp_srv}, {a_comp_proto}",
                "claim": "Compile-time control-flow instrumentation posture is unknown across both translation units.",
                "evidence_ids": [b_obj_srv, b_obj_proto],
            },
        ],
    }

    reconstituted = codec.reconstitute(wire_proposal)
    val_ctx = build_inference_validation_context(
        actions,
        inspection_records,
        case_id=ids["case_id"],
        raw_case_id=ids["raw_case_id"],
        wire_summary=summary,
    )
    validated = validate_inference(
        reconstituted,
        checks=checks,
        evidence_ids=val_ctx.evidence_ids,
        evidence_aliases=val_ctx.evidence_aliases,
        scope_aliases=val_ctx.scope_aliases,
        container_scopes=val_ctx.container_scopes,
        provenance_evidence=val_ctx.provenance_evidence,
    )
    assert validated["rejections"] == []
    assert validated["confirmed_count"] == 4
    assert validated["unvalidated_count"] == 2
    assert validated["refuted_count"] == 0


def test_p_44986a401d00_multi_executable_and_archive_evidence_validates_cleanly() -> None:
    exe_names = [
        "camera-api", "economy-policy", "matchmaking-policy", "media-policy", "save-crash-policy",
        "smoke_server", "smoke_synthetic", "studio-udp-server", "udp-protocol",
    ]
    lib_art, lib_sha, lib_act = _hex_id("art:libintake.a"), _hex_id("sha:libintake.a"), _hex_id("act:libintake.a")
    cu_bz2, act_bz2 = _hex_id("cu:blocksort.c"), _hex_id("act:blocksort.c")
    obj_bz2, sha_bz2 = _hex_id("art:blocksort.c.o"), _hex_id("sha:blocksort.c.o")

    actions: list[dict[str, Any]] = [
        {
            "project": "smoke",
            "build_root": "data/cpp/projects/build-unit-b9c931fa551e02bd12b2/build",
            "build_action_id": lib_act,
            "compile_unit_id": None,
            "classification": "archiver",
            "argv": ["llvm-ar", "qc", "libintake.a", "intake.o"],
            "outputs": ["libintake.a"],
            "linked_artifact_ids": [lib_art],
            "output_hashes": {lib_art: lib_sha},
        },
        {
            "project": "smoke",
            "build_root": "data/cpp/projects/build-unit-b9c931fa551e02bd12b2/build",
            "build_action_id": act_bz2,
            "compile_unit_id": cu_bz2,
            "classification": "compiler",
            "argv": ["clang", "-O2", "-c", "blocksort.c", "-o", "blocksort.c.o"],
            "outputs": ["CMakeFiles/smoke_bz2.dir/third_party/bzip2/blocksort.c.o"],
            "linked_artifact_ids": [obj_bz2],
            "output_hashes": {obj_bz2: sha_bz2},
        },
    ]
    records: list[dict[str, Any]] = [
        {"artifact_id": lib_art, "sha256": lib_sha, "path": "libintake.a", "format": "archive", "kind": "archive", "hardening": {}},
        {"artifact_id": obj_bz2, "sha256": sha_bz2, "path": "blocksort.c.o", "format": "ELF", "kind": "object", "hardening": {"nx_stack": True}},
    ]
    exe_ids: dict[str, str] = {}
    link_ids: dict[str, str] = {}
    for name in exe_names:
        art_id, art_sha, act_id = _hex_id(f"art:{name}"), _hex_id(f"sha:{name}"), _hex_id(f"act:{name}")
        exe_ids[name] = art_id
        link_ids[name] = act_id
        actions.append({
            "project": "smoke",
            "build_root": "data/cpp/projects/build-unit-b9c931fa551e02bd12b2/build",
            "build_action_id": act_id,
            "compile_unit_id": None,
            "classification": "linker_driver",
            "argv": ["clang++", "-O2", "-g", "-DNDEBUG", "main.o", "libintake.a", "-o", name],
            "input_artifact_ids": [lib_art],
            "linked_artifact_ids": [art_id],
            "outputs": [name],
            "output_hashes": {art_id: art_sha},
        })
        records.append({
            "artifact_id": art_id, "sha256": art_sha, "path": name, "format": "ELF", "kind": "pie_executable", "bits": 64,
            "hardening": {"pie": True, "relro": True, "now": False, "nx_stack": True, "control_flow": False, "stack_canary": False, "fortify": False},
        })

    checks = deterministic_checks(actions, records, family="native")
    case_id = "build-unit-b9c931fa551e02bd12b2"
    summary = bound_inference_prompt({
        "schema": "appsec-review/build-security-inference-request/1",
        "guidance": GUIDANCE_IDENTITY,
        "response_schema": INFERENCE_RESPONSE_SCHEMA,
        "case_id": case_id,
        "topology": {"actions": len(actions), "artifacts": len(records)},
        "actions": actions,
        "artifacts": records,
        "deterministic_results": checks,
        "coverage_gaps": [],
    })
    model_req = ModelRequest(
        schema=INFERENCE_PROPOSAL_SCHEMA, persona="build_supply_chain", role="build_security_assessor",
        guidance="Assess post-build security.", summary=summary, allowed_scanners=(), allowed_build_systems=(),
        allowed_components=(), allowed_paths=(), allowed_build_units=(), provider="copilot-sdk",
        model="gpt-6.3-astra", reasoning="high", max_input_tokens=256_000, max_output_tokens=128_000,
    )
    _, codec = encode_request_for_wire(model_req)
    wire_exe_scopes = ", ".join(codec.id_to_alias[exe_ids[n]] for n in exe_names)
    smoke_b = codec.id_to_alias[exe_ids["smoke_server"]]
    smoke_a = codec.id_to_alias[link_ids["smoke_server"]]

    wire_proposal = {
        "schema": INFERENCE_PROPOSAL_SCHEMA,
        "observations": [
            {
                "check_id": "elf.now",
                "scope": wire_exe_scopes,
                "claim": "All nine supplied ELF executables lack immediate symbol binding.",
                "evidence_ids": [*(codec.id_to_alias[exe_ids[n]] for n in exe_names), codec.id_to_alias[lib_art]],
            },
            {
                "check_id": "elf.control_flow",
                "scope": smoke_b,
                "claim": "The smoke_server executable reports a failed control-flow hardening check.",
                "evidence_ids": [smoke_a, smoke_b],
            },
            {
                "check_id": "elf.fortify",
                "scope": smoke_b,
                "claim": "The smoke_server artifact reports a failed fortification check.",
                "evidence_ids": [smoke_a, smoke_b],
            },
            {
                "check_id": "elf.stack_canary",
                "scope": smoke_b,
                "claim": "The smoke_server executable reports a failed stack-canary check.",
                "evidence_ids": [smoke_a, smoke_b],
            },
            {
                "check_id": "gnu.control_flow",
                "scope": codec.id_to_alias[cu_bz2],
                "claim": "Control-flow protection for bzip2 blocksort.c compilation remains unknown.",
                "evidence_ids": [codec.id_to_alias[cu_bz2], codec.id_to_alias[act_bz2], codec.id_to_alias[obj_bz2]],
            },
        ],
    }

    reconstituted = codec.reconstitute(wire_proposal)
    val_ctx = build_inference_validation_context(
        actions, records, case_id=case_id, raw_case_id="p-44986a401d00", wire_summary=summary,
    )
    validated = validate_inference(
        reconstituted,
        checks=checks,
        evidence_ids=val_ctx.evidence_ids,
        evidence_aliases=val_ctx.evidence_aliases,
        scope_aliases=val_ctx.scope_aliases,
        container_scopes=val_ctx.container_scopes,
        provenance_evidence=val_ctx.provenance_evidence,
    )
    assert validated["rejections"] == []
    assert validated["confirmed_count"] == 4
    assert validated["unvalidated_count"] == 1


def test_negative_security_invariants_reject_ungrounded_mismatched_and_mixed_observations() -> None:
    actions, inspection_records, checks, ids = _studio_udp_unit_fixture()
    val_ctx = build_inference_validation_context(
        actions, inspection_records, case_id=ids["case_id"], raw_case_id=ids["raw_case_id"],
    )
    mixed_checks = [
        *checks,
        {"check_id": "elf.custom_mixed", "scope": ids["exe_srv"], "status": "FAIL", "evidence": [ids["sha_exe_srv"]]},
        {"check_id": "elf.custom_mixed", "scope": ids["exe_proto"], "status": "PASS", "evidence": [ids["sha_exe_proto"]]},
    ]

    proposal = {
        "schema": INFERENCE_PROPOSAL_SCHEMA,
        "observations": [
            {"check_id": "elf.pie", "scope": ids["exe_srv"], "claim": "studio-udp-server is non-PIE", "evidence_ids": [ids["exe_srv"]]},
            {"check_id": "elf.fabricated_check", "scope": ids["exe_srv"], "claim": "fabricated check failure", "evidence_ids": [ids["exe_srv"]]},
            {"check_id": "elf.now", "scope": ids["exe_proto"], "claim": "wrong binary scope", "evidence_ids": [ids["exe_srv"]]},
            {"check_id": "elf.now", "scope": "nonexistent-binary", "claim": "unknown binary scope", "evidence_ids": [ids["exe_srv"], ids["exe_proto"]]},
            {"check_id": "elf.now", "scope": f"{ids['exe_srv']}, {ids['exe_proto']}", "claim": "partial multi-scope evidence", "evidence_ids": [ids["exe_srv"]]},
            {"check_id": "elf.custom_mixed", "scope": f"{ids['exe_srv']}, {ids['exe_proto']}", "claim": "mixed status multi-scope", "evidence_ids": [ids["exe_srv"], ids["exe_proto"]]},
            {"check_id": "elf.now", "scope": ids["exe_srv"], "claim": "ungrounded citation", "evidence_ids": [_hex_id("invented-evidence")]},
        ],
    }

    validated = validate_inference(
        proposal,
        checks=mixed_checks,
        evidence_ids=val_ctx.evidence_ids,
        evidence_aliases=val_ctx.evidence_aliases,
        scope_aliases=val_ctx.scope_aliases,
        container_scopes=val_ctx.container_scopes,
        provenance_evidence=val_ctx.provenance_evidence,
    )
    assert validated["confirmed_count"] == 0
    assert validated["refuted_count"] == 1
    assert validated["observations"][0]["validation"] == "REFUTED"
    reasons_by_idx = {r["index"]: r["reason"] for r in validated["rejections"]}
    assert list(reasons_by_idx) == [1, 2, 3, 4, 5, 6]
    for idx in (1, 2, 3, 4, 5):
        assert reasons_by_idx[idx] == "observation lacks a known deterministic check"
    assert reasons_by_idx[6] == "observation has unresolved evidence"

    same_checks = [
        {"check_id": "elf.now", "scope": "bin-a", "status": "FAIL", "evidence": ["shared-sha"]},
        {"check_id": "elf.now", "scope": "bin-b", "status": "FAIL", "evidence": ["shared-sha"]},
    ]
    same_res = validate_inference(
        {
            "schema": INFERENCE_PROPOSAL_SCHEMA,
            "observations": [
                {"check_id": "elf.now", "scope": "bin-a", "claim": "cross-alias", "evidence_ids": ["bin-b"]},
                {"check_id": "elf.now", "claim": "ambiguous hash only", "evidence_ids": ["shared-sha"]},
                {"check_id": "elf.now", "claim": "both identical binaries fail", "evidence_ids": ["bin-a", "bin-b"]},
            ],
        },
        checks=same_checks,
        evidence_ids={"bin-a", "bin-b", "shared-sha"},
        evidence_aliases={"bin-a": "shared-sha", "bin-b": "shared-sha"},
    )
    assert same_res["confirmed_count"] == 1
    assert [r["index"] for r in same_res["rejections"]] == [0, 1]


def test_four_artifact_unit_with_not_applicable_checks_avoids_false_compaction_while_oversized_compacts(
    tmp_path: Path,
) -> None:
    actions, inspection_records, checks, ids = _studio_udp_unit_fixture()
    projected_records = [_project_inference_artifact(r) for r in inspection_records]
    assert all("sections" not in r and "relocations" not in r for r in projected_records)
    assert all(set(r["symbols"]) <= {"present", "stripped"} for r in projected_records)

    bounded = bound_inference_prompt(
        {
            "schema": "appsec-review/build-security-inference-request/1",
            "guidance": GUIDANCE_IDENTITY,
            "response_schema": INFERENCE_RESPONSE_SCHEMA,
            "case_id": ids["case_id"],
            "topology": {"actions": len(actions), "artifacts": len(projected_records)},
            "actions": actions,
            "artifacts": projected_records,
            "deterministic_results": checks,
            "coverage_gaps": ["8 applicable deterministic checks remain unknown"],
        },
        PostBuildBounds(),
    )
    budget_256k = 256_000 * 4
    target_bytes = _safe_inference_json_bytes(budget_256k)
    compacted, encoded = _compact_inference_request(bounded, budget_256k)
    assert len(encoded) <= target_bytes
    assert compacted["topology"]["compacted"] is False
    assert _compaction_gap_details(compacted, unit_id="inference.native_units", scope_id=ids["case_id"]) is None

    raw_len = len(canonical_json(bounded))
    stripped_len = len(
        canonical_json({
            **bounded,
            "deterministic_results": [
                {"check_id": c["check_id"], "scope": c["scope"], "status": c["status"], "evidence": c["evidence"][:4]}
                for c in checks
                if c["status"] != "NOT_APPLICABLE"
            ],
        })
    )
    assert stripped_len < raw_len
    mid_target = (stripped_len + raw_len) // 2
    tier0_budget = (mid_target * 16) // 5
    tier0_doc, tier0_enc = _compact_inference_request(bounded, tier0_budget)
    assert len(tier0_enc) <= _safe_inference_json_bytes(tier0_budget)
    assert tier0_doc["topology"]["compacted"] is False
    assert tier0_doc["topology"]["raw_deterministic_results"] == 40
    assert tier0_doc["topology"]["raw_applicable_deterministic_results"] == 28
    assert tier0_doc["topology"]["submitted_deterministic_results"] == 28
    assert _compaction_gap_details(tier0_doc, unit_id="inference.native_units", scope_id=ids["case_id"]) is None

    oversized = {
        "schema": "appsec-review/build-security-inference-request/1",
        "guidance": GUIDANCE_IDENTITY,
        "case_id": "oversized-native",
        "topology": {"actions": 80, "artifacts": 60},
        "actions": [
            {
                "build_action_id": _hex_id(f"over-act-{i}"),
                "classification": "linker_driver" if i < 4 else "compiler",
                "toolchain": {"executable": "clang++"},
                "argv": ["clang++", "-O2", f"src/f_{i}.cpp", "-o", f"build/f_{i}.o"],
                "discovered_inputs": [{"path": f"src/h_{j}.h"} for j in range(40)],
                "outputs": [f"build/f_{i}.o"],
                "compile_unit_id": None if i < 4 else _hex_id(f"over-cu-{i}"),
            }
            for i in range(80)
        ],
        "artifacts": [
            {
                "artifact_id": _hex_id(f"over-art-{i}"),
                "sha256": _hex_id(f"over-sha-{i}"),
                "format": "ELF",
                "kind": "pie_executable" if i < 4 else "object",
                "bits": 64,
                "hardening": {"pie": True, "now": False},
                "imports": [f"sym_{j}" for j in range(80)],
                "gaps": [],
            }
            for i in range(60)
        ],
        "deterministic_results": [
            {
                "check_id": "elf.now" if i < 8 else "gnu.stack_protector",
                "scope": _hex_id(f"over-art-{i % 4}") if i < 8 else _hex_id(f"over-cu-{(i % 76) + 4}"),
                "status": "FAIL" if i < 8 else ("NOT_APPLICABLE" if i % 5 == 0 else "UNKNOWN"),
                "evidence": [_hex_id(f"over-ev-{i}")],
                "rationale": "r" * 200,
            }
            for i in range(300)
        ],
        "coverage_gaps": [f"gap-{i}" for i in range(50)],
    }
    over_doc, over_enc = _compact_inference_request(oversized, 32_000 * 4)
    assert len(over_enc) <= _safe_inference_json_bytes(32_000 * 4)
    assert over_doc["topology"]["compacted"] is True
    over_gap = _compaction_gap_details(over_doc, unit_id="inference.native_units", scope_id="oversized-native")
    assert over_gap is not None
    assert over_gap["producer_gap"]["code"] == GapCode.TRUNCATED.value

    run_root = tmp_path / "runs" / RUN_ID
    target = tmp_path / "target"
    target.mkdir()
    case_root = run_root / "data" / "cpp" / "projects" / "udp-unit"
    (case_root / "build" / "CMakeFiles" / "srv.dir").mkdir(parents=True)
    (case_root / "build" / "CMakeFiles" / "proto.dir").mkdir(parents=True)
    (case_root / "source").mkdir()
    srv_src = case_root / "source" / "srv.cpp"
    proto_src = case_root / "source" / "proto.cpp"
    srv_src.write_text("int main(){return 0;}\n", encoding="utf-8")
    proto_src.write_text("int main(){return 0;}\n", encoding="utf-8")
    srv_obj = case_root / "build" / "srv.o"
    proto_obj = case_root / "build" / "proto.o"
    srv_exe = case_root / "build" / "studio-udp-server"
    proto_exe = case_root / "build" / "udp-protocol"
    _write_elf64_with_dep(srv_obj, executable=False)
    _write_elf64_with_dep(proto_obj, executable=False)
    _write_elf64_with_dep(srv_exe, executable=True)
    _write_elf64_with_dep(proto_exe, executable=True)

    (case_root / "build" / "CMakeFiles" / "srv.dir" / "link.txt").write_text(
        f"clang++ {srv_obj} -o {srv_exe}\n", encoding="utf-8"
    )
    (case_root / "build" / "CMakeFiles" / "proto.dir" / "link.txt").write_text(
        f"clang++ {proto_obj} -o {proto_exe}\n", encoding="utf-8"
    )
    (case_root / "build" / "compile_commands.json").write_text(
        json.dumps([
            {"directory": str(case_root / "build"), "file": str(srv_src), "arguments": ["clang++", "-O2", "-c", str(srv_src), "-o", "srv.o"]},
            {"directory": str(case_root / "build"), "file": str(proto_src), "arguments": ["clang++", "-O2", "-c", str(proto_src), "-o", "proto.o"]},
        ]),
        encoding="utf-8",
    )
    cpp_sha = _publish_cpp_handoff(
        run_root,
        target,
        {
            "udp-unit": {
                "terminal_status": "SUCCEEDED",
                "mapping": {"root": "gameserver", "build_system": "cmake"},
                "outputs": [
                    {"path": "build/srv.o", "kind": "object", "sha256": file_sha256(srv_obj), "size_bytes": srv_obj.stat().st_size},
                    {"path": "build/proto.o", "kind": "object", "sha256": file_sha256(proto_obj), "size_bytes": proto_obj.stat().st_size},
                    {"path": "build/studio-udp-server", "kind": "executable", "sha256": file_sha256(srv_exe), "size_bytes": srv_exe.stat().st_size},
                    {"path": "build/udp-protocol", "kind": "executable", "sha256": file_sha256(proto_exe), "size_bytes": proto_exe.stat().st_size},
                ],
            }
        },
    )
    lang_sha = _publish_language_build_handoff(run_root, [])
    pins = {"job_cpp_compiled_analysis": cpp_sha, "job_language_build": lang_sha}

    def multi_scope_infer(req: ModelRequest, *, timeout_seconds: int) -> ModelResult:
        wire_req, codec = encode_request_for_wire(req)
        exe_aliases = [art["artifact_id"] for art in wire_req.summary["artifacts"] if art["kind"] != "object"]
        wire_reply = {
            "schema": INFERENCE_PROPOSAL_SCHEMA,
            "observations": [
                {
                    "check_id": "elf.pie",
                    "scope": ", ".join(exe_aliases),
                    "claim": "Both linked ELF executables are non-PIE.",
                    "evidence_ids": exe_aliases,
                }
            ],
        }
        return ModelResult(codec.reconstitute(wire_reply), input_tokens=40, output_tokens=20, cache_tokens=0)

    ctx = _make_ctx(
        run_root,
        target,
        pins,
        attempt_id="attempt_multi_ok",
        config=_job_config(model_enabled=True, max_input_tokens=256_000, retries=0),
    )
    job_res = build_job(infer=multi_scope_infer).handler(ctx)
    inf_case = job_res["outputs"]["inference.native_units"]["projects"]["udp-unit"]
    assert "compaction" not in inf_case
    assert inf_case["confirmed_count"] == 1
    assert inf_case["rejections"] == []
    assert inf_case["gaps"] == []
    ctx.close_gap_streams()
    truncated_gaps = [g for g in iter_instance_gaps(ctx.attempt_root) if g.code == GapCode.TRUNCATED.value]
    assert truncated_gaps == []
