"""Focused unit regressions for Wave-6 Chunk 17: first-party peelf dissection & guard ranking."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.container_runtime.executor import CommandOutcome, ContainerExecutor
from appsec_review.jobs.job_post_build_security_assessment.peelf_dissection import (
    PEELF_DISSECTION_SCHEMA,
    PEELF_TRACE_SCHEMA,
    _MAX_DISSECT_FUNCTIONS,
    extract_indexable_dissected_functions,
    harvest_peelf_binary_dissection,
    summarize_case_peelf_dissection,
    is_boilerplate_or_stl_symbol,
    is_system_header_location,
    select_dangerous_imports,
    select_dissection_functions,
)

ROOT = Path(__file__).resolve().parents[3]


def test_boilerplate_and_system_header_classifiers() -> None:
    assert _MAX_DISSECT_FUNCTIONS == 16

    boilerplate_symbols = (
        "_start",
        "__libc_start_main",
        "__libc_start_main@GLIBC_2.34",
        "__libc_csu_init",
        "__libc_csu_fini",
        "deregister_tm_clones",
        "register_tm_clones",
        "__do_global_dtors_aux",
        "frame_dummy",
        "_init",
        "_fini",
        "__cxa_finalize",
        "__cxa_atexit",
        "__gxx_personality_v0",
        "_Unwind_Resume",
        "_ITM_deregisterTMCloneTable",
        "_ITM_registerTMCloneTable",
        "DW.ref.__gxx_personality_v0",
        "GCC_except_table0",
        "GCC_except_table114",
        "_GLOBAL__sub_I_udp_server.cpp",
        "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_mutateEmmPKcm",
        "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4findEcm",
        "_ZSt20__throw_length_errorPKc",
        "_ZTISt13runtime_error",
        "_ZTSSt13runtime_error",
        "_ZTVSt13runtime_error",
        "_ZN9__gnu_cxx18stdio_sync_filebufIcSt11char_traitsIcEE4syncEv",
        "_ZNK9__gnu_cxx17__normal_iteratorIPKcNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEE4baseEv",
        "std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char>>::_M_mutate(unsigned long)",
        "__gnu_cxx::__verbose_terminate_handler()",
        "void std::vector<int, std::allocator<int>>::_M_realloc_insert<int>(__gnu_cxx::__normal_iterator<int*, std::vector<int>>)",
        "httplib::Server::Route& std::vector<httplib::Server::Route>::emplace_back<httplib::Server::Route>(httplib::Server::Route&&)",
        "std::__cxx11::basic_string<char> std::operator+<char>(std::__cxx11::basic_string<char> const&, char const*)",
    )
    for sym in boilerplate_symbols:
        assert is_boilerplate_or_stl_symbol(sym) is True, f"expected boilerplate/STL: {sym}"

    first_party_symbols = (
        "main",
        "parse_frame",
        "_ZN6studio12handlePacketEPKhm",
        "_ZN6camera20verify_store_receiptERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEES7_S7_S7_l",
        "(anonymous namespace)::StudioUdpServer::on_ticket_join(nlohmann::json const&, unsigned int)",
        "std::__cxx11::basic_string<char, std::char_traits<char>, std::allocator<char>> camera::format_token<int>(int)",
    )
    for sym in first_party_symbols:
        assert is_boilerplate_or_stl_symbol(sym) is False, f"expected first-party: {sym}"

    system_locations = (
        "/usr/include/c++/13/bits/basic_string.h:399",
        "/usr/include/nlohmann/json.hpp:379-391",
        "/usr/lib/gcc/x86_64-linux-gnu/13/include/immintrin.h:42",
        "/lib/gcc/x86_64-linux-gnu/13/include/stddef.h:10",
        "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/basic_string.h:399",
    )
    for loc in system_locations:
        assert is_system_header_location(loc) is True, f"expected system header: {loc}"

    first_party_locations = (
        "/workspace/src/udp_server.cpp:84",
        "src/udp_server.cpp:84",
        "gameserver/src/udp_server.cpp:742",
        "app/src/economy.cpp:55-267",
        "",
    )
    for loc in first_party_locations:
        assert is_system_header_location(loc) is False, f"expected non-system location: {loc}"


def test_select_dangerous_imports_and_dissection_functions_prioritize_first_party_over_stl() -> None:
    empty_sarif: dict[str, Any] = {"runs": [{"results": []}]}
    record: dict[str, Any] = {
        "format": "ELF",
        "kind": "pie_executable",
        "imports": [
            "_ITM_deregisterTMCloneTable",
            "_Unwind_Resume",
            "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_mutateEmmPKcm",
            "memcpy",
            "recvfrom",
            "strlen",
        ],
        "exports": [
            "_ZStplIcSt11char_traitsIcESaIcEENSt7__cxx1112basic_stringIT_T0_T1_EEPKS5_RKS8_",
        ],
        "symbols": {
            "present": True,
            "stripped": False,
            "defined_names": [
                "DW.ref.__gxx_personality_v0",
                "GCC_except_table0",
                "GCC_except_table12",
                "_DYNAMIC",
                "_GLOBAL_OFFSET_TABLE_",
                "_GLOBAL__sub_I_udp_server.cpp",
                "_start",
                "deregister_tm_clones",
                "register_tm_clones",
                "__do_global_dtors_aux",
                "frame_dummy",
                "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE10_M_replaceEmmPKcm",
                "_ZNKSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE4findEcm",
                "_ZTISt13runtime_error",
                "_ZN6studio12handlePacketEPKhm",
                "parse_frame",
            ],
        },
    }

    sinks = select_dangerous_imports(empty_sarif, record=record)
    assert sinks == ["memcpy", "recvfrom"]

    selected = select_dissection_functions(empty_sarif, None, record=record)
    assert "_ZN6studio12handlePacketEPKhm" in selected
    assert "parse_frame" in selected
    assert selected == ["_ZN6studio12handlePacketEPKhm", "parse_frame"]
    for forbidden in ("_start", "register_tm_clones", "GCC_except_table0", "_GLOBAL__sub_I_udp_server.cpp"):
        assert forbidden not in selected
    assert not any(sym.startswith("_ZNSt7__cxx1112basic_string") for sym in selected)

    # Trace call chains with inlined STL leaf hops promote the enclosing first-party caller first.
    trace_doc = {
        "schema": PEELF_TRACE_SCHEMA,
        "traces": [
            {
                "sink_symbol": "memmove",
                "direct_caller_count": 4,
                "paths": [
                    {
                        "entry_symbol": "main",
                        "hops": [
                            {"caller": "main", "callee": "_ZN6studio12handlePacketEPKhm"},
                            {
                                "caller": "_ZN6studio12handlePacketEPKhm",
                                "callee": "_ZNSt6vectorIhSaIhEE15_M_range_insertIPKhEEvN9__gnu_cxx17__normal_iteratorIPhS1_EET_S9_St20forward_iterator_tag",
                            },
                            {
                                "caller": "_ZNSt6vectorIhSaIhEE15_M_range_insertIPKhEEvN9__gnu_cxx17__normal_iteratorIPhS1_EET_S9_St20forward_iterator_tag",
                                "callee": "memmove",
                            },
                        ],
                    }
                ],
            }
        ],
    }
    ranked = select_dissection_functions(empty_sarif, trace_doc, record=record)
    assert ranked == ["_ZN6studio12handlePacketEPKhm", "main", "parse_frame"]

    # Fallback to executable STL symbols occurs ONLY when zero first-party symbols exist.
    stl_only_record = {
        "imports": ["memcpy"],
        "symbols": {
            "defined_names": [
                "GCC_except_table0",
                "DW.ref.__gxx_personality_v0",
                "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_appendEPKcm",
            ]
        },
    }
    assert select_dissection_functions(empty_sarif, None, record=stl_only_record) == [
        "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_appendEPKcm"
    ]


def test_extract_indexable_dissected_functions_reads_functions_and_ranks_first_party_guards() -> None:
    stl_guards = [
        {
            "address": f"0x97{i:02x}",
            "branch": f"je 0x99{i:02x}",
            "comparison": "cmp qword ptr [rsp + 0x10], r13",
            "source_location": "/usr/include/c++/13/bits/basic_string.h:399",
        }
        for i in range(9)
    ]
    first_party_guard = {
        "address": "0x4210",
        "arm_toward_call": "fallthrough",
        "branch": "ja 0x4390",
        "comparison": "cmp rdx, 0x5dc",
        "source_location": "/workspace/src/udp_server.cpp:84",
    }

    record: dict[str, Any] = {
        "artifact_id": "a" * 64,
        "sha256": "b" * 64,
        "project": "studio-udp",
        "shard": "build-security-studio-udp",
        "peelf_binary_dissection": {
            "schema": PEELF_DISSECTION_SCHEMA,
            "tool": "tool-exe-viewer:1.1.0",
            "architecture": "x86-64",
            "clr": {"present": False, "assembly_ref_count": 0, "pinvoke_count": 0, "pinvoke_entries": []},
            "rtti": {"present": False, "class_count": 0, "orphan_vtable_count": 0, "total_vtable_slots": 0, "classes": [], "vtables": []},
            "sink_traces": [
                {
                    "sink_symbol": "memcpy",
                    "direct_caller_count": 12,
                    "paths": [
                        {
                            "entry_symbol": "main",
                            "hops": [
                                {
                                    "caller": "studio::handlePacket(unsigned char const*, unsigned long)",
                                    "callee": "memcpy",
                                    "call_site_va": "0x4250",
                                    "dominating_guards": [stl_guards[0], first_party_guard],
                                    "source_location": "/workspace/src/udp_server.cpp:88",
                                }
                            ],
                        }
                    ],
                }
            ],
            "functions": [
                {
                    "symbol": "studio::handlePacket(unsigned char const*, unsigned long)",
                    "virtual_address": "0x4180",
                    "size": 312,
                    "stack_frame_bytes": 1536,
                    "has_stack_canary": True,
                    "has_indirect_branch_tracking": True,
                    "dangerous_callees": ["memcpy", "recvfrom"],
                    "locals": [
                        {
                            "name": "frame_buf",
                            "type": "uint8_t[1400]",
                            "byte_size": 1400,
                            "location_or_offset": "[rbp-0x590]",
                            "is_buffer": True,
                            "source": "dwarf",
                        }
                    ],
                    "dominating_guards": [*stl_guards, first_party_guard],
                    "cfg_summary": {
                        "block_count": 18,
                        "edge_count": 26,
                        "cyclomatic_complexity": 10,
                        "loop_header_count": 1,
                    },
                    "source_location": "/workspace/src/udp_server.cpp:84",
                },
                {
                    "symbol": "parse_frame",
                    "virtual_address": "0x4600",
                    "size": 144,
                    "stack_frame_bytes": 288,
                    "has_stack_canary": False,
                    "has_indirect_branch_tracking": True,
                    "dangerous_callees": ["memcpy"],
                    "locals": [],
                    "dominating_guards": [
                        {
                            "address": "0x4612",
                            "branch": "jb 0x4690",
                            "comparison": "cmp rsi, 0x10",
                            "source_location": "/usr/bin/../lib/gcc/x86_64-linux-gnu/13/../../../../include/c++/13/bits/basic_string.h:399",
                        },
                        {
                            "address": "0x4628",
                            "branch": " jae 0x4690",
                            "comparison": "cmp rsi, 0x100",
                            "source_location": "gameserver/src/frame.cpp:51",
                        },
                    ],
                    "cfg_summary": {"block_count": 6, "edge_count": 8, "cyclomatic_complexity": 4, "loop_header_count": 0},
                    "source_location": "/usr/include/c++/13/bits/basic_string.h:399",
                },
            ],
        },
    }

    extracted = extract_indexable_dissected_functions(
        record,
        known_source_paths=("src/udp_server.cpp", "source/src/frame.cpp"),
    )
    assert len(extracted) == 2

    fn0 = extracted[0]
    assert fn0["function"] == "studio::handlePacket(unsigned char const*, unsigned long)"
    assert fn0["source_file"] == "src/udp_server.cpp"
    assert fn0["source_line"] == 84
    assert fn0["matched_source_path"] == "src/udp_server.cpp"
    assert fn0["matched_line"] == 84
    assert len(fn0["dominating_guards"]) == 8
    assert fn0["dominating_guards"][0]["address"] == "0x4210"
    assert fn0["dominating_guards"][0]["comparison"] == "cmp rdx, 0x5dc"
    assert fn0["dominating_guards"][0]["source_location"] == "src/udp_server.cpp:84"
    assert "basic_string.h:399" in fn0["dominating_guards"][1]["source_location"]

    # Second function had an inlined STL header on its entry source_location; falls back to first-party guard!
    fn1 = extracted[1]
    assert fn1["function"] == "parse_frame"
    assert fn1["source_file"] == "gameserver/src/frame.cpp"
    assert fn1["source_line"] == 51
    assert fn1["matched_source_path"] == "source/src/frame.cpp"
    assert fn1["matched_line"] == 51
    assert fn1["dominating_guards"][0]["address"] == "0x4628"


def test_harvest_peelf_binary_dissection_forwards_record_to_trace_and_dissect(tmp_path: Path) -> None:
    run_root = tmp_path / "runs" / "2026-12-15-0099"
    bin_dir = run_root / "data" / "cpp" / "projects" / "udp" / "build"
    bin_dir.mkdir(parents=True)
    elf_bytes = b"\x7fELF" + b"\x02\x01\x01\x00" + bytes(56)
    elf_path = bin_dir / "studio-udp-server"
    elf_path.write_bytes(elf_bytes)

    record = {
        "artifact_id": "art-udp-01",
        "sha256": hashlib.sha256(elf_bytes).hexdigest(),
        "format": "ELF",
        "kind": "pie_executable",
        "imports": ["_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_mutateEmmPKcm", "memcpy", "recvfrom"],
        "symbols": {
            "defined_names": [
                "_start",
                "register_tm_clones",
                "GCC_except_table0",
                "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEE9_M_mutateEmmPKcm",
                "_ZN6studio12handlePacketEPKhm",
                "parse_frame",
            ]
        },
    }

    captured_argv: list[tuple[str, ...]] = []

    class FakeExec(ContainerExecutor):
        def _docker_bind_source(self, path: Path) -> Path:
            return path

    def fake_factory(catalog: Any, root: Path) -> ContainerExecutor:
        img_id = "sha256:" + "12" * 32

        def runner(argv: tuple[str, ...], timeout: float) -> CommandOutcome:
            if argv[1:3] == ("image", "inspect"):
                return CommandOutcome(0, img_id.encode("utf-8"), b"")
            if "run" in argv:
                captured_argv.append(tuple(argv))
                mounts = [argv[i + 1] for i, v in enumerate(argv) if v == "--mount"]
                spec = next(m for m in mounts if "dst=/scratch" in m)
                scratch = Path(spec.split("src=", 1)[1].split(",dst=")[0])
                out_name = Path(argv[argv.index("--output") + 1]).name
                if "--trace-to" in argv:
                    doc: dict[str, Any] = {"schema": PEELF_TRACE_SCHEMA, "architecture": "x86-64", "traces": []}
                elif "--dissect" in argv:
                    doc = {
                        "schema": PEELF_DISSECTION_SCHEMA,
                        "architecture": "x86-64",
                        "functions": [
                            {
                                "symbol": "_ZN6studio12handlePacketEPKhm",
                                "demangled_symbol": "studio::handlePacket(unsigned char const*, unsigned long)",
                                "virtual_address": "0x4180",
                                "size": 200,
                                "source_file": "/workspace/src/udp_server.cpp",
                                "source_line_start": 84,
                                "source_line_end": 120,
                                "posture": {"stack_frame_bytes": 512, "has_stack_canary": True, "dangerous_callees": ["memcpy"]},
                                "locals": [],
                                "cfg_summary": {
                                    "block_count": 5,
                                    "edge_count": 6,
                                    "cyclomatic_complexity": 3,
                                    "loop_headers": [],
                                    "guard_branches": [
                                        {
                                            "address": "0x4190",
                                            "comparison": "cmp rax, r12",
                                            "branch": "jb 0x4200",
                                            "source_file": "/usr/include/c++/13/bits/basic_string.h",
                                            "source_line": 399,
                                        },
                                        {
                                            "address": "0x41b0",
                                            "comparison": "cmp rsi, 0x5dc",
                                            "branch": "ja 0x4200",
                                            "source_file": "/workspace/src/udp_server.cpp",
                                            "source_line": 84,
                                        },
                                    ],
                                },
                            }
                        ],
                    }
                else:
                    doc = {"runs": [{"results": []}]}
                (scratch / out_name).write_text(json.dumps(doc), encoding="utf-8")
                return CommandOutcome(0, b"", b"")
            return CommandOutcome(0, b"", b"")

        return FakeExec(catalog, root, runner=runner)

    summary = harvest_peelf_binary_dissection(
        elf_path,
        record=record,
        run_root=run_root,
        repository_root=ROOT,
        scratch_parent=run_root / "scratch",
        executor_factory=fake_factory,
        dissection_cache={},
    )
    assert summary is not None
    assert len(captured_argv) == 3

    trace_cmd = next(cmd for cmd in captured_argv if "--trace-to" in cmd)
    trace_targets = [trace_cmd[i + 1] for i, tok in enumerate(trace_cmd) if tok == "--trace-to"]
    assert trace_targets == ["memcpy", "recvfrom"]

    dissect_cmd = next(cmd for cmd in captured_argv if "--dissect" in cmd)
    dissect_targets = [dissect_cmd[i + 1] for i, tok in enumerate(dissect_cmd) if tok == "--dissect"]
    assert dissect_targets == ["_ZN6studio12handlePacketEPKhm", "parse_frame"]

    extracted = extract_indexable_dissected_functions(
        {**record, "peelf_binary_dissection": summary},
        known_source_paths=("src/udp_server.cpp",),
    )
    assert len(extracted) == 1
    assert extracted[0]["matched_source_path"] == "src/udp_server.cpp"
    assert extracted[0]["matched_line"] == 84
    assert extracted[0]["dominating_guards"][0]["source_location"] == "src/udp_server.cpp:84"


def _run_viewer(
        tmp_path: Path, fmt: str, outcome: Any, *, imports: tuple[str, ...] = ("memcpy",),
) -> tuple[list[Any], list[list[str]], list[tuple[str, ...]]]:
    """Dissect one binary that has symbols, once per recorded import.

    ``outcome(pass, has_symbols)`` is the viewer's exit code.
    """
    run_root = tmp_path / "run"
    run_root.mkdir()
    binary = run_root / "app.bin"
    binary.write_bytes(b"\x7fELF" if fmt == "ELF" else b"MZ")
    (run_root / ("app.debug" if fmt == "ELF" else "app.pdb")).write_bytes(b"symbols")
    record = {"artifact_id": "app", "sha256": hashlib.sha256(binary.read_bytes()).hexdigest(), "format": fmt,
              "kind": "executable", "symbols": {"defined_names": ["parse_frame"]}}
    calls: list[tuple[str, ...]] = []

    class FakeExec(ContainerExecutor):
        def _docker_bind_source(self, path: Path) -> Path:
            return path

    def runner(argv: tuple[str, ...], timeout: float) -> CommandOutcome:
        if argv[1:3] == ("image", "inspect"):
            return CommandOutcome(0, b"sha256:" + b"12" * 32, b"")
        if "run" not in argv:
            return CommandOutcome(0, b"", b"")
        calls.append(tuple(argv))
        name = Path(argv[argv.index("--output") + 1]).stem
        code = outcome(name, "--debug-file" in argv)
        if code == 0:
            spec = next(argv[i + 1] for i, v in enumerate(argv) if v == "--mount" and "dst=/scratch" in argv[i + 1])
            document = {"binary": {"arch": "x86-64"}, "runs": [{"results": []}]} if name == "audit" else {}
            (Path(spec.split("src=", 1)[1].split(",dst=")[0]) / f"{name}.json").write_text(json.dumps(document))
        return CommandOutcome(code, b"", b"", oom_killed=code == 137)

    cache: dict[Any, Any] = {}
    summaries, failures = [], []
    for imported in imports:
        messages: list[str] = []
        summaries.append(harvest_peelf_binary_dissection(
            binary, record={**record, "imports": [imported]}, run_root=run_root, repository_root=ROOT,
            scratch_parent=run_root / "scratch",
            executor_factory=lambda catalog, root: FakeExec(catalog, root, runner=runner),
            dissection_cache=cache, failures=messages))
        failures.append(messages)
    return summaries, failures, calls


def _passes(calls: list[tuple[str, ...]]) -> list[tuple[str, bool]]:
    return [(Path(argv[argv.index("--output") + 1]).stem, "--debug-file" in argv) for argv in calls]


@pytest.mark.parametrize("fmt", ["ELF", "PE"])
def test_a_killed_trace_and_dissect_pass_are_named_gaps_that_a_duplicate_binary_repeats(tmp_path: Path, fmt: str) -> None:
    summaries, failures, calls = _run_viewer(
        tmp_path, fmt, lambda name, symbols: 0 if name == "audit" else 137, imports=("memcpy", "memcpy"))

    assert _passes(calls) == [("audit", True), ("trace", True), ("trace", False), ("dissect", False)]
    assert all(argv[argv.index("--memory") + 1] == "4g" for argv in calls)
    assert failures[0] == failures[1]
    missing = [message for message in failures[0] if "gave no result" in message]
    assert len(missing) == 2
    assert "sink-trace pass" in missing[0] and "function pass" in missing[1]
    assert all("memory limit" in message and "must not be read as an absence of findings" in message
               for message in missing)
    for summary in summaries:
        assert summary["functions"] == summary["sink_traces"] == []
        assert summary["architecture"] == "x86-64"
        assert summary["gaps"] == failures[0]
    case = summarize_case_peelf_dissection([{"artifact_id": "app", "peelf_binary_dissection": summaries[0]}])
    assert case["binaries"][0]["gaps"] == failures[0]


@pytest.mark.parametrize(("code", "expected", "message"), [
    (137, [("audit", True), ("trace", True), ("trace", False), ("dissect", False)],
     "without the companion symbol file"),
    # Exit code 1 answers the query, so the symbols stay in use for the next pass.
    (1, [("audit", True), ("trace", True), ("dissect", True)], "no requested symbol resolves"),
])
def test_only_a_viewer_that_could_not_finish_drops_the_symbols(
        tmp_path: Path, code: int, expected: list[tuple[str, bool]], message: str) -> None:
    (summary,), (failures,), calls = _run_viewer(
        tmp_path, "PE", lambda name, symbols: code if name == "trace" and symbols else 0)
    assert _passes(calls) == expected
    assert len(failures) == 1 and message in failures[0]
    assert summary["gaps"] == failures


def test_a_complete_dissection_has_no_gaps_field(tmp_path: Path) -> None:
    (summary,), (failures,), _ = _run_viewer(tmp_path, "PE", lambda name, symbols: 0)
    assert failures == [] and "gaps" not in summary


def test_a_result_is_not_reused_for_a_record_that_asks_for_other_functions(tmp_path: Path) -> None:
    _, _, calls = _run_viewer(tmp_path, "ELF", lambda name, symbols: 0, imports=("memcpy", "system"))
    sinks = [argv[argv.index("--trace-to") + 1] for argv in calls if "--trace-to" in argv]
    assert sinks == ["memcpy", "system"]
