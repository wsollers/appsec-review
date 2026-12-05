from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from appsec_review.indexing import inventory
from appsec_review.jobs.job_evidence_collection.datasets import CONSUMES, DATASETS
from appsec_review.jobs.job_evidence_collection.job import TOPOLOGY
from appsec_review.jobs.job_evidence_collection.adapters import (
    CPPCHECK_FIXED_ARGS,
    Applicability,
    ScanCatalog,
    adapter_registry,
    partition_cppcheck_sources,
)
from appsec_review.jobs.job_evidence_collection.job import _execute_tool, _plan_invocations
from tests.unit.job_evidence_collection.support import ROOT, FakeExecutor, attempt_scope, make_unit_context

EXECUTABLE = "/opt/cppcheck/bin/cppcheck"
SMOKE_CPP_ROOT = Path("/home/wsollers/projects/appsec-review/targets/appsec-review-smoke-cpp")


def _write_files(root: Path, files: dict[str, str]) -> ScanCatalog:
    entries: list[dict[str, Any]] = []
    for rel, content in sorted(files.items()):
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = content.encode("utf-8")
        path.write_bytes(payload)
        entries.append({"path": rel, "sha256": "a" * 64})
    return ScanCatalog(
        source_fingerprint="fp-cppcheck",
        handoff_sha256="b" * 64,
        files=tuple(entries),
        projects=(),
        target_root=root,
    )


def test_partition_cppcheck_sources_distinguishes_cpp_and_c_headers(tmp_path: Path) -> None:
    target = tmp_path / "target"
    files = {
        # C++ headers: extensionless stdlib include, class/std::/namespace/using, .hpp shim, transitive include,
        # #ifndef __cplusplus #error, and .cpp-paired stem.
        "src/codec.h": "#pragma once\n#include <cstddef>\n#include <string_view>\nclass StreamAssembler {};\n",
        "src/protocol.h": "#pragma once\nnamespace app::proto { using Size = unsigned long; }\n",
        "src/worker.h": "#pragma once\nint run_worker(int fd);\n",
        "src/worker.cpp": '#include "worker.h"\nint run_worker(int fd) { return fd; }\n',
        "compat/openssl/crypto.h": '#pragma once\n#include "../studio_ossl_impl.hpp"\n',
        "compat/openssl/hmac.h": "#pragma once\n#include <openssl/crypto.h>\n",
        "compat/studio_ossl_impl.hpp": "#pragma once\nnamespace studio {}\n",
        "include/must_cpp.h": "#ifndef __cplusplus\n#error C++ compiler required\n#endif\nstruct Handle { int x; };\n",
        # Pure C / dual C-C++ headers: extern "C" guards, C++14 attribute inside __cplusplus guard,
        # C99 || __cplusplus inline block, and C++-looking text inside comments/strings.
        "src/util.h": (
            "#ifndef UTIL_H\n#define UTIL_H\n#include <stddef.h>\n"
            "#ifdef __cplusplus\nextern \"C\" {\n#endif\n"
            "int util_copy(char *dst, const char *src, size_t n);\n"
            "#ifdef __cplusplus\n}\n#endif\n#endif\n"
        ),
        "src/util.c": '#include "util.h"\nint util_copy(char *d, const char *s, size_t n) { return (int)n; }\n',
        "third_party/lz4/lz4.h": (
            "#if defined (__cplusplus) && (__cplusplus >= 201402)\n"
            "#  define DEPRECATED(msg) [[deprecated(msg)]]\n"
            "#else\n"
            "#  define DEPRECATED(msg)\n"
            "#endif\n"
            "#if defined(__cplusplus) || (defined(__STDC_VERSION__) && (__STDC_VERSION__ >= 199901L))\n"
            "static inline int fast_min(int a, int b) { return a < b ? a : b; }\n"
            "#endif\n"
            "/* std::vector<int> class FakeInComment {}; */\n"
            '#define BANNER "namespace not_real { class Nope {}; }"\n'
            "int lz4_version(void);\n"
        ),
        "third_party/lz4/lz4.c": '#include "lz4.h"\nint lz4_version(void) { return 1; }\n',
    }
    catalog = _write_files(target, files)
    c_files, cpp_files, cpp_headers = partition_cppcheck_sources(catalog.paths, target)

    assert cpp_headers == (
        "compat/openssl/crypto.h",
        "compat/openssl/hmac.h",
        "include/must_cpp.h",
        "src/codec.h",
        "src/protocol.h",
        "src/worker.h",
    )
    assert c_files == (
        "src/util.c",
        "src/util.h",
        "third_party/lz4/lz4.c",
        "third_party/lz4/lz4.h",
    )
    assert cpp_files == (
        "compat/openssl/crypto.h",
        "compat/openssl/hmac.h",
        "compat/studio_ossl_impl.hpp",
        "include/must_cpp.h",
        "src/codec.h",
        "src/protocol.h",
        "src/worker.cpp",
        "src/worker.h",
    )


def test_cppcheck_adapter_argv_adds_language_cpp_only_when_needed(tmp_path: Path) -> None:
    adapter = adapter_registry()["tool-cppcheck"]

    # Pure C++ catalog with a C++ .h header -> --language=c++ is emitted directly.
    cpp_h_cat = _write_files(
        tmp_path / "cpp_with_h",
        {
            "src/codec.h": "#pragma once\n#include <cstddef>\nclass Codec {};\n",
            "src/codec.cpp": '#include "codec.h"\n',
        },
    )
    cpp_h_sel = adapter.applicability(cpp_h_cat)
    assert cpp_h_sel.families.get("language") == ("c++",)
    assert cpp_h_sel.families.get("cpp_headers") == ("src/codec.h",)
    assert adapter.argv(EXECUTABLE, cpp_h_sel) == (
        EXECUTABLE,
        "--enable=warning",
        "--language=c++",
        *CPPCHECK_FIXED_ARGS,
        "/target/src/codec.cpp",
        "/target/src/codec.h",
    )

    # Pure .cpp/.hpp catalog without .h files -> Cppcheck already infers C++, no --language=c++ needed.
    cpp_only_cat = _write_files(
        tmp_path / "cpp_no_h",
        {"src/main.cpp": "int main() { return 0; }\n", "include/main.hpp": "#pragma once\n"},
    )
    cpp_only_sel = adapter.applicability(cpp_only_cat)
    assert "language" not in cpp_only_sel.families
    assert "--language=c++" not in adapter.argv(EXECUTABLE, cpp_only_sel)

    # Pure C catalog with #ifdef __cplusplus dual header -> stays C mode, no --language=c++.
    c_cat = _write_files(
        tmp_path / "pure_c",
        {
            "src/util.h": '#ifdef __cplusplus\nextern "C" {\n#endif\nint f(void);\n#ifdef __cplusplus\n}\n#endif\n',
            "src/util.c": '#include "util.h"\nint f(void) { return 0; }\n',
        },
    )
    c_sel = adapter.applicability(c_cat)
    assert "language" not in c_sel.families
    assert "--language=c++" not in adapter.argv(EXECUTABLE, c_sel)

    # Compile database mode uses --project and never passes source-mode --language=c++.
    db_root = tmp_path / "with_db"
    db_cat = _write_files(db_root, {"src/codec.h": "#include <string>\n", "src/codec.cpp": '#include "codec.h"\n'})
    (db_root / "compile_commands.json").write_text(
        json.dumps([{"directory": str(db_root), "file": "src/codec.cpp", "command": "c++ -c src/codec.cpp"}]),
        encoding="utf-8",
    )
    db_cat = ScanCatalog(
        db_cat.source_fingerprint,
        db_cat.handoff_sha256,
        db_cat.files,
        db_cat.projects,
        target_root=db_root,
        compile_commands=({"path": "compile_commands.json"},),
    )
    db_sel = adapter.applicability(db_cat)
    db_argv = adapter.argv(EXECUTABLE, db_sel)
    assert "--project=/inputs/compile_commands.json" in db_argv
    assert "--language=c++" not in db_argv


def test_plan_invocations_partitions_mixed_c_and_cpp_header_scopes_and_narrowed_plans(tmp_path: Path) -> None:
    adapter = adapter_registry()["tool-cppcheck"]
    catalog = _write_files(
        tmp_path / "mixed",
        {
            "src/util.c": "int util(void) { return 0; }\n",
            "src/util.h": '#ifdef __cplusplus\nextern "C" {\n#endif\nint util(void);\n#ifdef __cplusplus\n}\n#endif\n',
            "src/codec.h": "#pragma once\n#include <string_view>\nclass Codec {};\n",
            "src/codec.cpp": '#include "codec.h"\n',
        },
    )
    natural = adapter.applicability(catalog)
    invocations = _plan_invocations(adapter, catalog, natural, (), max_lockfiles=50, max_cppcheck_files=160)
    assert len(invocations) == 2
    assert [inv.chunk_index for inv in invocations] == [1, 2]
    assert invocations[0].selection.files == ("src/util.c", "src/util.h")
    assert "--language=c++" not in adapter.argv(EXECUTABLE, invocations[0].selection)
    assert invocations[1].selection.files == ("src/codec.cpp", "src/codec.h")
    assert "--language=c++" in adapter.argv(EXECUTABLE, invocations[1].selection)

    # If accepted target analysis plan narrows scope to only C++ files + C++ .h header, run as 1 C++ invocation.
    planned_cpp_only = Applicability(
        True,
        "planned subset",
        ("src/codec.cpp", "src/codec.h"),
        natural.coverage_kind,
        natural.gaps,
        natural.families,
    )
    narrowed = _plan_invocations(adapter, catalog, planned_cpp_only, (), max_lockfiles=50, max_cppcheck_files=160)
    assert len(narrowed) == 1 and narrowed[0].chunk_index is None and not narrowed[0].partitioned
    assert "--language=c++" in adapter.argv(EXECUTABLE, narrowed[0].selection)


class _RecordingCppcheckExecutor(FakeExecutor):
    def __init__(self, repository: Path, run_root: Path, argvs: list[tuple[str, ...]]) -> None:
        super().__init__(repository, run_root, [])
        self.argvs = argvs

    def execute(self, request: Any):
        self.argvs.append(tuple(request.argv))
        result = super().execute(request)
        if "--language=c++" in request.argv:
            xml = (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<results version="2"><cppcheck version="2.22.0"/><errors>'
                '<error id="uninitMemberVar" severity="warning" msg="Uninitialized member" '
                'verbose="Uninitialized member" cwe="398">'
                '<location file="/target/src/codec.h" line="4" column="7"/></error>'
                "</errors></results>\n"
            )
        else:
            xml = (
                '<?xml version="1.0" encoding="UTF-8"?>\n'
                '<results version="2"><cppcheck version="2.22.0"/><errors>'
                '<error id="nullPointer" severity="error" msg="Null pointer dereference" '
                'verbose="Null pointer dereference" cwe="476">'
                '<location file="/target/src/util.c" line="2" column="5"/></error>'
                "</errors></results>\n"
            )
        (request.scratch_root / "output.xml").write_text(xml, encoding="utf-8")
        return result


def test_execute_tool_cppcheck_mixed_scope_merges_under_scratch_and_passes_inventory_audit(
    tmp_path: Path,
) -> None:
    unit, catalog, _events = make_unit_context(
        tmp_path,
        unit_id="source_sast.cppcheck_scan",
        target_files={
            "src/util.c": "int util(int *p) {\n    return *p;\n}\n",
            "src/util.h": "int util(int *p);\n",
            "src/codec.h": "#pragma once\n#include <cstddef>\n#include <string_view>\nclass Codec { int x; };\n",
            "src/codec.cpp": '#include "codec.h"\n',
        },
    )
    adapter = adapter_registry()["tool-cppcheck"]
    recorded_argvs: list[tuple[str, ...]] = []

    with attempt_scope(unit):
        out = _execute_tool(
            unit,
            adapter,
            catalog,
            lambda u: _RecordingCppcheckExecutor(ROOT, u.job.run_root, recorded_argvs),
            fail_tool=None,
        )

    assert len(recorded_argvs) == 2
    assert "--language=c++" not in recorded_argvs[0]
    assert ("/target/src/util.c", "/target/src/util.h") == recorded_argvs[0][-2:]
    assert "--language=c++" in recorded_argvs[1]
    assert ("/target/src/codec.cpp", "/target/src/codec.h") == recorded_argvs[1][-2:]

    assert out["terminal_status"] == "SUCCEEDED"
    assert out["record_count"] == 2
    assert out["scanner_output"].endswith("/scratch/cppcheck-merged.xml")
    assert not any("syntaxError" in gap for gap in out["gaps"])

    inv = inventory.build_inventory(
        inventory.InventoryInputs(
            run_root=unit.job.run_root,
            run_id=unit.job.run_id,
            target_snapshot=catalog.source_fingerprint,
            job_steps={"job_evidence_collection": tuple(TOPOLOGY)},
            declarations={"job_evidence_collection": DATASETS},
            consumes={"job_evidence_collection": CONSUMES},
            handoffs={"job_evidence_collection": None},
            unit_statuses={"job_evidence_collection": {"source_sast.cppcheck_scan": "SUCCEEDED"}},
            shards=(),
        )
    )
    assert [v for v in inv["audit"]["violations"] if v.get("kind") == "unaccounted_file"] == []


@pytest.mark.skipif(not SMOKE_CPP_ROOT.is_dir(), reason="smoke-cpp target checkout not present")
def test_smoke_cpp_headers_partition_without_misclassifying_c_or_cpp_headers() -> None:
    exts = {".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx"}
    paths = sorted(
        path.relative_to(SMOKE_CPP_ROOT).as_posix()
        for path in SMOKE_CPP_ROOT.rglob("*")
        if path.is_file() and path.suffix.lower() in exts and "build" not in path.parts
    )
    c_files, _cpp_files, cpp_headers = partition_cppcheck_sources(paths, SMOKE_CPP_ROOT)
    cpp_header_set = set(cpp_headers)
    c_header_set = {path for path in c_files if path.endswith(".h")}

    # All 8 C++ headers that triggered syntaxError in 2026-12-05-0001 plus remaining C++ headers are in cpp_headers.
    expected_cpp = {
        "src/archive.h",
        "src/auth.h",
        "src/cache.h",
        "src/codec.h",
        "src/protocol.h",
        "src/request.h",
        "src/store.h",
        "src/worker.h",
        "third_party/studio_compat/httplib.h",
        "third_party/studio_compat/openssl/crypto.h",
        "third_party/studio_compat/openssl/evp.h",
        "third_party/studio_compat/openssl/hmac.h",
        "third_party/studio_compat/openssl/ssl.h",
        "third_party/studio_compat/turbojpeg.h",
        "third_party/studio_compat/zip.h",
    }
    assert expected_cpp <= cpp_header_set
    # Pure C headers (src/util.h and vendored bzip2/cjson/lz4/zlib) remain in C mode.
    assert "src/util.h" in c_header_set
    assert all(
        not path.startswith(("third_party/bzip2/", "third_party/cjson/", "third_party/lz4/", "third_party/zlib/"))
        for path in cpp_header_set
    )
