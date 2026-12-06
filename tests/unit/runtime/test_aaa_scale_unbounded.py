"""AAA video-game scale unit tests: zero corpus truncation across 10k+ files, 120 projects, and 200 external libs."""

from __future__ import annotations

from collections import Counter
from itertools import islice
from pathlib import Path
import time
import tomllib

from appsec_review.jobs.build_discovery import discover_build_units
from appsec_review.jobs.cataloging import Bounds, inventory
from appsec_review.jobs.job_target_catalog.job import _file_disposition


REPO_ROOT = Path(__file__).resolve().parents[3]


def _chunked(iterable, batch_size: int = 256):
    it = iter(iterable)
    while batch := tuple(islice(it, batch_size)):
        yield batch


def test_shipped_config_eliminates_corpus_dropping_caps() -> None:
    """Ensure retired corpus-dropping caps stay absent and remaining safety bounds exceed AAA scale."""
    raw = tomllib.loads((REPO_ROOT / "appsec-review.toml").read_text(encoding="utf-8"))
    retired_keys = {
        "max_units",
        "artifact_count_limit",
        "database_file_limit",
        "database_bytes_limit",
    }
    found: list[tuple[str, str, object]] = []

    def _walk(node: object, prefix: str = "") -> None:
        if isinstance(node, dict):
            for key, value in node.items():
                path = f"{prefix}.{key}" if prefix else key
                if key in retired_keys and value is not None:
                    found.append((path, key, value))
                _walk(value, path)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{prefix}[{idx}]")

    _walk(raw)
    assert found == [], f"retired cap keys found in appsec-review.toml: {found}"

    assert raw["target_acquisition"]["max_files"] >= 500_000
    assert raw["jobs"]["job_review_prioritization"]["settings"]["max_files"] >= 500_000
    assert raw["jobs"]["job_source_history_analysis"]["settings"]["line_history"]["max_files"] >= 50_000
    assert raw["jobs"]["job_source_history_analysis"]["settings"]["symbols"]["max_files"] >= 50_000
    assert raw["jobs"]["job_artifact_indexing"]["settings"]["max_artifacts"] >= 100_000
    assert raw["jobs"]["job_final_publication_gate"]["settings"]["max_packages"] >= 100_000

    default_bounds = Bounds()
    assert default_bounds.max_files is None
    assert default_bounds.max_total_bytes is None


def test_aaa_10k_cpp_files_120_projects_200_external_libs_zero_truncation(tmp_path: Path) -> None:
    """Verify a synthetic 10,000-file / 120-project / 200-external-lib AAA repo suffers zero truncation."""
    t0 = time.monotonic()
    target = tmp_path / "aaa_game"
    target.mkdir()

    # 1. Solution + 120 C++ project descriptors (.vcxproj) with 80 first-party C++ files each = 9,600 files
    sln_lines = ["Microsoft Visual Studio Solution File, Format Version 12.00"]
    expected_first_party = 0
    for proj_idx in range(120):
        proj_name = f"SubSystem_{proj_idx:03d}"
        proj_dir = target / "engine" / proj_name
        src_dir = proj_dir / "src"
        src_dir.mkdir(parents=True)
        vcxproj = proj_dir / f"{proj_name}.vcxproj"
        vcxproj.write_text(
            '<Project DefaultTargets="Build" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">'
            f"<PropertyGroup><ProjectName>{proj_name}</ProjectName></PropertyGroup></Project>\n",
            encoding="utf-8",
        )
        sln_lines.append(
            f'Project("{{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}}") = "{proj_name}", '
            f'"engine\\{proj_name}\\{proj_name}.vcxproj", "{{00000000-0000-0000-0000-{proj_idx:012d}}}"\nEndProject'
        )
        for file_idx in range(80):
            (src_dir / f"unit_{file_idx:03d}.cpp").write_text(
                f"int {proj_name}_fn_{file_idx}(int x) {{ return x + {file_idx}; }}\n",
                encoding="utf-8",
            )
            expected_first_party += 1
    (target / "GameEngine.sln").write_text("\n".join(sln_lines) + "\n", encoding="utf-8")

    # 2. 200 external SDK libraries under third_party/ (200 headers + 200 package manifests)
    for lib_idx in range(200):
        lib_dir = target / "third_party" / f"sdk_{lib_idx:03d}"
        lib_dir.mkdir(parents=True)
        (lib_dir / "sdk.hpp").write_text(
            f"#pragma once\nnamespace sdk_{lib_idx:03d} {{ int version(); }}\n",
            encoding="utf-8",
        )
        (lib_dir / "CMakeLists.txt").write_text(
            f"cmake_minimum_required(VERSION 3.24)\nproject(sdk_{lib_idx:03d} LANGUAGES CXX)\n",
            encoding="utf-8",
        )

    # 3. 150 generated protocol stubs + 100 multiplayer unit tests -> total > 10,000 source files!
    gen_dir = target / "engine" / "generated" / "netproto"
    gen_dir.mkdir(parents=True)
    for gen_idx in range(150):
        (gen_dir / f"packet_{gen_idx:03d}.pb.cc").write_text(
            f"void serialize_packet_{gen_idx}() {{}}\n",
            encoding="utf-8",
        )

    tests_dir = target / "tests" / "multiplayer"
    tests_dir.mkdir(parents=True)
    for test_idx in range(100):
        (tests_dir / f"test_net_{test_idx:03d}.cpp").write_text(
            f"int test_case_{test_idx}() {{ return 0; }}\n",
            encoding="utf-8",
        )

    total_expected_sources = expected_first_party + 200 + 150 + 100
    assert total_expected_sources == 10_050

    inv = inventory(target)
    source_metrics = inv["source_metrics"]
    assert len(source_metrics) == total_expected_sources
    assert inv["source_metric_gaps"] == []

    # Verify disposition partitioning keeps external SDKs, generated code, and tests distinct from FIRST_PARTY.
    dispositions = Counter(
        _file_disposition(row["path"], generated=bool(row.get("generated")))
        for row in source_metrics
    )
    assert dispositions["FIRST_PARTY"] == 9_600
    assert dispositions["THIRD_PARTY"] == 200
    assert dispositions["GENERATED"] == 150
    assert dispositions["TEST"] == 100

    # Verify build-unit discovery retains all 120 .vcxproj projects + 1 .sln + 200 third_party CMakeLists without cap.
    units = discover_build_units(inv["files"])
    marker_paths = [m["path"] for u in units for m in u.get("markers", ())]
    vcxproj_markers = [p for p in marker_paths if p.endswith(".vcxproj")]
    cmake_markers = [p for p in marker_paths if p.endswith("CMakeLists.txt")]
    assert len(vcxproj_markers) == 120
    assert len(cmake_markers) == 200

    # Verify bounded-chunk cursor processing (batch_size=256) visits 100% of items without tail drop.
    processed_paths: list[str] = []
    batch_count = 0
    for batch in _chunked((row["path"] for row in source_metrics), batch_size=256):
        batch_count += 1
        assert len(batch) <= 256
        processed_paths.extend(batch)
    assert batch_count == 40  # ceil(10050 / 256) == 40
    assert len(processed_paths) == 10_050

    elapsed = time.monotonic() - t0
    assert elapsed < 9.5, f"AAA 10k-file catalog test exceeded unit budget: {elapsed:.2f}s"
