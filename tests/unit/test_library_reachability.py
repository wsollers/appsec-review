"""The library analysis from a finished run to scored rows, on small products that these tests build."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil

import pytest

from appsec_review.library_reachability import __main__ as command
from appsec_review.library_reachability.harvest import snapshots
from appsec_review.library_reachability.inputs import read_run, sealed
from appsec_review.library_reachability.pipeline import Options, run
from tests import library_reachability_support as support

needs_gcc = pytest.mark.skipif(not (shutil.which("gcc") and shutil.which("ar")), reason="needs gcc and ar to build the sample product")
GAME = [path for path in support.SOURCES if path.startswith("game/")]
RECIPE = """add_library(freetype STATIC libs/freetype/2.4.0/src/ftobjs.c)
if(WIN32)
  target_link_libraries(arena_client PRIVATE freetype)
endif()
"""


def analyse(root: Path, tmp_path: Path, name: str = "out", **options: object) -> tuple[dict, dict]:
    events: list[tuple[str, dict]] = []
    settings = {"feeds": snapshots(tmp_path / "feeds"), "cache": tmp_path / "cache", "processes": 0, **options}
    summary = run(read_run(root, sealed(root)), Options(**settings), tmp_path / name, lambda event, **fields: events.append((event, fields)))
    summary["events"] = events
    rows = [json.loads(line) for line in (tmp_path / name / "vulnerabilities.jsonl").read_text().splitlines()]
    return summary, {(row["cve_id"], row["binary"]): row for row in rows}


@pytest.fixture
def product(tmp_path: Path) -> Path:
    root = tmp_path / "2099-01-01-0001"
    made = support.compile_product(tmp_path / "source", support.workspace_of(root))
    support.write_feeds(tmp_path / "feeds")
    listed = [*GAME, *(path for path in support.SOURCES if path.startswith("tools/"))]
    return support.write_run(root, support.SOURCES, made, listed=listed, recipe=RECIPE)


@needs_gcc
def test_each_cve_gets_the_status_that_the_evidence_supports(product: Path, tmp_path: Path) -> None:
    summary, rows = analyse(product, tmp_path)

    # Reached from the packet handler through the driver table, in the binary and in the source.
    row = rows["CVE-2099-0001", "arena_client"]
    assert row["status"] == "reachable_attacker_input", row["reason"]
    assert row["linkage"] == "static_lib" and row["version"] == "2.4.0" and row["version_state"] == "from_source_copy"
    assert row["example_path"]["functions"][-1] == "Load_SBit_Png"
    assert "Chat_OnPacket" in row["example_path"]["functions"]
    assert row["score"]["cvss_base"] == 8.8 and row["score"]["epss"]["score"] == 0.4 and row["score"]["kev"]
    # Another version in another binary, with no recorded input function on the way.
    assert rows["CVE-2099-0001", "arena_editor"]["version"] == "2.9.1"
    assert rows["CVE-2099-0001", "arena_editor"]["status"] == "reachable_input_unproven"
    # The advisory's function doesn't exist in this old release: neither affected nor silently fine.
    assert rows["CVE-2099-0002", "arena_client"]["status"] == "version_match_code_absent"
    # No function is known, so nothing better than "present" can be said.
    assert rows["CVE-2099-0003", "arena_client"]["status"] == "present_reachability_unknown"
    # Compiled, but the linker left it out.
    assert rows["CVE-2099-0005", "arena_client"]["status"] == "not_present"
    # Only the version of the client is in range.
    assert ("CVE-2099-0006", "arena_client") in rows and ("CVE-2099-0006", "arena_editor") not in rows
    assert not any(cve == "CVE-2099-0004" for cve, _binary in rows)
    assert not any(binary == "arena_server" for _cve, binary in rows)

    linkage = {(item["library"], item["binary"]): item for item in summary["instances"]}
    assert linkage["freetype", "arena_server"]["linkage"] == "string_only"
    assert linkage["freetype", "arena_client"]["recipe_conditions"] == ["WIN32"]
    assert "libs" in {gap["scope"].split("/")[0] for gap in summary["gaps"] if gap["gap"] == "compiled_folder_not_in_target"}

    metrics = summary["metrics"]
    assert metrics["statuses"]["reachable_attacker_input"] >= 1 and metrics["linkage"]["static_lib"] == 2
    assert [fields["step"] for event, fields in summary["events"] if event == "LIBRARY_STEP_FINISHED"] == [
        "inventory", "source_graph", "binary_graphs", "linkage", "harvest", "functions", "call_trees", "score"]


@needs_gcc
def test_a_second_analysis_reuses_everything_and_says_the_same(product: Path, tmp_path: Path) -> None:
    analyse(product, tmp_path, "first")
    summary, _rows = analyse(product, tmp_path, "second")
    for name in ("vulnerabilities.jsonl", "traces.jsonl"):
        assert (tmp_path / "first" / name).read_bytes() == (tmp_path / "second" / name).read_bytes()
    steps = {row["step"]: row for row in summary["steps"]}
    assert steps["binary_graphs"]["reused"] == 3 and steps["call_trees"]["reused"] == steps["call_trees"]["items_in"] > 0


@pytest.mark.parametrize(("job", "gap"), [
    ("job_code_graph_index", "no_call_index"), ("job_security_tagging", "no_function_tags"),
    ("job_artifact_security_analysis", "no_scanner_results"), ("job_dependency_intelligence", "no_package_list")])
def test_only_an_input_that_is_not_there_is_a_missing_input(tmp_path: Path, job: str, gap: str) -> None:
    root = support.write_run(tmp_path / "2099-01-01-0001", support.SOURCES, (), listed=GAME, entries=())
    support._shard(support._output(root, "job_artifact_security_analysis", "artifact_security_observations") / "scan.sqlite", [])
    (support._output(root, "job_dependency_intelligence", "native_spdx") / "enriched.spdx.json").write_text('{"packages": []}')
    missing = {"no_call_index", "no_function_tags", "no_scanner_results", "no_package_list"}

    empty = {item.name for item in read_run(root, sealed(root)).gaps}
    assert not empty & missing and "no_input_functions_recorded" in empty, "these jobs ran and found nothing"

    shutil.rmtree(root / "jobs" / job)
    gaps = {item.name for item in read_run(root, sealed(root)).gaps}
    assert gaps & missing == {gap}
    assert ("no_input_functions_recorded" in gaps) == (gap != "no_function_tags"), "untagged isn't the same as tagged without a hit"


def test_a_code_graph_without_a_call_shard_is_a_missing_call_index(tmp_path: Path) -> None:
    root = support.write_run(tmp_path / "2099-01-01-0001", support.SOURCES, (), listed=GAME)
    folder = support._output(root, "job_code_graph_index", "code_graph_facts")
    (folder / "graph-call_site-0.sqlite").rename(folder / "graph-0-database.sqlite")
    assert "no_call_index" in {item.name for item in read_run(root, sealed(root)).gaps}


@needs_gcc
def test_missing_feeds_are_gaps_not_clean_results(product: Path, tmp_path: Path) -> None:
    shutil.rmtree(tmp_path / "feeds")
    summary, rows = analyse(product, tmp_path)
    assert not rows
    assert {gap["scope"] for gap in summary["gaps"] if gap["gap"] == "feed_missing"} == {"cve-bin-tool", "nvd", "osv", "epss", "kev"}


def test_source_alone_never_clears_a_library(tmp_path: Path) -> None:
    support.write_feeds(tmp_path / "feeds")
    root = support.write_run(tmp_path / "2099-01-01-0002", support.SOURCES, [], listed=GAME)
    summary, rows = analyse(root, tmp_path)
    assert {gap["gap"] for gap in summary["gaps"]} >= {"no_binaries", "compiled_folder_not_in_target"}
    assert rows and all(row["linkage"] == "unknown" for row in rows.values())
    assert not any(row["status"] in ("not_present", "fixed") or row["status"].startswith("reachable") for row in rows.values())


CLIENT = {
    "WinMainCRTStartup": [("call", "WinMain")],
    "WinMain": [("call", "Chat_OnPacket"), ("call", "FT_Init_FreeType"), ("import", "png_tools.dll!png_info")],
    "Chat_OnPacket": [("import", "ws2_32.dll!recv"), ("call", "Hud_DrawText")], "Hud_DrawText": [("jump", "FT_Load_Glyph")],
    "FT_Init_FreeType": [("call", "FT_New_Library")], "FT_New_Library": [], "FT_Open_Face": [], "FT_Done_Face": [],
    "FT_Load_Glyph": [("use", "tt_driver_class")], "tt_glyph_load": [("call", "Load_SBit_Png")], "Load_SBit_Png": [],
}
TABLES = {"tt_driver_class": ["tt_glyph_load"]}
LIBRARY = [name for name in CLIENT if name.startswith(("FT_", "tt_", "Load_"))]


@pytest.fixture
def windows_product(tmp_path: Path) -> Path:
    root = tmp_path / "2099-01-01-0003"
    out = support.workspace_of(root)
    where = support.write_pe(out / "arena_client.exe", CLIENT, tables=TABLES, delayed=["png_tools.dll"])
    sources = [rf"C:\work\arena\libs\freetype\2.4.0\src\{name}.c" for name in ("ftobjs", "ttdriver", "pngshim")]
    support.write_pdb(out / "arena_client.pdb", where, [
        (r"C:\work\obj\client.obj", r"C:\work\obj\client.obj", [r"C:\work\arena\game\client.c"], [name for name in CLIENT if name not in LIBRARY]),
        (r"C:\work\obj\ftobjs.obj", r"C:\work\lib\freetype.lib", sources, [*LIBRARY, "tt_driver_class"])])
    support.write_feeds(tmp_path / "feeds")
    return support.write_run(root, support.SOURCES, [out / "arena_client.exe", out / "arena_client.pdb"], listed=GAME)


def test_a_windows_product_is_read_from_its_symbols(windows_product: Path, tmp_path: Path) -> None:
    summary, rows = analyse(windows_product, tmp_path)
    row = rows["CVE-2099-0001", "arena_client.exe"]
    assert (row["linkage"], row["version"], row["status"]) == ("static_lib", "2.4.0", "reachable_attacker_input"), row["reason"]
    assert row["example_path"]["functions"][-4:] == ["FT_Load_Glyph", "tt_driver_class", "tt_glyph_load", "Load_SBit_Png"]
    assert rows["CVE-2099-0005", "arena_client.exe"]["status"] == "not_present"
    assert summary["binaries"][0]["symbols"] == "pdb"


def test_symbols_of_another_build_are_refused(windows_product: Path, tmp_path: Path) -> None:
    pdb = next(windows_product.rglob("arena_client.pdb"))
    changed = pdb.read_bytes().replace(support.GUID, bytes(16))
    pdb.write_bytes(changed)
    receipt = next(windows_product.rglob("accepted-language-builds.json"))
    document = json.loads(receipt.read_text())
    document["receipts"][0]["artifacts"][1]["sha256"] = hashlib.sha256(changed).hexdigest()
    receipt.write_text(json.dumps(document))
    summary, rows = analyse(windows_product, tmp_path)
    assert "pdb_does_not_match_binary" in {gap["gap"] for gap in summary["gaps"]}
    assert not any(row["status"] == "not_present" for row in rows.values())


@needs_gcc
def test_the_command_reads_a_run_without_writing_to_it(product: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    before = sorted((path.as_posix(), path.stat().st_mtime_ns) for path in product.rglob("*"))
    shipped = tmp_path / "shipped"
    shipped.mkdir()
    shutil.copy(next(product.rglob("arena_client")), shipped)
    arguments = ["--run", str(product), "--feeds-root", str(tmp_path / "feeds"), "--cache-dir", str(tmp_path / "cache"), "--processes", "1"]
    assert command.main([*arguments, "--output-dir", str(tmp_path / "report"), "--shipped", str(shipped), "--environment", "CR:H"]) == 0
    assert json.loads(capsys.readouterr().out)["statuses"]["reachable_attacker_input"] == 1
    assert sorted((path.as_posix(), path.stat().st_mtime_ns) for path in product.rglob("*")) == before
    rows = [json.loads(line) for line in (tmp_path / "report/vulnerabilities.jsonl").read_text().splitlines()]
    assert next(row for row in rows if row["binary"] == "arena_client")["score"]["cvss_environmental"] >= 8.8
    assert "CVE-2099-0001" in (tmp_path / "report/library-reachability.md").read_text()
    assert command.main([*arguments, "--output-dir", str(product / "out")]) == 2
    assert command.main([*arguments, "--output-dir", str(tmp_path / "report")]) == 2
