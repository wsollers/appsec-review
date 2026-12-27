"""What counts as a call, as a library and as its version. Each case was a wrong answer on a real product once."""
from __future__ import annotations

from contextlib import closing
from pathlib import Path

import pytest

from appsec_review.library_reachability import callgraph
from appsec_review.library_reachability.inventory import load_signatures
from appsec_review.library_reachability.linkage import Binary, Instance, Knowledge, link
from appsec_review.library_reachability.names import qualified
from appsec_review.library_reachability.preconditions import unmet
from appsec_review.library_reachability.report import grouped
from tests import library_reachability_support as support
from tests.unit.test_library_reachability import CLIENT, GAME, LIBRARY, TABLES, analyse
from tests.unit.test_library_reachability_rules import GAME_MODULE, LIBRARY_MODULE

SIGNATURES = load_signatures()
ZLIB = {"inflateInit2_": [], "deflateInit2_": [], "inflateReset2": []}


def graph_of(folder: Path, functions: dict, *, file: str = "arena.exe", named: list[str] | None = None, **options) -> tuple[callgraph.Graph, dict]:
    """The stored graph of a small program. ``named`` are the functions with symbols; an empty list means no symbols at all."""
    where = support.write_pe(folder / file, functions, **options)
    pdb = None
    if named != []:
        pdb = folder / "arena.pdb"
        support.write_pdb(pdb, where, [(GAME_MODULE, GAME_MODULE, [], named or [*functions, *options.get("tables", ()), *options.get("same", ())])])
    markers = [(name, *marker) for name, entry in SIGNATURES.items() for marker in entry.markers] if options.get("text") else []
    metrics = callgraph.build(folder / file, pdb, folder / "graph.sqlite", markers)
    return callgraph.Graph(folder / "graph.sqlite"), metrics


def edges(graph: callgraph.Graph) -> set[tuple[str, str, str]]:
    return {(graph.name_of(source), graph.name_of(target), kind) for target, source, kind in graph.store.execute("SELECT dst,src,kind FROM edge")}


def test_an_entry_of_a_jump_table_leads_only_to_its_own_function(tmp_path: Path) -> None:
    functions = {"Main": [("call", "entries")], "Other": [("call", "entries+5")], "Draw": [], "png_read": [],
                 "entries": [("jump", "Draw"), ("jump", "png_read")]}
    graph, _metrics = graph_of(tmp_path, functions, named=["Main", "Other", "Draw", "png_read"], unlisted=["entries"])
    with closing(graph):
        calls = {(source, target) for source, target, _kind in edges(graph)}
    assert {("Main", "Draw"), ("Other", "png_read")} <= calls
    assert not {("Main", "png_read"), ("Other", "Draw")} & calls


def test_a_function_without_a_symbol_does_not_get_its_neighbours_name(tmp_path: Path) -> None:
    graph, _metrics = graph_of(tmp_path, {"Main": [("call", "hidden")], "png_read": [], "hidden": []}, named=["Main", "png_read"])
    with closing(graph):
        assert edges(graph) == {("Main", "sub_1080", "direct")}


def test_a_missing_function_proves_nothing_where_the_library_has_no_debug_information(tmp_path: Path) -> None:
    where = support.write_pe(tmp_path / "arena.exe", {"Main": [("call", "curl_open")], "curl_open": []})
    support.write_pdb(tmp_path / "arena.pdb", where, [(GAME_MODULE, GAME_MODULE, [], ["Main"]), ("url.obj", "curl.lib", [], [])], publics=["curl_open"])
    callgraph.build(tmp_path / "arena.exe", tmp_path / "arena.pdb", tmp_path / "graph.sqlite", [])
    needs = [{"needs": {"functions": ["telnet_do"]}, "text": "the fault is in the telnet code", "source": "the advisory"}]
    with closing(callgraph.Graph(tmp_path / "graph.sqlite")) as graph:
        found = {modules: unmet(needs, Instance("curl", "arena.exe", "static_lib", modules=frozenset(modules)), graph) for modules in ((), (0,), (1,))}
    assert {modules for modules, answer in found.items() if answer} == {(0,)}


def test_a_constant_behind_a_function_table_is_not_part_of_it(tmp_path: Path) -> None:
    functions = {"Setup": [("use", "drivers")], "Scale": [("use", "drivers+16")], "open_driver": []}
    graph, _metrics = graph_of(tmp_path, functions, tables={"drivers": ["open_driver"]})
    with closing(graph):
        assert edges(graph) == {("Setup", "drivers", "table"), ("drivers", "open_driver", "table")}


def test_a_call_that_only_another_part_of_the_function_reaches_is_found(tmp_path: Path) -> None:
    functions = {"Decode": [("jump", "later+8")], "later": [("raw", b"\xc3" + b"\xcc" * 7), ("call", "leaf")], "leaf": []}
    graph, metrics = graph_of(tmp_path, functions, named=[], parts={"later": "Decode"}, unlisted=["leaf"], exports=["Decode"])
    with closing(graph):
        assert ("Decode", "sub_1080", "direct") in edges(graph)
    assert metrics["parts_read_again"] == 1


def product(tmp_path: Path, functions: dict, *, cves: dict | None = None, **options) -> tuple[dict, dict]:
    root = tmp_path / "2099-01-01-0021"
    out = support.workspace_of(root)
    where = support.write_pe(out / "arena_client.exe", functions, tables=TABLES, **options)
    names = [*functions, *options.get("same", ())]
    support.write_pdb(out / "arena_client.pdb", where, [
        (GAME_MODULE, GAME_MODULE, [r"C:\work\arena\game\client.c"], [name for name in names if name not in LIBRARY]),
        (*LIBRARY_MODULE, [*(name for name in names if name in LIBRARY), "tt_driver_class"])])
    support.write_feeds(tmp_path / "feeds", *([cves] if cves else []))
    support.write_run(root, support.SOURCES, sorted(out.iterdir()), listed=GAME)
    return analyse(root, tmp_path)


def test_an_address_that_two_functions_share_makes_neither_of_them_reachable(tmp_path: Path) -> None:
    functions = {**CLIENT, "Hud_DrawText": [("call", "Chat_Nothing")], "FT_Load_Glyph": [], "tt_glyph_load": []}
    summary, rows = product(tmp_path, functions, same={"Chat_Nothing": "Load_SBit_Png"})
    row = rows["CVE-2099-0001", "arena_client.exe"]
    assert (row["status"], row["unknown_because"], row["confidence"]) == ("present_reachability_unknown", "shared_address_only", "low"), row["reason"]
    assert "several functions" in row["reason"]
    assert summary["metrics"]["unknown_reasons"]["shared_address_only"] >= 1


@pytest.mark.parametrize(("caller", "imported", "status", "reason"), [
    ("arena_client.exe", "Font_Preview", "reachable_input_unproven", None),
    ("arena_client.exe", "Font_Other", "present_reachability_unknown", "no_caller_found"),
    ("capi.dll", "Font_Preview", "present_reachability_unknown", "no_caller_found")])
def test_a_library_that_calls_itself_is_not_called_by_the_product(tmp_path: Path, caller: str, imported: str, status: str, reason: str | None) -> None:
    root = tmp_path / "2099-01-01-0023"
    out = support.workspace_of(root)
    library = {**{name: [] for name in LIBRARY}, "FT_Load_Glyph": [("call", "Load_SBit_Png")], "Font_Preview": [("call", "FT_Load_Glyph")], "Font_Other": []}
    support.write_pe(out / "freetype.dll", library, exports=list(library), resource={"ProductVersion": "2.4.0"})
    support.write_pe(out / caller, {"WinMainCRTStartup": [("import", f"freetype.dll!{imported}")]})
    support.write_feeds(tmp_path / "feeds")
    support.write_run(root, support.SOURCES, sorted(out.iterdir()), listed=GAME)
    _summary, rows = analyse(root, tmp_path)
    row = rows["CVE-2099-0001", "freetype.dll"]
    assert (row["status"], row.get("unknown_because")) == (status, reason), row["reason"]


def test_a_call_that_only_another_binary_makes_does_not_count_for_this_one(tmp_path: Path) -> None:
    calls_only_in_the_source = {name: [step for step in steps if step[1] not in LIBRARY] if name not in LIBRARY else steps for name, steps in CLIENT.items()}
    _summary, rows = product(tmp_path, calls_only_in_the_source)
    row = rows["CVE-2099-0001", "arena_client.exe"]
    assert (row["status"], row["unknown_because"]) == ("present_reachability_unknown", "no_caller_found"), row["reason"]
    assert "none of their calls is in it" in row["reason"]


def test_an_advisory_about_big_endian_machines_lowers_only_the_confidence(tmp_path: Path) -> None:
    cves = {name: (end, text + " Only big-endian machines are affected.", *rest) for name, (end, text, *rest) in support.CVES.items()}
    _summary, rows = product(tmp_path, CLIENT, cves=cves)
    row = rows["CVE-2099-0001", "arena_client.exe"]
    assert (row["status"], row["confidence"]) == ("reachable_attacker_input", "low")
    assert any("little-endian" in text for text in row["confidence_limits"])


def test_using_the_headers_of_a_library_is_not_having_it(tmp_path: Path) -> None:
    root = tmp_path / "2099-01-01-0022"
    out = support.workspace_of(root)
    functions = {"WinMain": [("call", "Reader::FT_Open_Face")], "Reader::FT_Open_Face": [], "Reader::FT_Done_Face": [], "Reader::FT_Load_Glyph": []}
    where = support.write_pe(out / "arena_client.exe", functions)
    sources = [r"C:\work\arena\game\client.c", r"C:\work\arena\libs\freetype\2.4.0\include\freetype.h"]
    support.write_pdb(out / "arena_client.pdb", where, [(GAME_MODULE, GAME_MODULE, sources, list(functions))])
    support.write_feeds(tmp_path / "feeds")
    support.write_run(root, support.SOURCES, sorted(out.iterdir()), listed=GAME)
    summary, rows = analyse(root, tmp_path)
    found = [item for item in summary["instances"] if item["library"] == "freetype" and item["binary"]]
    assert [(item["linkage"], item["version"], item["version_state"]) for item in found] == [("headers_only", "2.4.0", "from_source_copy")]
    assert not any(row["status"].startswith("reachable") for row in rows.values())


def zlib_in(folder: Path, functions: dict, **options) -> list[Instance]:
    graph, _metrics = graph_of(folder, functions, **options)
    file = options.get("file", "arena.exe")
    known = Knowledge("zlib", SIGNATURES["zlib"], [], {}, {}, [], {})
    with closing(graph):
        return link(Binary(file, file, folder / file), graph, known)


def banner(*versions: str) -> bytes:
    return b"".join(f" inflate {version} Copyright 1995 \0".encode() for version in versions)


@pytest.mark.parametrize(("functions", "options", "expected"), [
    (ZLIB, {"text": banner("1.2.3")}, [("compiled_in", "1.2.3", "proven")]),
    ({**ZLIB, "gzfread": []}, {"text": banner("1.2.3")}, [("compiled_in", "1.2.3", "guessed")]),  # that function is newer
    (ZLIB, {"text": banner("1.2.3", "1.2.12")}, [("compiled_in", "1.2.12", "guessed"), ("compiled_in", "1.2.3", "guessed")]),
    ({f"z_{name}": [] for name in ZLIB}, {"text": banner("1.2.3")}, [("compiled_in", "1.2.3", "proven")]),
    ({"Main": []}, {"text": banner("1.2.3")}, [("string_only", "1.2.3", "guessed")]),
    (ZLIB, {"file": "zlib1.dll", "resource": {"ProductVersion": "1.2.8"}}, [("compiled_in", "1.2.8", "proven")]),
    (ZLIB, {"resource": {"ProductVersion": "1.2.8"}}, [("compiled_in", "", "unknown")]),  # the version of the program
    ({"Archive::inflateInit2_": [], "Archive::deflateInit2_": [], "Archive::inflateReset2": []}, {}, []),
], ids=["string", "contradicted", "two_copies", "renamed", "only_a_string", "own_resource", "foreign_resource", "class_members"])
def test_a_version_is_proven_only_inside_the_same_binary(tmp_path: Path, functions: dict, options: dict, expected: list) -> None:
    found = zlib_in(tmp_path, functions, **options)
    assert sorted((item.linkage, item.version, item.version_state) for item in found) == expected
    assert not expected or expected[0][2] == "proven" or found[0].version_reason


@pytest.mark.parametrize(("name", "expected"), [
    ("??_GWidget@ui@@UEAAPEAXI@Z", "ui::Widget::`deleting destructor'"), ("??RTask@@QEAAXXZ", "Task::operator()"),
    ("??__Egrid@@YAXXZ", "`dynamic initializer for 'grid''"), ("Pool<Item>::Get", "Pool::Get"),
    ("`anonymous namespace'::Load", "`anonymous'::Load"), ("ui::operator<<", "ui::operator<<"),
])
def test_spellings_of_one_function_compare_equal(name: str, expected: str) -> None:
    assert qualified(name) == expected


def test_the_report_has_one_line_per_cve_and_version_with_the_worst_result_first() -> None:
    def row(binary: str, status: str, version: str = "1.0") -> dict:
        return {"id": binary + version, "library": "zlib", "version": version, "cve_id": "CVE-2099-0001", "binary": binary, "status": status}

    groups = grouped([row("a.dll", "present_reachability_unknown"), row("b.dll", "reachable_input_unproven"), row("a.dll", "not_present", "2.0")])
    assert [[item["binary"] for item in group] for group in groups] == [["b.dll", "a.dll"], ["a.dll"]]
