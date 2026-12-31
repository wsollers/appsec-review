"""Single rules of the library analysis that the sample products don't show."""
from __future__ import annotations

import errno
import json
import os
from pathlib import Path

import pytest

from appsec_review.library_reachability import pipeline, recipe
from appsec_review.library_reachability.functions import _release_files, vulnerable
from appsec_review.library_reachability.inventory import load_signatures
from appsec_review.library_reachability.x64 import decode
from tests import library_reachability_support as support
from tests.unit.test_library_reachability import CLIENT, GAME, LIBRARY, TABLES, analyse

SOURCES = [rf"C:\work\arena\libs\freetype\2.4.0\src\{name}.c" for name in ("ftobjs", "ttdriver", "pngshim")]
GAME_MODULE = r"C:\work\obj\client.obj"
LIBRARY_MODULE = (r"C:\work\obj\ftobjs.obj", r"C:\work\lib\freetype.lib", SOURCES)


def test_a_call_path_crosses_from_the_program_into_the_library_file(tmp_path: Path) -> None:
    root = tmp_path / "2099-01-01-0004"
    out = support.workspace_of(root)
    library = {name: CLIENT[name] for name in LIBRARY}
    where = support.write_pe(out / "freetype.dll", library, tables=TABLES, exports=["FT_Init_FreeType", "FT_Load_Glyph"])
    support.write_pdb(out / "freetype.pdb", where, [(*LIBRARY_MODULE, [*LIBRARY, "tt_driver_class"])])
    program = {"WinMain": [("call", "Chat_OnPacket")], "Chat_OnPacket": [("import", "ws2_32.dll!recv"), ("import", "freetype.dll!FT_Load_Glyph")]}
    guid = bytes(reversed(support.GUID))
    where = support.write_pe(out / "arena_client.exe", program, delayed=["freetype.dll"], guid=guid)
    support.write_pdb(out / "arena_client.pdb", where, [(GAME_MODULE, GAME_MODULE, [r"C:\work\arena\game\client.c"], list(program))], guid=guid)
    support.write_feeds(tmp_path / "feeds")
    support.write_run(root, support.SOURCES, sorted(out.iterdir()), listed=GAME)
    summary, rows = analyse(root, tmp_path)

    linkage = {item["binary"]: item for item in summary["instances"] if item["library"] == "freetype"}
    assert linkage["arena_client.exe"]["linkage"] == "delay_load" and linkage["arena_client.exe"]["provided_by"] == "freetype.dll"
    assert linkage["arena_client.exe"]["version"] == "2.4.0"
    # The program only refers to the library file, so the file has the row; the path starts in the program.
    # The rows without a binary are for the second copy, which was compiled but is in neither file.
    assert {binary for _cve, binary in rows} == {"freetype.dll", ""}
    row = rows["CVE-2099-0001", "freetype.dll"]
    assert row["status"] == "reachable_attacker_input", row["reason"]
    assert row["example_path"]["functions"][-5:] == ["Chat_OnPacket", "FT_Load_Glyph", "tt_driver_class", "tt_glyph_load", "Load_SBit_Png"]


@pytest.mark.parametrize(("case", "linkage", "status"), [
    ("inlined", "static_lib", "reachable_attacker_input"),
    ("arm64", "static_lib", "present_reachability_unknown"),
])
def test_missing_or_hidden_functions_never_become_not_present(tmp_path: Path, case: str, linkage: str, status: str) -> None:
    root = tmp_path / "2099-01-01-0005"
    out = support.workspace_of(root)
    functions, inlined = dict(CLIENT), {}
    if case == "inlined":
        del functions["Load_SBit_Png"]
        functions["tt_glyph_load"] = []
        inlined = {"tt_glyph_load": ["Load_SBit_Png"]}
    where = support.write_pe(out / "arena_client.exe", functions, tables=TABLES, machine=0xAA64 if case == "arm64" else 0x8664)
    own = [name for name in functions if name not in LIBRARY]
    modules = [(GAME_MODULE, GAME_MODULE, [r"C:\work\arena\game\client.c"], own),
               (*LIBRARY_MODULE, [name for name in functions if name in LIBRARY])]
    support.write_pdb(out / "arena_client.pdb", where, modules, inlined=inlined)
    support.write_feeds(tmp_path / "feeds")
    support.write_run(root, support.SOURCES, sorted(out.iterdir()), listed=GAME)
    summary, rows = analyse(root, tmp_path)
    row = rows["CVE-2099-0001", "arena_client.exe"]
    assert (row["linkage"], row["status"]) == (linkage, status), row["reason"]
    if case == "arm64":
        assert any(gap["gap"].startswith("machine_not_disassembled") for gap in summary["gaps"])


def test_a_library_under_other_names_is_a_gap_and_not_absent(tmp_path: Path) -> None:
    root = tmp_path / "2099-01-01-0007"
    out = support.workspace_of(root)
    functions = {"WinMain": [("call", "ui_a")], "ui_a": []}
    where = support.write_pe(out / "arena_client.exe", functions, text=b"postscript-cmaps")
    support.write_pdb(out / "arena_client.pdb", where, [(GAME_MODULE, GAME_MODULE, [r"C:\work\arena\game\client.c"], list(functions))])
    support.write_feeds(tmp_path / "feeds")
    support.write_run(root, support.SOURCES, sorted(out.iterdir()), listed=GAME)
    summary, rows = analyse(root, tmp_path)
    instance = next(item for item in summary["instances"] if item["library"] == "freetype" and item["binary"])
    assert (instance["linkage"], instance["version"]) == ("string_only", None)
    assert "library_string_without_its_functions" in instance["gaps"]
    assert not any(row["status"] == "not_present" for row in rows.values())


def test_a_recipe_line_counts_only_when_it_links_and_with_its_conditions() -> None:
    libraries = load_signatures()
    names = {"freetype": "freetype", "zlib": "zlib"}

    def rows(path: str, text: str) -> list[tuple]:
        return [(row["library"], row["conditions"], row["links"]) for row in recipe._scan_text(path, text, names, libraries)]

    assert rows("CMakeLists.txt", "add_library(freetype a.c)\nif(WIN32)\n target_link_libraries(arena\n  freetype)\nendif()\nset(X zlib)\n") == [
        ("freetype", [], False), ("freetype", ["WIN32"], True), ("zlib", [], False)]
    assert rows("Arena.Build.cs", 'class Arena {\n if (Win64)\n {\n  PublicAdditionalLibraries.Add("freetype.lib");\n }\n else\n'
                                  '  PublicAdditionalLibraries.Add("zlib.a");\n PublicAdditionalLibraries.Add("zlib.lib");\n}\n') == [
        ("freetype", ["Win64"], True), ("zlib", ["not (Win64)"], True), ("zlib", [], True)]


def _details(text: str, known: set[str]) -> dict:
    return vulnerable({"cve_id": "CVE-2099-0009", "description": text, "osv_symbols": []}, known.__contains__, lambda _path: ())


def test_an_advisory_for_users_of_another_function_starts_there() -> None:
    found = _details("Heap overflow in inflate() via inflateGetHeader(). Only applications that call inflateGetHeader are affected.",
                     {"inflate", "inflateGetHeader"})
    assert [row["name"] for row in found["functions"]] == ["inflate"] and found["only_if_called"] == ["inflateGetHeader"]


def test_a_function_that_only_releases_memory_is_not_the_vulnerable_one() -> None:
    known = {"read_message", "stream_free"}
    found = _details("Use after free in read_message() when stream_free() was called before.", known)
    assert [row["name"] for row in found["functions"]] == ["read_message"] and found["also_named"] == ["stream_free"]
    assert [row["name"] for row in _details("Double free in stream_free().", known)["functions"]] == ["stream_free"]


@pytest.mark.parametrize(("code", "length"), [
    (b"\xe8\0\0\0\0", 5), (b"\xff\x15\0\0\0\0", 6), (b"\x48\x8d\x05\0\0\0\0", 7), (b"\x48\xb8" + bytes(8), 10), (b"\x66\x0f\x1f\x44\0\0", 6),
    (b"\xc5\xf8\x77", 3), (b"\xf0\x48\x0f\xb1\x0f", 5), (b"\x0f\x84\0\0\0\0", 6), (b"\x41\xf7\xc0\0\0\0\0", 7),
])
def test_instruction_lengths(code: bytes, length: int) -> None:
    assert decode(code + bytes(16), 0, 0)[0] == length


def test_patch_state_compares_with_the_official_release(tmp_path: Path) -> None:
    changed = dict(support.SOURCES)
    target = f"{support.LIBRARY_OLD}/src/pngshim.c"
    changed[target] = changed[target].replace("return", "if (size < 1) return 0;\n  return")
    changed[f"{support.LIBRARY_OLD}/src/ftobjs.c"] = changed[f"{support.LIBRARY_OLD}/src/ftobjs.c"].replace("\n", "\r\n")
    release = tmp_path / "releases/freetype/2.4.0"
    for path, text in support.SOURCES.items():
        if path.startswith(support.LIBRARY_OLD):
            file = release / path.removeprefix(support.LIBRARY_OLD + "/")
            file.parent.mkdir(parents=True, exist_ok=True)
            file.write_bytes(text.encode())
    root = support.write_run(tmp_path / "2099-01-01-0006", changed, [], listed=GAME)
    support.write_feeds(tmp_path / "feeds")
    analyse(root, tmp_path, releases=tmp_path / "releases")
    rows = [json.loads(line) for line in (tmp_path / "out/vulnerabilities.jsonl").read_text().splitlines()]
    patch = next(row["patch"] for row in rows if row["cve_id"] == "CVE-2099-0001" and row["version"] == "2.4.0")
    assert patch["state"] == "modified" and patch["changed_files"] == [target]


def test_captured_source_is_not_left_out_through_a_fault_of_the_machine(tmp_path: Path, monkeypatch) -> None:
    root = support.write_run(tmp_path / "2099-01-01-0007", support.SOURCES, [], listed=GAME)
    support.write_feeds(tmp_path / "feeds")

    def fails(error: OSError):
        def add(*_args):
            raise error
        monkeypatch.setattr(pipeline.Capture, "add", add)

    fails(OSError(errno.EMFILE, "too many open files"))
    with pytest.raises(OSError, match="too many open files"):
        analyse(root, tmp_path)
    fails(FileNotFoundError(errno.ENOENT, "no such file"))
    summary, _rows = analyse(root, tmp_path)
    assert "captured_source_unreadable" in json.dumps(summary)


def test_a_release_folder_that_could_not_be_listed_is_no_smaller_release(tmp_path: Path, monkeypatch) -> None:
    (tmp_path / "src").mkdir()
    (tmp_path / "src/a.c").write_text("int a;")
    assert set(_release_files(tmp_path)) == {"src/a.c"}
    listing = os.scandir

    def fails(path="."):
        if str(path).endswith("src"):
            raise OSError(errno.EMFILE, "too many open files")
        return listing(path)

    monkeypatch.setattr(os, "scandir", fails)
    with pytest.raises(OSError, match="too many open files"):
        _release_files(tmp_path)
