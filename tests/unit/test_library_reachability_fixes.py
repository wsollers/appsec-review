"""Fix commits, conditions, listed input functions and the whole-program store: what each adds to a row, and what it must not."""
from __future__ import annotations

from pathlib import Path

import pytest

from appsec_review.config.declared_entry_points import DeclaredEntryPoint
from appsec_review.library_reachability import fix_commits, pipeline
from appsec_review.library_reachability.functions import vulnerable
from appsec_review.library_reachability.report import render
from appsec_review.reachability import Builder, Edge, Function, Root
from tests import library_reachability_support as support
from tests.unit.test_library_reachability import CLIENT, GAME, LIBRARY, TABLES, analyse
from tests.unit.test_library_reachability_rules import GAME_MODULE, LIBRARY_MODULE

CLIENT_FILE, REPOSITORY = "arena_client.exe", "freetype/freetype"
UNNAMED = "CVE-2099-0003"  # its advisory names no function
PNG = "int Load_SBit_Png(const char* data, int size) { return data[size - 1] * 3; }"


def fix_file(path: Path, functions: dict[str, tuple[str, str]], *, state: str = "candidates", library: str = "freetype") -> Path:
    """A result of the refresh with one CVE. ``functions`` gives the text before and after the fix."""
    rows = [{"file": "src/base.c", "name": name, "before": [fix_commits.function_hash(old)], "after": [fix_commits.function_hash(new)]}
            for name, (old, new) in functions.items()]
    commit = {"repository": REPOSITORY, "commit": "ab" * 20, "found_by": ["reference"], "kind": "code", "files": ["src/base.c"], "file_count": 1, "functions": rows}
    fix_commits.write(path, {}, [{"library": library, "cve_id": UNNAMED, "state": state, "commits": [commit]}])
    return path


def client(tmp_path: Path, functions: dict | None = None, *, entries: tuple | None = None, **options: object) -> tuple[dict, dict]:
    """The result for a Windows client with its symbols and its captured source."""
    root = tmp_path / "2099-01-01-0031"
    out = support.workspace_of(root)
    functions = functions or CLIENT
    where = support.write_pe(out / CLIENT_FILE, functions, tables=TABLES)
    support.write_pdb(out / "arena_client.pdb", where, [
        (GAME_MODULE, GAME_MODULE, [r"C:\work\arena\game\chat.c"], [name for name in functions if name not in LIBRARY]),
        (*LIBRARY_MODULE, [*(name for name in functions if name in LIBRARY), "tt_driver_class"])])
    support.write_feeds(tmp_path / "feeds")
    support.write_run(root, support.SOURCES, sorted(out.iterdir()), listed=GAME, **({} if entries is None else {"entries": entries}))
    return analyse(root, tmp_path, **options)


def test_a_helper_that_the_text_mentions_gives_way_to_the_function_that_the_fix_changed() -> None:
    entry = {"cve_id": "CVE-2023-0215", "osv_symbols": [], "description":
             "The function BIO_new_NDEF is a helper. The BIO passed by the caller still has internal pointers to the previously freed filter BIO. "
             "If the caller then goes on to call BIO_pop() on the BIO then a use-after-free will occur."}
    fix = fix_commits.load().state("openssl", "CVE-2023-0215")
    found = vulnerable(entry, {"BIO_new_NDEF", "BIO_pop"}.__contains__, lambda _path: (), (), fix)
    assert [row["name"] for row in found["functions"]] == ["BIO_new_NDEF"] and found["also_named"] == ["BIO_pop"]


def test_each_function_of_a_fix_is_judged_alone_and_stays_a_candidate(tmp_path: Path) -> None:
    fixes = fix_file(tmp_path / "fixes.jsonl", {"Load_SBit_Png": ("a", "b"), "tt_driver_check": ("c", "d"), "FT_Done_Face": ("e", "f")})
    _summary, rows = client(tmp_path, {**CLIENT, "FT_Done_Face": []}, fix_commits=fixes)
    row = rows[UNNAMED, CLIENT_FILE]
    assert row["status"] == "reachable_attacker_input", row["reason"]
    assert {item["name"]: item["status"] for item in row["candidate_functions"]} == {
        "Load_SBit_Png": "reachable_attacker_input", "FT_Done_Face": "present_reachability_unknown"}
    assert {item["role"] for item in row["vulnerable"]["functions"]} == {"candidate_vulnerable_function"}
    assert row["vulnerable"]["fix"]["not_found"] == ["tt_driver_check"]
    assert row["confidence"] == "low" and any("doesn't show that the fault is in it" in text for text in row["confidence_limits"])


@pytest.mark.parametrize(("functions", "state", "reason", "because"), [
    ({"Load_SBit_Png": ("a", "b")}, "many_functions", "no_function_known_but_library_called", "many_functions"),
    ({"tt_driver_check": ("a", "b")}, "candidates", "no_function_known_but_library_called", "fix_functions_not_in_this_copy"),
    ({"cff_decoder_run": ("a", "b")}, "candidates", "candidate_functions_absent", None)])
def test_a_fix_that_names_no_function_here_leaves_the_row_unknown(tmp_path: Path, functions: dict, state: str, reason: str, because: str | None) -> None:
    summary, rows = client(tmp_path, fix_commits=fix_file(tmp_path / "fixes.jsonl", functions, state=state))
    row = rows[UNNAMED, CLIENT_FILE]
    assert (row["status"], row["unknown_because"], row.get("function_unknown_because")) == ("present_reachability_unknown", reason, because)
    assert summary["metrics"]["fix_commits"]["not_in_file"] == len({cve for cve, _binary in rows}) - 1


@pytest.mark.parametrize(("texts", "state", "status"), [
    ((PNG, "other"), "present", "reachable_attacker_input"), (("other", PNG), "fixed_pattern", "fixed"), (("one", "two"), "not_checked", "reachable_attacker_input")])
def test_the_compiled_function_shows_whether_the_fix_is_in(tmp_path: Path, texts: tuple[str, str], state: str, status: str) -> None:
    _summary, rows = client(tmp_path, fix_commits=fix_file(tmp_path / "fixes.jsonl", {"Load_SBit_Png": texts}))
    row = rows[UNNAMED, CLIENT_FILE]
    assert (row["code"]["state"], row["status"]) == (state, status), row["reason"]


def test_a_pointer_that_the_product_only_holds_is_a_possible_caller(tmp_path: Path) -> None:
    functions = {**CLIENT, "Hud_DrawText": [("use", "Load_SBit_Png")], "tt_glyph_load": []}
    summary, rows = client(tmp_path, functions)
    row = rows["CVE-2099-0001", CLIENT_FILE]
    assert (row["status"], row["unknown_because"]) == ("present_reachability_unknown", "only_possible_callers"), row["reason"]
    assert [(step["from"], step["to"], step["kind"]) for step in row["open_steps"]] == [("Hud_DrawText", "Load_SBit_Png", "inferred")]
    assert "| Hud_DrawText | Load_SBit_Png | arena_client.exe | 1 | 1 |" in render(summary, list(rows.values()))


@pytest.mark.parametrize(("changed", "private", "reason", "because"), [
    ("Curl_cookie_add", True, None, None), ("Curl_later", True, "no_function_known_but_library_called", "fix_functions_not_in_this_copy"),
    ("Curl_later", False, "no_function_known_but_library_called", "fix_functions_not_in_symbols")])
def test_every_module_in_the_folder_of_a_prebuilt_library_belongs_to_it(tmp_path: Path, changed: str, private: bool, reason: str | None, because: str | None) -> None:
    root = tmp_path / "2099-01-01-0032"
    out = support.workspace_of(root)
    functions = {"WinMain": [("call", "Net_Poll")], "Net_Poll": [("import", "ws2_32.dll!recv"), ("call", "curl_easy_perform")], "curl_easy_init": [],
                 "curl_easy_perform": [("call", "Curl_http")], "Curl_http": [("call", "Curl_cookie_add")], "Curl_cookie_add": []}
    where = support.write_pe(out / CLIENT_FILE, functions, text=b"libcurl/7.75.0")
    parts = {"WinMain": GAME_MODULE, "Net_Poll": GAME_MODULE, "Curl_http": r"D:\sdk\libs\cURL\http.obj", "Curl_cookie_add": r"D:\sdk\libs\cURL\cookie.obj"}
    archive = r"C:\work\lib\sdk.lib"
    modules = [(parts.get(name, r"D:\sdk\libs\cURL\easy.obj"), archive, [], [name] if private else []) for name in functions]
    support.write_pdb(out / "arena_client.pdb", where, modules, publics=[] if private else list(functions))
    support.write_feeds(tmp_path / "feeds", {UNNAMED: ("7.80.0", "A crafted reply can crash a client.", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8)},
                        ("haxx", "curl"))
    support.write_run(root, support.SOURCES, sorted(out.iterdir()), listed=GAME)
    _summary, rows = analyse(root, tmp_path, fix_commits=fix_file(tmp_path / "fixes.jsonl", {changed: ("a", "b")}, library="curl"))
    row = rows[UNNAMED, CLIENT_FILE]
    assert (row.get("unknown_because"), row.get("function_unknown_because")) == (reason, because), row["reason"]
    assert row["status"].startswith("reachable") == (reason is None), row["reason"]


@pytest.mark.parametrize(("needs", "status"), [
    ({"endian": "big"}, "condition_not_met"), ({"pointer_bits": 32}, "condition_not_met"), ({"os": ["linux"]}, "condition_not_met"),
    ({"functions": ["ft_png_expand"]}, "condition_not_met"), ({"functions": ["FT_Load_Glyph", "ft_png_expand"]}, "reachable_attacker_input"),
    ({"machine": ["x64"]}, "reachable_attacker_input"), ({"called": ["FT_Open_Face"]}, "condition_not_met"),
    ({"called": ["FT_Open_Face", "FT_Load_Glyph"]}, "reachable_attacker_input"), ({"called": ["tt_glyph_load"]}, "reachable_attacker_input")])
def test_a_condition_counts_only_when_the_binary_disproves_it(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, needs: dict, status: str) -> None:
    condition = {"needs": needs, "text": "the fault needs it", "source": "the advisory"}
    monkeypatch.setattr(pipeline, "load_conditions", lambda *_: {("freetype", "CVE-2099-0001"): [condition]})
    _summary, rows = client(tmp_path)
    row = rows["CVE-2099-0001", CLIENT_FILE]
    assert row["status"] == status, row["reason"]
    if status == "condition_not_met":
        assert row["condition"]["needs"] == needs and row["condition"]["evidence"] in row["reason"]


@pytest.mark.parametrize(("sender", "certain", "status"), [
    ("logged_in_user", True, "reachable_attacker_input"), ("local_user", True, "reachable_trusted_input"), ("logged_in_user", False, "reachable_input_unproven")])
def test_input_arrives_where_the_operator_says(tmp_path: Path, sender: str, certain: bool, status: str) -> None:
    listed = DeclaredEntryPoint("game/chat.c", "Chat_OnPacket", "socket", "", sender=sender, certain=certain)
    functions = {**CLIENT, "Chat_OnPacket": [("call", "Hud_DrawText")]}
    summary, rows = client(tmp_path, functions, entries=(), declared=(listed,))
    row = rows["CVE-2099-0001", CLIENT_FILE]
    assert row["status"] == status, row["reason"]
    assert summary["declared_input_functions"] == {"listed": 1, "found_in_source": 1, "found_in_binary": 1, "found_nowhere": 0}
    if certain:
        assert row["input_functions"] == [f"declared:{sender}"]


def test_a_listed_function_that_is_nowhere_is_a_gap(tmp_path: Path) -> None:
    summary, _rows = client(tmp_path, entries=(), declared=(DeclaredEntryPoint("game/chat.c", "Chat_OnVoice", "", ""),))
    gaps = {gap["gap"] for gap in summary["gaps"]}
    assert {"declared_input_function_not_found", "no_input_functions_recorded"} <= gaps


@pytest.mark.parametrize("arrives", [True, False])
def test_the_whole_program_store_can_only_add_input(tmp_path: Path, arrives: bool) -> None:
    functions = {**CLIENT, "Chat_OnPacket": [("call", "Hud_DrawText")]}
    store = tmp_path / "program.sqlite"
    line = next(number for number, text in enumerate(support.SOURCES[f"{support.LIBRARY_OLD}/src/pngshim.c"].splitlines(), 1) if "Load_SBit_Png" in text)
    with Builder(store, build="arena", producer="test", windows_paths=False) as builder:
        builder.add_functions([Function("read", "read", "game/chat.c", 3, 7, True, False),
                               Function("png", "Load_SBit_Png", f"{support.LIBRARY_OLD}/src/pngshim.c", line, line, True, False)])
        builder.add_edges([Edge("read", "png")] if arrives else [])
        builder.add_unresolved([])
        builder.add_outputs([])
        builder.add_roots([Root("read", "untrusted_input", source="network", detail="recv")])
        builder.add_gaps([])
        builder.finish(complete=True)
    _summary, rows = client(tmp_path, functions, entries=(), program_stores=(store,))
    row = rows["CVE-2099-0001", CLIENT_FILE]
    assert (row["status"], row["program_answer"]["result"]) == (
        ("reachable_attacker_input", "reachable") if arrives else ("reachable_input_unproven", "unknown")), row["reason"]