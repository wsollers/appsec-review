"""The nearest callers of a reported function (view_callers), and the lead view that shows them."""
from dataclasses import replace
import importlib.util
import json
from pathlib import Path
from threading import Lock
from types import SimpleNamespace

import pytest

from appsec_review.config.inference_review import parse_inference_review_settings, semantic_settings_sha256
from appsec_review.jobs.job_inference_security_review import teams
from appsec_review.jobs.job_inference_security_review.stages import Lane
from appsec_review.reachability.callers import Call, Known
from appsec_review.retrieval.core import RetrievalCore
from appsec_review.retrieval.cpg_callers import GraphCall
from appsec_review.review import package_view, verifier_context
from appsec_review.review.package_view import CALLERS_VIEW_RULE, VIEW_RULE, ViewLimits, build_view
from appsec_review.review.packages import PackageSettings, assemble_packages
from appsec_review.review.scope import accept_manifest
from appsec_review.review.setup_functions import setup_functions
from appsec_review.review.source_reads import SourceReads
from appsec_review.review.view_callers import NO_CALLER, view_callers
from tests.config_support import toml_document
from tests.fixtures.inference_review.builder import build_accepted_index_set
from tests.review.test_package_view import _FakeCore
from tests.unit.review.test_setup_functions import _core

ROOT = Path(__file__).resolve().parents[3]
VIEW_BEFORE = "3791a5dc65ce8dccd0c616cea65a0ee53d16035d577c860286db217bea31164d"
COPY = ["void copy_name(char *out, const char *in, int size)", "{", "    memcpy(out, in, size);", "}"]
CHECKED = ["void on_login(Packet &packet)", "{", "    char name[32];", "    int length = packet.Length();",
           "    if (length > sizeof(name))", "        return;", "    copy_name(name, packet.Data(), length);", "}"]
OTHER = ["void on_rename(Packet &packet)", "{", "    copy_name(g_name, packet.Data(), packet.Length());", "}"]
FILES = {"src/copy.cpp": COPY, "src/login.cpp": CHECKED, "src/rename.cpp": OTHER}


def _call(path, line, caller, extent=(1, 8), how="direct", **more):
    return Call(how=how, certain=True, path=path, line=line, caller=caller, extent=extent, builds=("b",), **more)


def _find(files=FILES, known=None, *, graph=None, monkeypatch=None, line=3, max_bytes=8_192, max_lines=60, max_callers=6,
          left_out=0, **options):
    core = _core(files)
    if graph is not None:
        core.indexes, core.run_read = (), lambda *_asked: graph
        monkeypatch.setattr(verifier_context, "alternate_cpg_shards", lambda _core: ("shard",))
    answers = None if known is None else lambda *_function: Known(tuple(known), left_out, None)
    return view_callers(SourceReads(core, job_id="job"), answers).find(
        [("src/copy.cpp", line)], max_bytes=max_bytes, max_lines=max_lines, max_callers=max_callers, **options)


def _names(found):
    return [block.name for block in found.blocks]


# -- which callers, and in which order ---------------------------------------------------------------------


def test_a_caller_is_shown_with_what_it_passes_and_checks_before_the_call():
    found = _find(known=[_call("src/login.cpp", 7, "on_login")])
    [block] = found.blocks
    assert (block.path, block.first, block.last, block.line, block.sha256) == ("src/login.cpp", 1, 8, 7, "b" * 64)
    assert "5|     if (length > sizeof(name))" in block.lines and block.established and block.analysed and not block.truncated
    assert found.notes[0].startswith("callers: 1 of 1 known calls or registrations of copy_name are shown")


def test_direct_calls_come_first_then_those_on_a_route_from_outside_input_and_repeats_come_last():
    files = {**FILES, **{f"src/{name}.cpp": [f"void {name}()", "{", f"    copy_name(b, {text}, 4);", "}"] for name, text in (
        ("aaa", "x"), ("bbb", "x"), ("routed", "r"), ("fed", "f"), ("handler", "h"))}}
    files["src/table.cpp"] = ["void setup()", "{", "    add(copy_name);", "}"]
    known = [
        _call("src/table.cpp", 3, "setup", (1, 4), "reference"),
        _call("src/handler.cpp", 3, "handler", (1, 4), "virtual", toward=("middle",)),
        _call("src/aaa.cpp", 3, "aaa", (1, 4)), _call("src/bbb.cpp", 3, "bbb", (1, 4)),
        _call("src/routed.cpp", 3, "routed", (1, 4), on_route=True), _call("src/fed.cpp", 3, "fed", (1, 4), from_input=True)]
    found = _find(files, known, max_callers=10)
    assert _names(found) == ["fed", "routed", "aaa", "bbb", "handler", "setup"]
    assert found.blocks[-1].registration and "registered or stored here" in found.blocks[-1].how
    assert found.blocks[-2].through == ("middle",)
    # The call of ``bbb`` is that of ``aaa`` again, so with less room another call is shown instead of it.
    files["src/zzz.cpp"] = ["void zzz()", "{", "    copy_name(b, other, 9);", "}"]
    some = _find(files, [*known[2:4], _call("src/zzz.cpp", 3, "zzz", (1, 4))], max_callers=2)
    assert _names(some) == ["aaa", "zzz"] and "left out: 1 beyond the limit of callers" in some.notes[0]


def test_calls_of_the_analysed_build_come_before_those_that_only_the_code_graph_has(monkeypatch):
    graph = [GraphCall("on_rename", "src/rename.cpp", "b" * 64, 3, True, 0, None),
             GraphCall("on_login", "src/login.cpp", "b" * 64, 7, True, 0, None),
             GraphCall("gone", "src/login.cpp", "c" * 64, 1, True, 0, None)], True
    found = _find(known=[_call("src/login.cpp", 7, "on_login")], graph=graph, monkeypatch=monkeypatch)
    assert _names(found) == ["on_login", "on_rename"]
    assert "2 of 3" in found.notes[0] and "1 recorded for another version of the file" in found.notes[0]


def test_two_calls_in_one_excerpt_are_one_row():
    files = {**FILES, "src/login.cpp": [*CHECKED[:7], "    copy_name(other, packet.Data(), 4);", "}"]}
    found = _find(files, [_call("src/login.cpp", 7, "on_login", (1, 9)), _call("src/login.cpp", 8, "on_login", (1, 9))])
    [block] = found.blocks
    assert (block.line, block.other_lines) == (7, (8,)) and "2 of 2" in found.notes[0]


def test_of_a_long_caller_the_head_the_call_and_the_lines_that_bear_on_it_are_shown():
    filler = [f"    step{number}();" for number in range(60)]
    long = ["void on_login(Packet &packet)", "{", "    int length = packet.Length();", *filler, "    if (length > 32)",
            "        return;", *filler, "    copy_name(name, packet.Data(),", "              length);", *filler, "}"]
    at = long.index("    copy_name(name, packet.Data(),") + 1
    found = _find({**FILES, "src/login.cpp": long}, [_call("src/login.cpp", at, "on_login", (1, len(long)))], max_lines=20)
    [block] = found.blocks
    text = "\n".join(block.lines)
    for needed in ("1| void on_login", "3|     int length = packet.Length();", "if (length > 32)", f"{at}|     copy_name",
                   f"{at + 1}|               length);", "...| "):
        assert needed in text
    assert block.truncated and len([line for line in block.lines if not line.startswith("...|")]) <= 20


def test_what_has_no_room_is_counted_and_the_limits_hold():
    known = [_call("src/login.cpp", 7, "on_login"), _call("src/rename.cpp", 3, "on_rename", (1, 4))]
    found = _find(known=known, max_bytes=100)
    assert sum(block.size for block in found.blocks) <= 100 and "for size" in found.notes[0]
    assert _find(known=known, max_bytes=0) == ((), ())
    assert "2 known only by their number" in _find(known=known, left_out=2).notes[0]


def test_a_caller_that_is_shown_already_is_not_repeated():
    found = _find(known=[_call("src/login.cpp", 7, "on_login")], shown=[("src/login.cpp", 1, 8)])
    assert not found.blocks and "1 in source that is shown already" in found.notes[0]


# -- no callers, or not all of them ------------------------------------------------------------------------


def test_no_caller_is_said_plainly_and_never_as_proof():
    found = _find({"src/copy.cpp": COPY}, [])
    assert not found.blocks
    assert found.notes == (f"callers: copy_name: {NO_CALLER}",)
    assert "calls through pointers, tables or message registration may be missing" in NO_CALLER


def test_an_unfinished_lookup_says_that_there_may_be_more(monkeypatch):
    graph = [GraphCall("on_login", "src/login.cpp", "b" * 64, 7, True, 0, None)], False
    assert "did not finish, so there may be more" in _find(graph=graph, monkeypatch=monkeypatch).notes[0]
    assert "did not finish" in _find({"src/copy.cpp": COPY}, graph=([], False), monkeypatch=monkeypatch).notes[0]


def test_without_recorded_calls_the_name_is_searched_and_a_place_that_registers_the_function_is_shown():
    table = ["static const Handler g_handlers[] = {", "    { MSG_NAME, copy_name },", "};"]
    found = _find({"src/copy.cpp": COPY, "src/table.cpp": table})
    [block] = found.blocks
    assert block.registration and not block.established and not block.analysed and (block.path, block.line) == ("src/table.cpp", 2)
    assert "no call of it is shown" in found.notes[0]
    assert all(not block.established and "by name" in block.how for block in _find().blocks) and _find().blocks


def test_a_line_outside_functions_is_named():
    found = _find({"src/copy.cpp": ["int g_size = 4;", "", "", *COPY]}, [], line=1)
    assert not found.blocks and "not looked up for line 1 of src/copy.cpp" in found.notes[0]


def test_credentials_are_hidden_in_what_is_shown():
    secret = "correct-horse-battery-staple-9471"
    files = {**FILES, "src/login.cpp": [*CHECKED[:2], f'    password = "{secret}";', *CHECKED[2:]]}
    found = _find(files, [_call("src/login.cpp", 8, "on_login", (1, 9))])
    assert _names(found) == ["on_login"] and secret not in repr(found)


# -- the view ----------------------------------------------------------------------------------------------


class _ViewCore(_FakeCore):
    SOURCE = ["int parse(Reader &reader) {", "  return table[reader.Length()];", "}"]


LIMITS = ViewLimits(48 * 1024, 160, 6)
ROOM = replace(LIMITS, max_caller_bytes=8_192)
VIEW_FILES = {"src/a.cpp": _ViewCore.SOURCE, "src/reader.cpp": ["int Reader::Length()", "{", "    return m_size;", "}"],
              "src/crypto_login.cpp": ["void on_login(Reader &reader)", "{", "    parse(reader);", "}"]}
KNOWN = [_call("src/crypto_login.cpp", 3, "on_login", (1, 4))]


def _package(**more):
    lead = {"observation_id": _ViewCore.LEAD, "lead_family": "source_sast", "scanner": "s", "rule_id": "r",
            "reported_severity": "high", "rule_cwe": [], "weaknesses": []}
    return {"kind": "finding_lead", "lane": "lead", "lead_family": "source_sast", "scope": {"partition_key": "lead/x"},
            "lead_menu": [lead], "context": [], "coverage_gaps": [], "proof_obligations": [], "retrieval": {"entity_ids": []},
            "neighborhood": {"function": {"symbol": "asr:symbol:" + "c" * 64, "name": "parse", "path": "src/a.cpp",
                                          "start_line": 1, "file_sha256": "1" * 64, "basis": "enclosing_fact_on_line"}},
            **more}


def _view(limits=ROOM, known=KNOWN, package=None, files=VIEW_FILES, callers=True, **options):
    reader = SourceReads(_core(files), job_id="job")
    return build_view(package or _package(), _ViewCore(), limits, setup=setup_functions(reader),
                      callers=view_callers(reader, lambda *_f: Known(tuple(known), 0, None)) if callers else None, **options)


def _json(view):
    return json.dumps(view.document, sort_keys=True, ensure_ascii=False)


def _callers_of(view):
    return [row for row in view.document["source"] if row["role"].startswith("caller:")]


def test_a_view_without_callers_is_byte_for_byte_the_one_from_before_and_another_rule_names_the_one_with_them():
    # The hash is that of the same view at the commit before callers were added.
    before = _view(LIMITS, callers=False)
    assert before.view_sha256 == VIEW_BEFORE and before.document["rule"] == VIEW_RULE
    assert _json(_view(LIMITS)) == _json(before) == _json(_view(ROOM, callers=False))
    assert _view().document["rule"] == CALLERS_VIEW_RULE != VIEW_RULE


def test_a_view_with_callers_adds_rows_and_gaps_and_moves_nothing_else():
    limits = replace(ROOM, max_setup_bytes=4_096)
    without, view = _view(replace(limits, max_caller_bytes=0)), _view(limits)
    [row] = _callers_of(view)
    old, new = without.document, view.document
    assert new["source"] == [*old["source"], row] and old["source"][-1]["role"] == "called:Reader::Length"
    count = len(old["material_gaps"])
    assert new["material_gaps"][:count] == old["material_gaps"] and len(new["material_gaps"]) == count + 1
    assert {key for key in new if new[key] != old[key]} == {"rule", "source", "material_gaps"}
    assert (row["role"], row["path"], row["lines"], row["file_sha256"]) == (
        "caller:on_login", "src/crypto_login.cpp", "1-4", "b" * 64)
    assert row["calls"] == {"function": "parse", "line": 3, "how": "a direct call in the analysed build", "established": True,
                            "registration": False, "in_analysed_build": True}


def test_a_reviewer_may_cite_the_lines_of_a_caller():
    view = _view()
    [row] = _callers_of(view)
    assert view.labels[row["label"]] == row["ref"] == view.document["source"][0]["ref"]
    assert row["path"] in view.locator_paths and row["path"] not in _view(LIMITS).locator_paths


def test_the_literal_of_a_secret_lead_is_hidden_in_the_lines_of_a_caller(monkeypatch):
    monkeypatch.setattr(package_view._Builder, "_line", lambda _self, path, number, line: f"{number}| {path} hidden")
    [row] = _callers_of(_view())
    assert row["text"] == [f"{number}| src/crypto_login.cpp hidden" for number in range(1, 5)]


def test_a_hunt_never_has_callers():
    hunt = _package(kind="hunt", lane="hunt")
    assert _json(_view(package=hunt)) == _json(_view(LIMITS, package=hunt, callers=False))
    assert _view(scanner_blind=True).document["rule"] == VIEW_RULE


def test_callers_go_first_when_the_view_is_full_and_take_nothing_from_the_rest():
    limits = replace(ROOM, max_setup_bytes=4_096)
    without = _view(replace(limits, max_caller_bytes=0))
    size = len(_json(without).encode())
    full = _view(replace(limits, max_bytes=size + 150))
    assert not _callers_of(full) and full.document["source"] == without.document["source"]
    assert full.document["omitted"] == without.document["omitted"]
    [note] = [row["text"] for row in full.document["material_gaps"] if row["text"].startswith("callers: ")]
    assert note == "callers: 1 or more exist and are not shown, because the view is full"
    assert "src/crypto_login.cpp" not in full.locator_paths
    none = _view(replace(limits, max_bytes=size + 150), known=[], files={key: VIEW_FILES[key] for key in
                                                                        ("src/a.cpp", "src/reader.cpp")})
    assert none.document["source"] == without.document["source"]
    assert [row["text"] for row in none.document["material_gaps"] if row["text"].startswith("callers: ")] == [
        package_view.CALLERS_NOT_SAID]


# -- where the view is used --------------------------------------------------------------------------------


def _context(packages, gate=None):
    return SimpleNamespace(_lock=Lock(), _views={}, core=_core(VIEW_FILES), issue_gate=gate, settings=SimpleNamespace(
        packages=packages, lanes=SimpleNamespace(hunt_scanner_blind=False)))


@pytest.mark.parametrize(("room", "lane", "asked"), [(0, Lane.LEAD, False), (4_096, Lane.LEAD, True), (4_096, Lane.HUNT, False)])
def test_only_a_lead_with_the_setting_on_asks_for_callers(monkeypatch, default_settings, room, lane, asked):
    seen = {}
    monkeypatch.setattr(teams, "build_view", lambda *_view, **given: seen.update(given) or SimpleNamespace())
    context = _context(replace(default_settings.packages, max_view_caller_bytes=room), SimpleNamespace(known_callers="stores"))
    teams.ReviewContext.package_view(context, SimpleNamespace(lane=lane, package_id="p", document={}))
    assert (seen["callers"] is not None) is asked and (not asked or seen["callers"]._known == "stores")


@pytest.fixture(scope="module")
def default_settings():
    return parse_inference_review_settings(
        toml_document(ROOT / "appsec-review.toml")["jobs"]["job_inference_security_review"]["settings"])


def test_the_settings_are_off_and_only_count_for_the_identity_of_a_review_that_uses_them(default_settings):
    packages = default_settings.packages
    assert packages.max_view_caller_bytes == 0 == ViewLimits.from_settings(packages).max_caller_bytes

    def identity(**changed):
        return semantic_settings_sha256(replace(default_settings, packages=replace(packages, **changed)))
    assert identity(max_view_callers=3, max_view_caller_lines=9) == identity()
    assert len({identity(), identity(max_view_caller_bytes=4_096), identity(max_view_caller_bytes=4_096, max_view_callers=3)}) == 3


# -- the two views to compare ------------------------------------------------------------------------------


def _files_of(folder):
    return {str(path.relative_to(folder)): (path.stat().st_mtime_ns, path.stat().st_size) for path in folder.rglob("*")}


def test_the_two_views_of_a_stored_package_are_built_without_writing_into_the_run(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location("compare_view_callers", ROOT / "scripts/compare-view-callers.py")
    tool = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(tool)
    fixture = build_accepted_index_set(tmp_path)
    assembly = assemble_packages(accept_manifest(fixture.run_root), PackageSettings(lead_cluster_lines=0))
    stored = tmp_path / "stored/packages"
    stored.mkdir(parents=True)
    leads = [item for item in assembly.packages if item.kind == "finding_lead"]
    hunt = next(item for item in assembly.packages if item.kind == "hunt")
    for name, item in (("lead", next(item for item in leads if fixture.ids["sast_critical"] in item.lead_ids)), ("hunt", hunt)):
        (stored / f"{name}.json").write_text(json.dumps({key: value for key, value in item.document().items()
                                                         if name == "lead" or key != "unit_context"}))
    before, out = _files_of(fixture.runs_dir), tmp_path / "out"
    options = ["--runs-dir", str(fixture.runs_dir), "--run-id", fixture.run_id, "--package", str(stored)]
    assert tool.main([*options, "--out", str(out)]) == 0
    assert _files_of(fixture.runs_dir) == before
    with pytest.raises(SystemExit):
        tool.main([*options, "--out", str(fixture.run_root / "out")])
    summary = json.loads((out / "summary.json").read_text())
    assert [*summary["packages"]] == ["lead"] and [*summary["skipped"]] == ["hunt"]
    [result] = summary["packages"].values()
    assert result["bytes_added"] > 0 and not result["sections_changed_by_callers"] and result["said_about_callers"]
    without, with_callers = (json.loads((out / f"lead.{name}.json").read_text()) for name in ("without", "with"))
    assert (without["rule"], with_callers["rule"]) == (VIEW_RULE, CALLERS_VIEW_RULE)
    core = RetrievalCore(fixture.runs_dir, fixture.run_id)
    assert without == build_view(json.loads((stored / "lead.json").read_text()), core, tool.configured_limits(
        ROOT / "appsec-review.toml"), setup=setup_functions(SourceReads(core, job_id="job"))).document
