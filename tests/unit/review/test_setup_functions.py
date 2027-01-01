"""The functions that prepare the data at a reported line (setup_functions), and the looks and views that show them."""
import pytest

from appsec_review.retrieval.cpg_callers import GraphCallSite, indirect_call
from appsec_review.review import setup_functions as module
from appsec_review.review.lead_first_check_sources import AcceptedLookSources
from appsec_review.review.lead_triage_settings import FirstCheckSettings
from appsec_review.review.package_view import ViewLimits, build_view
from appsec_review.review.reach_judgment_sources import AcceptedFunctionSources
from appsec_review.review.setup_functions import SetupCode, setup_functions
from appsec_review.review.source_reads import SourceReads
from tests.review.test_package_view import _FakeCore
from tests.unit.review.test_lead_first_check import _lead
from tests.unit.review.test_verifier_source import Core

USE = ["void on_packet(Reader &reader, char *out)", "{", "    int size = reader.Length();", "    log_it(1);",
       "    memcpy(out, reader.Data(), size);", "}"]
AT = 5


def _core(files, sites=(), monkeypatch=None):
    files = {path: list(lines) for path, lines in files.items()}
    symbols = [(name, path, number) for path, lines in files.items() for number, text in enumerate(lines, 1)
               if (name := _defined(lines, number, text))]
    core = Core({path: "\n".join(lines) + "\n" for path, lines in files.items()}, symbols)
    core.warm_shard_digests = core.prepare_graph_lookup = lambda: None
    if sites:
        core.indexes = ()
        core.run_read = lambda _read, *_asked: (list(sites), True)
        monkeypatch.setattr(module, "alternate_cpg_shards", lambda _core: ("shard",))
    return core


def _defined(lines, number, text):
    """The name of the function whose head this line is: a head in column 0 or an inline method."""
    if text.startswith(("#", "{", "}", "class")) or "(" not in text or text.rstrip().endswith(";"):
        return None
    opens = "{" in text or number < len(lines) and lines[number].strip() == "{"
    return text.split("(")[0].split()[-1].split("::")[-1].lstrip("*&") if opens and not text.startswith("    ") else None


def _find(files, *, line=AT, sites=(), monkeypatch=None, max_bytes=8_192, max_lines=80, **options) -> SetupCode:
    reader = SourceReads(_core(files, sites, monkeypatch), job_id="job")
    return setup_functions(reader).find("src/net.cpp", line, max_bytes=max_bytes, max_lines=max_lines, **options)


def _site(name, path, start, *, at, rank=0, reason=None, lines=1):
    return GraphCallSite(at, name, path, "b" * 64, start, start + lines - 1, rank, reason)


READER = ["int Reader::Length()", "{", "    return m_size;", "}"]
OTHER = ["int Writer::Length()", "{", "    return 7;", "}"]
LOG = ["void log_it(int code)", "{", "    sink = code;", "}"]


def _names(found):
    return [block.name.split("(")[0] for block in found.blocks]


def test_the_receivers_type_decides_and_what_gives_a_used_value_comes_first():
    found = _find({"src/net.cpp": USE, "src/reader.cpp": READER, "src/writer.cpp": OTHER, "src/log.cpp": LOG})
    assert _names(found) == ["Reader::Length", "log_it"]
    [length, _log] = found.blocks
    assert (length.path, length.first, length.last, length.called_at) == ("src/reader.cpp", 1, 4, 3)
    assert length.lines[2] == "3|     return m_size;" and length.doubt
    assert _names(_find({"src/net.cpp": USE, "src/reader.cpp": READER, "src/log.cpp": LOG}, related_only=True)) == [
        "Reader::Length"]


@pytest.mark.parametrize("receiver", ["Unknown &reader", "auto &reader"])
def test_a_name_with_several_definitions_is_never_guessed_but_named(receiver):
    found = _find({"src/net.cpp": [USE[0].replace("Reader &reader", receiver), *USE[1:]],
                   "src/reader.cpp": READER, "src/writer.cpp": OTHER})
    assert found.blocks == ()
    [note] = [gap for gap in found.gaps if gap.startswith("Length ")]
    assert "not resolved" in note and "src/reader.cpp:1" in note and "src/writer.cpp:1" in note


def test_two_calls_of_one_name_on_a_line_are_resolved_by_what_each_is_called_on(monkeypatch):
    use = ["void draw(Panel &panel, char *out)", "{", "    Sprite *sprite = panel.GetSprite()->Get(1).GetSprite();",
           "    copy(out, sprite);", "}"]
    files = {"src/net.cpp": use, "src/panel.cpp": ["Sprite *Panel::GetSprite()", "{", "    return m_sprite;", "}"],
             "src/sprite.cpp": ["Value Sprite::Get(int at)", "{", "    return m_values[at];", "}"],
             "src/value.cpp": ["Sprite *Value::GetSprite()", "{", "    return m_object;", "}"]}
    expected = ["Panel::GetSprite", "Sprite::Get", "Value::GetSprite"]
    assert sorted(_names(_find(files, line=4))) == expected
    sites = [_site(name, path, 1, at=3, lines=4, rank=2) for name, path in (
        ("Panel::GetSprite", "src/panel.cpp"), ("Sprite::Get", "src/sprite.cpp"), ("Value::GetSprite", "src/value.cpp"))]
    assert sorted(_names(_find(files, line=4, sites=sites, monkeypatch=monkeypatch))) == expected


def test_a_class_name_that_another_build_uses_for_another_type_is_not_resolved():
    header = ["#if SMALL", "typedef Writer Reader;", "#else", "class Reader {", "};", "#endif"]
    found = _find({"src/net.cpp": USE, "src/reader.cpp": READER, "src/reader.h": header})
    assert found.blocks == () and any("the build decides which type Reader is" in gap for gap in found.gaps)


def test_overloads_are_told_apart_by_their_arguments_or_not_at_all():
    caller = ["void copy(char *out, const char *in)", "{", "    int size = measure(in, 4);", "    memcpy(out, in, size);", "}"]
    one = ["int measure(const char *p)", "{", "    return 1;", "}"]
    two = ["int measure(const char *p, int n)", "{", "    return n;", "}"]
    found = _find({"src/net.cpp": [*caller, *one, *two]}, line=4)
    assert [block.first for block in found.blocks] == [10]
    found = _find({"src/net.cpp": caller, "src/one.cpp": two, "src/two.cpp": [*two[:2], "    return -n;", "}"]}, line=4)
    assert found.blocks == () and any("measure" in gap and "not resolved" in gap for gap in found.gaps)


def test_the_code_graph_decides_before_the_text_and_an_indirect_call_shows_every_target_as_a_possibility(monkeypatch):
    files = {"src/net.cpp": USE, "src/reader.cpp": READER, "src/writer.cpp": OTHER}
    found = _find(files, sites=[_site("Writer::Length", "src/writer.cpp", 1, at=3, lines=4)], monkeypatch=monkeypatch)
    assert _names(found)[:1] == ["Writer::Length"] and found.blocks[0].how == "the code graph establishes this call"
    reason = indirect_call(2)[1]
    found = _find(files, monkeypatch=monkeypatch, sites=[
        _site("Reader::Length", "src/reader.cpp", 1, at=3, rank=1, reason=reason, lines=4),
        _site("Writer::Length", "src/writer.cpp", 1, at=3, rank=1, reason=reason, lines=4)])
    assert sorted(_names(found)) == ["Reader::Length", "Writer::Length"]
    assert all("one of 2 functions" in block.doubt for block in found.blocks)


def test_a_thin_wrapper_is_followed_one_step():
    wrapper = ["int Reader::Length()", "{", "    return StoredLength(this);", "}"]
    stored = ["int StoredLength(Reader *reader)", "{", "    return deeper(reader);", "}"]
    deeper = ["int deeper(Reader *reader)", "{", "    return 3;", "}"]
    found = _find({"src/net.cpp": USE, "src/reader.cpp": wrapper, "src/stored.cpp": stored, "src/deeper.cpp": deeper})
    assert _names(found) == ["Reader::Length", "StoredLength"]
    assert "called by Length" in found.blocks[1].why and found.blocks[1].called_at == 3


def test_a_macro_with_several_definitions_is_shown_with_all_of_them():
    caller = ["void store(int *all, int at)", "{", "    CHECK_RANGE(at);", "    all[at] = 1;", "}"]
    header = ["#ifdef DEBUG_BUILD", "#define CHECK_RANGE(n) check_range(n)", "#else", "#define CHECK_RANGE(n)", "#endif"]
    check = ["void check_range(int n)", "{", "    if (n > 9) stop();", "}"]
    core_files = {"src/net.cpp": caller, "src/check.h": header, "src/check.cpp": check}
    found = _find(core_files, line=4)
    macros = [block for block in found.blocks if block.path == "src/check.h"]
    assert [block.first for block in macros] == [2, 4]
    assert all("one of 2 definitions of this macro" in block.how for block in macros)
    assert "src/check.cpp" in [block.path for block in found.blocks]


def test_what_does_not_fit_is_cut_or_left_out_and_said():
    long = ["int Reader::Length()", "{", *(f"    m_size += {number};" for number in range(300)), "    return m_size;", "}"]
    files = {"src/net.cpp": USE, "src/reader.cpp": long, "src/log.cpp": LOG}
    found = _find(files, max_lines=20)
    assert len(found.blocks[0].lines) <= 21 and found.blocks[0].partial and any("Length" in gap for gap in found.gaps)
    found = _find(files, max_bytes=500)
    assert sum(block.size for block in found.blocks) <= 500 and any("Length" in gap or "log_it" in gap for gap in found.gaps)
    assert _find(files, max_bytes=0) == SetupCode()


def test_credentials_are_hidden_in_what_is_shown():
    secret = "correct-horse-battery-staple-9471"
    found = _find({"src/net.cpp": USE, "src/reader.cpp": [
        *READER[:2], f'    password = "{secret}";', *READER[2:]]})
    assert _names(found) == ["Reader::Length"] and secret not in repr(found)


def _first_look(files, kind=AcceptedLookSources, **options):
    return kind(_core(files), job_id="job", **options).first_look(
        _lead("source_file:src/net.cpp", path="src/net.cpp", line=AT))


def test_the_first_look_has_the_setup_function_and_says_how_it_belongs_to_the_line():
    files = {"src/net.cpp": USE, "src/reader.cpp": READER, "src/writer.cpp": OTHER}
    look = _first_look(files, settings=FirstCheckSettings(True, max_setup_bytes=2_048))
    assert [block.name for block in look.blocks if block.kind == "callee"] == ["Reader::Length"]
    [row] = look.called_before
    assert "3" in str(row) and "Reader::Length" in str(row)


def test_sources_without_the_setting_and_those_of_the_review_club_are_as_they_were():
    files = {"src/net.cpp": USE, "src/reader.cpp": READER}
    for look in (_first_look(files, settings=FirstCheckSettings(True)), _first_look(files, AcceptedFunctionSources)):
        assert look.blocks and not look.called_before and all(block.kind != "callee" for block in look.blocks)


class _ViewCore(_FakeCore):
    SOURCE = ["int parse(Reader &reader) {", "  return table[reader.Length()] + other.Length();", "}"]


@pytest.mark.parametrize("room", [0, 4_096])
def test_a_lead_view_shows_the_called_function_as_source_and_what_is_not_resolved_as_a_gap(room):
    lead = {"observation_id": _ViewCore.LEAD, "lead_family": "source_sast", "scanner": "s", "rule_id": "r",
            "reported_severity": "high", "rule_cwe": [], "weaknesses": []}
    package = {"kind": "finding_lead", "lane": "lead", "lead_family": "source_sast", "scope": {"partition_key": "lead/x"},
               "lead_menu": [lead], "context": [], "coverage_gaps": [], "proof_obligations": [],
               "retrieval": {"entity_ids": []},
               "neighborhood": {"function": {"symbol": "asr:symbol:" + "c" * 64, "name": "parse", "path": "src/a.cpp",
                                             "start_line": 1, "file_sha256": "1" * 64, "basis": "enclosing_fact_on_line"}}}
    reader = SourceReads(_core({"src/a.cpp": _ViewCore.SOURCE, "src/reader.cpp": READER, "src/writer.cpp": OTHER}), job_id="job")
    view = build_view(package, _ViewCore(), ViewLimits(48 * 1024, 160, 6, max_setup_bytes=room),
                      setup=setup_functions(reader)).document
    rows = {row["role"]: row for row in view["source"]}
    gaps = [gap["text"] for gap in view["material_gaps"] if gap["text"].startswith("called functions")]
    if not room:
        assert [*rows] == ["function"] and not gaps
        return
    row = rows["called:Reader::Length"]
    assert (row["path"], row["lines"], row["ref"], row["called"]["line"]) == ("src/reader.cpp", "1-4", rows["function"]["ref"], 2)
    assert row["called"]["why"] and row["called"]["resolved"] and row["label"] in {item["label"] for item in view["source"]}
    assert any("Length (line 2) is not resolved" in gap and "src/writer.cpp:1" in gap for gap in gaps)


def test_a_name_is_looked_up_once_and_debug_symbols_are_left_out_of_it():
    files = {"src/net.cpp": ["int fill(Box &box);", *USE], "src/a.cpp": READER}
    reader = SourceReads(_core(files), job_id="job")
    asked, find = [], reader.core.find
    reader.core.find = lambda **options: asked.append(options) or find(**options)
    finder = setup_functions(reader)
    first = finder._indexed("Length")
    asked_once = list(asked)
    assert [(item.file.path, item.first, item.last) for item in first] == [("src/a.cpp", 1, 4)]
    assert finder._indexed("Length") == first and asked == asked_once
    assert {item["indexes"] for item in asked_once if "name" in item} == {("analysis", "graph")}


def test_a_name_whose_lookup_ran_out_of_time_is_looked_up_again():
    reader = SourceReads(_core({"src/a.cpp": READER}), job_id="job")
    finder, indexed, asked = setup_functions(reader), reader.indexed, []

    def late_once(name):
        asked.append(name)
        reader._late.count = 1
        return indexed(name)

    reader.indexed = late_once
    for _ in range(3):
        finder._indexed("Length")
    assert asked == ["Length", "Length"]
