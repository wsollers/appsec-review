"""Where the values of a claim come from and what checks them outside the claimed code (value_checks)."""
from __future__ import annotations

import errno
import json
from types import SimpleNamespace

import pytest

from appsec_review.jobs.job_inference_security_review import teams
from appsec_review.review import verifier_context
from appsec_review.review.asked_source import lines_shown, next_source
from appsec_review.review.models import Lane
from appsec_review.review.source_reads import SourceReads
from appsec_review.review.value_checks import CHECK, COMPARED, SECTION, SET, ValueChecks
from appsec_review.review.verifier_context import claim_context
from tests.unit.review.test_verifier_source import Core

IMAGE_H = """struct Image
{
    int m_Width;
    int m_Height;
    unsigned char *m_pPixels;
};
struct Window { int m_Width; };
"""
LOAD = """#include "image.h"
bool LoadImage(Image *pImage, Reader *pReader)
{
    int Width = pReader->ReadInt();
    if(Width <= 0 || Width > 4096)
        return false;
    pImage->m_Width = Width;
    return true;
}
"""
LOAD_HEAD = """#include "image.h"
bool LoadImage(Reader *pReader, Image *pImage)
{
    pImage->m_Width = pReader->ReadInt();
    pImage->m_Height = pReader->ReadInt();
"""
DRAW = """#include "image.h"
void DrawRow(Image *pImage, unsigned char *pOut)
{
    copy_bytes(pOut, pImage->m_pPixels, pImage->m_Width);
}
"""
FILES = {"src/image.h": IMAGE_H, "src/load.cpp": LOAD, "src/draw.cpp": DRAW}
SYMBOLS = [("LoadImage", "src/load.cpp", 2), ("DrawRow", "src/draw.cpp", 2)]


def context(files=None, symbols=(), *, at=("src/draw.cpp", 4, 4), also=(), room=64 * 1024, **options):
    core = Core({**FILES, **(files or {})}, [*SYMBOLS, *symbols])
    return claim_context(SourceReads(core, job_id="job"), core, places=[at, *also], indexes=("source", "graph"), room=room, **options)


def checks(files=None, symbols=(), **options) -> ValueChecks:
    return context(files, symbols, **options).checks


def at(found, kind=CHECK):
    return [spot.place for spot in found.spots if spot.kind == kind]


def required(found):
    return [spot.place for spot in found.required]


def test_the_check_of_the_function_that_fills_the_field_is_shown_and_marked_as_the_way_in():
    found = checks()
    assert required(found) == ["src/load.cpp:5", "src/load.cpp:7"] and at(found, SET) == ["src/load.cpp:7"]
    section = found.task_input()[SECTION]
    [row] = section["checks"]
    assert (row["in"], row["value"], row["where_the_value_comes_in"], row["source"]) == (
        "LoadImage", "Image::m_Width", True, "in this request")
    assert "Width > 4096" in row["code"] and found.unread() == ()


def test_every_given_place_is_searched_also_one_that_the_finder_did_not_name():
    files = {"src/frame.cpp": "void Frame(int Count)\n{\n    for(int i = 0; i < Count; i++)\n        Step(i);\n}\n"}
    finder = {"symbols": [("Frame", "src/frame.cpp", 1)], "at": ("src/frame.cpp", 3, 3)}
    assert "src/load.cpp:5" not in required(checks(files, **finder))
    both = context(files, **finder, also=[("src/draw.cpp", 4, 4)])
    assert "src/load.cpp:5" in required(both.checks) and both.checks.unread() == ()
    assert sorted(lines_shown(both.claimed)) == ["src/draw.cpp", "src/frame.cpp"]


def test_a_field_is_matched_by_its_type_and_never_by_its_name_alone():
    other = """#include "image.h"
bool Resize(Window *pWindow)
{
    if(pWindow->m_Width > 100)
        return false;
    return true;
}
bool Accept(const Image *pImage)
{
    if(pImage->m_Width > 100)
        return false;
    return true;
}
"""
    found = checks({"src/other.cpp": other}, [("Resize", "src/other.cpp", 2), ("Accept", "src/other.cpp", 8)])
    assert "src/other.cpp:10" in at(found) and "src/other.cpp:4" not in at(found)


def test_a_use_whose_type_is_not_known_is_said_and_keeps_the_ways_open():
    found = checks({"src/other.cpp": "void Set()\n{\n    Current()->m_Width = Next();\n}\n"}, [("Set", "src/other.cpp", 1)])
    assert any("the type is not known" in text and "src/other.cpp:3" in text for text in found.doubts())


def test_a_caller_that_rejects_a_bad_argument_first_is_a_check_where_the_value_comes_in():
    code = """void Put(char *pOut, const char *pIn, int Size)
{
    copy_bytes(pOut, pIn, Size);
}
void OnMessage(const char *pIn, int Size)
{
    char aBuf[64];
    if(Size > 64)
        return;
    Put(aBuf, pIn, Size);
}
"""
    found = checks({"src/net.cpp": code}, [("Put", "src/net.cpp", 1), ("OnMessage", "src/net.cpp", 5)], at=("src/net.cpp", 3, 3))
    assert required(found) == ["src/net.cpp:8"]
    assert any("OnMessage" in text for text in found.doubts())      # who calls it is not known


def test_a_field_that_a_constructor_sets_from_a_checked_argument_is_followed():
    code = """#include "image.h"
struct Row
{
    int m_Length;
    Row(int Length) : m_Length(Length) {}
};
void Clear(Row *pRow, char *pOut)
{
    memset(pOut, 0, pRow->m_Length);
}
void Make(int Length)
{
    if(Length > 16)
        return;
    Row row(Length);
}
"""
    found = checks({"src/row.cpp": code}, [("Row", "src/row.cpp", 5), ("Clear", "src/row.cpp", 7), ("Make", "src/row.cpp", 11)],
                   at=("src/row.cpp", 9, 9))
    assert "src/row.cpp:5" in at(found, SET) and "src/row.cpp:13" in at(found)


@pytest.mark.parametrize("condition,kind,deciding", [
    ("pImage->m_Width > 4096", CHECK, True),
    ("pImage->m_Width == 7", CHECK, False),             # which kind of object it is, no limit
])
def test_a_comparison_with_one_value_is_no_limit(condition, kind, deciding):
    load = LOAD.replace("int Width = pReader->ReadInt();", "pImage->m_Width = pReader->ReadInt();").replace(
        "Width <= 0 || Width > 4096", condition).replace("    pImage->m_Width = Width;\n", "")
    found = checks({"src/load.cpp": load})
    assert at(found, kind) == ["src/load.cpp:5"] and ("src/load.cpp:5" in required(found)) is deciding


def test_a_comparison_that_does_not_leave_is_listed_apart_and_decides_nothing():
    found = checks({"src/load.cpp": LOAD.replace("        return false;\n", "        log_it(Width);\n")})
    assert at(found) == [] and at(found, COMPARED) == ["src/load.cpp:5"]
    assert required(found) == ["src/load.cpp:7"]                        # where it is unpacked, no check


def test_what_does_not_fit_is_named_as_not_shown_and_counts_as_unread_until_someone_reads_it():
    found = checks(room=0)
    [row] = found.task_input()[SECTION]["checks"]
    assert row["at"] == "src/load.cpp:5" and row["source"].startswith("not shown")
    assert found.unread() == ("src/load.cpp:5 in LoadImage", "src/load.cpp:7 in LoadImage")
    assert found.unread({"src/load.cpp": {5}}) and not found.unread({"src/load.cpp": {5}}, {"src/load.cpp": {7}})


HANDLER = """#include <generated/message.h>
#include <vector>
void OnMessage(void *pRaw, char *pOut)
{
    CMove *pMove = (CMove *)pRaw;
    pOut[pMove->m_Slot] = 1;
}
"""
MESSAGE_H = "struct CMove\n{\n    int m_Slot;\n};\n"
UNPACKER = """#include "message.h"
void *UnpackMove(CMove *pData, Unpacker *pUnpacker)
{
    pData->m_Slot = pUnpacker->GetInt();
    if(pData->m_Slot < 0 || pData->m_Slot >= 64)
        return nullptr;
    return pData;
}
"""
GENERATED = "@generated/ab12/generated/"


@pytest.mark.parametrize("second", [{}, {"old/message.h": "struct CMove { int m_Slot; int m_Speed; };\n"}],
                         ids=["one-class", "two-classes-of-this-name"])
def test_the_generated_code_that_unpacks_the_value_is_shown_or_counts_as_unread(second):
    files = {"src/handler.cpp": HANDLER, GENERATED + "message.h": MESSAGE_H, GENERATED + "message.cpp": UNPACKER, **second}
    options = {"at": ("src/handler.cpp", 6, 6)}
    symbols = [("OnMessage", "src/handler.cpp", 3), ("UnpackMove", GENERATED + "message.cpp", 2)]
    found = checks(files, symbols, **options)
    assert GENERATED + "message.cpp:4" in required(found) and found.unread() == () and found.absent == ()
    [row] = [row for row in found.task_input()[SECTION]["checks"] if row["at"] == GENERATED + "message.cpp:5"]
    assert row["generated_code"] is True and "m_Slot >= 64" in row["code"]
    assert GENERATED + "message.cpp:4 in UnpackMove" in checks(files, symbols, room=0, **options).unread()


@pytest.mark.parametrize("files,named", [
    ({}, True),                                                             # the header that has the type is generated
    ({"src/handler.cpp": HANDLER.replace("generated/message.h", "library/message.h")}, False),
    ({"src/handler.cpp": HANDLER.replace("<generated/message.h>", '"common.h"'),
      "src/common.h": '#include "vendor/unrelated.h"\n'}, True),            # a missing header that has nothing to do with it
], ids=["generated", "a-library", "unrelated-and-one-include-away"])
def test_a_header_that_nobody_can_read_is_named_and_holds_nothing_back(files, named):
    found = checks({"src/handler.cpp": HANDLER, **files}, [("OnMessage", "src/handler.cpp", 3)], at=("src/handler.cpp", 6, 6))
    assert any("CMove::m_Slot" in text for text in found.task_input()[SECTION]["not_known"]) and found.doubts()
    assert found.unread() == () and found.due() == () and bool(found.gaps()) is named
    assert all("CMove::m_Slot" in text and ".h" in text for text in found.gaps())


GUARDED = """#include "image.h"
void DrawRow(Image *pImage, unsigned char *pOut)
{
    if(!IsValidWidth(pImage->m_Width))
        return;
    copy_bytes(pOut, pImage->m_pPixels, pImage->m_Width);
}
"""


@pytest.mark.parametrize("more,held_back", [
    ({}, True),
    ({"src/rules.cpp": "bool IsValidWidth(int Width)\n{\n    return Width < 64;\n}\n"}, False),
    ({"src/rules.h": "#define IsValidWidth(Width) ((Width) < 64)\n"}, False),
    ({"src/draw.cpp": GUARDED.replace("IsValidWidth(pImage->m_Width)", "IsReady(pImage->m_Width)")}, False),
    ({"src/draw.cpp": GUARDED.replace("pImage->m_Width))", "pImage->m_Height))")}, False),
], ids=["its-code-is-in-no-index", "a-function-in-the-source", "a-macro-in-the-source", "no-name-of-a-check", "another-value"])
def test_a_check_of_the_value_whose_code_is_in_no_index_holds_the_claim_back(more, held_back):
    found = checks({"src/draw.cpp": GUARDED, **more}, at=("src/draw.cpp", 6, 6))
    assert [("IsValidWidth" in text, "src/draw.cpp:4" in text) for text in found.unread()] == [(True, True)] * held_back
    assert found.hidden == found.unread() and set(found.hidden) <= set(found.open) and found.due() == ()


PUT = "void Put(char *pOut, const char *pIn, int Size)\n{\n    copy_bytes(pOut, pIn, Size);\n}\n"
CAREFUL = """void Careful{0}(Reader *pReader, char *pOut)
{{
    int Size = pReader->ReadInt();
    if(Size > 64)
        return;
    Put(pOut, pReader->Data(), Size);
}}
"""
OPEN = "void Open(Reader *pReader, char *pOut)\n{\n    int Size = pReader->ReadInt();\n    Put(pOut, pReader->Data(), Size);\n}\n"


@pytest.mark.parametrize("open_way", [True, False])
def test_what_other_callers_check_decides_nothing_once_a_value_gets_in_unchecked(open_way):
    files = {"src/put.cpp": PUT, **{f"src/careful{at}.cpp": CAREFUL.format(at) for at in range(35)},
             **({"src/open.cpp": OPEN} if open_way else {})}
    symbols = [("Put", "src/put.cpp", 1), *((f"Careful{at}", f"src/careful{at}.cpp", 1) for at in range(35)),
               *([("Open", "src/open.cpp", 1)] if open_way else [])]
    found = checks(files, symbols, at=("src/put.cpp", 3, 3))
    assert any(place.startswith("src/careful") for place in at(found))
    assert bool(required(found)) is not open_way and (not open_way or found.unread() == ())


def test_a_deciding_place_without_room_is_handed_over_in_the_next_round_and_holds_nothing_back_after_that():
    first = context(room=0)
    owed = first.checks.due({})
    assert [path for path, _first, _last in owed] == ["src/load.cpp"] and first.checks.unread()
    core = Core(FILES, SYMBOLS)

    def second(room, asked=()):
        source = next_source(SourceReads(core, job_id="job"), [asked], [{}], given={}, read=[{}], near=[], indexes=("source",),
                             room=room, due=owed)
        return source, first.with_source(source).checks

    source, found = second(20_000)
    assert source.owed and not source.new and {5, 7} <= lines_shown(source.rows)["src/load.cpp"]
    assert found.unread() == found.gaps() == ()
    source, found = second(500)
    assert not source.owed and any("src/load.cpp" in note for note in source.notes)
    assert found.unread() == () and found.gaps() == ("src/load.cpp:5 in LoadImage", "src/load.cpp:7 in LoadImage")


def test_the_next_look_of_a_lane_gets_the_deciding_place_that_the_first_one_had_no_room_for(monkeypatch, tmp_path):
    core = Core(FILES, SYMBOLS)
    room = SimpleNamespace(max_input_tokens=0)
    monkeypatch.setattr(teams, "source_reads", lambda *_args, **_options: SourceReads(core, job_id="job"))
    monkeypatch.setattr(teams, "_verifier_profiles", lambda *_args, **_options: [room])
    ctx = SimpleNamespace(core=core, index_names=("source",), issue_gate=None,
                          location=lambda _entity: {"path": "src/draw.cpp", "start_line": 4, "end_line": 4})
    claim = SimpleNamespace(affected_entities=("sink",), preconditions=(), statement="copy")
    work, view = SimpleNamespace(lane=Lane.HUNT), SimpleNamespace(document={"source": []})
    first = teams._verifier_source(ctx, work, claim, view)
    assert first.context.checks.unread()
    room.max_input_tokens = 20_000
    receipt = tmp_path / "attempt-1.json"
    receipt.write_text(json.dumps({"turns": [], "compact_result": {}}))
    cell = SimpleNamespace(outcome=SimpleNamespace(receipt_paths=(receipt,), result={}))
    second = teams._verifier_source(ctx, work, claim, view, before=first, asked=[cell])
    assert {5, 7} <= lines_shown(second.context.rows)["src/load.cpp"] and second.context.checks.unread() == ()


@pytest.mark.parametrize("room", [64 * 1024, 80_000])
def test_the_source_of_checks_leaves_room_for_what_the_verifiers_ask_for(room):
    long = "".join(f"    Step({number}, pReader->Name(), \"a line of a long function\");\n" for number in range(120))
    files, symbols = {}, []
    for number in range(30):
        path = f"src/load{number}.cpp"
        files[path] = LOAD.replace("LoadImage", f"Load{number}").replace("    return true;\n", long + "    return true;\n")
        symbols.append((f"Load{number}", path, 2))
    held = context(files, symbols, room=room)
    assert room - held.kept_bytes >= 25_000 and held.kept_bytes - len(json.dumps(held.claimed)) <= room // 4 + 500
    assert len(held.check_rows) >= 3
    left_out = [spot.place for spot in held.checks.required if spot.place not in held.checks.shown]
    assert left_out and set(left_out) == {text.partition(" ")[0] for text in held.checks.unread()}
    named = json.dumps(held.checks.task_input())
    assert all(place.partition(":")[0] in named for place in left_out)


def test_a_class_is_found_under_the_name_that_a_typedef_gives_it():
    draw = DRAW.replace("Image *pImage", "Picture *pImage")
    found = checks({"src/draw.cpp": draw, "src/picture.h": "typedef Image Picture;\n"})
    assert "src/load.cpp:5" in required(found) and found.absent == ()


def test_a_claim_about_a_whole_file_looks_where_its_statement_points_and_never_repeats_the_statement():
    held = context(at=("src/draw.cpp", 1, 5), aims=("DrawRow copies m_Width bytes, a secret remark of the finder",))
    assert required(held.checks) == ["src/load.cpp:5", "src/load.cpp:7"]
    assert "secret remark" not in json.dumps(held.task_input({}))


@pytest.mark.parametrize("text", [
    "", "(((((", "}}}} else ) ] >", "void DrawRow(", "struct Image { struct Image {", "if(m_Width > ", "\x00\ufffd \u2028",
    "#define X(a) a##\n" + "(" * 3_000 + "m_Width" + ")" * 3_000, "void f() { " + "p->" * 2_000 + "m_Width = 1; }",
    "struct Image : Image { Image m_Width; Image operator<(Image); };",
])
@pytest.mark.parametrize("path", ["src/other.cpp", "src/draw.cpp"])
def test_strange_text_never_stops_the_search(text, path):
    found = checks({path: DRAW + text}, [("odd", path, 6)])
    json.dumps(found.task_input())
    assert "src/load.cpp:5" in at(found)


def test_other_languages_have_no_section():
    held = context({"app/draw.py": "def draw(image):\n    copy(image.width)\n"}, [("draw", "app/draw.py", 1)], at=("app/draw.py", 2, 2))
    assert held.checks.notice.endswith("app/draw.py") and held.checks == ValueChecks(notice=held.checks.notice)
    assert held.task_input({})[SECTION] == {"not_available": held.checks.notice}
    assert held.checks.doubts() == () and held.checks.unread() == ()


@pytest.mark.parametrize("fault", [MemoryError(), OSError(errno.EIO, "input/output error"), KeyError("a fault of ours")])
def test_faults_of_the_machine_and_of_our_own_code_get_out(monkeypatch, fault):
    def broken(*_args, **_options):
        raise fault
    monkeypatch.setattr(verifier_context, "find_checks", broken)
    with pytest.raises(type(fault)):
        context()


def loader(body: str, *, before: str = "", numbers: bool = False):
    """The checks when one more function, whose text is given, does something to an ``Image``, which may have no pointer."""
    code = f'#include "image.h"\n{before}void Fill(Reader *pReader, Image *pOut)\n{{\n{body}\n}}\n'
    header = IMAGE_H.replace("unsigned char *m_pPixels", "unsigned char m_pPixels[64]") if numbers else IMAGE_H
    return checks({"src/fill.cpp": code, "src/image.h": header}, [("Fill", "src/fill.cpp", 2 + before.count("\n"))])


def places_in(found, path="src/fill.cpp"):
    return [(spot.kind, spot.line, spot.how) for spot in found.spots if spot.path == path]


def test_a_comparison_of_another_field_of_the_same_object_is_not_a_check_of_the_value():
    code = """#include "image.h"
struct Point { float x; float y; int Count; };
void Put(Image *pImage, const Point *pPoint)
{
    if(pPoint->x > 4.0f)
        return;
    if(pPoint->Count > 9)
        return;
    pImage->m_Width = pPoint->Count;
}
"""
    found = checks({"src/put.cpp": code}, [("Put", "src/put.cpp", 3)])
    assert "src/put.cpp:7" in required(found) and "src/put.cpp:5" not in required(found)


def test_one_value_with_many_checks_does_not_take_the_room_from_the_checks_of_the_others():
    files = {"src/draw.cpp": DRAW.replace("pImage->m_Width)", "pImage->m_Width * pImage->m_Height)")}
    files |= {f"src/a{number}.cpp": LOAD.replace("LoadImage", f"Shrink{number}") for number in range(12)}
    files["src/load.cpp"] = LOAD.replace("Width > 4096)", "Width > 4096 || pImage->m_Height > 4096)").replace(
        "    return true;", "    pImage->m_Height = 1;\n    return true;")
    found = checks(files, [(f"Shrink{number}", f"src/a{number}.cpp", 2) for number in range(12)], room=40_000)
    assert required(found)[0] == "src/load.cpp:5" and "src/load.cpp:5" in found.shown
    assert any(place.startswith("src/a") for place in found.unread())


@pytest.mark.parametrize("before", ["", "    if (!pReader->Ok())\n    {\n        return false;\n    }\n", "    { Log(1); }\n"])
def test_a_value_calculated_after_a_block_is_followed_to_its_check(before):
    load = LOAD_HEAD + before + """    const size_t Count = (size_t)pImage->m_Width * pImage->m_Height;
    Later([Count](void *pData, size_t Size) {
        const size_t Saved = Size / 4;
        if (Saved < Count)
        {
            return false;
        }
        return true;
    });
    return true;
}
"""
    found = checks({"src/load.cpp": load})
    line = load[:load.index("if (Saved")].count("\n") + 1
    assert f"src/load.cpp:{line}" in at(found)


HEAD_H = "struct Head\n{\n    int m_Cols;\n    int m_Rows;\n" + "".join(f"    int m_Name{number};\n" for number in range(20)) + "};\n"
PARSE_HEAD = """#include "head.h"
bool Open(const void *pData, size_t Size)
{
    const Head *pHead = (const Head *)pData;
    if((size_t)pHead->m_Cols * pHead->m_Rows > Size - 64)
        return false;
    return true;
}
"""


def test_the_size_of_a_copy_is_followed_before_the_many_offsets_of_names_around_it():
    names = "".join(f"    copy_text(pOut, Text(pHead->m_Name{number}));\n" for number in range(20))
    code = f'#include "head.h"\nvoid Use(const Head *pHead, char *pOut)\n{{\n{names}    copy_bytes(pOut, Rows(), pHead->m_Cols * pHead->m_Rows);\n}}\n'
    found = checks({"src/head.h": HEAD_H, "src/open.cpp": PARSE_HEAD, "src/use.cpp": code},
                   [("Open", "src/open.cpp", 2), ("Use", "src/use.cpp", 2)], at=("src/use.cpp", 2, 25))
    assert found.values[:2] == ("Head::m_Cols", "Head::m_Rows") and "src/open.cpp:5" in required(found)
    assert any("not followed" in text and "Head::m_Name19" in text for text in found.doubts())


def test_a_size_that_an_object_got_from_the_file_is_followed_back_before_the_names_in_the_same_function():
    names = "".join(f"    copy_text(pOut, Text(pHead->m_Name{number}));\n" for number in range(20))
    code = f'''#include "head.h"
struct Grid
{{
    int m_Cells;
    Grid(int Cells) : m_Cells(Cells) {{}}
}};
void Use(const Head *pHead, char *pOut)
{{
{names}    Grid *pGrid = new Grid(pHead->m_Cols);
    copy_bytes(pOut, Rows(), pGrid->m_Cells * 4);
}}
'''
    found = checks({"src/head.h": HEAD_H, "src/open.cpp": PARSE_HEAD, "src/use.cpp": code},
                   [("Open", "src/open.cpp", 2), ("Use", "src/use.cpp", 7)], at=("src/use.cpp", 7, 32))
    assert "Head::m_Cols" in found.values and "src/open.cpp:5" in required(found)


def test_a_calculated_size_is_followed_before_the_many_sizes_that_are_used_as_they_are():
    names = "".join(f"    copy_bytes(pOut, pHead, pHead->m_Name{number});\n" for number in range(20))
    code = f'#include "head.h"\nvoid Use(const Head *pHead, char *pOut)\n{{\n{names}    copy_bytes(pOut, pHead, (size_t)pHead->m_Cols * pHead->m_Rows * 4);\n}}\n'
    found = checks({"src/head.h": HEAD_H, "src/open.cpp": PARSE_HEAD, "src/use.cpp": code},
                   [("Open", "src/open.cpp", 2), ("Use", "src/use.cpp", 2)], at=("src/use.cpp", 2, 25))
    assert found.values[:2] == ("Head::m_Cols", "Head::m_Rows") and "src/open.cpp:5" in required(found)


def test_every_check_of_what_is_read_from_bytes_comes_before_those_of_other_values():
    code = """#include "head.h"
#include "image.h"
void Use(const Head *pHead, const Window *pWindow, char *pOut)
{
    copy_bytes(pOut, Rows(), pHead->m_Cols * pHead->m_Rows);
    fill_bytes(pOut, 0, pWindow->m_Width);
}
"""
    window = LOAD.replace("LoadImage(Image *pImage", "Resize(Window *pImage")
    late = PARSE_HEAD.replace("bool Open", "bool Verify").replace("(const Head *)pData", "Current(pData)")
    found = checks({"src/head.h": HEAD_H, "src/open.cpp": PARSE_HEAD, "src/use.cpp": code, "src/a_window.cpp": window, "src/verify.cpp": late},
                   [("Open", "src/open.cpp", 2), ("Use", "src/use.cpp", 3), ("Resize", "src/a_window.cpp", 2),
                    ("Verify", "src/verify.cpp", 2)], at=("src/use.cpp", 5, 6))
    order = required(found)
    assert max(order.index("src/open.cpp:5"), order.index("src/verify.cpp:5")) < order.index("src/a_window.cpp:5")


@pytest.mark.parametrize("body", [
    "    Image *p = Make();\n    pReader->Read(p, sizeof(*p));",
    "    Image *p = Make();\n    pReader->Read(p, sizeof *p);",
    "    Image *p = Make();\n    memcpy(p, pReader->m_pData, sizeof(p[0]));",
    "    Image aList[4];\n    recv(pReader->m_Socket, aList, sizeof(aList), 0);",
    "    Image One;\n    pReader->Read((char *)&One, sizeof(One));",
    "    Image One;\n    pReader->read(reinterpret_cast<char *>(&One), sizeof(One));",
    "    Image One = pReader->Read<Image>();",
], ids=["size-of-pointer", "size-of-bare", "copy-in", "array", "cast", "cpp-cast", "template"])
def test_a_read_of_the_bytes_of_an_object_is_a_place_where_its_fields_come_in(body):
    assert any("its bytes are read" in how for _kind, _line, how in places_in(loader(body, numbers=True)))


@pytest.mark.parametrize("body", [
    "    memcpy(pReader->m_pData, pOut, sizeof(*pOut));",
    "    pReader->ReadHeader(pOut);",
    "    pReader->Skip(sizeof(Image));",
], ids=["copy-out", "no-size", "no-object"])
def test_other_uses_of_an_object_are_no_read_of_its_bytes(body):
    assert not any("its bytes are read" in how for _kind, _line, how in places_in(loader(body, numbers=True)))


@pytest.mark.parametrize("body,words", [
    ("    Image One;\n    int *pRaw = (int *)&One;\n    pRaw[0] = pReader->ReadInt();", "used as raw memory"),
    ("    Image One = LoadAs<Image>(pReader);", "is made by LoadAs<>()"),
], ids=["cast", "template"])
def test_what_may_fill_a_field_without_naming_it_is_named_as_not_known(body, words):
    found = loader(body, numbers=True)
    assert any(words in text and "src/fill.cpp:" in text for text in found.doubts())
    assert found.unread() == ()


def test_a_macro_that_makes_the_name_of_the_field_is_named_as_not_known():
    macro = "#define SETTER(Name) \\\n    void Set##Name(Image *p, int Value) { p->m_##Name = Value; }\nSETTER(Width)\n"
    assert any("##" in text and "src/fill.cpp:3" in text for text in loader("    Step();", before=macro).doubts())
    other = "#define SETTER(Name) void Set##Name(Image *p, int Value) { p->m_x##Name = Value; }\n"
    assert not any("##" in text for text in loader("    Step();", before=other).doubts())


@pytest.mark.parametrize("body", [
    "    int W = pReader->ReadInt();\n    if(W > 50)\n        return;\n    Image One = {W, 4, nullptr};",
    "    int W = pReader->ReadInt();\n    if(W > 50)\n        return;\n    Image One{W, 4, nullptr};",
    "    int W = pReader->ReadInt();\n    if(W > 50)\n        return;\n    Draw(Image{W, 4, nullptr});",
    "    int W = pReader->ReadInt();\n    if(W > 50)\n        return;\n    Image One = {.m_Width = W};",
], ids=["equals", "braces", "temporary", "by-name"])
def test_a_field_that_a_list_fills_leads_to_the_checks_before_it(body):
    found = loader(body)
    assert "src/fill.cpp:5" in required(found) and "src/fill.cpp:7" in at(found, SET)


def test_a_list_gives_a_field_only_its_own_part():
    found = loader("    int H = pReader->ReadInt();\n    if(H > 50)\n        return;\n    Image One = {8, H, nullptr};")
    assert "src/fill.cpp:5" not in required(found) and "src/fill.cpp:7" in at(found, SET)


def test_a_list_whose_parts_cannot_be_matched_is_named_as_not_known():
    table = "static const Image s_aTable[] = {{1, 2, nullptr}, {900, 2, nullptr}};\n"
    found = loader("    Step();", before=table)
    assert any("from a list is not known" in text and "src/fill.cpp:2" in text for text in found.doubts())


def test_a_check_that_only_a_debug_build_has_covers_nothing_by_itself():
    text = LOAD.replace("    if(Width", "#ifdef CONF_DEBUG\n    if(Width").replace("        return false;\n", "        return false;\n#endif\n")
    held = context({"src/load.cpp": text})
    [spot] = [spot for spot in held.checks.spots if spot.kind == CHECK]
    assert "only a debug build has it" in spot.how and not spot.certain and spot.weak
    assert held.checks.weak_places() == (("src/load.cpp", *spot.extent),)
    release = context({"src/load.cpp": text.replace("#ifdef CONF_DEBUG", "#ifdef CONF_NODEBUG")}).checks
    assert release.weak_places() == () and [spot.weak for spot in release.spots if spot.kind == CHECK] == [False]


@pytest.mark.parametrize("condition,side", [
    ("Width > 4096", "large"), ("4096 < Width", "large"), ("Width < 0", "small"),
    ("Width < 0 || Width > 4096", ""), ("Width > 4096 && Strict", ""), ("!(Width > 4096)", ""),
])
def test_a_check_that_rejects_values_of_one_side_only_says_so(condition, side):
    found = checks({"src/load.cpp": LOAD.replace("Width <= 0 || Width > 4096", condition)})
    [how] = [spot.how for spot in found.spots if spot.kind == CHECK]
    assert ("values only" in how) == bool(side) and (not side or f"rejects {side} values only" in how)


def test_a_field_that_is_set_again_after_its_check_is_marked():
    found = loader("    if(pOut->m_Width > 50)\n        return;\n    pOut->m_Width = pReader->ReadInt();")
    assert any(kind == CHECK and "set again after it, at line 6" in how for kind, _line, how in places_in(found))
    found = loader("    pOut->m_Width = pReader->ReadInt();\n    if(pOut->m_Width > 50)\n        return;")
    assert not any("set again" in how for _kind, _line, how in places_in(found))


def test_claimed_code_that_takes_the_bytes_itself_is_named():
    draw = DRAW.replace("(Image *pImage, unsigned char *pOut)\n{\n", "(char *pData, unsigned char *pOut)\n{   Image *pImage = (Image *)pData;\n")
    found = checks({"src/draw.cpp": draw, "src/image.h": IMAGE_H.replace("unsigned char *m_pPixels", "unsigned char m_pPixels[64]")})
    assert any("takes bytes as Image itself" in text and "src/draw.cpp:3" in text for text in found.doubts())


PLAIN_IMAGE_H = "struct Image\n{\n    int m_Width;\n    int m_Height;\n    int m_pPixels;\n};\n"
RAW_IMAGE = """#include "image.h"
void DrawFile(const char *pData, unsigned char *pOut)
{
    const Image *pImage = reinterpret_cast<const Image *>(pData);
    DrawRow(pImage, pOut);
}
"""


@pytest.mark.parametrize("branch, asked", [
    ("return false;", True), ("return nullptr;", True), ("return -1;", True), ("throw BadImage();", True),
    ("{ log_error(\"too wide\"); return; }", True), ("return ERR_WIDTH;", True),
    ("continue;", False), ("return;", False), ("return true;", False), ("return pImage->m_Width;", False)])
def test_code_that_only_chooses_by_a_field_of_a_raw_object_is_listed_but_not_required(branch, asked):
    other = f"""#include "image.h"
auto Other(const Image *pImage)
{{
    for (;;)
    {{
        if (pImage->m_Width > 4096)
            {branch}
        break;
    }}
}}
"""
    found = checks({"src/image.h": PLAIN_IMAGE_H, "src/load.cpp": RAW_IMAGE, "src/other.cpp": other})
    assert "src/other.cpp:6" in at(found)
    assert ("src/other.cpp:6" in required(found)) is asked


@pytest.mark.parametrize("use, asked", [
    ("Log(Own.m_Width);", False), ("Paint(&Own);", False),
    ("return Own;", True), ("g_vImages.push_back(Own);", True), ("*pTo = Own;", True), ("DrawRow(&Own, pOut);", True)])
def test_an_object_that_stays_in_another_function_does_not_decide(use, asked):
    other = f"""#include "image.h"
Image Other(int Width, Image *pTo, unsigned char *pOut)
{{
    Image Own;
    if (Width > 4096)
        return {{}};
    Own.m_Width = Width;
    {use}
}}
"""
    found = checks({"src/load.cpp": other})
    assert "src/load.cpp:5" in at(found)
    assert ("src/load.cpp:5" in required(found)) is asked


def test_the_index_a_value_is_taken_from_is_not_the_value():
    load = """#include "image.h"
bool LoadImage(Image *pImage, const int *pSizes, int Number, int Size)
{
    if (Number > 16)
        return false;
    if (Size > 4096)
        return false;
    pImage->m_Width = pSizes[Number];
    pImage->m_pPixels = new unsigned char[Size];
    return true;
}
"""
    assert at(checks({"src/load.cpp": load})) == ["src/load.cpp:6"]


@pytest.mark.parametrize("slow", ["find", "search", "read_source_lines"])
def test_a_lookup_that_ran_out_of_time_is_a_named_gap_and_the_next_claim_looks_again(slow):
    core, late = Core(FILES, SYMBOLS), True
    in_time = getattr(core, slow)

    def lookup(**asked):
        # The claimed function itself can be read, so there is a claim to look for checks of.
        if not late or "src/draw.cpp" in (asked.get("path"), str(asked.get("identity")).rpartition(":")[2]):
            return in_time(**asked)
        if slow == "read_source_lines":
            return None, "query execution-time budget exceeded"
        return {"status": "timeout", "results": [], "pagination": {"next_cursor": None},
                "coverage_gaps": ["query execution-time budget exceeded"]}

    def package(reads):
        return claim_context(reads, core, places=[("src/draw.cpp", 4, 4)], indexes=("source", "graph"), room=64 * 1024)

    setattr(core, slow, lookup)
    reads = SourceReads(core, job_id="job")
    cut = package(reads).checks
    assert "src/load.cpp:5" not in at(cut)
    assert "a lookup ran out of time" in cut.task_input()[SECTION]["not_known"][0]
    assert cut.doubts() and cut.gaps() and not cut.unread()     # it proves no missing check, and holds nothing back
    late = False
    again = package(reads)
    assert required(again.checks) == ["src/load.cpp:5", "src/load.cpp:7"]
    assert again == package(SourceReads(core, job_id="job"))
