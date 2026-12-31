"""Where the values of a claim come from and what checks them outside the claimed code (value_checks)."""
from __future__ import annotations

import errno
import json

import pytest

from appsec_review.review import verifier_context
from appsec_review.review.asked_source import lines_shown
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


@pytest.mark.parametrize("include,held_back", [
    ("#include <generated/message.h>", True),
    ('#include "message.h"', True),
    ("#include <library/message.h>", False),            # a library's own type: said, but it holds nothing back
])
def test_a_type_that_no_index_has_is_named_and_a_missing_header_of_the_project_counts_as_unread(include, held_back):
    found = checks({"src/handler.cpp": HANDLER.replace("#include <generated/message.h>", include)},
                   [("OnMessage", "src/handler.cpp", 3)], at=("src/handler.cpp", 6, 6))
    assert any("CMove::m_Slot" in text for text in found.task_input()[SECTION]["not_known"]) and found.doubts()
    assert bool(found.unread({"src/handler.cpp": set(range(1, 9))})) is held_back
    assert all("CMove::m_Slot" in text and "message.h" in text for text in found.unread())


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
    assert held.checks == ValueChecks() and SECTION not in held.task_input({})


@pytest.mark.parametrize("fault", [MemoryError(), OSError(errno.EIO, "input/output error"), KeyError("a fault of ours")])
def test_faults_of_the_machine_and_of_our_own_code_get_out(monkeypatch, fault):
    def broken(*_args, **_options):
        raise fault
    monkeypatch.setattr(verifier_context, "find_checks", broken)
    with pytest.raises(type(fault)):
        context()
