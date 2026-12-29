"""Code that the preprocessor switched off in every recorded build is found from the builds' own records."""
from __future__ import annotations

import json
import zipfile

import pytest

from appsec_review.jobs.job_owasp_control_assessment.recorded_builds import NotRecorded, recorded_build
from appsec_review.owasp_workbench.preprocessor import SwitchedOff, without_lines

WINDOWS = {"root": "D:\\work\\src", "archive": "D_/work/src/", "end": "\r\n",
           "options": "--microsoft --microsoft_version 1938 -D_WIN32 -D_MSC_VER=1938"}
LINUX = {"root": "/work/src", "archive": "work/src/", "end": "\n",
         "options": "--gcc --gnu_version 130200 -D__linux__=1"}
COMPLETE = {"status": "complete", "logs_read": 1}


def build(folder, host, files, *, options="", sources=("app/main.cpp",), extraction=None):
    """A CodeQL database with one compiler log per source, as the extractor leaves it on that host."""
    logs = folder / "log" / "extractor"
    logs.mkdir(parents=True)
    (folder / "codeql-database.yml").write_text(f"sourceLocationPrefix: {json.dumps(host['root'])}\n")
    separator = "\\" if "\\" in host["root"] else "/"
    for number, source in enumerate(sources):
        path = host["root"] + separator + source.replace("/", separator)
        (logs / f"{number}.log").write_text(host["end"].join((
            f"[E 0] Current directory: {host['root']}", "[E 0] Command: extractor --mimic cc",
            f"[E 0] Processed command line: extractor {host['options']} {options} -- {path}", "")), newline="")
    with zipfile.ZipFile(folder / "src.zip", "w") as archive:
        for path, text in files.items():
            archive.writestr(host["archive"] + path, text)
    return recorded_build(folder, source_prefix=host["root"],
                          extraction=extraction or {**COMPLETE, "logs_read": len(sources)})


def off(builds, path, text):
    return SwitchedOff(builds).lines(path, text)


SOURCE = """#include "options.h"
#ifdef _WIN32
int windows_only();
#else
int elsewhere();
#endif
#if FEATURE_LEVEL >= 5 && !defined(OLD_WAY)
int next_way();
# if 1
int deep();
# endif
#elif FEATURE_LEVEL >= 2
int this_way();
#endif
#ifdef TOOL_BUILD
int tool();
#endif
"""


@pytest.mark.parametrize(("host", "expected"), [(WINDOWS, ((5, 5), (8, 11), (16, 16))),
                                                (LINUX, ((3, 3), (8, 11), (16, 16)))])
def test_command_line_and_header_macros_decide_and_an_unsettled_macro_does_not(tmp_path, host, expected):
    # The level is 3 or, before the header is read, nothing: that settles the first test of it, not the second.
    files = {"app/main.cpp": SOURCE, "app/options.h": "#define FEATURE_LEVEL 3\n"}
    recorded = build(tmp_path, host, files)
    assert off([recorded], "app/main.cpp", SOURCE) == expected
    crlf = SOURCE.replace("\n", "\r\n")
    assert off([recorded], "app/main.cpp", crlf) == expected
    assert off([recorded], "app/main.cpp", SOURCE.replace("\n", "\r")) == ()


def test_a_line_is_off_only_when_every_build_that_read_the_file_switched_it_off(tmp_path):
    text = "#ifdef SERVER\nint a();\n#else\nint b();\n#endif\n#ifdef EDITOR\nint c();\n#endif\n"
    first = build(tmp_path / "1", WINDOWS, {"app/main.cpp": text}, options="-DSERVER")
    second = build(tmp_path / "2", WINDOWS, {"app/main.cpp": text})
    other = build(tmp_path / "3", WINDOWS, {"app/x.cpp": "int x();\n"}, options="-DEDITOR", sources=("app/x.cpp",))
    assert off([first], "app/main.cpp", text) == ((4, 4), (7, 7))
    assert off([first, second, other], "app/main.cpp", text) == ((7, 7),)
    assert off([other], "app/main.cpp", text) == ()
    # A file that another build may contain has no answer, and neither has a target without any build.
    assert SwitchedOff([first], frozenset({"app/x.cpp"})).lines("app/main.cpp", text) == ()
    assert off([], "app/main.cpp", text) == ()


def test_a_command_line_value_brings_in_the_macros_it_names(tmp_path):
    text = '#include "kinds.h"\n#if TARGET_KIND != KIND_FIRST\nint second();\n#endif\n#if KIND_FIRST\nint x();\n#endif\n'
    kinds = "#define KIND_FIRST 0\n#define KIND_SECOND KIND_LAST\n#define KIND_LAST 1\n"
    files = {"app/main.cpp": text, "app/kinds.h": kinds}
    second = build(tmp_path / "2", WINDOWS, files, options="-DTARGET_KIND=CHOSEN -DCHOSEN=KIND_SECOND")
    first = build(tmp_path / "1", WINDOWS, files, options="-DTARGET_KIND=KIND_FIRST")
    assert off([second], "app/main.cpp", text) == ((6, 6),)
    assert off([first], "app/main.cpp", text) == ((3, 3), (6, 6))


@pytest.mark.parametrize("named", ["header", "command"])
def test_a_source_file_included_through_a_macro_sees_what_the_other_file_defines(tmp_path, named):
    text = "#ifdef WANTED\nint wanted();\n#endif\n"
    main = "#define WANTED\n#include PART\n"
    recorded = build(tmp_path, WINDOWS, {
        "app/main.cpp": ('#define PART "part.cpp"\n' if named == "header" else "") + main, "app/part.cpp": text},
        options='-DPART=\\"part.cpp\\"' if named == "command" else "", sources=("app/main.cpp", "app/part.cpp"))
    assert off([recorded], "app/part.cpp", text) == ()


def test_comments_strings_and_continued_lines_do_not_look_like_conditions(tmp_path):
    text = ('/*\n#if 0\n*/\nint a();\nconst char *s = R"x(\n#if 0\n)x";\nint b();\n'
            "#if defined(MISSING) || \\\n    defined(ALSO_MISSING)\nint c();\n#endif\n#if 0 // off\nint d();\n#endif\n")
    recorded = build(tmp_path, LINUX, {"app/main.cpp": text})
    assert off([recorded], "app/main.cpp", text) == ((11, 11), (14, 14))


@pytest.mark.parametrize("host", [WINDOWS, LINUX])
def test_a_debug_macro_is_off_only_where_the_records_settle_it(tmp_path, host):
    text = "#ifndef NDEBUG\nint check();\n#endif\n"
    assert off([build(tmp_path / "r", host, {"app/main.cpp": text}, options="-DNDEBUG")],
               "app/main.cpp", text) == ((2, 2),)
    assert off([build(tmp_path / "d", host, {"app/main.cpp": text})], "app/main.cpp", text) == ()


@pytest.mark.parametrize("extraction", [
    None, {"status": "partial", "logs_read": 1}, {**COMPLETE, "stopped_early": 1}, {**COMPLETE, "logs_read": 2},
    {**COMPLETE, "failures_without_source_file": 1}, {**COMPLETE, "not_checked_reasons": ["x"]}])
def test_a_build_with_incomplete_records_proves_nothing(tmp_path, extraction):
    build(tmp_path, WINDOWS, {"app/main.cpp": SOURCE})
    with pytest.raises(NotRecorded):
        recorded_build(tmp_path, source_prefix=WINDOWS["root"], extraction=extraction)


def test_a_damaged_source_archive_is_not_read_as_an_empty_one(tmp_path):
    build(tmp_path, WINDOWS, {"app/main.cpp": SOURCE})
    (tmp_path / "src.zip").write_bytes(b"PK")
    with pytest.raises(ValueError):
        recorded_build(tmp_path, source_prefix=WINDOWS["root"], extraction=COMPLETE)


def test_blanked_lines_keep_every_offset():
    text = "a;\r\n  b;\r\nc;"
    assert without_lines(text, ((2, 2),)) == "a;\r\n     \nc;" and without_lines(text, ()) is text
    assert len(without_lines(text, ((11, 12),), 10)) == len(text)
