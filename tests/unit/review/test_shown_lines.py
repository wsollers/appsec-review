"""What ``read_source`` shows of credentials, names and long lines, through a real retrieval core."""
import json
import time
from contextlib import contextmanager

import pytest

from appsec_review.retrieval import RetrievalCore
from appsec_review.review.shown_lines import ShownLines
from appsec_review.review.source_reads import SourceReads
from tests.unit.jobs.test_club_verifier_confirmation_admissibility import _build_multi_file_fixture

TOKEN = "gh" + "p_" + "aB3dE5fG7hI9jK1lM3nO5pQ7rS9tU1vW3xY5"
SECRET = "Zk9+" + "wQ2xL7vT4bN8mR3cH6jP1sD5fG0aYeUi" + "Op/qX2Zt"
PLAIN = "t7Qm2Xz9" + "Lr4Vb8Nc3Kd6"
RUNS = [("MIIEpAIBAAKCAQEA" + "q3Zt7Lw9Xc2Vb5Nm8Qa1Sd4Fg6Hj0KlPoIuYtReWqZxCvBn" + str(number))[:64] for number in range(10, 24)]
BEGIN, END = ("-----" + word + " RSA PRIVATE " + "KEY-----" for word in ("BEGIN", "END"))
KEY = [BEGIN, *RUNS, END]


@contextmanager
def reader(tmp_path, files):
    fixture = _build_multi_file_fixture(tmp_path, files=files, board_items=[], propositions=[])
    with RetrievalCore(fixture["run_root"].parent, fixture["run_root"].name, manifest_path=fixture["manifest_path"],
                       manifest_sha256=fixture["manifest_sha"], selection=fixture["selection"]) as core:
        yield SourceReads(core, job_id="job_inference_security_review")


def lines_of(reads, path, line, end=None):
    answer = reads.answer({"path": path, "line": line, **({"end_line": end} if end else {})}, indexes=("source",),
                          max_lines=240, room=64_000)
    return json.dumps(answer), answer["results"][0]["excerpt"].splitlines()


@pytest.mark.parametrize(("path", "text", "secret"), [
    ("a.cpp", f"int a;\n// deploy token {TOKEN}\n", TOKEN),
    ("a.cpp", f"int a;\n/* aws_secret_access_key = {SECRET} */\n", SECRET),
    ("a.cpp", f"int a;\n/*\n * password = {PLAIN}\n */\n", PLAIN),
    ("a.h", f"int a;\n#define DEPLOY_TOKEN {TOKEN}\n#define API_PASSWORD {PLAIN}\n", PLAIN),
    ("a.h", f"int a;\n#define DEPLOY_TOKEN \\\n  {TOKEN}\n", TOKEN),
    ("a.js", f"let a;\nconst t = `{TOKEN}`;\nf(`password = {PLAIN}`);\n", PLAIN),
    ("a.py", f'def a():\n    """Log in.\n\n    password = {PLAIN}\n    """\n', PLAIN),
    ("a.py", f"def a():\n    pass  # api_key = {PLAIN}\n", PLAIN),
    ("a.go", f"var a int\nvar q = `\npassword = {PLAIN}\n`\n", PLAIN),
    ("a.cpp", f'int a;\nauto q = R"x(\npassword = {PLAIN}\n)x";\n', PLAIN),
    ("a.sh", f"a=1\npassword={PLAIN}\n", PLAIN),
    ("a.cpp", "int a;\n" + "/* " + "x " * 490 + TOKEN + " */\n", TOKEN[:12]),
])
def test_a_credential_is_hidden_wherever_it_stands(tmp_path, path, text, secret):
    with reader(tmp_path, {path: text}) as reads:
        shown, lines = lines_of(reads, path, 1, text.count("\n"))
        assert secret not in shown and TOKEN[4:16] not in shown and "<redacted:" in shown
        assert lines[0].split("| ", 1)[1] == text.split("\n")[0]
        for number in range(1, text.count("\n") + 1):
            assert secret not in lines_of(reads, path, number, number)[0]


@pytest.mark.parametrize("around", [
    ("/*", *KEY, "*/"),
    ("/*", *(f" * {line}" for line in KEY), " */"),
    ("static const char key[] =", *(f'    "{line}\\n"' for line in KEY), "    ;"),
    ("static const char key[] = R\"(", *KEY, ")\";"),
    ("/*", *KEY[:-1], "*/"),
])
def test_a_private_key_is_hidden_wherever_the_lines_that_are_read_begin(tmp_path, around):
    text = ["int before;", *around, "int after(int n) { return n; }"]
    with reader(tmp_path, {"a.cpp": "\n".join([*text, ""])}) as reads:
        for first in range(1, len(text) + 1):
            for last in {first, min(first + 3, len(text)), len(text)}:
                shown, lines = lines_of(reads, "a.cpp", first, last)
                assert not any(run[:24] in shown or run[-24:] in shown for run in RUNS)
                if last == len(text):
                    assert lines[-1] == f"{last}| {text[-1]}"


@pytest.mark.parametrize("line", ["a" * 200_000 + "-", "x" + " \"" * 100_000 + "x", "\\n" * 100_000 + "x"],
                         ids=["letters", "quotes", "breaks"])
def test_a_huge_line_after_the_start_of_a_key_is_read_in_one_pass(line):
    began = time.process_time()
    keys = ShownLines("a.txt", [BEGIN, line, "int after;"])._keys
    assert keys == {1} and time.process_time() - began < 2


def test_a_program_that_reads_keys_stays_readable(tmp_path):
    text = [f'if (!strcmp(line, "{BEGIN}")) {{', "    inside = 1;", "    copy(out, line, n);", "}",
            f'if (!strcmp(line, "{END}"))', "    inside = 0;"]
    with reader(tmp_path, {"a.c": "\n".join([*text, ""])}) as reads:
        _shown, lines = lines_of(reads, "a.c", 1, 6)
    assert [line.split("| ", 1)[1] for line in lines][1:4] == text[1:4] and lines[5].endswith(text[5])


def test_the_names_of_the_program_stay_readable_in_code_only(tmp_path):
    name = "session.CurrentLoginPasswordBuffer"
    text = [f"    password = {name};", f"    // password = {name}", f'    log("password = {name}");',
            f"    password = {PLAIN};"]
    with reader(tmp_path, {"a.cpp": "\n".join([*text, ""])}) as reads:
        _shown, lines = lines_of(reads, "a.cpp", 1, 4)
    assert lines[0] == f"1| {text[0]}"
    assert PLAIN not in lines[3]


# -- long lines ----------------------------------------------------------------------------------------

STATEMENTS = "".join(f"call{number:05d}(a,b);" for number in range(2_000))
LONG = "function pack(a,b){" + STATEMENTS + "sendIt(a);" + STATEMENTS + "sendIt(b);}"
BUNDLE = {"a.js": f"let first;\n{LONG}\nlet last;\n"}


def test_a_long_line_can_be_read_to_its_end_from_what_the_answer_says(tmp_path):
    with reader(tmp_path, BUNDLE) as reads:
        answer = reads.answer({"path": "a.js"}, indexes=("source",), max_lines=240, room=8_000)
        [row] = answer["results"]
        assert answer["truncated"] and row["excerpt_truncated"] and row["excerpt"].endswith("3| let last;")
        assert row["cut_lines"] == [{"line": 2, "character": 1001}]
        text, request = LONG[:1000], row["read_on"]
        while request:
            answer = reads.answer(request, indexes=("source",), max_lines=240, room=8_000)
            [row] = answer["results"]
            assert row["excerpt"].startswith("2| ") and len(json.dumps(row)) <= 8_000
            assert row["characters"]["first"] == len(text) + 1 and row["characters"]["of"] == len(LONG)
            text, request = text + row["excerpt"][3:], row.get("read_on")
            assert answer["truncated"] == (request is not None)
        assert text == LONG
        beyond = reads.answer({"path": "a.js", "line": 2, "character": len(LONG) + 1}, indexes=("source",),
                              max_lines=240, room=8_000)
        assert not beyond["results"] and f"has {len(LONG)} characters" in beyond["coverage_gaps"][0]


def test_lines_before_the_end_of_an_answer_are_read_on_first(tmp_path):
    with reader(tmp_path, {"a.js": "\n".join([LONG, *(f"f({number});" for number in range(900)), ""])}) as reads:
        [row] = reads.answer({"path": "a.js"}, indexes=("source",), max_lines=240, room=6_000)["results"]
    assert row["cut_lines"] == [{"line": 1, "character": 1001}] and "character" not in row["read_on"]
    assert len(json.dumps(row)) <= 6_000


def test_a_name_in_a_long_line_is_shown_at_each_use(tmp_path):
    with reader(tmp_path, BUNDLE) as reads:
        answer = reads.answer({"name": "sendIt"}, indexes=("source",), max_lines=240, room=8_000)
        [row] = answer["results"]
        uses = row["excerpt"].splitlines()
        assert row["uses"] == 2 and "sendIt(a);" in uses[0] and "sendIt(b);" in uses[1] and answer["truncated"]
        assert row["cut_lines"] == [{"line": 2, "character": 1}]
        first = LONG.index("sendIt(a)") + 1
        assert f"[characters {first - 200}-{first + 205} of {len(LONG)}]" in uses[0]


def test_uses_in_a_long_line_that_do_not_fit_say_where_the_next_one_is(tmp_path):
    line = "".join(f"sendIt({number});{'x();' * 300}" for number in range(40))
    with reader(tmp_path, {"a.js": line + "\n"}) as reads:
        [row] = reads.answer({"name": "sendIt"}, indexes=("source",), max_lines=240, room=5_000)["results"]
        shown = row["excerpt"].count("sendIt(")
        assert row["uses"] == 40 and 1 < shown < 40 and row["more_uses_at"] == [1] and len(json.dumps(row)) <= 5_000
        [following] = reads.answer(row["read_on"], indexes=("source",), max_lines=240, room=5_000)["results"]
        assert f"sendIt({shown});" in following["excerpt"]


def test_a_hidden_name_in_a_long_line_shows_the_line_from_its_start(tmp_path):
    with reader(tmp_path, {"a.js": f"f('{TOKEN}');{STATEMENTS}\n"}) as reads:
        [row] = reads.answer({"name": TOKEN}, indexes=("source",), max_lines=240, room=8_000)["results"]
    assert TOKEN not in row["excerpt"] and "call00000(" in row["excerpt"] and row["cut_lines"]


def test_a_call_in_a_long_line_is_shown_around_the_call(tmp_path):
    with reader(tmp_path, BUNDLE) as reads:
        file, _problem = reads.file("a.js")
        text = reads.line_text(file, 2, "sendIt", 240)
        assert "sendIt(a);" in text and len(text) < 280 and text.startswith("[from character ")
        assert reads.line_text(file, 2, "not_there", 240) == LONG[:240]
