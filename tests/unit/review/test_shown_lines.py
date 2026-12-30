"""What ``read_source`` shows of credentials and names, through a real retrieval core."""
import json
from contextlib import contextmanager

import pytest

from appsec_review.retrieval import RetrievalCore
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
