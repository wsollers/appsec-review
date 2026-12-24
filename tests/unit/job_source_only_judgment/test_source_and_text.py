"""The source the agent can open, and what is taken out of a finding's text."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from appsec_review.jobs.job_source_only_judgment.findings import WITHHELD, hide
from appsec_review.jobs.job_source_only_judgment.source_reader import (
    SourceDesk, SourceFile, SourceTree, is_target_source,
)

FILES = {"src/a.c": "".join(f"line {n}\n" for n in range(1, 11)), "src/b.c": "Alpha\r\nbeta \fgamma\n", "lib/a.c": "x" * 3000}


@pytest.fixture
def desk(tmp_path: Path) -> SourceDesk:
    files = []
    for path, text in FILES.items():
        (tmp_path / path).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / path).write_bytes(text.encode())
        files.append(SourceFile(path, hashlib.sha256(text.encode()).hexdigest(), len(text), text.count("\n") or 1, {}))
    return SourceDesk(SourceTree(files, run_root=tmp_path, target_root=tmp_path, target_snapshot="5" * 64),
                      max_window_lines=4, max_search_matches=3, max_listed_files=2)


def ask(desk: SourceDesk, tool: str, **parameters: object) -> dict:
    return desk.answer({"tool": tool, "parameters": parameters})


def test_reading_is_bounded_and_remembered(desk: SourceDesk) -> None:
    first = ask(desk, "read_lines", path="src/a.c", start_line=2, end_line=9)
    assert (first["start_line"], first["end_line"], first["total_lines"]) == (2, 5, 10)
    assert first["text"].splitlines() == ["2| line 2", "3| line 3", "4| line 4", "5| line 5"]
    ask(desk, "read_lines", path="src/a.c", start_line=6, end_line=7)
    assert desk.was_shown("src/a.c", 3, 7)
    assert not desk.was_shown("src/a.c", 1, 3) and not desk.was_shown("src/a.c", 5, 8)
    assert not desk.was_shown("src/b.c", 1, 1)


def test_lines_are_those_of_the_file(desk: SourceDesk) -> None:
    text = ask(desk, "read_lines", path="src/b.c", start_line=1, end_line=9)["text"]
    assert text == "1| Alpha\n2| beta \fgamma"
    assert ask(desk, "read_lines", path="lib/a.c", start_line=1, end_line=1)["text"].endswith("is not shown]")


@pytest.mark.parametrize(("tool", "parameters", "code"), [
    ("read_lines", {"path": "../secret", "start_line": 1, "end_line": 1}, "no_such_file"),
    ("read_lines", {"path": "/etc/passwd", "start_line": 1, "end_line": 1}, "no_such_file"),
    ("read_lines", {"path": "src/a.c", "start_line": 99, "end_line": 99}, "no_such_lines"),
    ("read_lines", {"path": "src/a.c", "start_line": True, "end_line": 2}, "malformed_request"),
    ("search_text", {"text": "x"}, "malformed_request"),
    ("run_command", {"command": "ls"}, "unknown_tool"),
])
def test_everything_else_is_denied(desk: SourceDesk, tool: str, parameters: dict, code: str) -> None:
    assert ask(desk, tool, **parameters)["code"] == code


def test_a_file_that_changed_since_it_was_indexed_is_not_served(desk: SourceDesk) -> None:
    (desk.tree.target_root / "src/a.c").write_text("other\n")
    assert ask(desk, "read_lines", path="src/a.c", start_line=1, end_line=1)["code"] == "source_unavailable"


def test_listing_and_searching_say_when_there_is_more(desk: SourceDesk) -> None:
    listed = ask(desk, "list_paths", contains="A.C")
    assert (listed["total"], [item["path"] for item in listed["files"]]) == (2, ["lib/a.c", "src/a.c"])
    assert ask(desk, "list_paths", contains="")["total"] == 3
    found = ask(desk, "search_text", text="LINE", path_contains="src/")
    assert [item["line"] for item in found["matches"]] == [1, 2, 3] and found["more_matches_exist"]
    assert desk.was_shown("src/a.c", 1, 3) and not desk.was_shown("src/a.c", 1, 4)


def test_a_match_that_was_cut_must_be_read_before_it_counts(desk: SourceDesk) -> None:
    (whole,) = ask(desk, "search_text", text="beta")["matches"]
    assert "cut" not in whole and desk.was_shown("src/b.c", 2, 2)

    (cut,) = ask(desk, "search_text", text="xxx")["matches"]
    assert cut["cut"] is True and cut["text"].endswith("is not shown]") and not desk.was_shown("lib/a.c", 1, 1)
    ask(desk, "read_lines", path="lib/a.c", start_line=1, end_line=1)
    assert desk.was_shown("lib/a.c", 1, 1)


@pytest.mark.parametrize(("path", "is_source"), [
    ("src/main.c", True), ("docs/protocol.md", True), ("tests/test_main.py", True), ("scripts/build.sh", True),
    ("AGENTS.md", False), (".claude/skills/x/SKILL.md", False), ("results/scan.sarif", False),
    ("docs/answer-key.md", False), ("ground_truth.json", False), ("known-vulnerabilities.md", False),
])
def test_guidance_results_and_answers_are_not_source(path: str, is_source: bool) -> None:
    assert is_target_source(path) is is_source


@pytest.mark.parametrize(("text", "gone"), [
    ("Semgrep rule c.lang.overflow flagged the copy.", "semgrep"),
    ("CVSS:3.1/AV:N/AC:L makes the copy critical severity.", "cvss"),
    ("CVSS rates this critical because the copy overflows.", "critical"),
    ("The panel marked the finding as high; the copy overflows.", "high"),
    ("A critical vulnerability: the copy overflows.", "critical"),
    ("Confirmed by two independent reviewers: the copy overflows.", "reviewers"),
    ("Lean proof shows the copy overflows.", "lean"),
    ("The copy is a false positive.", "false positive"),
    ("See job_sast_scan for the copy.", "job_sast_scan"),
    ("The copy, asr:source_file:0123abcd, overflows.", "asr:"),
    ("The copy of claim-7.", "claim-7"),
])
def test_origin_and_verdict_are_taken_out_of_the_text(text: str, gone: str) -> None:
    cleaned, count = hide(text, ("claim-7",))
    assert gone not in cleaned.lower() and WITHHELD in cleaned and count >= 1 and "copy" in cleaned


@pytest.mark.parametrize("text", [
    "An attacker with high privileges can infer the key length.",
    "The verifier accepts a signature that the peer supplied.",
    "The session lock is held while the proof of possession is checked.",
    "Input confirmed by the peer is written without a check.",
    "The function leaves the critical section early and marks high order bits as used.",
    "The queue holds low priority packets until memory runs low.",
])
def test_the_substance_of_a_finding_stays(text: str) -> None:
    assert hide(text) == (text, 0)
