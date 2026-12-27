"""What the refresh reads out of a fix commit, and what the pinned file promises. Upstream is a small local repository."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess

import pytest

from appsec_review.library_reachability import fix_commits
from appsec_review.library_reachability.fix_commit_refresh import _library, _osv_commits, changed_functions, commit_ids, file_kind
from appsec_review.library_reachability.fix_commits import function_hash
from appsec_review.library_reachability.inventory import load_signatures

BEFORE = """/* demo 1.0 */
static int scale(int value) { return value * 2; }
int demo_read(const char *data, int size) { /* no check */ return data[size]; }
int demo_open(void) { return scale(1); }
"""
AFTER = BEFORE.replace("return data[size]", "return size < 4 ? data[size] : 0").replace("demo 1.0", "demo 1.1")
MANY = "".join(f"int step_{number}(int a) {{ return a + {number}; }}\n" for number in range(12))


@pytest.fixture
def upstream(tmp_path: Path):
    """A git repository, and a function that commits files to it and returns the commit id."""
    folder = tmp_path / "demo.git"
    folder.mkdir()

    def git(*arguments: str) -> str:
        return subprocess.run(["git", "-C", str(folder), "-c", "user.name=Demo", "-c", "user.email=demo@example.org", *arguments],
                              capture_output=True, text=True, check=True).stdout.strip()

    def commit(message: str, **files: str) -> str:
        for name, text in files.items():
            path = folder / name.replace("__", "/")
            path = path.with_name(path.name.replace("_c", ".c").replace("_md", ".md"))
            path.parent.mkdir(exist_ok=True)
            path.write_text(text)
        git("add", "-A")
        git("commit", "-q", "-m", message)
        return git("rev-parse", "HEAD")

    git("init", "-q")
    git("config", "uploadpack.allowFilter", "true")
    git("config", "uploadpack.allowAnySHA1InWant", "true")
    return folder, commit


def test_a_fix_is_read_by_name_and_hash_and_other_commits_say_why_not(upstream, tmp_path: Path) -> None:
    folder, commit = upstream
    commit("start", src__read_c=BEFORE, src__steps_c=MANY, tests__run_c="int run(void) { return 0; }\n")
    fix = commit("Check the size", src__read_c=AFTER)
    tests = commit("Add a test", tests__run_c="int run(void) { return 1; }\n", NEWS_md="news")
    many = commit("Rework CVE-2099-0003", src__steps_c=MANY.replace("a +", "a -"))
    link = "https://example.org/demo/commit/"
    links = {"CVE-2099-0001": {link + fix}, "CVE-2099-0002": {link + tests}, "CVE-2099-0003": {"https://example.org/advisory"},
             "CVE-2099-0004": {link + "f" * 40}, "CVE-2099-0005": set()}
    signature = load_signatures()["zlib"]
    object.__setattr__(signature, "repositories", (folder.as_uri(),))
    rows = _library(signature, links, tmp_path / "cache", offline=False)
    assert [row["state"] for row in rows] == ["candidates", "tests_or_docs_only", "many_functions", "commit_not_found", "no_commit_known"]
    changed = rows[0]["commits"][0]["functions"]
    assert [(item["name"], item["file"]) for item in changed] == [("demo_read", "src/read.c")]
    assert changed[0]["before"] == [function_hash("int demo_read(const char *data, int size) { return data[size]; }")]
    assert rows[2]["commits"][0]["commit"] == many and rows[2]["commits"][0]["found_by"] == ["commit_message"]

    pinned = tmp_path / "pinned.jsonl"
    fix_commits.write(pinned, {"generated_at": "2099-01-01"}, rows)
    assert "return" not in pinned.read_text()  # no upstream code
    known = fix_commits.load(pinned)
    assert [item["name"] for item in known.state("zlib", "CVE-2099-0001")["functions"]] == ["demo_read"]
    assert known.state("zlib", "CVE-2099-0002")["reason"] and known.state("zlib", "CVE-2099-9999")["state"] == "not_in_file"
    pinned.write_text(pinned.read_text().replace("demo_read", "demo_open"))
    with pytest.raises(ValueError, match="changed after it was written"):
        fix_commits.load(pinned)
    assert fix_commits.load(tmp_path / "missing").state("zlib", "CVE-2099-0001")["state"] == "no_data"


def test_only_links_to_a_change_name_a_commit() -> None:
    fix = "1eb7682f845ac9e9bf9ae35bbfb3bad5dacbd91d"
    assert commit_ids([f"https://example.org/demo/commit/{fix}", f"https://example.org/demo/blob/{fix}/a.c#L4", "https://example.org/demo/compare/1.0...1.1"]) == {fix}
    assert commit_ids(["https://example.org/demo/issues/1234567"]) == set()


@pytest.mark.parametrize(("name", "expected"), [("CURL-CVE-2030-1", {"a" * 40}), ("CVE-2030-1", set())])
def test_a_fixed_event_is_the_fix_only_in_the_projects_own_record(name: str, expected: set[str]) -> None:
    ranges = [{"type": "GIT", "events": [{"introduced": "0"}, {"fixed": "a" * 40}]}, {"type": "SEMVER", "events": [{"fixed": "8.0.0"}]}]
    assert _osv_commits({"id": name, "affected": [{"ranges": ranges}]}) == expected


@pytest.mark.parametrize(("path", "kind"), [
    ("crypto/bio.c", "code"), ("test/bio_test.c", "tests_or_docs"), ("doc/bio.pod", "tests_or_docs"), ("CHANGES", "tests_or_docs"),
    ("CMakeLists.txt", "build"), ("lib/zipfile.py", "other_language")])
def test_files_that_cannot_hold_the_fault_are_told_apart(path: str, kind: str) -> None:
    assert file_kind(path) == kind


def test_the_pinned_file_is_intact_and_holds_no_code() -> None:
    known = fix_commits.load()
    assert not known.problem and len(known.rows) > 2500
    assert {name.split("::")[-1] for name in (item["name"] for item in known.state("openssl", "CVE-2023-0215")["functions"])} == {"BIO_new_NDEF"}
    with fix_commits.PINNED.open(encoding="utf-8") as stream:
        next(stream)
        longest = max((value for line in stream for value in _texts(json.loads(line))), key=len)
    assert len(longest) < 300, longest


def _texts(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    items = value.values() if isinstance(value, dict) else value if isinstance(value, list) else ()
    return [text for item in items for text in _texts(item)]


@pytest.mark.parametrize("head,name", [
    ("static PACKET_CALLBACK(on_reply)", "on_reply"),
    ("int READ_ALL(void)", "READ_ALL"),
    ("static void NOTE_SIZE(size_t size)", "NOTE_SIZE"),
    ("void Reader::Fill(Buffer)", "Reader::Fill"),
])
def test_a_macro_that_names_a_function_is_not_the_name(head: str, name: str) -> None:
    assert [item["name"] for item in changed_functions("a.c", f"{head} {{ return 1; }}", f"{head} {{ return 2; }}")] == [name]
