"""What the public fix of a CVE changed, read from a pinned file. ``fix_commit_refresh`` writes that file; nothing here is online.

A function that a fix changes is a candidate for the faulty one, no more. The file holds names, commit ids and hashes, never
upstream code.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re

SCHEMA = "appsec-review/library-fix-commits/1"
PINNED = Path(__file__).with_name("fix_commits.jsonl")
MANY_FUNCTIONS = 8
CANDIDATES, WEAK = "candidates", "many_functions"
REASONS = {
    WEAK: f"the fix changes more than {MANY_FUNCTIONS} functions, so none of them stands out",
    "no_commit_known": "no public source names a fix commit",
    "commit_not_found": "the named fix commit isn't in the library's own repository",
    "no_repository": "the library has no public repository in the signature table",
    "tests_or_docs_only": "the named commits change only tests or documentation",
    "other_language": "the fix changes only code that isn't C or C++",
    "outside_functions": "the fix changes only declarations, macros, tables or build files, or only adds new functions",
    "only_in_a_program": "the fix changes only a command-line program that comes with the library",
    "too_large": "the named commits change too many files to be a single fix",
}
_COMMENT = re.compile(r"""//[^\n]*|/\*.*?(?:\*/|\Z)|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'""", re.DOTALL)
_RELEASE_TEXT = re.compile(r"(?i)^\".*(?:version|copyright)", re.DOTALL)
_SPACE = re.compile(r"\s+")
_JOINED = re.compile(r"\s*([^\w\s])\s*")


def function_hash(body: str) -> str:
    """Hash of a function's code. Comments, line endings, spacing and version or copyright texts don't count."""
    plain = _COMMENT.sub(lambda match: " " if match.group().startswith("/") else '""' if _RELEASE_TEXT.match(match.group()) else match.group(), body)
    return hashlib.sha256(_JOINED.sub(r"\1", _SPACE.sub(" ", plain)).strip().encode()).hexdigest()[:32]


@dataclass(slots=True)
class FixCommits:
    """Rows by library and CVE. ``problem`` is set when there's no usable file."""
    rows: dict[tuple[str, str], dict] = field(default_factory=dict)
    header: dict = field(default_factory=dict)
    problem: str = ""

    def state(self, library: str, cve: str) -> dict:
        """``state``, its reason, the changed functions and the commits that say so."""
        if self.problem:
            return {"state": "no_data", "reason": self.problem, "functions": [], "commits": []}
        row = self.rows.get((library, cve))
        if row is None:
            return {"state": "not_in_file", "reason": "the pinned file of fix commits was made without this CVE", "functions": [], "commits": []}
        state = row["state"]
        found: dict[str, dict] = {}
        for commit in row.get("commits", ()):
            for item in commit.get("functions", ()):
                if item.get("program") or state == "only_in_a_program":
                    continue
                kept = found.setdefault(item["name"], {"name": item["name"], "files": set(), "before": set(), "after": set(), "commits": set()})
                kept["files"].add(item["file"])
                kept["before"].update(item.get("before", ()))
                kept["after"].update(item.get("after", ()))
                kept["commits"].add(f"{commit['repository']}@{commit['commit'][:12]}")
        functions = [{name: sorted(value) if isinstance(value, set) else value for name, value in item.items()} for _name, item in sorted(found.items())]
        return {"state": state, "reason": REASONS.get(state, ""), "functions": functions,
                "commits": [{"repository": item["repository"], "commit": item["commit"], "found_by": item["found_by"]} for item in row.get("commits", ())]}


def content_hash(rows: Iterable[Mapping]) -> str:
    digest = hashlib.sha256()
    for row in rows:
        digest.update(json.dumps(row, sort_keys=True, separators=(",", ":")).encode() + b"\n")
    return digest.hexdigest()


def load(path: Path | None = None) -> FixCommits:
    """The pinned file, or an empty table that says what's wrong with it."""
    source = PINNED if path is None else path
    if not source.is_file():
        return FixCommits(problem="the pinned file of fix commits is not on this machine")
    with source.open(encoding="utf-8") as stream:
        header = json.loads(next(stream, "{}"))
        rows = [json.loads(line) for line in stream if line.strip()]
    if header.get("schema") != SCHEMA:
        raise ValueError(f"{source.name} is not a table of fix commits")
    if header.get("content_sha256") != content_hash(rows):
        raise ValueError(f"{source.name} was changed after it was written: its content hash doesn't match")
    return FixCommits({(row["library"], row["cve_id"]): row for row in rows}, header)


def write(path: Path, header: Mapping, rows: Iterable[Mapping]) -> None:
    ordered = sorted(rows, key=lambda row: (row["library"], row["cve_id"]))
    lines = [json.dumps({"schema": SCHEMA, **header, "rows": len(ordered), "content_sha256": content_hash(ordered)}, sort_keys=True, separators=(",", ":"))]
    lines += [json.dumps(row, sort_keys=True, separators=(",", ":")) for row in ordered]
    partial = path.with_name(path.name + ".partial")
    partial.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    partial.replace(path)
