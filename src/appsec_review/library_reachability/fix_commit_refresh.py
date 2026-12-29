"""Read the public fix commits of the supported libraries and pin what they changed.

Run by hand: ``python -m appsec_review.library_reachability.fix_commit_refresh``. This is the only part of the library check
that goes online. It asks for every CVE of every library in the signature table, so a request says nothing about a product:
OSV by CVE id, and the libraries' own public repositories by clone and commit id. Exit status: 0 success, 2 usage or input error.
"""
from __future__ import annotations

import argparse
from collections import Counter
from collections.abc import Iterable, Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import gzip
import json
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import time
import urllib.error
import urllib.request

from .fix_commits import CANDIDATES, MANY_FUNCTIONS, PINNED, WEAK, function_hash, write
from .harvest import Feeds, _range_rows, open_feeds, snapshots
from .inventory import Signature, load_signatures
from .source_graph import SOURCE_SUFFIXES, read_definitions

ROOT = Path(__file__).resolve().parents[3]
OSV = "https://api.osv.dev/v1/vulns/"
MAX_FILES = 60
MAX_COMMITS = 12
MAX_BY_ISSUE = 4
_OWN_RECORD = re.compile(r"(?:CURL|PSF|OSV)-")  # written by the project itself or by its fuzzing service
_CVE = re.compile(r"CVE-\d{4}-\d{4,7}")
_IN_URL = re.compile(r"(?:commit|commitdiff|changeset|rev|info|vinfo|ci|\+|h=|id=|patch|diff)[/=]?([0-9a-f]{7,64})(?![0-9a-z])|(?<![0-9a-z])([0-9a-f]{40})(?![0-9a-z])")
_SNAPSHOT = re.compile(r"/(?:blob|tree|raw|blame|src|plain|compare|archive|releases?|tarball)/|\.\.")
_ISSUE = re.compile(r"^https://([^/]+)/(.+?)/(?:-/)?(?:issues|pull|merge_requests)/(\d+)\b")
_BPO = re.compile(r"^https?://bugs\.python\.org/issue(\d+)")
_NOT_PRODUCT = re.compile(r"(?i)(?:^|/)(?:[a-z]*tests?|testing|testsuite|testdata|unit_?tests?|t|fuzz(?:ing|er|ers)?|oss-?fuzz|docs?|documentation|man|examples?|demos?|samples?|"
                          r"benchmarks?|\.github|news\.d)(?:/|$)|(?:^|/)(?:test_|fuzz)[^/]*$|_(?:test|unittest|fuzzer)\.[a-z]+$|test\.(?:c|cc|cpp)$")
_TEXT = re.compile(r"(?i)\.(?:md|txt|rst|pod|html?|xml|po|1|3|3x|5|7|dox|texi|png|jpe?g|gif)$|(?:^|/)(?:changes|changelog|news|readme|authors|thanks|todo|copying|license|history|"
                   r"release[-_]?notes|whatsnew|ann(?:ounce)?|manifest(?:\.uuid)?|version)[^/]*$")
_BUILD = re.compile(r"(?i)(?:^|/)(?:cmakelists\.txt|makefile[^/]*|configure[^/]*|meson[^/]*|[^/]*\.(?:cmake|am|ac|in|m4|mk|sln|vcx?proj|vcproj|dsp|gn|gyp|pro|pri|bat|sh|yml|yaml|json|def|sym|rc|toml|cfg|ini))$")


# --- where a fix is named ---------------------------------------------------------------------------------------

def _get(url: str, cache: Path, offline: bool) -> dict | None:
    """One public record. A missing record is remembered; a failed request is not."""
    if cache.is_file():
        return json.loads(cache.read_text(encoding="utf-8")) or None
    if offline:
        raise ValueError(f"{url} is not in the cache")
    for attempt in range(5):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "appsec-review-fix-commits"}), timeout=60) as answer:
                data = json.loads(answer.read())
            break
        except urllib.error.HTTPError as error:
            if error.code == 404:
                data = {}
                break
            if error.code not in (429, 500, 502, 503, 504) or attempt == 4:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if attempt == 4:
                raise
        time.sleep(2 ** attempt)
    kept = {"references": [str(item.get("url")) for item in data.get("references") or ()], "commits": sorted(_osv_commits(data)),
            "aliases": sorted(str(item) for item in data.get("aliases") or () if _OWN_RECORD.match(str(item))),
            "program_only": (data.get("database_specific") or {}).get("affects") == "tool"} if data else {}
    cache.parent.mkdir(parents=True, exist_ok=True)
    partial = cache.with_name(f"{cache.name}.{os.getpid()}.partial")
    partial.write_text(json.dumps(kept), encoding="utf-8")
    partial.replace(cache)
    return kept or None


def _osv_commits(document: Mapping) -> set[str]:
    """Commits that a record names as the fix.

    In a project's own record, a ``fixed`` event is the fix. In a record made from a CVE it's often just the release, so there
    only commits that OSV took from references count.
    """
    found = set()
    own = bool(_OWN_RECORD.match(str(document.get("id"))))
    for item in document.get("affected") or ():
        for span in item.get("ranges") or ():
            if own and span.get("type") == "GIT":
                found.update(event["fixed"] for event in span.get("events") or () if event.get("fixed"))
            for event in (span.get("database_specific") or {}).get("extracted_events") or ():
                if event.get("source") == "REFERENCES_COMMIT":
                    found.update(part["fixed"] for part in event.get("range") or () if part.get("fixed"))
    return found


def nvd_references(folder: Path, wanted: set[str]) -> dict[str, set[str]]:
    """Reference links of the raw records that the NVD feed keeps next to its index."""
    found: dict[str, set[str]] = {}
    decoder = json.JSONDecoder()
    start = re.compile(r'\{\s*"cve"\s*:\s*\{\s*"id"\s*:\s*"(CVE-[\d-]+)"')
    for blob in sorted(folder.glob("*.json.gz")):
        with gzip.open(blob, "rt", encoding="utf-8") as stream:
            text = stream.read()
        for match in start.finditer(text):
            if match.group(1) in wanted:
                record, _end = decoder.raw_decode(text, match.start())
                found.setdefault(match.group(1), set()).update(str(item.get("url")) for item in record["cve"].get("references") or ())
    return found


def commit_ids(urls: Iterable[str]) -> set[str]:
    """Commits that links point at. A link to a file as of some commit names the version somebody read, not the fix."""
    return {next(part for part in match.groups() if part) for url in urls if not _SNAPSHOT.search(url) for match in _IN_URL.finditer(url)}


def issue_numbers(urls: Iterable[str], repositories: Sequence[str]) -> set[tuple[str, str]]:
    """Issues and pull requests in the library's own project: (style, number)."""
    own = {item.split("://", 1)[1].removesuffix(".git").casefold() for item in repositories}
    found = set()
    for url in urls:
        if (match := _ISSUE.match(url)) and f"{match.group(1)}/{match.group(2)}".casefold() in own:
            found.add(("#", match.group(3)))
        elif match := _BPO.match(url):
            found.add(("bpo", match.group(1)))
    return found


# --- upstream repositories --------------------------------------------------------------------------------------

class Repository:
    """A bare clone without file contents; those are fetched by object id when a commit needs them."""

    def __init__(self, url: str, folder: Path, offline: bool):
        self.url, self.folder, self.offline = url, folder, offline
        self.name = re.sub(r"^https://(?:github\.com/)?|\.git$", "", url)
        self.parents: dict[str, list[str]] = {}
        self.by_cve: dict[str, set[str]] = {}
        self.by_issue: dict[tuple[str, str], set[str]] = {}
        self.fossil: dict[str, str] = {}
        self.releases: set[str] = set()

    def git(self, *arguments: str, given: bytes | None = None, check: bool = True) -> bytes:
        environment = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "LC_ALL": "C"}
        done = subprocess.run(["git", "-c", "core.hooksPath=/dev/null", "-c", "gc.auto=0", "-c", "maintenance.auto=false", *arguments],
                              input=given if given is not None else b"", capture_output=True, env=environment, check=False)
        if check and done.returncode:
            raise ValueError(f"git {arguments[-1][:80]} failed for {self.url}: {done.stderr.decode('utf-8', 'replace')[-300:]}")
        return done.stdout

    def _at(self, *arguments: str, given: bytes | None = None, check: bool = True) -> bytes:
        return self.git("-C", str(self.folder), *arguments, given=given, check=check)

    def open(self) -> None:
        if (self.folder / "complete").is_file():
            if not self.offline:
                self._at("fetch", "--quiet", "--filter=blob:none", "--tags", "--force", "origin", "+refs/heads/*:refs/heads/*")
        elif self.offline:
            raise ValueError(f"{self.url} is not in the cache")
        else:
            self.folder.parent.mkdir(parents=True, exist_ok=True)
            if self.folder.exists():
                raise ValueError(f"{self.folder} is an unfinished clone; remove it and start again")
            self.git("clone", "--quiet", "--bare", "--filter=blob:none", self.url, str(self.folder))
            (self.folder / "complete").write_text(self.url + "\n", encoding="utf-8")
        for line in self._at("for-each-ref", "--format=%(objectname) %(*objectname)", "refs/tags").decode().splitlines():
            self.releases.update(line.split())
        for record in self._at("log", "--all", "--format=%H%x00%P%x00%B%x01").decode("utf-8", "replace").split("\x01"):
            commit, _, rest = record.strip("\n").partition("\0")
            if not commit:
                continue
            parents, _, message = rest.partition("\0")
            self.parents[commit] = parents.split()
            if match := re.search(r"^FossilOrigin-Name: ([0-9a-f]{40,64})", message, re.MULTILINE):
                self.fossil[match.group(1)] = commit
            if re.match(r"(?i)revert\b", message):
                continue
            for cve in _CVE.findall(message):
                self.by_cve.setdefault(cve, set()).add(commit)
            for number in re.findall(r"(?i)(?:\(#|pull request #|\bGH-|(?:fix(?:es|ed)?|close[sd]?|resolve[sd]?):?\s+(?:issue\s*)?#|/(?:issues|pull|merge_requests)/)(\d+)\b", message):
                self.by_issue.setdefault(("#", number), set()).add(commit)
            for number in re.findall(r"(?i)(?:\bbpo-|\bIssue #)(\d+)\b", message):
                self.by_issue.setdefault(("bpo", number), set()).add(commit)
        self.sorted = sorted(self.parents)

    def resolve(self, name: str) -> str | None:
        from bisect import bisect_left
        if name in self.parents:
            return name
        for table in (self.sorted, sorted(self.fossil) if self.fossil else []):
            at = bisect_left(table, name)
            hits = [item for item in table[at:at + 2] if item.startswith(name)]
            if len(hits) == 1:
                return self.fossil.get(hits[0], hits[0])
        return None

    def changes(self, commit: str) -> list[tuple[str, str, str]]:
        """(path, blob before, blob after) against the first parent; zeros stand for a file that isn't there."""
        parents = self.parents[commit]
        if not parents:
            return []
        rows = []
        for part in self._at("diff-tree", "-r", "-z", "--no-renames", parents[0], commit).decode("utf-8", "replace").split("\0:"):
            head, _, path = part.lstrip(":").partition("\0")
            fields = head.split()
            if len(fields) == 5 and fields[0] != "160000" and fields[1] != "160000":
                rows.append((path.rstrip("\0"), fields[2], fields[3]))
        return rows

    def fetch(self, blobs: Iterable[str]) -> None:
        wanted = sorted({item for item in blobs if item.strip("0")})
        have = {line.split()[0] for line in self._at("cat-file", "--batch-check", "--batch-all-objects").decode().splitlines()} if wanted else set()
        missing = [item for item in wanted if item not in have]
        if missing and self.offline:
            raise ValueError(f"{len(missing)} files of {self.url} are not in the cache")
        for at in range(0, len(missing), 400):
            self._at("-c", "fetch.negotiationAlgorithm=noop", "fetch", "--quiet", "--no-tags", "--no-write-fetch-head", "--filter=blob:none", "--stdin", "origin",
                     given="\n".join(missing[at:at + 400]).encode() + b"\n")

    def text(self, blob: str) -> str:
        return self._at("cat-file", "blob", blob).decode("utf-8", "replace") if blob.strip("0") else ""


# --- what a fix changed -----------------------------------------------------------------------------------------

def changed_functions(path: str, before: str, after: str) -> list[dict]:
    """Functions of the file before the fix whose code differs afterwards, by the name they had before."""
    old, new = _bodies(before), _bodies(after)
    program = {"program": True} if "main" in old or "main" in new else {}
    return [{**program, "name": name, "file": path, "before": sorted(hashes - new.get(name, set())), "after": sorted(new.get(name, set()) - hashes)}
            for name, hashes in sorted(old.items()) if hashes != new.get(name, set())]


def _bodies(text: str) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {}
    for item in read_definitions(text):
        if item.kind == "function":
            found.setdefault(item.qualified, set()).add(function_hash(text[item.start:item.end]))
    return found


def file_kind(path: str) -> str:
    source, name = path.lower().endswith(SOURCE_SUFFIXES), PurePosixPath(path).name.casefold()
    if _NOT_PRODUCT.search(path) or (name.startswith("version.") if source else name != "cmakelists.txt" and _TEXT.search(path)):
        return "tests_or_docs"
    if source:
        return "code"
    return "build" if _BUILD.search(path) else "other_language"


def describe(repository: Repository, commit: str, found_by: Iterable[str]) -> dict:
    """What one commit changed. ``kind`` says whether it can be a fix in C or C++ code at all."""
    changes = repository.changes(commit)
    kinds = {path: file_kind(path) for path, _before, _after in changes}
    row: dict = {"repository": repository.name, "commit": commit, "found_by": sorted(found_by), "file_count": len(changes),
                 "files": sorted(path for path, kind in kinds.items() if kind != "tests_or_docs")[:20], "functions": []}
    if len(changes) > MAX_FILES:
        return {**row, "kind": "too_large", "files": row["files"][:5]}
    present = set(kinds.values())
    if not present - {"tests_or_docs"}:
        return {**row, "kind": "tests_or_docs_only"}
    if "code" not in present:
        return {**row, "kind": "other_language" if "other_language" in present else "outside_functions"}
    code = [item for item in changes if kinds[item[0]] == "code"]
    for path, before, after in code:
        row["functions"] += changed_functions(path, repository.text(before), repository.text(after))
    return {**row, "kind": "code" if row["functions"] else "outside_functions"}


def conclude(library: str, cve: str, commits: list[dict], named: bool, has_repository: bool) -> dict:
    """One row. Commits that hold no C function stay in it only when no other commit does."""
    useful = [item for item in commits if item["kind"] == "code"]
    names = {item["name"] for commit in useful for item in commit["functions"] if not item.get("program")}
    if useful and not names:
        state = "only_in_a_program"
    elif useful:
        state = CANDIDATES if len(names) <= MANY_FUNCTIONS else WEAK
    elif commits:
        kinds = [item["kind"] for item in commits]
        state = next(kind for kind in ("outside_functions", "other_language", "too_large", "tests_or_docs_only") if kind in kinds)
    elif not has_repository:
        state = "no_repository"
    else:
        state = "commit_not_found" if named else "no_commit_known"
    kept = [dict(item) for item in useful or commits]
    if state == WEAK:
        for item in kept:
            item["function_count"] = len(item["functions"])
            item["functions"] = [{"name": row["name"], "file": row["file"]} for row in item["functions"][:40]]
    return {"cve_id": cve, "library": library, "state": state, **({"commits": kept} if kept else {})}


def _library(signature: Signature, cves: Mapping[str, set[str]], folder: Path, offline: bool) -> list[dict]:
    """All rows of one library. ``cves`` holds the links that public records give for each CVE."""
    repositories = []
    for url in signature.repositories:
        repository = Repository(url, folder / re.sub(r"[^A-Za-z0-9.-]+", "_", url.split("://", 1)[1]), offline)
        repository.open()
        repositories.append(repository)
    chosen: dict[str, tuple[list[tuple[Repository, str, set[str]]], bool]] = {}
    for cve, urls in sorted(cves.items()):
        found: dict[str, tuple[Repository, set[str]]] = {}
        ids = commit_ids(urls)
        issues = issue_numbers(urls, signature.repositories)
        for repository in repositories:
            for name in ids:
                commit = repository.resolve(name)
                if commit and commit not in repository.releases:
                    found.setdefault(commit, (repository, set()))[1].add("reference")
            for commit in repository.by_cve.get(cve, ()):
                found.setdefault(commit, (repository, set()))[1].add("commit_message")
            for issue in issues:
                hits = repository.by_issue.get(issue, set())
                if len(hits) <= MAX_BY_ISSUE:
                    for commit in hits:
                        found.setdefault(commit, (repository, set()))[1].add("issue")
        linked = [item for item in found.items() if "reference" in item[1][1]]
        by_name = [item for item in found.items() if "commit_message" in item[1][1]]
        rest = linked or by_name or list(found.items())
        chosen[cve] = [(repository, commit, how) for commit, (repository, how) in sorted(rest)][:MAX_COMMITS], bool(ids)
    for repository in repositories:
        blobs: set[str] = set()
        for commit in {commit for items, _named in chosen.values() for owner, commit, _how in items if owner is repository}:
            changes = repository.changes(commit)
            if len(changes) <= MAX_FILES:
                blobs.update(blob for path, before, after in changes if file_kind(path) == "code" for blob in (before, after))
        repository.fetch(blobs)
    done: dict[str, dict] = {}
    rows = []
    for cve, (items, named) in chosen.items():
        for repository, commit, _how in items:
            if commit not in done:
                done[commit] = describe(repository, commit, ())
        rows.append(conclude(signature.library, cve, [{**done[commit], "found_by": sorted(how)} for _repository, commit, how in items], named, bool(repositories)))
    return rows


def supported(feeds: Feeds, signatures: Mapping[str, Signature]) -> dict[str, set[str]]:
    """Every CVE that the feeds list for each library of the table, whatever the product uses."""
    return {name: {str(row["cve_number"]) for row in _range_rows(feeds, name, item)} for name, item in sorted(signatures.items())}


def refresh(feeds_root: Path, cache: Path, destination: Path, *, offline: bool = False, connections: int = 6, only: Sequence[str] = ()) -> dict:
    """Write the pinned file and return its counts."""
    signatures = load_signatures()
    chosen = snapshots(feeds_root)
    feeds = open_feeds(chosen)
    if "cve-bin-tool" not in feeds.stores:
        raise ValueError(f"{feeds_root} has no vulnerability feed; sync it first")
    try:
        cves = supported(feeds, signatures)
        provenance = {name: {"snapshot_id": row["snapshot_id"], "date": row["date"]} for name, row in sorted(feeds.provenance.items()) if name in ("cve-bin-tool", "nvd")}
    finally:
        feeds.close()
    if only:
        cves = {name: cves[name] for name in only}
    wanted = set().union(*cves.values())
    print(f"{len(wanted)} CVEs of {len(cves)} libraries", file=sys.stderr)
    links = nvd_references(feeds_root / "nvd" / "blobs", wanted)
    program_only: set[str] = set()
    with ThreadPoolExecutor(connections) as pool:
        def records(name: str) -> list[dict]:
            found = _get(OSV + name, cache / "osv" / f"{name}.json", offline)
            return [found, *(item for alias in found["aliases"] if (item := _get(OSV + alias, cache / "osv" / f"{alias}.json", offline)))] if found else []

        for cve, found in zip(sorted(wanted), pool.map(records, sorted(wanted)), strict=True):
            for record in found:
                links.setdefault(cve, set()).update([*record["references"], *(f"commit/{item}" for item in record["commits"])])
                if record["program_only"]:
                    program_only.add(cve)
    print(f"{sum(bool(commit_ids(item)) for item in links.values())} CVEs link to a commit", file=sys.stderr)
    rows: list[dict] = []
    for name, found in _in_parallel(signatures, cves, links, cache / "repositories", offline):
        found = [{**row, "state": "only_in_a_program"} if row["cve_id"] in program_only else row for row in found]
        rows += found
        print(f"{name}: {dict(sorted(Counter(row['state'] for row in found).items()))}", file=sys.stderr)
    counts = dict(sorted(Counter(row["state"] for row in rows).items()))
    write(destination, {"generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "feeds": provenance, "states": counts,
                        "contents": "names, commit ids and hashes of public fixes; no upstream code"}, rows)
    return {"output": str(destination), "rows": len(rows), "states": counts}


def _in_parallel(signatures: Mapping[str, Signature], cves: Mapping[str, set[str]], links: Mapping[str, set[str]], folder: Path,
                 offline: bool) -> Iterator[tuple[str, list[dict]]]:
    from concurrent.futures import ProcessPoolExecutor, as_completed
    from .workers import start
    with ProcessPoolExecutor(3, initializer=start) as pool:
        waiting = {pool.submit(_library, signatures[name], {cve: links.get(cve, set()) for cve in items}, folder, offline): name
                   for name, items in sorted(cves.items(), key=lambda item: -len(item[1]))}
        for done in as_completed(waiting):
            yield waiting[done], done.result()


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m appsec_review.library_reachability.fix_commit_refresh", description=__doc__.split("\n\n")[0])
    parser.add_argument("--feeds-root", type=Path, default=ROOT / "data/feeds", help="synced vulnerability feeds (default: data/feeds)")
    parser.add_argument("--cache-dir", type=Path, default=ROOT / "data/caches/library-fix-commits", help="clones and answers, kept for the next refresh")
    parser.add_argument("--output", type=Path, default=PINNED, help="pinned file to write (default: the one the check reads)")
    parser.add_argument("--library", action="append", default=[], help="only this library, for a trial; needs --output")
    parser.add_argument("--offline", action="store_true", help="use only what the cache holds")
    args = parser.parse_args(argv)
    try:
        unknown = sorted(set(args.library) - set(load_signatures()))
        if unknown:
            raise ValueError(f"no such library: {', '.join(unknown)}")
        if args.library and args.output == PINNED:
            raise ValueError("--library needs --output: the pinned file always covers every library")
        summary = refresh(args.feeds_root, args.cache_dir.resolve(), args.output, offline=args.offline, only=args.library)
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(summary, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
