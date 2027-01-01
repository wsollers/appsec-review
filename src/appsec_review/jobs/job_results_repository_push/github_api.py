"""Publish a set of files as one commit through the GitHub Git database API, within GitHub's rate limits.

Limits and the required reactions: https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api
and https://docs.github.com/en/rest/using-the-rest-api/best-practices-for-using-the-rest-api.
"""
from __future__ import annotations

import base64
from collections import deque
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
import hashlib
import http.client
import json
import math
import re
from typing import Any
import urllib.parse

from .settings import validate_allowed_repository

GITHUB_API_ORIGIN = "https://api.github.com"
# Exists only in the commit that gives an empty repository its first branch; the next commit removes it.
BOOTSTRAP_FILENAME = ".results-archive-init"

# GitHub allows about 80 content-creating requests per minute and 500 per hour, and asks for one second between them.
MUTATION_INTERVAL_SECONDS = 1.0
MUTATIONS_PER_HOUR = 480
HOUR_SECONDS = 3600.0
# GitHub ends a request after 10 seconds, so one tree request stays moderate in both directions.
MAX_TREE_ENTRIES = 200
MAX_TREE_CONTENT_BYTES = 4 * 1024 * 1024
MAX_ATTEMPTS = 8
# A batch that fails this often is split instead, because its size may be the reason.
BATCH_ATTEMPTS = 3
MAX_BACKOFF_SECONDS = 60.0
SECONDARY_LIMIT_WAIT_SECONDS = 60.0
REPORTED_WAIT_SECONDS = 30.0
MAX_REF_UPDATES = 3

_MUTATING_METHODS = frozenset({"POST", "PUT", "PATCH"})
_TRANSIENT_STATUSES = frozenset({408, 500, 502, 503, 504})
_RATE_LIMIT_TEXT_RE = re.compile(r"rate limit|abuse detection|submitted too quickly", re.IGNORECASE)
_SHA_RE = re.compile(r"^[0-9a-f]{40}$")

HttpResponse = tuple[int, Mapping[str, str], bytes]
HttpRequester = Callable[[str, str, bytes | None, Mapping[str, str], int], HttpResponse]


class GitHubTransientError(RuntimeError):
    """A request that GitHub couldn't process in any attempt, possibly because of its size."""


@dataclass(frozen=True, slots=True)
class _File:
    data: bytes
    sha: str
    inline: bool


def git_blob_sha(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data, usedforsecurity=False).hexdigest()


def _is_inline_text(data: bytes) -> bool:
    if len(data) > MAX_TREE_CONTENT_BYTES or b"\0" in data:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _sha(document: Any, what: str) -> str:
    value = str((document or {}).get("sha") or "").strip().lower() if isinstance(document, Mapping) else ""
    if _SHA_RE.fullmatch(value) is None:
        raise RuntimeError(f"results_repository_push got no valid SHA for {what}")
    return value


class GitHubClient:
    """Serial requests to one repository. All waiting together never exceeds ``max_wait_seconds``."""

    def __init__(
        self,
        *,
        repository: str,
        token: str,
        timeout_seconds: int,
        max_wait_seconds: int,
        requester: HttpRequester,
        redact: Callable[[str], str],
        sleep: Callable[[float], None],
        clock: Callable[[], float],
        on_wait: Callable[[float, str], None],
    ) -> None:
        self._base = f"{GITHUB_API_ORIGIN}/repos/{validate_allowed_repository(repository, enabled=True)}"
        if not token:
            raise RuntimeError("results_repository_push requires a non-empty GitHub token in the configured token_env")
        self._headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "Content-Type": "application/json",
            "User-Agent": "appsec-review-results-push/1",
        }
        self._timeout = timeout_seconds
        self._max_wait = max_wait_seconds
        self._requester = requester
        self._redact = redact
        self._sleep = sleep
        self._clock = clock
        self._on_wait = on_wait
        self._waited = 0.0
        self._mutations: deque[float] = deque()

    def call(
        self,
        method: str,
        subpath: str,
        payload: Mapping[str, Any] | None = None,
        *,
        allow: Sequence[int] = (200, 201),
        attempts: int = MAX_ATTEMPTS,
    ) -> tuple[int, dict[str, Any]]:
        label = f"results_repository_push GitHub API {method} {subpath}"
        body = json.dumps(payload, separators=(",", ":")).encode("utf-8") if payload is not None else None
        failures = limited = 0
        while True:
            if method in _MUTATING_METHODS:
                self._pace()
            started = self._clock()
            headers: Mapping[str, str] = {}
            status = 0
            try:
                status, raw_headers, raw = self._requester(
                    method, f"{self._base}{subpath}", body, self._headers, self._timeout
                )
            except (OSError, http.client.HTTPException) as error:
                self._waited += max(0.0, self._clock() - started)
                problem = f"{type(error).__name__}: {self._redact(str(error))[:512]}"
            except ValueError as error:
                # The text can quote the Authorization header.
                raise RuntimeError(f"{label} could not be sent ({type(error).__name__})") from None
            else:
                if status in allow:
                    document = json.loads(raw.decode("utf-8")) if raw else {}
                    return status, document if isinstance(document, dict) else {}
                headers = {str(key).lower(): str(value) for key, value in raw_headers.items()}
                text = self._redact(raw.decode("utf-8", errors="replace").strip())[:512]
                problem = f"HTTP {status}" + (f": {text}" if text else "")
                wait = self._rate_limit_wait(status, headers, text, limited)
                if wait is not None:
                    limited += 1
                    self._wait(wait, f"GitHub rate limit ({problem})")
                    continue
                if status == 403:
                    needed = self._redact(headers.get("x-accepted-github-permissions", ""))[:200]
                    raise RuntimeError(
                        f"{label} was refused. This is not a rate limit: the token may not do this"
                        + (f" (needed: {needed})" if needed else "") + f". {problem}"
                    )
                if status == 413:
                    raise GitHubTransientError(f"{label} is too large. {problem}")
                if status not in _TRANSIENT_STATUSES:
                    raise RuntimeError(f"{label} failed. {problem}")
            failures += 1
            if failures >= attempts:
                raise GitHubTransientError(f"{label} failed {failures} times. Last: {problem}") from None
            self._wait(min(MAX_BACKOFF_SECONDS, 2.0 ** (failures - 1)), problem)

    def require_capacity(self, mutations: int) -> None:
        """Fail before an upload for which GitHub's limits alone make the allowed waiting time too short."""
        full, rest = divmod(max(0, mutations - 1), MUTATIONS_PER_HOUR)
        needed = full * HOUR_SECONDS + rest * MUTATION_INTERVAL_SECONDS
        if self._waited + needed > self._max_wait:
            raise RuntimeError(
                f"results_repository_push needs {mutations} content-creating requests, which takes about "
                f"{math.ceil(needed)} seconds within GitHub's limits. That is more than "
                f"max_rate_limit_wait_seconds ({self._max_wait}) allows, so the upload was not started"
            )

    def _rate_limit_wait(self, status: int, headers: Mapping[str, str], text: str, limited: int) -> float | None:
        if status not in (403, 429):
            return None
        # A server that keeps answering "retry now" must not cause a busy loop.
        floor = min(MAX_BACKOFF_SECONDS, 2.0**limited)
        retry_after = headers.get("retry-after", "").strip()
        if retry_after.isdecimal():
            return max(floor, float(retry_after))
        reset = headers.get("x-ratelimit-reset", "").strip()
        if headers.get("x-ratelimit-remaining", "").strip() == "0" and reset.isdecimal():
            # The window is one hour. A longer wait can only come from a wrong local clock.
            return max(floor, min(HOUR_SECONDS + 60.0, float(reset) - self._clock() + 1.0))
        if status == 429 or retry_after or _RATE_LIMIT_TEXT_RE.search(text):
            return SECONDARY_LIMIT_WAIT_SECONDS * 2.0 ** min(limited, 6)
        return None

    def _pace(self) -> None:
        now = self._clock()
        while self._mutations and now - self._mutations[0] >= HOUR_SECONDS:
            self._mutations.popleft()
        if len(self._mutations) >= MUTATIONS_PER_HOUR:
            self._wait(
                min(HOUR_SECONDS, self._mutations[0] + HOUR_SECONDS - now),
                f"pacing: {MUTATIONS_PER_HOUR} content-creating requests in the last hour",
            )
            self._mutations.popleft()
        elif self._mutations:
            remaining = self._mutations[-1] + MUTATION_INTERVAL_SECONDS - now
            if remaining > 0:
                self._wait(min(MUTATION_INTERVAL_SECONDS, remaining), "pacing")
        self._mutations.append(self._clock())

    def _wait(self, seconds: float, reason: str) -> None:
        if self._waited + seconds > self._max_wait:
            raise RuntimeError(
                f"results_repository_push would have to wait {math.ceil(seconds)} more seconds after "
                f"{math.ceil(self._waited)}, which exceeds max_rate_limit_wait_seconds ({self._max_wait}). "
                f"Reason: {reason}"
            )
        if seconds >= REPORTED_WAIT_SECONDS:
            self._on_wait(seconds, reason)
        self._waited += seconds
        self._sleep(seconds)


def publish_files(
    client: GitHubClient,
    *,
    branch: str,
    archive_subpath: str,
    files: Sequence[tuple[str, bytes]],
) -> str:
    """Commit ``files`` below ``archive_subpath`` and move the branch to that commit as the very last request."""
    wanted = {
        path: _File(data=data, sha=git_blob_sha(data), inline=_is_inline_text(data)) for path, data in files
    }
    publication = _Publication(client, archive_subpath, wanted)
    quoted_branch = urllib.parse.quote(branch, safe="/")
    for _ in range(MAX_REF_UPDATES):
        parent, branch_exists = _resolve_parent(client, branch, quoted_branch, archive_subpath)
        _, commit = client.call("GET", f"/git/commits/{parent}", allow=(200,))
        base_tree = _sha(commit.get("tree"), "the tree of the parent commit")
        tree = publication.build(base_tree)
        head = parent
        if tree != base_tree:
            _, created = client.call(
                "POST",
                "/git/commits",
                {"message": f"Publish review results for {archive_subpath}", "tree": tree, "parents": [parent]},
                allow=(201,),
            )
            head = _sha(created, "the new commit")
        elif branch_exists:
            return parent
        if branch_exists:
            status, _ = client.call(
                "PATCH", f"/git/refs/heads/{quoted_branch}", {"sha": head, "force": False}, allow=(200, 422)
            )
        else:
            status, _ = client.call(
                "POST", "/git/refs", {"ref": f"refs/heads/{branch}", "sha": head}, allow=(201, 422)
            )
        if status != 422:
            return head
        # Another push moved the branch, or the answer to a successful update was lost. The next round finds out.
    raise RuntimeError("results_repository_push failed to advance branch ref after concurrent updates")


def _resolve_parent(
    client: GitHubClient, branch: str, quoted_branch: str, archive_subpath: str
) -> tuple[str, bool]:
    """Return the commit to build on, and whether the branch itself exists already."""
    def head_of(quoted: str) -> tuple[int, str]:
        status, ref = client.call("GET", f"/git/ref/heads/{quoted}", allow=(200, 404, 409))
        return status, _sha(ref.get("object"), "the head of the branch") if status == 200 else ""

    status, head = head_of(quoted_branch)
    if status == 200:
        return head, True
    if status == 404:
        _, repository = client.call("GET", "", allow=(200,))
        status, head = head_of(urllib.parse.quote(str(repository.get("default_branch") or "main"), safe="/"))
        if status == 200:
            return head, False
    # The Git database API refuses an empty repository, so a file without results creates the first commit.
    client.call(
        "PUT",
        f"/contents/{BOOTSTRAP_FILENAME}",
        {
            "message": f"Initialize review results archive for {archive_subpath}",
            "content": base64.b64encode(b"Results are being uploaded.\n").decode("ascii"),
            "branch": branch,
        },
        allow=(200, 201, 409, 422),
    )
    status, head = head_of(quoted_branch)
    if status != 200:
        raise RuntimeError("results_repository_push could not create the first commit of an empty repository")
    return head, True


class _Publication:
    """The wanted files, and which of their contents GitHub already has."""

    def __init__(self, client: GitHubClient, archive_subpath: str, wanted: Mapping[str, _File]) -> None:
        self._client = client
        self._archive = archive_subpath
        self._wanted = wanted
        self._stored: set[str] = set()

    def build(self, base_tree: str) -> str:
        """Return a tree with every wanted file on top of ``base_tree``, checked against the local content."""
        published, bootstrap = self._published(base_tree)
        changed = self._differing(published)
        if not changed and not bootstrap:
            return base_tree
        new_blobs = {
            self._wanted[path].sha for path in changed if not self._wanted[path].inline
        } - self._stored
        self._client.require_capacity(len(new_blobs) + sum(1 for _ in self._batches(changed)) + 2)
        self._upload_blobs(path for path in changed if not self._wanted[path].inline)
        tree = self._extend_tree(base_tree, changed, remove_bootstrap=bootstrap)
        altered = self._differing(self._published(tree)[0])
        self._stored.update(self._wanted[path].sha for path in set(changed) - set(altered))
        if altered:
            # Text that GitHub didn't store byte for byte goes up again in the exact form.
            self._upload_blobs(iter(altered))
            tree = self._extend_tree(tree, altered, remove_bootstrap=False)
            if self._differing(self._published(tree)[0]):
                raise RuntimeError("results_repository_push found content on GitHub that differs from the run")
        return tree

    def _differing(self, published: Mapping[str, str]) -> list[str]:
        return [path for path, file in self._wanted.items() if published.get(path) != file.sha]

    def _upload_blobs(self, paths: Iterator[str]) -> None:
        for path in paths:
            file = self._wanted[path]
            if file.sha in self._stored:
                continue
            _, blob = self._client.call(
                "POST",
                "/git/blobs",
                {"content": base64.b64encode(file.data).decode("ascii"), "encoding": "base64"},
                allow=(201,),
            )
            if _sha(blob, path) != file.sha:
                raise RuntimeError(f"results_repository_push blob upload failed for {path}")
            self._stored.add(file.sha)

    def _batches(self, paths: Sequence[str]) -> Iterator[list[str]]:
        batch: list[str] = []
        size = 0
        for path in paths:
            file = self._wanted[path]
            weight = len(file.data) if file.inline and file.sha not in self._stored else 0
            if batch and (len(batch) >= MAX_TREE_ENTRIES or size + weight > MAX_TREE_CONTENT_BYTES):
                yield batch
                batch, size = [], 0
            batch.append(path)
            size += weight
        if batch:
            yield batch

    def _entry(self, path: str) -> dict[str, str]:
        file = self._wanted[path]
        content = (
            {"sha": file.sha} if file.sha in self._stored else {"content": file.data.decode("utf-8")}
        )
        return {"path": path, "mode": "100644", "type": "blob", **content}

    def _extend_tree(self, tree: str, paths: Sequence[str], *, remove_bootstrap: bool) -> str:
        pending = deque(self._batches(paths))
        while pending:
            batch = pending.popleft()
            try:
                _, created = self._client.call(
                    "POST",
                    "/git/trees",
                    {"base_tree": tree, "tree": [self._entry(path) for path in batch]},
                    allow=(201,),
                    attempts=BATCH_ATTEMPTS if len(batch) > 1 else MAX_ATTEMPTS,
                )
            except GitHubTransientError:
                if len(batch) == 1:
                    raise
                middle = len(batch) // 2
                pending.extendleft((batch[middle:], batch[:middle]))
                continue
            tree = _sha(created, "the new tree")
        if remove_bootstrap:
            removal = {"path": BOOTSTRAP_FILENAME, "mode": "100644", "type": "blob", "sha": None}
            _, created = self._client.call(
                "POST", "/git/trees", {"base_tree": tree, "tree": [removal]}, allow=(201,)
            )
            tree = _sha(created, "the new tree")
        return tree

    def _published(self, root_tree: str) -> tuple[dict[str, str], bool]:
        """Return path and blob SHA of every regular file in the archive folder, and whether the placeholder exists."""
        bootstrap = False
        tree = root_tree
        for depth, name in enumerate(self._archive.split("/")):
            entries, _ = self._list(tree)
            if depth == 0:
                bootstrap = any(entry.get("path") == BOOTSTRAP_FILENAME for entry in entries)
            folder = next((e for e in entries if e.get("path") == name and e.get("type") == "tree"), None)
            if folder is None:
                return {}, bootstrap
            tree = _sha(folder, name)
        found: dict[str, str] = {}
        folders = [(self._archive, tree, True)]
        while folders:
            prefix, sha, recursive = folders.pop()
            entries, truncated = self._list(sha, recursive=recursive)
            if truncated:
                if not recursive:
                    raise RuntimeError("results_repository_push archive has a folder that is too large to list")
                folders.append((prefix, sha, False))
                continue
            for entry in entries:
                path = f"{prefix}/{entry.get('path')}"
                if entry.get("type") == "blob" and entry.get("mode") == "100644":
                    found[path] = str(entry.get("sha") or "").lower()
                elif entry.get("type") == "tree" and not recursive:
                    folders.append((path, _sha(entry, path), True))
        return found, bootstrap

    def _list(self, tree: str, *, recursive: bool = False) -> tuple[list[dict[str, Any]], bool]:
        _, document = self._client.call(
            "GET", f"/git/trees/{tree}" + ("?recursive=1" if recursive else ""), allow=(200,)
        )
        entries = document.get("tree")
        return [e for e in entries or () if isinstance(e, dict)], document.get("truncated") is True
