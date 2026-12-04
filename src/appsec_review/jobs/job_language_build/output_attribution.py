"""Execution-capture attribution of native build output to dependency or target content.

Two observations come from the capture the job already records:

- **Fetched trees.** The writer of every file the build creates is the image its pid was
  running, so a created directory whose build-system file a fetcher (``git``, ``curl``,
  ``tar``, ``cmake -E tar``, ``meson subprojects``) wrote, and whose created files fetchers
  mostly wrote, is a dependency source root.
- **Dependency outputs.** A compiler or linker output whose inputs all lie in dependency source
  roots, or are themselves dependency outputs, is dependency output. The highest directory
  holding only such outputs, and nothing the snapshot or the target's own sources hold, is a
  dependency output root. A directory mixing target and dependency outputs is never
  reclassified; its dependency outputs are returned for individual tagging.

An incomplete capture disables both and raises ``build-output-capture-incomplete``.
"""

from __future__ import annotations

from bisect import bisect_right
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from heapq import heappop, heappush
import posixpath
from typing import Any

from appsec_review.container_runtime.capture_files import resolve_file_events
from appsec_review.jobs.job_language_build.native_layout import (
    BUILD_SYSTEM_FILES, DEPENDENCY_BOOKKEEPING, DEPENDENCY_OUTPUT, DEPENDENCY_SOURCE, WORKSPACE_LOGICAL,
    LayoutRoot, Preexisting, collapse,
)

CAPTURE_INCOMPLETE_GAP = "build-output-capture-incomplete"
_FETCHERS = frozenset({"curl", "wget", "tar", "bsdtar", "gtar", "unzip", "gzip", "gunzip", "xz", "unxz",
                       "bzip2", "bunzip2", "zstd", "unzstd", "7z", "7za", "patch"})
_CREATING = frozenset({"write", "read-write", "rename-target", "link-target"})


@dataclass(frozen=True, slots=True)
class Attribution:
    roots: list[LayoutRoot] = field(default_factory=list)
    # Dependency-sourced outputs that share a directory with target outputs.
    tagged_outputs: tuple[str, ...] = ()
    gaps: list[str] = field(default_factory=list)


def is_fetcher(executable: str, argv: Sequence[str]) -> bool:
    """Whether an exec image downloads or unpacks content rather than compiling it."""
    name = posixpath.basename(executable)
    if name in _FETCHERS or name == "git" or name.startswith("git-"):
        return True
    arguments = [str(value) for value in argv[1:]]
    if name == "cmake":
        return "-P" in arguments or any(arguments[index:index + 2] == ["-E", "tar"]
                                        for index in range(len(arguments)))
    if name == "meson" or (name.startswith("python") and arguments
                           and posixpath.basename(arguments[0]) in {"meson", "meson.py"}):
        return "subprojects" in arguments
    return False


def _key(event: Mapping[str, Any]) -> tuple[int, int]:
    return int(event.get("timestamp_ns", 0)), int(event.get("ordinal", 0))


def _images(events: Sequence[Mapping[str, Any]]) -> dict[int, tuple[list[tuple[int, int]], list[bool]]]:
    """Per pid, the time-ordered fetcher flag of the image it ran, inherited across forks."""
    timeline: dict[int, tuple[list[tuple[int, int]], list[bool]]] = {}

    def current(pid: int, at: tuple[int, int]) -> bool | None:
        keys, flags = timeline.get(pid, ([], []))
        index = bisect_right(keys, at) - 1
        return flags[index] if index >= 0 else None

    def record(pid: int, at: tuple[int, int], fetcher: bool) -> None:
        keys, flags = timeline.setdefault(pid, ([], []))
        keys.append(at)
        flags.append(fetcher)

    for event in sorted((item for item in events if item.get("kind") in {"process_exec", "process_fork"}),
                        key=_key):
        pid, at = int(event.get("pid", 0)), _key(event)
        if event["kind"] == "process_fork":
            inherited = current(pid, at)
            if inherited is not None:
                record(int(event.get("child_pid", -1)), at, inherited)
        elif event.get("result") == 0 and isinstance(event.get("executable"), str):
            argv = event.get("argv") if isinstance(event.get("argv"), list) else []
            record(pid, at, is_fetcher(str(event["executable"]), argv))
    return timeline


def created_writers(captures: Iterable[Sequence[Mapping[str, Any]]], *, initial_directory: str,
                    preexisting: Preexisting) -> dict[str, bool]:
    """Workspace-relative created files mapped to whether a fetcher created them last."""
    writers: dict[str, bool] = {}
    for events in captures:
        timeline = _images(events)
        resolved, _skipped = resolve_file_events(events, initial_directory)
        for event in resolved:
            if not event.succeeded:
                continue
            if not (event.path.startswith(WORKSPACE_LOGICAL + "/")):
                continue
            relative = event.path[len(WORKSPACE_LOGICAL) + 1:]
            if event.operation in {"unlink", "rename-source"}:
                writers.pop(relative, None)
                continue
            if event.operation not in _CREATING or not (event.creates or relative in writers):
                continue
            if preexisting.has_files_under(relative):
                continue
            keys, flags = timeline.get(event.pid, ([], []))
            index = bisect_right(keys, (event.timestamp_ns, event.ordinal)) - 1
            writers[relative] = bool(flags[index]) if index >= 0 else False
    return writers


def _under(path: str, root: str) -> bool:
    return path == root or path.startswith(root + "/")


def fetched_roots(writers: Mapping[str, bool], preexisting: Preexisting, *, evidence_ref: str
                  ) -> list[LayoutRoot]:
    """Created directories a fetcher populated, each holding its own build-system file."""
    candidates = sorted({posixpath.dirname(path) for path, fetched in writers.items()
                         if fetched and posixpath.basename(path) in BUILD_SYSTEM_FILES})
    shallowest: list[str] = []
    for candidate in candidates:
        if candidate and not any(_under(candidate, kept) for kept in shallowest):
            shallowest.append(candidate)
    roots: list[LayoutRoot] = []
    for directory in shallowest:
        if not preexisting.created(directory):
            continue
        inside = [fetched for path, fetched in writers.items() if _under(path, directory)]
        fetched = sum(inside)
        if fetched * 2 <= len(inside):
            continue
        base = posixpath.basename(directory)
        name = base[:-4] if base.endswith("-src") and len(base) > 4 else base
        reason = (f"created during the build; {fetched} of {len(inside)} created files written by a fetcher "
                  f"and it holds its own build-system file")
        roots.append(LayoutRoot(directory, DEPENDENCY_SOURCE, "execution-capture", "high", name, reason,
                                evidence_ref))
        parent = posixpath.dirname(directory)
        prefix = posixpath.dirname(parent)
        if posixpath.basename(parent) == "src" and posixpath.basename(prefix) == f"{base}-prefix":
            # ExternalProject: <name>-prefix/src/<name> with -build, -stamp and tmp beside it.
            for path, role in ((f"{parent}/{base}-build", DEPENDENCY_OUTPUT),
                               (f"{parent}/{base}-stamp", DEPENDENCY_BOOKKEEPING),
                               (f"{prefix}/tmp", DEPENDENCY_BOOKKEEPING)):
                if preexisting.created(path) and any(_under(file, path) for file in writers):
                    roots.append(LayoutRoot(path, role, "execution-capture", "high", name,
                                            f"ExternalProject layout beside fetched {directory}", evidence_ref))
    return roots


def _paths(values: object) -> list[str]:
    result: list[str] = []
    for value in values if isinstance(values, list) else []:
        path = value.get("workspace_path") if isinstance(value, Mapping) else value
        if isinstance(path, str) and path:
            result.append(path)
    return result


_UNSET = object()
_MANY = object()
_Edge = tuple[list[str], list[str], str]


def _join_names(left: object, right: object) -> object:
    if left is None:
        return right
    if right is None:
        return left
    if left is _MANY or right is _MANY:
        return _MANY
    return left if left == right else _MANY


def _source_lookup(sources: Mapping[str, str], source_roots: Sequence[str]) -> Callable[[str], str | None]:
    if not source_roots:
        return lambda _path: None
    irregular = any(not root or root.endswith("/") for root in source_roots)
    cache: dict[str, str | None] = {}

    def source_of(path: str) -> str | None:
        cached = cache.get(path, _UNSET)
        if cached is not _UNSET:
            return cached  # type: ignore[return-value]
        matched: str | None = None
        if irregular:
            matched = next((root for root in source_roots if _under(path, root)), None)
        else:
            slash = path.find("/")
            while slash != -1:
                if slash > 0:
                    prefix = path[:slash]
                    if prefix in sources:
                        matched = prefix
                        break
                slash = path.find("/", slash + 1)
            else:
                if path in sources:
                    matched = path
        cache[path] = matched
        return matched

    return source_of


def _propagate_dependencies(
    edges: Sequence[_Edge],
    source_of: Callable[[str], str | None],
) -> tuple[dict[str, str], dict[str, list[int]]]:
    """Classify dependency outputs in exact fixed-point pass/row order via a ready queue."""
    dependency: dict[str, str] = {}
    consumers: dict[str, list[int]] = {}
    producer_edges: dict[str, list[int]] = {}
    remaining = [0] * len(edges)
    ready: list[tuple[int, int]] = []

    for edge_idx, (outputs, inputs, _origin) in enumerate(edges):
        if inputs:
            for output in outputs:
                producer_edges.setdefault(output, []).append(edge_idx)
        if not outputs or not inputs:
            continue
        unsatisfied = {path for path in inputs if source_of(path) is None}
        if not unsatisfied:
            ready.append((0, edge_idx))
        else:
            remaining[edge_idx] = len(unsatisfied)
            for path in unsatisfied:
                consumers.setdefault(path, []).append(edge_idx)

    while ready:
        pass_num, edge_idx = heappop(ready)
        outputs, _inputs, origin = edges[edge_idx]
        for output in outputs:
            if output in dependency:
                continue
            dependency[output] = origin
            for consumer_idx in consumers.get(output, ()):
                remaining[consumer_idx] -= 1
                if remaining[consumer_idx] == 0:
                    next_pass = pass_num if consumer_idx > edge_idx else pass_num + 1
                    heappush(ready, (next_pass, consumer_idx))

    return dependency, producer_edges


def _blocked_directories(
    edges: Sequence[_Edge],
    dependency: Mapping[str, str],
    source_roots: Sequence[str],
    source_of: Callable[[str], str | None],
) -> set[str]:
    blocked: set[str] = set()

    def block_ancestors(path: str) -> None:
        current = path
        while current and current not in blocked:
            blocked.add(current)
            slash = current.rfind("/")
            current = current[:slash] if slash > 0 else ""

    for root in source_roots:
        block_ancestors(root)
    for outputs, inputs, _origin in edges:
        for output in outputs:
            if output not in dependency:
                block_ancestors(output)
        for path in inputs:
            if path not in dependency and source_of(path) is None:
                block_ancestors(path)
    return blocked


def _name_resolver(
    edges: Sequence[_Edge],
    producer_edges: Mapping[str, Sequence[int]],
    sources: Mapping[str, str],
    source_of: Callable[[str], str | None],
) -> Callable[[str], str]:
    """Memoized SCC ancestry join: one shared walk across paths and producer edges."""
    memo: dict[str | int, object] = {}

    def name_of(start: str) -> str:
        cached = memo.get(start, _UNSET)
        if cached is not _UNSET:
            return cached if isinstance(cached, str) else ""

        index_of: dict[str | int, int] = {}
        lowlink: dict[str | int, int] = {}
        local_val: dict[str | int, object] = {}
        scc_stack: list[str | int] = []
        call_stack: list[tuple[str | int, Sequence[str | int], int]] = []
        next_index = 0

        def push(node: str | int) -> None:
            nonlocal next_index
            index_of[node] = lowlink[node] = next_index
            next_index += 1
            scc_stack.append(node)
            if isinstance(node, str):
                root = source_of(node)
                local_val[node] = sources[root] if root is not None else None
                neighbors: Sequence[str | int] = producer_edges.get(node, ())
            else:
                local_val[node] = None
                neighbors = edges[node][1]
            call_stack.append((node, neighbors, 0))

        push(start)
        while call_stack:
            node, neighbors, pos = call_stack[-1]
            if pos < len(neighbors):
                call_stack[-1] = (node, neighbors, pos + 1)
                nxt = neighbors[pos]
                memo_val = memo.get(nxt, _UNSET)
                if memo_val is not _UNSET:
                    local_val[node] = _join_names(local_val[node], memo_val)
                elif nxt not in index_of:
                    push(nxt)
                elif index_of[nxt] < lowlink[node]:
                    lowlink[node] = index_of[nxt]
                continue

            call_stack.pop()
            if lowlink[node] == index_of[node]:
                scc_val: object = None
                scc_members: list[str | int] = []
                while True:
                    member = scc_stack.pop()
                    scc_members.append(member)
                    scc_val = _join_names(scc_val, local_val[member])
                    if type(member) is type(node) and member == node:
                        break
                for member in scc_members:
                    memo[member] = scc_val

            if call_stack:
                parent = call_stack[-1][0]
                memo_val = memo.get(node, _UNSET)
                if memo_val is not _UNSET:
                    local_val[parent] = _join_names(local_val[parent], memo_val)
                elif lowlink[node] < lowlink[parent]:
                    lowlink[parent] = lowlink[node]

        resolved = memo[start]
        return resolved if isinstance(resolved, str) else ""

    return name_of


def dependency_outputs(rows: Sequence[Mapping[str, Any]], sources: Mapping[str, str], *, build_dir: str,
                       preexisting: Preexisting) -> tuple[list[LayoutRoot], tuple[str, ...]]:
    """Dependency output roots, plus dependency outputs left in mixed directories."""
    edges: list[_Edge] = [
        (_paths(row.get("outputs")), _paths(row.get("inputs")), str(row.get("origin") or "execution-capture"))
        for row in rows
    ]
    source_roots = sorted(sources)
    source_of = _source_lookup(sources, source_roots)
    dependency, producer_edges = _propagate_dependencies(edges, source_of)
    blocked = _blocked_directories(edges, dependency, source_roots, source_of)
    eligible_cache: dict[str, bool] = {}

    def eligible(directory: str) -> bool:
        cached = eligible_cache.get(directory)
        if cached is not None:
            return cached
        ok = (bool(directory) and directory != build_dir
              and directory not in blocked and preexisting.created(directory))
        eligible_cache[directory] = ok
        return ok

    name_of = _name_resolver(edges, producer_edges, sources, source_of)
    found: dict[str, tuple[str, str]] = {}
    tagged: list[str] = []
    for output, origin in sorted(dependency.items()):
        if source_of(output) is not None:
            continue  # built inside its own source root, already supply-chain content
        directory, best = posixpath.dirname(output), None
        while eligible(directory):
            best = directory
            nxt = posixpath.dirname(directory)
            if nxt == directory:
                break
            directory = nxt
        if best is None:
            tagged.append(output)
            continue
        current = found.get(best)
        if current is not None and current[1] == "":
            found[best] = (current[0], "")
        else:
            name = name_of(output)
            found[best] = (origin if current is None else current[0],
                           name if current is None or current[1] == name else "")
    roots = [LayoutRoot(root, DEPENDENCY_OUTPUT, "execution-capture", "fact",
                        name or posixpath.basename(root),
                        "every captured compile and link output under it has only dependency-source inputs",
                        origin)
             for root, (origin, name) in found.items()]
    return collapse(roots), tuple(tagged)


def attribute(captures: Iterable[Sequence[Mapping[str, Any]]], rows: Sequence[Mapping[str, Any]], *,
              capture_complete: bool, preexisting: Preexisting, initial_directory: str, build_dir: str,
              dependency_sources: Mapping[str, str], evidence_ref: str = "execution-capture") -> Attribution:
    """Attribute created trees and compile outputs; known dependency sources seed the output pass."""
    if not capture_complete:
        return Attribution(gaps=[f"{CAPTURE_INCOMPLETE_GAP}: capture-basis build-output classification "
                                 "disabled; layout metadata and heuristics still apply"])
    writers = created_writers(captures, initial_directory=initial_directory, preexisting=preexisting)
    fetched = fetched_roots(writers, preexisting, evidence_ref=evidence_ref)
    sources = dict(dependency_sources)
    for root in fetched:
        if root.role == DEPENDENCY_SOURCE and not any(_under(root.root, known) for known in sources):
            sources[root.root] = root.name
    outputs, tagged = dependency_outputs(rows, sources, build_dir=build_dir, preexisting=preexisting)
    return Attribution(roots=fetched + outputs, tagged_outputs=tagged)
