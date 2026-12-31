"""The library analysis from collected facts to rows. The job and the operator command run this same code."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from concurrent.futures import Future, ProcessPoolExecutor, as_completed
from concurrent.futures.process import BrokenProcessPool
from contextlib import contextmanager
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import time

try:
    import resource
except ImportError:  # Windows
    resource = None

from appsec_review.machine_faults import raise_machine_fault
from appsec_review.runtime.host_sizing import READER_PROCESSES, workers

from . import analysis, callgraph, entry_points, fix_commits, program_answers
from .analysis import ROOTS, Context, Task
from .callgraph import Graph, graph_key, sha256_file
from .functions import FIX_COMMIT, FUNCTION, LIBRARY, code_check, compare_release, compare_with_fix, load_patterns, vulnerable
from .harvest import Feeds, details, harvest, open_feeds
from .images import ImageError, archive_symbols
from .inputs import Gap, RunFacts
from .inventory import FROM_COPY, PROVEN, Copy, Signature, find_copies, load_signatures, marker_rows, normal
from .linkage import (
    CONTAINS, HEADERS_ONLY, LINKED, MIN_FUNCTIONS, NO_ANSWER, STRING_ONLY, Binary, Instance, Knowledge, Layout, link, provide_versions,
)
from .metrics import collect
from .names import same_function, short
from .packed import pack
from .preconditions import load_conditions, unmet
from .recipe import scan
from .score import CANDIDATES_ABSENT, NOT_IN_BINARY, REACHABLE, STATUSES, askable, judge, rank, score, with_program_answer
from .source_graph import COMPILED_SUFFIXES, READER_VERSION, SOURCE_SUFFIXES, Capture, SourceProgram, build, source_prefix
from .workers import start as start_worker

SCHEMA = "appsec-review/library-reachability/1"
ANALYSIS_VERSION = "library-analysis/5"
MIB = 1024 ** 2
_BIG_BINARY = 100 * MIB
# A worker had at most 330 MiB of its own with 74 binaries and 3.6 million functions. This reserves about 500 MiB there.
_WALK_BYTES, _WALK_BYTES_PER_FUNCTION = 256 * MIB, 72

Log = Callable[..., None]


@dataclass(frozen=True, slots=True)
class Options:
    """Settings of one analysis. None of the limits changes a result, except ``max_paths``, which counts what it leaves out."""
    feeds: Mapping[str, Mapping]
    cache: Path
    memory_bytes: int = 4096 * MIB
    processes: int = 4  # 0 does everything in the calling process
    max_paths: int = 5
    environment: Mapping[str, str] = field(default_factory=dict)
    signatures: Path | None = None
    patterns: Path | None = None
    releases: Path | None = None
    fix_commits: Path | None = None  # another file of the refresh than the one in the repository
    declared: tuple = ()  # the operator's ``DeclaredEntryPoint`` list
    program_stores: tuple[Path, ...] = ()  # whole-program call stores of the shared reachability core


class Steps:
    """Time, memory, bytes read and item counts of each step."""

    def __init__(self, log: Log):
        self.log = log
        self.rows: list[dict] = []

    @contextmanager
    def step(self, name: str) -> Iterator[dict]:
        row = {"step": name, "items_in": 0, "items_out": 0, "bytes_read": 0, "reused": 0}
        self.log("LIBRARY_STEP_STARTED", step=name)
        started = time.monotonic()
        try:
            yield row
        finally:
            row["milliseconds"] = int((time.monotonic() - started) * 1000)
            if resource is not None:
                row["peak_rss_bytes"] = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
                row["largest_worker_rss_bytes"] = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss * 1024
            self.rows.append(row)
            self.log("LIBRARY_STEP_FINISHED", **row)

    def progress(self, name: str, done: int, total: int) -> None:
        self.log("LIBRARY_STEP_PROGRESS", step=name, done=done, total=total)


def run(facts: RunFacts, options: Options, out: Path, log: Log) -> dict:
    """Analyse and write ``library-reachability.json``, ``vulnerabilities.jsonl`` and ``traces.jsonl`` to ``out``."""
    return _Analysis(facts, options, out, log).run()


class _Analysis:
    def __init__(self, facts: RunFacts, options: Options, out: Path, log: Log):
        self.facts, self.options, self.out = facts, options, out
        self.steps = Steps(log)
        self.signatures = load_signatures(options.signatures)
        self.patterns = load_patterns(options.patterns)
        self.conditions = load_conditions()
        self.fixes = fix_commits.load(options.fix_commits)
        if self.fixes.problem:
            facts.gap("fix_commits_missing", "functions", f"vulnerable functions come only from advisory texts: {self.fixes.problem}")
        self.declared: dict[str, int] = {}
        self.capture: Capture | None = None
        self.copies: list[Copy] = []
        self.missing: list[dict] = []
        self.source_path: Path | None = None
        self.source_key = ""
        self.source: SourceProgram | None = None
        self.source_metrics: dict = {}
        self.graph_paths: dict[str, Path] = {}
        self.graph_keys: dict[str, str] = {}
        self.graph_metrics: dict[str, dict] = {}
        self.graphs: dict[str, Graph] = {}
        self.archives: dict[str, frozenset[str]] = {}
        self.names: dict[str, frozenset[str]] = {}
        self.library_names: dict[str, str] = {}
        self.instances: list[Instance] = []
        self.modules: dict[str, frozenset[int]] = {}
        self.releases: dict[str, dict] = {}
        self.recipe: dict[str, list[dict]] = {}

    def run(self) -> dict:
        self.out.mkdir(parents=True, exist_ok=True)
        for name in ("source", "graphs", "walks"):
            (self.options.cache / name).mkdir(parents=True, exist_ok=True)
        feeds = open_feeds(self.options.feeds)
        try:
            self._inventory()
            self._source_graph()
            self._binary_graphs()
            self._input_functions()
            self._linkage()
            harvested, facts = self._harvest(feeds)
            rows, traces = self._assess(harvested, facts)
            return self._write(feeds, harvested, rows, traces)
        finally:
            feeds.close()
            if self.source is not None:
                self.source.close()
            for graph in self.graphs.values():
                graph.close()

    # --- what is there --------------------------------------------------------------------------------------

    def _inventory(self) -> None:
        with self.steps.step("inventory") as row:
            if self.facts.captures:
                self.capture = Capture()
                for archive, database in self.facts.captures:
                    try:
                        self.capture.add(archive, source_prefix(database))
                    except (OSError, ValueError) as exc:
                        raise_machine_fault(exc)
                        self.facts.gap("captured_source_unreadable", archive.parent.name, f"its files are not analysed ({type(exc).__name__})")
                row["items_in"] = len(self.capture.files)
                self.copies, self.missing = find_copies(self.capture, self.signatures, self.facts.target_files)
                row["bytes_read"] = self.capture.bytes_read
            for item in self.missing:
                if not item["generated"]:
                    self.facts.gap("compiled_folder_not_in_target", item["folder"],
                                   f"{item['source_files']} source files were compiled that the reviewed target copy doesn't have; "
                                   "other jobs that read only the target copy didn't see them")
            row["items_out"] = len(self.copies)

    def _source_graph(self) -> None:
        if self.capture is None:
            return
        with self.steps.step("source_graph") as row:
            paths = [path for path in self.capture.files if path.lower().endswith(SOURCE_SUFFIXES)]
            calls = hashlib.sha256(json.dumps(self.facts.calls).encode()).hexdigest()
            self.source_key = _digest(READER_VERSION, self.capture.key(paths), calls)
            self.source_path = self.options.cache / "source" / f"{self.source_key}.sqlite"
            row["items_in"] = len(paths)
            if self.source_path.is_file():
                row["reused"] = 1
            else:
                count = workers("library_source", READER_PROCESSES, max(1, len(paths) // 50), fixed=max(1, self.options.processes),
                                ceiling=max(1, self.options.memory_bytes // (512 * MIB)))
                self.source_metrics = build(self.capture, paths, self.source_path, workers=count, code_graph=self.facts.calls,
                                            progress=lambda done: self.steps.progress("source_graph", done, len(paths)))
                row["bytes_read"] = self.source_metrics.get("bytes_read", 0)
            self.source = SourceProgram(self.source_path)
            self.source_metrics = dict(self.source.metrics)
            row["items_out"] = self.source_metrics.get("functions", 0)
            if self.source_metrics.get("files_too_large"):
                self.facts.gap("source_files_too_large", "source", f"{self.source_metrics['files_too_large']} files were not read")

    def _binary_graphs(self) -> None:
        with self.steps.step("binary_graphs") as row:
            markers = marker_rows(self.signatures)
            marker_key = hashlib.sha256(json.dumps(markers).encode()).hexdigest()
            waiting = []
            row["items_in"] = len(self.facts.binaries)
            for binary in self.facts.binaries:
                pdb = self.facts.hashes.get(f"{binary.identity}|pdb", "")
                key = graph_key(self.facts.hashes[binary.identity], pdb, marker_key)
                self.graph_keys[binary.identity] = key
                self.graph_paths[binary.identity] = self.options.cache / "graphs" / f"{key}.sqlite"
                if self.graph_paths[binary.identity].is_file():
                    row["reused"] += 1
                else:
                    waiting.append(binary)
            big = [item for item in waiting if item.path.stat().st_size > _BIG_BINARY]
            small = [item for item in waiting if item.path.stat().st_size <= _BIG_BINARY]
            done = row["reused"]
            for group, worker_bytes in ((big, 2560 * MIB), (small, 768 * MIB)):
                jobs = [(binary, self.graph_paths[binary.identity], markers, self.facts.hashes[binary.identity],
                         self.facts.hashes.get(f"{binary.identity}|pdb", "")) for binary in sorted(group, key=lambda item: -item.path.stat().st_size)]
                for (binary, *_rest), result in self._pool("library_binaries", _build_graph, jobs, worker_bytes):
                    done += 1
                    self.steps.progress("binary_graphs", done, len(self.facts.binaries))
                    if isinstance(result, BaseException):
                        self.facts.gap("binary_not_analysed", binary.identity, f"no linkage, function or call data ({_reason(result)})")
                        continue
                    row["bytes_read"] += result["bytes_read"]
                    self.graph_metrics[binary.identity] = {name: result[name] for name in ("milliseconds", "peak_rss_bytes")}
            for binary in self.facts.binaries:
                path = self.graph_paths[binary.identity]
                if not path.is_file():
                    del self.graph_paths[binary.identity]
                    continue
                graph = self.graphs[binary.identity] = Graph(path)
                self.graph_metrics[binary.identity] = {**graph.meta["metrics"], **self.graph_metrics.get(binary.identity, {})}
                for name in graph.meta["gaps"]:
                    self.facts.gap(name, binary.identity, _BINARY_GAPS.get(name.partition(":")[0], "the call tree of this binary has holes"))
            row["items_out"] = len(self.graphs)

    def _input_functions(self) -> None:
        if not self.options.declared:
            return
        with self.steps.step("input_functions") as row:
            row["items_in"] = len(self.options.declared)
            found, self.declared = entry_points.resolve(self.options.declared, self.capture, self.source, self.graphs, self.facts.gap)
            self.facts.entries = [*self.facts.entries, *found]
            if found:
                self.facts.gaps = [item for item in self.facts.gaps if item.name != "no_input_functions_recorded"]
            row["items_out"] = len(found)

    def _pool(self, pool: str, function: Callable, items: Sequence, worker_bytes: int, initializer: Callable | None = None,
              arguments: tuple = (), shared_bytes: int = 0) -> Iterator[tuple]:
        """(item, result or exception). A worker that dies takes only its own item with it.

        ``worker_bytes`` is what each worker needs for itself, ``shared_bytes`` what all of them map together.
        """
        if not items:
            return
        if not self.options.processes:
            if initializer is not None:
                initializer(*arguments)
            for item in items:
                try:
                    yield item, function(item)
                except (OSError, ValueError, sqlite3.Error) as error:
                    yield item, error
            return
        ceiling = max(1, (self.options.memory_bytes - shared_bytes) // worker_bytes)
        count = workers(pool, READER_PROCESSES, len(items), fixed=min(self.options.processes, ceiling), worker_bytes=worker_bytes,
                        ceiling=ceiling)
        alone: list[object] = []
        yield from self._pool_once(function, list(items), count, initializer, arguments, alone)
        for item in alone:
            yield from self._pool_once(function, [item], 1, initializer, arguments, alone=None)

    @staticmethod
    def _pool_once(function: Callable, items: list, processes: int, initializer: Callable | None, arguments: tuple,
                   alone: list | None) -> Iterator[tuple]:
        with ProcessPoolExecutor(processes, initializer=start_worker, initargs=(initializer, arguments)) as executor:
            futures: dict[Future, object] = {executor.submit(function, item): item for item in items}
            for future in as_completed(futures):
                error = future.exception()
                if isinstance(error, BrokenProcessPool) and alone is not None:
                    alone.append(futures[future])
                else:
                    yield futures[future], error if error is not None else future.result()

    # --- how it got into the binaries -----------------------------------------------------------------------

    def _collect_names(self) -> None:
        """Function names by copy. A name that is also defined elsewhere in the product says nothing about a library."""
        everything: dict[str, set[str]] = {}
        for copy in self.copies:
            everything.setdefault(copy.library, set())
        roots: dict[str, list[str]] = {}
        for copy in self.copies:
            roots.setdefault(copy.library, []).append(copy.root)
        shared: dict[str, bool] = {}

        def only_here(name: str, library: str) -> bool:
            if (key := f"{library}:{name}") not in shared:
                paths = (self.source.describe(number)["path"] for number in self.source.named(name))
                shared[key] = all(any(path == root or path.startswith(root + "/") for root in roots.get(library, ())) for path in paths)
            return shared[key]

        if self.source is not None:
            for copy in self.copies:
                usable = [(name, static, path) for _number, name, static, path in self.source.in_folder(copy.root)
                          if len(name) > 3 and only_here(name, copy.library)]
                everything[copy.library].update(name for name, _static, _path in usable)
                self.names[copy.identity] = frozenset(name for name, static, path in usable
                                                      if not copy.compiled or not static and path.lower().endswith(COMPILED_SUFFIXES))
        for library, item in self.signatures.items():
            everything.setdefault(library, set()).update(item.functions)
        for name, symbols in self.archives.items():
            for library in self._libraries_of_archive(name, symbols, everything):
                everything[library].update(symbol for symbol in symbols if len(symbol) > 3 and (self.source is None or only_here(symbol, library)))
        for library, names in everything.items():
            for name in names:
                self.library_names.setdefault(name, library)

    def _libraries_of_archive(self, name: str, symbols: frozenset[str], names: Mapping[str, set[str]]) -> list[str]:
        return [library for library, known in names.items() if (item := self.signatures.get(library)) is not None and item.is_file(name)
                or len(symbols & known) * 2 >= max(len(symbols), 2 * MIN_FUNCTIONS)]

    def _linkage(self) -> None:
        with self.steps.step("linkage") as row:
            for path in self.facts.archives:
                try:
                    symbols, _members = archive_symbols(path)
                except (ImageError, OSError):
                    self.facts.gap("archive_unreadable", path.name, "it can't show where a library came from")
                    continue
                self.archives[path.name] = frozenset(symbol for symbol in symbols if not symbol.startswith(("_Z", "?")))
            self._collect_names()
            for root, paths in self.facts.recipes:
                rows, read = scan(root, paths, self.signatures)
                row["bytes_read"] += read
                for item in rows:
                    self.recipe.setdefault(item["library"], []).append(item)
            libraries = sorted({*self.signatures, *(copy.library for copy in self.copies)})
            row["items_in"] = len(libraries) * len(self.graphs)
            layout = Layout(self.copies)
            places = {key: layout.place(graph) for key, graph in self.graphs.items()}
            for library in libraries:
                known = self._knowledge(library, self.recipe.get(library, []))
                for binary in self.facts.binaries:
                    if binary.identity in self.graphs:
                        self.instances += link(binary, self.graphs[binary.identity], known, places[binary.identity])
            files = {binary.identity: {binary.name, str(self.graphs[binary.identity].meta["soname"] or binary.name)}
                     for binary in self.facts.binaries if binary.identity in self.graphs}
            provide_versions(self.instances, files, self.copies)
            inside = {key: place.library_modules() for key, place in places.items()}
            for item in self.instances:
                inside[item.binary] |= item.modules
                if item.spelling:
                    for name in [name for name, library in self.library_names.items() if library == item.library]:
                        self.library_names.setdefault(item.spelling.format(name), item.library)
            self.modules = {key: frozenset(modules) for key, modules in inside.items()}
            self.instances += self._not_in_a_binary()
            unknown: dict[str, list[str]] = {}
            for item in self.instances:
                if item.linkage in LINKED and not item.version:
                    unknown.setdefault(item.library, []).append(item.binary)
            for library, where in sorted(unknown.items()):
                if library not in self.signatures:
                    self.facts.gap("bundled_code_not_identified", library, f"a folder of bundled code in {len(where)} binaries has neither a "
                                   "version nor an entry in the library table, so nothing was looked up for it")
                    continue
                self.facts.gap("library_version_unknown", library, f"known vulnerabilities can't be matched in {len(where)} binaries: "
                               + ", ".join(sorted(where)[:10]))
            row["items_out"] = sum(item.linkage in LINKED for item in self.instances)

    def _knowledge(self, library: str, recipe: list[dict]) -> Knowledge:
        copies = [copy for copy in self.copies if copy.library == library]
        names = {copy.identity: self.names.get(copy.identity, frozenset()) for copy in copies}
        item = self.signatures.get(library)
        wanted = frozenset().union(*names.values(), item.functions if item else ())
        archives = {}
        for name, symbols in self.archives.items():
            if item is not None and item.is_file(name):
                archives[name] = symbols
                if not any(copy.compiled for copy in copies):
                    names[f"archive:{name}"] = symbols
            elif len(symbols & wanted) >= MIN_FUNCTIONS:
                archives[name] = symbols
        return Knowledge(library, item, copies, names, archives, recipe, self.facts.link_inputs)

    def _not_in_a_binary(self) -> list[Instance]:
        """Copies that were compiled although no binary that could be checked holds them."""
        held = {item.copy for item in self.instances if item.linkage in CONTAINS}
        rows = []
        for copy in self.copies:
            if copy.compiled and copy.version and copy.identity not in held:
                rows.append(Instance(copy.library, "", NO_ANSWER, version=copy.version,
                                     version_state=FROM_COPY if copy.version_state == PROVEN else copy.version_state,
                                     version_reason="compiled copy", copy=copy.identity, copy_reason="compiled", evidence=copy.evidence[:3],
                                     gaps=[NOT_IN_BINARY] if self.graphs else ["no_binary_to_check"]))
        return rows

    # --- what is known about it -----------------------------------------------------------------------------

    def _harvest(self, feeds: Feeds) -> tuple[dict[tuple[str, str], dict], dict[str, dict]]:
        with self.steps.step("harvest") as row:
            for item in feeds.gaps:
                self.facts.gap("feed_missing", item["feed"], item["effect"])
            wanted = sorted({(item.library, item.version) for item in self.instances if item.version and _assessed(item)})
            row["items_in"] = len(wanted)
            found = {key: harvest(feeds, *key, self.signatures.get(key[0])) for key in wanted}
            for (library, version), item in found.items():
                if item["undecided"]:
                    self.facts.gap("version_range_not_comparable", f"{library} {version}",
                                   f"{len(item['undecided'])} CVEs could not be matched: " + ", ".join(entry["cve_id"] for entry in item["undecided"][:10]))
                if not item["candidates"] and not any(entry["feed"] == "cve-bin-tool" for entry in feeds.gaps):
                    self.facts.gap("library_not_in_feed", f"{library} {version}", "the feed has no product of this name, so nothing is known about it")
            cves = sorted({entry["cve_id"] for item in found.values() for entry in item["affected"]})
            known = details(feeds, cves)
            row["items_out"] = len(cves)
        return found, known

    # --- can it be reached ----------------------------------------------------------------------------------

    def _assess(self, harvested: Mapping, known: Mapping) -> tuple[list[dict], dict[str, dict]]:
        copies = {copy.identity: copy for copy in self.copies}
        binaries = {binary.identity: binary for binary in self.facts.binaries}
        with self.steps.step("functions") as row:
            drafts = []
            checked: dict[tuple[str, str], tuple[dict, dict]] = {}
            for instance in self.instances:
                if not instance.version or not _assessed(instance):
                    continue
                skipped = 0
                copy = copies.get(instance.copy)
                if copy is not None and copy.identity not in self.releases:
                    self.releases[copy.identity] = compare_release(copy, self.capture, self.options.releases)
                for match in harvested[instance.library, instance.version]["affected"]:
                    row["items_in"] += 1
                    cve = match["cve_id"]
                    key = (cve, copy.identity if copy else instance.identity)
                    if key not in checked:
                        fix = self.fixes.state(instance.library, cve)
                        named = vulnerable(known[cve], self._exists(instance, copy), self._file_functions(copy),
                                           [item for item in self.patterns.get(cve, ()) if item["library"] == instance.library], fix,
                                           complete=self._knows_all_functions(instance, copy))
                        code = code_check(cve, copy, self.capture, self.patterns, named)
                        if code["state"] == "not_checked":
                            code = compare_with_fix(fix, copy, self.capture, self._definitions(copy)) or code
                        checked[key] = named, code
                    named, code = checked[key]
                    if instance.linkage == HEADERS_ONLY and not self._inline_code(instance, named):
                        skipped += 1
                        continue
                    row["items_out"] += named["level"] == FUNCTION
                    drafts.append((instance, copy, match, named, code, self._tasks(instance, copy, named)))
                if skipped:
                    self.facts.gap("headers_only_not_assessed", f"{instance.library} {instance.version} in {instance.binary}",
                                   f"only headers of it were used; {skipped} CVEs whose function isn't known or isn't in this binary have no row")
        traces = self._walks({task for *_rest, tasks in drafts for task in tasks})
        with self.steps.step("score") as row:
            row["items_in"] = len(drafts)
            rows = self._ask_program([self._row(draft, binaries, known, traces) for draft in drafts], copies)
            rows.sort(key=rank)
            row["items_out"] = len(rows)
        return rows, {_task_id(task): trace for task, trace in traces.items()}

    def _exists(self, instance: Instance, copy: Copy | None) -> Callable[[str], bool]:
        item = self.signatures.get(instance.library)
        own = set(item.functions if item else ())
        for name, symbols in self.archives.items():
            if item is not None and item.is_file(name):
                own |= symbols
        graph = self.graphs.get(instance.binary)

        def member(name: str) -> bool:
            if self.source is not None and copy is not None:
                return bool(self._definitions(copy)(name))
            return graph is not None and instance.linkage in CONTAINS and any(same_function(full, name) for _rva, full in graph.names_like(short(name)))

        def exists(name: str) -> bool:
            if name in ROOTS:
                return False
            if "::" in name:
                return member(name)
            if graph is not None and graph.holds(name, instance.modules):
                return True
            if name in own or instance.own_file and instance.linkage in CONTAINS and graph is not None and graph.plain_functions([name]):
                return True
            if self.source is not None:
                paths = [self.source.describe(number)["path"] for number in self.source.named(name)]
                if copy is not None and any(path == copy.root or path.startswith(copy.root + "/") for path in paths):
                    return True
                if paths:
                    return False
            if graph is None:
                return False
            if instance.provider and graph.store.execute("SELECT 1 FROM import WHERE symbol=? LIMIT 1", (name,)).fetchone():
                return True
            return bool(copy is None and instance.linkage in CONTAINS and graph.plain_functions([name]))
        return exists

    def _knows_all_functions(self, instance: Instance, copy: Copy | None) -> bool:
        """The source of a copy lists its functions, and so does a PDB with private symbols. Exports and public names don't."""
        graph = self.graphs.get(instance.binary)
        return self.source is not None and copy is not None or graph is not None and graph.meta["symbols"] == "pdb" and graph.lists_static(instance.modules)

    def _inline_code(self, instance: Instance, named: Mapping) -> bool:
        """Whether a header left the vulnerable function in this binary."""
        names = [item["name"] for item in named["functions"]] if named["level"] == FUNCTION else []
        graph = self.graphs[instance.binary]
        return any(same_function(full, name) for name in names
                   for full in (*(text for _rva, text in graph.names_like(short(name))), *graph.inlined(short(name))))

    def _places(self, copy: Copy | None, name: str) -> list[tuple[str, int]]:
        """Path and line of each definition of a function in one copy."""
        if copy is None or self.source is None:
            return []
        rows = (self.source.describe(number) for number in self.source.named(short(name)))
        return sorted((row["path"], row["line"]) for row in rows
                      if row["path"].startswith(copy.root + "/") and row["kind"] == "function" and same_function(row["qualified"], name))

    def _definitions(self, copy: Copy | None) -> Callable[[str], list[str]]:
        return lambda name: sorted({path for path, _line in self._places(copy, name)})

    def _file_functions(self, copy: Copy | None) -> Callable[[str], list[str]]:
        def functions(path: str) -> list[str]:
            if copy is None or self.source is None:
                return []
            wanted = "/" + path.casefold()
            return [name for _number, name, _static, at in self.source.in_folder(copy.root) if f"/{at.casefold()}".endswith(wanted)]
        return functions

    def _tasks(self, instance: Instance, copy: Copy | None, named: Mapping) -> tuple[Task, ...]:
        """What to walk back from. Each candidate of a fix commit gets its own walk, because one of them may be harmless."""
        if instance.linkage == STRING_ONLY:
            return ()
        candidates = _candidates(named)
        if named["level"] != LIBRARY and named["only_if_called"]:
            functions = named["only_if_called"]
        elif named["level"] != LIBRARY:
            functions = [item["name"] for item in named["functions"]]
        else:
            item = self.signatures.get(instance.library)
            functions = [*(self.names.get(copy.identity, ()) if copy else ()), *(item.functions if item else ())]
            graph = self.graphs.get(instance.binary)
            if instance.provider and graph is not None:
                functions += (row[0] for row in graph.store.execute("SELECT DISTINCT symbol FROM import WHERE library=? COLLATE NOCASE", (instance.provider,)))
        groups = [(name,) for name in functions] if candidates else [tuple(sorted(set(functions)))] if functions else []
        return tuple(Task(instance.binary, instance.library, copy.root if copy else "", group, instance.linkage, instance.provider,
                          tuple(sorted(instance.modules)), self._other_copies(instance), instance.spelling, candidates) for group in groups)

    def _other_copies(self, instance: Instance) -> tuple[int, ...]:
        """Modules of the same binary that hold another copy of the library."""
        others = (item.modules for item in self.instances if item is not instance and item.binary == instance.binary and item.library == instance.library)
        return tuple(sorted(frozenset().union(*others) - instance.modules)) if instance.modules else ()

    def _walks(self, tasks: set[Task]) -> dict[Task, dict]:
        with self.steps.step("call_trees") as row:
            row["items_in"] = len(tasks)
            context = Context({key: str(path) for key, path in self.graph_paths.items()},
                              {binary.identity: sorted({binary.name, str(self.graphs[binary.identity].meta["soname"] or binary.name)})
                               for binary in self.facts.binaries if binary.identity in self.graphs},
                              {binary.identity: str(binary.path) for binary in self.facts.binaries if binary.identity in self.graphs},
                              str(self.source_path) if self.source_path else None, self.library_names,
                              {copy.root: copy.library for copy in self.copies}, self.facts.entries, self.options.max_paths, self.modules,
                              frozenset(item.binary for item in self.instances if item.own_file and item.linkage in CONTAINS)
                              | {binary.identity for binary in self.facts.binaries if any(item.is_plugin(binary.name) for item in self.signatures.values())})
            facts_key = _digest(ANALYSIS_VERSION, json.dumps([sorted(self.graph_keys[key] + key for key in self.graph_paths), self.source_key,
                                                           sorted(self.library_names.items()), sorted(context.roots.items()),
                                                           [[entry.path, entry.line, entry.tag, entry.name, entry.binary, entry.rva] for entry in context.entries],
                                                           self.options.max_paths, sorted((key, sorted(value)) for key, value in self.modules.items()),
                                                           sorted(context.library_files)]))
            found: dict[Task, dict] = {}
            waiting = []
            files = {task: self.options.cache / "walks" / f"{_digest(facts_key, _task_id(task))}.json" for task in tasks}
            for task in sorted(tasks, key=_task_id):
                try:
                    found[task] = json.loads(files[task].read_text(encoding="utf-8"))
                    row["reused"] += 1
                except (OSError, ValueError):
                    waiting.append(task)
            functions = sum(item.get("functions", 0) for item in self.graph_metrics.values()) + self.source_metrics.get("functions", 0)
            graphs = [*self.graph_paths.values(), *([self.source_path] if self.source_path else [])] if waiting else []
            graphs.sort(key=lambda path: -path.stat().st_size)
            shared = 0
            # Packing the largest graph file, 95 MiB, took 74 MiB.
            for _graph, result in self._pool("library_caller_lists", pack, graphs, 64 * MIB + (graphs[0].stat().st_size if graphs else 0)):
                if isinstance(result, BaseException):
                    self.facts.gap("call_tree_failed", "every library", f"the caller lists couldn't be written ({_reason(result)})")
                    waiting = []
                    continue
                shared += result
            worker_bytes = _WALK_BYTES + functions * _WALK_BYTES_PER_FUNCTION
            for task, result in self._pool("library_call_trees", analysis.run_task, waiting, worker_bytes, analysis.start_worker, (context,), shared):
                if isinstance(result, BaseException):
                    self.facts.gap("call_tree_failed", f"{task.library} in {task.binary or 'source'}", _reason(result))
                    continue
                found[task] = result
                partial = files[task].with_suffix(f".{os.getpid()}.partial")
                partial.write_text(json.dumps(result), encoding="utf-8")
                os.replace(partial, files[task])
                self.steps.progress("call_trees", len(found), len(tasks))
            row["items_out"] = sum(any(result[side] and result[side]["first_caller_count"] for side in ("binary", "source")) for result in found.values())
        return found

    def _row(self, draft: tuple, binaries: Mapping[str, Binary], known: Mapping, traces: Mapping[Task, dict]) -> dict:
        instance, copy, match, named, code, tasks = draft
        cve = match["cve_id"]
        binary = binaries.get(instance.binary)
        release = self.releases.get(copy.identity) if copy else None
        patch = self._patch(cve, copy, release, named)
        context = {"shipping": binary is not None and binary.delivery == "delivered", "patch": patch, "description": known[cve]["description"],
                   "condition": unmet(self.conditions.get((instance.library, cve), ()), instance, self.graphs.get(instance.binary))}
        if tasks and tasks[0].exact:
            verdict, trace, where, candidates = _best_candidate(instance, named, code, [(task, traces.get(task)) for task in tasks], context)
        else:
            task, trace = next(((task, traces.get(task)) for task in tasks), (None, None))
            verdict, where, candidates = judge(instance, named, code, trace, **context), (trace or {}).get("where", {}), []
        chosen = next((task for task in tasks if trace is not None and traces.get(task) is trace), None)
        return {"id": f"{cve}:{instance.identity}", "cve_id": cve, "instance_id": instance.identity, "library": instance.library,
                "version": instance.version, "version_state": instance.version_state, "binary": instance.binary,
                "binary_role": binary.role if binary else "unknown", "variant": binary.variant if binary else "", "linkage": instance.linkage,
                **verdict, "score": score(known[cve], self.options.environment), "affected_range": match["range"], "fixed_in": match["fixed_in"],
                "vulnerable": named, "function_in_binary": where if named["level"] == FUNCTION else {}, "candidate_functions": candidates,
                "code": code, "patch": patch, "trace_id": _task_id(chosen) if chosen else None,
                "example_path": _example(trace), "fix_commits": known[cve]["fix_commits"], "published": known[cve]["published"],
                "description": known[cve]["description"][:2000]}

    def _patch(self, cve: str, copy: Copy | None, release: Mapping | None, named: Mapping) -> dict:
        """Could somebody have fixed this in the copy by hand?"""
        if copy is None:
            return {"state": "unknown", "reason": "no source of this copy", "mentions_cve": False, "changed_files": []}
        changed = set(release["changed"]) if release else set()
        touched = sorted({path for item in named["functions"] for path, _line in self._places(copy, item["name"])} & changed) if changed else []
        return {"state": release["state"], "reason": release["reason"], "mentions_cve": cve in copy.cve_mentions, "changed_files": touched}

    def _ask_program(self, rows: list[dict], copies: Mapping[str, Copy]) -> list[dict]:
        """The whole-program source analysis may show untrusted input where the call trees can't. It never makes a row better."""
        if not self.options.program_stores:
            return rows
        by_instance = {item.identity: copies.get(item.copy) for item in self.instances}
        places = {row["id"]: [place for item in row["vulnerable"]["functions"] for place in self._places(by_instance[row["instance_id"]], item["name"])]
                  for row in rows if askable(row)}
        try:
            answers = program_answers.ask(self.options.program_stores, (place for found in places.values() for place in found), self.out,
                                          lambda phase, done, *_rest: self.steps.log("LIBRARY_PROGRAM_STORE", phase=phase, done=done))
        except (ImportError, OSError, ValueError, sqlite3.Error) as error:
            self.facts.gap("program_store_unusable", "input", f"its answers are missing ({type(error).__name__})")
            return rows
        return [with_program_answer(row, program_answers.best(answers.get(place) for place in places.get(row["id"], ()))) for row in rows]

    # --- results --------------------------------------------------------------------------------------------

    def _write(self, feeds: Feeds, harvested: Mapping, rows: Sequence[dict], traces: Mapping[str, dict]) -> dict:
        used = {row["trace_id"] for row in rows} | {item["trace_id"] for row in rows for item in row["candidate_functions"]}
        _lines(self.out / "vulnerabilities.jsonl", rows)
        _lines(self.out / "traces.jsonl", ({"trace_id": key, **trace} for key, trace in sorted(traces.items()) if key in used))
        libraries = self._libraries()
        scanner = self._scanner(rows)
        summary = {
            "schema": SCHEMA, "run_id": self.facts.run_id, "status": "completed_with_gaps" if self.facts.gaps else "completed", "analysis_version": ANALYSIS_VERSION,
            "feeds": feeds.provenance, "environment": dict(self.options.environment),
            "fix_commits_sha256": self.fixes.header.get("content_sha256"), "declared_input_functions": self.declared,
            "libraries": libraries,
            "instances": [item.as_dict() for item in self.instances if _shown(item)],
            "binaries": [self._binary(binary) for binary in self.facts.binaries],
            "folders_not_in_target": self.missing,
            "undecided_cves": {f"{library}@{version}": item["undecided"] for (library, version), item in sorted(harvested.items()) if item["undecided"]},
            "scanner_only": scanner,
            "gaps": _unique(self.facts.gaps),
            "metrics": collect(self.instances, self.copies, libraries, harvested, rows, traces, self.graph_metrics, self.source_metrics, scanner, self.facts,
                               self.declared),
            "steps": self.steps.rows,
        }
        text = json.dumps(summary, indent=1, sort_keys=False) + "\n"
        (self.out / "library-reachability.json").write_text(text, encoding="utf-8")
        return summary

    def _binary(self, binary: Binary) -> dict:
        graph = self.graphs.get(binary.identity)
        meta = graph.meta if graph else {}
        return {"binary": binary.identity, "sha256": self.facts.hashes[binary.identity], "role": binary.role, "role_reason": binary.role_reason,
                "delivery_status": binary.delivery or "unknown", "variant": binary.variant, "analysed": graph is not None,
                "format": meta.get("format"), "machine": meta.get("machine"), "symbols": meta.get("symbols"), "managed": meta.get("managed"),
                "metrics": self.graph_metrics.get(binary.identity, {})}

    def _libraries(self) -> list[dict]:
        """One row per library with every source that points to it."""
        rows: dict[str, dict] = {}

        def seen(library: str, source: str) -> dict:
            row = rows.setdefault(library, {"library": library, "found_by": [], "copies": [], "recipe": []})
            if source not in row["found_by"]:
                row["found_by"].append(source)
            return row

        for copy in self.copies:
            release = self.releases.get(copy.identity)
            seen(copy.library, "captured_source")["copies"].append({**copy.as_dict(), "patch_state": release and
                                                                    {**release, "changed": release["changed"][:50], "added": release["added"][:50]}})
        for item in self.instances:
            for evidence in item.evidence:
                source = _EVIDENCE_SOURCES.get(evidence.get("kind", ""))
                if source and _shown(item):
                    seen(item.library, source)
        for library, items in self.recipe.items():
            seen(library, "build_recipe")["recipe"] = items[:20]
        for name, version in self.facts.packages:
            if library := self._library_of(name):
                row = seen(library, "bill_of_materials")
                row.setdefault("bill_of_materials_versions", []).append(version)
        for item in self.facts.scanner:
            if library := self._library_of(item["library"]):
                seen(library, "scanner")
        for row in rows.values():
            row["found_by"].sort()
        return [rows[name] for name in sorted(rows)]

    def _library_of(self, name: str) -> str:
        wanted = normal(name)
        return next((item.library for item in self.signatures.values() if wanted == normal(item.library) or wanted in item.folders), "")

    def _scanner(self, rows: Iterable[Mapping]) -> list[dict]:
        """CVEs of the version-string scanner that this analysis doesn't have. They stay visible."""
        by_hash = {sha: name for name, sha in self.facts.hashes.items()}
        have = {(row["cve_id"], row["binary"]) for row in rows}
        return [{**item, "binary": by_hash.get(item["sha256"], "")} for item in self.facts.scanner
                if (item["cve_id"], by_hash.get(item["sha256"], "?")) not in have]


_BINARY_GAPS = {
    "no_pdb": "function names are missing, so only imports and strings can be used",
    "pdb_does_not_match_binary": "the symbols of another build were not used, so function names are missing",
    "stripped_binary": "function names are missing, so only exports, imports and strings can be used",
    "machine_not_disassembled": "calls inside this binary aren't known",
    "managed_code_not_disassembled": "calls inside managed code aren't followed",
}
_EVIDENCE_SOURCES = {"library_functions": "binary_symbols", "pdb_module": "pdb_modules", "import_table": "import_tables",
                     "delay_import_table": "import_tables", "string": "version_strings", "link_command": "link_commands",
                     "library_file": "library_files", "headers": "pdb_headers",
                     "file_name_and_loader": "run_time_loading"}


def _assessed(item: Instance) -> bool:
    """Instances that get their own rows. An importing binary refers to the library file that is checked itself."""
    if item.provided_by:
        return False
    return item.linkage in LINKED or item.linkage == HEADERS_ONLY or not item.binary or item.linkage == STRING_ONLY and bool(item.gaps)


def _shown(item: Instance) -> bool:
    return item.linkage not in ("not_linked", NO_ANSWER) or bool(item.gaps) or any(row["kind"] != "string" for row in item.evidence)


def _build_graph(job: tuple) -> dict:
    binary, destination, markers, sha, pdb_sha = job
    if sha256_file(binary.path) != sha or binary.pdb is not None and sha256_file(binary.pdb) != pdb_sha:
        raise ValueError("file_changed_since_the_build")
    return callgraph.build(binary.path, binary.pdb, destination, markers)


def _reason(error: BaseException) -> str:
    text = str(error)
    return text if isinstance(error, (ImageError, ValueError)) and text.replace("_", "").isalnum() else type(error).__name__


def _digest(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode()).hexdigest()


def _task_id(task: Task) -> str:
    return "trace-" + _digest(task.binary, task.library, task.root, "\n".join(task.functions), task.linkage, task.provider,
                               repr(task.modules), repr(task.other_copies), task.spelling, repr(task.exact))[:24]


def _candidates(named: Mapping) -> bool:
    """Whether the functions are only known from the fix, so that each of them has to be judged alone."""
    return named["level"] == FUNCTION and not named["only_if_called"] and named["functions"][0].get("basis") == FIX_COMMIT


def _best_candidate(instance: Instance, named: Mapping, code: Mapping, walked: Sequence[tuple[Task, dict | None]],
                    context: Mapping) -> tuple[dict, dict | None, dict, list[dict]]:
    """The verdict of the most urgent candidate, its trace, where all of them are, and one short row for each."""
    judged = []
    for item, (task, trace) in zip(named["functions"], walked, strict=True):
        details = {**named, "functions": [item]}
        judged.append((judge(instance, details, code, trace, **context), details, task, trace))
    first = min(judged, key=lambda item: (STATUSES.index(item[0]["status"]), item[0].get("unknown_because") == CANDIDATES_ABSENT,
                                          -("low", "medium", "high").index(item[0]["confidence"])))
    verdict, details, _task, trace = first
    reached = [item[1]["functions"][0]["name"] for item in judged if item[0]["status"] in REACHABLE]
    if reached and len(reached) < len(judged):
        limit = (0, f"the fix changed {len(judged)} functions and a path leads only to {', '.join(reached)}; the fault may be in another one")
        verdict = judge(instance, details, code, trace, **context, more_limits=(limit,))
    where = {name: place for *_rest, found in judged for name, place in (found or {}).get("where", {}).items()}
    rows = [{"name": details["functions"][0]["name"], "where": (found or {}).get("where", {}).get(details["functions"][0]["name"], "unknown"),
             "status": answer["status"], "unknown_because": answer.get("unknown_because"), "trace_id": _task_id(task) if found else None}
            for answer, details, task, found in judged]
    return verdict, trace, where, rows


def _example(trace: Mapping | None) -> dict | None:
    """The most certain path as one line of names, from the start to the vulnerable function."""
    found = [(side, path) for side in ("binary", "source") if trace and trace[side] for path in trace[side]["paths"]]
    if not found:
        return None
    side, path = min(found, key=lambda item: (item[1]["starts_at"] != "input", item[1]["starts_at"] != "program_start",
                                              item[1]["weakest_edge"] in ("inferred", "ambiguous", "folded"), item[0] != "binary"))
    return {"from": side, "starts_at": path["starts_at"], "weakest_edge": path["weakest_edge"], "agreement": path.get("agreement"),
            "functions": [step["function"] for step in path["steps"]]}


def _lines(path: Path, rows: Iterable[Mapping]) -> None:
    with path.open("w", encoding="utf-8") as stream:
        for row in rows:
            stream.write(json.dumps(row, sort_keys=True) + "\n")


def _unique(gaps: Iterable[Gap]) -> list[dict]:
    seen = {(item.name, item.scope, item.effect): item for item in gaps}
    return [item.as_dict() for _key, item in sorted(seen.items())]
