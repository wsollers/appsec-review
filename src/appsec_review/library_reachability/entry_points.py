"""The operator's list of functions that receive outside data, found in the captured source and in the binaries.

The list and its format: ``config/declared_entry_points.py``. The shared reachability core decides which definitions an
entry means; this module only adds the addresses in the binaries. A function whose symbol can't be tied to the listed
source file stays a possible input function.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import PurePosixPath
import re
from typing import TYPE_CHECKING

from .callgraph import Graph
from .ends import DECLARED, POSSIBLE, Entry
from .names import qualified, same_function, short
from .source_graph import COMPILED_SUFFIXES, SOURCE_SUFFIXES, Capture, SourceProgram, read_definitions

if TYPE_CHECKING:
    from appsec_review.config.declared_entry_points import DeclaredEntryPoint
    from appsec_review.reachability.store import Function

Report = Callable[[str, str, str], None]


def resolve(declared: Sequence[DeclaredEntryPoint], capture: Capture | None, source: SourceProgram | None, graphs: Mapping[str, Graph],
            gap: Report) -> tuple[list[Entry], dict[str, int]]:
    """Every place that the entries mean, and how many entries were found where."""
    from appsec_review.reachability.declared import PROBLEMS  # The core needs Unix, so it is loaded only when there is a list.

    found: dict[Entry, None] = {}
    counts = {"listed": len(declared), "found_in_source": 0, "found_in_binary": 0, "found_nowhere": 0}
    places = _Binaries(graphs)
    functions = _Functions(capture)
    for entry in declared:
        roots, problems = functions.roots(entry)
        in_source = [Entry(path, line, _tag(entry, sure), name) for path, line, name, sure in roots]
        in_binary = []
        for path, _line, name, sure in roots:
            unique = source is not None and sum(row["kind"] == "function" and same_function(row["qualified"], name) for row in
                                                map(source.describe, source.named(short(name)))) == 1
            in_binary += (Entry(path, 0, _tag(entry, sure and certain), name, binary, rva)
                          for binary, rva, certain in places.of_definition(path, name, unique))
        if not roots:
            in_binary = [Entry(path, 0, _tag(entry, certain), name, binary, rva)
                         for binary, rva, path, name, certain in places.of_entry(entry)]
        counts["found_in_source"] += bool(in_source)
        counts["found_in_binary"] += bool(in_binary)
        found.update(dict.fromkeys([*in_source, *in_binary]))
        scope = f"{entry.path}: {entry.function}"
        if not in_source and not in_binary:
            counts["found_nowhere"] += 1
            gap("declared_input_function_not_found", scope, "input that arrives there isn't seen: "
                + "; ".join(PROBLEMS[reason] for reason in problems or ("file_not_in_build",)))
        elif doubts := [reason for reason in problems if in_source]:
            gap("declared_input_function_uncertain", scope, "it counts only as a possible input function: " + "; ".join(PROBLEMS[reason] for reason in doubts))
    return list(found), counts


def _tag(entry: DeclaredEntryPoint, sure: bool) -> str:
    return (DECLARED if sure and entry.certain else POSSIBLE) + entry.sender


class _Functions:
    """Definitions with their parameters, read once per file."""

    def __init__(self, capture: Capture | None):
        self.capture = capture
        self.paths = [path for path in capture.files if path.lower().endswith(SOURCE_SUFFIXES)] if capture is not None else []
        self.files: dict[str, list[Function]] = {}

    def roots(self, entry: DeclaredEntryPoint) -> tuple[list[tuple[str, int, str, bool]], list[str]]:
        """Path, line, name and certainty of each definition that the entry means, and what was in doubt."""
        paths = [path for path in self.paths if entry.matches_path(path, ignore_case=True)]
        if missing := [path for path in paths if path not in self.files]:
            for path, data in self.capture.read_many(missing):
                self.files[path] = _definitions(path, data.decode("utf-8", "replace"))
        functions = {item.key: item for path in paths for item in self.files.get(path, ())}
        from appsec_review.reachability.declared import declared_roots

        answer = declared_roots([entry], functions.values(), windows_paths=True)
        doubts = [problem.reason for problem in answer.problems if problem.matched]
        return ([(functions[root.function].path, functions[root.function].start_line, qualified(functions[root.function].name), not doubts) for root in answer.roots],
                [problem.reason for problem in answer.problems])


def _definitions(path: str, text: str) -> list[Function]:
    from appsec_review.reachability.store import Function

    rows = []
    for item in read_definitions(text):
        if item.kind == "function":
            parameters = _parameters(text[item.start:item.end], item.name)
            rows.append(Function(f"{path}:{item.line}:{item.qualified}", item.qualified if parameters is None else f"{item.qualified}({parameters})",
                                 path, item.line, item.end_line, True, None))
    return rows


def _parameters(text: str, name: str) -> str | None:
    match = re.search(rf"(?<!\w){re.escape(name)}\s*\(", text)
    if match is None:
        return None
    depth = 0
    for at in range(match.end() - 1, len(text)):
        depth += (text[at] == "(") - (text[at] == ")")
        if not depth:
            return " ".join(text[match.end():at].split())
    return None


class _Binaries:
    def __init__(self, graphs: Mapping[str, Graph]):
        self.graphs = graphs

    def of_definition(self, path: str, name: str, unique: bool) -> Iterable[tuple[str, int, bool]]:
        """Addresses of one definition. Sure if the symbol's module was built from its file and nothing else has the name."""
        for binary, graph in self.graphs.items():
            fitting = []
            for rva, full in graph.names_like(short(name)):
                if same_function(full, name):
                    fitting.append((rva, _built_from(graph, rva, path)))
            exact = {rva for rva, built in fitting if built}
            for rva, built in sorted(set(fitting), key=lambda item: item[0]):
                if built or built is None and not exact:
                    yield binary, rva, bool(unique and (built or len(fitting) == 1) and not graph.shared_names(rva))

    def of_entry(self, entry: DeclaredEntryPoint) -> Iterable[tuple[str, int, str, str, bool]]:
        """Functions that an entry means in a binary whose source wasn't captured. The symbols don't give the parameters."""
        file = PurePosixPath(entry.path).name
        for binary, graph in self.graphs.items():
            query, wanted = "SELECT DISTINCT module,path FROM module_source", ()
            if "*" not in file:
                query, wanted = query + " WHERE path LIKE ? ESCAPE '!'", ("%" + re.sub(r"([!%_])", r"!\1", file),)
            fitting = {}
            for module, path in graph.store.execute(query, wanted).fetchall():
                clean = path.replace("\\", "/")
                parts = clean.split("/")
                if any(entry.matches_path("/".join(parts[at:]), ignore_case=True) for at in range(len(parts))):
                    for rva, full in graph.store.execute("SELECT rva,name FROM function WHERE module=?", (module,)):
                        name = qualified(full or "")
                        if name and entry.matches_name(name.split("::")):
                            fitting[rva] = clean, name
            sure = len(fitting) == 1 and not entry.parameter_type and all(_compiled(path) for path, _name in fitting.values())
            for rva, (path, name) in sorted(fitting.items()):
                yield binary, rva, path, name, sure and not graph.shared_names(rva)


def _compiled(path: str) -> bool:
    """A header is part of many modules, so a function of such a module needn't come from it."""
    return path.lower().endswith(COMPILED_SUFFIXES)


def _built_from(graph: Graph, rva: int, path: str) -> bool | None:
    """Whether the function's module was compiled from this file; ``None`` if the symbols don't tell."""
    row = graph.store.execute("SELECT f.module,m.object FROM function f LEFT JOIN module m ON m.id=f.module WHERE f.rva=?", (rva,)).fetchone()
    if row is None or row[0] is None:
        return None
    wanted = "/" + path.casefold()
    paths = [text.replace("\\", "/").casefold() for text, in graph.store.execute("SELECT path FROM module_source WHERE module=?", (row[0],))]
    if paths:
        return any(f"/{text}".endswith(wanted) for text in paths)
    objects = PurePosixPath(str(row[1] or "").replace("\\", "/")).name.casefold().split(".", 1)[0]
    return True if objects and objects == PurePosixPath(path).stem.casefold() else None
