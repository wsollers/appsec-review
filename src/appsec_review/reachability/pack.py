"""The CodeQL pack of the program facts: its identity, its queries, and the files that each query's answer depends on."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from pathlib import Path

from appsec_review.reachability.tables import QUERIES, REQUIRED

FOLDER = Path("rules/codeql-program-calls/cpp")
MANIFEST = "qlpack.yml"
# The queries that nothing can be answered without come first, then the cheap ones.
ORDER = ("gaps", "functions", "calls", "roots", "shapes", "pointer_calls", "input_parameters", "inputs", "input_returned")
_IMPORT = re.compile(r"^\s*(?:private\s+)?import\s+([\w.]+)", re.MULTILINE)
_RESULT_SET = re.compile(r"^query\s+predicate\s+(\w+)", re.MULTILINE)


@dataclass(frozen=True, slots=True)
class Query:
    name: str
    result_sets: tuple[str, ...]
    # Changes when this query, a library file of the pack that it imports, or the pack's dependencies change.
    sha256: str

    @property
    def required(self) -> bool:
        return self.name in REQUIRED


@dataclass(frozen=True, slots=True)
class Pack:
    folder: Path
    sha256: str
    queries: tuple[Query, ...]


def _digest(files: dict[str, bytes], names: set[str]) -> str:
    lines = (f"{name} {hashlib.sha256(files[name]).hexdigest()}\n" for name in sorted(names))
    return hashlib.sha256("".join(lines).encode()).hexdigest()


def read_pack(folder: Path) -> Pack:
    files = {path.relative_to(folder).as_posix(): path.read_bytes() for path in sorted(folder.rglob("*"))
             if path.is_file() and (path.suffix in {".ql", ".qll"} or path.name == MANIFEST)}
    if MANIFEST not in files:
        raise ValueError(f"{folder} is no CodeQL pack: it has no {MANIFEST}")
    queries = {}
    for name in files:
        if not name.endswith(".ql"):
            continue
        needs, waiting = {MANIFEST, name}, [name]
        while waiting:
            for module in _IMPORT.findall(files[waiting.pop()].decode("utf-8")):
                imported = module.replace(".", "/") + ".qll"
                if imported in files and imported not in needs:
                    needs.add(imported)
                    waiting.append(imported)
        stem = name.removesuffix(".ql")
        queries[stem] = Query(stem, tuple(_RESULT_SET.findall(files[name].decode("utf-8"))), _digest(files, needs))
    if queries.keys() != set(ORDER):
        raise ValueError(f"{folder} must have exactly these queries: {', '.join(ORDER)}")
    for query in queries.values():
        if missing := set(QUERIES[query.name]) - set(query.result_sets):
            raise ValueError(f"{query.name}.ql has no result set {', '.join(sorted(missing))}")
    return Pack(folder, _digest(files, set(files)), tuple(queries[name] for name in ORDER))