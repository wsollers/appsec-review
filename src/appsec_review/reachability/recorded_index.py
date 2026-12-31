"""What ``peelf_index.py`` reads from an index, in one small file.

An index has gigabytes and stays in the container that made it. ``record`` runs there and writes all that the converter in
``binary_index.py`` asks for. ``RecordedIndex`` gives it back later, on another machine, so both ways give the same evidence.

Only the standard library is used: in the container, this file and ``peelf_index.py`` stand beside each other without the
rest of the application.
"""
from __future__ import annotations

from collections.abc import Iterable, Iterator
import gzip
import json
from pathlib import Path
from typing import Any
import zlib

if __package__:
    from .peelf_index import Absent, Callers, Code, Result, Site, Symbol
else:
    from peelf_index import Absent, Callers, Code, Result, Site, Symbol  # type: ignore[no-redef]

FORMAT = "appsec-review/recorded-binary-index/1"
_CHUNK = 1000
_HEADER = ("tool", "tool_version", "binary", "binary_sha256", "symbols_sha256")


def record(index: Any, output: Path | str) -> dict[str, int]:
    """Write everything that the index says to a new file, and return the counts."""
    output = Path(output)
    counts = {"symbols": len(index.symbols), "code": len(index.code), "target_sets": 0, "sites": 0}
    # Many calls have the same large set of targets, so each set is written once.
    sets: dict[frozenset[int], int] = {}
    with output.open("xb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=5, mtime=0) as stream:
        def put(*row: Any) -> None:
            stream.write(json.dumps(row, ensure_ascii=True, separators=(",", ":")).encode("ascii") + b"\n")

        def chunks(kind: str, rows: Iterable[Any]) -> None:
            waiting = []
            for row in rows:
                waiting.append(row)
                if len(waiting) == _CHUNK:
                    put(kind, waiting)
                    waiting = []
            if waiting:
                put(kind, waiting)

        put("index", {"format": FORMAT, **{name: getattr(index, name) for name in _HEADER}})
        chunks("symbols", index.symbols)
        chunks("code", ((address, *code) for address, code in index.code.items()))
        for site in index.sites():
            results = []
            for targets, basis, proven in site.results:
                if (number := sets.get(found := frozenset(targets))) is None:
                    number = sets[found] = len(sets)
                    put("set", sorted(targets))
                results.append((number, basis, proven))
            put("site", site.kind, site.lines, site.owners, results, site.complete, site.address, site.around)
            counts["sites"] += 1
        # The converter could close calls with these. This version has none, and must not lose them if that changes.
        if any(True for _ in index.closed_callers()) or any(True for _ in index.absent()):
            raise ValueError("the index says that all callers of a function are known or that one isn't in the binary; a recording can't hold that")
        counts["target_sets"] = len(sets)
        put("end", {**counts, "gaps": index.gaps()})     # whole only now
    return counts


class RecordedIndex:
    """An index for ``binary_index.write_evidence``, from a file that ``record`` wrote. A cut-off file raises ValueError."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.symbols: list[Symbol] = []
        self.code: dict[int, Code] = {}
        self._gaps: dict[str, Any] | None = None
        rows = self._rows()
        kind, header = next(rows, [None, None])[:2]
        if kind != "index" or header.get("format") != FORMAT:
            raise ValueError(f"{self.path} isn't a recording in the format {FORMAT}")
        self.tool: str = header["tool"]
        self.tool_version: str = header["tool_version"]
        self.binary: str = header["binary"]
        self.binary_sha256: str = header["binary_sha256"]
        self.symbols_sha256: str | None = header["symbols_sha256"]
        for kind, *row in rows:
            if kind == "symbols":
                self.symbols += [Symbol(*symbol) for symbol in row[0]]
            elif kind == "code":
                self.code.update({address: Code(tuple(symbols), tuple(linkage)) for address, symbols, linkage in row[0]})
            else:
                break
        rows.close()

    def _rows(self) -> Iterator[list[Any]]:
        try:
            with gzip.open(self.path, "rb") as stream:
                for line in stream:
                    yield json.loads(line)
        except (EOFError, zlib.error, gzip.BadGzipFile, json.JSONDecodeError) as problem:
            raise ValueError(f"{self.path} is damaged: {problem}") from problem

    def sites(self) -> Iterator[Site]:
        try:
            yield from self._sites()
        except (IndexError, KeyError, TypeError) as problem:
            raise ValueError(f"{self.path} is damaged: {problem!r}") from problem

    def _sites(self) -> Iterator[Site]:
        sets: list[frozenset[int]] = []     # the converter wants the same object for the same set
        count, end = 0, None
        for kind, *row in self._rows():
            if end is not None:
                raise ValueError(f"{self.path} has rows after its end")
            if kind == "set":
                sets.append(frozenset(row[0]))
            elif kind == "site":
                name, lines, owners, results, complete, address, around = row
                count += 1
                yield Site(name, tuple((path, line) for path, line in lines), tuple(owners),
                           tuple(Result(sets[number], basis, proven) for number, basis, proven in results), complete, address,
                           None if around is None else tuple(around))
            elif kind == "end":
                end = row[0]
            elif kind not in ("index", "symbols", "code"):
                raise ValueError(f"{self.path} has a row of the unknown kind {kind}")
        found = {"symbols": len(self.symbols), "code": len(self.code), "target_sets": len(sets), "sites": count}
        if end is None or {name: end.get(name) for name in found} != found:
            raise ValueError(f"{self.path} isn't whole: it has {found}, and its end says {end and {name: end.get(name) for name in found}}")
        self._gaps = end["gaps"]

    def gaps(self) -> dict[str, Any]:
        if self._gaps is None:
            raise ValueError("the gaps are known only after all calls were read")
        return self._gaps

    def closed_callers(self) -> Iterable[Callers]:
        return ()

    def absent(self) -> Iterable[Absent]:
        return ()
