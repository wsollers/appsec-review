"""Source text for the author, checked against the digests that the records give."""
from __future__ import annotations

from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType

from appsec_review.lean.determination.claims import Claim
from appsec_review.lean.determination.identity import lines_sha256
from appsec_review.lean.determination.statement_check import Excerpt
from appsec_review.lean.determination.tracing import functions_at

from .inputs import Component

_MARGIN = 5
_MAX_TEXT = 60_000


@dataclass(frozen=True, slots=True)
class Shown:
    """The excerpts of one request. ``omitted`` says which code is not shown, and why."""

    excerpts: tuple[Excerpt, ...]
    omitted: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class _Wanted:
    what: str
    path: str
    start: int
    end: int
    sha256: str | None


def _wanted(claim: Claim, functions: Iterable[str], component: Component) -> Iterator[_Wanted]:
    """The reported functions, any other reported lines, the candidates, then everything they call."""
    graph, manifest = component.graph, component.manifest
    chosen = tuple(functions)
    keys = [key for place in claim.locations for key in sorted(functions_at(place, graph))]
    candidates = [row.key for item in chosen if (row := manifest.function(item)) is not None]
    called = [row.key for item in chosen for row in manifest.closure(item)]
    yield from _whole(keys, component)
    for place in claim.locations:
        if place.start_line is not None:
            last = place.end_line or place.start_line
            margin = 0 if place.line_sha256 is not None else _MARGIN
            yield _Wanted("the reported code", place.path, max(1, place.start_line - margin), last + margin,
                          place.line_sha256)
    yield from _whole([*candidates, *called], component)


def _whole(keys: Iterable[str], component: Component) -> Iterator[_Wanted]:
    for key in dict.fromkeys(keys):
        code = component.graph.rows.get(key)
        if code and code.source_path and code.start_line and code.end_line and code.in_target:
            yield _Wanted(code.qualified_name, code.source_path, code.start_line, code.end_line,
                          code.source_text_sha256)
        for row in code.code_elsewhere if code and code.in_target else ():
            yield _Wanted(f"code that {code.qualified_name} contains", row.source_path, row.start_line, row.end_line, None)


def read_source(root: Path | None, claim: Claim, functions: Iterable[str], component: Component,
                max_lines: int, generated: Mapping[str, bytes] = MappingProxyType({})) -> Shown:
    """Whole functions, in order of importance, until ``max_lines`` lines are used.

    ``generated`` has the files that the build wrote, which are not below ``root``.
    """
    excerpts: list[Excerpt] = []
    omitted: list[str] = []
    left, room = max_lines, _MAX_TEXT
    seen: set[tuple[str, int, int]] = set()
    for want in _wanted(claim, functions, component):
        where = f"{want.what} ({want.path}:{want.start}-{want.end})"
        if (want.path, want.start, want.end) in seen or any(
                row.path == want.path and row.start_line <= want.start and want.end <= row.end_line
                for row in excerpts):
            continue
        seen.add((want.path, want.start, want.end))
        content = generated.get(want.path) or _read(root, want.path)
        if content is None:
            omitted.append(f"{where}: the source file is not available")
            continue
        if want.sha256 is not None and lines_sha256(content, want.start, want.end) != want.sha256:
            omitted.append(f"{where}: the file is not the one the finding or the model was made from")
            continue
        lines = content.decode("utf-8", "replace").split("\n")[want.start - 1:want.end]
        text = "\n".join(lines)
        if not lines or len(lines) > left or len(text) > room:
            omitted.append(f"{where}: left out to stay within the limit" if lines else f"{where}: no such lines")
            continue
        left, room = left - len(lines), room - len(text)
        excerpts.append(Excerpt(want.path, want.start, want.start + len(lines) - 1, text))
    return Shown(tuple(excerpts), tuple(omitted))


def _read(root: Path | None, path: str) -> bytes | None:
    if root is None:
        return None
    file = (root / path).resolve()
    if not file.is_relative_to(root.resolve()) or not file.is_file():
        return None
    return file.read_bytes()
