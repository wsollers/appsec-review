"""Which target source lines the build compiled, which ones ``#if`` excluded, and which it never saw.

The snapshot inventory lists compiled functions only. A function missing from it may have been
deleted, may sit in a file no unit reads, or may be excluded by a preprocessor condition. The
preprocessor's own record of skipped ranges tells these apart.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from appsec_review.container_runtime.executor import ContainerExecutor, Mount

from .capture import Capture, native_request


def ranges(lines: Iterable[int]) -> tuple[tuple[int, int], ...]:
    out: list[tuple[int, int]] = []
    for n in sorted(lines):
        if out and out[-1][1] == n - 1:
            out[-1] = (out[-1][0], n)
        else:
            out.append((n, n))
    return tuple(out)


@dataclass(frozen=True)
class FileRegions:
    """``excluded`` holds the lines that every unit reading the file skipped, directives left out.

    ``varies`` holds lines that some of those units skipped and others compiled.
    """

    units: tuple[str, ...]
    excluded: tuple[tuple[int, int], ...]
    varies: tuple[tuple[int, int], ...]


@dataclass(frozen=True)
class SourceRegions:
    files: dict[str, FileRegions] = field(default_factory=dict)
    incomplete: tuple[str, ...] = ()

    def state(self, path: str, line: int) -> str:
        """``compiled``, ``excluded`` or ``not_read``, or ``unknown`` when a failed unit could differ.

        ``compiled`` means the preprocessor kept the line. It may still be a comment.
        """
        f = self.files.get(path)
        if f and not any(a <= line <= b for a, b in f.excluded):
            return "compiled"
        if self.incomplete:
            return "unknown"
        return "excluded" if f else "not_read"

    def to_dict(self) -> dict[str, Any]:
        return {
            "incomplete_units": list(self.incomplete),
            "files": {
                k: {"units": list(f.units), "excluded": [list(r) for r in f.excluded], "varies": [list(r) for r in f.varies]}
                for k, f in sorted(self.files.items())
            },
        }


def merge(rows: Iterable[dict[str, Any]], failed: Iterable[str] = (), target: str = "/target") -> SourceRegions:
    """Combine the units' records. A range counts once per skip, so a file that one unit enters
    twice has a line excluded only when it was skipped both times."""
    units: dict[str, list[str]] = {}
    gone: dict[str, Counter[int]] = {}
    bad = list(failed)
    prefix = target.rstrip("/") + "/"
    for row in rows:
        if not row["ok"]:
            bad.append(row["name"])
            continue
        for path, times in row["entered"].items():
            if not path.startswith(prefix):
                continue
            name = path[len(prefix) :]
            units.setdefault(name, []).append(row["name"])
            count: Counter[int] = Counter()
            for start, end in row["skipped"].get(path, ()):
                count.update(range(start + 1, end))
            gone.setdefault(name, Counter()).update(n for n, k in count.items() if k >= times)
    files = {}
    for name, seen in units.items():
        full = {n for n, k in gone[name].items() if k == len(seen)}
        files[name] = FileRegions(tuple(sorted(seen)), ranges(full), ranges(gone[name].keys() - full))
    return SourceRegions(files, tuple(sorted(set(bad))))


def source_regions(executor: ContainerExecutor, capture: Capture, work: Path) -> SourceRegions:
    """Preprocess every captured unit again and record what it skipped in the target's files."""
    work.mkdir(parents=True, exist_ok=True)
    usable = [u for u in capture.units.values() if not u.error]
    rows = [{"name": u.path, "argv": list(u.argv), "cwd": u.cwd, "roots": ["/target"]} for u in usable]
    mounts = [Mount(Path(h), t, True) for h, t in capture.mounts.items()]
    result = native_request(executor, capture.source_root, work, {"operation": "regions", "units": rows}, mounts, "4g")
    return merge(result["units"], (u.path for u in capture.units.values() if u.error))
