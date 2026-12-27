"""Source of the functions that ``review.reach_judgments`` asks about, from one run's accepted indexes."""
from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from appsec_review.reachability.store import short_name
from appsec_review.review.lead_first_check_sources import AcceptedLookSources, SourceBlock, _File
from appsec_review.review.lead_triage_settings import FirstCheckSettings
from appsec_review.review.neighborhood import function_extent


class AcceptedFunctionSources(AcceptedLookSources):
    """Verified lines by path. Safe to use from several threads.

    A path must name one file. A build's own spelling (other case, backslashes) is accepted when only one file with a
    function of that name fits.
    """

    def __init__(self, core: Any, *, secret_paths: Iterable[str] = (), job_id: str,
                 memory_bytes: int | None = None) -> None:
        super().__init__(core, settings=FirstCheckSettings(), secret_paths=secret_paths, job_id=job_id,
                         memory_bytes=memory_bytes)

    def block(self, path: str, first: int, last: int, *, name: str, limit: int, around: int | None = None
              ) -> SourceBlock | None:
        """The lines ``first`` to ``last``, at most ``limit`` of them around the line ``around``. ``None``: no such source."""
        file = self._code_file(path.replace("\\", "/"), short_name(name))
        if file is None or not 1 <= first <= len(file.lines):
            return None
        partial = None
        if last < first:
            _first, last, cut = function_extent(file.lines, first, file.path, max_lines=len(file.lines))
            partial = "the end of this function was not found" if cut else None
        if last > len(file.lines):
            return None                 # the program was built from another version of the file
        found = self._block("code", file, first, last, name=name, partial=partial)
        if last - first + 1 <= limit:
            return found
        shown = found.around(min(max(around or first, first), last), limit)
        return SourceBlock("code", shown.path, shown.first_line, shown.lines, name,
                           f"lines {shown.first_line}-{shown.last_line} of a function from line {first} to {last}")

    def lines(self, path: str, line: int, context: int) -> SourceBlock | None:
        """``line`` and up to ``context`` lines on each side of it."""
        file = self._code_file(path.replace("\\", "/"), "")
        if file is None or not 1 <= line <= len(file.lines):
            return None
        return self._block("code", file, max(1, line - context), min(len(file.lines), line + context))

    def _code_file(self, path: str, name: str) -> _File | None:
        rows, _cut = self._rows(self.core.find, kind="symbol", path=path, indexes=("graph",))
        if not rows and name:
            rows, cut = self._rows(self.core.find, pages=None, kind="symbol", name=name, indexes=("graph",))
            rows = [row for row in rows if str((row.get("location") or {}).get("path") or "").casefold() == path.casefold()]
            if cut is not None or len({row["location"]["path"] for row in rows}) != 1:
                return None
        if not rows and not name:       # a place in a file that the code graph doesn't have, because it wasn't compiled
            rows, _cut = self._rows(self.core.find, kind="source_file", path=path, indexes=("source",))
        for row in rows:
            location = row.get("location") or {}
            if location.get("path"):
                return self._related_file(str(location["path"]), row["identity"])[0]
        return None


__all__ = ["AcceptedFunctionSources"]
