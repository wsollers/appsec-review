"""Source of the places that ``review.reach_judgments`` and ``review.reach_outside_code`` ask about, from one run's indexes."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from contextlib import ExitStack, closing
from dataclasses import replace
from functools import cached_property, lru_cache
from typing import Any

from appsec_review.indexing.store import open_shard
from appsec_review.interchange import path_gap_records
from appsec_review.reachability.store import short_name
from appsec_review.retrieval.cfg_index import syntax_shards
from appsec_review.review.cited_code import Cited, CitedCode, FileFunctions
from appsec_review.review.lead_evidence_record import evidence_record
from appsec_review.review.lead_families import Lead
from appsec_review.review.lead_first_check_sources import AcceptedLookSources, SourceBlock, _File
from appsec_review.review.lead_triage_settings import FirstCheckSettings
from appsec_review.review.line_owners import ParsedFile, read_parsed
from appsec_review.review.neighborhood import function_extent
from appsec_review.review.secret_redaction import redact_message_for_request
from appsec_review.review.slicing import spans
from appsec_review.review.tool_paths import unconfirmed_name

# The source index always reports that it leaves out the folder of the version control, which holds no source.
_NO_SOURCE_THERE = frozenset(gap["gap_id"] for gap in path_gap_records(
    "retrieval_indexes.build_path_index",
    [{"path": folder, "reason": "excluded_directory"} for folder in (".git", ".hg", ".svn")]))

# Why a lead has no place in the reviewed source.
OUTSIDE_SOURCE, UNMAPPED_FILE = "outside_reviewed_source", "file_not_matched"
BYTECODE, BUILT_FILE, LIBRARY, NO_PLACE_NAMED = "bytecode_without_source", "built_file", "library", "tool_names_no_place"
_DETAIL_CHARS = 300

_INDEXED_CHARACTERS = 131_072       # of a file's text (retrieval.index); a search doesn't see the rest


_FILES_IN_MEMORY = 128              # whose functions are kept; what is cited comes back to the same files


class AcceptedFunctionSources(AcceptedLookSources):
    """Verified lines by path. Safe to use from several threads.

    A path must name one file. A build's own spelling (other case, backslashes) is accepted when only one file with a
    function of that name fits.
    """

    def __init__(self, core: Any, *, secret_paths: Iterable[str] = (), job_id: str,
                 memory_bytes: int | None = None) -> None:
        super().__init__(core, settings=FirstCheckSettings(), secret_paths=secret_paths, job_id=job_id,
                         memory_bytes=memory_bytes)
        self._functions = lru_cache(maxsize=_FILES_IN_MEMORY)(self._read_functions)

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
        return replace(shown, kind="code", name=name, partial="; ".join(filter(None, (
            f"lines {shown.first_line}-{shown.last_line} of a function from line {first} to {last}", found.partial))))

    def lines(self, path: str, line: int, context: int) -> SourceBlock | None:
        """``line`` and up to ``context`` lines on each side of it."""
        file = self._code_file(path.replace("\\", "/"), "")
        if file is None or not 1 <= line <= len(file.lines):
            return None
        return self._block("code", file, max(1, line - context), min(len(file.lines), line + context))

    def parsed(self, path: str, *, name: str) -> ParsedFile | None:
        """The functions that tree-sitter found in the file. ``None``: it didn't parse this version of it."""
        file = self._code_file(path.replace("\\", "/"), short_name(name))
        found = self._parsed.get(file.path) if file is not None else None
        return found if file is not None and found is not None and found.versions <= {file.sha256} else None

    @cached_property
    def _parsed(self) -> dict[str, ParsedFile]:
        with ExitStack() as opened:
            return read_parsed(opened.enter_context(closing(open_shard(self.core.run_root, shard)))
                               for shard in syntax_shards(self.core))

    # -- what isn't in a function of the code graph ---------------------------------------------------------
    def text(self, path: str) -> tuple[str, ...] | None:
        """The lines of the file."""
        file = self._code_file(path.replace("\\", "/"), "")
        return file.lines if file is not None else None

    def function_at(self, path: str, line: int) -> tuple[str, int, int] | None:
        """Name, first and last line of the function around the line, as the text shows it."""
        file = self._code_file(path.replace("\\", "/"), "")
        if file is None or not 1 <= line <= len(file.lines):
            return None
        found = self._extent(file, line)
        return (found.name, found.first, found.last) if found is not None and found.name and not found.truncated else None

    def function_range(self, path: str, line: int) -> tuple[int, int] | None:
        """First and last line of the function around the line, however long it is."""
        found = self.function_span(path, line)
        return found[1:] if found is not None else None

    def function_span(self, path: str, line: int) -> tuple[str, int, int] | None:
        """The same with the function's name, which is empty if the text shows none."""
        file = self._code_file(path.replace("\\", "/"), "")
        if file is None or not 1 <= line <= len(file.lines):
            return None
        found = spans.resolve(file.lines, line, file.path, file.sha256, max_lines=len(file.lines)).extent
        if found is None or found.truncated or not found.first <= line <= found.last:
            return None
        return found.name or "", found.first, found.last

    def cited_code(self, path: str, first: int, last: int | None = None) -> Cited:
        """The functions that a cited line, or a range of them, belongs to."""
        functions = self._functions(path.replace("\\", "/"))
        return functions.cited(first, last) if functions is not None else Cited((CitedCode(first, ()),))

    def _read_functions(self, path: str) -> FileFunctions | None:
        file = self._code_file(path, "")
        return FileFunctions(file.path, file.lines, self.parsed(path, name="")) if file is not None else None

    def naming(self, word: str) -> tuple[tuple[str, ...], bool]:
        """The files with the word, maybe as part of a longer one or in another case, and whether these are all."""
        gaps: set[str] = set()

        def search(**parameters: Any) -> Mapping[str, Any]:
            answer = self.core.search(query=word, **parameters)
            gaps.update(str(gap).rpartition(" ")[2] for gap in answer.get("coverage_gaps") or ())
            return answer

        rows, cut = self._rows(search, pages=None, kinds=("source_file",), indexes=("source",))
        paths = {str((row.get("location") or {}).get("path") or "") for row in rows}
        long, complete = self._long_files
        for path in long:
            if (lines := self.text(path)) is None:
                complete = False
            elif any(word in line for line in lines):
                paths.add(path)
        return tuple(sorted(paths - {""})), complete and cut is None and gaps <= _NO_SOURCE_THERE

    @cached_property
    def _long_files(self) -> tuple[tuple[str, ...], bool]:
        """The files that the source index may have only the beginning of, and whether these are all."""
        rows, cut = self._rows(self.core.find, pages=None, kind="source_file", indexes=("source",))
        return tuple(sorted(str(row["location"]["path"]) for row in rows
                            if row["location"]["end_byte"] - row["location"]["start_byte"] > _INDEXED_CHARACTERS)), cut is None

    def facts(self, lead: Lead) -> dict[str, Any]:
        """What a question about the lead says of it, as fields of its item."""
        found: dict[str, Any] = {"statement": lead.message, "rule": lead.rule_id, "family": lead.family}
        if lead.family == "dependency_advisory":
            record, _failed = evidence_record(lead, lambda **filters: self._rows(self.core.find, **filters))
            if record is not None and record.get("package"):
                found["package"] = record["package"]
                found["advisory"] = {name: record[name] for name in ("advisories", "advisory_text") if record.get(name)}
        if not lead.path:
            found["no_place"] = self._no_place(lead)
        return found

    def _no_place(self, lead: Lead) -> dict[str, Any]:
        """Why the lead has no place in the reviewed source. A file outside it is named, but never read."""
        if lead.unlocated_disposition is not None:
            return {"reason": BYTECODE, "source": lead.unlocated_disposition,
                    "detail": redact_message_for_request(lead.unlocated_detail, bound=_DETAIL_CHARS)}
        if lead.family == "dependency_advisory":
            return {"reason": LIBRARY}
        if lead.family in ("artifact_scanner", "post_build_hardening"):
            return {"reason": BUILT_FILE}
        rows, _cut = self._rows(self.core.find, identity=lead.observation_id)
        for row in rows:
            for location in (row.get("payload") or {}).get("locations") or ():
                if isinstance(location, Mapping) and (name := unconfirmed_name(location)) is not None:
                    producer = location.get("producer_location")
                    outside = isinstance(producer, Mapping) and producer.get("outside_target") is True
                    return {"reason": OUTSIDE_SOURCE if outside else UNMAPPED_FILE, "file": name,
                            "line": location.get("start_line")}
        return {"reason": NO_PLACE_NAMED}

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
