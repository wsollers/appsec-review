"""Source lines, whole functions and uses of a name from the accepted source of one run.

Works from the text of the files alone, so a place whose syntax data is missing can be read like any other. The index
row of the function (or else of the file) around the lines gives the identity that a citation of them resolves to.
"""
from __future__ import annotations

import json
import re
import threading
from collections import OrderedDict
from collections.abc import Callable, Iterable, Mapping, Sequence
from functools import cached_property
from pathlib import PurePosixPath
from typing import Any
from weakref import WeakKeyDictionary

from appsec_review.debug_symbols.contract import INDEX_NAME as DEBUG_SYMBOL_INDEX
from appsec_review.reachability.store import short_name
from appsec_review.review.lead_first_check_sources import FUNCTION_KINDS, TYPE_KINDS, _File
from appsec_review.review.neighborhood import function_extent
from appsec_review.review.reach_judgment_sources import AcceptedFunctionSources
from appsec_review.review.shown_lines import ShownLines
from appsec_review.review.slicing.spans import function_extents, language_of
from appsec_review.review.source_windows import MAX_LINE_CHARS, clip_line, never_shown

DEFAULT_ROOM = 32 * 1024            # bytes of one answer where the cell sets no limit
_ROW_BYTES = 1_100                  # what a row holds beside its lines
_LEAST_ROOM = 600                   # less than this shows no useful lines
_NAMED_PLACES = 12                  # places or files an answer names when it can't show them; the rest is counted
_FEW_FILES = 12                     # a name in more files is common: its uses are read in the named files only
_CUT_LINES = 12                     # lines shown in part that a row lists with the place to read on
_CUT_BYTES = 40                     # what one of them holds
_AROUND_USE = 200                   # characters before and after a use in a line that is too long to show whole
_TEXT_SYMBOLS = ("analysis", "graph")   # the indexes whose function symbols come from the source text
_KEPT_EXTENTS = 8192             # three values for each function of a file
_KEPT_SHOWN = 256
_KEPT_WORDS = 4096
KEPT_PATHS = 2_000_000              # paths in the kept answers about words; a common word has one for most files
_OUT_OF_TIME = frozenset({"the lookup ran out of time", "query execution-time budget exceeded"})

Function = tuple[int, int, str | None]


class SourceReads(AcceptedFunctionSources):
    """Answers of ``read_source``. Safe to use from several threads."""

    def __init__(self, core: Any, *, job_id: str) -> None:
        super().__init__(core, job_id=job_id)
        self._extents: OrderedDict[tuple[str, str], list[Function]] = OrderedDict()
        self._shown: OrderedDict[tuple[str, str], ShownLines] = OrderedDict()
        self._named_in: dict[str, tuple[str, ...]] = {}
        self._named_paths = 0
        self._known_paths: frozenset[str] | None = None
        self._extents_lock = threading.Lock()
        self._late = threading.local()
        self.kept: dict[str, Any] = {}          # what others work out from the same source, for the whole job

    # -- requests ---------------------------------------------------------------------------------------
    def answer(self, parameters: Mapping[str, Any], *, indexes: Iterable[str], max_lines: int,
               room: int | None = None) -> dict[str, Any]:
        """The rows for one authorized request, within ``room`` bytes; ``status`` says if a lookup ran out of time."""
        before = self.ran_out()
        response = self._answer(parameters, indexes=indexes, max_lines=max_lines, room=room)
        return {**response, "status": "timeout"} if self.ran_out() > before else response

    def _answer(self, parameters: Mapping[str, Any], *, indexes: Iterable[str], max_lines: int,
                room: int | None) -> dict[str, Any]:
        room = DEFAULT_ROOM if room is None else room
        path, name = parameters.get("path"), parameters.get("name")
        file = None
        if path is not None:
            file, problem = self.file(path)
            if file is None:
                return _response([], problem)
        indexes = tuple(indexes)
        if name is not None:
            return self._named(str(name), file, indexes, room)
        assert file is not None
        line, end = parameters.get("line"), parameters.get("end_line")
        if line is not None and line > len(file.lines):
            return _response([], f"{file.path} has {len(file.lines)} lines, so there is no line {line}")
        if line is not None and parameters.get("character") is not None:
            return self._rest_of_line(file, line, parameters["character"], indexes, room)
        return _response([self.place(file, line, end, indexes=indexes, max_lines=max_lines, room=room)])

    def place(self, file: _File, line: int | None, end: int | None = None, *, indexes: Sequence[str],
              max_lines: int, room: int) -> dict[str, Any]:
        """The lines ``line`` to ``end``; without ``end`` the function around ``line``, without ``line`` the file."""
        total = len(file.lines)
        around = self.enclosing(file, line) if line is not None else None
        focus = None
        if line is None:
            first, last = 1, total
        elif end is not None:
            first, last = line, min(total, max(line, end))
        elif around is not None:
            first, last, focus = around[0], around[1], line
        else:
            first, last = max(1, line - max_lines // 2), min(total, line + max_lines // 2)
            focus = line
        return self._lines_row(file, first, last, around, indexes=indexes, room=room, focus=focus)

    def window(self, file: _File, first: int, last: int, *, indexes: Sequence[str], room: int,
              focus: int | None = None) -> dict[str, Any]:
        """The row for the lines, around ``focus`` if they don't fit."""
        return self._lines_row(file, first, last, self.enclosing(file, focus or first), indexes=indexes, room=room,
                               focus=focus)

    # -- lookups that ran out of time -------------------------------------------------------------------
    def ran_out(self) -> int:
        """How many lookups of this thread have run out of time so far."""
        return getattr(self._late, "count", 0)

    def _rows(self, query: Callable[..., Mapping[str, Any]], *, pages: int | None = 1, **parameters: Any
              ) -> tuple[list[Mapping[str, Any]], str | None]:
        rows, cut = super()._rows(query, pages=pages, **parameters)
        if cut in _OUT_OF_TIME:
            self._late.count = self.ran_out() + 1
        return rows, cut

    def _read(self, identity: str) -> tuple[_File | None, str | None]:
        file, reason = super()._read(identity)
        if file is None and reason in _OUT_OF_TIME:
            self._late.count = self.ran_out() + 1
        return file, reason

    # -- files and functions ----------------------------------------------------------------------------
    def file(self, path: str) -> tuple[_File | None, str | None]:
        """The file of the source snapshot, or why there is nothing to read."""
        path = path.replace("\\", "/").removeprefix("./")
        if never_shown(path):
            return None, f"{path} is not shown to reviewers"
        before = self.ran_out()
        if (found := self._code_file(path, "")) is not None:
            return found, None
        paths = self._paths                             # read once: a list that ran out of time isn't kept
        if path not in paths:
            ends = self.files_like(path, paths)
            if len(ends) == 1 and not never_shown(ends[0]) and (found := self._code_file(ends[0], "")) is not None:
                return found, None
            wanted = PurePosixPath(path).name.casefold()
            alike = ends or [known for known in paths if PurePosixPath(known).name.casefold() == wanted]
            if self.ran_out() > before:
                return None, f"{path} could not be looked up: the lookup ran out of time"
            return None, (f"{path} is not in the source snapshot"
                          + (f"; files with this name: {_named_places(alike)}" if alike else
                             "; a file generated during the build is not part of it"))
        if self.ran_out() > before:
            return None, f"{path} is in the source snapshot, but reading it ran out of time"
        return None, f"{path} is in the source snapshot but has no readable text"

    def _code_file(self, path: str, name: str) -> _File | None:
        """The file by its row in the source index, without a search for its functions in the code graph first."""
        if not name and (identity := self._file_identities.get(path)) is not None:
            file = self._related_file(path, identity)[0]
            if file is not None:
                return file
        return super()._code_file(path, name)

    @cached_property
    def _file_identities(self) -> dict[str, str]:
        """The row of each file in the parts of the source index that this process can read."""
        return {str(path): str(identity) for shard in self._opened_source() for path, identity in shard.execute(
            "SELECT l.path, e.identity FROM entities e JOIN locations l ON l.entity_id = e.identity "
            "WHERE e.kind = 'source_file'")}

    def files_like(self, path: str, paths: frozenset[str] | None = None) -> list[str]:
        """The files whose path ends like this one, among ``paths`` if the caller has read the list."""
        paths = self._paths if paths is None else paths
        path = path.replace("\\", "/").removeprefix("./").casefold()
        name = path.rpartition("/")[2]
        near = self._by_file_name.get(name, ()) if paths is self._known_paths else paths
        return sorted(known for known in near if known.casefold().endswith("/" + path) or known.casefold() == path)

    @cached_property
    def _by_file_name(self) -> dict[str, list[str]]:
        """The paths of the complete list by the name of the file."""
        found: dict[str, list[str]] = {}
        for path in self._known_paths or ():
            found.setdefault(path.casefold().rpartition("/")[2], []).append(path)
        return found

    @property
    def _paths(self) -> frozenset[str]:
        if self._known_paths is not None:
            return self._known_paths
        before = self.ran_out()
        paths = frozenset(self._source_files[0])
        if self.ran_out() == before:
            self._known_paths = paths
        return paths

    def functions(self, file: _File) -> list[Function]:
        """First line, last line and name of every function of the file, as its text shows them."""
        key = (file.path, file.sha256)
        with self._extents_lock:
            if key in self._extents:
                self._extents.move_to_end(key)
                return self._extents[key]
        found = function_extents(file.lines, file.path)
        with self._extents_lock:
            self._extents[key] = found
            while len(self._extents) > _KEPT_EXTENTS:
                self._extents.popitem(last=False)
        return found

    def _whole(self, file: _File, first: int, last: int) -> list[str]:
        """The lines without credentials, whole however long they are."""
        key = (file.path, file.sha256)
        with self._extents_lock:
            kept = self._shown.pop(key, None) or ShownLines(file.path, file.lines)
            self._shown[key] = kept
            while len(self._shown) > _KEPT_SHOWN:
                self._shown.popitem(last=False)
        return kept.lines(first, last)

    def enclosing(self, file: _File, line: int) -> Function | None:
        """The innermost function with the line."""
        found = [item for item in self.functions(file) if item[0] <= line <= item[1]]
        return max(found, key=lambda item: (item[0], -item[1]), default=None)

    # -- names ------------------------------------------------------------------------------------------
    def _named(self, name: str, file: _File | None, indexes: Sequence[str], room: int) -> dict[str, Any]:
        """The definitions of the name in full, then the lines that use it, with the function each is in."""
        before = self.ran_out()
        word = short_name(name)
        used = _word(word)
        if file is not None:
            paths, complete = (file.path,), True
        else:
            paths, complete = self.naming(word)
            paths = tuple(path for path in paths if not never_shown(path))
        defined, by_name = self._definitions(name, word, paths, file)
        if defined and file is None and any(at.path not in paths for at, *_ in defined):
            paths = (*paths, *sorted({at.path for at, *_ in defined} - set(paths)))
        rows: list[dict[str, Any]] = []
        left = room - 400
        left_out: list[str] = []
        for at, first, last, called in defined:
            lines_room = left - (left // 4 if len(paths) > 1 or file is not None else 0)
            if rows and lines_room < _ROW_BYTES + _LEAST_ROOM:
                left_out.append(f"{at.path}:{first}")
                continue
            row = self._lines_row(at, first, last, (first, last, called), indexes=indexes, room=lines_room)
            row["definition_of"] = name
            if not by_name:
                row["note"] = f"not written as {name} here; a definition with the same last name"
            rows.append(row)
            left -= _bytes(row)
        own = {(at.path, number) for at, first, last, _called in defined for number in range(first, last + 1)
               if used.search(at.lines[number - 1])}
        ahead = {at.path for at, *_ in defined}
        order = sorted(paths, key=lambda path: (path not in ahead, language_of(path) is None, path))
        unread: list[str] = []
        for path in order:
            if left < _ROW_BYTES + 200:
                unread.append(path)
                continue
            at = file or self._code_file(path, "")
            if at is None:
                unread.append(path)
                continue
            # The header line of a shown definition is no use; a call of the function in its own body is one.
            starts = {first for held, first, _last, _called in defined if held.path == path}
            lines = [number for number, text in enumerate(at.lines, 1) if used.search(text)
                     and not (number in starts and (path, number) in own)]
            if lines:
                row = self._uses_row(at, lines, word, left)
                rows.append(row)
                left -= _bytes(row)
        late = self.ran_out() > before
        if not rows and not unread:
            where = f"in {file.path}" if file is not None else "in the source snapshot"
            return _response([], f"{word} does not occur {where}"
                                 + ("" if complete and not late else ", as far as it could be searched")
                                 + "; code generated during the build is not part of it")
        notes = []
        if not defined:
            notes.append(f"no definition of {word} was found in {'this file' if file is not None else 'the source snapshot'}; "
                         + ("a lookup ran out of time, so there may be one" if late else
                            "it may be generated during the build or belong to a library"))
        if left_out:
            notes.append(f"{len(left_out)} further definitions: {_named_places(left_out)}")
        if unread:
            notes.append(f"{len(unread)} further files with the name were not read: {_named_places(unread)}; "
                         "add locator {path} to read one")
        if not complete:
            notes.append("the search for files with the name was incomplete")
        if notes and rows:
            rows[0]["search_note"] = "; ".join(notes)
        return _response(rows, *([] if rows else notes), truncated=bool(left_out or unread))

    def definitions(self, name: str, file: _File | None = None) -> tuple[list[tuple[_File, int, int, str | None]], bool]:
        """The definitions of the name with a body, and whether they are of exactly this name."""
        word = short_name(name)
        paths = (file.path,) if file is not None else self.named_in(word)
        return self._definitions(name, word, paths, file)

    def indexed(self, name: str) -> list[tuple[_File, int, int, str | None]]:
        """The definitions of the name with a body that the index has, without a search through the files.

        Debug symbols are left out: they name the same functions, in many more parts of the index."""
        return self._definitions(name, short_name(name), (), None, indexes=_TEXT_SYMBOLS)[0]

    def line_text(self, file: _File, line: int, word: str, limit: int) -> str:
        """At most ``limit`` characters of a line, with the first use of the word if it has one."""
        text = self._whole(file, line, line)[0].strip()
        found = _word(word).search(text)
        if found is None or found.end() <= limit:
            return text[:limit]
        start = max(0, min(found.start() - limit // 2, len(text) - limit))
        return f"[from character {start + 1}] {text[start:start + limit]}"

    def named_in(self, name: str) -> tuple[str, ...]:
        """The files that have the last part of the name as a word, code first."""
        word = short_name(name)
        with self._extents_lock:
            if word in self._named_in:
                return self._named_in[word]
        before = self.ran_out()
        paths = tuple(sorted((path for path in self.naming(word)[0] if not never_shown(path)),
                             key=lambda path: (language_of(path) is None, path)))
        if self.ran_out() > before:
            return paths
        with self._extents_lock:
            if len(self._named_in) >= _KEPT_WORDS or self._named_paths + len(paths) > KEPT_PATHS:
                self._named_in.clear()
                self._named_paths = 0
            self._named_in[word] = paths
            self._named_paths += len(paths)
        return paths

    def uses(self, name: str, *, room: int, first: Sequence[str] = ()) -> tuple[list[dict[str, Any]], int]:
        """One row per file with the lines that use the name, as far as ``room`` allows, and how many files are left.
        The files in ``first`` come before the others; of a name in many files only these are read."""
        word = short_name(name)
        used = _word(word)
        rows: list[dict[str, Any]] = []
        everywhere = self.named_in(word)
        paths = sorted(everywhere, key=lambda path: path not in first)
        if len(paths) > _FEW_FILES:
            paths = [path for path in paths if path in first]
        for at, path in enumerate(paths):
            if room < _ROW_BYTES + 200:
                return rows, len(everywhere) - at
            file = self._code_file(path, "")
            if file is not None and (lines := [number for number, text in enumerate(file.lines, 1) if used.search(text)]):
                rows.append(self._uses_row(file, lines, word, room))
                room -= _bytes(rows[-1])
        return rows, len(everywhere) - len(paths)

    def _definitions(self, name: str, word: str, paths: Sequence[str], only: _File | None, *,
                     indexes: Sequence[str] | None = None) -> tuple[list[tuple[_File, int, int, str | None]], bool]:
        """The definitions with a body, and whether they are of exactly this name rather than of its last part."""
        found: dict[tuple[str, int], tuple[_File, int, int, str | None]] = {}
        for wanted in dict.fromkeys((name, word)):
            rows, _cut = self._rows(self.core.find, pages=None, kind="symbol", name=wanted,
                                    **({"path": only.path} if only is not None else {}),
                                    **({"indexes": indexes} if indexes is not None else {}))
            for row in rows:
                location, payload = row.get("location") or {}, row.get("payload")
                kind = str(payload.get("kind") or "").lower() if isinstance(payload, Mapping) else ""
                path, line = str(location.get("path") or ""), location.get("start_line")
                if kind and kind not in FUNCTION_KINDS | TYPE_KINDS or not path or type(line) is not int:
                    continue
                if never_shown(path) or (file := self._code_file(path, "")) is None or not 1 <= line <= len(file.lines):
                    continue
                inside = next((item for item in self.functions(file) if item[0] <= line <= item[1]
                               and short_name(item[2] or "") == word), None)
                if inside is not None:
                    found[(path, inside[0])] = (file, *inside)
                elif kind in TYPE_KINDS:
                    first, last, cut = function_extent(file.lines, line, path, max_lines=len(file.lines))
                    if not cut and last > first:
                        found[(path, first)] = (file, first, last, word)
        if not found:
            declared = re.compile(rf"\s*(?:#\s*define|(?:export\s+)?(?:abstract\s+)?(?:class|struct|enum|union|interface|"
                                  rf"trait|type))\s+{re.escape(word)}(?![A-Za-z0-9_])(?!\s*;)")
            for path in paths:
                if language_of(path) is None or (file := only or self._code_file(path, "")) is None:
                    continue
                for number, text in enumerate(file.lines, 1):
                    if word in text and declared.match(text):
                        found[(path, number)] = (file, number, _declaration_end(file, number), word)
                for item in self.functions(file):
                    if item[2] is not None and short_name(item[2]) == word:
                        found[(path, item[0])] = (file, *item)
        everything = [found[key] for key in sorted(found) if not initializes(found[key][0].lines, found[key][1], word)]
        if name == word:
            return everything, True
        owner = short_name(name[:-len(word)].rstrip(":.")) if name.endswith(word) else ""
        written = re.compile(rf"\b{re.escape(owner)}\s*(?:<[^>]*>)?\s*(?:::|\.)\s*{re.escape(word)}\b") if owner else None
        exact = [item for item in everything if written is not None and written.search(
            " ".join(item[0].lines[item[1] - 1:min(item[2], item[1] + 3)]))]
        return (exact, True) if exact else (everything, not everything)

    # -- rows -------------------------------------------------------------------------------------------
    def _lines_row(self, file: _File, first: int, last: int, function: Function | None, *, indexes: Sequence[str],
                   room: int, focus: int | None = None) -> dict[str, Any]:
        texts = self._whole(file, first, last)
        long = [first + offset for offset, text in enumerate(texts) if len(text) > MAX_LINE_CHARS]
        shown = [f"{first + offset}| {clip_line(text)}" for offset, text in enumerate(texts)]
        start, stop = _window(shown, room - _ROW_BYTES - _CUT_BYTES * min(len(long), _CUT_LINES),
                              None if focus is None else focus - first)
        cut = [number for number in long if first + start <= number < first + stop]
        row = self._identity_row(file, function, indexes)
        row["location"] = {"path": file.path, "start_line": first + start, "end_line": first + stop - 1,
                           "file_sha256": file.sha256}
        row["excerpt"] = "\n".join(shown[start:stop])
        row["excerpt_start_line"], row["excerpt_end_line"] = first + start, first + stop - 1
        row["file_lines"] = len(file.lines)
        if function is not None:
            row["function"] = {"name": function[2], "first_line": function[0], "last_line": function[1]}
        if start:
            row["read_before"] = {"path": file.path, "line": first, "end_line": first + start - 1}
        if stop < len(shown):
            row["read_on"] = {"path": file.path, "line": first + stop, "end_line": last}
        elif cut:
            row["read_on"] = {"path": file.path, "line": cut[0], "character": MAX_LINE_CHARS + 1}
        if cut:
            row["cut_lines"] = [{"line": number, "character": MAX_LINE_CHARS + 1} for number in cut[:_CUT_LINES]]
        if start or stop < len(shown) or cut:
            row["excerpt_truncated"] = True
        return row

    def _rest_of_line(self, file: _File, line: int, character: int, indexes: Sequence[str], room: int
                      ) -> dict[str, Any]:
        """A line that is too long to show whole, from the character on."""
        text = self._whole(file, line, line)[0]
        if character > len(text):
            return _response([], f"line {line} of {file.path} has {len(text)} characters, so there is no character "
                                 f"{character}")
        rest, space = text[character - 1:], max(_LEAST_ROOM, room - _ROW_BYTES)
        fits, over = 1, min(len(rest), space) + 1
        while over - fits > 1:
            middle = (fits + over) // 2
            fits, over = (middle, over) if _bytes(rest[:middle]) <= space else (fits, middle)
        function = self.enclosing(file, line)
        row = self._identity_row(file, function, indexes)
        row.update(location={"path": file.path, "start_line": line, "end_line": line, "file_sha256": file.sha256},
                   excerpt=f"{line}| {rest[:fits]}", excerpt_start_line=line, excerpt_end_line=line,
                   file_lines=len(file.lines),
                   characters={"first": character, "last": character + fits - 1, "of": len(text)})
        if function is not None:
            row["function"] = {"name": function[2], "first_line": function[0], "last_line": function[1]}
        if fits < len(rest):
            row["read_on"] = {"path": file.path, "line": line, "character": character + fits}
            row["excerpt_truncated"] = True
        return _response([row])

    def _uses_row(self, file: _File, lines: Sequence[int], word: str, room: int) -> dict[str, Any]:
        long = [number for number in lines if len(file.lines[number - 1]) > MAX_LINE_CHARS]
        room -= _ROW_BYTES + _CUT_BYTES * min(len(long), _CUT_LINES)
        uses = [(number, part) for number in lines for part in (
            _parts_with(word, self._whole(file, number, number)[0]) if number in long else (None,))]
        texts: list[str] = []
        for number, part in uses:
            around = self.enclosing(file, number)
            text = (f"{number}{f' in {around[2]}' if around is not None and around[2] else ''}| "
                    f"{part[1] if part is not None else clip_line(self._whole(file, number, number)[0].strip())}")
            if texts and _bytes(text) > room:
                break
            texts.append(text)
            room -= _bytes(text)
        shown, left = uses[:len(texts)], uses[len(texts):]
        row = self._identity_row(file, None, ())
        row.update(uses_of=word, uses=len(uses), excerpt="\n".join(texts), location={
            "path": file.path, "start_line": lines[0], "end_line": shown[-1][0], "file_sha256": file.sha256})
        if left:
            row["more_uses_at"] = list(dict.fromkeys(number for number, _part in left))[:_NAMED_PLACES]
            if left[0][1] is not None:
                row["read_on"] = {"path": file.path, "line": left[0][0], "character": left[0][1][0]}
        cut = list(dict.fromkeys(number for number, part in shown if part is not None))
        if cut:
            row["cut_lines"] = [{"line": number, "character": 1} for number in cut[:_CUT_LINES]]
        if left or cut:
            row["excerpt_truncated"] = True
        return row

    def _identity_row(self, file: _File, function: Function | None, indexes: Sequence[str]) -> dict[str, Any]:
        """Identity, kind, index and name of the function's index row, or of the file's when it has none.

        Not of a debug symbol: whether a cell may see one depends on the rest of its row, which is not in the answer.
        """
        if function is not None and function[2]:
            for name in dict.fromkeys((short_name(function[2]), function[2])):
                rows, _cut = self._rows(self.core.find, kind="symbol", name=name, path=file.path, pages=None)
                rows = [row for row in rows if row.get("index") != DEBUG_SYMBOL_INDEX
                        and (not indexes or row.get("index") in (None, *indexes))
                        and function[0] <= ((row.get("location") or {}).get("start_line") or 0) <= function[1]]
                if rows:
                    row = min(rows, key=lambda item: (item["location"]["start_line"], item["identity"]))
                    return {key: row[key] for key in ("identity", "kind", "index", "name") if row.get(key) is not None}
        rows, _cut = self._rows(self.core.find, kind="source_file", path=file.path, indexes=("source",))
        return {key: rows[0][key] for key in ("identity", "kind", "index", "name") if rows[0].get(key) is not None
                } if rows else {"kind": "source_file", "name": file.path}


def _word(word: str) -> re.Pattern[str]:
    return re.compile(rf"(?<![A-Za-z0-9_]){re.escape(word)}(?![A-Za-z0-9_])")


def _parts_with(word: str, text: str) -> list[tuple[int, str]]:
    """The first character and the text of each part of a long line that has the word; its start if none shows it."""
    parts: list[tuple[int, int]] = []
    for found in _word(word).finditer(text):
        first, last = max(0, found.start() - _AROUND_USE), min(len(text), found.end() + _AROUND_USE)
        if parts and first <= parts[-1][1] and last - parts[-1][0] <= MAX_LINE_CHARS:
            parts[-1] = (parts[-1][0], last)
        else:
            parts.append((first, last))
    if not parts:
        return [(1, clip_line(text))]
    return [(first + 1, f"[characters {first + 1}-{last} of {len(text)}] {text[first:last]}") for first, last in parts]


def _declaration_end(file: _File, line: int) -> int:
    """The last line of the macro or type that starts there."""
    if file.lines[line - 1].lstrip().startswith("#"):
        while line < len(file.lines) and file.lines[line - 1].rstrip().endswith("\\"):
            line += 1
        return line
    _first, last, cut = function_extent(file.lines, line, file.path, max_lines=len(file.lines))
    if not cut and last > line:
        return last
    indent = len(file.lines[line - 1]) - len(file.lines[line - 1].lstrip())     # a language without braces
    for number in range(line + 1, len(file.lines) + 1):
        text = file.lines[number - 1]
        if text.strip() and len(text) - len(text.lstrip()) <= indent:
            return number - 1
    return len(file.lines)


def initializes(lines: Sequence[str], line: int, word: str) -> bool:
    """Whether the line gives a member its first value in the list before a constructor's body, which looks like the
    start of a function of that name."""
    if not re.match(rf"\s*[:,]?\s*{re.escape(word)}\s*[({{]", lines[line - 1]):
        return False
    before = next((text.strip() for text in reversed(lines[max(0, line - 6):line - 1]) if text.strip()), "")
    return lines[line - 1].lstrip()[:1] in ":," or before.endswith(",") or (
        before.endswith(":") and re.search(r"\b(?:public|private|protected|slots|signals)\s*:$", before) is None)


def _window(texts: Sequence[str], room: int, focus: int | None) -> tuple[int, int]:
    """The first and the end index of the texts that fit in ``room`` bytes, with ``focus`` among them; at least one."""
    sizes = [_bytes(text) for text in texts]
    start = 0
    if focus is not None and sum(sizes) > room and sum(sizes[:focus + 1]) > room * 3 // 4:
        start, before = focus, 0
        while start > 0 and before + sizes[start - 1] <= room // 2:
            start -= 1
            before += sizes[start]
    stop, used = start, 0
    while stop < len(texts) and (stop == start or used + sizes[stop] <= room or (focus is not None and stop <= focus)):
        used += sizes[stop]
        stop += 1
    return start, stop


def _bytes(value: Any) -> int:
    return len(json.dumps(value, sort_keys=True, default=str))


def _named_places(places: Sequence[str]) -> str:
    shown = ", ".join(sorted(places)[:_NAMED_PLACES])
    return shown + (f" and {len(places) - _NAMED_PLACES} more" if len(places) > _NAMED_PLACES else "")


def _response(rows: list[dict[str, Any]], *problems: str | None, truncated: bool = False) -> dict[str, Any]:
    return {"results": rows, "coverage_gaps": [problem for problem in problems if problem],
            "truncated": truncated or any(row.get("excerpt_truncated") for row in rows),
            "index_manifest": {}, "pagination": {}}


_READERS: WeakKeyDictionary[Any, SourceReads] = WeakKeyDictionary()
_READERS_LOCK = threading.Lock()


def source_reads(core: Any, *, job_id: str) -> SourceReads | None:
    """The reader of the run's index, shared by its cells; ``None`` when the core can't read source."""
    from appsec_review.review.cell_retrieval import _unwrap_core
    raw = _unwrap_core(core)
    if not all(callable(getattr(raw, name, None)) for name in ("find", "search", "read_source_lines")):
        return None
    with _READERS_LOCK:
        reader = _READERS.get(raw)
        if reader is None:
            reader = _READERS[raw] = SourceReads(raw, job_id=job_id)
        return reader


__all__ = ["SourceReads", "source_reads"]
