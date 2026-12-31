"""The source that a verifier named as missing when it finished, for its next round.

A verifier names it in plain words: a file with lines, a function, the places that use a field. What the source snapshot
has of that goes into the next round's request as numbered lines. A further round is worth its price only when one of
the askers gets lines this way that it has not been shown yet.
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from collections.abc import Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from appsec_review.line_numbers import line_number
from appsec_review.machine_faults import raise_machine_fault
from appsec_review.reachability.store import short_name
from appsec_review.review.models import Predicate
from appsec_review.review.slicing.spans import language_of
from appsec_review.review.source_reads import DEFAULT_ROOM, SourceReads

SOURCE_LINES = "source_lines"           # the key of the task input that holds the rows

_USES_ROOM = 6 * 1024                   # of the lines that use one name
_COMMON = 40                            # a name in more files than this tells nothing about the claim
_MANY_DEFINITIONS = 3                   # above this, only those in files that the claim or the text names
_AROUND = 60                            # lines before and after a line that is in no function
_LEAST = 2_000                          # bytes that a further row needs at least

Lines = dict[str, set[int]]

_FILE = re.compile(r"(?<![\w/.-])((?:[\w.+-]+/)*[\w+-][\w.+-]*\.[A-Za-z][A-Za-z0-9+]{0,7})(?!\w)")
_TWO_FILES = re.compile(r"(?<=\.[ch])/|(?<=\.(?:cc|py|cs))/|(?<=\.(?:cpp|cxx|hpp|hxx))/")   # "map.h/map.cpp"
_ONE = r"\d+(?:\s*(?:-|\u2013|\u2014|\bto\b|\bthrough\b)\s*\d+|\s*\+|\s+onwards?\b)?"
_LIST = rf"{_ONE}(?:\s*(?:,|&|/|\band\b|\bor\b)+\s*(?:lines?\s+)?{_ONE})*"
_ATTACHED = re.compile(rf":({_LIST})")
_LINES = re.compile(rf"(?:\b(after|beyond|past|from)\s+)?\blines?\s+~?({_LIST})", re.IGNORECASE)
_SPEC = re.compile(r"(\d+)(?:\s*(?:-|\u2013|\u2014|to|through)\s*(\d+)|(\s*\+|\s+onwards?))?")
_NAME = re.compile(r"(`?)((?:[A-Za-z_]\w*\s*(?:<[^<>`]*>)?::\s*)*~?[A-Za-z_]\w*)(`|\s?\()?")
_USES = re.compile(r"\b(?:call(?:s|ed|ers?|ing)?|call[- ]?sites?|writ(?:e|es|ers?|ten|ing)|assign\w*|sets?|where|uses?|used|"
                   r"usages?|references?|populat\w+|initiali[sz]\w+|producers?|consumers?|reads?|readers?)\b", re.IGNORECASE)
_NUMBERED = re.compile(r"(\d{1,12})(?: in [^|\n]*)?\| ?")
_OMITTED = re.compile(r"\[lines (\d{1,12})-(\d{1,12}) omitted(?:; entity window lines (\d{1,12})-(\d{1,12}))?\]")
_NO_NAMES = frozenset({item.value for item in Predicate} | {
    "evidence_requests", "cannot_tell", "ast_node", "source_file", "read_source", "read_excerpt", "find", "search",
    "sizeof", "return", "while", "switch", "if", "for", "function", "functions"})


@dataclass(frozen=True, slots=True)
class Want:
    """One thing a text names. ``last`` is None for the function around ``first``."""

    kind: str           # "lines", "function", "uses" or "absent"
    path: str = ""      # of "uses": the files that the text names, separated by commas
    first: int = 0
    last: int | None = None
    name: str = ""      # of "absent": what there is to say

    @property
    def order(self) -> tuple[Any, ...]:
        kinds = ("lines", "function", "uses", "absent")
        return kinds.index(self.kind), self.path, self.first, self.last or 0, self.name


@dataclass(frozen=True, slots=True)
class NextSource:
    rows: tuple[Mapping[str, Any], ...] = ()
    notes: tuple[str, ...] = ()
    new: bool = False                   # an asker gets lines that it named and had not been shown
    answered: tuple[Want, ...] = ()
    owed: bool = False                  # it has a place that decides the claim and that the last request had no room for

    @property
    def identities(self) -> tuple[str, ...]:
        return tuple(dict.fromkeys(str(row["identity"]) for row in self.rows if row.get("identity")))


# -- what was asked ------------------------------------------------------------------------------------


def wants_in(text: str, reader: SourceReads, near: Sequence[str] = ()) -> list[Want]:
    """The places and names in one text. ``near`` are the files of the claim, for names that several files define."""
    text = _TWO_FILES.sub(" ", text)
    files: list[tuple[int, int, list[Any]]] = []     # where, and the files that can be meant
    wants: list[Want] = []
    for match in _FILE.finditer(text):
        file, problem = reader.file(match[1])
        found = [file] if file is not None else []
        if file is None:
            if language_of(match[1]) is None:
                continue
            like = reader.files_like(match[1])
            like = [path for path in like if path in near] or like
            if len(like) <= _MANY_DEFINITIONS:
                found = [item for path in like if (item := reader.file(path)[0]) is not None]
            if not found and problem:
                wants.append(Want("absent", name=problem))
        files.append((match.start(), match.end(), found))
    names = list(_names(_FILE.sub(lambda match: " " * len(match[0]), text)))

    spots: list[tuple[int, str, bool]] = []         # where, the list of lines, open at its end
    for _start, end, _file in files:
        if match := _ATTACHED.match(text, end):
            spots.append((end, match[1], False))
    spots += [(match.start(), match[2], (match[1] or "from").lower() != "from")
              for match in _LINES.finditer(text)]
    placed = False
    for at, numbers, after in spots:
        meant = next((item for start, _end, item in reversed(files) if start < at), None)
        if meant is None:
            meant = files[0][2] if files else [_only_file(names, reader, near)]
        for spec in _SPEC.finditer(numbers):
            first, last = line_number(spec[1]), line_number(spec[2]) if spec[2] else None
            for file in meant:
                if file is None:
                    continue
                if not 1 <= first <= len(file.lines):
                    if len(meant) == 1:
                        wants.append(Want("absent", name=f"{file.path} has no line {first}; it ends at {len(file.lines)}"))
                    continue
                if last is None and (spec[3] or after):
                    around = reader.enclosing(file, first)
                    last = around[1] if around is not None else first + 240
                placed = True
                wants.append(Want("lines", file.path, first,
                                  None if last is None else max(first, min(last, len(file.lines)))))

    def uses(name: str) -> None:
        if not (found := reader.named_in(name)):
            wants.append(Want("absent", name=f"{name} does not occur in the source snapshot; code generated during the "
                                             "build is not part of it"))
        elif len(found) <= _COMMON:
            wants.append(Want("uses", ",".join(sorted(mentioned & set(found))), name=short_name(name)))

    asks_uses = _USES.search(text) is not None
    mentioned = {file.path for _start, _end, found in files for file in found}
    for name, marked in names:
        defined, exact = reader.definitions(name)
        chosen = [item for item in defined if item[0].path in mentioned] or [
            item for item in defined if item[0].path in near] or defined
        chosen = [item for item in chosen if marked or item[2] > item[1] or item[0].path in {*mentioned, *near}]
        if len(chosen) <= (_MANY_DEFINITIONS if exact or len(defined) == 1 else 1):
            wants += [Want("function", file.path, first, last, name) for file, first, last, _called in chosen]
        else:
            chosen = []
        if asks_uses or not chosen and (marked or "_" in name or reader.named_in(name)):
            uses(name)
    if not placed and not names and len(mentioned) == 1 and len(files) == 1:
        wants.append(Want("lines", next(iter(mentioned)), 1, 1_000_000))
    return list(dict.fromkeys(wants))


def _names(text: str) -> Iterator[tuple[str, bool]]:
    """The names of code in a text and whether the text marks them as such: by ``::``, a call or backticks."""
    seen = set()
    for match in _NAME.finditer(text):
        name = re.sub(r"\s+|<[^<>]*>", "", match[2])
        marked = bool(match[3] and (match[3] != "`" or match[1])) and not (match[3] or "").startswith(" ") or "::" in name
        inner = "_" in name.strip("_") or any(char.isupper() for char in name[1:]) and not name.isupper()
        if name in seen or name.lower() in _NO_NAMES or len(short_name(name)) < 3 or not (marked or inner):
            continue
        seen.add(name)
        yield name, marked


def _only_file(names: Sequence[tuple[str, bool]], reader: SourceReads, near: Sequence[str]) -> Any:
    """The file of lines that are named without one: that of the one function in the text, or the claim's only file."""
    for name, _marked in names:
        defined, _exact = reader.definitions(name)
        if len(defined) == 1:
            return defined[0][0]
    return reader.file(near[0])[0] if len(near) == 1 else None


# -- what was shown ------------------------------------------------------------------------------------


def lines_shown(excerpts: Iterable[Mapping[str, Any]]) -> Lines:
    """The lines of excerpts in a request: with their numbers, or counted from the start and the notes on what is
    left out."""
    shown: Lines = defaultdict(set)
    for item in excerpts:
        path = item.get("path") or (item.get("location") or {}).get("path")
        if not isinstance(path, str) or not isinstance(text := item.get("excerpt"), str) or not text:
            continue
        first = next((item[key] for key in ("excerpt_start_line", "start_line") if type(item.get(key)) is int), 1)
        numbered = _NUMBERED.match(text) is not None and all(_NUMBERED.match(line) for line in text.split("\n")[:3])
        number = first
        for line in text.split("\n"):
            if numbered:
                if match := _NUMBERED.match(line):
                    shown[path].add(int(match[1]))
            elif match := _OMITTED.search(line):
                number = int(match[3]) if match[3] else int(match[2]) + 1
            else:
                shown[path].add(number)
                number += 1
    return dict(shown)


def ranges_of(lines: Iterable[int], *, join: int = 1) -> list[tuple[int, int]]:
    """The lines as ranges; up to ``join`` - 1 missing lines between two of them are taken in."""
    found: list[list[int]] = []
    for line in sorted(lines):
        if found and line <= found[-1][1] + join:
            found[-1][1] = line
        else:
            found.append([line, line])
    return [(first, last) for first, last in found]


def together(*parts: Lines) -> Lines:
    found: Lines = defaultdict(set)
    for lines in parts:
        for path, numbers in lines.items():
            found[path] |= numbers
    return dict(found)


def places_read(rows: Iterable[Mapping[str, Any]]) -> list[list[Any]]:
    """The lines in the rows of one answer, for the receipt of the cell."""
    return [[path, first, last] for path, lines in sorted(lines_shown(rows).items()) for first, last in ranges_of(lines)]


def _receipt(run: Any) -> Mapping[str, Any]:
    paths = getattr(run, "receipt_paths", None) or ()
    try:
        return json.loads(Path(paths[-1]).read_text(encoding="utf-8")) if paths else {}
    except (OSError, ValueError) as exc:
        raise_machine_fault(exc)
        return {}


def reads_of(outcome: Any) -> Lines:
    """The lines that the tools gave to a finished cell, from its receipt."""
    read: Lines = defaultdict(set)
    for turn in _receipt(outcome).get("turns") or ():
        for call in turn.get("retrievals") or () if isinstance(turn, Mapping) else ():
            for path, first, last in call.get("places") or ():
                read[path].update(range(first, last + 1))
    return dict(read)


def texts_of(outcome: Any) -> tuple[str, ...]:
    """Everything a finished verifier said was missing: its requests and, per predicate, what it did not have."""
    compact = _receipt(outcome).get("compact_result")
    result = getattr(outcome, "result", None)
    texts = [item.get("question") for source in (compact, result) if isinstance(source, Mapping)
             for item in source.get("evidence_requests") or () if isinstance(item, Mapping)]
    if isinstance(compact, Mapping) and isinstance(compact.get("per_predicate"), Mapping):
        texts += [text for item in compact["per_predicate"].values() if isinstance(item, Mapping)
                  for text in item.get("missing") or ()]
    return tuple(dict.fromkeys(text for text in texts if isinstance(text, str) and text.strip()))


# -- the answer ----------------------------------------------------------------------------------------


def next_source(reader: SourceReads, asked: Sequence[Sequence[str]], shown: Sequence[Lines], *, given: Lines,
                read: Sequence[Lines], near: Sequence[str], indexes: Sequence[str], room: int,
                due: Sequence[tuple[str, int, int]] = ()) -> NextSource:
    """The rows for what the askers named, then the lines they had read before, within ``room`` bytes.

    ``shown`` holds, per asker, every line it has been shown, ``given`` what the next request holds anyway and ``read``
    what each asker had read with its tools. Nothing in the rows says who asked or why. ``due`` are the places that decide
    the claim and that the last request had no room for: they come first, with at most half of the room when others were
    asked for.
    """
    askers: dict[Want, set[int]] = {}
    use_in: dict[str, set[str]] = defaultdict(set)
    for number, texts in enumerate(asked):
        for text in texts:
            for want in wants_in(text, reader, near):
                if want.kind == "uses":
                    use_in[want.name] |= set(want.path.split(",")) - {""}
                    want = Want("uses", name=want.name)
                askers.setdefault(want, set()).add(number)
    rows: list[Mapping[str, Any]] = []
    notes: list[str] = []
    answered: list[Want] = []
    held: Lines = defaultdict(set)
    for path, lines in given.items():
        held[path] |= lines
    left, new = room, False
    for path, first, last in due:
        file, _problem = reader.file(path)
        if file is None:
            continue
        needed = {line for line in range(first, min(last, len(file.lines)) + 1) if file.lines[line - 1].strip()} - held[path]
        if not needed:
            continue
        first, last = min(needed), max(needed)
        row = reader.window(file, first, last, indexes=indexes, room=min(left, DEFAULT_ROOM)) if left >= _LEAST else None
        size = len(json.dumps(row, sort_keys=True, default=str))
        if row is None or size > left - (room // 2 if askers else 0):
            notes.append(f"no room for {path}:{first}-{last}; read_source gives it")
            continue
        rows.append(row)
        left -= size
        for lines in lines_shown([row]).values():
            held[path] |= lines
    owed = bool(rows)
    places = {want: place for want in askers if (place := _place(reader, want)) is not None}
    # The shortest places first, so that one long function does not take the room of several short ones.
    size = {want: last - first for want, (_file, first, last) in places.items()}
    size |= {want: len(reader.named_in(want.name)) for want in askers if want.kind == "uses"}
    for want in sorted(askers, key=lambda item: (item.kind == "uses", size.get(item, 0), item.order)):
        if want.kind == "absent":
            notes.append(want.name)
            continue
        if want.kind == "uses":
            if left < _LEAST:
                notes.append(f"no room for the lines that use {want.name}; read_source with this name gives them")
                continue
            found, files_left = reader.uses(want.name, room=min(left, _USES_ROOM), first=sorted(use_in[want.name]))
            if files_left:
                notes.append(f"{want.name} is also used in {files_left} files that are not shown here; read_source with "
                             "this name gives them")
        else:
            if want not in places:
                continue
            file, first, last = places[want]
            needed = {line for line in range(first, last + 1) if file.lines[line - 1].strip()}
            missing = {number: needed - shown[number].get(want.path, set()) for number in askers[want]}
            if needed <= held[want.path]:
                new |= any(missing.values())
                answered.append(want)
                continue
            if left < _LEAST:
                notes.append(f"no room for {want.path}:{first}-{last}; read_source gives it")
                continue
            unseen = min(set().union(*missing.values()) - held[want.path], default=None)
            first, last = min(needed - held[want.path]), max(needed - held[want.path])
            found = [reader.window(file, first, last, indexes=indexes, room=min(left, DEFAULT_ROOM),
                                  focus=want.first if want.last is None and first <= want.first <= last else unseen)]
        got = lines_shown(found)
        for number in askers[want]:
            new |= any(lines - shown[number].get(path, set()) for path, lines in got.items())
        for row in found:
            rows.append(row)
            left -= len(json.dumps(row, sort_keys=True, default=str))
        if want.kind != "uses":
            for path, lines in got.items():
                held[path] |= lines
        answered.append(want)
    if not new and not owed:
        return NextSource(notes=tuple(dict.fromkeys(notes)), answered=tuple(answered))
    for path, first, last in _read_before(read, held):
        file, _problem = reader.file(path)
        if file is None or left < _LEAST:
            if file is not None:
                notes.append(f"{path}:{first}-{last} belongs to this claim, too; read_source gives it")
            continue
        row = reader.window(file, first, last, indexes=indexes, room=min(left, DEFAULT_ROOM))
        rows.append(row)
        left -= len(json.dumps(row, sort_keys=True, default=str))
    return NextSource(tuple(rows), tuple(dict.fromkeys(notes)), new, tuple(answered), owed)


def _place(reader: SourceReads, want: Want) -> tuple[Any, int, int] | None:
    """The file and the lines that a named place stands for; a single line stands for the function around it."""
    if want.kind in ("absent", "uses"):
        return None
    file, _problem = reader.file(want.path)
    if file is None:
        return None
    around = reader.enclosing(file, want.first) if want.last is None else None
    first, last = (around[0], around[1]) if around is not None else (want.first, want.last)
    if last is None:
        first, last = max(1, want.first - _AROUND), want.first + _AROUND
    return file, first, min(last, len(file.lines))


def _read_before(read: Sequence[Lines], held: Lines) -> list[tuple[str, int, int]]:
    """The places that are not in the request yet, those that every asker had read first."""
    places = []
    for path in sorted({path for lines in read for path in lines}):
        everyone = set.intersection(*(lines.get(path, set()) for lines in read))
        for first, last in ranges_of(set().union(*(lines.get(path, set()) for lines in read)) - held.get(path, set()), join=6):
            if last - first >= 2:
                places.append((not everyone & set(range(first, last + 1)), path, first, last))
    return [place[1:] for place in sorted(places)]


_FACING = ("path", "excerpt", "function", "file_lines", "read_before", "read_on", "excerpt_truncated", "cut_lines",
           "characters", "uses_of", "uses", "more_uses_at", "caller_of")


def facing(rows: Iterable[Mapping[str, Any]], labels: Mapping[str, str]) -> list[dict[str, Any]]:
    """The rows as a request shows them: the label to cite instead of the identity, and nothing about their origin."""
    return [{**({"label": labels[row["identity"]]} if row.get("identity") in labels else {}),
             **{key: value for key, value in {**row, "path": row["location"]["path"]}.items() if key in _FACING}}
            for row in rows]


__all__ = ["SOURCE_LINES", "Lines", "NextSource", "Want", "facing", "lines_shown", "next_source", "places_read",
           "ranges_of", "reads_of", "texts_of", "together", "wants_in"]
