"""The nearest callers of a reported function, with the source around each call.

What a function is given is decided by whoever calls it: the size, the buffer, the lock that is held, the check that comes
first. This lists the known callers, puts the most useful ones first and shows the lines before each call that compute its
arguments, the call, and a little of what follows.

The callers come from the program stores of the analysed builds, then from the merged code graph, and only where neither
knows a call from a search for the name in the source text. Each row says which of these it was. What is left out is
counted with the reason, and an empty list is never given as proof that nobody calls the function.
"""
from __future__ import annotations

from collections import Counter, OrderedDict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field, replace
import re
import threading
from typing import Any, NamedTuple

from appsec_review.jobs.job_code_graph_index.call_targets import _closing, _hide
from appsec_review.reachability.callers import (
    BINARY_ONLY, DIRECT, FEW_TARGETS, POINTER, REFERENCE, THREAD, VIRTUAL, Call,
)
from appsec_review.reachability.store import short_name
from appsec_review.review.source_reads import SourceReads
from appsec_review.review.source_windows import clip_line, never_shown
from appsec_review.review.verifier_context import KnownCallers, RecordedCalls, _callers

MAX_FUNCTIONS = 4                   # of one package whose callers are looked up
_MAX_READ = 40                      # callers of one function that are read to choose between them
_COMMON = 40                        # a name in more files than this is not searched for places that register it
_HEAD_LINES = 4
_AFTER_LINES = 6
_STATEMENT_LINES = 24               # of one call, from where its statement starts
_BEFORE_STATEMENT = 6
_TABLE_LINES = 6                    # around a place that is in no function
_NEAREST = 4                        # lines before the call that count more than any line further up
_MAX_VALUES = 16                    # names that are followed back from the arguments
_KEPT = 1_024
_ESTABLISHED = frozenset((DIRECT, THREAD, BINARY_ONLY))
_BY_NAME = "found by name in the source text"
_HOW = {
    DIRECT: "a direct call in the analysed build",
    VIRTUAL: "a virtual call in the analysed build that can run it",
    POINTER: "a call through a pointer in the analysed build that can run it",
    BINARY_ONLY: "a call that only the compiled program shows",
    THREAD: "starts a thread with it",
    REFERENCE: "its address is taken here, so it is registered or stored here and called from elsewhere",
}
_NAMED_ONLY = ("named here without a call, found in the source text; it may be registered as a handler or stored in a "
               "table here")
NO_CALLER = ("no caller found in the analysed code; calls through pointers, tables or message registration may be missing. "
             "This does not show that nobody calls it")

_IDENTIFIER = re.compile(r"(?<![\w.])[A-Za-z_]\w*")
_CONDITION = re.compile(r"(?i)(?<!\w)(?:if|while|for|switch|guard|require|unless|\w*assert\w*|\w*verify\w*)\b")
_LOCK = re.compile(r"(?i)(?<![bc])lock|mutex|critical_?section|semaphore|synchroni[sz]ed")
_KEYWORDS = frozenset("""
    if for while switch return sizeof else do case new delete const static auto void bool char short int long float double
    signed unsigned struct class enum true false nullptr NULL null None True False this self static_cast reinterpret_cast
    const_cast dynamic_cast in is not and or var let
    """.split())


class CallerSite(NamedTuple):
    """Source around one call of a function, or around one place that registers it."""

    name: str
    path: str
    sha256: str
    first: int
    last: int                       # the last line shown
    line: int | None                # of the call
    function: str                   # the one that is called
    how: str
    established: bool
    registration: bool
    analysed: bool                  # a compiler-based tool saw it in the analysed build
    from_input: bool
    on_route: bool
    through: tuple[str, ...]
    within: str
    other_lines: tuple[int, ...]    # further calls that these lines show
    lines: tuple[str, ...]          # ``<line>| <text>`` without credentials, ``...| <n> line(s) elided`` for a gap
    truncated: bool

    @property
    def size(self) -> int:
        return _size(self.lines)


class CallerCode(NamedTuple):
    blocks: tuple[CallerSite, ...] = ()
    notes: tuple[str, ...] = ()


class _Entry(NamedTuple):
    """One known call, before its source is read."""

    caller: str
    path: str
    line: int | None
    how: str
    tier: int                       # 0 a call of the function, 1 through others, 2 a registration, 3 a weak guess
    established: bool
    analysed: bool
    on_route: bool = False
    from_input: bool = False
    start: int | None = None        # first line of the caller, when that is all there is
    through: tuple[str, ...] = ()
    within: str = ""
    registration: bool = False


@dataclass(frozen=True, slots=True)
class _Found:
    entries: tuple[_Entry, ...]
    lost: Counter[str]
    complete: bool


@dataclass(slots=True)
class _Site:
    entry: _Entry
    file: Any
    extent: tuple[int, int] | None  # of the calling function
    line: int | None
    called: str                     # the name in the call
    name: str
    text: str                       # of the call, without spaces


@dataclass(slots=True)
class _Shown:
    sites: list[CallerSite] = field(default_factory=list)
    left: Counter[str] = field(default_factory=Counter)


def _size(lines: Iterable[str]) -> int:
    return sum(len(text.encode("utf-8", "replace")) + 1 for text in lines)


def view_callers(reader: SourceReads, known_callers: KnownCallers | None = None) -> "ViewCallers":
    """The finder that all users of this reader share."""
    return reader.kept.setdefault("view_callers", ViewCallers(reader, known_callers))


class ViewCallers:
    """Safe to use from several threads."""

    def __init__(self, reader: SourceReads, known_callers: KnownCallers | None = None) -> None:
        self.reader = reader
        self._known = known_callers
        self._graph = RecordedCalls(reader.core)
        self._kept: OrderedDict[tuple[str, int], _Found] = OrderedDict()
        self._lock = threading.Lock()

    def find(self, places: Sequence[tuple[str, int]], *, max_bytes: int, max_lines: int, max_callers: int,
             shown: Sequence[tuple[str, int, int]] = ()) -> CallerCode:
        """The callers of the functions with these lines, in the order of the places.

        ``shown`` are places (path, first and last line) that the reader of the result has already. Several functions
        share the room evenly; what one does not need is left to the next.
        """
        if max_bytes <= 0 or max_callers <= 0:
            return CallerCode()
        functions: dict[tuple[str, int], tuple[Any, int, int, str]] = {}
        notes: list[str] = []
        for path, line in dict.fromkeys(places):
            file, _problem = self.reader.file(path)
            around = self.reader.enclosing(file, line) if file is not None and 1 <= line <= len(file.lines) else None
            if around is None or not around[2]:
                notes.append(f"callers: not looked up for line {line} of {path}, which is in no function with a name")
            else:
                functions.setdefault((file.path, around[0]), (file, around[0], around[1], around[2]))
        asked = list(functions.values())
        if len(asked) > MAX_FUNCTIONS:
            notes.append(f"callers: not looked up for {len(asked) - MAX_FUNCTIONS} further functions of this package")
            asked = asked[:MAX_FUNCTIONS]
        blocks: list[CallerSite] = []
        said: list[str] = []
        room, slots = max_bytes, max_callers
        for number, (file, first, last, name) in enumerate(asked):
            rest = len(asked) - number
            sees = [*shown, *((item.path, item.first, item.last) for item in blocks if not item.truncated)]
            some, note = self._of_function(file, first, last, name, room // rest, max_lines, -(-slots // rest), sees)
            blocks += some
            said.append(note)
            room -= sum(item.size for item in some)
            slots -= len(some)
        return CallerCode(tuple(blocks), tuple(text[:500] for text in (*said, *notes)))

    def _of_function(self, file: Any, first: int, last: int, name: str, room: int, max_lines: int, slots: int,
                     sees: Sequence[tuple[str, int, int]]) -> tuple[list[CallerSite], str]:
        word = short_name(name)
        found = self._entries(file, first, last, word)
        result = _Shown(left=Counter(found.lost))
        sites = self._ordered(found.entries, (file.path, first, last), word, sees, result.left)
        for number, site in enumerate(sites):
            if self._is_in(site, result):
                continue
            free = slots - len(result.sites)
            if free <= 0:
                result.left["beyond the limit of callers"] += 1
                continue
            share = room // min(free, len(sites) - number)
            shown = self._show(site, word, max_lines, share) or self._show(site, word, max_lines, room)
            if shown is None:
                result.left["for size"] += 1
                continue
            result.sites.append(shown)
            room -= shown.size
        total = len(found.entries) + sum(found.lost.values())
        return result.sites, _note(word, total, result, found.complete)

    # -- which calls are known --------------------------------------------------------------------------
    def _entries(self, file: Any, first: int, last: int, word: str) -> _Found:
        key = file.path, first
        with self._lock:
            if key in self._kept:
                self._kept.move_to_end(key)
                return self._kept[key]
        before = self.reader.ran_out()
        found = self._look_up(file, first, last, word)
        if self.reader.ran_out() > before:
            return replace(found, complete=False)
        with self._lock:
            self._kept[key] = found
            while len(self._kept) > _KEPT:
                self._kept.popitem(last=False)
        return found

    def _look_up(self, file: Any, first: int, last: int, word: str) -> _Found:
        entries: dict[tuple[str, int | None, str], _Entry] = {}
        lost: Counter[str] = Counter()
        known = self._known(file.path, first, last, word) if self._known is not None else None
        for call in known.calls if known is not None else ():
            entry = _of_build(call)
            entries.setdefault((entry.path, entry.line, "" if entry.line else entry.caller), entry)
        if known is not None and known.left_out:
            lost["known only by their number"] += known.left_out
        recorded, complete = self._graph.callers(file.path, file.sha256, first, last, word)
        sited = {(path, line) for path, line, _caller in entries}
        callers = {(entry.path, entry.caller) for entry in entries.values()}
        for call in recorded:
            caller = short_name(call.caller) or call.caller
            if not call.path:
                lost["without a place"] += 1
                continue
            line = call.line if call.sited else None
            if (call.path, line) in sited or line is None and (call.path, caller) in callers:
                continue
            at, _problem = self.reader.file(call.path)
            if at is not None and call.sha256 and call.sha256 != at.sha256:
                lost["recorded for another version of the file"] += 1
                continue
            entries.setdefault((call.path, line, "" if line else caller), _Entry(
                caller, call.path, line, call.reason or "the code graph establishes this call", 3 if call.rank >= 3 else 0,
                call.rank == 0, not (call.reason or "").startswith("the call was read from the source text"),
                start=None if call.sited else call.line))
        if not any(not entry.registration for entry in entries.values()):
            more = self._by_name(file, first, last, word)
            complete = complete and more.complete
            sited = {(path, line) for path, line, _caller in entries}
            for entry in more.entries:
                if (entry.path, entry.line) not in sited:
                    entries.setdefault((entry.path, entry.line, ""), entry)
        return _Found(tuple(entries.values()), lost, complete)

    def _by_name(self, file: Any, first: int, last: int, word: str) -> _Found:
        """Calls of the name in the source text, and places that name the function without calling it."""
        rows, _more = _callers(self.reader, RecordedCalls(None), None, file, first, last, word)
        entries = [_Entry(row["caller"], row["path"], row["line"], _BY_NAME, 0, False, False) for row in rows]
        paths = self.reader.named_in(word)
        if len(paths) > _COMMON:
            return _Found(tuple(entries), Counter(), False)
        named = re.compile(rf"(?:^|[(,={{&?:])\s*&?\s*(?:[A-Za-z_]\w*\s*(?:::|\.)\s*)*{re.escape(word)}\s*(?=[,;)}}]|$)")
        declared = re.compile(rf"(?<!\w)(?!return\b|case\b|goto\b|new\b|delete\b)[A-Za-z_]\w*[\s*&>]+{re.escape(word)}\s*(?:[=;,)\[]|$)")
        for path in paths:
            at, _problem = self.reader.file(path)
            if at is None or not any(word in text for text in at.lines):
                continue
            lines = _hide("\n".join(at.lines)).split("\n")
            if any(word in text and declared.search(text) for text in lines):
                continue                                # a variable of this name: nobody can tell the two apart here
            for number, text in enumerate(lines, 1):
                if word in text and named.search(text):
                    around = self.reader.enclosing(at, number)
                    entries.append(_Entry(around[2] or "a function without a name" if around else "code outside functions",
                                          path, number, _NAMED_ONLY, 2, False, False, registration=True))
        return _Found(tuple(entries), Counter(), True)

    # -- which come first -------------------------------------------------------------------------------
    def _ordered(self, entries: Sequence[_Entry], own: tuple[str, int, int], word: str, sees: Sequence[tuple[str, int, int]],
                 left: Counter[str]) -> list[_Site]:
        path, first, last = own
        sites: list[_Site] = []
        for entry in sorted(entries, key=lambda item: (
                item.tier, not (item.on_route or item.from_input), not item.analysed, not item.established,
                item.path != path, item.path, item.line or item.start or 0, item.caller)):
            if never_shown(entry.path):
                left["in files that reviewers are not shown"] += 1
            elif entry.line is not None and entry.path == path and first <= entry.line <= last:
                left["in the function itself"] += 1
            elif entry.line is not None and any(
                    entry.path == at and begin <= entry.line <= end for at, begin, end in sees):
                left["in source that is shown already"] += 1
            elif len(sites) >= _MAX_READ:
                left["beyond the limit of callers"] += 1
            elif (site := self._site(entry, word)) is None:
                left["not readable in the source snapshot"] += 1
            else:
                sites.append(site)
        texts: set[tuple[int, str]] = set()
        callers: set[tuple[str, int]] = set()
        rounds: list[tuple[int, int, int]] = []
        for number, site in enumerate(sites):
            caller = (site.file.path, site.extent[0] if site.extent else site.line or 0)
            text = (site.entry.tier, site.text)
            rounds.append((site.entry.tier, 2 if caller in callers else 1 if site.text and text in texts else 0, number))
            callers.add(caller)
            texts.add(text)
        return [sites[number] for *_round, number in sorted(rounds)]

    def _site(self, entry: _Entry, word: str) -> _Site | None:
        file, _problem = self.reader.file(entry.path)
        at = entry.line or entry.start
        if file is None or at is not None and not 1 <= at <= len(file.lines):
            return None
        called = short_name(entry.through[0]) if entry.through else word
        around = self.reader.enclosing(file, at) if at is not None else None
        line = entry.line
        if line is None:
            if around is None:
                return None
            use = re.compile(rf"(?<![\w$]){re.escape(called)}\s*\(")
            code = _hide("\n".join(file.lines[around[0] - 1:around[1]])).split("\n")
            lines = [number for number, text in enumerate(code, around[0]) if use.search(text)]
            line = next((number for number in lines if number > around[0]), None)
        text = ""
        if line is not None:
            begin, end = _statement(file.lines, line, called, around[1] if around else len(file.lines))
            text = "".join("".join(file.lines[begin - 1:end]).split())
        return _Site(entry, file, around[:2] if around else None, line, called,
                     (around[2] if around else None) or entry.caller, text)

    @staticmethod
    def _is_in(site: _Site, result: _Shown) -> bool:
        """Whether an excerpt of the same caller has this call already; it is then added to that excerpt."""
        for number, other in enumerate(result.sites):
            if site.line is not None and other.path == site.file.path and any(
                    text.startswith(f"{site.line}| ") for text in other.lines):
                if site.line != other.line:
                    lines = tuple(sorted({*other.other_lines, site.line}))
                    result.sites[number] = other._replace(other_lines=lines)
                return True
        return False

    # -- what is shown of them --------------------------------------------------------------------------
    def _show(self, site: _Site, word: str, max_lines: int, room: int) -> CallerSite | None:
        numbers = _chosen(site, max_lines, lambda some: _size(self._texts(site.file, some)) <= room)
        if not numbers:
            return None
        entry = site.entry
        whole = site.extent is not None and len(numbers) == site.extent[1] - site.extent[0] + 1
        return CallerSite(site.name, site.file.path, site.file.sha256, numbers[0], numbers[-1], site.line, word, entry.how,
                          entry.established, entry.registration, entry.analysed, entry.from_input, entry.on_route,
                          entry.through, entry.within, (), tuple(self._texts(site.file, numbers)),
                          not whole and site.extent is not None)

    def _texts(self, file: Any, numbers: Sequence[int]) -> list[str]:
        whole = self.reader._whole(file, numbers[0], numbers[-1])
        texts: list[str] = []
        before = numbers[0] - 1
        for number in numbers:
            if number - before > 1:
                texts.append(f"...| {number - before - 1} line(s) elided")
            texts.append(f"{number}| {clip_line(whole[number - numbers[0]])}")
            before = number
        return texts


def _of_build(call: Call) -> _Entry:
    registration = call.how == REFERENCE
    how = _HOW.get(call.how, call.how) + (f"; {call.targets} functions can run here" if call.targets > 1 else "")
    return _Entry(call.caller, call.path, call.line, how,
                  2 if registration else 3 if call.targets > FEW_TARGETS else 1 if call.toward else 0,
                  call.certain and call.how in _ESTABLISHED, True, call.on_route, call.from_input, call.extent[0],
                  tuple(call.toward), call.within, registration)


def _note(word: str, total: int, result: _Shown, complete: bool) -> str:
    """How many callers there are, how many are shown and what became of the others."""
    may_lack = "" if complete else "; the lookup did not finish, so there may be more"
    if not total:
        return f"callers: {word}: {NO_CALLER}{may_lack}"
    shown = sum(1 + len(site.other_lines) for site in result.sites)
    text = (f"callers: {shown} of {total} known calls or registrations of {word} are shown, in source rows with the role "
            "caller:<name>")
    if left := [f"{count} {reason}" for reason, count in result.left.items() if count]:
        text += f"; left out: {', '.join(left)}"
    if not any(not site.registration for site in result.sites):
        text += "; no call of it is shown"
    return text + (may_lack or "; calls through pointers, tables or message registration may be missing")


def _statement(lines: Sequence[str], line: int, called: str, end: int) -> tuple[int, int]:
    """First and last line of the statement with this call."""
    first = line
    while first > 1 and line - first < _BEFORE_STATEMENT:
        before = _hide(lines[first - 2]).strip()
        if not before or before[-1] in ";{}:" or before.startswith(("#", "//", "*")) or before.endswith("*/"):
            break
        first -= 1
    code = _hide("\n".join(lines[line - 1:min(end, line + _STATEMENT_LINES)]))
    head = code.split("\n", 1)[0]
    use = re.search(rf"(?<![\w$]){re.escape(called)}\s*(?:<[^<>;(){{}}]*>)?\s*\(", code)
    opening = use.end() - 1 if use is not None and use.start() <= len(head) else head.find("(")
    closing = _closing(code, opening) if opening >= 0 else -1
    return first, line + (code.count("\n", 0, closing) if closing >= 0 else 0)


def _chosen(site: _Site, max_lines: int, fits: Any) -> list[int]:
    """The lines to show: all of a short caller, otherwise its head, the call and as much before it as there is room for."""
    lines, line = site.file.lines, site.line
    first, last = site.extent or (max(1, (line or 1) - _TABLE_LINES), min(len(lines), (line or 1) + _TABLE_LINES))
    everything = list(range(first, last + 1))
    if len(everything) <= max_lines and fits(everything):
        return everything
    head: list[int] = []
    if site.extent is not None:
        for number in everything[:_HEAD_LINES]:
            head.append(number)
            if "{" in lines[number - 1]:
                break
        else:
            head = head[:1]
    if line is None:
        begin, end, order = head[-1], head[-1], [*head, *everything[len(head):]]
        must = len(head)
    else:
        begin, end = _statement(lines, line, site.called, last)
        begin = max(begin, first)
        call = list(range(begin, end + 1))
        before = [number for number in range(begin - 1, first - 1, -1) if number not in head]
        earlier = _relevant(lines, before[_NEAREST:], call, site.called)
        before = [*before[:_NEAREST], *earlier[:max_lines // 4], *before[_NEAREST:]]
        after = list(range(end + 1, min(last, end + _AFTER_LINES) + 1))
        taken = len(call) + len(head) + len(after)
        before = list(dict.fromkeys(before))[:max(_NEAREST, max_lines - taken)]
        order = [*call, *head, *before, *after]
        must = len(call)
    chosen: list[int] = []
    for count, number in enumerate(dict.fromkeys(order)):
        if len(chosen) >= max_lines:
            break
        if not fits(sorted([*chosen, number])):
            if count < must:
                return []
            break
        chosen.append(number)
    return sorted(chosen)


def _relevant(lines: Sequence[str], before: Sequence[int], call: Sequence[int], called: str) -> list[int]:
    """The lines further up that give or check a value of the call, or take a lock; the nearest first."""
    values = [name for name in _IDENTIFIER.findall(_hide("\n".join(lines[call[0] - 1:call[-1]])))
              if name not in _KEYWORDS and name != called]
    names = dict.fromkeys(values[:_MAX_VALUES])
    found = []
    for number in before:
        text = _hide(lines[number - 1])
        used = [name for name in _IDENTIFIER.findall(text) if name not in _KEYWORDS]
        if _LOCK.search(text):
            found.append(number)
        elif not any(name in names for name in used):
            continue
        elif _CONDITION.search(text):
            found.append(number)
        elif (sets := re.search(r"(?<![=!<>])=(?!=)", text)) is not None:
            if any(name in names for name in _IDENTIFIER.findall(text[:sets.start()])):
                found.append(number)
                for name in used:
                    if len(names) < _MAX_VALUES:
                        names.setdefault(name)
        elif re.match(r"\s*[A-Za-z_][\w:<>,\s*&]*\s[*&]*[A-Za-z_]\w*\s*(?:\[[^\]]*\]\s*)*;", text):
            found.append(number)
    return found
