"""The functions that prepare the data a reported line uses, with their source.

A function alone often doesn't settle a report: the length comes from a getter, the buffer from an allocator, the
pointer from a lookup that can return null. This finds the calls up to the reported line, orders them by what they
have to do with the values used there, and shows the called functions.

Which function a call leads to comes from the merged code graph, which has the calls a compiler-based tool saw and those
read from the source text. Where several definitions remain, the arguments decide if they can. Otherwise nothing is shown:
the candidates are named, because the wrong function is worse than none. What is left out for size, cut or not resolved
is always said.
"""
from __future__ import annotations

from collections import OrderedDict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import PurePosixPath
import re
import sqlite3
import threading
from typing import Any, NamedTuple

from appsec_review.jobs.job_code_graph_index.call_targets import _closing, _hide, parse_parameters
from appsec_review.reachability.store import short_name
from appsec_review.retrieval.cpg_callers import GraphCallSite, calls_by_line, functions_at, matched_by_object, says_indirect
from appsec_review.retrieval.cpg_index import alternate_cpg_shards
from appsec_review.retrieval.core import RetrievalGap
from appsec_review.review.line_owners import C_FAMILY
from appsec_review.review.source_reads import SourceReads
from appsec_review.review.source_windows import clip_line, never_shown

SUFFIXES = C_FAMILY | {".cs", ".java"}
RELATED = 6                         # calls up to this grade have to do with the values at the line, see ``_Scan``
_USED = 3                           # calls up to this grade give, or are given, a value used at the line itself
_OTHER = 9
_MAX_EDGES = 1_500                  # recorded calls of one function that are read
_MAX_LOOKED_UP = 60                 # calls of one lead that are resolved
_MAX_NAMED = 5                      # names or places that one note spells out; the rest is counted
_MAX_NOTES = 12
_MAX_DEFINITIONS = 24               # of one name, where the graph has no target
_LEAST_BYTES = 400                  # of a function that is cut to fit
_THIN_STATEMENTS = 3                # a function up to this size only hands on what another one does
_SETTER_LINES = 6                   # shown on each side of the line that sets a field
_MAX_SETTERS = 3
_KEPT_FUNCTIONS = 4_096
_KEPT_NAMES = 4_096
_STEPS_BACK = 3                     # assignments that are followed from the reported line
_OTHER_SHARE = 4                    # calls that have nothing to do with the values get at most this part of the room
_MAX_MACRO_FILES = 60               # read to find a macro of a called name
_MAX_ALTERNATIVES = 3               # so many possible targets of one call are all shown, and said to be alternatives
_MAX_OWNERS = 6
_MACRO_LINES = 12
_MACRO_STEPS = 2                    # macros inside macros that are followed
_END_STEPS = 3                      # the destructor of a temporary object and what it hands over to
_STANDARD = re.compile(r"(?:mem(?:cpy|move|set|cmp|chr)|str(?:n?cpy|n?cat|n?cmp|len|chr|rchr|str|tol|toul|tod)|ato[fil]"
                       r"|v?s?n?w?printf|malloc|calloc|realloc|free|assert|u?int(?:8|16|32|64)(?:_t)?|byte|size_t|_mm\d*_\w+)$")

_IDENTIFIER = re.compile(r"[A-Za-z_]\w*")
_CALL = re.compile(r"(~?[A-Za-z_]\w*)\s*(<[^<>;(){}=]*(?:<[^<>;(){}=]*>[^<>;(){}=]*)*>)?\s*\(")
_ASSIGN = re.compile(r"(?<![=!<>+\-*/%&|^])(?:<<|>>|[-+*/%&|^])?=(?!=)")
_PATH = re.compile(r"((?:[A-Za-z_]\w*\s*(?:\[[^\[\]]*\]\s*)*(?:\.|->)\s*)*[A-Za-z_]\w*)\s*((?:\[[^\[\]]*\]\s*)*)$")
_DECLARED = r"(?<![\w.>:])((?:[A-Za-z_]\w*\s*::\s*)*[A-Za-z_]\w*(?:\s*<[^;(){{}}=]*>)?)((?:\s*(?:const\b|[*&]))*)\s*(?<![\w]){}(?!\w)\s*(\[)?(?=[\s=;,){{\[(:])"
_DECLARATION = re.compile(       # the type in front of the first name
    r"\s*(?:(?:const|static|volatile|register|unsigned|signed|struct|enum|class)\s+)*((?:[A-Za-z_]\w*\s*::\s*)*[A-Za-z_]\w*)"
    r"(?:\s*<[^;(){}=]*>)?(?:\s*(?:const\b|[*&]))*\s*(?<=[\s*&>])(?=[A-Za-z_])")
_REPORTS = re.compile(r"\w*assert\w*$|(?:\w*_)?(?:d?warning|d?error|fatal\w*|d?w?printf?|log\w*|verify|trace|msg|message"
                      r"|outputdebugstring\w*)$", re.IGNORECASE)
_DIRECTIVE = re.compile(r"^[ \t]*#(?:\\\n|[^\n])*", re.MULTILINE)
_WORDS = frozenset("""
    if for while switch return sizeof alignof decltype typeof typeid catch new delete throw else do case goto default
    static_cast reinterpret_cast const_cast dynamic_cast const volatile static extern inline auto void bool char short int
    long float double signed unsigned struct class union enum true false nullptr NULL this operator template typename using
    namespace public private protected virtual override final noexcept constexpr defined alignas __attribute__ __declspec
    break continue try and or not in is as out ref var foreach lock null base checked unchecked instanceof synchronized
    """.split())
_HEADERS = frozenset(".h .hh .hpp .hxx .h++ .inl .ipp .tpp .txx".split())
_NO_TYPE = frozenset("return else new delete throw case goto in and or not co_return co_await co_yield".split())
_BUILT_IN = frozenset("void bool char short int long float double signed unsigned auto const static size_t".split())
_LOOPS = re.compile(r"^\s*(?:else\s+)?(for|while|if|switch)\b")


INCOMPLETE = "the recorded calls of the function could not all be read, so functions may be missing here"


class Setup(NamedTuple):
    """Source of one function that the reported code relies on."""

    name: str
    path: str
    sha256: str
    first: int
    last: int                       # the last line shown
    end: int                        # the last line of the function
    called_at: int | None           # the line of the call in the reported function
    how: str                        # how the call was resolved
    why: str                        # what it has to do with the reported line
    lines: tuple[str, ...]          # ``<line>| <text>``, without credentials
    partial: str | None

    @property
    def size(self) -> int:
        return sum(len(text.encode("utf-8", "replace")) + 1 for text in self.lines)

    @property
    def doubt(self) -> str:
        """Why the call may lead elsewhere, in few words; empty when it is as good as certain."""
        if self.how.startswith(("the code graph establishes this call;", "the code graph does not", "an indirect call",
                                "one of ")):
            return self.how
        return "" if self.how.startswith(("the code graph", "through the macro", "a macro", "a method of")) else (
            "the call was found in the source text, not confirmed by a compiler")


class SetupCode(NamedTuple):
    blocks: tuple[Setup, ...] = ()
    gaps: tuple[str, ...] = ()      # what isn't shown, and why


class _Definition(NamedTuple):
    file: Any
    first: int
    last: int
    name: str


@dataclass(slots=True)
class _TextCall:
    name: str
    at: int                         # offset of the name in the text
    line: int
    lines: tuple[int, int]          # of its statement
    receiver: str | None            # ``x`` of ``x->f()`` and ``x.f()``; "" when it is no plain name
    arguments: tuple[str, ...] | None
    qualifier: str = ""
    creates: str | None = None      # the variable that this declares with a constructor
    grade: int = _OTHER
    why: str = "called before the reported line"
    takes: str | None = None        # the value it is given, when that is what relates it to the line
    on_result: bool = False         # called on what another call returns: ``f().name()``
    result_of: int | None = None    # where the name of that other call is in the text


@dataclass(slots=True)
class _Collected:
    """What is shown so far, and what is not."""

    room: int
    max_lines: int
    shown: list[tuple[str, int, int]]
    blocks: list[Setup] = field(default_factory=list)
    over: list[str] = field(default_factory=list)
    cut: list[str] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)
    outside: list[str] = field(default_factory=list)
    other_unresolved: int = 0
    notes: list[str] = field(default_factory=list)
    done: set[tuple[Any, ...]] = field(default_factory=set)
    said: set[tuple[str, str]] = field(default_factory=set)
    looked_up: int = 0
    not_looked_at: int = 0
    other_room: int = 0

    def sees(self, path: str, first: int, last: int) -> bool:
        return any(path == at and (begin == first or begin <= first and last <= end) for at, begin, end in self.shown)

    def gaps(self) -> tuple[str, ...]:
        found = [*self.unresolved[:_MAX_NOTES]]
        if len(self.unresolved) > _MAX_NOTES:
            found.append(f"{len(self.unresolved) - _MAX_NOTES} further calls that use these values are not resolved")
        if self.other_unresolved:
            found.append(f"{self.other_unresolved} other calls before the line are not resolved to one function")
        if self.over:
            found.append(f"left out for size: {_listed(self.over)}")
        found += self.cut
        if self.outside:
            found.append("no function of this name is known in the source snapshot (a library, a macro or generated "
                         f"code): {_listed(self.outside)}")
        if self.not_looked_at:
            found.append(f"{self.not_looked_at} calls that matter less were not looked at")
        return tuple(text[:300] for text in (*found, *self.notes))


def _listed(names: Sequence[str], most: int = _MAX_NAMED) -> str:
    names = list(dict.fromkeys(names))
    return ", ".join(names[:most]) + (f" and {len(names) - most} more" if len(names) > most else "")


def setup_functions(reader: SourceReads) -> "SetupFunctions":
    """The finder that all users of this reader share."""
    return reader.kept.setdefault("setup_functions", SetupFunctions(reader))


class SetupFunctions:
    """Safe to use from several threads."""

    def __init__(self, reader: SourceReads) -> None:
        self.reader = reader
        core = reader.core
        self._core = core if callable(getattr(core, "run_read", None)) and hasattr(core, "indexes") else None
        self._by_name: OrderedDict[str, list[tuple[str, int, int, str]]] = OrderedDict()
        self._recorded: OrderedDict[tuple[Any, ...], tuple[list[GraphCallSite], bool]] = OrderedDict()
        self._macros: dict[str, list[_Definition]] = {}
        self._bases: dict[tuple[str, str], bool] = {}
        self._aliases: dict[str, bool] = {}
        self._lock = threading.Lock()

    def find(self, path: str, line: int, *, max_bytes: int, max_lines: int, last_line: int | None = None,
             related_only: bool = False, shown: Iterable[tuple[str, int, int]] = ()) -> SetupCode:
        """The functions called at or before the line, the ones that matter most for it first.

        ``shown`` are places (path, first and last line) that the reader of the result has already. With
        ``related_only`` calls that have nothing to do with the values at the line are neither shown nor counted.
        """
        if max_bytes <= 0 or PurePosixPath(path).suffix.casefold() not in SUFFIXES:
            return SetupCode()
        file, _problem = self.reader.file(path)
        if file is None or not 1 <= line <= len(file.lines):
            return SetupCode()
        around = self.reader.enclosing(file, line)
        if around is None:
            return SetupCode()
        first, last, name = around
        scan = _Scan(file.lines, first, line, min(last, max(line, last_line or line)), short_name(name or ""))
        found = _Collected(max_bytes, max_lines, [(file.path, first, last), *shown],
                           other_room=max_bytes // _OTHER_SHARE)
        here = _Definition(file, first, last, name or "")
        if related_only:
            scan.calls = [call for call in scan.calls if call.grade <= RELATED]
        scan.calls.sort(key=lambda item: (item.grade, -item.line, item.at))
        near = sum(1 for call in scan.calls if call.grade <= _USED)
        self._follow(here, scan, scan.calls[:near], found)
        self._setters(here, scan, found)            # a field's value is as near to the line as a local variable's
        self._follow(here, scan, scan.calls[near:], found)
        return SetupCode(tuple(found.blocks), found.gaps())

    # -- following calls --------------------------------------------------------------------------------
    def _follow(self, here: _Definition, scan: "_Scan", calls: Sequence[_TextCall], found: _Collected, *,
                called_at: int | None = None, through: str = "") -> None:
        if not calls:
            return
        recorded, whole = self._calls(here, frozenset(call.name for call in scan.calls))
        if not whole and INCOMPLETE not in found.notes:
            found.notes.append(INCOMPLETE)
        resolved: list[tuple[float, _TextCall, _Definition | None, str, list[_Definition]]] = []
        for number, call in enumerate(calls):
            if found.looked_up >= _MAX_LOOKED_UP:
                found.not_looked_at += len(calls) - number
                break
            key = (here.file.path, here.first, call.name, call.receiver, call.qualifier, len(call.arguments or ()))
            if key in found.done and (call.grade == _OTHER or key + (call.line,) in found.done):
                continue
            found.done |= {key, key + (call.line,)}
            found.looked_up += 1
            target, how, candidates = self._resolve(here, scan, call, recorded)
            if target is not None and how.startswith(("the call was read from", "found in")) and (
                    self._is_also_alias(owner := _owner(target))):
                target, how, candidates = None, f"the build decides which type {owner} is", [target]
            later = 0.5 if target is not None and call.takes is not None and (
                how == "a macro" or _only_reads(target, call)) else 0
            resolved.append((call.grade + later, call, target, how, candidates))
        for _grade, call, target, how, candidates in sorted(resolved, key=lambda item: item[0]):
            related = call.grade <= RELATED
            why = call.why if not through else f"called by {through}, which only hands on its result"
            line = called_at or call.line
            if how.startswith("a macro") and call.grade <= _USED and self._show_macro(
                    [target] if target is not None else candidates, found, called_at=line, why=why):
                continue
            if target is None and not (call.grade <= _USED and how.startswith("it can run any of")
                                       and self._show_alternatives(candidates, found, called_at=line, why=why)):
                self._say_unresolved(call, how, candidates, found, through)
            if target is None:
                continue
            if call.on_result and call.grade <= 2:
                self._show_end(target, found, called_at=line)
            if found.sees(target.file.path, target.first, target.last):
                continue
            self._show(target, target.first, target.last, found, called_at=line, how=how, why=why, related=related)
            if not through and related and (inner := self._thin(target)) is not None:
                self._follow(target, inner, inner.calls, found, called_at=call.line, through=short_name(target.name))

    @staticmethod
    def _say_unresolved(call: _TextCall, how: str, candidates: Sequence[_Definition], found: _Collected,
                        through: str) -> None:
        if not candidates:
            if call.grade <= RELATED and call.creates is None and not through and not _STANDARD.match(call.name):
                found.outside.append(call.name)
        elif call.grade > RELATED:
            found.other_unresolved += 1
        elif (call.name, through) not in found.said and not _STANDARD.match(call.name):
            found.said.add((call.name, through))
            places = _listed([f"{item.file.path}:{item.first}" for item in candidates], 3)
            found.unresolved.append(
                f"{call.name} ({f'in {through}' if through else f'line {call.line}'}) is not resolved, {how}: {places}")

    def _show_alternatives(self, candidates: Sequence[_Definition], found: _Collected, *, called_at: int, why: str) -> bool:
        """All functions that an indirect call can run, if they are few and small enough to show every one."""
        if not 1 < len(candidates) <= _MAX_ALTERNATIVES or any(
                item.last - item.first >= found.max_lines for item in candidates) or sum(
                len(text) + 8 for item in candidates for text in item.file.lines[item.first - 1:item.last]) > found.room // 2:
            return False
        for item in candidates:
            if not found.sees(item.file.path, item.first, item.last):
                self._show(item, item.first, item.last, found, called_at=called_at, why=why,
                           how=f"one of {len(candidates)} functions that this indirect call can run")
        return True

    def _show_macro(self, definitions: Sequence[_Definition], found: _Collected, *, called_at: int, why: str) -> bool:
        """Every definition of a macro, as the build decides which one counts, and the function that it leads to."""
        if not self._is_short_macro(definitions):
            return False
        parts = [*definitions]
        functions: list[_Definition] = []
        self._inside_macro(definitions, parts, functions, _MACRO_STEPS)
        for item in parts:
            if found.sees(item.file.path, item.first, item.last):
                continue
            several = sum(1 for other in parts if other.name == item.name)
            self._show(item, item.first, item.last, found, called_at=called_at,
                       why=why if item in definitions else f"used in the macro {definitions[0].name}",
                       how="a macro" if several == 1 else f"one of {several} definitions of this macro; the build decides which")
        for item in functions[:_MAX_ALTERNATIVES]:
            if not found.sees(item.file.path, item.first, item.last):
                self._show(item, item.first, item.last, found, called_at=called_at,
                           why=f"called by the macro {definitions[0].name}",
                           how="found in the source index by name, which nothing else in the index has")
        return True

    @staticmethod
    def _is_short_macro(definitions: Sequence[_Definition]) -> bool:
        return 0 < len(definitions) <= _MAX_ALTERNATIVES and all(
            item.last - item.first < _MACRO_LINES for item in definitions)

    def _inside_macro(self, definitions: Sequence[_Definition], parts: list[_Definition], functions: list[_Definition],
                      steps: int) -> bool:
        """Adds the functions that these macros call, and the macros on the way to them."""
        names = {match.group(1) for item in definitions for match in _CALL.finditer(
            _hide("\n".join(item.file.lines[item.first - 1:item.last]))) if match.group(1) not in _WORDS}
        reached = False
        for name in sorted(names - {item.name for item in parts}):
            if _STANDARD.match(name):
                continue
            if macros := self._macro(name):
                if steps and self._is_short_macro(macros) and self._inside_macro(
                        macros, inner := [*parts, *macros], functions, steps - 1):
                    parts += [item for item in inner if item not in parts]
                    reached = True
                continue
            known = [item for item in self._indexed(name) if _parameters(item) is not None]
            if len(known) == 1 and not _owner(known[0]) and not _in_class(known[0]):
                if known[0] not in functions:
                    functions.append(known[0])
                reached = True
        return reached

    def _indexed(self, name: str) -> list[_Definition]:
        with self._lock:
            places = self._by_name.get(name)
            if places is not None:
                self._by_name.move_to_end(name)
        if places is not None:          # only the places are kept, so that a common name doesn't hold all its files
            files = {path: self.reader.file(path)[0] for path in {place[0] for place in places}}
            if all(file is not None for file in files.values()):
                return [_Definition(files[path], *rest) for path, *rest in places]
        before = self.reader.ran_out()
        found = [_Definition(*item[:3], item[3] or "") for item in self.reader.indexed(name)
                 if short_name(item[3] or "") == short_name(name)]
        if self.reader.ran_out() == before:
            with self._lock:
                self._by_name[name] = [(item.file.path, *item[1:]) for item in found]
                while len(self._by_name) > _KEPT_NAMES:
                    self._by_name.popitem(last=False)
        return found

    def _show_end(self, method: _Definition, found: _Collected, *, called_at: int) -> None:
        """What happens when the temporary object that a method is called on goes away at the end of the statement."""
        owner = _owner(method)
        if not owner:
            return
        files = {item.file.path: item.file for item in (method, *self._indexed(owner))}
        members = [item for file in list(files.values())[:_MAX_ALTERNATIVES] for item in self._members(file, owner)]
        name, seen = f"~{owner}", set()
        for _step in range(_END_STEPS):
            own = [item for item in members if short_name(item.name) == name]
            if len(own) != 1:
                return
            item = own[0]
            if not found.sees(item.file.path, item.first, item.last):
                self._show(item, item.first, item.last, found, called_at=called_at,
                           why=f"runs when the {owner} that the call before it returned goes away, if that is a temporary object",
                           how="a method of the same class as the function called at this line")
            seen.add(name)
            inner = _Scan(item.file.lines, item.first, item.last, item.last, name)
            after = {call.name for call in inner.calls if call.receiver is None and not call.qualifier
                     and call.creates is None and any(short_name(other.name) == call.name for other in members)} - seen
            if inner.statements > _THIN_STATEMENTS or len(after) != 1:
                return
            name = after.pop()

    def _members(self, file: Any, owner: str) -> list[_Definition]:
        """The methods of a class that the file defines, inside the class or outside."""
        text = _hide("\n".join(file.lines))
        body = re.search(rf"\b(?:class|struct)\s+(?:\w+\s+)*{re.escape(owner)}\s*(?:final\s*)?(?::[^;{{}}]*)?\{{", text)
        closing = _closing(text, body.end() - 1) if body is not None else -1
        inside = (text.count("\n", 0, body.start()) + 1, text.count("\n", 0, closing) + 1) if closing > 0 else (0, 0)
        found = []
        for first, last, name in self.reader.functions(file):
            word = short_name(name or "")
            head = " ".join(file.lines[first - 1:first + 1]).split("{", 1)[0]
            if word.lstrip("~") == owner and re.search(rf"~\s*{re.escape(owner)}\s*\(", head):
                word = f"~{owner}"
            item = _Definition(file, first, last, f"{owner}::{word}")
            if inside[0] <= first <= last <= inside[1] or f"{owner}::{word}" in re.sub(r"\s|<[^<>]*>", "", head):
                found.append(item)
        return found

    def _thin(self, target: _Definition) -> "_Scan | None":
        """The calls of a function that does little itself."""
        if target.last - target.first > 24:
            return None
        scan = _Scan(target.file.lines, target.first, target.last, target.last, short_name(target.name))
        if scan.statements > _THIN_STATEMENTS:
            return None
        for call in scan.calls:
            call.grade = 1
        return scan

    def _show(self, target: _Definition, first: int, end: int, found: _Collected, *, called_at: int | None, how: str,
              why: str, related: bool = True, partial: str | None = None) -> None:
        last = min(end, first + found.max_lines - 1)
        texts = [f"{number}| {clip_line(text)}" for number, text in
                 enumerate(self.reader._whole(target.file, first, last), first)]
        sizes = [len(text.encode("utf-8", "replace")) + 1 for text in texts]
        place = f"{_shown_name(target) or 'a function'} {target.file.path}:{first}-{end}"
        if sum(sizes) > (found.room if related else min(found.room, found.other_room)):
            if not related or found.room < _LEAST_BYTES:
                found.over.append(place)
                return
            used = keep = 0
            while used + sizes[keep] <= found.room:
                used += sizes[keep]
                keep += 1
            if keep < 3:
                found.over.append(place)
                return
            texts, sizes, last = texts[:keep], sizes[:keep], first + keep - 1
        if last < end:
            partial = f"lines {first}-{last} of {first}-{end}"
            found.cut.append(f"{place} is shown only up to line {last}")
        found.room -= sum(sizes)
        if not related:
            found.other_room -= sum(sizes)
        found.over = [other for other in found.over if other != place]
        found.shown.append((target.file.path, first, last))
        found.blocks.append(Setup(_shown_name(target), target.file.path, target.file.sha256, first, last, end, called_at, how,
                                  why, tuple(texts), partial))

    # -- fields of the object ---------------------------------------------------------------------------
    def _setters(self, here: _Definition, scan: "_Scan", found: _Collected) -> None:
        """Where methods of the same class in the same file set a field that the reported line reads."""
        owner = _owner(here)
        if not owner:
            return
        setters: dict[int, tuple[_Definition, int, list[str]]] = {}
        methods = [(item, _hide("\n".join(here.file.lines[item.first - 1:item.last]))) for item in (
            _Definition(here.file, first, last, called or "") for first, last, called in self.reader.functions(here.file))
            if item.first != here.first and _owner(item) == owner] if scan.fields else []
        for name in scan.fields:
            write = re.compile(rf"(?:(?<![\w.>])|(?<=this->)){re.escape(name)}\s*(?:\[[^\]]*\]\s*)?(?:[-+*/|&^]|<<|>>)?=(?!=)"
                               rf"|&\s*(?:this->)?{re.escape(name)}\b(?!\s*(?:\[|\.|->))")
            for item, text in methods:
                if (match := write.search(text)) is not None and not _declares(text, name):
                    setters.setdefault(item.first, (item, item.first + text.count("\n", 0, match.start()), []))[2].append(name)
        # A constructor mostly clears a field; what gives it its value is elsewhere
        order = sorted(setters.values(), key=lambda it: (short_name(it[0].name).lstrip("~") == owner, -len(it[2]), it[0].first))
        for target, line, names in order[:_MAX_SETTERS]:
            if found.sees(here.file.path, line, line):
                continue
            short = target.last - target.first < 2 * _SETTER_LINES + 6
            first = target.first if short else max(target.first, line - _SETTER_LINES)
            end = target.last if short else min(target.last, line + _SETTER_LINES)
            self._show(target, first, end, found, called_at=None, how="a method of the same class in this file",
                       why=f"sets {_listed(names)}, which the reported line reads",
                       partial=None if short else f"lines {first}-{end} of {target.first}-{target.last}")
        if len(order) > _MAX_SETTERS:
            found.notes.append("the fields at the line are also set in "
                               f"{_listed([short_name(item.name) for item, _line, _names in order[_MAX_SETTERS:]])}")

    # -- resolving --------------------------------------------------------------------------------------
    def _calls(self, here: _Definition, names: frozenset[str]) -> tuple[list[GraphCallSite], bool]:
        key = (here.file.path, here.file.sha256, here.first, here.last, names)
        with self._lock:
            if key in self._recorded:
                self._recorded.move_to_end(key)
                return self._recorded[key]
        if self._core is None or not alternate_cpg_shards(self._core):
            return [], True
        try:
            found = self._core.run_read(f"{__name__}:recorded_calls_by_line", *key)
        except RetrievalGap as gap:
            if getattr(gap, "outcome", "overrun") != "overrun":    # stopped: that says nothing about the code
                raise
            return [], False
        if found[1]:
            with self._lock:
                self._recorded[key] = found
                while len(self._recorded) > _KEPT_FUNCTIONS:
                    self._recorded.popitem(last=False)
        return found

    def _resolve(self, here: _Definition, scan: "_Scan", call: _TextCall, recorded: Sequence[GraphCallSite]
                 ) -> tuple[_Definition | None, str, list[_Definition]]:
        """The one function the call leads to and how that is known, or why it isn't known and the candidates."""
        sites = [site for site in recorded if short_name(site.name) == call.name and not never_shown(site.path)]
        on_line = [site for site in sites if site.at == call.line]
        sites = on_line or [site for site in sites if call.lines[0] <= site.at <= call.lines[1]]
        if sites and any(other.name == call.name and other.line == call.line and other.receiver != call.receiver
                         for other in scan.every):
            kind = self._object_type(here, scan, call, recorded)
            sites = [site for site in sites if self._is_for(site, call, kind)]
            if not sites:
                return self._by_text(here, scan, call, recorded)
        if not sites:
            return self._through_macro(scan, call, recorded) or self._by_text_or_macro(here, scan, call, recorded)
        known: dict[tuple[str, int], tuple[_Definition, GraphCallSite]] = {}
        bodiless: list[GraphCallSite] = []
        for site in sites:
            definition = self._definition(site)
            if definition is None:
                bodiless.append(site)
                continue
            at = (definition.file.path, definition.first)
            if at not in known or site.rank < known[at][1].rank:
                known[at] = definition, site
        candidates = [item for item, _site in known.values()]
        if not candidates:
            return self._by_text(here, scan, call, recorded) if bodiless else (None, "", [])
        certain = [(item, site) for item, site in known.values() if site.rank == 0]
        if len(certain) == 1:
            return certain[0][0], "the code graph establishes this call", []
        if any(says_indirect(site.reason) for _item, site in known.values()):
            if len(candidates) > 1:
                return None, f"it can run any of {len(candidates)} known functions", candidates
            owners = {_owner(item) for item in candidates}
            if any(_class_of(site.name) not in owners and not self._is_abstract(site) for site in bodiless):
                return None, "it can also run functions without a known body", candidates
        chosen = candidates[0] if len(candidates) == 1 else _by_arguments(candidates, call, scan)
        if chosen is None:
            return (self._derived(candidates, call, scan)
                    or (None, f"{len(candidates)} definitions fit", candidates))
        site = next(site for item, site in known.values() if item is chosen)
        if site.rank >= 3:
            found = self._by_text(here, scan, call, recorded)
            return found if found[0] is not None else (None, "only its name is known", candidates)
        how = site.reason or "the code graph establishes this call"
        return chosen, how if len(candidates) == 1 else f"{how}; the arguments decided between {len(candidates)} definitions", []

    def _object_type(self, here: _Definition, scan: "_Scan", call: _TextCall, recorded: Sequence[GraphCallSite]
                     ) -> tuple[str, int] | None:
        """The type of what the call is made on: a variable's declared type, or what the call before it returns."""
        points = scan.text[:call.at].rstrip().endswith("->")
        if call.receiver:
            kind = scan.type_of(call.receiver)
            return None if points and kind is not None and not kind[1] else kind    # the class has its own ``->``
        inner = next((other for other in scan.every if other.at == call.result_of), None)
        target = self._resolve(here, scan, inner, recorded)[0] if inner is not None else None
        head = _head(target) if target is not None else None
        if head is None or target is None:
            return None
        before = head[0][:head[1]].rstrip().removesuffix(short_name(target.name)).rstrip()
        kind = _type(re.sub(r"(?:\w+\s*(?:<[^<>]*>)?\s*::\s*)+$", "", before))
        return None if kind is None or points != bool(kind[1]) else kind

    def _is_for(self, site: GraphCallSite, call: _TextCall, kind: tuple[str, int] | None) -> bool:
        """Whether a recorded call can be this one, when its line calls the same name on different objects."""
        on_object = matched_by_object(site.reason)
        if on_object is not None and on_object is not (call.receiver not in (None, "this")):
            return False
        owner = _class_of(site.name)
        return kind is None or not owner or owner == kind[0] or self._derives(owner, kind[0]) or self._derives(kind[0], owner)

    def _through_macro(self, scan: "_Scan", call: _TextCall, recorded: Sequence[GraphCallSite]
                       ) -> tuple[_Definition | None, str, list[_Definition]] | None:
        """What a macro leads to: a compiler saw one more call on its line than the text shows."""
        if call.receiver is not None or call.qualifier or call.creates is not None:
            return None
        written = {other.name for other in scan.calls if other.line == call.line}
        more = [site for site in recorded if site.at == call.line and site.rank <= 1 and "operator" not in site.name
                and short_name(site.name) not in written and not never_shown(site.path)]
        if not more or not (macros := self._macro(call.name)):
            return None
        found = {(item.file.path, item.first): item for site in more if (item := self._definition(site)) is not None}
        alone = all(other is call or any(site.at == call.line and short_name(site.name) == other.name for site in recorded)
                    for other in scan.calls if other.line == call.line)
        if len(found) == 1 and alone:
            return next(iter(found.values())), f"through the macro {call.name}, as the code graph shows", []
        return (macros[0], "a macro", []) if len(macros) == 1 else (None, "a macro with several definitions", macros)

    def _by_text_or_macro(self, here: _Definition, scan: "_Scan", call: _TextCall, recorded: Sequence[GraphCallSite]
                          ) -> tuple[_Definition | None, str, list[_Definition]]:
        found = self._by_text(here, scan, call, recorded)
        if (found[0] is not None or call.grade > RELATED or call.receiver is not None or call.qualifier
                or call.creates is not None or _STANDARD.match(call.name) or not (macros := self._macro(call.name))):
            return found
        return (macros[0], "a macro", []) if len(macros) == 1 else (None, "a macro with several definitions", macros)

    def _macro(self, name: str) -> list[_Definition]:
        """The ``#define`` lines of a name in the headers that have it."""
        if name in self._macros:
            return self._macros[name]
        before = self.reader.ran_out()
        define = re.compile(rf"^\s*#\s*define\s+{re.escape(name)}\b")
        found = []
        paths = sorted(path for path in self.reader.naming(f"define {name}")[0]
                       if PurePosixPath(path).suffix.casefold() in _HEADERS and not never_shown(path))
        for path in paths[:_MAX_MACRO_FILES]:
            file, _problem = self.reader.file(path)
            for number, text in enumerate(file.lines if file is not None else (), 1):
                if name in text and define.match(text):
                    last = number
                    while last < len(file.lines) and file.lines[last - 1].rstrip().endswith("\\"):
                        last += 1
                    found.append(_Definition(file, number, last, name))
        if self.reader.ran_out() == before:
            self._macros[name] = found
        return found

    def _definition(self, site: GraphCallSite) -> _Definition | None:
        """The function with a body at the target of a recorded call."""
        file, _problem = self.reader.file(site.path)
        if file is None or file.sha256 != site.sha256 or not 1 <= site.start <= len(file.lines):
            return None
        word = short_name(site.name)
        for first, last, name in self.reader.functions(file):
            if first <= site.start <= last and short_name(name or "") == word:
                return _Definition(file, first, last, _better(site.name, name))
        if site.end > site.start and "{" in "".join(file.lines[site.start - 1:site.end]):
            return _Definition(file, site.start, min(site.end, len(file.lines)), site.name)
        return None

    def _derived(self, candidates: Sequence[_Definition], call: _TextCall, scan: "_Scan"
                 ) -> tuple[_Definition | None, str, list[_Definition]] | None:
        """The definitions in classes that say they derive from the declared type of the object."""
        kind = scan.type_of(call.receiver) if call.receiver else None
        owners = {_owner(item) for item in candidates} - {""}
        if kind is None or kind[0] in owners or len(owners) > _MAX_OWNERS:
            return None
        derived = {owner for owner in owners if self._derives(owner, kind[0])}
        fits = [item for item in candidates if _owner(item) in derived and _fits(item, call)]
        if len(fits) == 1:
            return fits[0], "an indirect call; one function is known that it can run, and there can be others", []
        return (None, f"it can run any of {len(fits)} known functions", fits) if fits else None

    def _derives(self, owner: str, base: str) -> bool:
        if (owner, base) not in self._bases:
            before = self.reader.ran_out()
            says = re.compile(rf"\b(?:class|struct)\s+(?:\w+\s+)*{re.escape(owner)}\s*(?:final\s*)?:"
                              rf"(?!:)[^;{{}}]*\b{re.escape(base)}\b")
            found = self._declaring_says(owner, says)
            if self.reader.ran_out() != before:
                return found
            self._bases[owner, base] = found
        return self._bases[owner, base]

    def _declaring_says(self, name: str, says: re.Pattern[str]) -> bool:
        """Whether a file that declares this class has such a text."""
        paths = sorted({path for word in ("class", "struct") for path in self.reader.naming(f"{word} {name}")[0]})
        files = [self.reader.file(path)[0] for path in paths[:_MAX_ALTERNATIVES * 4] if not never_shown(path)]
        return any(says.search(_hide("\n".join(file.lines))) for file in files if file is not None)

    def _is_also_alias(self, name: str) -> bool:
        """Whether a class name is, in another build, only another name for a different type."""
        if not name:
            return False
        if name not in self._aliases:
            before = self.reader.ran_out()
            word = re.escape(name)
            found = self._declaring_says(name, re.compile(
                rf"\btypedef\s+(?!(?:struct\s+|class\s+)?{word}\b)[^;{{}}]*[\s*&>]{word}\s*;|\busing\s+{word}\s*="))
            if self.reader.ran_out() != before:
                return found
            self._aliases[name] = found
        return self._aliases[name]

    def _is_abstract(self, site: GraphCallSite) -> bool:
        """Whether the target is only declared for derived classes: ``virtual void f() = 0;``."""
        file, _problem = self.reader.file(site.path)
        text = "\n".join(file.lines[site.start - 1:max(site.start + 3, site.end)]) if file is not None else ""
        return re.search(r"\)[^;{]*=\s*0\s*;", text.split(";", 1)[0] + ";") is not None or (
            PurePosixPath(site.path).suffix.casefold() not in C_FAMILY)

    def _is_shared(self, item: _Definition, call: _TextCall, scan: "_Scan") -> bool:
        """Whether the only function with this name is one that another file can call with these arguments."""
        parameters = _parameters(item)
        if parameters is None or call.arguments is None or len(call.arguments) != len(parameters) or self._macro(call.name):
            return False
        head = _head(item)
        if head is None or re.search(r"\bstatic\b", head[0][:head[1]]) and (
                PurePosixPath(item.file.path).suffix.casefold() not in _HEADERS):
            return False
        given = [scan.argument_type(text) for text in call.arguments]
        return not any(kind is not None and _same_type(kind, parameter) is False
                       for kind, parameter in zip(given, parameters))

    def _by_text(self, here: _Definition, scan: "_Scan", call: _TextCall, recorded: Sequence[GraphCallSite]
                 ) -> tuple[_Definition | None, str, list[_Definition]]:
        """The same from the definitions in the index, for a call that the graph has no target for."""
        if call.qualifier:
            owner, how = short_name(call.qualifier), "its qualified name"
        elif call.receiver is not None:
            kind = self._object_type(here, scan, call, recorded)
            owner, how = kind[0] if kind is not None else "", "name and the declared type of the object it is called on"
        else:
            owner, how = _owner(here), "name within the caller's class"
        # The index has a method by its own name, by that of its class and its own, or by both
        known = {(item.file.path, item.first): item for name in (call.name, f"{owner}::{call.name}" if owner else "")
                 if name for item in self._indexed(name)}
        found = [known[at] for at in sorted(known) if _parameters(known[at]) is not None]
        if not found or len(found) > _MAX_DEFINITIONS:
            return None, "the name is common", found
        if call.receiver is not None and not owner:
            return None, "the type of the object is not known here", found
        own = [item for item in found if owner and _owner(item) == owner]
        if not own and not call.qualifier and call.receiver is None:
            free = [item for item in found if not _owner(item) and not _in_class(item)]
            own, how = [item for item in free if item.file.path == here.file.path], "name within the caller's file"
            if not own and len(found) == len(free) == 1 and self._is_shared(free[0], call, scan):
                own, how = free, "name, which nothing else in the index has"
        if not own:
            return self._derived(found, call, scan) or (None, "no definition fits the object or the scope", found)
        chosen = own[0] if len(own) == 1 else _by_arguments(own, call, scan)
        if chosen is None or not _fits(chosen, call):
            return None, f"{len(own)} definitions fit" if len(own) > 1 else "the number of arguments does not fit", own
        return chosen, f"found in the source index by {how}, not in the code graph", []


def recorded_calls_by_line(core: Any, path: str, sha256: str, first: int, last: int, names: frozenset[str]
                           ) -> tuple[list[GraphCallSite], bool]:
    """The calls in these lines that the merged code graph has, and whether these are all. Runs where the connections are."""
    found: list[GraphCallSite] = []
    whole = True
    deadline = core.clock() + core.limits.timeout_ms / 1000
    for shard in alternate_cpg_shards(core):
        try:
            database = core._database(shard, deadline)
            database.set_progress_handler(lambda: int(core.clock() > deadline), 10_000)
            try:
                here = [item.identity for item in functions_at(database, path, sha256, first, last)]
                if here:
                    some, complete = calls_by_line(database, here, names, _MAX_EDGES)
                    found += some
                    whole &= complete
            finally:
                database.set_progress_handler(None, 0)
        except sqlite3.OperationalError as error:
            if "interrupted" not in str(error).lower():             # only its time limit ends a lookup that way
                raise
            whole = False
        except RetrievalGap:
            whole = False
    return found, whole


# -- definitions ---------------------------------------------------------------------------------------


def _shown_name(item: _Definition) -> str:
    word = short_name(item.name)
    owner = _owner(item) if "::" in item.name else ""
    return f"{owner}::{word}" if owner and owner.isidentifier() and not owner.startswith("_") else word


def _better(graph: str, text: str | None) -> str:
    return text if text and "::" in text or "::" not in graph and text else graph


def _head(item: _Definition) -> tuple[str, int] | None:
    """The text of the definition and where its parameter list opens."""
    text = _DIRECTIVE.sub("", _hide("\n".join(item.file.lines[item.first - 1:item.last])))
    word = short_name(item.name)
    for match in re.finditer(rf"(?<![\w~]){re.escape(word)}\s*\(", text):
        return text, match.end() - 1
    return None


def _parameters(item: _Definition) -> tuple[str, ...] | None:
    head = _head(item)
    if head is None:
        return None
    text, opening = head
    closing = _closing(text, opening)
    return tuple(_split(text[opening + 1:closing])) if closing > 0 else None


def _split(text: str) -> list[str]:
    """The parts of an argument or parameter list."""
    parts, depth, angle, start = [], 0, 0, 0
    for at, mark in enumerate(text):
        if mark in "([{":
            depth += 1
        elif mark in ")]}":
            depth -= 1
        elif mark == "<" and depth == 0 and re.match(r"<[\w\s:*&,<>]*>", text[at:]):
            angle += 1
        elif mark == ">" and angle and text[at - 1] != "-":
            angle -= 1
        elif mark == "," and depth == 0 and angle == 0:
            parts.append(text[start:at].strip())
            start = at + 1
    parts.append(text[start:].strip())
    return [] if parts in ([""], ["void"]) else parts


def _owner(item: _Definition) -> str:
    """The class that the definition names: ``A`` of ``A::f``."""
    word = short_name(item.name)
    head = _head(item)
    if head is not None:
        before = head[0][:head[1]].rstrip()[:-len(word)].rstrip()
        if before.endswith("::"):
            before = re.sub(r"<[^<>]*>\s*$", "", before[:-2].rstrip())
            return found[-1] if (found := _IDENTIFIER.findall(before)) else ""
    return _class_of(item.name)


def _class_of(name: str) -> str:
    parts = re.sub(r"<[^<>]*>", "", name.split("(", 1)[0]).split("::")
    return parts[-2].strip() if len(parts) > 1 else ""


def _in_class(item: _Definition) -> bool:
    """Whether the definition is inside something else, as methods in a class body are: judged by its indentation."""
    return item.file.lines[item.first - 1][:1] in (" ", "\t")


def _fits(item: _Definition, call: _TextCall) -> bool:
    parameters = _parameters(item)
    if parameters is None or call.arguments is None:
        return True
    least, most = parse_parameters(", ".join(parameters))
    return len(call.arguments) <= most      # a default value may be written only where the function is declared


def _only_reads(item: _Definition, call: _TextCall) -> bool:
    """Whether the function cannot change the value it takes: it gets a copy or something constant."""
    parameters = _parameters(item)
    if parameters is None or call.takes is None:
        return False
    at = [number for number, text in enumerate(call.arguments or ()) if call.takes in _values(text)]
    if not at:
        return _reads_only(item)        # called on the value
    for number in at:
        text = parameters[number].split("=", 1)[0] if number < len(parameters) else "..."
        constant = re.match(r"\s*(?:const\b|[\w:]+\s+const\b)", text) is not None
        if "..." in text or len(re.findall(r"[*&\[]", text)) > (1 if constant else 0):
            return False
    return True


def _by_arguments(candidates: Sequence[_Definition], call: _TextCall, scan: "_Scan") -> _Definition | None:
    """The one definition that the call can mean, going by the number and the types of its arguments."""
    left = _without_twins([item for item in candidates if _fits(item, call)])
    if len(left) < 2:
        return left[0] if left else None
    if call.arguments is None:
        return None
    given = [scan.argument_type(text) for text in call.arguments]
    scores = []
    for item in left:
        parameters = _parameters(item)
        if parameters is None:
            return None
        least, _most = parse_parameters(", ".join(parameters))
        same = [None if kind is None else _same_type(kind, parameter) for kind, parameter in zip(given, parameters)]
        scores.append((item, len(given) >= least, same))
    exact = [item for item, enough, same in scores if enough and all(one is True for one in same)]
    if given and len(exact) == 1:
        return exact[0]
    # An argument of a known type that one definition takes as it is and every other one would have to convert
    best = [item for item, enough, same in scores if enough and False not in same and any(one is True for one in same)]
    others_differ = all(False in same for item, _enough, same in scores if item not in best)
    if len(best) == 1 and others_differ:
        return best[0]
    enough = [item for item, fits, _same in scores if fits]
    return enough[0] if not given and len(enough) == 1 else None


def _without_twins(candidates: Sequence[_Definition]) -> list[_Definition]:
    """One of several definitions with the same text, such as a method and its ``const`` version."""
    kept: dict[str, _Definition] = {}
    for item in candidates:
        head = _head(item)
        text = head[0][head[1]:] if head is not None else f"{item.file.path}:{item.first}"
        key = _owner(item) + re.sub(r"\bconst\b|\s", "", text)
        other = kept.get(key)
        if other is None or _reads_only(other) and not _reads_only(item):
            kept[key] = item
    return list(kept.values())


def _reads_only(item: _Definition) -> bool:
    head = _head(item)
    return head is not None and re.match(r"\s*const\b", head[0][_closing(*head) + 1:]) is not None


def _type(text: str) -> tuple[str, int] | None:
    """The last name of a type and how many pointers deep it is."""
    pointers = text.count("*")
    bare = re.sub(r"<[^<>]*(?:<[^<>]*>[^<>]*)*>|[*&]|\b(?:const|volatile|struct|class|enum|static|register|restrict)\b", " ", text)
    names = _IDENTIFIER.findall(bare)
    if not names:
        return None
    built_in = [name for name in names if name in _BUILT_IN and name != "auto"]
    return (" ".join(sorted(built_in)), pointers) if built_in else (names[-1], pointers)


def _same_type(given: tuple[str, int], parameter: str) -> bool | None:
    """Whether a parameter takes a value of this type as it is. ``None``: not known."""
    declaration = parameter.split("=", 1)[0].strip()
    array = declaration.count("[")
    declaration = declaration.split("[", 1)[0].strip()
    names = _IDENTIFIER.findall(re.sub(r"<[^<>]*>", " ", declaration))
    known = [name for name in names if name not in ("const", "volatile", "struct", "class", "enum")]
    if len(known) > 1 and known[-1] not in _BUILT_IN:               # the last name is that of the parameter
        declaration = declaration[:declaration.rfind(known[-1])]
    kind = _type(declaration)
    if kind is None:
        return None
    return (kind[0], kind[1] + array) == given


# -- the text of the reported function -------------------------------------------------------------------


class _Scan:
    """The calls in a function up to the end of the reported statement, graded by what they have to do with it.

    0 gives a value used at the line, 1 is called at the line, 2 gives a value that such a value is made of,
    3 takes a value used at the line, 4 and 5 the same one step farther, 6 creates such a value, 9 none of these.
    """

    def __init__(self, lines: Sequence[str], first: int, line: int, last: int, own_name: str) -> None:
        end = min(len(lines), last + 12)
        raw = "\n".join(lines[first - 1:end])
        text = _DIRECTIVE.sub(lambda match: re.sub(r"[^\n]", " ", match.group()), _hide(raw))
        self._starts = [0]
        for match in re.finditer("\n", text):
            self._starts.append(match.end())
        self.first, self.text = first, text
        self.calls: list[_TextCall] = []
        self.fields: list[str] = []
        begin = text.find("{")
        self._body = begin + 1 if 0 <= begin else len(text)
        parts = self._split_statements(line, last)
        self.statements = sum(1 for start, stop in parts if text[start:stop].strip())
        by_part = [(start, stop, self._calls_in(start, stop, own_name)) for start, stop in parts]
        self._grade(by_part, line, last)
        for _start, _stop, calls in by_part:
            self.calls += calls
        self.every = tuple(self.calls)
        self._types: dict[str, tuple[str, int] | None] = {}

    def _line(self, at: int) -> int:
        low, high = 0, len(self._starts)
        while high - low > 1:
            middle = (low + high) // 2
            low, high = (middle, high) if self._starts[middle] <= at else (low, middle)
        return self.first + low

    def _split_statements(self, line: int, last: int) -> list[tuple[int, int]]:
        """The statements that begin at or before the line."""
        found = []
        depth, start = 0, self._body
        stop_at = self._starts[last - self.first + 1] if last - self.first + 1 < len(self._starts) else len(self.text)
        for match in re.finditer(r"[(){};\[\]]", self.text[self._body:]):
            at, mark = self._body + match.start(), match.group()
            if mark in "([":
                depth += 1
            elif mark in ")]":
                depth = max(0, depth - 1)
            elif depth == 0:
                found.append((start, at))
                start = at + 1
                if at >= stop_at - 1:
                    break
        else:
            found.append((start, len(self.text)))
        return [(begin, end) for begin, end in found
                if self.text[begin:end].strip()
                and self._line(begin + len(self.text[begin:end]) - len(self.text[begin:end].lstrip())) <= max(line, last)]

    def _calls_in(self, start: int, stop: int, own_name: str) -> list[_TextCall]:
        text = self.text[start:stop]
        lead = len(text) - len(text.lstrip())
        lines = self._line(start + lead), self._line(max(start, stop - 1))
        found = []
        for match in _CALL.finditer(text):
            name = match.group(1)
            if name in _WORDS or name == own_name and not text[:match.start()].strip():
                continue
            closing = _closing(text, match.end() - 1)
            arguments = tuple(_split(text[match.end():closing])) if closing > 0 else None
            before = text[:match.start()].rstrip()
            call = _TextCall(name, start + match.start(), self._line(start + match.start()), lines, None, arguments)
            if before.endswith(("->", ".")) and not before.endswith("..."):
                path = _PATH.search(before[:-2] if before.endswith("->") else before[:-1])
                behind = path is None or before[:path.start()].rstrip().endswith((")", "]", ".", "->", "::"))
                call.on_result = before.endswith(".") and before[:-1].rstrip().endswith(")")
                call.receiver = "" if behind else re.sub(r"\s", "", path.group(1) + path.group(2))
                if (inner := _called_before(before.removesuffix("->").removesuffix(".").rstrip())) is not None:
                    call.result_of = start + inner
            elif before.endswith("::"):
                owner = re.search(r"([A-Za-z_]\w*)\s*(?:<[^<>]*>)?\s*::$", before)
                call.qualifier = owner.group(1) if owner else ""
            elif (kind := re.search(r"([A-Za-z_]\w*)\s*(?:<[^;(){}]*>)?([\s*&]*)$", before)) and (
                    kind.group(1) not in _NO_TYPE and kind.group(1) not in _WORDS - _BUILT_IN
                    and not before.endswith(("&&", "||"))) and re.fullmatch(
                    r"\s*(?:(?:const|static|constexpr)\s+)*[\w:\s]*(?:<[^;(){}]*>)?[\s*&]*", before):
                call.name, call.creates = kind.group(1), name       # ``Type name( arguments );``
                if call.name in _BUILT_IN or kind.group(2).strip():
                    continue
            found.append(call)
        return found

    def _grade(self, parts: Sequence[tuple[int, int, list[_TextCall]]], line: int, last: int) -> None:
        wanted: dict[str, int] = {}
        reported = [part for part in parts if self._line(part[1] - 1) >= line] or list(parts[-1:])
        for start, stop, calls in reported:
            text = self.text[start:stop]
            skip = self._only_written(text)
            for name in _values(text):
                if name != skip:
                    wanted.setdefault(name, 0)
            for call in calls:
                call.grade, call.why = 1, "called at the reported line"
        self._find_fields(reported)
        for start, stop, calls in reversed(parts):
            text = self.text[start:stop]
            if (start, stop, calls) in reported:
                self._inputs_of_loop(text, wanted, calls)
                continue
            for match in _ASSIGN.finditer(text):
                path = _PATH.search(text[:match.start()].rstrip())
                target = _IDENTIFIER.match(path.group(1)).group() if path is not None else None
                if target not in wanted or wanted[target] >= _STEPS_BACK:
                    continue
                depth = wanted[target]
                stop_at = text.find(";", match.end())
                value = text[match.end():stop_at if stop_at > 0 else len(text)]
                for call in calls:
                    if match.end() <= call.at - start < match.end() + len(value):
                        self._raise(call, (0, 2, 4)[min(depth, 2)], f"gives {target}, {_used(depth, line)}")
                for name in _values(value):
                    wanted.setdefault(name, depth + 1)
            for call in calls:
                if call.creates is not None:
                    if call.creates in wanted:
                        self._raise(call, 6, f"creates {call.creates}, {_used(wanted[call.creates], line)}")
                        for text_ in call.arguments or ():
                            for name in _values(text_):
                                wanted.setdefault(name, wanted[call.creates] + 1)
                    continue
                takes = [name for text_ in call.arguments or () for name in _values(text_) if name in wanted]
                if call.receiver and (base := _IDENTIFIER.match(call.receiver)) and base.group() in wanted:
                    takes.append(base.group())
                if takes:
                    name = min(takes, key=lambda item: wanted[item])
                    if wanted[name] < _STEPS_BACK:
                        self._raise(call, 3 if wanted[name] == 0 else 5, f"takes {name}, {_used(wanted[name], line)}", name)
                    if wanted[name] == 0:           # what it is given decides what it does to the value
                        for text_ in call.arguments or ():
                            for other in _values(text_):
                                wanted.setdefault(other, 1)
            self._inputs_of_loop(text, wanted, calls)

    def _inputs_of_loop(self, text: str, wanted: dict[str, int], calls: Sequence[_TextCall]) -> None:
        """The bounds of a loop and the sides of a comparison belong to the values in it."""
        if _LOOPS.match(text) is None:
            return
        names = _values(text)
        near = min((wanted[name] for name in names if name in wanted), default=None)
        if near is None or near >= _STEPS_BACK:
            return
        for name in names:
            wanted.setdefault(name, near + 1)
        for call in calls:
            self._raise(call, 3 if near == 0 else 5, "called in the condition on these values")

    @staticmethod
    def _raise(call: _TextCall, grade: int, why: str, takes: str | None = None) -> None:
        if grade < call.grade and not (takes and _REPORTS.match(call.name)):
            call.grade, call.why, call.takes = grade, why, takes

    def _only_written(self, text: str) -> str | None:
        """The plain variable that the reported statement only sets."""
        match = _ASSIGN.search(text)
        if match is None or match.group() != "=":
            return None
        path = _PATH.search(text[:match.start()].rstrip())
        if path is None or path.group(2) or not path.group(1).isidentifier():
            return None
        before = text[:match.start()].rstrip()[:path.start()].strip()
        return path.group(1) if not before or before[-1] not in "*(" or re.search(r"\w\s*\*$", before) else None

    def _find_fields(self, reported: Sequence[tuple[int, int, list[_TextCall]]]) -> None:
        """Names at the line that the function neither declares nor sets: fields, if its class has any."""
        head = self.text[:self._body]
        for start, stop, _calls in reported:
            text = self.text[start:stop]
            skip = self._only_written(text)
            for name in _values(text):
                if name == skip or name in self.fields or name.isupper():
                    continue
                before = self.text[:stop]
                this = re.search(rf"\bthis\s*->\s*{re.escape(name)}\b", text) is not None
                if this or (re.search(rf"(?<!\w){re.escape(name)}(?!\w)", head) is None
                            and not _declares(before[self._body:], name)):
                    self.fields.append(name)

    # -- types ------------------------------------------------------------------------------------------
    def type_of(self, path: str) -> tuple[str, int] | None:
        """The declared type of a plain variable or parameter, if the text has one declaration of it."""
        if not path.isidentifier():
            return None
        if path not in self._types:
            found = set()
            for match in re.finditer(_DECLARED.format(re.escape(path)), self.text):
                name = re.sub(r"<.*", "", match.group(1), flags=re.DOTALL).strip()
                if name in _NO_TYPE or name in _WORDS - _BUILT_IN or name == "auto":
                    continue
                kind = _type(match.group(1) + match.group(2))
                if kind is not None:
                    found.add((kind[0], kind[1] + bool(match.group(3))))
            self._types[path] = found.pop() if len(found) == 1 else None
        return self._types[path]

    def argument_type(self, text: str) -> tuple[str, int] | None:
        text = text.strip()
        if text.startswith('"'):
            return "char", 1
        if re.fullmatch(r"[-+]?\d+|[-+]?0[xX][0-9a-fA-F]+", text):
            return "int", 0
        if re.fullmatch(r"[-+]?(?:\d+\.\d*|\.\d+)[fF]", text):
            return "float", 0
        if text in ("true", "false"):
            return "bool", 0
        if re.search(r"(?:\.|->)\s*c_str\s*\(\s*\)$", text):
            return "char", 1
        taken = text.startswith("&")
        kind = self.type_of(text.lstrip("& ") if taken else text)
        return None if kind is None else (kind[0], kind[1] + taken)


def _called_before(text: str) -> int | None:
    """Where the name of the call is that this text ends with: ``f`` of ``x = f( a, b )``."""
    if not text.endswith(")"):
        return None
    depth = 0
    for at in range(len(text) - 1, -1, -1):
        depth += (text[at] == ")") - (text[at] == "(")
        if depth == 0:
            name = re.search(r"[A-Za-z_]\w*\s*$", text[:at])
            return name.start() if name is not None else None
    return None


def _declares(text: str, name: str) -> bool:
    """Whether the text declares a variable of this name, alone or in a list such as ``int i, *name;``."""
    for match in re.finditer(rf"(?<![\w.>:]){re.escape(name)}(?!\w)\s*(?=[=;,)\[({{:])", text):
        begin, depth = match.start(), 0
        while begin and not (depth == 0 and text[begin - 1] in ";{}("):
            begin -= 1
            depth += {")": 1, "(": -1}.get(text[begin], 0)
        if (first := _DECLARATION.match(text[begin:])) is None or first.group(1) in _WORDS - _BUILT_IN:
            continue
        parts = _split(text[begin:match.start()])
        if len(parts) == 1 and begin + first.end() <= match.start() or len(parts) > 1 and not parts[-1].strip("*& \n\t"):
            return True
    return False


def _used(depth: int, line: int) -> str:
    return f"used at line {line}" if depth == 0 else f"from which a value used at line {line} is made"


def _values(text: str) -> list[str]:
    """The variables that the text names: no members, called functions, types of casts or scopes."""
    found = []
    for match in _IDENTIFIER.finditer(text):
        name = match.group()
        after = text[match.end():].lstrip()[:2]
        before = text[:match.start()].rstrip()
        if (name in _WORDS or not name.strip("_") or after.startswith("(") or after == "::" or before.endswith(("->", "::"))
                or before.endswith(".") and not before.endswith("...")
                or text[match.start() - 1:match.start()].isdigit()):
            if not (before.endswith("->") and before[:-2].rstrip().endswith("this") and not after.startswith("(")):
                continue
        found.append(name)
    return list(dict.fromkeys(found))


__all__ = ["RELATED", "SUFFIXES", "Setup", "SetupCode", "SetupFunctions", "recorded_calls_by_line", "setup_functions"]
