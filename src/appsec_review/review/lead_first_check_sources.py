"""Source evidence for the first check of leads (``review.lead_first_check``).

The first look at a lead shows the whole function around its line when the language's text
rule knows it and it is short enough, and otherwise a window around the line, and with it the functions that prepare the
values used at the line, as far as ``max_setup_bytes`` allows (``review.setup_functions``). The second look, for
leads the model could not judge from that or would set aside without having seen all of their own code, is a larger
packet that the application assembles: the function in full, however long, the functions called up to the line in the
order of what they have to do with it, its callers and the types it names, as far as the accepted indexes hold them, and a note of what is
left out. Without a function it shows the whole file. The model gets no retrieval tool: a review cell's bounded
queries are authorized by the review package they belong to, and a lead that is only checked has no package.

A lead without source text, and every dependency advisory, comes with its producer's record instead
(``review.lead_evidence_record``); an advisory in a manifest or lock file shows the entries that name the package. A
source that exists but could not be read is something else: the look is ``unreadable``, and nobody is asked to judge
the lead without it.

Some producers record the path and the line of a lead, but their index rows hold no location. Such a lead is read by its
recorded path in the accepted source index (``recorded_file``). It keeps its record, and a failed control also shows the
other places that its answers cite. A lead with a path and a line that comes without source says why in ``Look.unread``.

Every lookup is an ordinary bounded ``RetrievalCore`` call (``read_source_lines``, ``find``, ``query_code_graph``), so
the lookup worker processes can run them. Every line comes from a verified read of an accepted entity. Lines of a file
with a ``secret`` lead are redacted (``secret-redaction/1``) before they reach the model.
"""
from __future__ import annotations

from collections import Counter, OrderedDict
from collections.abc import Callable, Hashable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from itertools import count
from pathlib import PurePosixPath
import re
import sys
import threading
from typing import Any

from appsec_review.machine_faults import raise_machine_fault
from appsec_review.review.fact_summary import is_own_declaration
from appsec_review.review.lead_evidence_record import evidence_record
from appsec_review.review.lead_families import Lead
from appsec_review.review.lead_triage import (
    MAX_LINE_CHARS, manifest_block_bounds, manifest_kind, no_source_line, non_text_artifact_context,
    read_manifest_or_source_excerpt,
)
from appsec_review.review.lead_triage_settings import FirstCheckSettings
from appsec_review.review.models import IntegrityError
from appsec_review.review.line_owners import C_FAMILY
from appsec_review.review.neighborhood import function_extent, type_names
from appsec_review.review.reach_judgment_code import Code, end_is_sure
from appsec_review.review.secret_redaction import redact_source_line
from appsec_review.review.slicing import spans
from appsec_review.retrieval.core import RetrievalIntegrityError, retrieval_caller
from appsec_review.retrieval.short_rows import GRAPH_MISSES
from appsec_review.runtime.oom_guard import sample_memory_telemetry
from appsec_review.storage.verify import ArtifactIntegrityError

MAIN_KINDS = ("enclosing_function", "manifest_block", "manifest_entry", "window")
WHOLE_KINDS = ("enclosing_function", "manifest_block")     # what ``Look.source`` calls ``full`` when it is ``whole``
NO_LOCATION = "entity has no resolving source location"     # its path and line can still be recorded in the lead
# Why a lead has no source text. Any other reason means that the text could not be read.
NO_TEXT = frozenset({"the lead has no source line", NO_LOCATION,
                     "source excerpt is not UTF-8 text",
                     "identifiable-data routing records expose metadata, not source text"})
# Why a recorded path gives no source. The first ones mean that the snapshot has no such text to show.
NOT_IN_SNAPSHOT = "its file is not in the source snapshot"
NOT_SHOWN = "its file is not shown to reviewers"
NO_SUCH_LINE = "its file has no such line"
NO_PATH_LOOKUP = "source can't be looked up by path"
OUT_OF_TIME = "looking up its file ran out of time"
NOT_READ = "its file could not be read"
NAMED_REASONS = NO_TEXT | {NOT_IN_SNAPSHOT, NOT_SHOWN, NO_SUCH_LINE, NO_PATH_LOOKUP, OUT_OF_TIME,
                           "query execution-time budget exceeded", "source excerpt is not decodable text"}
ENTRY_BEFORE, ENTRY_AFTER = 3, 6    # lines around a manifest line that names the package, up to a blank line
FIRST_ENTRIES = 3                   # manifest entries of the first look
PREPROCESSED = C_FAMILY | {".cs"}
READ = "read"                       # what a third look asked for
RELATED_KINDS = ("callee", "caller", "type", READ)
MIN_READ_BYTES = 2_000              # of one lookup, also when the others took the room
READ_LINES = 200                    # around a line that is in no function
MAX_NOTE_CHARS = 4_000              # the lines that use a name are in the note
LOOKUP_FIELDS = ("name", "path", "line", "end_line")
MAX_CALLEES = 6
MAX_CALLERS = 4
MAX_TYPES = 4
MAX_CALLEE_LINES = 80
MAX_CALLER_LINES = 60
CALLER_WINDOW = 40
MAX_TYPE_LINES = 40
MAX_NAMES = 6                       # names a note spells out; the rest is counted
MAX_WITHOUT_SOURCE = 12             # lookups without a result that end a section; the rest is counted
MAX_SITES = 4                       # more definitions of one name than this are not worth reading
CALLER_ROOM = 120                   # lines the called functions leave for the callers
SOURCE_MEMORY_SHARE = 0.05          # of the free memory, or of the job's memory limit when that is smaller
SOURCE_MEMORY_UNKNOWN = 64 << 20    # bytes, where neither can be read
PAGE = 100
CALLEE_PAGES = 10
CALLER_PAGES = 3
# Why a section has no block for a name although one may exist.
UNANSWERED = "with lookup unanswered"
UNREADABLE = "whose source could not be read"
SEVERAL = "with several candidates, unclear which one applies"
FUNCTION_KINDS = frozenset({"function", "method", "member", "instancemethod", "staticmethod", "constructor",
                            "destructor"})
ALIAS_KINDS = frozenset({"typedef", "typealias"})
TYPE_KINDS = ALIAS_KINDS | {"class", "struct", "union", "enum", "interface", "trait"}
LINE_CUT = " ...[line cut]"


@dataclass(frozen=True, slots=True)
class SourceBlock:
    """Consecutive verified lines of one file, rendered as ``<line>| <text>``."""

    kind: str
    path: str
    first_line: int
    lines: tuple[str, ...]
    name: str | None = None
    partial: str | None = None          # what the block leaves out, in words
    cut: tuple[int, ...] = ()           # the lines of which only the start is shown
    # All of the lead's own code: its function, else its file or manifest section, or the lines that a control cites.
    whole: bool = False

    @property
    def last_line(self) -> int:
        return self.first_line + len(self.lines) - 1

    @property
    def key(self) -> tuple[str, str, int, int]:
        return self.kind, self.path, self.first_line, self.last_line

    def covers(self, other: "SourceBlock") -> bool:
        return self.path == other.path and self.first_line <= other.first_line and self.last_line >= other.last_line

    def content(self) -> dict[str, Any]:
        """What the model sees of the block."""
        return {"kind": self.kind, "path": self.path, "first_line": self.first_line, "last_line": self.last_line,
                **({"name": self.name} if self.name else {}), "lines": list(self.lines),
                **({"partial": self.partial} if self.partial else {}),
                **({"cut_lines": list(self.cut)} if self.cut else {})}

    def citation(self) -> dict[str, Any]:
        return {"kind": "source", "path": self.path, "first_line": self.first_line, "last_line": self.last_line}

    def around(self, line: int, count: int) -> "SourceBlock":
        """At most ``count`` of the block's lines, centred on ``line``."""
        first, last = _window(line, count, self.first_line, self.last_line)
        offset = first - self.first_line
        return SourceBlock("window", self.path, first, self.lines[offset:offset + last - first + 1], self.name,
                           f"shortened to lines {first}-{last} to fit the request limit",
                           tuple(number for number in self.cut if first <= number <= last))

    def with_cut(self, numbers: Iterable[int]) -> "SourceBlock":
        """The block with only the start of the given lines."""
        lines = list(self.lines)
        for number in numbers:
            head, _, text = lines[number - self.first_line].partition("| ")
            lines[number - self.first_line] = f"{head}| {text[:MAX_LINE_CHARS]}{LINE_CUT}"
        return replace(self, lines=tuple(lines), cut=tuple(sorted({*self.cut, *numbers})))

    def long_lines(self) -> dict[int, int]:
        """The lines that can be cut, with the characters that this would save."""
        return {number: over for number, line in enumerate(self.lines, self.first_line) if number not in self.cut
                and (over := len(line.partition("| ")[2]) - MAX_LINE_CHARS - len(LINE_CUT)) > 0}


@dataclass(frozen=True, slots=True)
class Look:
    """The evidence of one look at one lead."""

    blocks: tuple[SourceBlock, ...] = ()
    unavailable: str | None = None                  # why there is no source text
    unreadable: bool = False                        # there is one, but it could not be read
    unread: str | None = None                       # why a lead with a path and a line comes without source
    artifact: Mapping[str, Any] | None = None       # context of a binary or non-text lead
    record: Mapping[str, Any] | None = None         # the producer's record of a lead that code does not settle
    not_shown: tuple[str, ...] = ()                 # what the look leaves out or could not supply
    # What a called function has to do with the lead's line, by the key of its block: the blocks are shared by leads.
    calls: tuple[tuple[tuple[str, str, int, int], str], ...] = ()
    open_question: str | None = None                # the third look: what the last answer named as missing
    lookups: tuple[str, ...] = ()                   # the third look: what its lookups found besides the blocks

    @property
    def source(self) -> str:
        """How much of the lead's own code the look shows: ``full``, ``partial`` or ``none``."""
        if not self.blocks:
            return "none"
        return "full" if self.blocks[0].kind in WHOLE_KINDS and self.whole else "partial"

    @property
    def own(self) -> tuple[SourceBlock, ...]:
        """The blocks that aren't related code: one, or the entries of a manifest, or the places a failed control cites."""
        return tuple(block for block in self.blocks if block.kind not in RELATED_KINDS)

    @property
    def whole(self) -> bool:
        """Whether an answer about the lead saw all of its own code."""
        return bool(self.own) and all(block.whole and not block.cut for block in self.own)

    @property
    def called_before(self) -> list[str]:
        """What the called functions that are shown have to do with the line."""
        shown = {block.key for block in self.blocks}
        return [text for key, text in self.calls if key in shown]


@dataclass(frozen=True, slots=True)
class _File:
    path: str
    sha256: str
    lines: tuple[str, ...]
    generated: bool = False


@dataclass(frozen=True, slots=True, order=True)
class _Symbol:
    path: str
    line: int
    name: str
    identity: str
    kind: str


@dataclass(slots=True)
class _Section:
    """One kind of related code: what is shown is in the packet, what is not is counted here."""

    label: str
    limit: int
    without_source: str
    shown: int = 0
    over: int = 0
    further: int = 0
    missing: dict[str, list[str]] = field(default_factory=dict)     # names by the reason they have no block
    extra: list[str] = field(default_factory=list)

    @property
    def full(self) -> bool:
        return self.shown >= self.limit or sum(map(len, self.missing.values())) >= MAX_WITHOUT_SOURCE


@dataclass(slots=True)
class _Packet:
    """The second look's related blocks, within one common line limit."""

    main: SourceBlock
    room: int
    blocks: list[SourceBlock] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    calls: list[tuple[tuple[str, str, int, int], str]] = field(default_factory=list)

    @property
    def path(self) -> str:
        return self.main.path

    def take(self, section: _Section, name: str, block: SourceBlock | None, reason: str | None = None, *,
             keep: int = 0) -> None:
        """Shows ``block``, or counts why it is not shown; without a ``reason`` the accepted indexes have none."""
        if block is None:
            section.missing.setdefault(reason or section.without_source, []).append(name)
        elif any(item.covers(block) for item in (self.main, *self.blocks)):
            return                      # the model sees it already
        elif len(block.lines) > self.room - keep:
            section.over += 1
        else:
            self.blocks.append(block)
            self.room -= len(block.lines)
            section.shown += 1

    def close(self, section: _Section, cut: str | None) -> None:
        parts = [f"the list is incomplete, {cut}"] if cut else []
        parts.extend(section.extra)
        if section.over:
            parts.append(f"{section.over} over the line limit")
        if section.further:
            parts.append(f"{section.further} further")
        groups = len(section.missing)   # last and with fewer names each, so a cut note loses names and no count
        for reason, missing in section.missing.items():
            names = ", ".join([*(name[:60 // groups] for name in missing[:MAX_NAMES // groups]),
                               *(["..."] if len(missing) > MAX_NAMES // groups else [])])
            parts.append(f"{len(missing)} {reason} ({names})")
        if parts:
            self.notes.append(f"{section.label}: " + "; ".join(parts))


def _side(call: Mapping[str, Any], side: str) -> Mapping[str, Any]:
    result = (call.get("payload") or {}).get("result")
    value = result.get(side) if isinstance(result, Mapping) else None
    return value if isinstance(value, Mapping) else {}


def _end_is_sure(file: _File, extent: spans.Extent) -> bool:
    lines = file.lines[extent.first - 1:extent.last]
    return PurePosixPath(file.path).suffix.casefold() not in PREPROCESSED or not any(
        line.lstrip().startswith("#") for line in lines) or end_is_sure(Code(lines))


def _window(line: int, count: int, first: int, last: int) -> tuple[int, int]:
    start = max(first, min(line, last) - count // 2)
    end = min(last, start + count - 1)
    return max(first, end - count + 1), end


def _tail(name: str | None) -> str:
    """The unqualified name without parameters and template arguments."""
    text = str(name or "").split("(", 1)[0]
    while (shorter := re.sub(r"<[^<>]*>", "", text)) != text:
        text = shorter
    return re.split(r"::|\.|->", text)[-1].strip()


def source_memory_budget() -> int:
    """How many bytes of file text one check keeps."""
    memory = sample_memory_telemetry()
    known = [value for value in (memory.mem_available_bytes, memory.cgroup_memory_max) if value]
    return int(min(known) * SOURCE_MEMORY_SHARE) if known else SOURCE_MEMORY_UNKNOWN


class _Texts:
    """File texts by path and content hash, within ``budget`` bytes. The least recently used go first."""

    def __init__(self, budget: int) -> None:
        self.budget, self.used = budget, 0
        self._held: OrderedDict[tuple[str, str], tuple[_File, int]] = OrderedDict()
        self._lock = threading.Lock()

    def get(self, key: tuple[str, str]) -> _File | None:
        with self._lock:
            if key not in self._held:
                return None
            self._held.move_to_end(key)
            return self._held[key][0]

    def keep(self, file: _File) -> _File:
        """``file``, with the lines already held for the same content when there are any."""
        key = (file.path, file.sha256)
        held = self.get(key)
        if held is not None:
            return replace(file, lines=held.lines)
        size = sys.getsizeof(file.lines) + sum(map(sys.getsizeof, file.lines))
        with self._lock:
            if key not in self._held and size <= self.budget:
                self._held[key] = (file, size)
                self.used += size
                while self.used > self.budget:
                    self.used -= self._held.popitem(last=False)[1][1]
        return file


def recorded_file(core: Any, path: str, line: int, *, job_id: str) -> tuple[_File | None, str | None]:
    """The file of the source snapshot at a recorded path, or one of the fixed reasons why there is none.

    It is found in the accepted source index, whatever its slashes and case, and read through its own row there, with
    the checks of every other read. A file that only ends like the path is not taken for it.
    """
    from appsec_review.review.source_reads import source_reads      # builds on this module
    from appsec_review.review.source_windows import never_shown
    reader = source_reads(core, job_id=job_id)
    if reader is None:
        return None, NO_PATH_LOOKUP
    path = path.replace("\\", "/").removeprefix("./")
    if never_shown(path):
        return None, NOT_SHOWN
    before = reader.ran_out()
    file, known = reader.file(path)[0], True
    if file is None or file.path.casefold() != path.casefold():
        alike = [at for at in reader.files_like(path) if at.casefold() == path.casefold()]
        known = path in alike or len(alike) == 1
        file = reader.file(path if path in alike else alike[0])[0] if known else None
    if file is None or file.path.casefold() != path.casefold():
        return None, OUT_OF_TIME if reader.ran_out() > before else NOT_READ if known else NOT_IN_SNAPSHOT
    return (file, None) if line <= len(file.lines) else (None, NO_SUCH_LINE)


class LeadExcerpts:
    """Reads a lead's file by its index row, or by its recorded path when the row has no location.

    ``unread`` names the leads whose path and line are known and whose source could not be read, with the reason.
    """

    def __init__(self, core: Any, *, job_id: str) -> None:
        self.core, self.job_id = core, job_id
        self.unread: dict[str, tuple[str, str]] = {}

    def __call__(self, lead: Lead) -> tuple[Sequence[str] | None, str | None]:
        located, reason = self.core.read_source_lines(identity=lead.observation_id)
        if located is not None:
            return located["lines"], None
        if no_source_line(lead):
            return None, reason
        unread = unread_reason(reason)
        if reason == NO_LOCATION:
            file, unread = recorded_file(self.core, str(lead.path), int(lead.start_line or 0), job_id=self.job_id)
            if file is not None:
                return file.lines, None
        self.unread[lead.observation_id] = lead.family, str(unread)
        return None, reason

    def gaps(self, step: str) -> list[str]:
        return unread_gaps(step, Counter(self.unread.values()))


def unread_reason(reason: str | None) -> str:
    """The reason without the names and numbers of a single read, so that leads can be counted by it."""
    return reason if reason in NAMED_REASONS else NOT_READ


def unread_gaps(step: str, unread: Mapping[tuple[str, str], int]) -> list[str]:
    """One gap for each family and reason of the leads whose line was known and whose source was not shown."""
    return [f"{step}: {count} {family} leads have a path and a line, but came without source: {reason}"
            for (family, reason), count in sorted(unread.items())]


def cited_places(lead: Lead) -> tuple[list[tuple[str, int, int]], list[tuple[str, int, int]]]:
    """Path, first and last line of the source that a failed control cites: against it, and everything else."""
    assessment = lead.control_assessment or {}
    answers = [item for item in assessment.get("obligations") or () if isinstance(item, Mapping)]
    against = [citation for answer in answers for given in (answer, answer.get("independent_assessment") or {})
               for citation in given.get("contradictory") or ()]

    def places(citations: Iterable[Any]) -> list[tuple[str, int, int]]:
        found = []
        for citation in citations:
            locator = citation.get("locator") if isinstance(citation, Mapping) else None
            if not isinstance(locator, Mapping) or locator.get("kind") != "source" or citation.get("resolved") is False:
                continue
            path, lines = locator.get("path"), locator.get("lines") or ()
            if isinstance(path, str) and path and len(lines) == 2 and all(type(at) is int for at in lines) and (
                    1 <= lines[0] <= lines[1]):
                found.append((path, lines[0], lines[1]))
        return found

    first = list(dict.fromkeys(places(against)))
    return first, [place for place in dict.fromkeys(places(assessment.get("evidence") or ())) if place not in first]


class AcceptedLookSources:
    """First- and second-look evidence from one run's accepted indexes. Safe to use from several threads.

    File texts are kept for the next lead in the same file, up to ``memory_bytes``; a text that had to go is
    read again.
    """

    def __init__(self, core: Any, *, settings: FirstCheckSettings, secret_paths: Iterable[str] = (),
                 job_id: str, memory_bytes: int | None = None) -> None:
        self.core, self.settings, self.job_id = core, settings, job_id
        self.secret_paths = frozenset(secret_paths)
        self._lock = threading.Lock()
        self._prepared = False
        self._texts = _Texts(source_memory_budget() if memory_bytes is None else memory_bytes)
        self._versions: dict[Hashable, tuple[str, str]] = {}        # the file version a shared read returned
        self._reading: dict[Hashable, threading.Lock] = {}
        self._found: dict[Any, tuple[_Symbol, ...]] = {}

    # -- looks ------------------------------------------------------------------------------------------
    def first_look(self, lead: Lead) -> Look:
        file, look = self._own_evidence(lead, entries=FIRST_ENTRIES)
        if file is None or look.blocks:
            return look
        block, _extent = self._main_block(lead, file, whole=self.settings.max_function_lines,
                                          window=self.settings.max_excerpt_lines)
        block, cited, left_out = self._cited(lead, block, self.settings.max_function_lines)
        setup = self._setup(lead, file, block, self.settings.max_setup_bytes, self.settings.max_setup_lines, cited)
        if setup is None:
            return replace(look, blocks=(block, *cited), not_shown=left_out)
        shown, calls, gaps = setup
        return replace(look, blocks=(block, *cited, *shown), calls=calls, not_shown=(*left_out, *gaps))

    def second_look(self, lead: Lead) -> Look:
        file, look = self._own_evidence(lead, entries=None)
        if file is None or look.blocks:
            return look
        self._prepare()
        bound = self.settings.max_context_lines
        main, extent = self._main_block(lead, file, whole=None, window=bound)
        main, cited, left_out = self._cited(lead, main, bound)
        packet = self._related(lead, file, main, extent, cited)
        return replace(look, blocks=(main, *packet.blocks), calls=tuple(packet.calls),
                       not_shown=(*left_out, *(note[:300] for note in packet.notes)))

    def read(self, asked: Sequence[Mapping[str, Any]], *, max_bytes: int
             ) -> tuple[tuple[SourceBlock, ...], tuple[str, ...]]:
        """The source that a third look asks for, and a note per request on what it found besides, within ``max_bytes``.

        A request names a place, which gives its lines or the function around it, or a name, which gives its
        definitions and the lines that use it with the functions they are in.
        """
        from appsec_review.review.source_reads import source_reads      # builds on this module
        reader = source_reads(self.core, job_id=self.job_id)
        if reader is None:
            return (), ("source lookups are not available",)
        self._prepare()
        blocks: list[SourceBlock] = []
        notes: list[str] = []
        left = max_bytes
        for number, request in enumerate(asked):
            # In a fixed order: a stored answer comes back with sorted keys, and the next question must not change.
            order = [*LOOKUP_FIELDS, *sorted(set(request) - set(LOOKUP_FIELDS))]
            parameters = {key: request[key] for key in order if request.get(key) is not None}
            what = " ".join(f"{key} {value}" for key, value in parameters.items())[:200]
            if "path" not in parameters and "name" not in parameters:
                notes.append("a lookup without a path or a name finds nothing")
                continue
            room = max(MIN_READ_BYTES, left // (len(asked) - number))
            response = reader.answer(parameters, indexes=(), max_lines=READ_LINES, room=room)
            found: list[str] = []
            for row in response["results"]:
                excerpt = str(row.get("excerpt") or "")
                left -= len(excerpt.encode("utf-8"))
                lines = tuple(excerpt.split("\n")) if excerpt else ()
                path, first = row["location"]["path"], row["location"]["start_line"]
                if path in self.secret_paths:
                    lines = tuple(redact_source_line(text) for text in lines)
                if "uses_of" in row:
                    found.append(f"used in {path}: " + "; ".join(lines) + (
                        " (and further lines)" if row.get("excerpt_truncated") else ""))
                elif lines:
                    rest = row.get("read_on")
                    blocks.append(SourceBlock(READ, path, first, lines, (row.get("function") or {}).get("name"),
                                              f"continues at line {rest['line']}" if rest else None))
                    found.append(f"{path}:{first}-{first + len(lines) - 1}" + (
                        f" shown, continues at line {rest['line']}" if rest else " shown"))
                found.extend(str(row[key]) for key in ("note", "search_note") if row.get(key))
            found.extend(map(str, response.get("coverage_gaps") or ()))
            if response.get("status") == "timeout":
                found.append("the lookup ran out of time")
            notes.append(f"{what}: {' | '.join(found) or 'nothing found'}"[:MAX_NOTE_CHARS])
        return tuple(blocks), tuple(notes)

    def _prepare(self) -> None:
        with self._lock:
            if not self._prepared:      # once, outside the time limit of a single lookup
                self.core.warm_shard_digests()
                self.core.prepare_graph_lookup()
                self._prepared = True

    def _setup(self, lead: Lead, file: _File, main: SourceBlock, max_bytes: int, max_lines: int,
               cited: Sequence[SourceBlock] = ()) -> tuple[tuple[SourceBlock, ...], tuple[tuple[tuple[str, str, int, int], str], ...], tuple[str, ...]] | None:
        """The functions that prepare the values at the line, what each has to do with it, and what is left out."""
        from appsec_review.review.setup_functions import SUFFIXES, setup_functions
        from appsec_review.review.source_reads import source_reads      # both build on this module
        if (not max_bytes or lead.family == "secret" or lead.start_line is None
                or PurePosixPath(file.path).suffix.casefold() not in SUFFIXES):
            return None
        reader = source_reads(self.core, job_id=self.job_id)
        if reader is None:
            return None
        self._prepare()
        found = setup_functions(reader).find(
            file.path, int(lead.start_line), max_bytes=max_bytes, max_lines=max_lines, related_only=True,
            shown=tuple((block.path, block.first_line, block.last_line) for block in (main, *cited)))
        blocks, calls = [], []
        for item in found.blocks:
            lines = item.lines
            if item.path in self.secret_paths:
                lines = tuple(redact_source_line(text) for text in lines)
            block = SourceBlock("callee", item.path, item.first, lines, item.name or None, item.partial)
            at = f", called at line {item.called_at}" if item.called_at is not None else ""
            doubt = f"; {item.doubt}" if item.doubt else ""
            blocks.append(block)
            calls.append((block.key, f"{item.name or 'a function'} ({item.path}:{item.first}){at}: {item.why}{doubt}"[:300]))
        return tuple(blocks), tuple(calls), found.gaps

    def _own_evidence(self, lead: Lead, *, entries: int | None) -> tuple[_File | None, Look]:
        """The lead's file, and the part of its look that is not code: its record, or why it has no source."""
        file, reason = self._lead_file(lead)
        unread = None if file is not None or no_source_line(lead) else unread_reason(reason)
        recorded = reason == NO_LOCATION
        if recorded:
            file, unread = recorded_file(self.core, str(lead.path), int(lead.start_line or 0), job_id=self.job_id)
            if unread in {NOT_READ, OUT_OF_TIME}:
                reason = unread
        if file is None and reason not in NO_TEXT:
            return None, Look(unavailable=reason[:120], unreadable=True, unread=unread)
        advisory = lead.family == "dependency_advisory"
        record = None
        if ((file is None or recorded) and lead.family != "secret") or advisory:
            record, failed = evidence_record(lead, lambda **filters: self._rows(self.core.find, **filters))
            if failed is not None:
                return None, Look(unavailable=f"the scanner's record: {failed}"[:120], unreadable=True, unread=unread)
        if file is None:
            return None, Look(unavailable=reason, record=record, unread=unread,
                              artifact=non_text_artifact_context(lead, unavailable_reason=reason))
        look = Look(record=record)
        if advisory and record is not None and record.get("package"):
            blocks, further = self._entries(lead, file, record["package"], entries)
            look = replace(look, blocks=blocks, not_shown=(
                (f"{further} further places in {file.path} that name the package"[:300],) if further else ()))
        return file, look

    def _entries(self, lead: Lead, file: _File, package: str, limit: int | None
                 ) -> tuple[tuple[SourceBlock, ...], int]:
        """The entries of a manifest or lock file that name the package, its own entry first, and how many are left out."""
        name = re.escape(package)
        naming = re.compile(rf"(?<![\w-]){name}(?![\w-])", re.IGNORECASE)
        own = re.compile(rf"""^\W*(?:name\W+)?{name}(?:["']?\s*$|["']?\W+\d)|\bname\W+{name}["']?\W*$""", re.IGNORECASE)
        found: list[tuple[int, int, bool]] = []
        for number, text in enumerate(file.lines, start=1):
            if not naming.search(text):
                continue
            first = last = number
            while first > max(1, number - ENTRY_BEFORE) and file.lines[first - 2].strip():
                first -= 1
            while last < min(len(file.lines), number + ENTRY_AFTER) and file.lines[last].strip():
                last += 1
            declares = bool(own.search(text))
            if found and first <= found[-1][1]:
                found[-1] = (found[-1][0], last, found[-1][2] or declares)
            else:
                found.append((first, last, declares))
        room = self.settings.max_excerpt_lines
        blocks = []
        for first, last, _declares in sorted(found, key=lambda entry: (not entry[2], entry[0])):
            if limit is None or len(blocks) < limit and last - first < room:
                blocks.append(self._block("manifest_entry", file, first, last))
                room -= last - first + 1
        further = len(found) - len(blocks)
        return tuple(replace(block, whole=not further) for block in blocks), further

    def _cited(self, lead: Lead, main: SourceBlock, room: int
               ) -> tuple[SourceBlock, tuple[SourceBlock, ...], tuple[str, ...]]:
        """The lead's block, those of the other places that a failed control cites, and a note on what is left out.

        They share ``room`` lines, those that speak against the control first. Each is the function around the cited
        lines, or as much around them as its share allows. Without one that speaks against the control, the look doesn't
        show all of the lead's own code.
        """
        against, others = cited_places(lead)
        places = (*against, *others)
        blocks: list[SourceBlock] = []
        over, unread, complete = 0, 0, True
        for number, (path, first, last) in enumerate(places):
            file, _reason = recorded_file(self.core, path, last, job_id=self.job_id)
            if file is None:
                unread += 1
                complete = complete and number >= len(against)
                continue
            cited = self._block("window", file, first, last)
            if any(block.covers(cited) for block in (main, *blocks)):
                continue
            share = room // (len(places) - number)
            block, _extent = self._main_block(replace(lead, start_line=first), file, whole=share, window=max(1, share))
            if len(block.lines) > share or not block.covers(cited):
                block = cited
            if len(block.lines) > room:
                over += 1
                complete = complete and number >= len(against)
                continue
            blocks.append(replace(block, whole=True))       # what the control cites here is all shown
            room -= len(block.lines)
        parts = ([f"{over} over the line limit"] if over else []) + (
            [f"{unread} {UNREADABLE}"] if unread else [])
        if not complete:
            main = replace(main, whole=False)
        return main, tuple(blocks), (("places the failed control cites: " + "; ".join(parts),) if parts else ())

    # -- files ------------------------------------------------------------------------------------------
    def _lead_file(self, lead: Lead) -> tuple[_File | None, str | None]:
        if no_source_line(lead):
            return None, "the lead has no source line"
        # Resolving an observation opens every observation shard, so leads one scanner reports in one file
        # share a read. A refused read is not shared: it can depend on the single record.
        file, reason = self._shared_read((lead.family, lead.scanner, lead.path), lead.path, lead.observation_id)
        return (file, None) if file is not None else (None, reason or "source unavailable")

    def _related_file(self, path: str, identity: str) -> tuple[_File | None, str | None]:
        file, _reason = self._shared_read(("related", path), path, identity)
        return (file, None) if file is not None and file.path == path else (None, UNREADABLE)

    def _shared_read(self, key: Hashable, path: str | None, identity: str) -> tuple[_File | None, str | None]:
        with self._lock:
            reading = self._reading.setdefault(key, threading.Lock())
        with reading:
            version = self._versions.get(key)
            file = self._texts.get(version) if version is not None else None
            if file is not None:
                return file, None
            file, reason = self._read(identity)
            if file is None:
                return None, reason
            if file.path == path and file.sha256 and not file.generated:
                self._versions[key] = (file.path, file.sha256)
                file = self._texts.keep(file)
            return file, None

    def _read(self, identity: str) -> tuple[_File | None, str | None]:
        located, reason = None, None
        for _ in range(2):              # a read that ran out of time under load gets one more try
            try:
                with retrieval_caller(job_id=self.job_id, caller_kind="lead_first_check", if_unset=True):
                    located, reason = self.core.read_source_lines(identity=identity)
            except (ArtifactIntegrityError, RetrievalIntegrityError, IntegrityError):
                raise                   # corrupted evidence stops the run, never becomes a note
            except (OSError, LookupError, ValueError, UnicodeError) as exc:
                raise_machine_fault(exc)
                return None, type(exc).__name__
            if located is not None:
                break
        if located is None:
            return None, reason
        location = located["location"]
        return _File(str(location["path"]), str(location.get("file_sha256") or ""),
                     tuple(str(line) for line in located["lines"]),
                     generated=location.get("producer_location") is not None), None

    # -- the lead's own code ----------------------------------------------------------------------------
    def _main_block(self, lead: Lead, file: _File, *, whole: int | None, window: int
                    ) -> tuple[SourceBlock, spans.Extent | None]:
        """The lead's function, or a window when it is longer than ``whole`` lines; None is no limit.

        Without a function it is a window, or with no limit the whole file.
        """
        line = min(max(1, int(lead.start_line or 1)), max(1, len(file.lines)))
        redact = lead.family == "secret"
        if manifest_kind(file.path) is not None:
            first, selected = read_manifest_or_source_excerpt(
                file.lines, path=file.path, line=line, max_excerpt_lines=window)
            last = first + len(selected) - 1
            wide = _window(line, window, 1, len(file.lines))
            if window > self.settings.max_excerpt_lines and wide[1] - wide[0] > last - first:
                first, last = wide            # the second look goes past the structural block
            begins, ends = manifest_block_bounds(file.lines, file.path, line) if file.lines else (1, 0)
            if whole is None:
                first, last = min(first, begins), max(last, ends)
            return self._block("manifest_block", file, first, last, redact=redact,
                               whole=first <= begins and last >= ends), None
        extent = self._extent(file, line)
        if extent is None:
            first, last = (1, len(file.lines)) if whole is None else _window(line, window, 1, len(file.lines))
            return self._block("window", file, first, last, redact=redact,
                               whole=(first, last) == (1, len(file.lines))), None
        if extent.truncated and whole is None:
            extent = self._to_its_end(file, line, extent)
        if not extent.truncated and (whole is None or extent.last - extent.first < whole):
            sure = _end_is_sure(file, extent)
            return self._block("enclosing_function", file, extent.first, extent.last, name=extent.name, redact=redact, whole=sure,
                               partial=None if sure else "may end too early: its braces differ between preprocessor branches"), extent
        first, last = _window(line, window, extent.begins, len(file.lines) if extent.truncated else extent.last)
        size = (f"starts at line {extent.begins} and is longer than {self.settings.max_context_lines} lines"
                if extent.truncated else f"spans lines {extent.first}-{extent.last}")
        return self._block("window", file, first, last, name=extent.name, redact=redact,
                           partial=f"part of the enclosing function, which {size}"), extent

    def _extent(self, file: _File, line: int) -> spans.Extent | None:
        found = spans.resolve(file.lines, line, file.path, file.sha256,
                              max_lines=self.settings.max_context_lines).extent
        if found is None or found.first > line or (found.last < line and not found.truncated):
            return None
        return found

    def _to_its_end(self, file: _File, line: int, extent: spans.Extent) -> spans.Extent:
        """The extent without a line limit. One that never closes stays as it is."""
        size = len(file.lines)
        macro = spans.macro_extent(file.lines, line, file.path, max_lines=size)
        if macro is not None and macro.first == extent.begins:
            return macro
        # One more line, so that a function without an end counts as cut, as in ``spans``.
        first, last, cut = spans.text_extent((*file.lines, ""), extent.begins, file.path, max_lines=size - extent.begins + 1)
        if cut or not first <= line <= last:
            return extent
        return replace(extent, first=first, last=last, truncated=False, start=None)

    def _block(self, kind: str, file: _File, first: int, last: int, *, name: str | None = None,
               partial: str | None = None, redact: bool = False, whole: bool = False) -> SourceBlock:
        """The lines whole, however long: only what a request can't hold is cut, and then the block says so."""
        redact = redact or file.path in self.secret_paths
        rendered = []
        for number in range(first, last + 1):
            text = file.lines[number - 1]
            text = (redact_source_line(text) if redact else text).rstrip()
            rendered.append(f"{number}| {text}")
        return SourceBlock(kind, file.path, first, tuple(rendered), name, partial, whole=whole)

    # -- lookups ----------------------------------------------------------------------------------------
    def _rows(self, query: Callable[..., Mapping[str, Any]], *, pages: int | None = 1, **parameters: Any
              ) -> tuple[list[Mapping[str, Any]], str | None]:
        """The rows of one lookup, and in words why they may not be all of them. Without ``pages`` it reads to the end."""
        rows: list[Mapping[str, Any]] = []
        cursor = None
        for _ in range(pages) if pages is not None else count():
            for _ in range(2):          # a lookup that ran out of time under load gets one more try
                try:
                    with retrieval_caller(job_id=self.job_id, caller_kind="lead_first_check", if_unset=True):
                        answer = query(**parameters, limit=PAGE, cursor=cursor)
                except (ArtifactIntegrityError, RetrievalIntegrityError, IntegrityError):
                    raise
                except (LookupError, ValueError) as exc:
                    raise_machine_fault(exc)
                    return rows, "the lookup is unavailable"
                if answer["status"] != "timeout":
                    break
            else:
                return rows, "the lookup ran out of time"
            rows.extend(answer["results"])
            cursor = answer["pagination"]["next_cursor"]
            if cursor is None:
                return rows, None
        return rows, f"only the first {pages * PAGE} rows were read"

    def _symbols(self, kinds: frozenset[str], **parameters: Any) -> tuple[tuple[_Symbol, ...], str | None]:
        """The accepted symbols of the given kinds, or why the lookup has no complete answer.

        Part of an answer cannot show that a name has one definition, so it counts as none. Complete answers are
        kept: names repeat across leads.
        """
        key = (kinds, tuple(sorted(parameters.items())))
        with self._lock:
            if key in self._found:
                return self._found[key], None
        rows, cut = self._rows(self.core.find, pages=None, kind="symbol", **parameters)
        if cut is not None:
            return (), UNANSWERED
        found = tuple(sorted({
            _Symbol(str(row["location"]["path"]), int(row["location"]["start_line"]), str(row.get("name") or ""),
                    row["identity"], str(row["payload"].get("kind") or "").lower())
            for row in rows if isinstance(row.get("payload"), Mapping) and (row.get("location") or {}).get("start_line")
            and str(row["payload"].get("kind") or "").lower() in kinds}))
        with self._lock:
            self._found[key] = found
        return found, None

    # -- related code -----------------------------------------------------------------------------------
    def _related(self, lead: Lead, file: _File, main: SourceBlock, extent: spans.Extent | None,
                 cited: Sequence[SourceBlock] = ()) -> "_Packet":
        """Callees, callers and types around the lead; together at most ``max_context_lines`` lines besides its own.

        Whatever a section finds and does not show is counted in ``not_shown``.
        """
        packet = _Packet(main, self.settings.max_context_lines - sum(len(block.lines) for block in cited), [*cited])
        line = int(lead.start_line or 1)
        if extent is None:
            packet.notes.append("called functions and callers: no enclosing function is known")
        else:
            subjects, cut = self._subjects(file, extent)
            setup = self._setup(lead, file, main, self.settings.max_context_setup_bytes, MAX_CALLEE_LINES, cited)
            if setup is not None:
                self._called_before(packet, *setup)
            elif subjects:
                self._callees(packet, subjects, line, cut)
            if subjects or setup is not None:
                self._callers(packet, subjects, file, extent, cut)
            elif cut is not None:
                packet.notes.append(
                    f"called functions and callers: lookup unanswered for the enclosing function, {cut}")
            else:
                packet.notes.append("called functions and callers: the code graph does not hold the enclosing function")
        first, last = (main.first_line, main.last_line) if extent is None else (extent.first, extent.last)
        if extent is None:                  # a file: the types near the line are enough
            first, last = _window(line, self.settings.max_context_lines, first, last)
        self._types(packet, file, first, last)
        return packet

    @staticmethod
    def _called_before(packet: "_Packet", blocks: Sequence[SourceBlock], calls: Sequence[Any], gaps: Sequence[str]) -> None:
        section = _Section("called functions", len(blocks), "")
        for block in blocks:
            packet.take(section, block.name or "", block, keep=CALLER_ROOM)
        packet.close(section, None)
        packet.calls.extend(calls)
        packet.notes.extend(f"called functions: {gap}" for gap in gaps)

    def _subjects(self, file: _File, extent: spans.Extent) -> tuple[tuple[str, ...], str | None]:
        """The identities the code graph holds for the enclosing function, and why there may be more."""
        rows, cut = self._rows(self.core.find, pages=None, kind="symbol", path=file.path, indexes=("graph",))
        inside = sorted((int(row["location"]["start_line"]), row["identity"]) for row in rows
                        if str((row.get("payload") or {}).get("kind")).lower() in FUNCTION_KINDS and row.get("location")
                        and extent.begins <= int(row["location"]["start_line"]) <= extent.last
                        and (not extent.name or _tail(row.get("name")) == _tail(extent.name)
                             # ``MACRO(Name)``: the graph names what the macro expands to, on the header's line.
                             or (extent.name.endswith(")") and int(row["location"]["start_line"]) == extent.begins)))
        return tuple(dict.fromkeys(identity for line, identity in inside if line == inside[0][0])), cut

    def _calls(self, mode: str, subjects: Sequence[str], pages: int, cut: str | None
               ) -> tuple[list[Mapping[str, Any]], int, str | None]:
        """The call sites of a function; its identities are tried until one has any.

        Second, the number of calls with an unknown target, which are the same for every function and are not read.
        """
        rows: dict[str, Mapping[str, Any]] = {}
        unknown = 0

        def query(**parameters: Any) -> Mapping[str, Any]:
            nonlocal unknown
            answer = self.core.query_code_graph(**parameters, _cell_rows=PAGE)
            unknown = max(unknown, (answer.get("list_totals") or {}).get("unknown_target", 0))
            return answer

        for subject in subjects:
            found, reason = self._rows(query, pages=pages, mode=mode, subject=subject)
            rows.update((row["identity"], row) for row in found if (row.get("location") or {}).get("start_line")
                        and not is_own_declaration(row.get("payload")))
            cut = cut or reason
            if rows:
                break
        return list(rows.values()), unknown, cut

    def _callees(self, packet: "_Packet", subjects: Sequence[str], line: int, cut: str | None) -> None:
        calls, _, cut = self._calls("callees", subjects, CALLEE_PAGES, cut)
        section = _Section("called functions", MAX_CALLEES, "without an accepted definition")
        seen = set()
        for call in sorted(calls, key=lambda row: (abs(int(row["location"]["start_line"]) - line), row["identity"])):
            callee = _side(call, "callee")
            name = str(callee.get("display") or "")
            if (key := callee.get("symbol") or name) and key not in seen:
                seen.add(key)
                if section.full:
                    section.further += 1
                else:
                    packet.take(section, name or str(key), *self._definition(callee.get("symbol"), name, packet.path),
                                keep=CALLER_ROOM)
        packet.close(section, cut)

    def _definition(self, symbol: str | None, name: str, path: str) -> tuple[SourceBlock | None, str | None]:
        """The one accepted definition of a called function; with several, the one in the caller's file.

        Without a block, why it is unknown whether there is one; no reason means that there is none.
        """
        found, failed = self._symbols(FUNCTION_KINDS, identity=symbol) if symbol else ((), None)
        if not found and name:
            found, unnamed = self._symbols(FUNCTION_KINDS, name=name.split("(", 1)[0].strip()[:4096] or name[:4096],
                                           indexes=("graph", "analysis"))
            failed = failed or unnamed
        sites = list({(item.path, item.line): item for item in found}.values())
        if len(sites) > MAX_SITES:
            return None, SEVERAL
        blocks = []
        for item in sites:
            block, unread = self._function_block(item)
            failed = failed or unread
            if block is not None:
                blocks.append(block)
        here = [block for block in blocks if block.path == path]
        block = blocks[0] if len(blocks) == 1 else here[0] if len(here) == 1 else None
        return block, None if block is not None else SEVERAL if blocks else failed

    def _function_block(self, symbol: "_Symbol") -> tuple[SourceBlock | None, str | None]:
        file, unread = self._related_file(symbol.path, symbol.identity)
        if file is None or not 1 <= symbol.line <= len(file.lines):
            return None, unread
        first, last, truncated = function_extent(file.lines, symbol.line, file.path, max_lines=MAX_CALLEE_LINES)
        if first == last and "{" not in file.lines[first - 1]:
            return None, None           # a declaration without a body
        return self._block("callee", file, first, last, name=symbol.name,
                           partial=f"the first {MAX_CALLEE_LINES} lines of the function" if truncated else None), None

    def _callers(self, packet: "_Packet", subjects: Sequence[str], file: _File, extent: spans.Extent, cut: str | None) -> None:
        calls, unknown, cut = self._calls("callers", subjects, CALLER_PAGES, cut)
        path = file.path
        sites: dict[tuple[str, int], Mapping[str, Any]] = {}
        for call in sorted(calls, key=lambda row: row["identity"]):
            sites.setdefault((str(call["location"]["path"]), int(call["location"]["start_line"])), call)
        from_text, possible = ({}, 0) if sites else self._callers_from_text(file, extent)
        sites.update(from_text)
        section = _Section("call sites of the enclosing function", MAX_CALLERS, "without readable source")
        for site in sorted(sites, key=lambda site: (site[0] != path, site)):
            if section.full:
                section.further += 1
            else:
                packet.take(section, f"{site[0]}:{site[1]}", self._caller_block(sites[site]))
        by_name = sum(1 for call in calls if (call.get("matched_symbol") or {}).get("exact") is False)
        if not sites and cut is None:
            section.extra.append(f"none in the accepted code graph; {GRAPH_MISSES}")
        if from_text:
            section.extra.append("they come from the merged code graph" + (
                f", where {possible} of {len(from_text)} are only possible" if possible else ""))
        if by_name:
            section.extra.append(f"{by_name} found by name only and may call another function of that name")
        if unknown:
            section.extra.append(f"{unknown} indirect calls with an unknown target may reach it too")
        packet.close(section, cut)

    def _callers_from_text(self, file: _File, extent: spans.Extent
                           ) -> tuple[dict[tuple[str, int], Mapping[str, Any]], int]:
        """The callers in the merged code graph, which also has the calls read from the source text."""
        from appsec_review.review.source_reads import source_reads
        from appsec_review.review.verifier_context import RecordedCalls
        reader = source_reads(self.core, job_id=self.job_id) if self.settings.max_context_setup_bytes else None
        if reader is None:
            return {}, 0
        calls, _whole = RecordedCalls(self.core).callers(file.path, file.sha256, extent.begins, extent.last, _tail(extent.name))
        # Rank 3: nothing but the name says that the call leads here.
        known = {(call.path, call.line): call for call in reversed(calls)
                 if call.sited and call.path and call.line and call.rank < 3}
        sites = {}
        for (path, line), call in known.items():
            source = reader.file(path)[0]
            sites[path, line] = {
                "location": {"path": path, "start_line": line}, "payload": {"result": {"caller": {"display": call.caller}}},
                "file": source if source is not None and source.sha256 == call.sha256 else None}
        return sites, sum(1 for call in known.values() if call.rank)

    def _caller_block(self, call: Mapping[str, Any]) -> SourceBlock | None:
        file = call["file"] if "file" in call else self._related_file(str(call["location"]["path"]), call["identity"])[0]
        line = int(call["location"]["start_line"])
        if file is None or not 1 <= line <= len(file.lines):
            return None
        extent = self._extent(file, line)
        if extent is None or line > extent.last:
            first, last = _window(line, CALLER_WINDOW, 1, len(file.lines))
            return self._block("caller", file, first, last, name=_side(call, "caller").get("display") or None)
        if not extent.truncated and extent.last - extent.first < MAX_CALLER_LINES:
            return self._block("caller", file, extent.first, extent.last, name=extent.name)
        first, last = _window(line, CALLER_WINDOW, extent.first, extent.last)
        return self._block("caller", file, first, last, name=extent.name,
                           partial=f"the lines around the call at line {line}")

    def _types(self, packet: "_Packet", file: _File, first: int, last: int) -> None:
        section = _Section("types", MAX_TYPES, "without an accepted declaration")
        for name in type_names(file.lines, first, last, limit=last - first + 1):
            if section.full:
                section.further += 1
            else:
                packet.take(section, name, *self._type_block(name, file))
        packet.close(section, None)

    def _type_block(self, name: str, file: _File) -> tuple[SourceBlock | None, str | None]:
        """The declaration of a type, or as in ``_definition`` why it is unknown whether there is one."""
        found, failed = self._symbols(TYPE_KINDS, name=name, indexes=("analysis", "graph"))
        sites = {(item.path, item.line): item for item in found}
        blocks = []
        for item in sorted(sites.values(), key=lambda item: (item.path != file.path, item))[:MAX_SITES]:
            source, unread = ((file, None) if item.path == file.path
                              else self._related_file(item.path, item.identity))
            failed = failed or unread
            if source is None or not 1 <= item.line <= len(source.lines):
                continue
            first, last, _cut = function_extent(source.lines, item.line, source.path, max_lines=4 * MAX_TYPE_LINES)
            if item.kind not in ALIAS_KINDS and not any("{" in text for text in source.lines[first - 1:last]):
                continue                # a forward declaration
            block = self._type_lines(name, source, first, last)
            if item.path == file.path:
                return block, None
            blocks.append(block)
        if len(blocks) == 1 and len(sites) <= MAX_SITES:
            return blocks[0], None
        pattern = re.compile(rf"^\s*(?:typedef\s+)?(?:struct|class|union|enum)\s+{re.escape(name)}\b[^;]*$")
        for index, text in enumerate(file.lines, start=1):
            if pattern.match(text):
                first, last, _cut = function_extent(file.lines, index, file.path, max_lines=4 * MAX_TYPE_LINES)
                return self._type_lines(name, file, first, last), None
        return None, SEVERAL if len(blocks) > 1 or len(sites) > MAX_SITES else failed

    def _type_lines(self, name: str, file: _File, first: int, last: int) -> SourceBlock:
        end = min(last, first + MAX_TYPE_LINES - 1)
        return self._block("type", file, first, end, name=name,
                           partial=f"the first {MAX_TYPE_LINES} lines of the declaration" if end < last else None)


def secret_paths(leads: Iterable[Lead]) -> set[str]:
    return {str(lead.path) for lead in leads if lead.family == "secret" and lead.path}


def without_repeats(first: Sequence[SourceBlock], second: Sequence[SourceBlock]) -> list[SourceBlock]:
    """The blocks of the second look that show something the first look did not."""
    return [block for block in second if not any(shown.covers(block) for shown in first)]


__all__ = ["AcceptedLookSources", "LeadExcerpts", "Look", "MAIN_KINDS", "NO_TEXT", "RELATED_KINDS", "SourceBlock", "cited_places",
           "recorded_file", "secret_paths", "unread_gaps", "unread_reason", "without_repeats"]
