"""Components for programs that listen on the network and that no project file describes.

Components come from project files. Where a build tool of the code base generates those, they are not in the source, and
the program gets no component: nobody is asked about it. Here the code itself shows such a program: a first-party C or
C++ file that no component owns and no project lists opens a listening socket, or calls a method of a first-party class
that does. Its component is the folder of the program, and it has no manifest.

Nothing changes for the other components: a file that has an owner is never the reason for a new component, a new
component is never above the folder of another one unless its own program starts there, and it gets no file that a
project lists (:func:`appsec_review.jobs.file_owners.decide_ownership`).
"""
from __future__ import annotations

from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
import re
from typing import Any, NamedTuple

from appsec_review.jobs.component_ownership import resolve_ownership
from appsec_review.jobs.component_roots import under
from appsec_review.jobs.delivery_scope import source_in_scope
from appsec_review.jobs.job_security_tagging.code_text import code_lines
from appsec_review.jobs.job_security_tagging.socket_use import includes_test_framework, may_use_sockets, socket_use
from appsec_review.jobs.project_sources import ProjectListing, ProjectUnreadable, project_listing
from appsec_review.owasp_workbench.read_focus import SourceText, simple_name
from appsec_review.owasp_workbench.whole_source import FUNCTION, Code, WholeSource
from appsec_review.retrieval.source_resolution import MAX_SOURCE_BYTES, SourceUnreadable
from appsec_review.retrieval.source_text import SourceEncodingError, decode_source_text
from appsec_review.review.dispositions import FIRST_PARTY

FOUND_IN_SOURCE = "listening-source"
MAX_COMPONENTS = 20
MAX_FILES_BETWEEN = 2  # as in owasp_workbench.listening_calls: behind them are engines that use the network among other things
_MAX_FACTS, _MAX_NAMED = 5, 20
_C_LANGUAGES = frozenset({"C", "C++", "C/C++"})
_CATALOG_FIRST_PARTY = "FIRST_PARTY"

_ENTRY = re.compile(r"(?<![\w.>:~])(w?main|_tmain|w?WinMain|_tWinMain)\s*\(")
_SOCKET_WORD = re.compile(r"accept|listen|bind|recv|receive|http", re.IGNORECASE)
_HEAD = re.compile(r"((?:[A-Za-z_]\w*\s*(?:<[^<>;{}()]*>)?\s*::\s*)*)(~?[A-Za-z_]\w*)\s*\(")
_NO_TYPE = frozenset("""return new delete else throw case goto typename class struct enum union using namespace public private
    protected do in and or not co_return co_await co_yield operator""".split())
_DECLARES = re.compile(r"(?<![\w.>])((?:[A-Za-z_]\w*\s*::\s*)*[A-Za-z_]\w*)\s*(<[^;{}()]*>)?\s*(?:\bconst\b\s*)?[*&\s]*(?<!\w)\Z")
_MADE = re.compile(r"\s*=\s*(?:new\s+|(?:std\s*::\s*)?make_(?:unique|shared)\s*<\s*)((?:[A-Za-z_]\w*\s*::\s*)*[A-Za-z_]\w*)")
_FIRST_NAME = re.compile(r"<\s*(?:const\s+)?((?:[A-Za-z_]\w*\s*::\s*)*[A-Za-z_]\w*)")
_RECEIVER = re.compile(r"(?:(?P<outer>[\w\])]\s*(?:\.|->)\s*)|(?<!\w))(?P<name>[A-Za-z_]\w*)\s*(?:\[[^\[\]]*\]\s*)?(?P<by>\.|->)\s*\Z")
_OF_THIS = re.compile(r"(?<!\w)this\s*->\s*\Z")
_WRITTEN = re.compile(r"(?<![\w:])((?:[A-Za-z_]\w*\s*::\s*)+)\Z")


class _Called(NamedTuple):
    """A function by its name and its class; a free function has no class."""

    holder: str
    name: str


@dataclass(frozen=True, slots=True)
class SourceComponents:
    """The new components, by folder with their facts, and the listening files that still have none, by reason."""

    roots: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    gaps: tuple[str, ...] = ()
    shared: tuple[str, ...] = ()  # code that others call; the control assessment names it
    top: tuple[str, ...] = ()     # in the top folder, which holds everything else too; named there as well

    def records(self, known: int) -> list[dict[str, Any]]:
        """The catalog records, numbered after the components that are already ``known``."""
        return [{"component_id": f"component:{number:04d}", "root": root, "manifest": None, "manifest_sha256": None,
                 "found_by": FOUND_IN_SOURCE, "found_because": "; ".join(facts)}
                for number, (root, facts) in enumerate(self.roots.items(), known + 1)]


def source_components(files: Iterable[Mapping[str, Any]], components: Sequence[Mapping[str, Any]], *,
                      read: Callable[[str, str], bytes], root: Path | None = None) -> SourceComponents:
    """``read(path, sha256)`` returns verified bytes; the unverified tree at ``root`` only helps to choose files."""
    files = [item for item in files if source_in_scope(item)]
    code_files = {str(item["path"]): item for item in files if item.get("language") in _C_LANGUAGES}
    alone = {path for path, item in code_files.items() if _is_first_party(item)
             and resolve_ownership(path, components).status == "unowned"}
    if not alone:
        return SourceComponents()
    alone -= set(_listed(files, components, read).owners)
    if not alone:
        return SourceComponents()
    found = _Search(code_files, alone, read, root)
    found.climb()
    if not found.seeds:
        return SourceComponents()
    return _grouped(found, [str(item["root"]) for item in components])


def _is_first_party(item: Mapping[str, Any]) -> bool:
    return item.get("disposition", _CATALOG_FIRST_PARTY) == _CATALOG_FIRST_PARTY and not item.get("generated")


def _listed(files: Iterable[Mapping[str, Any]], components: Iterable[Mapping[str, Any]],
            read: Callable[[str, str], bytes]) -> ProjectListing:
    digests = {str(item["path"]): str(item["sha256"]) for item in files}

    def accepted(path: str, sha256: str | None) -> bytes:
        try:
            return read(path, sha256 or digests[path])
        except SourceUnreadable as exc:
            raise ProjectUnreadable(str(exc)) from exc

    return project_listing(
        [(str(item["component_id"]), str(item["manifest"]), str(item["manifest_sha256"])) for item in components
         if item.get("manifest") and item.get("manifest_sha256")],
        digests, accepted)


class _File(NamedTuple):
    path: str
    identity: str
    language: str
    disposition: str


class _Search:
    """From each line that listens to the files that call it, by the declared type of the object."""

    def __init__(self, files: Mapping[str, Mapping[str, Any]], alone: Collection[str],
                 read: Callable[[str, str], bytes], root: Path | None) -> None:
        self._files, self.alone, self._read = files, alone, read
        self.whole = WholeSource(
            [_File(path, path, str(item["language"]), FIRST_PARTY if _is_first_party(item) else "other")
             for path, item in sorted(files.items())], open_source=self._open, root=root)
        self._tests: set[str] = set()
        self.entries: set[str] = set()         # the unowned files in which a program starts
        self.seeds: dict[str, list[str]] = {}  # the unowned files that listen, and the facts that show it
        self.used: dict[str, set[str]] = {}    # a file with a function that listens -> the files that call it

    def _text(self, path: str) -> str | None:
        if int(self._files[path].get("size_bytes") or 0) > MAX_SOURCE_BYTES:
            return None
        try:
            text = decode_source_text(self._read(path, str(self._files[path]["sha256"]))).text
        except (SourceEncodingError, SourceUnreadable):
            return None  # the symbol index names it
        return text.replace("\r\n", "\n").replace("\r", "\n")

    def _open(self, path: str) -> SourceText:
        if (text := self._text(path)) is None:
            raise ValueError(f"{path}: source cannot be read as text")
        return SourceText(path, str(self._files[path]["sha256"]), text.split("\n"), (), None)

    def climb(self) -> None:
        reached: dict[_Called, dict[str, tuple[str, ...]]] = {}
        for path, item in sorted(self._files.items()):
            if not _is_first_party(item) or (text := self._text(path)) is None:
                continue
            lines = text.split("\n")
            if includes_test_framework(lines):
                self._tests.add(path)
                continue
            if path in self.alone and _ENTRY.search(text):
                code = self.whole.code(path)
                if any(code.holder(at.start()) is not None and code.defines_function(at[1]) for at in _ENTRY.finditer(code.text)):
                    self.entries.add(path)
            if not may_use_sockets(text):
                continue
            use = socket_use(code_lines(lines))
            # As the control assessment counts them: binding alone shows a receiver if nothing is connected.
            listens = () if use.local else use.listens or (() if use.connects else use.binds)
            for line in listens:
                fact = f"{path}:{line} listens, accepts or receives datagrams"
                self._seed(path, (fact,))
                code = self.whole.code(path)
                start = code.offset(line)
                words = [*_SOCKET_WORD.finditer(code.text, start, code.offset(line + 1) if line < len(lines) else len(code.text))]
                if function := _function_around(code, words[-1].start() if words else start):
                    reached.setdefault(function, {}).setdefault(path, (fact,))
        if not self.alone - self._tests:
            return
        frontier = reached
        for _ in range(MAX_FILES_BETWEEN):
            farther: dict[_Called, dict[str, tuple[str, ...]]] = {}
            # A method that only hands on to another one of its own file is no step.
            pending = dict(frontier)
            while pending:
                nearer: dict[_Called, dict[str, tuple[str, ...]]] = {}
                for called, places in sorted(pending.items()):
                    for path, line, caller in self._calls(called, places):
                        home = path if path in places else min(places)
                        facts = (f"{path}:{line} calls {'::'.join(filter(None, called))}", *places[home])
                        if path not in places:
                            for place in places:
                                self.used.setdefault(place, set()).add(path)
                        self._seed(path, facts)
                        if caller is None or path in reached.get(caller, {}) or path in farther.get(caller, {}):
                            continue
                        if path in places:
                            reached.setdefault(caller, {})[path] = facts
                            nearer.setdefault(caller, {})[path] = facts
                        else:
                            farther.setdefault(caller, {})[path] = facts
                pending = nearer
            for caller, places in farther.items():
                reached.setdefault(caller, {}).update(places)
            frontier = farther

    def _seed(self, path: str, facts: tuple[str, ...]) -> None:
        if path in self.alone:
            known = self.seeds.setdefault(path, [])
            known.extend(fact for fact in facts if fact not in known)

    def _calls(self, called: _Called, places: Collection[str]) -> Iterator[tuple[str, int, _Called | None]]:
        """Path, line and function of each call that is known to mean this function."""
        holder, name = called
        if name.startswith("~") or not self._is_known(called, places):
            return
        written = re.compile(rf"(?<![\w~]){re.escape(name)}\s*\(")
        for path, _, own, _, text in self.whole.holding(name):
            if not own or text is None or path in self._tests or not written.search(text):
                continue
            code = self.whole.code(path)
            for at in written.finditer(code.text):
                if code.holder(at.start()) is not None:
                    continue  # a declaration, or the head of a definition
                caller = _function_around(code, at.start())
                if self._means(code, at.start(), called, caller):
                    yield path, code.line(at.start()), caller

    def _is_known(self, called: _Called, places: Collection[str]) -> bool:
        """Whether the name stands for these functions only, and not also for one that doesn't listen."""
        holder, name = called
        if not holder:
            defined = [place for place in self.whole.look(name).places if place.kind == FUNCTION]
            return len(defined) == 1 and defined[0].path in places
        if self.whole.is_one_class(holder):
            return True
        members = self.whole.members(holder, name)
        return bool(members) and {place.path for place in members} <= set(places)

    def _means(self, code: Code, at: int, called: _Called, caller: _Called | None) -> bool:
        before = code.text[max(0, at - 300):at]
        own = caller.holder if caller else ""
        if receiver := _RECEIVER.search(before):
            if receiver["name"] == "this":
                return self._has(own, called)
            if receiver["outer"] and not _OF_THIS.search(before, 0, receiver.start("name")):
                return False  # a member of an object whose class isn't looked up
            return any(self._has(kind, called) for kind in self._types(code, at, receiver["name"], receiver["by"], own)[:1])
        if before.rstrip().endswith((".", "->")):
            return False
        if scope := _WRITTEN.search(before):
            return self._has(re.sub(r"\s", "", scope[1]).strip(":"), called)
        if before.rstrip().endswith("::"):
            return False  # the function of the system
        if called.holder:
            return self._has(own, called)
        return not (own and self.whole.declared(own, called.name))

    def _has(self, kind: str, called: _Called) -> bool:
        """Whether the method of this name of this class is the one that listens."""
        if not kind or not called.holder:
            return False
        if simple_name(kind) == called.holder:
            return True
        for level in self.whole.family(kind):
            if called.holder in map(simple_name, level):
                return True
            if any(self.whole.members(one, called.name) for one in level):
                return False  # it has its own
        return False

    def _types(self, code: Code, at: int, name: str, by: str, own: str) -> list[str]:
        """The class of a variable: as declared in the function, in its class or in the file, whichever is first."""
        found = []
        start = _function_start(code, at)
        uses = [use.start() for use in re.compile(rf"(?<![\w.>:~]){re.escape(name)}(?=\s*[;=,(){{\[:])").finditer(code.text, 0, at)]
        for use in reversed(uses):
            if use >= start and (kind := _type_at(code.text, use, name, by)):
                found.append(kind)
                break
        if own:
            for place in self.whole.declared(own, name):
                if (path := self.whole.identity(place.path)) and place.at >= 0:
                    found += filter(None, [_type_at(self.whole.code(path).text, place.at, name, by)])
        for use in uses:
            if use < start and code.holder(use) is not None and (kind := _type_at(code.text, use, name, by)):
                found.append(kind)
        return found

    def included_from(self, folder: str) -> str | None:
        """A file with an owner that includes a header of this folder, if the written path can mean no other header."""
        for header in sorted(self._files):
            if not under(header, folder) or not PurePosixPath(header).suffix.lower().startswith(".h"):
                continue
            name = PurePosixPath(header).name
            includes = re.compile(rf"(?m)^[ \t]*#[ \t]*include[ \t]*[<\"]([^>\"\n]*(?<![\w.-]){re.escape(name)})[>\"]")
            for path, _, own, _, text in self.whole.holding(name):
                if not own or text is None or path in self.alone or path in self._tests:
                    continue
                for included in includes.finditer(text):
                    written = re.sub(r"^(?:\.\.?/)+", "", included[1].replace("\\", "/"))
                    if [known for known in self._files if known == written or known.endswith("/" + written)] == [header]:
                        return path
        return None


def _body_of(code: Code, at: int) -> int | None:
    """The brace of the body of the function around this place."""
    for brace in reversed(code.around(at)):
        if brace not in code.scopes and not re.search(r"\bextern\s*\Z", code.text[max(0, brace - 40):brace]):
            return brace
    return None


def _function_start(code: Code, at: int) -> int:
    brace = _body_of(code, at)
    return at if brace is None else max(code.text.rfind(mark, 0, brace) for mark in ";{}") + 1


def _function_around(code: Code, at: int) -> _Called | None:
    if (brace := _body_of(code, at)) is None:
        return None
    for head in _HEAD.finditer(code.text, _function_start(code, at), brace):
        if head[2].startswith("__") or head[2] in {"alignas", "decltype", "noexcept"}:
            continue
        written = re.sub(r"\s|<[^<>]*>", "", head[1]).strip(":")
        outer = next((code.scopes[one][1] for one in code.around(brace - 1)
                      if one in code.scopes and code.scopes[one][0] in {"class", "struct"}), "")
        return _Called(simple_name(written or outer), head[2])
    return None


def _type_at(text: str, at: int, name: str, by: str) -> str:
    """The class that the declaration gives to the variable whose name is here, or nothing if this is none."""
    if (found := _DECLARES.search(text[max(0, at - 200):at])) is None or found[1] in _NO_TYPE:
        return ""
    if found[1] == "auto":
        made = _MADE.match(text, at + len(name))
        return re.sub(r"\s", "", made[1]) if made else ""
    if found[2] and by == "->" and (inner := _FIRST_NAME.match(found[2])):
        return re.sub(r"\s", "", inner[1])
    return re.sub(r"\s", "", found[1])


def _folder(path: str) -> str:
    return PurePosixPath(path).parent.as_posix()


def _program(folder: str, entries: Collection[str], roots: Collection[str]) -> str | None:
    """The nearest folder that holds the start of one program: directly, or in a single folder below it."""
    at = folder
    while at != ".":
        if at in entries:
            return at
        if any(under(root, at) for root in roots):
            return None
        below = {PurePosixPath(entry).relative_to(at).parts[0] for entry in entries if under(entry, at)}
        if below:
            return at if len(below) == 1 else None
        at = _folder(at)
    return None


def _grouped(found: _Search, known: Sequence[str]) -> SourceComponents:
    entries = {_folder(path) for path in found.entries}
    programs: dict[str, list[str]] = {}
    loose: dict[str, list[str]] = {}
    libraries: list[str] = []
    top: list[str] = []
    for path in sorted(found.seeds):
        if any(user not in found.alone for user in found.used.get(path, ())):
            libraries.append(path)
        elif (folder := _folder(path)) == ".":
            top.append(path)
        elif program := _program(folder, entries, known):
            programs.setdefault(program, []).append(path)
        else:
            loose.setdefault(folder, []).append(path)
    for folder, paths in sorted(loose.items()):
        around = next((root for root in sorted(programs, key=len, reverse=True) if under(folder, root)), None)
        if around is not None:
            programs[around] += paths
            continue
        outer = min((other for other in loose if under(folder, other)), key=len)
        if outer != folder:
            loose[outer] += paths
            loose[folder] = []
    for folder, paths in sorted(loose.items()):
        if not paths:
            continue
        if any(not under(user, folder) for path in paths for user in found.used.get(path, ())) or found.included_from(folder):
            libraries += paths
        else:
            programs[folder] = paths
    ordered = sorted(programs, key=lambda root: (root in loose, -len(programs[root]), root))
    return SourceComponents({root: _facts(found, programs[root]) for root in sorted(ordered[:MAX_COMPONENTS])},
                            _beyond_bound({root: programs[root] for root in ordered[MAX_COMPONENTS:]}),
                            tuple(sorted(libraries)), tuple(top))


def _facts(found: _Search, paths: Iterable[str]) -> tuple[str, ...]:
    return tuple(dict.fromkeys(fact for path in sorted(paths) for fact in found.seeds[path]))[:_MAX_FACTS]


def _beyond_bound(programs: Mapping[str, Collection[str]]) -> tuple[str, ...]:
    if not programs:
        return ()
    named = sorted(path for paths in programs.values() for path in paths)
    more = f"; {len(named) - _MAX_NAMED} more" if len(named) > _MAX_NAMED else ""
    return (f"components from source: {len(programs)} listening programs without a project file are beyond the bound of "
            f"{MAX_COMPONENTS} and got no component: {', '.join(named[:_MAX_NAMED])}{more}",)


__all__ = ["FOUND_IN_SOURCE", "MAX_COMPONENTS", "SourceComponents", "source_components"]
