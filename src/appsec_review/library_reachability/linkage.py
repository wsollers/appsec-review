"""How each library got into each binary. One result per (library copy, binary): versions can differ between binaries.

A binary contains a library only if the library's own code is in it: compiled files of a source copy, an archive, or
several of its functions under their exact names. A header, an import or a string isn't the library. A version is proven
only by something inside the same binary that nothing else in it contradicts.
"""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence, Set
from dataclasses import dataclass, field
from pathlib import Path
import re

from .callgraph import LIBRARY_FILE, SOURCE_FOLDER, Graph
from .inventory import FROM_COPY, GUESSED, PROVEN, UNKNOWN, WEAK, Copy, Signature, normal

COMPILED_IN, STATIC, DYNAMIC, DELAY, RUNTIME = "compiled_in", "static_lib", "dynamic_import", "delay_load", "runtime_load"
HEADERS_ONLY, RECIPE_ONLY, STRING_ONLY = "headers_only", "recipe_only", "string_only"
NOT_LINKED, NO_ANSWER = "not_linked", "unknown"
LINKED = frozenset((COMPILED_IN, STATIC, DYNAMIC, DELAY, RUNTIME))
CONTAINS = frozenset((COMPILED_IN, STATIC))
COMPLETE_SYMBOLS = frozenset(("pdb", "symtab"))
RENAMED = "library_string_without_its_functions"
SYMBOLS_MISSING = "library_string_but_symbols_missing"
CONTRADICTED = "functions_contradict_version"
PART_ONLY = "only_part_of_the_library"
MIN_FUNCTIONS = 3
MIN_NAMES = 2  # of the few functions that the library table lists


@dataclass(slots=True)
class Binary:
    """One linked file of the product."""
    identity: str
    name: str
    path: Path
    pdb: Path | None = None
    role: str = "unknown"
    role_reason: str = ""
    delivery: str = ""
    variant: str = ""
    file_names: tuple[str, ...] = ()


@dataclass(slots=True)
class Instance:
    """One library in one binary."""
    library: str
    binary: str
    linkage: str
    version: str = ""
    version_state: str = UNKNOWN
    version_reason: str = ""
    at_least: str = ""
    copy: str = ""
    copy_reason: str = ""
    evidence: list[dict] = field(default_factory=list)
    functions_expected: int = 0
    functions_found: int = 0
    provider: str = ""
    provided_by: str = ""
    conditions: list[str] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)
    modules: frozenset[int] = frozenset()
    spelling: str = ""  # how the binary writes the library's names, such as "z_{}"
    own_file: bool = False  # the binary is the library's own file

    def as_dict(self) -> dict:
        return {"instance_id": self.identity, "library": self.library, "binary": self.binary, "linkage": self.linkage,
                "version": self.version or None, "version_state": self.version_state, "version_reason": self.version_reason,
                "version_at_least": self.at_least or None, "copy_id": self.copy or None, "copy_reason": self.copy_reason,
                "library_file": self.provider or None, "provided_by": self.provided_by or None, "library_functions_known": self.functions_expected,
                "library_functions_in_binary": self.functions_found, "function_spelling": self.spelling or None, "recipe_conditions": self.conditions,
                "evidence": self.evidence, "gaps": self.gaps}

    @property
    def identity(self) -> str:
        return f"{self.library}@{self.version or 'unknown'}:{self.binary}"


@dataclass(slots=True)
class Place:
    """The parts of one binary that come from library copies, as its debug information names them."""
    known: bool = False
    compiled: dict[str, set[int]] = field(default_factory=dict)
    partial: dict[str, set[int]] = field(default_factory=dict)
    archived: dict[str, set[int]] = field(default_factory=dict)
    headers: set[str] = field(default_factory=set)
    archives: dict[str, set[int]] = field(default_factory=dict)
    counts: dict[int, int] = field(default_factory=dict)

    def functions(self, modules: Iterable[int]) -> int:
        return sum(self.counts.get(module, 0) for module in modules)

    def library_modules(self) -> set[int]:
        return set().union(*self.compiled.values(), *self.archived.values())


class Layout:
    """Finds the library copy that a path in debug information belongs to."""

    def __init__(self, copies: Iterable[Copy]):
        self._roots: dict[str, list[tuple[tuple[str, ...], str]]] = {}
        self._files: dict[str, frozenset[str]] = {}
        for copy in copies:
            root = copy.root.casefold().removeprefix("outside/")
            parts = tuple(root.split("/"))
            self._roots.setdefault(parts[-1], []).append((parts, copy.identity))
            self._files[copy.identity] = frozenset(path.casefold().removeprefix("outside/")[len(root):].lstrip("/") for path in copy.files)

    def _owner(self, path: str, *, listed: bool = True) -> tuple[str, str, int] | None:
        """Copy, folder above it and depth of its root. ``listed`` asks for a file that the captured copy has."""
        parts = path.replace("\\", "/").casefold().split("/")
        for end in range(len(parts), 0, -1):
            for root, identity in self._roots.get(parts[end - 1], ()):
                start = end - len(root)
                if start >= 0 and tuple(parts[start:end]) == root and (not listed or "/".join(parts[end:]) in self._files[identity]):
                    return identity, "/".join(parts[:start]), len(root)
        return None

    def place(self, graph: Graph) -> Place:
        place = Place(counts=dict(graph.store.execute("SELECT module,COUNT(*) FROM function WHERE module IS NOT NULL GROUP BY module")))
        sources: dict[int, list[str]] = {}
        for module, path in graph.store.execute("SELECT module,path FROM module_source"):
            place.known = True
            if module in place.counts:
                sources.setdefault(module, []).append(path)
        headers = [row[0] for row in graph.store.execute("SELECT path FROM header")]
        found = {path: self._owner(path) for path in {*headers, *(path for paths in sources.values() for path in paths)}}
        # A copy named by one folder, such as "zlib", only counts below the folder that the product was built in.
        above = Counter(item[1] for item in found.values() if item and item[2] > 1)
        usual = above.most_common(1)[0][0] if above else None

        def accepted(item: tuple[str, str, int] | None) -> str:
            return item[0] if item and (item[2] > 1 or usual is None or item[1] == usual) else ""

        objects = {number: (name, archive) for number, name, archive in graph.store.execute("SELECT id,name,object FROM module")}
        for module, paths in sources.items():
            owners = {path: accepted(found[path]) for path in paths}
            main = next((path for path in paths if _stem(path) == _stem(objects[module][0])), "")
            for identity in set(owners.values()) - {""}:
                whole = owners[main] == identity if main else all(owner == identity for owner in owners.values())
                (place.compiled if whole else place.partial).setdefault(identity, set()).add(module)
        place.headers = {accepted(found[path]) for path in headers} - {""}
        for module, (_name, archive) in objects.items():
            if place.counts.get(module) and _is_archive(archive):
                place.archives.setdefault(_base(archive).casefold(), set()).add(module)
                if identity := accepted(self._owner(archive, listed=False)):
                    place.archived.setdefault(identity, set()).add(module)
        return place


def _base(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1]


def _stem(path: str) -> str:
    return _base(path).rsplit(".", 1)[0].casefold()


def _is_archive(path: str) -> bool:
    return path.casefold().endswith((".lib", ".a"))


def _enough(found: int, known: int) -> bool:
    return found >= MIN_FUNCTIONS and found * 5 >= min(known, 50) or 0 < known < 6 and found * 2 >= known and found > 1


def _is_file(library: str, signature: Signature | None, name: str) -> bool:
    """Whether ``name`` is what the library's own DLL or shared object is called."""
    if signature is not None and signature.files:
        return signature.is_file(name)
    stem = normal(name.split(".", 1)[0])
    wanted = normal(library)
    return len(wanted) > 3 and wanted in {stem, stem.removeprefix("lib"), stem.removesuffix("d"), stem.rstrip("0123456789")}


def _imports(graph: Graph, known: Knowledge, own_names: Set[str]) -> list[tuple[str, bool, int]]:
    found = {}
    for library, delayed, count in graph.store.execute("SELECT library,delayed,COUNT(DISTINCT symbol) FROM import GROUP BY library,delayed"):
        if library:
            found[library] = bool(delayed), count
    for name in graph.meta["needed"]:
        found.setdefault(name.lower(), (False, 0))
    return [(name, delayed, count) for name, (delayed, count) in sorted(found.items())
            if name not in own_names and _is_file(known.library, known.signature, name)]


@dataclass(slots=True)
class Knowledge:
    """What is known about one library across the whole product."""
    library: str
    signature: Signature | None
    copies: list[Copy]
    names: dict[str, frozenset[str]]
    archives: dict[str, frozenset[str]]
    recipe: list[dict]
    link_inputs: Mapping[str, Sequence[str]]


@dataclass(slots=True)
class _Case:
    """One library and one binary, with the facts that every rule below needs."""
    graph: Graph
    known: Knowledge
    place: Place
    base: Instance
    names: dict[str, set[int | None]]
    strong: list[str]
    weak: list[str]
    clues: list[dict]
    own_file: bool
    file_version: str
    taken: set[int] = field(default_factory=set)
    spare: list[str] = field(default_factory=list)

    @property
    def signature(self) -> Signature | None:
        return self.known.signature

    def contradiction(self, version: str, modules: Set[int] | None = None) -> str:
        """Why the functions or the file name of this binary don't fit ``version``."""
        if self.signature is None or not version:
            return ""
        here = {name for name, places in self.names.items() if (places & modules if modules is not None else places - self.taken)}
        mine = _numbers(version)
        for name, since in self.signature.since:
            if name in here and mine < _numbers(since):
                return f"it has {name}, which came with {since}"
        for name, until in self.signature.until:
            if name in here and mine > _numbers(until):
                return f"it has {name}, which is gone after {until}"
        if modules is None and self.file_version and mine[:len(_numbers(self.file_version))] != _numbers(self.file_version):
            return f"the file name says {self.file_version}"
        return ""

    def at_least(self, modules: Set[int] | None = None) -> str:
        since = [version for name, version in (self.signature.since if self.signature else ())
                 if (places := self.names.get(name)) and (places & modules if modules is not None else places - self.taken)]
        return max(since, key=_numbers, default="")


def _numbers(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in re.findall(r"\d+", version))


def link(binary: Binary, graph: Graph, known: Knowledge, place: Place | None = None) -> list[Instance]:
    """Instances of one library in one binary; an empty list means that nothing at all points to it."""
    signature = known.signature
    own_names = {binary.name.lower(), str(graph.meta["soname"]).lower()}
    own_file = next((name for name in sorted(own_names) if name and _is_file(known.library, signature, name)), "")
    markers = {}
    for strength, version, text in graph.store.execute("SELECT strength,version,text FROM marker WHERE library=? ORDER BY 1,2,3", (known.library,)):
        markers.setdefault((strength, version), text)
    inputs = [item for item in known.link_inputs.get(binary.name, ()) if signature is not None and signature.is_file(item.rsplit("/", 1)[-1])
              or any(item.endswith("/" + name) or item == name for name in known.archives)]
    clues = [{"kind": "string", "strength": strength, "version": version or None, "text": text.strip("\0 ")[:120]}
             for (strength, version), text in sorted(markers.items())]
    if inputs:
        clues.append({"kind": "link_command", "inputs": sorted(set(inputs))[:4]})
    dated = [name for name, _version in (*signature.since, *signature.until)] if signature else []
    case = _Case(graph, known, place or Place(),
                 Instance(known.library, binary.identity, "", functions_expected=len(signature.functions) if signature else 0,
                          conditions=sorted({" and ".join(row["conditions"]) or "always" for row in _linking(known.recipe)}), own_file=bool(own_file)),
                 graph.plain_functions([*signature.functions, *dated])
                 if signature else {},
                 sorted(version for strength, version in markers if strength == "strong" and version),
                 sorted(version for strength, version in markers if strength == "weak" and version), clues,
                 bool(own_file), _file_version(own_file) if own_file and graph.meta["format"] == "pe" else "")
    case.spare = list(case.strong)
    found = _from_copies(case)
    found += _loose(case, bool(found))
    if found:
        return _merged(found)
    return _outside(case, binary, _imports(graph, known, own_names), bool(inputs), {strength for strength, _version in markers})


def _from_copies(case: _Case) -> list[Instance]:
    """Copies whose files or archives the debug information of the binary names."""
    found = []
    place = case.place
    for copy in case.known.copies:
        whole = place.compiled.get(copy.identity, set()) | place.archived.get(copy.identity, set())
        part = place.partial.get(copy.identity, set())
        if not place.compiled.get(copy.identity) and not part and place.functions(whole) < MIN_FUNCTIONS:
            continue
        modules = frozenset(whole | part)
        case.taken |= modules
        archives = _archives(case.graph, modules)
        compiled = bool(place.compiled.get(copy.identity)) or not whole
        entry = _copy_of(case.base, linkage=STATIC if archives else COMPILED_IN, copy=copy.identity, modules=modules,
                         copy_reason="source files in the debug information" if compiled else "archive in the folder of this copy",
                         functions_expected=len(case.known.names.get(copy.identity, ())) or case.base.functions_expected,
                         functions_found=place.functions(whole), version=copy.version)
        entry.evidence = [{"kind": "pdb_module", "object": _object(case.graph, min(modules)), "modules": len(modules),
                           "functions": place.functions(whole), **({"archive": archives[0]} if archives else {})}, *case.clues]
        if not whole or case.signature and case.signature.functions and not any(places & modules for places in case.names.values()):
            entry.gaps.append(PART_ONLY)
            if not copy.version:  # only the folder is called like the library: it may as well be the product's own binding to it
                entry.linkage = NO_ANSWER
        entry.at_least = case.at_least(modules)
        if copy.version:
            if copy.version_state == PROVEN:
                entry.version_state, entry.version_reason = FROM_COPY, "version macro of the source copy that the debug information names"
            else:
                entry.version_state, entry.version_reason = GUESSED, "folder name of the source copy that the debug information names"
            if why := case.contradiction(copy.version, modules):
                entry.gaps.append(CONTRADICTED)
                entry.version_state, entry.version_reason = GUESSED, f"version of the source copy, but {why}"
            elif copy.version in case.strong:
                entry.version_state, entry.version_reason = PROVEN, "version of the source copy and a version string that only the library writes"
            if copy.version in case.spare:
                case.spare.remove(copy.version)
        found.append(entry)
    return found


def _loose(case: _Case, held: bool) -> list[Instance]:
    """The library in a binary although no source copy could be tied to its code: prebuilt archives and other products."""
    signature, place = case.signature, case.place
    functions = frozenset(signature.functions if signature else ())
    rest = {name: places - case.taken for name, places in case.names.items() if name in functions and places - case.taken}
    spelling = ""
    if len(rest) < MIN_NAMES and (case.spare or case.clues and not held):
        spelling, rest = _renamed(case, rest)
    modules = {module for places in rest.values() for module in places if module is not None}
    named = {module for name, items in place.archives.items() if signature is not None and signature.is_file(name) for module in items} - case.taken
    evidence: list[dict] = []
    fitting: list[Copy] = []
    archive = ""
    if case.own_file and not held:
        evidence.append({"kind": "library_file"})
    if len(rest) >= MIN_NAMES:
        evidence.append({"kind": "library_functions", "found": len(rest), "known": len(signature.functions), "examples": sorted(rest)[:5],
                         **({"spelling": spelling} if spelling else {})})
        for name, items in place.archives.items():
            if items & modules and normal(case.known.library) in normal(_stem(name)):  # other archives hold several libraries
                modules |= items - case.taken
        modules |= _neighbours(case.graph, modules, signature.folders) - case.taken
    if place.functions(named) >= MIN_FUNCTIONS:
        modules |= named
    if not held and not place.known:
        fitting, archive, row = _fitting(case)
        evidence += [row] if row and len(rest) < MIN_NAMES else []
    archives = _archives(case.graph, modules)
    if not evidence and place.functions(named) < MIN_FUNCTIONS:
        if held and case.spare:
            return [_copy_of(case.base, linkage=STRING_ONLY, version=version, version_state=GUESSED, evidence=list(case.clues), gaps=[RENAMED],
                             version_reason="version string of the library, but no function of a second copy was found") for version in case.spare]
        return []
    if modules:
        evidence.append({"kind": "pdb_module", "object": _object(case.graph, min(modules)), "modules": len(modules),
                         "functions": place.functions(modules), **({"archive": archives[0]} if archives else {})})
    if archive:
        evidence.append({"kind": "archive_with_same_functions", "archive": archive, "named_in_link_command": any(row["kind"] == "link_command" for row in case.clues)})
    base = _copy_of(case.base, linkage=STATIC if archives or archive else COMPILED_IN, evidence=[*evidence, *case.clues], modules=frozenset(modules), spelling=spelling,
                    functions_found=max(place.functions(modules), len(rest)))
    if not base.functions_found:
        base.functions_found = max((row.get("found", 0) for row in evidence), default=0)
    return _versions(case, base, fitting)


def _renamed(case: _Case, rest: dict[str, set[int | None]]) -> tuple[str, dict[str, set[int | None]]]:
    """A copy whose build gave all its functions a prefix or a suffix, so that it can live beside another copy."""
    signature = case.signature
    if signature is None:
        return "", rest
    best = max(((len(names), spelling) for spelling, names in case.graph.renamed(signature.functions).items() if spelling != "{}"), default=(0, ""))
    if best[0] < MIN_NAMES:
        return "", rest
    spelling = best[1]
    dated = [name for name, _version in (*signature.since, *signature.until)]
    places = case.graph.plain_functions(spelling.format(name) for name in (*signature.functions, *dated))
    for name in (*signature.functions, *dated):
        if spelling.format(name) in places:
            case.names[name] = case.names.get(name, set()) | places[spelling.format(name)]
    return spelling, {name: places[spelling.format(name)] for name in signature.functions if spelling.format(name) in places}


def _fitting(case: _Case) -> tuple[list[Copy], str, dict | None]:
    """Copies and archives whose functions the binary has. Only for binaries that don't name their source files."""
    graph, known = case.graph, case.known
    folders = [f"/{path.casefold()}/" for path in graph.mentions(SOURCE_FOLDER)]
    fitting, best = [], (0, 0, [])
    for copy in known.copies:
        names = known.names.get(copy.identity, frozenset())
        if not copy.compiled or not names:
            continue
        root = f"/{copy.root.casefold().removeprefix('outside/')}/"
        # Behind a matching folder the last part of a C++ name is enough. Without one it says nothing.
        present = graph.names_among(names) if any(root in folder for folder in folders) else graph.plain_functions(names)
        if _enough(len(present), len(names)):
            fitting.append(copy)
            best = max(best, (len(present), len(names), sorted(present)[:5]))
    archive = ""
    for name, symbols in sorted(known.archives.items()):
        present = graph.plain_functions(symbols)
        if _enough(len(present), len(symbols)):
            archive = archive or name
            best = max(best, (len(present), len(symbols), sorted(present)[:5]))
    row = {"kind": "library_functions", "found": best[0], "known": best[1], "examples": best[2]} if best[0] else None
    return fitting, archive, row


def _versions(case: _Case, base: Instance, fitting: Sequence[Copy]) -> list[Instance]:
    """The version of code that no source file names, from the strongest evidence inside the binary."""
    signature = case.signature
    base.at_least = case.at_least()
    if case.spare:
        if len(case.spare) > 1:
            base.gaps.append("several_version_strings")
        found = []
        for version in case.spare:
            copy = next((item for item in fitting if item.version == version), None)
            entry = _copy_of(base, version=version, version_state=PROVEN, version_reason="version string that only the library writes",
                             **({"copy": copy.identity, "copy_reason": "version string and functions of this copy"} if copy else {}))
            if why := case.contradiction(version):
                entry.version_state, entry.version_reason = GUESSED, f"version string of the library, but {why}"
                entry.gaps.append(CONTRADICTED)
            elif len(case.spare) > 1:
                entry.version_state, entry.version_reason = GUESSED, "one of several version strings of the library"
            found.append(entry)
        if fitting and not any(entry.copy for entry in found):
            found[0].gaps.append("source_copy_has_another_version")
        return found
    resource = _resource_version(case) if case.own_file else ""
    if resource and not case.contradiction(resource):
        return [_copy_of(base, version=resource, version_state=PROVEN, version_reason="version resource of the library's own file")]
    copies = [copy for copy in case.known.copies if copy.version and not case.contradiction(copy.version)]
    if case.file_version:
        used = sorted({copy.version for copy in copies})
        if len(used) == 1:
            return [_copy_of(base, version=used[0], version_state=FROM_COPY,
                             version_reason=f"the file name says {case.file_version}, and the source has this version of its headers")]
        return [_copy_of(base, version=f"{case.file_version}.0", version_state=GUESSED,
                         version_reason=f"the file name says {case.file_version}; the last number isn't known")]
    chosen, state, reason, how = [], GUESSED, "", ""
    if fitting:
        chosen = [copy for copy in fitting if copy in copies]
        folders = [f"/{path.casefold()}/" for path in case.graph.mentions(SOURCE_FOLDER)]
        named = [copy for copy in chosen if any(f"/{copy.root.casefold().removeprefix('outside/')}/" in folder for folder in folders)]
        if named:
            chosen, state, how = named, FROM_COPY, "source folder in the debug information"
            reason = "version of the source copy that the debug information names"
        else:
            reason = how = "its functions fit this source copy"
        if len(chosen) > 1:
            base.gaps.append("several_source_copies_fit")
            state, how = GUESSED, "one of several copies that fit"
    elif case.place.headers:
        chosen = [copy for copy in copies if copy.identity in case.place.headers]
        reason, how = "the build used the headers of this version; the library's code wasn't checked", "its headers are in the debug information"
        if signature is not None and signature.single_file:
            state, reason = FROM_COPY, "version of the source copy that the debug information names"
        chosen = chosen if len({copy.version for copy in chosen}) == 1 else []
    elif case.own_file and len({copy.version for copy in copies}) == 1:
        chosen, reason, how = copies[:1], "the only copy of it in the source; the file itself doesn't say", "only copy in the source"
    if chosen:
        return [_copy_of(base, copy=copy.identity, copy_reason=how, version=copy.version, version_reason=reason,
                         version_state=GUESSED if copy.version_state != PROVEN else state) for copy in chosen]
    if len(case.weak) == 1 and not case.contradiction(case.weak[0]):
        return [_copy_of(base, version=case.weak[0], version_state=WEAK, version_reason="number next to the library's name in the binary")]
    return [_copy_of(base, version_reason="nothing in this binary tells the version")]


def _outside(case: _Case, binary: Binary, imports: Sequence[tuple[str, bool, int]], in_command: bool, strengths: Set[str]) -> list[Instance]:
    """The binary doesn't contain the library. What else points to it?"""
    graph, known, base = case.graph, case.known, case.base
    base.evidence = list(case.clues)
    complete = graph.meta["symbols"] in COMPLETE_SYMBOLS
    if imports:
        name, delayed, count = imports[0]
        base.linkage, base.provider = DELAY if delayed else DYNAMIC, name
        base.evidence.insert(0, {"kind": "delay_import_table" if delayed else "import_table", "file": name, "symbols": count})
        return [base]
    if loaded := _loads(graph, case.signature, binary):
        base.linkage, base.provider = RUNTIME, loaded
        base.evidence.append({"kind": "file_name_and_loader", "file": loaded})
        return [base]
    if strengths & {"strong", "present"}:
        # Its functions can be there under other names (a prefix macro), so this isn't "not linked".
        base.linkage = STRING_ONLY
        base.gaps.append(RENAMED if complete else SYMBOLS_MISSING)
        return [_copy_of(base, version=version, version_state=GUESSED, version_reason="version string of the library, but none of its functions was found")
                for version in case.strong] or [base]
    if used := [copy for copy in known.copies if copy.identity in case.place.headers]:
        return _merged(_copy_of(base, linkage=HEADERS_ONLY, copy=copy.identity, copy_reason="its headers are in the debug information", version=copy.version,
                                version_state=FROM_COPY if copy.version_state == PROVEN else GUESSED if copy.version else UNKNOWN,
                                version_reason="version of the headers" if copy.version else "", evidence=[{"kind": "headers"}, *base.evidence])
                       for copy in used)
    if in_command and complete:
        base.linkage = RECIPE_ONLY
    elif strengths:
        base.linkage = STRING_ONLY
    elif known.recipe or in_command or known.copies:
        base.linkage = NOT_LINKED if complete or graph.meta["managed"] else NO_ANSWER
    else:
        return []
    return [base]


def _merged(items: Iterable[Instance]) -> list[Instance]:
    """One instance per version; two folders with the same version are one library."""
    found: dict[str, Instance] = {}
    for item in items:
        first = found.setdefault(item.identity, item)
        if first is not item:
            first.modules |= item.modules
            first.functions_found += item.functions_found
            first.evidence += [row for row in item.evidence if row not in first.evidence]
            first.gaps = sorted({*first.gaps, *item.gaps})
    return list(found.values())


def _neighbours(graph: Graph, modules: Set[int], folders: Set[str]) -> set[int]:
    """Modules whose objects lie in the same library folder. Only some modules hold one of the few functions that identify a library."""
    paths = {number: name.replace("\\", "/").casefold().split("/")[:-1] for number, name in graph.store.execute("SELECT id,name FROM module")}
    roots = {tuple(path[:end]) for path in (paths[module] for module in modules)
             if (end := max((at for at, part in enumerate(path, 1) if normal(part) in folders), default=0))}
    return {number for number, path in paths.items() if any(tuple(path[:len(root)]) == root for root in roots)}


def _archives(graph: Graph, modules: Iterable[int]) -> list[str]:
    """Archives that the modules came from, the one with most modules first."""
    counts: Counter[str] = Counter()
    for module in modules:
        path = graph.store.execute("SELECT object FROM module WHERE id=?", (module,)).fetchone()[0]
        if _is_archive(path):
            counts[_base(path)] += 1
    return [name for name, _count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))]


def _object(graph: Graph, module: int) -> str:
    return _base(graph.store.execute("SELECT name FROM module WHERE id=?", (module,)).fetchone()[0])


_IN_FILE_NAME = re.compile(r"[-_](\d+)[_.](\d+)(?:[-_.]|$)")
_PYTHON = re.compile(r"python(\d)(\d+)(?:_d)?\.dll", re.IGNORECASE)
_RELEASE = re.compile(r"\d+(?:\.\d+){1,3}[a-z]{0,2}")


def _file_version(name: str) -> str:
    """``Name-2_2.dll`` is version 2.2 and ``python311.dll`` is 3.11."""
    match = _PYTHON.fullmatch(name) or _IN_FILE_NAME.search(name.rsplit(".", 1)[0])
    return f"{match.group(1)}.{match.group(2)}" if match else ""


def _resource_version(case: _Case) -> str:
    fields = case.graph.meta.get("version") or {}
    for key in ("ProductVersion", "FileVersion"):
        text = re.sub(r"\s*,\s*", ".", fields.get(key, "").strip())
        if match := _RELEASE.match(text):
            version = match.group()
            version = version.removesuffix(".0") if version.count(".") == 3 else version
            if any(_numbers(version)):
                return version
    return ""


def _linking(rows: Sequence[Mapping]) -> Sequence[Mapping]:
    """The recipe lines that link the library; if none does so recognisably, all that name it."""
    return [row for row in rows if row.get("links")] or rows


def _loads(graph: Graph, signature: Signature | None, binary: Binary) -> str:
    """The library file that a binary which loads files at run time names, if any."""
    if signature is None or not signature.files:
        return ""
    return next((name for name in graph.mentions(LIBRARY_FILE) if signature.is_file(name) and name.lower() != binary.name.lower()), "")


def _copy_of(base: Instance, **changes: object) -> Instance:
    values = {name: getattr(base, name) for name in Instance.__slots__}
    values.update(evidence=list(base.evidence), gaps=list(base.gaps), conditions=list(base.conditions))
    values.update(changes)
    return Instance(**values)


def provide_versions(instances: Sequence[Instance], names: Mapping[str, Iterable[str]], copies: Iterable[Copy]) -> None:
    """A dynamic import has the version of the library file that the product ships, if it is among the binaries."""
    headers: dict[str, list[Copy]] = {}
    for copy in copies:
        if copy.version:
            headers.setdefault(copy.library, []).append(copy)
    by_file = {}
    for item in instances:
        if item.linkage in CONTAINS:
            for name in names.get(item.binary, (item.binary,)):
                by_file[(item.library, name.lower())] = item
    for item in instances:
        source = by_file.get((item.library, item.provider.lower())) if item.provider else None
        if source is not None:
            item.version, item.version_state, item.version_reason = source.version, source.version_state, f"version of {source.binary}"
            item.copy, item.copy_reason = source.copy, source.copy_reason
            item.provided_by = source.binary
        elif item.linkage in LINKED - CONTAINS:
            item.gaps.append("library_file_not_among_binaries")
            named = _numbers(_file_version(item.provider))
            found = [copy for copy in headers.get(item.library, []) if _numbers(copy.version)[:len(named)] == named]
            if len({copy.version for copy in found}) == 1:
                item.version, item.version_state = found[0].version, GUESSED
                item.version_reason = "headers that the build used; the library file itself wasn't checked"
                item.copy, item.copy_reason = found[0].identity, "only copy of its headers"
