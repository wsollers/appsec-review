"""How each library got into each binary. One result per (library copy, binary): versions can differ between binaries."""
from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path

from .callgraph import LIBRARY_FILE, SOURCE_FOLDER, Graph
from .inventory import GUESSED, PROVEN, UNKNOWN, WEAK, Copy, Signature

COMPILED_IN, STATIC, DYNAMIC, DELAY, RUNTIME = "compiled_in", "static_lib", "dynamic_import", "delay_load", "runtime_load"
RECIPE_ONLY, STRING_ONLY, NOT_LINKED, NO_ANSWER = "recipe_only", "string_only", "not_linked", "unknown"
LINKED = frozenset((COMPILED_IN, STATIC, DYNAMIC, DELAY, RUNTIME))
CONTAINS = frozenset((COMPILED_IN, STATIC))
COMPLETE_SYMBOLS = frozenset(("pdb", "symtab"))
RENAMED = "library_string_without_its_functions"
MIN_FUNCTIONS = 3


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

    def as_dict(self) -> dict:
        return {"instance_id": self.identity, "library": self.library, "binary": self.binary, "linkage": self.linkage,
                "version": self.version or None, "version_state": self.version_state, "version_reason": self.version_reason,
                "version_at_least": self.at_least or None, "copy_id": self.copy or None, "copy_reason": self.copy_reason,
                "library_file": self.provider or None, "provided_by": self.provided_by or None, "library_functions_known": self.functions_expected,
                "library_functions_in_binary": self.functions_found, "recipe_conditions": self.conditions,
                "evidence": self.evidence, "gaps": self.gaps}

    @property
    def identity(self) -> str:
        return f"{self.library}@{self.version or 'unknown'}:{self.binary}"


def _enough(found: int, known: int) -> bool:
    return found >= MIN_FUNCTIONS and found * 20 >= min(known, 60) or 0 < known < 6 and found * 2 >= known and found > 1


def _paths_in(graph: Graph, roots: Sequence[str]) -> set[str]:
    """Copies whose folder is named in the PDB modules or the debug strings of the binary."""
    found: set[str] = set()
    paths = [row[0].replace("\\", "/") for row in graph.store.execute("SELECT DISTINCT path FROM module_source")]
    wanted = {root: f"/{root.casefold().removeprefix('outside/')}/" for root in roots}
    for path in paths or graph.mentions(SOURCE_FOLDER):
        text = f"/{path.casefold()}/"
        found.update(root for root, folder in wanted.items() if folder in text)
    return found


def _module_evidence(graph: Graph, names: Iterable[str]) -> tuple[str, dict | None]:
    """Whether the PDB module that holds a library function came from an archive."""
    for name in names:
        row = graph.store.execute("SELECT m.name,m.object FROM name n JOIN function f ON f.rva=n.rva JOIN module m ON m.id=f.module "
                                  "WHERE n.short=? LIMIT 1", (name,)).fetchone()
        if row is None:
            continue
        library = row[1].replace("\\", "/").rsplit("/", 1)[-1]
        item = row[0].replace("\\", "/").rsplit("/", 1)[-1]
        if library.casefold().endswith((".lib", ".a")):
            return STATIC, {"kind": "pdb_module", "object": item, "archive": library}
        return COMPILED_IN, {"kind": "pdb_module", "object": item}
    return "", None


def _imports(graph: Graph, signature: Signature | None, own_names: frozenset[str]) -> list[tuple[str, bool, int]]:
    found = {}
    for library, delayed, count in graph.store.execute("SELECT library,delayed,COUNT(DISTINCT symbol) FROM import GROUP BY library,delayed"):
        if library:
            found[library] = bool(delayed), count
    for name in graph.meta["needed"]:
        found.setdefault(name.lower(), (False, 0))
    return [(name, delayed, count) for name, (delayed, count) in sorted(found.items())
            if name not in own_names and signature is not None and signature.is_file(name)]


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


def link(binary: Binary, graph: Graph, known: Knowledge) -> list[Instance]:
    """Instances of one library in one binary; an empty list means that nothing at all points to it."""
    signature = known.signature
    markers = {}
    for strength, version, text in graph.store.execute("SELECT strength,version,text FROM marker WHERE library=?", (known.library,)):
        markers.setdefault((strength, version), text)
    evidence: list[dict] = []
    all_names = frozenset().union(*known.names.values()) if known.names else frozenset()
    expected = all_names or frozenset(signature.functions if signature else ())
    present = graph.names_among(expected)
    complete = graph.meta["symbols"] in COMPLETE_SYMBOLS
    imports = _imports(graph, signature, frozenset((binary.name.lower(), str(graph.meta["soname"]).lower())))
    inputs = [item for item in known.link_inputs.get(binary.name, ()) if signature is not None and signature.is_file(item.rsplit("/", 1)[-1])
              or any(item.endswith("/" + name) or item == name for name in known.archives)]
    linkage = loaded = ""
    if _enough(len(present), len(expected)):
        linkage, row = _module_evidence(graph, sorted(present)[:50])
        evidence.append({"kind": "library_functions", "found": len(present), "known": len(expected), "examples": sorted(present)[:5]})
        if row is not None:
            evidence.append(row)
        archive = next((name for name, symbols in sorted(known.archives.items()) if len(symbols & present) >= min(MIN_FUNCTIONS, len(present))), "")
        if not linkage:
            linkage = STATIC if archive else COMPILED_IN
            if archive:
                evidence.append({"kind": "archive_with_same_functions", "archive": archive, "named_in_link_command": bool(inputs)})
    elif imports:
        name, delayed, count = imports[0]
        linkage = DELAY if delayed else DYNAMIC
        evidence.append({"kind": "delay_import_table" if delayed else "import_table", "file": name, "symbols": count})
    strong = sorted(version for strength, version in markers if strength == "strong" and version)
    present_marker = any(strength in ("strong", "present") for strength, _version in markers)
    for (strength, version), text in sorted(markers.items()):
        evidence.append({"kind": "string", "strength": strength, "version": version or None, "text": text.strip("\0 ")[:120]})
    if inputs:
        evidence.append({"kind": "link_command", "inputs": sorted(set(inputs))[:4]})
    if not linkage:
        if present_marker and not complete:
            linkage = COMPILED_IN
            evidence.append({"kind": "string_only_symbols_missing"})
        elif loaded := _loads(graph, signature, binary):
            linkage = RUNTIME
            evidence.append({"kind": "file_name_and_loader", "file": loaded})
        elif present_marker:
            linkage = STRING_ONLY
        elif inputs and complete:
            linkage = RECIPE_ONLY
        elif markers:
            linkage = STRING_ONLY
        elif known.recipe or inputs or known.copies:
            linkage = NOT_LINKED if complete or graph.meta["managed"] else NO_ANSWER
        else:
            return []
    base = Instance(known.library, binary.identity, linkage, evidence=evidence, functions_expected=len(expected), functions_found=len(present),
                    conditions=sorted({" and ".join(row["conditions"]) or "always" for row in _linking(known.recipe)}))
    if linkage in (DYNAMIC, DELAY, RUNTIME):
        base.provider = imports[0][0] if imports else loaded
    if linkage == STRING_ONLY and present_marker:
        # Its functions can be there under other names (a prefix macro), so this isn't "not linked".
        base.gaps.append(RENAMED)
        base.version = strong[0] if len(strong) == 1 else ""
        base.version_state, base.version_reason = (PROVEN, "version string that only the library writes") if base.version else (UNKNOWN, "")
        return [base]
    if linkage not in CONTAINS:
        return [base]
    return _versions(base, binary, graph, known, present, strong)


def _linking(rows: Sequence[Mapping]) -> Sequence[Mapping]:
    """The recipe lines that link the library; if none does so recognisably, all that name it."""
    return [row for row in rows if row.get("links")] or rows


def _loads(graph: Graph, signature: Signature | None, binary: Binary) -> str:
    """The library file that a binary which loads files at run time names, if any."""
    if signature is None or not signature.files:
        return ""
    return next((name for name in graph.mentions(LIBRARY_FILE) if signature.is_file(name) and name.lower() != binary.name.lower()), "")


def _versions(base: Instance, binary: Binary, graph: Graph, known: Knowledge, present: set[str], strong: Sequence[str]) -> list[Instance]:
    """Tie the binary to a source copy and a version. More than one is possible, for example inside a UI framework."""
    copies = known.copies
    chosen: list[tuple[Copy, str]] = []
    if copies:
        named = _paths_in(graph, [item.root for item in copies])
        if named:
            chosen = [(item, "source path in the debug information") for item in copies if item.root in named]
        else:
            fitting = [item for item in copies if _enough(len(known.names.get(item.identity, frozenset()) & present),
                                                           len(known.names.get(item.identity, ())))]
            if len(fitting) == 1:
                chosen = [(fitting[0], "its functions, and no other copy was compiled" if len(copies) == 1 else "only copy whose functions fit")]
            elif fitting:
                by_marker = [item for item in fitting if item.version in strong]
                if by_marker:
                    chosen = [(item, "version string of the library") for item in by_marker]
                else:
                    base.gaps.append("several_source_copies_fit")
                    chosen = [(item, "one of several copies that fit") for item in fitting]
    found: list[Instance] = []
    used: set[str] = set()
    ambiguous = "several_source_copies_fit" in base.gaps
    for item, reason in chosen:
        if strong and item.version and item.version not in strong:
            base.gaps.append(f"copy_version_{item.version}_differs_from_binary")
            continue
        entry = _copy_of(base, copy=item.identity, copy_reason=reason, version=item.version)
        if item.version and item.version in strong:
            entry.version_state, entry.version_reason = PROVEN, "version macro of the compiled copy and a version string that only the library writes"
        elif item.version:
            entry.version_state = GUESSED if ambiguous else item.version_state
            entry.version_reason = {PROVEN: "version macro of the compiled copy"}.get(item.version_state, "folder name of the compiled copy")
        used.add(item.version)
        found.append(entry)
    for version in strong:
        if version not in used:
            found.append(_copy_of(base, version=version, version_state=PROVEN, version_reason="version string that only the library writes"))
    if not found:
        weak = sorted(row["version"] for row in base.evidence if row["kind"] == "string" and row["strength"] == "weak" and row["version"])
        entry = _copy_of(base)
        if len(weak) == 1:
            entry.version, entry.version_state, entry.version_reason = weak[0], WEAK, "number next to the library's name in the binary"
        since = [version for name, version in (known.signature.since if known.signature else ()) if graph.functions_named(name)]
        entry.at_least = max(since, key=lambda item: [int(part) for part in item.split(".")], default="")
        found.append(entry)
    return found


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
            found = headers.get(item.library, [])
            if len({copy.version for copy in found}) == 1:
                item.version, item.version_state = found[0].version, GUESSED
                item.version_reason = "headers that the build used; the library file itself wasn't checked"
                item.copy, item.copy_reason = found[0].identity, "only copy of its headers"
