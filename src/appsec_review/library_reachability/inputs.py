"""What one run knows that the library analysis needs. Reads sealed outputs only, from a job or from outside a run."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import re
import sqlite3

from appsec_review.jobs.artifacts import (
    ARTIFACT_SECURITY_OBSERVATIONS, CODE_GRAPH_FACTS, CODEQL_DATABASE, LANGUAGE_BUILD_RECEIPTS, NATIVE_SPDX,
    PROJECT_BUILD_DISPATCH, SOURCE_FILES, TAG_ASSIGNMENTS,
)
from appsec_review.runtime.artifacts import Artifact, ResolvedInput, resolve_artifact_inputs

from .callgraph import sha256_file
from .ends import Entry, role_of
from .images import ImageError, open_image
from .linkage import Binary
from .names import short
from .pdb import Pdb, PdbError
from .recipe import is_recipe

READS: tuple[Artifact, ...] = (LANGUAGE_BUILD_RECEIPTS, PROJECT_BUILD_DISPATCH, CODEQL_DATABASE, SOURCE_FILES, CODE_GRAPH_FACTS,
                               TAG_ASSIGNMENTS, NATIVE_SPDX, ARTIFACT_SECURITY_OBSERVATIONS)
LINKED_KINDS = frozenset(("executable", "shared-library", "dynamic-library", "native-addon", "native-extension", "driver"))
_LINKED_SUFFIX = re.compile(r"(?i)\.(?:exe|dll|so(?:\.\d+)*)$")
_ARCHIVE_SUFFIX = (".a", ".lib")
_VARIANT = re.compile(r"(?i)(?:CMAKE_BUILD_TYPE(?::STRING)?=|--config[= ]|configuration=|platform=)([\w.-]+)")
_VARIANT_FOLDER = frozenset("debug release shipping development relwithdebinfo minsizerel profile test x64 x86 win64 win32 linux arm64".split())
_NOT_SOURCE = frozenset((".git", "CMakeFiles", "node_modules"))
MAX_BINARY_BYTES = 8 * 1024 ** 3

Resolve = Callable[[Artifact], Sequence[ResolvedInput]]


@dataclass(slots=True)
class Gap:
    """Something the analysis had to do without, and what that costs."""
    name: str
    scope: str
    effect: str

    def as_dict(self) -> dict:
        return {"gap": self.name, "scope": self.scope, "effect": self.effect}


@dataclass(slots=True)
class RunFacts:
    """Everything read from the run, with files as absolute paths."""
    run_id: str = ""
    binaries: list[Binary] = field(default_factory=list)
    hashes: dict[str, str] = field(default_factory=dict)
    archives: list[Path] = field(default_factory=list)
    captures: list[tuple[Path, Path]] = field(default_factory=list)
    target_files: frozenset[str] | None = None
    recipes: list[tuple[Path, list[str]]] = field(default_factory=list)
    link_inputs: dict[str, list[str]] = field(default_factory=dict)
    entries: list[Entry] = field(default_factory=list)
    calls: list[tuple[str, str, bool]] = field(default_factory=list)
    scanner: list[dict] = field(default_factory=list)
    packages: list[tuple[str, str]] = field(default_factory=list)
    gaps: list[Gap] = field(default_factory=list)
    prebuilt: int = 0
    bytes_read: int = 0

    def gap(self, name: str, scope: str, effect: str) -> None:
        self.gaps.append(Gap(name, scope, effect))


def sealed(run_root: Path) -> Resolve:
    """Read the current outputs of a finished run."""
    def resolve(artifact: Artifact) -> Sequence[ResolvedInput]:
        try:
            return resolve_artifact_inputs(run_root, artifact)
        except FileNotFoundError:
            return ()
    return resolve


def read_run(run_root: Path, resolve: Resolve) -> RunFacts:
    """Collect the facts. A missing input becomes a gap that names its effect."""
    facts = RunFacts(run_id=run_root.name)
    receipts = _receipts(facts, resolve)
    _products(facts, run_root, receipts)
    for item in resolve(CODEQL_DATABASE):
        for archive in sorted(item.path.rglob("src.zip")):
            if _language(archive.parent) in ("cpp", ""):
                facts.captures.append((archive, archive.parent))
    if not facts.captures:
        facts.gap("no_captured_build_source", "source", "library copies, versions and the source call tree can't be read from what was compiled")
    listed = [row for item in resolve(SOURCE_FILES) for row in _rows(facts, item.path, "SELECT name FROM entities WHERE kind='source_file'")]
    facts.target_files = frozenset(row[0] for row in listed) if listed else None
    if facts.target_files is None:
        facts.gap("no_target_listing", "source", "compiled folders that the target copy lacks can't be noticed")
    _calls(facts, resolve(CODE_GRAPH_FACTS))
    _entries(facts, resolve(TAG_ASSIGNMENTS))
    _scanner(facts, resolve(ARTIFACT_SECURITY_OBSERVATIONS))
    documents = resolve(NATIVE_SPDX)
    if not documents:
        facts.gap("no_package_list", "libraries", "no library or version is confirmed by the bill of materials")
    for item in documents:
        document = _json(facts, item.path)
        for row in document.get("packages", ()) if isinstance(document, Mapping) else ():
            if row.get("name") and row.get("versionInfo"):
                facts.packages.append((str(row["name"]), str(row["versionInfo"])))
    return facts


def _json(facts: RunFacts, path: Path) -> object:
    try:
        data = path.read_bytes()
        facts.bytes_read += len(data)
        return json.loads(data)
    except (OSError, ValueError):
        facts.gap("input_unreadable", path.name, "its facts are not part of the analysis")
        return {}


def _rows(facts: RunFacts, path: Path, query: str) -> Iterator[tuple]:
    try:
        store = sqlite3.connect(f"file:{path}?mode=ro&immutable=1", uri=True)
        try:
            yield from store.execute(query)
        finally:
            store.close()
        facts.bytes_read += path.stat().st_size
    except (OSError, sqlite3.Error):
        facts.gap("input_unreadable", path.name, "its facts are not part of the analysis")


def _language(database: Path) -> str:
    try:
        match = re.search(r"(?m)^primaryLanguage:\s*[\"']?(\w+)", (database / "codeql-database.yml").read_text(encoding="utf-8", errors="replace"))
    except OSError:
        return ""
    return match.group(1) if match else ""


# --- binaries -------------------------------------------------------------------------------------------------


def _receipts(facts: RunFacts, resolve: Resolve) -> list[Mapping]:
    """Build receipts, best first. The project build names files that the language build didn't repeat."""
    found: list[Mapping] = []
    for artifact, key in ((LANGUAGE_BUILD_RECEIPTS, "receipts"), (PROJECT_BUILD_DISPATCH, "probe_receipts")):
        for item in resolve(artifact):
            document = _json(facts, item.path)
            rows = document.get(key) if isinstance(document, Mapping) else None
            found += (row for row in rows or () if isinstance(row, Mapping))
    return found


def _products(facts: RunFacts, run_root: Path, receipts: Iterable[Mapping]) -> None:
    linked: dict[str, tuple[Path, Mapping, list[str]]] = {}
    pdbs: dict[Path, str] = {}
    archives: dict[str, Path] = {}
    workspaces: list[Path] = []
    for receipt in receipts:
        variant = _variant(receipt)
        for row in receipt.get("artifacts") or ():
            path, sha, kind = _inside(run_root, row.get("path")), str(row.get("sha256") or ""), str(row.get("kind") or "")
            if path is None or not sha:
                continue
            if kind == "pdb" or path.suffix.lower() == ".pdb":
                pdbs[path] = sha
            elif path.name.lower().endswith(_ARCHIVE_SUFFIX):
                archives.setdefault(sha, path)
            elif kind in LINKED_KINDS or _LINKED_SUFFIX.search(path.name):
                linked.setdefault(sha, (path, row, variant))
        links = _inside(run_root, (receipt.get("link_database") or {}).get("path"))
        if links is not None:
            document = _json(facts, links)
            for row in document if isinstance(document, list) else ():
                output = str(row.get("output_path") or "").replace("\\", "/")
                if output and "/CMakeScratch/" not in f"/{output}":
                    facts.link_inputs.setdefault(output.rsplit("/", 1)[-1], []).extend(str(name) for name in row.get("input_paths") or ())
        workspace = _inside(run_root, receipt.get("workspace"))
        if workspace is not None and workspace.is_dir() and workspace not in workspaces:
            workspaces.append(workspace)
    known = {(path.name, path.stat().st_size) for path in (*archives.values(), *(row[0] for row in linked.values()))}
    for workspace in workspaces:
        files = list(_files(workspace))
        facts.recipes.append((workspace, [path for path in files if is_recipe(path)]))
        for path in (workspace / name for name in files):
            # Library files that came with the source and that no build step made.
            archive = path.name.lower().endswith(_ARCHIVE_SUFFIX)
            if not archive and not _LINKED_SUFFIX.search(path.name) or not path.is_file() or (path.name, path.stat().st_size) in known:
                continue
            sha = sha256_file(path)
            facts.bytes_read += path.stat().st_size
            if archive:
                archives.setdefault(sha, path)
            elif sha not in linked:
                linked[sha] = path, {"workspace_path": path.relative_to(workspace).as_posix()}, []
                facts.prebuilt += 1
    facts.archives = [path for _sha, path in sorted(archives.items(), key=lambda item: item[1].name)]
    for sha, (path, row, variant) in sorted(linked.items(), key=lambda item: (item[1][0].name, item[0])):
        folder = [part for part in str(row.get("workspace_path") or "").replace("\\", "/").split("/")[:-1] if part.casefold() in _VARIANT_FOLDER]
        _add_binary(facts, path, sha, str(row.get("delivery_status") or ""), " ".join(dict.fromkeys([*variant, *folder])))
    if not facts.binaries:
        facts.gap("no_binaries", "binaries", "linkage and the binary call tree can't be checked")
    _pair(facts, pdbs)
    if not workspaces:
        facts.gap("no_build_workspace", "recipe", "the platforms and configurations that link a library aren't known")


def _add_binary(facts: RunFacts, path: Path, sha: str, delivery: str, variant: str) -> None:
    if path.stat().st_size > MAX_BINARY_BYTES:
        facts.gap("binary_too_large", path.name, "it was not analysed")
        return
    identity = path.name if all(binary.identity != path.name for binary in facts.binaries) else f"{path.name}#{sha[:8]}"
    role, reason = role_of(path.name, delivery)
    facts.binaries.append(Binary(identity, path.name, path, None, role, reason, delivery, variant))
    facts.hashes[identity] = sha


def add_shipped(facts: RunFacts, folder: Path) -> int:
    """Take the files that really ship, which a build in the run may not have made."""
    known = {sha: name for name, sha in facts.hashes.items() if not name.endswith("|pdb")}
    pdbs: dict[Path, str] = {}
    count = 0
    for path in (folder / name for name in _files(folder)):
        try:
            with path.open("rb") as stream:
                magic = stream.read(4)
        except OSError:
            continue
        if path.suffix.lower() == ".pdb":
            pdbs[path] = sha256_file(path)
        elif magic[:2] == b"MZ" or magic == b"\x7fELF" and path.suffix != ".o":
            sha = sha256_file(path)
            count += 1
            if sha in known:
                next(binary for binary in facts.binaries if binary.identity == known[sha]).delivery = "delivered"
            else:
                _add_binary(facts, path, sha, "delivered", "shipped")
                known[sha] = facts.binaries[-1].identity
    _pair(facts, pdbs)
    facts.gaps = [item for item in facts.gaps if item.name != "no_binaries" or not count]
    return count


def _inside(run_root: Path, relative: object) -> Path | None:
    if not isinstance(relative, str) or not relative or relative.startswith("/") or ".." in Path(relative).parts:
        return None
    path = run_root / relative
    return path if path.exists() else None


def _variant(receipt: Mapping) -> list[str]:
    commands = (receipt.get("recipe") or {}) if isinstance(receipt.get("recipe"), Mapping) else {}
    text = " ".join(" ".join(map(str, command)) if isinstance(command, list) else str(command)
                    for name in ("configure_commands", "build_commands") for command in commands.get(name) or ())
    return [match.group(1) for match in _VARIANT.finditer(text)]


def _pair(facts: RunFacts, pdbs: Mapping[Path, str]) -> None:
    """Give each PE file the PDB with its build id."""
    by_id: dict[str, Path] = {}
    names = {path.stem.casefold() for path in pdbs}
    for path in sorted(pdbs):
        try:
            pdb = Pdb(path)
        except (PdbError, OSError, ValueError):
            facts.gap("pdb_unreadable", path.name, "its binary has no function names")
            continue
        by_id.setdefault(pdb.guid, path)
        pdb.close()
    for binary in facts.binaries:
        if binary.pdb is not None:
            continue
        try:
            image = open_image(binary.path)
        except (ImageError, OSError):
            continue
        if image.kind == "pe" and image.debug_id:
            binary.pdb = by_id.get(image.debug_id.rsplit("-", 1)[0])
            if binary.pdb is not None:
                facts.hashes[f"{binary.identity}|pdb"] = pdbs[binary.pdb]
            elif binary.path.stem.casefold() in names:
                facts.gap("pdb_does_not_match_binary", binary.identity, "the symbols of another build were not used, so function names are missing")
        image.close()


def check_hash(facts: RunFacts, name: str, path: Path) -> bool:
    """The file is still the one that the receipt describes."""
    return sha256_file(path) == facts.hashes[name]


def _files(root: Path) -> Iterator[str]:
    for folder, folders, names in os.walk(root):
        folders[:] = sorted(name for name in folders if name not in _NOT_SOURCE)
        base = Path(folder).relative_to(root).as_posix()
        yield from (name if base == "." else f"{base}/{name}" for name in names)


# --- facts of earlier jobs ------------------------------------------------------------------------------------


def _calls(facts: RunFacts, items: Sequence[ResolvedInput]) -> None:
    found = set()
    shards = [item for item in items if "-call_site-" in item.path.name]
    if not shards:
        facts.gap("no_call_index", "source", "calls that only the code graph resolves aren't in the source call tree")
    for item in shards:
        for name, exact in _rows(facts, item.path, "SELECT e.name,r.exact FROM relations r JOIN entities e ON e.identity=r.source_id WHERE r.kind='CALLS'"):
            caller, arrow, callee = name.partition(" -> ")
            if arrow:
                found.add((short(caller), short(callee), bool(exact)))
    facts.calls = sorted(found)


def _entries(facts: RunFacts, items: Sequence[ResolvedInput]) -> None:
    query = ("SELECT DISTINCT e.name,l.path,l.start_line FROM entities e JOIN relations r ON r.source_id=e.identity "
             "JOIN entities s ON s.identity=r.target_id JOIN locations l ON l.entity_id=s.identity "
             "WHERE e.kind='tag_assignment' AND e.name LIKE 'surface:entry:%'")
    found = {Entry(path, line, tag) for item in items for tag, path, line in _rows(facts, item.path, query) if path and line}
    facts.entries = sorted(found, key=lambda entry: (entry.path, entry.line, entry.tag))
    if not items:
        facts.gap("no_function_tags", "input", "only declared input functions count, no other path can be marked as reached by attacker input")
    elif not found:
        facts.gap("no_input_functions_recorded", "input", "no path can be marked as reached by attacker input")


def _scanner(facts: RunFacts, items: Sequence[ResolvedInput]) -> None:
    query = "SELECT name,payload_json FROM entities WHERE kind='tool_observation' AND payload_json LIKE '%cve_bin_tool%'"
    seen = set()
    if not items:
        facts.gap("no_scanner_results", "vulnerabilities", "vulnerabilities that only the binary scanner reports aren't listed")
    for item in items:
        for name, text in _rows(facts, item.path, query):
            row = json.loads(text)
            if row.get("category") != "vulnerability_matching" or not str(name).startswith("CVE-"):
                continue
            artifact = row.get("artifact") or {}
            key = str(name), str(artifact.get("sha256")), str(row.get("checker"))
            if key not in seen:
                seen.add(key)
                facts.scanner.append({"cve_id": key[0], "sha256": key[1], "library": key[2], "file": Path(str(artifact.get("path") or "")).name})
    facts.scanner.sort(key=lambda row: (row["cve_id"], row["sha256"], row["library"]))
