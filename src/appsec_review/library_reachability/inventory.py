"""Which libraries are in the product: copies in the compiled source, archives, imported files and strings."""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import json
from pathlib import Path, PurePosixPath
import re

from .source_graph import COMPILED_SUFFIXES, SOURCE_SUFFIXES, Capture

PROVEN, GUESSED, WEAK, UNKNOWN = "proven", "guessed", "weak", "unknown"
FROM_COPY = "from_source_copy"  # the source of a copy says it, not the binary itself
_VERSION = re.compile(r"^v?(\d+(?:[._]\d+){1,3}(?:[-._]?(?:rc|beta|alpha|p)?\d*[a-z]?)?)$", re.IGNORECASE)
_NAME_VERSION = re.compile(r"^([A-Za-z][A-Za-z0-9+]*(?:[-_][A-Za-z][A-Za-z0-9+]*)*)[-_]v?(\d+(?:\.\d+){1,3}[a-z]?)$")
_CONTAINERS = frozenset("""third_party thirdparty third-party 3rdparty 3rd_party external externals extern deps vendor vendors libs
contrib middleware submodules""".split())
_GENERATED = frozenset("build out obj bin gen generated intermediate intermediates cmakefiles _deps moc autogen".split())
_NOT_A_LIBRARY = frozenset("""src source include includes inc lib libs common core base util utils tools test tests examples samples doc
docs platform windows win32 win64 linux x64 x86""".split())
_CVE = re.compile(rb"CVE-\d{4}-\d{4,7}")
_LICENCE = re.compile(r"(?i)^(?:copying|licen[cs]e|copyright|notice)(?:[.-].*)?$")


def normal(name: str) -> str:
    return re.sub(r"[^a-z0-9+]", "", name.casefold())


@dataclass(frozen=True, slots=True)
class Signature:
    library: str
    cpe: tuple[tuple[str, str], ...]
    folders: frozenset[str]
    macros: tuple[tuple[str, tuple[str, ...]], ...] = ()
    patterns: tuple[tuple[str, re.Pattern[str]], ...] = ()
    functions: tuple[str, ...] = ()
    markers: tuple[tuple[str, str], ...] = ()
    files: tuple[re.Pattern[str], ...] = ()
    since: tuple[tuple[str, str], ...] = ()
    until: tuple[tuple[str, str], ...] = ()
    single_file: bool = False
    letter_versions: bool = False
    plugins: tuple[re.Pattern[str], ...] = ()
    repositories: tuple[str, ...] = ()

    def is_file(self, name: str) -> bool:
        return any(item.fullmatch(name) for item in self.files)

    def is_plugin(self, name: str) -> bool:
        """Files that belong to the library but don't hold its code, such as an engine that it loads."""
        return any(item.fullmatch(name) for item in self.plugins)


def signature(library: str, row: Mapping | None = None) -> Signature:
    row = row or {}
    return Signature(library, tuple((vendor, product) for vendor, product in row.get("cpe", ())),
                     frozenset(normal(item) for item in row.get("folders", ())),
                     tuple((item["file"], tuple(item["macros"])) for item in row.get("version_macros", ())),
                     tuple((item["file"], re.compile(item["pattern"])) for item in row.get("version_patterns", ())),
                     tuple(row.get("functions", ())),
                     tuple((item["strength"], item["pattern"]) for item in row.get("markers", ())),
                     tuple(re.compile(item, re.IGNORECASE) for item in row.get("files", ())),
                     tuple((item["function"], item["version"]) for item in row.get("since", ())),
                     tuple((item["function"], item["version"]) for item in row.get("until", ())),
                     bool(row.get("single_file")), bool(row.get("letter_versions")),
                     tuple(re.compile(item, re.IGNORECASE) for item in row.get("plugins", ())), tuple(row.get("repositories", ())))


def load_signatures(extra: Path | None = None) -> dict[str, Signature]:
    """The shipped table; rows of the operator's file replace rows with the same library name."""
    rows: dict[str, Signature] = {}
    for path in (Path(__file__).with_name("signatures.json"), extra):
        if path is None:
            continue
        document = json.loads(path.read_text(encoding="utf-8"))
        if document.get("schema") != "appsec-review/library-signatures/1":
            raise ValueError(f"{path.name} is not a library signature table")
        for row in document["libraries"]:
            rows[row["library"]] = signature(row["library"], row)
    return rows


def marker_rows(signatures: Mapping[str, Signature]) -> list[tuple[str, str, str]]:
    return sorted((item.library, strength, pattern) for item in signatures.values() for strength, pattern in item.markers)


@dataclass(slots=True)
class Copy:
    """One folder (or single file) of a library in the compiled source."""
    library: str
    root: str
    version: str = ""
    version_state: str = UNKNOWN
    evidence: list[dict] = field(default_factory=list)
    files: list[str] = field(default_factory=list)
    in_target: bool | None = None
    outside_source_root: bool = False
    licence_files: list[str] = field(default_factory=list)
    cve_mentions: list[str] = field(default_factory=list)
    known: bool = False

    @property
    def identity(self) -> str:
        return f"{self.library}:{self.root}"

    @property
    def compiled(self) -> int:
        return sum(item.lower().endswith(COMPILED_SUFFIXES) for item in self.files)

    def as_dict(self) -> dict:
        return {"copy_id": self.identity, "library": self.library, "root": self.root, "version": self.version or None,
                "version_state": self.version_state, "evidence": self.evidence, "source_files": len(self.files),
                "compiled_files": self.compiled, "in_target_copy": self.in_target,
                "outside_source_root": self.outside_source_root, "licence_files": self.licence_files,
                "cve_ids_mentioned_in_source": self.cve_mentions, "in_signature_table": self.known}


def find_copies(capture: Capture, signatures: Mapping[str, Signature], target_files: Iterable[str] | None) -> tuple[list[Copy], list[dict]]:
    """Library copies in the captured source, and folders that the target copy lacks."""
    roots: dict[str, Copy] = {}
    by_folder = {folder: item for item in signatures.values() for folder in item.folders}
    code = sorted(path for path in capture.files if path.lower().endswith(SOURCE_SUFFIXES))
    _by_version_file(capture, signatures, code, roots)
    _by_folder(code, by_folder, roots)
    for path in code:
        found = _owner(path, roots)
        if found is not None:
            found.files.append(path)
    copies = [item for item in roots.values() if item.files]
    listing = None if target_files is None else set(target_files)
    folders = None if listing is None else {str(parent) for path in listing for parent in PurePosixPath(path).parents}
    for item in copies:
        item.outside_source_root = item.root.startswith("outside/")
        if item.library not in signatures:
            _macro_version(capture, item)
        if listing is not None:
            item.in_target = item.root in folders or item.root in listing
            prefix = item.root + "/"
            item.licence_files = sorted(path for path in listing if path.startswith(prefix)
                                        and _LICENCE.match(PurePosixPath(path).name))[:4]
        mentioned: set[str] = set()
        for _path, data in capture.read_many(item.files):
            mentioned.update(match.decode() for match in _CVE.findall(data))
        item.cve_mentions = sorted(mentioned)
        _decide(item)
    return sorted(copies, key=lambda item: item.root), _missing_folders(capture, listing)


def _by_version_file(capture: Capture, signatures: Mapping[str, Signature], code: Sequence[str], roots: dict[str, Copy]) -> None:
    wanted: dict[str, list[tuple[Signature, object]]] = {}
    for item in signatures.values():
        for name, rule in (*item.macros, *item.patterns):
            wanted.setdefault(name.casefold(), []).append((item, rule))
    chosen = [path for path in code if PurePosixPath(path).name.casefold() in wanted]
    for path, data in capture.read_many(chosen):
        text = data.decode("utf-8", "replace")
        for item, rule in wanted[PurePosixPath(path).name.casefold()]:
            if isinstance(rule, tuple):
                version, where = _macros(text, rule)
            else:
                match = rule.search(text)
                version = match.group(1) if match else ""
                where = text.count("\n", 0, match.start()) + 1 if match else 0
            if not version:
                continue
            root = path if item.single_file else _library_root(path, item)
            found = roots.setdefault(root, Copy(item.library, root, known=True))
            if found.library == item.library:
                found.evidence.append({"kind": "version_macro", "version": version, "path": path, "line": where})


def _macros(text: str, names: Sequence[str]) -> tuple[str, int]:
    parts = []
    line = 0
    for name in names:
        match = re.search(rf'^[ \t]*#[ \t]*define[ \t]+{name}[ \t]+\(?"?([\w.+-]+)"?', text, re.MULTILINE)
        if match is None:
            return "", 0
        parts.append(match.group(1))
        line = line or text.count("\n", 0, match.start()) + 1
    version = ".".join(parts)
    return (version, line) if re.search(r"[1-9]", version) else ("", 0)


def _library_root(path: str, item: Signature) -> str:
    parts = path.split("/")[:-1]
    for index, part in enumerate(parts):
        named = _NAME_VERSION.match(part)
        if normal(part) in item.folders or named and normal(named.group(1)) in item.folders:
            if index + 1 < len(parts) and _VERSION.match(parts[index + 1]):
                index += 1
            return "/".join(parts[:index + 1])
    while len(parts) > 1 and parts[-1].casefold() in ("include", "inc", "src", "lib"):
        parts.pop()
    return "/".join(parts) or path


def _by_folder(code: Sequence[str], by_folder: Mapping[str, Signature], roots: dict[str, Copy]) -> None:
    folders: set[tuple[str, ...]] = set()
    for path in code:
        folders.add(tuple(path.split("/")[:-1]))
    for parts in sorted(folders):
        for index, part in enumerate(parts):
            following = parts[index + 1] if index + 1 < len(parts) else ""
            named, below = _NAME_VERSION.match(part), _VERSION.match(following)
            name, version, depth, kind = "", "", index + 1, ""
            if part.casefold() == "cmakefiles":
                break
            if below and part[0].isalpha() and normal(part) not in _NOT_A_LIBRARY and part.casefold() not in _CONTAINERS:
                name, version, depth, kind = part, below.group(1), index + 2, "library_version_folder"
            elif named and normal(named.group(1)) not in _NOT_A_LIBRARY:
                name, version, kind = named.group(1), named.group(2), "library_version_folder"
            elif normal(part) in by_folder and normal(part) not in _NOT_A_LIBRARY:
                name, kind = part, "library_folder"
            elif index and parts[index - 1] == "_deps" and part.endswith("-src"):
                name, kind = part[:-4], "fetched_folder"
            elif index and parts[index - 1].casefold() in _CONTAINERS and part.casefold() not in _CONTAINERS \
                    and normal(part) not in _NOT_A_LIBRARY:
                name, kind = part, "vendor_folder"
            if not name:
                continue
            root = "/".join(parts[:depth])
            inside = any("/".join(parts[:at]) in roots for at in range(1, depth + 1))
            if inside and root not in roots:
                break
            known = by_folder.get(normal(name))
            found = roots.setdefault(root, Copy(known.library if known else name.casefold(), root, known=known is not None))
            row = {"kind": kind, "version": version, "path": root}
            if row not in found.evidence:
                found.evidence.append(row)
            break


def _owner(path: str, roots: Mapping[str, Copy]) -> Copy | None:
    parts = path.split("/")
    for depth in range(len(parts), 0, -1):
        found = roots.get("/".join(parts[:depth]))
        if found is not None:
            return found
    return None


_GENERIC = re.compile(r'^[ \t]*#[ \t]*define[ \t]+(\w*?)_?(VERSION|VERSION_STRING|VERSION_STR|VER_STRING)[ \t]+"v?(\d+(?:\.\d+){1,3})"', re.MULTILINE)
_PART = re.compile(r"^[ \t]*#[ \t]*define[ \t]+(\w*?)_?(?:VERSION_?|VER_?)?(MAJOR|MINOR|PATCH|MICRO|RELEASE|REVISION)(?:_VERSION)?[ \t]+\(?(\d+)\b", re.MULTILINE)


def _macro_version(capture: Capture, item: Copy) -> None:
    """Version macros of a library that has no signature: ``<NAME>_VERSION "1.2.3"`` or MAJOR/MINOR/PATCH."""
    stem = normal(item.library)
    headers = sorted((path for path in item.files if not path.lower().endswith(COMPILED_SUFFIXES)), key=lambda path: (path.count("/"), path))
    for path, data in capture.read_many(headers[:400]):
        text = data.decode("utf-8", "replace")
        for match in _GENERIC.finditer(text):
            if stem and re.search(r"[1-9]", match.group(3)) and normal(match.group(1)) and (normal(match.group(1)) in stem or stem in normal(match.group(1))):
                item.evidence.append({"kind": "version_macro", "version": match.group(3), "path": path,
                                      "line": text.count("\n", 0, match.start()) + 1})
                return
        parts: dict[str, dict[str, str]] = {}
        for match in _PART.finditer(text):
            parts.setdefault(match.group(1), {}).setdefault(match.group(2), match.group(3))
        for prefix, found in parts.items():
            key = normal(prefix)
            if key and (key in stem or stem in key) and "MAJOR" in found and "MINOR" in found:
                last = next((found[name] for name in ("PATCH", "MICRO", "RELEASE", "REVISION") if name in found), None)
                version = ".".join([found["MAJOR"], found["MINOR"], *([last] if last else [])])
                if not re.search(r"[1-9]", version):  # a placeholder that the build replaces
                    continue
                item.evidence.append({"kind": "version_macro", "version": version, "path": path, "line": 1})
                return


def _decide(item: Copy) -> None:
    macros = sorted({row["version"] for row in item.evidence if row["kind"] == "version_macro"})
    folders = sorted({row["version"].replace("_", ".") for row in item.evidence if row["version"] and row["kind"] != "version_macro"})
    if len(macros) == 1 and not item.known and folders and macros[0] not in folders:
        item.version, item.version_state = folders[0], GUESSED  # a macro found by its name alone can mean something else
    elif len(macros) == 1:
        item.version, item.version_state = macros[0], PROVEN
    elif macros:
        item.version, item.version_state = next((version for version in macros if version in folders), macros[0]), GUESSED
    elif folders:
        item.version, item.version_state = folders[0], GUESSED


def _missing_folders(capture: Capture, listing: set[str] | None) -> list[dict]:
    """Top-level folders with compiled code that the target copy doesn't have."""
    if listing is None:
        return []
    present = {path.split("/", 1)[0].casefold() for path in listing if "/" in path}
    counts: Counter[str] = Counter()
    for path, item in capture.files.items():
        if "/" in path and not item.outside and path.lower().endswith(SOURCE_SUFFIXES):
            counts[path.split("/", 1)[0]] += 1
    lower = {path.casefold() for path in listing}
    rows = []
    for folder, count in sorted(counts.items()):
        if folder.casefold() in present:
            continue
        files = [path for path in capture.files if path.startswith(folder + "/")]
        if any(path.casefold() in lower for path in files):
            continue
        rows.append({"folder": folder, "source_files": count, "generated": normal(folder) in _GENERATED,
                     "examples": sorted(files)[:3]})
    return rows


def identify_file(name: str, signatures: Mapping[str, Signature]) -> str:
    """Library that a DLL, shared object or archive name belongs to, or an empty string."""
    base = name.replace("\\", "/").rsplit("/", 1)[-1]
    return next((item.library for item in signatures.values() if item.is_file(base)), "")
