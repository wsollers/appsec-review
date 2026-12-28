"""Where a finding without a source path comes from: the project's own code or a library it carries.

A bytecode scanner reports a class, not a file of the checkout. The scanner's own result names the class and its
source file, its report names the scanned archives, and the archives' entry lists say which one holds the class.
From these the finding gets a disposition, in this order:

1. ``class_source``: a catalogued source file has the package and file name of the class; its disposition counts.
2. ``project_package``: first-party source declares, or lies in the folder of, exactly this package.
3. ``archive_path``: every archive holding the class lies in a path the review treats as not first-party.
4. ``archive_identity``: the archive is a published library by its own Maven or manifest name.
5. ``bundled_coordinates``: the package belongs to a Maven group the archive says it bundles.

Library names and groups count only if they are unrelated to the packages of the project's own source. When none of
these decides, the finding is ``undecided``: it stays in review and is counted, and the basis says what was missing.
Archives inside archives are not opened. No library is known by name here.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
import re
from typing import TYPE_CHECKING, Any, Iterable, Mapping, Sequence
import zipfile
import zlib

from appsec_review.generic_key_hits import native_results
from appsec_review.review.dispositions import FIRST_PARTY, UNDECIDED, SourceDispositions
from appsec_review.storage import file_sha256
from appsec_review.storage.validation import validation_scope

if TYPE_CHECKING:
    import xml.etree.ElementTree as ET

ORIGIN_RULE = "appsec-review/bytecode-origin/1"
JVM_SOURCE_SUFFIXES = (".java", ".kt", ".kts", ".scala", ".groovy")
VENDORED = "vendored"

_MOUNTS = ("/target/source/", "/target/", "/workspace/")
_CLASS_ROOTS = re.compile(r"^(?:(?:WEB-INF|BOOT-INF)/classes/|META-INF/versions/\d+/)")
_POM = re.compile(r"^META-INF/maven/[^/]+/[^/]+/pom\.properties$")
_MANIFEST_NAMES = ("Bundle-SymbolicName", "Automatic-Module-Name", "Implementation-Vendor-Id")
_MAX_ENTRIES = 500_000
_MAX_METADATA_FILES = 2_000
_MAX_METADATA_BYTES = 256 * 1024
_SHOWN_ARCHIVES = 8
_READ_ERRORS = (OSError, ValueError, RuntimeError, NotImplementedError, EOFError, zipfile.BadZipFile, zlib.error)


@dataclass(frozen=True, slots=True)
class Origin:
    disposition: str
    basis: str
    detail: str = ""
    class_name: str | None = None
    source_file: str | None = None
    archives: tuple[str, ...] = ()

    def record(self) -> dict[str, Any]:
        return {"rule": ORIGIN_RULE, "basis": self.basis, "detail": self.detail[:400],
                "class_name": self.class_name[:400] if self.class_name else None,
                "source_file": self.source_file[:200] if self.source_file else None,
                "archives": list(self.archives[:_SHOWN_ARCHIVES]), "archives_total": len(self.archives)}


UNLOCATED = Origin(UNDECIDED, "no_location", "the scanner names neither a source file nor a class")


@dataclass(frozen=True, slots=True)
class Archive:
    path: str
    classes: frozenset[str]
    coordinates: tuple[tuple[str, str], ...] = ()       # (Maven group, artifact)
    names: tuple[str, ...] = ()                         # reverse-DNS names from the manifest

    def holds(self, class_name: str) -> bool:
        if self.path.lower().endswith(".class"):
            entry = class_name.replace(".", "/") + ".class"
            return self.path == entry or self.path.endswith("/" + entry)
        return class_name in self.classes


def _properties(text: str) -> dict[str, str]:
    pairs = (line.split("=", 1) for line in text.splitlines() if "=" in line and not line.startswith(("#", "!")))
    return {key.strip(): value.strip() for key, value in pairs}


def _manifest(text: str) -> dict[str, str]:
    main = re.sub(r"\r?\n ", "", text).replace("\r\n", "\n").split("\n\n", 1)[0]
    return {key.strip(): value.split(";", 1)[0].strip()
            for key, _, value in (line.partition(":") for line in main.splitlines()) if value}


def read_archive(file: Path, path: str) -> Archive:
    """The class names and the identity that one JAR-like file gives itself; a loose ``.class`` holds itself."""
    if path.lower().endswith(".class"):
        return Archive(path, frozenset())
    with zipfile.ZipFile(file) as source:
        entries = source.infolist()
        if len(entries) > _MAX_ENTRIES:
            raise ValueError(f"archive has more than {_MAX_ENTRIES} entries")
        classes = frozenset(_CLASS_ROOTS.sub("", item.filename)[:-6].replace("/", ".") for item in entries
                            if item.filename.endswith(".class")
                            and not item.filename.endswith(("module-info.class", "package-info.class")))

        def text(item: zipfile.ZipInfo) -> str:
            if item.file_size > _MAX_METADATA_BYTES:
                return ""
            with source.open(item) as stream:
                return stream.read(_MAX_METADATA_BYTES).decode("utf-8", "replace")

        poms = [item for item in entries if _POM.match(item.filename)][:_MAX_METADATA_FILES]
        coordinates = {(found["groupId"], found["artifactId"]) for found in map(_properties, map(text, poms))
                       if found.get("groupId") and found.get("artifactId")}
        manifest = next((item for item in entries if item.filename.upper() == "META-INF/MANIFEST.MF"), None)
        headers = _manifest(text(manifest)) if manifest is not None else {}
    names = tuple(dict.fromkeys(headers[key] for key in _MANIFEST_NAMES if "." in headers.get(key, "")))
    return Archive(path, classes, tuple(sorted(coordinates)), names)


def _within(package: str, name: str) -> bool:
    return package == name or package.startswith(name + ".")


def _package(class_name: str) -> str:
    return class_name.rpartition(".")[0]


@dataclass(slots=True)
class ProjectSources:
    """The JVM source files of the checkout: path to disposition, and the package a parser read from each."""

    files: Mapping[str, str]
    declared: Mapping[str, str] = field(default_factory=dict)
    _by_name: dict[str, list[str]] = field(init=False)
    _by_folder: dict[str, set[str]] = field(init=False)
    packages: frozenset[str] = field(init=False)

    def __post_init__(self) -> None:
        self._by_name, self._by_folder = defaultdict(list), defaultdict(set)
        for path, disposition in self.files.items():
            pure = PurePosixPath(path)
            self._by_name[pure.name].append(path)
            if disposition == FIRST_PARTY:
                self._by_folder[pure.parent.name].add(f"/{pure.parent.as_posix()}")
        self.packages = frozenset(package for path, package in self.declared.items()
                                  if package and self.files.get(path) == FIRST_PARTY)

    def of_class(self, package: str, names: Iterable[str]) -> list[str]:
        """Source files with one of ``names`` that belong to exactly this package."""
        folder = "/" + package.replace(".", "/")
        return [path for name in names for path in self._by_name.get(name, ())
                if package and (self.declared.get(path) == package
                                or f"/{PurePosixPath(path).parent.as_posix()}".endswith(folder))]

    def named(self, names: Iterable[str]) -> list[str]:
        return [path for name in names for path in self._by_name.get(name, ()) if self.files[path] == FIRST_PARTY]

    def owns(self, package: str) -> bool:
        if package in self.packages:
            return True
        folder = "/" + package.replace(".", "/")
        return "." in package and any(item.endswith(folder)
                                      for item in self._by_folder.get(package.rpartition(".")[2], ()))

    def related(self, name: str) -> bool:
        """Whether a library name shares its organisation (first two labels) with first-party source."""
        head = name.split(".")[:2]
        if any(_within(name, item) or _within(item, name) or item.split(".")[:2] == head for item in self.packages):
            return True
        folders = f"/{'/'.join(head)}/"
        return len(head) == 2 and any(folders in f"{item}/" for items in self._by_folder.values() for item in items)


def _source_names(class_name: str, source_file: str | None) -> list[str]:
    if source_file and source_file.endswith(JVM_SOURCE_SUFFIXES):
        return [source_file]
    outer = class_name.rpartition(".")[2].split("$", 1)[0]
    return [outer + suffix for suffix in JVM_SOURCE_SUFFIXES]


class ClassOrigins:
    """Decides the origin of a class from the project's sources and the archives a scanner read."""

    def __init__(self, sources: ProjectSources, archives: Iterable[Archive], dispositions: SourceDispositions) -> None:
        self._sources, self._dispositions = sources, dispositions
        self._archives = {item.path: item for item in archives}
        self._identities: dict[str, str | None] = {}

    def _library(self, archive: Archive) -> str | None:
        """What names this archive a published library that is not the project's own; ``None`` if nothing does."""
        if archive.path not in self._identities:
            self._identities[archive.path] = self._find_library(archive)
        return self._identities[archive.path]

    def _find_library(self, archive: Archive) -> str | None:
        packages = Counter(map(_package, archive.classes))
        outer = {name for name in archive.classes if "$" not in name}
        if not packages or any(map(self._sources.owns, packages)):
            return None
        same_name = 0
        for name in outer:
            names = _source_names(name, None)
            if any(self._sources.files[path] == FIRST_PARTY
                   for path in self._sources.of_class(_package(name), names)):
                return None
            same_name += bool(self._sources.named(names))
        # A project can keep its files in folders that do not spell the package. Then only the file names match.
        if 2 * same_name > len(outer):
            return None
        file_name = PurePosixPath(archive.path).name
        if len(archive.coordinates) == 1:
            group, artifact = archive.coordinates[0]
            if re.match(re.escape(artifact) + r"(?![A-Za-z0-9])", file_name) and not self._sources.related(group):
                return f"Maven coordinate {group}:{artifact}"
        for name in archive.names:
            inside = sum(count for package, count in packages.items() if _within(package, name))
            if 2 * inside > len(archive.classes) and not self._sources.related(name):
                return f"manifest name {name}"
        return None

    def origin(self, class_name: str, source_file: str | None, scanned: Sequence[str]) -> Origin:
        package, names = _package(class_name), _source_names(class_name, source_file)
        known = [self._archives[path] for path in scanned if path in self._archives]
        holding = [item for item in known if item.holds(class_name)] or (known if len(scanned) == 1 else [])

        def found(disposition: str, basis: str, detail: str) -> Origin:
            return Origin(disposition, basis, detail, class_name, source_file, tuple(item.path for item in holding))

        own = self._sources.of_class(package, names)
        if own:
            kinds = sorted({self._sources.files[path] for path in own})
            if len(kinds) == 1:
                return found(kinds[0], "class_source", f"source file {own[0]}")
            return found(UNDECIDED, "mixed_source", f"source files of this class are {', '.join(kinds)}")
        if self._sources.owns(package):
            return found(FIRST_PARTY, "project_package", f"first-party source has package {package}")
        paths = {self._dispositions.classify(item.path) for item in holding}
        if len(paths) == 1 and FIRST_PARTY not in paths:
            return found(paths.pop(), "archive_path", f"archive {holding[0].path} is not first-party by its path")
        for archive in holding:
            library = self._library(archive)
            if library:
                return found(VENDORED, "archive_identity", f"archive {archive.path} is a library: {library}")
        same_name = self._sources.named(names)
        if same_name:
            return found(UNDECIDED, "source_name_only",
                         f"{same_name[0]} has the file name but not the package of this class")
        for archive in holding:
            for group, artifact in archive.coordinates:
                if "." in group and _within(package, group) and not self._sources.related(group):
                    return found(VENDORED, "bundled_coordinates",
                                 f"archive {archive.path} bundles Maven coordinate {group}:{artifact}")
        if not holding:
            return found(UNDECIDED, "class_not_located", "no readable scanned archive lists this class")
        return found(UNDECIDED, "no_decisive_evidence",
                     f"nothing in {holding[0].path} or the project's source says whose class this is")


def _local(tag: object) -> str:
    return str(tag).rpartition("}")[2]


def _scanned_archives(cache: Mapping[Any, Any], known: Mapping[str, Any]) -> dict[Path, tuple[str, ...]]:
    """Per parsed report, the target-relative paths of the archives it says it read."""
    found = {}
    for (file, kind), elements in cache.items():
        if kind != "xml":
            continue
        paths = []
        for tag, items in elements.items():
            if _local(tag) != "Jar":
                continue
            for item in items:
                text = (item.text or "").strip().replace("\\", "/")
                relative = [text[len(mount):] for mount in _MOUNTS if text.startswith(mount)] or [text.lstrip("/")]
                paths.append(next((path for path in relative if path in known), relative[-1]))
        found[file] = tuple(dict.fromkeys(paths))
    return found


class NativeOrigins:
    """The origin of path-less observations, read from the scanner results and archives the run keeps."""

    def __init__(self, run_root: Path, sources: ProjectSources, dispositions: SourceDispositions,
                 artifact_inputs: Mapping[str, Any] | None) -> None:
        self._run_root, self._sources, self._dispositions = run_root, sources, dispositions
        self._inputs = {str(item["target_relative_path"]): item
                        for item in (artifact_inputs or {}).get("target_artifacts") or ()
                        if isinstance(item, Mapping) and item.get("target_relative_path")}
        self._reports: dict[Any, Any] = {}
        self._listed = artifact_inputs is not None
        self._gaps: dict[str, None] = {}

    @property
    def gaps(self) -> tuple[str, ...]:
        return tuple(self._gaps)

    def _archive(self, path: str) -> Archive | None:
        reference = self._inputs.get(path)
        if reference is None:
            self._gaps[f"bytecode origin: scanned archive {path} is not among the catalogued target archives"] = None
            return None
        file = (self._run_root / str(reference["path"])).resolve()
        if self._run_root.resolve() not in file.parents or file_sha256(file) != reference["sha256"]:
            raise ValueError(f"run-owned artifact changed after acceptance: {reference['path']}")
        try:
            return read_archive(file, path)
        except _READ_ERRORS as error:
            self._gaps[f"bytecode origin: archive {path} is unreadable: {type(error).__name__}"] = None
            return None

    def origins(self, payloads: Mapping[str, Mapping[str, Any]]) -> dict[str, Origin]:
        """Origin per observation identity."""
        found: dict[str, Origin] = {}
        located: dict[str, tuple[str, str | None]] = {}
        cache: dict[Any, Any] = {}
        reports: dict[str, Path] = {}
        with validation_scope(self._run_root):
            for identity, payload in payloads.items():
                results = native_results(self._run_root, payload, cache)
                if results is None:
                    found[identity] = Origin(UNDECIDED, "report_unreadable",
                                             "the scanner's own result is unavailable or unreadable")
                    continue
                named = next(filter(None, map(_named_class, results)), None)
                if named is None:
                    found[identity] = UNLOCATED
                    continue
                located[identity] = named
                reports[identity] = self._run_root / str(payload["common"]["evidence_refs"][0]["artifact"]["path"])
        scanned = {file.resolve(): paths for file, paths in _scanned_archives(cache, self._inputs).items()}
        cache.clear()
        if located and not self._listed:
            self._gaps["bytecode origin: the catalog's list of target archives is unavailable"] = None
        wanted = sorted({path for paths in scanned.values() for path in paths}) if self._listed else []
        classes = ClassOrigins(self._sources, filter(None, map(self._archive, wanted)), self._dispositions)
        for identity, (class_name, source_file) in located.items():
            found[identity] = classes.origin(class_name, source_file, scanned.get(reports[identity].resolve(), ()))
        return found


def _named_class(result: Any) -> tuple[str, str | None] | None:
    """The class and source file that one scanner result names."""
    children: Iterable[ET.Element] = result if hasattr(result, "tag") else ()
    for item in children:
        name = item.get("classname") if _local(item.tag) == "Class" else None
        if name:
            line = next((child for child in item if _local(child.tag) == "SourceLine"), None)
            return name, item.get("sourcefile") or (line.get("sourcefile") if line is not None else None)
    return None


def project_sources(rows: Iterable[Any], syntax: Mapping[str, Any] | None,
                    dispositions: SourceDispositions) -> ProjectSources:
    """JVM sources among the catalog's ``source_file`` rows, with the packages the syntax facts read."""
    files = {str(row.native_id): dispositions.classify(str(row.native_id)) for row in rows
             if str(row.native_id).endswith(JVM_SOURCE_SUFFIXES)}
    facts = (syntax or {}).get("files", {})
    declared = {path: str(package) for path in files
                if (package := (facts.get(path, {}).get("declarations") or {}).get("package"))}
    return ProjectSources(files, declared)


__all__ = ["Archive", "ClassOrigins", "NativeOrigins", "ORIGIN_RULE", "Origin", "ProjectSources", "UNLOCATED",
           "project_sources", "read_archive"]
