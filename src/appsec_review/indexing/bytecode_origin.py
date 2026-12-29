"""Where a finding without a source path comes from: the project's own code or a library it carries.

A bytecode scanner reports a class, not a file of the checkout. The scanner's own result names the class and its
source file, its report names the scanned archives, and the archives' entry lists say which one holds the class.
From these the finding gets a disposition, in this order:

1. ``class_source``: a catalogued source file has the package and file name of the class; its disposition counts.
2. ``project_package``: first-party source declares, or lies in the folder of, exactly this package.
3. ``archive_path``: every archive holding the class lies in a path the review treats as not first-party.
4. ``source_name_only``: a first-party file has the name of the class but not its package: ``undecided``.
5. ``archive_identity``: the archive is one published library.
6. ``bundled_coordinates``: the package belongs to the Maven group of a published library the archive bundles.

A library is published when package evidence from outside the archive lists its Maven coordinate. What an archive says
about itself is not enough, and neither is a name the project's source does not know: a prebuilt in-house library has
both. A published library still does not count if the project's source could hold its classes. When none of these
decides, the finding is ``undecided``: it stays in review and is counted, and the basis says what was missing.
Steps 3, 5 and 6 rest on where the class was found. If the scanner also read an archive that lies in no such path
and that cannot be read here, the class may be in there too, and the finding is ``undecided`` (``unread_archive``).
Archives inside archives are not opened. No library is known by name here.
"""

from __future__ import annotations

from collections import defaultdict
from contextlib import contextmanager
import copy
from dataclasses import dataclass, field
import io
import lzma
from pathlib import Path, PurePosixPath
import re
import struct
import sys
from typing import TYPE_CHECKING, Any, BinaryIO, Callable, Collection, Iterable, Iterator, Mapping, Sequence
import zipfile
import zlib

from appsec_review.generic_key_hits import native_results
from appsec_review.review.dispositions import FIRST_PARTY, UNDECIDED, SourceDispositions
from appsec_review.storage import file_sha256
from appsec_review.storage.validation import validation_scope

if TYPE_CHECKING:
    import xml.etree.ElementTree as ET

ORIGIN_RULE = "appsec-review/bytecode-origin/3"
JVM_SOURCE_SUFFIXES = (".java", ".kt", ".kts", ".scala", ".groovy")
VENDORED = "vendored"

_MOUNTS = ("/target/source/", "/target/", "/workspace/")
_CLASS_ROOTS = re.compile(r"^(?:(?:WEB-INF|BOOT-INF)/classes/|META-INF/versions/\d+/)")
_POM = re.compile(r"^META-INF/maven/[^/]+/[^/]+/pom\.properties$")
_MAX_ENTRIES = 500_000
_MAX_METADATA_FILES = 2_000
_MAX_METADATA_BYTES = 256 * 1024
_MAX_ALL_METADATA_BYTES = 32 * 1024 * 1024
_READ_CHUNK = 64 * 1024
_LOCAL_HEADER_BYTES = 30
_SHOWN_ARCHIVES = 8
# Evidence, in words, that a ``group:artifact`` is a published package; ``None`` if there is none.
Published = Callable[[str], "str | None"]
# What a damaged, encrypted or unsupported archive makes ``zipfile`` and its decoders raise.
_READ_ERRORS = (OSError, ValueError, RuntimeError, EOFError, OverflowError, MemoryError, struct.error,
                zipfile.BadZipFile, zlib.error, lzma.LZMAError)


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
    problem: str = ""                                   # why the coordinates are unknown

    def holds(self, class_name: str) -> bool:
        if self.path.lower().endswith(".class"):
            entry = class_name.replace(".", "/") + ".class"
            return self.path == entry or self.path.endswith("/" + entry)
        return class_name in self.classes


def _properties(text: str) -> dict[str, str]:
    pairs = (line.split("=", 1) for line in text.splitlines() if "=" in line and not line.startswith(("#", "!")))
    return {key.strip(): value.strip() for key, value in pairs}


class EntrySizeError(ValueError):
    """An entry is larger than its reader accepts, or does not have the size its archive states."""


class _Listing(io.BufferedReader):
    """Refuses a list of too many entries before ``zipfile``, which reads it in one piece, makes an object of each."""

    max_entries = 0

    def read(self, size: int | None = -1) -> bytes:
        data = super().read(size)
        if data.count(b"PK\x01\x02") > self.max_entries:
            raise ValueError(f"more than {self.max_entries} entries")
        return data


@contextmanager
def open_archive(file: Path | BinaryIO, max_entries: int = _MAX_ENTRIES,
                 ) -> Iterator[tuple[zipfile.ZipFile, list[zipfile.ZipInfo]]]:
    """The archive and its entries, if there are not too many and none shares bytes with another.

    Entries that share bytes let a small file cost as much as a large one; no tool that builds archives makes them.
    ``zipfile`` only warns about entries at the same place.
    """
    raw = file.open("rb", buffering=0) if isinstance(file, Path) else file
    with _Listing(raw) as listing:                                              # type: ignore[arg-type]
        listing.max_entries = max_entries
        with zipfile.ZipFile(listing) as source:
            entries, end = source.infolist(), 0
            for item in sorted(entries, key=lambda entry: entry.header_offset):
                if item.header_offset < end:
                    raise ValueError(f"entry shares its bytes with another: {item.filename}")
                end = item.header_offset + _LOCAL_HEADER_BYTES + len(item.orig_filename) + item.compress_size
            if end > source.start_dir:
                raise ValueError("an entry reaches into the list of entries")
            yield source, entries


def work_of(item: zipfile.ZipInfo) -> int:
    """The bytes to read and, if the entry is compressed, to expand: long compressed data can expand to nothing."""
    if item.compress_type == zipfile.ZIP_STORED:
        return max(item.compress_size, item.file_size)
    return item.compress_size + item.file_size


def read_entry(source: zipfile.ZipFile, item: zipfile.ZipInfo, limit: int,
               spend: Callable[[int], None] = lambda count: None) -> bytes:
    """One whole entry of at most ``limit`` bytes; ``spend`` is told its ``work_of`` first, then what it holds beyond.

    The size an archive states for an entry is a claim. ``zipfile`` cuts the content to it
    without a word, after it has expanded as much as was asked for. Here the content is expanded in small steps, and
    an entry that holds more or less than stated is an error.

    JAR entries are stored or deflated. ``zipfile`` expands the other ZIP methods in whole blocks before it looks at
    any size, and a few bytes of bzip2 can hold gigabytes, so those are refused.
    """
    stated = item.file_size
    if stated > limit:
        raise EntrySizeError(f"entry states {stated} bytes; the limit is {limit}")
    if item.compress_size > 2 * stated + 1024:
        raise EntrySizeError(f"entry states {stated} bytes but takes {item.compress_size} bytes compressed")
    if item.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise NotImplementedError(f"compression method {item.compress_type} is not part of the JAR format")
    spend(work_of(item))
    unbounded = copy.copy(item)
    unbounded.file_size = sys.maxsize       # so that ``zipfile`` returns what is there, not what is stated
    unbounded.CRC = None                    # type: ignore[assignment]  # checked below, once the size is right
    content, held, checksum = io.BytesIO(), 0, 0
    with source.open(unbounded) as stream:
        while held <= stated and (chunk := stream.read1(_READ_CHUNK)):
            held += len(chunk)
            checksum = zlib.crc32(chunk, checksum)
            content.write(chunk)
    if held != stated:
        spend(max(0, held - stated))
        raise EntrySizeError(f"entry states {stated} bytes but holds {'more' if held > stated else held}")
    if checksum != item.CRC:
        raise zipfile.BadZipFile("entry does not match its checksum")
    return content.getvalue()


def read_archive(file: Path, path: str) -> Archive:
    """The class names and the identity that one JAR-like file gives itself; a loose ``.class`` holds itself.

    An archive bundles what all its ``pom.properties`` say. If one of them cannot be read, none is used.
    """
    if path.lower().endswith(".class"):
        return Archive(path, frozenset())
    with open_archive(file) as (source, entries):
        classes = frozenset(_CLASS_ROOTS.sub("", item.filename)[:-6].replace("/", ".") for item in entries
                            if item.filename.endswith(".class")
                            and not item.filename.endswith(("module-info.class", "package-info.class")))
        poms = [item for item in entries if _POM.match(item.filename)]
        if len(poms) > _MAX_METADATA_FILES or sum(map(work_of, poms)) > _MAX_ALL_METADATA_BYTES:
            return Archive(path, classes, problem=f"its {len(poms)} pom.properties files exceed the limit")
        coordinates = set()
        for item in poms:
            try:
                found = _properties(read_entry(source, item, _MAX_METADATA_BYTES).decode("utf-8", "replace"))
            except _READ_ERRORS as error:
                return Archive(path, classes, problem=f"{item.filename[:300]} is unreadable: {type(error).__name__}")
            if found.get("groupId") and found.get("artifactId"):
                coordinates.add((found["groupId"], found["artifactId"]))
    return Archive(path, classes, tuple(sorted(coordinates)))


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
    _unplaced: frozenset[str] = field(init=False)       # class names that files without a known package suggest

    def __post_init__(self) -> None:
        self._by_name, self._by_folder = defaultdict(list), defaultdict(set)
        for path, disposition in self.files.items():
            pure = PurePosixPath(path)
            self._by_name[pure.name].append(path)
            if disposition == FIRST_PARTY:
                self._by_folder[pure.parent.name].add(f"/{pure.parent.as_posix()}")
        self.packages = frozenset(package for path, package in self.declared.items()
                                  if package and self.files.get(path) == FIRST_PARTY)
        stems = [PurePosixPath(path).stem for path, disposition in self.files.items()
                 if disposition == FIRST_PARTY and not self.declared.get(path)]
        # Kotlin compiles the functions of Tool.kt into the class ToolKt.
        self._unplaced = frozenset(stems) | {f"{stem}Kt" for stem in stems}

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

    def may_hold(self, classes: Iterable[str]) -> bool:
        """Whether first-party source has, or could have, one of these classes.

        The package is read from Java files only. Any other file can be in any package, so its name decides.
        """
        return any(self.owns(package) for package in {_package(name) for name in classes}) or any(
            _outer(name) in self._unplaced
            or any(self.files[path] == FIRST_PARTY
                   for path in self.of_class(_package(name), _source_names(name, None))) for name in classes)

    def related(self, name: str) -> bool:
        """Whether a library name shares its organisation (first two labels) with first-party source."""
        head = name.split(".")[:2]
        if any(_within(name, item) or _within(item, name) or item.split(".")[:2] == head for item in self.packages):
            return True
        folders = f"/{'/'.join(head)}/"
        return len(head) == 2 and any(folders in f"{item}/" for items in self._by_folder.values() for item in items)


def _outer(class_name: str) -> str:
    return class_name.rpartition(".")[2].split("$", 1)[0]


def _source_names(class_name: str, source_file: str | None) -> list[str]:
    if source_file and source_file.endswith(JVM_SOURCE_SUFFIXES):
        return [source_file]
    return [_outer(class_name) + suffix for suffix in JVM_SOURCE_SUFFIXES]


class ClassOrigins:
    """Decides the origin of a class from the project's sources and the archives a scanner read."""

    def __init__(self, sources: ProjectSources, archives: Iterable[Archive], dispositions: SourceDispositions,
                 published: Published | None = None) -> None:
        self._sources, self._dispositions, self._published = sources, dispositions, published
        self._archives = {item.path: item for item in archives}
        self._identities: dict[tuple[str, ...], str | None] = {}

    def _library(self, archive: Archive) -> str | None:
        """What shows that this archive is a published library that is not the project's own."""
        key = (archive.path,)
        if key not in self._identities:
            self._identities[key] = self._find_library(archive)
        return self._identities[key]

    def _find_library(self, archive: Archive) -> str | None:
        if len(archive.coordinates) != 1:
            return None
        group, artifact = archive.coordinates[0]
        file_name = PurePosixPath(archive.path).name
        if not re.match(re.escape(artifact) + r"(?![A-Za-z0-9])", file_name):
            return None
        return self._third_party(group, artifact, archive.classes)

    def _third_party(self, group: str, artifact: str, classes: Collection[str]) -> str | None:
        """The evidence that ``group:artifact`` is published by others, if none of ``classes`` can be the project's.

        An archive states its own coordinate, so an in-house library has one as well. Only package evidence from
        outside the archive shows that the coordinate is a published one.
        """
        evidence = self._published(f"{group}:{artifact}") if self._published is not None else None
        if evidence is None or not classes or self._sources.related(group) or self._sources.may_hold(classes):
            return None
        return f"Maven coordinate {group}:{artifact}, {evidence}"

    def _bundled(self, archive: Archive, package: str) -> str | None:
        for group, artifact in archive.coordinates:
            if "." in group and _within(package, group):
                key = (archive.path, group, artifact)
                if key not in self._identities:
                    inside = [name for name in archive.classes if _within(_package(name), group)]
                    self._identities[key] = self._third_party(group, artifact, inside)
                if library := self._identities[key]:
                    return library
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
        unread = next((path for path in scanned if path not in self._archives
                       and self._dispositions.classify(path) == FIRST_PARTY), None)

        def by_archive(disposition: str, basis: str, detail: str) -> Origin:
            if unread is not None:
                return found(UNDECIDED, "unread_archive",
                             f"{detail}; but archive {unread} could not be read and may hold this class too")
            return found(disposition, basis, detail)

        paths = {self._dispositions.classify(item.path) for item in holding}
        if len(paths) == 1 and FIRST_PARTY not in paths:
            return by_archive(paths.pop(), "archive_path",
                              f"archive {holding[0].path} is not first-party by its path")
        same_name = self._sources.named(names)
        if same_name:
            return found(UNDECIDED, "source_name_only",
                         f"{same_name[0]} has the file name but not the package of this class")
        for archive in holding:
            if library := self._library(archive):
                return by_archive(VENDORED, "archive_identity", f"archive {archive.path} is a library: {library}")
        for archive in holding:
            if library := self._bundled(archive, package):
                return by_archive(VENDORED, "bundled_coordinates",
                                  f"archive {archive.path} bundles a library: {library}")
        if not holding:
            return found(UNDECIDED, "class_not_located", "no readable scanned archive lists this class")
        return found(UNDECIDED, "no_decisive_evidence",
                     f"nothing in the project's source or the package evidence says whose class this is, "
                     f"found in {holding[0].path}")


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
                 artifact_inputs: Mapping[str, Any] | None, published: Published | None = None) -> None:
        self._run_root, self._sources, self._dispositions = run_root, sources, dispositions
        self._inputs = {str(item["target_relative_path"]): item
                        for item in (artifact_inputs or {}).get("target_artifacts") or ()
                        if isinstance(item, Mapping) and item.get("target_relative_path")}
        self._published = published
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
            archive = read_archive(file, path)
        except _READ_ERRORS as error:
            self._gaps[f"bytecode origin: archive {path} is unreadable: {type(error).__name__}"] = None
            return None
        if archive.problem:
            self._gaps["bytecode origin: the libraries that archive "
                       f"{path} names are unknown: {archive.problem}"] = None
        return archive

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
        if located and self._published is None:
            self._gaps["bytecode origin: no published-package evidence is available, so no archive or bundled "
                       "coordinate can be recognised as a third-party library"] = None
        wanted = sorted({path for paths in scanned.values() for path in paths}) if self._listed else []
        classes = ClassOrigins(self._sources, filter(None, map(self._archive, wanted)), self._dispositions,
                               self._published)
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
