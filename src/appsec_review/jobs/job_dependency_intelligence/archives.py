"""Libraries that prebuilt Java archives in the target name themselves.

Identity comes from an archive's own metadata, strongest first:

* ``META-INF/maven/**/pom.properties`` states an exact Maven coordinate. A shaded archive holds several,
  and each one is a component.
* The manifest states a title, a version and sometimes a vendor, but no coordinate. Such a component is
  labelled ``manifest``. It takes a Maven name only when the run's pinned advisory data publishes exactly one
  matching package, and then it is a ``candidate``, never an exact identity and never a Package URL.

A file name alone never identifies a component. An archive that stays unnamed, unread or only partly named is
a named gap. Being found in the tree does not show that an archive ships, so delivery stays as catalogued.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import hashlib
import io
from pathlib import Path
import re
import sqlite3
from typing import Any, BinaryIO
from urllib.parse import quote
import zipfile

from appsec_review.indexing.bytecode_origin import (
    _MAX_METADATA_BYTES, _MAX_METADATA_FILES, _POM, _READ_ERRORS, _properties, open_archive, read_entry, work_of,
)
from appsec_review.storage import file_sha256
from appsec_review.storage.shared import safe_path

INVENTORY_SCHEMA = "appsec-review/archive-component-inventory/1"
ARCHIVE_SUFFIXES = (".jar", ".war", ".ear")
IDENTITY_COORDINATE, IDENTITY_CANDIDATE, IDENTITY_MANIFEST = "coordinate", "candidate", "manifest"
MATCH_CANDIDATE = "osv-index-identity-candidate"
MAX_DEPTH = 3
MAX_NESTED_BYTES = 256 * 1024 * 1024
MAX_NESTED_ARCHIVES = 2_000
# Budget of one catalogued archive with everything nested in it: bytes read and expanded, the share of metadata in
# them, whose text costs far more to parse, metadata files, and entries listed by nested archives. A small file gets
# a smaller budget: nested in one another, a few hundred KB can turn into hundreds of MB of slow compressed data.
MAX_WORK_BYTES = 512 * 1024 * 1024
BASE_WORK_BYTES = 64 * 1024 * 1024
WORK_PER_FILE_BYTE = 8
MAX_METADATA_WORK_BYTES = 32 * 1024 * 1024
MAX_METADATA_READS = 5_000
MAX_NESTED_ENTRIES = 1_000_000
_COMPANIONS = ("-sources", "-javadoc")
_NAMES_PER_GAP = 20
_SHOWN_NAME = 512
_TOKEN = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.\-]{0,255}")
_VERSION = re.compile(r"[0-9A-Za-z][0-9A-Za-z_.+\-]{0,127}")
_MANIFEST = "META-INF/MANIFEST.MF"
# ``artifactId`` -> every published Maven ``group:artifact`` in the pinned advisory data with that artifact.
PublishedNames = Callable[[str], Sequence[str]]


@dataclass(slots=True)
class ArchiveInventory:
    packages: list[dict[str, Any]] = field(default_factory=list)
    gaps: list[dict[str, str]] = field(default_factory=list)
    archives: list[dict[str, Any]] = field(default_factory=list)

    def document(self, source_fingerprint: str) -> dict[str, Any]:
        outcomes: dict[str, int] = {}
        for row in self.archives:
            outcomes[row["outcome"]] = outcomes.get(row["outcome"], 0) + 1
        return {"schema": INVENTORY_SCHEMA, "source_fingerprint": source_fingerprint,
                "archive_count": len(self.archives), "outcomes": dict(sorted(outcomes.items())),
                "component_observations": len(self.packages), "archives": self.archives, "gaps": self.gaps}


def is_archive(path: object) -> bool:
    return isinstance(path, str) and path.casefold().endswith(ARCHIVE_SUFFIXES)


def published_names(database: Path) -> PublishedNames:
    """Published Maven names per ``artifactId`` from the pinned OSV index; malware reports name no library."""
    by_artifact: dict[str, list[str]] | None = None

    def names(artifact: str) -> Sequence[str]:
        nonlocal by_artifact
        if by_artifact is None:
            by_artifact = {}
            connection = sqlite3.connect(f"{database.as_uri()}?mode=ro&immutable=1", uri=True)
            try:
                for (name,) in connection.execute("SELECT DISTINCT name FROM package WHERE ecosystem = 'Maven' "
                                                  "AND advisory_id NOT LIKE 'MAL-%' ORDER BY name"):
                    by_artifact.setdefault(str(name).split(":", 1)[-1], []).append(str(name))
            finally:
                connection.close()
        return by_artifact.get(artifact, [])
    return names


def archive_evidence(dependency: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return [row["archive_evidence"] for row in dependency.get("observations") or ()
            if isinstance(row, Mapping) and isinstance(row.get("archive_evidence"), Mapping)]


def identity_is_candidate(dependency: Mapping[str, Any]) -> bool:
    """True when only an archive's weaker evidence ties this dependency to its published name."""
    evidence = archive_evidence(dependency)
    return (bool(evidence) and len(evidence) == len(dependency.get("observations") or ())
            and all(item.get("identity") == IDENTITY_CANDIDATE for item in evidence))


def cpe_name(value: str) -> str:
    """A title in the escaped spelling NVD uses for product and vendor names (``Example Driver/J``)."""
    return re.sub(r"([^\w.\-])", r"\\\1", re.sub(r"\s+", "_", value.strip().casefold()))


def _organisation(name: str) -> list[str]:
    parts = [part for part in name.casefold().split(".") if part]
    return parts[1:] if len(parts) > 1 else parts


def _manifest(text: str) -> dict[str, str]:
    """The main section of a manifest; a line that starts with a space continues the line before it."""
    values: dict[str, list[str]] = {}
    last = None
    for line in text.splitlines():
        if not line.strip():
            break
        if line.startswith(" ") and last is not None:
            values[last].append(line[1:])
            continue
        key, separator, value = line.partition(":")
        last = key.strip().casefold() if separator else None
        if last is not None:
            values[last] = [value.strip()]
    return {key: "".join(parts) for key, parts in values.items()}


def _first(values: Mapping[str, str], keys: Iterable[str], pattern: re.Pattern[str] | None = None) -> str | None:
    for key in keys:
        value = values.get(key, "").split(";", 1)[0].strip()
        if value and "${" not in value and len(value) <= 256 and (pattern is None or pattern.fullmatch(value)):
            return value
    return None


def _reason(error: BaseException) -> str:
    name = type(error).__name__
    return f"{name}: {error}"[:200] if isinstance(error, (ValueError, NotImplementedError)) else name


def _name(entry: zipfile.ZipInfo) -> str:
    """The name for reports; an archive can give an entry a name of 64 KB."""
    return entry.filename if len(entry.filename) <= _SHOWN_NAME else entry.filename[:_SHOWN_NAME] + "..."


def _stem(path: str) -> str:
    return path.replace("\\", "/").rsplit("/", 1)[-1].rsplit(".", 1)[0]


class _Reader:
    def __init__(self, inventory: ArchiveInventory, row: Mapping[str, Any], published: PublishedNames | None) -> None:
        self.inventory = inventory
        self.row = row
        self.published = published
        self.nested = 0
        self.budget = self.bytes_left = MAX_WORK_BYTES
        self.metadata_left = MAX_METADATA_WORK_BYTES
        self.reads_left = MAX_METADATA_READS
        self.entries_left = MAX_NESTED_ENTRIES
        self.skipped: dict[str, tuple[int, str]] = {}       # what stays unread: how many, and the first

    def gap(self, kind: str, detail: str) -> None:
        self.inventory.gaps.append({"kind": kind, "detail": detail})

    def record(self, path: str, sha256: str, outcome: str, **extra: Any) -> None:
        self.inventory.archives.append({
            "path": path, "sha256": sha256, "outcome": outcome,
            "delivery_status": str(self.row.get("delivery_status") or "unknown"), **extra})

    def unreadable(self, path: str, sha256: str, reason: str) -> None:
        self.record(path, sha256, "unreadable", reason=reason)
        self.gap("archive_unreadable", f"archive {path} was not read ({reason}); its libraries are unknown and "
                                       "were not checked for advisories")

    def limit_to(self, file_bytes: int) -> None:
        self.budget = self.bytes_left = min(MAX_WORK_BYTES, BASE_WORK_BYTES + WORK_PER_FILE_BYTE * file_bytes)

    def skip(self, kind: str, name: str) -> None:
        count, first = self.skipped.get(kind, (0, name))
        self.skipped[kind] = (count + 1, first)

    def over_budget(self, kind: str, path: str, entry: zipfile.ZipInfo) -> bool:
        """Whether what is left cannot pay for the entry, which then stays unread."""
        metadata = kind == "metadata file"
        work = work_of(entry)
        if work > self.bytes_left or metadata and (self.reads_left <= 0 or work > self.metadata_left):
            self.skip(kind, f"{path}!/{_name(entry)}")
            return True
        return False

    def spend(self, count: int) -> None:
        self.bytes_left -= count

    def spend_metadata(self, count: int) -> None:
        self.bytes_left -= count
        self.metadata_left -= count

    def finish(self) -> None:
        for kind, (count, first) in self.skipped.items():
            self.gap("archive_unreadable",
                     f"archive {self.row.get('target_relative_path')}: its budget ({self.budget} bytes read and "
                     f"expanded, {MAX_METADATA_WORK_BYTES} of them in {MAX_METADATA_READS} metadata files, "
                     f"{MAX_NESTED_ENTRIES} nested entries) left {count} {kind}(s) unread, from {first}; their "
                     "libraries are unknown and were not checked for advisories")

    def read(self, stream: Path | BinaryIO, path: str, sha256: str, depth: int) -> None:
        try:
            with open_archive(stream) as (source, entries):
                self._identify(source, entries, path, sha256)
                self._nested(source, entries, path, depth)
        except _READ_ERRORS as error:
            self.unreadable(path, sha256, _reason(error))

    def _text(self, source: zipfile.ZipFile, entry: zipfile.ZipInfo, path: str) -> str:
        if self.reads_left > 0 and entry.file_size > _MAX_METADATA_BYTES:
            self.reads_left -= 1
            self.gap("archive_metadata_unread", f"archive {path}: {_name(entry)} exceeds {_MAX_METADATA_BYTES} "
                                                "bytes and was not read")
            return ""
        if self.over_budget("metadata file", path, entry):
            return ""
        self.reads_left -= 1
        try:
            return read_entry(source, entry, _MAX_METADATA_BYTES, self.spend_metadata).decode("utf-8", "replace")
        except _READ_ERRORS as error:
            self.gap("archive_metadata_unread",
                     f"archive {path}: {_name(entry)} is unreadable: {_reason(error)}")
            return ""

    def _nested(self, source: zipfile.ZipFile, entries: Sequence[zipfile.ZipInfo], path: str, depth: int) -> None:
        for entry in entries:
            if entry.is_dir() or not is_archive(entry.filename):
                continue
            inner = f"{path}!/{_name(entry)}"
            self.nested += 1
            reason = (f"nested deeper than {MAX_DEPTH} levels" if depth >= MAX_DEPTH else
                      f"larger than {MAX_NESTED_BYTES} bytes" if entry.file_size > MAX_NESTED_BYTES else None)
            if self.nested > MAX_NESTED_ARCHIVES:
                left = sum(1 for item in entries if is_archive(item.filename)) - MAX_NESTED_ARCHIVES
                self.gap("archive_unreadable", f"archive {path}: about {max(1, left)} nested archives beyond "
                                               f"{MAX_NESTED_ARCHIVES}, from {_name(entry)}, were not read")
                return
            if reason is None:
                if self.over_budget("nested archive", path, entry):
                    self.record(inner, "", "unreadable", reason="beyond the budget of its catalogued archive")
                    continue
                try:
                    data = read_entry(source, entry, MAX_NESTED_BYTES, self.spend)
                except _READ_ERRORS as error:
                    reason = _reason(error)
                else:
                    # Every listed entry has this signature. Counting them is cheap; listing them is not.
                    listed = data.count(b"PK\x01\x02")
                    if listed > self.entries_left:
                        self.skip("nested archive", inner)
                        self.record(inner, "", "unreadable", reason="beyond the budget of its catalogued archive")
                        continue
                    self.entries_left -= listed
                    self.read(io.BytesIO(data), inner, hashlib.sha256(data).hexdigest(), depth + 1)
            if reason is not None:
                self.unreadable(inner, "", reason)

    def _component(self, path: str, sha256: str, *, name: str, version: str | None, identity: str, basis: str,
                   role: str, products: Iterable[str], vendors: Iterable[str], purl: str | None = None,
                   ecosystem: str | None = None, **facts: Any) -> None:
        evidence = {
            "archive_path": path, "archive_sha256": sha256, "identity": identity, "basis": basis, "role": role,
            "delivery_status": str(self.row.get("delivery_status") or "unknown"),
            "delivery_basis": "found in the target tree; not shown to ship",
            "catalog_path": str(self.row.get("target_relative_path") or ""),
            "catalog_sha256": str(self.row.get("sha256") or ""),
            "advisory_products": sorted({cpe_name(item) for item in products if item}),
            "advisory_vendors": sorted({cpe_name(item) for item in vendors if item}), **facts,
        }
        identity_text = "\0".join((path, sha256, name, version or "", identity))
        self.inventory.packages.append({
            "observation_id": "archive-" + hashlib.sha256(identity_text.encode()).hexdigest()[:24],
            "name": name, "version": version, "path": path, "archive_evidence": evidence,
            **({"version_kind": "observed"} if version else {}),
            **({"purl": purl} if purl else {}), **({"ecosystem": ecosystem} if ecosystem else {}),
        })

    def _identify(self, source: zipfile.ZipFile, entries: Sequence[zipfile.ZipInfo], path: str, sha256: str) -> None:
        stem = _stem(path)
        if stem.casefold().endswith(_COMPANIONS) and not any(item.filename.endswith(".class") for item in entries):
            self.record(path, sha256, "companion_skipped")
            return
        manifest_entry = next((item for item in entries if item.filename.upper() == _MANIFEST), None)
        manifest = _manifest(self._text(source, manifest_entry, path)) if manifest_entry is not None else {}
        stated = _first(manifest, ("implementation-version", "bundle-version"), _VERSION)
        poms = [item for item in entries if _POM.match(item.filename)]
        if len(poms) > _MAX_METADATA_FILES:
            self.gap("archive_metadata_unread", f"archive {path}: {len(poms) - _MAX_METADATA_FILES} "
                                                "pom.properties files beyond the limit were not read")
        coordinates: dict[tuple[str, str, str | None], str] = {}
        for entry in poms[:_MAX_METADATA_FILES]:
            found = _properties(self._text(source, entry, path))
            group, artifact = found.get("groupId", ""), found.get("artifactId", "")
            if not _TOKEN.fullmatch(group) or not _TOKEN.fullmatch(artifact):
                self.gap("archive_identity_incomplete", f"archive {path}: {_name(entry)} states no usable "
                                                        "groupId and artifactId")
                continue
            version = found.get("version", "")
            coordinates.setdefault((group, artifact, version if _VERSION.fullmatch(version) else None),
                                   _name(entry))
        own = None
        for (group, artifact, version), member in sorted(coordinates.items(), key=lambda item: str(item[0])):
            is_own = (re.match(re.escape(artifact) + r"(?:[-_.]?v?\d.*)?$", stem, re.IGNORECASE) is not None
                      or len(coordinates) == 1 and version is not None and version == stated)
            own = own or (group, artifact) if is_own else own
            name = f"{group}:{artifact}"
            self._component(
                path, sha256, name=name, version=version, ecosystem="Maven", identity=IDENTITY_COORDINATE,
                basis="pom_properties", role="archive" if is_own else "bundled", member=member,
                purl=f"pkg:maven/{quote(group, safe='')}/{quote(artifact, safe='')}"
                     + (f"@{quote(version, safe='')}" if version else ""),
                products=(artifact,), vendors=_organisation(group))
            if version is None:
                self.gap("archive_identity_incomplete", f"archive {path}: {member} names {name} without a usable "
                                                        "version; no advisory was checked for it")
            self._similar_names(path, name, artifact)
        if own is not None:
            self.record(path, sha256, "coordinate", components=len(coordinates))
            return
        if self._from_manifest(manifest, stated, stem, path, sha256):
            return
        if coordinates:
            self.record(path, sha256, "bundled_only", components=len(coordinates))
            self.gap("archive_identity_incomplete",
                     f"archive {path} names {len(coordinates)} bundled librar{'y' if len(coordinates) == 1 else 'ies'} "
                     "but not itself; its own code was not checked for advisories")
            return
        self.record(path, sha256, "unidentified")
        hint = re.fullmatch(r"(.+?)[-_]v?(\d[\w.+\-]*)", stem) if len(stem) <= 256 else None
        self.gap("archive_unidentified",
                 f"archive {path} has no usable pom.properties or manifest name and version; it is not checked for "
                 "advisories (not a clean result)" + (
                     f". Unconfirmed file-name candidate: {hint[1]} {hint[2]}" if hint else ""))

    def _similar_names(self, path: str, name: str, artifact: str) -> None:
        """Say so when the pinned data knows the artifact only under other groups (a fork or a relocation)."""
        published = list(self.published(artifact)) if self.published is not None else []
        if published and name not in published:
            self.gap("archive_coordinate_unpublished",
                     f"archive {path}: the pinned advisory data has nothing for {name}, but does for "
                     f"{len(published)} other Maven package(s) with this artifact name: {', '.join(published[:5])}. "
                     "Those advisories were not applied")

    def _from_manifest(self, manifest: Mapping[str, str], version: str | None, stem: str, path: str,
                       sha256: str) -> bool:
        title = _first(manifest, ("implementation-title", "bundle-name", "bundle-symbolicname",
                                  "automatic-module-name"))
        if title is None or version is None:
            return False
        vendor_ids = [value for key in ("implementation-vendor-id", "bundle-symbolicname", "automatic-module-name")
                      if (value := _first(manifest, (key,), _TOKEN)) and "." in value]
        vendor_names = [value for key in ("implementation-vendor", "bundle-vendor")
                        if (value := _first(manifest, (key,)))]
        facts = {"manifest": {key: manifest[key][:256] for key in (
            "implementation-title", "implementation-version", "implementation-vendor-id", "implementation-vendor",
            "bundle-symbolicname", "bundle-name", "bundle-version", "bundle-vendor", "automatic-module-name")
            if manifest.get(key)}, "member": _MANIFEST}
        artifacts = {value for value in (
            stem[:-len(version) - 1] if stem.endswith((f"-{version}", f"_{version}")) else None,
            _first(manifest, ("implementation-title",), _TOKEN), _first(manifest, ("bundle-name",), _TOKEN)) if value}
        organisations = {_organisation(value)[0] for value in vendor_ids}
        published = sorted({name for artifact in sorted(artifacts)
                            for name in (self.published(artifact) if self.published is not None else ())
                            if _organisation(name.partition(":")[0])[:1]
                            and _organisation(name.partition(":")[0])[0] in organisations})
        vendors = [*vendor_names, *(part for value in vendor_ids for part in _organisation(value))]
        if len(published) == 1:
            group, _, artifact = published[0].partition(":")
            self._component(
                path, sha256, name=published[0], version=version, ecosystem="Maven", identity=IDENTITY_CANDIDATE,
                basis="manifest_matches_one_published_package", role="archive", products=(title, artifact),
                vendors=[*vendors, *_organisation(group)], **facts)
            self.record(path, sha256, "candidate", components=1)
            return True
        self._component(path, sha256, name=title, version=version, identity=IDENTITY_MANIFEST,
                        basis="manifest_attributes", role="archive", products=(title, *artifacts), vendors=vendors,
                        **facts)
        self.record(path, sha256, "manifest_only", components=1)
        self.gap("archive_coordinate_unresolved",
                 f"archive {path} names itself {title} {version} in its manifest, but "
                 + (f"{len(published)} published Maven packages fit: {', '.join(published[:5])}" if published else
                    "no published Maven package in the pinned advisory data fits")
                 + "; package advisories were not checked for it (not a clean result)")
        return True


def read_archives(run_root: Path, rows: Sequence[Mapping[str, Any]], *, published: PublishedNames | None = None,
                  uncatalogued: Sequence[Mapping[str, Any]] = ()) -> ArchiveInventory:
    """Read every catalogued target archive; ``uncatalogued`` names files that never became artifacts."""
    inventory = ArchiveInventory()
    selected = {(str(row["target_relative_path"]), str(row.get("sha256"))): row for row in rows
                if is_archive(row.get("target_relative_path"))}
    for (path, sha256), row in sorted(selected.items(), key=lambda item: item[0]):
        reader = _Reader(inventory, row, published)
        try:
            file = safe_path(run_root, str(row["path"]))
            present = file.is_file()
        except (KeyError, OSError, ValueError):
            present = False
        if not present:
            reader.unreadable(path, sha256, "the catalogued copy is unavailable")
            continue
        if file_sha256(file) != sha256:
            raise ValueError(f"catalogued archive differs from its accepted hash: {path}")
        reader.limit_to(file.stat().st_size)
        reader.read(file, path, sha256, 0)
        reader.finish()
    catalogued = {path for path, _ in selected}
    for gap in uncatalogued:
        path = gap.get("path") if isinstance(gap, Mapping) else None
        if is_archive(path) and path not in catalogued:
            _Reader(inventory, {}, published).unreadable(
                str(path), "", f"not catalogued: {gap.get('reason') or gap.get('kind') or 'unknown'}")
    companions = [row["path"] for row in inventory.archives if row["outcome"] == "companion_skipped"]
    for start in range(0, len(companions), _NAMES_PER_GAP):
        inventory.gaps.append({
            "kind": "archive_companion_skipped",
            "detail": f"{len(companions)} source or documentation archive(s) hold no classes and are not "
                      f"components: {', '.join(companions[start:start + _NAMES_PER_GAP])}"})
    return inventory


__all__ = ["ARCHIVE_SUFFIXES", "ArchiveInventory", "IDENTITY_CANDIDATE", "IDENTITY_COORDINATE", "IDENTITY_MANIFEST",
           "MATCH_CANDIDATE", "archive_evidence", "cpe_name", "identity_is_candidate", "is_archive",
           "published_names", "read_archives"]
