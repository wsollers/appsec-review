"""Which components own a source file: the projects that list it, else the closest component folder.

A Visual Studio project names each source it compiles, and those sources often live in folders that
belong to no component or to many. The accepted manifests are read once, hash-checked, and turned into
one path-to-components map, so every resolver of a run derives the same ownership.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import html
import posixpath
import re

from appsec_review.jobs.build_points import _expand, _norm
from appsec_review.retrieval.source_text import SourceEncodingError, decode_source_text


PROJECT_SUFFIXES = (".vcxproj", ".vcproj", ".csproj", ".vbproj", ".fsproj")
SHARED_ITEMS_SUFFIX = ".vcxitems"
_ITEM = re.compile(r"<(?:ClCompile|ClInclude|Compile|None|FxCompile)\s([^<>]*)>")
_FILE = re.compile(r"<File\s([^<>]*)>")
_IMPORT = re.compile(r"<Import\s([^<>]*)>")
_ATTRIBUTE = re.compile(r"\b(Include|Exclude|RelativePath|Project)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')")
_COMMENT = re.compile(r"<!--.*?-->", re.S)
_SDK = re.compile(r"<(?:Project|Import)\s[^<>]*\bSdk\s*=|<Sdk\s")
_THIS_FOLDER = re.compile(r"\$\(MSBuildThisFileDirectory\)[\\/]?", re.I)
_PROJECT_FOLDER = re.compile(r"\$\((?:ProjectDir|MSBuildProjectDirectory|MSBuildThisFileDirectory)\)[\\/]?", re.I)
_MAX_IMPORTS = 64


@dataclass(frozen=True, slots=True)
class ProjectListing:
    """The accepted project source lists: owners per listed path, and what could not be followed.

    ``explicit`` names the components whose project states every source it compiles. An SDK-style
    project also compiles its folder implicitly, and a list with entries that could not be followed is
    incomplete, so neither is explicit.
    """
    owners: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    explicit: frozenset[str] = frozenset()
    unfollowed_entries: int = 0
    unfollowed_manifests: int = 0
    unread_manifests: tuple[str, ...] = ()

    def limitations(self) -> list[str]:
        found = []
        if self.unread_manifests:
            found.append(f"accepted project manifests: {len(self.unread_manifests)} could not be read as text within "
                         "the source bound; their source lists are unknown and their files keep folder ownership")
        if self.unfollowed_entries:
            found.append(f"accepted project manifests: {self.unfollowed_entries} source-list entries in "
                         f"{self.unfollowed_manifests} projects use build macros, exclusions or unavailable shared "
                         "items and were not followed; files named only there keep folder ownership")
        return found


@dataclass(frozen=True, slots=True)
class _Manifest:
    entries: tuple[str, ...]
    imports: tuple[str, ...]
    unfollowed: int
    explicit: bool


class _Inventory:
    """Exact lookup first, then a case-insensitive match only when a single accepted file fits."""

    def __init__(self, paths: Iterable[str]):
        self.exact = frozenset(paths)
        self.folded: dict[str, list[str]] = {}
        for path in sorted(self.exact):
            self.folded.setdefault(path.lower(), []).append(path)
        self.lower = sorted(self.folded)

    def match(self, path: str) -> str | None:
        if path in self.exact:
            return path
        candidates = self.folded.get(path.lower(), ())
        return candidates[0] if len(candidates) == 1 else None

    def expand(self, pattern: str) -> list[str]:
        if "*" not in pattern and "?" not in pattern:
            found = self.match(pattern)
            return [found] if found is not None else []
        return [self.folded[path][0] for path in _expand(pattern.lower(), self.lower) if len(self.folded[path]) == 1]


def _attributes(text: str) -> dict[str, str]:
    return {name: html.unescape(first or second) for name, first, second in _ATTRIBUTE.findall(text)}


def _parse(path: str, text: str) -> _Manifest:
    """Read target-relative source entries and imported shared-item projects from one manifest."""
    base = posixpath.dirname(path) or "."
    text = _COMMENT.sub("", text)
    entries, imports, unfollowed = [], [], 0
    # Inside shared items the project macros mean the importing project, not this file's folder.
    own_folder = _THIS_FOLDER if path.lower().endswith(SHARED_ITEMS_SUFFIX) else _PROJECT_FOLDER
    items = [_attributes(match) for match in _ITEM.findall(text)]
    items.extend({"Include": value["RelativePath"]} for value in map(_attributes, _FILE.findall(text))
                 if "RelativePath" in value)
    for item in items:
        for value in filter(None, (part.strip() for part in item.get("Include", "").split(";"))):
            value = own_folder.sub("", value)
            if "$(" in value or "%(" in value or "@(" in value or ("*" in value and item.get("Exclude")):
                unfollowed += 1
                continue
            target = _norm(base, value.replace("\\", "/"))
            if target is not None:
                entries.append(target)
    for value in map(_attributes, _IMPORT.findall(text)):
        name = own_folder.sub("", value.get("Project", ""))
        if not name.lower().endswith(SHARED_ITEMS_SUFFIX):
            continue
        target = _norm(base, name.replace("\\", "/")) if "$(" not in name else None
        if target is None:
            unfollowed += 1
        else:
            imports.append(target)
    return _Manifest(tuple(entries), tuple(imports), unfollowed, _SDK.search(text) is None)


def project_listing(manifests: Sequence[tuple[str, str, str]], paths: Iterable[str],
                    read: Callable[[str, str | None], bytes]) -> ProjectListing:
    """Map each accepted path to the components whose project lists it.

    ``manifests`` holds ``(component_id, manifest, sha256)``; ``read(path, sha256)`` returns verified bytes
    (``None`` means the accepted inventory's own digest) and raises for bytes that no longer match.
    """
    inventory = _Inventory(paths)
    own = {manifest for _, manifest, _ in manifests}
    parsed: dict[str, _Manifest | None] = {}

    def parse(path: str, sha256: str | None) -> _Manifest | None:
        if path not in parsed:
            try:
                parsed[path] = _parse(path, decode_source_text(read(path, sha256)).text)
            except SourceEncodingError:
                parsed[path] = None
            except ValueError as exc:
                if str(exc) != "source exceeds excerpt verification bound":
                    raise
                parsed[path] = None
        return parsed[path]

    owners: dict[str, set[str]] = {}
    explicit: set[str] = set()
    unread: set[str] = set()
    unfollowed_entries, unfollowed_manifests = 0, set()
    for component_id, manifest, sha256 in sorted(manifests):
        if not manifest.lower().endswith(PROJECT_SUFFIXES):
            continue
        pending: list[tuple[str, str | None]] = [(manifest, sha256)]
        seen: set[str] = set()
        stated, found = True, False
        while pending:
            path, expected = pending.pop()
            if path in seen:
                continue
            seen.add(path)
            value = parse(path, expected)
            if value is None:
                unread.add(path)
                stated = False
                continue
            unfollowed = value.unfollowed
            for name in value.imports:
                target = inventory.match(name)
                if target is None or len(seen) + len(pending) > _MAX_IMPORTS:
                    unfollowed += 1
                else:
                    pending.append((target, None))
            if unfollowed:
                unfollowed_entries += unfollowed
                unfollowed_manifests.add(manifest)
            stated = stated and value.explicit and not unfollowed
            found = found or bool(value.entries)
            for entry in value.entries:
                for target in inventory.expand(entry):
                    # A manifest is a component's own record, never another project's source.
                    if target not in own:
                        owners.setdefault(target, set()).add(component_id)
        if stated and found:
            explicit.add(component_id)
    return ProjectListing({path: tuple(sorted(value)) for path, value in owners.items()},
                          frozenset(explicit), unfollowed_entries, len(unfollowed_manifests), tuple(sorted(unread)))