"""Which components own a source file: the projects that list it, and the closest component folder.

A Visual Studio project names each source it compiles, and those sources often live in folders that
belong to no component or to many. The accepted manifests are read once, hash-checked, and turned into
one path-to-components map, so every resolver of a run derives the same ownership. Security tagging and
the OWASP assessment both use this map.

Only MSBuild project files state such a list here. CMake, Make, Meson and compile_commands descriptions
are not read; their components keep folder ownership.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
import html
import posixpath
import re
from typing import Any
from xml.parsers import expat

from appsec_review.jobs.build_points import _expand, _norm
from appsec_review.jobs.component_ownership import Ownership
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
# Built files a project copies or links. They are no source, so an unknown folder hides nothing.
_BUILT_SUFFIXES = (".dll", ".exe", ".lib", ".pdb", ".obj", ".so", ".a", ".dylib", ".winmd")
_MAX_IMPORTS = 64
LISTED_BASIS = "project-source-list"
SOLUTION_ONLY_BASIS = "solution-root-without-project"
SOLUTION_ECOSYSTEM = "msbuild-solution"


class ProjectUnreadable(ValueError):
    """The reader could not return the accepted bytes, and the caller records that as a gap."""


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
    problems: tuple[tuple[str, str], ...] = ()

    def gaps(self) -> list[str]:
        """Name every project whose list is missing or incomplete, and why."""
        return [f"project-sources:{manifest}: {problem}" for manifest, problem in self.problems]

    def record(self) -> dict[str, Any]:
        """The ownership facts as JSON; files listed by the same projects share one owner set."""
        sets = sorted(set(self.owners.values()))
        position = {value: number for number, value in enumerate(sets)}
        return {"owner_sets": [list(value) for value in sets],
                "files": {path: position[self.owners[path]] for path in sorted(self.owners)},
                "explicit": sorted(self.explicit)}

    @classmethod
    def from_record(cls, value: Mapping[str, Any]) -> ProjectListing:
        sets = [tuple(item) for item in value["owner_sets"]]
        return cls({path: sets[number] for path, number in value["files"].items()}, frozenset(value["explicit"]))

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
    outside: int = 0
    well_formed: bool = True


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


def _well_formed(text: str) -> bool:
    parser = expat.ParserCreate("utf-8")

    def refuse(*_args: Any) -> None:
        raise ValueError("project files carry no document type")

    parser.StartDoctypeDeclHandler = refuse
    try:
        parser.Parse(text.removeprefix("\ufeff").encode("utf-8"), True)
    except (expat.ExpatError, ValueError):
        return False
    return True


def _parse(path: str, text: str) -> _Manifest:
    """Read target-relative source entries and imported shared-item projects from one manifest."""
    base = posixpath.dirname(path) or "."
    well_formed = _well_formed(text)
    text = _COMMENT.sub("", text)
    entries, imports, unfollowed, outside = [], [], 0, 0
    # Inside shared items the project macros mean the importing project, not this file's folder.
    own_folder = _THIS_FOLDER if path.lower().endswith(SHARED_ITEMS_SUFFIX) else _PROJECT_FOLDER
    items = [_attributes(match) for match in _ITEM.findall(text)]
    items.extend({"Include": value["RelativePath"]} for value in map(_attributes, _FILE.findall(text))
                 if "RelativePath" in value)
    for item in items:
        for value in filter(None, (part.strip() for part in item.get("Include", "").split(";"))):
            value = own_folder.sub("", value)
            if "$(" in value or "%(" in value or "@(" in value or ("*" in value and item.get("Exclude")):
                unfollowed += not value.lower().endswith(_BUILT_SUFFIXES)
                continue
            target = _norm(base, value.replace("\\", "/"))
            if target is not None:
                entries.append(target)
            else:
                outside += 1
    for value in map(_attributes, _IMPORT.findall(text)):
        name = own_folder.sub("", value.get("Project", ""))
        if not name.lower().endswith(SHARED_ITEMS_SUFFIX):
            continue
        target = _norm(base, name.replace("\\", "/")) if "$(" not in name else None
        if target is None:
            unfollowed += 1
        else:
            imports.append(target)
    return _Manifest(tuple(entries), tuple(imports), unfollowed, _SDK.search(text) is None,
                     outside, well_formed)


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
            except (SourceEncodingError, ProjectUnreadable):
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
    problems: set[tuple[str, str]] = set()
    for component_id, manifest, sha256 in sorted(manifests):
        if not manifest.lower().endswith(PROJECT_SUFFIXES):
            continue
        pending: list[tuple[str, str | None]] = [(manifest, sha256)]
        seen: set[str] = set()
        stated, found, sdk, matched, missing = True, False, False, False, 0
        while pending:
            path, expected = pending.pop()
            if path in seen:
                continue
            seen.add(path)
            value = parse(path, expected)
            if value is None:
                unread.add(path)
                problems.add((path, "the project file could not be read; its source list is unknown"))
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
                problems.add((path, f"{unfollowed} source-list entries use build macros, exclusions or unavailable "
                                    "shared items and were not followed"))
            if value.outside:
                problems.add((path, f"{value.outside} source-list entries leave the target and were refused"))
            if not value.well_formed:
                problems.add((path, "the project file is not well-formed XML; its source list may be incomplete"))
            sdk = sdk or not value.explicit
            stated = stated and value.explicit and not unfollowed
            found = found or bool(value.entries)
            for entry in value.entries:
                targets = inventory.expand(entry)
                matched, missing = matched or bool(targets), missing + (not targets)
                for target in targets:
                    # A manifest is a component's own record, never another project's source.
                    if target not in own:
                        owners.setdefault(target, set()).add(component_id)
        if stated and found:
            explicit.add(component_id)
        if manifest in unread:
            continue
        if sdk and not found:
            problems.add((manifest, "the project lists no source file and compiles its folder; "
                                    "its files keep folder ownership"))
        elif not found:
            problems.add((manifest, "the project lists no source file"))
        elif not matched:
            problems.add((manifest, f"none of its {missing} source-list entries is an accepted source file"))
    return ProjectListing({path: tuple(sorted(value)) for path, value in owners.items()},
                          frozenset(explicit), unfollowed_entries, len(unfollowed_manifests), tuple(sorted(unread)),
                          tuple(sorted(problems)))


def settle_ownership(folder: Ownership, listed: Sequence[str], *, explicit: Iterable[str] = (),
                     solutions: Iterable[str] = ()) -> Ownership:
    """Combine the folder decision for one file with the projects that list the file.

    A folder owner keeps the file and every listing project joins it. A solution only names projects,
    so it never owns a listed file, and solutions alone never make a file ambiguous. Where several
    projects share the folder, one that states all its sources owns only what it lists.
    """
    solutions = frozenset(solutions)
    if not listed:
        if folder.status == "ambiguous" and solutions.issuperset(folder.candidates):
            return Ownership("unowned", SOLUTION_ONLY_BASIS)
        return folder
    kept = set(folder.component_ids) - solutions
    if folder.status == "shared":
        kept -= set(explicit)
    owners = tuple(sorted(kept | set(listed)))
    if owners == folder.component_ids:
        return folder
    return Ownership("owned" if len(owners) == 1 else "shared", LISTED_BASIS, owners, owners)
