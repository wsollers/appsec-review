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
SETTINGS_SUFFIXES = (".props", ".targets")
# MSBuild imports the nearest of each above a project without being told to.
_FOLDER_SETTINGS = ("Directory.Build.props", "Directory.Build.targets")
# Attributes up to the end of the tag; a quoted value may hold ``>``, as in ``@(Item->'%(Filename)')``.
_VALUES = r"""((?:"[^"]*"|'[^']*'|[^<>"'])*)"""
_ITEM = re.compile(r"<(?:ClCompile|ClInclude|Compile|None|FxCompile)\s" + _VALUES + r">")
_FILE = re.compile(r"<File\s" + _VALUES + r">")
_IMPORT = re.compile(r"<(/ImportGroup|ImportGroup|Import)\b" + _VALUES + r">")
_ATTRIBUTE = re.compile(r"\b(Include|Exclude|RelativePath|Project|Condition|Sdk)\s*=\s*(?:\"([^\"]*)\"|'([^']*)')")
_COMMENT = re.compile(r"<!--.*?-->", re.S)
_SDK = re.compile(r"<(?:Project|Import)\s[^<>]*\bSdk\s*=|<Sdk\s")
_THIS_FOLDER = re.compile(r"\$\(MSBuildThisFileDirectory\)[\\/]?", re.I)
_PROJECT_FOLDER = re.compile(r"\$\((?:ProjectDir|MSBuildProjectDirectory|MSBuildThisFileDirectory)\)[\\/]?", re.I)
_MACRO = re.compile(r"[$%@]\([^()]*\)")
# Imports of the installed build tools, kits and packages: rules and machine settings, never sources of the project.
_TOOLCHAIN = re.compile(
    r"\$\((?:(?:VCTargetsPath|UserRootDir|VSToolsPath|FSharpTargetsPath|"
    r"MSBuild(?:Tools|Bin|SDKs|Extensions|UserExtensions|Framework|ProgramFiles))\w*"
    r"|VSInstallDir|VSInstallRoot|DevEnvDir|VCInstallDir|VCToolsInstallDir|VCIDEInstallDir"
    r"|WindowsSdkDir(?:_\w+)?|TargetPlatformSdkPath|UniversalCRTSdkDir|UCRTContentRoot|NETFXKitsDir|FrameworkSdkDir"
    r"|NuGetPackageRoot|NuGetPropsFile|NuGetTargets|NuGetRestoreTargets"
    r"|ProgramFiles(?:\(x86\))?|ProgramW6432|AppData|LocalAppData"
    r"|CUDAPropsPath|CUDA_PATH(?:_\w+)?"
    r"|GameDK|GameDKLatest|GRDKLatest|GXDKLatest|DurangoXDKInstallPath"
    r"|SCE_(?:ORBIS|PROSPERO)_SDK_DIR|SCE_ROOT_DIR|NINTENDO_SDK_ROOT)\)", re.I)
_SETTINGS_ENDING = re.compile(r"\.(?:props|targets)$")
_EXISTS = re.compile(r"[\s(]*exists\s*\(\s*'([^']*)'\s*\)[\s)]*", re.I)
_FILE_ABOVE = re.compile(r"GetPathOfFileAbove\(\s*'([^'$/\\]+)'", re.I)
# An SDK-style project also compiles the files of its language below its folder.
_IMPLICIT_SOURCES = {".csproj": ".cs", ".vbproj": ".vb", ".fsproj": ".fs"}
# Built files a project copies or links. They are no source, so an unknown folder hides nothing.
_BUILT_SUFFIXES = (".dll", ".exe", ".lib", ".pdb", ".obj", ".so", ".a", ".dylib", ".winmd")
_MAX_IMPORTS = 256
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
    incomplete, so neither is explicit. A settings file it imports (``.props``, ``.targets``) adds the sources
    it names, but one that is not there or not certain only leaves a problem: the project still states its own.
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
class _Settings:
    """An imported ``.props``, ``.targets`` or other project file that is no shared-items project."""
    name: str  # its path, a lower-case pattern (with ``*``) when a macro is in it, or nothing
    guarded: bool = False  # imported only if it exists
    toolchain: bool = False  # below a folder of the installed build tools, so it is not missing here


@dataclass(frozen=True, slots=True)
class _Manifest:
    entries: tuple[str, ...]
    imports: tuple[str, ...]
    unfollowed: int
    explicit: bool
    outside: int = 0
    well_formed: bool = True
    open_names: tuple[str, ...] = ()  # which files the unfollowed entries could name, as ``FileList.open_names``
    settings: tuple[_Settings, ...] = ()


class _Inventory:
    """Exact lookup first, then a case-insensitive match only when a single accepted file fits."""

    def __init__(self, paths: Iterable[str]):
        self.exact = frozenset(paths)
        self.folded: dict[str, list[str]] = {}
        for path in sorted(self.exact):
            self.folded.setdefault(path.lower(), []).append(path)
        self.lower = sorted(self.folded)
        self.settings = frozenset(path for path in self.exact if path.lower().endswith(SETTINGS_SUFFIXES))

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


def _parse(path: str, text: str, project_folder: str | None = None) -> _Manifest:
    """Read target-relative source entries and imports from one manifest.

    ``project_folder`` is given for an imported settings file: MSBuild reads its entries from the folder
    of the project that imports it, and its own imports from its own folder.
    """
    own = posixpath.dirname(path) or "."
    base = own if project_folder is None else project_folder
    well_formed = _well_formed(text)
    text = _COMMENT.sub("", text)
    entries, imports, unfollowed, outside = [], [], 0, 0
    open_names: list[str] = []
    settings: dict[_Settings, None] = {}
    # Inside shared items the project macros mean the importing project, not this file's folder.
    shared = path.lower().endswith(SHARED_ITEMS_SUFFIX)

    def place(value: str, otherwise: str) -> tuple[str, str]:
        """The folder a written path starts from, and the path without the macro that says so."""
        if project_folder is None:
            return otherwise, (_THIS_FOLDER if shared else _PROJECT_FOLDER).sub("", value)
        if _THIS_FOLDER.match(value):
            return own, _THIS_FOLDER.sub("", value)
        return (project_folder if _PROJECT_FOLDER.match(value) else otherwise), _PROJECT_FOLDER.sub("", value)

    items = [_attributes(match) for match in _ITEM.findall(text)]
    items.extend({"Include": value["RelativePath"]} for value in map(_attributes, _FILE.findall(text))
                 if "RelativePath" in value)
    for item in items:
        for value in filter(None, (part.strip() for part in item.get("Include", "").split(";"))):
            folder, value = place(value, base)
            if "$(" in value or "%(" in value or "@(" in value or ("*" in value and item.get("Exclude")):
                if not value.lower().endswith(_BUILT_SUFFIXES):
                    unfollowed += 1
                    open_names.append(_open_name(folder, value))
                continue
            target = _norm(folder, value.replace("\\", "/"))
            if target is not None:
                entries.append(target)
            else:
                outside += 1
    group = ""  # the condition of the ImportGroup around an import
    for tag, attributes in _IMPORT.findall(text):
        value = _attributes(attributes)
        if tag != "Import":
            group = value.get("Condition", "") if tag == "ImportGroup" and not attributes.endswith("/") else ""
            continue
        written = value.get("Project", "")
        folder, name = place(written, own)
        if not name.lower().endswith(SHARED_ITEMS_SUFFIX):
            if written and "Sdk" not in value:
                settings[_Settings(_settings_name(folder, name), any(
                    _asks_for(condition, written) for condition in (value.get("Condition", ""), group)),
                    _TOOLCHAIN.match(written) is not None)] = None
            continue
        target = _norm(folder, name.replace("\\", "/")) if "$(" not in name else None
        if target is None:
            unfollowed += 1
            folder = _MACRO.sub("*", name.replace("\\", "/")).rpartition("/")[0].rpartition("/")[2]
            open_names.append("*" if not folder or "$(" in folder else f"*{folder.lower()}/*")
        else:
            imports.append(target)
    return _Manifest(tuple(entries), tuple(imports), unfollowed, _SDK.search(text) is None,
                     outside, well_formed, tuple(open_names), tuple(settings))


def _asks_for(condition: str, written: str) -> bool:
    """Whether the condition holds only if the ``written`` path exists."""
    if re.search(r"\bor\b|!(?!=)", re.sub(r"'[^']*'", "''", condition), re.I):
        return False
    def plain(path: str) -> str:
        return path.replace("\\", "/").lower()
    return any((asked := _EXISTS.fullmatch(part)) is not None and plain(asked[1]) == plain(written)
               for part in re.split(r"\band\b(?=(?:[^']*'[^']*')*[^']*$)", condition, flags=re.I))


def _settings_name(folder: str, value: str) -> str:
    value = value.replace("\\", "/")
    if (above := _FILE_ABOVE.search(value)) is not None:
        return f"*{above[1].lower()}"
    if "$(" not in value:
        return _norm(folder, value) or ""
    pattern = _MACRO.sub("*", value).lower()
    if "(" in pattern:
        return ""
    if not pattern.startswith("*"):
        return _norm(folder, pattern) or ""
    return "*" + re.sub(r"^(?:\.\./|/)+", "", posixpath.normpath(pattern.lstrip("*/")))


def _settings_files(settings: Iterable[_Settings], files: _Inventory, *,
                    complete: bool) -> tuple[list[tuple[str, bool]], int]:
    """The files these imports bring in, whether each is certain, and how many imports match no file.

    A name with a macro in it is matched by its fixed part, so its files are only possible. An import that
    asks whether its file exists brings in nothing when it does not; ``complete`` says ``files`` can tell.
    One of the installed build tools counts only when a reviewed file fits the fixed part of its name: the
    reviewed source may hold a copy of the tools.
    """
    found: list[tuple[str, bool]] = []
    missing = 0
    for item in settings:
        if item.toolchain and not _SETTINGS_ENDING.sub("", item.name).strip("*./"):
            continue
        if "*" in item.name:
            hits = [(path, False) for path in sorted(could_name((item.name,), files.settings))]
        else:
            hits = [(path, True)] if (path := files.match(item.name)) is not None else []
        found.extend(hits)
        excused = item.toolchain or item.guarded and complete and item.name.lower().endswith(SETTINGS_SUFFIXES)
        missing += not hits and not excused
    return found, missing


def _folder_settings(project: str, files: _Inventory) -> Iterable[tuple[str, bool]]:
    """The settings files MSBuild adds to a project by itself: the nearest of each name above it."""
    for name in _FOLDER_SETTINGS if not project.lower().endswith(".vcproj") else ():
        folder = project
        while folder:
            folder = posixpath.dirname(folder)
            if (path := files.match(posixpath.join(folder, name))) is not None:
                yield path, True
                break


def _importer_folder(path: str, project: str) -> str | None:
    """The folder an imported file's entries start from; none for the project and shared items, which use their own."""
    return None if path == project or path.lower().endswith(SHARED_ITEMS_SUFFIX) else posixpath.dirname(project) or "."


def _open_name(base: str, value: str) -> str:
    """The files an entry with a macro, or with a pattern and exclusions, could name."""
    value = value.replace("\\", "/")
    if "$(" not in value and "%(" not in value and "@(" not in value:
        return (_norm(base, value) or "*").lower()
    value = _MACRO.sub("*", value)
    return "*" if "(" in value or value.endswith("/") else value.rpartition("/")[2].lower()


@dataclass(frozen=True, slots=True)
class FileList:
    """The known files one project file names, and the names of files it could have besides them.

    ``open_names`` are lower-case patterns for the entries that could not be followed: a path below
    the target, or only a file name when it has no slash. ``*`` stands for any characters.
    """
    files: frozenset[str] = frozenset()
    open_names: tuple[str, ...] = ()


def could_name(open_names: Iterable[str], paths: Iterable[str]) -> frozenset[str]:
    """The ``paths`` one of the ``open_names`` fits."""
    def regex(name: str) -> str:
        body = re.escape(re.sub(r"\*\*/|\*+", "*", name)).replace(r"\*", ".*").replace(r"\?", ".")
        return body if "/" in name else "(?:.*/)?" + body

    names = sorted(set(open_names))
    if "*" in names:
        return frozenset(paths)
    fits = re.compile("|".join(map(regex, names)), re.S) if names else None
    return frozenset(path for path in paths if fits.fullmatch(path.lower())) if fits is not None else frozenset()


def file_lists(texts: Mapping[str, str], projects: Iterable[str], known: Iterable[str], *,
               settings_complete: bool = False) -> dict[str, FileList]:
    """What each of the ``projects`` names among the ``known`` files; ``texts`` are the project files by path.

    A shared-items project whose text is not there is taken to name the files below its own folder. A
    project whose own text is missing or damaged can name any file, and so can one that imports a settings
    file whose text is not there. ``settings_complete`` says ``texts`` holds every settings file of the tree.
    """
    inventory, shared = _Inventory(known), _Inventory(texts)
    parsed: dict[tuple[str, str | None], _Manifest] = {}
    found: dict[str, FileList] = {}
    for project in sorted(set(projects)):
        files: set[str] = set()
        open_names: set[str] = set()
        pending, seen = [(project, True), *_folder_settings(project, shared)], set()
        while pending:
            name, certain = pending.pop()
            if name in seen:
                continue
            seen.add(name)
            if (path := shared.match(name)) is None or len(seen) > _MAX_IMPORTS:
                folder = posixpath.dirname(name).lower()
                shared_items = name.lower().endswith(SHARED_ITEMS_SUFFIX)
                open_names.add("*" if name == project or not folder or not shared_items else f"{folder}/*")
                continue
            home = _importer_folder(path, project)
            if (path, home) not in parsed:
                parsed[path, home] = _parse(path, texts[path], home)
            value = parsed[path, home]
            pending.extend((item, certain) for item in value.imports)
            followed, missing = _settings_files(value.settings, shared, complete=settings_complete)
            for item, sure in followed:
                pending.insert(len(pending) if certain and sure else 0, (item, certain and sure))  # certain ones first
            if missing:
                open_names.add("*")
            open_names.update(value.open_names if value.well_formed else ("*",))
            suffix = _IMPLICIT_SOURCES.get(posixpath.splitext(path)[1].lower())
            if suffix is not None and not value.explicit:
                folder = posixpath.dirname(path).lower()
                open_names.add(f"{folder}/*{suffix}" if folder else f"*{suffix}")
            for entry in value.entries:
                targets = inventory.expand(entry)
                if certain:
                    files.update(targets)
                if not certain or not targets and len(inventory.folded.get(entry.lower(), ())) > 1:
                    open_names.add(entry.lower())
        found[project] = FileList(frozenset(files), tuple(sorted(open_names)))
    return found


def project_listing(manifests: Sequence[tuple[str, str, str]], paths: Iterable[str],
                    read: Callable[[str, str | None], bytes]) -> ProjectListing:
    """Map each accepted path to the components whose project lists it.

    ``manifests`` holds ``(component_id, manifest, sha256)``; ``read(path, sha256)`` returns verified bytes
    (``None`` means the accepted inventory's own digest) and raises for bytes that no longer match.
    """
    inventory = _Inventory(paths)
    own = {manifest for _, manifest, _ in manifests}
    texts: dict[str, str | None] = {}
    parsed: dict[tuple[str, str | None], _Manifest] = {}

    def parse(path: str, sha256: str | None, home: str | None) -> _Manifest | None:
        if path not in texts:
            try:
                texts[path] = decode_source_text(read(path, sha256)).text
            except (SourceEncodingError, ProjectUnreadable):
                texts[path] = None
            except ValueError as exc:
                if str(exc) != "source exceeds excerpt verification bound":
                    raise
                texts[path] = None
        if (text := texts[path]) is None:
            return None
        if (path, home) not in parsed:
            parsed[path, home] = _parse(path, text, home)
        return parsed[path, home]

    owners: dict[str, set[str]] = {}
    explicit: set[str] = set()
    unread: set[str] = set()
    unfollowed_entries, unfollowed_manifests = 0, set()
    problems: set[tuple[str, str]] = set()
    for component_id, manifest, sha256 in sorted(manifests):
        if not manifest.lower().endswith(PROJECT_SUFFIXES):
            continue
        # 2: the project and its shared items; 1: settings files they import for certain; 0: possibly.
        pending: list[tuple[str, str | None, int]] = [
            (manifest, sha256, 2), *((path, None, int(sure)) for path, sure in _folder_settings(manifest, inventory))]
        # Settings files have a limit of their own, so they never cut off what the project itself states.
        queued = {True: 1, False: len(pending) - 1}
        seen: set[str] = set()
        stated, named, found, sdk, matched, missing = True, False, False, False, False, 0
        while pending:
            pending.sort(key=lambda item: item[2])
            path, expected, standing = pending.pop()
            if path in seen:
                continue
            seen.add(path)
            value = parse(path, expected, _importer_folder(path, manifest))
            if value is None:
                problems.add((path, "the project file could not be read; its source list is unknown"))
                if standing == 2:
                    unread.add(path)
                    stated = False
                continue
            followed, missing_settings = _settings_files(value.settings, inventory, complete=True)
            unfollowed = value.unfollowed + (0 if standing else len(value.entries))
            beyond = 0
            for name, rank in (*((inventory.match(name), 2) for name in value.imports),
                               *((name, int(sure)) for name, sure in followed)):
                stands = min(standing, rank)
                if name is None or queued[stands == 2] > _MAX_IMPORTS:
                    unfollowed += rank == 2
                    beyond += rank != 2
                elif name not in seen:
                    queued[stands == 2] += 1
                    pending.append((name, None, stands))
            if beyond:
                problems.add((path, f"{beyond} imported settings files are beyond the limit of {_MAX_IMPORTS} per "
                                    "project and were not read; sources that only they name are unknown"))
            if missing_settings:
                problems.add((path, f"{missing_settings} imported settings files are not in the reviewed source; "
                                    "sources that only they name are unknown"))
            if unfollowed:
                problems.add((path, f"{unfollowed} source-list entries use build macros, exclusions or unavailable "
                                    "shared items and were not followed"))
                if standing == 2:
                    unfollowed_entries += unfollowed
                    unfollowed_manifests.add(manifest)
            if value.outside:
                problems.add((path, f"{value.outside} source-list entries leave the target and were refused"))
            if not value.well_formed:
                problems.add((path, "the project file is not well-formed XML; its source list may be incomplete"))
            if standing == 2:
                sdk = sdk or not value.explicit
                stated = stated and value.explicit and not unfollowed
                named = named or bool(value.entries)
            found = found or bool(value.entries)
            for entry in value.entries if standing else ():
                targets = inventory.expand(entry)
                matched, missing = matched or bool(targets), missing + (not targets)
                for target in targets:
                    # A manifest is a component's own record, never another project's source.
                    if target not in own:
                        owners.setdefault(target, set()).add(component_id)
        if stated and named:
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
