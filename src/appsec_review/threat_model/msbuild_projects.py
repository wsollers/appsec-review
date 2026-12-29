"""What the MSBuild project files in the accepted target catalog say they build and link.

``job_target_catalog`` publishes ``build-targets.json``: every build unit with its complete build
points and, in ``descriptor_package.documents``, the text of its project files. This module reads
that document and the text of the ``.props`` and ``.targets`` files in the catalog's source index. It
never opens a file of the target and never evaluates MSBuild.

A Makefile project hands its build to another tool, so ``TargetName`` does not name its product. The file
name in ``NMakeOutput`` does, one per configuration. A property in that name is replaced only when the
file, or the condition the entry stands under, gives it one value. An output whose name stays open is
counted in ``unread_outputs``.

The catalog lists only the source entries it can match letter for letter. The project's text is read
again for the others: an entry that names a known file in another case is that file, and an entry that
cannot be followed (a macro, exclusions, shared items) is kept in ``open_names``. Entries of imported
``.props`` and ``.targets`` files count too. If such a file is not in the index, the project can name any
file (``*``); imports of the installed build tools bring in no sources and are left out.

Only what a project file settles by itself is used. A reference with a condition is kept apart in
``conditional_references``. It is also counted in ``unused_references``, together with references that
have a macro or a pattern in their path or name a project the catalog does not hold.
References to other projects written in imported files (``.props``, ``.targets``, ``.vcxitems``) are not read.
"""
from __future__ import annotations

import posixpath
import re
from typing import Any, Iterator, Mapping
import xml.etree.ElementTree as ET

from appsec_review.jobs.project_sources import SETTINGS_SUFFIXES, SHARED_ITEMS_SUFFIX, file_lists
from appsec_review.threat_model.contract import EvidenceRecord, FactKind
from appsec_review.threat_model.view import BuildProject

MSBUILD_SYSTEMS = frozenset({"msbuild", "dotnet", "vcbuild"})
_PROJECT_FILE = re.compile(r"\.(?:vcx|cs|vb|fs|vc)proj$", re.IGNORECASE)
_KINDS = {"application": FactKind.PROCESS, "exe": FactKind.PROCESS, "winexe": FactKind.PROCESS,
          "staticlibrary": FactKind.LIBRARY, "dynamiclibrary": FactKind.LIBRARY, "library": FactKind.LIBRARY}
_OUTPUT_KINDS = {".exe": FactKind.PROCESS, ".dll": FactKind.LIBRARY, ".lib": FactKind.LIBRARY, ".a": FactKind.LIBRARY,
                 ".so": FactKind.LIBRARY, ".dylib": FactKind.LIBRARY}
_OUTPUT_SUFFIX = re.compile(r"(\.exe|\.dll|\.lib|\.a|\.so|\.dylib)$", re.IGNORECASE)
_MACRO = re.compile(r"\$\((\w+)\)")
_FOLDER_MACROS = re.compile(r"^(?:\$\(\w*(?:dir|directory|path|folder|root)\))+", re.IGNORECASE)
_CONFIGURED = re.compile(r"'\$\(Configuration\)\|\$\(Platform\)'\s*==\s*'([^'|$]+)\|([^'|$]+)'", re.IGNORECASE)
# Either one set to false: the project is built first, but its output is not used.
_LINK_SWITCHES = frozenset({"ReferenceOutputAssembly", "LinkLibraryDependencies"})


def _texts(value: Any) -> tuple[str, ...]:
    return tuple(item for item in value if isinstance(item, str) and item) if isinstance(value, list) else ()


def _parse(text: str) -> ET.Element | None:
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        return None
    try:
        return ET.fromstring(text.lstrip("\ufeff"))
    except (ET.ParseError, ValueError):
        return None


def _tag(node: ET.Element) -> str:
    return node.tag.rsplit("}", 1)[-1] if isinstance(node.tag, str) else ""


def _walk(root: ET.Element) -> Iterator[tuple[ET.Element, str, tuple[str, ...]]]:
    """Every element with the name of its parent and the conditions that decide whether it counts."""
    waiting: list[tuple[ET.Element, str, tuple[str, ...]]] = [(child, "", ()) for child in reversed(root)]
    while waiting:
        node, group, conditions = waiting.pop()
        if "Condition" in node.attrib or _tag(node) in {"When", "Otherwise"}:
            conditions = (*conditions, node.attrib.get("Condition", ""))
        yield node, group, conditions
        waiting.extend((child, _tag(node), conditions) for child in reversed(node))


def _output_name(text: str, conditions: tuple[str, ...], values: Mapping[str, set[str]]) -> str | None:
    """The file name an ``NMakeOutput`` entry ends in, or ``None`` when a property keeps it open."""
    known = {name: next(iter(found)) for name, found in values.items() if len(found) == 1}
    for match in (match for condition in conditions for match in _CONFIGURED.finditer(condition)):
        known.update(configuration=match[1], platform=match[2])
    name = _FOLDER_MACROS.sub("", re.split(r"[\\/]", text.strip().strip('"'))[-1])
    for _ in range(3):  # a value can be written with another property
        name = _MACRO.sub(lambda match: known.get(match[1].lower(), match[0]), name)
    if name.lower().endswith("$(targetext)"):
        name = name[:-len("$(targetext)")]
    return name if name.strip(". ") and not re.search(r"[$%@*?;<>|:\"\\/]", name) else None


def _unlinked(reference: ET.Element) -> bool | None:
    """Whether the reference says its output is not linked; ``None`` when it does not say."""
    said = {**{key: value for key, value in reference.attrib.items() if key in _LINK_SWITCHES},
            **{_tag(child): child.text or "" for child in reference if _tag(child) in _LINK_SWITCHES}}
    return any(value.strip().lower() == "false" for value in said.values()) if said else None


def _guid(value: str | None) -> str:
    return (value or "").strip().strip("{}").lower()


class _File:
    """One parsed project file. A reference is a path, if it is written out, a GUID and whether it has a condition."""

    def __init__(self, path: str, root: ET.Element) -> None:
        self.guid = ""
        self.references: list[tuple[str | None, str, bool]] = []
        name = posixpath.basename(path).rpartition(".")[0]
        own = {"projectname": name, "msbuildprojectname": name}
        here = posixpath.dirname(path)
        kinds, products, off, removed = set(), set(), False, set()
        values: dict[str, set[str]] = {}
        outputs: list[tuple[str, tuple[str, ...]]] = []
        self.renamed = False
        written: list[tuple[str, str, bool, bool | None]] = []
        for node, group, conditions in _walk(root):
            tag, text, conditional = _tag(node), (node.text or "").strip(), bool(conditions)
            if group == "PropertyGroup":
                if tag == "NMakeOutput" and text:
                    outputs.append((text, conditions))
                elif text:
                    values.setdefault(tag.lower(), set()).add(text)
                if tag == "ProjectGuid":
                    self.guid = _guid(text)
                elif tag == "ProjectName" and text and "$(" not in text and not conditional:
                    own["projectname"] = text
                elif tag in {"ConfigurationType", "OutputType"}:
                    kinds.add(_KINDS.get(text.lower()))
                elif tag in {"TargetName", "AssemblyName"}:
                    product = re.sub(r"\$\((\w+)\)", lambda m: own.get(m[1].lower(), m[0]), text)
                    if product and "$(" not in product:
                        products.add(product)
                        self.renamed = self.renamed or not conditional
            elif tag == "ProjectReference" and "Include" in node.attrib:
                guid = next((_guid(child.text) for child in node if _tag(child) == "Project"), "")
                for item in node.attrib["Include"].split(";"):
                    if item.strip():
                        written.append((item.strip(), guid, conditional, _unlinked(node)))
            elif tag == "ProjectReference" and "Remove" in node.attrib:
                removed.update(item.strip().casefold() for item in node.attrib["Remove"].split(";"))
            elif tag == "ProjectReference":  # the default of an ItemDefinitionGroup
                off = off or bool(_unlinked(node))
        self.builds = next(iter(kinds)) if len(kinds) == 1 else None
        self.unread_outputs = 0
        if outputs and not kinds - {None}:
            values.setdefault("projectname", set()).add(own["projectname"])
            values["msbuildprojectname"] = {name}
            values.setdefault("targetname", {own["projectname"]})
            named = {output: _output_name(*output, values) for output in outputs}
            made = {item for item in named.values() if item is not None}
            self.unread_outputs = sum(item is None for item in named.values())
            products.update(_OUTPUT_SUFFIX.sub("", item) for item in made)
            self.renamed = self.renamed or bool(made) and not self.unread_outputs
            makes = {_OUTPUT_KINDS[found[1].lower()] for item in made if (found := _OUTPUT_SUFFIX.search(item))}
            self.builds = next(iter(makes)) if len(makes) == 1 else None
        self.products = products if self.renamed else {own["projectname"], *products}
        for item, guid, conditional, unlinked in written:
            if (off if unlinked is None else unlinked) or item.casefold() in removed:
                continue
            for macro in ("$(MSBuildThisFileDirectory)", "$(MSBuildProjectDirectory)", "$(ProjectDir)"):
                if item.lower().startswith(macro.lower()):
                    item = item[len(macro):].lstrip("\\/")
            target = posixpath.normpath(posixpath.join(here, item.replace("\\", "/")))
            usable = not (re.search(r"[$%@*?]", item) or target.startswith(("../", "/")) or ":" in target)
            self.references.append((target if usable else None, guid, conditional))


def _project_path(point: Mapping[str, Any]) -> str | None:
    evidence = point.get("evidence")
    for value in (point.get("descriptor"), evidence.rpartition(":")[0] if isinstance(evidence, str) else None):
        if isinstance(value, str) and _PROJECT_FILE.search(value):
            return value
    return None


def read_build_projects(document: Any, evidence: EvidenceRecord,
                        settings: Mapping[str, str] | None = None) -> tuple[BuildProject, ...]:
    """The MSBuild projects of ``build-targets.json`` with their complete source lists.

    ``settings`` holds the text of every ``.props`` and ``.targets`` file of the target by path, empty for
    one that could not be decoded; ``None`` when they are not known.
    """
    targets = document.get("targets") if isinstance(document, Mapping) else None
    units = [item for item in targets if isinstance(item, Mapping) and item.get("build_system") in MSBUILD_SYSTEMS
             and isinstance(item.get("build_unit_id"), str)] if isinstance(targets, list) else []
    texts: dict[str, str] = {}
    listed: list[tuple[str, str, str | None, tuple[str, ...]]] = []
    for unit in units:
        package = unit.get("descriptor_package")
        documents = package.get("documents") if isinstance(package, Mapping) else None
        for item in documents if isinstance(documents, list) else ():
            if isinstance(item, Mapping) and isinstance(item.get("path"), str) and isinstance(item.get("content"), str) \
                    and (_PROJECT_FILE.search(item["path"])
                         or item["path"].lower().endswith((SHARED_ITEMS_SUFFIX, *SETTINGS_SUFFIXES))):
                texts.setdefault(item["path"], item["content"])
        points = unit.get("build_points")
        for point in points if isinstance(points, list) else ():
            if isinstance(point, Mapping) and point.get("kind") == "project" and isinstance(point.get("name"), str) \
                    and point["name"].strip():
                listed.append((unit["build_unit_id"], point["name"], _project_path(point), _texts(point.get("sources"))))
    texts.update(settings or {})
    files: dict[str, _File] = {}
    by_path: dict[str, set[str]] = {}
    by_guid: dict[str, set[str]] = {}
    for path in sorted({path for _, _, path, _ in listed if path is not None}):
        by_path.setdefault(path.casefold(), set()).add(path)
        root = _parse(texts[path]) if path in texts else None
        if root is not None:
            files[path] = _File(path, root)
            if files[path].guid:
                by_guid.setdefault(files[path].guid, set()).add(path)

    def resolve(target: str | None, guid: str) -> str | None:
        found = by_path.get(target.casefold(), set()) if target is not None else set()
        found = {target} if target in found else found or by_guid.get(guid, set())
        return next(iter(found)) if len(found) == 1 else None

    named = file_lists(texts, (path for _, _, path, _ in listed if path is not None),
                       {source for *_, sources in listed for source in sources}, settings_complete=settings is not None)
    projects: dict[tuple[str, str, str | None], BuildProject] = {}
    for unit_id, name, path, sources in listed:
        own = named.get(path) if path is not None else None
        file = files.get(path) if path is not None else None
        found = [(resolve(target, guid), conditional) for target, guid, conditional in file.references] if file else []
        references = {item for item, conditional in found if item is not None and not conditional}
        projects.setdefault((unit_id, name, path), BuildProject(
            unit_id, name, path, tuple(sorted({*sources, *(own.files if own is not None else ())})), evidence,
            tuple(sorted({*(file.products if file is not None else ()),
                          *(() if file is not None and file.renamed else (name,))})),
            file.builds if file is not None else None,
            tuple(sorted(references)),
            tuple(sorted({item for item, _ in found if item is not None} - references)),
            sum(item is None or conditional for item, conditional in found),
            file.unread_outputs if file is not None else 0,
            own.open_names if own is not None else ("*",)))
    return tuple(projects[key] for key in sorted(projects, key=lambda key: (key[0], key[1], key[2] or "")))
