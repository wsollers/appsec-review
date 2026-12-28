"""What the MSBuild project files in the accepted target catalog say they build and link.

``job_target_catalog`` publishes ``build-targets.json``: every build unit with its complete build
points and, in ``descriptor_package.documents``, the text of its project files. This module reads
that document and nothing else. It never opens a file of the target and never evaluates MSBuild.

Only what a project file settles by itself is used. A reference with a condition is kept apart in
``conditional_references``. It is also counted in ``unused_references``, together with references that
have a macro or a pattern in their path or name a project the catalog does not hold.
References written in imported files (``.props``, ``.targets``, ``.vcxitems``) are not read.
"""
from __future__ import annotations

import posixpath
import re
from typing import Any, Iterator, Mapping
import xml.etree.ElementTree as ET

from appsec_review.threat_model.contract import EvidenceRecord, FactKind
from appsec_review.threat_model.view import BuildProject

MSBUILD_SYSTEMS = frozenset({"msbuild", "dotnet", "vcbuild"})
_PROJECT_FILE = re.compile(r"\.(?:vcx|cs|vb|fs|vc)proj$", re.IGNORECASE)
_KINDS = {"application": FactKind.PROCESS, "exe": FactKind.PROCESS, "winexe": FactKind.PROCESS,
          "staticlibrary": FactKind.LIBRARY, "dynamiclibrary": FactKind.LIBRARY, "library": FactKind.LIBRARY}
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


def _walk(root: ET.Element) -> Iterator[tuple[ET.Element, str, bool]]:
    """Every element with the name of its parent and whether a condition decides that it counts."""
    waiting = [(child, "", False) for child in reversed(root)]
    while waiting:
        node, group, conditional = waiting.pop()
        conditional = conditional or "Condition" in node.attrib or _tag(node) in {"When", "Otherwise"}
        yield node, group, conditional
        waiting.extend((child, _tag(node), conditional) for child in reversed(node))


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
        self.renamed = False
        written: list[tuple[str, str, bool, bool | None]] = []
        for node, group, conditional in _walk(root):
            tag, text = _tag(node), (node.text or "").strip()
            if group == "PropertyGroup":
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


def read_build_projects(document: Any, evidence: EvidenceRecord) -> tuple[BuildProject, ...]:
    """The MSBuild projects of ``build-targets.json`` with their complete source lists."""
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
                    and _PROJECT_FILE.search(item["path"]):
                texts.setdefault(item["path"], item["content"])
        points = unit.get("build_points")
        for point in points if isinstance(points, list) else ():
            if isinstance(point, Mapping) and point.get("kind") == "project" and isinstance(point.get("name"), str) \
                    and point["name"].strip():
                listed.append((unit["build_unit_id"], point["name"], _project_path(point), _texts(point.get("sources"))))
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

    projects: dict[tuple[str, str, str | None], BuildProject] = {}
    for unit_id, name, path, sources in listed:
        file = files.get(path) if path is not None else None
        found = [(resolve(target, guid), conditional) for target, guid, conditional in file.references] if file else []
        references = {item for item, conditional in found if item is not None and not conditional}
        projects.setdefault((unit_id, name, path), BuildProject(
            unit_id, name, path, tuple(sorted(set(sources))), evidence,
            tuple(sorted({*(file.products if file is not None else ()),
                          *(() if file is not None and file.renamed else (name,))})),
            file.builds if file is not None else None,
            tuple(sorted(references)),
            tuple(sorted({item for item, _ in found if item is not None} - references)),
            sum(item is None or conditional for item, conditional in found)))
    return tuple(projects[key] for key in sorted(projects, key=lambda key: (key[0], key[1], key[2] or "")))
