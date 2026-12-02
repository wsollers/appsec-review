"""Source and operator authority for the single-project MSVC lane. No execution here."""

from collections.abc import Mapping, Sequence
from dataclasses import asdict
import hashlib
from pathlib import PurePosixPath, PureWindowsPath
import re
from typing import Any
import xml.etree.ElementTree as ET

from appsec_review.config.windows_msvc import WindowsMsvcProfile
from appsec_review.storage import canonical_json


_NS = "{http://schemas.microsoft.com/developer/msbuild/2003}"
_IMPORTS = [rf"$(VCTargetsPath)\Microsoft.Cpp.{suffix}" for suffix in
            ("Default.props", "props", "targets")]
_PROPERTIES = {
    "ProjectGuid": r"\{[a-fA-F0-9-]{36}\}", "RootNamespace": r"[A-Za-z_]\w*",
    "ConfigurationType": "Application", "PlatformToolset": r"v143|\$\(DefaultPlatformToolset\)",
    "UseDebugLibraries": "false", "CharacterSet": "Unicode|MultiByte|NotSet",
    "WarningLevel": "Level[0-4]|EnableAllWarnings", "LanguageStandard": "stdcpp(14|17|20|latest)",
    "DebugInformationFormat": "ProgramDatabase", "GenerateDebugInformation": "true|DebugFull",
    "SubSystem": "Console|Windows", "ProgramDatabaseFile": r"\$\(OutDir\)\$\(TargetName\)\.pdb",
    "Configuration": "Release", "Platform": "x64",
}
_CHILDREN = {
    "Project": {"ItemGroup", "PropertyGroup", "Import", "ItemDefinitionGroup"},
    "ItemGroup": {"ProjectConfiguration", "ClCompile", "ClInclude"},
    "ProjectConfiguration": {"Configuration", "Platform"},
    "PropertyGroup": {"ProjectGuid", "RootNamespace", "ConfigurationType", "PlatformToolset",
                      "UseDebugLibraries", "CharacterSet", "WindowsTargetPlatformVersion"},
    "ItemDefinitionGroup": {"ClCompile", "Link"},
    "ClCompile": {"WarningLevel", "LanguageStandard", "DebugInformationFormat"},
    "Link": {"GenerateDebugInformation", "SubSystem", "ProgramDatabaseFile"},
}
_CONDITION = re.compile(r"""\s*'\$\(Configuration\)\|\$\(Platform\)'\s*==\s*'Release\|x64'\s*""")


def _literal_path(path: str) -> bool:
    return len(path) <= 512 and all(re.fullmatch(r"[a-zA-Z0-9_][a-zA-Z0-9_. -]{0,254}", part)
               and not part.endswith((".", " ")) and not PureWindowsPath(part).is_reserved()
               for part in path.split("/"))


def _check_project(text: str, profile: WindowsMsvcProfile) -> None:
    if not re.fullmatch(r"14\.[34]\d\.\d+", profile.toolset_version):
        raise ValueError("the compile-only worker requires the v143 toolset")
    if len(text.encode()) > 65536 or "<!" in re.sub(r"<!--.*?-->", "", text, flags=re.S):
        raise ValueError("unsupported or oversized MSBuild XML")
    root = ET.fromstring(text)
    if root.tag != _NS + "Project" or root.attrib not in ({}, {"DefaultTargets": "Build"}):
        raise ValueError("unsupported MSBuild project root or default target")
    configurations, imports, types, sources = [], [], [], set()

    def visit(parent: ET.Element) -> None:
        parent_tag = parent.tag.removeprefix(_NS)
        for item in parent:
            tag = item.tag.removeprefix(_NS)
            if not item.tag.startswith(_NS) or tag not in _CHILDREN.get(parent_tag, ()):
                raise ValueError(f"unsupported MSBuild declaration under {parent_tag}: {tag}")
            attrs = dict(item.attrib)
            text = (item.text or "").strip()
            if tag in {"ItemGroup", "PropertyGroup", "ItemDefinitionGroup"}:
                condition = attrs.pop("Condition", None)
                if condition is not None and not _CONDITION.fullmatch(condition):
                    raise ValueError("unsupported MSBuild group condition")
                if not re.fullmatch(r"[A-Za-z0-9_]*", attrs.pop("Label", "")):
                    raise ValueError("unsupported MSBuild group label")
            elif tag == "Import":
                imports.append(attrs.pop("Project", "").replace("/", "\\"))
            elif tag == "ProjectConfiguration":
                configurations.append(attrs.pop("Include", ""))
                if sorted(child.tag for child in item) != [_NS + "Configuration", _NS + "Platform"]:
                    raise ValueError("incomplete project configuration declaration")
            elif parent_tag == "ItemGroup" and tag in {"ClCompile", "ClInclude"}:
                path = attrs.pop("Include", "").replace("\\", "/")
                suffixes = {".c", ".cc", ".cpp", ".cxx"} if tag == "ClCompile" else {".h", ".hpp", ".hxx", ".hh"}
                if not _literal_path(path) or PurePosixPath(path).suffix.lower() not in suffixes or len(item):
                    raise ValueError("MSBuild input is not a literal project-local C/C++ file")
                if tag == "ClCompile":
                    sources.add(path)
            elif tag in _PROPERTIES or tag == "WindowsTargetPlatformVersion":
                pattern = _PROPERTIES.get(tag, re.escape(profile.sdk_version))
                if not re.fullmatch(pattern, text):
                    raise ValueError(f"unsupported MSBuild property: {tag}")
                if tag == "ConfigurationType":
                    types.append(text)
            if attrs:
                raise ValueError(f"unsupported MSBuild attribute on {tag}")
            visit(item)

    visit(root)
    if configurations != ["Release|x64"] or types != ["Application"] or not sources or imports != _IMPORTS:
        raise ValueError("a standalone Release|x64 C++ Application with standard VC imports is required")


def supported_variant(variant: Mapping[str, Any]) -> bool:
    allowed = {"configuration": {"Release"}, "target_arch": {"x86_64", "x64"},
               "execution_role": {"target"}, "toolchain": {"msvc"}}
    return all(value is None or value in allowed.get(key, ()) for key, value in variant.items())


def windows_selections(units: Sequence[Mapping[str, Any]], profile: WindowsMsvcProfile | None
                       ) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """Derive dispatch candidates only from exact captured marker bytes, never adjacent descriptors."""
    bindings, refusals = {}, {}
    if profile is None:
        return bindings, refusals
    for unit in units:
        if (unit["family"], unit["build_system"]) != ("native", "msbuild"):
            continue
        uid = unit["build_unit_id"]
        try:
            markers = unit.get("markers", ())
            if len(markers) != 1:
                raise ValueError("one standalone project marker is required")
            marker = markers[0]
            project = marker["path"]
            path = PurePosixPath(project)
            if (not _literal_path(project) or path.suffix.lower() != ".vcxproj"
                    or path.parent.as_posix() != unit["root"]):
                raise ValueError("the unit's own driver is not a standalone .vcxproj")
            package = unit.get("descriptor_package", {})
            documents = [item for item in package.get("documents", ()) if item["path"] == project]
            if len(documents) != 1 or package.get("gaps"):
                raise ValueError("project descriptor missing or capture incomplete")
            for other in package.get("documents", ()):
                other_path = PurePosixPath(other["path"])
                if (other_path.name.casefold() in {"directory.build.props", "directory.build.targets", "msbuild.rsp"}
                        and other_path.parent in path.parents
                        or other_path.as_posix().casefold() == (project + ".user").casefold()):
                    raise ValueError("implicit local MSBuild imports are unsupported")
            document = documents[0]
            content = document.get("content")
            if (not isinstance(content, str) or document.get("sha256") != marker.get("sha256")
                    or hashlib.sha256(content.encode()).hexdigest() != marker["sha256"]):
                raise ValueError("project descriptor differs from accepted marker")
            if not supported_variant(unit.get("build_variant", {})):
                raise ValueError("unsupported native project build variant")
            _check_project(content, profile)
        except (ValueError, ET.ParseError) as exc:
            refusals[uid] = f"unsupported_windows_msvc_project: {exc}"
        else:
            bindings[uid] = {"project": project, "project_sha256": marker["sha256"],
                             "configuration": "Release", "platform": "x64", "profile": asdict(profile)}
    if len(bindings) > 1:
        refusals.update(dict.fromkeys(bindings, "ambiguous_windows_msvc_project: multiple eligible projects"))
        bindings.clear()
    return bindings, refusals


def windows_recipe(unit: Mapping[str, Any], binding: Mapping[str, Any]) -> dict[str, Any]:
    project = PurePosixPath(binding["project"])
    return {
        "schema": "appsec-review/build-recipe/1", "build_unit_id": unit["build_unit_id"],
        "image_profile": "native", "source_dir": unit["root"], "build_dir": unit["root"],
        "system_packages": [], "environment": {}, "dependency_files": [binding["project"]],
        "configure_commands": [], "build_commands": [
            ["msbuild", project.name, "/t:Build", "/p:Configuration=Release", "/p:Platform=x64"]],
        "expected_outputs": [], "network_required": False,
        "reason": "Compile the captured standalone Visual C++ project via the fixed Windows entry point.",
    }


def windows_image(binding: Mapping[str, Any], recipe: Mapping[str, Any]) -> dict[str, Any]:
    """A pinned executor request, not a Linux image resolution or proof of tool availability."""
    profile = binding["profile"]
    return {"executor_kind": "windows-container", "image_tag": profile["image_tag"],
            "image_id": profile["image_id"], "base_image_id": profile["image_id"], "user": "ContainerUser",
            "dependency_hashes": {binding["project"]: binding["project_sha256"]},
            "recipe_identity": hashlib.sha256(canonical_json({"windows_msvc": binding, "recipe": recipe})).hexdigest()}
