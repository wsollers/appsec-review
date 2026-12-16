from __future__ import annotations

from collections.abc import Iterable, Mapping, Sequence
from dataclasses import asdict, dataclass
import hashlib
from pathlib import PurePosixPath
from typing import Any

from appsec_review.applicability import (
    ApplicabilityAction, ApplicabilityDecision, FACTS_SCHEMA, ProcessingFeature,
    ProjectProcessingFacts, SourceArtifactIdentity, evaluate_applicability,
)
from appsec_review.config.windows_msvc import uses_windows_container
from appsec_review.storage import canonical_json
from appsec_review.swift_policy import SWIFT_ENABLED_GAP, SWIFT_KNOWN_GAP


PLAN_SCHEMA = "appsec-review/codeql-plan/1"
SCOPE_SCHEMA = "appsec-review/codeql-scope/1"

_LANGUAGE_SUFFIXES: Mapping[str, frozenset[str]] = {
    "cpp": frozenset({".c", ".cc", ".cpp", ".cxx", ".c++", ".h", ".hh", ".hpp", ".hxx"}),
    "go": frozenset({".go"}),
    "java": frozenset({".java", ".kt", ".kts"}),
    "csharp": frozenset({".cs"}),
    "javascript": frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"}),
    "python": frozenset({".py", ".pyi"}),
    "rust": frozenset({".rs"}),
    "ruby": frozenset({".rb"}),
    "swift": frozenset({".swift"}),
}
_COMPILED_FAMILIES = {"native": "cpp", "go": "go", "java": "java", "dotnet": "csharp"}
_SOURCE_FAMILIES = {"node": "javascript", "python": "python", "rust": "rust"}
_NATIVE_COMPONENT_FAMILIES = frozenset({"node", "python"})
_DOTNET_UNSUPPORTED = {".vb": "Visual Basic", ".fs": "F#", ".fsx": "F#"}
_WORKFLOW_PREFIXES = (".github/workflows/",)
_WORKFLOW_SUFFIXES = {".yml", ".yaml"}


def _path(value: object) -> str:
    raw = str(value or "").replace("\\", "/")
    logical = PurePosixPath(raw)
    if not raw or logical.is_absolute() or ".." in logical.parts:
        raise ValueError("CodeQL plan contains an invalid target-relative path")
    return logical.as_posix()


def _under(path: str, root: str) -> bool:
    return root == "." or path == root or path.startswith(root.rstrip("/") + "/")


def _files_for(files: Sequence[Mapping[str, Any]], root: str,
               suffixes: Iterable[str]) -> tuple[dict[str, Any], ...]:
    allowed = set(suffixes)
    selected = []
    for raw in files:
        path = _path(raw.get("path"))
        if _under(path, root) and PurePosixPath(path).suffix.lower() in allowed:
            digest = str(raw.get("sha256", ""))
            if len(digest) != 64:
                raise ValueError("CodeQL source scope is missing an accepted file hash")
            selected.append({"path": path, "sha256": digest, "size_bytes": int(raw.get("size_bytes", 0))})
    return tuple(sorted(selected, key=lambda item: item["path"]))


def _language_files(files: Sequence[Mapping[str, Any]], root: str,
                    language: str) -> tuple[dict[str, Any], ...]:
    selected = _files_for(files, root, _LANGUAGE_SUFFIXES[language])
    if language != "java":
        return selected
    return tuple(item for item in selected
                 if not PurePosixPath(item["path"]).name.endswith(".gradle.kts")
                 and PurePosixPath(item["path"]).name != "settings.gradle.kts")


def codeql_language_for_path(path: object) -> str | None:
    """Return the CodeQL extractor language for a target-relative path, or ``None`` if unsupported."""
    try:
        normalized = _path(path)
    except ValueError:
        return None
    logical = PurePosixPath(normalized)
    suffix = logical.suffix.lower()
    if any(normalized.startswith(prefix) for prefix in _WORKFLOW_PREFIXES) and suffix in _WORKFLOW_SUFFIXES:
        return "actions"
    for language, suffixes in _LANGUAGE_SUFFIXES.items():
        if suffix not in suffixes:
            continue
        if language == "java" and (
            logical.name.endswith(".gradle.kts") or logical.name == "settings.gradle.kts"
        ):
            return None
        return language
    return None


def _source_labels(language: str, files: Sequence[Mapping[str, Any]]) -> set[str]:
    suffixes = {PurePosixPath(str(item["path"])).suffix.lower() for item in files}
    if language == "java":
        return ({"Java"} if ".java" in suffixes else set()) | (
            {"Kotlin"} if suffixes & {".kt", ".kts"} else set())
    if language == "javascript":
        return ({"JavaScript"} if suffixes & {".js", ".jsx", ".mjs", ".cjs"} else set()) | (
            {"TypeScript"} if suffixes & {".ts", ".tsx", ".mts", ".cts"} else set())
    if language == "cpp":
        return ({"C"} if ".c" in suffixes else set()) | (
            {"C++"} if suffixes & {".cc", ".cpp", ".cxx", ".c++"} else set()) | (
            {"C/C++"} if suffixes & {".h", ".hh", ".hpp", ".hxx"} else set())
    return {{"csharp": "C#", "go": "Go", "python": "Python", "ruby": "Ruby", "rust": "Rust"}.get(
        language, language)}


def _rust_prerequisite_gaps(files: Sequence[Mapping[str, Any]], root: str) -> tuple[str, ...]:
    names = {PurePosixPath(_path(item.get("path"))).name for item in files
             if _under(_path(item.get("path")), root)}
    gaps = []
    if "Cargo.toml" not in names:
        gaps.append(f"{root}/rust: Cargo.toml prerequisite is absent")
    if "Cargo.lock" not in names:
        gaps.append(f"{root}/rust: Cargo.lock prerequisite is absent; dependency resolution is partial")
    return tuple(gaps)


# An accepted build that completed with named gaps (build-output classification heuristics, an unrecognised
# compiler probe in the capture) still materialised a workspace and an exact command set; CodeQL replays it
# and the build's gaps travel with the scope (they are appended above from receipt["gaps"]). A build that
# failed or was not applicable has no environment. smoke-cpp run 2026-11-14-0004 lost its only C/C++ scope to
# a COMPLETED_WITH_GAPS receipt whose gaps were all low-severity heuristics.
_USABLE_BUILD_STATUSES = frozenset({"SUCCEEDED", "COMPLETED_WITH_GAPS"})


def replay_commands(receipt: Mapping[str, Any]) -> tuple[tuple[Mapping[str, Any], str], ...] | None:
    """Resolve exact configure/build commands, deriving absent roles from the accepted recipe."""
    recipe, commands = receipt.get("recipe"), receipt.get("commands")
    if not isinstance(recipe, Mapping) or not isinstance(commands, list):
        return None
    expected_roles = (
        ("configure",) * len(recipe.get("configure_commands", ())) +
        ("build",) * len(recipe.get("build_commands", ()))
    )
    if not expected_roles:
        return None
    labeled = tuple(command for command in commands
                    if isinstance(command, Mapping) and command.get("role") in {"configure", "build"})
    if len(labeled) == len(expected_roles) and tuple(
            str(command["role"]) for command in labeled) == expected_roles:
        return tuple(zip(labeled, expected_roles, strict=True))
    if len(commands) == len(expected_roles) and all(
            isinstance(command, Mapping) and command.get("role") in {None, ""}
            for command in commands):
        return tuple(zip(commands, expected_roles, strict=True))
    return None


@dataclass(frozen=True, slots=True)
class CodeQLScope:
    schema: str
    scope_id: str
    language: str
    source_languages: tuple[str, ...]
    mode: str
    root: str
    files: tuple[Mapping[str, Any], ...]
    build_unit_id: str | None
    build_receipt_fingerprint: str | None
    environment_identity: str
    commands_permitted: bool

    def __post_init__(self) -> None:
        if self.schema != SCOPE_SCHEMA or self.mode not in {"manual", "none"}:
            raise ValueError("invalid CodeQL scope contract")
        if self.mode == "none" and self.commands_permitted:
            raise ValueError("CodeQL source/no-build scopes cannot permit commands")
        if self.language == "rust" and self.mode != "none":
            raise ValueError("the pinned CodeQL Rust extractor requires source/no-build mode")
        if self.mode == "manual" and (not self.commands_permitted or not self.build_unit_id):
            raise ValueError("CodeQL manual scopes require an accepted build unit")
        if self.language == "java" and "Kotlin" in self.source_languages and "Java" not in self.source_languages:
            # The extractor id is `java`, but the source coverage must still say Kotlin explicitly.
            object.__setattr__(self, "source_languages", tuple(sorted(set(self.source_languages))))


@dataclass(frozen=True, slots=True)
class CodeQLPlan:
    schema: str
    source_fingerprint: str
    extractor_inventory: tuple[str, ...]
    scopes: tuple[CodeQLScope, ...]
    gaps: tuple[str, ...]
    non_applicable: tuple[Mapping[str, str], ...]
    decisions: tuple[Mapping[str, Any], ...] = ()

    def as_dict(self) -> dict[str, Any]:
        return {
            "schema": self.schema,
            "source_fingerprint": self.source_fingerprint,
            "extractor_inventory": list(self.extractor_inventory),
            "scopes": [asdict(scope) for scope in self.scopes],
            "gaps": list(self.gaps),
            "non_applicable": [dict(item) for item in self.non_applicable],
            "decisions": [dict(item) for item in self.decisions],
        }


def _applicability_facts(*, project_id: str, language: str, family: str, root: str,
                         files: Sequence[Mapping[str, Any]], material: bool,
                         capabilities: Iterable[str]) -> ProjectProcessingFacts:
    sources = tuple(sorted((SourceArtifactIdentity(str(item["path"]), str(item["sha256"]))
                            for item in files), key=lambda item: (item.path, item.sha256)))
    return ProjectProcessingFacts(
        FACTS_SCHEMA, project_id, language, family, root,
        "accepted-build-receipt" if material else "source-only", True,
        ("accepted-material-build",) if material else (),
        () if material else (f"source-only:{language}",), (),
        tuple(sorted(set(capabilities))), sources,
    )


def _decide(*, project_id: str, language: str, family: str, root: str,
            files: Sequence[Mapping[str, Any]], material: bool,
            capabilities: Iterable[str], language_modes: Mapping[str, str],
            configuration_sha256: str) -> ApplicabilityDecision:
    return evaluate_applicability(
        feature=ProcessingFeature.CODEQL,
        policy=str(language_modes.get(language, "auto")),
        facts=_applicability_facts(project_id=project_id, language=language, family=family,
                                   root=root, files=files, material=material,
                                   capabilities=capabilities),
        configuration_sha256=configuration_sha256,
    )


def _environment_identity(receipt: Mapping[str, Any]) -> str:
    image = receipt.get("image")
    if not isinstance(image, Mapping):
        raise ValueError("accepted CodeQL build/source scope has no image identity")
    value = {
        "image_id": image.get("image_id"),
        "recipe_identity": receipt.get("recipe_identity"),
        "dependency_identity": receipt.get("dependency_identity"),
        "workspace_manifest_sha256": (receipt["workspace_manifest"].get("sha256")
                                     if isinstance(receipt.get("workspace_manifest"), Mapping) else None),
    }
    if not isinstance(value["image_id"], str) or not value["image_id"].startswith("sha256:"):
        raise ValueError("accepted CodeQL environment image identity is invalid")
    return hashlib.sha256(canonical_json(value)).hexdigest()


def _scope(*, language: str, source_languages: Iterable[str], mode: str, root: str,
           files: tuple[dict[str, Any], ...], receipt: Mapping[str, Any] | None,
           environment_identity: str) -> CodeQLScope:
    build_unit_id = str(receipt.get("build_unit_id")) if receipt is not None else None
    receipt_fingerprint = str(receipt.get("fingerprint")) if receipt is not None else None
    native = {
        "language": language, "source_languages": sorted(set(source_languages)), "mode": mode,
        "root": root, "files": files, "build_unit_id": build_unit_id,
        "environment_identity": environment_identity,
    }
    scope_id = "codeql-unit-" + hashlib.sha256(canonical_json(native)).hexdigest()[:24]
    return CodeQLScope(
        SCOPE_SCHEMA, scope_id, language, tuple(native["source_languages"]), mode, root, files,
        build_unit_id, receipt_fingerprint, environment_identity, mode == "manual",
    )


def _skipped_receipt_reason(receipt: Mapping[str, Any]) -> str:
    for candidate in (receipt.get("reason_code"), receipt.get("reason")):
        if isinstance(candidate, str) and candidate.strip():
            return candidate.strip()
    for decision in receipt.get("processing_decisions") or ():
        if isinstance(decision, Mapping):
            code = decision.get("reason_code")
            if isinstance(code, str) and code.strip():
                return code.strip()
    return "accepted language build unit skipped as not applicable"


def build_codeql_plan(*, source_fingerprint: str, files: Sequence[Mapping[str, Any]],
                      receipts: Sequence[Mapping[str, Any]], supported_extractors: Iterable[str],
                      source_image_id: str,
                      projects: Sequence[Mapping[str, Any]] = (),
                      language_modes: Mapping[str, str] | None = None,
                      configuration_sha256: str = "0" * 64,
                      enable_swift: bool = False,
                      build_capture_disabled: bool = False) -> CodeQLPlan:
    """Map accepted scopes using the extractor inventory reported by the pinned CLI."""
    inventory = tuple(sorted(set(str(value) for value in supported_extractors)))
    if not source_fingerprint:
        raise ValueError("CodeQL planning requires an accepted snapshot")
    if not source_image_id.startswith("sha256:"):
        raise ValueError("CodeQL source image identity is invalid")
    normalized_files = tuple(dict(item) for item in files)
    gaps: list[str] = []
    scopes: list[CodeQLScope] = []
    covered_paths: set[str] = set()
    decisions: list[Mapping[str, Any]] = []
    non_applicable: list[Mapping[str, str]] = []
    modes = dict(language_modes or {
        "cpp": "build", "go": "build", "java": "build", "csharp": "build",
        "javascript": "source", "python": "source", "ruby": "source", "rust": "source", "actions": "source",
    })

    seen_build_units: set[str] = set()
    for receipt in sorted(receipts, key=lambda item: str(item.get("build_unit_id", ""))):
        family = str(receipt.get("family", ""))
        if family not in {*_COMPILED_FAMILIES, *_SOURCE_FAMILIES}:
            continue
        build_unit = str(receipt.get("build_unit_id", ""))
        if not build_unit or build_unit in seen_build_units:
            raise ValueError("language-build handoff contains a duplicate CodeQL build unit")
        seen_build_units.add(build_unit)
        language = _COMPILED_FAMILIES.get(family) or _SOURCE_FAMILIES[family]
        receipt_status = str(receipt.get("terminal_status") or "").upper()
        if receipt_status == "SKIPPED_NA":
            non_applicable.append({
                "language": language,
                "status": "SKIPPED_NA",
                "reason": _skipped_receipt_reason(receipt),
            })
            continue
        if receipt_status == "SKIPPED_POLICY" or (
            build_capture_disabled and receipt_status not in _USABLE_BUILD_STATUSES
        ):
            root = _path(receipt.get("root"))
            if family in _NATIVE_COMPONENT_FAMILIES:
                native_files = _files_for(normalized_files, root, _LANGUAGE_SUFFIXES["cpp"])
                if native_files and str(modes.get("cpp", "build")) != "source":
                    native_decision = _decide(
                        project_id=build_unit, language="cpp", family="native", root=root,
                        files=native_files, material=True, capabilities=("codeql-build",),
                        language_modes={**modes, "cpp": "disabled"},
                        configuration_sha256=configuration_sha256)
                    decisions.append(native_decision.as_dict())
                    non_applicable.append({
                        "language": "cpp",
                        "status": "SKIPPED_POLICY",
                        "reason": (_skipped_receipt_reason(receipt)
                                   if receipt_status == "SKIPPED_POLICY"
                                   else native_decision.reason_code.value),
                    })
                    covered_paths.update(item["path"] for item in native_files)
            if family in _COMPILED_FAMILIES and str(modes.get(language, "auto")) != "source":
                selected_comp = _language_files(normalized_files, root, language)
                if selected_comp:
                    comp_decision = _decide(
                        project_id=build_unit, language=language, family=family, root=root,
                        files=selected_comp, material=True, capabilities=("codeql-build",),
                        language_modes={**modes, language: "disabled"},
                        configuration_sha256=configuration_sha256)
                    decisions.append(comp_decision.as_dict())
                    covered_paths.update(item["path"] for item in selected_comp)
                non_applicable.append({
                    "language": language,
                    "status": "SKIPPED_POLICY",
                    "reason": (_skipped_receipt_reason(receipt)
                               if receipt_status == "SKIPPED_POLICY"
                               else "POLICY_DISABLED"),
                })
                continue
            if family in _SOURCE_FAMILIES or str(modes.get(language, "auto")) == "source":
                continue
        from appsec_review.jobs.job_project_build.enforcement import gap_text
        gaps.extend(f"{build_unit}: {gap_text(gap)}" for gap in receipt.get("gaps", ()))
        root = _path(receipt.get("root"))
        selected = _language_files(normalized_files, root, language)
        if not selected:
            continue
        if family in _NATIVE_COMPONENT_FAMILIES:
            native_files = _files_for(normalized_files, root, _LANGUAGE_SUFFIXES["cpp"])
            if native_files:
                native_decision = _decide(
                    project_id=build_unit, language="cpp", family="native", root=root,
                    files=native_files, material=True, capabilities=("codeql-build",),
                    language_modes=modes, configuration_sha256=configuration_sha256)
                decisions.append(native_decision.as_dict())
                covered_paths.update(item["path"] for item in native_files)
                if native_decision.action is ApplicabilityAction.SKIP:
                    non_applicable.append({
                        "language": "cpp", "status": native_decision.disposition.value,
                        "reason": native_decision.reason_code.value,
                    })
                elif native_decision.action is ApplicabilityAction.GAP:
                    gaps.append(f"{build_unit}/cpp: {native_decision.reason_code.value}")
                elif "cpp" not in inventory:
                    gaps.append(
                        f"{build_unit}/cpp: pinned runtime did not report the required extractor")
                elif receipt.get("terminal_status") not in _USABLE_BUILD_STATUSES or not receipt.get("workspace"):
                    gaps.append(
                        f"{build_unit}/cpp: no successful accepted materialized environment")
                elif replay_commands(receipt) is None:
                    gaps.append(
                        f"{build_unit}/cpp: accepted compiled build has no exact replayable command set")
                else:
                    scopes.append(_scope(
                        language="cpp", source_languages=_source_labels("cpp", native_files),
                        mode="manual", root=root, files=native_files, receipt=receipt,
                        environment_identity=_environment_identity(receipt)))
        decision = _decide(
            project_id=build_unit, language=language, family=family, root=root,
            files=selected, material=True,
            capabilities=(("codeql-build",) if family in _COMPILED_FAMILIES else ("codeql-source",)),
            language_modes=modes, configuration_sha256=configuration_sha256)
        decisions.append(decision.as_dict())
        if decision.action is ApplicabilityAction.SKIP:
            non_applicable.append({"language": language, "status": decision.disposition.value,
                                   "reason": decision.reason_code.value})
            covered_paths.update(item["path"] for item in selected)
            continue
        if decision.action is ApplicabilityAction.GAP:
            gaps.append(f"{build_unit}/{language}: {decision.reason_code.value}")
            covered_paths.update(item["path"] for item in selected)
            continue
        covered_paths.update(item["path"] for item in selected)
        if uses_windows_container(receipt):
            gaps.append(f"{build_unit}/{language}: Windows MSVC CodeQL extraction is not commissioned")
            continue
        if language not in inventory:
            gaps.append(f"{build_unit}/{language}: pinned runtime did not report the required extractor")
            continue
        if receipt.get("terminal_status") not in _USABLE_BUILD_STATUSES or not receipt.get("workspace"):
            gaps.append(f"{build_unit}/{language}: no successful accepted materialized environment")
            continue
        commands = receipt.get("commands")
        if not isinstance(commands, list):
            raise ValueError("accepted language-build command inventory is invalid")
        selected_mode = decision.selected_capability
        if selected_mode == "build" and replay_commands(receipt) is None:
            gaps.append(f"{build_unit}/{language}: accepted compiled build has no exact replayable command set")
            continue
        if language == "rust":
            rust_gaps = _rust_prerequisite_gaps(normalized_files, root)
            if rust_gaps:
                gaps.extend(rust_gaps)
                continue
        source_languages = _source_labels(language, selected)
        mode = "manual" if selected_mode == "build" else "none"
        scopes.append(_scope(language=language, source_languages=source_languages, mode=mode,
                             root=root, files=selected, receipt=receipt,
                             environment_identity=_environment_identity(receipt)))

    # A missing receipt is incomplete build inventory, not evidence that compiled inputs are
    # inapplicable. Record their exact accepted identities without authorizing buildless execution.
    for family, language in sorted(_COMPILED_FAMILIES.items()):
        remaining = tuple(item for item in _language_files(normalized_files, ".", language)
                          if item["path"] not in covered_paths)
        if not remaining:
            continue
        raw_mode = str(modes.get(language, "auto"))
        effective_policy = (
            "disabled"
            if build_capture_disabled and raw_mode not in {"disabled", "source"}
            else raw_mode
        )
        decision = evaluate_applicability(
            feature=ProcessingFeature.CODEQL, policy=effective_policy,
            facts=ProjectProcessingFacts(
                FACTS_SCHEMA, f"unbuilt:{language}", language, family, ".", "unmatched-build-receipt",
                False, (), (), (), (),
                tuple(SourceArtifactIdentity(str(item["path"]), str(item["sha256"])) for item in remaining)),
            configuration_sha256=configuration_sha256)
        decisions.append(decision.as_dict())
        if decision.action is ApplicabilityAction.SKIP:
            non_applicable.append({"language": language, "status": decision.disposition.value,
                                   "reason": decision.reason_code.value})
        else:
            gaps.append(f"{language}: {len(remaining)} accepted source file(s) have no matching accepted "
                        "build receipt; exact replay and materialized environment are unavailable")
        covered_paths.update(item["path"] for item in remaining)

    # Source/no-build languages remain applicable even when language_build had no command-bearing
    # receipt. Prefer accepted project roots; Python and loose source fall back to one repository
    # scope so every accepted byte is covered exactly once.
    accepted_roots = tuple(sorted({_path(project.get("root")) for project in projects}))
    source_image_identity = source_image_id.removeprefix("sha256:")
    for language in ("javascript", "python", "ruby", "rust"):
        remaining = tuple(item for item in _files_for(normalized_files, ".", _LANGUAGE_SUFFIXES[language])
                          if item["path"] not in covered_paths)
        if not remaining:
            continue
        decision = _decide(
            project_id=f"source:{language}", language=language, family=language, root=".",
            files=remaining, material=False, capabilities=("codeql-source",),
            language_modes=modes, configuration_sha256=configuration_sha256)
        decisions.append(decision.as_dict())
        if decision.action is ApplicabilityAction.SKIP:
            non_applicable.append({"language": language, "status": decision.disposition.value,
                                   "reason": decision.reason_code.value})
            continue
        if decision.action is ApplicabilityAction.GAP:
            gaps.append(f"{language}: {decision.reason_code.value}")
            continue
        if language not in inventory:
            gaps.append(f"{language}: accepted source exists but the runtime reported no extractor")
            continue
        project_roots = tuple(root for root in accepted_roots
                              if any(_under(item["path"], root) for item in remaining))
        loose_roots = tuple(sorted({PurePosixPath(item["path"]).parent.as_posix()
                                    for item in remaining
                                    if not any(_under(item["path"], root) for root in project_roots)}))
        roots = (*project_roots, *loose_roots)
        assigned: set[str] = set()
        for root in roots:
            selected = tuple(item for item in remaining
                             if item["path"] not in assigned and _under(item["path"], root))
            if not selected:
                continue
            source_languages = _source_labels(language, selected)
            if language == "rust":
                rust_gaps = _rust_prerequisite_gaps(normalized_files, root)
                if rust_gaps:
                    gaps.extend(rust_gaps)
                    assigned.update(item["path"] for item in selected)
                    continue
            scopes.append(_scope(language=language, source_languages=source_languages, mode="none",
                                 root=root, files=selected, receipt=None,
                                 environment_identity=source_image_identity))
            assigned.update(item["path"] for item in selected)
        if len(assigned) != len(remaining):
            raise ValueError(f"CodeQL {language} source partition left accepted files unassigned")

    # Actions is a source extractor over accepted workflow bytes and has no build command.
    workflow_files = tuple(sorted(({
        "path": _path(item.get("path")), "sha256": str(item.get("sha256")),
        "size_bytes": int(item.get("size_bytes", 0)),
    } for item in normalized_files if any(_path(item.get("path")).startswith(prefix)
        for prefix in _WORKFLOW_PREFIXES) and PurePosixPath(_path(item.get("path"))).suffix.lower()
        in _WORKFLOW_SUFFIXES), key=lambda item: item["path"]))
    if workflow_files:
        decision = _decide(
            project_id="source:actions", language="actions", family="actions", root=".",
            files=workflow_files, material=False, capabilities=("codeql-source",),
            language_modes=modes, configuration_sha256=configuration_sha256)
        decisions.append(decision.as_dict())
        if decision.action is ApplicabilityAction.SKIP:
            non_applicable.append({"language": "actions", "status": decision.disposition.value,
                                   "reason": decision.reason_code.value})
        elif decision.action is ApplicabilityAction.GAP:
            gaps.append(f"actions: {decision.reason_code.value}")
        elif "actions" in inventory:
            scopes.append(_scope(language="actions", source_languages=("GitHub Actions",), mode="none",
                                 root=".", files=workflow_files, receipt=None,
                                 environment_identity=source_image_id.removeprefix("sha256:")))
        else:
            gaps.append("actions: accepted GitHub Actions workflows exist but the runtime reported no extractor")

    # Do not imply C# coverage for other .NET languages.
    _dotnet_lang_ids = {".vb": "vb", ".fs": "fsharp", ".fsx": "fsharp"}
    _dotnet_files_by_lang: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for suffix, name in sorted(_DOTNET_UNSUPPORTED.items()):
        found_dotnet = _files_for(normalized_files, ".", (suffix,))
        if found_dotnet:
            gaps.append(f"{name}: {len(found_dotnet)} accepted source file(s) are outside CodeQL C# coverage")
            _dotnet_files_by_lang.setdefault((_dotnet_lang_ids[suffix], name), []).extend(found_dotnet)
    for (dotnet_lang, _display), lang_files in sorted(_dotnet_files_by_lang.items()):
        deduped = tuple(sorted(
            {item["path"]: item for item in lang_files}.values(),
            key=lambda item: item["path"],
        ))
        decision = evaluate_applicability(
            feature=ProcessingFeature.CODEQL,
            policy="build" if str(modes.get(dotnet_lang, "auto")) != "disabled" else "disabled",
            facts=ProjectProcessingFacts(
                FACTS_SCHEMA, f"unsupported:{dotnet_lang}", dotnet_lang, "dotnet", ".",
                "dotnet-unsupported", True, (), (), (), (),
                tuple(SourceArtifactIdentity(str(item["path"]), str(item["sha256"])) for item in deduped)),
            configuration_sha256=configuration_sha256)
        decisions.append(decision.as_dict())

    for language, display in (("swift", "Swift"),):
        found = _files_for(normalized_files, ".", _LANGUAGE_SUFFIXES[language])
        if found:
            if language == "swift" and not enable_swift:
                gaps.append(f"{display}: {len(found)} accepted source file(s); {SWIFT_KNOWN_GAP}")
                continue
            decision = evaluate_applicability(
                feature=ProcessingFeature.CODEQL,
                policy=str(modes.get(language, "auto")),
                facts=ProjectProcessingFacts(
                    FACTS_SCHEMA, f"unbuilt:{language}", language, language, ".",
                    "unmatched-build-receipt", False, (), (), (), (),
                    tuple(SourceArtifactIdentity(str(item["path"]), str(item["sha256"])) for item in found)),
                configuration_sha256=configuration_sha256)
            decisions.append(decision.as_dict())
            if decision.action is ApplicabilityAction.SKIP:
                non_applicable.append({"language": language, "status": decision.disposition.value,
                                       "reason": decision.reason_code.value})
                continue
            qualifier = ("extractor is present but no accepted source/build executor and platform capability exists"
                         if language in inventory else "pinned runtime reported no extractor")
            gaps.append(f"{display}: {len(found)} accepted source file(s); {qualifier}")
            if language == "swift":
                gaps.append(SWIFT_ENABLED_GAP)

    for language, suffixes in (("php", {".php"}), ("wasm", {".wasm", ".wat"})):
        found = _files_for(normalized_files, ".", suffixes)
        if not found:
            continue
        decision = _decide(
            project_id=f"source:{language}", language=language, family=language, root=".",
            files=found, material=False, capabilities=(), language_modes=modes,
            configuration_sha256=configuration_sha256)
        decisions.append(decision.as_dict())
        non_applicable.append({"language": language, "status": decision.disposition.value,
                               "reason": decision.reason_code.value})
    ordered = tuple(sorted(scopes, key=lambda item: (item.language, item.root, item.scope_id)))
    if len(ordered) != len({item.scope_id for item in ordered}):
        raise ValueError("CodeQL plan contains duplicate independent scope identities")
    return CodeQLPlan(PLAN_SCHEMA, source_fingerprint, inventory, ordered,
                      tuple(dict.fromkeys(gaps)), tuple(non_applicable), tuple(decisions))


EXPORT_PLAN_SCHEMA = "appsec-review/codeql-graph-export-plan/1"


def export_lock_mismatches(configured: Mapping[str, Sequence[Mapping[str, Any]]],
                           lock: Mapping[str, Any]) -> tuple[str, ...]:
    """Languages whose configured graph export packs differ from ``export_query_packs``.

    ``configured`` maps every configured language to its ``export_queries`` entries as plain
    mappings. The lock holds at most one export pack per language; a language without a lock
    entry must configure none, and a locked pack must be configured exactly.
    """
    locked = lock.get("export_query_packs", {})
    if not isinstance(locked, Mapping):
        return tuple(sorted(configured))
    languages = sorted(set(configured) | set(locked))
    return tuple(language for language in languages
                 if [dict(item) for item in configured.get(language, ())] !=
                 ([dict(locked[language])] if isinstance(locked.get(language), Mapping) else []))


def plan_graph_exports(scopes: Sequence[CodeQLScope], *, enabled: bool,
                       export_languages: Iterable[str]) -> tuple[Mapping[str, str], ...]:
    """Per-scope export disposition: ``PLANNED`` or ``NOT_APPLICABLE`` with a named reason.

    A language without a hash-pinned export pack is not a failure of this change (only C/C++
    ships a pack, plan decision 6). It stays a named disposition so downstream graph coverage for
    that scope is reported unavailable, never clean.
    """
    available = frozenset(export_languages)
    values = []
    for scope in scopes:
        if not enabled:
            disposition, reason = "NOT_APPLICABLE", "graph export is disabled in central configuration"
        elif scope.language not in available:
            disposition, reason = ("NOT_APPLICABLE",
                                   f"no hash-pinned CodeQL graph export pack for {scope.language}")
        else:
            disposition, reason = "PLANNED", ""
        values.append({"schema": EXPORT_PLAN_SCHEMA, "scope_id": scope.scope_id,
                       "language": scope.language, "disposition": disposition, "reason": reason})
    return tuple(values)
