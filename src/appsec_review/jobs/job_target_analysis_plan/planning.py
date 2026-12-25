from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Collection, Mapping
import copy
from functools import lru_cache
import hashlib
import json
from collections.abc import Sequence
from pathlib import PurePosixPath
import fnmatch
import posixpath
import re
from typing import Any

from appsec_review.config.loader import ProposalBoundsSettings
from appsec_review.storage import canonical_json
from appsec_review.jobs.build_discovery import (
    BUILD_RECIPE_SCHEMA, DISCOVERED_BUILD_SYSTEMS, native_build_capability_gap,
    validate_build_recipe,
)
from appsec_review.jobs.component_ownership import resolve_ownership
from appsec_review.jobs.build_topology import (
    VARIANT_FIELDS, compile_build_topology, compile_planning_topology, index_nodes_by_id,
    validate_build_topology,
)
from appsec_review.tool_inputs import SOURCE_SUFFIXES as TOOL_SOURCE_SUFFIXES, supports_path


PLAN_SCHEMA = "appsec-review/target-analysis-plan/1"
PROPOSAL_SCHEMA = "appsec-review/target-analysis-proposal/3"
SUMMARY_SCHEMA = "appsec-review/target-analysis-summary/1"

SCANNERS = (
    "tool-blint", "tool-checkov", "tool-cppcheck", "tool-gitleaks", "tool-gosec", "tool-grype",
    "tool-hadolint", "tool-mobsfscan", "tool-opengrep", "tool-osv-scanner", "tool-phpcs",
    "tool-phpstan", "tool-pmd", "tool-psalm", "tool-semgrep", "tool-shellcheck",
    "tool-spotbugs", "tool-syft", "tool-trivy", "tool-zizmor",
)
MANDATORY_BASELINE = frozenset({"tool-gitleaks", "tool-semgrep", "tool-syft"})
# Discovery's own vocabulary plus systems a plan may name for components discovery does not mark.
BUILD_SYSTEMS = DISCOVERED_BUILD_SYSTEMS | frozenset({
    "bazel", "container", "node-gyp", "php-extension", "typescript",
})

SOURCE_SUFFIXES = TOOL_SOURCE_SUFFIXES

MAX_PROPOSALS = 16384
MAX_SCOPE_FILES = 1000000
MAX_DEPENDENCIES = 16384
MAX_REASON_BYTES = 65536


def _under(path: str, root: str) -> bool:
    return root == "." or path == root or path.startswith(root + "/")


_CMAKE_COMPILED_SOURCE_SUFFIXES = frozenset({
    ".c", ".cc", ".cpp", ".cxx", ".c++", ".m", ".mm", ".s", ".asm", ".cu",
})
_CMAKE_TRUE_CONSTANTS = frozenset({"TRUE", "ON", "YES", "Y", "1"})
_CMAKE_FALSE_CONSTANTS = frozenset({"FALSE", "OFF", "NO", "N", "0", "IGNORE", "NOTFOUND"})
_CMAKE_SKIP_TARGET_KEYWORDS = frozenset({
    "STATIC", "SHARED", "MODULE", "INTERFACE", "OBJECT", "UNKNOWN", "IMPORTED", "ALIAS",
    "GLOBAL", "EXCLUDE_FROM_ALL", "WIN32", "MACOSX_BUNDLE", "PUBLIC", "PRIVATE", "ALL",
    "SYSTEM", "BEFORE", "AFTER",
})
_CMAKE_BUILTIN_MODULES = frozenset({
    "CTest", "GNUInstallDirs", "CMakePackageConfigHelpers", "CMakePrintHelpers",
    "CMakeDependentOption", "FetchContent", "ExternalProject",
    "FindPackageHandleStandardArgs", "CheckIncludeFile", "CheckIncludeFileCXX",
    "CheckIncludeFiles", "CheckFunctionExists", "CheckSymbolExists",
    "CheckCXXSymbolExists", "CheckLibraryExists", "CheckCCompilerFlag",
    "CheckCXXCompilerFlag", "CheckCSourceCompiles", "CheckCXXSourceCompiles",
    "CheckTypeSize", "CheckStructHasMember", "CheckIPOSupported",
    "GenerateExportHeader", "TestBigEndian",
})
_CMAKE_BRACKET_OPEN = re.compile(r"\[(=*)\[")
_CMAKE_IDENT = re.compile(r"[A-Za-z_][A-Za-z_0-9]*")
_CMAKE_VAR_REF = re.compile(r"\$\{([A-Za-z_][A-Za-z_0-9]*)\}")


def _cmake_not(value: bool | None) -> bool | None:
    return None if value is None else (not value)


def _cmake_and(left: bool | None, right: bool | None) -> bool | None:
    if left is False or right is False:
        return False
    if left is True and right is True:
        return True
    return None


def _cmake_or(left: bool | None, right: bool | None) -> bool | None:
    if left is True or right is True:
        return True
    if left is False and right is False:
        return False
    return None


def _eval_cmake_const_condition(tokens: Sequence[str]) -> bool | None:
    if not tokens or any("$" in tok for tok in tokens):
        return None
    pos = 0

    def parse_or() -> tuple[bool | None, bool]:
        nonlocal pos
        val, ok = parse_and()
        if not ok:
            return None, False
        while pos < len(tokens) and tokens[pos].upper() == "OR":
            pos += 1
            rhs, ok = parse_and()
            if not ok:
                return None, False
            val = _cmake_or(val, rhs)
        return val, True

    def parse_and() -> tuple[bool | None, bool]:
        nonlocal pos
        val, ok = parse_not()
        if not ok:
            return None, False
        while pos < len(tokens) and tokens[pos].upper() == "AND":
            pos += 1
            rhs, ok = parse_not()
            if not ok:
                return None, False
            val = _cmake_and(val, rhs)
        return val, True

    def parse_not() -> tuple[bool | None, bool]:
        nonlocal pos
        if pos < len(tokens) and tokens[pos].upper() == "NOT":
            pos += 1
            inner, ok = parse_not()
            return (_cmake_not(inner), True) if ok else (None, False)
        return parse_atom()

    def parse_atom() -> tuple[bool | None, bool]:
        nonlocal pos
        if pos >= len(tokens):
            return None, False
        tok = tokens[pos]
        if tok == "(":
            pos += 1
            inner, ok = parse_or()
            if not ok or pos >= len(tokens) or tokens[pos] != ")":
                return None, False
            pos += 1
            return inner, True
        upper = tok.upper()
        if tok == ")" or upper in {"AND", "OR", "NOT"}:
            return None, False
        pos += 1
        if upper in _CMAKE_TRUE_CONSTANTS:
            return True, True
        if upper in _CMAKE_FALSE_CONSTANTS:
            return False, True
        return None, True

    result, ok = parse_or()
    return result if ok and pos == len(tokens) else None


def _skip_cmake_comment(text: str, pos: int) -> int:
    bracket = _CMAKE_BRACKET_OPEN.match(text, pos + 1)
    if bracket is not None:
        close = f"]{bracket.group(1)}]"
        end = text.find(close, bracket.end())
        return len(text) if end < 0 else end + len(close)
    nl = text.find("\n", pos + 1)
    return len(text) if nl < 0 else nl + 1


@lru_cache(maxsize=1024)
def _parse_cmake_document(text: str) -> tuple[bool, tuple[tuple[str, tuple[str, ...], int], ...]]:
    """Parse active CMake calls, skipping comments, quoted literals, and constant-false blocks."""
    length, pos, has_project = len(text), 0, False
    frames: list[dict[str, Any]] = []
    calls: list[tuple[str, tuple[str, ...], int]] = []

    def active_branch() -> bool | None:
        return frames[-1]["branch"] if frames else True

    while pos < length:
        ch = text[pos]
        if ch.isspace():
            pos += 1
            continue
        if ch == "#":
            pos = _skip_cmake_comment(text, pos)
            continue
        ident = _CMAKE_IDENT.match(text, pos)
        if ident is None:
            nl = text.find("\n", pos)
            pos = length if nl < 0 else nl + 1
            continue
        k = ident.end()
        while k < length and (text[k].isspace() or text[k] == "#"):
            k = (k + 1) if text[k].isspace() else _skip_cmake_comment(text, k)
        if k >= length or text[k] != "(":
            pos = k
            continue
        name = ident.group(0).lower()
        line = text.count("\n", 0, ident.start()) + 1
        i, depth, args = k + 1, 1, []
        while i < length and depth > 0:
            c = text[i]
            if c.isspace():
                i += 1
            elif c == "#":
                i = _skip_cmake_comment(text, i)
            elif c == "(":
                depth += 1
                args.append("(")
                i += 1
            elif c == ")":
                depth -= 1
                if depth > 0:
                    args.append(")")
                i += 1
            elif (bracket := _CMAKE_BRACKET_OPEN.match(text, i)) is not None:
                close = f"]{bracket.group(1)}]"
                end = text.find(close, bracket.end())
                args.append(text[bracket.end():] if end < 0 else text[bracket.end():end])
                i = length if end < 0 else end + len(close)
            elif c == '"':
                i += 1
                buf: list[str] = []
                while i < length and text[i] != '"':
                    if text[i] == "\\" and i + 1 < length:
                        buf.append({"n": "\n", "t": "\t", "r": "\r"}.get(text[i + 1], text[i + 1]))
                        i += 2
                    else:
                        buf.append(text[i])
                        i += 1
                i += int(i < length)
                args.append("".join(buf))
            else:
                tok_buf: list[str] = []
                while i < length and not text[i].isspace() and text[i] not in '#()"':
                    if text[i] == "\\" and i + 1 < length:
                        tok_buf.append(text[i + 1])
                        i += 2
                    else:
                        tok_buf.append(text[i])
                        i += 1
                raw_tok = "".join(tok_buf)
                if ";" in raw_tok and "$<" not in raw_tok:
                    args.extend(part for part in raw_tok.split(";") if part)
                elif raw_tok:
                    args.append(raw_tok)
        pos = i
        if name == "if":
            parent = active_branch()
            cond = _eval_cmake_const_condition(args)
            frames.append({"parent": parent, "branch": _cmake_and(parent, cond), "seen": cond})
        elif name == "elseif" and frames:
            frame = frames[-1]
            cond = _eval_cmake_const_condition(args)
            frame["branch"] = _cmake_and(frame["parent"], _cmake_and(_cmake_not(frame["seen"]), cond))
            frame["seen"] = _cmake_or(frame["seen"], cond)
        elif name == "else" and frames:
            frame = frames[-1]
            frame["branch"] = _cmake_and(frame["parent"], _cmake_not(frame["seen"]))
            frame["seen"] = True
        elif name == "endif" and frames:
            frames.pop()
        elif active_branch() is not False:
            if name == "project" and args:
                has_project = True
            calls.append((name, tuple(args), line))
    return has_project, tuple(calls)


def _norm_cmake_relpath(base: str, raw: str) -> str | None:
    cleaned = raw.strip().strip('"').strip("'").replace("\\", "/")
    if not cleaned or "\x00" in cleaned or "$" in cleaned or "@" in cleaned or cleaned.startswith("/"):
        return None
    joined = posixpath.normpath(posixpath.join(base, cleaned)) if base not in ("", ".") else posixpath.normpath(cleaned)
    if joined == ".." or joined.startswith("../") or joined.startswith("/"):
        return None
    return joined


def _expand_cmake_glob(pattern: str, recursive: bool, inventory_paths: Sequence[str]) -> list[str]:
    if "*" not in pattern and "?" not in pattern:
        return [pattern] if pattern in inventory_paths else []
    if recursive or "**" in pattern:
        eff = pattern if "**" in pattern else pattern.replace("*", "**/*", 1)
        regex = re.compile(
            "^"
            + re.escape(eff).replace(r"\*\*/", "(?:.*/)?").replace(r"\*\*", ".*").replace(r"\*", "[^/]*").replace(r"\?", "[^/]")
            + "$"
        )
        return sorted(path for path in inventory_paths if regex.match(path))
    slash_count = pattern.count("/")
    return sorted(
        path for path in inventory_paths
        if path.count("/") == slash_count and fnmatch.fnmatchcase(path, pattern)
    )


def _expand_cmake_tokens(
    tokens: Sequence[str],
    *,
    root: str,
    current_source_dir: str,
    list_dir: str,
    variables: Mapping[str, Sequence[str]],
    depth: int = 0,
) -> list[str]:
    if depth > 4:
        return list(tokens)
    builtins = {
        "CMAKE_SOURCE_DIR": [root],
        "PROJECT_SOURCE_DIR": [root],
        "CMAKE_CURRENT_SOURCE_DIR": [current_source_dir],
        "CMAKE_CURRENT_LIST_DIR": [list_dir],
    }
    expanded: list[str] = []
    for token in tokens:
        cur = token
        if cur.startswith("$<") and cur.endswith(">") and ":" in cur:
            inner = cur[2:-1]
            if inner.startswith("INSTALL_INTERFACE:"):
                continue
            payload = inner.rsplit(":", 1)[-1]
            if "$<" not in payload:
                cur = payload
        exact = _CMAKE_VAR_REF.fullmatch(cur)
        if exact is not None:
            vals = builtins.get(exact.group(1)) or variables.get(exact.group(1))
            if vals is not None:
                expanded.extend(_expand_cmake_tokens(
                    vals, root=root, current_source_dir=current_source_dir,
                    list_dir=list_dir, variables=variables, depth=depth + 1,
                ))
            continue
        if "${" in cur:
            unresolved = False

            def _sub(match: re.Match[str]) -> str:
                nonlocal unresolved
                vals = builtins.get(match.group(1)) or variables.get(match.group(1))
                if vals is None or len(vals) != 1:
                    unresolved = True
                    return match.group(0)
                return vals[0]

            replaced = _CMAKE_VAR_REF.sub(_sub, cur)
            if not unresolved and replaced != cur:
                expanded.extend(_expand_cmake_tokens(
                    (replaced,), root=root, current_source_dir=current_source_dir,
                    list_dir=list_dir, variables=variables, depth=depth + 1,
                ))
                continue
        if ";" in cur and "$<" not in cur:
            expanded.extend(part for part in cur.split(";") if part)
        else:
            expanded.append(cur)
    return expanded


def _is_compiled_cmake_source(path: str) -> bool:
    if "*" in path or "?" in path:
        parent = posixpath.dirname(path)
        if not parent or "*" in parent or "?" in parent:
            return False
    return PurePosixPath(path).suffix.lower() in _CMAKE_COMPILED_SOURCE_SUFFIXES


def _cmake_unit_coverage(
    unit: Mapping[str, Any],
    docs_by_path: Mapping[str, str],
    inventory_paths: Sequence[str],
) -> dict[str, Any]:
    root = str(unit.get("root") or ".")
    entry_paths = [
        "CMakeLists.txt" if root == "." else f"{root}/CMakeLists.txt",
        *(
            str(m["path"]) for m in unit.get("markers", ())
            if isinstance(m, Mapping) and isinstance(m.get("path"), str)
            and PurePosixPath(str(m["path"])).name.lower() == "cmakelists.txt"
        ),
    ]
    added_subdirs: dict[str, list[str]] = defaultdict(list)
    exclude_subdirs: dict[str, list[str]] = defaultdict(list)
    compiled_sources: dict[str, list[str]] = defaultdict(list)
    declared_targets: set[str] = set()
    linked_targets: set[str] = set()
    has_project = False

    variables: dict[str, list[str]] = {
        "CMAKE_SOURCE_DIR": [root],
        "PROJECT_SOURCE_DIR": [root],
    }
    module_dirs: list[str] = []
    visited: set[tuple[str, str]] = set()
    queue: list[tuple[str, str]] = [
        (entry, posixpath.dirname(entry) or ".")
        for entry in dict.fromkeys(entry_paths) if entry in docs_by_path
    ]
    idx = 0
    while idx < len(queue):
        doc_path, current_source_dir = queue[idx]
        idx += 1
        if (doc_path, current_source_dir) in visited:
            continue
        visited.add((doc_path, current_source_dir))
        doc_text = docs_by_path.get(doc_path)
        if not isinstance(doc_text, str):
            continue
        list_dir = posixpath.dirname(doc_path) or "."
        doc_has_project, calls = _parse_cmake_document(doc_text)
        if doc_path in entry_paths and doc_has_project:
            has_project = True
        for name, args, line in calls:
            evidence = f"{doc_path}:{line}"
            if name == "project" and args:
                variables.setdefault("PROJECT_NAME", [args[0]])
            elif name == "set" and args and "$" not in args[0]:
                vals = list(args[1:])
                if vals and vals[-1].upper() == "PARENT_SCOPE":
                    vals = vals[:-1]
                upper_vals = [v.upper() for v in vals]
                if "CACHE" in upper_vals:
                    vals = vals[:upper_vals.index("CACHE")]
                variables[args[0]] = _expand_cmake_tokens(
                    vals, root=root, current_source_dir=current_source_dir,
                    list_dir=list_dir, variables=variables,
                )
            elif name == "list" and len(args) >= 3 and args[0].upper() == "APPEND":
                appended = _expand_cmake_tokens(
                    args[2:], root=root, current_source_dir=current_source_dir,
                    list_dir=list_dir, variables=variables,
                )
                if args[1] == "CMAKE_MODULE_PATH":
                    for item in appended:
                        if (norm_mod := _norm_cmake_relpath(current_source_dir, item)) is not None:
                            module_dirs.append(norm_mod)
                else:
                    variables.setdefault(args[1], []).extend(appended)
            elif name == "file" and len(args) >= 3 and args[0].upper() in {"GLOB", "GLOB_RECURSE"}:
                recursive = args[0].upper() == "GLOB_RECURSE"
                raw_patterns: list[str] = []
                p_idx = 2
                while p_idx < len(args):
                    up = args[p_idx].upper()
                    if up in {"CONFIGURE_DEPENDS", "FOLLOW_SYMLINKS"}:
                        p_idx += 1
                    elif up in {"LIST_DIRECTORIES", "RELATIVE"} and p_idx + 1 < len(args):
                        p_idx += 2
                    else:
                        raw_patterns.append(args[p_idx])
                        p_idx += 1
                matched_files: list[str] = []
                for pat in _expand_cmake_tokens(
                    raw_patterns, root=root, current_source_dir=current_source_dir,
                    list_dir=list_dir, variables=variables,
                ):
                    norm_pat = _norm_cmake_relpath(current_source_dir, pat)
                    if norm_pat is None:
                        continue
                    matched_files.extend(_expand_cmake_glob(norm_pat, recursive, inventory_paths))
                    if _is_compiled_cmake_source(norm_pat):
                        matched_files.append(norm_pat)
                        if evidence not in compiled_sources[norm_pat]:
                            compiled_sources[norm_pat].append(evidence)
                variables[args[1]] = list(dict.fromkeys(matched_files))
            elif name == "aux_source_directory" and len(args) >= 2:
                dir_tokens = _expand_cmake_tokens(
                    (args[0],), root=root, current_source_dir=current_source_dir,
                    list_dir=list_dir, variables=variables,
                )
                if dir_tokens and (norm_dir := _norm_cmake_relpath(current_source_dir, dir_tokens[0])) is not None:
                    found = [
                        p for p in inventory_paths
                        if (posixpath.dirname(p) or ".") == norm_dir and _is_compiled_cmake_source(p)
                    ]
                    synthetic = f"{norm_dir}/*.c" if norm_dir != "." else "*.c"
                    variables.setdefault(args[1], []).extend([*found, synthetic])
            elif name == "include" and args and args[0] not in _CMAKE_BUILTIN_MODULES:
                inc_tokens = _expand_cmake_tokens(
                    (args[0],), root=root, current_source_dir=current_source_dir,
                    list_dir=list_dir, variables=variables,
                )
                if inc_tokens:
                    inc_arg = inc_tokens[0]
                    norm_inc = _norm_cmake_relpath(list_dir, inc_arg)
                    if norm_inc is not None and norm_inc in docs_by_path:
                        queue.append((norm_inc, current_source_dir))
                    elif "/" not in inc_arg and "$" not in inc_arg:
                        for mod_dir in module_dirs:
                            cand = f"{mod_dir}/{inc_arg}.cmake" if mod_dir != "." else f"{inc_arg}.cmake"
                            if cand in docs_by_path:
                                queue.append((cand, current_source_dir))
            elif name == "add_subdirectory" and args:
                sub_tokens = _expand_cmake_tokens(
                    (args[0],), root=root, current_source_dir=current_source_dir,
                    list_dir=list_dir, variables=variables,
                )
                if sub_tokens:
                    sub_dir = _norm_cmake_relpath(current_source_dir, sub_tokens[0])
                    if sub_dir is not None and sub_dir != root:
                        if "EXCLUDE_FROM_ALL" in {a.upper() for a in args[1:]}:
                            if evidence not in exclude_subdirs[sub_dir]:
                                exclude_subdirs[sub_dir].append(evidence)
                        else:
                            if evidence not in added_subdirs[sub_dir]:
                                added_subdirs[sub_dir].append(evidence)
                            sub_cmake = "CMakeLists.txt" if sub_dir == "." else f"{sub_dir}/CMakeLists.txt"
                            if sub_cmake in docs_by_path:
                                queue.append((sub_cmake, sub_dir))
            elif name in {"add_executable", "add_library"} and args:
                upper_rest = {a.upper() for a in args[1:]}
                if "IMPORTED" not in upper_rest and "ALIAS" not in upper_rest:
                    declared_targets.add(args[0])
                    for cand in _expand_cmake_tokens(
                        args[1:], root=root, current_source_dir=current_source_dir,
                        list_dir=list_dir, variables=variables,
                    ):
                        if cand.upper() in _CMAKE_SKIP_TARGET_KEYWORDS:
                            continue
                        norm_src = cand if cand in compiled_sources else _norm_cmake_relpath(current_source_dir, cand)
                        if norm_src is not None and _is_compiled_cmake_source(norm_src):
                            if evidence not in compiled_sources[norm_src]:
                                compiled_sources[norm_src].append(evidence)
            elif name == "target_sources" and len(args) >= 2:
                raw_items: list[str] = []
                for item_arg in args[1:]:
                    if item_arg.upper() == "FILE_SET":
                        break
                    if item_arg.upper() not in _CMAKE_SKIP_TARGET_KEYWORDS:
                        raw_items.append(item_arg)
                for cand in _expand_cmake_tokens(
                    raw_items, root=root, current_source_dir=current_source_dir,
                    list_dir=list_dir, variables=variables,
                ):
                    if cand.upper() in _CMAKE_SKIP_TARGET_KEYWORDS:
                        continue
                    norm_src = cand if cand in compiled_sources else _norm_cmake_relpath(current_source_dir, cand)
                    if norm_src is not None and _is_compiled_cmake_source(norm_src):
                        if evidence not in compiled_sources[norm_src]:
                            compiled_sources[norm_src].append(evidence)
            elif name in {"target_link_libraries", "add_dependencies"} and len(args) >= 2:
                for dep in args[1:]:
                    if dep.upper() not in {"PUBLIC", "PRIVATE", "INTERFACE", "LINK_PUBLIC",
                                           "LINK_PRIVATE", "LINK_INTERFACE_LIBRARIES",
                                           "OPTIMIZED", "DEBUG", "GENERAL"}:
                        linked_targets.add(dep)

    for drive in unit.get("drives", ()):
        if isinstance(drive, Mapping) and drive.get("via") == "add_subdirectory" and not drive.get("unresolved"):
            d_path = str(drive.get("path") or "")
            if d_path and d_path != root:
                ev = str(drive.get("evidence") or "drives:add_subdirectory")
                if ev not in added_subdirs[d_path]:
                    added_subdirs[d_path].append(ev)
    for point in unit.get("build_points", ()):
        if isinstance(point, Mapping) and point.get("kind") not in {"imported", "alias"}:
            ev = str(point.get("evidence") or "build_points")
            if point.get("name"):
                declared_targets.add(str(point["name"]))
            for src in point.get("sources", ()):
                src_str = str(src)
                if _is_compiled_cmake_source(src_str) and ev not in compiled_sources[src_str]:
                    compiled_sources[src_str].append(ev)

    return {
        "has_project": has_project,
        "added_subdirs": dict(added_subdirs),
        "exclude_subdirs": dict(exclude_subdirs),
        "compiled_sources": dict(compiled_sources),
        "declared_targets": declared_targets,
        "linked_targets": linked_targets,
    }


def _is_active_cmake_parent(
    unit: Mapping[str, Any],
    *,
    abstained_ids: Collection[str] = (),
    child_has_recipe: bool = False,
) -> bool:
    if unit.get("build_system") != "cmake":
        return False
    if unit.get("disabled") is True or unit.get("enabled", True) is False:
        return False
    if unit.get("disposition") in {"unsupported", "rejected"}:
        return False
    if unit.get("build_mode") in {"skipped_policy", "unsupported_platform", "source-only"}:
        return False
    if native_build_capability_gap(unit) is not None:
        return False
    uid = str(unit.get("build_unit_id") or "")
    if uid and uid in abstained_ids and child_has_recipe:
        return False
    return True


def _partition_cmake_units(
    units: Sequence[Mapping[str, Any]],
    files: Sequence[Mapping[str, Any]] = (),
    *,
    extra_documents: Sequence[Mapping[str, Any]] = (),
    abstained_ids: Collection[str] = (),
    recipe_ids: Collection[str] = (),
    catalog_units_by_id: Mapping[str, Mapping[str, Any]] | None = None,
) -> tuple[list[Any], list[dict[str, Any]]]:
    """Deterministically subsume child CMake units covered by an active ancestor CMake unit."""
    unit_list = list(units)
    cmake_units = [
        u for u in unit_list
        if isinstance(u, Mapping) and u.get("build_system") == "cmake" and isinstance(u.get("build_unit_id"), str)
    ]
    if len(cmake_units) < 2:
        return unit_list, []

    docs_by_path: dict[str, str] = {}
    for collection in (unit_list, tuple(catalog_units_by_id.values()) if catalog_units_by_id else ()):
        for u in collection:
            if not isinstance(u, Mapping):
                continue
            for doc in u.get("descriptor_package", {}).get("documents", ()):
                if isinstance(doc, Mapping) and isinstance(doc.get("path"), str) and isinstance(doc.get("content"), str):
                    docs_by_path.setdefault(doc["path"], doc["content"])
    for doc in extra_documents:
        if isinstance(doc, Mapping) and isinstance(doc.get("path"), str) and isinstance(doc.get("content"), str):
            docs_by_path.setdefault(doc["path"], doc["content"])

    inventory_paths = sorted({
        *(str(item["path"]) for item in files if isinstance(item, Mapping) and isinstance(item.get("path"), str)),
        *docs_by_path.keys(),
    })

    def _enriched(u: Mapping[str, Any]) -> Mapping[str, Any]:
        if catalog_units_by_id and u["build_unit_id"] in catalog_units_by_id:
            return {**catalog_units_by_id[u["build_unit_id"]], **u}
        return u

    ordered_cmake = sorted(
        cmake_units,
        key=lambda u: (
            0 if str(u.get("root") or ".") == "." else str(u.get("root")).count("/") + 1,
            str(u.get("root") or "."),
            str(u["build_unit_id"]),
        ),
    )
    coverage_by_id = {
        str(u["build_unit_id"]): _cmake_unit_coverage(_enriched(u), docs_by_path, inventory_paths)
        for u in ordered_cmake
    }
    all_cmake_roots = {str(u.get("root") or ".") for u in ordered_cmake}
    abstained_set, recipe_set = set(abstained_ids), set(recipe_ids)
    subsumed_by_id: dict[str, dict[str, Any]] = {}

    for p_idx, parent in enumerate(ordered_cmake):
        parent_id = str(parent["build_unit_id"])
        if parent_id in subsumed_by_id:
            continue
        parent_root = str(parent.get("root") or ".")
        parent_cov = coverage_by_id[parent_id]
        for child in ordered_cmake[p_idx + 1:]:
            child_id = str(child["build_unit_id"])
            if child_id == parent_id or child_id in subsumed_by_id:
                continue
            child_root = str(child.get("root") or ".")
            if child_root == parent_root or not _under(child_root, parent_root):
                continue
            if not _is_active_cmake_parent(
                parent, abstained_ids=abstained_set, child_has_recipe=(child_id in recipe_set)
            ):
                continue
            child_cov = coverage_by_id[child_id]
            via: str | None = None
            evidence: list[str] = []
            if child_root in parent_cov["added_subdirs"]:
                via = "add_subdirectory"
                evidence = sorted(set(parent_cov["added_subdirs"][child_root]))
            elif child_root in parent_cov["exclude_subdirs"] and (
                not child_cov["has_project"]
                or bool(parent_cov["linked_targets"] & child_cov["declared_targets"])
            ):
                via = "add_subdirectory"
                evidence = sorted(set(parent_cov["exclude_subdirs"][child_root]))
            else:
                deeper_roots = [
                    r for r in all_cmake_roots
                    if r != child_root and _under(r, child_root) and r not in child_cov["added_subdirs"]
                ]
                child_src_dir = f"{child_root}/src"
                matched_evs: list[str] = []
                matched_srcs: list[str] = []
                for src_path, src_evs in sorted(parent_cov["compiled_sources"].items()):
                    if not _under(src_path, child_root):
                        continue
                    if any(_under(src_path, dr) for dr in deeper_roots):
                        continue
                    if _under(src_path, child_src_dir) or src_path in child_cov["compiled_sources"]:
                        matched_srcs.append(src_path)
                        matched_evs.extend(src_evs)
                if matched_srcs:
                    via = "parent_compiled_sources"
                    evidence = list(dict.fromkeys([*matched_evs[:8], *matched_srcs[:8]]))
            if via is not None:
                markers = child.get("markers") or ()
                child_manifest = copy.deepcopy(markers[0]) if markers else None
                ev_summary = ", ".join(evidence[:4])
                note = (
                    f"Subsumed redundant child CMake build unit '{child_id}' at '{child_root}' "
                    f"into authoritative parent CMake build unit '{parent_id}' at '{parent_root}' "
                    f"via {via}" + (f" ({ev_summary})" if ev_summary else "") + "."
                )
                subsumed_by_id[child_id] = {
                    "build_unit_id": child_id,
                    "root": child_root,
                    "build_system": "cmake",
                    "manifest": child_manifest,
                    "subsumed_by": parent_id,
                    "parent_root": parent_root,
                    "provenance": "deterministic-cmake-subsumption",
                    "via": via,
                    "evidence": evidence,
                    "note": note,
                }

    if not subsumed_by_id:
        return unit_list, []
    active = [
        u for u in unit_list
        if not (isinstance(u, Mapping) and str(u.get("build_unit_id", "")) in subsumed_by_id)
    ]
    ordered_records = [
        subsumed_by_id[uid]
        for uid in sorted(subsumed_by_id, key=lambda k: (subsumed_by_id[k]["root"], k))
    ]
    return active, ordered_records


def _sync_topology_cmake_subsumption(
    topology: dict[str, Any],
    subsumed_records: Sequence[Mapping[str, Any]],
    *,
    dropped_recipe_ids: Collection[str] = (),
) -> None:
    """Prune subsumed child CMake units from topology lists and update cross-references cleanly."""
    existing_by_id = {
        str(item["build_unit_id"]): dict(item)
        for item in topology.get("subsumed_build_units", ())
        if isinstance(item, Mapping) and isinstance(item.get("build_unit_id"), str)
    }
    for rec in subsumed_records:
        existing_by_id[str(rec["build_unit_id"])] = copy.deepcopy(dict(rec))
    dropped_set = set(dropped_recipe_ids)
    for uid, rec in existing_by_id.items():
        if uid in dropped_set:
            rec["dropped_standalone_recipe"] = True

    merged_records = [
        existing_by_id[uid]
        for uid in sorted(existing_by_id, key=lambda k: (str(existing_by_id[k].get("root", "")), k))
    ]
    subsumed_map = {str(rec["build_unit_id"]): str(rec["subsumed_by"]) for rec in merged_records}
    subsumed_root_map = {str(rec["root"]): str(rec["parent_root"]) for rec in merged_records}

    if subsumed_map:
        topology["build_actions"] = [
            action for action in topology.get("build_actions", ())
            if str(action.get("build_unit_id", "")) not in subsumed_map
        ]
        for action in topology["build_actions"]:
            if "parallel_with" in action and isinstance(action["parallel_with"], list):
                own_id = str(action.get("build_unit_id", ""))
                remapped = [subsumed_map.get(str(peer), str(peer)) for peer in action["parallel_with"]]
                action["parallel_with"] = list(dict.fromkeys(p for p in remapped if p != own_id))

        children_by_parent: dict[str, list[str]] = defaultdict(list)
        notes_by_parent: dict[str, list[str]] = defaultdict(list)
        for rec in merged_records:
            p_uid = str(rec["subsumed_by"])
            children_by_parent[p_uid].append(str(rec["build_unit_id"]))
            notes_by_parent[p_uid].append(str(rec["note"]))

        kept_systems = []
        for sys_entry in topology.get("build_systems", ()):
            sys_uid = str(sys_entry.get("build_unit_id", ""))
            if sys_uid and sys_uid in subsumed_map:
                continue
            updated_sys = dict(sys_entry)
            if sys_uid in children_by_parent:
                updated_sys["subsumed_build_units"] = sorted(set(children_by_parent[sys_uid]))
                updated_sys["note"] = " ".join(notes_by_parent[sys_uid])
            kept_systems.append(updated_sys)
        topology["build_systems"] = kept_systems

        active_roots = {str(action.get("root", "")) for action in topology["build_actions"]}
        updated_rels = []
        for rel in topology.get("relationships", ()):
            if (isinstance(rel, Mapping) and rel.get("kind") == "component_build_root"
                    and str(rel.get("build_root", "")) in subsumed_root_map
                    and str(rel.get("build_root", "")) not in active_roots):
                new_rel = {**dict(rel), "build_root": subsumed_root_map[str(rel["build_root"])]}
                if new_rel not in updated_rels:
                    updated_rels.append(new_rel)
            elif rel not in updated_rels:
                updated_rels.append(rel)
        topology["relationships"] = updated_rels

    if merged_records or "subsumed_build_units" in topology:
        topology["subsumed_build_units"] = merged_records


_INTERPRETED_SCOPE_LANGUAGES = frozenset({
    "python", "javascript", "typescript", "node", "ruby", "php",
    "perl", "shell", "powershell", "lua", "sql",
})
_SOURCE_ONLY_SCOPE_LIMIT = 250000


def _norm_scope_root(value: object) -> str:
    raw = str(value or ".").strip().replace("\\", "/").strip("/")
    if not raw or raw == ".":
        return "."
    norm = posixpath.normpath(raw)
    return "." if norm in {"", "."} else norm


def _common_ancestor_root(roots: Sequence[str]) -> str:
    normalized = [_norm_scope_root(r) for r in roots]
    if not normalized or "." in normalized:
        return "."
    split_parts = [r.split("/") for r in normalized]
    common: list[str] = []
    for group in zip(*split_parts):
        if len(set(group)) == 1:
            common.append(group[0])
        else:
            break
    return "/".join(common) if common else "."


def _scope_depth_key(root: str) -> tuple[int, str]:
    norm = _norm_scope_root(root)
    return (0 if norm == "." else norm.count("/") + 1, norm)


def _merge_scope_sources(
    *source_lists: Sequence[Mapping[str, Any]],
    truncated_flags: Sequence[bool] = (),
) -> tuple[list[dict[str, Any]], int, bool]:
    by_path: dict[str, dict[str, Any]] = {}
    for items in source_lists:
        for raw in items:
            if isinstance(raw, Mapping) and isinstance(raw.get("path"), str):
                p = str(raw["path"])
                if p not in by_path:
                    by_path[p] = {"path": p, "sha256": str(raw.get("sha256", ""))}
    ordered = [by_path[p] for p in sorted(by_path)]
    truncated = any(truncated_flags) or len(ordered) > _SOURCE_ONLY_SCOPE_LIMIT
    return ordered[:_SOURCE_ONLY_SCOPE_LIMIT], len(ordered), truncated


def _synthesized_source_scope(
    root: str,
    language: str,
    children: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    norm_root = _norm_scope_root(root)
    scope_id = "source-scope-" + hashlib.sha256(f"{norm_root}\0{language}".encode()).hexdigest()[:20]
    sources, count, truncated = _merge_scope_sources(
        *(child.get("sources", ()) for child in children if isinstance(child.get("sources"), Sequence)),
        truncated_flags=[bool(child.get("sources_truncated")) for child in children],
    )
    if count == 0:
        count = sum(int(child.get("source_count", 0)) for child in children)
    family = str(children[0].get("family") or language) if children else language
    return {
        "scope_id": scope_id,
        "root": norm_root,
        "language": language,
        "family": family,
        "source_count": count,
        "sources": sources,
        "sources_truncated": truncated,
    }


def subsume_interpreted_scopes(
    scopes: Sequence[Any],
    *,
    parent_roots: Collection[str] = (),
) -> tuple[list[Any], list[dict[str, Any]]]:
    """Deterministically subsume nested interpreted source-only scopes per language.

    Preserves non-mapping entries, distinct top-level roots without a shared parent root,
    and distinct languages while collapsing nested child scopes (and sibling child scopes
    beneath a shared non-root ancestor or established parent root) into one deterministic
    parent scope per language.
    """
    raw_list = list(scopes)
    passthrough: list[tuple[int, Any]] = []
    by_language: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for idx, item in enumerate(raw_list):
        if (
            isinstance(item, Mapping)
            and isinstance(item.get("root"), str)
            and isinstance(item.get("language"), str)
            and str(item["language"]).lower() in _INTERPRETED_SCOPE_LANGUAGES
        ):
            copied = copy.deepcopy(dict(item))
            copied["root"] = _norm_scope_root(copied["root"])
            lang = str(copied["language"])
            if not isinstance(copied.get("scope_id"), str) or not copied["scope_id"]:
                copied["scope_id"] = (
                    "source-scope-"
                    + hashlib.sha256(f"{copied['root']}\0{lang}".encode()).hexdigest()[:20]
                )
            by_language[lang].append(copied)
        else:
            passthrough.append((idx, copy.deepcopy(dict(item)) if isinstance(item, Mapping) else item))

    if not by_language:
        return [val for _, val in passthrough], []

    established_parents = {_norm_scope_root(r) for r in parent_roots}
    kept_scopes: list[dict[str, Any]] = []
    subsumed_records: list[dict[str, Any]] = []

    for language in sorted(by_language):
        candidates = sorted(
            by_language[language],
            key=lambda s: (*_scope_depth_key(str(s["root"])), str(s["scope_id"])),
        )
        if len(candidates) == 1:
            kept_scopes.append(candidates[0])
            continue

        # Pass 1: Direct ancestor scope subsumes nested child scopes of the same language.
        pass1_active: list[dict[str, Any]] = []
        for cand in candidates:
            c_root = str(cand["root"])
            c_id = str(cand["scope_id"])
            ancestor = next(
                (p for p in pass1_active if str(p["root"]) == c_root or _under(c_root, str(p["root"]))),
                None,
            )
            if ancestor is not None:
                p_root = str(ancestor["root"])
                p_id = str(ancestor["scope_id"])
                merged_srcs, merged_cnt, merged_trunc = _merge_scope_sources(
                    ancestor.get("sources", ()),
                    cand.get("sources", ()),
                    truncated_flags=(
                        bool(ancestor.get("sources_truncated")),
                        bool(cand.get("sources_truncated")),
                    ),
                )
                if merged_cnt == 0:
                    merged_cnt = int(ancestor.get("source_count", 0)) + int(cand.get("source_count", 0))
                ancestor["sources"] = merged_srcs
                ancestor["source_count"] = merged_cnt
                ancestor["sources_truncated"] = merged_trunc
                subsumed_records.append({
                    "scope_id": c_id,
                    "root": c_root,
                    "language": language,
                    "subsumed_by": p_id,
                    "parent_root": p_root,
                    "provenance": "deterministic-interpreted-subsumption",
                    "via": "ancestor_scope_root",
                    "note": (
                        f"Subsumed nested {language} source scope '{c_id}' at '{c_root}' "
                        f"into parent {language} source scope '{p_id}' at '{p_root}'."
                    ),
                })
            else:
                pass1_active.append(cand)

        # Pass 2: Collapse sibling child scopes sharing a non-root LCA (e.g. svc/api + svc/tests -> svc).
        by_top_seg: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for item in pass1_active:
            seg = str(item["root"]).split("/", 1)[0]
            by_top_seg[seg].append(item)
        pass2_active: list[dict[str, Any]] = []
        for seg in sorted(by_top_seg):
            group = by_top_seg[seg]
            if seg != "." and len(group) >= 2:
                lca = _common_ancestor_root([str(g["root"]) for g in group])
                if lca != ".":
                    merged_parent = _synthesized_source_scope(lca, language, group)
                    p_id = str(merged_parent["scope_id"])
                    for child in group:
                        c_root = str(child["root"])
                        c_id = str(child["scope_id"])
                        if c_root == lca and c_id == p_id:
                            continue
                        subsumed_records.append({
                            "scope_id": c_id,
                            "root": c_root,
                            "language": language,
                            "subsumed_by": p_id,
                            "parent_root": lca,
                            "provenance": "deterministic-interpreted-subsumption",
                            "via": "common_ancestor_directory",
                            "note": (
                                f"Subsumed nested {language} source scope '{c_id}' at '{c_root}' "
                                f"into common parent {language} source scope '{p_id}' at '{lca}'."
                            ),
                        })
                    pass2_active.append(merged_parent)
                    continue
            pass2_active.extend(group)

        # Pass 3: Collapse multiple scopes beneath an established parent root (e.g. '.' in 2026-12-17-0002).
        if len(pass2_active) >= 2:
            lca = _common_ancestor_root([str(g["root"]) for g in pass2_active])
            if lca != "." or lca in established_parents:
                merged_parent = _synthesized_source_scope(lca, language, pass2_active)
                p_id = str(merged_parent["scope_id"])
                via = "parent_repository_root" if lca == "." else "common_ancestor_directory"
                for child in pass2_active:
                    c_root = str(child["root"])
                    c_id = str(child["scope_id"])
                    if c_root == lca and c_id == p_id:
                        continue
                    subsumed_records.append({
                        "scope_id": c_id,
                        "root": c_root,
                        "language": language,
                        "subsumed_by": p_id,
                        "parent_root": lca,
                        "provenance": "deterministic-interpreted-subsumption",
                        "via": via,
                        "note": (
                            f"Subsumed nested {language} source scope '{c_id}' at '{c_root}' "
                            f"into parent {language} source scope '{p_id}' at '{lca}'."
                        ),
                    })
                pass2_active = [merged_parent]

        kept_scopes.extend(pass2_active)

    kept_scopes.sort(key=lambda s: (str(s["root"]), str(s["language"]), str(s["scope_id"])))
    subsumed_records.sort(key=lambda r: (str(r["language"]), str(r["root"]), str(r["scope_id"])))
    if not passthrough:
        return kept_scopes, subsumed_records
    return [*kept_scopes, *(val for _, val in passthrough)], subsumed_records


_partition_interpreted_scopes = subsume_interpreted_scopes


def _component_paths(files: tuple[Mapping[str, Any], ...], components: tuple[Mapping[str, Any], ...]) -> dict[str, list[str]]:
    result: dict[str, list[str]] = {str(item["component_id"]): [] for item in components}
    for item in files:
        path = str(item["path"])
        decision = resolve_ownership(path, components)
        for component_id in decision.component_ids:
            result[component_id].append(path)
    return result


def _json_size(value: Any) -> int:
    return len(canonical_json(value)) - 1


def _build_point_outline(point: Mapping[str, Any]) -> dict[str, Any]:
    """Replace every nested list or object by its length; names, kinds and conditions stay."""
    return {(f"{key}_count" if isinstance(item, (list, dict)) else key):
            (len(item) if isinstance(item, (list, dict)) else item) for key, item in point.items()}


def _reduced_build_unit(unit: Mapping[str, Any], steps: Sequence[tuple[str, int]]) -> dict[str, Any]:
    """Return a copy of one summary unit without the detail ``steps`` name, and count that detail."""
    value = dict(unit)
    if not steps:
        return value
    detail = Counter(kind for kind, _ in steps)
    if detail["embedded_build_units"] or detail["documents"]:
        package = value["descriptor_package"] = dict(unit["descriptor_package"])
        if detail["embedded_build_units"]:
            del package["build_unit"]
        if removed := {index for kind, index in steps if kind == "documents"}:
            documents = package["documents"]
            package["documents"] = [item for index, item in enumerate(documents) if index not in removed]
            detail["document_bytes"] = sum(len(str(documents[index].get("content", "")).encode())
                                           for index in removed)
    if detail.pop("build_points", 0):
        value["build_points"] = []
        detail["build_points"] = len(unit["build_points"])
        del detail["build_point_details"]
    elif detail["build_point_details"]:
        value["build_points"] = [_build_point_outline(point) for point in unit["build_points"]]
        detail["build_point_details"] = len(unit["build_points"])
    value["detail_omitted"] = {key: count for key, count in detail.items() if count}
    return value


def _build_unit_reductions(unit: Mapping[str, Any]) -> tuple[list[int], list[tuple[str, int]]]:
    """Return one unit's reduction steps and its size after each prefix of them.

    The descriptor package's embedded copy of the unit goes first because it repeats the unit. Then
    the largest item goes first: one descriptor document, or the nested lists of all build points.
    The outlined build points themselves go last.
    """
    package = unit.get("descriptor_package")
    package = package if isinstance(package, Mapping) else {}
    documents = package.get("documents") or []
    points = unit.get("build_points") or []
    size = _json_size(unit)
    candidates = [(_json_size(item), "documents", index) for index, item in enumerate(documents)]
    outlined = [_build_point_outline(point) for point in points]
    if points and (saved := _json_size(points) - _json_size(outlined)) > 0:
        candidates.append((saved, "build_point_details", 0))
    candidates.sort(key=lambda item: (-item[0], item[1], item[2]))
    steps, saved_bytes = [], []
    if package.get("build_unit") is not None:
        steps.append(("embedded_build_units", 0))
        saved_bytes.append(_json_size(package["build_unit"]) + len('"build_unit":,'))
    steps.extend((kind, index) for _, kind, index in candidates)
    saved_bytes.extend(saved for saved, _, _ in candidates)
    if points:
        steps.append(("build_points", 0))
        saved_bytes.append(_json_size(outlined) - 2)
    # A separator per removed document and the exact count record are ignored here; the record is
    # bounded by this reserve, so every size is an upper bound.
    record = len(canonical_json({"detail_omitted": {
        "embedded_build_units": 1, "documents": len(documents), "document_bytes": size,
        "build_point_details": len(points), "build_points": len(points)}})) if steps else 0
    sizes = [size]
    for saved in saved_bytes:
        size -= saved
        sizes.append(size + record)
    return sizes, steps


def _reduce_build_unit_detail(summary: dict[str, Any], max_bytes: int) -> None:
    """Shed bulky unit detail under one common per-unit ceiling, so small units stay whole."""
    units = summary["build_units"]
    plans = [_build_unit_reductions(unit) for unit in units]
    if not any(len(sizes) > 1 for sizes, _ in plans):
        return

    def levels(ceiling: int) -> list[int]:
        return [next((level for level, size in enumerate(sizes) if size <= ceiling),
                     min(range(len(sizes)), key=sizes.__getitem__)) for sizes, _ in plans]

    def total(chosen: Sequence[int]) -> int:
        return sum(sizes[level] for (sizes, _), level in zip(plans, chosen))

    def omitted(reduced: Sequence[Mapping[str, Any]]) -> dict[str, int]:
        counts = Counter({"build_units": sum("detail_omitted" in unit for unit in reduced)})
        for unit in reduced:
            counts.update(unit.get("detail_omitted", {}))
        return dict(counts)

    # Reserve the widest counts, so the chosen ceiling never needs a second pass.
    widest = {key: 10 ** 12 for key in ("build_units", "embedded_build_units", "documents",
                                        "document_bytes", "build_point_details", "build_points")}
    fixed = _json_size({**summary, "build_units": [], "bounds": {
        **summary["bounds"], "truncated": False, "actual_bytes": max_bytes,
        "build_unit_detail_omitted": widest}}) + 1 + max(0, len(units) - 1)
    ceilings = sorted({size for sizes, _ in plans for size in sizes})
    low, high = 0, len(ceilings) - 1
    while low < high:
        middle = (low + high + 1) // 2
        if fixed + total(levels(ceilings[middle])) <= max_bytes:
            low = middle
        else:
            high = middle - 1
    reduced = [_reduced_build_unit(unit, steps[:level])
               for unit, level, (_, steps) in zip(units, levels(ceilings[low]), plans)]
    if counts := omitted(reduced):
        summary["build_units"] = reduced
        summary["bounds"].update(truncated=True, build_unit_detail_omitted=counts)


def summarize_catalog(catalog: Mapping[str, Any], *, max_items: int, max_bytes: int,
                      sample_per_prefix: int) -> dict[str, Any]:
    files = tuple(sorted(catalog["files"], key=lambda item: str(item["path"])))
    components = tuple(sorted(catalog["components"], key=lambda item: str(item["component_id"])))
    grouped: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for item in files:
        prefix = str(item["path"]).split("/", 1)[0]
        grouped[prefix].append(item)
    prefixes = []
    emitted = 0
    truncated = False
    for prefix in sorted(grouped):
        values = grouped[prefix]
        samples = []
        for item in values:
            if len(samples) >= sample_per_prefix or emitted >= max_items:
                truncated = True
                break
            samples.append({"path": item["path"], "sha256": item["sha256"],
                            "language": item.get("language"), "size_bytes": item["size_bytes"]})
            emitted += 1
        prefixes.append({"prefix": prefix, "file_count": len(values), "sample": samples})
    languages = Counter(str(item.get("language") or "Other") for item in files)
    component_paths = _component_paths(files, components)
    active_build_units, subsumed_build_units = _partition_cmake_units(
        catalog.get("build_units", ()), files
    )
    summary_parent_roots = {
        *(str(u.get("root") or ".") for u in active_build_units if isinstance(u, Mapping)),
        *(str(p.get("root") or ".") for p in catalog.get("projects", ()) if isinstance(p, Mapping)),
        *((".",) if any("/" not in str(item.get("path", "")) for item in files) else ()),
    }
    _, subsumed_source_scopes = _partition_interpreted_scopes(
        catalog.get("source_only_scopes", ()), parent_roots=summary_parent_roots
    )
    summary = {
        "schema": SUMMARY_SCHEMA,
        "source_fingerprint": catalog["source_fingerprint"],
        "catalog_handoff_sha256": catalog["catalog_handoff_sha256"],
        "bounds": {"max_items": max_items, "max_bytes": max_bytes,
                   "sample_per_prefix": sample_per_prefix, "items_emitted": emitted,
                   "actual_bytes": 0, "truncated": truncated},
        "file_count": len(files),
        "language_counts": [{"language": name, "file_count": languages[name]} for name in sorted(languages)],
        "prefixes": prefixes,
        "components": [{"component_id": item["component_id"], "root": item["root"],
                        "manifest": item.get("manifest"),
                        "cataloged_file_count": len(component_paths[str(item["component_id"])])}
                       for item in components],
        "recognized_build_files": list(catalog["build_files"]),
        "compile_databases": list(catalog["compile_databases"]),
        "accepted_artifacts": list(catalog.get("accepted_artifacts", ())),
        "build_units": copy.deepcopy(active_build_units),
        "catalog_gaps": list(catalog.get("gaps", ())),
        **({"subsumed_build_units": subsumed_build_units} if subsumed_build_units else {}),
        **({"subsumed_source_only_scopes": subsumed_source_scopes} if subsumed_source_scopes else {}),
    }
    summary["summary_sha256"] = "0" * 64
    bounds = summary["bounds"]
    omitted: dict[str, int] = {}

    def item_count() -> int:
        return (len(summary["language_counts"]) + len(summary["prefixes"]) +
                sum(len(item["sample"]) for item in summary["prefixes"]) +
                len(summary["components"]) + len(summary["recognized_build_files"]) +
                len(summary["compile_databases"]) + len(summary["accepted_artifacts"]) +
                len(summary["build_units"]) + len(summary["catalog_gaps"]))

    def trim_illustrations(*, items: int = 0, size: int = 0) -> bool:
        """Drop whole illustrative records until the named excess is gone; count each one."""
        removed_items = removed_bytes = 0
        for name, records in (
                *((key, summary[key]) for key in ("catalog_gaps", "accepted_artifacts",
                                                  "recognized_build_files", "compile_databases", "components")),
                *(("prefix_samples", prefix["sample"]) for prefix in reversed(summary["prefixes"])),
                ("prefixes", summary["prefixes"]), ("language_counts", summary["language_counts"])):
            while records and (removed_items < items or removed_bytes < size):
                record = records.pop()
                removed_items += 1
                removed_bytes += _json_size(record) + bool(records) if size else 0
                omitted[name] = omitted.get(name, 0) + 1
        if removed_items:
            bounds.update(truncated=True, omitted_records=omitted)
        return removed_items >= items and removed_bytes >= size

    def settle_bytes() -> int:
        bounds.update(items_emitted=item_count(), actual_bytes=0)
        while bounds["actual_bytes"] != (actual := len(canonical_json(summary))):
            bounds["actual_bytes"] = actual
        return bounds["actual_bytes"]

    if not trim_illustrations(items=item_count() - max_items):
        raise ValueError("summary item budget is too small for accepted build-unit identities")
    if (actual := settle_bytes()) > max_bytes:
        # The accepted catalog retains every shed detail, so it goes before any identity record.
        _reduce_build_unit_detail(summary, max_bytes)
        while (actual := settle_bytes()) > max_bytes:
            if not trim_illustrations(size=actual - max_bytes):
                if settle_bytes() > max_bytes:
                    raise ValueError("summary byte budget is too small for required identity metadata")
    hash_payload = dict(summary)
    hash_payload.pop("summary_sha256")
    summary["summary_sha256"] = hashlib.sha256(canonical_json(hash_payload)).hexdigest()
    return summary


def ambiguity_reasons(summary: Mapping[str, Any], *, windows_msvc: bool = False) -> list[str]:
    reasons: list[str] = []
    roots = [str(item["root"]) for item in summary["components"]]
    duplicates = sorted(root for root, count in Counter(roots).items() if count > 1)
    if duplicates:
        reasons.append(f"multiple catalog components share build roots: {', '.join(duplicates[:8])}")
    languages = [item for item in summary["language_counts"] if item["language"] != "Other"]
    if len(languages) >= 4 and len(summary["components"]) > 1:
        reasons.append("mixed-language multi-component ownership may require contextual refinement")
    if any(str(gap).find("generated") >= 0 or str(gap).find("vendor") >= 0 for gap in summary["catalog_gaps"]):
        reasons.append("generated or vendored ownership is incomplete in the accepted catalog")
    if any(item.get("build_system") != "unity" and not (
            windows_msvc and item.get("family") == "native" and item.get("build_system") == "msbuild")
           for item in summary.get("build_units", ())):
        reasons.append("buildable units require inference-derived build recipes")
    return reasons


def _scanner_scope(tool_id: str, files: tuple[Mapping[str, Any], ...], artifacts: tuple[Mapping[str, Any], ...]) -> tuple[str, ...]:
    """Deterministic scanner scope from the single declared tool input support table.

    Planning and execution read the same declarations (appsec_review.tool_inputs), so a planned
    input is always one the tool can parse; anything else is never placed in a scanner scope.
    """
    if tool_id not in SCANNERS:
        return ()
    if tool_id in {"tool-spotbugs", "tool-blint"}:
        return tuple(str(item["path"]) for item in artifacts if supports_path(tool_id, str(item["path"])))
    return tuple(str(item["path"]) for item in files if supports_path(tool_id, str(item["path"])))


_CHANGELOG_KEYS = ("path", "sha256", "rank", "change_count", "lifetime_change_count", "last_change_date",
                   "fix_change_count", "security_fix_change_count", "source", "role")


def changelog_priority(history: Mapping[str, Any] | None, hashes: Mapping[str, str]) -> dict[str, Any]:
    """Project change-log file ranks, kept apart from the commit-derived ranking, onto catalog identities.

    ``role`` is ``primary`` when Git history is missing or incomplete and ``supplement`` otherwise;
    the entries are author-stated and are never merged into ``files``.
    """
    section = (history or {}).get("changelog") or {}
    files = [{**{key: item.get(key) for key in _CHANGELOG_KEYS},
              **{key: item[key] for key in ("source_id",) if key in item}}
             for item in section.get("files", ()) if hashes.get(str(item.get("path"))) == item.get("sha256")]
    return {"status": "AVAILABLE" if files else "UNAVAILABLE", "source": "changelog",
            "role": section.get("role"), "identity": section.get("identity"),
            "reason": None if files else str(section.get("reason") or "no change-log file ranking"),
            "files": files}


def _history_coverage_detail(history: Mapping[str, Any] | None) -> str | None:
    """Name the inventoried files that accepted source history does not cover, with counts."""
    if history is None or history.get("stale_reason") or not history.get("coverage"):
        return None
    return str(history["coverage"]["detail"])


def history_priority(history: Mapping[str, Any] | None, catalog: Mapping[str, Any]) -> dict[str, Any]:
    """Project accepted churn-led history ranks onto accepted catalog identities only.

    ``reason`` also qualifies an available ranking that covers only part of the target.
    """
    if history is None:
        return {"status": "UNAVAILABLE", "reason": "source history job is not in this graph",
                "handoff_sha256": None, "history_identity": None, "ranking": None, "components": [], "files": [],
                "changelog": changelog_priority(None, {})}
    if history.get("stale_reason"):
        return {"status": "UNAVAILABLE", "reason": str(history["stale_reason"]), "handoff_sha256": None,
                "history_identity": None, "ranking": None, "components": [], "files": [],
                "changelog": changelog_priority(None, {})}
    hashes = {str(item["path"]): str(item["sha256"]) for item in catalog["files"]}
    components = {str(item["component_id"]) for item in catalog["components"]}
    ranking = history.get("ranking", {})
    status = "AVAILABLE" if ranking.get("files") or ranking.get("components") else "UNAVAILABLE"
    reason = None if status == "AVAILABLE" else str(history.get("sources", {}).get("git", {}).get("reason") or
                                                    "no ranked history")
    reason = "; ".join(part for part in (reason, _history_coverage_detail(history)) if part) or None
    return {
        "status": status, "reason": reason, "handoff_sha256": history.get("handoff_sha256"),
        "history_identity": history.get("history_identity"), "ranking": ranking.get("identity"),
        "components": [{**{key: item[key] for key in ("component_id", "rank", "score", "churn_lines", "change_count")},
                        **{key: item[key] for key in ("source_id",) if key in item}}
                       for item in ranking.get("components", ()) if item.get("component_id") in components],
        "files": [{**{key: item[key] for key in ("path", "sha256", "rank", "score", "churn_lines", "change_count")},
                   **{key: item[key] for key in ("source_id", "source_path", "pinned_revision") if key in item}}
                  for item in ranking.get("files", ()) if hashes.get(str(item.get("path"))) == item.get("sha256")],
        "changelog": changelog_priority(history, hashes),
    }


def deterministic_plan(catalog: Mapping[str, Any], summary: Mapping[str, Any],
                       history: Mapping[str, Any] | None = None) -> dict[str, Any]:
    files = tuple(sorted(catalog["files"], key=lambda item: str(item["path"])))
    artifacts = tuple(catalog.get("accepted_artifacts", ()))
    hashes = {str(item["path"]): str(item["sha256"]) for item in files}
    artifact_hashes = {str(item["path"]): str(item["sha256"]) for item in artifacts}
    all_hashes = {**hashes, **artifact_hashes}
    components = tuple(sorted(catalog["components"], key=lambda item: str(item["component_id"])))
    owned = _component_paths(files, components)
    selected = []
    skipped = []
    component_scanners: dict[str, list[str]] = {str(item["component_id"]): [] for item in components}
    owned_sets = {cid: set(component_paths) for cid, component_paths in owned.items()}
    for tool_id in SCANNERS:
        scope = _scanner_scope(tool_id, files, artifacts)
        if scope:
            reason = "mandatory baseline coverage" if tool_id in MANDATORY_BASELINE else "deterministic catalog applicability"
            selected.append({"scanner_id": tool_id, "scope": [{"path": path, "sha256": all_hashes[path]} for path in scope],
                             "provenance": "deterministic", "reason": reason,
                             "expected_index_family": "observations"})
            scope_set = set(scope)
            for component_id, component_paths in owned_sets.items():
                if not scope_set.isdisjoint(component_paths):
                    component_scanners[component_id].append(tool_id)
        else:
            skipped.append({"scanner_id": tool_id, "reason": "no accepted catalog input satisfies deterministic applicability",
                            "mandatory": tool_id in MANDATORY_BASELINE})
    active_units, subsumed_units = _partition_cmake_units(catalog.get("build_units", ()), files)
    plan_parent_roots = {
        *(str(u.get("root") or ".") for u in active_units if isinstance(u, Mapping)),
        *(str(p.get("root") or ".") for p in catalog.get("projects", ()) if isinstance(p, Mapping)),
        *((".",) if any("/" not in str(item.get("path", "")) for item in files) else ()),
    }
    active_source_scopes, subsumed_source_scopes = _partition_interpreted_scopes(
        catalog.get("source_only_scopes", ()), parent_roots=plan_parent_roots
    )
    systems = [{"build_system": unit["build_system"], "root": unit["root"],
                "manifest": unit["markers"][0] if unit.get("markers") else None,
                "build_unit_id": unit["build_unit_id"],
                "provenance": unit.get("provenance", "deterministic-marker"), "confidence": "high"}
               for unit in active_units]
    compile_databases = [{"path": item["path"], "sha256": item["sha256"], "status": "cataloged"}
                         for item in catalog["compile_databases"]]
    component_values = []
    for component in components:
        cid = str(component["component_id"])
        component_values.append({
            "component_id": cid, "root": component["root"], "manifest": component.get("manifest"),
            "scope": [{"path": path, "sha256": hashes[path]} for path in owned[cid]],
            "scanner_ids": sorted(component_scanners[cid]), "provenance": "deterministic",
            "confidence": "high", "reasons": ["accepted catalog component and exact path ownership"],
            "contradictions": [], "coverage_gaps": [],
        })
    gaps = [(f"{item.get('path')}: {item.get('reason')}" if isinstance(item, Mapping) else str(item))
            for item in catalog.get("gaps", ())]
    if not systems:
        gaps.append("build topology: no recognized build system in the accepted catalog")
    if not compile_databases:
        gaps.append("build topology: no accepted compile database; compiled-unit coverage is unavailable")
    if detail := _history_coverage_detail(history):
        gaps.append(f"source history: {detail}")
    gaps.append("build topology: logical descriptor targets do not establish compiled link outputs without accepted build artifacts")
    generated = [{"path": item.get("path"), "status": "excluded", "reason": item.get("reason")}
                 for item in catalog.get("gaps", ()) if isinstance(item, Mapping) and
                 item.get("reason") == "generated_file_excluded"]
    plan = {
        "schema": PLAN_SCHEMA, "source_fingerprint": catalog["source_fingerprint"],
        "catalog_handoff_sha256": catalog["catalog_handoff_sha256"],
        "summary_sha256": summary["summary_sha256"], "provenance": "deterministic",
        "components": component_values,
        "scanner_selections": selected, "scanner_non_selections": skipped,
        "build_topology": {
            "projects": list(catalog.get("projects", ())), "build_systems": systems,
            "build_actions": [{"action": "configure-and-build", "root": item["root"],
                               "family": item["family"], "build_system": item["build_system"],
                               "build_unit_id": item["build_unit_id"],
                               "markers": list(item.get("markers", ())),
                               "descriptor_package": dict(item.get("descriptor_package", {})),
                               "project_type": item.get("project_type", "generic"),
                               "descriptor_facts": dict(item.get("descriptor_facts", {})),
                               "engine": dict(item.get("engine", {})),
                               "engine_project": dict(item.get("engine_project", {})),
                               "required_image_profile": item.get("required_image_profile", item["family"]),
                               "build_variant": dict(item.get("build_variant", dict.fromkeys(VARIANT_FIELDS))),
                               **({"capture_authority": item["capture_authority"]}
                                  if "capture_authority" in item else {}),
                               **({"parallel_with": list(item["parallel_with"])}
                                  if "parallel_with" in item else {}),
                               "recipe": None, "requires_inference": item["build_system"] != "unity",
                               "executable": False}
                              for item in active_units],
            "compile_databases": compile_databases,
            "compile_units": [{"compile_database": item["path"], "status": "cataloged-unexpanded"}
                              for item in compile_databases],
            "generated_sources": generated, "targets": list(artifacts),
            "source_only_scopes": active_source_scopes,
            **({"subsumed_source_only_scopes": subsumed_source_scopes} if subsumed_source_scopes else {}),
            "link_outputs": [item for item in artifacts if PurePosixPath(str(item["path"])).suffix.lower()
                             in {".exe", ".dll", ".so", ".dylib", ".a"}],
            "relationships": [{"kind": "component_build_root", "component_id": component["component_id"],
                               "build_root": component["root"]} for component in component_values],
        },
        "prerequisites": ["accepted target catalog", "verified immutable retrieval index set"],
        "expected_artifact_families": ["observations", "software-inventory", "configuration", "build"],
        "confidence": "high" if not gaps else "medium", "contradictions": [],
        "coverage_gaps": list(dict.fromkeys(gaps)), "model": {"status": "NOT_NEEDED", "proposal_sha256": None},
        "history_priority": history_priority(history, catalog),
    }
    if subsumed_units:
        _sync_topology_cmake_subsumption(plan["build_topology"], subsumed_units)
    _publish_build_graph(plan)
    return plan


def _publish_build_graph(plan: dict[str, Any]) -> None:
    topology = plan["build_topology"]
    actions = topology.get("build_actions", ())
    if sum(1 for a in actions if isinstance(a, Mapping) and a.get("build_system") == "cmake") >= 2:
        recipe_ids = {
            str(a["build_unit_id"]) for a in actions
            if isinstance(a, Mapping) and isinstance(a.get("build_unit_id"), str) and a.get("recipe") is not None
        }
        null_ids = {
            str(a["build_unit_id"]) for a in actions
            if isinstance(a, Mapping) and isinstance(a.get("build_unit_id"), str) and a.get("recipe") is None
        }
        _, extra_subsumed = _partition_cmake_units(
            actions,
            extra_documents=plan.get("planning_evidence", ()),
            abstained_ids=null_ids,
            recipe_ids=recipe_ids,
        )
        if extra_subsumed:
            _sync_topology_cmake_subsumption(
                topology, extra_subsumed,
                dropped_recipe_ids=(recipe_ids & {str(r["build_unit_id"]) for r in extra_subsumed}),
            )
    environment = plan.get("build_environment")
    graph, bundle, refinement = compile_planning_topology(
        topology["build_actions"], source_fingerprint=plan["source_fingerprint"],
        component_relationships=topology["relationships"], environment=environment)
    topology["executable_graph"] = graph
    topology["evidence_bundle"] = bundle
    topology["planning_refinement"] = refinement
    plan["coverage_gaps"] = list(dict.fromkeys([
        *(gap for gap in plan["coverage_gaps"] if not gap.startswith("executable build graph: ")),
        *(f"executable build graph: {gap['code']}: {gap['reason']}" for gap in graph["coverage_gaps"]),
    ]))


@lru_cache(maxsize=1)
def _proposal_validator():
    from jsonschema import Draft202012Validator
    from referencing import Registry, Resource
    from urllib.parse import urljoin
    from appsec_review.application_paths import application_root

    root = application_root("docs/schemas/target-analysis-proposal.schema.json") / "docs" / "schemas"
    proposal = json.loads((root / "target-analysis-proposal.schema.json").read_bytes())
    recipe = json.loads((root / "build-recipe.schema.json").read_bytes())
    registry = Registry().with_resources([
        (urljoin(proposal["$id"], "build-recipe.schema.json"), Resource.from_contents(recipe)),
        (recipe["$id"], Resource.from_contents(recipe)),
    ])
    return Draft202012Validator(proposal, registry=registry)


def _proposal_type_errors(proposal) -> list[str]:
    """Check nested JSON shapes before descriptor-backed normalization or membership tests."""
    errors = []
    for error in _proposal_validator().iter_errors(proposal):
        # Semantic and cardinality checks still follow normalization: e.g. accepted Node
        # descriptors can replace empty/restore-only build commands with the actual build.
        if len(error.path) >= 3 and (error.validator == "type" or
                error.validator == "enum" and not isinstance(error.instance, str)):
            path = ".".join(map(str, error.path))[:256]
            errors.append(f"{path}: invalid nested JSON type")
            if len(errors) == 20:
                break
    return errors


def validate_proposal(proposal: Mapping[str, Any], *, catalog: Mapping[str, Any],
                      allowed_components: Collection[str] | None = None,
                      allowed_paths: Collection[str] | None = None,
                      allowed_scanners: Collection[str] | None = None,
                      allowed_build_systems: Collection[str] | None = None,
                      proposal_bounds: ProposalBoundsSettings | None = None) -> list[str]:
    bounds = proposal_bounds if proposal_bounds is not None else ProposalBoundsSettings()
    errors: list[str] = []
    if (not isinstance(proposal, Mapping) or
            set(proposal) != {"schema", "action", "component_proposals", "build_recipes", "hints", "abstentions"}
            or proposal.get("schema") != PROPOSAL_SCHEMA or proposal.get("action") != "final"):
        return ["proposal must be a closed proposal/3 final response"]
    if errors := _proposal_type_errors(proposal):
        return errors
    graph = compile_build_topology(catalog.get("build_units", ()),
                                   source_fingerprint=catalog["source_fingerprint"])
    fact_ids = {fact["fact_id"] for fact in graph["facts"]}
    hints = proposal.get("hints")
    if (not isinstance(hints, list) or len(hints) > bounds.max_proposals
            or any(not isinstance(item, str) or item not in fact_ids for item in hints)):
        errors.append("hints must resolve deterministic whole-bundle fact identities")
    abstentions = proposal.get("abstentions")
    unit_ids = {item["build_unit_id"] for item in catalog.get("build_units", ())}
    abstained = set()
    if not isinstance(abstentions, list) or len(abstentions) > bounds.max_proposals:
        errors.append("abstentions must be bounded")
    else:
        for item in abstentions:
            if (not isinstance(item, Mapping) or set(item) != {"build_unit_id", "reason"}
                    or not isinstance(item["build_unit_id"], str)
                    or item["build_unit_id"] not in unit_ids or item["build_unit_id"] in abstained
                    or not isinstance(item["reason"], str) or not item["reason"].strip()
                    or len(item["reason"].encode()) > bounds.max_reason_bytes):
                errors.append("abstention must name one accepted unit and a bounded reason")
            else:
                abstained.add(item["build_unit_id"])
    values = proposal.get("component_proposals")
    if not isinstance(values, list) or len(values) > bounds.max_proposals:
        return ["component_proposals must be a bounded list"]
    components = {str(item["component_id"]): item for item in catalog["components"]}
    paths = {str(item["path"]) for item in catalog["files"]}
    component_boundary = set(allowed_components) if allowed_components is not None else set(components)
    path_boundary = set(allowed_paths) if allowed_paths is not None else paths
    scanner_boundary = set(allowed_scanners) if allowed_scanners is not None else set(SCANNERS)
    system_boundary = set(allowed_build_systems) if allowed_build_systems is not None else set(BUILD_SYSTEMS)
    files = tuple(catalog["files"])
    artifacts = tuple(catalog.get("accepted_artifacts", ()))
    owned_paths = _component_paths(files, tuple(components.values()))
    unit_owners = {}
    component_systems = defaultdict(set)
    for node in graph["nodes"]:
        ownership = resolve_ownership(node["root"], components.values())
        if ownership.status == "owned":
            owner = ownership.component_ids[0]
            unit_owners[node["build_unit_id"]] = owner
            component_systems[owner].add(node["build_system"])
    derived_dependencies = {(unit_owners[edge["consumer_build_unit_id"]],
                             unit_owners[edge["producer_build_unit_id"]])
                            for edge in graph["edges"]
                            if edge["consumer_build_unit_id"] in unit_owners
                            and edge["producer_build_unit_id"] in unit_owners}
    seen_components: set[str] = set()
    edges: dict[str, set[str]] = {}
    for index, item in enumerate(values):
        where = f"component_proposals[{index}]"
        required = {"component_id", "scanner_ids", "build_systems", "scope_paths", "dependencies", "reason"}
        if not isinstance(item, Mapping) or set(item) != required:
            errors.append(f"{where}: unsupported or missing fields")
            continue
        raw_component_id = item["component_id"]
        if (not isinstance(raw_component_id, str)
                or raw_component_id not in components
                or raw_component_id not in component_boundary):
            errors.append(f"{where}: component is not an accepted bounded catalog identity")
            component_id = ""
        else:
            component_id = raw_component_id
            if component_id in seen_components:
                errors.append(f"{where}: component proposal is duplicated")
            seen_components.add(component_id)
        scanners = item["scanner_ids"]
        systems = item["build_systems"]
        scope = item["scope_paths"]
        dependencies = item["dependencies"]
        if (not isinstance(scanners, list) or len(scanners) > min(20, len(SCANNERS)) or
                any(not isinstance(value, str) or value not in SCANNERS or value not in scanner_boundary
                    for value in scanners) or
                len(scanners) != len(set(scanners))):
            errors.append(f"{where}: scanner selection is not allowlisted")
        if (not isinstance(systems, list) or len(systems) > min(24, len(BUILD_SYSTEMS)) or
                any(not isinstance(value, str) or value not in BUILD_SYSTEMS or value not in system_boundary
                    for value in systems) or
                len(systems) != len(set(systems))):
            errors.append(f"{where}: build system is not allowlisted")
        elif not set(systems) <= component_systems[component_id]:
            errors.append(f"{where}: build system is not derived from accepted component build units")
        scope_valid = (isinstance(scope, list) and len(scope) <= min(bounds.max_scope_files, len(paths)) and
                       all(isinstance(value, str) and len(value) <= 512 and value in paths and value in path_boundary and
                           value in owned_paths.get(component_id, ()) for value in scope) and
                       len(scope) == len(set(scope)))
        if not scope_valid:
            errors.append(f"{where}: scope is not an accepted bounded path beneath the component")
        elif isinstance(scanners, list):
            for scanner in scanners:
                if scanner in SCANNERS and (not scope or not set(scope) <= set(_scanner_scope(scanner, files, artifacts))):
                    errors.append(f"{where}: scope violates deterministic safety rules for {scanner}")
        dependencies_valid = (isinstance(dependencies, list) and len(dependencies) <= bounds.max_dependencies and
                              all(isinstance(value, str) and value in components for value in dependencies) and
                              len(dependencies) == len(set(dependencies)) and component_id not in dependencies)
        if not dependencies_valid:
            errors.append(f"{where}: dependency is not an accepted component identity")
        else:
            edges[component_id] = set(dependencies)
            if any(dependency not in component_boundary for dependency in dependencies):
                errors.append(f"{where}: dependency is outside the bounded component request")
            if any((component_id, dependency) not in derived_dependencies for dependency in dependencies):
                errors.append(f"{where}: dependency is not derived from deterministic source relationships")
        reason = item["reason"]
        if not isinstance(reason, str) or not reason.strip() or len(reason.encode("utf-8")) > bounds.max_reason_bytes:
            errors.append(f"{where}: reason is missing or exceeds the bound")
    def cyclic(node: str, visiting: set[str], visited: set[str]) -> bool:
        if node in visiting:
            return True
        if node in visited:
            return False
        visiting.add(node)
        found = any(cyclic(child, visiting, visited) for child in edges.get(node, ()))
        visiting.remove(node)
        visited.add(node)
        return found
    visited: set[str] = set()
    if any(cyclic(node, set(), visited) for node in edges):
        errors.append("component proposal dependencies contain a cycle")
    recipes = proposal.get("build_recipes")
    units = index_nodes_by_id(catalog.get("build_units", ()))
    if not isinstance(recipes, list) or len(recipes) > bounds.max_proposals:
        errors.append("build_recipes must be a bounded list")
    else:
        seen_recipes: set[str] = set()
        for index, recipe in enumerate(recipes):
            if not isinstance(recipe, Mapping):
                errors.append(f"build_recipes[{index}] must be an object")
                continue
            raw_unit_id = recipe.get("build_unit_id")
            if not isinstance(raw_unit_id, str) or raw_unit_id not in units:
                errors.append(f"build_recipes[{index}] does not reference an accepted build unit")
                continue
            unit_id = raw_unit_id
            if unit_id in seen_recipes:
                errors.append(f"build_recipes[{index}] duplicates a build unit")
            seen_recipes.add(unit_id)
            errors.extend(f"build_recipes[{index}]: {error}" for error in validate_build_recipe(recipe, units[unit_id]))
        if seen_recipes & abstained:
            errors.append("unit cannot have both a recipe and an abstention")
        active_units, _ = _partition_cmake_units(
            catalog.get("build_units", ()), catalog.get("files", ()),
            abstained_ids=abstained, recipe_ids=seen_recipes,
        )
        required_unit_ids = {str(item["build_unit_id"]) for item in active_units}
        missing = sorted(required_unit_ids - seen_recipes - abstained)
        if missing:
            errors.append("build_recipes omitted accepted build units: " + ", ".join(missing[:8]))
    return errors


def merge_proposal(plan: Mapping[str, Any], proposal: Mapping[str, Any], catalog: Mapping[str, Any],
                   *, proposal_bounds: ProposalBoundsSettings | None = None) -> dict[str, Any]:
    if proposal.get("component_proposals") != []:
        errors = validate_proposal(proposal, catalog=catalog, proposal_bounds=proposal_bounds)
        if errors:
            raise ValueError("invalid bounded component proposal: " + "; ".join(errors))
    result = copy.deepcopy(dict(plan))
    path_hashes = {str(item["path"]): str(item["sha256"]) for item in catalog["files"]}
    components = {item["component_id"]: item for item in result["components"]}
    selected = {item["scanner_id"]: item for item in result["scanner_selections"]}
    for item in proposal["component_proposals"]:
        component = components[item["component_id"]]
        component["scanner_ids"] = sorted(set(component["scanner_ids"]) | set(item["scanner_ids"]))
        component["provenance"] = "model-assisted"
        for scanner_id in item["scanner_ids"]:
            scopes = set(item["scope_paths"])
            if scanner_id in selected:
                scopes.update(value["path"] for value in selected[scanner_id]["scope"])
            selected[scanner_id] = {"scanner_id": scanner_id,
                "scope": [{"path": path, "sha256": path_hashes[path]} for path in sorted(scopes)],
                "provenance": "model-assisted", "reason": str(item["reason"]),
                "expected_index_family": "observations"}
        for dependency in item["dependencies"]:
            relation = {"kind": "depends_on", "component_id": item["component_id"], "dependency_component_id": dependency}
            if relation not in result["build_topology"]["relationships"]:
                result["build_topology"]["relationships"].append(relation)
    recipes = index_nodes_by_id(proposal["build_recipes"])
    abstained_ids = {
        str(item["build_unit_id"]) for item in proposal.get("abstentions", ())
        if isinstance(item, Mapping) and isinstance(item.get("build_unit_id"), str)
    }
    catalog_units = index_nodes_by_id(catalog.get("build_units", ()))
    active_cat_units, subsumed_cat = _partition_cmake_units(
        catalog.get("build_units", ()), catalog.get("files", ()),
        extra_documents=result.get("planning_evidence", ()),
        abstained_ids=abstained_ids, recipe_ids=set(recipes),
        catalog_units_by_id=catalog_units,
    )
    existing_action_ids = {str(a.get("build_unit_id", "")) for a in result["build_topology"]["build_actions"]}
    default_variant = dict.fromkeys(VARIANT_FIELDS)
    for item in active_cat_units:
        uid = str(item["build_unit_id"])
        if uid not in existing_action_ids:
            result["build_topology"]["build_actions"].append({
                "action": "configure-and-build", "root": item["root"],
                "family": item["family"], "build_system": item["build_system"],
                "build_unit_id": uid,
                "markers": list(item.get("markers", ())),
                "descriptor_package": dict(item.get("descriptor_package", {})),
                "project_type": item.get("project_type", "generic"),
                "descriptor_facts": dict(item.get("descriptor_facts", {})),
                "engine": dict(item.get("engine", {})),
                "engine_project": dict(item.get("engine_project", {})),
                "required_image_profile": item.get("required_image_profile", item["family"]),
                "build_variant": dict(item.get("build_variant", default_variant)),
                **({"capture_authority": item["capture_authority"]} if "capture_authority" in item else {}),
                **({"parallel_with": list(item["parallel_with"])} if "parallel_with" in item else {}),
                "recipe": None, "requires_inference": item["build_system"] != "unity",
                "executable": False,
            })
            result["build_topology"]["build_systems"].append({
                "build_system": item["build_system"], "root": item["root"],
                "manifest": item["markers"][0] if item.get("markers") else None,
                "build_unit_id": uid,
                "provenance": item.get("provenance", "deterministic-marker"), "confidence": "high",
            })
    if subsumed_cat:
        result["build_topology"].pop("subsumed_build_units", None)
        _sync_topology_cmake_subsumption(
            result["build_topology"], subsumed_cat,
            dropped_recipe_ids=(set(recipes) & {str(r["build_unit_id"]) for r in subsumed_cat}),
        )
    else:
        result["build_topology"].pop("subsumed_build_units", None)
    for action in result["build_topology"]["build_actions"]:
        recipe = recipes.get(action.get("build_unit_id"))
        if recipe is not None:
            action["recipe"] = recipe
            action["requires_inference"] = False
    result["scanner_selections"] = [selected[key] for key in sorted(selected)]
    chosen = set(selected)
    result["scanner_non_selections"] = [item for item in result["scanner_non_selections"] if item["scanner_id"] not in chosen]
    result["provenance"] = "model-assisted"
    result["model"] = {"status": "ACCEPTED", "proposal_sha256": hashlib.sha256(canonical_json(proposal)).hexdigest()}
    _publish_build_graph(result)
    return result


def evidence_catalog(catalog, documents):
    """Augment only exact accepted inventory identities; ownership still comes from source rules."""
    documents = tuple(documents)
    if not documents:
        return catalog
    result = copy.deepcopy(dict(catalog))
    inventory = {item["path"]: item["sha256"] for item in catalog["files"]}
    captured = {}
    for document in documents:
        if (set(document) != {"path", "sha256", "content"}
                or inventory.get(document["path"]) != document["sha256"]
                or not isinstance(document["content"], str)
                or hashlib.sha256(document["content"].encode()).hexdigest() != document["sha256"]):
            raise ValueError("planning evidence does not resolve accepted source bytes")
        if document["path"] in captured and captured[document["path"]] != document:
            raise ValueError("conflicting planning evidence")
        captured[document["path"]] = document
    for unit in result.get("build_units", ()):
        package = unit.setdefault("descriptor_package", {})
        existing = {item["path"]: item for item in package.get("documents", ())}
        for path, document in captured.items():
            if _under(path, unit["root"]) or path in existing:
                if path in existing and existing[path] != document:
                    raise ValueError("planning evidence changed captured descriptor bytes")
                existing[path] = copy.deepcopy(document)
        package["documents"] = [existing[path] for path in sorted(existing)]
    return result


def model_safe(value):
    from appsec_review.jobs.job_build_environment_analysis.job import redact, SECRET
    if isinstance(value, Mapping):
        return {key: "[REDACTED]" if SECRET.search(str(key)) else model_safe(item)
                for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [model_safe(item) for item in value]
    return redact(value) if isinstance(value, str) else value


def prepare_feedback_request(request):
    """Return the sanitized request and the exact bytes used for feedback admission."""
    from dataclasses import asdict, replace
    current = replace(request, summary=model_safe(request.summary),
                      prior_response=model_safe(request.prior_response),
                      repair_errors=tuple(model_safe(request.repair_errors)))
    return current, canonical_json(asdict(current))


def _fit_feedback_remediation_request(request, req_byte_cap: int):
    """Ensure attached `prior_response` on a remediation turn does not overflow `req_byte_cap`."""
    from dataclasses import replace
    from appsec_review.inference.response_remediation import _bound_previous_response

    sanitized, encoded = prepare_feedback_request(request)
    if len(encoded) <= req_byte_cap or sanitized.prior_response is None:
        return sanitized
    without_prev = replace(sanitized, prior_response=None)
    _, without_bytes = prepare_feedback_request(without_prev)
    if len(without_bytes) > req_byte_cap:
        return without_prev
    raw_prev = sanitized.prior_response
    low, high = 64, len(raw_prev)
    best = without_prev
    while low <= high:
        mid = (low + high) // 2
        candidate = replace(sanitized, prior_response=_bound_previous_response(raw_prev, max_chars=mid))
        _, cand_bytes = prepare_feedback_request(candidate)
        if len(cand_bytes) <= req_byte_cap:
            best = candidate
            low = mid + 1
        else:
            high = mid - 1
    return best


_PROMPT_SHRINK_ATTEMPTS = 3


def _fit_feedback_summary(request, max_bytes: int, inventory: Mapping[str, Mapping[str, Any]]):
    """Return ``request`` with build-unit detail shed until its sanitized bytes fit ``max_bytes``.

    Only the model's copy shrinks. Each shed document is offered back in ``evidence_inventory``, so the
    model can still ask for it by identity. The result may exceed the bound when the unit identities
    alone do; the caller checks.
    """
    from dataclasses import replace

    def size(summary: Mapping[str, Any]) -> int:
        return len(prepare_feedback_request(replace(request, summary=summary))[1])

    original = {**request.summary, "bounds": dict(request.summary.get("bounds") or {})}
    units = list(original.get("build_units") or ())
    offered = list(original.get("evidence_inventory") or ())
    hidden = int(original.get("evidence_inventory_omitted") or 0)
    if size(request.summary) <= max_bytes or not units:
        return request

    def shed(summary_bytes: int) -> dict[str, Any]:
        summary = {**original, "build_units": units, "bounds": dict(original["bounds"])}
        _reduce_build_unit_detail(summary, summary_bytes)
        returned, reduced_units = [], []
        for before, after in zip(units, summary["build_units"]):
            earlier = before.get("detail_omitted")
            if earlier and after.get("detail_omitted") != earlier:
                counts = Counter(earlier)
                counts.update(after["detail_omitted"])
                if counts["build_points"]:
                    counts.pop("build_point_details", None)
                after = {**after, "detail_omitted": dict(counts)}
            reduced_units.append(after)
            kept = {item["path"] for item in after.get("descriptor_package", {}).get("documents", ())}
            returned.extend(item["path"] for item in before.get("descriptor_package", {}).get("documents", ())
                            if item["path"] not in kept)
        summary["build_units"] = reduced_units
        if any("detail_omitted" in unit for unit in reduced_units):
            totals = Counter({"build_units": sum("detail_omitted" in unit for unit in reduced_units)})
            for unit in reduced_units:
                totals.update(unit.get("detail_omitted", {}))
            summary["bounds"]["build_unit_detail_omitted"] = dict(totals)
        listed = {item["path"] for item in offered}
        summary["evidence_inventory"] = [
            *({key: inventory[path][key] for key in ("path", "sha256", "size_bytes")}
              for path in sorted(set(returned) - listed) if path in inventory), *offered]
        return summary

    # Sanitizing and the returned inventory entries change the size, so aim again at the measured excess.
    target = _json_size(original) - (size(original) - max_bytes)
    summary = shed(target)
    for _ in range(4):
        excess = size(summary) - max_bytes
        if excess <= 0:
            break
        target -= excess
        summary = shed(target)
    entries = summary["evidence_inventory"]
    if size(summary) > max_bytes and entries:
        low, high = 0, len(entries) - 1
        while low < high:
            middle = (low + high + 1) // 2
            if size({**summary, "evidence_inventory": entries[:middle]}) <= max_bytes:
                low = middle
            else:
                high = middle - 1
        summary["evidence_inventory"] = entries[:low]
        summary["evidence_inventory_omitted"] = hidden + len(entries) - low
    return replace(request, summary=summary)


def _feedback_inventory(request, catalog):
    """Source inventory bounded by selected unit roots and their exact accepted descriptors."""
    units = [unit for unit in catalog.get("build_units", ())
             if unit["build_unit_id"] in request.allowed_build_units]
    roots = [unit["root"] for unit in units]
    inventory = {item["path"]: item for item in catalog["files"]}
    descriptors = {(document["path"], document["sha256"]) for unit in units
                   for document in unit.get("descriptor_package", {}).get("documents", ())}
    if any(inventory.get(path, {}).get("sha256") != digest for path, digest in descriptors):
        raise ValueError("accepted descriptor does not resolve its catalog inventory identity")
    return {path: item for path, item in inventory.items()
            if any(_under(path, root) for root in roots) or (path, item["sha256"]) in descriptors}


def _enrich_planning_summary(summary: Mapping[str, Any], limits, bounds: ProposalBoundsSettings) -> dict[str, Any]:
    from dataclasses import asdict
    enriched = dict(summary)
    bounds_dict = asdict(bounds)
    enriched["proposal_bounds"] = bounds_dict
    cap: dict[str, Any] = {
        **bounds_dict,
        "max_text_chars": getattr(bounds, "max_text_chars", bounds.max_reason_bytes),
        "max_list_items": 4096,
        "max_commands": 64,
        "max_command_args": 512,
        "max_env_vars": 128,
    }
    if limits is not None:
        existing_fb = dict(enriched["feedback_limits"]) if isinstance(enriched.get("feedback_limits"), Mapping) else asdict(limits)
        existing_fb["min_documents"] = limits.min_documents
        existing_fb["max_documents"] = limits.max_documents
        enriched["feedback_limits"] = existing_fb
        cap["min_documents"] = limits.min_documents
        cap["max_documents"] = limits.max_documents
    existing_cap = dict(enriched["capability_limits"]) if isinstance(enriched.get("capability_limits"), Mapping) else {}
    existing_cap.update(cap)
    enriched["capability_limits"] = existing_cap
    return enriched


_BUILD_DESCRIPTOR_NAMES = frozenset({
    "meson.build", "meson_options.txt", "meson.options", "configure.ac", "configure.in",
    "cmakelists.txt", "cmakepresets.json", "makefile", "makefile.am", "gnumakefile",
    "kbuild", "build", "build.bazel", "workspace", "workspace.bazel", "sconstruct",
    "sconscript", "cargo.toml", "pyproject.toml", "setup.py", "setup.cfg", "package.json",
    "pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts",
    "go.mod", "vcpkg.json", "conanfile.txt", "conanfile.py", "autogen.sh", "bootstrap",
})
_CI_WORKFLOW_PREFIXES = (".github/workflows/", ".circleci/")
_BUILD_HELPER_PREFIXES = ("m4/", "cmake/", "bootstrap/")
_BUILD_SCRIPT_PREFIXES = ("platforms/", "scripts/")
_BUILD_HELPER_SUFFIXES = (".cmake", ".mk", ".m4", ".ac", ".am")
_BUILD_SCRIPT_SUFFIXES = (".sh", ".bash", ".py", ".bat", ".cmd", ".ps1", ".yml", ".yaml")
_BUILD_DOC_PREFIXES = ("install", "building", "compiling", "readme", "hacking")


def _feedback_inventory_priority(path: str, marker_paths: frozenset[str]) -> tuple[int, int, str]:
    name = path.rsplit("/", 1)[-1].lower()
    depth = path.count("/")
    if path in marker_paths or (depth <= 1 and name in _BUILD_DESCRIPTOR_NAMES):
        tier = 0
    elif (path.startswith(_CI_WORKFLOW_PREFIXES)
          or name.startswith(("dockerfile", "containerfile", "docker-compose", ".gitlab-ci", "vagrantfile"))
          or (name.startswith(_BUILD_DOC_PREFIXES) and (depth == 0 or path.startswith(("doc/", "docs/"))))
          or (depth == 2 and name in _BUILD_DESCRIPTOR_NAMES)):
        tier = 1
    elif (name in _BUILD_DESCRIPTOR_NAMES
          or path.startswith(_BUILD_HELPER_PREFIXES)
          or name.endswith(_BUILD_HELPER_SUFFIXES)
          or (path.startswith(_BUILD_SCRIPT_PREFIXES) and name.endswith(_BUILD_SCRIPT_SUFFIXES))):
        tier = 2
    else:
        tier = 3
    return (tier, depth, path)


def feedback_request(request, catalog, limits=None, *, proposal_bounds: ProposalBoundsSettings | None = None):
    """Offer exact additional inventory identities within the existing request-byte budget."""
    from dataclasses import asdict, replace
    bounds = proposal_bounds if proposal_bounds is not None else ProposalBoundsSettings()
    base_summary = _enrich_planning_summary(request.summary, limits, bounds)
    selected_units = [unit for unit in base_summary.get("build_units", ())
                      if unit["build_unit_id"] in request.allowed_build_units]
    captured = {(document["path"], document["sha256"]) for unit in selected_units
                for document in unit.get("descriptor_package", {}).get("documents", ())}
    marker_paths = frozenset(
        str(marker["path"]) for unit in selected_units
        for marker in unit.get("markers", ())
        if isinstance(marker, Mapping) and isinstance(marker.get("path"), str)
    )
    eligible = sorted(
        (item for item in _feedback_inventory(request, catalog).values()
         if (item["path"], item["sha256"]) not in captured),
        key=lambda item: _feedback_inventory_priority(item["path"], marker_paths),
    )
    candidates = [{key: item[key] for key in ("path", "sha256", "size_bytes")} for item in eligible]
    base_paths = set(request.allowed_paths)

    def _build_offered(count: int):
        chosen = candidates[:count]
        return replace(
            request,
            summary={
                **base_summary,
                "evidence_inventory": chosen,
                "evidence_inventory_omitted": len(candidates) - count,
            },
            allowed_paths=tuple(sorted(base_paths | {entry["path"] for entry in chosen})),
        )

    req_byte_cap = (min(limits.max_request_bytes, request.max_input_tokens * 4)
                    if limits is not None else request.max_input_tokens * 4)
    empty_offered = _build_offered(0)
    base_bytes = len(canonical_json(model_safe(asdict(empty_offered))))
    # Leave room for multi-round evidence documents and cap inventory overhead on large trees.
    inventory_byte_cap = min(req_byte_cap * 3 // 4, base_bytes + 98_304)
    if not candidates or base_bytes > inventory_byte_cap:
        return empty_offered
    full_offered = _build_offered(len(candidates))
    if len(canonical_json(model_safe(asdict(full_offered)))) <= inventory_byte_cap:
        return full_offered
    low, high = 0, len(candidates) - 1
    best = empty_offered
    while low <= high:
        mid = (low + high) // 2
        trial = _build_offered(mid)
        if len(canonical_json(model_safe(asdict(trial)))) <= inventory_byte_cap:
            best = trial
            low = mid + 1
        else:
            high = mid - 1
    return best


def bounded_feedback(infer, request, *, catalog, limits, read_document, cache_root, identity,
                     clock=None, on_call=None, call_timeout_seconds=None, context=None, guidance_sha256=None,
                     proposal_bounds: ProposalBoundsSettings | None = None,
                     response_remediation_attempts: int | None = None):
    """One finite evidence/repair conversation. Only a validated complete final is reusable."""
    from dataclasses import asdict, replace
    import time
    import subprocess
    from appsec_review.inference import ModelOutputError
    from appsec_review.inference.cyber_filter import is_json_embedded_cyber_refusal
    from appsec_review.inference.errors import CopilotRoutingError, ExecutionLimit, FailureCategory, ProviderError, failure_category
    from appsec_review.inference.response_remediation import (
        emit_remediation_exhausted,
        emit_remediation_started,
        emit_remediation_succeeded,
        extract_output_fault_diagnostics,
        is_remediable_output_failure,
        resolve_response_remediation_attempts,
    )
    from appsec_review.runtime import execution_safety as safety
    from appsec_review.inference.execution import Execution, RetryPolicy
    from appsec_review.inference.refusal_fallback import refusal_fallback_of, with_refusals
    from appsec_review.storage import atomic_bytes
    from appsec_review.storage.shared import safe_path
    from appsec_review.jobs.build_discovery import normalize_build_recipe
    bounds = proposal_bounds if proposal_bounds is not None else ProposalBoundsSettings()
    request = replace(request, summary=_enrich_planning_summary(request.summary, limits, bounds))
    clock = clock or time.monotonic
    call_timeout_seconds = limits.deadline_seconds if call_timeout_seconds is None else call_timeout_seconds
    if type(call_timeout_seconds) is not int or call_timeout_seconds < 1:
        raise ValueError("feedback model call timeout must be a positive integer")
    run_root = context.run_root if context is not None else None
    if response_remediation_attempts is not None:
        eff_remediation = resolve_response_remediation_attempts(
            response_remediation_attempts, run_root=run_root
        )
    elif limits.max_calls <= 1:
        eff_remediation = 0
    else:
        eff_remediation = min(
            resolve_response_remediation_attempts(None, run_root=run_root),
            limits.max_calls - 1,
        )
    call_limit = (
        max(limits.max_calls, 1 + eff_remediation)
        if response_remediation_attempts is not None
        else limits.max_calls
    )
    policy = RetryPolicy(limits.max_calls, on_timeout=True, on_provider_error=True, on_invalid_output=True)
    engine = Execution(timeout_seconds=limits.deadline_seconds, max_calls=limits.max_calls,
                       max_request_bytes=min(limits.max_request_bytes, request.max_input_tokens * 4),
                       max_response_bytes=limits.max_response_bytes, clock=clock, context=context,
                       guidance_sha256=guidance_sha256)
    started = engine.deadline.started
    metrics = {"request_bytes": 0, "response_bytes": 0, "evidence_bytes": 0, "evidence_rounds": 0}
    def finish(value):
        return {**value, "metrics": {**metrics, "elapsed_seconds": clock() - started}}
    inventory = _feedback_inventory(request, catalog)
    key = hashlib.sha256(canonical_json({
        "identity": identity, "request": asdict(request), "limits": asdict(limits),
        "proposal_bounds": asdict(bounds),
        "source": catalog["source_fingerprint"], "call_timeout_seconds": call_timeout_seconds,
        "guidance_sha256": guidance_sha256,
        "accepted_units": catalog.get("build_units", ()), "rules": "bounded-feedback/2",
    })).hexdigest()
    cache_path = safe_path(cache_root, key + ".json")
    if cache_path.is_file():
        if cache_path.stat().st_size > 2 * (limits.max_response_bytes + limits.max_evidence_bytes) + 4096:
            raise ValueError("feedback cache exceeds its bound")
        cached = json.loads(cache_path.read_bytes())
        if (set(cached) - {"refusal_fallback"} != {"key", "proposal", "documents", "status"}
                or cached["key"] != key):
            raise ValueError("feedback cache identity mismatch")
        augmented = evidence_catalog(catalog, cached["documents"])
        documents = cached["documents"]
        if (cached["status"] != "COMPLETE" or not isinstance(documents, list)
                or len(documents) > limits.max_evidence_rounds * limits.max_documents
                or len({item["path"] for item in documents}) != len(documents)
                or sum(len(item["content"].encode()) for item in documents) > limits.max_evidence_bytes
                or any(len(item["content"].encode()) > limits.max_document_bytes for item in documents)
                or any(item["path"] not in request.allowed_paths or item["path"] not in inventory
                       or inventory[item["path"]]["sha256"] != item["sha256"] for item in documents)
                or model_safe(documents) != documents or model_safe(cached["proposal"]) != cached["proposal"]
                or cached["proposal"].get("abstentions") != []
                or validate_proposal(cached["proposal"], catalog=augmented,
                    allowed_components=request.allowed_components, allowed_paths=request.allowed_paths,
                    allowed_scanners=request.allowed_scanners,
                    allowed_build_systems=request.allowed_build_systems,
                    proposal_bounds=bounds)):
            raise ValueError("feedback cache is not a complete validated final")
        metrics["evidence_bytes"] = sum(len(item["content"].encode()) for item in documents)
        return finish({"status": "ACCEPTED", "proposal": cached["proposal"], "documents": documents,
                       "calls": 0, "errors": [], "gap": None, "cache_key": key, "cache_hit": True,
                       **({"refusal_fallback": cached["refusal_fallback"]} if "refusal_fallback" in cached else {})})
    # `calls` leaves out the calls to refusal fallback models, which don't use up the limits here.
    documents, calls, rounds, errors = {}, 0, 0, []
    fallback: dict[str, Any] = {}
    current = request
    retry_count, retry_reason = 0, None
    rem_used = 0
    last_fault_cause: str | None = None
    exhausted_logged = False
    prompt_shrinks = 0

    def shrink_request(max_bytes: int) -> bool:
        nonlocal current, request
        fitted = _fit_feedback_summary(current, max_bytes, inventory)
        if len(prepare_feedback_request(fitted)[1]) >= len(prepare_feedback_request(current)[1]):
            return False
        current = fitted
        # Evidence rounds rebuild from `request`, so it keeps the same reduction.
        request = replace(request, summary={name: value for name, value in fitted.summary.items()
                                            if name != "evidence"})
        return True

    def _planning_role_id(raw_role: str) -> str:
        cleaned = str(raw_role or "").strip()
        if cleaned and re.fullmatch(r"[A-Za-z0-9_.:/@+-]{1,64}", cleaned):
            return cleaned
        return "target_analysis_planner"

    def _log_exhausted(cause: str) -> None:
        nonlocal exhausted_logged
        if rem_used > 0 and not exhausted_logged:
            exhausted_logged = True
            emit_remediation_exhausted(
                attempts_tried=rem_used,
                last_fault_cause=cause,
                schema=current.schema,
                role=_planning_role_id(current.role),
                provider=current.provider,
                model=(engine.last_request or current).model,
                context=context,
                run_root=run_root,
                job_id="job_target_analysis_plan",
            )

    def repair_allowed(error=FailureCategory.SCHEMA):
        nonlocal retry_count, retry_reason
        try:
            allowed = engine.retry(calls, error, policy)
        except ExecutionLimit:
            errors.append("internal_feedback_deadline")
            return False
        if allowed:
            retry_count += 1
            retry_reason = error.value if isinstance(error, FailureCategory) else failure_category(error).value
        return allowed

    def remediate_output(diag, reason_list: list[str]) -> bool:
        nonlocal current, retry_count, retry_reason, rem_used, last_fault_cause, call_limit
        if safety.active() or rem_used >= eff_remediation:
            _log_exhausted(last_fault_cause or diag.fault_cause)
            return False
        try:
            engine.deadline.remaining()
        except ExecutionLimit:
            errors.append("internal_feedback_deadline")
            return False
        rem_used += 1
        last_fault_cause = diag.fault_cause
        if calls >= engine.max_calls - engine.fallback_calls:
            engine.extend_for_remediation(
                extra_calls=1,
                extra_timeout_seconds=call_timeout_seconds if calls >= limits.max_calls else 0.0,
            )
        if calls >= call_limit:
            call_limit = calls + 1
        retry_count += 1
        retry_reason = FailureCategory.SCHEMA.value
        bounded_reasons = list(reason_list[:20])
        emit_remediation_started(
            attempt=rem_used,
            max_attempts=eff_remediation,
            fault_cause=diag.fault_cause,
            error_count=len(bounded_reasons),
            first_error=bounded_reasons[0] if bounded_reasons else "",
            schema=current.schema,
            role=_planning_role_id(current.role),
            provider=current.provider,
            model=(engine.last_request or current).model,
            context=context,
            run_root=run_root,
            job_id="job_target_analysis_plan",
        )
        req_cap = min(limits.max_request_bytes, current.max_input_tokens * 4)
        candidate = replace(
            current,
            repair_errors=tuple(model_safe(bounded_reasons)),
            prior_response=model_safe(diag.previous_response),
            remediation_attempt=rem_used,
        )
        current = _fit_feedback_remediation_request(candidate, req_cap)
        return True

    while calls < call_limit:
        try:
            engine.deadline.remaining()
        except ExecutionLimit:
            errors.append("internal_feedback_deadline")
            break
        current, request_bytes = prepare_feedback_request(current)
        byte_cap = min(limits.max_request_bytes, current.max_input_tokens * 4)
        if len(request_bytes) > byte_cap and (rounds or len(current.allowed_build_units) == 1):
            # The caller splits larger groups. Build scripts tokenize densely, so assume 3 bytes a token here.
            shrink_request(min(byte_cap, current.max_input_tokens * 3))
            current, request_bytes = prepare_feedback_request(current)
        if len(request_bytes) > byte_cap:
            errors.append("feedback_request_byte_bound")
            break
        calls += 1
        metrics["request_bytes"] += len(request_bytes)
        if on_call:
            on_call("STARTED", calls, key, None)
        try:
            result = engine.call(infer, current, timeout_seconds=call_timeout_seconds,
                                 retry_count=retry_count, retry_reason=retry_reason)
        except (ModelOutputError, TimeoutError, subprocess.TimeoutExpired, CopilotRoutingError, ProviderError, ExecutionLimit) as exc:
            if isinstance(exc, CopilotRoutingError) and (safety.active() or exc.__cause__ is not None):
                raise
            errors = [("feedback_response_byte_bound" if "byte bound" in str(exc) else "model_output_invalid")
                      if isinstance(exc, ModelOutputError) else
                      exc.code if isinstance(exc, CopilotRoutingError) else
                      with_refusals("model_provider_failure", exc) if isinstance(exc, ProviderError) else
                      "internal_feedback_deadline" if isinstance(exc, ExecutionLimit) and
                      exc.code == "execution_deadline" else
                      exc.code if isinstance(exc, ExecutionLimit) else "model_timeout"]
            if on_call:
                on_call("REJECTED", calls, key, type(exc).__name__)
            if isinstance(exc, ModelOutputError) and is_remediable_output_failure(exc) and "byte bound" not in str(exc):
                diag = extract_output_fault_diagnostics(exc, expected_schema=current.schema)
                errors = ["model_output_invalid", *[r for r in diag.fault_reasons if r != "model_output_invalid"]][:20]
                if not remediate_output(diag, errors):
                    break
                continue
            if (isinstance(exc, ExecutionLimit) and exc.code == "model_token_cap"
                    and getattr(exc, "dimension", "input") == "input"):
                tokens, cap = getattr(exc, "tokens", None), getattr(exc, "cap", None)
                if tokens and cap:
                    errors = [f"model_token_cap: prompt used {tokens} of {cap} input tokens"]
                ratio = min(0.9, cap / tokens * 0.9) if tokens and cap else 0.6
                if (prompt_shrinks >= _PROMPT_SHRINK_ATTEMPTS or safety.active()
                        or not shrink_request(int(len(request_bytes) * ratio))):
                    break
                prompt_shrinks += 1
                used = engine.calls - engine.fallback_calls
                if used >= engine.max_calls - engine.fallback_calls:
                    engine.extend_for_remediation(
                        extra_calls=1, extra_timeout_seconds=call_timeout_seconds if used >= limits.max_calls else 0.0)
                call_limit = max(call_limit, used + 1)
                current = replace(current, repair_errors=(), prior_response=None, remediation_attempt=0)
                continue
            if not repair_allowed(exc):
                break
            current = replace(current, repair_errors=tuple(errors), prior_response=None, remediation_attempt=0)
            continue
        finally:
            calls = engine.calls - engine.fallback_calls
            metrics["response_bytes"] = engine.response_bytes
        answered = refusal_fallback_of(result)
        if answered is not None:
            fallback = {"refusal_fallback": answered}
        if on_call:
            on_call("COMPLETED", calls, key, None, result)
        raw_size = len(result.raw_response.encode()) if result.raw_response is not None else 0
        response_size = max(raw_size, len(canonical_json(result.proposal)))
        if clock() >= engine.deadline.expires:
            errors = ["internal_feedback_deadline"]
            break
        if response_size > limits.max_response_bytes:
            errors = ["feedback_response_byte_bound"]
            if not repair_allowed():
                break
            current = replace(current, repair_errors=tuple(errors), prior_response=None, remediation_attempt=0)
            continue
        if not isinstance(result.proposal, Mapping):
            errors = ["model_response_must_be_an_object"]
            diag = extract_output_fault_diagnostics(
                errors, raw_output=result.raw_response, parsed_proposal=result.proposal, expected_schema=current.schema
            )
            if not remediate_output(diag, errors):
                break
            continue
        proposal = copy.deepcopy(dict(result.proposal))
        if is_json_embedded_cyber_refusal(proposal):
            refusal_err = ProviderError(
                "Model emitted JSON-embedded cyber policy refusal",
                retryable=True,
                code="content_filter_json",
            )
            errors = ["cyber_policy_refusal"]
            if not repair_allowed(refusal_err):
                break
            current = replace(current, repair_errors=tuple(errors), prior_response=None, remediation_attempt=0)
            continue
        if model_safe(proposal) != proposal:
            errors = ["sensitive_model_output_rejected"]
            diag = extract_output_fault_diagnostics(
                errors, raw_output=model_safe(result.raw_response), parsed_proposal=model_safe(proposal),
                expected_schema=current.schema,
            )
            if not remediate_output(diag, errors):
                break
            continue
        if proposal.get("schema") == PROPOSAL_SCHEMA and proposal.get("action") == "need_evidence":
            requests = proposal.get("requests")
            if (set(proposal) != {"schema", "action", "requests"} or not isinstance(requests, list)
                    or not limits.min_documents <= len(requests) <= limits.max_documents):
                detail = (
                    f"need_evidence requires closed keys {{schema, action, requests}} with "
                    f"{limits.min_documents}..{limits.max_documents} request objects"
                )
                diag = extract_output_fault_diagnostics(
                    ["invalid_bounded_evidence_request", detail],
                    raw_output=result.raw_response,
                    parsed_proposal=proposal,
                    expected_schema=current.schema,
                )
                errors = list(diag.fault_reasons)
                if not remediate_output(diag, errors):
                    break
                continue
            elif rounds >= limits.max_evidence_rounds:
                errors = ["evidence_rounds_exhausted"]
                break
            else:
                rounds += 1
                metrics["evidence_rounds"] = rounds
                additions, request_errors = {}, []
                for item in requests:
                    if (not isinstance(item, Mapping) or set(item) != {"path", "sha256", "reason"}
                            or not isinstance(item["path"], str)
                            or not isinstance(item["sha256"], str)
                            or not isinstance(item["reason"], str) or not item["reason"].strip()
                            or len(item["reason"].encode()) > bounds.max_reason_bytes
                            or item["path"] not in inventory
                            or item["path"] not in current.allowed_paths
                            or inventory[item["path"]]["sha256"] != item["sha256"]):
                        request_errors.append("evidence_identity_or_scope_rejected")
                        continue
                    if item["path"] in documents or item["path"] in additions:
                        request_errors.append("evidence_request_makes_no_progress")
                        continue
                    try:
                        engine.deadline.remaining()
                    except ExecutionLimit:
                        request_errors.append("internal_feedback_deadline")
                        break
                    payload = read_document(inventory[item["path"]], limits.max_document_bytes)
                    if len(payload) > limits.max_document_bytes:
                        request_errors.append("evidence_document_byte_bound")
                        continue
                    if hashlib.sha256(payload).hexdigest() != item["sha256"]:
                        raise ValueError("requested evidence source identity changed")
                    try:
                        text = payload.decode("utf-8")
                    except UnicodeDecodeError:
                        request_errors.append("unsupported_evidence_encoding")
                        continue
                    if model_safe(text) != text:
                        request_errors.append("sensitive_evidence_withheld")
                        continue
                    additions[item["path"]] = {"path": item["path"], "sha256": item["sha256"],
                                               "content": text}
                if sum(len(item["content"].encode()) for item in (*documents.values(), *additions.values())
                       ) > limits.max_evidence_bytes:
                    request_errors.append("additive_evidence_byte_bound")
                if request_errors:
                    errors = sorted(set(request_errors))
                    if "internal_feedback_deadline" in errors:
                        break
                    diag = extract_output_fault_diagnostics(
                        errors,
                        raw_output=result.raw_response,
                        parsed_proposal=proposal,
                        expected_schema=current.schema,
                    )
                    if not remediate_output(diag, errors):
                        break
                    continue
                else:
                    if rem_used > 0:
                        emit_remediation_succeeded(
                            attempt=rem_used,
                            max_attempts=eff_remediation,
                            fault_cause_resolved=last_fault_cause or "turn_protocol_violation",
                            schema=current.schema,
                            role=_planning_role_id(current.role),
                            provider=current.provider,
                            model=(engine.last_request or current).model,
                            context=context,
                            run_root=run_root,
                            job_id="job_target_analysis_plan",
                        )
                    documents.update(additions)
                    metrics["evidence_bytes"] = sum(len(item["content"].encode()) for item in documents.values())
                    retry_count, retry_reason = 0, None
                    rem_used = 0
                    last_fault_cause = None
                    exhausted_logged = False
                    if eff_remediation > 0 and not safety.active():
                        needed_calls = calls + 1 + eff_remediation
                        if needed_calls > call_limit:
                            call_limit = needed_calls
                        own_calls = engine.max_calls - engine.fallback_calls
                        if needed_calls > own_calls:
                            engine.extend_for_remediation(
                                extra_calls=needed_calls - own_calls,
                                extra_timeout_seconds=call_timeout_seconds,
                            )
                    current = replace(current, summary={**request.summary,
                        "evidence": [documents[path] for path in sorted(documents)]},
                        repair_errors=(), prior_response=None, remediation_attempt=0)
                    continue
        else:
            errors = _proposal_type_errors(proposal)
            if errors:
                diag = extract_output_fault_diagnostics(
                    errors, raw_output=result.raw_response, parsed_proposal=proposal, expected_schema=current.schema
                )
                if not remediate_output(diag, errors):
                    break
                continue
            augmented = evidence_catalog(catalog, documents.values())
            units = index_nodes_by_id(augmented.get("build_units", ()))
            recipes = proposal.get("build_recipes")
            if isinstance(recipes, list):
                proposal["build_recipes"] = [
                    normalize_build_recipe(
                        recipe,
                        units.get(recipe["build_unit_id"]) if isinstance(recipe.get("build_unit_id"), str) else None,
                    )
                    if isinstance(recipe, Mapping) else recipe for recipe in recipes]
            errors = validate_proposal(proposal, catalog=augmented,
                allowed_components=current.allowed_components, allowed_paths=current.allowed_paths,
                allowed_scanners=current.allowed_scanners,
                allowed_build_systems=current.allowed_build_systems,
                proposal_bounds=bounds)
            if not errors:
                if rem_used > 0:
                    emit_remediation_succeeded(
                        attempt=rem_used,
                        max_attempts=eff_remediation,
                        fault_cause_resolved=last_fault_cause or "schema_validation_error",
                        schema=current.schema,
                        role=_planning_role_id(current.role),
                        provider=current.provider,
                        model=(engine.last_request or current).model,
                        context=context,
                        run_root=run_root,
                        job_id="job_target_analysis_plan",
                    )
                withheld = proposal["abstentions"]
                status = "PARTIAL" if withheld else "ACCEPTED"
                if not withheld:
                    atomic_bytes(safe_path(cache_root, key + ".json"), canonical_json({
                        "key": key, "status": "COMPLETE", "proposal": proposal,
                        "documents": list(documents.values()), **fallback}))
                return finish({"status": status, "proposal": proposal, "documents": list(documents.values()),
                        "calls": engine.calls, "errors": [], **fallback, "gap": (
                            "model abstained: " + "; ".join(
                                f"{item['build_unit_id']}: {model_safe(item['reason'])}" for item in withheld)
                            if withheld else None), "cache_key": key, "cache_hit": False})
            diag = extract_output_fault_diagnostics(
                errors, raw_output=result.raw_response, parsed_proposal=proposal, expected_schema=current.schema
            )
            if not remediate_output(diag, errors):
                break
            continue
    _log_exhausted(last_fault_cause or "schema_validation_error")
    return finish({"status": "BUDGET_EXCEEDED", "proposal": None, "documents": list(documents.values()),
            "calls": engine.calls, "errors": model_safe(errors[:20]), **fallback, "gap": (
                "bounded feedback exhausted: " + "; ".join(model_safe(errors[:20]))),
            "cache_key": key, "cache_hit": False})


def validate_plan(plan: Mapping[str, Any], catalog: Mapping[str, Any]) -> None:
    catalog = evidence_catalog(catalog, plan.get("planning_evidence", ()))
    if plan.get("schema") != PLAN_SCHEMA or plan.get("source_fingerprint") != catalog["source_fingerprint"]:
        raise ValueError("analysis plan identity does not match the accepted target catalog")
    paths = {str(item["path"]): str(item["sha256"]) for item in catalog["files"]}
    paths.update({str(item["path"]): str(item["sha256"]) for item in catalog.get("accepted_artifacts", ())})
    components = {str(item["component_id"]) for item in catalog["components"]}
    seen = set()
    for item in plan.get("scanner_selections", []):
        scanner = item.get("scanner_id")
        if scanner not in SCANNERS or scanner in seen:
            raise ValueError("analysis plan contains an unknown or duplicated scanner")
        seen.add(scanner)
        for scope in item.get("scope", []):
            if paths.get(str(scope.get("path"))) != scope.get("sha256"):
                raise ValueError("analysis plan scope is not an exact accepted catalog identity")
    accounted = seen | {item.get("scanner_id") for item in plan.get("scanner_non_selections", [])
                        if item.get("mandatory") is True and item.get("reason")}
    if not MANDATORY_BASELINE <= accounted:
        raise ValueError("analysis plan silently suppressed mandatory baseline coverage")
    for item in plan.get("components", []):
        if item.get("component_id") not in components:
            raise ValueError("analysis plan component is not accepted by the catalog")
    priority = plan.get("history_priority", {})
    if any(item.get("component_id") not in components for item in priority.get("components", [])):
        raise ValueError("analysis plan history priority names an unaccepted component")
    if any(paths.get(str(item.get("path"))) != item.get("sha256") for item in priority.get("files", [])):
        raise ValueError("analysis plan history priority is not an exact accepted catalog identity")
    if any(paths.get(str(item.get("path"))) != item.get("sha256") or item.get("source") != "changelog"
           for item in priority.get("changelog", {}).get("files", [])):
        raise ValueError("analysis plan change-log priority is not an exact accepted catalog identity")
    systems = plan.get("build_topology", {}).get("build_systems", [])
    if any(item.get("build_system") not in BUILD_SYSTEMS for item in systems):
        raise ValueError("analysis plan contains an unregistered build system")
    if any(item.get("executable") is not False for item in plan.get("build_topology", {}).get("build_actions", [])):
        raise ValueError("analysis planning may not authorize executable build actions")
    units = index_nodes_by_id(catalog.get("build_units", ()))
    default_variant = dict.fromkeys(VARIANT_FIELDS)
    raw_actions = plan.get("build_topology", {}).get("build_actions", [])
    action_ids = [str(action.get("build_unit_id", "")) for action in raw_actions]
    plan_recipe_ids = {
        str(action.get("build_unit_id", ""))
        for action in raw_actions
        if isinstance(action, Mapping) and action.get("recipe") is not None
    }
    plan_null_ids = set(units) - plan_recipe_ids
    active_units, _ = _partition_cmake_units(
        catalog.get("build_units", ()), catalog.get("files", ()),
        abstained_ids=plan_null_ids, recipe_ids=plan_recipe_ids,
        catalog_units_by_id=units,
    )
    expected_units = index_nodes_by_id(active_units)
    if len(action_ids) != len(set(action_ids)) or set(action_ids) != set(expected_units):
        raise ValueError("analysis plan must account for every accepted build unit exactly once")
    recorded_subsumed = plan.get("build_topology", {}).get("subsumed_build_units")
    if recorded_subsumed is not None:
        if not isinstance(recorded_subsumed, list) or any(
            not isinstance(item, Mapping)
            or str(item.get("build_unit_id", "")) not in units
            or str(item.get("build_unit_id", "")) in expected_units
            or str(item.get("subsumed_by", "")) not in expected_units
            for item in recorded_subsumed
        ):
            raise ValueError("analysis plan subsumed_build_units differs from accepted catalog CMake coverage")
    for action in plan.get("build_topology", {}).get("build_actions", []):
        unit_id = str(action.get("build_unit_id", ""))
        if unit_id not in units:
            raise ValueError("analysis plan build action is not an accepted build unit")
        accepted_unit = units[unit_id]
        if (action.get("markers") != accepted_unit.get("markers") or
                action.get("descriptor_package") != accepted_unit.get("descriptor_package") or
                action.get("family") != accepted_unit.get("family") or
                action.get("build_system") != accepted_unit.get("build_system") or
                action.get("engine", {}) != accepted_unit.get("engine", {}) or
                action.get("engine_project", {}) != accepted_unit.get("engine_project", {}) or
                action.get("descriptor_facts", {}) != accepted_unit.get("descriptor_facts", {}) or
                action.get("required_image_profile") != accepted_unit.get("required_image_profile", accepted_unit["family"]) or
                action.get("build_variant") != accepted_unit.get("build_variant", default_variant) or
                action.get("root") != accepted_unit.get("root")):
            raise ValueError("analysis plan build action facts differ from the accepted catalog")
        recipe = action.get("recipe")
        if action.get("build_system") == "unity" and recipe is not None:
            raise ValueError("Unity builds require configured engine capability, not inferred recipes")
        if recipe is not None:
            errors = validate_build_recipe(recipe, units[unit_id])
            if errors:
                raise ValueError("analysis plan build recipe is invalid: " + "; ".join(errors))
    topology = plan.get("build_topology", {})
    graph = topology.get("executable_graph")
    if not isinstance(graph, Mapping):
        raise ValueError("analysis plan requires an accepted executable build graph")
    validate_build_topology(graph)
    expected = compile_build_topology(
        topology["build_actions"], source_fingerprint=catalog["source_fingerprint"],
        component_relationships=topology["relationships"], environment=plan.get("build_environment"))
    if graph != expected:
        raise ValueError("analysis plan build graph differs from accepted descriptor declarations")
