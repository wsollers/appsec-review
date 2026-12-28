from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
import hashlib
import inspect
import json
from pathlib import Path, PurePosixPath
import posixpath
import re
from types import MappingProxyType
from typing import Any, Callable, Iterable, Mapping
import xml.etree.ElementTree as ET

import yaml

from appsec_review import blint_report
from appsec_review.config.cppcheck import CppcheckProfile, parse_cppcheck_profile
from appsec_review.jobs.job_tree_sitter_ast.model import (
    VENDOR_DIRECTORY_SEGMENTS,
    is_vendor_source_path,
)
from appsec_review.provenance import json_selector, xml_selector
from appsec_review.storage import canonical_json
from appsec_review.tool_inputs import (
    C_CPP_SOURCE, C_FAMILY_UNSUPPORTED_SOURCE, NATIVE_BINARIES, SEI_CERT_SOURCE, SEMGREP_UNSUPPORTED_SOURCE, SOURCE_SUFFIXES,
    semgrep_skip_not_applicable, shellcheck_unsupported_dialect, supports_path,
)


# Supported-input declarations live once in appsec_review.tool_inputs; these names are views.
SOURCE_EXTENSIONS = SOURCE_SUFFIXES
CPP_EXTENSIONS = C_CPP_SOURCE
CPP_TRANSLATION_UNITS = {".c", ".cc", ".cpp", ".cxx"}
MANIFEST_NAMES = {
    "package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "pyproject.toml",
    "requirements.txt", "poetry.lock", "Pipfile.lock", "go.mod", "go.sum", "Cargo.toml",
    "Cargo.lock", "pom.xml", "build.gradle", "build.gradle.kts", "composer.json",
    "composer.lock", "Gemfile", "Gemfile.lock",
}
BINARY_EXTENSIONS = NATIVE_BINARIES
# Languages of the SEI CERT rule pack (rules/sei-cert); OpenGrep runs that pack only.
SEI_CERT_EXTENSIONS = SEI_CERT_SOURCE
SEI_CERT_RULE_PREFIX = "appsec-review.sei-cert."
SEI_CERT_MOUNT = "/rules-sei-cert"
GITLEAKS_RULES_MOUNT = "/rules-gitleaks"
GITLEAKS_RULES_FILE = GITLEAKS_RULES_MOUNT + "/generic-secrets.toml"
SEI_CERT_METADATA = ("pack", "cert", "cert_also", "cert_standard", "cert_url", "coverage", "confidence",
                     "precision", "cwe")
SEI_CERT_LIMITATIONS = (
    "SEI CERT rule pack: findings evidence only the implemented subset of each mapped CERT rule; CERT rules "
    "with REQUIRES_* or UNSUPPORTED_* status produce no findings (rules/sei-cert/COVERAGE.md), so an absence "
    "of findings is not CERT conformance",
    "SEI CERT rule pack: C and C++ are analyzed without preprocessing; macro-expanded code is not seen",
)


@dataclass(frozen=True, slots=True)
class ScanCatalog:
    source_fingerprint: str
    handoff_sha256: str
    files: tuple[Mapping[str, Any], ...]
    projects: tuple[Mapping[str, Any], ...]
    artifacts: tuple[Mapping[str, Any], ...] = ()
    target_root: Path | None = None
    compile_commands: tuple[Mapping[str, Any], ...] = ()
    target_artifacts: tuple[Mapping[str, Any], ...] = ()
    target_artifact_inventory_available: bool = False
    target_artifact_gaps: tuple[str, ...] = ()

    @property
    def paths(self) -> tuple[str, ...]:
        return tuple(str(item["path"]) for item in self.files)


@dataclass(frozen=True, slots=True)
class Applicability:
    applicable: bool
    reason: str
    files: tuple[str, ...]
    coverage_kind: str
    gaps: tuple[str, ...] = ()
    families: Mapping[str, tuple[str, ...]] = field(default_factory=lambda: MappingProxyType({}))

    def as_dict(self) -> dict[str, Any]:
        return {"applicable": self.applicable, "reason": self.reason,
                "files": list(self.files), "coverage_kind": self.coverage_kind,
                "gaps": list(self.gaps),
                "families": {key: list(value) for key, value in sorted(self.families.items())}}


Parser = Callable[[bytes], list[dict[str, Any]]]
Selector = Callable[[ScanCatalog], Applicability]
# ``(executable, applicability)`` or, for an adapter with a ``settings_parser``,
# ``(executable, applicability, parsed_task_settings)``.
ArgvBuilder = Callable[..., tuple[str, ...]]


@dataclass(frozen=True, slots=True)
class ToolAdapter:
    tool_id: str
    capability: str
    accepted_exit_codes: frozenset[int]
    output_file: str | None
    selector: Selector
    argv_builder: ArgvBuilder
    parser: Parser
    limitations: tuple[str, ...] = ()
    # Assembles ``output_file`` inside the host scratch directory after a successful exit, for tools
    # that write several report files instead of one (blint).
    collector: Callable[[Path], None] | None = None
    # Named degradations a tool reports only on stderr while still exiting successfully.
    stderr_gaps: Callable[[bytes], list[str]] | None = None
    # Parses the scan task's frozen ``settings`` table into the typed value the argv builder takes as
    # its third argument (cppcheck's profile, T-5018). ``None``: the argv does not depend on settings.
    settings_parser: Callable[[Mapping[str, Any] | None], Any] | None = None

    @property
    def parser_identity(self) -> str:
        return {
            "tool-cppcheck": "cppcheck-xml-diagnostics/1",
            "tool-syft": "syft-package-observations/2",
            "tool-zizmor": "zizmor-json-observations/1",
            "tool-checkov": "checkov-json-observations/1",
        }.get(self.tool_id, "undeclared")

    @property
    def adapter_identity(self) -> str:
        return "undeclared"

    def applicability(self, catalog: ScanCatalog) -> Applicability:
        return self.selector(catalog)

    def argv(self, executable: str, applicability: Applicability,
             task_settings: Mapping[str, Any] | None = None) -> tuple[str, ...]:
        if self.settings_parser is not None:
            argv = self.argv_builder(executable, applicability, self.settings_parser(task_settings))
        else:
            argv = self.argv_builder(executable, applicability)
        if not argv or argv[0] != executable or any("\0" in item for item in argv):
            raise ValueError(f"adapter constructed unsafe argv: {self.tool_id}")
        return argv

    def parse(self, payload: bytes) -> list[dict[str, Any]]:
        try:
            diagnostics = _validate_report(self.tool_id, payload)
            return [*self.parser(payload), *diagnostics]
        except (UnicodeError, json.JSONDecodeError, ET.ParseError, TypeError, ValueError, KeyError,
                AttributeError, IndexError) as exc:
            raise ValueError(f"{self.tool_id} output parser failed: {type(exc).__name__}") from exc


def _paths(catalog: ScanCatalog, predicate: Callable[[str, Mapping[str, Any]], bool]) -> tuple[str, ...]:
    return tuple(sorted(str(item["path"]) for item in catalog.files if predicate(str(item["path"]), item)))


def _select_files(kind: str, predicate: Callable[[str, Mapping[str, Any]], bool], *,
                  missing: str, gaps: tuple[str, ...] = ()) -> Selector:
    def select(catalog: ScanCatalog) -> Applicability:
        paths = _paths(catalog, predicate)
        return Applicability(bool(paths), f"catalog contains {len(paths)} {kind} input(s)" if paths else missing,
                             paths, kind, gaps if paths else ())
    return select


SEMGREP_VENDOR_EXCLUDE_DIRS = tuple(sorted(VENDOR_DIRECTORY_SEGMENTS))
SEMGREP_VENDOR_EXCLUDE_ARGS = tuple(
    token for segment in SEMGREP_VENDOR_EXCLUDE_DIRS for token in ("--exclude", segment)
)


def _all_source(catalog: ScanCatalog) -> Applicability:
    paths = _paths(
        catalog,
        lambda path, item: supports_path("tool-semgrep", path)
        and not is_vendor_source_path(path, disposition=item.get("disposition") if isinstance(item, Mapping) else None),
    )
    return Applicability(bool(paths), f"catalog contains {len(paths)} source input(s)" if paths else
                         "target catalog contains no supported source files", paths, "source_files",
                         _unsupported_source_gaps(catalog, "tool-semgrep", SEMGREP_UNSUPPORTED_SOURCE))


def _unsupported_source_gaps(catalog: ScanCatalog, tool_id: str, languages: Mapping[str, str]) -> tuple[str, ...]:
    """One gap per language whose cataloged source files the tool is not given because of their file type."""
    files: dict[str, Counter[str]] = {}
    for item in catalog.files:
        suffix = PurePosixPath(str(item["path"])).suffix.lower()
        language = languages.get(suffix)
        if language and not is_vendor_source_path(str(item["path"]), disposition=item.get("disposition")):
            files.setdefault(language, Counter())[suffix] += 1
    return tuple(f"{sum(counts.values())} {language} file(s) ({', '.join(sorted(counts))}) were not given to "
                 f"{tool_id} and were not assessed by it" for language, counts in sorted(files.items()))


def _sei_cert_source(catalog: ScanCatalog) -> Applicability:
    paths = _paths(
        catalog,
        lambda path, item: supports_path("tool-opengrep", path)
        and not is_vendor_source_path(path, disposition=item.get("disposition") if isinstance(item, Mapping) else None),
    )
    kotlin = _paths(
        catalog,
        lambda path, item: PurePosixPath(path).suffix.lower() in {".kt", ".kts"}
        and not is_vendor_source_path(path, disposition=item.get("disposition") if isinstance(item, Mapping) else None),
    )
    gaps = (f"SEI CERT rule pack has no Kotlin rules; {len(kotlin)} Kotlin file(s) are outside its scope",) if kotlin else ()
    return Applicability(bool(paths), f"catalog contains {len(paths)} C, C++, or Java input(s)" if paths else
                         "target catalog contains no C, C++, or Java source for the SEI CERT rule pack",
                         paths, "source_files",
                         (*gaps, *_unsupported_source_gaps(catalog, "tool-opengrep", C_FAMILY_UNSUPPORTED_SOURCE)))


def _gitleaks(catalog: ScanCatalog) -> Applicability:
    return Applicability(bool(catalog.files), f"catalog contains {len(catalog.files)} bounded files" if catalog.files else
                         "target catalog contains no files", catalog.paths, "cataloged_repository",
                         ("git history is not scanned; coverage is the cataloged worktree",))


def _syft(catalog: ScanCatalog) -> Applicability:
    gaps = ("directory coverage only; no cataloged OCI/archive artifact",)
    return Applicability(bool(catalog.files), "cataloged directory is available" if catalog.files else
                         "target catalog contains no directory inputs", catalog.paths,
                         "directory", gaps if catalog.files else ())


def _spotbugs(catalog: ScanCatalog) -> Applicability:
    files = tuple(sorted(str(item.get("path")) for item in catalog.artifacts
                         if supports_path("tool-spotbugs", str(item.get("path")))))
    return Applicability(bool(files), "catalog contains accepted JVM bytecode" if files else
                         "no accepted JVM bytecode artifact is present; target code is not compiled by the scanner",
                         files, "jvm_bytecode", () if files else ("JVM source-only coverage is unavailable",))


def _blint(catalog: ScanCatalog) -> Applicability:
    files = tuple(sorted(str(item.get("path")) for item in catalog.artifacts
                         if supports_path("tool-blint", str(item.get("path")))))
    return Applicability(bool(files), "catalog contains accepted native/binary artifacts" if files else
                         "no accepted binary artifact is present", files, "built_binary",
                          () if files else ("source files are not treated as built binaries",))


def _checkov(catalog: ScanCatalog) -> Applicability:
    selected = _paths(catalog, lambda path, item: supports_path("tool-checkov", path))
    reason = (f"catalog contains {len(selected)} candidate Checkov input(s); Checkov decides which it recognizes"
              if selected else "target catalog contains no Terraform, Dockerfile, YAML, or JSON inputs")
    return Applicability(bool(selected), reason, selected, "checkov_typed_configuration")


CHECKOV_SKIPPED_FRAMEWORKS = ("secrets", "sca_package", "sca_image", "sast", "cdk")


def _checkov_args(executable: str, selection: Applicability) -> tuple[str, ...]:
    # No --framework allowlist and no --quiet: Checkov arbitrates which IaC/CI configuration
    # frameworks match while skipping non-config engines covered by dedicated scanners, and only
    # the non-quiet report lists passed checks (see checkov_unreported_inputs).
    return (
        executable, "--compact", "--output", "json",
        "--skip-framework", *CHECKOV_SKIPPED_FRAMEWORKS,
        "-f", *(_target(path) for path in selection.files),
    )


def _safe_target_file(target_root: Path | None, relative: str, *, limit: int) -> bytes | None:
    if target_root is None:
        return None
    pure = PurePosixPath(relative)
    if pure.is_absolute() or ".." in pure.parts or pure == PurePosixPath("."):
        return None
    candidate = (target_root / pure).resolve()
    root = target_root.resolve()
    if root not in candidate.parents or not candidate.is_file() or candidate.stat().st_size > limit:
        return None
    return candidate.read_bytes()


def _safe_catalog_file(catalog: ScanCatalog, relative: str, *, limit: int) -> bytes | None:
    return _safe_target_file(catalog.target_root, relative, limit=limit)


_CPP_SOURCE_SUFFIXES = frozenset({".cc", ".cpp", ".cxx"})
_CPP_HEADER_SUFFIXES = frozenset({".hh", ".hpp", ".hxx", ".h++", ".ipp", ".tpp", ".txx", ".ixx"})
_CPP_NON_H_SUFFIXES = frozenset({".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx"})
_CPP_HEADER_INSPECT_LIMIT = 512 * 1024
_CPP_EDITOR_MODE_RE = re.compile(r"-\*-\s*(?:mode:\s*)?c\+\+\s*-\*-|\b(?:ft|filetype)=cpp\b", re.IGNORECASE)
_COMMENT_OR_STRING_RE = re.compile(
    r"""(?P<string>"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')|(?P<comment>//[^\n]*|/\*[\s\S]*?\*/)""",
    re.VERBOSE,
)
_STRING_LITERAL_RE = re.compile(r"""(?:"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*')""")
_DIRECTIVE_RE = re.compile(r"^\s*#\s*([A-Za-z_]\w*)\b(.*)$")
_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*([<"])([^>"]+)[>"]')
_EXTERN_C_RE = re.compile(r'\bextern\s+"C(?:\+\+)?"')
_POS_CPP_ATOM_RE = re.compile(
    r"^(?:defined\s*(?:\(\s*__cplusplus\s*\)|\s+__cplusplus)|__cplusplus(?:\s*(?:>=|>|==|!=)\s*0*[1-9]\w*)?)$"
)
_NEG_CPP_ATOM_RE = re.compile(
    r"^!\s*(?:defined\s*(?:\(\s*__cplusplus\s*\)|\s+__cplusplus)|__cplusplus)$"
)
_CPP_CODE_SYNTAX_RE = re.compile(
    r"""
    [A-Za-z_]\w*\s*::\s*(?:~?[A-Za-z_]\w*|operator\b)
    | (?:^|[^\w])::\s*(?:new|delete|operator)\b
    | \bnamespace\s+(?:[A-Za-z_]\w*(?:\s*::\s*[A-Za-z_]\w*)*\s*(?:=\s*[A-Za-z_]\w*(?:\s*::\s*[A-Za-z_]\w*)*\s*;)?)?(?:\{|$)
    | \busing\s+(?:namespace\b|[A-Za-z_]\w*\s*=)
    | \btemplate\s*<
    | \benum\s+(?:class|struct)\b
    | \bclass\s+[A-Za-z_]\w*(?:\s+final)?\s*(?:[:{]|;\s*$)
    | \b(?:consteval|constinit|constexpr|nullptr|noexcept|decltype|const_cast|static_cast|reinterpret_cast|dynamic_cast|co_await|co_return|co_yield)\b
    | (?:^|[;{}])\s*(?:public|private|protected)\s*:
    | \b(?:virtual|explicit)\s+(?:inline\s+|constexpr\s+|const\s+|unsigned\s+|signed\s+|struct\s+|~)*[A-Za-z_~]
    | \bfriend\s+(?:class|struct)\b
    | \boperator\s*(?:new|delete|\(\)|\[\]|->|<<|>>|[+\-*/%^&|~!=<>]=?)\s*\(
    """,
    re.VERBOSE | re.MULTILINE,
)


def _split_top_level_op(expr: str, op: str) -> list[str]:
    parts: list[str] = []
    depth = 0
    start = 0
    idx = 0
    length = len(expr)
    while idx < length:
        ch = expr[idx]
        if ch == "(":
            depth += 1
        elif ch == ")" and depth > 0:
            depth -= 1
        elif depth == 0 and expr.startswith(op, idx):
            parts.append(expr[start:idx])
            idx += len(op)
            start = idx
            continue
        idx += 1
    parts.append(expr[start:])
    return parts


def _unwrap_outer_parens(expr: str) -> str:
    trimmed = expr.strip()
    while trimmed.startswith("(") and trimmed.endswith(")"):
        depth = 0
        wraps_all = True
        for idx, ch in enumerate(trimmed):
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0 and idx != len(trimmed) - 1:
                    wraps_all = False
                    break
        if not wraps_all or depth != 0:
            break
        trimmed = trimmed[1:-1].strip()
    return trimmed


def _cond_requires_cplusplus(expr: str) -> bool:
    disjuncts = [item.strip() for item in _split_top_level_op(expr, "||") if item.strip()]
    if not disjuncts:
        return False
    for disjunct in disjuncts:
        conjuncts = [_unwrap_outer_parens(item) for item in _split_top_level_op(_unwrap_outer_parens(disjunct), "&&")]
        if not any(_POS_CPP_ATOM_RE.match(item) for item in conjuncts):
            return False
    return True


def _cond_forbids_cplusplus(expr: str) -> bool:
    return bool(_NEG_CPP_ATOM_RE.match(_unwrap_outer_parens(expr)))


def _inspect_h_header(payload: bytes) -> tuple[bool, bool, tuple[str, ...]]:
    """Return ``(is_cpp_only, has_cplusplus_guard, active_h_includes)`` for a ``.h`` file."""
    text = payload.decode("utf-8", errors="replace").replace("\r\n", "\n")
    if _CPP_EDITOR_MODE_RE.search(text[:256]):
        return True, False, ()
    stripped = _COMMENT_OR_STRING_RE.sub(
        lambda m: m.group("string") if m.group("string") is not None else ("\n" * m.group(0).count("\n") or " "),
        text,
    )
    logical = re.sub(r"\\\n", " ", stripped)
    has_cplusplus_guard = False
    # Stack entries: (parent_active_in_c, branch_active_in_c, negated_cplusplus_branch)
    stack: list[tuple[bool, bool, bool]] = []
    includes: list[str] = []
    code_lines: list[str] = []
    for line in logical.split("\n"):
        active = stack[-1][1] if stack else True
        directive = _DIRECTIVE_RE.match(line)
        if directive is not None:
            kind, rest = directive.group(1), directive.group(2).strip()
            if "__cplusplus" in rest and kind in {"ifdef", "ifndef", "if", "elif"}:
                has_cplusplus_guard = True
            if kind == "ifdef":
                req = bool(rest) and rest.split()[0] == "__cplusplus"
                stack.append((active, active and not req, False))
            elif kind == "ifndef":
                neg = bool(rest) and rest.split()[0] == "__cplusplus"
                stack.append((active, active, neg))
            elif kind == "if":
                stack.append((active, active and not _cond_requires_cplusplus(rest), _cond_forbids_cplusplus(rest)))
            elif kind == "elif" and stack:
                parent_active, _, _ = stack[-1]
                stack[-1] = (
                    parent_active,
                    parent_active and not _cond_requires_cplusplus(rest),
                    _cond_forbids_cplusplus(rest),
                )
            elif kind == "else" and stack:
                parent_active, _, neg = stack[-1]
                stack[-1] = (parent_active, False if neg else parent_active, False)
            elif kind == "endif" and stack:
                stack.pop()
            elif kind == "error" and active and stack and stack[-1][2]:
                return True, has_cplusplus_guard, ()
            elif kind == "include" and active:
                inc_match = _INCLUDE_RE.match(line)
                if inc_match is not None:
                    bracket, inc = inc_match.group(1), inc_match.group(2).strip()
                    inc_pure = PurePosixPath(inc)
                    if bracket == "<" and "." not in inc_pure.name:
                        return True, has_cplusplus_guard, ()
                    if inc_pure.suffix.lower() in _CPP_HEADER_SUFFIXES:
                        return True, has_cplusplus_guard, ()
                    if inc_pure.suffix.lower() == ".h":
                        includes.append(inc)
            continue
        if not active:
            continue
        if _EXTERN_C_RE.search(line):
            return True, has_cplusplus_guard, ()
        code_lines.append(_STRING_LITERAL_RE.sub('""', line))
    if _CPP_CODE_SYNTAX_RE.search("\n".join(code_lines)):
        return True, has_cplusplus_guard, ()
    return False, has_cplusplus_guard, tuple(includes)


def partition_cppcheck_sources(
    paths: Iterable[str],
    target_root: Path | None = None,
    *,
    known_cpp_headers: Iterable[str] = (),
) -> tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]]:
    """Partition source-mode Cppcheck inputs into ``(c_files, cpp_files, cpp_headers)``.

    Cppcheck defaults ``.h`` files to C unless ``--language=c++`` is passed, while ``--language=c++``
    forces every file in that invocation to parse as C++ (polluting ``.c`` translation units and
    C headers). Classifying ``.h`` headers lets Cppcheck scan C inputs in C mode and C++ ``.h``
    headers with ``--language=c++``.
    """
    ordered = tuple(paths)
    c_tu = {path for path in ordered if PurePosixPath(path).suffix.lower() == ".c"}
    cpp_non_h = {path for path in ordered if PurePosixPath(path).suffix.lower() in _CPP_NON_H_SUFFIXES}
    h_files = [path for path in ordered if PurePosixPath(path).suffix.lower() == ".h"]
    if not h_files:
        return (
            tuple(path for path in ordered if path in c_tu),
            tuple(path for path in ordered if path not in c_tu),
            (),
        )
    h_set = set(h_files)
    c_stems = {(PurePosixPath(path).parent, PurePosixPath(path).stem) for path in c_tu}
    cpp_stems = {
        (PurePosixPath(path).parent, PurePosixPath(path).stem)
        for path in ordered
        if PurePosixPath(path).suffix.lower() in _CPP_SOURCE_SUFFIXES
    }
    cpp_h: set[str] = {path for path in known_cpp_headers if path in h_set}
    c_paired_h: set[str] = set()
    dual_guarded_h: set[str] = set()
    includes_by_h: dict[str, tuple[str, ...]] = {}
    for header in h_files:
        pure = PurePosixPath(header)
        key = (pure.parent, pure.stem)
        paired_cpp = key in cpp_stems and key not in c_stems
        paired_c = key in c_stems and key not in cpp_stems
        payload = _safe_target_file(target_root, header, limit=_CPP_HEADER_INSPECT_LIMIT)
        if payload is not None:
            is_cpp, has_guard, incs = _inspect_h_header(payload)
            includes_by_h[header] = incs
            if has_guard:
                dual_guarded_h.add(header)
            if is_cpp or paired_cpp:
                cpp_h.add(header)
            elif paired_c:
                c_paired_h.add(header)
        elif paired_cpp:
            cpp_h.add(header)
        elif paired_c:
            c_paired_h.add(header)

    changed = True
    while changed:
        changed = False
        for header in h_files:
            if header in cpp_h:
                continue
            parent_posix = PurePosixPath(header).parent.as_posix()
            for inc in includes_by_h.get(header, ()):
                rel = posixpath.normpath(posixpath.join(parent_posix, inc))
                inc_parts = PurePosixPath(inc).parts
                if rel in h_set:
                    candidates = [rel]
                elif inc in h_set:
                    candidates = [inc]
                else:
                    candidates = [
                        cand for cand in h_files
                        if len(PurePosixPath(cand).parts) >= len(inc_parts)
                        and PurePosixPath(cand).parts[-len(inc_parts):] == inc_parts
                    ]
                if candidates and all(cand in cpp_h for cand in candidates):
                    cpp_h.add(header)
                    changed = True
                    break

    for header in h_files:
        if header in cpp_h or header in c_paired_h or header in dual_guarded_h:
            continue
        ancestor = PurePosixPath(header).parent
        while True:
            anc_parts = ancestor.parts
            is_root = ancestor == PurePosixPath(".")
            has_c = any(is_root or PurePosixPath(p).parts[:len(anc_parts)] == anc_parts for p in c_tu)
            has_cpp = any(is_root or PurePosixPath(p).parts[:len(anc_parts)] == anc_parts for p in cpp_non_h | cpp_h)
            if has_c or has_cpp:
                if has_cpp and not has_c:
                    cpp_h.add(header)
                break
            if is_root:
                break
            ancestor = ancestor.parent

    cpp_headers = tuple(path for path in ordered if path in cpp_h)
    cpp_set = cpp_non_h | cpp_h
    c_files = tuple(path for path in ordered if path not in cpp_set)
    cpp_files = tuple(path for path in ordered if path in cpp_set)
    return c_files, cpp_files, cpp_headers


_CPPCHECK_VENDOR_SEGMENTS = VENDOR_DIRECTORY_SEGMENTS | frozenset({
    "deps",
    "3rdparty",
    "3rd_party",
    "3rd-party",
})


def _is_cppcheck_vendor_path(path: str | None, *, disposition: str | None = None) -> bool:
    if is_vendor_source_path(path, disposition=disposition):
        return True
    if not path:
        return False
    raw = str(path).replace("\\", "/").removeprefix("/target/").removeprefix("/scratch/inputs/")
    trailing = raw.endswith("/")
    parts = [seg for seg in raw.split("/") if seg and seg != "."]
    dir_parts = parts if trailing else parts[:-1]
    return any(seg.lower() in _CPPCHECK_VENDOR_SEGMENTS for seg in dir_parts)


def _cppcheck_vendor_ignore_args(paths: Iterable[str]) -> tuple[str, ...]:
    ignored_roots: set[str] = set()
    for raw in paths:
        if not _is_cppcheck_vendor_path(raw):
            continue
        parts = [seg for seg in str(raw).replace("\\", "/").lstrip("/").split("/") if seg and seg != "."]
        for idx, part in enumerate(parts[:-1]):
            if part.lower() in _CPPCHECK_VENDOR_SEGMENTS:
                ignored_roots.add("/target/" + "/".join(parts[: idx + 1]))
                break
    out: list[str] = []
    for root in sorted(ignored_roots):
        out.extend(("-i", root))
    return tuple(out)


def _cppcheck(catalog: ScanCatalog) -> Applicability:
    all_files = _paths(catalog, lambda path, item: supports_path("tool-cppcheck", path))
    if not all_files:
        return Applicability(False, "target catalog contains no C/C++ source files", (), "cpp_source")
    files = _paths(
        catalog,
        lambda path, item: supports_path("tool-cppcheck", path)
        and not _is_cppcheck_vendor_path(
            path, disposition=item.get("disposition") if isinstance(item, Mapping) else None
        ),
    )
    if not files:
        return Applicability(
            False,
            f"all {len(all_files)} C/C++ input(s) are under excluded third-party/vendor directories",
            (),
            "cpp_source",
        )
    families: dict[str, tuple[str, ...]] = {}
    gaps: list[str] = []
    compile_paths = tuple(sorted(str(item.get("path")) for item in catalog.compile_commands
                                 if PurePosixPath(str(item.get("path"))).name == "compile_commands.json"))
    accepted = None
    if len(compile_paths) == 1:
        payload = _safe_catalog_file(catalog, compile_paths[0], limit=8 * 1024 * 1024)
        try:
            document = json.loads(payload.decode("utf-8")) if payload is not None else None
            if isinstance(document, list) and any(
                isinstance(item, Mapping)
                and item.get("file")
                and not _is_cppcheck_vendor_path(str(item.get("file")))
                for item in document
            ):
                accepted = compile_paths[0]
        except (UnicodeError, json.JSONDecodeError):
            accepted = None
        if accepted is None:
            gaps.append("cataloged compile_commands.json was invalid or exceeded the 8 MiB acceptance bound")
    elif len(compile_paths) > 1:
        gaps.append("multiple compile_commands.json files were cataloged; no ambiguous build metadata was selected")
    if accepted is not None:
        families["compile_database"] = (accepted,)
        mode = "sanitized compile database"
        coverage = "cpp_compile_database"
    else:
        mode = "defensible source mode"
        coverage = "cpp_source_without_build_context"
        gaps.append("build flags, include paths, and macros are unavailable; Cppcheck source-mode coverage is incomplete")
        c_files, _cpp_files, cpp_headers = partition_cppcheck_sources(files, catalog.target_root)
        if cpp_headers:
            families["cpp_headers"] = cpp_headers
            if not c_files:
                families["language"] = ("c++",)
    return Applicability(True, f"catalog contains {len(files)} C/C++ input(s); using {mode}", files,
                         coverage, tuple(gaps), MappingProxyType(families))


# Fixed after the configured profile: inline suppressions honoured, XML v2 report at the one path the
# job reads. The profile (T-5018) never changes these.
CPPCHECK_FIXED_ARGS = ("-j", "2", "--inline-suppr", "--xml", "--xml-version=2", "--output-file=/scratch/output.xml")


def _cppcheck_args(executable: str, selection: Applicability, profile: CppcheckProfile) -> tuple[str, ...]:
    first_party_files = tuple(path for path in selection.files if not _is_cppcheck_vendor_path(path))
    if selection.families.get("compile_database"):
        ignore_args = _cppcheck_vendor_ignore_args(selection.files) if first_party_files else ()
        return (
            executable,
            *profile.argv_fragment,
            *ignore_args,
            *CPPCHECK_FIXED_ARGS,
            "--project=/inputs/compile_commands.json",
        )
    language = ("--language=c++",) if selection.families.get("language") == ("c++",) else ()
    target_files = first_party_files if first_party_files else selection.files[:1]
    return (executable, *profile.argv_fragment, *language, *CPPCHECK_FIXED_ARGS,
            *(_target(path) for path in target_files))


def _pmd(catalog: ScanCatalog) -> Applicability:
    files = _paths(catalog, lambda path, item: supports_path("tool-pmd", path))
    gaps = (
        "dependency classpath was not constructed or downloaded; rules requiring complete external type resolution may be incomplete",
        "PMD source analysis is not JVM bytecode coverage; SpotBugs requires accepted JVM bytecode",
    )
    return Applicability(bool(files), f"catalog contains {len(files)} Java source input(s)" if files else
                         "target catalog contains no Java source files", files, "java_source_ast",
                         gaps if files else ())


def _pmd_args(executable: str, selection: Applicability) -> tuple[str, ...]:
    return (executable, "check", "--no-cache", "--no-progress", "--format", "json",
            "--report-file", "/scratch/output.json", "--rulesets", "/rules/java-security.xml",
            "--file-list", "/inputs/pmd-files.txt")


def _target(path: str) -> str:
    pure = PurePosixPath(path)
    if pure.is_absolute() or ".." in pure.parts:
        raise ValueError(f"catalog path is unsafe: {path}")
    return "/target/" + pure.as_posix()


def _args(*prefix: str, output: str | None = None) -> ArgvBuilder:
    def build(executable: str, selection: Applicability) -> tuple[str, ...]:
        argv = [executable, *prefix]
        if output:
            argv.extend(output.split("\0"))
        argv.extend(_target(path) for path in selection.files)
        return tuple(argv)
    return build


def _gosec_args(executable: str, selection: Applicability) -> tuple[str, ...]:
    """gosec loads Go *packages*: hand it each selected file's package directory, never a file.

    A file argument makes go/packages fail with 'importing dir ".../main.go": cannot find package'.
    Directories are derived from the catalog selection, so every Go package root of any target is
    covered without assuming a layout.
    """
    directories = sorted({PurePosixPath(_target(path)).parent.as_posix() for path in selection.files})
    return (executable, "-fmt=json", "-out=/scratch/output.json", "-no-fail", *directories)


def _blint_args(executable: str, selection: Applicability) -> tuple[str, ...]:
    """blint 3.4.0 has no --format/--output; it writes JSON reports into --reports (blint_report)."""
    return (executable, "--no-banner", "--no-error", "--quiet", "--reports", "/scratch",
            "--src", *(_target(path) for path in selection.files))


def _reject_json_constant(constant: str) -> Any:
    raise ValueError(f"invalid JSON constant: {constant}")


def _json(payload: bytes) -> Any:
    if not payload.strip():
        raise ValueError("scanner output is empty")
    return json.loads(payload.decode("utf-8"), parse_constant=_reject_json_constant)


def _has_rule_id(item: Mapping[str, Any], keys: Iterable[str]) -> bool:
    return any(
        isinstance(item.get(key), (str, int))
        and not isinstance(item.get(key), bool)
        and str(item.get(key)).strip()
        for key in keys
    )


def _collection(document: Any, key: str, expected: type, *, nullable: bool = False) -> Any:
    if not isinstance(document, Mapping) or key not in document:
        raise ValueError(f"native report requires {key}")
    value = document[key]
    if nullable and value is None:
        return expected()
    if not isinstance(value, expected):
        raise ValueError(f"native report has invalid {key}")
    return value


def _extract_error_diagnostics(
    tool_id: str,
    document: Mapping[str, Any],
    *,
    prefix: tuple[str | int, ...] = (),
) -> list[dict[str, Any]]:
    diagnostics: list[dict[str, Any]] = []
    keys = ["error"]
    if tool_id not in {"tool-semgrep", "tool-opengrep"}:
        keys.extend(("errors", "Errors", "processingErrors"))
    if tool_id == "tool-gosec":
        keys.extend(("Golang errors", "GolangErrors"))
    for key in keys:
        value = document.get(key)
        if not value:
            continue
        entries = (list(enumerate(value)) if isinstance(value, list) else
                   list(value.items()) if isinstance(value, Mapping) else [(None, value)])
        for part, error in entries:
            if not error:
                continue
            selector = (json_selector(*prefix, key, part)
                        if part is not None else json_selector(*prefix, key))
            detail = " ".join(str(error).split())[:300]
            diagnostics.append({"gap_only": True, "_native_selector": selector.as_dict(),
                                "coverage_gap": f"{tool_id} reported {key}: {detail}"})
    totals = document.get("totals")
    if tool_id == "tool-phpstan" and isinstance(totals, Mapping):
        err_total = totals.get("errors")
        if type(err_total) is int and err_total > 0 and not document.get("errors"):
            diagnostics.append({
                "gap_only": True,
                "_native_selector": json_selector(*prefix, "totals", "errors").as_dict(),
                "coverage_gap": f"tool-phpstan reported totals.errors={err_total} without error entries",
            })
        file_err_total = totals.get("file_errors")
        if type(file_err_total) is int and file_err_total > 0 and not document.get("files"):
            diagnostics.append({
                "gap_only": True,
                "_native_selector": json_selector(*prefix, "totals", "file_errors").as_dict(),
                "coverage_gap": f"tool-phpstan reported totals.file_errors={file_err_total} with empty files",
            })
    elif tool_id == "tool-phpcs" and isinstance(totals, Mapping):
        err_cnt = totals.get("errors") if type(totals.get("errors")) is int else 0
        warn_cnt = totals.get("warnings") if type(totals.get("warnings")) is int else 0
        if (err_cnt > 0 or warn_cnt > 0) and not document.get("files"):
            diagnostics.append({
                "gap_only": True,
                "_native_selector": json_selector(*prefix, "totals").as_dict(),
                "coverage_gap": f"tool-phpcs reported {err_cnt + warn_cnt} issue(s) in totals with empty files",
            })
    return diagnostics


def _validate_report(tool_id: str, payload: bytes) -> list[dict[str, Any]]:
    """Recognize empty native reports; valid JSON/XML alone is not successful coverage."""
    if tool_id in {"tool-cppcheck", "tool-spotbugs"}:
        root = ET.fromstring(payload.decode("utf-8"))
        expected = "results" if tool_id == "tool-cppcheck" else "BugCollection"
        if root.tag.rsplit("}", 1)[-1] != expected:
            raise ValueError(f"expected native {expected} report")
        if tool_id == "tool-cppcheck" and not any(
                child.tag.rsplit("}", 1)[-1] == "errors" for child in root):
            raise ValueError("Cppcheck report requires errors collection")
        return []
    document = _json(payload)
    if tool_id in {"tool-gitleaks", "tool-hadolint", "tool-psalm", "tool-zizmor", "tool-shellcheck"}:
        keys = ("comments",) if tool_id == "tool-shellcheck" else ("results", "findings", "comments")
        if isinstance(document, list):
            items = document
        else:
            key = next((key for key in keys if isinstance(document, Mapping) and key in document), keys[0])
            items = _collection(document, key, list)
        if not all(isinstance(item, Mapping) for item in items):
            raise ValueError("native result must be an object")
    elif tool_id == "tool-checkov":
        documents = document if isinstance(document, list) else [document]
        if not documents:
            raise ValueError("Checkov report requires check collections")
        for item in documents:
            if _is_checkov_empty_summary(item):
                continue
            results = _collection(item, "results", dict)
            if not any(key in results for key in ("failed_checks", "passed_checks", "skipped_checks")) and not results.get("parsing_errors"):
                raise ValueError("Checkov report requires check collections")
            for key in ("failed_checks", "passed_checks", "skipped_checks", "parsing_errors"):
                if key in results:
                    _collection(results, key, list, nullable=True)
    elif tool_id in {"tool-semgrep", "tool-opengrep"} and isinstance(document, Mapping) and "runs" in document and "results" not in document:
        runs = _collection(document, "runs", list)
        if not runs:
            raise ValueError("SARIF report requires at least one run")
        for run in runs:
            _collection(run, "tool", dict)
            _collection(run, "results", list)
    else:
        key, expected = {
            "tool-semgrep": ("results", list), "tool-opengrep": ("results", list),
            "tool-gosec": ("Issues", list), "tool-mobsfscan": ("results", dict),
            "tool-syft": ("artifacts", list), "tool-grype": ("matches", list),
            "tool-osv-scanner": ("results", list), "tool-trivy": ("Results", list),
            "tool-phpcs": ("files", dict), "tool-phpstan": ("files", dict),
            "tool-pmd": ("files", list), "tool-blint": ("findings", list),
        }[tool_id]
        # Trivy omits Results when no configuration was recognized.
        empty_trivy = (tool_id == "tool-trivy" and isinstance(document, Mapping)
                       and "Results" not in document and type(document.get("SchemaVersion")) is int
                       and isinstance(document.get("ArtifactName"), str)
                       and isinstance(document.get("ArtifactType"), str))
        empty_php_files = (tool_id in {"tool-phpcs", "tool-phpstan"}
                           and isinstance(document, Mapping) and document.get("files") == [])
        if not empty_trivy and not empty_php_files:
            _collection(document, key, expected, nullable=tool_id in {"tool-gosec", "tool-osv-scanner", "tool-trivy"})
        if tool_id in {"tool-semgrep", "tool-opengrep"} and isinstance(document, Mapping):
            if "errors" in document and document["errors"] is not None:
                _collection(document, "errors", list)
            if "paths" in document and document["paths"] is not None:
                paths = _collection(document, "paths", dict)
                if "skipped" in paths and paths["skipped"] is not None:
                    _collection(paths, "skipped", list)
    if isinstance(document, Mapping):
        return _extract_error_diagnostics(tool_id, document)
    if tool_id == "tool-checkov" and isinstance(document, list):
        diagnostics: list[dict[str, Any]] = []
        for idx, item in enumerate(document):
            if isinstance(item, Mapping):
                diagnostics.extend(_extract_error_diagnostics(tool_id, item, prefix=(idx,)))
        return diagnostics
    return []


def _record(item: Mapping[str, Any], *, rule: Iterable[str], message: Iterable[str],
            severity_keys: Iterable[str] = ("severity", "level"), path_keys: Iterable[str] = ("path", "file", "filename"),
            line_keys: Iterable[str] = ("line", "start_line", "lineNumber"), category: str) -> dict[str, Any]:
    def first(keys: Iterable[str], default: Any = None) -> Any:
        for key in keys:
            if key in item and item[key] is not None:
                return item[key]
        return default
    location = item.get("location") if isinstance(item.get("location"), Mapping) else {}
    start = item.get("start") if isinstance(item.get("start"), Mapping) else {}
    return {
        "rule_id": first(rule, "unknown"), "message": first(message, ""),
        "severity": first(severity_keys, "UNKNOWN"), "category": item.get("category", category),
        "path": first(path_keys, location.get("path") or location.get("file")),
        "start_line": first(line_keys, start.get("line") or location.get("line") or 1),
        "end_line": item.get("end_line") or item.get("endLine") or item.get("EndLine") or 1,
        "component": item.get("component"), "package": item.get("package") or item.get("name"),
        "advisory": item.get("advisory") or item.get("vulnerability") or item.get("id"),
        "language": item.get("language"),
        **({"rule_mapping": item["rule_mapping"]} if isinstance(item.get("rule_mapping"), Mapping) else
           ({"rule_mapping": {"cwe": f"CWE-{int(str(item['issue_cwe']['id']).strip())}"}}
            if isinstance(item.get("issue_cwe"), Mapping)
            and str(item["issue_cwe"].get("id") or "").strip().isdigit()
            and int(str(item["issue_cwe"]["id"]).strip()) > 0 else {})),
        **{key: item[key] for key in ("secret", "match", "password", "token") if key in item},
    }


# True scanner categories (``retrieval.observations`` maps each to its observation class). The generic
# ``static_analysis`` category classified as ``other`` and is retired: every parser names its own.
CATEGORY_SECRET, CATEGORY_SHELL_LINT, CATEGORY_SOURCE_SAST = "secret_detection", "shell_lint", "source_sast"
CATEGORY_CONFIG_LINT, CATEGORY_CI_SECURITY = "config_lint", "ci_security"


def _list_records(
    payload: bytes,
    category: str,
    *,
    rule_keys: tuple[str, ...] = ("rule_id", "RuleID", "check_id", "id", "code"),
    path_keys: tuple[str, ...] = ("path", "file", "filename", "File"),
    line_keys: tuple[str, ...] = ("line", "start_line", "lineNumber", "StartLine"),
    end_line_keys: tuple[str, ...] = ("end_line", "endLine", "EndLine"),
) -> list[dict[str, Any]]:
    value = _json(payload)
    key = next((key for key in ("results", "findings", "comments")
                if isinstance(value, Mapping) and key in value), "results")
    items = value if isinstance(value, list) else _collection(value, key, list)
    # Gitleaks reports File/StartLine/EndLine in capitalised keys; read them as well as the lowercase spellings.
    # The category is the scanner's class, never a field of the scanner output.
    records: list[dict[str, Any]] = []
    for index, item in enumerate(items):
        if not isinstance(item, Mapping) or not _has_rule_id(item, rule_keys):
            raise ValueError(f"native list finding {index} requires a rule identifier")
        rec = _record(
            item,
            rule=rule_keys,
            message=("message", "Description", "description", "text"),
            path_keys=path_keys,
            line_keys=line_keys,
            category=category,
        )
        for end_key in end_line_keys:
            if item.get(end_key) is not None:
                rec["end_line"] = item[end_key]
                break
        rec["category"] = category
        rec["_native_selector"] = json_selector(*( () if isinstance(value, list) else (key,)), index).as_dict()
        records.append(rec)
    return records


def _gitleaks_parser(payload: bytes) -> list[dict[str, Any]]:
    return _list_records(payload, CATEGORY_SECRET)


def _psalm_parser(payload: bytes) -> list[dict[str, Any]]:
    """Psalm type and taint findings of PHP source: the category phpstan and phpcs also use."""
    return _list_records(
        payload,
        CATEGORY_SOURCE_SAST,
        rule_keys=("rule_id", "RuleID", "check_id", "id", "code", "type"),
        path_keys=("file_path", "path", "file", "filename", "File", "file_name"),
        line_keys=("line", "start_line", "line_from", "lineNumber", "StartLine"),
        end_line_keys=("end_line", "endLine", "EndLine", "line_to"),
    )


def _hadolint_parser(payload: bytes) -> list[dict[str, Any]]:
    return _list_records(payload, CATEGORY_CONFIG_LINT)


_ZIZMOR_NATIVE_KEYS = ("ident", "determinations", "locations", "ignored")


def _zizmor_target_path(raw_path: str) -> str:
    cleaned = raw_path.strip().replace("\\", "/")
    if cleaned.startswith("//") or ".." in PurePosixPath(cleaned).parts:
        return cleaned
    if cleaned.startswith("/target/") and cleaned != "/target/":
        return posixpath.normpath(cleaned).removeprefix("/target/")
    if cleaned.startswith("/"):
        return cleaned
    if cleaned.startswith("target/") and cleaned != "target/":
        return posixpath.normpath(cleaned).removeprefix("target/")
    return posixpath.normpath(cleaned)


def _zizmor_native_record(
    item: Mapping[str, Any],
    *,
    prefix: tuple[str | int, ...],
    index: int,
) -> dict[str, Any] | None:
    if "ignored" in item:
        if type(item["ignored"]) is not bool:
            raise ValueError(f"Zizmor finding {index} requires a boolean ignored flag")
        if item["ignored"]:
            return None
    rule_id = item.get("ident")
    message = item.get("desc")
    determinations = item.get("determinations")
    raw_severity = determinations.get("severity") if isinstance(determinations, Mapping) else None
    if not (isinstance(rule_id, str) and rule_id.strip()):
        raise ValueError(f"Zizmor finding {index} requires a non-empty ident")
    if not (isinstance(message, str) and message.strip()):
        raise ValueError(f"Zizmor finding {index} requires a non-empty desc")
    if not (isinstance(raw_severity, str) and raw_severity.strip()):
        raise ValueError(f"Zizmor finding {index} requires determinations.severity")

    locations = item.get("locations")
    if not isinstance(locations, list) or not locations:
        raise ValueError(f"Zizmor finding {index} requires a non-empty locations list")
    for loc in locations:
        if not isinstance(loc, Mapping) or not isinstance(loc.get("symbolic"), Mapping):
            raise ValueError(f"Zizmor finding {index} has a malformed location entry")
    primary = [loc for loc in locations if loc["symbolic"].get("kind") == "Primary"]
    if len(primary) != 1:
        raise ValueError(f"Zizmor finding {index} requires exactly one Primary location")

    chosen = primary[0]
    key_obj = chosen["symbolic"].get("key")
    local = key_obj.get("Local") if isinstance(key_obj, Mapping) else None
    if not isinstance(local, Mapping):
        raise ValueError(f"Zizmor finding {index} Primary location requires symbolic.key.Local")
    verbatim = local.get("verbatim_path")
    raw_path = verbatim if isinstance(verbatim, str) and verbatim.strip() else local.get("given_path")
    if not (isinstance(raw_path, str) and raw_path.strip()):
        raise ValueError(f"Zizmor finding {index} Primary location requires verbatim_path or given_path")

    concrete = chosen.get("concrete")
    span = concrete.get("location") if isinstance(concrete, Mapping) else None
    start_pt = span.get("start_point") if isinstance(span, Mapping) else None
    end_pt = span.get("end_point") if isinstance(span, Mapping) else None
    if not (isinstance(start_pt, Mapping) and isinstance(end_pt, Mapping)):
        raise ValueError(f"Zizmor finding {index} Primary location requires concrete start_point and end_point")
    start_row, start_col = start_pt.get("row"), start_pt.get("column")
    end_row, end_col = end_pt.get("row"), end_pt.get("column")
    if any(type(v) is not int or v < 0 for v in (start_row, start_col, end_row, end_col)):
        raise ValueError(f"Zizmor finding {index} Primary location has invalid point coordinates")
    if (end_row, end_col) < (start_row, start_col):
        raise ValueError(f"Zizmor finding {index} Primary location has reversed span coordinates")
    offset_span = span.get("offset_span")
    if offset_span is not None:
        if not isinstance(offset_span, Mapping):
            raise ValueError(f"Zizmor finding {index} Primary location has invalid offset_span")
        start_off, end_off = offset_span.get("start"), offset_span.get("end")
        if any(type(v) is not int or v < 0 for v in (start_off, end_off)) or end_off < start_off:
            raise ValueError(f"Zizmor finding {index} Primary location has invalid offset_span bounds")

    return {
        "rule_id": rule_id.strip(),
        "message": message.strip(),
        "severity": raw_severity.strip().upper(),
        "category": CATEGORY_CI_SECURITY,
        "path": _zizmor_target_path(raw_path),
        "start_line": start_row + 1,
        "end_line": end_row + 1,
        "start_column": start_col + 1,
        "end_column": end_col + 1,
        "_native_selector": json_selector(*prefix, index).as_dict(),
    }


def _zizmor_parser(payload: bytes) -> list[dict[str, Any]]:
    value = _json(payload)
    key = next((key for key in ("results", "findings", "comments")
                if isinstance(value, Mapping) and key in value), "results")
    items = value if isinstance(value, list) else _collection(value, key, list)
    prefix: tuple[str | int, ...] = () if isinstance(value, list) else (key,)
    records: list[dict[str, Any]] = []
    for index, item in enumerate(items):
        if any(native_key in item for native_key in _ZIZMOR_NATIVE_KEYS):
            parsed = _zizmor_native_record(item, prefix=prefix, index=index)
            if parsed is not None:
                records.append(parsed)
            continue
        if not any(
            isinstance(item.get(rule_key), (str, int))
            and not isinstance(item.get(rule_key), bool)
            and str(item.get(rule_key)).strip()
            for rule_key in ("rule_id", "RuleID", "check_id", "id", "code")
        ):
            raise ValueError(f"Zizmor finding {index} has an unrecognized schema")
        records.append({
            **_record(
                item,
                rule=("rule_id", "RuleID", "check_id", "id", "code"),
                message=("message", "Description", "description", "text"),
                path_keys=("path", "file", "filename", "File"),
                line_keys=("line", "start_line", "lineNumber", "StartLine"),
                category=CATEGORY_CI_SECURITY,
            ),
            "category": CATEGORY_CI_SECURITY,
            "_native_selector": json_selector(*prefix, index).as_dict(),
        })
    return records


def _mobsfscan_parser(payload: bytes) -> list[dict[str, Any]]:
    records = []
    for rule_id, result in _json(payload).get("results", {}).items():
        if not isinstance(rule_id, str) or not rule_id.strip() or not isinstance(result, Mapping):
            raise ValueError("mobsfscan rule entry must be an object with non-empty rule id")
        if "metadata" not in result and "files" not in result:
            raise ValueError(f"mobsfscan rule {rule_id} requires metadata or files")
        raw_meta = result.get("metadata")
        if raw_meta is not None and not isinstance(raw_meta, Mapping):
            raise ValueError(f"mobsfscan rule {rule_id} has invalid metadata")
        metadata = raw_meta or {}
        raw_files = result.get("files")
        if raw_files is not None and (not isinstance(raw_files, list) or not all(isinstance(f, Mapping) for f in raw_files)):
            raise ValueError(f"mobsfscan rule {rule_id} has invalid files")
        files = raw_files or [{}]
        for index, item in enumerate(files):
            lines = item.get("match_lines") or [1, 1]
            records.append({
                "rule_id": rule_id, "message": metadata.get("description") or rule_id,
                "severity": metadata.get("severity"), "category": "source_sast",
                "path": item.get("file_path"), "start_line": lines[0], "end_line": lines[-1],
                "_native_selector": json_selector("results", rule_id, "files", index).as_dict()
                    if result.get("files") else json_selector("results", rule_id).as_dict(),
            })
    return records


def _semgrep_trace_node(node: Any) -> dict[str, Any] | None:
    """Extract one location/content node from Semgrep/OpenGrep ``dataflow_trace`` structures."""
    if isinstance(node, list) and len(node) >= 2:
        tag = str(node[0])
        payload = node[1]
        if tag == "CliLoc" and isinstance(payload, list) and payload:
            loc = payload[0] if isinstance(payload[0], Mapping) else {}
            label = str(payload[1]) if len(payload) > 1 and payload[1] is not None else ""
            start = loc.get("start") if isinstance(loc.get("start"), Mapping) else {}
            end = loc.get("end") if isinstance(loc.get("end"), Mapping) else {}
            return {
                "path": loc.get("path"),
                "start_line": start.get("line", 1),
                "end_line": end.get("line", start.get("line", 1)),
                "label": label,
            }
        if tag == "CliCall" and isinstance(payload, list) and len(payload) >= 3:
            # CliCall wraps [[call_loc, call_text], intermediate_vars, inner_node]
            inner = _semgrep_trace_node(payload[2])
            if inner is not None:
                return inner
            if isinstance(payload[0], list) and payload[0] and isinstance(payload[0][0], Mapping):
                loc = payload[0][0]
                label = str(payload[0][1]) if len(payload[0]) > 1 and payload[0][1] is not None else ""
                start = loc.get("start") if isinstance(loc.get("start"), Mapping) else {}
                end = loc.get("end") if isinstance(loc.get("end"), Mapping) else {}
                return {
                    "path": loc.get("path"),
                    "start_line": start.get("line", 1),
                    "end_line": end.get("line", start.get("line", 1)),
                    "label": label,
                }
    if isinstance(node, Mapping):
        loc = node.get("location") if isinstance(node.get("location"), Mapping) else node
        start = loc.get("start") if isinstance(loc.get("start"), Mapping) else {}
        end = loc.get("end") if isinstance(loc.get("end"), Mapping) else {}
        start_line = loc.get("start_line") or start.get("line") or loc.get("line") or 1
        end_line = loc.get("end_line") or end.get("line") or start_line
        label = node.get("content") or node.get("symbol") or node.get("label") or ""
        return {
            "path": loc.get("path") or node.get("path"),
            "start_line": start_line,
            "end_line": end_line,
            "label": str(label),
        }
    return None


def _parse_sarif_code_flows(code_flows: Any) -> dict[str, Any] | None:
    """Extract source, intermediate hops, and sink from SARIF 2.1.0 ``codeFlows``."""
    if not isinstance(code_flows, list) or not code_flows:
        return None
    raw_steps: list[dict[str, Any]] = []
    for flow in code_flows:
        if not isinstance(flow, Mapping):
            continue
        for thread_flow in flow.get("threadFlows") or []:
            if not isinstance(thread_flow, Mapping):
                continue
            for tf_loc in thread_flow.get("locations") or []:
                if not isinstance(tf_loc, Mapping):
                    continue
                loc_obj = tf_loc.get("location") if isinstance(tf_loc.get("location"), Mapping) else tf_loc
                phys = loc_obj.get("physicalLocation") if isinstance(loc_obj.get("physicalLocation"), Mapping) else {}
                artifact_loc = phys.get("artifactLocation") if isinstance(phys.get("artifactLocation"), Mapping) else {}
                region = phys.get("region") if isinstance(phys.get("region"), Mapping) else {}
                uri = artifact_loc.get("uri")
                if isinstance(uri, str) and uri.startswith("file://"):
                    uri = uri.removeprefix("file://")
                msg = loc_obj.get("message") if isinstance(loc_obj.get("message"), Mapping) else {}
                snippet = region.get("snippet") if isinstance(region.get("snippet"), Mapping) else {}
                label = msg.get("text") or snippet.get("text") or ""
                start_line = region.get("startLine", 1)
                end_line = region.get("endLine", start_line)
                raw_steps.append({
                    "path": uri,
                    "start_line": start_line,
                    "end_line": end_line,
                    "label": str(label).strip(),
                })
                if len(raw_steps) >= 32:
                    break
            if raw_steps:
                break
        if raw_steps:
            break
    if not raw_steps:
        return None
    source_loc = dict(raw_steps[0])
    sink_loc = dict(raw_steps[-1])
    middle = raw_steps[1:-1] if len(raw_steps) > 2 else []
    intermediate_vars = [
        {
            "path": hop["path"],
            "start_line": hop["start_line"],
            "end_line": hop["end_line"],
            "symbol": hop["label"],
        }
        for hop in middle
    ]
    steps = []
    for idx, hop in enumerate(raw_steps):
        kind = "source" if idx == 0 else ("sink" if idx == len(raw_steps) - 1 else "step")
        steps.append({
            "index": idx,
            "kind": kind,
            "path": hop["path"],
            "start_line": hop["start_line"],
            "end_line": hop["end_line"],
            "label": hop["label"],
        })
    return {
        "source_location": source_loc,
        "intermediate_vars": intermediate_vars,
        "steps": steps,
        "sink_location": sink_loc,
    }


def _extract_dataflow_trace(item: Mapping[str, Any], extra: Mapping[str, Any]) -> dict[str, Any] | None:
    """Extract normalized taint trace from Semgrep/OpenGrep ``dataflow_trace`` or SARIF ``codeFlows``."""
    raw_trace = extra.get("dataflow_trace") if isinstance(extra.get("dataflow_trace"), Mapping) else None
    if raw_trace is None and isinstance(item.get("dataflow_trace"), Mapping):
        raw_trace = item["dataflow_trace"]
    if raw_trace is not None:
        source_node = _semgrep_trace_node(raw_trace.get("taint_source"))
        sink_node = _semgrep_trace_node(raw_trace.get("taint_sink"))
        inter_raw = raw_trace.get("intermediate_vars")
        intermediate_vars: list[dict[str, Any]] = []
        if isinstance(inter_raw, list):
            for entry in inter_raw[:30]:
                parsed_var = _semgrep_trace_node(entry)
                if parsed_var is not None:
                    intermediate_vars.append({
                        "path": parsed_var["path"],
                        "start_line": parsed_var["start_line"],
                        "end_line": parsed_var["end_line"],
                        "symbol": parsed_var["label"],
                    })
        if source_node is not None or sink_node is not None or intermediate_vars:
            steps: list[dict[str, Any]] = []
            if source_node is not None:
                steps.append({
                    "index": len(steps),
                    "kind": "source",
                    "path": source_node["path"],
                    "start_line": source_node["start_line"],
                    "end_line": source_node["end_line"],
                    "label": source_node["label"],
                })
            for hop in intermediate_vars:
                steps.append({
                    "index": len(steps),
                    "kind": "step",
                    "path": hop["path"],
                    "start_line": hop["start_line"],
                    "end_line": hop["end_line"],
                    "label": hop["symbol"],
                })
            if sink_node is not None:
                steps.append({
                    "index": len(steps),
                    "kind": "sink",
                    "path": sink_node["path"],
                    "start_line": sink_node["start_line"],
                    "end_line": sink_node["end_line"],
                    "label": sink_node["label"],
                })
            return {
                "source_location": source_node,
                "intermediate_vars": intermediate_vars,
                "steps": steps,
                "sink_location": sink_node,
            }
    code_flows = item.get("codeFlows") or extra.get("codeFlows")
    return _parse_sarif_code_flows(code_flows)


def _semgrep_sarif_records(document: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Parse SARIF 2.1.0 output from Semgrep/OpenGrep while preserving ``codeFlows`` and CWE tags."""
    records: list[dict[str, Any]] = []
    sarif_severity = {"error": "ERROR", "warning": "WARNING", "note": "INFO", "none": "LOW"}
    for run_index, run in enumerate(document.get("runs") or []):
        if not isinstance(run, Mapping):
            continue
        driver = run.get("tool", {}).get("driver", {}) if isinstance(run.get("tool"), Mapping) else {}
        rule_meta: dict[str, dict[str, Any]] = {}
        for rule in (driver.get("rules") or []) if isinstance(driver, Mapping) else []:
            if not isinstance(rule, Mapping) or not rule.get("id"):
                continue
            props = rule.get("properties") if isinstance(rule.get("properties"), Mapping) else {}
            tags = [str(tag) for tag in (props.get("tags") or []) if isinstance(tag, str)]
            cwes = [tag for tag in tags if tag.upper().startswith("CWE-")]
            if isinstance(props.get("cwe"), str):
                cwes.append(props["cwe"])
            elif isinstance(props.get("cwe"), list):
                cwes.extend(str(entry) for entry in props["cwe"] if isinstance(entry, str))
            if cwes:
                rule_meta[str(rule["id"])] = {"cwe": list(dict.fromkeys(cwes))}
        for res_index, result in enumerate(run.get("results") or []):
            if not isinstance(result, Mapping) or not _has_rule_id(result, ("ruleId",)):
                raise ValueError(f"SARIF result {res_index} requires a non-empty ruleId")
            raw_rule_id = str(result["ruleId"]).strip()
            msg_obj = result.get("message") if isinstance(result.get("message"), Mapping) else {}
            locs = result.get("locations") or []
            first_loc = locs[0] if locs and isinstance(locs[0], Mapping) else {}
            phys = first_loc.get("physicalLocation") if isinstance(first_loc.get("physicalLocation"), Mapping) else {}
            art = phys.get("artifactLocation") if isinstance(phys.get("artifactLocation"), Mapping) else {}
            reg = phys.get("region") if isinstance(phys.get("region"), Mapping) else {}
            uri = art.get("uri")
            if isinstance(uri, str) and uri.startswith("file://"):
                uri = uri.removeprefix("file://")
            level = str(result.get("level") or "warning").lower()
            record: dict[str, Any] = {
                "rule_id": raw_rule_id[raw_rule_id.index(SEI_CERT_RULE_PREFIX):]
                if SEI_CERT_RULE_PREFIX in raw_rule_id else raw_rule_id,
                "message": msg_obj.get("text") or raw_rule_id,
                "severity": sarif_severity.get(level, "UNKNOWN"),
                "category": "source_sast",
                "path": uri,
                "start_line": reg.get("startLine", 1),
                "end_line": reg.get("endLine", reg.get("startLine", 1)),
                "_native_selector": json_selector("runs", run_index, "results", res_index).as_dict(),
            }
            mapping = dict(rule_meta.get(raw_rule_id, {}))
            res_props = result.get("properties") if isinstance(result.get("properties"), Mapping) else {}
            if isinstance(res_props.get("cwe"), (str, list)):
                mapping["cwe"] = res_props["cwe"]
            if mapping:
                record["rule_mapping"] = mapping
            trace = _parse_sarif_code_flows(result.get("codeFlows"))
            if trace is not None:
                record["dataflow_trace"] = trace
            records.append(record)
        for inv_index, inv in enumerate(run.get("invocations") or []):
            if not isinstance(inv, Mapping):
                continue
            if inv.get("executionSuccessful") is False:
                records.append({
                    "gap_only": True,
                    "_native_selector": json_selector("runs", run_index, "invocations", inv_index).as_dict(),
                    "coverage_gap": "SARIF invocation reported executionSuccessful=false",
                })
            for notif_index, notif in enumerate(inv.get("toolExecutionNotifications") or []):
                if isinstance(notif, Mapping) and str(notif.get("level") or "warning").lower() in {"error", "warning"}:
                    msg = notif.get("message") if isinstance(notif.get("message"), Mapping) else {}
                    detail = " ".join(str(msg.get("text") or notif.get("descriptor") or "notification").split())[:300]
                    records.append({
                        "gap_only": True,
                        "_native_selector": json_selector(
                            "runs", run_index, "invocations", inv_index, "toolExecutionNotifications", notif_index
                        ).as_dict(),
                        "coverage_gap": f"SARIF toolExecutionNotification: {detail}",
                    })
    return records


def _semgrep_parser(payload: bytes) -> list[dict[str, Any]]:
    """Parse Semgrep CE / OpenGrep JSON or SARIF, preserving taint flows, CWE mappings, and coverage gaps."""
    document = _json(payload)
    if isinstance(document, Mapping) and "runs" in document and "results" not in document:
        return _semgrep_sarif_records(document)
    records: list[dict[str, Any]] = []
    for index, item in enumerate(document.get("results", [])):
        if not isinstance(item, Mapping) or not _has_rule_id(item, ("check_id",)):
            raise ValueError(f"Semgrep result {index} requires a non-empty check_id")
        extra = item.get("extra", {}) if isinstance(item.get("extra"), Mapping) else {}
        metadata = extra.get("metadata", {}) if isinstance(extra.get("metadata"), Mapping) else {}
        rule_id = str(item.get("check_id"))
        record: dict[str, Any] = {
            "rule_id": item.get("check_id"), "message": extra.get("message"),
            "severity": extra.get("severity"), "category": "source_sast",
            "path": item.get("path"), "start_line": item.get("start", {}).get("line"),
            "end_line": item.get("end", {}).get("line"),
            "_native_selector": json_selector("results", index).as_dict(),
        }
        if SEI_CERT_RULE_PREFIX in rule_id:
            # Engines prefix rule IDs with the config directory; keep the pack-owned identity and the
            # rule's CERT mapping so the observation resolves to rules/sei-cert/mappings.
            record["rule_id"] = rule_id[rule_id.index(SEI_CERT_RULE_PREFIX):]
            record["rule_mapping"] = {key: metadata[key] for key in SEI_CERT_METADATA if key in metadata}
        elif metadata:
            general_mapping = {
                key: metadata[key]
                for key in ("cwe", "owasp", "category", "subcategory")
                if key in metadata and (
                    isinstance(metadata[key], str)
                    or (isinstance(metadata[key], list) and all(isinstance(v, str) for v in metadata[key]))
                )
            }
            if general_mapping:
                record["rule_mapping"] = general_mapping
        trace = _extract_dataflow_trace(item, extra)
        if trace is not None:
            record["dataflow_trace"] = trace
        records.append(record)
    for index, error in enumerate((document.get("errors") or []) if isinstance(document, Mapping) else []):
        if isinstance(error, Mapping):
            err_path = error.get("path")
            if isinstance(err_path, str) and is_vendor_source_path(
                err_path.removeprefix("/target/").removeprefix("/scratch/inputs/")
            ):
                continue
            location = err_path or error.get("rule_id") or "engine"
            text = " ".join(str(error.get("message") or error.get("type") or "error").split())[:300]
            records.append({"gap_only": True,
                            "_native_selector": json_selector("errors", index).as_dict(),
                            "coverage_gap": f"engine reported {error.get('level', 'error')} for {location}: {text}"})
        elif isinstance(error, str) and error.strip():
            text = " ".join(error.split())[:300]
            records.append({"gap_only": True,
                            "_native_selector": json_selector("errors", index).as_dict(),
                            "coverage_gap": f"engine reported error: {text}"})
        else:
            raise ValueError(f"Semgrep error {index} must be an object or non-empty string")
    paths = document.get("paths", {}) if isinstance(document, Mapping) else {}
    for index, skipped in enumerate((paths.get("skipped") or []) if isinstance(paths, Mapping) else []):
        if isinstance(skipped, Mapping):
            skipped_path = str(skipped.get("path") or "")
            skipped_rel = skipped_path.removeprefix("/target/").removeprefix("/scratch/inputs/")
            skipped_reason = skipped.get("reason")
            if (
                semgrep_skip_not_applicable(skipped_reason)
                or str(skipped_reason or "") == "cli_exclude_flags_match"
                or is_vendor_source_path(skipped_rel)
            ):
                # No rule/language applies or path is an excluded vendor directory: SKIPPED_NA, not a gap.
                records.append({"gap_only": True, "not_applicable_input": skipped_path,
                                "_native_selector": json_selector("paths", "skipped", index).as_dict(),
                                "not_applicable_reason": f"engine skipped target: {skipped_reason}"})
                continue
            records.append({"gap_only": True,
                            "_native_selector": json_selector("paths", "skipped", index).as_dict(),
                            "coverage_gap": f"engine skipped {skipped.get('path')}: {skipped_reason}"})
    return records


# Semgrep/OpenGrep language names (and aliases) a rule's ``languages`` may use for a file suffix.
SEMGREP_SUFFIX_LANGUAGES: Mapping[str, frozenset[str]] = MappingProxyType({
    ".py": frozenset({"python", "py", "python3"}), ".js": frozenset({"javascript", "js"}),
    ".jsx": frozenset({"javascript", "js"}), ".ts": frozenset({"typescript", "ts"}),
    ".tsx": frozenset({"typescript", "ts"}), ".java": frozenset({"java"}),
    ".kt": frozenset({"kotlin", "kt"}), ".go": frozenset({"go", "golang"}),
    ".rs": frozenset({"rust"}), ".c": frozenset({"c"}), ".h": frozenset({"c", "cpp", "c++"}),
    **{suffix: frozenset({"cpp", "c++"}) for suffix in (".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx")},
    ".cs": frozenset({"csharp", "c#"}), ".rb": frozenset({"ruby"}), ".php": frozenset({"php"}),
    ".swift": frozenset({"swift"}), ".sh": frozenset({"bash", "sh"}),
})
_ALL_FILE_LANGUAGES = frozenset({"generic", "regex", "none"})
_INLINE_LANGUAGES = re.compile(r"(?m)^\s*-?\s*languages:\s*\[([^\]]*)\]")
_BLOCK_LANGUAGES = re.compile(r"(?m)^(\s*)-?\s*languages:\s*\n((?:\1\s+-\s*[^\n]+\n?)+)")


def semgrep_rule_languages(rule_files: Iterable[Path]) -> frozenset[str] | None:
    """Languages declared by the configured rule files, or ``None`` when any file is unreadable or
    declares none (then no dropped input can be attributed to a missing rule language)."""
    languages: set[str] = set()
    for path in rule_files:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeError):
            return None
        found = [item for match in _INLINE_LANGUAGES.finditer(text) for item in match.group(1).split(",")]
        found += [line.strip().lstrip("-").strip() for match in _BLOCK_LANGUAGES.finditer(text)
                  for line in match.group(2).splitlines()]
        found = [item.strip().strip("'\"").lower() for item in found if item.strip()]
        if not found:
            return None
        languages.update(found)
    return frozenset(languages)


def semgrep_unscanned_inputs(payload: bytes, given: Iterable[str], rule_languages: frozenset[str] | None,
                             relative: Callable[[str], str]) -> tuple[list[str], list[tuple[str, str]]]:
    """Inputs handed to Semgrep/OpenGrep that it neither scanned nor reported as skipped.

    Semgrep CE omits ``paths.skipped`` unless verbose, so a dropped file would otherwise vanish. A
    dropped file whose language no configured rule declares is SKIPPED_NA (``no rules for
    language``); any other dropped file is a coverage gap.
    """
    document = _json(payload)
    paths = document.get("paths") if isinstance(document, Mapping) else None
    if not isinstance(paths, Mapping) or not isinstance(paths.get("scanned"), list):
        return (["engine did not report scanned paths; per-file Semgrep coverage is unverified"], [])
    accounted = {relative(str(item)) for item in paths["scanned"]}
    accounted |= {relative(str(item.get("path"))) for item in paths.get("skipped") or []
                  if isinstance(item, Mapping)}
    gaps: list[str] = []
    skipped: list[tuple[str, str]] = []
    dropped = sorted(set(given) - accounted)
    for path in dropped:
        if is_vendor_source_path(path):
            skipped.append((path, "excluded third-party/vendor source directory"))
            continue
        names = SEMGREP_SUFFIX_LANGUAGES.get(PurePosixPath(path).suffix.lower(), frozenset())
        if (rule_languages is not None and names and not names & rule_languages
                and not rule_languages & _ALL_FILE_LANGUAGES):
            language = sorted(names)[0]
            skipped.append((path, f"engine did not scan the input: no rules for language {language} "
                                  "in the configured rule packs"))
        else:
            gaps.append(path)
    if gaps:
        sample = ", ".join(gaps[:20]) + (f" (+{len(gaps) - 20} more)" if len(gaps) > 20 else "")
        return ([f"engine did not scan {len(gaps)} given input(s) whose language has configured rules: {sample}"],
                skipped)
    return [], skipped


def semgrep_scanned_inputs(payload: bytes, relative: Callable[[str], str]) -> frozenset[str]:
    """Inputs that Semgrep/OpenGrep reports as read (``paths.scanned``)."""
    document = _json(payload)
    paths = document.get("paths") if isinstance(document, Mapping) else None
    scanned = paths.get("scanned") if isinstance(paths, Mapping) else None
    return frozenset(relative(str(item)) for item in scanned) if isinstance(scanned, list) else frozenset()


def semgrep_language_gaps(tool_id: str, given: Mapping[str, str | None], read: Iterable[str],
                          rule_files: Iterable[Path]) -> list[str]:
    """One gap per language that no loaded rule above ``INFO`` severity names.

    ``given`` maps each selected input to its cataloged language. Rules for every file type
    (``generic``, ``regex``) are not rules for a language and are not counted.
    """
    files: dict[frozenset[str], list[str]] = {}
    for path in given:
        names = SEMGREP_SUFFIX_LANGUAGES.get(PurePosixPath(path).suffix.lower())
        if names:
            files.setdefault(names, []).append(path)
    if not files:
        return []
    rules: list[tuple[frozenset[str], bool]] = []
    try:
        for rule_file in rule_files:
            for rule in yaml.safe_load(rule_file.read_text(encoding="utf-8"))["rules"]:
                rules.append((frozenset(str(name).lower() for name in rule["languages"]),
                              str(rule["severity"]).upper() == "INFO"))
    except (OSError, UnicodeError, yaml.YAMLError, KeyError, TypeError) as exc:
        return [f"{tool_id} rule coverage per language is unknown: a loaded rule file could not be read "
                f"({type(exc).__name__})"]
    read = set(read)
    gaps: list[str] = []
    for names, paths in sorted(files.items(), key=lambda item: sorted(item[0])):
        informational = [info for languages, info in rules if languages & names]
        if not all(informational):
            continue
        language = given[paths[0]] or sorted(names)[0]
        have = (f"only {len(informational)} informational review-signal rule(s) and no security rule"
                if informational else "no rule")
        gaps.append(f"{language} was not assessed by {tool_id}: the loaded rule packs have {have} for it; "
                    f"{len(read.intersection(paths))} of {len(paths)} selected {language} file(s) were read, "
                    "and the absence of findings in them is not evidence of safety")
    return gaps


def _shellcheck_parser(payload: bytes) -> list[dict[str, Any]]:
    """ShellCheck json1; SC1071 (unsupported shell dialect) is SKIPPED_NA for that file, not a finding."""
    value = _json(payload)
    items = value if isinstance(value, list) else value.get("comments", [])
    records: list[dict[str, Any]] = []
    rule_keys = ("rule_id", "RuleID", "check_id", "id", "code")
    for index, item in enumerate(items):
        if not isinstance(item, Mapping):
            raise ValueError(f"ShellCheck finding {index} must be an object")
        selector = json_selector(*( () if isinstance(value, list) else ("comments",)), index).as_dict()
        if shellcheck_unsupported_dialect(item):
            records.append({"gap_only": True, "not_applicable_input": str(item.get("file")),
                            "_native_selector": selector,
                            "not_applicable_reason": "tool-shellcheck reported SC1071: "
                            "ShellCheck only supports sh/bash/dash/ksh scripts"})
            continue
        if not _has_rule_id(item, rule_keys):
            raise ValueError(f"ShellCheck finding {index} requires a rule identifier")
        records.append({**_record(item, rule=rule_keys,
                                  message=("message", "Description", "description", "text"),
                                  category=CATEGORY_SHELL_LINT), "category": CATEGORY_SHELL_LINT,
                        "_native_selector": selector})
    return records


def _gosec_parser(payload: bytes) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for index, item in enumerate(_json(payload).get("Issues") or []):
        if not isinstance(item, Mapping) or not _has_rule_id(item, ("rule_id",)):
            raise ValueError(f"gosec issue {index} requires a non-empty rule_id")
        rec = {
            **_record(item, rule=("rule_id",), message=("details",), path_keys=("file",),
                      line_keys=("line",), category=CATEGORY_SOURCE_SAST),
            "_native_selector": json_selector("Issues", index).as_dict(),
        }
        cwe_obj = item.get("cwe")
        if isinstance(cwe_obj, Mapping) and str(cwe_obj.get("id") or "").strip().isdigit():
            cwe_num = int(str(cwe_obj["id"]).strip())
            if cwe_num > 0:
                rec["rule_mapping"] = {"cwe": f"CWE-{cwe_num}"}
        records.append(rec)
    return records


_CHECKOV_ZERO_COUNT_KEYS = ("passed", "failed", "skipped", "parsing_errors", "resource_count")


def _is_checkov_empty_summary(item: Any) -> bool:
    """Recognize Checkov's zero-resource summary object emitted when no IaC framework matches."""
    return (
        isinstance(item, Mapping)
        and "results" not in item
        and isinstance(item.get("checkov_version"), str)
        and bool(item["checkov_version"].strip())
        and all(type(item.get(key)) is int and item[key] == 0 for key in _CHECKOV_ZERO_COUNT_KEYS)
    )


def _checkov_finding_path(item: Mapping[str, Any]) -> str | None:
    """Resolve Checkov's finding path without turning host paths outside ``/target`` into relative paths."""
    abs_raw = item.get("file_abs_path")
    if isinstance(abs_raw, str) and abs_raw.strip():
        abs_norm = abs_raw.strip().replace("\\", "/")
        if abs_norm.startswith("//"):
            return abs_norm
        if abs_norm.startswith("/"):
            collapsed = posixpath.normpath(abs_norm)
            if collapsed.startswith("/target/") and collapsed != "/target":
                return collapsed.removeprefix("/target/")
            return abs_norm
        if ".." in PurePosixPath(abs_norm).parts:
            return abs_norm
        collapsed_rel = posixpath.normpath(abs_norm)
        if collapsed_rel.startswith("target/") and collapsed_rel != "target":
            return collapsed_rel.removeprefix("target/")
        return collapsed_rel

    rel_raw = item.get("file_path")
    if isinstance(rel_raw, str) and rel_raw.strip():
        rel_norm = rel_raw.strip().replace("\\", "/")
        if rel_norm.startswith("//") or ".." in PurePosixPath(rel_norm).parts:
            return rel_norm
        if rel_norm.startswith("/target/") and rel_norm != "/target/":
            return posixpath.normpath(rel_norm).removeprefix("/target/")
        if rel_norm.startswith("/"):
            stripped = rel_norm.lstrip("/")
            return stripped or rel_norm
        if rel_norm.startswith("target/") and rel_norm != "target/":
            return posixpath.normpath(rel_norm).removeprefix("target/")
        return posixpath.normpath(rel_norm)
    return None


def _checkov_parser(payload: bytes) -> list[dict[str, Any]]:
    value = _json(payload)
    documents = value if isinstance(value, list) else [value]
    result = []
    for document_index, document in enumerate(documents):
        if _is_checkov_empty_summary(document):
            continue
        prefix = (document_index,) if isinstance(value, list) else ()
        for index, item in enumerate(document.get("results", {}).get("failed_checks") or []):
            if not isinstance(item, Mapping) or not _has_rule_id(item, ("check_id",)):
                raise ValueError(f"Checkov failed_check {index} requires a non-empty check_id")
            raw_range = item.get("file_line_range")
            if isinstance(raw_range, list) and raw_range:
                first = raw_range[0] if type(raw_range[0]) is int else 1
                last = raw_range[-1] if type(raw_range[-1]) is int else first
                start_line = max(1, first)
                end_line = max(start_line, last)
            else:
                start_line = end_line = 1
            result.append({
                **_record(item, rule=("check_id",), message=("check_name",),
                          path_keys=(), line_keys=(), category="configuration"),
                "path": _checkov_finding_path(item),
                "start_line": start_line,
                "end_line": end_line,
                "_native_selector": json_selector(*prefix, "results", "failed_checks", index).as_dict(),
            })
    for document_index, document in enumerate(documents):
        if _is_checkov_empty_summary(document):
            continue
        prefix = (document_index,) if isinstance(value, list) else ()
        for index, path in enumerate(document.get("results", {}).get("parsing_errors", []) or []):
            result.append({"gap_only": True, "coverage_gap": f"checkov could not parse {path}",
                           "_native_selector": json_selector(*prefix, "results", "parsing_errors", index).as_dict()})
    return result


def _checkov_parsing_errors(documents: Iterable[Any]) -> list[str]:
    return sorted({str(path) for document in documents
                   if isinstance(document, Mapping) and not _is_checkov_empty_summary(document)
                   for path in document.get("results", {}).get("parsing_errors", []) or []})


def _checkov_reported_paths(payload: bytes) -> set[str]:
    _validate_report("tool-checkov", payload)
    value = _json(payload)
    documents = value if isinstance(value, list) else [value]
    reported: set[str] = set()
    for document in documents:
        if not isinstance(document, Mapping) or _is_checkov_empty_summary(document):
            continue
        results = document.get("results", {})
        for key in ("passed_checks", "failed_checks", "skipped_checks"):
            for item in results.get(key, []) or []:
                if not isinstance(item, Mapping):
                    continue
                resolved = _checkov_finding_path(item)
                if resolved and not resolved.startswith("/"):
                    reported.add(resolved)
                elif isinstance(item.get("file_path"), str) and item["file_path"] and not item.get("file_abs_path"):
                    reported.add(item["file_path"])
    reported.update(_checkov_parsing_errors(documents))
    return reported


def checkov_unreported_inputs(payload: bytes, inputs: Iterable[str]) -> list[str]:
    """Planned inputs Checkov ran over but reported no check, skip, or parse error for.

    Checkov is the arbiter of what it recognizes: an input it accepted and produced nothing for is
    not applicable to this step. Its report paths are mount-relative with inconsistent roots
    (``/target/x``, ``/../target/x``, or relative to the framework's common root), so an input
    counts as reported when its path ends with any reported path on a component boundary; an
    ambiguous match errs toward "reported", never toward a false not-applicable claim.
    """
    candidates: set[str] = set()
    for reported in _checkov_reported_paths(payload):
        parts = [part for part in PurePosixPath(reported).parts if part not in {"/", "..", "."}]
        if parts:
            candidates.add("/".join(parts))
            if parts[0] == "target" and len(parts) > 1:
                candidates.add("/".join(parts[1:]))
    return sorted(path for path in inputs
                  if not any(path == candidate or path.endswith("/" + candidate) for candidate in candidates))


def _trivy_parser(payload: bytes) -> list[dict[str, Any]]:
    result = []
    for section_index, section in enumerate(_json(payload).get("Results") or []):
        if not isinstance(section, Mapping):
            raise ValueError(f"Trivy result section {section_index} must be an object")
        misconfigs = section.get("Misconfigurations")
        if misconfigs is not None and not isinstance(misconfigs, list):
            raise ValueError(f"Trivy result section {section_index} has invalid Misconfigurations")
        for index, item in enumerate(misconfigs or []):
            if not isinstance(item, Mapping) or not _has_rule_id(item, ("ID",)):
                raise ValueError(f"Trivy misconfiguration {index} requires a non-empty ID")
            cause = item.get("CauseMetadata") if isinstance(item.get("CauseMetadata"), Mapping) else {}
            target = str(section.get("Target", "")).replace("/scratch/inputs/", "")
            result.append({"rule_id": item.get("ID"), "message": item.get("Message") or item.get("Title"),
                           "severity": item.get("Severity"), "category": "configuration",
                           "path": target, "start_line": cause.get("StartLine"),
                           "end_line": cause.get("EndLine"),
                           "_native_selector": json_selector("Results", section_index, "Misconfigurations", index).as_dict()})
    return result


def _syft_parser(payload: bytes) -> list[dict[str, Any]]:
    records = []
    for index, item in enumerate(_json(payload).get("artifacts", [])):
        if not isinstance(item, Mapping) or not _has_rule_id(item, ("name",)):
            raise ValueError(f"Syft artifact {index} requires a non-empty name")
        metadata = item.get("metadata") if isinstance(item.get("metadata"), Mapping) else {}
        locations = item.get("locations")
        if locations is not None and not isinstance(locations, list):
            raise ValueError(f"Syft artifact {index} has invalid locations")
        records.append({
            "rule_id": "software-component", "message": f"{item.get('name')} {item.get('version')}",
            "severity": "INFO", "category": "software_inventory", "package": item.get("name"),
            "component": item.get("id"), "version": item.get("version"), "purl": item.get("purl"),
            "repository_url": item.get("repository_url") or metadata.get("repository")
                              or metadata.get("vcs_url"),
            "raw_selector": f"/artifacts/{index}",
            "_native_selector": json_selector("artifacts", index).as_dict(),
            "path": next((loc.get("path") for loc in (locations or [])
                          if isinstance(loc, Mapping)), None), "start_line": 1,
        })
    return records


def _grype_parser(payload: bytes) -> list[dict[str, Any]]:
    records = []
    for index, item in enumerate(_json(payload).get("matches", [])):
        if not isinstance(item, Mapping):
            raise ValueError(f"Grype match {index} must be an object")
        vuln = item.get("vulnerability")
        if not isinstance(vuln, Mapping) or not _has_rule_id(vuln, ("id",)):
            raise ValueError(f"Grype match {index} requires vulnerability.id")
        artifact = item.get("artifact") if isinstance(item.get("artifact"), Mapping) else {}
        records.append({
            "rule_id": vuln.get("id"),
            "message": vuln.get("description") or vuln.get("id"),
            "severity": vuln.get("severity"), "category": "vulnerability_matching",
            "package": artifact.get("name"), "component": artifact.get("id"),
            "advisory": vuln.get("id"),
            "_native_selector": json_selector("matches", index).as_dict(),
        })
    return records


def _osv_parser(payload: bytes) -> list[dict[str, Any]]:
    records = []
    for result_index, result in enumerate(_json(payload).get("results") or []):
        if not isinstance(result, Mapping) or ("packages" not in result and "source" not in result):
            raise ValueError(f"OSV result {result_index} requires packages or source")
        packages = result.get("packages")
        if packages is not None and not isinstance(packages, list):
            raise ValueError(f"OSV result {result_index} has invalid packages")
        source = result.get("source") if isinstance(result.get("source"), Mapping) else {}
        for package_index, package in enumerate(packages or []):
            if not isinstance(package, Mapping):
                raise ValueError(f"OSV package {package_index} must be an object")
            vulns = package.get("vulnerabilities")
            if vulns is not None and not isinstance(vulns, list):
                raise ValueError(f"OSV package {package_index} has invalid vulnerabilities")
            pkg_meta = package.get("package") if isinstance(package.get("package"), Mapping) else {}
            for index, vulnerability in enumerate(vulns or []):
                if not isinstance(vulnerability, Mapping) or not _has_rule_id(vulnerability, ("id",)):
                    raise ValueError(f"OSV vulnerability {index} requires a non-empty id")
                records.append({
                    "rule_id": vulnerability.get("id"),
                    "message": vulnerability.get("summary") or vulnerability.get("id"),
                    "severity": "UNKNOWN", "category": "vulnerability_matching",
                    "package": pkg_meta.get("name"),
                    "advisory": vulnerability.get("id"),
                    "path": source.get("path"), "start_line": 1,
                    "_native_selector": json_selector("results", result_index, "packages", package_index,
                                                       "vulnerabilities", index).as_dict(),
                })
    return records


def _xml_results(root: ET.Element, local_name: str):
    ordinals: dict[str, int] = {}
    for element in root.iter():
        ordinal = ordinals.get(element.tag, 0)
        ordinals[element.tag] = ordinal + 1
        if element.tag.rsplit("}", 1)[-1] == local_name:
            yield element, xml_selector(element, ordinal).as_dict()


def _spotbugs_parser(payload: bytes) -> list[dict[str, Any]]:
    root = ET.fromstring(payload.decode("utf-8"))
    records = []
    for bug, selector in _xml_results(root, "BugInstance"):
        bug_type = (bug.get("type") or "").strip()
        if not bug_type:
            raise ValueError("SpotBugs BugInstance requires a non-empty type attribute")
        source = next((item for item in bug if item.tag.rsplit("}", 1)[-1] == "SourceLine"), None)
        records.append({"rule_id": bug.get("type"), "message": (bug.findtext("LongMessage") or bug.get("type")),
                        "severity": bug.get("priority"), "category": "source_sast",
                        "path": source.get("sourcepath") if source is not None else None,
                        "start_line": source.get("start") if source is not None else 1,
                        "end_line": source.get("end") if source is not None else 1,
                        "_native_selector": selector})
    for error, selector in _xml_results(root, "Errors"):
        if list(error) or any(int(error.get(key, "0")) > 0 for key in ("errors", "totalErrors", "missingClasses")):
            detail = " ".join(" ".join(error.itertext()).split())[:300]
            records.append({"gap_only": True, "_native_selector": selector,
                            "coverage_gap": f"SpotBugs reported analysis errors: {detail or error.attrib}"})
    for tag in ("Error", "MissingClass"):
        for error, selector in _xml_results(root, tag):
            detail = " ".join(" ".join(error.itertext()).split())[:300]
            records.append({"gap_only": True, "_native_selector": selector,
                            "coverage_gap": f"SpotBugs reported {tag}: {detail or error.attrib}"})
    return records


BLINT_REPORT = "/scratch/blint-report.json"
TRIVY_EMBEDDED_CHECKS = ("Trivy misconfiguration checks are the set embedded in the pinned Trivy binary; "
                         "the online checks bundle is never fetched (--skip-check-update)")


def _collect_blint(scratch: Path) -> None:
    blint_report.write(scratch, scratch / PurePosixPath(BLINT_REPORT).name)


def _blint_parser(payload: bytes) -> list[dict[str, Any]]:
    """Assembled blint reports; no per-binary metadata at all means nothing was analyzed (a gap)."""
    document = _json(payload)
    records: list[dict[str, Any]] = []
    for index, item in enumerate(document.get("findings", [])):
        if not isinstance(item, Mapping) or not _has_rule_id(item, ("id",)):
            raise ValueError(f"blint finding {index} requires a non-empty id")
        records.append({
            "rule_id": item.get("id"), "message": item.get("title") or item.get("id"),
            "severity": item.get("severity"), "category": "binary_hardening",
            "path": item.get("filename") or item.get("exe_name"), "start_line": 1, "end_line": 1,
            "_native_selector": item.get("_native_selector", json_selector("findings", index).as_dict()),
            "_native_report": item.get("_native_report"),
        })
    if document.get("truncated"):
        records.append({"gap_only": True, "coverage_gap": "blint report assembly was truncated"})
    skipped = document.get("skipped_metadata") or []
    records.extend({"gap_only": True, "coverage_gap": (
        f"blint hardening properties were not read for {item['report'].removesuffix(blint_report.METADATA_SUFFIX)}: "
        f"its {item['size_bytes']}-byte report exceeds the {blint_report.MAX_METADATA_BYTES}-byte limit")}
        for item in skipped)
    if not document.get("analyzed") and not skipped:
        records.append({"gap_only": True,
                        "coverage_gap": "blint produced no per-binary analysis report for the selected binaries"})
    return records


def _trivy_stderr_gaps(stderr: bytes) -> list[str]:
    text = stderr[-65_536:].decode("utf-8", "replace")
    if "failed to download checks bundle" in text:
        return ["Trivy attempted a checks-bundle download and fell back to its embedded checks"]
    return []


def _cppcheck_parser(payload: bytes) -> list[dict[str, Any]]:
    root = ET.fromstring(payload.decode("utf-8"))
    records = []
    gap_ids = {"missingInclude", "missingIncludeSystem", "noValidConfiguration", "toomanyconfigs"}
    input_errors = {"missingFile": "input could not be opened", "syntaxError": "input could not be fully parsed"}
    for error, selector in _xml_results(root, "error"):
        rule = (error.get("id") or "").strip()
        if not rule:
            raise ValueError("Cppcheck error element requires a non-empty id attribute")
        location = next((item for item in error if item.tag.rsplit("}", 1)[-1] == "location"), None)
        location_path = location.get("file") if location is not None else None
        if rule in input_errors:
            input_file = error.get("file0")
            path = location_path or input_file
            if _is_cppcheck_vendor_path(location_path) or _is_cppcheck_vendor_path(input_file):
                continue
            subject = f"{path}; input {input_file}" if input_file and input_file != path else path
            records.append({"gap_only": True, "rule_id": rule, "path": location_path, "_native_selector": selector,
                            "coverage_gap": f"Cppcheck {rule}: {input_errors[rule]}" +
                                            (f" ({subject})" if subject else "")})
            continue
        if _is_cppcheck_vendor_path(location_path):
            continue
        record = {
            "rule_id": rule, "message": error.get("verbose") or error.get("msg", ""),
            "severity": error.get("severity", "UNKNOWN"), "category": "source_sast",
            "path": location_path,
            "start_line": location.get("line") if location is not None else 1,
            "end_line": location.get("line") if location is not None else 1,
            "language": "C/C++",
            "_native_selector": selector,
        }
        cwe = str(error.get("cwe") or "").strip()
        if cwe.isdigit() and int(cwe) > 0:
            # Cppcheck reports the CWE id as a bare number (``deallocuse`` carries 416).
            record["rule_mapping"] = {"cwe": f"CWE-{int(cwe)}"}
        if rule in gap_ids:
            record["coverage_gap"] = f"Cppcheck {rule}: {record['message']}"
            record["gap_only"] = True
        records.append(record)
    return records


def _pmd_parser(payload: bytes) -> list[dict[str, Any]]:
    value = _json(payload)
    if "configurationErrors" in value and value["configurationErrors"] is not None:
        _collection(value, "configurationErrors", list)
    if value.get("configurationErrors"):
        raise ValueError("PMD reported a ruleset configuration error")
    records: list[dict[str, Any]] = []
    for file_index, document in enumerate(value.get("files", [])):
        if not isinstance(document, Mapping):
            raise ValueError(f"PMD file entry {file_index} must be an object")
        path = document.get("filename")
        violations = document.get("violations", [])
        if not isinstance(violations, list):
            raise ValueError(f"PMD file entry {file_index} has invalid violations")
        for index, item in enumerate(violations):
            if not isinstance(item, Mapping) or not _has_rule_id(item, ("rule",)):
                raise ValueError(f"PMD violation {index} requires a non-empty rule")
            priority = item.get("priority")
            pmd_severity = {
                1: "CRITICAL", 2: "HIGH", 3: "MEDIUM", 4: "LOW", 5: "LOW",
                "1": "CRITICAL", "2": "HIGH", "3": "MEDIUM", "4": "LOW", "5": "LOW",
            }.get(priority, "UNKNOWN")
            records.append({
                "rule_id": item.get("rule", "pmd"), "message": item.get("description", ""),
                "severity": pmd_severity, "category": "source_sast",
                "path": path, "start_line": item.get("beginline", 1), "end_line": item.get("endline", 1),
                "language": "Java",
                "_native_selector": json_selector("files", file_index, "violations", index).as_dict(),
            })
        proc_errors = document.get("processingErrors", [])
        if not isinstance(proc_errors, list):
            raise ValueError(f"PMD file entry {file_index} has invalid processingErrors")
        for index, error in enumerate(proc_errors):
            if not isinstance(error, Mapping):
                raise ValueError(f"PMD processingError {index} must be an object")
            records.append({"rule_id": "pmd-processing-error", "message": error.get("msg", ""),
                            "severity": "ERROR", "category": "tool_diagnostic", "path": path,
                            "start_line": 1, "end_line": 1,
                            "coverage_gap": f"PMD could not process {path}", "gap_only": True,
                            "_native_selector": json_selector("files", file_index, "processingErrors", index).as_dict()})
    return records


def _phpstan_parser(payload: bytes) -> list[dict[str, Any]]:
    records = []
    for path, value in (_json(payload).get("files") or {}).items():
        messages = _collection(value, "messages", list)
        for index, message in enumerate(messages):
            if not isinstance(message, Mapping) or "message" not in message:
                raise ValueError(f"PHPStan message {index} for {path} requires a message field")
            records.append({"rule_id": message.get("identifier", "phpstan"), "message": message.get("message"),
                            "severity": "ERROR", "category": "source_sast", "path": path,
                            "start_line": message.get("line", 1),
                            "_native_selector": json_selector("files", path, "messages", index).as_dict()})
    return records


def _phpcs_parser(payload: bytes) -> list[dict[str, Any]]:
    records = []
    for path, value in (_json(payload).get("files") or {}).items():
        messages = _collection(value, "messages", list)
        for index, message in enumerate(messages):
            if not isinstance(message, Mapping) or "message" not in message:
                raise ValueError(f"PHPCS message {index} for {path} requires a message field")
            records.append({"rule_id": message.get("source", "phpcs"), "message": message.get("message"),
                            "severity": message.get("type", "WARNING"), "category": "source_sast", "path": path,
                            "start_line": message.get("line", 1),
                            "_native_selector": json_selector("files", path, "messages", index).as_dict()})
    return records


def _registry() -> dict[str, ToolAdapter]:
    lang = lambda tool_id, label: _select_files("source_files", lambda p, i: supports_path(tool_id, p),
                                                missing=f"target catalog contains no {label} source")
    dockerfiles = _select_files("dockerfiles", lambda p, i: supports_path("tool-hadolint", p),
                                missing="target catalog contains no Dockerfiles")
    iac = _select_files("iac_files", lambda p, i: supports_path("tool-trivy", p),
                        missing="target catalog contains no supported IaC files")
    workflows = _select_files("workflows", lambda p, i: supports_path("tool-zizmor", p),
                              missing="target catalog contains no GitHub Actions workflows")
    # Every lockfile/manifest osv-scanner extracts offline, in any project root; each input's
    # ecosystem is checked against the synchronized snapshot before launch (job._osv_split_by_snapshot).
    manifests = _select_files("dependency_lockfiles", lambda p, i: supports_path("tool-osv-scanner", p),
                              missing="target catalog contains no lockfile or manifest osv-scanner extracts offline")
    adapters = [
        ToolAdapter("tool-gitleaks", "secrets", frozenset({0, 1}), "/scratch/output.json", _gitleaks,
                    lambda exe, sel: (exe, "dir", "/target", "--config", GITLEAKS_RULES_FILE, "--no-banner", "--redact",
                                      "--report-format", "json",
                                      "--report-path", "/scratch/output.json", "--exit-code", "1"), _gitleaks_parser,
                    ("worktree only; git history is excluded",)),
        ToolAdapter("tool-semgrep", "source_sast", frozenset({0}), "/scratch/output.json", _all_source,
                    _args("scan", "--disable-version-check", "--metrics", "off", "--config", "/rules/security.yml",
                          "--config", "/rules/review-signals.yml", "--config", "/rules/banned-functions.yml",
                          "--config", SEI_CERT_MOUNT, *SEMGREP_VENDOR_EXCLUDE_ARGS, "--json",
                          "--output", "/scratch/output.json"), _semgrep_parser,
                    SEI_CERT_LIMITATIONS),
        ToolAdapter("tool-opengrep", "source_sast", frozenset({0}), "/scratch/output.json", _sei_cert_source,
                    _args("scan", "--disable-version-check", "--config", SEI_CERT_MOUNT, "--config", "/rules/review-signals.yml",
                          "--config", "/rules/banned-functions.yml", *SEMGREP_VENDOR_EXCLUDE_ARGS,
                          "--json", "--output", "/scratch/output.json"),
                    _semgrep_parser,
                    ("runs the SEI CERT rule pack, the review-signal rules and the banned-function rules; the Semgrep security baseline is Semgrep-specific",
                     *SEI_CERT_LIMITATIONS)),
        ToolAdapter("tool-gosec", "source_sast", frozenset({0, 1}), "/scratch/output.json", lang("tool-gosec", "Go"),
                    _gosec_args, _gosec_parser,
                    ("dependency/build context may be incomplete in offline mode",)),
        ToolAdapter("tool-mobsfscan", "source_sast", frozenset({0, 1}), "/scratch/output.json",
                    lang("tool-mobsfscan", "Java, Kotlin, or Swift"), _args("--json", "-o", "/scratch/output.json"), _mobsfscan_parser),
        ToolAdapter("tool-cppcheck", "source_sast", frozenset({0}), "/scratch/output.xml", _cppcheck,
                    _cppcheck_args, _cppcheck_parser,
                    ("source mode is not compiler-backed analysis; compile metadata is sanitized and never executed",),
                    settings_parser=parse_cppcheck_profile),
        ToolAdapter("tool-pmd", "source_sast", frozenset({0, 4}), "/scratch/output.json", _pmd,
                    _pmd_args, _pmd_parser,
                    ("security-focused ruleset only; general PMD code-quality rules are excluded",)),
        ToolAdapter("tool-shellcheck", "source_sast", frozenset({0, 1}), None, lang("tool-shellcheck", "shell script"),
                    _args("--format", "json1"), _shellcheck_parser),
        ToolAdapter("tool-phpcs", "source_sast", frozenset({0, 1, 2, 3}), None, lang("tool-phpcs", "PHP"),
                    _args("--report=json", "--standard=PSR12"), _phpcs_parser,
                    ("project-specific coding standard is not inferred",)),
        ToolAdapter("tool-phpstan", "source_sast", frozenset({0, 1}), None, lang("tool-phpstan", "PHP"),
                    _args("analyse", "--no-progress", "--error-format=json", "--memory-limit=768M"), _phpstan_parser,
                    ("Composer dependencies are not installed by the scanner",)),
        ToolAdapter("tool-psalm", "source_sast", frozenset({0, 1, 2}), None, lang("tool-psalm", "PHP"),
                    _args("--output-format=json", "--no-progress", "--no-cache"), _psalm_parser,
                    ("project config and installed dependency stubs may be required",)),
        ToolAdapter("tool-spotbugs", "source_sast", frozenset({0}), "/scratch/output.xml", _spotbugs,
                    _args("-textui", "-xml:withMessages", "-output", "/scratch/output.xml"), _spotbugs_parser),
        ToolAdapter("tool-syft", "software_inventory", frozenset({0}), "/scratch/output.json", _syft,
                    lambda exe, sel: (exe, "dir:/target", "--output", "json=/scratch/output.json"), _syft_parser,
                    ("directory coverage is distinct from built artifact or OCI/archive coverage",)),
        ToolAdapter("tool-osv-scanner", "vulnerability_matching", frozenset({0, 1}), "/scratch/output.json", manifests,
                    lambda exe, sel: (exe, "scan", "--experimental-offline", "--format", "json", "--output",
                                      "/scratch/output.json", *sum((("--lockfile", _target(path)) for path in sel.files), ())), _osv_parser),
        ToolAdapter("tool-grype", "vulnerability_matching", frozenset({0}), "/scratch/output.json", _syft,
                    lambda exe, sel: (exe, "sbom:/inputs/syft.json", "--output", "json", "--file", "/scratch/output.json",
                                      "--only-fixed=false"), _grype_parser),
        ToolAdapter("tool-hadolint", "configuration", frozenset({0, 1}), None, dockerfiles,
                    _args("--format", "json"), _hadolint_parser),
        ToolAdapter("tool-checkov", "configuration", frozenset({0, 1}), None, _checkov,
                    _checkov_args, _checkov_parser),
        ToolAdapter("tool-trivy", "configuration", frozenset({0}), "/scratch/output.json",
                    lambda catalog: Applicability(
                        bool(files := tuple(sorted(set(dockerfiles(catalog).files + iac(catalog).files)))),
                        f"catalog contains {len(files)} configuration input(s)" if files else "target catalog contains no Dockerfile or IaC inputs",
                        files, "configuration_files"),
                    lambda exe, sel: (exe, "config", "--skip-version-check", "--skip-check-update",
                                      "--format", "json", "--output", "/scratch/output.json",
                                      "--exit-code", "0", "/scratch/inputs"), _trivy_parser,
                    (TRIVY_EMBEDDED_CHECKS,), stderr_gaps=_trivy_stderr_gaps),
        ToolAdapter("tool-zizmor", "configuration", frozenset({0, 1}), None, workflows,
                    _args("--offline", "--no-exit-codes", "--format", "json"), _zizmor_parser),
        ToolAdapter("tool-blint", "binary_hardening", frozenset({0}), BLINT_REPORT, _blint,
                    _blint_args, _blint_parser, collector=_collect_blint),
    ]
    return {adapter.tool_id: adapter for adapter in adapters}


ADAPTERS: Mapping[str, ToolAdapter] = MappingProxyType(_registry())


def adapter_registry() -> Mapping[str, ToolAdapter]:
    return ADAPTERS
