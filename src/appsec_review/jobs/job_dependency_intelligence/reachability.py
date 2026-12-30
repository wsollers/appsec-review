"""Indexed OSV version matching and vulnerable-symbol / native FFI call-site reachability."""

from __future__ import annotations

import ast
from collections.abc import Mapping, Sequence
from contextlib import closing
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import sqlite3
from typing import Any
from urllib.parse import parse_qsl, unquote

from appsec_review import osv_matching
from appsec_review.jobs.job_dependency_intelligence.advisory_aliases import best_severity, unite_aliases
from appsec_review.jobs.job_dependency_intelligence.archives import MATCH_CANDIDATE, identity_is_candidate
from appsec_review.jobs.job_dependency_intelligence.package_versions import PACKAGE_VERSION_KEYS
from appsec_review.jobs.job_dependency_intelligence.resolution import _ABSENT_VERSION_GRADE, _version_claim
from appsec_review.jobs.job_dependency_intelligence.native_advisories import purl_parts
from appsec_review.python_source import parse_python
from appsec_review.retrieval.source_text import SourceEncodingError, decode_source_text
from appsec_review.storage import file_sha256
from appsec_review.storage.shared import REQUESTS, safe_path


REACHABILITY_SCHEMA = "appsec-review/sca-reachability/1"
OSV_MATCHING_MODES = ("index", "exact", "disabled")
REACHABILITY_SYMBOL = "symbol_reachable"
REACHABILITY_IMPORTED = "package_imported"
REACHABILITY_TRANSITIVE = "transitive_only"
REACHABILITY_UNREACHABLE = "unreachable_in_target"
REACHABILITY_UNKNOWN = "unknown"

PURL_TO_OSV_ECOSYSTEM: Mapping[str, str] = {
    "cargo": "crates.io",
    "cocoapods": "CocoaPods",
    "composer": "Packagist",
    "cran": "CRAN",
    "gem": "RubyGems",
    "github": "GitHub Actions",
    "golang": "Go",
    "hackage": "Hackage",
    "hex": "Hex",
    "maven": "Maven",
    "npm": "npm",
    "nuget": "NuGet",
    "pub": "Pub",
    "pypi": "PyPI",
    "swift": "SwiftURL",
}
DECLARED_TO_OSV_ECOSYSTEM: Mapping[str, str] = {
    "cargo": "crates.io",
    "crates": "crates.io",
    "crates.io": "crates.io",
    "rust": "crates.io",
    "cocoapods": "CocoaPods",
    "composer": "Packagist",
    "packagist": "Packagist",
    "php": "Packagist",
    "cran": "CRAN",
    "gem": "RubyGems",
    "rubygems": "RubyGems",
    "ruby": "RubyGems",
    "github": "GitHub Actions",
    "github actions": "GitHub Actions",
    "github-actions": "GitHub Actions",
    "go": "Go",
    "golang": "Go",
    "gomod": "Go",
    "hackage": "Hackage",
    "hex": "Hex",
    "elixir": "Hex",
    "erlang": "Hex",
    "maven": "Maven",
    "gradle": "Maven",
    "java": "Maven",
    "npm": "npm",
    "node": "npm",
    "nodejs": "npm",
    "javascript": "npm",
    "typescript": "npm",
    "nuget": "NuGet",
    "dotnet": "NuGet",
    "csharp": "NuGet",
    "c#": "NuGet",
    "pub": "Pub",
    "dart": "Pub",
    "flutter": "Pub",
    "pypi": "PyPI",
    "pip": "PyPI",
    "python": "PyPI",
    "swift": "SwiftURL",
    "swifturl": "SwiftURL",
}
_NATIVE_DECLARED_ECOSYSTEMS = frozenset({
    "native", "c", "cpp", "c++", "c_cpp", "c/c++", "conan", "vcpkg",
})
_NATIVE_PURL_TYPES = frozenset({"generic", "conan", "vcpkg"})
_SEMVER_ECOSYSTEMS = frozenset({
    "npm", "crates.io", "Go", "GitHub Actions", "Hex", "Pub", "SwiftURL", "CocoaPods",
})
_UNKNOWN_VERSION_TOKENS = frozenset({
    "unknown", "unspecified", "none", "null", "n/a", "na",
    "latest", "any", "head", "main", "master", "trunk", "dev", "devel",
})
_SNAPSHOT_ID = re.compile(r"sha256-[0-9a-f]{24}")
_SHA256 = re.compile(r"[0-9a-f]{64}")
_DISTRO_PATCH_RE = re.compile(
    r"(?:\+dfsg|\+deb\d*|-ubuntu\d*|-deb\d+|-el\d+|-fc\d+|-r\d+)\b",
    re.IGNORECASE,
)
_FLEX_SEMVER_RE = re.compile(
    r"^[vV]?(0|[1-9]\d*)(?:\.(0|[1-9]\d*))?(?:\.(0|[1-9]\d*))?"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$",
    re.ASCII,
)
_PEP440_RE = re.compile(
    r"^[vV]?(?:(?P<epoch>\d+)!)?"
    r"(?P<release>\d+(?:\.\d+)*)"
    r"(?:[-_.]?(?P<pre_l>a|alpha|b|beta|c|rc|pre|preview)[-_.]?(?P<pre_n>\d+)?)?"
    r"(?:(?:-(?P<post_n1>\d+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>\d+)?))?"
    r"(?:[-_.]?dev[-_.]?(?P<dev_n>\d+)?)?"
    r"(?:\+(?P<local>[A-Za-z0-9][A-Za-z0-9._-]*))?$",
    re.IGNORECASE | re.ASCII,
)
_PEP440_PRE_RANK: Mapping[str, int] = {
    "a": -3, "alpha": -3,
    "b": -2, "beta": -2,
    "c": -1, "rc": -1, "pre": -1, "preview": -1,
}

_VENDOR_SEGMENTS = frozenset({
    "third_party", "third-party", "3rdparty", "vendor", "vendored",
    "external", "externals", "deps", "node_modules", ".venv", "venv",
})
_SOURCE_EXTENSIONS = frozenset({
    ".py", ".pyi", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx",
    ".go", ".rs", ".rb", ".php", ".java", ".kt", ".cs",
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx",
})
_SOURCE_ECOSYSTEM = {
    suffix: ecosystem
    for ecosystem, suffixes in (
        ("PyPI", (".py", ".pyi")), ("npm", (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx")),
        ("Go", (".go",)), ("crates.io", (".rs",)), ("RubyGems", (".rb",)),
        ("Packagist", (".php",)), ("Maven", (".java", ".kt")), ("NuGet", (".cs",)),
        ("native", (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx")),
    )
    for suffix in suffixes
}
_CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)
# Language import extractors (line-oriented, bounded, deterministic)
_JS_IMPORT_RE = re.compile(r"""(?:from|import)\s+['"]([^'"]+)['"]|require\(\s*['"]([^'"]+)['"]\s*\)""")
_GO_IMPORT_RE = re.compile(r"""^\s*(?:import\s+)?(?:[A-Za-z_][A-Za-z0-9_]*\s+)?["']([^"']+)["']""")
_RUST_USE_RE = re.compile(r"^\s*(?:pub\s+)?(?:use|extern\s+crate)\s+([A-Za-z_][A-Za-z0-9_:]*)")
_RUBY_REQUIRE_RE = re.compile(r"""^\s*require(?:_relative)?\s*\(?\s*['"]([^'"]+)['"]""")
_PHP_USE_RE = re.compile(r"^\s*use\s+([A-Za-z_\\][A-Za-z0-9_\\]*)")
_JAVA_IMPORT_RE = re.compile(r"^\s*import\s+(?:static\s+)?([A-Za-z_][A-Za-z0-9_.*]*)\s*;")
_CS_USING_RE = re.compile(r"^\s*using\s+(?:static\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*;")
_C_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*([<"])([^>"]+)[>"]')
_C_HEADER_EXTENSIONS = frozenset({".h", ".hh", ".hpp", ".hxx", ".inc"})
_VENDOR_DIR_SEGMENTS = _VENDOR_SEGMENTS | frozenset({"vendors", "dependencies", "subprojects", "bundled"})
_GENERIC_C_HEADER_BASENAMES = frozenset({
    "alloca.h", "assert.h", "common.h", "compat.h", "compiler.h", "complex.h",
    "config.h", "constants.h", "ctype.h", "debug.h", "defs.h", "dirent.h",
    "dlfcn.h", "endian.h", "errno.h", "error.h", "errors.h", "export.h",
    "fcntl.h", "features.h", "fenv.h", "float.h", "forward.h", "getopt.h",
    "global.h", "globals.h", "helper.h", "helpers.h", "inline.h", "internal.h",
    "inttypes.h", "iso646.h", "limits.h", "locale.h", "log.h", "logging.h",
    "macros.h", "main.h", "malloc.h", "math.h", "mem.h", "memory.h", "mutex.h",
    "os.h", "platform.h", "poll.h", "port.h", "portability.h", "prefix.h",
    "private.h", "pthread.h", "public.h", "sched.h", "search.h", "semaphore.h",
    "setjmp.h", "shared.h", "signal.h", "spawn.h", "status.h", "stdalign.h",
    "stdarg.h", "stdatomic.h", "stdbool.h", "stddef.h", "stdint.h", "stdio.h",
    "stdlib.h", "stdnoreturn.h", "string.h", "strings.h", "syslog.h", "system.h",
    "termios.h", "test.h", "tgmath.h", "thread.h", "threads.h", "time.h",
    "types.h", "uchar.h", "unistd.h", "util.h", "utility.h", "utils.h",
    "utime.h", "version.h", "visibility.h", "wchar.h", "wctype.h",
})

# Native FFI boundary patterns across all 8 required ecosystems:
# C/C++ extern "C" & dlopen, Python ctypes/cffi, Java JNI, C# P/Invoke DllImport/LibraryImport,
# Ruby FFI, Rust extern / #[link], Go cgo, PHP FFI.
_FFI_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("python_ctypes", re.compile(
        r"""\bctypes\.(?:CDLL|WinDLL|OleDLL|PyDLL|cdll\.LoadLibrary|windll\.LoadLibrary)\s*\(\s*['"]?([^'")\s,]+)"""
    )),
    ("python_cffi", re.compile(
        r"""\bffi\.(?:dlopen|cdef)\s*\(\s*['"]?([^'")\s,]+)"""
    )),
    ("csharp_pinvoke", re.compile(
        r"""\[\s*(?:DllImport|LibraryImport)\s*\(\s*['"]([^'"]+)['"](?:[^]]*EntryPoint\s*=\s*['"]([^'"]+)['"])?"""
    )),
    ("csharp_nativelibrary", re.compile(
        r"""\bNativeLibrary\.(?:Load|TryLoad)\s*\(\s*['"]([^'"]+)['"]"""
    )),
    ("java_jni", re.compile(
        r"""\bSystem\.(?:loadLibrary|load)\s*\(\s*['"]([^'"]+)['"]|\bNative\.load\s*\(\s*['"]([^'"]+)['"]"""
    )),
    ("java_jni_method", re.compile(
        r"""\b(?:public|private|protected|static|\s)+native\s+[A-Za-z0-9_<>\[\].]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\("""
    )),
    ("ruby_ffi", re.compile(
        r"""\b(?:ffi_lib|Fiddle\.dlopen)\s*\(?\s*['":]([^'")\s,]+)|\battach_function\s+:([A-Za-z_][A-Za-z0-9_]*)"""
    )),
    ("rust_extern", re.compile(
        r"""#\[\s*link\s*\(\s*name\s*=\s*['"]([^'"]+)['"]|\bextern\s+"C"\s*(?:\{|\s+fn\s+([A-Za-z_][A-Za-z0-9_]*))"""
    )),
    ("go_cgo", re.compile(
        r"""#cgo\s+[^:\n]*LDFLAGS:[^\n]*-l([A-Za-z0-9_+-]+)|\bC\.([A-Za-z_][A-Za-z0-9_]*)\s*\("""
    )),
    ("php_ffi", re.compile(
        r"""\bFFI::(?:cdef|load)\s*\((?:\s*['"][^'"]*['"]\s*,\s*['"]([^'"]+)['"]|\s*['"]([^'"]+)['"])"""
    )),
    ("cpp_extern_c", re.compile(
        r"""\bextern\s+"C"\s*(?:\{|\s+[A-Za-z_][A-Za-z0-9_*\s]+\b([A-Za-z_][A-Za-z0-9_]*)\s*\()|\b(?:dlopen|dlsym)\s*\(\s*[^,)]*['"]([^'"]+)['"]"""
    )),
)


@dataclass(frozen=True, slots=True)
class DependencyIntelligenceSettings:
    """Typed settings extension for OSV version matching and SCA reachability."""

    osv_version_matching: str = "index"
    reachability_enabled: bool = True
    max_source_files: int = 2000
    max_bytes_per_file: int = 524288
    max_call_sites_per_advisory: int = 32
    max_advisories: int = 5000
    max_osv_candidates_per_package: int = 500

    def __post_init__(self) -> None:
        if self.osv_version_matching not in OSV_MATCHING_MODES:
            raise ValueError(
                f"osv_version_matching must be one of {', '.join(OSV_MATCHING_MODES)}: "
                f"{self.osv_version_matching!r}"
            )
        for field_name in ("max_source_files", "max_bytes_per_file", "max_call_sites_per_advisory",
                           "max_advisories", "max_osv_candidates_per_package"):
            val = getattr(self, field_name)
            if type(val) is not int or val < 1:
                raise ValueError(f"dependency-intelligence {field_name} must be a positive integer")
        if type(self.reachability_enabled) is not bool:
            raise ValueError("dependency-intelligence reachability_enabled must be boolean")

    @classmethod
    def from_settings(cls, settings: Mapping[str, Any] | None) -> "DependencyIntelligenceSettings":
        raw = settings if isinstance(settings, Mapping) else {}
        return cls(
            osv_version_matching=str(raw.get("osv_version_matching", "index"))
            if isinstance(raw.get("osv_version_matching", "index"), str)
            else raw.get("osv_version_matching"),  # type: ignore[arg-type]
            reachability_enabled=raw.get("reachability_enabled", True),
            max_source_files=raw.get("max_source_files", 2000),
            max_bytes_per_file=raw.get("max_bytes_per_file", 524288),
            max_call_sites_per_advisory=raw.get("max_call_sites_per_advisory", 32),
            max_advisories=raw.get("max_advisories", 5000),
            max_osv_candidates_per_package=raw.get("max_osv_candidates_per_package", 500),
        )


OsvSnapshotSource = Mapping[str, Any] | None


def _clean_lib_stem(raw: str) -> str:
    base = raw.strip().replace("\\", "/").rsplit("/", 1)[-1]
    base = re.sub(r"\.(?:so|dll|dylib|a|lib|h|hpp|hh|hxx|inc)(?:\.[0-9]+)*$", "", base, flags=re.IGNORECASE)
    if base.lower().startswith("lib") and len(base) > 3:
        return base[3:].casefold()
    return base.casefold()


def _normalize_pkg_token(name: str) -> str:
    cleaned = name.strip().casefold()
    if "/" in cleaned and not cleaned.startswith("@"):
        cleaned = cleaned.rsplit("/", 1)[-1]
    elif cleaned.startswith("@") and "/" in cleaned:
        cleaned = cleaned.split("/", 1)[1]
    if ":" in cleaned:
        cleaned = cleaned.rsplit(":", 1)[-1]
    return re.sub(r"[-_.]+", "_", cleaned).strip("_")


def _candidate_module_stems(package_name: str, purl: str | None, affected_modules: Sequence[str]) -> set[str]:
    stems: set[str] = set()
    for candidate in (package_name, *affected_modules):
        if not candidate:
            continue
        raw = candidate.strip().casefold()
        stems.add(raw)
        norm = _normalize_pkg_token(raw)
        if norm:
            stems.add(norm)
            if norm.startswith("lib") and len(norm) > 3:
                stems.add(norm[3:])
    if purl:
        parsed = purl_parts(purl)
        if parsed is not None:
            norm = _normalize_pkg_token(parsed[1])
            if norm:
                stems.add(norm)
                if norm.startswith("lib") and len(norm) > 3:
                    stems.add(norm[3:])
    return {s for s in stems if len(s) >= 1}


def _is_first_party_source(rel_path: str) -> bool:
    try:
        posix = PurePosixPath(rel_path.replace("\\", "/"))
    except ValueError:
        return False
    if posix.is_absolute() or ".." in posix.parts:
        return False
    lowered_parts = {p.casefold() for p in posix.parts[:-1]}
    if lowered_parts & _VENDOR_SEGMENTS:
        return False
    return posix.suffix.casefold() in _SOURCE_EXTENSIONS


def _python_symbol_uses(
    text: str, rel_path: str, local_modules: set[str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """Resolve only immutable, top-level import bindings; ambiguous scopes fail closed."""
    try:
        tree = parse_python(text)
    except (SyntaxError, ValueError, RecursionError):
        return [], [], [f"reachability_python_parse_failed:{rel_path}"]
    imports: list[dict[str, Any]] = []
    bindings: dict[str, tuple[str, int]] = {}
    invalid: set[str] = set()
    uncertain = False
    top_level_nodes = {id(node) for node in tree.body}

    def root_name(node: ast.AST) -> str | None:
        while isinstance(node, (ast.Attribute, ast.Subscript)):
            node = node.value
        return node.id if isinstance(node, ast.Name) else None

    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            top_level = id(node) in top_level_nodes
            relative = isinstance(node, ast.ImportFrom) and bool(node.level)
            for alias in node.names:
                module = (node.module or "") if isinstance(node, ast.ImportFrom) else alias.name
                local_module = module.split(".")[0] in local_modules or relative
                imports.append({
                    "path": rel_path, "line": node.lineno, "module": module,
                    "symbols": [alias.name] if isinstance(node, ast.ImportFrom) else [],
                    "local_module": local_module,
                })
                local = alias.asname or (alias.name if isinstance(node, ast.ImportFrom)
                                        else alias.name.split(".")[0])
                if alias.name == "*":
                    uncertain = True
                    continue
                qualified = f"{module}.{alias.name}" if isinstance(node, ast.ImportFrom) else (
                    alias.name if alias.asname else local)
                if not top_level or local_module or (
                    local in bindings and bindings[local][0] != qualified
                ):
                    invalid.add(local)
                prior_line = (
                    bindings[local][1]
                    if local in bindings and bindings[local][0] == qualified
                    else node.lineno
                )
                bindings[local] = (qualified, min(prior_line, node.lineno))
        elif isinstance(node, (ast.Name, ast.Attribute, ast.Subscript)) and isinstance(
            node.ctx, (ast.Store, ast.Del)
        ):
            name = root_name(node)
            if name:
                invalid.add(name)
        elif isinstance(node, ast.arg):
            invalid.add(node.arg)
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            invalid.add(node.name)
        elif type(node).__name__ in {"TypeVar", "ParamSpec", "TypeVarTuple"} and isinstance(
            getattr(node, "name", None), str
        ):
            invalid.add(node.name)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            invalid.add(node.name)
        elif isinstance(node, (ast.MatchAs, ast.MatchStar)) and node.name:
            invalid.add(node.name)
        elif isinstance(node, ast.MatchMapping) and node.rest:
            invalid.add(node.rest)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            invalid.update(node.names)
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id in {
            "exec", "eval", "globals", "locals", "vars", "setattr", "delattr",
        }:
            uncertain = True

    calls: list[dict[str, Any]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or uncertain:
            continue
        func = node.func
        members: list[str] = []
        while isinstance(func, ast.Attribute):
            members.append(func.attr)
            func = func.value
        if not isinstance(func, ast.Name) or func.id in invalid or func.id not in bindings:
            continue
        qualified, import_line = bindings[func.id]
        if node.lineno <= import_line:
            continue
        name = ".".join([qualified, *reversed(members)])
        calls.append({"path": rel_path, "line": node.lineno, "qualified_symbol": name})
    gaps = []
    if uncertain or invalid.intersection(bindings):
        gaps.append(f"reachability_python_binding_ambiguous:{rel_path}")
    return imports, calls, gaps


def scan_target_reachability_index(
    *,
    target_root: Path | None,
    partition_files: Sequence[Mapping[str, Any]] = (),
    max_source_files: int = 2000,
    max_bytes_per_file: int = 524288,
) -> dict[str, Any]:
    """Scan bounded first-party target source files for imports, symbol calls, and native FFI boundaries."""
    imports: list[dict[str, Any]] = []
    ffi_sites: list[dict[str, Any]] = []
    bound_calls: list[dict[str, Any]] = []
    gaps: list[str] = []
    source_hashes: dict[str, str] = {}

    if target_root is None or not target_root.is_dir():
        return {"imports": imports, "ffi_sites": ffi_sites,
                "bound_calls": bound_calls, "source_hashes": source_hashes,
                "first_party_headers": [], "vendored_headers": [], "all_target_headers": [],
                "gaps": ["reachability_target_unavailable"]}

    candidates: dict[str, Mapping[str, Any]] = {}
    first_party_headers: set[str] = set()
    vendored_headers: set[str] = set()
    all_target_headers: set[str] = set()
    for entry in partition_files:
        if entry.get("domain", "target") != "target":
            continue
        rel = str(entry.get("path") or "")
        safe_path(target_root, rel)
        norm_rel = rel.replace("\\", "/").strip("/")
        pure_rel = PurePosixPath(norm_rel) if norm_rel else None
        is_hdr = bool(
            pure_rel is not None
            and not pure_rel.is_absolute()
            and ".." not in pure_rel.parts
            and pure_rel.suffix.casefold() in _C_HEADER_EXTENSIONS
        )
        if is_hdr:
            all_target_headers.add(norm_rel)
        if _is_first_party_source(rel):
            if rel in candidates and candidates[rel] != entry:
                raise ValueError("conflicting accepted reachability source identities")
            candidates[rel] = entry
            if is_hdr:
                first_party_headers.add(norm_rel)
        elif is_hdr:
            vendored_headers.add(norm_rel)
    if not candidates:
        gaps.append("reachability_partition_empty: no accepted first-party source files")
    if len(candidates) > max_source_files:
        gaps.append(f"reachability_source_files_truncated: {len(candidates) - max_source_files} files not scanned")

    local_modules = {
        part
        for path in candidates if PurePosixPath(path).suffix.casefold() in {".py", ".pyi"}
        for part in (*PurePosixPath(path).parts[:-1], PurePosixPath(path).stem)
    }
    for rel_path in sorted(candidates)[:max_source_files]:
        entry = candidates[rel_path]
        sha = entry.get("sha256")
        if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
            raise ValueError("reachability source has no accepted SHA-256")
        full_path = safe_path(target_root, rel_path)
        size = full_path.stat().st_size
        if size != entry.get("size_bytes", size):
            raise ValueError(f"accepted reachability source size changed: {rel_path}")
        if size > max_bytes_per_file:
            gaps.append(f"reachability_source_bytes_exceeded: {rel_path}")
            continue
        with full_path.open("rb") as stream:
            raw = stream.read(max_bytes_per_file + 1)
        if len(raw) != size or hashlib.sha256(raw).hexdigest() != sha:
            raise ValueError(f"accepted reachability source bytes changed: {rel_path}")
        try:
            text = decode_source_text(raw).text
        except SourceEncodingError:
            gaps.append(f"reachability_source_encoding_unsupported: {rel_path}")
            continue
        source_hashes[rel_path] = sha
        suffix = PurePosixPath(rel_path).suffix.casefold()
        if suffix in {".py", ".pyi"}:
            python_imports, python_calls, python_gaps = _python_symbol_uses(text, rel_path, local_modules)
            imports.extend(python_imports)
            if suffix == ".py":
                bound_calls.extend(python_calls)
            else:
                gaps.append(f"reachability_symbol_binding_unsupported:{rel_path}")
            gaps.extend(python_gaps)
        else:
            gaps.append(f"reachability_symbol_binding_unsupported:{rel_path}")

        lines = text.splitlines()
        is_c_family = suffix in {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}
        in_c_block_comment = False
        for line_no, line in enumerate(lines, start=1):
            if is_c_family:
                out_chars: list[str] = []
                idx = 0
                in_quote: str | None = None
                while idx < len(line):
                    ch = line[idx]
                    if in_c_block_comment:
                        if line.startswith("*/", idx):
                            out_chars.append("  ")
                            idx += 2
                            in_c_block_comment = False
                            continue
                        out_chars.append(" ")
                        idx += 1
                    elif in_quote is not None:
                        out_chars.append(ch)
                        if ch == "\\" and idx + 1 < len(line):
                            out_chars.append(line[idx + 1])
                            idx += 2
                            continue
                        if ch == in_quote:
                            in_quote = None
                        idx += 1
                    elif line.startswith("//", idx):
                        break
                    elif line.startswith("/*", idx):
                        out_chars.append("  ")
                        idx += 2
                        in_c_block_comment = True
                    else:
                        if ch in {'"', "'"}:
                            in_quote = ch
                        out_chars.append(ch)
                        idx += 1
                line = "".join(out_chars)
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith(("//", "/*", "*")) and "#cgo" not in stripped:
                continue

            for ffi_kind, pattern in _FFI_PATTERNS:
                for match in pattern.finditer(line):
                    groups = [g for g in match.groups() if g]
                    token = groups[0] if groups else ffi_kind
                    extra_sym = groups[1] if len(groups) > 1 else None
                    lib_stem = _clean_lib_stem(token)
                    ffi_sites.append({
                        "path": rel_path,
                        "line": line_no,
                        "ffi_mechanism": ffi_kind,
                        "library_stem": lib_stem,
                        "symbol": extra_sym or token,
                    })

            if suffix in {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}:
                for m_js in _JS_IMPORT_RE.finditer(line):
                    mod = m_js.group(1) or m_js.group(2)
                    if mod and not mod.startswith("."):
                        imports.append({"path": rel_path, "line": line_no, "module": mod, "symbols": []})
            elif suffix == ".go":
                m_go = _GO_IMPORT_RE.match(line)
                if m_go and m_go.group(1) != "C":
                    imports.append({"path": rel_path, "line": line_no, "module": m_go.group(1), "symbols": []})
            elif suffix == ".rs":
                m_rs = _RUST_USE_RE.match(line)
                if m_rs:
                    mod_path = m_rs.group(1)
                    parts = [p for p in mod_path.split("::") if p]
                    sym = parts[-1] if len(parts) > 1 else None
                    imports.append({
                        "path": rel_path, "line": line_no, "module": parts[0] if parts else mod_path,
                        "symbols": [sym] if sym and sym != "*" else [],
                    })
            elif suffix == ".rb":
                m_rb = _RUBY_REQUIRE_RE.match(line)
                if m_rb:
                    imports.append({"path": rel_path, "line": line_no, "module": m_rb.group(1), "symbols": []})
            elif suffix == ".php":
                m_php = _PHP_USE_RE.match(line)
                if m_php:
                    ns = m_php.group(1)
                    parts = [p for p in ns.split("\\") if p]
                    imports.append({
                        "path": rel_path, "line": line_no, "module": "\\".join(parts[:2]) if parts else ns,
                        "symbols": [parts[-1]] if len(parts) > 1 else [],
                    })
            elif suffix in {".java", ".kt"}:
                m_java = _JAVA_IMPORT_RE.match(line)
                if m_java:
                    imp = m_java.group(1)
                    parts = imp.split(".")
                    sym = parts[-1] if parts and parts[-1] != "*" else None
                    imports.append({
                        "path": rel_path, "line": line_no, "module": imp,
                        "symbols": [sym] if sym else [],
                    })
            elif suffix == ".cs":
                m_cs = _CS_USING_RE.match(line)
                if m_cs:
                    imports.append({"path": rel_path, "line": line_no, "module": m_cs.group(1), "symbols": []})
            elif suffix in {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx"}:
                m_inc = _C_INCLUDE_RE.match(line)
                if m_inc:
                    inc_delim, hdr = m_inc.group(1), m_inc.group(2).strip()
                    imports.append({
                        "path": rel_path, "line": line_no,
                        "module": _clean_lib_stem(hdr), "raw_header": hdr,
                        "include_kind": "quote" if inc_delim == '"' else "angle",
                        "symbols": [],
                    })

    return {
        "imports": imports,
        "ffi_sites": ffi_sites,
        "bound_calls": bound_calls,
        "source_hashes": source_hashes,
        "first_party_headers": sorted(first_party_headers),
        "vendored_headers": sorted(vendored_headers),
        "all_target_headers": sorted(all_target_headers),
        "gaps": gaps,
    }


def _extract_osv_symbols_and_modules(
    raw_json: str, ecosystem: str, pkg_name: str, affected_index: int,
) -> tuple[list[str], list[str], list[str], str | None, list[str]]:
    """Extract affected symbols, module paths, CVE aliases, severity and other aliases from raw OSV JSON."""
    symbols: set[str] = set()
    modules: set[str] = set()
    cves: set[str] = set()
    others: set[str] = set()
    severity_label: str | None = None
    try:
        doc = json.loads(raw_json)
    except (ValueError, TypeError):
        return [], [], [], None, []
    if not isinstance(doc, Mapping):
        return [], [], [], None, []

    doc_id = str(doc.get("id") or "")
    if _CVE_RE.fullmatch(doc_id):
        cves.add(doc_id.upper())
    for alias in doc.get("aliases") or ():
        if isinstance(alias, str) and alias.strip():
            if _CVE_RE.fullmatch(alias.strip()):
                cves.add(alias.strip().upper())
            else:
                others.add(alias.strip())

    db_spec = doc.get("database_specific")
    if isinstance(db_spec, Mapping) and isinstance(db_spec.get("severity"), str):
        severity_label = db_spec["severity"].upper()

    wanted = pkg_name.casefold()
    for index, entry in enumerate(doc.get("affected") or ()):
        if index != affected_index:
            continue
        if not isinstance(entry, Mapping):
            continue
        pkg = entry.get("package")
        if isinstance(pkg, Mapping):
            if pkg.get("ecosystem") and pkg.get("ecosystem") != ecosystem:
                continue
            if str(pkg.get("name") or "").casefold() not in {"", wanted}:
                continue
        eco_spec = entry.get("ecosystem_specific")
        if isinstance(eco_spec, Mapping):
            for imp in eco_spec.get("imports") or ():
                if isinstance(imp, Mapping):
                    path_val = imp.get("path")
                    if isinstance(path_val, str) and path_val.strip():
                        modules.add(path_val.strip())
                    for sym in imp.get("symbols") or ():
                        if isinstance(sym, str) and sym.strip():
                            symbol = sym.strip()
                            if isinstance(path_val, str) and path_val.strip():
                                module = path_val.strip()
                                symbol = symbol if symbol.startswith(module + ".") else f"{module}.{symbol}"
                            symbols.add(symbol)
            for func in eco_spec.get("functions") or eco_spec.get("symbols") or ():
                if isinstance(func, str) and func.strip():
                    symbols.add(func.strip())
    return sorted(symbols), sorted(modules), sorted(cves), severity_label, sorted(others)


def _osv_feed_root(repository_root: Path, run_root: Path) -> Path | None:
    from appsec_review.graph.settings import run_configuration
    document = run_configuration(run_root)
    if document is None:
        return None
    configured = Path(document["jobs"]["job_third_party_data_sync"]["steps"]["osv_sync"]["settings"]["feed_root"])
    root = configured if configured.is_absolute() else repository_root / configured
    relative = root.relative_to(repository_root).as_posix()
    if not relative.startswith("data/"):
        raise ValueError("OSV snapshot root is outside repository data")
    return safe_path(repository_root, relative)


def _osv_identity(row: Any) -> dict[str, str] | None:
    if (not isinstance(row, Mapping) or row.get("feed_id") != "osv"
            or not _SNAPSHOT_ID.fullmatch(str(row.get("snapshot_id", "")))
            or not _SHA256.fullmatch(str(row.get("manifest_sha256", "")))):
        return None
    return {"feed_id": "osv", "snapshot_id": str(row["snapshot_id"]), "manifest_sha256": str(row["manifest_sha256"])}


def _read_mapping(path: Path) -> Mapping[str, Any] | None:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, RecursionError):
        return None
    return document if isinstance(document, Mapping) else None


def _run_osv_identity(repository_root: Path, run_root: Path) -> tuple[dict[str, str] | None, str]:
    """The OSV snapshot in the run's receipts, else the current one, or the reason there is none to use.

    The current pointer moves while a run is open, so it counts only for a run whose receipts name no OSV snapshot.
    The caller verifies the bytes.
    """
    try:
        root = _osv_feed_root(repository_root, run_root)
    except KeyError:
        root = None
    if root is None:
        return None, "osv_snapshot_not_admitted"
    recorded: list[dict[str, str]] = []
    for path in sorted((Path(run_root) / REQUESTS / "feed-snapshot").glob("*.json")):
        receipt = _read_mapping(path)
        computation = receipt.get("computation") if receipt is not None else None
        if not isinstance(computation, Mapping):
            return None, "osv_snapshot_unavailable:unreadable_run_receipt"
        if computation.get("feed_id") != "osv":
            continue
        found = _osv_identity(computation)
        if found is None:
            return None, "osv_snapshot_unavailable:unreadable_run_receipt"
        if found not in recorded:
            recorded.append(found)
    if len(recorded) > 1:
        return None, "osv_snapshot_unavailable:conflicting_run_receipts"
    if recorded:
        return recorded[0], ""
    pointer = root / "current.json"
    if not pointer.exists():
        return None, "osv_snapshot_not_admitted"
    found = _osv_identity(_read_mapping(pointer))
    return found, "" if found is not None else "osv_snapshot_unavailable:unreadable_current_pointer"


def _resolve_osv_source(
    repository_root: Path,
    run_root: Path,
    osv_snapshot: OsvSnapshotSource,
    external_input_selection: Mapping[str, Any] | None = None,
) -> tuple[Path | None, Mapping[str, str] | None, str | None]:
    """The claim-selected public feed, else the snapshot this run already recorded.

    The feed sync runs outside a review, so a claim often selects nothing. The run's own shared-artifact receipt
    then names the snapshot its other jobs used. A run whose receipts name none takes the current snapshot, as the
    CVE lookup of this job does, and ``consume_pin`` records it for the rest of the run. A snapshot that cannot be
    read is a named reason; one whose bytes differ from its pin is an error.
    """
    from appsec_review.jobs.artifacts import FEED_SYNC_WORK
    from appsec_review.runtime.artifacts import resolve_artifact_inputs
    from appsec_review.storage.feed_provenance import consume_pin

    pin = osv_snapshot
    if pin is None:
        selections = [row for row in (external_input_selection or {}).get("inputs", ())
                      if row.get("producer") == "job_third_party_data_sync"
                      and row.get("output_kind") == "feed_snapshot" and row.get("selector") == "osv"]
        if not selections:
            for resolved_input in resolve_artifact_inputs(run_root, FEED_SYNC_WORK):
                sync_doc = _read_mapping(resolved_input.path)
                if sync_doc is None:
                    return None, None, "osv_snapshot_unavailable:unreadable_feed_sync_output"
                osv_pub = (
                    sync_doc.get("outputs", {}).get("osv_sync.publish")
                    if isinstance(sync_doc.get("outputs"), Mapping)
                    else None
                )
                pointer = osv_pub.get("pointer") if isinstance(osv_pub, Mapping) else None
                if isinstance(pointer, Mapping) and pointer.get("feed_id") == "osv":
                    selections.append({
                        "status": "available",
                        "identity": {
                            "feed_id": "osv",
                            "snapshot_id": str(pointer.get("snapshot_id", "")),
                            "manifest_sha256": str(pointer.get("manifest_sha256", "")),
                        },
                    })
        if not selections:
            recorded, missing = _run_osv_identity(repository_root, run_root)
            if recorded is None:
                return None, None, missing
            selections = [{"status": "available", "identity": recorded}]
        if len(selections) != 1:
            raise ValueError("conflicting admitted OSV snapshots")
        selected = selections[0]
        if selected["status"] != "available":
            return None, None, f"osv_snapshot_unavailable:{selected['reason']}"
        root = _osv_feed_root(repository_root, run_root)
        if root is None:
            raise ValueError("OSV snapshot has no verified run configuration")
        pin = {**selected["identity"], "directory": str(
            safe_path(root, f"snapshots/{selected['identity']['snapshot_id']}"))}
    if not isinstance(pin, Mapping) or pin.get("feed_id") != "osv":
        raise ValueError("OSV input requires an immutable snapshot pin, not a path or callable")
    if _osv_identity(pin) is None or not isinstance(pin.get("directory"), str):
        raise ValueError("OSV snapshot pin is missing its manifest identity")
    directory = Path(pin["directory"])
    if not directory.is_absolute():
        raise ValueError("OSV snapshot directory must be absolute")
    root = directory.parent.parent
    if directory != safe_path(root, f"snapshots/{pin['snapshot_id']}"):
        raise ValueError("OSV snapshot directory differs from its pin")
    identity = _osv_identity(pin)
    try:
        raw = safe_path(directory, "manifest.json").read_bytes()
    except FileNotFoundError:
        return None, identity, "osv_snapshot_unavailable:snapshot_missing"
    except OSError:
        return None, identity, "osv_snapshot_unavailable:manifest_unreadable"
    if hashlib.sha256(raw).hexdigest() != pin["manifest_sha256"]:
        raise ValueError("OSV snapshot manifest hash mismatch")
    try:
        manifest = json.loads(raw)
    except (ValueError, RecursionError):
        manifest = None
    files = manifest.get("files") if isinstance(manifest, Mapping) else None
    if not isinstance(files, Mapping) or any(
            not isinstance(row, Mapping) or not isinstance(row.get("size_bytes"), int)
            or not isinstance(row.get("sha256"), str) for row in files.values()):
        return None, identity, "osv_snapshot_unavailable:manifest_malformed"
    if manifest.get("feed_id") != "osv" or manifest.get("snapshot_id") != pin["snapshot_id"]:
        raise ValueError("OSV snapshot manifest identity mismatch")
    if any(not safe_path(directory, str(name)).is_file() for name in files):
        return None, identity, "osv_snapshot_unavailable:snapshot_file_missing"
    consume_pin(run_root, pin)
    record = files.get("index/osv.sqlite")
    if record is None:
        return None, identity, "osv_snapshot_index_unavailable"
    path = safe_path(directory, "index/osv.sqlite")
    if path.stat().st_size != record["size_bytes"] or file_sha256(path) != record["sha256"]:
        raise ValueError("OSV snapshot index hash mismatch")
    return path, {**identity, "index_sha256": record["sha256"]}, None


def _coordinate_name(ecosystem: str, name: str) -> str:
    if ecosystem == "PyPI":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name.lower() if ecosystem == "NuGet" else name


def _normalize_declared_ecosystem(raw: object) -> str | None:
    if not isinstance(raw, str):
        return None
    lowered = raw.strip().casefold()
    if not lowered:
        return None
    if lowered in _NATIVE_DECLARED_ECOSYSTEMS:
        return "native"
    return DECLARED_TO_OSV_ECOSYSTEM.get(lowered)


def _strip_leading_v(version: str) -> str:
    stripped = version.strip()
    if len(stripped) >= 2 and stripped[0] in {"v", "V"} and stripped[1].isdigit():
        return stripped[1:]
    return stripped


def _is_concrete_version(version: str) -> bool:
    if not isinstance(version, str):
        return False
    text = version.strip()
    if not text or len(text) > 256 or any(ord(ch) <= 32 for ch in text):
        return False
    if text.casefold() in _UNKNOWN_VERSION_TOKENS:
        return False
    if any(op in text for op in (">=", "<=", "!=", "~=", "==", ">", "<", "^", "~", "*", "|")):
        return False
    if re.fullmatch(r"[vV]?\d+(?:\.(?:\d+|[xX]))*\.[xX]", text) is not None:
        return False
    return any(ch.isdigit() for ch in text)


def _trim_trailing_zeros(parts: Sequence[int]) -> tuple[int, ...]:
    trimmed = list(parts)
    while len(trimmed) > 1 and trimmed[-1] == 0:
        trimmed.pop()
    return tuple(trimmed)


def _semver_key_extended(text: str) -> tuple[tuple[Any, ...], bool] | None:
    match = _FLEX_SEMVER_RE.fullmatch(text.strip())
    if match is None:
        return None
    core = (int(match.group(1)), int(match.group(2) or 0), int(match.group(3) or 0))
    pre_raw = match.group(4)
    has_distro = bool(_DISTRO_PATCH_RE.search(text))
    if pre_raw is None:
        return (*core, 1, ()), has_distro
    pre_parts: list[tuple[int, int, str]] = []
    for token in pre_raw.split("."):
        if token.isdigit():
            if len(token) > 1 and token.startswith("0"):
                return None
            pre_parts.append((0, int(token), ""))
        else:
            pre_parts.append((1, 0, token))
    return (*core, 0, tuple(pre_parts)), has_distro


def _pep440_key(text: str) -> tuple[tuple[Any, ...], bool] | None:
    match = _PEP440_RE.fullmatch(text.strip())
    if match is None:
        return None
    epoch = int(match.group("epoch") or 0)
    release = _trim_trailing_zeros([int(p) for p in match.group("release").split(".")])
    pre_l = match.group("pre_l")
    pre_n = int(match.group("pre_n") or 0)
    post_n_raw = match.group("post_n1") or match.group("post_n2")
    has_post = bool(match.group("post_n1") is not None or match.group("post_l") is not None)
    post_n = int(post_n_raw or 0)
    has_dev = match.group("dev_n") is not None or bool(re.search(r"[-_.]?dev", text, re.I) and "dev" in match.group(0).lower().split("+")[0])
    dev_n = int(match.group("dev_n") or 0)

    if pre_l is None and not has_post and has_dev:
        phase: tuple[Any, ...] = (-2, dev_n)
    elif pre_l is not None:
        pre_rank = _PEP440_PRE_RANK[pre_l.lower()]
        sub = -1 if (has_dev and not has_post) else (1 if has_post else 0)
        sub_dev = -1 if (has_post and has_dev) else 0
        phase = (-1, pre_rank, pre_n, sub, post_n if has_post else dev_n, sub_dev, dev_n if (has_post and has_dev) else 0)
    elif has_post:
        phase = (1, post_n, -1 if has_dev else 0, dev_n)
    else:
        phase = (0,)
    has_local = match.group("local") is not None or bool(_DISTRO_PATCH_RE.search(text))
    return (epoch, release, phase), has_local


def _compare_ecosystem_versions(left: str, right: str, ecosystem: str | None) -> int | None:
    """Conservatively compare two concrete versions within ``ecosystem``, or ``None`` if uncomparable."""
    if not isinstance(left, str) or not isinstance(right, str) or not ecosystem:
        return None
    if len(left) > 256 or len(right) > 256:
        return None
    base_eco = ecosystem.split(":", 1)[0]
    if base_eco == "native":
        from .native_advisories import compare_versions as compare_native_versions
        return compare_native_versions(left, right)
    if base_eco == "PyPI":
        parsed_l, parsed_r = _pep440_key(left), _pep440_key(right)
    elif base_eco in _SEMVER_ECOSYSTEMS:
        parsed_l, parsed_r = _semver_key_extended(left), _semver_key_extended(right)
    elif base_eco in PACKAGE_VERSION_KEYS:
        key = PACKAGE_VERSION_KEYS[base_eco]
        order_l, order_r = key(left.strip()), key(right.strip())
        if order_l is None or order_r is None:
            return None
        if order_l != order_r:
            return -1 if order_l < order_r else 1
        distro = base_eco != "Maven" and (_DISTRO_PATCH_RE.search(left) or _DISTRO_PATCH_RE.search(right))
        return None if distro else 0
    else:
        return None
    if parsed_l is None or parsed_r is None:
        return None
    key_l, local_l = parsed_l
    key_r, local_r = parsed_r
    if key_l < key_r:
        return -1
    if key_l > key_r:
        return 1
    if local_l or local_r:
        return None
    return 0


def _evaluate_osv_range_events(
    range_obj: Mapping[str, Any], version: str, ecosystem: str | None,
) -> tuple[bool | None, str | None]:
    kind = str(range_obj.get("type") or "")
    if kind == "GIT":
        return None, "range_type_unsupported:GIT"
    if kind not in {"SEMVER", "ECOSYSTEM"}:
        return None, f"range_type_unsupported:{kind[:32]}"
    eff_eco = "npm" if kind == "SEMVER" else ecosystem
    if not eff_eco:
        return None, "range_ordering_unsupported:unknown"
    events = range_obj.get("events")
    if not isinstance(events, list) or not events:
        return None, "malformed_range:events"
    if not _is_concrete_version(version):
        return None, f"version_unparseable:{eff_eco}"
    # Validate version parses in eff_eco before evaluating bounds.
    if _compare_ecosystem_versions(version, version, eff_eco) is None and not bool(_DISTRO_PATCH_RE.search(version)):
        return None, f"version_unparseable:{eff_eco}"

    parsed_events: list[tuple[str, str]] = []
    limits: list[str] = []
    saw_introduced = False
    for ev in events:
        if not isinstance(ev, Mapping) or len(ev) != 1:
            return None, "malformed_range:event"
        (ev_kind, ev_val), = ev.items()
        if ev_kind not in {"introduced", "fixed", "last_affected", "limit"} or not isinstance(ev_val, str) or not ev_val.strip():
            return None, "malformed_range:event"
        ev_text = ev_val.strip()
        if ev_kind == "introduced":
            saw_introduced = True
            if ev_text != "0" and _compare_ecosystem_versions("0.0.0", ev_text, "npm" if kind == "SEMVER" else eff_eco) is None:
                return None, f"range_event_unparseable:{eff_eco}"
            parsed_events.append((ev_kind, ev_text))
        elif ev_kind == "limit":
            if ev_text != "*":
                if _compare_ecosystem_versions("0.0.0", ev_text, "npm" if kind == "SEMVER" else eff_eco) is None:
                    return None, f"range_event_unparseable:{eff_eco}"
                limits.append(ev_text)
        else:
            if _compare_ecosystem_versions("0.0.0", ev_text, "npm" if kind == "SEMVER" else eff_eco) is None:
                return None, f"range_event_unparseable:{eff_eco}"
            parsed_events.append((ev_kind, ev_text))
    if not saw_introduced:
        return None, "malformed_range:no_introduced_event"

    if limits:
        under_any_limit = False
        has_unknown_limit = False
        for lim in limits:
            cmp_lim = _compare_ecosystem_versions(version, lim, eff_eco)
            if cmp_lim is None:
                has_unknown_limit = True
            elif cmp_lim < 0:
                under_any_limit = True
        if not under_any_limit:
            return (None, f"version_unparseable:{eff_eco}") if has_unknown_limit else (False, None)

    # Sort events deterministically by version precedence: fixed (0) closes before introduced (1) reopens,
    # and last_affected (2) closes after introduced (1) opened at the same version.
    order_rank = {"fixed": 0, "introduced": 1, "last_affected": 2}
    non_zero: list[tuple[str, str]] = []
    zero_introduced = False
    for ev_kind, ev_text in parsed_events:
        if ev_kind == "introduced" and ev_text == "0":
            zero_introduced = True
        else:
            non_zero.append((ev_kind, ev_text))

    # Insertion sort using _compare_ecosystem_versions (pairwise total order for validated bounds).
    sorted_evs: list[tuple[str, str]] = []
    for item in non_zero:
        inserted = False
        for idx, existing in enumerate(sorted_evs):
            cmp_ev = _compare_ecosystem_versions(item[1], existing[1], eff_eco)
            if cmp_ev is None:
                return None, f"range_event_unparseable:{eff_eco}"
            if cmp_ev < 0 or (cmp_ev == 0 and order_rank[item[0]] < order_rank[existing[0]]):
                sorted_evs.insert(idx, item)
                inserted = True
                break
        if not inserted:
            sorted_evs.append(item)
    if zero_introduced:
        sorted_evs.insert(0, ("introduced", "0"))

    contains = False
    for ev_kind, ev_text in sorted_evs:
        if ev_kind == "introduced":
            if ev_text == "0":
                contains = True
            else:
                cmp_v = _compare_ecosystem_versions(version, ev_text, eff_eco)
                if cmp_v is None:
                    return None, f"version_unparseable:{eff_eco}"
                if cmp_v >= 0:
                    contains = True
        elif ev_kind == "fixed":
            cmp_v = _compare_ecosystem_versions(version, ev_text, eff_eco)
            if cmp_v is None:
                return None, f"version_unparseable:{eff_eco}"
            if cmp_v >= 0:
                contains = False
        elif ev_kind == "last_affected":
            cmp_v = _compare_ecosystem_versions(version, ev_text, eff_eco)
            if cmp_v is None:
                return None, f"version_unparseable:{eff_eco}"
            if cmp_v > 0:
                contains = False
    return contains, None


def _evaluate_advisory_version_bounds(
    version: str | None,
    ecosystem: str | None,
    *,
    fixed_versions: Sequence[str] = (),
    introduced_version: str | None = None,
    last_affected_version: str | None = None,
    affected_versions: Sequence[str] = (),
    ranges: Sequence[Mapping[str, Any]] = (),
) -> tuple[str, list[str]]:
    """Decide whether ``version`` falls inside supplied advisory bounds.

    Returns ``("no_bounds" | "affected" | "not_affected" | "undetermined", gaps)``.
    """
    clean_fixed = [v.strip() for v in fixed_versions if isinstance(v, str) and v.strip()]
    clean_intro = introduced_version.strip() if isinstance(introduced_version, str) and introduced_version.strip() else None
    clean_last = last_affected_version.strip() if isinstance(last_affected_version, str) and last_affected_version.strip() else None
    clean_affected = [v.strip() for v in affected_versions if isinstance(v, str) and v.strip()]
    clean_ranges = [r for r in ranges if isinstance(r, Mapping)]

    if not (clean_fixed or clean_intro or clean_last or clean_affected or clean_ranges):
        return "no_bounds", []
    if not version or not _is_concrete_version(version):
        return "undetermined", [f"version_unparseable:{ecosystem or 'unknown'}"]

    reasons: list[str] = []
    for listed in clean_affected:
        if listed == version or _strip_leading_v(listed) == _strip_leading_v(version):
            return "affected", []
        if ecosystem:
            cmp_eq = _compare_ecosystem_versions(version, listed, ecosystem)
            if cmp_eq == 0:
                return "affected", []

    evaluated_any = False
    for rng in clean_ranges:
        contains, gap = _evaluate_osv_range_events(rng, version, ecosystem)
        if contains is True:
            return "affected", []
        if gap is not None:
            reasons.append(gap)
        else:
            evaluated_any = True

    if clean_fixed or clean_intro or clean_last:
        if not ecosystem:
            reasons.append("range_ordering_unsupported:unknown")
        else:
            synth_events: list[dict[str, str]] = [{"introduced": clean_intro or "0"}]
            for fv in clean_fixed:
                synth_events.append({"fixed": fv})
            if clean_last:
                synth_events.append({"last_affected": clean_last})
            contains, gap = _evaluate_osv_range_events(
                {"type": "ECOSYSTEM", "events": synth_events}, version, ecosystem
            )
            if contains is True:
                return "affected", []
            if gap is not None:
                reasons.append(gap)
            else:
                evaluated_any = True

    if clean_affected and not evaluated_any and not reasons:
        if not ecosystem or _compare_ecosystem_versions(version, version, ecosystem) is None:
            reasons.append(f"version_unparseable:{ecosystem or 'unknown'}")
        else:
            evaluated_any = True

    if reasons:
        return "undetermined", sorted(set(reasons))
    return "not_affected", []


def _evaluate_osv_record_fallback(
    raw_json: object, withdrawn: object, ecosystem: str, name: str, version: str,
) -> tuple[str, int | None, list[str]]:
    """Evaluate an OSV advisory record left undetermined by strict SemVer-only matching."""
    if withdrawn is not None and str(withdrawn).strip():
        return "withdrawn", None, []
    if not isinstance(raw_json, str) or not raw_json:
        return "undetermined", None, ["advisory_record_missing"]
    try:
        doc = json.loads(raw_json)
    except (ValueError, RecursionError):
        return "undetermined", None, ["malformed_advisory_record"]
    if not isinstance(doc, Mapping) or not isinstance(doc.get("affected", []), list):
        return "undetermined", None, ["malformed_advisory_record"]
    if isinstance(doc.get("withdrawn"), str) and doc["withdrawn"].strip():
        return "withdrawn", None, []
    wanted = name.casefold()
    gaps: list[str] = []
    seen = False
    for index, entry in enumerate(doc.get("affected", [])):
        if not isinstance(entry, Mapping):
            gaps.append("malformed_affected_entry")
            continue
        pkg = entry.get("package")
        if not isinstance(pkg, Mapping):
            gaps.append("malformed_affected_entry")
            continue
        if pkg.get("ecosystem") != ecosystem or str(pkg.get("name", "")).casefold() != wanted:
            continue
        seen = True
        versions = entry.get("versions", [])
        ranges = entry.get("ranges", [])
        if not isinstance(versions, list) or not isinstance(ranges, list):
            gaps.append("malformed_affected_entry")
            continue
        if not versions and not ranges:
            gaps.append("affected_entry_has_no_version_data")
            continue
        verdict, entry_gaps = _evaluate_advisory_version_bounds(
            version,
            ecosystem,
            affected_versions=[v for v in versions if isinstance(v, str)],
            ranges=[r for r in ranges if isinstance(r, Mapping)],
        )
        if verdict == "affected":
            return "affected", index, []
        gaps.extend(entry_gaps)
    if not seen:
        gaps.append("affected_entry_missing")
    return ("undetermined", None, sorted(set(gaps))) if gaps else ("not_affected", None, [])


def _package_coordinate(dep: Mapping[str, Any]) -> tuple[str, str, str, str] | None:
    """Keep namespace, release and instance qualifiers; reject conflicting supplied identity."""
    purl = dep.get("purl") if isinstance(dep.get("purl"), str) else None
    version, grade = _version_claim(dep.get("version"), dep.get("version_kind", _ABSENT_VERSION_GRADE))
    if grade is not None and version is None:
        return None
    release = dep.get("release")
    if isinstance(release, Mapping):
        claimed, release_grade = _version_claim(release)
        if claimed is None or (version is not None and version != claimed):
            return None
        version, grade = claimed, release_grade
    version = version or ""
    name = str(dep.get("name") or "").strip()
    raw_eco = dep.get("ecosystem")
    raw_pm = dep.get("package_manager")
    has_eco = isinstance(raw_eco, str) and bool(raw_eco.strip())
    has_pm = isinstance(raw_pm, str) and bool(raw_pm.strip())
    eco = _normalize_declared_ecosystem(raw_eco) if has_eco else None
    pm_eco = _normalize_declared_ecosystem(raw_pm) if has_pm else None
    if (has_eco and eco is None) or (has_pm and pm_eco is None):
        return None
    if has_eco and has_pm and eco != pm_eco:
        return None
    eco = eco or pm_eco
    instance = ""
    if purl:
        if (not purl.startswith("pkg:") or len(purl) > 4096
                or re.search(r"%(?![0-9a-fA-F]{2})", purl)):
            return None
        body, _, subpath = purl[4:].partition("#")
        body, _, query = body.partition("?")
        kind, slash, path = body.partition("/")
        kind_lower = kind.casefold()
        purl_eco = "native" if kind_lower in _NATIVE_PURL_TYPES else PURL_TO_OSV_ECOSYSTEM.get(kind_lower)
        if not slash or not purl_eco or (eco is not None and eco != purl_eco):
            return None
        head, at, release = path.rpartition("@")
        if at and head and "/" not in release:
            path, release = head, unquote(release)
            if not release or (version and version != release):
                return None
            version = release
        parts = [unquote(part) for part in path.split("/")]
        if any(not part or part in {".", ".."} or "/" in part for part in parts):
            return None
        if kind_lower == "github" and len(parts) < 2:
            return None
        full_name = ":".join(parts) if kind_lower == "maven" else "/".join(parts)
        allowed_names = {
            _coordinate_name(purl_eco, full_name),
            _coordinate_name(purl_eco, parts[-1]),
        }
        clean_subpath = unquote(subpath).strip("/") if subpath else ""
        if clean_subpath:
            allowed_names.add(_coordinate_name(purl_eco, f"{full_name}/{clean_subpath}"))
        if name and _coordinate_name(purl_eco, name) not in allowed_names:
            return None
        try:
            qualifiers = parse_qsl(query, keep_blank_values=True, strict_parsing=True)
        except ValueError:
            return None
        if (len(dict(qualifiers)) != len(qualifiers)
                or any(not key or not value for key, value in qualifiers)):
            return None
        name, eco = full_name, purl_eco
        instance = json.dumps([sorted(qualifiers), unquote(subpath)]) if query or subpath else ""
    if not eco or not name or not version or not _is_concrete_version(version):
        return None
    return eco, _coordinate_name(eco, name), version, instance


def _index_case(name: str) -> str:
    """The name as the OSV index compares it: ``COLLATE NOCASE`` folds the ASCII letters only."""
    return name.encode().lower().decode()


def _names_package(reported: str, package: str, ecosystem: str | None, dep: Mapping[str, Any]) -> bool:
    """Whether the name a scanner reports is the package that this dependency was matched as.

    A name with a Maven group, npm scope, vendor or module path must match in full. One advisory often covers a
    library and its forks, which differ in nothing else. A Package URL must also have the ecosystem of the dependency
    and, if it states a version, that version.
    """
    if reported.startswith("pkg:"):
        named = _package_coordinate({"purl": reported, "version": dep.get("version")})
        owner = _package_coordinate({**dep, "name": package, "ecosystem": ecosystem, "purl": None})
        return bool(named and owner and (named[0], _index_case(named[1]), named[2])
                    == (owner[0], _index_case(owner[1]), owner[2]))
    if not re.search(r"[/:]", reported):
        return _normalize_pkg_token(reported) == _normalize_pkg_token(package)
    if ecosystem == "Maven" and ":" not in reported and reported.count("/") == 1:
        reported = reported.replace("/", ":")
    return _index_case(reported) == _index_case(package)


def _dependency_ecosystem_and_name(dep: Mapping[str, Any]) -> tuple[str | None, str, str | None, str | None]:
    coordinate = _package_coordinate(dep)
    purl = dep.get("purl") if isinstance(dep.get("purl"), str) else None
    if coordinate is not None:
        return *coordinate[:3], purl
    return None, str(dep.get("name") or ""), str(dep.get("version") or "") or None, purl


def _is_direct_dependency(dep: Mapping[str, Any]) -> bool:
    if isinstance(dep.get("direct"), bool):
        return bool(dep["direct"])
    rel = str(dep.get("relationship") or dep.get("scope") or "").strip().casefold()
    if rel in {"transitive", "indirect"}:
        return False
    return True


def _is_native_dependency(dep: Mapping[str, Any]) -> bool:
    declared = _normalize_declared_ecosystem(dep.get("ecosystem") or dep.get("package_manager"))
    if declared == "native":
        return True
    if declared is not None:
        return False
    raw_declared = str(dep.get("ecosystem") or dep.get("package_manager") or "").strip()
    if raw_declared:
        return False
    purl = str(dep.get("purl") or "").strip()
    if purl.startswith("pkg:"):
        kind, slash, _ = purl[4:].partition("/")
        if slash and kind.casefold() in _NATIVE_PURL_TYPES:
            return True
        return False
    return bool(dep.get("native_candidates") or dep.get("native_candidate"))


def _verified_manifest_ecosystems(
    sqlite_path: Path, snapshot_identity: Mapping[str, Any] | None,
) -> tuple[str, ...] | None:
    if not isinstance(snapshot_identity, Mapping):
        return None
    manifest_sha = snapshot_identity.get("manifest_sha256")
    if not isinstance(manifest_sha, str) or not re.fullmatch(r"[0-9a-f]{64}", manifest_sha):
        return None
    manifest_path = sqlite_path.parent.parent / "manifest.json"
    if not manifest_path.is_file():
        return None
    raw = manifest_path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != manifest_sha:
        raise ValueError("OSV snapshot manifest hash mismatch")
    manifest = json.loads(raw)
    ecosystems = manifest.get("ecosystems") if isinstance(manifest, Mapping) else None
    if isinstance(ecosystems, list) and all(isinstance(item, str) and item for item in ecosystems):
        return tuple(sorted(set(ecosystems)))
    return None


def _match_osv_indexed(
    sqlite_path: Path,
    dependencies: Sequence[Mapping[str, Any]],
    max_advisories: int,
    *, max_candidates_per_package: int, exact: bool = False,
    manifest_ecosystems: Sequence[str] | None = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    matched: list[dict[str, Any]] = []
    gaps: list[str] = []
    bounds = osv_matching.Bounds(max_advisories_per_package=max_candidates_per_package)
    uri = f"{sqlite_path.as_uri()}?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        osv_matching.require_index(conn)
        for dep in dependencies:
            if _is_native_dependency(dep):
                continue
            eco, pkg_name, version, purl = _dependency_ecosystem_and_name(dep)
            if not eco or not pkg_name or not version:
                gaps.append(f"osv_dependency_identity_incomplete:{dep.get('dependency_id', pkg_name)}")
                continue
            dep_id = str(dep.get("dependency_id") or pkg_name)
            direct = _is_direct_dependency(dep)
            result = osv_matching.match_package(
                conn, eco, pkg_name, version, bounds=bounds,
                manifest_ecosystems=manifest_ecosystems,
            )
            effective_matches = list(result["matches"])
            if not exact and result["undetermined"]:
                persistent_gaps = [
                    gap for gap in result["gaps"]
                    if gap == "snapshot_ecosystems_unrecorded"
                    or gap.startswith(("ecosystem_not_in_snapshot:", "truncated:"))
                    or gap == "version_unusable"
                ]
                unresolved_gaps: list[str] = []
                for undet in result["undetermined"]:
                    adv_id = str(undet["advisory_id"])
                    rec_row = conn.execute(
                        "SELECT withdrawn, raw_json FROM advisory WHERE id = ?", (adv_id,)
                    ).fetchone()
                    if rec_row is None:
                        unresolved_gaps.append("advisory_record_missing")
                        continue
                    fb_status, fb_idx, fb_gaps = _evaluate_osv_record_fallback(
                        rec_row[1], rec_row[0], eco, pkg_name, version,
                    )
                    if fb_status == "affected" and fb_idx is not None:
                        effective_matches.append({
                            "advisory_id": adv_id,
                            "evidence": {"kind": "range", "affected_index": fb_idx},
                        })
                    elif fb_status == "undetermined":
                        unresolved_gaps.extend(fb_gaps or undet.get("gaps", ()))
                effective_matches.sort(key=lambda m: str(m["advisory_id"]))
                gaps.extend(f"osv:{dep_id}:{gap}" for gap in sorted(set([*persistent_gaps, *unresolved_gaps])))
            else:
                gaps.extend(f"osv:{dep_id}:{gap}" for gap in result["gaps"])
            candidate = identity_is_candidate(dep)
            for match in effective_matches:
                if exact and match["evidence"]["kind"] != "versions":
                    gaps.append(f"osv_exact_range_not_evaluated:{dep_id}:{match['advisory_id']}")
                    continue
                if len(matched) >= max_advisories:
                    gaps.append("osv_advisories_truncated")
                    return matched, gaps
                adv_id = match["advisory_id"]
                raw_json = conn.execute("SELECT raw_json FROM advisory WHERE id = ?", (adv_id,)).fetchone()[0]
                symbols, modules, cves, sev, aliases = _extract_osv_symbols_and_modules(
                    raw_json if isinstance(raw_json, str) else "", eco, pkg_name,
                    match["evidence"]["affected_index"],
                )
                matched.append({
                    "advisory_id": str(adv_id),
                    "cve_ids": cves,
                    "aliases": aliases,
                    "package_name": pkg_name,
                    "package_version": version,
                    "purl": purl,
                    "ecosystem": eco,
                    "severity": sev,
                    "direct": direct,
                    "match_source": MATCH_CANDIDATE if candidate else "osv-exact" if exact else "osv-index",
                    "affected_symbols": symbols,
                    "affected_modules": modules,
                    "dependency_ids": [str(dep["dependency_id"])] if dep.get("dependency_id") else [],
                })
    return matched, gaps


def _qualified_advisory_symbols(advisory: Mapping[str, Any]) -> set[str]:
    modules = [str(module) for module in advisory.get("affected_modules") or () if module]
    symbols: set[str] = set()
    for symbol in advisory.get("affected_symbols") or ():
        if not isinstance(symbol, str) or not symbol:
            continue
        if any(symbol.startswith(module + ".") for module in modules):
            symbols.add(symbol)
        elif len(modules) == 1:
            symbols.add(f"{modules[0]}.{symbol}")
    return symbols


def _vendor_root_of(rel_path: str) -> str | None:
    parts = [p for p in rel_path.replace("\\", "/").split("/") if p and p != "."]
    roots = [
        "/".join(parts[:idx + 2])
        for idx, part in enumerate(parts[:-2])
        if part.casefold() in _VENDOR_DIR_SEGMENTS
    ]
    return roots[-1] if roots else None


def _vendor_dir_matches_pkg(dir_name: str, pkg_name: str) -> bool:
    stripped_dir = re.sub(r"[-_.]v?\d+(?:[._-]\d+)*$", "", dir_name.strip(), flags=re.IGNORECASE)
    dir_tok = _normalize_pkg_token(stripped_dir)
    pkg_tok = _normalize_pkg_token(pkg_name)
    if not dir_tok or not pkg_tok:
        return False
    dir_forms = {dir_tok} | ({dir_tok[3:]} if dir_tok.startswith("lib") and len(dir_tok) > 3 else set())
    pkg_forms = {pkg_tok} | ({pkg_tok[3:]} if pkg_tok.startswith("lib") and len(pkg_tok) > 3 else set())
    return bool(dir_forms & pkg_forms)


def _normalize_rel_header_path(raw: object) -> str | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    norm = raw.replace("\\", "/").strip().strip("/")
    if not norm or ":" in norm:
        return None
    pure = PurePosixPath(norm)
    if pure.is_absolute() or any(part in {"", ".", ".."} for part in pure.parts):
        return None
    if pure.suffix.casefold() not in _C_HEADER_EXTENSIONS:
        return None
    return "/".join(pure.parts)


def _resolve_include_paths(including_path: str, raw_header: str) -> tuple[str, str | None]:
    norm_raw = raw_header.replace("\\", "/").strip()
    clean_parts: list[str] = []
    saw_parent = False
    for part in norm_raw.split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            saw_parent = True
            break
        clean_parts.append(part)
    clean_hdr = "/".join(clean_parts) if not saw_parent and clean_parts else norm_raw.strip("/")

    caller_dir = PurePosixPath(including_path.replace("\\", "/")).parent
    base_parts = [p for p in caller_dir.parts if p not in {"", "."}]
    escaped = False
    for part in norm_raw.split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            if not base_parts:
                escaped = True
                break
            base_parts.pop()
        else:
            base_parts.append(part)
    resolved_rel = "/".join(base_parts) if not escaped and base_parts else None
    return clean_hdr, resolved_rel


def _collect_native_dependency_headers(
    dependencies: Sequence[Mapping[str, Any]],
    target_index: Mapping[str, Any],
) -> tuple[dict[str, set[str]], dict[str, set[str]], dict[str, set[str]]]:
    all_headers = [
        str(p) for p in (target_index.get("all_target_headers") or target_index.get("vendored_headers") or ())
        if isinstance(p, str) and p
    ]
    vendored_headers = [
        str(p) for p in (target_index.get("vendored_headers") or ())
        if isinstance(p, str) and p
    ]
    explicit_root_names: dict[str, set[str]] = {}
    dep_explicit_roots: dict[int, set[str]] = {}
    dep_curated_headers: dict[int, set[str]] = {}

    for idx, dep in enumerate(dependencies):
        if not _is_native_dependency(dep):
            continue
        dep_name = _normalize_pkg_token(str(dep.get("name") or ""))
        if not dep_name:
            continue
        roots: set[str] = set()
        curated_hdrs: set[str] = set()
        raw_proot = dep.get("package_root")
        if isinstance(raw_proot, str) and raw_proot not in {"", "."} and not raw_proot.startswith("@command"):
            roots.add(raw_proot.replace("\\", "/").strip("/"))
        nat_cands = list(dep.get("native_candidates") or ())
        if isinstance(dep.get("native_candidate"), Mapping) and dep["native_candidate"] not in nat_cands:
            nat_cands.append(dep["native_candidate"])
        for nc in nat_cands:
            if not isinstance(nc, Mapping):
                continue
            nc_root = nc.get("package_root")
            if isinstance(nc_root, str) and nc_root not in {"", "."} and not nc_root.startswith("@command"):
                roots.add(nc_root.replace("\\", "/").strip("/"))
            curation = nc.get("metadata", {}).get("curation") if isinstance(nc.get("metadata"), Mapping) else None
            if isinstance(curation, Mapping):
                for sp in curation.get("supporting_paths") or ():
                    nh = _normalize_rel_header_path(sp)
                    if nh:
                        curated_hdrs.add(nh)
        for obs in dep.get("observations") or ():
            if isinstance(obs, Mapping):
                obs_root = obs.get("package_root")
                if isinstance(obs_root, str) and obs_root not in {"", "."} and not obs_root.startswith("@command"):
                    roots.add(obs_root.replace("\\", "/").strip("/"))
                for pfield in ("path", "location"):
                    nh = _normalize_rel_header_path(obs.get(pfield))
                    if nh and _vendor_root_of(nh):
                        curated_hdrs.add(nh)
        dep_explicit_roots[idx] = roots
        dep_curated_headers[idx] = curated_hdrs
        for r in roots:
            explicit_root_names.setdefault(r, set()).add(dep_name)

    all_sibling_curated_by_root: dict[str, dict[str, set[str]]] = {}
    for idx, dep in enumerate(dependencies):
        if idx not in dep_explicit_roots:
            continue
        dep_name = _normalize_pkg_token(str(dep.get("name") or ""))
        for r in dep_explicit_roots[idx]:
            all_sibling_curated_by_root.setdefault(r, {}).setdefault(dep_name, set()).update(
                h for h in dep_curated_headers[idx] if h == r or h.startswith(r + "/")
            )

    headers_by_dep_id: dict[str, set[str]] = {}
    roots_by_dep_id: dict[str, set[str]] = {}
    basename_owners: dict[str, set[str]] = {}

    for idx, dep in enumerate(dependencies):
        if idx not in dep_explicit_roots:
            continue
        dep_id = str(dep.get("dependency_id") or "")
        dep_name = _normalize_pkg_token(str(dep.get("name") or ""))
        if not dep_name:
            continue
        roots = set(dep_explicit_roots[idx])
        if not roots:
            for vh in vendored_headers:
                vroot = _vendor_root_of(vh)
                if vroot and _vendor_dir_matches_pkg(PurePosixPath(vroot).name, str(dep.get("name") or "")):
                    existing_owners = explicit_root_names.get(vroot, set())
                    if not existing_owners or existing_owners <= {dep_name}:
                        roots.add(vroot)
        owned: set[str] = set(dep_curated_headers[idx])
        for r in roots:
            names_at_root = explicit_root_names.get(r, {dep_name})
            root_hdrs = [h for h in all_headers if h.startswith(r + "/")]
            if len(names_at_root) <= 1:
                owned.update(root_hdrs)
            else:
                by_sib = all_sibling_curated_by_root.get(r, {})
                own_curated = by_sib.get(dep_name, set())
                other_curated = set().union(
                    *(paths for sname, paths in by_sib.items() if sname != dep_name),
                    set(),
                )
                owned.update(own_curated)
                dep_compact = re.sub(r"[^a-z0-9]", "", dep_name)
                other_compacts = [
                    re.sub(r"[^a-z0-9]", "", sname)
                    for sname in names_at_root if sname != dep_name
                ]
                for rh in root_hdrs:
                    if rh in owned or rh in other_curated:
                        continue
                    stem_compact = re.sub(r"[^a-z0-9]", "", PurePosixPath(rh).stem.casefold())
                    if (
                        len(dep_compact) >= 2
                        and stem_compact.startswith(dep_compact)
                        and not any(len(oc) >= 2 and stem_compact.startswith(oc) for oc in other_compacts)
                    ):
                        owned.add(rh)
        if dep_id:
            headers_by_dep_id.setdefault(dep_id, set()).update(owned)
            roots_by_dep_id.setdefault(dep_id, set()).update(roots)
        for oh in owned:
            basename_owners.setdefault(PurePosixPath(oh).name.casefold(), set()).add(dep_name)

    return headers_by_dep_id, roots_by_dep_id, basename_owners


def _matches_vendored_c_include(
    imp: Mapping[str, Any],
    *,
    owned_headers: set[str],
    first_party_headers: set[str],
    first_party_basenames: set[str],
    basename_owners: Mapping[str, set[str]],
    stems: set[str],
    pkg_norm: str,
) -> bool:
    raw_header = imp.get("raw_header")
    if not isinstance(raw_header, str) or not raw_header.strip() or not owned_headers:
        return False
    including_path = str(imp.get("path") or "")
    clean_hdr, resolved_rel = _resolve_include_paths(including_path, raw_header)
    if imp.get("include_kind") == "quote" and resolved_rel:
        if resolved_rel in first_party_headers and resolved_rel not in owned_headers:
            return False
    owned_lower = {oh.casefold(): oh for oh in owned_headers}
    if clean_hdr.casefold() in owned_lower:
        return True
    if resolved_rel and resolved_rel.casefold() in owned_lower:
        return True
    if "/" in clean_hdr:
        suffix = "/" + clean_hdr.casefold()
        if any(oh_low.endswith(suffix) for oh_low in owned_lower):
            if clean_hdr.casefold() not in {fp.casefold() for fp in first_party_headers}:
                return True
        return False
    base_lower = clean_hdr.casefold()
    if not any(PurePosixPath(oh).name.casefold() == base_lower for oh in owned_headers):
        return False
    stem_clean = _clean_lib_stem(clean_hdr)
    stem_norm = _normalize_pkg_token(stem_clean)
    stem_matches_pkg = bool(stem_clean in stems or (stem_norm and stem_norm in stems))
    if base_lower in _GENERIC_C_HEADER_BASENAMES and not stem_matches_pkg:
        return False
    owners = basename_owners.get(base_lower, set())
    if len(owners) > 1 and not stem_matches_pkg:
        return False
    if base_lower in first_party_basenames and not stem_matches_pkg:
        return False
    return True


def classify_advisory_reachability(
    advisory: Mapping[str, Any],
    target_index: Mapping[str, Any],
    *,
    max_call_sites: int | None = 32,
) -> tuple[str, list[dict[str, Any]], list[str]]:
    """Classify one advisory against the scanned first-party target reachability index."""
    pkg_name = str(advisory.get("package_name") or "")
    purl = advisory.get("purl") if isinstance(advisory.get("purl"), str) else None
    affected_modules = [str(m) for m in (advisory.get("affected_modules") or ()) if m]
    stems = _candidate_module_stems(pkg_name, purl, affected_modules)

    imports = target_index.get("imports") or ()
    ffi_sites = target_index.get("ffi_sites") or ()
    is_native_adv = advisory.get("ecosystem") == "native"
    first_party_headers = {str(p) for p in (target_index.get("first_party_headers") or ()) if isinstance(p, str)}
    first_party_basenames = {PurePosixPath(p).name.casefold() for p in first_party_headers}
    owned_headers: set[str] = set()
    owned_roots: set[str] = set()
    basename_owners: Mapping[str, set[str]] = target_index.get("_vendored_basename_owners") or {}
    if is_native_adv:
        if "_owned_headers" in advisory:
            owned_headers = {str(h) for h in (advisory.get("_owned_headers") or ()) if h}
            owned_roots = {str(r) for r in (advisory.get("_owned_roots") or ()) if r}
        else:
            explicit_oh = advisory.get("owned_headers") or ()
            for raw_oh in explicit_oh:
                nh = _normalize_rel_header_path(raw_oh)
                if nh:
                    owned_headers.add(nh)
            if not owned_headers:
                for vh in target_index.get("vendored_headers") or ():
                    if isinstance(vh, str):
                        vroot = _vendor_root_of(vh)
                        if vroot and _vendor_dir_matches_pkg(PurePosixPath(vroot).name, pkg_name):
                            owned_headers.add(vh)
                            owned_roots.add(vroot)
    pkg_norm = _normalize_pkg_token(pkg_name)

    matched_imports: list[dict[str, Any]] = []
    ffi_import_sites: list[dict[str, Any]] = []
    ffi_mechanisms: set[str] = set()

    for imp in imports:
        imp_path = str(imp["path"]).replace("\\", "/")
        source_ecosystem = _SOURCE_ECOSYSTEM.get(PurePosixPath(imp_path).suffix.casefold())
        if imp.get("local_module") or source_ecosystem is None or source_ecosystem != advisory.get("ecosystem"):
            continue
        if is_native_adv and (
            imp_path in owned_headers
            or any(imp_path == r or imp_path.startswith(r + "/") for r in owned_roots)
        ):
            continue
        raw_hdr = imp.get("raw_header")
        if is_native_adv and isinstance(raw_hdr, str) and raw_hdr.strip():
            _, resolved_rel = _resolve_include_paths(imp_path, raw_hdr)
            shadowed_same_dir = bool(
                imp.get("include_kind") == "quote"
                and resolved_rel
                and resolved_rel in first_party_headers
                and resolved_rel not in owned_headers
            )
            mod_raw = str(imp.get("module") or "").casefold()
            mod_norm = _normalize_pkg_token(mod_raw)
            mod_parts = {_normalize_pkg_token(p) for p in re.split(r"[./:\\]+", mod_raw) if p}
            stem_hit = not shadowed_same_dir and bool(
                mod_raw in stems or mod_norm in stems or (mod_parts & stems)
            )
            header_hit = _matches_vendored_c_include(
                imp,
                owned_headers=owned_headers,
                first_party_headers=first_party_headers,
                first_party_basenames=first_party_basenames,
                basename_owners=basename_owners,
                stems=stems,
                pkg_norm=pkg_norm,
            )
            if header_hit or stem_hit:
                ffi_mechanisms.add("direct_include")
                matched_imports.append({
                    "path": str(imp["path"]),
                    "line": int(imp["line"]),
                    "symbol": raw_hdr.strip(),
                    "kind": "package_import",
                    "ffi_mechanism": "direct_include",
                })
            continue
        mod_raw = str(imp.get("module") or "").casefold()
        mod_norm = _normalize_pkg_token(mod_raw)
        mod_parts = {_normalize_pkg_token(p) for p in re.split(r"[./:\\]+", mod_raw) if p}
        if mod_raw in stems or mod_norm in stems or (mod_parts & stems):
            matched_imports.append({
                "path": str(imp["path"]),
                "line": int(imp["line"]),
                "symbol": str(imp.get("module") or pkg_name),
                "kind": "package_import",
                "ffi_mechanism": None,
            })

    for site in ffi_sites:
        lib_stem = str(site.get("library_stem") or "").casefold()
        sym = str(site.get("symbol") or "")
        lib_match = bool(lib_stem and (lib_stem in stems or _normalize_pkg_token(lib_stem) in stems))
        if lib_match and advisory.get("ecosystem") == "native":
            mech = str(site["ffi_mechanism"])
            ffi_mechanisms.add(mech)
            entry = {
                "path": str(site["path"]),
                "line": int(site["line"]),
                "symbol": sym or pkg_name,
                "kind": "ffi_boundary",
                "ffi_mechanism": mech,
            }
            ffi_import_sites.append(entry)

    symbol_hit_sites: list[dict[str, Any]] = []
    if advisory.get("ecosystem") == "PyPI" and advisory.get("_symbol_binding_allowed", True):
        qualified_symbols = (
            advisory["_qualified_symbols"] if "_qualified_symbols" in advisory
            else _qualified_advisory_symbols(advisory)
        )
        for call in target_index.get("bound_calls") or ():
            qualified = str(call["qualified_symbol"])
            if qualified in qualified_symbols:
                symbol_hit_sites.append({
                    "path": str(call["path"]), "line": int(call["line"]),
                    "symbol": qualified.rsplit(".", 1)[-1], "kind": "symbol_call",
                    "ffi_mechanism": None,
                })

    def _dedupe_sites(sites: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
        seen: dict[tuple[str, int, str], dict[str, Any]] = {}
        for item in sites:
            key = (item["path"], item["line"], item["symbol"])
            if key not in seen:
                seen[key] = item
        return [seen[k] for k in sorted(seen)][:max_call_sites]

    if symbol_hit_sites:
        sites = _dedupe_sites(symbol_hit_sites)
        return REACHABILITY_SYMBOL, sites, sorted(ffi_mechanisms)

    if matched_imports or ffi_import_sites:
        sites = _dedupe_sites([*matched_imports, *ffi_import_sites])
        return REACHABILITY_IMPORTED, sites, sorted(ffi_mechanisms)

    if not bool(advisory.get("direct", True)):
        return REACHABILITY_TRANSITIVE, [], []

    return REACHABILITY_UNKNOWN, [], []


def evaluate_sca_reachability(
    *,
    source_fingerprint: str,
    repository_root: Path,
    run_root: Path,
    target_root: Path | None,
    dependencies: Sequence[Mapping[str, Any]],
    scanner_advisories: Sequence[Mapping[str, Any]] = (),
    native_advisory_matches: Sequence[Mapping[str, Any]] = (),
    partition_files: Sequence[Mapping[str, Any]] = (),
    settings: DependencyIntelligenceSettings | None = None,
    osv_snapshot: OsvSnapshotSource = None,
    external_input_selection: Mapping[str, Any] | None = None,
    partition_gaps: Sequence[str] = (),
) -> dict[str, Any]:
    """Match the pinned OSV index and inspect only hash-bound accepted source inventory."""
    cfg = settings or DependencyIntelligenceSettings()
    configured_mode = cfg.osv_version_matching
    actual_mode = configured_mode
    fallback_reason: str | None = None
    osv_candidates: list[dict[str, Any]] = []
    gaps: list[str] = []
    snapshot_identity: Mapping[str, str] | None = None

    if configured_mode != "disabled":
        sqlite_path, snapshot_identity, reason = _resolve_osv_source(
            repository_root, run_root, osv_snapshot, external_input_selection)
        if sqlite_path is not None:
            manifest_ecosystems = _verified_manifest_ecosystems(sqlite_path, snapshot_identity)
            osv_candidates, osv_gaps = _match_osv_indexed(
                sqlite_path, dependencies, cfg.max_advisories,
                max_candidates_per_package=cfg.max_osv_candidates_per_package,
                exact=configured_mode == "exact",
                manifest_ecosystems=manifest_ecosystems)
            gaps.extend(osv_gaps)
        else:
            fallback_reason = reason or "osv_index_unavailable"
            gaps.append(fallback_reason)
    else:
        actual_mode = "disabled"
        gaps.append("osv_matching_disabled")

    deps_by_coordinate: dict[tuple[str, str, str, str], list[Mapping[str, Any]]] = {}
    deps_by_v_stripped: dict[tuple[str, str, str, str], list[tuple[tuple[str, str, str, str], Mapping[str, Any]]]] = {}
    deps_by_eco_name: dict[tuple[str, str], list[tuple[tuple[str, str, str, str] | None, Mapping[str, Any]]]] = {}
    deps_by_id = {dep["dependency_id"]: dep for dep in dependencies if dep.get("dependency_id")}
    unresolved_names_global: set[str] = set()
    unresolved_names_by_eco: dict[str, set[str]] = {}
    for dep in dependencies:
        coordinate = _package_coordinate(dep)
        if coordinate is not None:
            deps_by_coordinate.setdefault(coordinate, []).append(dep)
            v_key = (coordinate[0], coordinate[1], _strip_leading_v(coordinate[2]), coordinate[3])
            deps_by_v_stripped.setdefault(v_key, []).append((coordinate, dep))
            deps_by_eco_name.setdefault((coordinate[0], coordinate[1]), []).append((coordinate, dep))
        else:
            norm_tok = _normalize_pkg_token(str(dep.get("name") or ""))
            dep_eco = "native" if _is_native_dependency(dep) else _normalize_declared_ecosystem(
                dep.get("ecosystem") or dep.get("package_manager")
            )
            if dep_eco is None and isinstance(dep.get("purl"), str) and dep["purl"].startswith("pkg:"):
                kind, slash, _ = dep["purl"][4:].partition("/")
                if slash:
                    dep_eco = "native" if kind.casefold() in _NATIVE_PURL_TYPES else PURL_TO_OSV_ECOSYSTEM.get(kind.casefold())
            if dep_eco is not None:
                unresolved_names_by_eco.setdefault(dep_eco, set()).add(norm_tok)
                raw_name = str(dep.get("name") or "").strip()
                if raw_name:
                    deps_by_eco_name.setdefault((dep_eco, _coordinate_name(dep_eco, raw_name)), []).append((None, dep))
            else:
                unresolved_names_global.add(norm_tok)

    names_by_case: dict[tuple[str, str], set[str]] = {}
    for dep_eco, dep_name in deps_by_eco_name:
        names_by_case.setdefault((dep_eco, _index_case(dep_name)), set()).add(dep_name)

    def _dependency_name(ecosystem: str, name: str) -> str:
        """The name as the dependency writes it, if only one dependency has it and only the case differs."""
        spelled = names_by_case.get((ecosystem, _index_case(name)), set())
        return next(iter(spelled)) if len(spelled) == 1 else name

    merged: dict[tuple[str, ...], dict[str, Any]] = {}

    def _merge_candidate(cand: Mapping[str, Any], dependency: Mapping[str, Any] | None = None) -> None:
        """``dependency`` is the one the candidate was looked up for, when its coordinate alone cannot find it."""
        adv_id = str(cand.get("advisory_id") or "").strip()
        pkg_name = str(cand.get("package_name") or "").strip()
        pkg_ver = str(cand.get("package_version") or "").strip() or None
        if not adv_id or not pkg_name:
            return
        coordinate = _package_coordinate({
            "name": pkg_name, "version": pkg_ver, "purl": cand.get("purl"),
            "ecosystem": cand.get("ecosystem"),
        })
        if coordinate:
            coordinate = (coordinate[0], _dependency_name(*coordinate[:2]), *coordinate[2:])
        matching_deps = list(deps_by_coordinate.get(coordinate, [])) if coordinate else []
        matched_coord = coordinate
        if coordinate and not matching_deps:
            v_key = (coordinate[0], coordinate[1], _strip_leading_v(coordinate[2]), coordinate[3])
            v_hits = deps_by_v_stripped.get(v_key, [])
            if v_hits:
                distinct_coords = {c for c, _ in v_hits}
                if len(distinct_coords) == 1:
                    matched_coord = next(iter(distinct_coords))
                matching_deps = [d for _, d in v_hits]
        matching_deps = [dep for dep in matching_deps if isinstance(dep.get("dependency_id"), str)
                         and dep["dependency_id"]]
        if cand.get("_force_unresolved"):
            matching_deps = []
        elif dependency is not None:
            matching_deps = [dependency]
        else:
            supplied_ids = cand.get("dependency_ids")
            if supplied_ids:
                matching_deps = [dep for dep in matching_deps
                                 if dep["dependency_id"] in supplied_ids]
        resolved = bool(matching_deps)
        if coordinate:
            eco, pkg_name, pkg_ver, _ = coordinate
            key = (adv_id, *coordinate, "resolved" if resolved else "unresolved")
        else:
            eco = _normalize_declared_ecosystem(cand.get("ecosystem")) or (
                cand.get("ecosystem") if isinstance(cand.get("ecosystem"), str) else None
            )
            key = (adv_id, eco or "", pkg_name, pkg_ver or "", str(cand.get("purl") or ""),
                   "resolved" if resolved else "unresolved")
        if not resolved:
            gaps.append(f"sca_dependency_binding_unresolved:{adv_id}:{pkg_name}")
        competing = [coord for coord in deps_by_coordinate if coordinate and coord[:2] == coordinate[:2]]
        norm_pkg_tok = _normalize_pkg_token(pkg_name)
        has_unresolved = (
            norm_pkg_tok in unresolved_names_global
            or (bool(eco) and norm_pkg_tok in unresolved_names_by_eco.get(eco, ()))
        )
        coord_bucket = deps_by_coordinate.get(matched_coord, matching_deps) if matched_coord else matching_deps
        symbol_binding_allowed = (
            resolved and len(competing) == 1 and len(coord_bucket) == 1
            and not has_unresolved
        )
        if resolved and coordinate and not symbol_binding_allowed:
            gaps.append(f"reachability_package_binding_ambiguous:{adv_id}:{pkg_name}")
        default_direct = (
            any(_is_direct_dependency(d) for d in matching_deps)
            if matching_deps
            else bool(cand.get("direct", True))
        )
        dep_ids = [str(d["dependency_id"]) for d in matching_deps]
        existing = merged.get(key)
        cves = set(cand.get("cve_ids") or ())
        if _CVE_RE.fullmatch(adv_id):
            cves.add(adv_id.upper())
        if existing is None:
            merged[key] = {
                "_order": len(merged),
                "_package": tuple(matched_coord) if matched_coord else key[1:-1],
                "advisory_id": adv_id,
                "cve_ids": sorted(cves),
                "aliases": set(cand.get("aliases") or ()),
                "package_name": pkg_name,
                "package_version": pkg_ver,
                "purl": cand.get("purl") if isinstance(cand.get("purl"), str) else None,
                "ecosystem": eco,
                "severity": cand.get("severity") if isinstance(cand.get("severity"), str) else None,
                "direct": default_direct,
                "match_sources": {str(cand.get("match_source") or "scanner")},
                "affected_symbols": set(cand.get("affected_symbols") or ()),
                "affected_modules": set(cand.get("affected_modules") or ()),
                "dependency_ids": set(dep_ids),
                "_binding_resolved": resolved,
                "_symbol_binding_allowed": symbol_binding_allowed,
                "_qualified_symbols": _qualified_advisory_symbols(cand),
            }
        else:
            existing["cve_ids"] = sorted(set(existing["cve_ids"]) | cves)
            existing["aliases"].update(cand.get("aliases") or ())
            existing["match_sources"].add(str(cand.get("match_source") or "scanner"))
            existing["affected_symbols"].update(cand.get("affected_symbols") or ())
            existing["affected_modules"].update(cand.get("affected_modules") or ())
            existing["_qualified_symbols"].update(_qualified_advisory_symbols(cand))
            existing["dependency_ids"].update(dep_ids)
            existing["direct"] = existing["direct"] or default_direct
            existing["severity"] = best_severity(existing["severity"], cand.get("severity"))
            if not existing["purl"] and isinstance(cand.get("purl"), str):
                existing["purl"] = cand["purl"]
            if not existing["ecosystem"] and isinstance(cand.get("ecosystem"), str):
                existing["ecosystem"] = cand["ecosystem"]

    for cand in osv_candidates:
        _merge_candidate(cand)

    osv_owners: dict[str, list[Mapping[str, Any]]] = {}
    for record in merged.values():
        for name in {item.upper() for item in (record["advisory_id"], *record["cve_ids"], *record["aliases"])}:
            osv_owners.setdefault(name, []).append(record)

    def _reported_for(name: str, advisory_names: set[str]) -> list[Mapping[str, Any]]:
        """The dependencies of this name for which the pinned index has one of these advisories."""
        found = {dep_id: deps_by_id[dep_id] for item in advisory_names for record in osv_owners.get(item.upper(), ())
                 for dep_id in record["dependency_ids"] if dep_id in deps_by_id
                 and _names_package(name, record["package_name"], record["ecosystem"], deps_by_id[dep_id])}
        return [found[dep_id] for dep_id in sorted(found)]

    for obs in scanner_advisories:
        purl = obs.get("purl") if isinstance(obs.get("purl"), str) else None
        adv_id = str(obs.get("advisory") or "").strip()
        pkg_name = str(obs.get("package") or "").strip()
        raw_ver = str(obs.get("version") or "").strip() or None
        named = [str(name).strip() for name in obs.get("aliases") or () if str(name).strip()]
        obs_cves = [name.upper() for name in named if _CVE_RE.fullmatch(name)]
        obs_aliases = [name for name in named if not _CVE_RE.fullmatch(name)]
        fixed_list: list[str] = []
        for fkey in ("fixed_version", "fixed"):
            fval = obs.get(fkey)
            if isinstance(fval, str) and fval.strip():
                fixed_list.append(fval.strip())
        for flist_key in ("fixed_versions",):
            fseq = obs.get(flist_key)
            if isinstance(fseq, Sequence) and not isinstance(fseq, (str, bytes)):
                fixed_list.extend(v.strip() for v in fseq if isinstance(v, str) and v.strip())
        fix_obj = obs.get("fix")
        if isinstance(fix_obj, Mapping):
            fseq = fix_obj.get("versions")
            if isinstance(fseq, Sequence) and not isinstance(fseq, (str, bytes)):
                fixed_list.extend(v.strip() for v in fseq if isinstance(v, str) and v.strip())
        intro_ver = obs.get("introduced_version") or obs.get("introduced")
        last_aff_ver = obs.get("last_affected_version") or obs.get("last_affected")
        aff_vers = obs.get("affected_versions") or obs.get("versions") or ()
        obs_ranges = obs.get("ranges") or ()
        has_bounds = bool(
            fixed_list
            or (isinstance(intro_ver, str) and intro_ver.strip())
            or (isinstance(last_aff_ver, str) and last_aff_ver.strip())
            or (isinstance(aff_vers, Sequence) and not isinstance(aff_vers, (str, bytes)) and aff_vers)
            or (isinstance(obs_ranges, Sequence) and not isinstance(obs_ranges, (str, bytes)) and obs_ranges)
        )
        if has_bounds and adv_id and pkg_name:
            obs_eco = _normalize_declared_ecosystem(obs.get("ecosystem"))
            purl_ver: str | None = None
            purl_pkg_name: str | None = None
            if purl and purl.startswith("pkg:"):
                parsed_p = purl_parts(purl)
                if parsed_p is not None:
                    p_eco = "native" if parsed_p[0] in _NATIVE_PURL_TYPES else PURL_TO_OSV_ECOSYSTEM.get(parsed_p[0])
                    if obs_eco is None:
                        obs_eco = p_eco
                    elif p_eco != obs_eco:
                        obs_eco = None
                    purl_ver = parsed_p[2]
                coord_try = _package_coordinate({
                    "name": pkg_name, "version": raw_ver or purl_ver or "0.0.0",
                    "purl": purl if (raw_ver or purl_ver) else f"{purl}@0.0.0",
                    "ecosystem": obs.get("ecosystem"),
                })
                if coord_try is not None:
                    purl_pkg_name = coord_try[1]

            eff_ver = raw_ver or purl_ver
            bound_kwargs = dict(
                fixed_versions=fixed_list,
                introduced_version=intro_ver if isinstance(intro_ver, str) else None,
                last_affected_version=last_aff_ver if isinstance(last_aff_ver, str) else None,
                affected_versions=[v for v in aff_vers if isinstance(v, str)]
                if isinstance(aff_vers, Sequence) and not isinstance(aff_vers, (str, bytes)) else (),
                ranges=[r for r in obs_ranges if isinstance(r, Mapping)]
                if isinstance(obs_ranges, Sequence) and not isinstance(obs_ranges, (str, bytes)) else (),
            )
            if eff_ver is not None:
                b_verdict, b_gaps = _evaluate_advisory_version_bounds(eff_ver, obs_eco, **bound_kwargs)
                if b_verdict == "not_affected":
                    continue
                if b_verdict == "undetermined":
                    for bg in b_gaps:
                        gaps.append(f"sca_version_uncomparable:{adv_id}:{pkg_name}:{bg}")
                    _merge_candidate({
                        "advisory_id": adv_id,
                        "package_name": pkg_name,
                        "package_version": raw_ver,
                        "purl": purl,
                        "ecosystem": obs.get("ecosystem"),
                        "severity": obs.get("severity"),
                        "cve_ids": obs_cves,
                        "aliases": obs_aliases,
                        "match_source": obs.get("scanner") or "scanner",
                        "affected_symbols": obs.get("affected_symbols") or [],
                        "affected_modules": obs.get("affected_modules") or [],
                        "_force_unresolved": True,
                    })
                    continue
            elif obs_eco is not None:
                coord_pkg = _dependency_name(obs_eco, purl_pkg_name or _coordinate_name(obs_eco, pkg_name))
                candidates_in_eco = deps_by_eco_name.get((obs_eco, coord_pkg), [])
                if candidates_in_eco:
                    saw_undetermined = False
                    for dep_coord, dep_obj in candidates_in_eco:
                        if dep_coord is None:
                            saw_undetermined = True
                            gaps.append(f"sca_version_uncomparable:{adv_id}:{pkg_name}:version_missing")
                            continue
                        b_verdict, b_gaps = _evaluate_advisory_version_bounds(
                            dep_coord[2], obs_eco, **bound_kwargs
                        )
                        if b_verdict == "affected":
                            dep_id = dep_obj.get("dependency_id")
                            _merge_candidate({
                                "advisory_id": adv_id,
                                "package_name": dep_coord[1],
                                "package_version": dep_coord[2],
                                "purl": dep_obj.get("purl") if isinstance(dep_obj.get("purl"), str) else purl,
                                "ecosystem": obs_eco,
                                "severity": obs.get("severity"),
                                "cve_ids": obs_cves,
                                "aliases": obs_aliases,
                                "match_source": obs.get("scanner") or "scanner",
                                "affected_symbols": obs.get("affected_symbols") or [],
                                "affected_modules": obs.get("affected_modules") or [],
                                "dependency_ids": [str(dep_id)] if isinstance(dep_id, str) and dep_id else None,
                            })
                        elif b_verdict == "undetermined":
                            saw_undetermined = True
                            for bg in b_gaps:
                                gaps.append(f"sca_version_uncomparable:{adv_id}:{pkg_name}:{bg}")
                    if saw_undetermined:
                        _merge_candidate({
                            "advisory_id": adv_id,
                            "package_name": coord_pkg,
                            "package_version": None,
                            "purl": purl,
                            "ecosystem": obs_eco,
                            "severity": obs.get("severity"),
                            "cve_ids": obs_cves,
                            "aliases": obs_aliases,
                            "match_source": obs.get("scanner") or "scanner",
                            "affected_symbols": obs.get("affected_symbols") or [],
                            "affected_modules": obs.get("affected_modules") or [],
                            "_force_unresolved": True,
                        })
                    continue

        candidate = {
            "advisory_id": obs.get("advisory"),
            "package_name": obs.get("package"),
            "package_version": obs.get("version"),
            "purl": purl,
            "ecosystem": obs.get("ecosystem"),
            "severity": obs.get("severity"),
            "cve_ids": obs_cves,
            "aliases": obs_aliases,
            "match_source": obs.get("scanner") or "scanner",
            "affected_symbols": obs.get("affected_symbols") or [],
            "affected_modules": obs.get("affected_modules") or [],
        }
        # A scanner that keeps only the package's name reports what the pinned index found if the advisory is the same.
        owners = _reported_for(pkg_name, {adv_id, *obs_cves, *obs_aliases}) \
            if raw_ver is None and purl is None and not obs.get("ecosystem") else []
        for owner in owners:
            _merge_candidate({**candidate, "package_name": owner.get("name"), "package_version": owner.get("version"),
                              "purl": owner.get("purl"), "ecosystem": owner.get("ecosystem")}, owner)
        if not owners:
            _merge_candidate(candidate)

    for nat in native_advisory_matches:
        candidate = {
            "advisory_id": nat.get("cve_id"),
            "cve_ids": [str(nat["cve_id"])] if nat.get("cve_id") else [],
            "package_name": nat.get("name"),
            "package_version": nat.get("version"),
            "purl": nat.get("purl"),
            "ecosystem": nat.get("ecosystem") or (None if nat.get("archive") else "native"),
            "severity": nat.get("severity"),
            "direct": True,
            "match_source": "native-advisory-lookup",
            "dependency_ids": nat.get("dependency_ids") or [],
        }
        # An archive that only its manifest names has no package coordinate; its dependency id is what binds it.
        owners = [deps_by_id[dep_id] for dep_id in candidate["dependency_ids"] if dep_id in deps_by_id] \
            if nat.get("archive") else []
        for owner in owners:
            _merge_candidate({**candidate, "package_name": owner.get("name"), "package_version": owner.get("version"),
                              "purl": owner.get("purl"), "ecosystem": owner.get("ecosystem")}, owner)
        if not owners:
            _merge_candidate(candidate)

    target_index = (
        scan_target_reachability_index(
            target_root=target_root,
            partition_files=partition_files,
            max_source_files=cfg.max_source_files,
            max_bytes_per_file=cfg.max_bytes_per_file,
        )
        if cfg.reachability_enabled
        else {"imports": [], "ffi_sites": [], "bound_calls": [], "source_hashes": {},
              "first_party_headers": [], "vendored_headers": [], "all_target_headers": [],
              "gaps": ["reachability_disabled"]}
    )
    dep_headers_by_id, dep_roots_by_id, vendored_basename_owners = _collect_native_dependency_headers(
        dependencies, target_index
    )
    target_index = {**target_index, "_vendored_basename_owners": vendored_basename_owners}
    from .integration import format_gap_reason
    gaps.extend(format_gap_reason(gap) for gap in partition_gaps)
    gaps.extend(target_index["gaps"])
    gaps.append("static_reachability_only: bounded static symbol use proves neither whole-program runtime "
                "reachability nor code unreachability")

    advisory_records: list[dict[str, Any]] = []
    symbol_reachable_count = 0
    package_imported_count = 0
    transitive_only_count = 0
    unreachable_count = 0
    unknown_count = 0
    ffi_boundary_matches = 0

    rows = unite_aliases(merged.values())
    if len(rows) > cfg.max_advisories:
        gaps.append(f"sca_advisories_truncated:omitted={len(rows) - cfg.max_advisories}")
        rows = sorted(sorted(rows, key=lambda row: row["_order"])[:cfg.max_advisories], key=lambda row: row["advisory_id"])
    for item in rows:
        prepared = {
            **item,
            "match_sources": sorted(item["match_sources"]),
            "affected_symbols": sorted(item["affected_symbols"]),
            "affected_modules": sorted(item["affected_modules"]),
            "dependency_ids": sorted(d for d in item["dependency_ids"] if d),
        }
        if not prepared["_binding_resolved"]:
            verdict, sites, ffi_mechs = REACHABILITY_UNKNOWN, [], []
        else:
            if prepared.get("ecosystem") == "native":
                adv_owned_headers: set[str] = set()
                adv_owned_roots: set[str] = set()
                for did in prepared["dependency_ids"]:
                    adv_owned_headers.update(dep_headers_by_id.get(did, ()))
                    adv_owned_roots.update(dep_roots_by_id.get(did, ()))
                prepared["_owned_headers"] = sorted(adv_owned_headers)
                prepared["_owned_roots"] = sorted(adv_owned_roots)
            verdict, sites, ffi_mechs = classify_advisory_reachability(
                prepared, target_index, max_call_sites=None,
            )
            if verdict != REACHABILITY_SYMBOL and prepared["affected_symbols"]:
                gaps.append(f"reachability_symbol_binding_not_established:{prepared['advisory_id']}")
            if ffi_mechs:
                gaps.append(f"reachability_native_symbol_binding_not_established:{prepared['advisory_id']}")
        if len(sites) > cfg.max_call_sites_per_advisory:
            omitted = len(sites) - cfg.max_call_sites_per_advisory
            subject = prepared["purl"] or (
                f"{prepared['ecosystem']}:{prepared['package_name']}@{prepared['package_version']}")
            gaps.append(f"reachability_call_sites_truncated:{prepared['advisory_id']}:{subject}:omitted={omitted}")
            sites = sites[:cfg.max_call_sites_per_advisory]
        sites = [{**site, "file_sha256": target_index["source_hashes"][site["path"]]} for site in sites]
        if verdict == REACHABILITY_SYMBOL:
            symbol_reachable_count += 1
        elif verdict == REACHABILITY_IMPORTED:
            package_imported_count += 1
        elif verdict == REACHABILITY_TRANSITIVE:
            transitive_only_count += 1
        elif verdict == REACHABILITY_UNREACHABLE:
            unreachable_count += 1
        else:
            unknown_count += 1
        if ffi_mechs:
            ffi_boundary_matches += 1

        advisory_records.append({
            "advisory_id": prepared["advisory_id"],
            "cve_ids": prepared["cve_ids"],
            "aliases": prepared["aliases"],
            "package_name": prepared["package_name"],
            "package_version": prepared["package_version"],
            "purl": prepared["purl"],
            "ecosystem": prepared["ecosystem"],
            "severity": prepared["severity"],
            "direct": prepared["direct"],
            "match_sources": prepared["match_sources"],
            "affected_symbols": prepared["affected_symbols"],
            "affected_modules": prepared["affected_modules"],
            "reachability": verdict,
            "ffi_mechanisms": ffi_mechs,
            "call_sites": sites,
            "dependency_ids": prepared["dependency_ids"],
        })

    telemetry = {
        "advisories_matched": len(advisory_records),
        "osv_matching_mode": actual_mode,
        "symbol_reachable_count": symbol_reachable_count,
        "ffi_boundary_matches": ffi_boundary_matches,
        "package_imported_count": package_imported_count,
        "transitive_only_count": transitive_only_count,
        "unreachable_in_target_count": unreachable_count,
        "unknown_count": unknown_count,
    }
    return {
        "schema": REACHABILITY_SCHEMA,
        "source_fingerprint": source_fingerprint,
        "configured_osv_mode": configured_mode,
        "osv_matching_mode": actual_mode,
        "osv_fallback_reason": fallback_reason,
        "osv_snapshot": snapshot_identity,
        "coverage": "partial" if gaps else "complete",
        "gaps": sorted(set(gaps)),
        "advisories": advisory_records,
        "telemetry": telemetry,
    }


__all__ = [
    "DependencyIntelligenceSettings",
    "OSV_MATCHING_MODES",
    "OsvSnapshotSource",
    "REACHABILITY_UNKNOWN",
    "REACHABILITY_IMPORTED",
    "REACHABILITY_SCHEMA",
    "REACHABILITY_SYMBOL",
    "REACHABILITY_TRANSITIVE",
    "REACHABILITY_UNREACHABLE",
    "classify_advisory_reachability",
    "evaluate_sca_reachability",
    "scan_target_reachability_index",
]
